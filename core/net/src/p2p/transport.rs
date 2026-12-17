//! The p2p-runtime side of the backend: golem-p2p streams carrying GSB
//! frames. Everything here runs in tasks on the p2p runtime and talks to the
//! net thread only through channels (see the module docs of `p2p`).

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use golem_p2p::iroh::endpoint::ReadExactError;
use golem_p2p::wire::codes;
use golem_p2p::{Connection, Endpoint, IncomingStream, RecvStream, SendStream};
use ya_core_model::NodeId;
use ya_sb_proto::codec::GsbMessage;
use ya_sb_proto::CallReplyCode;
use ya_service_bus::{Error, ResponseChunk};

use super::data::{self, DataChannel, Route};
use super::datagram::{self, BindReply, Binder, Datagrams};
use super::service::{from_p2p, to_p2p};
use crate::hybrid::codec;

/// Largest GSB frame accepted on a stream (request or one reply chunk). The
/// largest regular message, a gftp chunk, is at most 4 MiB.
pub(super) const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// How long a finished reply stream is kept, at most, until the peer has
/// read it (as `golem_p2p::IncomingStream::respond` does).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// First 4 bytes of a push stream ([`push_stream`]): never the length of a
/// GSB frame (above [`MAX_MESSAGE_SIZE`]), and not the data channel's
/// preamble.
pub(super) const PUSH_PREAMBLE: [u8; 4] = [0xD7, b'G', b'U', 0x01];

/// Pushes of the unreliable channel waiting for their push stream; more are
/// dropped, as by a full UDP socket buffer.
pub(super) const PUSH_QUEUE: usize = 1024;

/// A push stream unused for this long is finished and its task ends.
const PUSH_IDLE: Duration = Duration::from_secs(60);

/// One reply chunk of a GSB call, or the call's error.
pub(super) type Reply = Result<ResponseChunk, Error>;

/// While pushes are dropped or lost, a push stream logs its counters at most
/// this often.
const PUSH_LOG_EVERY: Duration = Duration::from_secs(10);

/// A push of the unreliable channel: the `/udp/...` address and the data.
pub(super) struct Push {
    pub(super) address: String,
    pub(super) data: Vec<u8>,
}

/// The pushes of one push queue (`from` -> `to`), for the log: one line
/// when its push stream ends, and one every [`PUSH_LOG_EVERY`] while pushes
/// are dropped or lost.
#[derive(Default)]
pub(super) struct PushCounters {
    /// Taken into the queue.
    pub(super) queued: AtomicU64,
    /// Not taken: the queue was full.
    pub(super) dropped: AtomicU64,
    /// Handed to the push stream (written to it, or sent as a datagram).
    pub(super) sent: AtomicU64,
    /// Not sent: no stream could be opened, or it broke.
    pub(super) lost: AtomicU64,
}

impl PushCounters {
    fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Pushes dropped or lost so far.
    fn missing(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed) + self.lost.load(Ordering::Relaxed)
    }
}

impl fmt::Display for PushCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        write!(
            f,
            "{} queued, {} dropped (queue full), {} sent, {} lost",
            g(&self.queued),
            g(&self.dropped),
            g(&self.sent),
            g(&self.lost)
        )
    }
}

/// The queue of a push stream ([`push_stream`]), with its counters.
pub(super) struct PushQueue {
    tx: mpsc::Sender<Push>,
    counters: Arc<PushCounters>,
}

impl PushQueue {
    /// A queue, and the receiver and counters for its push stream.
    pub(super) fn new() -> (Self, mpsc::Receiver<Push>, Arc<PushCounters>) {
        let (tx, rx) = mpsc::channel(PUSH_QUEUE);
        let counters = Arc::new(PushCounters::default());
        let queue = PushQueue {
            tx,
            counters: counters.clone(),
        };
        (queue, rx, counters)
    }

    /// `try_send`, counted.
    pub(super) fn push(&self, push: Push) -> Result<(), mpsc::error::TrySendError<Push>> {
        let result = self.tx.try_send(push);
        match &result {
            Ok(()) => PushCounters::add(&self.counters.queued),
            Err(mpsc::error::TrySendError::Full(_)) => PushCounters::add(&self.counters.dropped),
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
        result
    }
}

/// What a peer asked for, handed to the net thread. `caller` is the
/// authenticated sender of the stream, `address` the local `/public/...`
/// address.
pub(super) enum Incoming {
    Call {
        caller: NodeId,
        address: String,
        data: Vec<u8>,
        replies: mpsc::Sender<Reply>,
    },
    Push {
        caller: NodeId,
        address: String,
        data: Vec<u8>,
    },
    /// The pushes of one push stream, `(address, data)`, to be delivered
    /// in the order they came.
    Pushes {
        caller: NodeId,
        pushes: mpsc::Receiver<(String, Vec<u8>)>,
    },
    Broadcast {
        caller: NodeId,
        topic: String,
        data: Vec<u8>,
    },
}

/// The two halves of a stream we opened. Dropped before `done` (the caller
/// gave up, or the call failed), it resets the stream, so the peer neither
/// takes a truncated request for a whole one nor keeps working for nobody.
struct CallStreams {
    send: SendStream,
    recv: RecvStream,
    done: bool,
}

impl Drop for CallStreams {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.send.reset(codes::CANCELLED);
            let _ = self.recv.stop(codes::CANCELLED);
        }
    }
}

/// Sends one GSB request frame (or a `BroadcastRequest`) from `from` to `to`
/// and, unless it is a push (`replies` is `None`), passes the reply chunks to
/// `replies`. Always ends a call with a full chunk or an error, unless the
/// caller went away.
pub(super) async fn call(
    ep: Endpoint,
    from: NodeId,
    to: NodeId,
    request: Vec<u8>,
    replies: Option<mpsc::Sender<Reply>>,
) {
    let result = match &replies {
        Some(tx) => tokio::select! {
            // The caller gave up: dropping the exchange resets the stream,
            // so the peer stops working on the call.
            _ = tx.closed() => return,
            result = exchange(&ep, from, to, &request, Some(tx)) => result,
        },
        None => exchange(&ep, from, to, &request, None).await,
    };
    if let Err(e) = result {
        log::debug!("Net: call {from} -> {to} failed: {e}");
        if let Some(replies) = replies {
            let _ = replies.send(Err(e)).await;
        }
    }
}

async fn exchange(
    ep: &Endpoint,
    from: NodeId,
    to: NodeId,
    request: &[u8],
    replies: Option<&mpsc::Sender<Reply>>,
) -> Result<(), Error> {
    let (send, recv) = ep
        .open_bi_from(to_p2p(from), to_p2p(to))
        .await
        .map_err(|e| Error::GsbFailure(format!("Net: unable to reach {to}: {e}")))?;
    let mut streams = CallStreams {
        send,
        recv,
        done: false,
    };
    let send_error = |e: &dyn std::fmt::Display| {
        Error::GsbFailure(format!("Net: error sending message to {to}: {e}"))
    };
    streams
        .send
        .write_all(request)
        .await
        .map_err(|e| send_error(&e))?;
    streams.send.finish().map_err(|e| send_error(&e))?;

    let replies = match replies {
        Some(replies) => replies,
        None => {
            // A push: QUIC delivers the finished stream on its own.
            streams.done = true;
            return Ok(());
        }
    };

    loop {
        let reply = match read_frame(&mut streams.recv).await {
            Ok(Some(frame)) => match codec::decode_message(&frame) {
                Ok(Some(GsbMessage::CallReply(reply))) => reply,
                Ok(_) => return Err(reply_error(to, "unexpected message")),
                Err(e) => return Err(reply_error(to, e)),
            },
            Ok(None) => return Err(reply_error(to, "stream ended before the reply")),
            Err(e) => return Err(reply_error(to, e)),
        };
        let (item, last) = reply_item(reply);
        if last {
            streams.done = true;
        }
        if replies.send(item).await.is_err() || last {
            return Ok(());
        }
    }
}

/// Sends the pushes of the unreliable channel from `from` to `to`, in the
/// order they come, over one stream that starts with [`PUSH_PREAMBLE`] and
/// carries a no-reply `CallRequest` frame per push. One stream per call
/// would let QUIC and both endpoints' per-stream tasks reorder them, and TCP
/// inside the VPN takes reordered segments for lost ones. With datagrams on
/// (`YA_NET_VPN_DATAGRAMS=on`), pushes that fit go as QUIC datagrams once the
/// receiver has bound a channel for their address (see [`datagram`]).
///
/// Unreliable like the channel: a push that cannot be written (no
/// connection, the stream broke) is dropped and the next one opens a new
/// stream. Ends when `rx` closes or after [`PUSH_IDLE`] without pushes.
/// `to_net` takes the ICMP errors for local senders. Counts what it sends
/// and loses in `counters`.
pub(super) async fn push_stream(
    ep: Endpoint,
    from: NodeId,
    to: NodeId,
    mut rx: mpsc::Receiver<Push>,
    counters: Arc<PushCounters>,
    dg: Arc<Datagrams>,
    to_net: mpsc::WeakSender<Incoming>,
) {
    let _log = dg.mode().sends().then(|| CountersOnEnd {
        from,
        to,
        dg: dg.clone(),
    });
    let _pushes_log = PushesOnEnd {
        from,
        to,
        counters: counters.clone(),
    };
    // Dropped or lost pushes in the last line, and when it was logged.
    let (mut logged, mut logged_at) = (0, Instant::now());
    let mut stream: Option<PushStream> = None;
    let mut closing = false;
    loop {
        let push = if closing {
            rx.recv().await
        } else {
            match tokio::time::timeout(PUSH_IDLE, rx.recv()).await {
                Ok(push) => push,
                Err(_) => {
                    // Idle: take no more, send what came in meanwhile.
                    rx.close();
                    closing = true;
                    continue;
                }
            }
        };
        let Some(mut push) = push else { break };
        let mut sent = false;
        // A second round if the receiving side of the stream went away.
        for _ in 0..2 {
            if stream.is_none() {
                match PushStream::open(&ep, from, to, dg.mode().sends()).await {
                    Ok(s) => stream = Some(s),
                    Err(e) => {
                        log::debug!("Net: push stream {from} -> {to}: {e}, push dropped");
                        break;
                    }
                }
            }
            let s = stream.as_mut().expect("opened above");
            match s.send(from, to, push, &dg, &to_net).await {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(Unsent::Gone(p)) => {
                    log::debug!("Net: push stream {from} -> {to}: the receiver ended it");
                    stream = None;
                    push = p;
                }
                Err(Unsent::Broke(e)) => {
                    log::debug!("Net: push stream {from} -> {to} broke: {e}, push dropped");
                    stream = None;
                    break;
                }
            }
        }
        PushCounters::add(if sent { &counters.sent } else { &counters.lost });
        let missing = counters.missing();
        if missing > logged && logged_at.elapsed() >= PUSH_LOG_EVERY {
            log::info!("Net: push stream {from} -> {to}: pushes {counters}");
            (logged, logged_at) = (missing, Instant::now());
        }
    }
    if let Some(mut s) = stream {
        if s.send.finish().is_ok() {
            s.done = true;
        }
    }
}

/// Logs the node's datagram counters when a push stream's task ends, also
/// when the runtime drops it at shutdown.
struct CountersOnEnd {
    from: NodeId,
    to: NodeId,
    dg: Arc<Datagrams>,
}

impl Drop for CountersOnEnd {
    fn drop(&mut self) {
        log::info!(
            "Net: push stream {} -> {} ended. VPN datagrams of this node: {}",
            self.from,
            self.to,
            self.dg.counters
        );
    }
}

/// Logs a push stream's counters when its task ends, also when the runtime
/// drops it at shutdown.
struct PushesOnEnd {
    from: NodeId,
    to: NodeId,
    counters: Arc<PushCounters>,
}

impl Drop for PushesOnEnd {
    fn drop(&mut self) {
        log::info!(
            "Net: push stream {} -> {} ended. Pushes {}",
            self.from,
            self.to,
            self.counters
        );
    }
}

/// A push that did not go out.
enum Unsent {
    /// The receiver ended the stream; the push was not sent.
    Gone(Push),
    /// The stream broke; the push is lost.
    Broke(String),
}

/// The push stream of [`push_stream`]. Dropped before `done`, it resets
/// the stream, as [`CallStreams`] does.
struct PushStream {
    send: SendStream,
    /// The return half while nothing reads it (no datagrams sent).
    recv: Option<RecvStream>,
    done: bool,
    channels: Option<datagram::Sender>,
}

impl Drop for PushStream {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.send.reset(codes::CANCELLED);
            if let Some(recv) = &mut self.recv {
                let _ = recv.stop(codes::CANCELLED);
            }
        }
    }
}

impl PushStream {
    async fn open(ep: &Endpoint, from: NodeId, to: NodeId, datagrams: bool) -> Result<Self, Error> {
        let unreachable =
            |e: golem_p2p::Error| Error::GsbFailure(format!("unable to reach {to}: {e}"));
        let (conn, send, recv) = if datagrams {
            // Datagrams go on the connection the stream is on.
            let (conn, send, recv) = open_on_connection(ep, from, to)
                .await
                .map_err(unreachable)?;
            (Some(conn), send, recv)
        } else {
            let (send, recv) = ep
                .open_bi_from(to_p2p(from), to_p2p(to))
                .await
                .map_err(unreachable)?;
            (None, send, recv)
        };
        let mut stream = PushStream {
            send,
            recv: Some(recv),
            done: false,
            channels: None,
        };
        stream
            .send
            .write_all(&PUSH_PREAMBLE)
            .await
            .map_err(|e| Error::GsbFailure(e.to_string()))?;
        if let Some(conn) = conn {
            let recv = stream.recv.take().expect("set above");
            let (tx, rx) = mpsc::unbounded_channel();
            let reader = tokio::spawn(read_bind_replies(recv, tx));
            stream.channels = Some(datagram::Sender::new(conn, rx, reader.abort_handle()));
        }
        Ok(stream)
    }

    async fn send(
        &mut self,
        from: NodeId,
        to: NodeId,
        mut push: Push,
        dg: &Datagrams,
        to_net: &mpsc::WeakSender<Incoming>,
    ) -> Result<(), Unsent> {
        if let Some(channels) = &mut self.channels {
            match channels.route(dg, &push.address, &mut push.data, Instant::now()) {
                datagram::Route::Done => return Ok(()),
                datagram::Route::Stream => {}
                datagram::Route::Gone => return Err(Unsent::Gone(push)),
                datagram::Route::Bind(id) => {
                    let bind = codec::encode_request(
                        from,
                        datagram::BIND_ADDRESS.to_string(),
                        id.to_string(),
                        push.address.as_bytes().to_vec(),
                        true,
                    );
                    match bind {
                        Ok(frame) => self.write(&frame).await?,
                        Err(e) => log::debug!("Net: bind to {to} not sent: {e}"),
                    }
                }
                datagram::Route::Icmp { address, frame } => {
                    // From the destination, as the ICMP's addresses say.
                    let icmp = Incoming::Push {
                        caller: to,
                        address,
                        data: frame,
                    };
                    let sent = to_net.upgrade().map(|tx| tx.try_send(icmp).is_ok());
                    if sent != Some(true) {
                        log::trace!("Net: ICMP error for a push to {to} not delivered");
                    }
                    return Ok(());
                }
            }
        }
        use rand::Rng;
        // Only for logs, as for calls.
        let request_id = rand::thread_rng().gen::<u64>().to_string();
        match codec::encode_request(from, push.address, request_id, push.data, true) {
            Ok(frame) => self.write(&frame).await,
            Err(e) => {
                log::debug!("Net: push to {to} not sent: {e}");
                Ok(())
            }
        }
    }

    async fn write(&mut self, frame: &[u8]) -> Result<(), Unsent> {
        self.send
            .write_all(frame)
            .await
            .map_err(|e| Unsent::Broke(e.to_string()))
    }
}

/// `connect` and `Connection::open_bi`: [`Endpoint::open_bi_from`], but with
/// the connection, retried once as that does on a stale connection.
async fn open_on_connection(
    ep: &Endpoint,
    from: NodeId,
    to: NodeId,
) -> Result<(Connection, SendStream, RecvStream), golem_p2p::Error> {
    let (from, to) = (to_p2p(from), to_p2p(to));
    let conn = ep.connect(to).await?;
    match conn.open_bi(from, to).await {
        Ok((send, recv)) => Ok((conn, send, recv)),
        Err(golem_p2p::Error::Connection(e)) => {
            log::debug!("Net: opening a push stream on a cached connection failed, redialing: {e}");
            conn.close();
            let conn = ep.connect(to).await?;
            let (send, recv) = conn.open_bi(from, to).await?;
            Ok((conn, send, recv))
        }
        Err(e) => Err(e),
    }
}

/// Reads the receiver's answers to binds from the return half of a push
/// stream, then tells that it ended.
async fn read_bind_replies(mut recv: RecvStream, replies: mpsc::UnboundedSender<BindReply>) {
    while let Ok(Some(frame)) = read_frame(&mut recv).await {
        let reply = match codec::decode_message(&frame) {
            Ok(Some(GsbMessage::CallReply(reply))) => reply,
            _ => break,
        };
        let Ok(id) = reply.request_id.parse::<u64>() else {
            break;
        };
        let ok = reply.code == CallReplyCode::CallReplyOk as i32;
        let answer = match reply.data[..] {
            [hi, lo] if ok => BindReply::Bound(id, u16::from_be_bytes([hi, lo])),
            _ => BindReply::Refused(id, String::from_utf8_lossy(&reply.data).into_owned()),
        };
        if replies.send(answer).is_err() {
            return;
        }
    }
    let _ = replies.send(BindReply::Closed);
}

fn reply_error(to: NodeId, e: impl std::fmt::Display) -> Error {
    Error::GsbFailure(format!("Net: error receiving reply from {to}: {e}"))
}

/// A reply frame as the GSB reply it stands for, and whether it ends the call.
fn reply_item(reply: ya_sb_proto::CallReply) -> (Reply, bool) {
    let full = reply.reply_type != ya_sb_proto::CallReplyType::Partial as i32;
    if reply.code == CallReplyCode::CallReplyOk as i32 {
        let chunk = if full {
            ResponseChunk::Full(reply.data)
        } else {
            ResponseChunk::Part(reply.data)
        };
        return (Ok(chunk), full);
    }
    let message = String::from_utf8_lossy(&reply.data).to_string();
    if reply.code == CallReplyCode::ServiceFailure as i32 {
        (Err(Error::GsbFailure(message)), true)
    } else {
        (Err(Error::GsbBadRequest(message)), true)
    }
}

/// Reads one length-prefixed GSB frame (prefix included, as
/// `codec::decode_message` takes it). `None` if the stream ended cleanly
/// before a frame started.
async fn read_frame(recv: &mut RecvStream) -> Result<Option<Vec<u8>>, String> {
    match read_prefix(recv).await? {
        Some(header) => read_frame_after(header, recv).await.map(Some),
        None => Ok(None),
    }
}

/// The first 4 bytes of a frame or stream. `None` if the stream ended
/// cleanly before them.
async fn read_prefix(recv: &mut RecvStream) -> Result<Option<[u8; 4]>, String> {
    let mut header = [0u8; 4];
    match recv.read_exact(&mut header).await {
        Ok(()) => Ok(Some(header)),
        Err(ReadExactError::FinishedEarly(0)) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// The rest of a GSB frame whose length prefix was read.
async fn read_frame_after(header: [u8; 4], recv: &mut RecvStream) -> Result<Vec<u8>, String> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(format!(
            "message of {len} B exceeds the limit of {MAX_MESSAGE_SIZE} B"
        ));
    }
    let total = 4 + len;
    // Grows with what actually arrives, not with what the prefix claims.
    let mut frame = Vec::with_capacity(total.min(64 * 1024));
    frame.extend_from_slice(&header);
    while frame.len() < total {
        match recv.read_chunk(total - frame.len()).await {
            Ok(Some(chunk)) => frame.extend_from_slice(&chunk),
            Ok(None) => return Err("stream ended in the middle of a message".into()),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(frame)
}

/// Accepts incoming streams until the endpoint is closed, one task each.
pub(super) async fn accept_loop(
    ep: Endpoint,
    to_net: mpsc::Sender<Incoming>,
    data: Arc<DataChannel>,
    dg: Arc<Datagrams>,
) {
    while let Some(incoming) = ep.accept().await {
        tokio::spawn(serve_stream(
            incoming,
            to_net.clone(),
            data.clone(),
            ep.clone(),
            dg.clone(),
        ));
    }
    log::debug!("p2p endpoint closed, accept loop stopped");
}

async fn serve_stream(
    incoming: IncomingStream,
    to_net: mpsc::Sender<Incoming>,
    data: Arc<DataChannel>,
    ep: Endpoint,
    dg: Arc<Datagrams>,
) {
    // Verified by golem-p2p against the peer's signed record and the
    // authenticated connection; the caller field of the message is not used.
    let caller = from_p2p(incoming.from());
    let to = from_p2p(incoming.to());
    let conn = (data.gate_enabled() || dg.mode().receives())
        .then(|| (incoming.connection().clone(), incoming.peer().clone()));
    // Raw streams: dropping an untaken `IncomingStream` would reset it.
    let (mut send, mut recv) = incoming.into_streams();

    // The first 4 bytes tell a data stream from a GSB frame.
    let frame = match read_prefix(&mut recv).await {
        Ok(Some(prefix)) => {
            let is_data_peer = || {
                conn.as_ref().is_some_and(|(conn, _)| {
                    data.admissions().is_data_peer(&conn.remote_endpoint_id())
                })
            };
            match data::route(data.gate_enabled(), &prefix, is_data_peer) {
                Route::Gsb if prefix == PUSH_PREAMBLE => {
                    let binder = match conn {
                        // The return half carries the answers to binds.
                        Some((conn, _)) if dg.mode().receives() => {
                            Some(Binder::new(dg.clone(), conn, data))
                        }
                        // Nothing goes back on the push stream.
                        _ => {
                            let _ = send.finish();
                            None
                        }
                    };
                    serve_pushes(caller, to, recv, to_net, binder.map(|b| (b, send))).await;
                    return;
                }
                Route::Gsb => read_frame_after(prefix, &mut recv).await.map(Some),
                Route::Data => {
                    if let Some((conn, peer)) = conn {
                        data::serve(data, ep, conn, peer, send, recv).await;
                    }
                    return;
                }
                Route::Reset(code) => {
                    // Also ExeUnit endpoints: they only answer our calls.
                    log::debug!("Net: GSB stream from data endpoint {caller} refused");
                    let _ = send.reset(code);
                    let _ = recv.stop(code);
                    return;
                }
            }
        }
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };

    let message = match frame {
        Ok(Some(frame)) => match codec::decode_message(&frame) {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => {
                log::debug!("Net: invalid message from {caller}");
                let _ = send.reset(codes::PROTOCOL);
                return;
            }
        },
        Ok(None) => {
            let _ = send.reset(codes::PROTOCOL);
            return;
        }
        Err(e) => {
            log::debug!("Net: reading a request from {caller} failed: {e}");
            let _ = send.reset(codes::PROTOCOL);
            return;
        }
    };

    match message {
        GsbMessage::CallRequest(request) => {
            serve_call(request, caller, to, send, to_net).await;
        }
        GsbMessage::BroadcastRequest(request) => {
            let _ = to_net
                .send(Incoming::Broadcast {
                    caller,
                    topic: request.topic,
                    data: request.data,
                })
                .await;
            let _ = send.finish();
        }
        _ => {
            log::debug!("Net: unexpected message type from {caller}");
            let _ = send.reset(codes::PROTOCOL);
        }
    }
}

/// The local `/public/...` address a request from `caller` to `to` is for,
/// if the request names both as the stream does.
fn checked_address(
    request: &ya_sb_proto::CallRequest,
    caller: NodeId,
    to: NodeId,
) -> Result<String, String> {
    checked(&request.address, &request.caller, caller, to)
}

/// [`checked_address`] of `address` with the caller field `claimed`.
fn checked(address: &str, claimed: &str, caller: NodeId, to: NodeId) -> Result<String, String> {
    match super::service::public_address(address) {
        Some((id, local)) if id == to => match claimed.parse::<NodeId>() {
            Ok(id) if id == caller => Ok(local),
            _ => Err(format!(
                "caller {claimed} does not match the sender {caller}"
            )),
        },
        _ => Err(format!("Unknown address: {address}")),
    }
}

/// Reads the pushes of a push stream ([`push_stream`]) after its preamble
/// and hands them to the net thread in order, until the stream ends. With
/// `binder` (datagrams received), binds are answered on the stream's return
/// half, which is finished at the end; without, a bind is skipped like any
/// push to an unknown address.
async fn serve_pushes(
    caller: NodeId,
    to: NodeId,
    mut recv: RecvStream,
    to_net: mpsc::Sender<Incoming>,
    mut binder: Option<(Binder, SendStream)>,
) {
    let (pushes, rx) = mpsc::channel(PUSH_QUEUE);
    if to_net
        .send(Incoming::Pushes { caller, pushes: rx })
        .await
        .is_err()
    {
        return;
    }
    read_pushes(caller, to, &mut recv, &pushes, binder.as_mut()).await;
    if let Some((binder, mut send)) = binder {
        let _ = send.finish();
        if binder.has_channels() {
            log::info!(
                "Net: push stream {caller} -> {to} ended. VPN datagrams of this node: {}",
                binder.counters()
            );
        }
    }
}

async fn read_pushes(
    caller: NodeId,
    to: NodeId,
    recv: &mut RecvStream,
    pushes: &mpsc::Sender<(String, Vec<u8>)>,
    mut binder: Option<&mut (Binder, SendStream)>,
) {
    loop {
        let frame = match read_frame(recv).await {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(e) => {
                log::debug!("Net: push stream from {caller} failed: {e}");
                return;
            }
        };
        let request = match codec::decode_message(&frame) {
            Ok(Some(GsbMessage::CallRequest(request))) if request.no_reply => request,
            _ => {
                log::debug!("Net: invalid message on the push stream from {caller}");
                let _ = recv.stop(codes::PROTOCOL);
                return;
            }
        };
        if request.address == datagram::BIND_ADDRESS {
            if let Some((binder, send)) = binder.as_deref_mut() {
                answer_bind(binder, send, request, caller, to, pushes).await;
                continue;
            }
        }
        match checked_address(&request, caller, to) {
            Ok(address) => {
                if pushes.send((address, request.data)).await.is_err() {
                    return;
                }
            }
            Err(e) => log::debug!("Net: push from {caller} refused: {e}"),
        }
    }
}

/// Binds a datagram channel for the address a bind request names, if a push
/// to it on this stream would be taken, and answers on the return half: the
/// channel (u16 BE) or an error.
async fn answer_bind(
    binder: &mut Binder,
    send: &mut SendStream,
    request: ya_sb_proto::CallRequest,
    caller: NodeId,
    to: NodeId,
    pushes: &mpsc::Sender<(String, Vec<u8>)>,
) {
    let channel = std::str::from_utf8(&request.data)
        .map_err(|_| "invalid address".to_string())
        .and_then(|target| checked(target, &request.caller, caller, to))
        .and_then(|local| binder.bind(local, pushes));
    let reply = match channel {
        Ok(channel) => codec::reply_ok(
            &request.request_id,
            ResponseChunk::Full(channel.to_be_bytes().to_vec()),
        ),
        Err(e) => {
            log::debug!("Net: datagram channel for {caller} refused: {e}");
            codec::reply_err(&request.request_id, e)
        }
    };
    let written = match codec::encode_message(reply) {
        Ok(frame) => send.write_all(&frame).await.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = written {
        // The pushes still come on the stream.
        log::debug!("Net: answering a bind from {caller} failed: {e}");
    }
}

async fn serve_call(
    request: ya_sb_proto::CallRequest,
    caller: NodeId,
    to: NodeId,
    mut send: SendStream,
    to_net: mpsc::Sender<Incoming>,
) {
    let checked = checked_address(&request, caller, to);
    let request_id = request.request_id;
    log::trace!(
        "Net: request {request_id} from {caller} to {}, no_reply: {}",
        request.address,
        request.no_reply
    );

    if request.no_reply {
        match checked {
            Ok(address) => {
                let _ = to_net
                    .send(Incoming::Push {
                        caller,
                        address,
                        data: request.data,
                    })
                    .await;
                let _ = send.finish();
            }
            Err(e) => {
                log::debug!("Net: push from {caller} refused: {e}");
                let _ = send.reset(codes::PROTOCOL);
            }
        }
        return;
    }

    let (tx, mut rx) = mpsc::channel(16);
    let first = match checked {
        Ok(address) => {
            let call = Incoming::Call {
                caller,
                address,
                data: request.data,
                replies: tx,
            };
            match to_net.send(call).await {
                Ok(()) => None,
                Err(_) => Some(Err(Error::GsbFailure("net service stopped".into()))),
            }
        }
        Err(e) => Some(Err(Error::GsbBadRequest(e))),
    };

    // An error found here goes out like one from the local call.
    let mut pending = first;
    loop {
        let item = match pending.take() {
            Some(item) => item,
            None => match rx.recv().await {
                Some(item) => item,
                None => Err(Error::GsbFailure("call ended without a reply".into())),
            },
        };
        let (message, last) = match item {
            Ok(chunk) => {
                let last = chunk.is_full();
                (codec::reply_ok(&request_id, chunk), last)
            }
            // As the `hybrid` backend does: every error is a bad request
            // with the error's text, which callers match on.
            Err(e) => (codec::reply_err(&request_id, e), true),
        };
        let frame = match codec::encode_message(message) {
            Ok(frame) => frame,
            Err(e) => {
                log::debug!("Net: encoding a reply to {caller} failed: {e}");
                let _ = send.reset(codes::PROTOCOL);
                return;
            }
        };
        if let Err(e) = send.write_all(&frame).await {
            // The caller went away; dropping `rx` ends the local call.
            log::debug!("Net: sending a reply to {caller} failed: {e}");
            return;
        }
        if last {
            break;
        }
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, send.stopped()).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DataChannelMode, VpnDatagramMode};
    use golem_p2p::{Identities, InMemorySigner, MemoryDiscovery, TransportMode};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::AtomicU64;
    use tokio::task::JoinHandle;

    async fn endpoint(signer: &InMemorySigner, discovery: &MemoryDiscovery) -> Endpoint {
        Endpoint::builder(signer.clone(), Identities::new(signer.generate()))
            .transport_mode(TransportMode::DirectOnly)
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .discovery(discovery.clone())
            .bind()
            .await
            .unwrap()
    }

    /// Two endpoints on 127.0.0.1 and their node IDs.
    async fn pair() -> (Endpoint, Endpoint, NodeId, NodeId) {
        let signer = InMemorySigner::new();
        let discovery = MemoryDiscovery::new();
        let (a, b) = (
            endpoint(&signer, &discovery).await,
            endpoint(&signer, &discovery).await,
        );
        let (from, to) = (from_p2p(a.node_id()), from_p2p(b.node_id()));
        (a, b, from, to)
    }

    /// Serves the first stream `b` accepts as the accept loop does, with
    /// datagrams in `mode`.
    fn serve_one(
        b: &Endpoint,
        mode: VpnDatagramMode,
        data: Arc<DataChannel>,
    ) -> (mpsc::Receiver<Incoming>, Arc<Datagrams>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(256);
        let dg = Datagrams::new(mode, None);
        let (b, dg2) = (b.clone(), dg.clone());
        let task = tokio::spawn(async move {
            let incoming = b.accept().await.unwrap();
            serve_stream(incoming, tx, data, b, dg2).await;
        });
        (rx, dg, task)
    }

    /// Where a push stream sends ICMP errors for local senders; it holds the
    /// sender weakly, as the net does.
    type Icmp = (mpsc::Sender<Incoming>, mpsc::Receiver<Incoming>);

    /// A push stream from `a` with datagrams in `mode`: its queue, its
    /// counters, and its ICMP errors.
    fn sender(
        a: &Endpoint,
        from: NodeId,
        to: NodeId,
        mode: VpnDatagramMode,
    ) -> (mpsc::Sender<Push>, Arc<Datagrams>, Icmp, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(4096);
        let (icmp_tx, icmp_rx) = mpsc::channel(16);
        let dg = Datagrams::new(mode, None);
        let weak = icmp_tx.downgrade();
        let counters = Default::default();
        let task = tokio::spawn(push_stream(
            a.clone(),
            from,
            to,
            rx,
            counters,
            dg.clone(),
            weak,
        ));
        (tx, dg, (icmp_tx, icmp_rx), task)
    }

    fn push(address: &str, data: Vec<u8>) -> Push {
        Push {
            address: address.to_string(),
            data,
        }
    }

    async fn pushes_of(net_rx: &mut mpsc::Receiver<Incoming>) -> mpsc::Receiver<(String, Vec<u8>)> {
        match tokio::time::timeout(Duration::from_secs(20), net_rx.recv()).await {
            Ok(Some(Incoming::Pushes { pushes, .. })) => pushes,
            _ => panic!("not a push stream"),
        }
    }

    async fn next(pushes: &mut mpsc::Receiver<(String, Vec<u8>)>) -> (String, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(20), pushes.recv())
            .await
            .expect("push not delivered")
            .expect("push stream ended")
    }

    fn get(counter: &AtomicU64) -> u64 {
        datagram::Counters::get(counter)
    }

    fn datagrams_sent(ep: &Endpoint) -> u64 {
        ep.connections()
            .iter()
            .map(|c| c.iroh_connection().stats().frame_tx.datagram)
            .sum()
    }

    /// A full push queue drops what does not fit, and counts it.
    #[test]
    fn a_full_push_queue_counts_drops() {
        let (queue, _rx, counters) = PushQueue::new();
        for _ in 0..PUSH_QUEUE + 3 {
            let _ = queue.push(push("/udp/x", vec![0]));
        }
        assert_eq!(get(&counters.queued), PUSH_QUEUE as u64);
        assert_eq!(get(&counters.dropped), 3);
    }

    /// Pushes of the unreliable channel arrive complete and in order, on one
    /// stream, also when the sender queues them faster than they go out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn push_stream_keeps_the_order() {
        const N: u32 = 3000;
        let (a, b, from, to) = pair().await;
        let off = VpnDatagramMode::Off;
        let (mut net_rx, _, server) =
            serve_one(&b, off, DataChannel::for_tests(DataChannelMode::Off));
        let (tx, _, _, sender) = sender(&a, from, to, off);
        let address = format!("/udp/net/{to}/vpn/n1/raw");
        for i in 0..N {
            let packet = [i.to_be_bytes().to_vec(), vec![7u8; 1400]].concat();
            tx.try_send(push(&address, packet)).unwrap();
        }
        drop(tx);

        let mut pushes = pushes_of(&mut net_rx).await;
        for i in 0..N {
            let (address, data) = next(&mut pushes).await;
            assert_eq!(address, "/public/vpn/n1/raw");
            assert_eq!(data[..4], i.to_be_bytes(), "push {i} out of order");
            assert_eq!(data.len(), 1404);
        }
        sender.await.unwrap();
        // The sender finished the stream once its queue closed.
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        assert!(pushes.recv().await.is_none());
        assert!(net_rx.recv().await.is_none());
        assert_eq!(datagrams_sent(&a), 0);
        a.close().await;
        b.close().await;
    }

    /// A push whose address names another node than the stream is skipped;
    /// the stream goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn push_stream_skips_misaddressed_pushes() {
        let (a, b, from, to) = pair().await;
        let off = VpnDatagramMode::Off;
        let (mut net_rx, _, _) = serve_one(&b, off, DataChannel::for_tests(DataChannelMode::Off));
        let (tx, _, _, _) = sender(&a, from, to, off);
        tx.send(push(&format!("/udp/net/{from}/x"), vec![1]))
            .await
            .unwrap();
        tx.send(push(&format!("/udp/net/{to}/x"), vec![2]))
            .await
            .unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await.1, vec![2]);
        drop(tx);
        a.close().await;
        b.close().await;
    }

    /// Once the receiver has bound a channel, pushes that fit go as
    /// datagrams, complete and in order; a receiver with `recv` answers
    /// binds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn datagrams_keep_the_order() {
        const N: u32 = 3000;
        // In flight at most, well below the sender's queue cap.
        const WINDOW: u32 = 64;
        let (a, b, from, to) = pair().await;
        let data = DataChannel::for_tests(DataChannelMode::Off);
        let (mut net_rx, dg_b, server) = serve_one(&b, VpnDatagramMode::Recv, data);
        let (tx, dg_a, _, sender) = sender(&a, from, to, VpnDatagramMode::On);
        let address = format!("/udp/net/{to}/vpn/n1/raw");
        let packet = |i: u32| {
            push(
                &address,
                [i.to_be_bytes().to_vec(), vec![7u8; 1400]].concat(),
            )
        };

        // The first one goes on the stream, after the bind.
        tx.send(packet(0)).await.unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await.1[..4], 0u32.to_be_bytes());
        // The answer to the bind is in.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut expected = 1;
        for i in 1..N {
            while i - expected >= WINDOW {
                let (address, data) = next(&mut pushes).await;
                assert_eq!(address, "/public/vpn/n1/raw");
                assert_eq!(
                    data[..4],
                    expected.to_be_bytes(),
                    "push {expected} out of order"
                );
                assert_eq!(data.len(), 1404);
                expected += 1;
            }
            tx.send(packet(i)).await.unwrap();
        }
        while expected < N {
            let (_, data) = next(&mut pushes).await;
            assert_eq!(
                data[..4],
                expected.to_be_bytes(),
                "push {expected} out of order"
            );
            expected += 1;
        }
        let c = &dg_a.counters;
        assert_eq!(get(&c.binds_sent), 1);
        assert_eq!(get(&c.sent), u64::from(N - 1));
        assert_eq!(get(&c.stream_unbound), 1);
        assert!(datagrams_sent(&a) >= u64::from(N - 1));
        assert_eq!(get(&dg_b.counters.received), u64::from(N - 1));
        assert_eq!(get(&dg_b.counters.binds_answered), 1);

        // The stream's end unbinds its channels: nothing holds the queue.
        drop(tx);
        sender.await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        assert!(pushes.recv().await.is_none());
        a.close().await;
        b.close().await;
    }

    /// A receiver that does not know binds (older, or `off`): it finishes
    /// the return half and skips the bind; all goes on the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_old_receiver_gets_everything_on_the_stream() {
        const N: u32 = 200;
        let (a, b, from, to) = pair().await;
        let off = DataChannel::for_tests(DataChannelMode::Off);
        let (mut net_rx, dg_b, _) = serve_one(&b, VpnDatagramMode::Off, off);
        let (tx, dg_a, _, _) = sender(&a, from, to, VpnDatagramMode::On);
        let address = format!("/udp/net/{to}/vpn/n1/raw");
        let mut pushes = None;
        for i in 0..N {
            tx.send(push(&address, i.to_be_bytes().to_vec()))
                .await
                .unwrap();
            if i == 0 {
                pushes = Some(pushes_of(&mut net_rx).await);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        let mut pushes = pushes.unwrap();
        for i in 0..N {
            assert_eq!(next(&mut pushes).await.1, i.to_be_bytes());
        }
        let c = &dg_a.counters;
        assert_eq!(get(&c.binds_sent), 1);
        assert_eq!(get(&c.sent), 0);
        assert_eq!(get(&c.stream_no_datagrams), u64::from(N - 1));
        assert_eq!(datagrams_sent(&a), 0);
        assert_eq!(get(&dg_b.counters.binds_answered), 0);
        drop(tx);
        a.close().await;
        b.close().await;
    }

    /// A bind for an address that names another node is refused; the stream
    /// goes on, and other addresses get channels.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_misaddressed_bind_is_refused() {
        let (a, b, from, to) = pair().await;
        let off = DataChannel::for_tests(DataChannelMode::Off);
        let (mut net_rx, dg_b, _) = serve_one(&b, VpnDatagramMode::On, off);
        let (tx, dg_a, _, _) = sender(&a, from, to, VpnDatagramMode::On);
        let (wrong, right) = (format!("/udp/net/{from}/x"), format!("/udp/net/{to}/x"));
        tx.send(push(&wrong, vec![1])).await.unwrap();
        tx.send(push(&right, vec![2])).await.unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await, ("/public/x".to_string(), vec![2]));
        tokio::time::sleep(Duration::from_millis(200)).await;
        for (address, n) in [(&right, 3), (&wrong, 4), (&right, 5)] {
            tx.send(push(address, vec![n])).await.unwrap();
        }
        assert_eq!(next(&mut pushes).await.1, vec![3]);
        assert_eq!(next(&mut pushes).await.1, vec![5]);
        let c = &dg_a.counters;
        assert_eq!(get(&c.binds_sent), 2);
        assert_eq!(get(&c.binds_refused), 1);
        assert_eq!(get(&c.sent), 2);
        assert_eq!(get(&dg_b.counters.binds_answered), 1);
        drop(tx);
        a.close().await;
        b.close().await;
    }

    /// Datagrams on a bound channel from an endpoint that became a data
    /// channel peer are dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn datagrams_from_a_data_peer_are_dropped() {
        use std::time::SystemTime;
        use ya_data_channel::admission::Admission;

        let (a, b, from, to) = pair().await;
        let data = DataChannel::for_tests(DataChannelMode::On);
        let (mut net_rx, dg_b, _) = serve_one(&b, VpnDatagramMode::On, data.clone());
        let (tx, dg_a, _, _) = sender(&a, from, to, VpnDatagramMode::On);
        let address = format!("/udp/net/{to}/vpn/n1/raw");
        tx.send(push(&address, vec![1])).await.unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await.1, vec![1]);
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.send(push(&address, vec![2])).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, vec![2]);
        assert_eq!(get(&dg_a.counters.sent), 1);

        let now = SystemTime::now();
        let admission = Admission {
            kind: Default::default(),
            activity_id: "activity".into(),
            requestor: to_p2p(to),
            provider: to_p2p(from),
            subject: to_p2p(from),
            endpoint: a.endpoint_id(),
            until: now + Duration::from_secs(600),
        };
        data.admissions()
            .admit(admission, now, std::time::Instant::now())
            .unwrap();
        tx.send(push(&address, vec![3])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(get(&dg_a.counters.sent), 2);
        assert_eq!(get(&dg_b.counters.dropped_data_peer), 1);
        assert!(pushes.try_recv().is_err());
        drop(tx);
        a.close().await;
        b.close().await;
    }

    /// A push larger than the datagram limit goes on the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_that_does_not_fit_uses_the_stream() {
        let (a, b, from, to) = pair().await;
        let off = DataChannel::for_tests(DataChannelMode::Off);
        let (mut net_rx, _, _) = serve_one(&b, VpnDatagramMode::On, off);
        let (tx, dg_a, _, _) = sender(&a, from, to, VpnDatagramMode::On);
        let address = format!("/udp/net/{to}/vpn/n1/raw");
        tx.send(push(&address, vec![1])).await.unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await.1, vec![1]);
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Not IP: whatever its size, never an ICMP error.
        tx.send(push(&address, vec![2; 1500])).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, vec![2; 1500]);
        tx.send(push(&address, vec![3; 100])).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, vec![3; 100]);
        let c = &dg_a.counters;
        assert_eq!(get(&c.stream_too_big), 1);
        assert_eq!(get(&c.sent), 1);
        assert_eq!(get(&c.icmp), 0);
        drop(tx);
        a.close().await;
        b.close().await;
    }

    /// The GSB addresses of the frames a push stream carries.
    async fn addresses_on_the_wire(mode: VpnDatagramMode) -> Vec<String> {
        let (a, b, from, to) = pair().await;
        let b2 = b.clone();
        let server = tokio::spawn(async move {
            let incoming = b2.accept().await.unwrap();
            // Keeps the return half open and answers nothing.
            let (_send, mut recv) = incoming.into_streams();
            assert_eq!(read_prefix(&mut recv).await.unwrap(), Some(PUSH_PREAMBLE));
            let mut addresses = Vec::new();
            while let Ok(Some(frame)) = read_frame(&mut recv).await {
                match codec::decode_message(&frame) {
                    Ok(Some(GsbMessage::CallRequest(r))) => addresses.push(r.address),
                    _ => panic!("not a push"),
                }
            }
            addresses
        });
        let (tx, _, _, sender) = sender(&a, from, to, mode);
        for n in 0..3 {
            tx.send(push(&format!("/udp/net/{to}/vpn/n1/raw"), vec![n]))
                .await
                .unwrap();
        }
        drop(tx);
        sender.await.unwrap();
        let addresses = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .unwrap()
            .unwrap();
        a.close().await;
        b.close().await;
        addresses
    }

    /// With `off` and `recv` a sender never binds; with `on` it binds once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_on_sends_binds() {
        for (mode, binds) in [
            (VpnDatagramMode::Off, 0),
            (VpnDatagramMode::Recv, 0),
            (VpnDatagramMode::On, 1),
        ] {
            let addresses = addresses_on_the_wire(mode).await;
            let n = addresses
                .iter()
                .filter(|a| *a == datagram::BIND_ADDRESS)
                .count();
            assert_eq!(n, binds, "{mode:?}: {addresses:?}");
            assert_eq!(addresses.len(), 3 + binds, "{mode:?}: {addresses:?}");
            let pushes = addresses
                .iter()
                .filter(|a| a.ends_with("/vpn/n1/raw"))
                .count();
            assert_eq!(pushes, 3, "{mode:?}: {addresses:?}");
        }
    }

    /// An Ethernet frame with an IPv4 packet of `len - 14` bytes, DF set,
    /// from a VM (192.0.2.2) to the requestor (192.0.2.1).
    fn df_frame(len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[..6].copy_from_slice(&[0xa0, 0x13, 0xc0, 0, 2, 1]);
        f[6..12].copy_from_slice(&[0x90, 0x13, 0xc0, 0, 2, 2]);
        f[12..14].copy_from_slice(&[0x08, 0x00]);
        let ip = &mut f[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((len - 14) as u16).to_be_bytes());
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[192, 0, 2, 2]);
        ip[16..20].copy_from_slice(&[192, 0, 2, 1]);
        f
    }

    /// A 1500-byte DF frame from an ExeUnit gets exactly one ICMP
    /// "fragmentation needed" with MTU L - 14 = 1397 once the limit is
    /// settled, and goes on the stream before. A frame of the node's own
    /// stack, which ignores ICMP, always goes on the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_df_frame_too_big_gets_an_icmp_error() {
        let (a, b, from, to) = pair().await;
        let off = DataChannel::for_tests(DataChannelMode::Off);
        let (mut net_rx, _, _) = serve_one(&b, VpnDatagramMode::On, off);
        let (tx, dg_a, (_icmp_tx, mut icmp_rx), _) = sender(&a, from, to, VpnDatagramMode::On);
        let vm = format!("/udp/net/{to}/vpn/dgram-test-exe-unit/raw");
        tx.send(push(&vm, vec![1])).await.unwrap();
        let mut pushes = pushes_of(&mut net_rx).await;
        assert_eq!(next(&mut pushes).await.1, vec![1]);
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Bound, but the stream is younger than the settling time.
        let frame = df_frame(1500);
        tx.send(push(&vm, frame.clone())).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, frame);

        tokio::time::sleep(super::super::router::SETTLE).await;
        tx.send(push(&vm, frame.clone())).await.unwrap();
        let icmp = tokio::time::timeout(Duration::from_secs(10), icmp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let Incoming::Push {
            caller,
            address,
            data,
        } = icmp
        else {
            panic!("not a push");
        };
        assert_eq!(caller, to);
        assert_eq!(address, "/public/vpn/dgram-test-exe-unit/raw");
        assert_eq!(data[12..14], [0x08, 0x00]);
        assert_eq!(data[14 + 9], 1);
        assert_eq!(data[34..36], [3, 4]);
        assert_eq!(u16::from_be_bytes([data[40], data[41]]), 1397);
        assert_eq!(data[..6], frame[6..12]);

        // The own stack's network: the stream, no ICMP.
        let _stack = crate::vpn::local_stack("dgram-test-own-stack");
        let own = format!("/udp/net/{to}/vpn/dgram-test-own-stack/raw");
        tx.send(push(&own, vec![2])).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, vec![2]);
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.send(push(&own, frame.clone())).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, frame);

        // Nothing else came: the dropped frame did not reach the receiver.
        tx.send(push(&vm, vec![3])).await.unwrap();
        assert_eq!(next(&mut pushes).await.1, vec![3]);
        assert!(icmp_rx.try_recv().is_err());
        let c = &dg_a.counters;
        assert_eq!(get(&c.icmp), 1);
        assert_eq!(get(&c.stream_too_big), 2);
        drop(tx);
        a.close().await;
        b.close().await;
    }
}
