//! The requestor's end of ExeUnit endpoints (`ya_data_channel::exeunit`).
//!
//! * The activity service admits an ExeUnit's endpoint after `Create`
//!   (`AdmitDataPeer` with `dial`). A [`Link`] per activity then keeps a
//!   connection to it: only [`keep_connected`] dials, and redials with
//!   backoff while the admission lives.
//! * [`call`] sends the allowlisted calls of that activity on the link's
//!   connection, the one whose endpoint and instance were vouched for,
//!   when the path rule holds ([`path_allows`]). Without a usable
//!   connection the call goes to the provider's yagna at once.
//! * A call falls back to the provider's yagna only when the ExeUnit cannot
//!   have dispatched it ([`exchange`]); after that an error goes to the
//!   caller, so `Exec` never runs twice.
//! * `RevokeDataPeers` (on destroy) drops the link and closes the
//!   connection.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};

use golem_p2p::iroh::endpoint::{ReadError, ReadExactError, VarInt, WriteError};
use golem_p2p::iroh::EndpointId;
use golem_p2p::wire::codes;
use golem_p2p::{Connection, Endpoint, PathKind, RecvStream, SendStream};
use ya_core_model::NodeId;
use ya_data_channel::admission::{AdmissionKind, Admissions};
use ya_data_channel::exeunit::{CallAddress, MAX_REQUEST_FRAME};
use ya_data_channel::gsb as codec;
use ya_data_channel::proto::codes as dc_codes;
use ya_sb_proto::codec::GsbMessage;
use ya_service_bus::Error;

use super::service::to_p2p;
use super::transport::{self, Reply, MAX_MESSAGE_SIZE};

/// Redials of a link wait 1, 2, 4 … s, at most this long.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// One dial, discovery lookup included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// The activity of `address` if it is an allowlisted call to `to`'s
/// ExeUnit; such calls may go to the ExeUnit's endpoint.
pub(super) fn call_activity(address: &str, to: NodeId) -> Option<String> {
    CallAddress::parse(address)
        .filter(|a| a.provider == to_p2p(to))
        .map(|a| a.activity_id.to_string())
}

/// D9: the ExeUnit's connection is used only if it is direct, or if the
/// provider's is relayed too. A relayed ExeUnit path next to a direct
/// provider path would add a relay hop instead of removing yagna hops.
pub(super) fn path_allows(exeunit: PathKind, provider: Option<PathKind>) -> bool {
    exeunit == PathKind::Direct || provider == Some(PathKind::Relay)
}

/// The best path of our live connections to `node`, if there is one.
fn path_to(ep: &Endpoint, node: golem_p2p::NodeId) -> Option<PathKind> {
    ep.connections()
        .iter()
        .filter(|c| !c.is_closed() && c.peer().contains(&node))
        .map(Connection::path)
        .min_by_key(|p| match p {
            PathKind::Direct => 0,
            PathKind::Relay => 1,
            PathKind::Unknown => 2,
        })
}

/// An admitted ExeUnit endpoint we keep a connection to.
pub(super) struct Link {
    pub(super) activity_id: String,
    pub(super) requestor: NodeId,
    pub(super) provider: NodeId,
    /// `E`, the endpoint's only identity.
    pub(super) subject: golem_p2p::NodeId,
    pub(super) endpoint: EndpointId,
    pub(super) instance: [u8; 16],
    conn: Mutex<Option<Connection>>,
    stop: watch::Sender<bool>,
}

impl Link {
    pub(super) fn new(
        activity_id: String,
        requestor: NodeId,
        provider: NodeId,
        subject: golem_p2p::NodeId,
        endpoint: EndpointId,
        instance: [u8; 16],
    ) -> Arc<Self> {
        Arc::new(Link {
            activity_id,
            requestor,
            provider,
            subject,
            endpoint,
            instance,
            conn: Mutex::new(None),
            stop: watch::channel(false).0,
        })
    }

    fn conn(&self) -> Option<Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_conn(&self, conn: Option<Connection>) {
        *self.conn.lock().unwrap_or_else(|e| e.into_inner()) = conn;
    }

    /// Whether `conn` is to the vouched endpoint and instance.
    fn is_vouched(&self, conn: &Connection) -> bool {
        conn.remote_endpoint_id() == self.endpoint && conn.peer().instance_id() == self.instance
    }

    /// Stops the link's dialing and closes its connection.
    fn stop(&self) {
        self.stop.send_replace(true);
        if let Some(conn) = self.conn.lock().unwrap_or_else(|e| e.into_inner()).take() {
            conn.close();
        }
    }

    async fn stopped(&self) {
        let mut rx = self.stop.subscribe();
        let _ = rx.wait_for(|stopped| *stopped).await;
    }

    fn is_stopped(&self) -> bool {
        *self.stop.borrow()
    }
}

/// Calls of ExeUnit endpoints so far, for logs and tests.
#[derive(Default, Debug)]
pub(super) struct CallCounters {
    pub(super) direct: AtomicU64,
    pub(super) fallback: AtomicU64,
    pub(super) failed: AtomicU64,
    pub(super) old_path: AtomicU64,
}

impl std::fmt::Display for CallCounters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        write!(
            f,
            "direct {}, fallback {}, failed {}, old path {}",
            n(&self.direct),
            n(&self.fallback),
            n(&self.failed),
            n(&self.old_path)
        )
    }
}

/// The links, by activity. Shared by the net thread and the p2p runtime.
#[derive(Default)]
pub(super) struct Links {
    links: Mutex<HashMap<String, Arc<Link>>>,
    pub(super) counters: CallCounters,
}

impl Links {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Link>>> {
        self.links.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds a link; one of the same activity before it is stopped.
    pub(super) fn insert(&self, link: Arc<Link>) {
        if let Some(old) = self.lock().insert(link.activity_id.clone(), link) {
            old.stop();
        }
    }

    pub(super) fn get(&self, activity_id: &str) -> Option<Arc<Link>> {
        self.lock().get(activity_id).cloned()
    }

    /// Stops and drops the link of an activity.
    pub(super) fn revoke(&self, activity_id: &str) -> bool {
        let link = self.lock().remove(activity_id);
        link.map(|link| link.stop()).is_some()
    }

    /// Stops and drops the links of endpoints whose admission ended.
    pub(super) fn remove_endpoints(&self, eps: &[EndpointId]) {
        self.lock().retain(|_, link| {
            let keep = !eps.contains(&link.endpoint);
            if !keep {
                link.stop();
            }
            keep
        });
    }

    fn remove_link(&self, link: &Arc<Link>) {
        let mut links = self.lock();
        if links
            .get(&link.activity_id)
            .is_some_and(|l| Arc::ptr_eq(l, link))
        {
            links.remove(&link.activity_id);
        }
    }

    /// The connection a call of `activity_id` from `from` to `to` goes on,
    /// if there is one it may use now.
    fn usable(
        &self,
        ep: &Endpoint,
        admissions: &Admissions,
        activity_id: &str,
        from: NodeId,
        to: NodeId,
    ) -> Option<(Connection, golem_p2p::NodeId)> {
        let link = self.get(activity_id)?;
        if link.requestor != from || link.provider != to {
            return None;
        }
        // The connection first: a lookup marks the admission as seen.
        let conn = link
            .conn()
            .filter(|c| !c.is_closed() && link.is_vouched(c))?;
        match admissions.get(&link.endpoint, Instant::now()) {
            Some(a) if a.admission.kind == AdmissionKind::ExeUnit => {}
            _ => return None,
        }
        let exeunit = conn.path();
        if !path_allows(exeunit, path_to(ep, to_p2p(to))) {
            log::trace!(
                "Net: ExeUnit of {activity_id} not used, its path is {exeunit:?} and the provider's is not relayed"
            );
            return None;
        }
        Some((conn, link.subject))
    }
}

/// Keeps a connection to the link's endpoint while its admission lives:
/// dials, and after a failure or a close redials after 1, 2, 4 … 60 s.
/// The only place that dials an ExeUnit endpoint.
pub(super) async fn keep_connected(
    ep: Endpoint,
    admissions: Arc<Admissions>,
    links: Arc<Links>,
    link: Arc<Link>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        // Not `get`, which would keep an admission without a connection
        // from going idle.
        if link.is_stopped() || !admissions.is_data_peer(&link.endpoint) {
            break;
        }
        let dial = tokio::time::timeout(CONNECT_TIMEOUT, ep.connect(link.subject));
        let dialed = tokio::select! {
            _ = link.stopped() => break,
            dialed = dial => dialed,
        };
        match dialed {
            Ok(Ok(conn)) if link.is_vouched(&conn) => {
                log::info!(
                    "Net: connected to the ExeUnit of activity {} ({:?} path)",
                    link.activity_id,
                    conn.path()
                );
                link.set_conn(Some(conn.clone()));
                backoff = Duration::from_secs(1);
                tokio::select! {
                    _ = link.stopped() => {
                        conn.close();
                        break;
                    }
                    _ = conn.closed() => {}
                }
                link.set_conn(None);
                log::info!(
                    "Net: connection to the ExeUnit of activity {} closed",
                    link.activity_id
                );
            }
            Ok(Ok(conn)) => {
                // `E` is throwaway: another endpoint or instance with it is
                // not what the provider vouched for.
                log::warn!(
                    "Net: ExeUnit of activity {} answered from an endpoint not vouched for",
                    link.activity_id
                );
                conn.close();
            }
            Ok(Err(e)) => log::debug!(
                "Net: dialing the ExeUnit of activity {} failed: {e}",
                link.activity_id
            ),
            Err(_) => log::debug!(
                "Net: dialing the ExeUnit of activity {} timed out",
                link.activity_id
            ),
        }
        tokio::select! {
            _ = link.stopped() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
    link.set_conn(None);
    links.remove_link(&link);
    log::info!(
        "Net: no longer dialing the ExeUnit of activity {}; calls of all ExeUnit endpoints so far: {}",
        link.activity_id,
        links.counters
    );
}

/// Whether `request` (a frame with its length prefix) is above what an
/// ExeUnit endpoint reads.
pub(super) fn too_large(request: &[u8]) -> bool {
    request.len().saturating_sub(4) > MAX_REQUEST_FRAME
}

/// A call of an ExeUnit endpoint's activity: on its connection if there is
/// one to use, else, or if the ExeUnit cannot have dispatched it, on the
/// provider's yagna with the same request buffer.
#[allow(clippy::too_many_arguments)]
pub(super) async fn call(
    ep: Endpoint,
    admissions: Arc<Admissions>,
    links: Arc<Links>,
    activity_id: String,
    from: NodeId,
    to: NodeId,
    request: Vec<u8>,
    replies: mpsc::Sender<Reply>,
) {
    let old_path = {
        let ep = ep.clone();
        move |request, replies| transport::call(ep, from, to, request, Some(replies))
    };
    // A request the ExeUnit would refuse unread is not sent there at all.
    let usable = (!too_large(&request))
        .then(|| links.usable(&ep, &admissions, &activity_id, from, to))
        .flatten();
    let Some((conn, subject)) = usable else {
        links.counters.old_path.fetch_add(1, Ordering::Relaxed);
        return old_path(request, replies).await;
    };
    let open = async move {
        conn.open_bi(to_p2p(from), subject)
            .await
            .map(|(send, recv)| QuicCall {
                send,
                recv,
                done: false,
            })
            .map_err(|e| e.to_string())
    };
    let path = call_via(open, request, replies, old_path).await;
    let counter = match path {
        Path::Direct => &links.counters.direct,
        Path::Fallback(why) => {
            log::debug!("Net: call of activity {activity_id} sent to the provider: {why}");
            &links.counters.fallback
        }
        Path::Failed => &links.counters.failed,
        Path::Abandoned => return,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Where a call went.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Path {
    Direct,
    /// The ExeUnit cannot have dispatched it; sent to the provider.
    Fallback(String),
    /// Failed after the request was written; the caller got the error.
    Failed,
    /// The caller went away.
    Abandoned,
}

/// Why a direct call ended without its last reply.
#[derive(Debug)]
pub(super) enum Direct {
    /// The request cannot have reached the ExeUnit: send it to the
    /// provider.
    NotSent(String),
    /// It may have: the error goes to the caller.
    Failed(Error),
}

/// An error of a call stream, with the peer's code if it reset or stopped
/// the stream.
#[derive(Debug)]
pub(super) enum StreamError {
    Reset(VarInt),
    Other(String),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::Reset(code) => write!(f, "stream reset with code {code}"),
            StreamError::Other(e) => f.write_str(e),
        }
    }
}

/// A call stream on the ExeUnit's connection (a fake one in tests).
pub(super) trait CallStream {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), StreamError>;
    fn finish(&mut self) -> Result<(), StreamError>;
    /// One GSB frame, prefix included; `None` if the stream ended cleanly.
    async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, StreamError>;
    /// The call is over: closing the stream must not reset it.
    fn done(&mut self);
}

/// Runs a direct call and falls back to `old_path` where D8 allows.
pub(super) async fn call_via<S, O, P, F>(
    open: O,
    request: Vec<u8>,
    replies: mpsc::Sender<Reply>,
    old_path: P,
) -> Path
where
    S: CallStream,
    O: Future<Output = Result<S, String>>,
    P: FnOnce(Vec<u8>, mpsc::Sender<Reply>) -> F,
    F: Future<Output = ()>,
{
    let result = tokio::select! {
        // The caller gave up: dropping the stream resets it.
        _ = replies.closed() => return Path::Abandoned,
        result = exchange(open, &request, &replies) => result,
    };
    match result {
        Ok(()) => Path::Direct,
        Err(Direct::NotSent(why)) => {
            old_path(request, replies).await;
            Path::Fallback(why)
        }
        Err(Direct::Failed(e)) => {
            let _ = replies.send(Err(e)).await;
            Path::Failed
        }
    }
}

fn reply_error(e: impl std::fmt::Display) -> Error {
    Error::GsbFailure(format!("Net: error receiving reply from the ExeUnit: {e}"))
}

/// After the whole request was handed to QUIC, only a refusal before any
/// reply says the ExeUnit did not dispatch it (`ya_data_channel::exeunit`).
fn after_write(e: StreamError, replied: bool) -> Direct {
    match e {
        StreamError::Reset(code)
            if !replied && (code == dc_codes::NOT_ADMITTED || code == dc_codes::BUSY) =>
        {
            Direct::NotSent(format!("refused by the ExeUnit (code {code})"))
        }
        e => Direct::Failed(reply_error(e)),
    }
}

/// Sends `request` on a stream from `open` and passes the replies on.
pub(super) async fn exchange<S, O>(
    open: O,
    request: &[u8],
    replies: &mpsc::Sender<Reply>,
) -> Result<(), Direct>
where
    S: CallStream,
    O: Future<Output = Result<S, String>>,
{
    let mut stream = open
        .await
        .map_err(|e| Direct::NotSent(format!("opening a stream: {e}")))?;
    // Not all of it was taken: the ExeUnit cannot have a whole frame.
    stream
        .write_all(request)
        .await
        .map_err(|e| Direct::NotSent(format!("sending the request: {e}")))?;
    stream.finish().map_err(|e| after_write(e, false))?;
    let mut replied = false;
    loop {
        let reply = match stream.read_frame().await {
            Ok(Some(frame)) => match codec::decode_message(&frame) {
                Ok(Some(GsbMessage::CallReply(reply))) => reply,
                Ok(_) => return Err(Direct::Failed(reply_error("unexpected message"))),
                Err(e) => return Err(Direct::Failed(reply_error(e))),
            },
            Ok(None) => return Err(Direct::Failed(reply_error("stream ended before the reply"))),
            Err(e) => return Err(after_write(e, replied)),
        };
        replied = true;
        let (item, last) = codec::reply_item(reply);
        if last {
            stream.done();
        }
        if replies.send(item).await.is_err() || last {
            return Ok(());
        }
    }
}

/// The two halves of a call stream on the ExeUnit's connection. Dropped
/// before the last reply, it resets the stream, as `transport::call` does.
struct QuicCall {
    send: SendStream,
    recv: RecvStream,
    done: bool,
}

impl Drop for QuicCall {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.send.reset(codes::CANCELLED);
            let _ = self.recv.stop(codes::CANCELLED);
        }
    }
}

fn read_error(e: ReadError) -> StreamError {
    match e {
        ReadError::Reset(code) => StreamError::Reset(code),
        e => StreamError::Other(e.to_string()),
    }
}

impl CallStream for QuicCall {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), StreamError> {
        self.send.write_all(buf).await.map_err(|e| match e {
            WriteError::Stopped(code) => StreamError::Reset(code),
            e => StreamError::Other(e.to_string()),
        })
    }

    fn finish(&mut self) -> Result<(), StreamError> {
        self.send
            .finish()
            .map_err(|e| StreamError::Other(e.to_string()))
    }

    async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
        let mut header = [0u8; 4];
        match self.recv.read_exact(&mut header).await {
            Ok(()) => {}
            Err(ReadExactError::FinishedEarly(0)) => return Ok(None),
            Err(ReadExactError::FinishedEarly(_)) => {
                return Err(StreamError::Other("stream ended in a frame".into()))
            }
            Err(ReadExactError::ReadError(e)) => return Err(read_error(e)),
        }
        let len = u32::from_be_bytes(header) as usize;
        if len > MAX_MESSAGE_SIZE {
            return Err(StreamError::Other(format!("reply of {len} B")));
        }
        let total = 4 + len;
        let mut frame = Vec::with_capacity(total.min(64 * 1024));
        frame.extend_from_slice(&header);
        while frame.len() < total {
            match self.recv.read_chunk(total - frame.len()).await {
                Ok(Some(chunk)) => frame.extend_from_slice(&chunk),
                Ok(None) => return Err(StreamError::Other("stream ended in a frame".into())),
                Err(e) => return Err(read_error(e)),
            }
        }
        Ok(Some(frame))
    }

    fn done(&mut self) {
        self.done = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;
    use ya_service_bus::ResponseChunk;

    #[test]
    fn calls_of_exeunits() {
        let p: NodeId = "0x95369fc6fd02afeca110b9c32a21fb8ad899ee0a"
            .parse()
            .unwrap();
        let other: NodeId = "0x1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        for m in ["Exec", "GetRunningCommand"] {
            assert_eq!(
                call_activity(&format!("/net/{p}/exeunit/a1/{m}"), p).as_deref(),
                Some("a1")
            );
        }
        for m in ["GetExecBatchResults", "StreamExecBatchResults"] {
            assert_eq!(
                call_activity(&format!("/transfer/net/{p}/exeunit/a1/{m}"), p).as_deref(),
                Some("a1")
            );
        }
        for address in [
            // Calls that keep the provider's yagna.
            format!("/net/{p}/exeunit/a1/GetState"),
            format!("/net/{p}/exeunit/a1/GsbHttpCallMessage"),
            format!("/net/{p}/exeunit/a1/CallEncryptedService"),
            format!("/net/{p}/activity/CreateActivity"),
            format!("/udp/net/{p}/exeunit/a1/Exec"),
            // Another node in the address than the one called.
            format!("/net/{other}/exeunit/a1/Exec"),
        ] {
            assert_eq!(call_activity(&address, p), None, "{address}");
        }
    }

    /// The ExeUnit decodes with `ya_data_channel::gsb` what the transport
    /// encodes with the hybrid codec, and the reverse.
    #[test]
    fn codecs_agree() {
        use crate::hybrid::codec as hybrid;
        let request = |no_reply| {
            let a = hybrid::encode_request(
                NodeId::from([1u8; 20]),
                "/net/x/exeunit/a/Exec".into(),
                "7".into(),
                vec![1, 2, 3],
                no_reply,
            )
            .unwrap();
            let b = codec::encode_request(
                NodeId::from([1u8; 20]),
                "/net/x/exeunit/a/Exec".into(),
                "7".into(),
                vec![1, 2, 3],
                no_reply,
            )
            .unwrap();
            (a, b)
        };
        for no_reply in [false, true] {
            let (a, b) = request(no_reply);
            assert_eq!(a, b);
        }
        let replies = [
            (
                hybrid::reply_ok("7", ResponseChunk::Part(vec![1])),
                codec::reply_ok("7", ResponseChunk::Part(vec![1])),
            ),
            (
                hybrid::reply_ok("7", ResponseChunk::Full(vec![2])),
                codec::reply_ok("7", ResponseChunk::Full(vec![2])),
            ),
            (hybrid::reply_err("7", "no"), codec::reply_err("7", "no")),
            (hybrid::reply_eos("7"), codec::reply_eos("7")),
        ];
        for (a, b) in replies {
            let (a, b) = (
                hybrid::encode_message(a).unwrap(),
                codec::encode_message(b).unwrap(),
            );
            assert_eq!(a, b);
            assert!(matches!(
                (hybrid::decode_message(&b), codec::decode_message(&a)),
                (
                    Ok(Some(GsbMessage::CallReply(_))),
                    Ok(Some(GsbMessage::CallReply(_)))
                )
            ));
        }
    }

    #[test]
    fn requests_above_the_endpoint_limit() {
        let frame = |len: usize| vec![0u8; 4 + len];
        assert!(!too_large(&frame(0)));
        assert!(!too_large(&frame(MAX_REQUEST_FRAME)));
        assert!(too_large(&frame(MAX_REQUEST_FRAME + 1)));
        assert!(!too_large(&[]));
    }

    #[test]
    fn path_rule() {
        use PathKind::*;
        for provider in [None, Some(Direct), Some(Relay), Some(Unknown)] {
            assert!(path_allows(Direct, provider));
        }
        assert!(path_allows(Relay, Some(Relay)));
        assert!(path_allows(Unknown, Some(Relay)));
        for exeunit in [Relay, Unknown] {
            for provider in [None, Some(Direct), Some(Unknown)] {
                assert!(
                    !path_allows(exeunit, provider),
                    "{:?} {:?}",
                    exeunit,
                    provider
                );
            }
        }
    }

    /// What a read of the fake stream gives.
    type Read = Result<Option<Vec<u8>>, fn() -> StreamError>;

    /// What the fake ExeUnit does with a stream.
    #[derive(Clone)]
    enum Script {
        /// Writing fails with this error; nothing reaches the ExeUnit.
        WriteFails(fn() -> StreamError),
        /// The ExeUnit resets the stream before dispatching: reading fails.
        Refuses(fn() -> StreamError),
        /// The ExeUnit dispatches, then the stream gives these.
        Dispatched(Vec<Read>),
        /// `finish` fails after the request was taken.
        FinishFails,
    }

    #[derive(Default)]
    struct World {
        exeunit: AtomicUsize,
        provider: AtomicUsize,
    }

    struct Fake {
        script: Script,
        reads: VecDeque<Read>,
        world: Arc<World>,
    }

    impl CallStream for Fake {
        async fn write_all(&mut self, _: &[u8]) -> Result<(), StreamError> {
            match &self.script {
                Script::WriteFails(e) => Err(e()),
                Script::Refuses(e) => {
                    self.reads.push_back(Err(*e));
                    Ok(())
                }
                Script::Dispatched(reads) => {
                    self.world.exeunit.fetch_add(1, Ordering::SeqCst);
                    self.reads.extend(reads.iter().cloned());
                    Ok(())
                }
                Script::FinishFails => {
                    self.world.exeunit.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
        }

        fn finish(&mut self) -> Result<(), StreamError> {
            match self.script {
                Script::FinishFails => Err(StreamError::Other("closed stream".into())),
                _ => Ok(()),
            }
        }

        async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
            match self.reads.pop_front() {
                Some(Ok(frame)) => Ok(frame),
                Some(Err(e)) => Err(e()),
                None => futures::future::pending().await,
            }
        }

        fn done(&mut self) {}
    }

    fn frame(msg: GsbMessage) -> Read {
        Ok(Some(codec::encode_message(msg).unwrap()))
    }

    fn lost() -> StreamError {
        StreamError::Other("connection lost".into())
    }

    /// Runs one call: `open` is `None` when opening fails. Returns where it
    /// went and what the caller got.
    async fn run(world: &Arc<World>, script: Option<Script>) -> (Path, Vec<Reply>) {
        let w = world.clone();
        let open = async move {
            match script {
                Some(script) => Ok(Fake {
                    script,
                    reads: VecDeque::new(),
                    world: w,
                }),
                None => Err("no connection".to_string()),
            }
        };
        let w = world.clone();
        let old_path = move |request: Vec<u8>, replies: mpsc::Sender<Reply>| async move {
            assert_eq!(request, b"request");
            w.provider.fetch_add(1, Ordering::SeqCst);
            let _ = replies.send(Ok(ResponseChunk::Full(b"old".to_vec()))).await;
        };
        let (tx, mut rx) = mpsc::channel(16);
        let path = call_via(open, b"request".to_vec(), tx, old_path).await;
        let mut got = Vec::new();
        while let Ok(item) = rx.try_recv() {
            got.push(item);
        }
        (path, got)
    }

    fn show(got: &[Reply]) -> Vec<String> {
        got.iter()
            .map(|r| match r {
                Ok(ResponseChunk::Part(d)) => format!("part {d:?}"),
                Ok(ResponseChunk::Full(d)) => format!("full {d:?}"),
                Err(e) => format!("error {e}"),
            })
            .collect()
    }

    fn is_old(got: &[Reply]) -> bool {
        matches!(got, [Ok(ResponseChunk::Full(d))] if d == b"old")
    }

    /// Section 3.6 of the design: a call goes to the provider only when the
    /// ExeUnit cannot have dispatched it, and runs at most once.
    #[tokio::test]
    async fn fallback_decision_table() {
        let full = |d: &[u8]| frame(codec::reply_ok("1", ResponseChunk::Full(d.to_vec())));
        let part = |d: &[u8]| frame(codec::reply_ok("1", ResponseChunk::Part(d.to_vec())));
        let not_admitted: fn() -> StreamError = || StreamError::Reset(dc_codes::NOT_ADMITTED);
        let busy: fn() -> StreamError = || StreamError::Reset(dc_codes::BUSY);
        let timed_out: fn() -> StreamError = || StreamError::Reset(codes::TIMED_OUT);

        // (case, script, falls back)
        let cases: Vec<(&str, Option<Script>, bool)> = vec![
            ("no stream", None, true),
            ("write failed", Some(Script::WriteFails(lost)), true),
            (
                "write stopped",
                Some(Script::WriteFails(not_admitted)),
                true,
            ),
            (
                "refused NOT_ADMITTED",
                Some(Script::Refuses(not_admitted)),
                true,
            ),
            ("refused BUSY", Some(Script::Refuses(busy)), true),
            ("reset otherwise", Some(Script::Refuses(timed_out)), false),
            ("finish failed", Some(Script::FinishFails), false),
            (
                "lost after dispatch",
                Some(Script::Dispatched(vec![Err(lost)])),
                false,
            ),
            (
                "timed out after dispatch",
                Some(Script::Dispatched(vec![Err(timed_out)])),
                false,
            ),
            (
                "ended without reply",
                Some(Script::Dispatched(vec![Ok(None)])),
                false,
            ),
            (
                "refusal code after a reply",
                Some(Script::Dispatched(vec![part(b"1"), Err(busy)])),
                false,
            ),
            (
                "answered",
                Some(Script::Dispatched(vec![part(b"1"), full(b"2")])),
                false,
            ),
        ];
        for (case, script, falls_back) in cases {
            let world = Arc::new(World::default());
            let (path, got) = run(&world, script).await;
            let (e, p) = (
                world.exeunit.load(Ordering::SeqCst),
                world.provider.load(Ordering::SeqCst),
            );
            assert!(e + p <= 1, "{}: ran {} + {} times", case, e, p);
            if falls_back {
                assert!(matches!(path, Path::Fallback(_)), "{}: {:?}", case, path);
                assert_eq!((e, p), (0, 1), "{case}");
                assert!(is_old(&got), "{}: {:?}", case, show(&got));
                continue;
            }
            assert_eq!(p, 0, "{case}: sent to the provider");
            match case {
                "answered" => {
                    assert_eq!(path, Path::Direct);
                    assert!(matches!(&got[..], [
                        Ok(ResponseChunk::Part(a)),
                        Ok(ResponseChunk::Full(b)),
                    ] if a == b"1" && b == b"2"));
                }
                _ => {
                    assert_eq!(path, Path::Failed, "{case}");
                    assert!(
                        matches!(got.last(), Some(Err(Error::GsbFailure(_)))),
                        "{}: {:?}",
                        case,
                        show(&got)
                    );
                }
            }
        }
    }

    /// A caller that goes away ends the direct call without a fallback.
    #[tokio::test]
    async fn abandoned_call() {
        let world = Arc::new(World::default());
        let w = world.clone();
        let open = async move {
            Ok(Fake {
                script: Script::Dispatched(vec![]),
                reads: VecDeque::new(),
                world: w,
            })
        };
        let (tx, rx) = mpsc::channel(1);
        let w = world.clone();
        let old_path = move |_: Vec<u8>, _: mpsc::Sender<Reply>| async move {
            w.provider.fetch_add(1, Ordering::SeqCst);
        };
        let call = call_via(open, b"request".to_vec(), tx, old_path);
        let leave = async {
            tokio::task::yield_now().await;
            drop(rx);
        };
        let (path, ()) = tokio::join!(call, leave);
        assert_eq!(path, Path::Abandoned);
        assert_eq!(world.exeunit.load(Ordering::SeqCst), 1);
        assert_eq!(world.provider.load(Ordering::SeqCst), 0);
    }
}
