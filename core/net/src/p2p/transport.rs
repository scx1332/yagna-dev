//! The p2p-runtime side of the backend: golem-p2p streams carrying GSB
//! frames. Everything here runs in tasks on the p2p runtime and talks to the
//! net thread only through channels (see the module docs of `p2p`).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use golem_p2p::iroh::endpoint::ReadExactError;
use golem_p2p::wire::codes;
use golem_p2p::{Endpoint, IncomingStream, RecvStream, SendStream};
use ya_core_model::NodeId;
use ya_sb_proto::codec::GsbMessage;
use ya_sb_proto::CallReplyCode;
use ya_service_bus::{Error, ResponseChunk};

use super::data::{self, DataChannel, Route};
use super::service::{from_p2p, to_p2p};
use crate::hybrid::codec;

/// Largest GSB frame accepted on a stream (request or one reply chunk). The
/// largest regular message, a gftp chunk, is at most 4 MiB.
pub(super) const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// How long a finished reply stream is kept, at most, until the peer has
/// read it (as `golem_p2p::IncomingStream::respond` does).
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// One reply chunk of a GSB call, or the call's error.
pub(super) type Reply = Result<ResponseChunk, Error>;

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
) {
    while let Some(incoming) = ep.accept().await {
        tokio::spawn(serve_stream(
            incoming,
            to_net.clone(),
            data.clone(),
            ep.clone(),
        ));
    }
    log::debug!("p2p endpoint closed, accept loop stopped");
}

async fn serve_stream(
    incoming: IncomingStream,
    to_net: mpsc::Sender<Incoming>,
    data: Arc<DataChannel>,
    ep: Endpoint,
) {
    // Verified by golem-p2p against the peer's signed record and the
    // authenticated connection; the caller field of the message is not used.
    let caller = from_p2p(incoming.from());
    let to = from_p2p(incoming.to());
    let conn = data
        .enabled()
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
            match data::route(data.enabled(), &prefix, is_data_peer) {
                Route::Gsb => read_frame_after(prefix, &mut recv).await.map(Some),
                Route::Data => {
                    if let Some((conn, peer)) = conn {
                        data::serve(data, ep, conn, peer, send, recv).await;
                    }
                    return;
                }
                Route::Reset(code) => {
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

async fn serve_call(
    request: ya_sb_proto::CallRequest,
    caller: NodeId,
    to: NodeId,
    mut send: SendStream,
    to_net: mpsc::Sender<Incoming>,
) {
    let request_id = request.request_id;
    log::trace!(
        "Net: request {request_id} from {caller} to {}, no_reply: {}",
        request.address,
        request.no_reply
    );
    let checked = match super::service::public_address(&request.address) {
        Some((id, address)) if id == to => match request.caller.parse::<NodeId>() {
            Ok(id) if id == caller => Ok(address),
            _ => Err(format!(
                "caller {} does not match the sender {caller}",
                request.caller
            )),
        },
        _ => Err(format!("Unknown address: {}", request.address)),
    };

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
