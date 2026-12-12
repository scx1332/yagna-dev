//! Experimental VPN TCP proxy, requestor side: `YA_VPN_TCP_PROXY=off|auto|on`
//! (default `off`).
//!
//! The websocket of `/net/{net}/tcp/{ip}/{port}` carries the bytes of a TCP
//! connection that the provider's exe-unit opens inside the VM
//! ([`VpnTcpOpen`], [`VpnTcpWrite`]), instead of this node's TCP stack and
//! Ethernet frames. Design: `docs/vpn-tcp-proxy-design.md`.
//!
//! * `off`: only the frame path, as before.
//! * `auto`: the proxy; the frame path for a provider whose bus has no such
//!   service (an exe-unit without the proxy), remembered per (network, IP)
//!   for 10 minutes. An error of the exe-unit is the answer: no fallback.
//! * `on`: only the proxy; 502 for a provider without it.
//!
//! Upload: up to 4 writes of a connection, with up to 2 MiB of data in all,
//! on their way at once ([`VpnTcpWrite::MAX_IN_FLIGHT`],
//! [`VpnTcpWrite::MAX_IN_FLIGHT_DATA`]), so that a write does not wait a
//! round trip for the one before. Each carries its `offset`; the exe-unit
//! puts them in order. `YA_VPN_TCP_PROXY_WRITES` (1 to 4) and
//! `YA_VPN_TCP_PROXY_WINDOW` (bytes, up to 2 MiB) lower the limits, for
//! measurements: `1` and `1048576` are how version 1 sent.
//!
//! Memory per connection is bounded both ways: at most 2 MiB of client
//! bytes not yet taken by the exe-unit (read here, or in writes on their
//! way) plus one websocket frame (64 KiB), and a few frames toward the
//! client. A client that does not read stops the stream from the VM.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

use actix::Addr;
use actix_codec::{Decoder, Encoder};
use actix_http::ws::{Codec, Item};
use actix_web::http::StatusCode;
use actix_web::{web, HttpResponse, HttpResponseBuilder};
use actix_web_actors::ws::{CloseCode, CloseReason, Frame, Message};
use bytes::{Bytes, BytesMut};
use futures::channel::{mpsc, oneshot};
use futures::future::{poll_fn, LocalBoxFuture};
use futures::stream::{FuturesOrdered, LocalBoxStream};
use futures::{FutureExt, Stream, StreamExt};
use tokio::time::Instant;

use ya_client_model::NodeId;
use ya_core_model::activity::exeunit::network_tcp_id;
use ya_core_model::activity::{VpnTcpError, VpnTcpEvent, VpnTcpOpen, VpnTcpWrite};
use ya_net::RemoteEndpoint;
use ya_service_bus::typed::Endpoint;
use ya_service_bus::{Error as BusError, RpcMessage};

use crate::message::GetNodes;
use crate::network::Vpn;

const MODE_ENV: &str = "YA_VPN_TCP_PROXY";
/// Asked of the exe-unit; it caps the value at 30 s.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The connect timeout, and time for the network.
const FIRST_ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// How long `auto` keeps using frames for a provider without the proxy.
const NOT_OFFERED_FOR: Duration = Duration::from_secs(600);
const WRITES_ENV: &str = "YA_VPN_TCP_PROXY_WRITES";
const WINDOW_ENV: &str = "YA_VPN_TCP_PROXY_WINDOW";
/// Encoded frames waiting for the client, besides the one being built.
const OUT_FRAMES: usize = 2;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
/// For the client's answer to our `Close`, and for the last frames to go out.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Off,
    Auto,
    On,
}

pub(crate) fn mode() -> Mode {
    match std::env::var(MODE_ENV).as_deref() {
        Ok("on") => Mode::On,
        Ok("auto") => Mode::Auto,
        Ok("off") | Ok("") | Err(_) => Mode::Off,
        Ok(other) => {
            log::warn!("[tcp-proxy] {MODE_ENV}={other}: not `off`, `auto` or `on`, taken as `off`");
            Mode::Off
        }
    }
}

/// Upload limits of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Upload {
    /// Writes on their way at once.
    writes: usize,
    /// Client bytes not yet taken by the exe-unit: read and not sent yet,
    /// or in writes on their way.
    window: usize,
}

impl Upload {
    const MAX: Upload = Upload {
        writes: VpnTcpWrite::MAX_IN_FLIGHT,
        window: VpnTcpWrite::MAX_IN_FLIGHT_DATA,
    };

    /// [`Upload::MAX`], or lower as `YA_VPN_TCP_PROXY_WRITES` and
    /// `YA_VPN_TCP_PROXY_WINDOW` say.
    fn from_env() -> Self {
        let get = |name: &str, max: usize| match std::env::var(name) {
            Err(_) => max,
            Ok(v) => match v.parse::<usize>() {
                Ok(n) if n > 0 => n.min(max),
                _ => {
                    log::warn!("[tcp-proxy] {name}={v}: not a positive number, taken as {max}");
                    max
                }
            },
        };
        Upload {
            writes: get(WRITES_ENV, Self::MAX.writes),
            window: get(WINDOW_ENV, Self::MAX.window),
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub(crate) enum Error {
    #[error("{0}")]
    Proxy(VpnTcpError),
    #[error("provider not reached: {0}")]
    NotReached(String),
    #[error("the provider does not offer the TCP proxy")]
    NotOffered,
}

impl Error {
    pub fn status(&self) -> StatusCode {
        match self {
            Error::Proxy(e) => match e {
                VpnTcpError::Refused | VpnTcpError::BadRequest(_) | VpnTcpError::Reset => {
                    StatusCode::BAD_REQUEST
                }
                VpnTcpError::Timeout | VpnTcpError::Unreachable => StatusCode::GATEWAY_TIMEOUT,
                VpnTcpError::Forbidden => StatusCode::FORBIDDEN,
                VpnTcpError::Busy => StatusCode::SERVICE_UNAVAILABLE,
                VpnTcpError::UnknownConnection | VpnTcpError::Internal(_) => {
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            },
            Error::NotReached(_) => StatusCode::GATEWAY_TIMEOUT,
            Error::NotOffered => StatusCode::BAD_GATEWAY,
        }
    }
}

lazy_static::lazy_static! {
    /// `auto`: (network, IP) of providers without the proxy, and since when.
    static ref NOT_OFFERED: Mutex<HashMap<(String, IpAddr), Instant>> = Default::default();
}

fn not_offered(net_id: &str, ip: IpAddr) -> bool {
    let mut map = NOT_OFFERED.lock().unwrap();
    map.retain(|_, since| since.elapsed() < NOT_OFFERED_FOR);
    map.contains_key(&(net_id.to_string(), ip))
}

/// The provider has no such service: its exe-unit runs without the proxy.
fn no_service(e: &BusError) -> bool {
    matches!(e, BusError::NoEndpoint(_)) || e.to_string().contains("endpoint address not found")
}

type Events = LocalBoxStream<'static, Result<Result<VpnTcpEvent, VpnTcpError>, BusError>>;
type WriteResult = Result<Result<u64, VpnTcpError>, BusError>;

/// The answer to a write, with what the session needs to check it.
struct Written {
    /// `offset` plus the length of the data: what the exe-unit must have
    /// taken after this write.
    end: u64,
    len: usize,
    took: Duration,
    result: WriteResult,
}

/// A TCP connection inside the VM, before its websocket.
pub(crate) struct Connection {
    endpoint: Endpoint,
    conn_id: String,
    events: Events,
    label: String,
    /// The network: its removal resets the connection. The exe-unit is
    /// not told about it.
    vpn: Addr<Vpn>,
}

/// Opens the connection through the proxy. `None`: use the frame path, for
/// `off`, an address that is not a node of the network, or (`auto`) a
/// provider without the proxy.
pub(crate) async fn open(
    mode: Mode,
    vpn: &Addr<Vpn>,
    requestor: NodeId,
    net_id: &str,
    ip: &str,
    port: u16,
) -> Result<Option<Connection>, Error> {
    if mode == Mode::Off {
        return Ok(None);
    }
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return Ok(None);
    };
    let Some(provider) = provider_of(vpn, ip).await else {
        return Ok(None);
    };
    if mode == Mode::Auto && not_offered(net_id, ip) {
        return Ok(None);
    }

    let label = format!("{net_id}/{ip}:{port}");
    let conn_id = hex::encode(rand::random::<[u8; 16]>());
    let endpoint = ya_net::from(requestor)
        .to(provider)
        .service(&network_tcp_id(net_id, &ip.to_string()));
    let mut events = endpoint
        .call_streaming(VpnTcpOpen {
            version: VpnTcpOpen::VERSION,
            conn_id: conn_id.clone(),
            port,
            connect_timeout_ms: CONNECT_TIMEOUT.as_millis() as u32,
        })
        .boxed_local();

    let first = tokio::time::timeout(FIRST_ANSWER_TIMEOUT, events.next()).await;
    // A bus error of a call to a remote node reaches us only as the end of
    // the stream: `ya-net` serves `/from` with GSB's untyped stream handler,
    // which stops at the first error and drops it. So an end with no answer
    // is how a provider without the proxy looks (its router has no such
    // endpoint). A provider that is not reached looks the same; `auto` then
    // tries frames too. Errors of the exe-unit (`VpnTcpError`) arrive.
    let first = match first {
        Ok(None) => Ok(Some(Err(BusError::NoEndpoint("no answer".into())))),
        first => first,
    };
    let error = match first {
        Ok(Some(Ok(Ok(VpnTcpEvent::Connected { local_port })))) => {
            log::info!("[tcp-proxy] {label}: connected from port {local_port} of the VM");
            return Ok(Some(Connection {
                endpoint,
                conn_id,
                events,
                label,
                vpn: vpn.clone(),
            }));
        }
        Ok(Some(Ok(Ok(_)))) => Error::Proxy(VpnTcpError::Internal("no `Connected`".into())),
        Ok(Some(Ok(Err(e)))) => Error::Proxy(e),
        Ok(Some(Err(e))) if no_service(&e) => {
            if mode == Mode::On {
                Error::NotOffered
            } else {
                log::info!("[tcp-proxy] {label}: the provider has no proxy, using frames");
                let since = Instant::now();
                NOT_OFFERED
                    .lock()
                    .unwrap()
                    .insert((net_id.into(), ip), since);
                return Ok(None);
            }
        }
        Ok(Some(Err(e))) => Error::NotReached(e.to_string()),
        Ok(None) => Error::NotReached("no answer".into()),
        Err(_) => Error::NotReached(format!("no answer in {FIRST_ANSWER_TIMEOUT:?}")),
    };
    log::info!("[tcp-proxy] {label}: {error}");
    Err(error)
}

async fn provider_of(vpn: &Addr<Vpn>, ip: IpAddr) -> Option<NodeId> {
    let nodes = vpn.send(GetNodes).await.ok()?.ok()?;
    let node = nodes
        .into_iter()
        .find(|node| node.ip.parse::<IpAddr>().ok() == Some(ip))?;
    node.id.parse().ok()
}

impl Connection {
    /// Serves the websocket of `response` (its handshake) until the
    /// connection ends.
    pub fn serve(self, mut response: HttpResponseBuilder, payload: web::Payload) -> HttpResponse {
        let (out, body) = mpsc::channel(OUT_FRAMES);
        // When the client's TCP connection ends, actix (3.11) marks the
        // request's payload as ended but does not wake its reader; it drops
        // the response body, though. `gone` sees that at once.
        let (gone_tx, gone) = oneshot::channel::<()>();
        let body = body.map(move |frame| {
            let _gone = &gone_tx;
            frame
        });
        actix_web::rt::spawn(self.run(client_frames(payload), out, gone));
        response.streaming(body)
    }

    async fn run(
        self,
        mut frames: LocalBoxStream<'static, Result<Frame, String>>,
        mut out: mpsc::Sender<Result<Bytes, Infallible>>,
        mut gone: oneshot::Receiver<()>,
    ) {
        let Connection {
            endpoint,
            conn_id,
            mut events,
            label,
            vpn,
        } = self;
        let upload = Upload::from_env();
        let mut s = Session::new(conn_id);
        // Answers are taken in the order the writes were sent.
        let mut writes = FuturesOrdered::new();
        let mut heartbeat =
            tokio::time::interval_at(Instant::now() + HEARTBEAT_INTERVAL, HEARTBEAT_INTERVAL);

        let end = loop {
            if !s.events_done {
                while writes.len() < upload.writes {
                    match s.next_write(upload.window) {
                        Some(msg) => writes.push_back(send_write(&endpoint, msg)),
                        None => break,
                    }
                }
                s.stats.most_in_flight = s.stats.most_in_flight.max(writes.len());
            }
            if s.events_done && !s.has_out() {
                break Ok(());
            }
            let reading = !s.client_closed
                && !s.events_done
                && s.upstream.len() + s.in_flight < upload.window;
            let has_out = s.has_out();
            s.stats
                .waiting
                .set(!s.events_done && !s.upstream.is_empty());
            s.stats
                .full
                .set(!s.client_closed && !s.events_done && !reading);

            tokio::select! {
                frame = frames.next(), if reading => match frame {
                    Some(Ok(frame)) => s.on_frame(frame),
                    Some(Err(e)) => break Err(format!("websocket: {e}")),
                    None => break Err("the client went away".into()),
                },
                _ = &mut gone => break Err("the client went away".into()),
                event = events.next(), if s.pending.is_empty() && !s.events_done => {
                    if let Some(abort) = s.on_event(event) {
                        break Err(abort);
                    }
                }
                ready = poll_fn(|cx| out.poll_ready(cx)), if has_out => {
                    let sent = ready.and_then(|()| out.start_send(Ok(s.take_out())));
                    if sent.is_err() {
                        break Err("the client went away".into());
                    }
                }
                Some(written) = writes.next(), if !writes.is_empty() => {
                    if let Some(abort) = s.on_written(written) {
                        break Err(abort);
                    }
                }
                _ = heartbeat.tick() => {
                    if out.is_closed() {
                        break Err("the client went away".into());
                    }
                    if !vpn.connected() {
                        break Err("the network was removed".into());
                    }
                    if !reading {
                        // Not the client's fault.
                        s.last_seen = Instant::now();
                    }
                    if !s.client_closed && !s.closing {
                        if s.last_seen.elapsed() > CLIENT_TIMEOUT {
                            break Err("the client timed out".into());
                        }
                        s.ping = true;
                    }
                }
                _ = sleep_until(s.deadline) => {
                    if s.events_done {
                        break Ok(());
                    }
                    break Err("no answer to our websocket `Close`".into());
                }
            }
        };

        s.stats.waiting.set(false);
        s.stats.full.set(false);
        match end {
            Ok(()) => log::info!("[tcp-proxy] {label}: closed: {}", s.stats),
            Err(reason) => {
                log::info!("[tcp-proxy] {label}: aborted: {reason}: {}", s.stats);
                if !s.events_done {
                    // Resets the VM's side; nobody waits for the answer.
                    let reset = VpnTcpWrite {
                        conn_id: s.conn_id.clone(),
                        offset: s.offset,
                        data: Vec::new(),
                        fin: false,
                        reset: true,
                    };
                    actix_web::rt::spawn(call_write(&endpoint, &reset).map(|_| ()));
                }
            }
        }
    }
}

fn send_write(endpoint: &Endpoint, msg: VpnTcpWrite) -> LocalBoxFuture<'static, Written> {
    let len = msg.data.len();
    let end = msg.offset + len as u64;
    let sent = Instant::now();
    call_write(endpoint, &msg)
        .map(move |result| Written {
            end,
            len,
            took: sent.elapsed(),
            result,
        })
        .boxed_local()
}

/// Sends a write with its body not compressed. In yagna the bus compresses
/// every body it serializes (zlib level 6, `ya-net` turns it on): for the
/// opaque bytes of a TCP connection that costs about 40 ms of CPU per MiB,
/// one write after the other, and saves nothing. The exe-unit's handler
/// reads both forms.
fn call_write(endpoint: &Endpoint, msg: &VpnTcpWrite) -> LocalBoxFuture<'static, WriteResult> {
    // The bus's own format (`flex`, its default), without the compression.
    let body = match flexbuffers::to_vec(msg) {
        Ok(body) => body,
        Err(e) => {
            let e = VpnTcpError::Internal(format!("encoding a write: {e}"));
            return futures::future::ready(Ok(Err(e))).boxed_local();
        }
    };
    let addr = format!("{}/{}", endpoint.addr(), VpnTcpWrite::ID);
    ya_service_bus::typed::service(&addr)
        .call_raw_as("local", body)
        .map(|reply| {
            let reply = reply?;
            if reply.is_empty() {
                return Err(BusError::GsbFailure("empty response".into()));
            }
            Ok(ya_service_bus::serialization::from_slice(&reply)?)
        })
        .boxed_local()
}

/// The state of one websocket session.
struct Session {
    conn_id: String,
    codec: Codec,
    /// Client bytes not yet sent to the exe-unit.
    upstream: Vec<u8>,
    /// Bytes of the writes on their way.
    in_flight: usize,
    /// Bytes the exe-unit took; the writes on their way follow them.
    offset: u64,
    /// Send the upstream FIN once `upstream` is sent.
    fin: bool,
    fin_sent: bool,
    /// Frames for the client: at most one data frame, then our `Close`.
    pending: BytesMut,
    pong: Option<Bytes>,
    ping: bool,
    /// The client's `Close` came: no more data from it.
    client_closed: bool,
    /// Our `Close` is queued: nothing may follow it.
    closing: bool,
    /// The exe-unit's stream is over: only the last frames are left to send.
    events_done: bool,
    last_seen: Instant,
    deadline: Option<Instant>,
    stats: Stats,
}

/// What a connection did, for the line logged at its end.
#[derive(Default)]
struct Stats {
    writes: u64,
    up: u64,
    /// Writes by size: below 64 KiB, below 512 KiB, larger.
    sizes: [u64; 3],
    most_in_flight: usize,
    /// From sending a write to its answer: the sum and the longest.
    write_time: Duration,
    longest_write: Duration,
    /// Client bytes waited for a write to be answered (all on their way).
    waiting: Span,
    /// The window was full: the client was not read.
    full: Span,
    down: u64,
}

/// How often and how long a condition held.
#[derive(Default)]
struct Span {
    since: Option<Instant>,
    times: u64,
    total: Duration,
}

impl Span {
    fn set(&mut self, on: bool) {
        match (on, self.since) {
            (true, None) => {
                self.since = Some(Instant::now());
                self.times += 1;
            }
            (false, Some(since)) => {
                self.total += since.elapsed();
                self.since = None;
            }
            _ => (),
        }
    }
}

impl std::fmt::Display for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mean = self.write_time.as_secs_f64() * 1000.0 / self.writes.max(1) as f64;
        write!(
            f,
            "up {} B in {} writes (sizes <64K/<512K/more: {}/{}/{}), at most {} at once, \
             {:.1} ms per write (longest {} ms), data waited for an answer {} times \
             ({} ms), window full {} times ({} ms); down {} B",
            self.up,
            self.writes,
            self.sizes[0],
            self.sizes[1],
            self.sizes[2],
            self.most_in_flight,
            mean,
            self.longest_write.as_millis(),
            self.waiting.times,
            self.waiting.total.as_millis(),
            self.full.times,
            self.full.total.as_millis(),
            self.down
        )
    }
}

impl Session {
    fn new(conn_id: String) -> Self {
        Session {
            conn_id,
            codec: Codec::new(),
            upstream: Vec::new(),
            in_flight: 0,
            offset: 0,
            fin: false,
            fin_sent: false,
            pending: BytesMut::new(),
            pong: None,
            ping: false,
            client_closed: false,
            closing: false,
            events_done: false,
            last_seen: Instant::now(),
            deadline: None,
            stats: Default::default(),
        }
    }

    /// The next write: the client bytes read so far, after the writes on
    /// their way, up to the largest write and as many as leave at most
    /// `window` bytes on their way.
    fn next_write(&mut self, window: usize) -> Option<VpnTcpWrite> {
        let room = window
            .saturating_sub(self.in_flight)
            .min(VpnTcpWrite::MAX_DATA);
        if self.fin_sent || (self.upstream.is_empty() && !self.fin) {
            return None;
        }
        if room == 0 && !self.upstream.is_empty() {
            return None;
        }
        let data = if self.upstream.len() <= room {
            std::mem::take(&mut self.upstream)
        } else {
            self.upstream.drain(..room).collect()
        };
        let fin = self.fin && self.upstream.is_empty();
        self.fin_sent = fin;
        let offset = self.offset + self.in_flight as u64;
        self.in_flight += data.len();
        let stats = &mut self.stats;
        stats.writes += 1;
        stats.up += data.len() as u64;
        stats.sizes[match data.len() {
            n if n < 64 << 10 => 0,
            n if n < 512 << 10 => 1,
            _ => 2,
        }] += 1;
        Some(VpnTcpWrite {
            conn_id: self.conn_id.clone(),
            offset,
            data,
            fin,
            reset: false,
        })
    }

    /// Takes the answers in the order the writes were sent. `Some(reason)`
    /// to abort.
    fn on_written(&mut self, written: Written) -> Option<String> {
        let Written {
            end,
            len,
            took,
            result,
        } = written;
        self.stats.write_time += took;
        self.stats.longest_write = self.stats.longest_write.max(took);
        match result {
            Ok(Ok(taken)) if taken == end && end == self.offset + len as u64 => {
                self.offset = taken;
                self.in_flight -= len;
                None
            }
            Ok(Ok(taken)) => Some(format!("the exe-unit took {taken} bytes, not {end}")),
            // The exe-unit ended the connection; its stream ends the same way.
            Ok(Err(e)) => {
                self.close(CloseCode::Error, &e.to_string());
                self.events_done = true;
                None
            }
            Err(e) => Some(format!("provider not reached: {e}")),
        }
    }

    fn on_frame(&mut self, frame: Frame) {
        self.last_seen = Instant::now();
        match frame {
            Frame::Text(data) | Frame::Binary(data) => self.upstream.extend_from_slice(&data),
            Frame::Continuation(item) => match item {
                Item::FirstText(data)
                | Item::FirstBinary(data)
                | Item::Continue(data)
                | Item::Last(data) => self.upstream.extend_from_slice(&data),
            },
            Frame::Ping(data) if !self.closing => self.pong = Some(data),
            Frame::Ping(_) | Frame::Pong(_) => (),
            Frame::Close(_) => {
                // Upstream FIN after the bytes taken so far. The VM's data
                // still goes to the client until the VM's FIN.
                self.client_closed = true;
                self.fin = true;
                self.deadline = None;
            }
        }
    }

    /// `Some(reason)` to abort.
    fn on_event(
        &mut self,
        event: Option<Result<Result<VpnTcpEvent, VpnTcpError>, BusError>>,
    ) -> Option<String> {
        match event {
            Some(Ok(Ok(VpnTcpEvent::Data(data)))) if !self.closing => {
                self.stats.down += data.len() as u64;
                self.encode(Message::Binary(data.into()));
            }
            Some(Ok(Ok(VpnTcpEvent::Eof))) => {
                // The VM's FIN. Client data is still taken until it answers
                // our `Close`, then the upstream FIN.
                self.close(CloseCode::Normal, "");
                if !self.client_closed {
                    self.deadline = Some(Instant::now() + CLOSE_TIMEOUT);
                }
            }
            Some(Ok(Ok(VpnTcpEvent::Closed))) => {
                self.close(CloseCode::Normal, "");
                self.finish();
            }
            Some(Ok(Ok(_))) => log::debug!("[tcp-proxy] unexpected event"),
            Some(Ok(Err(e))) => {
                self.close(CloseCode::Error, &e.to_string());
                self.finish();
            }
            Some(Err(e)) => {
                self.close(CloseCode::Error, "provider not reached");
                self.finish();
                return Some(format!("provider not reached: {e}"));
            }
            None => {
                self.close(CloseCode::Error, "connection lost");
                self.finish();
                return Some("the exe-unit's stream ended".into());
            }
        }
        None
    }

    /// The exe-unit is done; the last frames have `CLOSE_TIMEOUT` to go out.
    fn finish(&mut self) {
        self.events_done = true;
        let flushed = Instant::now() + CLOSE_TIMEOUT;
        self.deadline = Some(self.deadline.map_or(flushed, |d| d.min(flushed)));
    }

    fn close(&mut self, code: CloseCode, description: &str) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.ping = false;
        self.pong = None;
        // A control frame carries at most 125 bytes.
        let description: String = description.chars().take(100).collect();
        let reason = CloseReason {
            code,
            description: Some(description).filter(|d| !d.is_empty()),
        };
        self.encode(Message::Close(Some(reason)));
    }

    fn encode(&mut self, msg: Message) {
        if let Err(e) = self.codec.encode(msg, &mut self.pending) {
            log::warn!("[tcp-proxy] websocket frame not encoded: {e}");
        }
    }

    fn has_out(&self) -> bool {
        self.pong.is_some() || self.ping || !self.pending.is_empty()
    }

    /// Control frames go first: a client that does not read data still
    /// gets them once it reads.
    fn take_out(&mut self) -> Bytes {
        let mut buf = BytesMut::new();
        if let Some(data) = self.pong.take() {
            let _ = self.codec.encode(Message::Pong(data), &mut buf);
            return buf.freeze();
        }
        if std::mem::take(&mut self.ping) {
            let _ = self.codec.encode(Message::Ping(Bytes::new()), &mut buf);
            return buf.freeze();
        }
        self.pending.split().freeze()
    }
}

/// Frames from the client, read only when asked for.
fn client_frames(mut payload: web::Payload) -> LocalBoxStream<'static, Result<Frame, String>> {
    let mut codec = Codec::new();
    let mut buf = BytesMut::new();
    futures::stream::poll_fn(move |cx| loop {
        match codec.decode(&mut buf) {
            Ok(Some(frame)) => return Poll::Ready(Some(Ok(frame))),
            Ok(None) => (),
            Err(e) => return Poll::Ready(Some(Err(e.to_string()))),
        }
        match futures::ready!(Pin::new(&mut payload).poll_next(cx)) {
            Some(Ok(bytes)) => buf.extend_from_slice(&bytes),
            Some(Err(e)) => return Poll::Ready(Some(Err(e.to_string()))),
            None => return Poll::Ready(None),
        }
    })
    .boxed_local()
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::AddNode;
    use crate::network::VpnSupervisor;
    use actix::prelude::*;
    use actix_web::dev::Service;
    use actix_web::{App, HttpMessage};
    use awc::ws;
    use futures::channel::oneshot;
    use futures::SinkExt;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use ya_client_model::net::NewNetwork;
    use ya_service_api_web::middleware::Identity;
    use ya_service_bus::{actix_rpc, RpcEnvelope, RpcStreamCall};

    const REQUESTOR: &str = "0x1000000000000000000000000000000000000001";
    const PROVIDER: &str = "0x2000000000000000000000000000000000000002";
    const OLD_PROVIDER: &str = "0x3000000000000000000000000000000000000003";
    /// The VM with the mock exe-unit, and one whose provider has no proxy.
    const VM_IP: &str = "10.40.0.2";
    const OLD_VM_IP: &str = "10.40.0.3";

    // What the mock exe-unit does, by port.
    const REFUSED: u16 = 1;
    const TIMEOUT: u16 = 2;
    const FORBIDDEN: u16 = 3;
    const BUSY: u16 = 4;
    const UNREACHABLE: u16 = 5;
    /// Drops the reply stream with no item: how a provider without the
    /// proxy answers through `ya-net` (a bus error is dropped on the way).
    const NO_ANSWER: u16 = 6;
    /// Sends back what it gets; `Eof` and `Closed` after the FIN.
    const ECHO: u16 = 7;
    /// `BANNER_BYTES` and `Eof` at once; `Closed` after the FIN.
    const BANNER: u16 = 8;
    /// `b"x"`, then `Reset`.
    const VM_RESET: u16 = 9;
    /// Sends `Log::bulk_len` bytes of `pattern` while taking writes; `Eof`,
    /// then `Closed` after the FIN.
    const BULK: u16 = 10;
    /// Writes are answered only after `Log::release`.
    const STALL: u16 = 11;
    /// The first two writes are answered after `SLOW_ANSWER`, the third at
    /// once with `Reset`; later ones are unknown.
    const FAILING: u16 = 12;
    const SLOW_ANSWER: Duration = Duration::from_millis(300);

    const BANNER_BYTES: &[u8] = b"SSH-2.0-fake\r\n";
    const ITEM: usize = 64 * 1024;

    type Reply = mpsc::Sender<Result<VpnTcpEvent, VpnTcpError>>;

    #[derive(Default)]
    struct Log {
        opens: Vec<u16>,
        received: Vec<u8>,
        largest_write: usize,
        fin: bool,
        resets: usize,
        /// `Data` items the bus took for `BULK`.
        bulk_sent: usize,
        bulk_len: usize,
        stalled: Vec<oneshot::Sender<()>>,
        most_stalled: usize,
        /// Bytes of the writes not answered yet, as the exe-unit counts
        /// them.
        on_way: usize,
        most_on_way: usize,
    }

    impl Log {
        /// Answers the last write held: the answers come in reverse order.
        fn release_last(&mut self) {
            if let Some(tx) = self.stalled.pop() {
                let _ = tx.send(());
            }
        }
    }

    struct MockConn {
        port: u16,
        /// `None` while a task of its own sends.
        reply: Option<Reply>,
        written: u64,
        writes: usize,
        fin: Option<oneshot::Sender<()>>,
    }

    /// The exe-unit, at the address the requestor calls.
    struct MockExeUnit {
        log: Rc<RefCell<Log>>,
        conns: HashMap<String, MockConn>,
    }

    impl Actor for MockExeUnit {
        type Context = Context<Self>;
    }

    impl Handler<RpcStreamCall<VpnTcpOpen>> for MockExeUnit {
        type Result = <RpcStreamCall<VpnTcpOpen> as actix::Message>::Result;

        fn handle(
            &mut self,
            call: RpcStreamCall<VpnTcpOpen>,
            _: &mut Context<Self>,
        ) -> Self::Result {
            let RpcStreamCall {
                body, mut reply, ..
            } = call;
            assert_eq!(body.version, VpnTcpOpen::VERSION);
            assert_eq!(body.connect_timeout_ms, 5000);
            assert_eq!(body.conn_id.len(), 32);
            self.log.borrow_mut().opens.push(body.port);
            let error = match body.port {
                REFUSED => Some(VpnTcpError::Refused),
                TIMEOUT => Some(VpnTcpError::Timeout),
                FORBIDDEN => Some(VpnTcpError::Forbidden),
                BUSY => Some(VpnTcpError::Busy),
                UNREACHABLE => Some(VpnTcpError::Unreachable),
                _ => None,
            };
            if let Some(e) = error {
                let _ = reply.try_send(Err(e));
                return Ok(());
            }
            if body.port == NO_ANSWER {
                return Ok(());
            }
            let _ = reply.try_send(Ok(VpnTcpEvent::Connected { local_port: 40000 }));
            let (fin_tx, fin_rx) = oneshot::channel();
            let mut conn = MockConn {
                port: body.port,
                reply: None,
                written: 0,
                writes: 0,
                fin: Some(fin_tx),
            };
            match body.port {
                BANNER => {
                    let _ = reply.try_send(Ok(VpnTcpEvent::Data(BANNER_BYTES.to_vec())));
                    let _ = reply.try_send(Ok(VpnTcpEvent::Eof));
                }
                VM_RESET => {
                    let _ = reply.try_send(Ok(VpnTcpEvent::Data(b"x".to_vec())));
                    let _ = reply.try_send(Err(VpnTcpError::Reset));
                    return Ok(());
                }
                BULK => {
                    tokio::task::spawn_local(bulk(self.log.clone(), reply, fin_rx));
                    self.conns.insert(body.conn_id, conn);
                    return Ok(());
                }
                _ => (),
            }
            conn.reply = Some(reply);
            self.conns.insert(body.conn_id, conn);
            Ok(())
        }
    }

    async fn bulk(log: Rc<RefCell<Log>>, mut reply: Reply, fin: oneshot::Receiver<()>) {
        let len = log.borrow().bulk_len;
        let mut sent = 0;
        while sent < len {
            let mut item = vec![0u8; ITEM.min(len - sent)];
            pattern(sent, &mut item);
            if reply.send(Ok(VpnTcpEvent::Data(item))).await.is_err() {
                return;
            }
            sent += ITEM.min(len - sent);
            log.borrow_mut().bulk_sent += 1;
        }
        let _ = reply.send(Ok(VpnTcpEvent::Eof)).await;
        if fin.await.is_ok() {
            let _ = reply.send(Ok(VpnTcpEvent::Closed)).await;
        }
    }

    impl Handler<RpcEnvelope<VpnTcpWrite>> for MockExeUnit {
        type Result = ActorResponse<Self, Result<u64, VpnTcpError>>;

        fn handle(&mut self, msg: RpcEnvelope<VpnTcpWrite>, _: &mut Context<Self>) -> Self::Result {
            let msg = msg.into_inner();
            let mut log = self.log.borrow_mut();
            if msg.reset {
                log.resets += 1;
                self.conns.remove(&msg.conn_id);
                return ActorResponse::reply(Err(VpnTcpError::Reset));
            }
            let Some(conn) = self.conns.get_mut(&msg.conn_id) else {
                return ActorResponse::reply(Err(VpnTcpError::UnknownConnection));
            };
            conn.writes += 1;
            if conn.port == FAILING && conn.writes >= 3 {
                return ActorResponse::reply(Err(match conn.writes {
                    3 => VpnTcpError::Reset,
                    _ => VpnTcpError::UnknownConnection,
                }));
            }
            // The local bus keeps the order the writes are sent in.
            assert_eq!(msg.offset, conn.written, "writes out of order");
            assert!(msg.data.len() <= VpnTcpWrite::MAX_DATA);
            let len = msg.data.len();
            assert!(
                log.on_way + len <= VpnTcpWrite::MAX_IN_FLIGHT_DATA,
                "too many bytes on their way"
            );
            log.largest_write = log.largest_write.max(msg.data.len());
            log.received.extend_from_slice(&msg.data);
            conn.written += msg.data.len() as u64;
            let written = conn.written;
            if conn.port == ECHO && !msg.data.is_empty() {
                let reply = conn.reply.as_mut().unwrap();
                let _ = reply.try_send(Ok(VpnTcpEvent::Data(msg.data)));
            }
            if msg.fin {
                log.fin = true;
                let mut conn = self.conns.remove(&msg.conn_id).unwrap();
                if let Some(reply) = conn.reply.as_mut() {
                    if conn.port == ECHO {
                        let _ = reply.try_send(Ok(VpnTcpEvent::Eof));
                    }
                    let _ = reply.try_send(Ok(VpnTcpEvent::Closed));
                }
                let _ = conn.fin.take().unwrap().send(());
            } else if conn.port == STALL || conn.port == FAILING {
                let release = (conn.port == STALL).then(|| {
                    let (tx, rx) = oneshot::channel();
                    log.stalled.push(tx);
                    log.most_stalled = log.most_stalled.max(log.stalled.len());
                    rx
                });
                log.on_way += len;
                log.most_on_way = log.most_on_way.max(log.on_way);
                let answered = self.log.clone();
                return ActorResponse::r#async(
                    async move {
                        match release {
                            Some(rx) => drop(rx.await),
                            None => tokio::time::sleep(SLOW_ANSWER).await,
                        }
                        answered.borrow_mut().on_way -= len;
                        Ok(written)
                    }
                    .into_actor(self),
                );
            }
            ActorResponse::reply(Ok(written))
        }
    }

    fn pattern(offset: usize, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            let n = offset + i;
            *b = (n ^ (n >> 11)) as u8;
        }
    }

    /// One GSB router for the tests of this process, on a socket of its
    /// own: no call reaches a yagna that runs on this host.
    fn gsb_router() {
        static ROUTER: std::sync::Once = std::sync::Once::new();
        ROUTER.call_once(|| {
            let path =
                std::env::temp_dir().join(format!("vpn-tcp-proxy-{}.sock", std::process::id()));
            let url = url::Url::parse(&format!("unix:{}", path.display())).unwrap();
            std::env::set_var("GSB_URL", url.as_str());
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let sys = actix_rt::System::new();
                sys.block_on(ya_sb_router::bind_gsb_router(Some(url)))
                    .unwrap();
                tx.send(()).unwrap();
                sys.run().unwrap();
            });
            rx.recv().unwrap();
        });
    }

    /// `YA_VPN_TCP_PROXY` is read per request: one test at a time.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Fixture {
        srv: actix_test::TestServer,
        supervisor: Arc<futures::lock::Mutex<VpnSupervisor>>,
        net_id: String,
        log: Rc<RefCell<Log>>,
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl Fixture {
        // Each test runs on a thread of its own; the lock keeps them apart.
        #[allow(clippy::await_holding_lock)]
        async fn new(mode: &str) -> Self {
            let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            gsb_router();
            std::env::set_var(MODE_ENV, mode);

            let requestor: NodeId = REQUESTOR.parse().unwrap();
            let supervisor = Arc::new(futures::lock::Mutex::new(VpnSupervisor::default()));
            let network = NewNetwork {
                ip: "10.40.0.0".into(),
                mask: Some("255.255.255.0".into()),
                gateway: None,
            };
            let net_id = {
                let mut supervisor = supervisor.lock().await;
                let net_id = supervisor
                    .create_network(requestor, network)
                    .await
                    .unwrap()
                    .id;
                let vpn = supervisor.get_network(&requestor, &net_id).unwrap();
                for (id, ip) in [(PROVIDER, VM_IP), (OLD_PROVIDER, OLD_VM_IP)] {
                    let node = AddNode {
                        id: id.into(),
                        address: ip.into(),
                    };
                    vpn.send(node).await.unwrap().unwrap();
                }
                net_id
            };

            let log = Rc::new(RefCell::new(Log::default()));
            let mock = MockExeUnit {
                log: log.clone(),
                conns: Default::default(),
            }
            .start();
            let addr = format!("/from/{REQUESTOR}/to/{PROVIDER}/vpn/{net_id}/tcp/{VM_IP}");
            actix_rpc::binds::<VpnTcpOpen>(&addr, mock.clone().recipient());
            actix_rpc::bind::<VpnTcpWrite>(&addr, mock.clone().recipient());

            let sup = supervisor.clone();
            let srv = actix_test::start(move || {
                App::new()
                    .wrap_fn(move |req, srv| {
                        req.extensions_mut().insert(Identity::admin(requestor));
                        srv.call(req)
                    })
                    .service(crate::requestor::web_scope(sup.clone()))
            });
            Fixture {
                srv,
                supervisor,
                net_id,
                log,
                _serial: serial,
            }
        }

        fn path(&self, ip: &str, port: u16) -> String {
            format!("/net-api/v1/net/{}/tcp/{ip}/{port}", self.net_id)
        }

        async fn connect(&mut self, port: u16) -> Ws {
            let path = self.path(VM_IP, port);
            Box::pin(self.srv.ws_at(&path).await.unwrap())
        }

        async fn status(&mut self, ip: &str, port: u16) -> StatusCode {
            let url = self.srv.url(&self.path(ip, port));
            // Longer than the frame path's connect timeout, 5 s.
            let client = awc::Client::builder()
                .timeout(Duration::from_secs(20))
                .finish();
            match client.ws(url).connect().await {
                Err(awc::error::WsClientError::InvalidResponseStatus(status)) => status,
                Err(e) => panic!("{}", e),
                Ok(_) => StatusCode::SWITCHING_PROTOCOLS,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in [MODE_ENV, WRITES_ENV, WINDOW_ENV] {
                std::env::remove_var(name);
            }
        }
    }

    type Ws = Pin<Box<dyn WsClient>>;
    trait WsClient:
        Stream<Item = Result<ws::Frame, awc::error::WsProtocolError>>
        + futures::Sink<ws::Message, Error = awc::error::WsProtocolError>
    {
    }
    impl<T> WsClient for T where
        T: Stream<Item = Result<ws::Frame, awc::error::WsProtocolError>>
            + futures::Sink<ws::Message, Error = awc::error::WsProtocolError>
    {
    }

    /// Data up to the server's `Close`, and its reason (`None`: no `Close`).
    async fn read_to_close(ws: &mut Ws) -> (Vec<u8>, Option<Option<ws::CloseReason>>) {
        let mut data = Vec::new();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(20), ws.next())
                .await
                .expect("no frame");
            match frame {
                Some(Ok(ws::Frame::Binary(bytes))) => data.extend_from_slice(&bytes),
                Some(Ok(ws::Frame::Close(reason))) => return (data, Some(reason)),
                Some(Ok(ws::Frame::Ping(_))) | Some(Ok(ws::Frame::Pong(_))) => (),
                Some(Ok(frame)) => panic!("unexpected {:?}", frame),
                Some(Err(_)) | None => return (data, None),
            }
        }
    }

    fn code(reason: &Option<Option<ws::CloseReason>>) -> Option<ws::CloseCode> {
        reason.as_ref().map(|r| r.as_ref().unwrap().code)
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting: {}", what);
    }

    #[actix_rt::test]
    async fn connect_errors() {
        let mut f = Fixture::new("on").await;
        for (port, status) in [
            (REFUSED, StatusCode::BAD_REQUEST),
            (TIMEOUT, StatusCode::GATEWAY_TIMEOUT),
            (FORBIDDEN, StatusCode::FORBIDDEN),
            (BUSY, StatusCode::SERVICE_UNAVAILABLE),
            (UNREACHABLE, StatusCode::GATEWAY_TIMEOUT),
            (NO_ANSWER, StatusCode::BAD_GATEWAY),
        ] {
            assert_eq!(f.status(VM_IP, port).await, status, "port {}", port);
        }
        // `on`: a provider without the proxy.
        assert_eq!(f.status(OLD_VM_IP, ECHO).await, StatusCode::BAD_GATEWAY);
        // Unknown network: as on the frame path, where the ownership check
        // answers first.
        let path = format!("/net-api/v1/net/{}/tcp/{VM_IP}/7", "0".repeat(32));
        match f.srv.ws_at(&path).await {
            Err(awc::error::WsClientError::InvalidResponseStatus(status)) => {
                assert_eq!(status, StatusCode::FORBIDDEN)
            }
            other => panic!("{:?}", other.map(|_| ())),
        }
        assert_eq!(
            f.log.borrow().opens,
            [REFUSED, TIMEOUT, FORBIDDEN, BUSY, UNREACHABLE, NO_ANSWER]
        );
    }

    /// A stream that ends with no answer is a provider without the proxy.
    #[actix_rt::test]
    async fn auto_falls_back_on_no_answer() {
        let mut f = Fixture::new("auto").await;
        assert_eq!(
            f.status(VM_IP, NO_ANSWER).await,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert!(not_offered(&f.net_id, VM_IP.parse().unwrap()));
        assert_eq!(f.log.borrow().opens, [NO_ANSWER]);
    }

    /// A proxy error is the answer, in `auto` too; only a provider without
    /// the proxy goes to the frame path, and stays there.
    #[actix_rt::test]
    async fn auto_falls_back_only_without_the_service() {
        let mut f = Fixture::new("auto").await;
        assert_eq!(f.status(VM_IP, REFUSED).await, StatusCode::BAD_REQUEST);
        assert_eq!(f.status(VM_IP, BUSY).await, StatusCode::SERVICE_UNAVAILABLE);

        // The frame path: nothing answers there, so its connect timeout.
        let started = Instant::now();
        assert_eq!(f.status(OLD_VM_IP, ECHO).await, StatusCode::GATEWAY_TIMEOUT);
        assert!(started.elapsed() >= Duration::from_secs(4));
        assert!(not_offered(&f.net_id, OLD_VM_IP.parse().unwrap()));
        assert!(!not_offered(&f.net_id, VM_IP.parse().unwrap()));
        assert_eq!(f.log.borrow().opens, [REFUSED, BUSY]);

        // `off`: the frame path even where the proxy is.
        std::env::set_var(MODE_ENV, "off");
        assert_eq!(f.status(VM_IP, REFUSED).await, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(f.log.borrow().opens, [REFUSED, BUSY]);
    }

    #[actix_rt::test]
    async fn client_closes_first() {
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(ECHO).await;
        ws.send(ws::Message::Binary(Bytes::from_static(b"ping")))
            .await
            .unwrap();
        ws.send(ws::Message::Text("pong".into())).await.unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < 8 {
            match ws.next().await.unwrap().unwrap() {
                ws::Frame::Binary(bytes) => echoed.extend_from_slice(&bytes),
                frame => panic!("unexpected {:?}", frame),
            }
        }
        assert_eq!(echoed, b"pingpong");
        // Upstream FIN at once; the VM's FIN ends the websocket.
        ws.send(ws::Message::Close(Some(ws::CloseCode::Normal.into())))
            .await
            .unwrap();
        let (rest, reason) = read_to_close(&mut ws).await;
        assert!(rest.is_empty());
        assert_eq!(code(&reason), Some(ws::CloseCode::Normal));
        let log = f.log.borrow();
        assert!(log.fin);
        assert_eq!((log.received.as_slice(), log.resets), (&b"pingpong"[..], 0));
    }

    #[actix_rt::test]
    async fn vm_closes_first() {
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(BANNER).await;
        let (banner, reason) = read_to_close(&mut ws).await;
        assert_eq!(banner, BANNER_BYTES);
        assert_eq!(code(&reason), Some(ws::CloseCode::Normal));
        // Client data is still taken until its `Close`, then the FIN.
        ws.send(ws::Message::Binary(Bytes::from_static(b"bye")))
            .await
            .unwrap();
        ws.send(ws::Message::Close(Some(ws::CloseCode::Normal.into())))
            .await
            .unwrap();
        let log = f.log.clone();
        until("the FIN", || log.borrow().fin).await;
        assert_eq!(log.borrow().received, b"bye");
        assert!(ws.next().await.is_none());
        assert_eq!(log.borrow().resets, 0);
    }

    #[actix_rt::test]
    async fn vm_resets() {
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(VM_RESET).await;
        let (data, reason) = read_to_close(&mut ws).await;
        assert_eq!(data, b"x");
        let reason = reason.unwrap().unwrap();
        assert_eq!(reason.code, ws::CloseCode::Error);
        assert_eq!(reason.description.as_deref(), Some("connection reset"));
    }

    #[actix_rt::test]
    async fn client_vanishes() {
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(ECHO).await;
        ws.send(ws::Message::Binary(Bytes::from_static(b"abc")))
            .await
            .unwrap();
        let log = f.log.clone();
        until("the write", || log.borrow().received.len() == 3).await;
        let dropped = Instant::now();
        drop(ws);
        until("the reset", || log.borrow().resets == 1).await;
        assert!(!log.borrow().fin);
        // At once, not at the next heartbeat.
        assert!(dropped.elapsed() < Duration::from_secs(1));
    }

    #[actix_rt::test]
    async fn network_removed() {
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(ECHO).await;
        let requestor = REQUESTOR.parse().unwrap();
        let removed = f
            .supervisor
            .lock()
            .await
            .remove_network(&requestor, &f.net_id)
            .unwrap();
        removed.await.unwrap();
        let log = f.log.clone();
        until("the reset", || log.borrow().resets == 1).await;
        let (_, reason) = read_to_close(&mut ws).await;
        assert_eq!(reason, None);
    }

    /// No pong for 10 s, or no answer to our `Close` in 10 s: a reset.
    #[actix_rt::test]
    async fn silent_clients_are_reset() {
        let mut f = Fixture::new("on").await;
        let mut silent = f.connect(ECHO).await;
        let mut no_close = f.connect(BANNER).await;
        let (banner, _) = read_to_close(&mut no_close).await;
        assert_eq!(banner, BANNER_BYTES);
        let log = f.log.clone();
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(log.borrow().resets, 0);
        until("both resets", || log.borrow().resets == 2).await;
        // The silent one got pings, then the end.
        let (data, _) = read_to_close(&mut silent).await;
        assert!(data.is_empty());
    }

    #[actix_rt::test]
    async fn bulk_both_ways() {
        const LEN: usize = 16 * 1024 * 1024;
        let mut f = Fixture::new("on").await;
        f.log.borrow_mut().bulk_len = LEN;
        let ws = f.connect(BULK).await;
        let (mut tx, mut rx) = ws.split();

        let upload = tokio::task::spawn_local(async move {
            let mut sent = 0;
            while sent < LEN {
                let mut frame = vec![0u8; ITEM];
                pattern(sent, &mut frame);
                tx.send(ws::Message::Binary(frame.into())).await.unwrap();
                sent += ITEM;
            }
            tx
        });
        let mut downloaded = Vec::with_capacity(LEN);
        let reason = loop {
            match rx.next().await.unwrap().unwrap() {
                ws::Frame::Binary(bytes) => downloaded.extend_from_slice(&bytes),
                ws::Frame::Close(reason) => break reason,
                ws::Frame::Ping(_) | ws::Frame::Pong(_) => (),
                frame => panic!("unexpected {:?}", frame),
            }
        };
        assert_eq!(reason.unwrap().code, ws::CloseCode::Normal);
        let mut expected = vec![0u8; LEN];
        pattern(0, &mut expected);
        assert!(downloaded == expected, "downloaded bytes differ");

        let mut tx = upload.await.unwrap();
        tx.send(ws::Message::Close(Some(ws::CloseCode::Normal.into())))
            .await
            .unwrap();
        let log = f.log.clone();
        until("the FIN", || log.borrow().fin).await;
        let log = log.borrow();
        assert!(log.received == expected, "uploaded bytes differ");
        assert!(log.largest_write <= VpnTcpWrite::MAX_DATA);
        assert_eq!(log.resets, 0);
    }

    /// A client that does not read stops the stream from the VM.
    #[actix_rt::test]
    async fn stalled_client_bounds_downstream() {
        let mut f = Fixture::new("on").await;
        f.log.borrow_mut().bulk_len = 1 << 30;
        let ws = f.connect(BULK).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let taken = f.log.borrow().bulk_sent;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(f.log.borrow().bulk_sent, taken, "still taking data");
        // Loopback socket buffers hold most of it.
        assert!(
            taken * ITEM < 24 << 20,
            "{} MiB taken",
            (taken * ITEM) >> 20
        );
        drop(ws);
        let log = f.log.clone();
        until("the reset", || log.borrow().resets == 1).await;
    }

    /// An exe-unit that does not take writes stops reading the client, with
    /// at most `upload.writes` writes and `upload.window` bytes on their way.
    async fn bounded_upload(mut f: Fixture, upload: Upload) {
        const LEN: usize = 48 * 1024 * 1024;
        let mut ws = f.connect(STALL).await;
        let client = tokio::task::spawn_local(async move {
            let mut sent = 0;
            while sent < LEN {
                let mut frame = vec![0u8; ITEM];
                pattern(sent, &mut frame);
                ws.send(ws::Message::Binary(frame.into())).await.unwrap();
                sent += ITEM;
            }
            ws
        });
        tokio::time::sleep(Duration::from_secs(2)).await;
        {
            let log = f.log.borrow();
            assert_eq!(log.stalled.len(), upload.writes, "writes on their way");
            assert!(log.received.len() <= upload.window, "bytes on their way");
        }
        assert!(!client.is_finished(), "the whole upload was taken");

        // Released, the last write first, it all goes through in order.
        let log = f.log.clone();
        let release = tokio::task::spawn_local(async move {
            while log.borrow().received.len() < LEN {
                log.borrow_mut().release_last();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            while !log.borrow().stalled.is_empty() {
                log.borrow_mut().release_last();
            }
        });
        let mut ws = client.await.unwrap();
        release.await.unwrap();
        let mut expected = vec![0u8; LEN];
        pattern(0, &mut expected);
        assert!(f.log.borrow().received == expected, "uploaded bytes differ");
        assert_eq!(f.log.borrow().most_stalled, upload.writes);
        let most_on_way = f.log.borrow().most_on_way;
        assert!(
            most_on_way <= upload.window,
            "{} B on their way",
            most_on_way
        );
        ws.send(ws::Message::Close(None)).await.unwrap();
        let log = f.log.clone();
        until("the FIN", || log.borrow().fin).await;
        assert_eq!(log.borrow().resets, 0);
    }

    #[actix_rt::test]
    async fn slow_exe_unit_bounds_upstream() {
        let f = Fixture::new("on").await;
        bounded_upload(f, Upload::MAX).await;
    }

    /// `1` and 1 MiB: one write at a time, as version 1 sent.
    #[actix_rt::test]
    async fn upload_limits_from_the_environment() {
        let f = Fixture::new("on").await;
        std::env::set_var(WRITES_ENV, "1");
        std::env::set_var(WINDOW_ENV, (1 << 20).to_string());
        let upload = Upload::from_env();
        assert_eq!(
            upload,
            Upload {
                writes: 1,
                window: VpnTcpWrite::MAX_DATA
            }
        );
        bounded_upload(f, upload).await;
    }

    #[actix_rt::test]
    async fn upload_limits_are_capped() {
        let _f = Fixture::new("on").await;
        std::env::set_var(WRITES_ENV, "100");
        std::env::set_var(WINDOW_ENV, "x");
        assert_eq!(Upload::from_env(), Upload::MAX);
        std::env::set_var(WRITES_ENV, "0");
        std::env::set_var(WINDOW_ENV, (1u64 << 40).to_string());
        assert_eq!(Upload::from_env(), Upload::MAX);
    }

    /// More client bytes read than the window (a frame comes after the
    /// check): the writes still put at most the window on their way.
    #[test]
    fn writes_stay_in_the_window() {
        let window = VpnTcpWrite::MAX_IN_FLIGHT_DATA;
        let mut s = Session::new("c".into());
        s.upstream = vec![1; window + ITEM];
        let mut writes = Vec::new();
        while let Some(w) = s.next_write(window) {
            writes.push((w.offset, w.data.len(), w.fin));
        }
        let max = VpnTcpWrite::MAX_DATA;
        assert_eq!(writes, [(0, max, false), (max as u64, max, false)]);
        assert_eq!((s.in_flight, s.upstream.len()), (window, ITEM));

        // An answer makes room for the rest, with the FIN.
        s.fin = true;
        let answer = Written {
            end: max as u64,
            len: max,
            took: Duration::ZERO,
            result: Ok(Ok(max as u64)),
        };
        assert_eq!(s.on_written(answer), None);
        let w = s.next_write(window).unwrap();
        assert_eq!((w.offset, w.data.len(), w.fin), (window as u64, ITEM, true));
        assert!(s.next_write(window).is_none());
        assert_eq!(s.in_flight, max + ITEM);
    }

    /// The third write fails while the two before it are still on their
    /// way: their bytes are taken, in order, and the client gets the reset
    /// once their answers came.
    #[actix_rt::test]
    async fn write_fails_in_the_pipeline() {
        const FRAMES: usize = 16;
        let mut f = Fixture::new("on").await;
        let mut ws = f.connect(FAILING).await;
        let started = Instant::now();
        for n in 0..FRAMES {
            let mut frame = vec![0u8; ITEM];
            pattern(n * ITEM, &mut frame);
            ws.send(ws::Message::Binary(frame.into())).await.unwrap();
        }
        let (data, reason) = read_to_close(&mut ws).await;
        assert!(data.is_empty());
        let reason = reason.unwrap().unwrap();
        assert_eq!(reason.code, ws::CloseCode::Error);
        assert_eq!(reason.description.as_deref(), Some("connection reset"));
        // Not before the answers to the two writes before it, which were on
        // their way together.
        let took = started.elapsed();
        assert!(took >= SLOW_ANSWER && took < 2 * SLOW_ANSWER, "{:?}", took);
        let log = f.log.borrow();
        let taken = log.received.len();
        assert!(taken > 0 && taken < FRAMES * ITEM, "{} bytes taken", taken);
        let mut expected = vec![0u8; taken];
        pattern(0, &mut expected);
        assert!(log.received == expected, "taken bytes differ");
        // The exe-unit ended the connection: no reset from us.
        assert_eq!((log.resets, log.fin), (0, false));
    }
}
