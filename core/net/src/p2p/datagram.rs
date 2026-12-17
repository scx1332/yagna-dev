//! VPN packets as QUIC datagrams (`YA_NET_VPN_DATAGRAMS`).
//!
//! The push stream of a (caller, callee) pair ([`super::transport`]) stays
//! the control channel and the fallback. On it the sender binds each push
//! address once: a no-reply `CallRequest` to [`BIND_ADDRESS`] whose data is
//! the address. The receiver checks it as it checks a push on that stream
//! and answers on the stream's return half, which nothing else uses: a
//! `CallReply` with a 2-byte channel ID, or an error. From then on, pushes to
//! that address that fit go as datagrams on the stream's connection:
//!
//! ```text
//! kind (1 B, KIND_PUSH) | channel (u16 BE) | push data
//! ```
//!
//! The channel stands for (caller, callee, address), so a datagram carries
//! exactly the authorization a push on the stream carries. A channel lives as
//! long as its stream. Datagrams go into the stream's queue of pushes, so the
//! net thread delivers both in the order they arrive.
//!
//! Mixed versions: an older receiver, or one with `off`, finishes the return
//! half at once and skips the bind as an unknown address; the sender then
//! keeps everything of that stream on the stream. An older sender never
//! binds.
//!
//! A push that does not fit, or comes before its bind is answered, goes on
//! the stream; for VPN frames [`super::router`] may drop an oversized one
//! with an ICMP error instead, and clamps the MSS of TCP SYNs.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use golem_p2p::iroh::endpoint::SendDatagramError;
use golem_p2p::Connection;

use super::data::DataChannel;
use super::router::{self, IcmpRate, Limit};
use super::service::public_address;
use crate::config::VpnDatagramMode;

/// The GSB address of a bind request on a push stream.
pub(super) const BIND_ADDRESS: &str = "/_dgram/bind";
/// The first byte of a datagram: a push on a bound channel.
pub(super) const KIND_PUSH: u8 = 0x01;
pub(super) const HEADER: usize = 3;
/// Channels per connection; further binds are refused.
pub(super) const MAX_CHANNELS: usize = 64;
/// noq's default datagram send buffer; golem-p2p does not change it.
const SEND_BUFFER: usize = 1024 * 1024;
/// A datagram is dropped, not queued, while more than this waits to be
/// sent: noq would queue up to [`SEND_BUFFER`] before dropping the oldest,
/// which at a few MiB/s is a delay the VPN's TCP would take for a dead path.
const QUEUE_CAP: usize = 128 * 1024;
/// Datagrams taken from the connection at once.
const READ_BATCH: usize = 32;

pub(super) fn encode(channel: u16, payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(HEADER + payload.len());
    b.put_u8(KIND_PUSH);
    b.put_u16(channel);
    b.put_slice(payload);
    b.freeze()
}

pub(super) fn decode(datagram: &[u8]) -> Option<(u16, &[u8])> {
    match datagram {
        [KIND_PUSH, hi, lo, payload @ ..] => Some((u16::from_be_bytes([*hi, *lo]), payload)),
        _ => None,
    }
}

/// Shared by the push streams and the readers of one endpoint.
pub(super) struct Datagrams {
    mode: VpnDatagramMode,
    /// `YA_NET_VPN_DATAGRAM_LIMIT`: caps the largest frame sent as one.
    cap: Option<usize>,
    /// Receiving: the channels of each connection, by `stable_id`.
    connections: Mutex<HashMap<usize, Arc<Mutex<Channels>>>>,
    pub(super) counters: Counters,
}

impl Datagrams {
    pub(super) fn new(mode: VpnDatagramMode, cap: Option<usize>) -> Arc<Self> {
        Arc::new(Datagrams {
            mode,
            cap,
            connections: Default::default(),
            counters: Default::default(),
        })
    }

    pub(super) fn mode(&self) -> VpnDatagramMode {
        self.mode
    }

    /// L: the largest push that fits in a datagram of at most `max` bytes.
    fn frame_limit(&self, max: usize) -> usize {
        let limit = max.saturating_sub(HEADER);
        self.cap.map_or(limit, |cap| limit.min(cap))
    }

    /// The limit every path allows.
    fn floor(&self) -> usize {
        self.cap.map_or(router::FLOOR, |cap| cap.min(router::FLOOR))
    }

    /// The channel table of `conn`, and whether it is new (no reader yet).
    fn channels(&self, conn: &Connection) -> (Arc<Mutex<Channels>>, bool) {
        let mut connections = lock(&self.connections);
        let mut new = false;
        let table = connections.entry(conn.stable_id()).or_insert_with(|| {
            new = true;
            Default::default()
        });
        (table.clone(), new)
    }

    /// Forgets the channels of a closed connection.
    fn forget(&self, id: usize, table: &Arc<Mutex<Channels>>) {
        let mut connections = lock(&self.connections);
        if connections.get(&id).is_some_and(|t| Arc::ptr_eq(t, table)) {
            connections.remove(&id);
        }
        lock(table).map.clear();
    }

    /// Hands the datagrams of a batch to their streams' queues.
    fn deliver(&self, table: &Mutex<Channels>, batch: &mut [Bytes], data_peer: bool) {
        let c = &self.counters;
        let channels = lock(table);
        for datagram in batch {
            let datagram = std::mem::take(datagram);
            // A data channel endpoint cannot bind (its GSB streams are
            // reset); this is a second fence.
            if data_peer {
                c.add(&c.dropped_data_peer);
                continue;
            }
            let Some((id, payload)) = decode(&datagram) else {
                c.add(&c.dropped_kind);
                continue;
            };
            let Some(channel) = channels.map.get(&id) else {
                c.add(&c.dropped_channel);
                continue;
            };
            match channel
                .pushes
                .try_send((channel.address.clone(), payload.to_vec()))
            {
                Ok(()) => c.add(&c.received),
                Err(_) => c.add(&c.dropped_queue),
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Counters of this node, for the log line at the end of a push stream.
#[derive(Default)]
pub(super) struct Counters {
    pub(super) sent: AtomicU64,
    /// Not sent: more than the cap waited in the send buffer.
    pub(super) send_dropped: AtomicU64,
    /// On the stream before the bind was answered, or after it was refused.
    pub(super) stream_unbound: AtomicU64,
    /// On the stream: the peer takes no datagrams (older, `off`), or the
    /// connection has none.
    pub(super) stream_no_datagrams: AtomicU64,
    /// On the stream: larger than the limit.
    pub(super) stream_too_big: AtomicU64,
    /// Dropped as too big; an ICMP error went to the sender.
    pub(super) icmp: AtomicU64,
    pub(super) mss_clamped: AtomicU64,
    pub(super) binds_sent: AtomicU64,
    pub(super) binds_refused: AtomicU64,
    pub(super) received: AtomicU64,
    pub(super) dropped_kind: AtomicU64,
    pub(super) dropped_channel: AtomicU64,
    pub(super) dropped_data_peer: AtomicU64,
    pub(super) dropped_queue: AtomicU64,
    pub(super) binds_answered: AtomicU64,
}

impl Counters {
    fn add(&self, counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
}

impl fmt::Display for Counters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = Counters::get;
        write!(
            f,
            "sent {} (dropped, send buffer full: {}); on the stream: {} unbound, {} no datagrams, \
             {} too big; ICMP sent {}; MSS clamped {}; binds sent {}, refused {}, answered {}; \
             received {} (dropped: {} unknown kind, {} unknown channel, {} data endpoint, \
             {} queue full)",
            g(&self.sent),
            g(&self.send_dropped),
            g(&self.stream_unbound),
            g(&self.stream_no_datagrams),
            g(&self.stream_too_big),
            g(&self.icmp),
            g(&self.mss_clamped),
            g(&self.binds_sent),
            g(&self.binds_refused),
            g(&self.binds_answered),
            g(&self.received),
            g(&self.dropped_kind),
            g(&self.dropped_channel),
            g(&self.dropped_data_peer),
            g(&self.dropped_queue),
        )
    }
}

/// Where the datagrams of one channel go.
struct Channel {
    /// The local `/public/...` address.
    address: String,
    pushes: mpsc::Sender<(String, Vec<u8>)>,
}

/// The channels of one connection.
#[derive(Default)]
pub(super) struct Channels {
    map: HashMap<u16, Channel>,
    /// IDs go round, so a freed one comes back only after 65536 binds:
    /// datagrams still on the way for an old channel do not reach a new one.
    next: u16,
}

impl Channels {
    fn bind(
        &mut self,
        address: String,
        pushes: mpsc::Sender<(String, Vec<u8>)>,
    ) -> Result<u16, String> {
        if self.map.len() >= MAX_CHANNELS {
            return Err(format!(
                "more than {MAX_CHANNELS} channels on the connection"
            ));
        }
        loop {
            let id = self.next;
            self.next = self.next.wrapping_add(1);
            if let std::collections::hash_map::Entry::Vacant(e) = self.map.entry(id) {
                e.insert(Channel { address, pushes });
                return Ok(id);
            }
        }
    }
}

/// The receiving side of one push stream's channels (`recv` and `on`).
/// Dropped when the stream ends, it removes them.
pub(super) struct Binder {
    dg: Arc<Datagrams>,
    conn: Connection,
    data: Arc<DataChannel>,
    table: Option<Arc<Mutex<Channels>>>,
    /// Local address -> channel, of this stream.
    bound: HashMap<String, u16>,
}

impl Binder {
    pub(super) fn new(dg: Arc<Datagrams>, conn: Connection, data: Arc<DataChannel>) -> Self {
        Binder {
            dg,
            conn,
            data,
            table: None,
            bound: HashMap::new(),
        }
    }

    pub(super) fn has_channels(&self) -> bool {
        !self.bound.is_empty()
    }

    pub(super) fn counters(&self) -> &Counters {
        &self.dg.counters
    }

    /// A channel for the checked local `address`, whose datagrams go to
    /// `pushes`; or why not.
    pub(super) fn bind(
        &mut self,
        address: String,
        pushes: &mpsc::Sender<(String, Vec<u8>)>,
    ) -> Result<u16, String> {
        let id = match self.bound.get(&address) {
            Some(&id) => id,
            None => {
                let id = lock(&self.table()).bind(address.clone(), pushes.clone())?;
                self.bound.insert(address, id);
                id
            }
        };
        self.dg.counters.add(&self.dg.counters.binds_answered);
        Ok(id)
    }

    /// The connection's channel table; the first bind on a connection
    /// starts its reader.
    fn table(&mut self) -> Arc<Mutex<Channels>> {
        if let Some(table) = &self.table {
            return table.clone();
        }
        let (table, new) = self.dg.channels(&self.conn);
        if new {
            tokio::spawn(read(
                self.dg.clone(),
                self.conn.clone(),
                table.clone(),
                self.data.clone(),
            ));
        }
        self.table = Some(table.clone());
        table
    }
}

impl Drop for Binder {
    fn drop(&mut self) {
        if let Some(table) = &self.table {
            let mut table = lock(table);
            for id in self.bound.values() {
                table.map.remove(id);
            }
        }
    }
}

/// Reads the datagrams of a connection until it closes. One task per
/// connection, one queue per stream: the order they came in is kept.
async fn read(
    dg: Arc<Datagrams>,
    conn: Connection,
    table: Arc<Mutex<Channels>>,
    data: Arc<DataChannel>,
) {
    let mut batch = vec![Bytes::new(); READ_BATCH];
    while let Ok(n) = conn.iroh_connection().read_many_datagrams(&mut batch).await {
        let data_peer =
            data.gate_enabled() && data.admissions().is_data_peer(&conn.remote_endpoint_id());
        dg.deliver(&table, &mut batch[..n], data_peer);
    }
    dg.forget(conn.stable_id(), &table);
}

/// The receiver's answer to a bind, read from the return half.
#[derive(Debug)]
pub(super) enum BindReply {
    Bound(u64, u16),
    Refused(u64, String),
    /// The return half ended.
    Closed,
}

/// What the push stream does with one push.
pub(super) enum Route {
    /// Sent as a datagram, or dropped as the unreliable channel may.
    Done,
    /// Onto the stream.
    Stream,
    /// Onto the stream, after the bind request with this ID.
    Bind(u64),
    /// Dropped as too big: this ICMP error goes to the local `address`.
    Icmp { address: String, frame: Vec<u8> },
    /// The receiving side of the stream is gone: open a new one.
    Gone,
}

#[derive(Clone, Copy)]
enum State {
    Unbound,
    Pending,
    Bound(u16),
    Refused,
}

struct Target {
    state: State,
    /// For VPN frame addresses: where an ICMP error for the local sender
    /// goes, and whether that sender can use one.
    vpn: Option<(String, bool)>,
}

impl Target {
    fn new(address: &str) -> Self {
        let vpn = public_address(address).and_then(|(_, local)| {
            let can_pmtud = !crate::vpn::is_local_stack(router::vpn_net(&local)?);
            Some((local, can_pmtud))
        });
        Target {
            state: State::Unbound,
            vpn,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Peer {
    Unknown,
    /// Has answered a bind.
    Answers,
    /// Finished the return half without answering: takes no datagrams.
    NoDatagrams,
}

/// Aborts the task when dropped.
pub(super) struct AbortOnDrop(pub(super) AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The sending side of one push stream's channels (`on`).
pub(super) struct Sender {
    conn: Connection,
    replies: mpsc::UnboundedReceiver<BindReply>,
    /// The task reading `replies` from the stream's return half.
    _reader: AbortOnDrop,
    peer: Peer,
    targets: HashMap<String, Target>,
    /// Request ID -> address, of unanswered binds.
    pending: HashMap<u64, String>,
    next_bind: u64,
    limit: Limit,
    icmp: IcmpRate,
}

impl Sender {
    pub(super) fn new(
        conn: Connection,
        replies: mpsc::UnboundedReceiver<BindReply>,
        reader: AbortHandle,
    ) -> Self {
        let now = Instant::now();
        Sender {
            conn,
            replies,
            _reader: AbortOnDrop(reader),
            peer: Peer::Unknown,
            targets: HashMap::new(),
            pending: HashMap::new(),
            next_bind: 1,
            limit: Limit::new(now),
            icmp: IcmpRate::new(now),
        }
    }

    /// Decides what happens to `push` (`address`, `data`); may clamp the MSS
    /// in `data`, or send it as a datagram.
    pub(super) fn route(
        &mut self,
        dg: &Datagrams,
        address: &str,
        data: &mut [u8],
        now: Instant,
    ) -> Route {
        let c = &dg.counters;
        if self.take_replies(c) {
            return Route::Gone;
        }
        if self.peer == Peer::NoDatagrams {
            c.add(&c.stream_no_datagrams);
            return Route::Stream;
        }
        let Some(max) = self.conn.iroh_connection().max_datagram_size() else {
            c.add(&c.stream_no_datagrams);
            return Route::Stream;
        };
        let limit = dg.frame_limit(max);
        self.limit.sample(limit, now);
        let settled = self.limit.settled(now);

        if !self.targets.contains_key(address) {
            self.targets
                .insert(address.to_string(), Target::new(address));
        }
        let target = self.targets.get_mut(address).expect("inserted above");
        if target.vpn.is_some() {
            // Before the limit first settles, what every path allows.
            let clamp = self.limit.for_mss().unwrap_or_else(|| dg.floor());
            if router::clamp_mss(data, clamp) {
                c.add(&c.mss_clamped);
            }
        }
        let channel = match target.state {
            State::Bound(channel) => channel,
            State::Unbound => {
                let id = self.next_bind;
                self.next_bind += 1;
                self.pending.insert(id, address.to_string());
                target.state = State::Pending;
                c.add(&c.binds_sent);
                c.add(&c.stream_unbound);
                return Route::Bind(id);
            }
            State::Pending | State::Refused => {
                c.add(&c.stream_unbound);
                return Route::Stream;
            }
        };

        if data.len() <= limit {
            // `None`: the limit dropped since it was read.
            if let Some(route) = send(&self.conn, c, channel, data) {
                return route;
            }
        }
        if let Some((local, can_pmtud)) = &target.vpn {
            let icmp = router::too_big(data, limit, settled, *can_pmtud, &mut self.icmp, now);
            if let Some(frame) = icmp {
                c.add(&c.icmp);
                return Route::Icmp {
                    address: local.clone(),
                    frame,
                };
            }
        }
        c.add(&c.stream_too_big);
        Route::Stream
    }

    /// Takes the answers that came since the last push. True if the
    /// stream's receiving side is gone.
    fn take_replies(&mut self, c: &Counters) -> bool {
        loop {
            let reply = match self.replies.try_recv() {
                Ok(reply) => reply,
                Err(mpsc::error::TryRecvError::Empty) => return false,
                Err(mpsc::error::TryRecvError::Disconnected) => BindReply::Closed,
            };
            let (id, state) = match reply {
                BindReply::Bound(id, channel) => (id, State::Bound(channel)),
                BindReply::Refused(id, why) => {
                    log::debug!("Net: datagram channel refused: {why}");
                    c.add(&c.binds_refused);
                    (id, State::Refused)
                }
                // After answers, the receiver ended the stream (no one reads
                // it, or the channels, any more). Before any, it is one that
                // takes no datagrams.
                BindReply::Closed if self.peer == Peer::Answers => return true,
                BindReply::Closed => {
                    self.peer = Peer::NoDatagrams;
                    return false;
                }
            };
            self.peer = Peer::Answers;
            if let Some(target) = self
                .pending
                .remove(&id)
                .and_then(|address| self.targets.get_mut(&address))
            {
                target.state = state;
            }
        }
    }
}

/// Sends one datagram; `None` if it is too large after all.
fn send(conn: &Connection, c: &Counters, channel: u16, data: &[u8]) -> Option<Route> {
    let conn = conn.iroh_connection();
    if SEND_BUFFER.saturating_sub(conn.datagram_send_buffer_space()) > QUEUE_CAP {
        c.add(&c.send_dropped);
        return Some(Route::Done);
    }
    match conn.send_datagram(encode(channel, data)) {
        Ok(()) => {
            c.add(&c.sent);
            Some(Route::Done)
        }
        Err(SendDatagramError::TooLarge) => None,
        Err(SendDatagramError::ConnectionLost(_)) => Some(Route::Gone),
        Err(_) => {
            c.add(&c.stream_no_datagrams);
            Some(Route::Stream)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header() {
        let d = encode(0x1234, b"frame");
        assert_eq!(&d[..], b"\x01\x12\x34frame");
        assert_eq!(decode(&d), Some((0x1234, &b"frame"[..])));
        assert_eq!(decode(b"\x01\x00\x07"), Some((7, &b""[..])));
        for bad in [
            &b""[..],
            b"\x01",
            b"\x01\x00",
            b"\x02\x00\x01x",
            b"\x00\x00\x01x",
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn channel_ids_and_limits() {
        let (tx, _rx) = mpsc::channel(1);
        let mut channels = Channels::default();
        let ids: Vec<_> = (0..MAX_CHANNELS)
            .map(|i| channels.bind(format!("/public/a{i}"), tx.clone()).unwrap())
            .collect();
        assert_eq!(ids, (0..MAX_CHANNELS as u16).collect::<Vec<_>>());
        assert!(channels.bind("/public/b".into(), tx.clone()).is_err());
        // A freed ID is not given out again soon.
        channels.map.remove(&3);
        assert_eq!(channels.bind("/public/c".into(), tx.clone()), Ok(64));
        // Round the clock, IDs in use are skipped.
        channels.map.remove(&64);
        channels.next = u16::MAX;
        assert_eq!(channels.bind("/public/d".into(), tx.clone()), Ok(u16::MAX));
        channels.map.remove(&0);
        assert_eq!(channels.bind("/public/e".into(), tx.clone()), Ok(0));
        channels.map.remove(&5);
        assert_eq!(channels.bind("/public/f".into(), tx), Ok(3));
    }

    #[test]
    fn limits_and_the_cap() {
        let dg = Datagrams::new(VpnDatagramMode::On, None);
        assert_eq!(dg.frame_limit(1414), 1411);
        assert_eq!(dg.floor(), router::FLOOR);
        let dg = Datagrams::new(VpnDatagramMode::On, Some(1100));
        assert_eq!(dg.frame_limit(1414), 1100);
        assert_eq!(dg.frame_limit(1000), 997);
        assert_eq!(dg.floor(), 1100);
    }

    #[test]
    fn vpn_targets() {
        let id = "0x1111111111111111111111111111111111111111";
        let t = Target::new(&format!("/udp/net/{id}/vpn/dgram-test-target/raw"));
        assert_eq!(
            t.vpn,
            Some(("/public/vpn/dgram-test-target/raw".into(), true))
        );
        let _stack = crate::vpn::local_stack("dgram-test-own-stack");
        let t = Target::new(&format!("/udp/net/{id}/vpn/dgram-test-own-stack/raw"));
        assert_eq!(
            t.vpn,
            Some(("/public/vpn/dgram-test-own-stack/raw".into(), false))
        );
        assert_eq!(Target::new(&format!("/udp/net/{id}/x")).vpn, None);
    }
}
