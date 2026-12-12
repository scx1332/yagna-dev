//! One send budget per peer, shared by the peer's TCP connections.
//!
//! The VPN's TCP stack (smoltcp 0.8) has no congestion control: a connection
//! sends what its send buffer holds as fast as the peer's window allows. All
//! connections to a peer share one push queue in the net (1024 frames),
//! which drops what does not fit, and each lost segment costs a resend of
//! everything after it. So the bytes a peer's connections keep in their send
//! buffers (not sent yet, or not acknowledged) are limited together: with
//! `n` active connections each may hold `max(FLOOR, budget / n)`. A
//! connection is active while a write is in progress on it or its send
//! buffer is not empty. A writer whose share is used waits until an ACK
//! frees room ([`SendBudgets::wake`]), a connection of its peer ends, or
//! [`TICK`] passes.

use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use smoltcp::iface::SocketHandle;
use smoltcp::wire::IpAddress;
use tokio::sync::Notify;

use ya_utils_networking::vpn::stack::Connection;

/// The budget per peer in bytes; 0 turns it off (and keeps the stack's
/// 128 KiB send buffers).
pub const BUDGET_ENV: &str = "YA_VPN_PEER_SEND_BUDGET";
pub const DEFAULT_BUDGET: usize = 512 * 1024;

/// The least a connection may hold, however many share the budget: every
/// connection makes progress.
pub const FLOOR: usize = 4 * 1024;

/// A waiting writer looks again after this long, also when nothing woke it.
pub const TICK: Duration = Duration::from_millis(250);

/// [`BUDGET_ENV`], else [`DEFAULT_BUDGET`].
pub fn from_env() -> usize {
    match std::env::var(BUDGET_ENV) {
        Ok(v) => v.trim().parse().unwrap_or_else(|_| {
            log::warn!("{BUDGET_ENV}={v} is not a number of bytes, using {DEFAULT_BUDGET}");
            DEFAULT_BUDGET
        }),
        Err(_) => DEFAULT_BUDGET,
    }
}

/// What each of `active` connections may hold in its send buffer.
pub fn share(budget: usize, active: usize) -> usize {
    (budget / active.max(1)).max(FLOOR)
}

/// What the writer of a connection is doing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Writer {
    /// No write in progress.
    #[default]
    Idle,
    /// Putting data into the send buffer.
    Writing,
    /// Waiting for room in its share.
    Waiting,
}

#[derive(Default)]
struct Conn {
    writer: Writer,
    wake: Rc<Notify>,
}

/// The send budgets of the peers (remote IP addresses) of one VPN. A
/// connection is known by its socket handle and its endpoints: the stack
/// reuses the handle of a closed socket.
pub struct SendBudgets {
    budget: usize,
    peers: HashMap<IpAddress, HashMap<Connection, Conn>>,
    /// Writers in [`Writer::Waiting`].
    waiting: usize,
}

impl SendBudgets {
    /// `budget` 0: no budget; connections are not even tracked.
    pub fn new(budget: usize) -> Self {
        SendBudgets {
            budget,
            peers: Default::default(),
            waiting: 0,
        }
    }

    pub fn budget(&self) -> usize {
        self.budget
    }

    pub fn is_on(&self) -> bool {
        self.budget > 0
    }

    pub fn add(&mut self, conn: Connection) {
        if self.is_on() {
            let conns = self.peers.entry(conn.meta.remote.addr).or_default();
            conns.insert(conn, Conn::default());
        }
    }

    /// Forgets a connection. The waiting writers of its peer look again:
    /// their share has grown (and the connection's own writer stops waiting).
    pub fn remove(&mut self, conn: Connection) {
        let peer = conn.meta.remote.addr;
        let Some(conns) = self.peers.get_mut(&peer) else {
            return;
        };
        for c in conns.values().filter(|c| c.writer == Writer::Waiting) {
            c.wake.notify_one();
        }
        if let Some(c) = conns.remove(&conn) {
            if c.writer == Writer::Waiting {
                self.waiting -= 1;
            }
        }
        if conns.is_empty() {
            self.peers.remove(&peer);
        }
    }

    /// Sets what the connection's writer does; gives the notification that
    /// wakes it, or `None` for a connection not tracked.
    pub fn set(&mut self, conn: Connection, writer: Writer) -> Option<Rc<Notify>> {
        let c = self.peers.get_mut(&conn.meta.remote.addr)?.get_mut(&conn)?;
        match (c.writer, writer) {
            (Writer::Waiting, Writer::Waiting) => {}
            (Writer::Waiting, _) => self.waiting -= 1,
            (_, Writer::Waiting) => self.waiting += 1,
            _ => {}
        }
        c.writer = writer;
        Some(c.wake.clone())
    }

    /// The bytes the connection may add to its send buffer now; `None` (no
    /// limit) for a connection not tracked. `send_queue` gives the bytes in
    /// a socket's send buffer.
    pub fn allowance(
        &self,
        conn: Connection,
        send_queue: impl Fn(SocketHandle) -> Option<usize>,
    ) -> Option<usize> {
        let conns = self.peers.get(&conn.meta.remote.addr)?;
        conns.get(&conn)?;
        let (share, queued) = self.queues(conns, &send_queue);
        let own = queued
            .iter()
            .find(|(c, _)| *c == conn)
            .map_or(0, |(_, q)| *q);
        Some(share.saturating_sub(own))
    }

    /// Wakes the waiting writers that have room in their share again. Called
    /// after the stack took incoming frames: their ACKs free room.
    pub fn wake(&self, send_queue: impl Fn(SocketHandle) -> Option<usize>) {
        if self.waiting == 0 {
            return;
        }
        for conns in self.peers.values() {
            if conns.values().all(|c| c.writer != Writer::Waiting) {
                continue;
            }
            let (share, queued) = self.queues(conns, &send_queue);
            for (conn, q) in queued {
                let c = &conns[&conn];
                if c.writer == Writer::Waiting && q < share {
                    c.wake.notify_one();
                }
            }
        }
    }

    /// The share of a peer's connections now, and what each one holds.
    fn queues(
        &self,
        conns: &HashMap<Connection, Conn>,
        send_queue: &impl Fn(SocketHandle) -> Option<usize>,
    ) -> (usize, Vec<(Connection, usize)>) {
        let queued: Vec<_> = conns
            .keys()
            .map(|c| (*c, send_queue(c.handle).unwrap_or(0)))
            .collect();
        let active = queued
            .iter()
            .filter(|(c, q)| *q > 0 || conns[c].writer != Writer::Idle)
            .count();
        (share(self.budget, active), queued)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures::FutureExt;
    use smoltcp::socket::{UdpPacketMetadata, UdpSocket, UdpSocketBuffer};
    use smoltcp::wire::{IpEndpoint, Ipv4Address};
    use ya_utils_networking::vpn::stack::connection::ConnectionMeta;
    use ya_utils_networking::vpn::stack::interface::tun_iface;
    use ya_utils_networking::vpn::Protocol;

    use super::*;

    const KIB: usize = 1024;

    /// A connection from 10.0.0.1 to each 10.0.0.`peer`, on distinct sockets.
    fn conns(peers: &[u8]) -> Vec<Connection> {
        let mut iface = tun_iface(1400);
        let at = |ip, port| IpEndpoint::new(Ipv4Address::new(10, 0, 0, ip).into(), port);
        (1000..)
            .zip(peers)
            .map(|(port, peer)| {
                let buf = || UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY], vec![0; 1]);
                let handle = iface.add_socket(UdpSocket::new(buf(), buf()));
                let meta = ConnectionMeta::new(Protocol::Tcp, at(1, port), at(*peer, 22));
                Connection { handle, meta }
            })
            .collect()
    }

    /// Send queues the test sets by hand.
    #[derive(Default)]
    struct Queues(RefCell<HashMap<SocketHandle, usize>>);

    impl Queues {
        fn set(&self, c: Connection, bytes: usize) {
            self.0.borrow_mut().insert(c.handle, bytes);
        }

        fn get(&self) -> impl Fn(SocketHandle) -> Option<usize> + '_ {
            move |h| Some(self.0.borrow().get(&h).copied().unwrap_or(0))
        }
    }

    #[test]
    fn shares() {
        assert_eq!(share(512 * KIB, 1), 512 * KIB);
        assert_eq!(share(512 * KIB, 8), 64 * KIB);
        assert_eq!(share(512 * KIB, 200), FLOOR);
        assert_eq!(share(512 * KIB, 0), 512 * KIB);

        let c = conns(&[2, 2, 2, 3]);
        let other = c[3];
        let q = Queues::default();
        let mut b = SendBudgets::new(512 * KIB);
        c.iter().for_each(|c| b.add(*c));

        // Alone: the whole budget, less what it holds.
        b.set(c[0], Writer::Writing);
        q.set(c[0], 100 * KIB);
        assert_eq!(b.allowance(c[0], q.get()), Some(412 * KIB));
        // An idle connection with bytes in flight is active; one with none,
        // and a connection to another peer, are not.
        q.set(c[1], 50 * KIB);
        q.set(other, 300 * KIB);
        assert_eq!(b.allowance(c[0], q.get()), Some(156 * KIB));
        // A third writer: a third each; over its share, nothing.
        b.set(c[2], Writer::Writing);
        assert_eq!(b.allowance(c[2], q.get()), Some(512 * KIB / 3));
        q.set(c[0], 200 * KIB);
        assert_eq!(b.allowance(c[0], q.get()), Some(0));
        // Not tracked: no limit.
        b.remove(c[1]);
        assert_eq!(b.allowance(c[1], q.get()), None);
    }

    #[test]
    fn waiters_wake_on_ack_and_disconnect() {
        let c = conns(&[2, 2]);
        let q = Queues::default();
        let mut b = SendBudgets::new(64 * KIB);
        for &c in &c {
            b.add(c);
            b.set(c, Writer::Writing);
            q.set(c, 32 * KIB);
        }
        assert_eq!(b.allowance(c[0], q.get()), Some(0));

        let wake = b.set(c[0], Writer::Waiting).unwrap();
        let mut woken = Box::pin(wake.notified());
        assert!(woken.as_mut().now_or_never().is_none());
        b.wake(q.get());
        assert!(woken.as_mut().now_or_never().is_none(), "no room yet");
        // An ACK frees 2 KiB.
        q.set(c[0], 30 * KIB);
        b.wake(q.get());
        assert!(woken.as_mut().now_or_never().is_some());

        // Full again; the other connection ends: its share is free.
        q.set(c[0], 32 * KIB);
        let mut woken = Box::pin(wake.notified());
        assert!(woken.as_mut().now_or_never().is_none());
        b.remove(c[1]);
        assert!(woken.as_mut().now_or_never().is_some());
        assert_eq!(b.allowance(c[0], q.get()), Some(32 * KIB));
    }
}
