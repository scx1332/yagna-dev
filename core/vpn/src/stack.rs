//! The requestor's TCP/IP stack of one VPN network: smoltcp 0.14 on an
//! Ethernet medium, with the TCP connections the requestor opens to the VMs
//! (it does not listen).
//!
//! Frames from the network go in with [`Stack::receive`]; the frames the
//! stack sends come out of the channel of [`Stack::egress_receiver`].
//! smoltcp keeps its own timers (retransmission, delayed ACK, keep-alive,
//! timeout). The stack is polled when a frame comes in, when the
//! application writes, reads or closes, and when the delay smoltcp asks
//! for after a poll has passed; nothing polls it on a fixed tick.
//!
//! A task waiting on a connection (to be connected, for room in the send
//! buffer, for data, for the close) is woken after a poll that changed the
//! connection's socket.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::future::poll_fn;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rand::Rng;
use smoltcp::iface::{Config, Interface, Route, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, CongestionControl, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress,
    IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Packet, Ipv6Packet,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use ya_utils_networking::vpn::Error;

use crate::Result;

/// The interface's MTU, the Ethernet header included.
pub const MTU: usize = 1400;
/// A connect not answered in this long fails.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection that has heard nothing from the VM for this long is
/// aborted (with data to send, or between keep-alives).
pub const TCP_TIMEOUT: Duration = Duration::from_secs(120);
/// An idle connection checks that the VM is still there this often.
pub const TCP_KEEP_ALIVE: Duration = Duration::from_secs(30);
/// How long an ACK may wait for data to go out with it.
pub const TCP_ACK_DELAY: Duration = Duration::from_millis(40);

/// The receive buffer of each TCP connection in bytes. While the websocket
/// of a connection is behind, what the VM sends waits here: once it is
/// full, the TCP window is closed.
pub const RX_BUFFER_ENV: &str = "YA_VPN_TCP_RX_BUFFER";
pub const DEFAULT_RX_BUFFER: usize = 200 * 1024;
/// The largest receive buffer smoltcp takes (its window scale).
const MAX_RX_BUFFER: usize = 1 << 30;

/// The local ports of connections are chosen at random from this one up.
const FIRST_PORT: u16 = 1000;

/// A delay of 0 right after a poll (smoltcp should have done all it could)
/// is taken as this one: the stack is not polled in a loop.
const MIN_POLL_DELAY: Duration = Duration::from_millis(1);

/// [`RX_BUFFER_ENV`], else [`DEFAULT_RX_BUFFER`].
pub fn rx_buffer_from_env() -> usize {
    rx_buffer(std::env::var(RX_BUFFER_ENV).ok().as_deref())
}

fn rx_buffer(value: Option<&str>) -> usize {
    let Some(v) = value else {
        return DEFAULT_RX_BUFFER;
    };
    match v.trim().parse() {
        Ok(n) if (1..=MAX_RX_BUFFER).contains(&n) => n,
        _ => {
            log::warn!(
                "{RX_BUFFER_ENV}={v} is not a number of bytes from 1 to {MAX_RX_BUFFER}, \
                 using {DEFAULT_RX_BUFFER}"
            );
            DEFAULT_RX_BUFFER
        }
    }
}

/// The buffers of a new TCP connection, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpConfig {
    pub rx_buffer: usize,
    pub tx_buffer: usize,
}

/// The endpoints of a TCP connection: the requestor's and the VM's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionMeta {
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
}

impl fmt::Display for ConnectionMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", self.local, self.remote)
    }
}

/// A TCP connection of the stack. Its id is not reused, unlike the handles
/// of smoltcp's sockets and the local ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Connection {
    pub(crate) id: u64,
    pub meta: ConnectionMeta,
}

/// A frame the stack sends, and the VPN address of the node it goes to (for
/// an ARP request: the address asked for; for a reply, the asker's).
#[derive(Debug)]
pub struct Frame {
    pub to: IpAddress,
    pub data: Vec<u8>,
}

/// What [`Stack::poll_recv`] got from a connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Data(Vec<u8>),
    /// The socket is closed (reset, timed out, or closed by both sides) and
    /// all it received has been taken.
    Closed,
    /// The socket is no longer in the stack.
    Gone,
}

/// The TCP/IP stack of one VPN network. Clones share it.
#[derive(Clone)]
pub struct Stack {
    inner: Rc<RefCell<Inner>>,
    timer: Rc<Timer>,
}

struct Inner {
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    conns: HashMap<u64, Conn>,
    /// The local ports of the connections in the stack.
    ports: BTreeSet<u16>,
    next_id: u64,
    tcp: TcpConfig,
    /// smoltcp's time is counted from here.
    epoch: Instant,
    egress: Option<UnboundedReceiver<Frame>>,
    timer_task: Option<JoinHandle<()>>,
    #[cfg(test)]
    polls: u64,
}

struct Conn {
    handle: SocketHandle,
    meta: ConnectionMeta,
    waiters: Vec<Waiter>,
}

/// A task waiting for a change of a socket, and the socket as it saw it.
struct Waiter {
    waker: Waker,
    seen: Seen,
}

/// What of a socket a waiting task looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    state: State,
    recv_queue: usize,
    send_queue: usize,
}

impl Seen {
    fn of(socket: &tcp::Socket) -> Self {
        Seen {
            state: socket.state(),
            recv_queue: socket.recv_queue(),
            send_queue: socket.send_queue(),
        }
    }
}

impl Stack {
    /// A stack with one address, a route to the VPN network, and new TCP
    /// connections made with `tcp`. Its timer runs as a local task.
    pub fn new(
        mac: EthernetAddress,
        address: IpCidr,
        route: Route,
        tcp: TcpConfig,
    ) -> Result<Self> {
        let (tx, rx) = unbounded_channel();
        let mut device = Device {
            rx: VecDeque::new(),
            tx,
        };
        let mut config = Config::new(HardwareAddress::Ethernet(mac));
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, SmolInstant::ZERO);

        let mut added = Ok(());
        iface.update_ip_addrs(|addrs| added = addrs.push(address));
        added.map_err(|a| Error::Other(format!("VPN stack: address {a} not added")))?;
        iface
            .routes_mut()
            .update(|routes| added = routes.push(route).map_err(|r| r.cidr));
        added.map_err(|a| Error::Other(format!("VPN stack: route to {a} not added")))?;

        let stack = Stack {
            inner: Rc::new(RefCell::new(Inner {
                iface,
                device,
                sockets: SocketSet::new(Vec::new()),
                conns: HashMap::new(),
                ports: BTreeSet::new(),
                next_id: 0,
                tcp,
                epoch: Instant::now(),
                egress: Some(rx),
                timer_task: None,
                #[cfg(test)]
                polls: 0,
            })),
            timer: Default::default(),
        };
        let task =
            tokio::task::spawn_local(run_timer(Rc::downgrade(&stack.inner), stack.timer.clone()));
        stack.inner.borrow_mut().timer_task = Some(task);
        Ok(stack)
    }

    pub fn tcp_config(&self) -> TcpConfig {
        self.inner.borrow().tcp
    }

    /// The channel of the frames the stack sends; it can be taken once.
    pub fn egress_receiver(&self) -> Option<UnboundedReceiver<Frame>> {
        self.inner.borrow_mut().egress.take()
    }

    pub fn addresses(&self) -> Vec<IpCidr> {
        self.inner.borrow().iface.ip_addrs().to_vec()
    }

    /// Adds an address to the interface, unless it has it already.
    pub fn add_address(&self, address: IpCidr) -> Result<()> {
        let mut inner = self.inner.borrow_mut();
        if inner.iface.ip_addrs().contains(&address) {
            return Ok(());
        }
        let mut added = Ok(());
        inner.iface.update_ip_addrs(|addrs| {
            let max = addrs.capacity();
            added = addrs.push(address).map_err(|_| {
                Error::Other(format!(
                    "address {address} not added: the VPN has {max} addresses already"
                ))
            });
        });
        added
    }

    /// Takes in a frame from the network, and polls the stack.
    pub fn receive(&self, frame: Vec<u8>) {
        self.inner.borrow_mut().device.rx.push_back(frame);
        self.poll();
    }

    /// Processes the frames that came in, sends what the sockets have to
    /// send, wakes the tasks whose sockets changed, and sets the timer to
    /// smoltcp's next deadline.
    pub fn poll(&self) {
        let woken = {
            let mut inner = self.inner.borrow_mut();
            let inner = &mut *inner;
            let now = Instant::now();
            let smol_now = SmolInstant::from_micros((now - inner.epoch).as_micros() as i64);
            #[cfg(test)]
            {
                inner.polls += 1;
            }
            inner
                .iface
                .poll(smol_now, &mut inner.device, &mut inner.sockets);
            let delay = inner.iface.poll_delay(smol_now, &inner.sockets);
            self.timer
                .set(delay.map(|d| now + Duration::from(d).max(MIN_POLL_DELAY)));
            inner.changed()
        };
        woken.into_iter().for_each(Waker::wake);
    }

    /// Opens a TCP connection to `remote` from the first address of the
    /// interface. The connection is in the stack from now on, also if it
    /// fails, until [`Stack::remove`]; [`Stack::established`] tells how
    /// the connect went.
    pub fn connect(&self, remote: IpEndpoint) -> Result<Connection> {
        let conn = {
            let mut inner = self.inner.borrow_mut();
            let inner = &mut *inner;
            let addr = match inner.iface.ip_addrs().first() {
                Some(cidr) => cidr.address(),
                None => return Err(Error::NetEmpty),
            };
            let port = inner.free_port()?;
            let mut socket = new_socket(&inner.tcp);
            let local = IpListenEndpoint {
                addr: Some(addr),
                port,
            };
            socket
                .connect(inner.iface.context(), remote, local)
                .map_err(|e| Error::ConnectionError(format!("{remote}: {e}")))?;
            let handle = inner.sockets.add(socket);
            let meta = ConnectionMeta {
                local: IpEndpoint::new(addr, port),
                remote,
            };
            inner.add(handle, meta)
        };
        self.poll();
        Ok(conn)
    }

    /// Resolves once the connection is established; fails once it is closed
    /// (the VM refused it, or it timed out) or gone.
    pub async fn established(&self, conn: Connection) -> Result<()> {
        poll_fn(|cx| {
            self.poll_socket(cx, conn, |s| {
                if !s.is_open() {
                    Poll::Ready(Err(Error::SocketClosed))
                } else if s.may_send() {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .map(|r| r.unwrap_or(Err(Error::SocketClosed)))
        })
        .await
    }

    /// Puts all of `data` into the connection's send buffer, waiting for room
    /// as needed; the stack is polled after each write. Resolves once the
    /// last byte is in the buffer.
    pub async fn send(&self, conn: Connection, data: &[u8]) -> Result<()> {
        let mut sent = 0;
        poll_fn(|cx| {
            let mut written = 0;
            let result = self.poll_socket(cx, conn, |s| match s.send_slice(&data[sent..]) {
                Ok(n) => {
                    written = n;
                    if sent + n == data.len() {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }
                Err(e) => Poll::Ready(Err(Error::Other(format!("TCP send: {e}")))),
            });
            sent += written;
            if written > 0 {
                self.poll();
            }
            result.map(|r| r.unwrap_or(Err(Error::SocketClosed)))
        })
        .await
    }

    /// Takes up to `max` bytes of what the connection received; the stack is
    /// polled then, so that the VM learns of the room made. Without data,
    /// the task is woken once there is some or the socket closes. What is
    /// not taken stays in the socket's receive buffer, and the window it
    /// advertises shrinks.
    pub fn poll_recv(&self, cx: &mut Context<'_>, conn: Connection, max: usize) -> Poll<Received> {
        let received = self.poll_socket(cx, conn, |s| {
            if s.can_recv() {
                // The data up to the end of the ring buffer; what wraps
                // around comes with the next call.
                let data = s.recv(|buf| {
                    let n = buf.len().min(max);
                    (n, buf[..n].to_vec())
                });
                Poll::Ready(data.map_or(Received::Closed, Received::Data))
            } else if s.state() == State::Closed {
                Poll::Ready(Received::Closed)
            } else {
                Poll::Pending
            }
        });
        match received {
            Poll::Ready(Some(Received::Data(data))) => {
                self.poll();
                Poll::Ready(Received::Data(data))
            }
            Poll::Ready(received) => Poll::Ready(received.unwrap_or(Received::Gone)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Closes the sending half of the connection: its FIN follows the data
    /// in the send buffer.
    pub fn close(&self, conn: Connection) {
        if self.with(conn, |s| s.close()).is_some() {
            self.poll();
        }
    }

    /// Resets the connection.
    pub fn abort(&self, conn: Connection) {
        if self.with(conn, |s| s.abort()).is_some() {
            self.poll();
        }
    }

    /// Resolves once the connection is closed by both sides (its socket in
    /// TIME-WAIT or closed), or gone.
    pub async fn closed(&self, conn: Connection) {
        poll_fn(|cx| {
            self.poll_socket(cx, conn, |s| {
                if s.is_open() {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .map(|_| ())
        })
        .await
    }

    /// Drops the connection's socket from the stack and frees its port,
    /// without a reset: the stack answers the VM's next segment for it with
    /// one. Tasks waiting on the connection are woken.
    pub fn remove(&self, conn: Connection) {
        let waiters = {
            let mut inner = self.inner.borrow_mut();
            let Some(c) = inner.conns.remove(&conn.id) else {
                return;
            };
            inner.sockets.remove(c.handle);
            inner.ports.remove(&c.meta.local.port);
            c.waiters
        };
        waiters.into_iter().for_each(|w| w.waker.wake());
    }

    /// Whether the connection's socket is in the stack.
    pub fn has(&self, conn: Connection) -> bool {
        self.inner.borrow().conns.contains_key(&conn.id)
    }

    /// Bytes in the connection's send buffer (not sent yet, or sent and not
    /// acknowledged); `None` once the socket is gone.
    pub fn send_queue(&self, conn: Connection) -> Option<usize> {
        self.with(conn, |s| s.send_queue())
    }

    /// The connections in the stack to `ip`.
    pub fn connections_to(&self, ip: IpAddress) -> Vec<Connection> {
        self.inner
            .borrow()
            .conns
            .iter()
            .filter(|(_, c)| c.meta.remote.addr == ip)
            .map(|(id, c)| Connection {
                id: *id,
                meta: c.meta,
            })
            .collect()
    }

    /// Calls `f` with the connection's socket, if it is in the stack. The
    /// stack is not polled.
    pub(crate) fn with<R>(
        &self,
        conn: Connection,
        f: impl FnOnce(&mut tcp::Socket<'static>) -> R,
    ) -> Option<R> {
        let mut inner = self.inner.borrow_mut();
        let inner = &mut *inner;
        let handle = inner.conns.get(&conn.id)?.handle;
        Some(f(inner.sockets.get_mut(handle)))
    }

    /// Calls `f` with the connection's socket; if `f` is pending, the task
    /// is woken after a poll that changes the socket. Ready with `None` once
    /// the socket is gone.
    fn poll_socket<T>(
        &self,
        cx: &mut Context<'_>,
        conn: Connection,
        f: impl FnOnce(&mut tcp::Socket<'static>) -> Poll<T>,
    ) -> Poll<Option<T>> {
        let mut inner = self.inner.borrow_mut();
        let inner = &mut *inner;
        let Some(c) = inner.conns.get_mut(&conn.id) else {
            return Poll::Ready(None);
        };
        let socket = inner.sockets.get_mut::<tcp::Socket>(c.handle);
        match f(socket) {
            Poll::Ready(t) => Poll::Ready(Some(t)),
            Poll::Pending => {
                let seen = Seen::of(socket);
                match c.waiters.iter_mut().find(|w| w.waker.will_wake(cx.waker())) {
                    Some(w) => w.seen = seen,
                    None => c.waiters.push(Waiter {
                        waker: cx.waker().clone(),
                        seen,
                    }),
                }
                Poll::Pending
            }
        }
    }
}

impl Inner {
    fn add(&mut self, handle: SocketHandle, meta: ConnectionMeta) -> Connection {
        self.next_id += 1;
        self.ports.insert(meta.local.port);
        self.conns.insert(
            self.next_id,
            Conn {
                handle,
                meta,
                waiters: Vec::new(),
            },
        );
        Connection {
            id: self.next_id,
            meta,
        }
    }

    /// A port no connection of the stack has, from a random one on.
    fn free_port(&self) -> Result<u16> {
        let count = u32::from(u16::MAX - FIRST_PORT) + 1;
        let start = rand::thread_rng().gen_range(0, count);
        (0..count)
            .map(|i| FIRST_PORT + ((start + i) % count) as u16)
            .find(|port| !self.ports.contains(port))
            .ok_or_else(|| Error::Other("no ports available".into()))
    }

    /// The waiting tasks whose sockets are no longer as they saw them.
    fn changed(&mut self) -> Vec<Waker> {
        let mut woken = Vec::new();
        for c in self.conns.values_mut() {
            if c.waiters.is_empty() {
                continue;
            }
            let now = Seen::of(self.sockets.get(c.handle));
            c.waiters.retain(|w| {
                if w.seen == now {
                    return true;
                }
                woken.push(w.waker.clone());
                false
            });
        }
        woken
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
    }
}

/// A TCP socket as the VPN uses it: smoltcp's congestion control off, no
/// Nagle, ACKs delayed by [`TCP_ACK_DELAY`], and the liveness settings of the
/// stack before (the timeout and keep-alive).
fn new_socket(config: &TcpConfig) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; config.rx_buffer]),
        tcp::SocketBuffer::new(vec![0; config.tx_buffer]),
    );
    socket.set_congestion_control(CongestionControl::None);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(Some(TCP_ACK_DELAY.into()));
    socket.set_timeout(Some(TCP_TIMEOUT.into()));
    socket.set_keep_alive(Some(TCP_KEEP_ALIVE.into()));
    socket
}

/// When the stack wants its next poll.
#[derive(Default)]
struct Timer {
    at: Cell<Option<Instant>>,
    /// Notified when the deadline comes earlier.
    earlier: Notify,
}

impl Timer {
    fn set(&self, at: Option<Instant>) {
        let earlier = match (at, self.at.get()) {
            (Some(new), Some(old)) => new < old,
            (Some(_), None) => true,
            (None, _) => false,
        };
        self.at.set(at);
        if earlier {
            self.earlier.notify_one();
        }
    }
}

/// Polls the stack whenever the deadline smoltcp asked for passes. Ends
/// with the stack.
async fn run_timer(stack: Weak<RefCell<Inner>>, timer: Rc<Timer>) {
    loop {
        let earlier = timer.earlier.notified();
        match timer.at.get() {
            None => earlier.await,
            Some(at) if at > Instant::now() => {
                let _ = tokio::time::timeout_at(at, earlier).await;
            }
            Some(_) => {
                let Some(inner) = stack.upgrade() else {
                    return;
                };
                let timer = timer.clone();
                Stack { inner, timer }.poll();
            }
        }
    }
}

/// The device between smoltcp and the VPN: frames that came in wait in a
/// queue for a poll; frames sent go to the egress channel.
struct Device {
    rx: VecDeque<Vec<u8>>,
    tx: UnboundedSender<Frame>,
}

impl phy::Device for Device {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(RxToken, TxToken<'_>)> {
        let frame = self.rx.pop_front()?;
        Some((RxToken(frame), TxToken(&self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<TxToken<'_>> {
        Some(TxToken(&self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        // Checksums are computed and checked (the default).
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}

struct RxToken(Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct TxToken<'a>(&'a UnboundedSender<Frame>);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut data = vec![0; len];
        let result = f(&mut data);
        match destination(&data) {
            // Fails only once the receiver is gone, with the VPN.
            Some(to) => {
                let _ = self.0.send(Frame { to, data });
            }
            None => log::trace!("VPN stack: frame of {len} B with no destination dropped"),
        }
        result
    }
}

/// The IP address an Ethernet frame goes to: its IP destination, or the
/// target address of an ARP packet.
fn destination(frame: &[u8]) -> Option<IpAddress> {
    let frame = EthernetFrame::new_checked(frame).ok()?;
    match frame.ethertype() {
        EthernetProtocol::Ipv4 => Some(
            Ipv4Packet::new_checked(frame.payload())
                .ok()?
                .dst_addr()
                .into(),
        ),
        EthernetProtocol::Ipv6 => Some(
            Ipv6Packet::new_checked(frame.payload())
                .ok()?
                .dst_addr()
                .into(),
        ),
        EthernetProtocol::Arp => {
            match ArpRepr::parse(&ArpPacket::new_checked(frame.payload()).ok()?).ok()? {
                ArpRepr::EthernetIpv4 {
                    target_protocol_addr,
                    ..
                } => Some(target_protocol_addr.into()),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
impl Stack {
    /// A socket listening on `port`, as a VM's application has; it becomes
    /// the connection of the first client.
    pub(crate) fn listen(&self, port: u16) -> Connection {
        let mut inner = self.inner.borrow_mut();
        let inner = &mut *inner;
        let addr = inner.iface.ip_addrs()[0].address();
        let mut socket = new_socket(&inner.tcp);
        socket.listen(port).unwrap();
        let handle = inner.sockets.add(socket);
        let meta = ConnectionMeta {
            local: IpEndpoint::new(addr, port),
            remote: IpEndpoint::new(IpAddress::v4(0, 0, 0, 0), 0),
        };
        inner.add(handle, meta)
    }

    pub(crate) fn state(&self, conn: Connection) -> Option<State> {
        self.with(conn, |s| s.state())
    }

    /// How many times the stack was polled.
    pub(crate) fn polls(&self) -> u64 {
        self.inner.borrow().polls
    }

    pub(crate) fn socket_count(&self) -> usize {
        self.inner.borrow().sockets.iter().count()
    }

    pub(crate) fn capabilities(&self) -> DeviceCapabilities {
        use smoltcp::phy::Device as _;
        self.inner.borrow().device.capabilities()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rx_buffer_override() {
        assert_eq!(DEFAULT_RX_BUFFER, 204800);
        assert_eq!(rx_buffer(None), DEFAULT_RX_BUFFER);
        assert_eq!(rx_buffer(Some("65536")), 65536);
        assert_eq!(rx_buffer(Some(" 1048576\n")), 1048576);
        assert_eq!(rx_buffer(Some("1 MiB")), DEFAULT_RX_BUFFER);
        assert_eq!(rx_buffer(Some("0")), DEFAULT_RX_BUFFER);
        assert_eq!(
            rx_buffer(Some(&(MAX_RX_BUFFER + 1).to_string())),
            DEFAULT_RX_BUFFER
        );
    }

    /// The limits smoltcp 0.14 fixes at build time: a neighbour per provider
    /// of a VPN of several hundred, the addresses `AddAddress` can add, and
    /// the route to the VPN network.
    #[test]
    fn interface_limits() {
        assert_eq!(smoltcp::config::IFACE_NEIGHBOR_CACHE_COUNT, 1024);
        assert_eq!(smoltcp::config::IFACE_MAX_ADDR_COUNT, 8);
        assert_eq!(smoltcp::config::IFACE_MAX_ROUTE_COUNT, 2);
    }

    #[actix_rt::test]
    async fn addresses_up_to_the_limit() {
        let ip = |i| IpCidr::new(IpAddress::v4(10, 0, 0, i), 24);
        let route = Route {
            cidr: IpCidr::new(IpAddress::v4(10, 0, 0, 0), 24),
            via_router: IpAddress::v4(10, 0, 0, 1),
            preferred_until: None,
            expires_at: None,
        };
        let tcp = TcpConfig {
            rx_buffer: 1024,
            tx_buffer: 1024,
        };
        let stack = Stack::new(
            EthernetAddress([0xA0, 0x13, 10, 0, 0, 1]),
            ip(1),
            route,
            tcp,
        )
        .unwrap();
        // Adding one it has changes nothing.
        stack.add_address(ip(1)).unwrap();
        for i in 2..=8 {
            stack.add_address(ip(i)).unwrap();
        }
        assert_eq!(stack.addresses().len(), 8);
        assert!(stack.add_address(ip(9)).is_err());
        assert_eq!(stack.addresses().len(), 8);
    }
}
