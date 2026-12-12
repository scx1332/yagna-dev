//! Experimental VPN TCP proxy, `YA_VPN_TCP_PROXY=on` (default `off`).
//!
//! The requestor sends the bytes of a TCP connection to this VM over GSB
//! instead of Ethernet frames: [`VpnTcpOpen`] and [`VpnTcpWrite`] at
//! `/public/vpn/{net}/tcp/{ip}`. The runtime opens the connection inside
//! the VM ([`vm_connect`]), so no TCP stack runs here or at the requestor.
//! Design: `docs/vpn-tcp-proxy-design.md`.
//!
//! Bounds (design 3.4): calls only from the agreement's requestor; only to
//! this VM's own address in a network of the deployment, any port; never a
//! socket of the provider host; at most 32 connections; 10 opens per second,
//! 20 at once; writes of at most 1 MiB; a connect timeout of at most 30 s.
//! Every connection is reset when the activity ends.
//!
//! Memory per connection: the write on its way (at most 1 MiB) and a 64 KiB
//! read buffer, plus the 16 replies the bus queues for a stream handler.
//! The VM is read only while the bus takes replies, and the bus takes them
//! only while the requestor grants credit (GSB flow control).

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use actix::prelude::*;
use futures::channel::{mpsc, oneshot};
use futures::SinkExt;
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

use ya_client_model::NodeId;
use ya_core_model::activity::exeunit::network_tcp_id;
use ya_core_model::activity::{VpnTcpError, VpnTcpEvent, VpnTcpOpen, VpnTcpWrite};
use ya_runtime_api::server::RuntimeService;
use ya_service_bus::{actix_rpc, typed, RpcStreamCall, RpcStreamMessage};

use crate::message::Shutdown;
use crate::network::vm_connect;
use crate::state::Deployment;

/// `off` (the default) or `on`.
const MODE_ENV: &str = "YA_VPN_TCP_PROXY";
/// The runtime capability that says `CreateNetwork` takes `VPN_CONNECT`.
const CAPABILITY: &str = "vpn-connect";
/// The largest read from the VM, so the largest `Data` item.
const READ_SIZE: usize = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a connection checks that its caller is still there, and after
/// the VM's EOF whether that was a reset. The bus tells a stream handler
/// that its caller went away (`CallCancel`) only by failing its next reply,
/// and an idle connection sends none.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

type Reply = mpsc::Sender<Result<VpnTcpEvent, VpnTcpError>>;

#[derive(Clone, Debug)]
pub(crate) struct Limits {
    pub connections: usize,
    /// Opens per second, and how many may come at once.
    pub open_rate: f64,
    pub open_burst: f64,
    pub connect_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connections: 32,
            open_rate: 10.0,
            open_burst: 20.0,
            connect_timeout: Duration::from_secs(30),
        }
    }
}

fn enabled() -> bool {
    match std::env::var(MODE_ENV).as_deref() {
        Ok("on") => true,
        Ok("off") | Ok("") | Err(_) => false,
        Ok(other) => {
            log::warn!("[tcp-proxy] {MODE_ENV}={other}: neither `off` nor `on`, taken as `off`");
            false
        }
    }
}

/// Starts the proxy if it is switched on, the runtime has the capability
/// and the runtime gives the socket that connects inside the VM. Otherwise
/// the requestor keeps sending frames.
pub(crate) async fn start_tcp_proxy<R: RuntimeService>(
    service: &R,
    deployment: &Deployment,
    requestor: Option<NodeId>,
    capabilities: &[String],
) -> Option<Addr<TcpProxy>> {
    if !enabled() || !deployment.networking() {
        return None;
    }
    let Some(requestor) = requestor else {
        log::warn!("[tcp-proxy] not started: no requestor in the agreement");
        return None;
    };
    if !capabilities.iter().any(|c| c == CAPABILITY) {
        log::info!("[tcp-proxy] not started: the runtime lacks `{CAPABILITY}`");
        return None;
    }
    let socket = match vm_connect::socket(service).await {
        Ok(path) => path,
        Err(e) => {
            log::warn!("[tcp-proxy] not started: the runtime refused VPN_CONNECT: {e}");
            return None;
        }
    };
    let targets = deployment
        .networks
        .iter()
        .map(|(id, net)| (network_tcp_id(id, &net.node_ip.to_string()), net.node_ip))
        .collect();
    Some(TcpProxy::new(requestor, socket, targets, Limits::default()).start())
}

pub(crate) struct TcpProxy {
    state: Rc<RefCell<State>>,
}

impl TcpProxy {
    /// `targets`: bus address ([`network_tcp_id`]) → this VM's address in
    /// that network.
    pub fn new(
        requestor: NodeId,
        socket: PathBuf,
        targets: HashMap<String, IpAddr>,
        limits: Limits,
    ) -> Self {
        let state = State {
            requestor,
            socket,
            targets,
            conns: Default::default(),
            open_tokens: limits.open_burst,
            open_tokens_at: Instant::now(),
            limits,
            stopped: false,
        };
        TcpProxy {
            state: Rc::new(RefCell::new(state)),
        }
    }
}

impl Actor for TcpProxy {
    type Context = Context<Self>;

    fn started(&mut self, ctx: &mut Self::Context) {
        let addrs = self
            .state
            .borrow()
            .targets
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for addr in &addrs {
            actix_rpc::binds::<VpnTcpOpen>(addr, ctx.address().recipient());
            let state = self.state.clone();
            typed::bind_with_caller::<VpnTcpWrite, _, _>(addr, move |caller, msg| {
                write(state.clone(), caller, msg)
            });
        }
        log::info!("[tcp-proxy] started: {addrs:?}");
    }

    fn stopping(&mut self, _: &mut Self::Context) -> Running {
        log::info!("[tcp-proxy] stopping");
        let addrs = self.state.borrow_mut().stop();
        // Not `ctx.wait`: a stopping actor drops its waiting futures unpolled.
        tokio::task::spawn_local(async move {
            for addr in addrs {
                let _ = typed::unbind(&addr).await;
            }
        });
        Running::Stop
    }
}

impl Handler<RpcStreamCall<VpnTcpOpen>> for TcpProxy {
    type Result = <RpcStreamCall<VpnTcpOpen> as Message>::Result;

    fn handle(&mut self, call: RpcStreamCall<VpnTcpOpen>, _: &mut Self::Context) -> Self::Result {
        let RpcStreamCall {
            caller,
            addr,
            body,
            mut reply,
        } = call;
        let target = addr
            .strip_suffix(VpnTcpOpen::ID)
            .and_then(|a| a.strip_suffix('/'))
            .unwrap_or(&addr);
        let opened = self.state.borrow_mut().open(&caller, target, &body);

        match opened {
            Ok(conn) => {
                tokio::task::spawn_local(connection(self.state.clone(), conn, reply));
            }
            Err(e) => {
                log::debug!("[tcp-proxy] open from {caller} at {addr} refused: {e}");
                let _ = reply.try_send(Err(e));
            }
        }
        Ok(())
    }
}

impl Handler<Shutdown> for TcpProxy {
    type Result = <Shutdown as Message>::Result;

    fn handle(&mut self, msg: Shutdown, ctx: &mut Self::Context) -> Self::Result {
        log::info!("[tcp-proxy] shutting down: {:?}", msg.0);
        ctx.stop();
        Ok(())
    }
}

struct State {
    requestor: NodeId,
    socket: PathBuf,
    limits: Limits,
    targets: HashMap<String, IpAddr>,
    conns: HashMap<String, Conn>,
    /// Opens allowed now (a token bucket), as of `open_tokens_at`.
    open_tokens: f64,
    open_tokens_at: Instant,
    stopped: bool,
}

struct Conn {
    /// `None` until the connection is up.
    stream: Option<Rc<UnixStream>>,
    /// Bytes taken so far: the `offset` of the next write.
    written: u64,
    writing: bool,
    /// Fired once our FIN is sent; `None` after.
    fin: Option<oneshot::Sender<()>>,
    abort: CancellationToken,
}

impl Conn {
    fn abort(&mut self) {
        self.abort.cancel();
        self.fin = None;
        // Shut down both ways at once: a FIN first would reach the VM's
        // side as a close, and the reset only seconds later.
        if let Some(stream) = self.stream.take() {
            vm_connect::abort(&stream);
        }
    }
}

/// What the task of a new connection needs.
struct Opened {
    conn_id: String,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    socket: PathBuf,
    fin: oneshot::Receiver<()>,
    abort: CancellationToken,
}

impl State {
    fn is_requestor(&self, caller: &str) -> bool {
        caller.parse::<NodeId>().ok() == Some(self.requestor)
    }

    /// Checks an open against the bounds and takes a place in the table.
    fn open(
        &mut self,
        caller: &str,
        target: &str,
        msg: &VpnTcpOpen,
    ) -> Result<Opened, VpnTcpError> {
        if self.stopped {
            return Err(VpnTcpError::Unreachable);
        }
        if !self.is_requestor(caller) {
            return Err(VpnTcpError::Forbidden);
        }
        // Only the addresses of this VM are bound, so this holds for every
        // call that gets here.
        let ip = *self.targets.get(target).ok_or(VpnTcpError::Forbidden)?;
        if msg.version != VpnTcpOpen::VERSION {
            return Err(VpnTcpError::BadRequest(format!(
                "version {} not supported",
                msg.version
            )));
        }
        let id = &msg.conn_id;
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VpnTcpError::BadRequest("invalid connection id".into()));
        }
        if self.conns.contains_key(id) {
            return Err(VpnTcpError::BadRequest("connection id in use".into()));
        }
        if self.conns.len() >= self.limits.connections || !self.take_open() {
            return Err(VpnTcpError::Busy);
        }

        let timeout = match msg.connect_timeout_ms {
            0 => DEFAULT_CONNECT_TIMEOUT,
            ms => Duration::from_millis(ms.into()),
        }
        .min(self.limits.connect_timeout);
        let (fin_tx, fin) = oneshot::channel();
        let abort = CancellationToken::new();
        self.conns.insert(
            id.clone(),
            Conn {
                stream: None,
                written: 0,
                writing: false,
                fin: Some(fin_tx),
                abort: abort.clone(),
            },
        );
        Ok(Opened {
            conn_id: id.clone(),
            ip,
            port: msg.port,
            timeout,
            socket: self.socket.clone(),
            fin,
            abort,
        })
    }

    fn take_open(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.open_tokens_at).as_secs_f64() * self.limits.open_rate;
        self.open_tokens = (self.open_tokens + refill).min(self.limits.open_burst);
        self.open_tokens_at = now;
        if self.open_tokens < 1.0 {
            return false;
        }
        self.open_tokens -= 1.0;
        true
    }

    /// Starts a write. A write that breaks the rules resets the connection.
    fn begin_write(
        &mut self,
        caller: &str,
        msg: &VpnTcpWrite,
    ) -> Result<(Rc<UnixStream>, CancellationToken), VpnTcpError> {
        if !self.is_requestor(caller) {
            return Err(VpnTcpError::Forbidden);
        }
        let conn = self
            .conns
            .get_mut(&msg.conn_id)
            .ok_or(VpnTcpError::UnknownConnection)?;
        let error = if msg.reset {
            VpnTcpError::Reset
        } else if msg.data.len() > VpnTcpWrite::MAX_DATA {
            VpnTcpError::BadRequest("write too large".into())
        } else if msg.offset != conn.written {
            VpnTcpError::Reset
        } else {
            match (&conn.stream, conn.writing, conn.fin.is_some()) {
                (Some(stream), false, true) => {
                    conn.writing = true;
                    return Ok((stream.clone(), conn.abort.clone()));
                }
                _ => VpnTcpError::BadRequest("no write expected now".into()),
            }
        };
        log::debug!("[tcp-proxy] {}: reset by a write: {error}", msg.conn_id);
        conn.abort();
        Err(error)
    }

    fn end_write(
        &mut self,
        conn_id: &str,
        len: usize,
        fin: bool,
        result: std::io::Result<()>,
    ) -> Result<u64, VpnTcpError> {
        let conn = match self.conns.get_mut(conn_id) {
            Some(conn) if !conn.abort.is_cancelled() => conn,
            _ => return Err(VpnTcpError::Reset),
        };
        if let Err(e) = result {
            log::debug!("[tcp-proxy] {conn_id}: write to the VM failed: {e}");
            conn.abort();
            return Err(VpnTcpError::Reset);
        }
        conn.writing = false;
        conn.written += len as u64;
        if fin {
            if let Some(tx) = conn.fin.take() {
                let _ = tx.send(());
            }
        }
        Ok(conn.written)
    }

    /// Resets every connection and refuses new ones. Returns the bus
    /// addresses to unbind.
    fn stop(&mut self) -> Vec<String> {
        self.stopped = true;
        self.conns.values_mut().for_each(Conn::abort);
        self.targets.keys().cloned().collect()
    }
}

/// Removes a connection from the table when its task ends, and resets it
/// if it is not done.
struct Entry {
    state: Rc<RefCell<State>>,
    conn_id: String,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(mut conn) = self.state.borrow_mut().conns.remove(&self.conn_id) {
            conn.abort();
        }
    }
}

/// Connects inside the VM, then sends what the VM sends until both
/// directions are done or the connection is reset.
async fn connection(state: Rc<RefCell<State>>, conn: Opened, mut reply: Reply) {
    let conn_id = conn.conn_id.clone();
    let abort = conn.abort.clone();
    let _entry = Entry {
        state: state.clone(),
        conn_id: conn_id.clone(),
    };
    let result = tokio::select! {
        result = serve(&state, conn, &mut reply) => result,
        _ = abort.cancelled() => Err(VpnTcpError::Reset),
    };
    match result {
        Ok(()) => {
            log::debug!("[tcp-proxy] {conn_id}: closed");
            tokio::select! {
                _ = reply.send(Ok(VpnTcpEvent::Closed)) => (),
                _ = abort.cancelled() => (),
            }
        }
        Err(e) => {
            log::debug!("[tcp-proxy] {conn_id}: {e}");
            // A caller that does not read gets no error, only the end of
            // the stream, which tells it the same.
            let _ = reply.try_send(Err(e));
        }
    }
}

async fn serve(
    state: &Rc<RefCell<State>>,
    conn: Opened,
    reply: &mut Reply,
) -> Result<(), VpnTcpError> {
    let Opened {
        conn_id,
        ip,
        port,
        timeout,
        socket,
        mut fin,
        ..
    } = conn;
    let (local_port, stream) = tokio::select! {
        result = vm_connect::connect(&socket, ip, port, timeout) => result?,
        _ = caller_gone(reply) => return Err(VpnTcpError::Reset),
    };
    let stream = Rc::new(stream);
    match state.borrow_mut().conns.get_mut(&conn_id) {
        Some(conn) => conn.stream = Some(stream.clone()),
        None => return Err(VpnTcpError::Reset),
    }
    log::debug!("[tcp-proxy] {conn_id}: connected to {ip}:{port} from port {local_port}");
    send(reply, Ok(VpnTcpEvent::Connected { local_port })).await?;

    let mut buf = vec![0u8; READ_SIZE];
    loop {
        let n = tokio::select! {
            result = vm_connect::read(&stream, &mut buf) => result.map_err(|e| {
                log::debug!("[tcp-proxy] {conn_id}: read from the VM failed: {e}");
                VpnTcpError::Reset
            })?,
            _ = caller_gone(reply) => return Err(VpnTcpError::Reset),
        };
        if n == 0 {
            break;
        }
        send(reply, Ok(VpnTcpEvent::Data(buf[..n].to_vec()))).await?;
    }

    // EOF: the VM side's FIN, or its reset if the runtime closes the socket
    // too. Once our FIN is sent both directions are done, and the two no
    // longer differ.
    let fin_sent = match fin.try_recv() {
        Ok(sent) => sent.is_some(),
        Err(_) => return Err(VpnTcpError::Reset),
    };
    if !fin_sent && vm_connect::hung_up(&stream) {
        return Err(VpnTcpError::Reset);
    }
    send(reply, Ok(VpnTcpEvent::Eof)).await?;
    if fin_sent {
        return Ok(());
    }
    loop {
        tokio::select! {
            biased;
            result = &mut fin => return result.map_err(|_| VpnTcpError::Reset),
            _ = tokio::time::sleep(CHECK_INTERVAL) => {
                if reply.is_closed() || vm_connect::hung_up(&stream) {
                    return Err(VpnTcpError::Reset);
                }
            }
        }
    }
}

/// Waits until the bus takes `item`; an error if the caller went away.
async fn send(
    reply: &mut Reply,
    item: Result<VpnTcpEvent, VpnTcpError>,
) -> Result<(), VpnTcpError> {
    reply.send(item).await.map_err(|_| VpnTcpError::Reset)
}

async fn caller_gone(reply: &Reply) {
    while !reply.is_closed() {
        tokio::time::sleep(CHECK_INTERVAL).await;
    }
}

async fn write(
    state: Rc<RefCell<State>>,
    caller: String,
    msg: VpnTcpWrite,
) -> Result<u64, VpnTcpError> {
    let (stream, abort) = state.borrow_mut().begin_write(&caller, &msg)?;
    let result = tokio::select! {
        result = write_all(&stream, &msg.data, msg.fin) => result,
        _ = abort.cancelled() => return Err(VpnTcpError::Reset),
    };
    state
        .borrow_mut()
        .end_write(&msg.conn_id, msg.data.len(), msg.fin, result)
}

async fn write_all(stream: &UnixStream, data: &[u8], fin: bool) -> std::io::Result<()> {
    vm_connect::write_all(stream, data).await?;
    if fin {
        vm_connect::finish(stream)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::vm_connect::fake_agent::{self, Done};
    use crate::state::DeploymentNetwork;
    use futures::future::LocalBoxFuture;
    use futures::StreamExt;
    use ya_runtime_api::server::{
        CreateNetwork, CreateNetworkResp, ErrorResponse, KillProcess, NetworkEndpoint, RunProcess,
        RunProcessResp,
    };
    use ya_service_bus::{serialization, untyped, Error as BusError};

    const REQUESTOR: &str = "0x1000000000000000000000000000000000000001";
    const STRANGER: &str = "0x2000000000000000000000000000000000000002";
    const VM_IP: &str = "10.0.0.2";

    type Event = Result<VpnTcpEvent, VpnTcpError>;
    type Events = futures::stream::LocalBoxStream<'static, Result<Event, BusError>>;

    /// One GSB router for the tests of this process, on a socket of its
    /// own: no call reaches a yagna that runs on this host.
    fn gsb_router() {
        static ROUTER: std::sync::Once = std::sync::Once::new();
        ROUTER.call_once(|| {
            let path = std::env::temp_dir().join(format!("tcp-proxy-{}.sock", std::process::id()));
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

    struct Fixture {
        _dir: tempdir::TempDir,
        proxy: Addr<TcpProxy>,
        addr: String,
        agent: mpsc::UnboundedReceiver<Done>,
    }

    impl Fixture {
        async fn new(limits: Limits) -> Self {
            gsb_router();
            let dir = tempdir::TempDir::new("tcp-proxy").unwrap();
            let socket = dir.path().join("vpn-connect.sock");
            let agent = fake_agent::start(tokio::net::UnixListener::bind(&socket).unwrap());
            let addr = network_tcp_id(&hex::encode(rand::random::<[u8; 16]>()), VM_IP);
            let targets = HashMap::from([(addr.clone(), VM_IP.parse().unwrap())]);
            let proxy = TcpProxy::new(REQUESTOR.parse().unwrap(), socket, targets, limits).start();
            // Bound once it has started. A call made earlier goes through the
            // router instead, and a caller there that drops its stream is
            // noticed only at the next reply.
            proxy.send(Count).await.unwrap();
            Fixture {
                _dir: dir,
                proxy,
                addr,
                agent,
            }
        }

        fn open(&self, conn_id: &str, port: u16) -> Events {
            open_as(&self.addr, REQUESTOR, conn_id, port)
        }

        async fn write(
            &self,
            conn_id: &str,
            offset: u64,
            data: &[u8],
            fin: bool,
        ) -> Result<u64, VpnTcpError> {
            self.write_as(REQUESTOR, conn_id, offset, data, fin, false)
                .await
        }

        async fn write_as(
            &self,
            caller: &str,
            conn_id: &str,
            offset: u64,
            data: &[u8],
            fin: bool,
            reset: bool,
        ) -> Result<u64, VpnTcpError> {
            let msg = VpnTcpWrite {
                conn_id: conn_id.into(),
                offset,
                data: data.to_vec(),
                fin,
                reset,
            };
            typed::service(&self.addr)
                .call_as(caller, msg)
                .await
                .unwrap()
        }

        async fn done(&mut self) -> Done {
            tokio::time::timeout(Duration::from_secs(5), self.agent.next())
                .await
                .expect("the agent saw no end")
                .unwrap()
        }

        async fn connections(&self) -> usize {
            self.proxy.send(Count).await.unwrap()
        }
    }

    /// The number of connections in the table.
    #[derive(Message)]
    #[rtype(result = "usize")]
    struct Count;

    impl Handler<Count> for TcpProxy {
        type Result = usize;

        fn handle(&mut self, _: Count, _: &mut Self::Context) -> usize {
            self.state.borrow().conns.len()
        }
    }

    /// As a remote caller does: the bus hands the caller's ID over.
    fn open_as(addr: &str, caller: &str, conn_id: &str, port: u16) -> Events {
        let msg = VpnTcpOpen {
            version: VpnTcpOpen::VERSION,
            conn_id: conn_id.into(),
            port,
            connect_timeout_ms: 5000,
        };
        let addr = format!("{addr}/{}", VpnTcpOpen::ID);
        untyped::call_stream(&addr, caller, &serialization::to_vec(&msg).unwrap())
            // The end of the stream, as `call_streaming` drops it.
            .filter(|chunk| futures::future::ready(!matches!(chunk, Ok(c) if c.is_eos())))
            .map(|chunk| Ok(serialization::from_slice(&chunk?.into_bytes())?))
            .boxed_local()
    }

    async fn next(events: &mut Events) -> Option<Event> {
        tokio::time::timeout(Duration::from_secs(10), events.next())
            .await
            .expect("no event")
            .map(|item| item.unwrap())
    }

    async fn connected(events: &mut Events) -> u16 {
        match next(events).await {
            Some(Ok(VpnTcpEvent::Connected { local_port })) => local_port,
            other => panic!("not connected: {:?}", other),
        }
    }

    /// `Data` up to `Eof`.
    async fn read_to_eof(events: &mut Events) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            match next(events).await {
                Some(Ok(VpnTcpEvent::Data(bytes))) => {
                    assert!(!bytes.is_empty() && bytes.len() <= READ_SIZE);
                    data.extend(bytes)
                }
                Some(Ok(VpnTcpEvent::Eof)) => return data,
                other => panic!("unexpected {:?}", other),
            }
        }
    }

    /// The last item is a reset, or the stream just ends.
    async fn assert_reset(events: &mut Events) {
        loop {
            match next(events).await {
                Some(Ok(VpnTcpEvent::Data(_))) => continue,
                Some(Err(VpnTcpError::Reset)) | None => return,
                other => panic!("not a reset: {:?}", other),
            }
        }
    }

    fn id(n: u32) -> String {
        format!("{:032x}", n)
    }

    #[actix_rt::test]
    async fn connect_errors() {
        let f = Fixture::new(Limits::default()).await;
        for (n, port, expected) in [
            (1, fake_agent::REFUSED, VpnTcpError::Refused),
            (2, fake_agent::TIMEOUT, VpnTcpError::Timeout),
            (3, fake_agent::DENIED, VpnTcpError::Forbidden),
        ] {
            let mut events = f.open(&id(n), port);
            assert_eq!(next(&mut events).await, Some(Err(expected)));
            assert_eq!(next(&mut events).await, None);
        }
        let mut events = f.open(&id(4), fake_agent::HANG_UP);
        assert!(matches!(
            next(&mut events).await,
            Some(Err(VpnTcpError::Internal(_)))
        ));
        assert_eq!(f.connections().await, 0);
    }

    #[actix_rt::test]
    async fn bulk_both_ways() {
        let mut f = Fixture::new(Limits::default()).await;
        let conn = id(1);
        let mut events = f.open(&conn, fake_agent::BULK);
        connected(&mut events).await;

        let upload = {
            let (addr, conn) = (f.addr.clone(), conn.clone());
            tokio::task::spawn_local(async move {
                let mut chunk = vec![0u8; VpnTcpWrite::MAX_DATA];
                let mut offset = 0;
                while (offset as usize) < fake_agent::BULK_LEN {
                    fake_agent::pattern(offset as usize, &mut chunk);
                    let msg = VpnTcpWrite {
                        conn_id: conn.clone(),
                        offset,
                        data: chunk.clone(),
                        fin: offset as usize + chunk.len() == fake_agent::BULK_LEN,
                        reset: false,
                    };
                    offset = typed::service(&addr)
                        .call_as(REQUESTOR, msg)
                        .await
                        .unwrap()
                        .unwrap();
                }
            })
        };

        let downloaded = read_to_eof(&mut events).await;
        let mut expected = vec![0u8; fake_agent::BULK_LEN];
        fake_agent::pattern(0, &mut expected);
        assert_eq!(downloaded.len(), expected.len());
        assert!(downloaded == expected, "downloaded bytes differ");
        upload.await.unwrap();
        assert_eq!(next(&mut events).await, Some(Ok(VpnTcpEvent::Closed)));
        assert_eq!(next(&mut events).await, None);

        let done = f.done().await;
        assert_eq!(done.port, fake_agent::BULK);
        assert_eq!(done.received, fake_agent::BULK_LEN);
        assert_eq!(done.sha3, fake_agent::sha3(&expected));
        assert!(!done.aborted);
        assert_eq!(f.connections().await, 0);
    }

    #[actix_rt::test]
    async fn half_close_by_the_requestor_first() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut events = f.open(&id(1), fake_agent::ECHO);
        assert!(connected(&mut events).await > 40000);
        assert_eq!(f.write(&id(1), 0, b"ping", false).await, Ok(4));
        assert_eq!(f.write(&id(1), 4, b"pong", true).await, Ok(8));
        assert_eq!(read_to_eof(&mut events).await, b"pingpong");
        assert_eq!(next(&mut events).await, Some(Ok(VpnTcpEvent::Closed)));
        assert_eq!(next(&mut events).await, None);
        let done = f.done().await;
        assert_eq!((done.received, done.aborted), (8, false));
        assert_eq!(f.connections().await, 0);
    }

    #[actix_rt::test]
    async fn half_close_by_the_vm_first() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut events = f.open(&id(1), fake_agent::BANNER);
        connected(&mut events).await;
        assert_eq!(read_to_eof(&mut events).await, fake_agent::BANNER_BYTES);
        // The VM's FIN closes one direction only.
        assert_eq!(f.write(&id(1), 0, b"bye", false).await, Ok(3));
        assert_eq!(f.write(&id(1), 3, b"", true).await, Ok(3));
        assert_eq!(next(&mut events).await, Some(Ok(VpnTcpEvent::Closed)));
        let done = f.done().await;
        assert_eq!(done.received, 3);
        assert_eq!(done.sha3, fake_agent::sha3(b"bye"));
    }

    #[actix_rt::test]
    async fn reset_by_the_requestor() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut events = f.open(&id(1), fake_agent::ECHO);
        connected(&mut events).await;
        assert_eq!(f.write(&id(1), 0, b"abc", false).await, Ok(3));
        let reset = f.write_as(REQUESTOR, &id(1), 3, b"", false, true).await;
        assert_eq!(reset, Err(VpnTcpError::Reset));
        assert_reset(&mut events).await;
        assert!(f.done().await.aborted);
        assert_eq!(f.connections().await, 0);
    }

    #[actix_rt::test]
    async fn reset_by_the_vm() {
        let f = Fixture::new(Limits::default()).await;
        let mut events = f.open(&id(1), fake_agent::RESET);
        connected(&mut events).await;
        let mut data = Vec::new();
        let last = loop {
            match next(&mut events).await {
                Some(Ok(VpnTcpEvent::Data(bytes))) => data.extend(bytes),
                other => break other,
            }
        };
        assert_eq!(data, b"x");
        assert_eq!(last, Some(Err(VpnTcpError::Reset)));
        assert_eq!(f.connections().await, 0);
    }

    /// The requestor's yagna went away: the bus drops the reply stream.
    #[actix_rt::test]
    async fn caller_gone_resets() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut events = f.open(&id(1), fake_agent::ECHO);
        connected(&mut events).await;
        drop(events);
        assert!(f.done().await.aborted);
        assert_eq!(f.connections().await, 0);
    }

    #[actix_rt::test]
    async fn open_rate_limit() {
        let f = Fixture::new(Limits::default()).await;
        let mut open = Vec::new();
        for n in 0..20 {
            let mut events = f.open(&id(n), fake_agent::ECHO);
            connected(&mut events).await;
            open.push(events);
        }
        let mut events = f.open(&id(20), fake_agent::ECHO);
        assert_eq!(next(&mut events).await, Some(Err(VpnTcpError::Busy)));
        // 10 per second.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let mut events = f.open(&id(21), fake_agent::ECHO);
        connected(&mut events).await;
    }

    #[actix_rt::test]
    async fn connection_limit() {
        let limits = Limits {
            open_rate: 1000.0,
            open_burst: 1000.0,
            ..Default::default()
        };
        let mut f = Fixture::new(limits).await;
        let mut open = Vec::new();
        for n in 0..32 {
            let mut events = f.open(&id(n), fake_agent::ECHO);
            connected(&mut events).await;
            open.push(events);
        }
        let mut events = f.open(&id(32), fake_agent::ECHO);
        assert_eq!(next(&mut events).await, Some(Err(VpnTcpError::Busy)));
        assert_eq!(f.connections().await, 32);

        // A place is free again once a connection is done.
        assert_eq!(f.write(&id(0), 0, b"", true).await, Ok(0));
        assert_eq!(read_to_eof(&mut open[0]).await, b"");
        assert_eq!(next(&mut open[0]).await, Some(Ok(VpnTcpEvent::Closed)));
        f.done().await;
        let mut events = f.open(&id(33), fake_agent::ECHO);
        connected(&mut events).await;
    }

    #[actix_rt::test]
    async fn who_and_where() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut events = open_as(&f.addr, STRANGER, &id(1), fake_agent::ECHO);
        assert_eq!(next(&mut events).await, Some(Err(VpnTcpError::Forbidden)));

        // Other networks and IPs, the INET interface, the host: nothing is
        // bound there, the bus has no such service.
        let other_ip = f.addr.replace(VM_IP, "10.0.0.3");
        let other_net = network_tcp_id(&hex::encode([7u8; 16]), VM_IP);
        for addr in [other_ip, other_net] {
            let mut events = open_as(&addr, REQUESTOR, &id(1), fake_agent::ECHO);
            match tokio::time::timeout(Duration::from_secs(10), events.next()).await {
                Ok(Some(Err(e))) => {
                    assert!(
                        e.to_string().contains("endpoint address not found"),
                        "{}",
                        e
                    )
                }
                other => panic!("{}: {:?}", addr, other),
            }
        }

        let mut events = f.open(&id(1), fake_agent::ECHO);
        connected(&mut events).await;
        let bad_id = f.open(&id(1), fake_agent::ECHO).next().await;
        assert!(matches!(bad_id, Some(Ok(Err(VpnTcpError::BadRequest(_))))));
        let bad_id = f.open("not hex", fake_agent::ECHO).next().await;
        assert!(matches!(bad_id, Some(Ok(Err(VpnTcpError::BadRequest(_))))));

        // A stranger can neither write to nor reset the connection.
        let stranger = f.write_as(STRANGER, &id(1), 0, b"x", false, true).await;
        assert_eq!(stranger, Err(VpnTcpError::Forbidden));
        assert_eq!(
            f.write(&id(2), 0, b"x", false).await,
            Err(VpnTcpError::UnknownConnection)
        );
        assert_eq!(f.write(&id(1), 0, b"ab", false).await, Ok(2));
        assert_eq!(
            next(&mut events).await,
            Some(Ok(VpnTcpEvent::Data(b"ab".to_vec())))
        );

        // A write at the wrong offset resets the connection.
        assert_eq!(
            f.write(&id(1), 1, b"c", false).await,
            Err(VpnTcpError::Reset)
        );
        assert_reset(&mut events).await;
        assert!(f.done().await.aborted);

        let mut events = f.open(&id(3), fake_agent::ECHO);
        connected(&mut events).await;
        let too_large = vec![0u8; VpnTcpWrite::MAX_DATA + 1];
        assert!(matches!(
            f.write(&id(3), 0, &too_large, false).await,
            Err(VpnTcpError::BadRequest(_))
        ));
        assert_reset(&mut events).await;
    }

    #[actix_rt::test]
    async fn activity_end_resets_all() {
        let mut f = Fixture::new(Limits::default()).await;
        let mut open = Vec::new();
        for n in 0..3 {
            let mut events = f.open(&id(n), fake_agent::ECHO);
            connected(&mut events).await;
            open.push(events);
        }
        f.proxy
            .send(Shutdown(crate::message::ShutdownReason::Finished))
            .await
            .unwrap()
            .unwrap();
        for events in &mut open {
            assert_reset(events).await;
        }
        for _ in 0..3 {
            assert!(f.done().await.aborted);
        }
        let mut events = f.open(&id(9), fake_agent::ECHO);
        match tokio::time::timeout(Duration::from_secs(10), events.next()).await {
            Ok(Some(Err(e))) => {
                assert!(
                    e.to_string().contains("endpoint address not found"),
                    "{}",
                    e
                )
            }
            other => panic!("still bound: {:?}", other),
        }
    }

    /// A runtime that answers `CreateNetwork(VPN_CONNECT)` with `socket`,
    /// or refuses it as one without the feature.
    struct Runtime {
        socket: Option<PathBuf>,
    }

    impl RuntimeService for Runtime {
        fn hello(&self, _: &str) -> LocalBoxFuture<'_, Result<String, ErrorResponse>> {
            unimplemented!()
        }
        fn run_process(
            &self,
            _: RunProcess,
        ) -> LocalBoxFuture<'_, Result<RunProcessResp, ErrorResponse>> {
            unimplemented!()
        }
        fn kill_process(&self, _: KillProcess) -> LocalBoxFuture<'_, Result<(), ErrorResponse>> {
            unimplemented!()
        }
        fn create_network(
            &self,
            msg: CreateNetwork,
        ) -> LocalBoxFuture<'_, Result<CreateNetworkResp, ErrorResponse>> {
            assert_eq!(msg.interface, 2);
            assert!(msg.networks.is_empty());
            let result = match &self.socket {
                Some(path) => Ok(CreateNetworkResp {
                    endpoint: Some(NetworkEndpoint::UnixStream(path.display().to_string())),
                }),
                None => Err(ErrorResponse::msg("invalid network interface type: 2")),
            };
            Box::pin(futures::future::ready(result))
        }
        fn shutdown(&self) -> LocalBoxFuture<'_, Result<(), ErrorResponse>> {
            unimplemented!()
        }
    }

    /// The only test that sets `YA_VPN_TCP_PROXY`.
    #[actix_rt::test]
    async fn started_only_when_on_and_supported() {
        gsb_router();
        let mut deployment = Deployment::default();
        deployment.networks.insert(
            hex::encode(rand::random::<[u8; 16]>()),
            DeploymentNetwork {
                network: "10.0.0.0/24".parse().unwrap(),
                node_ip: VM_IP.parse().unwrap(),
                gateway: None,
                nodes: Default::default(),
            },
        );
        let requestor = REQUESTOR.parse().ok();
        let capable = vec!["vpn".to_string(), CAPABILITY.to_string()];
        let supported = Runtime {
            socket: Some("/nonexistent/vpn-connect.sock".into()),
        };

        std::env::remove_var(MODE_ENV);
        assert!(
            start_tcp_proxy(&supported, &deployment, requestor, &capable)
                .await
                .is_none()
        );
        std::env::set_var(MODE_ENV, "off");
        assert!(
            start_tcp_proxy(&supported, &deployment, requestor, &capable)
                .await
                .is_none()
        );

        std::env::set_var(MODE_ENV, "on");
        let refused = Runtime { socket: None };
        assert!(start_tcp_proxy(&refused, &deployment, requestor, &capable)
            .await
            .is_none());
        let old = vec!["vpn".to_string()];
        assert!(start_tcp_proxy(&supported, &deployment, requestor, &old)
            .await
            .is_none());
        assert!(
            start_tcp_proxy(&supported, &Deployment::default(), requestor, &capable)
                .await
                .is_none()
        );
        let proxy = start_tcp_proxy(&supported, &deployment, requestor, &capable).await;
        std::env::remove_var(MODE_ENV);
        let proxy = proxy.expect("not started");
        proxy
            .send(Shutdown(crate::message::ShutdownReason::Finished))
            .await
            .unwrap()
            .unwrap();
    }
}
