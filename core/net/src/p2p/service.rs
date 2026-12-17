//! The net-thread side of the backend: start-up, identities, the GSB
//! handlers for outgoing calls and the dispatch of incoming ones. Nothing
//! here awaits golem-p2p directly; it spawns on the p2p runtime instead
//! (see the module docs of `p2p`).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context as _};
use futures::future::{self, LocalBoxFuture};
use futures::stream::{self, LocalBoxStream};
use futures::{FutureExt, StreamExt};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use golem_p2p::iroh::tls::CaTlsConfig;
use golem_p2p::iroh::{RelayConfig, RelayUrl};
use golem_p2p::{Discovery, Endpoint, HttpDirectory, Identities, MultiDiscovery};
use ya_core_model::identity::event::IdentityEvent;
use ya_core_model::net::local::{
    BindBroadcastError, BroadcastMessage, NewNeighbour, SendBroadcastMessage, SendBroadcastStub,
};
use ya_core_model::{identity, net, NodeId};
use ya_sb_proto::codec::GsbMessage;
use ya_service_bus::untyped::{Fn4HandlerExt, Fn4StreamHandlerExt};
use ya_service_bus::{
    serialization, typed, untyped as local_bus, Error, ResponseChunk, RpcEndpoint, RpcMessage,
};

use super::data::{self, DataChannel};
use super::datagram::Datagrams;
use super::exeunit;
use super::neighbours::{self, Neighbourhood};
use super::signer::{self, GsbSigner};
use super::transport::{self, Incoming, Push, PushQueue, Reply};
use crate::bcast::BCastService;
use crate::config::{Config, RelayUrlItem, VpnDatagramMode};
use crate::hybrid::codec;
use crate::hybrid::testing::{parse_from_to_addr, parse_net_to_addr};

pub(super) fn to_p2p(id: NodeId) -> golem_p2p::NodeId {
    golem_p2p::NodeId::from_bytes(id.into_array())
}

pub(super) fn from_p2p(id: golem_p2p::NodeId) -> NodeId {
    NodeId::from(*id.as_bytes())
}

/// Splits `/net/{id}/x`, `/udp/net/{id}/x` or `/transfer/net/{id}/x` into
/// the node ID and the local address `/public/x` it stands for.
pub(super) fn public_address(addr: &str) -> Option<(NodeId, String)> {
    let rest = addr
        .strip_prefix("/udp")
        .or_else(|| addr.strip_prefix("/transfer"))
        .unwrap_or(addr);
    let (id, path) = rest.strip_prefix("/net/")?.split_once('/')?;
    if path.is_empty() {
        return None;
    }
    Some((id.parse().ok()?, format!("{}/{}", net::PUBLIC_PREFIX, path)))
}

/// Whether others can reach `addr` from the internet, as far as the address
/// tells.
pub(super) fn is_public(addr: &SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified())
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_unique_local())
        }
    }
}

/// The backend's state on the net thread. Cheap to clone.
#[derive(Clone)]
pub(super) struct P2pNet {
    inner: Rc<Inner>,
}

type PushQueues = HashMap<(NodeId, NodeId), PushQueue>;

struct Inner {
    rt: Handle,
    ep: Endpoint,
    discovery: Arc<dyn Discovery>,
    neighbourhood: Arc<Neighbourhood>,
    config: Arc<Config>,
    default_id: NodeId,
    /// All identities of this node, also locked ones: calls to them stay local.
    ids: RefCell<HashSet<NodeId>>,
    bcast: BCastService,
    data: Arc<DataChannel>,
    datagrams: Arc<Datagrams>,
    /// Queues of the push streams of the unreliable channel, by (from, to).
    pushes: RefCell<PushQueues>,
    /// What peers ask for, to the net thread; push streams send ICMP
    /// errors for local senders there. Weak: the channel closes, and its
    /// task ends, once the accept loop is gone.
    incoming: mpsc::WeakSender<Incoming>,
    closed: Cell<bool>,
}

impl P2pNet {
    pub(super) fn endpoint(&self) -> Endpoint {
        self.inner.ep.clone()
    }

    pub(super) fn discovery(&self) -> Arc<dyn Discovery> {
        self.inner.discovery.clone()
    }

    pub(super) fn neighbourhood(&self) -> Arc<Neighbourhood> {
        self.inner.neighbourhood.clone()
    }

    pub(super) fn default_id(&self) -> NodeId {
        self.inner.default_id
    }

    pub(super) fn config(&self) -> &Config {
        &self.inner.config
    }

    pub(super) fn bcast(&self) -> &BCastService {
        &self.inner.bcast
    }

    pub(super) fn data(&self) -> Arc<DataChannel> {
        self.inner.data.clone()
    }

    fn is_local(&self, id: &NodeId) -> bool {
        self.inner.ids.borrow().contains(id)
    }

    /// Runs `f` on the p2p runtime and waits for it from the net thread.
    pub(super) fn run<F>(&self, f: F) -> impl Future<Output = anyhow::Result<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let task = self.inner.rt.spawn(f);
        async move { task.await.map_err(|e| anyhow!("p2p task failed: {e}")) }
    }

    /// Closes the endpoint. Calls fail afterwards.
    pub(super) async fn close(&self) {
        if self.inner.closed.replace(true) {
            return;
        }
        log::info!("Stopping network (p2p)");
        let ep = self.endpoint();
        if let Err(e) = self.run(async move { ep.close().await }).await {
            log::warn!("Closing the p2p endpoint failed: {e}");
        }
    }

    /// Starts a call to a remote node; the reply chunks come on the receiver.
    /// An allowlisted call of an activity whose ExeUnit has an endpoint
    /// admitted goes there when it can ([`exeunit::call`]).
    fn call_remote(
        &self,
        from: NodeId,
        to: NodeId,
        address: String,
        msg: &[u8],
    ) -> mpsc::Receiver<Reply> {
        let (tx, rx) = mpsc::channel(16);
        let data = &self.inner.data;
        let activity = data
            .exeunit_enabled()
            .then(|| exeunit::call_activity(&address, to))
            .flatten()
            .filter(|activity_id| data.links().get(activity_id).is_some());
        match encode_request(from, address, msg, false) {
            Ok(request) => match activity {
                Some(activity_id) => {
                    self.inner.rt.spawn(exeunit::call(
                        self.endpoint(),
                        data.admissions_arc(),
                        data.links(),
                        activity_id,
                        from,
                        to,
                        request,
                        tx,
                    ));
                }
                None => {
                    self.inner.rt.spawn(transport::call(
                        self.endpoint(),
                        from,
                        to,
                        request,
                        Some(tx),
                    ));
                }
            },
            Err(e) => {
                let _ = tx.try_send(Err(e));
            }
        }
        rx
    }

    fn push_remote(&self, from: NodeId, to: NodeId, address: String, msg: &[u8]) {
        if address.starts_with("/udp/") {
            let data = msg.to_vec();
            return self.push_ordered(from, to, Push { address, data });
        }
        match encode_request(from, address, msg, true) {
            Ok(request) => {
                self.inner
                    .rt
                    .spawn(transport::call(self.endpoint(), from, to, request, None));
            }
            Err(e) => log::debug!("Net: push to {to} not sent: {e}"),
        }
    }

    /// A push of the unreliable channel (`/udp`, the VPN's packets): queued
    /// for the push stream to `to`, which keeps the order; dropped if the
    /// queue is full.
    fn push_ordered(&self, from: NodeId, to: NodeId, mut push: Push) {
        let mut pushes = self.inner.pushes.borrow_mut();
        // A second round if the stream's task had ended (idle).
        for _ in 0..2 {
            let queue = pushes.entry((from, to)).or_insert_with(|| {
                let (queue, rx, counters) = PushQueue::new();
                self.inner.rt.spawn(transport::push_stream(
                    self.endpoint(),
                    from,
                    to,
                    rx,
                    counters,
                    self.inner.datagrams.clone(),
                    self.inner.incoming.clone(),
                ));
                queue
            });
            match queue.push(push) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    log::trace!("Net: push queue to {to} full, push dropped");
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(p)) => {
                    pushes.remove(&(from, to));
                    push = p;
                }
            }
        }
    }
}

fn encode_request(
    from: NodeId,
    address: String,
    msg: &[u8],
    no_reply: bool,
) -> Result<Vec<u8>, Error> {
    use rand::Rng;
    // Only for logs: every call has a stream of its own.
    let request_id = rand::thread_rng().gen::<u64>().to_string();
    codec::encode_request(from, address, request_id, msg.to_vec(), no_reply)
        .map_err(|e| Error::EncodingProblem(e.to_string()))
}

/// The node's identities as the identity service lists them.
struct LocalIdentities {
    default_id: NodeId,
    /// All of them, also locked ones.
    all: HashSet<NodeId>,
    /// What the endpoint can publish: the default and the unlocked aliases.
    endpoint: Identities,
}

async fn local_identities() -> anyhow::Result<LocalIdentities> {
    let infos = typed::service(identity::BUS_ID)
        .send(identity::List::default())
        .await
        .map_err(anyhow::Error::msg)??;
    let infos: Vec<_> = infos.into_iter().filter(|info| !info.deleted).collect();
    let default = infos
        .iter()
        .find(|info| info.is_default)
        .ok_or_else(|| anyhow!("no default identity"))?;
    if default.is_locked {
        anyhow::bail!(
            "default identity {} is locked: the p2p net needs it unlocked to sign its node record",
            default.node_id
        );
    }
    let default_id = default.node_id;
    let mut aliases: Vec<_> = infos
        .iter()
        .filter(|info| !info.is_default && !info.is_locked)
        .map(|info| to_p2p(info.node_id))
        .collect();
    let max_aliases = golem_p2p::record::MAX_IDENTITIES - 1;
    if aliases.len() > max_aliases {
        log::warn!(
            "{} unlocked aliases, the p2p net publishes only the first {max_aliases}",
            aliases.len()
        );
        aliases.truncate(max_aliases);
    }
    Ok(LocalIdentities {
        default_id,
        all: infos.iter().map(|info| info.node_id).collect(),
        endpoint: Identities::with_aliases(to_p2p(default_id), aliases),
    })
}

/// The relays of `YA_NET_RELAY_URLS`, each with the QUIC address discovery
/// port given after it (`quic=PORT` or `quic=off`), else iroh's default.
fn relay_configs(items: &[RelayUrlItem]) -> anyhow::Result<Vec<RelayConfig>> {
    let mut relays: Vec<(RelayConfig, bool)> = Vec::new();
    for item in items {
        match item {
            RelayUrlItem::Url(url) => {
                relays.push((RelayConfig::from(RelayUrl::from(url.clone())), false))
            }
            RelayUrlItem::QuicPort(port) => {
                let (relay, set) = relays.last_mut().ok_or_else(|| {
                    anyhow!("YA_NET_RELAY_URLS: a quic option before any relay URL")
                })?;
                if std::mem::replace(set, true) {
                    anyhow::bail!("YA_NET_RELAY_URLS: two quic options for {}", relay.url);
                }
                match port {
                    None => relay.quic = None,
                    // `RelayConfig::from` set iroh's default port.
                    Some(port) => relay.quic.iter_mut().for_each(|quic| quic.port = *port),
                }
            }
        }
    }
    Ok(relays.into_iter().map(|(relay, _)| relay).collect())
}

fn relay_tls(config: &Config) -> anyhow::Result<Option<CaTlsConfig>> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::CertificateDer;

    let path = match &config.relay_ca {
        Some(path) => path,
        None => return Ok(None),
    };
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .with_context(|| format!("reading relay certificates from {}", path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("no PEM certificate in {}", path.display());
    }
    Ok(Some(CaTlsConfig::embedded().with_extra_roots(certs)))
}

/// Lifetime of the node's record in the directory; golem-p2p republishes
/// it after a third of that. A node that stops withdraws its record, but
/// one that dies stays among the neighbours other nodes broadcast to until
/// the record expires (the directory allows 5 more minutes for clock
/// differences), so the lifetime is short. golem-p2p's default is 1 h.
const RECORD_TTL: Duration = Duration::from_secs(300);

pub(super) async fn start_network(config: Arc<Config>, rt: Handle) -> anyhow::Result<P2pNet> {
    let ids = local_identities().await?;
    let default_id = ids.default_id;
    log::info!("Starting network (p2p) with identity: {default_id}");

    if config.directory_urls.is_empty() {
        anyhow::bail!("YA_NET_DIRECTORY_URLS is empty: the p2p net needs a directory");
    }
    if config.relay_urls.is_empty() {
        log::warn!("YA_NET_RELAY_URLS is empty: only direct connections are possible");
    }
    let relays = relay_configs(&config.relay_urls)?;
    let relay_tls = relay_tls(&config)?;

    // Signing requests from golem-p2p are answered here, on the net thread;
    // this must run before `bind`, which signs the first record.
    let (sign_tx, sign_rx) = mpsc::channel(64);
    tokio::task::spawn_local(signer::serve(sign_rx));
    let signer = GsbSigner::new(sign_tx);

    let directories = config.directory_urls.clone();
    let bind_addr = config.p2p_bind_addr;
    let identities = ids.endpoint.clone();
    let (ep, discovery) = rt
        .spawn(async move {
            let mut discovery = MultiDiscovery::new();
            for url in directories {
                discovery = discovery.with(HttpDirectory::new(url)?);
            }
            let discovery: Arc<dyn Discovery> = Arc::new(discovery);
            let mut builder = Endpoint::builder(signer, identities)
                .discovery(discovery.clone())
                .record_ttl(RECORD_TTL);
            for relay in relays {
                builder = builder.relay_config(relay);
            }
            if let Some(tls) = relay_tls {
                builder = builder.relay_tls(tls);
            }
            if let Some(addr) = bind_addr {
                builder = builder.bind_addr(addr);
            }
            let ep = builder.bind().await?;
            Ok::<_, anyhow::Error>((ep, discovery))
        })
        .await
        .map_err(|e| anyhow!("p2p task failed: {e}"))?
        .context("Starting the p2p endpoint failed")?;

    let record = ep.local_record();
    log::info!(
        "Network (p2p) up: endpoint {}, identities {:?}, relays {:?}, addresses {:?}",
        ep.endpoint_id().fmt_short(),
        record.identities(),
        record.record().relay_urls,
        record.record().direct_addrs,
    );

    let neighbourhood = Arc::new(Neighbourhood::new(
        discovery.clone(),
        default_id,
        config.broadcast_size.max(config.pub_broadcast_size) as usize,
    ));
    let data = data::start(&config, &rt, &ep);
    let datagrams = Datagrams::new(config.vpn_datagrams, config.vpn_datagram_limit);
    if config.vpn_datagrams != VpnDatagramMode::Off {
        log::info!(
            "VPN datagrams: {:?}, frame limit {:?}",
            config.vpn_datagrams,
            config.vpn_datagram_limit
        );
    }
    let (incoming_tx, incoming_rx) = mpsc::channel(256);
    let net = P2pNet {
        inner: Rc::new(Inner {
            rt,
            ep,
            discovery,
            neighbourhood,
            config,
            default_id,
            ids: RefCell::new(ids.all),
            bcast: BCastService::default(),
            data,
            datagrams: datagrams.clone(),
            pushes: RefCell::new(HashMap::new()),
            incoming: incoming_tx.downgrade(),
            closed: Cell::new(false),
        }),
    };

    super::cli::bind_service(&net);
    bind_outgoing(&net);
    bind_broadcast(&net);
    bind_neighbourhood_bcast(&net).await?;
    bind_identity_events(&net).await;

    tokio::task::spawn_local(dispatch_incoming(net.clone(), incoming_rx));
    net.inner.rt.spawn(transport::accept_loop(
        net.endpoint(),
        incoming_tx,
        net.data(),
        datagrams,
    ));

    Ok(net)
}

/// Resolves a GSB address to `(from, to, remote address)`.
type Resolver = fn(&P2pNet, &str) -> anyhow::Result<(NodeId, NodeId, String)>;

fn resolve_net(net: &P2pNet, addr: &str) -> anyhow::Result<(NodeId, NodeId, String)> {
    let (to, address) = parse_net_to_addr(addr).map_err(|e| anyhow!("invalid address: {e}"))?;
    Ok((net.default_id(), to, address))
}

fn resolve_from(net: &P2pNet, addr: &str) -> anyhow::Result<(NodeId, NodeId, String)> {
    let (from, to, address) =
        parse_from_to_addr(addr).map_err(|e| anyhow!("invalid address: {e}"))?;
    if !net.is_local(&from) {
        anyhow::bail!("Trying to send message from unknown identity: {from}");
    }
    Ok((from, to, address))
}

fn bind_outgoing(net: &P2pNet) {
    bind_local_bus(net, net::BUS_ID, resolve_net);
    bind_local_bus(net, net::BUS_ID_UDP, resolve_net);
    bind_local_bus(net, net::BUS_ID_TRANSFER, resolve_net);
    bind_local_bus(net, "/from", resolve_from);
    bind_local_bus(net, "/udp/from", resolve_from);
    bind_local_bus(net, "/transfer/from", resolve_from);
}

/// Binds an outgoing prefix. All channels use the same reliable streams;
/// calls to one of our own identities go to the local bus.
fn bind_local_bus(net: &P2pNet, prefix: &'static str, resolve: Resolver) {
    let net_rpc = net.clone();
    let rpc = move |_caller: &str, addr: &str, msg: &[u8], no_reply: bool| {
        let (from, to, address) = match resolve(&net_rpc, addr) {
            Ok(v) => v,
            Err(e) => {
                log::debug!("Net: rpc call to {addr}: {e}");
                return future::err(Error::GsbFailure(e.to_string())).boxed_local();
            }
        };
        log::trace!("Net: rpc call {address} ({from} -> {to}), no_reply: {no_reply}");

        if net_rpc.is_local(&to) {
            return call_local(from, &address, msg, no_reply);
        }
        if no_reply {
            net_rpc.push_remote(from, to, address, msg);
            return future::ok(Vec::new()).boxed_local();
        }
        let mut replies = net_rpc.call_remote(from, to, address, msg);
        async move {
            match replies.recv().await {
                Some(Ok(ResponseChunk::Full(data))) => Ok(data),
                Some(Ok(ResponseChunk::Part(_))) => {
                    Err(Error::GsbFailure("partial response".to_string()))
                }
                Some(Err(e)) => Err(e),
                None => Err(Error::GsbFailure("Net: call ended without a reply".into())),
            }
        }
        .boxed_local()
    };

    let net_stream = net.clone();
    let stream = move |_caller: &str, addr: &str, msg: &[u8], no_reply: bool| {
        let (from, to, address) = match resolve(&net_stream, addr) {
            Ok(v) => v,
            Err(e) => {
                log::debug!("Net: stream call to {addr}: {e}");
                return stream::once(future::err(Error::GsbFailure(e.to_string()))).boxed_local();
            }
        };
        log::trace!("Net: stream call {address} ({from} -> {to}), no_reply: {no_reply}");

        if net_stream.is_local(&to) {
            if no_reply {
                match public_address(&address) {
                    Some((_, local)) => push_local(from, local, msg),
                    None => log::debug!("Net: push to unknown address {address}"),
                }
                return stream::empty().boxed_local();
            }
            return call_stream_local(from, &address, msg);
        }
        if no_reply {
            net_stream.push_remote(from, to, address, msg);
            return stream::empty().boxed_local();
        }
        reply_stream(net_stream.call_remote(from, to, address, msg))
    };

    log::debug!("Net: subscribing to {prefix}");
    let _ = local_bus::subscribe(prefix, rpc.into_handler(), stream.into_stream_handler());
}

/// The reply chunks of a remote call as a GSB response stream: partial
/// chunks, then a full one or an error.
fn reply_stream(rx: mpsc::Receiver<Reply>) -> LocalBoxStream<'static, Reply> {
    stream::unfold((rx, false), |(mut rx, ended)| async move {
        if ended {
            return None;
        }
        let item = rx
            .recv()
            .await
            .unwrap_or_else(|| Err(Error::GsbFailure("Net: call ended without a reply".into())));
        let ended = !matches!(item, Ok(ResponseChunk::Part(_)));
        Some((item, (rx, ended)))
    })
    .boxed_local()
}

/// A call to one of our own identities, straight to the local bus.
fn call_local(
    from: NodeId,
    address: &str,
    msg: &[u8],
    no_reply: bool,
) -> LocalBoxFuture<'static, Result<Vec<u8>, Error>> {
    let local = match public_address(address) {
        Some((_, local)) => local,
        None => {
            return future::err(Error::GsbBadRequest(format!("Unknown address: {address}")))
                .boxed_local()
        }
    };
    if no_reply {
        push_local(from, local, msg);
        return future::ok(Vec::new()).boxed_local();
    }
    local_bus::send(&local, &from.to_string(), msg).boxed_local()
}

/// Delivers a push to a local `/public` address without waiting for it.
fn push_local(caller: NodeId, address: String, msg: &[u8]) {
    let push = local_bus::push(&address, &caller.to_string(), msg);
    tokio::task::spawn_local(async move {
        if let Err(e) = push.await {
            log::debug!("Net: push from {caller} to {address} failed: {e}");
        }
    });
}

/// Delivers the pushes of one push stream in the order they came, each
/// once the one before it is taken. Handed over without waiting, a push
/// that finds the handler's mailbox full is queued later than the pushes
/// after it, and the VPN's TCP takes the gap for loss.
async fn deliver_pushes(caller: NodeId, mut pushes: mpsc::Receiver<(String, Vec<u8>)>) {
    let from = caller.to_string();
    while let Some((address, data)) = pushes.recv().await {
        if let Err(e) = local_bus::push(&address, &from, &data).await {
            log::debug!("Net: push from {caller} to {address} failed: {e}");
        }
    }
}

fn call_stream_local(from: NodeId, address: &str, msg: &[u8]) -> LocalBoxStream<'static, Reply> {
    match public_address(address) {
        Some((_, local)) => with_eos(local_bus::call_stream(&local, &from.to_string(), msg)),
        None => stream::once(future::err(Error::GsbBadRequest(format!(
            "Unknown address: {address}"
        ))))
        .boxed_local(),
    }
}

/// Ends a local response stream with an empty full chunk if it ended
/// without a full chunk or an error (a streaming handler's replies are all
/// partial), as the `hybrid` backend does.
fn with_eos(s: impl futures::Stream<Item = Reply> + 'static) -> LocalBoxStream<'static, Reply> {
    let ended = Rc::new(Cell::new(false));
    let ended_chain = ended.clone();
    s.inspect(move |item| {
        if !matches!(item, Ok(ResponseChunk::Part(_))) {
            ended.set(true);
        }
    })
    .chain(stream::once(async {}).filter_map(move |_| {
        let eos = (!ended_chain.get()).then(|| Ok(ResponseChunk::Full(Vec::new())));
        future::ready(eos)
    }))
    .boxed_local()
}

/// Hands what peers ask for to the local bus. Runs on the net thread.
async fn dispatch_incoming(net: P2pNet, mut rx: mpsc::Receiver<Incoming>) {
    while let Some(incoming) = rx.recv().await {
        match incoming {
            Incoming::Call {
                caller,
                address,
                data,
                replies,
            } => {
                tokio::task::spawn_local(forward_call(caller, address, data, replies));
            }
            Incoming::Push {
                caller,
                address,
                data,
            } => push_local(caller, address, &data),
            Incoming::Pushes { caller, pushes } => {
                tokio::task::spawn_local(deliver_pushes(caller, pushes));
            }
            Incoming::Broadcast {
                caller,
                topic,
                data,
            } => {
                tokio::task::spawn_local(deliver_broadcast(
                    net.bcast().clone(),
                    caller,
                    topic,
                    data,
                ));
            }
        }
    }
}

async fn forward_call(
    caller: NodeId,
    address: String,
    data: Vec<u8>,
    replies: mpsc::Sender<Reply>,
) {
    log::trace!("Net: forwarding a call from {caller} to {address}");
    let mut chunks = local_bus::call_stream(&address, &caller.to_string(), &data);
    loop {
        let item = tokio::select! {
            // The caller went away: drop the local call.
            _ = replies.closed() => return,
            item = chunks.next() => item,
        };
        let item = match item {
            Some(item) => item,
            None => {
                let _ = replies.send(Ok(ResponseChunk::Full(Vec::new()))).await;
                return;
            }
        };
        let last = !matches!(item, Ok(ResponseChunk::Part(_)));
        if replies.send(item).await.is_err() || last {
            return;
        }
    }
}

async fn deliver_broadcast(bcast: BCastService, caller: NodeId, topic: String, data: Vec<u8>) {
    let caller = caller.to_string();
    let bcast_service_id = <SendBroadcastMessage<()> as RpcMessage>::ID;
    for endpoint in bcast.resolve(&topic).await {
        let addr = format!("{endpoint}/{bcast_service_id}");
        log::trace!("Net: broadcast from {caller} (topic {topic}) to {addr}");
        if let Err(e) = local_bus::send(&addr, &caller, &data).await {
            log::debug!("Net: delivering a broadcast from {caller} to {addr} failed: {e}");
        }
    }
}

/// The topic registry (`Subscribe`) and `SendBroadcastMessage`: a broadcast
/// goes to connected peers and neighbours from the directory, as many as the
/// `hybrid` backend sends it to (see [`neighbours`]).
fn bind_broadcast(net: &P2pNet) {
    let bcast = net.bcast().clone();
    let _ = typed::bind(
        net::local::BUS_ID,
        move |subscribe: net::local::Subscribe| {
            let bcast = bcast.clone();
            async move {
                let topic = subscribe.topic().to_owned();
                let (is_new, id) = bcast.add(subscribe).await;
                if is_new {
                    log::debug!("Net: created broadcast topic {topic}");
                }
                Ok(id)
            }
        },
    );

    let net = net.clone();
    let bcast_service_id = <SendBroadcastMessage<()> as RpcMessage>::ID;
    let _ = local_bus::subscribe(
        &format!("{}/{}", net::local::BUS_ID, bcast_service_id),
        move |caller: &str, _addr: &str, msg: &[u8]| {
            let result = send_broadcast(&net, caller, msg);
            if let Err(e) = &result {
                log::debug!("Unable to broadcast message: {e}");
            }
            future::ready(result.map(|()| serialization::to_vec(&Ok::<(), ()>(())).unwrap()))
        },
        (),
    );
}

fn send_broadcast(net: &P2pNet, caller: &str, msg: &[u8]) -> Result<(), Error> {
    let stub: SendBroadcastStub = serialization::from_slice(msg)
        .map_err(|e| Error::GsbFailure(format!("Invalid broadcast message: {e}")))?;
    // The receivers take the sender from the stream, so the stream must come
    // from the identity that broadcasts.
    let from = match caller.parse::<NodeId>() {
        Ok(id) if net.is_local(&id) => id,
        _ => net.default_id(),
    };
    let request = GsbMessage::BroadcastRequest(ya_sb_proto::BroadcastRequest {
        caller: from.to_string(),
        topic: stub.topic,
        data: msg.to_vec(),
    });
    let frame = codec::encode_message(request)?;
    let config = net.config();
    let sizes = (
        config.broadcast_size as usize,
        config.pub_broadcast_size as usize,
    );
    net.inner.rt.spawn(neighbours::broadcast(
        net.endpoint(),
        net.neighbourhood(),
        net.data(),
        from,
        frame,
        sizes,
    ));
    Ok(())
}

/// A node that starts broadcasts `NewNeighbour` (`send_bcast_new_neighbour`).
/// As in the `hybrid` backend, its neighbours then ask the directory again
/// at their next broadcast, so the new node is among those they reach; the
/// market answers the same broadcast by sending its offers.
async fn bind_neighbourhood_bcast(net: &P2pNet) -> Result<(), BindBroadcastError> {
    let address = format!("{}/{}", net::local::BUS_ID, NewNeighbour::TOPIC);
    let neighbourhood = net.neighbourhood();
    super::bind_broadcast_with_caller(
        &address,
        move |caller, _: SendBroadcastMessage<NewNeighbour>| {
            log::debug!("Net: new neighbour {caller}, asking the directory again at the next use");
            neighbourhood.invalidate();
            future::ok(())
        },
    )
    .await
}

/// Identity lock and unlock: re-reads the identities and republishes the
/// node record with the default identity and the unlocked aliases. A
/// change of the default identity needs a restart.
async fn bind_identity_events(net: &P2pNet) {
    let endpoint = format!("{}/id", net::BUS_ID);
    let net = net.clone();
    let _ = typed::bind(&endpoint, move |event: IdentityEvent| {
        log::debug!("Identity event received: {event:?}");
        let net = net.clone();
        tokio::task::spawn_local(async move {
            if let Err(e) = refresh_identities(&net).await {
                log::warn!("Updating the p2p node record after an identity change failed: {e:#}");
            }
        });
        future::ok(())
    });

    match typed::service(identity::BUS_ID)
        .send(identity::Subscribe { endpoint })
        .await
    {
        Err(e) => log::warn!("Identity event subscription failed: {e}"),
        Ok(Err(e)) => log::warn!("Identity event subscription failed: {e}"),
        Ok(_) => log::debug!("Subscribed to identity events"),
    }
}

async fn refresh_identities(net: &P2pNet) -> anyhow::Result<()> {
    let ids = local_identities().await?;
    *net.inner.ids.borrow_mut() = ids.all;
    if ids.default_id != net.default_id() {
        log::warn!(
            "The default identity changed to {}: the p2p net keeps {} until a restart",
            ids.default_id,
            net.default_id()
        );
        return Ok(());
    }
    let ep = net.endpoint();
    let wanted = ids.endpoint;
    net.run(async move {
        if ep.identities() != wanted.all() {
            log::info!("Publishing p2p identities {:?}", wanted.all());
            ep.set_identities(wanted).await?;
        }
        Ok::<_, golem_p2p::Error>(())
    })
    .await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix::prelude::*;
    use ya_service_bus::RpcRawCall;

    /// Records the first 4 bytes (big-endian) of each raw call it takes,
    /// slower than they come.
    struct Recorder(std::sync::Arc<std::sync::Mutex<Vec<u32>>>);

    impl Actor for Recorder {
        type Context = actix::Context<Self>;
    }

    impl Handler<RpcRawCall> for Recorder {
        type Result = Result<Vec<u8>, Error>;

        fn handle(&mut self, msg: RpcRawCall, _: &mut Self::Context) -> Self::Result {
            std::thread::sleep(std::time::Duration::from_micros(20));
            let n = u32::from_be_bytes([msg.body[0], msg.body[1], msg.body[2], msg.body[3]]);
            self.0.lock().unwrap().push(n);
            Ok(Vec::new())
        }
    }

    /// The pushes of a push stream reach an actor of another thread (as the
    /// VPN's is) in the order they came, also when its mailbox is full.
    #[actix::test]
    async fn pushes_reach_an_actor_in_order() {
        const N: u32 = 2000;
        let address = "/public/test-ordered-pushes/raw";
        let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = got.clone();
        let arbiter = Arbiter::new();
        let recorder = Recorder::start_in_arbiter(&arbiter.handle(), move |_| Recorder(record));
        ya_service_bus::actix_rpc::bind_raw(address, recorder.recipient());
        let caller: NodeId = "0x95369fc6fd02afeca110b9c32a21fb8ad899ee0a"
            .parse()
            .unwrap();

        let (tx, rx) = mpsc::channel(64);
        let delivery = tokio::task::spawn_local(deliver_pushes(caller, rx));
        for i in 0..N {
            let push = (address.to_string(), i.to_be_bytes().to_vec());
            tx.send(push).await.unwrap();
        }
        drop(tx);
        delivery.await.unwrap();
        for _ in 0..250 {
            if got.lock().unwrap().len() >= N as usize {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(*got.lock().unwrap(), (0..N).collect::<Vec<_>>());
        arbiter.stop();
    }

    #[test]
    fn public_address_of_all_channels() {
        let id = "0x95369fc6fd02afeca110b9c32a21fb8ad899ee0a";
        let node: NodeId = id.parse().unwrap();
        for prefix in ["", "/udp", "/transfer"] {
            assert_eq!(
                public_address(&format!("{prefix}/net/{id}/vpn/VpnControl")),
                Some((node, "/public/vpn/VpnControl".to_string()))
            );
        }
        assert_eq!(
            public_address(&format!("/net/{}/x", id.to_uppercase().replace("0X", "0x"))),
            Some((node, "/public/x".to_string()))
        );
    }

    #[test]
    fn relay_quic_ports() {
        let items: Vec<RelayUrlItem> =
            "https://a.example:56002,quic=56003,https://b.example,https://c.example,quic=off"
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect();
        let relays = relay_configs(&items).unwrap();
        let ports: Vec<_> = relays
            .iter()
            .map(|r| (r.url.to_string(), r.quic.as_ref().map(|q| q.port)))
            .collect();
        assert_eq!(
            ports,
            vec![
                ("https://a.example:56002/".to_string(), Some(56003)),
                ("https://b.example/".to_string(), Some(7842)),
                ("https://c.example/".to_string(), None),
            ]
        );

        for bad in [
            "quic=56003,https://a.example",
            "https://a.example,quic=1,quic=2",
        ] {
            let items: Vec<RelayUrlItem> = bad.split(',').map(|s| s.parse().unwrap()).collect();
            assert!(relay_configs(&items).is_err(), "{}", bad);
        }
    }

    #[test]
    fn public_address_rejects_other_addresses() {
        let id = "0x95369fc6fd02afeca110b9c32a21fb8ad899ee0a";
        for addr in [
            format!("/net/{id}"),
            format!("/net/{id}/"),
            format!("/public/{id}/x"),
            format!("/udpx/net/{id}/x"),
            format!("/from/{id}/to/{id}/x"),
            "/net/0x1234/x".to_string(),
        ] {
            assert_eq!(public_address(&addr), None, "{addr}");
        }
    }
}
