//! `/local/net` services of the `p2p` backend (used by `yagna net ...`, the
//! REST status endpoint and the healthcheck). golem-p2p has no sessions or
//! virtual sockets; a "session" here is a connection to a peer.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use futures::future::join_all;
use futures::{FutureExt, TryFutureExt};

use golem_p2p::iroh::TransportAddr;
use golem_p2p::{DiscoveryError, PathKind, VerifiedRecord};
use ya_core_model::net::local::{
    self as model, FindNodeResponse, GsbPingResponse, SessionResponse, StatusError, StatusMetrics,
};
use ya_core_model::net::{
    self as ya_net, GenericNetError, GsbRemotePing, RemoteEndpoint, DIAGNOSTIC,
};
use ya_core_model::NodeId;
use ya_service_bus::timeout::IntoTimeoutFuture;
use ya_service_bus::typed::ServiceBinder;
use ya_service_bus::{typed as bus, RpcEndpoint};

use super::service::{from_p2p, is_public, to_p2p, P2pNet};

const PING_TIMEOUT: Duration = Duration::from_secs(10);

fn status_err(e: impl std::fmt::Display) -> StatusError {
    StatusError::RuntimeException(e.to_string())
}

fn net_err(e: impl std::fmt::Display) -> GenericNetError {
    GenericNetError(e.to_string())
}

pub(super) fn bind_service(net: &P2pNet) {
    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |_: model::Shutdown| {
        let n = n.clone();
        async move {
            n.close().await;
            Ok(())
        }
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |_: model::Status| {
        status(n.clone()).map_err(status_err)
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |_: model::Sessions| {
        sessions(n.clone()).map_err(status_err)
    });

    let _ = bus::bind(model::BUS_ID, move |_: model::Sockets| {
        futures::future::err(status_err("Not implemented for the p2p network"))
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |msg: model::FindNode| {
        find_node(n.clone(), msg.node_id).map_err(status_err)
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |msg: model::Connect| {
        connect(n.clone(), msg.node).map_err(net_err)
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |msg: model::Disconnect| {
        disconnect(n.clone(), msg.node).map_err(net_err)
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |msg: model::GsbPing| {
        ping(n.clone(), msg.nodes).map_err(status_err)
    });

    let n = net.clone();
    let _ = bus::bind(model::BUS_ID, move |msg: model::ListNeighbours| {
        list_neighbours(n.clone(), msg.size as usize).map_err(status_err)
    });

    ServiceBinder::new(DIAGNOSTIC, &(), ())
        .bind(move |_, _caller: String, _msg: GsbRemotePing| async move { Ok(GsbRemotePing {}) });
}

/// Traffic totals; rates are not measured by this backend.
fn metrics(tx: u64, rx: u64) -> StatusMetrics {
    StatusMetrics {
        tx_total: tx as usize,
        tx_current: 0.0,
        tx_avg: 0.0,
        rx_total: rx as usize,
        rx_current: 0.0,
        rx_avg: 0.0,
    }
}

async fn status(net: P2pNet) -> anyhow::Result<model::StatusResponse> {
    let ep = net.endpoint();
    let (listen_address, public_address, sessions, tx, rx) = net
        .run(async move {
            let listen = ep.iroh().bound_sockets().into_iter().next();
            let record = ep.local_record();
            let public = record
                .record()
                .direct_addrs
                .iter()
                .find(|a| is_public(a))
                .copied();
            let connections = ep.connections();
            let (tx, rx) = connections.iter().fold((0, 0), |(tx, rx), c| {
                let s = c.iroh_connection().stats();
                (tx + s.udp_tx.bytes, rx + s.udp_rx.bytes)
            });
            (listen, public, connections.len(), tx, rx)
        })
        .await?;
    Ok(model::StatusResponse {
        node_id: net.default_id(),
        listen_address,
        public_address,
        sessions,
        metrics: metrics(tx, rx),
    })
}

async fn sessions(net: P2pNet) -> anyhow::Result<Vec<SessionResponse>> {
    let ep = net.endpoint();
    net.run(async move {
        ep.connections()
            .into_iter()
            .map(|c| {
                let conn = c.iroh_connection();
                let paths = conn.paths();
                let selected = paths.iter().find(|p| p.is_selected());
                let remote_address = match selected.as_ref().map(|p| p.remote_addr()) {
                    Some(TransportAddr::Ip(addr)) => *addr,
                    _ => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                };
                let ping = selected.map(|p| p.rtt()).unwrap_or_default();
                let stats = conn.stats();
                SessionResponse {
                    node_id: Some(from_p2p(c.peer().default_id())),
                    id: c.remote_endpoint_id().fmt_short().to_string(),
                    session_type: path_name(c.path()).to_string(),
                    remote_address,
                    seen: Duration::ZERO,
                    duration: Duration::ZERO,
                    ping,
                    metrics: metrics(stats.udp_tx.bytes, stats.udp_rx.bytes),
                }
            })
            .collect()
    })
    .await
}

fn path_name(path: PathKind) -> &'static str {
    match path {
        PathKind::Direct => "p2p",
        PathKind::Relay => "relay",
        PathKind::Unknown => "unknown",
    }
}

fn record_response(record: &VerifiedRecord) -> FindNodeResponse {
    FindNodeResponse {
        identities: record.identities().iter().copied().map(from_p2p).collect(),
        endpoints: record.record().direct_addrs.clone(),
        // When the record was signed, in seconds since the Unix epoch (the
        // sequence number is that time in microseconds).
        seen: record.seq() / 1_000_000,
        slot: 0,
        encryption: Vec::new(),
    }
}

async fn find_node(net: P2pNet, node_id: String) -> anyhow::Result<FindNodeResponse> {
    let id: NodeId = node_id
        .parse()
        .map_err(|e| anyhow!("invalid node id {node_id}: {e}"))?;
    let discovery = net.discovery();
    let record = net
        .run(async move { discovery.lookup(to_p2p(id)).await })
        .await??
        .ok_or_else(|| anyhow!("Node {id} not found"))?;
    Ok(record_response(&record))
}

async fn connect(net: P2pNet, node: NodeId) -> anyhow::Result<FindNodeResponse> {
    let ep = net.endpoint();
    let record = net
        .run(async move { ep.connect(to_p2p(node)).await.map(|c| c.peer()) })
        .await??;
    Ok(record_response(&record))
}

async fn disconnect(net: P2pNet, node: NodeId) -> anyhow::Result<()> {
    let ep = net.endpoint();
    let target = to_p2p(node);
    let closed = net
        .run(async move {
            let mut closed = 0;
            for c in ep.connections() {
                if c.peer().contains(&target) {
                    c.close();
                    closed += 1;
                }
            }
            closed
        })
        .await?;
    if closed == 0 {
        anyhow::bail!("Not connected to {node}");
    }
    Ok(())
}

/// The neighbours from the directory, closest first (the cached ones that
/// broadcasts use). If the directory does not answer neighbour queries,
/// the connected peers, which are then all that broadcasts reach.
async fn list_neighbours(net: P2pNet, size: usize) -> anyhow::Result<Vec<NodeId>> {
    let neighbourhood = net.neighbourhood();
    match net
        .run(async move { neighbourhood.get(size).await })
        .await?
    {
        Ok(nodes) => Ok(nodes),
        Err(DiscoveryError::Unsupported) => Ok(connected_peers(net)
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .take(size)
            .collect()),
        Err(e) => Err(anyhow!("Neighbours from the directory: {e}")),
    }
}

/// `(default id, path)` of every connected peer, one entry per peer. Data
/// channel endpoints (ExeUnits) are not peers of the network.
async fn connected_peers(net: P2pNet) -> anyhow::Result<Vec<(NodeId, PathKind)>> {
    let ep = net.endpoint();
    let data = net.data();
    net.run(async move {
        let mut seen = HashSet::new();
        ep.connections()
            .into_iter()
            .filter(|c| !data.admissions().is_data_peer(&c.remote_endpoint_id()))
            .filter(|c| seen.insert(c.remote_endpoint_id()))
            .map(|c| (from_p2p(c.peer().default_id()), c.path()))
            .collect()
    })
    .await
}

/// Measures a GSB round trip to each node over `/net` and `/udp/net` (the
/// same streams in this backend). Without nodes: all connected peers.
async fn ping(net: P2pNet, nodes: Vec<NodeId>) -> anyhow::Result<Vec<GsbPingResponse>> {
    let nodes = if nodes.is_empty() {
        connected_peers(net.clone())
            .await?
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    } else {
        nodes
    };
    let from = net.default_id();

    let results = join_all(nodes.iter().map(|&to| {
        let udp = async move {
            let start = Instant::now();
            ya_net::from(from)
                .to(to)
                .service_udp(DIAGNOSTIC)
                .send(GsbRemotePing {})
                .timeout(Some(PING_TIMEOUT))
                .await???;
            anyhow::Ok(start.elapsed())
        }
        .map_err(|e| anyhow!("(Udp ping). {e}"));
        let tcp = async move {
            let start = Instant::now();
            ya_net::from(from)
                .to(to)
                .service(DIAGNOSTIC)
                .send(GsbRemotePing {})
                .timeout(Some(PING_TIMEOUT))
                .await???;
            anyhow::Ok(start.elapsed())
        }
        .map_err(|e| anyhow!("(Tcp ping). {e}"));
        futures::future::join(udp, tcp).map(move |r| (to, r))
    }))
    .await;

    let peers = connected_peers(net).await?;
    Ok(results
        .into_iter()
        .map(|(node_id, (udp, tcp))| {
            for e in [&udp, &tcp].iter().filter_map(|r| r.as_ref().err()) {
                log::warn!("Failed to ping node: {node_id} {e}");
            }
            GsbPingResponse {
                node_id,
                node_alias: None,
                tcp_ping: tcp.ok(),
                udp_ping: udp.ok(),
                is_p2p: peers
                    .iter()
                    .any(|(id, path)| *id == node_id && *path == PathKind::Direct),
            }
        })
        .collect())
}
