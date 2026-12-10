//! The node's neighbourhood and the broadcast fan-out. Runs on the p2p
//! runtime (see the module docs of `p2p`), except [`Neighbourhood::invalidate`].
//!
//! Sizes and refresh follow the `hybrid` backend, whose relay client
//! (`ya_relay_client::Client::broadcast`) sends a broadcast to `count` nodes:
//! the peers it has sessions with, chosen at random, then the neighbours the
//! relay server returns, closest first, until there are `count`. `count` is
//! `YA_NET_PUB_BROADCAST_SIZE` (30) for a node with a public address,
//! `YA_NET_BROADCAST_SIZE` (5) otherwise. The neighbours are kept for 5
//! minutes and forgotten when a `NewNeighbour` broadcast arrives. Here the
//! sessions are golem-p2p connections, the neighbours come from the
//! directory ([`Discovery::neighbours`]), which chooses them as the relay
//! server does (closest node IDs by Hamming distance), and a node has a
//! public address if its record lists one (the public address of `yagna net
//! status`). Unlike the relay server's check, that does not prove the
//! address is reachable: iroh publishes the address relays see.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::seq::SliceRandom;
use tokio::time::Instant;

use golem_p2p::discovery::MAX_NEIGHBOURS;
use golem_p2p::{Discovery, DiscoveryError, Endpoint};
use ya_core_model::NodeId;

use super::data::DataChannel;
use super::service::{from_p2p, is_public, to_p2p};
use super::transport;

/// How long the neighbours from the directory are used, as the `hybrid`
/// backend's relay client keeps them (`neighbourhood_ttl`).
const NEIGHBOURHOOD_TTL: Duration = Duration::from_secs(300);

/// How long after a failed query the directory is asked again.
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(30);

/// Longest wait for the directories' answer (each has a 10 s timeout).
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);

/// The neighbours of this node from the directory, cached. Shared by the
/// broadcasts and `ListNeighbours`.
pub(super) struct Neighbourhood {
    discovery: Arc<dyn Discovery>,
    /// The neighbours are the nodes closest to our default identity.
    me: golem_p2p::NodeId,
    /// How many neighbours are asked for, at least: the larger broadcast size.
    size: usize,
    /// One query at a time: broadcasts that need neighbours meanwhile wait
    /// for its answer instead of asking too.
    query: tokio::sync::Mutex<()>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Default identities of the neighbours, closest first.
    nodes: Vec<NodeId>,
    /// How many were asked for; the directory may know fewer nodes.
    asked: usize,
    /// When to ask the directory again; `None`: at the next use.
    expires: Option<Instant>,
    /// Why the last query failed.
    error: Option<DiscoveryError>,
    /// A failure was logged as a warning; until a query succeeds, further
    /// failures are logged at debug level only.
    warned: bool,
}

impl State {
    /// The neighbours, those of an earlier query if the last one failed;
    /// the error only if there are none.
    fn result(&self, count: usize) -> Result<Vec<NodeId>, DiscoveryError> {
        match &self.error {
            Some(e) if self.nodes.is_empty() => Err(e.clone()),
            _ => Ok(self.nodes.iter().take(count).copied().collect()),
        }
    }
}

impl Neighbourhood {
    pub(super) fn new(discovery: Arc<dyn Discovery>, me: NodeId, size: usize) -> Self {
        Neighbourhood {
            discovery,
            me: to_p2p(me),
            size: size.clamp(1, MAX_NEIGHBOURS),
            query: Default::default(),
            state: Default::default(),
        }
    }

    /// The `count` (at most `MAX_NEIGHBOURS`) nodes closest to ours, closest
    /// first. Asks the directory only if the cached neighbours are older
    /// than 5 minutes (30 s after a failure), fewer than asked for now, or
    /// invalidated. [`DiscoveryError::Unsupported`] if the directory does
    /// not answer neighbour queries.
    pub(super) async fn get(&self, count: usize) -> Result<Vec<NodeId>, DiscoveryError> {
        let count = count.min(MAX_NEIGHBOURS);
        if let Some(cached) = self.cached(count) {
            return cached;
        }
        let _query = self.query.lock().await;
        // Another caller may have asked while this one waited.
        if let Some(cached) = self.cached(count) {
            return cached;
        }

        let asked = count.max(self.size);
        let answer = tokio::time::timeout(QUERY_TIMEOUT, self.discovery.neighbours(self.me, asked))
            .await
            .unwrap_or_else(|_| Err(DiscoveryError::Service("no answer in time".into())));

        let mut state = self.state.lock().unwrap();
        state.asked = asked;
        match answer {
            Ok(records) => {
                state.nodes = records.iter().map(|r| from_p2p(r.default_id())).collect();
                state.expires = Some(Instant::now() + NEIGHBOURHOOD_TTL);
                state.error = None;
                if state.warned {
                    log::info!(
                        "Net: neighbours from the directory again ({} nodes)",
                        state.nodes.len()
                    );
                    state.warned = false;
                }
                log::debug!("Net: neighbours from the directory: {:?}", state.nodes);
            }
            Err(e) => {
                let retry = match e {
                    DiscoveryError::Unsupported => {
                        state.nodes.clear();
                        NEIGHBOURHOOD_TTL
                    }
                    _ => RETRY_AFTER_ERROR,
                };
                if state.warned {
                    log::debug!("Net: no neighbours from the directory: {e}");
                } else {
                    state.warned = true;
                    match e {
                        DiscoveryError::Unsupported => log::warn!(
                            "Net: the directory does not answer neighbour queries (not enabled \
                             there): broadcasts, and so market offers, reach only the peers \
                             this node is connected to"
                        ),
                        _ => log::warn!(
                            "Net: asking the directory for neighbours failed: {e}. Broadcasts \
                             go to connected peers and earlier neighbours until it answers"
                        ),
                    }
                }
                state.error = Some(e);
                state.expires = Some(Instant::now() + retry);
            }
        }
        state.result(count)
    }

    fn cached(&self, count: usize) -> Option<Result<Vec<NodeId>, DiscoveryError>> {
        let state = self.state.lock().unwrap();
        let fresh = state.expires.is_some_and(|t| Instant::now() < t) && state.asked >= count;
        fresh.then(|| state.result(count))
    }

    /// The next use asks the directory again (after a `NewNeighbour`
    /// broadcast: a node started nearby).
    pub(super) fn invalidate(&self) {
        self.state.lock().unwrap().expires = None;
    }
}

/// Default identities of the peers we are connected to, one per peer.
/// Data channel endpoints (ExeUnits) are not peers of the network.
pub(super) fn connected_peers(ep: &Endpoint, data: &DataChannel) -> Vec<NodeId> {
    peers_of(
        ep.connections()
            .into_iter()
            .map(|c| (c.remote_endpoint_id(), c.peer().default_id())),
        |e| data.admissions().is_data_peer(e),
    )
}

/// One default identity per remote endpoint, without data endpoints.
fn peers_of<E: Eq + std::hash::Hash>(
    connections: impl IntoIterator<Item = (E, golem_p2p::NodeId)>,
    is_data_peer: impl Fn(&E) -> bool,
) -> Vec<NodeId> {
    let mut seen = HashSet::new();
    connections
        .into_iter()
        .filter(|(e, _)| !is_data_peer(e))
        .filter_map(|(e, id)| seen.insert(e).then(|| from_p2p(id)))
        .collect()
}

/// The nodes a broadcast goes to: at most `limit` connected peers, chosen
/// at random, then the closest neighbours until there are `limit`.
fn targets(mut peers: Vec<NodeId>, neighbours: Vec<NodeId>, limit: usize) -> Vec<NodeId> {
    peers.shuffle(&mut rand::thread_rng());
    peers.truncate(limit);
    for n in neighbours {
        if peers.len() >= limit {
            break;
        }
        if !peers.contains(&n) {
            peers.push(n);
        }
    }
    peers
}

/// Sends `frame` (a `BroadcastRequest`) from `from` to as many nodes as
/// `sizes` says: `(YA_NET_BROADCAST_SIZE, YA_NET_PUB_BROADCAST_SIZE)`, the
/// second if our record lists a public address (see the module docs). Each
/// node gets the frame in a task of its own, connecting if needed, so a node
/// that cannot be reached delays or fails nobody else.
pub(super) async fn broadcast(
    ep: Endpoint,
    neighbourhood: Arc<Neighbourhood>,
    data: Arc<DataChannel>,
    from: NodeId,
    frame: Vec<u8>,
    sizes: (usize, usize),
) {
    let own = ep.local_record();
    let limit = if own.record().direct_addrs.iter().any(is_public) {
        sizes.1
    } else {
        sizes.0
    };
    let peers = connected_peers(&ep, &data);
    let neighbours = if peers.len() < limit {
        // Without neighbours (no directory answer), connected peers only.
        neighbourhood.get(limit).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    let targets: Vec<NodeId> = targets(peers, neighbours, limit)
        .into_iter()
        .filter(|id| !own.contains(&to_p2p(*id)))
        .collect();
    log::trace!(
        "Net: broadcast from {from} to {} nodes: {targets:?}",
        targets.len()
    );
    for to in targets {
        tokio::spawn(transport::call(ep.clone(), from, to, frame.clone(), None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: usize) -> Vec<NodeId> {
        (0..n).map(|_| rand::random::<[u8; 20]>().into()).collect()
    }

    #[test]
    fn targets_are_peers_then_closest_neighbours() {
        let peers = ids(3);
        let neighbours = ids(4);

        // Room for all: every peer, then the neighbours in their order.
        let mut with_dup = neighbours.clone();
        with_dup.insert(1, peers[0]);
        let t = targets(peers.clone(), with_dup, 30);
        assert_eq!(t.len(), 7);
        assert!(peers.iter().all(|p| t[..3].contains(p)));
        assert_eq!(t[3..], neighbours[..]);

        // Fewer than the peers: peers only.
        let t = targets(peers.clone(), neighbours.clone(), 2);
        assert_eq!(t.len(), 2);
        assert!(t.iter().all(|n| peers.contains(n)));

        // Filled up with the closest neighbours.
        let t = targets(peers.clone(), neighbours.clone(), 5);
        assert_eq!(t[3..], neighbours[..2]);

        // Nobody connected.
        assert_eq!(targets(vec![], neighbours.clone(), 3), neighbours[..3]);
    }

    #[test]
    fn data_endpoints_are_not_peers() {
        let p2p = |b: u8| golem_p2p::NodeId::from_bytes([b; 20]);
        // Endpoints 1 and 2 are peers (2 twice: two connections); 3 is an
        // admitted data endpoint.
        let conns = vec![(1, p2p(1)), (2, p2p(2)), (2, p2p(2)), (3, p2p(3))];
        let peers = peers_of(conns.clone(), |e| *e == 3);
        assert_eq!(peers, vec![from_p2p(p2p(1)), from_p2p(p2p(2))]);
        assert_eq!(peers_of(conns, |_| false).len(), 3);
    }

    #[test]
    fn earlier_neighbours_outlive_a_failed_query() {
        let nodes = ids(3);
        let mut state = State {
            nodes: nodes.clone(),
            asked: 5,
            ..Default::default()
        };
        assert_eq!(state.result(2).unwrap(), nodes[..2]);
        state.error = Some(DiscoveryError::Service("down".into()));
        assert_eq!(state.result(5).unwrap(), nodes);
        state.nodes.clear();
        assert!(state.result(5).is_err());
    }
}
