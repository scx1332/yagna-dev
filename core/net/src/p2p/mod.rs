//! The `p2p` net backend: GSB calls between nodes over [golem-p2p]
//! (iroh: QUIC, TLS 1.3, hole punching, relays). Selected with
//! `YA_NET_TYPE=p2p`; compiled only with the `p2p-net` feature. Nodes on it
//! form a network of their own: they cannot talk to `hybrid` or `central`
//! nodes. See `docs/golem-p2p-integration.md`.
//!
//! # Threading model
//!
//! Two worlds meet here: the GSB client is not `Send` and runs on actix
//! arbiters, while golem-p2p needs a tokio runtime that it can spawn tasks
//! on.
//!
//! * **Net thread.** As in the `hybrid` backend, the backend runs on an OS
//!   thread of its own with its own actix system ([`Net::gsb`]). All GSB
//!   handlers of the backend are bound from that thread, so they run there,
//!   and every GSB call the backend makes (local services, the identity
//!   service) is made there. Nothing on this thread touches golem-p2p
//!   streams or awaits golem-p2p futures.
//! * **p2p runtime.** A dedicated multi-thread tokio runtime (2 to 4 worker
//!   threads named `golem-p2p`), owned by the net thread. The golem-p2p
//!   [`Endpoint`](golem_p2p::Endpoint) is bound on it, so its background
//!   tasks (`tokio::spawn` inside the library) land there too. Every async
//!   golem-p2p call, and every read and write of a QUIC stream, runs in a
//!   task spawned on this runtime ([`transport`]).
//! * **Bridges.** The two sides only exchange messages over `tokio::sync`
//!   channels, which work across runtimes:
//!   * outgoing call: a GSB handler on the net thread spawns
//!     [`transport::call`] on the p2p runtime and gets the reply chunks back
//!     on an `mpsc` channel. If the GSB caller gives up (drops the reply),
//!     the transport task notices the closed channel and resets the QUIC
//!     stream, so the peer stops working on it;
//!   * incoming call: the accept loop runs on the p2p runtime, one task per
//!     incoming stream; the request goes to the net thread as an
//!     [`transport::Incoming`] message, the net thread calls the local bus
//!     and sends the reply chunks back on an `mpsc` channel that the stream
//!     task writes to the QUIC stream. If the peer goes away, the write
//!     fails, the channel closes and the net thread drops the local call;
//!   * signing: golem-p2p asks its [`Signer`](golem_p2p::Signer) (a `Send`
//!     future) to sign record digests; [`signer::GsbSigner`] forwards each
//!     request to the net thread, which calls `identity::Sign` over GSB and
//!     answers on a `oneshot` channel.
//!
//! Shutdown: `/local/net/Shutdown` closes the endpoint on the p2p runtime;
//! [`Net::shutdown`] then stops the net thread's actix system, after which
//! the thread shuts the p2p runtime down (outside of any async context, as
//! tokio requires).
//!
//! # Wire format
//!
//! One bidirectional golem-p2p stream per GSB call, opened from the calling
//! identity to the called one, so the callee learns the caller from the
//! authenticated stream ([`golem_p2p::IncomingStream::from`]), never from
//! the message. Frames are the GSB protobuf packets of the `hybrid` backend
//! (4-byte big-endian length, then the packet; `hybrid/codec.rs`). The
//! caller sends one `CallRequest` and finishes its side; the callee answers
//! with `CallReply` frames, partial ones followed by a full one (or an
//! error), and finishes. A push (`no_reply`) and a broadcast
//! (`BroadcastRequest`) get no answer. All channels (`/net`, `/udp/net`,
//! `/transfer/net` and their `/from` forms) use the same reliable streams;
//! every call has a stream of its own, so a large transfer does not hold up
//! other calls. The exception are pushes on the unreliable channel
//! (`/udp/...`, the VPN's packets): those of one (caller, callee) pair go,
//! in order, over one long-lived stream that starts with
//! [`transport::PUSH_PREAMBLE`] and carries one `CallRequest` frame per
//! push. A stream per packet let packets overtake each other, which TCP
//! inside the VPN treats as loss.
//! The receiver hands them to the local bus one by one, each once the one
//! before it was taken: handed over at once, pushes that found the VPN
//! actor's mailbox full overtook each other again.
//!
//! With `YA_NET_VPN_DATAGRAMS=on` (off by default; `recv` only answers),
//! the push stream also binds a channel per address with the receiver, and
//! pushes that fit then go as QUIC datagrams on the stream's connection,
//! 3 bytes of header and the push data ([`datagram`]). A frame too big for a
//! datagram goes on the stream, or, if it is an IPv4 DF or large IPv6
//! packet from an ExeUnit and the limit is settled, is dropped with an ICMP
//! "too big" back to its sender; TCP SYNs get their MSS clamped
//! ([`router`]). Frames from the node's own VPN stack (`crate::vpn`) never
//! get ICMP. A receiver without the switch skips binds as unknown addresses,
//! so the sender keeps to the stream.
//!
//! # Broadcasts
//!
//! A broadcast goes to as many nodes as in the `hybrid` backend: the peers
//! the node is connected to, then its neighbours from the directory, the
//! nodes whose IDs are closest to its own (see [`neighbours`]). The
//! directory answers neighbour queries only if its operator turned the
//! option on; without it, broadcasts reach connected peers only, and the
//! node logs that once.

mod cli;
mod data;
mod datagram;
mod exeunit;
mod neighbours;
mod router;
mod service;
mod signer;
mod transport;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::anyhow;
use futures::channel::oneshot;

use ya_core_model::net::local::NewNeighbour;
use ya_service_bus::timeout::IntoTimeoutFuture;
use ya_service_bus::{typed, RpcEndpoint};

use crate::config::Config;

pub use crate::hybrid::{bind_broadcast_with_caller, broadcast, web_scope};

lazy_static::lazy_static! {
    static ref SHUTDOWN_TX: Mutex<Option<oneshot::Sender<()>>> = Default::default();
}

pub struct Net;

impl Net {
    /// Starts the backend on a thread of its own (see the module docs) and
    /// returns once the endpoint is bound and the GSB handlers are in place.
    pub async fn gsb<Context>(_: Context, config: Config) -> anyhow::Result<()> {
        ya_service_bus::serialization::CONFIG.set_compress(true);

        let (started_tx, started_rx) = oneshot::channel();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        std::thread::Builder::new()
            .name("p2p-net".into())
            .spawn(move || {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(2)
                    .clamp(2, 4);
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(workers)
                    .thread_name("golem-p2p")
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = started_tx.send(Err(anyhow!("p2p net runtime: {e}")));
                        return;
                    }
                };
                let handle = rt.handle().clone();

                let system = actix::System::new();
                system.block_on(async move {
                    match service::start_network(Arc::new(config), handle).await {
                        Ok(net) => {
                            SHUTDOWN_TX.lock().unwrap().replace(shutdown_tx);
                            let _ = started_tx.send(Ok(()));
                            let _ = shutdown_rx.await;
                            net.close().await;
                        }
                        Err(e) => {
                            let _ = started_tx.send(Err(e));
                        }
                    }
                });
                drop(system);
                // Outside of the actix system: a runtime may not be dropped
                // in an async context.
                rt.shutdown_timeout(Duration::from_secs(2));
                log::debug!("p2p net thread stopped");
            })?;

        started_rx
            .await
            .map_err(|_| anyhow!("p2p net thread stopped while starting"))?
    }

    pub async fn shutdown() -> anyhow::Result<()> {
        if typed::service(ya_core_model::net::local::BUS_ID)
            .send(ya_core_model::net::local::Shutdown {})
            .timeout(Some(Duration::from_secs(30)))
            .await
            .is_err()
        {
            log::info!("NET shutdown due to timeout.");
        }

        let tx = SHUTDOWN_TX.lock().unwrap().take();
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
        Ok(())
    }
}

/// Tells the neighbours that this node started, as the `hybrid` backend
/// does: they ask the directory for neighbours again, and their markets send
/// their offers.
pub async fn send_bcast_new_neighbour() {
    let node_id = match crate::service::identities().await {
        Ok((node_id, _)) => node_id,
        Err(e) => {
            log::error!("Error broadcasting new neighbour: {e}");
            return;
        }
    };
    log::debug!("Broadcasting new neighbour notification.");
    if let Err(e) = broadcast(node_id, NewNeighbour {}).await {
        log::error!("Error broadcasting new neighbour: {e}");
    }
}
