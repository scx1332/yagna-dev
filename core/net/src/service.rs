use std::sync::{Arc, RwLock};

use ya_core_model::net::local::{BindBroadcastError, BroadcastMessage, SendBroadcastMessage};
use ya_core_model::{identity, NodeId};
use ya_service_api_interfaces::{Provider, Service};
use ya_service_bus::{Error, RpcEndpoint, RpcMessage};

use crate::config::{Config, NetType};

pub(crate) async fn identities() -> anyhow::Result<(NodeId, Vec<NodeId>)> {
    let ids: Vec<identity::IdentityInfo> = ya_service_bus::typed::service(identity::BUS_ID)
        .send(identity::List::default())
        .await
        .map_err(anyhow::Error::msg)??;

    let mut default_id = None;
    let ids = ids
        .into_iter()
        .map(|id| {
            if id.is_default {
                default_id = Some(id.node_id);
            }
            id.node_id
        })
        .collect::<Vec<NodeId>>();

    let default_id = default_id.ok_or_else(|| anyhow::anyhow!("no default identity"))?;
    Ok((default_id, ids))
}

/// The Net service: one of the Central, Hybrid and (with the `p2p-net`
/// feature) P2p implementations, chosen by `YA_NET_TYPE` at start.
pub struct Net;

lazy_static::lazy_static! {
    pub(crate) static ref NET_TYPE: Arc<RwLock<NetType>> = Default::default();
}

impl Service for Net {
    type Cli = crate::cli::NetCommand;
}

impl Net {
    pub async fn gsb<Context>(ctx: Context) -> anyhow::Result<()> {
        let config = Config::from_env()?;

        {
            (*NET_TYPE.write().unwrap()) = config.net_type;
        }

        match &config.net_type {
            NetType::Central => {
                crate::central::cli::bind_service();
                crate::central::Net::gsb(ctx, config).await
            }
            NetType::Hybrid => crate::hybrid::Net::gsb(ctx, config).await,
            #[cfg(feature = "p2p-net")]
            NetType::P2p => crate::p2p::Net::gsb(ctx, config).await,
        }
    }

    pub fn rest<CONTEXT: Provider<Self, ()>>(_: &CONTEXT) -> actix_web::Scope {
        let net_type = { *NET_TYPE.read().unwrap() };
        match net_type {
            NetType::Central => crate::central::web_scope(),
            NetType::Hybrid => crate::hybrid::web_scope(),
            #[cfg(feature = "p2p-net")]
            NetType::P2p => crate::p2p::web_scope(),
        }
    }

    pub async fn shutdown() -> anyhow::Result<()> {
        let config = Config::from_env()?;

        {
            (*NET_TYPE.write().unwrap()) = config.net_type;
        }

        match &config.net_type {
            NetType::Central => Ok(()),
            NetType::Hybrid => crate::hybrid::Net::shutdown().await,
            #[cfg(feature = "p2p-net")]
            NetType::P2p => crate::p2p::Net::shutdown().await,
        }
    }
}

/// Chooses one of implementations of `broadcast` function
/// for Central, Hybrid or P2p Net.
pub async fn broadcast<M, S>(
    caller: S,
    message: M,
) -> Result<
    Result<
        <SendBroadcastMessage<M> as RpcMessage>::Item,
        <SendBroadcastMessage<M> as RpcMessage>::Error,
    >,
    Error,
>
where
    M: BroadcastMessage + Send + Sync + Unpin + 'static,
    S: ToString + 'static,
{
    let net_type = { *NET_TYPE.read().unwrap() };
    match net_type {
        NetType::Central => crate::central::broadcast(caller, message).await,
        NetType::Hybrid => crate::hybrid::broadcast(caller, message).await,
        #[cfg(feature = "p2p-net")]
        NetType::P2p => crate::p2p::broadcast(caller, message).await,
    }
}

/// Tells the neighbours that this node started (a `NewNeighbour`
/// broadcast), on the nets where broadcasts reach only neighbours.
pub async fn send_bcast_new_neighbour() {
    let net_type = { *NET_TYPE.read().unwrap() };
    match net_type {
        NetType::Central => {}
        NetType::Hybrid => crate::hybrid::send_bcast_new_neighbour().await,
        #[cfg(feature = "p2p-net")]
        NetType::P2p => crate::p2p::send_bcast_new_neighbour().await,
    }
}

/// Chooses one of implementations of `bind_broadcast_with_caller` function
/// for Central, Hybrid or P2p Net.
pub async fn bind_broadcast_with_caller<M, T, F>(
    broadcast_address: &str,
    handler: F,
) -> Result<(), BindBroadcastError>
where
    M: BroadcastMessage + Send + Sync + 'static,
    T: std::future::Future<
            Output = Result<
                <SendBroadcastMessage<M> as RpcMessage>::Item,
                <SendBroadcastMessage<M> as RpcMessage>::Error,
            >,
        > + 'static,
    F: FnMut(String, SendBroadcastMessage<M>) -> T + Send + 'static,
{
    let net_type = { *NET_TYPE.read().unwrap() };
    match net_type {
        NetType::Central => {
            crate::central::bind_broadcast_with_caller(broadcast_address, handler).await
        }
        NetType::Hybrid => {
            crate::hybrid::bind_broadcast_with_caller(broadcast_address, handler).await
        }
        #[cfg(feature = "p2p-net")]
        NetType::P2p => crate::p2p::bind_broadcast_with_caller(broadcast_address, handler).await,
    }
}
