use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::rc::Rc;
use std::str::FromStr;
use std::time::Duration;

use actix::prelude::*;
use futures::channel::oneshot::Canceled;
use futures::channel::{mpsc, oneshot};
use futures::{future, future::BoxFuture, Future, FutureExt, SinkExt, StreamExt, TryFutureExt};
use smoltcp::iface::Route;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio_stream::wrappers::UnboundedReceiverStream;
use uuid::Uuid;

use ya_utils_networking::vpn::socket::{TCP_ACK_DELAY, TCP_CONN_TIMEOUT};
use ya_utils_networking::vpn::stack::interface::{add_iface_address, add_iface_route, tap_iface};

use crate::budget::{self, SendBudgets, Writer};
use crate::message::*;
use crate::Result;

use ya_core_model::activity::{VpnControl, VpnPacket};
use ya_core_model::NodeId;
use ya_service_bus::typed::{self, Endpoint};
use ya_service_bus::{actix_rpc, RpcEndpoint, RpcEnvelope, RpcRawCall};
use ya_utils_networking::vpn::common::{to_ip, to_net};
use ya_utils_networking::vpn::stack::{
    self as net, EgressReceiver, IngressEvent, IngressReceiver, StackConfig,
};
use ya_utils_networking::vpn::*;

/// How long a closed TCP connection waits for the VM to close its side too;
/// then its socket is dropped from the stack.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct VpnSupervisor {
    networks: HashMap<String, Addr<Vpn>>,
    blueprints: HashMap<String, ya_client_model::net::Network>,
    ownership: HashMap<NodeId, BTreeSet<String>>,
    arbiter: Arbiter,
}

impl Default for VpnSupervisor {
    fn default() -> Self {
        Self {
            networks: Default::default(),
            blueprints: Default::default(),
            ownership: Default::default(),
            arbiter: Arbiter::new(),
        }
    }
}

impl VpnSupervisor {
    pub fn get_networks(&self, node_id: &NodeId) -> Vec<ya_client_model::net::Network> {
        self.ownership
            .get(node_id)
            .map(|networks| {
                networks
                    .iter()
                    .filter_map(|id| self.blueprints.get(id.as_str()))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_network(&self, node_id: &NodeId, network_id: &str) -> Result<Addr<Vpn>> {
        self.owner(node_id, network_id)?;
        self.vpn(network_id)
    }

    pub fn get_blueprint(
        &self,
        node_id: &NodeId,
        network_id: &str,
    ) -> Result<ya_client_model::net::Network> {
        self.owner(node_id, network_id)?;
        self.blueprints
            .get(network_id)
            .cloned()
            .ok_or(Error::NetNotFound)
    }

    pub async fn create_network(
        &mut self,
        node_id: NodeId,
        network: ya_client_model::net::NewNetwork,
    ) -> Result<ya_client_model::net::Network> {
        let net = to_net(&network.ip, network.mask.as_ref())?;
        let node_ip = IpCidr::new(
            net.hosts()
                .next()
                .ok_or_else(|| Error::Other("No IP address found".into()))?
                .into(),
            net.prefix_len(),
        );

        let net_id = Uuid::new_v4().to_simple().to_string();
        let net_ip = IpCidr::new(net.addr().into(), net.prefix_len());

        log::info!("Creating network: {net_id} ({net_ip})");

        let net_gw = match network
            .gateway
            .as_ref()
            .map(|g| IpAddr::from_str(g))
            .transpose()?
        {
            Some(gw) => gw,
            None => net
                .hosts()
                .next()
                .ok_or_else(|| Error::NetCidr(net.addr(), net.prefix_len()))?,
        };

        let vpn_net = Network::new(&net_id, net);
        let budget = budget::from_env();

        let actor = self
            .arbiter
            .spawn_ext(async move {
                let vpn = Vpn::new(
                    node_id,
                    vpn_net,
                    create_stack_network(node_ip, net_ip, net_gw, budget)?,
                    budget,
                );
                Ok::<_, Error>(vpn.start())
            })
            .await?;

        let network = ya_client_model::net::Network {
            id: net_id.clone(),
            ip: net_ip.to_string(),
            mask: net.netmask().to_string(),
            gateway: net_gw.to_string(),
        };

        self.networks.insert(net_id.clone(), actor);
        self.blueprints.insert(net_id.clone(), network.clone());
        self.ownership.entry(node_id).or_default().insert(net_id);

        Ok(network)
    }

    pub fn remove_network<'a>(
        &mut self,
        node_id: &NodeId,
        network_id: &str,
    ) -> Result<BoxFuture<'a, Result<()>>> {
        log::info!("Removing network: {network_id}");

        self.owner(node_id, network_id)?;
        let vpn = self.networks.remove(network_id).ok_or(Error::NetNotFound)?;
        self.blueprints.remove(network_id);
        self.remove_ownership(node_id, network_id);
        self.forward(vpn, Shutdown {})
    }

    fn remove_ownership(&mut self, node_id: &NodeId, network_id: &str) {
        if let Some(ownership) = self.ownership.get_mut(node_id) {
            ownership.remove(network_id);
            if ownership.is_empty() {
                self.ownership.remove(node_id);
            }
        }
    }

    pub fn remove_node<'a>(
        &mut self,
        node_id: &NodeId,
        network_id: &str,
        id: String,
    ) -> Result<BoxFuture<'a, Result<()>>> {
        log::info!("Removing Node: {id} from network: {network_id}");

        self.owner(node_id, network_id)?;
        let vpn = self.vpn(network_id)?;
        self.forward(vpn, RemoveNode { id })
    }

    fn forward<'a, M, T>(
        &self,
        vpn: Addr<Vpn>,
        msg: M,
    ) -> Result<BoxFuture<'a, <M as Message>::Result>>
    where
        Vpn: Handler<M>,
        M: Message<Result = std::result::Result<T, Error>> + Send + 'static,
        <M as Message>::Result: Send + 'static,
        T: Send + 'static,
    {
        Ok(Box::pin(async move {
            match vpn.send(msg).await {
                Ok(r) => r,
                Err(_) => Err(Error::NetNotFound),
            }
        }))
    }

    fn vpn(&self, network_id: &str) -> Result<Addr<Vpn>> {
        self.networks
            .get(network_id)
            .cloned()
            .ok_or(Error::NetNotFound)
    }

    fn owner(&self, node_id: &NodeId, network_id: &str) -> Result<()> {
        self.ownership
            .get(node_id)
            .map(|s| s.contains(network_id))
            .ok_or(Error::NetNotFound)?
            .then_some(())
            .ok_or(Error::Forbidden)
    }
}

pub struct Vpn {
    node_id: String,
    vpn: Network<network::DuoEndpoint<Endpoint>>,
    stack_network: net::Network,
    connections_tcp: HashMap<SocketDesc, InternalTcpConnection>,
    connections_raw: HashMap<RawSocketDesc, InternalRawConnection>,
    /// Tells the net that this network's frames come from our smoltcp
    /// stack, which ignores ICMP errors.
    _local_stack: ya_net::vpn::LocalStack,
    /// What the TCP connections to each peer may keep in their send buffers.
    budgets: Rc<RefCell<SendBudgets>>,
}

impl Vpn {
    pub fn new(
        node_id: NodeId,
        vpn: Network<network::DuoEndpoint<Endpoint>>,
        stack_network: net::Network,
        budget: usize,
    ) -> Self {
        let _local_stack = ya_net::vpn::local_stack(vpn.id());
        Self {
            node_id: node_id.to_string(),
            vpn,
            stack_network,
            connections_tcp: Default::default(),
            connections_raw: Default::default(),
            _local_stack,
            budgets: Rc::new(RefCell::new(SendBudgets::new(budget))),
        }
    }

    /// After the stack took incoming frames: their ACKs may have made room
    /// for writers waiting for their share.
    fn wake_writers(&self) {
        let net = &self.stack_network;
        self.budgets.borrow().wake(|h| net.send_queue(h));
    }

    /// Forgets a TCP connection: its websocket still gets what was sent to it,
    /// then its stream ends. The future closes the socket ([`close_socket`]),
    /// then gives the connection's part of the send budget back.
    fn disconnect_tcp(&mut self, desc: &SocketDesc) -> Option<impl Future<Output = ()>> {
        let mut connection = self.connections_tcp.remove(desc)?;
        connection.ingress_tx.close_channel();

        let conn = connection.stack_connection;
        let net = self.stack_network.clone();
        let budgets = self.budgets.clone();
        Some(async move {
            close_socket(&net, conn, CLOSE_TIMEOUT).await;
            budgets.borrow_mut().remove(conn);
        })
    }
}

impl Actor for Vpn {
    type Context = Context<Self>;

    fn started(&mut self, ctx: &mut Self::Context) {
        let id = self.vpn.id();
        let vpn_url = gsb_local_url(id);
        let addr = ctx.address();
        self.stack_network.spawn_local();

        actix_rpc::bind(&vpn_url, addr.clone().recipient());
        actix_rpc::bind_raw(&format!("{vpn_url}/raw"), addr.clone().recipient());

        let ingress_rx = self
            .stack_network
            .ingress_receiver()
            .expect("Ingress receiver already taken");

        let egress_rx = self
            .stack_network
            .egress_receiver()
            .expect("Egress receiver already taken");

        vpn_ingress_handler(ingress_rx, addr.clone(), id.clone())
            .into_actor(self)
            .spawn(ctx);

        vpn_egress_handler(egress_rx, addr, id.clone())
            .into_actor(self)
            .spawn(ctx);

        log::info!(
            "VPN {id} started, TCP send budget per peer: {} B",
            self.budgets.borrow().budget()
        );
    }

    fn stopping(&mut self, _: &mut Self::Context) -> Running {
        log::warn!("Stopping VPN {}", self.vpn.id());
        Running::Stop
    }

    fn stopped(&mut self, ctx: &mut Self::Context) {
        let id = self.vpn.id().clone();
        let vpn_url = gsb_local_url(&id);

        async move {
            let _ = typed::unbind(&vpn_url).await;
            let _ = typed::unbind(&format!("{vpn_url}/raw")).await;
            log::info!("VPN {id} stopped");
        }
        .into_actor(self)
        .wait(ctx);
    }
}

impl Handler<GetAddresses> for Vpn {
    type Result = <GetAddresses as Message>::Result;

    fn handle(&mut self, _: GetAddresses, _: &mut Self::Context) -> Self::Result {
        Ok(self
            .stack_network
            .stack
            .addresses()
            .into_iter()
            .map(|ip| ya_client_model::net::Address { ip: ip.to_string() })
            .collect())
    }
}

impl Handler<AddAddress> for Vpn {
    type Result = <AddAddress as Message>::Result;

    fn handle(&mut self, msg: AddAddress, _: &mut Self::Context) -> Self::Result {
        log::info!(
            "Network: {} assigning new ip address: {} for identity: {}",
            self.vpn.id(),
            msg.address,
            self.node_id
        );

        let ip: IpAddr = msg.address.parse()?;

        let net = self.vpn.as_ref();
        if !net.contains(&ip) {
            return Err(Error::NetAddrMismatch(ip));
        }

        let cidr = IpCidr::new(IpAddress::from(ip), net.prefix_len());
        if !cidr.address().is_unicast() && !cidr.address().is_unspecified() {
            return Err(Error::IpAddrNotAllowed(ip));
        }

        self.stack_network.stack.add_address(cidr);
        self.vpn.add_address(&msg.address)?;
        Ok(())
    }
}

impl Handler<GetNodes> for Vpn {
    type Result = <GetNodes as Message>::Result;

    fn handle(&mut self, _: GetNodes, _: &mut Self::Context) -> Self::Result {
        Ok(self
            .vpn
            .nodes()
            .iter()
            .flat_map(|(id, ips)| {
                ips.iter()
                    .map(|ip| ya_client_model::net::Node {
                        id: id.clone(),
                        ip: ip.to_string(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect())
    }
}

impl Handler<AddNode> for Vpn {
    type Result = <AddNode as Message>::Result;

    fn handle(&mut self, msg: AddNode, _: &mut Self::Context) -> Self::Result {
        log::info!("Adding Node: {} to network: {}", msg.address, self.vpn.id());

        let ip = to_ip(&msg.address)?;

        match self.vpn.add_node(ip, &msg.id, gsb_remote_url) {
            Ok(_) | Err(Error::IpAddrTaken(_)) => {}
            Err(err) => return Err(err),
        }

        let vpn_id = self.vpn.id().clone();
        let futs = self
            .vpn
            .endpoints()
            .values()
            .cloned()
            .map(|e| {
                e.tcp.send(VpnControl::AddNodes {
                    network_id: vpn_id.clone(),
                    nodes: vec![(msg.address.clone(), msg.id.clone())]
                        .into_iter()
                        .collect(),
                })
            })
            .collect::<Vec<_>>();

        tokio::task::spawn_local(async move {
            let _ = future::join_all(futs).await;
        });

        Ok(())
    }
}

impl Handler<RemoveNode> for Vpn {
    type Result = <RemoveNode as Message>::Result;

    fn handle(&mut self, msg: RemoveNode, _: &mut Self::Context) -> Self::Result {
        self.vpn.remove_node(&msg.id);

        let vpn_id = self.vpn.id().clone();
        let futs = self
            .vpn
            .endpoints()
            .values()
            .cloned()
            .map(|e| {
                e.tcp.send(VpnControl::RemoveNodes {
                    network_id: vpn_id.clone(),
                    node_ids: vec![msg.id.clone()].into_iter().collect(),
                })
            })
            .collect::<Vec<_>>();

        tokio::task::spawn_local(async move {
            let _ = future::join_all(futs).await;
        });

        Ok(())
    }
}

impl Handler<ConnectTcp> for Vpn {
    type Result = ActorResponse<Self, Result<UserTcpConnection>>;

    fn handle(&mut self, msg: ConnectTcp, _: &mut Self::Context) -> Self::Result {
        let remote = match to_ip(&msg.address) {
            Ok(ip) => IpEndpoint::new(ip.into(), msg.port),
            Err(err) => return ActorResponse::reply(Err(err)),
        };

        let vpn_id = self.vpn.id().clone();
        log::info!(
            "VPN {}: connecting ({}) to {:?}",
            vpn_id,
            msg.protocol,
            remote
        );

        let network = self.stack_network.clone();

        let fut = async move { connect_socket(&network, remote, TCP_CONN_TIMEOUT.into()).await }
            .into_actor(self)
            .map(move |result, this, _| {
                let stack_connection = result?;
                log::info!("VPN {}: connected (tcp) to {:?}", vpn_id, remote);

                let (tx, rx) = mpsc::channel(1);

                this.connections_tcp.insert(
                    stack_connection.meta.into(),
                    InternalTcpConnection {
                        stack_connection,
                        ingress_tx: tx,
                    },
                );
                this.budgets.borrow_mut().add(stack_connection);

                Ok(UserTcpConnection {
                    rx,
                    stack_connection,
                })
            });

        ActorResponse::r#async(fut)
    }
}

impl Handler<ConnectRaw> for Vpn {
    type Result = ActorResponse<Self, Result<UserRawConnection>>;

    fn handle(&mut self, msg: ConnectRaw, _: &mut Self::Context) -> Self::Result {
        //todo: nicer checks without converting to string and back
        let raw_socket_desc = msg.raw_socket_desc;
        let remote = match to_ip(&raw_socket_desc.dst_addr.to_string()) {
            Ok(ip) => ip,
            Err(err) => return ActorResponse::reply(Err(err)),
        };
        let local = match to_ip(&raw_socket_desc.src_addr.to_string()) {
            Ok(ip) => ip,
            Err(err) => return ActorResponse::reply(Err(err)),
        };

        log::info!(
            "VPN {}: connecting (raw) from {} to {}",
            self.vpn.id(),
            local,
            remote
        );

        let (tx, rx) = mpsc::channel(1);

        self.connections_raw
            .insert(raw_socket_desc, InternalRawConnection { src_tx: tx });

        ActorResponse::reply(Ok(UserRawConnection { rx }))
    }
}

impl Handler<DisconnectTcp> for Vpn {
    type Result = <DisconnectTcp as Message>::Result;

    fn handle(&mut self, msg: DisconnectTcp, ctx: &mut Self::Context) -> Self::Result {
        match self.disconnect_tcp(&msg.desc) {
            Some(closed) => {
                log::info!(
                    "Dropping connection to {:?}: {:?}",
                    msg.desc.remote,
                    msg.reason
                );
                ctx.spawn(closed.into_actor(self));
                Ok(())
            }
            None => Err(Error::ConnectionError(format!(
                "no connection to remote: {:?}",
                msg.desc.remote
            ))),
        }
    }
}

impl Handler<DisconnectRaw> for Vpn {
    type Result = <DisconnectRaw as Message>::Result;

    fn handle(&mut self, msg: DisconnectRaw, _: &mut Self::Context) -> Self::Result {
        match self.connections_raw.remove(&msg.raw_socket_desc) {
            Some(mut _connection) => {
                log::info!(
                    "Dropping raw connection {:?}: {:?}",
                    msg.raw_socket_desc,
                    msg.reason
                );
                Ok(())
            }
            None => {
                log::error!(
                    "Cannot disconnect, no raw connection found: {:?}",
                    msg.raw_socket_desc
                );
                Err(Error::ConnectionError(format!(
                    "Cannot disconnect, no raw connection found: {:?}",
                    msg.raw_socket_desc
                )))
            }
        }
    }
}

/// Handle egress packet from the user
impl Handler<Packet> for Vpn {
    type Result = ActorResponse<Self, Result<()>>;

    fn handle(&mut self, pkt: Packet, _: &mut Self::Context) -> Self::Result {
        match self.connections_tcp.get(&pkt.meta.into()).cloned() {
            Some(connection) => {
                // packet tracing is also done when the packet data is no longer available,
                // so we have to make a temporary copy. This incurs no runtime overhead on builds
                // without the feature packet-trace-enable.
                #[cfg(feature = "packet-trace-enable")]
                let data_trace = pkt.data.clone();

                ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Packet>::1", { &data_trace });

                let fut = send_in_budget(
                    self.stack_network.clone(),
                    self.budgets.clone(),
                    pkt.data,
                    connection.stack_connection,
                )
                .map(move |res| {
                    ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Packet>::2", { &data_trace });
                    res
                })
                .map_err(|e| Error::Other(e.to_string()));

                // Replied to once the data is in the socket's send buffer.
                // The sender (`VpnWebSocket::forward`) waits for the reply
                // before the next packet, so the data of a connection enters
                // the stack in order, and before the FIN of a close that
                // follows. Spawned without waiting, two sends could start
                // in either order (the actor polls its futures out of
                // spawn order) and corrupt the byte stream.
                ActorResponse::r#async(fut.into_actor(self).map(move |result, this, ctx| {
                    if let Err(e) = &result {
                        log::warn!(
                            "[vpn: {}] error while sending egress Packet to stack at remote: {} err: {}",
                            connection.stack_connection.meta.remote,
                            this.vpn.id(),
                            e
                        );

                        ctx.address().do_send(DisconnectTcp {
                            desc: connection.stack_connection.meta.into(),
                            reason: DisconnectReason::ConnectionError,
                        });
                    }
                    result
                }))
            }
            None => ActorResponse::reply(Err(Error::ConnectionError(format!(
                "no connection to remote: {:?}",
                pkt.meta.remote
            )))),
        }
    }
}

/// Handle ingress packet from the network
impl Handler<RpcEnvelope<VpnPacket>> for Vpn {
    type Result = ActorResponse<Self, <RpcEnvelope<VpnPacket> as Message>::Result>;

    fn handle(&mut self, msg: RpcEnvelope<VpnPacket>, _: &mut Self::Context) -> Self::Result {
        self.stack_network.receive(msg.into_inner().0);
        self.stack_network.poll();
        self.wake_writers();
        ActorResponse::reply(Ok(()))
    }
}

impl Handler<RpcRawCall> for Vpn {
    type Result = ActorResponse<Self, std::result::Result<Vec<u8>, ya_service_bus::Error>>;

    fn handle(&mut self, msg: RpcRawCall, _: &mut Self::Context) -> Self::Result {
        #[cfg(feature = "trace-raw-packets")]
        let packet_no = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static PACKET_NO: AtomicU64 = AtomicU64::new(0);
            let packet_no = PACKET_NO.fetch_add(1, Ordering::Relaxed);
            log::info!("Get raw call message from {} {}", msg.caller, packet_no);
            packet_no
        };

        if !self.connections_raw.is_empty() {
            let connection_raw = self
                .connections_raw
                .iter()
                .find(|(raw_sock, _)| raw_sock.dst_id == msg.caller);

            if let Some((raw_socket_desc, connection)) = connection_raw {
                let payload = msg.body;
                #[cfg(feature = "trace-raw-packets")]
                log::info!("VPN: sending raw packet to connection.src_tx {}", packet_no);

                //Forward packet into raw connection (VpnRawSocket)
                //look for impl StreamHandler<Vec<u8>> for VpnRawSocket
                let raw_socket_desc: RawSocketDesc = (*raw_socket_desc).clone();
                let mut src_tx = connection.src_tx.clone();
                let fut = async move {
                    tokio::time::timeout(Duration::from_millis(300), src_tx.send(payload)).await
                }
                .into_actor(self)
                .map(move |res, self2, ctx| {
                    {
                        let res = match res {
                            Ok(res) => res,
                            Err(_) => {
                                log::warn!("VPN: timeout on sent to raw endpoint");
                                return Err(ya_service_bus::error::Error::RemoteError(
                                    self2.node_id.clone(),
                                    "VPN: timeout on sent to raw endpoint".into(),
                                ));
                            }
                        };
                        #[cfg(feature = "trace-raw-packets")]
                        log::info!(
                            "VPN: raw packet has been sent to connection.src_tx {}",
                            packet_no
                        );
                        res.map_err(|e| {
                            log::error!(
                                "VPN {}: cannot sent into raw endpoint: {e}",
                                self2.node_id
                            );
                            ctx.address().do_send(DisconnectRaw {
                                raw_socket_desc,
                                reason: DisconnectReason::SinkClosed,
                            });

                            ya_service_bus::error::Error::RemoteError(
                                self2.node_id.clone(),
                                format!("VPN: cannot sent into raw endpoint: {e}"),
                            )
                        })
                    }
                    .map(|_| Vec::new())
                });
                return ActorResponse::r#async(fut);
            }
            #[cfg(feature = "trace-raw-packets")]
            log::info!(
                "VPN {}: cannot find RAW connection, passing to stack",
                self.vpn.id()
            );
        }

        //Default behavior - forward packet into stack
        self.stack_network.receive(msg.body);
        self.stack_network.poll();
        self.wake_writers();

        ActorResponse::reply(Ok(Vec::new()))
    }
}

/// Handle ingress event from stack
impl Handler<Ingress> for Vpn {
    type Result = ActorResponse<Self, Result<()>>;

    fn handle(&mut self, msg: Ingress, ctx: &mut Self::Context) -> Self::Result {
        match msg.event {
            IngressEvent::InboundConnection { desc } => {
                log::debug!(
                    "[vpn] ingress: connection to {:?} ({}) from {:?}",
                    desc.local,
                    desc.protocol,
                    desc.remote
                );
                ActorResponse::reply(Ok(()))
            }
            IngressEvent::Disconnected { desc } => {
                log::debug!(
                    "[vpn] ingress: disconnect {:?} ({}) by {:?}",
                    desc.local,
                    desc.protocol,
                    desc.remote,
                );
                ctx.address().do_send(DisconnectTcp {
                    desc,
                    reason: DisconnectReason::SocketClosed,
                });

                ActorResponse::reply(Ok(()))
            }
            IngressEvent::Packet { payload, desc, .. } => {
                ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Ingress>", { &payload });

                if let Some(mut connection) = self.connections_tcp.get(&desc).cloned() {
                    log::debug!("[vpn] ingress proxy: send to {:?}", desc.local);

                    let fut = async move { connection.ingress_tx.send(payload).await }
                        .into_actor(self)
                        .map(move |res, _, ctx| {
                            res.map_err(|e| {
                                ctx.address().do_send(DisconnectTcp {
                                    desc,
                                    reason: DisconnectReason::SinkClosed,
                                });

                                Error::Other(e.to_string())
                            })
                        });
                    ActorResponse::r#async(fut)
                } else {
                    log::debug!("[vpn] ingress proxy: no connection to {:?}", desc);
                    ActorResponse::reply(Ok(()))
                }
            }
        }
    }
}

/// Handle egress event from stack
impl Handler<Egress> for Vpn {
    type Result = ActorResponse<Self, Result<()>>;

    fn handle(&mut self, msg: Egress, _: &mut Self::Context) -> Self::Result {
        let frame = msg.event.payload.into_vec();

        // packet tracing is also done when the packet data is no longer available,
        // so we have to make a temporary copy. This incurs no runtime overhead on builds
        // without the feature packet-trace-enable.
        #[cfg(feature = "packet-trace-enable")]
        let payload = ya_packet_trace::try_extract_from_ip_frame(&frame);

        ya_packet_trace::packet_trace_maybe!("Vpn::Tx::Handler<Egress>::1", { &payload });

        log::debug!("[vpn] egress -> runtime packet {} B", frame.len());

        match self.vpn.endpoint(msg.event.remote) {
            Some(endpoint) => {
                let fut = endpoint
                    .udp
                    .push_raw_as(&self.node_id, frame)
                    .map(|r| match r {
                        Ok(_) => Ok(()),
                        Err(e) => Err(Error::Other(e.to_string())),
                    })
                    .map(move |r| {
                        ya_packet_trace::packet_trace_maybe!("Vpn::Tx::Handler<Egress>::2", {
                            &payload
                        });

                        r
                    });

                ActorResponse::r#async(fut.into_actor(self))
            }
            None => {
                log::debug!("No endpoint for egress packet");
                ActorResponse::reply(Ok(()))
            }
        }
    }
}

impl Handler<Shutdown> for Vpn {
    type Result = <Shutdown as Message>::Result;

    fn handle(&mut self, _: Shutdown, ctx: &mut Self::Context) -> Self::Result {
        // The TCP connections are closed as when their websockets end, but
        // the ones a VM has not closed in time are reset (`disconnect_all`):
        // with the VPN gone, a reset in answer to the VM's next segment would
        // not reach it. The actor stops a second after that: until then
        // frames still go out, the resets too.
        let mut remotes = BTreeSet::new();
        for (_, mut connection) in self.connections_tcp.drain() {
            connection.ingress_tx.close_channel();
            remotes.insert(connection.stack_connection.meta.remote.addr);
        }
        if !remotes.is_empty() {
            log::info!("VPN {}: closing its TCP connections", self.vpn.id());
        }
        let closed: Vec<_> = remotes
            .into_iter()
            .map(|ip| {
                let net = self.stack_network.clone();
                async move {
                    net.disconnect_all(ip.as_bytes().into(), CLOSE_TIMEOUT)
                        .await
                }
            })
            .collect();
        future::join_all(closed)
            .into_actor(self)
            .map(|_, _, ctx| {
                ctx.run_later(Duration::from_secs(1), |_, ctx| ctx.stop());
            })
            .spawn(ctx);
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct InternalTcpConnection {
    pub stack_connection: stack::Connection,
    pub ingress_tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct InternalRawConnection {
    pub src_tx: mpsc::Sender<Vec<u8>>,
}

async fn vpn_ingress_handler(rx: IngressReceiver, addr: Addr<Vpn>, vpn_id: String) {
    let mut rx = UnboundedReceiverStream::new(rx);
    while let Some(event) = rx.next().await {
        if let Err(e) = addr
            .send(Ingress {
                event: event.clone(),
            })
            .await
        {
            log::error!(
                "[vpn: {}] ingress event handler returned error: {}",
                vpn_id,
                e
            );

            addr.do_send(DisconnectTcp {
                desc: match event {
                    IngressEvent::InboundConnection { desc } => desc,
                    IngressEvent::Disconnected { desc } => desc,
                    IngressEvent::Packet { desc, .. } => desc,
                },
                reason: DisconnectReason::ConnectionError,
            });
        }
    }

    log::warn!("[vpn: {}] ingress handler stopped", vpn_id);
}

async fn vpn_egress_handler(rx: EgressReceiver, addr: Addr<Vpn>, vpn_id: String) {
    let mut rx = UnboundedReceiverStream::new(rx);
    while let Some(event) = rx.next().await {
        if let Err(e) = addr
            .send(Egress {
                event: event.clone(),
            })
            .await
        {
            log::error!(
                "[vpn: {}] egress event handler returned error: {}",
                vpn_id,
                e
            );

            if let Some((desc, ..)) = event.desc {
                addr.do_send(DisconnectTcp {
                    desc,
                    reason: DisconnectReason::ConnectionError,
                });
            } else {
                log::warn!(
                    "[vpn: {}] egress event handler couldn't disconnect: no desc available",
                    vpn_id
                );
            }
        }
    }

    log::warn!("[vpn: {}] egress handler stopped", vpn_id);
}

/// Puts `data` into the connection's send buffer in pieces that fit its
/// share of the peer's budget, waiting for room between them. Resolves once
/// all of it is in the buffer; fails once the connection is closed.
async fn send_in_budget(
    net: net::Network,
    budgets: Rc<RefCell<SendBudgets>>,
    mut data: Vec<u8>,
    conn: stack::Connection,
) -> std::result::Result<(), net::Error> {
    budgets.borrow_mut().set(conn, Writer::Writing);
    let result = loop {
        if !has_socket(&net, conn) {
            break Err(net::Error::SocketClosed);
        }
        let room = budgets.borrow().allowance(conn, |h| net.send_queue(h));
        // Not tracked (no budget, or the connection is closed): no limit.
        let n = room.unwrap_or(data.len()).min(data.len());
        if n == 0 {
            let wake = budgets.borrow_mut().set(conn, Writer::Waiting);
            if let Some(wake) = wake {
                let _ = tokio::time::timeout(budget::TICK, wake.notified()).await;
            }
            budgets.borrow_mut().set(conn, Writer::Writing);
            continue;
        }
        let rest = data.split_off(n);
        // Unlike `Network::send`, resolves once the piece is in the buffer,
        // so the next allowance counts it.
        let poll = net.clone();
        if let Err(e) = net.stack.send(data, conn, move || poll.poll()).await {
            break Err(e);
        }
        data = rest;
        if data.is_empty() {
            break Ok(());
        }
    };
    budgets.borrow_mut().set(conn, Writer::Idle);
    result
}

/// Connects a socket to `remote`. It is in the connection maps from the
/// start, so the stack removes it with its port if the VM resets it; one not
/// connected in `timeout` is dropped.
async fn connect_socket(
    net: &net::Network,
    remote: IpEndpoint,
    timeout: Duration,
) -> std::result::Result<stack::Connection, net::Error> {
    let connect = net.stack.connect(remote)?;
    let conn = connect.connection;
    net.connections.borrow_mut().insert(conn.meta, conn);
    net.handles.borrow_mut().insert(conn.handle, conn.meta);
    net.poll();
    let result = match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(net::Error::ConnectionTimeout),
    };
    if result.is_err() {
        drop_socket(net, conn);
    }
    result
}

/// Whether the connection's socket is still in the stack. The handle of a
/// removed socket may be another connection's by now.
fn has_socket(net: &net::Network, conn: stack::Connection) -> bool {
    net.handles().get(&conn.handle) == Some(&conn.meta)
}

/// Closes a connection's socket: its FIN follows the data still in the send
/// buffer. Resolves once the VM has closed its side too, or after `timeout`;
/// the socket is dropped from the stack then, without a TIME-WAIT: the stack
/// answers the VM's next segment for it (a FIN sent again, or data of a VM
/// that has not closed) with a reset.
async fn close_socket(net: &net::Network, conn: stack::Connection, timeout: Duration) {
    if !has_socket(net, conn) {
        return;
    }
    let closed = net.stack.disconnect(conn.handle);
    net.poll();
    if tokio::time::timeout(timeout, closed).await.is_ok() {
        // A FIN that came with data is ACKed after the ACK delay: the ACK
        // goes out before the socket does.
        if let Some(delay) = *TCP_ACK_DELAY {
            tokio::time::sleep(delay.into()).await;
        }
        net.poll();
    } else {
        log::info!(
            "TCP connection {} not closed by the VM in {timeout:?}: dropped",
            conn.meta
        );
    }
    drop_socket(net, conn);
}

/// Removes a connection's socket from the stack and frees its port.
fn drop_socket(net: &net::Network, conn: stack::Connection) {
    if !has_socket(net, conn) {
        return;
    }
    // `unbind` is for listening sockets: it leaves the connection maps.
    if let Err(e) = net.unbind(Protocol::Tcp, conn.meta.local) {
        log::warn!("TCP connection {}: socket not dropped: {e}", conn.meta);
    }
    net.handles.borrow_mut().remove(&conn.handle);
    net.connections.borrow_mut().remove(&conn.meta);
}

fn net_route(ip: IpAddr) -> Result<Route> {
    Ok(match ip {
        IpAddr::V4(a) => Route::new_ipv4_gateway(a.into()),
        IpAddr::V6(a) => Route::new_ipv6_gateway(a.into()),
    })
}

fn gsb_local_url(net_id: &str) -> String {
    format!("/public/vpn/{}", net_id)
}

fn gsb_remote_url(node_id: &str, net_id: &str) -> network::DuoEndpoint<Endpoint> {
    network::DuoEndpoint {
        tcp: typed::service(format!("/net/{}/vpn/{}", node_id, net_id)),
        udp: typed::service(format!("/udp/net/{}/vpn/{}/raw", node_id, net_id)),
    }
}

trait ArbiterExt {
    fn spawn_ext<'a, F, T, E>(&self, f: F) -> BoxFuture<'a, std::result::Result<T, E>>
    where
        F: Future<Output = std::result::Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + From<Canceled> + 'static;
}

impl ArbiterExt for Arbiter {
    fn spawn_ext<'a, F, T, E>(&self, f: F) -> BoxFuture<'a, std::result::Result<T, E>>
    where
        F: Future<Output = std::result::Result<T, E>> + Send + 'static,
        T: Send + 'static,
        E: Send + From<Canceled> + 'static,
    {
        let (tx, rx) = oneshot::channel();

        let tx_fut = async move {
            let _ = tx.send(f.await);
        };
        let rx_fut = rx.then(|r| async move {
            match r {
                Ok(r) => r,
                Err(e) => Err(e.into()),
            }
        });

        self.spawn(tx_fut);
        Box::pin(rx_fut)
    }
}

fn create_ethernet_addr(ip: IpCidr) -> Result<EthernetAddress> {
    match ip.address() {
        IpAddress::Ipv4(ip4) => Ok(EthernetAddress([
            0xA0, 0x13, ip4.0[0], ip4.0[1], ip4.0[2], ip4.0[3],
        ])),
        IpAddress::Ipv6(ip6) => Ok(EthernetAddress([
            0xA0, 0x13, ip6.0[12], ip6.0[13], ip6.0[14], ip6.0[15],
        ])),
        _ => Err(Error::Other(format!(
            "Could not create ethernet addr from ip: {:?}",
            ip
        ))),
    }
}

/// The stack's settings; with a send budget, a TCP connection's send buffer
/// is as large as the budget, so that one connection alone can use it all.
fn stack_config(budget: usize) -> StackConfig {
    let mut config = StackConfig::default();
    if budget > 0 {
        if let Err(e) = config.tcp_mem.tx.set_max(budget) {
            log::warn!("VPN: TCP send buffer of {budget} B not set: {e}");
        }
    }
    config
}

fn create_stack_network(
    node_ip: IpCidr,
    network_ip: IpCidr,
    network_gateway: IpAddr,
    budget: usize,
) -> Result<net::Network> {
    let config = Rc::new(stack_config(budget));

    let ethernet_addr = create_ethernet_addr(node_ip)?;

    let mut iface = tap_iface(
        HardwareAddress::Ethernet(ethernet_addr),
        config.max_transmission_unit,
    );

    add_iface_address(&mut iface, node_ip);
    add_iface_route(&mut iface, network_ip, net_route(network_gateway)?);

    let stack = net::Stack::new(iface, config.clone());

    Ok(net::Network::new("vpn", config, stack))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::convert::TryFrom;
    use std::time::Instant;

    use super::*;
    use crate::budget::SendBudgets;
    use smoltcp::socket::TcpState;
    use smoltcp::wire::Ipv4Address;
    use ya_client_model::net::NewNetwork;
    use ya_core_model::NodeId;
    use ya_utils_networking::vpn::stack::connection::{Connection, ConnectionMeta};
    use ya_utils_networking::vpn::stack::{SocketState, StackConfig};

    /// Budget 0: the stack's send buffers as before, and no connection is
    /// limited (`send_in_budget` puts all data in the buffer at once).
    #[test]
    fn budget_off_is_todays_stack() {
        let tx = |c: StackConfig| format!("{:?}", c.tcp_mem.tx);
        assert_eq!(tx(stack_config(0)), tx(StackConfig::default()));
        assert!(tx(stack_config(512 * 1024)).contains("max: 524288"));

        let mut budgets = SendBudgets::new(0);
        let at = |ip| IpEndpoint::new(Ipv4Address::new(10, 0, 0, ip).into(), 22);
        let conn = Connection {
            handle: Default::default(),
            meta: ConnectionMeta::new(Protocol::Tcp, at(1), at(2)),
        };
        budgets.add(conn);
        assert!(!budgets.is_on());
        assert_eq!(budgets.allowance(conn, |_| Some(1 << 30)), None);
    }

    #[actix_rt::test]
    async fn create_remove_network() -> anyhow::Result<()> {
        let node_id = NodeId::default();

        let mut supervisor = VpnSupervisor::default();
        let network = supervisor
            .create_network(
                node_id,
                NewNetwork {
                    ip: "10.0.0.0".to_string(),
                    mask: None,
                    gateway: None,
                },
            )
            .await?;

        supervisor.get_network(&node_id, &network.id)?;
        supervisor
            .remove_network(&node_id, &network.id)?
            .await
            .unwrap();

        Ok(())
    }

    #[actix_rt::test]
    async fn create_remove_2_networks() -> anyhow::Result<()> {
        let node_id = NodeId::default();

        let mut supervisor = VpnSupervisor::default();
        let network1 = supervisor
            .create_network(
                node_id,
                NewNetwork {
                    ip: "10.0.0.0".to_string(),
                    mask: None,
                    gateway: None,
                },
            )
            .await?;
        let network2 = supervisor
            .create_network(
                node_id,
                NewNetwork {
                    ip: "10.1.0.0".to_string(),
                    mask: None,
                    gateway: None,
                },
            )
            .await?;

        assert!(supervisor.get_network(&node_id, &network1.id).is_ok());
        assert!(supervisor.get_network(&node_id, &network2.id).is_ok());

        supervisor
            .remove_network(&node_id, &network1.id)?
            .await
            .unwrap();

        assert!(supervisor.get_network(&node_id, &network1.id).is_err());
        assert!(supervisor.get_network(&node_id, &network2.id).is_ok());
        Ok(())
    }

    const PORT: u16 = 7001;

    /// The frames between two stacks: once `cut` is set, they are lost both
    /// ways; `resets` counts the TCP resets among them.
    #[derive(Clone, Default)]
    struct Wire {
        cut: Rc<Cell<bool>>,
        resets: Rc<Cell<usize>>,
    }

    fn is_reset(frame: &[u8]) -> bool {
        use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket};
        let eth = match EthernetFrame::new_checked(frame) {
            Ok(eth) if eth.ethertype() == EthernetProtocol::Ipv4 => eth,
            _ => return false,
        };
        match Ipv4Packet::new_checked(eth.payload()) {
            Ok(ip) if ip.protocol() == IpProtocol::Tcp => {
                TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| tcp.rst())
            }
            _ => false,
        }
    }

    /// Two stacks on 10.0.0.0/24 that get each other's frames: the
    /// requestor's (.1, with the default send budget) and a VM's (.2).
    fn wired_stacks() -> (net::Network, net::Network, Wire) {
        let net_ip = IpCidr::new(Ipv4Address::new(10, 0, 0, 0).into(), 24);
        let node = |ip| IpCidr::new(Ipv4Address::new(10, 0, 0, ip).into(), 24);
        let gw = IpAddr::from([10, 0, 0, 1]);
        let req = create_stack_network(node(1), net_ip, gw, budget::DEFAULT_BUDGET).unwrap();
        let vm = create_stack_network(node(2), net_ip, gw, 0).unwrap();
        let wire = Wire::default();
        for (from, to) in [(&req, &vm), (&vm, &req)] {
            from.spawn_local();
            let (to, wire) = (to.clone(), wire.clone());
            let frames = UnboundedReceiverStream::new(from.egress_receiver().unwrap());
            tokio::task::spawn_local(frames.for_each(move |frame| {
                let frame = frame.payload.into_vec();
                if is_reset(&frame) {
                    wire.resets.set(wire.resets.get() + 1);
                }
                if !wire.cut.get() {
                    to.receive(frame);
                    to.poll();
                }
                future::ready(())
            }));
        }
        (req, vm, wire)
    }

    /// An application in the VM listening on `PORT`: what it received, its
    /// connection, and whether that has closed. With `on_eof` it closes its
    /// side once the requestor has closed its own, sending that data with
    /// its FIN.
    #[derive(Clone, Default)]
    struct VmApp {
        data: Rc<RefCell<Vec<u8>>>,
        conn: Rc<Cell<Option<Connection>>>,
        closed: Rc<Cell<bool>>,
    }

    impl VmApp {
        fn start(vm: &net::Network, on_eof: Option<&'static [u8]>) -> Self {
            vm.bind(Protocol::Tcp, (Ipv4Address::new(10, 0, 0, 2), PORT))
                .unwrap();
            let app = VmApp::default();
            let (this, stack) = (app.clone(), vm.clone());
            let events = UnboundedReceiverStream::new(vm.ingress_receiver().unwrap());
            tokio::task::spawn_local(events.for_each(move |event| {
                match event {
                    IngressEvent::InboundConnection { desc } => {
                        let meta = ConnectionMeta::try_from(desc).unwrap();
                        this.conn.set(stack.connections().get(&meta).copied());
                    }
                    IngressEvent::Packet { payload, .. } => this.data.borrow_mut().extend(payload),
                    IngressEvent::Disconnected { .. } => this.closed.set(true),
                }
                future::ready(())
            }));
            if let Some(last) = on_eof {
                let (vm, this) = (vm.clone(), app.clone());
                tokio::task::spawn_local(async move {
                    loop {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        for (handle, _, state) in vm.sockets_meta() {
                            if let SocketState::Tcp {
                                state: TcpState::CloseWait,
                                ..
                            } = state
                            {
                                // The data and the FIN in one segment: no poll in between.
                                if let Some(conn) = this.conn.get().filter(|_| !last.is_empty()) {
                                    vm.stack.send(last.to_vec(), conn, || {}).await.unwrap();
                                }
                                vm.stack.disconnect(handle);
                                vm.poll();
                            }
                        }
                    }
                });
            }
            app
        }

        async fn wait(&self, what: &str, f: impl Fn(&Self) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !f(self) {
                assert!(Instant::now() < deadline, "{}: not within 10 s", what);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// A close right after the data: all of it reaches the VM, the FIN after
    /// it; once the VM has closed too, the close ends and the socket is gone,
    /// with no reset either way.
    #[actix_rt::test]
    async fn close_after_data() {
        close_after_data_vm_sends(b"").await;
    }

    /// As `close_after_data`, the VM's FIN with data (its ACK is delayed).
    #[actix_rt::test]
    async fn close_after_data_vm_answers() {
        close_after_data_vm_sends(b"bye").await;
    }

    async fn close_after_data_vm_sends(last: &'static [u8]) {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, Some(last));
        let conn = req
            .connect(
                (Ipv4Address::new(10, 0, 0, 2), PORT),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let budgets = Rc::new(RefCell::new(SendBudgets::new(budget::DEFAULT_BUDGET)));
        budgets.borrow_mut().add(conn);

        // More than the budget: the writer waits for ACKs on the way.
        let data = pattern(3 * budget::DEFAULT_BUDGET);
        send_in_budget(req.clone(), budgets.clone(), data.clone(), conn)
            .await
            .unwrap();
        let t0 = Instant::now();
        close_socket(&req, conn, Duration::from_secs(5)).await;
        assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
        assert!(!has_socket(&req, conn));
        assert_eq!(req.sockets().len(), 0);
        assert!(req.connections().is_empty());

        // The VM's socket leaves LAST-ACK with the ACK of its FIN: only the
        // listener is left.
        app.wait("VM closed", |a| a.closed.get()).await;
        assert!(*app.data.borrow() == data);
        assert_eq!(vm.sockets().len(), 1);
        assert_eq!(wire.resets.get(), 0);
    }

    /// The VM does not close its side: after the timeout the socket is
    /// dropped, a writer ends, and the VM's next segment gets a reset.
    #[actix_rt::test]
    async fn close_drops_socket_the_vm_keeps_open() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = req
            .connect(
                (Ipv4Address::new(10, 0, 0, 2), PORT),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let budgets = Rc::new(RefCell::new(SendBudgets::new(budget::DEFAULT_BUDGET)));
        budgets.borrow_mut().add(conn);

        let data = pattern(100_000);
        send_in_budget(req.clone(), budgets.clone(), data.clone(), conn)
            .await
            .unwrap();
        let t0 = Instant::now();
        close_socket(&req, conn, Duration::from_millis(500)).await;
        assert!(t0.elapsed() >= Duration::from_millis(500));
        assert!(*app.data.borrow() == data);
        assert!(!has_socket(&req, conn));
        assert_eq!(req.sockets().len(), 0);
        assert!(req.connections().is_empty());
        assert!(send_in_budget(req.clone(), budgets.clone(), data, conn)
            .await
            .is_err());

        assert!(!app.closed.get());
        let vm_conn = app.conn.get().unwrap();
        vm.send(b"late".to_vec(), vm_conn).await.unwrap();
        app.wait("VM reset", |a| a.closed.get()).await;
        assert!(wire.resets.get() > 0);
    }

    /// A writer waiting for room in its share ends once its connection is
    /// closed and dropped (no ACKs come: the VM is cut off).
    #[actix_rt::test]
    async fn close_ends_a_waiting_writer() {
        let (req, vm, wire) = wired_stacks();
        let _app = VmApp::start(&vm, None);
        let conn = req
            .connect(
                (Ipv4Address::new(10, 0, 0, 2), PORT),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let budgets = Rc::new(RefCell::new(SendBudgets::new(budget::DEFAULT_BUDGET)));
        budgets.borrow_mut().add(conn);

        wire.cut.set(true);
        let data = pattern(2 * budget::DEFAULT_BUDGET);
        let mut writer =
            tokio::task::spawn_local(send_in_budget(req.clone(), budgets.clone(), data, conn));
        let waiting = tokio::time::timeout(Duration::from_millis(600), &mut writer).await;
        assert!(waiting.is_err(), "the writer did not wait");

        // What `Vpn::disconnect_tcp`'s future does.
        close_socket(&req, conn, Duration::from_millis(300)).await;
        budgets.borrow_mut().remove(conn);
        let ended = tokio::time::timeout(Duration::from_secs(1), writer).await;
        assert!(ended.expect("the writer still waits").unwrap().is_err());
        assert_eq!(req.sockets().len(), 0);
    }

    /// A connect not answered in time: its socket is dropped.
    #[actix_rt::test]
    async fn connect_timeout_drops_socket() {
        let (req, vm, wire) = wired_stacks();
        let _app = VmApp::start(&vm, None);
        wire.cut.set(true);
        let remote = IpEndpoint::new(Ipv4Address::new(10, 0, 0, 2).into(), PORT);
        let result = connect_socket(&req, remote, Duration::from_millis(300)).await;
        assert!(
            matches!(result, Err(net::Error::ConnectionTimeout)),
            "{:?}",
            result
        );
        assert_eq!(req.sockets().len(), 0);
        assert!(req.connections().is_empty());
        assert!(req.handles().is_empty());
    }

    /// A connect the VM refuses (nothing listens): the stack removes the
    /// socket.
    #[actix_rt::test]
    async fn connect_refused() {
        let (req, _vm, wire) = wired_stacks();
        let remote = IpEndpoint::new(Ipv4Address::new(10, 0, 0, 2).into(), PORT);
        let result = connect_socket(&req, remote, Duration::from_secs(5)).await;
        assert!(
            matches!(result, Err(net::Error::SocketClosed)),
            "{:?}",
            result
        );
        assert!(wire.resets.get() > 0);
        assert_eq!(req.sockets().len(), 0);
        assert!(req.connections().is_empty());
        assert!(req.handles().is_empty());
    }
}
