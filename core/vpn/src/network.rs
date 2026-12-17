use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::future::poll_fn;
use std::net::IpAddr;
use std::rc::Rc;
use std::str::FromStr;
use std::time::Duration;

use actix::prelude::*;
use futures::channel::oneshot::Canceled;
use futures::channel::{mpsc, oneshot};
use futures::{future, future::BoxFuture, Future, FutureExt, SinkExt, StreamExt};
use smoltcp::iface::Route;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnboundedReceiverStream;
use uuid::Uuid;

use crate::budget::{self, SendBudgets, Writer};
use crate::message::*;
use crate::settings::TcpSettings;
use crate::stack::{self, Connection, ConnectionMeta, Frame, Received, Stack};
use crate::Result;

use ya_core_model::activity::{VpnControl, VpnPacket};
use ya_core_model::NodeId;
use ya_service_bus::typed::{self, Endpoint};
use ya_service_bus::{actix_rpc, RpcEndpoint, RpcEnvelope, RpcRawCall};
use ya_utils_networking::vpn::common::{hton, to_ip, to_net};
use ya_utils_networking::vpn::network::DuoEndpoint;
use ya_utils_networking::vpn::{Error, Network};

/// How long a closed TCP connection waits for the VM to close its side too;
/// then its socket is dropped from the stack.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

/// At most this much of what a connection received goes to its websocket in
/// one message.
const READ_CHUNK: usize = 64 * 1024;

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
        let tcp = TcpSettings::from_env();

        let actor = self
            .arbiter
            .spawn_ext(async move {
                let vpn = Vpn::new(
                    node_id,
                    vpn_net,
                    create_stack_network(node_ip, net_ip, net_gw, tcp)?,
                    tcp.send_budget,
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
    vpn: Network<DuoEndpoint<Endpoint>>,
    stack: Stack,
    connections_tcp: HashMap<ConnectionMeta, InternalTcpConnection>,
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
        vpn: Network<DuoEndpoint<Endpoint>>,
        stack: Stack,
        budget: usize,
    ) -> Self {
        let _local_stack = ya_net::vpn::local_stack(vpn.id());
        Self {
            node_id: node_id.to_string(),
            vpn,
            stack,
            connections_tcp: Default::default(),
            connections_raw: Default::default(),
            _local_stack,
            budgets: Rc::new(RefCell::new(SendBudgets::new(budget))),
        }
    }

    /// After the stack took incoming frames: their ACKs may have made room
    /// for writers waiting for their share.
    fn wake_writers(&self) {
        let stack = &self.stack;
        self.budgets.borrow().wake(|c| stack.send_queue(c));
    }

    /// Forgets a TCP connection: its websocket still gets what was sent to it,
    /// then its stream ends; what the VM sends from now on is not read. The
    /// future closes the socket ([`close_socket`]), then gives the
    /// connection's part of the send budget back.
    fn disconnect_tcp(&mut self, meta: &ConnectionMeta) -> Option<impl Future<Output = ()>> {
        let mut connection = self.connections_tcp.remove(meta)?;
        connection.ingress_tx.close_channel();
        connection.reader.abort();

        let conn = connection.stack_connection;
        let stack = self.stack.clone();
        let budgets = self.budgets.clone();
        Some(async move {
            close_socket(&stack, conn, CLOSE_TIMEOUT).await;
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

        actix_rpc::bind(&vpn_url, addr.clone().recipient());
        actix_rpc::bind_raw(&format!("{vpn_url}/raw"), addr.clone().recipient());

        let egress_rx = self
            .stack
            .egress_receiver()
            .expect("Egress receiver already taken");

        vpn_egress_handler(egress_rx, addr, id.clone())
            .into_actor(self)
            .spawn(ctx);

        log::info!(
            "VPN {id} started, TCP settings: {}",
            self.stack.tcp_settings()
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

        self.stack.add_address(cidr)?;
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

        let stack = self.stack.clone();

        let fut = async move { connect_socket(&stack, remote, stack::CONNECT_TIMEOUT).await }
            .into_actor(self)
            .map(move |result, this, ctx| {
                let stack_connection = result?;
                log::info!("VPN {}: connected (tcp) to {:?}", vpn_id, remote);

                let (tx, rx) = mpsc::channel(1);
                let reader = spawn_reader(
                    this.stack.clone(),
                    stack_connection,
                    tx.clone(),
                    ctx.address(),
                );

                this.connections_tcp.insert(
                    stack_connection.meta,
                    InternalTcpConnection {
                        stack_connection,
                        ingress_tx: tx,
                        reader,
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
        match self.disconnect_tcp(&msg.meta) {
            Some(closed) => {
                log::info!(
                    "Dropping connection to {:?}: {:?}",
                    msg.meta.remote,
                    msg.reason
                );
                ctx.spawn(closed.into_actor(self));
                Ok(())
            }
            None => Err(Error::ConnectionError(format!(
                "no connection to remote: {:?}",
                msg.meta.remote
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
        match self.connections_tcp.get(&pkt.meta) {
            Some(connection) => {
                let conn = connection.stack_connection;
                // packet tracing is also done when the packet data is no longer available,
                // so we have to make a temporary copy. This incurs no runtime overhead on builds
                // without the feature packet-trace-enable.
                #[cfg(feature = "packet-trace-enable")]
                let data_trace = pkt.data.clone();

                ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Packet>::1", { &data_trace });

                let fut = send_in_budget(self.stack.clone(), self.budgets.clone(), pkt.data, conn)
                    .map(move |res| {
                        ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Packet>::2", {
                            &data_trace
                        });
                        res
                    });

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
                            this.vpn.id(),
                            conn.meta.remote,
                            e
                        );

                        ctx.address().do_send(DisconnectTcp {
                            meta: conn.meta,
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
        self.stack.receive(msg.into_inner().0);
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
        self.stack.receive(msg.body);
        self.wake_writers();

        ActorResponse::reply(Ok(Vec::new()))
    }
}

/// Handle egress event from stack
impl Handler<Egress> for Vpn {
    type Result = ActorResponse<Self, Result<()>>;

    fn handle(&mut self, msg: Egress, _: &mut Self::Context) -> Self::Result {
        let Frame { to, data: frame } = msg.frame;

        // packet tracing is also done when the packet data is no longer available,
        // so we have to make a temporary copy. This incurs no runtime overhead on builds
        // without the feature packet-trace-enable.
        #[cfg(feature = "packet-trace-enable")]
        let payload = ya_packet_trace::try_extract_from_ip_frame(&frame);

        ya_packet_trace::packet_trace_maybe!("Vpn::Tx::Handler<Egress>::1", { &payload });

        log::debug!("[vpn] egress -> runtime packet {} B", frame.len());

        match self.vpn.endpoint(hton(to.into())) {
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
            connection.reader.abort();
            remotes.insert(connection.stack_connection.meta.remote.addr);
        }
        if !remotes.is_empty() {
            log::info!("VPN {}: closing its TCP connections", self.vpn.id());
        }
        let closed: Vec<_> = remotes
            .into_iter()
            .map(|ip| {
                let stack = self.stack.clone();
                async move { disconnect_all(&stack, ip, CLOSE_TIMEOUT).await }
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

struct InternalTcpConnection {
    stack_connection: Connection,
    ingress_tx: mpsc::Sender<Vec<u8>>,
    /// The task forwarding what the VM sends to the websocket ([`spawn_reader`]).
    reader: JoinHandle<()>,
}

#[derive(Debug, Clone)]
struct InternalRawConnection {
    pub src_tx: mpsc::Sender<Vec<u8>>,
}

async fn vpn_egress_handler(rx: UnboundedReceiver<Frame>, addr: Addr<Vpn>, vpn_id: String) {
    let mut rx = UnboundedReceiverStream::new(rx);
    while let Some(frame) = rx.next().await {
        if let Err(e) = addr.send(Egress { frame }).await {
            log::error!(
                "[vpn: {}] egress event handler returned error: {}",
                vpn_id,
                e
            );
        }
    }

    log::warn!("[vpn: {}] egress handler stopped", vpn_id);
}

/// How a connection's reader ended.
#[derive(Debug, PartialEq, Eq)]
enum ReadEnd {
    /// The websocket is gone.
    SinkClosed,
    /// The socket is closed, and all it received went to the websocket.
    SocketClosed,
    /// The socket was dropped from the stack.
    Gone,
}

/// Forwards what the VM sends on a connection to the websocket's channel, in
/// pieces of up to [`READ_CHUNK`]. A piece is taken from the socket only once
/// the channel has room: while the websocket is behind, the data waits in the
/// socket's receive buffer, and the window the VM sees closes.
async fn forward_received(
    stack: Stack,
    conn: Connection,
    mut tx: mpsc::Sender<Vec<u8>>,
) -> ReadEnd {
    loop {
        if poll_fn(|cx| tx.poll_ready(cx)).await.is_err() {
            return ReadEnd::SinkClosed;
        }
        match poll_fn(|cx| stack.poll_recv(cx, conn, READ_CHUNK)).await {
            Received::Data(data) => {
                ya_packet_trace::packet_trace!("Vpn::Tx::Handler<Ingress>", { &data });
                if tx.start_send(data).is_err() {
                    return ReadEnd::SinkClosed;
                }
            }
            Received::Closed => return ReadEnd::SocketClosed,
            Received::Gone => return ReadEnd::Gone,
        }
    }
}

/// Runs [`forward_received`] for a connection as a task of its own. When the
/// socket closes (the VM reset it, or it timed out) or the websocket is gone,
/// the VPN disconnects the connection; its websocket ends once it has what
/// was received.
fn spawn_reader(
    stack: Stack,
    conn: Connection,
    tx: mpsc::Sender<Vec<u8>>,
    vpn: Addr<Vpn>,
) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let reason = match forward_received(stack, conn, tx).await {
            ReadEnd::SinkClosed => DisconnectReason::SinkClosed,
            ReadEnd::SocketClosed => DisconnectReason::SocketClosed,
            ReadEnd::Gone => return,
        };
        log::debug!("[vpn] connection {} ended: {}", conn.meta, reason);
        vpn.do_send(DisconnectTcp {
            meta: conn.meta,
            reason,
        });
    })
}

/// Puts `data` into the connection's send buffer in pieces that fit its
/// share of the peer's budget, waiting for room between them. Resolves once
/// all of it is in the buffer; fails once the connection is closed.
async fn send_in_budget(
    stack: Stack,
    budgets: Rc<RefCell<SendBudgets>>,
    data: Vec<u8>,
    conn: Connection,
) -> Result<()> {
    budgets.borrow_mut().set(conn, Writer::Writing);
    let mut sent = 0;
    let result = loop {
        if !stack.has(conn) {
            break Err(Error::SocketClosed);
        }
        if sent == data.len() {
            break Ok(());
        }
        let left = data.len() - sent;
        let room = budgets.borrow().allowance(conn, |c| stack.send_queue(c));
        // Not tracked (no budget, or the connection is closed): no limit.
        let n = room.unwrap_or(left).min(left);
        if n == 0 {
            let wake = budgets.borrow_mut().set(conn, Writer::Waiting);
            if let Some(wake) = wake {
                let _ = tokio::time::timeout(budget::TICK, wake.notified()).await;
            }
            budgets.borrow_mut().set(conn, Writer::Writing);
            continue;
        }
        // Resolves once the piece is in the buffer, so the next allowance
        // counts it.
        if let Err(e) = stack.send(conn, &data[sent..sent + n]).await {
            break Err(e);
        }
        sent += n;
    };
    budgets.borrow_mut().set(conn, Writer::Idle);
    result
}

/// Connects a socket to `remote`; one not connected in `timeout`, or refused
/// by the VM, is dropped.
async fn connect_socket(
    stack: &Stack,
    remote: IpEndpoint,
    timeout: Duration,
) -> Result<Connection> {
    let conn = stack.connect(remote)?;
    let result = match tokio::time::timeout(timeout, stack.established(conn)).await {
        Ok(result) => result,
        Err(_) => Err(Error::ConnectionTimeout),
    };
    match result {
        Ok(()) => Ok(conn),
        Err(e) => {
            stack.remove(conn);
            Err(e)
        }
    }
}

/// Closes a connection's socket: its FIN follows the data still in the send
/// buffer. Resolves once the VM has closed its side too, or after `timeout`;
/// the socket is dropped from the stack then, without a TIME-WAIT: the stack
/// answers the VM's next segment for it (a FIN sent again, or data of a VM
/// that has not closed) with a reset.
async fn close_socket(stack: &Stack, conn: Connection, timeout: Duration) {
    if !stack.has(conn) {
        return;
    }
    stack.close(conn);
    if tokio::time::timeout(timeout, closed_discarding(stack, conn))
        .await
        .is_ok()
    {
        // A FIN that came with data is ACKed after the ACK delay: the ACK
        // goes out before the socket does.
        if let Some(delay) = stack.tcp_settings().ack_delay {
            tokio::time::sleep(delay).await;
        }
        stack.poll();
    } else {
        log::info!(
            "TCP connection {} not closed by the VM in {timeout:?}: dropped",
            conn.meta
        );
    }
    stack.remove(conn);
}

/// Closes all connections to `ip` as [`close_socket`] does, but resets the
/// ones the VM has not closed in `timeout`, and leaves them in the stack (for
/// the frames still to go out until the VPN stops).
async fn disconnect_all(stack: &Stack, ip: IpAddress, timeout: Duration) {
    let conns = stack.connections_to(ip);
    if conns.is_empty() {
        return;
    }
    conns.iter().for_each(|c| stack.close(*c));
    let closed = || future::join_all(conns.iter().map(|c| closed_discarding(stack, *c)));
    if tokio::time::timeout(timeout, closed()).await.is_err() {
        conns.iter().for_each(|c| stack.abort(*c));
        let _ = tokio::time::timeout(Duration::from_millis(500), closed()).await;
    }
}

/// Resolves once the connection is closed by both sides, or gone. What the
/// VM still sends meanwhile is read and dropped (its websocket is gone), so
/// that the VM can finish sending and close its side.
async fn closed_discarding(stack: &Stack, conn: Connection) {
    let discard = async {
        while let Received::Data(_) = poll_fn(|cx| stack.poll_recv(cx, conn, usize::MAX)).await {}
    };
    future::select(Box::pin(stack.closed(conn)), Box::pin(discard)).await;
}

fn gsb_local_url(net_id: &str) -> String {
    format!("/public/vpn/{}", net_id)
}

fn gsb_remote_url(node_id: &str, net_id: &str) -> DuoEndpoint<Endpoint> {
    DuoEndpoint {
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

fn create_ethernet_addr(ip: IpCidr) -> EthernetAddress {
    match ip.address() {
        IpAddress::Ipv4(ip4) => {
            let o = ip4.octets();
            EthernetAddress([0xA0, 0x13, o[0], o[1], o[2], o[3]])
        }
        IpAddress::Ipv6(ip6) => {
            let o = ip6.octets();
            EthernetAddress([0xA0, 0x13, o[12], o[13], o[14], o[15]])
        }
    }
}

fn create_stack_network(
    node_ip: IpCidr,
    network_ip: IpCidr,
    network_gateway: IpAddr,
    tcp: TcpSettings,
) -> Result<Stack> {
    let route = Route {
        cidr: network_ip,
        via_router: network_gateway.into(),
        preferred_until: None,
        expires_at: None,
    };
    Stack::new(create_ethernet_addr(node_ip), node_ip, route, tcp)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::task::Poll;
    use std::time::Instant;

    use smoltcp::phy::{Checksum, Medium};
    use smoltcp::socket::tcp::{CongestionControl, State};
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Address,
        Ipv4Packet, TcpPacket,
    };
    use ya_client_model::net::NewNetwork;
    use ya_core_model::NodeId;

    use super::*;
    use crate::budget::SendBudgets;
    use crate::settings::{self, Algo};

    const KIB: usize = 1024;
    const PORT: u16 = 7001;

    /// The default settings with this send budget and receive buffer.
    fn tcp(send_budget: usize, rx_buffer: usize) -> TcpSettings {
        TcpSettings {
            send_budget,
            rx_buffer,
            ..Default::default()
        }
    }

    fn vm_endpoint() -> IpEndpoint {
        IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), PORT)
    }

    /// The settings the requestor's connections get: 200 KiB to receive,
    /// a send buffer as large as the 400 KiB budget, no Nagle, ACKs delayed
    /// by 40 ms, no congestion control, the timeout and keep-alive of the
    /// stack before; Ethernet frames of up to 1400 B, checksums on.
    #[actix_rt::test]
    async fn tcp_settings() {
        assert_eq!(budget::DEFAULT_BUDGET, 400 * KIB);
        assert_eq!(settings::DEFAULT_RX_BUFFER, 200 * KIB);

        let (req, vm, _wire) = wired_stacks();
        assert_eq!(req.tcp_settings(), TcpSettings::default());
        let conn = req.connect(vm_endpoint()).unwrap();
        req.with(conn, |s| {
            assert_eq!(s.recv_capacity(), 204800);
            assert_eq!(s.send_capacity(), 409600);
            assert!(!s.nagle_enabled());
            assert_eq!(s.ack_delay(), Some(Duration::from_millis(40).into()));
            assert_eq!(s.congestion_control(), CongestionControl::None);
            assert_eq!(s.timeout(), Some(Duration::from_secs(120).into()));
            assert_eq!(s.keep_alive(), Some(Duration::from_secs(30).into()));
        })
        .unwrap();
        assert_eq!(stack::CONNECT_TIMEOUT, Duration::from_secs(5));

        let caps = req.capabilities();
        assert_eq!(caps.medium, Medium::Ethernet);
        assert_eq!(caps.max_transmission_unit, 1400);
        let c = caps.checksum;
        for checksum in [c.ipv4, c.tcp, c.udp, c.icmpv4, c.icmpv6] {
            assert!(matches!(checksum, Checksum::Both));
        }

        // The VM's stack in these tests has the budget off.
        assert_eq!(vm.tcp_settings().send_buffer(), budget::OFF_SEND_BUFFER);
    }

    /// `REQUESTOR_RECEIVE_TCP_STACK_SIZE` sets the receive buffer of the
    /// connections.
    #[actix_rt::test]
    async fn rx_buffer_override() {
        let net_ip = IpCidr::new(IpAddress::v4(10, 0, 0, 0), 24);
        let node = IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24);
        let gw = IpAddr::from([10, 0, 0, 1]);
        let req =
            create_stack_network(node, net_ip, gw, tcp(budget::DEFAULT_BUDGET, 64 * KIB)).unwrap();
        assert_eq!(req.tcp_settings().rx_buffer, 64 * KIB);
        let conn = req.connect(vm_endpoint()).unwrap();
        assert_eq!(req.with(conn, |s| s.recv_capacity()), Some(64 * KIB));
        assert_eq!(req.with(conn, |s| s.send_capacity()), Some(400 * KIB));
    }

    /// Every setting reaches the sockets: here all of them away from their
    /// defaults.
    #[actix_rt::test]
    async fn settings_reach_the_sockets() {
        let net_ip = IpCidr::new(IpAddress::v4(10, 0, 0, 0), 24);
        let node = IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24);
        let gw = IpAddr::from([10, 0, 0, 1]);
        for algo in [Algo::Reno, Algo::Cubic] {
            let tcp = TcpSettings {
                rx_buffer: 64 * KIB,
                send_budget: 96 * KIB,
                algo,
                nagle: true,
                ack_delay: None,
                timeout: Some(Duration::from_secs(7)),
                keep_alive: None,
            };
            let req = create_stack_network(node, net_ip, gw, tcp).unwrap();
            let conn = req.connect(vm_endpoint()).unwrap();
            req.with(conn, |s| {
                assert_eq!(s.recv_capacity(), 64 * KIB);
                assert_eq!(s.send_capacity(), 96 * KIB);
                assert_eq!(s.congestion_control(), algo.into());
                assert!(s.nagle_enabled());
                assert_eq!(s.ack_delay(), None);
                assert_eq!(s.timeout(), Some(Duration::from_secs(7).into()));
                assert_eq!(s.keep_alive(), None);
            })
            .unwrap();
        }
    }

    /// Budget 0: send buffers of 128 KiB, as the stack before, and no
    /// connection is limited (`send_in_budget` puts all data in the buffer
    /// as it fits).
    #[test]
    fn budget_off() {
        assert_eq!(tcp(0, 1000).send_buffer(), 128 * KIB);
        assert_eq!(tcp(budget::DEFAULT_BUDGET, 1000).send_buffer(), 409600);

        let mut budgets = SendBudgets::new(0);
        let conn = Connection {
            id: 1,
            meta: ConnectionMeta {
                local: IpEndpoint::new(IpAddress::v4(10, 0, 0, 1), 1000),
                remote: vm_endpoint(),
            },
        };
        budgets.add(conn);
        assert!(!budgets.is_on());
        assert_eq!(budgets.allowance(conn, |_| Some(1 << 30)), None);
    }

    #[test]
    fn ethernet_address() {
        let v4 = IpCidr::new(IpAddress::v4(10, 1, 2, 3), 24);
        assert_eq!(
            create_ethernet_addr(v4),
            EthernetAddress([0xA0, 0x13, 10, 1, 2, 3])
        );
        let v6 = IpCidr::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0x0102, 0x0304), 64);
        assert_eq!(
            create_ethernet_addr(v6),
            EthernetAddress([0xA0, 0x13, 1, 2, 3, 4])
        );
    }

    /// The stack answers ARP requests for its address; the reply goes to
    /// the node that asked.
    #[actix_rt::test]
    async fn arp_answered() {
        let net_ip = IpCidr::new(IpAddress::v4(10, 0, 0, 0), 24);
        let node = IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24);
        let gw = IpAddr::from([10, 0, 0, 1]);
        let req =
            create_stack_network(node, net_ip, gw, tcp(budget::DEFAULT_BUDGET, 1024)).unwrap();
        let mut out = req.egress_receiver().unwrap();

        let asker = EthernetAddress([0x02, 0, 0, 0, 0, 9]);
        let request = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: asker,
            source_protocol_addr: Ipv4Address::new(10, 0, 0, 9),
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: Ipv4Address::new(10, 0, 0, 1),
        };
        let mut frame = vec![0; EthernetFrame::<&[u8]>::buffer_len(request.buffer_len())];
        let mut eth = EthernetFrame::new_unchecked(&mut frame[..]);
        eth.set_dst_addr(EthernetAddress::BROADCAST);
        eth.set_src_addr(asker);
        eth.set_ethertype(EthernetProtocol::Arp);
        request.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        req.receive(frame);

        let reply = out.try_recv().unwrap();
        assert_eq!(reply.to, IpAddress::v4(10, 0, 0, 9));
        let eth = EthernetFrame::new_checked(&reply.data[..]).unwrap();
        assert_eq!(eth.dst_addr(), asker);
        let arp = ArpRepr::parse(&ArpPacket::new_checked(eth.payload()).unwrap()).unwrap();
        assert_eq!(
            arp,
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress([0xA0, 0x13, 10, 0, 0, 1]),
                source_protocol_addr: Ipv4Address::new(10, 0, 0, 1),
                target_hardware_addr: asker,
                target_protocol_addr: Ipv4Address::new(10, 0, 0, 9),
            }
        );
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

    /// The frames between two stacks: once `cut` is set, they are lost both
    /// ways; `resets` counts the TCP resets among them; the next
    /// `lose_to_vm` segments with data from the requestor are lost.
    #[derive(Clone, Default)]
    struct Wire {
        cut: Rc<Cell<bool>>,
        resets: Rc<Cell<usize>>,
        lose_to_vm: Rc<Cell<usize>>,
    }

    /// The TCP segment in an Ethernet frame: whether it is a reset, and the
    /// length of its data.
    fn tcp_segment(frame: &[u8]) -> Option<(bool, usize)> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
        if ip.next_header() != IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        Some((tcp.rst(), tcp.payload().len()))
    }

    /// Two stacks on 10.0.0.0/24 that get each other's frames: the
    /// requestor's (.1, with the default send budget) and a VM's (.2, with
    /// none). Nothing polls them but frames and their own timers.
    fn wired_stacks() -> (Stack, Stack, Wire) {
        wired_stacks_with(TcpSettings::default())
    }

    /// As [`wired_stacks`], the requestor's stack with these settings.
    fn wired_stacks_with(requestor: TcpSettings) -> (Stack, Stack, Wire) {
        let net_ip = IpCidr::new(IpAddress::v4(10, 0, 0, 0), 24);
        let node = |ip| IpCidr::new(IpAddress::v4(10, 0, 0, ip), 24);
        let gw = IpAddr::from([10, 0, 0, 1]);
        let rx = settings::DEFAULT_RX_BUFFER;
        let req = create_stack_network(node(1), net_ip, gw, requestor).unwrap();
        let vm = create_stack_network(node(2), net_ip, gw, tcp(0, rx)).unwrap();
        let wire = Wire::default();
        for (from, to, to_vm) in [(&req, &vm, true), (&vm, &req, false)] {
            let (to, wire) = (to.clone(), wire.clone());
            let mut frames = from.egress_receiver().unwrap();
            tokio::task::spawn_local(async move {
                while let Some(frame) = frames.recv().await {
                    let segment = tcp_segment(&frame.data);
                    if segment.is_some_and(|(rst, _)| rst) {
                        wire.resets.set(wire.resets.get() + 1);
                    }
                    let lose = to_vm && wire.lose_to_vm.get() > 0;
                    if lose && segment.is_some_and(|(_, len)| len > 0) {
                        wire.lose_to_vm.set(wire.lose_to_vm.get() - 1);
                        continue;
                    }
                    if !wire.cut.get() {
                        to.receive(frame.data);
                    }
                }
            });
        }
        (req, vm, wire)
    }

    /// An application in the VM, on a socket listening on `PORT`: what it
    /// received, and whether its connection has closed. With `on_eof` it
    /// closes its side once the requestor has closed its own, sending that
    /// data with its FIN.
    #[derive(Clone)]
    struct VmApp {
        conn: Connection,
        data: Rc<RefCell<Vec<u8>>>,
        closed: Rc<Cell<bool>>,
    }

    impl VmApp {
        fn start(vm: &Stack, on_eof: Option<&'static [u8]>) -> Self {
            let app = VmApp {
                conn: vm.listen(PORT),
                data: Default::default(),
                closed: Default::default(),
            };
            let (this, vm) = (app.clone(), vm.clone());
            tokio::task::spawn_local(async move {
                let conn = this.conn;
                let mut on_eof = on_eof;
                loop {
                    let received = poll_fn(|cx| match vm.poll_recv(cx, conn, usize::MAX) {
                        Poll::Pending
                            if on_eof.is_some() && vm.state(conn) == Some(State::CloseWait) =>
                        {
                            Poll::Ready(None)
                        }
                        received => received.map(Some),
                    })
                    .await;
                    match received {
                        Some(Received::Data(data)) => this.data.borrow_mut().extend(data),
                        Some(Received::Closed | Received::Gone) => break,
                        None => {
                            let last = on_eof.take().unwrap();
                            // The data and the FIN in one segment: no poll in
                            // between.
                            vm.with(conn, |s| {
                                s.send_slice(last).unwrap();
                                s.close();
                            });
                            vm.poll();
                        }
                    }
                }
                this.closed.set(true);
            });
            app
        }

        /// The requestor's endpoint of the connection.
        fn remote(&self, vm: &Stack) -> Option<IpEndpoint> {
            vm.with(self.conn, |s| s.remote_endpoint()).flatten()
        }

        async fn wait(&self, what: &str, f: impl Fn(&Self) -> bool) {
            wait_until(what, || f(self)).await
        }
    }

    async fn wait_until(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < deadline, "{}: not within 10 s", what);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Bytes that differ along the stream, with no short period.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
            .collect()
    }

    async fn connect(req: &Stack) -> Connection {
        connect_socket(req, vm_endpoint(), Duration::from_secs(5))
            .await
            .unwrap()
    }

    fn budgets_for(conns: &[Connection]) -> Rc<RefCell<SendBudgets>> {
        let budgets = Rc::new(RefCell::new(SendBudgets::new(budget::DEFAULT_BUDGET)));
        conns.iter().for_each(|c| budgets.borrow_mut().add(*c));
        budgets
    }

    /// The most the connections were seen to hold in their send buffers
    /// together, looking every millisecond.
    fn watch_send_queues(stack: &Stack, conns: Vec<Connection>) -> Rc<Cell<usize>> {
        let peak = Rc::new(Cell::new(0));
        let (stack, seen) = (stack.clone(), peak.clone());
        tokio::task::spawn_local(async move {
            loop {
                let total = conns.iter().filter_map(|c| stack.send_queue(*c)).sum();
                seen.set(seen.get().max(total));
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        peak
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
        let conn = connect(&req).await;
        let budgets = budgets_for(&[conn]);

        // More than the budget: the writer waits for ACKs on the way.
        let data = pattern(3 * budget::DEFAULT_BUDGET);
        send_in_budget(req.clone(), budgets.clone(), data.clone(), conn)
            .await
            .unwrap();
        let t0 = Instant::now();
        close_socket(&req, conn, Duration::from_secs(5)).await;
        assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
        assert!(!req.has(conn));
        assert_eq!(req.socket_count(), 0);

        // The VM's socket leaves LAST-ACK with the ACK of its FIN.
        app.wait("VM closed", |a| a.closed.get()).await;
        assert!(*app.data.borrow() == data);
        assert_eq!(vm.state(app.conn), Some(State::Closed));
        assert_eq!(wire.resets.get(), 0);
    }

    /// The VM does not close its side: after the timeout the socket is
    /// dropped, a writer ends, and the VM's next segment gets a reset.
    #[actix_rt::test]
    async fn close_drops_socket_the_vm_keeps_open() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        let budgets = budgets_for(&[conn]);

        let data = pattern(100_000);
        send_in_budget(req.clone(), budgets.clone(), data.clone(), conn)
            .await
            .unwrap();
        let t0 = Instant::now();
        close_socket(&req, conn, Duration::from_millis(500)).await;
        assert!(t0.elapsed() >= Duration::from_millis(500));
        assert!(*app.data.borrow() == data);
        assert!(!req.has(conn));
        assert_eq!(req.socket_count(), 0);
        assert!(send_in_budget(req.clone(), budgets.clone(), data, conn)
            .await
            .is_err());

        assert!(!app.closed.get());
        vm.send(app.conn, b"late").await.unwrap();
        app.wait("VM reset", |a| a.closed.get()).await;
        assert!(wire.resets.get() > 0);
    }

    /// A writer waiting for room in its share ends once its connection is
    /// closed and dropped (no ACKs come: the VM is cut off).
    #[actix_rt::test]
    async fn close_ends_a_waiting_writer() {
        let (req, vm, wire) = wired_stacks();
        let _app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        let budgets = budgets_for(&[conn]);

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
        assert_eq!(req.socket_count(), 0);
    }

    /// A connect not answered in time: its socket is dropped.
    #[actix_rt::test]
    async fn connect_timeout_drops_socket() {
        let (req, vm, wire) = wired_stacks();
        let _app = VmApp::start(&vm, None);
        wire.cut.set(true);
        let result = connect_socket(&req, vm_endpoint(), Duration::from_millis(300)).await;
        assert!(
            matches!(result, Err(Error::ConnectionTimeout)),
            "{:?}",
            result
        );
        assert_eq!(req.socket_count(), 0);
        assert!(req.connections_to(IpAddress::v4(10, 0, 0, 2)).is_empty());
    }

    /// A connect the VM refuses (nothing listens): the socket is dropped.
    #[actix_rt::test]
    async fn connect_refused() {
        let (req, _vm, wire) = wired_stacks();
        let result = connect_socket(&req, vm_endpoint(), Duration::from_secs(5)).await;
        assert!(matches!(result, Err(Error::SocketClosed)), "{:?}", result);
        assert!(wire.resets.get() > 0);
        assert_eq!(req.socket_count(), 0);
        assert!(req.connections_to(IpAddress::v4(10, 0, 0, 2)).is_empty());
    }

    /// A lost segment is sent again on smoltcp's retransmission timer (1 s at
    /// first): the stack's own timer polls it, nothing else does.
    #[actix_rt::test]
    async fn lost_segment_sent_again_on_the_timer() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        wire.lose_to_vm.set(1);
        let data = pattern(1000);
        let t0 = Instant::now();
        req.send(conn, &data).await.unwrap();
        app.wait("data sent again", |a| a.data.borrow().len() == data.len())
            .await;
        let took = t0.elapsed();
        assert_eq!(wire.lose_to_vm.get(), 0, "no segment was lost");
        assert!(*app.data.borrow() == data);
        assert!(took >= Duration::from_millis(900), "{:?}", took);
        assert!(took < Duration::from_secs(3), "{:?}", took);
    }

    /// What the VM sends is ACKed after the ACK delay, on the stack's timer.
    #[actix_rt::test]
    async fn delayed_ack_on_the_timer() {
        let (req, vm, _wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let t0 = Instant::now();
        vm.send(app.conn, b"hello").await.unwrap();
        wait_until("ACK", || vm.send_queue(app.conn) == Some(0)).await;
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(35), "{:?}", took);
        assert!(took < Duration::from_millis(500), "{:?}", took);
        assert_eq!(req.with(conn, |s| s.recv_queue()), Some(5));
    }

    /// No tick: an idle connection's stack is not polled until its next
    /// deadline (the keep-alive, 30 s on).
    #[actix_rt::test]
    async fn idle_stack_not_polled() {
        let (req, vm, _wire) = wired_stacks();
        let _app = VmApp::start(&vm, None);
        let _conn = connect(&req).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let polls = req.polls();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(req.polls(), polls);
    }

    /// More than both buffers to the VM, in websocket-sized pieces: all of it
    /// arrives as sent, and the connection never holds more than the budget.
    #[actix_rt::test]
    async fn transfer_to_vm() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        let budgets = budgets_for(&[conn]);
        let peak = watch_send_queues(&req, vec![conn]);

        let data = pattern(2 * 1024 * KIB + 123);
        for piece in data.chunks(64 * KIB) {
            send_in_budget(req.clone(), budgets.clone(), piece.to_vec(), conn)
                .await
                .unwrap();
        }
        app.wait("all data", |a| a.data.borrow().len() >= data.len())
            .await;
        assert!(*app.data.borrow() == data);
        assert!(peak.get() <= budget::DEFAULT_BUDGET, "{}", peak.get());
        assert_eq!(wire.resets.get(), 0);
    }

    /// The same transfer with each congestion control a user can choose.
    #[actix_rt::test]
    async fn transfer_to_vm_with_congestion_control() {
        for algo in [Algo::Reno, Algo::Cubic] {
            let (req, vm, wire) = wired_stacks_with(TcpSettings {
                algo,
                ..Default::default()
            });
            let app = VmApp::start(&vm, None);
            let conn = connect(&req).await;
            assert_eq!(
                req.with(conn, |s| s.congestion_control()),
                Some(algo.into())
            );
            let budgets = budgets_for(&[conn]);

            let data = pattern(2 * 1024 * KIB + 123);
            for piece in data.chunks(64 * KIB) {
                send_in_budget(req.clone(), budgets.clone(), piece.to_vec(), conn)
                    .await
                    .unwrap();
            }
            app.wait("all data", |a| a.data.borrow().len() >= data.len())
                .await;
            assert!(*app.data.borrow() == data, "{:?}", algo);
            assert_eq!(wire.resets.get(), 0, "{:?}", algo);
        }
    }

    /// More than both buffers from the VM, through a connection's reader:
    /// all of it reaches the websocket's channel as sent. Once both sides
    /// have closed, the reader ends.
    #[actix_rt::test]
    async fn transfer_from_vm() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        let (tx, mut rx) = mpsc::channel(1);
        let reader = tokio::task::spawn_local(forward_received(req.clone(), conn, tx));

        let data = pattern(2 * 1024 * KIB + 123);
        let (from, sent, vm_conn) = (vm.clone(), data.clone(), app.conn);
        tokio::task::spawn_local(async move {
            from.send(vm_conn, &sent).await.unwrap();
            from.close(vm_conn);
        });
        let mut got = Vec::new();
        while got.len() < data.len() {
            let next = tokio::time::timeout(Duration::from_secs(10), rx.next());
            let piece = next.await.expect("no data in 10 s").unwrap();
            assert!(piece.len() <= READ_CHUNK);
            got.extend(piece);
        }
        assert!(got == data);

        close_socket(&req, conn, Duration::from_secs(5)).await;
        let end = tokio::time::timeout(Duration::from_secs(1), reader).await;
        let end = end.expect("the reader still runs").unwrap();
        assert!(
            matches!(end, ReadEnd::SocketClosed | ReadEnd::Gone),
            "{:?}",
            end
        );
        assert_eq!(wire.resets.get(), 0);
    }

    /// A websocket that does not read: the connection's receive buffer
    /// fills and the window closes; the requestor holds no more than that
    /// buffer and two pieces in the channel, and the VM waits. Once the
    /// websocket reads, the rest arrives as sent.
    #[actix_rt::test]
    async fn slow_consumer() {
        let (req, vm, wire) = wired_stacks();
        let app = VmApp::start(&vm, None);
        let conn = connect(&req).await;
        let (tx, mut rx) = mpsc::channel(1);
        let _reader = tokio::task::spawn_local(forward_received(req.clone(), conn, tx));

        let data = pattern(2 * 1024 * KIB);
        let (from, sent, vm_conn) = (vm.clone(), data.clone(), app.conn);
        tokio::task::spawn_local(async move { from.send(vm_conn, &sent).await.unwrap() });

        let rx_buffer = settings::DEFAULT_RX_BUFFER;
        let recv_queue = || req.with(conn, |s| s.recv_queue()).unwrap();
        wait_until("receive buffer full", || recv_queue() == rx_buffer).await;
        let vm_queue = vm.send_queue(vm_conn).unwrap();
        assert!(vm_queue > 0);

        // Nothing moves while the websocket does not read.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(recv_queue(), rx_buffer);
        assert_eq!(vm.send_queue(vm_conn), Some(vm_queue));

        let mut got = Vec::new();
        let mut pieces = 0;
        while let Ok(Some(piece)) = rx.try_next() {
            pieces += 1;
            got.extend(piece);
        }
        assert!(pieces <= 2, "{} pieces in the channel", pieces);
        assert!(
            got.len() <= 2 * READ_CHUNK,
            "{} B in the channel",
            got.len()
        );

        while got.len() < data.len() {
            let next = tokio::time::timeout(Duration::from_secs(10), rx.next());
            got.extend(next.await.expect("no data in 10 s").unwrap());
        }
        assert!(got == data);
        assert_eq!(wire.resets.get(), 0);
    }

    /// Four connections to one VM, all writing: each may hold a quarter of
    /// the budget, so together they never hold more than it; each one's data
    /// arrives as sent.
    #[actix_rt::test]
    async fn connections_share_the_budget() {
        let (req, vm, wire) = wired_stacks();
        let apps: Vec<_> = (0..4).map(|_| VmApp::start(&vm, None)).collect();
        let mut conns = Vec::new();
        for _ in 0..4 {
            conns.push(connect(&req).await);
        }
        let budgets = budgets_for(&conns);
        // Their websockets have data: all four are active from the start.
        for c in &conns {
            budgets.borrow_mut().set(*c, Writer::Writing);
        }
        let quarter = budgets.borrow().allowance(conns[0], |c| req.send_queue(c));
        assert_eq!(quarter, Some(budget::DEFAULT_BUDGET / 4));
        let peak = watch_send_queues(&req, conns.clone());

        let data: Vec<_> = (0..4)
            .map(|i| pattern(768 * KIB + 1000 * i)[i..].to_vec())
            .collect();
        let writers: Vec<_> = conns
            .iter()
            .zip(&data)
            .map(|(c, d)| {
                let send = send_in_budget(req.clone(), budgets.clone(), d.clone(), *c);
                tokio::task::spawn_local(send)
            })
            .collect();
        for writer in writers {
            writer.await.unwrap().unwrap();
        }

        for (conn, data) in conns.iter().zip(&data) {
            let app = apps
                .iter()
                .find(|a| a.remote(&vm) == Some(conn.meta.local))
                .unwrap();
            app.wait("all data", |a| a.data.borrow().len() >= data.len())
                .await;
            assert!(*app.data.borrow() == *data);
        }
        assert!(peak.get() <= budget::DEFAULT_BUDGET, "{}", peak.get());
        assert_eq!(wire.resets.get(), 0);
    }
}
