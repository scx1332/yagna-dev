//! Who sends the first packet of a direct path.
//!
//! The ExeUnit dials the requestor with the requestor's record, so iroh sends
//! the QUIC Initial to the requestor's direct addresses at once, before the
//! requestor knows of the ExeUnit. A requestor behind a NAT then receives a
//! packet on its NAT's public address that matches no mapping. A Linux NAT
//! that does not drop such packets on input (plain masquerade, no input
//! filter) takes it for itself: it answers ICMP port unreachable and keeps a
//! conntrack entry for that address pair. When the requestor's own packets
//! to the ExeUnit go out later (QUIC NAT traversal), the masquerade cannot
//! use the same public port for them and picks another one. A stateful
//! firewall in front of the ExeUnit (e.g. ufw) drops packets from that
//! port, and the ExeUnit keeps sending to the old one: the connection stays
//! on the relay for good. Measured between a public provider with ufw and a
//! requestor behind such a NAT (port-restricted cone): every data channel
//! stayed relayed, while a golem-p2p connection from the requestor's host to
//! the same provider, dialed from behind the NAT, went direct.
//!
//! So the side behind the NAT has to send first. A requestor behind a NAT
//! therefore sends a few packets from its endpoint's socket to the ExeUnit's
//! direct addresses ([`open_nat`]) before it answers the offer; the ExeUnit
//! dials only after the answer, so its first packet finds the mapping in
//! place. A requestor with a public address does nothing: an ExeUnit behind
//! a NAT then sends first itself, as any golem-p2p dialer behind a NAT does.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use golem_p2p::iroh::endpoint::ConnectOptions;
use golem_p2p::iroh::{EndpointAddr, TransportAddr};
use golem_p2p::{Endpoint, VerifiedRecord};

/// ALPN of the opening attempt. No endpoint serves it: if the packets reach
/// the ExeUnit, its endpoint refuses them in the TLS handshake.
pub const OPEN_NAT_ALPN: &[u8] = b"ya-data-channel/open-nat/1";
/// The attempt is kept this long: its retransmissions keep the mapping
/// fresh until the ExeUnit has dialed.
pub const OPEN_NAT_FOR: Duration = Duration::from_secs(3);
const OPEN_NAT_SEND: Duration = Duration::from_millis(10);

fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // Shared address space (carrier-grade NAT), 100.64.0.0/10.
        || (a == 100 && (b & 0xc0) == 64))
}

/// Whether `ip` is an address of this host (binding to it works).
fn is_local(ip: IpAddr) -> bool {
    UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// Whether the endpoint of `record` (our own) is behind a NAT on IPv4: the
/// record lists a public IPv4 address that is on no local interface, i.e.
/// one the relays saw (QUIC address discovery).
pub fn behind_nat(record: &VerifiedRecord) -> bool {
    behind_nat_with(&record.record().direct_addrs, is_local)
}

fn behind_nat_with(addrs: &[SocketAddr], is_local: impl Fn(IpAddr) -> bool) -> bool {
    addrs.iter().any(|addr| match addr {
        SocketAddr::V4(a) => is_public_v4(a.ip()) && !is_local(IpAddr::V4(*a.ip())),
        SocketAddr::V6(_) => false,
    })
}

/// Starts sending from `ep`'s sockets to the direct addresses of `peer`, so
/// that a NAT in front of `ep` maps them before `peer`'s first packet
/// arrives. Resolves once the first packets are on their way (iroh sends a
/// new connection's Initial to all addresses it was given); the attempt
/// itself runs on, in the background, for [`OPEN_NAT_FOR`], and never
/// completes a handshake. Returns the number of addresses.
pub async fn open_nat(ep: &Endpoint, peer: &VerifiedRecord) -> usize {
    let addrs = peer.record().direct_addrs.clone();
    if addrs.is_empty() {
        return 0;
    }
    let n = addrs.len();
    let target = EndpointAddr::from_parts(
        peer.endpoint_id(),
        addrs.iter().copied().map(TransportAddr::Ip),
    );
    match ep
        .iroh()
        .connect_with_opts(target, OPEN_NAT_ALPN, ConnectOptions::new())
        .await
    {
        Ok(connecting) => {
            log::debug!(
                "Data channel: opening the NAT toward endpoint {} at {:?}",
                peer.endpoint_id().fmt_short(),
                addrs
            );
            tokio::spawn(async move {
                // Refused or timed out: either way it has done its job.
                let _ = tokio::time::timeout(OPEN_NAT_FOR, connecting).await;
            });
            // The Initial is queued; let the endpoint's driver send it. The
            // ExeUnit's first packet cannot come sooner than a round trip
            // through the provider anyway.
            tokio::time::sleep(OPEN_NAT_SEND).await;
            n
        }
        Err(e) => {
            log::debug!(
                "Data channel: cannot open the NAT toward endpoint {}: {e}",
                peer.endpoint_id().fmt_short()
            );
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn nat_from_the_record() {
        let local = |ip: IpAddr| ip == "1.2.3.4".parse::<IpAddr>().unwrap();
        // Public address on an interface (and IPv6): not behind a NAT.
        assert!(!behind_nat_with(
            &[addr("1.2.3.4:40758"), addr("[2001:db8::2]:42561")],
            local
        ));
        // The relays saw a public address this host does not have.
        assert!(behind_nat_with(
            &[addr("5.6.7.8:48569"), addr("10.0.0.10:48569")],
            local
        ));
        // Private and CGNAT addresses only: no public address known, no
        // evidence of a NAT either; nothing to open toward.
        assert!(!behind_nat_with(
            &[
                addr("10.0.0.2:1"),
                addr("100.64.1.1:1"),
                addr("192.168.1.2:1")
            ],
            local
        ));
        assert!(!behind_nat_with(&[], local));
    }

    #[test]
    fn local_addresses() {
        assert!(is_local("127.0.0.1".parse().unwrap()));
        // TEST-NET-3, never assigned to a host.
        assert!(!is_local("203.0.113.7".parse().unwrap()));
    }
}
