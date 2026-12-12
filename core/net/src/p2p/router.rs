//! The tunnel entry for VPN frames sent as QUIC datagrams: what happens to a
//! frame larger than the datagram limit, and MSS clamping of TCP SYNs (see
//! the `datagram` module for when this runs).
//!
//! VPN frames are Ethernet frames (a 14-byte header, then IPv4, IPv6 or
//! ARP). `limit` below is L, the largest frame that fits in one datagram
//! now. A frame larger than that:
//!
//! * IPv4 with DF set, or IPv6 longer than 1280 bytes, from a sender that
//!   can do path MTU discovery, while the limit is settled: dropped, and an
//!   ICMP "fragmentation needed" (ICMPv6 "packet too big") goes back to the
//!   sender with the MTU the tunnel takes;
//! * anything else: sent on the reliable stream. The entry never fragments.
//!
//! The ICMP comes from the original destination's addresses (IP and MAC):
//! the entry has no address of its own in the VPN, and the ExeUnit learns
//! which node owns which IP from the source of the frames it gets.

use std::time::{Duration, Instant};

pub(super) const ETHERNET_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_ICMPV6: u8 = 58;

/// L with the QUIC path MTU at its 1200-byte minimum and the longest
/// connection IDs: 1200 - (1 + 20 + 4 + 16) - 9 - 3 (the datagram header).
/// Every path allows at least this.
pub(super) const FLOOR: usize = 1147;

/// The limit counts as settled once it has not dropped for this long. A new
/// path starts at the minimum MTU for a few round trips; an ICMP sent then
/// would make a Linux guest keep the low MTU for 10 minutes.
pub(super) const SETTLE: Duration = Duration::from_secs(2);

/// ICMP errors per second and push stream (one peer pair), at most.
const ICMP_PER_SECOND: u32 = 10;
/// The largest ICMPv4 error, IP header included (RFC 1812).
const ICMPV4_MAX: usize = 576;
const IPV6_MIN_MTU: usize = 1280;

/// The network ID of a local VPN frame address, `/public/vpn/{net}/raw`.
pub(super) fn vpn_net(local_address: &str) -> Option<&str> {
    let net = local_address
        .strip_prefix("/public/vpn/")?
        .strip_suffix("/raw")?;
    (!net.is_empty() && !net.contains('/')).then_some(net)
}

/// The datagram limit as one push stream sees it, sampled on every send.
pub(super) struct Limit {
    last: usize,
    /// When the limit last dropped; the stream's start until then.
    dropped: Instant,
    /// The limit when last sampled settled.
    known: Option<usize>,
}

impl Limit {
    pub(super) fn new(now: Instant) -> Self {
        Limit {
            last: 0,
            dropped: now,
            known: None,
        }
    }

    pub(super) fn sample(&mut self, limit: usize, now: Instant) {
        if limit < self.last {
            self.dropped = now;
        }
        self.last = limit;
        if self.settled(now) {
            self.known = Some(limit);
        }
    }

    pub(super) fn settled(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.dropped) >= SETTLE
    }

    /// The limit an MSS is clamped to: the last settled one. An MSS lasts
    /// for the connection, a dip of the limit does not; during one, full
    /// segments use the stream. `None` until the limit first settled.
    pub(super) fn for_mss(&self) -> Option<usize> {
        self.known
    }
}

/// At most [`ICMP_PER_SECOND`] ICMP errors in any one-second window.
pub(super) struct IcmpRate {
    window: Instant,
    sent: u32,
}

impl IcmpRate {
    pub(super) fn new(now: Instant) -> Self {
        IcmpRate {
            window: now,
            sent: 0,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.sent = 0;
        }
        if self.sent < ICMP_PER_SECOND {
            self.sent += 1;
            true
        } else {
            false
        }
    }
}

/// What the entry does with a frame larger than `limit`: `Some(frame)` drops
/// it and gives the sender that ICMP error; `None` sends it on the stream.
pub(super) fn too_big(
    frame: &[u8],
    limit: usize,
    settled: bool,
    can_pmtud: bool,
    rate: &mut IcmpRate,
    now: Instant,
) -> Option<Vec<u8>> {
    if !settled || !can_pmtud || limit <= ETHERNET_HEADER || frame.len() <= limit {
        return None;
    }
    // Never to a broadcast or multicast frame.
    if frame.len() < ETHERNET_HEADER || frame[0] & 1 != 0 {
        return None;
    }
    let mtu = limit - ETHERNET_HEADER;
    let ip = &frame[ETHERNET_HEADER..];
    let icmp: fn(&[u8], &[u8], usize) -> Vec<u8> = match ethertype(frame) {
        ETHERTYPE_IPV4 => {
            let packet = Ipv4::parse(ip)?;
            if !packet.dont_fragment() || !packet.may_answer() {
                return None;
            }
            icmpv4_frag_needed
        }
        ETHERTYPE_IPV6 => {
            let packet = Ipv6::parse(ip)?;
            // Below 1280 IPv6 may not be told a smaller MTU (RFC 8201).
            if packet.bytes.len() <= IPV6_MIN_MTU || !packet.may_answer() {
                return None;
            }
            icmpv6_too_big
        }
        _ => return None,
    };
    if !rate.take(now) {
        return None;
    }
    Some(icmp(frame, ip, mtu))
}

/// Lowers the MSS option of an outgoing TCP SYN or SYN+ACK to what fits in a
/// frame of `limit` bytes, and fixes the TCP checksum. Never raises it.
/// Returns whether the frame changed.
pub(super) fn clamp_mss(frame: &mut [u8], limit: usize) -> bool {
    let Some((tcp, end, overhead)) = tcp_segment(frame) else {
        return false;
    };
    let Some(max) = limit.checked_sub(ETHERNET_HEADER + overhead) else {
        return false;
    };
    let max = max.min(u16::MAX as usize) as u16;
    let segment = &mut frame[tcp..end];
    if segment.len() < 20 || segment[13] & 0x02 == 0 {
        return false;
    }
    let header = (segment[12] >> 4) as usize * 4;
    if header < 20 || header > segment.len() {
        return false;
    }
    let mut i = 20;
    while i < header {
        match segment[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let len = match segment.get(i + 1) {
                    Some(&len) if len >= 2 && i + len as usize <= header => len as usize,
                    _ => break,
                };
                if kind == 2 && len == 4 {
                    let mss = u16::from_be_bytes([segment[i + 2], segment[i + 3]]);
                    if mss <= max {
                        return false;
                    }
                    segment[i + 2..i + 4].copy_from_slice(&max.to_be_bytes());
                    let sum = u16::from_be_bytes([segment[16], segment[17]]);
                    let sum = checksum_update(sum, mss, max);
                    segment[16..18].copy_from_slice(&sum.to_be_bytes());
                    return true;
                }
                i += len;
            }
        }
    }
    false
}

fn ethertype(frame: &[u8]) -> u16 {
    match frame.get(12..14) {
        Some(t) => u16::from_be_bytes([t[0], t[1]]),
        None => 0,
    }
}

/// The TCP segment of a frame (start, end) and the IP+TCP overhead an MSS
/// leaves out (40 for IPv4, 60 for IPv6), unless the frame is something
/// else or a fragment after the first.
fn tcp_segment(frame: &[u8]) -> Option<(usize, usize, usize)> {
    let ip = frame.get(ETHERNET_HEADER..)?;
    match ethertype(frame) {
        ETHERTYPE_IPV4 => {
            let packet = Ipv4::parse(ip)?;
            if packet.protocol() != PROTO_TCP || packet.fragment_offset() != 0 {
                return None;
            }
            let start = ETHERNET_HEADER + packet.header_len;
            Some((start, ETHERNET_HEADER + packet.bytes.len(), 40))
        }
        ETHERTYPE_IPV6 => {
            let packet = Ipv6::parse(ip)?;
            match packet.upper_layer()? {
                (PROTO_TCP, offset) => Some((
                    ETHERNET_HEADER + offset,
                    ETHERNET_HEADER + packet.bytes.len(),
                    60,
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

/// An IPv4 packet, cut to its total length.
struct Ipv4<'a> {
    bytes: &'a [u8],
    header_len: usize,
}

impl<'a> Ipv4<'a> {
    fn parse(b: &'a [u8]) -> Option<Self> {
        if b.len() < 20 || b[0] >> 4 != 4 {
            return None;
        }
        let header_len = (b[0] & 0x0f) as usize * 4;
        let total = u16::from_be_bytes([b[2], b[3]]) as usize;
        if header_len < 20 || total < header_len || total > b.len() {
            return None;
        }
        Some(Ipv4 {
            bytes: &b[..total],
            header_len,
        })
    }

    fn flags_offset(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]])
    }

    fn dont_fragment(&self) -> bool {
        self.flags_offset() & 0x4000 != 0
    }

    fn fragment_offset(&self) -> u16 {
        self.flags_offset() & 0x1fff
    }

    fn protocol(&self) -> u8 {
        self.bytes[9]
    }

    fn src(&self) -> &[u8] {
        &self.bytes[12..16]
    }

    fn dst(&self) -> &[u8] {
        &self.bytes[16..20]
    }

    /// Whether an ICMP error may answer this packet (RFC 1812 4.3.2.7): not
    /// for an ICMP error, a fragment after the first, or to or from a
    /// multicast, broadcast or unspecified address.
    fn may_answer(&self) -> bool {
        let unusable = |a: &[u8]| a[0] >= 224 || a == [0, 0, 0, 0];
        if self.fragment_offset() != 0 || unusable(self.src()) || unusable(self.dst()) {
            return false;
        }
        if self.protocol() == PROTO_ICMP {
            // Destination unreachable, source quench, redirect, time
            // exceeded, parameter problem; the type unknown if cut off.
            return match self.bytes.get(self.header_len) {
                Some(t) => !matches!(t, 3 | 4 | 5 | 11 | 12),
                None => false,
            };
        }
        true
    }
}

/// An IPv6 packet, cut to its length.
struct Ipv6<'a> {
    bytes: &'a [u8],
}

impl<'a> Ipv6<'a> {
    fn parse(b: &'a [u8]) -> Option<Self> {
        if b.len() < 40 || b[0] >> 4 != 6 {
            return None;
        }
        let total = 40 + u16::from_be_bytes([b[4], b[5]]) as usize;
        if total > b.len() {
            return None;
        }
        Some(Ipv6 { bytes: &b[..total] })
    }

    fn src(&self) -> &[u8] {
        &self.bytes[8..24]
    }

    fn dst(&self) -> &[u8] {
        &self.bytes[24..40]
    }

    /// The upper-layer protocol and where its header starts, after the
    /// extension headers. `None` for a fragment after the first, or if the
    /// headers do not parse.
    fn upper_layer(&self) -> Option<(u8, usize)> {
        let b = self.bytes;
        let (mut next, mut at) = (b[6], 40);
        // A handful of extension headers at most in any real packet.
        for _ in 0..8 {
            match next {
                // Hop-by-hop, routing, destination options.
                0 | 43 | 60 => {
                    let len = (*b.get(at + 1)? as usize + 1) * 8;
                    next = b[at];
                    at += len;
                }
                // Fragment.
                44 => {
                    let h = b.get(at..at + 8)?;
                    if u16::from_be_bytes([h[2], h[3]]) >> 3 != 0 {
                        return None;
                    }
                    next = h[0];
                    at += 8;
                }
                // Authentication header.
                51 => {
                    let len = (*b.get(at + 1)? as usize + 2) * 4;
                    next = b[at];
                    at += len;
                }
                proto => return (at <= b.len()).then_some((proto, at)),
            }
        }
        None
    }

    /// Whether an ICMPv6 error may answer this packet (RFC 4443 2.4): not
    /// for an ICMPv6 error, a fragment after the first, or to or from a
    /// multicast or unspecified address.
    fn may_answer(&self) -> bool {
        if self.dst()[0] == 0xff || self.src()[0] == 0xff || self.src() == [0u8; 16] {
            return false;
        }
        match self.upper_layer() {
            Some((PROTO_ICMPV6, at)) => matches!(self.bytes.get(at), Some(t) if *t >= 128),
            Some(_) => true,
            None => false,
        }
    }
}

/// The Ethernet header of an answer to `frame`: back to its sender, from
/// its destination.
fn answer_header(frame: &[u8], ethertype: u16, capacity: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(capacity);
    f.extend_from_slice(&frame[6..12]);
    f.extend_from_slice(&frame[0..6]);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

/// ICMP destination unreachable, fragmentation needed (type 3, code 4).
fn icmpv4_frag_needed(frame: &[u8], ip: &[u8], mtu: usize) -> Vec<u8> {
    let packet = Ipv4::parse(ip).expect("checked by the caller");
    let quoted = &packet.bytes[..packet.bytes.len().min(ICMPV4_MAX - 20 - 8)];
    let total = 20 + 8 + quoted.len();
    let mut f = answer_header(frame, ETHERTYPE_IPV4, ETHERNET_HEADER + total);
    let ip_at = f.len();
    f.extend_from_slice(&[0x45, 0]);
    f.extend_from_slice(&(total as u16).to_be_bytes());
    // Identification, flags and fragment offset; TTL, protocol, checksum.
    f.extend_from_slice(&[0, 0, 0, 0, 64, PROTO_ICMP, 0, 0]);
    f.extend_from_slice(packet.dst());
    f.extend_from_slice(packet.src());
    let sum = checksum(&[&f[ip_at..]]);
    f[ip_at + 10..ip_at + 12].copy_from_slice(&sum.to_be_bytes());
    let icmp_at = f.len();
    f.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
    f.extend_from_slice(&(mtu.min(u16::MAX as usize) as u16).to_be_bytes());
    f.extend_from_slice(quoted);
    let sum = checksum(&[&f[icmp_at..]]);
    f[icmp_at + 2..icmp_at + 4].copy_from_slice(&sum.to_be_bytes());
    f
}

/// ICMPv6 packet too big (type 2), with an MTU of at least 1280.
fn icmpv6_too_big(frame: &[u8], ip: &[u8], mtu: usize) -> Vec<u8> {
    let packet = Ipv6::parse(ip).expect("checked by the caller");
    let quoted = &packet.bytes[..packet.bytes.len().min(IPV6_MIN_MTU - 40 - 8)];
    let len = 8 + quoted.len();
    let mut f = answer_header(frame, ETHERTYPE_IPV6, ETHERNET_HEADER + 40 + len);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(len as u16).to_be_bytes());
    f.extend_from_slice(&[PROTO_ICMPV6, 64]);
    f.extend_from_slice(packet.dst());
    f.extend_from_slice(packet.src());
    let icmp_at = f.len();
    let mtu = mtu.max(IPV6_MIN_MTU).min(u32::MAX as usize) as u32;
    f.extend_from_slice(&[2, 0, 0, 0]);
    f.extend_from_slice(&mtu.to_be_bytes());
    f.extend_from_slice(quoted);
    let pseudo_len = (len as u32).to_be_bytes();
    let pseudo_proto = [0, 0, 0, PROTO_ICMPV6];
    let sum = checksum(&[
        packet.dst(),
        packet.src(),
        &pseudo_len,
        &pseudo_proto,
        &f[icmp_at..],
    ]);
    f[icmp_at + 2..icmp_at + 4].copy_from_slice(&sum.to_be_bytes());
    f
}

/// The Internet checksum (RFC 1071) of `parts` in a row.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    // The parts are one byte string: a part may end mid-word.
    let mut high = true;
    for byte in parts.iter().flat_map(|part| part.iter()) {
        sum += if high {
            (*byte as u64) << 8
        } else {
            *byte as u64
        };
        high = !high;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The checksum after one 16-bit word changed from `old` to `new`
/// (RFC 1624, eqn. 3).
fn checksum_update(sum: u16, old: u16, new: u16) -> u16 {
    let mut s = (!sum) as u32 + (!old) as u32 + new as u32;
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv4Message,
        Icmpv4Packet, Icmpv6Message, Icmpv6Packet, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet,
        Ipv4Repr, Ipv6Address, Ipv6Packet, Ipv6Repr, TcpControl, TcpOption, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };

    const VM_MAC: [u8; 6] = [0x90, 0x13, 0xc0, 0x00, 0x02, 0x02];
    const REQ_MAC: [u8; 6] = [0xa0, 0x13, 0xc0, 0x00, 0x02, 0x01];
    const VM: [u8; 4] = [192, 0, 2, 2];
    const REQ: [u8; 4] = [192, 0, 2, 1];

    fn v6(last: u8) -> Ipv6Address {
        let mut a = [0u8; 16];
        a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        a[15] = last;
        Ipv6Address(a)
    }

    fn ethernet(dst: [u8; 6], ethertype: EthernetProtocol, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; ETHERNET_HEADER + payload.len()];
        let mut frame = EthernetFrame::new_unchecked(&mut f[..]);
        EthernetRepr {
            src_addr: EthernetAddress(VM_MAC),
            dst_addr: EthernetAddress(dst),
            ethertype,
        }
        .emit(&mut frame);
        frame.payload_mut().copy_from_slice(payload);
        f
    }

    /// An IPv4 frame from the VM to the requestor; smoltcp sets DF.
    fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: IpProtocol, payload: &[u8]) -> Vec<u8> {
        let repr = Ipv4Repr {
            src_addr: Ipv4Address(src),
            dst_addr: Ipv4Address(dst),
            protocol,
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut b = vec![0u8; 20 + payload.len()];
        let mut packet = Ipv4Packet::new_unchecked(&mut b[..]);
        repr.emit(&mut packet, &ChecksumCapabilities::default());
        packet.payload_mut().copy_from_slice(payload);
        ethernet(REQ_MAC, EthernetProtocol::Ipv4, &b)
    }

    fn ipv6(next: IpProtocol, payload: &[u8]) -> Vec<u8> {
        let repr = Ipv6Repr {
            src_addr: v6(2),
            dst_addr: v6(1),
            next_header: next,
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut b = vec![0u8; 40 + payload.len()];
        let mut packet = Ipv6Packet::new_unchecked(&mut b[..]);
        repr.emit(&mut packet);
        packet.payload_mut().copy_from_slice(payload);
        ethernet(REQ_MAC, EthernetProtocol::Ipv6, &b)
    }

    fn tcp(
        control: TcpControl,
        ack: bool,
        mss: Option<u16>,
        src: IpAddress,
        dst: IpAddress,
    ) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: 22,
            dst_port: 40000,
            control,
            seq_number: TcpSeqNumber(1000),
            ack_number: ack.then_some(TcpSeqNumber(2000)),
            window_len: 64000,
            window_scale: Some(7),
            max_seg_size: mss,
            sack_permitted: true,
            sack_ranges: [None; 3],
            payload: &[],
        };
        let mut b = vec![0u8; repr.header_len()];
        let mut packet = TcpPacket::new_unchecked(&mut b[..]);
        repr.emit(&mut packet, &src, &dst, &ChecksumCapabilities::default());
        b
    }

    fn mss_of(frame: &[u8]) -> (Option<u16>, bool) {
        let eth = EthernetFrame::new_checked(frame).unwrap();
        let (src, dst, segment) = match eth.ethertype() {
            EthernetProtocol::Ipv4 => {
                let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
                assert!(ip.verify_checksum());
                (
                    IpAddress::Ipv4(ip.src_addr()),
                    IpAddress::Ipv4(ip.dst_addr()),
                    ip.payload(),
                )
            }
            _ => {
                let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
                (
                    IpAddress::Ipv6(ip.src_addr()),
                    IpAddress::Ipv6(ip.dst_addr()),
                    ip.payload(),
                )
            }
        };
        let packet = TcpPacket::new_checked(segment).unwrap();
        let valid = packet.verify_checksum(&src, &dst);
        let mut options = packet.options();
        let mut mss = None;
        while !options.is_empty() {
            let (rest, option) = TcpOption::parse(options).unwrap();
            if let TcpOption::MaxSegmentSize(v) = option {
                mss = Some(v);
            }
            if option == TcpOption::EndOfList {
                break;
            }
            options = rest;
        }
        (mss, valid)
    }

    fn rate() -> IcmpRate {
        IcmpRate::new(Instant::now())
    }

    #[test]
    fn vpn_frame_addresses() {
        assert_eq!(vpn_net("/public/vpn/0a36/raw"), Some("0a36"));
        for not in [
            "/public/vpn//raw",
            "/public/vpn/a/b/raw",
            "/public/vpn/a",
            "/public/x/a/raw",
        ] {
            assert_eq!(vpn_net(not), None, "{not}");
        }
    }

    #[test]
    fn icmpv4_fragmentation_needed() {
        // A 1500-byte frame from the VM, DF set, limit 1100: MTU 1086.
        let frame = ipv4(VM, REQ, IpProtocol::Udp, &[7u8; 1500 - 34]);
        let icmp = too_big(&frame, 1100, true, true, &mut rate(), Instant::now()).unwrap();

        let eth = EthernetFrame::new_checked(&icmp[..]).unwrap();
        assert_eq!(eth.dst_addr(), EthernetAddress(VM_MAC));
        assert_eq!(eth.src_addr(), EthernetAddress(REQ_MAC));
        assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), Ipv4Address(REQ));
        assert_eq!(ip.dst_addr(), Ipv4Address(VM));
        assert_eq!(ip.protocol(), IpProtocol::Icmp);
        assert_eq!(ip.hop_limit(), 64);
        assert_eq!(ip.total_len() as usize, ICMPV4_MAX);
        let packet = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert!(packet.verify_checksum());
        assert_eq!(packet.msg_type(), Icmpv4Message::DstUnreachable);
        assert_eq!(packet.msg_code(), 4);
        let raw = ip.payload();
        assert_eq!(u16::from_be_bytes([raw[6], raw[7]]), 1086);
        // The original header and the start of its payload.
        assert_eq!(
            &raw[8..],
            &frame[ETHERNET_HEADER..ETHERNET_HEADER + ICMPV4_MAX - 28]
        );
    }

    #[test]
    fn icmpv4_quotes_a_short_packet_whole() {
        let frame = ipv4(VM, REQ, IpProtocol::Udp, &[1u8; 200]);
        let icmp = too_big(&frame, 150, true, true, &mut rate(), Instant::now()).unwrap();
        let eth = EthernetFrame::new_checked(&icmp[..]).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert_eq!(&ip.payload()[8..], &frame[ETHERNET_HEADER..]);
        assert!(Icmpv4Packet::new_checked(ip.payload())
            .unwrap()
            .verify_checksum());
    }

    #[test]
    fn icmpv6_packet_too_big() {
        let frame = ipv6(IpProtocol::Udp, &[9u8; 1460]);
        for (limit, mtu) in [(1411, 1397), (1159, 1280)] {
            let icmp = too_big(&frame, limit, true, true, &mut rate(), Instant::now()).unwrap();
            let eth = EthernetFrame::new_checked(&icmp[..]).unwrap();
            assert_eq!(eth.dst_addr(), EthernetAddress(VM_MAC));
            assert_eq!(eth.src_addr(), EthernetAddress(REQ_MAC));
            let ip = Ipv6Packet::new_checked(eth.payload()).unwrap();
            assert_eq!(ip.src_addr(), v6(1));
            assert_eq!(ip.dst_addr(), v6(2));
            assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
            assert_eq!(ip.hop_limit(), 64);
            assert_eq!(40 + ip.payload_len() as usize, IPV6_MIN_MTU);
            let packet = Icmpv6Packet::new_checked(ip.payload()).unwrap();
            let (src, dst) = (IpAddress::Ipv6(v6(1)), IpAddress::Ipv6(v6(2)));
            assert!(packet.verify_checksum(&src, &dst));
            assert_eq!(packet.msg_type(), Icmpv6Message::PktTooBig);
            assert_eq!(packet.msg_code(), 0);
            assert_eq!(packet.pkt_too_big_mtu(), mtu);
            assert_eq!(
                packet.payload(),
                &frame[ETHERNET_HEADER..ETHERNET_HEADER + IPV6_MIN_MTU - 48]
            );
        }
    }

    #[test]
    fn what_goes_on_the_stream() {
        let now = Instant::now();
        let df = ipv4(VM, REQ, IpProtocol::Udp, &[0u8; 1400]);
        // Fits: nothing to do here.
        assert!(too_big(&df, 1500, true, true, &mut rate(), now).is_none());
        // Unsettled limit, or a sender that ignores ICMP (the requestor's
        // own stack): the stream.
        assert!(too_big(&df, 1100, false, true, &mut rate(), now).is_none());
        assert!(too_big(&df, 1100, true, false, &mut rate(), now).is_none());
        assert!(too_big(&df, 1100, true, true, &mut rate(), now).is_some());

        // DF clear: the entry does not fragment.
        let mut no_df = df.clone();
        no_df[ETHERNET_HEADER + 6] = 0;
        assert!(too_big(&no_df, 1100, true, true, &mut rate(), now).is_none());
        // Not IP.
        let mut arp = df.clone();
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(too_big(&arp, 1100, true, true, &mut rate(), now).is_none());
        // IPv6 of at most 1280 bytes.
        let small = ipv6(IpProtocol::Udp, &[0u8; 1240]);
        assert!(too_big(&small, 1100, true, true, &mut rate(), now).is_none());
        let big = ipv6(IpProtocol::Udp, &[0u8; 1241]);
        assert!(too_big(&big, 1100, true, true, &mut rate(), now).is_some());
    }

    #[test]
    fn no_icmp_for_errors_fragments_or_broadcasts() {
        let now = Instant::now();
        let answered = |f: &[u8]| too_big(f, 1100, true, true, &mut rate(), now).is_some();

        // An ICMP error (destination unreachable), but not an echo request.
        let mut error = vec![0u8; 1400];
        error[0] = 3;
        assert!(!answered(&ipv4(VM, REQ, IpProtocol::Icmp, &error)));
        let mut echo = vec![0u8; 1400];
        echo[0] = 8;
        assert!(answered(&ipv4(VM, REQ, IpProtocol::Icmp, &echo)));
        // A fragment after the first.
        let mut fragment = ipv4(VM, REQ, IpProtocol::Udp, &[0u8; 1400]);
        fragment[ETHERNET_HEADER + 6..ETHERNET_HEADER + 8]
            .copy_from_slice(&0x4010u16.to_be_bytes());
        assert!(!answered(&fragment));
        // Broadcast and multicast, by MAC or by IP; an unspecified source.
        let mut bcast = ipv4(VM, REQ, IpProtocol::Udp, &[0u8; 1400]);
        bcast[..6].copy_from_slice(&[0xff; 6]);
        assert!(!answered(&bcast));
        assert!(!answered(&ipv4(
            VM,
            [255; 4],
            IpProtocol::Udp,
            &[0u8; 1400]
        )));
        assert!(!answered(&ipv4(
            VM,
            [224, 0, 0, 251],
            IpProtocol::Udp,
            &[0u8; 1400]
        )));
        assert!(!answered(&ipv4([0; 4], REQ, IpProtocol::Udp, &[0u8; 1400])));

        // IPv6: an ICMPv6 error, a later fragment, a multicast destination.
        let mut error6 = vec![0u8; 1400];
        error6[0] = 1;
        assert!(!answered(&ipv6(IpProtocol::Icmpv6, &error6)));
        error6[0] = 128;
        assert!(answered(&ipv6(IpProtocol::Icmpv6, &error6)));
        let mut later = vec![0u8; 1400];
        later[0] = 17;
        later[2..4].copy_from_slice(&(185u16 << 3).to_be_bytes());
        assert!(!answered(&ipv6(IpProtocol::Unknown(44), &later)));
        let mut first = later.clone();
        first[2..4].copy_from_slice(&1u16.to_be_bytes());
        assert!(answered(&ipv6(IpProtocol::Unknown(44), &first)));
        let mut multicast = ipv6(IpProtocol::Udp, &[0u8; 1400]);
        multicast[ETHERNET_HEADER + 24] = 0xff;
        assert!(!answered(&multicast));
    }

    #[test]
    fn icmp_rate_limit() {
        let frame = ipv4(VM, REQ, IpProtocol::Udp, &[0u8; 1400]);
        let start = Instant::now();
        let mut rate = IcmpRate::new(start);
        let sent = (0..50)
            .filter(|_| too_big(&frame, 1100, true, true, &mut rate, start).is_some())
            .count();
        assert_eq!(sent, ICMP_PER_SECOND as usize);
        let later = start + Duration::from_millis(1001);
        assert!(too_big(&frame, 1100, true, true, &mut rate, later).is_some());
    }

    #[test]
    fn limit_settles() {
        let t0 = Instant::now();
        let mut limit = Limit::new(t0);
        limit.sample(1411, t0);
        // A push stream counts as unsettled for its first seconds.
        assert!(!limit.settled(t0 + Duration::from_millis(1999)));
        assert!(limit.settled(t0 + SETTLE));
        assert_eq!(limit.for_mss(), None);
        limit.sample(1411, t0 + SETTLE);
        assert_eq!(limit.for_mss(), Some(1411));
        // A new path: the limit dips, then recovers.
        let t1 = t0 + Duration::from_secs(5);
        limit.sample(1159, t1);
        assert_eq!(limit.for_mss(), Some(1411));
        limit.sample(1411, t1 + Duration::from_millis(5));
        assert!(!limit.settled(t1 + Duration::from_secs(1)));
        // A rise during the dip counts once it settles.
        limit.sample(1450, t1 + Duration::from_secs(1));
        assert_eq!(limit.for_mss(), Some(1411));
        assert!(limit.settled(t1 + SETTLE));
        // Rising does not unsettle.
        limit.sample(1450, t1 + Duration::from_secs(3));
        assert!(limit.settled(t1 + Duration::from_secs(3)));
        assert_eq!(limit.for_mss(), Some(1450));
    }

    #[test]
    fn mss_clamping() {
        let (v4s, v4d) = (
            IpAddress::Ipv4(Ipv4Address(VM)),
            IpAddress::Ipv4(Ipv4Address(REQ)),
        );
        let (v6s, v6d) = (IpAddress::Ipv6(v6(2)), IpAddress::Ipv6(v6(1)));
        for (ack, control) in [(false, TcpControl::Syn), (true, TcpControl::Syn)] {
            let mut f = ipv4(
                VM,
                REQ,
                IpProtocol::Tcp,
                &tcp(control, ack, Some(1460), v4s, v4d),
            );
            assert!(clamp_mss(&mut f, 1100));
            assert_eq!(mss_of(&f), (Some(1100 - 54), true));

            let mut f = ipv6(IpProtocol::Tcp, &tcp(control, ack, Some(1440), v6s, v6d));
            assert!(clamp_mss(&mut f, 1100));
            assert_eq!(mss_of(&f), (Some(1100 - 74), true));
        }
        // Never raised.
        let mut f = ipv4(
            VM,
            REQ,
            IpProtocol::Tcp,
            &tcp(TcpControl::Syn, true, Some(1000), v4s, v4d),
        );
        let before = f.clone();
        assert!(!clamp_mss(&mut f, 1411));
        assert_eq!(f, before);
        // Other segments and other packets are untouched.
        for segment in [
            tcp(TcpControl::None, true, None, v4s, v4d),
            tcp(TcpControl::Fin, true, None, v4s, v4d),
            tcp(TcpControl::Syn, false, None, v4s, v4d),
        ] {
            let mut f = ipv4(VM, REQ, IpProtocol::Tcp, &segment);
            let before = f.clone();
            assert!(!clamp_mss(&mut f, 1100));
            assert_eq!(f, before);
            assert!(mss_of(&f).1);
        }
        let mut udp = ipv4(
            VM,
            REQ,
            IpProtocol::Udp,
            &tcp(TcpControl::Syn, false, Some(1460), v4s, v4d),
        );
        let before = udp.clone();
        assert!(!clamp_mss(&mut udp, 1100));
        assert_eq!(udp, before);
    }

    #[test]
    fn checksums() {
        // RFC 1071's example.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&[&data]), !0xddf2);
        assert_eq!(checksum(&[&data[..3], &data[3..]]), checksum(&[&data]));
        // Changing a word: incremental equals recomputed.
        let mut words = [
            0x4500u16, 0x0073, 0x0000, 0x4000, 0x4011, 0x0000, 0xc0a8, 0x0001,
        ];
        let bytes = |w: &[u16]| w.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>();
        let sum = checksum(&[&bytes(&words)]);
        words[3] = 0x1234;
        assert_eq!(
            checksum_update(sum, 0x4000, 0x1234),
            checksum(&[&bytes(&words)])
        );
    }
}
