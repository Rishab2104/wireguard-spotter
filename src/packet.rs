//! Turning a captured frame into a UDP datagram.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};

/// How the outermost header of a captured frame is laid out. Capture files
/// call this the "link type" and it depends on the interface used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkLayer {
    Ethernet,
    /// No link header: the frame starts at the IP header.
    RawIp,
    /// BSD and Npcap loopback: a 4-byte address family, then IP.
    Loopback,
    /// Linux "any" interface, older format.
    LinuxSll,
    /// Linux "any" interface, newer format: a 20-byte header, then IP.
    LinuxSll2,
}

/// One UDP datagram, borrowing its payload from the capture buffer.
#[derive(Debug, Clone, Copy)]
pub struct Datagram<'a> {
    /// Capture time since the Unix epoch.
    pub time: Duration,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

/// Extract the UDP datagram from a frame. Returns None for anything that is
/// not a complete UDP datagram: TCP, ARP, IP fragments, cut-off frames.
pub fn parse_udp(link: LinkLayer, frame: &[u8], time: Duration) -> Option<Datagram<'_>> {
    let sliced = match link {
        LinkLayer::Ethernet => SlicedPacket::from_ethernet(frame),
        LinkLayer::RawIp => SlicedPacket::from_ip(frame),
        LinkLayer::Loopback => SlicedPacket::from_ip(frame.get(4..)?),
        LinkLayer::LinuxSll => SlicedPacket::from_linux_sll(frame),
        LinkLayer::LinuxSll2 => SlicedPacket::from_ip(frame.get(20..)?),
    }
    .ok()?;

    let (src_ip, dst_ip) = match sliced.net? {
        NetSlice::Ipv4(ip) => (
            IpAddr::from(ip.header().source_addr()),
            IpAddr::from(ip.header().destination_addr()),
        ),
        NetSlice::Ipv6(ip) => (
            IpAddr::from(ip.header().source_addr()),
            IpAddr::from(ip.header().destination_addr()),
        ),
        NetSlice::Arp(_) => return None,
    };
    let Some(TransportSlice::Udp(udp)) = sliced.transport else {
        return None;
    };

    Some(Datagram {
        time,
        src: SocketAddr::new(src_ip, udp.source_port()),
        dst: SocketAddr::new(dst_ip, udp.destination_port()),
        payload: udp.payload(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn ethernet_udp(payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
            .udp(1234, 443);
        let mut frame = Vec::new();
        builder.write(&mut frame, payload).unwrap();
        frame
    }

    #[test]
    fn extracts_addresses_and_payload() {
        let frame = ethernet_udp(b"hello");
        let d = parse_udp(LinkLayer::Ethernet, &frame, Duration::ZERO).unwrap();
        assert_eq!(d.src, "10.0.0.1:1234".parse().unwrap());
        assert_eq!(d.dst, "10.0.0.2:443".parse().unwrap());
        assert_eq!(d.payload, b"hello");
    }

    #[test]
    fn ignores_ethernet_padding() {
        // Short frames are padded to 60 bytes; that must not reach the payload,
        // because the classifier depends on exact lengths.
        let mut frame = ethernet_udp(b"hi");
        frame.resize(60, 0);
        let d = parse_udp(LinkLayer::Ethernet, &frame, Duration::ZERO).unwrap();
        assert_eq!(d.payload, b"hi");
    }

    #[test]
    fn strips_other_link_headers() {
        let ip = &ethernet_udp(b"hello")[14..];
        for (link, header) in [
            (LinkLayer::RawIp, 0),
            (LinkLayer::Loopback, 4),
            (LinkLayer::LinuxSll2, 20),
        ] {
            let mut frame = vec![0; header];
            frame.extend_from_slice(ip);
            let d = parse_udp(link, &frame, Duration::ZERO).unwrap();
            assert_eq!(d.payload, b"hello", "{link:?}");
        }
    }

    #[test]
    fn rejects_cut_off_frames() {
        let frame = ethernet_udp(b"hello");
        for len in 0..frame.len() {
            assert!(parse_udp(LinkLayer::Ethernet, &frame[..len], Duration::ZERO).is_none());
        }
    }
}
