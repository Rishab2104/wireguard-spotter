//! Reading packets from pcap and pcapng files.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};

use crate::packet::{Datagram, LinkLayer, parse_udp};

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("could not read the file: {0}")]
    Io(#[from] std::io::Error),
    #[error("this is not a pcap or pcapng file")]
    UnknownFormat,
    #[error("the file header is damaged: {0}")]
    BadHeader(String),
}

/// What happened while reading, so skipped packets are never silent.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Summary {
    pub frames: u64,
    pub datagrams: u64,
    /// Frames saved with a snap length too short to hold them. The classifier
    /// needs exact sizes, so these cannot be used.
    pub cut_short: u64,
    pub unsupported_link: u64,
    /// Frames stored without a capture time (pcapng "simple" blocks). Flow
    /// tracking depends on timing, so these cannot be used.
    pub no_timestamp: u64,
    /// Set if the file was damaged part-way. Everything before that was read.
    pub stopped_early: Option<String>,
}

/// Call `handle` with every UDP datagram in the file.
pub fn read_file(path: &Path, mut handle: impl FnMut(&Datagram)) -> Result<Summary, CaptureError> {
    let mut file = File::open(path)?;
    let mut magic = [0; 4];
    if file.read_exact(&mut magic).is_err() {
        return Err(CaptureError::UnknownFormat);
    }
    file.seek(SeekFrom::Start(0))?;
    let reader = BufReader::new(file);

    let mut summary = Summary::default();
    match magic {
        [0x0A, 0x0D, 0x0D, 0x0A] => read_pcapng(reader, &mut summary, &mut handle)?,
        // Microsecond and nanosecond formats, each in both byte orders.
        [0xD4, 0xC3, 0xB2, 0xA1]
        | [0xA1, 0xB2, 0xC3, 0xD4]
        | [0x4D, 0x3C, 0xB2, 0xA1]
        | [0xA1, 0xB2, 0x3C, 0x4D] => read_pcap(reader, &mut summary, &mut handle)?,
        _ => return Err(CaptureError::UnknownFormat),
    }
    Ok(summary)
}

fn read_pcap(
    reader: impl Read,
    summary: &mut Summary,
    handle: &mut impl FnMut(&Datagram),
) -> Result<(), CaptureError> {
    let mut reader = PcapReader::new(reader).map_err(|e| CaptureError::BadHeader(e.to_string()))?;
    let link = link_layer(reader.header().datalink);

    while let Some(packet) = reader.next_packet() {
        match packet {
            Ok(p) => frame(link, p.data(), p.orig_len(), p.timestamp(), summary, handle),
            Err(e) => {
                summary.stopped_early = Some(e.to_string());
                break;
            }
        }
    }
    Ok(())
}

fn read_pcapng(
    reader: impl Read,
    summary: &mut Summary,
    handle: &mut impl FnMut(&Datagram),
) -> Result<(), CaptureError> {
    let mut reader =
        PcapNgReader::new(reader).map_err(|e| CaptureError::BadHeader(e.to_string()))?;
    // A pcapng file can mix interfaces, each with its own link type.
    let mut links: Vec<Option<LinkLayer>> = Vec::new();

    while let Some(block) = reader.next_block() {
        match block {
            Ok((Block::SectionHeader(_), _)) => links.clear(),
            Ok((Block::InterfaceDescription(i), _)) => links.push(link_layer(i.linktype)),
            Ok((Block::EnhancedPacket(p), _)) => {
                let link = links.get(p.interface_id as usize).copied().flatten();
                frame(link, &p.data, p.original_len, p.timestamp, summary, handle);
            }
            // The obsolete predecessor of the enhanced block, still found in old files.
            Ok((Block::Packet(p), _)) => {
                let link = links.get(usize::from(p.interface_id)).copied().flatten();
                frame(link, &p.data, p.original_len, p.timestamp, summary, handle);
            }
            Ok((Block::SimplePacket(_), _)) => {
                summary.frames += 1;
                summary.no_timestamp += 1;
            }
            Ok(_) => {}
            Err(e) => {
                summary.stopped_early = Some(e.to_string());
                break;
            }
        }
    }
    Ok(())
}

fn frame(
    link: Option<LinkLayer>,
    data: &[u8],
    original_len: u32,
    time: Duration,
    summary: &mut Summary,
    handle: &mut impl FnMut(&Datagram),
) {
    summary.frames += 1;
    let Some(link) = link else {
        summary.unsupported_link += 1;
        return;
    };
    if data.len() < original_len as usize {
        summary.cut_short += 1;
        return;
    }
    if let Some(datagram) = parse_udp(link, data, time) {
        summary.datagrams += 1;
        handle(&datagram);
    }
}

fn link_layer(link: DataLink) -> Option<LinkLayer> {
    match link {
        DataLink::ETHERNET => Some(LinkLayer::Ethernet),
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => Some(LinkLayer::RawIp),
        DataLink::NULL | DataLink::LOOP => Some(LinkLayer::Loopback),
        DataLink::LINUX_SLL => Some(LinkLayer::LinuxSll),
        DataLink::LINUX_SLL2 => Some(LinkLayer::LinuxSll2),
        _ => None,
    }
}
