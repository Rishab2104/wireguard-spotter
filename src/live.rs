//! Watching a network interface.
//!
//! One thread reads packets from libpcap and sends them down a channel; the
//! caller's thread does the detection. The channel is bounded, so if detection
//! ever falls behind we drop packets and count them instead of using ever more
//! memory.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TrySendError, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pcap::{Capture, Device, Linktype};

use crate::packet::{Datagram, LinkLayer, parse_udp};

#[derive(Debug, thiserror::Error)]
pub enum LiveError {
    #[error("{0}")]
    Pcap(#[from] pcap::Error),
    #[error("no interface called {0:?}; run `wgspot interfaces` to list them")]
    NoSuchInterface(String),
    #[error("interface uses link type {0}, which wgspot cannot read")]
    UnsupportedLink(String),
}

/// A datagram that owns its payload, so it can move between threads.
pub struct OwnedDatagram {
    time: Duration,
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
}

impl OwnedDatagram {
    pub fn borrow(&self) -> Datagram<'_> {
        Datagram {
            time: self.time,
            src: self.src,
            dst: self.dst,
            payload: &self.payload,
        }
    }
}

pub fn interfaces() -> Result<Vec<Device>, LiveError> {
    Ok(Device::list()?)
}

pub struct LiveCapture {
    pub packets: Receiver<OwnedDatagram>,
    pub dropped: Arc<AtomicU64>,
    pub thread: JoinHandle<Result<(), pcap::Error>>,
}

/// Start capturing UDP. Stops when `stop` is set or the receiver is dropped.
pub fn start(interface: &str, stop: Arc<AtomicBool>) -> Result<LiveCapture, LiveError> {
    let device = interfaces()?
        .into_iter()
        .find(|d| d.name == interface)
        .ok_or_else(|| LiveError::NoSuchInterface(interface.to_string()))?;

    let mut capture = Capture::from_device(device)?
        .promisc(true)
        .snaplen(65_535)
        // Hand packets over at least this often, so `stop` is noticed.
        .timeout(200)
        .open()?;
    // libpcap discards everything else before it reaches us.
    capture.filter("udp", true)?;

    let link = match capture.get_datalink() {
        Linktype::ETHERNET => LinkLayer::Ethernet,
        Linktype::NULL | Linktype::LOOP => LinkLayer::Loopback,
        Linktype::LINUX_SLL => LinkLayer::LinuxSll,
        Linktype::LINUX_SLL2 => LinkLayer::LinuxSll2,
        // Raw IP has a different number depending on the operating system.
        Linktype(12 | 14 | 101) | Linktype::IPV4 | Linktype::IPV6 => LinkLayer::RawIp,
        other => return Err(LiveError::UnsupportedLink(format!("{other:?}"))),
    };

    let (sender, packets) = sync_channel(10_000);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_in_thread = Arc::clone(&dropped);

    let thread = thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let packet = match capture.next_packet() {
                Ok(packet) => packet,
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(e) => return Err(e),
            };
            if packet.header.caplen < packet.header.len {
                continue;
            }
            let ts = packet.header.ts;
            let time =
                Duration::from_secs(ts.tv_sec as u64) + Duration::from_micros(ts.tv_usec as u64);
            let Some(d) = parse_udp(link, packet.data, time) else {
                continue;
            };
            let owned = OwnedDatagram {
                time: d.time,
                src: d.src,
                dst: d.dst,
                payload: d.payload.to_vec(),
            };
            match sender.try_send(owned) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    dropped_in_thread.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
        Ok(())
    });

    Ok(LiveCapture {
        packets,
        dropped,
        thread,
    })
}
