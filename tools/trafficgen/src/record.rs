//! Saves the generator's packets as a pcap file, so no capture driver is needed.
//!
//! The UDP payloads are exactly what boringtun produced. The IP and UDP headers
//! are rebuilt here, because an ordinary socket never sees them.

use std::fs::File;
use std::io::{self, Write};
use std::net::{SocketAddrV4, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Frames start directly at the IP header.
const LINKTYPE_RAW: u32 = 101;

pub struct Recorder(Mutex<File>);

impl Recorder {
    pub fn create(path: &Path) -> io::Result<Self> {
        let mut header = Vec::new();
        header.extend(0xA1B2_C3D4u32.to_le_bytes());
        header.extend(2u16.to_le_bytes());
        header.extend(4u16.to_le_bytes());
        header.extend([0; 8]); // time zone and accuracy, always zero
        header.extend(65_535u32.to_le_bytes());
        header.extend(LINKTYPE_RAW.to_le_bytes());
        let mut file = File::create(path)?;
        file.write_all(&header)?;
        Ok(Self(Mutex::new(file)))
    }

    fn write(&self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> io::Result<()> {
        // Lock before reading the clock, so timestamps never go backwards.
        let mut file = self.0.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let total = (28 + payload.len()) as u32;

        let mut p = Vec::with_capacity(16 + total as usize);
        p.extend((now.as_secs() as u32).to_le_bytes());
        p.extend(now.subsec_micros().to_le_bytes());
        p.extend(total.to_le_bytes());
        p.extend(total.to_le_bytes());

        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src.ip().octets());
        ip[16..20].copy_from_slice(&dst.ip().octets());
        let sum: u32 = ip
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
            .sum();
        let folded = (sum & 0xFFFF) + (sum >> 16);
        ip[10..12].copy_from_slice(&(!(folded as u16)).to_be_bytes());
        p.extend(ip);

        p.extend(src.port().to_be_bytes());
        p.extend(dst.port().to_be_bytes());
        p.extend((8 + payload.len() as u16).to_be_bytes());
        p.extend([0; 2]); // zero means "no checksum" for UDP over IPv4
        p.extend(payload);
        file.write_all(&p)
    }
}

/// A connected UDP socket that can also record what it sends.
pub struct Wire {
    pub socket: UdpSocket,
    pub local: SocketAddrV4,
    pub peer: SocketAddrV4,
    pub recorder: Option<Arc<Recorder>>,
}

impl Wire {
    pub fn send(&self, packet: &[u8]) {
        if let Some(recorder) = &self.recorder {
            recorder
                .write(self.local, self.peer, packet)
                .expect("write capture");
        }
        let _ = self.socket.send(packet);
    }
}
