//! Generates genuine WireGuard traffic on loopback so wgspot can be tested
//! against real handshakes without root, a kernel module or a second machine.
//!
//! The protocol is implemented by Cloudflare's `boringtun`; this file only
//! moves packets between two UDP sockets and feeds the tunnels some data.
//!
//! Usage:  trafficgen <server-port> <seconds> [file.pcap]
//!
//! With a file name, the packets are also saved as a capture. Without one,
//! capture them yourself:  tcpdump -i lo -w sample.pcap udp

mod record;

use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

use record::{Recorder, Wire};

/// A minimal IPv4 packet: valid header fields, filler payload.
fn inner_packet(len: usize, src: u8, dst: u8) -> Vec<u8> {
    let mut p = vec![0xAB; len];
    p[..20].fill(0);
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 9, 0, src]);
    p[16..20].copy_from_slice(&[10, 9, 0, dst]);
    p
}

/// Send whatever boringtun wants on the wire. Returns true if it had something.
fn flush(result: TunnResult, wire: &Wire) -> bool {
    match result {
        TunnResult::WriteToNetwork(packet) => {
            wire.send(packet);
            true
        }
        _ => false,
    }
}

/// Drive one end of a tunnel until `stop`. The client sends bursts and the
/// server echoes every data packet back.
fn run(mut tunnel: Tunn, wire: Wire, client: bool, stop: Arc<AtomicBool>) {
    wire.socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let mut out = [0u8; 2048];
    let mut next_burst = Instant::now();
    let mut burst = 0usize;
    let mut echoed = 0usize;

    while !stop.load(Ordering::Relaxed) {
        flush(tunnel.update_timers(&mut out), &wire);

        // A burst every 45s leaves idle gaps where persistent keepalives show.
        if client && Instant::now() >= next_burst {
            next_burst += Duration::from_secs(45);
            for i in 0..12 {
                let len = [84, 1420, 1420, 333, 60, 700][(i + burst) % 6];
                flush(
                    tunnel.encapsulate(&inner_packet(len, 2, 1), &mut out),
                    &wire,
                );
                thread::sleep(Duration::from_millis(15));
            }
            burst += 1;
        }

        let Ok(n) = wire.socket.recv(&mut buf) else {
            continue;
        };
        let mut reply = None;
        match tunnel.decapsulate(None, &buf[..n], &mut out) {
            TunnResult::WriteToNetwork(packet) => {
                wire.send(packet);
                // boringtun wants to be called with empty input until it is done.
                while flush(tunnel.decapsulate(None, &[], &mut out), &wire) {}
            }
            TunnResult::WriteToTunnelV4(data, _) => {
                echoed += 1;
                if !client {
                    reply = Some(inner_packet(data.len(), 1, 2));
                }
            }
            _ => {}
        }
        if let Some(packet) = reply {
            flush(tunnel.encapsulate(&packet, &mut out), &wire);
        }
    }
    let role = if client { "client" } else { "server" };
    println!("{role}: received {echoed} data packets");
}

fn v4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => unreachable!("both sockets are bound to 127.0.0.1"),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(443);
    let seconds: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(290);
    let recorder = args
        .next()
        .map(|path| Arc::new(Recorder::create(Path::new(&path)).expect("create capture file")));

    let server_key = StaticSecret::random_from_rng(rand_core::OsRng);
    let client_key = StaticSecret::random_from_rng(rand_core::OsRng);
    let server_public = PublicKey::from(&server_key);
    let client_public = PublicKey::from(&client_key);

    let server_socket = UdpSocket::bind(("127.0.0.1", port)).expect("bind server port");
    let client_socket = UdpSocket::bind("127.0.0.1:0").expect("bind client port");
    let server_address = v4(server_socket.local_addr().unwrap());
    let client_address = v4(client_socket.local_addr().unwrap());
    server_socket.connect(client_address).unwrap();
    client_socket.connect(server_address).unwrap();
    let server_wire = Wire {
        socket: server_socket,
        local: server_address,
        peer: client_address,
        recorder: recorder.clone(),
    };
    let client_wire = Wire {
        socket: client_socket,
        local: client_address,
        peer: server_address,
        recorder,
    };

    let index = |salt: u32| std::process::id().wrapping_mul(2_654_435_761) ^ salt;
    let server = Tunn::new(server_key, client_public, None, None, index(1), None);
    let client = Tunn::new(client_key, server_public, None, Some(25), index(99), None);

    let stop = Arc::new(AtomicBool::new(false));
    let threads = [
        thread::spawn({
            let stop = stop.clone();
            move || run(server, server_wire, false, stop)
        }),
        thread::spawn({
            let stop = stop.clone();
            move || run(client, client_wire, true, stop)
        }),
    ];
    thread::sleep(Duration::from_secs(seconds));
    stop.store(true, Ordering::Relaxed);
    for t in threads {
        t.join().unwrap();
    }
}
