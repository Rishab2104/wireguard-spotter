//! Runs the whole pipeline, from file to verdict, on real WireGuard traffic.
//!
//! `boringtun-443.pcap` holds 320 seconds between two `boringtun` endpoints,
//! recorded with `tools/trafficgen`. Other situations are made from it by
//! leaving packets out, as a badly placed or badly timed capture would.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wgspot::capture::{self, CaptureError, Summary};
use wgspot::detector::{Detector, Report};
use wgspot::message::{WgMessage, classify};
use wgspot::packet::Datagram;
use wgspot::verdict::Verdict;

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// Analyse the tunnel using only the packets that `keep` accepts. Its first
/// argument is the time since the capture started.
fn tunnel(keep: impl Fn(Duration, &Datagram) -> bool) -> Vec<Report> {
    let mut detector = Detector::default();
    let mut start = None;
    capture::read_file(&data("boringtun-443.pcap"), |d| {
        let start = *start.get_or_insert(d.time);
        if keep(d.time - start, d) {
            detector.process(d);
        }
    })
    .unwrap();
    detector.finish()
}

fn only(reports: &[Report]) -> &Report {
    assert_eq!(reports.len(), 1, "{reports:#?}");
    &reports[0]
}

fn has_reason(report: &Report, text: &str) -> bool {
    let mut evidence = report.assessment.evidence.iter();
    evidence.any(|e| e.reason.contains(text))
}

fn is_transport(d: &Datagram) -> bool {
    matches!(classify(d.payload), Some(WgMessage::Transport { .. }))
}

fn is_initiation(d: &Datagram) -> bool {
    matches!(classify(d.payload), Some(WgMessage::Initiation { .. }))
}

const SERVER_PORT: u16 = 443;

#[test]
fn full_tunnel_is_confirmed_with_rekeys_and_keepalives() {
    let reports = tunnel(|_, _| true);
    let r = only(&reports);
    assert_eq!(r.assessment.verdict, Verdict::Confirmed);
    assert!(r.duration_secs > 300.0);
    assert!(has_reason(r, "echoed the initiator's index"), "{r:#?}");
    assert!(has_reason(r, "2 minutes after"), "{r:#?}");
    assert!(has_reason(r, "spaced 25s apart"), "{r:#?}");
}

#[test]
fn every_real_packet_is_recognised() {
    let mut count = 0;
    let summary = capture::read_file(&data("boringtun-443.pcap"), |d| {
        assert!(classify(d.payload).is_some());
        count += 1;
    })
    .unwrap();
    let expected = Summary {
        frames: count,
        datagrams: count,
        ..Summary::default()
    };
    assert_eq!(summary, expected);
}

#[test]
fn joining_mid_session_is_likely_until_the_next_rekey() {
    let late = Duration::from_secs(10);
    let before_rekey = Duration::from_secs(110);
    let reports = tunnel(|t, _| t > late && t < before_rekey);
    let r = only(&reports);
    assert_eq!(r.assessment.verdict, Verdict::Likely);
    assert!(has_reason(r, "steadily rising counters"), "{r:#?}");

    let reports = tunnel(|t, _| t > late);
    assert_eq!(only(&reports).assessment.verdict, Verdict::Confirmed);
}

#[test]
fn one_direction_alone_is_never_confirmed() {
    let from_server = |s: SocketAddr| s.port() == SERVER_PORT;
    for server in [true, false] {
        let reports = tunnel(|_, d| from_server(d.src) == server);
        let verdict = only(&reports).assessment.verdict;
        assert_eq!(verdict, Verdict::Likely, "server side: {server}");
    }
}

#[test]
fn blocked_replies_leave_unanswered_handshakes() {
    let reports = tunnel(|_, d| is_initiation(d));
    let verdict = only(&reports).assessment.verdict;
    assert!(verdict >= Verdict::Suspicious && verdict < Verdict::Confirmed);
}

#[test]
fn data_without_any_handshake_is_never_confirmed() {
    let reports = tunnel(|_, d| is_transport(d));
    assert_eq!(only(&reports).assessment.verdict, Verdict::Likely);
}

#[test]
fn damaged_files_never_crash() {
    let bytes = std::fs::read(data("boringtun-443.pcap")).unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("damaged.pcap");
    for len in (0..400).chain([5_000, 50_001]) {
        std::fs::write(&path, &bytes[..len]).unwrap();
        // The answer may be an error or a partial read, but never a panic.
        match capture::read_file(&path, |_| {}) {
            Ok(summary) => assert!(len >= 24 && summary.frames < 100),
            Err(CaptureError::Io(e)) => panic!("{e}"),
            Err(_) => assert!(len < 24, "header was complete at {len} bytes"),
        }
    }
}

/// One simple block and one obsolete packet block, as written by old tools.
#[test]
fn unusual_pcapng_blocks_are_counted() {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let len = (body.len() as u32 + 12).to_le_bytes();
        [&kind.to_le_bytes(), &len, body, &len].concat()
    }
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .udp(1, 2)
        .write(&mut packet, &[7; 4])
        .unwrap();
    let len = (packet.len() as u32).to_le_bytes();

    let section = [&0x1A2B_3C4Du32.to_le_bytes()[..], &[1, 0, 0, 0], &[0xFF; 8]].concat();
    let interface = [&101u16.to_le_bytes()[..], &[0; 2], &0xFFFFu32.to_le_bytes()].concat();
    let simple = [&len[..], &packet].concat();
    let obsolete = [&[0; 12][..], &len, &len, &packet].concat();
    let file = [
        block(0x0A0D_0D0A, &section),
        block(1, &interface),
        block(3, &simple),
        block(2, &obsolete),
    ]
    .concat();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("blocks.pcapng");
    std::fs::write(&path, file).unwrap();

    let summary = capture::read_file(&path, |d| assert_eq!(d.payload, [7; 4])).unwrap();
    let expected = Summary {
        frames: 2,
        datagrams: 1,
        no_timestamp: 1,
        ..Summary::default()
    };
    assert_eq!(summary, expected);
}

/// Needs Wireshark's captures, see the README. They are not in this repository.
#[test]
#[ignore = "needs captures/wireshark"]
fn wireshark_captures_give_no_false_positives() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("captures/wireshark");
    let (mut others, mut wireguard) = (0, 0);
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let mut detector = Detector::default();
        if capture::read_file(&path, |d| drop(detector.process(d))).is_err() {
            continue;
        }
        let best = detector.finish().first().map(|r| r.assessment.verdict);
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("wireguard") {
            wireguard += 1;
            assert_eq!(best, Some(Verdict::Confirmed), "{name}");
        } else {
            others += 1;
            assert!(
                best.is_none_or(|v| v == Verdict::Unlikely),
                "{name}: {best:?}"
            );
        }
    }
    assert!(wireguard >= 5 && others > 1000, "captures are missing");
}
