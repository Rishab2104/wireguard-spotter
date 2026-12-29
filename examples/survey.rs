//! Runs the detector over every file in a folder and prints totals.
//!
//! Usage:  cargo run --release --example survey -- <folder>
//!
//! Every flow with at least one WireGuard-shaped packet is listed, so each can be
//! checked by hand.

use std::collections::HashSet;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use wgspot::capture::{self, Summary};
use wgspot::detector::{Detector, Report};
use wgspot::flow::FlowKey;
use wgspot::verdict::Verdict;

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), files)?;
        } else {
            files.push(entry.path());
        }
    }
    Ok(())
}

type Outcome = Result<(Summary, usize, Vec<Report>), String>;

fn analyse(path: &Path) -> Outcome {
    let mut detector = Detector::default();
    // The detector only stores flows with a WireGuard-shaped packet, so count
    // all of them here: a false-positive rate needs that denominator.
    let mut flows = HashSet::new();
    let summary = capture::read_file(path, |d| {
        flows.insert(FlowKey::new(d.src, d.dst).0);
        detector.process(d);
    })
    .map_err(|e| e.to_string())?;
    Ok((summary, flows.len(), detector.finish()))
}

fn main() -> Result<(), Box<dyn Error>> {
    let folder = std::env::args().nth(1).ok_or("usage: survey <folder>")?;
    let mut files = Vec::new();
    collect(Path::new(&folder), &mut files)?;
    files.sort();

    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Outcome)>> = Mutex::default();
    // Half the cores, so the computer stays usable.
    let workers = thread::available_parallelism()?.get().div_ceil(2);
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                while let Some((i, path)) = {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    files.get(i).map(|p| (i, p))
                } {
                    let outcome = analyse(path);
                    results.lock().unwrap().push((i, outcome));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(i, _)| *i);

    let mut unreadable = 0;
    let mut damaged = 0;
    let mut udp_flows = 0;
    let mut with_udp = 0;
    let mut total = Summary::default();
    let mut verdicts = [0u64; 4];
    for (i, outcome) in results {
        let name = files[i].strip_prefix(&folder)?.display();
        let (summary, flows, reports) = match outcome {
            Ok(ok) => ok,
            Err(e) => {
                unreadable += 1;
                eprintln!("unreadable: {name}: {e}");
                continue;
            }
        };
        udp_flows += flows;
        with_udp += usize::from(flows > 0);
        total.frames += summary.frames;
        total.datagrams += summary.datagrams;
        total.cut_short += summary.cut_short;
        total.no_timestamp += summary.no_timestamp;
        total.unsupported_link += summary.unsupported_link;
        damaged += u64::from(summary.stopped_early.is_some());
        for r in reports {
            verdicts[r.assessment.verdict as usize] += 1;
            println!(
                "{name}\t{}\t{}\t{} <-> {}\t{} packets",
                r.assessment.verdict, r.assessment.score, r.a, r.b, r.packets
            );
            for e in &r.assessment.evidence {
                println!("    {:+4}  {}", e.points, e.reason);
            }
        }
    }

    println!(
        "\n{} files, {unreadable} unreadable, {damaged} damaged part-way",
        files.len()
    );
    println!(
        "{} frames, {} UDP datagrams analysed, {} cut short, {} on unsupported links, {} without a time",
        total.frames, total.datagrams, total.cut_short, total.unsupported_link, total.no_timestamp
    );
    println!("{udp_flows} UDP flows, in {with_udp} files");
    println!(
        "flows: {} confirmed, {} likely, {} suspicious, {} unlikely",
        verdicts[Verdict::Confirmed as usize],
        verdicts[Verdict::Likely as usize],
        verdicts[Verdict::Suspicious as usize],
        verdicts[Verdict::Unlikely as usize]
    );
    Ok(())
}
