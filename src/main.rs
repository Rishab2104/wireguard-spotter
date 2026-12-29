use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use wgspot::capture::{self, Summary};
use wgspot::detector::{Detector, Report};
use wgspot::verdict::Verdict;

/// Spot WireGuard tunnels on any UDP port.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyse a pcap or pcapng file
    Read {
        file: PathBuf,
        /// Print JSON, one flow per line
        #[arg(long)]
        json: bool,
        /// Leave out flows below this verdict
        #[arg(long, value_enum, default_value = "suspicious")]
        min: Verdict,
    },
    /// Watch a network interface (needs admin rights)
    #[cfg(feature = "live")]
    Live {
        /// Interface name, as shown by `wgspot interfaces`
        interface: String,
        /// Print JSON, one alert per line
        #[arg(long)]
        json: bool,
        /// Leave out flows below this verdict
        #[arg(long, value_enum, default_value = "suspicious")]
        min: Verdict,
        /// Stop after this many seconds instead of waiting for Ctrl-C
        #[arg(long)]
        seconds: Option<u64>,
    },
    /// List network interfaces
    #[cfg(feature = "live")]
    Interfaces,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Read { file, json, min } => read(&file, json, min),
        #[cfg(feature = "live")]
        Command::Live {
            interface,
            json,
            min,
            seconds,
        } => live(&interface, json, min, seconds),
        #[cfg(feature = "live")]
        Command::Interfaces => interfaces(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read(file: &Path, json: bool, min: Verdict) -> Result<(), Box<dyn Error>> {
    let mut detector = Detector::default();
    let summary = capture::read_file(file, |datagram| {
        detector.process(datagram);
    })?;

    let reports: Vec<Report> = detector
        .finish()
        .into_iter()
        .filter(|r| r.assessment.verdict >= min)
        .collect();
    for report in &reports {
        print_report(report, json)?;
    }
    if !json {
        if reports.is_empty() {
            println!("No WireGuard found.");
        }
        println!(
            "\n{} frames read, {} UDP datagrams, {} flow(s) reported",
            summary.frames,
            summary.datagrams,
            reports.len()
        );
    }
    warn_about(&summary);
    Ok(())
}

/// Warnings go to stderr so they never end up in piped JSON.
fn warn_about(summary: &Summary) {
    if summary.cut_short > 0 {
        eprintln!(
            "warning: skipped {} frames that were cut short; capture with full packets (tcpdump -s 0)",
            summary.cut_short
        );
    }
    if summary.unsupported_link > 0 {
        eprintln!(
            "warning: skipped {} frames from an unsupported interface type",
            summary.unsupported_link
        );
    }
    if summary.no_timestamp > 0 {
        eprintln!(
            "warning: skipped {} frames saved without a capture time",
            summary.no_timestamp
        );
    }
    if let Some(problem) = &summary.stopped_early {
        eprintln!("warning: stopped early, the file is damaged: {problem}");
    }
}

fn print_report(report: &Report, json: bool) -> Result<(), serde_json::Error> {
    if json {
        println!("{}", serde_json::to_string(report)?);
        return Ok(());
    }
    println!(
        "{:<10} {:>3}/100  {} <-> {}  ({} packets, {} bytes, {:.1}s)",
        report.assessment.verdict,
        report.assessment.score,
        report.a,
        report.b,
        report.packets,
        report.bytes,
        report.duration_secs,
    );
    for e in &report.assessment.evidence {
        println!("    {:+4}  {}", e.points, e.reason);
    }
    Ok(())
}

#[cfg(feature = "live")]
fn live(
    interface: &str,
    json: bool,
    min: Verdict,
    seconds: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let stop = Arc::new(AtomicBool::new(false));
    let on_ctrl_c = Arc::clone(&stop);
    ctrlc::set_handler(move || on_ctrl_c.store(true, Ordering::Relaxed))?;

    let capture = wgspot::live::start(interface, Arc::clone(&stop))?;
    eprintln!("watching {interface}, press Ctrl-C to stop");

    let deadline = seconds.map(|s| Instant::now() + Duration::from_secs(s));
    let mut detector = Detector::default();
    // The loop ends when the capture thread does, which closes the channel.
    loop {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            stop.store(true, Ordering::Relaxed);
        }
        use std::sync::mpsc::RecvTimeoutError;
        let packet = match capture.packets.recv_timeout(Duration::from_millis(200)) {
            Ok(packet) => packet,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if let Some(report) = detector.process(&packet.borrow())
            && report.assessment.verdict >= min
        {
            print_report(&report, json)?;
        }
        // Already announced as they were found, so just free the memory.
        detector.take_finished();
    }

    let dropped = capture.dropped.load(Ordering::Relaxed);
    if dropped > 0 {
        eprintln!("warning: {dropped} packets dropped because detection fell behind");
    }
    match capture.thread.join() {
        Ok(result) => Ok(result?),
        Err(_) => Err("the capture thread crashed".into()),
    }
}

#[cfg(feature = "live")]
fn interfaces() -> Result<(), Box<dyn Error>> {
    for device in wgspot::live::interfaces()? {
        println!("{}  {}", device.name, device.desc.unwrap_or_default());
    }
    Ok(())
}
