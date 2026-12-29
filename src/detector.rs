//! Tracks many flows at once and reports on them.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde::Serialize;

use crate::flow::{Flow, FlowKey};
use crate::message::classify;
use crate::packet::Datagram;
use crate::verdict::{Assessment, Verdict, assess, verdict};

/// Limits that keep memory bounded on a busy or hostile network.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_flows: usize,
    /// Forget a flow after this much silence.
    pub idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: 100_000,
            idle_timeout: Duration::from_secs(300),
        }
    }
}

/// The result for one flow, ready to print or serialise.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub a: SocketAddr,
    pub b: SocketAddr,
    #[serde(flatten)]
    pub assessment: Assessment,
    pub packets: u64,
    pub bytes: u64,
    /// Seconds since the Unix epoch.
    pub first_seen: f64,
    pub duration_secs: f64,
}

impl Report {
    fn new(key: &FlowKey, flow: &Flow) -> Self {
        Self {
            a: key.a,
            b: key.b,
            assessment: assess(&flow.facts),
            packets: flow.facts.packets,
            bytes: flow.facts.bytes,
            first_seen: flow.first_seen.as_secs_f64(),
            duration_secs: flow.last_seen.saturating_sub(flow.first_seen).as_secs_f64(),
        }
    }
}

struct Tracked {
    flow: Flow,
    /// The highest verdict already announced for this flow.
    announced: Verdict,
}

#[derive(Default)]
pub struct Detector {
    limits: Limits,
    flows: HashMap<FlowKey, Tracked>,
    finished: Vec<Report>,
    last_sweep: Duration,
}

impl Detector {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// Feed in one datagram. Returns a report when it pushes a flow to a higher
    /// verdict than before, which is what live mode prints as an alert.
    pub fn process(&mut self, datagram: &Datagram) -> Option<Report> {
        self.sweep(datagram.time);

        let message = classify(datagram.payload);
        let (key, from) = FlowKey::new(datagram.src, datagram.dst);

        // Only start tracking once something looks like WireGuard. Ordinary
        // traffic then costs one failed lookup and no memory.
        if message.is_none() && !self.flows.contains_key(&key) {
            return None;
        }
        if self.flows.len() >= self.limits.max_flows && !self.flows.contains_key(&key) {
            self.evict_oldest();
        }

        let tracked = self.flows.entry(key).or_insert_with(|| Tracked {
            flow: Flow::new(datagram.time),
            announced: Verdict::Unlikely,
        });
        tracked.flow.record(from, datagram, message);

        let verdict = verdict(&tracked.flow.facts);
        if verdict > tracked.announced {
            tracked.announced = verdict;
            return Some(Report::new(&key, &tracked.flow));
        }
        None
    }

    /// Flows that timed out since the last call.
    pub fn take_finished(&mut self) -> Vec<Report> {
        std::mem::take(&mut self.finished)
    }

    /// Report on every flow, strongest first.
    pub fn finish(mut self) -> Vec<Report> {
        let mut reports = self.take_finished();
        reports.extend(self.flows.iter().map(|(key, t)| Report::new(key, &t.flow)));
        reports.sort_by(|x, y| {
            (y.assessment.score.cmp(&x.assessment.score))
                .then(x.first_seen.total_cmp(&y.first_seen))
                .then((x.a, x.b).cmp(&(y.a, y.b)))
        });
        reports
    }

    /// Drop idle flows, checking at most every 30 seconds of capture time.
    fn sweep(&mut self, now: Duration) {
        if now.saturating_sub(self.last_sweep) < Duration::from_secs(30) {
            return;
        }
        self.last_sweep = now;
        let timeout = self.limits.idle_timeout;
        self.retire(|flow| now.saturating_sub(flow.last_seen) > timeout);
    }

    /// Make room by dropping the tenth of flows that have been quiet longest.
    fn evict_oldest(&mut self) {
        let mut times: Vec<_> = self.flows.values().map(|t| t.flow.last_seen).collect();
        if times.is_empty() {
            return;
        }
        let nth = times.len() / 10;
        let (_, &mut cutoff, _) = times.select_nth_unstable(nth);
        self.retire(|flow| flow.last_seen <= cutoff);
    }

    /// Remove matching flows, keeping reports on the ones worth mentioning.
    fn retire(&mut self, done: impl Fn(&Flow) -> bool) {
        let finished = &mut self.finished;
        self.flows.retain(|key, tracked| {
            let remove = done(&tracked.flow);
            if remove && tracked.announced > Verdict::Unlikely {
                finished.push(Report::new(key, &tracked.flow));
            }
            !remove
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "10.0.0.1:50000";
    const SERVER: &str = "10.0.0.2:443";

    fn initiation(sender: u32) -> Vec<u8> {
        let mut p = vec![0; 148];
        p[0] = 1;
        p[4..8].copy_from_slice(&sender.to_le_bytes());
        p
    }

    fn response(sender: u32, receiver: u32) -> Vec<u8> {
        let mut p = vec![0; 92];
        p[0] = 2;
        p[4..8].copy_from_slice(&sender.to_le_bytes());
        p[8..12].copy_from_slice(&receiver.to_le_bytes());
        p
    }

    fn data(receiver: u32, counter: u64, len: usize) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 4;
        p[4..8].copy_from_slice(&receiver.to_le_bytes());
        p[8..16].copy_from_slice(&counter.to_le_bytes());
        p
    }

    fn send(d: &mut Detector, secs: f64, src: &str, dst: &str, payload: &[u8]) -> Option<Verdict> {
        d.process(&Datagram {
            time: Duration::from_secs_f64(secs),
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            payload,
        })
        .map(|r| r.assessment.verdict)
    }

    #[test]
    fn handshake_is_confirmed_as_soon_as_the_response_arrives() {
        let mut d = Detector::default();
        let first = send(&mut d, 0.0, CLIENT, SERVER, &initiation(111));
        assert_eq!(first, Some(Verdict::Suspicious));
        let second = send(&mut d, 0.1, SERVER, CLIENT, &response(222, 111));
        assert_eq!(second, Some(Verdict::Confirmed));
    }

    #[test]
    fn response_must_echo_the_right_index_from_the_other_side() {
        for (src, dst, receiver, time) in [
            (SERVER, CLIENT, 999, 0.1),  // wrong index
            (CLIENT, SERVER, 111, 0.1),  // same side answering itself
            (SERVER, CLIENT, 111, 60.0), // far too late
        ] {
            let mut d = Detector::default();
            send(&mut d, 0.0, CLIENT, SERVER, &initiation(111));
            send(&mut d, time, src, dst, &response(222, receiver));
            assert!(d.finish()[0].assessment.verdict < Verdict::Confirmed);
        }
    }

    #[test]
    fn all_zero_indices_are_not_proof() {
        let mut d = Detector::default();
        send(&mut d, 0.0, CLIENT, SERVER, &initiation(0));
        send(&mut d, 0.1, SERVER, CLIENT, &response(0, 0));
        for i in 0..20 {
            send(&mut d, 0.2, CLIENT, SERVER, &data(0, i, 64));
        }
        assert!(d.finish()[0].assessment.verdict < Verdict::Confirmed);
    }

    #[test]
    fn missing_initiation_is_still_confirmed_by_the_data() {
        let mut d = Detector::default();
        send(&mut d, 0.0, SERVER, CLIENT, &response(222, 111));
        let v = send(&mut d, 0.1, CLIENT, SERVER, &data(222, 0, 64));
        assert_eq!(v, Some(Verdict::Confirmed));
    }

    #[test]
    fn one_side_repeating_its_own_claim_is_not_proof() {
        let mut d = Detector::default();
        send(&mut d, 0.0, SERVER, CLIENT, &response(222, 111));
        for i in 0..20 {
            send(&mut d, 0.1, SERVER, CLIENT, &data(111, i, 64));
        }
        assert!(d.finish()[0].assessment.verdict < Verdict::Confirmed);
    }

    #[test]
    fn blocked_tunnel_retrying_is_likely_not_confirmed() {
        let mut d = Detector::default();
        for i in 0..5u32 {
            send(
                &mut d,
                f64::from(i) * 5.2,
                CLIENT,
                SERVER,
                &initiation(100 + i),
            );
        }
        assert_eq!(d.finish()[0].assessment.verdict, Verdict::Likely);
    }

    #[test]
    fn repeating_one_identical_packet_does_not_add_up() {
        let mut d = Detector::default();
        for i in 0..50 {
            send(&mut d, f64::from(i), CLIENT, SERVER, &initiation(5));
        }
        assert_eq!(d.finish()[0].assessment.verdict, Verdict::Suspicious);
    }

    #[test]
    fn random_counters_are_rejected() {
        let mut d = Detector::default();
        for i in 1..200u64 {
            let counter = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            send(&mut d, i as f64, CLIENT, SERVER, &data(7, counter, 100));
        }
        assert_eq!(d.finish()[0].assessment.verdict, Verdict::Unlikely);
    }

    #[test]
    fn ordinary_traffic_is_never_stored() {
        let mut d = Detector::default();
        for port in 1000..2000 {
            let src = format!("10.0.0.1:{port}");
            send(
                &mut d,
                0.0,
                &src,
                SERVER,
                b"just some other protocol, honest",
            );
        }
        assert!(d.flows.is_empty());
    }

    #[test]
    fn flow_table_stays_within_its_limit() {
        let mut d = Detector::new(Limits {
            max_flows: 50,
            ..Limits::default()
        });
        for port in 1000..3000u32 {
            let src = format!("10.0.0.1:{port}");
            send(
                &mut d,
                f64::from(port) / 100.0,
                &src,
                SERVER,
                &data(1, 0, 32),
            );
            assert!(d.flows.len() <= 50);
        }
    }

    #[test]
    fn idle_flows_are_retired_with_a_report() {
        let mut d = Detector::default();
        send(&mut d, 0.0, CLIENT, SERVER, &initiation(111));
        send(&mut d, 0.1, SERVER, CLIENT, &response(222, 111));
        send(&mut d, 1000.0, "10.0.0.9:1", "10.0.0.8:2", b"tick");
        assert!(d.flows.is_empty());
        let finished = d.take_finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].assessment.verdict, Verdict::Confirmed);
    }
}
