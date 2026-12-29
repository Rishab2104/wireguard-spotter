//! Turning facts about a flow into a verdict a person can check.
//!
//! The points are hand-picked, not learned from data. One rule matters more
//! than the numbers: a flow is only `Confirmed` if one endpoint repeated a
//! random 32-bit index that the other had just chosen. Matching shapes, sizes
//! and timing can never add up to that on their own.

use std::fmt;

use serde::Serialize;

use crate::flow::Facts;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Something had the right shape, but not enough to mean anything.
    Unlikely,
    /// Worth a look, for example handshakes that nobody answers.
    Suspicious,
    /// Behaves like WireGuard, but the capture holds no proof.
    Likely,
    /// The two sides exchanged matching session indices.
    Confirmed,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // `pad` honours widths such as {:<10}, unlike `write!`.
        f.pad(match self {
            Verdict::Unlikely => "unlikely",
            Verdict::Suspicious => "suspicious",
            Verdict::Likely => "likely",
            Verdict::Confirmed => "confirmed",
        })
    }
}

/// One reason for (or against) calling a flow WireGuard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub points: i32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Assessment {
    pub verdict: Verdict,
    /// 0 to 100.
    pub score: i32,
    pub evidence: Vec<Evidence>,
}

const CONFIRMED: i32 = 80;
const LIKELY: i32 = 50;
const SUSPICIOUS: i32 = 25;

/// Transport packets needed before their counters say anything.
const MIN_STREAM: u64 = 8;

pub fn assess(facts: &Facts) -> Assessment {
    let mut evidence = Vec::new();
    let (verdict, score) = evaluate(facts, |points, reason| {
        evidence.push(Evidence {
            points,
            reason: reason.to_string(),
        });
    });
    Assessment {
        verdict,
        score,
        evidence,
    }
}

/// The verdict alone, without building any text. Cheap enough for every packet.
pub fn verdict(facts: &Facts) -> Verdict {
    evaluate(facts, |_, _| {}).0
}

/// Work out the verdict and score, passing each reason to `explain`. Reasons
/// are only turned into text if `explain` asks for it.
fn evaluate(facts: &Facts, mut explain: impl FnMut(i32, fmt::Arguments)) -> (Verdict, i32) {
    let mut total = 0;
    let mut add = |points, reason: fmt::Arguments| {
        total += points;
        explain(points, reason);
    };

    let matched = facts.matched_handshakes + facts.matched_cookies;
    let proven = matched > 0 || facts.session_packets > 0;

    if facts.matched_handshakes > 0 {
        add(
            80,
            format_args!(
                "{} handshake(s) where the response echoed the initiator's index",
                facts.matched_handshakes
            ),
        );
    }
    if facts.matched_cookies > 0 && facts.matched_handshakes == 0 {
        add(
            80,
            format_args!(
                "{} cookie reply(ies) echoed the initiator's index",
                facts.matched_cookies
            ),
        );
    }
    if facts.session_packets > 0 {
        // On its own this is the same kind of proof as a matched handshake.
        let points = if matched > 0 { 20 } else { 80 };
        add(
            points,
            format_args!(
                "{} data packet(s) carry an index chosen in a handshake",
                facts.session_packets
            ),
        );
    }

    if !proven {
        match facts.initiations + facts.responses {
            0 => {}
            1 => add(30, format_args!("1 handshake-shaped message with no match")),
            n => add(
                50,
                format_args!("{n} handshake-shaped messages, each with a new index, none matched"),
            ),
        }

        let transport = facts.transport[0] + facts.transport[1];
        if transport >= MIN_STREAM {
            // Integer maths for "at least 90% of counters made sense".
            if facts.counter_ok * 10 >= transport * 9 {
                let both_ways = facts.transport.iter().all(|&n| n >= MIN_STREAM / 2);
                let (points, ways) = if both_ways {
                    (65, "both ways")
                } else {
                    (50, "one way")
                };
                add(
                    points,
                    format_args!("{transport} data packets, {ways}, with steadily rising counters"),
                );
            } else {
                add(
                    -30,
                    format_args!(
                        "counters jump around in {} of {transport} data-shaped packets",
                        facts.counter_bad
                    ),
                );
            }
        }

        if facts.unrecognised * 10 > facts.packets {
            add(
                -40,
                format_args!(
                    "{} of {} packets are not WireGuard-shaped",
                    facts.unrecognised, facts.packets
                ),
            );
        }
    }

    if facts.timed_keepalives > 0 {
        add(
            10,
            format_args!("{} keepalive(s) spaced 25s apart", facts.timed_keepalives),
        );
    }
    if facts.timed_rekeys > 0 {
        add(
            10,
            format_args!(
                "{} new handshake(s) about 2 minutes after the last",
                facts.timed_rekeys
            ),
        );
    }

    let ceiling = if proven { 100 } else { CONFIRMED - 1 };
    let score = total.clamp(0, ceiling);
    let verdict = match score {
        CONFIRMED.. => Verdict::Confirmed,
        LIKELY.. => Verdict::Likely,
        SUSPICIOUS.. => Verdict::Suspicious,
        _ => Verdict::Unlikely,
    };
    (verdict, score)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(from_a: u64, from_b: u64) -> Facts {
        Facts {
            packets: from_a + from_b,
            transport: [from_a, from_b],
            counter_ok: from_a + from_b,
            ..Facts::default()
        }
    }

    #[test]
    fn nothing_means_unlikely() {
        let a = assess(&Facts::default());
        assert_eq!((a.verdict, a.score), (Verdict::Unlikely, 0));
    }

    #[test]
    fn matched_handshake_is_confirmed() {
        let facts = Facts {
            packets: 2,
            initiations: 1,
            responses: 1,
            matched_handshakes: 1,
            ..Facts::default()
        };
        assert_eq!(assess(&facts).verdict, Verdict::Confirmed);
    }

    #[test]
    fn circumstantial_evidence_never_confirms() {
        let facts = Facts {
            initiations: 50,
            timed_keepalives: 50,
            timed_rekeys: 50,
            ..stream(1000, 1000)
        };
        assert_eq!(assess(&facts).verdict, Verdict::Likely);
    }

    #[test]
    fn a_few_data_packets_are_not_enough() {
        assert_eq!(assess(&stream(4, 3)).verdict, Verdict::Unlikely);
        assert_eq!(assess(&stream(4, 4)).verdict, Verdict::Likely);
    }

    #[test]
    fn points_add_up_to_the_score() {
        let facts = Facts {
            initiations: 1,
            ..Facts::default()
        };
        let a = assess(&facts);
        let sum: i32 = a.evidence.iter().map(|e| e.points).sum();
        assert_eq!((a.score, a.verdict), (sum, verdict(&facts)));
        assert_eq!(a.score, 30);
    }

    #[test]
    fn mixed_traffic_lowers_the_score() {
        let facts = Facts {
            packets: 100,
            unrecognised: 80,
            ..stream(10, 10)
        };
        assert!(assess(&facts).verdict < Verdict::Likely);
    }
}
