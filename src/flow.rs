//! What we remember about one pair of endpoints.
//!
//! A `Flow` only records facts. Deciding what they mean is the job of
//! [`crate::verdict`]. Everything here is a counter or a short fixed-size list,
//! so a flow uses the same memory after ten packets or ten million.

use std::net::SocketAddr;
use std::time::Duration;

use crate::message::{KEEPALIVE_LEN, WgMessage};
use crate::packet::Datagram;

/// A response normally arrives within one round trip. WireGuard itself gives up
/// and sends a new initiation after about 5 seconds.
const RESPONSE_WINDOW: Duration = Duration::from_secs(10);
/// How many recent indices to remember per endpoint. Two sessions overlap
/// during a rekey, and retries can add a few more.
const REMEMBERED: usize = 4;
/// Counters go up by one per packet. Allow for loss and mild reordering.
const MAX_COUNTER_GAP: u64 = 4096;

/// Two endpoints in a fixed order, so both directions share one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub a: SocketAddr,
    pub b: SocketAddr,
}

/// Which endpoint sent a packet. Used to index `[Side; 2]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    A = 0,
    B = 1,
}

impl Sender {
    fn other(self) -> Self {
        match self {
            Sender::A => Sender::B,
            Sender::B => Sender::A,
        }
    }
}

impl FlowKey {
    pub fn new(src: SocketAddr, dst: SocketAddr) -> (Self, Sender) {
        if src <= dst {
            (Self { a: src, b: dst }, Sender::A)
        } else {
            (Self { a: dst, b: src }, Sender::B)
        }
    }
}

/// A list that forgets its oldest entry when full.
#[derive(Debug, Default)]
struct Recent<T> {
    items: Vec<T>,
}

impl<T> Recent<T> {
    fn push(&mut self, item: T) {
        if self.items.len() == REMEMBERED {
            self.items.remove(0);
        }
        self.items.push(item);
    }
}

/// State for one endpoint.
#[derive(Debug, Default)]
struct Side {
    /// Initiations this side sent that have not been answered yet.
    pending: Recent<(u32, Duration)>,
    /// Session indices this side chose. The peer must put one of these in
    /// every packet it sends back.
    own_indices: Recent<u32>,
    /// Receiver index and highest counter of the last transport packet sent.
    stream: Option<(u32, u64)>,
    last_keepalive: Option<Duration>,
    transport: u64,
}

/// Facts gathered about a flow, read by [`crate::verdict::assess`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Facts {
    pub packets: u64,
    pub bytes: u64,
    /// Handshake messages with a new sender index.
    pub initiations: u64,
    pub responses: u64,
    /// Responses that echoed the index of an initiation going the other way.
    pub matched_handshakes: u64,
    /// Cookie replies that did the same.
    pub matched_cookies: u64,
    /// Transport packets carrying an index chosen in a handshake we saw.
    pub session_packets: u64,
    /// Transport packets in each direction (from A, from B).
    pub transport: [u64; 2],
    /// Transport packets whose counter followed on from the previous one.
    pub counter_ok: u64,
    /// Transport packets whose counter jumped somewhere implausible.
    pub counter_bad: u64,
    pub keepalives: u64,
    /// Keepalives about 25 seconds after the previous one, the usual setting.
    pub timed_keepalives: u64,
    /// Matched handshakes about two minutes after the previous one.
    pub timed_rekeys: u64,
    /// Packets that are not shaped like WireGuard at all.
    pub unrecognised: u64,
}

#[derive(Debug)]
pub struct Flow {
    pub first_seen: Duration,
    pub last_seen: Duration,
    pub facts: Facts,
    sides: [Side; 2],
    last_handshake: Option<Duration>,
}

impl Flow {
    pub fn new(now: Duration) -> Self {
        Self {
            first_seen: now,
            last_seen: now,
            facts: Facts::default(),
            sides: Default::default(),
            last_handshake: None,
        }
    }

    /// Record one packet. `message` is None if it did not look like WireGuard.
    pub fn record(&mut self, from: Sender, datagram: &Datagram, message: Option<WgMessage>) {
        let now = datagram.time;
        self.last_seen = self.last_seen.max(now);
        self.facts.packets += 1;
        self.facts.bytes += datagram.payload.len() as u64;

        match message {
            None => self.facts.unrecognised += 1,
            Some(WgMessage::Initiation { sender }) => self.initiation(from, sender, now),
            Some(WgMessage::Response { sender, receiver }) => {
                self.response(from, sender, receiver, now);
            }
            Some(WgMessage::CookieReply { receiver }) => {
                if self.answers_pending(from, receiver, now) {
                    self.facts.matched_cookies += 1;
                }
            }
            Some(WgMessage::Transport { receiver, counter }) => {
                self.transport(from, receiver, counter);
                if datagram.payload.len() == KEEPALIVE_LEN {
                    self.keepalive(from, now);
                }
            }
        }
    }

    fn initiation(&mut self, from: Sender, sender: u32, now: Duration) {
        let side = &mut self.sides[from as usize];
        // WireGuard picks a fresh index for every attempt, so an exact repeat
        // is a duplicated packet, or some other protocol.
        if side.own_indices.items.contains(&sender) {
            return;
        }
        side.own_indices.push(sender);
        side.pending.push((sender, now));
        self.facts.initiations += 1;
    }

    fn response(&mut self, from: Sender, sender: u32, receiver: u32, now: Duration) {
        let matched = self.answers_pending(from, receiver, now);
        let side = &mut self.sides[from as usize];
        if !side.own_indices.items.contains(&sender) {
            side.own_indices.push(sender);
            self.facts.responses += 1;
        }
        // `receiver` is only this side's claim about the peer's index. Storing
        // it as the peer's own would let this side's data packets "match" it,
        // and one endpoint could then confirm the flow by itself.

        if matched {
            self.facts.matched_handshakes += 1;
            // Sessions are renewed after 120s, on the next packet sent.
            if let Some(previous) = self.last_handshake
                && (115..=150).contains(&now.saturating_sub(previous).as_secs())
            {
                self.facts.timed_rekeys += 1;
            }
            self.last_handshake = Some(now);
        }
    }

    /// Does `receiver` name an initiation the other side is waiting on?
    /// If so, that initiation is used up, so a replay cannot match twice.
    fn answers_pending(&mut self, from: Sender, receiver: u32, now: Duration) -> bool {
        // Zero is what an unrelated protocol would have in an unused field.
        if receiver == 0 {
            return false;
        }
        let pending = &mut self.sides[from.other() as usize].pending.items;
        let found = pending.iter().position(|&(index, sent)| {
            index == receiver && now.saturating_sub(sent) <= RESPONSE_WINDOW
        });
        if let Some(at) = found {
            pending.remove(at);
        }
        found.is_some()
    }

    fn transport(&mut self, from: Sender, receiver: u32, counter: u64) {
        let peer_indices = &self.sides[from.other() as usize].own_indices.items;
        if receiver != 0 && peer_indices.contains(&receiver) {
            self.facts.session_packets += 1;
        }

        let side = &mut self.sides[from as usize];
        side.transport += 1;
        self.facts.transport[from as usize] = side.transport;

        let plausible = match side.stream {
            // Nothing to compare the first packet with.
            None => true,
            Some((index, highest)) if index == receiver => {
                counter != highest && counter.abs_diff(highest) <= MAX_COUNTER_GAP
            }
            // A new index means a new session, whose counter starts at zero.
            Some(_) => counter <= MAX_COUNTER_GAP,
        };
        if plausible {
            self.facts.counter_ok += 1;
        } else {
            self.facts.counter_bad += 1;
        }
        side.stream = match side.stream {
            Some((index, highest)) if index == receiver => Some((index, highest.max(counter))),
            _ => Some((receiver, counter)),
        };
    }

    fn keepalive(&mut self, from: Sender, now: Duration) {
        self.facts.keepalives += 1;
        let last = &mut self.sides[from as usize].last_keepalive;
        if let Some(previous) = *last {
            let gap = now.saturating_sub(previous).as_secs_f64();
            if (24.0..=27.0).contains(&gap) {
                self.facts.timed_keepalives += 1;
            }
        }
        *last = Some(now);
    }
}
