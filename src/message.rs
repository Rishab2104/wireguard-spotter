//! Recognising a single WireGuard message from its bytes.

/// The four messages in the WireGuard protocol. Anything else is not WireGuard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgMessage {
    Initiation { sender: u32 },
    Response { sender: u32, receiver: u32 },
    CookieReply { receiver: u32 },
    Transport { receiver: u32, counter: u64 },
}

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
/// 16-byte header plus a 16-byte authentication tag around no data at all.
/// A transport message of exactly this size is a keepalive.
pub const KEEPALIVE_LEN: usize = 32;

/// Read a little-endian u32 starting at `at`, or None if the slice is too short.
fn read_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Read a little-endian u64 starting at `at`, or None if the slice is too short.
fn read_u64(buf: &[u8], at: usize) -> Option<u64> {
    let bytes = buf.get(at..at + 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// `payload` is the UDP payload only: no Ethernet, IP or UDP headers.
///
/// This only checks the shape of one packet. `Transport` in particular is a
/// weak match, so callers should not trust it without looking at the flow.
pub fn classify(payload: &[u8]) -> Option<WgMessage> {
    // Every message starts with a type byte and three reserved zero bytes.
    let [msg_type, 0, 0, 0, ..] = payload else {
        return None;
    };

    match (msg_type, payload.len()) {
        (1, INITIATION_LEN) => Some(WgMessage::Initiation {
            sender: read_u32(payload, 4)?,
        }),
        (2, RESPONSE_LEN) => Some(WgMessage::Response {
            sender: read_u32(payload, 4)?,
            receiver: read_u32(payload, 8)?,
        }),
        (3, COOKIE_REPLY_LEN) => Some(WgMessage::CookieReply {
            receiver: read_u32(payload, 4)?,
        }),
        (4, KEEPALIVE_LEN..) => Some(WgMessage::Transport {
            receiver: read_u32(payload, 4)?,
            counter: read_u64(payload, 8)?,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(msg_type: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = msg_type;
        p[4..8].copy_from_slice(&7u32.to_le_bytes());
        p
    }

    #[test]
    fn recognises_initiation() {
        assert_eq!(
            classify(&packet(1, 148)),
            Some(WgMessage::Initiation { sender: 7 })
        );
    }

    #[test]
    fn recognises_response() {
        let mut p = packet(2, 92);
        p[8..12].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(
            classify(&p),
            Some(WgMessage::Response {
                sender: 7,
                receiver: 9
            })
        );
    }

    #[test]
    fn recognises_cookie_reply() {
        assert_eq!(
            classify(&packet(3, 64)),
            Some(WgMessage::CookieReply { receiver: 7 })
        );
    }

    #[test]
    fn recognises_transport_of_any_length_from_32() {
        // 365 is not a multiple of 16: padding is optional in practice.
        for len in [32, 48, 365, 1452] {
            let mut p = packet(4, len);
            p[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            assert_eq!(
                classify(&p),
                Some(WgMessage::Transport {
                    receiver: 7,
                    counter: u64::MAX
                })
            );
        }
        assert_eq!(classify(&packet(4, 31)), None);
    }

    #[test]
    fn rejects_wrong_length() {
        for (msg_type, right) in [(1, 148), (2, 92), (3, 64)] {
            assert_eq!(classify(&packet(msg_type, right - 1)), None);
            assert_eq!(classify(&packet(msg_type, right + 1)), None);
        }
    }

    #[test]
    fn rejects_unknown_types() {
        for msg_type in [0, 5, 255] {
            assert_eq!(classify(&packet(msg_type, 148)), None);
        }
    }

    #[test]
    fn rejects_nonzero_reserved() {
        for at in 1..4 {
            let mut p = packet(1, 148);
            p[at] = 1;
            assert_eq!(classify(&p), None);
        }
    }

    #[test]
    fn survives_tiny_input() {
        for len in 0..32 {
            assert_eq!(classify(&vec![4; len]), None);
            let mut p = vec![0; len];
            if let Some(first) = p.first_mut() {
                *first = 4;
            }
            assert_eq!(classify(&p), None);
        }
    }
}
