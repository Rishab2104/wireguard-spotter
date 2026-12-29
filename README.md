# wgspot

Finds WireGuard tunnels in network traffic by how they behave, not by port
number. A tunnel on UDP 443 looks the same to wgspot as one on 51820. Every
verdict comes with its reasons.

```
> wgspot read tests/data/boringtun-443.pcap
confirmed  100/100  127.0.0.1:443 <-> 127.0.0.1:49192  (218 packets, 136048 bytes, 315.2s)
     +80  3 handshake(s) where the response echoed the initiator's index
     +20  212 data packet(s) carry an index chosen in a handshake
     +10  7 keepalive(s) spaced 25s apart
     +10  2 new handshake(s) about 2 minutes after the last
```

## Usage

```
cargo build --release
wgspot read capture.pcapng            # pcap or pcapng
wgspot read capture.pcapng --json     # one JSON object per flow
wgspot read capture.pcapng --min likely
```

### Live capture

This is an optional feature. On Linux it needs libpcap's development files. On
Windows:

1. Install [Npcap](https://npcap.com) with "WinPcap API-compatible Mode" ticked,
   so that Windows can find `wpcap.dll`.
2. Unpack the Npcap SDK and point the build at it (PowerShell):

```
$env:LIBPCAP_LIBDIR = "C:\path\to\npcap-sdk\Lib\x64"
cargo build --release --features live
```

Then:

```
wgspot interfaces
wgspot live "\Device\NPF_Loopback" --seconds 60
```

An alert is printed each time a flow reaches a higher verdict, so a new tunnel
is normally confirmed on its second packet. Tested on Windows 11 with Npcap 1.90,
on the loopback interface. Linux has not been tested.

## How it works

| Step | Module | Job |
|---|---|---|
| 1 | `packet.rs` | Strip the link, IP and UDP headers |
| 2 | `message.rs` | Is this payload shaped like one of WireGuard's four messages? |
| 3 | `flow.rs` | Remember what each endpoint has said so far |
| 4 | `verdict.rs` | Turn that history into a score with reasons |

WireGuard encrypts its contents, but its headers are visible. In a handshake,
each side picks a random 32-bit index, and the other side must repeat it in
every packet it sends back.

**A flow is `confirmed` only when one endpoint repeats an index that the other
endpoint was seen choosing.** An unrelated protocol would have to guess a 32-bit
number to do that. Everything else (sizes, rising counters, 25-second
keepalives, 2-minute rekeys) is circumstantial, and its score is capped just
below `confirmed`.

| Verdict | Meaning |
|---|---|
| `confirmed` | An index chosen by one side was repeated by the other |
| `likely` | Behaves like WireGuard, but the capture holds no proof |
| `suspicious` | Worth a look, such as a handshake nobody answered |
| `unlikely` | One or more packets had the right shape, nothing more |

## Results

Measured on Wireshark's `test/captures` folder at commit `d31ca063c8d0`:

- **No false positives** at `suspicious` or above in 5,436 UDP flows from 913
  files of other protocols. Five of those flows held a packet shaped like
  WireGuard; all five scored 0.
- **All 5 WireGuard files were confirmed**, including IPv6, cookie replies and
  a preshared key.

What these numbers do not show:

- Many of those captures are short and made by scripts to exercise Wireshark's
  parsers. They cover many protocols, but are not a sample of real network
  traffic, so this is not a real-world error rate.
- Files that are not pcap or pcapng, and link types such as Wi-Fi, were skipped.
- The scoring points are hand-picked, not fitted to data.

To repeat it, copy that folder to `captures/wireshark`, unpack its `.gz` files
next to the originals, then run:

```
cargo run --release --example survey -- captures/wireshark
cargo test -- --include-ignored
```

## Limits

- Obfuscated variants that change the headers, such as AmneziaWG, are not
  detected. Neither is WireGuard wrapped in TCP or another tunnel.
- If the capture starts mid-session, a flow stays `likely` until the next
  handshake, usually within 2 minutes on an active tunnel.
- If only one direction is visible, a flow can never be `confirmed`.
- A flow that is silent for 5 minutes is reported, and starts afresh if it
  comes back, so one tunnel can appear twice.
- Packets cut short by a small snap length are skipped, with a warning, because
  the exact size matters.

## Test traffic

`tests/data/boringtun-443.pcap` is a 320-second tunnel between two endpoints
running Cloudflare's `boringtun`. `tools/trafficgen` made it, and needs no
capture driver or admin rights:

```
cd tools/trafficgen
cargo run --release -- 443 320 tunnel.pcap
```

The WireGuard payloads and timing are real. The IP and UDP headers are rebuilt
by the tool, since an ordinary socket never sees them.
