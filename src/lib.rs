//! wgspot finds WireGuard tunnels in network traffic, whatever port they use.
//!
//! Packets go through four steps, one module each:
//!
//! 1. [`packet`] strips Ethernet/IP/UDP headers off a captured frame
//! 2. [`message`] decides whether one UDP payload is shaped like WireGuard
//! 3. [`flow`] remembers what each pair of endpoints has said so far
//! 4. [`verdict`] turns that history into a score with reasons
//!
//! [`detector`] ties them together, [`capture`] reads files, and `live`
//! (behind the `live` feature) reads a network interface.

pub mod capture;
pub mod detector;
pub mod flow;
#[cfg(feature = "live")]
pub mod live;
pub mod message;
pub mod packet;
pub mod verdict;
