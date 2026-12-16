//! Resonant core protocol stack.
//!
//! This crate implements the transport and protocol layer used by
//! [`resonant-server`] and its clients: rendezvous over an EasyTier-compatible
//! public node, NAT hole punching, AEAD encryption, and a tiny reliable UDP
//! transport carrying a read-only file service (`list_dir` / `read_range`).
//!
//! It is a clean-room reimplementation of the EasyTier public-node wire format
//! (the legacy plaintext `HandShake` frame) and does not link against, embed,
//! or derive from the EasyTier kernel. EasyTier itself is LGPL-3.0; see
//! [`NOTICE`] for the attribution.

pub mod client;
pub mod crypto;
pub mod easy;
pub mod proto;
pub mod stun;
pub mod util;
