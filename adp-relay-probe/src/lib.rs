//! Relay compatibility diagnostic for ADP (Arcadestr Distribution Protocol)
//! event kinds on Nostr relays.
//!
//! - [`nip11`]: relay information document (advertisement).
//! - [`ws`]: raw NIP-01 relay session (REQ/EOSE/CLOSED, EVENT/OK, AUTH, NOTICE).
//! - [`probe`]: per-relay probe, opt-in publication test, NIP-66, comparison.
//! - [`classify`]: OK/CLOSED prefix classification and capability derivation.
//! - [`report`]: JSON report structures and Markdown rendering.

pub mod classify;
pub mod nip11;
pub mod probe;
pub mod report;
pub mod ws;
