//! UniFFI facade over `envelopeq-core`.
//!
//! It exports nothing yet: this is the crate skeleton that the Kotlin build needs (T3.2).
//! T3.1 defines the surface.

// Not used until T3.1 exports something; kept so that the crate already builds on the core.
use envelopeq_core as _;

uniffi::setup_scaffolding!();
