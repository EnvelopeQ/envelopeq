//! UniFFI facade over `envelopeq-core`.
//!
//! It exports nothing yet: this is the crate skeleton that the Kotlin build needs (T3.2).
//! T3.1 defines the surface.

// Linked although unused, so that every Android target compiles the core and libcrux.
use envelopeq_core as _;

uniffi::setup_scaffolding!();
