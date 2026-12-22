//! Node.js addon for EnvelopeQ, built with napi-rs.
//!
//! It exports nothing yet: this is the build side of T3.4. The API comes in a follow-up,
//! as a thin layer over the core that implements no cryptography of its own.

#![deny(clippy::unwrap_used, clippy::expect_used)]

// Linked although unused, so that every prebuild target compiles the core and libcrux.
use envelopeq_core as _;
// Linked although unused: it holds the entry point that Node calls to load the addon.
use napi as _;
// Not used until the first `#[napi]` item; kept so that the lockfile and cargo deny cover it.
use napi_derive as _;
