//! Node.js addon for EnvelopeQ, built with napi-rs: `EnvelopeServer`, a thin layer over
//! [`envelopeq_core::ServerContext`] with asynchronous callbacks.
//!
//! It implements no cryptography and no protocol logic. It converts between JavaScript and Rust
//! values, and no error message contains a value it was given.
//!
//! `src/options.d.ts` declares the types that JavaScript passes in. `napi build` puts it at the
//! start of the generated `index.d.ts`.

mod callbacks;
mod options;
mod server;
#[cfg(feature = "vector-tests")]
mod vector_tests;
mod workers;
