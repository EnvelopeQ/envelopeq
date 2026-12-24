//! Node.js addon for EnvelopeQ, built with napi-rs: `EnvelopeServer`, a thin layer over
//! [`envelopeq_core::ServerContext`].
//!
//! It implements no cryptography and no protocol logic. It converts between JavaScript and Rust
//! values, and no error message contains a value it was given.
//!
//! `src/options.d.ts` declares the types that JavaScript passes in. `napi build` puts it at the
//! start of the generated `index.d.ts`.

mod options;
mod server;
