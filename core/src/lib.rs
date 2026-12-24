//! EnvelopeQ core: hybrid post-quantum envelope encryption, pure Rust and without I/O.
//!
//! The format is defined in `spec/`. So far the core has the envelope codec ([`parse_request`],
//! [`BoundValues`], [`parse_response`], [`parse_meta`]), HPKE seal and open of a request
//! ([`seal`], [`open`], [`RequestContext`]), seal of a signed request ([`seal_signed`],
//! [`DeviceKey`], [`EcdsaSigner`]), seal and open of its response ([`seal_response`],
//! [`open_response`], [`Response`]), the interfaces for time, the replay cache and device keys
//! ([`Clock`], [`ReplayGuard`], [`DeviceKeyProvider`]), the keys of a manifest signer
//! ([`Signer`]), verification of the key manifest ([`verify_manifest`]) with key choice and the
//! effective policy ([`Manifest`]), the
//! server's policy, keys and checks before the open ([`Policy::server`], [`ServerKeys`],
//! [`check_request`]), the server context that runs every server check in order
//! ([`ServerContext`]) and their errors ([`EnvelopeError`], [`ConfigError`]).
//!
//! A server uses [`ServerContext::open`]. [`check_request`] and [`open`] alone skip the checks
//! after the open (3.5: request header, time, device signature, replay): such a request has no
//! replay protection and must not have a side effect.
//!
//! Randomness comes in through [`TryCryptoRng`] of `rand` 0.10, re-exported here so that
//! bindings implement the same trait. That makes `rand` part of this crate's public API: a
//! major `rand` update is a breaking change of this crate.

#![forbid(unsafe_code)]

mod checks;
mod codec;
mod crypto;
mod crypto_sig;
mod error;
mod interfaces;
mod manifest;
mod policy;
mod server;

pub use checks::{DeviceSignatures, SKEW};
pub use codec::{
    BoundValues, Device, HDR_LEN, KEY_ID_LEN, MAX_ENVELOPE_SIZE, Meta, RequestParts, Suite,
    VERSION, encode_header, fresh_request_id, info, parse_meta, parse_request, parse_response,
    response_aad,
};
pub use crypto::{RequestContext, Response, open, open_response, seal, seal_response, seal_signed};
pub use crypto_sig::{DeviceKey, Signer};
pub use error::{ConfigError, EnvelopeError, Result};
pub use interfaces::{
    Clock, DeviceKeyProvider, DeviceKeys, EcdsaSigner, Insert, Partition, ReplayGuard,
};
pub use manifest::{MAX_MANIFEST, Manifest, ManifestKey, ManifestState, Policy, verify_manifest};
pub use policy::{Request, ServerKey, ServerKeys, check_request};
pub use rand::{TryCryptoRng, TryRng};
pub use server::{Opened, Refusal, ServerConfig, ServerContext, ServerResponse};

/// Not API: no semver promise. The checks of 3.5 for the vector runners in `tests/`; it goes
/// away when they run through [`ServerContext`] (T3.1, #23).
#[doc(hidden)]
pub mod __vector_tests {
    pub use crate::checks::{DeviceSignatures, check_device, check_meta, record_request};
}
