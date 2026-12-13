//! EnvelopeQ core: hybrid post-quantum envelope encryption, pure Rust and without I/O.
//!
//! The format is defined in `spec/`. So far the core has the envelope codec ([`parse_request`],
//! [`BoundValues`], [`parse_response`], [`parse_meta`]), HPKE seal and open of a request
//! ([`seal`], [`open`], [`RequestContext`]), seal and open of its response ([`seal_response`],
//! [`open_response`], [`Response`]) and their errors ([`EnvelopeError`]); the rest of the
//! cryptography comes in later modules.

#![forbid(unsafe_code)]

mod codec;
mod crypto;
mod error;

pub use codec::{
    BoundValues, Device, HDR_LEN, KEY_ID_LEN, MAX_ENVELOPE_SIZE, Meta, RequestParts, Suite,
    VERSION, encode_header, info, parse_meta, parse_request, parse_response, response_aad,
};
pub use crypto::{RequestContext, Response, open, open_response, seal, seal_response};
pub use error::{EnvelopeError, Result};
