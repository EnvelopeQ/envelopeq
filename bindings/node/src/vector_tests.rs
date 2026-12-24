//! For `test/conformance/server.mjs` only, behind the feature `vector-tests`: what the vectors
//! compare and the public API must not give. It only calls public functions of the core.

use envelopeq_core::{
    BoundValues, EnvelopeError, MAX_ENVELOPE_SIZE, RequestContext, Response, TryCryptoRng, TryRng,
    parse_request, seal_response,
};
use napi::bindgen_prelude::Uint8Array;
use napi::{Error, Result};
use napi_derive::napi;
use zeroize::Zeroizing;

/// The plaintext and the context of one request, without the checks of the server.
#[napi]
pub struct VectorContext {
    plaintext: Zeroizing<Vec<u8>>,
    context: RequestContext,
}

#[napi]
impl VectorContext {
    /// Throws an `Error` whose message is the code, as every method here does.
    #[napi(constructor)]
    pub fn new(
        private_key: Uint8Array,
        method: String,
        target: String,
        envelopeq_content_type: String,
        body: Uint8Array,
    ) -> Result<Self> {
        let parts = parse_request(&body, MAX_ENVELOPE_SIZE).map_err(code)?;
        let bound = BoundValues::new(
            method.as_bytes(),
            target.as_bytes(),
            envelopeq_content_type.as_bytes(),
        )
        .map_err(code)?;
        let (plaintext, context) =
            envelopeq_core::open(&parts, &private_key, &bound).map_err(code)?;
        Ok(Self { plaintext, context })
    }

    /// The result of step 7 of spec 1.3.5: `meta || body`.
    #[napi(getter)]
    pub fn plaintext(&self) -> Uint8Array {
        self.plaintext.to_vec().into()
    }

    /// Decrypts a response, as the client does.
    #[napi]
    pub fn open_response(
        &self,
        status: u16,
        content_type: String,
        envelopeq_content_type: String,
        body: Uint8Array,
    ) -> Result<Uint8Array> {
        let response = Response {
            status,
            content_type: Some(content_type.as_bytes()),
            content_encoding: None,
            envelopeq_content_type: Some(envelopeq_content_type.as_bytes()),
            body: &body,
        };
        let plaintext = envelopeq_core::open_response(&self.context, &response, body.len());
        Ok(plaintext.map_err(code)?.to_vec().into())
    }

    /// Seals a response with this nonce (spec 5.4).
    #[napi]
    pub fn seal_response(
        &self,
        nonce: Uint8Array,
        status: u16,
        content_type: String,
        plaintext: Uint8Array,
    ) -> Result<Uint8Array> {
        let mut rng = Once(Some(nonce.to_vec()));
        seal_response(
            &self.context,
            status,
            content_type.as_bytes(),
            &plaintext,
            &mut rng,
        )
        .map(Into::into)
        .map_err(code)
    }
}

fn code(error: EnvelopeError) -> Error {
    Error::from_reason(error.code())
}

/// Hands out its bytes in one read of exactly their length. Every other read fails.
struct Once(Option<Vec<u8>>);

impl TryRng for Once {
    type Error = EnvelopeError;
    fn try_next_u32(&mut self) -> core::result::Result<u32, EnvelopeError> {
        Err(EnvelopeError::RandomnessFailed)
    }
    fn try_next_u64(&mut self) -> core::result::Result<u64, EnvelopeError> {
        Err(EnvelopeError::RandomnessFailed)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), EnvelopeError> {
        let bytes = self.0.take().filter(|b| b.len() == dst.len());
        dst.copy_from_slice(&bytes.ok_or(EnvelopeError::RandomnessFailed)?);
        Ok(())
    }
}
impl TryCryptoRng for Once {}
