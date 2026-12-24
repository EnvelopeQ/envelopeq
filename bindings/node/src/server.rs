//! The `EnvelopeServer` class and the values it returns.

use envelopeq_core::{ServerContext, ServerResponse};
use napi::bindgen_prelude::{Either, JsObjectValue, This, Uint8Array, Undefined, Unknown};
use napi::{Env, Result, ValueType};
use napi_derive::napi;

use crate::options::{Fault, byte_string, number, server_context};

/// The server side of one service: the checks of spec 1.3.5 and 3.5.
///
/// `open` is not here yet. The head check alone protects nothing: do not accept a request
/// because it passed.
#[napi]
pub struct EnvelopeServer {
    context: ServerContext,
}

#[napi]
impl EnvelopeServer {
    /// Throws a `TypeError` for an option of the wrong type, and an `Error` for options that the
    /// server must not start with. The message names the option and never contains its value.
    #[napi(constructor, ts_args_type = "options: EnvelopeServerOptions")]
    pub fn new(env: &Env, this: This<'_>, options: Unknown<'_>) -> Result<Self> {
        // Without `new`, napi-rs would attach the server and its keys to the receiver, such as
        // `globalThis`. Only an object made by `new` inherits the methods.
        if !this.has_named_property("checkHead")? {
            return Err(Fault::Type("EnvelopeServer must be called with new".into()).throw(env));
        }
        match server_context(options) {
            Ok(context) => Ok(Self { context }),
            Err(fault) => Err(fault.throw(env)),
        }
    }

    /// The largest request body in bytes. Stop reading above it.
    #[napi(getter)]
    pub fn max_envelope_size(&self) -> u32 {
        // Lossless: the floor of the policy is 1 MiB.
        self.context.max_envelope_size() as u32
    }

    /// Steps 1 and 2 of spec 1.3.5 from the headers, before the body is read: the refusal with
    /// E101 or E102, or `undefined` to go on.
    ///
    /// `contentType` is the header value as Node gives it, `undefined` if the header is absent.
    /// When a body passes `maxEnvelopeSize`, call this again with the number of bytes read.
    #[napi(ts_args_type = "contentType?: string, contentLength?: number")]
    pub fn check_head(
        &self,
        env: &Env,
        content_type: Unknown<'_>,
        content_length: Unknown<'_>,
    ) -> Result<Either<Refusal, Undefined>> {
        let content_type = argument(
            content_type,
            "contentType",
            "a string of characters up to U+00FF",
            byte_string,
        )
        .map_err(|fault| fault.throw(env))?;
        let content_length = argument(
            content_length,
            "contentLength",
            "an integer that is not negative",
            |v| number(v).filter(|n| *n >= 0.0 && (n.fract() == 0.0 || n.is_infinite())),
        )
        .map_err(|fault| fault.throw(env))?
        // `as` turns a number that is too large into the largest one, which is E102.
        .map(|n| n as u64);
        let checked = self
            .context
            .check_head(content_type.as_deref(), content_length);
        Ok(match checked {
            Ok(()) => Either::B(()),
            Err(refusal) => Either::A(refusal.into()),
        })
    }
}

/// An argument that may be `undefined`, through `convert`.
fn argument<'a, T>(
    value: Unknown<'a>,
    name: &str,
    expected: &str,
    convert: impl FnOnce(Unknown<'a>) -> Option<T>,
) -> core::result::Result<Option<T>, Fault> {
    if matches!(value.get_type(), Ok(ValueType::Undefined)) {
        return Ok(None);
    }
    match convert(value) {
        None => Err(Fault::wrong_type(name, expected)),
        converted => Ok(converted),
    }
}

/// A request that the server does not accept.
#[napi(object, object_from_js = false)]
pub struct Refusal {
    /// The error code of the spec, such as `"E101"`, for the server's own log.
    pub code: String,
    /// The response to send.
    pub response: EnvelopeResponse,
}

impl From<envelopeq_core::Refusal> for Refusal {
    fn from(refusal: envelopeq_core::Refusal) -> Self {
        Self {
            code: refusal.error.code().into(),
            response: refusal.response.into(),
        }
    }
}

/// A complete HTTP response, to be sent as it is.
#[napi(object, object_from_js = false)]
pub struct EnvelopeResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The `Content-Type` header value.
    pub content_type: String,
    /// The `EnvelopeQ-Content-Type` header value. Absent if the header is not sent.
    pub envelopeq_content_type: Option<String>,
    /// The body.
    pub body: Uint8Array,
}

impl From<ServerResponse> for EnvelopeResponse {
    fn from(response: ServerResponse) -> Self {
        Self {
            status: response.status,
            content_type: response.content_type.into(),
            // One character per byte, as Node writes header values.
            envelopeq_content_type: response
                .envelopeq_content_type
                .map(|value| value.into_iter().map(char::from).collect()),
            body: response.body.into(),
        }
    }
}
