//! The `EnvelopeServer` class and the values it returns.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use envelopeq_core::{ServerContext, ServerResponse};
use getrandom::SysRng;
use napi::bindgen_prelude::{
    BufferSlice, Either, JsObjectValue, JsValue, PromiseRaw, This, Uint8Array, Undefined, Unknown,
};
use napi::{Env, Error, JsError, Property, PropertyAttributes, Result, ValueType};
use napi_derive::napi;

use crate::options::{
    BYTE_STRING, BYTES, Fault, Fields, boolean, byte_array, byte_string, integer, number, server,
};
use crate::workers::Workers;

/// The server side of one service: the checks of spec 1.3.5 and 3.5.
///
/// Call `checkHead` before the body is read, then `open`. The head check alone protects nothing.
#[napi]
pub struct EnvelopeServer {
    /// `None` after `dispose`. An open that is running has its own reference.
    context: Option<Arc<ServerContext>>,
    max_envelope_size: u32,
    workers: Arc<Workers>,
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
        let (context, workers) = server(options).map_err(|fault| fault.throw(env))?;
        Ok(Self {
            // Lossless: the floor of the policy is 1 MiB.
            max_envelope_size: context.max_envelope_size() as u32,
            context: Some(Arc::new(context)),
            workers: Arc::new(workers),
        })
    }

    /// The largest request body in bytes. Stop reading above it.
    #[napi(getter)]
    pub fn max_envelope_size(&self) -> u32 {
        self.max_envelope_size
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
        let context = self.context(env)?;
        let content_type = argument(content_type, "contentType", BYTE_STRING, byte_string)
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
        Ok(
            match context.check_head(content_type.as_deref(), content_length) {
                Ok(()) => Either::B(()),
                Err(refusal) => Either::A(refusal.into()),
            },
        )
    }

    /// Opens a request: every check of spec 1.3.5 and 3.5. Only a request that passed all of them,
    /// and is now in the replay guard, is `opened`. For a `refused` one, send its response.
    ///
    /// The promise is rejected with the `code` `"ERR_SERVER_BUSY"` if too many requests are being
    /// opened: the request was not looked at, so answer with a plain 503. Any other rejection is a
    /// 500. A `request` of the wrong type throws a `TypeError` at once.
    #[napi(
        ts_args_type = "request: EnvelopeRequest",
        ts_return_type = "Promise<OpenResult>"
    )]
    pub fn open<'env>(&self, env: &'env Env, request: Unknown<'_>) -> Result<Unknown<'env>> {
        let context = Arc::clone(self.context(env)?);
        let (head, body) = RequestHead::read(request).map_err(|fault| fault.throw(env))?;
        // All of this before the body is copied: the limits bound the memory.
        if self.workers.is_full() {
            return busy(env);
        }
        if let Err(refusal) =
            context.check_head(head.content_type.as_deref(), Some(body.len() as u64))
        {
            return Ok(PromiseRaw::resolve(env, refused(refusal))?.to_unknown());
        }
        let body = body.to_vec();

        let (deferred, promise) = env.create_deferred()?;
        let submitted = self.workers.submit(Box::new(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                context.open(&head.with(&body), head.require_signature, &mut SysRng)
            }));
            Box::new(move || match result {
                Ok(result) => deferred.resolve(move |_| Ok(result.map_or_else(refused, opened))),
                Err(_) => deferred.reject(Error::from_reason("the request could not be opened")),
            })
        }));
        match submitted {
            Ok(()) => Ok(promise.to_unknown()),
            Err(_) => busy(env),
        }
    }

    /// Ends the server: later calls throw. Opens that were accepted before still finish, and the
    /// private keys in memory are overwritten when the last of them has ended.
    #[napi]
    pub fn dispose(&mut self) {
        self.context = None;
    }

    fn context(&self, env: &Env) -> Result<&Arc<ServerContext>> {
        self.context
            .as_ref()
            .ok_or_else(|| Fault::Config("the server is disposed".into()).throw(env))
    }
}

/// A promise that is rejected because of the limits.
fn busy(env: &Env) -> Result<Unknown<'_>> {
    let error = Error::new("ERR_SERVER_BUSY", "the server is busy");
    let error = JsError::from(error).into_unknown(*env);
    Ok(PromiseRaw::<()>::reject(env, error)?.to_unknown())
}

/// An `EnvelopeRequest` without its body.
struct RequestHead {
    method: Vec<u8>,
    target: Vec<u8>,
    content_type: Option<Vec<u8>>,
    envelopeq_content_type: Option<Vec<u8>>,
    require_signature: bool,
}

impl RequestHead {
    fn read(request: Unknown<'_>) -> core::result::Result<(Self, Uint8Array), Fault> {
        let request = Fields::new(request, "request", "request.")?;
        // A misspelled `requireSignature` must not be ignored.
        request.only(&[
            "method",
            "target",
            "contentType",
            "envelopeqContentType",
            "body",
            "requireSignature",
        ])?;
        let head = Self {
            method: request.required("method", BYTE_STRING, byte_string)?,
            target: request.required("target", BYTE_STRING, byte_string)?,
            content_type: request.optional("contentType", BYTE_STRING, byte_string)?,
            envelopeq_content_type: request.optional(
                "envelopeqContentType",
                BYTE_STRING,
                byte_string,
            )?,
            require_signature: request
                .optional("requireSignature", "a boolean", boolean)?
                .unwrap_or(false),
        };
        Ok((head, request.required("body", BYTES, byte_array)?))
    }

    fn with<'a>(&'a self, body: &'a [u8]) -> envelopeq_core::Request<'a> {
        envelopeq_core::Request {
            content_type: self.content_type.as_deref(),
            method: &self.method,
            target: &self.target,
            envelopeq_content_type: self.envelopeq_content_type.as_deref(),
            body,
        }
    }
}

/// `OpenResult` of `src/options.d.ts`: an object with one field, `opened` or `refused`. A
/// `#[napi(object)]` would declare a type without the "exactly one" of the union there.
type OpenResult = HashMap<&'static str, Either<Opened, Refusal>>;

fn refused(refusal: envelopeq_core::Refusal) -> OpenResult {
    HashMap::from([("refused", Either::B(refusal.into()))])
}

fn opened(opened: envelopeq_core::Opened) -> OpenResult {
    let opened = Opened {
        device_id: opened.device_id().copied(),
        opened: Some(opened),
    };
    HashMap::from([("opened", Either::A(opened))])
}

/// A request that passed every check. It has the key for one response: end it with `seal` or
/// `dispose`, which overwrite the plaintext in the addon. Otherwise that waits for the garbage
/// collector.
#[napi]
pub struct Opened {
    /// `None` after `seal` and `dispose`.
    opened: Option<envelopeq_core::Opened>,
    device_id: Option<[u8; 16]>,
}

#[napi]
impl Opened {
    /// The body for the application. Never log it.
    ///
    /// The first read copies it, and that copy is yours: overwrite it with `fill(0)` when you are
    /// done. Throws if the first read is after `seal` or `dispose`.
    #[napi(getter, ts_return_type = "Buffer")]
    pub fn body<'env>(&self, env: &'env Env, mut this: This<'env>) -> Result<Unknown<'env>> {
        let opened = self.opened.as_ref().ok_or_else(|| ended(env))?;
        let body = BufferSlice::copy_from(env, opened.body())?.to_unknown();
        // From now on this property hides the getter. It is not enumerable, so that printing the
        // object does not print the body.
        this.define_properties(&[Property::new()
            .with_utf8_name("body")?
            .with_value(&body)
            .with_property_attributes(PropertyAttributes::Default)])?;
        Ok(body)
    }

    /// The verified ID of the device, 16 bytes. `undefined` for an unsigned request.
    #[napi(getter)]
    pub fn device_id(&self) -> Either<Uint8Array, Undefined> {
        match self.device_id {
            Some(id) => Either::A(id.to_vec().into()),
            None => Either::B(()),
        }
    }

    /// Seals the response, once. `contentType` is the type of `plaintext`, `undefined` if there is
    /// none.
    ///
    /// A status that cannot carry a body (204, 205, 304, or outside 200 to 599) and a content type
    /// that cannot be sent give a sealed 500 without content: compare `status` to notice it.
    #[napi(ts_args_type = "status: number, contentType: string | undefined, plaintext: Uint8Array")]
    pub fn seal(
        &mut self,
        env: &Env,
        status: Unknown<'_>,
        content_type: Unknown<'_>,
        plaintext: Unknown<'_>,
    ) -> Result<EnvelopeResponse> {
        let throw = |fault: Fault| fault.throw(env);
        let status = integer(status, 0, u16::MAX.into())
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| throw(Fault::wrong_type("status", "an HTTP status code")))?;
        let content_type =
            argument(content_type, "contentType", BYTE_STRING, byte_string).map_err(throw)?;
        let plaintext =
            byte_array(plaintext).ok_or_else(|| throw(Fault::wrong_type("plaintext", BYTES)))?;

        let opened = self.opened.take().ok_or_else(|| ended(env))?;
        let content_type = content_type.unwrap_or_default();
        // Without randomness it is the E204 response.
        let response = opened
            .seal(status, &content_type, &plaintext, &mut SysRng)
            .unwrap_or_else(|refusal| refusal.response);
        Ok(response.into())
    }

    /// Ends the request without a response.
    #[napi]
    pub fn dispose(&mut self) {
        self.opened = None;
    }
}

fn ended(env: &Env) -> Error {
    Fault::Config("the request is already sealed or disposed".into()).throw(env)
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
