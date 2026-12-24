//! The server context: every server check of 1.3.5 and 3.5 in one call, and the error responses
//! of 2.6.1 and 3.8.

use core::fmt;
use std::sync::Arc;

use rand::TryCryptoRng;
use zeroize::Zeroizing;

use crate::checks::{DeviceSignatures, check_device, check_meta, record_request};
use crate::codec::MAX_CONTENT_TYPE;
use crate::crypto::{RequestContext, open, seal_response};
use crate::error::{ConfigError, EnvelopeError};
use crate::interfaces::{Clock, DeviceKeyProvider, ReplayGuard};
use crate::manifest::Policy;
use crate::policy::{Request, ServerKeys, check_content_type, check_request};

/// The inner content type of an encrypted error response (3.8).
const PROBLEM_TYPE: &[u8] = b"application/envelopeq-problem+json";

/// The settings of a [`ServerContext`] (3.4).
pub struct ServerConfig {
    /// The keys, and with them the service.
    pub keys: ServerKeys,
    /// The policy, from [`Policy::server`].
    pub policy: Policy,
    /// Whether requests must be signed. [`DeviceSignatures::Required`] is the default of 3.4.
    pub device_signatures: DeviceSignatures,
    /// The replay cache, shared by every server instance of the service (3.7.2).
    pub replay_guard: Arc<dyn ReplayGuard>,
    /// The registered devices. Without it every signed request is E404.
    pub devices: Option<Arc<dyn DeviceKeyProvider>>,
    /// The time source.
    pub clock: Arc<dyn Clock>,
}

/// The server side of one service. A key of another service is unknown to it (E310), so the
/// service never comes from the route or a header (3.4).
///
/// ```
/// use std::sync::Arc;
/// use envelopeq_core::{
///     Clock, DeviceSignatures, Insert, Partition, Policy, ReplayGuard, ServerConfig,
///     ServerContext, ServerKeys,
/// };
///
/// struct Fixed;
/// impl Clock for Fixed {
///     fn now(&self) -> u64 {
///         1_800_000_000
///     }
/// }
/// struct Full;
/// impl ReplayGuard for Full {
///     fn insert(&self, _: &[u8], _: Partition<'_>, _: &[u8; 16], _: u64) -> Insert {
///         Insert::Unavailable
///     }
/// }
///
/// let server = ServerContext::new(ServerConfig {
///     keys: ServerKeys::new(b"api.example", vec![]).unwrap(),
///     policy: Policy::FLOOR,
///     device_signatures: DeviceSignatures::Optional,
///     replay_guard: Arc::new(Full),
///     devices: None,
///     clock: Arc::new(Fixed),
/// })
/// .unwrap();
/// let refusal = server.check_head(Some(b"application/json"), None).unwrap_err();
/// assert_eq!(refusal.response.status, 415);
/// assert_eq!(refusal.response.body, br#"{"status":415,"code":"E101"}"#);
/// ```
pub struct ServerContext(ServerConfig);

impl fmt::Debug for ServerContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerContext").finish_non_exhaustive()
    }
}

impl ServerContext {
    /// A service that requires signatures but has no [`DeviceKeyProvider`] is a
    /// [`ConfigError`]: the server then must not start (3.4).
    pub fn new(config: ServerConfig) -> Result<Self, ConfigError> {
        if config.device_signatures == DeviceSignatures::Required && config.devices.is_none() {
            return Err(ConfigError);
        }
        Ok(Self(config))
    }

    /// The largest request body, in bytes. An integration stops reading above it.
    pub fn max_envelope_size(&self) -> usize {
        self.0.policy.max_envelope_size()
    }

    /// Steps 1 and 2 of 1.3.5 from the headers, before the body is read: E101, then E102.
    ///
    /// `content_length` is `None` if the request does not give it. An integration that reads
    /// more than [`max_envelope_size`](Self::max_envelope_size) bytes calls this again with the
    /// number it has read, and gets the E102 response.
    pub fn check_head(
        &self,
        content_type: Option<&[u8]>,
        content_length: Option<u64>,
    ) -> Result<(), Refusal> {
        check_content_type(content_type).map_err(Refusal::unencrypted)?;
        if content_length.is_some_and(|n| n > self.max_envelope_size() as u64) {
            return Err(Refusal::unencrypted(EnvelopeError::TooLarge));
        }
        Ok(())
    }

    /// Opens a request: steps 1 to 7 of 1.3.5, then every check of 3.5, with one reading of the
    /// clock. Only a request that passed all of them, and is now in the replay guard, is
    /// returned.
    ///
    /// `require_signature` makes an [`Optional`](DeviceSignatures::Optional) service stricter
    /// for this route. `false` keeps the setting of the service and never weakens it (3.4).
    /// `rng` is only used for an encrypted error response.
    pub fn open<R: TryCryptoRng + ?Sized>(
        &self,
        request: &Request<'_>,
        require_signature: bool,
        rng: &mut R,
    ) -> Result<Opened, Refusal> {
        let config = &self.0;
        let now = config.clock.now();
        let (parts, bound, key) = check_request(request, &config.keys, &config.policy, now)
            .map_err(Refusal::unencrypted)?;
        let (plaintext, context) =
            open(&parts, key.private_key(), &bound).map_err(Refusal::unencrypted)?;

        let signatures = if require_signature {
            DeviceSignatures::Required
        } else {
            config.device_signatures
        };
        let service = config.keys.service();
        let checked = check_meta(&plaintext, now, signatures)
            .and_then(|c| check_device(c, config.devices.as_deref(), service, &parts, &bound))
            .and_then(|a| record_request(&*config.replay_guard, service, a))
            .map(|(device_id, body)| (device_id.copied(), plaintext.len() - body.len()));
        match checked {
            Ok((device_id, body_start)) => Ok(Opened {
                plaintext,
                body_start,
                device_id,
                context,
            }),
            Err(e) => Err(Refusal::encrypted(e, &context, now, rng)),
        }
    }
}

/// A request that passed every check of the server. It seals the response too. The plaintext
/// is overwritten when this value is dropped. `Debug` prints only the length of the body.
pub struct Opened {
    plaintext: Zeroizing<Vec<u8>>,
    /// Where the body starts in `plaintext`, after `meta`.
    body_start: usize,
    device_id: Option<[u8; 16]>,
    context: RequestContext,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("body_len", &self.body().len())
            .finish_non_exhaustive()
    }
}

impl Opened {
    /// The verified `device_id` of a signed request, `None` for an unsigned one.
    pub fn device_id(&self) -> Option<&[u8; 16]> {
        self.device_id.as_ref()
    }

    /// The body for the application. Never log it.
    pub fn body(&self) -> &[u8] {
        self.plaintext.get(self.body_start..).unwrap_or_default()
    }

    /// Seals the application's response. `content_type` is the type of `plaintext`, empty if
    /// there is none.
    ///
    /// Three responses cannot be sent and are replaced by a sealed status 500 with an empty
    /// plaintext and no type: one with the type `application/envelopeq-problem+json` (3.8), one
    /// with a type over 256 bytes or with a control byte, and one with a status that cannot
    /// carry a body (1.4.1): 204, 205, 304 and everything outside 200 to 599. The result is then
    /// still `Ok`; compare [`ServerResponse::status`] to notice it.
    ///
    /// The only error is E204, if `rng` fails.
    pub fn seal<R: TryCryptoRng + ?Sized>(
        &self,
        status: u16,
        content_type: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<ServerResponse, Refusal> {
        // 205 is not in 1.4.1, but RFC 9110 15.3.6 allows no content in it.
        let sendable = content_type != PROBLEM_TYPE
            && content_type.len() <= MAX_CONTENT_TYPE
            // It becomes a header value: CR LF would add headers to the response.
            && !content_type.iter().any(u8::is_ascii_control)
            && (200..=599).contains(&status)
            && !matches!(status, 204 | 205 | 304);
        let (status, content_type, plaintext) = if sendable {
            (status, content_type, plaintext)
        } else {
            (500, &b""[..], &b""[..])
        };
        ServerResponse::sealed(&self.context, status, content_type, plaintext, rng)
            .map_err(Refusal::unencrypted)
    }
}

/// A complete HTTP response, to be sent as it is. `Debug` prints only the status and the body
/// length (1.7).
#[derive(Clone, PartialEq, Eq)]
pub struct ServerResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The `Content-Type` header value.
    pub content_type: &'static str,
    /// The `EnvelopeQ-Content-Type` header value. `None`: the header is not sent.
    pub envelopeq_content_type: Option<Vec<u8>>,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for ServerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl ServerResponse {
    fn sealed<R: TryCryptoRng + ?Sized>(
        context: &RequestContext,
        status: u16,
        content_type: &[u8],
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Self, EnvelopeError> {
        Ok(Self {
            status,
            content_type: "application/envelopeq-response",
            envelopeq_content_type: (!content_type.is_empty()).then(|| content_type.to_vec()),
            body: seal_response(context, status, content_type, plaintext, rng)?,
        })
    }
}

/// A request the server does not accept, or a response it could not seal: the error, for the
/// server's own log, and the response to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What failed.
    pub error: EnvelopeError,
    /// The error response: unencrypted (2.6.1) up to the open and for E204, encrypted (3.8) for
    /// a check after it.
    pub response: ServerResponse,
}

impl Refusal {
    fn unencrypted(error: EnvelopeError) -> Self {
        let (status, body) = error.unencrypted_problem();
        Self {
            error,
            response: ServerResponse {
                status,
                content_type: "application/problem+json",
                envelopeq_content_type: None,
                body,
            },
        }
    }

    /// The response of 3.8, or the unencrypted E204 if `rng` fails.
    fn encrypted<R: TryCryptoRng + ?Sized>(
        error: EnvelopeError,
        context: &RequestContext,
        now: u64,
        rng: &mut R,
    ) -> Self {
        // Every error of 3.5 has a problem.
        let Some((status, problem)) = error.problem(now) else {
            return Self::unencrypted(error);
        };
        match ServerResponse::sealed(context, status, PROBLEM_TYPE, &problem, rng) {
            Ok(response) => Self { error, response },
            Err(e) => Self::unencrypted(e),
        }
    }
}
