//! Errors with the stable codes of the spec (1.5, 2.7, 3.9).

/// An error of the core. Each variant has a stable code ([`EnvelopeError::code`]) and a short
/// fixed description; no variant carries input bytes (spec 1.7 rule 2).
///
/// ```
/// use envelopeq_core::{EnvelopeError, parse_request};
///
/// let err = parse_request(&[0x01; 10], 1_048_576).unwrap_err();
/// assert_eq!(err, EnvelopeError::TooShort);
/// assert_eq!(err.code(), "E103");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// E101: the request `Content-Type` is not `application/envelopeq-request`.
    #[error("request content type is not application/envelopeq-request")]
    WrongContentType,
    /// E102: the request envelope is larger than the maximum envelope size.
    #[error("request envelope is larger than the maximum envelope size")]
    TooLarge,
    /// E103: the request body is shorter than the minimum for its version and suite.
    #[error("request envelope is too short")]
    TooShort,
    /// E104: unsupported envelope version.
    #[error("unsupported envelope version")]
    UnsupportedVersion,
    /// E105: the suite IDs do not name a suite of spec 1.2.
    #[error("unsupported suite")]
    UnsupportedSuite,
    /// E106: a bound value (method, target, content type) is outside its bounds.
    #[error("bound value outside its bounds")]
    BoundValue,
    /// E107: the response body is shorter than `L + Nt`.
    #[error("response envelope is too short")]
    ResponseTooShort,
    /// E108: the response `Content-Type` is not `application/envelopeq-response`.
    #[error("response content type is not application/envelopeq-response")]
    WrongResponseContentType,
    /// E109: the response body is larger than the client's `max_response_size`.
    #[error("response envelope is larger than max_response_size")]
    ResponseTooLarge,
    /// E110: the response has a `Content-Encoding` other than `identity`.
    #[error("response envelope has a content encoding")]
    ResponseContentEncoding,
    /// E201: the request did not open, in the KEM or in the AEAD (one code for both, 2.5).
    #[error("request open failed")]
    OpenFailed,
    /// E202: the response did not open (2.5).
    #[error("response open failed")]
    ResponseOpenFailed,
    /// E203: the server public key is not valid for its KEM.
    #[error("server public key is not valid for its KEM")]
    InvalidPublicKey,
    /// E204: the secure random source failed.
    #[error("secure random source failed")]
    RandomnessFailed,
    /// E313: the server sent an unencrypted error response (`application/problem+json`, 2.6).
    #[error("server sent an unencrypted error response")]
    UnencryptedErrorResponse,
    /// E401: the request header (`meta`) is malformed.
    #[error("request header is malformed")]
    MalformedMeta,
}

impl EnvelopeError {
    /// Every variant, in code order.
    pub const ALL: [Self; 16] = [
        Self::WrongContentType,
        Self::TooLarge,
        Self::TooShort,
        Self::UnsupportedVersion,
        Self::UnsupportedSuite,
        Self::BoundValue,
        Self::ResponseTooShort,
        Self::WrongResponseContentType,
        Self::ResponseTooLarge,
        Self::ResponseContentEncoding,
        Self::OpenFailed,
        Self::ResponseOpenFailed,
        Self::InvalidPublicKey,
        Self::RandomnessFailed,
        Self::UnencryptedErrorResponse,
        Self::MalformedMeta,
    ];

    /// The stable code of the spec, for example `"E103"`.
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongContentType => "E101",
            Self::TooLarge => "E102",
            Self::TooShort => "E103",
            Self::UnsupportedVersion => "E104",
            Self::UnsupportedSuite => "E105",
            Self::BoundValue => "E106",
            Self::ResponseTooShort => "E107",
            Self::WrongResponseContentType => "E108",
            Self::ResponseTooLarge => "E109",
            Self::ResponseContentEncoding => "E110",
            Self::OpenFailed => "E201",
            Self::ResponseOpenFailed => "E202",
            Self::InvalidPublicKey => "E203",
            Self::RandomnessFailed => "E204",
            Self::UnencryptedErrorResponse => "E313",
            Self::MalformedMeta => "E401",
        }
    }
}

/// Result with [`EnvelopeError`].
pub type Result<T> = core::result::Result<T, EnvelopeError>;
