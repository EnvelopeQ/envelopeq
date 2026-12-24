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
    /// E301: the manifest is malformed: its size, version or layout.
    #[error("manifest is malformed")]
    MalformedManifest,
    /// E302: the manifest signer is not a configured signer.
    #[error("manifest signer is not configured")]
    UnknownSigner,
    /// E303: a manifest signature does not verify.
    #[error("manifest signature does not verify")]
    ManifestSignature,
    /// E304: the manifest is not yet valid, or it has expired.
    #[error("manifest is not valid now")]
    ManifestNotValidNow,
    /// E305: the manifest has a lower `serial` than the stored one, or the same `serial` and
    /// another payload.
    #[error("manifest is older than the accepted one")]
    ManifestRollback,
    /// E306: the manifest lifetime is above the effective `max_lifetime`.
    #[error("manifest lifetime is too long")]
    ManifestLifetime,
    /// E307: a `key_id` in the manifest does not match its key.
    #[error("key ID does not match its key")]
    KeyIdMismatch,
    /// E308: no key of the manifest is usable, or its policy excludes this format version.
    #[error("no usable server key in the manifest")]
    NoUsableKey,
    /// E309: the manifest is for another service than the configured one.
    #[error("manifest is for another service")]
    WrongService,
    /// E310: the `key_id` is not one the server accepts now.
    #[error("unknown key ID")]
    UnknownKeyId,
    /// E311: the suite IDs of the request are not the suite of its key.
    #[error("suite does not match the key")]
    SuiteKeyMismatch,
    /// E312: the server policy does not allow the suite.
    #[error("suite is not allowed by the server policy")]
    SuiteNotAllowed,
    /// E313: the server sent an unencrypted error response (`application/problem+json`, 2.6).
    #[error("server sent an unencrypted error response")]
    UnencryptedErrorResponse,
    /// E401: the request header (`meta`) is malformed.
    #[error("request header is malformed")]
    MalformedMeta,
    /// E402: the request `timestamp` is more than `SKEW` from the server clock.
    #[error("request timestamp is too far from the server clock")]
    ClockSkew,
    /// E403: the `request_id` was already accepted for this service.
    #[error("request was already accepted")]
    Replay,
    /// E404: the device is unknown or revoked, or its keys do not match its `device_id`.
    #[error("unknown device")]
    UnknownDevice,
    /// E405: a device signature does not verify. It never says which of the two (3.5).
    #[error("device signature does not verify")]
    DeviceSignature,
    /// E406: a device signature is required, but the request is unsigned.
    #[error("device signature required")]
    SignatureRequired,
    /// E407: the `ReplayGuard` cannot answer.
    #[error("replay guard is unavailable")]
    ReplayGuardUnavailable,
    /// E408: the device keys cannot be used, so the request is not sealed (3.3.1).
    #[error("signing with the device keys failed")]
    SigningFailed,
}

impl EnvelopeError {
    /// Every variant, in code order.
    pub const ALL: [Self; 35] = [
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
        Self::MalformedManifest,
        Self::UnknownSigner,
        Self::ManifestSignature,
        Self::ManifestNotValidNow,
        Self::ManifestRollback,
        Self::ManifestLifetime,
        Self::KeyIdMismatch,
        Self::NoUsableKey,
        Self::WrongService,
        Self::UnknownKeyId,
        Self::SuiteKeyMismatch,
        Self::SuiteNotAllowed,
        Self::UnencryptedErrorResponse,
        Self::MalformedMeta,
        Self::ClockSkew,
        Self::Replay,
        Self::UnknownDevice,
        Self::DeviceSignature,
        Self::SignatureRequired,
        Self::ReplayGuardUnavailable,
        Self::SigningFailed,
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
            Self::MalformedManifest => "E301",
            Self::UnknownSigner => "E302",
            Self::ManifestSignature => "E303",
            Self::ManifestNotValidNow => "E304",
            Self::ManifestRollback => "E305",
            Self::ManifestLifetime => "E306",
            Self::KeyIdMismatch => "E307",
            Self::NoUsableKey => "E308",
            Self::WrongService => "E309",
            Self::UnknownKeyId => "E310",
            Self::SuiteKeyMismatch => "E311",
            Self::SuiteNotAllowed => "E312",
            Self::UnencryptedErrorResponse => "E313",
            Self::MalformedMeta => "E401",
            Self::ClockSkew => "E402",
            Self::Replay => "E403",
            Self::UnknownDevice => "E404",
            Self::DeviceSignature => "E405",
            Self::SignatureRequired => "E406",
            Self::ReplayGuardUnavailable => "E407",
            Self::SigningFailed => "E408",
        }
    }

    /// The encrypted error response of 3.8 for a failure in 3.5: the HTTP status of 3.9 and
    /// the exact plaintext. `None` for a code that has no such response.
    ///
    /// The server seals it with [`seal_response`](crate::seal_response) and the content type
    /// `application/envelopeq-problem+json`. `server_now` is sent only with E402.
    ///
    /// ```
    /// use envelopeq_core::EnvelopeError;
    ///
    /// let (status, plaintext) = EnvelopeError::Replay.problem(0).unwrap();
    /// assert_eq!(status, 409);
    /// assert_eq!(plaintext, br#"{"status":409,"code":"E403"}"#);
    /// ```
    pub fn problem(self, server_now: u64) -> Option<(u16, Vec<u8>)> {
        let status: u16 = match self {
            Self::MalformedMeta | Self::ClockSkew => 400,
            Self::Replay => 409,
            Self::UnknownDevice | Self::DeviceSignature | Self::SignatureRequired => 403,
            Self::ReplayGuardUnavailable => 503,
            _ => return None,
        };
        let now = match self {
            Self::ClockSkew => format!(r#","now":{server_now}"#),
            _ => String::new(),
        };
        let code = self.code();
        let plaintext = format!(r#"{{"status":{status},"code":"{code}"{now}}}"#);
        Some((status, plaintext.into_bytes()))
    }

    /// The unencrypted error response of 2.6.1: the HTTP status and the exact body.
    pub(crate) fn unencrypted_problem(self) -> (u16, Vec<u8>) {
        let status: u16 = match self {
            Self::WrongContentType => 415,
            Self::TooLarge => 413,
            Self::RandomnessFailed => 500,
            _ => 400,
        };
        let code = self.code();
        let body = format!(r#"{{"status":{status},"code":"{code}"}}"#);
        (status, body.into_bytes())
    }
}

/// The caller's configuration is not valid, for example a [`Signer`](crate::Signer) key.
///
/// It is found when the configuration is loaded, not in a request or a response, so it has no
/// spec code (2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("invalid configuration")]
pub struct ConfigError;

/// Result with [`EnvelopeError`].
pub type Result<T> = core::result::Result<T, EnvelopeError>;

#[cfg(test)]
mod tests {
    use super::EnvelopeError as E;

    #[test]
    fn problem_is_byte_exact_and_only_for_3_5() {
        let skew = |now: u64| format!(r#"{{"status":400,"code":"E402","now":{now}}}"#);
        for (e, now, status, want) in [
            (E::MalformedMeta, 5, 400, r#"{"status":400,"code":"E401"}"#),
            (
                E::ClockSkew,
                0,
                400,
                r#"{"status":400,"code":"E402","now":0}"#,
            ),
            (
                E::ClockSkew,
                (1 << 63) - 1,
                400,
                &skew(9_223_372_036_854_775_807),
            ),
            (E::Replay, 5, 409, r#"{"status":409,"code":"E403"}"#),
            (E::UnknownDevice, 5, 403, r#"{"status":403,"code":"E404"}"#),
            (
                E::DeviceSignature,
                5,
                403,
                r#"{"status":403,"code":"E405"}"#,
            ),
            (
                E::SignatureRequired,
                5,
                403,
                r#"{"status":403,"code":"E406"}"#,
            ),
            (
                E::ReplayGuardUnavailable,
                5,
                503,
                r#"{"status":503,"code":"E407"}"#,
            ),
        ] {
            assert_eq!(e.problem(now), Some((status, want.as_bytes().to_vec())));
        }
        // E401 to E407. E408 is a client error and never goes on the wire.
        for e in E::ALL {
            let has_response = ("E401"..="E407").contains(&e.code());
            assert_eq!(e.problem(5).is_some(), has_response, "{e:?}");
        }
    }
}
