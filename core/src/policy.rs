//! The server's policy and keys (spec 2.3.5, 2.4.3) and its checks before the open: 1.3.5
//! steps 1 to 6. No cryptography except the `key_id` hash when keys are loaded.

use core::fmt;

use zeroize::Zeroizing;

use crate::codec::{BoundValues, KEY_ID_LEN, RequestParts, Suite, VERSION, parse_request};
use crate::error::{ConfigError, EnvelopeError};
use crate::manifest::{Policy, key_id};

impl Policy {
    /// The policy a server is configured with (2.4.3). A value outside the floor
    /// ([`Policy::FLOOR`]) is a [`ConfigError`], and so is one that no request or manifest
    /// could meet: no suite, a zero, or a `min_version` above [`VERSION`].
    ///
    /// Version 1 is the only format version, so `min_version` is always 1 here and the
    /// version check of [`parse_request`] (E104) covers it.
    ///
    /// ```
    /// use envelopeq_core::{ConfigError, Policy};
    ///
    /// let suites = Policy::FLOOR.suites().to_vec();
    /// let policy = Policy::server(&suites, 1, 8192, 86_400).unwrap();
    /// assert_eq!(policy.max_envelope_size(), 8192);
    /// assert_eq!(Policy::server(&suites, 1, 1_048_577, 86_400), Err(ConfigError));
    /// ```
    pub fn server(
        suites: &[Suite],
        min_version: u8,
        max_envelope_size: u32,
        max_lifetime: u32,
    ) -> Result<Self, ConfigError> {
        let floor = Self::FLOOR;
        if suites.is_empty()
            || !suites.iter().all(|s| floor.suites.contains(s))
            || !(floor.min_version..=VERSION).contains(&min_version)
            || !(1..=floor.max_envelope_size).contains(&max_envelope_size)
            || !(1..=floor.max_lifetime).contains(&max_lifetime)
        {
            return Err(ConfigError);
        }
        Ok(Self {
            suites: suites.to_vec().into(),
            min_version,
            max_envelope_size,
            max_lifetime,
        })
    }
}

/// A key pair of the server for one service (2.3.5). [`ServerKeys::new`] checks its `key_id`.
/// `Debug` prints the key ID and the suite IDs only.
pub struct ServerKey {
    key_id: [u8; KEY_ID_LEN],
    /// The suite IDs, as in `hdr`.
    suite: [u8; 6],
    public_key: Vec<u8>,
    private_key: Zeroizing<Vec<u8>>,
    accept_until: u64,
}

impl ServerKey {
    /// A key as a manifest of the service lists it, with its private key. A public or
    /// private key that does not have the length of the suite's KEM is a [`ConfigError`].
    ///
    /// `accept_until` is the last second at which the server accepts the key, Unix seconds:
    /// `expires_at` + [`SKEW`](crate::SKEW) of the latest manifest of the service that lists it.
    /// A wrong unit is not detected: with milliseconds the key in effect never expires.
    ///
    /// It does not check that the private key belongs to the public key: with a wrong one every
    /// request to this key fails with E201.
    pub fn new(
        suite: Suite,
        public_key: Vec<u8>,
        private_key: Zeroizing<Vec<u8>>,
        key_id: [u8; KEY_ID_LEN],
        accept_until: u64,
    ) -> Result<Self, ConfigError> {
        if public_key.len() != suite.npk() || private_key.len() != suite.nsk() {
            return Err(ConfigError);
        }
        Ok(Self {
            key_id,
            suite: suite.ids(),
            public_key,
            private_key,
            accept_until,
        })
    }

    /// The private key, for [`open`](crate::open). Never log it.
    pub fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}

impl fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKey")
            .field("key_id", &self.key_id)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// The keys the server accepts for one service (2.3.5). A server of several services has one
/// set for each, and uses the set of the service that the request is for.
#[derive(Debug)]
pub struct ServerKeys {
    service: Vec<u8>,
    keys: Vec<ServerKey>,
}

impl ServerKeys {
    /// Checks the keys of `service`. It is a [`ConfigError`] if `service` is not 1 to 255
    /// bytes, if a `key_id` is not the one of 2.2 for this service and key, or if two keys have
    /// the same `key_id`. The server then must not start.
    ///
    /// To revoke a key, leave it out of the set: a request to it is then E310.
    pub fn new(service: &[u8], keys: Vec<ServerKey>) -> Result<Self, ConfigError> {
        if !(1..=255).contains(&service.len()) {
            return Err(ConfigError);
        }
        for (i, k) in keys.iter().enumerate() {
            if k.key_id != key_id(service, &k.suite, &k.public_key)
                || keys[..i].iter().any(|other| other.key_id == k.key_id)
            {
                return Err(ConfigError);
            }
        }
        Ok(Self {
            service: service.to_vec(),
            keys,
        })
    }

    /// The service of these keys. The checks after the open use this value for the service of
    /// a request, never one from the route or a header (3.4).
    pub fn service(&self) -> &[u8] {
        &self.service
    }
}

/// A received request, as the server's HTTP layer hands it to [`check_request`]. A header
/// that is absent is `None`. `Debug` prints only lengths (1.7).
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// The `Content-Type` header value.
    pub content_type: Option<&'a [u8]>,
    /// The method, byte-exact (1.3.3).
    pub method: &'a [u8],
    /// The request target, byte-exact (1.3.3).
    pub target: &'a [u8],
    /// The `EnvelopeQ-Content-Type` header value.
    pub envelopeq_content_type: Option<&'a [u8]>,
    /// The body after transfer decoding.
    pub body: &'a [u8],
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method_len", &self.method.len())
            .field("target_len", &self.target.len())
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Runs steps 1 to 6 of 1.3.5 in order and stops at the first failure: `Content-Type` (E101),
/// size (E102), layout, version and suite (E103 to E105), bound values (E106), then the key and
/// its suite (2.4.4): E310, E311, E312.
///
/// `keys` is the set of the service that the request is for, `policy` comes from
/// [`Policy::server`] and `now` is the time of the server's [`Clock`](crate::Clock). Step 7 is
/// [`open`](crate::open) with the returned parts, [`ServerKey::private_key`] and bound values.
///
/// The checks of 3.5 (request header, time, device signature, replay) must pass after the open
/// and before the request has any side effect: this function and `open` alone give no replay
/// protection. [`ServerContext::open`](crate::ServerContext::open) runs them all.
///
/// The integration also checks the size against `Content-Length` and while it reads the body,
/// before the whole body is in memory.
///
/// ```
/// use envelopeq_core::{EnvelopeError, Policy, Request, ServerKeys, check_request};
///
/// let keys = ServerKeys::new(b"api.example", vec![]).unwrap();
/// let request = Request {
///     content_type: Some(b"application/json"),
///     method: b"POST",
///     target: b"/v1/transfers",
///     envelopeq_content_type: None,
///     body: b"",
/// };
/// let err = check_request(&request, &keys, &Policy::FLOOR, 1_800_000_000).unwrap_err();
/// assert_eq!(err, EnvelopeError::WrongContentType);
/// ```
pub fn check_request<'a, 'k>(
    request: &Request<'a>,
    keys: &'k ServerKeys,
    policy: &Policy,
    now: u64,
) -> Result<(RequestParts<'a>, BoundValues<'a>, &'k ServerKey), EnvelopeError> {
    // Step 1.
    check_content_type(request.content_type)?;
    // Steps 2 to 4.
    let parts = parse_request(request.body, policy.max_envelope_size())?;
    // `Policy::server` rules this out, but a client's effective policy can have it (2.4.2).
    // For such a policy the order does not hold: an unknown suite (E105) or a short body (E103
    // of step 4) comes before this E104.
    if policy.min_version() > VERSION {
        return Err(EnvelopeError::UnsupportedVersion);
    }
    // Step 5. An absent header is the empty value.
    let content_type = request.envelopeq_content_type.unwrap_or_default();
    let bound = BoundValues::new(request.method, request.target, content_type)?;
    // Step 6.
    let key = keys
        .keys
        .iter()
        .find(|k| k.key_id == *parts.key_id && now <= k.accept_until)
        .ok_or(EnvelopeError::UnknownKeyId)?;
    if parts.suite.ids() != key.suite {
        return Err(EnvelopeError::SuiteKeyMismatch);
    }
    if !policy.suites().contains(&parts.suite) {
        return Err(EnvelopeError::SuiteNotAllowed);
    }
    Ok((parts, bound, key))
}

/// Step 1 of 1.3.5: the type is byte-exact, without parameters (E101).
pub(crate) fn check_content_type(content_type: Option<&[u8]>) -> Result<(), EnvelopeError> {
    if content_type != Some(b"application/envelopeq-request") {
        return Err(EnvelopeError::WrongContentType);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{MAX_ENVELOPE_SIZE, encode_header};
    use EnvelopeError as E;

    const NOW: u64 = 1_800_000_000;
    const SERVICE: &[u8] = b"api.example";
    const XWING: Suite = Suite::XWingSha256Aes256Gcm;
    /// Not a suite of 1.2: format version 1 has one suite, so E311 needs a made-up one.
    const OTHER: [u8; 6] = [0xff, 0xff, 0, 1, 0, 2];
    /// The smallest valid envelope: `23 + Nenc + Nt`.
    const MIN: usize = 1159;

    /// A key whose public key is `n` repeated, with the right `key_id` for `service`.
    fn key(service: &[u8], n: u8) -> ServerKey {
        let public_key = vec![n; XWING.npk()];
        let id = key_id(service, &XWING.ids(), &public_key);
        ServerKey::new(XWING, public_key, vec![0xa5; 32].into(), id, NOW).unwrap()
    }

    fn keys() -> ServerKeys {
        ServerKeys::new(SERVICE, vec![key(SERVICE, 1), key(SERVICE, 2)]).unwrap()
    }

    /// An envelope of `len` bytes to the key `k`.
    fn envelope(k: &ServerKey, len: usize) -> Vec<u8> {
        let mut body = encode_header(&k.key_id, XWING).to_vec();
        body.resize(len, 0x5a);
        body
    }

    fn request(body: &[u8]) -> Request<'_> {
        Request {
            content_type: Some(b"application/envelopeq-request"),
            method: b"POST",
            target: b"/v1/transfers",
            envelopeq_content_type: Some(b"application/json"),
            body,
        }
    }

    /// The error of `check_request`, or `None` if it passes.
    fn check(r: &Request<'_>, keys: &ServerKeys, policy: &Policy, now: u64) -> Option<E> {
        check_request(r, keys, policy, now).err()
    }

    #[test]
    fn server_policy_stays_within_the_floor() {
        let f = Policy::FLOOR;
        let (size, life) = (f.max_envelope_size, f.max_lifetime);
        assert_eq!(Policy::server(&[XWING], 1, size, life), Ok(f));
        let strict = Policy::server(&[XWING], 1, 1, 1).unwrap();
        assert_eq!((strict.max_envelope_size(), strict.max_lifetime()), (1, 1));
        for (suites, min_version, size, life) in [
            (&[][..], 1, size, life),
            (&[XWING], 0, size, life),
            (&[XWING], VERSION + 1, size, life),
            (&[XWING], 1, 0, life),
            (&[XWING], 1, size + 1, life),
            (&[XWING], 1, size, 0),
            (&[XWING], 1, size, life + 1),
        ] {
            let policy = Policy::server(suites, min_version, size, life);
            assert_eq!(policy, Err(ConfigError), "{min_version} {size} {life}");
        }
    }

    #[test]
    fn server_keys_are_checked_when_loaded() {
        let load = |service: &[u8], keys| ServerKeys::new(service, keys).err();
        assert_eq!(load(SERVICE, vec![key(SERVICE, 1), key(SERVICE, 2)]), None);

        let mut wrong_id = key(SERVICE, 1);
        wrong_id.key_id[15] ^= 1;
        let twice = vec![key(SERVICE, 1), key(SERVICE, 2), key(SERVICE, 1)];
        let long = [b'a'; 256];
        for (service, keys) in [
            (SERVICE, vec![wrong_id]),
            (SERVICE, vec![key(b"b.example", 1)]),
            (SERVICE, twice),
            (b"", vec![key(b"", 1)]),
            (&long, vec![key(&long, 1)]),
        ] {
            assert_eq!(load(service, keys), Some(ConfigError));
        }
        assert_eq!(load(&long[..255], vec![key(&long[..255], 1)]), None);

        for len in [0, 1215, 1217] {
            let key = ServerKey::new(XWING, vec![1; len], vec![0; 32].into(), [0; 16], NOW);
            assert_eq!(key.err(), Some(ConfigError), "{len}");
        }
        for len in [0, 31, 33] {
            let key = ServerKey::new(XWING, vec![1; 1216], vec![0; len].into(), [0; 16], NOW);
            assert_eq!(key.err(), Some(ConfigError), "{len}");
        }
    }

    /// The `key_id` here is not computed by this crate.
    #[test]
    fn vector_key_loads_for_its_service() {
        let file = include_str!("../../test-vectors/v1/request.json");
        let file: serde_json::Value = serde_json::from_str(file).unwrap();
        let hex = |name: &str| -> Vec<u8> {
            let s = file["server"]["keys"][0][name].as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let load = |service: &[u8]| {
            let id = hex("key_id").try_into().unwrap();
            let sk = hex("private_key").into();
            let key = ServerKey::new(XWING, hex("public_key"), sk, id, NOW).unwrap();
            ServerKeys::new(service, vec![key])
        };
        let service = file["service"].as_str().unwrap().as_bytes();
        assert_eq!(load(service).unwrap().service(), service);
        assert_eq!(load(b"b.example").err(), Some(ConfigError));
    }

    #[test]
    fn policy_above_this_version_rejects_every_request() {
        let mut policy = Policy::FLOOR;
        policy.min_version = VERSION + 1;
        let body = envelope(&key(SERVICE, 1), MIN);
        let e = check(&request(&body), &keys(), &policy, NOW);
        assert_eq!(e, Some(E::UnsupportedVersion));
    }

    #[test]
    fn content_type_is_byte_exact() {
        let (keys, body) = (keys(), envelope(&key(SERVICE, 1), MIN));
        let bad = Some(E::WrongContentType);
        for (content_type, want) in [
            (Some(&b"application/envelopeq-request"[..]), None),
            (Some(b"application/envelopeq-request; charset=utf-8"), bad),
            (Some(b"Application/EnvelopeQ-Request"), bad),
            (Some(b"text/plain"), bad),
            (None, bad),
        ] {
            let r = Request {
                content_type,
                ..request(&body)
            };
            assert_eq!(check(&r, &keys, &Policy::FLOOR, NOW), want);
        }
    }

    #[test]
    fn size_limit_is_the_servers() {
        let (keys, k) = (keys(), key(SERVICE, 1));
        let strict = Policy::server(&[XWING], 1, 2000, 1).unwrap();
        for (policy, max) in [(&strict, 2000), (&Policy::FLOOR, MAX_ENVELOPE_SIZE)] {
            let body = envelope(&k, max + 1);
            assert_eq!(check(&request(&body[..max]), &keys, policy, NOW), None);
            let over = check(&request(&body), &keys, policy, NOW);
            assert_eq!(over, Some(E::TooLarge));
        }
    }

    #[test]
    fn key_must_be_known_and_accepted_now() {
        let (keys, floor) = (keys(), Policy::FLOOR);
        let mine = envelope(&key(SERVICE, 2), MIN);
        let (parts, bound, found) = check_request(&request(&mine), &keys, &floor, NOW).unwrap();
        assert_eq!(found.key_id, key(SERVICE, 2).key_id);
        assert_eq!(parts.key_id, &found.key_id);
        assert!(found.private_key() == [0xa5; 32]);
        assert!(bound == BoundValues::new(b"POST", b"/v1/transfers", b"application/json").unwrap());

        let late = check(&request(&mine), &keys, &floor, NOW + 1);
        assert_eq!(late, Some(E::UnknownKeyId));
        // The same key pair in service B has another ID (2.3.5).
        for other in [key(SERVICE, 3), key(b"b.example", 1)] {
            let body = envelope(&other, MIN);
            let unknown = check(&request(&body), &keys, &floor, NOW);
            assert_eq!(unknown, Some(E::UnknownKeyId));
        }
    }

    #[test]
    fn absent_inner_content_type_is_the_empty_value() {
        let (keys, body) = (keys(), envelope(&key(SERVICE, 1), MIN));
        let r = Request {
            envelopeq_content_type: None,
            ..request(&body)
        };
        let (_, bound, _) = check_request(&r, &keys, &Policy::FLOOR, NOW).unwrap();
        assert!(bound == BoundValues::new(b"POST", b"/v1/transfers", b"").unwrap());
    }

    /// Starts with a request that every step rejects and repairs one step at a time.
    #[test]
    fn checks_run_in_spec_order() {
        let mut k = key(SERVICE, 1);
        k.suite = OTHER;
        let mut keys = keys();
        keys.keys = vec![k];
        let mut policy = Policy::server(&[XWING], 1, 1200, 1).unwrap();
        policy.suites = vec![].into();

        let mut body = envelope(&key(SERVICE, 3), 1201);
        body[0] = 2;
        body[17..23].copy_from_slice(&OTHER);
        let good = request(&[]);
        let mut r = Request {
            content_type: None,
            method: b"",
            ..good
        };
        let run = |r: Request<'_>, body: &[u8], keys: &ServerKeys, policy: &Policy| {
            check(&Request { body, ..r }, keys, policy, NOW)
        };
        assert_eq!(run(r, &body, &keys, &policy), Some(E::WrongContentType));
        r.content_type = good.content_type;
        assert_eq!(run(r, &body, &keys, &policy), Some(E::TooLarge));
        body.truncate(22);
        assert_eq!(run(r, &body, &keys, &policy), Some(E::TooShort));
        body.push(2);
        assert_eq!(run(r, &body, &keys, &policy), Some(E::UnsupportedVersion));
        body[0] = VERSION;
        assert_eq!(run(r, &body, &keys, &policy), Some(E::UnsupportedSuite));
        body[17..23].copy_from_slice(&XWING.ids());
        assert_eq!(run(r, &body, &keys, &policy), Some(E::TooShort));
        body.resize(MIN, 0);
        assert_eq!(run(r, &body, &keys, &policy), Some(E::BoundValue));
        r.method = good.method;
        assert_eq!(run(r, &body, &keys, &policy), Some(E::UnknownKeyId));
        body[1..17].copy_from_slice(&key(SERVICE, 1).key_id);
        assert_eq!(run(r, &body, &keys, &policy), Some(E::SuiteKeyMismatch));
        keys.keys[0].suite = XWING.ids();
        assert_eq!(run(r, &body, &keys, &policy), Some(E::SuiteNotAllowed));
        assert_eq!(run(r, &body, &keys, &Policy::FLOOR), None);
    }

    #[test]
    fn debug_shows_no_private_key_and_no_request_bytes() {
        let shown = format!("{:?}", keys());
        assert!(shown.contains("key_id") && !shown.contains("165, 165"));
        assert!(!shown.contains("private") && !shown.contains("public"));

        let shown = format!("{:?}", request(&[0x5a; 40]));
        let want = "Request { method_len: 4, target_len: 13, body_len: 40, .. }";
        assert_eq!(shown, want);
    }
}
