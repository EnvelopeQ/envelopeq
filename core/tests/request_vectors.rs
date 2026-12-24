//! Runs `test-vectors/v1/request.json` against the core (spec 5.3).
//!
//! Every vector is put in one group by its expected result and runs through steps 1 to 6 of
//! 1.3.5. The asserted counts make a vector added later fail instead of being skipped silently.
//!
//! The checks of 3.5 run on every vector that opens. The vectors have no output for signing, so
//! `seal_signed` (3.3.1) is checked by a round trip through `ServerContext`.

mod common;

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{Fixed, TestDevices, TestGuard, device_signatures, hex, request, server};
use envelopeq_core::__vector_tests::{check_device, check_meta, record_request};
use envelopeq_core::{
    BoundValues, Clock, ConfigError, DeviceKey, DeviceSignatures, EcdsaSigner, EnvelopeError,
    Insert, ManifestKey, Opened, Partition, Refusal, ReplayGuard, Request, RequestContext,
    Response, ServerConfig, ServerContext, ServerResponse, Suite, check_request, open,
    open_response, seal, seal_response, seal_signed,
};
use libcrux_ecdsa::{DigestAlgorithm, p256};
use serde_json::Value;

const VECTORS: &str = include_str!("../../test-vectors/v1/request.json");

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
enum Group {
    /// Opens and passes every check.
    Ok,
    /// Opens (step 7), then fails a chapter 3 check with a problem response.
    Problem,
    /// Fails at step 7.
    E201,
    /// Fails in steps 1 to 6 (E1xx, E310).
    BeforeOpen,
}

fn group(v: &Value) -> Group {
    let e = &v["expected"];
    match (e.get("error").and_then(Value::as_str), e.get("problem")) {
        (None, _) => Group::Ok,
        (Some(_), Some(_)) => Group::Problem,
        (Some("E201"), None) => Group::E201,
        (Some(_), None) => Group::BeforeOpen,
    }
}

#[test]
fn request_vectors() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let key = &file["server"]["keys"][0];
    let pk = hex(&key["public_key"]);
    let key_id: [u8; 16] = hex(&key["key_id"]).try_into().unwrap();
    let (keys, policy) = server(&file);
    let max = policy.max_envelope_size();

    let now = file["server"]["now"].as_u64().unwrap();
    let devices = TestDevices::new(&file);

    let mut counts = HashMap::new();
    // Results of steps 1 to 6 by code.
    let mut before_open: HashMap<&str, usize> = HashMap::new();
    // Results of 3.5 by code, or "ok".
    let mut checks: HashMap<&str, usize> = HashMap::new();
    for v in file["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let g = group(v);
        *counts.entry(g).or_insert(0) += 1;
        let body = hex(&v["body"]);
        let checked = check_request(&request(v, &body), &keys, &policy, now);
        if g == Group::BeforeOpen {
            let code = checked.err().map(|e| e.code());
            assert_eq!(code, v["expected"]["error"].as_str(), "{id}");
            *before_open.entry(code.unwrap()).or_default() += 1;
            continue;
        }
        let (parts, bound, key) = checked.unwrap_or_else(|e| panic!("{id}: steps 1 to 6: {e}"));
        let opened = open(&parts, key.private_key(), &bound);

        if g == Group::E201 {
            // Not unwrap_err: its panic would print the opened plaintext.
            assert!(
                matches!(opened, Err(EnvelopeError::OpenFailed)),
                "{id}: expected E201"
            );
            continue;
        }
        let seal_in = &v["seal"];
        let plaintext = hex(&seal_in["plaintext"]);
        let (pt, server_ctx) = opened.unwrap_or_else(|e| panic!("{id}: open: {e}"));
        assert!(*pt == plaintext, "{id}: opened plaintext differs");

        let (envelope, client_ctx) = seal(
            &pk,
            &key_id,
            Suite::XWingSha256Aes256Gcm,
            &bound,
            &plaintext,
            max,
            Fixed(hex(&seal_in["eseed"])),
        )
        .unwrap_or_else(|e| panic!("{id}: seal: {e}"));
        assert!(envelope == body, "{id}: sealed envelope differs from body");

        let expected = &v["expected"];
        let guard = TestGuard::new(&file, v);
        let want = expected.get("error").map_or("ok", |e| e.as_str().unwrap());
        *checks.entry(want).or_default() += 1;
        let result = check_meta(&pt, now, device_signatures(v))
            .and_then(|c| check_device(c, Some(&devices), keys.service(), &parts, &bound))
            .and_then(|a| record_request(&guard, keys.service(), a));
        match result {
            Ok((device_id, app_body)) => {
                assert_eq!(want, "ok", "{id}: passed 3.5");
                assert!(app_body == hex(&expected["body"]), "{id}: body differs");
                let want_id = &expected["device_id"];
                let want_id = (!want_id.is_null()).then(|| hex(want_id));
                assert!(
                    device_id.map(|d| d.to_vec()) == want_id,
                    "{id}: device_id differs"
                );
            }
            Err(e) => {
                assert_eq!(e.code(), want, "{id}");
                let (status, problem) = e
                    .problem(now)
                    .unwrap_or_else(|| panic!("{id}: no problem response"));
                assert_eq!(Some(u64::from(status)), expected["status"].as_u64(), "{id}");
                // Through the request's context, as the server sends it and the client reads it.
                let inner = b"application/envelopeq-problem+json";
                let mut nonce = Fixed(vec![7; 32]);
                let sealed = seal_response(&server_ctx, status, inner, &problem, &mut nonce)
                    .unwrap_or_else(|e| panic!("{id}: seal response: {e}"));
                let response = Response {
                    status,
                    content_type: Some(b"application/envelopeq-response"),
                    content_encoding: None,
                    envelopeq_content_type: Some(inner),
                    body: &sealed,
                };
                let read = open_response(&client_ctx, &response, max)
                    .unwrap_or_else(|e| panic!("{id}: open response: {e}"));
                assert!(
                    *read == expected["problem"].as_str().unwrap().as_bytes(),
                    "{id}: problem plaintext differs"
                );
            }
        }
    }
    let want = [
        (Group::Ok, 6),
        (Group::Problem, 20),
        (Group::E201, 5),
        (Group::BeforeOpen, 12),
    ];
    assert_eq!(counts, want.into_iter().collect(), "vector counts changed");
    let want = [
        ("E101", 3),
        ("E102", 1),
        ("E103", 2),
        ("E104", 1),
        ("E105", 1),
        ("E106", 3),
        ("E310", 1),
    ];
    assert_eq!(before_open, want.into(), "counts of steps 1 to 6 changed");
    let want = [
        ("ok", 6),
        ("E401", 4),
        ("E402", 3),
        ("E403", 2),
        ("E404", 3),
        ("E405", 6),
        ("E406", 1),
        ("E407", 1),
    ];
    assert_eq!(checks, want.into(), "counts of the 3.5 checks changed");
}

/// A software keystore: signs with its key, or refuses without one. Counts the calls.
struct Keystore(Option<p256::PrivateKey>, AtomicUsize);

impl EcdsaSigner for Keystore {
    fn sign(&self, tbs: &[u8]) -> Option<[u8; 64]> {
        self.1.fetch_add(1, Ordering::Relaxed);
        // A fixed nonce, for a test key only.
        let mut nonce = Fixed(vec![7; 32]);
        let key = self.0.as_ref()?;
        let sig = p256::rand::sign(DigestAlgorithm::Sha256, tbs, key, &mut nonce).ok()?;
        let (r, s) = sig.as_bytes();
        [*r, *s].concat().try_into().ok()
    }
}

/// The client side of `request.json`: its server key and first device.
struct Client {
    server: ManifestKey,
    device: DeviceKey,
    keystore: Keystore,
}

const METHOD: &[u8] = b"POST";
const TARGET: &[u8] = b"/v1/transfers";
const TYPE: &[u8] = b"application/json";
const PROBLEM: &[u8] = b"application/envelopeq-problem+json";
/// `request_id`, the randomness of ML-DSA and `eseed`.
const RANDOM: usize = 16 + 32 + 64;
/// Bytes that a signed envelope adds to the body: `hdr`, `enc`, `meta` and the tag.
const OVERHEAD: usize = 23 + 1120 + 3414 + 16;

impl Client {
    fn new(file: &Value) -> Self {
        let (key, device) = (&file["server"]["keys"][0], &file["device_keys"][0]);
        let array = |v: &Value| hex(v).try_into().unwrap_or_else(|_| panic!("length"));
        let seed: [u8; 32] = array(&device["mldsa_seed"]);
        let key_id = hex(&key["key_id"]).try_into();
        let device_key = DeviceKey::new(&hex(&device["ecdsa_public_key"]), seed.into());
        let private = p256::PrivateKey::try_from(&array(&device["ecdsa_private_key"]));
        Self {
            server: ManifestKey {
                public_key: hex(&key["public_key"]),
                key_id: key_id.unwrap_or_else(|_| panic!("not 16 bytes")),
                suite: Suite::XWingSha256Aes256Gcm,
                not_before: 0,
                not_after: u64::MAX,
            },
            device: device_key.unwrap_or_else(|_| panic!("device key")),
            keystore: Keystore(private.ok(), AtomicUsize::new(0)),
        }
    }

    /// The envelope, or the error.
    fn seal(
        &self,
        now: u64,
        body: &[u8],
        max: usize,
        random: usize,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let bound = BoundValues::new(METHOD, TARGET, TYPE)?;
        let rng = Fixed((0..random).map(|i| i as u8).collect());
        let (key, device) = (&self.server, &self.device);
        seal_signed(key, &bound, device, &self.keystore, now, body, max, rng).map(|r| r.0)
    }

    fn keystore_calls(&self) -> usize {
        self.keystore.1.load(Ordering::Relaxed)
    }
}

/// A clock that always gives this time.
struct At(u64);

impl Clock for At {
    fn now(&self) -> u64 {
        self.0
    }
}

/// The server of a request vector: that of `request.json`, with the vector's own settings.
fn config(file: &Value, vector: &Value) -> ServerConfig {
    let (keys, policy) = server(file);
    let now = file["server"]["now"].as_u64();
    ServerConfig {
        keys,
        policy,
        device_signatures: device_signatures(vector),
        replay_guard: Arc::new(TestGuard::new(file, vector)),
        devices: Some(Arc::new(TestDevices::new(file))),
        clock: Arc::new(At(now.unwrap_or_else(|| panic!("no now")))),
    }
}

/// The context of [`config`].
fn context(file: &Value, vector: &Value) -> ServerContext {
    ServerContext::new(config(file, vector)).unwrap_or_else(|_| panic!("server config"))
}

/// A server's response as the client receives it.
fn received(r: &ServerResponse) -> Response<'_> {
    Response {
        status: r.status,
        content_type: Some(r.content_type.as_bytes()),
        content_encoding: None,
        envelopeq_content_type: r.envelopeq_content_type.as_deref(),
        body: &r.body,
    }
}

/// The vector with this ID.
fn vector<'a>(file: &'a Value, id: &str) -> &'a Value {
    let mut vectors = file["vectors"].as_array().into_iter().flatten();
    let found = vectors.find(|v| v["id"] == id);
    found.unwrap_or_else(|| panic!("no vector {id}"))
}

/// Service, device ID (`None` for the unsigned partition), request ID, expiry.
type Entry = (Vec<u8>, Option<[u8; 16]>, [u8; 16], u64);

/// A guard that accepts everything and records what it was asked.
#[derive(Default)]
struct Recorder(Mutex<Vec<Entry>>);

impl ReplayGuard for Recorder {
    fn insert(&self, s: &[u8], p: Partition<'_>, id: &[u8; 16], expires_at: u64) -> Insert {
        let device = match p {
            Partition::Unsigned => None,
            Partition::Device(d) => Some(*d),
        };
        let mut entries = self.0.lock().unwrap_or_else(|_| panic!("poisoned"));
        entries.push((s.to_vec(), device, *id, expires_at));
        Insert::Inserted
    }
}

#[test]
fn a_signed_request_passes_every_server_check() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let client = Client::new(&file);
    let now = file["server"]["now"].as_u64().unwrap();
    for body in [&b"{}"[..], b""] {
        let max = OVERHEAD + body.len();
        let envelope = client.seal(now, body, max, RANDOM).unwrap();
        assert_eq!(envelope.len(), max);
        let request = Request {
            content_type: Some(b"application/envelopeq-request"),
            method: METHOD,
            target: TARGET,
            envelopeq_content_type: Some(TYPE),
            body: &envelope,
        };
        let guard = Arc::new(Recorder::default());
        let mut config = config(&file, vector(&file, "request-ok"));
        config.replay_guard = guard.clone();
        let context = ServerContext::new(config).unwrap();
        let opened = context.open(&request, false, &mut Fixed(vec![])).unwrap();
        assert!(opened.device_id() == Some(client.device.id()));
        assert!(opened.body() == body);
        // `request_id` is the first draw from the RNG.
        let id: [u8; 16] = std::array::from_fn(|i| i as u8);
        let service = file["service"].as_str().unwrap().as_bytes().to_vec();
        let want = (service, Some(*client.device.id()), id, now + 600);
        assert!(*guard.0.lock().unwrap() == [want]);
    }
}

#[test]
fn the_guard_is_not_asked_when_an_earlier_step_fails() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let mut refused = 0;
    for v in file["vectors"].as_array().unwrap() {
        // E403 and E407 are the guard's own answers.
        let want = match v["expected"]["error"].as_str() {
            None | Some("E403" | "E407") => continue,
            want => want,
        };
        let guard = Arc::new(Recorder::default());
        let mut config = config(&file, v);
        config.replay_guard = guard.clone();
        let context = ServerContext::new(config).unwrap();
        let body = hex(&v["body"]);
        let result = context.open(&request(v, &body), false, &mut Fixed(vec![7; 32]));
        let Refusal { error, response } = result.unwrap_err();
        assert_eq!(Some(error.code()), want, "{}", v["id"]);
        let expected = &v["expected"];
        assert_eq!(
            Some(response.status.into()),
            expected["status"].as_u64(),
            "{}",
            v["id"]
        );
        if let Some(body) = expected["body"].as_str() {
            assert!(response.body == body.as_bytes(), "{}: 2.6.1 body", v["id"]);
        }
        assert!(guard.0.lock().unwrap().is_empty(), "{}", v["id"]);
        refused += 1;
    }
    assert_eq!(refused, 34);
}

#[test]
fn a_route_can_only_make_the_service_stricter() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let open = |id, require_signature| {
        let v = vector(&file, id);
        let body = hex(&v["body"]);
        let context = context(&file, v);
        let mut rng = Fixed(vec![7; 32]);
        let result = context.open(&request(v, &body), require_signature, &mut rng);
        result.map_or_else(|r| r.error.code(), |_| "ok")
    };
    // Unsigned to an optional service, unsigned to a required one, signed.
    for (id, route_optional, route_required) in [
        ("request-ok-empty", "ok", "E406"),
        ("request-e406-unsigned", "E406", "E406"),
        ("request-ok", "ok", "ok"),
    ] {
        assert_eq!(open(id, false), route_optional, "{id}");
        assert_eq!(open(id, true), route_required, "{id}");
    }
}

/// A clock that is a second later at each reading.
struct Ticking(AtomicUsize);

impl Clock for Ticking {
    fn now(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed) as u64
    }
}

#[test]
fn open_reads_the_clock_once() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    // At time 0 both fail the time check: E402, whose response has the time.
    for id in ["request-ok", "request-ok-empty"] {
        let v = vector(&file, id);
        let body = hex(&v["body"]);
        let clock = Arc::new(Ticking(AtomicUsize::new(0)));
        let mut config = config(&file, v);
        config.clock = clock.clone();
        let context = ServerContext::new(config).unwrap();
        let result = context.open(&request(v, &body), false, &mut Fixed(vec![7; 32]));
        assert_eq!(result.unwrap_err().error, EnvelopeError::ClockSkew, "{id}");
        assert_eq!(clock.0.load(Ordering::Relaxed), 1, "{id}");
    }
}

#[test]
fn a_required_service_without_devices_does_not_start() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let start = |device_signatures| {
        let mut config = config(&file, vector(&file, "request-ok"));
        config.device_signatures = device_signatures;
        config.devices = None;
        ServerContext::new(config).err()
    };
    assert_eq!(start(DeviceSignatures::default()), Some(ConfigError));
    assert_eq!(start(DeviceSignatures::Optional), None);
}

#[test]
fn check_head_runs_steps_1_and_2() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let context = context(&file, vector(&file, "request-ok"));
    let max = context.max_envelope_size() as u64;
    let ours = Some(&b"application/envelopeq-request"[..]);
    for (content_type, length, want) in [
        (ours, None, None),
        (ours, Some(max), None),
        (ours, Some(max + 1), Some(("E102", 413))),
        (ours, Some(u64::MAX), Some(("E102", 413))),
        (None, Some(max + 1), Some(("E101", 415))),
        (Some(TYPE), None, Some(("E101", 415))),
    ] {
        let refusal = context.check_head(content_type, length).err();
        let got = refusal.map(|r| (r.error.code(), r.response.status));
        assert_eq!(got, want, "{length:?}");
    }
}

/// `request-ok`, opened by the server, and the context that its client opens the response with.
fn opened(file: &Value) -> Result<(Opened, RequestContext), EnvelopeError> {
    let v = vector(file, "request-ok");
    let body = hex(&v["body"]);
    let request = request(v, &body);
    let context = context(file, v);
    let opened = context.open(&request, false, &mut Fixed(vec![]));
    let (keys, policy) = server(file);
    let (parts, bound, key) = check_request(&request, &keys, &policy, 0)?;
    let (_, client) = open(&parts, key.private_key(), &bound)?;
    Ok((opened.map_err(|r| r.error)?, client))
}

#[test]
fn a_response_that_cannot_be_sent_becomes_a_sealed_500() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let (opened, client) = opened(&file).unwrap();
    for (status, content_type, sent) in [
        (200, TYPE, true),
        (200, b"", true),
        (200, &[b'a'; 256], true),
        (599, TYPE, true),
        (200, &[b'a'; 257], false),
        (200, b"text/plain\r\nX-Injected: 1", false),
        (403, PROBLEM, false),
        (0, TYPE, false),
        (199, TYPE, false),
        (204, TYPE, false),
        (205, TYPE, false),
        (304, TYPE, false),
        (600, TYPE, false),
    ] {
        let name = format!("{status}, a type of {} bytes", content_type.len());
        let mut rng = Fixed(vec![7; 32]);
        let response = opened.seal(status, content_type, b"result", &mut rng);
        let response = response.unwrap();
        let read = open_response(&client, &received(&response), 1024)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let inner = response.envelopeq_content_type.as_deref();
        if sent {
            assert_eq!(response.status, status, "{name}");
            assert!(inner.unwrap_or_default() == content_type, "{name}");
            assert!(*read == b"result", "{name}");
        } else {
            assert_eq!(response.status, 500, "{name}");
            assert!(inner.is_none() && read.is_empty(), "{name}");
        }
    }
}

#[test]
fn a_failing_rng_gives_the_unencrypted_e204() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let mut short = Fixed(vec![0; 31]);
    let sealing = opened(&file)
        .unwrap()
        .0
        .seal(200, TYPE, b"result", &mut short);
    let v = vector(&file, "request-e406-unsigned");
    let body = hex(&v["body"]);
    let context = context(&file, v);
    let refusing = context.open(&request(v, &body), false, &mut short);
    for refusal in [sealing.err(), refusing.err()] {
        let Refusal { error, response } = refusal.unwrap();
        assert_eq!(error, EnvelopeError::RandomnessFailed);
        assert_eq!(response.status, 500);
        assert_eq!(response.content_type, "application/problem+json");
        assert!(response.envelopeq_content_type.is_none());
        assert!(response.body == br#"{"status":500,"code":"E204"}"#);
    }
}

#[test]
fn the_context_types_are_send_and_print_no_data() {
    fn print<T: Send + Debug>(value: &T) -> String {
        format!("{value:?}")
    }
    fn is_sync<T: Sync>(_: &T) {}
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let v = vector(&file, "request-e406-unsigned");
    let context = context(&file, v);
    is_sync(&context);
    assert_eq!(print(&context), "ServerContext { .. }");

    let (opened, _) = opened(&file).unwrap();
    let len = opened.body().len();
    assert_eq!(print(&opened), format!("Opened {{ body_len: {len}, .. }}"));

    let body = hex(&v["body"]);
    let refused = context.open(&request(v, &body), false, &mut Fixed(vec![7; 32]));
    let refusal = refused.unwrap_err();
    let len = refusal.response.body.len();
    let response = format!("ServerResponse {{ status: 403, body_len: {len}, .. }}");
    let want = format!("Refusal {{ error: SignatureRequired, response: {response} }}");
    assert_eq!(print(&refusal), want);
}

#[test]
fn a_request_that_cannot_be_signed_is_not_sealed() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let mut client = Client::new(&file);
    let max = OVERHEAD + 2;
    // Too large, or no randomness for one of the three draws: the keystore is not asked.
    for (body, random, want) in [
        (&b"{ }"[..], RANDOM, EnvelopeError::TooLarge),
        (b"{}", 15, EnvelopeError::RandomnessFailed),
        (b"{}", 47, EnvelopeError::RandomnessFailed),
        (b"{}", RANDOM - 1, EnvelopeError::RandomnessFailed),
    ] {
        assert!(
            client.seal(0, body, max, random).err() == Some(want),
            "{want:?} {random}"
        );
    }
    let late = client.seal(1 << 63, b"{}", max, RANDOM).err();
    assert_eq!(late, Some(EnvelopeError::MalformedMeta));
    assert_eq!(client.keystore_calls(), 0);
    client.keystore.0 = None;
    let refused = client.seal(0, b"{}", max, RANDOM).err();
    assert_eq!(refused, Some(EnvelopeError::SigningFailed));
    assert_eq!(client.keystore_calls(), 1);
}
