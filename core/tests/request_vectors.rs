//! Runs `test-vectors/v1/request.json` against the core (spec 5.3).
//!
//! Every vector is put in one group by its expected result and runs through steps 1 to 6 of
//! 1.3.5. The asserted counts make a vector added later fail instead of being skipped silently.
//!
//! The checks of 3.5 run on every vector that opens. The vectors have no output for signing, so
//! `seal_signed` (3.3.1) is checked by a round trip through the same server checks.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Fixed, TestDevices, TestGuard, device_signatures, hex, request, server};
use envelopeq_core::__vector_tests::{DeviceSignatures, check_device, check_meta, record_request};
use envelopeq_core::{
    BoundValues, DeviceKey, EcdsaSigner, EnvelopeError, ManifestKey, Request, Response, Suite,
    check_request, open, open_response, seal, seal_response, seal_signed,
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

#[test]
fn a_signed_request_passes_every_server_check() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let client = Client::new(&file);
    let (keys, policy) = server(&file);
    let now = file["server"]["now"].as_u64().unwrap();
    let devices = TestDevices::new(&file);
    let vectors = file["vectors"].as_array().unwrap();
    let ok = vectors.iter().find(|v| v["id"] == "request-ok").unwrap();
    for body in [&b"{}"[..], b""] {
        let guard = TestGuard::new(&file, ok);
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
        let (parts, bound, key) = check_request(&request, &keys, &policy, now).unwrap();
        let (pt, _) = open(&parts, key.private_key(), &bound).unwrap_or_else(|e| panic!("{e}"));
        // `request_id` is the first draw from the RNG.
        assert!(pt[9..25] == (0..16).collect::<Vec<u8>>());
        let (device_id, app_body) = check_meta(&pt, now, DeviceSignatures::Required)
            .and_then(|c| check_device(c, Some(&devices), keys.service(), &parts, &bound))
            .and_then(|a| record_request(&guard, keys.service(), a))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(device_id == Some(client.device.id()));
        assert!(app_body == body);
    }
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
