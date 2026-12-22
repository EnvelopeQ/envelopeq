//! Runs `test-vectors/v1/request.json` against the core (spec 5.3).
//!
//! Every vector is put in one group by its expected result. A group that no task covers yet
//! is counted but not run; its task (T2.1 codec, T2.4 manifest, T2.7 device) adds a case
//! here. The asserted counts make a vector added later fail instead of being skipped
//! silently.
//!
//! The checks of 3.5 run on every vector that opens. A signed request that passes steps 1 to
//! 3 stops there and is counted: step 4 is T2.7 (#18).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use envelopeq_core::__vector_tests::{DeviceSignatures, check_meta, record_request};
use envelopeq_core::{
    BoundValues, EnvelopeError, Insert, Partition, ReplayGuard, Response, Suite, open,
    open_response, parse_request, seal, seal_response,
};
use rand::{TryCryptoRng, TryRng};
use serde_json::Value;

const VECTORS: &str = include_str!("../../test-vectors/v1/request.json");

/// Panics without the value: it can be a key, a plaintext or a whole envelope (1.7).
fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string"));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("not hex")))
        .collect()
}

/// Hands out exactly its bytes (the vector's `eseed`), then fails.
struct Fixed(Vec<u8>);

impl TryRng for Fixed {
    type Error = EnvelopeError;
    fn try_next_u32(&mut self) -> Result<u32, EnvelopeError> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, EnvelopeError> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), EnvelopeError> {
        if dst.len() > self.0.len() {
            return Err(EnvelopeError::RandomnessFailed);
        }
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl TryCryptoRng for Fixed {}

/// Service and `request_id` of each recorded request. A `request_id` is unique per service
/// across partitions (3.7.2), so the partition is not part of the entry.
type Entries = HashSet<(Vec<u8>, [u8; 16])>;

/// An in-memory guard.
struct TestGuard {
    entries: Mutex<Entries>,
    available: bool,
}

impl ReplayGuard for TestGuard {
    fn insert(&self, service: &[u8], _: Partition<'_>, request_id: &[u8; 16], _: u64) -> Insert {
        if !self.available {
            return Insert::Unavailable;
        }
        let entry = (service.to_vec(), *request_id);
        let mut entries = self.entries.lock().unwrap_or_else(|_| panic!("poisoned"));
        if entries.insert(entry) {
            Insert::Inserted
        } else {
            Insert::Present
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
enum Group {
    /// Opens and passes every check.
    Ok,
    /// Opens (step 7), then fails a chapter 3 check with a problem response.
    Problem,
    /// Fails at step 7.
    E201,
    /// Stops before step 7 (E1xx, E310): not run here.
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
    let (sk, pk) = (hex(&key["private_key"]), hex(&key["public_key"]));
    let key_id: [u8; 16] = hex(&key["key_id"]).try_into().unwrap();
    let max = usize::try_from(
        file["server"]["policy"]["max_envelope_size"]
            .as_u64()
            .unwrap(),
    )
    .unwrap();

    let now = file["server"]["now"].as_u64().unwrap();
    let service = file["service"].as_str().unwrap().as_bytes();

    // The guard state every vector starts from (5.3).
    let replay: Entries = file["server"]["replay"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let id = hex(&e["request_id"]).try_into();
            (
                service.to_vec(),
                id.unwrap_or_else(|_| panic!("not 16 bytes")),
            )
        })
        .collect();

    let mut counts = HashMap::new();
    // Results of 3.5 by code, "ok", or "step 4" for a signed request that waits for T2.7.
    let mut checks: HashMap<&str, usize> = HashMap::new();
    for v in file["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let g = group(v);
        *counts.entry(g).or_insert(0) += 1;
        if g == Group::BeforeOpen {
            continue;
        }
        let body = hex(&v["body"]);
        let ct = v["envelopeq_content_type"].as_str().unwrap_or("");
        let bound = BoundValues::new(
            v["method"].as_str().unwrap().as_bytes(),
            v["target"].as_str().unwrap().as_bytes(),
            ct.as_bytes(),
        )
        .unwrap_or_else(|e| panic!("{id}: bound values: {e}"));
        let parts = parse_request(&body, max).unwrap_or_else(|e| panic!("{id}: parse: {e}"));
        let opened = open(&parts, &sk, &bound);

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
        let signatures = match v["device_signatures"].as_str() {
            Some("required") => DeviceSignatures::Required,
            Some("optional") => DeviceSignatures::Optional,
            _ => panic!("{id}: unknown device_signatures"),
        };
        let guard = TestGuard {
            entries: Mutex::new(replay.clone()),
            available: match v["replay_guard"].as_str() {
                Some("available") => true,
                Some("unavailable") => false,
                _ => panic!("{id}: unknown replay_guard"),
            },
        };
        let want = expected.get("error").map_or("ok", |e| e.as_str().unwrap());
        let checked = check_meta(&pt, now, signatures);
        if matches!(&checked, Ok((meta, _)) if meta.device.is_some()) {
            assert!(
                ["ok", "E403", "E404", "E405", "E407"].contains(&want),
                "{id}: passed steps 1 to 3, expected {want}"
            );
            *checks.entry("step 4").or_default() += 1;
            continue;
        }
        *checks.entry(want).or_default() += 1;
        let result = checked.and_then(|(meta, app_body)| {
            record_request(&guard, service, &meta)?;
            Ok(app_body)
        });
        match result {
            Ok(app_body) => {
                assert_eq!(want, "ok", "{id}: passed 3.5");
                assert!(app_body == hex(&expected["body"]), "{id}: body differs");
                assert!(expected["device_id"].is_null(), "{id}: device_id");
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
        ("ok", 2),
        ("E401", 4),
        ("E402", 3),
        ("E403", 1),
        ("E406", 1),
        ("step 4", 15),
    ];
    assert_eq!(checks, want.into(), "counts of the 3.5 checks changed");
}
