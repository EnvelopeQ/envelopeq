//! Runs `test-vectors/v1/request.json` against the core (spec 5.3).
//!
//! Every vector is put in one group by its expected result. A group that no task covers yet
//! is counted but not run; its task (T2.1 codec, T2.4 manifest, T2.6/T2.7 replay and device)
//! adds a case here. The asserted counts make a vector added later fail instead of being
//! skipped silently.

use envelopeq_core::{BoundValues, EnvelopeError, Suite, open, parse_request, seal};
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

    let mut counts = std::collections::HashMap::new();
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
        let (pt, _) = opened.unwrap_or_else(|e| panic!("{id}: open: {e}"));
        assert!(*pt == plaintext, "{id}: opened plaintext differs");

        let (envelope, _) = seal(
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
    }
    let want = [
        (Group::Ok, 6),
        (Group::Problem, 20),
        (Group::E201, 5),
        (Group::BeforeOpen, 12),
    ];
    assert_eq!(counts, want.into_iter().collect(), "vector counts changed");
}
