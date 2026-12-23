//! Runs `test-vectors/v1/request.json` against the core (spec 5.3).
//!
//! Every vector is put in one group by its expected result and runs through steps 1 to 6 of
//! 1.3.5. The asserted counts make a vector added later fail instead of being skipped silently.
//!
//! The checks of 3.5 run on every vector that opens. A signed request that passes steps 1 to
//! 3 stops there and is counted: step 4 is T2.7 (#18).

mod common;

use std::collections::HashMap;

use common::{Fixed, TestGuard, device_signatures, hex, request, server};
use envelopeq_core::__vector_tests::{check_meta, record_request};
use envelopeq_core::{
    EnvelopeError, Response, Suite, check_request, open, open_response, seal, seal_response,
};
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
    let service = file["service"].as_str().unwrap().as_bytes();

    let mut counts = HashMap::new();
    // Results of steps 1 to 6 by code.
    let mut before_open: HashMap<&str, usize> = HashMap::new();
    // Results of 3.5 by code, "ok", or "step 4" for a signed request that waits for T2.7.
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
        let checked = check_meta(&pt, now, device_signatures(v));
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
        ("ok", 2),
        ("E401", 4),
        ("E402", 3),
        ("E403", 1),
        ("E406", 1),
        ("step 4", 15),
    ];
    assert_eq!(checks, want.into(), "counts of the 3.5 checks changed");
}
