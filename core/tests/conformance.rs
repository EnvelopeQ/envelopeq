//! The Rust conformance runner: runs `test-vectors/v1` against the core and writes the report
//! of `docs/conformance.md` to the path in `ENVELOPEQ_CONFORMANCE_REPORT`. Run it with
//! `scripts/conformance rust`, which also checks that no vector is missing.
//!
//! Without the variable it writes nothing, and it fails on a wrong result either way. A check
//! that stops part way is `not_implemented` only if the steps before gave the right result.
//! Failures name vector IDs, codes and fields, never bytes (1.7).

mod common;

use common::{Fixed, context, hex, received, request, server};
use envelopeq_core::{
    BoundValues, EnvelopeError, ManifestState, Policy, Refusal, RequestContext, Response, Signer,
    Suite, check_request, open, open_response, seal, seal_response, verify_manifest,
};
use serde_json::{Value, json};

const REQUEST: &str = include_str!("../../test-vectors/v1/request.json");
const RESPONSE: &str = include_str!("../../test-vectors/v1/response.json");
const MANIFEST: &str = include_str!("../../test-vectors/v1/manifest.json");

/// What the client makes of an error response: 2.6.2 and 3.8.
const ERROR_RESPONSE: u32 = 82;

#[derive(Clone, Copy)]
enum Outcome {
    Pass,
    /// `got` (`ok` or a code) and the first field that differs.
    Fail(&'static str, Option<&'static str>),
    /// The issue that adds the code.
    NotImplemented(u32),
}
use Outcome::{Fail, NotImplemented, Pass};

/// Passes if `ok`, else fails on `field` of a result that is not an error.
fn same(field: &'static str, ok: bool) -> Outcome {
    if ok { Pass } else { Fail("ok", Some(field)) }
}

/// Compares an error with the code a vector expects, `None` for a success.
fn same_code(e: EnvelopeError, want: Option<&str>) -> Outcome {
    if want == Some(e.code()) {
        Pass
    } else {
        Fail(e.code(), None)
    }
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string"))
}

fn number<T: TryFrom<u64>>(v: &Value) -> T {
    let n = v.as_u64().and_then(|n| n.try_into().ok());
    n.unwrap_or_else(|| panic!("not a number in range"))
}

fn list(v: &Value) -> &[Value] {
    v.as_array().unwrap_or_else(|| panic!("not a list"))
}

fn header<'a>(v: &'a Value, name: &str) -> Option<&'a [u8]> {
    v[name].as_str().map(str::as_bytes)
}

fn bound(v: &Value) -> Result<BoundValues<'_>, EnvelopeError> {
    BoundValues::new(
        text(&v["method"]).as_bytes(),
        text(&v["target"]).as_bytes(),
        header(v, "envelopeq_content_type").unwrap_or_default(),
    )
}

/// The client's seal of a request vector (5.3).
fn seal_request(file: &Value, v: &Value) -> Result<(Vec<u8>, RequestContext), EnvelopeError> {
    let key = &file["server"]["keys"][0];
    let key_id = hex(&key["key_id"]).try_into();
    seal(
        &hex(&key["public_key"]),
        &key_id.unwrap_or_else(|_| panic!("not 16 bytes")),
        Suite::XWingSha256Aes256Gcm,
        &bound(v)?,
        &hex(&v["seal"]["plaintext"]),
        number(&file["server"]["policy"]["max_envelope_size"]),
        Fixed(hex(&v["seal"]["eseed"])),
    )
}

/// `open` of a request vector, and the check of its error response: `encrypted_error` for a
/// vector with a `problem`, else `unencrypted_error`. The second is the same as the first when
/// there is no error to send.
fn open_request(file: &Value, v: &Value) -> (Outcome, Outcome) {
    let both = |outcome| (outcome, outcome);
    let expected = &v["expected"];
    let want = expected["error"].as_str();
    let envelope = hex(&v["body"]);
    let request = request(v, &envelope);

    // The plaintext of step 7, which `Opened` does not give out.
    let (keys, policy) = server(file);
    let now = number(&file["server"]["now"]);
    let step_7 = check_request(&request, &keys, &policy, now)
        .and_then(|(parts, bound, key)| open(&parts, key.private_key(), &bound));
    let fails_before_3_5 = want.is_some() && expected["problem"].is_null();
    let ctx = match step_7 {
        Ok(_) if fails_before_3_5 => return both(Fail("ok", None)),
        Ok((plaintext, ctx)) => {
            // Only a positive vector has an expected plaintext.
            let plaintext_want = match want {
                None => &expected["plaintext"],
                Some(_) => &v["seal"]["plaintext"],
            };
            if *plaintext != hex(plaintext_want) {
                return both(Fail("ok", Some("plaintext")));
            }
            Some(ctx)
        }
        Err(e) if !fails_before_3_5 => return both(Fail(e.code(), None)),
        Err(_) => None,
    };

    match context(file, v).open(&request, false, &mut Fixed(vec![7; 32])) {
        Ok(_) if want.is_some() => both(Fail("ok", None)),
        Ok(opened) if opened.body() != hex(&expected["body"]) => both(Fail("ok", Some("body"))),
        Ok(opened) => {
            let want = &expected["device_id"];
            let want = (!want.is_null()).then(|| hex(want));
            let device_id = opened.device_id().map(|d| d.to_vec());
            both(same("device_id", device_id == want))
        }
        // A positive vector has no error response to compare.
        Err(r) if want.is_none() => both(same_code(r.error, want)),
        Err(r) => (
            same_code(r.error, want),
            match &ctx {
                Some(ctx) => encrypted_error(ctx, &r, expected),
                None => unencrypted_error(&r, expected),
            },
        ),
    }
}

/// The unencrypted error response of 2.6.1.
fn unencrypted_error(refusal: &Refusal, expected: &Value) -> Outcome {
    let (code, r) = (refusal.error.code(), &refusal.response);
    if u64::from(r.status) != number::<u64>(&expected["status"]) {
        return Fail(code, Some("status"));
    }
    let head_ok =
        r.content_type == "application/problem+json" && r.envelopeq_content_type.is_none();
    if !head_ok || r.body != text(&expected["body"]).as_bytes() {
        return Fail(code, Some("body"));
    }
    Pass
}

/// The encrypted error response of 3.8, opened with the context of the request and compared.
fn encrypted_error(ctx: &RequestContext, refusal: &Refusal, expected: &Value) -> Outcome {
    let (code, r) = (refusal.error.code(), &refusal.response);
    if u64::from(r.status) != number::<u64>(&expected["status"]) {
        return Fail(code, Some("status"));
    }
    let problem_type = Some(&b"application/envelopeq-problem+json"[..]);
    let inner_ok = r.envelopeq_content_type.as_deref() == problem_type;
    match open_response(ctx, &received(r), r.body.len()) {
        Ok(p) if inner_ok && *p == text(&expected["problem"]).as_bytes() => Pass,
        Ok(_) => Fail(code, Some("problem")),
        Err(e) => Fail(e.code(), None),
    }
}

fn open_response_vector(ctx: &RequestContext, v: &Value) -> Outcome {
    let expected = &v["expected"];
    let body = hex(&v["body"]);
    let response = Response {
        status: number(&v["status"]),
        content_type: header(v, "content_type"),
        content_encoding: header(v, "content_encoding"),
        envelopeq_content_type: header(v, "envelopeq_content_type"),
        body: &body,
    };
    let opened = open_response(ctx, &response, number(&v["client"]["max_response_size"]));
    let Some(want) = expected["error"].as_str() else {
        return match opened {
            Ok(p) => same("plaintext", *p == hex(&expected["plaintext"])),
            Err(e) => Fail(e.code(), None),
        };
    };
    // An encrypted error response was sealed: it opens, and what it says is 3.8.
    let problem = &v["seal"]["plaintext"];
    match opened {
        Ok(_) if problem.is_null() || !want.starts_with("E4") => Fail("ok", None),
        Ok(p) if *p != hex(problem) => Fail("ok", Some("plaintext")),
        Ok(_) => NotImplemented(ERROR_RESPONSE),
        // The code is right; `server_code` is 2.6.2.
        Err(EnvelopeError::UnencryptedErrorResponse) if want == "E313" => {
            NotImplemented(ERROR_RESPONSE)
        }
        Err(e) => same_code(e, Some(want)),
    }
}

fn seal_response_vector(ctx: &RequestContext, v: &Value) -> Outcome {
    let sealed = seal_response(
        ctx,
        number(&v["status"]),
        header(v, "envelopeq_content_type").unwrap_or_default(),
        &hex(&v["seal"]["plaintext"]),
        &mut Fixed(hex(&v["seal"]["response_nonce"])),
    );
    match sealed {
        Ok(body) => same("body", body == hex(&v["body"])),
        Err(e) => Fail(e.code(), None),
    }
}

/// A policy as `manifest.json` writes it.
fn policy_json(p: &Policy) -> Value {
    let suite = |s: &Suite| format!("{:04x}{:04x}{:04x}", s.kem_id(), s.kdf_id(), s.aead_id());
    json!({
        "suites": p.suites().iter().map(suite).collect::<Vec<_>>(),
        "min_version": p.min_version(),
        "max_envelope_size": p.max_envelope_size(),
        "max_lifetime": p.max_lifetime(),
    })
}

fn verify_manifest_vector(file: &Value, signers: &[Signer], v: &Value) -> Outcome {
    let expected = &v["expected"];
    let now = number(&v["now"]);
    let stored = &v["stored"];
    let stored = (!stored.is_null()).then(|| ManifestState {
        serial: number(&stored["serial"]),
        issued_at: number(&stored["issued_at"]),
        payload: hex(&stored["payload"]),
    });
    let service = text(&file["service"]).as_bytes();
    let result = verify_manifest(&hex(&v["manifest"]), signers, service, now, stored.as_ref())
        .and_then(|m| Ok((m.choose_key(now)?.key_id, policy_json(m.effective_policy()))));
    let want = expected["error"].as_str();
    match result {
        Err(e) => same_code(e, want),
        Ok(_) if want.is_some() => Fail("ok", None),
        Ok((key_id, _)) if key_id[..] != hex(&expected["key_id"]) => Fail("ok", Some("key_id")),
        Ok((_, policy)) => same("policy", policy == expected["policy"]),
    }
}

/// One line of the report.
fn result(group: &str, v: &Value, check: &str, outcome: Outcome) -> Value {
    let mut line = json!({"group": group, "id": text(&v["id"]), "check": check});
    match outcome {
        Pass => line["result"] = "pass".into(),
        Fail(got, field) => {
            line["result"] = "fail".into();
            line["got"] = got.into();
            if let Some(field) = field {
                line["field"] = field.into();
            }
        }
        NotImplemented(issue) => {
            line["result"] = "not_implemented".into();
            line["issue"] = issue.into();
        }
    }
    line
}

#[test]
fn conformance() {
    let parse = |s| serde_json::from_str::<Value>(s).unwrap();
    let (request, response, manifest) = (parse(REQUEST), parse(RESPONSE), parse(MANIFEST));
    let mut results = Vec::new();

    for v in list(&request["vectors"]) {
        let (open, error) = open_request(&request, v);
        results.push(result("request", v, "open", open));
        if !v["expected"]["error"].is_null() {
            let check = match v["expected"]["problem"].is_null() {
                true => "unencrypted_error",
                false => "encrypted_error",
            };
            results.push(result("request", v, check, error));
        }
        if !v["seal"].is_null() && v["expected"]["error"].is_null() {
            let outcome = match seal_request(&request, v) {
                Ok((envelope, _)) => same("body", envelope == hex(&v["body"])),
                Err(e) => Fail(e.code(), None),
            };
            results.push(result("request", v, "seal", outcome));
        }
    }

    // Sealing the request that `response.json` names gives its `enc` and `secret`.
    let sealed = list(&request["vectors"])
        .iter()
        .find(|v| v["id"] == response["request"]["id"])
        .unwrap();
    let (_, ctx) = seal_request(&request, sealed).unwrap();
    for v in list(&response["vectors"]) {
        results.push(result("response", v, "open", open_response_vector(&ctx, v)));
        if !v["seal"].is_null() {
            results.push(result("response", v, "seal", seal_response_vector(&ctx, v)));
        }
    }

    let signers: Vec<Signer> = list(&manifest["signers"])
        .iter()
        .map(|s| Signer::new(&hex(&s["ecdsa_public_key"]), &hex(&s["mldsa_public_key"])).unwrap())
        .collect();
    for v in list(&manifest["vectors"]) {
        let outcome = verify_manifest_vector(&manifest, &signers, v);
        results.push(result("manifest", v, "verify", outcome));
    }

    let failed: Vec<String> = results
        .iter()
        .filter(|r| r["result"] == "fail")
        .map(Value::to_string)
        .collect();
    if let Some(path) = std::env::var_os("ENVELOPEQ_CONFORMANCE_REPORT") {
        let report = json!({
            "report_version": 1,
            "vectors": "v1",
            "implementation": "rust",
            "results": results,
        });
        std::fs::write(path, report.to_string()).unwrap();
    }
    assert!(failed.is_empty(), "failed checks:\n{}", failed.join("\n"));
}
