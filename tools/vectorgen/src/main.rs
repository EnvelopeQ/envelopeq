//! Generates the EnvelopeQ test vectors in `test-vectors/v1/` (spec chapter 4).
//!
//! It holds a minimal reference implementation of spec chapters 1 and 2: enough to seal
//! requests and responses and to sign manifests. Every primitive comes from libcrux. All
//! randomness is derived from fixed labels, so every run writes the same bytes.
//!
//! `cargo run -p envelopeq-vectorgen` writes the files; `-- --check` fails if one differs.

#![allow(
    clippy::type_complexity,
    reason = "vector tables are tuples, one row per vector"
)]

use std::{error::Error, fmt, fs, path::Path, process::ExitCode};

use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::{
    HpkeCrypto,
    types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm, TwoStageKdfAlgorithm},
};
use hpke_rs_libcrux::HpkeLibcrux;
use libcrux_ecdsa::{DigestAlgorithm, p256};
use libcrux_ml_dsa::{MLDSASignature, ml_dsa_65};
use serde_json::{Value, json};

type Res<T> = Result<T, Box<dyn Error>>;
type C = HpkeLibcrux<Fixed>;

const SERVICE: &str = "api.example";
const SUITE: [u8; 6] = [0x64, 0x7a, 0x00, 0x01, 0x00, 0x02];
const OTHER_SUITE: [u8; 6] = [0x00, 0x20, 0x00, 0x01, 0x00, 0x02]; // not defined in 1.2
const KEM: KemAlgorithm = KemAlgorithm::XWingDraft06;
const HDR: usize = 23;
const NENC: usize = 1120;
const SIG_LEN: usize = 64 + 3309;
const MLDSA_CTX: &[u8] = b"envelopeq manifest";
const NOW: u64 = 1_800_000_000;
const SKEW: u64 = 300;
const DAY: u64 = 86_400;
const FLOOR_MAX_ENVELOPE: u32 = 1_048_576;
const FLOOR_MAX_LIFETIME: u32 = 2_592_000;
const SERVER_MAX_ENVELOPE: usize = 4096;
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("vectorgen: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Res<bool> {
    let check = std::env::args().any(|a| a == "--check");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/v1");
    let keys = [
        server_key("server key 1")?,
        server_key("server key 2")?,
        server_key("server key 3")?,
    ];
    let request = request_ok(&keys[0])?;
    let files = [
        ("request.json", request_vectors(&keys[0], &request)?),
        ("response.json", response_vectors(&request)?),
        ("manifest.json", manifest_vectors(&keys)?),
    ];
    let mut same = true;
    for (name, value) in files {
        let text = serde_json::to_string_pretty(&value)? + "\n";
        let path = dir.join(name);
        if !check {
            fs::write(&path, text)?;
        } else if fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
            eprintln!(
                "{name} differs from the generator output; run `cargo run -p envelopeq-vectorgen`"
            );
            same = false;
        }
    }
    Ok(same)
}

// ---- helpers -------------------------------------------------------------------------

fn err<E: fmt::Debug>(e: E) -> Box<dyn Error> {
    format!("{e:?}").into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(b)
}

/// Fixed test bytes: SHA-256 in counter mode over a label. Never use outside test data.
fn rnd(label: &str, n: usize) -> Vec<u8> {
    (0u8..)
        .flat_map(|i| sha256(&[b"envelopeq vectorgen ", label.as_bytes(), &[i]].concat()))
        .take(n)
        .collect()
}

fn rnd32(label: &str) -> [u8; 32] {
    sha256(&[b"envelopeq vectorgen ", label.as_bytes()].concat())
}

/// `lp(x)` of spec 1.1: a 2-byte big-endian length, then `x`.
fn lp(x: &[u8]) -> Res<Vec<u8>> {
    Ok([&u16::try_from(x.len())?.to_be_bytes()[..], x].concat())
}

fn flip(b: &[u8], i: usize) -> Vec<u8> {
    let mut v = b.to_vec();
    v[i] ^= 0x01;
    v
}

/// An RNG that hands out exactly the bytes it was given, so every random value used by
/// HPKE or ECDSA is a vector input, and fails once they are used up.
struct Fixed(Vec<u8>);

#[derive(Debug)]
struct Exhausted;

impl fmt::Display for Exhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fixed randomness used up")
    }
}

impl Error for Exhausted {}

impl rand::TryRng for Fixed {
    type Error = Exhausted;

    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        if dst.len() > self.0.len() {
            return Err(Exhausted);
        }
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

impl rand::TryCryptoRng for Fixed {}

// ---- keys (2.2) ------------------------------------------------------------------------

struct ServerKey {
    sk: Vec<u8>,
    pk: Vec<u8>,
    key_id: Vec<u8>,
}

fn key_id(suite: &[u8], pk: &[u8]) -> Res<Vec<u8>> {
    let input = [
        b"envelopeq key".as_slice(),
        &[0],
        &lp(SERVICE.as_bytes())?,
        suite,
        pk,
    ];
    Ok(sha256(&input.concat())[..16].to_vec())
}

/// An X-Wing key pair from a 32-byte seed; the private key is that seed (draft-06).
fn server_key(label: &str) -> Res<ServerKey> {
    let (pk, sk) = C::kem_key_gen_derand(KEM, &rnd32(label)).map_err(err)?;
    Ok(ServerKey {
        key_id: key_id(&SUITE, &pk)?,
        sk,
        pk,
    })
}

fn server_key_json(k: &ServerKey) -> Value {
    json!({"key_id": hex(&k.key_id), "suite": hex(&SUITE), "private_key": hex(&k.sk), "public_key": hex(&k.pk)})
}

// ---- request (1.3) ---------------------------------------------------------------------

struct Http<'a> {
    method: &'a str,
    target: &'a str,
    content_type: Option<&'a str>,
}

struct Sealed {
    envelope: Vec<u8>,
    enc: Vec<u8>,
    secret: Vec<u8>,
    info: Vec<u8>,
    aad: Vec<u8>,
}

fn hpke(randomness: Vec<u8>) -> Hpke<C> {
    let (kdf, aead) = (KdfAlgorithm::HkdfSha256, AeadAlgorithm::Aes256Gcm);
    Hpke::new_with_rng(Mode::Base, KEM, kdf, aead, Fixed(randomness))
}

fn request_info(hdr: &[u8]) -> Vec<u8> {
    [b"envelopeq request".as_slice(), &[0], hdr].concat()
}

fn request_aad(h: &Http) -> Res<Vec<u8>> {
    let ct = h.content_type.unwrap_or("");
    Ok([
        lp(h.method.as_bytes())?,
        lp(h.target.as_bytes())?,
        lp(ct.as_bytes())?,
    ]
    .concat())
}

/// Seal (1.3.4). `eseed` is the 64-byte X-Wing encapsulation randomness.
fn seal_request(key: &ServerKey, eseed: &[u8], h: &Http, pt: &[u8]) -> Res<Sealed> {
    let hdr = [&[1u8][..], &key.key_id, &SUITE].concat();
    let (info, aad) = (request_info(&hdr), request_aad(h)?);
    let pk = HpkePublicKey::new(key.pk.clone());
    let (enc, mut ctx) = hpke(eseed.to_vec())
        .setup_sender(&pk, &info, None, None, None)
        .map_err(err)?;
    let ct = ctx.seal(&aad, pt).map_err(err)?;
    let secret = ctx.export(b"envelopeq response", 32).map_err(err)?;
    Ok(Sealed {
        envelope: [hdr, enc.clone(), ct].concat(),
        enc,
        secret,
        info,
        aad,
    })
}

/// Step 7 of 1.3.5 only: the generator's check that each positive vector opens and each
/// E201 vector does not.
fn open_request(key: &ServerKey, body: &[u8], h: &Http) -> Res<Vec<u8>> {
    let (hdr, rest) = body.split_at_checked(HDR).ok_or("short body")?;
    let (enc, ct) = rest.split_at_checked(NENC).ok_or("short body")?;
    let sk = HpkePrivateKey::new(key.sk.clone());
    let mut ctx = hpke(vec![])
        .setup_receiver(enc, &sk, &request_info(hdr), None, None, None)
        .map_err(err)?;
    ctx.open(&request_aad(h)?, ct).map_err(err)
}

const OK_HTTP: Http = Http {
    method: "POST",
    target: "/v1/transfers?dry_run=1",
    content_type: Some("application/json"),
};
const OK_PLAINTEXT: &[u8] = br#"{"amount":"10.00","currency":"EUR","to":"DE89370400440532013000"}"#;

fn request_ok(key: &ServerKey) -> Res<Sealed> {
    seal_request(key, &rnd("request-ok eseed", 64), &OK_HTTP, OK_PLAINTEXT)
}

fn problem(code: &str) -> Value {
    let status = match code {
        "E101" => 415,
        "E102" => 413,
        "E204" => 500,
        _ => 400,
    };
    let body = format!(r#"{{"status":{status},"code":"{code}"}}"#);
    json!({"error": code, "status": status, "body": body})
}

fn req_json(
    id: &str,
    desc: &str,
    ct: &str,
    h: &Http,
    body: &[u8],
    seal: Value,
    exp: Value,
) -> Value {
    json!({
        "id": id, "description": desc, "content_type": ct, "method": h.method,
        "target": h.target, "envelopeq_content_type": h.content_type, "body": hex(body),
        "seal": seal, "expected": exp,
    })
}

fn request_vectors(key: &ServerKey, ok: &Sealed) -> Res<Value> {
    const CT: &str = "application/envelopeq-request";
    let mut v = Vec::new();
    let empty = Http {
        method: "PUT",
        target: "/v1/profile",
        content_type: None,
    };
    let raw = Http {
        method: "PATCH",
        target: "/v1/a/../b//c?q=%2F&Q=1",
        content_type: Some("text/plain; charset=utf-8"),
    };
    for (id, desc, h, pt) in [
        (
            "request-ok",
            "JSON body with a query in the target.",
            &OK_HTTP,
            OK_PLAINTEXT,
        ),
        (
            "request-ok-empty",
            "Empty plaintext, no EnvelopeQ-Content-Type: the smallest envelope (1159 bytes).",
            &empty,
            b"".as_slice(),
        ),
        (
            "request-ok-raw-target",
            "Target and content type are bound byte-exact: no decoding, no dot-segment removal.",
            &raw,
            b"hello".as_slice(),
        ),
    ] {
        let eseed = rnd(&format!("{id} eseed"), 64);
        let s = seal_request(key, &eseed, h, pt)?;
        if open_request(key, &s.envelope, h)? != pt {
            return Err(format!("{id}: does not open").into());
        }
        let seal = json!({"eseed": hex(&eseed), "plaintext": hex(pt), "info": hex(&s.info), "aad": hex(&s.aad)});
        v.push(req_json(
            id,
            desc,
            CT,
            h,
            &s.envelope,
            seal,
            json!({"plaintext": hex(pt)}),
        ));
    }
    if v[1]["body"].as_str().map(str::len) != Some(2 * (HDR + NENC + 16)) {
        return Err("request-ok-empty: wrong length".into());
    }
    let big_pt = vec![0x61; SERVER_MAX_ENVELOPE + 1 - HDR - NENC - 16];
    let big = seal_request(key, &rnd("request-e102 eseed", 64), &OK_HTTP, &big_pt)?.envelope;

    let env = &ok.envelope;
    let neg: Vec<(&str, &str, &str, Http, Vec<u8>, &str)> = vec![
        (
            "request-e101-content-type",
            "Content-Type is not application/envelopeq-request.",
            "application/octet-stream",
            OK_HTTP,
            env.clone(),
            "E101",
        ),
        (
            "request-e101-parameter",
            "Content-Type has a parameter.",
            "application/envelopeq-request; charset=utf-8",
            OK_HTTP,
            env.clone(),
            "E101",
        ),
        (
            "request-e101-before-e103",
            "Checks run in order: a wrong Content-Type is reported before a short body.",
            "text/plain",
            OK_HTTP,
            env[..10].to_vec(),
            "E101",
        ),
        (
            "request-e102-too-large",
            "Body is one byte larger than the server's max_envelope_size (4096).",
            CT,
            OK_HTTP,
            big,
            "E102",
        ),
        (
            "request-e103-short-header",
            "Body is shorter than the 23-byte header.",
            CT,
            OK_HTTP,
            env[..HDR - 1].to_vec(),
            "E103",
        ),
        (
            "request-e103-short-suite",
            "Body is one byte shorter than 23 + Nenc + Nt for the suite.",
            CT,
            OK_HTTP,
            env[..HDR + NENC + 15].to_vec(),
            "E103",
        ),
        (
            "request-e104-version",
            "Version byte is 0x02.",
            CT,
            OK_HTTP,
            [&[0x02], &env[1..]].concat(),
            "E104",
        ),
        (
            "request-e105-suite",
            "KEM ID is 0x0020, which is not a suite of 1.2.",
            CT,
            OK_HTTP,
            [&env[..17], &[0x00, 0x20], &env[19..]].concat(),
            "E105",
        ),
        (
            "request-e106-method",
            "Method is 33 bytes.",
            CT,
            Http {
                method: "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFG",
                ..OK_HTTP
            },
            env.clone(),
            "E106",
        ),
        (
            "request-e106-content-type",
            "EnvelopeQ-Content-Type is 257 bytes.",
            CT,
            Http {
                content_type: Some(LONG_CT),
                ..OK_HTTP
            },
            env.clone(),
            "E106",
        ),
        (
            "request-e310-key-id",
            "key_id is not a key of the server.",
            CT,
            OK_HTTP,
            flip(env, 1),
            "E310",
        ),
        (
            "request-e201-ciphertext",
            "Last ciphertext byte changed.",
            CT,
            OK_HTTP,
            flip(env, env.len() - 1),
            "E201",
        ),
        (
            "request-e201-enc",
            "First byte of enc changed.",
            CT,
            OK_HTTP,
            flip(env, HDR),
            "E201",
        ),
        (
            "request-e201-target",
            "Envelope of request-ok received with another query.",
            CT,
            Http {
                target: "/v1/transfers?dry_run=0",
                ..OK_HTTP
            },
            env.clone(),
            "E201",
        ),
        (
            "request-e201-method",
            "Envelope of request-ok received with another method.",
            CT,
            Http {
                method: "PUT",
                ..OK_HTTP
            },
            env.clone(),
            "E201",
        ),
        (
            "request-e201-content-type",
            "Envelope of request-ok received without EnvelopeQ-Content-Type.",
            CT,
            Http {
                content_type: None,
                ..OK_HTTP
            },
            env.clone(),
            "E201",
        ),
    ];
    for (id, desc, ct, h, body, code) in neg {
        if code == "E201" && open_request(key, &body, &h).is_ok() {
            return Err(format!("{id}: opens").into());
        }
        v.push(req_json(
            id,
            desc,
            ct,
            &h,
            &body,
            Value::Null,
            problem(code),
        ));
    }
    let long_target = format!("/{}", "a".repeat(8192));
    let h = Http {
        target: &long_target,
        ..OK_HTTP
    };
    v.push(req_json(
        "request-e106-target",
        "Target is 8193 bytes.",
        CT,
        &h,
        env,
        Value::Null,
        problem("E106"),
    ));

    Ok(json!({
        "version": 1,
        "group": "request",
        "service": SERVICE,
        "server": {
            "keys": [server_key_json(key)],
            "policy": {"suites": [hex(&SUITE)], "min_version": 1, "max_envelope_size": SERVER_MAX_ENVELOPE},
        },
        "vectors": v,
    }))
}

const LONG_CT: &str = "application/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// ---- response (1.4) --------------------------------------------------------------------

fn response_key(req: &Sealed, nonce: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let kdf = TwoStageKdfAlgorithm::HkdfSha256;
    let prk = C::kdf_extract(kdf, &[&req.enc, nonce].concat(), &req.secret).map_err(err)?;
    let key = C::kdf_expand(kdf, &prk, b"key", 32).map_err(err)?;
    Ok((key, C::kdf_expand(kdf, &prk, b"nonce", 12).map_err(err)?))
}

fn response_aad(status: u16, ct: Option<&str>) -> Res<Vec<u8>> {
    Ok([&status.to_be_bytes()[..], &lp(ct.unwrap_or("").as_bytes())?].concat())
}

fn open_response(req: &Sealed, body: &[u8], status: u16, ct: Option<&str>) -> Res<Vec<u8>> {
    let (nonce, c) = body.split_at_checked(32).ok_or("short body")?;
    let (k, n) = response_key(req, nonce)?;
    C::aead_open(
        AeadAlgorithm::Aes256Gcm,
        &k,
        &n,
        &response_aad(status, ct)?,
        c,
    )
    .map_err(err)
}

fn response_vectors(req: &Sealed) -> Res<Value> {
    const CT: &str = "application/envelopeq-response";
    let mut v = Vec::new();
    let mut ok_bodies = Vec::new();
    for (id, desc, status, ct, pt) in [
        (
            "response-ok",
            "JSON body, status 200.",
            200u16,
            Some("application/json"),
            br#"{"id":"tx_1","status":"accepted"}"#.as_slice(),
        ),
        (
            "response-ok-empty",
            "Status 404, empty plaintext, no EnvelopeQ-Content-Type: the smallest body (48 bytes).",
            404,
            None,
            b"".as_slice(),
        ),
    ] {
        let nonce = rnd(&format!("{id} response_nonce"), 32);
        let (k, n) = response_key(req, &nonce)?;
        let aad = response_aad(status, ct)?;
        let body = [
            nonce.clone(),
            C::aead_seal(AeadAlgorithm::Aes256Gcm, &k, &n, &aad, pt).map_err(err)?,
        ]
        .concat();
        if open_response(req, &body, status, ct)? != pt {
            return Err(format!("{id}: does not open").into());
        }
        let seal = json!({"response_nonce": hex(&nonce), "plaintext": hex(pt), "aead_key": hex(&k), "aead_nonce": hex(&n), "aad": hex(&aad)});
        v.push(json!({"id": id, "description": desc, "status": status, "content_type": CT, "envelopeq_content_type": ct, "body": hex(&body), "seal": seal, "expected": {"plaintext": hex(pt)}}));
        ok_bodies.push(body);
    }
    let ok = &ok_bodies[0];
    let json_ct = Some("application/json");
    let problem_ct = "application/problem+json";
    let big_problem = format!(
        r#"{{"status":400,"code":"E201","pad":"{}"}}"#,
        "a".repeat(1000)
    );
    let e313 = |code: Option<&str>| json!({"error": "E313", "server_code": code});
    let e = |code: &str| json!({"error": code});
    let neg: Vec<(&str, &str, u16, &str, Option<&str>, Vec<u8>, Value)> = vec![
        (
            "response-e108-content-type",
            "Content-Type is neither envelopeq-response nor problem+json.",
            200,
            "text/html",
            json_ct,
            ok.clone(),
            e("E108"),
        ),
        (
            "response-e313-code",
            "Unencrypted error response with a server code.",
            400,
            problem_ct,
            None,
            br#"{"status":400,"code":"E201"}"#.to_vec(),
            e313(Some("E201")),
        ),
        (
            "response-e313-media-type",
            "Media type compared case-insensitively, parameters ignored.",
            400,
            "Application/Problem+JSON; charset=utf-8",
            None,
            br#"{"status":400,"code":"E310"}"#.to_vec(),
            e313(Some("E310")),
        ),
        (
            "response-e313-bad-code",
            "Code is not E, a digit from 1 to 4 and two more digits: no server code.",
            400,
            problem_ct,
            None,
            br#"{"status":400,"code":"E999"}"#.to_vec(),
            e313(None),
        ),
        (
            "response-e313-too-long",
            "Body is longer than 1024 bytes: no server code.",
            400,
            problem_ct,
            None,
            big_problem.into_bytes(),
            e313(None),
        ),
        (
            "response-e313-not-json",
            "Body is not JSON: no server code.",
            500,
            problem_ct,
            None,
            b"Internal Server Error".to_vec(),
            e313(None),
        ),
        (
            "response-e107-short",
            "Body is one byte shorter than L + Nt (48).",
            200,
            CT,
            json_ct,
            ok_bodies[1][..47].to_vec(),
            e("E107"),
        ),
        (
            "response-e106-content-type",
            "EnvelopeQ-Content-Type is 257 bytes.",
            200,
            CT,
            Some(LONG_CT),
            ok.clone(),
            e("E106"),
        ),
        (
            "response-e202-ciphertext",
            "Last ciphertext byte changed.",
            200,
            CT,
            json_ct,
            flip(ok, ok.len() - 1),
            e("E202"),
        ),
        (
            "response-e202-nonce",
            "First byte of response_nonce changed.",
            200,
            CT,
            json_ct,
            flip(ok, 0),
            e("E202"),
        ),
        (
            "response-e202-status",
            "Body of response-ok received with status 201.",
            201,
            CT,
            json_ct,
            ok.clone(),
            e("E202"),
        ),
        (
            "response-e202-content-type",
            "Body of response-ok received with another EnvelopeQ-Content-Type.",
            200,
            CT,
            Some("text/plain"),
            ok.clone(),
            e("E202"),
        ),
    ];
    for (id, desc, status, ct, ect, body, exp) in neg {
        if exp["error"] == "E202" && open_response(req, &body, status, ect).is_ok() {
            return Err(format!("{id}: opens").into());
        }
        v.push(json!({"id": id, "description": desc, "status": status, "content_type": ct, "envelopeq_content_type": ect, "body": hex(&body), "seal": null, "expected": exp}));
    }
    Ok(json!({
        "version": 1,
        "group": "response",
        "request": {"id": "request-ok", "enc": hex(&req.enc), "secret": hex(&req.secret)},
        "vectors": v,
    }))
}

// ---- manifest (2.3) --------------------------------------------------------------------

struct Signer {
    ecdsa_sk_bytes: [u8; 32],
    ecdsa_sk: p256::PrivateKey,
    ecdsa_pk: Vec<u8>,
    mldsa_seed: [u8; 32],
    mldsa: ml_dsa_65::MLDSA65KeyPair,
    id: Vec<u8>,
}

fn signer(label: &str) -> Res<Signer> {
    let ecdsa_sk_bytes = rnd32(&format!("{label} ecdsa"));
    let ecdsa_sk = p256::PrivateKey::try_from(&ecdsa_sk_bytes).map_err(err)?;
    let ecdsa_pk = [&[0x04][..], &ecdsa_sk.public_key().map_err(err)?.0].concat();
    let mldsa_seed = rnd32(&format!("{label} ml-dsa"));
    let mldsa = ml_dsa_65::generate_key_pair(mldsa_seed);
    let vk = mldsa.verification_key.as_ref();
    let id = sha256(&[b"envelopeq signer".as_slice(), &[0], &ecdsa_pk, vk].concat())[..16].to_vec();
    Ok(Signer {
        ecdsa_sk_bytes,
        ecdsa_sk,
        ecdsa_pk,
        mldsa_seed,
        mldsa,
        id,
    })
}

fn signer_json(s: &Signer) -> Value {
    json!({
        "signer_id": hex(&s.id),
        "ecdsa_private_key": hex(&s.ecdsa_sk_bytes),
        "ecdsa_public_key": hex(&s.ecdsa_pk),
        "mldsa_seed": hex(&s.mldsa_seed),
        "mldsa_public_key": hex(s.mldsa.verification_key.as_ref()),
    })
}

#[derive(Clone)]
struct Key {
    key_id: Vec<u8>,
    suite: Vec<u8>,
    not_before: u64,
    not_after: u64,
    pk: Vec<u8>,
}

#[derive(Clone)]
struct Payload {
    version: u8,
    signer_id: Vec<u8>,
    service: String,
    serial: u64,
    issued_at: u64,
    expires_at: u64,
    suites: Vec<Vec<u8>>,
    min_version: u8,
    max_envelope_size: u32,
    max_lifetime: u32,
    keys: Vec<Key>,
    trailing: Vec<u8>,
}

impl Payload {
    fn encode(&self) -> Res<Vec<u8>> {
        let mut b = vec![self.version];
        b.extend(&self.signer_id);
        b.extend(lp(self.service.as_bytes())?);
        for t in [self.serial, self.issued_at, self.expires_at] {
            b.extend(t.to_be_bytes());
        }
        b.push(u8::try_from(self.suites.len())?);
        self.suites.iter().for_each(|s| b.extend(s));
        b.push(self.min_version);
        b.extend(self.max_envelope_size.to_be_bytes());
        b.extend(self.max_lifetime.to_be_bytes());
        b.push(u8::try_from(self.keys.len())?);
        for k in &self.keys {
            b.extend(&k.key_id);
            b.extend(&k.suite);
            b.extend(k.not_before.to_be_bytes());
            b.extend(k.not_after.to_be_bytes());
            b.extend(lp(&k.pk)?);
        }
        b.extend(&self.trailing);
        Ok(b)
    }
}

fn tbs(payload: &[u8]) -> Vec<u8> {
    [b"envelopeq manifest".as_slice(), &[0], payload].concat()
}

/// Sign (2.3.2): `payload || sig_ecdsa || sig_mldsa`.
fn sign(s: &Signer, payload: &[u8], mldsa_ctx: &[u8], label: &str) -> Res<Vec<u8>> {
    let tbs = tbs(payload);
    let mut k = Fixed(rnd(&format!("{label} ecdsa k"), 32));
    let sig = p256::rand::sign(DigestAlgorithm::Sha256, &tbs, &s.ecdsa_sk, &mut k).map_err(err)?;
    let (r, sv) = sig.as_bytes();
    let ml = ml_dsa_65::sign(
        &s.mldsa.signing_key,
        &tbs,
        mldsa_ctx,
        rnd32(&format!("{label} ml-dsa")),
    )
    .map_err(err)?;
    Ok([payload, r, sv, ml.as_ref()].concat())
}

/// Step 3 of 2.3.3: both signatures verify. The generator's check of every vector.
fn verify(s: &Signer, manifest: &[u8]) -> bool {
    let Some(split) = manifest.len().checked_sub(SIG_LEN) else {
        return false;
    };
    let (payload, sigs) = manifest.split_at(split);
    let (Ok(r), Ok(sv), Ok(ml)) = (
        sigs[..32].try_into(),
        sigs[32..64].try_into(),
        sigs[64..].try_into(),
    ) else {
        return false;
    };
    let Ok(pk) = p256::PublicKey::try_from(&s.ecdsa_pk[1..].try_into().unwrap_or([0; 64])) else {
        return false;
    };
    let tbs = tbs(payload);
    p256::verify(
        DigestAlgorithm::Sha256,
        &tbs,
        &p256::Signature::from_raw(r, sv),
        &pk,
    )
    .is_ok()
        && ml_dsa_65::verify(
            &s.mldsa.verification_key,
            &tbs,
            MLDSA_CTX,
            &MLDSASignature::new(ml),
        )
        .is_ok()
}

/// `n - s` for P-256: the other valid ECDSA signature (2.3.2).
fn neg_s(s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(P256_N[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(d < 0);
        out[i] = u8::try_from(d + 256 * borrow).unwrap_or(0);
    }
    out
}

fn mkey(k: &ServerKey, not_before: u64, not_after: u64) -> Key {
    Key {
        key_id: k.key_id.clone(),
        suite: SUITE.to_vec(),
        not_before,
        not_after,
        pk: k.pk.clone(),
    }
}

fn policy(suites: &[&[u8]], max_lifetime: u32) -> Value {
    let suites: Vec<String> = suites.iter().map(|s| hex(s)).collect();
    json!({"suites": suites, "min_version": 1, "max_envelope_size": FLOOR_MAX_ENVELOPE, "max_lifetime": max_lifetime})
}

struct Stored {
    serial: u64,
    issued_at: u64,
    payload: Vec<u8>,
}

fn manifest_vectors(keys: &[ServerKey; 3]) -> Res<Value> {
    let (a, b) = (signer("signer a")?, signer("signer b")?);
    let issued = NOW - 3600;
    let base = Payload {
        version: 1,
        signer_id: a.id.clone(),
        service: SERVICE.into(),
        serial: 7,
        issued_at: issued,
        expires_at: issued + 7 * DAY,
        suites: vec![SUITE.to_vec()],
        min_version: 1,
        max_envelope_size: FLOOR_MAX_ENVELOPE,
        max_lifetime: FLOOR_MAX_LIFETIME,
        keys: vec![mkey(&keys[0], issued, issued + 90 * DAY)],
        trailing: vec![],
    };
    let signed =
        |p: &Payload, label: &str| -> Res<Vec<u8>> { sign(&a, &p.encode()?, MLDSA_CTX, label) };
    let with = |f: &dyn Fn(&mut Payload)| {
        let mut p = base.clone();
        f(&mut p);
        p
    };
    let ok_base =
        json!({"key_id": hex(&keys[0].key_id), "policy": policy(&[&SUITE], FLOOR_MAX_LIFETIME)});
    let e = |code: &str| json!({"error": code});
    let m0 = signed(&base, "base")?;
    let p0 = base.encode()?;

    // (id, description, manifest, now, stored, expected, signatures by signer a verify?)
    let mut cases: Vec<(
        &str,
        &str,
        Vec<u8>,
        u64,
        Option<Stored>,
        Value,
        Option<bool>,
    )> = Vec::new();
    cases.push((
        "manifest-ok",
        "One key, no stored manifest.",
        m0.clone(),
        NOW,
        None,
        ok_base.clone(),
        Some(true),
    ));

    let k_old = mkey(&keys[1], issued - 10 * DAY, issued + 90 * DAY);
    let k_next = mkey(&keys[2], NOW + DAY, issued + 90 * DAY);
    let other_pk = rnd("other suite key", 32);
    let k_other = Key {
        key_id: key_id(&OTHER_SUITE, &other_pk)?,
        suite: OTHER_SUITE.to_vec(),
        not_before: NOW,
        not_after: issued + 90 * DAY,
        pk: other_pk,
    };
    let p = with(&|p| {
        p.suites = vec![SUITE.to_vec(), OTHER_SUITE.to_vec()];
        p.max_envelope_size = 2 * FLOOR_MAX_ENVELOPE;
        p.max_lifetime = 8 * 86_400;
        p.keys = vec![
            k_old.clone(),
            mkey(&keys[0], issued, issued + 90 * DAY),
            k_next.clone(),
            k_other.clone(),
        ];
    });
    cases.push(("manifest-ok-key-choice", "Takes the usable key with the greatest not_before: skips a key that is not valid yet and a key of a suite not in 1.2. A weaker max_envelope_size is ignored; a stricter max_lifetime is kept.",
        signed(&p, "key choice")?, NOW, None, json!({"key_id": hex(&keys[0].key_id), "policy": policy(&[&SUITE], 8 * 86_400)}), Some(true)));
    let p = with(&|p| {
        p.keys = vec![
            mkey(&keys[1], issued, issued + 90 * DAY),
            mkey(&keys[0], issued, issued + 90 * DAY),
        ]
    });
    cases.push((
        "manifest-ok-tie",
        "Two usable keys with the same not_before: the first in the manifest.",
        signed(&p, "tie")?,
        NOW,
        None,
        json!({"key_id": hex(&keys[1].key_id), "policy": policy(&[&SUITE], FLOOR_MAX_LIFETIME)}),
        Some(true),
    ));
    let s_at = m0.len() - SIG_LEN + 32;
    let high_s = [&m0[..s_at], &neg_s(&m0[s_at..s_at + 32]), &m0[s_at + 32..]].concat();
    cases.push((
        "manifest-ok-ecdsa-n-minus-s",
        "ECDSA signature (r, n - s) of manifest-ok: also valid.",
        high_s,
        NOW,
        None,
        ok_base.clone(),
        Some(true),
    ));
    cases.push((
        "manifest-ok-same-serial",
        "Stored manifest has the same serial and a byte-identical payload.",
        m0.clone(),
        NOW,
        Some(Stored {
            serial: 7,
            issued_at: issued,
            payload: p0.clone(),
        }),
        ok_base.clone(),
        Some(true),
    ));
    let older = with(&|p| {
        p.serial = 6;
        p.issued_at = issued - DAY;
    });
    cases.push((
        "manifest-ok-newer-serial",
        "Stored manifest has a lower serial.",
        m0.clone(),
        NOW,
        Some(Stored {
            serial: 6,
            issued_at: issued - DAY,
            payload: older.encode()?,
        }),
        ok_base.clone(),
        Some(true),
    ));
    cases.push((
        "manifest-ok-expiry-skew",
        "now is expires_at + SKEW: still valid.",
        m0.clone(),
        base.expires_at + SKEW,
        None,
        ok_base.clone(),
        Some(true),
    ));
    cases.push((
        "manifest-ok-issued-skew",
        "issued_at is now + SKEW: already valid.",
        m0.clone(),
        issued - SKEW,
        None,
        ok_base.clone(),
        Some(true),
    ));

    // E301 (steps 1 and 4)
    let mut too_large = m0.clone();
    too_large.resize(65_537, 0);
    cases.push((
        "manifest-e301-too-large",
        "Body is 65 537 bytes, one more than MAX_MANIFEST.",
        too_large,
        NOW,
        None,
        e("E301"),
        None,
    ));
    cases.push((
        "manifest-e301-too-short",
        "Body is one byte shorter than 17 + SIG_LEN.",
        m0[..16 + SIG_LEN].to_vec(),
        NOW,
        None,
        e("E301"),
        None,
    ));
    let p = with(&|p| p.version = 2);
    cases.push((
        "manifest-e301-version",
        "Manifest version is 2.",
        signed(&p, "version")?,
        NOW,
        None,
        e("E301"),
        None,
    ));
    let p = with(&|p| p.trailing = vec![0]);
    cases.push((
        "manifest-e301-trailing",
        "Payload has one byte left over (signed).",
        signed(&p, "trailing")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));
    let p = with(&|p| p.expires_at = p.issued_at);
    cases.push((
        "manifest-e301-expiry",
        "expires_at equals issued_at (signed).",
        signed(&p, "expiry")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));
    let p = with(&|p| p.keys = vec![p.keys[0].clone(), p.keys[0].clone()]);
    cases.push((
        "manifest-e301-duplicate-key",
        "Two keys with the same key_id (signed).",
        signed(&p, "duplicate")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));
    let p = with(&|p| p.keys = vec![]);
    cases.push((
        "manifest-e301-no-keys",
        "key_count is 0 (signed).",
        signed(&p, "no keys")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));
    let short_pk = keys[0].pk[..1215].to_vec();
    let short_id = key_id(&SUITE, &short_pk)?;
    let p = with(&|p| {
        p.keys = vec![Key {
            key_id: short_id.clone(),
            pk: short_pk.clone(),
            ..p.keys[0].clone()
        }]
    });
    cases.push((
        "manifest-e301-key-length",
        "X-Wing public key of 1215 bytes (signed).",
        signed(&p, "key length")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));
    let p = with(&|p| p.keys[0].not_after = p.keys[0].not_before);
    cases.push((
        "manifest-e301-key-validity",
        "A key's not_after equals its not_before (signed).",
        signed(&p, "key validity")?,
        NOW,
        None,
        e("E301"),
        Some(true),
    ));

    // E302, E303
    let p = with(&|p| p.signer_id = b.id.clone());
    cases.push((
        "manifest-e302-unknown-signer",
        "Signed by a signer that is not configured.",
        sign(&b, &p.encode()?, MLDSA_CTX, "signer b")?,
        NOW,
        None,
        e("E302"),
        None,
    ));
    let sig_at = m0.len() - SIG_LEN;
    cases.push((
        "manifest-e303-ecdsa",
        "Last byte of sig_ecdsa changed.",
        flip(&m0, sig_at + 63),
        NOW,
        None,
        e("E303"),
        Some(false),
    ));
    cases.push((
        "manifest-e303-mldsa",
        "Last byte of sig_mldsa changed.",
        flip(&m0, m0.len() - 1),
        NOW,
        None,
        e("E303"),
        Some(false),
    ));
    let zero_r = [&m0[..sig_at], &[0u8; 32], &m0[sig_at + 32..]].concat();
    cases.push((
        "manifest-e303-ecdsa-zero-r",
        "ECDSA r is 0.",
        zero_r,
        NOW,
        None,
        e("E303"),
        Some(false),
    ));
    let p = base.encode()?;
    cases.push((
        "manifest-e303-mldsa-context",
        "ML-DSA signature made with an empty context string.",
        sign(&a, &p, b"", "context")?,
        NOW,
        None,
        e("E303"),
        Some(false),
    ));
    let serial_at = 1 + 16 + 2 + SERVICE.len() + 7;
    cases.push((
        "manifest-e303-payload",
        "serial changed after signing.",
        flip(&m0, serial_at),
        NOW,
        None,
        e("E303"),
        Some(false),
    ));
    let p = with(&|p| p.service = "api.example.org".into());
    let wrong_service = signed(&p, "service")?;
    cases.push((
        "manifest-e303-before-e309",
        "Checks run in order: a bad signature is reported before a wrong service.",
        flip(&wrong_service, wrong_service.len() - 1),
        NOW,
        None,
        e("E303"),
        Some(false),
    ));

    // E309, E304, E306, E305, E307, E308
    cases.push((
        "manifest-e309-service",
        "service is api.example.org.",
        wrong_service,
        NOW,
        None,
        e("E309"),
        Some(true),
    ));
    cases.push((
        "manifest-e304-expired",
        "now is expires_at + SKEW + 1.",
        m0.clone(),
        base.expires_at + SKEW + 1,
        None,
        e("E304"),
        Some(true),
    ));
    cases.push((
        "manifest-e304-not-yet-valid",
        "issued_at is now + SKEW + 1.",
        m0.clone(),
        issued - SKEW - 1,
        None,
        e("E304"),
        Some(true),
    ));
    let later = with(&|p| {
        p.serial = 6;
        p.issued_at = NOW + SKEW + 1;
    });
    cases.push((
        "manifest-e304-clock-rollback",
        "now + SKEW is before the stored manifest's issued_at.",
        m0.clone(),
        NOW,
        Some(Stored {
            serial: 6,
            issued_at: later.issued_at,
            payload: later.encode()?,
        }),
        e("E304"),
        Some(true),
    ));
    let p = with(&|p| {
        p.expires_at = p.issued_at + u64::from(FLOOR_MAX_LIFETIME) + 1;
        p.keys[0].not_after = p.expires_at;
    });
    cases.push((
        "manifest-e306-floor",
        "Lifetime is 30 days + 1 second, above the floor.",
        signed(&p, "lifetime floor")?,
        NOW,
        None,
        e("E306"),
        Some(true),
    ));
    let p = with(&|p| p.max_lifetime = 6 * 86_400);
    cases.push((
        "manifest-e306-own-policy",
        "Lifetime is 7 days, above the manifest's own max_lifetime of 6 days.",
        signed(&p, "lifetime own")?,
        NOW,
        None,
        e("E306"),
        Some(true),
    ));
    let higher = with(&|p| p.serial = 8);
    cases.push((
        "manifest-e305-lower-serial",
        "Stored manifest has a higher serial.",
        m0.clone(),
        NOW,
        Some(Stored {
            serial: 8,
            issued_at: issued,
            payload: higher.encode()?,
        }),
        e("E305"),
        Some(true),
    ));
    let changed = with(&|p| p.expires_at += 1);
    cases.push((
        "manifest-e305-same-serial",
        "Stored manifest has the same serial and a different payload.",
        m0.clone(),
        NOW,
        Some(Stored {
            serial: 7,
            issued_at: issued,
            payload: changed.encode()?,
        }),
        e("E305"),
        Some(true),
    ));
    let p = with(&|p| p.keys[0].key_id = flip(&p.keys[0].key_id, 15));
    cases.push((
        "manifest-e307-key-id",
        "A key_id does not match its key (signed).",
        signed(&p, "key id")?,
        NOW,
        None,
        e("E307"),
        Some(true),
    ));
    let p = with(&|p| p.keys = vec![k_next.clone()]);
    cases.push((
        "manifest-e308-not-yet-valid-key",
        "The only key's not_before is after now + SKEW.",
        signed(&p, "future key")?,
        NOW,
        None,
        e("E308"),
        Some(true),
    ));
    let p = with(&|p| p.keys[0].not_after = NOW - SKEW - 1);
    cases.push((
        "manifest-e308-expired-key",
        "The only key's not_after + SKEW is before now.",
        signed(&p, "expired key")?,
        NOW,
        None,
        e("E308"),
        Some(true),
    ));
    let p = with(&|p| p.min_version = 2);
    cases.push((
        "manifest-e308-min-version",
        "min_version 2 is above the SDK's format version 1.",
        signed(&p, "min version")?,
        NOW,
        None,
        e("E308"),
        Some(true),
    ));
    let p = with(&|p| p.suites = vec![OTHER_SUITE.to_vec()]);
    cases.push((
        "manifest-e308-suite",
        "The policy allows only a suite that is not in 1.2: no usable key.",
        signed(&p, "suite")?,
        NOW,
        None,
        e("E308"),
        Some(true),
    ));

    let mut v = Vec::new();
    for (id, desc, manifest, now, stored, expected, sigs) in cases {
        if let Some(valid) = sigs
            && verify(&a, &manifest) != valid
        {
            return Err(format!("{id}: signature check is not {valid}").into());
        }
        let stored = stored.map(
            |s| json!({"serial": s.serial, "issued_at": s.issued_at, "payload": hex(&s.payload)}),
        );
        v.push(json!({"id": id, "description": desc, "now": now, "stored": stored, "manifest": hex(&manifest), "expected": expected}));
    }
    Ok(json!({
        "version": 1,
        "group": "manifest",
        "service": SERVICE,
        "signers": [signer_json(&a)],
        "other_signers": [signer_json(&b)],
        "format_version": 1,
        "vectors": v,
    }))
}
