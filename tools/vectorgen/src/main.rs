//! Generates the EnvelopeQ test vectors in `test-vectors/v1/` (spec chapter 5).
//!
//! It holds a minimal reference implementation of spec chapters 1 to 3: it seals requests
//! and responses, signs manifests and device requests, and runs the server and client
//! checks that decide the expected result of every vector. Every primitive comes from libcrux. All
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
const SERVER_MAX_ENVELOPE: usize = 8192;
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
    let devices = devices()?;
    let request = request_ok(&keys[0], &devices)?;
    let files = [
        ("request.json", request_vectors(&keys[0], &devices)?),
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

// ---- request (1.3, 3.2, 3.3) -------------------------------------------------------------

const REQ_CT: &str = "application/envelopeq-request";
const META: usize = 25;
const SIGNED_META: usize = META + 16 + SIG_LEN;
const DEVICE_CTX: &[u8] = b"envelopeq device sig";

#[derive(Clone, Copy)]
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
    plaintext: Vec<u8>,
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

/// `tbs` of a device signature (3.3).
fn device_tbs(
    hdr: &[u8],
    enc: &[u8],
    h: &Http,
    ts: u64,
    rid: &[u8],
    id: &[u8],
    body: &[u8],
) -> Res<Vec<u8>> {
    Ok([
        b"envelopeq device sig".as_slice(),
        &[0],
        hdr,
        enc,
        &request_aad(h)?,
        &ts.to_be_bytes(),
        rid,
        id,
        &sha256(body),
    ]
    .concat())
}

/// The plaintext of a request envelope (3.2): `meta || body`, built after `SetupBaseS`
/// because a device signature covers `hdr` and `enc`.
struct Plain<'a> {
    kind: u8,
    ts: u64,
    rid: Vec<u8>,
    device: Option<&'a Signer>,
    /// `device_id` written in `meta` and signed, when it is not the device's own.
    device_id: Option<Vec<u8>>,
    mldsa_ctx: &'a [u8],
    /// The body the signature covers, when it is not `body`.
    signed_body: Option<&'a [u8]>,
    high_s: bool,
    /// Replaces the ECDSA `s` (for out-of-range values).
    set_s: Option<Vec<u8>>,
    body: &'a [u8],
    /// Changes applied to the finished plaintext: flip one byte, then cut it to a length.
    flip: Option<usize>,
    truncate: Option<usize>,
}

impl<'a> Plain<'a> {
    fn new(rid: &str, device: Option<&'a Signer>, body: &'a [u8]) -> Self {
        Plain {
            kind: u8::from(device.is_some()),
            ts: NOW,
            rid: rnd(&format!("{rid} request_id"), 16),
            device,
            device_id: None,
            mldsa_ctx: DEVICE_CTX,
            signed_body: None,
            high_s: false,
            set_s: None,
            body,
            flip: None,
            truncate: None,
        }
    }

    fn build(&self, label: &str, hdr: &[u8], enc: &[u8], h: &Http) -> Res<Vec<u8>> {
        let mut pt = [&[self.kind][..], &self.ts.to_be_bytes(), &self.rid].concat();
        if let Some(d) = self.device {
            let id = self.device_id.as_deref().unwrap_or(&d.id);
            let body = self.signed_body.unwrap_or(self.body);
            let tbs = device_tbs(hdr, enc, h, self.ts, &self.rid, id, body)?;
            let mut sig = sign_raw(d, &tbs, self.mldsa_ctx, &format!("{label} device"))?;
            if self.high_s {
                let s = neg_s(&sig[32..64]);
                sig[32..64].copy_from_slice(&s);
            }
            if let Some(s) = &self.set_s {
                sig[32..64].copy_from_slice(s);
            }
            pt.extend(id);
            pt.extend(sig);
        }
        pt.extend(self.body);
        if let Some(i) = self.flip {
            pt[i] ^= 0x01;
        }
        if let Some(n) = self.truncate {
            pt.truncate(n);
        }
        Ok(pt)
    }
}

/// Seal (1.3.4, 3.3.1). `eseed` is the 64-byte X-Wing encapsulation randomness.
fn seal_request(key: &ServerKey, eseed: &[u8], h: &Http, p: &Plain, label: &str) -> Res<Sealed> {
    let hdr = [&[1u8][..], &key.key_id, &SUITE].concat();
    let (info, aad) = (request_info(&hdr), request_aad(h)?);
    let pk = HpkePublicKey::new(key.pk.clone());
    let (enc, mut ctx) = hpke(eseed.to_vec())
        .setup_sender(&pk, &info, None, None, None)
        .map_err(err)?;
    let plaintext = p.build(label, &hdr, &enc, h)?;
    let ct = ctx.seal(&aad, &plaintext).map_err(err)?;
    let secret = ctx.export(b"envelopeq response", 32).map_err(err)?;
    Ok(Sealed {
        envelope: [hdr, enc.clone(), ct].concat(),
        enc,
        secret,
        info,
        aad,
        plaintext,
    })
}

/// Step 7 of 1.3.5.
fn open_request(key: &ServerKey, body: &[u8], h: &Http) -> Res<Vec<u8>> {
    let (hdr, rest) = body.split_at_checked(HDR).ok_or("short body")?;
    let (enc, ct) = rest.split_at_checked(NENC).ok_or("short body")?;
    let sk = HpkePrivateKey::new(key.sk.clone());
    let mut ctx = hpke(vec![])
        .setup_receiver(enc, &sk, &request_info(hdr), None, None, None)
        .map_err(err)?;
    ctx.open(&request_aad(h)?, ct).map_err(err)
}

// ---- reference server (1.3.5, 2.4.4, 3.5) --------------------------------------------------

/// A `DeviceKeyProvider` entry (3.7.3).
struct Provided {
    device_id: Vec<u8>,
    ecdsa: Vec<u8>,
    mldsa: Vec<u8>,
}

struct Server<'a> {
    key: &'a ServerKey,
    devices: Vec<Provided>,
    /// `ReplayGuard` entries: partition (`device_id` hex or `unsigned`) and `request_id`.
    seen: Vec<(String, Vec<u8>)>,
}

struct Req<'a> {
    content_type: &'a str,
    h: Http<'a>,
    body: Vec<u8>,
    signatures_required: bool,
    guard_available: bool,
}

struct Opened {
    plaintext: Vec<u8>,
    body: Vec<u8>,
    device_id: Option<Vec<u8>>,
}

fn device_id_of(ecdsa: &[u8], mldsa: &[u8]) -> Vec<u8> {
    sha256(&[b"envelopeq device id".as_slice(), &[0], ecdsa, mldsa].concat())[..16].to_vec()
}

fn server_open(s: &Server, r: &Req) -> Result<Opened, &'static str> {
    let b = &r.body;
    if r.content_type != REQ_CT {
        return Err("E101");
    }
    if b.len() > SERVER_MAX_ENVELOPE {
        return Err("E102");
    }
    if b.len() < HDR {
        return Err("E103");
    }
    if b[0] != 1 {
        return Err("E104");
    }
    if b[17..HDR] != SUITE {
        return Err("E105");
    }
    if b.len() < HDR + NENC + 16 {
        return Err("E103");
    }
    let ct = r.h.content_type.unwrap_or("");
    if !(1..=32).contains(&r.h.method.len())
        || !(1..=8192).contains(&r.h.target.len())
        || ct.len() > 256
    {
        return Err("E106");
    }
    // 2.4.4. Format version 1 defines one suite and step 4 already checked it, so the
    // suite always equals the key's suite and is allowed: E311 and E312 cannot occur.
    if b[1..17] != s.key.key_id[..] {
        return Err("E310");
    }
    let pt = open_request(s.key, b, &r.h).map_err(|_| "E201")?;
    after_open(s, r, &b[..HDR], &b[HDR..HDR + NENC], pt)
}

/// The checks of 3.5, in order.
fn after_open(
    s: &Server,
    r: &Req,
    hdr: &[u8],
    enc: &[u8],
    pt: Vec<u8>,
) -> Result<Opened, &'static str> {
    let signed = pt.first() == Some(&1);
    if pt.len() < META || pt[0] > 1 || (signed && pt.len() < SIGNED_META) {
        return Err("E401");
    }
    let ts = u64::from_be_bytes(pt[1..9].try_into().map_err(|_| "E401")?);
    if ts >= 1 << 63 {
        return Err("E401");
    }
    if ts.abs_diff(NOW) > SKEW {
        return Err("E402");
    }
    if !signed && r.signatures_required {
        return Err("E406");
    }
    let rid = &pt[9..META];
    let (device_id, body) = if signed {
        let id = &pt[META..META + 16];
        let p = s.devices.iter().find(|p| p.device_id == id).ok_or("E404")?;
        let valid = p.ecdsa.len() == 65
            && p.ecdsa[0] == 0x04
            && p256::PublicKey::try_from(&p.ecdsa[1..]).is_ok()
            && p.mldsa.len() == 1952;
        if !valid || device_id_of(&p.ecdsa, &p.mldsa) != id {
            return Err("E404");
        }
        let body = &pt[SIGNED_META..];
        let tbs = device_tbs(hdr, enc, &r.h, ts, rid, id, body).map_err(|_| "E401")?;
        if !verify_raw(
            &p.ecdsa,
            &p.mldsa,
            &tbs,
            DEVICE_CTX,
            &pt[META + 16..SIGNED_META],
        ) {
            return Err("E405");
        }
        (Some(id.to_vec()), body.to_vec())
    } else {
        (None, pt[META..].to_vec())
    };
    if !r.guard_available {
        return Err("E407");
    }
    if s.seen.iter().any(|(_, x)| x == rid) {
        return Err("E403");
    }
    Ok(Opened {
        plaintext: pt,
        body,
        device_id,
    })
}

/// HTTP status of a code (2.6.1, 3.9).
fn status_of(code: &str) -> u16 {
    match code {
        "E101" => 415,
        "E102" => 413,
        "E204" => 500,
        "E403" => 409,
        "E404" | "E405" | "E406" => 403,
        "E407" => 503,
        _ => 400,
    }
}

/// Plaintext of an encrypted error response (3.8).
fn problem_plaintext(code: &str, server_now: u64) -> String {
    let status = status_of(code);
    if code == "E402" {
        format!(r#"{{"status":{status},"code":"{code}","now":{server_now}}}"#)
    } else {
        format!(r#"{{"status":{status},"code":"{code}"}}"#)
    }
}

/// What the server answers: a body for steps 1 to 7 (2.6.1), an encrypted problem for 3.5 (3.8).
fn request_expected(res: &Result<Opened, &str>) -> Value {
    match res {
        Ok(o) => json!({
            "plaintext": hex(&o.plaintext),
            "body": hex(&o.body),
            "device_id": o.device_id.as_deref().map(hex),
        }),
        Err(code) if code.starts_with("E4") => {
            json!({"error": code, "status": status_of(code), "problem": problem_plaintext(code, NOW)})
        }
        Err(code) => json!({
            "error": code,
            "status": status_of(code),
            "body": format!(r#"{{"status":{},"code":"{code}"}}"#, status_of(code)),
        }),
    }
}

fn provided_json(p: &Provided) -> Value {
    json!({"device_id": hex(&p.device_id), "ecdsa_public_key": hex(&p.ecdsa), "mldsa_public_key": hex(&p.mldsa)})
}

fn provided(d: &Signer) -> Provided {
    Provided {
        device_id: d.id.clone(),
        ecdsa: d.ecdsa_pk.clone(),
        mldsa: d.mldsa.verification_key.as_ref().to_vec(),
    }
}

const OK_HTTP: Http = Http {
    method: "POST",
    target: "/v1/transfers?dry_run=1",
    content_type: Some("application/json"),
};
const OK_BODY: &[u8] = br#"{"amount":"10.00","currency":"EUR","to":"DE89370400440532013000"}"#;

struct Devices {
    d1: Signer,
    d2: Signer,
    d3: Signer,
    unknown: Signer,
}

fn devices() -> Res<Devices> {
    Ok(Devices {
        d1: keypair("device 1", b"envelopeq device id")?,
        d2: keypair("device 2", b"envelopeq device id")?,
        d3: keypair("device 3", b"envelopeq device id")?,
        unknown: keypair("device unknown", b"envelopeq device id")?,
    })
}

fn request_ok(key: &ServerKey, d: &Devices) -> Res<Sealed> {
    let p = Plain::new("request-ok", Some(&d.d1), OK_BODY);
    seal_request(
        key,
        &rnd("request-ok eseed", 64),
        &OK_HTTP,
        &p,
        "request-ok",
    )
}

/// A vector case: either a sealed envelope (`Plain`) or raw bytes.
enum Body<'a> {
    Sealed(Plain<'a>),
    Raw(Vec<u8>),
}

fn case<'a>(
    id: &'a str,
    desc: &'a str,
    h: Http<'a>,
    body: Body<'a>,
    req: bool,
    expect: &'a str,
) -> ReqCase<'a> {
    ReqCase {
        id,
        desc,
        content_type: REQ_CT,
        h,
        body,
        signatures_required: req,
        guard_available: true,
        expect,
    }
}

struct ReqCase<'a> {
    id: &'a str,
    desc: &'a str,
    content_type: &'a str,
    h: Http<'a>,
    body: Body<'a>,
    signatures_required: bool,
    guard_available: bool,
    expect: &'a str,
}

fn request_vectors(key: &ServerKey, d: &Devices) -> Res<Value> {
    let long_ct = long_ct();
    // d3's entry has an ECDSA key that is not a P-256 point; its device_id matches it.
    let bad_ecdsa = [&[0x04u8][..], &[0u8; 64]].concat();
    let d3_mldsa = d.d3.mldsa.verification_key.as_ref().to_vec();
    let bad_id = device_id_of(&bad_ecdsa, &d3_mldsa);
    let replayed = rnd("replayed request_id", 16);
    let replayed_signed = rnd("replayed signed request_id", 16);
    let server = Server {
        key,
        devices: vec![
            provided(&d.d1),
            // The provider answers for d2's device_id with d1's keys.
            Provided {
                device_id: d.d2.id.clone(),
                ..provided(&d.d1)
            },
            Provided {
                device_id: bad_id.clone(),
                ecdsa: bad_ecdsa,
                mldsa: d3_mldsa,
            },
        ],
        seen: vec![
            ("unsigned".into(), replayed.clone()),
            (hex(&d.d1.id), replayed_signed.clone()),
        ],
    };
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
    let long_target = format!("/{}", "a".repeat(8192));
    let ok = request_ok(key, d)?;
    let env = &ok.envelope;
    let s1 = |id: &str| Plain::new(id, Some(&d.d1), OK_BODY);
    let un = |id: &str| Plain::new(id, None, OK_BODY);
    let other_body: &[u8] =
        br#"{"amount":"9999.00","currency":"EUR","to":"DE89370400440532013000"}"#;
    let sig_at = META + 16;

    let cases: Vec<ReqCase> = vec![
        case(
            "request-ok",
            "Signed request, JSON body, a query in the target.",
            OK_HTTP,
            Body::Sealed(s1("request-ok")),
            true,
            "ok",
        ),
        case(
            "request-ok-empty",
            "Unsigned request with an empty body and no EnvelopeQ-Content-Type, to a service where signatures are optional: the smallest envelope that passes every check (1159 + 25 bytes).",
            empty,
            Body::Sealed(Plain::new("request-ok-empty", None, b"")),
            false,
            "ok",
        ),
        case(
            "request-ok-raw-target",
            "Target and content type are bound byte-exact: no decoding, no dot-segment removal.",
            raw,
            Body::Sealed(Plain::new("request-ok-raw-target", None, b"hello")),
            false,
            "ok",
        ),
        case(
            "request-ok-skew",
            "timestamp is now + SKEW: still accepted.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: NOW + SKEW,
                ..s1("request-ok-skew")
            }),
            true,
            "ok",
        ),
        case(
            "request-ok-ecdsa-n-minus-s",
            "Device ECDSA signature (r, n - s): also valid.",
            OK_HTTP,
            Body::Sealed(Plain {
                high_s: true,
                ..s1("request-ok-ecdsa-n-minus-s")
            }),
            true,
            "ok",
        ),
        // 1.3.5 steps 1 to 7
        ReqCase {
            content_type: "application/octet-stream",
            ..case(
                "request-e101-content-type",
                "Content-Type is not application/envelopeq-request.",
                OK_HTTP,
                Body::Raw(env.clone()),
                true,
                "E101",
            )
        },
        ReqCase {
            content_type: "application/envelopeq-request; charset=utf-8",
            ..case(
                "request-e101-parameter",
                "Content-Type has a parameter.",
                OK_HTTP,
                Body::Raw(env.clone()),
                true,
                "E101",
            )
        },
        ReqCase {
            content_type: "text/plain",
            ..case(
                "request-e101-before-e103",
                "Checks run in order: a wrong Content-Type is reported before a short body.",
                OK_HTTP,
                Body::Raw(env[..10].to_vec()),
                true,
                "E101",
            )
        },
        case(
            "request-e102-too-large",
            "Body is one byte larger than the server's max_envelope_size (8192).",
            OK_HTTP,
            Body::Raw(vec![0x61; SERVER_MAX_ENVELOPE + 1]),
            true,
            "E102",
        ),
        case(
            "request-e103-short-header",
            "Body is shorter than the 23-byte header.",
            OK_HTTP,
            Body::Raw(env[..HDR - 1].to_vec()),
            true,
            "E103",
        ),
        case(
            "request-e103-short-suite",
            "Body is one byte shorter than 23 + Nenc + Nt for the suite.",
            OK_HTTP,
            Body::Raw(env[..HDR + NENC + 15].to_vec()),
            true,
            "E103",
        ),
        case(
            "request-e104-version",
            "Version byte is 0x02.",
            OK_HTTP,
            Body::Raw([&[0x02], &env[1..]].concat()),
            true,
            "E104",
        ),
        case(
            "request-e105-suite",
            "KEM ID is 0x0020, which is not a suite of 1.2.",
            OK_HTTP,
            Body::Raw([&env[..17], &[0x00, 0x20], &env[19..]].concat()),
            true,
            "E105",
        ),
        case(
            "request-e106-method",
            "Method is 33 bytes.",
            Http {
                method: "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFG",
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E106",
        ),
        case(
            "request-e106-target",
            "Target is 8193 bytes.",
            Http {
                target: &long_target,
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E106",
        ),
        case(
            "request-e106-content-type",
            "EnvelopeQ-Content-Type is 257 bytes.",
            Http {
                content_type: Some(long_ct.as_str()),
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E106",
        ),
        case(
            "request-e310-key-id",
            "key_id is not a key of the server.",
            OK_HTTP,
            Body::Raw(flip(env, 1)),
            true,
            "E310",
        ),
        case(
            "request-e201-ciphertext",
            "Last ciphertext byte changed.",
            OK_HTTP,
            Body::Raw(flip(env, env.len() - 1)),
            true,
            "E201",
        ),
        case(
            "request-e201-enc",
            "First byte of enc changed.",
            OK_HTTP,
            Body::Raw(flip(env, HDR)),
            true,
            "E201",
        ),
        case(
            "request-e201-target",
            "Envelope of request-ok received with another query.",
            Http {
                target: "/v1/transfers?dry_run=0",
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E201",
        ),
        case(
            "request-e201-method",
            "Envelope of request-ok received with another method.",
            Http {
                method: "PUT",
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E201",
        ),
        case(
            "request-e201-content-type",
            "Envelope of request-ok received without EnvelopeQ-Content-Type.",
            Http {
                content_type: None,
                ..OK_HTTP
            },
            Body::Raw(env.clone()),
            true,
            "E201",
        ),
        // 3.5 step 1
        case(
            "request-e401-short",
            "Plaintext is 24 bytes, one shorter than an unsigned meta.",
            OK_HTTP,
            Body::Sealed(Plain {
                truncate: Some(META - 1),
                ..un("request-e401-short")
            }),
            false,
            "E401",
        ),
        case(
            "request-e401-kind",
            "kind is 0x02.",
            OK_HTTP,
            Body::Sealed(Plain {
                kind: 2,
                ..un("request-e401-kind")
            }),
            false,
            "E401",
        ),
        case(
            "request-e401-signed-short",
            "kind is 0x01 and the plaintext is 3413 bytes, one shorter than a signed meta.",
            OK_HTTP,
            Body::Sealed(Plain {
                truncate: Some(SIGNED_META - 1),
                ..s1("request-e401-signed-short")
            }),
            true,
            "E401",
        ),
        case(
            "request-e401-timestamp",
            "timestamp is 2^63.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: 1 << 63,
                ..un("request-e401-timestamp")
            }),
            false,
            "E401",
        ),
        // step 2
        case(
            "request-e402-past",
            "timestamp is now - SKEW - 1.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: NOW - SKEW - 1,
                ..s1("request-e402-past")
            }),
            true,
            "E402",
        ),
        case(
            "request-e402-future",
            "timestamp is now + SKEW + 1.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: NOW + SKEW + 1,
                ..s1("request-e402-future")
            }),
            true,
            "E402",
        ),
        case(
            "request-e402-before-e406",
            "Checks run in order: a stale unsigned request to a service that requires signatures is E402.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: NOW - SKEW - 1,
                ..un("request-e402-before-e406")
            }),
            true,
            "E402",
        ),
        // step 3
        case(
            "request-e406-unsigned",
            "Unsigned request to a service that requires signatures.",
            OK_HTTP,
            Body::Sealed(un("request-e406-unsigned")),
            true,
            "E406",
        ),
        // step 4
        case(
            "request-e404-unknown-device",
            "The DeviceKeyProvider has no keys for the device_id.",
            OK_HTTP,
            Body::Sealed(Plain::new(
                "request-e404-unknown-device",
                Some(&d.unknown),
                OK_BODY,
            )),
            true,
            "E404",
        ),
        case(
            "request-e404-key-mismatch",
            "The provider returns keys whose device_id is not the one in meta.",
            OK_HTTP,
            Body::Sealed(Plain::new(
                "request-e404-key-mismatch",
                Some(&d.d2),
                OK_BODY,
            )),
            true,
            "E404",
        ),
        case(
            "request-e404-invalid-key",
            "The provider returns an ECDSA key that is not a P-256 point.",
            OK_HTTP,
            Body::Sealed(Plain {
                device_id: Some(bad_id.clone()),
                ..Plain::new("request-e404-invalid-key", Some(&d.d3), OK_BODY)
            }),
            true,
            "E404",
        ),
        case(
            "request-e405-ecdsa",
            "Last byte of sig_ecdsa changed.",
            OK_HTTP,
            Body::Sealed(Plain {
                flip: Some(sig_at + 63),
                ..s1("request-e405-ecdsa")
            }),
            true,
            "E405",
        ),
        case(
            "request-e405-mldsa",
            "Last byte of sig_mldsa changed.",
            OK_HTTP,
            Body::Sealed(Plain {
                flip: Some(SIGNED_META - 1),
                ..s1("request-e405-mldsa")
            }),
            true,
            "E405",
        ),
        case(
            "request-e405-mldsa-context",
            "ML-DSA signature made with the manifest context string.",
            OK_HTTP,
            Body::Sealed(Plain {
                mldsa_ctx: MLDSA_CTX,
                ..s1("request-e405-mldsa-context")
            }),
            true,
            "E405",
        ),
        case(
            "request-e405-body",
            "The signatures cover another body than the one sent.",
            OK_HTTP,
            Body::Sealed(Plain {
                signed_body: Some(other_body),
                ..s1("request-e405-body")
            }),
            true,
            "E405",
        ),
        // step 5
        case(
            "request-e403-replay",
            "request_id is already in the ReplayGuard, in the unsigned partition: a request_id is unique across partitions.",
            OK_HTTP,
            Body::Sealed(Plain {
                rid: replayed.clone(),
                ..s1("request-e403-replay")
            }),
            true,
            "E403",
        ),
        case(
            "request-e403-replay-device-partition",
            "Unsigned request whose request_id is already in a device's partition.",
            OK_HTTP,
            Body::Sealed(Plain {
                rid: replayed_signed.clone(),
                ..un("request-e403-replay-device-partition")
            }),
            false,
            "E403",
        ),
        case(
            "request-ok-skew-past",
            "timestamp is now - SKEW: still accepted.",
            OK_HTTP,
            Body::Sealed(Plain {
                ts: NOW - SKEW,
                ..s1("request-ok-skew-past")
            }),
            true,
            "ok",
        ),
        case(
            "request-e405-ecdsa-zero-s",
            "ECDSA s is 0, outside [1, n - 1].",
            OK_HTTP,
            Body::Sealed(Plain {
                set_s: Some(vec![0; 32]),
                ..s1("request-e405-ecdsa-zero-s")
            }),
            true,
            "E405",
        ),
        case(
            "request-e405-ecdsa-s-eq-n",
            "ECDSA s is n, outside [1, n - 1].",
            OK_HTTP,
            Body::Sealed(Plain {
                set_s: Some(P256_N.to_vec()),
                ..s1("request-e405-ecdsa-s-eq-n")
            }),
            true,
            "E405",
        ),
        ReqCase {
            guard_available: false,
            ..case(
                "request-e407-guard",
                "The ReplayGuard is unavailable.",
                OK_HTTP,
                Body::Sealed(s1("request-e407-guard")),
                true,
                "E407",
            )
        },
    ];

    let mut v = Vec::new();
    for c in cases {
        let (body, seal) = match &c.body {
            Body::Raw(b) => (b.clone(), Value::Null),
            Body::Sealed(p) => {
                let eseed = rnd(&format!("{} eseed", c.id), 64);
                let s = seal_request(key, &eseed, &c.h, p, c.id)?;
                let seal = json!({"eseed": hex(&eseed), "plaintext": hex(&s.plaintext), "info": hex(&s.info), "aad": hex(&s.aad)});
                (s.envelope, seal)
            }
        };
        let req = Req {
            content_type: c.content_type,
            h: c.h,
            body: body.clone(),
            signatures_required: c.signatures_required,
            guard_available: c.guard_available,
        };
        let res = server_open(&server, &req);
        let got = match &res {
            Ok(_) => "ok",
            Err(e) => e,
        };
        let named = if c.expect == "ok" {
            c.id.starts_with("request-ok")
        } else {
            c.id.starts_with(&format!("request-{}-", c.expect.to_lowercase()))
        };
        if got != c.expect || !named {
            return Err(format!(
                "{}: reference server says {got}, case says {}",
                c.id, c.expect
            )
            .into());
        }
        if c.id == "request-ok" && body != *env {
            return Err("request-ok: not the envelope the response vectors use".into());
        }
        if c.id == "request-ok-empty" && body.len() != HDR + NENC + 16 + META {
            return Err("request-ok-empty: wrong length".into());
        }
        v.push(json!({
            "id": c.id, "description": c.desc, "content_type": c.content_type, "method": c.h.method,
            "target": c.h.target, "envelopeq_content_type": c.h.content_type, "body": hex(&body),
            "device_signatures": if c.signatures_required { "required" } else { "optional" },
            "replay_guard": if c.guard_available { "available" } else { "unavailable" },
            "seal": seal, "expected": request_expected(&res),
        }));
    }

    Ok(json!({
        "version": 1,
        "group": "request",
        "service": SERVICE,
        "server": {
            "now": NOW,
            "keys": [server_key_json(key)],
            "policy": {"suites": [hex(&SUITE)], "min_version": 1, "max_envelope_size": SERVER_MAX_ENVELOPE},
            "devices": server.devices.iter().map(provided_json).collect::<Vec<_>>(),
            "replay": server.seen.iter().map(|(p, r)| json!({"partition": p, "request_id": hex(r)})).collect::<Vec<_>>(),
        },
        "device_keys": [key_json(&d.d1, "device_id"), key_json(&d.d2, "device_id"), key_json(&d.d3, "device_id"), key_json(&d.unknown, "device_id")],
        "vectors": v,
    }))
}

/// An `EnvelopeQ-Content-Type` of 257 bytes, one over the bound of 1.3.3 and 1.4.3.
fn long_ct() -> String {
    format!("application/{}", "a".repeat(245))
}

// ---- response (1.4, 2.6.2, 3.6.2, 3.8) -------------------------------------------------------

const RESP_CT: &str = "application/envelopeq-response";
const PROBLEM_CT: &str = "application/envelopeq-problem+json";
const MAX_RESPONSE: usize = 16_777_216;

fn response_key(req: &Sealed, nonce: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let kdf = TwoStageKdfAlgorithm::HkdfSha256;
    let prk = C::kdf_extract(kdf, &[&req.enc, nonce].concat(), &req.secret).map_err(err)?;
    let key = C::kdf_expand(kdf, &prk, b"key", 32).map_err(err)?;
    Ok((key, C::kdf_expand(kdf, &prk, b"nonce", 12).map_err(err)?))
}

fn response_aad(status: u16, ct: Option<&str>) -> Res<Vec<u8>> {
    Ok([&status.to_be_bytes()[..], &lp(ct.unwrap_or("").as_bytes())?].concat())
}

fn seal_response(
    req: &Sealed,
    label: &str,
    status: u16,
    ct: Option<&str>,
    pt: &[u8],
) -> Res<(Vec<u8>, Value)> {
    let nonce = rnd(&format!("{label} response_nonce"), 32);
    let (k, n) = response_key(req, &nonce)?;
    let aad = response_aad(status, ct)?;
    let c = C::aead_seal(AeadAlgorithm::Aes256Gcm, &k, &n, &aad, pt).map_err(err)?;
    let seal = json!({"response_nonce": hex(&nonce), "plaintext": hex(pt), "aead_key": hex(&k), "aead_nonce": hex(&n), "aad": hex(&aad)});
    Ok(([nonce, c].concat(), seal))
}

/// Client state and settings for one response.
#[derive(Clone, Copy)]
struct Client {
    max_response_size: usize,
    now: u64,
    elapsed: u64,
    offset: i64,
}

const CLIENT: Client = Client {
    max_response_size: MAX_RESPONSE,
    now: NOW,
    elapsed: 1,
    offset: 0,
};

struct Resp<'a> {
    status: u16,
    content_type: &'a str,
    ect: Option<&'a str>,
    content_encoding: Option<&'a str>,
    body: Vec<u8>,
    client: Client,
}

/// The server code of an unencrypted error response (2.6.2 step 1).
fn server_code(body: &[u8]) -> Option<String> {
    if body.len() > 1024 {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    if count_members(body, "code") != 1 {
        return None;
    }
    let code = v.as_object()?.get("code")?.as_str()?;
    let b = code.as_bytes();
    let ok = b.len() == 4
        && b[0] == b'E'
        && (b'1'..=b'4').contains(&b[1])
        && b[2..].iter().all(u8::is_ascii_digit);
    ok.then(|| code.to_string())
}

/// The number of members named `name` at the top level of a JSON object. serde_json keeps
/// only the last of duplicate members, and 2.6.2 needs exactly one `code`. `body` is valid JSON.
fn count_members(body: &[u8], name: &str) -> usize {
    let (mut depth, mut i, mut n, mut key) = (0usize, 0, 0, false);
    while i < body.len() {
        match body[i] {
            b'{' | b'[' => {
                depth += 1;
                key = body[i] == b'{' && depth == 1;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => key = depth == 1,
            b'"' => {
                let start = i;
                i += 1;
                while i < body.len() && body[i] != b'"' {
                    i += usize::from(body[i] == b'\\') + 1;
                }
                let text = body.get(start..=i).unwrap_or_default();
                if key && serde_json::from_slice::<String>(text).ok().as_deref() == Some(name) {
                    n += 1;
                }
                key = false;
            }
            _ => {}
        }
        i += 1;
    }
    n
}

/// Reference client: 1.4.4, then 2.6.2 or 3.8.
fn client_open(req: &Sealed, r: &Resp) -> Res<Value> {
    let e = |code: &str| Ok(json!({"error": code}));
    if r.content_type != RESP_CT {
        let media = r.content_type.split(';').next().unwrap_or("").trim();
        if media.eq_ignore_ascii_case("application/problem+json") {
            return Ok(json!({"error": "E313", "server_code": server_code(&r.body)}));
        }
        return e("E108");
    }
    if r.content_encoding.is_some_and(|c| c != "identity") {
        return e("E110");
    }
    if r.body.len() > r.client.max_response_size {
        return e("E109");
    }
    if r.body.len() < 48 {
        return e("E107");
    }
    if r.ect.unwrap_or("").len() > 256 {
        return e("E106");
    }
    let (k, n) = response_key(req, &r.body[..32])?;
    let aad = response_aad(r.status, r.ect)?;
    let Ok(pt) = C::aead_open(AeadAlgorithm::Aes256Gcm, &k, &n, &aad, &r.body[32..]) else {
        return e("E202");
    };
    if r.ect != Some(PROBLEM_CT) {
        return Ok(json!({"plaintext": hex(&pt)}));
    }
    // 3.8: byte-exact one of the two forms, a code from E401 to E407, matching statuses.
    let parsed: Option<(String, Option<u64>)> =
        serde_json::from_slice::<Value>(&pt).ok().and_then(|v| {
            let code = v.get("code")?.as_str()?.to_string();
            Some((code, v.get("now").and_then(Value::as_u64)))
        });
    let Some((code, server_now)) = parsed else {
        return e("E409");
    };
    let in_range = code.len() == 4 && ("E401"..="E407").contains(&code.as_str());
    let canonical = problem_plaintext(&code, server_now.unwrap_or(0));
    let now_ok = code != "E402" || server_now.is_some_and(|t| t < 1 << 63);
    if !in_range || !now_ok || canonical.as_bytes() != pt || status_of(&code) != r.status {
        return e("E409");
    }
    if code != "E402" {
        return Ok(json!({"error": code, "authenticated": true}));
    }
    // 3.6.2: take the server's offset only for a fresh response and a sane value.
    let new = i128::from(server_now.unwrap_or(0)) - i128::from(r.client.now);
    let offset = if r.client.elapsed <= 10 && new.unsigned_abs() <= 1 << 32 {
        i64::try_from(new)?
    } else {
        r.client.offset
    };
    Ok(json!({"error": code, "authenticated": true, "offset": offset}))
}

struct RespCase<'a> {
    id: &'a str,
    desc: &'a str,
    r: Resp<'a>,
    seal: Value,
}

#[allow(clippy::too_many_arguments, reason = "one row of the vector table")]
fn sealed_case<'a>(
    req: &Sealed,
    id: &'a str,
    desc: &'a str,
    status: u16,
    ect: Option<&'a str>,
    pt: &[u8],
    client: Client,
) -> Res<RespCase<'a>> {
    let (body, seal) = seal_response(req, id, status, ect, pt)?;
    Ok(RespCase {
        id,
        desc,
        r: Resp {
            status,
            content_type: RESP_CT,
            ect,
            content_encoding: None,
            body,
            client,
        },
        seal,
    })
}

fn raw<'a>(
    id: &'a str,
    desc: &'a str,
    status: u16,
    ct: &'a str,
    ect: Option<&'a str>,
    body: Vec<u8>,
) -> RespCase<'a> {
    RespCase {
        id,
        desc,
        r: Resp {
            status,
            content_type: ct,
            ect,
            content_encoding: None,
            body,
            client: CLIENT,
        },
        seal: Value::Null,
    }
}

fn response_vectors(req: &Sealed) -> Res<Value> {
    let long_ct = long_ct();
    let json_ct = Some("application/json");
    let problem_ct = "application/problem+json";
    let mut cases: Vec<RespCase> = Vec::new();
    let sealed = |id, desc, status, ect, pt: &[u8], client| {
        sealed_case(req, id, desc, status, ect, pt, client)
    };

    let ok = sealed(
        "response-ok",
        "JSON body, status 200.",
        200,
        json_ct,
        br#"{"id":"tx_1","status":"accepted"}"#,
        CLIENT,
    )?;
    let ok_body = ok.r.body.clone();
    let empty = sealed(
        "response-ok-empty",
        "Status 404, empty plaintext, no EnvelopeQ-Content-Type: the smallest body (48 bytes).",
        404,
        None,
        b"",
        CLIENT,
    )?;
    let empty_body = empty.r.body.clone();
    cases.push(ok);
    cases.push(empty);
    let mut at_limit = sealed(
        "response-ok-at-limit",
        "Body is exactly max_response_size, and Content-Encoding is identity.",
        200,
        json_ct,
        br#"{"id":"tx_1","status":"accepted"}"#,
        CLIENT,
    )?;
    at_limit.r.client.max_response_size = at_limit.r.body.len();
    at_limit.r.content_encoding = Some("identity");
    cases.push(at_limit);
    cases.push(sealed("response-ok-problem-case", "Inner content type differs from application/envelopeq-problem+json in case: an ordinary response, not 3.8.", 400, Some("Application/EnvelopeQ-Problem+JSON"), br#"{"status":400,"code":"E401"}"#, CLIENT)?);

    // 1.4.4 and 2.6.2
    cases.push(raw(
        "response-e108-content-type",
        "Content-Type is neither envelopeq-response nor problem+json.",
        200,
        "text/html",
        json_ct,
        ok_body.clone(),
    ));
    cases.push(raw(
        "response-e313-code",
        "Unencrypted error response with a server code.",
        400,
        problem_ct,
        None,
        br#"{"status":400,"code":"E201"}"#.to_vec(),
    ));
    cases.push(raw(
        "response-e313-media-type",
        "Media type compared case-insensitively, parameters ignored.",
        400,
        "Application/Problem+JSON; charset=utf-8",
        None,
        br#"{"status":400,"code":"E310"}"#.to_vec(),
    ));
    cases.push(raw(
        "response-e313-bad-code",
        "Code is not E, a digit from 1 to 4 and two more digits: no server code.",
        400,
        problem_ct,
        None,
        br#"{"status":400,"code":"E999"}"#.to_vec(),
    ));
    let big_problem = format!(
        r#"{{"status":400,"code":"E201","pad":"{}"}}"#,
        "a".repeat(1000)
    );
    cases.push(raw(
        "response-e313-too-long",
        "Body is longer than 1024 bytes: no server code.",
        400,
        problem_ct,
        None,
        big_problem.into_bytes(),
    ));
    cases.push(raw(
        "response-e313-duplicate-code",
        "Body has two code members: no server code.",
        400,
        problem_ct,
        None,
        br#"{"status":400,"code":"E310","code":"E201"}"#.to_vec(),
    ));
    cases.push(raw(
        "response-e313-not-json",
        "Body is not JSON: no server code.",
        500,
        problem_ct,
        None,
        b"Internal Server Error".to_vec(),
    ));
    let mut gzip = raw(
        "response-e110-gzip",
        "Content-Encoding is gzip.",
        200,
        RESP_CT,
        json_ct,
        ok_body.clone(),
    );
    gzip.r.content_encoding = Some("gzip");
    cases.push(gzip);
    let mut gzip_big = raw(
        "response-e110-before-e109",
        "Checks run in order: a content coding is reported before a body that is too large.",
        200,
        RESP_CT,
        json_ct,
        ok_body.clone(),
    );
    gzip_big.r.content_encoding = Some("gzip");
    gzip_big.r.client.max_response_size = ok_body.len() - 1;
    cases.push(gzip_big);
    let mut too_big = raw(
        "response-e109-too-large",
        "Body is one byte larger than max_response_size.",
        200,
        RESP_CT,
        json_ct,
        ok_body.clone(),
    );
    too_big.r.client.max_response_size = ok_body.len() - 1;
    cases.push(too_big);
    cases.push(raw(
        "response-e107-short",
        "Body is one byte shorter than L + Nt (48).",
        200,
        RESP_CT,
        json_ct,
        empty_body[..47].to_vec(),
    ));
    cases.push(raw(
        "response-e106-content-type",
        "EnvelopeQ-Content-Type is 257 bytes.",
        200,
        RESP_CT,
        Some(long_ct.as_str()),
        ok_body.clone(),
    ));
    cases.push(raw(
        "response-e202-ciphertext",
        "Last ciphertext byte changed.",
        200,
        RESP_CT,
        json_ct,
        flip(&ok_body, ok_body.len() - 1),
    ));
    cases.push(raw(
        "response-e202-nonce",
        "First byte of response_nonce changed.",
        200,
        RESP_CT,
        json_ct,
        flip(&ok_body, 0),
    ));
    cases.push(raw(
        "response-e202-status",
        "Body of response-ok received with status 201.",
        201,
        RESP_CT,
        json_ct,
        ok_body.clone(),
    ));
    cases.push(raw(
        "response-e202-content-type",
        "Body of response-ok received with another EnvelopeQ-Content-Type.",
        200,
        RESP_CT,
        Some("text/plain"),
        ok_body.clone(),
    ));

    // 3.8 and 3.6.2
    let p = Some(PROBLEM_CT);
    cases.push(sealed(
        "response-problem-e403",
        "Encrypted error response E403: the client fails with E403, authenticated.",
        409,
        p,
        br#"{"status":409,"code":"E403"}"#,
        CLIENT,
    )?);
    let skewed = problem_plaintext("E402", NOW + 1000);
    cases.push(sealed("response-problem-e402-offset", "Encrypted E402 that arrives 2 seconds after the request: offset becomes server now - client now.", 400, p, skewed.as_bytes(), Client { elapsed: 2, ..CLIENT })?);
    cases.push(sealed(
        "response-problem-e402-late",
        "Encrypted E402 that arrives 11 seconds after the request: the old offset is kept.",
        400,
        p,
        skewed.as_bytes(),
        Client {
            elapsed: 11,
            offset: -5,
            ..CLIENT
        },
    )?);
    let far = problem_plaintext("E402", NOW + (1 << 32) + 1);
    cases.push(sealed(
        "response-problem-e402-far",
        "Encrypted E402 whose offset would be 2^32 + 1 seconds: the old offset is kept.",
        400,
        p,
        far.as_bytes(),
        Client {
            offset: -5,
            ..CLIENT
        },
    )?);
    cases.push(sealed(
        "response-problem-e402-elapsed-10",
        "Encrypted E402 that arrives exactly 10 seconds after the request: the offset is taken.",
        400,
        p,
        skewed.as_bytes(),
        Client {
            elapsed: 10,
            ..CLIENT
        },
    )?);
    let edge = problem_plaintext("E402", NOW + (1 << 32));
    cases.push(sealed(
        "response-problem-e402-max",
        "Encrypted E402 whose offset is exactly 2^32 seconds: the offset is taken.",
        400,
        p,
        edge.as_bytes(),
        CLIENT,
    )?);
    let behind = problem_plaintext("E402", NOW - 1000);
    cases.push(sealed(
        "response-problem-e402-behind",
        "Encrypted E402 from a server 1000 seconds behind: the offset becomes negative.",
        400,
        p,
        behind.as_bytes(),
        CLIENT,
    )?);
    for (id, desc, status, pt) in [
        (
            "response-e409-extra-member",
            "Encrypted E403 with an extra member.",
            409,
            br#"{"status":409,"code":"E403","x":1}"#.as_slice(),
        ),
        (
            "response-e409-order",
            "Encrypted E403 with the members in the other order.",
            409,
            br#"{"code":"E403","status":409}"#.as_slice(),
        ),
        (
            "response-e409-duplicate",
            "Encrypted E403 with code twice.",
            409,
            br#"{"status":409,"code":"E403","code":"E403"}"#.as_slice(),
        ),
        (
            "response-e409-leading-zero",
            "Encrypted E403 with a leading zero in status.",
            409,
            br#"{"status":0409,"code":"E403"}"#.as_slice(),
        ),
        (
            "response-e409-now-not-e402",
            "Encrypted E403 that carries now.",
            409,
            br#"{"status":409,"code":"E403","now":1800000000}"#.as_slice(),
        ),
        (
            "response-e409-e402-status",
            "Encrypted E402 with HTTP status 409 and status 409 in the plaintext.",
            409,
            br#"{"status":409,"code":"E402","now":1800000000}"#.as_slice(),
        ),
    ] {
        cases.push(sealed(id, desc, status, p, pt, CLIENT)?);
    }
    cases.push(sealed(
        "response-e409-status",
        "Encrypted E403 with status 400 in the plaintext and in HTTP, not 409.",
        400,
        p,
        br#"{"status":400,"code":"E403"}"#,
        CLIENT,
    )?);
    cases.push(sealed(
        "response-e409-http-status",
        "Encrypted E403 whose HTTP status is 400 while the plaintext says 409.",
        400,
        p,
        br#"{"status":409,"code":"E403"}"#,
        CLIENT,
    )?);
    cases.push(sealed(
        "response-e409-whitespace",
        "Encrypted E403 with a space after a colon: not byte-exact.",
        409,
        p,
        br#"{"status": 409,"code":"E403"}"#,
        CLIENT,
    )?);
    cases.push(sealed(
        "response-e409-code",
        "Encrypted error response with E201, outside E401 to E407.",
        400,
        p,
        br#"{"status":400,"code":"E201"}"#,
        CLIENT,
    )?);
    cases.push(sealed(
        "response-e409-no-now",
        "Encrypted E402 without now.",
        400,
        p,
        br#"{"status":400,"code":"E402"}"#,
        CLIENT,
    )?);
    cases.push(sealed(
        "response-e409-now-range",
        "Encrypted E402 whose now is 2^63.",
        400,
        p,
        problem_plaintext("E402", 1 << 63).as_bytes(),
        CLIENT,
    )?);

    let mut v = Vec::new();
    for c in cases {
        let expected = client_open(req, &c.r)?;
        let positive = expected.get("plaintext").is_some();
        if positive && c.seal.is_null() {
            return Err(format!("{}: positive without seal inputs", c.id).into());
        }
        let prefix_ok = match expected["error"].as_str() {
            None => c.id.starts_with("response-ok"),
            Some(_) if expected["authenticated"] == true => c.id.starts_with("response-problem"),
            Some(code) => {
                c.id.starts_with(&format!("response-{}", code.to_lowercase()))
            }
        };
        if !prefix_ok {
            return Err(format!("{}: reference client says {expected}", c.id).into());
        }
        let r = &c.r;
        v.push(json!({
            "id": c.id, "description": c.desc, "status": r.status, "content_type": r.content_type,
            "envelopeq_content_type": r.ect, "content_encoding": r.content_encoding, "body": hex(&r.body),
            "client": {"max_response_size": r.client.max_response_size, "now": r.client.now, "elapsed": r.client.elapsed, "offset": r.client.offset},
            "seal": c.seal, "expected": expected,
        }));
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
    keypair(label, b"envelopeq signer")
}

/// An ECDSA P-256 and ML-DSA-65 key pair with its ID (2.2 for signers, 3.1 for devices).
fn keypair(label: &str, id_label: &[u8]) -> Res<Signer> {
    let ecdsa_sk_bytes = rnd32(&format!("{label} ecdsa"));
    let ecdsa_sk = p256::PrivateKey::try_from(&ecdsa_sk_bytes).map_err(err)?;
    let ecdsa_pk = [&[0x04][..], &ecdsa_sk.public_key().map_err(err)?.0].concat();
    let mldsa_seed = rnd32(&format!("{label} ml-dsa"));
    let mldsa = ml_dsa_65::generate_key_pair(mldsa_seed);
    let vk = mldsa.verification_key.as_ref();
    let id = sha256(&[id_label, &[0], &ecdsa_pk, vk].concat())[..16].to_vec();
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
    key_json(s, "signer_id")
}

fn key_json(s: &Signer, id_name: &str) -> Value {
    json!({
        id_name: hex(&s.id),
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
    Ok([payload, &sign_raw(s, &tbs(payload), mldsa_ctx, label)?].concat())
}

/// `sig_ecdsa || sig_mldsa` over `tbs` (2.3.2, 3.3).
fn sign_raw(s: &Signer, tbs: &[u8], mldsa_ctx: &[u8], label: &str) -> Res<Vec<u8>> {
    let mut k = Fixed(rnd(&format!("{label} ecdsa k"), 32));
    let sig = p256::rand::sign(DigestAlgorithm::Sha256, tbs, &s.ecdsa_sk, &mut k).map_err(err)?;
    let (r, sv) = sig.as_bytes();
    let ml = ml_dsa_65::sign(
        &s.mldsa.signing_key,
        tbs,
        mldsa_ctx,
        rnd32(&format!("{label} ml-dsa")),
    )
    .map_err(err)?;
    Ok([&r[..], &sv[..], ml.as_ref()].concat())
}

/// Step 3 of 2.3.3: both signatures verify. The generator's check of every vector.
fn verify(s: &Signer, manifest: &[u8]) -> bool {
    let Some(split) = manifest.len().checked_sub(SIG_LEN) else {
        return false;
    };
    let (payload, sigs) = manifest.split_at(split);
    let vk = s.mldsa.verification_key.as_ref();
    verify_raw(&s.ecdsa_pk, vk, &tbs(payload), MLDSA_CTX, sigs)
}

/// Both signatures of `sigs` (`sig_ecdsa || sig_mldsa`) verify over `tbs` (2.3.2, 3.3).
/// Not constant-time: it stops after the first failure. Fine for a generator; a server
/// MUST NOT reveal through timing which signature failed (3.5).
fn verify_raw(ecdsa_pk: &[u8], mldsa_pk: &[u8], tbs: &[u8], mldsa_ctx: &[u8], sigs: &[u8]) -> bool {
    let (Some(point), Ok(vk), Ok(r), Ok(sv), Ok(ml)) = (
        ecdsa_pk.get(1..),
        <[u8; 1952]>::try_from(mldsa_pk),
        sigs.get(..32).unwrap_or_default().try_into(),
        sigs.get(32..64).unwrap_or_default().try_into(),
        sigs.get(64..).unwrap_or_default().try_into(),
    ) else {
        return false;
    };
    let Ok(pk) = p256::PublicKey::try_from(point) else {
        return false;
    };
    p256::verify(
        DigestAlgorithm::Sha256,
        tbs,
        &p256::Signature::from_raw(r, sv),
        &pk,
    )
    .is_ok()
        && ml_dsa_65::verify(
            &ml_dsa_65::MLDSA65VerificationKey::new(vk),
            tbs,
            mldsa_ctx,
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

/// Reads the fields of a payload, front to back.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn lp(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?));
        (1..=max).contains(&n).then_some(())?;
        self.take(n)
    }
    fn count(&mut self) -> Option<usize> {
        let n = self.u8()?;
        (1..=16).contains(&n).then_some(usize::from(n))
    }
}

/// Step 4 of 2.3.3: the payload parses exactly as in 2.3.1.
fn parse_payload(payload: &[u8]) -> Option<Payload> {
    let mut c = Cursor(payload);
    let version = c.u8()?;
    let signer_id = c.take(16)?.to_vec();
    let service = String::from_utf8(c.lp(255)?.to_vec()).ok()?;
    let (serial, issued_at, expires_at) = (c.u64()?, c.u64()?, c.u64()?);
    let suites = (0..c.count()?)
        .map(|_| c.take(6).map(<[u8]>::to_vec))
        .collect::<Option<Vec<_>>>()?;
    let (min_version, max_envelope_size, max_lifetime) = (c.u8()?, c.u32()?, c.u32()?);
    let mut keys = Vec::new();
    for _ in 0..c.count()? {
        keys.push(Key {
            key_id: c.take(16)?.to_vec(),
            suite: c.take(6)?.to_vec(),
            not_before: c.u64()?,
            not_after: c.u64()?,
            pk: c.lp(4096)?.to_vec(),
        });
    }
    let below = |t: u64| t < 1 << 63;
    let ok = c.0.is_empty()
        && expires_at > issued_at
        && below(issued_at)
        && below(expires_at)
        && keys.iter().all(|k| {
            below(k.not_before)
                && below(k.not_after)
                && k.not_after > k.not_before
                && (k.suite != SUITE || k.pk.len() == 1216)
        })
        && keys
            .iter()
            .enumerate()
            .all(|(i, k)| keys[..i].iter().all(|o| o.key_id != k.key_id));
    ok.then_some(Payload {
        version,
        signer_id,
        service,
        serial,
        issued_at,
        expires_at,
        suites,
        min_version,
        max_envelope_size,
        max_lifetime,
        keys,
        trailing: vec![],
    })
}

/// Reference client: verification (2.3.3), effective policy (2.4.2) and key choice (2.3.4).
fn verify_manifest(
    signers: &[&Signer],
    body: &[u8],
    now: u64,
    stored: Option<&Stored>,
) -> Result<(Vec<u8>, Value), &'static str> {
    if body.len() > 65_536 || body.len() < 17 + SIG_LEN || body[0] != 1 {
        return Err("E301");
    }
    let signer = signers.iter().find(|s| s.id == body[1..17]).ok_or("E302")?;
    if !verify(signer, body) {
        return Err("E303");
    }
    let payload = &body[..body.len() - SIG_LEN];
    let p = parse_payload(payload).ok_or("E301")?;
    if p.service != SERVICE {
        return Err("E309");
    }
    let rollback = stored.is_some_and(|s| now + SKEW < s.issued_at);
    if p.issued_at > now + SKEW || now > p.expires_at + SKEW || rollback {
        return Err("E304");
    }
    let max_lifetime = p.max_lifetime.min(FLOOR_MAX_LIFETIME);
    if p.expires_at - p.issued_at > u64::from(max_lifetime) {
        return Err("E306");
    }
    if let Some(s) = stored
        && !(p.serial > s.serial || (p.serial == s.serial && payload == s.payload))
    {
        return Err("E305");
    }
    for k in &p.keys {
        if key_id(&k.suite, &k.pk).map_err(|_| "E307")? != k.key_id {
            return Err("E307");
        }
    }
    // The floor allows only SUITE, so the effective suites are SUITE or nothing.
    let suites: Vec<&[u8]> = if p.suites.iter().any(|x| x[..] == SUITE) {
        vec![&SUITE]
    } else {
        vec![]
    };
    let min_version = p.min_version.max(1);
    let usable = |k: &&Key| {
        suites.contains(&&k.suite[..])
            && min_version <= 1
            && k.not_before <= now + SKEW
            && now <= k.not_after + SKEW
    };
    // Greatest not_before; on a tie the first in the manifest.
    let chosen = p
        .keys
        .iter()
        .filter(usable)
        .fold(None, |best: Option<&Key>, k| match best {
            Some(b) if b.not_before >= k.not_before => Some(b),
            _ => Some(k),
        })
        .ok_or("E308")?;
    let mut policy = policy(&suites, max_lifetime);
    policy["min_version"] = json!(min_version);
    policy["max_envelope_size"] = json!(p.max_envelope_size.min(FLOOR_MAX_ENVELOPE));
    Ok((chosen.key_id.clone(), policy))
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
    let s_eq_n = [&m0[..sig_at + 32], &P256_N[..], &m0[sig_at + 64..]].concat();
    cases.push((
        "manifest-e303-ecdsa-s-eq-n",
        "ECDSA s is n, outside [1, n - 1].",
        s_eq_n,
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
        let got = match verify_manifest(&[&a], &manifest, now, stored.as_ref()) {
            Ok((k, policy)) => json!({"key_id": hex(&k), "policy": policy}),
            Err(code) => e(code),
        };
        if got != expected {
            return Err(format!("{id}: reference client says {got}").into());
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
