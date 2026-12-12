//! HPKE seal and open of a request (spec 1.3.4, 1.3.5 step 7) and the secret exported for
//! the response (1.4.2). HPKE is `hpke-rs` over the libcrux primitives (ADR 0007).

use core::fmt;

use hpke_rs::{Hpke, HpkeError, HpkePublicKey, Mode};
use hpke_rs_crypto::{
    HpkeCrypto,
    types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm},
};
use hpke_rs_libcrux::HpkeLibcrux;
use rand::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::{
    BoundValues, EnvelopeError, HDR_LEN, KEY_ID_LEN, MAX_ENVELOPE_SIZE, RequestParts, Result,
    Suite, encode_header, info,
};

/// Exporter context of the response secret (1.4.2).
const RESPONSE_LABEL: &[u8] = b"envelopeq response";
/// Length of the X-Wing shared secret, and of the dummy secret `open` uses after a KEM failure.
const SHARED_SECRET_LEN: usize = 32;

/// HPKE algorithms and `Npk` of a suite (1.2). The KEM is a named constant, never built from
/// wire bytes (ADR 0007).
fn algorithms(suite: Suite) -> (KemAlgorithm, KdfAlgorithm, AeadAlgorithm, usize) {
    match suite {
        Suite::XWingSha256Aes256Gcm => (
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::Aes256Gcm,
            1216,
        ),
    }
}

/// What a sealed or opened request leaves for its response (1.3.4): the suite, `enc` and the
/// secret exported from the HPKE context (1.4.2). The context itself is dropped, and the
/// secret is overwritten when this value is dropped (1.7 rule 1). `Debug` prints only the
/// suite and lengths.
pub struct RequestContext {
    suite: Suite,
    enc: Vec<u8>,
    secret: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for RequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContext")
            .field("suite", &self.suite)
            .field("enc_len", &self.enc.len())
            .field("secret_len", &self.secret.len())
            .finish_non_exhaustive()
    }
}

/// Seals a request (1.3.4) to the server key `pk_r` with its `key_id` and `suite`, and returns
/// the envelope `hdr || enc || ct` and the context for the response.
///
/// Errors: E102 if the envelope would be larger than `max_envelope_size` (capped at
/// [`MAX_ENVELOPE_SIZE`]), checked before any cryptography; E203 if `pk_r` is not a valid key
/// of the suite's KEM; E204 if `rng` fails. `rng` supplies the encapsulation randomness; it is
/// taken by value and must be `'static` because hpke-rs-libcrux implements its crypto
/// provider only for `R: TryCryptoRng + 'static`.
pub fn seal<R: TryCryptoRng + 'static>(
    pk_r: &[u8],
    key_id: &[u8; KEY_ID_LEN],
    suite: Suite,
    bound: &BoundValues<'_>,
    plaintext: &[u8],
    max_envelope_size: usize,
    rng: R,
) -> Result<(Vec<u8>, RequestContext)> {
    let (kem, kdf, aead, npk) = algorithms(suite);
    let size = HDR_LEN + suite.nenc() + plaintext.len() + suite.nt();
    if size > max_envelope_size.min(MAX_ENVELOPE_SIZE) {
        return Err(EnvelopeError::TooLarge);
    }
    if pk_r.len() != npk {
        return Err(EnvelopeError::InvalidPublicKey);
    }
    let hdr = encode_header(key_id, suite);
    let mut hpke = Hpke::<HpkeLibcrux<R>>::new_with_rng(Mode::Base, kem, kdf, aead, rng);
    let (enc, mut ctx) = hpke
        .setup_sender(
            &HpkePublicKey::new(pk_r.to_vec()),
            &info(&hdr),
            None,
            None,
            None,
        )
        .map_err(|e| match e {
            HpkeError::InsufficientRandomness => EnvelopeError::RandomnessFailed,
            _ => EnvelopeError::InvalidPublicKey,
        })?;
    // Seal and export cannot fail on a fresh context of a fixed suite; E203 is the seal code.
    let ct = ctx
        .seal(&bound.aad(), plaintext)
        .map_err(|_| EnvelopeError::InvalidPublicKey)?;
    let secret = ctx
        .export(RESPONSE_LABEL, suite.l())
        .map_err(|_| EnvelopeError::InvalidPublicKey)?;
    let envelope = [hdr.as_slice(), &enc, &ct].concat();
    let context = RequestContext {
        suite,
        enc,
        secret: Zeroizing::new(secret),
    };
    Ok((envelope, context))
}

/// Opens a parsed request (1.3.5 step 7) with the server private key `sk_r` and returns the
/// plaintext and the context for the response. Steps 1 to 6 are the caller's.
///
/// Every failure, in the KEM or in the AEAD, is the one error E201 (2.5). To keep the time
/// the same, a KEM failure still runs the key schedule and `Open`, with a dummy secret.
pub fn open(
    parts: &RequestParts<'_>,
    sk_r: &[u8],
    bound: &BoundValues<'_>,
) -> Result<(Zeroizing<Vec<u8>>, RequestContext)> {
    let suite = parts.suite;
    let (kem, kdf, aead, _) = algorithms(suite);
    // The KEM step of hpke-rs `setup_receiver` for X-Wing, split off so a failure takes the
    // same path through the key schedule and `Open` (2.5). It is the only branch on its result.
    let decapsulated = HpkeLibcrux::<NoRng>::kem_decaps(kem, parts.enc, sk_r);
    let kem_ok = decapsulated.is_ok();
    let shared = Zeroizing::new(decapsulated.unwrap_or_else(|_| vec![0; SHARED_SECRET_LEN]));

    let hpke = Hpke::<HpkeLibcrux<NoRng>>::new_with_rng(Mode::Base, kem, kdf, aead, NoRng);
    #[cfg(test)]
    steps::record(0);
    let mut ctx = hpke
        .key_schedule(&shared, &info(parts.hdr), &[], &[])
        .map_err(|_| EnvelopeError::OpenFailed)?;
    #[cfg(test)]
    steps::record(1);
    let opened = ctx.open(&bound.aad(), parts.ct);
    // The dummy key schedule is public, so a forged `ct` may open under it: never accept that.
    let plaintext = Zeroizing::new(opened.map_err(|_| EnvelopeError::OpenFailed)?);
    if !kem_ok {
        return Err(EnvelopeError::OpenFailed);
    }
    let secret = ctx
        .export(RESPONSE_LABEL, suite.l())
        .map_err(|_| EnvelopeError::OpenFailed)?;
    let context = RequestContext {
        suite,
        enc: parts.enc.to_vec(),
        secret: Zeroizing::new(secret),
    };
    Ok((plaintext, context))
}

/// The receiver draws no randomness. If hpke-rs ever asks, it fails (E204).
struct NoRng;

impl TryRng for NoRng {
    type Error = EnvelopeError;

    fn try_next_u32(&mut self) -> Result<u32> {
        Err(EnvelopeError::RandomnessFailed)
    }

    fn try_next_u64(&mut self) -> Result<u64> {
        Err(EnvelopeError::RandomnessFailed)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<()> {
        Err(EnvelopeError::RandomnessFailed)
    }
}

impl TryCryptoRng for NoRng {}

/// Counts the steps `open` runs, per test thread, for the structural 2.5 test.
#[cfg(test)]
mod steps {
    use core::cell::Cell;

    thread_local! {
        static STEPS: Cell<[u32; 2]> = const { Cell::new([0; 2]) };
    }

    /// Step 0 is the key schedule, step 1 the AEAD `Open`.
    pub(super) fn record(step: usize) {
        STEPS.with(|s| {
            let mut v = s.get();
            v[step] += 1;
            s.set(v);
        });
    }

    /// Returns the counts and resets them.
    pub(super) fn take() -> [u32; 2] {
        STEPS.with(|s| s.replace([0; 2]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_request;
    use EnvelopeError as E;
    use hpke_rs::HpkePrivateKey;

    const SUITE: Suite = Suite::XWingSha256Aes256Gcm;
    const KEY_ID: [u8; 16] = [0x11; 16];
    const ESEED: [u8; 64] = [0x42; 64];

    /// Hands out exactly its bytes, then fails.
    struct Fixed(Vec<u8>);

    impl TryRng for Fixed {
        type Error = EnvelopeError;
        fn try_next_u32(&mut self) -> Result<u32> {
            let mut b = [0; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64> {
            let mut b = [0; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<()> {
            if dst.len() > self.0.len() {
                return Err(E::RandomnessFailed);
            }
            let rest = self.0.split_off(dst.len());
            dst.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }
    impl TryCryptoRng for Fixed {}

    /// Panics if used: proves a check runs before any randomness is drawn.
    struct Untouched;

    impl TryRng for Untouched {
        type Error = EnvelopeError;
        fn try_next_u32(&mut self) -> Result<u32> {
            panic!("RNG used")
        }
        fn try_next_u64(&mut self) -> Result<u64> {
            panic!("RNG used")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<()> {
            panic!("RNG used")
        }
    }
    impl TryCryptoRng for Untouched {}

    fn keys(seed: u8) -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) =
            HpkeLibcrux::<Fixed>::kem_key_gen_derand(KemAlgorithm::XWingDraft06, &[seed; 32])
                .unwrap();
        (pk, sk)
    }

    fn bound() -> BoundValues<'static> {
        BoundValues::new(b"POST", b"/v1/transfers", b"application/json").unwrap()
    }

    fn sealed(pt: &[u8]) -> (Vec<u8>, RequestContext) {
        let (pk, _) = keys(1);
        seal(
            &pk,
            &KEY_ID,
            SUITE,
            &bound(),
            pt,
            8192,
            Fixed(ESEED.to_vec()),
        )
        .unwrap()
    }

    fn open_with(body: &[u8], sk: &[u8], b: &BoundValues<'_>) -> Result<()> {
        let parts = parse_request(body, 8192)?;
        open(&parts, sk, b).map(|_| ())
    }

    fn flip(b: &[u8], i: usize) -> Vec<u8> {
        let mut v = b.to_vec();
        v[i] ^= 1;
        v
    }

    #[test]
    fn seal_is_deterministic_for_a_fixed_eseed_and_parses() {
        let (a, _) = sealed(b"hello");
        let (b, _) = sealed(b"hello");
        assert_eq!(a, b);
        let p = parse_request(&a, 8192).unwrap();
        assert_eq!(p.hdr, &encode_header(&KEY_ID, SUITE));
        assert_eq!(p.enc.len(), 1120);
        assert_eq!(p.ct.len(), 5 + 16);
    }

    #[test]
    fn open_returns_the_plaintext_and_the_same_context() {
        let (env, c) = sealed(b"hello");
        let (_, sk) = keys(1);
        let parts = parse_request(&env, 8192).unwrap();
        let (pt, s) = open(&parts, &sk, &bound()).unwrap();
        assert!(pt.as_slice() == b"hello");
        assert_eq!(s.enc, c.enc);
        assert!(*s.secret == *c.secret);
        assert_eq!(c.secret.len(), 32);
    }

    #[test]
    fn every_change_or_wrong_key_is_e201() {
        let (env, _) = sealed(b"hello");
        let (_, sk) = keys(1);
        let (_, other) = keys(2);
        let b = bound();
        let changed = [
            flip(&env, HDR_LEN),       // enc, ML-KEM part
            flip(&env, env.len() - 1), // ct
            flip(&env, 5),             // key_id in hdr, via info
        ];
        for body in &changed {
            assert_eq!(open_with(body, &sk, &b), Err(E::OpenFailed));
        }
        let bounds = [
            BoundValues::new(b"PUT", b"/v1/transfers", b"application/json").unwrap(),
            BoundValues::new(b"POST", b"/v1/transferz", b"application/json").unwrap(),
            BoundValues::new(b"POST", b"/v1/transfers", b"application/jsoN").unwrap(),
        ];
        for other_bound in &bounds {
            assert_eq!(open_with(&env, &sk, other_bound), Err(E::OpenFailed));
        }
        assert_eq!(open_with(&env, &other, &b), Err(E::OpenFailed));
        assert_eq!(open_with(&env, &sk[..31], &b), Err(E::OpenFailed));
    }

    fn low_order(env: &[u8]) -> Vec<u8> {
        let mut v = env.to_vec();
        v[HDR_LEN + 1120 - 32..HDR_LEN + 1120].fill(0);
        v
    }

    #[test]
    fn kem_rejects_a_low_order_x25519_point_only() {
        let (env, _) = sealed(b"hello");
        let (_, sk) = keys(1);
        let hpke = Hpke::<HpkeLibcrux<NoRng>>::new_with_rng(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::Aes256Gcm,
            NoRng,
        );
        let sk = HpkePrivateKey::new(sk);
        let info = info(&encode_header(&KEY_ID, SUITE));
        let enc = |body: &[u8]| body[HDR_LEN..HDR_LEN + 1120].to_vec();
        let pseudo: Vec<u8> = (0..1120u32).map(|i| (i * 7 + 3) as u8).collect();
        for e in [enc(&flip(&env, HDR_LEN)), pseudo] {
            assert!(
                hpke.setup_receiver(&e, &sk, &info, None, None, None)
                    .is_ok()
            );
        }
        let e = enc(&low_order(&env));
        assert!(
            hpke.setup_receiver(&e, &sk, &info, None, None, None)
                .is_err()
        );
    }

    #[test]
    fn kem_and_aead_failures_run_the_same_steps() {
        let (env, _) = sealed(b"hello");
        let (_, sk) = keys(1);
        let b = bound();
        steps::take();
        assert_eq!(open_with(&low_order(&env), &sk, &b), Err(E::OpenFailed));
        assert_eq!(steps::take(), [1, 1]);
        assert_eq!(
            open_with(&flip(&env, env.len() - 1), &sk, &b),
            Err(E::OpenFailed)
        );
        assert_eq!(steps::take(), [1, 1]);
    }

    #[test]
    fn a_ct_forged_under_the_dummy_secret_is_e201() {
        let (env, _) = sealed(b"hello");
        let (_, sk) = keys(1);
        let hdr = encode_header(&KEY_ID, SUITE);
        let hpke = Hpke::<HpkeLibcrux<NoRng>>::new_with_rng(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::Aes256Gcm,
            NoRng,
        );
        let mut ctx = hpke
            .key_schedule(&[0; SHARED_SECRET_LEN], &info(&hdr), &[], &[])
            .unwrap();
        let ct = ctx.seal(&bound().aad(), b"forged").unwrap();
        let low = low_order(&env);
        let forged = [&low[..HDR_LEN + 1120], &ct].concat();
        assert_eq!(open_with(&forged, &sk, &bound()), Err(E::OpenFailed));
    }

    #[test]
    fn invalid_public_keys_are_e203() {
        let (pk, _) = keys(1);
        let b = bound();
        for bad in [&pk[..1215], &[pk.as_slice(), &[0]].concat()[..], &[]] {
            let r = seal(bad, &KEY_ID, SUITE, &b, b"x", 8192, Untouched);
            assert_eq!(r.unwrap_err(), E::InvalidPublicKey);
        }
        let mut zero_x = pk.clone();
        zero_x[1216 - 32..].fill(0);
        let r = seal(
            &zero_x,
            &KEY_ID,
            SUITE,
            &b,
            b"x",
            8192,
            Fixed(ESEED.to_vec()),
        );
        assert_eq!(r.unwrap_err(), E::InvalidPublicKey);
    }

    #[test]
    fn rng_failures_are_e204() {
        let (pk, _) = keys(1);
        for rng in [Fixed(vec![]), Fixed(vec![0; 10])] {
            let r = seal(&pk, &KEY_ID, SUITE, &bound(), b"x", 8192, rng);
            assert_eq!(r.unwrap_err(), E::RandomnessFailed);
        }
    }

    #[test]
    fn size_limit_is_checked_before_any_crypto() {
        let (pk, _) = keys(1);
        let max = HDR_LEN + 1120 + 100 + 16;
        let ok = seal(
            &pk,
            &KEY_ID,
            SUITE,
            &bound(),
            &[0; 100],
            max,
            Fixed(ESEED.to_vec()),
        );
        assert_eq!(ok.unwrap().0.len(), max);
        let r = seal(&pk, &KEY_ID, SUITE, &bound(), &[0; 101], max, Untouched);
        assert_eq!(r.unwrap_err(), E::TooLarge);
        let big = vec![0; MAX_ENVELOPE_SIZE];
        let r = seal(&pk, &KEY_ID, SUITE, &bound(), &big, usize::MAX, Untouched);
        assert_eq!(r.unwrap_err(), E::TooLarge);
    }

    #[test]
    fn debug_and_display_carry_no_secret() {
        let (_, c) = sealed(b"hello");
        assert_eq!(
            format!("{c:?}"),
            "RequestContext { suite: XWingSha256Aes256Gcm, enc_len: 1120, secret_len: 32, .. }"
        );
        assert_eq!(E::OpenFailed.to_string(), "request open failed");
        assert_eq!(
            E::InvalidPublicKey.to_string(),
            "server public key is not valid for its KEM"
        );
        assert_eq!(
            E::RandomnessFailed.to_string(),
            "secure random source failed"
        );
    }

    /// `response.json` `request`: sealing `request-ok` gives its `enc` and `secret`, the
    /// input of the response vectors (T2.3).
    #[test]
    fn request_ok_gives_the_response_vector_context() {
        let req: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/request.json")).unwrap();
        let resp: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/response.json")).unwrap();
        let hex = |v: &serde_json::Value| -> Vec<u8> {
            let s = v.as_str().unwrap();
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let key = &req["server"]["keys"][0];
        let v = req["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == "request-ok")
            .unwrap();
        let ct = v["envelopeq_content_type"].as_str().unwrap_or("");
        let b = BoundValues::new(
            v["method"].as_str().unwrap().as_bytes(),
            v["target"].as_str().unwrap().as_bytes(),
            ct.as_bytes(),
        )
        .unwrap();
        let key_id: [u8; 16] = hex(&key["key_id"]).try_into().unwrap();
        let (_, c) = seal(
            &hex(&key["public_key"]),
            &key_id,
            SUITE,
            &b,
            &hex(&v["seal"]["plaintext"]),
            8192,
            Fixed(hex(&v["seal"]["eseed"])),
        )
        .unwrap();
        assert_eq!(resp["request"]["id"], "request-ok");
        assert_eq!(c.enc, hex(&resp["request"]["enc"]));
        assert!(*c.secret == hex(&resp["request"]["secret"]));
    }
}
