//! HPKE seal and open of a request (spec 1.3.4, 1.3.5 step 7), also with a device signature
//! (3.3.1), and seal and open of its response with a key derived from the request context (1.4.2
//! to 1.4.4). HPKE, HKDF and the AEAD are `hpke-rs` over the libcrux primitives (ADR 0007).

use core::fmt;

use hpke_rs::{Context, Hpke, HpkeError, HpkePublicKey, Mode};
use hpke_rs_crypto::{
    HpkeCrypto,
    types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm, TwoStageKdfAlgorithm},
};
use hpke_rs_libcrux::HpkeLibcrux;
use rand::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

use crate::codec::SIGNED_META_LEN;
use crate::crypto_sig::device_tbs;
use crate::{
    BoundValues, Device, DeviceKey, EcdsaSigner, EnvelopeError, HDR_LEN, KEY_ID_LEN,
    MAX_ENVELOPE_SIZE, ManifestKey, Meta, RequestParts, Result, Suite, encode_header,
    fresh_request_id, info, parse_response, response_aad,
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
    setup(pk_r, key_id, suite, plaintext.len(), max_envelope_size, rng)?.seal(bound, plaintext)
}

/// Seals a signed request (3.3.1) to the server key `key`: signs `body` and its `meta` with
/// both device keys, then seals them like [`seal`]. `timestamp` is the client time with its
/// offset (3.6.2), and `ecdsa` signs with the ECDSA key that `device` was created with.
///
/// Errors: those of [`seal`], where `max_envelope_size` counts the 3414 bytes of `meta` too;
/// E408 if a signature fails, and then there is no fallback to an unsigned request; E401 if
/// `timestamp` is not below 2^63. The keystore is asked only after every other check has
/// passed. `rng` supplies the `request_id` and the randomness of ML-DSA, then that of [`seal`].
#[expect(
    clippy::too_many_arguments,
    reason = "the inputs of 3.3.1, one over the limit"
)]
pub fn seal_signed<R: TryCryptoRng + 'static>(
    key: &ManifestKey,
    bound: &BoundValues<'_>,
    device: &DeviceKey,
    ecdsa: &dyn EcdsaSigner,
    timestamp: u64,
    body: &[u8],
    max_envelope_size: usize,
    mut rng: R,
) -> Result<(Vec<u8>, RequestContext)> {
    // `Meta::encode` checks it too, but only after the user may have unlocked the keystore.
    if timestamp >= 1 << 63 {
        return Err(EnvelopeError::MalformedMeta);
    }
    let request_id = fresh_request_id(&mut rng)?;
    let mut mldsa_randomness = [0; 32];
    rng.try_fill_bytes(&mut mldsa_randomness)
        .map_err(|_| EnvelopeError::RandomnessFailed)?;
    let len = SIGNED_META_LEN + body.len();
    let sender = setup(
        &key.public_key,
        &key.key_id,
        key.suite,
        len,
        max_envelope_size,
        rng,
    )?;
    let (hdr, enc, id) = (&sender.hdr, &sender.enc, device.id());
    let tbs = device_tbs(hdr, enc, bound, timestamp, &request_id, id, body);
    let sig_ecdsa = ecdsa.sign(&tbs).ok_or(EnvelopeError::SigningFailed)?;
    let sig_mldsa = device.sign_mldsa(&tbs, mldsa_randomness)?;
    let meta = Meta {
        timestamp,
        request_id: &request_id,
        device: Some(Device {
            device_id: id,
            sig_ecdsa: &sig_ecdsa,
            sig_mldsa: sig_mldsa.as_ref(),
        }),
    };
    let plaintext = Zeroizing::new([meta.encode()?.as_slice(), body].concat());
    sender.seal(bound, &plaintext)
}

/// A request between `SetupBaseS` and `Seal` (1.3.4), where the client signs (3.3).
struct Sender<R: TryCryptoRng + 'static> {
    suite: Suite,
    hdr: [u8; HDR_LEN],
    enc: Vec<u8>,
    ctx: Context<HpkeLibcrux<R>>,
}

/// The checks of [`seal`] for a plaintext of `len` bytes, then `SetupBaseS`.
fn setup<R: TryCryptoRng + 'static>(
    pk_r: &[u8],
    key_id: &[u8; KEY_ID_LEN],
    suite: Suite,
    len: usize,
    max_envelope_size: usize,
    rng: R,
) -> Result<Sender<R>> {
    let (kem, kdf, aead, npk) = algorithms(suite);
    let size = HDR_LEN + suite.nenc() + len + suite.nt();
    if size > max_envelope_size.min(MAX_ENVELOPE_SIZE) {
        return Err(EnvelopeError::TooLarge);
    }
    if pk_r.len() != npk {
        return Err(EnvelopeError::InvalidPublicKey);
    }
    let hdr = encode_header(key_id, suite);
    let mut hpke = Hpke::<HpkeLibcrux<R>>::new_with_rng(Mode::Base, kem, kdf, aead, rng);
    let (enc, ctx) = hpke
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
    Ok(Sender {
        suite,
        hdr,
        enc,
        ctx,
    })
}

impl<R: TryCryptoRng + 'static> Sender<R> {
    /// `Seal` and the export for the response.
    fn seal(
        mut self,
        bound: &BoundValues<'_>,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, RequestContext)> {
        // Neither can fail on a fresh context of a fixed suite; E203 is the seal code.
        let ct = self
            .ctx
            .seal(&bound.aad(), plaintext)
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let secret = self
            .ctx
            .export(RESPONSE_LABEL, self.suite.l())
            .map_err(|_| EnvelopeError::InvalidPublicKey)?;
        let envelope = [self.hdr.as_slice(), &self.enc, &ct].concat();
        let context = RequestContext {
            suite: self.suite,
            enc: self.enc,
            secret: Zeroizing::new(secret),
        };
        Ok((envelope, context))
    }
}

/// Opens a parsed request (1.3.5 step 7) with the server private key `sk_r` and returns the
/// plaintext and the context for the response. Steps 1 to 6 are the caller's
/// ([`check_request`](crate::check_request)).
///
/// A successful open gives no replay protection: the checks of 3.5 must still pass before the
/// request has any side effect. [`ServerContext::open`](crate::ServerContext::open) runs them all.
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

/// `aead_key` and `aead_nonce` of a response (1.4.2), overwritten on drop (1.7 rule 1).
struct ResponseKey {
    aead: AeadAlgorithm,
    key: Zeroizing<Vec<u8>>,
    nonce: Zeroizing<Vec<u8>>,
}

/// Derives the response key and nonce of 1.4.2 from the request context and `response_nonce`.
/// The steps cannot fail for a suite of 1.2; if one ever did, the result is `err`.
fn derive(ctx: &RequestContext, response_nonce: &[u8], err: EnvelopeError) -> Result<ResponseKey> {
    type C = HpkeLibcrux<NoRng>;
    let (_, kdf, aead, _) = algorithms(ctx.suite);
    let kdf = TwoStageKdfAlgorithm::try_from(kdf).map_err(|_| err)?;
    let salt = [ctx.enc.as_slice(), response_nonce].concat();
    let prk = Zeroizing::new(C::kdf_extract(kdf, &salt, &ctx.secret).map_err(|_| err)?);
    let expand = |label: &[u8], len| {
        C::kdf_expand(kdf, &prk, label, len)
            .map(Zeroizing::new)
            .map_err(|_| err)
    };
    Ok(ResponseKey {
        aead,
        key: expand(b"key", C::aead_key_length(aead))?,
        nonce: expand(b"nonce", C::aead_nonce_length(aead))?,
    })
}

/// Seals a response (server, 1.4.2, 1.4.3) with the context of its request and returns the
/// body `response_nonce || ct`. `status` and `content_type` (the `EnvelopeQ-Content-Type`
/// value, empty if absent) are bound to it.
///
/// Errors: E106 if `content_type` is over 256 bytes, checked before `rng` is used; E204 if
/// `rng` fails, in which case the server answers as in 2.6.1. `rng` draws `L` bytes, a fresh
/// `response_nonce` for every call.
pub fn seal_response<R: TryCryptoRng + ?Sized>(
    ctx: &RequestContext,
    status: u16,
    content_type: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let aad = response_aad(status, content_type)?;
    let mut response_nonce = vec![0; ctx.suite.l()];
    rng.try_fill_bytes(&mut response_nonce)
        .map_err(|_| EnvelopeError::RandomnessFailed)?;
    seal_response_with_nonce(ctx, &aad, response_nonce, plaintext)
}

/// `seal_response` after the random draw, so the vectors can pass `response_nonce` in.
fn seal_response_with_nonce(
    ctx: &RequestContext,
    aad: &[u8],
    response_nonce: Vec<u8>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    // Cannot fail for a suite of 1.2; if it did, the server has no envelope, like 2.6.1's E204.
    let failed = EnvelopeError::RandomnessFailed;
    let k = derive(ctx, &response_nonce, failed)?;
    let ct = HpkeLibcrux::<NoRng>::aead_seal(k.aead, &k.key, &k.nonce, aad, plaintext)
        .map_err(|_| failed)?;
    Ok([response_nonce, ct].concat())
}

/// A received response, as the client's HTTP layer hands it to [`open_response`]. A header
/// that is absent is `None`. `Debug` prints only the status and the body length (1.7).
#[derive(Clone, Copy)]
pub struct Response<'a> {
    /// The HTTP status code.
    pub status: u16,
    /// The `Content-Type` header value.
    pub content_type: Option<&'a [u8]>,
    /// The `Content-Encoding` header value.
    pub content_encoding: Option<&'a [u8]>,
    /// The `EnvelopeQ-Content-Type` header value, bound to the response (1.4.3).
    pub envelopeq_content_type: Option<&'a [u8]>,
    /// The body after transfer decoding.
    pub body: &'a [u8],
}

impl fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Opens a response (client, 1.4.4 steps 1 to 5) with the context of its request and returns
/// the plaintext. The checks run in the spec's order and stop at the first failure:
/// E313 for `application/problem+json` and E108 for any other type than exactly
/// `application/envelopeq-response`; E110 for a `Content-Encoding` other than `identity`;
/// E109 if the body is over `max_response_size`; E107 if it is shorter than `L + Nt`; E106 if
/// the `EnvelopeQ-Content-Type` is over 256 bytes; E202 if it does not open (2.5).
///
/// Step 3 against `Content-Length` and a streamed body is the integration's, before the body
/// is in memory. `max_response_size` is the client setting of step 3: the caller makes sure it
/// is finite and positive and cannot be turned off. What a problem plaintext means (3.8) is
/// not checked here.
pub fn open_response(
    ctx: &RequestContext,
    response: &Response<'_>,
    max_response_size: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let content_type = response.content_type.unwrap_or_default();
    if content_type != b"application/envelopeq-response" {
        return Err(if is_problem_json(content_type) {
            EnvelopeError::UnencryptedErrorResponse
        } else {
            EnvelopeError::WrongResponseContentType
        });
    }
    // Content codings are case-insensitive (RFC 9110 8.4.1); a list is not `identity`.
    if response
        .content_encoding
        .is_some_and(|e| !e.trim_ascii().eq_ignore_ascii_case(b"identity"))
    {
        return Err(EnvelopeError::ResponseContentEncoding);
    }
    if response.body.len() > max_response_size {
        return Err(EnvelopeError::ResponseTooLarge);
    }
    let (response_nonce, ct) = parse_response(ctx.suite, response.body)?;
    let aad = response_aad(
        response.status,
        response.envelopeq_content_type.unwrap_or_default(),
    )?;
    let failed = EnvelopeError::ResponseOpenFailed;
    let k = derive(ctx, response_nonce, failed)?;
    HpkeLibcrux::<NoRng>::aead_open(k.aead, &k.key, &k.nonce, &aad, ct)
        .map(Zeroizing::new)
        .map_err(|_| failed)
}

/// 2.6.2 step 1: the media type, without parameters, is `application/problem+json`, ASCII
/// case-insensitive.
fn is_problem_json(content_type: &[u8]) -> bool {
    let media_type = content_type
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default();
    media_type
        .trim_ascii()
        .eq_ignore_ascii_case(b"application/problem+json")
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

    fn hex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// `response.json` `request`: sealing `request-ok` gives its `enc` and `secret`, the
    /// input of the response vectors (T2.3).
    #[test]
    fn request_ok_gives_the_response_vector_context() {
        let req: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/request.json")).unwrap();
        let resp: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/response.json")).unwrap();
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

    const RESPONSE_TYPE: &[u8] = b"application/envelopeq-response";
    const MAX_RESPONSE: usize = 1 << 24;

    fn response(body: &[u8]) -> Response<'_> {
        Response {
            status: 200,
            content_type: Some(RESPONSE_TYPE),
            content_encoding: None,
            envelopeq_content_type: Some(b"application/json"),
            body,
        }
    }

    fn sealed_response(c: &RequestContext, pt: &[u8]) -> Vec<u8> {
        let mut rng = Fixed(vec![7; 32]);
        seal_response(c, 200, b"application/json", pt, &mut rng).unwrap()
    }

    fn opened(c: &RequestContext, r: &Response<'_>, max: usize) -> Result<Vec<u8>> {
        open_response(c, r, max).map(|p| p.to_vec())
    }

    #[test]
    fn response_round_trip() {
        let (_, c) = sealed(b"hello");
        for pt in [&b""[..], b"x"] {
            let body = sealed_response(&c, pt);
            assert_eq!(body.len(), 32 + pt.len() + 16);
            assert_eq!(opened(&c, &response(&body), MAX_RESPONSE), Ok(pt.to_vec()));
        }
    }

    #[test]
    fn seal_response_draws_l_fresh_bytes_per_call() {
        let (_, c) = sealed(b"hello");
        assert_eq!(sealed_response(&c, b"x"), sealed_response(&c, b"x"));
        let mut rng = Fixed((0..64).collect());
        let a = seal_response(&c, 200, b"", b"x", &mut rng).unwrap();
        let b = seal_response(&c, 200, b"", b"x", &mut rng).unwrap();
        assert!(rng.0.is_empty());
        assert_eq!(a[..32], (0..32).collect::<Vec<u8>>());
        assert_eq!(b[..32], (32..64).collect::<Vec<u8>>());
    }

    #[test]
    fn every_response_change_or_other_context_is_e202() {
        let (_, c) = sealed(b"hello");
        let body = sealed_response(&c, b"hello");
        let n = body.len();
        // response_nonce, ct, tag
        for b in [flip(&body, 0), flip(&body, 32), flip(&body, n - 1)] {
            assert_eq!(
                opened(&c, &response(&b), MAX_RESPONSE),
                Err(E::ResponseOpenFailed)
            );
        }
        let base = response(&body);
        let changed = [
            Response {
                status: 201,
                ..base
            },
            Response {
                envelopeq_content_type: Some(b"application/jsoN"),
                ..base
            },
            Response {
                envelopeq_content_type: None,
                ..base
            },
        ];
        for r in &changed {
            assert_eq!(opened(&c, r, MAX_RESPONSE), Err(E::ResponseOpenFailed));
        }
        let others = [
            RequestContext {
                suite: SUITE,
                enc: c.enc.clone(),
                secret: Zeroizing::new(flip(&c.secret, 0)),
            },
            RequestContext {
                suite: SUITE,
                enc: flip(&c.enc, 0),
                secret: c.secret.clone(),
            },
        ];
        for o in &others {
            assert_eq!(opened(o, &base, MAX_RESPONSE), Err(E::ResponseOpenFailed));
        }
    }

    #[test]
    fn open_response_checks_run_in_spec_order() {
        let (_, c) = sealed(b"hello");
        let short = [0u8; 47];
        let gzip = Some(&b"gzip"[..]);
        let long_type = [b'a'; 257];
        let cases = [
            (
                Response {
                    content_type: Some(b"text/html"),
                    content_encoding: gzip,
                    ..response(&short)
                },
                E::WrongResponseContentType,
            ),
            (
                Response {
                    content_encoding: gzip,
                    ..response(&short)
                },
                E::ResponseContentEncoding,
            ),
            (response(&short), E::ResponseTooLarge),
        ];
        for (r, e) in &cases {
            assert_eq!(opened(&c, r, 1), Err(*e));
        }
        let r = Response {
            envelopeq_content_type: Some(&long_type),
            ..response(&short)
        };
        assert_eq!(opened(&c, &r, MAX_RESPONSE), Err(E::ResponseTooShort));
    }

    #[test]
    fn problem_json_is_e313_and_any_other_type_e108() {
        let (_, c) = sealed(b"hello");
        let body = sealed_response(&c, b"x");
        let types: [(Option<&[u8]>, E); 7] = [
            (
                Some(b"application/problem+json"),
                E::UnencryptedErrorResponse,
            ),
            (
                Some(b"Application/Problem+JSON; charset=utf-8"),
                E::UnencryptedErrorResponse,
            ),
            (
                Some(b"application/problem+json ;x=y"),
                E::UnencryptedErrorResponse,
            ),
            (
                Some(b"application/envelopeq-response; charset=utf-8"),
                E::WrongResponseContentType,
            ),
            (Some(b"text/html"), E::WrongResponseContentType),
            (Some(b""), E::WrongResponseContentType),
            (None, E::WrongResponseContentType),
        ];
        for (content_type, e) in types {
            let r = Response {
                content_type,
                ..response(&body)
            };
            assert_eq!(opened(&c, &r, MAX_RESPONSE), Err(e));
        }
    }

    #[test]
    fn only_identity_content_encoding_opens() {
        let (_, c) = sealed(b"hello");
        let body = sealed_response(&c, b"x");
        let ok: [Option<&[u8]>; 4] = [
            None,
            Some(b"identity"),
            Some(b"Identity"),
            Some(b" identity "),
        ];
        for content_encoding in ok {
            let r = Response {
                content_encoding,
                ..response(&body)
            };
            assert_eq!(opened(&c, &r, MAX_RESPONSE), Ok(b"x".to_vec()));
        }
        for bad in [&b"gzip"[..], b"identity, identity", b""] {
            let r = Response {
                content_encoding: Some(bad),
                ..response(&body)
            };
            assert_eq!(
                opened(&c, &r, MAX_RESPONSE),
                Err(E::ResponseContentEncoding)
            );
        }
    }

    #[test]
    fn response_size_and_content_type_bounds() {
        let (_, c) = sealed(b"hello");
        assert_eq!(
            opened(&c, &response(&[0; 47]), MAX_RESPONSE),
            Err(E::ResponseTooShort)
        );
        let body = sealed_response(&c, b"");
        assert_eq!(body.len(), 48);
        assert_eq!(opened(&c, &response(&body), 48), Ok(vec![]));
        assert_eq!(opened(&c, &response(&body), 47), Err(E::ResponseTooLarge));

        let long = [b'a'; 257];
        assert_eq!(
            seal_response(&c, 200, &long, b"x", &mut Untouched),
            Err(E::BoundValue)
        );
        let r = Response {
            envelopeq_content_type: Some(&long),
            ..response(&body)
        };
        assert_eq!(opened(&c, &r, MAX_RESPONSE), Err(E::BoundValue));

        let max = [b'a'; 256];
        let b = seal_response(&c, 200, &max, b"x", &mut Fixed(vec![0; 32])).unwrap();
        let r = Response {
            envelopeq_content_type: Some(&max),
            ..response(&b)
        };
        assert_eq!(opened(&c, &r, MAX_RESPONSE), Ok(b"x".to_vec()));
    }

    #[test]
    fn response_rng_failures_are_e204() {
        let (_, c) = sealed(b"hello");
        for mut rng in [Fixed(vec![]), Fixed(vec![0; 10])] {
            let r = seal_response(&c, 200, b"", b"x", &mut rng);
            assert_eq!(r, Err(E::RandomnessFailed));
        }
    }

    #[test]
    fn response_debug_and_errors_carry_no_body() {
        let body = [0xa5u8; 64];
        assert_eq!(
            format!("{:?}", response(&body)),
            "Response { status: 200, body_len: 64, .. }"
        );
        assert_eq!(E::ResponseOpenFailed.to_string(), "response open failed");
        assert_eq!(
            E::UnencryptedErrorResponse.to_string(),
            "server sent an unencrypted error response"
        );
    }

    /// `response.json`: every vector selected by its expected result, with the counts of
    /// the T2.3 plan, so a new vector fails the count instead of being skipped. 2.6.2 and 3.8
    /// (the E313 server code, E409, E402) are checked by a later task in this runner.
    #[test]
    fn response_vectors() {
        let d: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/response.json")).unwrap();
        let c = RequestContext {
            suite: SUITE,
            enc: hex(&d["request"]["enc"]),
            secret: Zeroizing::new(hex(&d["request"]["secret"])),
        };
        let mut counts = [0; 5]; // seal, plaintext, 1.4.4 error, E313, encrypted problem
        for v in d["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let header = |k: &str| v[k].as_str().map(str::as_bytes);
            let status = u16::try_from(v["status"].as_u64().unwrap()).unwrap();
            let inner_type = header("envelopeq_content_type").unwrap_or_default();
            let body = hex(&v["body"]);
            let seal = &v["seal"];
            if !seal.is_null() {
                let aad = response_aad(status, inner_type).unwrap();
                let nonce = hex(&seal["response_nonce"]);
                let k = derive(&c, &nonce, E::ResponseOpenFailed).unwrap();
                assert_eq!(aad, hex(&seal["aad"]), "{id}");
                assert!(*k.key == hex(&seal["aead_key"]), "{id}");
                assert!(*k.nonce == hex(&seal["aead_nonce"]), "{id}");
                let pt = hex(&seal["plaintext"]);
                assert_eq!(
                    seal_response_with_nonce(&c, &aad, nonce, &pt),
                    Ok(body.clone()),
                    "{id}"
                );
                counts[0] += 1;
            }
            let r = Response {
                status,
                content_type: header("content_type"),
                content_encoding: header("content_encoding"),
                envelopeq_content_type: header("envelopeq_content_type"),
                body: &body,
            };
            let max = usize::try_from(v["client"]["max_response_size"].as_u64().unwrap()).unwrap();
            let got = opened(&c, &r, max);
            let exp = &v["expected"];
            let code = exp["error"].as_str();
            let (want, i) = if !exp["plaintext"].is_null() {
                (Ok(hex(&exp["plaintext"])), 1)
            } else if code == Some("E313") {
                (Err("E313"), 3)
            } else if inner_type == b"application/envelopeq-problem+json" {
                (Ok(hex(&seal["plaintext"])), 4)
            } else if let Some(e @ ("E106" | "E107" | "E108" | "E109" | "E110" | "E202")) = code {
                (Err(e), 2)
            } else {
                panic!("{id}: no rule selects this vector");
            };
            assert_eq!(got.map_err(E::code), want, "{id}");
            counts[i] += 1;
        }
        assert_eq!(counts, [23, 4, 10, 6, 19]);
    }
}
