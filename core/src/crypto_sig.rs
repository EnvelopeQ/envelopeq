//! Hybrid signatures: ECDSA P-256 with SHA-256 and ML-DSA-65, both from libcrux. The keys of
//! a manifest signer (spec 2.2) and of a device (3.1), the bytes a device signs (3.3), its
//! ML-DSA signature, and the check of a signature pair (2.3.2).

use core::fmt;

use libcrux_ecdsa::{DigestAlgorithm, p256};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{BoundValues, HDR_LEN};
use crate::{ConfigError, EnvelopeError};

/// Length of `sig_ecdsa || sig_mldsa` (2.1).
pub(crate) const SIG_LEN: usize = 64 + 3309;

/// The ML-DSA context string of a device signature, and the label of its `tbs` (3.3).
pub(crate) const DEVICE_SIG_LABEL: &[u8] = b"envelopeq device sig";

/// The label of a `signer_id` (2.2).
const SIGNER_LABEL: &[u8] = b"envelopeq signer";
/// The label of a `device_id` (3.1).
pub(crate) const DEVICE_LABEL: &[u8] = b"envelopeq device id";

/// The public keys of a signer (2.2) or a device (3.1), checked, with their ID.
pub(crate) struct HybridKey {
    id: [u8; 16],
    ecdsa: p256::PublicKey,
    mldsa: MLDSA65VerificationKey,
}

impl HybridKey {
    /// Checks the keys as [`Signer::new`] says and computes the ID with `label`.
    pub(crate) fn new(label: &[u8], ecdsa: &[u8], mldsa: &[u8]) -> Result<Self, ConfigError> {
        // libcrux also takes a compressed point and a raw `x || y`, which 2.2 does not allow.
        if ecdsa.len() != 65 || ecdsa.first() != Some(&0x04) {
            return Err(ConfigError);
        }
        let point = p256::PublicKey::try_from(ecdsa).map_err(|_| ConfigError)?;
        let vk = <[u8; 1952]>::try_from(mldsa).map_err(|_| ConfigError)?;
        let digest = libcrux_sha2::sha256(&[label, &[0], ecdsa, mldsa].concat());
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(Self {
            id,
            ecdsa: point,
            mldsa: MLDSA65VerificationKey::new(vk),
        })
    }

    /// The `signer_id` or `device_id`.
    pub(crate) fn id(&self) -> &[u8; 16] {
        &self.id
    }
}

/// A manifest signer the client is configured with (2.2): an ECDSA P-256 and an ML-DSA-65
/// public key, checked once when it is created.
///
/// ```
/// use envelopeq_core::{ConfigError, Signer};
///
/// assert_eq!(Signer::new(&[0x04; 65], &[0; 1952]).unwrap_err(), ConfigError);
/// ```
pub struct Signer(HybridKey);

impl Signer {
    /// Checks the keys and computes the `signer_id`. `ecdsa` is an uncompressed SEC1 point
    /// (`0x04 || x || y`, 65 bytes) and `mldsa` a FIPS 204 public key (1952 bytes). Any other
    /// encoding, or a point that is not on the curve, is a [`ConfigError`].
    pub fn new(ecdsa: &[u8], mldsa: &[u8]) -> Result<Self, ConfigError> {
        HybridKey::new(SIGNER_LABEL, ecdsa, mldsa).map(Self)
    }

    /// The `signer_id` of 2.2, which a manifest names.
    pub fn id(&self) -> &[u8; 16] {
        self.0.id()
    }

    /// The keys, for [`verify_hybrid`].
    pub(crate) fn key(&self) -> &HybridKey {
        &self.0
    }
}

/// Prints only the ID, to keep logs short.
impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("id", self.id())
            .finish_non_exhaustive()
    }
}

/// The device key of a client (3.1): the `device_id` of the pair and the ML-DSA-65 private key.
/// The ECDSA private key stays in the keystore, behind [`EcdsaSigner`](crate::EcdsaSigner).
///
/// The ML-DSA key is kept as its 32-byte seed, which is overwritten on drop (1.7 rule 1).
///
/// ```
/// use envelopeq_core::{ConfigError, DeviceKey};
///
/// assert_eq!(DeviceKey::new(&[0x04; 65], [0; 32].into()).unwrap_err(), ConfigError);
/// ```
pub struct DeviceKey {
    id: [u8; 16],
    mldsa_seed: Zeroizing<[u8; 32]>,
}

impl DeviceKey {
    /// Computes the `device_id`. `ecdsa_public_key` is an uncompressed SEC1 point
    /// (`0x04 || x || y`, 65 bytes); any other encoding, or a point that is not on the curve, is
    /// a [`ConfigError`]. `mldsa_seed` is the FIPS 204 key generation seed.
    ///
    /// It cannot check that the keystore signs with the same ECDSA key: with another one the
    /// server answers every request with E405.
    pub fn new(
        ecdsa_public_key: &[u8],
        mldsa_seed: Zeroizing<[u8; 32]>,
    ) -> Result<Self, ConfigError> {
        let mut pair = ml_dsa_65::generate_key_pair(*mldsa_seed);
        pair.signing_key.as_mut_slice().zeroize();
        let mldsa = pair.verification_key.as_slice();
        let key = HybridKey::new(DEVICE_LABEL, ecdsa_public_key, mldsa)?;
        Ok(Self {
            id: *key.id(),
            mldsa_seed,
        })
    }

    /// The `device_id` of 3.1.
    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    /// `sig_mldsa` of 3.3 over `tbs`, with 32 fresh random bytes. E408 if libcrux fails. The
    /// expanded key is overwritten after use. libcrux may leave copies of it on the stack, which
    /// its API gives no access to (1.7 rule 1).
    pub(crate) fn sign_mldsa(
        &self,
        tbs: &[u8],
        randomness: [u8; 32],
    ) -> Result<MLDSA65Signature, EnvelopeError> {
        let mut pair = ml_dsa_65::generate_key_pair(*self.mldsa_seed);
        let signature = ml_dsa_65::sign(&pair.signing_key, tbs, DEVICE_SIG_LABEL, randomness);
        pair.signing_key.as_mut_slice().zeroize();
        signature.map_err(|_| EnvelopeError::SigningFailed)
    }
}

/// Prints only the ID.
impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// `tbs` of 3.3: the bytes that both signatures of a device cover.
pub(crate) fn device_tbs(
    hdr: &[u8; HDR_LEN],
    enc: &[u8],
    bound: &BoundValues<'_>,
    timestamp: u64,
    request_id: &[u8; 16],
    device_id: &[u8; 16],
    body: &[u8],
) -> Vec<u8> {
    [
        DEVICE_SIG_LABEL,
        &[0],
        hdr,
        enc,
        &bound.aad(), // lp(method) || lp(target) || lp(content_type)
        &timestamp.to_be_bytes(),
        request_id,
        device_id,
        &libcrux_sha2::sha256(body),
    ]
    .concat()
}

/// True only if both signatures of `sigs` (`sig_ecdsa || sig_mldsa`) verify over `tbs` with
/// the keys of `key` (2.3.2). `mldsa_ctx` is the ML-DSA context string. libcrux rejects an
/// `r` or `s` outside `[1, n - 1]`.
pub(crate) fn verify_hybrid(
    key: &HybridKey,
    tbs: &[u8],
    mldsa_ctx: &[u8],
    sigs: &[u8; SIG_LEN],
) -> bool {
    let (ecdsa, mldsa) = sigs.split_at(64);
    let (Ok(ecdsa), Ok(mldsa)) = (ecdsa.try_into(), mldsa.try_into()) else {
        return false;
    };
    let ecdsa_ok = p256::verify(
        DigestAlgorithm::Sha256,
        tbs,
        &p256::Signature::from_bytes(ecdsa),
        &key.ecdsa,
    )
    .is_ok();
    let mldsa_ok =
        ml_dsa_65::verify(&key.mldsa, tbs, mldsa_ctx, &MLDSA65Signature::new(mldsa)).is_ok();
    // Both always run, so the time does not show whether the other one verified (3.5). libcrux
    // still returns early on a malformed signature. That depends only on bytes the sender chose,
    // not on a key or on the other signature, so the sender learns nothing new.
    ecdsa_ok & mldsa_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const CTX: &[u8] = b"envelopeq manifest";
    const P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    /// Points with a coordinate so small that `+ p` still fits in 32 bytes: (0, Y0) and (X5, 5).
    const Y0: &str = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
    const X5: &str = "d7325d7646cd60d80a92738ceb345f844cffaf35841022cab176f692de8de1d7";
    const P_PLUS_5: &str = "ffffffff00000001000000000000000000000001000000000000000000000004";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn field(v: &Value, name: &str) -> Vec<u8> {
        hex(v[name].as_str().unwrap())
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../test-vectors/v1/manifest.json")).unwrap()
    }

    /// The configured signer of the vectors: ECDSA key, ML-DSA key and `signer_id`.
    fn keys() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let s = &vectors()["signers"][0];
        (
            field(s, "ecdsa_public_key"),
            field(s, "mldsa_public_key"),
            field(s, "signer_id"),
        )
    }

    fn signer() -> Signer {
        let (ecdsa, mldsa, _) = keys();
        Signer::new(&ecdsa, &mldsa).unwrap()
    }

    /// `tbs` and the signatures of the vector `id`.
    fn signed(id: &str) -> (Vec<u8>, [u8; SIG_LEN]) {
        let all = vectors();
        let all = all["vectors"].as_array().unwrap();
        let body = field(all.iter().find(|v| v["id"] == id).unwrap(), "manifest");
        let (payload, sigs) = body.split_last_chunk().unwrap();
        ([CTX, &[0], payload].concat(), *sigs)
    }

    #[test]
    fn signer_id_matches_the_vectors_and_debug_is_short() {
        let (_, _, id) = keys();
        let signer = signer();
        assert_eq!(signer.id().as_slice(), id);
        assert!(format!("{signer:?}").len() < 150);
    }

    #[test]
    fn a_key_that_is_not_an_uncompressed_point_on_the_curve_is_rejected() {
        let (good, mldsa, _) = keys();
        let point = |x: &str, y: &str| [vec![0x04], hex(x), hex(y)].concat();
        let zero = "00".repeat(32);
        let five = format!("{}05", "00".repeat(31));
        // The two points are valid, so the cases with `+ p` fail only for their range.
        for ok in [&good, &point(&zero, Y0), &point(X5, &five)] {
            assert!(Signer::new(ok, &mldsa).is_ok());
        }
        let prefix = |b: u8| [&[b], &good[1..]].concat();
        let compressed = [&[0x02 | (good[64] & 1)], &good[1..33]].concat();
        let mut off_curve = good.clone();
        off_curve[64] ^= 1;
        for (name, bad) in [
            ("off the curve", off_curve),
            ("(0, 0)", point(&zero, &zero)),
            ("x >= p", point(P, Y0)),
            ("y >= p", point(X5, P_PLUS_5)),
            ("prefix 0x02", prefix(0x02)),
            ("prefix 0x06", prefix(0x06)),
            ("compressed", compressed),
            ("raw x || y", good[1..].to_vec()),
            ("66 bytes", [good.as_slice(), &[0]].concat()),
            ("empty", Vec::new()),
        ] {
            assert_eq!(Signer::new(&bad, &mldsa).err(), Some(ConfigError), "{name}");
        }
    }

    #[test]
    fn an_mldsa_key_of_another_length_is_rejected() {
        let (ecdsa, mldsa, _) = keys();
        let long = [mldsa.as_slice(), &[0]].concat();
        for bad in [&mldsa[..1951], &long, &[]] {
            assert_eq!(Signer::new(&ecdsa, bad).err(), Some(ConfigError));
        }
    }

    #[test]
    fn signer_and_device_ids_of_the_same_keys_differ() {
        let file: Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/request.json")).unwrap();
        let d = &file["device_keys"][0];
        let (ecdsa, mldsa) = (field(d, "ecdsa_public_key"), field(d, "mldsa_public_key"));
        let device = HybridKey::new(DEVICE_LABEL, &ecdsa, &mldsa).unwrap();
        assert_eq!(device.id().as_slice(), field(d, "device_id"));
        assert_ne!(device.id(), Signer::new(&ecdsa, &mldsa).unwrap().id());
    }

    #[test]
    fn device_key_has_the_id_of_the_vectors_and_debug_prints_no_seed() {
        let file: Value =
            serde_json::from_str(include_str!("../../test-vectors/v1/request.json")).unwrap();
        let seed = |d: &Value| Zeroizing::new(field(d, "mldsa_seed").try_into().unwrap());
        let devices = file["device_keys"].as_array().unwrap();
        assert!(!devices.is_empty());
        for (i, d) in devices.iter().enumerate() {
            let key = DeviceKey::new(&field(d, "ecdsa_public_key"), seed(d)).unwrap();
            assert!(key.id().as_slice() == field(d, "device_id"), "device {i}");
            assert_eq!(
                format!("{key:?}"),
                format!("DeviceKey {{ id: {:?}, .. }}", key.id())
            );
        }
        let mut off_curve = field(&devices[0], "ecdsa_public_key");
        off_curve[64] ^= 1;
        for bad in [&off_curve[..], &off_curve[..64], &[]] {
            assert!(DeviceKey::new(bad, seed(&devices[0])).err() == Some(ConfigError));
        }
    }

    #[test]
    fn both_signatures_must_verify() {
        let signer = signer();
        let (tbs, sigs) = signed("manifest-ok");
        assert!(verify_hybrid(signer.key(), &tbs, CTX, &sigs));
        for i in [0, 63, 64, SIG_LEN - 1] {
            let mut bad = sigs;
            bad[i] ^= 1;
            assert!(!verify_hybrid(signer.key(), &tbs, CTX, &bad), "byte {i}");
        }
        assert!(!verify_hybrid(signer.key(), &tbs[1..], CTX, &sigs));
        for ctx in [&b""[..], b"envelopeq request"] {
            assert!(!verify_hybrid(signer.key(), &tbs, ctx, &sigs));
        }
    }

    #[test]
    fn ecdsa_edge_values() {
        let signer = signer();
        for (id, want) in [
            ("manifest-ok-ecdsa-n-minus-s", true),
            ("manifest-e303-ecdsa-zero-r", false),
            ("manifest-e303-ecdsa-s-eq-n", false),
        ] {
            let (tbs, sigs) = signed(id);
            assert_eq!(verify_hybrid(signer.key(), &tbs, CTX, &sigs), want, "{id}");
        }
    }
}
