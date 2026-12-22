//! The key manifest on the client (spec 2.3.3): steps 1 to 5 and 9.
//!
//! Not public until steps 6 to 8 (time, lifetime and rollback) are here (#15).

use crate::codec::{KEY_ID_LEN, Suite, put_lp};
use crate::crypto_sig::{SIG_LEN, Signer, verify_hybrid};
use crate::error::{EnvelopeError, Result};

/// Largest manifest body a client accepts, in bytes (2.1).
const MAX_MANIFEST: usize = 65_536;

const MANIFEST_VERSION: u8 = 0x01;
/// The label of `tbs` and the ML-DSA context string (2.3.2).
const MANIFEST_LABEL: &[u8] = b"envelopeq manifest";
const KEY_LABEL: &[u8] = b"envelopeq key";

/// Verifies a manifest body with steps 1 to 5 and 9 of 2.3.3, in that order, and stops at the
/// first failure. `signers` and `service` are the client's configuration.
fn verify_manifest<'a>(body: &'a [u8], signers: &[Signer], service: &[u8]) -> Result<Payload<'a>> {
    const BAD: EnvelopeError = EnvelopeError::MalformedManifest;
    // Step 1. The splits need at least `17 + SIG_LEN` bytes.
    if body.len() > MAX_MANIFEST {
        return Err(BAD);
    }
    let (payload, sigs) = body.split_last_chunk::<SIG_LEN>().ok_or(BAD)?;
    let ([version, signer_id @ ..], _) = payload.split_first_chunk::<17>().ok_or(BAD)?;
    if *version != MANIFEST_VERSION {
        return Err(BAD);
    }
    // Step 2.
    let signer = signers
        .iter()
        .find(|s| s.id() == signer_id)
        .ok_or(EnvelopeError::UnknownSigner)?;
    // Step 3.
    let tbs = [MANIFEST_LABEL, &[0], payload].concat();
    if !verify_hybrid(signer, &tbs, MANIFEST_LABEL, sigs) {
        return Err(EnvelopeError::ManifestSignature);
    }
    check_payload(payload, service)
}

/// Steps 4, 5 and 9 of 2.3.3, for a payload whose signatures verified.
fn check_payload<'a>(payload: &'a [u8], service: &[u8]) -> Result<Payload<'a>> {
    // Step 4.
    let p = Payload::parse(payload).ok_or(EnvelopeError::MalformedManifest)?;
    // Step 5.
    if p.service != service {
        return Err(EnvelopeError::WrongService);
    }
    // Step 9.
    if p.keys
        .iter()
        .any(|k| *k.key_id != key_id(service, k.suite, k.public_key))
    {
        return Err(EnvelopeError::KeyIdMismatch);
    }
    Ok(p)
}

/// `key_id` of 2.2. `service` is within the bounds of 2.3.1.
fn key_id(service: &[u8], suite: &[u8; 6], public_key: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut input = [KEY_LABEL, &[0]].concat();
    put_lp(&mut input, service);
    input.extend_from_slice(suite);
    input.extend_from_slice(public_key);
    let mut id = [0; KEY_ID_LEN];
    id.copy_from_slice(&libcrux_sha2::sha256(&input)[..KEY_ID_LEN]);
    id
}

/// The payload fields of 2.3.1 that verification uses, borrowed from the body.
struct Payload<'a> {
    service: &'a [u8],
    serial: u64,
    issued_at: u64,
    expires_at: u64,
    max_lifetime: u32,
    keys: Vec<Key<'a>>,
}

struct Key<'a> {
    key_id: &'a [u8; KEY_ID_LEN],
    /// The suite IDs as sent: a suite that is not in 1.2 is not an error.
    suite: &'a [u8; 6],
    public_key: &'a [u8],
}

impl<'a> Payload<'a> {
    /// Step 4 of 2.3.3; `None` is E301. The version and `signer_id` are already checked.
    fn parse(payload: &'a [u8]) -> Option<Self> {
        let mut r = Reader(payload);
        r.take::<17>()?;
        let service = r.lp(255)?;
        let serial = u64::from_be_bytes(*r.take()?);
        let issued_at = r.time()?;
        let expires_at = r.time()?;
        for _ in 0..r.count()? {
            r.take::<6>()?;
        }
        // `min_version` and `max_envelope_size` have no bounds here.
        r.take::<5>()?;
        let max_lifetime = u32::from_be_bytes(*r.take()?);
        let mut keys: Vec<Key<'a>> = Vec::new();
        for _ in 0..r.count()? {
            let key_id = r.take()?;
            let suite = r.take()?;
            let not_before = r.time()?;
            let not_after = r.time()?;
            let public_key = r.lp(4096)?;
            if not_after <= not_before
                || suite_of(suite).is_some_and(|s| public_key.len() != s.npk())
                || keys.iter().any(|k| k.key_id == key_id)
            {
                return None;
            }
            keys.push(Key {
                key_id,
                suite,
                public_key,
            });
        }
        (r.0.is_empty() && expires_at > issued_at).then_some(Self {
            service,
            serial,
            issued_at,
            expires_at,
            max_lifetime,
            keys,
        })
    }
}

/// The suite of 1.2 with these IDs, if there is one.
fn suite_of(ids: &[u8; 6]) -> Option<Suite> {
    let [k0, k1, d0, d1, a0, a1] = *ids;
    Suite::from_ids(
        u16::from_be_bytes([k0, k1]),
        u16::from_be_bytes([d0, d1]),
        u16::from_be_bytes([a0, a1]),
    )
    .ok()
}

/// The bytes not read yet. Every method is `None` if they are too short or out of bounds.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (x, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(x)
    }

    /// A time of 2.1: below 2^63.
    fn time(&mut self) -> Option<u64> {
        let t = u64::from_be_bytes(*self.take()?);
        (t < 1 << 63).then_some(t)
    }

    /// `suite_count` or `key_count`: 1 to 16.
    fn count(&mut self) -> Option<u8> {
        let [n] = *self.take()?;
        (1..=16).contains(&n).then_some(n)
    }

    /// `lp(x)` with 1 to `max` bytes.
    fn lp(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(u16::from_be_bytes(*self.take()?));
        if !(1..=max).contains(&n) {
            return None;
        }
        let (x, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(x)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use EnvelopeError as E;
    use serde_json::Value;

    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;
    const MAX_TIME: u64 = (1 << 63) - 1;
    const SERVICE: &[u8] = b"api.example";
    const XWING: [u8; 6] = [0x64, 0x7a, 0, 1, 0, 2];
    const OTHER: [u8; 6] = [0xff, 0xff, 0, 1, 0, 2];

    fn hex(v: &Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn file() -> Value {
        serde_json::from_str(include_str!("../../test-vectors/v1/manifest.json")).unwrap()
    }

    fn signers(list: &Value) -> Vec<Signer> {
        let signer = |s: &Value| {
            Signer::new(&hex(&s["ecdsa_public_key"]), &hex(&s["mldsa_public_key"])).unwrap()
        };
        list.as_array().unwrap().iter().map(signer).collect()
    }

    /// A payload to change field by field. `check` runs steps 4, 5 and 9 on it, so it needs no
    /// signature.
    struct Draft {
        service: Vec<u8>,
        issued_at: u64,
        expires_at: u64,
        suites: usize,
        max_lifetime: u32,
        keys: Vec<DraftKey>,
    }

    struct DraftKey {
        /// `None`: the right one.
        id: Option<[u8; 16]>,
        suite: [u8; 6],
        not_before: u64,
        not_after: u64,
        public_key: Vec<u8>,
    }

    fn key(suite: [u8; 6], len: usize) -> DraftKey {
        DraftKey {
            id: None,
            suite,
            not_before: NOW,
            not_after: NOW + DAY,
            public_key: vec![5; len],
        }
    }

    /// A valid payload with serial 7 and one change.
    fn with(change: impl FnOnce(&mut Draft)) -> Draft {
        let mut d = Draft {
            service: SERVICE.to_vec(),
            issued_at: NOW,
            expires_at: NOW + DAY,
            suites: 1,
            max_lifetime: u32::MAX,
            keys: vec![key(XWING, 1216)],
        };
        change(&mut d);
        d
    }

    impl Draft {
        fn encode(&self) -> Vec<u8> {
            let mut out = vec![1; 17];
            put_lp(&mut out, &self.service);
            for t in [7, self.issued_at, self.expires_at] {
                out.extend(t.to_be_bytes());
            }
            out.push(self.suites as u8);
            out.extend(XWING.repeat(self.suites));
            out.extend([1, 0, 16, 0, 0]);
            out.extend(self.max_lifetime.to_be_bytes());
            out.push(self.keys.len() as u8);
            for k in &self.keys {
                let id = key_id(&self.service, &k.suite, &k.public_key);
                out.extend(k.id.unwrap_or(id));
                out.extend(k.suite);
                out.extend(k.not_before.to_be_bytes());
                out.extend(k.not_after.to_be_bytes());
                put_lp(&mut out, &k.public_key);
            }
            out
        }

        /// The error of steps 4, 5 and 9, or `None` if they pass.
        fn check(&self) -> Option<E> {
            check_payload(&self.encode(), SERVICE).err()
        }
    }

    /// Runs every vector (5.5). Steps 6 to 8 (E304 to E306) and key choice (E308) are not here
    /// yet: those manifests, like the ones with a `key_id`, must verify.
    #[test]
    fn manifest_vectors() {
        let file = file();
        let signers = signers(&file["signers"]);
        let service = file["service"].as_str().unwrap().as_bytes();
        let mut counts = BTreeMap::new();
        for v in file["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let body = hex(&v["manifest"]);
            let want = match &v["expected"]["error"] {
                Value::Null => "ok",
                e => e.as_str().unwrap(),
            };
            *counts.entry(want).or_insert(0) += 1;
            match verify_manifest(&body, &signers, service) {
                Err(e) => assert_eq!(e.code(), want, "{id}"),
                Ok(_) => assert!(
                    matches!(want, "ok" | "E304" | "E305" | "E306" | "E308"),
                    "{id}: verified, not {want}"
                ),
            }
        }
        let want = [
            ("E301", 9),
            ("E302", 1),
            ("E303", 7),
            ("E304", 3),
            ("E305", 2),
            ("E306", 2),
            ("E307", 1),
            ("E308", 4),
            ("E309", 1),
            ("ok", 8),
        ];
        assert_eq!(counts, BTreeMap::from(want));
    }

    #[test]
    fn steps_1_to_3_bounds_and_order() {
        let signers = signers(&file()["signers"]);
        // No payload here parses, so E302 and E303 also show that step 4 comes later.
        let check = |version: u8, signer_id: &[u8; 16], len: usize| {
            let mut body = vec![0; len];
            body[0] = version;
            body[1..17].copy_from_slice(signer_id);
            let e = verify_manifest(&body, &signers, SERVICE).err();
            e.map(EnvelopeError::code)
        };
        let unknown = [0; 16];
        assert_eq!(check(1, &unknown, MAX_MANIFEST), Some("E302"));
        assert_eq!(check(1, &unknown, MAX_MANIFEST + 1), Some("E301"));
        assert_eq!(check(1, &unknown, 17 + SIG_LEN), Some("E302"));
        assert_eq!(check(1, &unknown, 17 + SIG_LEN - 1), Some("E301"));
        assert_eq!(check(2, &unknown, MAX_MANIFEST), Some("E301"));
        assert_eq!(check(1, signers[0].id(), 17 + SIG_LEN), Some("E303"));
    }

    #[test]
    fn step_4_layout_bounds() {
        let bad = Some(E::MalformedManifest);
        let keys = |n: usize| (1..=n).map(|i| key(OTHER, i)).collect::<Vec<_>>();
        let same_id = |n: usize| {
            let mut keys = keys(n);
            keys.iter_mut().for_each(|k| k.id = Some([3; 16]));
            keys
        };
        for (name, d, want) in [
            ("valid", with(|_| ()), None),
            ("no suites", with(|d| d.suites = 0), bad),
            ("16 suites", with(|d| d.suites = 16), None),
            ("17 suites", with(|d| d.suites = 17), bad),
            ("no keys", with(|d| d.keys.clear()), bad),
            ("16 keys", with(|d| d.keys = keys(16)), None),
            ("17 keys", with(|d| d.keys = keys(17)), bad),
            ("4096", with(|d| d.keys = vec![key(OTHER, 4096)]), None),
            ("4097", with(|d| d.keys = vec![key(OTHER, 4097)]), bad),
            ("empty key", with(|d| d.keys = vec![key(OTHER, 0)]), bad),
            ("1215", with(|d| d.keys = vec![key(XWING, 1215)]), bad),
            ("1217", with(|d| d.keys = vec![key(XWING, 1217)]), bad),
            ("same key_id", with(|d| d.keys = same_id(2)), bad),
            ("no service", with(|d| d.service.clear()), bad),
            ("256", with(|d| d.service = vec![b'a'; 256]), bad),
            // 255 bytes parse, so the failure is step 5.
            (
                "255",
                with(|d| d.service = vec![b'a'; 255]),
                Some(E::WrongService),
            ),
        ] {
            assert_eq!(d.check(), want, "{name}");
        }
        let payload = with(|_| ()).encode();
        for len in 17..payload.len() {
            let got = check_payload(&payload[..len], SERVICE).err();
            assert_eq!(got, bad, "{len} bytes");
        }
        let longer = [payload.as_slice(), &[0]].concat();
        assert_eq!(check_payload(&longer, SERVICE).err(), bad);
    }

    #[test]
    fn step_4_times_are_in_order_and_below_2_63() {
        let bad = Some(E::MalformedManifest);
        for (issued, expires, want) in [
            (NOW, MAX_TIME, None),
            (NOW, MAX_TIME + 1, bad),
            (MAX_TIME - 1, MAX_TIME, None),
            (MAX_TIME + 1, MAX_TIME + 2, bad),
            (NOW, NOW, bad),
            (NOW, NOW - 1, bad),
        ] {
            let d = with(|d| (d.issued_at, d.expires_at) = (issued, expires));
            assert_eq!(d.check(), want, "{issued} {expires}");
        }
        for (from, to, want) in [
            (MAX_TIME - 1, MAX_TIME, None),
            (NOW, MAX_TIME + 1, bad),
            (MAX_TIME + 1, MAX_TIME + 2, bad),
            (NOW, NOW, bad),
            (NOW, NOW - 1, bad),
        ] {
            let d = with(|d| (d.keys[0].not_before, d.keys[0].not_after) = (from, to));
            assert_eq!(d.check(), want, "key {from} {to}");
        }
    }

    #[test]
    fn step_9_checks_every_key() {
        // The second key has a suite that is not in 1.2; its `key_id` is checked too.
        let mut d = with(|d| d.keys.push(key(OTHER, 9)));
        assert_eq!(d.check(), None);
        d.keys[1].id = Some([3; 16]);
        assert_eq!(d.check(), Some(E::KeyIdMismatch));
    }

    #[test]
    fn steps_4_5_and_9_run_in_order() {
        // Each change makes an earlier step fail too, so the error moves to that step.
        let mut d = with(|d| d.keys[0].id = Some([3; 16]));
        assert_eq!(d.check(), Some(E::KeyIdMismatch));
        d.service.push(b'x');
        assert_eq!(d.check(), Some(E::WrongService));
        d.keys.clear();
        assert_eq!(d.check(), Some(E::MalformedManifest));
    }

    #[test]
    fn the_fields_are_read_in_order() {
        let payload = with(|d| d.max_lifetime = 3600).encode();
        let p = check_payload(&payload, SERVICE).ok().unwrap();
        assert_eq!((p.serial, p.max_lifetime), (7, 3600));
        assert_eq!((p.issued_at, p.expires_at), (NOW, NOW + DAY));
    }
}
