//! Server checks after the open (3.5): [`check_meta`] (steps 1 to 3), [`check_device`] (step 4)
//! and [`record_request`] (step 5).
//!
//! Each step takes the result of the one before, so none can be skipped or reordered, and only
//! the last one hands out the body and the `device_id`. Not public API:
//! [`ServerContext::open`](crate::ServerContext::open) runs them.

use core::fmt;

use crate::codec::{BoundValues, Meta, RequestParts, parse_meta};
use crate::crypto_sig::{
    DEVICE_LABEL, DEVICE_SIG_LABEL, HybridKey, SIG_LEN, device_tbs, verify_hybrid,
};
use crate::error::{EnvelopeError, Result};
use crate::interfaces::{DeviceKeyProvider, Insert, Partition, ReplayGuard};

/// Largest accepted difference between two clocks, in seconds (2.1).
pub const SKEW: u64 = 300;

/// Whether a request must carry a device signature (3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceSignatures {
    /// An unsigned request is E406.
    #[default]
    Required,
    /// Unsigned requests are accepted.
    Optional,
}

/// A request that passed steps 1 to 3 of 3.5. `Debug` prints only the `kind`.
pub(crate) struct Checked<'a> {
    meta: Meta<'a>,
    body: &'a [u8],
}

impl fmt::Debug for Checked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Checked")
            .field("kind", &self.meta.kind())
            .finish_non_exhaustive()
    }
}

/// A request that also passed step 4 of 3.5: it is unsigned, or both signatures verified.
#[derive(Debug)]
pub(crate) struct Authenticated<'a>(Checked<'a>);

/// Steps 1 to 3 of 3.5, in that order: `meta` parses (E401), its `timestamp` is within
/// [`SKEW`] of `now` (E402), and it is signed if `signatures` requires it (E406).
pub(crate) fn check_meta(
    plaintext: &[u8],
    now: u64,
    signatures: DeviceSignatures,
) -> Result<Checked<'_>> {
    let (meta, body) = parse_meta(plaintext)?;
    if meta.timestamp.abs_diff(now) > SKEW {
        return Err(EnvelopeError::ClockSkew);
    }
    if meta.device.is_none() && signatures == DeviceSignatures::Required {
        return Err(EnvelopeError::SignatureRequired);
    }
    Ok(Checked { meta, body })
}

/// Step 4 of 3.5. An unsigned request passes. A signed one needs valid keys from `provider`
/// that give its `device_id` (E404; also without a provider, 3.4), and both signatures must
/// verify (E405).
///
/// `service` is the one of the server keys (3.4), and `parts` and `bound` are the values the
/// request was opened with.
pub(crate) fn check_device<'a>(
    checked: Checked<'a>,
    provider: Option<&dyn DeviceKeyProvider>,
    service: &[u8],
    parts: &RequestParts<'_>,
    bound: &BoundValues<'_>,
) -> Result<Authenticated<'a>> {
    let Checked { meta, body } = &checked;
    let Some(device) = &meta.device else {
        return Ok(Authenticated(checked));
    };
    let key = provider
        .and_then(|p| p.keys(service, device.device_id))
        .and_then(|k| HybridKey::new(DEVICE_LABEL, &k.ecdsa, &k.mldsa).ok())
        .filter(|k| k.id() == device.device_id)
        .ok_or(EnvelopeError::UnknownDevice)?;
    let tbs = device_tbs(
        parts.hdr,
        parts.enc,
        bound,
        meta.timestamp,
        meta.request_id,
        device.device_id,
        body,
    );
    let mut sigs = [0; SIG_LEN];
    sigs[..64].copy_from_slice(device.sig_ecdsa);
    sigs[64..].copy_from_slice(device.sig_mldsa);
    if !verify_hybrid(&key, &tbs, DEVICE_SIG_LABEL, &sigs) {
        return Err(EnvelopeError::DeviceSignature);
    }
    Ok(Authenticated(checked))
}

/// Step 5 of 3.5: records the request in the guard. E403 if its `request_id` is already
/// there, E407 if the guard cannot answer. Returns what the application gets: the verified
/// `device_id` of a signed request, and the body.
pub(crate) fn record_request<'a>(
    guard: &dyn ReplayGuard,
    service: &[u8],
    request: Authenticated<'a>,
) -> Result<(Option<&'a [u8; 16]>, &'a [u8])> {
    let Authenticated(Checked { meta, body }) = request;
    let partition = match &meta.device {
        Some(device) => Partition::Device(device.device_id),
        None => Partition::Unsigned,
    };
    let expires_at = meta.timestamp.saturating_add(2 * SKEW);
    match guard.insert(service, partition, meta.request_id, expires_at) {
        Insert::Inserted => Ok((meta.device.map(|d| d.device_id), body)),
        Insert::Present => Err(EnvelopeError::Replay),
        Insert::Unavailable => Err(EnvelopeError::ReplayGuardUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::DeviceSignatures::{Optional, Required};
    use super::*;
    use crate::codec::{Device, parse_request};
    use crate::interfaces::DeviceKeys;
    use serde_json::Value;

    const NOW: u64 = 1_800_000_000;
    const MAX_TIME: u64 = (1 << 63) - 1;
    const REQUEST_ID: [u8; 16] = [7; 16];
    const DEVICE_ID: [u8; 16] = [8; 16];

    fn meta(timestamp: u64, signed: bool) -> Meta<'static> {
        Meta {
            timestamp,
            request_id: &REQUEST_ID,
            device: signed.then_some(Device {
                device_id: &DEVICE_ID,
                sig_ecdsa: &[9; 64],
                sig_mldsa: &[10; 3309],
            }),
        }
    }

    /// The error of steps 1 to 3, or `None` if they pass.
    fn check(timestamp: u64, signed: bool, now: u64, s: DeviceSignatures) -> Option<EnvelopeError> {
        check_meta(&meta(timestamp, signed).encode().unwrap(), now, s).err()
    }

    #[test]
    fn timestamp_is_accepted_up_to_skew_on_both_sides() {
        let skew = Some(EnvelopeError::ClockSkew);
        for (timestamp, now, want) in [
            (NOW, NOW, None),
            (NOW - 300, NOW, None),
            (NOW + 300, NOW, None),
            (NOW - 301, NOW, skew),
            (NOW + 301, NOW, skew),
            (0, MAX_TIME, skew),
            (MAX_TIME, 0, skew),
        ] {
            assert_eq!(
                check(timestamp, false, now, Optional),
                want,
                "{timestamp} {now}"
            );
        }
    }

    #[test]
    fn checks_run_in_spec_order() {
        // E401 before the time check: the timestamp is 0 and the plaintext one byte short.
        assert_eq!(
            check_meta(&[0; 24], NOW, Required).err(),
            Some(EnvelopeError::MalformedMeta)
        );
        let late = NOW + 301;
        assert_eq!(
            check(late, false, NOW, Required),
            Some(EnvelopeError::ClockSkew)
        );
        assert_eq!(
            check(NOW, false, NOW, Required),
            Some(EnvelopeError::SignatureRequired)
        );
        assert_eq!(check(NOW, false, NOW, Optional), None);
        assert_eq!(check(NOW, true, NOW, Required), None);
        assert_eq!(check(NOW, true, NOW, Optional), None);
    }

    #[test]
    fn debug_prints_no_data() {
        let mut plaintext = meta(NOW, false).encode().unwrap();
        plaintext.extend_from_slice(b"body");
        let checked = check_meta(&plaintext, NOW, Optional).unwrap();
        assert!(checked.body == b"body");
        assert_eq!(
            format!("{:?}", Authenticated(checked)),
            "Authenticated(Checked { kind: 0, .. })"
        );
    }

    /// `request-ok`, a signed request, as the server has it after the open, and device keys.
    #[derive(Clone)]
    struct Signed {
        envelope: Vec<u8>,
        plaintext: Vec<u8>,
        bound: [Vec<u8>; 3],
        keys: DeviceKeys,
        other_keys: DeviceKeys,
    }

    impl Signed {
        fn new() -> Self {
            let hex = |v: &Value| -> Vec<u8> {
                let s = v.as_str().unwrap();
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                    .collect()
            };
            let file: Value =
                serde_json::from_str(include_str!("../../test-vectors/v1/request.json")).unwrap();
            let all = file["vectors"].as_array().unwrap();
            let v = all.iter().find(|v| v["id"] == "request-ok").unwrap();
            let keys = |i: usize| DeviceKeys {
                ecdsa: hex(&file["device_keys"][i]["ecdsa_public_key"]),
                mldsa: hex(&file["device_keys"][i]["mldsa_public_key"]),
            };
            Self {
                envelope: hex(&v["body"]),
                plaintext: hex(&v["seal"]["plaintext"]),
                bound: ["method", "target", "envelopeq_content_type"]
                    .map(|name| v[name].as_str().unwrap().into()),
                keys: keys(0),
                other_keys: keys(1),
            }
        }

        /// Steps 1 to 5 with this provider and guard: the error code, or "ok".
        fn run(&self, provider: Option<&dyn DeviceKeyProvider>, guard: &Recorder) -> &'static str {
            let parts = parse_request(&self.envelope, usize::MAX).unwrap();
            let [method, target, content_type] = &self.bound;
            let bound = BoundValues::new(method, target, content_type).unwrap();
            check_meta(&self.plaintext, NOW, Required)
                .and_then(|c| check_device(c, provider, b"svc", &parts, &bound))
                .and_then(|a| record_request(guard, b"svc", a))
                .map_or_else(EnvelopeError::code, |_| "ok")
        }
    }

    /// Gives every device the same answer and records what it was asked for.
    struct Provider(Option<DeviceKeys>, Mutex<Vec<(Vec<u8>, [u8; 16])>>);

    impl DeviceKeyProvider for Provider {
        fn keys(&self, service: &[u8], device_id: &[u8; 16]) -> Option<DeviceKeys> {
            self.1.lock().unwrap().push((service.to_vec(), *device_id));
            self.0.clone()
        }
    }

    #[test]
    fn a_device_without_its_own_valid_keys_is_unknown() {
        let signed = Signed::new();
        let changed = |change: fn(&mut DeviceKeys)| {
            let mut keys = signed.keys.clone();
            change(&mut keys);
            Some(keys)
        };
        for (name, keys, want) in [
            ("its keys", Some(signed.keys.clone()), "ok"),
            ("none", None, "E404"),
            ("another device", Some(signed.other_keys.clone()), "E404"),
            ("off the curve", changed(|k| k.ecdsa[64] ^= 1), "E404"),
            ("64 bytes", changed(|k| k.ecdsa.truncate(64)), "E404"),
            ("66 bytes", changed(|k| k.ecdsa.push(0)), "E404"),
            ("1951 bytes", changed(|k| k.mldsa.truncate(1951)), "E404"),
            ("1953 bytes", changed(|k| k.mldsa.push(0)), "E404"),
        ] {
            let provider = Provider(keys, Mutex::default());
            let guard = Recorder(Insert::Inserted, Mutex::default());
            assert_eq!(signed.run(Some(&provider), &guard), want, "{name}");
            // Bytes 25 to 40 of a signed `meta` are the `device_id`.
            let id: [u8; 16] = signed.plaintext[25..41].try_into().unwrap();
            let asked = provider.1.lock().unwrap();
            assert!(*asked == [(b"svc".to_vec(), id)], "{name}");
        }
        let guard = Recorder(Insert::Inserted, Mutex::default());
        assert_eq!(signed.run(None, &guard), "E404", "no provider");
    }

    #[test]
    fn an_unsigned_request_asks_no_provider() {
        let signed = Signed::new();
        let parts = parse_request(&signed.envelope, usize::MAX).unwrap();
        let bound = BoundValues::new(b"POST", b"/", b"").unwrap();
        let plaintext = meta(NOW, false).encode().unwrap();
        let provider = Provider(None, Mutex::default());
        for p in [None, Some(&provider as &dyn DeviceKeyProvider)] {
            let checked = check_meta(&plaintext, NOW, Optional).unwrap();
            assert!(check_device(checked, p, b"svc", &parts, &bound).is_ok());
        }
        assert!(provider.1.lock().unwrap().is_empty());
    }

    #[test]
    fn the_signatures_cover_every_part_of_the_request() {
        type Change = (&'static str, fn(&mut Signed));
        let signed = Signed::new();
        let changes: [Change; 8] = [
            ("hdr", |s| s.envelope[1] ^= 1),
            ("enc", |s| s.envelope[23] ^= 1),
            ("method", |s| s.bound[0][0] ^= 1),
            ("target", |s| s.bound[1][0] ^= 1),
            ("content type", |s| s.bound[2][0] ^= 1),
            ("timestamp", |s| s.plaintext[8] ^= 1),
            ("request_id", |s| s.plaintext[9] ^= 1),
            ("body", |s| s.plaintext.push(0)),
        ];
        for (name, change) in changes {
            let mut s = signed.clone();
            change(&mut s);
            let provider = Provider(Some(s.keys.clone()), Mutex::default());
            // The guard would answer E403, but it is not asked before the signatures verify.
            let guard = Recorder(Insert::Present, Mutex::default());
            assert_eq!(s.run(Some(&provider), &guard), "E405", "{name}");
            assert!(guard.1.lock().unwrap().is_empty(), "{name}");
            // An unknown device comes before a bad signature.
            let unknown = Provider(None, Mutex::default());
            assert_eq!(s.run(Some(&unknown), &guard), "E404", "{name}");
        }
    }

    /// A request with an empty body, as if step 4 had passed.
    fn authenticated(timestamp: u64, signed: bool) -> Authenticated<'static> {
        Authenticated(Checked {
            meta: meta(timestamp, signed),
            body: b"",
        })
    }

    /// Service, device ID (`None` for the unsigned partition), request ID, expiry.
    type Call = (Vec<u8>, Option<[u8; 16]>, [u8; 16], u64);

    struct Recorder(Insert, Mutex<Vec<Call>>);

    impl ReplayGuard for Recorder {
        fn insert(&self, s: &[u8], p: Partition<'_>, id: &[u8; 16], expires_at: u64) -> Insert {
            let device = match p {
                Partition::Unsigned => None,
                Partition::Device(d) => Some(*d),
            };
            self.1
                .lock()
                .unwrap()
                .push((s.to_vec(), device, *id, expires_at));
            self.0
        }
    }

    #[test]
    fn record_request_passes_the_entry_to_the_guard() {
        for (timestamp, signed) in [(NOW, false), (NOW, true), (MAX_TIME, false)] {
            let guard = Recorder(Insert::Inserted, Mutex::default());
            let (device_id, _) =
                record_request(&guard, b"svc", authenticated(timestamp, signed)).unwrap();
            assert!(device_id == signed.then_some(&DEVICE_ID));
            let want: Call = (
                b"svc".to_vec(),
                signed.then_some(DEVICE_ID),
                REQUEST_ID,
                timestamp + 600,
            );
            assert!(*guard.1.lock().unwrap() == [want], "{timestamp} {signed}");
        }
    }

    #[test]
    fn guard_answers_map_to_codes() {
        for (answer, code) in [(Insert::Present, "E403"), (Insert::Unavailable, "E407")] {
            let guard = Recorder(answer, Mutex::default());
            let e = record_request(&guard, b"svc", authenticated(NOW, false)).unwrap_err();
            assert_eq!(e.code(), code);
        }
    }
}
