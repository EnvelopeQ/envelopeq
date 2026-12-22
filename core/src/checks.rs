//! Server checks after the open (3.5): steps 1 to 3 and step 5. Step 4, the device signature,
//! is T2.7 (#18).
//!
//! The functions here are not public API: [`check_meta`] hands out the body before step 5, and
//! [`record_request`] trusts a `device_id` that step 4 must have verified.

use crate::codec::{Meta, parse_meta};
use crate::error::{EnvelopeError, Result};
use crate::interfaces::{Insert, Partition, ReplayGuard};

/// Largest accepted difference between two clocks, in seconds (2.1).
pub const SKEW: u64 = 300;

/// Whether a request must carry a device signature (3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSignatures {
    /// An unsigned request is E406.
    Required,
    /// Unsigned requests are accepted.
    Optional,
}

/// Steps 1 to 3 of 3.5, in that order: `meta` parses (E401), its `timestamp` is within
/// [`SKEW`] of `now` (E402), and it is signed if `signatures` requires it (E406). Returns
/// `meta` and the body.
///
/// A signed request still needs step 4, and every request needs [`record_request`], before
/// the application gets any of it.
pub fn check_meta(
    plaintext: &[u8],
    now: u64,
    signatures: DeviceSignatures,
) -> Result<(Meta<'_>, &[u8])> {
    let (meta, body) = parse_meta(plaintext)?;
    if meta.timestamp.abs_diff(now) > SKEW {
        return Err(EnvelopeError::ClockSkew);
    }
    if meta.device.is_none() && signatures == DeviceSignatures::Required {
        return Err(EnvelopeError::SignatureRequired);
    }
    Ok((meta, body))
}

/// Step 5 of 3.5: records the request in the guard. E403 if its `request_id` is already
/// there, E407 if the guard cannot answer.
///
/// Runs after step 4; the body and `meta` go to the application only after it
/// succeeds.
pub fn record_request(guard: &dyn ReplayGuard, service: &[u8], meta: &Meta<'_>) -> Result<()> {
    let partition = match &meta.device {
        Some(device) => Partition::Device(device.device_id),
        None => Partition::Unsigned,
    };
    let expires_at = meta.timestamp.saturating_add(2 * SKEW);
    match guard.insert(service, partition, meta.request_id, expires_at) {
        Insert::Inserted => Ok(()),
        Insert::Present => Err(EnvelopeError::Replay),
        Insert::Unavailable => Err(EnvelopeError::ReplayGuardUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::DeviceSignatures::{Optional, Required};
    use super::*;
    use crate::codec::Device;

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
    fn check_meta_returns_the_body() {
        let mut plaintext = meta(NOW, false).encode().unwrap();
        plaintext.extend_from_slice(b"body");
        let (m, body) = check_meta(&plaintext, NOW, Optional).unwrap();
        assert!(m.device.is_none() && body == b"body");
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
            assert_eq!(
                record_request(&guard, b"svc", &meta(timestamp, signed)),
                Ok(())
            );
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
            let e = record_request(&guard, b"svc", &meta(NOW, false)).unwrap_err();
            assert_eq!(e.code(), code);
        }
    }
}
