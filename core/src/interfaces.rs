//! The interfaces of spec 3.7 through which the core reaches time, the replay cache and
//! device keys, and the one to the device's keystore (3.1).

use core::fmt;

/// The time source (3.6.1). The core has no system clock: its functions take `now: u64`, and
/// [`ServerContext`](crate::ServerContext) and the client context (T3.1, #23) read the clock
/// once per call and pass it down.
///
/// ```
/// use envelopeq_core::Clock;
///
/// struct Fixed(u64);
/// impl Clock for Fixed {
///     fn now(&self) -> u64 {
///         self.0
///     }
/// }
/// assert_eq!(Fixed(1_800_000_000).now(), 1_800_000_000);
/// ```
pub trait Clock: Send + Sync {
    /// The current time in Unix seconds (UTC, leap seconds ignored), below 2^63.
    fn now(&self) -> u64;
}

/// The replay cache of a service (3.7.2).
///
/// An implementation keeps these rules:
/// - The check and the insert are one atomic operation.
/// - A `request_id` is unique per service, across partitions: the answer is
///   [`Insert::Present`] if it is in any partition of the service. The partition is only for
///   quotas.
/// - An entry is kept at least until `expires_at` has passed by the store's own clock. It is
///   never dropped earlier to make room.
/// - Every server instance that accepts keys of a service uses one shared guard for it.
/// - A guard that is full or cannot reach its store answers [`Insert::Unavailable`].
/// - Each partition should have its own quota, so that one device or a flood of unsigned
///   requests fills only its own share.
pub trait ReplayGuard: Send + Sync {
    /// Records `request_id` for `service` until `expires_at` (Unix seconds), unless it is
    /// already there.
    fn insert(
        &self,
        service: &[u8],
        partition: Partition<'_>,
        request_id: &[u8; 16],
        expires_at: u64,
    ) -> Insert;
}

/// The quota partition of a [`ReplayGuard`] entry (3.7.2). `Debug` does not print the ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Partition<'a> {
    /// Every unsigned request.
    Unsigned,
    /// The signed requests of the device with this `device_id` (3.1).
    Device(&'a [u8; 16]),
}

impl fmt::Debug for Partition<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unsigned => "Unsigned",
            Self::Device(_) => "Device(..)",
        })
    }
}

/// The answer of [`ReplayGuard::insert`] (3.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// The `request_id` is new and is now recorded.
    Inserted,
    /// The `request_id` was already recorded for the service: a replay (E403).
    Present,
    /// The guard is full or cannot reach its store (E407).
    Unavailable,
}

/// Finds the public keys of a registered device (3.7.3). Registering and revoking devices is up
/// to the application (3.1).
///
/// The core checks every key it gets. Keys that are not valid, or that belong to another
/// `device_id`, are treated as `None`.
///
/// ```
/// use envelopeq_core::{DeviceKeyProvider, DeviceKeys};
///
/// struct NoDevices;
/// impl DeviceKeyProvider for NoDevices {
///     fn keys(&self, _service: &[u8], _device_id: &[u8; 16]) -> Option<DeviceKeys> {
///         None
///     }
/// }
/// assert!(NoDevices.keys(b"api.example", &[0; 16]).is_none());
/// ```
pub trait DeviceKeyProvider: Send + Sync {
    /// The keys of `device_id` for `service`, or `None` for a device that is unknown or revoked
    /// (E404). A provider that cannot reach its store also returns `None`, so the request fails.
    fn keys(&self, service: &[u8], device_id: &[u8; 16]) -> Option<DeviceKeys>;
}

/// The public keys of a device (3.1), as a [`DeviceKeyProvider`] stores them. `Debug` prints
/// nothing of them.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceKeys {
    /// ECDSA P-256 public key: an uncompressed SEC1 point (`0x04 || x || y`, 65 bytes).
    pub ecdsa: Vec<u8>,
    /// ML-DSA-65 public key (FIPS 204, 1952 bytes).
    pub mldsa: Vec<u8>,
}

impl fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeys").finish_non_exhaustive()
    }
}

/// Signs with the ECDSA key of the device, usually in a hardware keystore (3.1). The private
/// key never enters the core.
///
/// ```
/// use envelopeq_core::EcdsaSigner;
///
/// struct Locked;
/// impl EcdsaSigner for Locked {
///     fn sign(&self, _tbs: &[u8]) -> Option<[u8; 64]> {
///         None
///     }
/// }
/// assert!(Locked.sign(b"tbs").is_none());
/// ```
pub trait EcdsaSigner: Send + Sync {
    /// The ECDSA P-256 signature with SHA-256 over `tbs`, as `r || s` (3.3). The signer hashes
    /// `tbs` itself, and converts a DER signature. `None` if the key cannot be used: a keystore
    /// error, a missing key or a refused user authentication (E408).
    ///
    /// Never log or store `tbs`: it has the target, the `device_id` and a hash of the body.
    fn sign(&self, tbs: &[u8]) -> Option<[u8; 64]>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_prints_no_device_id_or_key() {
        assert_eq!(
            format!("{:?}", Partition::Device(&[0xa5; 16])),
            "Device(..)"
        );
        assert_eq!(format!("{:?}", Partition::Unsigned), "Unsigned");
        let keys = DeviceKeys {
            ecdsa: vec![0xa5; 65],
            mldsa: vec![0xa5; 1952],
        };
        assert_eq!(format!("{keys:?}"), "DeviceKeys { .. }");
    }
}
