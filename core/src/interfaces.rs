//! The interfaces of spec 3.7 through which the core reaches time and the replay cache.

use core::fmt;

/// The time source (3.6.1). The core has no system clock: its functions take `now: u64`, and
/// the client and server contexts (T3.1, #23) read the clock once per call and pass it down.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_debug_prints_no_device_id() {
        assert_eq!(
            format!("{:?}", Partition::Device(&[0xa5; 16])),
            "Device(..)"
        );
        assert_eq!(format!("{:?}", Partition::Unsigned), "Unsigned");
    }
}
