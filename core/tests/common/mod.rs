//! Helpers of the vector tests in `tests/`.

use std::collections::HashSet;
use std::sync::Mutex;

use envelopeq_core::__vector_tests::DeviceSignatures;
use envelopeq_core::{EnvelopeError, Insert, Partition, ReplayGuard};
use rand::{TryCryptoRng, TryRng};
use serde_json::Value;

/// Panics without the value: it can be a key, a plaintext or a whole envelope (1.7).
pub fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a hex string"));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("not hex")))
        .collect()
}

/// Hands out exactly its bytes (the vector's `eseed`), then fails.
pub struct Fixed(pub Vec<u8>);

impl TryRng for Fixed {
    type Error = EnvelopeError;
    fn try_next_u32(&mut self) -> Result<u32, EnvelopeError> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, EnvelopeError> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), EnvelopeError> {
        if dst.len() > self.0.len() {
            return Err(EnvelopeError::RandomnessFailed);
        }
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl TryCryptoRng for Fixed {}

/// Service and `request_id` of each recorded request. A `request_id` is unique per service
/// across partitions (3.7.2), so the partition is not part of the entry.
type Entries = HashSet<(Vec<u8>, [u8; 16])>;

/// An in-memory guard.
pub struct TestGuard {
    entries: Mutex<Entries>,
    available: bool,
}

impl ReplayGuard for TestGuard {
    fn insert(&self, service: &[u8], _: Partition<'_>, request_id: &[u8; 16], _: u64) -> Insert {
        if !self.available {
            return Insert::Unavailable;
        }
        let entry = (service.to_vec(), *request_id);
        let mut entries = self.entries.lock().unwrap_or_else(|_| panic!("poisoned"));
        if entries.insert(entry) {
            Insert::Inserted
        } else {
            Insert::Present
        }
    }
}

impl TestGuard {
    /// The guard of a request vector, in the state every vector starts from (5.3). `file` is
    /// `request.json`.
    pub fn new(file: &Value, vector: &Value) -> Self {
        let service = file["service"]
            .as_str()
            .unwrap_or_else(|| panic!("no service"));
        let replay = file["server"]["replay"].as_array();
        let entries = replay
            .unwrap_or_else(|| panic!("no replay entries"))
            .iter()
            .map(|e| {
                let id = hex(&e["request_id"]).try_into();
                (
                    service.as_bytes().to_vec(),
                    id.unwrap_or_else(|_| panic!("not 16 bytes")),
                )
            })
            .collect();
        Self {
            entries: Mutex::new(entries),
            available: match vector["replay_guard"].as_str() {
                Some("available") => true,
                Some("unavailable") => false,
                _ => panic!("{}: unknown replay_guard", vector["id"]),
            },
        }
    }
}

/// The `device_signatures` setting of a request vector.
pub fn device_signatures(vector: &Value) -> DeviceSignatures {
    match vector["device_signatures"].as_str() {
        Some("required") => DeviceSignatures::Required,
        Some("optional") => DeviceSignatures::Optional,
        _ => panic!("{}: unknown device_signatures", vector["id"]),
    }
}
