//! Helpers of the vector tests in `tests/`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use envelopeq_core::{
    Clock, DeviceKeyProvider, DeviceKeys, DeviceSignatures, EnvelopeError, Insert, Partition,
    Policy, ReplayGuard, Request, Response, ServerConfig, ServerContext, ServerKey, ServerKeys,
    ServerResponse, Suite,
};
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
struct TestGuard {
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
    fn new(file: &Value, vector: &Value) -> Self {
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

/// The provider of `server.devices` in `request.json` (5.3), by service and `device_id`.
struct TestDevices(HashMap<(Vec<u8>, Vec<u8>), DeviceKeys>);

impl DeviceKeyProvider for TestDevices {
    fn keys(&self, service: &[u8], device_id: &[u8; 16]) -> Option<DeviceKeys> {
        self.0.get(&(service.to_vec(), device_id.to_vec())).cloned()
    }
}

impl TestDevices {
    /// The entries as the file gives them; some are wrong on purpose.
    fn new(file: &Value) -> Self {
        let service = file["service"]
            .as_str()
            .unwrap_or_else(|| panic!("no service"));
        let devices = file["server"]["devices"].as_array();
        let devices = devices.unwrap_or_else(|| panic!("no devices")).iter();
        let entry = |d: &Value| {
            let keys = DeviceKeys {
                ecdsa: hex(&d["ecdsa_public_key"]),
                mldsa: hex(&d["mldsa_public_key"]),
            };
            ((service.as_bytes().to_vec(), hex(&d["device_id"])), keys)
        };
        Self(devices.map(entry).collect())
    }
}

/// The keys and the policy of the server in `request.json`. The file does not give
/// `accept_until` and `max_lifetime`: the first is `now`, the last second at which a key is
/// accepted, the second is the floor's.
pub fn server(file: &Value) -> (ServerKeys, Policy) {
    let server = &file["server"];
    let suite = Suite::XWingSha256Aes256Gcm;
    let now = server["now"].as_u64().unwrap_or_else(|| panic!("no now"));
    let keys = server["keys"]
        .as_array()
        .unwrap_or_else(|| panic!("no keys"));
    let keys = keys.iter().map(|k| {
        assert_eq!(k["suite"], "647a00010002", "suite of a server key");
        let key_id = hex(&k["key_id"]).try_into();
        let key_id = key_id.unwrap_or_else(|_| panic!("not 16 bytes"));
        let private_key = hex(&k["private_key"]).into();
        ServerKey::new(suite, hex(&k["public_key"]), private_key, key_id, now)
            .unwrap_or_else(|_| panic!("server key"))
    });
    let service = file["service"]
        .as_str()
        .unwrap_or_else(|| panic!("no service"));
    let keys = ServerKeys::new(service.as_bytes(), keys.collect());

    let policy = &server["policy"];
    assert_eq!(policy["suites"], serde_json::json!(["647a00010002"]));
    let number = |name: &str| policy[name].as_u64().unwrap_or_else(|| panic!("no {name}"));
    let policy = Policy::server(
        &[suite],
        number("min_version").try_into().unwrap_or(0),
        number("max_envelope_size").try_into().unwrap_or(0),
        Policy::FLOOR.max_lifetime(),
    );
    (
        keys.unwrap_or_else(|_| panic!("server keys")),
        policy.unwrap_or_else(|_| panic!("server policy")),
    )
}

/// The request of a vector, with its decoded `body`.
pub fn request<'a>(vector: &'a Value, body: &'a [u8]) -> Request<'a> {
    let header = |name: &str| vector[name].as_str().map(str::as_bytes);
    Request {
        content_type: header("content_type"),
        method: header("method").unwrap_or_else(|| panic!("{}: no method", vector["id"])),
        target: header("target").unwrap_or_else(|| panic!("{}: no target", vector["id"])),
        envelopeq_content_type: header("envelopeq_content_type"),
        body,
    }
}

/// A clock that always gives this time.
struct At(u64);

impl Clock for At {
    fn now(&self) -> u64 {
        self.0
    }
}

/// The server of a request vector: that of `request.json`, with the vector's own settings.
pub fn config(file: &Value, vector: &Value) -> ServerConfig {
    let (keys, policy) = server(file);
    let now = file["server"]["now"].as_u64();
    ServerConfig {
        keys,
        policy,
        device_signatures: match vector["device_signatures"].as_str() {
            Some("required") => DeviceSignatures::Required,
            Some("optional") => DeviceSignatures::Optional,
            _ => panic!("{}: unknown device_signatures", vector["id"]),
        },
        replay_guard: Arc::new(TestGuard::new(file, vector)),
        devices: Some(Arc::new(TestDevices::new(file))),
        clock: Arc::new(At(now.unwrap_or_else(|| panic!("no now")))),
    }
}

/// The context of [`config`].
pub fn context(file: &Value, vector: &Value) -> ServerContext {
    ServerContext::new(config(file, vector)).unwrap_or_else(|_| panic!("server config"))
}

/// A server's response as the client receives it.
pub fn received(r: &ServerResponse) -> Response<'_> {
    Response {
        status: r.status,
        content_type: Some(r.content_type.as_bytes()),
        content_encoding: None,
        envelopeq_content_type: r.envelopeq_content_type.as_deref(),
        body: &r.body,
    }
}
