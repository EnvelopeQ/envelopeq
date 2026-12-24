//! Reads the options of `EnvelopeServer`, by hand: the conversions of napi-rs can put the value
//! into the error message, and a value here can be a private key.

use std::sync::Arc;
use std::time::Duration;

use envelopeq_core::{
    Clock, DeviceKeyProvider, DeviceSignatures, Policy, ServerConfig, ServerContext, ServerKey,
    ServerKeys, Suite,
};
use napi::bindgen_prelude::{
    FromNapiValue, Function, JsObjectValue, JsValue, JsValuesTupleIntoVec, Object, Uint8Array,
    Unknown,
};
use napi::{Env, Error, Status, ValueType};
use zeroize::Zeroizing;

use crate::callbacks::{JsClock, JsDeviceKeys, JsReplayGuard, SystemClock};
use crate::workers::Workers;

/// Why a value was refused. The text names the option and never contains its value.
pub(crate) enum Fault {
    /// Not a value of the declared type: a `TypeError`.
    Type(String),
    /// Refused by the core: an `Error`.
    Config(String),
}

impl Fault {
    pub(crate) fn wrong_type(name: &str, expected: &str) -> Self {
        Self::Type(format!("{name} must be {expected}"))
    }

    /// Throws it. If a getter of the application has thrown, that error stays as it is.
    pub(crate) fn throw(self, env: &Env) -> Error {
        let thrown = match self {
            Self::Type(text) => env.throw_type_error(&text, None),
            Self::Config(text) => env.throw_error(&text, None),
        };
        thrown
            .err()
            .unwrap_or_else(|| Error::from_status(Status::PendingException))
    }
}

type Result<T> = core::result::Result<T, Fault>;

/// Checks the options and builds the core's server context and the threads for it.
pub(crate) fn server(options: Unknown<'_>) -> Result<(ServerContext, Workers)> {
    let options = Fields::new(options, "options", "")?;

    let service = options.required("service", "a string", text)?;
    let keys = options
        .list("keys", |name, key| {
            server_key(&Fields::new(key, name, &format!("{name}."))?)
        })?
        .ok_or_else(|| Fault::wrong_type("keys", "an array"))?;
    let keys = ServerKeys::new(service.as_bytes(), keys).map_err(|_| {
        Fault::Config(
            "service must have 1 to 255 bytes, and every keyId must be unique and the one of \
             its service and publicKey"
                .into(),
        )
    })?;

    let policy = match options.get("policy")? {
        Some(policy) => server_policy(&Fields::new(policy, "policy", "policy.")?)?,
        None => Policy::FLOOR,
    };
    let device_signatures = options
        .optional(
            "deviceSignatures",
            "\"required\" or \"optional\"",
            |v| match text(v)?.as_str() {
                "required" => Some(DeviceSignatures::Required),
                "optional" => Some(DeviceSignatures::Optional),
                _ => None,
            },
        )?
        .unwrap_or_default();

    // At most `u32::MAX`, which fits on every supported platform.
    let limit = |name, min, max: u32, default: usize| {
        let expected = format!("an integer from {min} to {max}");
        options
            .optional(name, &expected, |v| integer(v, min, max.into()))
            .map(|n| n.map_or(default, |n| n as usize))
    };
    let workers = Workers::new(
        limit("maxConcurrentOpens", 1, u32::MAX, 64)?,
        limit("maxWaitingOpens", 0, u32::MAX, 192)?,
    );
    // The time is read once, and then the clock's answer, `deviceKeys` and `insert` can each take
    // this long. A replay that is inserted late can reach the guard after the first entry has
    // expired. The limit only makes that window smaller: the guard closes it by comparing
    // `expiresAt` with its own clock, as `ReplayGuard` in `options.d.ts` requires.
    let timeout = Duration::from_millis(limit("callbackTimeoutMs", 1, 10_000, 5000)? as u64);

    // The functions found here are the ones that are called: no property is read again.
    let unusable =
        |name: &'static str| move |_| Fault::Type(format!("{name} cannot be used as a function"));
    let guard = options.required("replayGuard", "an object", Some)?;
    let guard = Fields::new(guard, "replayGuard", "replayGuard.")?;
    let insert = guard.required("insert", FUNCTION, function)?;
    let replay_guard = JsReplayGuard::new(insert, guard.object, timeout)
        .map_err(unusable("replayGuard.insert"))?;
    let devices = options
        .optional("deviceKeys", FUNCTION, function)?
        .map(|find| JsDeviceKeys::new(find, options.object, timeout))
        .transpose()
        .map_err(unusable("deviceKeys"))?;
    let clock: Arc<dyn Clock> = match options.optional("clock", FUNCTION, function)? {
        Some(clock) => {
            Arc::new(JsClock::new(clock, options.object, timeout).map_err(unusable("clock"))?)
        }
        None => Arc::new(SystemClock),
    };

    let context = ServerContext::new(ServerConfig {
        keys,
        policy,
        device_signatures,
        replay_guard: Arc::new(replay_guard),
        devices: devices.map(|d| Arc::new(d) as Arc<dyn DeviceKeyProvider>),
        clock,
    })
    .map_err(|_| {
        Fault::Config("deviceKeys is required unless deviceSignatures is \"optional\"".into())
    })?;
    Ok((context, workers))
}

fn server_key(key: &Fields<'_>) -> Result<ServerKey> {
    let suite = key.required("suite", SUITE, suite)?;
    let public_key = key.bytes("publicKey", suite.npk(), |b| Some(b.to_vec()))?;
    let private_key = key.bytes("privateKey", suite.nsk(), |b| {
        Some(Zeroizing::new(b.to_vec()))
    })?;
    let key_id = key.bytes("keyId", 16, |b| b.try_into().ok())?;
    let accept_until = key.required("acceptUntil", "a time in Unix seconds", |v| {
        integer(v, 0, MAX_SAFE_INTEGER)
    })?;
    ServerKey::new(suite, public_key, private_key, key_id, accept_until).map_err(|_| {
        Fault::Config(format!(
            "{}: publicKey or privateKey does not have the length of the suite",
            key.name
        ))
    })
}

fn server_policy(policy: &Fields<'_>) -> Result<Policy> {
    // A misspelled limit must not silently become the default. The options and the guard may have
    // more fields: callbacks can use them through `this`.
    policy.only(&["suites", "minVersion", "maxEnvelopeSize", "maxLifetime"])?;

    let floor = Policy::FLOOR;
    let suites = policy
        .list("suites", |name, v| {
            suite(v).ok_or_else(|| Fault::wrong_type(name, SUITE))
        })?
        .unwrap_or_else(|| floor.suites().to_vec());
    let number = |name, default: u32, max: u32| {
        let expected = format!("an integer from 0 to {max}");
        policy
            .optional(name, &expected, |v| {
                u32::try_from(integer(v, 0, max.into())?).ok()
            })
            .map(|n| n.unwrap_or(default))
    };
    let min_version = number("minVersion", floor.min_version().into(), u8::MAX.into())?;
    // Lossless: the floor is 1 MiB.
    let max_envelope_size = number(
        "maxEnvelopeSize",
        floor.max_envelope_size() as u32,
        u32::MAX,
    )?;
    let max_lifetime = number("maxLifetime", floor.max_lifetime(), u32::MAX)?;
    Policy::server(
        &suites,
        // Checked above; 0 would be outside the floor.
        min_version.try_into().unwrap_or(0),
        max_envelope_size,
        max_lifetime,
    )
    .map_err(|_| Fault::Config("policy is outside the floor of spec 2.4.2".into()))
}

const FUNCTION: &str = "a function";
const SUITE: &str = "\"XWingSha256Aes256Gcm\"";
/// `Number.MAX_SAFE_INTEGER`.
pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// An object from JavaScript. `undefined` is an absent field, `null` a wrong value.
pub(crate) struct Fields<'a> {
    object: Object<'a>,
    /// What messages call the object itself.
    name: String,
    /// What messages put before the name of a field.
    prefix: String,
}

impl<'a> Fields<'a> {
    pub(crate) fn new(value: Unknown<'a>, name: &str, prefix: &str) -> Result<Self> {
        let object = of_type(value, ValueType::Object)
            .filter(|v| matches!(v.is_array(), Ok(false)))
            .and_then(|v| v.coerce_to_object().ok());
        Ok(Self {
            object: object.ok_or_else(|| Fault::wrong_type(name, "an object"))?,
            name: name.into(),
            prefix: prefix.into(),
        })
    }

    /// Refuses the object if it has a field that is not in `known`.
    pub(crate) fn only(&self, known: &[&str]) -> Result<()> {
        let names = Object::keys(&self.object)
            .map_err(|_| Fault::Type(format!("{} cannot be read", self.name)))?;
        if names.iter().all(|name| known.contains(&name.as_str())) {
            return Ok(());
        }
        Err(Fault::Type(format!(
            "{} has an unknown field; the fields are {}",
            self.name,
            known.join(", ")
        )))
    }

    fn path(&self, field: &str) -> String {
        format!("{}{field}", self.prefix)
    }

    fn get(&self, field: &str) -> Result<Option<Unknown<'a>>> {
        self.object
            .get(field)
            .map_err(|_| Fault::Type(format!("{} cannot be read", self.path(field))))
    }

    /// The field through `convert`, which gives `None` for a wrong value.
    pub(crate) fn optional<T>(
        &self,
        field: &str,
        expected: &str,
        convert: impl FnOnce(Unknown<'a>) -> Option<T>,
    ) -> Result<Option<T>> {
        self.get(field)?
            .map(|v| convert(v).ok_or_else(|| Fault::wrong_type(&self.path(field), expected)))
            .transpose()
    }

    pub(crate) fn required<T>(
        &self,
        field: &str,
        expected: &str,
        convert: impl FnOnce(Unknown<'a>) -> Option<T>,
    ) -> Result<T> {
        self.optional(field, expected, convert)?
            .ok_or_else(|| Fault::wrong_type(&self.path(field), expected))
    }

    /// A `Uint8Array` of `len` bytes, checked before `convert` copies it.
    pub(crate) fn bytes<T>(
        &self,
        field: &str,
        len: usize,
        convert: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<T> {
        let expected = format!("a Uint8Array of {len} bytes, not in shared memory");
        self.required(field, &expected, |v| {
            let bytes = byte_array(v)?;
            (bytes.len() == len).then(|| convert(&bytes)).flatten()
        })
    }

    /// The elements of an array through `convert`, which also gets the name for messages. Stops
    /// at the first error, so a wrong array is not read to its end.
    fn list<T>(
        &self,
        field: &str,
        convert: impl Fn(&str, Unknown<'a>) -> Result<T>,
    ) -> Result<Option<Vec<T>>> {
        let Some(array) = self.optional(field, "an array", array)? else {
            return Ok(None);
        };
        let path = self.path(field);
        let unreadable = |_| Fault::Type(format!("{path} cannot be read"));
        let mut items = Vec::new();
        for i in 0..array.get_array_length().map_err(unreadable)? {
            let item = array.get_element(i).map_err(unreadable)?;
            items.push(convert(&format!("{path}[{i}]"), item)?);
        }
        Ok(Some(items))
    }
}

/// `value` if it has this type. The `coerce_to_*` functions then return it unchanged.
fn of_type(value: Unknown<'_>, expected: ValueType) -> Option<Unknown<'_>> {
    (value.get_type().ok()? == expected).then_some(value)
}

fn function<'a, Args: JsValuesTupleIntoVec>(
    value: Unknown<'a>,
) -> Option<Function<'a, Args, Unknown<'static>>> {
    Function::from_unknown(of_type(value, ValueType::Function)?).ok()
}

pub(crate) fn boolean(value: Unknown<'_>) -> Option<bool> {
    bool::from_unknown(of_type(value, ValueType::Boolean)?).ok()
}

/// What messages call the type of [`byte_array`].
pub(crate) const BYTES: &str = "a Uint8Array, not in shared memory";

/// A `Uint8Array`. Not in a `SharedArrayBuffer`: another thread can write to it while Rust reads.
/// An own property `buffer` can hide it: this finds a mistake of the application, not an attack.
pub(crate) fn byte_array(value: Unknown<'_>) -> Option<Uint8Array> {
    let value = of_type(value, ValueType::Object)?;
    let buffer: Unknown = value.coerce_to_object().ok()?.get("buffer").ok()??;
    if !buffer.is_arraybuffer().ok()? {
        return None;
    }
    Uint8Array::from_unknown(value).ok()
}

fn array(value: Unknown<'_>) -> Option<Object<'_>> {
    if !value.is_array().ok()? {
        return None;
    }
    value.coerce_to_object().ok()
}

fn suite(value: Unknown<'_>) -> Option<Suite> {
    (text(value)? == "XWingSha256Aes256Gcm").then_some(Suite::XWingSha256Aes256Gcm)
}

/// An integer from `min` to `max`, which is at most [`MAX_SAFE_INTEGER`].
pub(crate) fn integer(value: Unknown<'_>, min: u64, max: u64) -> Option<u64> {
    let n = number(value)?;
    // `as` is exact in this range and saturates outside it.
    let int = n as u64;
    (int as f64 == n && (min..=max).contains(&int)).then_some(int)
}

/// The value of a JavaScript number.
pub(crate) fn number(value: Unknown<'_>) -> Option<f64> {
    let value = of_type(value, ValueType::Number)?;
    value.coerce_to_number().ok()?.get_double().ok()
}

/// A JavaScript string as UTF-8. `None` if it has a surrogate without its pair.
pub(crate) fn text(value: Unknown<'_>) -> Option<String> {
    String::from_utf16(&utf16(value)?).ok()
}

/// What messages call the type of [`byte_string`].
pub(crate) const BYTE_STRING: &str = "a string of characters up to U+00FF";

/// A string with one character per byte, as Node gives header values and the target. `None` if
/// a character is over U+00FF: the Latin-1 function of Node-API would cut it to its low byte.
pub(crate) fn byte_string(value: Unknown<'_>) -> Option<Vec<u8>> {
    utf16(value)?
        .into_iter()
        .map(|unit| unit.try_into().ok())
        .collect()
}

/// The code units of a JavaScript string.
fn utf16(value: Unknown<'_>) -> Option<Vec<u16>> {
    let value = of_type(value, ValueType::String)?;
    let mut units = Vec::from(value.coerce_to_string().ok()?.into_utf16().ok()?);
    // napi-rs keeps the NUL that Node-API writes after the string.
    units.pop();
    Some(units)
}
