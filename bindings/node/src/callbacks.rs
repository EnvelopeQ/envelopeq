//! The callbacks of the application behind the interfaces of the core.
//!
//! The core calls them on a thread of [`crate::workers`]. Each call goes to the JavaScript thread
//! and waits for the answer. Everything but an answer of the declared type refuses the request: a
//! throw, a rejection, a timeout, a wrong value, an environment that ends. The JavaScript error is
//! dropped, because its text can contain the arguments.

use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use envelopeq_core::{Clock, DeviceKeyProvider, DeviceKeys, Insert, Partition, ReplayGuard};
use napi::bindgen_prelude::{
    Either, FnArgs, Function, JsValuesTupleIntoVec, Object, PromiseRaw, Uint8Array, Unknown,
};
use napi::threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::{Env, Result, Status};

use crate::options::{Fields, MAX_SAFE_INTEGER, integer, text};

/// A JavaScript function that any thread can call. `Args` are built on the JavaScript thread. The
/// reference is weak: it does not keep the process alive.
struct Callback<Args: 'static, JsArgs: JsValuesTupleIntoVec + 'static> {
    function: ThreadsafeFunction<Args, Unknown<'static>, JsArgs, Status, false, true>,
    timeout: Duration,
}

impl<Args: Send, JsArgs: JsValuesTupleIntoVec> Callback<Args, JsArgs> {
    /// `function` will be called as a method of `this`.
    fn new(
        function: Function<'_, JsArgs, Unknown<'static>>,
        this: Object<'_>,
        timeout: Duration,
        js_args: fn(Args) -> JsArgs,
    ) -> Result<Self> {
        let function = function
            .bind(this)?
            .build_threadsafe_function::<Args>()
            .weak::<true>()
            .build_callback(move |call| Ok(js_args(call.value)))?;
        Ok(Self { function, timeout })
    }

    /// Calls the function and blocks this thread until it has answered. `None` if `convert`
    /// refuses the answer or there is none in time.
    fn call<T: Send + 'static>(
        &self,
        args: Args,
        convert: fn(Unknown<'static>) -> Option<T>,
    ) -> Option<T> {
        let (sender, receiver) = mpsc::channel();
        let queued = self.function.call_with_return_value(
            args,
            ThreadsafeFunctionCallMode::NonBlocking,
            move |returned, env| {
                // An error here must not be returned: it would end the process.
                if returned
                    .and_then(|value| settle(&env, value, convert, sender.clone()))
                    .is_err()
                {
                    let _ = sender.send(None);
                }
                Ok(())
            },
        );
        if queued != Status::Ok {
            return None;
        }
        // An answer after the timeout finds no receiver and is dropped.
        receiver.recv_timeout(self.timeout).ok().flatten()
    }
}

/// Sends the converted answer when `value` has settled. As with `await`, it can be a plain value,
/// a promise or another object with `then`.
fn settle<T: 'static>(
    env: &Env,
    value: Unknown<'static>,
    convert: fn(Unknown<'static>) -> Option<T>,
    sender: mpsc::Sender<Option<T>>,
) -> Result<()> {
    let failed = sender.clone();
    PromiseRaw::resolve(env, value)?
        .then(move |answer| {
            let _ = sender.send(convert(answer.value));
            Ok(())
        })?
        .catch(
            move |_: napi::bindgen_prelude::CallbackContext<Unknown<'static>>| {
                let _ = failed.send(None);
                Ok(())
            },
        )?;
    Ok(())
}

pub(crate) struct InsertCall {
    service: Vec<u8>,
    /// `None` for unsigned requests.
    device_id: Option<[u8; 16]>,
    request_id: [u8; 16],
    expires_at: u64,
}

pub(crate) type InsertArgs = FnArgs<(
    Uint8Array,
    Either<&'static str, Uint8Array>,
    Uint8Array,
    f64,
)>;

/// `replayGuard`.
pub(crate) struct JsReplayGuard(Callback<InsertCall, InsertArgs>);

impl JsReplayGuard {
    pub(crate) fn new(
        insert: Function<'_, InsertArgs, Unknown<'static>>,
        guard: Object<'_>,
        timeout: Duration,
    ) -> Result<Self> {
        Callback::new(insert, guard, timeout, |call: InsertCall| {
            let partition = match call.device_id {
                Some(id) => Either::B(id.to_vec().into()),
                None => Either::A("unsigned"),
            };
            FnArgs::from((
                call.service.into(),
                partition,
                call.request_id.to_vec().into(),
                // Exact: the time of the request is close to the one of the clock.
                call.expires_at as f64,
            ))
        })
        .map(Self)
    }
}

impl ReplayGuard for JsReplayGuard {
    fn insert(
        &self,
        service: &[u8],
        partition: Partition<'_>,
        request_id: &[u8; 16],
        expires_at: u64,
    ) -> Insert {
        let call = InsertCall {
            service: service.to_vec(),
            device_id: match partition {
                Partition::Unsigned => None,
                Partition::Device(id) => Some(*id),
            },
            request_id: *request_id,
            expires_at,
        };
        let answer = self.0.call(call, |value| match text(value)?.as_str() {
            "inserted" => Some(Insert::Inserted),
            "present" => Some(Insert::Present),
            _ => None,
        });
        answer.unwrap_or(Insert::Unavailable)
    }
}

pub(crate) type DeviceArgs = FnArgs<(Uint8Array, Uint8Array)>;

/// `deviceKeys`.
pub(crate) struct JsDeviceKeys(Callback<(Vec<u8>, [u8; 16]), DeviceArgs>);

impl JsDeviceKeys {
    pub(crate) fn new(
        find: Function<'_, DeviceArgs, Unknown<'static>>,
        options: Object<'_>,
        timeout: Duration,
    ) -> Result<Self> {
        Callback::new(
            find,
            options,
            timeout,
            |(service, id): (Vec<u8>, [u8; 16])| FnArgs::from((service.into(), id.to_vec().into())),
        )
        .map(Self)
    }
}

impl DeviceKeyProvider for JsDeviceKeys {
    fn keys(&self, service: &[u8], device_id: &[u8; 16]) -> Option<DeviceKeys> {
        self.0.call((service.to_vec(), *device_id), |value| {
            let keys = Fields::new(value, "", "").ok()?;
            let bytes = |name, len| keys.bytes(name, len, |b| Some(b.to_vec())).ok();
            Some(DeviceKeys {
                ecdsa: bytes("ecdsa", 65)?,
                mldsa: bytes("mldsa", 1952)?,
            })
        })
    }
}

/// `clock`.
pub(crate) struct JsClock(Callback<(), ()>);

impl JsClock {
    pub(crate) fn new(
        clock: Function<'_, (), Unknown<'static>>,
        options: Object<'_>,
        timeout: Duration,
    ) -> Result<Self> {
        Callback::new(clock, options, timeout, |()| ()).map(Self)
    }
}

/// The time if the clock fails. It is past the `acceptUntil` of every key: E310.
const NO_TIME: u64 = u64::MAX;

impl Clock for JsClock {
    fn now(&self) -> u64 {
        self.0
            .call((), |value| integer(value, 0, MAX_SAFE_INTEGER))
            .unwrap_or(NO_TIME)
    }
}

/// The clock of the system, if the options have none.
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(NO_TIME, |time| time.as_secs())
    }
}
