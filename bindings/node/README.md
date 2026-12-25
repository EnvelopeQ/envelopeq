# EnvelopeQ for Node.js

The Node binding: a [napi-rs](https://napi.rs) addon over the Rust core, packaged for npm.

**Status: work in progress.** `EnvelopeServer` opens requests and seals their responses, and passes
the server checks of the [test vectors](../../docs/conformance.md). `EnvelopeClient` follows in
[T3.4](https://github.com/envelopeq/envelopeq/issues/26). The package is not published to npm;
`private: true` stays until the release pipeline exists.

## Server

```js
import { EnvelopeServer } from "@envelopeq/node";

const server = new EnvelopeServer({
  service: "api.example",
  keys: [{ suite: "XWingSha256Aes256Gcm", publicKey, privateKey, keyId, acceptUntil }],
  replayGuard, // such as RedisReplayGuard of integrations/node
  deviceKeys: async (service, deviceId) => findDevice(deviceId), // { ecdsa, mldsa } or undefined
});

// In a handler; send() writes an EnvelopeResponse as it is.
const contentType = req.headers["content-type"];
const length = req.headers["content-length"];
const refusal = server.checkHead(contentType, length === undefined ? undefined : Number(length));
if (refusal) return send(refusal.response); // refusal.code is for your log

let result;
try {
  result = await server.open({
    method: req.method,
    target: req.url,
    contentType,
    envelopeqContentType: req.headers["envelopeq-content-type"],
    body, // a Buffer of at most server.maxEnvelopeSize bytes: stop reading above it
  });
} catch (error) {
  return sendEmpty(error.code === "ERR_SERVER_BUSY" ? 503 : 500); // a status without a body
}
const { opened, refused } = result;
if (refused) return send(refused.response);
const plaintext = opened.body; // a copy that is yours to overwrite
try {
  const answer = await handle(plaintext, opened.deviceId);
  send(opened.seal(200, "application/json", answer));
} finally {
  plaintext.fill(0); // also if handle() throws
  opened.dispose(); // does nothing after seal()
}
```

Options:

- The constructor throws if the server must not start with the options. Its message names the
  option and never contains the value.
- Signed requests are the default. Without `deviceKeys` the server starts only with
  `deviceSignatures: "optional"`.
- The constructor copies the private keys. Your `privateKey` buffer stays yours: overwrite it with
  `fill(0)` afterwards. With `deviceKeys` or `clock`, the server keeps the options object, and so
  that buffer, alive.
- `server.dispose()` ends a server whose keys are retired: the addon overwrites its copy as soon as
  the opens that are running have ended. Without it, that waits for the garbage collector, and for
  good if a callback refers to the server.
- A `policy` with an unknown field is refused, so a misspelled limit does not become the default.
  Other misspelled options are ignored, because callbacks can use more fields through `this`. Set
  `deviceSignatures: "required"` explicitly if you want to see it in the code.
- Byte arrays in shared memory (`SharedArrayBuffer`) are refused.
- The generated loader obeys environment variables such as `NAPI_RS_NATIVE_LIBRARY_PATH`, which
  names another addon to load. That addon gets your private keys, so let nobody you do not trust
  set the environment of the process.
- Header values are strings with one character per byte, as Node gives them. Another string is a
  `TypeError`.

Requests:

- `open` runs on threads of the addon and does not block the event loop. The callbacks run on the
  JavaScript thread, as methods of the object they were given on. The constructor reads them once.
- A callback that throws, rejects, gives a wrong value or does not answer within
  `callbackTimeoutMs` (5000, at most 10000) refuses the request: E407 for `replayGuard`, E404 for
  `deviceKeys`, E310 for `clock`. Its error is dropped, so log it in the callback.
- A `replayGuard` of your own must compare `expiresAt` with its own clock, in the same atomic
  operation as the insert, and answer `"unavailable"` if it has passed. Otherwise a replay that
  arrives late, after the first entry has expired, runs a second time. `RedisReplayGuard` does this.
- At most `maxConcurrentOpens` (64) requests are opened at the same time, and `maxWaitingOpens` (192)
  wait. That is up to 256 envelopes of 1 MiB in memory, and up to 64 MiB more for the plaintext of
  the opens that are running. A call over both limits rejects at once with the `code`
  `"ERR_SERVER_BUSY"`. The request was not looked at and is not in the replay guard: answer with a
  plain 503 without a body, not with `application/problem+json`. Answer any other rejection with a
  500.
- Limit the request rate before `open`. `deviceKeys` runs before the signatures are checked, so with
  a slow device store, valid envelopes with random device IDs can fill all places, and other clients
  get `"ERR_SERVER_BUSY"`.
- Requests that are already opened do not count for these limits: limit how many your handlers work
  on at the same time.
- End every opened request with `seal` or `dispose`. Both overwrite the plaintext in the addon. The
  first read of `opened.body` makes a copy that is yours: overwrite it with `fill(0)` when you are
  done, and never log it.

`index.d.ts` describes every option.

## Build and test

You need Node 22 or newer and [rustup](https://rustup.rs); the Rust version comes from
`rust-toolchain.toml` in the repository root.

```sh
npm ci
npm run build   # envelopeq.<platform>.node for this machine
npm test        # the loader, the options, and requests of test-vectors/
npm run lint    # Biome, and the type check of test/types.ts
```

`npm run build` also writes `index.js` and `index.d.ts`. Commit them when they change; CI fails on a
stale copy. The loader contains the package version, so build the committed copy with a fixed one:

```sh
npm_new_version=0.0.0 npm run build
```

The conformance run needs Node 24 or newer and a second build, in `target/conformance/`:

```sh
npm run build:conformance
npm ci --prefix ../../scripts
../../scripts/conformance node
```

Repeat the build after every change to the Rust code, `core/` included: the runner uses the addon that
is there. That build has the cargo feature `vector-tests`, with a class that gives the whole plaintext of a
request and seals with a chosen nonce. Never ship it or use it in a server.

On an Apple silicon Mac, the Intel prebuild is cross-built:

```sh
rustup target add x86_64-apple-darwin
npm run build -- --target x86_64-apple-darwin
```

## Targets

| Rust target                 | Platform package                  | CI                      |
| --------------------------- | --------------------------------- | ----------------------- |
| `x86_64-unknown-linux-gnu`  | `@envelopeq/node-linux-x64-gnu`   | built and loaded        |
| `aarch64-unknown-linux-gnu` | `@envelopeq/node-linux-arm64-gnu` | built and loaded        |
| `aarch64-apple-darwin`      | `@envelopeq/node-darwin-arm64`    | built and loaded        |
| `x86_64-apple-darwin`       | `@envelopeq/node-darwin-x64`      | cross-built, not loaded |
| `x86_64-pc-windows-msvc`    | `@envelopeq/node-win32-x64-msvc`  | built and loaded        |

The Linux prebuilds need glibc 2.17 or newer.
Alpine Linux (musl) and Windows on ARM are not supported yet.

## Layout

- `src/` - the addon crate. `src/options.d.ts` declares the types that JavaScript passes in; the
  build puts it at the start of `index.d.ts`.
- `src/vector_tests.rs` - only in the test build. `test/conformance/` has its runner.
- `index.js` and `index.d.ts` - generated by `napi build`. `index.js` picks the prebuild of this
  platform. `index.mjs` is written by hand and re-exports it, so ESM and CommonJS share one addon.
- `npm/` - one package per target, generated by `napi create-npm-dirs`, with
  `private: true` added by hand.
