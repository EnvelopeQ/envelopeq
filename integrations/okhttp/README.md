# envelopeq-okhttp

OkHttp integration for Android (T3.3, #25). Work in progress: this module has the sealing
interceptor, the client settings, and the manifest fetch, cache and store of one service. Seal,
open and manifest verification are seams that the tests fill with fakes. The wiring to the
Kotlin binding (T3.2, #24) and the public entry point come later; until then nothing here is
usable from an app.

What is here:
- `EnvelopeOkHttp.configure`: adds the interceptor to an `OkHttpClient.Builder` and turns off
  redirects and connection retries (spec 1.4.4, 3.6.2). With retries off, OkHttp also does not
  try the next IP address of a host when a connection fails; the app decides whether to call
  again.
- `EnvelopeInterceptor`: seals every request of the client and opens its response.
  - It fails closed: without a usable manifest, or if sealing fails, nothing is sent. A request
    without a body (GET, HEAD) fails too, because version 1 has no envelope for it (1.6). Use a
    separate `OkHttpClient` for those requests. A duplex body, a body over 1 048 576 bytes
    (E102), a body that does not write as many bytes as its `contentLength()` says, and a request
    with a `Content-Encoding` (for example a gzip interceptor) fail as well.
  - The response body is limited to `maxResponseSize` (16 777 216 bytes by default, E109). An
    unencrypted error response is always a failure (E313), and so is an encrypted one (3.8), with
    the server's code marked as authenticated. Reading that code and the clock offset of 3.6.2
    are up to the codec, so they come with the binding (#82).
  - Response headers other than `EnvelopeQ-Content-Type` are not authenticated (4.5). Do not
    follow or trust `Location`.
  - Interceptors added before `configure` see the plaintext, those added after it the envelope.
  - It overwrites its own copies of the request and response plaintext (1.7). Copies that okio
    makes while the app writes the body are out of its reach.
- `SendOnceGuard`: lets only sealed requests through, each once, also when the app turns
  redirects or retries on again after `configure` or an `Authenticator` builds a new request.
  - An interceptor added after `configure` cannot replace the body, for example to refresh a token
    with `chain.request().newBuilder()`, and cannot wrap it, for example to report progress: the
    call fails. Use a separate `OkHttpClient` for a token refresh.
  - Add network interceptors before `configure`. Those added after it run behind the guard, which
    does not see what they send.
- `ManifestFetcher`: `GET` of the configured manifest URL, E301 above 65 536 bytes before the
  body is read whole (spec 2.3.3 step 1). It bypasses HTTP caches and takes at most 30 s.
  Version 1 defines no default manifest path (2.3.1).
- `ManifestCache`: recheck before every seal, fetch when empty or expired, refresh before
  expiry (10% of the lifetime, 60 s to 1 h), refetch after server code E310 at most once a
  minute, one fetch at a time. Manifest verification is a seam that the tests fill with a fake.
- `ManifestStore`, the public interface for the stored manifest state (2.3.3), and two
  implementations:
  - `FileManifestStore(directory)`: one service per directory. On Android use a directory
    under `noBackupFilesDir`, so the state is not restored to another device. An app with
    several services gives each its own directory, and so does an app with several processes:
    one directory must not be shared between processes. A corrupt state file fails every call
    (it is never read as "no state"); `delete(service)` removes it.
  - `InMemoryManifestStore`: for tests and platforms without storage; open to manifest
    rollback after each restart.

Build and check (JDK 17, Android SDK 35):

```
./gradlew test lint ktlintCheck detekt
```
