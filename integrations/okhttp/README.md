# envelopeq-okhttp

OkHttp integration for Android (T3.3, #25). Work in progress: this module has the manifest
fetch, cache and store of one service. The sealing interceptor, the client settings and the
wiring to the Kotlin binding (T3.2, #24) come in later pull requests; until then nothing here
is usable from an app.

What is here:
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
