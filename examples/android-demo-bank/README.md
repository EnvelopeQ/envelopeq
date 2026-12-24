# android-demo-bank

Demo banking app that calls the demo API over plain HTTP, without the EnvelopeQ SDK yet.
Run the unit tests and checks with `./gradlew test lint checkReleaseCleartext ktlintCheck detekt` (JDK 17, Android SDK 35).

## Run the app on the emulator

1. From the repository root, start the demo server (Node 24): `npm ci --prefix testbed/demo-server`, then
   `node testbed/demo-server/server.mjs` (port 8082). Or start the testbed with
   `docker compose -f testbed/compose.yaml up` (gateway on 8080).
2. In this folder, run `./gradlew installDebug` with an emulator running (for example `Pixel_8_API_35`).
3. In the app, set **Base URL** to `http://10.0.2.2:8082/` for the demo server directly, or keep the
   default `http://10.0.2.2:8080/` to go through the gateway. Only debug builds allow cleartext HTTP.

The **Scenarios** tab runs `accounts`, `payment`, `pin`, `replay` and `canary` (paste a canary from
`node testbed/canary/new-canary.mjs`). Each shows only its outcome (such as `ok` or `error <status> <code>`), never a body.
Intent extras `baseUrl` and `pin` override the defaults (`1234`, the demo server's synthetic PIN);
`canary` fills the canary field.
