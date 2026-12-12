# testbed

End-to-end environment: test servers in every server language, client apps (Android, iOS,
Flutter, web, CLI), and a gateway that logs full request and response bodies. Every E2E
test sends a canary string and fails if it appears anywhere outside the server controller.

Nothing in the repository depends on code here.

## Exception: the gateway logs bodies

Logging full bodies breaks the project rule against logging plaintext, on purpose: it is how
the canary check proves an intermediary sees only envelopes. The exception is limited:

- It applies only to the testbed gateway, never to bindings, integrations or examples.
- Gateway logs stay in the local or CI run and are never uploaded as CI artifacts or shipped
  to external logging.
- The testbed uses only synthetic data and test keys; nothing resembles production credentials.

## Run it

`testbed/smoke` (Docker with a compose v2 that has `up --wait-timeout`, Node 24, curl,
gzip) builds and starts `compose.yaml`:

- `gateway` (`127.0.0.1:8080`) in front of `demo-server`, the demo API without the SDK
  (`demo-api.md`).
- `gateway-echo` (`127.0.0.1:8090`) in front of `stub-server`, which echoes requests, so the
  response direction and gzip decoding of the body log are checked too.

It gets `200` from `GET /accounts` through the gateway, sends a plaintext payment with a fresh
canary in `reference` and checks that the canary check catches it in the body log, and that
neither that canary nor one in a malformed request appears in the demo server's logs. Through
`gateway-echo` it checks the response direction and a gzip request. It also checks a canary
that was never sent (must not be found) and both gateways' stdout (must carry no body). CI
runs it in the `testbed` job.

Unit tests: `npm ci --prefix testbed/demo-server && node --test "testbed/test/*.test.mjs"`.
They include the gateway itself against an in-process upstream (`PORT`, `UPSTREAM` and
`LOG_FILE` override the compose defaults) and the demo server on a random port.

## Demo server

`testbed/demo-server/` is an Express 5 app (`app.mjs`, `createApp({ pin, log })`, no
`listen`, so tests and the SDK middleware can wrap it) and `server.mjs`, which listens on
`PORT` (default 8082) with the PIN from `DEMO_PIN` (default `1234`, synthetic). Run it alone
with `npm ci && node server.mjs` in that folder. It logs one line per request (method, path
without the query, status, duration) and never a body, a query, a header, the PIN or a
payment reference. In compose it has no published port and no outbound network.

The gateway writes one JSON line per request and per response to
`/var/log/gateway/bodies.jsonl`, a `tmpfs` inside its container: never stdout, never the host,
gone at `docker compose down`. So bodies stay out of the public Actions log. Line format:
`{dir, method, path, status, headers, body, bodyEncoding, decodeError?}` (`status` on
responses only, `bodyEncoding` is `utf8` or `base64`).
Bodies over 8 MiB, raw or decoded, are not kept: a request over the cap gets `413` and is not
forwarded, a response over the cap gets `502`. The containers drop all capabilities, and the
demo and stub servers have no outbound network.

## Canary check

`node testbed/canary/new-canary.mjs` prints a canary (`EQ-CANARY-<32 hex>`).
`node testbed/canary/canary-check.mjs <canary> [file...]` (stdin without files) exits 1 if
the canary appears, 0 if not, 2 on errors or if a body was undecoded (see below). It prints
only `file:line form`, never the line.
It searches the raw string, base64 and base64url at every byte alignment, and hex in lower
and upper case. JSON and URL encoding leave the canary unchanged.

Base64 and hex are also matched with whitespace and JSON `\r` `\n` `\t` escapes removed, so a
body wrapped at MIME line length (76) is still caught. It cannot see a canary that is
encrypted (the point of the project), split across log lines, or in another encoding (for
example UTF-16 or quoted-printable). The gateway decodes
`Content-Encoding: gzip`, `x-gzip`, `br`, `deflate`, `zstd` and `identity`, also stacked
(decoded in reverse order), before logging, with a sync flush so a truncated stream still
yields what it decoded. A body with another coding (`decodeError: "unsupported"`) or that fails
to decode (`decodeError: <code>`) is logged as received. The check cannot look inside it, so
it prints `file:line undecoded` and exits 2 unless the canary is found elsewhere.
