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

`testbed/smoke` (Docker with compose v2, Node 24, curl) starts the gateway and a stub
server that echoes requests (`compose.yaml`), sends a plaintext request carrying a fresh
canary, and checks that the canary check catches it. It also checks a canary that was never
sent (must not be found) and the gateway's stdout (must carry no body). CI runs it in the
`testbed` job; `node --test "testbed/test/*.test.mjs"` runs the unit tests.

The gateway writes one JSON line per request and per response to
`/var/log/gateway/bodies.jsonl`, a `tmpfs` inside its container: never stdout, never the host,
gone at `docker compose down`. So bodies stay out of the public Actions log.

## Canary check

`node testbed/canary/new-canary.mjs` prints a canary (`EQ-CANARY-<32 hex>`).
`node testbed/canary/canary-check.mjs <canary> [file...]` (stdin without files) exits 1 if
the canary appears, 0 if not, 2 on errors. It prints only `file:line form`, never the line.
It searches the raw string, base64 and base64url at every byte alignment, and hex in lower
and upper case. JSON and URL encoding leave the canary unchanged.

It cannot see a canary that is encrypted (the point of the project), split across log lines,
or in another encoding (for example UTF-16 or quoted-printable). The gateway decodes
`Content-Encoding: gzip`, `br` and `deflate` before logging; other or stacked encodings are
logged as received.
