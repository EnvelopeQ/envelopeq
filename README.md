# EnvelopeQ

Hybrid post-quantum envelope encryption for HTTP APIs. The client seals each request body
(X-Wing HPKE, AES-256-GCM) to a key from a signed server manifest, so proxies, gateways and
logs between the app and the server controller never see the plaintext. One Rust core, thin
bindings for Kotlin, Swift, Dart, Node.js, .NET, Java, Go and the web.

**Status:** pre-alpha. Nothing here is ready for production use.

## Layers

Dependencies point down only. A layer never knows about the one above it.

```
spec + test-vectors      source of truth: envelope format, manifest, policy, error codes
core/                    Rust, pure functions over bytes, no I/O
ffi/                     UniFFI facade: bytes and simple types in and out
bindings/<lang>/         idiomatic thin wrapper per language
integrations/            OkHttp, URLSession, Dio, Express/Fastify, ASP.NET Core, Spring, net/http, fetch
examples/, testbed/      demo and test apps, test servers, gateway
```

## Repository layout

| Path | Contents |
| --- | --- |
| `spec/`, `test-vectors/` | Specification and JSON conformance vectors (from milestone M1) |
| `core/` | Rust core |
| `ffi/` | UniFFI facade |
| `bindings/` | Per-language packages |
| `integrations/` | HTTP client and server integrations on top of the bindings |
| `examples/` | Small usage examples, built in CI |
| `testbed/` | End-to-end test servers, client apps and gateway (Docker) |
| `tools/` | The vector generator, and an independent Go implementation that checks the vectors |
| `docs/` | Conventions and architecture decision records |
| `scripts/`, `impact-map.yml` | Repository tooling; the map of features to paths, checked by `scripts/impact-check`; `scripts/conformance` runs the test vectors ([docs](docs/conformance.md)) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/conventions.md](docs/conventions.md).

## License

[Apache License 2.0](LICENSE)
