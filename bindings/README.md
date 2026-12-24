# bindings

One directory per language, each an idiomatic thin layer over `ffi/` (types, errors,
async in the style of the language). `node/` is a layer over `core/` instead, because napi-rs
cannot use the UniFFI surface. HTTP integrations live in `integrations/`.

| Directory | Package | Integrations |
| --- | --- | --- |
| `kotlin/` | Android AAR | OkHttp interceptor |
| `swift/` | XCFramework + SwiftPM | URLSession |
| `dart/` | Flutter plugin | Dio interceptor |
| `node/` | napi-rs package | Express, Fastify middleware |
| `dotnet/` | NuGet (beta) | ASP.NET Core middleware |
| `java/` | Maven (beta) | Spring Boot filter |
| `go/` | Go module (how it reaches the core: see the open question in `docs/conventions.md`) | `net/http` middleware |
| `web/` | WASM (beta) | `fetch` interceptor |

Bindings never implement cryptography and never change the wire format. Integrations
never handle keys outside the core.
