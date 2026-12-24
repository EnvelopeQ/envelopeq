# integrations

HTTP client and server integrations, each a thin layer over a binding in `bindings/`.
Integrations never implement cryptography, never handle keys outside the core and never
change the wire format.

| Directory | Integration | Binding | Status |
| --- | --- | --- | --- |
| `okhttp/` | OkHttp interceptor (Android) | `bindings/kotlin` | in progress (T3.3, #25) |
| `node/` | Express and Fastify middleware, Redis replay cache | `bindings/node` | in progress (T3.5, #27) |

Planned: URLSession, Dio, ASP.NET Core, Spring, `net/http`, `fetch`.
