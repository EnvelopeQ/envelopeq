# Conventions

These rules apply to everyone: maintainers, outside contributors and AI agents.
Anything a tool can check is checked in CI, not in review.

## General (all languages)

- Code, comments, commit messages, pull requests and documentation are in English.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(kotlin): add OkHttp interceptor`, `fix(core): reject empty AAD`. The scope is the
  package or layer: `core`, `ffi`, `kotlin`, `swift`, `dart`, `node`, `dotnet`, `java`, `go`,
  `web`, `spec`, `testbed`, `examples`, `ci`, `docs`, `deps`, `release`, or `repo` for
  repository-wide files (`.github/`, root files). The changelog and version come from these messages.
- No secret, key, plaintext body or whole envelope goes into a log, an error message or
  telemetry. Errors carry a code and a short description, never data.
- Every public symbol has a doc comment with at least one sentence and, where useful, an example.
- No `TODO` without an issue number: `// TODO(#123): ...`.
- New dependencies only with a reason in the PR description. In `core/`, every new
  dependency needs approval from both maintainers and a passing `cargo deny`.
- The public API does not break without a `feat!:` commit and a migration note. Before 1.0
  breaking changes are allowed, but always documented.
- Tests are not deleted, disabled or weakened to make CI pass. If a test is wrong, fix it in
  a separate commit that explains why.
- Error codes and their ranges are defined in `spec/` and are stable. Every language maps
  them to its own error type with the same code. Until the spec lands (M1) the planned
  ranges are provisional: `E1xx` format, `E2xx` crypto, `E3xx` manifest and policy,
  `E4xx` replay.
- Cryptographic primitives come only from [libcrux](https://github.com/cryspen/libcrux).
  No layer implements its own primitive.
- `spec/` and `test-vectors/` are the source of truth. They change only in a dedicated
  spec PR (`feat(spec):`, `fix(spec):` or `docs(spec):`; `feat(spec)!:` when breaking)
  approved by both maintainers. Besides `spec/` and `test-vectors/`, a spec PR may change
  only the ADR in `docs/adr/`, `impact-map.yml`, the reference implementation (`core/`) and
  the vector generator (location decided in T1.5, #11) when the spec change needs it, and
  `ffi/` only as far as needed to keep it compiling. It may also update the cross-check in
  `tools/gocheck/` and its entry in `scripts/lib/conformance.mjs` when the spec change needs
  it; that Go code is written from the new spec text, never bent to match a vector. Bindings
  and integrations never change in a spec PR. A vector is never changed to make a test pass.

## Per language

| Language | Format | Lint / analysis | Errors and style |
| --- | --- | --- | --- |
| Rust (core, ffi) | `rustfmt` | `clippy -D warnings`; `deny(clippy::unwrap_used, clippy::expect_used)` outside tests; `forbid(unsafe_code)` in `core/`; `cargo deny`; `cargo audit` | `thiserror` enum with codes; `zeroize` for keys and plaintext; `subtle` for secret comparisons; no panics on network input |
| Kotlin / Java | ktlint, Spotless | detekt; Kotlin `explicitApi()` | Sealed error class with `code`; suspend API plus a blocking variant for Java |
| Swift | swift-format | SwiftLint (strict) | `enum EnvelopeError: Error` with `code`; `async throws` API; `Sendable` types |
| Dart / Flutter | `dart format` | `flutter_lints` plus strict extra rules | `EnvelopeException` with `code`; `Future` API |
| TypeScript / Node | Prettier (or Biome) | ESLint, `strict: true`, no `any` | `EnvelopeError extends Error` with `code`; ESM + CJS output; types shipped in the package |
| C# | `dotnet format` | Nullable on, analyzers as errors | `EnvelopeException` with `Code`; async API with `CancellationToken` |
| Go | `gofmt` | `golangci-lint`, `go vet`; cgo only where the binding calls `ffi/` (see below) | `*envelopeq.Error` with `Code`, `errors.Is` works; `context.Context` first argument |

Open question: how the Go binding reaches the core (cgo over `ffi/`, or the core compiled
to WASM and run with a pure-Go runtime such as wazero) is decided by an ADR before the Go
binding task (T4.6). The independent Go implementation used to cross-check vectors (T2.8)
is a test tool, not the shipped binding, and stays pure Go. Two rules differ for it: its
primitives come from the Go standard library, because a check on libcrux cannot use libcrux,
and it is checked with `gofmt` and `go vet` only, until T4.6 adds `golangci-lint`.

## Shared names

The same concepts use the same words in every language. Names change only through an ADR
in `docs/adr/`.

| Concept | Rust | Kotlin / Java | Swift | Dart | TypeScript | C# | Go |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Client | `ClientContext` | `EnvelopeClient` | `EnvelopeClient` | `EnvelopeClient` | `EnvelopeClient` | `EnvelopeClient` | `envelopeq.Client` |
| Server | `ServerContext` | `EnvelopeServer` | - | - | `EnvelopeServer` | `EnvelopeServer` | `envelopeq.Server` |
| Seal / open | `seal` / `open` | `seal` / `open` | `seal` / `open` | `seal` / `open` | `seal` / `open` | `Seal` / `Open` | `Seal` / `Open` |
| Error | `EnvelopeError` | `EnvelopeException` | `EnvelopeError` | `EnvelopeException` | `EnvelopeError` | `EnvelopeException` | `*envelopeq.Error` |

## Branches and pull requests

- Branch: `feat/<issue>-short-description`, `fix/<issue>-...`, `chore/<issue>-...`,
  `docs/<issue>-...`, `spec/<issue>-...`. Example: `feat/42-okhttp-interceptor`.
- The PR title is a Conventional Commit message; PRs are squash-merged into one commit
  with that title.
- The PR description follows the template: what and why, features touched in
  `impact-map.yml`, how it was tested, what was not verified, new dependencies.
- Aim for at most ~400 changed lines, excluding generated code. Split larger work.
- Every tracked file belongs to at least one feature in `impact-map.yml`. A PR that adds
  files or features updates the map. Check it with `npm ci --prefix scripts` and
  `scripts/impact-check`; CI runs the same check on every pull request.
- Commits on `main` are signed.
