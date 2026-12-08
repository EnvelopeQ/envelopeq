# Security checklist

Every review checks a change against this list. A "no" is a finding, unless the PR explains
why the item does not apply.
The threats behind these items, and what is out of scope, are in `spec/04-threat-model.md`.

- **No data in logs or errors.** No key, plaintext body or whole envelope reaches a log,
  error message, panic message or telemetry, including in tests. In-language errors carry a
  code and a short description, never data; the wire error response carries only `status`
  and `code` (spec 2.6.1).
- **Constant-time comparison** for secrets, tags and MACs (`subtle` in Rust); never `==`.
- **Zeroize** keys and plaintext after use (`Zeroizing<...>` in Rust).
- **Input bounds.** Every length, count and size from the network is checked before use;
  bodies have a maximum size.
- **No panics on network input.** Malformed input returns an error with a stable code.
- **Downgrade.** Algorithm and version come from the signed manifest and policy, never from
  an unauthenticated field; a weaker option than policy allows is rejected.
- **Replay.** Every opened request goes through `ReplayGuard`; time comes from `Clock`
  with a bounded skew.
- **Manifest.** Signature, expiry and key IDs are verified before any key is used.
- **Primitives** come only from libcrux; no custom cryptography.
- **Error codes** match the spec; the same failure gives the same code in every language.
- **Secrets in the repo.** No real keys, tokens or credentials; test keys are synthetic and
  marked as such.
