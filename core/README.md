# core

Rust core: envelope codec, HPKE seal/open, response encryption, manifest verification,
policy, device signatures.

- Pure functions over bytes. Time, randomness, server keys and the replay cache come in
  through the `Clock`, `Rng`, `KeyProvider` and `ReplayGuard` traits.
- No network, file system, clock or RNG access directly. No `unsafe`. Never logs secrets.
- Cryptographic primitives come only from libcrux; the core only wires them per the spec.
