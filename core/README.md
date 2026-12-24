# core

Rust core: envelope codec, HPKE seal/open, response encryption, manifest verification,
policy, device signatures.

- Pure functions over bytes. Time, randomness, server keys and the replay cache come in
  through the caller: server private keys are bytes passed to `open`, `now` is read from a
  `Clock`, the replay cache is a `ReplayGuard`, device keys come from a `DeviceKeyProvider`, the
  device's keystore is an `EcdsaSigner`, and randomness is `TryCryptoRng` of `rand` 0.10. The
  core re-exports that trait, so `rand` is part of its public API and a major `rand` update is
  a `feat!:`. The same holds for `zeroize`, whose `Zeroizing` wraps keys and plaintext.
- No network, file system, clock or RNG access directly. No `unsafe`. Never logs secrets.
- Cryptographic primitives come only from libcrux; the core only wires them per the spec.

## Modules

- `codec`: the byte layouts of `spec/01-envelope.md` and the request header of
  `spec/03-device-replay-clock.md` 3.2. Parsers borrow from their input, never panic and
  return the format codes (E102 to E107, E401).
- `crypto`: HPKE seal and open of a request (`spec/01-envelope.md` 1.3.4, 1.3.5 step 7) with
  `hpke-rs` over libcrux (ADR 0007), and the secret exported for the response (1.4.2).
  Every open failure is E201 and takes the same steps (2.5). `seal_signed` signs between the HPKE
  setup and the seal (`spec/03-device-replay-clock.md` 3.3.1, E408). Seal and open of the response
  (1.4.2 to 1.4.4) with HKDF and AES-256-GCM through the same crate: the client checks run
  in the order of 1.4.4 (E313, E108, E110, E109, E107, E106) and every open failure is E202.
- `crypto_sig`: the keys of a manifest signer with their `signer_id`
  (`spec/02-manifest-policy.md` 2.2) and of a device with their `device_id`
  (`spec/03-device-replay-clock.md` 3.1), the bytes a device signs (3.3), the check of an
  ECDSA P-256 and ML-DSA-65 signature pair (2.3.2), and the client's `DeviceKey` with its ML-DSA
  signature. A bad signer or device key is a `ConfigError`.
- `manifest`: `verify_manifest` runs the client checks of `spec/02-manifest-policy.md` 2.3.3 in
  order (E301 to E307, E309) against the stored `ManifestState`, and returns the state to store.
  The caller fetches the manifest, first deletes the old state when `is_signer_configured` is
  false, and then stores the new one. `Manifest::choose_key` checks the time again and picks the
  key to seal to (2.3.4, E308); `Manifest::effective_policy` is the floor combined with the
  manifest's policy (2.4.2).
- `policy`: the server side of `spec/02-manifest-policy.md` 2.3.5 and 2.4: `Policy::server` and
  `ServerKeys::new` check the configuration (`ConfigError`), and `check_request` runs steps 1 to
  6 of `spec/01-envelope.md` 1.3.5 before the open (E101 to E106, E310 to E312).
- `interfaces`: the `Clock`, `ReplayGuard` and `DeviceKeyProvider` traits of
  `spec/03-device-replay-clock.md` 3.7, with the contract an implementation keeps, and
  `EcdsaSigner`, the callback to the keystore of the device (3.1).
- `checks`: the server checks of 3.5 after the open: `meta`, time and signature required
  (E401, E402, E406), the device and its signatures (E404, E405), then the replay cache (E403,
  E407). Each step takes the result of the one before. Not public: `server` runs them.
- `server`: `ServerContext`, one per service, runs every server check of 1.3.5 and 3.5 in one
  `open`, so a binding cannot skip or reorder them. A failure is a `Refusal` with the complete
  response to send: unencrypted (`spec/02-manifest-policy.md` 2.6.1) or encrypted (3.8).
  `Opened` gives the body and the `device_id`, and seals the response.
- `error`: `EnvelopeError`, one variant per spec code, each with `code()` (`"E103"`) and a
  short fixed text that never contains input bytes. `problem()` gives the status and
  plaintext of the encrypted error response (3.8). `ConfigError`, without a code, is for a
  configuration that is not valid.

## Conformance

`tests/conformance.rs` runs the v1 test vectors against the core. `scripts/conformance rust`
(from the repository root) runs it and checks its report, see
[docs/conformance.md](../docs/conformance.md). A PR that implements a pending check also
lowers its count in `scripts/lib/conformance.mjs`.

## Benchmark

`benches/envelope.rs` prints the median and the slowest time of `seal`, `open`,
`seal_response` and `open_response` for bodies of 1 KiB, 64 KiB and the largest that fits in
an envelope:

    cargo bench -p envelopeq-core --bench envelope

There is no threshold and CI only compiles it. Compare numbers only from the same idle machine.

## Fuzzing

`core/fuzz/` is a cargo-fuzz crate outside the Rust workspace (it needs nightly). One target,
`envelope_parse`, feeds arbitrary bytes to every parser and checks that what parses
re-encodes to the input. Run it from `core/` on Linux or macOS:

    cargo install cargo-fuzz
    cargo +nightly fuzz run envelope_parse -- -max_total_time=3600
