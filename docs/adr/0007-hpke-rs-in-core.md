# 0007 - HPKE in the core from `hpke-rs` with the libcrux backend

Status: proposed (accepted when both maintainers approve the PR that adds it)
Issue: #13 (T2.2). Spec: `spec/01-envelope.md` (1.2, 1.3.4, 1.3.5, 1.4.2),
`spec/02-manifest-policy.md` (2.5).
Supersedes the HPKE library named in the constraints of ADR 0001 and amends ADR 0006 D4.
Changes no wire format and adds no error code.

## Context

ADR 0001 names `libcrux-hpke` as the source of HPKE with X-Wing draft-06, HKDF-SHA256 and
AES-256-GCM. `libcrux-hpke` is not released on crates.io (checked 2026-12-12). It exists
only in the libcrux git repository. `deny.toml` denies git sources, and crates.io does not
accept a crate that depends on code outside crates.io, so the core and every binding built
on it could not be published with it.

ADR 0006 D4 chose `hpke-rs`, `hpke-rs-crypto` and `hpke-rs-libcrux` (Cryspen, the libcrux
project) for the test-vector generator only. It says that none of them is a dependency of
the core, and `deny.toml` bans them for every crate except the generator. T2.2 needs HPKE
seal and open in the core now.

## Decision

The core uses `hpke-rs` 0.8, `hpke-rs-crypto` 0.8 and `hpke-rs-libcrux` 0.8, the versions
the generator uses, in base mode with X-Wing (draft-06), HKDF-SHA256 and AES-256-GCM.
The primitives underneath come from libcrux through `hpke-rs-libcrux`. Its
`rustcrypto-p-curves` feature (RustCrypto `p521`) stays off.

- This supersedes the HPKE library named in the constraints of ADR 0001. The rule that
  primitives come only from libcrux stays.
- This amends ADR 0006 D4: the three crates are now dependencies of the core too.
  The T2.2 code PR adds `envelopeq-core` to the wrappers of the three bans in `deny.toml`.
  The MPL-2.0 license exceptions for these crates already exist and do not change.
- Exit condition: when `libcrux-hpke` is released on crates.io and passes the v1 vectors,
  the core switches to it and drops the `hpke-rs` crates and their `deny.toml` entries.
  The switch changes no wire format and needs no new ADR, only the approval that every
  new core dependency needs.

## Alternatives

- **Wait for a `libcrux-hpke` release.** Rejected: there is no release date, and it blocks
  M2.
- **`libcrux-hpke` as a git dependency.** Rejected: `deny.toml` denies git sources, and a
  crate with a git dependency cannot be published to crates.io.
- **Write the HPKE key schedule over `libcrux-kem`, `libcrux-hkdf` and `libcrux-aead`.**
  Rejected: that is protocol code written by us outside libcrux, which the conventions
  rule out.
- **The RustCrypto `hpke` crate.** Rejected for the reason in ADR 0006: it does not use
  libcrux.

## Consequences

- The HPKE key schedule and the X-Wing combiner in the core rest on `hpke-rs`, code outside
  libcrux. The seal and open vectors come from the same code, so they do not check it
  independently. The independent Go implementation (T2.8, #19) is that check: ADR 0006 D4
  already requires it to reproduce every positive seal before format version 1 is final.
- MPL-2.0 files ship unmodified in every binding. The obligation is the notice and the
  availability of the source of those files. T5.5 (#40, SBOM) records it.
- The core gains `log` through `hpke-rs`. `hpke-rs` 0.8.1 declares it but has no log call
  in its source, and the core installs no logger. A later `hpke-rs` version that logs on
  the seal or open path needs a review against the rule that keys and plaintext never
  reach a log.
- The `rand` 0.10 `TryCryptoRng` trait becomes the RNG parameter of the core's seal, as in
  the generator. T2.6 (#17) adapts its `Rng` interface to it.

## Compatibility

No wire format change, no new error code and no vector change.
