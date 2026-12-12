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

The core uses `hpke-rs`, `hpke-rs-crypto` and `hpke-rs-libcrux` in base mode with
X-Wing (draft-06), HKDF-SHA256 and AES-256-GCM. The primitives underneath come from
libcrux through `hpke-rs-libcrux`: X-Wing key generation, encapsulation and decapsulation
are `libcrux_kem::Algorithm::XWingKemDraft06`.

- **Versions.** The core pins exact versions: `hpke-rs = "=0.8.1"`,
  `hpke-rs-crypto = "=0.8.0"`, `hpke-rs-libcrux = "=0.8.1"`. Every bump is a separate PR
  with a security review of the upstream diff.
- **Features.** The core does not copy the generator's dependency lines, which take the
  default features.
  - `hpke-rs`: `default-features = false`, features `libcrux-no-sys-rng` only (plus `std`
    if the core needs it). Not `libcrux`, which turns on `sys-rng` in `hpke-rs-libcrux`.
  - `hpke-rs-libcrux`: `default-features = false`, so `sys-rng` is off.
  - Forbidden in the core: `rustcrypto` (a full RustCrypto backend outside libcrux),
    `libcrux-rustcrypto-p-curves` / `rustcrypto-p-curves` (RustCrypto `p521`), `hazmat`
    (its `Debug` impls print private keys, the AEAD key, the nonce and the exporter secret,
    and it derives `Clone` on private keys), `serialization` (serde on private keys) and
    `hpke-test`.
- **Randomness.** Without `sys-rng`, `HpkeDefaultPrng` is not implemented, so `Hpke::new`
  and `Clone for Hpke` (which reseeds from the system RNG and panics if that fails) do not
  compile. The core builds every instance with `Hpke::new_with_rng` from its own RNG.
- **Algorithm ids.** The core names `KemAlgorithm::XWingDraft06` (`0x647a`,
  `spec/01-envelope.md` 1.2) as a constant. It never builds the KEM id from wire bytes with
  `try_from`, which also accepts the obsolete `XWingDraft06Obsolete` (`0x004D`).
- This supersedes the HPKE library named in the constraints of ADR 0001. The rule that
  primitives come only from libcrux stays.
- This amends ADR 0006 D4: the three crates are now dependencies of the core too.
  The T2.2 code PR does in `deny.toml`:
  - adds `envelopeq-core` to the wrappers of the three `hpke-rs` bans;
  - bans `hpke-rs-rust-crypto` and `p521` for every crate;
  - updates the "generator only" comments of the bans and of the MPL-2.0 exceptions. The
    exceptions themselves do not change.

  It also adds a CI check on the core alone, because `cargo test --workspace` unifies
  features and brings `sys-rng` back through the generator: `cargo tree -e features
  -p envelopeq-core` must not show `sys-rng`, `hpke-rs-rust-crypto` or `p521`.
- **Exit condition.** The core switches to `libcrux-hpke` when it is released on
  crates.io, passes the v1 vectors and agrees with the independent Go implementation
  (T2.8, #19). The v1 vectors come from `hpke-rs`, so passing them shows agreement with
  `hpke-rs`, not correctness on its own. On the switch, the `hpke-rs` crates leave the core;
  the `deny.toml` bans and MPL-2.0 exceptions go back to generator-only, they are not
  removed. The switch changes no wire format. It is a change of this decision, so it needs
  a short ADR that supersedes this one, and the approval that every new core dependency
  needs.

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

- Part of the HPKE code in the core is `hpke-rs`, outside libcrux: the key schedule
  (`LabeledExtract`, `LabeledExpand`, `KeySchedule`), the encap/decap glue around
  `libcrux_kem`, `DeriveKeyPair` and the sequence-number nonce. Review and the T2.8
  cross-check target that code. The seal and open vectors come from the same code, so they
  do not check it independently. The independent Go implementation (T2.8, #19) is that check: ADR 0006 D4
  already requires it to reproduce every positive seal before format version 1 is final.
- MPL-2.0 files ship unmodified in every binding. The obligation is the notice and the
  availability of the source of those files. T5.5 (#40, SBOM) records it.
- The core gains `log` through `hpke-rs`. `hpke-rs` 0.8.1 declares it but has no log call
  in its source, and the core installs no logger. The security review of every version bump
  checks, among other things, that no log call on the seal or open path can reach keys or
  plaintext.
- The `rand` 0.10 `TryCryptoRng` trait becomes the RNG parameter of the core's seal, as in
  the generator. T2.6 (#17) adapts its `Rng` interface to it.

## Compatibility

No wire format change, no new error code and no vector change.
