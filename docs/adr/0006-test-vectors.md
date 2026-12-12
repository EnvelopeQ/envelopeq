# 0006 - Test vectors and the reference generator

Status: accepted (written by one maintainer, approved by the other in #76, merged
2026-12-12 UTC); partly superseded by ADR 0007 (D4: `hpke-rs` is a core dependency too)
Issue: #11 (T1.5). Spec: `spec/05-test-vectors.md`, `spec/04-threat-model.md` (4.4).
Builds on ADR 0001, 0002, 0003 and 0005. Changes no wire format and adds no error code.

## Context

The spec says that `spec/` and `test-vectors/` are the source of truth. Every binding,
the core (T2.1, #12) and the conformance runner (T2.9, #20) need the vectors before they
can show that they follow chapters 1 to 3. Chapter 4 (4.4) names the negative vectors for
each threat, and ADR 0005 asks for E109 and E110 vectors and a response exactly at the
size limit.

Issue #11 is done when the vectors are generated from a reference implementation and a
schema validates them. The core is still a stub, so it cannot be that implementation.

Questions:

- D1: the file layout and format of the vectors;
- D2: what produces them;
- D3: how a run stays reproducible;
- D4: which libraries the generator uses;
- D5: which codes get no vector, and why.

## Decision

**D1 - One JSON file per group, a JSON Schema, and every input in the file.**
`test-vectors/v1/` holds `request.json`, `response.json`, `manifest.json` and
`schema.json` (JSON Schema 2020-12). `v1` is the envelope format version. Byte strings
are lowercase hex. A vector carries all its inputs, including private keys and every
random value a positive vector used, so an implementation can open each vector and can
also reproduce each positive seal byte for byte. Private keys live in the JSON and there are no
key files, so the `.gitignore` exceptions that kept `*.pem` and `*.key` files under
`test-vectors/` tracked are dropped (deferred T0.2 finding, #57).

**D2 - A minimal reference implementation in `tools/vectorgen`, separate from the core.**
The generator seals requests and responses, signs manifests and device requests, and
runs a reference server (1.3.5, 2.4.4, 3.5) and a reference client (1.4.4, 2.6.2, 3.6.2,
3.8, and 2.3.3, 2.3.4, 2.4.2 for manifests). The expected result of every vector is what
the reference check returns. The generator also stops if a case does not end where its ID
says (for example `request-e405-...` must give E405), or for a manifest vector, if the
reference result differs from the result written in the case. A mistake in a case
therefore cannot silently turn into a vector that tests something else. The generator is not shipped and is
not a dependency of the core. The core is tested against the vectors, never the other way
round. The independent Go implementation (T2.8) checks the vectors a second time.

**D3 - Deterministic output, checked in CI.**
Every key and random value is derived from a fixed label with SHA-256 in counter mode.
HPKE and ECDSA get them through an RNG that hands out exactly those bytes and fails if
they run out. `cargo run -p envelopeq-vectorgen` writes the files.
`-- --check` fails if a file differs from the output, and the `rust` CI job runs it. The
schema test (`scripts/test/vectors.test.mjs`) validates every file. Vector JSON is never
edited by hand.

**D4 - HPKE from `hpke-rs` with the libcrux backend, P-256, ML-DSA and SHA-256 from libcrux.**
`hpke-rs`, `hpke-rs-crypto` and `hpke-rs-libcrux` come from Cryspen, the libcrux
project. They provide X-Wing (draft-06) HPKE in base mode, and libcrux provides the
primitives underneath. These crates are MPL-2.0. `deny.toml` allows MPL-2.0 for these
three crates only. MPL-2.0 is file-level copyleft, and the crates are used unmodified.
Other dependencies of the generator: `libcrux-ecdsa`, `libcrux-ml-dsa`, `libcrux-sha2`,
`rand` (for the RNG trait only) and `serde_json`. The schema test uses `ajv`. All of these
are tool or test dependencies. None is a dependency of the core. `deny.toml` bans the
`hpke-rs` crates for every crate except the generator, so a core that wants them needs a
reviewed change to that ban and its own approval.
`hpke-rs` implements the HPKE key schedule and the X-Wing combiner on top of libcrux
primitives. The seal and open vectors therefore rest on code outside libcrux. The
independent Go implementation (T2.8) MUST reproduce every positive seal before format
version 1 is final.

**D5 - Codes without a vector.**
Every code in the `Vectors` column of 4.4 has at least one negative vector, except:

- E311 and E312: format version 1 defines one suite, and step 4 of 1.3.5 rejects any
  other with E105. The suite in a request that reaches step 6 is always the key's suite
  and is allowed, so neither code can occur. Their vectors come with the second suite.
- E109 when it is decided from `Content-Length`, or while a streamed body is read: a vector
  has a body, not a transport. Integration tests cover these cases.

Codes that depend on the environment and have no stable input get no vector: E203
(rejected public key), E204 (random source), E408 (keystore), and the client-side E102 and
E106 that are checked before sealing. Bindings cover them with unit tests. TM29 to TM31
stay integration tests (4.4).

## Alternatives

- **Hand-written vectors.** Rejected: a mistake in a hand-written ciphertext or signature
  is very hard to see, and the issue asks for generated vectors.
- **Generate from the core.** Rejected: the core does not exist yet. If it did, vectors
  generated from it would only test the core against itself.
- **The RustCrypto `hpke` crate.** Rejected: it does not use libcrux, and the project
  takes its primitives only from libcrux.
- **One file per error code (Wycheproof style).** Rejected: about 60 small files with the
  same keys repeated. One file per group shares the keys and server state.
- **CBOR or a binary format.** Rejected: JSON with hex reads in every language without a
  new dependency and diffs well in review.

## Consequences

- Bindings run every vector of every group. A binding that skips a vector does not pass.
- A change to an expected result is a spec change (`/envelopeq-spec-change`). An added
  vector that does not change any existing result is a spec change too, but not a
  breaking one.
- A new suite, version or error code comes with vectors in the same spec PR.
- `manifest.json` is about 500 KB, because each ML-DSA-65 signature and key is several
  kilobytes of hex. This is acceptable for a test fixture.
- T2.1 (#12) and T2.9 (#20) can start their vector work.

## Compatibility

No wire format change and no new error code. The vectors describe the format of ADR 0001,
0002, 0003 and 0005 as it is.
