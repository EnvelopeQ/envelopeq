# 0001 - Envelope wire format, request binding and response format

Status: accepted (written by one maintainer, approved by the other in #63, merged
2026-12-07 UTC); partly superseded by ADR 0007 (the HPKE library)
Issue: #7 (T1.1). Spec: `spec/01-envelope.md`.

## Context

EnvelopeQ encrypts an HTTP request body to a server key with HPKE (RFC 9180) using the
X-Wing KEM, and encrypts the response back to the client. The wire format is the most
expensive decision to undo: every binding, integration and stored vector depends on it.
Four questions need an answer before the core (M2) is written:

- D1: how the envelope is encoded on the wire;
- D2: what the encryption binds to (method, request target, content type), and where;
- D3: how the response is encrypted;
- D4: size limits and streaming.

Constraints: primitives only from libcrux (`libcrux-hpke` offers X-Wing draft-06,
HKDF-SHA256 and AES-256-GCM); the algorithm in use comes from the signed manifest and the
policy, never from an unauthenticated field; malformed input is rejected before any
cryptography with a stable code; an independent Go implementation (T2.8) must be able to
parse and check the format with little code.

## Decision

**D1 - Fixed binary layout, modelled on Oblivious HTTP (RFC 9458 section 4.3).**
The request body is `hdr || enc || ct`. `hdr` is 23 bytes: version (1), key ID (16),
KEM ID (2), KDF ID (2), AEAD ID (2). `enc` has the KEM's fixed length (1120 bytes for
X-Wing). `ct` is the rest. The suite IDs in `hdr` are a declaration, not a choice: the
receiver rejects them unless they equal the suite the signed manifest gives for that key
ID and the policy allows that suite. They are in the header so that the format is
self-describing for parsers and for future suites, and they are bound into the key schedule
through `info`.

**D2 - Header in HPKE `info`, HTTP metadata in AEAD `aad`.**
`info = "envelopeq request" || 0x00 || hdr` (as OHTTP does), so the version, key ID and
suite are bound into the key schedule. `aad` binds what travels in the HTTP message
itself: method, request target (path and query, byte-exact as sent, no normalisation) and
the inner content type, each with a 2-byte length prefix. The inner content type travels
in the `EnvelopeQ-Content-Type` header; the outer `Content-Type` is
`application/envelopeq-request`. A change to any bound value makes `open` fail.

**D3 - Response key exported from the request context (RFC 9458 section 4.4).**
The server exports a secret from the HPKE context of the request it opened, mixes it with
the request `enc` and a fresh 32-byte `response_nonce` through HKDF, and seals the response
with AES-256-GCM. The response body is `response_nonce || ct`. The response `aad` binds the
HTTP status code and the inner response content type. Only the client that made the
request can open the response, and a response cannot be moved to another request.

**D4 - Single-shot AEAD with a maximum size.** One envelope seals one whole body. The
receiver enforces a maximum body size before reading the body into memory. Streaming
(chunked) encryption is left to a later format version.

## Alternatives

**D1**
- *Deterministic CBOR / COSE-HPKE (draft-ietf-cose-hpke).* Standard container and room
  for extension, but the draft is not final, it needs a CBOR codec in the core and in the
  Go cross-check, and canonical CBOR has its own parsing edge cases. Rejected for v1.
- *JSON with base64url fields (JWE-like).* Easy to read, but about a third larger on a
  1120-byte `enc` plus the body, needs a JSON parser on untrusted input before any check,
  and invites field-order and duplicate-key ambiguity. Rejected.
- *No suite IDs in the header, suite only from key ID -> manifest.* Two bytes shorter per
  ID, but a parser cannot know the `enc` length without the manifest, and the format is
  not self-describing. Rejected; the IDs are checked against the manifest instead.

**D2**
- *Everything in `aad`.* Works, but leaves version and suite out of the key schedule,
  unlike OHTTP. Rejected.
- *Everything in `info`.* Works, but `info` is fixed when the context is set up, so
  server code would need the HTTP metadata before HPKE setup; mixing both keeps the two
  sources (envelope vs. HTTP message) apart. Rejected.
- *Inner content type inside the plaintext (hidden).* Hides the content type from
  intermediaries, but adds framing inside the plaintext and the type is rarely secret;
  TLS already protects it in transit. Rejected for v1.
- *Bind the host (authority) too.* Stops an envelope from being accepted by another host
  that shares the key, but gateways and load balancers often rewrite `Host`, and keys are
  per service in the manifest. Not bound in v1; replay protection (T1.3) limits reuse.
- *Normalised path (decode percent-encoding, remove dot segments).* Every language
  normalises differently; byte-exact is the only rule all bindings get right. Rejected.

**D3**
- *Client sends an ephemeral X-Wing public key; server HPKE-seals to it.* Independent of
  the request context, but adds 1216 bytes to the request, 1120 to the response and a key
  generation per request. Rejected.
- *Use the request HPKE context in both directions.* RFC 9180 contexts only seal from
  sender to recipient; using them backwards would be custom cryptography. Rejected.

**D4**
- *Chunked encryption now.* Needed for very large bodies and streaming, but it adds
  ordering, truncation and per-chunk nonce rules to the first format. Deferred.

## Consequences

- One suite in v1: X-Wing (KEM ID 0x647a) + HKDF-SHA256 (0x0001) + AES-256-GCM (0x0002).
  Minimum request envelope is 23 + 1120 + 16 = 1159 bytes.
- X-Wing is pinned to draft-connolly-cfrg-xwing-kem-06, the version libcrux implements.
  If a later draft or the RFC changes the encoding, that is a new KEM ID or a new format
  version, decided by a new ADR.
- Key IDs are 16 opaque bytes; the manifest chapter (T1.2, #8) assigns them.
- The server must keep the request HPKE context (or its exported secret) until the
  response is sealed.
- Gateways must forward the request target and `EnvelopeQ-Content-Type` unchanged, or
  rebuild them exactly, or `open` fails. This is documented in the spec.
- Requests without a body (GET, HEAD, DELETE without content) are not covered by v1; how
  they are protected is an open question for T1.3 or a later version.
- Format errors get `E1xx` codes in the spec chapter; crypto, manifest and policy codes
  are numbered in T1.2 (#8).

## Compatibility

This is the first format; nothing on the wire exists yet, so nothing breaks. The version
byte is `0x01`. Any later change to the layout, the bound fields or the labels is a new
version byte and a new ADR, not an edit to this one.
