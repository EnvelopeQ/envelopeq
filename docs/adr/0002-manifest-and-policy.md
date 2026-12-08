# 0002 - Signed key manifest, policy and error codes

Status: accepted (written by one maintainer, approved by the other in #64, which merged
into the #63 branch; merged to `main` with #63 on 2026-12-07 UTC)
Issue: #8 (T1.2). Spec: `spec/02-manifest-policy.md`. Builds on ADR 0001 and refines one
point of it: key IDs are derived (D4), not opaque.

## Context

A client seals a request to a server public key (ADR 0001). That key has to reach the
client in a way that a TLS-terminating proxy, a gateway or a compromised CDN cannot
change, because those are the parties EnvelopeQ protects against. The client also has to
know which algorithms it may use, so that an attacker cannot push it to a weaker choice.
The server must reject what its policy does not allow. Every failure needs a stable code
in every language.

Questions to answer before the core (T2.4, T2.5) is written:

- D1: how the manifest is encoded;
- D2: how it is signed;
- D3: what the client trusts;
- D4: how key IDs are assigned;
- D5: validity, rotation and rollback;
- D6: where the policy lives and what it says;
- D7: what an unencrypted error response looks like;
- D8: the error codes;
- D9: whether a manifest is bound to one service.

Constraints:
- Primitives come only from libcrux. `libcrux-ml-dsa` offers ML-DSA-65 with a FIPS 204
  context string of up to 255 bytes, and libcrux has ECDSA P-256 with SHA-256.
- The algorithm comes from signed data and the policy, never from an unauthenticated
  field (security checklist).
- The independent Go implementation (T2.8) must be able to check the format with little
  code.

## Decision

**D1 - Fixed binary layout, the signatures last.**
`manifest = payload || sig_ecdsa || sig_mldsa`. Both signatures have a fixed length, so
the verifier finds them from the end of the body without any parsing. They cover the exact
payload bytes that were received, so there is no canonical form to get wrong. The payload
uses the same encoding rules as the envelope: big-endian integers and 2-byte length
prefixes.

**D2 - Hybrid signature, both required.**
- ECDSA P-256 with SHA-256 gives a fixed 64-byte `r || s`.
- ML-DSA-65 is pure ML-DSA (not HashML-DSA) with the context string `"envelopeq manifest"`.

Both sign `"envelopeq manifest" || 0x00 || payload`. A manifest is valid only if both
signatures verify. A break of either algorithm alone does not let an attacker forge a
manifest. The same pair is used for device signatures (T1.3).

**D3 - Pinned signer set.**
The client is configured with a small set of signers. Each signer is an ECDSA P-256 public
key plus an ML-DSA-65 public key. The payload names its signer with `signer_id`, a hash of
both keys. To rotate a signer, the operator ships an app version that trusts the new
signer, then starts signing with it.

**D4 - Derived key IDs, bound to the service.**
`key_id = SHA-256("envelopeq key" || 0x00 || lp(service) || suite || public_key)[0..16]`.
The client checks every key ID in a manifest, and so does the server for its own keys.
One key cannot appear under two IDs in one service, and an ID cannot point to the wrong
key. The server accepts a key only for the service whose manifest lists it. An envelope
sealed for service A is therefore rejected by service B (E310), even when both services
are behind one gateway and share a key pair.

**D5 - Serial, expiry, per-key validity.**
- The payload carries `serial`, `issued_at` and `expires_at`. Each key carries `not_before`
  and `not_after`. Times are Unix seconds.
- The client rejects:
  - a manifest that is not valid now;
  - a manifest older than one it has already accepted (lower `serial`, or the same
    `serial` with a different payload);
  - a manifest issued earlier than the stored one by more than the skew, so that a clock
    set back cannot revive an expired manifest;
  - a manifest whose lifetime is longer than the policy allows.
- The allowed clock skew is one constant, 300 seconds. T1.3 reuses it.
- The client keeps the serial and `issued_at` across restarts. If the stored manifest's
  signer is no longer configured, the client drops the stored state, so a removed signer
  cannot block it with a very high serial.
- The client seals to the newest key that is valid now. The server accepts a key only
  while an unexpired manifest of that service lists it, and may stop earlier for a key the
  operator has revoked.
- If the client cannot get, verify or use a manifest, the call fails. The client never
  sends the body unsealed.

**D6 - SDK floor intersected with a manifest policy.**
- Every SDK has a built-in floor: the allowed suites, the minimum format version, the
  maximum envelope size and the maximum manifest lifetime.
- The manifest carries the same fields. The client applies the stricter value of each field.
  For suites, it applies the intersection of the two lists.
- A manifest can tighten the policy, never loosen it. A field that would loosen the floor
  is ignored, not rejected, so a newer SDK with a stricter floor still accepts an older
  manifest.
- The server has its own configured policy with the same fields.

**D7 - Error response as RFC 9457 problem details.**
- A failure before the request is opened gets `Content-Type: application/problem+json`,
  with the body `{"status":<n>,"code":"<Exxx>"}` and nothing else.
- The client treats this response as unauthenticated. It reports the server code but never
  acts on it, and never resends the request by itself.
- After "key ID unknown" (E310), the client may fetch the manifest again for later
  requests, at most once a minute.
- A response sealed with a fresh random nonce cannot be produced when the server's random
  source fails, so that one failure after the open is also sent this way (E204, 500).

**D8 - Error codes.**
- `E2xx` is crypto: E201 to E204.
- `E3xx` is manifest and policy: E301 to E313.
- `E4xx` stays reserved for T1.3.
- Codes are never reused or renumbered.
- A failed request open always has one code (E201), whatever step failed.

**D9 - Service binding.**
The payload carries `service`, an identifier chosen by the operator. The client rejects a
manifest whose service differs from the one it was configured with. A signer shared by two
services therefore cannot move a manifest from one to the other.

## Alternatives

**D1**
- *JSON plus a detached signature over the raw bytes (JWS-like).* Readable, but every
  binding needs a JSON parser on signed data, the X-Wing key (1216 bytes) and the ML-DSA
  signature (3309 bytes) grow by a third in base64, and field order and duplicate keys need
  their own rules. Rejected.
- *Deterministic CBOR / COSE_Sign.* Standard, but it needs a CBOR codec in the core and in
  the Go cross-check, COSE has no settled ML-DSA plus ECDSA composite yet, and canonical
  CBOR has its own edge cases. Rejected for v1.

**D2**
- *ML-DSA-65 only.* Smaller and simpler, but it rests on one young algorithm and its
  implementations. Rejected for v1. A later format can drop ECDSA through a new ADR.
- *Either signature is enough.* An attacker then only has to break the weaker one. This is
  a downgrade. Rejected.
- *HashML-DSA (pre-hash).* Only useful for very large messages; a manifest is at most
  64 KiB. Rejected.

**D3**
- *Two levels: an offline root delegates to an online signing key with an expiry.* The
  root key never has to be online, but the format then needs a delegation structure and
  its own expiry and rollback rules. Deferred. If the online signer becomes a concern, a
  new ADR adds it as a new manifest version.
- *TLS/WebPKI only, no signature.* The threat model includes parties that terminate TLS.
  Rejected.

**D4**
- *Opaque IDs chosen by the operator.* Flexible, but a typo or a reused ID makes the client
  seal to a key the server does not expect, and the client cannot detect it. Rejected.

**D5**
- *No serial, expiry only.* An attacker can replay an older unexpired manifest after a
  rotation, for example one that still lists a compromised key. Rejected.
- *Key validity from the manifest expiry only.* Rotation then needs two manifests at once
  for the overlap. Per-key `not_before` lets one manifest announce the next key ahead of
  time. Rejected.

**D6**
- *Local configuration only.* The operator then cannot retire a suite without an app
  update. Rejected.
- *Manifest policy only.* A forged or misconfigured manifest could then allow anything the
  SDK can do. Rejected; the floor is not negotiable.
- *Reject a manifest that loosens the floor.* Rejected, because a stricter floor in a newer
  SDK would break every manifest that is already published. A weaker field is ignored, so
  the weaker option is never used. That meets the security checklist's downgrade rule.
- *A 7-day floor for `max_lifetime`.* The maintainers chose 30 days: a service that wants
  the shorter window issues manifests that expire at most 7 days after `issued_at`. A
  `max_lifetime` in a manifest only checks that same manifest (spec 2.3.3 step 7). Rejected.

**D7**
- *A custom `application/envelopeq-error` media type.* RFC 9457 is a standard, and every
  framework can write it. Integrations write the exact two-member body themselves,
  because default writers add members such as `instance`. Rejected.
- *Resend the request automatically after E310, once.* An attacker on the path can answer
  a request that the server has already processed with a forged E310. A request that is
  sealed again looks new to replay protection, so it would run twice. Rejected.
- *An encrypted error response.* Before step 7 of the open, no response key exists.
  Not possible.

**D8**
- *Separate codes for a KEM failure and an AEAD failure.* They would tell an attacker which
  step failed. Rejected.

**D9**
- *No service binding.* Fine with one signer per service, but nothing in the format would
  enforce that. Rejected; the cost is one short field.
- *Bind the service in the envelope's HPKE `info` (chapter 1).* That is the strongest
  binding, but it changes the envelope format of ADR 0001. Binding the service in the key ID
  and accepting keys per service has the same effect. Not chosen.

## Consequences

- A manifest is at most 64 KiB. With one X-Wing key it is at least 4 690 bytes: the key
  takes 1 256 bytes and the two signatures take 3 373.
- The server must keep the private key for every key listed in a manifest that it has
  published and that has not expired, plus the clock skew. Its configuration names those
  manifests per service.
- A request is never sent twice by the SDK. An application that wants a retry after an
  error response makes it itself and decides whether the request is safe to repeat.
- A client accepts an old manifest for at most its lifetime, which is at most 30 days in
  the v1 floor. Shorter lifetimes limit a freeze attack and need a signer that re-signs
  more often.
- The client must store the highest `serial` it has accepted and its `issued_at`, with the
  manifest, per service, and keep them across restarts.
- The manifest URL is always configured in v1. There is no default well-known path; T3.3
  may propose one.
- Codes `E201`-`E204` and `E301`-`E313` are fixed. A binding maps each to its own error
  type with the same code.
- Threats addressed, for the threat model (T1.4): key substitution by an intermediary,
  algorithm downgrade, manifest rollback and freeze, moving a manifest between services,
  and key ID confusion.

## Compatibility

There is no published manifest or client yet, so nothing breaks. The manifest has its own
version byte (`0x01`). A change to its layout, the signature scheme or the signed prefix
needs a new manifest version and a new ADR. The envelope format (ADR 0001) is unchanged.
Chapter 1 changes in three ways:
- its forward references to T1.2 become sections of chapter 2;
- the client also checks the maximum envelope size before it seals (E102);
- `key_id` is described as derived (2.2) instead of opaque.
