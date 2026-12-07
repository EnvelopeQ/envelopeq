# 2. Key manifest, policy and error codes

Status: draft (manifest version 1). Decision record: `docs/adr/0002-manifest-and-policy.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.
Notation is as in 1.1.

This chapter defines:

- the signed manifest that publishes server keys;
- how a client verifies a manifest and chooses a key;
- the policy, on the client and on the server;
- the unencrypted error response;
- the crypto codes (`E2xx`) and the manifest and policy codes (`E3xx`).

Device signatures, replay protection and the clock interface are in chapter 3 (T1.3, #9).

## 2.1 Constants

| Name | Value | Meaning |
| --- | --- | --- |
| `SKEW` | 300 seconds | Allowed difference between the client clock and the signer's or the server's clock. Chapter 3 uses the same value. |
| `MAX_MANIFEST` | 65 536 bytes | Largest manifest a client accepts. |
| `SIG_LEN` | 64 + 3309 = 3373 bytes | Length of `sig_ecdsa || sig_mldsa`. |

Times are Unix seconds (UTC, leap seconds ignored), encoded as `encode(8, t)`. `now` is
the current time from the client's or the server's clock.

## 2.2 Signers and IDs

A signer is a pair of public keys:

- `signer_ecdsa`: an ECDSA P-256 public key, as an uncompressed SEC1 point
  (`0x04 || x || y`, 65 bytes);
- `signer_mldsa`: an ML-DSA-65 public key (FIPS 204, 1952 bytes).

```
signer_id = SHA-256("envelopeq signer" || encode(1, 0) || signer_ecdsa || signer_mldsa)[0..16]
key_id    = SHA-256("envelopeq key" || encode(1, 0) || suite || public_key)[0..16]
suite     = encode(2, kem_id) || encode(2, kdf_id) || encode(2, aead_id)   -- 6 bytes
```

`[0..16]` is the first 16 bytes. `public_key` is the server's KEM public key in the
encoding of its KEM (1216 bytes for X-Wing). A client is configured with one service
identifier and one or more signers. It computes each signer's `signer_id` from the keys.

## 2.3 Manifest

### 2.3.1 Layout

The manifest is served with `Content-Type: application/envelopeq-manifest`. Its URL is
part of the client configuration; version 1 defines no default path.

```
manifest  = payload || sig_ecdsa || sig_mldsa

payload   = encode(1, 0x01)                -- manifest version
         || signer_id                      -- 16 bytes
         || lp(service)                    -- 1 to 255 bytes, compared byte-exact
         || encode(8, serial)
         || encode(8, issued_at)
         || encode(8, expires_at)
         || policy
         || encode(1, key_count)           -- 1 to 16
         || key * key_count

policy    = encode(1, suite_count)         -- 1 to 16
         || suite * suite_count            -- 6 bytes each
         || encode(1, min_version)
         || encode(4, max_envelope_size)   -- bytes
         || encode(4, max_lifetime)        -- seconds

key       = key_id                         -- 16 bytes
         || suite                          -- 6 bytes
         || encode(8, not_before)
         || encode(8, not_after)
         || lp(public_key)                 -- 1 to 4096 bytes

sig_ecdsa -- 64 bytes
sig_mldsa -- 3309 bytes
```

### 2.3.2 Signatures

```
tbs       = "envelopeq manifest" || encode(1, 0) || payload
sig_ecdsa = ECDSA-P256-SHA256-Sign(signer's ECDSA key, tbs)
sig_mldsa = ML-DSA-65.Sign(signer's ML-DSA key, tbs, ctx = "envelopeq manifest")
```

- `sig_ecdsa` is `r || s`, each `encode(32, ...)`, as in FIPS 186-5 with SHA-256. A
  verifier MUST reject `r` or `s` outside `[1, n - 1]`.
- `sig_mldsa` is pure ML-DSA (FIPS 204 section 5.2) with the 18-byte context string above.
  It is not HashML-DSA.
- Both signatures are over the same `tbs`. A manifest is valid only if both verify.

### 2.3.3 Verification (client)

The client MUST check, in this order, and stop at the first failure. It MUST NOT use any
field of the payload before step 3 succeeds, except `signer_id`.

1. The body is at most `MAX_MANIFEST` bytes and at least `17 + SIG_LEN` bytes, and its
   first byte is `0x01` (E301). The check is made before the whole body is read into
   memory.
2. `signer_id` (bytes 1 to 16) equals the ID of a configured signer (E302).
3. Split the body: `sig_mldsa` is the last 3309 bytes, `sig_ecdsa` the 64 bytes before
   them, and `payload` the rest. Both signatures verify over `tbs` with that signer's
   keys (E303).
4. The payload parses exactly as in 2.3.1 (E301):
   - every count and length is within its bounds;
   - the payload has no bytes left over;
   - `expires_at > issued_at`;
   - for every key, `not_after > not_before`;
   - no two keys have the same `key_id`.

   For a suite defined in 1.2, the public key MUST have that KEM's length.
5. `service` equals the configured service identifier (E309).
6. `issued_at <= now + SKEW` and `now <= expires_at + SKEW` (E304).
7. `expires_at - issued_at` is at most the effective `max_lifetime` (2.4.2) (E306).
8. If the client has already accepted a manifest for this service (E305), the new one
   needs either:
   - a `serial` higher than the stored one; or
   - an equal `serial` and a byte-identical payload.
9. Every key's `key_id` equals the `key_id` computed from its suite and public key as in
   2.2 (E307).

After step 9 the client stores the manifest and its `serial` for the service, replacing
any older one. A key whose suite is not defined in 1.2 is not an error. The client ignores
that key when it chooses a key (2.3.4), so later suites can be added without breaking
older clients.

### 2.3.4 Key choice (client)

A key is usable when:
- its suite is in the effective suite list (2.4.2);
- the SDK's format version is at least the effective `min_version`;
- `not_before <= now + SKEW` and `now <= not_after + SKEW`.

The client seals to the usable key with the greatest `not_before`. If two keys tie, it
takes the one that comes first in the manifest. If no key is usable, sealing fails with
E308.

The client MUST verify the manifest again (2.3.3, steps 6 and 7) before every seal. A
cached manifest that has expired is not used. It SHOULD fetch a new manifest before the
cached one expires.

### 2.3.5 Server keys

The server MUST accept a request to any key that is listed in a manifest it has published
whose `expires_at + SKEW` has not passed, and to no other key. It checks the `key_id` of
its own keys as in 2.2 when it loads them, and refuses to start if one does not match.

## 2.4 Policy

### 2.4.1 Fields

| Field | Meaning |
| --- | --- |
| allowed suites | The suites that may be used (a list; order has no meaning). |
| `min_version` | The lowest envelope format version that may be used. |
| `max_envelope_size` | The largest request envelope, in bytes. |
| `max_lifetime` | The longest allowed `expires_at - issued_at` of a manifest, in seconds. |

### 2.4.2 Client: floor and effective policy

Every SDK has a built-in floor. For format version 1 the floor is:

| Field | Floor |
| --- | --- |
| allowed suites | X-Wing / HKDF-SHA256 / AES-256-GCM (`0x647a`, `0x0001`, `0x0002`) |
| `min_version` | 1 |
| `max_envelope_size` | 1 048 576 |
| `max_lifetime` | 2 592 000 (30 days) |

The floor is not configurable at run time. The effective policy combines the floor with
the policy of the verified manifest:

- allowed suites: the suites in both lists;
- `min_version`: the higher of the two;
- `max_envelope_size` and `max_lifetime`: the lower of the two.

A manifest field that is weaker than the floor is ignored, not rejected. A manifest can
make the policy stricter and never weaker.

Step 7 of 2.3.3 compares the manifest's lifetime with the lower of the floor's
`max_lifetime` and the manifest's own `max_lifetime`.

The client MUST NOT send an envelope larger than the effective `max_envelope_size`. It
fails before sealing with E102.

### 2.4.3 Server policy

The server is configured with the same four fields. Its values MUST be within the floor of
2.4.2. It SHOULD publish them in its manifest's policy, so that clients fail early and not
on the server.

- Step 2 of 1.3.5 uses the server's `max_envelope_size`.
- Step 3 of 1.3.5 rejects a version below the server's `min_version` with E104.

### 2.4.4 Server checks (1.3.5, step 6)

The server checks in this order and stops at the first failure:

1. `key_id` is one of its accepted keys (2.3.5) (E310).
2. The suite IDs in `hdr` equal that key's suite (E311).
3. That suite is in the server's allowed suites (E312).

## 2.5 Crypto failures

- **Request open (server, 1.3.5 step 7).** Any failure in `SetupBaseR` or in `Open` is
  E201. The server MUST NOT reveal, in the response, a log or the time it takes to answer,
  which of the two failed.
- **Response open (client, 1.4.4 step 3).** A failure is E202.
- **Seal (client).** A server public key that the KEM rejects is E203.
- **Randomness.** A failure of the secure random source on either side is E204. The
  operation stops; it never continues with weaker randomness.

## 2.6 Unencrypted error response

### 2.6.1 Server

A request that fails in steps 1 to 7 of 1.3.5 gets this response:

```
Content-Type: application/problem+json

{"status":<status>,"code":"<code>"}
```

- `status` is the HTTP status code of the response.
- `code` is the error code as a string, for example `"E105"`.
- The body has no other members and no whitespace. It MUST NOT contain any part of the
  request.

| Code | HTTP status |
| --- | --- |
| E101 | 415 |
| E102 | 413 |
| every other code | 400 |

Failures after step 7 are answered with a response envelope (1.4.1). Replay failures are
handled in chapter 3.

### 2.6.2 Client

The response is not authenticated; anyone on the path can produce it.

1. A response whose `Content-Type` is `application/problem+json` is an error response. The
   client fails with E313 and reports the server code with it, if:
   - the body is at most 1024 bytes;
   - the body is a JSON object;
   - its `code` matches `E[1-4][0-9][0-9]`.

   Otherwise it fails with E313 without a server code.
2. The client MUST NOT change its manifest, its key or its policy because of an error
   response. The one exception: on server code E310 it MAY fetch the manifest once, verify
   it (2.3.3), and send the request once more, sealed again. A second E310 for the same
   request is returned to the caller.
3. A response with any other content type that is not `application/envelopeq-response` is
   E108 (1.4.4).

## 2.7 Error codes

Ranges:

| Range | Area | Defined in |
| --- | --- | --- |
| `E1xx` | Envelope format | 1.5 |
| `E2xx` | Crypto | this section |
| `E3xx` | Manifest and policy | this section |
| `E4xx` | Device signatures, replay and time | chapter 3 (reserved) |

Codes are stable. A code is never reused or given a new meaning, and the same failure gets
the same code in every language. E102 is checked by both sides: by the client before it
seals (2.4.2) and by the server (1.3.5).

| Code | Where | Condition |
| --- | --- | --- |
| E201 | server | Request open failed (KEM or AEAD; one code for both). |
| E202 | client | Response open failed. |
| E203 | client | Seal failed: the server public key is not valid for its KEM. |
| E204 | both | The secure random source failed. |
| E301 | client | Manifest malformed: size, version or layout (2.3.3 steps 1 and 4). |
| E302 | client | Manifest signer is not a configured signer. |
| E303 | client | A manifest signature does not verify. |
| E304 | client | Manifest is not valid now (not yet valid, or expired). |
| E305 | client | Manifest rollback: lower `serial`, or equal `serial` with a different payload. |
| E306 | client | Manifest lifetime exceeds the effective `max_lifetime`. |
| E307 | client | A `key_id` does not match its key. |
| E308 | client | No usable key in the manifest (2.3.4). |
| E309 | client | Manifest `service` does not match the configured service. |
| E310 | server | Unknown `key_id`. |
| E311 | server | Suite IDs in `hdr` do not match the key's suite. |
| E312 | server | Suite is not allowed by the server policy. |
| E313 | client | The server sent an unencrypted error response (2.6). |
