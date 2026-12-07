# 3. Device signatures, replay protection and time

Status: draft (format version 1). Decision record: `docs/adr/0003-device-signatures-replay-clock.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.
Notation is as in 1.1. `SKEW` and the time encoding are as in 2.1.

This chapter defines:

- the request header that starts the plaintext of every request envelope;
- device keys, device IDs and the device signature;
- the server checks after the open: time, signature and replay;
- the `Clock` and `ReplayGuard` interfaces;
- the encrypted error response;
- the device, replay and time codes (`E4xx`).

## 3.1 Device keys and IDs

A device key is a pair of keys that the device creates itself:

- `device_ecdsa`: an ECDSA P-256 public key, as an uncompressed SEC1 point (65 bytes);
- `device_mldsa`: an ML-DSA-65 public key (FIPS 204, 1952 bytes).

```
device_id = SHA-256("envelopeq device" || encode(1, 0) || device_ecdsa || device_mldsa)[0..16]
```

- The private keys MUST NOT leave the device.
- The ECDSA private key SHOULD be held in a hardware keystore (Android Keystore, Apple
  Secure Enclave) and be non-exportable. The ML-DSA private key SHOULD be encrypted at
  rest with a key from such a keystore.
- Device keys MUST NOT be used for any other purpose, and MUST NOT be signer keys (2.2).

Registering a device's public keys with the server, and revoking them, is up to the
application. Version 1 defines no registration protocol.

## 3.2 Request header

The plaintext that the client seals (1.3.4) is:

```
plaintext = meta || body

meta      = encode(1, kind)            -- 0x00 unsigned, 0x01 signed
         || encode(8, timestamp)       -- client time, Unix seconds
         || request_id                 -- 16 bytes
         || device                     -- only when kind = 0x01

device    = device_id                  -- 16 bytes
         || sig_ecdsa                  -- 64 bytes
         || sig_mldsa                  -- 3309 bytes

body      -- the rest: the request body of the application, 0 or more bytes
```

- `meta` is 25 bytes for an unsigned request and 3 414 bytes for a signed one.
- `timestamp` is the client time when it seals (3.6.2). It MUST be below 2^63.
- `request_id` MUST come from a cryptographically secure random source and MUST be fresh
  for every envelope, including a retry (E204 if the source fails, 2.5).
- The `max_envelope_size` limit (2.4) applies to the whole envelope, `meta` included.

## 3.3 Device signature

```
tbs = "envelopeq device" || encode(1, 0)
   || hdr || enc                                  -- 1.3.1
   || lp(method) || lp(target) || lp(content_type)  -- 1.3.3
   || encode(8, timestamp) || request_id || device_id
   || SHA-256(body)

sig_ecdsa = ECDSA-P256-SHA256-Sign(device's ECDSA key, tbs)
sig_mldsa = ML-DSA-65.Sign(device's ML-DSA key, tbs, ctx = "envelopeq device")
```

- The encoding and range rules for `sig_ecdsa` are those of 2.3.2. A keystore that returns
  a DER signature is converted to `r || s` by the SDK.
- `sig_mldsa` is pure ML-DSA with the 16-byte context string above, not HashML-DSA.
- Both signatures are over the same `tbs`. A request is signed only if both verify.
- `enc` is known before `Seal` (1.3.4), so the client signs between `SetupBaseS` and
  `Seal`.

### 3.3.1 Seal with a signature (client)

```
hdr       = as in 1.3.4
enc, ctx  = SetupBaseS(pkR, info)
timestamp = now + offset                           -- 3.6.2
request_id = random(16)
sig_ecdsa, sig_mldsa = sign tbs as above
meta      = encode(1, 0x01) || encode(8, timestamp) || request_id
         || device_id || sig_ecdsa || sig_mldsa
ct        = ctx.Seal(aad, meta || body)
envelope  = hdr || enc || ct
```

An unsigned request uses `kind` `0x00` and leaves out `device`. If the device keys cannot
be used (keystore error, key missing, user authentication refused), sealing fails with
E408. The client MUST NOT fall back to an unsigned request by itself.

## 3.4 Server settings

Per service, the server is configured with:

- `device_signatures`: `required` (the default) or `optional`;
- a `DeviceKeyProvider` (3.7.3), needed when signed requests are accepted;
- a `ReplayGuard` (3.7.2).

An integration MAY require a signature on some routes of an `optional` service. It MUST NOT
accept unsigned requests on a route of a `required` service.

## 3.5 Server checks after the open

These checks run after step 7 of 1.3.5 and before the request has any side effect. The
server MUST make them in this order and stop at the first failure:

1. `meta` parses as in 3.2 (E401):
   - the plaintext is at least 25 bytes;
   - `kind` is `0x00` or `0x01`;
   - for `kind` `0x01` the plaintext is at least 3 414 bytes;
   - `timestamp` is below 2^63.
2. `timestamp <= now + SKEW` and `now <= timestamp + SKEW` (E402).
3. If `kind` is `0x00` and signatures are required for this request (3.4): E406.
4. If `kind` is `0x01`:
   1. The `DeviceKeyProvider` returns keys for `device_id`, and the `device_id` computed
      from them as in 3.1 equals `device_id` (E404).
   2. Both signatures verify over `tbs` with those keys (E405). `hdr`, `enc`, `method`,
      `target` and `content_type` are the values that step 7 opened with.
5. `ReplayGuard.insert(service, request_id, timestamp + SKEW)` returns `inserted`. It
   returns `present` for a replay (E403), and `unavailable` when it cannot answer (E407).

After step 5, the server gives the application the body and, for a signed request, the
verified `device_id`. It MUST NOT give the application the body or any field of `meta`
before step 5 succeeds.

A failure in these steps is answered with an encrypted error response (3.8). The server
MUST NOT tell in the response, a log or its timing which of the two signatures failed.

## 3.6 Time

### 3.6.1 Clock

`Clock.now()` returns the current time in Unix seconds (UTC, leap seconds ignored). The
core reads time only through this interface, for the checks of chapters 2 and 3.

- A server SHOULD keep its clock synchronised (for example with NTP).
- A test MAY give the core a fixed clock.

### 3.6.2 Client offset

The client keeps an `offset` in seconds, signed, starting at 0. It uses
`now + offset` only for `timestamp` in 3.2. Manifest checks (2.3.3, 2.3.4) use `now`
without the offset.

When the client opens an encrypted error response with code E402 (3.8), it sets
`offset = server_now - now`, with `now` read when the response arrives. It MAY keep the
offset in memory only, or store it.

After E402 the client MAY send the same request once more by itself. It seals it again:
a new envelope, a new `request_id` and a new `timestamp`. The server guarantees that a
request rejected in 3.5 has had no effect. For every other code, and after the one retry,
the call fails with the code.

## 3.7 Interfaces

### 3.7.1 General

The core reaches time, the replay cache and device keys only through the interfaces in
this section. Each binding exposes them in its own idiom (for example a Rust trait, a
Kotlin interface or a Go interface). These are the semantics every binding keeps.

### 3.7.2 ReplayGuard

```
insert(service, request_id, expires_at) -> inserted | present | unavailable
```

- The check and the insert are one atomic operation.
- An entry is kept at least until `expires_at` has passed by the server clock, and MAY be
  dropped after that.
- Every server instance that accepts keys of a service MUST use one shared `ReplayGuard`
  for that service. Without one, a replay sent to another instance is accepted.
- A guard that is full, or cannot reach its store, returns `unavailable`. The server then
  fails the request (E407). It never accepts a request it could not record.

### 3.7.3 DeviceKeyProvider

```
keys(service, device_id) -> (device_ecdsa, device_mldsa) | none
```

- It returns `none` for a device that is unknown or revoked.
- The server checks every key it returns: the ECDSA key is a valid P-256 point that is not
  the identity, and the ML-DSA key is 1952 bytes. A key that fails is treated as `none`
  (E404).

## 3.8 Encrypted error response

A failure in 3.5 is sent as a response envelope (1.4), sealed with the request's context:

- `EnvelopeQ-Content-Type: application/envelopeq-problem+json`;
- the status is the HTTP status from the table in 3.9, and the plaintext is
  `{"status":<status>,"code":"<code>"}`;
- for E402 the plaintext is `{"status":<status>,"code":"E402","now":<server_now>}`,
  where `server_now` is the server time as a JSON integer.

The members come in this order, with no whitespace. The plaintext MUST NOT contain any part of
the request. The application MUST NOT send a response with this inner content type.

The client opens it as any response envelope (1.4.4). If the inner content type is
`application/envelopeq-problem+json`, the client:

1. checks that the plaintext is at most 1024 bytes and is exactly one of the two forms
   above, with a code from E401 to E407 and, for E402, `now` an integer from 0 to 2^63 - 1
   (E409 if not);
2. fails with the server's code, marked as authenticated, after any retry allowed by
   3.6.2.

If the server's random source fails while it seals this response, 2.6.1 applies (E204,
unencrypted, status 500).

## 3.9 Error codes

These codes are stable (2.7).

| Code | Where | HTTP status | Condition |
| --- | --- | --- | --- |
| E401 | server | 400 | Request header (`meta`) malformed (3.5 step 1). |
| E402 | server | 400 | Request timestamp outside `SKEW` of the server clock. |
| E403 | server | 409 | Replay: the `request_id` was already accepted for this service. |
| E404 | server | 401 | Unknown or revoked device, or the provider's keys do not match `device_id`. |
| E405 | server | 401 | A device signature does not verify. |
| E406 | server | 401 | Device signature required, but the request is unsigned. |
| E407 | server | 503 | The `ReplayGuard` is unavailable. |
| E408 | client | - | Signing failed: the device keys cannot be used. |
| E409 | client | - | Encrypted error response malformed (3.8). |
