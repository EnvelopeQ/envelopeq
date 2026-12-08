# 3. Device signatures, replay protection and time

Status: draft (format version 1). Decision record: `docs/adr/0003-device-signatures-replay-clock.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.
Notation is as in 1.1. `SKEW` and the time encoding are as in 2.1.

This chapter defines:

- the request header that starts the plaintext of every request envelope;
- device keys, device IDs and the device signature;
- the server checks after the open: time, signature and replay;
- the `Clock`, `ReplayGuard` and `DeviceKeyProvider` interfaces;
- the encrypted error response;
- the device, replay and time codes (`E4xx`).

## 3.1 Device keys and IDs

A device key is a pair of keys that the device creates itself:

- `device_ecdsa`: an ECDSA P-256 public key, as an uncompressed SEC1 point (65 bytes);
- `device_mldsa`: an ML-DSA-65 public key (FIPS 204, 1952 bytes).

```
device_id = SHA-256("envelopeq device id" || encode(1, 0) || device_ecdsa || device_mldsa)[0..16]
```

- The private keys MUST NOT leave the device.
- The ECDSA private key SHOULD be held in a hardware keystore (Android Keystore, Apple
  Secure Enclave) and be non-exportable. The ML-DSA private key SHOULD be encrypted at
  rest with a key from such a keystore.
- A device MUST use a separate device key for each service, so that two services cannot
  link a device through its `device_id`.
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
  for every envelope (E204 if the source fails, 2.5).
- The `max_envelope_size` limit (2.4) applies to the whole envelope, `meta` included.
- A request on a protected route that has no body is still sealed, with an empty `body`.

## 3.3 Device signature

```
tbs = "envelopeq device sig" || encode(1, 0)
   || hdr || enc                                    -- 1.3.1
   || lp(method) || lp(target) || lp(content_type)  -- 1.3.3
   || encode(8, timestamp) || request_id || device_id
   || SHA-256(body)

sig_ecdsa = ECDSA-P256-SHA256-Sign(device's ECDSA key, tbs)
sig_mldsa = ML-DSA-65.Sign(device's ML-DSA key, tbs, ctx = "envelopeq device sig")
```

- The encoding and range rules for `sig_ecdsa` are those of 2.3.2. A keystore that returns
  a DER signature is converted to `r || s` by the SDK.
- `sig_mldsa` is pure ML-DSA with the 20-byte context string above, not HashML-DSA.
- Both signatures are over the same `tbs`. A request is signed only if both verify.
- `enc` is known before `Seal` (1.3.4), so the client signs between `SetupBaseS` and
  `Seal`.

### 3.3.1 Seal with a signature (client)

```
hdr        = as in 1.3.4
enc, ctx   = SetupBaseS(pkR, info)
timestamp  = now + offset                          -- 3.6.2
request_id = random(16)
sig_ecdsa, sig_mldsa = sign tbs as above
meta       = encode(1, 0x01) || encode(8, timestamp) || request_id
          || device_id || sig_ecdsa || sig_mldsa
ct         = ctx.Seal(aad, meta || body)
envelope   = hdr || enc || ct
```

An unsigned request uses `kind` `0x00` and leaves out `device`. If the device keys cannot
be used (keystore error, key missing, user authentication refused), sealing fails with
E408. The client MUST NOT fall back to an unsigned request by itself.

## 3.4 Server settings and protected routes

Per service, the server is configured with:

- `device_signatures`: `required` (the default) or `optional`;
- a `ReplayGuard` (3.7.2);
- a `DeviceKeyProvider` (3.7.3). A `required` service without one refuses to start. An
  `optional` service without one answers every signed request with E404.

The service of a request is always the service of the manifest that lists the key that
opened it (2.3.5). It is never taken from the route, the `Host` header or the request.

An integration MAY require a signature on some routes of an `optional` service. It MUST NOT
accept unsigned requests on a route of a `required` service.

A request without an envelope on a route the integration protects is rejected with E101
(1.3.5 step 1), whatever its method. A route that serves requests without an envelope
(for example a public GET) MUST be configured as unprotected by name; it gets no
encryption, no device signature and no replay protection (1.6).

## 3.5 Server checks after the open

These checks run after step 7 of 1.3.5 and before the request has any side effect. The
server MUST make them in this order and stop at the first failure:

1. `meta` parses as in 3.2 (E401):
   - the plaintext is at least 25 bytes;
   - `kind` is `0x00` or `0x01`;
   - for `kind` `0x01` the plaintext is at least 3 414 bytes;
   - `timestamp` is below 2^63.
2. The difference between `timestamp` and `now` is at most `SKEW` (E402). It is computed
   without overflow: subtract the smaller value from the larger one.
3. If `kind` is `0x00` and signatures are required for this request (3.4): E406.
4. If `kind` is `0x01`:
   1. The `DeviceKeyProvider` returns keys for the service and `device_id`, and the
      `device_id` computed from them as in 3.1 equals `device_id` (E404).
   2. Both signatures verify over `tbs` with those keys (E405). `hdr`, `enc`, `method`,
      `target` and `content_type` are the values that step 7 opened with.
5. `ReplayGuard.insert(service, partition, request_id, timestamp + 2 * SKEW)` returns
   `inserted`. `partition` is `device_id` for a signed request and `unsigned` for an
   unsigned one. It returns `present` for a replay (E403), and `unavailable` when it
   cannot answer (E407).

After step 5, the server gives the application the body and, for a signed request, the
verified `device_id`. It MUST NOT give the application the body or any field of `meta`
before step 5 succeeds.

A failure in these steps is answered with an encrypted error response (3.8). The server
MUST NOT tell in the response, a log or its timing which of the two signatures failed.

## 3.6 Time

### 3.6.1 Clock

`Clock.now()` returns the current time in Unix seconds (UTC, leap seconds ignored), below
2^63. The core reads time only through this interface, for the checks of chapters 2 and 3.

- The server instances of a service and its `ReplayGuard` store MUST keep their clocks
  within `SKEW` of each other (for example with NTP). The expiry of 3.5 step 5 adds one
  `SKEW` for this difference.
- A test MAY give the core a fixed clock.

### 3.6.2 Client offset

The client keeps an `offset` in seconds, signed, per service, starting at 0. It uses
`now + offset` only for `timestamp` in 3.2. Manifest checks (2.3.3, 2.3.4) use `now`
without the offset. A device whose clock is so wrong that the manifest fails (E304, E308)
never reaches the server and gets no offset; the application asks the user to fix the
clock.

When the client opens an encrypted error response with code E402 (3.8), it sets
`offset = server_now - now`, with `now` read when the response arrives, if both hold:

- the response arrived at most 10 seconds after the request was sent;
- the absolute value of the new offset is at most 2^32 seconds.

Otherwise it keeps the old offset. It MAY keep the offset in memory only, or store it.

The client MUST NOT send a request again by itself after any `E4xx` code. The call fails
with the code, and the application decides whether to retry with a new envelope. The
reason: the client cannot tell which copy of its envelope a response answers. An
intermediary can deliver the original, drop the server's success response, and send a
late copy that gets E402, E403 or E407. Every `E4xx` response means "this copy was not
run", never "the request was not run".

Integrations MUST seal a new envelope for every send. They MUST turn off transparent
resends of a request body by the HTTP client (for example OkHttp's retry on connection
failure); a byte-identical resend is a replay (E403).

## 3.7 Interfaces

### 3.7.1 General

The core reaches time, the replay cache and device keys only through the interfaces in
this section. Each binding exposes them in its own idiom (for example a Rust trait, a
Kotlin interface or a Go interface). These are the semantics every binding keeps.

### 3.7.2 ReplayGuard

```
insert(service, partition, request_id, expires_at) -> inserted | present | unavailable
```

- The check and the insert are one atomic operation.
- A `request_id` is unique per service, across partitions: the guard reports `present`
  if the `request_id` is in any partition of the service. `partition` is used only for
  quotas.
- An entry is kept at least until `expires_at` has passed by the guard store's own clock,
  and MAY be dropped after that. An entry that has not expired MUST NOT be dropped to make
  room.
- Every server instance that accepts keys of a service MUST use one shared `ReplayGuard`
  for that service. Without one, a replay sent to another instance is accepted.
- A guard that is full, or cannot reach its store, returns `unavailable`. The server then
  fails the request (E407). It never accepts a request it could not record.
- A guard SHOULD give each partition its own quota (each `device_id`, and `unsigned`), so that one device or a flood of unsigned requests fills only its own share.
  The server SHOULD limit the request rate before the open. Size the guard for
  `3 * SKEW` (15 minutes) of the expected peak rate.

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
- the HTTP status is the one in 3.9 for the code;
- the plaintext is `{"status":<status>,"code":"<code>"}`, or for E402
  `{"status":400,"code":"E402","now":<server_now>}`;
- `<status>` and `<server_now>` are decimal integers with no sign, no leading zeros and no
  exponent. `server_now` is the server time.

The members come in this order, with no whitespace. The plaintext MUST NOT contain any part
of the request. Only the checks of 3.5 produce this response. An integration MUST NOT send
an application response with this inner content type; it replaces such a response with a
response envelope with status 500 and an empty plaintext.

The client opens it as any response envelope (1.4.4). If the inner content type is byte-exact
`application/envelopeq-problem+json`, the client:

1. checks that the plaintext is byte-exact one of the two forms above, with a code from
   E401 to E407, `status` equal to both the HTTP status and the status in 3.9 for that
   code, and for E402 `now` below 2^63 (E409 if not);
2. applies 3.6.2 for E402;
3. fails with the server's code, marked as authenticated.

If the server's random source fails while it seals this response, 2.6.1 applies (E204,
unencrypted, status 500).

## 3.9 Error codes

These codes are stable (2.7). E401 to E407 are detected by the server, which sends them in
an encrypted error response (3.8). The client reports the same code, marked as
authenticated.

| Code | Detected by | HTTP status | Condition |
| --- | --- | --- | --- |
| E401 | server, reported by client | 400 | Request header (`meta`) malformed (3.5 step 1). |
| E402 | server, reported by client | 400 | Request timestamp more than `SKEW` from the server clock. |
| E403 | server, reported by client | 409 | Replay: the `request_id` was already accepted for this service. |
| E404 | server, reported by client | 403 | Unknown or revoked device, or the provider's keys do not match `device_id`. |
| E405 | server, reported by client | 403 | A device signature does not verify. |
| E406 | server, reported by client | 403 | Device signature required, but the request is unsigned. |
| E407 | server, reported by client | 503 | The `ReplayGuard` is unavailable. |
| E408 | client | - | Signing failed: the device keys cannot be used. |
| E409 | client | - | Encrypted error response malformed (3.8). |
