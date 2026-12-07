# 0003 - Device signatures, replay protection and time

Status: proposed (accepted when both maintainers approve the PR that adds it)
Issue: #9 (T1.3). Spec: `spec/03-device-replay-clock.md`. Builds on ADR 0001 and ADR 0002,
and changes one point of ADR 0001: the plaintext of a request envelope starts with a
short request header (D1).

## Context

Anyone who has the manifest can seal a request to the server (ADR 0001). The envelope
proves nothing about who sent it, and a copy of an envelope opens again as often as it
is sent. Three gaps are left:

- the server cannot tell which device sent a request;
- an intermediary that records an envelope can send it again, and the server runs it
  again;
- every time check depends on a clock, and mobile clocks are often wrong.

Questions to answer before the core (M2) is written:

- D1: where the device signature and the replay data travel;
- D2: which algorithms sign and what the signature covers;
- D3: how a device is identified and how the server finds its keys;
- D4: whether a signature is required;
- D5: how replays are detected;
- D6: the clock: source, skew and a wrong client clock;
- D7: how errors after the open are reported;
- D8: the error codes;
- D9: requests without a body.

Constraints:
- Primitives come only from libcrux: ECDSA P-256 with SHA-256, ML-DSA-65 with a FIPS 204
  context string, SHA-256.
- Phone keystores (Android Keystore, Apple Secure Enclave) hold ECDSA P-256 keys in
  hardware. None of them supports ML-DSA yet.
- The core is pure: time comes from `Clock` and the replay cache from `ReplayGuard`
  (core README, security checklist).
- The threat model includes intermediaries that terminate TLS (ADR 0002, D3).

## Decision

**D1 - A request header inside the encrypted plaintext.**
The plaintext of a request envelope is `meta || body`. `meta` carries:
- a kind byte (signed or not);
- the client timestamp;
- a random 16-byte `request_id`;
- for a signed request, the device ID and both signatures.

Only the server sees it. An intermediary cannot strip the signature, cannot see the device
ID and cannot link requests by device. Nothing is added to the HTTP headers, so header
size limits in proxies do not matter. The envelope layout of chapter 1 (`hdr || enc || ct`)
does not change; only what is sealed does.

**D2 - Hybrid signature, both required, over the whole request.**
- The same pair as the manifest (ADR 0002, D2): ECDSA P-256 with SHA-256 (`r || s`) and
  pure ML-DSA-65 with the context string `"envelopeq device sig"`.
- Both sign one `tbs` and both must verify.
- `tbs` covers: the envelope header and `enc`, the bound HTTP values (method, target,
  content type), the timestamp, `request_id`, the device ID and SHA-256 of the body.

Through `hdr` the signature is bound to the server key, and through the key ID to the
service. Through `enc` it is bound to this one envelope, so it cannot be moved to
another envelope or another request.

**D3 - Device ID from the keys; the application supplies the keys.**
`device_id = SHA-256("envelopeq device id" || 0x00 || device_ecdsa || device_mldsa)[0..16]`,
the same pattern as `signer_id`. The ID and the signature use different labels. The device
creates both keys itself, one pair per service, so two services cannot link a device. The ECDSA key lives in the
hardware keystore where there is one; the ML-DSA key lives in software, encrypted at rest
with a hardware-backed key where possible. How a device registers its public keys with
the server is the application's business: the server SDK asks a `DeviceKeyProvider` for
the keys of a device ID. The server recomputes the ID from the keys it gets back. A
provider that returns nothing means the device is unknown or revoked.

**D4 - Signature required by default, optional per service.**
The server setting `device_signatures` is `required` (the default) or `optional`, per
service. An integration may require signatures on a route of an `optional` service, never
the other way round. An unsigned request still has a timestamp and a `request_id`, so it
gets the same replay protection. The SDK gives the application the verified device ID, or
none; authorization stays with the application. On a protected route a request without an
envelope is rejected (E101) whatever its method; a body-less request is sealed with an
empty body. A route without protection must be named as such in the configuration.

**D5 - Replay: time window plus a cache of request IDs.**
- The server accepts a request only if its timestamp is within `SKEW` (300 s, ADR 0002)
  of its own clock.
- Within that window it remembers every `request_id` it has accepted for the service, and
  rejects one it has seen.
- A `request_id` is kept until `timestamp + 2 * SKEW` by the cache's own clock. The extra
  `SKEW` covers clock differences between server instances and the cache, which must stay
  within `SKEW`. The cache holds about fifteen minutes of requests.
- The check-and-insert is atomic, it runs after the signature check (so a bad signature
  cannot fill the cache), and it runs before the request has any side effect.
- Every server instance that accepts a service's keys MUST share one cache. When the
  cache cannot answer, the request fails (fail closed). Entries that have not expired are
  never evicted. Quotas per device and for unsigned requests keep a flood from filling
  the whole cache.
- The service is the one whose manifest lists the key that opened the envelope, never a
  value from the request.

**D6 - Clock: one interface, one skew, a correction from the server.**
- Time is Unix seconds from `Clock`, as in chapter 2. The core never reads a clock itself.
- When a timestamp is outside the window, the server's error response carries the
  server's time. That response is encrypted with the response key, so only the server
  could have written it.
- The client then keeps an offset per service, if the response came back within 10
  seconds, and uses it for request timestamps only.
- The client never resends by itself after an `E4xx` code. It cannot tell which copy of
  its envelope a response answers: an intermediary can let the original run, drop its
  response and send a late copy that gets E402 or E403. The application decides about a
  retry, with a new envelope.
- Manifest checks keep the device's own clock. The offset comes from a server whose key
  was accepted through the manifest, so it cannot be used to accept the manifest.

**D7 - Errors after the open are encrypted.**
After step 7 of the open a response key exists. So a failure from the chapter 3 checks is
sent as a response envelope with the inner content type `application/envelopeq-problem+json`
and the body `{"status":<n>,"code":"<Exxx>"}` (plus `"now"` for a time error). Unlike the
unencrypted error response of chapter 2, the client can trust this one: it comes from the
server that opened the request. A distinct media type keeps it apart from the application's
own `application/problem+json` responses, and the integration refuses to send it on the
application's behalf. The body is byte-exact, so every binding accepts the same bytes.

**D8 - Error codes `E401` to `E409`.** Server: malformed request header, timestamp out of
window, replay, unknown device, bad signature, signature required, replay cache
unavailable. Client: device signing failed, malformed encrypted error response. The HTTP
status is in clear: 400, 403, 409 or 503. 403 and not 401, because a 401 needs a
`WWW-Authenticate` challenge (RFC 9110) and makes some HTTP clients resend or fail before
the body is read. An observer learns the status class, and can tell E402 from E401 by the
longer body.

**D9 - Requests without a body stay out of format version 1.** They carry no envelope
(chapter 1, 1.6). Signing them needs a header-based design with its own replay and
response rules. Deferred to a later format version and a new ADR.

## Alternatives

**D1**
- *Signature in HTTP headers, over the envelope bytes.* No change to what is sealed, and
  the server could reject a bad signature before the KEM. But a TLS-terminating
  intermediary sees a stable device ID and can link every request of a device. The
  ML-DSA signature alone is about 4.4 KB in base64, close to header limits in some proxies.
  Also, if signatures are optional the header can be stripped. Rejected.
- *A container around the envelope (`signed_hdr || envelope || sigs`).* Same visibility
  problem as headers, and a new outer format. Rejected.
- *HPKE auth mode with a device KEM key.* X-Wing has no auth mode, and it gives no
  post-quantum signature. Rejected.

**D2**
- *ML-DSA-65 only.* Phone keystores cannot hold an ML-DSA key in hardware, so the device
  key would be software-only. The hybrid keeps a hardware-bound ECDSA key. Rejected for
  v1, as for the manifest.
- *Either signature is enough.* A downgrade. Rejected.
- *Sign the whole body instead of its hash.* Keystore signing APIs and ML-DSA would then
  stream up to 1 MiB per request. SHA-256 inside a domain-separated `tbs` is enough.
  Rejected.
- *Sign the ciphertext.* The ciphertext is in the signed data indirectly through `enc` and
  the body hash. Signing it directly needs the signature to be outside the ciphertext,
  which brings back the D1 problems. Rejected.

**D3**
- *Opaque device IDs from the application.* Same objection as ADR 0002, D4: a wrong ID could
  point to the wrong keys, and nothing would detect it. Rejected.
- *Registration in the SDK.* Registration depends on the application's own account and
  identity checks (login, SMS, KYC). Out of scope for v1; a later task may add a helper.

**D4**
- *Always required.* The first request of a new device, and clients without a keystore
  (web), could not use EnvelopeQ at all. Rejected.
- *Only per route.* Leaves the safe default to every integration. Rejected; a service-wide
  default of `required` is safer.

**D5**
- *Timestamp only.* Replays inside the window would still work. Rejected.
- *Cache keyed on the signature or on `enc`.* ECDSA signatures are malleable (ADR 0002), and
  unsigned requests have no signature. `request_id` is inside the authenticated plaintext,
  so a copy of an envelope carries the same ID. Rejected.
- *Counter per device.* Needs ordered delivery and per-device state on the server, and does
  not cover unsigned requests. Rejected.

**D6**
- *Server time in every response.* More data on every response, for a rare problem. The
  time error case is enough. Rejected.
- *Unauthenticated time hint (header or `Date`).* An intermediary could move the client's
  clock. Rejected.
- *A larger skew for requests.* Widens the replay window and the cache for every request.
  Rejected; the offset fixes wrong clocks instead.
- *Resend once by itself after E402.* Simple for apps, but an intermediary can turn it into
  a second run of a request that already succeeded (see D6). Rejected.

**D7**
- *Unencrypted problem details as in chapter 2.* The client could not trust them, and
  could not safely correct its clock or resend. Rejected.
- *`application/problem+json` inside the envelope.* Cannot be told apart from the
  application's own error bodies. Rejected.

**D8**
- *One code for an unknown device and a bad signature.* Device IDs are 128-bit hashes of
  public keys and cannot be guessed. Two codes make support easier. Two codes chosen.

## Consequences

- Every request envelope grows by 25 bytes. A signed one grows by 3 414 bytes:
  25 for the header, 16 for the device ID and 3 373 for the two signatures. Signed, the
  smallest request envelope is 1 159 + 3 414 = 4 573 bytes.
- Chapter 1 changes:
  - the sealed plaintext is `meta || body`;
  - the replay note in 1.3.5 points to chapter 3;
  - 1.6 says that requests without a body are left to a later version.
- Chapter 2 changes: the `E4xx` range is no longer reserved.
- Servers need a shared replay cache per service (for example Redis), sized for about
  fifteen minutes of requests. Without one, a replay to another instance succeeds.
- Server instances and the cache need clocks within `SKEW` of each other (NTP).
- A client with a wrong clock fails one request with an authenticated E402; later requests
  use the offset. A clock so wrong that the manifest check fails (E304) gets no offset; the
  user has to fix the clock.
- The SDK never retries after an `E4xx` code. An application that retries makes a new
  request and decides whether the operation is safe to repeat.
- HTTP clients must not resend a sealed request on their own, for example OkHttp's
  transparent retry after a connection failure. A byte-identical resend is a replay
  (E403). This is a MUST for integrations in the spec.
- An `optional` service lets anyone with the manifest put entries in its replay cache.
  Quotas and a rate limit before the open are needed against a flood (T1.4).
- The application owns device registration and revocation, through `DeviceKeyProvider`.
- Threats addressed, for the threat model (T1.4):
  - a forged device identity;
  - an envelope replayed by an intermediary;
  - a signature moved to another request or service;
  - a signature stripped from a request;
  - devices linked by an intermediary;
  - a wrong client clock.

## Compatibility

There is no published client or server yet, so nothing breaks. The envelope keeps version
`0x01`: the layout `hdr || enc || ct` and the bound values are unchanged, and chapter 1 is
still a draft. The `kind` byte in `meta` leaves room for later request header formats
without a new envelope version. Values above `0x01` are rejected today (E401).
