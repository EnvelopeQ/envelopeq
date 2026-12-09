# 4. Threat model

Status: draft (format version 1). Decision records: `docs/adr/0004-threat-model-scope.md`,
`docs/adr/0005-close-threat-model-gaps.md`.

This chapter says what EnvelopeQ protects, from whom, and how. Every threat has a
countermeasure in chapters 1 to 3, or is listed as out of scope (4.6) or as an accepted
risk (4.7). A spec change that adds, removes or weakens a countermeasure updates this
chapter in the same PR.

## 4.1 Assets

| ID | Asset |
| --- | --- |
| A1 | Confidentiality of request bodies. |
| A2 | Confidentiality of response bodies. |
| A3 | Integrity of a request, and its binding to the method, target and content type it was sent with. |
| A4 | Integrity of a response body, its status and inner content type, and their binding to the request it answers. Other response headers are not protected (4.5). |
| A5 | Authenticity of the server keys a client seals to. |
| A6 | Strength of the algorithms in use (no downgrade). |
| A7 | Authenticity of the device that sent a request. |
| A8 | A given envelope is processed at most once (no replay). This is per envelope, not per user action (R9). |
| A9 | The EnvelopeQ fields do not identify or link a device. IP addresses, tokens and TLS sessions can (4.5). |
| A10 | Long-term confidentiality against a future quantum computer, as long as the server private key stays secret (R10). |

## 4.2 Assumptions

EnvelopeQ protects the assets only while these hold. A broken assumption is out of scope
(4.6).

- The client device and the application on it are not compromised.
- The server, its private keys and the application code that receives opened requests are
  not compromised.
- Signer private keys are kept safe by the operator.
- libcrux implements its primitives correctly, and the platform's secure random source works
  or fails visibly (E204).
- The client is configured with the right service identifier, signers and manifest URL.
- The server instances of a service and their `ReplayGuard` keep clocks within `SKEW` of
  each other (3.6.1).
- The system clocks of the device and the server are not under the attacker's control.
  Device clocks are often set over unauthenticated NTP or the mobile network; an attacker
  who controls them can extend R3 without limit.
- TLS is used. No protection of bodies, keys, device identity or replay depends on it.
  The confidentiality of headers, including bearer tokens and cookies, does (4.5).

## 4.3 Attackers

| ID | Attacker | Can |
| --- | --- | --- |
| T1 | Intermediary that terminates TLS: a proxy, gateway, CDN or corporate inspection box. | Read, change, drop, delay, reorder, copy and inject any HTTP message between client and server. |
| T2 | Passive network observer, including one that stores traffic for a future quantum computer. | Record everything T1 sees, but not change it. |
| T3 | Anyone who has the public manifest. | Seal and send their own requests to the server. |
| T4 | A registered device that turns malicious. | Send validly signed requests with its own keys. |
| T5 | Another app on the same device, without root. | Use the platform's normal app APIs. |
| T6 | Someone who reads logs, error reports or telemetry on either side. | Read anything the SDK or the integration writes there. |
| T7 | Another service that shares a signer, a gateway or a key pair. | Receive envelopes and manifests meant for another service. |

## 4.4 Threats and countermeasures

`Vectors` names the codes that have negative vectors for the threat in `test-vectors/v1/`
(chapter 5). Each group also has positive vectors. A countermeasure marked (SHOULD) is a
recommendation in the spec, not a requirement; its protection holds only where it is
implemented.

### 4.4.1 Request and response

| ID | Threat | By | Countermeasure | Spec | Vectors |
| --- | --- | --- | --- | --- | --- |
| TM01 | Read a request body. | T1, T2 | HPKE with X-Wing and AES-256-GCM. | 1.2, 1.3 | - |
| TM02 | Record now, decrypt later with a quantum computer. | T2 | X-Wing combines ML-KEM-768 and X25519; the response key is exported from the same context. | 1.2, 1.4.2 | - |
| TM03 | Change the ciphertext or `enc`. | T1 | AEAD and the KEM fail; one code. | 1.3.5 step 7 | E201 |
| TM04 | Move an envelope to another method, target or content type. | T1 | All three are in `aad`. | 1.3.3 | E201 |
| TM05 | Change the version, key ID or suite in `hdr`. | T1 | `hdr` is in `info`; the suite is checked against the manifest and the policy. | 1.3.3, 1.3.5 | E104, E105, E310 (E311, E312 cannot occur in format version 1, 5.6) |
| TM06 | Read or change a response body. | T1 | Response envelope with a key from the request context. | 1.4 | E202 |
| TM07 | Move a response to another request, or change its status or content type. | T1 | The key depends on the request's `ctx` and `enc`; `resp_aad` binds status and content type. | 1.4.2, 1.4.3 | E202 |
| TM08 | Send a request or response unencrypted. | T1 | The client fails closed; a protected route rejects a request without an envelope; the client accepts only the envelope response type. | 2.3.4, 3.4, 1.4.4 | E101, E108, E313 |
| TM09 | Crash or exhaust a parser with malformed input. | T1, T3 | Size and bounds checks before any cryptography; size limits apply before the body is read for requests, response envelopes (`max_response_size`, no content coding), manifests and unencrypted error responses. | 1.3.5, 1.4.4, 2.3.3 step 1, 2.6.2 | E102, E103, E106, E107, E109, E110, E301 |
| TM10 | Learn which open step failed. | T3 | One code for KEM and AEAD failures, with no difference in timing; the server does not say which signature failed. | 2.5, 3.5 | - |
| TM11 | Weak or repeated randomness. | - | A failed random source stops the operation with E204; `response_nonce` and `request_id` are fresh. | 1.4.2, 2.5, 3.2 | - |
| TM31 | Answer a sealed request with a plaintext 3xx: a 307 or 308 makes the client resend the envelope to another server; a 301, 302 or 303 makes many clients send a request without an envelope, with its cookies and tokens, to a target the attacker chose. | T1 | The client and the integrations never follow a redirect for a sealed request, and never treat `Location` as trusted; a 3xx without a response envelope fails. | 1.4.4 | - (integration test: E108, E313, and a valid 3xx envelope whose `Location` is not followed) |

### 4.4.2 Server keys and policy

| ID | Threat | By | Countermeasure | Spec | Vectors |
| --- | --- | --- | --- | --- | --- |
| TM12 | Replace the server key with the attacker's key. | T1 | Signed manifest; pinned signers; both signatures required. | 2.2, 2.3 | E302, E303 |
| TM13 | Serve an old manifest (rollback) or keep serving one (freeze). | T1 | `serial`, expiry, `max_lifetime`, stored `issued_at` kept across restarts. | 2.3.3 | E304, E305, E306 |
| TM14 | Move a manifest or an envelope between services. | T7 | `service` in the manifest; `key_id` includes the service; the server accepts keys per service. | 2.2, 2.3.3, 2.3.5 | E309, E310 |
| TM15 | A key ID that points to the wrong key. | T1, misconfiguration | Key IDs are derived and checked by both sides. | 2.2, 2.3.3 step 9 | E307 |
| TM16 | Downgrade to a weaker suite or version. | T1 | Algorithm only from signed data; SDK floor intersected with the manifest policy; a weaker field is ignored. | 1.2, 2.4 | E105, E308 (E311, E312: see TM05) |
| TM17 | A forged unencrypted error response that makes the client act. | T1 | The client treats it as unauthenticated: no resend, no key or policy change, E310 refetch at most once per 60 s. | 2.6.2 | E313 |

### 4.4.3 Devices, replay and time

| ID | Threat | By | Countermeasure | Spec | Vectors |
| --- | --- | --- | --- | --- | --- |
| TM18 | Send a request as another device. | T3, T4 | Hybrid device signature; keys from `DeviceKeyProvider`; the device ID is derived from the keys. | 3.3, 3.5 | E404, E405 |
| TM19 | Strip the device signature. | T1 | `kind` is inside the AEAD; signatures are required by default. | 3.2, 3.4 | E406 |
| TM20 | Move a device signature to another envelope, request or service. | T1 | `tbs` covers `hdr`, `enc`, method, target, content type, timestamp, `request_id` and the body hash. | 3.3 | E405 |
| TM21 | Replay an envelope. | T1 | Timestamp window of `SKEW`, plus a shared `ReplayGuard` of `request_id`s. | 3.5 | E402, E403 |
| TM22 | Replay to another server instance, or at the edge of the window. | T1 | One guard per service; entries kept until `timestamp + 2 * SKEW`; clocks within `SKEW`. | 3.5, 3.6.1, 3.7.2 | E403 |
| TM23 | Make a request run twice: let it run, drop the success response, then send a late copy. | T1 | The SDK never resends after `E4xx` or E313; integrations seal every send anew and turn off transparent resends. | 2.6.2, 3.6.2 | - |
| TM24 | Move the client's clock. | T1 | The offset comes only from an authenticated E402, is bounded, needs a round trip of at most 10 s and is never used for manifest checks. | 3.6.2 | E409 |
| TM25 | Identify or link a device from the traffic. | T1, T2 | `device_id` and signatures are inside the ciphertext. | 3.2 | - |
| TM26 | Link one device across services. | T7 | One device key pair per service. | 3.1 | - |
| TM27 | Steal or use the device keys from another app. | T5 | The OS app sandbox; in addition, the ECDSA key in the hardware keystore, not exportable, and the ML-DSA key encrypted with a keystore key (SHOULD). | 3.1 | - |
| TM28 | Fill the replay cache so that every client gets E407. | T3, T4 | Quotas per partition: each device and `unsigned` (SHOULD); a rate limit before the open (SHOULD); no eviction of unexpired entries. | 3.5 step 5, 3.7.2 | - |
| TM29 | An application response that looks like an authenticated E402. | Application bug | Only the 3.5 checks produce `application/envelopeq-problem+json`; integrations replace it with a 500. | 3.8 | - (integration test) |

### 4.4.4 Logs and errors

| ID | Threat | By | Countermeasure | Spec | Vectors |
| --- | --- | --- | --- | --- | --- |
| TM30 | Keys, bodies or envelopes in logs, error messages or telemetry. | T6 | Error bodies contain no part of the request. Every implementation overwrites keys, secrets and plaintexts after use, and never writes them or whole envelopes to logs, error messages, telemetry or crash reports. | 1.7, 2.6.1, 3.8 | - (review and integration test) |

## 4.5 Metadata that stays visible

EnvelopeQ protects bodies, not HTTP metadata. A T1 or T2 attacker sees all of the following:

- the method and the request target, including the query string;
- `Host` and every other header, including `EnvelopeQ-Content-Type`;
- the HTTP status and the error codes in unencrypted error responses;
- body sizes and timing;
- IP addresses.

Headers other than `EnvelopeQ-Content-Type`, in requests and responses, are neither
confidential nor protected against change. An intermediary can add or change `Set-Cookie`,
`Location`, `Cache-Control` or any other header on a valid response. It can also replace a
response with a plaintext redirect, which the client does not follow (TM31).

Applications MUST NOT put secrets in the target or the query. Bearer tokens and cookies in
headers rely on TLS for confidentiality. On a `required` service, a stolen token alone is
not enough to send a request, because the device signature is also needed. The method,
target and content type are protected against change (TM04), not against reading.

## 4.6 Out of scope

| ID | What | Why |
| --- | --- | --- |
| O1 | A compromised client device: root, jailbreak, malware with root, a debugger attached to the app. | The attacker reads the plaintext before it is sealed and uses the device keys. No SDK can prevent this. |
| O2 | A compromised server, its private keys, or the application code after the open. | The server must see the plaintext to work with it. Server-side storage of plaintext is the operator's concern. |
| O3 | A compromised signer key. | The attacker can sign manifests. Signers are rotated by an app update (ADR 0002, D3). Short manifest lifetimes limit the damage. |
| O4 | Side channels in libcrux, in the hardware or in application code. | Primitives come from libcrux; its side-channel properties are its own. The spec forbids timing differences only in the steps it defines (TM10). |
| O5 | Traffic analysis and the metadata of 4.5, including compression oracles (CRIME, BREACH). | Hiding sizes, timing or targets needs padding or a different transport (for example Oblivious HTTP). Compressing a plaintext before sealing lets its size reveal secrets mixed with attacker input; integrations MUST NOT do it by default. |
| O6 | Requests without a body (GET, HEAD) on unprotected routes. | Not covered by format version 1 (1.6, ADR 0003 D9). A protected route rejects them (3.4). |
| O7 | Denial of service at the network level, and availability in general. | EnvelopeQ adds the quotas of TM28 and fails closed. It does not keep a service up. |
| O8 | Device registration, revocation, account recovery and authorization in the application. | Application logic (ADR 0003, D3). The SDK hands over the verified `device_id` only. |
| O9 | Attacks on TLS. | No protection depends on TLS. |
| O10 | An integration that is misconfigured to bypass the SDK, for example a protected route marked unprotected. | Configuration error. Integrations name unprotected routes explicitly (3.4). |
| O11 | A malicious registered device acting within its own rights. | Authorization is the application's job (O8). EnvelopeQ only makes the device accountable (TM18) and limits its share of the replay cache (TM28). |

## 4.7 Accepted risks

| ID | Risk | Bound |
| --- | --- | --- |
| R1 | A T1 attacker can delay an E402 response and skew the client offset. | At most 10 s (3.6.2). |
| R2 | A T3 attacker can fill an `optional` service's unsigned quota, so unsigned clients get E407. | That quota only; the signed traffic keeps its own (3.7.2). |
| R3 | A T1 attacker can freeze a client on an old, still valid manifest. | The manifest lifetime, at most `max_lifetime` (30 days in the v1 floor), with an honest device clock (4.2). |
| R4 | A client without persistent storage loses its rollback state on restart. | Within the lifetime of a manifest (2.3.3). |
| R5 | The status, and the body length, tell an observer which class of `E4xx` failure occurred. E402 is longer than E401. | Codes only, no request data (3.8). |
| R6 | E404 and E405 tell a T3 attacker whether a device ID exists. | Device IDs are 128-bit hashes and cannot be guessed. |
| R7 | A device whose clock is too wrong for the manifest check cannot get an offset. | The user fixes the clock (3.6.2). |
| R8 | One public key reached through two hosts of the same service is accepted on both. | Same service, same keys; the host is not bound (ADR 0001, D2). Replay protection still applies. |
| R9 | A T1 attacker can hold a request for up to `SKEW` and still have it accepted. If the user or the application retries with a new envelope meanwhile, both run. | `SKEW` (300 s). Applications that retry use idempotency keys for operations that must not repeat. |
| R10 | No forward secrecy for server keys. Anyone who records traffic and later gets a server private key decrypts every request and response sealed to it. | The key's lifetime. Operators destroy a private key once `not_after + SKEW` and the expiry of the last manifest that lists it have passed. |
| R11 | A key the server has revoked still gets requests: a client that has not fetched a newer manifest keeps sealing to it. The server rejects them (E310), but the attacker who holds the key already has the body. | Until the client's cached manifest expires, at most `max_lifetime` (2.3.5, 2.6.2). |

## 4.8 Open gaps

None. A gap found later is listed here, with a proposed fix, until a spec change closes it;
until then it is an accepted risk.

Closed gaps:

| ID | Gap | Closed by |
| --- | --- | --- |
| G1 | The client had no maximum size for a response envelope. | `max_response_size`, E109 and E110 (1.4.4, ADR 0005 D1); TM09. |
| G2 | Nothing told integrations to turn off automatic redirects for sealed requests. | 1.4.4 (ADR 0005 D2); TM31. |
| G3 | Zeroizing secrets and never logging them were project rules, not spec requirements. | 1.7 (ADR 0005 D3); TM30. |
