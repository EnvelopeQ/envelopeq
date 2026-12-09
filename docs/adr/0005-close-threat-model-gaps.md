# 0005 - Close threat-model gaps G1-G3

Status: proposed (accepted when both maintainers approve the PR that adds it)
Issue: #10 (T1.4). Spec: `spec/01-envelope.md` (1.4.4, 1.5, 1.7), `spec/04-threat-model.md`.
Builds on ADR 0004 and extends ADR 0001 (client open rules, 1.4.4) without changing its
wire format or any of its decisions.

## Context

ADR 0004 put the threat model in `spec/04-threat-model.md` and listed three open gaps,
each to be closed by a follow-up spec change. Issue #10 is done when every threat has a
countermeasure or is explicitly out of scope, so the gaps have to be closed first.

- G1: the client has no maximum size for a response envelope. A TLS-terminating
  intermediary (T1) can send a very large response that the client buffers before the
  AEAD check.
- G2: nothing tells integrations to turn off automatic redirects. A plaintext 307 or 308
  from T1 makes the HTTP client resend the envelope to another server.
- G3: zeroizing secrets and never logging them are project rules (`docs/conventions.md`),
  not spec requirements, so an independent implementation does not have to follow them.

Questions:

- D1: how the client limits the size of a response envelope;
- D2: how sealed requests treat redirects;
- D3: what the spec requires for secrets in memory and in logs.

## Decision

**D1 - A client setting `max_response_size`, default 16 MiB, with the new code E109, and
no content coding on response envelopes (E110).**
The client checks the response body against `max_response_size` before it reads the whole
body: from `Content-Length` when present, and by stopping the read once the limit is
passed. The default is 16 777 216 bytes; the application may set another finite positive
value, but the check cannot be turned off. A body that is too large is E109 (client). The
limit is local to the client and is not in the manifest: it protects the client, so the
client decides it.
A response envelope is ciphertext and gains nothing from compression, while an HTTP client
that decompresses transparently would let a small compression bomb pass the size check.
So the client asks for `identity`, never decodes a content coding on a response envelope,
and rejects one that has a content coding (E110). Both checks come after the content type
and before the minimum length.

**D2 - A sealed request never follows a redirect.**
The client and the integrations MUST turn off automatic redirect-following for requests
that carry an envelope. A 3xx response is handled like any other response by 1.4.4: without
a response envelope it fails (E108, or E313 for `application/problem+json`); with a valid
response envelope it is passed to the application, and its `Location` is not followed.

**D3 - Zeroizing and no logging become MUST in the spec (1.7).**
Every implementation MUST overwrite the HPKE context, the exported response secret, the
derived keys and nonces, private keys it holds in memory, and its own copies of plaintext
bodies once they are no longer needed. It MUST NOT put keys, secrets, plaintext bodies or
whole envelopes into logs, error messages, telemetry, crash reports or the debug or string
form of its types. Where the language cannot guarantee that memory is overwritten (garbage
collection, immutable strings), the implementation keeps these values in buffers it can
overwrite and overwrites them.

## Alternatives

**D1**
- *`max_response_size` in the manifest policy.* The server knows its largest response, but
  changing the manifest layout is a wire change, and the limit protects the client, not the
  server. Rejected.
- *Count `max_response_size` after decompression.* Closes the bomb too, but keeps a
  decoder on unauthenticated input in front of the AEAD for no benefit. Rejected.
- *Reuse E102.* E102 means the request envelope is too large; giving it a second meaning
  breaks the rule that a code is never given a new meaning. Rejected.
- *No default, the application must set it.* Integrations would ship without a limit.
  Rejected.
- *A lower default (1 MiB, like `max_envelope_size`).* Responses such as file downloads are
  often larger than requests, and a too-low default makes applications turn the limit off.
  Rejected; 16 MiB still bounds memory on a phone.

**D2**
- *Follow redirects only to the same origin.* The envelope is bound to the original target,
  so a resend to another target fails (E201) and only adds a request the attacker chose.
  Rejected.
- *Leave redirects to the application.* Most HTTP clients follow them by default, so the
  envelope would be resent before the application sees anything. Rejected.

**D3**
- *Keep the rules in `docs/conventions.md` only.* They bind this repository but not an
  independent implementation or an auditor's checklist. Rejected.
- *Require constant-time wiping or locked memory.* Not available in every target language.
  Rejected; the requirement is to overwrite, as far as the language allows.

## Consequences

- Clients and integrations get a `max_response_size` setting, and E109 and E110 in their
  error types. Integrations turn off automatic decompression for sealed requests.
- Integrations turn off redirect-following for sealed requests and test it: a plaintext
  3xx (E108, E313) and a valid 3xx envelope whose `Location` is not followed (TM31).
- Every binding and integration follows 1.7; reviews check it against chapter 4 (TM30).
- `spec/04-threat-model.md` has no open gaps; TM09, TM30 and the new TM31 point to the new
  sections.
- T1.5 (#11) adds negative vectors for E109 (a response one byte over the limit) and
  E110, and a positive vector for a response exactly at the limit. TM31 is covered by
  integration tests only, not by vectors.

## Compatibility

No wire format change. E109 and E110 are new client codes; no existing code changes meaning. The
redirect and secret-handling rules change client and integration behaviour only. Before 1.0,
no migration is needed: no binding implements response opening yet.
