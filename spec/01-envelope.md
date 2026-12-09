# 1. Envelope format, request binding and response format

Status: draft (format version 1). Decision record: `docs/adr/0001-envelope-wire-format.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.

This chapter defines how a client encrypts an HTTP request body to a server key, what the
encryption binds to, and how the server encrypts the response. Key IDs, the manifest that
publishes server keys, the policy and the crypto, manifest and policy error codes are in
chapter 2 (`02-manifest-policy.md`). Device signatures, replay protection and time are in
chapter 3 (`03-device-replay-clock.md`).

## 1.1 Notation

- `||` is byte concatenation.
- `encode(n, x)` is the integer `x` as `n` bytes, big-endian (network byte order).
- `lp(x)` is `encode(2, len(x)) || x`: a byte string with a 2-byte length prefix.
- `"text"` is the ASCII bytes of the text, without a terminator.
- HPKE functions (`SetupBaseS`, `SetupBaseR`, `Seal`, `Open`, `Export`) and the KDF
  functions `Extract` and `Expand` are those of RFC 9180 for the suite in use.
  `Nenc` is the KEM's encapsulated key length; `Nk`, `Nn` and `Nt` are the AEAD key,
  nonce and tag lengths.

## 1.2 Suites

A suite is a KEM ID, a KDF ID and an AEAD ID. Format version 1 defines one suite:

| Field | Algorithm | ID | Lengths |
| --- | --- | --- | --- |
| KEM | X-Wing, draft-connolly-cfrg-xwing-kem-06 | `0x647a` | `Nenc` = 1120, public key 1216, shared secret 32 |
| KDF | HKDF-SHA256 | `0x0001` | - |
| AEAD | AES-256-GCM | `0x0002` | `Nk` = 32, `Nn` = 12, `Nt` = 16 |

HPKE runs in base mode (`0x00`). An implementation MUST reject any other suite (E105).
Which suite a key uses is fixed by the signed manifest, and the policy says which suites
are allowed (2.4). The suite IDs in an envelope are checked against both; they never
choose the algorithm.

## 1.3 Request envelope

### 1.3.1 Layout

The request body is the envelope:

```
envelope = hdr || enc || ct

hdr = encode(1, version)    -- 0x01
   || key_id                -- 16 bytes, derived from the key (2.2)
   || encode(2, kem_id)
   || encode(2, kdf_id)
   || encode(2, aead_id)    -- hdr is 23 bytes

enc  -- Nenc bytes (1120 for X-Wing)
ct   -- the rest of the body, at least Nt bytes
```

The smallest version 1 envelope that passes the checks before the open is 23 + 1120 + 16 =
1159 bytes. The plaintext always starts with the request header of 3.2, so an envelope
that also passes the checks after the open is at least 1159 + 25 bytes.

### 1.3.2 HTTP message

- `Content-Type` MUST be `application/envelopeq-request`, with no parameters.
- `EnvelopeQ-Content-Type` carries the media type of the plaintext body. It MAY be absent;
  then the content type is the empty string. Its value is used byte-exact.
- The method and request target are those of the HTTP request that carries the envelope.

### 1.3.3 Bound values

`info` binds the envelope header into the HPKE key schedule:

```
info = "envelopeq request" || encode(1, 0) || hdr
```

`aad` binds the HTTP message to the ciphertext:

```
aad = lp(method) || lp(target) || lp(content_type)
```

- `method`: the request method token exactly as sent, case-sensitive (`POST`, not `post`).
  1 to 32 bytes.
- `target`: the request target in origin-form exactly as the client sent it: the absolute
  path, then `?` and the query if the request has one. No percent-decoding, no case change,
  no removal of dot segments or duplicate slashes. 1 to 8192 bytes.
- `content_type`: the value of `EnvelopeQ-Content-Type`, byte-exact, or the empty string.
  0 to 256 bytes.

A value outside its bounds is rejected before any cryptography (E106).

A gateway or framework between the client and the code that opens the envelope MUST pass
the original method, target and `EnvelopeQ-Content-Type` unchanged, or rebuild them
exactly. A gateway that strips a path prefix MUST give the opening code the target as the
client sent it. If it does not, `open` fails.

### 1.3.4 Seal (client)

Input: the server public key `pkR` and its `key_id` and suite (from the verified manifest),
the method, target, content type and request body. The plaintext is the request header
of chapter 3 followed by the body (3.2); a signed request is sealed as in 3.3.1.

```
hdr = encode(1, 0x01) || key_id || encode(2, kem_id) || encode(2, kdf_id) || encode(2, aead_id)
enc, ctx = SetupBaseS(pkR, info)
ct = ctx.Seal(aad, plaintext)
envelope = hdr || enc || ct
```

`Seal` is called once per context. The client keeps `ctx` (or the secret exported from it,
1.4.2) and `enc` until the response arrives.

### 1.3.5 Open (server)

The server MUST check, in this order, and stop at the first failure:

1. `Content-Type` is `application/envelopeq-request` (E101).
2. The body is not larger than the maximum envelope size (E102). The check is made before
   the whole body is read into memory. The maximum is the server's `max_envelope_size`
   (2.4.3), at most 1 048 576 bytes.
3. The body is at least 23 bytes and the version byte is `0x01` (E103 if shorter than
   23 bytes, E104 if the version is different).
4. The suite IDs name a suite defined in 1.2 (E105), and the body is at least
   `23 + Nenc + Nt` bytes for that suite (E103).
5. `method`, `target` and `content_type` are within the bounds of 1.3.3 (E106).
6. `key_id` names a server key in the current manifest, and the suite IDs equal that
   key's suite and are allowed by the policy (E310, E311, E312; 2.4.4).
7. `ctx = SetupBaseR(enc, skR, info)` and `plaintext = ctx.Open(aad, ct)`. Any failure,
   in the KEM or in the AEAD, is E201 (2.5); the response does not say which step failed.

The checks of chapter 3 (3.5: request header, time, device signature, replay) run after
step 7 and before the request has any side effect.

A failure in steps 1 to 7 gets an unencrypted error response, because no response key
exists yet. Its format is defined in 2.6. It MUST NOT contain any part of the
envelope.

## 1.4 Response envelope

### 1.4.1 Scope

Every response to a request that was opened (1.3.5 step 7 succeeded) MUST be a response
envelope, including error responses from the application. Status codes that cannot carry a
body (1xx, 204, 304) MUST NOT be used for these responses. An empty result is sent as a
status that allows a body, with an empty plaintext.

### 1.4.2 Key derivation

As in RFC 9458 section 4.4. `ctx` is the HPKE context of the request and `enc` is the
request's encapsulated key:

```
L              = max(Nn, Nk)                        -- 32 for AES-256-GCM
secret         = ctx.Export("envelopeq response", L)
response_nonce = random(L)
salt           = enc || response_nonce
prk            = Extract(salt, secret)
aead_key       = Expand(prk, "key", Nk)
aead_nonce     = Expand(prk, "nonce", Nn)
```

`response_nonce` MUST come from a cryptographically secure random source and MUST be
fresh for every response.

### 1.4.3 Layout and bound values

```
resp_aad = encode(2, status) || lp(content_type)
ct       = AEAD-Seal(aead_key, aead_nonce, resp_aad, plaintext)
body     = response_nonce || ct          -- at least L + Nt = 48 bytes
```

- `status` is the HTTP status code of the response (for example 200 is `0x00c8`).
- `content_type` is the value of the response's `EnvelopeQ-Content-Type` header, byte-exact,
  or the empty string if the header is absent. 0 to 256 bytes.
- The response `Content-Type` MUST be `application/envelopeq-response`, with no parameters.

### 1.4.4 Open (client)

The client MUST check, in this order, and stop at the first failure:

1. `Content-Type` is `application/envelopeq-response`. A response with
   `Content-Type: application/problem+json` is an unencrypted error response (E313, 2.6).
   Any other content type is E108. Neither is ever treated as a successful response.
2. The response has no `Content-Encoding`, or only `identity` (E110). The client sends
   `Accept-Encoding: identity` with a sealed request and MUST NOT decode a content coding
   on a response envelope; integrations turn off the automatic decompression of their HTTP
   client for sealed requests.
3. The body is not larger than the client's `max_response_size` (E109). The count is of
   body bytes after transfer decoding (for example chunked). The check is made before the
   whole body is read: against `Content-Length` when it is present, and by stopping the
   read as soon as more than `max_response_size` bytes have arrived, whatever
   `Content-Length` says. `max_response_size` is a client setting with a default of
   16 777 216 bytes. The application MAY set another value; it MUST be a finite positive
   number of bytes, and an implementation MUST NOT offer a way to turn the check off. It
   is not part of the manifest.
4. The body is at least `L + Nt` bytes (E107), and `content_type` is within bounds (E106).
5. Derive `aead_key` and `aead_nonce` as in 1.4.2 from its own `ctx`, `enc` and the
   received `response_nonce`, then open `ct` with `resp_aad`. A failure is E202 (2.5).

The client MUST NOT follow a redirect for a request that carries an envelope. Integrations
MUST turn off the automatic redirect-following of their HTTP client for these requests. A
3xx response goes through the steps above like any other response: without a response
envelope it fails at step 1 (E108, or E313 for `application/problem+json`); with a valid
response envelope it is passed to the application with its status, and its `Location` is
not followed. `Location`, like every response header other than `EnvelopeQ-Content-Type`,
is not authenticated (4.5): integrations MUST NOT follow it at a higher layer or hand it on
as a trusted redirect target.

## 1.5 Format error codes

These codes are stable. They are returned before any cryptography, so they reveal only
what any observer of the message can already see.

| Code | Where | Condition |
| --- | --- | --- |
| E101 | server | Request `Content-Type` is not `application/envelopeq-request`. |
| E102 | both | Request envelope is larger than the maximum envelope size (the client checks before it seals, 2.4.2). |
| E103 | server | Request body is shorter than the minimum for its version and suite. |
| E104 | server | Unsupported envelope version. |
| E105 | server | Suite IDs do not name a suite defined in 1.2. |
| E106 | both | A bound value (method, target, content type) is outside its bounds. |
| E107 | client | Response body is shorter than `L + Nt`. |
| E108 | client | Response `Content-Type` is not `application/envelopeq-response`. |
| E109 | client | Response body is larger than the client's `max_response_size` (1.4.4). |
| E110 | client | Response envelope has a `Content-Encoding` other than `identity` (1.4.4). |

The crypto (`E2xx`) and the manifest and policy (`E3xx`) codes, including those for an
unknown key ID, a suite that does not match the key or the policy, and a failed open, are
in 2.7.

## 1.6 Not in format version 1

- Requests without a body (for example GET and HEAD) carry no envelope, no device signature
  and no replay protection. They are left to a later format version (ADR 0003, D9).
- Streaming (chunked) encryption.
- Binding the host (authority).
- Hiding the plaintext content type from intermediaries.

## 1.7 Secrets in memory and in logs

These rules apply to every implementation: the core, the bindings and the integrations.

1. An implementation MUST overwrite the following values as soon as it no longer needs
   them: the HPKE context `ctx` and its shared secret, the ephemeral KEM private key of the
   seal, the exported `secret`, `prk`, `aead_key` and `aead_nonce` (1.4.2), long-term
   private keys it holds in memory, and its own copies of plaintext request and response
   bodies. A plaintext that is handed to the application belongs to the application; the
   implementation overwrites the buffers it keeps for itself. Where a library holds such a
   value inside its own object, the implementation destroys or zeroizes that object as far
   as the library's API allows. Where the language does not guarantee that
   memory can be overwritten (garbage collection, immutable strings), the implementation
   keeps these values in buffers it can overwrite, such as byte arrays, and overwrites them.
2. An implementation MUST NOT write keys, the values listed in rule 1, plaintext bodies or
   whole request or response envelopes to logs, error messages, telemetry or crash reports.
   This includes panic and exception messages and the debug or string form of its types.
   An error carries its code and a short fixed description (2.6.1, 3.8); the values that
   the spec puts in an error on purpose, such as the server time in E402 (3.8) and the
   reported server code of E313 (2.6.2), are allowed, keys, secrets, plaintext and
   envelope bytes never are.
