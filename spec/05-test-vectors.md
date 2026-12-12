# 5. Test vectors

Status: draft (format version 1). Decision record: `docs/adr/0006-test-vectors.md`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.

This chapter defines the test vectors in `test-vectors/v1/`: what the files hold, how an
implementation runs them, and which codes they cover. The vectors follow chapters 1 to 3.
If a vector and the text of chapters 1 to 3 disagree, that is a bug in the spec, and it is
fixed through a spec change. An implementation does not get to choose one of the two.

## 5.1 Files

| File | Group | Covers |
| --- | --- | --- |
| `request.json` | `request` | Server open of a request envelope (1.3.5, 2.4.4) and the checks after it (3.5); client seal (1.3.4, 3.3.1). |
| `response.json` | `response` | Client open of a response (1.4.4), unencrypted (2.6.2) and encrypted (3.8) error responses, the clock offset (3.6.2); server seal (1.4.2, 1.4.3). |
| `manifest.json` | `manifest` | Manifest verification (2.3.3), key choice (2.3.4) and the effective policy (2.4.2). |
| `schema.json` | - | JSON Schema (2020-12) that every group file matches. |

- The directory name is the envelope format version. A later format version gets its own
  directory, and `v1` keeps its files.
- The vectors are written by the generator in `tools/vectorgen`
  (`cargo run -p envelopeq-vectorgen`) and MUST NOT be edited by hand.
  `cargo run -p envelopeq-vectorgen -- --check` fails if a file differs from the
  generator output.

## 5.2 Conventions

- Byte strings are lowercase hex. Text values (method, target, header values,
  descriptions) are JSON strings.
- A header value is `null` when the header is absent. That is not the same as an empty
  value.
- Every vector has an `id` that is unique in its file and a one-sentence `description`.
  The ID says the expected result: `<group>-ok-...` for a success, `<group>-eNNN-...` for
  a failure with code `ENNN`, and `response-problem-...` for an encrypted error response
  that the client reports as the server's code.
- Times are Unix seconds. A vector's clock is fixed: the server time is `server.now` in
  `request.json`, the client time is `client.now` in `response.json`, and the time is
  `now` in each manifest vector.
- Keys, signatures and random values are synthetic. They MUST NOT be used outside tests.

## 5.3 Request group

`server` describes the server for every vector of the file:

- `now`: the value of `Clock.now()` (3.6.1);
- `keys`: the server's keys for `service`, with their private keys;
- `policy`: the server's allowed suites, `min_version` and `max_envelope_size` (2.4.3);
- `devices`: what the `DeviceKeyProvider` (3.7.3) returns for each `device_id`. Some
  entries are wrong on purpose. An entry can hold another device's keys, or an ECDSA key
  that is not a valid point. A `device_id` that is not listed gets `none`;
- `replay`: the entries already in the `ReplayGuard` (3.7.2). Every vector starts from
  this state. A vector does not change the state for the next one.

`device_keys` holds the key pairs of the devices that signed the requests, including one
that the provider does not know. They are there for implementations that want to sign
again. The server side needs only `devices`.

Each vector gives:

- the request: `content_type` (the HTTP `Content-Type`), `method`, `target`,
  `envelopeq_content_type` and `body` (the envelope);
- the per-request settings `device_signatures` (`required` or `optional`, 3.4) and
  `replay_guard` (`available`, or `unavailable` for a guard that returns `unavailable`);
- `seal`: for a vector whose envelope was sealed, the inputs of the seal: `eseed` (the
  64 bytes of X-Wing encapsulation randomness), `plaintext` (`meta || body`, 3.2),
  `info` and `aad` (1.3.3). Otherwise `null`;
- `expected`, which is one of:
  - `{plaintext, body, device_id}`: the open succeeds. `plaintext` is the result of step 7
    of 1.3.5, while `body` and `device_id` (`null` for an unsigned request) are what the
    application gets after 3.5;
  - `{error, status, body}`: a failure in steps 1 to 7 of 1.3.5. The server sends the
    unencrypted error response of 2.6.1 with this status and this exact body;
  - `{error, status, problem}`: a failure of 3.5. The server sends an encrypted error
    response (3.8) with this status, and `problem` is its exact plaintext.

A server implementation passes a vector when it gives the expected result. For a
`problem` result, it decrypts its own error response with the request's context and
compares the plaintext. The response nonce is random, so the response body itself is not
compared.

A client implementation seals every vector that has a `seal` object and a positive
result. It uses the key in `server.keys`, `eseed` as the encapsulation randomness, and
`seal.plaintext` as the plaintext. The result MUST equal `body` byte for byte.

## 5.4 Response group

`request` gives the context of `request-ok` from the request group: its `enc` and the
exported `secret` (1.4.2). The client opens every response with this context.

Each vector gives:

- the response: `status`, `content_type`, `envelopeq_content_type`, `content_encoding`
  and `body`;
- `client`: `max_response_size` (1.4.4), `now` (the client time when the response
  arrives), `elapsed` (seconds since the request was sent) and `offset` (the client's
  offset for the service before this response, 3.6.2);
- `seal`: for a vector whose body was sealed, `response_nonce`, `plaintext`, `aead_key`,
  `aead_nonce` and `aad`. Otherwise `null`;
- `expected`, which is one of:
  - `{plaintext}`: the open succeeds with this plaintext;
  - `{error: "E313", server_code}`: an unencrypted error response (2.6.2), with the
    unauthenticated server code or `null`;
  - `{error, authenticated: true}` and, for E402, `offset`: an encrypted error response
    (3.8). The call fails with the server's code, marked as authenticated, and `offset`
    is the client's offset afterwards;
  - `{error}`: the client fails with this code.

A client implementation passes a vector when it gives the expected result. A server
implementation seals every vector that has a `seal` object, with `response_nonce` as the
random value. The result MUST equal `body` byte for byte.

## 5.5 Manifest group

`signers` are the signers the client is configured with, and `other_signers` are known
signers that are not configured. `format_version` is the format version of the SDK. Each
vector gives `now`, `stored` (the manifest state the client has already stored for the
service: `serial`, `issued_at` and `payload`, or `null`), the `manifest` body, and
`expected`:

- `{key_id, policy}`: verification succeeds; `key_id` is the key chosen as in 2.3.4, and
  `policy` is the effective policy (2.4.2);
- `{error}`: verification or key choice fails with this code.

## 5.6 Coverage

- Each group has positive vectors. Every code in the `Vectors` column of 4.4 has at
  least one negative vector, with two exceptions. E311 and E312 cannot occur in format
  version 1: there is one suite, and step 4 of 1.3.5 rejects every other suite with E105.
- Where the order of two checks matters, a vector fails both and expects the code of the
  first check. The IDs of these vectors contain `-before-`.
- These codes have no vector, because they depend on the environment or on the
  transport rather than on input bytes:
  - E109 decided from `Content-Length`, or while a body is streamed;
  - E203, E204 and E408;
  - the client-side E102 and E106 that are checked before sealing.

  Implementations cover them with unit or integration tests. So do TM29, TM30 and TM31
  (4.4).

## 5.7 Rules for implementations

- An implementation MUST run every vector of every group that applies to it (client,
  server or both). It MUST NOT skip a vector to pass.
- A vector is never changed to make an implementation pass. A wrong vector is fixed in
  the generator through a spec change.
- A spec change that adds or changes a behaviour adds at least one positive and one
  negative vector for it in the same PR.
