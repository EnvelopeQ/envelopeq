# gocheck

An independent implementation of the EnvelopeQ format in Go, used only to check
`test-vectors/v1`. The vectors, their generator and the Rust core all use `hpke-rs` and
libcrux, so on their own they agree only with themselves (ADR 0006, D4, and ADR 0007).

It is a test tool. It is not the Go binding, nothing imports it, and it is never published.

## Independence

- It is written from `spec/`, RFC 9180, RFC 9458 and the X-Wing draft, not from the code in
  `core/` or `tools/vectorgen`, and it does not call them.
- It uses only the Go standard library. The rule that primitives come from libcrux does not
  apply here: a check on libcrux cannot use libcrux.
- If Go and a vector disagree, do not change the Go code just to match. Check it against the
  spec first. If the spec supports Go or is unclear, that is a question for a spec change.

`crypto/hpke` cannot take the encapsulation randomness as an input, so `hpke_test.go` has the
sender side of HPKE. Every envelope it seals is also opened with `crypto/hpke`.

## Run

Needs Go 1.27 or later, and Node 24+ for the first command.

```sh
npm ci --prefix scripts && scripts/conformance gocheck # with the report (docs/conformance.md)
go -C tools/gocheck test -count=1 ./...                # only the Go tests
```

Always use `-count=1`. The go command does not track files outside the module for its test
cache, so after a change in `test-vectors/` a plain `go test` can report an old pass.

## Status

The seals are done: every sealed request and response is equal byte for byte. The open, the
error responses and the manifest are pending (#19).
