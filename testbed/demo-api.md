# Demo API

The demo bank API that every testbed server implements and every demo client calls (the
Android demo-bank app in `examples/android-demo-bank/`, the Node server in
`testbed/demo-server/`). Until M3 it runs over plain HTTP without the SDK; the EnvelopeQ
middleware is added in front of the same routes later, and the routes do not change.

All data is synthetic. Bodies are JSON (`Content-Type: application/json`, a `charset`
parameter is allowed). Money is always an integer in minor units (cents), never a float.

## `GET /accounts`

`200 {"accounts":[{"id","name","balanceMinor","currency"}]}`.

Seed data: `acc-1` Checking 125000 EUR, `acc-2` Savings 500000 EUR. Balances live in memory,
per server process.

## `POST /payments`

Request: `{"fromAccountId","toIban","amountMinor","currency","reference"}`, all required, no
other field.

- `fromAccountId`: string.
- `toIban`: 15 to 34 letters or digits, the first two letters.
- `amountMinor`: a positive safe integer (1 to 2^53 - 1). A number with a non-zero fraction
  (`10.5`) is rejected. `JSON.parse` cannot tell `10.0` from `10`, so `10.0` is accepted as
  `10`.
- `currency`: 3 upper-case letters, and the currency of the account.
- `reference`: string, at most 140 characters.

`201 {"paymentId","status":"accepted"}`; the balance of `fromAccountId` goes down.

Replay: without the SDK, sending the same payment twice makes two payments with two
`paymentId`s. That is what the `replay` scenario expects before M3.

## `POST /pin/verify`

Request: `{"pin"}` (string). `200 {"verified":true|false}`. A wrong PIN, also one of another
length, is `false`, not an error. The server's PIN comes from `DEMO_PIN` (default `1234`,
synthetic) and is compared in constant time.

## Errors

`{"code","message"}` with exactly these two fields. `message` is a fixed text per code and
never echoes input.

| Status | `code` | When |
| --- | --- | --- |
| 400 | `invalid_request` | bad JSON, a missing, extra or wrongly typed field, a value outside the rules above |
| 404 | `unknown_account` | `fromAccountId` does not exist |
| 404 | `not_found` | unknown path |
| 405 | `method_not_allowed` | known path, wrong method |
| 413 | `payload_too_large` | body over 16 KiB |
| 415 | `unsupported_media_type` | a `POST` whose `Content-Type` is not `application/json`, or an unsupported charset or encoding |
| 422 | `currency_mismatch` | `currency` is not the account's currency |
| 422 | `insufficient_funds` | `amountMinor` is over the balance |
| 500 | `internal_error` | anything else |

Order of the checks: `415` and `413` come first, for any `POST` path, before `404`
`not_found`, `405` and the body rules. So `POST /accounts` with `text/plain` is `415`, and
`GET` ignores the `Content-Type`. For `POST /payments` the order is `invalid_request`,
then `unknown_account`, then `currency_mismatch`, then `insufficient_funds`.

## Not part of the API

`GET /healthz` answers `200` for the compose healthcheck.

## Logging

A server logs at most one line per request: method, path without the query, status and
duration. Never a body, a query, a header, the PIN or a payment reference.
