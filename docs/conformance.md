# Conformance runner

`scripts/conformance <language>` runs the test vectors of `test-vectors/v1` against one
implementation. A small runner in that language does the work and writes a JSON report. One
shared checker reads the report and decides the result. What the vectors mean is defined in
[`spec/05-test-vectors.md`](../spec/05-test-vectors.md); this page describes the report.

The checker makes its own list of checks from the vector files. A runner that skips a vector
therefore fails; it cannot pass by leaving something out (5.7 of the spec).

Needs Node 24+, `npm ci --prefix scripts`, and the toolchain of the language.

`gocheck` in the language table is not a binding. It is a second implementation of the format
in Go ([`tools/gocheck`](../tools/gocheck/README.md)) that shares no code with the core and
checks the vectors themselves. The `go` name is for the Go binding.

## Checks

One check is a group, a vector ID and a check name. A report has exactly one result for each,
except for the rows in the language's `leftOut` (see "Add a language"): it has none for those.

| Group | Check | Role | Vectors | Passes when |
| --- | --- | --- | --- | --- |
| `request` | `open` | server | all (43) | the open (1.3.5) and the checks of 3.5 end with the expected code, or with `plaintext`, `body` and `device_id` |
| `request` | `seal` | client | with `seal` and a positive result (6) | the envelope equals `body` (5.3) |
| `request` | `encrypted_error` | server | with `problem` (20) | `status` and the decrypted `problem` are equal (3.8) |
| `request` | `unencrypted_error` | server | with an error and no `problem` (17) | `status` and `body` are equal (2.6.1) |
| `response` | `open` | client | all (39) | the whole `expected` object matches, with `server_code`, `authenticated` and `offset` |
| `response` | `seal` | server | with `seal` (23) | the body equals `body` (5.4) |
| `manifest` | `verify` | client | all (38) | the result is the expected code, or `key_id` and `policy` |

A runner selects vectors by these shapes, never by ID, so that a new vector is run without a
code change.

## Report

The runner writes one JSON file to the path in the environment variable
`ENVELOPEQ_CONFORMANCE_REPORT`. The schema is
[`scripts/lib/conformance-report.schema.json`](../scripts/lib/conformance-report.schema.json).

```json
{
  "report_version": 1,
  "vectors": "v1",
  "implementation": "rust",
  "results": [
    {"group": "request", "id": "request-ok", "check": "open", "result": "pass"},
    {"group": "request", "id": "request-e201-enc", "check": "open", "result": "fail", "got": "E202"},
    {"group": "request", "id": "request-ok", "check": "seal", "result": "fail", "got": "ok", "field": "body"},
    {"group": "manifest", "id": "manifest-ok", "check": "verify", "result": "not_implemented", "issue": 15}
  ]
}
```

- `implementation` is the language name given to `scripts/conformance`.
- `pass`: the check ran and everything in the "Passes when" column holds.
- `fail`: the check ran and something differs. `got` is `ok` or the error code that the
  implementation returned. `field` names the first part that differs, when `got` alone does
  not explain the failure: `plaintext`, `body`, `device_id`, `status`, `problem`,
  `server_code`, `authenticated`, `offset`, `key_id` or `policy`.
- `not_implemented`: the implementation has no code for this check yet, and `issue` is the
  GitHub issue that adds it. A check that runs and gives a wrong result is a `fail`.

The runner compares the bytes itself and reports only codes and field names. The report has no
place for a message, and the checker does not print an ID it does not know. Do not log keys,
plaintexts or envelopes from the runner either: its output is shown, on stderr.

## Result

The last line is the result:

| Last line | Meaning | Exit code |
| --- | --- | --- |
| `PASS` | every check passed | 0 |
| `INCOMPLETE (n pending: #15 38, ...)` | nothing failed, but `n` checks have no code yet | 0, or 1 with `--complete` |
| `FAIL` | see the `problem:` lines | 1 |

`INCOMPLETE` is not a pass. It exits 0 only so that `main` stays green while the
implementation is being written. A release needs `--complete`.

`FAIL` covers a failed check, a check that is missing, reported twice or unknown, a report that
does not match the schema, a command that fails or writes no report, and pending counts that
differ from the language table. An unknown language, a wrong argument, a
mistake in the language table or an I/O error is exit code 2.

## Add a language

1. Write the runner as a test in the language's own test framework. Without the environment
   variable it should write nothing and still fail on a wrong result.
2. Add an entry to `LANGUAGES` in `scripts/lib/conformance.mjs`:

   ```js
   demo: {
     command: ["demo", "test", "conformance"],
     leftOut: [{ group: "request", check: "unencrypted_error", reason: "written by the integrations" }],
     pending: [{ issue: 15, group: "manifest", check: "verify", count: 38 }],
   },
   ```

   - `command` is an argument list. It runs from the repository root without a shell. If the
     runner works on a device, the command also copies the report back.
   - `leftOut` lists checks that do not apply to the implementation, such as the server checks
     of a client-only binding. Each needs a reason, which is printed on every run. The
     runner must not report these checks.
   - `pending` lists the `not_implemented` results by issue. The counts must match exactly in
     both directions, so the PR that implements a check also lowers its count.
     Only the counts are compared, so do not swap one pending vector for another. Remove an
     item when its count reaches 0: an item needs a count of at least 1.
3. Run `scripts/conformance <language>` in the CI job of that language, through `run` in
   `impact-map.yml`. The `paths` of that job must include `test-vectors/**`. Otherwise a new
   vector skips the job, and the failure shows only in a later PR.
4. Break one expected value in a local copy of a vector, and check that the runner reports a
   `fail` with that vector's ID. The committed vectors never change.
