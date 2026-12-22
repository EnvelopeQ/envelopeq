// The conformance checker: which checks the vectors ask for, and that a report cannot pass by
// leaving one out. Reports and vectors here are small fixtures, except in the count test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { LANGUAGES, checkReport, deriveChecks, loadVectors, runLanguage } from "../lib/conformance.mjs";

const cli = fileURLToPath(new URL("../conformance", import.meta.url));

const vectors = {
  request: [
    { id: "request-ok", seal: {}, expected: { plaintext: "", body: "", device_id: null } },
    { id: "request-e401-short", seal: {}, expected: { error: "E401", status: 400, problem: "" } },
    { id: "request-e104-version", seal: null, expected: { error: "E104", status: 400, body: "" } },
  ],
  response: [
    { id: "response-ok", seal: {}, expected: { plaintext: "" } },
    { id: "response-e107-short", seal: null, expected: { error: "E107" } },
  ],
  manifest: [{ id: "manifest-ok", expected: { key_id: "", policy: {} } }],
};
const reason = "the integrations write this response";
const entry = (extra = {}) => ({
  command: ["true"],
  leftOut: [{ group: "request", check: "unencrypted_error", reason }],
  pending: [],
  ...extra,
});
const pass = (group, id, check) => ({ group, id, check, result: "pass" });
const report = (extra = {}) => ({
  report_version: 1,
  vectors: "v1",
  implementation: "demo",
  results: [
    pass("request", "request-ok", "open"),
    pass("request", "request-e401-short", "open"),
    pass("request", "request-e104-version", "open"),
    pass("request", "request-ok", "seal"),
    pass("request", "request-e401-short", "encrypted_error"),
    pass("response", "response-ok", "open"),
    pass("response", "response-e107-short", "open"),
    pass("response", "response-ok", "seal"),
    pass("manifest", "manifest-ok", "verify"),
  ],
  ...extra,
});
/** A report whose result number `i` is changed by `change`. */
const withResult = (i, change) => {
  const r = report();
  r.results[i] = { ...r.results[i], ...change };
  return r;
};
const check = (r, e = entry()) => checkReport({ name: "demo", entry: e, vectors, report: r });
const MANIFEST = 8; // index of the manifest result
const notImplemented = withResult(MANIFEST, { result: "not_implemented", issue: 15 });
const pending = (count, issue = 15) => entry({ pending: [{ issue, group: "manifest", check: "verify", count }] });

function assertFails(outcome, message) {
  assert.equal(outcome.status, "FAIL");
  assert.match(outcome.problems.join("\n"), message);
}

// --- derived checks -------------------------------------------------------

test("the checks follow from the shape of the vectors", () => {
  assert.deepEqual(
    deriveChecks(vectors).map((c) => `${c.group}/${c.check} ${c.id}`),
    [
      "request/open request-ok",
      "request/open request-e401-short",
      "request/open request-e104-version",
      "request/seal request-ok",
      "request/encrypted_error request-e401-short",
      "request/unencrypted_error request-e104-version",
      "response/open response-ok",
      "response/open response-e107-short",
      "response/seal response-ok",
      "manifest/verify manifest-ok",
    ],
  );
});

// A new vector changes these numbers: update them, docs/conformance.md and every runner.
test("the v1 vectors ask for the documented number of checks", () => {
  const counts = {};
  for (const { group, check: c } of deriveChecks(loadVectors())) {
    counts[`${group}/${c}`] = (counts[`${group}/${c}`] ?? 0) + 1;
  }
  assert.deepEqual(counts, {
    "request/open": 43,
    "request/seal": 6,
    "request/encrypted_error": 20,
    "request/unencrypted_error": 17,
    "response/open": 39,
    "response/seal": 23,
    "manifest/verify": 38,
  });
});

// --- report against checks ------------------------------------------------

test("a complete report passes", () => {
  assert.deepEqual(check(report()), {
    status: "PASS",
    problems: [],
    pending: new Map(),
    rows: [
      { row: "request/open", pass: 3, fail: 0, not_implemented: 0 },
      { row: "request/seal", pass: 1, fail: 0, not_implemented: 0 },
      { row: "request/encrypted_error", pass: 1, fail: 0, not_implemented: 0 },
      { row: "response/open", pass: 2, fail: 0, not_implemented: 0 },
      { row: "response/seal", pass: 1, fail: 0, not_implemented: 0 },
      { row: "manifest/verify", pass: 1, fail: 0, not_implemented: 0 },
    ],
  });
});

test("a listed pending check makes the report incomplete", () => {
  const outcome = check(notImplemented, pending(1));
  assert.equal(outcome.status, "INCOMPLETE");
  assert.deepEqual([...outcome.pending], [[15, 1]]);
});

test("a missing, duplicate or unknown check fails", () => {
  const { results } = report();
  assertFails(check(report({ results: results.slice(1) })), /request\/open: 1 missing: request-ok$/);
  assertFails(check(report({ results: [...results, results[0]] })), /results\[9\]: request\/open request-ok twice/);
  assertFails(check(report({ results: [...results, pass("request", "request-new", "open")] })), /results\[9\]: unknown/);
  // Known vectors, but the check does not apply to the vector, to its group or to the language.
  for (const [id, c] of [["request-e401-short", "seal"], ["request-ok", "verify"], ["request-e104-version", "unencrypted_error"]]) {
    assertFails(check(report({ results: [...results, pass("request", id, c)] })), /results\[9\]: unknown/);
  }
});

test("an unknown ID is not printed: it is the one place for free text", () => {
  const outcome = check(withResult(0, { id: "00112233445566778899aabbccddeeff" }));
  assert.doesNotMatch(outcome.problems.join("\n"), /00112233/);
});

test("a failed check is listed with its ID, code and field", () => {
  assertFails(check(withResult(0, { result: "fail", got: "E202" })), /^request\/open request-ok: got E202$/m);
  assertFails(
    check(withResult(3, { result: "fail", got: "ok", field: "body" })),
    /^request\/seal request-ok: got ok, wrong body$/m,
  );
});

test("pending counts must match exactly, per issue", () => {
  assertFails(check(notImplemented), /manifest\/verify: 1 not implemented for #15, the table lists 0/);
  assertFails(check(notImplemented, pending(2)), /manifest\/verify: 1 not implemented for #15, the table lists 2/);
  assertFails(check(report(), pending(1)), /manifest\/verify: 0 not implemented for #15, the table lists 1/);
  assertFails(check(notImplemented, pending(1, 16)), /1 not implemented for #15, the table lists 0/);
});

test("the report schema rejects anything that could carry data", () => {
  const bad = [
    report({ note: "x" }),
    report({ report_version: 2 }),
    report({ vectors: "v2" }),
    withResult(0, { message: "x" }),
    withResult(0, { got: "ok" }), // a pass has nothing to say
    withResult(0, { result: "fail" }),
    withResult(0, { result: "fail", got: "secret 0011" }),
    withResult(0, { result: "fail", got: "ok", field: "secret 0011" }),
    withResult(0, { result: "not_implemented" }),
    withResult(0, { result: "skipped" }),
    null,
  ];
  for (const r of bad) {
    const outcome = check(r);
    assertFails(outcome, /^report/);
    assert.doesNotMatch(outcome.problems.join("\n"), /0011/);
  }
});

test("a report of another implementation fails", () => {
  assertFails(check(report({ implementation: "other" })), /implementation/);
});

test("a table entry must name real rows, give reasons and leave something to run", () => {
  const leftOut = (group, c, why) => entry({ leftOut: [{ group, check: c, reason: why }] });
  assert.throws(() => check(report(), leftOut("request", "opne", reason)), /demo: unknown row request\/opne/);
  assert.throws(() => check(report(), leftOut("request", "open", "")), /demo: no reason for leaving out request\/open/);
  const all = deriveChecks(vectors).map(({ group, check: c }) => ({ group, check: c, reason }));
  assert.throws(() => check(report({ results: [] }), entry({ leftOut: all })), /demo: no check left/);
});

test("a pending item must name a row that is run, an issue and a count", () => {
  const item = { issue: 15, group: "manifest", check: "verify", count: 1 };
  const bad = [
    [{ check: "verfy" }, /demo: unknown row manifest\/verfy/],
    [{ check: "verfy", count: 0 }, /demo: unknown row manifest\/verfy/],
    [{ group: "request", check: "unencrypted_error" }, /demo: pending row request\/unencrypted_error is left out/],
    ...[0, -1, 1.5, "1", undefined].flatMap((n) => [
      [{ count: n }, /demo: count of pending row manifest\/verify must be a positive integer/],
      [{ issue: n }, /demo: issue of pending row manifest\/verify must be a positive integer/],
    ]),
  ];
  for (const [change, message] of bad) {
    // Without a report, as in the table test below, and before the comparison with one.
    for (const r of [null, report()]) {
      assert.throws(() => check(r, entry({ pending: [{ ...item, ...change }] })), message);
    }
  }
});

test("a table entry must have both lists", () => {
  for (const list of ["leftOut", "pending"]) {
    assert.throws(() => check(null, entry({ [list]: undefined })), new RegExp(`demo: ${list} must be a list`));
  }
});

test("every entry of the language table is valid", () => {
  for (const [name, e] of Object.entries(LANGUAGES)) {
    checkReport({ name, entry: e, vectors: loadVectors(), report: null }); // throws on a bad entry
  }
});

// --- running a language ---------------------------------------------------

/** Runs `script` as the language command and returns the exit code and the printed lines. */
function run(script, { extra = {}, ...options } = {}) {
  const lines = [];
  const command = [process.execPath, "-e", script];
  const code = runLanguage({ name: "demo", entry: entry({ command, ...extra }), vectors, print: (l) => lines.push(l), ...options });
  return { code, lines, last: lines.at(-1), text: lines.join("\n") };
}
const write = (text) => `fs.writeFileSync(process.env.ENVELOPEQ_CONFORMANCE_REPORT, ${JSON.stringify(text)});`;
const writeReport = (r) => write(JSON.stringify(r));

test("PASS and INCOMPLETE exit 0, INCOMPLETE exits 1 with --complete", () => {
  const ok = run(writeReport(report()), { complete: true });
  assert.deepEqual([ok.code, ok.last], [0, "PASS"]);
  assert.match(ok.text, /request\/unencrypted_error +left out: the integrations write this response/);

  const extra = { pending: pending(1).pending };
  for (const [complete, code] of [[false, 0], [true, 1]]) {
    const r = run(writeReport(notImplemented), { extra, complete });
    assert.deepEqual([r.code, r.last], [code, "INCOMPLETE (1 pending: #15 1)"]);
  }
});

test("a failing command exits 1, even with a good report", () => {
  const r = run(`${writeReport(report())} process.exit(3)`);
  assert.deepEqual([r.code, r.last], [1, "FAIL"]);
  assert.match(r.text, /command failed \(exit 3\)/);
});

test("a failing command still shows the failed checks of its report", () => {
  const r = run(`${writeReport(withResult(0, { result: "fail", got: "E202" }))} process.exit(1)`);
  assert.equal(r.code, 1);
  assert.match(r.text, /request\/open request-ok: got E202/);
});

test("a command that cannot start exits 1", () => {
  const r = run("", { extra: { command: ["envelopeq-no-such-command"] } });
  assert.deepEqual([r.code, r.last], [1, "FAIL"]);
  assert.match(r.text, /command failed \(ENOENT\)/);
});

test("a mistake in the table entry throws before the command runs", () => {
  const leftOut = [{ group: "request", check: "opne", reason }];
  const typo = [{ issue: 15, group: "manifest", check: "verfy", count: 1 }];
  // The command writes no report: without the early check this would return 1 and not throw.
  assert.throws(() => run("", { extra: { leftOut } }), /demo: unknown row request\/opne/);
  assert.throws(() => run("", { extra: { pending: typo } }), /demo: unknown row manifest\/verfy/);
  assert.throws(() => run("", { extra: { pending: undefined } }), /demo: pending must be a list/);
});

test("a missing or broken report exits 1 and is not printed", () => {
  const missing = run("");
  assert.deepEqual([missing.code, missing.last], [1, "FAIL"]);
  assert.match(missing.text, /wrote no report/);
  const broken = run(write("secret 0011"));
  assert.equal(broken.code, 1);
  assert.match(broken.text, /not valid JSON/);
  assert.doesNotMatch(broken.text, /0011/);
});

test("the report goes to a new directory that is removed afterwards", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "conformance-test-"));
  const saved = { TMPDIR: process.env.TMPDIR, TEMP: process.env.TEMP };
  t.after(() => {
    for (const [k, v] of Object.entries(saved)) v === undefined ? delete process.env[k] : (process.env[k] = v);
    rmSync(tmp, { recursive: true, force: true });
  });
  Object.assign(process.env, { TMPDIR: tmp, TEMP: tmp }); // POSIX and Windows names for os.tmpdir()
  const script = `const dir = path.dirname(process.env.ENVELOPEQ_CONFORMANCE_REPORT);
    if (path.dirname(dir) !== process.env.TMPDIR || fs.readdirSync(dir).length > 0) process.exit(9);
    ${writeReport(report())}`;
  assert.equal(run(script).code, 0);
  assert.deepEqual(readdirSync(tmp), []);
});

// --- command line ---------------------------------------------------------

test("an unknown language or a bad argument exits 2", () => {
  for (const args of [["cobol"], ["constructor"], [], ["--nope"], ["a", "b"]]) {
    const r = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
    assert.equal(r.status, 2, args.join(" "));
    assert.match(r.stderr, /known languages: /);
  }
});
