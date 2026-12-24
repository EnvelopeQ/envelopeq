// The conformance checker behind scripts/conformance: which checks the vectors ask for, and
// whether a runner's report covers all of them. Described in docs/conformance.md.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const readJson = (url) => JSON.parse(readFileSync(url, "utf8"));

/** Environment variable with the path a runner writes its report to. */
export const REPORT_ENV = "ENVELOPEQ_CONFORMANCE_REPORT";

/**
 * The languages with a runner. An entry changes only in a reviewed PR, so a runner cannot
 * narrow what it has to run:
 *   command: argument list, run from the repo root without a shell;
 *   leftOut: `{group, check, reason}`, checks that do not apply to this implementation;
 *   pending: `{issue, group, check, count}`, checks that have no code yet.
 */
export const LANGUAGES = {
  rust: {
    command: ["cargo", "test", "--locked", "-p", "envelopeq-core", "--test", "conformance"],
    leftOut: [
      { group: "request", check: "unencrypted_error", reason: "the server integrations write this response (2.6.1)" },
    ],
    pending: [
      { issue: 82, group: "response", check: "open", count: 25 }, // 2.6.2 and 3.8 on the client
    ],
  },
  // The server half. Needs `npm run build:conformance` in bindings/node, again after each change
  // to the Rust code. Not started through npm:
  // without a shell, Windows cannot run npm.cmd.
  node: {
    command: ["node", "--test", "bindings/node/test/conformance/server.mjs"],
    leftOut: [],
    pending: [
      { issue: 26, group: "request", check: "seal", count: 6 },
      { issue: 26, group: "response", check: "open", count: 39 },
      { issue: 26, group: "manifest", check: "verify", count: 38 },
    ],
  },
  // Not a binding: an independent implementation that checks the vectors (tools/gocheck).
  gocheck: {
    // -count=1: the go test cache does not see a change in test-vectors/.
    command: ["go", "-C", "tools/gocheck", "test", "-count=1", "./..."],
    leftOut: [],
    pending: [
      { issue: 19, group: "request", check: "open", count: 43 },
      { issue: 19, group: "request", check: "encrypted_error", count: 20 },
      { issue: 19, group: "request", check: "unencrypted_error", count: 17 },
      { issue: 19, group: "response", check: "open", count: 39 },
      { issue: 19, group: "manifest", check: "verify", count: 38 },
    ],
  },
};

const always = () => true;
const isPositive = (v) => v.expected.error === undefined;
const hasProblem = (v) => v.expected.problem !== undefined;

// By the shape of a vector and never by its ID, so a new vector is picked up on its own.
const CHECKS = [
  { group: "request", check: "open", applies: always },
  { group: "request", check: "seal", applies: (v) => Boolean(v.seal) && isPositive(v) },
  { group: "request", check: "encrypted_error", applies: hasProblem },
  { group: "request", check: "unencrypted_error", applies: (v) => !isPositive(v) && !hasProblem(v) },
  { group: "response", check: "open", applies: always },
  { group: "response", check: "seal", applies: (v) => Boolean(v.seal) },
  { group: "manifest", check: "verify", applies: always },
];

const rowOf = ({ group, check }) => `${group}/${check}`;
const keyOf = (c) => `${rowOf(c)} ${c.id}`;

const validate = new Ajv2020({ allErrors: true }).compile(
  readJson(new URL("conformance-report.schema.json", import.meta.url)),
);

/** Reads `test-vectors/v1`. Returns the vectors of each group. */
export function loadVectors() {
  const read = (group) => readJson(new URL(`../../test-vectors/v1/${group}.json`, import.meta.url)).vectors;
  return { request: read("request"), response: read("response"), manifest: read("manifest") };
}

/** Lists every check the vectors ask for, as `{group, check, id}`. */
export function deriveChecks(vectors) {
  return CHECKS.flatMap(({ group, check, applies }) =>
    vectors[group].filter(applies).map(({ id }) => ({ group, check, id })),
  );
}

// The checks this language has to report. Throws on a mistake in its table entry.
function requiredChecks(name, entry, vectors) {
  const rows = new Set(CHECKS.map(rowOf));
  const leftOut = new Set();
  for (const list of ["leftOut", "pending"]) {
    if (!Array.isArray(entry[list])) throw new Error(`${name}: ${list} must be a list`);
    for (const item of entry[list]) {
      if (!rows.has(rowOf(item))) throw new Error(`${name}: unknown row ${rowOf(item)}`);
    }
  }
  for (const item of entry.leftOut) {
    if (!item.reason) throw new Error(`${name}: no reason for leaving out ${rowOf(item)}`);
    leftOut.add(rowOf(item));
  }
  for (const item of entry.pending) {
    if (leftOut.has(rowOf(item))) throw new Error(`${name}: pending row ${rowOf(item)} is left out`);
    for (const field of ["issue", "count"]) {
      if (!Number.isInteger(item[field]) || item[field] < 1) {
        throw new Error(`${name}: ${field} of pending row ${rowOf(item)} must be a positive integer`);
      }
    }
  }
  const required = deriveChecks(vectors).filter((c) => !leftOut.has(rowOf(c)));
  if (required.length === 0) throw new Error(`${name}: no check left`);
  return required;
}

/**
 * Compares a parsed report with the checks the vectors ask for. Returns `status` (`PASS`,
 * `INCOMPLETE` or `FAIL`), the `problems`, the counts per row, and the pending count per issue.
 * Messages name IDs of known vectors, codes and field names only, never text from the report.
 */
export function checkReport({ name, entry, vectors, report }) {
  const required = new Map(requiredChecks(name, entry, vectors).map((c) => [keyOf(c), c]));
  const problems = [];
  const rows = new Map();
  const pending = new Map();
  const outcome = () => ({
    status: problems.length > 0 ? "FAIL" : pending.size > 0 ? "INCOMPLETE" : "PASS",
    problems,
    pending,
    rows: [...rows.values()],
  });

  if (!validate(report)) {
    // instancePath and message come from the schema, not from the values in the report.
    problems.push(...validate.errors.slice(0, 10).map((e) => `report${e.instancePath}: ${e.message}`));
    return outcome();
  }
  if (report.implementation !== name) problems.push(`report/implementation: must be ${name}`);

  for (const c of required.values()) {
    rows.set(rowOf(c), { row: rowOf(c), pass: 0, fail: 0, not_implemented: 0 });
  }
  const seen = new Set();
  const notImplemented = new Map(); // "<row> <issue>" -> {row, issue, got, listed}
  const tally = (item) => {
    const key = `${rowOf(item)} ${item.issue}`;
    if (!notImplemented.has(key)) notImplemented.set(key, { row: rowOf(item), issue: item.issue, got: 0, listed: 0 });
    return notImplemented.get(key);
  };
  report.results.forEach((r, i) => {
    const key = keyOf(r);
    if (!required.has(key)) {
      problems.push(`results[${i}]: unknown vector, or a check that does not apply to it`);
    } else if (seen.has(key)) {
      problems.push(`results[${i}]: ${key} twice`);
    } else {
      seen.add(key);
      rows.get(rowOf(r))[r.result]++;
      if (r.result === "fail") problems.push(`${key}: got ${r.got}${r.field ? `, wrong ${r.field}` : ""}`);
      if (r.result === "not_implemented") tally(r).got++;
    }
  });

  for (const row of rows.keys()) {
    const missing = [...required].filter(([key, c]) => rowOf(c) === row && !seen.has(key)).map(([, c]) => c.id);
    if (missing.length > 0) problems.push(`${row}: ${missing.length} missing: ${missing.join(" ")}`);
  }
  for (const item of entry.pending) tally(item).listed += item.count;
  for (const { row, issue, got, listed } of notImplemented.values()) {
    if (got !== listed) problems.push(`${row}: ${got} not implemented for #${issue}, the table lists ${listed}`);
    if (got > 0) pending.set(issue, (pending.get(issue) ?? 0) + got);
  }
  return outcome();
}

// Runs the command with the report path in a new directory, so an old report is never read.
function collectReport(command) {
  const dir = mkdtempSync(join(tmpdir(), "envelopeq-conformance-"));
  try {
    const path = join(dir, "report.json");
    const { status, signal, error } = spawnSync(command[0], command.slice(1), {
      cwd: ROOT,
      env: { ...process.env, [REPORT_ENV]: path },
      stdio: ["ignore", 2, 2], // the runner's own output goes to stderr
    });
    const problems = status === 0 ? [] : [`command failed (${error?.code ?? signal ?? `exit ${status}`})`];
    let text;
    try {
      text = readFileSync(path, "utf8");
    } catch {
      return { problems: [...problems, "the command wrote no report"] };
    }
    try {
      return { problems, report: JSON.parse(text) };
    } catch {
      // Not the parser's message: it quotes the text.
      return { problems: [...problems, "the report is not valid JSON"] };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Runs one language, prints the result with `print` and returns the exit code (0 or 1).
 * Throws on a mistake in the table entry, before the command runs.
 */
export function runLanguage({ name, entry, vectors, complete = false, print = console.log }) {
  requiredChecks(name, entry, vectors);
  const { problems, report } = collectReport(entry.command);
  let status = "FAIL";
  let pending = new Map();
  if (report !== undefined) {
    const outcome = checkReport({ name, entry, vectors, report });
    ({ pending } = outcome);
    for (const r of outcome.rows) {
      print(`${r.row.padEnd(26)} ${r.pass} passed, ${r.fail} failed, ${r.not_implemented} pending`);
    }
    problems.push(...outcome.problems);
    if (problems.length === 0) ({ status } = outcome);
  }
  for (const item of entry.leftOut) print(`${rowOf(item).padEnd(26)} left out: ${item.reason}`);
  for (const p of problems) print(`problem: ${p}`);

  if (status !== "INCOMPLETE") {
    print(status);
    return status === "PASS" ? 0 : 1;
  }
  const total = [...pending.values()].reduce((a, b) => a + b, 0);
  const perIssue = [...pending].sort(([a], [b]) => a - b).map(([issue, n]) => `#${issue} ${n}`);
  print(`INCOMPLETE (${total} pending: ${perIssue.join(", ")})`);
  return complete ? 1 : 0;
}
