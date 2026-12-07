// Unit tests for testbed/canary: the canary check must find a canary in every form a
// gateway log can carry it, report only where, and never echo the log line.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const testbed = join(dirname(fileURLToPath(import.meta.url)), "..");
const check = join(testbed, "canary", "canary-check.mjs");
const CANARY = "EQ-CANARY-0123456789abcdef0123456789abcdef";
const OTHER = "EQ-CANARY-fedcba9876543210fedcba9876543210";

// run(args, stdin): exit code and combined output of canary-check.
function run(args, input = "") {
  const r = spawnSync(process.execPath, [check, ...args], { input, encoding: "utf8" });
  return { code: r.status, out: r.stdout + r.stderr };
}

function tmpFile(text) {
  const f = join(mkdtempSync(join(tmpdir(), "canary-")), "log.jsonl");
  writeFileSync(f, text);
  return f;
}

test("raw canary: exit 1, names file:line and form", () => {
  const f = tmpFile(`first line\nbody ${CANARY} here\n`);
  const r = run([CANARY, f]);
  assert.equal(r.code, 1);
  assert.ok(r.out.includes(`${f}:2 raw`), r.out);
});

for (const enc of ["base64", "base64url"]) {
  for (const offset of [0, 1, 2]) {
    test(`${enc} at offset ${offset}: exit 1`, () => {
      const bytes = Buffer.concat([Buffer.from("xyz".slice(0, offset)), Buffer.from(CANARY), Buffer.from("!?>")]);
      const r = run([CANARY], `data ${bytes.toString(enc)}\n`);
      assert.equal(r.code, 1, r.out);
      // A canary without `+/` chars encodes the same in both alphabets; the first form wins.
      assert.match(r.out, /-:1 base64/);
    });
  }
}

for (const [form, hex] of [["hex", Buffer.from(CANARY).toString("hex")], ["HEX", Buffer.from(CANARY).toString("hex").toUpperCase()]]) {
  test(`${form}-encoded canary: exit 1`, () => {
    const r = run([CANARY], `x${hex}y\n`);
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, new RegExp(`-:1 ${form}`));
  });
}

test("gateway log line with the canary in a utf8 body: exit 1", () => {
  const line = JSON.stringify({ dir: "request", method: "POST", path: "/echo", headers: {}, body: `{"msg":"${CANARY}"}`, bodyEncoding: "utf8" });
  assert.equal(run([CANARY], `${line}\n`).code, 1);
});

test("gateway log line with the canary in a base64 body: exit 1", () => {
  const body = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(CANARY)]).toString("base64");
  const line = JSON.stringify({ dir: "response", status: 200, headers: {}, body, bodyEncoding: "base64" });
  assert.equal(run([CANARY], `${line}\n`).code, 1);
});

test("base64 wrapped at MIME line length inside one JSON line: exit 1", () => {
  const b64 = Buffer.concat([Buffer.from("x".repeat(70)), Buffer.from(CANARY)]).toString("base64");
  const wrapped = b64.match(/.{1,76}/g).join("\r\n");
  assert.notEqual(run([CANARY], `${b64.slice(0, 76)}\n`).code, 1, "the canary is not on the first wrapped line alone");
  assert.equal(run([CANARY], `${JSON.stringify({ body: wrapped })}\n`).code, 1);
});

test("an internal error exits 2, never 1, and prints no log data", () => {
  // Make the line split throw, as a huge log would (RangeError: Invalid string length).
  const boom = "data:text/javascript,String.prototype.split=function(){throw new RangeError('Invalid string length')}";
  const r = spawnSync(process.execPath, ["--import", boom, check, CANARY], { input: `secret ${CANARY}\n`, encoding: "utf8" });
  assert.equal(r.status, 2, r.stderr);
  assert.ok(!(r.stdout + r.stderr).includes("secret"));
});

test("a body the gateway could not decode: exit 2 without the canary, 1 with it", () => {
  const line = (body) => JSON.stringify({ dir: "request", headers: {}, body, bodyEncoding: "base64", decodeError: "unsupported" });
  const r = run([CANARY], `clean
${line("AAAA")}
`);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /-:2 undecoded/);
  assert.equal(run([CANARY], `${line("AAAA")}
body ${CANARY}
`).code, 1, "a hit still wins");
});

test("log without the canary, or with a different canary: exit 0", () => {
  assert.equal(run([CANARY], "nothing here\n").code, 0);
  assert.equal(run([CANARY], `body ${OTHER}\n`).code, 0);
});

test("output never contains the matched log line", () => {
  const secret = "plaintext-that-must-not-leak";
  const r = run([CANARY], `${secret} ${CANARY}\n`);
  assert.equal(r.code, 1);
  assert.ok(!r.out.includes(secret));
  assert.ok(!r.out.includes(CANARY));
});

test("usage and I/O errors: exit 2", () => {
  assert.equal(run([]).code, 2, "no canary");
  assert.equal(run(["EQ-CANARY-short"]).code, 2, "bad canary format");
  assert.equal(run([CANARY.toUpperCase()]).code, 2, "upper-case hex is not the format");
  assert.equal(run([CANARY, join(tmpdir(), "does-not-exist-canary.log")]).code, 2, "missing file");
});

test("new-canary prints the format and two calls differ", () => {
  const gen = () => spawnSync(process.execPath, [join(testbed, "canary", "new-canary.mjs")], { encoding: "utf8" }).stdout.trim();
  const a = gen();
  const b = gen();
  assert.match(a, /^EQ-CANARY-[0-9a-f]{32}$/);
  assert.match(b, /^EQ-CANARY-[0-9a-f]{32}$/);
  assert.notEqual(a, b);
});

// Repo rule (testbed/README.md): gateway logs never leave the CI run.
test("ci.yml testbed job uploads no artifacts and uses no secrets", () => {
  const ci = readFileSync(join(testbed, "..", ".github", "workflows", "ci.yml"), "utf8");
  const job = ci.match(/^ {2}testbed:\n(?:(?: {4}.*)?\n)+/m);
  assert.ok(job, "ci.yml has a testbed job");
  assert.ok(!job[0].includes("upload-artifact"));
  assert.ok(!/\bsecrets\b/.test(job[0]));
  // The job inherits a workflow-level env.
  const env = ci.match(/^env:\n(?:(?: .*)?\n)*/m);
  assert.ok(!env || !/\bsecrets\b/.test(env[0]));
});
