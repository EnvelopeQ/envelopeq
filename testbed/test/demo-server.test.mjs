// Unit tests for testbed/demo-server: the demo API contract (testbed/demo-api.md) and the
// rule that the request log never carries a body, a query, the PIN or a payment reference.
// Needs `npm ci --prefix testbed/demo-server` first (Express).
import assert from "node:assert/strict";
import { after, beforeEach, test } from "node:test";
import { createApp } from "../demo-server/app.mjs";

const PIN = "4321";
const CANARY = "EQ-CANARY-0123456789abcdef0123456789abcdef";
const PAYMENT = {
  fromAccountId: "acc-1",
  toIban: "DE89370400440532013000",
  amountMinor: 1000,
  currency: "EUR",
  reference: "rent",
};

let server, base, lines;

// A fresh app (fresh balances) per test, so tests do not depend on each other's payments.
beforeEach(async () => {
  server?.close();
  lines = [];
  const app = createApp({ pin: PIN, log: (line) => lines.push(line) });
  await new Promise((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server?.close());

const json = { "content-type": "application/json" };
const post = (path, body, headers = json) =>
  fetch(base + path, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
const pay = (fields) => post("/payments", { ...PAYMENT, ...fields });

// expectError(res, status, code): the body is exactly {code, message}.
async function expectError(res, status, code) {
  assert.equal(res.status, status);
  const body = await res.json();
  assert.deepEqual(Object.keys(body).sort(), ["code", "message"]);
  assert.equal(body.code, code);
  assert.equal(typeof body.message, "string");
  return body;
}

test("GET /accounts returns the seed accounts with integer balances", async () => {
  const res = await fetch(base + "/accounts");
  assert.equal(res.status, 200);
  const { accounts } = await res.json();
  assert.deepEqual(accounts, [
    { id: "acc-1", name: "Checking", balanceMinor: 125000, currency: "EUR" },
    { id: "acc-2", name: "Savings", balanceMinor: 500000, currency: "EUR" },
  ]);
  for (const a of accounts) assert.ok(Number.isSafeInteger(a.balanceMinor));
});

test("GET /healthz returns 200", async () => {
  assert.equal((await fetch(base + "/healthz")).status, 200);
});

test("POST /payments accepts a payment and lowers the balance", async () => {
  const res = await pay({});
  assert.equal(res.status, 201);
  const body = await res.json();
  assert.equal(body.status, "accepted");
  assert.equal(typeof body.paymentId, "string");
  assert.ok(body.paymentId.length > 0);
  const { accounts } = await (await fetch(base + "/accounts")).json();
  assert.equal(accounts.find((a) => a.id === "acc-1").balanceMinor, 124000);
  assert.equal(accounts.find((a) => a.id === "acc-2").balanceMinor, 500000);
});

test("the same payment sent twice gives two payments (no replay protection without the SDK)", async () => {
  const a = await (await pay({})).json();
  const b = await (await pay({})).json();
  assert.notEqual(a.paymentId, b.paymentId);
  const { accounts } = await (await fetch(base + "/accounts")).json();
  assert.equal(accounts.find((x) => x.id === "acc-1").balanceMinor, 123000);
});

test("amountMinor 10.0 is accepted as 10 (JSON.parse cannot tell them apart)", async () => {
  const text = JSON.stringify(PAYMENT).replace('"amountMinor":1000', '"amountMinor":10.0');
  assert.match(text, /10\.0/);
  assert.equal((await post("/payments", text)).status, 201);
  const { accounts } = await (await fetch(base + "/accounts")).json();
  assert.equal(accounts.find((a) => a.id === "acc-1").balanceMinor, 124990);
});

const { reference: _r, ...withoutReference } = PAYMENT;
const invalidPayments = {
  "amountMinor with a fraction (10.5)": { ...PAYMENT, amountMinor: 10.5 },
  "amountMinor as a string": { ...PAYMENT, amountMinor: "100" },
  "amountMinor 0": { ...PAYMENT, amountMinor: 0 },
  "negative amountMinor": { ...PAYMENT, amountMinor: -5 },
  "amountMinor 2**53 (not a safe integer)": { ...PAYMENT, amountMinor: 2 ** 53 },
  "an extra field": { ...PAYMENT, note: "x" },
  "a missing field": withoutReference,
  "fromAccountId not a string": { ...PAYMENT, fromAccountId: 1 },
  "currency in lower case": { ...PAYMENT, currency: "eur" },
  "currency of 4 letters": { ...PAYMENT, currency: "EURO" },
  "toIban too short": { ...PAYMENT, toIban: "DE893704004405" },
  "toIban too long": { ...PAYMENT, toIban: "DE" + "1".repeat(33) },
  "toIban not starting with 2 letters": { ...PAYMENT, toIban: "1E89370400440532013000" },
  "toIban with a non-alphanumeric": { ...PAYMENT, toIban: "DE89-370400440532013000" },
  "reference over 140 characters": { ...PAYMENT, reference: "r".repeat(141) },
  "reference not a string": { ...PAYMENT, reference: 7 },
  "a JSON array body": [PAYMENT],
  "a JSON null body": null,
};
for (const [name, body] of Object.entries(invalidPayments)) {
  test(`POST /payments rejects ${name} with 400 invalid_request`, async () => {
    await expectError(await post("/payments", JSON.stringify(body)), 400, "invalid_request");
  });
}

test("POST /payments accepts the boundaries: 140-char reference, 15 and 34 char IBANs", async () => {
  assert.equal((await pay({ reference: "r".repeat(140) })).status, 201);
  assert.equal((await pay({ toIban: "NO9386011117947" })).status, 201);
  assert.equal((await pay({ toIban: "LC" + "5".repeat(32) })).status, 201);
});

test("POST /payments business errors", async () => {
  await expectError(await pay({ fromAccountId: "acc-9" }), 404, "unknown_account");
  await expectError(await pay({ currency: "USD" }), 422, "currency_mismatch");
  await expectError(await pay({ amountMinor: 125001 }), 422, "insufficient_funds");
  const { accounts } = await (await fetch(base + "/accounts")).json();
  assert.equal(accounts.find((a) => a.id === "acc-1").balanceMinor, 125000);
});

test("415 for a non-JSON content type", async () => {
  await expectError(await post("/payments", JSON.stringify(PAYMENT), { "content-type": "text/plain" }), 415, "unsupported_media_type");
  await expectError(await post("/pin/verify", JSON.stringify({ pin: PIN }), {}), 415, "unsupported_media_type");
});

test("a JSON content type with a charset is accepted", async () => {
  const res = await post("/payments", JSON.stringify(PAYMENT), { "content-type": "application/json; charset=utf-8" });
  assert.equal(res.status, 201);
});

test("413 for a body over 16 KiB", async () => {
  const body = JSON.stringify({ ...PAYMENT, reference: "r".repeat(17 * 1024) });
  await expectError(await post("/payments", body), 413, "payload_too_large");
});

test("404 for an unknown path, 405 for a wrong method", async () => {
  await expectError(await fetch(base + "/nope"), 404, "not_found");
  await expectError(await fetch(base + "/accounts", { method: "DELETE" }), 405, "method_not_allowed");
  await expectError(await fetch(base + "/payments"), 405, "method_not_allowed");
});

test("POST /pin/verify", async () => {
  const verify = async (body) => {
    const res = await post("/pin/verify", body);
    assert.equal(res.status, 200);
    return (await res.json()).verified;
  };
  assert.equal(await verify({ pin: PIN }), true);
  assert.equal(await verify({ pin: "4320" }), false);
  assert.equal(await verify({ pin: "43210" }), false);
  assert.equal(await verify({ pin: "" }), false);
  await expectError(await post("/pin/verify", { pin: 4321 }), 400, "invalid_request");
  await expectError(await post("/pin/verify", {}), 400, "invalid_request");
  await expectError(await post("/pin/verify", { pin: PIN, extra: 1 }), 400, "invalid_request");
});

test("error messages never echo the input", async () => {
  const cases = [
    await pay({ fromAccountId: CANARY }),
    await pay({ reference: CANARY.repeat(5) }),
    await pay({ currency: CANARY }),
    await post("/pin/verify", { pin: { CANARY } }),
    await post("/payments", `{"reference":"${CANARY}"`),
    await fetch(`${base}/${CANARY}`),
  ];
  for (const res of cases) {
    const text = await res.text();
    assert.ok(res.status >= 400);
    assert.ok(!text.includes(CANARY), `status ${res.status} echoes input`);
  }
});

test("the log has one line per request and never the PIN, the reference or the query", async () => {
  await post("/pin/verify", { pin: PIN });
  await post("/pin/verify", { pin: CANARY });
  await pay({ reference: CANARY });
  await fetch(`${base}/accounts?q=${CANARY}`);
  await fetch(`${base}/x?${CANARY}`);
  assert.equal(lines.length, 5);
  for (const line of lines) {
    assert.ok(!line.includes(CANARY), "log line carries the canary");
    assert.ok(!line.includes(PIN), "log line carries the PIN");
    assert.ok(!line.includes("?"), "log line carries a query");
  }
  assert.match(lines[2], /^POST \/payments 201 \d+ms$/);
  assert.match(lines[3], /^GET \/accounts 200 \d+ms$/);
});

// Captures console.error and process.stderr while fn runs.
async function captureStderr(fn) {
  const out = [];
  const { error } = console;
  const write = process.stderr.write;
  console.error = (...a) => out.push(a.map(String).join(" "));
  process.stderr.write = (chunk, ...rest) => {
    out.push(String(chunk));
    return typeof rest.at(-1) === "function" ? (rest.at(-1)(), true) : true;
  };
  try {
    await fn();
  } finally {
    console.error = error;
    process.stderr.write = write;
  }
  return out.join("\n");
}

test("malformed JSON with a canary: 400, and the canary is in no response, log or stderr", async () => {
  let text;
  const stderr = await captureStderr(async () => {
    const res = await post("/payments", `{"reference": "${CANARY}", broken`);
    text = await expectError(res, 400, "invalid_request");
  });
  assert.ok(!JSON.stringify(text).includes(CANARY));
  assert.ok(!lines.join("\n").includes(CANARY));
  assert.ok(!stderr.includes(CANARY));
  assert.deepEqual(lines.map((l) => l.replace(/\d+ms$/, "")), ["POST /payments 400 "]);
});

test("an unsupported charset is 415 and does not leak the body", async () => {
  const stderr = await captureStderr(async () => {
    const res = await post("/payments", `{"reference":"${CANARY}"}`, { "content-type": "application/json; charset=x-unknown" });
    await expectError(res, 415, "unsupported_media_type");
  });
  assert.ok(!stderr.includes(CANARY));
  assert.ok(!lines.join("\n").includes(CANARY));
});
