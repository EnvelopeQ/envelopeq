// EnvelopeServer.open and Opened, with the envelopes of request.json. A failure names the case,
// never a value.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { EnvelopeServer, Opened } from "@envelopeq/node";
import { bytes, CANARY, key, options, vectors } from "./support.mjs";

const { now, devices } = vectors.server;
const vector = (id) => vectors.vectors.find((v) => v.id === id);
const signed = vector("request-ok");
const unsigned = vector("request-ok-raw-target");
const deviceId = Buffer.from(signed.expected.device_id, "hex");

const request = (v = signed, changes = {}) => ({
  method: v.method,
  target: v.target,
  contentType: v.content_type,
  envelopeqContentType: v.envelopeq_content_type ?? undefined,
  body: bytes(v.body),
  ...changes,
});

const findDevice = (id) => {
  const device = devices.find((d) => d.device_id === Buffer.from(id).toString("hex"));
  return device && { ecdsa: bytes(device.ecdsa_public_key), mldsa: bytes(device.mldsa_public_key) };
};
/** A server that accepts `signed`. */
const accepting = (changes = {}) =>
  new EnvelopeServer(
    options({ deviceKeys: async (_, id) => findDevice(id), clock: () => now, ...changes }),
  );

/** The error code, or "opened". The response must not contain the canary. */
async function outcome(server, r = request()) {
  const result = await server.open(r);
  if (result.opened) {
    assert.ok(!("refused" in result));
    result.opened.dispose();
    return "opened";
  }
  assert.ok(!("opened" in result));
  const { code, response } = result.refused;
  assert.ok(!Buffer.from(response.body).includes(CANARY), "the response contains the canary");
  return code;
}

const fails = () => {
  throw new Error(CANARY);
};
/** For the callbacks that never answer. The others of the same server have to answer in it. */
const TIMEOUT = 2000;
/** Runs `check(name, callback)` for all callbacks at the same time. */
const each = (callbacks, check) =>
  Promise.all(Object.entries(callbacks).map(([name, callback]) => check(name, callback)));
/** Callbacks that do not give an answer of the declared type. */
const failures = {
  throws: fails,
  "throws no error": () => {
    throw CANARY;
  },
  rejects: async () => fails(),
  "never answers": () => new Promise(() => {}),
  "gives nothing": () => undefined,
  "gives null": () => null,
  "gives a string": async () => CANARY,
  "gives an object": () => ({ [CANARY]: CANARY }),
  // biome-ignore lint/suspicious/noThenProperty: a broken thenable is the case.
  "gives a broken thenable": () => Object.defineProperty({}, "then", { get: fails }),
};
const returning = (values) =>
  Object.fromEntries(Object.entries(values).map(([name, value]) => [name, () => value]));

test("a signed request is opened and its response sealed", async () => {
  const { opened } = await accepting().open(request());
  assert.ok(opened instanceof Opened);
  assert.deepEqual(Buffer.from(opened.deviceId), deviceId);
  const { body } = opened;
  assert.ok(Buffer.isBuffer(body));
  assert.ok(body.equals(Buffer.from(signed.expected.body, "hex")));
  assert.ok(opened.body === body, "the plaintext is copied more than once");

  const plaintext = Buffer.from('{"ok":true}');
  const response = opened.seal(201, "application/json", plaintext);
  assert.equal(response.status, 201);
  assert.equal(response.contentType, "application/envelopeq-response");
  assert.equal(response.envelopeqContentType, "application/json");
  assert.ok(response.body.length > plaintext.length);
  assert.ok(!Buffer.from(response.body).includes(plaintext));
});

test("an unsigned request is opened only by an optional service and route", async () => {
  const server = accepting({ deviceSignatures: "optional", deviceKeys: undefined });
  const { opened } = await server.open(request(unsigned));
  assert.equal(opened.deviceId, undefined);
  assert.ok(opened.body.equals(Buffer.from(unsigned.expected.body, "hex")));
  const optional = request(unsigned, { requireSignature: false });
  assert.equal(await outcome(server, optional), "opened");
  assert.equal(await outcome(server, request(unsigned, { requireSignature: true })), "E406");
  assert.equal(await outcome(accepting(), optional), "E406", "the route weakened the service");
});

test("a refusal has the response of the spec", async () => {
  const early = await accepting().open(request(vector("request-e201-target")));
  assert.equal(early.refused.code, "E201");
  assert.equal(early.refused.response.status, 400);
  assert.equal(early.refused.response.contentType, "application/problem+json");

  const late = await accepting({ replayGuard: { insert: () => "present" } }).open(request());
  assert.equal(late.refused.code, "E403");
  assert.equal(late.refused.response.status, 409);
  assert.equal(late.refused.response.contentType, "application/envelopeq-response");
});

test("the content type and the size are checked in the order of the spec", async () => {
  const server = accepting({ policy: { maxEnvelopeSize: 8192 } });
  const body = new Uint8Array(8193);
  assert.equal(await outcome(server, request(signed, { body, contentType: undefined })), "E101");
  assert.equal(await outcome(server, request(signed, { body })), "E102");
  assert.equal(await outcome(server, request(signed, { body: body.subarray(1) })), "E104");
});

test("a replay guard that fails gives E407", async () => {
  const late = { "answers too late": () => sleep(1.5 * TIMEOUT, "inserted") };
  await each({ ...failures, ...late }, async (name, insert) => {
    const server = accepting({ replayGuard: { insert }, callbackTimeoutMs: TIMEOUT });
    assert.equal(await outcome(server), "E407", name);
  });
  const answers = { inserted: "opened", present: "E403", unavailable: "E407", Inserted: "E407" };
  for (const [answer, code] of Object.entries(answers)) {
    assert.equal(await outcome(accepting({ replayGuard: { insert: () => answer } })), code, answer);
  }
});

test("a device key provider that fails gives E404", async () => {
  const good = findDevice(deviceId);
  const [, { ecdsa_public_key, mldsa_public_key }] = vectors.device_keys;
  const other = { ecdsa: bytes(ecdsa_public_key), mldsa: bytes(mldsa_public_key) };
  const shared = new Uint8Array(new SharedArrayBuffer(65));
  shared.set(good.ecdsa);
  const wrong = returning({
    "a missing key": { ecdsa: good.ecdsa },
    "a wrong length": { ...good, mldsa: good.mldsa.subarray(1) },
    "a wrong type": { ...good, ecdsa: Array.from(good.ecdsa) },
    "shared memory": { ...good, ecdsa: shared },
    "another device": other,
    "a getter that throws": Object.defineProperty({ ...good }, "mldsa", { get: fails }),
  });
  await each({ ...failures, ...wrong }, async (name, deviceKeys) => {
    let inserted = false;
    const insert = () => {
      inserted = true;
      return "inserted";
    };
    const server = accepting({ deviceKeys, replayGuard: { insert }, callbackTimeoutMs: TIMEOUT });
    assert.equal(await outcome(server), "E404", name);
    assert.ok(!inserted, `${name}: the guard was called`);
  });
});

test("a clock that fails gives E310", async () => {
  // The largest value that the options accept.
  const keys = [key({ acceptUntil: Number.MAX_SAFE_INTEGER })];
  const wrong = returning({
    NaN: Number.NaN,
    negative: -1,
    fraction: now + 0.5,
    unsafe: 2 ** 53,
    bigint: BigInt(now),
  });
  await each({ ...failures, ...wrong }, async (name, clock) => {
    const server = accepting({ clock, keys, callbackTimeoutMs: TIMEOUT });
    assert.equal(await outcome(server), "E310", name);
  });
  assert.equal(await outcome(accepting({ clock: async () => now })), "opened");
  // The system clock: the key is accepted, and the envelope is not from now.
  assert.equal(await outcome(accepting({ clock: undefined, keys })), "E402");
});

test("callbacks get the exact arguments, and none after a failed check", async () => {
  const calls = [];
  const record =
    (name, answer) =>
    (...args) => {
      calls.push([name, ...args]);
      return answer(...args);
    };
  const server = accepting({
    clock: record("clock", () => now),
    deviceKeys: record("deviceKeys", (_, id) => findDevice(id)),
    replayGuard: { insert: record("insert", () => "inserted") },
    deviceSignatures: "optional",
  });
  const service = new Uint8Array(Buffer.from(vectors.service));
  const id = new Uint8Array(deviceId);
  // `kind`, `timestamp` and `request_id` of `meta` (spec 1.3.2). An entry is kept for 2 * SKEW.
  const entry = (v) => {
    const meta = Buffer.from(v.expected.plaintext, "hex");
    return [new Uint8Array(meta.subarray(9, 25)), Number(meta.readBigUInt64BE(1)) + 600];
  };

  assert.equal(await outcome(server), "opened");
  assert.deepEqual(calls.splice(0), [
    ["clock"],
    ["deviceKeys", service, id],
    ["insert", service, id, ...entry(signed)],
  ]);
  assert.equal(await outcome(server, request(unsigned)), "opened");
  assert.deepEqual(calls.splice(0), [
    ["clock"],
    ["insert", service, "unsigned", ...entry(unsigned)],
  ]);
  assert.equal(await outcome(server, request(vector("request-e405-body"))), "E405");
  assert.deepEqual(calls.splice(0), [["clock"], ["deviceKeys", service, id]]);
});

test("callbacks are called on their object", async () => {
  class Guard {
    #answer = "inserted";
    async insert() {
      return this.#answer;
    }
  }
  const own = options({
    replayGuard: new Guard(),
    time: now,
    find: findDevice,
    clock() {
      return this.time;
    },
    deviceKeys(_, id) {
      return this.find(id);
    },
  });
  assert.equal(await outcome(new EnvelopeServer(own)), "opened");
});

test("the callbacks are read once, by the constructor", async () => {
  const reads = {};
  const counted = (target) =>
    new Proxy(target, {
      get(object, name) {
        reads[name] = (reads[name] ?? 0) + 1;
        return object[name];
      },
    });
  const own = options({
    clock: () => now,
    deviceKeys: async (_, id) => findDevice(id),
    replayGuard: counted({ insert: () => "inserted" }),
  });
  const server = new EnvelopeServer(counted(own));
  own.clock = fails;
  own.deviceKeys = fails;
  assert.equal(await outcome(server), "opened");
  for (const name of ["clock", "deviceKeys", "replayGuard", "insert"]) {
    assert.equal(reads[name], 1, name);
  }
});

/** A guard that answers only when the test says so. */
function manualGuard() {
  const calls = [];
  return {
    insert: () => new Promise((resolve) => calls.push(resolve)),
    async called() {
      while (calls.length === 0) await sleep(1);
    },
    async answer() {
      await this.called();
      calls.shift()("inserted");
    },
  };
}

test("a call over the limits is refused at once", async () => {
  const busy = { name: "Error", code: "ERR_SERVER_BUSY", message: "the server is busy" };
  const guard = manualGuard();
  const limits = { replayGuard: guard, maxConcurrentOpens: 1 };

  const single = accepting({ ...limits, maxWaitingOpens: 0 });
  // Many rounds: the place has to be free as soon as the promise is settled.
  for (let i = 0; i < 20; i++) {
    const first = outcome(single);
    await assert.rejects(single.open(request()), busy);
    await guard.answer();
    assert.equal(await first, "opened");
  }

  const queue = accepting({ ...limits, maxWaitingOpens: 1 });
  const first = outcome(queue);
  const second = outcome(queue);
  await assert.rejects(queue.open(request()), busy);
  await guard.answer();
  assert.equal(await first, "opened");
  await guard.answer();
  assert.equal(await second, "opened");
});

test("the event loop runs while an open waits", async () => {
  let ticks = 0;
  const timer = setInterval(() => ticks++, 5);
  const insert = () => sleep(200, "inserted");
  assert.equal(await outcome(accepting({ replayGuard: { insert } })), "opened");
  clearInterval(timer);
  assert.ok(ticks >= 5);
});

test("of 200 parallel opens of one request one succeeds", async () => {
  const seen = new Set();
  const insert = async (_service, _partition, id) => {
    // The file system uses the libuv pool, which the opens must not block.
    await readFile(new URL(import.meta.url));
    const entry = Buffer.from(id).toString("hex");
    if (seen.has(entry)) return "present";
    seen.add(entry);
    return "inserted";
  };
  const server = accepting({ replayGuard: { insert }, callbackTimeoutMs: 10_000 });
  const codes = await Promise.all(Array.from({ length: 200 }, () => outcome(server)));
  assert.equal(codes.filter((code) => code === "opened").length, 1);
  assert.equal(codes.filter((code) => code === "E403").length, 199);
});

test("the body is copied before open returns", async () => {
  const body = bytes(signed.body);
  const result = outcome(accepting(), request(signed, { body }));
  body.fill(0);
  assert.equal(await result, "opened");
});

test("a request of the wrong type is a TypeError", () => {
  const server = accepting();
  const refuses = (name, value) => {
    let error;
    try {
      server.open(value);
    } catch (e) {
      error = e;
    }
    assert.ok(error instanceof TypeError, `${name}: not a TypeError`);
    assert.ok(error.message.includes(name), `the message does not name ${name}`);
    assert.ok(!String(error.stack).includes(CANARY), `${name}: the error contains the value`);
  };
  for (const value of [undefined, null, CANARY]) refuses("request", value);
  const shared = new Uint8Array(new SharedArrayBuffer(8));
  const cases = {
    // U+0141 has the low byte of "A": it must not be cut to it.
    method: [undefined, null, 1, "\u0141"],
    target: [undefined, null, "/\u0141"],
    contentType: [null, 1, [CANARY]],
    envelopeqContentType: [null, 1, "\u0141"],
    body: [undefined, null, CANARY, [1], new ArrayBuffer(8), shared],
    requireSignature: [null, 0, "true"],
  };
  for (const [name, values] of Object.entries(cases)) {
    for (const value of values) refuses(name, request(signed, { [name]: value }));
  }
  // A misspelled `requireSignature` must not be ignored.
  refuses("unknown field", request(signed, { requireSignatures: true }));
});

test("seal works once, and dispose ends the request", async () => {
  const server = accepting();
  const open = async () => (await server.open(request())).opened;
  const empty = new Uint8Array();
  const done = { name: "Error", message: "the request is already sealed or disposed" };

  const sealed = await open();
  const { body } = sealed;
  sealed.seal(200, undefined, empty);
  assert.throws(() => sealed.seal(200, undefined, empty), done);
  assert.ok(sealed.body === body, "a body that was read is gone");

  const disposed = await open();
  disposed.dispose();
  disposed.dispose();
  assert.throws(() => disposed.body, done);
  assert.throws(() => disposed.seal(200, undefined, empty), done);
  assert.deepEqual(Buffer.from(disposed.deviceId), deviceId);
});

test("seal checks its arguments and then still works", async () => {
  const { opened } = await accepting().open(request());
  const empty = new Uint8Array();
  const shared = new Uint8Array(new SharedArrayBuffer(8));
  const cases = {
    status: [undefined, "200", 200.5, -1, 65_536].map((status) => [status, undefined, empty]),
    contentType: [null, 1, "\u0141"].map((type) => [200, type, empty]),
    plaintext: [undefined, null, CANARY, shared].map((plaintext) => [200, undefined, plaintext]),
  };
  for (const [name, calls] of Object.entries(cases)) {
    for (const args of calls) {
      assert.throws(() => opened.seal(...args), { name: "TypeError", message: new RegExp(name) });
    }
  }
  // A status without a body cannot carry an envelope (spec 1.4.1).
  const response = opened.seal(204, "text/plain", empty);
  assert.equal(response.status, 500);
  assert.equal(response.contentType, "application/envelopeq-response");
  assert.ok(!("envelopeqContentType" in response));
});

test("printing an opened request shows nothing of it", async () => {
  const { opened } = await accepting().open(request());
  assert.ok(opened.body.length > 0);
  assert.deepEqual(Object.keys(opened), []);
  assert.equal(JSON.stringify(opened), "{}");
});

test("only open makes an Opened", () => {
  assert.throws(() => new Opened());
});

test("dispose lets the opens that were accepted finish", async () => {
  const guard = manualGuard();
  const server = accepting({ replayGuard: guard, maxConcurrentOpens: 1 });
  const running = outcome(server);
  const waiting = outcome(server);
  await guard.called();
  server.dispose();
  assert.throws(() => server.open(request()), /disposed/);
  await guard.answer();
  assert.equal(await running, "opened");
  await guard.answer();
  assert.equal(await waiting, "opened");
});

test("a process with a server ends, also after a worker stopped during an open", async () => {
  const child = fileURLToPath(new URL("./exit.mjs", import.meta.url));
  const { stdout } = await promisify(execFile)(process.execPath, [child], { timeout: 20_000 });
  assert.equal(stdout, "done\n");
});
