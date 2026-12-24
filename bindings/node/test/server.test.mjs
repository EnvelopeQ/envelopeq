// The options and the head check of EnvelopeServer. A failure names the case, never a value.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { EnvelopeServer } from "@envelopeq/node";

const vectors = JSON.parse(
  readFileSync(new URL("../../../test-vectors/v1/request.json", import.meta.url), "utf8"),
);
const bytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
const REQUEST_TYPE = "application/envelopeq-request";
/** Stands for a secret in a wrong option: no error message may contain it. */
const CANARY = "canary-5f1d";

const key = (changes = {}) => {
  const [k] = vectors.server.keys;
  return {
    suite: "XWingSha256Aes256Gcm",
    publicKey: bytes(k.public_key),
    privateKey: bytes(k.private_key),
    keyId: bytes(k.key_id),
    acceptUntil: vectors.server.now,
    ...changes,
  };
};
const options = (changes = {}) => ({
  service: vectors.service,
  keys: [key()],
  replayGuard: { insert: async () => "inserted" },
  deviceKeys: async () => undefined,
  ...changes,
});

/** The constructor throws `type`, and its message has `name` and neither the canary nor a key. */
function refuses(name, type, value) {
  let error;
  try {
    new EnvelopeServer(value);
  } catch (e) {
    error = e;
  }
  assert.ok(error instanceof type, `${name}: not a ${type.name}`);
  assert.ok(error.message.includes(name), `the message does not name ${name}`);
  const { private_key, public_key } = vectors.server.keys[0];
  for (const secret of [CANARY, private_key, public_key, bytes(private_key).join()]) {
    assert.ok(!String(error.stack).includes(secret), `${name}: the error contains the value`);
  }
}

test("a server starts with the defaults and with every option", () => {
  assert.equal(new EnvelopeServer(options()).maxEnvelopeSize, 1_048_576);
  const all = options({
    policy: {
      suites: ["XWingSha256Aes256Gcm"],
      minVersion: 1,
      maxEnvelopeSize: 8192,
      maxLifetime: 86_400,
    },
    deviceSignatures: "optional",
    clock: () => 1_800_000_000,
    callbackTimeoutMs: 1,
    maxConcurrentOpens: 1,
    maxWaitingOpens: 0,
  });
  assert.equal(new EnvelopeServer(all).maxEnvelopeSize, 8192);
});

test("a guard that is a class instance is accepted", () => {
  class Guard {
    #answer = "inserted";
    async insert() {
      return this.#answer;
    }
  }
  assert.ok(new EnvelopeServer(options({ replayGuard: new Guard() })));
});

test("a call without new is refused and leaves the receiver alone", () => {
  assert.throws(() => EnvelopeServer(options()), { name: "TypeError", message: /new/ });
  assert.throws(() => EnvelopeServer.call({}, options()), { name: "TypeError", message: /new/ });
  class Sub extends EnvelopeServer {}
  assert.equal(new Sub(options()).checkHead(REQUEST_TYPE), undefined);
});

test("deviceKeys may be missing only if signatures are optional", () => {
  refuses("deviceKeys", Error, options({ deviceKeys: undefined }));
  refuses("deviceKeys", Error, options({ deviceKeys: undefined, deviceSignatures: "required" }));
  assert.ok(new EnvelopeServer(options({ deviceKeys: undefined, deviceSignatures: "optional" })));
});

test("an option of the wrong type is a TypeError", () => {
  for (const value of [undefined, null, CANARY, 1]) refuses("options", TypeError, value);
  const cases = {
    service: [undefined, null, 1, bytes("00"), { [CANARY]: CANARY }, "\ud800"],
    keys: [undefined, null, CANARY, {}, { length: 1 }],
    policy: [null, CANARY, 1, []],
    deviceSignatures: [null, CANARY, true, "Optional"],
    replayGuard: [undefined, null, CANARY, {}, { insert: CANARY }],
    deviceKeys: [null, CANARY, {}],
    clock: [null, CANARY, 1],
    callbackTimeoutMs: [null, CANARY, 0, -1, 1.5, Number.NaN, Infinity, 2 ** 32, 1n],
    maxConcurrentOpens: [null, CANARY, 0, -1, 1.5, Number.NaN, Infinity, 2 ** 32],
    maxWaitingOpens: [null, CANARY, -1, 1.5, Number.NaN, Infinity, 2 ** 32],
  };
  for (const [name, values] of Object.entries(cases)) {
    for (const value of values) refuses(name, TypeError, options({ [name]: value }));
  }
});

test("a key field of the wrong type is a TypeError that names the key", () => {
  refuses("keys[0]", TypeError, options({ keys: [CANARY] }));
  refuses("keys[1]", TypeError, options({ keys: [key(), null] }));
  const buffer = bytes(vectors.server.keys[0].private_key);
  // Another thread could write to it while it is copied.
  const shared = new Uint8Array(new SharedArrayBuffer(32));
  const cases = {
    suite: [undefined, CANARY, 1],
    publicKey: [undefined, CANARY, [1, 2]],
    privateKey: [undefined, CANARY, Array.from(buffer), buffer.buffer, new Uint16Array(16), shared],
    keyId: [undefined, CANARY, new Uint8Array(15), new Uint8Array(17)],
    acceptUntil: [undefined, null, CANARY, 1.5, -1, Number.NaN, Infinity, 2 ** 53, 1n],
  };
  for (const [name, values] of Object.entries(cases)) {
    for (const value of values) {
      refuses(`keys[0].${name}`, TypeError, options({ keys: [key({ [name]: value })] }));
    }
  }
});

test("keys that the core refuses throw", () => {
  const [k] = vectors.server.keys;
  refuses("keys[0]", Error, options({ keys: [key({ publicKey: bytes(k.public_key.slice(2)) })] }));
  refuses("keys[0]", Error, options({ keys: [key({ privateKey: new Uint8Array(31) })] }));
  refuses("keyId", Error, options({ keys: [key({ keyId: new Uint8Array(16) })] }));
  refuses("keyId", Error, options({ keys: [key(), key()] }));
  // The key ID contains the service.
  refuses("service", Error, options({ service: `${CANARY}.example` }));
  refuses("service", Error, options({ service: "", keys: [] }));
  refuses("service", Error, options({ service: "a".repeat(256), keys: [] }));
});

test("a long array stops at its first wrong element", () => {
  // Reading all of a very long one first would exhaust the memory.
  const keys = [CANARY, CANARY];
  let read = false;
  Object.defineProperty(keys, 1, {
    get() {
      read = true;
    },
  });
  refuses("keys[0]", TypeError, options({ keys }));
  assert.ok(!read);
});

test("a misspelled policy field is refused, not replaced by the default", () => {
  refuses("policy", TypeError, options({ policy: { maxLifeTime: 60 } }));
  refuses("policy", TypeError, options({ policy: { [CANARY]: 1 } }));
});

test("a policy outside the floor throws", () => {
  const cases = {
    suites: [[]],
    minVersion: [0, 2, 255],
    maxEnvelopeSize: [0, 1_048_577],
    maxLifetime: [0, 2_592_001],
  };
  for (const [name, values] of Object.entries(cases)) {
    for (const value of values) refuses("policy", Error, options({ policy: { [name]: value } }));
  }
  for (const [name, value] of [
    ["suites", CANARY],
    ["suites", [CANARY]],
    ["minVersion", 256],
    ["maxEnvelopeSize", 1.5],
    ["maxLifetime", CANARY],
  ]) {
    refuses(`policy.${name}`, TypeError, options({ policy: { [name]: value } }));
  }
});

test("an error thrown by a getter of the application reaches it unchanged", () => {
  const value = options();
  const own = new Error("own");
  Object.defineProperty(value, "service", {
    get() {
      throw own;
    },
  });
  assert.throws(
    () => new EnvelopeServer(value),
    (e) => e === own,
  );
});

test("checkHead gives the unencrypted response of 2.6.1", () => {
  const server = new EnvelopeServer(options({ policy: { maxEnvelopeSize: 8192 } }));
  const refused = (code, status, ...head) => {
    const refusal = server.checkHead(...head);
    assert.equal(refusal?.code, code);
    const { response } = refusal;
    assert.equal(response.status, status);
    assert.equal(response.contentType, "application/problem+json");
    assert.ok(!("envelopeqContentType" in response));
    assert.ok(response.body instanceof Uint8Array);
    assert.deepEqual(JSON.parse(Buffer.from(response.body).toString()), { status, code });
  };
  assert.equal(server.checkHead(REQUEST_TYPE), undefined);
  assert.equal(server.checkHead(REQUEST_TYPE, undefined), undefined);
  assert.equal(server.checkHead(REQUEST_TYPE, 0), undefined);
  assert.equal(server.checkHead(REQUEST_TYPE, 8192), undefined);
  refused("E102", 413, REQUEST_TYPE, 8193);
  // Number() of a very long Content-Length value.
  refused("E102", 413, REQUEST_TYPE, 1e300);
  refused("E102", 413, REQUEST_TYPE, Infinity);
  refused("E101", 415);
  refused("E101", 415, undefined, 8193);
  refused("E101", 415, "application/json", 1);
  refused("E101", 415, `${REQUEST_TYPE}; charset=utf-8`, 1);
  refused("E101", 415, `${REQUEST_TYPE}\0`, 1);
  refused("E101", 415, "\u00e9", 1);
});

test("checkHead refuses arguments that are not a head", () => {
  const server = new EnvelopeServer(options());
  // U+0161 has the low byte of "a": it must not be cut to it.
  const cut = REQUEST_TYPE.replace("a", "\u0161");
  for (const type of [cut, null, 1, {}]) {
    assert.throws(() => server.checkHead(type), { name: "TypeError", message: /contentType/ });
  }
  for (const length of [null, -1, 1.5, Number.NaN, "1", 1n]) {
    assert.throws(() => server.checkHead(REQUEST_TYPE, length), {
      name: "TypeError",
      message: /contentLength/,
    });
  }
});
