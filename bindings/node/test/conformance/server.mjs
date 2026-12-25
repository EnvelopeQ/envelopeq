// The Node conformance runner: runs the server checks of test-vectors/v1 against the addon and
// writes the report of docs/conformance.md to the path in ENVELOPEQ_CONFORMANCE_REPORT. Run it
// with `scripts/conformance node`, which also checks that no vector is missing.
//
// It needs `npm run build:conformance`, so it is not part of `npm test`. Codes, statuses, bodies
// and device IDs come from `EnvelopeServer`. `VectorContext` gives only what no public API may
// give: the plaintext of step 7, a decrypted response, and a response with a fixed nonce.
// Failures name vector IDs, codes and fields, never bytes (1.7).
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { test } from "node:test";
import { bytes, key, options, vectors as request } from "../support.mjs";

const { EnvelopeServer, VectorContext } = await import("../../target/conformance/index.js").catch(
  (error) => {
    if (error.code !== "ERR_MODULE_NOT_FOUND") throw error;
    throw new Error("the test build is missing: run npm run build:conformance");
  },
);

const read = (group) =>
  JSON.parse(
    readFileSync(new URL(`../../../../test-vectors/v1/${group}.json`, import.meta.url), "utf8"),
  );
const response = read("response");
const manifest = read("manifest");

/** The issue of the client half: `EnvelopeClient`. */
const CLIENT = 26;
const SUITE = "647a00010002";
const PROBLEM_TYPE = "application/envelopeq-problem+json";

const pass = { result: "pass" };
const fail = (got, field) => ({ result: "fail", got, ...(field && { field }) });
const notImplemented = { result: "not_implemented", issue: CLIENT };
/** Fails on the first field that is not `true`. */
const same = (got, fields) => {
  const wrong = Object.keys(fields).find((name) => fields[name] !== true);
  return wrong ? fail(got, wrong) : pass;
};
/** The result of `check`, or a `fail` with the code that `VectorContext` threw. */
const coded = (check) => {
  try {
    return check();
  } catch (error) {
    if (!/^E[1-4][0-9]{2}$/.test(error.message)) throw error;
    return fail(error.message);
  }
};
const hexOf = (b) => Buffer.from(b).toString("hex");
const textOf = (b) => Buffer.from(b).toString("latin1");

/** A server in the state that every vector starts from (5.3). */
function serverFor(v) {
  const { now, keys, policy, devices, replay } = request.server;
  assert.equal(keys.length, 1);
  assert.deepEqual([keys[0].suite, policy.suites], [SUITE, [SUITE]]);
  assert.ok(["available", "unavailable"].includes(v.replay_guard), `${v.id}: replay_guard`);
  // A request ID is unique per service across partitions (3.7.2).
  const seen = new Set(replay.map((entry) => entry.request_id));
  const known = (service) => Buffer.from(service).toString() === request.service;
  return new EnvelopeServer(
    options({
      keys: [key()],
      policy: { minVersion: policy.min_version, maxEnvelopeSize: policy.max_envelope_size },
      deviceSignatures: v.device_signatures,
      clock: () => now,
      deviceKeys: async (service, id) => {
        const device = known(service) && devices.find((d) => d.device_id === hexOf(id));
        return device
          ? { ecdsa: bytes(device.ecdsa_public_key), mldsa: bytes(device.mldsa_public_key) }
          : undefined;
      },
      replayGuard: {
        insert: async (service, _partition, requestId) => {
          if (v.replay_guard === "unavailable" || !known(service)) return "unavailable";
          if (seen.has(hexOf(requestId))) return "present";
          seen.add(hexOf(requestId));
          return "inserted";
        },
      },
    }),
  );
}

const requestOf = (v) => ({
  method: v.method,
  target: v.target,
  contentType: v.content_type ?? undefined,
  envelopeqContentType: v.envelopeq_content_type ?? undefined,
  body: bytes(v.body),
});
const contextOf = (v) =>
  new VectorContext(
    bytes(request.server.keys[0].private_key),
    v.method,
    v.target,
    v.envelopeq_content_type ?? "",
    bytes(v.body),
  );

/** The request checks of a server: `open`, and the error response if one is expected. */
async function requestChecks(v) {
  const { expected } = v;
  const server = serverFor(v);
  const { opened, refused } = await server.open(requestOf(v));
  server.dispose();

  const code = refused?.code ?? "ok";
  const right = code === (expected.error ?? "ok");
  if (opened && right) {
    const { body, deviceId } = opened;
    opened.dispose();
    const device = deviceId === undefined ? null : hexOf(deviceId);
    return {
      open: coded(() =>
        same(code, {
          plaintext: hexOf(contextOf(v).plaintext) === expected.plaintext,
          body: hexOf(body) === expected.body,
          device_id: device === expected.device_id,
        }),
      ),
    };
  }
  const open = right ? pass : fail(code);
  if (expected.error === undefined) return { open };
  const check = expected.problem === undefined ? "unencrypted_error" : "encrypted_error";
  return { open, [check]: right ? errorResponse(v, refused) : fail(code) };
}

/** The error response: the exact body of 2.6.1, or the decrypted problem of 3.8. */
function errorResponse(v, { code, response: sent }) {
  const { status, body, problem } = v.expected;
  if (problem === undefined) {
    // The content type is not a field of the report, so a wrong one counts as a wrong body. The
    // client tells the two kinds of error apart by it (2.6.2).
    const typed = sent.contentType === "application/problem+json";
    return same(code, {
      status: sent.status === status,
      body: typed && textOf(sent.body) === body,
    });
  }
  if (sent.status !== status) return fail(code, "status");
  let decrypted;
  try {
    decrypted = contextOf(v).openResponse(sent.status, sent.contentType, PROBLEM_TYPE, sent.body);
  } catch {
    return fail(code, "problem");
  }
  return same(code, {
    problem: sent.envelopeqContentType === PROBLEM_TYPE && textOf(decrypted) === problem,
  });
}

/** Each check of `v`, by the shape of the vector and never by its ID. */
async function checks(group, v, context) {
  const sealed = Boolean(v.seal);
  switch (group) {
    case "request": {
      const results = await requestChecks(v);
      if (sealed && v.expected.error === undefined) results.seal = notImplemented;
      return results;
    }
    case "response":
      return {
        open: notImplemented,
        ...(sealed && { seal: coded(() => sealResponse(v, context)) }),
      };
    default:
      return { verify: notImplemented };
  }
}

function sealResponse(v, context) {
  const body = context.sealResponse(
    bytes(v.seal.response_nonce),
    v.status,
    v.envelopeq_content_type ?? "",
    bytes(v.seal.plaintext),
  );
  return same("ok", { body: hexOf(body) === v.body });
}

// The response vectors answer this request (5.4).
const answered = request.vectors.find((v) => v.id === response.request.id);

test("the server checks of the vectors", async () => {
  const context = contextOf(answered);
  const results = [];
  for (const [group, { vectors }] of Object.entries({ request, response, manifest })) {
    for (const v of vectors) {
      let outcome;
      try {
        outcome = await checks(group, v, context);
      } catch (error) {
        throw new Error(`${v.id}: a check did not finish`, { cause: error });
      }
      for (const [check, result] of Object.entries(outcome)) {
        results.push({ group, id: v.id, check, ...result });
      }
    }
  }
  const path = process.env.ENVELOPEQ_CONFORMANCE_REPORT;
  if (path) {
    const report = { report_version: 1, vectors: "v1", implementation: "node", results };
    writeFileSync(path, JSON.stringify(report));
  }
  const failed = results.filter((r) => r.result === "fail").map((r) => JSON.stringify(r));
  assert.equal(failed.length, 0, `failed checks:\n${failed.join("\n")}`);
});

// `sealResponse` above does not run `Opened.seal`, whose nonce is random.
test("a response of Opened.seal decrypts to its plaintext", async () => {
  const context = contextOf(answered);
  // `Opened.seal` replaces a response with the problem type by a 500.
  const sealed = response.vectors.filter(
    (v) => v.seal && v.envelopeq_content_type !== PROBLEM_TYPE,
  );
  assert.ok(sealed.length > 0);
  for (const v of sealed) {
    const server = serverFor(answered);
    const { opened } = await server.open(requestOf(answered));
    server.dispose();
    const type = v.envelopeq_content_type ?? undefined;
    const sent = opened.seal(v.status, type, bytes(v.seal.plaintext));
    assert.ok(sent.status === v.status && sent.envelopeqContentType === type, `${v.id}: head`);
    const decrypted = context.openResponse(sent.status, sent.contentType, type ?? "", sent.body);
    assert.ok(hexOf(decrypted) === v.seal.plaintext, `${v.id}: plaintext`);
  }
});
