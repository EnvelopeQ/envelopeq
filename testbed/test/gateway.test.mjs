// Unit tests for testbed/gateway: runs the real gateway against an in-process echo upstream
// and checks the body log it writes, so the log shapes the canary check reads are tested.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const gatewayJs = join(dirname(fileURLToPath(import.meta.url)), "..", "gateway", "gateway.mjs");
const TEXT = "plaintext EQ-CANARY-0123456789abcdef0123456789abcdef";
const MAX_BODY = 8 * 1024 * 1024; // gateway.mjs

// Echo upstream: returns the request body with the same content-encoding.
const upstream = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const enc = req.headers["content-encoding"];
  res.writeHead(200, enc ? { "content-encoding": enc } : {}).end(Buffer.concat(chunks));
});

// startGateway(upstreamAddr): {port, logFile, output(), stop()}.
async function startGateway(upstreamAddr) {
  const logFile = join(mkdtempSync(join(tmpdir(), "gateway-")), "bodies.jsonl");
  const child = spawn(process.execPath, [gatewayJs], {
    env: { ...process.env, PORT: "0", UPSTREAM: upstreamAddr, LOG_FILE: logFile },
  });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (out += d));
  const port = await new Promise((resolve, reject) => {
    child.stdout.on("data", () => {
      const m = out.match(/listening on (\d+)/);
      if (m) resolve(Number(m[1]));
    });
    child.on("exit", (code) => reject(new Error(`gateway exited ${code}`)));
  });
  return { port, logFile, output: () => out, stop: () => child.kill() };
}

let gw;
before(async () => {
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  gw = await startGateway(`127.0.0.1:${upstream.address().port}`);
});
after(() => {
  gw.stop();
  upstream.close();
});

// send(path, body, headers, port): HTTP status; the response body is drained undecoded.
function send(path, body, headers = {}, port = gw.port) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, method: "POST", headers }, (res) => {
      res.resume();
      res.on("end", () => resolve(res.statusCode));
    });
    req.on("error", reject);
    req.end(body);
  });
}

// entries(path, logFile): the logged lines for one request path.
function entries(path, logFile = gw.logFile) {
  return readFileSync(logFile, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .filter((e) => e.path === path);
}

const codings = [
  ["gzip", zlib.gzipSync],
  ["x-gzip", zlib.gzipSync],
  ["deflate", zlib.deflateSync],
  ["br", zlib.brotliCompressSync],
  ["zstd", zlib.zstdCompressSync],
  [" GZip ", zlib.gzipSync], // content-coding names are case-insensitive (RFC 9110)
  ["identity", (b) => b],
  // Stacked: listed in the order applied, so decoded in reverse (RFC 9110 8.4).
  ["gzip, br", (b) => zlib.brotliCompressSync(zlib.gzipSync(b))],
  ["deflate,identity, zstd", (b) => zlib.zstdCompressSync(zlib.deflateSync(b))],
];
for (const [i, [coding, compress]] of codings.entries()) {
  test(`content-encoding '${coding}' is decoded in both directions`, async () => {
    const path = `/enc/${i}`;
    assert.equal(await send(path, compress(Buffer.from(TEXT)), { "content-encoding": coding }), 200);
    const logged = entries(path);
    assert.deepEqual(logged.map((e) => e.dir), ["request", "response"]);
    for (const e of logged) {
      assert.equal(e.body, TEXT);
      assert.equal(e.bodyEncoding, "utf8");
      assert.equal(e.decodeError, undefined);
    }
  });
}

test("a truncated gzip body is still decoded far enough to show the text", async () => {
  const gz = zlib.gzipSync(Buffer.from(TEXT.repeat(4)));
  await send("/truncated", gz.subarray(0, gz.length - 10), { "content-encoding": "gzip" });
  const [req] = entries("/truncated");
  assert.ok(req.body.includes(TEXT), "canary recovered from the truncated stream");
});

test("an undecodable body is logged as received, with the error code", async () => {
  await send("/bad-gzip", TEXT, { "content-encoding": "gzip" });
  const [req] = entries("/bad-gzip");
  assert.equal(req.body, TEXT);
  assert.equal(typeof req.decodeError, "string");
});

test("an unknown content-coding is logged as received and marked unsupported", async () => {
  for (const coding of ["compress", "gzip, x-unknown"]) {
    const path = `/unsupported/${coding.length}`;
    await send(path, TEXT, { "content-encoding": coding });
    const [req] = entries(path);
    assert.equal(req.body, TEXT);
    assert.equal(req.decodeError, "unsupported");
  }
});

test("a request that decodes to more than the cap gets 413 and is not forwarded", async () => {
  const bomb = zlib.gzipSync(Buffer.concat([Buffer.from(TEXT), Buffer.alloc(MAX_BODY)]));
  assert.equal(await send("/bomb", bomb, { "content-encoding": "gzip" }), 413);
  assert.deepEqual(entries("/bomb"), []);
});

test("a response that decodes to more than the cap gets 502 and is not logged", async () => {
  const bomb = zlib.gzipSync(Buffer.concat([Buffer.from(TEXT), Buffer.alloc(MAX_BODY)]));
  const bomber = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => res.writeHead(200, { "content-encoding": "gzip" }).end(bomb));
  });
  await new Promise((r) => bomber.listen(0, "127.0.0.1", r));
  const gw2 = await startGateway(`127.0.0.1:${bomber.address().port}`);
  try {
    assert.equal(await send("/response-bomb", "x", {}, gw2.port), 502);
    assert.deepEqual(entries("/response-bomb", gw2.logFile).map((e) => e.dir), ["request"]);
  } finally {
    gw2.stop();
    bomber.close();
  }
});

test("an UPSTREAM without a valid port stops the gateway at startup", async () => {
  for (const upstreamAddr of ["stub-server", "stub-server:http", "stub-server:0"]) {
    const child = spawn(process.execPath, [gatewayJs], { env: { ...process.env, PORT: "0", UPSTREAM: upstreamAddr } });
    const code = await new Promise((r) => child.on("exit", r));
    assert.equal(code, 2, upstreamAddr);
  }
});

test("a body that is not UTF-8 is logged as base64", async () => {
  const bytes = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(TEXT)]);
  await send("/binary", bytes);
  const [req] = entries("/binary");
  assert.equal(req.bodyEncoding, "base64");
  assert.deepEqual(Buffer.from(req.body, "base64"), bytes);
});

test("a request body over the cap gets 413 and is not forwarded", async () => {
  assert.equal(await send("/too-large", Buffer.alloc(MAX_BODY + 1)), 413);
  assert.deepEqual(entries("/too-large"), []);
});

test("/healthz answers and is not logged", async () => {
  const res = await fetch(`http://127.0.0.1:${gw.port}/healthz`);
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "ok");
  assert.deepEqual(entries("/healthz"), []);
});

test("upstream down: 502, and the error output carries no body", async () => {
  const closed = http.createServer();
  await new Promise((r) => closed.listen(0, "127.0.0.1", r));
  const addr = `127.0.0.1:${closed.address().port}`;
  closed.close();
  const down = await startGateway(addr);
  try {
    assert.equal(await send("/down", TEXT, {}, down.port), 502);
    assert.match(down.output(), /gateway: error /);
    assert.ok(!down.output().includes("EQ-CANARY"));
  } finally {
    down.stop();
  }
});

test("gateway stdout and stderr never carry a body", () => {
  assert.ok(!gw.output().includes("EQ-CANARY"));
});
