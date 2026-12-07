// Testbed gateway: a reverse proxy that logs full request and response bodies, so the canary
// check can prove an intermediary sees only envelopes. Testbed-only exception to the no-body
// logging rule (testbed/README.md). Bodies go to LOG_FILE inside the container, never to
// stdout, so they stay out of CI logs. One JSON line per request and per response:
// {dir, method, path, status, headers, body, bodyEncoding, decodeError?}.
// PORT, UPSTREAM (host:port) and LOG_FILE come from the environment; the defaults are compose's.
import { appendFileSync } from "node:fs";
import http from "node:http";
import zlib from "node:zlib";

const PORT = Number(process.env.PORT ?? 8080);
const [upHost, upPort] = (process.env.UPSTREAM ?? "stub-server:8081").split(":");
const UPSTREAM = { host: upHost, port: Number(upPort) };
const LOG_FILE = process.env.LOG_FILE ?? "/var/log/gateway/bodies.jsonl";
// Cap on a buffered body and on a decoded body (security checklist: bodies have a maximum size).
const MAX_BODY = 8 * 1024 * 1024;
// Sync flush: a truncated stream still yields what it decoded, so a canary in it is seen.
const Z = { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: MAX_BODY };
const BR = { finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH, maxOutputLength: MAX_BODY };
const DECODE = {
  gzip: (b) => zlib.gunzipSync(b, Z),
  "x-gzip": (b) => zlib.gunzipSync(b, Z),
  deflate: (b) => zlib.inflateSync(b, Z),
  br: (b) => zlib.brotliDecompressSync(b, BR),
};

// Decoded for logging only (a compressed plaintext would hide the canary); forwarded as received.
function plain(buf, headers) {
  const coding = String(headers["content-encoding"] ?? "").trim().toLowerCase(); // case-insensitive (RFC 9110)
  if (!Object.hasOwn(DECODE, coding)) return { bytes: buf };
  try {
    return { bytes: DECODE[coding](buf) };
  } catch (e) {
    // Logged as received: the check sees only the raw (still compressed) bytes.
    return { bytes: buf, decodeError: String(e.code ?? e.name) };
  }
}

function log(entry, buf, headers) {
  const { bytes, decodeError } = plain(buf, headers);
  let body, bodyEncoding;
  try {
    body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    bodyEncoding = "utf8";
  } catch {
    body = bytes.toString("base64");
    bodyEncoding = "base64";
  }
  appendFileSync(LOG_FILE, JSON.stringify({ ...entry, headers, body, bodyEncoding, decodeError }) + "\n");
}

// read(stream): the whole body, or null if it is over MAX_BODY (the rest is drained, not kept).
async function read(stream) {
  const chunks = [];
  let size = 0;
  for await (const c of stream) {
    size += c.length;
    if (size <= MAX_BODY) chunks.push(c);
  }
  return size > MAX_BODY ? null : Buffer.concat(chunks);
}

// Errors carry only a code, never a body.
function fail(res, e) {
  console.error(`gateway: error ${e.code ?? e.name}`);
  if (res.headersSent) res.destroy();
  else res.writeHead(502).end();
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/healthz") return res.end("ok");
    const reqBody = await read(req);
    if (reqBody === null) return res.writeHead(413).end();
    const entry = { method: req.method, path: req.url };
    log({ dir: "request", ...entry }, reqBody, req.headers);
    const up = http.request({ ...UPSTREAM, method: req.method, path: req.url, headers: req.headers }, async (upRes) => {
      try {
        const resBody = await read(upRes);
        if (resBody === null) return fail(res, { code: "ETOOLARGE" });
        log({ dir: "response", ...entry, status: upRes.statusCode }, resBody, upRes.headers);
        res.writeHead(upRes.statusCode, upRes.headers).end(resBody);
      } catch (e) {
        fail(res, e);
      }
    });
    up.on("error", (e) => fail(res, e));
    up.end(reqBody);
  } catch (e) {
    fail(res, e);
  }
});
server.listen(PORT, () =>
  console.log(`gateway: listening on ${server.address().port}, upstream ${UPSTREAM.host}:${UPSTREAM.port}`),
);
