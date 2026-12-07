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
const upMatch = /^(.+):(\d+)$/.exec(process.env.UPSTREAM ?? "stub-server:8081");
const UPSTREAM = { host: upMatch?.[1], port: Number(upMatch?.[2]) };
if (!(UPSTREAM.port >= 1 && UPSTREAM.port <= 65535)) {
  console.error("gateway: UPSTREAM must be host:port with a port from 1 to 65535");
  process.exit(2);
}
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
  zstd: (b) => zlib.zstdDecompressSync(b, { maxOutputLength: MAX_BODY }),
  identity: (b) => b,
};

// Thrown when a body decodes to more than MAX_BODY; carries a code only, like every error here.
const TOO_LARGE = { code: "ETOOLARGE" };

// Decoded for logging only (a compressed plaintext would hide the canary); forwarded as received.
// Stacked codings are listed in the order applied, so they are decoded in reverse (RFC 9110 8.4).
// Throws TOO_LARGE: the caller rejects the body (413 or 502) and does not log it.
function plain(buf, headers) {
  const codings = String(headers["content-encoding"] ?? "")
    .toLowerCase() // case-insensitive (RFC 9110)
    .split(",")
    .map((c) => c.trim())
    .filter(Boolean)
    .reverse();
  // A failed decode is logged as received, marked with decodeError; canary-check exits 2 on it.
  if (!codings.every((c) => Object.hasOwn(DECODE, c))) return { bytes: buf, decodeError: "unsupported" };
  try {
    return { bytes: codings.reduce((b, c) => DECODE[c](b), buf) };
  } catch (e) {
    if (e.code === "ERR_BUFFER_TOO_LARGE") throw TOO_LARGE;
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
    try {
      log({ dir: "request", ...entry }, reqBody, req.headers);
    } catch (e) {
      if (e === TOO_LARGE) return res.writeHead(413).end(); // over the cap decoded: not forwarded
      throw e;
    }
    const up = http.request({ ...UPSTREAM, method: req.method, path: req.url, headers: req.headers }, async (upRes) => {
      try {
        const resBody = await read(upRes);
        if (resBody === null) return fail(res, TOO_LARGE);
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
