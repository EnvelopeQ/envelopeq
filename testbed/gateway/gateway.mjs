// Testbed gateway: a reverse proxy that logs full request and response bodies, so the canary
// check can prove an intermediary sees only envelopes. Testbed-only exception to the no-body
// logging rule (testbed/README.md). Bodies go to LOG_FILE inside the container, never to
// stdout, so they stay out of CI logs. One JSON line per request and per response:
// {dir, method, path, status, headers, body, bodyEncoding}.
import { appendFileSync } from "node:fs";
import http from "node:http";
import zlib from "node:zlib";

const PORT = 8080;
const UPSTREAM = { host: "stub-server", port: 8081 };
const LOG_FILE = "/var/log/gateway/bodies.jsonl";
const DECODE = { gzip: zlib.gunzipSync, "x-gzip": zlib.gunzipSync, br: zlib.brotliDecompressSync, deflate: zlib.inflateSync };

// Decoded for logging only (a compressed plaintext would hide the canary); forwarded as received.
function plain(buf, headers) {
  const coding = String(headers["content-encoding"] ?? "").trim().toLowerCase(); // case-insensitive (RFC 9110)
  if (!Object.hasOwn(DECODE, coding)) return buf;
  try {
    return DECODE[coding](buf);
  } catch {
    return buf; // logged as received; the check still sees the raw bytes
  }
}

function log(entry, buf, headers) {
  const bytes = plain(buf, headers);
  let body, bodyEncoding;
  try {
    body = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    bodyEncoding = "utf8";
  } catch {
    body = bytes.toString("base64");
    bodyEncoding = "base64";
  }
  appendFileSync(LOG_FILE, JSON.stringify({ ...entry, headers, body, bodyEncoding }) + "\n");
}

async function read(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(c);
  return Buffer.concat(chunks);
}

// Errors carry only a code, never a body.
function fail(res, e) {
  console.error(`gateway: error ${e.code ?? e.name}`);
  if (res.headersSent) res.destroy();
  else res.writeHead(502).end();
}

http
  .createServer(async (req, res) => {
    try {
      if (req.method === "GET" && req.url === "/healthz") return res.end("ok");
      const reqBody = await read(req);
      const entry = { method: req.method, path: req.url };
      log({ dir: "request", ...entry }, reqBody, req.headers);
      const up = http.request({ ...UPSTREAM, method: req.method, path: req.url, headers: req.headers }, async (upRes) => {
        try {
          const resBody = await read(upRes);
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
  })
  .listen(PORT, () => console.log(`gateway: listening on ${PORT}, upstream ${UPSTREAM.host}:${UPSTREAM.port}`));
