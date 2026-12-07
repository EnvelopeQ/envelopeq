// Testbed gateway: a reverse proxy that logs full request and response bodies, so the canary
// check can prove an intermediary sees only envelopes. Testbed-only exception to the no-body
// logging rule (testbed/README.md). Bodies go to LOG_FILE inside the container, never to
// stdout, so they stay out of CI logs. One JSON line per request and per response:
// {dir, method, path, status, headers, body, bodyEncoding}.
import { appendFileSync } from "node:fs";
import http from "node:http";
import zlib from "node:zlib";

const PORT = 8080;
const UPSTREAM = new URL(process.env.UPSTREAM ?? "http://stub-server:8081");
const LOG_FILE = "/var/log/gateway/bodies.jsonl";
const DECODE = { gzip: zlib.gunzipSync, br: zlib.brotliDecompressSync, deflate: zlib.inflateSync };

// Decoded for logging only (a compressed plaintext would hide the canary); forwarded as received.
function plain(buf, headers) {
  const dec = DECODE[headers["content-encoding"]];
  try {
    return dec ? dec(buf) : buf;
  } catch {
    return buf; // logged as received; the check still sees the raw bytes
  }
}

function log(entry, buf, headers) {
  const bytes = plain(buf, headers);
  const text = new TextDecoder("utf-8", { fatal: true });
  let body, bodyEncoding;
  try {
    body = text.decode(bytes);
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

http
  .createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") return res.end("ok");
    const reqBody = await read(req);
    const entry = { method: req.method, path: req.url };
    log({ dir: "request", ...entry }, reqBody, req.headers);
    const up = http.request(
      { host: UPSTREAM.hostname, port: UPSTREAM.port, method: req.method, path: req.url, headers: req.headers },
      async (upRes) => {
        const resBody = await read(upRes);
        log({ dir: "response", ...entry, status: upRes.statusCode }, resBody, upRes.headers);
        res.writeHead(upRes.statusCode, upRes.headers).end(resBody);
      },
    );
    up.on("error", (e) => {
      console.error(`gateway: upstream error ${e.code ?? "unknown"}`);
      res.writeHead(502).end();
    });
    up.end(reqBody);
  })
  .listen(PORT, () => console.log(`gateway: listening on ${PORT}, upstream ${UPSTREAM.host}`));
