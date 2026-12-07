// Stub server: echoes the request body back. Stands in for the server controller until the
// M3 test servers exist. Logs nothing; its output is never scanned.
import http from "node:http";

http
  .createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/healthz") return res.end("ok");
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const type = req.headers["content-type"];
    res.writeHead(200, type ? { "content-type": type } : {}).end(Buffer.concat(chunks));
  })
  .listen(8081);
