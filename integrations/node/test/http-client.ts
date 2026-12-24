import { once } from "node:events";
import { createServer, type RequestListener } from "node:http";
import { type AddressInfo, connect } from "node:net";
import type { TestContext } from "node:test";
import { fakeSeal } from "./fake-server.ts";

export interface Answer {
  status: number;
  headers: Map<string, string>;
  body: Buffer;
  /** Every byte the server sent. */
  raw: Buffer;
}

/** Serves `listener` on a free port of 127.0.0.1 until the test ends. */
export async function serve(t: TestContext, listener: RequestListener): Promise<number> {
  const server = createServer(listener).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return (server.address() as AddressInfo).port;
}

/** Sends exactly these bytes and reads one response, which must have a `Content-Length`. */
export async function sendRaw(port: number, bytes: Uint8Array | string): Promise<Answer> {
  const socket = connect(port, "127.0.0.1");
  socket.setTimeout(5000, () => socket.destroy(new Error("no complete response in 5 seconds")));
  socket.write(bytes);
  let raw = Buffer.alloc(0);
  try {
    for await (const chunk of socket) {
      raw = Buffer.concat([raw, chunk]);
      const end = raw.indexOf("\r\n\r\n");
      if (end < 0) continue;
      const [first = "", ...lines] = raw.toString("latin1", 0, end).split("\r\n");
      const headers = new Map(
        lines.map((line): [string, string] => {
          const colon = line.indexOf(":");
          return [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()];
        }),
      );
      const body = raw.subarray(end + 4);
      if (body.length < Number(headers.get("content-length"))) continue;
      return { status: Number(first.split(" ")[1]), headers, body, raw };
    }
  } finally {
    socket.destroy();
  }
  throw new Error("the connection closed without a complete response");
}

/** Sends `plaintext` in a fake envelope. A header set to `undefined` is left out. */
export function send(
  port: number,
  plaintext: Uint8Array | string,
  options: { method?: string; target?: string; headers?: Record<string, string | undefined> } = {},
): Promise<Answer> {
  const body = fakeSeal(plaintext);
  const headers = {
    Host: "localhost",
    "Content-Type": "application/envelopeq-request",
    "EnvelopeQ-Content-Type": "application/json",
    "Content-Length": String(body.length),
    ...options.headers,
  };
  const lines = Object.entries(headers).flatMap(([k, v]) => (v === undefined ? [] : `${k}: ${v}`));
  const head = [`${options.method ?? "POST"} ${options.target ?? "/"} HTTP/1.1`, ...lines, "", ""];
  return sendRaw(port, Buffer.concat([Buffer.from(head.join("\r\n"), "latin1"), body]));
}
