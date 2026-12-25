import type { IncomingMessage, ServerResponse } from "node:http";
import { sendEnvelope } from "./response.ts";
import type { EnvelopeRequest, EnvelopeServer, Opened } from "./seam.ts";

// Not authenticated, and they change what the application answers: with `If-None-Match` or `Range`
// an attacker on the way could test guesses of the body, or cut the response.
const CONDITIONAL = [
  "if-match",
  "if-none-match",
  "if-modified-since",
  "if-unmodified-since",
  "if-range",
  "range",
];

// The method is bound to the envelope, but these headers are not: with one of them an attacker on
// the way could turn a sealed `POST` into a `DELETE`.
const METHOD_OVERRIDE = ["x-http-method-override", "x-http-method", "x-method-override"];

/**
 * Reads and opens the envelope of `req`, and turns the headers of `req` into those of the
 * plaintext request. `target` gives the request target. If the server refuses the request, it is
 * answered here and the result is `undefined`.
 */
export async function openRequest(
  server: EnvelopeServer,
  req: IncomingMessage,
  res: ServerResponse,
  target: () => string,
): Promise<Opened | undefined> {
  const { headers } = req;
  const type = headers["content-type"];
  const length = headers["content-length"];
  const checkHead = (size: number | undefined) => hideErrors(() => server.checkHead(type, size));
  let refused = await checkHead(length === undefined ? undefined : Number(length));
  let body: Buffer | undefined;
  if (!refused) {
    if (req.readableDidRead || req.readableEnded || req.readableEncoding) {
      throw new Error("the request body was read before the EnvelopeQ middleware; mount it first");
    }
    const read = await readBody(req, server.maxEnvelopeSize);
    if (typeof read === "number") {
      refused = await checkHead(read);
      if (!refused) throw new Error("the request body is over maxEnvelopeSize");
    } else {
      body = read;
    }
  }
  if (refused || !body) {
    // The rest of the body is not read, so the connection cannot be used again.
    res.setHeader("Connection", "close");
    if (refused) sendEnvelope(res, refused);
    return undefined;
  }

  const contentType = headers["envelopeq-content-type"];
  const request: Omit<EnvelopeRequest, "target"> = {
    method: req.method ?? "",
    contentType: typeof contentType === "string" ? contentType : "",
    body,
  };
  const result = await hideErrors(() => server.open({ ...request, target: target() }));
  if ("refused" in result) {
    sendEnvelope(res, result.refused);
    return undefined;
  }
  if (request.contentType) headers["content-type"] = request.contentType;
  else delete headers["content-type"];
  headers["content-length"] = String(result.opened.body.length);
  delete headers["transfer-encoding"];
  for (const name of [...CONDITIONAL, ...METHOD_OVERRIDE]) delete headers[name];
  return result.opened;
}

/**
 * Runs code that is not of this package before the response is sealed. Its errors are replaced,
 * because the error handlers answer in plaintext. The stack goes too: Express can print it.
 */
async function hideErrors<T>(run: () => T | Promise<T>): Promise<T> {
  try {
    return await run();
  } catch {
    const message = "the request envelope could not be opened";
    const fixed = { status: 500, statusCode: 500, expose: false };
    throw Object.assign(new Error(message), { stack: message, ...fixed });
  }
}

/** The body, or the number of bytes read when it passes `limit`. It rejects if the client goes. */
async function readBody(req: IncomingMessage, limit: number): Promise<Buffer | number> {
  // One buffer that grows, not a list: a list of one-byte chunks takes far more than `limit`.
  let buffer = Buffer.alloc(Math.min(limit, 16_384));
  let size = 0;
  // Leaving the loop must not destroy the socket: it still has to carry the refusal.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    const end = size + chunk.length;
    if (end > limit) return end;
    if (end > buffer.length) {
      const larger = Buffer.alloc(Math.min(limit, Math.max(end, 2 * buffer.length)));
      buffer.copy(larger, 0, 0, size);
      buffer = larger;
    }
    buffer.set(chunk, size);
    size = end;
  }
  return buffer.subarray(0, size);
}
