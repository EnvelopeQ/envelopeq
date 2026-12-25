import type { OutgoingHttpHeaders, ServerResponse } from "node:http";
import type { EnvelopeResponse, Opened } from "./seam.ts";

/** The client default of spec 1.4.4. */
export const DEFAULT_MAX_RESPONSE_SIZE = 16_777_216;

// They describe the plaintext or its transfer. An ETag or a digest is a hash of the plaintext, so
// an observer could confirm a guessed body.
const REMOVED = [
  "ETag",
  "Content-MD5",
  "Digest",
  "Content-Digest",
  "Repr-Digest",
  "Unencoded-Digest",
  "Last-Modified",
  "Content-Range",
  "Accept-Ranges",
  "Content-Encoding",
  "Transfer-Encoding",
  "Trailer",
  "EnvelopeQ-Content-Type",
];

/** Sends `envelope` as it is, with the headers already set on `res` that may stay. */
export function sendEnvelope(res: ServerResponse, envelope: EnvelopeResponse): void {
  setEnvelopeHead(res, envelope);
  res.end(envelope.body);
}

function setEnvelopeHead(res: ServerResponse, envelope: EnvelopeResponse): void {
  for (const name of REMOVED) res.removeHeader(name);
  res.statusCode = envelope.status;
  res.statusMessage = ""; // the standard text: one from the application would be readable
  res.setHeader("Content-Type", envelope.contentType);
  if (envelope.envelopeqContentType !== undefined) {
    res.setHeader("EnvelopeQ-Content-Type", envelope.envelopeqContentType);
  }
  res.setHeader("Content-Length", envelope.body.length);
  // Keeps compression and proxies from coding the envelope, which the client refuses (E110).
  const cache = String(res.getHeader("Cache-Control") ?? "");
  if (!/(^|,)\s*no-transform\s*(,|$)/i.test(cache)) {
    res.setHeader("Cache-Control", cache ? `${cache}, no-transform` : "no-transform");
  }
}

type Callback = (error?: Error | null) => void;
type Chunk = string | Uint8Array;

const headersSent = () =>
  Object.assign(new Error("the response has already started"), { code: "ERR_HTTP_HEADERS_SENT" });

/**
 * Replaces the methods of `res` that send something. The body is collected until the application
 * ends the response, then sealed and sent in one piece.
 *
 * The replacements stay for good. A middleware mounted outside can end the response later, and
 * sending can fail, so after the end they still let nothing but the sealed bytes through.
 */
export function sealResponse(res: ServerResponse, opened: Opened, maxResponseSize: number): void {
  // Includes what a middleware mounted outside, such as `compression`, has put on `res`.
  const { writeHead, write, end, setHeader, setHeaders, appendHeader, removeHeader } = res;
  let chunks: Buffer[] = [];
  let size = 0;
  /** The status, once the application has started to answer. */
  let status: number | undefined;
  /** The response envelope, once the application has ended the response. */
  let sealed: { status: number; body: Buffer } | undefined;
  /** True while the envelope is being sent, so that the headers can be set. */
  let sending = false;
  // Private to Node, but `express-session` uses both.
  const internal = res as unknown as { _header: unknown; _implicitHeader: () => void };
  const { _implicitHeader } = internal;
  const nodeHeadersSent = () => Boolean(internal._header);

  const wipe = () => {
    for (const chunk of chunks) chunk.fill(0);
    chunks = [];
  };
  const collect = (chunk: Chunk, encoding: unknown) => {
    if (res.destroyed) return; // nobody gets the response, and `wipe` has already run
    // Always a copy: the application may use its buffer again.
    const copy =
      typeof chunk === "string"
        ? Buffer.from(chunk, typeof encoding === "string" ? (encoding as BufferEncoding) : "utf8")
        : Buffer.from(chunk);
    size += copy.length;
    chunks.push(copy);
    if (size > maxResponseSize) wipe();
  };
  // Through `res`, so that a hook that something mounted later put on `writeHead` runs.
  const start = () => {
    if (status === undefined) res.writeHead(res.statusCode);
  };
  /** Whether `chunk` is a part of the envelope, which has its own memory. */
  const isSealed = (chunk: unknown): chunk is Uint8Array =>
    chunk instanceof Uint8Array && chunk.buffer === sealed?.body.buffer;
  const send = <T>(action: () => T): T => {
    const outer = sending;
    sending = true;
    try {
      return action();
    } finally {
      sending = outer;
    }
  };
  /** Seals what was collected. */
  const seal = (): EnvelopeResponse => {
    const coding = String(res.getHeader("Content-Encoding") ?? "identity").toLowerCase();
    const plaintext = Buffer.concat(chunks);
    wipe();
    try {
      if (size > maxResponseSize || coding !== "identity") {
        return opened.seal(500, "", new Uint8Array());
      }
      // Spec 1.4.1: an empty result uses a status that allows a body.
      if (status === 204 || status === 205) return opened.seal(200, "", new Uint8Array());
      const type = String(res.getHeader("Content-Type") ?? "");
      return opened.seal(status ?? res.statusCode, type, plaintext);
    } finally {
      plaintext.fill(0);
    }
  };

  const replacedWriteHead = (code: number, reason?: unknown, given?: unknown) => {
    // Node calls this when it sends the envelope, which an outer hook can delay.
    if (sealed && !nodeHeadersSent() && reason === undefined && given === undefined) {
      const envelope = sealed;
      res.statusMessage = ""; // the application can have set it after the end
      return send(() => writeHead.call(res, envelope.status));
    }
    if (status !== undefined) throw headersSent();
    setGivenHeaders(res, typeof reason === "string" ? given : (given ?? reason));
    status = code;
    res.statusCode = code;
    return res;
  };
  // The header methods throw once the response has started, as in Node.
  const guard =
    <A extends unknown[], R>(method: (this: ServerResponse, ...args: A) => R) =>
    (...args: A): R => {
      if (status !== undefined && !sending) throw headersSent();
      return method.apply(res, args);
    };

  const replaced = {
    writeHead: replacedWriteHead,
    writeHeader: replacedWriteHead, // Node's old alias
    _implicitHeader: () => (sealed ? _implicitHeader.call(res) : start()),
    write(chunk: Chunk, encoding?: unknown, callback?: unknown) {
      const done = [encoding, callback].find((arg) => typeof arg === "function") as Callback;
      if (sealed) {
        if (isSealed(chunk)) return write.call(res, chunk, "utf8", done);
        refuse(done);
        return true;
      }
      checkChunk(chunk);
      start();
      collect(chunk, encoding);
      if (done) process.nextTick(done);
      return true;
    },
    end(chunk?: unknown, encoding?: unknown, last?: unknown) {
      const done = [chunk, encoding, last].find((arg) => typeof arg === "function") as Callback;
      if (sealed) {
        if (isSealed(chunk)) end.call(res, chunk, "utf8", done);
        else refuse(done);
        return res;
      }
      const hasChunk = chunk !== undefined && chunk !== null && typeof chunk !== "function";
      if (hasChunk) checkChunk(chunk);
      start();
      if (hasChunk) collect(chunk as Chunk, encoding);
      try {
        const envelope = seal();
        const body = Buffer.from(new Uint8Array(envelope.body).buffer);
        sealed = { status: envelope.status, body };
        // Also removes hooks that were put on `res` later: they have run.
        Object.assign(res, replaced);
        send(() => {
          setEnvelopeHead(res, envelope);
          end.call(res, body, "utf8", done);
        });
      } catch (error) {
        sealed ??= { status: 500, body: Buffer.from(new ArrayBuffer(0)) }; // `seal` runs once
        res.destroy();
        throw error;
      }
      return res;
    },
    setHeader: guard(setHeader),
    setHeaders: guard(setHeaders),
    appendHeader: guard(appendHeader),
    removeHeader: guard(removeHeader),
    flushHeaders() {},
    addTrailers() {},
    // 1xx responses cannot be sealed.
    writeContinue() {},
    writeProcessing() {},
    writeEarlyHints(_hints: unknown, callback?: () => void) {
      if (callback) process.nextTick(callback);
    },
  };
  Object.assign(res, replaced);
  Object.defineProperty(res, "headersSent", {
    configurable: true,
    // As without the middleware, an error after the first write closes the connection. While the
    // envelope is sent, an outer hook gets the real value.
    get: () => (sending ? nodeHeadersSent() : status !== undefined),
  });
  res.once("close", wipe);
}

function checkChunk(chunk: unknown): asserts chunk is Chunk {
  if (typeof chunk !== "string" && !(chunk instanceof Uint8Array)) {
    throw new TypeError("a response chunk must be a string or a Uint8Array");
  }
}

function refuse(done: Callback | undefined): void {
  if (done) process.nextTick(done, new Error("the response has already ended"));
}

/** The header argument of `writeHead`: an object, a flat list or a list of pairs. */
function setGivenHeaders(res: ServerResponse, given: unknown): void {
  if (!Array.isArray(given)) {
    for (const [name, value] of Object.entries((given ?? {}) as OutgoingHttpHeaders)) {
      if (value !== undefined) res.setHeader(name, value);
    }
    return;
  }
  // Only pairs are flattened: a value can be a list too.
  const flat = Array.isArray(given[0]) ? given.flat(1) : given;
  for (let i = 0; i < flat.length; i += 2) res.removeHeader(String(flat[i]));
  for (let i = 0; i + 1 < flat.length; i += 2) {
    const value = flat[i + 1];
    res.appendHeader(String(flat[i]), Array.isArray(value) ? value.map(String) : String(value));
  }
}
