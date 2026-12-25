import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { type TestContext, test } from "node:test";
import { fileURLToPath } from "node:url";
import compression from "compression";
import express, { type Express, type RequestHandler, type Response } from "express";
import { type EnvelopeqOptions, envelopeq } from "../src/express.ts";
import { FakeServer, fakeOpen, fakeSeal, problem } from "./fake-server.ts";
import { type Answer, send, sendRaw, serve } from "./http-client.ts";

const CANARY = "canary-4711";

/** An app with the middleware, then `handlers`. `setup` runs before the middleware is mounted. */
async function start(
  t: TestContext,
  handlers: RequestHandler[],
  options: EnvelopeqOptions & { setup?: (app: Express) => void } = {},
): Promise<{ port: number; server: FakeServer }> {
  const { setup, ...rest } = options;
  const server = new FakeServer();
  const app = express().set("env", "test");
  setup?.(app);
  app.use(envelopeq(server, rest), ...handlers);
  return { port: await serve(t, app), server };
}

/** Checks that `answer` is a response envelope without the canary, and opens it. */
function unseal(answer: Answer): { status: number; type: string | undefined; text: string } {
  assert.equal(answer.headers.get("content-type"), "application/envelopeq-response");
  assert.match(answer.headers.get("cache-control") ?? "", /no-transform/);
  assert.equal(answer.raw.includes(CANARY), false, "plaintext on the wire");
  const type = answer.headers.get("envelopeq-content-type");
  return { status: answer.status, type, text: fakeOpen(answer.body).toString() };
}

const never: RequestHandler = () => assert.fail("the application ran");
const ok: RequestHandler = (_req, res) => void res.send("ok");
const empty500 = { status: 500, type: undefined, text: "" };

test("the seam gets the method, target and type as the client sent them", async (t) => {
  const { port, server } = await start(t, [ok]);
  for (const target of ["/a%2Fb?x=1", "/p?", "//a/../b"]) {
    await send(port, "{}", { method: "PATCH", target });
    const { method, target: got, contentType } = server.requests.at(-1) ?? {};
    assert.deepEqual([method, got, contentType], ["PATCH", target, "application/json"]);
  }
  await send(port, "x", { headers: { "EnvelopeQ-Content-Type": undefined } });
  assert.equal(server.requests.at(-1)?.contentType, "");
});

test("a mounted router and a stripped prefix do not change the target", async (t) => {
  const server = new FakeServer();
  const router = express.Router().use(envelopeq(server), ok);
  const target = (req: { originalUrl: string }) => `/gateway${req.originalUrl}`;
  const app = express().use("/api", router).use("/b", envelopeq(server, { target }), ok);
  const port = await serve(t, app);
  await send(port, "{}", { target: "/api/pay?x=1" });
  assert.equal(server.requests.at(-1)?.target, "/api/pay?x=1");
  await send(port, "{}", { target: "/b/pay" });
  assert.equal(server.requests.at(-1)?.target, "/gateway/b/pay");
});

test("a refusal by the headers does not wait for the body", async (t) => {
  const { port, server } = await start(t, [never]);
  const head = (type: string, length: number) =>
    `POST / HTTP/1.1\r\nHost: x\r\nContent-Type: ${type}\r\nContent-Length: ${length}\r\n\r\n`;
  const cases = [
    { request: head("application/json", 10), expected: problem(415, "E101") },
    { request: "GET / HTTP/1.1\r\nHost: x\r\n\r\n", expected: problem(415, "E101") },
    { request: head("application/envelopeq-request", 1025), expected: problem(413, "E102") },
  ];
  for (const { request, expected } of cases) {
    const answer = await sendRaw(port, request);
    assert.equal(answer.status, expected.status);
    assert.equal(answer.headers.get("content-type"), "application/problem+json");
    assert.equal(answer.headers.get("connection"), "close");
    assert.deepEqual(answer.body, expected.body);
  }
  assert.equal(server.requests.length, 0);
});

const CHUNKED =
  "POST / HTTP/1.1\r\nHost: x\r\nContent-Type: application/envelopeq-request\r\n" +
  "EnvelopeQ-Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

test("a chunked body is cut at the limit", async (t) => {
  const { port, server } = await start(t, [never]);
  server.maxEnvelopeSize = 100;
  // 101 bytes and no last chunk: the answer must not wait for the rest.
  const answer = await sendRaw(port, `${CHUNKED}65\r\n${"x".repeat(101)}\r\n`);
  assert.equal(answer.status, 413);
  assert.equal(answer.headers.get("connection"), "close");
  assert.deepEqual(answer.body, problem(413, "E102").body);
  assert.equal(server.requests.length, 0);
});

test("a chunked body within the limit is opened", async (t) => {
  const { port } = await start(t, [(req, res) => void res.json(req.body)]);
  const body = fakeSeal('{"a":1}');
  const parts = [CHUNKED, `${body.length.toString(16)}\r\n`, body, "\r\n0\r\n\r\n"];
  const answer = await sendRaw(port, Buffer.concat(parts.map((part) => Buffer.from(part))));
  assert.equal(unseal(answer).text, '{"a":1}');
});

test("a refusal by the open is written as it is", async (t) => {
  const { port, server } = await start(t, [never]);
  const encrypted = {
    status: 409,
    contentType: "application/envelopeq-response",
    envelopeqContentType: "application/envelopeq-problem+json",
    body: fakeSeal('{"status":409,"code":"E403"}'),
  };
  for (const refused of [problem(400, "E201"), encrypted]) {
    server.refuseWith = refused;
    const answer = await send(port, "{}");
    assert.equal(answer.status, refused.status);
    assert.equal(answer.headers.get("content-type"), refused.contentType);
    assert.equal(answer.headers.get("envelopeq-content-type"), refused.envelopeqContentType);
    assert.deepEqual(answer.body, Buffer.from(refused.body));
  }
});

test("a body that something else has read is a configuration error", async (t) => {
  const errors: string[] = [];
  const server = new FakeServer();
  const app = express().use(express.raw({ type: "*/*" }), envelopeq(server), never);
  app.use(((error, _req, res, _next) => {
    errors.push(error.message);
    res.sendStatus(500);
  }) as express.ErrorRequestHandler);
  assert.equal((await send(await serve(t, app), "{}")).status, 500);
  assert.match(errors[0] ?? "", /before the EnvelopeQ middleware/);
  assert.equal(server.requests.length, 0);
});

test("the application gets the plaintext request", async (t) => {
  const seen: unknown[] = [];
  const record: RequestHandler = (req, res) => {
    const { "content-type": type, "content-length": length } = req.headers;
    seen.push({ body: req.body, type, length, deviceId: req.envelopeq?.deviceId });
    res.send("ok");
  };
  // Parsers mounted later leave the body alone.
  const { port, server } = await start(t, [express.json(), express.raw({ type: "*/*" }), record]);
  const bytes = Buffer.from([0, 255, 128]);
  const device = Buffer.alloc(16, 7);
  const cases: [Uint8Array | string, string | undefined, unknown, Buffer | undefined][] = [
    ['{"a":"č"}', "Application/JSON; charset=utf-8", { a: "č" }, device],
    ["", "application/json", undefined, undefined],
    ["text", "text/plain", Buffer.from("text"), undefined],
    [bytes, undefined, bytes, device],
  ];
  for (const [plaintext, type, body, deviceId] of cases) {
    server.deviceId = deviceId;
    const answer = await send(port, plaintext, { headers: { "EnvelopeQ-Content-Type": type } });
    assert.equal(answer.status, 200);
    const length = String(Buffer.from(plaintext).length);
    assert.deepEqual(seen.pop(), { body, type, length, deviceId });
  }
});

test("invalid JSON is a sealed 400 that has no part of the body", async (t) => {
  const { port, server } = await start(t, [never]);
  for (const plaintext of [`{"${CANARY}`, Buffer.from([0x22, 0xff, 0x22])]) {
    const { status, text } = unseal(await send(port, plaintext));
    assert.equal(status, 400);
    assert.match(text, /not valid JSON/);
    assert.equal(text.includes(CANARY), false);
    assert.ok(server.bodies.at(-1)?.every((byte) => byte === 0));
  }
});

test("every way to answer is sealed", async (t) => {
  const json = "application/json; charset=utf-8";
  const html = "text/html; charset=utf-8";
  const cases: [string, (res: Response) => void, number, string | undefined, string][] = [
    ["json", (res) => res.status(201).json({ c: CANARY }), 201, json, `{"c":"${CANARY}"}`],
    ["send", (res) => res.send(CANARY), 200, html, CANARY],
    ["empty", (res) => res.end(), 200, undefined, ""],
    ["encoding", (res) => res.end("6869", "hex"), 200, undefined, "hi"],
    [
      "parts",
      (res) => {
        res.writeHead(202, "Fine", { "Content-Type": "text/plain", "Content-Length": 22 });
        res.write(CANARY);
        res.write(Buffer.from(CANARY), () => res.end());
      },
      202,
      "text/plain",
      CANARY + CANARY,
    ],
    [
      "raw header list",
      (res) => res.writeHead(200, ["Content-Type", "text/a", "X-A", "1"]).end(CANARY),
      200,
      "text/a",
      CANARY,
    ],
    ["204", (res) => res.status(204).end(), 200, undefined, ""],
    ["205", (res) => res.status(205).end(), 200, undefined, ""],
  ];
  let respond: (res: Response) => void = () => {};
  const { port, server } = await start(t, [(_req, res) => respond(res)]);
  for (const [name, answer, status, type, text] of cases) {
    respond = answer;
    assert.deepEqual(unseal(await send(port, "{}")), { status, type, text }, name);
    const wiped = server.sealed.at(-1)?.every((byte) => byte === 0);
    assert.ok(wiped, `${name}: the plaintext is overwritten`);
  }
});

test("an error of the application is sealed", async (t) => {
  const fail: RequestHandler = () => {
    throw Object.assign(new Error(CANARY), { status: 418 });
  };
  const { port } = await start(t, [fail]);
  const { status, text } = unseal(await send(port, "{}"));
  assert.equal(status, 418);
  assert.ok(text.includes(CANARY));
});

test("an error after the first write closes the connection", async (t) => {
  const fail: RequestHandler = (_req, res) => {
    res.write(CANARY);
    assert.equal(res.headersSent, true);
    assert.throws(() => res.writeHead(200), { code: "ERR_HTTP_HEADERS_SENT" });
    throw new Error("late");
  };
  const { port } = await start(t, [fail]);
  await assert.rejects(send(port, "{}"), /closed|ECONNRESET/);
});

test("headers that describe the plaintext are removed", async (t) => {
  const removed = {
    ETag: '"x"',
    "Content-MD5": "x",
    Digest: "x",
    "Content-Digest": "x",
    "Repr-Digest": "x",
    "Unencoded-Digest": "x",
    "Last-Modified": "x",
    "Content-Range": "x",
    "Accept-Ranges": "bytes",
    Trailer: "X-T",
  };
  const answerAll: RequestHandler = (_req, res) => {
    res.set(removed).set({ "Cache-Control": "no-store", "X-Kept": "1" });
    res.statusMessage = CANARY;
    res.addTrailers({ "X-T": CANARY });
    res.send(CANARY);
  };
  const { port } = await start(t, [answerAll]);
  const answer = await send(port, "{}");
  assert.equal(unseal(answer).text, CANARY);
  for (const name of Object.keys(removed)) {
    assert.equal(answer.headers.has(name.toLowerCase()), false, name);
  }
  assert.equal(answer.headers.get("x-kept"), "1");
  assert.equal(answer.headers.get("cache-control"), "no-store, no-transform");
});

test("a response that must not be sent becomes an empty 500", async (t) => {
  const write = (res: Response, size: number) => res.write("x".repeat(size));
  const cases: [string, (res: Response) => void][] = [
    ["problem type", (res) => res.type("application/envelopeq-problem+json").end(CANARY)],
    [
      "control byte in the type",
      (res) => res.writeHead(200, { "Content-Type": "a\tb" }).end(CANARY),
    ],
    ["304", (res) => res.status(304).end()],
    ["too large", (res) => res.end("x".repeat(101))],
    ["too large in parts", (res) => write(res, 60) && write(res, 41) && res.end()],
    ["compressed", (res) => res.set("Content-Encoding", "gzip").end(CANARY)],
  ];
  let respond: (res: Response) => void = () => {};
  const { port } = await start(t, [(_req, res) => respond(res)], { maxResponseSize: 100 });
  for (const [name, answer] of cases) {
    respond = answer;
    const got = await send(port, "{}");
    assert.deepEqual(unseal(got), empty500, name);
    assert.equal(got.headers.has("content-encoding"), false, name);
  }
  respond = (res) => res.end("x".repeat(100));
  assert.equal(unseal(await send(port, "{}")).status, 200);
});

test("nothing is sent before the sealed response", async (t) => {
  const early: RequestHandler = (_req, res) => {
    res.writeContinue();
    res.writeProcessing();
    res.writeEarlyHints({ link: `</${CANARY}>; rel=preload` });
    res.flushHeaders();
    res.status(201).send("ok");
  };
  const { port } = await start(t, [early]);
  const answer = await send(port, "{}");
  assert.equal(unseal(answer).status, 201);
  assert.equal(answer.raw.toString("latin1").split("HTTP/1.1").length, 2);
});

test("compression leaves the envelope alone outside, and is refused inside", async (t) => {
  const always = () => compression({ threshold: 0, filter: () => true });
  const headers = { "Accept-Encoding": "gzip" };
  const text: RequestHandler = (_req, res) => void res.send(CANARY.repeat(100));

  const outside = await start(t, [text], { setup: (app) => app.use(always()) });
  const answer = await send(outside.port, "{}", { headers });
  assert.equal(unseal(answer).text, CANARY.repeat(100));
  assert.equal(answer.headers.has("content-encoding"), false);

  const parts: RequestHandler = (_req, res) => {
    res.write(CANARY);
    res.end(CANARY);
  };
  const inside = await start(t, [always(), parts]);
  assert.deepEqual(unseal(await send(inside.port, "{}", { headers })), empty500);
  // Without an accepted coding it changes nothing.
  assert.equal(unseal(await send(inside.port, "{}")).text, CANARY + CANARY);
});

test("a hook on `end` that sends the headers first, as express-session does, works", async (t) => {
  const hook: RequestHandler = (_req, res, next) => {
    const raw = res as unknown as { _header: unknown; _implicitHeader: () => void };
    const end = res.end;
    res.end = ((...args: Parameters<typeof end>) => {
      if (!raw._header) raw._implicitHeader();
      return end.apply(res, args);
    }) as typeof end;
    next();
  };
  const parts: RequestHandler = (_req, res) => {
    res.write(CANARY);
    res.end(CANARY);
  };
  const { port } = await start(t, [hook, parts]);
  assert.equal(unseal(await send(port, "{}")).text, CANARY + CANARY);
});

test("a failed random source gives the E204 response", async (t) => {
  const { port, server } = await start(t, [(_req, res) => void res.json({ c: CANARY })]);
  server.randomFails = true;
  const answer = await send(port, "{}");
  assert.equal(answer.status, 500);
  assert.equal(answer.headers.get("content-type"), "application/problem+json");
  assert.equal(answer.headers.has("envelopeq-content-type"), false);
  assert.deepEqual(answer.body, problem(500, "E204").body);
});

test("a file is sent through the envelope", async (t) => {
  const file = fileURLToPath(import.meta.url);
  const { port } = await start(t, [(_req, res) => res.sendFile(file)]);
  assert.equal(unseal(await send(port, "{}")).text, readFileSync(file, "utf8"));
});

/** The first `end` waits before the rest of the chain ends, as `express-session` outside does. */
const slowEnd: RequestHandler = (_req, res, next) => {
  const end = res.end;
  let ended = false;
  res.end = ((...args: Parameters<typeof end>) => {
    if (ended) return end.apply(res, args);
    ended = true;
    setTimeout(() => end.apply(res, args), 30);
    return res;
  }) as typeof end;
  next();
};

test("what the application does after the end never reaches the socket", async (t) => {
  const errors: unknown[] = [];
  const late: RequestHandler = (_req, res) => {
    res.end("ok");
    assert.equal(res.headersSent, true);
    res.write(CANARY, (error) => errors.push(error?.message));
    res.end(CANARY, () => {});
    res.flushHeaders();
    res.statusMessage = CANARY;
    assert.throws(() => res.setHeader("X-Late", CANARY), { code: "ERR_HTTP_HEADERS_SENT" });
    assert.throws(() => res.writeHead(200, { "X-Late": CANARY }), {
      code: "ERR_HTTP_HEADERS_SENT",
    });
  };
  const { port } = await start(t, [late], { setup: (app) => app.use(slowEnd) });
  assert.deepEqual(unseal(await send(port, "{}")), { status: 200, type: undefined, text: "ok" });
  assert.deepEqual(errors, ["the response has already ended"]);
});

test("a failure while the envelope is sent closes the connection", async (t) => {
  // An outer hook that throws once, and an error handler that does not check `headersSent`.
  const throwOnce: RequestHandler = (_req, res, next) => {
    const { writeHead } = res;
    res.writeHead = (() => {
      res.writeHead = writeHead;
      throw new Error("hook");
    }) as typeof writeHead;
    next();
  };
  const server = new FakeServer();
  const app = express().use(throwOnce, envelopeq(server), (_req, res) => void res.end("ok"));
  app.use(((_error, _req, res, _next) => void res.end(CANARY)) as express.ErrorRequestHandler);
  await assert.rejects(send(await serve(t, app), "{}"), /closed|ECONNRESET/);
});

test("a seal that throws closes the connection and is not called again", async (t) => {
  let calls = 0;
  const server = new FakeServer();
  server.open = async () => ({
    opened: {
      body: Buffer.alloc(0),
      seal: () => {
        calls += 1;
        throw new Error("internal");
      },
    },
  });
  const app = express().use(envelopeq(server), (_req, res) => void res.end("ok"));
  app.use(((_error, _req, res, _next) => void res.end(CANARY)) as express.ErrorRequestHandler);
  await assert.rejects(send(await serve(t, app), "{}"), /closed|ECONNRESET/);
  assert.equal(calls, 1);
});

test("writeHeader, the alias of writeHead, sends nothing early", async (t) => {
  const alias: RequestHandler = (_req, res) => {
    const raw = res as unknown as { writeHeader: (status: number) => void };
    raw.writeHeader(202);
    res.end(CANARY);
  };
  const { port } = await start(t, [alias]);
  const answer = await send(port, "{}");
  assert.deepEqual(unseal(answer), { status: 202, type: undefined, text: CANARY });
});

test("writeHead takes the header forms of Node", async (t) => {
  let headers: unknown;
  const { port } = await start(t, [
    (_req, res) => {
      res.writeHead(201, headers as string[]);
      assert.equal(res.statusCode, 201);
      assert.throws(() => res.type("html"), { code: "ERR_HTTP_HEADERS_SENT" });
      res.end();
    },
  ]);
  const cookies = ["a=1", "b=2"];
  for (headers of [
    ["Set-Cookie", cookies, "X-A", "1"],
    [
      ["Set-Cookie", cookies],
      ["X-A", "1"],
    ],
    { "Set-Cookie": cookies, "X-A": 1 },
  ]) {
    const answer = await send(port, "{}");
    assert.equal(unseal(answer).status, 201);
    assert.equal(answer.headers.get("x-a"), "1");
    assert.match(answer.raw.toString("latin1"), /a=1\r\n[^\r]*b=2\r\n/);
  }
});

test("a chunk of a wrong type throws before the response starts", async (t) => {
  const { port } = await start(t, [(_req, res) => void res.end(123)]);
  assert.equal(unseal(await send(port, "{}")).status, 500);
});

test("conditional and range headers do not reach the application", async (t) => {
  // They are not authenticated: with If-None-Match an attacker could test guesses of the body.
  const text = "0123456789";
  const { port } = await start(t, [(_req, res) => void res.send(text)]);
  const plain = await serve(
    t,
    express().use(((_req, res) => void res.send(text)) as RequestHandler),
  );
  const get = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
  const etag = (await sendRaw(plain, get)).headers.get("etag");
  assert.ok(etag);
  const guess = await send(port, "", { method: "GET", headers: { "If-None-Match": etag } });
  assert.equal(unseal(guess).text, text);

  const file = fileURLToPath(import.meta.url);
  const files = await start(t, [(_req, res) => res.sendFile(file)]);
  for (const headers of [
    { Range: "bytes=0-3" },
    { "If-None-Match": "*" },
    { "If-Match": '"x"' },
    { "If-Modified-Since": "Fri, 01 Jan 2100 00:00:00 GMT" },
    { "If-Unmodified-Since": "Thu, 01 Jan 1970 00:00:01 GMT" },
  ]) {
    const answer = unseal(await send(files.port, "{}", { headers }));
    assert.equal(answer.status, 200);
    assert.equal(answer.text, readFileSync(file, "utf8"));
  }
});

test("a body in many small chunks is put together", async (t) => {
  const { port, server } = await start(t, [ok]);
  server.maxEnvelopeSize = 60_000;
  const body = fakeSeal(Buffer.alloc(50_000, "ab"));
  const small = [...body].map((byte) => Buffer.from([0x31, 13, 10, byte, 13, 10]));
  const head = CHUNKED.replace("application/json", "text/plain");
  await sendRaw(port, Buffer.concat([Buffer.from(head), ...small, Buffer.from("0\r\n\r\n")]));
  assert.ok(body.equals(server.requests[0]?.body ?? Buffer.alloc(0)));
});

test("an override of the method does not reach the application", async (t) => {
  // The method is bound to the envelope; these headers are not.
  let seen: string[] = [];
  const { port } = await start(t, [
    (req, res) => {
      seen = Object.keys(req.headers);
      res.send("ok");
    },
  ]);
  const names = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];
  const headers = Object.fromEntries(names.map((name) => [name, "DELETE"]));
  assert.equal(unseal(await send(port, "{}", { headers })).status, 200);
  assert.ok(seen.includes("content-type"));
  for (const name of names) assert.equal(seen.includes(name.toLowerCase()), false, name);
});

test("a hook on `writeHead` mounted inside, as on-headers does, can set a header", async (t) => {
  const hook: RequestHandler = (_req, res, next) => {
    const { writeHead } = res;
    res.writeHead = ((...args: Parameters<typeof writeHead>) => {
      res.setHeader("Set-Cookie", "session=1");
      return writeHead.apply(res, args);
    }) as typeof writeHead;
    next();
  };
  let respond: (res: Response) => void = () => {};
  const { port } = await start(t, [hook, (_req, res) => respond(res)]);
  const cases: [string, (res: Response) => void][] = [
    ["end", (res) => void res.end(CANARY)],
    ["write and end", (res) => void (res.write(CANARY) && res.end())],
  ];
  for (const [name, answer] of cases) {
    respond = answer;
    const got = await send(port, "{}");
    assert.equal(unseal(got).text, CANARY, name);
    assert.equal(got.headers.get("set-cookie"), "session=1", name);
  }
});

test("an internal error before the seal is not described in the response", async (t) => {
  const fail = (): never => {
    throw Object.assign(new Error(CANARY), { status: 418 });
  };
  const tooLong = `${CHUNKED}65\r\n${"x".repeat(101)}\r\n0\r\n\r\n`;
  const cases: Record<string, (server: FakeServer) => EnvelopeqOptions> = {
    open: (server) => {
      server.open = async () => fail();
      return {};
    },
    target: () => ({ target: fail }),
    "checkHead for the headers": (server) => {
      server.checkHead = fail;
      return {};
    },
    "checkHead for the bytes read": (server) => {
      server.maxEnvelopeSize = 100;
      server.checkHead = (_type, length) => (length === undefined ? undefined : fail());
      return {};
    },
  };
  for (const [name, setup] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const seen: unknown[] = [];
      const server = new FakeServer();
      // Without `env: "test"`, the default handler of Express answers with the stack.
      const app = express()
        .set("env", "development")
        .use(envelopeq(server, setup(server)), never);
      app.use(((error, _req, _res, next) => {
        const { message, stack, cause } = error;
        seen.push({ ...error, message, stack, cause });
        next(error);
      }) as express.ErrorRequestHandler);
      // The default handler also logs the error, possibly after the answer.
      const logged = new Promise((resolve) => t.mock.method(console, "error", resolve));
      const port = await serve(t, app);
      const chunked = name === "checkHead for the bytes read";
      const answer = await (chunked ? sendRaw(port, tooLong) : send(port, "{}"));
      await logged;
      assert.equal(answer.status, 500);
      assert.equal(answer.raw.includes(CANARY), false);
      const message = "the request envelope could not be opened";
      const fixed = { message, stack: message, cause: undefined };
      assert.deepEqual(seen, [{ status: 500, statusCode: 500, expose: false, ...fixed }]);
    });
  }
});

test("the application does not run if the open fails or the client leaves", async (t) => {
  let resolve: (value: string) => void = () => {};
  const promise = new Promise<string>((done) => {
    resolve = done;
  });
  const server = new FakeServer();
  const app = express().use(envelopeq(server), never);
  app.use(((error, _req, res, _next) => {
    if (res.destroyed) resolve(error.code);
    else res.status(500).end();
  }) as express.ErrorRequestHandler);
  const port = await serve(t, app);
  server.open = () => Promise.reject(new Error("internal"));
  assert.equal((await send(port, "{}")).status, 500);

  const socket = connect(port, "127.0.0.1");
  socket.write(`${CHUNKED}3\r\nabc\r\n`, () => setTimeout(() => socket.destroy(), 20));
  assert.equal(await promise, "ECONNRESET");
});

test("nothing is collected after the client has left", async (t) => {
  let resolve = () => {};
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  const late: RequestHandler = (_req, res) => {
    res.write(CANARY);
    res.once("close", () => {
      res.write(CANARY);
      res.end(CANARY);
      resolve();
    });
  };
  const { port, server } = await start(t, [late]);
  const gone = connect(port, "127.0.0.1");
  const body = fakeSeal("");
  gone.write(`${CHUNKED}${body.length.toString(16)}\r\n`);
  gone.write(Buffer.concat([body, Buffer.from("\r\n0\r\n\r\n")]));
  setTimeout(() => gone.destroy(), 50);
  await promise;
  assert.deepEqual(
    server.sealed.map((plaintext) => plaintext.length),
    [0],
  );
});

test("maxResponseSize must be a whole number", () => {
  for (const maxResponseSize of [-1, 1.5, Number.NaN]) {
    assert.throws(() => envelopeq(new FakeServer(), { maxResponseSize }), TypeError);
  }
});
