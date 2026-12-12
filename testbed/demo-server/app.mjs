// Demo bank API for the testbed, without the SDK. It follows the demo API contract of T2.11
// (#22), shared with the Android demo-bank app. createApp has no `listen`, so tests and the T3.5 middleware
// can wrap it. Logs one line per request (method, path, status, duration) and never a body, a
// query, a header, the PIN or a payment reference. Errors are {code, message} with a fixed
// message per code; nothing in a response or a log echoes input.
import { randomUUID, timingSafeEqual } from "node:crypto";
import express from "express";

/** Fixed message per error code (demo API contract). */
const ERRORS = {
  invalid_request: [400, "The request is not valid."],
  unknown_account: [404, "The account does not exist."],
  not_found: [404, "Not found."],
  method_not_allowed: [405, "Method not allowed."],
  payload_too_large: [413, "The request body is too large."],
  unsupported_media_type: [415, "The request body must be application/json."],
  currency_mismatch: [422, "The currency does not match the account."],
  insufficient_funds: [422, "The account balance is too low."],
  internal_error: [500, "Internal error."],
};

/** body-parser error types and the code each maps to. Anything else is internal_error. */
const PARSER_ERRORS = {
  "entity.parse.failed": "invalid_request",
  "entity.too.large": "payload_too_large",
  "encoding.unsupported": "unsupported_media_type",
  "charset.unsupported": "unsupported_media_type",
};

const SEED = [
  { id: "acc-1", name: "Checking", balanceMinor: 125000, currency: "EUR" },
  { id: "acc-2", name: "Savings", balanceMinor: 500000, currency: "EUR" },
];

const PAYMENT_FIELDS = ["amountMinor", "currency", "fromAccountId", "reference", "toIban"];
const CURRENCY = /^[A-Z]{3}$/;
const IBAN = /^[A-Za-z]{2}[A-Za-z0-9]{13,32}$/;
const MAX_REFERENCE = 140;

/** Thrown by route code; the error handler turns it into the {code, message} answer. */
class DemoError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

function send(res, code) {
  const [status, message] = ERRORS[code];
  res.status(status).json({ code, message });
}

// hasExactly(body, keys): body is a plain object with exactly these keys (sorted).
const hasExactly = (body, keys) =>
  body !== null &&
  typeof body === "object" &&
  !Array.isArray(body) &&
  Object.keys(body).sort().join() === keys.join();

function validPayment(b) {
  return (
    hasExactly(b, PAYMENT_FIELDS) &&
    typeof b.fromAccountId === "string" &&
    typeof b.toIban === "string" &&
    IBAN.test(b.toIban) &&
    Number.isSafeInteger(b.amountMinor) &&
    b.amountMinor > 0 &&
    typeof b.currency === "string" &&
    CURRENCY.test(b.currency) &&
    typeof b.reference === "string" &&
    b.reference.length <= MAX_REFERENCE
  );
}

/**
 * Builds the demo API app.
 * @param {{pin: string, log: (line: string) => void}} options the demo PIN (synthetic test
 *   data) and the sink for request log lines.
 * @returns {import("express").Express}
 * @example
 * createApp({ pin: "1234", log: console.log }).listen(8082);
 */
export function createApp({ pin, log }) {
  const pinBytes = Buffer.from(pin, "utf8");
  const accounts = new Map(SEED.map((a) => [a.id, { ...a }]));
  const app = express();
  app.disable("x-powered-by");
  app.disable("etag");

  // Request log: path without the query, never a body or a header.
  app.use((req, res, next) => {
    const start = process.hrtime.bigint();
    res.on("finish", () => {
      const ms = (process.hrtime.bigint() - start) / 1_000_000n;
      log(`${req.method} ${req.path} ${res.statusCode} ${ms}ms`);
    });
    next();
  });

  app.get("/healthz", (_req, res) => res.type("text/plain").send("ok"));

  // Every POST body must be JSON (charset allowed) and at most 16 KiB.
  app.use((req, _res, next) => {
    if (req.method === "POST" && !req.is("application/json")) throw new DemoError("unsupported_media_type");
    next();
  });
  app.use(express.json({ limit: "16kb", type: "application/json" }));

  app
    .route("/accounts")
    .get((_req, res) => res.json({ accounts: [...accounts.values()].map((a) => ({ ...a })) }))
    .all(() => {
      throw new DemoError("method_not_allowed");
    });

  app
    .route("/payments")
    .post((req, res) => {
      const p = req.body;
      if (!validPayment(p)) throw new DemoError("invalid_request");
      const account = accounts.get(p.fromAccountId);
      if (!account) throw new DemoError("unknown_account");
      if (account.currency !== p.currency) throw new DemoError("currency_mismatch");
      if (account.balanceMinor < p.amountMinor) throw new DemoError("insufficient_funds");
      account.balanceMinor -= p.amountMinor;
      res.status(201).json({ paymentId: randomUUID(), status: "accepted" });
    })
    .all(() => {
      throw new DemoError("method_not_allowed");
    });

  app
    .route("/pin/verify")
    .post((req, res) => {
      if (!hasExactly(req.body, ["pin"]) || typeof req.body.pin !== "string") {
        throw new DemoError("invalid_request");
      }
      const given = Buffer.from(req.body.pin, "utf8");
      const verified = given.length === pinBytes.length && timingSafeEqual(given, pinBytes);
      res.json({ verified });
    })
    .all(() => {
      throw new DemoError("method_not_allowed");
    });

  app.use(() => {
    throw new DemoError("not_found");
  });

  // Last middleware, always ends the response, so Express's default handler (which prints
  // err.stack) is never reached. Never logs err.message or err.stack: a JSON SyntaxError
  // message quotes part of the body.
  app.use((err, _req, res, _next) => {
    let code = "internal_error";
    if (err instanceof DemoError) code = err.code;
    else if (typeof err?.type === "string" && Object.hasOwn(PARSER_ERRORS, err.type)) code = PARSER_ERRORS[err.type];
    if (res.headersSent) {
      res.destroy();
      return;
    }
    send(res, code);
  });

  return app;
}
