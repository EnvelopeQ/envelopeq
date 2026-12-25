import type { Request, RequestHandler } from "express";
import { openRequest } from "./request.ts";
import { DEFAULT_MAX_RESPONSE_SIZE, sealResponse } from "./response.ts";
import type { EnvelopeServer } from "./seam.ts";

declare global {
  namespace Express {
    interface Request {
      /** Set by the EnvelopeQ middleware for a request that passed every check. */
      envelopeq?: {
        /** The verified 16-byte device ID, absent for an unsigned request. */
        deviceId?: Uint8Array;
      };
    }
  }
}

/** Options of {@link envelopeq}. */
export interface EnvelopeqOptions {
  /** The largest response body in bytes, before sealing. The default is 16777216. */
  maxResponseSize?: number;
  /**
   * Gives the request target as the client sent it (spec 1.3.3), for a server behind a gateway
   * that changes the path. The default is `req.originalUrl`. Compute it from `req.originalUrl`,
   * for example by adding a fixed prefix, and never from a header: whoever sets that header could
   * send an envelope sealed for one route to another.
   */
  target?: (req: Request) => string;
}

/**
 * Express 5 middleware that opens the request envelope and seals the response. Mount it before
 * everything that reads the body. It sets `req.body` itself: the parsed value for
 * `application/json` (`undefined` if the body is empty), otherwise a `Buffer`.
 *
 * Every request without an envelope is refused with E101, so mount routes that take plain requests
 * outside it.
 *
 * @example
 * app.use("/api", envelopeq(server), api);
 */
export function envelopeq(server: EnvelopeServer, options: EnvelopeqOptions = {}): RequestHandler {
  const { maxResponseSize = DEFAULT_MAX_RESPONSE_SIZE, target = (req) => req.originalUrl } =
    options;
  if (!Number.isSafeInteger(maxResponseSize) || maxResponseSize < 0) {
    throw new TypeError("maxResponseSize must be a whole number, 0 or more");
  }
  // Express 5 passes a rejection to the error handlers.
  return async (req, res, next) => {
    const opened = await openRequest(server, req, res, () => target(req));
    if (!opened) return;
    sealResponse(res, opened, maxResponseSize);
    const { body, deviceId } = opened;
    req.envelopeq = deviceId ? { deviceId } : {};
    req.body = isJson(req.headers["content-type"])
      ? parseJson(body)
      : Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    next();
  };
}

const isJson = (type = "") => type.split(";")[0]?.trim().toLowerCase() === "application/json";

/** Parses `body` and overwrites it. The error has no part of it. */
function parseJson(body: Uint8Array): unknown {
  if (body.length === 0) return undefined;
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    const error = new Error("the request body is not valid JSON");
    throw Object.assign(error, { status: 400, statusCode: 400, expose: true });
  } finally {
    body.fill(0);
  }
}
