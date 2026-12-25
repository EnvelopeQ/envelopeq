/**
 * What the middleware needs from the Node binding. Internal: it is not wired to the binding yet
 * (#27), so only the fake of the tests implements it. It has the shape of `ServerContext` in `core/`.
 *
 * Header values and the target are strings with one character per byte, as Node gives them.
 */
export interface EnvelopeServer {
  /** The largest request body in bytes. */
  readonly maxEnvelopeSize: number;
  /**
   * Steps 1 and 2 of spec 1.3.5 from the headers: the E101 or E102 response, or `undefined` to
   * go on. Called again with the number of bytes read when a body passes the limit.
   */
  checkHead(
    contentType: string | undefined,
    contentLength: number | undefined,
  ): EnvelopeResponse | undefined;
  /** Every other check of spec 1.3.5 and 3.5. It rejects only on an internal error. */
  open(request: EnvelopeRequest): Promise<{ opened: Opened } | { refused: EnvelopeResponse }>;
}

/** The request as the client sent it (spec 1.3.3). */
export interface EnvelopeRequest {
  method: string;
  target: string;
  /** The `EnvelopeQ-Content-Type` value, or the empty string. */
  contentType: string;
  body: Uint8Array;
}

/** A request that passed every check. */
export interface Opened {
  readonly body: Uint8Array;
  /** The verified device ID, absent for an unsigned request. */
  readonly deviceId?: Uint8Array;
  /**
   * Seals the response; called once. A type or status that must not be sent becomes a sealed 500
   * with an empty plaintext, and a failed random source gives the E204 response.
   */
  seal(status: number, contentType: string, plaintext: Uint8Array): EnvelopeResponse;
}

/** A complete response, sent as it is. */
export interface EnvelopeResponse {
  status: number;
  contentType: string;
  /** The `EnvelopeQ-Content-Type` value; absent if the header is not sent. */
  envelopeqContentType?: string;
  body: Uint8Array;
}
