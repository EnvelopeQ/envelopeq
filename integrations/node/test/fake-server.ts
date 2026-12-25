import type { EnvelopeRequest, EnvelopeResponse, EnvelopeServer, Opened } from "../src/seam.ts";

const MARK = Buffer.from("fake-envelope:");

/** A reversible stand-in for encryption, so that plaintext on the wire is noticed. */
export const fakeSeal = (plaintext: Uint8Array | string): Buffer =>
  Buffer.concat([MARK, Buffer.from(plaintext).map((byte) => byte ^ 0xff)]);

export function fakeOpen(envelope: Uint8Array): Buffer {
  const bytes = Buffer.from(envelope);
  if (!bytes.subarray(0, MARK.length).equals(MARK)) throw new Error("not a fake envelope");
  return Buffer.from(bytes.subarray(MARK.length).map((byte) => byte ^ 0xff));
}

export const problem = (status: number, code: string): EnvelopeResponse => ({
  status,
  contentType: "application/problem+json",
  body: Buffer.from(JSON.stringify({ status, code })),
});

/** Answers like `ServerContext` in `core/`, without cryptography, and records its input. */
export class FakeServer implements EnvelopeServer {
  maxEnvelopeSize = 1024;
  deviceId: Uint8Array | undefined;
  refuseWith: EnvelopeResponse | undefined;
  randomFails = false;
  readonly requests: EnvelopeRequest[] = [];
  /** The bodies given to the middleware. */
  readonly bodies: Uint8Array[] = [];
  /** The plaintext buffers given to `seal`. */
  readonly sealed: Uint8Array[] = [];

  checkHead(contentType: string | undefined, contentLength = 0): EnvelopeResponse | undefined {
    if (contentType !== "application/envelopeq-request") return problem(415, "E101");
    return contentLength > this.maxEnvelopeSize ? problem(413, "E102") : undefined;
  }

  async open(
    request: EnvelopeRequest,
  ): Promise<{ opened: Opened } | { refused: EnvelopeResponse }> {
    this.requests.push(request);
    if (this.refuseWith) return { refused: this.refuseWith };
    const body = fakeOpen(request.body);
    this.bodies.push(body);
    const seal = this.#seal.bind(this);
    return { opened: { body, seal, ...(this.deviceId && { deviceId: this.deviceId }) } };
  }

  #seal(status: number, contentType: string, plaintext: Uint8Array): EnvelopeResponse {
    this.sealed.push(plaintext);
    if (this.randomFails) return problem(500, "E204");
    const sendable =
      contentType !== "application/envelopeq-problem+json" &&
      contentType.length <= 256 &&
      ![...contentType].some((char) => char < " " || char === "\x7f") &&
      status >= 200 &&
      status <= 599 &&
      ![204, 205, 304].includes(status);
    return {
      status: sendable ? status : 500,
      contentType: "application/envelopeq-response",
      ...(sendable && contentType !== "" && { envelopeqContentType: contentType }),
      body: fakeSeal(sendable ? plaintext : ""),
    };
  }
}
