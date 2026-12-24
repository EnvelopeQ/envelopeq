// Checked by `tsc`, never run: the declarations under `strict`, as an application uses them.
import {
  type EnvelopeResponse,
  EnvelopeServer,
  type EnvelopeServerOptions,
  type Refusal,
} from "@envelopeq/node";

/** The signature of `RedisReplayGuard` in integrations/node. */
declare class RedisReplayGuard {
  insert(
    service: Uint8Array,
    partition: "unsigned" | Uint8Array,
    requestId: Uint8Array,
    expiresAt: number,
  ): Promise<"inserted" | "present" | "unavailable">;
}
declare const guard: RedisReplayGuard;
declare const bytes: Uint8Array;

const options: EnvelopeServerOptions = {
  service: "api.example",
  keys: [
    {
      suite: "XWingSha256Aes256Gcm",
      publicKey: bytes,
      privateKey: bytes,
      keyId: bytes,
      acceptUntil: 1_800_000_000,
    },
  ],
  replayGuard: guard,
  deviceKeys: async (service: Uint8Array, deviceId: Uint8Array) =>
    service.length === deviceId.length ? { ecdsa: bytes, mldsa: bytes } : undefined,
  clock: () => 1_800_000_000,
  policy: { maxEnvelopeSize: 8192 },
};

const server = new EnvelopeServer(options);
const size: number = server.maxEnvelopeSize;
const refusal: Refusal | undefined = server.checkHead("application/json", size);
const response: EnvelopeResponse | undefined = refusal?.response;
export const type: string | undefined = response?.envelopeqContentType;

// @ts-expect-error: the size is read only.
server.maxEnvelopeSize = 1;
// @ts-expect-error: a server without a replay guard does not start.
new EnvelopeServer({ service: "api.example", keys: [] });
// @ts-expect-error: a guard has to answer.
const silent: EnvelopeServerOptions = { ...options, replayGuard: { insert: () => {} } };

export { silent };
