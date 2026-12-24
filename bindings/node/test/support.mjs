// What the tests of the server share: the keys, devices and envelopes of request.json.
import { readFileSync } from "node:fs";

export const vectors = JSON.parse(
  readFileSync(new URL("../../../test-vectors/v1/request.json", import.meta.url), "utf8"),
);
export const bytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
export const REQUEST_TYPE = "application/envelopeq-request";
/** Stands for a secret: no error message and no result may contain it. */
export const CANARY = "canary-5f1d";

export const key = (changes = {}) => {
  const [k] = vectors.server.keys;
  return {
    suite: "XWingSha256Aes256Gcm",
    publicKey: bytes(k.public_key),
    privateKey: bytes(k.private_key),
    keyId: bytes(k.key_id),
    acceptUntil: vectors.server.now,
    ...changes,
  };
};
export const options = (changes = {}) => ({
  service: vectors.service,
  keys: [key()],
  replayGuard: { insert: async () => "inserted" },
  deviceKeys: async () => undefined,
  ...changes,
});
