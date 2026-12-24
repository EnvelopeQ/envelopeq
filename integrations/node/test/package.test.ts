import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

// The package by its own name, so this goes through `exports` and needs `npm run build`.
const name = "@envelopeq/server/redis";

test("import and require of ./redis", async () => {
  const esm = await import(name);
  const cjs = createRequire(import.meta.url)(name);
  assert.equal(typeof esm.RedisReplayGuard.create, "function");
  assert.equal(typeof cjs.RedisReplayGuard.create, "function");
});
