import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

// The package by its own name, so this goes through `exports` and needs `npm run build`.
const load = async (path: string) => {
  const name = `@envelopeq/server/${path}`;
  return [await import(name), createRequire(import.meta.url)(name)];
};

test("import and require of ./redis", async () => {
  for (const module of await load("redis")) {
    assert.equal(typeof module.RedisReplayGuard.create, "function");
  }
});

test("import and require of ./express", async () => {
  for (const module of await load("express")) assert.equal(typeof module.envelopeq, "function");
});
