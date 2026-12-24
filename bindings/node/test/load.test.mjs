// The package loads through import, by its own name, and shares one addon with require().
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const { name } = require("../package.json");

test("import loads the addon through the ESM entry", async () => {
  assert.equal(import.meta.resolve(name), new URL("../index.mjs", import.meta.url).href);
  const esm = await import(name);
  const addon = require(name);
  assert.equal(esm.default, addon);
  // Only the name that the generated loader adds for itself is left out.
  const names = Object.keys(addon).filter((name) => name !== "__napiBindingTarget");
  assert.deepEqual(Object.keys(esm).sort(), [...names, "default"].sort());
  for (const name of names) assert.equal(esm[name], addon[name]);
});
