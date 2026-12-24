// The package loads through require(), by its own name, so `exports` is used and not `main`.
const assert = require("node:assert/strict");
const { existsSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const root = path.join(__dirname, "..");
const pkg = require("../package.json");

test("require loads the addon through the CommonJS loader", () => {
  assert.equal(require.resolve(pkg.name), path.join(root, "index.js"));
  const addon = require(pkg.name);
  assert.equal(typeof addon, "object");
  // Every export, so that nothing of a test build gets into the package unnoticed.
  // `__napiBindingTarget` comes from the generated loader.
  assert.deepEqual(
    Object.keys(addon).sort(),
    ["__napiBindingTarget", "EnvelopeServer", "Opened"].sort(),
  );
  const loaded = Object.keys(require.cache).filter((file) => file.endsWith(".node"));
  assert.equal(loaded.length, 1, "exactly one native addon is loaded");
  assert.equal(require.cache[loaded[0]].exports, addon);
});

test("the types condition points at the type declarations", () => {
  const { types } = pkg.exports["."];
  assert.equal(types, "./index.d.ts");
  assert.equal(pkg.types, types);
  assert.ok(existsSync(path.join(root, types)), `${types} is missing`);
});
