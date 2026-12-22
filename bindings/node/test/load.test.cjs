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
  // The first export must fail here. Then drop `--no-js --no-root-dts` from the build script,
  // commit the generated index.js and index.d.ts with a `git diff --exit-code` check after the
  // build, and list the exports in index.mjs. This assertion then names the exports.
  assert.deepEqual(Object.keys(addon), []);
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
