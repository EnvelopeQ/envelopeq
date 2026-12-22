// The platform packages in npm/ are what the release pipeline will publish, one per prebuild.
const assert = require("node:assert/strict");
const { readdirSync, readFileSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const { parseTriple } = require("@napi-rs/cli");

const npm = path.join(__dirname, "..", "npm");
const pkg = require("../package.json");

test("every target has a private platform package for its prebuild", () => {
  const dirs = readdirSync(npm);
  // The CLI's own mapping, so a swapped target fails and not only a missing one.
  const expected = pkg.napi.targets.map((target) => parseTriple(target).platformArchABI);
  assert.deepEqual(dirs.sort(), expected.sort());
  for (const dir of dirs) {
    const platform = require(path.join(npm, dir, "package.json"));
    assert.equal(platform.name, `${pkg.name}-${dir}`);
    assert.equal(platform.main, `${pkg.napi.binaryName}.${dir}.node`);
    assert.equal(platform.version, pkg.version);
    // `napi create-npm-dirs` leaves this out; it prevents an accidental publish until T5.4.
    assert.equal(platform.private, true, `${platform.name} can be published`);
  }
});

test("the loader knows exactly the prebuilds that have a platform package", () => {
  // Read from the source: one machine can only load its own entry of the table.
  const source = readFileSync(path.join(__dirname, "..", "index.js"), "utf8");
  const entries = [...source.matchAll(/^ {2}"([a-z0-9-]+)": "([a-z0-9-]+)",$/gm)];
  assert.deepEqual(entries.map(([, , prebuild]) => prebuild).sort(), readdirSync(npm).sort());
  for (const [, host, prebuild] of entries) {
    const { os, cpu } = require(path.join(npm, prebuild, "package.json"));
    assert.equal(host, `${os[0]}-${cpu[0]}`);
  }
});
