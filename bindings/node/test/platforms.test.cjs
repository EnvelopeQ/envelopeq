// The platform packages in npm/ are what the release pipeline will publish, one per prebuild.
const assert = require("node:assert/strict");
const { readdirSync } = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");

const npm = path.join(__dirname, "..", "npm");
const pkg = require("../package.json");

test("every target has a private platform package for its prebuild", () => {
  const dirs = readdirSync(npm);
  assert.equal(dirs.length, pkg.napi.targets.length);
  for (const dir of dirs) {
    const platform = require(path.join(npm, dir, "package.json"));
    assert.equal(platform.name, `${pkg.name}-${dir}`);
    assert.equal(platform.main, `${pkg.napi.binaryName}.${dir}.node`);
    assert.equal(platform.version, pkg.version);
    // `napi create-npm-dirs` leaves this out; it prevents an accidental publish until T5.4.
    assert.equal(platform.private, true, `${platform.name} can be published`);
  }
});
