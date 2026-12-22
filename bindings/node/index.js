// Loads the prebuilt addon of this platform. Hand-written for now: `napi build` generates
// this loader and index.d.ts only once the crate exports something. The API follow-up of
// T3.4 replaces both files with the generated ones.
const { existsSync } = require("node:fs");
const path = require("node:path");

/** `process.platform`-`process.arch` to the napi-rs platform name of the prebuild. */
const PREBUILDS = {
  "darwin-arm64": "darwin-arm64",
  "darwin-x64": "darwin-x64",
  "linux-arm64": "linux-arm64-gnu",
  "linux-x64": "linux-x64-gnu",
  "win32-x64": "win32-x64-msvc",
};

const host = `${process.platform}-${process.arch}`;
const prebuild = PREBUILDS[host];
if (!prebuild) throw new Error(`@envelopeq/node has no prebuild for ${host}`);

// A local build wins over the platform package that npm installs.
const local = path.join(__dirname, `envelopeq.${prebuild}.node`);
module.exports = require(existsSync(local) ? local : `@envelopeq/node-${prebuild}`);
