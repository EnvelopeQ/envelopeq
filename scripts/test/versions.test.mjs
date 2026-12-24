// Lockstep versions: every version field of our packages is in release-please-config.json and
// equals .release-please-manifest.json, so a release cannot leave a package behind.
// `changes` in ci.yml runs this without `npm ci`: only Node built-ins here.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const read = (path) => readFileSync(root + path, "utf8");

/** Files whose version does not follow the release, with the reason. */
const EXCEPTIONS = new Set([
  // Test application of the testbed, never published.
  "testbed/demo-server/package.json",
  "testbed/demo-server/package-lock.json",
]);

/**
 * Version fields of `text`, with the JSONPath that release-please needs for each.
 * shortcut: reads only the TOML style of this repository (`[section]` headers, inline dependency
 * tables), use a TOML parser when a manifest needs another style.
 */
function versionFields(path, text) {
  const file = basename(path);
  if (file.endsWith(".json")) {
    const json = JSON.parse(text);
    const fields = [["$.version", json.version]];
    if (file === "package-lock.json") fields.push(["$.packages[''].version", json.packages[""].version]);
    // A private package without a version (scripts/) has nothing to release.
    return fields.filter(([, version]) => version !== undefined);
  }
  const sections = text.split(/^(?=\[)/m);
  if (file === "Cargo.lock") {
    return sections
      .filter((s) => s.startsWith("[[package]]") && !/^source = /m.test(s))
      .map((s) => ["$.package[?(!@.source)].version", s.match(/^version = "(.*)"/m)[1]]);
  }
  return sections.flatMap((section) => {
    const name = section.match(/^\[(.+)\]/)?.[1];
    // No literal version (for example `version.workspace = true`) gives undefined, which fails.
    if (name === "package") return [["$.package.version", section.match(/^version = "(.*)"/m)?.[1]]];
    return [...section.matchAll(/^(\S+) = \{(.*\bpath = .*)\}/gm)]
      .map(([, dep, table]) => [`$.${name}['${dep}'].version`, table.match(/\bversion = "(.*?)"/)?.[1]])
      .filter(([, version]) => version !== undefined);
  });
}

/** Every way in which `files` ({path: text}) and the `extra-files` list break lockstep. */
function problems(files, extraFiles, expected) {
  const key = (type, path, jsonpath) => `${type} ${path} ${jsonpath}`;
  const listed = new Set(extraFiles.map((e) => key(e.type, e.path, e.jsonpath)));
  const found = new Set();
  const out = [];
  for (const [path, text] of Object.entries(files)) {
    for (const [jsonpath, version] of versionFields(path, text)) {
      const field = key(path.endsWith(".json") ? "json" : "toml", path, jsonpath);
      found.add(field);
      if (!listed.has(field)) out.push(`not in extra-files: ${field}`);
      if (version !== expected) out.push(`version ${version}, expected ${expected}: ${field}`);
    }
  }
  for (const field of listed) if (!found.has(field)) out.push(`matches no version: ${field}`);
  return out;
}

test("every package is released with the same version", () => {
  // shortcut: Cargo and npm only, extend when a package of another ecosystem gets a version (#38).
  const names = ["Cargo.toml", "Cargo.lock", "package.json", "package-lock.json"];
  const paths = execFileSync("git", ["ls-files", "-z", "--", ...names.map((n) => `:(glob)**/${n}`)], {
    cwd: root,
    encoding: "utf8",
  }).split("\0");
  const files = paths.filter((p) => p && !EXCEPTIONS.has(p)).map((p) => [p, read(p)]);
  assert.ok(files.length > 0);
  const config = JSON.parse(read("release-please-config.json"));
  const manifest = JSON.parse(read(".release-please-manifest.json"));
  assert.deepEqual(Object.keys(config.packages), ["."]);
  assert.deepEqual(problems(Object.fromEntries(files), config.packages["."]["extra-files"], manifest["."]), []);
});

const CRATE = `[package]
name = "a"
version = "1.0.0"

[dependencies]
b = { path = "../b", version = "1.0.0" }
c = { version = "3.0.0" }
`;
const CRATE_ENTRIES = [
  { type: "toml", path: "a/Cargo.toml", jsonpath: "$.package.version" },
  { type: "toml", path: "a/Cargo.toml", jsonpath: "$.dependencies['b'].version" },
];

test("a crate in lockstep passes, a registry dependency is ignored", () => {
  assert.deepEqual(problems({ "a/Cargo.toml": CRATE }, CRATE_ENTRIES, "1.0.0"), []);
});

test("a package that is not listed fails", () => {
  const files = { "a/Cargo.toml": CRATE, "n/package.json": '{"version":"1.0.0"}' };
  assert.deepEqual(problems(files, CRATE_ENTRIES, "1.0.0"), [
    "not in extra-files: json n/package.json $.version",
  ]);
});

test("a version that differs fails", () => {
  const old = CRATE.replace('../b", version = "1.0.0"', '../b", version = "0.9.0"');
  assert.deepEqual(problems({ "a/Cargo.toml": old }, CRATE_ENTRIES, "1.0.0"), [
    "version 0.9.0, expected 1.0.0: toml a/Cargo.toml $.dependencies['b'].version",
  ]);
});

test("a version that is not a literal fails", () => {
  const inherited = CRATE.replace('version = "1.0.0"\n', "version.workspace = true\n");
  assert.deepEqual(problems({ "a/Cargo.toml": inherited }, CRATE_ENTRIES, "1.0.0"), [
    "version undefined, expected 1.0.0: toml a/Cargo.toml $.package.version",
  ]);
});

test("an entry that matches no version fails", () => {
  assert.deepEqual(problems({}, [CRATE_ENTRIES[0]], "1.0.0"), [
    "matches no version: toml a/Cargo.toml $.package.version",
  ]);
});

test("lockfiles: only our own crates and the root package count", () => {
  const lock = `version = 4

[[package]]
name = "a"
version = "0.9.0"

[[package]]
name = "c"
version = "3.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`;
  const npm = JSON.stringify({
    version: "1.0.0",
    packages: { "": { version: "0.9.0" }, "node_modules/c": { version: "3.0.0" } },
  });
  const entries = [
    { type: "toml", path: "Cargo.lock", jsonpath: "$.package[?(!@.source)].version" },
    { type: "json", path: "package-lock.json", jsonpath: "$.version" },
    { type: "json", path: "package-lock.json", jsonpath: "$.packages[''].version" },
  ];
  assert.deepEqual(problems({ "Cargo.lock": lock, "package-lock.json": npm }, entries, "1.0.0"), [
    "version 0.9.0, expected 1.0.0: toml Cargo.lock $.package[?(!@.source)].version",
    "version 0.9.0, expected 1.0.0: json package-lock.json $.packages[''].version",
  ]);
});
