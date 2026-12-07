import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { parse as parseYaml } from "yaml";
import {
  globToRegExp,
  matchesGlob,
  parseMap,
  validateMap,
  checkCoverage,
  checkMap,
  featuresForFile,
} from "../lib/impact-map.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "impact-check");
const repoRoot = join(here, "..", "..");

const feature = (id, paths, extra = {}) => ({ id, description: `${id} description`, paths, ...extra });
const map = (...features) => ({ version: 1, features });

// --- glob semantics -------------------------------------------------------

test("** matches nested paths, including dotfiles", () => {
  assert.ok(matchesGlob("docs/adr/README.md", "docs/**"));
  assert.ok(matchesGlob("docs/.keep", "docs/**"));
  assert.ok(matchesGlob(".github/ISSUE_TEMPLATE/bug.yml", ".github/**"));
  assert.ok(!matchesGlob("docsx/a.md", "docs/**"));
  assert.ok(!matchesGlob("docs", "docs/**"));
});

test("* stays inside one path segment", () => {
  assert.ok(matchesGlob("core/README.md", "core/*"));
  assert.ok(!matchesGlob("core/src/lib.rs", "core/*"));
  assert.ok(matchesGlob(".gitignore", "*"));
  assert.ok(matchesGlob("bindings/README.md", "bindings/*.md"));
});

test("leading **/ also matches at the root", () => {
  assert.ok(matchesGlob("README.md", "**/README.md"));
  assert.ok(matchesGlob("a/b/README.md", "**/README.md"));
  assert.ok(!matchesGlob("a/xREADME.md", "**/README.md"));
});

test("exact paths match only themselves; regex characters are literal", () => {
  assert.ok(matchesGlob("README.md", "README.md"));
  assert.ok(!matchesGlob("x/README.md", "README.md"));
  assert.ok(!matchesGlob("READMExmd", "README.md"));
  assert.ok(matchesGlob("a+b(c).txt", "a+b(c).txt"));
  assert.ok(matchesGlob("a/b.c", "a/?.c"));
  assert.ok(!matchesGlob("a/bb.c", "a/?.c"));
});

test("brackets and braces are literal characters, not classes or alternatives", () => {
  assert.ok(matchesGlob("a[1].txt", "a[1].txt"));
  assert.ok(!matchesGlob("a1.txt", "a[1].txt"));
  assert.ok(matchesGlob("x{a,b}.md", "x{a,b}.md"));
  assert.ok(!matchesGlob("xa.md", "x{a,b}.md"));
});

test("globToRegExp anchors the whole path", () => {
  assert.ok(!globToRegExp("core/**").test("x/core/a"));
});

// --- schema validation ----------------------------------------------------

test("a valid map has no errors", () => {
  const m = map(feature("F12-core", ["core/**"]), feature("F13-ffi", ["ffi/**"], { depends_on: ["F12-core"] }));
  assert.deepEqual(validateMap(m), []);
});

test("missing or wrong version is an error", () => {
  assert.match(validateMap({ features: [feature("F00-repo", ["*"])] }).join("\n"), /version/);
  assert.match(validateMap({ version: 2, features: [feature("F00-repo", ["*"])] }).join("\n"), /version/);
});

test("features must be a non-empty list", () => {
  assert.match(validateMap({ version: 1 }).join("\n"), /features/);
  assert.match(validateMap({ version: 1, features: [] }).join("\n"), /features/);
  assert.match(validateMap(null).join("\n"), /mapping/);
});

test("duplicate ids are an error", () => {
  const errors = validateMap(map(feature("F00-repo", ["a"]), feature("F00-repo", ["b"])));
  assert.match(errors.join("\n"), /duplicate id F00-repo/);
});

test("ids must match F<nn>-<slug>", () => {
  for (const bad of ["core", "F1-core", "F12_core", "F12-Core", "F123-core", "F12-"]) {
    assert.match(validateMap(map(feature(bad, ["a"]))).join("\n"), /invalid id/, bad);
  }
});

test("description is required", () => {
  assert.match(validateMap(map({ id: "F00-repo", paths: ["a"] })).join("\n"), /description/);
});

test("paths must be a non-empty list of strings", () => {
  assert.match(validateMap(map(feature("F00-repo", []))).join("\n"), /paths/);
  assert.match(validateMap(map({ id: "F00-repo", description: "d" })).join("\n"), /paths/);
  assert.match(validateMap(map(feature("F00-repo", [""]))).join("\n"), /paths/);
  assert.match(validateMap(map(feature("F00-repo", [42]))).join("\n"), /paths/);
});

test("paths are relative to the repo root", () => {
  assert.match(validateMap(map(feature("F00-repo", ["/core/**"]))).join("\n"), /relative/);
  assert.match(validateMap(map(feature("F00-repo", ["../x"]))).join("\n"), /relative/);
});

test("paths use plain segments: no ./ and no ** inside a segment", () => {
  assert.match(validateMap(map(feature("F00-repo", ["./README.md"]))).join("\n"), /without \.\//);
  assert.match(validateMap(map(feature("F00-repo", ["docs/./a.md"]))).join("\n"), /without \.\//);
  for (const bad of ["docs**", "core/**.rs", "a/**b", "a/b**/c"]) {
    assert.match(validateMap(map(feature("F00-repo", [bad]))).join("\n"), /\*\* must be a whole path segment/, bad);
  }
  assert.deepEqual(validateMap(map(feature("F00-repo", ["**/README.md", "docs/**", "a/**/b"]))), []);
});

test("unknown top-level keys are an error", () => {
  assert.match(validateMap({ version: 1, extra: 1, features: [feature("F00-repo", ["a"])] }).join("\n"), /unknown key extra/);
});

test("unknown keys are an error", () => {
  assert.match(validateMap(map(feature("F00-repo", ["a"], { dependson: [] }))).join("\n"), /unknown key dependson/);
});

test("tests must be a list of strings when present", () => {
  assert.match(validateMap(map(feature("F00-repo", ["a"], { tests: "npm test" }))).join("\n"), /tests/);
  assert.deepEqual(validateMap(map(feature("F00-repo", ["a"], { tests: ["npm test"] }))), []);
});

test("depends_on must be a list when present", () => {
  const errors = validateMap(map(feature("F12-core", ["core/**"]), feature("F13-ffi", ["ffi/**"], { depends_on: "F12-core" })));
  assert.match(errors.join("\n"), /F13-ffi: depends_on must be a list/);
});

test("depends_on must name existing features", () => {
  const errors = validateMap(map(feature("F13-ffi", ["ffi/**"], { depends_on: ["F12-core"] })));
  assert.match(errors.join("\n"), /F13-ffi depends on unknown feature F12-core/);
});

test("depends_on must not list a feature twice", () => {
  const errors = validateMap(
    map(feature("F12-core", ["core/**"]), feature("F13-ffi", ["ffi/**"], { depends_on: ["F12-core", "F12-core"] })),
  );
  assert.match(errors.join("\n"), /F13-ffi lists F12-core twice in depends_on/);
});

test("a feature cannot depend on itself", () => {
  const errors = validateMap(map(feature("F12-core", ["core/**"], { depends_on: ["F12-core"] })));
  assert.match(errors.join("\n"), /F12-core depends on itself/);
});

test("dependency cycles are an error", () => {
  const errors = validateMap(
    map(
      feature("F10-a", ["a"], { depends_on: ["F11-b"] }),
      feature("F11-b", ["b"], { depends_on: ["F12-c"] }),
      feature("F12-c", ["c"], { depends_on: ["F10-a"] }),
    ),
  );
  assert.match(errors.join("\n"), /cycle: F10-a -> F11-b -> F12-c -> F10-a/);
});

// --- CI jobs (always, jobs; read by scripts/affected) -------------------------

const job = (paths, run = "true") => ({ paths, run });

test("always and jobs are allowed at the top level", () => {
  const m = { ...map(feature("F12-core", ["core/**"])), always: ["impact-map.yml"], jobs: { rust: job(["core/**"]) } };
  assert.deepEqual(validateMap(m), []);
});

test("always must be a non-empty list of globs when present", () => {
  for (const always of ["impact-map.yml", [], [""], [1]]) {
    assert.match(validateMap({ ...map(feature("F00-repo", ["a"])), always }).join("\n"), /always must be/, String(always));
  }
});

test("jobs must be a mapping of valid job names", () => {
  assert.match(validateMap({ ...map(feature("F00-repo", ["a"])), jobs: [] }).join("\n"), /jobs must be a mapping/);
  for (const bad of ["Rust", "a_b", "a.b", "*"]) {
    const errors = validateMap({ ...map(feature("F00-repo", ["a"])), jobs: { [bad]: job(["a"]) } });
    assert.match(errors.join("\n"), /invalid job name/, bad);
  }
});

test("a job needs paths and run, and nothing else", () => {
  const check = (j) => validateMap({ ...map(feature("F00-repo", ["a"])), jobs: { rust: j } }).join("\n");
  assert.match(check({ run: "true" }), /rust: paths must be/);
  assert.match(check({ paths: [], run: "true" }), /rust: paths must be/);
  assert.match(check({ paths: ["a"] }), /rust: run must be/);
  assert.match(check({ paths: ["a"], run: "" }), /rust: run must be/);
  assert.match(check({ ...job(["a"]), tests: [] }), /rust: unknown key tests/);
  assert.match(check("cargo test"), /rust must be a mapping/);
});

test("CI globs are literal paths or <dir>/**, so bash and impact-check read them alike", () => {
  const check = (glob) => validateMap({ ...map(feature("F00-repo", ["a"])), always: [glob] }).join("\n");
  for (const ok of ["impact-map.yml", ".github/workflows/**", "core/**", "rust-toolchain.toml"]) {
    assert.equal(check(ok), "", ok);
  }
  const extglob = ["a@(b)", "a!(b)", "a+(b)", "(a)", "a|b"];
  for (const bad of ["*clippy.toml", "rust-toolchain*", "**/clippy.toml", "a/**/b", "a?.md", "a[1]", "x{a,b}", "a\\b", ...extglob]) {
    assert.match(check(bad), /literal path or end in \/\*\*/, bad);
  }
  assert.match(check("./core/**"), /without \.\//);
  assert.match(check("/core/**"), /relative/);
  const jobErrors = validateMap({ ...map(feature("F00-repo", ["a"])), jobs: { rust: job(["*.rs"]) } });
  assert.match(jobErrors.join("\n"), /rust: path \*\.rs must be a literal path/);
});

test("CI globs may name paths that do not exist yet; features still must", () => {
  const yaml = [
    "version: 1",
    "always: [impact-map.yml]",
    "jobs:",
    "  rust: {paths: ['core/**', '.cargo/**'], run: cargo test}",
    "features:",
    "  - id: F12-core",
    "    description: Core",
    "    paths: ['core/**', impact-map.yml]",
    "",
  ].join("\n");
  assert.deepEqual(checkMap(yaml, ["core/a.rs", "impact-map.yml"]), []);
});

test("CI globs do not count as feature coverage", () => {
  const m = { ...map(feature("F12-core", ["core/**"])), jobs: { rust: job(["Cargo.toml"]) } };
  assert.deepEqual(checkCoverage(m, ["core/a.rs", "Cargo.toml"]).uncovered, ["Cargo.toml"]);
});

// --- coverage ---------------------------------------------------------------

test("every file covered and every glob used: no findings", () => {
  const m = map(feature("F00-repo", ["README.md"]), feature("F12-core", ["core/**"]));
  assert.deepEqual(checkCoverage(m, ["README.md", "core/README.md", "core/src/lib.rs"]), {
    uncovered: [],
    unusedGlobs: [],
  });
});

test("a file outside every feature is reported", () => {
  const m = map(feature("F12-core", ["core/**"]));
  assert.deepEqual(checkCoverage(m, ["core/README.md", "new/file.rs"]).uncovered, ["new/file.rs"]);
});

test("a glob that matches no file is reported", () => {
  const m = map(feature("F12-core", ["core/**", "kore/**"]));
  assert.deepEqual(checkCoverage(m, ["core/README.md"]).unusedGlobs, [{ id: "F12-core", glob: "kore/**" }]);
});

test("a file may belong to more than one feature", () => {
  const m = map(feature("F00-repo", ["**/README.md"]), feature("F12-core", ["core/**"]));
  assert.deepEqual(checkCoverage(m, ["README.md", "core/README.md"]).uncovered, []);
});

test("checkMap combines parse, schema and coverage findings", () => {
  const yaml = "version: 1\nfeatures:\n  - id: F12-core\n    description: Core\n    paths: [core/**]\n";
  assert.deepEqual(checkMap(yaml, ["core/a.rs"]), []);
  const errors = checkMap(yaml, ["core/a.rs", "stray.txt"]);
  assert.deepEqual(errors, ["stray.txt is not covered by any feature"]);
});

test("checkMap reports a glob that matches no tracked file", () => {
  const yaml = "version: 1\nfeatures:\n  - id: F12-core\n    description: Core\n    paths: ['core/**', 'kore/**']\n";
  assert.deepEqual(checkMap(yaml, ["core/a.rs"]), ["F12-core: path kore/** matches no tracked file"]);
});

test("featuresForFile returns every matching feature in map order", () => {
  const m = map(feature("F00-repo", ["**/README.md"]), feature("F01-docs", ["docs/**"]), feature("F12-core", ["core/**"]));
  assert.deepEqual(featuresForFile(m, "core/README.md"), ["F00-repo", "F12-core"]);
  assert.deepEqual(featuresForFile(m, "docs/adr/README.md"), ["F00-repo", "F01-docs"]);
  assert.deepEqual(featuresForFile(m, "stray.txt"), []);
});

test("checkMap reports invalid YAML without throwing", () => {
  assert.match(checkMap("version: [1\n", []).join("\n"), /impact-map.yml is not valid YAML/);
});

test("parseMap rejects duplicate keys", () => {
  assert.throws(() => parseMap("version: 1\nversion: 1\nfeatures: []\n"), /unique/i);
});

// --- CLI --------------------------------------------------------------------

function tempRepo(files) {
  const dir = mkdtempSync(join(tmpdir(), "impact-check-"));
  execFileSync("git", ["init", "-q"], { cwd: dir });
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), content);
  }
  execFileSync("git", ["add", "-A"], { cwd: dir });
  return dir;
}

function runCli(cwd, args = []) {
  return spawnSync(process.execPath, [cli, ...args], { cwd, encoding: "utf8" });
}

const cliMap = [
  "version: 1",
  "features:",
  "  - id: F02-tooling",
  "    description: Tooling",
  "    paths: [impact-map.yml]",
  "  - id: F12-core",
  "    description: Core",
  "    paths: ['core/**']",
  "",
].join("\n");

test("CLI exits 0 when the map covers the repo", (t) => {
  const dir = tempRepo({ "impact-map.yml": cliMap, "core/README.md": "x", "core/.gitkeep": "" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const r = runCli(dir);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /impact-check: OK/);
});

test("CLI exits 1 and lists every uncovered file", (t) => {
  const dir = tempRepo({ "impact-map.yml": cliMap, "core/README.md": "x", "stray.txt": "x", "new/a.rs": "x" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const r = runCli(dir);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /new\/a\.rs is not covered by any feature/);
  assert.match(r.stderr, /stray\.txt is not covered by any feature/);
});

test("CLI checks staged files that are not committed yet", (t) => {
  const dir = tempRepo({ "impact-map.yml": cliMap, "core/README.md": "x" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "staged.txt"), "x");
  execFileSync("git", ["add", "staged.txt"], { cwd: dir });
  const r = runCli(dir);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /staged\.txt is not covered/);
});

test("CLI accepts --root and works from a subdirectory", (t) => {
  const dir = tempRepo({ "impact-map.yml": cliMap, "core/README.md": "x" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.equal(runCli(join(dir, "core")).status, 0);
  assert.equal(runCli(tmpdir(), ["--root", dir]).status, 0);
});

test("CLI exits 1 for a glob that matches no tracked file", (t) => {
  const dir = tempRepo({ "impact-map.yml": cliMap.replace("['core/**']", "['core/**', 'kore/**']"), "core/README.md": "x" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const r = runCli(dir);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /F12-core: path kore\/\*\* matches no tracked file/);
});

test("CLI exits 2 when the map file is missing", (t) => {
  const dir = tempRepo({ "core/README.md": "x" });
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const r = runCli(dir);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /impact-map\.yml/);
});

test("CLI exits 2 when --root has no value", () => {
  for (const args of [["--root"], ["--root", ""]]) {
    const r = runCli(repoRoot, args);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /--root needs a directory/);
  }
});

// A copy of the CLI outside scripts/, so its imports cannot reach scripts/node_modules.
// `lib` is the lib source to write, or null to leave lib/impact-map.mjs out.
function cliCopy(t, lib) {
  const dir = mkdtempSync(join(tmpdir(), "impact-check-copy-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "impact-check"), readFileSync(cli));
  writeFileSync(join(dir, "package.json"), readFileSync(join(here, "..", "package.json")));
  if (lib !== null) {
    mkdirSync(join(dir, "lib"));
    writeFileSync(join(dir, "lib", "impact-map.mjs"), lib);
  }
  return dir;
}

// True when `yaml` resolves from `dir`, e.g. a stray node_modules above the temp directory.
function yamlResolvesFrom(dir) {
  try {
    createRequire(join(dir, "x.js")).resolve("yaml");
    return true;
  } catch {
    return false;
  }
}

const runCopy = (dir) => spawnSync(process.execPath, [join(dir, "impact-check"), "--root", repoRoot], { encoding: "utf8" });

test("CLI exits 2 with a hint when dependencies are not installed", (t) => {
  const dir = cliCopy(t, readFileSync(join(here, "..", "lib", "impact-map.mjs")));
  if (yamlResolvesFrom(dir)) return t.skip("yaml resolves from a node_modules above the temp directory");
  const r = runCopy(dir);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /npm ci --prefix scripts/);
});

test("CLI exits 2 without the npm hint when its own lib is missing", (t) => {
  const r = runCopy(cliCopy(t, null));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cannot load/);
  assert.doesNotMatch(r.stderr, /npm ci/);
});

test("CLI exits 2, not 1, when the lib fails to load for another reason", (t) => {
  const r = runCopy(cliCopy(t, 'throw new Error("boom");\n'));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cannot load/);
});

test("CLI footer names the fix for the kind of problem", (t) => {
  const uncovered = tempRepo({ "impact-map.yml": cliMap, "core/README.md": "x", "stray.txt": "x" });
  t.after(() => rmSync(uncovered, { recursive: true, force: true }));
  assert.match(runCli(uncovered).stderr, /Add the paths to a feature/);
  const broken = tempRepo({ "impact-map.yml": cliMap.replace("version: 1", "version: 2"), "core/README.md": "x" });
  t.after(() => rmSync(broken, { recursive: true, force: true }));
  const r = runCli(broken);
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.stderr, /Add the paths to a feature/);
  assert.match(r.stderr, /Fix impact-map\.yml/);
});

test("CLI exits 2 on an unknown argument", () => {
  const r = runCli(repoRoot, ["--bogus"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /usage/i);
});

// --- self-check ---------------------------------------------------------------

test("CI runs impact-check in the changes job, which runs on every PR", () => {
  const ci = parseYaml(readFileSync(join(repoRoot, ".github", "workflows", "ci.yml"), "utf8"));
  const changes = ci.jobs.changes;
  assert.equal(changes.if, undefined, "the changes job must not be conditional");
  assert.ok(
    changes.steps.some((step) => typeof step.run === "string" && /^\s*scripts\/impact-check\b/m.test(step.run)),
    "a step in jobs.changes runs scripts/impact-check",
  );
});

test("the real impact-map.yml covers this repository", () => {
  const r = runCli(repoRoot);
  assert.equal(r.status, 0, r.stderr);
});
