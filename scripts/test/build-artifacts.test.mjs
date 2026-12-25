// scripts/build-artifacts: the target list, and the checks it runs on what it built.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { crc32, deflateRawSync } from "node:zlib";
import { parse } from "yaml";

const root = fileURLToPath(new URL("../../", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "build-artifacts-"));
after(() => rmSync(dir, { recursive: true, force: true }));

/** Runs `code` in bash with the functions of the script; the files are in the working directory. */
function bash(code, input = "") {
  const script = `. "$ROOT/scripts/build-artifacts"; ${code}`;
  const env = { ...process.env, ROOT: root.replaceAll("\\", "/") };
  const result = spawnSync("bash", ["-c", script], { cwd: dir, env, input, encoding: "utf8" });
  // 127: a missing function must not look like a check that refuses its input.
  assert.notEqual(result.status, 127, result.stderr);
  assert.equal(result.error, undefined);
  return result;
}

/** A zip file with one compressed entry. */
function zip(name, data) {
  const packed = deflateRawSync(data);
  const common = Buffer.alloc(26);
  common.writeUInt16LE(20, 0); // version needed
  common.writeUInt16LE(8, 4); // deflate
  common.writeUInt16LE(0x21, 8); // 1980-01-01
  common.writeUInt32LE(crc32(data), 10);
  common.writeUInt32LE(packed.length, 14);
  common.writeUInt32LE(data.length, 18);
  common.writeUInt16LE(name.length, 22);
  const local = Buffer.concat([Buffer.from("PK\x03\x04"), common, Buffer.from(name), packed]);
  const central = Buffer.concat([
    Buffer.from("PK\x01\x02\x14\x00", "latin1"),
    common,
    Buffer.alloc(14), // no comment, no attributes, local header at 0
    Buffer.from(name),
  ]);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", "latin1");
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, central, end]);
}

/** The result of the path check for a file with this content. */
function checkPaths(name, content) {
  writeFileSync(join(dir, name), content);
  return bash(`check_paths '${name}' /home/someone '/opt/sdk'`);
}

const leak = Buffer.from("\x00\xff\x01/home/someone/.cargo/registry\x00", "latin1");
const clean = Buffer.from("\x00\xff\x01cargo/registry/src/lib.rs\x00", "latin1");

test("the script, the workflow and the Node package have the same targets", () => {
  const script = bash('echo "$targets"').stdout.trim().split(/\s+/).sort();
  const { napi } = JSON.parse(readFileSync(join(root, "bindings/node/package.json"), "utf8"));
  assert.deepEqual(script, [...napi.targets, "android"].sort());

  const workflow = parse(readFileSync(join(root, ".github/workflows/release-artifacts.yml"), "utf8"));
  const { matrix } = workflow.jobs.build.strategy;
  assert.deepEqual(matrix.target.toSorted(), script);
  assert.deepEqual(matrix.copy, ["a", "b"]);
  assert.deepEqual(matrix.include.map(({ target }) => target).sort(), script, "a runner for every target");
});

test("an unknown target is refused", () => {
  assert.equal(bash("main sparc-sun-solaris").status, 2);
});

test("the path check finds a path in a binary file, with both separators", () => {
  assert.equal(checkPaths("clean.node", clean).status, 0);
  const result = checkPaths("leak.node", leak);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /leak\.node/);
  assert.equal(checkPaths("sdk.node", "x/opt/sdk/ndk").status, 1);
  assert.equal(checkPaths("windows.node", "x\\home\\someone\\.cargo").status, 1);
});

test("the path check refuses an empty path and a missing file", () => {
  writeFileSync(join(dir, "clean.node"), clean);
  assert.notEqual(bash("check_paths clean.node ''").status, 0);
  assert.notEqual(bash("check_paths missing.node /home/someone").status, 0);
});

test("the path check looks into an AAR and the classes.jar in it", () => {
  assert.equal(checkPaths("clean.aar", zip("classes.jar", zip("A.class", clean))).status, 0);
  assert.equal(checkPaths("so.aar", zip("lib.so", leak)).status, 1);
  assert.equal(checkPaths("jar.aar", zip("classes.jar", zip("A.class", leak))).status, 1);
});

test("the path check accepts the empty classes.jar of a module without code", () => {
  const empty = Buffer.concat([Buffer.from("PK\x05\x06"), Buffer.alloc(18)]);
  assert.equal(checkPaths("empty-jar.aar", zip("classes.jar", empty)).status, 0);
  assert.notEqual(checkPaths("cut.aar", zip("classes.jar", empty.subarray(0, 21))).status, 0);
});

test("the path check refuses an archive that does not unpack", () => {
  assert.notEqual(checkPaths("broken.aar", clean).status, 0);
  assert.notEqual(checkPaths("broken-jar.aar", zip("classes.jar", clean)).status, 0);
});

test("the glibc check accepts at most 2.17", () => {
  const symbols = (...versions) => versions.map((v) => `0 DF *UND* 0 (GLIBC_${v}) memcpy\n`).join("");
  assert.equal(bash("check_glibc", symbols("2.2.5", "2.17", "2.9")).status, 0);
  assert.equal(bash("check_glibc", symbols("2.2.5", "2.39", "2.9")).status, 1);
  assert.equal(bash("check_glibc", "").status, 1, "a list without versions proves nothing");
});

test("the script is executable in git", () => {
  const entry = execFileSync("git", ["ls-files", "-s", "scripts/build-artifacts"], { cwd: root, encoding: "utf8" });
  assert.match(entry, /^100755 /);
});
