// Gradle checks the bytes of its dependencies only while gradle/verification-metadata.xml exists
// and is complete. Without it the build is green and checks nothing, so this test guards the file.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
// Each build also needs its two files in the paths of the `repo` job (impact-map.yml).
const builds = ["bindings/kotlin"];

for (const build of builds) {
  const read = (file) => readFileSync(join(root, build, file), "utf8");
  // Without comments: a commented-out element must not count.
  const metadata = () => read("gradle/verification-metadata.xml").replace(/<!--.*?-->/gs, "");

  test(`${build}: metadata files are verified too`, () => {
    assert.match(metadata(), /<verify-metadata>true<\/verify-metadata>/);
  });

  test(`${build}: only source and javadoc jars are trusted without a checksum`, () => {
    const trusted = metadata().match(/<trust\b[^>]*>/g);
    assert.deepEqual(trusted, [
      '<trust file=".*-javadoc[.]jar" regex="true"/>',
      '<trust file=".*-sources[.]jar" regex="true"/>',
    ]);
  });

  test(`${build}: every artifact has a SHA-256`, () => {
    const xml = metadata();
    const artifacts = xml.match(/<artifact\b[^>]*[^/]>.*?<\/artifact>/gs) ?? [];
    assert.ok(artifacts.length > 0);
    assert.equal(artifacts.length, xml.match(/<artifact\b/g).length, "an artifact without a checksum");
    for (const artifact of artifacts) {
      assert.match(artifact, /<sha256 value="[0-9a-f]{64}"/);
    }
    assert.doesNotMatch(xml, /<also-trust\b/, "a second accepted checksum");
  });

  test(`${build}: aapt2 is listed for every operating system`, () => {
    // Gradle records only the jar of the host. Every version, because old entries can stay behind.
    const components = metadata().matchAll(
      /<component group="com\.android\.tools\.build" name="aapt2" version="([^"]+)">(.*?)<\/component>/gs,
    );
    const versions = [...components];
    assert.ok(versions.length > 0);
    for (const [, version, artifacts] of versions) {
      for (const os of ["linux", "osx", "windows"]) {
        assert.ok(artifacts.includes(`<artifact name="aapt2-${version}-${os}.jar">`), `${version} ${os}`);
      }
    }
  });

  test(`${build}: gradle.properties does not turn verification off`, () => {
    assert.doesNotMatch(read("gradle.properties"), /org\.gradle\.dependency\.verification/);
  });
}

test("CI does not turn verification off or rewrite the checksums on the command line", () => {
  // With --write-verification-metadata (-M) Gradle records a changed file instead of refusing it.
  const forbidden =
    /dependency[.-]verification|write-verification-metadata|\s-F[\s=]*(off|lenient)\b|\s-M[\s=]*(sha|md5|pgp)/;
  for (const file of ["impact-map.yml", ".github/workflows/ci.yml"]) {
    const text = readFileSync(join(root, file), "utf8");
    assert.doesNotMatch(text, forbidden, file);
  }
});
