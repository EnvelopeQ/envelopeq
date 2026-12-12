// Every vector file in test-vectors/v1 matches the vector schema (spec/05-test-vectors.md).
// That the files equal the generator output is checked by `cargo run -p envelopeq-vectorgen -- --check`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";

const dir = new URL("../../test-vectors/v1/", import.meta.url);
const read = (name) => JSON.parse(readFileSync(new URL(name, dir), "utf8"));
const validate = new Ajv2020({ allErrors: true }).compile(read("schema.json"));
const files = readdirSync(dir).filter((f) => f.endsWith(".json") && f !== "schema.json");

test("there is one vector file per group", () => {
  assert.deepEqual(files.sort(), ["manifest.json", "request.json", "response.json"]);
});

for (const file of files) {
  test(`${file} matches the schema and has unique ids`, () => {
    const group = read(file);
    assert.ok(validate(group), JSON.stringify(validate.errors?.slice(0, 5), null, 2));
    const ids = group.vectors.map((v) => v.id);
    assert.equal(new Set(ids).size, ids.length);
  });
}

test("the schema rejects a positive vector without its seal inputs", () => {
  const group = read("request.json");
  group.vectors[0].seal = null;
  assert.equal(validate(group), false);
});
