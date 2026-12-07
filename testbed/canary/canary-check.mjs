#!/usr/bin/env node
// Usage: canary-check <canary> [file...]   (reads stdin if no file is given)
//
// Exit 1 if the canary appears in any input, raw or encoded (base64 and base64url at all
// three byte alignments, hex in lower and upper case); prints only `file:line form` per hit,
// never the line, so a log with plaintext is not copied into CI output. Exit 0 if not found,
// exit 2 on usage, I/O or internal errors (never 1, so a crash cannot pass as "found").
// Encoded forms are also matched with whitespace and JSON `\r` `\n` `\t` escapes removed, so
// base64 wrapped at MIME line length inside one log line is still caught.
import { readFileSync } from "node:fs";

const FORMAT = /^EQ-CANARY-[0-9a-f]{32}$/;

function fail(msg) {
  console.error(`canary-check: ${msg}`);
  process.exit(2);
}

// forms(canary): [name, string] pairs to search for.
function forms(canary) {
  const bytes = Buffer.from(canary);
  const out = [["raw", canary]];
  for (const enc of ["base64", "base64url"]) {
    for (let o = 0; o < 3; o++) {
      // Encode behind o filler bytes; keep only the characters that depend on canary bits alone.
      const s = Buffer.concat([Buffer.alloc(o), bytes]).toString(enc);
      out.push([enc, s.slice(Math.ceil((8 * o) / 6), Math.floor((8 * (o + bytes.length)) / 6))]);
    }
  }
  out.push(["hex", bytes.toString("hex")], ["HEX", bytes.toString("hex").toUpperCase()]);
  return out;
}

// main(): true if the canary was found.
function main() {
  const [canary, ...files] = process.argv.slice(2);
  if (!canary) fail("usage: canary-check <canary> [file...]");
  if (!FORMAT.test(canary)) fail("canary must match EQ-CANARY-<32 lower-case hex>");

  const wanted = forms(canary);
  let found = false;
  for (const name of files.length ? files : ["-"]) {
    let text;
    try {
      text = readFileSync(name === "-" ? 0 : name, "utf8");
    } catch (e) {
      fail(`cannot read ${name}: ${e.code ?? "error"}`);
    }
    text.split("\n").forEach((line, i) => {
      const squeezed = line.replace(/\\[nrt]|\s/g, "");
      for (const [form, s] of wanted) {
        if (line.includes(s) || (form !== "raw" && squeezed.includes(s))) {
          console.log(`${name}:${i + 1} ${form}`);
          found = true;
          break;
        }
      }
    });
  }
  return found;
}

try {
  process.exit(main() ? 1 : 0);
} catch (e) {
  fail(`internal error ${e.name}`); // the name only: a message could quote log data
}
