// Pure functions over impact-map.yml: parse, validate, glob matching and coverage.
// No I/O here, so scripts/impact-check and scripts/affected can share it and tests stay fast.
import { parse } from "yaml";

/** Schema version this module understands. */
export const MAP_VERSION = 1;

/** Feature ids look like `F12-core` or `F21-kotlin-okhttp`. */
export const ID_PATTERN = /^F\d{2}-[a-z0-9]+(-[a-z0-9]+)*$/;

const FEATURE_KEYS = new Set(["id", "description", "paths", "depends_on", "tests"]);
const TOP_KEYS = new Set(["version", "features"]);

/**
 * Turns a glob into an anchored RegExp over `/`-separated repo-relative paths.
 * `**` matches any number of segments (dotfiles included), `*` and `?` stay inside one segment.
 * `[`, `]`, `{` and `}` are literal. validateMap only allows `**` as a whole segment.
 * Example: `globToRegExp("docs/**").test("docs/adr/README.md") === true`.
 */
export function globToRegExp(glob) {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*" && glob[i + 1] === "*") {
      const atSegmentStart = i === 0 || glob[i - 1] === "/";
      const slashAfter = glob[i + 2] === "/";
      if (atSegmentStart && slashAfter) {
        re += "(?:.*/)?"; // `**/` : zero or more leading segments
        i += 2;
      } else {
        re += ".*"; // `/**` at the end, or `**` inside a segment
        i += 1;
      }
    } else if (c === "*") {
      re += "[^/]*";
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${re}$`);
}

const globCache = new Map();

/** Returns true when the repo-relative `file` matches `glob` (see globToRegExp). */
export function matchesGlob(file, glob) {
  let re = globCache.get(glob);
  if (!re) {
    re = globToRegExp(glob);
    globCache.set(glob, re);
  }
  return re.test(file);
}

/** Parses the YAML text of an impact map. Throws on invalid YAML or duplicate keys. */
export function parseMap(text) {
  return parse(text, { uniqueKeys: true, prettyErrors: false });
}

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isStringList = (v) => Array.isArray(v) && v.every((s) => typeof s === "string" && s.length > 0);

/** Checks the map's shape, ids and dependency graph. Returns a list of error messages. */
export function validateMap(map) {
  const errors = [];
  if (!isPlainObject(map)) return ["impact-map.yml must be a mapping with version and features"];

  for (const key of Object.keys(map)) {
    if (!TOP_KEYS.has(key)) errors.push(`unknown key ${key} at the top level`);
  }
  if (map.version !== MAP_VERSION) errors.push(`version must be ${MAP_VERSION}`);
  if (!Array.isArray(map.features) || map.features.length === 0) {
    errors.push("features must be a non-empty list");
    return errors;
  }

  const ids = new Set();
  map.features.forEach((f, index) => {
    if (!isPlainObject(f)) {
      errors.push(`features[${index}] must be a mapping`);
      return;
    }
    const name = typeof f.id === "string" ? f.id : `features[${index}]`;
    for (const key of Object.keys(f)) {
      if (!FEATURE_KEYS.has(key)) errors.push(`${name}: unknown key ${key}`);
    }
    if (typeof f.id !== "string" || !ID_PATTERN.test(f.id)) {
      errors.push(`${name}: invalid id (expected F<nn>-<slug>, e.g. F12-core)`);
    } else if (ids.has(f.id)) {
      errors.push(`duplicate id ${f.id}`);
    } else {
      ids.add(f.id);
    }
    if (typeof f.description !== "string" || f.description.trim() === "") {
      errors.push(`${name}: description is required`);
    }
    if (!isStringList(f.paths) || f.paths.length === 0) {
      errors.push(`${name}: paths must be a non-empty list of globs`);
    } else {
      for (const glob of f.paths) {
        const segments = glob.split("/");
        if (glob.startsWith("/") || segments.includes("..")) {
          errors.push(`${name}: path ${glob} must be relative to the repo root`);
        } else if (segments.includes(".")) {
          errors.push(`${name}: path ${glob} must be written without ./ segments`);
        }
        if (segments.some((seg) => seg.includes("**") && seg !== "**")) {
          errors.push(`${name}: path ${glob}: ** must be a whole path segment (use * inside a segment)`);
        }
      }
    }
    if (f.depends_on !== undefined && !isStringList(f.depends_on)) {
      errors.push(`${name}: depends_on must be a list of feature ids`);
    }
    if (f.tests !== undefined && !isStringList(f.tests)) {
      errors.push(`${name}: tests must be a list of commands`);
    }
  });

  const deps = new Map();
  for (const f of map.features) {
    if (!isPlainObject(f) || typeof f.id !== "string" || !isStringList(f.depends_on ?? [])) continue;
    const known = [];
    for (const dep of f.depends_on ?? []) {
      if (dep === f.id) errors.push(`${f.id} depends on itself`);
      else if (!ids.has(dep)) errors.push(`${f.id} depends on unknown feature ${dep}`);
      else known.push(dep);
    }
    deps.set(f.id, known);
  }
  errors.push(...findCycles(deps));
  return errors;
}

// Depth-first search; reports each cycle once, starting from its first node in map order.
function findCycles(deps) {
  const errors = [];
  const state = new Map(); // id -> "visiting" | "done"
  const stack = [];
  const visit = (id) => {
    state.set(id, "visiting");
    stack.push(id);
    for (const dep of deps.get(id) ?? []) {
      if (state.get(dep) === "visiting") {
        const cycle = stack.slice(stack.indexOf(dep));
        errors.push(`dependency cycle: ${[...cycle, dep].join(" -> ")}`);
      } else if (!state.has(dep)) {
        visit(dep);
      }
    }
    stack.pop();
    state.set(id, "done");
  };
  for (const id of deps.keys()) if (!state.has(id)) visit(id);
  return errors;
}

/**
 * Compares a valid map with the repo's tracked files.
 * Returns files no feature covers and globs that match no file.
 */
export function checkCoverage(map, files) {
  const globs = map.features.flatMap((f) => f.paths.map((glob) => ({ id: f.id, glob })));
  const used = new Set();
  const uncovered = [];
  for (const file of files) {
    let covered = false;
    globs.forEach((g, i) => {
      if (matchesGlob(file, g.glob)) {
        covered = true;
        used.add(i);
      }
    });
    if (!covered) uncovered.push(file);
  }
  const unusedGlobs = globs.filter((_, i) => !used.has(i));
  return { uncovered: uncovered.sort(), unusedGlobs };
}

/** Returns the ids of the features whose paths match `file`. */
export function featuresForFile(map, file) {
  return map.features.filter((f) => f.paths.some((glob) => matchesGlob(file, glob))).map((f) => f.id);
}

/** Full check of impact-map.yml text against tracked files. Returns error messages; empty means OK. */
export function checkMap(text, files) {
  let map;
  try {
    map = parseMap(text);
  } catch (err) {
    // The parser message names a line and column, not file contents beyond the offending token.
    return [`impact-map.yml is not valid YAML: ${err.message.split("\n")[0]}`];
  }
  const errors = validateMap(map);
  if (errors.length > 0) return errors;
  const { uncovered, unusedGlobs } = checkCoverage(map, files);
  return [
    ...uncovered.map((file) => `${file} is not covered by any feature`),
    ...unusedGlobs.map(({ id, glob }) => `${id}: path ${glob} matches no tracked file`),
  ];
}
