// Minimal JSON Schema (2020-12) interpreter for the keywords our schemas use.
// Zero dependencies. Any keyword it doesn't implement throws, so a schema can
// never silently ask for a check that isn't run (schema/README.md §1).

const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "$defs", "title", "description", "examples", "default"]);
const KEYWORDS = new Set([
  "type", "enum", "const", "pattern", "format", "minLength", "maxLength", "minimum", "maximum",
  "multipleOf", "minItems", "maxItems", "uniqueItems", "items", "properties", "required",
  "additionalProperties", "propertyNames", "oneOf", "$ref",
]);

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

function isRealDate(y, m, d) {
  const dt = new Date(Date.UTC(+y, +m - 1, +d));
  return dt.getUTCFullYear() === +y && dt.getUTCMonth() === +m - 1 && dt.getUTCDate() === +d;
}

export function checkFormat(format, value) {
  if (format === "date") {
    const m = DATE_RE.exec(value);
    return !!m && isRealDate(m[1], m[2], m[3]);
  }
  if (format === "date-time") {
    const m = DATE_TIME_RE.exec(value);
    return !!m && isRealDate(m[1], m[2], m[3]) && +m[4] < 24 && +m[5] < 60 && +m[6] < 60;
  }
  throw new Error(`jsonschema: unsupported format "${format}"`);
}

function typeOf(v) {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

function typeMatches(want, v) {
  const t = typeOf(v);
  if (want === "number") return t === "number" || t === "integer";
  return t === want;
}

export function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) return a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  const ka = Object.keys(a), kb = Object.keys(b);
  return ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && deepEqual(a[k], b[k]));
}

const ptr = (path) => (path === "" ? "/" : path);
const esc = (k) => String(k).replace(/~/g, "~0").replace(/\//g, "~1");

/**
 * Compile a schema document into a validator.
 * validate(value) returns { errors: [{ path, message }], annotations: [{ path, xText, xCite, xMarkupAllow }] }.
 * Annotations are collected only along the branch that validated (for oneOf).
 */
export function compileSchema(root) {
  function resolveRef(ref) {
    if (!ref.startsWith("#/")) throw new Error(`jsonschema: only local $ref is supported, got ${ref}`);
    let node = root;
    for (const part of ref.slice(2).split("/")) {
      const key = part.replace(/~1/g, "/").replace(/~0/g, "~");
      if (node == null || !Object.hasOwn(node, key)) throw new Error(`jsonschema: unresolved $ref ${ref}`);
      node = node[key];
    }
    return node;
  }

  // Check every keyword in the whole document once, up front.
  (function audit(s, where) {
    if (typeof s === "boolean") return;
    if (!s || typeof s !== "object" || Array.isArray(s)) throw new Error(`jsonschema: bad schema at ${where}`);
    for (const k of Object.keys(s)) {
      if (k.startsWith("x-") || ANNOTATIONS.has(k)) continue;
      if (!KEYWORDS.has(k)) throw new Error(`jsonschema: unsupported keyword "${k}" at ${where}`);
    }
    if (s.$defs) for (const [k, v] of Object.entries(s.$defs)) audit(v, `${where}/$defs/${k}`);
    if (s.properties) for (const [k, v] of Object.entries(s.properties)) audit(v, `${where}/properties/${k}`);
    if (s.items !== undefined) audit(s.items, `${where}/items`);
    if (s.additionalProperties !== undefined) audit(s.additionalProperties, `${where}/additionalProperties`);
    if (s.propertyNames !== undefined) audit(s.propertyNames, `${where}/propertyNames`);
    if (s.oneOf) s.oneOf.forEach((v, i) => audit(v, `${where}/oneOf/${i}`));
    if (s.$ref) resolveRef(s.$ref);
  })(root, "#");

  function run(schema, value, path, errors, annotations) {
    if (schema === true) return;
    if (schema === false) { errors.push({ path: ptr(path), message: "is not allowed here" }); return; }

    if (schema.$ref) run(resolveRef(schema.$ref), value, path, errors, annotations);

    const t = typeOf(value);
    if (schema.type !== undefined) {
      const types = Array.isArray(schema.type) ? schema.type : [schema.type];
      if (!types.some((w) => typeMatches(w, value))) {
        errors.push({ path: ptr(path), message: `must be ${types.join(" or ")}, got ${t}` });
        return;
      }
    }
    if (schema.const !== undefined && !deepEqual(schema.const, value)) {
      errors.push({ path: ptr(path), message: `must be ${JSON.stringify(schema.const)}` });
    }
    if (schema.enum && !schema.enum.some((e) => deepEqual(e, value))) {
      errors.push({ path: ptr(path), message: `must be one of ${schema.enum.map((e) => JSON.stringify(e)).join(", ")}; got ${JSON.stringify(value)}` });
    }

    if (t === "string") {
      if (schema["x-text"] || schema["x-cite"] || schema["x-markup-allow"]) {
        annotations.push({ path: ptr(path), xText: schema["x-text"], xCite: schema["x-cite"], xMarkupAllow: schema["x-markup-allow"] });
      }
      const len = [...value].length;
      if (schema.minLength !== undefined && len < schema.minLength) errors.push({ path: ptr(path), message: `must be at least ${schema.minLength} characters` });
      if (schema.maxLength !== undefined && len > schema.maxLength) errors.push({ path: ptr(path), message: `must be at most ${schema.maxLength} characters (has ${len})` });
      if (schema.pattern !== undefined && !new RegExp(schema.pattern, "u").test(value)) errors.push({ path: ptr(path), message: `must match ${schema.pattern}; got ${JSON.stringify(value)}` });
      if (schema.format !== undefined && !checkFormat(schema.format, value)) errors.push({ path: ptr(path), message: `must be a valid ${schema.format}; got ${JSON.stringify(value)}` });
    }

    if (t === "number" || t === "integer") {
      if (schema.minimum !== undefined && value < schema.minimum) errors.push({ path: ptr(path), message: `must be ≥ ${schema.minimum}` });
      if (schema.maximum !== undefined && value > schema.maximum) errors.push({ path: ptr(path), message: `must be ≤ ${schema.maximum}` });
      if (schema.multipleOf !== undefined) {
        const q = value / schema.multipleOf;
        if (Math.abs(q - Math.round(q)) > 1e-9) errors.push({ path: ptr(path), message: `must be a multiple of ${schema.multipleOf}` });
      }
    }

    if (t === "array") {
      if (schema.minItems !== undefined && value.length < schema.minItems) errors.push({ path: ptr(path), message: `must have at least ${schema.minItems} item(s)` });
      if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push({ path: ptr(path), message: `must have at most ${schema.maxItems} item(s)` });
      if (schema.uniqueItems) {
        for (let i = 0; i < value.length; i++) {
          for (let j = 0; j < i; j++) {
            if (deepEqual(value[i], value[j])) { errors.push({ path: ptr(`${path}/${i}`), message: `duplicates item ${j}` }); break; }
          }
        }
      }
      if (schema.items !== undefined) value.forEach((v, i) => run(schema.items, v, `${path}/${i}`, errors, annotations));
    }

    if (t === "object") {
      for (const k of schema.required || []) {
        if (!Object.hasOwn(value, k)) errors.push({ path: ptr(path), message: `missing required property "${k}"` });
      }
      const props = schema.properties || {};
      for (const [k, v] of Object.entries(value)) {
        const p = `${path}/${esc(k)}`;
        if (schema.propertyNames !== undefined) {
          const sub = [];
          run(schema.propertyNames, k, p, sub, []);
          if (sub.length) errors.push({ path: ptr(p), message: `property name ${JSON.stringify(k)} is invalid: ${sub[0].message}` });
        }
        if (Object.hasOwn(props, k)) run(props[k], v, p, errors, annotations);
        else if (schema.additionalProperties === false) errors.push({ path: ptr(p), message: `unknown property "${k}"` });
        else if (schema.additionalProperties !== undefined) run(schema.additionalProperties, v, p, errors, annotations);
      }
    }

    if (schema.oneOf) {
      const passing = [];
      const attempts = schema.oneOf.map((sub) => {
        const e = [], a = [];
        run(sub, value, path, e, a);
        if (!e.length) passing.push(a);
        return e;
      });
      if (passing.length === 1) annotations.push(...passing[0]);
      else if (passing.length > 1) errors.push({ path: ptr(path), message: "matches more than one allowed form" });
      else {
        // Report the closest branch: the one with the fewest errors.
        const best = attempts.reduce((m, e) => (e.length < m.length ? e : m), attempts[0]);
        if (best.length === 1) errors.push(best[0]);
        else errors.push({ path: ptr(path), message: `does not match any allowed form (closest: ${best.map((e) => `${e.path} ${e.message}`).slice(0, 3).join("; ")})` });
      }
    }
  }

  return function validate(value) {
    const errors = [], raw = [];
    run(root, value, "", errors, raw);
    // A field can collect annotations from several subschemas (a $ref plus its
    // siblings), so merge them into one entry per path.
    const byPath = new Map();
    for (const a of raw) {
      const m = byPath.get(a.path) || { path: a.path };
      for (const k of ["xText", "xCite", "xMarkupAllow"]) if (a[k] !== undefined) m[k] = a[k];
      byPath.set(a.path, m);
    }
    return { errors, annotations: [...byPath.values()] };
  };
}
