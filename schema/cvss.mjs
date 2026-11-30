// CVSS v3.1 base score from a vector (FIRST CVSS v3.1 specification, §7.1 and Appendix A).
// Zero dependencies. v4.0 vectors are only format-checked (parseVector).

const W31 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
  UI: { N: 0.85, R: 0.62 },
  S: { U: true, C: true },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};
const BASE31 = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];

const V40_BASE = {
  AV: ["N", "A", "L", "P"], AC: ["L", "H"], AT: ["N", "P"], PR: ["N", "L", "H"], UI: ["N", "P", "A"],
  VC: ["H", "L", "N"], VI: ["H", "L", "N"], VA: ["H", "L", "N"], SC: ["H", "L", "N"], SI: ["H", "L", "N"], SA: ["H", "L", "N"],
};

/** Appendix A Roundup: smallest number, to 1 decimal place, that is ≥ input. */
export function roundUp(x) {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** Returns { version, metrics: Map, error? }. */
export function parseVector(vector) {
  const m = /^CVSS:(3\.1|4\.0)\/(.+)$/.exec(vector || "");
  if (!m) return { error: "vector must start with CVSS:3.1/ or CVSS:4.0/" };
  const version = m[1];
  const metrics = new Map();
  for (const part of m[2].split("/")) {
    const [k, v, extra] = part.split(":");
    if (!k || !v || extra !== undefined) return { version, error: `malformed metric "${part}"` };
    if (metrics.has(k)) return { version, error: `metric ${k} appears twice` };
    metrics.set(k, v);
  }
  if (version === "3.1") {
    for (const k of BASE31) {
      if (!metrics.has(k)) return { version, metrics, error: `missing base metric ${k}` };
      const allowed = k === "PR" ? W31.PR.U : W31[k];
      if (!Object.hasOwn(allowed, metrics.get(k))) return { version, metrics, error: `invalid value ${k}:${metrics.get(k)}` };
    }
  } else {
    for (const [k, vals] of Object.entries(V40_BASE)) {
      if (!metrics.has(k)) return { version, metrics, error: `missing base metric ${k}` };
      if (!vals.includes(metrics.get(k))) return { version, metrics, error: `invalid value ${k}:${metrics.get(k)}` };
    }
  }
  return { version, metrics };
}

export function baseScore31(vector) {
  const p = parseVector(vector);
  if (p.error) throw new Error(p.error);
  if (p.version !== "3.1") throw new Error("not a CVSS 3.1 vector");
  const g = (k) => p.metrics.get(k);
  const changed = g("S") === "C";
  const iss = 1 - (1 - W31.C[g("C")]) * (1 - W31.I[g("I")]) * (1 - W31.A[g("A")]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * W31.AV[g("AV")] * W31.AC[g("AC")] * W31.PR[changed ? "C" : "U"][g("PR")] * W31.UI[g("UI")];
  if (impact <= 0) return 0;
  return changed ? roundUp(Math.min(1.08 * (impact + exploitability), 10)) : roundUp(Math.min(impact + exploitability, 10));
}
