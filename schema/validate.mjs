#!/usr/bin/env node
// isthisfine.com data validator. Zero dependencies.
// Implements the JSON Schemas in this folder plus every cross-record rule in
// schema/README.md §8 (PLAN.md §4, §4.8). API: README §9.
//
//   node schema/validate.mjs [dataDir=data] [siteDir=site]

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { compileSchema, deepEqual } from "./jsonschema.mjs";
// One engine, one parser (PLAN.md §14): the browser modules users actually run.
import { parse } from "../site/assets/js/markup.js";
import { evalCondition, evaluate as engineEvaluate, isBasic, optionsFor, settle, UNKNOWN } from "../site/assets/js/engine.js";
import { parseVector, baseScore31 } from "./cvss.mjs";
import { deriveReview, derivePublishedReviewers, agentPromptBody, countWords, AGENT_PROMPT_MAX_WORDS } from "./derive.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

// ---- Adapters over frontend's engine.js and markup.js (no second implementation) ----

const allowedValues = (question) => optionsFor(question).map((o) => o.value);
const resolve = (record, answers) => settle(record.questions, answers);

function evaluate(record, answers) {
  const r = engineEvaluate(record, answers);
  return { complete: r.complete, verdict: r.verdict ? r.verdict.verdict : null, ruleIndex: r.verdict ? r.verdict.rule : null };
}

/**
 * Enumerate every complete, reachable answer set (README §8.3): each visible question
 * × its allowed values, visibility decided by the engine's own evalCondition.
 * Returns the count, or -1 if it would exceed `cap`.
 */
function enumerateAnswerSets(record, visit, cap) {
  let count = 0, overflow = false;
  const qs = record.questions;
  (function step(i, answers) {
    if (overflow) return;
    if (i === qs.length) { if (++count > cap) overflow = true; else visit({ ...answers }); return; }
    const q = qs[i];
    if (!isBasic(q) && !evalCondition(q.showIf, answers)) { step(i + 1, answers); return; }
    for (const v of allowedValues(q)) {
      answers[q.id] = v;
      step(i + 1, answers);
      delete answers[q.id];
      if (overflow) return;
    }
  })(0, {});
  return overflow ? -1 : count;
}

/**
 * Lint mini-markup with the browser parser. Valid tokens are consumed by parse(), so
 * any backtick, "[[", "{{" or "**" left inside a text node is a stray that renders
 * literally (README §8.4).
 */
function lint(src) {
  const paragraphs = [], refs = [], terms = [], issues = [];
  let usesBold = false, usesCode = false;
  const STRAYS = [["`", "lone `"], ["[[", "[[ that is not a valid [[ref:id]]"], ["{{", "{{ that is not a valid {{term:id}}"], ["**", "unpaired ** (or empty ****)"]];
  const walk = (ns) => ns.forEach((n) => {
    if (n.type === "ref") refs.push(n.id);
    else if (n.type === "term") terms.push(n.id);
    else if (n.type === "code") usesCode = true;
    else if (n.type === "strong") { usesBold = true; walk(n.children); }
    else if (n.type === "text") {
      for (const [needle, what] of STRAYS) {
        const at = n.value.indexOf(needle);
        if (at >= 0) issues.push(`${what} near ${JSON.stringify(n.value.slice(Math.max(0, at - 15), at + 15))}`);
      }
    }
  });
  for (const p of parse(src)) { walk(p.children); paragraphs.push({ nodes: p.children }); }
  return { paragraphs, refs, terms, usesBold, usesCode, issues };
}

function plainText(nodes, glossaryById) {
  return nodes.map((n) => {
    if (n.type === "text" || n.type === "code") return n.value;
    if (n.type === "term") return n.text ?? glossaryById.get(n.id)?.term ?? n.id;
    if (n.type === "strong") return plainText(n.children, glossaryById);
    return "";
  }).join("");
}
const MIN_SCORE = 7.5;
const ENUM_CAP = 200000;

// Owner rule (CLAUDE.md, PLAN.md §14): never link to exploit code. A record cites a write-up or
// advisory that reports a PoC exists, never the code. README §8.4 is the spec.
/** Hosts for exploit code, exploit databases and raw or pasted code. Subdomains match too. Never allowed. */
export const EXPLOIT_CODE_HOSTS = Object.freeze([
  "exploit-db.com", "packetstormsecurity.com", "packetstormsecurity.net", "packetstormsecurity.org",
  "packetstorm.news", "sploitus.com", "0day.today", "cxsecurity.com", "seebug.org", "vulhub.org",
  "gist.github.com", "githubusercontent.com", "pastebin.com",
]);
/** General code hosts. Rejected except for the views codeHostAllowed() permits (README §8.4). */
export const CODE_HOSTS = Object.freeze([
  "github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitee.com", "sr.ht", "sourceforge.net",
]);
/**
 * Reviewed repos ("host/owner/repo", lowercase). Only these repos can be cited on a code host, and only
 * through the views in REPO_VIEW. Add one only when a record needs it, after checking it holds no exploit code.
 */
export const REVIEWED_CODE_REPOS = Object.freeze([
  "github.com/cisagov/log4j-affected-db",
  "github.com/tukaani-project/xz",
]);
const GHSA = "GHSA(-[0-9a-z]+)+";
const GITHUB_ADVISORY_PATH = new RegExp(`^/(advisories|[^/]+/[^/]+/security/advisories)/${GHSA}/?$`, "i");
// Views of a reviewed repo, after /<owner>/<repo>/ (and GitLab's "-/"). Anything else is rejected.
const REPO_VIEW = new RegExp(
  "^(|commit/[^/]+|pull/\\d+(/(files|commits))?|merge_requests/\\d+(/(diffs|commits))?" +
  `|issues|issues/\\d+|security/advisories/${GHSA})$`, "i");
// Raw code, trees and downloads: rejected on every code host, reviewed repo or not. Release pages aren't
// views either (PLAN §14 amendment): they put downloads, possibly backdoored tarballs, one click away.
const NEVER_SEGMENTS = new Set(["blob", "raw", "tree", "archive"]);

function codeHostAllowed(host, pathname) {
  let segs;
  try { segs = pathname.split("/").filter(Boolean).map(decodeURIComponent); } catch { return false; }
  const lower = segs.map((x) => x.toLowerCase());
  if (lower.some((x) => NEVER_SEGMENTS.has(x))) return false;
  if (lower.some((x, i) => x === "releases" && lower[i + 1] === "download")) return false;
  if (/\.(patch|diff)$/.test(lower.at(-1) ?? "")) return false;
  if (host === "github.com" && GITHUB_ADVISORY_PATH.test(pathname)) return true; // advisory
  const [owner, repo, ...rest] = segs;
  if (!owner || !repo) return false;
  const bare = host.replace(/^www\./, "");
  if (!REVIEWED_CODE_REPOS.includes(`${bare}/${owner}/${repo}`.toLowerCase())) return false;
  return REPO_VIEW.test((rest[0] === "-" ? rest.slice(1) : rest).join("/")); // allowed view of a reviewed repo
}
export const EXPLOIT_TITLE_PATTERN = /proof[- ]of[- ]concept code|exploit code|\bPoC\b.*(code|repo)/i;

const hostIn = (host, list) => list.some((h) => host === h || host.endsWith(`.${h}`));
/** Why this reference must not be linked (owner rule), or null if it's fine. */
export function exploitLinkProblem({ url, title = "" } = {}) {
  let u;
  try { u = new URL(String(url)); } catch { return "has a URL that can't be parsed"; }
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (hostIn(host, EXPLOIT_CODE_HOSTS)) return `points at ${host}, which hosts exploit or pasted code`;
  if (hostIn(host, CODE_HOSTS) && !codeHostAllowed(host, u.pathname)) {
    return `points at the code host ${host}; only security advisories and the root, commit, PR/MR, issue or advisory views of a reviewed repo (REVIEWED_CODE_REPOS) are allowed there`;
  }
  if (EXPLOIT_TITLE_PATTERN.test(String(title))) return "has a title that calls it PoC or exploit code";
  return null;
}
/** True if a URL alone breaks the rule (the admin skill filters NVD references with it). Not a URL: false. */
export function isExploitCodeUrl(url) {
  if (!URL.canParse(String(url))) return false;
  return exploitLinkProblem({ url }) !== null;
}

export const EMAIL_PATTERN = /[^\s@]+@[^\s@]+\.[^\s@]+/g;
export function findEmailLike(s) {
  return String(s).match(new RegExp(EMAIL_PATTERN.source, "g")) || [];
}

const loadJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
let compiled = null;
function schemas() {
  if (!compiled) {
    compiled = {
      cve: compileSchema(loadJson(path.join(HERE, "cve.schema.json"))),
      glossary: compileSchema(loadJson(path.join(HERE, "glossary.schema.json"))),
      reviewers: compileSchema(loadJson(path.join(HERE, "reviewers.schema.json"))),
    };
  }
  return compiled;
}

function makeReport(file) {
  const errors = [], warnings = [];
  return {
    errors, warnings,
    err: (p, rule, message) => errors.push({ file, path: p, rule, message }),
    warn: (p, rule, message) => warnings.push({ file, path: p, rule, message }),
    result: () => ({ errors, warnings }),
  };
}

function getAt(obj, pointer) {
  if (pointer === "/" || pointer === "") return obj;
  return pointer.slice(1).split("/").reduce((o, k) => (o == null ? o : o[k.replace(/~1/g, "/").replace(/~0/g, "~")]), obj);
}

function scanEmails(rep, value, p = "") {
  if (typeof value === "string") {
    const hits = findEmailLike(value);
    if (hits.length) rep.err(p || "/", "no-email", `email-like string not allowed here (${hits.length} match(es); not repeated in this log)`);
  } else if (Array.isArray(value)) value.forEach((v, i) => scanEmails(rep, v, `${p}/${i}`));
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (findEmailLike(k).length) rep.err(`${p}/${k}`, "no-email", "email-like property name");
      scanEmails(rep, v, `${p}/${k}`);
    }
  }
}

function duplicates(list) {
  const seen = new Set(), dup = new Set();
  for (const x of list) (seen.has(x) ? dup : seen).add(x);
  return [...dup];
}

// Markup checks shared by CVE records and the glossary (README §3.4, §8.4).
function checkText(rep, ann, value, ctx) {
  const { refIds, termIds, glossaryById } = ctx;
  if (ann.xText === "plain") {
    for (const bad of ["[[ref:", "{{term:", "**"]) {
      if (value.includes(bad)) rep.err(ann.path, "plain-text", `plain field contains "${bad}", which renders literally here`);
    }
    return;
  }
  if (ann.xText !== "markup") return;
  const L = lint(value);
  for (const issue of L.issues) rep.err(ann.path, "markup", `malformed mini-markup: ${issue}`);
  const allow = ann.xMarkupAllow ? new Set(ann.xMarkupAllow) : null;
  if (allow) {
    if (L.refs.length && !allow.has("ref")) rep.err(ann.path, "markup", "[[ref:]] is not allowed in this field");
    if (L.terms.length && !allow.has("term")) rep.err(ann.path, "markup", "{{term:}} is not allowed in this field");
    if (L.usesBold && !allow.has("bold")) rep.err(ann.path, "markup", "**bold** is not allowed in this field");
    if (L.usesCode && !allow.has("code")) rep.err(ann.path, "markup", "`code` is not allowed in this field");
  }
  for (const id of L.refs) if (refIds && !refIds.has(id)) rep.err(ann.path, "ref-exists", `[[ref:${id}]] is not in references[]`);
  if (!refIds && L.refs.length && !allow) rep.err(ann.path, "markup", "[[ref:]] is not allowed here");
  for (const id of L.terms) if (!termIds.has(id)) rep.err(ann.path, "term-exists", `{{term:${id}}} is not in the glossary`);

  if (ann.xCite === "paragraph") {
    L.paragraphs.forEach((para, pi) => {
      const hasRef = (ns) => ns.some((n) => n.type === "ref" || (n.type === "strong" && hasRef(n.children)));
      if (!hasRef(para.nodes)) rep.err(ann.path, "citation", `paragraph ${pi + 1} has no [[ref:]] citation`);
      for (const s of uncitedSentences(para.nodes, glossaryById)) {
        rep.warn(ann.path, "citation", `sentence without a citation (check it makes no factual claim): ${JSON.stringify(s.slice(0, 90))}`);
      }
    });
  }
}

// Split a paragraph into sentences; a citation right after a sentence's end belongs to it.
function uncitedSentences(nodes, glossaryById) {
  const MARK = "\u0001";
  const flat = [];
  const walk = (ns) => ns.forEach((n) => {
    if (n.type === "ref") flat.push(MARK);
    else if (n.type === "strong") walk(n.children);
    else flat.push(plainText([n], glossaryById));
  });
  walk(nodes);
  let s = flat.join("").replace(/\s+/g, " ").trim();
  s = s.replace(/([.!?]["')]?) ((?:\u0001 ?)+)/g, (m, end, marks) => `${end}${marks.replace(/ /g, "")} `);
  const sentences = s.split(/(?<=[.!?]["')]?\u0001*) (?=[A-Z0-9"'(`\u0001])/);
  return sentences.filter((x) => x.trim() && !x.includes(MARK)).map((x) => x.trim());
}

function walkCondition(cond, p, visit) {
  if (cond === "always" || cond === null || typeof cond !== "object") return;
  if ("is" in cond) visit({ q: cond.q, values: [cond.is], path: p });
  else if ("in" in cond) visit({ q: cond.q, values: cond.in, path: p });
  else if ("answered" in cond) visit({ q: cond.answered, values: [], path: p });
  else if ("all" in cond) cond.all.forEach((c, i) => walkCondition(c, `${p}/all/${i}`, visit));
  else if ("any" in cond) cond.any.forEach((c, i) => walkCondition(c, `${p}/any/${i}`, visit));
  else if ("not" in cond) walkCondition(cond.not, `${p}/not`, visit);
}

/** Glossary (README §6). */
export function validateGlossary(glossary, { file = "data/glossary.json" } = {}) {
  const rep = makeReport(file);
  const { errors, annotations } = schemas().glossary(glossary);
  errors.forEach((e) => rep.err(e.path, "schema", e.message));
  scanEmails(rep, glossary);
  if (errors.length) return rep.result();

  duplicates(glossary.map((g) => g.id)).forEach((id) => rep.err("/", "unique", `duplicate glossary id "${id}"`));
  const owner = new Map();
  glossary.forEach((g, i) => {
    for (const name of [g.term, ...g.aliases]) {
      const key = name.toLowerCase();
      if (owner.has(key) && owner.get(key) !== g.id) rep.err(`/${i}`, "unique", `"${name}" is already the term or an alias of "${owner.get(key)}"`);
      owner.set(key, g.id);
    }
  });
  const termIds = new Set(glossary.map((g) => g.id));
  const glossaryById = new Map(glossary.map((g) => [g.id, g]));
  for (const ann of annotations) checkText(rep, ann, getAt(glossary, ann.path), { refIds: null, termIds, glossaryById });
  glossary.forEach((g, i) => {
    if (lint(g.long).terms.includes(g.id)) rep.warn(`/${i}/long`, "markup", "entry links to itself");
  });
  return rep.result();
}

/** Reviewers (README §7). */
export function validateReviewers(reviewers, { siteDir = null, file = "data/reviewers.json" } = {}) {
  const rep = makeReport(file);
  const { errors } = schemas().reviewers(reviewers);
  errors.forEach((e) => rep.err(e.path, "schema", e.message));
  scanEmails(rep, reviewers);
  if (errors.length) return rep.result();

  duplicates(reviewers.map((r) => r.id)).forEach((id) => rep.err("/", "unique", `duplicate reviewer id "${id}"`));
  reviewers.forEach((r, i) => {
    const p = `/${i}`;
    if (r.avatar !== null) {
      if (r.avatar !== `assets/reviewers/${r.id}.jpg`) rep.err(`${p}/avatar`, "avatar", `must be "assets/reviewers/${r.id}.jpg" or null`);
      else if (siteDir && !fs.existsSync(path.join(siteDir, r.avatar))) rep.err(`${p}/avatar`, "avatar", `file ${path.join(siteDir, r.avatar)} does not exist`);
    }
    if (r.kind === "human") {
      if (!r.linkedinUrl && !r.gravatarUrl) rep.err(p, "reviewer-profile", "a human reviewer needs a linkedinUrl or a gravatarUrl");
      if (r.profileSource === "gravatar" && !r.gravatarUrl) rep.err(`${p}/profileSource`, "reviewer-profile", '"gravatar" needs a gravatarUrl');
    } else {
      if (r.linkedinUrl || r.gravatarUrl) rep.err(p, "reviewer-profile", "an AI reviewer has no linkedinUrl or gravatarUrl");
      if (r.profileSource !== "manual") rep.err(`${p}/profileSource`, "reviewer-profile", 'an AI reviewer has profileSource "manual"');
    }
  });
  return rep.result();
}

/** One CVE record (README §8). mode: "source" (data/) or "published" (site/cves/). */
export function validateCve(record, { glossary = [], reviewers = [], fileName = null, mode = "source", file = fileName || "(record)" } = {}) {
  const rep = makeReport(file);
  const { errors, annotations } = schemas().cve(record);
  errors.forEach((e) => rep.err(e.path, "schema", e.message));
  scanEmails(rep, record);
  if (errors.length) return rep.result(); // cross-checks assume a well-formed record

  const r = record;
  const reviewerById = new Map(reviewers.map((x) => [x.id, x]));
  const termIds = new Set(glossary.map((g) => g.id));
  const glossaryById = new Map(glossary.map((g) => [g.id, g]));
  const refIds = new Set(r.references.map((x) => x.id));

  // §8.1 identity and uniqueness
  if (fileName && path.basename(fileName) !== `${r.id}.json`) rep.err("/id", "file-name", `file must be named ${r.id}.json`);
  if (r.epssUrl !== `https://api.first.org/data/v1/epss?cve=${r.id}`) rep.err("/epssUrl", "epss-url", `must be https://api.first.org/data/v1/epss?cve=${r.id}`);
  const uniq = (list, p, what) => duplicates(list).forEach((d) => rep.err(p, "unique", `duplicate ${what} "${d}"`));
  uniq(r.questions.map((q) => q.id), "/questions", "question id");
  uniq(r.detection.map((d) => d.id), "/detection", "detection id");
  uniq(r.remediation.mitigations.map((m) => m.id), "/remediation/mitigations", "mitigation id");
  uniq(r.references.map((x) => x.id), "/references", "reference id");
  r.questions.forEach((q, i) => {
    uniq(q.options.map((o) => o.value), `/questions/${i}/options`, "option value");
    q.options.forEach((o, j) => {
      if (o.value === UNKNOWN) rep.err(`/questions/${i}/options/${j}/value`, "reserved-value", '"unknown" is added by the engine; don\'t list it as an option');
    });
  });

  // §8.2 score, vector, KEV
  const cvss = r.official.cvss;
  if (cvss.baseScore < MIN_SCORE) rep.err("/official/cvss/baseScore", "min-score", `official base score ${cvss.baseScore} is below ${MIN_SCORE}; it can't be listed`);
  const pv = parseVector(cvss.vector);
  if (pv.error) rep.err("/official/cvss/vector", "cvss-vector", pv.error);
  else if (pv.version !== cvss.version) rep.err("/official/cvss/vector", "cvss-vector", `vector is CVSS ${pv.version} but version says ${cvss.version}`);
  else if (pv.version === "3.1") {
    const computed = baseScore31(cvss.vector);
    if (Math.abs(computed - cvss.baseScore) > 1e-9) rep.err("/official/cvss/baseScore", "cvss-score", `vector computes to ${computed}, not ${cvss.baseScore}`);
  }
  if (r.kev.listed !== (r.kev.dateAdded !== null)) rep.err("/kev", "kev", "dateAdded must be set exactly when listed is true");
  if (r.kev.dateAdded && r.kev.dateAdded > r.kev.checkedAt) rep.err("/kev/dateAdded", "kev", "dateAdded is after checkedAt");
  if (r.kev.listed && r.assessment.exploitMaturity !== "exploited-in-the-wild") rep.err("/assessment/exploitMaturity", "kev-maturity", 'KEV-listed CVEs must be "exploited-in-the-wild"');
  if (!r.references.some((x) => x.kind === "nvd")) rep.err("/references", "nvd-ref", 'needs at least one reference with kind "nvd"');
  r.references.forEach((ref, i) => {
    const why = exploitLinkProblem(ref);
    if (why) rep.err(`/references/${i}`, "exploit-link", `reference "${ref.id}" ${why}. Never link exploit code: cite a write-up or advisory that reports it instead`);
  });

  // §8.3 questions and rules
  const qIndex = new Map(r.questions.map((q, i) => [q.id, i]));
  const checkCondRefs = (cond, p, beforeIndex) => walkCondition(cond, p, ({ q, values, path: cp }) => {
    if (!qIndex.has(q)) { rep.err(cp, "condition-ref", `question "${q}" does not exist`); return; }
    if (beforeIndex !== null && qIndex.get(q) >= beforeIndex) rep.err(cp, "showif-order", `showIf may only mention earlier questions; "${q}" is not earlier`);
    const allowed = allowedValues(r.questions[qIndex.get(q)]);
    for (const v of values) if (!allowed.includes(v)) rep.err(cp, "condition-value", `"${v}" is not a value of ${q} (allowed: ${allowed.join(", ")})`);
  });
  r.questions.forEach((q, i) => { if (q.showIf !== null) checkCondRefs(q.showIf, `/questions/${i}/showIf`, i); });

  const rules = r.verdictRules;
  const last = rules[rules.length - 1];
  if (last.when !== "always" || last.verdict !== "not-enough-info") rep.err(`/verdictRules/${rules.length - 1}`, "final-rule", 'the last rule must be { "when": "always", "verdict": "not-enough-info" }');
  const usedUpdates = new Set(), usedMitigations = new Set();
  const mitigationIds = new Set(r.remediation.mitigations.map((m) => m.id));
  rules.forEach((rule, i) => {
    const p = `/verdictRules/${i}`;
    if (i < rules.length - 1 && rule.when === "always") rep.err(`${p}/when`, "final-rule", '"always" is only allowed in the last rule');
    checkCondRefs(rule.when, `${p}/when`, null);
    (rule.actions || []).forEach((a, j) => {
      if (a.type === "update") {
        if (a.ref >= r.remediation.updates.length) rep.err(`${p}/actions/${j}`, "action-ref", `remediation.updates has no index ${a.ref}`);
        usedUpdates.add(a.ref);
      } else {
        if (!mitigationIds.has(a.ref)) rep.err(`${p}/actions/${j}`, "action-ref", `no mitigation with id "${a.ref}"`);
        usedMitigations.add(a.ref);
      }
    });
    if (rule.verdict === "remediate" && !(rule.actions || []).length) rep.err(p, "remediate-actions", "a remediate rule needs at least one action");
  });
  r.remediation.updates.forEach((u, i) => { if (!usedUpdates.has(i)) rep.warn(`/remediation/updates/${i}`, "unused", "no verdict rule points to this update"); });
  r.remediation.mitigations.forEach((m, i) => { if (!usedMitigations.has(m.id)) rep.warn(`/remediation/mitigations/${i}`, "unused", "no verdict rule points to this mitigation"); });

  // §8.4 takeaway: plain, and no markup characters at all (README §4)
  for (const bad of ["**", "`", "[[", "{{"]) {
    if (r.assessment.takeaway.includes(bad)) rep.err("/assessment/takeaway", "takeaway-markup", `takeaway is plain text; remove "${bad}"`);
  }

  // §8.4 citations and markup
  for (const ann of annotations) {
    if (ann.path.startsWith("/agentPrompt/text")) continue;
    checkText(rep, ann, getAt(r, ann.path), { refIds, termIds, glossaryById });
  }

  // §8.5 history and status
  const h = r.history;
  h.forEach((e, i) => {
    const p = `/history/${i}`;
    if (i > 0 && e.at < h[i - 1].at) rep.err(`${p}/at`, "history-order", "history must be sorted by time");
    if (e.action === "drafted" && i !== 0) rep.err(`${p}/action`, "history-drafted", "only history[0] may be drafted");
    const who = reviewerById.get(e.by);
    if (!who) rep.err(`${p}/by`, "reviewer-exists", `reviewer "${e.by}" is not in reviewers.json`);
    if (e.action === "reviewed" && e.fields.length) rep.err(`${p}/fields`, "history-fields", "a reviewed entry changes nothing; fields must be []");
    if ((e.action === "drafted" || e.action === "updated") && !e.fields.length) rep.err(`${p}/fields`, "history-fields", `a ${e.action} entry lists the fields it changed ("*" for all)`);
    if (who && who.kind === "ai") {
      if (!["drafted", "updated"].includes(e.action)) rep.err(`${p}/action`, "history-human", `an AI reviewer can't author a "${e.action}" entry; a human must`);
      if (e.aiSuggested !== true) rep.err(`${p}/aiSuggested`, "history-ai", "entries by an AI reviewer need aiSuggested: true");
    }
  });
  if (h[0].action !== "drafted") rep.err("/history/0/action", "history-drafted", "history[0] must be the drafted entry");
  const pubRet = h.filter((e) => e.action === "published" || e.action === "retracted");
  const lastPR = pubRet[pubRet.length - 1];
  if (r.status === "draft" && pubRet.length) rep.err("/status", "status-history", "a draft can't have published or retracted entries");
  if (r.status === "published" && (!lastPR || lastPR.action !== "published")) rep.err("/status", "status-history", "a published record's last published/retracted entry must be published");
  if (r.status === "retracted") {
    const firstPub = h.findIndex((e) => e.action === "published");
    if (!lastPR || lastPR.action !== "retracted" || firstPub < 0 || firstPub > h.indexOf(lastPR)) rep.err("/status", "status-history", "a retracted record needs a published entry followed by a retracted entry as its last of those");
  }

  // §8.7 fun, agent prompt
  if (r.fun && !r.tradeName) rep.err("/fun", "fun-tradename", "fun is only allowed when tradeName is set");
  const body = agentPromptBody(r);
  const words = countWords(body);
  if (words > AGENT_PROMPT_MAX_WORDS) rep.err("/agentPrompt", "agent-prompt-words", `agent prompt body is ${words} words; the cap is ${AGENT_PROMPT_MAX_WORDS} (shorten lookFor or agentHints)`);

  // §5 derived fields, if present
  const reviewersKnown = h.every((e) => reviewerById.has(e.by));
  if (r.review !== undefined && reviewersKnown) {
    const want = deriveReview(r, reviewers);
    if (!deepEqual(r.review, want)) rep.err("/review", "derived-review", `review block doesn't match history; expected ${JSON.stringify(want)}`);
  }
  if (r.agentPrompt.text !== undefined && !r.agentPrompt.text.startsWith(`${body}\n\n`)) {
    rep.err("/agentPrompt/text", "derived-prompt", "agentPrompt.text doesn't start with agentPromptBody(record) + a blank line");
  }

  // §8.8 published mode
  if (mode !== "published" && r.reviewers !== undefined) rep.err("/reviewers", "published-shape", "reviewers is generated into published JSON only; remove it from the source file");
  if (mode === "published") {
    if (r.testCases !== undefined) rep.err("/testCases", "published-shape", "published JSON must not contain testCases");
    if (r.review === undefined) rep.err("/", "published-shape", "published JSON needs the derived review block");
    if (r.reviewers === undefined) rep.err("/", "published-shape", "published JSON needs the derived reviewers map");
    else if (reviewersKnown && !deepEqual(r.reviewers, derivePublishedReviewers(r, reviewers))) {
      rep.err("/reviewers", "derived-reviewers", `reviewers map doesn't match history and reviewers.json; expected ${JSON.stringify(derivePublishedReviewers(r, reviewers))}`);
    }
    if (r.agentPrompt.text === undefined) rep.err("/agentPrompt", "published-shape", "published JSON needs agentPrompt.text");
    if (r.status === "draft") rep.warn("/status", "published-shape", "a draft in published output (fine only in a preview build)");
    return rep.result();
  }

  // §8.3 exhaustive check + §8.6 test cases (source mode)
  const reachable = new Set();
  const ruleHit = new Array(rules.length).fill(false);
  const n = enumerateAnswerSets(r, (answers) => {
    const res = evaluate(r, answers);
    reachable.add(res.verdict);
    ruleHit[res.ruleIndex] = true;
  }, ENUM_CAP);
  if (n < 0) {
    rep.warn("/questions", "enumeration", `more than ${ENUM_CAP} answer combinations; dead-rule and verdict-coverage checks skipped`);
  } else {
    ruleHit.forEach((hit, i) => {
      if (!hit && i < rules.length - 1) rep.err(`/verdictRules/${i}`, "dead-rule", "this rule can never be the first match; an earlier rule always wins or its condition can't be met");
    });
  }

  const cases = r.testCases || [];
  if (!cases.length) rep.err("/", "test-cases", "source records need testCases (at least one per reachable verdict)");
  const covered = new Set();
  cases.forEach((tc, i) => {
    const p = `/testCases/${i}`;
    for (const [qid, v] of Object.entries(tc.answers)) {
      if (!qIndex.has(qid)) { rep.err(`${p}/answers/${qid}`, "test-case", `question "${qid}" does not exist`); continue; }
      const allowed = allowedValues(r.questions[qIndex.get(qid)]);
      if (!allowed.includes(v)) rep.err(`${p}/answers/${qid}`, "test-case", `"${v}" is not a value of ${qid}`);
    }
    const { visible } = resolve(r, tc.answers);
    const missing = visible.filter((q) => !Object.hasOwn(tc.answers, q));
    const hidden = Object.keys(tc.answers).filter((q) => qIndex.has(q) && !visible.includes(q));
    if (missing.length) rep.err(`${p}/answers`, "test-case", `doesn't answer visible question(s): ${missing.join(", ")}`);
    if (hidden.length) rep.err(`${p}/answers`, "test-case", `answers question(s) that are hidden under these answers: ${hidden.join(", ")}`);
    const res = evaluate(r, tc.answers);
    if (res.complete && res.verdict !== tc.expect) rep.err(`${p}/expect`, "test-case", `expected ${tc.expect}, rules give ${res.verdict} (rule ${res.ruleIndex})`);
    if (res.complete && res.verdict === tc.expect) covered.add(tc.expect);
  });
  if (n >= 0) {
    for (const v of reachable) if (!covered.has(v)) rep.err("/testCases", "test-coverage", `verdict "${v}" is reachable but no passing test case expects it`);
  }

  return rep.result();
}

function listFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}

/** Everything in data/ (README §9). */
export function validateAll({ dataDir = "data", siteDir = null } = {}) {
  const errors = [], warnings = [];
  const add = (res) => { errors.push(...res.errors); warnings.push(...res.warnings); };
  const rel = (p) => path.relative(process.cwd(), p) || p;

  const read = (p, fallback) => {
    if (!fs.existsSync(p)) { errors.push({ file: rel(p), path: "/", rule: "missing-file", message: "file is missing" }); return fallback; }
    try { return loadJson(p); } catch (e) { errors.push({ file: rel(p), path: "/", rule: "json", message: `invalid JSON: ${e.message}` }); return fallback; }
  };

  // Raw email scan of every file in data/, JSON or not (PLAN.md §2 rule 7).
  // Report line numbers only, so check and CI logs never repeat an address.
  for (const f of listFiles(dataDir)) {
    const lines = fs.readFileSync(f, "utf8").split("\n");
    const at = lines.map((l, i) => (findEmailLike(l).length ? i + 1 : 0)).filter(Boolean);
    if (at.length) errors.push({ file: rel(f), path: "/", rule: "no-email", message: `email-like string on line(s) ${at.join(", ")} (not repeated in this log)` });
  }

  const glossaryPath = path.join(dataDir, "glossary.json");
  const reviewersPath = path.join(dataDir, "reviewers.json");
  const glossary = read(glossaryPath, null);
  const reviewers = read(reviewersPath, null);
  if (glossary) add(validateGlossary(glossary, { file: rel(glossaryPath) }));
  if (reviewers) add(validateReviewers(reviewers, { siteDir, file: rel(reviewersPath) }));

  const records = [];
  const cveDir = path.join(dataDir, "cves");
  const cveFiles = fs.existsSync(cveDir) ? fs.readdirSync(cveDir).filter((f) => f.endsWith(".json")).sort() : [];
  for (const f of cveFiles) {
    const p = path.join(cveDir, f);
    const record = read(p, null);
    if (!record) continue;
    add(validateCve(record, {
      glossary: Array.isArray(glossary) ? glossary : [],
      reviewers: Array.isArray(reviewers) ? reviewers : [],
      fileName: f,
      file: rel(p),
    }));
    records.push({ file: rel(p), record });
  }
  return { errors, warnings, records, glossary, reviewers };
}

// CLI
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const dataDir = process.argv[2] || "data";
  const siteDir = process.argv[3] || (fs.existsSync("site") ? "site" : null);
  const { errors, warnings, records } = validateAll({ dataDir, siteDir });
  const fmt = (x) => `${x.file} ${x.path} [${x.rule}] ${x.message}`;
  warnings.forEach((w) => console.log(`warn  ${fmt(w)}`));
  errors.forEach((e) => console.log(`ERROR ${fmt(e)}`));
  console.log(`${records.length} CVE record(s), ${errors.length} error(s), ${warnings.length} warning(s)`);
  process.exit(errors.length ? 1 : 0);
}
