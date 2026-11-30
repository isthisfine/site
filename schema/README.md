# isthisfine.com data model: the spec

Owner: `data`. This file is normative for the condition grammar (§2), the mini-markup (§3) and the derived fields (§5). `frontend` and `tooling` code against it. If it disagrees with PLAN.md §4, PLAN.md wins and this file is a bug: tell `data`.

## 1. Files

| File | What it is |
|---|---|
| `cve.schema.json` | One CVE record, `data/cves/<CVE-ID>.json` (JSON Schema 2020-12). |
| `glossary.schema.json` | `data/glossary.json`, published as `/glossary.json`. |
| `reviewers.schema.json` | `data/reviewers.json`. |
| `validate.mjs` | Zero-dependency validator: the schemas plus every cross-record rule in §8. API in §9. |
| `derive.mjs` | `deriveReview()`, `derivePublishedReviewers()` and `agentPromptBody()` (§5). The single implementation: the generator imports it, so the validator and the generator can never disagree. |
| `cvss.mjs` | CVSS 3.1 base-score calculator, used to check that scores match vectors (§8.2). |
| `jsonschema.mjs` | The small JSON Schema interpreter described below. |

**One engine, one parser** (PLAN.md §14). The questionnaire engine and the mini-markup parser exist once, in the browser modules users actually run: `site/assets/js/engine.js` and `site/assets/js/markup.js` (owned by `frontend`). `validate.mjs` imports them to run `testCases`, enumerate answers and lint markup. This README is the contract both sides code against; if the code and this file disagree, one of them is a bug.

**`x-text` annotations.** Every string field in the schemas is tagged `"x-text": "markup"` (mini-markup allowed) or `"x-text": "plain"` (renders literally, `textContent` only). Code can read the schema to know which is which. `x-cite: "paragraph"` marks the fields that need citations (§8.4). `x-markup-allow` limits which tokens a field may use.

The validator's JSON Schema interpreter supports only the keywords these files use (`type`, `enum`, `const`, `pattern`, `format`, `minLength`, `maxLength`, `minimum`, `maximum`, `multipleOf`, `minItems`, `maxItems`, `uniqueItems`, `items`, `properties`, `required`, `additionalProperties`, `propertyNames`, `oneOf`, `$ref` to `#/$defs/…`) and throws on any other keyword, so a schema can never silently ask for a check that isn't run. Annotations (`title`, `description`, `$comment`, `$schema`, `x-*`) are ignored.

Formats: `date` is `YYYY-MM-DD` and must be a real calendar date. `date-time` is UTC only, `YYYY-MM-DDTHH:MM:SSZ` (no offsets, no fractions), so history sorts as plain strings.

## 2. Questionnaire: condition grammar and engine semantics

### 2.1 Grammar

```
Condition :=
    "always"
  | { "q": QuestionId, "is": Value }
  | { "q": QuestionId, "in": [Value, …] }      // 1+ distinct values
  | { "answered": QuestionId }
  | { "all": [Condition, …] }                   // 1+
  | { "any": [Condition, …] }                   // 1+
  | { "not": Condition }
```

Each object form has exactly the keys shown; nothing else is allowed. `Value` is an option value of that question, or `"unknown"` (the engine-added "I don't know") when the question allows it.

### 2.2 Answers, and what "I don't know" means

- An answer is a string: one of the question's `options[].value`, or `"unknown"`.
- The engine adds an "I don't know" option with value `unknown` to every question, after the record's own options, unless the question has `"allowUnknown": false`. Records may not use `unknown` as an option value.
- A value that is neither a listed option nor an allowed `unknown` is treated as no answer.
- `unknown` is an ordinary answer value. It **counts as answered**, so it never blocks a verdict. It matches only conditions that name it: `{ "q": "q-x", "is": "yes" }` is **false** when `q-x` is `unknown`, so `{ "not": { "q": "q-x", "is": "yes" } }` is **true**, and `{ "q": "q-x", "is": "unknown" }` is true.
- So a follow-up shown with `showIf: { "q": "q-x", "is": "yes" }` stays **hidden** when `q-x` is `unknown`. A record that wants a follow-up after "I don't know" must say so, for example `{ "q": "q-x", "in": ["yes", "unknown"] }`.

### 2.3 Evaluating a condition against answers `A`

`A` holds only the answers of **visible** questions (§2.4).

| Form | True when |
|---|---|
| `"always"` | always |
| `{q, is: v}` | `A[q] === v` |
| `{q, in: vs}` | `vs.includes(A[q])` |
| `{answered: q}` | `A[q]` is set, **including** `"unknown"` |
| `{all: cs}` | every `c` is true |
| `{any: cs}` | at least one `c` is true |
| `{not: c}` | `c` is false |

A hidden or unanswered question has no value, so `is`, `in` and `answered` are false for it, and `{not: {q, is: v}}` is **true** for it. To say "answered, and not yes", write `{ "all": [ {"answered": "q-x"}, {"not": {"q": "q-x", "is": "yes"}} ] }`. To say "answered with a real value", write `{ "all": [ {"answered": "q-x"}, {"not": {"q": "q-x", "is": "unknown"}} ] }`.

### 2.4 Visibility

Walk `questions` in array order. Question `i` is visible when `showIf` is `null`, or `showIf` is true against the answers of the visible questions before it. A question that is not visible has its answer **deleted** before the next question is considered, so hiding cascades in one forward pass. `showIf` may only mention questions earlier in the array (the validator enforces this), so there are no cycles.

"Basic" questions are those with `showIf: null`; they show up front. Follow-ups appear below them as they become visible. (Display order is the frontend's call; the evaluation order is always array order.)

### 2.5 Verdict timing and result

1. **Incomplete.** Until every visible question has an answer (`unknown` counts), the engine reports the result as incomplete, with the unanswered visible question ids, and returns **no verdict**. The verdict panel shows a prompt to finish the remaining questions, not a verdict and not `not-enough-info`.
2. Otherwise, evaluate `verdictRules` in order. The **first** rule whose `when` is true wins. Its `verdict`, `message` and `actions` are the result.
3. The last rule is always `{ "when": "always", "verdict": "not-enough-info" }` (enforced), so step 2 always returns something. `"always"` is not allowed in any earlier rule.
4. With `not-enough-info`, "which answers are missing" means exactly **the visible questions answered `unknown`**, in array order. If none were answered `unknown`, the page shows the rule's message only.
5. Answers change the result live: changing an answer re-runs visibility (§2.4) and then steps 1–4.

Verdicts and their plain labels: `fine` (Fine: not applicable), `remediate` (Remediate), `likely-affected` (Likely affected: investigate), `not-enough-info` (Not enough info yet).

### 2.6 Actions

`actions` is optional (default `[]`). Each action is `{ "type": "update", "ref": <index into remediation.updates> }` or `{ "type": "mitigation", "ref": "<remediation.mitigations[].id>" }`. A `remediate` rule must have at least one action. Render actions in the order listed.

### 2.7 The implementation

`site/assets/js/engine.js` (frontend) implements this section. Its `evaluate(record, answers)` returns `{ answers, visible, hidden, missing, unknown, complete, verdict, ruleIndex }`, where `verdict` is `null` while incomplete and `{ verdict, message, actions, rule }` once complete. `settle(questions, answers)` does the visibility pass (§2.4), and `optionsFor(question)` adds the `unknown` option. The validator drives these same functions to check `testCases` and to enumerate every answer set (§8.3).

## 3. Mini-markup

The only formatting allowed in `markup` fields. Everything else, including `<`, `&`, `*`, `_`, `#` and URLs, renders as literal text. The browser parser (`site/assets/js/markup.js`, the single implementation) builds DOM nodes; it never builds an HTML string.

### 3.1 Tokens

| Syntax | Meaning |
|---|---|
| `**text**` | bold |
| `` `text` `` | inline code; contents are literal (no tokens inside) |
| `[[ref:id]]` | citation of `references[]` entry `id` |
| `{{term:id}}` | forced glossary link, shown as the term's `term` text |
| `{{term:id\|shown text}}` | forced glossary link, shown as `shown text` |
| blank line | new paragraph |

`id` in both `ref` and `term` matches `[a-z0-9]+(-[a-z0-9]+)*`.

### 3.2 Parsing algorithm (normative)

1. Replace `\r\n` with `\n`.
2. **Paragraphs:** split on a newline, optional spaces or tabs, newline (`/\n[ \t]*\n/`). Trim each piece and drop empty ones. A single `\n` inside a paragraph is just whitespace.
3. **Inline scan**, left to right within a paragraph. At each position, try these in order and take the first that matches:
   1. `` ` ``: if another `` ` `` follows later in the paragraph with at least one character between and no `\n` between, that is a **code** token holding the literal text between. Otherwise a literal `` ` ``.
   2. `[[ref:`: if `/^\[\[ref:([a-z0-9]+(?:-[a-z0-9]+)*)\]\]/` matches here, a **ref** token. Otherwise a literal `[`.
   3. `{{term:`: if `/^\{\{term:([a-z0-9]+(?:-[a-z0-9]+)*)(?:\|([^{}|\n]+))?\}\}/` matches here, a **term** token (shown text trimmed; whitespace-only shown text counts as absent). Otherwise a literal `{`.
   4. `**`: a **bold mark**.
   5. Anything else: literal text (merge adjacent literal characters).
4. **Bold pairing:** pair bold marks left to right (1st with 2nd, 3rd with 4th, …). The tokens between a pair are bold. A pair with nothing between them renders as literal `****`; a final unpaired mark renders as literal `**`. Bold never nests; code, refs and terms may sit inside bold.
5. **Unknown ids:** a `ref` whose id isn't in the record's `references`, or a `term` whose id isn't in the glossary, renders as its raw source text, literally. (The validator stops these from shipping.)

### 3.3 Rendering guidance (frontend decides the look)

- `ref` → a link to `#ref-<id>` on the same page. Numbering by order of first citation on the page is suggested.
- `term` → the glossary pop-up trigger described in PLAN.md §5.5.
- Code spans are never auto-linked.

### 3.4 Where markup is allowed

`markup` fields in CVE records: `summary`, `affected[].notes`, `assessment.headline`, `assessment.reality`, `assessment.timeToExploit.explanation`, `detection[].sign`, `detection[].howWouldIKnow`, `questions[].prompt`, `questions[].howWouldIKnow`, `verdictRules[].message`, `remediation.updates[].notes`, `remediation.mitigations[].text`.

Glossary: `short` allows bold and code only (it is the pop-up, so no links inside it). `long` allows bold, code and `{{term:}}`. Glossary entries never use `[[ref:]]`.

Every other string is `plain`, including `title`, `official.description` (verbatim), option labels, every `agentHint`, `agentPrompt.lookFor`, `history[].summary`, `fun.roast` and reference titles. Plain text goes in with `textContent` and nothing else.

## 4. CVE record notes

Field names and meanings are PLAN.md §4.1–4.7. Additions and clarifications:

- `aliases`: lower-case search strings (for example `"log4j"`, `"regresshion"`).
- `assessment.takeaway` (required): the site's own one-line take, shown on list cards next to the official score and used as the CVE stub page's meta description. Plain text, at most **120 characters**, and no mini-markup characters at all: `**`, `` ` ``, `[[` and `{{` are rejected. It only restates what `assessment.reality` already says with citations, and adds no new facts (reviewers check this; the validator can't).
- `assessment.timeToExploit.bucket` means roughly **how long an attacker who already has a working exploit needs to succeed against one vulnerable system**: effort per target. It is not the time from disclosure to a public exploit (that's `exploitMaturity`), and it is not a patch window. `minutes`: one request or a few tries. `hours` and `days`: repeated attempts, like winning a race. `weeks-plus`: sustained effort per target. The cited `explanation` says where the figure comes from, and says the time is unknown when no source gives one.
- `affected[].fixedIn` may be empty when there is no fixed release (say so in `notes`).
- `official.cvss.source` is `nvd` when NVD's own (Primary) score is used, `cna` when the CNA's score is used because NVD hasn't scored it. `sourceName` is the scorer's name as NVD shows it (`"NIST"`, `"Red Hat, Inc."`, `"Apache Software Foundation"`).
- `official.description` is the English description from the CVE record, verbatim.
- `references[].kind`: `nvd`, `cve` (cve.org), `cna`, `vendor`, `cisa`, `distro`, `research`, `news`, `other`. All URLs are `https://`.
- `detection[]`: signs of an **existing compromise** ("Am I already compromised?"), not exposure checks. If there are no known reliable signs, say so in a `sign` and cite why.
- `testCases[]` are source-only. `note` is an optional plain-text explanation for humans.
- `review` and `agentPrompt.text` are derived (§5). Leave them out of source files.

## 5. Derived fields

Both live in `derive.mjs`. The generator writes them into the published JSON. If a source file contains either one, the validator derives it and rejects any mismatch.

### 5.1 `review`

`history` is sorted by `at` (validator-enforced), so "first" and "last" mean in time order. "Human" means the reviewer's `kind` is `human` in `reviewers.json`.

| Field | Derivation |
|---|---|
| `draftedBy` | `by` of the `drafted` entry (always `history[0]`) |
| `reviewedBy` | distinct `by` values of `reviewed` and `published` entries, in first-appearance order |
| `publishedBy`, `publishedAt` | `by` and `at` of the **first** `published` entry, else `null` |
| `lastUpdatedBy`, `lastUpdatedAt` | `by` and `at` of the last `drafted`, `updated`, `published` or `retracted` entry. The CVE list sorts on `lastUpdatedAt`. |
| `lastReviewedBy`, `lastReviewedAt` | `by` and `at` of the last `reviewed`, `published` or `updated` entry **by a human**, else `null`. This is what resets the stale timer. |
| `staleAfterDays` | `90` |
| `selfReviewed` | `true` when exactly one distinct human appears anywhere in `history`. AI entries don't count as a person, so "drafted by `claude`, published by one admin" is `true`: no second human checked it. A record with no human entries is `false`. |

**Stale** (computed in the browser): `lastReviewedAt` is `null`, or more than `staleAfterDays` days before today.

### 5.2 `agentPrompt.text`

`agentPromptBody(record)` returns exactly this (lines joined with `\n`):

```
Check whether <id> (<title>) affects the system we are looking at.

Look for:
- <lookFor[0]>
- <lookFor[1]>
…

Answer these questions:
- <questions[0].id>: <questions[0].agentHint>
- <questions[1].id>: <questions[1].agentHint>
…
```

Every question is listed, follow-ups included, in array order. The body is capped at **150 words** (split on whitespace), enforced by the validator. The generator builds the full text as `agentPromptBody(record) + "\n\n" + footer`, where `footer` is `tools/templates/agent-footer.txt` with its JSON URL filled in (tooling owns the footer). The prompt never includes `fun`.

### 5.3 `reviewers` (published JSON only)

`derivePublishedReviewers(record, reviewers)` returns a map from every distinct `history[].by` id to `{ displayName, kind, avatar, linkedinUrl, gravatarUrl, page }`, where `page` is `/reviewers/#<id>`. This lets the CVE page show names without a second fetch. Source files must not contain it; published JSON must, and it must equal the derived map (key order doesn't matter).

## 6. Glossary rules

- `id`s are unique. `term` and all `aliases` are unique across the whole glossary, compared case-insensitively, so auto-linking is never ambiguous.
- `learnMore` is `null` or a Learn path like `/learn/reading-a-cvss-vector/`, optionally with an anchor on that page (`/learn/how-fast/#kev`). Whether that page exists is checked by `tools/check.mjs` (internal links), not here.
- Every `{{term:id}}` anywhere (CVE records and glossary `long`) must exist.
- Auto-linking guidance (PLAN.md §5.5, frontend owns it): match `term` and `aliases` case-insensitively, whole word (not touching `[A-Za-z0-9]` on either side), longest match first; link only the first mention per section; never inside code, refs, forced term links or the pop-ups themselves.

### 6.1 Learn page paths (proposed, pending lead confirmation)

The glossary's `learnMore` uses these paths. `content` creates the pages and `frontend`'s `labels.js` links badges to them, so we all need the same six:

| PLAN.md §5.6 page | Path |
|---|---|
| 1. The headline vs. the reality | `/learn/headline-vs-reality/` |
| 2. Who can reach it? | `/learn/who-can-reach-it/` |
| 3. What does the attacker get? | `/learn/what-does-the-attacker-get/` |
| 4. How fast? | `/learn/how-fast/` |
| 5. Am I already compromised? | `/learn/already-compromised/` |
| 6. Reading a CVSS vector | `/learn/reading-a-cvss-vector/` |

## 7. Reviewer rules

- `id`s are unique. `avatar` is `null` or exactly `assets/reviewers/<id>.jpg`; when `siteDir` is given to the validator, that file must exist.
- `human`: at least one of `linkedinUrl` and `gravatarUrl`. `profileSource: "gravatar"` needs a `gravatarUrl`.
- `ai`: `linkedinUrl` and `gravatarUrl` are `null` and `profileSource` is `"manual"`.
- There are no email, bio, title or location fields, and `additionalProperties: false` keeps it that way.

## 8. Cross-record rules (validate.mjs)

Errors fail `npm run check`. Warnings print but pass.

### 8.1 Identity
- The file name is `<id>.json`. `epssUrl` is exactly `https://api.first.org/data/v1/epss?cve=<id>`.
- Unique within a record: question ids, option values within a question, detection ids, mitigation ids, reference ids.

### 8.2 Official score and KEV
- `official.cvss.baseScore` ≥ **7.5**. No override.
- The vector's prefix matches `version` (`CVSS:3.1/` or `CVSS:4.0/`). For 3.1 the vector must have all eight base metrics, and the base score computed from it (CVSS 3.1 spec, §7) must equal `baseScore`. 4.0 vectors are format-checked only.
- `kev.listed` is `true` exactly when `kev.dateAdded` is set, and `dateAdded` ≤ `checkedAt`.
- `kev.listed: true` requires `assessment.exploitMaturity: "exploited-in-the-wild"`.
- At least one reference has `kind: "nvd"`.

### 8.3 Questions and rules
- `showIf` mentions only questions earlier in the array. `when` mentions only existing questions. Every `is`/`in` value is an option of that question, or `unknown` when it is allowed. `unknown` is never an option value.
- The last rule is `"always"` → `not-enough-info`; no earlier rule uses `"always"`.
- Action refs resolve. A `remediate` rule has 1+ actions. (Warning: an update or mitigation no rule points to.)
- **Exhaustive check.** The validator enumerates every reachable answer set (each visible question × its options and `unknown`; capped at 200,000 combinations, above which this check is skipped with a warning). From that it finds the verdicts the rules can reach, and any rule that can never be the first match (an error, except the final fallback).

### 8.4 Citations and markup
- Every `[[ref:id]]` resolves to `references[]`; every `{{term:id}}` to the glossary.
- In `assessment.reality` and `assessment.timeToExploit.explanation` (`x-cite`), every paragraph has at least one `[[ref:]]` (error), and every sentence without one is a warning to look at.
- Markup must be well-formed: no lone `` ` ``, unpaired `**`, or `[[`/`{{` that don't form a valid token. These would render literally, so they're almost always typos.
- Plain fields must not contain `[[ref:`, `{{term:` or `**`. `assessment.takeaway` is stricter: no `**`, `` ` ``, `[[` or `{{` at all.
- **No exploit code, ever** (owner rule, PLAN.md §14), rule `exploit-link`. A reference is rejected when:
  - its host, or a subdomain of it, is in `EXPLOIT_CODE_HOSTS`: exploit-db.com, packetstormsecurity.com/.net/.org, packetstorm.news, sploitus.com, 0day.today, cxsecurity.com, seebug.org, vulhub.org, gist.github.com, githubusercontent.com, pastebin.com;
  - its host is in `CODE_HOSTS` (github.com, gitlab.com, bitbucket.org, codeberg.org, gitee.com, sr.ht, sourceforge.net), unless it is one of:
    - a GitHub security advisory page on github.com: `/advisories/GHSA-…` or `/<owner>/<repo>/security/advisories/GHSA-…`;
    - an allowed view of a reviewed repo in `REVIEWED_CODE_REPOS` (`host/owner/repo`, matched case-insensitively, per host). Today that's `github.com/cisagov/log4j-affected-db` and `github.com/tukaani-project/xz`. The allowed views, after `/<owner>/<repo>/` (GitLab's `-/` is skipped), are: the root, `commit/<id>`, `pull/<n>` (and `/files`, `/commits`), `merge_requests/<n>` (and `/diffs`, `/commits`), `issues`, `issues/<n>` and `security/advisories/GHSA-…`. Release pages (`releases`, `releases/tag/…`) are not allowed: they put downloads, possibly backdoored tarballs, one click away (PLAN.md §14 amendment). Cite the vendor's release notes instead.

    These are rejected on every code host, reviewed repo or not: a `blob`, `raw`, `tree` or `archive` path segment, `releases/download`, and a final segment ending in `.patch` or `.diff`. Path segments are percent-decoded before matching. Repo names prove nothing, so there's no name test.

    Add a repo to `REVIEWED_CODE_REPOS` only when a record needs it, after checking that it holds no exploit code. A URL can't tell a fix commit from an attacker's commit, so commit, PR and MR links in a reviewed repo must point at a fix or revert, never at the change that introduced the flaw. The reviewer confirms that, and the admin skill asks;
  - its title matches `/proof[- ]of[- ]concept code|exploit code|\bPoC\b.*(code|repo)/i`.

  To say a PoC exists, cite an advisory or write-up that reports it. Hosts are matched case-insensitively after URL parsing (so `..` segments and a trailing dot don't get around it). GitHub Pages blogs (`*.github.io`) aren't code hosts. Cases: `schema/fixtures/exploit-link-cases.json`.

### 8.5 History and status
- `history` is sorted by `at`. `history[0]` is the only `drafted` entry. Every `by` exists in `reviewers.json`.
- `reviewed` entries have `fields: []`. `drafted` and `updated` entries list 1+ fields (`"*"` means all).
- An AI reviewer can only author `drafted` or `updated` entries, always with `aiSuggested: true`. `reviewed`, `published` and `retracted` need a human.
- `status: "draft"`: no `published` or `retracted` entries. `"published"`: at least one `published` entry, and the last of the `published`/`retracted` entries is `published`. `"retracted"`: the last of those is `retracted`, with a `published` entry before it.

### 8.6 Test cases (source mode)
- At least one test case, and at least one per verdict the rules can reach (from §8.3's enumeration).
- Each test case answers exactly the questions visible under its own answers (no hidden ones, none missing), with valid values, and the reference engine must return `expect`.

### 8.7 Everything else
- `fun` only when `tradeName` is set.
- `agentPromptBody(record)` is at most 150 words.
- No email-like string (`/[^\s@]+@[^\s@]+\.[^\s@]+/`) in any file under `data/`.

### 8.8 Published mode
`validateCve(record, { mode: "published" })` checks the generator's output in `site/cves/<id>.json`: `testCases` must be absent, `review`, `reviewers` (§5.3) and `agentPrompt.text` must be present and equal the derived values (`agentPrompt.text` must start with `agentPromptBody(record) + "\n\n"`), and `status` is `published` or `retracted`.

## 9. Validator API

```js
import {
  validateAll,        // ({ dataDir, siteDir? }) → { errors, warnings, records, glossary, reviewers }
  validateCve,        // (record, { glossary, reviewers, fileName?, mode? = "source" }) → { errors, warnings }
  validateGlossary,   // (glossary) → { errors, warnings }
  validateReviewers,  // (reviewers, { siteDir? }) → { errors, warnings }
  findEmailLike,      // (string) → string[]  (matches of the email pattern)
  EMAIL_PATTERN,
  exploitLinkProblem, // ({ url, title }) → string | null  (why a reference breaks the exploit-link rule)
  isExploitCodeUrl,   // (url) → boolean  (the URL part of that rule; false for a non-URL; the admin skill filters NVD references with it)
  EXPLOIT_CODE_HOSTS, CODE_HOSTS, REVIEWED_CODE_REPOS, EXPLOIT_TITLE_PATTERN,
} from "../schema/validate.mjs";
import { deriveReview, derivePublishedReviewers, agentPromptBody, AGENT_PROMPT_MAX_WORDS } from "../schema/derive.mjs";
// The engine and parser the validator uses are frontend's browser modules:
import { evaluate, settle, optionsFor } from "../site/assets/js/engine.js";
import { parse } from "../site/assets/js/markup.js";
```

Each issue is `{ file, path, rule, message }`, where `path` is a JSON pointer such as `/questions/2/showIf`. `node schema/validate.mjs [dataDir] [siteDir]` prints every issue and exits `1` on any error.
