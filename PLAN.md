# isthisfine.com: Project Plan

Status: approved plan, ready for the agent team. Written 2026-11-24 from a design interview with the site owner.
The original brief is in `overview.txt`. This document replaces it wherever the two differ.

---

## 0. How to run this plan

1. Open an **interactive** Claude Code session with `isthisfine/` as the working directory. Agent teams can't be spawned with `-p` or from SDK sessions.
2. `.claude/settings.json` sets `CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1` and the two hooks in §10.3. Start or restart the session in this folder so these settings load.
3. Kick it off with:

   > Read PLAN.md and create the agent team it describes (an agent team, not subagents).

4. Teammates inherit the lead's permission mode. There is no `sf` guard hook (§14, 2026-11-24).

**Lead:** your instructions are in §11. Create the team in §11.1, using the spawn prompts in §11.3 word for word (fill in nothing; they are complete), then create the task list in §11.4. You coordinate and integrate. You write no feature code.

If a session dies: in-process teammates can't be resumed. All progress lives in the shared task list and git, so a new lead can re-read this plan plus `git log` and spawn a new team that continues from the open tasks.

---

## 1. Product

**isthisfine.com** helps people decide, calmly, whether a severe CVE actually matters to them, and teaches a repeatable way of thinking about vulnerabilities.

### 1.1 Goals
- **Step-through guide per CVE.** Each CVE with an **official CVSS base score ≥ 7.5** gets a questionnaire. All basic questions show at once. Follow-up questions appear below them as earlier answers unlock them. Every question has a "How would I know?" explanation and an agent hint (for example, "kernel version", which might mean `uname -r`). The answers produce one of four verdicts (§4.4).
- **Headline vs. reality.** Show the official score next to the site's own assessment, because official records are often thin while the headlines are alarming.
- **Education.** Badges on every CVE: impact type, who can reach it, how fast it can be exploited, exploit maturity, and how to detect an existing compromise. Six Learn pages explain the thinking behind them.
- **Agent friendly.** All data is available as static JSON with an `llms.txt` guide. Every CVE has a short, copyable agent prompt.
- **Honest provenance.** A full review history on every CVE (who drafted, reviewed, published and updated it, and when), with AI involvement credited.
- **A bit of fun.** A Lame Name Score for CVEs with marketing names (§5.9).

### 1.2 Non-goals for v1 (see §13, Later)
Email subscriptions, a contact form, a two-person review rule, any backend.

### 1.3 The 7.5 cutoff
The cutoff is the **official base score**: CVSS v3.1 from NVD, or v4.0 if it's the only version available. If NVD hasn't scored a CVE yet, use the score from the CNA (the organization that issued the CVE, often the vendor) and record its source. The site's own assessment can be much lower, and that contrast is the point of the site. Nothing below 7.5 is ever listed, and there is no override.

---

## 2. Hard rules (also in CLAUDE.md, and they apply to every agent)

1. **No backend.** Static files only. No Spacefast Functions, Zero, database, crons or forms.
2. **No build step for the browser.** Plain HTML, CSS and ES-module JavaScript. Nothing is compiled or bundled. Developer tooling (Node scripts, tests) lives outside `site/`, and no npm package is ever served to the browser.
3. **Third-party in the browser only from Spacefast, Automattic and LinkedIn, and only when a feature needs it.** Allowed hosts: Spacefast (`spacefast.com`, `*.spacefast.com`, `*.space.fast`), Automattic (`gravatar.com`, `*.gravatar.com`, `wordpress.com`, `*.wordpress.com`, `*.wp.com`) and LinkedIn (`linkedin.com`, `*.linkedin.com`, `*.licdn.com`). Every other host stays banned: no other CDNs, web fonts, analytics, embeds or remote images. A feature that loads from an allowed host adds exactly that host to the CSP (rule 4), never a scheme-wide source such as `https:`. The two user-content wildcards, `*.space.fast` (anyone's Space) and `*.wordpress.com` (anyone's blog), are allowed only in `img-src` and `media-src`. Anywhere else, a feature lists the exact host. /privacy/ must name every host a page actually loads. Questionnaire answers never go to any of them (rule 6). Today nothing loads from them: Gravatar avatars are still copied in (§8.6), and platform injection stays off (`site/sf.jsonc`) until a feature needs it.
4. **Strict CSP.** `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. No inline `<script>`, no inline event handlers, no `style=""` attributes. Add `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and `Permissions-Policy` with everything turned off.
5. **Data is never HTML.** Text from JSON goes into the DOM with `textContent` or `createElement`. Never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or `eval` with data. Formatting uses only the allowlisted mini-markup in §4.6, parsed into DOM nodes.
6. **Questionnaire answers never leave the browser.** No network calls carry them, and the page says so.
7. **No email addresses anywhere in `data/` or `site/`.** Enforced by `npm run check`.
8. **External links** use `target="_blank" rel="noopener noreferrer"`.
9. **Spacefast (`sf`):** agents and scripts may run any `sf` command without asking (publish, promote, rollback, settings), but only against space `is-this-fine` on team `tyler-team-2`. Never touch any other space. Production is built by Spacefast from every push to `main` of the public repo **github.com/isthisfine/site** (§10.4), so a merge or push to `main` is a promote: only when the owner (or an admin, via `admin/AGENTS.md`) says so. Production builds leave drafts out, except before the real launch (the pre-launch exception in §14 and §10.4). Manual previews (`npm run preview`) use `--source-type direct-upload` so no git author metadata is sent. There is no `sf` guard hook.
10. **No made-up threat intelligence.** Every important claim in an assessment cites a reference (§4.2). If a fact can't be sourced, say it's unknown.
11. **File ownership** (§11.2): edit only the files you own, and message the owner for anything else.

---

## 3. Architecture & repo layout

```
isthisfine/
├── PLAN.md  CLAUDE.md  REPORT.md (written at the end)  overview.txt
├── package.json            # dev tooling only; NEVER inside site/
├── .claude/settings.json   # agent-teams flag + hooks
├── .claude/hooks/          # sf-guard.sh, task-completed.sh
├── schema/                 # cve.schema.json, glossary.schema.json, reviewers.schema.json, validate.mjs
├── data/                   # SOURCE OF TRUTH (not published)
│   ├── cves/<CVE-ID>.json  # drafts + published + retracted
│   ├── glossary.json
│   └── reviewers.json
├── tools/                  # generate.mjs, preview.mjs, serve.mjs, check.mjs, templates/, itf/ (the CVE helper, §8)
├── contribute/             # contributor workflow: AGENTS.md (any LLM), CLAUDE.md imports it (§8)
├── admin/                  # admin workflow: review, publish, merge = deploy (§8)
├── tests/                  # unit/ (node:test), e2e/ (Playwright + axe)
└── site/                   # ONLY what is published to Spacefast (publishRoot = site/)
    ├── .spacefast/         # links to space is-this-fine on team tyler-team-2 (don't touch)
    ├── index.html          # home: hero + CVE list
    ├── assets/css/  assets/js/  assets/reviewers/<id>.jpg
    ├── cve/<CVE-ID>/index.html      # GENERATED stub page per CVE
    ├── cves/index.json  cves/<CVE-ID>.json  cves/<CVE-ID>.xml   # GENERATED
    ├── glossary.json  feed.xml  sitemap.xml                       # GENERATED
    ├── reviewers/index.html  hall-of-hype/index.html              # GENERATED
    ├── learn/…  agents/index.html  privacy/index.html             # hand-written
    └── llms.txt  robots.txt  (+ header config file, §10.2)
```

- `tools/generate.mjs` reads `data/` and writes every **GENERATED** file into `site/`. Generated files are committed, so the committed `site/` always equals production.
- **Drafts never reach `site/` in a committed state.** `npm run preview` generates with drafts included (each with a "pending review" banner and `noindex`), publishes a preview, then regenerates without drafts (§10.1).
- The current `site/index.html` (the burning-room dog) is the brand. Keep the illustration and its animations. Move its inline `<style>` into `assets/css/` to satisfy the CSP.

---

## 4. Data model

The `data` teammate writes the JSON Schemas (draft 2020-12) in `schema/`. The validator (`schema/validate.mjs`) has **zero dependencies**: it checks the schema rules below plus the cross-record rules in §4.8. Field names below are normative.

### 4.1 CVE record (`data/cves/<CVE-ID>.json`)

```jsonc
{
  "schemaVersion": 1,
  "id": "CVE-2024-6387",
  "status": "draft",                 // draft | published | retracted
  "tradeName": "regreSSHion",        // optional marketing name
  "aliases": ["regresshion"],        // optional, for search
  "title": "OpenSSH signal-handler race lets remote attackers run code as root",
  "summary": "Plain-language paragraph, mini-markup allowed (§4.6).",

  "affected": [
    { "vendor": "OpenBSD", "product": "OpenSSH",
      "versions": "8.5p1 – 9.7p1 (and < 4.4p1)",  // human-readable
      "fixedIn": ["9.8p1"], "notes": "glibc-based Linux; OpenBSD itself not affected" }
  ],

  "official": {
    "cvss": { "version": "3.1", "baseScore": 8.1,
              "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
              "source": "nvd",       // nvd | cna
              "sourceName": "NVD" },
    "cwe": ["CWE-362"],
    "publishedAt": "2024-07-01",
    "description": "Official description text, verbatim."
  },

  "kev": { "listed": false, "dateAdded": null, "checkedAt": "2026-11-24" },
  "epssUrl": "https://api.first.org/data/v1/epss?cve=CVE-2024-6387",   // link only; EPSS is never stored

  "assessment": {
    "headline": "What the scary headline says.",
    "reality": "What actually has to be true for this to hurt you. [[ref:qualys]]",
    "impact": ["rce"],               // §4.3
    "access": "unauthenticated-remote",
    "userInteraction": false,
    "timeToExploit": { "bucket": "hours", "explanation": "…" },
    "exploitMaturity": "poc-public"
  },

  "detection": [
    { "id": "d1", "sign": "…", "howWouldIKnow": "…", "agentHint": "…" }
  ],

  "questions":    [ /* §4.4 */ ],
  "verdictRules": [ /* §4.4 */ ],
  "remediation": {
    "updates":     [ { "product": "OpenSSH", "target": "9.8p1 or later", "notes": "…" } ],
    "mitigations": [ { "id": "m1", "text": "Set LoginGraceTime 0 (trade-off: …)" } ]
  },

  "agentPrompt": { "lookFor": ["OpenSSH server version", "glibc vs musl", "LoginGraceTime setting", "internet exposure of port 22"] },

  "references": [
    { "id": "nvd",    "kind": "nvd",      "title": "NVD CVE-2024-6387", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" },
    { "id": "qualys", "kind": "research", "title": "Qualys advisory",   "url": "https://…" }
  ],

  "history": [ /* §4.7 */ ],

  "fun": {                           // only allowed when tradeName is set (§5.9)
    "lameNameScore": 3, "roast": "…", "stickers": ["has-logo", "is-a-pun"]
  },

  "testCases": [                     // source-only; stripped by the generator
    { "answers": { "q-openssh": "yes", "q-version": "affected" }, "expect": "likely-affected" }
  ]
}
```

### 4.2 References & claims
- `references[]` is required (at least one `nvd`, plus a vendor advisory or CISA entry where one exists).
- Every sentence in `assessment.reality` and `timeToExploit.explanation` that makes a factual claim carries a `[[ref:<id>]]` citation, and the validator checks that every cited id exists.
- `kev.checkedAt` is required. EPSS is linked (`epssUrl`), never stored.

### 4.3 Fixed categories
| Field | Values |
|---|---|
| `assessment.impact[]` (1+) | `rce`, `privilege-escalation`, `info-disclosure`, `data-tampering`, `dos`, `auth-bypass`, `supply-chain` |
| `assessment.access` | `unauthenticated-remote`, `authenticated-remote`, `adjacent-network`, `local-account`, `physical` |
| `assessment.userInteraction` | boolean |
| `assessment.timeToExploit.bucket` | `minutes`, `hours`, `days`, `weeks-plus` |
| `assessment.exploitMaturity` | `none-known`, `poc-public`, `exploited-in-the-wild` (must be this when `kev.listed`) |
| `fun.stickers[]` | `has-logo`, `has-website`, `named-before-details`, `has-merch`, `is-a-pun` |

Display labels for every value live in one shared module (`site/assets/js/labels.js`, owned by frontend) and each badge links to its Learn page (§5.6).

### 4.4 Questions, verdicts, rules
```jsonc
"questions": [
  { "id": "q-openssh", "prompt": "Do you run an OpenSSH server (sshd)?",
    "options": [ { "value": "yes", "label": "Yes" }, { "value": "no", "label": "No" } ],
    "howWouldIKnow": "Explanation for a human.",
    "agentHint": "Is sshd installed/running; which package provides it.",
    "showIf": null },                      // null → basic question, shown up front
  { "id": "q-version", "prompt": "…", "options": [ … ], "howWouldIKnow": "…", "agentHint": "…",
    "showIf": { "q": "q-openssh", "is": "yes" } }
]
```
- The engine adds an **"I don't know"** option (`unknown`) to every question unless `"allowUnknown": false`.
- **Condition grammar** (used by `showIf` and `when`):
  `"always"` | `{ "q": id, "is": v }` | `{ "q": id, "in": [v…] }` | `{ "answered": id }` | `{ "all": [C…] }` | `{ "any": [C…] }` | `{ "not": C }`
- `showIf` may only reference **earlier** questions, so there are no cycles. If a question becomes hidden, its answer is cleared.
- `verdictRules[]` are evaluated in order once **all visible questions are answered**, and the first match wins. The **last rule must be `"when": "always"`** with verdict `not-enough-info`.
  ```jsonc
  { "when": { "q": "q-openssh", "is": "no" }, "verdict": "fine",
    "message": "No sshd, no exposure.", "actions": [] },
  { "when": { "all": [ … ] }, "verdict": "remediate", "message": "…",
    "actions": [ { "type": "update", "ref": 0 }, { "type": "mitigation", "ref": "m1" } ] }
  ```
- **Verdicts** (plain-spoken):
  `fine` (Fine: not applicable) · `remediate` (Remediate: lists updates and/or mitigations) · `likely-affected` (Likely affected: investigate) · `not-enough-info` (Not enough info yet: says which answers are missing).
- `testCases[]` (at least one per verdict that the rules can reach) drive the unit tests for the rule engine.

### 4.5 Agent prompt
The generator composes `agentPrompt.text` into the published JSON from: the CVE id, title, `lookFor[]`, each question's `agentHint` keyed by question id, the record's JSON URL, and the **standard safety footer** (one shared string in `tools/templates/agent-footer.txt`):

> Use only read-only checks. Show each command and wait for my OK before running it. Never change configuration, install, update or apply mitigations unless I explicitly ask. Report findings mapped to the question ids above so I can enter them on isthisfine.com. Full details: <JSON URL>

The prompt says **what to look for, never how to walk the user through it**. Budget: at most 150 words before the footer, enforced by the validator.

### 4.6 Mini-markup (the only formatting allowed in text fields)
`**bold**` · `` `code` `` · `[[ref:id]]` (citation link to a reference) · `{{term:id}}` or `{{term:id|shown text}}` (forced glossary link) · blank line = new paragraph. Anything else, including `<`, renders literally. The frontend parser builds DOM nodes and never strings of HTML.

### 4.7 Review history
```jsonc
"history": [
  { "at": "2026-11-24T15:02:00Z", "by": "claude", "action": "drafted",
    "summary": "Initial draft by the agent team.", "fields": ["*"], "aiSuggested": true },
  { "at": "…", "by": "<reviewerId>", "action": "reviewed", "summary": "Checked; no changes.", "fields": [] },
  { "at": "…", "by": "<reviewerId>", "action": "published", "summary": "…", "fields": [] }
]
```
- `action`: `drafted` | `updated` | `reviewed` (checked with no content change, which resets the stale timer) | `published` | `retracted`.
- `aiSuggested: true` marks entries where AI-written text was accepted, displayed as "AI-suggested text, approved by X".
- The generator **derives** a `review` block into the published JSON: `draftedBy`, `reviewedBy`, `publishedBy`, `publishedAt`, `lastUpdatedBy`, `lastUpdatedAt`, `lastReviewedBy`, `lastReviewedAt`, `staleAfterDays: 90`, `selfReviewed` (true when one person filled every role). Source files must not hand-write these. If present, the validator rejects any mismatch.
- **Staleness is computed in the browser** from `lastReviewedAt` vs. today, because a static file can't know the date. `llms.txt` explains the rule to agents. The generator prints any stale records to the console.

### 4.8 Glossary & reviewers
- `data/glossary.json`: `[{ "id", "term", "aliases": [], "short", "long", "learnMore": "/learn/…" | null }]`. Seed it with ~30 terms (CVE, CVSS, vector, RCE, PE, KEV, EPSS, CWE, PoC, IoC, CNA, NVD, zero-day, …).
- `data/reviewers.json`: `[{ "id", "kind": "human" | "ai", "displayName", "linkedinUrl": null, "gravatarUrl": null, "avatar": "assets/reviewers/<id>.jpg" | null, "profileSource": "gravatar" | "manual", "refreshedAt" }]`. Seed it with one AI reviewer: `{ "id": "claude", "kind": "ai", "displayName": "Claude (AI agent team)" }`. Human admins are added by the admin skill on first run (§8.6). **No email fields exist.**
- Cross-record checks: every `history[].by` exists in `reviewers.json`; every `{{term:id}}` exists; question ids are unique; ids in `showIf` and `when` exist; `fun` only when `tradeName`; `exploitMaturity` is consistent with `kev`; the official score is ≥ 7.5; no email-like string (`/[^\s@]+@[^\s@]+\.[^\s@]+/`) anywhere in `data/` or `site/`.

---

## 5. Site features

Tone: keep the landing page's warm "this is fine" style (palette, rounded type, the dog, light and dark modes via `prefers-color-scheme` plus a toggle). **CVE pages are calmer and denser**, built for reading under stress. Humor lives on the home page, in small touches, and in the Lame Name box. Verdicts are plain-spoken.

### 5.1 Global layout
- Header nav: **CVEs · Learn · For agents**.
- Footer: disclaimer ("Informational only, not professional advice. Vendor advisories take precedence."), privacy link, licenses (data CC BY 4.0, code MIT), **Hall of Hype** link, and the KC Green homage line from the current page.
- No "Contact" link in v1.

### 5.2 Home (`/`)
A smaller dog hero, a one-line pitch, then the CVE list.

### 5.3 CVE list
- Sorted by `lastUpdatedAt`, newest first.
- Filters: impact, access, time to exploit, actively exploited (KEV).
- Text search over IDs, trade names, aliases, vendors and products.
- Each card shows the ID, trade name, official score next to the site's take, and the badges.
- Loaded from `/cves/index.json`.

### 5.4 CVE page (`/cve/<ID>/`)
- The generated stub contains a real `<title>`, meta description, canonical link, Open Graph tags, and a `<noscript>` summary. `assets/js/cve-page.js` then renders from `/cves/<ID>.json`.
- Top to bottom:
  1. Title, trade name, summary line ("Published by X · date · Updated by Y · date · Last reviewed N days ago", with names linking to `/reviewers/#<id>`), and the stale notice (> 90 days)
  2. **The headline vs. the reality**: the official score and vector next to the site's assessment, with citations
  3. Badges
  4. Affected and fixed versions
  5. **Questionnaire**: basic questions up front, follow-ups below, each with an expandable "How would I know?"
  6. **Verdict** panel with remediation actions
  7. "Am I already compromised?" (detection)
  8. **Agent overview**: an expandable section with the prompt and a Copy button
  9. Lame Name box (if any)
  10. References
  11. **Review history**, collapsible, newest first
  12. "Get updates": a link to the per-CVE Atom feed.
- A privacy line next to the questionnaire: "Your answers stay in this browser."
- Draft (preview only): a "Pending human review" banner and `noindex`. Retracted: a banner, and the page stays up.

### 5.5 Glossary pop-ups
Each section auto-links only the first mention of a glossary term or alias (case-insensitive, whole word, never inside code). Forced links come from `{{term:…}}`. The pop-up opens by keyboard, closes with Esc, returns focus to the link, and has `aria-expanded` and a proper role.

### 5.6 Learn (`/learn/`)
Six short pages, all with glossary links:
1. The headline vs. the reality
2. Who can reach it? (threat horizon and access)
3. What does the attacker get? (impact types)
4. How fast? (time to exploit and exploit maturity)
5. Am I already compromised? (detection basics)
6. Reading a CVSS vector

Each badge links to its page.

### 5.7 For agents (`/agents/`) and `llms.txt`
A human-readable explanation of the files in §6, the standard prompt for pulling a CVE's details, the staleness rule, the license, and a mention of the Hall of Hype.

### 5.8 Reviewers (`/reviewers/`), generated
Each admin's avatar (copied locally, or initials), display name, LinkedIn and/or Gravatar links, and the CVEs they drafted, reviewed or published. The AI reviewer is listed and clearly labeled.

### 5.9 Lame Name Score (just for fun)
- Shown only when `tradeName` is set, in its own box labeled **"Just for fun: this has no effect on your risk."**
- 1–5 hype megaphones (an icon from `assets/js/icons.js`; Hall of Hype uses the same icon inline), never flames. Fixed labels:
  1. *Honestly, fine*
  2. *Someone had a whiteboard*
  3. *There's a logo, isn't there*
  4. *Registered a domain before the patch shipped*
  5. *Has a theme song*
- A required one-line roast, plus optional stickers (§4.3).
- Never affects verdicts, badges, list filters or sort order, and is left out of the agent prompt. It stays in the JSON under `fun`.
- **Tone rule:** roast the name and the marketing, never the researchers, the vendor's staff, or the people affected.
- `/hall-of-hype/` (generated, linked from the footer and listed in `llms.txt`) ranks named CVEs by score, then by date, showing each roast and its stickers.

### 5.10 Privacy (`/privacy/`)
- Only Spacefast's server-side analytics: no cookies and no browser scripts.
- Questionnaire answers never leave the browser.
- No email addresses are collected.

### 5.11 Quality bars
- WCAG 2.2 AA: full keyboard use, visible focus, honors `prefers-reduced-motion`, contrast checked in both color modes.
- Total JS + CSS under **300 KB uncompressed** across the site (CVE JSON not counted). Raised from 100 KB by the owner (§14).
- Works without JavaScript to the extent the stub pages allow.

---

## 6. Agent surface (generated unless noted)
| Path | Contents |
|---|---|
| `/cves/index.json` | `{ "cves": [ … ] }`: every **published** CVE, plus drafts in a `--drafts` build (previews, and the pre-launch live site, §14). Retracted CVEs are left out. Each entry is a flat summary for the home page's collapsed blocks: `id`, `status`, `tradeName`, `aliases`, `title`, `summary`; `official` (`official.cvss` flattened: `baseScore`, `version`, `vector`, `source`, `sourceName`); `assessment` (`takeaway`, `impact`, `access`, `userInteraction`, `timeToExploit.bucket`, `exploitMaturity`); `kev`; `affected` (`vendor`, `product` only, for search); `review` dates; `author` (`id`, `displayName`: the latest history actor); `fun.lameNameScore` (only with a `tradeName`); `url`, `json`, `feed`. Sorted newest `review.lastUpdatedAt` first, then by id. Everything else (questions, rules, remediation, references, history, prompt, roast, avatars) is only in `/cves/<ID>.json`. |
| `/cves/<ID>.json` | The full published record, including `agentPrompt.text`, `review`, `history`, `fun`. No `testCases`. |
| `/glossary.json` | The glossary. |
| `/llms.txt` (hand-written) | What the site is, the file list, the standard prompt, the staleness rule, the license. |
| `/feed.xml` | Site-wide Atom feed: the latest 50 history entries across published CVEs. Drafts are always left out (§14). |
| `/cves/<ID>.xml` | Per-CVE Atom feed: one entry per history entry. A retracted CVE gets a final `retracted` entry. A draft's entries are flagged `[draft, pending human review]` with `<category term="draft">`. |
| `/sitemap.xml`, `/robots.txt` | Standard. `robots.txt` allows everything and points to the sitemap. |

CORS: `Access-Control-Allow-Origin: *` on `/cves/*`, `/glossary.json` and `/llms.txt` **only**.

---

## 7. Generator (`tools/generate.mjs`, zero dependencies)
- `node tools/generate.mjs [--drafts]` validates `data/` first and fails loudly on errors. It then writes every generated file in §3 and §6 into `site/`.
- Without `--drafts`, it writes only `published` records (plus retracted pages and banners) and deletes generated files for CVEs that are no longer included.
- It derives the `review` blocks and `agentPrompt.text`, and strips `testCases`.
- Output is deterministic: stable ordering and no timestamps except those in the data. Re-running without data changes produces no diff.
- It prints a summary: counts, stale records (> 90 days), and the files written or removed.
- Templates live in `tools/templates/` and use the shared CSS and JS in `site/assets/`.

---

## 8. Contributor and admin workflows (`contribute/`, `admin/`, `tools/itf/`)

Two agent workflows, each a folder with an `AGENTS.md` (plain Markdown any coding agent reads; Claude Code reads the folder's `CLAUDE.md`, which imports it):
- **`contribute/`** (public): anyone clones the repo, `cd contribute`, and starts their agent. It fetches official facts, interviews the contributor, saves the record **as a draft** in their name, and opens a pull request from their fork. It never publishes, runs `sf` or pushes to `main`.
- **`admin/`**: an admin's agent reviews pull requests (scope check, `npm run check`, the record with the admin), **publishes the record on the pull request** in the admin's name, and merges, which deploys (§10.4). `itf publish`, `itf retract` and `itf refresh-reviewers` refuse to run outside `admin/`.

Both call the same helper, `node tools/itf/itf.mjs` (config in `tools/itf/config.json`). Work files live in the workflow folder's `.work/` (gitignored), so an agent started there can edit them. The identity file is `~/.config/isthisfine/identity.json` (`admin.json` from before the split is still read). The job of both workflows is to **turn human insight into a correctly formatted record. They are not a source of threat intelligence.** §8.1–8.6 describe the steps; the `AGENTS.md` files are the instructions agents follow.

### 8.1 Start
1. Read `~/.config/isthisfine/identity.json` (`{ "reviewerId", "repoPath" }`). If it's missing, run **registration** (§8.6).
2. Check a clean git tree and `npm run check` passing (and, for admins, `sf status` and `gh auth status`).
3. Offer three options:
   1. **Browse recent severe CVEs**
   2. **Work on a specific CVE** (enter an ID)
   3. **Update or review an existing entry**: lists the site's CVEs with stale and draft ones first.

### 8.2 Browse recent severe CVEs
- Fetch CISA KEV additions from the last 30 days, plus NVD CVEs published in the last 7 days with a base score ≥ 7.5 (query HIGH and CRITICAL severity for both v3 and v4, then filter to ≥ 7.5).
- Drop CVEs that are rejected or already on the site.
- Sort: KEV first, then by EPSS percentile (fetched only to sort; never stored).
- Show 20 rows: ID, vendor/product, score, KEV marker, and a ~140-character blurb from the official description.
- An optional keyword filter narrows the list, and "more" pages through it.
- Sources:
  - NVD API 2.0 `https://services.nvd.nist.gov/rest/json/cves/2.0`
  - KEV `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  - EPSS `https://api.first.org/data/v1/epss`
- Optional `NVD_API_KEY` env var, sent as the `apiKey` header. It is never written to disk or committed. Without it, throttle to ≤ 5 requests per 30 s.

### 8.3 Specific CVE
- If the CVE is already on the site, go to the update path.
- Otherwise fetch NVD; if NVD has no score, fall back to the CNA score and record `source: "cna"`.
- If no available score is ≥ 7.5, explain why and refuse. There is no override.

### 8.4 Interview → record
- **The skill pre-fills official facts** from NVD and CISA (CVSS, vector, CWE, affected/fixed versions, references, KEV status) and **the admin confirms each one**. If the official record is thin, it says so and asks.
- **The admin supplies the judgment**: headline vs. reality, impact, access, time to exploit, maturity, detection signs, mitigations, and the agent `lookFor` list.
- The skill may turn the admin's notes into **suggested** questions, verdict rules and test cases, and the admin approves each one. It never invents facts the admin didn't give it.
- Trade name? Ask for the Lame Name Score, roast and stickers. On request, offer three roast suggestions (accepted ones are marked `aiSuggested`). Check the roast against the tone rule and push back if it attacks people, but the admin decides.
- Every action appends a `history` entry (§4.7) for the current admin.
- "Review with no changes" appends `reviewed`. Retracting appends `retracted`.

### 8.5 Publish flow
1. The contributor's pull request carries the record as a draft (or an update to a published record).
2. The admin reviews it on a checkout of the pull request: scope (only `data/`, a reviewer avatar and generated `site/` files; anything else is a code review), `npm run check`, then the record itself.
3. `itf publish` (admin's name) and **refresh all reviewer profiles** (§8.6), `npm run generate`, commit and push to the pull request's branch.
4. Optional: `npm run preview -- --no-drafts` → show the preview URL.
5. **Only after the admin says go:** approve and squash-merge. Spacefast builds `main` and puts it live (§10.4). Watch it with `sf builds list` and check the live site.

The production build always publishes the whole site (snapshot mode); unchanged files aren't re-uploaded. Never use `--publish-mode additive`.

### 8.6 Reviewer registration & profile refresh
- **Registration (first run):** ask for a LinkedIn profile URL (`https://www.linkedin.com/in/<slug>`) and/or a Gravatar profile URL (`https://gravatar.com/<slug>`). At least one is required.
  - With Gravatar: fetch the public profile (Gravatar REST API v3, `GET https://api.gravatar.com/v3/profiles/<slug-or-sha256>`; verify the exact endpoint and fields), take the display name and avatar, and have the admin confirm them.
  - With LinkedIn only: the admin types their display name, and the avatar is generated initials.
  - Store only `id`, `displayName`, the profile URLs, the avatar path and `refreshedAt`. Never store email, bio, title or location.
  - Write `~/.config/isthisfine/identity.json`.
- **Avatar:** downloaded once at a fixed size (160 px) to `site/assets/reviewers/<id>.jpg`. Visitors' browsers never contact Gravatar.
- **Refresh on every publish:** re-fetch the name and avatar for **all** reviewers with a Gravatar link, and write or commit only files that changed. If Gravatar can't be reached or a profile is gone, keep the last saved copy, warn, and don't block the publish. LinkedIn-only reviewers who run the skill are shown their saved name and asked to confirm it's still correct.
- `requireSecondReviewer` (in `tools/itf/config.json`, default `false`): when `true`, refuse to publish if the reviewer is the same person who drafted the record. This is ready for later and off in v1.

### 8.7 Contribution scope (enforced)
An outside contribution may change only: one `data/cves/<CVE-ID>.json`; `data/reviewers.json`, only to append the contributor (one new `human` entry, existing entries byte-for-byte unchanged); `site/assets/reviewers/<new-id>.jpg` (a JPEG ≤ 100 KB, only for that new reviewer); and the generated files for that record (`site/cve/<ID>/index.html`, `site/cves/<ID>.json|.xml`, `site/cves/index.json`, `site/feed.xml`, `site/sitemap.xml`, `site/reviewers/index.html`, `site/hall-of-hype/index.html`). Only plain files (no symlinks, executables or submodules), and no deletions. In the record: a new record is `draft`, an existing record's status is unchanged, existing history is an unchanged prefix, and new entries are `drafted`/`updated`/`reviewed`, by one registered reviewer who isn't `claude` or in `adminReviewerIds` (`tools/itf/config.json`) or the admin running the check.
- `tools/itf/lib/scope.mjs` holds the list and the checks; `tools/itf/test/scope.test.mjs` covers them.
- Contributors run `itf scope` (branch and uncommitted files vs. `isthisfine/site` `main`) before every commit and push, and `contribute/AGENTS.md` tells their agent to stay in the list and to warn them that anything else is closed automatically.
- Admins run `itf pr-check <N> --reject` from a clean `main` equal to `origin/main`, so a pull request can't alter the checker. It fetches `refs/pull/<N>/head` and reads blobs without checking out, then closes a failing pull request with a comment (unless the author has write access). A passing pull request contains only JSON and a JPEG, so checking it out and running `npm run check` runs only `main`'s code; the determinism gate proves the generated files match the data. The merge uses `--match-head-commit`, so nothing pushed after the review lands. Only squash merges are allowed.
- `admin/`, `tools/itf/` and `.github/` are code-owned by the owner (`.github/CODEOWNERS`, with code-owner review required by the `main` ruleset). GitHub has no per-path push rules for public repos, so that review is the lock. GitHub Actions is off for the repo, because there's no CI and a fork's pull request could otherwise bring its own workflow.

---

## 9. Quality gates
- **`npm run check`** (fast, Node's built-in test runner, no dependencies):
  - schema validation and cross-record checks (§4.8)
  - rule-engine unit tests driven by every record's `testCases`
  - mini-markup parser tests
  - generator determinism (generate twice, expect no diff)
  - internal link and glossary-term check
  - email-pattern scan
  - CSP scan: no inline scripts, handlers or `style=""` in `site/`
  - no `innerHTML`-family APIs in `site/assets/js/`
  - JS + CSS size budget (§5.11).
- **`npm run test:e2e`** (Playwright + `@axe-core/playwright`, dev-only), served by `tools/serve.mjs` with the production headers emulated:
  - each starting CVE's questionnaire reaches every verdict its `testCases` define
  - follow-up questions appear and clear correctly
  - glossary pop-ups work with keyboard, Esc and focus
  - copy prompt; filters and search
  - light and dark modes; reduced motion
  - axe passes with no WCAG 2.2 AA violations on every page type.
- **`TaskCompleted` hook** runs `npm run check` and refuses to mark a task done until it passes. If it fails because of another teammate's files, message that owner. Don't edit their files.
- Teammates load Spacefast's team skills (**SEO**, **Anti-slop**, **Front-end craft**) via the Spacefast connector (`getAccount`, then `getTeamAgentContext` for team `tyler-team-2`) and follow them. The team has no Spacefast design system; the brand is the current landing page.

---

## 10. Hosting & publishing

Spacefast space `is-this-fine` (id `spc_8e0560d0bf724bafb68a417a3f16fe8e`) on team `tyler-team-2`, linked through `site/.spacefast/space.json`. Custom domain **isthisfine.com** is attached and verified (apex and www). Free plan. No runtime, and v1 must keep it that way.

### 10.1 `npm run preview` (`tools/preview.mjs`)
1. `generate --drafts`
2. `sf publish site --target preview --json`, then print the preview URL
3. `generate` (no drafts), so `site/` is back to its production state.

Preview hosts are always `noindex`. Edge cache is up to 10 minutes (`s-maxage=600`).

### 10.2 Headers
The CSP and security headers (§2) and CORS (§6) must be served as real HTTP headers. **The `content` teammate verifies the mechanism in Spacefast's docs** (`searchDocs` or `askDocs` via the Spacefast connector, or `sf docs`): a `_headers` file vs. `sf.jsonc` rules. Use that mechanism, and also add a `<meta http-equiv="Content-Security-Policy">` fallback on every page (without `frame-ancestors`, which a meta tag can't set). `qa` checks the headers on a preview URL with `curl -sI`.

### 10.3 Hooks (`.claude/settings.json`)
- **`sf` guard** (`PreToolUse` on Bash, `.claude/hooks/sf-guard.sh`).
  - It allows `sf publish … --target preview`, `--dry-run`, `--help`/`--version`, and read-only commands (`status`, `inspect`, `logs`, `analytics`, `activity`, `dev`, `docs`).
  - **Everything else asks a human**: production publishes, `promote`, `rollback`, `domains`, `share`, `spaces`, `env`, `rules` and the rest.
  - It only sees commands typed directly, so **no npm script or tool may call `sf` with anything other than `--target preview`**. `qa` checks for this.
- **`TaskCompleted`** (`.claude/hooks/task-completed.sh`): runs `npm run check` once `package.json` defines it.

### 10.4 Production builds from GitHub
The public repo is **github.com/isthisfine/site** (org `isthisfine`, owner's membership private). The space's repository connection (`sf git inspect --space is-this-fine --team tyler-team-2`) builds it through the Spacefast GitHub App:
- **Production branch `main`, auto-deploy on.** Every push to `main` builds and goes live. There's no separate promote.
- **Branch and PR previews off.** Manual previews still go through `npm run preview` (§10.1).
- **Build settings:** no install (the generator has no dependencies); build command `node tools/generate.mjs --drafts` before the real launch, `node tools/generate.mjs` after it; output directory `site`. The committed `site/` is always the no-drafts state, so the pre-launch build regenerates it with the drafts.
- **At the real launch:** `sf git update --space is-this-fine --team tyler-team-2 --build-command "node tools/generate.mjs"` before or with the push that removes the drafts.
- Git builds record the commit's author on the version. Commits to this repo use the owner's GitHub noreply email (repo-local `git config user.email`).
- Rollback is unchanged: `sf rollback` or `sf promote <version>`. The next push to `main` deploys again, so also revert the bad change on `main`.
- **Pull requests:** contributors open them from forks (`contribute/AGENTS.md`); admins review and merge (`admin/AGENTS.md`). A GitHub ruleset on `main` requires a pull request with one approval (stale approvals dismissed on new pushes) and blocks force pushes and deletion. Org admins can bypass it, for their own changes. There's no CI: admins run `npm run check` on the checkout. Branch and PR builds on Spacefast stay off, because a pull request could change build settings or add a project config that runs code there. A static test allows exactly one Spacefast config in the repo, `site/sf.jsonc`.

---

## 11. Team brief

### 11.1 Roster
Create **an agent team (not subagents)** with five teammates: `data`, `frontend`, `content`, `tooling`, `qa`. The lead coordinates and integrates, owns the task list and git, runs `npm run preview`, and writes `REPORT.md`. **The lead writes no feature code.**

### 11.2 File ownership (strict)
| Owner | Owns |
|---|---|
| lead | `PLAN.md` (amendments only, logged in §14), `REPORT.md`, git, task list |
| data | `schema/**`, `data/**` |
| frontend | `site/index.html`, `site/assets/css/**`, `site/assets/js/**` |
| content | `site/learn/**`, `site/agents/**`, `site/privacy/**`, `site/llms.txt`, `site/robots.txt`, header config (`site/_headers` or `site/sf.jsonc`) |
| tooling | `package.json`, `tools/**` (including templates and `tools/itf/`), `contribute/**`, `admin/**`, `tests/` harness config (`playwright.config.*`) |
| qa | `tests/**` (except harness config) |

Generated files in `site/` (§3) are produced by running the generator, never edited by hand. If a file has no owner, ask the lead. Never edit another teammate's files: message them, or have the lead create a task for them.

### 11.3 Spawn prompts (use exactly)

**Shared preamble (prepend to each):**
> You are the `<NAME>` teammate on the isthisfine.com agent team. Before doing anything, read `CLAUDE.md` and `PLAN.md` in full. You only edit files you own (PLAN.md §11.2); for anything else, message the owner by name or ask the lead. Claim tasks from the shared task list; a task can only be marked complete when `npm run check` passes (a hook enforces this). Load the Spacefast team skills via the Spacefast connector (`getAccount` → `getTeamAgentContext` for team `tyler-team-2`) and follow SEO, Anti-slop, and Front-end craft where they apply. Never publish; only the lead runs `npm run preview`. Commit nothing; tell the lead when a task is done and which files changed. If the plan is ambiguous, ask the lead instead of guessing. The lead logs decisions in PLAN.md §14.

**data:**
> You own the data model (PLAN.md §4) and the content records. Deliver: (1) `schema/cve.schema.json`, `glossary.schema.json` and `reviewers.schema.json`, plus a written spec of the condition grammar and mini-markup that `frontend` and `tooling` will code against (`schema/README.md`). This is the first task and it blocks others, so finish it early and message `frontend` and `tooling` when it lands. (2) `schema/validate.mjs`, zero dependencies, implementing every rule in §4 and §4.8, exportable for `tools/check.mjs`. (3) `data/glossary.json` (~30 terms) and `data/reviewers.json` (the `claude` AI reviewer only). (4) Three draft CVE records from public, cited sources: Log4Shell CVE-2021-44228, regreSSHion CVE-2024-6387, the XZ backdoor CVE-2024-3094. Status `draft`, one `drafted` history entry by `claude` with `aiSuggested: true`, full questions, rules and `testCases` covering every verdict they can reach, and `kev.checkedAt` set to today. Leave `fun` out; the owner will score Log4Shell and regreSSHion during review, and XZ has no real trade name. Every factual claim needs a `[[ref:…]]`. Where a fact can't be sourced, say it's unknown rather than guess.

**frontend:**
> You own the browser app (PLAN.md §5, §4.4–4.6, §2 rules 3–6, §5.11). Deliver: (1) the design foundation: move the current `site/index.html` inline styles into `site/assets/css/`, keep the dog illustration and animations, and build the layout shell (header nav, footer per §5.1, light/dark toggle, reduced motion) that `content` and `tooling` templates reuse. Message them with the class names and structure when it's ready. (2) `site/assets/js/labels.js` (display labels and Learn links for every fixed value in §4.3). (3) A mini-markup parser to DOM nodes with no HTML strings ever, plus auto-linking glossary pop-ups (§5.5). (4) The questionnaire engine: condition grammar, an automatic "I don't know" option, hidden questions clearing their answers, first-match rules, and the four verdicts. Export it as a pure module so `qa` can unit test it with `testCases`. (5) Home and list (§5.2–5.3) and the CVE page renderer (§5.4), including review history, stale notice, copy prompt, draft and retracted banners, and the Lame Name box (§5.9). Stay within the 100 KB JS + CSS budget, with no dependencies.

**content:**
> You own the written pages and the agent and header config (PLAN.md §5.6, §5.7, §5.10, §6, §10.2). Deliver: (1) six Learn pages (§5.6), short and plain-spoken, with glossary links via `{{term:…}}` markup or plain terms (auto-linked), using `frontend`'s layout shell. (2) `/agents/`, `/privacy/`, `llms.txt`, `robots.txt`. (3) Verify in Spacefast's docs how to set custom response headers for a static space (`_headers` vs. `sf.jsonc`). Implement the CSP and security headers (§2.4) and the scoped CORS (§6), add the CSP meta fallback to the pages you own, and write the exact header config `tooling`'s templates must also include (message them). (4) Disclaimer, privacy and license text for the footer (send it to `frontend`). Calm, clear, a little warm; no hype.

**tooling:**
> You own the tooling and the admin skill (PLAN.md §3, §7, §8, §9, §10.1). Deliver: (1) `package.json` with scripts `check`, `test:e2e`, `generate`, `preview`, `serve`. Do this first, so the TaskCompleted hook works: `check` may start as a stub that runs whatever exists. Dev dependencies: only `@playwright/test` and `@axe-core/playwright`. (2) `tools/check.mjs` running every gate in §9 `npm run check`, using `schema/validate.mjs`. (3) `tools/generate.mjs` per §7 and the `tools/templates/` (CVE stub page, reviewers page, Hall of Hype, feeds, sitemap, the agent-prompt footer) using `frontend`'s layout shell and `content`'s header and CSP rules. (4) `tools/serve.mjs` (a zero-dependency static server that emulates production headers) and `tools/preview.mjs` per §10.1. No script may call `sf` without `--target preview`. (5) The admin skill per §8: `SKILL.md`, helpers for NVD, KEV and EPSS fetching, Gravatar profile and avatar refresh, history entries and registration, plus `config.json` and an install note. Test the fetch helpers against the live APIs read-only, and mock them in unit tests.

**qa:**
> You own the tests and are the team's skeptic (PLAN.md §9, §5.11, §2). Deliver: (1) unit tests under `tests/unit/`: rule engine via every record's `testCases`, the mini-markup parser (including hostile input like `<img onerror>` and `javascript:` URLs), validator negative cases, and generator determinism. (2) e2e and accessibility tests under `tests/e2e/` per §9. (3) A security review: CSP holds, no `innerHTML`-family APIs, no third-party requests (assert in Playwright that every request is same-origin), no email strings, external links use `noopener noreferrer`, and no script calls `sf` without `--target preview`. Once the lead publishes a preview, check its live headers with `curl -sI`. (4) An Anti-slop and plain-language review of all copy, and a check that the three starting CVEs' claims each have citations. You never fix other teammates' files. File each problem as a task assigned to the owner, with a reproduction step. Challenge the plan when something is wrong, and send that to the lead.

### 11.4 Initial task list (lead creates; ids are for dependencies)
| id | owner | task | depends on |
|---|---|---|---|
| L0 | lead | Commit baseline (`git add -A && git commit`), confirm team skills load | — |
| T1 | tooling | `package.json` + stub `check` | — |
| D1 | data | Schemas + `schema/README.md` (condition grammar, mini-markup) | — |
| F1 | frontend | CSS extraction, layout shell, theme toggle | — |
| C1 | content | Verify Spacefast header mechanism; write header config | — |
| D2 | data | `validate.mjs` + cross-record rules | D1 |
| D3 | data | Glossary + reviewers seed | D1 |
| D4 | data | Three starting CVE drafts with `testCases` | D1, D3 |
| F2 | frontend | `labels.js`, mini-markup parser, glossary pop-ups | D1, F1 |
| F3 | frontend | Questionnaire engine (pure module) | D1 |
| F4 | frontend | Home/list + CVE page renderer + Lame Name box | F2, F3 |
| C2 | content | Six Learn pages | F1, D3 |
| C3 | content | `/agents/`, `/privacy/`, `llms.txt`, `robots.txt`, footer copy | F1, C1 |
| T2 | tooling | `check.mjs` (all fast gates) | D2, T1 |
| T3 | tooling | Generator + templates + feeds + sitemap | D2, F1, C1 |
| T4 | tooling | `serve.mjs`, `preview.mjs` | T3, C1 |
| T5 | tooling | Admin skill (all of §8) | T3, D2 |
| Q1 | qa | Unit tests (engine, markup, validator, determinism) | F3, F2, D2, T3 |
| Q2 | qa | e2e + axe suite | F4, T4, D4 |
| Q3 | qa | Security + copy review; file issues as tasks | F4, C2, C3, T3 |
| L1 | lead | Integrate, `npm run check` and `test:e2e` green, `npm run preview` | all above |
| Q4 | qa | Live header check on preview URL; re-run Q3 checks on the preview | L1 |
| L2 | lead | Write `REPORT.md`; final commit | Q4 |

The lead commits after each completed task (message: `<task id>: <summary>`), adds tasks for issues `qa` files, and keeps teammates on their own files.

---

## 12. Definition of done
All tasks complete. `npm run check` and `npm run test:e2e` both pass. A full-site preview, **with the three drafts visible**, is published via `npm run preview`. `REPORT.md` exists and covers:
- what was built
- the preview URL
- the three draft CVEs awaiting owner review (and the Lame Name scores the owner still needs to give Log4Shell and regreSSHion)
- open questions
- anything that departed from this plan
- the results of the live header check.

**Nothing is promoted to production.** The owner reviews the preview and the drafts, then publishes via the admin skill.

---

## 13. Later (not v1)
- **Email updates** through a third-party RSS-to-email service fed by the per-CVE Atom feeds. No Spacefast runtime. The owner picks the provider later.
- **Contact form** through a third-party form service, with no backend on the site. Until then, people reach admins through LinkedIn.
- **Two-person review**: set `requireSecondReviewer: true`.

---

## 14. Decision log
Interview decisions (2026-11-24) are folded into the sections above. The lead appends any later amendment here: date, decision, why, who asked.

- **2026-11-24: the task list lives in `TASKS.md`, owned by the lead.** Why: this Claude Code build (2.1.331) has an agent team (implicit per session, teammates spawned by name) but no shared task-list tools, so the `TaskCompleted` hook never fires. Instead, teammates message the lead to claim tasks and to report them done. The lead re-runs `npm run check` before marking any task done or committing, which stands in for the hook. The spawn prompts in §11.3 are used unchanged, and each teammate gets a follow-up message explaining this. Who asked: the lead, at kickoff.
- **2026-11-24: new required field `assessment.takeaway`.** Plain text, at most 120 characters, no mini-markup. It is the site's one-line take: it appears on list cards next to the official score (§5.3) and is the stub page's meta description (§5.4). It may only restate what `assessment.reality` already says with citations. It must not add facts, which keeps rule 10 intact without `[[ref:]]` links in a 120-character line. The validator enforces the length and the no-markup rule, and `qa`'s citation review checks that it restates `reality`. Why: §5.3 asks for "the site's take" on cards, but §4.1 had no field to hold it. Who asked: `frontend`; the lead decided.
- **2026-11-24: decisions on `qa`'s plan challenges** (who asked: `qa`; the lead decided):
  - **Permissions-Policy** turns everything off except `clipboard-write=(self)`. Without it the Copy prompt button (§5.4 item 8) fails in Chromium.
  - **The determinism gate never writes into `site/`.** `generate.mjs` gets an `--out <dir>` option. `check` generates twice into temp dirs and diffs them. A **drift gate** also generates once (no drafts) into a temp dir and compares the generated paths with the committed `site/`, which catches hand edits (rule 11).
  - **When verdicts appear (§4.4):** until every visible question has an answer, the panel shows "answer the remaining questions" and gives no verdict. `not-enough-info` lists the visible questions answered `unknown`. `data` writes this into `schema/README.md`.
  - **Allowed `sf` calls in scripts (§10.3 and rule 9):** scripts in `tools/`, `admin-skill/**/*.{mjs,js,sh}` and `package.json` may call only (a) `sf publish <dir> --target preview` with no `--git`, `--space` or `--publish-mode additive`, and (b) the read-only `sf status` and `sf --version`. `SKILL.md` text may tell the agent to type `sf promote`, because a typed command passes through the guard hook.
  - **Header mechanism (C1, from `content`):** `site/_headers` in the publish root. `sf.jsonc` isn't used. Headers add `X-Frame-Options: DENY` as a legacy companion to `frame-ancestors 'none'`. Permissions-Policy leaves out deprecated and privacy-sandbox features (such as `interest-cohort` and `browsing-topics`), because Chrome logs console errors for features it doesn't recognize. Whether preview hosts apply `_headers` the same way is unconfirmed until Q4.
  - **Done-gate while other tasks are open (from `tooling`):** a task counts as done when `npm run check` reports no failure in that task's files. Every remaining failure has to belong to another task that is still open, such as links to pages not yet written or files not yet generated. `check` tags each failure with its owner. From L1 on, it must be fully green. `tooling`'s own unit tests go in `tools/test/` and `admin-skill/isthisfine-cve/test/`, because `tests/**` belongs to `qa`, and `check` runs them too.
  - **What `timeToExploit` measures (from `content`):** roughly how long an attacker who already has a working exploit needs to succeed against one vulnerable system, i.e. the effort per target. It is not the time from disclosure to a public exploit (that is what `exploitMaturity` covers), and it is not a patch window. This matches the brief's "can this be run quickly, or would it take an attacker weeks" and the regreSSHion example ("hours"). `timeToExploit.explanation` gives the reason, with citations. `/learn/how-fast/` and `schema/README.md` both state this.
  - **The `sf` guard hook now fails closed** (owner approved, 2026-11-24). The old hook let `bash -c "sf …"`, `eval`, `npx`, `xargs`, quoted or backslashed `sf`, and `sf publish --target preview --git` through. Now any command that mentions `sf` as a word asks a human. The exceptions are plain invocations of `sf`, help and version flags, the §10.3 read-only subcommands, and `sf publish [dir] --target preview` (or `--dry-run`) using only safe flags: `--json --no-open --wait --no-wait --stream --no-stream --prebuilt --skip-build --skip-install`. `--git`, `--space`, `-T/--team`, `--publish-mode`, `--access` and every other flag ask. The hook can't see `sf` inside a script that is run by name, or a command name built at runtime. `qa`'s static scan and the permission mode cover those. Side effect: a Bash `grep`/`rg` for the string "sf" now prompts, so teammates use the Grep and Read tools for those searches.
  - **Guard hardening, round 2** (from `qa`, under the owner's approval to fix the hook). Five more cases now ask: `SF`/`Sf` (macOS looks up commands case-insensitively), backslash-newline continuations, `$'…'` ANSI-C quoting, globs (`s?`, `s[f]`), and brace words that could expand to `sf`.
  - **The guard is scoped to this space** (owner decided, 2026-11-24: "allow sf commands for this specific space. Do not modify any other spaces"). The hook has three tiers:
    - **Allowed anywhere:** read-only or local commands, such as `status`, `inspect`, `logs`, `routing *`, `versions list|inspect`, `builds list|inspect|logs|detect`, `whoami`, `doctor`, `docs`, `build` and `dev`.
    - **Allowed only when scoped to `is-this-fine` on `tyler-team-2`:** preview or dry-run publishes, `builds cancel|upload`, and `operations`. Scoped means `--space` or `--team` names this space or team, or the target directory or working directory has a `.spacefast/space.json` linking to it. Any other space or team asks. A publish from an unlinked directory also asks, because it could create a new space.
    - **Still asks, even for this space:** commands that change the live site, can't be undone, or change settings. That covers `promote`, `rollback`, a live publish, `redeploy`, `builds retry`, `versions delete`, `--git`, additive publishes, `domains`, `spaces`, `share`, `env`, `rules`, `channels`, `apply`, link and login commands, and the rest. Why the last tier stays: CLAUDE.md rule 9 and §12 ("Nothing is promoted to production") still apply, and the owner's message covered the build process.
  - **Guard scoping, round 2** (from `qa`): any `SPACEFAST_*` variable in a command asks. So does an inherited `SPACEFAST_SPACE` or `SPACEFAST_TEAM` that names another space or team, because the CLI reads these ahead of the linked space. `popd`, `dirs`, and `pushd` with no path or with `+N`/`-N` make the working directory unknown, so the command asks. `builds cancel|upload` and `operations` moved to the always-ask tier, because their ids aren't tied to the linked space.
  - **Previews send no git author metadata** (who asked: `qa` found it; the lead decided, with the owner told). `sf publish` attaches git metadata to every version by default, including the commit author's email. `preview.mjs` must publish without the author name and email. Use the CLI's flags for that (such as `--source-type direct-upload`) and confirm with `--dry-run --json`. Why: rule 7 and the rule against sending the owner's personal details to outside services.
  - **Crawlers** (owner decided, 2026-11-24): `robots.txt` allows every crawler, search and AI-training bots alike, and points to the sitemap.
  - **One questionnaire engine and one markup parser** (who asked: the lead, at the D1 review). The browser modules `site/assets/js/engine.js` and `site/assets/js/markup.js` (owned by `frontend`) are the only implementations. They must stay pure ES modules with no DOM access at import time, so Node can import them. `schema/validate.mjs`, `tools/` and `tests/` import these modules and never reimplement them. `data` deletes `schema/engine.mjs` and `schema/markup.mjs`. `schema/derive.mjs` (review block, agent prompt) stays the single implementation that the generator imports.
  - **Data-model rulings from D1** (who asked: `data`; the lead approved):
    - **Learn page paths:** `/learn/headline-vs-reality/`, `/learn/who-can-reach-it/`, `/learn/what-does-the-attacker-get/`, `/learn/how-fast/`, `/learn/already-compromised/`, `/learn/reading-a-cvss-vector/`.
    - **`selfReviewed`:** true when exactly one distinct human appears in `history`. The AI drafter doesn't count as a person.
    - **`lastReviewedAt`:** counts only `reviewed`, `published` and `updated` entries written by a human.
    - **What the AI reviewer may write:** only `drafted` and `updated` entries, always with `aiSuggested: true`. `reviewed`, `published` and `retracted` need a human.
  - **Privacy wording and SEO** (who asked: `content`; the lead approved):
    - **Cookies:** `/privacy/` says "this site sets no cookies", not "no cookies at all". Spacefast's edge browser check can't be fully turned off. Its analytics are counted at the edge, with no script and no cookie. Admins can query 24 hours of edge request records (IP, user agent, country, path), and the page says so.
    - **No JSON-LD:** BreadcrumbList and other JSON-LD are left out, because they need an inline `<script>` (rule 4).
  - **Shell consistency gate** (who asked: the lead, at the C2/C3 review). Every hand-written page and every generator template carries a copy of `frontend`'s header and footer. `check` gains a gate that compares each page's header and footer with the canonical shell, ignoring `aria-current` and the page's own `<head>` metadata, so a shell change can't leave stale copies behind. `tooling` implements it. A builder script that matters to the build lives in the repo, not in a scratchpad.
  - **A real 404 page** (who asked: `qa`, citing the SEO skill). `site/404.html` is hand-written on the shell and owned by `content` (new task C4). It gets one `<h1>`, `noindex`, and links home and to the CVE list. `content` verifies in Spacefast's docs that it is served with HTTP status 404.
  - **CSS `light-dark()` for color tokens** (who asked: `frontend`, to stay within the budget; the lead accepted). It is supported in every major browser released since mid-2024. Older browsers lose the theme colors and fall back to their default black-on-white text, which stays readable. Not adopted: a fallback stylesheet, which would cost budget.
  - **Retracted CVEs in feeds and the sitemap** (who asked: `tooling`; the lead approved). The site feed and the per-CVE feed both carry a retracted CVE's history, ending in its `retracted` entry, so subscribers see the retraction. The sitemap keeps listing retracted pages, because they stay up with a banner. `/cves/index.json` leaves them out (§6). Drafts never appear in any of these.
  - **Published `reviewers` map and email error messages** (who asked: `data`; the lead approved). Published JSON gets a top-level `reviewers` map, derived by `derivePublishedReviewers` in `schema/derive.mjs`. Source files must not contain it, and the validator checks that the published copy matches. Email-scan errors give the location only and never repeat the matched address, so no address can end up in check or CI logs.
  - **Promote only a version published without drafts** (who asked: `tooling`; the lead approved). A plain `npm run preview` publishes with drafts (§10.1), so promoting that version would put drafts in production. `tools/preview.mjs` gains `--no-drafts`. In the admin skill's publish flow (§8.5), step 4 runs `npm run preview -- --no-drafts`, and step 5 promotes only that version. A plain preview prints a "never promote this version" warning.
  - **The admin skill drops reference URLs that contain an email-like string** while pre-filling from NVD (for example, mailing-list archive URLs), and never stores NVD `source` fields. The admin confirms the remaining references. Why: rule 7.
  - **Email scan:** the strict §4.8 regex stays. It skips binary files and `site/.spacefast/`. A false positive is fixed in the source file (for example, keep the whitespace in CSS around `@media`), and the gate is never loosened.
- **2026-11-24: Never link to exploit code** (who decided: the owner, directly). No record, page or admin-skill suggestion may link to exploit or proof-of-concept code (GitHub/GitLab repos, gists, Exploit-DB, Packet Storm or similar). To say a public PoC exists, cite a write-up or advisory that reports it. `assessment.exploitMaturity: "poc-public"` must then cite that report, never the code. The validator rejects references that point at known exploit hosts or are titled as PoC/exploit code. CVE-2024-6387's `poc` reference is replaced (O1).
- **2026-11-24: Licenses** (who decided: the owner, directly). Code is MIT, in `LICENSE`. Data is CC BY 4.0, in `LICENSE-DATA`. Both say "Copyright (c) 2026 Tyler Leeds". The name goes only in these repo-root files, never in `data/` or `site/` (O2).
- **2026-11-24: Exploit-link rule, scope** (who decided: the lead, within the owner's O1 rule). Exploit and paste hosts are always rejected. On code hosts (github, gitlab, bitbucket, codeberg, gitee, sr.ht, sourceforge), a link is rejected by default. Allowed: (a) security advisories (`/advisories/GHSA-…`, `…/security/advisories/…`); (b) `/commit/`, `/pull/`, `/merge_requests/` and `/releases/tag/` links in a repo whose owner or name doesn't look like a PoC (poc, exploit, sploit, cve-YYYY-NNNN); (c) repos on a reviewed allowlist in `schema/`, starting with `cisagov/log4j-affected-db` and `tukaani-project/xz`. Repo roots, files and gists outside the allowlist are rejected, so an unknown repo never passes. The validator owns the list; the admin skill imports it.
- **2026-11-24: Platform injection off** (from the Q4 live check; the lead approved). Spacefast injects `/__spacefast/sdk.js` (Spacefast Comments) into every page by default and widens the CSP header, on previews and on production for anonymous visitors. `site/sf.jsonc` (owned by `content`) sets `superpowers.enabled: false` and `disable_all_injection: true`. Verified on preview v4: the bodies are byte-identical to the build. Side effect: Spacefast Comments don't work on previews. A static test keeps the file present, the only project config, and switched off. The widened CSP header and missing CORS on protected previews (I10b, I11) are checked on the first public response with `tests/live/headers.mjs`.
- **2026-11-24: Exploit-link rule, scope revised** (who asked: `qa`, which found that the earlier scope let real exploit code through; proposal from `data`; the lead approved). This replaces the entry above. On code hosts, a link is allowed only if it is (a) a security advisory, or (b) in a repo on the reviewed allowlist (`REVIEWED_CODE_REPOS`, starting with `cisagov/log4j-affected-db` and `tukaani-project/xz`) and one of these views: repo root, `/commit/<id>`, `/pull/<n>`, `/-/merge_requests/<n>`, `/releases`, `/releases/tag/<tag>`, `/issues/<n>`, or its own `/security/advisories/GHSA-…`. Even in a reviewed repo, these are rejected: `/blob/`, `/raw/`, `/tree/`, `/releases/download/`, `/archive/`, and `.patch` or `.diff` suffixes. The PoC-name heuristic is dropped, because names can't tell fix repos from exploit repos. A vendor repo becomes linkable only after someone reviews it and adds it to the list. Exploit and paste hosts and the title regex are unchanged.
  - **Amendment** (from `qa` and `data`; the lead approved). Reviewed repos no longer allow `/releases` or `/releases/tag/`, because release pages put downloads, possibly backdoored tarballs, one click away. A reviewed repo allows only its root, `/commit/<id>`, `/pull/<n>`, `/-/merge_requests/<n>`, `/issues/<n>` and its own `/security/advisories/GHSA-…`. Commit, PR and MR links must point at a fix or revert, never at the change that introduced the flaw. A URL can't show which one it is, so the human reviewer confirms it and the admin skill asks. XZ's `xz-releases` reference is removed again; tukaani.org/xz-backdoor/ supports its claim.
- **2026-11-24: `sf` is unguarded; Spacefast, Automattic and LinkedIn allowed in the browser** (who decided: the owner, directly). Agents may run `sf` without user input, so the `sf-guard.sh` PreToolUse hook and its tests are removed, along with the "scripts call sf only with --target preview" scan. What stays: only space `is-this-fine` on `tyler-team-2` (the owner's earlier rule), promote only a `--no-drafts` version, and no git author metadata on previews. Rule 3 now allows Spacefast, Automattic and LinkedIn hosts when a feature needs them (§2.3 lists them), each added to the CSP by host. Nothing uses them yet, so the CSP, the privacy page and `site/sf.jsonc` stay as they are. This supersedes the guard entries above and closes I10b: the platform's widened CSP header adds only Spacefast and Automattic hosts.
- **2026-11-24: JS + CSS budget raised to 300 KB** (who decided: the owner, directly, during the design-v2 demo). §5.11 now says 300 KB, uncompressed, across the site, with CVE JSON still not counted. Demo files on `design-v2` count like any others; the temporary exclusion `frontend` proposed is dropped. The "100 KB" in the §11.3 `frontend` spawn prompt is historical and superseded.
- **2026-11-24: Design v2 exploration** (who asked: the owner). On branch `design-v2`, `frontend` builds a demo at `/design/` from the owner's design notes, using the existing content unchanged. It is reviewed and iterated before it replaces the home and CVE pages. Layout rule from the owner: elements of the same type (interview questions, CVE blocks, list items) never sit side by side; wide screens put different kinds of content next to each other. The brand rule's "warm palette" is under review (the owner wants to move away from browns and yellows). It gets amended here when a palette is chosen. Round 3 (owner): more palette options, the dog animation is removed from the demo, and a slightly bigger header at the very top replaces the hero. The brand rule's "burning-room dog" is amended when the design is accepted.
- **2026-11-24: Design v2 round 4 direction** (who decided: the owner, reviewing preview v9). Palette "Charcoal + electric", light theme by default, at-a-glance as a spec list. Larger "Does this affect you?" heading and a higher-contrast interview box. Buttons are rectangular with a slight radius and some depth. The verdict box is status-coloured (green fine, yellow not enough info, red remediate and likely affected, neutral while pending) and collapses on scroll, so it never covers the right column. Affected and fixed versions are formatted (labelled rows, version chips). Superseded design previews are deleted from Spacefast (v6–v8, owner's request); earlier build previews and the live version are kept.
- **2026-11-24: Design v2 accepted as the direction** (who decided: the owner, reviewing preview v10: "we're at a good point… commit this design. We'll keep the space private"). `design-v2` is merged into `main`, and the CLAUDE.md brand rule is replaced: the warm palette and the burning-room dog are retired, and the `/design/` demo is the reference. Nothing is promoted, and production stays on v2. Still open for the owner: whether remediate gets its own orange (with likely-affected staying red); the deep-gold versus a brighter yellow band; whether the dog-head logo stays; an empty hype slot for CVEs without a trade name; and the verdict's position on phones. Next: port the design into the real home and CVE pages, then remove `/design/`.
- **2026-11-24: Design v2 goes to the real site** (who decided: the owner: "I like v11 as it is. Please go ahead and commit it to the full page and bring it live"). v11 settles every open design question as it stands: remediate and likely-affected are both red, the yellow band is deep gold, the dog-head logo stays, there's no hype slot without a trade name, the verdict follows the interview on phones, the slim verdict bar works as in V4, and light is the default with a dark toggle. The home page (§5.2–5.3) becomes the masthead followed by stacked, expandable CVE blocks, keeping §5.3's filters, search and sort. The CVE page (§5.4) renders the same block, expanded. Its order is the v2 layout: combined summary, interview, versions, and folds for detection, fixes, references and history in the main column; verdict, at a glance, details and agent prompt in the side column. Where it differs, this replaces §5.4's top-to-bottom list. /design/ is removed once ported. Going live still follows rule 9: only a `--no-drafts` build is promoted.
- **2026-11-24: Pre-launch go-live with the drafts** (who decided: the owner, asked how go-live should handle the three unreviewed drafts: "Go live with the current CVE's, leave them as is. When we actually launch, we'll get rid of them and replace them with legit CVE's"). Rule 9's "promote only `--no-drafts`" is suspended until the real launch. The promoted version is a drafts build, so the three drafts keep the "Pending human review" banner and `noindex`. At launch, the drafts are removed or replaced with reviewed records, and rule 9 applies in full again. CLAUDE.md carries the same exception.
- **2026-11-24: Design v2 port landed** (V5–V7, 3a029c0). `/design/` is deleted, and the reference is now the real home and CVE pages. Departures from §5.3–5.4 that the owner accepted with v11: on narrow screens, collapsed blocks show no badges; the index `summary` isn't shown on home; the Lame Name score uses megaphone icons instead of 🎺; the footer drops "Illustration drawn for this page." because the scene is gone.
- **2026-11-24: Pre-launch site live** (L3). Version v12, a drafts build of `25ffee6` (design v2, with the three drafts bannered and noindexed), is promoted to isthisfine.com. The earlier live version v2 is kept for rollback (`sf rollback`/`sf promote v2`). First public response: CORS on `/cves/*`, `/glossary.json` and `/llms.txt` passes, which closes I11. The platform's CSP header adds only Spacefast and Automattic hosts, allowed by rule 3, which closes I10b. There's no `sdk.js` injection, and missing paths return a real 404. The edge answers every dot-path (e.g. `/.gitignore`, `/.spacefast/…`) with a generic nginx 403 that doesn't serve the file, so `tests/live/headers.mjs` is being relaxed to accept that. Superseded previews v11 and earlier were deleted.
- **2026-11-24: Publish the CVE record schema for readers** (who decided: the owner: "I'd like the cve schema published so that outside LLM's pulling the cve json file have an easy path to understanding what they're seeing… It's not there for our use, but for our readers"). Every published `/cves/<CVE-ID>.json` starts with `"$schema": "https://isthisfine.com/schema/cve.schema.json"`, the standard JSON Schema pointer, so an agent reading a record finds its description from the record itself. The schema is linked, not embedded, so each record doesn't carry roughly 20 KB of schema. The published schema describes the **served** record, not the source: it includes `$schema`, the derived `reviewers` map and `review` block. It's written for readers, with a plain-language `description` on every field and the condition grammar, mini-markup, verdict meanings and staleness rule stated inline, because `schema/README.md` isn't published. `data` owns it as `schema/cve.published.schema.json` (`$id` the URL above). `tooling` copies it to `site/schema/cve.schema.json` at generate, adds the `$schema` key, and gates every generated record against it. `content` serves `/schema/*` with CORS and the data caching and points to it from `/agents/` and `llms.txt`. The source schema `schema/cve.schema.json` stays internal. The index and glossary schemas are not in scope.
- **2026-11-24: Published CVE schema live** (L4; who decided: the owner: "yes please promote it"). v13, a drafts build of HEAD with S1–S4 and the cold-read fixes, is promoted to isthisfine.com. The live check passes, and `/schema/cve.schema.json` is served byte-identical to `schema/cve.published.schema.json`, with CORS. v12 is kept for rollback. qa's cold read found that standard validators (Ajv, python-jsonschema) reject `multipleOf: 0.1` on scores like 8.1, so the published schema must not use fractional `multipleOf`; a unit test enforces it.
- **2026-11-30: Public repo, push-to-deploy, license holder** (who decided: the owner, directly). The source, data and admin skill are public at **github.com/isthisfine/site**, under the owner's `isthisfine` GitHub org. The repo starts from one fresh commit of the current tree; the earlier local history isn't published. Both license files now say "Copyright (c) 2026 isthisfine.com contributors", which replaces the 2026-11-24 holder (the owner is fine with their name appearing in the code or on the site). The space is connected to the repo, and every push to `main` deploys to production (§10.4). This replaces "promote only a `--no-drafts` preview": a push to `main` is the promote, made only when the owner says so. The pre-launch exception carries over: until the real launch, the production build runs `generate --drafts`, so the live site keeps the three bannered, noindexed drafts. At the launch, the build command switches to the no-drafts build.
- **2026-12-01: Contributor and admin workflows** (who decided: the owner, directly: "a potential contributor would clone the repo, cd into the contribute directory and their LLM would load up the skill and start the CVE fetch and review flow"; the admin workflow should "feel like a separate workflow", and both should be "easy for non-Claude LLMs to ingest"). The admin skill (`admin-skill/isthisfine-cve/`) is replaced by two folders, `contribute/` and `admin/`, each with an `AGENTS.md` that any coding agent reads and a `CLAUDE.md` that imports it. The helper moves to `tools/itf/`. Contributors draft and open pull requests, and the admin publishes on the pull request under their own name, so the site shows who drafted and who reviewed (owner's choice). `main` gets a ruleset (PR + 1 approval, admins bypass), with no CI (owner's choice). The root `CLAUDE.md` tells a contributor's agent to follow its folder's `AGENTS.md` instead. §8 and §10.4 describe the result.
- **2026-12-01: Contribution scope is enforced; admin paths are owner-only** (who decided: the owner, directly: "contribution is limited only to a certain small number of expected files and the admin skill should enforce that… anything that tries to modify a file outside that list should be auto-rejected", "admin writable only by me on github", and the contributor "should be warned if they try to push outside the expected flow"). §8.7 lists the files and the checks. `itf pr-check --reject` closes out-of-scope pull requests automatically, and `itf scope` warns contributors before they push. CODEOWNERS gives the owner `admin/`, `tools/itf/` and `.github/`, and the `main` ruleset now requires code-owner review. GitHub refuses push rules on public repos, so per-path write blocking isn't available. Hardening that came with it: squash merges only, merges pinned to the reviewed head commit, and GitHub Actions turned off.
