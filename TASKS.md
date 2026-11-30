# Shared task list (owned by the lead)

This is the PLAN.md §11.4 task list. It lives in a file because this Claude Code build has no shared task-list tools (see PLAN.md §14, 2026-11-24).

**How it works**
- **Claim:** message `team-lead` ("claiming D1"). The lead updates this file. Teammates never edit it.
- **Done:** run `npm run check` yourself (once T1 lands). Then message `team-lead` with the task id, the files you changed, and the check result. The lead re-runs `npm run check`, and only marks the task done and commits (`<id>: <summary>`) when it passes. This stands in for the TaskCompleted hook.
- **Blocked by another teammate's files:** message that owner (PLAN.md §11.2), not the lead, and don't edit their files.
- **New issues** (from `qa` or anyone): message `team-lead` with the owner, a one-line summary and a repro step. The lead adds them below as `I<n>`.

Status: `open` · `claimed` · `review` (owner says done; waiting on the lead's `npm run check`) · `done`

| id | owner | task | depends on | status |
|---|---|---|---|---|
| L0 | lead | Commit baseline, confirm team skills load | — | done |
| T1 | tooling | `package.json` + stub `check` | — | done |
| D1 | data | Schemas + `schema/README.md` (condition grammar, mini-markup) | — | done |
| F1 | frontend | CSS extraction, layout shell, theme toggle | — | done |
| C1 | content | Verify Spacefast header mechanism; write header config | — | done |
| D2 | data | `validate.mjs` + cross-record rules | D1 | done |
| D3 | data | Glossary + reviewers seed | D1 | done |
| D4 | data | Three starting CVE drafts with `testCases` | D1, D3 | done |
| F2 | frontend | `labels.js`, mini-markup parser, glossary pop-ups | D1, F1 | done |
| F3 | frontend | Questionnaire engine (pure module) | D1 | done |
| F4 | frontend | Home/list + CVE page renderer + Lame Name box | F2, F3 | done |
| C2 | content | Six Learn pages | F1, D3 | done |
| C3 | content | `/agents/`, `/privacy/`, `llms.txt`, `robots.txt`, footer copy | F1, C1 | done |
| C4 | content | `site/404.html`: real 404 page on the shell (one `<h1>`, `noindex`, CSP meta, links home and to the CVE list); verify in Spacefast docs that it is served with status 404 | F1 | done |
| T2 | tooling | `check.mjs` (all fast gates) | D2, T1 | done |
| T3 | tooling | Generator + templates + feeds + sitemap | D2, F1, C1 | done |
| T4 | tooling | `serve.mjs`, `preview.mjs` | T3, C1 | done |
| T5 | tooling | Admin skill (all of §8) | T3, D2 | done |
| Q1 | qa | Unit tests (engine, markup, validator, determinism) | F3, F2, D2, T3 | done |
| Q2 | qa | e2e + axe suite | F4, T4, D4 | done |
| Q3 | qa | Security + copy review; file issues as tasks | F4, C2, C3, T3 | done |
| L1 | lead | Integrate, `npm run check` and `test:e2e` green, `npm run preview` | all above | done |
| Q4 | qa | Live header check on preview URL; re-run Q3 checks on the preview | L1 | done (I10b, I11 open until a public response) |
| L2 | lead | Write `REPORT.md`; final commit | Q4 | done |

## Issues filed during the build
| id | owner | issue | repro | filed by | status |
|---|---|---|---|---|---|
| I1 | data | CVE-2024-6387 `reality` says "only at risk if 8.5p1–9.7p1 on glibc", contradicting its own `affected[].versions`, the "older than 4.4p1" option and the non-glibc rule (Qualys: < 4.4p1 affected if unpatched) | `jq -r '.assessment.reality, .affected[0].versions' data/cves/CVE-2024-6387.json` | qa | done |
| I2 | data | CVE-2024-6387 takeaway repeats "only" and states "an attack takes hours" generally; reality says 6–8 h on 32-bit, unknown on 64-bit (takeaway adds facts) | `jq -r .assessment.takeaway data/cves/CVE-2024-6387.json` | qa | done |
| I3 | data | CVE-2024-6387 quotes Qualys "probably not in ~6-8 hours, but hopefully in less than a week", which is unverified (two fetches truncated); quoted text must be verbatim or become a paraphrase | grep the quote in the record; fetch the full Qualys advisory | qa | done |
| I4 | data | CVE-2024-6387 summary "fixed in 2006" is uncited | `jq -r .summary data/cves/CVE-2024-6387.json` | qa | done |
| I5 | data | KEV reference URLs are inconsistent across the three records; the `?field_cve=` form is fragile (renders a stray vendor filter) | compare `references[] \| select(.kind=="kev")` across data/cves/*.json | qa | done |
| O1 | owner | Should CVE-2024-6387 link directly to an unverified PoC repo (github.com/zgzhang/cve-2024-6387-poc), next to a warning about malware-laden fake exploits? qa suggests citing a write-up that reports a public PoC exists instead | REPORT.md owner questions | qa | decided: never link exploit code; data replaces the reference (I12) |
| I6 | content | llms.txt:50 says "Entries are written by people, with help from an AI agent team", which is backwards (the agent team drafts; people review and publish). Suggested: "Entries are drafted with help from an AI agent team and reviewed and published by people." | `sed -n 50p site/llms.txt` | qa | done |
| I7 | content | /privacy/ says admins are reachable "through the LinkedIn profiles on the Reviewers page"; today only Claude is listed and admins may use Gravatar. Suggested: "through the profile links on the Reviewers page" | open /reviewers/ | qa | done |
| I8 | tooling | Hall of Hype empty state "Every entry so far is a plain number" is false when named CVEs exist without a score. Suggested: "No named CVE has a Lame Name Score yet." | tools/templates/hall-of-hype.mjs:41; /hall-of-hype/ in a --drafts build | qa | done |
| O2 | owner | /agents/ and llms.txt claim code MIT and data CC BY 4.0 (PLAN §5.1), but the repo has no LICENSE file. Needs the copyright-holder line from the owner before LICENSE and LICENSE-DATA files can be added | `ls LICENSE*` | qa | done: LICENSE + LICENSE-DATA, Tyler Leeds |
| I9 | data | CVE-2024-6387 takeaway "on 32-bit only" can read as "64-bit is not vulnerable"; the source says only that no 64-bit attack had been shown. Suggested: "…The lab attack took 6 to 8 hours and was shown on 32-bit only." (stay ≤ 120 chars) | `jq -r .assessment.takeaway data/cves/CVE-2024-6387.json` | qa | done |
| I10 | content (+tooling gate) | Spacefast injects `<script src="/__spacefast/sdk.js">` into every served HTML page and widens the CSP (api/cast.spacefast.com, gravatar.com, i0.wp.com), on preview AND on production for anonymous visitors. That breaks hard rules 3 and 4 and may contradict /privacy/. Fix through the version's project config (`superpowers.enabled: false` / `disable_all_injection: true`, docs /config-file), then confirm on a new preview | scratchpad/shared/q4-live-findings.md | lead (Q4 capture) | I10a done (v4: no injection). I10b: CSP widening on protected previews unconfirmed, verify on a public response |
| I11 | content | `Access-Control-Allow-Origin: *` from site/_headers is not sent on /cves/*, /glossary.json or /llms.txt | scratchpad/shared/q4-live-findings.md | lead (Q4 capture) | rules match; platform replaces CORP and drops ACAO on protected previews; verify on a public response |
| I12 | data | Owner rule (O1): replace CVE-2024-6387's `poc` reference (github.com/zgzhang/…) with a cited write-up or advisory that reports a public PoC exists; re-point every `[[ref:poc]]`; keep `poc-public` only if that report supports it. Add a validator rule rejecting references to exploit-code hosts or PoC/exploit-code titles, with negative tests. | `grep -n zgzhang data/cves/*.json` | owner | done |
| I13 | content | Permissions-Policy `web-share=()` logs "Unrecognized feature" in Chromium on every page; drop it | open any page in Chromium under serve.mjs | qa (V3) | done |

## Design v2 (branch `design-v2`, owner's design notes 2026-11-24)
| id | owner | task | depends on | status |
|---|---|---|---|---|
| V1 | frontend | Redesign demo at `/design/`: new palette (2 options), streamlined at-a-glance (icon variants), expandable CVE blocks with interview inside, left rail, hype score up top, combined summary, right column (verdict, at-a-glance, metadata, agent prompt), collapsed versions | — | done: accepted by the owner at round 4 (8e10313, preview v10) |
| V2 | tooling | `check.mjs`: raise the §5.11 JS + CSS budget to 300 KB (owner); no exclusions | — | done |
| V3 | qa | a11y + contrast review of `/design/` (palettes × modes × badge variants, keyboard, 375/1920), findings only | V1 | done: round 4 reviewed (8e10313); R4-1..3 → V4 |
| V4 | frontend | `/design/` fixes from qa round 4: R4-1 focus lost on the slim bar link; R4-2 the slim bar covers At a glance and Details (pin only over the empty aside); R4-3 rename "↑ Details" to "↑ Full verdict" | V1 | done (9e9d5a0, preview v11; qa verified) |
| V5 | frontend | Port design v2 (v11) into the real site: site.css tokens/shell, home blocks + §5.3 filters, CVE page as an expanded block; delete /design/ after | V4 | done (3a029c0, 084a77a) |
| V6 | tooling | Port support: index.json author + block fields, templates on the new shell, check gates, `--no-drafts` preview still works | V5 (contract) | done (3a029c0, 084a77a) |
| V7 | content | Own pages on the new shell; drop copy about the old home or the dog; list headline-vs-reality wording for the owner | V5 (shell) | done (3a029c0, 084a77a); headline-vs-reality copy waits on the owner |
| V8 | qa | e2e updated to the new DOM, plus the design specs (axe, verdict paths, slim bar, focus walks, skip link, privacy, filters); full a11y pass | V5–V7 | done (908 passed, 0 failed, 31 skipped) |
| L3 | lead | Go live (pre-launch, owner: drafts as is): `npm run preview` (with drafts), verify, promote, live header check (I11 CORS, robots, caching) | V5–V8 | done: v12 live 2026-11-24; live check passes apart from dotfile 403s (checker update with qa) |

## Published CVE schema (owner, 2026-11-24, PLAN.md §14)
| id | owner | task | depends on | status |
|---|---|---|---|---|
| S1 | data | `schema/cve.published.schema.json`: the served record shape (`$schema`, `reviewers`, `review` included), a reader-facing `description` on every field, and the condition grammar, mini-markup, verdicts and staleness rule inline; `$id` https://isthisfine.com/schema/cve.schema.json | — | done |
| S2 | tooling | generate copies S1 to `site/schema/cve.schema.json` and writes `"$schema"` as the first key of each `/cves/<ID>.json`; check gate validates every generated record against S1; sitemap unaffected | S1 | done |
| S3 | content | `_headers` `/schema/*` (CORS, CORP, data caching); `/agents/` and `llms.txt` point to the schema | S1 | done |
| S4 | qa | unit + e2e for S2/S3; live check covers `/schema/cve.schema.json`; read the schema as an outside agent would and flag anything unclear | S2, S3 | done (33989d3, 2973fa2; cold-read fixes 6e2aa26, 29b06f9) |
| L4 | lead | preview with drafts, verify, then promote on the owner's OK | S4 | done: v13 live 2026-11-24; live check passes, schema included |
