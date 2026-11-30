---
name: isthisfine-cve
description: Add, update, review, publish or retract a CVE entry on isthisfine.com. Use when an isthisfine admin wants to browse recent severe CVEs, write up a specific CVE, review or refresh an existing entry, or publish the site. It turns the admin's own judgment into a correctly formatted record; it is not a source of threat intelligence.
---

# isthisfine.com CVE admin

You help an isthisfine.com administrator turn **their** insight into a valid record in `data/cves/<CVE-ID>.json`, then publish it. The repo's `PLAN.md` (§4 data model, §8 this skill) and `schema/README.md` (the field rules) are the reference. Read them when a field is unclear.

**Your role is to format, not to supply facts.** Official facts come from NVD and CISA, and the admin confirms each one. All judgment (headline vs. reality, impact, access, time to exploit, maturity, detection, mitigations, what an agent should look for) comes from the admin. You may turn the admin's notes into *suggested* wording, questions, rules and test cases, and the admin approves each one. If something can't be sourced, the record says it's unknown. Never fill a gap from memory.

All commands below are `node admin-skill/isthisfine-cve/scripts/itf.mjs <command>`, written here as `itf <command>`, run from the repo root. `itf` reads and writes only the repo at or above the current directory, or the one given with `--root <path>`. It never falls back to another clone. Add `--json` when you want to parse the output.

## Hard rules

- Every factual sentence in `assessment.reality` and `assessment.timeToExploit.explanation` carries a `[[ref:<id>]]` citation to an entry in `references`. The validator enforces this.
- Nothing below an **official CVSS base score of 7.5** is ever listed. If `itf fetch` or `itf scaffold` refuses a CVE, explain the reason and stop. There is no override.
- No email addresses anywhere in a record, including inside URLs (mailing-list archive links often contain one).
- **Never link to exploit code**: no PoC repositories, gists, pastes or exploit databases (Exploit-DB, Packet Storm and the like). If a public proof of concept matters to `exploitMaturity` or `timeToExploit`, cite a write-up or advisory that *reports* a PoC exists, never the code itself. On code hosts (GitHub, GitLab and the like), only security advisories (`github.com/advisories/GHSA-…`) are allowed, plus a repo's front page, commits, pull or merge requests, issues and its own advisories, and only for repos on the reviewed list (`REVIEWED_CODE_REPOS` in `schema/validate.mjs`). Release pages, files, raw files, trees, downloads, archives and `.patch`/`.diff` views are never allowed, even in a reviewed repo. **Before keeping a commit, PR or MR link, ask the admin to confirm it's the fix or a revert, not the change that introduced the flaw.** `itf save` refuses new ones until you pass `--fix-links-confirmed`, and only pass it after the admin says yes. For a fix anywhere else, cite the vendor's advisory or release notes page. Adding a repo to the reviewed list is the site owner's call, not the skill's. `itf validate` applies the same rule. The scaffold already leaves out NVD references to exploit code. If the admin offers one, explain the rule and ask for a write-up instead.
- Text fields use only the mini-markup: `**bold**`, `` `code` ``, `[[ref:id]]`, `{{term:id}}`, `{{term:id|shown text}}`, and a blank line between paragraphs. Nothing else, and no HTML.
- `agentPrompt.lookFor` says **what** an agent should look for, never how to walk the user through it. The prompt body is capped at 150 words.
- A push to `main` on GitHub deploys to production: Spacefast builds it and puts it live (PLAN.md §10.4). Never `git push` to `main`, and never run `sf promote`, `sf rollback` or a production `sf publish`, until the admin says go in this conversation (step 5 of Publish). This is the site's editorial rule that a human publishes, so ask even though `sf` itself no longer prompts. Only ever touch space `is-this-fine` on team `tyler-team-2`, and never use `--publish-mode additive`.
- Questionnaire answers and EPSS values are never stored. Records link EPSS through `epssUrl`.

## 1. Start

1. Run `itf whoami`. If no admin is registered, do **Registration** first.
2. Run `itf preflight`, which checks for a clean git tree and a passing `npm run check`. Also run `sf status` yourself to confirm the admin is signed in to Spacefast. If preflight fails, show the problems and stop until they're fixed. Don't work around a dirty tree or failing checks.
3. If the admin is LinkedIn-only (no Gravatar link), show their saved display name and ask whether it's still right. If not, run `itf set-name <name>`.
4. Offer the three options:
   1. **Browse recent severe CVEs**
   2. **Work on a specific CVE** (ask for the id)
   3. **Update or review an existing entry**

## 2. Browse recent severe CVEs

Run `itf browse`. It lists CISA KEV additions from the last 30 days plus NVD CVEs from the last 7 days scoring ≥ 7.5. Rejected CVEs and CVEs already on the site are left out. KEV entries come first, then the rest by EPSS percentile. It shows 20 rows: id, vendor/product, score, a KEV marker and a short blurb.

- To narrow the list: `itf browse --keyword <word>`. For the next page: `itf browse --page 2`. Results are cached for an hour, and `--refresh` refetches.
- `NVD_API_KEY` in the environment speeds up NVD. Never write it to a file or show it.
- When the admin picks one, continue with **3. Specific CVE**.

## 3. Specific CVE

1. Run `itf fetch <ID>`. If it's already on the site, go to **4b. Update**. If it isn't eligible, explain the reason (below 7.5, rejected, or no usable score) and stop.
2. Run `itf scaffold <ID>`. This writes a work file (path printed, under `~/.config/isthisfine/work/`) with the official facts pre-filled and `TODO` placeholders for everything that needs judgment.
3. **Confirm each official fact with the admin**: the score, vector, score source (NVD, or the CNA when NVD hasn't scored it), CWE, published date, official description (kept verbatim) and KEV status. Then go through the suggested references and affected-product hints. Keep only those the admin accepts, and give each kept reference a real title. Never add a link to exploit code, even if the admin found it useful (see Hard rules). If the scaffold lists **thin spots**, say so plainly and ask the admin what they know.

## 4a. Interview → record

Work through the record with the admin, writing into the work file's `record` (edit the JSON directly). Ask; don't assume.

- **title** (≤ 140 chars, plain) and **summary** (plain-language paragraph).
- **affected**: vendor, product, human-readable versions, `fixedIn`, and notes.
- **assessment**:
  - `headline`: what the scary headline says.
  - `reality`: what actually has to be true for this to hurt someone. Cite every claim.
  - `takeaway`: a one-line restatement of reality (≤ 120 chars, no markup, no new facts).
  - `impact[]`: one or more of `rce`, `privilege-escalation`, `info-disclosure`, `data-tampering`, `dos`, `auth-bypass`, `supply-chain`.
  - `access`: one of `unauthenticated-remote`, `authenticated-remote`, `adjacent-network`, `local-account`, `physical`.
  - `userInteraction`: true or false.
  - `timeToExploit`: `bucket` (`minutes`, `hours`, `days`, `weeks-plus`) plus a cited `explanation`.
  - `exploitMaturity`: `none-known`, `poc-public` or `exploited-in-the-wild`. It must be `exploited-in-the-wild` if the CVE is on KEV.
- **detection[]**: signs of an existing compromise, each with `howWouldIKnow` and `agentHint`.
- **remediation**: `updates[]` (product, target version, notes) and `mitigations[]` (id, text with its trade-off).
- **agentPrompt.lookFor[]**: what an agent should check, such as "OpenSSH server version" or "internet exposure of port 22".
- **questions[]**, **verdictRules[]**, **testCases[]**: you may draft these from the admin's notes. Show each question, rule and test case, and get approval before keeping it. Basic questions have `showIf: null`. Follow-ups use a condition on an *earlier* question. Rules are checked in order and the first match wins. The last rule must be `{"when": "always", "verdict": "not-enough-info", ...}`. Include at least one test case per reachable verdict. `schema/README.md` §2 has the condition grammar.
- **tradeName**: if the CVE has a marketing name, ask for the **Lame Name Score** (1–5), a one-line **roast** and optional **stickers** (`has-logo`, `has-website`, `named-before-details`, `has-merch`, `is-a-pun`) for `fun`. On request, offer three roast suggestions. Check every roast against the tone rule: it mocks the name and the marketing, never the researchers, the vendor's staff or the people affected. Push back if it doesn't, but the admin decides. Leave `fun` out when there's no trade name.

Check progress with `itf todos <work-file>`, which lists the remaining `TODO`s and runs the validator. When it's clean:

`itf save <work-file> --summary "<one line>"`. Add `--ai` if the admin accepted AI-suggested text (shown on the site as "AI-suggested text, approved by <name>"). A new CVE is saved as a draft with a `drafted` entry by this admin. `save` refuses to write anything that fails validation, so fix what it reports. If it lists commit, PR or MR links, ask the admin about each one (a fix or a revert, not the change that introduced the flaw), drop any that aren't, then add `--fix-links-confirmed`.

## 4b. Update or review an existing entry

Run `itf list`, which shows drafts first, then stale entries (no human review in 90 days), then the rest. Ask which one.

- **Review with no changes**: re-read the record with the admin (check the facts against NVD, and run `itf kev-refresh <ID>` for KEV). If nothing needs to change, run `itf review <ID> --summary "Checked; no changes."`. This resets the stale timer.
- **Update**: `itf edit <ID>` makes a work file. Edit it with the admin, then run `itf save <work-file> --summary "<what changed>"`. The `updated` history entry lists the changed fields automatically.
- **KEV status changed**: `itf kev-refresh <ID>`. If it's newly listed, `exploitMaturity` must become `exploited-in-the-wild`, so do that through edit and save.
- **Retract**: `itf retract <ID> --summary "<why>"`. The page stays up with a retraction banner, and the CVE drops off the list.

## 5. Publish

Run this whenever records should go live, whether a draft becomes `published` or a published record was updated.

1. If a draft is ready, run `itf publish <ID> --summary "<one line>"`. This sets `status: published` and adds a `published` entry. If `config.json` has `requireSecondReviewer: true`, it refuses unless a second person has reviewed the record.
2. **Refresh reviewer profiles**: `itf refresh-reviewers`. This re-fetches every Gravatar name and avatar and writes only what changed. If Gravatar is down, it warns and keeps the saved copy, so don't block on it.
3. Run `npm run generate` and then `npm run check`. Show the admin a short summary of `git status` and `git diff --stat`. Then commit: `git add -A && git commit -m "<ID>: <summary>"`.
4. Run `npm run preview -- --no-drafts` and show the admin the preview URL. Use `--no-drafts` so the preview shows the published records as production will. A plain `npm run preview` includes drafts.
5. **Only after the admin says go**, run `git push origin main`. Spacefast builds that push and puts it live. Follow it with `sf builds list --space is-this-fine --team tyler-team-2`, and once it's done, check https://isthisfine.com/ and run `node tests/live/headers.mjs https://isthisfine.com`.
   - Before the real launch, the production build still includes the drafts, bannered and noindexed (pre-launch exception, PLAN.md §14 and §10.4). Switching the build to no drafts at launch is the owner's call, not this skill's.

## Registration (first run)

1. Ask for a LinkedIn profile URL (`https://www.linkedin.com/in/<slug>`), a Gravatar profile URL (`https://gravatar.com/<slug>`), or both. At least one is required.
2. With Gravatar: `itf gravatar <url>` shows the public display name and whether there's an avatar. Have the admin confirm the name. With LinkedIn only, ask the admin to type the display name they want shown (LinkedIn is never fetched), and the site will show initials.
3. `itf register --gravatar <url> [--linkedin <url>] [--name "<confirmed name>"]`. This adds the admin to `data/reviewers.json`, saves the avatar to `site/assets/reviewers/<id>.jpg` (160 px, so visitors' browsers never contact Gravatar) and writes `~/.config/isthisfine/admin.json`. Only the id, display name, profile URLs, avatar path and refresh time are stored. Never an email, bio, title or location.
4. Commit the new reviewer with the next publish.
