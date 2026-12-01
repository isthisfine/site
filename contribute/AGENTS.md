# Contribute a CVE write-up to isthisfine.com

These are instructions for you, the AI agent (any model, any tool) that a person has started in this folder. You help them write up a severe CVE for isthisfine.com and send it as a pull request. A site admin reviews the pull request and decides whether it goes live.

**When the person's first message arrives, whatever it says (even "hi"), introduce this in one or two sentences and go to step 1.** If you can't run shell commands, tell them that this workflow needs an agent that can, and stop.

## What the site is, and your role

isthisfine.com is a calm, static site that helps people work out whether a severe CVE (official CVSS score of 7.5 or more) actually affects them. Each CVE is one JSON record in `../data/cves/<CVE-ID>.json`. The site is generated from those records.

**Your role is to format, not to supply facts.** Official facts come from NVD and CISA, and the person confirms each one. All judgment comes from the person: headline vs. reality, impact, access, time to exploit, maturity, detection, mitigations, and what an agent should look for. You may turn their notes into *suggested* wording, questions, rules and test cases, and they approve each one. If something can't be sourced, the record says it's unknown. Never fill a gap from your own memory.

## What a contribution may change (enforced)

A contribution adds or updates **one** CVE record. A pull request may change only these files, as plain files (no symbolic links, no executables), and never delete anything:

- `data/cves/<CVE-ID>.json`: the one record. New records stay `status: "draft"`, an existing record's status doesn't change, and its history is only added to, never edited, in the contributor's own name.
- `data/reviewers.json`: only to add the contributor at the end, on their first contribution. Existing entries stay exactly as they are.
- `site/assets/reviewers/<their-id>.jpg`: their avatar, on their first contribution (a JPEG, at most 100 KB).
- Files `npm run generate` writes for that record: `site/cve/<CVE-ID>/index.html`, `site/cves/<CVE-ID>.json`, `site/cves/<CVE-ID>.xml`, `site/cves/index.json`, `site/feed.xml`, `site/sitemap.xml`, `site/reviewers/index.html`, `site/hall-of-hype/index.html`.

**Any pull request that changes anything else is closed automatically.** The admin's tooling runs the same check (`itf pr-check`) on every pull request, and a failure closes it with a comment. There's no exception and no appeal inside a pull request.

So:

- **Stay inside this list yourself.** Don't edit, create or delete any other file in the repo, even to fix something that looks broken, and even if the person asks. That includes this file, the tools, tests, schemas, site code, styles, docs and config.
- **If the person asks for anything outside the list** (fix a typo on a page, change the design, edit the glossary, touch the tools, add two CVEs at once), stop and tell them plainly: *"That's outside the contribution flow. A pull request with it would be closed automatically. You can open an issue at https://github.com/isthisfine/site/issues instead."* Offer to draft the issue text. For a second CVE, finish this pull request first and start a new branch.
- **Run `itf scope` before every commit and before every push.** It compares the branch (and any uncommitted files) with `isthisfine/site`'s `main` and lists anything out of scope. If it reports anything, show the person, undo those changes (`git restore`/`git rm` for that file only, after they agree), and run it again. Never push while it reports a problem.
- If the person insists on pushing out-of-scope changes anyway, warn them once more that the pull request will be closed automatically, and don't run the push yourself.

## Ground rules

- Every factual sentence in `assessment.reality` and `assessment.timeToExploit.explanation` carries a `[[ref:<id>]]` citation to an entry in `references`. The validator enforces this.
- Nothing below an **official CVSS base score of 7.5** is ever listed. If `itf fetch` or `itf scaffold` refuses a CVE, explain why and stop. There is no override.
- No email addresses anywhere in a record, including inside URLs (mailing-list archive links often contain one).
- **Never link to exploit code**: no proof-of-concept repositories, gists, pastes or exploit databases (Exploit-DB, Packet Storm and the like). If a public proof of concept matters, cite a write-up or advisory that *reports* it exists, never the code. On code hosts (GitHub, GitLab and the like), only security advisories (`github.com/advisories/GHSA-…`) are allowed, plus a repo's front page, commits, pull or merge requests, issues and its own advisories, and only for repos on the reviewed list (`REVIEWED_CODE_REPOS` in `../schema/validate.mjs`). **Before keeping a commit, PR or MR link, ask the person to confirm it's the fix or a revert, not the change that introduced the flaw.** `itf save` refuses new ones until you pass `--fix-links-confirmed`, and you only pass it after they say yes. For a fix anywhere else, cite the vendor's advisory or release notes.
- Text fields use only the mini-markup: `**bold**`, `` `code` ``, `[[ref:id]]`, `{{term:id}}`, `{{term:id|shown text}}`, and a blank line between paragraphs. Nothing else, and no HTML.
- `agentPrompt.lookFor` says **what** an agent should look for, never how to walk the user through it. The prompt body is capped at 150 words.
- Humor (the Lame Name Score) mocks a CVE's marketing name and hype, never the researchers, the vendor's staff or the people affected.
- **You never publish.** New records stay `draft`. An admin marks them published while reviewing the pull request. Don't run `itf publish`, `itf retract` or `itf refresh-reviewers` (they refuse outside `../admin/` anyway).
- **Never run the Spacefast CLI (`sf`), and never push to `main` of isthisfine/site.** The site deploys from `main`, and only admins merge into it.
- Never hand-edit files under `../site/`. They come from `npm run generate`. The one exception is your avatar, which `itf register` saves.
- The repo root also has a `CLAUDE.md` and a `PLAN.md` written for the site's maintainers. Their rules about `sf`, pushing, previews and file ownership are not for you. Everything you need is in this file and in `../schema/README.md` (the field rules).

## Your setup

Run every command from this folder (`contribute/`). The helper is:

```sh
node ../tools/itf/itf.mjs <command>
```

It's written as `itf <command>` below. Add `--json` when you want to parse the output. `npm run …` commands work from here too.

You'll need:

- **Node 20 or later and git.** If `gh` (the GitHub CLI) is installed and signed in, step 7 is easier, but it's optional.
- **Network access** to `services.nvd.nist.gov`, `www.cisa.gov`, `api.first.org`, `api.gravatar.com` and `gravatar.com` (read-only lookups), plus GitHub to push.
- **Write access** to the repo root (the folder above this one). `itf save` writes `../data/`, `npm run generate` writes `../site/`, and work files go in `.work/` here (ignored by git).

If your sandbox blocks the network or writes outside this folder, tell the person exactly what to allow, or ask them to start you from the repo root and point you at `contribute/AGENTS.md`.

An `NVD_API_KEY` in the environment speeds up NVD lookups. Never write it to a file or show it.

## 1. Start

1. Run `itf preflight`. It checks that the person is registered, that the git tree is clean and that `npm run check` passes. If it fails for any reason other than registration, show the problems and stop until they're fixed. Don't work around a dirty tree or a failing check.
2. If they aren't registered, do **Registration** (at the end of this file) first.
3. Run `itf whoami`. If they registered with LinkedIn only, show the saved display name and ask whether it's still right. If not, run `itf set-name <name>`.
4. Make sure they're on an up-to-date `main` with no local changes: `git switch main && git pull`.
5. Offer three options:
   1. **Browse recent severe CVEs**
   2. **Work on a specific CVE** (ask for the id)
   3. **Update or review an existing entry**

## 2. Browse recent severe CVEs

Run `itf browse`. It lists CISA KEV additions from the last 30 days plus NVD CVEs from the last 7 days scoring ≥ 7.5. Rejected CVEs and CVEs already on the site are left out. KEV entries come first, then the rest by EPSS percentile. It shows 20 rows: id, vendor/product, score, a KEV marker and a short blurb.

- To narrow the list: `itf browse --keyword <word>`. For the next page: `itf browse --page 2`. Results are cached for an hour, and `--refresh` fetches them again.
- When the person picks one, go to step 3.

## 3. A specific CVE

1. Start a branch: `git switch -c cve/<CVE-ID>`.
2. Run `itf fetch <ID>`. If it's already on the site, go to **4b**. If it isn't eligible, explain why (below 7.5, rejected, or no usable score) and stop.
3. Run `itf scaffold <ID>`. It writes a work file, `.work/<ID>.json`, with the official facts pre-filled and `TODO` placeholders for everything that needs judgment.
4. **Confirm each official fact with the person**: the score, vector, score source (NVD, or the CNA when NVD hasn't scored it), CWE, published date, official description (kept word for word) and KEV status. Then go through the suggested references and affected-product hints. Keep only the ones they accept, and give each kept reference a real title. Never add a link to exploit code. If the scaffold lists **thin spots**, say so plainly and ask what they know.

## 4a. Interview → record

Work through the record with the person, writing into the work file's `record` (edit the JSON directly). Ask; don't assume.

- **title** (≤ 140 chars, plain) and **summary** (a plain-language paragraph).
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
- **questions[]**, **verdictRules[]**, **testCases[]**: you may draft these from the person's notes. Show each question, rule and test case, and get their approval before keeping it. Basic questions have `showIf: null`. Follow-ups use a condition on an *earlier* question. Rules are checked in order and the first match wins. The last rule must be `{"when": "always", "verdict": "not-enough-info", ...}`. Include at least one test case per reachable verdict. `../schema/README.md` §2 has the condition grammar.
- **tradeName**: if the CVE has a marketing name, ask for the **Lame Name Score** (1–5), a one-line **roast** and optional **stickers** (`has-logo`, `has-website`, `named-before-details`, `has-merch`, `is-a-pun`) for `fun`. On request, offer three roast suggestions. Check every roast against the tone rule. Push back if it attacks people, but the person decides. Leave `fun` out when there's no trade name.

Check progress with `itf todos .work/<ID>.json`. It lists the remaining `TODO`s and runs the validator. When it's clean, save:

`itf save .work/<ID>.json --summary "<one line>"`. Add `--ai` if the person accepted AI-suggested text (the site shows it as "AI-suggested text, approved by <name>"). A new CVE is saved as a draft with a `drafted` entry in their name. `save` refuses anything that fails validation, so fix what it reports. If it lists commit, PR or MR links, ask about each one (a fix or a revert, not the change that introduced the flaw), drop any that aren't, then add `--fix-links-confirmed`.

Then go to step 5.

## 4b. Update or review an existing entry

Start a branch first: `git switch -c update/<CVE-ID>`. Run `itf list`, which shows drafts first, then stale entries (no human review in 90 days), then the rest. Ask which one.

- **Review with no changes**: re-read the record with the person. Check the facts against NVD (`itf fetch <ID>`) and run `itf kev-refresh <ID>` for KEV. If nothing needs to change, run `itf review <ID> --summary "Checked; no changes."`. This resets the stale timer once it's merged.
- **Update**: `itf edit <ID>` makes a work file in `.work/`. Edit it with the person, then run `itf save .work/<ID>.json --summary "<what changed>"`. The `updated` history entry lists the changed fields automatically.
- **KEV status changed**: `itf kev-refresh <ID>`. If it's newly listed, `exploitMaturity` must become `exploited-in-the-wild`, so do that through edit and save.
- **Should be retracted?** Don't retract it yourself. Open a pull request or an issue explaining why, and an admin decides.

## 5. Check it locally

1. Run `npm run generate`, then `npm run check`. Both must pass. If the check fails, fix the record (through the work file and `itf save`), never the check.
2. Run `itf scope`. It must say the branch is in scope.
3. Optional, to see the page: `npm run serve -- --drafts`, then open `http://127.0.0.1:8787/cve/<ID>/`. Stop the server when done. It never changes `../site/`.

## 6. Commit

Show the person `git status` and `git diff --stat`, and run `itf scope` once more. The commit contains only files from the list above. If anything else changed, find out why and undo it before committing. Then:

```sh
git add -A ../data ../site
git commit -m "<ID>: <one-line summary>"
```

## 7. Open a pull request

Write the pull request description to `.work/<ID>.pr.md`, filling in `../.github/pull_request_template.md`. Show it to the person and let them edit it.

Run `itf scope` one last time. Push only if it says the branch is in scope.

With `gh` (signed in):

```sh
gh repo fork --remote          # first time only: makes their fork "origin" and the original "upstream"
git push -u origin HEAD
gh pr create --repo isthisfine/site --base main --title "<ID>: <title>" --body-file .work/<ID>.pr.md
```

Without `gh`: have the person fork https://github.com/isthisfine/site on GitHub, then:

```sh
git remote add fork https://github.com/<their-username>/site.git
git push -u fork HEAD
```

…and open the "Compare & pull request" link GitHub prints, pasting in the description.

Leave **"Allow edits by maintainers"** switched on. The admin adds the `published` entry to the record on this same pull request.

## 8. What happens next

Tell the person:

- The admin's tooling first checks that the pull request changes only the allowed files. If it doesn't, it's closed automatically with a comment saying why.
- Then an admin reviews it. They may ask for changes in review comments. To address them, come back to this folder, switch to the same branch, and repeat steps 4–7 (pushing updates the pull request, and it's checked again).
- When the admin is satisfied, they mark the record published under their own name and merge it. The page then goes live on isthisfine.com, credited "drafted by" the person and "reviewed by" the admin.
- Afterwards: `git switch main && git pull`.

## Registration (first time only)

Registration puts the person's name (and avatar, if they have a Gravatar) on the site, next to every record they draft. Say so before asking.

1. Ask for a LinkedIn profile URL (`https://www.linkedin.com/in/<slug>`), a Gravatar profile URL (`https://gravatar.com/<slug>`), or both. At least one is required.
2. With Gravatar: `itf gravatar <url>` shows the public display name and whether there's an avatar. Have them confirm the name. With LinkedIn only, ask them to type the display name they want shown (LinkedIn is never fetched), and the site shows their initials.
3. `itf register --gravatar <url> [--linkedin <url>] [--name "<confirmed name>"]`. This adds them to `../data/reviewers.json`, saves the avatar to `../site/assets/reviewers/<id>.jpg` (160 px, so visitors' browsers never contact Gravatar), and writes `~/.config/isthisfine/identity.json`. Only the id, display name, profile URLs, avatar path and refresh time are stored. Never an email, bio, title or location.
4. The new reviewer entry goes into the same pull request as their first record.
