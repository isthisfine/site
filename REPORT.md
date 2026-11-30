# isthisfine.com: build report

Written by the lead on 2026-11-24 for the owner. The full spec is in `PLAN.md`. Every change from it is listed in PLAN.md §14, and the task and issue list is in `TASKS.md`.

**Where it stands:**
- **Built and tested:** all of PLAN.md is built. `npm run check` passes all 10 gates, and `npm run test:e2e` passes 807 tests with 0 failures across light, dark and mobile (27 skipped by design).
- **Live (pre-launch), 2026-11-24:** design v2 is live at **https://isthisfine.com/** (Spacefast version v13, a drafts build of commit `e28cb0e`), with the published CVE record schema at https://isthisfine.com/schema/cve.schema.json, which every `/cves/<ID>.json` links to through its first key, `$schema`. The three CVEs are the unreviewed drafts, shown with the "Pending human review" banner and `noindex`, as the owner decided (PLAN.md §14). At the real launch they're removed or replaced, and only a `--no-drafts` build is promoted. To roll back to the version without the schema: `sf promote v12 --space is-this-fine --team tyler-team-2`. To the old landing page: `sf promote v2 …`.
- **Preview:** the v5 full-site preview was deleted at the owner's request (2026-11-24), along with v3, v4 and the superseded design previews. The newest preview carries the full site with the three drafts plus the design-v2 demo at `/design/`. Run `npm run preview` for a fresh one. Previews need your Spacefast sign-in (see "Live header check").
- **Production:** nothing has been promoted. isthisfine.com still serves the old landing page.
- **What's left is yours:** review the three drafts, give two Lame Name scores, then go live and run one header check.

## What was built

The site is static, with no build step in the browser and nothing loaded from other sites.

- **Home (`/`):** the burning-room dog and the warm palette, in light and dark. It has a filterable, searchable list of CVEs with an official CVSS of 7.5 or more, with filters kept in the URL.
- **CVE pages (`/cve/<id>/`):**
  - headline vs. reality, badges and the one-line takeaway;
  - a questionnaire ending in a plain verdict (fine, remediate, likely affected, or not enough info yet);
  - detection signs, mitigations and the Lame Name box;
  - a copy-ready prompt for a coding agent, with read-only checks, one command at a time.

  Answers stay in memory. Nothing is stored or sent, and only the theme choice uses localStorage. A page that's more than 90 days past its review shows a stale-review banner.
- **Learn:** six pages (headline vs. reality, who can reach it, what the attacker gets, how fast, already compromised, reading a CVSS vector) and a glossary with 38 terms in keyboard-accessible pop-ups.
- **Hall of Hype, Reviewers, For agents, Privacy, `llms.txt`, `robots.txt` (allow all), a real 404 page, feeds and a sitemap.**
- **Machine-readable data:** `/cves/index.json`, `/cves/<id>.json`, `/cves/<id>.xml`, `/glossary.json` and `/feed.xml`. These are CC BY 4.0, and the code is MIT (`LICENSE`, `LICENSE-DATA`, both with your name).
- **Under the hood:**
  - **One shared engine:** a single questionnaire engine and mini-markup parser, used by the browser, the validator and the tests. Data is never HTML.
  - **Generator:** deterministic, with a gate that fails if the committed `site/` drifts from a fresh build.
  - **JSON Schemas plus a validator:** they cover citations, KEV consistency, test cases and no emails. A new rule rejects links to exploit code.
- **Admin skill (`admin-skill/isthisfine-cve/`):** it registers you, browses recent severe CVEs, interviews you into a record, reviews and updates drafts, and publishes through a `--no-drafts` preview. It never promotes unless you say go.
- **Spacefast CLI:** agents and scripts run `sf` without asking (your 2026-11-24 change), only against `is-this-fine` on `tyler-team-2`. There is no guard hook any more.

**Test totals:**
- **Unit:** 425 tests, 422 passing, 0 failures, and 3 known limits of the hook marked "todo". The admin skill has its own 26 tests.
- **Browser:** e2e plus axe accessibility checks (WCAG 2.2 AA), 807 passed.
- **Size budget:** the JS and CSS budget is 86.6 KB of 100 KB.

## For your review: the three drafts

All three are drafts written by the agent team from public sources, and every factual claim has a citation. None is on the live site. On the preview they show a "Pending human review" banner and are kept out of search.

**Log4Shell (CVE-2021-44228).**
- **Score and status:** official 10.0 (NVD, CVSS 3.1). On CISA's KEV list since 2021-12-10, checked 2026-11-24.
- **Takeaway:** "Serious if a Java app logs outsider text with an old log4j-core; attacks began within minutes."
- **What the draft says:** the headline is close to right this time, and the hard part is finding every bundled copy.
- **Fix:** Log4j 2.17.1 or later (2.12.4 on Java 7, 2.3.2 on Java 6), or the vendor's fixed release.
- **Badges:** RCE, anyone on the internet, minutes, exploited in the wild.

**regreSSHion (CVE-2024-6387).**
- **Score and status:** official 8.1. Not on KEV, checked 2026-11-24.
- **Takeaway:** "Mainly unpatched OpenSSH 8.5p1 to 9.7p1 on glibc Linux. The lab attack took 6 to 8 hours and was shown on 32-bit only."
- **Who's affected:** versions older than 4.4p1 without the 2006 and 2008 fixes are affected too, and other C libraries weren't examined.
- **Exploit status:** a public PoC is reported by Splunk's threat research team (cited; we link the write-up, never the code), and fake exploits carrying malware also circulated.
- **Fix:** 9.8p1 or the distribution's package, then restart sshd. `LoginGraceTime 0` is a stopgap with a lockout trade-off.

**XZ Utils backdoor (CVE-2024-3094).**
- **Score and status:** official 10.0. Not on KEV. It has no trade name, so it gets no Lame Name box.
- **Takeaway:** "Only systems that had xz 5.6.0 or 5.6.1 carry it, and only the attacker's private key can open it."
- **Where it reached:** it mostly reached rolling and pre-release distributions. Stable Debian, RHEL and Ubuntu never shipped it.
- **Fix:** the distribution's rollback package, upstream 5.4.6, or 5.6.2 or later. openSUSE advises reinstalling an exposed system that ran it.

### What you still need to decide

1. **Lame Name scores for Log4Shell and regreSSHion:** 1 to 5 trumpets, a one-line roast, and optional stickers (has-logo, has-website, named-before-details, has-merch, is-a-pun). Roast the name and the marketing, never the researchers, the vendor's staff or the people affected. The admin skill can suggest three roasts.
2. **XZ: was it ever used in the wild?** The draft says unknown, citing openSUSE. Also choose the maturity badge. It says "public proof of concept" because researchers demonstrated the backdoor (reported by LWN), but only by swapping in their own key. You may prefer "none known".
3. **regreSSHion on 64-bit:** the draft says no 64-bit attack had been shown at disclosure (July 2024). Check whether anything credible has been published since. If so, the reality, the time-to-exploit text and maybe the bucket need updating, each with a citation.
4. **KEV:** re-check all three on the day you publish, and update `kev.checkedAt`.

### How to review a draft (PLAN.md §8)

1. **Install the skill once:** run `ln -s "$PWD/admin-skill/isthisfine-cve" ~/.claude/skills/isthisfine-cve` from the repo. On first run it registers you. Give it a Gravatar and/or LinkedIn profile URL and confirm your display name. No email is stored.
2. **Start it in the repo.** It checks that you're signed in to Spacefast, that the git tree is clean and that `npm run check` passes.
3. **Choose "Update or review an existing entry".** Drafts come first.
4. **For each draft:**
   - Confirm score, vector, versions and KEV against NVD and CISA.
   - Read the reality text and open any reference you're unsure of. Change or mark "unknown" anything unsupported.
   - Walk the questionnaire on the preview.
   - Add the Lame Name score for Log4Shell and regreSSHion.
   - Record it as reviewed or updated. The history entry carries your name.
5. **Publish:** the skill validates, refreshes reviewer profiles, regenerates, shows the diff and commits. It then runs `npm run preview -- --no-drafts` and gives you that URL. Promote only that kind of preview, never one with drafts.
6. **Go live when you say so:** it runs `sf promote <version>` on the `--no-drafts` preview. Then run the live header check below.

## Live header check (Q4)

The previews require sign-in, so I captured v3, v4 and the final v5 through a short-lived `sf open` author handoff. The cookie was deleted after each capture, and no share link or setting was changed. qa reviewed the captures.

**Verified on preview**
- **No platform injection (I10a).** Spacefast was adding `/__spacefast/sdk.js` (its Comments script) to every page, on production too. `site/sf.jsonc` turns that off. On v4, every page body is byte-identical to our build, and `/sf.jsonc` isn't served. Side effect: Spacefast Comments don't work on previews.
- **Status codes:** pages and JSON return 200 with the right types. Unknown paths, `/_headers` and `/sf.jsonc` return our 404 page with status 404. `/404.html` returns a 308 to `/404`, and `/404` itself returns **200** with the same page and noindex. That's a soft 404: acceptable, since no link points there and search engines are told not to index it.
- **Final preview v5:** all three drafts are listed and show the review banner, no page has injected markup, and no exploit-code links remain.
- **Our headers on every path:** Referrer-Policy no-referrer, nosniff, X-Frame-Options DENY, `frame-ancestors 'none'`, and our Permissions-Policy (everything off except `clipboard-write=(self)`).
- **The effective CSP is ours.** Every page has our CSP `<meta>` first in `<head>`, and browsers enforce it together with the header. Even where the host widens the header, nothing can load from another site. A test keeps the meta first.
- **Security and copy checks on the served HTML pass:**
  - no inline script or style;
  - no third-party loads;
  - safe external links;
  - no emails;
  - draft banner plus noindex;
  - canonical URLs on isthisfine.com.

**Verify on the first public response.** Run `node tests/live/headers.mjs https://isthisfine.com`. It's anonymous and read-only, and exits 1 on any failure. It can run before go-live only if you grant one preview temporary public access, which is a Space setting and your call. Otherwise, run it right after `sf promote`.
- **I10b, CSP header:** on the signed-in previews the host widened it with Spacefast and Automattic hosts (api/cast.spacefast.com, gravatar.com, i0.wp.com). Under your new rule those hosts are allowed, and the page's own CSP still blocks them in practice, so this is informational now.
- **I11, CORS:** `/cves/*`, `/glossary.json` and `/llms.txt` must send `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`. On the signed-in previews the host replaced both, and a request carrying an `Origin` header got 403. If this fails in public, agents running in a browser can't read the data. Server-side agents and the site itself are unaffected.
- **Also to check:** `robots.txt` is ours (allow all plus the sitemap), there's no X-Robots-Tag, and assets and JSON are publicly cacheable.

## Open questions

- **CORS on the data files (I11):** it needs a public response, so it stays open until you go live (or make a preview public, which agents may now do for this space).
- **Drafts:** the four decisions under "What you still need to decide".
- **Allowlist of reviewed code repos:** on GitHub and other code hosts, the exploit-link rule allows only security advisories and a few page types (repo root, commit, pull request, issue) in reviewed repos. Commit links must be fixes or reverts, which you confirm as reviewer. Today those are `cisagov/log4j-affected-db` and `tukaani-project/xz`. Raw files, downloads, archives and file views are rejected everywhere. To cite a vendor's fix commit, review that repo and add it to `REVIEWED_CODE_REPOS` in `schema/validate.mjs`. Otherwise cite the vendor's advisory or release notes.

## Departures from the plan

All of these are logged with reasons in PLAN.md §14. Grouped:

- **Process:**
  - The task list is `TASKS.md`, because this Claude Code build has no shared task-list tools.
  - The lead re-runs `npm run check` in place of the TaskCompleted hook.
- **Data model:**
  - A required one-line `assessment.takeaway` field.
  - Rulings on Learn paths, `selfReviewed`, `lastReviewedAt` and what the AI may write.
  - A published `reviewers` map.
  - Retracted CVEs stay in feeds and the sitemap.
  - What `timeToExploit` measures.
- **Your rules:**
  - Spacefast, Automattic and LinkedIn may load in the browser when a feature needs them (PLAN §2.3). Nothing does today.
  - Never link to exploit code, enforced in the validator and the admin skill, with a scoped allowlist.
  - MIT plus CC BY 4.0 license files.
  - Crawlers allowed.
- **Security and headers:**
  - Headers come from `site/_headers`, including X-Frame-Options.
  - Permissions-Policy allows `clipboard-write=(self)` for "Copy prompt".
  - Platform injection is off through `site/sf.jsonc`.
  - No JSON-LD.
  - A real 404 page.
  - Previews send no git author metadata (`--source-type direct-upload`).
  - The strict email scan.
- **Publishing:**
  - Promote only a `--no-drafts` preview.
  - `sf` runs without a guard (your later change), limited to `is-this-fine` on `tyler-team-2`.
- **Build:**
  - The shared header and footer come from `site/index.html`, with a gate.
  - CSS uses `light-dark()` tokens.
  - The determinism gate never writes into `site/`.

## Issues found and fixed during the build

All are in `TASKS.md`. Highlights:
- **regreSSHion's wording:** it overstated "only 8.5p1–9.7p1" (I1). Its takeaway generalized "takes hours" and could be read as "64-bit is safe" (I2, I9).
- **Missing citation:** "fixed in 2006" was uncited (I4).
- **Inconsistent KEV links (I5).**
- **Copy:** `llms.txt` had who-drafts-what backwards (I6), and the privacy page named only LinkedIn (I7). The Hall of Hype empty state was false (I8).
- **Platform injection (I10a).**
- **Exploit-code links:** removed from regreSSHion (an unverified PoC repo) and XZ (`xzbot`) (I12). qa's tests then found that the first two versions of the rule still let real exploit code through (a name check, then release pages and raw files in reviewed repos), and the final rule closes both.
- **Test data leak:** a manual try-out of the admin skill wrote a fake CVE and a fake reviewer into the real `data/`. It was caught by the drift gate within minutes and removed, and the skill now resolves the repo only from the current directory or an explicit `--root`, with a test that the real `data/` stays byte-identical.
- **Quote check:** the Qualys amd64 quote was checked word for word against the full advisory.
