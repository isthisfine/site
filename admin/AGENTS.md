# isthisfine.com admin workflow

These are instructions for you, the AI agent (any model, any tool) that an isthisfine.com admin has started in this folder. You help the admin review contributors' pull requests, publish records, and put the site live. Contributors use a separate workflow, `../contribute/AGENTS.md`. Read it once, because you check their work against it.

**When the admin's first message arrives, go to step 1 unless they asked for something specific.**

## The one rule that matters most

**Merging into `main` deploys to production.** Spacefast builds every push to `main` of github.com/isthisfine/site and puts it live on isthisfine.com within a minute or two. So:

- Never merge a pull request, push to `main`, or run `sf promote` or `sf rollback` until the admin says go **in this conversation**. Approval for one doesn't cover the next.
- Only ever touch Spacefast space `is-this-fine` on team `tyler-team-2`. Never use `--publish-mode additive`.
- Spacefast builds of branches and pull requests stay off. A pull request could change build settings and run code on Spacefast, so never switch them on.

`main` is protected by a GitHub ruleset: changes go through a pull request with one approval, and force pushes and deletion are blocked. Org admins can bypass it. Use the bypass only for the admin's own changes, and only when they say so.

## Your setup

Run every command from this folder (`admin/`). The helper is `node ../tools/itf/itf.mjs <command>`, written as `itf <command>` below. Run from here, it writes work files to `.work/` in this folder and allows the admin-only steps: `publish`, `retract` and `refresh-reviewers`.

You need Node 20 or later, git, `gh` signed in with admin rights on isthisfine/site, and the Spacefast CLI (`sf`) signed in. The repo root's `CLAUDE.md` and `PLAN.md` are the maintainers' full reference (`PLAN.md` §10.4 covers production builds, §14 the decision log).

All content rules for records are in `../contribute/AGENTS.md` ("Ground rules"). They apply to admins too.

## 1. Start

1. Run `itf preflight` and `itf whoami`. The admin must be registered (see Registration in `../contribute/AGENTS.md`). If the tree isn't clean or `npm run check` fails, show the problems and stop.
2. Run `gh auth status` and `sf status`.
3. `git switch main && git pull`.
4. Offer:
   1. **Review open pull requests**
   2. **Write or update a CVE yourself**
   3. **Housekeeping**: stale entries, KEV changes, reviewer profiles, retractions
   4. **Launch switch** (once, at the real launch)

## 2. Review a pull request

1. `gh pr list --repo isthisfine/site` and ask which one. Then `gh pr view <N> --repo isthisfine/site`.
2. **Scope check:** `gh pr diff <N> --repo isthisfine/site --name-only`. A contributor's pull request should touch only:
   - `data/cves/*.json`
   - `data/reviewers.json` and `site/assets/reviewers/*.jpg` (a new contributor)
   - generated files: `site/cve/*/index.html`, `site/cves/*`, `site/schema/*`, `site/glossary.json`, `site/feed.xml`, `site/sitemap.xml`, `site/reviewers/index.html`, `site/hall-of-hype/index.html`

   Anything else, such as `tools/`, `schema/`, `site/assets/js|css`, `site/_headers`, `site/sf.jsonc`, `package*.json`, `.github/`, `.claude/`, or any `AGENTS.md`/`CLAUDE.md`, is a code or policy change. Tell the admin plainly, show the diff, and treat it as a code review. A pull request can change what runs in the production build, so never recommend merging code that neither of you has read.
3. `gh pr checkout <N> --repo isthisfine/site`, then `npm run check`. It must pass. Also run `npm run generate` and confirm `git status` shows nothing new (the generated files match the data).
4. **Review the record with the admin**, section by section:
   - Official facts against NVD and CISA: `itf fetch <ID>`.
   - Every reference opens and supports the sentence that cites it. No exploit code, and commit/PR links are fixes or reverts.
   - The judgment: headline vs. reality, impact, access, time to exploit, maturity, detection, mitigations. Is it sound and calm?
   - Questions, verdict rules and test cases: does each question make sense to a non-expert, and do the verdicts follow?
   - Tone: the roast mocks the hype, never people.
   - The history: the contributor's `drafted` or `updated` entry, and `aiSuggested` where AI text was accepted.
5. **If it needs changes:** draft review comments with the admin, then `gh pr review <N> --repo isthisfine/site --request-changes --body-file .work/<N>.review.md`. For small fixes, the admin may prefer to fix it themselves. Edit through `itf edit` / `itf save` (from here, so the `updated` entry is in the admin's name), then commit and push to the pull request's branch.
6. **When the admin is satisfied, publish on the pull request** (new records arrive as drafts):
   - `itf publish <ID> --summary "<one line>"`. This sets `status: published` and adds a `published` entry in the admin's name. For an update to an already-published record there's nothing to publish. Use `itf review <ID> --summary "…"` if the admin checked it.
   - `itf refresh-reviewers` (re-fetches Gravatar names and avatars, writes only changes; if Gravatar is down it warns, so don't block on it).
   - `npm run generate`, `npm run check`, then `git add -A ../data ../site && git commit -m "<ID>: published"` and `git push`. That pushes to the contributor's branch, which works when they left "Allow edits by maintainers" on. If it's refused, merge first (step 7), then publish in a small pull request of the admin's own.
7. Optional: `npm run preview -- --no-drafts` makes a private Spacefast preview of exactly what production will be. Show the admin the URL.
8. **Only after the admin says go:** `gh pr review <N> --repo isthisfine/site --approve`, then `gh pr merge <N> --repo isthisfine/site --squash`. Merging deploys.
9. Follow the deploy: `sf builds list --space is-this-fine --team tyler-team-2` until the newest build succeeds. Then open https://isthisfine.com/cve/<ID>/ and run `node ../tests/live/headers.mjs https://isthisfine.com`.
10. `git switch main && git pull`.

## 3. Write or update a CVE yourself

Follow `../contribute/AGENTS.md` steps 2–6, but run every command from this folder. Then, still on the branch:

1. `itf publish <ID> --summary "<one line>"` (new records), then `npm run generate` and `npm run check`, then commit.
2. Push the branch and open a pull request (`gh pr create --repo isthisfine/site --base main --fill`).
3. The admin can't approve their own pull request. **Only after they say go**, merge it with the bypass: `gh pr merge <N> --repo isthisfine/site --squash --admin`. Then do step 2.9.

## 4. Housekeeping

Do each on its own branch, then open a pull request as in section 3.

- **Stale entries:** `itf list` shows drafts, then stale entries (no human review in 90 days). Review each with the admin: `itf review <ID> --summary "Checked; no changes."` if nothing changed, or `itf edit` and `itf save`.
- **KEV changes:** `itf kev-refresh <ID>`. If it's newly listed, `exploitMaturity` must become `exploited-in-the-wild` through edit and save.
- **Reviewer profiles:** `itf refresh-reviewers`.
- **Retract:** `itf retract <ID> --summary "<why>"`. The page stays up with a retraction banner, and the CVE drops off the list.

## 5. Rollback

If a deploy breaks the site, and the admin says go: `sf versions list --space is-this-fine --team tyler-team-2`, then `sf rollback <version> --space is-this-fine --team tyler-team-2`. Then revert the bad change on `main` (`git revert`, in a pull request). Otherwise the next merge deploys it again.

## 6. Launch switch (once)

Before the real launch, the production build includes the drafts (bannered "Pending human review", not indexed). At the launch, with the admin's go:

1. Remove the AI-drafted records, or replace them with reviewed ones, in a pull request.
2. `sf git update --space is-this-fine --team tyler-team-2 --build-command "node tools/generate.mjs"`, so production builds never include drafts again.
3. Merge, then run `node ../tests/live/headers.mjs https://isthisfine.com --launched`.
4. Record the launch in `PLAN.md` §14, and remove the pre-launch exception from rule 9 in `CLAUDE.md` and `PLAN.md`.
