# isthisfine.com

A calm, static site that helps people work out whether a severe CVE (official CVSS ≥ 7.5) actually affects them. **The full spec is in `PLAN.md`; read it before working.** The team brief is in PLAN.md §11.

**Started in `contribute/` or `admin/`?** Follow that folder's `AGENTS.md` instead of this file. This file is for the site's maintainers and agent team. A contributor's agent never runs `sf`, never pushes to `main`, and doesn't need PLAN.md.

## Hard rules (every agent, every session)
1. **No backend**: static files only. No Spacefast Functions, Zero, database, crons or forms.
2. **No browser build step**: plain HTML, CSS and ES modules in `site/`. Dev tooling (`package.json`, `tools/`, `tests/`, `schema/`) stays **outside** `site/`. No npm package is ever served to the browser.
3. **Third-party in the browser only from Spacefast, Automattic and LinkedIn**, and only when a feature needs it (PLAN.md §2.3 lists the hosts). Everything else stays banned: no other CDNs, fonts, analytics, embeds or remote images.
4. **Strict CSP**: no inline `<script>`, no inline handlers, no `style=""`. See PLAN.md §2.4.
5. **Data is never HTML**: use `textContent`/`createElement` only. Never `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or `eval`. Formatting uses only the mini-markup (PLAN.md §4.6).
6. **Questionnaire answers never leave the browser.**
7. **No email addresses** anywhere in `data/` or `site/`.
8. External links: `target="_blank" rel="noopener noreferrer"`.
9. **Spacefast (`sf`) and GitHub**: agents and scripts may run any `sf` command without asking, but only against space `is-this-fine` on team `tyler-team-2`. Never touch any other space. The public repo is **github.com/isthisfine/site**, and **a push to its `main` deploys to production** (owner, 2026-11-30, PLAN.md §10.4): Spacefast builds the push and puts it live. Treat a merge or push to `main` as a promote: only when the owner (or an admin, via `admin/AGENTS.md`) says so. `main` is protected by a ruleset (PR + 1 approval; org admins can bypass). **Pre-launch (owner, 2026-11-24, PLAN.md §14):** until the owner's real launch, the production build runs `node tools/generate.mjs --drafts`, so the drafts are live as they are ("Pending human review" banner, noindex). At the launch, the drafts are removed and the build command switches to `node tools/generate.mjs`, so drafts never reach production again. Manual previews (`npm run preview`) use `--source-type direct-upload` (no git author metadata).
10. **No made-up threat intelligence**: cite every factual claim with `[[ref:id]]`, and say "unknown" when a fact can't be sourced.
    **Never link to exploit code** (owner rule): no PoC/exploit repos, gists or exploit databases. Cite a write-up that reports a PoC exists instead (PLAN.md §14).
11. **Edit only files you own** (PLAN.md §11.2). Generated files in `site/` come from `npm run generate`, never from hand edits.

## Layout
- `data/` holds the source of truth (CVE drafts and published records, glossary, reviewers). It is not published.
- `site/` is exactly what's published to Spacefast space `is-this-fine` (team `tyler-team-2`, domain isthisfine.com), built from `main` of github.com/isthisfine/site. Don't touch `site/.spacefast/`.
- `tools/` holds the generator and dev scripts (`tools/itf/` is the CVE helper); `schema/` the JSON Schemas and validator; `tests/` the unit and e2e tests.
- `contribute/` and `admin/` are the two agent workflows (`AGENTS.md` in each, any LLM; `CLAUDE.md` imports it). Contributors draft records and open pull requests; admins review, publish and merge (PLAN.md §8). A contribution may change only a short list of files (PLAN.md §8.7, `tools/itf/lib/scope.mjs`), and `itf pr-check --reject` closes any pull request that changes anything else. `admin/`, `tools/itf/` and `.github/` are code-owned by the owner.

## Commands
`npm run check` (fast gates; required before a task can be marked done) · `npm run test:e2e` · `npm run generate` · `npm run preview` · `npm run serve`

## Brand
Design v2 (accepted by the owner, PLAN.md §14; the reference is the live home and CVE pages, `site/assets/css/site.css` and `block.js`): the "Charcoal + electric" palette, light by default with a dark mode, rounded type, and rectangular controls with a slight radius and some depth. No burning-room scene; the small dog-head logo stays for now. CVEs are stacked, expandable blocks. Elements of the same type never sit side by side. CVE pages are calmer and denser, and verdicts are plain-spoken. Humor goes on the home page and in the Lame Name Score, aimed at the hype and never at the people.
