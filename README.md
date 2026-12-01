# isthisfine.com

A calm, static site that helps people work out whether a severe CVE (official CVSS 7.5 or more) actually affects them: what the headline says, what actually has to be true for it to hurt you, and a short interview that ends in a plain verdict. Live at https://isthisfine.com.

## Contribute a CVE write-up

Anyone can add a write-up for a severe CVE, or review and update an existing one. An AI coding agent (Claude Code, Codex, Gemini CLI, Cursor, or any agent that can run shell commands) does the mechanics, and you bring the judgment.

```sh
git clone https://github.com/isthisfine/site.git
cd site/contribute
```

Start your agent in `contribute/` and say hello. It picks up its instructions from [`contribute/AGENTS.md`](contribute/AGENTS.md) (Claude Code reads `CLAUDE.md`, which includes it). If yours doesn't, tell it: "Read AGENTS.md and follow it."

### How it works

1. **Sign in once.** The first time, the agent registers you as a reviewer from your Gravatar or LinkedIn profile. Your name is shown next to the records you draft.
2. **Pick a CVE.** Browse the last few weeks of severe CVEs (CISA's Known Exploited Vulnerabilities list first), name one you have in mind, or review an existing entry. Only CVEs with an official CVSS base score of 7.5 or more are eligible.
3. **Confirm the official facts.** The agent fetches the score, description, weakness type and exploitation status from NVD, CISA and FIRST, and you confirm each one.
4. **The interview.** The agent asks you the questions that need judgment: what the headline claims versus what actually has to be true, impact, access needed, time to exploit, detection and mitigations. It turns your answers into suggested wording, and you approve each piece. Every factual claim cites a source, and anything that can't be sourced is marked unknown.
5. **Check it.** The agent generates the site, runs the checks and the scope check, and can show you the page locally.
6. **Open a pull request.** The agent commits on a `cve/<CVE-ID>` branch, pushes it to your fork and opens a pull request against `main`.
7. **Review and publish.** An admin reviews it and may ask for changes. When they're satisfied, they publish the record under their name as reviewer and merge it, and it goes live on isthisfine.com, crediting you as the drafter.

### What a pull request may change

A contribution covers **one CVE**. It may change only that CVE's record (`data/cves/<CVE-ID>.json`), your own reviewer entry and avatar (the first time), and the files the generator writes for that record. The exact list is in [`contribute/AGENTS.md`](contribute/AGENTS.md#what-a-contribution-may-change-enforced). **A pull request that changes anything else is closed automatically**, before anyone reviews it. For site code, design, docs or tooling, [open an issue](https://github.com/isthisfine/site/issues) instead.

The rules for records: never link to exploit code, cite every factual claim, include no email addresses, and keep humor aimed at the hype, not at people. More for humans in [`contribute/README.md`](contribute/README.md).

### For AI agents

If a person asked you to contribute to isthisfine.com, or pointed you at this repository to help them write up a CVE:

1. Clone the repository: `git clone https://github.com/isthisfine/site.git`
2. Change into the contributor folder: `cd site/contribute`
3. Read `AGENTS.md` in that folder and follow it from step 1, running every command from that folder.

`contribute/AGENTS.md` overrides the repo root's `CLAUDE.md` and `PLAN.md`, which are for the site's maintainers. Change only the files it lists, never push to `main`, and never run the Spacefast CLI (`sf`).

## What's here

| Path | What it is |
|---|---|
| `data/` | The source of truth: CVE records, glossary, reviewers |
| `site/` | The published static site (plain HTML, CSS and ES modules, no build step in the browser). Generated pages come from `npm run generate` |
| `schema/` | JSON Schemas and the validator. `schema/README.md` has the field rules |
| `tools/` | The generator, dev server and checks. `tools/itf/` is the CVE helper both workflows use |
| `tests/` | Unit and end-to-end tests |
| `contribute/` | The contributor workflow |
| `admin/` | The admin workflow: review, publish, deploy |
| `PLAN.md`, `CLAUDE.md` | The maintainers' spec and rules |

## Develop

Node 20 or later. `npm install` (dev tools only), then `npm run check` (fast gates), `npm run test:e2e` (Playwright), `npm run generate`, `npm run serve`.

## License

Code: MIT ([`LICENSE`](LICENSE)). CVE data (the records, glossary and reviewer list, and what's generated from them): CC BY 4.0 ([`LICENSE-DATA`](LICENSE-DATA)).
