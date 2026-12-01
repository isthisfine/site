# Contribute to isthisfine.com

isthisfine.com helps people work out whether a severe CVE (official CVSS 7.5 or more) actually affects them. You can add a write-up for a CVE, or review and update an existing one. An AI coding agent walks you through it. You bring the judgment, and the agent fetches the official facts, formats the record and opens a pull request. A site admin reviews it before it goes live.

## Start

```sh
git clone https://github.com/isthisfine/site.git
cd site/contribute
```

Then start your coding agent in this folder (Claude Code, Codex, Gemini CLI, Cursor, or any agent that can run shell commands) and say hello. It reads its instructions from `AGENTS.md` (Claude Code from `CLAUDE.md`, which includes it). If yours doesn't pick them up, tell it: "Read AGENTS.md and follow it."

## You'll need

- Node 20 or later, and git
- A GitHub account (the GitHub CLI, `gh`, makes the pull request step easier)
- A LinkedIn or Gravatar profile. Your name, and your Gravatar avatar if you have one, are shown on the site next to the records you draft.
- An agent allowed to reach `services.nvd.nist.gov`, `www.cisa.gov`, `api.first.org` and `gravatar.com`, and to write in the repo (one level above this folder)

## What you're signing up for

- **Your judgment, cited.** Every factual claim cites a source. Anything that can't be sourced is marked unknown.
- **No exploit code.** Records never link to proof-of-concept or exploit code, only to write-ups that report it exists.
- **One CVE, a few known files.** A pull request may change only the CVE record, your reviewer entry and avatar (first time), and the files the generator writes for that record. Anything else, such as site code, design, docs or tools, gets the pull request **closed automatically**. Open an issue for those instead. `node ../tools/itf/itf.mjs scope` checks your branch before you push.
- **Drafts, then review.** Your record arrives as a draft. An admin reviews it, may ask for changes, and publishes it under their name as reviewer. The site credits you as the drafter.
- **Licenses.** Code is MIT (`LICENSE`), and the CVE data is CC BY 4.0 (`LICENSE-DATA`). By opening a pull request, you agree your contribution is published under them.

Prefer to work without an agent? `AGENTS.md` is plain instructions. Follow the same steps yourself with `node ../tools/itf/itf.mjs --help`.
