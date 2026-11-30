# isthisfine-cve admin skill

A Claude Code skill for isthisfine.com administrators. It walks you through adding, reviewing, updating and publishing CVE entries. You supply the judgment, and the skill formats it and checks it against the site's schema. `SKILL.md` describes the workflow, and `PLAN.md` §8 has the design.

## Install

From the root of your clone of the repo (already linked to the Spacefast space):

```sh
npm install
mkdir -p ~/.claude/skills
ln -s "$PWD/admin-skill/isthisfine-cve" ~/.claude/skills/isthisfine-cve
```

Then start Claude Code in the repo and ask it to "work on a CVE for isthisfine". On first run the skill registers you as a reviewer and writes `~/.config/isthisfine/admin.json` (`{ "reviewerId", "repoPath" }`).

You also need:

- Node 20 or later, and git.
- The Spacefast CLI (`sf`), signed in (`sf status`).
- Optional: `NVD_API_KEY` in your environment for faster NVD lookups. It's sent as a header and never written to disk.

## Files

| Path | What it is |
|---|---|
| `SKILL.md` | The workflow Claude follows |
| `config.json` | `requireSecondReviewer` (off in v1), the score cutoff, browse windows |
| `scripts/itf.mjs` | The command-line helper the skill calls (`--help` lists commands) |
| `scripts/lib/` | NVD, CISA KEV, EPSS and Gravatar fetchers (read-only GETs), history entries, reviewer registration and refresh, record scaffolding |
| `test/` | Unit tests with mocked HTTP (run by `npm run check`) |

Work files for interviews live in `~/.config/isthisfine/work/`, outside the repo. Nothing in this skill runs the Spacefast CLI. Previews go through `npm run preview`, and promotion to production is a separate `sf promote` that you approve.
