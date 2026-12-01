# isthisfine.com

A calm, static site that helps people work out whether a severe CVE (official CVSS 7.5 or more) actually affects them: what the headline says, what actually has to be true for it to hurt you, and a short interview that ends in a plain verdict. Live at https://isthisfine.com.

## Contribute a CVE write-up

```sh
git clone https://github.com/isthisfine/site.git
cd site/contribute
```

Start your AI coding agent there and say hello. It follows [`contribute/AGENTS.md`](contribute/AGENTS.md): it fetches the official facts, interviews you, builds the record and opens a pull request. An admin reviews every pull request before it goes live. See [`contribute/README.md`](contribute/README.md).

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
