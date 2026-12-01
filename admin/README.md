# isthisfine.com admin workflow

For the site's admins: review contributors' pull requests, publish records, and deploy. Start your coding agent in this folder. It reads `AGENTS.md` (Claude Code reads `CLAUDE.md`, which includes it).

Merging into `main` deploys to production (Spacefast builds every push to `main`), so the agent never merges or pushes without your go. You need `gh` with admin rights on isthisfine/site and the Spacefast CLI (`sf`) signed in. Contributors use `../contribute/`.
