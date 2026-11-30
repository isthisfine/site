#!/usr/bin/env bash
# TaskCompleted gate: a task can't be marked complete while `npm run check` fails.
# Before tooling has created package.json with a "check" script, this is a no-op.
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
cat >/dev/null  # drain hook input

if [ ! -f package.json ] || ! jq -e '.scripts.check' package.json >/dev/null 2>&1; then
  exit 0
fi

if ! out=$(npm run --silent check 2>&1); then
  {
    echo "npm run check is failing, so this task can't be marked complete yet."
    echo "If the failure is in files you own, fix it. If it's in another teammate's files, message that owner (PLAN.md §11.2) instead of editing them."
    echo "--- last 60 lines ---"
    printf '%s\n' "$out" | tail -n 60
  } >&2
  exit 2
fi
exit 0
