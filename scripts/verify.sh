#!/usr/bin/env bash
# CASA verification gate. One entry point for the Claude Code hooks and the git
# hooks, so every path runs the same checks. Rules: docs/security/casa.md + CLAUDE.md.
#
# Every check judges only what a change ADDS (the codebase has known gaps, see
# "Known gaps" in docs/security/casa.md); existing code is not re-judged.
#
#   scripts/verify.sh quick [--staged|--worktree]   fast, offline (pre-commit / Claude Stop hook)
#       CASA rules on the diff, rustfmt + clippy (Rust changed), tsc + ESLint
#       ratchet (frontend changed), gitleaks on the changes
#   scripts/verify.sh full [--range BASE..HEAD]      before a push
#       quick on the range + dependency audits (lockfile changed), vitest on the
#       tests related to changed files, gitleaks over the pushed commits
#
# Env: CASA_BACKEND_TESTS=1   full also runs `cargo test` (needs TEST_DATABASE_URL)
#      CI=true                a missing scanner fails instead of warning
set -uo pipefail

MODE="${1:-quick}"; shift || true
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SCOPE=(--worktree)
if [[ "$MODE" == "full" ]]; then
  if [[ "${1:-}" == "--range" && -n "${2:-}" ]]; then
    RANGE="$2"
  else
    upstream="$(git rev-parse -q --verify '@{upstream}' 2>/dev/null || true)"
    base="${upstream:-$(git merge-base HEAD origin/main 2>/dev/null || git merge-base HEAD main)}"
    RANGE="$base..HEAD"
  fi
  SCOPE=(--range "$RANGE")
elif [[ "${1:-}" == "--staged" || "${1:-}" == "--worktree" ]]; then
  SCOPE=("$1")
fi

failed=(); skipped=()
step() {
  local name="$1"; shift
  printf '\n==> %s\n' "$name"
  if "$@"; then printf -- '--- ok: %s\n' "$name"
  else printf -- '--- FAILED: %s\n' "$name"; failed+=("$name"); fi
}
have() {
  command -v "$1" >/dev/null 2>&1 && return 0
  if [[ "${CI:-}" == "true" ]]; then failed+=("missing tool: $1")
  else skipped+=("$1 (not installed)"); fi
  return 1
}

changed="$(python3 scripts/casa_check.py changed "${SCOPE[@]}")"
touches() { printf '%s\n' "$changed" | grep -qE "$1"; }

# gitleaks over just the changed content.
secrets_changes() {
  case "${SCOPE[0]}" in
    --staged) gitleaks git --pre-commit --staged --no-banner --redact --log-level warn -v . ;;
    --worktree)
      gitleaks git --pre-commit --staged --no-banner --redact --log-level warn -v . &&
      gitleaks git --pre-commit --no-banner --redact --log-level warn -v . || return 1
      local tmp rc=0; tmp="$(mktemp -d)"
      git ls-files -o --exclude-standard -z | rsync -a --from0 --files-from=- ./ "$tmp/"
      if [[ -n "$(ls -A "$tmp")" ]]; then
        gitleaks dir "$tmp" --config .gitleaks.toml --no-banner --redact --log-level warn -v || rc=1
      fi
      rm -rf "$tmp"; return $rc ;;
    --range) gitleaks git --log-opts="$RANGE" --no-banner --redact --log-level warn -v . ;;
  esac
}

related_tests() {
  local files; files="$(printf '%s\n' "$changed" | grep -E '^frontend/src/.*\.(ts|tsx)$' | sed 's#^frontend/##')"
  [[ -z "$files" ]] && return 0
  # shellcheck disable=SC2086
  (cd frontend && npx vitest related --run --passWithNoTests $files)
}

# ---- quick ------------------------------------------------------------------
step "casa: checker self-tests" python3 -m unittest -q scripts/test_casa_check.py
step "casa: rules on added code + removed controls" python3 scripts/casa_check.py lint "${SCOPE[@]}"
step "casa: required controls present" python3 scripts/casa_check.py required "${SCOPE[@]}"
if touches '^backend/.*\.(rs|toml)$'; then
  step "backend: rustfmt" bash -c 'cd backend && cargo fmt --check'
  # Matches smoke.yml: production code only (test code may unwrap/expect).
  step "backend: clippy -D warnings" bash -c 'cd backend && cargo clippy -q -- -D warnings'
fi
if touches '^frontend/'; then
  step "frontend: typecheck" bash -c 'cd frontend && npx tsc --noEmit'
  step "frontend: eslint (added errors)" python3 scripts/casa_check.py eslint "${SCOPE[@]}"
fi
if have gitleaks; then step "secrets: changes (gitleaks)" secrets_changes; fi

# ---- full -------------------------------------------------------------------
if [[ "$MODE" == "full" ]]; then
  base="${RANGE%%..*}"
  if touches '^backend/(Cargo\.lock|.*Cargo\.toml)$'; then
    if have cargo-audit; then step "deps: cargo-audit (new advisories)" python3 scripts/casa_check.py audit "$base"; fi
    if have cargo-deny; then step "deps: cargo-deny licenses/bans/sources" bash -c 'cd backend && cargo deny --locked check licenses bans sources'; fi
  fi
  if touches '^frontend/package(-lock)?\.json$'; then
    step "deps: npm audit (high)" bash -c 'cd frontend && npm audit --package-lock-only --audit-level=high'
  fi
  if touches '^frontend/src/'; then step "frontend: vitest (related tests)" related_tests; fi
  if [[ "${CASA_BACKEND_TESTS:-}" == "1" ]] && touches '^backend/'; then
    step "backend: cargo test" bash -c 'cd backend && cargo test --no-fail-fast -q -- --test-threads=1'
  fi
fi

echo
for s in "${skipped[@]+"${skipped[@]}"}"; do echo "skipped: $s"; done
if ((${#failed[@]})); then
  echo "CASA GATE FAILED ($MODE ${SCOPE[*]}):"
  for f in "${failed[@]}"; do echo "  - $f"; done
  exit 1
fi
echo "CASA GATE PASSED ($MODE ${SCOPE[*]})"
