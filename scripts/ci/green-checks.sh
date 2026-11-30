#!/usr/bin/env bash
# Local content gate for this repo.
#
# git-hooks/pre-push runs, from the repo being pushed:
#   bash scripts/ci/green-checks.sh --scope=range --base=<sha> --head=<sha> --allow-skip
#
# These scanners read the working tree. They do not need a compiler. A leak
# hit fails the push. --allow-skip does not hide that.
#
# The watchlist gate accepts only the private watchlist file
# <home>/.config/revealfleet/client-name-watchlist: a regular file (not a
# symlink), owned by the user running the push, mode 600, not empty. The
# scan runs with CLIENT_NAME_WATCHLIST_FILE_ONLY=1, so CLIENT_NAME_PATTERNS
# and a repo-local .client-name-watchlist.local cannot stand in for it. A
# missing or loose list fails the push.
#
# The client-leak scanner gets its tag|literal|reason lines the same way: only
# from the private file <home>/.config/revealfleet/client-leak-patterns (same
# checks), passed in as CLIENT_LEAK_PATTERNS, so a caller's variable or a
# repo-local .client-name-watchlist.local cannot stand in for it.
#
# <home> is the account's home from the passwd database (getent passwd, field
# 6), not $HOME, so pointing HOME at a folder of placeholder lists does not
# pass the gate. No passwd entry, or a home that is not absolute, fails.
set -euo pipefail

while [ $# -gt 0 ]; do
  case "$1" in
    --scope|--base|--head)
      shift 2 || exit 2
      ;;
    --scope=*|--base=*|--head=*|--allow-skip)
      shift
      ;;
    *)
      shift
      ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# $1 = path, $2 = label. Prints one error line and returns 1 when the file is
# not a private list.
private_list_ok() {
  local f="$1" label="$2" meta owner mode
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    echo "[green-checks] error: $label must be a regular file, not a symlink: $f" >&2
    return 1
  fi
  if ! meta="$(stat -c '%u %a' -- "$f" 2>/dev/null)"; then
    echo "[green-checks] error: cannot stat $label: $f" >&2
    return 1
  fi
  owner="${meta%% *}"
  mode="${meta##* }"
  if [ "$owner" != "$(id -u)" ]; then
    echo "[green-checks] error: $label is not owned by uid $(id -u): $f" >&2
    return 1
  fi
  if [ "$mode" != "600" ]; then
    echo "[green-checks] error: $label must be mode 600 (is $mode): $f" >&2
    return 1
  fi
  if [ ! -s "$f" ]; then
    echo "[green-checks] error: $label is empty: $f" >&2
    return 1
  fi
}

account_home() {
  local entry home
  if ! command -v getent >/dev/null 2>&1; then
    echo "[green-checks] error: getent not found; cannot find the account home" >&2
    return 1
  fi
  if ! entry="$(getent passwd "$(id -un)")" || [ -z "$entry" ]; then
    echo "[green-checks] error: no passwd entry for $(id -un)" >&2
    return 1
  fi
  home="$(printf '%s\n' "$entry" | head -n 1 | cut -d: -f6)"
  case "$home" in
    /*) printf '%s\n' "$home" ;;
    *)
      echo "[green-checks] error: passwd home for $(id -un) is not an absolute path" >&2
      return 1
      ;;
  esac
}

if ! ACCOUNT_HOME="$(account_home)"; then
  exit 1
fi
WATCHLIST="$ACCOUNT_HOME/.config/revealfleet/client-name-watchlist"
LEAK_LIST="$ACCOUNT_HOME/.config/revealfleet/client-leak-patterns"

fail=0
if private_list_ok "$LEAK_LIST" "client-leak pattern list"; then
  CLIENT_LEAK_PATTERNS="$(cat -- "$LEAK_LIST")" bash "$ROOT/scripts/check-client-leaks.sh" || fail=1
else
  fail=1
fi
bash "$ROOT/scripts/check-no-private-leaks.sh" || fail=1
if private_list_ok "$WATCHLIST" "client-name watchlist"; then
  env -u CLIENT_NAME_PATTERNS \
    CLIENT_NAME_WATCHLIST_FILE="$WATCHLIST" \
    CLIENT_NAME_WATCHLIST_FILE_ONLY=1 \
    CLIENT_NAME_WATCHLIST_REQUIRED=1 \
    bash "$ROOT/scripts/check-no-client-names.sh" || fail=1
else
  fail=1
fi
exit "$fail"
