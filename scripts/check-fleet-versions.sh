#!/usr/bin/env bash
# Report every pin that differs from fleet-versions.env. Exit 1 on drift.
set -u
ROOT="${1:-$HOME/revealfleet}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$HERE/fleet-versions.env"
drift=0
row() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4"; drift=1; }
printf 'repo\tfile\tfound\texpected\n'
for d in "$ROOT"/*/; do
  repo="$(basename "$d")"
  [ -d "$d/.git" ] || continue
  if [ -f "$d/.nvmrc" ]; then
    v="$(tr -d '[:space:]' < "$d/.nvmrc")"; v="${v#v}"
    [ "$v" = "$NODE_VERSION" ] || row "$repo" .nvmrc "$v" "$NODE_VERSION"
  fi
  if [ -f "$d/package.json" ] && command -v node >/dev/null; then
    e="$(node -e 'const p=require(process.argv[1]);console.log((p.engines&&p.engines.node)||"")' "$d/package.json" 2>/dev/null)"
    [ -z "$e" ] || [ "$e" = ">=$NODE_VERSION" ] || row "$repo" package.json:engines.node "$e" ">=$NODE_VERSION"
    m="$(node -e 'const p=require(process.argv[1]);console.log(p.packageManager||"")' "$d/package.json" 2>/dev/null)"
    [ -z "$m" ] || [ "$m" = "pnpm@$PNPM_VERSION" ] || row "$repo" package.json:packageManager "$m" "pnpm@$PNPM_VERSION"
  fi
  if [ -d "$d/.github/workflows" ]; then
    while IFS= read -r line; do
      f="${line%%:*}"; rest="${line#*:}"; rest="${rest#*:}"
      val="$(printf '%s' "$rest" | sed -E "s/.*(node-version|NODE_VERSION)[\"']?:[[:space:]]*//; s/[\"' ]//g; s/#.*//")"
      case "$val" in ''|*'${{'*|*'$'*) continue;; esac
      [ "$val" = "$NODE_VERSION" ] || row "$repo" "${f#${d%/}/}" "$val" "$NODE_VERSION"
    done < <(grep -rEn '(node-version|NODE_VERSION)["'"'"']?:' "$d/.github/workflows" 2>/dev/null)
  fi
  if [ -f "$d/flake.nix" ]; then
    for n in $(grep -oE 'nodejs_[0-9]+' "$d/flake.nix" | sort -u); do
      [ "${n#nodejs_}" = "$NODE_MAJOR" ] || row "$repo" flake.nix "$n" "nodejs_$NODE_MAJOR"
    done
  fi
done
[ "$drift" -eq 0 ] && echo "OK: no drift" || echo "DRIFT detected" >&2
exit "$drift"
