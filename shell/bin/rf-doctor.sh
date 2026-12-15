#!/usr/bin/env bash
# rf-doctor.sh: the Linux half of the workbench doctor (rf-wsl-status).
# Read only. Reports whether the vault program is present and answers, and
# whether each given mount point is a mount point. Prints nothing secret.
#
# Usage: rf-doctor.sh [--json] [--vault-command NAME] [--mount PATH]...
#
# Exit: 0 report printed, 2 usage error. A missing vault is a finding in the
# report, not an error exit.

json=0
vault_cmd="revvault"
mounts=()

usage() {
  echo "Usage: rf-doctor.sh [--json] [--vault-command NAME] [--mount PATH]..." >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --json) json=1; shift ;;
    --vault-command)
      [ "$#" -ge 2 ] || usage
      vault_cmd="$2"; shift 2 ;;
    --mount)
      [ "$#" -ge 2 ] || usage
      mounts+=("$2"); shift 2 ;;
    *) usage ;;
  esac
done

case "$vault_cmd" in
  ''|*/*|-*|*[!A-Za-z0-9._-]*)
    echo "rf-doctor.sh: --vault-command must be one program name" >&2
    exit 2 ;;
esac

for p in "${mounts[@]+"${mounts[@]}"}"; do
  case "$p" in
    /*) ;;
    *) echo "rf-doctor.sh: --mount needs an absolute path" >&2; exit 2 ;;
  esac
  case "$p" in
    *[![:print:]]*) echo "rf-doctor.sh: --mount path has a control character" >&2; exit 2 ;;
  esac
done

vault_found=false
vault_responds=false
if command -v "$vault_cmd" >/dev/null 2>&1; then
  vault_found=true
  if command -v timeout >/dev/null 2>&1; then
    if timeout 10 "$vault_cmd" --version >/dev/null 2>&1; then vault_responds=true; fi
  elif "$vault_cmd" --version >/dev/null 2>&1; then
    vault_responds=true
  fi
fi

mount_state() {
  if mountpoint -q -- "$1" 2>/dev/null; then echo true; else echo false; fi
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

if [ "$json" -eq 1 ]; then
  printf '{"schema":1,"vault":{"command":"%s","found":%s,"responds":%s},"mounts":[' \
    "$(json_escape "$vault_cmd")" "$vault_found" "$vault_responds"
  sep=""
  for p in "${mounts[@]+"${mounts[@]}"}"; do
    printf '%s{"path":"%s","mounted":%s}' "$sep" "$(json_escape "$p")" "$(mount_state "$p")"
    sep=","
  done
  printf ']}\n'
else
  echo "vault command: $vault_cmd (found: $vault_found, responds: $vault_responds)"
  for p in "${mounts[@]+"${mounts[@]}"}"; do
    echo "mount $p: $(mount_state "$p")"
  done
fi
exit 0
