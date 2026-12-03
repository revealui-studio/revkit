# shellcheck shell=bash
# Opt-in systemd-resolved DNS drop-in for WSL.
# Sourced by shell/setup-wsl-boot.sh. Safe to source in tests with a temp dest.

REV_DNS_DROPIN_NAME="10-wsl-dns.conf"
REV_DNS_DROPIN_SRC="${REV_DNS_DROPIN_SRC:-}"
REV_DNS_DROPIN_DEST="${REV_DNS_DROPIN_DEST:-/etc/systemd/resolved.conf.d/10-wsl-dns.conf}"

revkit_wsl_dns_should_install() {
  case "${REVKIT_WSL_DNS:-}" in
    1|true|yes|TRUE|YES) return 0 ;;
    0|false|no|FALSE|NO) return 1 ;;
    '')
      if [ -t 0 ] && [ -t 1 ]; then
        printf 'Install the optional systemd-resolved DNS drop-in (1.1.1.1, 9.9.9.9, fallback 8.8.8.8)? [y/N] ' >&2
        IFS= read -r _ans || _ans=""
        case "$_ans" in
          y|Y|yes|YES) unset _ans; return 0 ;;
        esac
        unset _ans
      fi
      return 1
      ;;
    *)
      echo "warning: ignoring unknown REVKIT_WSL_DNS value; DNS drop-in will not be installed." >&2
      return 1
      ;;
  esac
}

revkit_wsl_dns_install() {
  local src="${1:-$REV_DNS_DROPIN_SRC}"
  local dest="${2:-$REV_DNS_DROPIN_DEST}"
  local dest_dir
  if [ ! -f "$src" ]; then
    echo "ERROR: missing DNS drop-in source: $src" >&2
    return 1
  fi
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  if command -v deploy_config >/dev/null 2>&1; then
    deploy_config "$src" "$dest"
  else
    # Test and non-boot callers: copy without truncating dest on a missing source.
    local tmp
    tmp="$(mktemp)"
    if sed 's/\r$//' "$src" > "$tmp"; then
      chmod 0644 "$tmp"
      mv "$tmp" "$dest"
    else
      rm -f "$tmp"
      echo "ERROR: failed to render DNS drop-in source: $src" >&2
      return 1
    fi
  fi
  echo "  Installed $dest"
}

revkit_wsl_dns_remove() {
  local dest="${1:-$REV_DNS_DROPIN_DEST}"
  if [ -e "$dest" ]; then
    rm -f "$dest"
    echo "  Removed $dest"
  else
    echo "  Not present, skipping: $dest"
  fi
}

revkit_wsl_dns_reload() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl try-reload-or-restart systemd-resolved 2>/dev/null || true
  fi
}
