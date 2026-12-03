# shellcheck shell=bash
# Opt-in systemd-resolved DNS drop-in for WSL.
# Sourced by shell/setup-wsl-boot.sh. Safe to source in tests with temp dests.
#
# Privileged callers must pass an explicit dest to revkit_wsl_dns_remove.
# REV_DNS_DROPIN_DEST is a test-only override and must be ignored by sudo paths.

REV_DNS_DROPIN_NAME="10-wsl-dns.conf"
REV_DNS_DROPIN_SYSTEM_DEST="/etc/systemd/resolved.conf.d/10-wsl-dns.conf"
REV_DNS_DROPIN_SRC="${REV_DNS_DROPIN_SRC:-}"
REV_DNS_DROPIN_DEST="${REV_DNS_DROPIN_DEST:-$REV_DNS_DROPIN_SYSTEM_DEST}"
REV_WSL_CONF_DEST="${REV_WSL_CONF_DEST:-/etc/wsl.conf}"
REV_RESOLV_CONF_DEST="${REV_RESOLV_CONF_DEST:-/etc/resolv.conf}"
REV_RESOLV_STUB_TARGET="${REV_RESOLV_STUB_TARGET:-/run/systemd/resolve/stub-resolv.conf}"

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

revkit_wsl_conf_set_generate_resolv_conf() {
  local value="$1"
  local dest="${2:-$REV_WSL_CONF_DEST}"
  local tmp tmp2 dest_dir
  case "$value" in
    true|false) ;;
    *)
      echo "ERROR: generateResolvConf value must be true or false" >&2
      return 1
      ;;
  esac
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  tmp="$(mktemp)"
  if [ -f "$dest" ]; then
    sed 's/\r$//' "$dest" > "$tmp"
  else
    : > "$tmp"
  fi
  if grep -qE '^[[:space:]]*generateResolvConf[[:space:]]*=' "$tmp"; then
    tmp2="$(mktemp)"
    sed -E "s/^[[:space:]]*generateResolvConf[[:space:]]*=.*/generateResolvConf = ${value}/" "$tmp" > "$tmp2"
    mv "$tmp2" "$tmp"
  elif grep -qE '^\[network\]' "$tmp"; then
    tmp2="$(mktemp)"
    awk -v v="$value" '
      BEGIN { added=0 }
      {
        print
        if (!added && $0 ~ /^\[network\]/) {
          print "generateResolvConf = " v
          added=1
        }
      }
      END {
        if (!added) {
          print ""
          print "[network]"
          print "generateResolvConf = " v
        }
      }
    ' "$tmp" > "$tmp2"
    mv "$tmp2" "$tmp"
  else
    printf '\n[network]\ngenerateResolvConf = %s\n' "$value" >> "$tmp"
  fi
  chmod 0644 "$tmp"
  mv "$tmp" "$dest"
  echo "  Set generateResolvConf = $value in $dest"
}

revkit_wsl_dns_point_resolv_at_stub() {
  local dest="${1:-$REV_RESOLV_CONF_DEST}"
  local target="${2:-$REV_RESOLV_STUB_TARGET}"
  local dest_dir cur
  dest_dir="$(dirname "$dest")"
  mkdir -p "$dest_dir"
  if [ -L "$dest" ]; then
    cur="$(readlink "$dest")"
    if [ "$cur" = "$target" ]; then
      echo "  resolv.conf already points at $target"
      return 0
    fi
  fi
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    if [ "$dest" = "/etc/resolv.conf" ] && command -v chattr >/dev/null 2>&1; then
      chattr -i "$dest" 2>/dev/null || true
    fi
    rm -f "$dest"
  fi
  ln -s "$target" "$dest"
  echo "  Linked $dest -> $target"
}

revkit_wsl_dns_restore_resolv() {
  local dest="${1:-$REV_RESOLV_CONF_DEST}"
  local target="${2:-$REV_RESOLV_STUB_TARGET}"
  local cur
  if [ -L "$dest" ]; then
    cur="$(readlink "$dest")"
    if [ "$cur" = "$target" ]; then
      rm -f "$dest"
      echo "  Removed stub symlink $dest (WSL regenerates resolv.conf after wsl --shutdown)"
      return 0
    fi
    echo "  Left $dest in place (symlink does not point at $target)"
    return 0
  fi
  if [ -e "$dest" ]; then
    echo "  Left $dest in place (not a stub symlink; WSL replaces it after wsl --shutdown when generateResolvConf=true)"
    return 0
  fi
  echo "  No resolv.conf at $dest; WSL will create one after wsl --shutdown"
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
