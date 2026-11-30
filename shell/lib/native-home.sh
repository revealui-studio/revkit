# shellcheck shell=bash
# native-home.sh: install the native control home, then project vendor adapters.
#
# ~/.revealui is the operator control home. Repo .revealui/content is the
# policy reference. Vendor homes (.grok, and .claude only when opted in) are
# projections of that native tree. This file never clones a vendor config
# repo and never invokes the claude CLI.
#
# Claude adapter (off by default): REVKIT_CLAUDE_ADAPTER=1
#
# Modes (revkit_bootstrap_control_layer):
#   plan  <abs-config>                          prints the plan, writes nothing
#   apply <abs-config> <abs-plan> <reviewed-sha256>
#                                               writes only a reviewed plan
# Anything else fails closed with status 2 before any effect.
#
# A plan binds the source, the config path and sha256, every destination root
# (native home, GROK_HOME, REVKIT_CLAUDE_HOME) and one record per published
# file with the sha256 of its source bytes. Apply re-renders the plan and
# requires it to equal the reviewed file before any write, then publishes each
# file from a private copy whose sha256 must match its record. Apply first
# copies the plan into a private 0700 directory and reads only that snapshot,
# so the plan path cannot change once it is hashed. The reviewed sha256 is
# caller-supplied: the owner hashes the plan file himself.

revkit_repo_root() {
  if [ -n "${REVKIT_ROOT:-}" ]; then
    printf '%s\n' "$REVKIT_ROOT"
    return 0
  fi
  if [ -n "${SCRIPT_DIR:-}" ]; then
    printf '%s\n' "$SCRIPT_DIR"
    return 0
  fi
  return 1
}

revkit_native_home() {
  if [ -n "${REVEALUI_NATIVE_HOME:-}" ]; then
    printf '%s\n' "$REVEALUI_NATIVE_HOME"
    return 0
  fi
  printf '%s\n' "${HOME:?}/.revealui"
}

revkit_claude_adapter_on() {
  [ "${REVKIT_CLAUDE_ADAPTER:-0}" = "1" ]
}

# Marker written into every file this installer creates. A later run may
# replace a file in place only when the marker is in the header: the first
# 5 lines, or the first JSON key for JSON. A mention later in the file is
# not ownership.
REVKIT_PROJECTION_MARKER='generated-by-revkit'

revkit_is_revkit_backup() {
  local base
  base="$(basename -- "$1")"
  case "$base" in
    *.revkit-bak-*) return 0 ;;
  esac
  return 1
}

# True when the first JSON key is the projection marker.
revkit_json_first_key_is_marker() {
  local f="$1"
  awk -v marker="$REVKIT_PROJECTION_MARKER" '
    BEGIN { key = ""; stage = 0; done = 0 }
    {
      s = $0
      while (length(s) > 0 && !done) {
        if (stage == 0 || stage == 1) {
          if (s ~ /^[[:space:]]/) {
            sub(/^[[:space:]]+/, "", s)
            continue
          }
          c = substr(s, 1, 1)
          if (stage == 0 && c != "{") exit 1
          if (stage == 1 && c != "\"") exit 1
          s = substr(s, 2)
          stage++
          continue
        }
        c = substr(s, 1, 1)
        if (c == "\\") {
          s = substr(s, 3)
          continue
        }
        if (c == "\"") {
          done = 1
          break
        }
        key = key c
        s = substr(s, 2)
      }
    }
    END {
      if (!done) exit 1
      if (key != marker) exit 1
    }
  ' "$f"
}

revkit_has_projection_marker() {
  local f="$1"
  local kind="${2:-}"
  [ -f "$f" ] || return 1
  [ -L "$f" ] && return 1
  if [ -z "$kind" ]; then
    case "$f" in
      *.json) kind=json ;;
      *) kind=text ;;
    esac
  fi
  if [ "$kind" = "json" ]; then
    revkit_json_first_key_is_marker "$f"
    return
  fi
  local header
  header="$(head -n 5 -- "$f")"
  case "$header" in
    *"$REVKIT_PROJECTION_MARKER"*) return 0 ;;
  esac
  return 1
}

# True when ~/.revealui is a revkit checkout. Writing adapters/ or hooks/
# there would leave untracked files in that clone.
revkit_native_home_is_revkit_checkout() {
  local native
  native="$(revkit_native_home)"
  [ -e "$native/.git" ] || return 1
  [ -f "$native/bootstrap.sh" ] || return 1
  [ -f "$native/shell/lib/native-home.sh" ] || return 1
  return 0
}

revkit_warn_revkit_checkout_once() {
  if [ "${REVKIT_NATIVE_CHECKOUT_WARNED:-0}" = "1" ]; then
    return 0
  fi
  REVKIT_NATIVE_CHECKOUT_WARNED=1
  printf '  WARNING: %s is a revkit checkout. Not writing adapters/ or hooks/ into it.\n' \
    "$(revkit_native_home)" >&2
}

# Move a user-owned file aside. The caller then writes the projection.
revkit_backup_user_file() {
  local dest="$1"
  local stamp bak n
  stamp="$(date -u +%Y%m%d%H%M%S)"
  bak="${dest}.revkit-bak-${stamp}"
  n=0
  while [ -e "$bak" ] || [ -L "$bak" ]; do
    n=$((n + 1))
    bak="${dest}.revkit-bak-${stamp}-${n}"
  done
  mv "$dest" "$bak"
  printf '  WARNING: %s differs and has no generated-by-revkit header marker. Moved it to %s\n' \
    "$dest" "$bak" >&2
}

# Stamp a projection marker into tmp. Idempotent when the header already
# carries the marker.
revkit_stamp_projection() {
  local src="$1"
  local tmp="$2"
  local stamped kind
  sed 's/\r$//' "$src" > "$tmp"
  case "$src" in
    *.json) kind=json ;;
    *) kind=text ;;
  esac
  if revkit_has_projection_marker "$tmp" "$kind"; then
    return 0
  fi
  # The stamped body is built beside tmp, inside the private apply directory.
  stamped="$(mktemp "${tmp%/*}/stamped.XXXXXX")" || return 2
  case "$src" in
    *.json)
      awk '
        BEGIN { done = 0 }
        {
          if (!done && $0 ~ /^\{/) {
            print "{"
            print "  \"generated-by-revkit\": true,"
            sub(/^\{/, "")
            if (length($0) > 0) print $0
            done = 1
            next
          }
          print
        }
      ' "$tmp" > "$stamped"
      ;;
    *.js)
      # Node recognizes a shebang only on the first line.
      if head -n 1 -- "$tmp" | grep -q '^#!'; then
        {
          head -n 1 -- "$tmp"
          printf '%s\n' '// generated-by-revkit'
          tail -n +2 -- "$tmp"
        } > "$stamped"
      else
        { printf '%s\n' '// generated-by-revkit'; cat "$tmp"; } > "$stamped"
      fi
      ;;
    *.md)
      { printf '%s\n' '<!-- generated-by-revkit -->'; cat "$tmp"; } > "$stamped"
      ;;
    *)
      { printf '%s\n' '# generated-by-revkit'; cat "$tmp"; } > "$stamped"
      ;;
  esac
  mv "$stamped" "$tmp"
}

# Content binding. A plan lists one record per published file:
#   <kind> TAB <sha256 of the source bytes> TAB <source> TAB <destination>
# kind is publish (projected copy), seed (Grok config seed), exec (the fleet
# linker, per target) or profile (a revcon base or profile tree digest). Apply
# copies each source into a private temp directory, hashes the copy, requires
# that exact record in the reviewed plan, and writes or runs only the copy, so
# bytes changed after review are refused.
revkit_sha256() {
  sha256sum < "$1" | cut -d ' ' -f 1
}

revkit_publish_record() {
  local kind="$1" src="$2" dest="$3"
  case "$src$dest" in
    *[[:cntrl:]]*)
      printf 'revkit control layer refused: control character in a published path\n' >&2
      return 2 ;;
  esac
  printf '%s\t%s\t%s\t%s\n' "$kind" "$(revkit_sha256 "$src")" "$src" "$dest"
}

revkit_publish_source() {
  local kind="$1" src="$2" dest="$3" dir copy record
  if [ -z "${REVKIT_APPLY_PLAN:-}" ] || [ -z "${REVKIT_APPLY_TMP:-}" ]; then
    printf 'revkit control layer refused: writes happen only through a reviewed apply\n' >&2
    return 2
  fi
  case "$src$dest" in
    *[[:cntrl:]]*)
      printf 'revkit control layer refused: control character in a published path\n' >&2
      return 2 ;;
  esac
  dir="$(mktemp -d "$REVKIT_APPLY_TMP/src.XXXXXX")" || return 2
  copy="$dir/${src##*/}"
  cp -- "$src" "$copy" || return 2
  record="$(printf '%s\t%s\t%s\t%s' "$kind" "$(revkit_sha256 "$copy")" "$src" "$dest")"
  if ! revkit_require_record "$record"; then
    printf 'revkit control layer refused: %s for %s differs from the reviewed plan\n' "$src" "$dest" >&2
    return 2
  fi
  printf '%s\n' "$copy"
}

# A record must appear verbatim in the reviewed plan snapshot. Each match is
# noted as published, so apply can prove that every planned record was used.
revkit_require_record() {
  grep -qxF -- "$1" "$REVKIT_APPLY_PLAN" || return 1
  printf '%s\n' "$1" >> "$REVKIT_APPLY_TMP/published"
}

# Digest of a directory tree: every entry with its type (symlink targets
# included) plus the sha256 of every regular file, in byte order. An absent
# directory digests as the word absent, so absence is bound too.
revkit_tree_sha() {
  local d="$1"
  if [ ! -d "$d" ] || [ -L "$d" ]; then
    printf 'absent\n'
    return 0
  fi
  (
    cd -- "$d" || exit 2
    LC_ALL=C find . -mindepth 1 \( -type l -printf 'l %p %l\n' -o -type f -printf 'f %p\n' -o -printf '%y %p\n' \) \
      | LC_ALL=C sort
    LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0r sha256sum --
  ) | sha256sum | cut -d ' ' -f 1
}

# The revcon content the linker reads: its base tree and each selected
# profile, resolved the way link.sh resolves them (a private profile root
# wins over the in-repo one). Prints name TAB directory.
revkit_link_inputs() {
  local revcon="$1" p
  shift
  printf 'base\t%s\n' "$revcon/base"
  for p in "$@"; do
    if [ -n "${REVCON_PRIVATE_PROFILES_DIR:-}" ] && [ -d "$REVCON_PRIVATE_PROFILES_DIR/$p" ]; then
      printf 'profiles/%s\t%s\n' "$p" "$REVCON_PRIVATE_PROFILES_DIR/$p"
    else
      printf 'profiles/%s\t%s\n' "$p" "$revcon/profiles/$p"
    fi
  done
}

# Apply side: copy link.sh, its base tree and every selected profile into one
# private revcon snapshot, hash the copies, and require each record. Prints
# the snapshot root. The linker then runs only from that snapshot.
revkit_link_snapshot() {
  local link_sh="$1" snap name dir rec
  shift
  snap="$REVKIT_APPLY_TMP/revcon"
  if [ -d "$snap" ]; then
    printf '%s\n' "$snap"
    return 0
  fi
  mkdir -m 0700 -- "$snap" || return 2
  cp -- "$link_sh" "$snap/link.sh" || return 2
  mkdir -p -- "$snap/profiles" || return 2
  while IFS=$'\t' read -r name dir; do
    if [ -d "$dir" ] && [ ! -L "$dir" ]; then
      cp -R -- "$dir" "$snap/$name" || return 2
    fi
    rec="$(printf 'profile\t%s\t%s\t%s' "$(revkit_tree_sha "$snap/$name")" "$dir" "revcon/$name")"
    revkit_require_record "$rec" || {
      printf 'revkit control layer refused: revcon %s at %s differs from the reviewed plan\n' "$name" "$dir" >&2
      return 2
    }
  done < <(revkit_link_inputs "${link_sh%/*}" "$@")
  printf '%s\n' "$snap"
}

# True when the reviewed plan snapshot holds a record for src and dest.
revkit_plan_lists() {
  awk -F '\t' -v src="$1" -v dest="$2" '
    $3 == src && $4 == dest { found = 1 }
    END { exit found ? 0 : 1 }
  ' "$REVKIT_APPLY_PLAN"
}

# Every record of the given kinds in the reviewed plan must have been
# published by now. A planned file that was skipped for any reason (a source
# that vanished, a missing tool, a tree that lost a file) fails the apply.
revkit_apply_require_published() {
  local kinds="$1" missing
  [ -n "${REVKIT_APPLY_PLAN:-}" ] && [ -n "${REVKIT_APPLY_TMP:-}" ] || return 0
  touch -- "$REVKIT_APPLY_TMP/published" || return 2
  missing="$(grep -E "^(${kinds})"$'\t' "$REVKIT_APPLY_PLAN" | LC_ALL=C sort -u \
    | LC_ALL=C comm -23 - <(LC_ALL=C sort -u -- "$REVKIT_APPLY_TMP/published"))" || true
  if [ -n "$missing" ]; then
    printf 'revkit control layer refused: planned file was not published: %s\n' \
      "$(printf '%s\n' "$missing" | head -n 1 | cut -f 3)" >&2
    return 2
  fi
}

# Copy a text file. An existing target with no projection marker is backed
# up before a different body is written. A marked target may be replaced.
revkit_copy_file() {
  local src="$1"
  local dest="$2"
  local tmp
  if revkit_is_revkit_backup "$src" || revkit_is_revkit_backup "$dest"; then
    return 0
  fi
  if [ ! -f "$src" ]; then
    # A file the reviewed plan lists must be published. Its source vanishing
    # after review fails the apply instead of skipping with a warning.
    if [ -n "${REVKIT_APPLY_PLAN:-}" ] && revkit_plan_lists "$src" "$dest"; then
      printf 'revkit control layer refused: planned source %s disappeared before it was published\n' "$src" >&2
      exit 2
    fi
    printf '  WARNING: missing %s\n' "$src" >&2
    return 0
  fi
  if [ "${DRY_RUN:-0}" -eq 1 ]; then
    if [ -e "$dest" ]; then
      printf '  [dry-run] would copy %s -> %s (unmarked existing file is backed up first)\n' \
        "$src" "$dest"
    else
      printf '  [dry-run] would copy %s -> %s\n' "$src" "$dest"
    fi
    revkit_publish_record publish "$src" "$dest" || exit 2
    return 0
  fi
  # Apply publishes a private copy whose sha256 the reviewed plan lists.
  src="$(revkit_publish_source publish "$src" "$dest")" || exit 2
  mkdir -p "$(dirname "$dest")"
  tmp="$(mktemp "$REVKIT_APPLY_TMP/stamp.XXXXXX")" || exit 2
  revkit_stamp_projection "$src" "$tmp" || exit 2
  if [ -L "$dest" ]; then
    revkit_backup_user_file "$dest"
  elif [ -e "$dest" ]; then
    if [ -f "$dest" ] && cmp -s "$tmp" "$dest"; then
      rm -f "$tmp"
      return 0
    fi
    if revkit_has_projection_marker "$dest"; then
      :
    else
      revkit_backup_user_file "$dest"
    fi
  fi
  mv "$tmp" "$dest"
  chmod 0644 "$dest"
  printf '  Deployed: %s\n' "$dest"
}

revkit_sync_tree() {
  local src="$1"
  local dest="$2"
  local f rel
  [ -d "$src" ] || return 0
  while IFS= read -r -d '' f; do
    if revkit_is_revkit_backup "$f"; then
      continue
    fi
    rel="${f#"$src"/}"
    revkit_copy_file "$f" "$dest/$rel"
  done < <(find "$src" -type f ! -name '*.revkit-bak-*' -print0 | LC_ALL=C sort -z)
}

revkit_install_native_templates() {
  local repo native
  if revkit_native_home_is_revkit_checkout; then
    revkit_warn_revkit_checkout_once
    return 0
  fi
  repo="$(revkit_repo_root)" || return 1
  native="$(revkit_native_home)"
  revkit_sync_tree "$repo/templates/adapters/grok" "$native/adapters/grok"
  revkit_sync_tree "$repo/templates/adapters/claude" "$native/adapters/claude"
  if [ -f "$repo/templates/grok/config.toml" ]; then
    revkit_copy_file "$repo/templates/grok/config.toml" "$native/adapters/grok/config.toml"
  fi
}

revkit_install_m4() {
  local repo src session dest_root
  if revkit_native_home_is_revkit_checkout; then
    revkit_warn_revkit_checkout_once
    return 0
  fi
  repo="$(revkit_repo_root)" || return 1
  src="$repo/shell/bin/m4-sudoers-fs-scanner.js"
  session="$repo/templates/hooks/session-start.js"
  dest_root="$(revkit_native_home)/hooks"
  if [ ! -f "$src" ]; then
    printf '  WARNING: %s not found, M-4 scanner not deployed\n' "$src" >&2
    return 0
  fi
  if ! command -v node >/dev/null 2>&1; then
    echo "  WARNING: node not in PATH, skipping M-4 scanner deploy" >&2
    return 0
  fi
  if ! node --check "$src" >/dev/null 2>&1; then
    printf '  ERROR: %s failed node --check; refusing to deploy\n' "$src" >&2
    exit 1
  fi
  if [ -f "$session" ] && ! node --check "$session" >/dev/null 2>&1; then
    printf '  ERROR: %s failed node --check; refusing to deploy\n' "$session" >&2
    exit 1
  fi
  revkit_copy_file "$src" "$dest_root/m4-sudoers-fs-scanner.js"
  if [ -f "$session" ]; then
    revkit_copy_file "$session" "$dest_root/session-start.js"
  fi
  echo "  M-4 scanner native path: $dest_root/m4-sudoers-fs-scanner.js"
  echo "  Adapters invoke that path. The script is not copied into a vendor home."
}

# Vendor adapters project from the shipped templates, the same bytes step 7
# publishes into the native home. Reading the repo copy keeps the plan record
# and the apply source identical whether or not the native home exists yet.
revkit_grok_hook_src() {
  local repo
  repo="$(revkit_repo_root)" || return 1
  if [ -f "$repo/templates/adapters/grok/hooks/m4-sudoers-fs-scan.json" ]; then
    printf '%s\n' "$repo/templates/adapters/grok/hooks/m4-sudoers-fs-scan.json"
    return 0
  fi
  return 1
}

revkit_grok_config_src() {
  local repo
  repo="$(revkit_repo_root)" || return 1
  if [ -f "$repo/templates/grok/config.toml" ]; then
    printf '%s\n' "$repo/templates/grok/config.toml"
    return 0
  fi
  return 1
}

revkit_claude_projection_root() {
  local repo
  repo="$(revkit_repo_root)" || return 1
  printf '%s\n' "$repo/templates/adapters/claude"
}

revkit_grok_dest() {
  printf '%s\n' "${GROK_HOME:-$HOME/.grok}"
}

revkit_claude_dest() {
  printf '%s\n' "${REVKIT_CLAUDE_HOME:-$HOME/.claude}"
}

revkit_project_grok_adapter() {
  local dest hook tmpl copy
  dest="$(revkit_grok_dest)"
  hook="$(revkit_grok_hook_src)" || hook=""
  if [ -n "$hook" ] && [ -f "$hook" ]; then
    revkit_copy_file "$hook" "$dest/hooks/m4-sudoers-fs-scan.json"
  fi
  tmpl="$(revkit_grok_config_src)" || tmpl=""
  if [ -z "$tmpl" ] || [ ! -f "$tmpl" ]; then
    return 0
  fi
  if [ "${DRY_RUN:-0}" -eq 1 ]; then
    printf '  [dry-run] would seed Grok [compat.claude] defaults into %s/config.toml\n' "$dest"
    revkit_publish_record seed "$tmpl" "$dest/config.toml" || exit 2
    return 0
  fi
  copy="$(revkit_publish_source seed "$tmpl" "$dest/config.toml")" || exit 2
  # shellcheck disable=SC1091
  . "$(revkit_repo_root)/shell/lib/grok-attach.sh"
  rfg_seed_grok_compat_from "$copy" "$dest/config.toml"
  echo "  Grok config: [compat.claude] hooks, mcps, and sessions stay off unless set"
}

revkit_project_claude_adapter() {
  local native dest
  if ! revkit_claude_adapter_on; then
    echo "  Claude adapter: off (set REVKIT_CLAUDE_ADAPTER=1)"
    return 0
  fi
  native="$(revkit_claude_projection_root)"
  dest="$(revkit_claude_dest)"
  echo "  Claude adapter: projecting $dest from $native"
  echo "  Projection only. Not a vendor config repo, and the claude CLI is not run."
  revkit_sync_tree "$native" "$dest"
}

revkit_link_fleet() {
  local link_sh repo rest profiles_csv mode target_dir editor p entry
  local -a profile_args editors _profiles
  if [ -z "${REVEALFLEET_ROOT:-}" ] && [ -n "${_FLEET_PIN:-}" ]; then
    REVEALFLEET_ROOT="$_FLEET_PIN"
  fi
  if [ -z "${REVEALFLEET_ROOT:-}" ] && type rfg_resolve_fleet_root >/dev/null 2>&1; then
    local rc=0
    REVEALFLEET_ROOT="$(rfg_resolve_fleet_root)" || rc=$?
    if [ "$rc" -eq 78 ]; then
      exit 78
    fi
    if [ "$rc" -ne 0 ]; then
      REVEALFLEET_ROOT=""
    fi
  fi
  if [ -z "${REVEALFLEET_ROOT:-}" ]; then
    echo "  WARNING: fleet root unresolved, skipping revcon link (set REVEALFLEET_ROOT)" >&2
    return 0
  fi
  link_sh="$REVEALFLEET_ROOT/revcon/link.sh"
  if [ ! -f "$link_sh" ]; then
    printf '  WARNING: %s not found, skipping (clone the revcon repo first)\n' "$link_sh" >&2
    return 0
  fi

  # Native editor first. revcon copy mode replaces a differing file, so
  # vendor editors run only when REVKIT_LINK_EDITORS names them.
  local -a fleet_targets=(
    "revealui:revealfleet,revealui:copy"
    "revdev:revealfleet:copy"
    "revvault:revealfleet:copy"
    "revcon:revealfleet:copy"
    "revforge:revealfleet:copy"
    "revskills:revealfleet:copy"
    "revkit:revealfleet:copy"
  )
  local extra
  local -a _link_editors
  editors=(revealui)
  if [ -n "${REVKIT_LINK_EDITORS:-}" ]; then
    IFS=',' read -ra _link_editors <<< "$REVKIT_LINK_EDITORS"
    for extra in "${_link_editors[@]}"; do
      [ -n "$extra" ] || continue
      [ "$extra" = "revealui" ] && continue
      editors+=("$extra")
    done
  fi

  # Every profile any target selects, once, in first-seen order.
  local -a all_profiles=()
  local seen
  for entry in "${fleet_targets[@]}"; do
    rest="${entry#*:}"
    IFS=',' read -ra _profiles <<< "${rest%%:*}"
    for p in "${_profiles[@]}"; do
      case " ${all_profiles[*]-} " in *" $p "*) ;; *) all_profiles+=("$p") ;; esac
    done
  done
  local snap="" run_sh="$link_sh" listed=0
  for entry in "${fleet_targets[@]}"; do
    repo="${entry%%:*}"
    rest="${entry#*:}"
    profiles_csv="${rest%%:*}"
    mode="symlink"
    case "$rest" in
      *:*) mode="${rest#*:}" ;;
    esac
    target_dir="${REVEALFLEET_ROOT}/$repo"
    if [ ! -d "$target_dir" ]; then
      printf '  [skip] %s not found at %s\n' "$repo" "$target_dir"
      continue
    fi
    # The base tree and every selected profile are listed once, at the first
    # target that runs, with a digest of their full contents.
    if [ "${DRY_RUN:-0}" -eq 1 ] && [ "$listed" -eq 0 ]; then
      listed=1
      while IFS=$'\t' read -r seen p; do
        case "$p$seen" in
          *[[:cntrl:]]*) printf 'revkit control layer refused: control character in a revcon path\n' >&2; exit 2 ;;
        esac
        printf '  [dry-run] would link revcon %s from %s\n' "$seen" "$p"
        printf 'profile\t%s\t%s\t%s\n' "$(revkit_tree_sha "$p")" "$p" "revcon/$seen"
      done < <(revkit_link_inputs "$REVEALFLEET_ROOT/revcon" "${all_profiles[@]}")
    fi
    profile_args=()
    IFS=',' read -ra _profiles <<< "$profiles_csv"
    for p in "${_profiles[@]}"; do
      profile_args+=("--profile" "$p")
    done
    for editor in "${editors[@]}"; do
      printf '  [%s] editor %s profiles %s (mode %s)\n' "$repo" "$editor" "$profiles_csv" "$mode"
      if [ "${DRY_RUN:-0}" -eq 1 ]; then
        printf '  [dry-run] would run revcon/link.sh --editor %s --mode %s for %s\n' \
          "$editor" "$mode" "$repo"
        revkit_publish_record exec "$link_sh" "$target_dir" || exit 2
      else
        # The linker, its base tree and its profiles run from one private
        # snapshot whose hashes the reviewed plan lists. The live link.sh is
        # never executed; a private profile root is read only through that
        # snapshot, so the linker runs with REVCON_PRIVATE_PROFILES_DIR unset.
        if [ -z "$snap" ]; then
          snap="$(revkit_link_snapshot "$link_sh" "${all_profiles[@]}")" || exit 2
          run_sh="$snap/link.sh"
        fi
        revkit_require_record "$(printf 'exec\t%s\t%s\t%s' "$(revkit_sha256 "$run_sh")" "$link_sh" "$target_dir")" || {
          printf 'revkit control layer refused: %s for %s differs from the reviewed plan\n' "$link_sh" "$target_dir" >&2
          exit 2
        }
        env -u REVCON_PRIVATE_PROFILES_DIR bash "$run_sh" --target "$target_dir" --editor "$editor" --mode "$mode" \
          "${profile_args[@]}" 2>&1 | sed 's/^/    /'
      fi
    done
  done
  echo "  Done."
}

revkit_control_layer_steps() {
  if [ "${DRY_RUN:-0}" -eq 1 ]; then
    echo "[7] Native control home (~/.revealui): plan only, nothing is written"
  else
    echo "[7] Writing native control home (~/.revealui)..."
  fi
  revkit_install_native_templates
  if revkit_claude_adapter_on; then
    echo "  Claude adapter requested. It projects pointers from the native home."
  else
    echo "  Claude adapter: off (set REVKIT_CLAUDE_ADAPTER=1)"
  fi

  echo "[8] Deploying M-4 scanner to the native hooks directory..."
  revkit_install_m4
  revkit_project_grok_adapter
  revkit_project_claude_adapter
  if [ "${DRY_RUN:-0}" -ne 1 ]; then
    revkit_apply_require_published 'publish|seed' || exit 2
  fi

  echo "[9] Wiring fleet rules via revcon (editor revealui; extra editors from REVKIT_LINK_EDITORS)..."
  revkit_link_fleet
  if [ "${DRY_RUN:-0}" -ne 1 ]; then
    revkit_apply_require_published 'publish|seed|exec|profile' || exit 2
  fi
}

revkit_control_layer_refuse() {
  printf 'revkit control layer refused: %s\n' "$1" >&2
  return 2
}

# An operator-supplied control file: absolute, no control bytes, a regular
# readable file and not a symlink.
revkit_control_layer_file() {
  case "$1" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$1" in
    *[[:cntrl:]]*) return 1 ;;
  esac
  [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ]
}

# First lines of every plan: source, config and its sha256, and every
# resolved destination root (native home, Grok home, Claude home), plus the
# adapter choice. The body lists one record per published file.
revkit_control_layer_header() {
  local repo config_sha
  repo="$(revkit_repo_root)" || return 1
  config_sha="$(sha256sum < "$1" | cut -d ' ' -f 1)" || return 1
  printf 'revkit-native-home-plan v2\n'
  printf 'source %s\n' "$repo"
  printf 'config %s\n' "$1"
  printf 'config-sha256 %s\n' "$config_sha"
  printf 'native-home %s\n' "$(revkit_native_home)"
  printf 'grok-home %s\n' "$(revkit_grok_dest)"
  printf 'claude-home %s\n' "$(revkit_claude_dest)"
  printf 'claude-adapter %s\n' "${REVKIT_CLAUDE_ADAPTER:-0}"
  printf '# The reviewed sha256 is supplied by the caller, not checked against any\n'
  printf '# identity. Read this whole plan, then hash the file yourself with\n'
  printf '# sha256sum -- <this-plan-file> and pass only that value to apply.\n'
}

# The complete plan text. Every step runs in dry-run inside a subshell, so
# rendering writes nothing.
revkit_control_layer_render() {
  local header
  header="$(revkit_control_layer_header "$1")" || return 2
  printf '%s\n---\n' "$header"
  ( DRY_RUN=1; unset REVKIT_APPLY_PLAN REVKIT_APPLY_TMP; revkit_control_layer_steps )
}

revkit_bootstrap_control_layer() {
  local mode="${1:-}" config="${2:-}" plan="${3:-}" reviewed="${4:-}"
  local digest live reviewed_text out rc
  case "$mode" in
    plan)
      [ "$#" -eq 2 ] || { revkit_control_layer_refuse "plan takes exactly one config path"; return 2; } ;;
    apply)
      [ "$#" -eq 4 ] || { revkit_control_layer_refuse "apply takes config, plan and reviewed sha256"; return 2; } ;;
    *)
      revkit_control_layer_refuse "unknown mode (use plan or apply)"
      return 2 ;;
  esac
  # The config is bound by path and sha256 only. Its contents belong to the
  # native manager and do not change what this layer writes.
  revkit_control_layer_file "$config" \
    || { revkit_control_layer_refuse "config must be an absolute regular file"; return 2; }

  if [ "$mode" = plan ]; then
    revkit_control_layer_render "$config" || return $?
    # Print the exact owner command when stdout is a saved plan file.
    out="$(readlink -f "/proc/$$/fd/1" 2>/dev/null)" || out=""
    if [ -n "$out" ] && [ -f "$out" ]; then
      printf 'Owner: read %s, then hash it yourself: sha256sum -- %q\n' "$out" "$out" >&2
    elif [ -t 1 ]; then
      printf 'Owner: save this plan to a file, read it, then hash it yourself: sha256sum -- <abs-plan>\n' >&2
    fi
    return 0
  fi

  [ "${DRY_RUN:-0}" -eq 0 ] || { revkit_control_layer_refuse "apply cannot run in dry-run"; return 2; }
  revkit_control_layer_file "$plan" \
    || { revkit_control_layer_refuse "plan must be an absolute regular file"; return 2; }
  case "$reviewed" in
    *[!0-9a-f]* | "") revkit_control_layer_refuse "reviewed sha256 must be 64 lowercase hex"; return 2 ;;
  esac
  [ "${#reviewed}" -eq 64 ] \
    || { revkit_control_layer_refuse "reviewed sha256 must be 64 lowercase hex"; return 2; }
  # Snapshot the plan once, into a private directory, before any check. The
  # digest, the preflight and every write-time record check read only that
  # snapshot, so rewriting the plan path after preflight changes nothing.
  (
    REVKIT_APPLY_TMP="$(umask 077 && mktemp -d)" || exit 2
    chmod 0700 "$REVKIT_APPLY_TMP" || exit 2
    trap 'rm -rf -- "$REVKIT_APPLY_TMP"' EXIT
    REVKIT_APPLY_PLAN="$REVKIT_APPLY_TMP/reviewed-plan"
    (umask 077 && cp -- "$plan" "$REVKIT_APPLY_PLAN") \
      || { revkit_control_layer_refuse "cannot snapshot the reviewed plan"; exit 2; }
    digest="$(sha256sum < "$REVKIT_APPLY_PLAN" | cut -d ' ' -f 1)"
    [ "$digest" = "$reviewed" ] \
      || { revkit_control_layer_refuse "plan digest differs from the reviewed sha256"; exit 2; }
    # Preflight before any write: the live plan (header, destinations and the
    # sha256 of every source) must equal the reviewed snapshot exactly.
    live="$(revkit_control_layer_render "$config")" \
      || { revkit_control_layer_refuse "cannot render the live plan"; exit 2; }
    reviewed_text="$(cat -- "$REVKIT_APPLY_PLAN")"
    [ "$live" = "$reviewed_text" ] \
      || { revkit_control_layer_refuse "live sources, destinations or environment differ from the reviewed plan"; exit 2; }
    revkit_control_layer_steps
  )
  rc=$?
  return "$rc"
}
