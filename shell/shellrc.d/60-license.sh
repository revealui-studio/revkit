# shellcheck shell=bash
# RevealUI Studio founder license key (sourced from revvault per the secrets hardline rule)
#
# Path: revealui/dev/founder-license-key
# Format: RVUI-<tier>-<32 hex chars>
# Consumer: revdev daemon - see ~/revealfleet/revdev/packages/daemon/src/license.ts
#
# Failure mode: warn on stderr and leave REVEALUI_LICENSE_KEY unset.
# Never abort shell init if revvault is missing or the lookup is empty.
# Unsetting a key inherited from the environment is intended: a stale key must not outlive its source.
# The key is never printed. xtrace is disabled around the lookup so a
# traced shell cannot leak the value.

_rv_xtrace=0
case "$-" in
  *x*) _rv_xtrace=1; set +x ;;
esac

if command -v revvault >/dev/null 2>&1; then
  _key="$(revvault get revealui/dev/founder-license-key 2>/dev/null || true)"
  if [ -n "$_key" ]; then
    export REVEALUI_LICENSE_KEY="$_key"
  else
    unset REVEALUI_LICENSE_KEY
    echo "warning: license key unset (revvault returned empty)" >&2
  fi
  unset _key
else
  unset REVEALUI_LICENSE_KEY
  echo "warning: license key unset (revvault not in PATH)" >&2
fi

if [ "$_rv_xtrace" -eq 1 ]; then
  set -x
fi
unset _rv_xtrace
