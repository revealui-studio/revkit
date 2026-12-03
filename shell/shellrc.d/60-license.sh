# shellcheck shell=bash
# RevealUI Studio founder license key (sourced from revvault per the secrets hardline rule)
#
# Path: revealui/dev/founder-license-key
# Format: RVUI-<tier>-<32 hex chars>
# Consumer: revdev daemon - see ~/revealfleet/revdev/packages/daemon/src/license.ts
#
# Failure mode: warn on stderr and leave REVEALUI_LICENSE_KEY unset.
# Never abort shell init if revvault is missing or the lookup is empty.

if command -v revvault >/dev/null 2>&1; then
  _key="$(revvault get revealui/dev/founder-license-key 2>/dev/null || true)"
  if [ -n "$_key" ]; then
    export REVEALUI_LICENSE_KEY="$_key"
  else
    echo "warning: license key unset (revvault returned empty)" >&2
  fi
  unset _key
else
  echo "warning: license key unset (revvault not in PATH)" >&2
fi
