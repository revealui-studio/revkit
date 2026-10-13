# shellcheck shell=bash
# rfx — revealfleet Codex entry point. Runtime bootstrap owns the implementation.
rfx() {
  if [ ! -x /usr/local/bin/rfx.sh ]; then
    echo "rfx: accepted runtime launcher absent; reviewed RevKit runtime bootstrap required" >&2
    return 1
  fi
  /usr/local/bin/rfx.sh "$@"
}
