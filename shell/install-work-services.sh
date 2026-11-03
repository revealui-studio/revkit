#!/usr/bin/env bash
# Data-only delegation. Installation belongs to reviewed bootstrap custody.
set -euo pipefail
if [ "$#" -ne 6 ] || [ "$1" != '--plan' ]; then
  echo 'Usage: install-work-services.sh --plan REVIEWED_BROKER_SOURCE ENGINE_SHA256 HELPER_SHA256 POLICY_SHA256 INSTALLED_HELPER_SHA256' >&2
  echo 'Emits reviewable data only. Apply and inverse require the maintained digest-reviewed bootstrap owner.' >&2
  exit 64
fi
shift
revealfleet_broker_source=$1
shift
exec /usr/bin/python3 -I "$revealfleet_broker_source" prepare-plan registered-lifecycle-code \
  "$(cd "$(dirname "$0")" && pwd)/bin/work-services.py" "$@"
