#!/bin/bash
# One interactive entry point for both the network and air-gapped kits.
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
exec /usr/bin/python3 -Es -B -m ops.quickstart "$@"
