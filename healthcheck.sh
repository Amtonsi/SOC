#!/bin/bash
# SOC healthcheck. Resolve the checkout before running the local deployment package.
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
exec /usr/bin/python3 -Es -B -m ops.cli healthcheck "$@"
