#!/bin/bash
set -eu
export DASHBOARD_PASSWORD="$(cat /run/keys/dashboard)"
export API_PASSWORD="$(cat /run/keys/manager)"
# In 4.14.12 the last line starts Node as a child of a shell that ignores SIGTERM.
# Keep the vendor initialization intact and let the service receive shutdown signals.
last="$(tail -n 1 /entrypoint.sh)"
[[ "$last" == "/usr/share/wazuh-dashboard/bin/opensearch-dashboards -c /usr/share/wazuh-dashboard/config/opensearch_dashboards.yml" ]] || exit 78
exec /bin/bash <(sed '$s/^/exec /' /entrypoint.sh)
