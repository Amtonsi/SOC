#!/usr/bin/env bash
set -euo pipefail
free -m;docker ps --filter name=soc-check --format '{{.Names}} {{.Status}}'
for k in $(docker ps --filter name=soc-check --filter ancestor=postgres:16.16-alpine --format '{{.ID}}');do docker exec "$k" psql -XAt -U qa -d zabbix -c "SELECT count(*) FROM users; SELECT host,flags,status FROM hosts WHERE host LIKE 'SOC%';SELECT i.key_,i.flags,r.state,left(r.error,110) FROM items i JOIN item_rtdata r ON i.itemid=r.itemid WHERE i.key_ LIKE '%soc-stream%'";done
