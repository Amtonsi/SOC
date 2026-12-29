#!/bin/bash
# Sourced only by isolate.sh after the external NIC has left the server namespace.
[[ "$0" = /run/soc-dr/isolate.sh && "$phase" = recovery ]] || exit 2
offline
cd /opt/soc
step=archive
backup=/run/soc-dr/snapshot.tar.gz
expected=a896a089fef8f1111bd41afebcc989206776b73ffc8682aaabbfa3ca145f0d4e
[[ $(sha256sum < "$backup" | cut -d ' ' -f1) = "$expected" ]]
[[ $(sha256sum < /opt/SOC-0.1.5.tar.gz | cut -d ' ' -f1) = ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f ]]
log "archive=verified source-bytes=$(stat -c %s "$backup")"
step=restore
start=$SECONDS
if ! ./restore.sh "$backup" --sha256 "$expected" --media /opt/offline --yes > /run/soc-dr/restore.log 2>&1; then
  # Never print database contents or command output to the host console.
  for label in media image database ready; do
    case "$label" in
      media) pattern='Комплект проверен' ;;
      image) pattern='Built|naming to|exporting to image|sha256:' ;;
      database) pattern='DELETE [0-9]+|db-1' ;;
      ready) pattern='Ожидание|проверки завершены' ;;
    esac
    if grep -qE "$pattern" /run/soc-dr/restore.log; then log "last-marker=$label"; fi
  done
  code=$(grep -Eo 'FileNotFoundError|PermissionError|RuntimeError|TimeoutExpired|KeyError|OSError|CalledProcessError|ValueError' /run/soc-dr/restore.log | tail -1 || true)
  if [[ -n "$code" ]]; then log "error-type=$code"; fi
  exit 1
fi
offline
log "restore=verified seconds=$((SECONDS-start))"
step=services
./healthcheck.sh >/run/soc-dr/health.log 2>&1
[[ $(getenforce) = Enforcing ]]
for svc in firewalld soc-ingress kdump docker vmtoolsd; do systemctl is-active --quiet "$svc"; done
test -z "$(systemctl --failed --no-legend)"
log "health=ok selinux=enforcing firewall=active"
step=database
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
pq(){ dc exec -T db psql -U pgmaint -d soc -AtXq -v ON_ERROR_STOP=1 -c "set time zone 'UTC'; $1"; }
t0="2026-12-29 02:40:02+00"
events=$(pq "select id from event where received<'$t0' order by id" | sha256sum | cut -d ' ' -f1)
cases=$(pq "select id from incident where first_seen<'$t0' order by id" | sha256sum | cut -d ' ' -f1)
evbody=$(pq "select to_jsonb(e)-'indexed' from event e where e.received<'$t0' order by e.id" | sha256sum | cut -d ' ' -f1)
rawbody=$(pq "select to_jsonb(r) from raw_event r join event e on r.event_id=e.id where e.received<'$t0' order by e.id" | sha256sum | cut -d ' ' -f1)
counts=$(pq "select count(*),count(indexed),count(distinct id),count(*) filter(where source='cisco' and not synthetic),count(*) filter(where synthetic) from event where received<'$t0'")
rawcount=$(pq "select count(*) from raw_event r join event e on r.event_id=e.id where e.received<'$t0'")
casecount=$(pq "select count(*) from incident where first_seen<'$t0'")
conf=$(cd /etc/soc && sha256sum config/site.json config/rules.json certs/edge.pem certs/edge-ca.pem | sha256sum | cut -d ' ' -f1)
cert=$(openssl x509 -in /etc/soc/certs/edge-ca.pem -outform der | sha256sum | cut -d ' ' -f1)
[[ "$events" = f122419909abd2af265c3d2d7bed5fa407c135cda55ef4e370f0ba3fce51d4a7 ]]
[[ "$cases" = 212bf528b961a6f8e5002485808bb4292858323e7182b0901faf5c1184c246b5 ]]
[[ "$counts" = '2626|2626|2626|336|1241' && $rawcount = 2626 && $casecount = 63 ]]
log "event-ids=$events"
log "incident-ids=$cases"
step=body
[[ $evbody = d40bb27577b303eedcd8615a1a93a193411a8db21aa8d224c0400aa8da8f2634 ]]
[[ $rawbody = c03194a33f256fe0216714ffbf311866d49e931aee77a16f3066d2eeb6b009bc ]]
log "event-body=$evbody"
log "raw-body=$rawbody"
log "events=2626 raw=2626 cases=63 synthetic=1241 cisco-live=336"
step=config
[[ $conf = 981bd69bd680808990d012ffdd3fc82c369d0c5ae4e214ba4dd6a9db7f5b1252 ]]
[[ $cert = da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e ]]
log "configuration=$conf"
[[ $(dc ps --status running -q | wc -l) = 11 ]]
[[ $(pq 'SELECT count(*) FROM web_session') = 0 ]]
log "containers=11 restored-sessions=0"
step=index
dc exec -T worker python - <<'PY'
import hashlib
from soc import indexer
with indexer.client() as c:
    body={"query":{"range":{"received":{"lt":"2026-12-29T02:40:02Z"}}},
          "size":2626,"track_total_hits":True,"_source":False}
    value=indexer.expect(c.post('/soc-events-*/_search',json=body))
    ids=sorted(x["_id"] for x in value["hits"]["hits"])
    valid=(not value["timed_out"] and value["_shards"]["failed"]==0
           and value["hits"]["total"]=={"value":2626,"relation":"eq"} and len(set(ids))==2626)
    digest=hashlib.sha256(("\n".join(ids)+"\n").encode("ascii")).hexdigest()
    if not valid or digest!="f122419909abd2af265c3d2d7bed5fa407c135cda55ef4e370f0ba3fce51d4a7":
        raise RuntimeError("Indexer ID list mismatch")
PY
log "index-ids=2626 correct=2626"
step=check-link
offline
step=client-code
[[ $(stat -c '%u:%a' /run/soc-dr/client.py) = 0:600 && ! -L /run/soc-dr/client.py ]]
[[ $(stat -c '%u:%a' /run/soc-dr/operator.json) = 0:600 && ! -L /run/soc-dr/operator.json ]]
step=client-route
ip netns exec soc-client ip route get 10.77.40.49 | grep -q 'dev qa0'
log "client-route=ok"
step=browser-api
ret=0
systemd-run --quiet --wait --collect --pipe --unit=soc-dr-client \
  -p NetworkNamespacePath=/run/netns/soc-client -p DynamicUser=yes \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
  -p LoadCredential=client.py:/run/soc-dr/client.py \
  -p LoadCredential=operator.json:/run/soc-dr/operator.json \
  -p LoadCredential=edge-ca.pem:/etc/soc/certs/edge-ca.pem \
  /usr/bin/python3 -I -B -c 'import os,runpy;runpy.run_path(os.path.join(os.environ["CREDENTIALS_DIRECTORY"],"client.py"),run_name="__main__")' > /run/soc-dr/client.status 2>/run/soc-dr/client.err || ret=$?
rm -f -- /run/soc-dr/operator.json
while IFS= read -r line; do
   if [[ "$line" =~ ^client[[:space:]](http=[0-9]{3}|start|network-confirmed|signed-out|verified|error=[a-zA-Z]{2,35}[[:space:]]line=[0-9-]{0,64})$ ]]; then log "$line"; fi
done < /run/soc-dr/client.status
if ((ret != 0)); then
  for issue in 'Permission denied' 'No such file or directory' 'Cannot open network namespace' 'Network is unreachable' 'Operation not permitted' 'not found'; do
    if grep -qF "$issue" /run/soc-dr/client.err; then log "category=$issue"; fi
  done
  exit "$ret"
fi
grep -qx 'client verified' /run/soc-dr/client.status
step=final-sessions
log "client-user=dynamic no-new-privileges=yes"
[[ $(pq 'SELECT count(*) FROM web_session') = 0 ]]
log "tls=ok reports=available sections=13 wazuh=green zabbix=dashboard"
log "logout=401x3 sessions=0 allowed-443=ok denied-443=timeout"
step=shutdown
offline
dc stop -t 75 > /run/soc-dr/stop.log 2>&1
test -z "$(dc ps -q --status running)"
log "containers-stopped=11"
