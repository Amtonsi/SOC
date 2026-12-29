# Run only from check.sh. Test interfaces are confined to the temporary internal network.
docker exec "$dbid" createdb -U qa -O qa zabbix
mkdir -m 750 "$box/status"
chown 11000:11000 "$box/status"
python3 - "$box" <<'PY'
import sys,secrets
from pathlib import Path
for key in ("zadmin","zreader"):
    p=Path(sys.argv[1])/'keys'/key
    p.write_text("Auf!6"+secrets.token_hex(20))
    p.chmod(0o444)
PY
zopts=(--pull=never --rm -d --network "$name" --security-opt no-new-privileges)
zdb=(-e DB_SERVER_HOST=test-pg -e POSTGRES_USER=qa -e POSTGRES_DB=zabbix -e POSTGRES_PASSWORD_FILE=/pg.secret
  -v "$box/keys/pg:/pg.secret:ro,z" -e TZ=UTC)
zserver_id=$(docker run "${zopts[@]}" "${zdb[@]}" --network-alias zabbix --name "$name-zserver" --memory 352m \
    -e ZBX_CACHESIZE=16M -e ZBX_STARTPOLLERS=2 -e ZBX_STARTDISCOVERERS=0 -e ZBX_CACHEUPDATEFREQUENCY=5 \
    -e ZBX_STARTTRAPPERS=2 zabbix/zabbix-server-pgsql:alpine-7.0.33)
zagent_id=$(docker run "${zopts[@]}" --network-alias agent --name "$name-zagent" --memory 120m --group-add 11000 \
    -e ZBX_HOSTNAME="SOC sensor" -e ZBX_SERVER_HOST=zabbix -e ZBX_ACTIVE_ALLOW=false -e ZBX_PASSIVE_ALLOW=true \
    -v "$box/status:/monitor:ro,z" zabbix/zabbix-agent2:alpine-7.0.33)
zweb_id=$(docker run "${zopts[@]}" "${zdb[@]}" --network-alias zabbix-web --name "$name-zweb" --memory 192m \
    -e ZBX_SERVER_HOST=zabbix -e PHP_FPM_PM=ondemand zabbix/zabbix-web-nginx-pgsql:alpine-7.0.33)
binds+=(-v "$box/status:/status:z")
for i in {1..60}; do
    if [[ "$(docker inspect --format '{{.State.Running}}' "$zserver_id" 2>/dev/null || true)" != true ]]; then
        docker exec "$dbid" cat /sys/fs/cgroup/memory.events
        echo "Zabbix QA process exited" >&2
        exit 1
    fi
    if docker exec "$dbid" psql -U qa -d zabbix -XAtqc 'SELECT count(*) FROM users' 2>/dev/null | grep -Eq '^[2-9][0-9]*$'; then
        if docker exec "$zweb_id" sh -c 'test -s /etc/zabbix/web/zabbix.conf.php || test -s /usr/share/zabbix/conf/zabbix.conf.php'; then
            break
        fi
    fi
    sleep 2
done
docker exec "$dbid" psql -U qa -d zabbix -XAtqc "SELECT 'Zabbix QA initialized, schema '||mandatory FROM dbversion"
