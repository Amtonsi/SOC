# Isolated test manager with private throwaway credentials. No published ports, no live settings or data.
docker image inspect wazuh/wazuh-manager:4.14.12 >/dev/null
test "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -gt 1750000
mkdir -m 755 "$box/forward" "$box/agent-media"
python3 - "$box" <<'PY'
import sys,secrets
from pathlib import Path
for key in ("manager","wadmin","agentreader","registrar","indexer","enrollment"):
    p=Path(sys.argv[1])/'keys'/key
    p.write_text("Qaz!9"+secrets.token_hex(20))
    p.chmod(0o444)
PY
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=wazuh.manager -days 1 \
  -addext 'subjectAltName=DNS:wazuh.manager' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$box/manager.key" -out "$box/manager.pem" 2>/dev/null
chmod 444 "$box/manager.pem"
chmod 400 "$box/manager.key"
if [[ -n "${SOC_TEST_MEDIA:-}" ]]; then
  for base in wazuh-agent-4.13.1-1.msi wazuh-agent-4.14.12-1.msi wazuh-agent-4.14.12-1.x86_64.rpm GPG-KEY-WAZUH; do
    install -m 0444 "$SOC_TEST_MEDIA/agents/$base" "$box/agent-media/$base"
  done
  binds+=(-e SOC_TEST_AGENT_MEDIA=1)
fi
binds+=(-v "$box/manager.pem:/ca.pem:ro,z" -v "$box/agent-media:/agent-media:ro,z")
manager_id=$(docker run --pull=never --rm -d --name "$name-manager" --hostname wazuh.manager \
  --network "$name" --network-alias wazuh.manager --memory 1200m --ulimit nofile=655360:655360 \
  -e INDEXER_URL=https://wazuh.indexer:9200 -e INDEXER_USERNAME=admin \
  -e FILEBEAT_SSL_VERIFICATION_MODE=full -e SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem \
  -e SSL_CERTIFICATE=/etc/ssl/filebeat.pem -e SSL_KEY=/etc/ssl/filebeat.key -e API_USERNAME=wazuh-wui \
  -v "$box/manager.pem:/etc/ssl/root-ca.pem:ro,z" \
  -v "$box/manager.pem:/etc/ssl/filebeat.pem:ro,z" \
  -v "$box/manager.key:/etc/ssl/filebeat.key:ro,z" \
  -v "$PWD/config/manager-start.sh:/manager-start.sh:ro,z" \
  -v "$PWD/config/legacy-xp.js:/soc-legacy.js:ro,z" \
  -v "$box/forward:/soc-syslog:ro,z" \
  -v "$PWD/config/ossec.conf:/wazuh-config-mount/etc/ossec.conf:ro,z" \
  -v "$box/keys/enrollment:/wazuh-config-mount/etc/authd.pass:ro,z" \
  -v "$box/manager.pem:/wazuh-config-mount/etc/sslmanager.cert:ro,z" \
  -v "$box/manager.key:/wazuh-config-mount/etc/sslmanager.key:ro,z" \
  -v "$box/manager.pem:/wazuh-config-mount/api/configuration/ssl/server.crt:ro,z" \
  -v "$box/manager.key:/wazuh-config-mount/api/configuration/ssl/server.key:ro,z" \
  -v "$PWD/rules:/wazuh-config-mount/etc/rules:ro,z" \
  -v "$PWD/decoders:/wazuh-config-mount/etc/decoders:ro,z" \
  -v "$box/keys/indexer:/run/keys/indexer:ro,z" -v "$box/keys/manager:/run/keys/manager:ro,z" \
  --entrypoint /bin/bash wazuh/wazuh-manager:4.14.12 /manager-start.sh)
