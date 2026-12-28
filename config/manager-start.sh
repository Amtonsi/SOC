#!/bin/bash
set -eu
# Read secrets after container creation to keep them out of docker inspect.
export INDEXER_PASSWORD="$(cat /run/keys/indexer)"
# The vendor create_user.py randomizes the other built-in account. Run it only
# before the API has provisioned and verified both managed accounts.
if [[ -f /var/ossec/api/configuration/.soc-managed ]]; then
  [[ -s /var/ossec/api/configuration/security/rbac.db ]] || exit 78
  unset API_USERNAME API_PASSWORD
else
  export API_PASSWORD="$(cat /run/keys/manager)"
fi
# Wazuh restores Filebeat defaults during 0-wazuh-init, after the entrypoint.
cat >/etc/cont-init.d/0-z-soc <<'INIT'
#!/bin/bash
set -eu
sed -i '/^[[:space:]]*archives:/,+1s/enabled: false/enabled: true/' /etc/filebeat/filebeat.yml
if ! grep -q '/soc-legacy.js' /etc/filebeat/filebeat.yml; then
  sed -i '/^    \(alerts\|archives\):$/ {n;a\      input:\n        encoding: iso8859-1\n        processors:\n          - script:\n              lang: javascript\n              file: /soc-legacy.js
  }' /etc/filebeat/filebeat.yml
fi
chown root:wazuh /var/ossec/etc/authd.pass
chmod 640 /var/ossec/etc/authd.pass
# The upstream init copies the current files into a persistent directory.
# Retire only previously tracked SOC inputs absent from the host, preserving the contents.
cd /var/ossec
for part in rules decoders; do
    src="/wazuh-config-mount/etc/$part"
    active="etc/$part"
    map="etc/.soc-$part"
    [[ -d "$src" && -d "$active" ]] || exit 78
    if [[ -f "$map" ]]; then
        while read -r file; do
            [[ "$file" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*\.xml$ ]] || exit 78
            if [[ ! -e "$src/$file" && -f "$active/$file" ]]; then
                install -d -m 0700 "etc/.soc-retired/$part"
                dest=$(mktemp "etc/.soc-retired/$part/$file.XXXXXXXX")
                mv -- "$active/$file" "$dest"
            fi
        done < "$map"
    fi
    find "$src" -maxdepth 1 -type f -name '*.xml' -printf '%f\n' | sort > "$map.new"
    mv -- "$map.new" "$map"
done
INIT
chmod 750 /etc/cont-init.d/0-z-soc
exec /init
