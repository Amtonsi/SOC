#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc; umask 077
test ! -e /etc/soc/installed.json
test -f /root/lab.json
date -u; start=$SECONDS
./install.sh --config /root/lab.json --assets /root/assets-test.json --secrets-file /root/lab.keys --media /opt/offline --yes >/run/soc-install.log 2>&1 || {
grep -E 'failed|check|Failure|Ошибка|error|: [0-9]{3}|Error|провер|невозмож|ValueError|отказ|не найден|завершился|недоступ' /run/soc-install.log |grep -viE 'password|token|credential|key|secret|данные|auth|bearer|passwd|pragma'|cut -c1-142|tail -12 || :
echo 'Install failed'; exit 1; }
echo "Install elapsed $((SECONDS-start)) seconds"
date -u
grep -E 'verified|rejected|SOC [0-9]|initialized|active|valid|доступ|зарегистр|установ|готов|провер' /run/soc-install.log|grep -viE 'password|token|key|secret|данные|auth|bearer|passwd|pragma'|cut -c1-152|tail -11 || :
docker ps --format '{{.Names}} {{.Status}}'|sort; getenforce; systemctl is-active docker firewalld
sha256sum /etc/soc/certs/edge-ca.pem; df -h /|tail -1
test "$(docker ps -q |wc -l)" = 11
