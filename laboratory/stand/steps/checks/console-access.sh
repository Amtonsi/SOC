#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = soc-console
date -u
test "$(getenforce)" = Enforcing
ip -br a show dev ens160
test -z "$(ip -4 route show default;ip -6 route show default)"
ca=/opt/soc-console/soc-root.pem
print=$(openssl x509 -in "$ca" -outform der|sha256sum |cut -d' ' -f1)
echo "CA $print"
test "$print" = da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e
for path in / /api/me /wazuh/api/status /zabbix/index_http.php; do
    response=$(curl --cacert "$ca" --silent --show-error --connect-timeout 3 --max-time 9 --output /dev/null --write-out "%{http_code}/%{ssl_verify_result}" https://10.77.40.49$path)
    echo "$path $response"
    if [ "$path" = / ];then test "$response" = 200/0;else test "$response" = 401/0;fi
done
