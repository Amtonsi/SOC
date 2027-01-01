#!/usr/bin/env bash
set -euo pipefail
cd /root/usb-qa;date -u -Iseconds
for name in soc-qa-xp soc-qa-gateway;do
  test "$(docker inspect --format '{{.State.Running}}' "$name")" = true
  docker inspect --format '{{.HostConfig.NetworkMode}} {{.State.Status}} {{.Config.Image}}' "$name"
done
test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' soc-qa-xp)" = none
pid=$(docker inspect --format '{{.State.Pid}}' soc-qa-gateway)
nsenter -t "$pid" -n ss -nt state established |grep '10.77.40.52:1514'
test -z "$(ip route show default;ip -6 route show default)"
test "$(getenforce)" = Enforcing
echo "Verified active gateway"
