#!/bin/bash
# Disposable SOC 0.1.5 test VM only. The original address never touches the VMware network.
set -Eeuo pipefail
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH LANG=C.UTF-8
[[ $EUID = 0 && $# = 1 && ( "$1" = --isolation-test || "$1" = --verify-copy ) ]]
[[ $(hostname) = soc51 && $(cat /sys/class/net/ens160/address) = 00:50:56:30:42:61 ]]
[[ $(ip -o -4 addr show dev ens160 | awk '{print $4}') = 10.77.40.51/24 ]]
[[ -z "$(ip -4 route show default; ip -6 route show default)" ]]
[[ $(cat /opt/soc/VERSION) = 0.1.5 && $(getenforce) = Enforcing && -c /dev/ttyS0 ]]
[[ ! -e /etc/soc && ! -e /var/lib/soc && ! -e /var/lib/soc-lab-volatile ]]
[[ $(findmnt -n -o FSTYPE -T /run) = tmpfs && -z "$(docker ps -qa)" ]]
[[ $(stat -c '%u:%a' /run/soc-dr) = 0:700 && ! -L /run/soc-dr ]]
[[ -z "$(ip netns list)" ]]
systemctl is-active --quiet firewalld
cd /run/soc-dr
phase=isolation
if [[ "$1" = --verify-copy ]]; then
  phase=recovery
  [[ $(stat -c '%u:%a' snapshot.tar.gz) = 0:600 && ! -L snapshot.tar.gz ]]
  [[ $(stat -c '%u:%a' operator.json) = 0:600 && ! -L operator.json ]]
  [[ $(stat -c '%u:%a' verify.sh) = 0:700 && ! -L verify.sh ]]
else
  [[ ! -e snapshot.tar.gz && ! -e operator.json ]]
fi
boot=$(cat /proc/sys/kernel/random/boot_id)
log() { printf '\nSOCQA %s %s %s %s\n' "$boot" "$phase" "$(date -u +%FT%TZ)" "$*" > /dev/ttyS0; }
step=guard
finish() {
  local rc=$?
  trap - EXIT
  set +e
  if ((rc == 0)); then log "PASS stage=$step"; else log "FAIL stage=$step rc=$rc"; fi
  sync
  systemctl --no-block poweroff
}
trap finish EXIT
exec > /run/soc-dr/progress 2>&1
log "START no-active-deployment"
# Give the original SSH client time to receive the unit's acceptance.
sleep 3
echo "$boot" > /var/lib/soc-lab-volatile
sync /var/lib/soc-lab-volatile
step=disconnect
ip netns add soc-cable
nmcli device set ens160 managed no
ip link set dev ens160 down
ip addr flush dev ens160
ip link set dev ens160 netns soc-cable
step=offline
offline() {
  [[ ! -e /sys/class/net/ens160 && -z "$(ip -4 route show default; ip -6 route show default)" ]]
  for nic in /sys/class/net/*; do [[ ! -e "$nic/device" ]]; done
  ip netns exec soc-cable ip -j link show dev ens160 |
    python3 -I -B -c 'import json,sys; x,=json.load(sys.stdin); sys.exit(int("UP" in x["flags"] or x["address"] != "00:50:56:30:42:61"))'
  [[ -z "$(ip netns exec soc-cable ip -o addr show dev ens160 scope global)" ]]
}
offline
log "uplink=down external-devices=0 default-routes=0"
step=private-link
ip netns add soc-client
ip link add dr0 type veth peer name qa0
ip link set qa0 netns soc-client
nmcli device set dr0 managed no
ip netns exec soc-client ip link set lo up
ip netns exec soc-client ip addr add 10.77.40.1/24 dev qa0
ip netns exec soc-client ip addr add 10.77.40.2/24 dev qa0
ip netns exec soc-client ip link set qa0 up
offline
ip addr add 10.77.40.49/24 dev dr0
ip link set dr0 up
[[ $(ip -o -4 address show dev dr0 | awk '{print $4}') = 10.77.40.49/24 ]]
ip netns exec soc-client ip route get 10.77.40.49 | grep -q 'dev qa0'
offline
log "private-veth=ready peers=2"
if [[ "$phase" = recovery ]]; then
  step=restore-script
  source /run/soc-dr/verify.sh
fi
step=final-isolation
offline
log "end-uplink=down external-devices=0"
