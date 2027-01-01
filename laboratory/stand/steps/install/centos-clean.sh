#!/usr/bin/env bash
set -euo pipefail
test ! -e /etc/soc
test ! -e /var/lib/soc
test "$(getenforce)" = Enforcing; test "$(cat /sys/class/net/ens160/address)" = '00:50:56:30:42:62'
test -z "$(ip -4 route show default; ip -6 route show default)"
cd /opt/soc
test "$(cat VERSION)" = 0.1.6
umask 077
./bootstrap-host.sh --offline /opt/offline --local-cache --yes >/run/soc-bootstrap.log 2>&1 || { tail -18 /run/soc-bootstrap.log;exit 1; }
tail -9 /run/soc-bootstrap.log
cd /opt/vmtools; sha256sum --quiet -c SHA256SUMS
for item in *.rpm; do rpmkeys --checksig "$item" >/dev/null; done
dnf -y --disablerepo='*' --setopt=install_weak_deps=False --setopt=localpkg_gpgcheck=1 --setopt=gpgcheck=1 install ./*.rpm >/run/qa-tools.log 2>&1 || { tail -8 /run/qa-tools.log;exit 1; }
systemctl enable --now vmtoolsd
vmware-toolbox-cmd timesync status || :
rpm -q docker-ce docker-compose-plugin open-vm-tools
sudo -n docker info --format '{{json .SecurityOptions}}'
systemctl is-active docker firewalld kdump vmtoolsd
test ! -e /etc/soc; test ! -e /var/lib/soc; test -z "$(docker ps -aq)"
getenforce; df -h / | tail -1; date -u; systemctl --failed --no-legend
