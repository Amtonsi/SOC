#!/usr/bin/env bash
set -euo pipefail
set -eu
cd /opt/offline
cat /etc/centos-release
getenforce
ip -br a
ip r
test -z "$(ip r show default)"
echo "53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7  SHA256SUMS" |sha256sum -c -
echo "ef0c5aaa5e43cb5ef55893b0af035a784d5bf411323a6b70dcd20580ae76860f  SOC-0.1.5.tar.gz" |sha256sum -c -
grep -E '  (host|agents)/' SHA256SUMS|sha256sum --quiet -c -
install -d -m750 /opt/soc-015
tar --no-same-owner -xzf SOC-0.1.5.tar.gz --strip-components=1 -C /opt/soc-015
cd /opt/soc-015
sha256sum --quiet -c SHA256SUMS
python3 -m tools.release --verify /opt/offline/SOC-0.1.5.tar.gz
rpm -V centos-gpg-keys
rpmkeys --import /etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial-SHA256
dnf -y --disablerepo='*' --repofrompath=soc-offline,file:///opt/offline/host --enablerepo=soc-offline --setopt=soc-offline.gpgcheck=1 --setopt=install_weak_deps=False install firewalld nftables iptables-nft |tail -9
systemctl enable --now firewalld
firewall-cmd --state
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.77.40.30/32" port port="514" protocol="udp" accept'
firewall-cmd --reload
firewall-cmd --list-rich-rules
command -v tcpdump || echo 'Built-in link counters for the single test source'
test ! -e /var/ossec
test "$(getenforce)" = Enforcing
set -eu
test "$(hostname -s)" = soc-relay
date -u
sysctl net.core.rmem_max net.core.rmem_default
v="$(sysctl -n net.core.rmem_max)"
if [ "$v" -lt 4194304 ];then
 test ! -e /etc/sysctl.d/91-soc-udp.conf
 printf "net.core.rmem_max = 4194304\n" >/etc/sysctl.d/91-soc-udp.conf
 chmod 644 /etc/sysctl.d/91-soc-udp.conf
 restorecon /etc/sysctl.d/91-soc-udp.conf
 sysctl -p /etc/sysctl.d/91-soc-udp.conf
fi
sysctl net.core.rmem_max net.core.rmem_default
