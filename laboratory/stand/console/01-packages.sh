#!/bin/bash
set -euo pipefail
export LANG=C
test "$(hostname)" = soc-console
test -z "$(ip r show default)"
test -z "$(ip -6 r show default)"
test "$(getenforce)" = Enforcing
cat /etc/centos-release
date -u
ip -br -4 a
df -h /
cd /home/qa
echo 'a3fec0d65e3bf05984442f44a09411ef0979f1c9caf01cb738bb7e0b583fcac0  console.tar' | sha256sum -c -
echo '08915b8451ac3a736348b1aa5ffe3c44442f34991fbfe74d697f847c441cc9c9  soc-root.pem' | sha256sum -c -
install -d -o root -g root -m 0755 /opt/soc-console /opt/soc-console/os
install -m 0644 soc-root.pem /opt/soc-console/soc-root.pem
cd /opt/soc-console/os
tar -xf /home/qa/console.tar --no-same-owner --no-same-permissions
echo '0699b5c348736c99c664f8b4971b21d249e3d36fae59a1632bbc8f1d42bab3f5  SHA256SUMS'|sha256sum -c -
sha256sum -c --quiet SHA256SUMS
key=/etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial-SHA256
echo "5af55449d6c9bc594e2e2fb7222374cb25a8ad2d8ea6ce3de894a3201944daa2  $key"|sha256sum -c -
if ! rpm -q gpg-pubkey-8483c65d-5ccc5b19 >/dev/null;then rpm --import "$key";fi
rpm -q gpg-pubkey-8483c65d-5ccc5b19
rpmkeys --checksig --verbose *.rpm >/root/soc-console-verified
python3 - <<'PY'
from pathlib import Path
import re
d=Path('/root/soc-console-verified').read_text()
names=re.split(r'(?m)^([A-Za-z0-9_.+~-]+\.rpm):\n',d)
assert len(names)==1+2*467 and len(list(Path('.').glob('*.rpm')))==467,len(names)
for i in range(1,len(names),2):
 assert 'Header V4 RSA/SHA256 Signature, key ID 8483c65d: OK' in names[i+1] and 'Payload SHA256 digest: OK' in names[i+1],names[i]
print('CentOS signatures and payloads verified',467)
PY
umask 022
dnf -y --disablerepo='*' --repofrompath=soc-console,file:///opt/soc-console/os --enablerepo=soc-console --setopt=soc-console.gpgcheck=1 --setopt=install_weak_deps=False --setopt=localpkg_gpgcheck=1 install firefox gdm gnome-kiosk-script-session nss-tools mesa-dri-drivers open-vm-tools-desktop glibc-langpack-ru dejavu-sans-fonts liberation-sans-fonts firewalld > /root/soc-console-setup.log 2>&1 || { tail -14 /root/soc-console-setup.log;exit 1; }
grep -E '^Install +|^Upgrade +|Complete!' /root/soc-console-setup.log |tail -5
rpm -q firefox gdm gnome-kiosk-script-session open-vm-tools-desktop firewalld
systemctl enable --now firewalld vmtoolsd
systemctl is-active firewalld vmtoolsd
getenforce
vmware-toolbox-cmd timesync status
df -h /
date -u
