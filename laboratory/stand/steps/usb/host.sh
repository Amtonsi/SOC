#!/usr/bin/env bash
set -euo pipefail
umask 077
test ! -e /root/usb-qa
test ! -e /root/soc-kit-qa16
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
cd /home/qa/stage-usb016; sha256sum -c SUMS
cd /root
mv /home/qa/stage-usb016 soc-kit-qa16
chown -R root:root soc-kit-qa16
cd soc-kit-qa16
mkdir offline soc
tar -xf host.tar -C offline
tar -tzf soc.tar.gz|head -n 2 || :
tar -xzf soc.tar.gz --strip-components=1 -C soc
cd soc
sha256sum --quiet -c SHA256SUMS
bash bootstrap-host.sh --yes --offline "$PWD/../offline" |tail -4
cd ..
docker image load --input images.tar
docker image inspect --format '{{.Id}} {{.Size}}' soc-test/disk-qa:qa soc-test/usb-emulator:qa | cmp - info
cat info
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default; ip -6 route show default)"
install -d -m0700 /root/usb-qa
df -h /root
echo "QA Docker host ready"
