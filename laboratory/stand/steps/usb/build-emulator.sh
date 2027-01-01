#!/usr/bin/env bash
set -euo pipefail
set -e
umask 077
install -d -m 700 /root/usb-qa
cd /root/usb-qa
cat > Dockerfile <<'DOCKER'
FROM python:3.12.16-slim-bookworm
RUN sed -i 's@http://deb.debian.org@https://deb.debian.org@g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::Retries=1 update && apt-get -o Acquire::Retries=1 install --no-install-recommends -y qemu-system-x86 qemu-utils dosfstools mtools socat && qemu-system-i386 --version
USER 11000
DOCKER
docker build --pull=false --provenance=false --progress=plain -t soc-test/usb-emulator:qa . >build.log 2>&1 || { grep -E 'warning|error|Failed|^#.* [WE]:' build.log |tail -8; exit 1; }
docker run --network none --rm soc-test/usb-emulator:qa qemu-system-i386 --version
