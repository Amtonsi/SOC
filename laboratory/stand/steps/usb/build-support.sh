#!/usr/bin/env bash
set -euo pipefail
set -eu
cd /root/usb-qa
cat > support.docker <<'DOCKER'
FROM soc-test/usb-emulator:qa
USER 0
RUN apt-get -o Acquire::Retries=1 install -y --no-install-recommends ntfs-3g python3-hivex fdisk && /usr/bin/python3 -c "import hivex"
USER 11000
DOCKER
docker build --pull=false --provenance=false --progress=plain -t soc-test/disk-qa:qa -f support.docker . >diskbuild.log 2>&1 || { tail -9 diskbuild.log |cut -c1-120;exit 1; }
tail -3 diskbuild.log
