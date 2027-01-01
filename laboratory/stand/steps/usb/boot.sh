#!/usr/bin/env bash
set -euo pipefail
set -eu
umask 077
cd /root/usb-qa
emu=soc-test/usb-emulator:qa
install -d -m 700 -o 11000 -g 11000 io
test -s xp/system.vmdk
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only -v "$PWD/xp:/xp:ro,z" -v "$PWD/io:/io:z" "$emu" bash -c '
set -eu
if [[ ! -f /io/p3.qcow2 ]]; then qemu-img create -f qcow2 -F raw -b /io/newvm.raw /io/p3.qcow2 ;fi
if [[ ! -f /io/removable.img ]]; then
 mkfs.fat -C -n SOCQA -i 4a281c01 /io/removable.img 65536
 echo "SOC USB lifecycle test, synthetic file." |mcopy -i /io/removable.img - ::STATUS.TXT
fi
qemu-img info /io/p3.qcow2|head -8
'
if ! docker inspect soc-qa-gateway >/dev/null 2>&1; then
  docker run --name soc-qa-gateway -d --network bridge --cap-drop ALL --security-opt no-new-privileges --read-only \
      -v "$PWD/io:/io:z" "$emu" socat UNIX-LISTEN:/io/collector.sock,fork,mode=0600 TCP:10.77.40.52:1514
fi
if docker inspect soc-qa-xp >/dev/null 2>&1;then
  echo "Existing emulator. Stop and check."
  exit 1
fi
NOW=$(date -u -d '+3 hour' +%Y-%m-%dT%H:%M:%S)
docker run -d --name soc-qa-xp --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
 -v "$PWD/xp:/xp:ro,z" -v "$PWD/io:/io:z" --tmpfs /tmp:size=48m --memory 1344m --cpus 2 "$emu" \
 qemu-system-i386 -nodefaults -display none -machine pc,usb=off -accel tcg,thread=multi -smp 2 -cpu qemu32 -m 768 -device VGA \
 -drive file=/io/p3.qcow2,format=qcow2,if=ide,index=0 -boot order=c -rtc "base=$NOW,clock=host" \
 -netdev 'user,id=lab,net=10.77.40.0/24,dhcpstart=10.77.40.142,restrict=on,guestfwd=tcp:10.77.40.52:1514-cmd:socat STDIO UNIX-CONNECT:/io/collector.sock' \
 -device pcnet,netdev=lab,mac=00:50:56:30:24:43 -device piix3-usb-uhci,id=usb -drive file=/io/removable.img,id=labusb,if=none,readonly=on,format=raw -device usb-storage,id=SOCQA481p,bus=usb.0,drive=labusb,serial=SOCQA481,removable=on -qmp unix:/io/qmp,server=on,wait=off
docker ps -a --filter name=soc-qa- --format '{{.Names}} {{.Status}}'
docker logs --tail=4 soc-qa-xp
