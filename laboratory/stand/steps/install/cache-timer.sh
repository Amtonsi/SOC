#!/usr/bin/env bash
set -euo pipefail
set -euo pipefail
test "$(hostname)" = soc-console
for i in $(seq 1 55); do
 t=$(systemctl show dnf-makecache -p ExecMainExitTimestamp --value)
 if test -n "$t" && test "$(date -d "$t" +%s)" -ge "$(date -d "2026-12-29T07:54:00Z" +%s)"; then break; fi
 sleep 4
done
test -n "$t" && test "$(date -d "$t" +%s)" -ge "$(date -d "2026-12-29T07:54:00Z" +%s)"
test "$(systemctl show dnf-makecache -p Result --value)" = success
echo "$t"
date -u -Ins
test -z "$(ip -4 route show default; ip -6 route show default)"; test "$(getenforce)" = Enforcing
systemctl is-active --quiet firewalld; systemctl is-active --quiet dnf-makecache.timer
systemctl list-timers dnf-makecache.timer --no-legend
systemctl show -p Result -p ExecMainStatus dnf-makecache
systemctl --failed --no-legend
test -z "$(systemctl --failed --no-legend)"
kdumpctl status
echo 'Errors, current boot (counts only)'
journalctl -b -p err --no-pager -q -o cat | wc -l
journalctl -b -u dnf-makecache.service -n6 --no-pager
