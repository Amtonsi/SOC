#!/bin/bash
set -euo pipefail
export LANG=C
test "$(hostname)" = soc-console
cat /etc/centos-release
date -u
cat /proc/sys/kernel/random/boot_id
ip -4 -br a
test -z "$(ip -4 r show default)"
test -z "$(ip -6 r show default)"
test "$(getenforce)" = Enforcing
getenforce
systemctl is-active vmtoolsd gdm firewalld sshd
vmware-toolbox-cmd timesync status
test "$(systemctl get-default)" = graphical.target
test -z "$(systemctl --failed --no-legend)"
test "$(firewall-cmd --get-zone-of-interface=ens160)" = public
test "$(sshd -T |awk '$1=="passwordauthentication"{print $2}')" = no
for permanent in '' --permanent;do
    if firewall-cmd --zone=public $permanent --query-service=ssh >/dev/null;then exit 2;fi
    if firewall-cmd --zone=public $permanent --query-service=cockpit >/dev/null;then exit 2;fi
    firewall-cmd --zone=public $permanent --query-rich-rule='rule family="ipv4" source address="10.77.40.1/32" service name="ssh" accept'
done
firewall-cmd --zone=public --list-rich-rules
ss -lnt
test -z "$(ss -H -lnt 'sport != :22')"
rpm -q firefox gdm gnome-kiosk-script-session open-vm-tools-desktop firewalld
loginctl list-sessions --no-legend |grep socdesk
test "$(id -Gn socdesk)" = socdesk
test "$(pgrep -c -u socdesk -x firefox)" = 1
pgrep -a -u socdesk -x firefox |grep -F 'https://10.77.40.49/'
test "$(pgrep -c -u socdesk -x gnome-kiosk)" = 1
pub=/opt/soc-console/soc-root.pem
profile=/home/socdesk/.mozilla/firefox/soc
runuser -u socdesk -- certutil -L -d "sql:$profile" |grep 'SOC Lab TLS'
test "$(runuser -u socdesk -- certutil -L -n 'SOC Lab TLS' -d "sql:$profile" -r|sha256sum|cut -d' ' -f1)" = da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e
test ! -e "$profile/cert_override.txt"
runuser -u socdesk -- python3 - <<'PY'
import sqlite3,pathlib
p=pathlib.Path.home()/'.mozilla/firefox/soc'
with sqlite3.connect((p/'logins.db').as_uri()+'?mode=ro',uri=True) as db:
 for name in ['loginsL','loginsM']:
    n=db.execute('select count(*) from '+name).fetchone()[0]
    assert n==0
    print(name,'count',n)
assert not (p/'logins.json').exists()
prefs=(p/'prefs.js').read_text()
for key,value in (('signon.rememberSignons','false'),('browser.privatebrowsing.autostart','true'),('browser.formfill.enable','false')):
 assert 'user_pref("'+key+'", '+value+');' in prefs,key
print('No browser credentials saved, private session confirmed')
PY
curl --cacert "$pub" --max-time 8 -fsS https://10.77.40.49/ > /run/soc-console-check-login
grep -Fq 'id="auth"' /run/soc-console-check-login
test "$(curl --cacert "$pub" --max-time 8 -sSo /dev/null -w '%{response_code}' https://10.77.40.49/api/me)" = 401
echo "Portal TLS OK. Anonymous /api/me 401."
df -h /
free -m
date -u
