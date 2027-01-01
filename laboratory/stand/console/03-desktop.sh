#!/bin/bash
set -euo pipefail
export LANG=C
test "$(hostname)" = soc-console
test "$(getenforce)" = Enforcing
test -e /usr/share/wayland-sessions/gnome-kiosk-script-wayland.desktop
test -e /usr/lib64/firefox/browser/extensions/langpack-ru@firefox.mozilla.org.xpi
test -x /usr/bin/firefox
test -z "$(ip -4 r show default)"
test -z "$(ip -6 r show default)"
u=socdesk
h=/home/$u
profile="$h/.mozilla/firefox/soc"
pub=/opt/soc-console/soc-root.pem
echo "08915b8451ac3a736348b1aa5ffe3c44442f34991fbfe74d697f847c441cc9c9  $pub"|sha256sum -c -
openssl x509 -in "$pub" -noout -fingerprint -sha256
test "$(openssl x509 -in "$pub" -outform der|sha256sum|cut -d' ' -f1)" = da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e
curl -fsS --max-time 8 --cacert "$pub" https://10.77.40.49/ > /run/soc-console-login
grep -Fq 'id="auth"' /run/soc-console-login
echo 'TLS chain, hostname, login OK'
if ! id "$u" >/dev/null 2>&1;then useradd -m -c 'SOC' -s /bin/bash "$u"; fi
test "$(getent passwd "$u"|cut -d: -f6)" = "$h"
test "$(id -Gn "$u")" = "$u"
id "$u"
passwd -S "$u"|awk '{print $1,$2}'
install -d -o "$u" -g "$u" -m700 "$h/.local" "$h/.local/bin" "$h/.config" "$h/.mozilla" "$h/.mozilla/firefox" "$profile" "$h/Downloads"
runuser -u "$u" -- touch "$h/.config/gnome-initial-setup-done"
if test ! -e "$profile/cert9.db";then runuser -u "$u" -- certutil -N --empty-password -d "sql:$profile";fi
runuser -u "$u" -- certutil -A -d "sql:$profile" -n 'SOC Lab TLS' -t 'C,,' -i "$pub"
runuser -u "$u" -- certutil -L -d "sql:$profile" |grep 'SOC Lab TLS'
runuser -u "$u" -- certutil -L -n 'SOC Lab TLS' -d "sql:$profile" -r |sha256sum
cat > "$profile/user.js" <<'PREFS'
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("signon.rememberSignons", false);
user_pref("browser.formfill.enable", false);
user_pref("browser.startup.homepage", "https://10.77.40.49/");
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.startup.page", 1);
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.newtabpage.enabled", false);
user_pref("browser.privatebrowsing.autostart", true);
user_pref("browser.privatebrowsing.felt-privacy-v1", false);
user_pref("privacy.sanitize.sanitizeOnShutdown", true);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("app.normandy.enabled", false);
user_pref("intl.locale.requested", "ru");
user_pref("intl.accept_languages", "ru,en");
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("network.proxy.type", 0);
user_pref("browser.download.useDownloadDir", false);
PREFS
cat > "$h/.local/bin/gnome-kiosk-script" <<'APP'
#!/bin/sh
export MOZ_ENABLE_WAYLAND=1
export LANG=ru_RU.UTF-8
export LANGUAGE=ru_RU:ru
export XDG_CURRENT_DESKTOP=GNOME
gsettings set org.gnome.desktop.input-sources sources "[('xkb','us'),('xkb','ru')]"
gsettings set org.gnome.desktop.input-sources xkb-options "['grp:alt_shift_toggle']"
gsettings set org.gnome.desktop.interface gtk-theme 'Adwaita'
gsettings set org.gnome.desktop.interface color-scheme 'prefer-light'
while :; do
    /usr/bin/firefox --no-remote --profile "$HOME/.mozilla/firefox/soc" --private-window 'https://10.77.40.49/'
    sleep 3
done
APP
chown "$u:$u" "$h/.local/bin/gnome-kiosk-script" "$profile/user.js"
chmod 700 "$h/.local/bin/gnome-kiosk-script"
chmod 600 "$profile/user.js"
install -d -m 0700 /var/lib/AccountsService/users
cat > /var/lib/AccountsService/users/socdesk <<'ACCOUNT'
[User]
Language=ru_RU.UTF-8
Session=gnome-kiosk-script-wayland
XSession=gnome-kiosk-script-wayland
SystemAccount=false
ACCOUNT
chmod 600 /var/lib/AccountsService/users/socdesk
if test ! -e /opt/soc-console/gdm.original;then cp -a /etc/gdm/custom.conf /opt/soc-console/gdm.original;fi
python3 - <<'PY'
import pathlib,configparser
dst=pathlib.Path('/etc/gdm/custom.conf')
conf=configparser.RawConfigParser()
conf.optionxform=str
conf.read('/opt/soc-console/gdm.original')
if 'daemon' not in conf:conf.add_section('daemon')
conf['daemon'].update(AutomaticLoginEnable='True',AutomaticLogin='socdesk',DefaultSession='gnome-kiosk-script-wayland.desktop',WaylandEnable='true',InitialSetupEnable='false')
with dst.open('w') as f:conf.write(f,space_around_delimiters=False)
PY
restorecon -RF "$h" /etc/gdm /var/lib/AccountsService /opt/soc-console/soc-root.pem
systemctl enable gdm.service
systemctl set-default graphical.target
systemctl daemon-reload
if systemctl is-active --quiet accounts-daemon;then systemctl restart accounts-daemon;fi
systemctl start gdm.service
date -u
