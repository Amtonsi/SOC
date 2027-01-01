#!/usr/bin/env bash
set -euo pipefail
#!/bin/bash
# Prepare a dedicated CentOS Stream 10 server. Never stop security controls or overwrite an existing Docker configuration.
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
[[ "$EUID" = 0 && "$(uname -m)" = x86_64 && -f /etc/centos-release ]]
grep -q 'CentOS Stream release 10' /etc/centos-release
[[ "$(getenforce)" = Enforcing ]] || { echo 'Требуется SELinux Enforcing.' >&2; exit 2; }
yes=0
cache=0
media=''
while (($#));do
    case "$1" in
        --yes) yes=1;;
        --local-cache) cache=1;;
        --offline) shift; media=$(realpath -e -- "$1");;
        --help|-h) echo 'bootstrap-host.sh [--offline /path/to/offline] [--local-cache] [--yes]'; exit 0;;
        *) echo 'Неизвестный параметр' >&2;exit 1;;
    esac
    shift
done
packages=(docker-ce-29.10.2-1.el10.x86_64 docker-ce-cli-29.10.2-1.el10.x86_64 containerd.io-2.4.3-1.el10.x86_64
          docker-buildx-plugin-0.39.1-1.el10.x86_64 docker-compose-plugin-5.8.1-1.el10.x86_64 container-selinux
          firewalld nftables iptables-nft openssl iproute policycoreutils python3-pyyaml tar gzip zstd)
if ! modinfo xt_addrtype >/dev/null 2>&1 || ! modinfo br_netfilter >/dev/null 2>&1;then
    packages+=("kernel-modules-extra-$(uname -r)")
fi
echo "CentOS Stream 10 · Docker Engine 29.10.2 · Compose 5.8.1"
echo "Установка пакетов, включение firewalld и запуск Docker с SELinux на выделенном сервере."
echo "Режим $(if [[ -n "$media" ]];then echo автономный;else echo сетевой;fi)"
if [[ $cache = 1 ]]; then
    [[ "$media" = /opt/offline ]] || { echo 'Для автономного кэша нужен --offline /opt/offline.' >&2; exit 2; }
    echo "Таймер dnf-makecache будет читать проверенный каталог /opt/offline/host на изолированном узле."
    /usr/bin/python3 -I -B fieldkit/offline_cache.py server verify
fi
if [[ $yes = 0 ]]; then
    read -r -p 'Подтвердите действие словом УСТАНОВИТЬ > ' answer
    [[ "$answer" = УСТАНОВИТЬ ]] || exit 1
fi
if systemctl is-active --quiet docker.service; then
    docker info --format '{{json .SecurityOptions}}' | grep -Fq 'name=selinux' || {
        echo 'Действующий Docker не интегрирован с SELinux. Выберите выделенную машину либо согласуйте окно работ.' >&2
        exit 1
    }
fi
opts=(-y --setopt=install_weak_deps=False --setopt=gpgcheck=1)
digest=e6c650e0700b1bf4868b693b30761b926844befc8a0acb7ac0dd9b1faf1b7423
if [[ -n "$media" ]];then
    /usr/bin/python3 -Es -B -m ops.bundle verify "$media" host
    rpmkey="$media/host/docker.asc"
    distrokey=/etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial-SHA256
    rpm -V centos-gpg-keys
    rpmkeys --import "$distrokey"
    opts+=(--refresh --disablerepo='*' "--repofrompath=soc-offline,file://$media/host" --enablerepo=soc-offline --setopt=soc-offline.gpgcheck=1)
else
    rpmkey=/etc/pki/rpm-gpg/RPM-GPG-KEY-docker-ce-soc
    curl --proto '=https' --fail --silent --show-error https://download.docker.com/linux/centos/gpg -o "$rpmkey.new"
    echo "$digest  $rpmkey.new" | sha256sum -c -
    install -m 0644 "$rpmkey.new" "$rpmkey"
    unlink "$rpmkey.new"
    opts+=('--repofrompath=soc-docker,https://download.docker.com/linux/centos/10/x86_64/stable' --setopt=soc-docker.gpgcheck=1)
fi
echo "$digest  $rpmkey" | sha256sum -c -
rpmkeys --import "$rpmkey"
needs_reload=0
if systemctl is-active --quiet firewalld && ! command -v iptables >/dev/null; then needs_reload=1;fi
dnf "${opts[@]}" install "${packages[@]}"
systemctl enable --now firewalld
firewall-cmd --state
if [[ $needs_reload = 1 ]];then firewall-cmd --reload;fi
iptables --version
modprobe xt_addrtype
modprobe br_netfilter
if [[ ! -f /etc/docker/daemon.json ]];then
    install -d -m 0755 /etc/docker
    printf '%s\n' '{"selinux-enabled":true,"log-driver":"local"}' >/etc/docker/daemon.json
else
    /usr/bin/python3 -Es -B - <<'PY'
import json
with open('/etc/docker/daemon.json') as f:
    if json.load(f).get('selinux-enabled') is not True:
        raise SystemExit('Проверьте selinux-enabled в существующем daemon.json. Файл сохранён без изменений.')
PY
fi
dockerd --validate --config-file=/etc/docker/daemon.json
if systemctl is-failed --quiet docker.service;then systemctl reset-failed docker.service;fi
systemctl enable --now docker
docker info --format '{{json .SecurityOptions}}' | grep -F 'name=selinux'
docker compose version
if [[ $cache = 1 ]]; then
    /usr/bin/python3 -I -B fieldkit/offline_cache.py server apply
fi
[[ "$(getenforce)" = Enforcing ]]
echo 'Хост подготовлен. Порты SOC откроются только при установке с заданными сетями доступа.'
