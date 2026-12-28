#!/usr/bin/env bash
# Dedicated QA only. Exercise import, rejected pair and return to the original managed CA.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ "$EUID" == 0 && "$#" == 1 && "$1" == --isolated-lab ]] || exit 64
dir=$(mktemp -d /root/soc-tls.XXXXXXXX)
ip=$(python3 - "$dir" <<'PY'
import sys
from ops.common import CFG,HOME,CERT,obj,dump,save,Path
c=obj(CFG/'site.json')
a={v['id'] for v in obj(CFG/'assets.json')}
if HOME!=Path('/etc/soc') or c['tls_import'] or c['admin_ip']!=c['fqdn'] or not {'qa-fw','qa-11','qa-in','qa-out'}<=a:
    raise SystemExit('Dedicated QA layout with internal CA required')
p=Path(sys.argv[1])
save(p/'base.json',dump(c))
imp=dict(cert=str(p/'leaf.pem'),ca=str(p/'test.pem'),key=str(p/'leaf.key'))
save(p/'good.json',dump(dict(c,tls_import=imp)))
save(p/'bad.json',dump(dict(c,tls_import=dict(imp,key=str(p/'other.key')))))
print(c['fqdn'])
PY
)
date -u '+%FT%TZ'
openssl req -newkey rsa:2048 -x509 -sha256 -nodes -days 3 -subj /CN=SOC-Test-CA \
  -addext basicConstraints=critical,CA:TRUE -out "$dir/test.pem" -keyout "$dir/test.key" 2>/dev/null
openssl req -newkey rsa:2048 -sha256 -nodes -subj "/CN=$ip" -out "$dir/leaf.csr" -keyout "$dir/leaf.key" 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/other.key" 2>/dev/null
printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$ip" >"$dir/test.ext"
openssl x509 -req -in "$dir/leaf.csr" -CA "$dir/test.pem" -CAkey "$dir/test.key" \
  -extfile "$dir/test.ext" -days 2 -sha256 -out "$dir/leaf.pem" 2>/dev/null
ids(){ docker compose -f compose.yaml --env-file /etc/soc/compose.env ps --format '{{.Service}} {{.ID}}' | sort; }
files(){ sha256sum /etc/soc/certs/*.pem /etc/soc/certs/*.key; }
check(){
    python3 - "$dir" "$1" <<'PY'
import sys
from ops.common import CFG,HOME,CERT,obj,dump,save,Path
import socket,ssl
p=Path(sys.argv[1])
name=sys.argv[2]
cfg=obj(p/'base.json')
ip=cfg['fqdn']
active=CERT/'edge-ca.pem'
def get(ca):
    ctx=ssl.create_default_context(cafile=ca)
    with socket.create_connection((ip,cfg['ports']['https']),timeout=5) as c,ctx.wrap_socket(c,server_hostname=ip) as s:
        return s.getpeercert(binary_form=True)
assert get(active)==ssl.PEM_cert_to_DER_cert((CERT/'edge.pem').read_text())
try:get(CERT/'ca.pem' if name=='external' else p/'test.pem')
except ssl.SSLCertVerificationError:pass
else:raise AssertionError('Unexpected trust')
print(name,'trusted chain verified, unrelated chain refused')
PY
}
files >"$dir/before"
ids >"$dir/ids"
if ./configure.sh --yes --config "$dir/bad.json" >"$dir/bad.log" 2>&1; then exit 2;fi
grep 'ключ, назначение' "$dir/bad.log"
ids | cmp - "$dir/ids"
files | cmp - "$dir/before"
echo 'Mismatched TLS key refused without disk or container changes'
apply(){
    ./configure.sh --yes --config "$dir/$1.json" >"$dir/$1.log" 2>&1 || { tail -10 "$dir/$1.log";exit 1; }
    grep 'Компоненты для' "$dir/$1.log"
}
apply good
check external
ids >"$dir/after"
python3 - "$dir" <<'PY'
import sys
from ops.common import CFG,HOME,CERT,obj,dump,save,Path
d=Path(sys.argv[1])
def ids(path):return dict(x.split() for x in (d/path).read_text().splitlines())
a,b=ids('ids'),ids('after')
assert len(a)==len(b)==11 and {k for k,v in a.items() if v!=b[k]}=={'worker','receiver','edge'}
PY
apply base
check internal
files >"$dir/new"
python3 - "$dir" <<'PY'
import sys
from ops.common import CFG,HOME,CERT,obj,dump,save,Path
p=Path(sys.argv[1])
def sums(file):return {Path(k).name:v for v,k in [x.split() for x in (p/file).read_text().splitlines()]}
a,b=sums('before'),sums('new')
assert a['ca.pem']==b['ca.pem'] and a['ca.key']==b['ca.key']
for n in ('manager','dashboard','admin','indexer','edge'):
    for suffix in ('.pem','.key'):assert a[n+suffix]!=b[n+suffix]
print('Five leaf key pairs renewed, internal CA preserved')
PY
rm -- "$dir/test.key" "$dir/other.key" "$dir/leaf.key" "$dir/before" "$dir/new"
date -u '+%FT%TZ'
