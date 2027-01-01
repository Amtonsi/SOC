"""Read back the verified advisor on its isolated QA clone and run from release media."""
from pathlib import Path
from datetime import datetime,timezone
import soc59guest as guest
import hashlib, re, sys, json, os, shlex, subprocess

attempt=sys.argv[1]
assert re.fullmatch('[1-6]',attempt)
run="n"+attempt
root=guest.lab/'private'/'soc59'
kit=Path('D:/SOC/advisor-0.1.0')
out=kit/'media'
code=kit/'source/laboratory/advisor'
version="a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
stamp=root/('advisor-delivery-'+run+'.json')
assert stamp.resolve()==stamp and not stamp.exists()
meta=json.loads((code/'image.lock.json').read_bytes())
assert meta["tag"]=='soc/advisor:0.1.0' and meta["imageId"]=="sha256:7448dd1d178f6307007f52b45997142b2740355f9a36f16bb4f188bbf4139fa6"
assert meta["image"]["sha256"]=="f5b95599d48be47e2fab76820de43be42d80c3b895744250274fc906016d7713"
model=json.loads((code/'models.lock.json').read_bytes())['model']
def fingerprint(p):
    assert p.is_file()and p.resolve()==p and not p.is_symlink()
    with p.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
assert model["name"]=="Qwen3.5-0.8B-Q8_0.gguf"and fingerprint(out/model["name"])==model["sha256"]
image=meta["image"]["name"]
assert image=="SOC-Advisor-0.1.0-linux-amd64.tar.gz" and fingerprint(out/image)==meta['image']['sha256']
assert re.fullmatch("sha256:[a-f0-9]{64}",meta['imageId'])
py=Path(os.environ["SystemRoot"])/"py.exe"
verify=subprocess.check_output([str(py),"-3.14","-E","-s","-B",str(code/"ready.py"),str(out),"--audit"],timeout=240)
assert verify.decode().strip().splitlines()[-1]==meta["imageId"]
assert fingerprint(kit/'SHA256SUMS')=="559fdc1d97d32e8ed7ee7b2d4e6c27ff76eb8f0a772cbac2ca637745028800f9"
checks=dict()
for l in (kit/'SHA256SUMS').read_text('utf8').splitlines():
    h,n=l.split("  ",1)
    assert re.fullmatch("[0-9a-f]{64}",h) and n not in checks and (kit/n).resolve().is_relative_to(kit)
    checks[n]=h
assert len(checks)==112
assert all(fingerprint(kit/n)==h for n,h in checks.items())
names=['ready.py','image.lock.json','cpu.lock.json','image_audit.py','models.lock.json','pins.py','compose.yaml','smoke.py','compatibility.py']
names+=['examples/'+n for n in ('card.csv','events.csv','incidents.csv','site.json','ios.cfg','asa.cfg','generic.cfg')]
files={n:code/n for n in names}
for n,f in files.items():
    if n=='compatibility.py':
        assert fingerprint(f)=='208979c601f969824a7011b1670328e2e3f89ce57422860e7045ff83fde59515'
        continue
    assert fingerprint(f)==fingerprint(Path.cwd()/'laboratory/advisor'/n)
files[image]=out/image
files[model['name']]=out/model['name']
for n,f in files.items():
    assert fingerprint(f)==checks[f.relative_to(kit).as_posix()]
current=Path.cwd()/'laboratory/advisor/compatibility.py'
assert fingerprint(current)=='f9c3ea2f1ccb68f8ee73fbf2be1450e65c53f767b0e8e9509fa0f7ee0a74f701'
assert files['compatibility.py'].read_bytes().replace(b'8051b321e46a036b',b'767e436822380bf4')==current.read_bytes()
files['compatibility.py']=current
pub=Path('D:/SOC/GitHub/v0.1.6')
for name in (image,model['name']):
    assert fingerprint(pub/name)==fingerprint(files[name])
    files[name]=pub/name
assert len(files)==18
digest="".join(fingerprint(files[n])+"  "+n+"\n" for n in sorted(files))
origin="/home/qa/soc-delivery-"+run
tmp="/var/tmp/soc-delivery-"+run
pre=f"""set -euo pipefail
test "$(hostname)" = soc59
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default;ip -6 route show default)"
test "$(cat /opt/soc/VERSION)" = 0.1.6
cd /opt/soc
sha256sum -c --quiet SHA256SUMS
echo '{version}  /opt/soc-016-{version[:12]}/SOC-0.1.6.tar.gz'|sha256sum -c -
test "$(docker ps -q | wc -l)" -eq 11
test "$(docker inspect --format '{{{{.Config.Image}}}}' soc-worker-1)" = "soc/platform:0.1.6-767e436822380bf4"
test -z "$(docker ps -aq --filter ancestor=soc/advisor:0.1.0)"
test -z "$(docker image ls -q --filter reference=soc/advisor:0.1.0)"
test ! -e /run/soc-advisor
test ! -e {origin}
test ! -e {tmp}
test "$(df --output=avail -B1 /var/tmp|tail -1)" -gt 6000000000
"""
start=datetime.now(timezone.utc).isoformat()
with guest.connect() as c:
    if guest.run(c,pre):raise SystemExit('QA guard')
    with c.open_sftp()as s:
        assert s.normalize('.')=='/home/qa'
        s.mkdir(origin,mode=0o700)
        s.mkdir(origin+'/examples',mode=0o700)
        for n,p in files.items():
            f=s.put(str(p),origin+'/'+n)
            assert f.st_size==p.stat().st_size
    print('Copied',len(files),'verified release files')
    command=f"""set -euo pipefail
umask 077
image={shlex.quote(image)}
tag=soc/advisor:0.1.0
expected={meta['imageId']}
model={model['name']}
source={origin}
run={tmp}
test "$(realpath "$source")" = "$source"
test -z "$(find "$source" ! -type f ! -type d -print -quit)"
test "$(find "$source" -type f | wc -l)" -eq {len(files)}
install -d -m 0700 "$run" "$run/media" "$run/code"
cp -R -P "$source/"* "$run/code/"
cd "$run/code"
test -z "$(find . ! -type f ! -type d -print -quit)"
test "$(find . -type f | wc -l)" -eq {len(files)}
sha256sum -c --quiet - <<'SUMS'
{digest}SUMS
mv "$image" "$run/media/$image"
mv "$model" "$run/media/$model"
python3 -B compatibility.py
python3 -B ready.py "$run/media" --prepare "$run/runtime"
cd "$run/runtime"
docker compose -f compose.yaml config --quiet
previous="$(docker ps -q|sort)"
test "$(printf '%s\\n' "$previous"|wc -l)" -eq 11
test -z "$(docker ps -aq --filter ancestor="$tag")"
if docker image inspect "$tag" >/dev/null 2>&1;then exit 1;fi
docker image load --input "$run/media/$image"
test "$(docker image inspect --format '{{{{.Id}}}}' "$tag")" = "$expected"
echo "Tag absent before load. Image verified $expected"
test ! -e /run/soc-advisor
install -d -m 2750 -o 11010 -g qa /run/soc-advisor
docker compose -f compose.yaml up -d --no-build --pull never assistant
for i in $(seq 1 50);do
    if test -S /run/soc-advisor/advisor.sock;then break;fi
    sleep 1
done
test "$(stat -c '%a %u %G' /run/soc-advisor/advisor.sock)" = '660 11010 qa'
python3 -B "$run/code/smoke.py" --docker
docker compose -f compose.yaml down --timeout 12
test "$(docker ps -q|sort)" = "$previous"
test -z "$(docker ps -aq --filter ancestor="$tag")"
test "$(realpath /run/soc-advisor)" = "/run/soc-advisor"
test ! -L /run/soc-advisor/advisor.sock
test -S /run/soc-advisor/advisor.sock
test "$(stat -c '%a %u %G' /run/soc-advisor/advisor.sock)" = '660 11010 qa'
test "$(docker image inspect --format '{{{{.Id}}}}' "$tag")" = "$expected"
docker compose -f compose.yaml up -d --no-build --pull never assistant
for i in $(seq 1 50);do
    if curl --silent --fail --max-time 2 --unix-socket /run/soc-advisor/advisor.sock -H 'Host: 127.0.0.1:8846' http://localhost/catalog >/dev/null;then break;fi
    sleep 1
done
test "$(stat -c '%a %u %G' /run/soc-advisor/advisor.sock)" = '660 11010 qa'
python3 -B "$run/code/smoke.py" --docker
docker compose -f compose.yaml down --timeout 12
test "$(docker ps -q|sort)" = "$previous"
test -z "$(docker ps -aq --filter ancestor="$tag")"
test "$(realpath /run/soc-advisor)" = "/run/soc-advisor"
echo 'PASS compose recreation using existing socket directory'
if test -S /run/soc-advisor/advisor.sock; then
    test "$(stat -c %u /run/soc-advisor/advisor.sock)" = 11010
    unlink /run/soc-advisor/advisor.sock
fi
rmdir /run/soc-advisor
test "$(getenforce)" = Enforcing
cd /
for d in "$source" "$run"; do
  test "$(realpath "$d")" = "$d"
  test -z "$(find "$d" ! -type f ! -type d -print -quit)"
  if [[ "$d" = "/home/qa/soc-delivery-{run}" || "$d" = "/var/tmp/soc-delivery-{run}" ]] && [[ -d "$d" && ! -L "$d" ]]; then
    rm -rf -- "$d"
  fi
  test ! -e "$d"
done
echo 'PASS verified SOC/assistant examples, kit load and Compose recreation. All 11 SOC IDs preserved.'
"""
    if guest.run(c,command):raise SystemExit('QA deployment')
result=dict(start=start,end=datetime.now(timezone.utc).isoformat(),status='PASS',version='0.1.6',release=version,
    assistant='0.1.0',kit=fingerprint(kit/'SHA256SUMS'),tag=meta['tag'],imageId=meta['imageId'],
    image_sha256=meta['image']['sha256'],model_sha256=model['sha256'],running_unchanged=11,absent_before_load=True,recreate=True,
    hashes={n:fingerprint(p)for n,p in files.items()})
with stamp.open('x',encoding='utf-8')as f:json.dump(result,f,indent=2)
print('Proof SHA256',fingerprint(stamp))
