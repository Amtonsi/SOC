from qahelpers16 import *
target="10.77.40.52"
stage="/run/qa-rpm-016"
at=now()
receipt=here/"enrollment/rpm-transfer.json"
sys.path.insert(0,str(repo))
from fieldkit.safebox import dpapi
stage_file=priv/'soc52'/'staging.dpapi'
stamp=here/"enrollment/rpm-sealed.json"
def verified_body():
    assert stage_file.is_file() and stage_file.resolve()==stage_file
    expected=plain(stamp.read_bytes())
    body=dpapi(stage_file.read_bytes(),protect=False)
    assert sha(body)==expected["sha256"] and len(body)==expected["size"]
    return body
if sys.argv[1]=="seal":
    assert not receipt.exists() and not stage_file.exists() and not stamp.exists()
    with browser()as box:
        limit(box,"soc-browserqa")
        data=browsekit(box)
    info=inspect_kit(data)
    paths=list((here/"ui").glob("device_browser-*/rpm-issue.json"))
    assert len(paths)==1
    expected=plain(paths[0].read_bytes())
    assert all(expected[k]==info[k]for k in ("agent","asset","sha256","files","size"))
    sealed=dpapi(data,protect=True)
    with stage_file.open('xb')as dst:dst.write(sealed)
    assert dpapi(stage_file.read_bytes(),protect=False)==data
    with browser()as box:
        limit(box,"soc-browserqa")
        assert sha(browsekit(box))==expected["sha256"]
        with box.open_sftp()as s:
            path='/home/qa/soc016-private'
            assert s.listdir(path)==["SOC-RPM-QA.zip"]
            s.remove(path+"/SOC-RPM-QA.zip")
            s.rmdir(path)
            assert "soc016-private" not in s.listdir("/home/qa")
    report(stamp,dict(start=at,at=now(),**info,dpapi=True,browser_copy_removed=True))
    print("Verified sealed transfer and removed browser copy",info["asset"])
elif sys.argv[1]=="transfer":
    assert not receipt.exists()
    data=verified_body()
    info=inspect_kit(data)
    paths=list((here/"ui").glob("device_browser-*/rpm-issue.json"))
    assert len(paths)==1
    m=plain(paths[0].read_bytes())
    assert all(m[k]==info[k]for k in ("agent","asset","sha256","files","size"))
    with qa("53")as q:
        limit(q,"soc53")
        script="""test -z "$(ip route show default)"
test "$(cat /sys/class/net/ens160/address)" = 00:50:56:30:42:63
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
test "$(wc -l < /proc/swaps)" = 1
test ! -e /var/ossec
! rpm -q wazuh-agent >/dev/null
test ! -e /run/qa-rpm-016
umask 077
mkdir -m700 /run/qa-rpm-016
cd /run/qa-rpm-016
cat > identity.zip
test "$(stat -c '%u:%a' identity.zip)" = 0:600
echo 'DIGEST  identity.zip'|sha256sum -c -
python3 -I -B -m zipfile -e identity.zip .
sha256sum --quiet -c SHA256SUMS
test "$(stat -c '%u:%a' client.keys)" = 0:600
test "$(cut -d' ' -f1 client.keys)" = 'PEER'
echo verified
""".replace("DIGEST",m["sha256"]).replace("PEER",m["agent"])
        result=execute(q,script,body=data,root=True)
        assert result.strip().endswith(b"verified")
        report(receipt,dict(start=at,at=now(),**info,tmpfs=True,mode="0600",verified=True))
        print("Delivered via SSH",m["asset"],m["size"],"verified")
elif sys.argv[1]=="retire":
    expected=plain(receipt.read_bytes())
    with qa('53')as q:
        limit(q,'soc53')
        cmd="""set -eu
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
d=/run/qa-rpm-016
test "$(readlink -f "$d")" = "$d"
cd "$d"
test "$(stat -c '%u:%a' "$d")" = 0:700
echo 'DIGEST  identity.zip'|sha256sum -c -
cmp --silent client.keys /var/ossec/etc/client.keys
systemctl is-active --quiet wazuh-agent
test "$(cut -d ' ' -f1 /var/ossec/etc/client.keys)" = 'PEER'
python3 -I -B - <<'PY'
import zipfile,pathlib
p=pathlib.Path.cwd()
assert str(p)=="/run/qa-rpm-016"
with zipfile.ZipFile("identity.zip")as z:names=set(z.namelist())
names.add("identity.zip")
assert set(f.name for f in p.iterdir())==names
assert all((p/n).is_file() and not (p/n).is_symlink() for n in names)
for n in names:(p/n).unlink()
PY
cd /run
rmdir "$d"
echo retired
""".replace("DIGEST",expected["sha256"]).replace("PEER",expected["agent"])
        assert execute(q,cmd,root=True).strip().endswith(b"retired")
    assert sha(verified_body())==expected['sha256']
    stage_file.unlink()
    assert not stage_file.exists()
    report(here/"enrollment/rpm-retired.json",dict(start=at,at=now(),asset=expected["asset"],temporary_copies_removed=3))
    print("Staged copies retired")
else:raise SystemExit("Expected transfer or retire")
