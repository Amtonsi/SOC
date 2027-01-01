"""Rebuild removable media from the locked local mirror on the pinned CentOS builder."""

import io
import json
import os
import re
import sys
import tarfile
import time

from guest import connect
from qahelpers16 import evidence, execute, now, priv, repo, report, sha

assert __debug__ and not os.getenv("SOC_IP")
assert (repo / "VERSION").read_text().strip() == "0.1.6"
archive = priv / "candidate016n/SOC-0.1.6.tar.gz"
release = "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
assert archive.resolve() == archive and sha(archive.read_bytes()) == release
source = priv / "audit-public/mirror-precheck-f"
assert source.resolve() == source and source.is_dir()
reference = repo / "distribution/offline.SHA256SUMS"
media = "53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7"
assert sha(reference.read_bytes()) == media
files = {n: d for d, n in [line.split("  ", 1) for line in reference.read_text("ascii").splitlines()]}
expected = {k: v for k, v in files.items() if not k.startswith("host/repodata/") and k != "images.tar.zst"}
assert len(expected) == 177 and len(files) == 182
pkg = repo / "distribution"
extras = ["docker-nevra.txt", "docker.fpr", "offline.SHA256SUMS", "vmtools.SHA256SUMS", "prepare.py"]


def pack():
    f = io.BytesIO()
    with tarfile.open(mode="w", fileobj=f) as t:

        def put(p, name):
            assert p.resolve() == p and p.is_file() and not p.is_symlink()
            assert (
                re.fullmatch(r"[a-zA-Z0-9_/@+.,=-]+", name) and ".." not in name and not name.startswith("/")
            )
            m = tarfile.TarInfo(name)
            m.size = p.stat().st_size
            m.mode = 0o600
            with p.open("rb") as z:
                t.addfile(m, z)

        put(archive, archive.name)
        for n, d in expected.items():
            assert sha((source / n).read_bytes()) == d
            put(source / n, "mirror/" + n)
        for name in extras:
            put(pkg / name, "elements/" + name)
    assert 315000000 < len(f.getbuffer()) < 355000000
    return f.getvalue()


preflight = """set -eu
test "$(uname -m)" = x86_64
test "$(getenforce)" = Enforcing
grep -q 'CentOS Stream release 10' /etc/centos-release
cat /etc/centos-release
python3 -V
test "$(df -Pk /var/tmp|tail -1|awk '{print $4}')" -gt 7250000
command -v zstd
command -v createrepo_c
docker version --format '{{.Server.Version}}'
docker image ls -q|wc -l
"""
rebuild = r"""
set -euo pipefail
umask 077
base=$(mktemp -d /var/tmp/soc-media-trial.XXXXXXXXXX)
test "$base" = "$(realpath "$base")"
test "$(stat -c '%u:%a' "$base")" = 0:700
clean(){
 if [[ "$base" =~ ^/var/tmp/soc-media-trial\.[a-zA-Z0-9]{10}$ && -d "$base" && ! -L "$base" ]] && [[ "$(realpath "$base")" == "$base" ]]; then
   rm -rf --one-file-system -- "$base"
 fi
}
trap clean EXIT
cd "$base"
cat > input.tar
echo 'PAYLOAD_SHA  input.tar'|sha256sum -c --quiet -
tar xf input.tar --no-same-owner
echo 'RELEASE_SHA  SOC-0.1.6.tar.gz' |sha256sum -c --quiet -
tar xzf SOC-0.1.6.tar.gz --no-same-owner
cd SOC-0.1.6
sha256sum -c --quiet SHA256SUMS
mkdir -p distribution
for file in "$base"/elements/*;do
 target=distribution/$(basename "$file")
 if test -e "$target"; then cmp "$file" "$target";else cp "$file" "$target";fi
done
python3 -B distribution/prepare.py --plan
python3 -B distribution/prepare.py --mirror "$base/mirror" --stage "$base/stage" --export "$base/output"
python3 -B -m ops.bundle verify "$base/output"
cd "$base/output"
sha256sum -c --quiet SHA256SUMS
python3 -B - <<'PY'
import hashlib, json
from pathlib import Path
def manifest(p):
    return {k:h for h,k in [x.split('  ',1)for x in p.read_text('ascii').splitlines()]}
m=Path('SHA256SUMS')
new=manifest(m)
old=manifest(Path('../elements/offline.SHA256SUMS'))
for k,h in old.items():
    if k.startswith("host/repodata/") or k=="images.tar.zst":continue
    assert new[k]==h
assert len(new)==182 and 'images.tar.zst' in new and len([k for k in new if k.startswith("host/repodata/")])==4
print("RESULT "+json.dumps(dict(release="RELEASE_SHA",digest=hashlib.sha256(m.read_bytes()).hexdigest(),verified=len(new),exact=177,metadata=4,images=1,bytes=sum(Path(k).stat().st_size for k in new))))
PY
cd /
clean
test ! -e "$base"
trap - EXIT
echo 'Disposable data removed'
"""
mode = sys.argv[1]
assert mode in ("pack", "probe", "build")
if mode == "pack":
    print("Checked local inputs", len(pack()), len(expected))
    sys.exit()
with connect() as c:
    assert c.get_transport().getpeername()[0] == "10.77.40.43"
    out = execute(c, preflight, root=True, debug=True)
    print(out.decode().strip())
    if mode == "probe":
        sys.exit()
    start = now()
    def sample():
        readings = []
        for _ in range(3):
            before = time.time()
            guest = float(execute(c, "date -u +%s.%N").strip())
            after = time.time()
            readings.append((after - before, guest - (before + after) / 2))
        duration, skew = min(readings)
        assert duration < 0.8
        return round(skew, 5)

    def inventory():
        command = "docker ps --no-trunc --format '{{.ID}} {{.Names}} {{.Image}}'|sort"
        return execute(c, command, root=True)
    fleet = inventory()
    if fleet.strip():
        assert len(fleet.splitlines()) == 11
        assert sha(fleet) == os.environ["SOC_QA_BUILDER_FINGERPRINT"]
        boot_id = execute(c, "cat /proc/sys/kernel/random/boot_id")
        assert sha(boot_id) == os.environ["SOC_QA_BUILDER_BOOT"]
    check = now()
    before = sample()
    changed = abs(before) > 0.2
    if changed:
        assert -86400 < before < 60
        # Restore guest wall time from the verified VMware host after resume.
        # The virtual RTC already follows the host. Never adjust it or chrony.
        if fleet.strip():
            assert before < 0 and inventory() == fleet
        assert abs(int(execute(c, "cat /sys/class/rtc/rtc0/since_epoch")) - time.time()) < 3
        execute(c, "date -u -s @%.5f >/dev/null" % (time.time()+0.01), root=True, debug=True)
    after = sample()
    assert abs(after) < 0.5
    record = dict(version="0.1.6", role="media preparation", release=release, start=check, at=now(),
                  changed=changed, before_s=before, after_s=after)
    print("Clock offset in seconds",before,after,"adjusted",changed)
    data = pack()
    payload = sha(data)
    raw = execute(
        c,
        rebuild.replace("RELEASE_SHA", release).replace("PAYLOAD_SHA", payload),
        data,
        root=True,
        timeout=900,
        debug=True,
    )
    lines = raw.decode("utf8").splitlines()
    assert lines[-1] == "Disposable data removed" and sum("Комплект проверен 182" in s for s in lines) >= 3
    facts = json.loads(next(line[7:] for line in lines if line.startswith("RESULT ")))
    assert facts["release"] == release and facts["exact"] == 177
    rows = [k for k in lines if k.startswith("VERIFIED ")]
    assert len(rows) >= 2 and len(rows) == 2 * len(set(rows))
    assert inventory() == fleet
    record.update(unchanged_containers=len(fleet.splitlines()))
    report(evidence / "43-clock-build-n.json", record)
    report(
        evidence / "43-local-export-n.json",
        dict(
            at=now(),
            start=start,
            template=sha((pkg / "prepare.py").read_bytes()),
            payload=payload,
            original=media,
            host=out.decode().splitlines(),
            images_verified=len(set(rows)),
            result=facts,
            cleanup=True,
        ),
    )
    print(facts)
