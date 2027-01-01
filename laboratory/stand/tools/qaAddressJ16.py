"""Use the dedicated preview VM with isolated Docker test DB. Do not mount live data."""
from qahelpers16 import *
sys.path.insert(0,str(repo))
from tools.release import discover
import tarfile
tag=sys.argv[1]
assert re.fullmatch('identity-[a-z0-9-]+',tag)
module=sys.argv[2:] or ['tests.test_packages.Packages']
assert all(re.fullmatch('[A-Za-z0-9._]+',s)for s in module)
data=io.BytesIO()
with tarfile.open(fileobj=data,mode='w:gz')as t:
    for fname,b in discover().items():
        assert '..' not in fname and not fname.startswith('/')
        entry=tarfile.TarInfo(fname)
        entry.size=len(b)
        entry.mode=0o755 if fname.endswith('.sh')else 0o644
        t.addfile(entry,io.BytesIO(b))
data.seek(0)
body=data.read()
dst='/var/tmp/'+tag+'-'+sha(body)[:12]
with qa('52')as c:
    limit(c,'soc52')
    subprocess="""set -euo pipefail
test ! -e TARGET
mkdir -m 750 TARGET
cd TARGET
tar -xzf -
export SOC_TEST_IMAGE=soc/platform:0.1.6-d26d501d282a8ae5 SOC_TEST_MEDIA=/opt/offline
docker image inspect "$SOC_TEST_IMAGE" >/dev/null
bash tests/check.sh MOD 2>&1
""".replace("TARGET",dst).replace("MOD"," ".join(module))
    output=execute(c,subprocess,body,root=True,timeout=370,allow=(1,))
    log=evidence/('j-'+tag+'.log')
    with log.open('xb')as s:s.write(output)
    summary=[s for s in output.decode('utf8','replace').splitlines() if re.match('^((FAIL|ERROR):|Ran |OK|[A-Za-z.]+(?:Error|Exception):|FAILED )',s)]
    print('\n'.join(s[:152]for s in summary[-14:]))
    sys.exit(0 if 'OK' in summary else 1)
