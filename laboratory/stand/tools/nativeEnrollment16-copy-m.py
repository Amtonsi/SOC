"""Controlled enrollment on the fresh DHCP VM via two SSH connections with independent pinned keys."""
from qahelpers16 import *
from soc60guest import address
from soc52portal import client,login
import tarfile
path=here/"enrollment/native-report.json"
assert not path.exists() and not os.getenv("SOC_IP")
assert (repo/'VERSION').read_text().strip()=='0.1.6'
at=now()
with client() as c:
    login(c)
    try:
        r=c.get('/api/onboarding/configuration')
        r.raise_for_status()
        assert all(x['asset']['name']!='SOC-NATIVE-QA' for x in r.json()['dynamic'])
    finally:
        c.post("/api/logout").raise_for_status()
with qa("60") as station,qa("52") as server:
    limit(station,"soc60")
    limit(server,"soc52")
    assert address()==station.get_transport().getpeername()[0]
    execute(station,"""test ! -e /var/ossec
test ! -e /run/soc-native16
test "$(cat /sys/class/net/ens160/address)" = 00:50:56:30:42:6a
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
test "$(wc -l < /proc/swaps)" = 1
test "$(ip -4 -o addr show dev ens160|awk '{print $4}')" = '%s/24'
! rpm -q wazuh-agent >/dev/null"""%address(),root=True)
    blob=execute(server,"""test "$(cat /opt/soc/VERSION)" = 0.1.6
echo '945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32  /opt/SOC-0.1.6.tar.gz'|sha256sum --quiet -c -
test "$(stat -c %u /etc/soc/secrets/enrollment)" = 0
openssl verify -verify_ip 10.77.40.52 -CAfile /etc/soc/certs/ca.pem /etc/soc/certs/manager.pem >/dev/null
tar -c -f - -C /opt/soc/agents/linux install-agent.sh -C /opt/offline/agents GPG-KEY-WAZUH wazuh-agent-4.14.12-1.x86_64.rpm -C /etc/soc/certs ca.pem -C /etc/soc/secrets enrollment
""",root=True)
    names={'install-agent.sh','GPG-KEY-WAZUH','wazuh-agent-4.14.12-1.x86_64.rpm','ca.pem','enrollment'}
    with tarfile.open(mode='r:',fileobj=io.BytesIO(blob))as t:
        assert all(m.isfile() and m.name in names for m in t) and len(t.getnames())==5 and set(t.getnames())==names
        assert t.extractfile('install-agent.sh').read()==(repo/'agents/linux/install-agent.sh').read_bytes()
    job=r"""umask 077
mkdir -m700 /run/soc-native16;cd /run/soc-native16
trap 'test ! -f enrollment || unlink enrollment' EXIT
tar --no-same-owner --no-same-permissions -xf -
chmod 600 enrollment
bash install-agent.sh . 10.77.40.52 SOC-NATIVE-QA ca.pem enrollment </dev/null >/run/soc-native16.log 2>&1
test ! -f /var/ossec/etc/authd.pass
test "$(cut -d ' ' -f2 /var/ossec/etc/client.keys)" = SOC-NATIVE-QA
systemctl is-active --quiet wazuh-agent
test "$(grep -c '<location>journald</location>' /var/ossec/etc/ossec.conf)" = 2
grep -q 'Connected to the server' /var/ossec/logs/ossec.log
printf '%s ' "$(cut -d ' ' -f1 /var/ossec/etc/client.keys)"
rpm -q wazuh-agent
for i in enrollment ca.pem install-agent.sh GPG-KEY-WAZUH wazuh-agent-4.14.12-1.x86_64.rpm; do unlink "$i";done
trap - EXIT
cd /run; rmdir soc-native16
test ! -e /run/soc-native16
"""
    result=execute(station,job,body=blob,root=True,timeout=360)
    del blob
    results=result.decode().strip().splitlines()[-1].split()
    assert len(results)==2 and results[1]=='wazuh-agent-4.14.12-1.x86_64' and re.fullmatch('[0-9]{3,8}',results[0])
    data=dict(start=at,at=now(),ip=address(),agent=results[0],rpm=results[1],asset='arm-'+results[0],name='SOC-NATIVE-QA',version='0.1.6',isolation=True,temporary_files=False,platform='CentOS Stream 10',portal_registration=False)
    report(path,data)
    print('External enrollment verified',data['asset'],data['rpm'])
