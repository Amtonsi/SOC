from pathlib import Path
import sys,shlex,json,hashlib,datetime,re
from soc51guest import connect,lab
kind=sys.argv[1]
if kind not in ('isolation','recovery'):raise ValueError()
source=Path("fieldkit")
archive=lab/'private/ops015'
check="""set -euo pipefail
umask 077
[[ $(hostname) = soc51 && $(cat /sys/class/net/ens160/address) = 00:50:56:30:42:61 ]]
test "$(cat /opt/soc/VERSION)" = 0.1.5
test ! -e /etc/soc; test ! -e /var/lib/soc
test ! -e /var/lib/soc-lab-volatile
test -z "$(ip -4 route show default; ip -6 route show default)"
test -z "$(docker ps -aq)"
test "$(getenforce)" = Enforcing
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
"""
with connect() as c:
    def send(cmd,data=b""):
        ch=c.get_transport().open_session()
        ch.settimeout(30)
        ch.exec_command("sudo -n /bin/bash -ec "+shlex.quote(check+cmd))
        if data:ch.sendall(data)
        ch.shutdown_write()
        out=ch.makefile('rb').read()
        if ch.recv_exit_status(): raise RuntimeError("Recovery node precondition or transfer failed")
        return out
    boot=send("cat /proc/sys/kernel/random/boot_id").decode().strip()
    assert re.fullmatch('[0-9a-f-]{36}',boot)
    record=archive/('51-'+kind+'-'+boot+'.json')
    assert not record.exists()
    if kind=='isolation':
        send("mkdir -m700 /run/soc-dr")
    else:
        send("test -f /run/soc-dr/snapshot.tar.gz; test ! -L /run/soc-dr/snapshot.tar.gz")
    log=dict(boot=boot,kind=kind,files={},at=datetime.datetime.now(datetime.UTC).isoformat())
    def transfer(n,data,mode):
        assert re.fullmatch('[a-z.]+',n)
        loc='/run/soc-dr/'+n
        sha=hashlib.sha256(data).hexdigest()
        send(f'test "$(stat -c "%u:%a" /run/soc-dr)" = 0:700; test ! -e {loc}; set -C; cat > {loc}; chmod {mode} {loc}; test "$(sha256sum < {loc} | cut -d " " -f 1)" = {sha}',data)
        if n!='operator.json':log['files'][n]=sha
    transfer("isolate.sh",(source/'isolate.sh').read_bytes(),700)
    if kind=='recovery':
        transfer("verify.sh",(source/'verify_restore.sh').read_bytes(),700)
        transfer("client.py",(source/'check_client.py').read_bytes(),600)
        from soc49portal import credentials
        assert set(credentials)=={'login','password'}
        transfer("operator.json",json.dumps(credentials).encode(),600)
        send("bash -n /run/soc-dr/verify.sh")
    send("bash -n /run/soc-dr/isolate.sh")
    with record.open('x',encoding='ascii',newline='\n') as fp:fp.write(json.dumps(log)+'\n')
    print('prepared',kind,boot,'at',log['at'],flush=True)
    command='--isolation-test' if kind=='isolation' else '--verify-copy'
    send('systemd-run --no-block --collect --unit=soc-dr-now /bin/bash /run/soc-dr/isolate.sh '+command)
    print("Unit accepted",flush=True)
