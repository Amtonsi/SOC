import sys,os,pathlib,re,paramiko,shlex,base64,time
from pathlib import Path
lab=Path(__file__).parent
host=os.getenv('SOC_IP','10.77.40.33')
def connect():
    client=paramiko.SSHClient()
    pub=lab/'private'/'socconsole'/'known_hosts'
    if pub.exists(): client.load_host_keys(str(pub))
    else:
        data=(Path('C:\\Users\\labuser\\AppData\\Local\\SOC\\VM\\SOC-Console-0.1.5')/'serial.txt').read_bytes()
        pubkey=re.findall(rb'(?:^|\n)ssh-ed25519 ([A-Za-z0-9+/]{64,}={0,2}) ',data)
        if not pubkey: raise RuntimeError('No public key via serial')
        client.get_host_keys().add(host,'ssh-ed25519',paramiko.Ed25519Key(data=base64.b64decode(pubkey[-1])))
        client.save_host_keys(str(pub))
    client.connect(host,username='qa',key_filename=str(lab/'private'/'socconsole'/'qa_rsa'),look_for_keys=False,allow_agent=False,timeout=45,banner_timeout=45,auth_timeout=60)
    return client
def run(c,cmd):
    ch=c.get_transport().open_session()
    ch.set_combine_stderr(True)
    ch.exec_command("sudo -n bash -o pipefail -c "+shlex.quote(cmd))
    with ch.makefile('rb') as f:
        for line in f:
            print(line.decode('utf-8','replace'),end='',flush=True)
    return ch.recv_exit_status()
if __name__=='__main__':
    with connect() as c:
        if sys.argv[1] in ('put','get'):
            with c.open_sftp() as s:
                getattr(s,sys.argv[1])(*sys.argv[2:])
        else:
            sys.exit(run(c,sys.stdin.read() if sys.argv[1]=='-' else sys.argv[1]))
