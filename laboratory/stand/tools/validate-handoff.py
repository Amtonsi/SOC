from pathlib import Path
import json,sys,subprocess,os,secrets,hmac
from soc49guest import connect
a=Path(r'D:\SOC\access-0.1.5')
assert os.environ['USERNAME'].lower()=='labuser'
for name in ('portal.xml','zadmin.xml'):
    assert (a/name).resolve()==a/name and (a/name).is_file()
ps=r"""$ErrorActionPreference='Stop'
$users=@()
foreach($file in 'portal.xml','zadmin.xml'){
  $u=Import-Clixml -LiteralPath (Join-Path 'D:\SOC\access-0.1.5' $file)
  if($u -isnot [pscredential]){throw 'Unsupported account object'}
  $users+=@{u=$u.UserName;v=$u.GetNetworkCredential().Password}
}
$users | ConvertTo-Json -Compress"""
result=subprocess.run([str(Path(os.environ['WINDIR'])/'System32/WindowsPowerShell/v1.0/powershell.exe'),'-NoProfile','-NonInteractive','-Command',ps],capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
assert result.returncode==0 and not result.stderr
accounts=json.loads(result.stdout)
del result
with connect() as c:
  _,o,e=c.exec_command("sudo -n python3 -c 'import json; from pathlib import Path; d=json.loads(Path(\"/root/lab.keys\").read_text()); print(json.dumps([d[k] for k in (\"portal\",\"zadmin\")]))'")
  values=json.loads(o.read())
  assert not o.channel.recv_exit_status()
assert len(accounts)==len(values)==2
assert all(hmac.compare_digest(row['v'].encode(),v.encode()) and row['u']==user for row,v,user in zip(accounts,values,['operator-soc','operator-monitor']))
del values, accounts
print("Both protected handoff records match this deployment. No credentials exported.")