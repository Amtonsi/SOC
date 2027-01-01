import re,subprocess,sys
from pathlib import Path
lab=Path(__file__).parent
number=int(sys.argv[1])
assert number==49
name='soc'+str(number)
p=Path('C:\\Users\\labuser\\AppData\\Local\\SOC\\VM\\SOC-0.1.5')
if p.exists():raise FileExistsError(name)
s=(lab/'stage.py').read_text().replace("box=lab/'Stream10'","box=Path("+repr(str(p))+")").replace("priv=lab/'private'","priv=lab/'private'/"+repr(name))
s=s.replace('Amtonsi SOC QA Stream 10','SOC').replace('soc-qa-01','soc-qa-'+str(number)).replace('local-hostname: soc-qa','local-hostname: '+name)
s=s[:s.index('  nat:\n')]+s[s.index('  isolated:\n'):]
s=s[:s.index('ethernet0.present')]+s[s.index('ethernet1.present'):]
s=s.replace('ethernet1','ethernet0').replace('00:50:56:30:42:14','00:50:56:31:42:'+str(number)).replace('10.77.40.43','10.77.40.'+str(number))
s=s.replace("Path('soc.vmx').write_text","Path('soc.vmx').write_text")
(lab/(name+'-stage.py')).write_text(s)
g=(lab/'guest.py').read_text().replace("lab/'private'/","lab/'private'/"+repr(name)+"/").replace("lab/'Stream10'/","Path("+repr(str(p))+")/").replace('10.77.40.43','10.77.40.'+str(number))
(lab/(name+'guest.py')).write_text(g)
sync=(lab/'sync.py').read_text().replace('from guest import','from '+name+'guest import').replace('/opt/amtonsi-soc','/opt/soc')
(lab/(name+'sync.py')).write_text(sync)
subprocess.run([sys.executable,lab/(name+'-stage.py')],check=True)
assert 'connectionType = "nat"' not in (p/'soc.vmx').read_text()
print(name,'ready to boot')
