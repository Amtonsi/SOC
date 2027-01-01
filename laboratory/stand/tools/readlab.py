from dissect.target import Target
from pathlib import Path
import logging,sys
logging.disable(logging.WARNING)
base=Path(r'D:\VM\Zabbix_Wazuh_V1_1')
disk=base/'Zabbix_Wazuh_V1_1.vmdk'
t=Target.open(disk)
path=t.fs.path
def entries(d):
    return [x.name for x in path(d).iterdir()] if path(d).is_dir() else []
if __name__=='__main__':
    print('volume',[(v.name,int(v.size/2**20)) for v in t.volumes])
    print('filesystems', [(type(x).__name__) for x in t.filesystems])
    print('root',entries('/')[:36])
    if path('/etc/centos-release').exists():print(path('/etc/centos-release').read_text().strip())
    for f in ['/var/ossec/etc/rules','/var/ossec/etc/decoders','/etc/filebeat','/etc/wazuh-password-audit','/opt','/etc/wazuh-dashboard','/etc/zabbix','/var/lib/wazuh-indexer','/var/ossec/etc/shared']:
        print(f,entries(f)[:24])
