"""Exercise only the declared publications on the new dedicated server from the test roles."""
from qahelpers16 import *
import base64
from soc52portal import cfg
assert cfg['admin_ip']==cfg['source_ip']=='10.77.40.52'
assert cfg["onboarding"]["port_514"]
assert "10.77.40.33/32" in cfg['admin_networks']
assert "10.77.40.53/32" in cfg['source_networks']
def counters(c):
    raw=plain(execute(c,"nft -j list table inet soc_ingress",root=True))
    counts=[exp['counter']['packets'] for entry in raw["nftables"] if entry.get("rule",{}).get('chain')=="inbound" for exp in entry['rule']['expr'] if "counter" in exp]
    assert len(counts)==3
    return counts
def checked(c,ip):
    script="""import socket,json,sys,ssl,base64
dst='10.77.40.52'
src='10.77.40.'+sys.argv[1]
checks={}
for p in (443,514,1514,1515,5514,6514):
    try:
        with socket.create_connection((dst,p),timeout=1.3,source_address=(src,0))as s:
            checks[str(p)]='connected'
            if p==443 and src.endswith('.33'):
                ctx=ssl.create_default_context(cadata=base64.b64decode(sys.argv[2]).decode('ascii'))
                with ctx.wrap_socket(s,server_hostname=dst)as t:
                    t.sendall(b'GET /api/me HTTP/1.1\\r\\nHost: 10.77.40.52\\r\\nConnection: close\\r\\n\\r\\n')
                    status=t.makefile('rb').readline().decode().split()[1]
                    assert status=='401'
                    checks['https']=dict(anonymous=int(status),tls=t.version())
    except TimeoutError:checks[str(p)]='timeout'
if not src.endswith('.53'):
    for p in (514,5514):
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.bind((src,0))
            checks['udp_'+str(p)]=s.sendto(b'<14>soc QA ingress policy check',(dst,p))
print(json.dumps(checks))
"""
    body=base64.b64encode((priv/'soc52'/'testca.pem').read_bytes()).decode()
    return plain(execute(c,'python3 -s -B - '+ip+' '+shlex.quote(body),script.encode()))
def verify_ip(pa):
    assert pa['source']['443']=='timeout' and pa['denied']['443']=='timeout'
    assert pa['admin']['443']=='connected' and pa['admin']['https']['anonymous']==401
    for port in ('514','1514','1515','5514','6514'):
        assert pa['source'][port]=='connected'
        assert pa['denied'][port]==pa['admin'][port]=='timeout'
    for key in ('admin','denied'):
        assert all(pa[key]['udp_'+str(p)]>0 for p in (514,5514))
def stage(c):
    raw=execute(c,"test $(cat /opt/soc/VERSION) = 0.1.6; docker inspect --format '{{.Name}} {{json .HostConfig.PortBindings}}' $(docker ps -q)",root=True)
    items={}
    for line in raw.decode().splitlines():
        k,v=line.split(' ',1)
        items[k]=json.loads(v) or {}
    assert len(items)==11
    hosts={}
    for svc,ports in items.items():
        for port,pairs in ports.items():
            for pair in pairs:
                assert pair['HostIp']=='10.77.40.52'
                hosts[pair['HostPort']+'/'+port.split('/')[-1]]=svc
    assert all(not d for k,d in items.items() if 'indexer' in k or '-db-' in k)
    assert set(hosts)=={'443/tcp','514/tcp','1514/tcp','1515/tcp','5514/tcp','6514/tcp','514/udp','5514/udp'}
    return hosts
side=sys.argv[1]
assert side in ('source','admin')
out=here/"ports.json"
assert not out.exists()
partial=here/"ports-source.json"
data=dict(at=now(),version="0.1.6",target='10.77.40.52',synthetic=True) if side=='source' else plain(partial.read_bytes())
assert data['version']=='0.1.6' and data['target']=='10.77.40.52' and data['synthetic']
with qa("52")as s:
    limit(s,'soc52')
    actual=stage(s)
    before=counters(s)
    run_at=now()
    if side=='source':
        data["published"]=actual
        with qa('53')as source:
            limit(source,'soc53')
            data["source"]=checked(source,'53')
            data["denied"]=checked(source,'56')
    else:
        assert actual==data["published"]
        with browser()as admin:
            limit(admin,'soc-browserqa')
            data["admin"]=checked(admin,'33')
    after=counters(s)
    changes=[y-x for x,y in zip(before,after,strict=True)]
    assert execute(s,"cd /opt/soc && docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json exec -T db psql -X -U pgmaint -d soc -At -c \"select count(*) from device_binding where peer in ('10.77.40.56','10.77.40.33')\"",root=True).strip()==b'0'
    data["denied_bindings"]=0
    data.setdefault("tests",{})[side]=dict(start=run_at,end=now(),before=before,after=after,delta=changes)
data["end"]=now()
if side=="source":
    assert data['source']['443']=='timeout' and data['denied']['443']=='timeout'
    for port in ('514','1514','1515','5514','6514'):
        assert data['source'][port]=='connected' and data['denied'][port]=='timeout'
    assert all(x>=k for x,k in zip(changes,(2,5,2),strict=True))
    report(partial,data)
else:
    verify_ip(data)
    assert all(x>=k for x,k in zip(changes,(0,5,2),strict=True))
    data["delta"]=[x+y for x,y in zip(data['tests']['source']['delta'],changes,strict=True)]
    assert all(x>=k for x,k in zip(data['delta'],(2,10,4),strict=True))
    report(out,data)
print("PASS pre-DNAT soc52",side,changes)
