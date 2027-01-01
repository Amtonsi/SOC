from qahelpers16 import *
with qa('52')as c:
    limit(c,"soc52")
    b=execute(c,"cd /opt/soc;docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json exec -T wazuh.manager cat /var/ossec/etc/shared/default/merged.mg",root=True)
    assert sha(b)=="2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef" and len(b)==899402
    print(len(b),b.count(b'\n'),b.count(b'\r'),b.count(b'\x1a'))
    fn=here/'enrollment'/'default.mg'
    if fn.exists():assert fn.read_bytes()==b
    else:fn.write_bytes(b)
    f=io.BytesIO(b);print(f.readline())
    names=[]
    while not f.tell()==len(b):
        h=f.readline()
        if not h.startswith(b'!'):print(h[:16]);break
        size,n=h[1:].rstrip().split(b' ')
        body=f.read(int(size));names.append(n.decode())
        assert len(body)==int(size)
    print(f.tell()==len(b),len(names))
