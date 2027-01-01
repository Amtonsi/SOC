"""Verify the operator sees exactly one asset and one passive Zabbix host."""
from qahelpers16 import *
import time
from soc52portal import client, login
tag,alias,status=sys.argv[1:4]
assert re.fullmatch('[a-z0-9-]{1,36}',tag)
assert alias in ("SOC-RPM-QA","SOC-XP-QA","SOC-W7-QA","SOC-W10-QA","SOC-NATIVE-QA","net-10.77.40.57","net-10.77.40.30")
assert status in ('pending','current','gap')
wazuh=alias.startswith('SOC-')
expected={'pending':'ожидание','current':'данные поступают','gap':'перерыв'}[status]
out=here/(tag+'.json')
assert not out.exists()
def get(c,path,**args):
    r=c.get('/api/'+path,params=args)
    r.raise_for_status()
    return r.json()
def check(c):
    initial=time.monotonic()
    while True:
        dyn=get(c,"onboarding/configuration")['dynamic']
        matches=[x for x in dyn if (x['asset']['name']==alias if wazuh else x["id"]==alias)]
        if matches:
            device,=matches
            break
        if time.monotonic()-initial>180:raise TimeoutError("No matching auto-registered asset")
        time.sleep(4)
    aid=device["id"]
    assert re.fullmatch(r'arm-[0-9]{3,8}',aid) if wazuh else aid==alias
    start=time.monotonic()
    then=now()
    last=None
    while True:
        row=get(c,'assets/'+aid)
        bind=row['binding']
        assert not bind.get('synthetic')
        assert bind['family']==('wazuh' if wazuh else 'syslog')
        first=bind['confirmed_at']
        metrics=[x for x in row["state"] if x["source"]=="zabbix" and x["subject"]=="metrics"]
        code=metrics[0]["data"].get('stream') if metrics else None
        history=get(c,'changes',asset=aid)
        actions=[x['action'] for x in history["items"]]
        reached=(not wazuh or alias=="SOC-NATIVE-QA" or (status=="pending")==(first is None))
        view=(row['status'],code,bool(first),len(actions),bool(row['zabbix']))
        if view!=last:
            print(aid,view,flush=True)
            last=view
        need_ip=alias in ("SOC-RPM-QA","SOC-XP-QA","SOC-W7-QA","SOC-W10-QA") and status=="current"
        if row["status"]==status and row["zabbix"] and code==expected and reached and (not need_ip or row.get("address")):break
        if time.monotonic()-start>(850 if status=="gap" else 420):raise TimeoutError("SOC status")
        time.sleep(5)
    if alias=="SOC-RPM-QA" and status!="pending":
        assert row["address"]=="10.77.40.53"
        initial,=[x for x in history["items"] if x["action"]=="wazuh.connect"]
        addr,=[(x,d)for x in history["items"] if x["action"] in ("wazuh.connect","wazuh.address")
               for d in x["diff"] if d["path"]=="/asset/address"]
        owner, change=addr
        assert change["before"] is None and change["after"]==row["address"]
        assert owner["seq"] >= initial["seq"]
        assert "/binding/confirmed_at" in [d["path"] for d in initial["diff"]]
    assert actions.count('zabbix.link')==1
    if wazuh and alias!='SOC-NATIVE-QA':
        assert actions.count('package.create')==1 and actions.count('wazuh.connect')==(0 if status=='pending' else 1)
    else:
        assert actions.count('wazuh.create' if wazuh else 'syslog.create')==1
    changes=next(x["diff"] for x in history["items"] if x['action']=="zabbix.link")
    assert changes==[dict(path='/asset/zabbix',before=None,after=row['zabbix'])]
    assert re.fullmatch("[0-9]{1,20}",row["zabbix"])
    program="""from soc import zabbix
import sys,json
with zabbix.Zabbix() as z:
    z.login("soc-reader",zabbix.key("zreader"))
    host,=z.call("host.get",filter={"host":["SOC.Stream."+sys.argv[1]]},output=["host","flags"],selectInterfaces=["type","dns","useip"])
    assert host["flags"]=="4" and host["hostid"]==sys.argv[2]
    interfaces=[(i["type"],i["useip"],i["dns"]) for i in host["interfaces"] if i["type"]=="1"]
    assert interfaces==[("1","0","agent")]
    print(json.dumps({"host":host["host"],"flags":host["flags"],"interface":interfaces[0]}))
"""
    with qa("52") as s:
        limit(s,'soc52')
        dc='cd /opt/soc; docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json exec -T worker python -B - '
        body=execute(s,dc+aid+" "+row["zabbix"],program.encode(),root=True,debug=True)
        z=plain(body.splitlines()[-1])
    return dict(alias=alias,version='0.1.6',start=then,at=now(),id=aid,zabbix=row['zabbix'],interface=z,first=first,
        enabled=row['enabled'],status=status,monitor=code,streams=row['streams'],ip=row["address"],os=row["os"],
        actions=actions,paths=[[d['path']for d in r["diff"]] for r in history['items']])
with client()as c:
    login(c)
    try:data=check(c)
    finally:
        c.post('/api/logout').raise_for_status()
        assert c.get('/api/me').status_code==401
report(out,data)
print(tag,alias,data["id"],data["zabbix"],data["status"],data["actions"])