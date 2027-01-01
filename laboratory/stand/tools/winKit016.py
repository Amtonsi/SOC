"""Prepare each one-use personal archive in the ACL-protected directory only. No private fields in the QA result."""
from qahelpers16 import *
from soc52portal import url,login,client
vm=sys.argv[1]
platform,account,kit={'w10':('modern','SOC-W10-QA','w10kit'),'w7clone':('win7','SOC-W7-QA','w7ekit'),'xp':('xp','SOC-XP-QA','xpkit')}[vm]
folder=Path(r'F:\SOC-QA-016\windows\private')/kit
assert not folder.exists() and folder.resolve()==folder and not folder.parent.is_junction() and not folder.parent.is_symlink()
assert not os.getenv('SOC_IP') and url=="https://10.77.40.52"
record=here/'enrollment'/(vm+'-issue.json')
assert not record.exists()
with client()as c:
    login(c)
    try:
        r=c.get("/api/onboarding")
        assert r.is_success and r.json()["media"][platform] and r.json()["policy"]["agents"] and r.json()["host"]=="10.77.40.52"
        existing=c.get("/api/options")
        assert existing.is_success and all(item["name"].lower()!=account.lower() for item in existing.json()["assets"])
        data=c.post("/api/onboarding/package",json=dict(name=account,platform=platform,site="main",zone="IT",segment="Агенты Windows"),timeout=65)
        assert data.status_code==200,("Issue status",data.status_code)
        blob=data.content
        assert "no-store" in data.headers["cache-control"] and data.headers["x-soc-media"]=="full"
        assert sha(blob)==data.headers["x-soc-sha256"]
        meta=inspect_kit(blob,False)
        assert meta["asset"]==data.headers["x-soc-asset"]
        folder.mkdir()
        with zipfile.ZipFile(io.BytesIO(blob))as z:
            for entry in z.namelist():
                with (folder/entry).open("xb")as out:out.write(z.read(entry))
        row=c.get("/api/devices/"+meta["asset"]+"/configuration")
        assert row.status_code==200
        binding=row.json()["binding"]
        assert row.json()["asset"]["name"]==account and binding["peer"]==meta["agent"] and binding["platform"]==platform
        assert binding["confirmed_at"] is None
        records=c.get("/api/changes",params=dict(asset=meta["asset"])).json()
        assert any(t["action"]=="package.create" for t in records["items"])
        assert "client.keys" not in str(records)
        meta.update(platform=platform,name=account,unconnected=True,cache=False,media=True,marker=records["latest"],at=now())
        report(record,meta)
        print(vm,meta["asset"],meta["files"],meta["size"],"registered, pending")
    finally:
        assert c.post("/api/logout").is_success
    assert c.get("/api/me").status_code==401
