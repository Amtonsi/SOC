from qahelpers16 import *
import tarfile,guest
base=Path(r'F:\SOC-QA-016\base')
archive=base/'directory-test-image.tar.gz'
meta=priv/'ops016/ldap-fixture.json'
image="soc-test/directory:2.5.13"
assert not os.environ.get("SOC_IP") and (priv/"known_hosts").is_file()
def check(data,id):
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz")as t:
        raw=t.extractfile("manifest.json").read()
        assert len(raw)<50000
        plans=json.loads(raw)
        assert len(plans)==1 and plans[0]["RepoTags"]==[image]
        entry=plans[0]
        config=t.extractfile(entry['Config']).read()
        assert len(config)<100000
        assert id=='sha256:899b6b26379c9468909b8db8d07f0576d31d3afa72cbf91d1d52310cf301ee31'
        manifest=t.extractfile('blobs/'+id.replace(':','/')).read()
        assert "sha256:"+sha(manifest)==id and len(manifest)<32768
        obj=json.loads(manifest)
        assert obj['config']['digest']=='sha256:'+sha(config)
        assert len(obj['layers'])==len(entry['Layers'])
        for item,name in zip(obj['layers'],entry['Layers']):
            data1=t.extractfile(name).read()
            assert len(data1)==item['size'] and item['digest']=='sha256:'+sha(data1)
        info=json.loads(config)
        assert info["config"]["User"]=="11000" and info["config"]["Entrypoint"]==["/bin/sh","/fixture/start.sh"]
        assert info["os"]=="linux" and info["architecture"]=="amd64"
        assert len(entry["Layers"])==len(info["rootfs"]["diff_ids"])
        assert all(t.getmember(v).isfile() for v in entry["Layers"])
    return len(entry["Layers"])
if sys.argv[1]=="save":
    assert not archive.exists() and not meta.exists()
    with guest.connect()as c:
        imageid=execute(c,"ip -br addr |grep -Fq '10.77.40.43/24'; docker image inspect --format '{{.Id}}' "+image,root=True,debug=True).strip().decode()
        assert re.fullmatch("sha256:[0-9a-f]{64}",imageid)
        data=execute(c,"docker image save "+image+" |gzip -1c",root=True)
    n=check(data,imageid)
    with archive.open("xb")as f:f.write(data)
    assert archive.stat().st_size==len(data)
    report(meta,dict(image=image,id=imageid,sha256=sha(data),size=len(data),layers=n,verified=True,at=now()))
    print("Verified dedicated LDAP fixture",imageid,len(data))
elif sys.argv[1]=="load":
    assert not archive.is_symlink()
    data=archive.read_bytes()
    record=plain(meta.read_bytes())
    assert record['sha256']==sha(data) and record["layers"]==check(data,record["id"])
    with qa('52') as c:
        limit(c,'soc52')
        text=execute(c,"""test "$(cat /opt/soc/VERSION)" = 0.1.6
if docker image inspect IMAGE >/dev/null 2>&1;then
    test "$(docker image inspect --format '{{.Id}}' IMAGE)" = ID
    cat >/dev/null
else
    docker load --quiet
fi
test "$(docker image inspect --format '{{.Id}}' IMAGE)" = ID
echo 'Image verified'
""".replace("IMAGE",image).replace(" ID"," "+record["id"]),data,True)
        assert text.strip().endswith(b"Image verified")
        report(priv/"ops016/52-ldap-test.json",dict(at=now(),image=image,id=record["id"],verified=True))
        print("LDAP test image loaded on isolated host")
else:raise ValueError("mode")
