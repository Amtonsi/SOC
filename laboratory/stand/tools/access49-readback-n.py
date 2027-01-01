from pathlib import Path
import sys,json,ssl,http.client,hashlib,datetime
def check(pem,host,report):
    assert pem.is_file() and pem.resolve()==pem and not pem.is_symlink()
    assert not report.exists() and report.parent.resolve()==report.parent
    der=ssl.PEM_cert_to_DER_cert(pem.read_text(encoding='ascii'))
    digest=hashlib.sha256(der).hexdigest()
    assert digest=='da4da521bb815b293364e34e3f205ca0b30d1227623f4ba330bdf956cc08961e'
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=str(pem))
    assert ctx.verify_mode==ssl.CERT_REQUIRED and ctx.check_hostname and len(ctx.get_ca_certs())==1
    got=[]
    for path in ('/','/api/me','/wazuh/api/status','/zabbix/index_http.php'):
        c=http.client.HTTPSConnection(host,timeout=12,context=ctx)
        try:
            c.connect()
            assert c.sock.getpeercert() and c.sock.version()=='TLSv1.3'
            cert=hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
            c.request("GET",path,headers={'Connection':'close'})
            r=c.getresponse()
            print(path,r.status)
            assert r.status==(200 if path=='/' else 401)
            got.append(dict(path=path,status=r.status,cert=cert))
        finally:c.close()
    assert len(set(t['cert'] for t in got))==1
    result=dict(at=datetime.datetime.now(datetime.timezone.utc).isoformat(),source="Windows 11",tls="TLSv1.3",ca=digest,checks=got)
    with report.open("x",encoding="utf8",newline="\n")as stream: json.dump(result,stream,indent=2)
if __name__=='__main__':check(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]))