from pathlib import Path
import datetime, json,sys,shlex
sys.path.insert(0,str(Path.cwd()))
from fieldkit.verify_flow import names
from soc50guest import connect,lab
folder=lab/'private/soc50/duration-std2h'
run=json.loads((folder/'run.json').read_bytes())
kind=sys.argv[1]
if kind not in ('probe','partial','final','after-reboot','after-restart','retention'):raise ValueError()
if kind!="probe" and kind!="partial":
    assert run['state']=='INPUT_COMPLETE' and not run['issues']
all_labels=names([json.loads(row)['subject'] for row in (folder/'minutes.jsonl').read_text('utf8').splitlines()])
if kind=='probe': labels=all_labels[:1]
elif kind=='partial':
    assert len(all_labels)==15 and run['state']=='INTERRUPTED'
    labels=names(all_labels+['load-fbe794f266'])
else:
    assert len(all_labels)==run['minutes']==120
    labels=all_labels
dest=folder/('index-'+kind+'.json')
assert not dest.exists()
src=Path('fieldkit/verify_flow.py').read_text('utf8')
cmd='exec -T worker' if kind in ('probe','partial') else 'run --rm --no-deps -T setup'
with connect() as c:
    t=c.get_transport()
    t.set_keepalive(20)
    ch=t.open_session()
    ch.settimeout(240)
    script='''test "$(hostname)" = soc50
cd /opt/soc
test "$(cat VERSION)" = 0.1.5
docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json '''+cmd+' python - '+' '.join(labels)
    ch.exec_command('sudo -n bash -ec '+shlex.quote(script))
    ch.sendall(src.encode())
    ch.shutdown_write()
    with ch.makefile('rb') as fp:
        data=fp.read()
    if ch.recv_exit_status():
        print(ch.recv_stderr(6000).decode('utf8','replace')[-730:]);raise SystemExit(1)
    report=json.loads(data)
    assert [v['subject'] for v in report['series']]==labels
    with dest.open('x',encoding='ascii',newline='\n') as f:f.write(json.dumps(report,indent=2)+'\n')
    print('status',report['status'],'outside scope',report['outside_scope'])
    print('SQL',report['total'])
    print('IDs verified',sum(row['ok'] for row in report['series']),'of',len(labels))
    print('index',report['series'][0]['found'],report['series'][0]['index_id_sha256'])
    if kind=='partial':
        assert report['status']=='FAIL' and all(row['ok'] for row in report['series'][:-1])
        last=report['series'][-1]
        assert last['found']==last['raw']==last['uids']==last['indexed']==900 and last['id_sha256']==last['index_id_sha256']
        print('INTERRUPTED, incomplete 16th minute',last['found'],'exact IDs verified')
    else: assert report['status']=='PASS'
