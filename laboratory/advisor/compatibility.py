"""Check the training examples against the stock SOC 0.1.6 code on the operator's test host."""

import json
import subprocess
import sys
from pathlib import Path

from pins import BASE, require

IMAGE = "soc/platform:0.1.6-767e436822380bf4"
PROBE = """
import datetime as dt
import sys
import json
from unittest.mock import patch
from soc import devices, packages, reports

case = json.load(sys.stdin)
c = case["site"]
def check(ok):
    if not ok:
        raise RuntimeError("Unexpected SOC behavior")

with patch.object(packages, "site", lambda: c):
    for name in ("ios","asa","generic"):
        check(packages.network_text(packages.Network(model=name)) == case[name])

with patch.object(devices, "site", lambda: c):
    check(devices.profile_for("192.0.2.34", "syslog")["zone"]=="OT")
    check(devices.profile_for("192.0.2.151", "agents")["zone"]=="IT")
    check(not devices.profile_for("192.0.2.68", "agents"))
    check(devices.direct_route("192.0.2.34", "udp")["automatic"])
    c["syslog_routes"] = [dict(network="192.0.2.34/32", transport="tcp", source="cisco", asset="lab")]
    check(devices.direct_route("192.0.2.34","udp") is None)
    check(devices.direct_route("192.0.2.34","tcp")["asset"]=="lab")

with patch.object(reports, "site", lambda: c):
    keys = reports.COLS["incident"].split()
    header = ["Синтетические данные"] + [reports.LABELS[k] for k in keys]
    def date(h,m):
        return dt.datetime(2026,1,12,h,m,tzinfo=dt.timezone.utc)
    values = [
        ["ДА",date(8,30),date(8,35),"lab-arm","auth-chain","Серия отказов и успешный вход",
         reports.TERMS["new"],"",2,2,"00000000-0000-4000-8000-000000000001"],
        ["ДА",date(8,41),date(8,42),"lab-sw","silence","Нет данных от источника",
         reports.TERMS["new"],"",2,1,"00000000-0000-4000-8000-000000000002"],
        ["ДА",date(9,0),date(9,3),"lab-usb","usb-access","Неучтённый СНИ и последующий файловый доступ",
         reports.TERMS["new"],"",2,1,"00000000-0000-4000-8000-000000000003"],
    ]
    generated = reports.as_csv([("Инциденты",header,values)]).decode("utf-8-sig").splitlines()
    check(generated == case["csv"].splitlines())
    from types import SimpleNamespace
    import hashlib
    start = dt.datetime(2026,1,12,2,0,0,tzinfo=dt.timezone.utc)
    def moment(seconds):
        return start + dt.timedelta(seconds=seconds)
    def uid(n):
        return "00000000-0000-4000-8000-" + str(n).zfill(12)
    actor = SimpleNamespace(login="analyst")
    evidence=[]
    for n,offset in enumerate([0,18,39,73,104,150],1):
        evidence.append(dict(id=uid(n),ts=moment(offset),received=moment(offset+(326 if n==5 else 2)),
            site="main",zone="IT",segment="lab",asset="lab-arm",source="windows",
            kind="auth.failure" if n<6 else "auth.success",title="Отказ входа" if n<6 else "Успешный вход",
            digest=hashlib.sha256(("test-event-"+str(n)).encode()).hexdigest(),
            quality="delayed" if n==5 else "ok",priority=2))
    other=dict(evidence[0],id=uid(7),kind="file.access",title="Доступ к файлу",ts=moment(120),received=moment(124))
    card=dict(first_seen=moment(0),last_seen=moment(150),asset="lab-arm",rule="auth-chain",
              title="Серия отказов и успешный вход",status="new",owner=None,priority=2,occurrences=1,id=uid(8),
              synthetic=True,mitre="T1110",evidence=evidence,
              timeline=[dict(ts=moment(431),actor="SOC",action="open",
                             info=dict(evidence=6,event=uid(5),rule="auth-chain"))])
    scope=SimpleNamespace(user=actor,args=dict(start=moment(-3600),end=moment(3600)),
        f=SimpleNamespace(section="reports",synthetic=True,clock="event",site="main",object="",zone="",segment="",
                          asset="lab-arm",source="",rule="",kind="",q=""))
    rows=sorted([*evidence,other],key=lambda x:x["ts"],reverse=True)
    exported_card = reports.case_report("csv",card,actor).body.decode("utf-8-sig")
    exported_events = reports.bundle("csv","event",rows,scope).body.decode("utf-8-sig")
    check(exported_card.splitlines() == case["card"].splitlines())
    check(exported_events.splitlines() == case["events"].splitlines())
print("PASS · 3 network templates, 6 route/profile checks, 3 incidents, 1 card, 6 evidence, 7 events from SOC")
"""


def main():
    root = Path("/opt/soc")
    require(
        (root / "VERSION").read_text().strip() == "0.1.6" and root.resolve() == root,
        "Use the standard 0.1.6 acceptance host",
    )
    sys.path.insert(0, str(root))
    from ops.inputs import check_site

    folder = BASE / "examples"
    sample = json.loads((folder / "site.json").read_bytes())
    require(check_site(sample, host=False) == sample, "Invalid example")
    data = {name: (folder / (name + ".cfg")).read_text(encoding="utf-8") for name in ("ios", "asa", "generic")}
    data.update(site=sample, csv=(folder / "incidents.csv").read_text(encoding="utf-8-sig"))
    for key in ("card","events"):
        data[key]=(folder / (key + ".csv")).read_text(encoding="utf-8-sig")
    args = [
        "/usr/bin/docker",
        "run",
        "--pull=never",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,noexec,size=8m",
        "-i",
        "--entrypoint",
        "python",
        IMAGE,
        "-B",
        "-c",
        PROBE,
    ]
    subprocess.run(args, input=json.dumps(data).encode(), check=True, timeout=60)


if __name__ == "__main__":
    main()
