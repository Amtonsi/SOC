"""Generate the upstream inventory from unmodified Git blobs, not checkout line endings."""

import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

if __package__:
    from .collectors import adapt
else:
    from collectors import adapt

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = {
    "windows-local-password-policy": "2486ed51088d1509a6a7d7f263d0f2b4dceed29f",
    "wazuh-usb-monitoring-lab": "d4a459e95970de1d8019a249f5a5386d5aa03cd4",
    "wazuh-password-audit-lab": "baee0124c1f0d897de24f7af38c1718cae3b8f5a",
    "siem-lab": "3bb85bca3e8de214cf04c616e747d3165b8a30e2",
    "cisco-asav-lab": "b8e7aff019499ad5526bb06f883f22861756e18b",
}


def git(path, *args):
    return subprocess.check_output(
        [
            os.environ.get("RTK", "git"),
            *(["bypass", "git"] if "RTK" in os.environ else []),
            "-C",
            str(path),
            *args,
        ]
    )


def analyze(name, data):
    meta = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    ext = Path(name).suffix
    if ext in (".jpg", ".jpeg", ".png", ".mp4", ".gif", ".webp"):
        return meta
    if ext == ".docx":
        with zipfile.ZipFile(io.BytesIO(data)) as d:
            doc = ET.fromstring(d.read("word/document.xml"))
            meta["paragraphs"] = len(doc.findall(".//{*}p"))
            return meta
    enc = next(
        (
            e
            for e in ("utf-8-sig", "cp1251", "cp866")
            if data.decode(e, "ignore").encode(e).lstrip(b"\xef\xbb\xbf") == data.lstrip(b"\xef\xbb\xbf")
        ),
        "latin1",
    )
    text = data.decode(enc)
    meta["lines"] = len(text.splitlines())
    if ext == ".ndjson":
        kind = {}
        for line in text.splitlines():
            if line.strip():
                obj = json.loads(line)
                t = obj.get("type", "export")
                kind[t] = kind.get(t, 0) + 1
                if t == "visualization" and obj["attributes"].get("visState"):
                    json.loads(obj["attributes"]["visState"])
        meta["objects"] = kind
    if ext == ".jsonl":
        meta["records"] = sum(bool(json.loads(x)) for x in text.splitlines() if x)
    if ext in (".xml", ".svg"):
        meta["root"] = ET.fromstring(data).tag
    return meta


def export(base):
    inventory = {}
    copies = {}
    for proj, commit in PROJECTS.items():
        tree = base / proj
        assert git(tree, "rev-parse", "HEAD").decode().strip() == commit
        records = {}
        names = git(tree, "ls-tree", "-zr", "--name-only", commit).decode().strip("\0").split("\0")
        with subprocess.Popen(
            [
                os.environ.get("RTK", "git"),
                *(["bypass", "git"] if "RTK" in os.environ else []),
                "-C",
                str(tree),
                "cat-file",
                "--batch",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as cat:
            for file in names:
                cat.stdin.write((commit + ":" + file + "\n").encode())
                cat.stdin.flush()
                _, typ, size = cat.stdout.readline().strip().split()
                data = cat.stdout.read(int(size))
                assert typ == b"blob" and cat.stdout.read(1) == b"\n"
                records[file] = analyze(file, data)
                target = None
                if proj == "wazuh-password-audit-lab" and file in [
                    "code/" + n
                    for n in (
                        "PasswordAudit.Native.cs",
                        "collect-password-audit-xp.vbs",
                        "collect-password-audit.ps1",
                        "install-task-xp.cmd",
                        "install-task.ps1",
                        "wazuh-localfile.xml",
                    )
                ]:
                    target = "agents/windows/password/" + Path(file).name
                if proj == "wazuh-usb-monitoring-lab" and file in [
                    "code/" + n
                    for n in (
                        "usb-storage.ps1",
                        "usb-storage.vbs",
                        "usb-task-win7.xml",
                        "agent-localfile.xml",
                        "usb_storage_rules.xml",
                    )
                ]:
                    target = (
                        "agents/windows/usb/" + Path(file).name
                        if "rules" not in file
                        else "rules/usb_storage_rules.xml"
                    )
                if proj == "windows-local-password-policy" and file.endswith("Example_Report.html"):
                    target = "tests/samples/PasswordPolicy_Example_Report.html"
                if target:
                    dest = ROOT / target
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(adapt(dest, data))
                    copies[target] = proj + "/" + file
            cat.stdin.close()
        inventory[proj] = {"url": "https://github.com/Amtonsi/" + proj, "commit": commit, "files": records}
        print(
            proj,
            len(records),
            sum(i["bytes"] for i in records.values()),
            [i["objects"] for i in records.values() if "objects" in i],
        )
    for n in (
        "collect-password-audit.ps1",
        "collect-password-audit-xp.vbs",
        "PasswordAudit.Native.cs",
        "install-task.ps1",
        "install-task-xp.cmd",
    ):
        print(
            n,
            "same blob:",
            inventory["wazuh-usb-monitoring-lab"]["files"]["code/password/" + n]["sha256"]
            == inventory["wazuh-password-audit-lab"]["files"]["code/" + n]["sha256"],
        )
    out = ROOT / "manifests"
    out.mkdir(exist_ok=True)
    (out / "sources.json").write_text(
        json.dumps(dict(repositories=inventory, reused=copies), ensure_ascii=False, indent=2) + "\n",
        encoding="utf8",
        newline="\n",
    )


if __name__ == "__main__":
    export(Path(sys.argv[1]))
