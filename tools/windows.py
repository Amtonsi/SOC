"""Make a private package for a NEW endpoint. Install only after review by its owner."""

import ipaddress
import json
import re
import shutil
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "agents/windows"


def prepare(args):
    server = str(ipaddress.IPv4Address(args.server))
    if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{1,63}", args.name):
        raise ValueError("Имя агента")
    if not (1 <= args.threshold <= 3650 and all(1 <= x <= 65535 for x in (args.port, args.enroll))):
        raise ValueError("Порог или порт")
    dest = Path(args.destination).resolve()
    if dest.exists() or dest.is_relative_to(ROOT):
        raise ValueError("Нужен новый защищённый каталог за пределами репозитория")
    dest.mkdir(mode=0o700)
    xp = args.platform == "xp"
    legacy = args.platform in ("xp", "win7")
    version = "4.13.1" if xp else "4.14.12"
    name = "wazuh-agent-" + version + "-1.msi"
    expected = next(
        i for i in json.loads((ROOT / "manifests/windows-agents.json").read_bytes()) if i["name"] == name
    )
    binary = Path(args.media) / name
    if sha256(binary.read_bytes()).hexdigest() != expected["sha256"]:
        raise ValueError("Неверная сумма MSI")
    shutil.copyfile(binary, dest / "agent.msi")
    shutil.copyfile(args.ca, dest / "soc-ca.pem")
    if args.enrollment_file:
        src = Path(args.enrollment_file)
        token = src.read_text().strip()
        if not re.fullmatch(r"[-a-zA-Z_@%0-9!]{14,64}", token):
            raise ValueError("Формат секрета регистрации")
    for n in (
        ["collect-password-audit-xp.vbs", "install-task-xp.cmd"]
        if xp
        else ["collect-password-audit.ps1", "PasswordAudit.Native.cs", "install-task.ps1"]
    ):
        shutil.copyfile(BASE / "password" / n, dest / n)
    if xp:
        reader = BASE / "legacy/SOC-ReadPolicy.exe"
        if (
            sha256(reader.read_bytes()).hexdigest()
            != "c177ade678190a88373197d4e8adc8f106d4baf012bca808d50d193af6791380"
        ):
            raise ValueError("Недопустимая сборка модуля чтения политики XP")
        shutil.copyfile(reader, dest / reader.name)
        script = dest / "install-task-xp.cmd"
        if script.read_bytes().count(b"/threshold:60") != 1:
            raise ValueError("Сценарий XP изменён")
        script.write_bytes(
            script.read_bytes().replace(b"/threshold:60", b"/threshold:" + str(args.threshold).encode())
        )
    else:
        task = (BASE / "usb/usb-task-win7.xml").read_text(encoding="utf-8-sig")
        if not legacy:
            task = (
                task.replace("cscript.exe", r"WindowsPowerShell\v1.0\powershell.exe")
                .replace("//B //Nologo", "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File")
                .replace("usb-storage.vbs", "usb-storage.ps1")
            )
        ET.fromstring(task)
        (dest / "usb-task.xml").write_text(task, encoding="utf8", newline="\r\n")
    shutil.copyfile(BASE / "verify-agent.vbs", dest / "verify-agent.vbs")
    usb = "usb-storage.vbs" if legacy else "usb-storage.ps1"
    shutil.copyfile(BASE / "usb" / usb, dest / usb)
    event_format = "eventlog" if xp else "eventchannel"
    channels = "".join(
        f"<localfile><location>{n}</location><log_format>{event_format}</log_format></localfile>\n"
        for n in ("Security", "System", "Application")
    )
    if not xp:
        channels += "<localfile><location>Microsoft-Windows-TaskScheduler/Operational</location><log_format>eventchannel</log_format></localfile>"
    xml = rf"""<ossec_config>
  <client>
    <server><address>{server}</address><port>{args.port}</port><protocol>tcp</protocol></server>
    <config-profile>windows,soc-{args.platform}</config-profile>
    <notify_time>30</notify_time><time-reconnect>60</time-reconnect>
    <enrollment>
      <enabled>yes</enabled><manager_address>{server}</manager_address><port>{args.enroll}</port>
      <agent_name>{args.name}</agent_name><server_ca_path>soc-ca.pem</server_ca_path>
      <authorization_pass_path>authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <client_buffer><disabled>no</disabled><queue_size>5000</queue_size><events_per_second>100</events_per_second></client_buffer>
  {channels}
  <localfile><location>C:\SIEM-Audit\Password\logs\password-audit-*.jsonl</location><log_format>json</log_format><only-future-events>no</only-future-events></localfile>
  <localfile><location>C:\SIEM-Audit\USB\logs\usb-storage-*.jsonl</location><log_format>json</log_format><only-future-events>no</only-future-events></localfile>
  <syscheck>
    <disabled>no</disabled><frequency>43200</frequency><scan_on_start>yes</scan_on_start>
    <directories check_all="yes" realtime="yes">C:\SIEM-Audit\Baseline</directories>
    <directories check_all="yes" realtime="yes">%WINDIR%\System32\drivers\etc</directories>
  </syscheck>
  <wodle name="syscollector"><disabled>no</disabled><interval>1h</interval><scan_on_start>yes</scan_on_start>
    <hardware>yes</hardware><os>yes</os><network>yes</network><packages>yes</packages>
    <ports all="no">no</ports><processes>no</processes></wodle>
  <active-response><disabled>yes</disabled></active-response>
</ossec_config>"""
    ET.fromstring(xml)
    (dest / "ossec.conf").write_text(xml + "\n", encoding="utf8", newline="\r\n")
    install = (
        (BASE / "enroll.cmd.in")
        .read_text()
        .replace("@MODE@", args.platform)
        .replace("@DAYS@", str(args.threshold))
    )
    release = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch("[0-9A-Za-z.-]{1,48}", release):
        raise ValueError("Номер версии")
    install = install.replace("@VERSION@", release).replace("@AGENT@", version)
    (dest / "enroll.cmd").write_text(install, encoding="ascii", newline="\r\n")
    (dest / "SHA256SUMS").write_text(
        "".join(
            sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
            for p in sorted(dest.iterdir())
            if p.name != "enrollment.sec"
        ),
        encoding="ascii",
        newline="\n",
    )
    if args.enrollment_file:
        (dest / "enrollment.sec").write_bytes(token.encode() + b"\n")
        (dest / "enrollment.sec").chmod(0o600)
    return dest


def main():
    p = ArgumentParser(description=__doc__)
    for name in ("server", "name", "destination", "media", "ca"):
        p.add_argument("--" + name, required=True)
    p.add_argument(
        "--enrollment-file",
        help="Private file only. Omit and supply enrollment.sec separately for public media.",
    )
    p.add_argument("--platform", choices=["xp", "win7", "modern"], required=True)
    p.add_argument("--port", type=int, default=1514)
    p.add_argument("--enroll", type=int, default=1515)
    p.add_argument("--threshold", type=int, default=60)
    print(prepare(p.parse_args()))


if __name__ == "__main__":
    main()
