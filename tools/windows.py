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


# Only the stock group shipped by the pinned manager is eligible. Custom groups can
# include private configuration and must never be embedded by this code path.
XP_GROUP = "default-xp-4.14.12.mg"
XP_GROUP_SHA256 = "2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef"
XP_LIMIT = 1024 * 1024


def xp_files(payload):
    """Reproduce OS_TEXT expansion on XP without depending on ReplaceFileW."""
    invalid = "Ожидается неизменённая группа default из Wazuh Manager 4.14.12"
    if len(payload) > XP_LIMIT or sha256(payload).hexdigest() != XP_GROUP_SHA256:
        raise ValueError(invalid)
    if not payload.startswith(b"#default\n") or any(c in payload for c in (b"\0", b"\x1a", b"\r")):
        raise ValueError(invalid)
    parts = {}
    names = set()
    pos = len(b"#default\n")
    while pos < len(payload):
        header, sep, _ = payload[pos : pos + 160].partition(b"\n")
        m = re.fullmatch(rb"!([0-9]{1,7}) (ar\.conf|agent\.conf|[A-Za-z0-9_-]{1,80}\.txt)", header)
        if not sep or not m or len(parts) >= 32:
            raise ValueError(invalid)
        name = m[2].decode("ascii")
        pos += len(header) + 1
        end = pos + int(m[1])
        if end > len(payload) or name.lower() in names:
            raise ValueError(invalid)
        parts[name] = payload[pos:end].replace(b"\n", b"\r\n")
        names.add(name.lower())
        pos = end
    if not {"ar.conf", "agent.conf"} <= names:
        raise ValueError(invalid)
    # Only install the file used by the manager for comparison after all members.
    parts["merged.mg"] = payload.replace(b"\n", b"\r\n")
    return parts


def xp_install(source, dest):
    if source is None:
        return "echo WARNING: No stock XP group. Verify shared configuration manually."
    if source.is_symlink() or not source.is_file():
        raise ValueError("Недопустимый комплект группы XP")
    with source.open("rb") as stream:
        files = xp_files(stream.read(XP_LIMIT + 1))
    checks = []
    copies = [
        r'if not exist "%DEST%\shared\" mkdir "%DEST%\shared"',
        r'if not exist "%DEST%\shared\" exit /b 38',
    ]
    for name, body in files.items():
        packaged = "group-" + name
        (dest / packaged).write_bytes(body)
        checks.append(f'if not exist "%SRC%{packaged}" exit /b 37')
        copies.append(rf'copy /y /b "%SRC%{packaged}" "%DEST%\shared\{name}" >nul || exit /b 39')
    return "\n".join(checks + copies)


def prepare(args, *, personal=False):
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
    if args.media or not personal:
        binary = Path(args.media) / name
        if sha256(binary.read_bytes()).hexdigest() != expected["sha256"]:
            raise ValueError("Неверная сумма MSI")
        shutil.copyfile(binary, dest / "agent.msi")
    if not personal:
        shutil.copyfile(args.ca, dest / "soc-ca.pem")
    elif args.enrollment_file:
        raise ValueError("Для индивидуального профиля используется только ключ агента")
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
    if personal:
        xml = re.sub(
            r"<enrollment>.*?</enrollment>",
            "<enrollment><enabled>no</enabled></enrollment>",
            xml,
            count=1,
            flags=re.S,
        )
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
    install = install.replace("@PAYLOAD@", "client.keys" if personal else "enrollment.sec")
    install = install.replace("@TARGET@", "client.keys" if personal else "authd.pass")
    install = install.replace(
        "@CA@", "" if personal else r'copy /y "%SRC%soc-ca.pem" "%DEST%\soc-ca.pem" >nul || exit /b 18'
    )
    group = getattr(args, "xp_group", None)
    install = install.replace("@GROUP@", xp_install(Path(group) if group else None, dest) if xp else "")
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
    p.add_argument("--xp-group", help="Штатная группа default-xp-4.14.12.mg с сервера SOC, только для XP")
    p.add_argument("--platform", choices=["xp", "win7", "modern"], required=True)
    p.add_argument("--port", type=int, default=1514)
    p.add_argument("--enroll", type=int, default=1515)
    p.add_argument("--threshold", type=int, default=60)
    print(prepare(p.parse_args()))


if __name__ == "__main__":
    main()
