"""One-shot verification of the specific SOC 0.1.5 recovery fixture. Windows only."""

import argparse
import hashlib
import json
import re
import shlex
import time
import uuid
from getpass import getpass
from pathlib import Path

from .safebox import session, stage, verify

SOURCE = "a896a089fef8f1111bd41afebcc989206776b73ffc8682aaabbfa3ca145f0d4e"
HOST = "10.77.40.51"
GUEST = "soc51"
CHECK = """set -euo pipefail
umask 077
[[ $(hostname) = soc51 && $(cat /sys/class/net/ens160/address) = 00:50:56:30:42:61 ]]
test "$(cat /opt/soc/VERSION)" = 0.1.5
test ! -e /etc/soc; test ! -e /var/lib/soc; test ! -e /var/lib/soc-lab-volatile
test -z "$(ip -4 route show default; ip -6 route show default)"
test -z "$(docker ps -aq)"
test -z "$(docker image ls -aq)"
test "$(getenforce)" = Enforcing
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
"""


def validate_vmx(text):
    fields = {}
    expected = {
        "displayname": "SOC QA recovery 0.1.5",
        "ethernet0.connectiontype": "hostonly",
        "ethernet0.address": "00:50:56:30:42:61",
        "ethernet0.present": "TRUE",
        "sata0:0.mode": "independent-nonpersistent",
        "sata0:0.filename": "soc.vmdk",
        "serial0.filetype": "file",
        "serial0.filename": "serial.txt",
    }
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip().strip('"')
        if key in fields:
            raise ValueError("Duplicate VMX property")
        fields[key] = val
        if (
            key.endswith(".filename")
            and val.lower().endswith(".vmdk")
            and key != "sata0:0.filename"
        ):
            raise ValueError("Unexpected second disk")
        if (
            re.fullmatch(r"ethernet[0-9]+\.present", key)
            and key != "ethernet0.present"
            and val.upper() == "TRUE"
        ):
            raise ValueError("Unexpected interface")
    if any(fields.get(key) != value for key, value in expected.items()):
        raise ValueError("Not the disposable SOC recovery lab")
    if not re.fullmatch(
        r"\.\\soc\.vmdk\.REDO_[a-z0-9]+", fields.get("sata0:0.redo", "")
    ):
        raise ValueError("Missing active redo disk")


def parse_console(text, boot, kind):
    prefix = f"SOCQA {uuid.UUID(boot)} {kind} "
    return [
        line
        for line in text.splitlines()
        if line.startswith(prefix)
        and re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ [a-zA-Z0-9=:./_ -]{1,220}",
            line[len(prefix) :],
        )
    ]


def validate_disk(folder):
    if folder.resolve() != folder:
        raise ValueError("Direct VM directory required")
    validate_vmx((folder / "soc.vmx").read_text(encoding="utf-8-sig"))
    log = (folder / "vmware.log").read_text(encoding="utf8", errors="replace")
    if not any(
        "DISK: OPEN sata0:0" in line and "independent-nonpersistent" in line
        for line in log.splitlines()
    ):
        raise ValueError("VMware did not confirm the selected disk mode")
    if not any(folder.glob("*.REDO_*")):
        raise ValueError("No temporary disk layer")


def send(c, cmd, data=b""):
    with c.get_transport().open_session(timeout=15) as ch:
        ch.settimeout(60)
        ch.exec_command("sudo -n /bin/bash -ec " + shlex.quote(CHECK + cmd))
        if data:
            ch.sendall(data)
        ch.shutdown_write()
        body = ch.makefile("rb").read()
        if ch.recv_exit_status() != 0:
            raise RuntimeError("Recovery host preflight failed")
        return body.decode().strip()


def upload(c, name, data, mode):
    if name not in {
        "isolate.sh",
        "verify.sh",
        "client.py",
        "operator.json",
    } or mode not in (600, 700):
        raise ValueError("Unknown input")
    loc = "/run/soc-dr/" + name
    digest = hashlib.sha256(data).hexdigest()
    send(
        c,
        f"""test "$(stat -c '%u:%a' /run/soc-dr)" = 0:700
test ! -e {loc}
set -C
cat > {loc}
chmod {mode} {loc}
test "$(sha256sum < {loc} | cut -d ' ' -f 1)" = {digest}
""",
        data,
    )


def run_test(
    c,
    vm,
    kind,
    box=None,
    pin=None,
    login=None,
    isolation=None,
    *,
    read_password=getpass,
):
    validate_disk(vm)
    src = Path(__file__).parent
    boot = str(
        uuid.UUID(send(c, "test ! -e /run/soc-dr; cat /proc/sys/kernel/random/boot_id"))
    )
    if kind == "isolation":
        send(c, "mkdir -m700 /run/soc-dr")
        mode = "--isolation-test"
    elif kind == "recovery":
        if not isolation or not login:
            raise ValueError(
                "Supply the earlier isolation boot ID and the operator name"
            )
        proof = parse_console(
            (vm / "serial.txt").read_text("utf8", errors="replace"),
            isolation,
            "isolation",
        )
        if (
            isolation == boot
            or not proof
            or not proof[-1].endswith("PASS stage=final-isolation")
        ):
            raise ValueError(
                "Require the prior clean isolation test and a new cold boot"
            )
        account = json.dumps(
            {"login": login, "password": read_password("SOC > ")}
        ).encode()
        stage(c, GUEST, verify(box, pin, SOURCE), SOURCE)
        upload(c, "verify.sh", (src / "verify_restore.sh").read_bytes(), 700)
        upload(c, "client.py", (src / "check_client.py").read_bytes(), 600)
        send(c, "bash -n /run/soc-dr/verify.sh")
        upload(c, "operator.json", account, 600)
        mode = "--verify-copy"
    else:
        raise ValueError("Unknown action")
    upload(c, "isolate.sh", (src / "isolate.sh").read_bytes(), 700)
    send(c, "bash -n /run/soc-dr/isolate.sh")
    validate_disk(vm)
    send(
        c,
        "systemd-run --no-block --collect --unit=soc-dr-now /bin/bash /run/soc-dr/isolate.sh "
        + mode,
    )
    return boot


def wait_console(vm, boot, kind):
    until = time.monotonic() + 1800
    length = 0
    while time.monotonic() < until:
        records = parse_console(
            (vm / "serial.txt").read_text("utf8", errors="replace"), boot, kind
        )
        for line in records[length:]:
            print(line, flush=True)
        length = len(records)
        if records and " FAIL stage=" in records[-1]:
            raise RuntimeError(
                "Test failed. Verify power-off and redo discard before continuing"
            )
        if (
            records
            and " PASS stage=final-isolation" in records[-1]
            and not (vm / "soc.vmx.lck").exists()
            and not any(vm.glob("*.REDO_*"))
        ):
            print("VM unlocked, no residual redo files")
            return
        time.sleep(5)
    raise TimeoutError("Check the VM and serial log")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--disposable-guest-will-power-off", action="store_true", required=True
    )
    p.add_argument("--vm", type=Path, required=True)
    p.add_argument("--identity", type=Path, required=True)
    p.add_argument("--host-keys", type=Path, required=True)
    p.set_defaults(
        ip=HOST,
        hostname=GUEST,
        box=None,
        sealed_sha=None,
        login=None,
        isolation_boot=None,
    )
    actions = p.add_subparsers(dest="kind", required=True)
    actions.add_parser("isolation")
    recovery = actions.add_parser("recovery")
    recovery.add_argument("--box", type=Path, required=True)
    recovery.add_argument("--sealed-sha", required=True)
    recovery.add_argument("--login", required=True)
    recovery.add_argument("--isolation-boot", required=True)
    args = p.parse_args()
    with session(args) as c:
        boot = run_test(
            c,
            args.vm,
            args.kind,
            args.box,
            args.sealed_sha,
            args.login,
            args.isolation_boot,
        )
    print("QA boot", boot, flush=True)
    wait_console(args.vm, boot, args.kind)


if __name__ == "__main__":
    main()
