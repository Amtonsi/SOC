"""Coordinated rotation using a cold rollback point on a single dedicated server."""

import time
from pathlib import Path

from .checks import code_id, complete, health
from .common import KEYS, audit, check, dc, dump, release_image, sha, state
from .deployment import confirm, recreate, start_all, supplied
from .provision import credentials, keys
from .snapshot import backup

GROUPS = {
    "database": (("pgmaint", "soc", "zabbix"), ("db", "soc", "worker", "receiver", "zabbix", "zabbix-web")),
    "registration": (("enrollment",), ("wazuh.manager",)),
    "manager": (
        ("manager", "agentreader", "registrar", "wadmin"),
        ("soc", "worker", "wazuh.manager", "wazuh.dashboard"),
    ),
    "indexer": (
        ("indexer", "shipper", "dashboard"),
        ("edge", "wazuh.dashboard", "wazuh.indexer", "wazuh.manager", "worker"),
    ),
    "zabbix": (("zreader", "zadmin", "ingest"), ("edge", "worker")),
}
# Run the vendor utility with the TLS name and the expected single-node cluster.
# Only managed internal users are changed. Never overwrite roles or tenants.
SECURITYADMIN = r"""
set -eu
cd /usr/share/wazuh-indexer
export OPENSEARCH_JAVA_HOME=$PWD/jdk
umask 077
f=$(mktemp /tmp/soc-users-XXXXXXXX.yml)
trap 'rm -f -- "$f"' EXIT
cat > "$f"
./plugins/opensearch-security/tools/securityadmin.sh -h wazuh.indexer -p 9200 -cn wazuh-cluster \
 -cacert config/certs/root-ca.pem -cert config/certs/admin.pem -key config/certs/admin-key.pem \
 -f "$f" -t internalusers
"""


def rotate(args, c):
    prior = state()
    check(
        prior["image"] == release_image() and prior["deployment"] == code_id(),
        "Выполните ротацию из установленной версии",
    )
    groups = list(GROUPS) if args.scope == "all" else [args.scope]
    names = {n for g in groups for n in GROUPS[g][0]}
    services = {s for g in groups for s in GROUPS[g][1]}
    values = supplied(args.secrets_file)
    check(set(values) <= names, "Указаны ключи за пределами области ротации")
    old = credentials({})
    new = credentials(values, names)
    check(not any(new[n] in old.values() for n in names), "Запрещено повторное использование прежних паролей")
    print("Ротация", groups, "· перерыв в обслуживании · обязательная холодная копия")
    if "registration" in groups:
        print(
            "Перевыпустите неиспользованные комплекты регистрации. Зарегистрированные агенты сохранят свои ключи."
        )
    confirm(args, "Сменить служебные секреты")
    rollback = backup(args.backup_dir, prior)
    digest = sha(rollback)
    audit("rotate.start", groups=groups, backup=digest)
    try:
        # Keep the backing APIs available until they have accepted the new secrets.
        dc("stop", "-t", "60", "edge", "soc", "worker", "receiver")
        if "wazuh.dashboard" in services:
            dc("stop", "-t", "60", "wazuh.dashboard")
        job = ("run", "--rm", "--no-deps", "-T", "setup", "python", "-m", "soc.rotation")
        dc(*job, "apply", stdin=dump({n: new[n] for n in names}))
        if "wazuh.manager" in services:
            dc("stop", "-t", "60", "wazuh.manager")
        if "db" in services:
            dc("stop", "-t", "60", "zabbix", "zabbix-web")
        keys(new, prior["image"])
        if "indexer" in groups:
            # The existing indexer mount refers to the previous inode. Use a private pipe.
            dc(
                "exec",
                "-T",
                "wazuh.indexer",
                "bash",
                "-c",
                SECURITYADMIN,
                stdin=(KEYS / "internal_users.yml").read_text(),
                quiet=True,
                timeout=120,
            )
        started = time.time()
        recreate(services)
        start_all("--no-recreate")
        health(c, 420, started)
        if "registration" in groups:
            check(
                sha(KEYS / "enrollment") == sha(Path(c["data"]) / "wetc/authd.pass"),
                "Регистрационный секрет не применён",
            )
            print("Новый секрет регистрации применён")
        dc(*job, "retired", stdin=dump({n: old[n] for n in names}))
    except BaseException:
        # Reverting credentials alone could leave backend databases inconsistent.
        # Keep the full rollback point intact and close publication until recovery.
        dc("stop", "-t", "30", "edge", required=False)
        audit("rotate.interrupted", groups=groups, backup=digest)
        print("Ротация прервана. Восстановите проверенную копию", rollback, "SHA-256", digest)
        raise
    complete(c, prior["image"])
    audit("rotate.ok", groups=groups)
    print("Ротация проверена", groups)
