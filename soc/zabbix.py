"""Zabbix 7.0 API. Device discovery consumes only local stream metadata on the SOC sensor."""

import json
import re

import httpx

from .settings import key, site


class RPCError(Exception):
    pass


class Zabbix:
    def __init__(self):
        self.client = httpx.Client(timeout=12, trust_env=False)
        self.token = None

    def call(self, method, **params):
        headers = {"Authorization": "Bearer " + self.token} if self.token else {}
        r = self.client.post(
            "http://zabbix-web:8080/api_jsonrpc.php",
            headers=headers,
            json=dict(jsonrpc="2.0", method=method, params=params, id=1),
        )
        r.raise_for_status()
        data = r.json()
        if "error" in data:
            e = data["error"]
            raise RPCError(method + " " + str(e["code"]) + " " + e.get("data", "")[:160])
        return data["result"]

    def login(self, name, pw):
        self.token = None
        self.token = self.call("user.login", username=name, password=pw)
        return self.token

    def logout(self):
        if self.token:
            try:
                self.call("user.logout")
            except Exception:
                pass
            self.token = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.logout()
        self.client.close()


def initialize(rotate=False, first=False):
    c = site()
    with Zabbix() as z:
        version = z.call("apiinfo.version")
        if not version.startswith("7.0."):
            raise RuntimeError("Ветка Zabbix")
        login = c["zabbix_login"]
        try:
            z.login(login, key("zadmin"))
        except RPCError:
            if not first:
                raise
            # Only the private, freshly initialized DB can be bootstrapped.
            z.login("Admin", "zabbix")
            z.call("user.update", userid="1", username=login, passwd=key("zadmin"), current_passwd="zabbix")
            z.logout()
            z.login(login, key("zadmin"))
        name = "SOC read only"
        groups = z.call("usergroup.get", filter={"name": name}, output=["usrgrpid"])
        group = (
            groups[0]["usrgrpid"]
            if groups
            else z.call("usergroup.create", name=name, hostgroup_rights=[{"id": "4", "permission": 2}])[
                "usrgrpids"
            ][0]
        )
        readers = z.call("user.get", filter={"username": "soc-reader"}, output=["userid"])
        if not readers:
            z.call(
                "user.create",
                username="soc-reader",
                passwd=key("zreader"),
                roleid="1",
                usrgrps=[{"usrgrpid": group}],
            )
        elif rotate:
            z.call("user.update", userid=readers[0]["userid"], passwd=key("zreader"))
        if first:
            # Point the built-in Zabbix server item set to a dedicated, nonprivileged Agent 2.
            ifaces = z.call("hostinterface.get", hostids=["10084"], output="extend")
            for iface in ifaces:
                if iface["type"] == "1" and iface["ip"] == "127.0.0.1":
                    z.call("hostinterface.update", interfaceid=iface["interfaceid"], useip=0, dns="agent")
            z.call("authentication.update", http_auth_enabled=1, http_login_form=1, http_case_sensitive=1)
            z.call("user.update", userid="2", usrgrps=[{"usrgrpid": "9"}])
            z.call(
                "housekeeping.update",
                hk_history_global=1,
                hk_history_mode=1,
                hk_history=str(c["retention_days"]) + "d",
            )
        sensors(z)
        z.logout()
        z.login("soc-reader", key("zreader"))
        hosts = z.call("host.get", output=["hostid"])
        if not hosts:
            raise RuntimeError("Нет доступа к группе Zabbix servers")
        print("Zabbix", version, "admin and scoped reader accepted, visible hosts", len(hosts))


def check_default():
    with Zabbix() as z:
        try:
            z.login("Admin", "zabbix")
        except RPCError as e:
            if (
                str(e).startswith(("user.login -32602 ", "user.login -32500 "))
                and "password" in str(e).lower()
            ):
                return True
            raise
        raise RuntimeError("Заводская учётная запись Zabbix активна")


def samples():
    with Zabbix() as z:
        z.login("soc-reader", key("zreader"))
        hosts = z.call(
            "host.get",
            output=["hostid", "name", "host", "status", "flags"],
            selectInterfaces=["type", "available", "ip", "dns"],
            monitored_hosts=True,
        )
        streams = [h for h in hosts if h.get("flags") == "4" and h["host"].startswith("SOC.Stream.")]
        for i in range(0, len(streams), 200):
            group = streams[i : i + 200]
            data = z.call(
                "item.get",
                hostids=[h["hostid"] for h in group],
                monitored=True,
                filter={"key_": STREAM_KEY},
                output=["hostid", "key_", "name", "lastclock", "lastvalue", "units", "state"],
            )
            for h in group:
                useful = [
                    m
                    for m in data
                    if m["hostid"] == h["hostid"] and m["state"] == "0" and int(m["lastclock"]) > 0
                ]
                point = useful[0] if useful else {}
                yield dict(
                    hostid=h["hostid"],
                    host=h["host"],
                    name=h["name"],
                    flags="4",
                    interfaces=[],
                    available=None,
                    metrics=useful,
                    problems=[],
                    lastclock=int(point["lastclock"]) if point else None,
                    stream={"0": "ожидание", "1": "данные поступают", "2": "перерыв", "3": "отключён"}.get(
                        str(point.get("lastvalue")), "ожидание показаний"
                    ),
                )
        for h in hosts:
            if h["host"].startswith("SOC.Stream."):
                continue
            hid = h["hostid"]
            items = z.call(
                "item.get",
                hostids=[hid],
                monitored=True,
                output=["key_", "name", "lastclock", "lastvalue", "units", "state"],
                search={
                    "key_": [
                        "system.cpu.util",
                        "vm.memory.size",
                        "vfs.fs.size",
                        "agent.ping",
                        "net.if.in",
                        "net.if.out",
                        "service.info",
                        "net.tcp.service",
                        "system.uptime",
                        "vfs.file.contents[/monitor/",
                    ]
                },
                searchByAny=True,
                limit=256,
            )
            alarms = z.call(
                "trigger.get",
                hostids=[hid],
                monitored=True,
                only_true=True,
                filter={"value": 1},
                output=["triggerid", "description", "priority", "lastchange"],
                limit=64,
            )
            useful = [i for i in items if i["state"] == "0" and int(i["lastclock"]) > 0]
            status = [x["available"] for x in h["interfaces"]]
            yield {
                "hostid": hid,
                "host": h["host"],
                "name": h["name"],
                "interfaces": h["interfaces"],
                "available": False if status and set(status) == {"2"} else True if "1" in status else None,
                "metrics": useful,
                "problems": alarms,
                "lastclock": max((int(x["lastclock"]) for x in useful), default=None),
            }


def sensors(z):
    host = z.call("host.get", hostids=["10084"], output=["host"], selectInterfaces=["interfaceid", "type"])
    if not host:
        return
    iface = next(i["interfaceid"] for i in host[0]["interfaces"] if i["type"] == "1")
    if "zabbix" in site()["sources"]:
        discovery(z, iface)
    for k, label, threshold in [
        ("failures", "Сбои служб SIEM", 0),
        ("pending", "Очередь индексирования SIEM", 500),
        ("disk", "Свободное место SIEM, %", -15),
        ("certificate", "Срок TLS SIEM, суток", -30),
        ("syslog", "Очередь Syslog", 1000),
    ]:
        code = "vfs.file.contents[/monitor/worker-" + k + "]"
        items = z.call("item.get", hostids=["10084"], filter={"key_": code}, output=["itemid"])
        if not items:
            z.call(
                "item.create",
                name=label,
                key_=code,
                hostid="10084",
                type=0,
                value_type=3,
                interfaceid=iface,
                delay="1m",
            )
        path = "/" + host[0]["host"] + "/" + code
        title = "SOC · " + label
        if not z.call("trigger.get", hostids=["10084"], filter={"description": title}, output=["triggerid"]):
            z.call(
                "trigger.create",
                description=title,
                priority=3,
                expression="last("
                + path
                + ")"
                + ("<" if threshold < 0 else ">")
                + str(abs(threshold))
                + " or nodata("
                + path
                + ",5m)=1",
            )


DISCOVERY_KEY = "vfs.file.contents[/monitor/soc-streams.json]"
STREAM_KEY = "vfs.file.contents[/monitor/soc-stream-{$SOC.AID}]"
TEMPLATE = "SOC Stream"
PROTOTYPE = "SOC.Stream.{#SOCID}"


def discovery(z, iface):
    """Native LLD over Agent 2 in Docker. Neither the rule nor the template queries an endpoint."""
    template = z.call("template.get", filter={"host": TEMPLATE}, output=["templateid"])
    if template:
        tid = template[0]["templateid"]
    else:
        groups = z.call("templategroup.get", filter={"name": "SOC"}, output=["groupid"])
        gid = groups[0]["groupid"] if groups else z.call("templategroup.create", name="SOC")["groupids"][0]
        tid = z.call(
            "template.create",
            host=TEMPLATE,
            groups=[{"groupid": gid}],
            description="Контроль потока по локальному состоянию SOC. Без опроса устройств.",
        )["templateids"][0]
    items = z.call("item.get", templateids=[tid], output=["itemid", "type", "key_"])
    if any(x["key_"] != STREAM_KEY or x["type"] != "0" for x in items):
        raise ValueError("Изменён шаблон контроля потока Zabbix")
    if not items:
        z.call(
            "item.create",
            hostid=tid,
            type=0,
            value_type=3,
            key_=STREAM_KEY,
            delay="1m",
            name="SOC · Поступление данных",
            description="0 ожидается, 1 поступает, 2 перерыв, 3 отключено в SOC. Это состояние потока данных.",
        )
    rules = z.call("discoveryrule.get", hostids=["10084"], filter={"key_": DISCOVERY_KEY}, output=["itemid"])
    ruleid = (
        rules[0]["itemid"]
        if rules
        else z.call(
            "discoveryrule.create",
            hostid="10084",
            name="SOC · Источники событий",
            key_=DISCOVERY_KEY,
            type=0,
            interfaceid=iface,
            delay="1m",
            lifetime_type=1,
            enabled_lifetime_type=1,
        )["itemids"][0]
    )
    existing = z.call(
        "hostprototype.get",
        discoveryids=[ruleid],
        filter={"host": PROTOTYPE},
        output=["hostid", "custom_interfaces"],
        selectTemplates=["templateid"],
        selectMacros=["macro", "value"],
    )
    if not existing:
        z.call(
            "hostprototype.create",
            host=PROTOTYPE,
            name="SOC · Поток {#SOCID}",
            ruleid=ruleid,
            groupLinks=[{"groupid": "4"}],
            templates=[{"templateid": tid}],
            macros=[{"macro": "{$SOC.AID}", "value": "{#SOCID}"}],
            custom_interfaces=0,
        )
    elif (
        len(existing) != 1
        or existing[0]["custom_interfaces"] != "0"
        or [t["templateid"] for t in existing[0]["templates"]] != [tid]
        or not any(m["macro"] == "{$SOC.AID}" and m.get("value") == "{#SOCID}" for m in existing[0]["macros"])
    ):
        raise ValueError("Проверьте прототип узла SOC в Zabbix")


def export_streams(db, folder):
    """Publish bounded numeric state and generated IDs. No payload, reported name, shell command or host IP target."""

    def changed(name, value):
        final = folder / name
        if final.is_file() and final.read_bytes() == value:
            return
        tmp = folder / ("." + name + ".next")
        tmp.write_bytes(value)
        tmp.chmod(0o640)
        tmp.replace(final)

    rows = db.execute(
        """SELECT a.id,b.family,a.enabled,a.expected, s.received,s.status,
           extract(epoch from (now()-coalesce(s.received,a.created))) AS age
        FROM device_binding b JOIN asset a ON a.id=b.asset
        LEFT JOIN LATERAL (
            SELECT received, data->>'status' AS status FROM state
            WHERE asset=a.id AND NOT synthetic AND (
                (b.family='syslog' AND source IN ('syslog','cisco') AND subject='last') OR
                (b.family='wazuh' AND source='agent' AND subject='connection'))
            ORDER BY received DESC LIMIT 1) s ON true WHERE NOT b.synthetic ORDER BY a.id"""
    ).fetchall()
    entries = []
    for r in rows:
        aid = r["id"]
        if not re.fullmatch(r"(?:net-[0-9.]{7,15}|arm-[0-9]{3,8})", aid):
            raise ValueError("Неожиданный идентификатор динамического источника")
        agent = r["family"] == "wazuh"
        limits = r["expected"]
        threshold = limits.get("agent", 300) if agent else limits.get("cisco", limits.get("syslog", 86400))
        if not r["enabled"]:
            status = 3
        elif r["age"] > threshold:
            status = 2
        elif not r["received"] or agent and r["status"] in ("pending", "never_connected"):
            status = 0
        elif agent and r["status"] != "active":
            status = 2
        else:
            status = 1
        changed("soc-stream-" + aid, (str(status) + "\n").encode())
        entries.append({"{#SOCID}": aid})
    changed("soc-streams.json", json.dumps(entries, separators=(",", ":")).encode())
    return len(entries)
