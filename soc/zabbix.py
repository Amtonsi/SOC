"""Zabbix 7.0 API. No monitoring targets are discovered or scanned automatically."""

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
            if str(e).startswith(("user.login -32602 ", "user.login -32500 ")) and "password" in str(e).lower():
                return True
            raise
        raise RuntimeError("Заводская учётная запись Zabbix активна")


def samples():
    with Zabbix() as z:
        z.login("soc-reader", key("zreader"))
        hosts = z.call(
            "host.get",
            output=["hostid", "name", "host", "status"],
            selectInterfaces=["type", "available", "ip", "dns"],
            monitored_hosts=True,
        )
        for h in hosts:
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
