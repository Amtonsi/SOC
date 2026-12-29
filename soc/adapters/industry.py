"""Passive vendor, monitoring and generic adapters."""

import re
from ipaddress import ip_address

from . import Event, Invalid, adapter, boolean, exchange, number, only


def ip(text):
    try:
        return str(ip_address(str(text)))
    except ValueError:
        return None


def peer(line, key):
    # IOS "src ..." and ASA "for interface:ip/port ... to interface:ip/port" formats.
    m = re.search(
        r"\b(?:" + key + r")\s+(?:([\w.-]+):)?(\d{1,3}(?:\.\d{1,3}){3})(?:[/\(](\d+)|\s*\((\d+)\))?",
        line,
        re.I,
    )
    if not m:
        return None, None, None
    return ip(m[2]), number(m[3] or m[4]), m[1]


def flow_fields(d, k, line):
    d["action"] = k
    proto = re.search(r"\b(tcp|udp|icmp6?|esp|gre|ip)\b", line, re.I)
    if proto:
        d["protocol"] = proto[1].lower()
    if d.get("protocol") in ("icmp", "icmp6"):
        # In ACL records the two bracketed numbers are type and code.
        # ASA connection IDs and echo identifiers are not TCP or UDP ports.
        if d["code"] == "106100":
            for name, f in [("sport", "icmp_type"), ("dport", "icmp_code")]:
                if d.get(name) is not None:
                    d[f] = d[name]
        detail = re.search(r"\btype\s+(\d+)[,\s]+code\s+(\d+)", line, re.I)
        if detail:
            d.update(icmp_type=int(detail[1]), icmp_code=int(detail[2]))
        for name in ("sport", "dport"):
            d.pop(name, None)
    for field in ("sport", "dport"):
        if d.get(field) is not None and not 0 <= d[field] <= 65535:
            raise Invalid("Неверный номер порта")


@adapter("cisco")
def cisco(raw):
    line = raw if isinstance(raw, str) else raw.get("message") or raw.get("full_log", "")
    match = re.search(r"%(ASA|FTD|PIX)-(\d)-(\d{6}):\s*(.*)", line, re.I)
    if not match:
        ios = re.search(r"%([A-Za-z0-9_]+)-(\d)-([A-Z0-9_]+):\s*(.*)", line)
        if not ios:
            raise Invalid("Идентификатор сообщения Cisco")
        code = ios[1] + "-" + ios[3]
        d = {"code": code, "description": ios[4], "level": int(ios[2])}
        if "CONFIG" in code:
            k = "config"
        elif "LOGIN" in code or "AUTH" in code:
            k = "admin"
        elif "IPACCESSLOG" in code:
            k = "deny" if "denied" in line.lower() else "allow" if "permitted" in line.lower() else "acl"
        elif "UPDOWN" in code:
            k = "link"
        else:
            k = "ios"
        flow = re.search(
            r"(\d+\.\d+\.\d+\.\d+)(?:\((\d+)\))?\s*->\s*(\d+\.\d+\.\d+\.\d+)(?:\((\d+)\))?", line
        )
        if flow:
            d.update(src=ip(flow[1]), dst=ip(flow[3]), sport=number(flow[2]), dport=number(flow[4]))
        acl = re.search(r"\blist\s+(\S+)\s+(?:denied|permitted)\b", ios[4], re.I)
        if acl:
            d["acl"] = acl[1]
        link = re.search(r"\bInterface\s+([^,\s]+),?\s+changed state to\s+([\w ]+)", ios[4], re.I)
        if link:
            d.update(interface=link[1], state=link[2].lower().strip())
        flow_fields(d, k, ios[4])
        return Event("network." + k, "Cisco IOS · " + code, d, d.get("src") or d.get("interface") or "", 3)
    _, level, code, msg = match.groups()
    d = {"code": code, "level": int(level), "description": msg[:4096]}
    acl = re.search(r'(?:access-(?:group|list)|ACL)\s+"?([^"\s;,]+)', msg, re.I)
    if acl:
        d["acl"] = acl[1]
    d["src"], d["sport"], d["from_if"] = peer(msg, "src|for|from")
    d["dst"], d["dport"], d["to_if"] = peer(msg, "dst|to")
    if code in ("302020", "302021"):
        # ASA reports local/global addresses separately for ICMP.
        faddr, _, _ = peer(msg, "faddr")
        laddr, _, _ = peer(msg, "laddr")
        d.update(remote=faddr, local=laddr)
        if code == "302020" and ("inbound" in msg.lower() or "outbound" in msg.lower()):
            d["src"], d["dst"] = (faddr, laddr) if "inbound" in msg.lower() else (laddr, faddr)
    acl_pair = re.search(
        r"(\S+?)[/:](\d+(?:\.\d+){3})(?:\((\d+)\)|/(\d+))?\s+(?:->|to)\s+(\S+?)[/:](\d+(?:\.\d+){3})(?:\((\d+)\)|/(\d+))?",
        msg,
    )
    if acl_pair and not (d["src"] and d["dst"]):
        a = acl_pair
        d.update(
            src=ip(a[2]),
            sport=number(a[3] or a[4]),
            from_if=a[1],
            dst=ip(a[6]),
            dport=number(a[7] or a[8]),
            to_if=a[5],
        )
    # In ASA 'Built outbound ... for outside:remote to inside:local' the local initiator is second.
    if code in ("302013", "302015") and re.search(r"Built outbound", msg, re.I):
        for a, b in [("src", "dst"), ("sport", "dport"), ("from_if", "to_if")]:
            d[a], d[b] = d[b], d[a]
    if code == "106100":
        k = (
            "allow"
            if re.search(r"\bpermitted\b", msg, re.I)
            else "deny"
            if re.search(r"\bdenied\b", msg, re.I)
            else "acl"
        )
    elif code in (
        "106001",
        "106002",
        "106006",
        "106007",
        "106010",
        "106014",
        "106015",
        "106023",
        "106100",
        "313001",
        "313004",
    ):
        k = "deny"
    elif code in ("302013", "302015", "302020"):
        k = "allow"
    elif code in ("302014", "302016", "302021"):
        k = "end"
    elif code in ("111001", "111003", "111004", "111005", "111007", "111008", "111009", "111010", "111011"):
        k = "config"
    elif code.startswith(("713", "715", "716", "722", "724", "750")) or code in ("113019", "113039"):
        k = "vpn"
    elif code.startswith(("605", "611", "113", "315")):
        k = "admin"
    else:
        k = "asa"
    flow_fields(d, k, msg)
    title = {
        "deny": "Запрет ACL",
        "allow": "Разрешённый трафик",
        "config": "Команда или изменение",
        "end": "Завершение сеанса",
        "admin": "Административный доступ",
        "vpn": "Сеанс VPN",
        "acl": "Событие ACL",
        "asa": "Сообщение ASA",
    }[k]
    return Event(
        "network." + k,
        f"ASA {code} · {title}",
        d,
        d.get("src") or "",
        3 if k in ("deny", "config", "admin") else 4,
    )


@adapter("kaspersky")
def kaspersky(raw):
    if isinstance(raw, str):
        # Prefer the structured element. Free text must not override structured identities.
        sd = re.search(r"\[(?:Kaspersky|KSC|event)(?:@\d+)?\s+(?:\\[^\n]|[^\]\\])*\]", raw, re.I)
        if sd:
            p = {
                k: re.sub(r'\\(["\]\\])', r"\1", v)
                for k, v in re.findall(r'([\w.]+)="((?:\\.|[^"\\])*)"', sd[0])
            }
            p["message"] = raw[sd.end() :].strip()
            app = re.search(r"\s([A-Za-z0-9_ .-]{1,40})\|([\d.]+)\s+\S+\s+\S+\s*$", raw[: sd.start()])
            if app:
                p.setdefault("product", app[1].strip().split()[-1])
                p.setdefault("version", app[2])
        else:
            if re.search(r"\[(?:Kaspersky|KSC|event)@\d+", raw, re.I):
                raise Invalid("Незавершённые структурированные данные САЗ")
            p = exchange(raw)
            if not p.get("format") and not any(k in p for k in ("et", "event_id", "code")):
                raise Invalid("Поля Kaspersky не распознаны")
    else:
        p = raw
    if not isinstance(p, dict):
        raise Invalid("Неверное сообщение САЗ")
    tags = {str(k).lower(): v for k, v in p.items()}

    def first(*ks):
        for k in ks:
            v = tags.get(k.casefold())
            if v is not None and v != "":
                if not isinstance(v, (str, int, float)):
                    raise Invalid("Формат реквизита САЗ")
                s = str(v).strip()
                if s and s != "-":
                    return s[:1024]

    vendor = first("vendor")
    if vendor and not re.search(r"\b(?:kaspersky|касперского)\b", vendor, re.I):
        raise Invalid("Другой производитель САЗ")
    # CEF cs1..cs6 are generic fields. Only their declared semantics identify a threat.
    threat = first("threat", "threatName", "malware", "virusName")
    for i in range(1, 7):
        label = re.sub(r"[\s_.-]+", "", (first(f"cs{i}Label") or "").casefold())
        if label in (
            "threat",
            "threatname",
            "virusname",
            "malwarename",
            "названиеугрозы",
            "имяугрозы",
            "имявируса",
        ):
            threat = threat or first(f"cs{i}")
    d = {
        "vendor": first("vendor") or "Kaspersky",
        "product": first("product", "application", "app"),
        "code": first("et", "event_id", "code", "externalId", "eventtype"),
        "name": first("etdn", "eventName", "name", "cat"),
        "device": first(
            "deviceExternalId",
            "device_id",
            "managed_device_id",
            "hostid",
            "hdn",
            "dhost",
            "devName",
            "hostname",
            "host",
        ),
        "agent": first("agent", "agent_id", "agentId", "agentHostName", "ahost", "agentExternalId"),
        "protection": first("protection", "protection_status", "protectionState"),
        "controller": first("kscfqdn", "controller"),
        "group": first("gn", "group"),
        "task": first("tdn", "task"),
        "version": first("version", "productVersion"),
        "event_status": first("status"),
        "action": first("act", "action", "outcome", "result"),
        "threat": threat,
        "message": first("message", "msg", "description", "dsc"),
        "dst": ip(first("hip", "dst", "targetIp", "dvc")),
        "format": first("format") or ("JSON" if isinstance(raw, dict) else "Syslog"),
        "severity": first("severity", "sev", "level"),
    }
    text = " ".join(v or "" for v in (d["code"], d["name"], d["action"], d["message"])).casefold()
    if not d["protection"]:
        if re.search(
            r"protection (?:components? )?(?:(?:is|are) )?(?:disabled|off)\b|(?:компоненты? )?защит[аы] отключен",
            text,
        ):
            d["protection"] = "disabled"
        elif re.search(
            r"protection (?:components? )?(?:(?:is|are) )?(?:enabled|on)\b|(?:компоненты? )?защит[аы] включен",
            text,
        ):
            d["protection"] = "enabled"
        elif (d["event_status"] or "").casefold() in (
            "enabled",
            "disabled",
            "protected",
            "unprotected",
            "on",
            "off",
            "включена",
            "отключена",
        ):
            d["protection"] = d["event_status"]
    if not any([d["code"], d["name"], d["protection"], d["threat"]]):
        raise Invalid("Отсутствует событие или состояние САЗ")
    negative = r"not (?:detected|found|infected)|не обнаружен|no (?:threats?|malware|viruses|detections?)\b|не найден|\buninfected\b"
    remediated = r"disinfected|quarantined|вылечен|обезврежен|помещ[её]н[ао]? в карантин|remediated|(?:вирус|угроза|объект) удал[её]н"
    if re.search(negative, text):
        k = "status"
    elif re.search(remediated, text) or (d["action"] or "").casefold() in (
        "disinfect",
        "delete",
        "remove",
        "quarantine",
        "removed",
        "удалено",
        "вылечено",
    ):
        k = "action"
    elif d["threat"] or re.search(
        r"gobj\w*found|virus_found|threat_detect|malware (?:found|detected)|обнаружен[ао]? (?:угроз|вирус|вредонос)|\binfected\b",
        text,
    ):
        k = "detection"
    elif d["protection"] or "status" in text or "состоян" in text:
        k = "status"
    else:
        k = "message"
    return Event(
        "protection." + k,
        "САЗ · " + (d["name"] or d["code"] or d["protection"] or "Событие")[:156],
        d,
        d["threat"] or d["code"] or "",
        2 if k == "detection" else 3,
        first("ts", "rt", "eventTime", "timestamp", "devTime"),
        "ok" if d["device"] or d["dst"] else "partial",
        first("event_uid", "uuid") or "",
    )


@adapter("zabbix")
def zabbix(p):
    if not isinstance(p, dict) or not p.get("hostid"):
        raise Invalid("Нет hostid")
    for key, limit in (("problems", 128), ("metrics", 1024), ("interfaces", 128)):
        values = p.get(key, [])
        if (
            not isinstance(values, list)
            or len(values) > limit
            or not all(isinstance(x, dict) for x in values)
        ):
            raise Invalid("Формат списка Zabbix")
    online = boolean(p.get("available"))
    data = only(p, "hostid", "name", "metrics", "problems", "lastclock", "interfaces", "stream")
    data["available"] = online
    kind = "zabbix.down" if online is False else "zabbix.problem" if p.get("problems") else "zabbix.sample"
    return Event(
        kind,
        "Zabbix · " + str(p.get("name") or p["hostid"]),
        data,
        str(p["hostid"]),
        2 if kind != "zabbix.sample" else 4,
        p.get("ts"),
        "ok" if online is not None or p.get("problems") or p.get("stream") else "unknown",
    )


@adapter("ot")
def ot(raw):
    d = exchange(raw) if isinstance(raw, str) else raw
    if not d.get("protocol") or not d.get("sensor"):
        raise Invalid("Требуются идентификатор датчика и протокол")
    alarm = boolean(d.get("alarm")) is True
    return Event(
        "ot.alert" if alarm else "ot.observation",
        "Пассивное наблюдение · " + str(d["protocol"]),
        only(d, "sensor", "protocol", "src", "dst", "dport", "operation", "message", "alarm", "asset_id"),
        str(d["sensor"]),
        2 if alarm else 4,
        d.get("ts"),
    )


@adapter("json")
def generic(raw):
    p = exchange(raw) if isinstance(raw, str) else raw
    title = str(p.get("title") or p.get("message") or p.get("name") or p.get("code") or "")
    if not title:
        raise Invalid("Нет заголовка события")
    return Event(
        "other.message", title[:170], p, str(p.get("subject", ""))[:256], 4, p.get("ts") or p.get("rt")
    )


@adapter("agent")
def agent(raw):
    k = raw.get("status")
    if k not in ("active", "disconnected", "never_connected", "pending", "missing", "inventory"):
        raise Invalid("Agent status")
    return Event(
        "agent." + k,
        "Wazuh Agent · " + k,
        raw,
        str(raw.get("id", "")),
        2 if k == "disconnected" else 4,
        raw.get("ts"),
        "partial" if k == "inventory" and not raw.get("complete") else "ok",
    )


@adapter("soc")
def system(raw):
    if raw.get("kind") not in ("silence", "recovered", "metric"):
        raise Invalid("Состояние SIEM")
    return Event(
        "soc." + raw["kind"],
        raw["title"],
        raw,
        str(raw.get("source", "")),
        2 if raw["kind"] == "silence" else 4,
        raw.get("ts"),
    )
