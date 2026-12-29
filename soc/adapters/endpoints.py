import re

from . import Event, Invalid, adapter, boolean, number, only


@adapter("password")
def password(raw):
    p = raw.get("password_audit_v2", raw)
    if not p.get("run_id") or not p.get("observed_at_utc") or p.get("kind") not in ("user", "summary"):
        raise Invalid("Нет времени, run_id или типа строки password_audit_v2")
    if not isinstance(p["run_id"], str) or len(p["run_id"]) > 160:
        raise Invalid("Неверный идентификатор снимка")
    if "sid" in p and p["sid"] is not None and not isinstance(p["sid"], str):
        raise Invalid("Неверный тип SID")
    d = only(
        p,
        "run_id",
        "kind",
        "sid",
        "username",
        "computer",
        "scope",
        "collector_version",
        "collection_status",
        "policy_read_status",
        "exclusion_reason",
        "observed_at_utc",
        "read_error",
    )
    for k in (
        "never_expires",
        "enabled",
        "expired_reported",
        "internet_identity",
        "policy_expired_calculated",
        "locked",
        "policy_max_age_unlimited",
        "enumeration_complete",
        "identity_complete",
        "threshold_exceeded",
    ):
        if k in p:
            d[k] = boolean(p[k])
    for k in (
        "age_seconds",
        "policy_max_age_seconds",
        "policy_history_length",
        "policy_min_length",
        "policy_min_age_seconds",
        "threshold_days",
        "unknown_count",
        "expected_user_count",
        "emitted_user_count",
        "known_enabled_count",
        "excluded_count",
    ):
        if k in p:
            d[k] = number(p[k])
    user = d["kind"] == "user"
    valid = d.get("collection_status") in ("ok", "excluded")
    if user:
        valid = valid and bool(re.fullmatch(r"S-\d+(?:-\d+){2,}", str(d.get("sid", ""))))
        if d.get("collection_status") != "excluded":
            valid = valid and d.get("age_seconds") is not None and d.get("enabled") is not None
    title = (
        "Локальная запись · " + str(d.get("username") or "без имени")
        if user
        else "Завершение проверки локальных записей"
    )
    return Event(
        "password." + d["kind"],
        title,
        d,
        str(d.get("sid") or ""),
        4,
        d["observed_at_utc"],
        "ok" if valid else "partial",
    )


@adapter("usb")
def usb(raw):
    p = raw.get("usb_storage", raw)
    a = p.get("action")
    names = {
        "connected": "Подключение СНИ",
        "disconnected": "Отключение СНИ",
        "present_on_start": "Обнаружен при старте",
        "present_after_gap": "Обнаружен после перерыва",
        "collector_ready": "Опрос СНИ запущен",
        "collector_heartbeat": "Опрос СНИ работает",
        "collector_gap": "Пропуск наблюдения",
        "metadata": "Уточнение сведений СНИ",
    }
    if a not in names or (not a.startswith("collector") and not p.get("device_id")):
        raise Invalid("Действие или идентификатор USB")
    if not isinstance(p.get("device_id", ""), str):
        raise Invalid("Формат идентификатора устройства")
    if (
        "drives" in p
        and p["drives"] is not None
        and (not isinstance(p["drives"], list) or any(not isinstance(x, str) for x in p["drives"]))
    ):
        raise Invalid("Тома USB")
    d = only(
        p,
        "action",
        "device_id",
        "serial",
        "model",
        "volume",
        "detail",
        "drive",
        "drives",
        "reason",
        "observed_at",
        "source",
    )
    if "serial" not in d and "serial_number" in p:
        d["serial"] = p["serial_number"]
    return Event(
        "usb." + a,
        names[a],
        d,
        str(d.get("device_id", "")).upper(),
        3 if a == "connected" else 4,
        p.get("observed_at"),
        "gap" if a == "collector_gap" else "ok",
    )


@adapter("policy")
def policy(raw):
    p = raw.get("password_policy", raw)
    if (
        p.get("action") not in ("applied", "rollback", "review", "failed")
        or not p.get("change")
        or not p.get("approver")
    ):
        raise Invalid("Требуются номер изменения, решение и согласовавший")
    if not isinstance(p.get("values"), list) or not 1 <= len(p["values"]) <= 64:
        raise Invalid("Нет сравнения")
    if not all(
        isinstance(p.get(k), str) and 1 <= len(p[k].strip()) <= 140 for k in ("change", "approver", "operator")
    ):
        raise Invalid("Участники изменения")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", str(p.get("report_sha256", ""))) or not p.get("ts"):
        raise Invalid("Нет времени или контрольной суммы отчёта")
    for r in p["values"]:
        if not all(
            isinstance(r.get(k), str) and 1 <= len(r[k].strip()) <= 1000
            for k in ("name", "before", "selected", "after", "result")
        ):
            raise Invalid("Не все фактические значения")
    if len({r["name"] for r in p["values"]}) != len(p["values"]):
        raise Invalid("Повтор параметра")
    return Event(
        "policy." + p["action"],
        "Парольная политика · " + p["change"],
        only(p, "change", "approver", "values", "action", "report_sha256", "computer", "operator"),
        p["change"],
        3,
        p.get("ts"),
    )


WIN = {
    "auth.failure": ("Отказ входа", (4625, 529, 530, 531, 532, 533, 534, 535, 536, 537, 539, 4771)),
    "auth.success": ("Успешный вход", (4624, 528, 540)),
    "auth.lock": ("Учётная запись заблокирована", (4740, 644)),
    "admin.group": ("Изменение состава группы", (4728, 4729, 4732, 4733, 4756, 4757, 632, 633, 636, 637)),
    "admin.rights": ("Изменение прав", (4704, 4705, 608, 609)),
    "admin.policy": ("Изменение политики", (4719, 4739, 612, 643)),
    "account.changed": (
        "Изменение учётной записи",
        (4720, 4722, 4723, 4724, 4725, 4726, 4738, 4767, 624, 626, 628, 629, 630, 642),
    ),
    "service.changed": ("Установка или изменение службы", (4697, 7045, 7040, 7036, 601)),
    "task.changed": ("Изменение задачи", (4698, 4699, 4700, 4701, 4702, 602)),
    "log.cleared": ("Очистка журнала", (1102, 517, 104)),
    "file.access": ("Доступ к файлу", (4663, 560)),
    "usb.pnp": ("Регистрация PnP-устройства", (6416,)),
}


@adapter("windows")
def windows(raw):
    s = raw if isinstance(raw, str) else raw.get("full_log", "")
    d = {} if isinstance(raw, str) else raw.get("win", raw)
    if not isinstance(d, dict):
        raise Invalid("Формат win")
    sys = d.get("system", {})
    f = {str(k).lower(): v for k, v in d.get("eventdata", d).items()}
    code = number(sys.get("eventID", sys.get("eventId", f.get("eventid", f.get("id")))))
    if code is None:
        simple = re.search(r"WinEvtLog:\s*([^:]+):\s*\w+\((\d+)\)", s, re.I)
        m = simple or re.search(r"WinEvtLog:\s*([^:]+):\s*\w+(?:\(\d+\))?:\s*(\d{2,5})\s*:", s, re.I)
        if not m:
            m = re.search(r"(Security|System):.*?\b(\d{3,5})\b", s, re.I)
        if not m:
            raise Invalid("Не распознан Windows Event ID")
        code = int(m[2])
        sys = {"channel": m[1]}
        um = re.search(
            r"(?:Имя пользователя|User Name|Имя учетной записи|Account Name)\s*:\s*([^\s:]+)", s, re.I
        )
        if um:
            f["targetusername"] = um[1]
    legacy = re.search(r"WinEvtLog:\s*([^:]+):\s*\w+\((\d+)\)", s, re.I)
    if legacy:
        sys = {"channel": legacy[1]}
        code = int(legacy[2])
        if not f.get("targetusername"):
            entry = re.search(
                r"(?:Имя пользователя|User Name|Имя учетной записи|Account Name)\s*:\s*([^\s:]+)", s, re.I
            )
            if entry:
                f["targetusername"] = entry[1]
    channel = sys.get("channel", "System" if code in (104, 7036, 7040, 7045) else "Security")
    kind = "windows.event"
    title = "Событие Windows"
    for k, (label, codes) in WIN.items():
        expected = "system" if code in (104, 7036, 7040, 7045) else "security"
        if code in codes and channel.lower() == expected:
            kind, title = k, label
            break
    if code == 4776 and channel.lower() == "security" and f.get("status") not in (None, "", "-"):
        ok = f.get("status") in ("0x0", "0", 0)
        kind = "auth.success" if ok else "auth.failure"
        title = WIN[kind][0]
    tgt = f.get("targetusername") or f.get("accountname") or f.get("username") or f.get("subjectusername") or ""
    domain = f.get("targetdomainname") or f.get("subjectdomainname") or ""
    if kind in ("auth.failure", "auth.success"):
        # The service attempting a logon is not necessarily its target.
        tgt = f.get("targetusername") or f.get("accountname") or f.get("username") or ""
        domain = f.get("targetdomainname") or ""
        if str(tgt).strip().casefold() in ("", "-", "(null)", "unknown", "n/a"):
            tgt = ""
        if str(domain).strip().casefold() in ("-", "(null)"):
            domain = ""
    actor = ((str(domain) + "\\" if domain else "") + str(tgt)) if tgt else ""
    data = dict(
        event_id=code,
        channel=channel,
        user=actor,
        provider=sys.get("providerName", ""),
        record=sys.get("eventRecordID"),
        **only(
            f,
            "targetsid",
            "targetusersid",
            "membersid",
            "subjectusersid",
            "objectname",
            "ipaddress",
            "servicename",
            "taskname",
            "logontype",
            "processname",
            "accessmask",
            "status",
            "device_id",
            "deviceid",
            "path",
            "volume",
            "subjectusername",
        ),
    )
    if f.get("deviceid"):
        data["device_id"] = f["deviceid"]
    if kind == "admin.group":
        sid = str(f.get("targetsid", ""))
        if not (
            sid == "S-1-5-32-544"
            or sid.endswith(("-512", "-519"))
            or str(tgt).casefold() in ("administrators", "администраторы")
        ):
            kind = "account.group"
    if kind == "file.access":
        data["claim"] = "Обращение к объекту. Завершение копирования не установлено."
    when = sys.get("systemTime", sys.get("systemtime"))
    metadata = isinstance(raw, dict) and raw.get("metadata_only") is True
    if metadata:
        data["metadata_only"] = True
    return Event(
        kind,
        f"{title} · {code}",
        data,
        actor.casefold(),
        2 if kind.startswith("admin.") or kind == "log.cleared" else 4,
        when,
        "partial" if metadata else "ok",
    )


@adapter("linux")
def linux(raw):
    p = raw if isinstance(raw, dict) else {"message": raw}
    msg = str(p.get("message") or p.get("full_log") or p.get("MESSAGE") or "")
    if not msg:
        raise Invalid("Нет сообщения Linux")
    kind = "linux.log"
    user = p.get("user", "")
    for pat, k in (
        (r"Failed (?:password|publickey) for (?:invalid user )?(\S+)", "auth.failure"),
        (r"Accepted (?:password|publickey) for (\S+)", "auth.success"),
        (r"authentication failure;.*user=(\S+)", "auth.failure"),
        (r"(?:useradd|usermod|userdel)\[", "account.changed"),
        (r"(?:groupadd|groupmod|groupdel|gpasswd|adduser|deluser)\[", "account.group"),
        (
            r"(?:changed|modified|deleted|updated|измен[её]н).*(?:/etc/sudoers|/etc/audit/audit\.rules)\b",
            "admin.policy",
        ),
        (r"systemd\[\d+\]: (?:Started|Stopped|Failed)", "service.changed"),
        (r"\bCRON(?:D)?\[", "task.changed"),
    ):
        match = re.search(pat, msg, re.I)
        if match:
            kind = k
            if match.groups():
                user = match[1]
            break
    if kind in ("account.group", "account.changed"):
        privileged = re.search(r"\bgroup\s+['\x22]?(wheel|sudo|admin|root)\b", msg, re.I)
        if privileged:
            kind = "admin.group"
            if not user:
                user = "group:" + privileged[1].lower()
    return Event(
        kind, msg[:180], {"message": msg[:8192], "user": user}, user, 3 if kind.startswith("admin.") else 4
    )


def assessment(d):
    """A benchmark observation is neither a file mutation nor a vulnerability finding."""
    if not isinstance(d, dict) or d.get("type") not in ("check", "summary"):
        raise Invalid("Тип сообщения SCA")
    policy = str(d.get("policy_id") or d.get("policy") or "").strip()
    if not policy or len(policy) > 220:
        raise Invalid("Не указана политика SCA")
    if d["type"] == "summary":
        info = only(d, "score", "passed", "failed", "invalid", "total_checks")
        if "score" in info and (type(info["score"]) not in (float, int) or not 0 <= info["score"] <= 100):
            raise Invalid("Некорректная оценка SCA")
        info["policy_id"] = policy
        return Event("sca.summary", "Оценка конфигурации · " + policy[:134], info, "sca:" + policy)
    check = d.get("check")
    if not isinstance(check, dict) or check.get("id") is None:
        raise Invalid("Нет идентификатора проверки SCA")
    tag = str(check["id"]).strip()
    if not tag or len(tag) > 96:
        raise Invalid("Идентификатор проверки SCA")
    result = str(check.get("result") or check.get("status") or "unknown").casefold()
    if result not in ("passed", "failed", "not applicable"):
        result = "unknown"
    title = str(check.get("title") or tag)[:250]
    info = {"policy_id": policy, "check_id": tag, "title": title, "result": result}
    return Event("sca.check", "Проверка SCA · " + title[:150], info, "sca:" + policy + ":" + tag)


@adapter("integrity")
def integrity(raw):
    if "sca" in raw:
        return assessment(raw["sca"])
    d = raw.get("syscheck", raw.get("vulnerability", raw))
    if not isinstance(d, dict):
        raise Invalid("Ожидается объект")
    if "cve" in d or "vulnerability" in raw:
        name = str(d.get("cve") or d.get("id") or "")
        status = str(d.get("status", "unknown")).casefold()
        if not name:
            raise Invalid("Нет идентификатора уязвимости")
        return Event(
            "vulnerability.resolved"
            if status in ("solved", "resolved", "fixed", "removed")
            else "vulnerability.detected",
            "Уязвимость · " + name,
            only(d, "id", "cve", "title", "severity", "package", "status", "published", "reference"),
            name,
            3,
        )
    if not isinstance(d.get("path"), str) or not d["path"]:
        raise Invalid("Нет пути FIM")
    for k in ("sha256_before", "sha256_after"):
        if d.get(k) and not re.fullmatch("[a-fA-F0-9]{64}", str(d[k])):
            raise Invalid("Формат контрольной суммы FIM")
    data = only(
        d,
        "path",
        "event",
        "mode",
        "sha256_before",
        "sha256_after",
        "changed_attributes",
        "size_after",
        "uname_after",
        "perm_after",
    )
    return Event("file.integrity", "Контроль целостности · " + d["path"][:150], data, d["path"][:512], 3)
