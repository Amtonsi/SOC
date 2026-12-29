"""Generate operator-facing JSON Schema profiles and validate them against actual decoders."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "adapters"
DATE = "2026-01-15T08:00:00Z"
NEXT = "2026-01-15T08:02:30Z"
TXT = {"type": "string", "minLength": 1}
TIME = {**TXT, "format": "date-time", "description": "Время наблюдения, RFC 3339 с часовым поясом"}
BOOL = {"type": "boolean"}
NUMBER = {"type": "integer", "minimum": 0}
HEX = {**TXT, "pattern": "^[0-9a-fA-F]{64}$"}
BASE = {
    "ts": TIME,
    "uid": {**TXT, "maxLength": 128, "description": "Устойчивый идентификатор сообщения у источника"},
}


def obj(must, **fields):
    return {
        "type": "object",
        "required": must.split(),
        "properties": {**dict.fromkeys(must.split(), TXT), **fields},
    }


def options(text):
    return {"enum": text.split()}


def array(item, n=1024):
    return {"type": "array", "items": item, "maxItems": n}


def profile():
    def add(key, title, how, schema, *examples, fields="", security="IT", **extra):
        i = len(result) + 1
        asset = dict(
            id="fixture-" + key,
            site="main",
            zone=security,
            segment="QA",
            kind=title,
            name="Проверка " + title,
            object="Учебная площадка",
            address="192.0.2." + str(i + 50),
            **extra,
        )
        meta = dict(
            instruction=how,
            asset=asset,
            synthetic=True,
            normalized_fields=fields.split(),
            expected_kinds=[e[0] for e in examples],
        )
        if key not in ("agent", "soc"):
            meta["feed"] = dict(asset=asset["id"], days=1, label="sample-" + key, synthetic=True, source=key)
            meta["syslog_route"] = dict(
                network=asset["address"] + "/32",
                transport="tls",
                encoding="utf-8",
                synthetic=True,
                asset=asset["id"],
                source=key,
            )
        else:
            meta["internal"] = True
        result[key] = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "urn:soc:input:" + key + ":1",
            "title": title,
            "description": "Рекомендуемый формат входа. Примеры синтетические. " + how,
            **schema,
            "examples": [e[1] for e in examples],
            "x-soc": meta,
        }

    result = {}
    system = obj(
        "eventID channel systemTime",
        eventID={"oneOf": [NUMBER, {**TXT, "pattern": "^[0-9]+$"}]},
        systemTime=TIME,
        providerName=TXT,
        eventRecordID={"type": ["string", "integer"]},
    )
    win = obj(
        "system",
        system=system,
        eventdata={
            "type": "object",
            "properties": dict.fromkeys(
                "targetUserName targetDomainName targetUserSid targetSid subjectUserName subjectUserSid memberSid objectName deviceId ipAddress taskName serviceName status".split(),
                TXT,
            ),
        },
    )
    add(
        "windows",
        "Журналы Windows",
        "Зарегистрируйте ID агента Wazuh. Используйте каналы Security, System, Application, на XP — WinEvtLog. Контролируйте политику аудита и полноту SID отдельно.",
        {"oneOf": [obj("win", **BASE, win=win, metadata_only=BOOL), {**TXT, "pattern": "WinEvtLog:"}]},
        (
            "auth.success",
            dict(
                win=dict(
                    system=dict(eventID=4624, channel="Security", systemTime=DATE),
                    eventdata=dict(targetUserName="Дежурный", targetDomainName="QA"),
                )
            ),
        ),
        ("auth.failure", DATE + " WinEvtLog: Security: AUDIT_FAILURE(529): User Name: lab-user"),
        fields="event_id channel user targetsid targetusersid objectname taskname servicename provider record",
        os="Windows",
    )
    add(
        "linux",
        "Журналы Linux",
        "Подключите штатные журналы входа, systemd и cron через агента. Для Syslog задайте отдельный маршрут на один узел и передавайте время с зоной.",
        {"oneOf": [obj("ts message", **BASE, message=TXT, user=TXT), TXT]},
        ("auth.success", dict(ts=DATE, message="sshd[90]: Accepted publickey for observer from 192.0.2.2")),
        ("service.changed", DATE + " qa systemd[1]: Started service on QA"),
        fields="message user",
        os="Linux",
    )
    snapshot = dict(run_id="SAMPLE-1", observed_at_utc=DATE, collection_status="ok")
    inputs = dict(
        **BASE,
        observed_at_utc=TIME,
        run_id={**TXT, "maxLength": 160},
        collection_status=options("ok excluded partial error unavailable"),
    )
    mandatory = "kind run_id observed_at_utc collection_status "
    user = obj(
        mandatory + "sid username enabled locked age_seconds never_expires",
        **inputs,
        kind={"const": "user"},
        sid={**TXT, "pattern": r"^S-[0-9]+(-[0-9]+){2,}$"},
        enabled=BOOL,
        locked=BOOL,
        never_expires=BOOL,
        age_seconds=NUMBER,
        expired_reported=BOOL,
        exclusion_reason=TXT,
    )
    summary = obj(
        mandatory
        + "expected_user_count emitted_user_count enumeration_complete identity_complete unknown_count policy_read_status",
        **inputs,
        kind={"const": "summary"},
        expected_user_count=NUMBER,
        emitted_user_count=NUMBER,
        unknown_count=NUMBER,
        enumeration_complete=BOOL,
        identity_complete=BOOL,
        policy_max_age_seconds=NUMBER,
        policy_max_age_unlimited=BOOL,
        policy_history_length=NUMBER,
        policy_min_length=NUMBER,
        policy_min_age_seconds=NUMBER,
    )
    add(
        "password",
        "Локальные записи",
        "Передайте строки user и итог summary одного run_id. Привяжите агент к одному активу. Укажите порог площадки в password_days. Не передавайте пароль, его хеш или сведения SAM. Неполные наблюдения показываются отдельно.",
        {"oneOf": [user, summary]},
        (
            "password.user",
            dict(
                snapshot,
                kind="user",
                sid="S-1-5-21-12-34-56-1001",
                username="Оператор",
                enabled=True,
                locked=False,
                never_expires=False,
                age_seconds=5616000,
            ),
        ),
        (
            "password.summary",
            dict(
                snapshot,
                kind="summary",
                expected_user_count=1,
                emitted_user_count=1,
                unknown_count=0,
                policy_read_status="ok",
                enumeration_complete=True,
                identity_complete=True,
                policy_max_age_seconds=7776000,
                policy_max_age_unlimited=False,
            ),
        ),
        fields="run_id kind sid username enabled locked never_expires age_seconds collection_status observed_at_utc policy_read_status",
    )
    drive = dict(
        device_id="USBSTOR\\DISK&VEN_TEST\\SAMPLE001",
        serial="SAMPLE001",
        model="Виртуальный СНИ",
        drives=["E:"],
    )
    usb = obj(
        "action observed_at",
        **BASE,
        observed_at=TIME,
        action=options(
            "connected disconnected present_on_start present_after_gap collector_ready collector_heartbeat collector_gap metadata"
        ),
        serial=TXT,
        model=TXT,
        drives=array(TXT, 26),
        device_id=TXT,
        reason=TXT,
    )
    usb.update(
        {"if": {"properties": {"action": {"pattern": "^collector_"}}}, "else": {"required": ["device_id"]}}
    )
    add(
        "usb",
        "СНИ и USB",
        "Подключите журнал usb_storage с наблюдателем. Начальное наличие и появление после пропуска отмечайте разными действиями. Для файлового события нужны согласованный аудит и совпадение тома либо идентификатора.",
        usb,
        ("usb.connected", dict(drive, action="connected", observed_at=DATE)),
        ("usb.disconnected", dict(drive, action="disconnected", observed_at=NEXT)),
        fields="action device_id serial model volume drive drives reason observed_at",
    )
    row = obj("name before selected after result")
    add(
        "policy",
        "PasswordPolicy Universal",
        "Извлеките сравнение командой python3 -m tools.policy. Укажите согласующего, номер заявки, исполнителя и фактическое действие. Храните подлинник отдельно. Выполнение и откат на АРМ проводит уполномоченный администратор.",
        obj(
            "ts change operator approver action report_sha256 values",
            **BASE,
            action=options("review applied rollback failed"),
            computer=TXT,
            report_sha256=HEX,
            values={**array(row, 64), "minItems": 1},
        ),
        (
            "policy.review",
            dict(
                ts=DATE,
                change="QA-011",
                operator="Тестовый оператор",
                approver="Руководитель смены",
                action="review",
                report_sha256="0" * 64,
                computer="LAB-PC",
                values=[
                    dict(
                        name="Максимальный срок",
                        before="90 дн.",
                        selected="60 дн.",
                        after="90 дн.",
                        result="Просмотр",
                    )
                ],
            ),
        ),
        fields="change operator approver action report_sha256 computer values",
    )
    add(
        "cisco",
        "Cisco ASA и IOS",
        "Сопоставьте адрес реального отправителя с межсетевым экраном. Для выноса очереди используйте relay. Проверьте код сообщения, направление и актив по журналу устройства. Для Catalyst требуется образец с конкретной версии IOS.",
        {**TXT, "pattern": r"%[A-Za-z0-9_]+-[0-9]-[A-Z0-9_]+:"},
        (
            "network.deny",
            "<164>1 "
            + DATE
            + ' qa asa - - - %ASA-4-106023: Deny tcp src inside:198.51.100.4/4511 dst outside:203.0.113.10/22 by access-group "LAB_IN"',
        ),
        ("network.link", DATE + " qa %LINK-3-UPDOWN: Interface Gi0/4, changed state to down"),
        security="DMZ",
        fields="code level description acl src sport dst dport from_if to_if protocol action interface state",
    )
    av = obj(
        "ts device_id code",
        **BASE,
        vendor=TXT,
        product=TXT,
        name=TXT,
        device_id=TXT,
        agent=TXT,
        threat=TXT,
        protection=TXT,
        action=TXT,
        event_uid=TXT,
        controller=TXT,
        severity={"type": ["string", "integer"]},
        message=TXT,
    )
    add(
        "kaspersky",
        "События САЗ",
        "Включите поддерживаемый экспорт в KSC или у поставщика. На объекте укажите kaspersky с ID управляемого устройства. Отдельно проверьте действие, свежесть и состояние защиты. Схема проверена только на синтетических данных.",
        {"oneOf": [av, {**TXT, "pattern": "CEF:|LEEF:|Kaspersky|KSC"}]},
        (
            "protection.status",
            dict(
                ts=DATE,
                vendor="Kaspersky",
                product="KES",
                device_id="device-qa",
                code="STATUS",
                protection="enabled",
                agent="agent-qa",
                controller="ksc.example.test",
            ),
        ),
        (
            "protection.detection",
            "CEF:0|Kaspersky Lab|KES|12|THREAT_DETECT|Сигнал теста|8|deviceExternalId=device-qa cs1Label=ThreatName cs1=TestMarker rt="
            + DATE,
        ),
        (
            "protection.action",
            "LEEF:2.0|Kaspersky|KICS|4|TASK|0x09|device_id=device-qa\tact=quarantine\trt=" + NEXT,
        ),
        fields="vendor product version code name message device agent protection action threat controller group severity",
        kaspersky="device-qa",
    )
    add(
        "zabbix",
        "Мониторинг Zabbix",
        "Привяжите поле zabbix к hostid и настройте разрешённые элементы данных. Сверьте lastclock, проблемы и интерфейсы в Zabbix Web. При отсутствии показаний доступность неизвестна.",
        obj(
            "ts hostid",
            **BASE,
            name=TXT,
            available={"type": ["boolean", "null"]},
            metrics=array({"type": "object"}),
            interfaces=array({"type": "object"}, 128),
            problems=array({"type": "object"}, 128),
            lastclock={"type": ["integer", "string"]},
        ),
        (
            "zabbix.sample",
            dict(ts=DATE, hostid="90001", name="Зона QA", available=True, metrics=[], problems=[]),
        ),
        ("zabbix.down", dict(ts=NEXT, hostid="90001", available=False, problems=[])),
        fields="hostid name available metrics problems lastclock interfaces",
        zabbix="90001",
    )
    add(
        "integrity",
        "Целостность и уязвимости",
        "Укажите разрешённые пути FIM и проверенную контрольную сумму в baseline. Для уязвимостей требуется действующая лента либо доверенный экспорт. Сведения об устранении принимает тот же источник. Для SCA сохраняйте идентификатор политики и тип сообщения. Рекомендации по настройке учитываются отдельно от действий администратора.",
        {
            "oneOf": [
                obj(
                    "ts syscheck",
                    **BASE,
                    syscheck=obj(
                        "path event",
                        sha256_before=HEX,
                        sha256_after=HEX,
                        mode=TXT,
                        changed_attributes=array(TXT),
                    ),
                ),
                obj(
                    "ts sca",
                    **BASE,
                    sca={
                        "oneOf": [
                            obj(
                                "type policy_id check",
                                type={"const": "check"},
                                check=obj("id title", id={"type": ["integer", "string"]}, result=TXT, status=TXT),
                            ),
                            obj("type policy_id", type={"const": "summary"}, score={"type": "number", "minimum": 0, "maximum": 100}),
                        ]
                    },
                ),
                obj(
                    "ts vulnerability",
                    **BASE,
                    vulnerability=obj("cve status", severity=TXT, package={"type": ["object", "string"]}),
                ),
            ]
        },
        (
            "file.integrity",
            dict(ts=DATE, syscheck=dict(path="/qa/service.conf", event="modified", sha256_after="f" * 64)),
        ),
        ("vulnerability.resolved", dict(ts=NEXT, vulnerability=dict(cve="TEST-VULN-0001", status="resolved"))),
        (
            "sca.check",
            dict(
                ts=DATE,
                sca=dict(type="check", policy_id="qa", check=dict(id=1, title="Эталон", result="passed")),
            ),
        ),
        ("sca.summary", dict(ts=NEXT, sca=dict(type="summary", policy_id="qa", score=86.5))),
        fields="path event mode sha256_before sha256_after changed_attributes cve package severity status policy_id check_id result score",
    )
    add(
        "ot",
        "Пассивные события АСУ ТП",
        "Принимайте только согласованный поток от датчика. Зарегистрируйте датчик и назначьте площадку. Измерения и тревоги различайте по alarm. Платформа не опрашивает контроллеры.",
        obj(
            "ts sensor protocol",
            **BASE,
            alarm=BOOL,
            src=TXT,
            dst=TXT,
            dport={**NUMBER, "maximum": 65535},
            operation=TXT,
            message=TXT,
        ),
        (
            "ot.observation",
            dict(ts=DATE, sensor="passive-1", protocol="Modbus/TCP", operation="observation", alarm=False),
        ),
        (
            "ot.alert",
            dict(ts=NEXT, sensor="passive-1", protocol="OPC UA", message="Сигнал учебного датчика", alarm=True),
        ),
        fields="sensor protocol src dst dport operation message alarm",
        security="OT",
    )
    add(
        "json",
        "Дополнительный журнал",
        "Используйте отдельный ключ на один актив. Присвойте записи постоянный uid. Для хранения сведений с собственной семантикой добавьте адаптер. Не включайте содержимое конфигураций и реквизиты доступа.",
        {"oneOf": [obj("ts title", **BASE, subject=TXT, message=TXT), {**TXT, "pattern": "CEF:|LEEF:"}]},
        ("other.message", dict(ts=DATE, title="Контрольная отметка", subject="service-2", uid="SAMPLE-1")),
        ("other.message", "CEF:0|QA|QA App|1|42|Учебное событие|3|rt=" + DATE),
        fields="title subject message uid",
    )
    add(
        "agent",
        "Состояние агента Wazuh",
        "Внутренний опрос Wazuh API. Сопоставьте ID агента со стабильным id актива. Проверьте время регистрации, группу и полноту инвентаризации после следующего цикла опроса.",
        obj(
            "ts id status",
            **BASE,
            status=options("active disconnected never_connected pending missing inventory"),
            complete=BOOL,
            packages=array({"type": "object"}, 10000),
        ),
        ("agent.active", dict(ts=DATE, id="091", status="active")),
        ("agent.inventory", dict(ts=NEXT, id="091", status="inventory", complete=False, packages=[])),
        fields="id status complete packages",
        agent="091",
    )
    add(
        "soc",
        "Самоконтроль SOC",
        "Внутренние отметки worker. Настройте expected в секундах для потока с известной периодичностью. Сверьте пропуск и восстановление с временем последнего приёма.",
        obj("ts kind source title", **BASE, kind=options("silence recovered metric")),
        ("soc.silence", dict(ts=DATE, kind="silence", source="linux", title="Поток прерван")),
        ("soc.recovered", dict(ts=NEXT, kind="recovered", source="linux", title="Приём восстановлен")),
        fields="kind source title",
        expected={"linux": 1800},
    )
    add(
        "syslog",
        "Syslog сетевых устройств",
        "Укажите сервер приёма в настройках устройства. Для прямого подключения адрес источника должен входить в разрешённую сеть с назначенной площадкой. Сверьте первую запись в журнале изменений.",
        {**TXT, "pattern": r"^<\d{1,3}>"},
        ("network.syslog", "<134>1 " + DATE + " sw-fixture netd 123 LINK - Interface active"),
        ("network.syslog", "<134>Jan 15 08:00:00 fw-fixture system: interface active"),
        fields="facility level reported message",
    )
    return result


def validate(result):
    from jsonschema import Draft202012Validator, FormatChecker

    from soc.adapters import REGISTRY, parse
    from soc.db import Asset
    from soc.ingest import screen

    if not set(result) <= set(REGISTRY):
        raise ValueError("Unregistered adapter")
    for key, schema in result.items():
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        ops = schema["x-soc"]
        Asset.model_validate(ops["asset"])
        for e, kind in zip(schema["examples"], ops["expected_kinds"], strict=True):
            validator.validate(e)
            screen(e)
            got = parse(key, e)
            if got.kind != kind:
                raise ValueError((key, kind, got.kind))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true", help="Regenerate the supplied profiles")
    args = p.parse_args()
    result = profile()
    validate(result)
    if args.write:
        OUT.mkdir(exist_ok=True)
    for k, v in result.items():
        path = OUT / (k + ".schema.json")
        body = (json.dumps(v, ensure_ascii=False, indent=2) + "\n").encode()
        if args.write:
            path.write_bytes(body)
        if path.read_bytes() != body:
            raise ValueError(str(path))
    print("Validated", len(result), "profiles,", sum(len(x["examples"]) for x in result.values()), "examples")


if __name__ == "__main__":
    main()
