"""Read-only advice on one browser-projected path. Never accepts addresses or files."""

from pins import require

ZONES = ("IT", "OT", "DMZ")
CHANNELS = ("udp", "tcp", "tls", "windows", "linux")
ROUTES = ("none", "direct", "training", "conflict", "relay")
PROFILES = (*ZONES, "auto_it", "training", "missing")
KEYS = {
    "kind",
    "origin",
    "channel",
    "peer",
    "profile",
    "expected",
    "route",
    "adapter",
    "enabled",
    "auto",
    "alias",
    "server_port",
    "target_port",
    "enroll",
    "enroll_target",
    "mutual",
    "destination",
    "limit",
    "host_profile",
    "profile_index",
}


def number(value, low, high):
    require(type(value) is int and low <= value <= high, "Integer")


def validate(data):
    require(set(data) == KEYS and data["kind"] == "connection", "Fields")
    agent = data["channel"] in ("windows", "linux")
    require(
        data["origin"] in ("demo", "site")
        and data["channel"] in CHANNELS
        and data["peer"] in ("excluded", "outside", "allowed")
        and data["profile"] in PROFILES
        and data["expected"] in ZONES
        and data["route"] in ROUTES
        and data["adapter"] in ("cisco", "syslog", "windows", "linux"),
        "Category",
    )
    for name in ("enabled", "auto", "alias", "mutual", "destination", "host_profile"):
        require(type(data[name]) is bool, "Boolean")
    for name in ("server_port", "target_port", "enroll", "enroll_target"):
        number(data[name], 1, 65535)
    number(data["profile_index"], -1, 1023)
    number(data["limit"], 1, 100000)
    require(
        (data["profile"] in (*ZONES, "training")) == (data["profile_index"] >= 0)
        and (not data["host_profile"] or data["profile_index"] >= 0),
        "Profile",
    )
    require(data["peer"] == "allowed" or data["profile"] == "missing" and data["route"] == "none", "Outside")
    require(
        (agent and data["adapter"] == data["channel"] and data["route"] == "none")
        or (not agent and data["adapter"] in ("cisco", "syslog")),
        "Adapter",
    )
    require(
        (not data["alias"] or data["channel"] in ("tcp", "udp"))
        and (not data["mutual"] or data["channel"] == "tls"),
        "Transport",
    )


def advice(data):
    validate(data)
    protocol, peer, profile = data["channel"], data["peer"], data["profile"]
    agent = protocol in ("windows", "linux")
    label = "Агент " + protocol.capitalize() if agent else "Syslog " + protocol.upper()
    entry = "agents" if agent else "syslog"
    port = data["server_port"]
    target = data["target_port"]
    route = data["route"]
    expected = data["expected"]
    facts, issues, diffs, steps = [], [], [], []
    if data["destination"]:
        facts.append("Адрес назначения совпадает с source_ip из файла.")
    else:
        issues.append("Получатель отличается от source_ip. Уточните, используется ли согласованный посредник.")
    accepted = {port, 514} if data["alias"] else {port}
    facts.append(
        f"Назначение {target}. Порты приёма для этого канала по файлу — "
        + ", ".join(map(str, sorted(accepted)))
        + "."
    )
    if protocol == "udp" and data["alias"] and port != 514:
        facts.append("В шаблоне подключения SOC для UDP указан 514. Основной порт тоже разрешён.")
    if target not in accepted:
        issues.append("Порт на отправителе расходится с настройками приёма.")
    if agent:
        facts.append(f"Регистрация агента — порт {data['enroll_target']} на АРМ, {data['enroll']} на сервере.")
        if data["enroll_target"] != data["enroll"]:
            issues.append("Порты первичной регистрации различаются.")
    if peer == "excluded":
        issues.append(
            "Адрес относится к серверу или исключён из автоматической регистрации. "
            "Для разбора выберите адрес реального отправителя."
        )
    elif peer == "outside":
        issues.append(
            "Отправитель вне source_networks. Сверьте фактический адрес после NAT "
            "с согласованной схемой. Расширение сети не предлагается."
        )
    else:
        facts.append("Адрес источника входит в разрешённую сеть.")
    auto_path = peer == "allowed" and route == "none"
    if route != "none":
        facts.append("Адрес закреплён в syslog_routes. Автоматический профиль для него не используется.")
        if route == "conflict":
            issues.append("Явный маршрут не предусматривает этот транспорт. Автоматического обхода нет.")
        elif route == "relay":
            issues.append("Указан ретранслятор. Сопоставьте отдельно оба участка и сертификаты с владельцем.")
        elif route == "training":
            issues.append("Маршрут предназначен для синтетических событий. Проверьте выбор контура.")
        else:
            facts.append("Транспорт совпадает с явным маршрутом. Привязку актива и зону проверьте в SOC.")
    if auto_path:
        facts.append("Автоматическая регистрация " + ("разрешена." if data["auto"] else "отключена."))
        if not data["auto"]:
            issues.append("Для этого канала выключена автоматическая регистрация новых устройств.")
        if profile == "missing":
            issues.append("Нет соответствующего профиля. Проверьте привязку сети к площадке и зоне.")
        elif profile == "training":
            issues.append(
                "Выбран синтетический профиль. АРМ с ним не проходит автоматическую регистрацию, "
                "а сообщения Syslog относятся к учебным."
            )
        else:
            zone = "IT" if profile == "auto_it" else profile
            facts.append(
                (
                    "Одна площадка без явных профилей даёт IT по умолчанию."
                    if profile == "auto_it"
                    else "Наиболее точный профиль задаёт зону " + zone + "."
                )
            )
            if zone != expected:
                issues.append("Зона по файлу — " + zone + ", ожидаемая оператором — " + expected + ".")
                if data["host_profile"] and data["auto"] and data["enabled"] and data["destination"]:
                    diffs.append(
                        (
                            f"/onboarding/profiles/{data['profile_index']}/zone",
                            zone,
                            expected,
                            "Только для согласованного профиля /32. Для уже зарегистрированного "
                            "актива отдельно проверьте действующую привязку и журнал изменений.",
                        )
                    )
                elif data["host_profile"]:
                    steps.append(
                        "Уточните адрес получателя, состав источников и состояние регистрации. "
                        "До их проверки изменение зоны отдельного профиля не предлагается."
                    )
                else:
                    steps.append(
                        "Проверьте назначение всей подсети. Смена зоны общего профиля затронет "
                        "другие узлы, поэтому готовой правки для общей сети нет."
                    )
            elif not data["auto"] and data["enabled"] and data["destination"]:
                diffs.append(
                    (
                        "/onboarding/" + entry,
                        "false",
                        "true",
                        "Только для утверждённой автоматической регистрации. Это общий переключатель. "
                        "Проверьте все допущенные сети, площадки и свободную квоту до решения.",
                    )
                )
        steps.append(
            f"Лимит регистрации по файлу — {data['limit']}. В SOC проверьте занятые места, "
            "конфликты адресов и существующие записи."
        )
    if not data["enabled"]:
        issues.append(
            f"Выбранный адаптер {data['adapter']} отсутствует в sources. Проверьте формат "
            "реального сообщения и согласованный состав источников."
        )
    eligible = (
        peer == "allowed"
        and data["destination"]
        and data["enabled"]
        and (
            route == "direct"
            or auto_path
            and data["auto"]
            and profile in (*ZONES, "auto_it")
            and (profile == expected or profile == "auto_it" and expected == "IT")
        )
    )
    if eligible and target not in accepted:
        diffs.append(
            (
                "Отправитель · порт назначения",
                str(target),
                str(port),
                "Используйте уже предусмотренный порт для этого транспорта. Перед решением "
                "сверьте путь до сервера и разрешения межсетевого экрана."
                + (
                    " Для штатного шаблона UDP допустим также 514."
                    if protocol == "udp" and data["alias"] and port != 514
                    else ""
                ),
            )
        )
    if eligible and agent and data["enroll"] != data["enroll_target"]:
        diffs.append(
            (
                "АРМ · порт регистрации",
                str(data["enroll_target"]),
                str(data["enroll"]),
                "Проверьте версию персонального пакета и параметры однократной регистрации.",
            )
        )
    if agent:
        steps.append(
            "Для автоматически обнаруживаемого агента проверьте активное состояние в Wazuh, "
            "идентификатор и адрес. У персонального пакета есть отдельная привязка к заявке."
        )
        if protocol == "windows":
            steps.append(
                "Сопоставьте имя NetBIOS с карточкой АРМ и историей имён. По одному имени "
                "нельзя объединять две карточки."
            )
    else:
        if protocol == "tls":
            steps.append(
                "Проверьте цепочку доверия и имя сервера."
                + (" По файлу нужен и сертификат клиента." if data["mutual"] else "")
            )
        if route == "none":
            steps.append(
                "При автоопределении фактический адаптер зависит от заголовка сообщения. "
                "Сверьте первое событие, привязку отправителя, карантин и журнал подключения."
            )
        else:
            steps.append(
                "Сверьте назначенный актив, транспорт и последнее принятое сообщение по явному маршруту."
            )
    if diffs:
        steps.append(
            "До ручной правки сохраните предыдущее значение и согласуйте окно. "
            "После неё проверьте событие и запись об изменении. При отклонении верните старое значение."
        )
    return {
        "title": label,
        "facts": facts,
        "issues": issues,
        "limit": "Сравнение относится к выбранным полям. Доступность узла, права, сертификаты, "
        "доставка, занятость портов и фактическое состояние служб не проверялись.",
        "steps": steps,
        "diffs": [dict(field=f, old=x, new=y, warning=w) for f, x, y, w in diffs],
    }
