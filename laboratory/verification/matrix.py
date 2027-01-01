"""Bind each original transfer row to individual checks without assigning a new status."""

import hashlib
import json
import re

from tools import guide

RELEASE = "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
PINS = {
    "manifests/transfer.json": "2d53b3011ece337eb506ee9ec983b1260e6d3c61170c9e1db6b9b6126897119d",
    "manifests/sources.json": "a5ef22989b79ac87a2b9c5a7508877bfa65b17574421d5e308fe07c6d6879fc6",
}

# Order is defined by the exact transfer manifest above. Outcomes come from the journal.
PLAN = (
    ("ADP-POLICY TEST-085 TEST-086",
     "На учебном HTML-отчёте сверяют параметры до выбора и после него, SHA-256 документа, номер заявки и согласующего в выгрузке. Отдельно проверяют, что тестовая запись не попадает в рабочий поток."),
    ("PP-ACTIVE",
     "SOC принимает отчёт о результате. Чтобы проверить применение и возврат политики, уполномоченный администратор должен отдельно выполнить обе операции на АРМ и повторно передать отчёт."),
    ("USB-001 USB-002 USB-005 FLOW-USB-002",
     "В Windows XP SP2 под QEMU различают накопитель, видимый при запуске, и повторное подключение. Сверяют идентификатор, букву тома и отключение виртуального устройства."),
    ("TEST-081 W10-003 FIX-007 W11-003 WS-LIVE",
     "Проверяют подготовку журнала и готовность сборщика при запуске в Windows 10 и при однократном запуске в Windows 11. Профиль modern для Windows Server требует отдельной проверки на выбранном серверном выпуске. Физическое переподключение носителя в эту проверку не входит."),
    ("TEST-017 TEST-019 TEST-023 TEST-024 TEST-025 COR-USB-ACCESS COR-LINKS",
     "На тестовых записях сверяют сеансы и привязку доступа по ID или тому при смене устройства, позднем поступлении сведений и разрыве наблюдения. Доступ к файлу сам по себе не доказывает копирование."),
    ("USBP-LIVE",
     "Полный прогон с физическим СНИ не проводился. Правила 110850–110854 обрабатывают сообщения сборщика. Для проверки доступа к тестовому файлу по событию 4663 отдельно нужны аудит Windows и SACL."),
    ("XP-003 XP-006 XP-008 TEST-084",
     "В Windows XP SP2 с агентом Wazuh 4.13.1 сверяют полноту списка учётных записей, уникальность SID и предельный срок действия пароля без чтения паролей. Неполные снимки проверяют на тестовых данных."),
    ("W7-003 W7-006 W7-008 W10-003 W10-006 W10-008",
     "В отдельных ВМ с Windows 7 SP1 и Windows 10 сверяют снимки локальных учётных записей через Wazuh, уникальность SID и срок действия паролей. В индексе отдельно проверяют тестовую запись Application."),
    ("W11-001 W11-002 W11-003 W11-004 W11-005 W11-006 FLOW-SEC-001",
     "В Windows 11 без перенастройки агента сверяют передачу по HTTPS метаданных учётных записей, готовности СНИ и заголовков System и Application. Для Security повторно передают пять ранее собранных заголовков."),
    ("TEST-083 TEST-084 TEST-085 TEST-086 TEST-087 TEST-088 PP-ACTIVE",
     "Проверяют одинаковые SID на разных площадках, пороги площадки и политики, запоздавшие и неполные снимки, исключения и отчёты. Изменение политики на АРМ требует отдельного испытания."),
    ("TEST-113 TEST-116 TEST-132 TEST-133 TEST-134 TEST-135 FIX-011 XP-009 XP3-LIVE",
     "На XP SP2 сверяют русскую строку CP1251 из WinEvtLog выбранного агента. На тестовых данных в памяти проверяют разбор кадров и декодирование CP1251 и UTF-8 в обработчике приёма. В WinEvtLog и EventChannel проверяют привязку учебной метки SOC-QA к журналу Application, коду 170 и имени источника. Для XP SP3 нужна отдельная машина."),
    ("BOOT-002 BOOT-003 BOOT-005 LOAD-001 AUTH-001 SSO-001 OPS-004",
     "На чистой CentOS Stream 10 без внешнего маршрута проверяют установку 11 контейнеров, вход в портал и штатные консоли, работу профиля minimal и запуск служб после перезагрузки."),
    ("TEST-029 TEST-051 AUTO-002 ADP-ZABBIX COR-AVAILABILITY RPM-009 RPM-010",
     "Сверяют привязку узла Zabbix и показания встроенного Agent 2 о состоянии потока Wazuh при разрыве и восстановлении связи. Различие между срабатыванием триггера и потерей связи проверяют на тестовых данных."),
    ("DASH-002 DASH-001 WEB-001 WEB-002 WEB-003 SSO-001 RPT-001 RPT-002 RPT-003 RPT-004 RPT-005 RPT-006",
     "По ответу импорта Wazuh Dashboard сверяют 120 объектов. В браузере открывают 13 панелей и проверяют их заголовки. В браузере проверяют навигацию, темы, поиск, переходы к инцидентам и событиям. Отдельно по HTTPS сверяют пять таблиц в CSV, HTML и PDF."),
    ("TEST-123 TEST-124 TEST-125 TEST-126 ADP-KASPERSKY COR-MALWARE COR-PROTECTION-CHAIN COR-LINKS",
     "На синтетических записях Syslog, CEF, LEEF и JSON различают продукт, контроллер и устройство, проверяют состояние защиты и привязку инцидента. Фактическая доставка от продуктов в этот тест не входит."),
    ("KSC-LIVE KES-LIVE KICSN-LIVE KICSNET-LIVE",
     "Экспорт с указанием версии позволяет проверить разбор записей KSC, KES и обоих продуктов KICS. Для проверки доставки нужен работающий источник. Действие, устройство и время события сверяют с его журналом."),
    ("TEST-016 TEST-121 ASA-001 ASA-004 ASA-005 ASA-007 ASA-008",
     "Для ASAv сверяют 106100 с действием permitted, отказы ACL 106023 и связь 24 отказов с инцидентами. На учебных событиях проверяют разделение по устройству, повтор одного ID и временное окно. Срабатывание правил Wazuh 100200 и 100201 отдельно не измеряют."),
    ("TEST-115 TEST-117 LOG-001 ASA-005 ASA-006 ASA-007 ASA-009",
     "Для ASAv сверяют прямой UDP до остановки, потери при простое и новые сообщения после запуска, отдельно от метрик Zabbix. Очередь и повтор с подтверждением проверяют на тестовых данных. Прямой TLS проверяют с учебным клиентом."),
    ("TEST-121 ASA-EXTRA",
     "На синтетических сообщениях ASA проверяют, как различаются события VPN, входа администратора и изменения конфигурации. Реальное подключение по VPN и действия администратора в этот сценарий не входят."),
    ("TEST-122 ADP-CISCO AUTO-010 CAT-LIVE",
     "На примерах Cisco IOS проверяют отказ по ACL, изменение состояния интерфейса и распознавание коммутатора при приёме Syslog. При наличии согласованного экспорта Catalyst можно проверить разбор сообщений. Для подтверждения доставки нужен работающий коммутатор и сверка с его журналом."),
    ("TEST-093 TEST-094 TEST-095 TEST-001 W11-002 W11-003 W11-004 W11-005",
     "Проверяют привязку ключа к активу, источнику и режиму, повторы и отзыв доступа. Для Windows 11 берут данные с физического ноутбука и сверяют доставку метаданных и сигнала готовности сборщика USB по HTTPS."),
    ("RPM-003 TEST-033 RPM-006 RPM-007 RPM-008 FIM-001 FIM-003",
     "На CentOS Stream 10 проверяют подпись RPM, входы SSH, инвентарь пакетов и изменения файлов. Перед проверкой целостности дожидаются готовности агента и отдельно проверяют отказ при остановке службы."),
    ("ADP-OT COR-OT-ALERT COR-LINKS OT-LIVE",
     "Для учебной тревоги Modbus/TCP проверяют индексацию и точную связь с инцидентом ot-alert по ID события. Для проверки разбора формата нужен согласованный экспорт. Для проверки доставки нужен действующий пассивный датчик и сверка с его журналом."),
    ("TEST-016 TEST-018 TEST-030 COR-AUTH-CHAIN COR-LINKS TEST-003 TEST-005 TEST-008 CASE-001",
     "На учебных событиях проверяют группировку в заданном окне, поздние сообщения и условия исключения. В расследовании сверяют доказательства, историю решений и отказ при конфликте изменений."),
    ("TEST-004 AUTH-001 AUTH-002 ROLE-AUDITOR ROLE-OT QA-003 AD-LIVE",
     "Проверяют права пяти ролей по площадкам и зонам, защиту от CSRF и отзыв сеансов. Для входа по LDAPS используют лабораторный OpenLDAP, для проверки Active Directory нужен отдельный стенд."),
    ("OPS-004 OPS-005 OPS-007 OPS-008 OPS-009 UPG-002 UPG-003 DIST-001",
     "Проверяют повторный экспорт носителя, перезагрузку, холодную копию, отказ при неверной сумме и восстановление. При обновлении с 0.1.5 сверяют сборку и сохранность истории."),
)

KEY = "Матрица переноса"
NOTE = (
    "Статус переноса относится к сценарию в исходной матрице. "
    "У каждой проверки этого выпуска свой результат. Разбор тестового сообщения "
    "и работа с установленным продуктом проверяются отдельно. "
    "Одна проверка может относиться к нескольким функциям."
)


def complete(data):
    """Older and partial reports keep their original matrix."""
    referenced = {key for ids, _ in PLAN for key in ids.split()}
    present = {c["id"] for c in data["checks"]}
    return bool(referenced) and referenced <= present


def require(ok, context):
    if not ok:
        raise ValueError("Transfer matrix: " + context)


def rows(data, files):
    require(data["sha256"] == RELEASE, "release")
    for path, digest in PINS.items():
        require(hashlib.sha256(files[path]).hexdigest() == digest, path)
    inputs = json.loads(files["manifests/transfer.json"])
    require(len(inputs) == len(PLAN) == 26, "coverage")
    checks = {item["id"]: item for item in data["checks"]}
    require(len(checks) == len(data["checks"]), "duplicate check")
    for i, (row, (ids, note)) in enumerate(zip(inputs, PLAN, strict=True), 1):
        keys = ids.split()
        require(keys and len(keys) == len(set(keys)) and note, str(i))
        for key in keys:
            require(key in checks and re.fullmatch(r"[A-Z0-9-]+", key), key)
            item = checks[key]
            require(item["status"] in ("PASS", "FAIL", "BLOCKED", "NOT TESTED"), key)
            require(item["proof"] and all(
                re.fullmatch(r"proof/record-[0-9]+[.]json", p) for p in item["proof"]
            ), key)
        yield i, row, note, [checks[key] for key in keys]


def extend(html, data, files):
    original = guide.trace(files)
    heading = "<h3>" + KEY + "</h3>"
    require(html.count(original) == 1 and original.count(heading) == 1, "guide layout")
    prefix, _ = original.split(heading)
    cells = []
    for i, (name, path, description, trial, source_status), note, checks in rows(data, files):
        links = "".join(
            f'<a href="#check-{c["id"]}" title="{guide.clean(c["name"])}">'
            + c["id"] + " " + guide.cell(c["status"]) + "</a>"
            for c in checks
        )
        content = guide.link(path) + "<br>" + guide.clean(description)
        if i == 9:
            content += "<br>" + guide.link("agents/windows/password/collect-password-audit.ps1", "Сборщик учётных записей")
        cells.append([
            f'<span id="feature-{i:02d}">{guide.clean(name)}</span><br>' + content,
            '<p class="matrix-note">' + guide.clean(note)
            + '</p><div class="matrix-checks">' + links + "</div>",
            guide.cell(source_status) + '<p class="matrix-note">' + guide.clean(trial) + '</p>',
        ])
    intro = '<h3 id="transfer">' + KEY + '</h3><p>' + NOTE + " Выберите номер, чтобы перейти к результату в журнале.</p>"
    table = guide.table(["Функция и реализация в SOC", "Проверки выпуска", "Исходная проверка переноса"], cells)
    table = table.replace('class="table"', 'class="table" id="transfer-table"', 1)
    return html.replace(original, prefix + intro + table)


def markdown(data, files):
    groups = list(rows(data, files))
    projects = json.loads(files["manifests/sources.json"])["repositories"]
    lines = [
        "# От исходного проекта до проверки SOC 0.1.6",
        "",
        "[Журнал испытаний](README.md) · [Указатель проверок](checks.md) · "
        "[Исходная матрица](../manifests/transfer.json) · [Состав проектов](../manifests/sources.json)",
        "",
        NOTE,
        "",
        "Номер проверки ведёт к первой выписке с её результатом. Остальные выписки доступны в указателе. "
        "В автономном руководстве откройте \x60SOC.html#transfer\x60 и нажмите номер для перехода к строке журнала.",
        "",
        "| Проект | Ревизия Git | Файлов |",
        "| --- | --- | ---: |",
    ]
    for name, item in projects.items():
        rev = item["commit"]
        lines.append(f'| {name} | [\x60{rev}\x60]({item["url"]}/tree/{rev}) | {len(item["files"])} |')
    lines += [
        "",
        "## Функции и ограничения",
        "",
        "| № | Функция и реализация | Перенос | Что проверяли в этом выпуске |",
        "| ---: | --- | --- | --- |",
    ]
    for i, (name, path, _, _, source_status), note, checks in groups:
        points = " · ".join(f'[{c["id"]} · {c["status"]}]({c["proof"][0]})' for c in checks)
        source = f"[\x60{path}\x60](../{path})"
        if i == 9:
            source += " · [Сборщик](../agents/windows/password/collect-password-audit.ps1)"
        require("|" not in name + note and "\n" not in note, name)
        lines.append(f"| {i} | {name}<br>{source} | {source_status} | {note}<br>{points} |")
    lines += ["", f"SHA-256 установочного архива \x60{data['sha256']}\x60.", ""]
    return "\n".join(lines)



def check_optional(root, data, files):
    """The repository index is optional in the standalone guide archive."""
    path = root / "transfer.md"
    require(not path.is_symlink(), path.name)
    if path.exists():
        require(path.is_file() and path.read_bytes() == markdown(data, files).encode(), path.name)
