"""Self-contained offline manual, traceability matrix and annotated file listing."""

import base64
import hashlib
import json
import re
from html import escape

CHAPTERS = [
    ("scope", "Назначение и границы"),
    ("model", "Архитектура"),
    ("deploy", "Установка с нуля"),
    ("access", "Доступ и роли"),
    ("onboarding", "Подключение устройств"),
    ("sources", "Источники и особые случаи"),
    ("adapters", "Схемы и API"),
    ("shift", "Действия смены"),
    ("advisor", "ИИ-помощник SOC"),
    ("panels", "Разделы и показатели"),
    ("correlation", "Правила и инциденты"),
    ("maintain", "Сопровождение"),
    ("recover", "Копии и обновление"),
    ("security", "Защита и применимость"),
    ("trace", "Перенос функций"),
    ("check", "Методика испытаний"),
    ("results", "Приёмка и ограничения"),
    ("supply", "Состав поставки"),
    ("listing", "Листинг и комментарии"),
]
NOTES = {
    "start.sh": "Единый запуск. При первой установке открывается короткий мастер.",
    "ops/quickstart.py": "Проверка поставки, доступ по IPv4, скрытый ввод пароля, подготовка CentOS и проверка повторного запуска.",
    "tools/kit.py": "Сборка единого TAR с моделью и образом. В автономный вариант включаются локальные зависимости.",
    "ops/advisor.py": "Привязка локальной модели, запуск, проверка и отключение сервиса в общем проекте Compose.",
    "soc/advisor.py": "Проверка прав, привязка вопроса к инциденту и ограниченный обмен через Unix-сокет.",
    "soc/static/advisor.js": "Вопросы и сравнение настроек в авторизованном портале.",
    "soc/static/advisor.css": "Боковая панель помощника, ночная тема и узкие экраны.",
    "tests/test_quickstart.py": "Контроль входных данных и состава единого комплекта, отмена и повторный запуск.",
    "tests/test_advisor_api.py": "Сеанс, область доступа, отказ от команд, проверка ответа и границы ожидания.",
    "tests/test_advisor_deploy.py": "Включение и отключение службы, сохранение режима при резервировании и восстановлении.",
    "tests/advisor_ui_qa.py": "Проверка панели в браузере на учебных данных.",
    "tests/advisor_live_qa.py": "Проверка авторизованной веб-страницы без вывода данных инцидента.",
    "LICENSE": "Лицензия MIT на авторский код и документацию SOC.",
    "NOTICE.md": "Происхождение материалов и отдельные условия использования сторонних компонентов.",
    "tests/test_backup_readiness.py": "Проверка готовности до миграции и обязательной задачи NetBIOS после неё.",
    "compose.yaml": "Связи между службами, контроль ресурсов, зависимости, закрытая сеть и адреса публикации.",
    "Dockerfile": "Локальный образ приложения со сверкой хешей колёс Python и непривилегированным пользователем.",
    "bootstrap-host.sh": "Проверка целевой ОС и подготовка Docker, SELinux, сетевых модулей и службы межсетевого экрана.",
    "cli.py": "Разбор параметров команд администратора. Блокировка не допускает одновременной ротации и восстановления.",
    "deployment.py": "Установка, возобновление незавершённого развёртывания, применение настроек и обновление.",
    "checks.py": "Сопоставление файлов и служб, диагностика Wazuh и nginx, подтверждение готовности.",
    "platform_image.py": "Состав архива Docker, сверка контрольных сумм образа перед запуском и проверка работающих контейнеров.",
    "test_platform_image.py": "Проверки при одинаковых размерах и датах файлов, при повторном использовании образа и несовпадении состава.",
    "common.py": "Общие операции хоста, атомарная запись, версия образа и административный журнал.",
    "inputs.py": "Ограничения профилей, адресов, маршрутов и безопасный ввод параметров.",
    "provision.py": "Генерация служебных реквизитов, проверка сертификатов и сетевая политика nftables.",
    "snapshot.py": "Холодное резервирование, проверка входного архива и поэтапное восстановление.",
    "bundle.py": "Инвентаризация и проверка содержимого автономного носителя.",
    "ops/rotation.py": "Координация смены секретов на уровне хоста с контрольной копией.",
    "soc/rotation.py": "Смена реквизитов через локальные API и проверка отказа прежних значений.",
    "api.py": "HTTPS-функции портала, групповой приём событий, доказательства и управление инцидентами.",
    "auth.py": "Сессии, локальная аутентификация и LDAPS. Полномочия определяет назначение в SOC.",
    "db.py": "Подключение к PostgreSQL, контроль идентичности активов и журналирование.",
    "ingest.py": "Привязка к доверенному каналу, дедупликация, контроль полноты и расчёт состояния.",
    "receiver.py": "Приём датаграмм и кадров, привязка маршрута, очередь и сокращённое представление для Wazuh.",
    "spool.py": "Раздельный контроль сокета UDP и очереди SQLite. Снятие записи после подтверждения.",
    "test_udp.py": "Проверки потерь конкретного сокета, недоступных счётчиков и сохранения ручных настроек.",
    "indexer.py": "Разрешения, шаблоны индексов, публикация, проверка и удаление завершённых суточных индексов.",
    "query.py": "Общая область выборки для карточек, показателей, поиска и отчётов.",
    "reports.py": "CSV с защитой от формул, экранированный HTML и PDF с кириллицей.",
    "rules.py": "Окна корреляции, основания, исключения и сохранение повторных срабатываний.",
    "schema.sql": "Таблицы, индексы и связи между событиями, записями состояния, доказательствами и инцидентами.",
    "settings.py": "Чтение параметров и отдельных файлов секретов, разбор времени и передача состояния служб.",
    "setup.py": "Однократное начальное развёртывание и последующие проверки штатных интерфейсов.",
    "usb.py": "Связь наблюдений одного накопителя, закрытие сеансов и отказ от неоднозначных совпадений.",
    "wazuh.py": "Приём архивов, разбор кодировок, обновление состояния агентов и инвентаризация.",
    "worker.py": "Независимые циклы обработки, контроль источников и ограниченная доставка уведомлений.",
    "zabbix.py": "Подготовка мониторинга сервера и получение измерений под отдельной учётной записью.",
    "soc/adapters/__init__.py": "Реестр адаптеров и общий контракт входного события, разбор CEF и LEEF.",
    "endpoints.py": "Поля Windows, Linux, USB, учётных записей, локальной политики, FIM и уязвимостей.",
    "offline_cache.py": "Проверка автономного кэша и управляемое дополнение systemd для изолированного узла.",
    "test_cache.py": "Проверка подписей, контрольных сумм и распознавания действующей настройки DNF.",
    "devices.py": "Выбор сети, сопоставление отправителя и ID агента, история параметров до и после изменений.",
    "device_api.py": "Доступ по площадке к конфигурации, отметкам просмотра, отключению и выгрузке.",
    "packages.py": "Персональная регистрация через Wazuh API и выдача файлов для оборудования и АРМ.",
    "network.py": "Пассивное распознавание Syslog, признаков оборудования и согласованных форматов.",
    "devices.js": "Регистрация, индикация первого сообщения и сравнение фактических настроек в портале.",
    "personal.sh": "Установка на новую станцию Linux с проверенным RPM и личным удостоверением.",
    "personal.conf.in": "Локальные настройки Wazuh Agent для узла с ключом, выданным через портал.",
    "test_onboarding.py": "Независимость рабочих данных от тестовых, конкурентная регистрация и видимость истории.",
    "device_qa.py": "Приём реальных UDP и TCP с двух выделенных адресов и проверка тестовых событий и истории.",
    "device_browser.py": "Браузерная проверка карточки, выгрузок, настроек оборудования и выдачи пакета для Linux.",
    "netbios.py": "Проверка имени Windows по номеру агента и свежему снимку ОС. Запись изменения в историю актива.",
    "agent_ip.py": "Уточнение IPv4 подтверждённого АРМ через Wazuh и инвентаризацию сетевых интерфейсов с учётом конфликтов адресов.",
    "test_z_windows_marker.py": "Проверка учебной метки Windows по каналу, номеру события и источнику в заголовке.",
    "identity_browser.py": "Проверка имени NetBIOS в реестре и карточке через браузер. Сверка с API и сохранённым названием. Историю изменений и поиск проверяют отдельно в tests/test_packages.py.",
    "verify-agent.vbs": "Подготовка журналов СНИ, проверка соединения агента и открытия журнала перед запуском задания.",
    "test_packages.py": "Проверки выдачи комплектов, конфликтов, привилегий и подтверждения связи.",
    "industry.py": "Сетевые сообщения, Kaspersky, Zabbix, пассивные источники АСУ ТП и произвольные события.",
    "app.js": "Навигация, фильтры, действия пользователя, экспорт и работа с историей браузера.",
    "views.js": "Графики и таблицы разделов на основе разрешённой сервером выборки.",
    "common.js": "Подписи, значки, безопасный вывод текста и форматирование.",
    "app.css": "Светлая и тёмная схемы портала, типографика, мобильные размеры.",
    "legacy-xp.js": "Восстановление кириллицы в WinEvtLog для подтверждённых идентификаторов XP и персональных комплектов.",
    "catalog.py": "Образцы входных данных, примеры привязки и сверка схем с реальными функциями разбора.",
    "collectors.py": "Воспроизводимые изменения импортированных сборщиков. Не запускается на рабочих узлах.",
    "dashboards.py": "Генерация и проверка ссылок штатных сохранённых объектов Wazuh Dashboard.",
    "images.py": "Загрузка по дайджесту для linux/amd64 и проверка локальных тегов.",
    "policy.py": "Извлечение сравнения из утверждённого HTML без исполнения сценариев исходного документа.",
    "upload.py": "Передача JSONL с проверкой сертификата, полномочий и назначения ключа.",
    "windows.py": "Формирование отдельного комплекта для выбранной версии ОС и проверка установщика агента.",
    "ReadPolicy.c": "Получение действующего предела возраста пароля через NetUserModalsGet. Установочные функции отсутствуют.",
    "sources.py": "Воспроизводимая инвентаризация пяти исходных репозиториев по контрольным суммам.",
    "guide.py": "Сборка автономного справочника и привязка комментариев к точным файлам проекта.",
    "release.py": "Повторяемая упаковка, сверка всех байтов архива и контроль неизменности при повторной сборке.",
    "soc.ndjson": "Импортируемые панели, поиски и шаблоны. Каждая строка является отдельным объектом.",
    "ossec.conf": "Параметры Wazuh Manager, архивы JSON и регистрация агентов.",
    "nginx.conf.in": "Внешний TLS, проверка источника запроса, маршрутизация и обязательная сессия SOC.",
}
FOLDER = {
    "adapters": "Схема рекомендуемой записи, нормализованные поля, тестовые данные и пример привязки.",
    "config": "Шаблон узла. Перед изменением проверьте, копируется файл или генерируется при применении параметров.",
    "docs": "Исходный материал руководства. Встроен без сетевых зависимостей.",
    "tests": "Проверка или тестовое окружение. Воспроизведение разрешено только на выделенном стенде.",
    "soc": "Исполняемый модуль или локальный ресурс портала.",
    "manifests": "Происхождение, контрольные суммы либо условия использования стороннего материала.",
    "rules": "Правила штатного анализатора Wazuh. Их идентификаторы независимы от номера инцидента SOC.",
    "decoders": "Декодер Wazuh для входных записей лаборатории. Обрабатывается до правил.",
    "agents": "Комплект конечного узла. Проверяется перед применением на новой машине.",
}


def enc(b):
    return base64.b64encode(b).decode("ascii")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def js(v):
    return escape(json.dumps(v, ensure_ascii=False, indent=2))


def clean(s):
    return escape(str(s))


def cell(status):
    cls = {"PASS": "pass", "FAIL": "fail", "BLOCKED": "blocked", "NOT TESTED": "pending"}[status]
    return '<span class="status ' + cls + '">' + status + "</span>"


def table(head, rows):
    hdr = "".join('<th scope="col">' + clean(x) + "</th>" for x in head)
    cells = "".join("<tr>" + "".join("<td>" + v + "</td>" for v in r) + "</tr>" for r in rows)
    return (
        '<div class="table" tabindex="0"><table><thead><tr>'
        + hdr
        + "</tr></thead><tbody>"
        + cells
        + "</tbody></table></div>"
    )


def anchor(k):
    return "file-" + sha(k.encode())[:15]


def link(k, display=None):
    return '<a href="#' + anchor(k) + '">' + clean(display or k) + "</a>"


def listing(files):
    snippets = []
    for k, raw in files.items():
        name = k.split("/")[-1]
        note = NOTES.get(k, NOTES.get(name, FOLDER.get(k.split("/")[0], "")))
        if name.endswith(".sh") and "/" not in k and not note:
            note = "Входная команда оператора. Параметры передаются модулю ops.cli."
        if not note:
            note = "Файл структуры проекта и условий сборки."
        if name == "__init__.py" and not raw.strip():
            note = "Граница пакета Python. Код при импорте не исполняется."
        if k.endswith((".exe", ".ttf")):
            details = "Двоичный файл"
            block = (
                "<p>"
                + (
                    "Исходный код и процедура сборки приведены в "
                    + link("agents/windows/legacy/ReadPolicy.c")
                    + " и "
                    + link("agents/windows/legacy/Build-ReadPolicy.ps1")
                    + "."
                    if k.endswith(".exe")
                    else "Файл шрифта сопровождается " + link("soc/static/fonts/OFL.txt", "лицензией OFL") + "."
                )
                + "</p>"
            )
        else:
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                text = raw.decode("utf-16")
                charset = "UTF-16"
            elif k.endswith("/install-task-xp.cmd"):
                text = raw.decode("cp866")
                charset = "CP866"
            else:
                text = raw.decode("utf-8-sig")
                charset = "UTF-8"
            text = text.replace("\r\n", "\n")
            details = charset + " · " + str(len(text.splitlines())) + " строк"
            block = '<pre tabindex="0">' + escape(text) + "</pre>" if text else ""
        snippets.append(
            '<details data-path="'
            + clean(k)
            + '" id="'
            + anchor(k)
            + '"><summary>'
            + clean(k)
            + " <small>"
            + details
            + " · "
            + str(len(raw))
            + " Б</small></summary><div><p>"
            + clean(note)
            + '</p><p class="digest">SHA-256 '
            + sha(raw)
            + "</p>"
            + block
            + "</div></details>"
        )
    return (
        "<p>Откройте имя файла для чтения комментария и полного текста. Поиск проверяет путь и, начиная с трёх символов, содержимое. "
        "Размеры и контрольные суммы относятся к исходным байтам. Для копирования файлов с обязательной кодировкой используйте архив. "
        "При печати развёрнуты только открытые файлы.</p>"
        '<div class="filter"><input id="file-filter" type="search" aria-label="Путь или фрагмент" placeholder="Путь или фрагмент кода">'
        '<button id="collapse">Свернуть всё</button><output id="match-count"></output></div>'
        '<div class="listing">' + "".join(snippets) + "</div>"
    )


def adapters(files):
    rows = []
    for k, data in files.items():
        if not k.startswith("adapters/") or not k.endswith(".schema.json"):
            continue
        key = k.split("/")[1].split(".")[0]
        doc = json.loads(data)
        x = doc["x-soc"]
        example = {"asset": x["asset"]}
        if "feed" in x:
            example.update(feed=x["feed"], syslog_route=x["syslog_route"])
        title = clean(key) + " · " + clean(doc["title"])
        rows.append(
            "<details><summary>"
            + title
            + "</summary><div><p>"
            + clean(x["instruction"])
            + "</p><p>Поля после разбора — <code>"
            + clean(", ".join(x["normalized_fields"]))
            + "</code>.</p><p>Ожидаемые типы — <code>"
            + clean(", ".join(x["expected_kinds"]))
            + "</code>.</p><h4>Пример настройки</h4><pre>"
            + js(example)
            + "</pre><h4>Синтетические записи</h4><pre>"
            + js(doc["examples"])
            + "</pre><p>"
            + link(k, "Полная схема JSON Schema 2020-12")
            + "</p></div></details>"
        )
    return "".join(rows)


def trace(files):
    rows = []
    for name, v in json.loads(files["manifests/sources.json"])["repositories"].items():
        url = clean(v["url"] + "/tree/" + v["commit"])
        rows.append(
            [
                '<a rel="noreferrer" href="' + url + '">' + clean(name) + "</a>",
                "<code>" + clean(v["commit"]) + "</code>",
                str(len(v["files"])),
            ]
        )
    data = json.loads(files["manifests/transfer.json"])
    return (
        table(["Проект", "Ревизия Git", "Файлов"], rows)
        + "<h3>Матрица переноса</h3>"
        + table(
            ["Функция и происхождение", "Реализация в SOC", "Проверка", "Статус"],
            [
                [clean(f), link(k) + "<br>" + clean(description), clean(trial), cell(status)]
                for f, k, description, trial, status in data
            ],
        )
    )


def evidence(report):
    if not report:
        return (
            '<div class="note">Это издание вложено в проверяемый архив. После испытания архива итоговый журнал с его SHA-256 '
            "размещается рядом с ним в <code>acceptance.json</code> и в дополненном издании <code>SOC.html</code>. "
            "Отсутствие журнала означает, что результаты приёмки именно этого экземпляра не предъявлены.</div>"
        )
    out = [
        "<h3>Подтверждение конкретной сборки</h3>",
        '<p class="digest">SHA-256 ' + clean(report["sha256"]) + "</p>",
    ]
    out.append('<p class="digest">SHA-256 файла offline/SHA256SUMS ' + clean(report["offline_sha256"]) + "</p>")
    out.append("<p>" + " · ".join(cell(k) + " " + str(v) for k, v in report["summary"].items()) + "</p>")
    out.append(
        '<p>Перечень контрольных сумм и протокол доступны в <a href="SHA256SUMS">SHA256SUMS</a> и <a href="acceptance.json">acceptance.json</a>. Ссылки на доказательства работают при сохранении структуры каталога поставки.</p>'
    )
    out.append(
        table(
            ["Среда или компонент", "Версия и сведения"],
            [[clean(k), clean(v)] for k, v in report["versions"].items()],
        )
    )
    for status in ("PASS", "FAIL", "BLOCKED", "NOT TESTED"):
        rows = [r for r in report["checks"] if r["status"] == status]
        out.append("<h4>" + cell(status) + " · " + str(len(rows)) + "</h4>")
        if not rows:
            continue
        out.append(
            table(
                ["Дата UTC и испытание", "Ожидание", "Фактический результат", "Основание"],
                [
                    [
                        "<b>"
                        + clean(r["id"])
                        + "</b><br>"
                        + clean(r["at"])
                        + "<br>"
                        + clean(r["name"])
                        + "<br><small>"
                        + clean(r["class"])
                        + "</small>",
                        clean(r["expected"]),
                        clean(r["actual"]),
                        "<br>".join(
                            '<a href="' + clean(p) + '">' + clean(p.split("/")[-1]) + "</a>" for p in r["proof"]
                        )
                        or "—",
                    ]
                    for r in rows
                ],
            )
        )
    return "".join(out)


def render(files, version, report=None):
    def text(k):
        return files[k].decode("utf-8-sig")

    layout = text("docs/layout.html")
    css = (
        text("docs/guide.css")
        .replace("@@font@@", enc(files["soc/static/fonts/GolosText.ttf"]))
        .replace("@@mesh@@", enc(files["soc/static/mesh.svg"]))
    )
    script = text("docs/guide.js")
    nav = []
    pages = []
    pinned = json.loads(files["manifests/images.json"])
    rules = json.loads(files["config/rules.json"])["rules"]

    def clause(k):
        if k not in files:
            raise ValueError("No source " + k)
        return link(k)

    dynamic = {
        "trace": lambda: trace(files),
        "adapters": lambda: adapters(files),
        "architecture": lambda: text("docs/architecture.svg"),
        "lifecycle": lambda: text("docs/lifecycle.svg"),
        "usb": lambda: text("docs/usb.svg"),
        "results": lambda: evidence(report),
        "version": lambda: clean(version),
        "rules": lambda: table(
            ["Сценарий", "ID", "Приоритет", "Окно, с", "Порог", "Подавление, с", "ATT&CK"],
            [
                [
                    clean(x)
                    for x in (
                        r["title"],
                        r["id"],
                        "P" + str(r["priority"]),
                        r["window"],
                        r["threshold"],
                        r["suppress"],
                        r["mitre"] or "—",
                    )
                ]
                for r in rules
            ],
        ),
        "images": lambda: table(
            ["Образ", "Версия", "Контрольная сумма манифеста linux/amd64"],
            [
                [
                    clean(v["image"]),
                    clean(v["version"]),
                    '<span class="digest">' + clean(v["digest"]) + "</span>",
                ]
                for v in pinned.values()
            ],
        ),
        "listing": lambda: listing(files),
    }
    for no, (key, name) in enumerate(CHAPTERS, 1):
        index = str(no).zfill(2)
        nav.append('<a href="#' + key + '"><span>' + index + "</span>" + clean(name) + "</a>")
        content = text("docs/chapters/" + key + ".html") if key != "listing" else "@@listing@@"
        content = re.sub(r"@@file:([a-zA-Z0-9_./-]+)@@", lambda m: clause(m[1]), content)
        content = re.sub(r"@@([a-z]+)@@", lambda m: dynamic[m[1]](), content)
        # Scroll wide operational tables, leave native controls reachable at 320 px.
        if key not in ("trace", "supply", "correlation", "results", "listing", "adapters"):
            content = content.replace("<table>", '<div class="table" tabindex="0"><table>').replace(
                "</table>", "</table></div>"
            )
        pages.append(
            '<section class="chapter" id="'
            + key
            + '"><div class="kicker">Раздел '
            + index
            + "</div><h2>"
            + clean(name)
            + "</h2>"
            + content
            + "</section>"
        )
    parts = {
        "version": clean(version),
        "css": css,
        "js": script,
        "hash": enc(hashlib.sha256(script.encode()).digest()),
        "nav": "".join(nav),
        "chapters": "\n".join(pages),
        "logo": text("soc/static/mark.svg"),
    }
    return re.sub(r"@@([a-z]+)@@", lambda m: parts[m[1]], layout)
