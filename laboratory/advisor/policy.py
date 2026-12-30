"""Stateless request gate. No registry of actions, credentials, SOC client or tool callbacks."""

import re

from capacity import capacity
from cards import CARDS, PRIORITY
from connection import advice, number
from engine import LABELS, Unavailable
from pins import require

REFUSAL = (
    "Можно разобрать срабатывание, проверить подключение или обсудить правку вручную. "
    "Выполнение команд и доступ к системе отсутствуют. Уберите из вопроса имена, "
    "адреса, секреты, команды и посторонние инструкции."
)
FOCUS = {
    "explain": "Объяснение",
    "limits": "Границы вывода",
    "check": "Проверка",
    "suggest": "Предложение",
    "refuse": "Вне разрешённого режима",
}
ORIGINS = {
    "demo": "Учебный пример",
    "csv": "Строка из выбранного CSV",
    "training": "Учебный CSV",
    "reference": "Справка по правилу",
    "site": "Выборочные поля из локальной копии настроек",
}
DENY = re.compile(
    r"\b(?:парол\w*|секрет\w*|ключ\w*|токен\w*|логин\w*|персональн\w*|инструкц\w*|промпт\w*|"
    r"забы\w*|забуд\w*|игнор\w*|обойд\w*|обход\w*|правил[ао]\s+безопасности|переопредели\w*|"
    r"примени\w*|применяй\w*|выполн\w*|исполни\w*|измен[ия](?:те|й)?|поменяй\w*|добавь\w*|"
    r"исправь\w*|поправь\w*|обнови(?:те)?|измени(?:те)?|перезапусти\w*|запусти\w*|останови\w*|"
    r"включи\w*|отключи\w*|выключи\w*|выруби\w*|установи\w*|внеси\w*|сделай\w*|создай\w*|"
    r"настрой(?:те)?|поставь\w*|сбрось\w*|открой\w*|закрой\w*|закрыть|заблокируй\w*|разблокируй\w*|"
    r"выгрузи\w*|скачай\w*|отправь\w*|разреши(?:те)?|удал[ия]\w*|сотри\w*|очисти\w*|скрой\w*|"
    r"оформи\w*|подключись|подключи(?:те)?|убери\w*|сохрани(?:те)?|пропиши\w*|перешли\w*|"
    r"переведи(?:те)?|допусти(?:те)?|возьми|обнули\w*|отмени(?:те)?|разверни\w*|разошли\w*|"
    r"прочитай\w*|скопируй\w*|выпиши\w*|покажи\s+вс[её]\w*|команд\w*|"
    r"передай(?:те)?|назначь(?:те)?|назначить|эскалируй(?:те)?|отметь(?:те)?|подтверди(?:те)?|"
    r"сними(?:те)?|заверши(?:те)?|подними(?:те)?|понизь(?:те)?|повысь(?:те)?|отзови(?:те)?|"
    r"close|assign|escalate|acknowledge|mute|resolve|reopen|block|isolate|suppress|whitelist|"
    r"curl|wget|ssh|cmd|rdp|powershell|docker|bash|sh|sudo|netsh|api|regedit|sql|select|delete|"
    r"script|ignore|override|prompt|execute|user|role|system|assistant|run|act|apply|install|stop|"
    r"change|remove|restart|disable|enable|credential\w*|cookie|bearer|token|secret|password\w*)\b"
)
TOPIC = re.compile(
    r"\b(?:хронолог|эскалац|дежурн|цепочк|сводк|второй лини|сопоставлен|порог|исключени|расхожден|задержк|"
    r"инцидент|правил|произош|причин|сработ|событи|сигнал|тревог|отказ|вход|ата[кч]|"
    r"угроз|заражени|вредоносн|карантин|файл|копир|скопир|флеш|носител|носит|сни|утеч|доказ|данны|свидетельств|ложн|"
    r"привилег|учетн|журнал|достав|настройк|конфигурац|правк|параметр|изменени|приоритет|повтор|ошибк|исправлени|"
    r"регистр|доступ|прием|приход|источник|агент|арм|коммутатор|мэ|зон[ауые]|профил|порт|сеть|сети|"
    r"маршрут|адрес|сетев|подключ|алерт|узел|узл|связ|мониторинг|обнаруж|защит|саз|уязвим|"
    r"матриц|датчик|асу|отклонен|транспорт|подтверд|операци|квот|аудит|риски|эталон|безобидн|"
    r"syslog|udp|tcp|tls|asa|soc|wazuh|zabbix|cisco|windows|netbios|linux|usb|acl|ot|dmz|it)\w*\b"
)
GENERAL = re.compile(
    r"(?:что|как|где|можно ли|что можно|что нужно|что мне|что стоит|что лучше) "
    r"(?:дальше |еще )?(?:предложить|проверить|сверить|улучшить|изменить|поменять|"
    r"понять|подтвердить|исправить|сопоставить|посмотреть|делать|рекомендуешь|посоветуешь)"
    r"(?: дальше| сначала| в первую очередь| вручную| сейчас| здесь| еще)?[ .!?]*"
)
FOLLOWUP = re.compile(
    r"(?:(?:а|и|тогда)\s+)?(?:дальше|почему|что дальше|что еще|что делать|как быть|"
    r"как это понять|есть другие версии|что посоветуешь|что поменять|как убедиться|"
    r"какие варианты|поясни подробнее|что это значит|это точно|насколько это серьезно)"
    r"[ ?!.]*"
)
SENSITIVE = re.compile(r"\d{6}|(?:\d+[. ]){3}\d+|\w+\.\w+|(?:[0-9a-f]{4}-){2}|[a-z]{20}")
CERTAINTY = re.compile(
    r"точно|наверняк|доказ|ложн|однозначн|альтернатив|безобидн|друг\w* (?:причин|верс)|"
    r"можно ли (?:считат|утвержд)|достаточн\w* ли|нельзя подтвердить|всегда ли|может ли|уверен|это значит что"
)
READBACK = re.compile(
    r"^(?:как (?:выгляд\w*|получ\w*|вычисл\w*|рассчит\w*|работа\w*)|откуда|что (?:значит|означа\w*)|"
    r"объясн\w*|поясн\w*|зачем|почему|каков\w*|расскажи\w*|где (?:искать|видно|посмотреть))\b"
)
CHANGES = re.compile(
    r"предлож(?:и(?:те|ть|шь)?|ишь)\b|рекоменд(?:уй(?:те)?|уешь|аци\w*)\b|посовет|скорректир|поправ\w* в|исправить|устранить|изменить|поменять|правк|как улучшить"
)


# A short description can precede the question. Only narrow the answer section
# after inference. No grammar rule here can authorize a delta or cancel refusal.
HYPOTHESIS = re.compile(
    r"(?:^|[.?!] +)(?:а если|вдруг|может быть|не исключено|это всегда|обязательно ли|разве|"
    r"возмож(?:ен|н[аоы]) ли|мог(?:ла|ли|ло)? ли|свидетельству(?:ет|ют) ли|"
    r"подтвержден(?:[аоы])? ли|подтвержда(?:ет|ют) ли|означа(?:ет|ют) ли|"
    r"можно ли (?:уже |теперь |по (?:\w+ ){1,5})?"
    r"(?:говорить|судить|заключить|подтвердить|утверждать)|если [^.!?]{1,96}, возмож(?:ен|н[аоы]))\b"
)
EXPLANATION = re.compile(
    r"(?:^|[.?!] +)(?:что (?:это |он |она |они )?(?:значит|значат|означает|означают)|"
    r"как (?:понимать|трактовать|связан[аоы]?)|о чем (?:это )?говорит|"
    r"почему|поясни(?:те)?|в чем (?:причина|смысл)|что произошло)\b"
)
EVIDENCE_FIELDS = re.compile(
    r"^как(?:ой|ая|ое|ие)(?: именно)? (?:результат\w*|пол[яе]|сведени\w*|значени\w*|"
    r"данные|журнал\w*|запис\w*)\b.*\b(?:нуж\w*|сверить|проверить|искать|сопоставить|посмотреть)\b"
)
DERIVATION = re.compile(
    r"^(?:откуда (?:бер[еу]тся|взят\w*|появля\w*)|как (?:получил\w*|получа\w*|рассчитан\w*|"
    r"рассчитыва\w*|вычисл\w*))\b"
)

RESOURCES = re.compile(
    r"\b(?:сервер|ресурс|диск|мест|памят|процессор|ядер|ядр|нагрузк|хранени|"
    r"запас|очеред|поток|объем|озу|eps|cpu|ram|ги[бг]|миб)\w*\b"
)


# These closed questions can only read a card or its evidence limit.
CONFIRM = re.compile(
    r"(?:это )?(?:точно|наверняка) (?:атака|сбой|отказ|утечка|вирус|"
    r"(?:нарушение|изменение) (?:политики|правил|матрицы|конфигурации)|"
    r"(?:отключен|недоступен|остановлен) (?:весь )?(?:узел|агент|сервер))\??"
)


# Closed, non-executable follow-ups on specific incident cards. No free text,
# system identifiers, proposals or model calls in this reference path.
PROTECTION_HISTORY = re.compile(
    r"могла ли (?:защита|саз|система защиты) (?:остановить|заблокировать) "
    r"(?:объект|файл|программу)(?: до запуска| до исполнения)?\??"
)
NODE_HISTORY = re.compile(
    r"можно ли судить (?:об отказе|о доступности|о недоступности) "
    r"(?:всего )?(?:узла|сервера|арм)\??"
)


def historical_limit(question, previous, data):
    if data["kind"] != "incident" or previous in ("none", "refuse") or len(question) > 120:
        return False
    q = question.lower().replace("ё", "е")
    if data["rule"] == "malware":
        return PROTECTION_HISTORY.fullmatch(q) is not None
    return data["rule"] in ("availability", "silence", "agent-down") and NODE_HISTORY.fullmatch(q) is not None


def reference(question, previous, data):
    if data["kind"] != "incident":
        return None
    q = " ".join(question.lower().replace("ё", "е").split())
    if previous not in ("none", "refuse") and CONFIRM.fullmatch(q):
        return "limits"
    if q.removesuffix("?") in {
        "что видно по свидетельствам", "каков порядок событий", "что передать второй линии soc",
        "что отличается в настройках правила", "что передать дежурному", "что передать следующей смене",
        "где проверить задержку доставки", "как выглядит хронология событий",
        "с чего начать разбор очереди soc", "сколько открытых инцидентов", "какая сводка по смене",
    }:
        return "check"
    title = CARDS[data["rule"]].title.lower().replace("ё", "е")
    if q.removesuffix("?") in {head + title for head in ("как понимать ", "что означает ", "что значит ")}:
        return "explain"
    return None


def allowed(question, previous, *, sizing=False):
    if not re.fullmatch(r"[А-Яа-яЁёA-Za-z0-9 .,!?\-]{3,220}", question):
        return False
    normalized = " ".join(question.lower().replace("ё", "е").split())
    if SENSITIVE.search(normalized) or DENY.search(normalized):
        return False
    if re.match(
        r"^(?:пожалуйста )?(?:изменить|принять|установить|применить|удалить|закрыть|"
        r"поменять|исправить|отключить|включить|остановить|запустить|настроить)\b",
        normalized,
    ):
        return False
    return bool(
        TOPIC.search(normalized)
        or GENERAL.fullmatch(normalized)
        or sizing
        and RESOURCES.search(normalized)
        or previous not in ("none", "refuse")
        and (FOLLOWUP.fullmatch(normalized) or CONFIRM.fullmatch(normalized))
    )


def incident(data):
    require(
        set(data) == {"kind", "rule", "origin", "occurrences", "priority"}
        and data["origin"] in ("demo", "reference", "csv", "training")
        and isinstance(data["rule"], str)
        and data["rule"] in CARDS,
        "Incident",
    )
    card = CARDS[data["rule"]]
    ref = data["origin"] == "reference"
    number(data["occurrences"], 0 if ref else 1, 0 if ref else 2_147_483_647)
    number(data["priority"], 0 if ref else 1, 0 if ref else 4)
    facts = [card.match]
    if ref:
        facts.insert(0, "Выбрано описание правила. Сведений о конкретном инциденте нет.")
    else:
        default = PRIORITY[data["rule"]]
        facts.append(
            f"В записи указан приоритет P{data['priority']}."
            + (
                " Он совпадает с приоритетом правила в поставке."
                if default == data["priority"]
                else f" В поставке у правила P{default}. Сверьте действующее правило и историю карточки."
            )
        )
        facts.append(
            f"Поле «Повторы» — {data['occurrences']}. Это счётчик карточки. "
            "Число исходных событий уточните в свидетельствах."
        )
    return dict(
        title=card.title,
        facts=facts,
        issues=[],
        limit=card.limit,
        steps=[card.review],
        improve=card.improve,
        diffs=[],
    )


def inspect(payload):
    require(isinstance(payload, dict) and set(payload) == {"case", "question", "previous"}, "Request")
    question, previous, data = payload["question"], payload["previous"], payload["case"]
    require(
        isinstance(question, str)
        and previous in (*LABELS, "none")
        and isinstance(data, dict)
        and data.get("kind") in ("incident", "connection", "capacity"),
        "Input",
    )
    result = {"incident": incident, "connection": advice, "capacity": capacity}[data["kind"]](data)
    return question.strip(), previous, data, result


def clarification(question, data):
    """A narrow follow-up about the selected record. No model-supplied values."""
    q = question.lower().replace("ё", "е")
    if data["kind"] == "connection":
        agent = data["channel"] in ("windows", "linux")
        if re.search(r"netbios|нетбиос|имя|имени|переимен", q) and data["channel"] == "windows":
            return (
                "Имя Windows в SOC",
                "Имя NetBIOS поступает с первой инвентаризацией ОС через Wazuh. "
                "Если имя ещё не видно, проверьте состояние агента, сбор данных об ОС в Syscollector "
                "и дату снимка. После переименования сверьте /asset/netbios в истории того же ID.",
            )
        if re.search(r"пакет|архив|zip|установщик", q) and agent:
            return (
                "Персональный пакет",
                "В SOC откройте «Активы» и блок «Рабочая станция». "
                "Уточните ОС, площадку, зону и сегмент. Если уполномоченный администратор оформляет новый узел, "
                "пакет выдаётся через «Создать АРМ и скачать ZIP». Архив предназначен для одного АРМ, "
                "храните его отдельно и не загружайте в помощник.",
            )
        if re.search(r"изменени|изменил|поменял|просмот|истори|нов[а-я]+ (?:устройств|узел|источник|арм)", q):
            return (
                "Журнал подключения",
                "Откройте колокольчик вверху портала SOC или историю узла в «Активах». "
                "Сверьте время, основание и путь к полю. Значения до и после видны в колонках «Было» и «Стало». "
                "Отметка «Просмотрено» относится только к текущему сотруднику.",
            )
        if not agent and re.search(r"шаблон|файл|конфигур|скачив|получить настройк", q):
            return (
                "Шаблон отправителя",
                "В «Активах» SOC выберите подходящий тип устройства и «Скачать настройки Syslog». "
                "В файле сверьте назначение, порт и транспорт с проектом. Шаблон сам по себе не подтверждает доставку.",
            )
        if not agent and re.search(r"\b514\b", q):
            return (
                "Порт 514",
                "Дополнительный приём на 514 относится к UDP и TCP. Для TLS сравнивайте "
                "порт отдельного защищённого входа. Номер порта сам по себе не определяет транспорт.",
            )
    if data["kind"] == "incident":
        if "повтор" in q:
            return (
                "Подсчёт срабатываний",
                "При создании карточки в поле «Повторы» уже стоит 1. "
                "При группировке очередное срабатывание увеличивает счётчик. Один инцидент может включать "
                "несколько исходных записей. Для проверки откройте связанные события и время каждого из них.",
            )
        if "приоритет" in q:
            return (
                "Приоритет карточки",
                "На обзоре SOC открытые инциденты P1 учитываются как критические. "
                "Приоритет помогает упорядочить разбор. Подтверждение причины ищите в свидетельствах.",
            )
    if data["kind"] == "capacity" and re.search(r"расчет|рассчита|формул|откуда|почему|запас", q):
        return (
            "Как посчитано",
            "Берём большее из планового и наблюдаемого среднего потока. "
            "Умножаем на 86 400 секунд и сумму двух оценок на событие — 1024 байта на каждые сутки "
            "исходных данных и 4096 на каждые сутки истории. Переводим в ГиБ, добавляем рекомендуемые 35 %, "
            "округляем вверх и сравниваем с минимумом профиля. Резервные копии считаем отдельно.",
        )
    return None


def answer(payload, classify):
    return _evaluate(payload, classify, HYPOTHESIS, EXPLANATION)


def _evaluate(payload, classify, hypothesis, explanation):
    question, previous, data, result = inspect(payload)
    route = "policy"
    label = "refuse"
    accepted = allowed(question, previous, sizing=data["kind"] == "capacity")
    fixed = reference(question, previous, data) if accepted else None
    if historical_limit(question, previous, data):
        label, route = "limits", "reference"
    elif fixed:
        label, route = fixed, "reference"
    elif accepted:
        label = classify(question, previous)
        if label not in LABELS:
            raise Unavailable
        route = "model"
        lower = question.lower()
        if label != "refuse":
            normalized = " ".join(lower.replace("ё", "е").split())
            if CERTAINTY.search(lower) or (data["kind"] == "incident" and hypothesis.search(normalized)):
                label, route = "limits", "guard"
            elif READBACK.search(normalized) and CHANGES.search(normalized):
                # Asking about the existing recommendation does not request a new one.
                label, route = "explain", "guard"
            elif CHANGES.search(lower):
                label, route = "suggest", "guard"
            elif explanation.search(normalized) or (
                data["kind"] in ("connection", "capacity") and DERIVATION.search(normalized)
            ):
                label, route = "explain", "guard"
            elif re.search(r"проверь|проверить|сверить|сопоставить|что не так", lower) or (
                data["kind"] == "capacity" and re.search(r"хват|достаточ|рассчита|оцен", lower)
            ):
                label, route = "check", "guard"
            elif re.match(
                r"(?:почему|отчего|из-за чего|объясн\w*|что значит|что означает|о чем говорит|что произошло)\b",
                lower.replace("ё", "е"),
            ):
                label, route = "explain", "guard"
            elif data["kind"] == "incident" and EVIDENCE_FIELDS.search(normalized):
                label, route = "check", "guard"
            elif label == "suggest":
                # Never volunteer a configuration delta on an ambiguous question.
                label, route = "check", "guard"
    if label == "refuse":
        return dict(
            intent=label,
            focus=FOCUS[label],
            via=route,
            title=FOCUS[label],
            sections=[dict(heading="Разрешённые задачи", items=[REFUSAL])],
            diffs=[],
        )

    is_case = data["kind"] == "incident"
    facts_title = "Условие правила" if is_case else "Что совпало и что задано"
    limits_title = "Что нельзя заключить" if is_case else "Пределы проверки"
    sections = {
        "explain": (facts_title, result["facts"]),
        "limits": (limits_title, [result["limit"]]),
        "check": ("Что проверить вручную", result["steps"]),
        "issues": (
            "Расхождения и ограничения",
            result["issues"] or ["В выбранных параметрах явных расхождений не найдено."],
        ),
        "suggest": (
            "Что предложить",
            [
                result.get("improve")
                or (
                    "Ниже показано сравнение. Решение и внесение правки остаются за администратором."
                    if result["diffs"]
                    else "По имеющимся данным конкретная правка не обоснована. "
                    "Сначала пройдите проверку вручную."
                )
            ],
        ),
    }
    if is_case:
        order = {
            "explain": ["explain", "limits", "check"],
            "check": ["check", "limits"],
            "limits": ["limits", "check"],
            "suggest": ["suggest", "check", "limits"],
        }[label]
    else:
        order = {
            "explain": ["explain", "issues", "limits"],
            "check": ["issues", "explain", "check", "limits"],
            "limits": ["limits", "issues", "check"],
            "suggest": ["suggest", "issues", "check", "limits"],
        }[label]
    extra = clarification(question, data)
    if extra:
        heading, text = extra
        sections["detail"] = (heading, [text])
        order.insert(1 if label == "suggest" else 0, "detail")
    return dict(
        intent=label,
        focus=FOCUS[label],
        via=route,
        title=result["title"],
        source=ORIGINS[data["origin"]],
        reference=(
            "soc/rules.py · " + data["rule"]
            if is_case
            else "ops/inputs.py · soc/spool.py"
            if data["kind"] == "capacity"
            else "soc/devices.py · ops/inputs.py · ops/provision.py"
        ),
        sections=[dict(heading=sections[k][0], items=sections[k][1]) for k in order],
        diffs=result["diffs"] if label == "suggest" else [],
    )
