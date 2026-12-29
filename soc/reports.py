"""Offline reports share the same permissions and time range as the interactive views."""

import csv
import io
import json
from datetime import datetime
from functools import lru_cache
from html import escape
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)

from .query import SECTIONS
from .settings import BASE, site, utc

HEADINGS = {
    "session": "Сеансы СНИ",
    "event": "События",
    "incident": "Инциденты",
    "asset": "Активы",
    "state": "Состояние на момент выгрузки",
}
COLS = {
    "session": "site asset device serial origin started ended status seconds start_id end_id",
    "event": "ts received site zone segment asset source kind title quality priority id",
    "incident": "first_seen last_seen asset rule title status owner priority occurrences id",
    "asset": "id name netbios site zone segment kind os address agent owner criticality status missing",
    "state": "ts name netbios asset source subject quality data event_id",
}
LABELS = {
    "started": "Начало",
    "ended": "Граница",
    "origin": "Наблюдение",
    "seconds": "Секунды",
    "serial": "Серийный номер",
    "start_id": "Первое событие",
    "end_id": "Последнее событие",
    "device": "Устройство",
    "id": "ID",
    "ts": "Время",
    "received": "Приём",
    "site": "Площадка",
    "zone": "Зона",
    "segment": "Сегмент",
    "asset": "Актив",
    "source": "Источник",
    "kind": "Тип",
    "title": "Описание",
    "quality": "Данные",
    "priority": "Приоритет",
    "first_seen": "Начало",
    "last_seen": "Последнее",
    "rule": "Правило",
    "status": "Статус",
    "owner": "Ответственный",
    "occurrences": "Повторы",
    "name": "Имя",
    "netbios": "Имя NetBIOS",
    "os": "ОС",
    "address": "IP",
    "agent": "Агент",
    "criticality": "Критичность",
    "missing": "Пропуски",
    "subject": "Объект",
    "data": "Сведения",
    "event_id": "Событие",
}
TERMS = {
    "new": "Новый",
    "investigating": "В работе",
    "waiting": "Ожидание",
    "contained": "Локализован",
    "closed": "Закрыт",
    "detached": "Отключение",
    "interrupted": "Пропуск наблюдения",
    "connected": "Подключение",
    "present_after_gap": "После пропуска",
    "present_on_start": "При запуске",
    "false_positive": "Ложное срабатывание",
    "stale": "Устарели",
    "partial": "Неполные",
    "ok": "Получены",
    "gap": "Пропуск",
    "receipt_time": "По приёму",
    "future": "Из будущего",
    "delayed": "Задержка",
    "disabled": "Отключён",
    "current": "Актуально",
    "missing": "Нет данных",
    "unknown": "Неизвестно",
    "edit": "Изменение",
    "open": "Открытие",
    "group": "Группировка",
}


def pretty(v):
    if v is None:
        return "—"
    if isinstance(v, datetime):
        return v.astimezone(ZoneInfo(site()["timezone"])).strftime("%d.%m.%Y %H:%M:%S %z")
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False, default=str, sort_keys=True)
    return str(v)


def safe(s):
    # Avoid spreadsheet formulas even with whitespace, control characters or a BOM.
    text = pretty(s)
    if text.lstrip(" \t\r\n\ufeff\u00a0").startswith(("=", "@", "-", "+")) or text.startswith(
        ("\r", "\n", "\t")
    ):
        text = "'" + text
    return text


def as_csv(groups):
    buffer = io.StringIO(newline="")
    w = csv.writer(buffer, delimiter=";", quoting=csv.QUOTE_ALL)
    for name, cols, rows in groups:
        if len(groups) > 1:
            w.writerow([safe(name)])
        w.writerow(cols)
        for row in rows:
            w.writerow(safe(v) for v in row)
    return buffer.getvalue().encode("utf-8-sig")


def as_html(title, note, groups):
    page = [
        """<!doctype html><html lang="ru"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>""",
        escape(title),
        """</title>
<style>body{font:14px/1.45 system-ui;color:#152f45;margin:4%}header{color:#006d67;letter-spacing:.12em}
h1{margin:20px 0 8px}p{color:#426178}table{border-collapse:collapse;width:100%}
td,th{vertical-align:top;border-bottom:1px solid #d3dfe4;padding:8px;text-align:left;overflow-wrap:anywhere;white-space:pre-wrap}
th{background:#17394b;color:white}tr:nth-child(even){background:#f1f7f9}@page{size:A4 landscape;margin:14mm}
@media print{body{font-size:8pt}tr{break-inside:avoid}th{background:none;color:#152f45}}</style>
<body><header>SOC</header><h1>""",
        escape(title),
        "</h1><p>",
        escape(note),
        "</p>",
    ]
    for name, cols, rows in groups:
        page.append("<h2>" + escape(name) + " · " + str(len(rows)) + "</h2>")
        if not rows:
            page.append("<p>По выбранным условиям нет данных. Проверьте охват источников.</p>")
            continue
        page.extend(
            [
                "<table><thead><tr>",
                "".join("<th>" + escape(k) + "</th>" for k in cols),
                "</tr></thead><tbody>",
            ]
        )
        for row in rows:
            page.append("<tr>" + "".join("<td>" + escape(pretty(v)) + "</td>" for v in row) + "</tr>")
        page.append("</tbody></table>")
    return ("".join(page) + "</body></html>").encode()


@lru_cache
def font():
    pdfmetrics.registerFont(TTFont("Golos", str(BASE / "static/fonts/GolosText.ttf")))
    return "Golos"


def as_pdf(title, note, groups):
    reg = font()
    stream = io.BytesIO()
    page = landscape(A4)
    doc = SimpleDocTemplate(
        stream,
        pagesize=page,
        leftMargin=26,
        rightMargin=26,
        topMargin=40,
        bottomMargin=35,
        author="SOC",
        title=title,
        subject=note,
        pageCompression=1,
    )

    def para(v, size=8, color="#17394b"):
        text = escape(pretty(v)).replace("\n", "<br/>")
        return Paragraph(
            text,
            ParagraphStyle(
                "p",
                fontName=reg,
                fontSize=size,
                leading=size * 1.28,
                textColor=colors.HexColor(color),
                splitLongWords=1,
            ),
        )

    story = [para(title, 18), Spacer(1, 8), para(note, 9), Spacer(1, 18)]
    for name, cols, rows in groups:
        story.extend([para(name + "  ·  " + str(len(rows)), 12, "#006d67"), Spacer(1, 8)])
        if not rows:
            story.append(para("По выбранным условиям нет данных. Проверьте охват источников."))
            continue
        scores = [
            1.45
            if col in ("Описание", "Автор и действие", "Имя", "Событие", "ID")
            else 3.8
            if col in ("Сведения", "Значение")
            else 1
            for col in cols
        ]
        widths = [(doc.width - 12) * weight / sum(scores) for weight in scores]
        table = [[para(v, 7, "#ffffff") for v in cols]]
        for row in rows:
            # Split very large evidence fields into continuation rows with no silent truncation.
            cells = [pretty(v) for v in row]
            sizes = [max(70, int(w * 3.5)) for w in widths]
            while any(cells):
                table.append([para(v[:n], 7) for v, n in zip(cells, sizes)])
                cells = [v[n:] for v, n in zip(cells, sizes)]
        block = LongTable(table, colWidths=widths, repeatRows=1, splitByRow=1, splitInRow=1, hAlign="LEFT")
        block.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17394b")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f5f7")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 3),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                    ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#ccdde1")),
                ]
            )
        )
        story.extend([block, Spacer(1, 16)])

    def chrome(canvas, document):
        canvas.saveState()
        canvas.setFont(reg, 8)
        canvas.setFillColor(colors.HexColor("#006d67"))
        canvas.drawString(26, page[1] - 23, "SOC                                      СЛУЖЕБНЫЙ ОТЧЁТ")
        canvas.drawRightString(page[0] - 26, 16, "Стр. " + str(document.page))
        canvas.restoreState()

    doc.build(story, onFirstPage=chrome, onLaterPages=chrome)
    return stream.getvalue()


def encode(fmt, name, title, note, groups):
    body = {
        "csv": lambda: as_csv(groups),
        "html": lambda: as_html(title, note, groups),
        "pdf": lambda: as_pdf(title, note, groups),
    }[fmt]()
    media = {"csv": "text/csv", "pdf": "application/pdf", "html": "text/html"}[fmt]
    return Response(
        body,
        media_type=media,
        headers={"Content-Disposition": 'attachment; filename="soc-' + name + "." + fmt + '"'},
    )


def flag(value):
    return "Да" if value is True else "Нет" if value is False else "Неизвестно"


def account_tables(rows):
    # Each account remains tied to the original asset, snapshot and source event.
    totals = []
    users = []
    for r in rows:
        d = r["data"]
        ref = [r["asset"], d.get("run_id")]
        totals.append(
            [
                r["site"],
                *ref,
                r["ts"],
                TERMS.get(r["quality"], r["quality"]),
                d.get("threshold_days"),
                d.get("assessed"),
                d.get("exceeded"),
                d.get("never_expires"),
                d.get("disabled"),
                ", ".join(d.get("faults") or []) or "—",
                r["event_id"],
            ]
        )
        for u in d.get("users", []):
            users.append(
                [
                    *ref,
                    u.get("username"),
                    u.get("sid"),
                    flag(u.get("enabled")),
                    flag(u.get("locked")),
                    u.get("age_days"),
                    flag(u.get("never_expires")),
                    flag(u.get("policy_expired_calculated")),
                    flag(u.get("threshold_exceeded")) if u.get("assessed") else "Не оценивалось",
                    u.get("exclusion_reason") or u.get("collection_status"),
                    u.get("event_id"),
                ]
            )
    return [
        (
            "Снимки на момент выгрузки",
            [
                "Площадка",
                "Актив",
                "Снимок",
                "Время",
                "Данные",
                "Порог, дней",
                "Оценено",
                "Сверх порога",
                "Бессрочных активных",
                "Отключено",
                "Причины неполноты",
                "Событие",
            ],
            totals,
        ),
        (
            "Локальные записи",
            [
                "Актив",
                "Снимок",
                "Имя",
                "SID",
                "Включена",
                "Заблокирована",
                "Возраст, дней",
                "Бессрочная",
                "Срок по политике истёк",
                "Сверх порога",
                "Сбор или исключение",
                "Событие",
            ],
            users,
        ),
    ]


def comparison_tables(rows):
    changes = []
    parameters = []
    actions = {"review": "Предпросмотр", "applied": "Применение", "rollback": "Откат", "failed": "Ошибка"}
    for r in rows:
        p = r.get("comparison")
        if not p:
            continue
        ref = [r["id"], r["asset"], p.get("change")]
        changes.append(
            [
                *ref,
                r["ts"],
                p.get("computer"),
                actions.get(p.get("action"), p.get("action")),
                p.get("operator"),
                p.get("approver"),
                p.get("report_sha256"),
            ]
        )
        for v in p.get("values", []):
            parameters.append([*ref, *(v.get(k) for k in ("name", "before", "selected", "after", "result"))])
    if not changes:
        return []
    cols = ["Событие", "Актив", "Заявка"]
    return [
        (
            "Изменения PasswordPolicy Universal",
            cols + ["Время", "Узел", "Действие", "Исполнитель", "Согласовал", "SHA-256 отчёта"],
            changes,
        ),
        ("Сравнение параметров", cols + ["Параметр", "До", "Выбрано", "После", "Результат"], parameters),
    ]


def bundle(fmt, table, rows, scope):
    f = scope.f
    title = SECTIONS[f.section][0] + (" · СИНТЕТИЧЕСКИЕ ДАННЫЕ" if f.synthetic else "")
    start, end = scope.args["start"], scope.args["end"]
    note = (
        "От " + pretty(start) + " до " + pretty(end) + " · " + scope.user.login + " · " + site()["timezone"]
    )
    note += " · " + " / ".join(
        v for v in [f.site, f.object, f.zone, f.segment, f.asset, f.source, f.rule, f.kind, f.q] if v
    )
    # Bound expanded reports before rendering. A single snapshot or change may contain many rows.
    if table == "state" and f.section == "accounts":
        note += " · Показано последнее доступное состояние. Выбранный период относится к журналу событий."
        extra = sum(len(r["data"].get("users", [])) for r in rows)
    elif table == "event":
        note += " · Период по времени " + ("приёма" if f.clock == "receipt" else "события")
        extra = sum(1 + len(r["comparison"].get("values", [])) for r in rows if "comparison" in r)
    else:
        extra = 0
    if extra + len(rows) > 5000:
        raise HTTPException(413, "С детализацией более 5000 строк. Сузьте выборку.")
    keys = COLS[table].split()
    values = []
    for row in rows:
        vals = []
        for k in keys:
            v = row.get(k)
            if k in ("status", "quality", "origin"):
                v = "Нет отметки об отключении" if table == "session" and v == "open" else TERMS.get(v, v)
            vals.append(v)
        values.append(vals)
    groups = [(HEADINGS[table], [LABELS[k] for k in keys], values)]
    if table == "state" and f.section == "accounts":
        groups = account_tables(rows)
    if table == "event":
        groups.extend(comparison_tables(rows))
    if fmt == "csv" and f.synthetic:
        for _, cols, entries in groups:
            cols.insert(0, "Синтетические данные")
            for row in entries:
                row.insert(0, "ДА")
    return encode(fmt, table, title, note, groups)


def case_report(fmt, item, user):
    title = "Инцидент " + str(item["id"]) + (" · СИНТЕТИЧЕСКИЕ ДАННЫЕ" if item["synthetic"] else "")
    note = "Сформирован " + pretty(utc()) + " · " + user.login + " · " + site()["timezone"]
    data = [
        [LABELS[k], TERMS.get(item[k], item[k]) if k == "status" else item[k]]
        for k in COLS["incident"].split()
    ]
    data.extend(
        [
            ["Синтетические данные", "ДА" if item["synthetic"] else "Нет"],
            ["MITRE ATT&CK", item["mitre"] or "Не назначено"],
        ]
    )
    return encode(
        fmt,
        str(item["id"]),
        title,
        note,
        [
            ("Карточка", ["Параметр", "Значение"], data),
            (
                "Свидетельства",
                ["Время", "Приём", "Источник", "Описание", "ID", "SHA-256"],
                [
                    [v[k] for k in ("ts", "received", "source", "title", "id", "digest")]
                    for v in item["evidence"]
                ],
            ),
            (
                "Хронология",
                ["Время", "Автор и действие", "Сведения"],
                [
                    [v["ts"], v["actor"] + " · " + TERMS.get(v["action"], v["action"]), v["info"]]
                    for v in item["timeline"]
                ],
            ),
        ],
    )
