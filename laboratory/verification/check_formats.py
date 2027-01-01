"""Read-only checks for the 15 SOC 0.1.6 exports. Supply an authenticated tests.live client.

Only aggregate evidence leaves check(). Data stays in memory. The portal records
its usual audit entries for downloads. No login, files, or requests outside exports.
"""

import csv
import hashlib
import io
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from xml.etree import ElementTree

from pypdf import PdfReader


MEDIA = {"csv": "text/csv", "html": "text/html", "pdf": "application/pdf"}
EMPTY = "По выбранным условиям нет данных. Проверьте охват источников."
MARK = " · СИНТЕТИЧЕСКИЕ ДАННЫЕ"

# Keep this contract independent of the renderer. tests/live.py generates the
# Cisco fixture on qa-fw. The asset registry itself includes non-fixture assets.
# The USB section gives a single state table and is required for sessions.
# Each item gives filters, section title, table heading, row ID column, columns.
REPORTS = {
    "event": (
        dict(section="network", source="cisco", asset="qa-fw"),
        "Cisco и сети",
        "События",
        -1,
        "Время;Приём;Площадка;Зона;Сегмент;Актив;Источник;Тип;Описание;Данные;Приоритет;ID",
    ),
    "incident": (
        dict(section="incidents", rule="auth-chain"),
        "Инциденты",
        "Инциденты",
        -1,
        "Начало;Последнее;Актив;Правило;Описание;Статус;Ответственный;Приоритет;Повторы;ID",
    ),
    "asset": (
        dict(section="assets", asset="qa-fw"),
        "Активы",
        "Активы",
        0,
        "ID;Имя;Имя NetBIOS;Площадка;Зона;Сегмент;Тип;ОС;IP;Агент;Ответственный;Критичность;Статус;Пропуски",
    ),
    "state": (
        dict(section="usb"),
        "СНИ и USB",
        "Состояние на момент выгрузки",
        -1,
        "Время;Имя;Имя NetBIOS;Актив;Источник;Объект;Данные;Сведения;Событие",
    ),
    "session": (
        dict(section="usb"),
        "СНИ и USB",
        "Сеансы СНИ",
        -2,
        "Площадка;Актив;Устройство;Серийный номер;Наблюдение;Начало;Граница;Статус;Секунды;Первое событие;Последнее событие",
    ),
}


def _require(ok):
    if not ok:
        raise ValueError("Export contract mismatch")


def _safe(value):
    if value.lstrip(" \t\r\n\ufeff\u00a0").startswith(("=", "@", "-", "+")) or value.startswith(
        ("\r", "\n", "\t")
    ):
        return "'" + value
    return value


def _csv(body, columns):
    _require(body.startswith(b"\xef\xbb\xbf"))
    reader = csv.reader(io.StringIO(body.decode("utf-8-sig"), newline=""), delimiter=";", strict=True)
    _require(next(reader) == ["Синтетические данные", *columns])
    result = []
    for row in reader:
        _require(len(row) == len(columns) + 1 and row[0] == "ДА")
        _require(all(_safe(v) == v for v in row[1:]))
        result.append(row[1:])
    return result


def _html(body, title, heading, columns):
    text = body.decode("utf-8")
    _require(text.startswith('<!doctype html><html lang="ru"><meta charset="utf-8">'))
    _require(f"<title>{title}</title>" in text and text.endswith("</body></html>"))
    # The generated body is XML-compatible and contains only escaped data.
    root = ElementTree.fromstring(text[text.index("<body>") : -len("</html>")])
    _require(root.findtext("header") == "SOC" and root.findtext("h1") == title)
    _require(len(root.findall("h2")) == 1)
    tables = root.findall("table")
    if not tables:
        _require(root.findtext("h2") == heading + " · 0" and root[-1].text == EMPTY)
        return []
    _require(len(tables) == 1)
    table = tables[0]
    _require([v.text for v in table.findall("thead/tr/th")] == columns)
    rows = []
    for tr in table.findall("tbody/tr"):
        _require(len(tr) == len(columns) and all(c.tag == "td" and not len(c) for c in tr))
        rows.append([_safe(c.text or "") for c in tr])
    _require(rows and root.findtext("h2") == f"{heading} · {len(rows)}")
    return rows


def _compact(text):
    return "".join(text.split())


def _pdf(body, title, heading, columns):
    _require(body.startswith(b"%PDF-") and body.rstrip().endswith(b"%%EOF"))
    doc = PdfReader(io.BytesIO(body), strict=True)
    _require(not doc.is_encrypted and doc.metadata.title == title and doc.metadata.author == "SOC")
    _require(len(doc.pages) > 0)
    pages = []
    for number, page in enumerate(doc.pages, 1):
        content = _compact(page.extract_text())
        _require("SOCСЛУЖЕБНЫЙОТЧЁТ" in content and f"Стр.{number}" in content)
        pages.append(content)
    text = "".join(pages)
    _require(_compact(title) in pages[0])
    match = re.search(re.escape(_compact(heading)) + r"·([0-9]+)", pages[0])
    _require(match is not None)
    count = int(match[1])
    _require(_compact("".join(columns) if count else EMPTY) in text)
    return count, len(pages), text


def _one(client, path, params, table, fmt, baseline):
    _, section, heading, key, fields = REPORTS[table]
    columns, title = fields.split(";"), section + MARK
    result = {"status": "FAIL", "stage": "request"}
    try:
        response = client.get(path, params=params, follow_redirects=False)
        result["http"] = response.status_code
        _require(response.status_code == 200)
        result["stage"] = "headers"
        media = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        _require(media == MEDIA[fmt])
        _require(response.headers.get("content-disposition") == f'attachment; filename="soc-{table}.{fmt}"')
        body = response.content
        result.update(bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), stage="content")
        if fmt == "pdf":
            count, result["pages"], text = _pdf(body, title, heading, columns)
        else:
            rows = _csv(body, columns) if fmt == "csv" else _html(body, title, heading, columns)
            count = len(rows)
        _require(0 <= count <= 5000)
        result.update(rows=count, empty=count == 0, stage="agreement")
        if fmt == "csv":
            _require(all(row[key].strip() not in ("", "—") for row in rows))
            baseline = rows
        elif baseline is not None:
            _require(count == len(baseline))
            if fmt == "html":
                _require(rows == baseline)
            else:
                # ReportLab wraps long values and repeats column headings.
                # Check ordered record IDs rather than counting rendered lines.
                offset = 0
                for row in baseline:
                    marker = _compact(row[key])
                    offset = text.index(marker, offset) + len(marker)
        result.pop("stage")
        result["status"] = "PASS"
    except Exception:
        # Exceptions can contain the complete URL, a cell or a response excerpt.
        # Keep only the failed stage and continue checking the other formats.
        pass
    return result, baseline


def check(client):
    """Return a JSON-ready summary. The caller owns the signed-in HTTPS client."""
    url = urlsplit(str(client.base_url))
    if not (
        url.scheme == "https"
        and url.hostname
        and url.path in ("", "/")
        and url.username is None
        and url.password is None
        and not url.query
        and not url.fragment
    ):
        raise ValueError("Expected an HTTPS origin")
    end = datetime.now(timezone.utc).isoformat()
    reports = {}
    failed = empty = checked = 0
    for table, (selection, *_) in REPORTS.items():
        params = dict(selection, synthetic=True, hours=24, end=end)
        reports[table] = {}
        baseline = None
        for fmt in MEDIA:
            path = f"/api/export/{table}/{fmt}"
            item, baseline = _one(client, path, params, table, fmt, baseline)
            reports[table][fmt] = item
            checked += 1
            failed += item["status"] != "PASS"
            empty += item.get("empty", False)
    return dict(
        status="FAIL" if failed else "PASS", checked=checked, failed=failed, empty=empty, reports=reports
    )
