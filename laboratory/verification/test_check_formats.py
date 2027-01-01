"""In-memory export tests. The only dependency outside the standard library is pypdf."""

import csv
import hashlib
import io
import json
import unittest
from datetime import datetime
from html import escape
from types import SimpleNamespace
from uuid import UUID

from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DecodedStreamObject, DictionaryObject, NameObject, NumberObject

from laboratory.verification.check_formats import check


TYPES = {"csv": "text/csv; charset=utf-8", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}
TABLES = {
    "event": (
        "Cisco и сети",
        "События",
        -1,
        "Время;Приём;Площадка;Зона;Сегмент;Актив;Источник;Тип;Описание;Данные;Приоритет;ID",
    ),
    "incident": (
        "Инциденты",
        "Инциденты",
        -1,
        "Начало;Последнее;Актив;Правило;Описание;Статус;Ответственный;Приоритет;Повторы;ID",
    ),
    "asset": (
        "Активы",
        "Активы",
        0,
        "ID;Имя;Имя NetBIOS;Площадка;Зона;Сегмент;Тип;ОС;IP;Агент;Ответственный;Критичность;Статус;Пропуски",
    ),
    "state": (
        "СНИ и USB",
        "Состояние на момент выгрузки",
        -1,
        "Время;Имя;Имя NetBIOS;Актив;Источник;Объект;Данные;Сведения;Событие",
    ),
    "session": (
        "СНИ и USB",
        "Сеансы СНИ",
        -2,
        "Площадка;Актив;Устройство;Серийный номер;Наблюдение;Начало;Граница;Статус;Секунды;Первое событие;Последнее событие",
    ),
}
NO_DATA = "По выбранным условиям нет данных. Проверьте охват источников."
CELL = '=example;"учебный" <текст> &\nпродолжение'


def pdf_dict(**values):
    return DictionaryObject({NameObject("/" + name): value for name, value in values.items()})


def pdf_bytes(title, pages):
    """Write real PDF content streams with Cyrillic glyph names, without ReportLab or a font file."""
    writer = PdfWriter()
    writer.add_metadata({"/Title": title, "/Author": "SOC"})
    alphabet = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
    # Reserve codes 190..255 for the Adobe Cyrillic glyphs in upper/lower case.
    codes = {ch: 190 + i for i, ch in enumerate(alphabet + alphabet.lower())}
    glyphs = [NameObject(f"/afii{i}") for i in (*range(10017, 10050), *range(10065, 10098))]
    font = pdf_dict(
        Type=NameObject("/Font"),
        Subtype=NameObject("/Type1"),
        BaseFont=NameObject("/Helvetica"),
        Encoding=pdf_dict(
            BaseEncoding=NameObject("/WinAnsiEncoding"), Differences=ArrayObject([NumberObject(190), *glyphs])
        ),
    )
    for number, lines in enumerate(pages, 1):
        page = writer.add_blank_page(width=842, height=595)
        page[NameObject("/Resources")] = pdf_dict(Font=pdf_dict(F=font))
        commands = ["BT /F 7 Tf 13 TL 22 555 Td"]
        for line in ("SOC СЛУЖЕБНЫЙ ОТЧЁТ", *lines, f"Стр. {number}"):
            data = bytes(codes.get(ch, ord(ch)) for ch in line)
            commands.append(f"<{data.hex()}> Tj T*")
        stream = DecodedStreamObject()
        stream.set_data(("\n".join(commands) + "\nET\n").encode("ascii"))
        page.replace_contents(stream)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def exports(table, *, empty=False, reverse_pdf=False, synthetic=True):
    section, name, key, fields = TABLES[table]
    columns = fields.split(";")
    title = section + (" · СИНТЕТИЧЕСКИЕ ДАННЫЕ" if synthetic else "")
    rows = []
    for n in range(0 if empty else 2):
        row = ["данные"] * len(columns)
        row[key] = str(UUID(int=n + 1))
        row[1] = CELL
        rows.append(row)
    heading = f"{name} · {len(rows)}"
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=";", quoting=csv.QUOTE_ALL)
    writer.writerow(["Синтетические данные", *columns])
    html = [
        '<!doctype html><html lang="ru"><meta charset="utf-8">',
        f"<title>{title}</title><body><header>SOC</header><h1>{title}</h1><h2>{heading}</h2>",
    ]
    pages = [[title, heading]]
    if rows:
        html.append("<table><thead><tr>" + "".join(f"<th>{c}</th>" for c in columns) + "</tr></thead><tbody>")
        for row in rows:
            writer.writerow(["ДА" if synthetic else "НЕТ", *("'" + v if v == CELL else v for v in row)])
            html.append("<tr>" + "".join(f"<td>{escape(v)}</td>" for v in row) + "</tr>")
        html.append("</tbody></table>")
        pages.append([])
        for page, row in zip(pages, rows[::-1] if reverse_pdf else rows, strict=True):
            # Repeat the headings on the second page and wrap each identifier.
            page.extend([" ".join(columns), row[key][:20], row[key][20:]])
    else:
        html.append(f"<p>{NO_DATA}</p>")
        pages[0].append(NO_DATA)
    return {
        (table, "csv"): out.getvalue().encode("utf-8-sig"),
        (table, "html"): ("".join(html) + "</body></html>").encode(),
        (table, "pdf"): pdf_bytes(title, pages),
    }


class Client:
    """A recording stub with no network transport."""

    base_url = "https://example.invalid/"

    def __init__(self, bodies):
        self.calls = []
        self.bodies = dict(bodies)
        self.overrides = {}

    def get(self, path, *, params, follow_redirects):
        self.calls.append((path, dict(params), follow_redirects))
        table, fmt = path.split("/")[-2:]
        headers = {
            "content-type": TYPES[fmt],
            "content-disposition": f'attachment; filename="soc-{table}.{fmt}"',
        }
        response = SimpleNamespace(content=self.bodies[table, fmt], headers=headers, status_code=200)
        replacement = self.overrides.get((table, fmt))
        if isinstance(replacement, Exception):
            raise replacement
        if replacement:
            vars(response).update(replacement)
        return response


class Formats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.full = {k: v for t in TABLES for k, v in exports(t).items()}

    def test_all_formats_one_window_and_no_payload_in_summary(self):
        client = Client(self.full)
        result = check(client)
        self.assertEqual(
            (result["status"], result["checked"], result["failed"], result["empty"]), ("PASS", 15, 0, 0)
        )
        self.assertEqual(
            [p for p, _, _ in client.calls], [f"/api/export/{t}/{f}" for t in TABLES for f in TYPES]
        )
        ends = set()
        for path, params, redirects in client.calls:
            table, fmt = path.split("/")[-2:]
            self.assertIs(redirects, False)
            self.assertIs(params["synthetic"], True)
            self.assertEqual(params["hours"], 24)
            ends.add(params["end"])
            if table in ("session", "state"):
                self.assertEqual(params["section"], "usb")
            if table in ("asset", "event"):
                self.assertEqual(params["asset"], "qa-fw")
            if table == "event":
                self.assertEqual(params["source"], "cisco")
            item = result["reports"][table][fmt]
            body = self.full[table, fmt]
            expected = dict(
                status="PASS",
                http=200,
                rows=2,
                empty=False,
                bytes=len(body),
                sha256=hashlib.sha256(body).hexdigest(),
            )
            if fmt == "pdf":
                expected["pages"] = 2
            self.assertEqual(item, expected)
        self.assertEqual(len(ends), 1)
        self.assertIsNotNone(datetime.fromisoformat(ends.pop()).tzinfo)
        self.assert_redacted(result)

    def assert_redacted(self, result):
        text = json.dumps(result, ensure_ascii=False)
        for marker in ("example.invalid", "qa-fw", "учебный", "error-detail", str(UUID(int=1))):
            self.assertNotIn(marker, text)

    def test_empty_tables_are_explicit(self):
        result = check(Client({k: v for t in TABLES for k, v in exports(t, empty=True).items()}))
        self.assertEqual((result["status"], result["empty"]), ("PASS", 15))
        for report in result["reports"].values():
            for item in report.values():
                self.assertTrue(item["empty"])
                self.assertEqual(item["rows"], 0)

    def test_unmarked_documents_and_unprotected_csv_cell(self):
        client = Client(self.full)
        client.bodies.update(exports("event", synthetic=False))
        client.bodies["asset", "csv"] = self.full["asset", "csv"].replace(b"'=example", b"=example", 1)
        result = check(client)
        self.assertEqual((result["status"], result["failed"]), ("FAIL", 4))
        for table, fmt in [("event", "csv"), ("event", "html"), ("event", "pdf"), ("asset", "csv")]:
            self.assertEqual(result["reports"][table][fmt]["stage"], "content")
        self.assert_redacted(result)

    def test_corruption_disagreement_and_failed_requests_are_distinct(self):
        client = Client(self.full)
        client.bodies["event", "csv"] = self.full["event", "csv"][3:]
        client.bodies["event", "pdf"] = self.full["event", "pdf"][:-10]
        client.bodies["asset", "html"] = self.full["asset", "html"].replace(b"example", b"changed")
        client.bodies["state", "pdf"] = exports("state", reverse_pdf=True)["state", "pdf"]
        client.overrides["session", "pdf"] = dict(status_code=302)
        client.overrides["incident", "html"] = dict(headers={"content-type": "text/plain"})
        client.overrides["incident", "pdf"] = RuntimeError("error-detail")
        result = check(client)
        self.assertEqual((result["status"], result["checked"], result["failed"]), ("FAIL", 15, 7))
        failures = {
            (t, f): item["stage"]
            for t, entries in result["reports"].items()
            for f, item in entries.items()
            if item["status"] == "FAIL"
        }
        self.assertEqual(
            failures,
            {
                ("event", "csv"): "content",
                ("event", "pdf"): "content",
                ("asset", "html"): "agreement",
                ("state", "pdf"): "agreement",
                ("session", "pdf"): "request",
                ("incident", "html"): "headers",
                ("incident", "pdf"): "request",
            },
        )
        self.assert_redacted(result)

    def test_requires_https_root_before_get(self):
        for url in (
            "http://example.invalid",
            "https://example.invalid/other",
            "https://example.invalid/?q=1",
        ):
            with self.subTest(url=url):
                client = Client(self.full)
                client.base_url = url
                with self.assertRaises(ValueError):
                    check(client)
                self.assertFalse(client.calls)


if __name__ == "__main__":
    unittest.main()
