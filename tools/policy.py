"""Import the comparison table of an approved PasswordPolicy Universal report. No OS settings are changed."""

import argparse
import getpass
import hashlib
import json
import re
import sys
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path

if __package__:
    from .upload import send
else:
    from upload import send

COLUMNS = ("Параметр", "Было", "Выбрано", "Стало фактически", "Результат")
KEYS = ("name", "before", "selected", "after", "result")


class Tables(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = {}
        self.name = None
        self.cell = None
        self.row = None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            if self.name:
                raise ValueError("Вложенная таблица")
            name = dict(attrs).get("id")
            if name in ("report-policy-table", "system-table"):
                if name in self.tables:
                    raise ValueError("Повтор таблицы")
                self.name = name
                self.tables[name] = []
        elif self.name:
            if tag in ("script", "style", "iframe", "object"):
                raise ValueError("Посторонняя разметка внутри таблицы")
            if tag == "tr":
                if self.row is not None:
                    raise ValueError("Незакрытая строка")
                self.row = []
            elif tag in ("td", "th"):
                if self.row is None or self.cell is not None:
                    raise ValueError("Повреждена таблица")
                self.cell = []
            elif tag == "br" and self.cell is not None:
                self.cell.append(" ")

    def handle_data(self, text):
        if self.cell is not None:
            self.cell.append(text)

    def handle_endtag(self, tag):
        if not self.name:
            return
        if tag in ("td", "th"):
            if self.cell is None or self.row is None:
                raise ValueError("Лишняя ячейка")
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag == "tr":
            if self.row is None or self.cell is not None:
                raise ValueError("Разрыв строки")
            self.tables[self.name].append(self.row)
            self.row = None
        elif tag == "table":
            if self.row is not None:
                raise ValueError("Незакрытая ячейка")
            self.name = None


def extract(raw, *, change, approver, operator, action, ts, synthetic=False):
    if not raw or len(raw) > 8 * 1024 * 1024:
        raise ValueError("Размер HTML от 1 байта до 8 МиБ")
    digest = hashlib.sha256(raw).hexdigest()
    html = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    t = Tables()
    t.feed(html)
    t.close()
    if t.name or t.row or t.cell:
        raise ValueError("Неполный отчёт")
    rows = t.tables.get("report-policy-table", [])
    if not 2 <= len(rows) <= 65 or tuple(rows[0]) != COLUMNS:
        raise ValueError("Структура отчёта не распознана")
    values = []
    for line in rows[1:]:
        if len(line) != 5 or any(not part or len(part) > 1000 for part in line):
            raise ValueError("Неполные значения")
        values.append(dict(zip(KEYS, line)))
    if len({v["name"] for v in values}) != len(values):
        raise ValueError("Повтор параметра")
    computer = next(
        (r[1] for r in t.tables.get("system-table", []) if len(r) > 1 and r[0] == "Компьютер"), None
    )
    if not computer or len(computer) > 255:
        raise ValueError("Нет идентификатора компьютера")
    if not synthetic and (computer.upper().startswith("DEMO-") or re.search(r"<title>\s*DEMO", html, re.I)):
        raise ValueError("Пример можно импортировать только как синтетические данные")
    if not all(isinstance(x, str) and 1 <= len(x.strip()) <= 140 for x in (change, approver, operator)):
        raise ValueError("Требуются номер изменения, согласующий и исполнитель")
    if action not in ("applied", "rollback", "review", "failed"):
        raise ValueError("Нет решения")
    if datetime.fromisoformat(ts.replace("Z", "+00:00")).tzinfo is None:
        raise ValueError("Требуется смещение UTC")
    return dict(
        action=action,
        change=change,
        approver=approver,
        operator=operator,
        ts=ts,
        computer=computer,
        report_sha256=digest,
        values=values,
        synthetic=synthetic,
        uid="policy/" + change + "/" + action + "/" + digest,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("html", type=Path)
    p.add_argument("--action", choices=["applied", "rollback", "review", "failed"], required=True)
    p.add_argument("--change", required=True, help="Номер изменения")
    p.add_argument("--approver", required=True)
    p.add_argument("--operator", required=True)
    p.add_argument("--ts", required=True, help="Время фактического решения ISO 8601 с часовым поясом")
    p.add_argument("--synthetic", action="store_true", help="Только с отдельным ключом тестового источника")
    p.add_argument("--asset", help="Зарегистрированный актив для отправки")
    p.add_argument("--url", help="https://soc.example.test")
    p.add_argument("--ca", type=Path, help="Доверенный сертификат УЦ")
    a = p.parse_args()
    if a.html.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Превышен лимит")
    record = extract(
        a.html.read_bytes(),
        **{k: getattr(a, k) for k in ("action", "change", "approver", "operator", "ts", "synthetic")},
    )
    b = json.dumps({"records": [record]}, ensure_ascii=False, indent=2)
    print(b)
    if a.url:
        if not a.asset:
            p.error("Для отправки укажите --asset")
        if input("Отправить показанное сравнение в SOC для " + a.asset + "? Введите ДА > ").strip() != "ДА":
            return
        (entry,) = send(
            a.url, a.ca, getpass.getpass("Ключ источника policy > "), "policy", a.asset, a.synthetic, [record]
        )
        print(entry["status"], entry.get("id", ""))
        if entry["status"] not in ("accepted", "duplicate"):
            sys.exit(3)


if __name__ == "__main__":
    main()
