"""HTTPS client for one explicit SOC feed. Validate the binding before sending a single observation."""

import argparse
import json
import re
import ssl
from collections import Counter
from getpass import getpass
from hashlib import sha256
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit


def read_records(path):
    if not 0 < path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("Ожидается файл до 64 МиБ")
    out = []
    with path.open("r", encoding="utf-8-sig") as stream:
        for no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except ValueError:
                raise ValueError("Ошибка JSON в строке " + str(no)) from None
            if not isinstance(data, (dict, str)) or not data:
                raise ValueError("Ожидается объект или строка JSON")
            out.append(data)
    if not out:
        raise ValueError("Нет записей")
    return out


def pages(records):
    batch = []
    n = 0
    for r in records:
        data = json.dumps(r, allow_nan=False, separators=(",", ":"), ensure_ascii=False).encode()
        if len(data) > 1048576:
            raise ValueError("Запись больше 1 МиБ")
        if len(batch) == 200 or n + len(data) > 2 * 1024 * 1024 - 512:
            yield b'{"records":[' + b",".join(batch) + b"]}"
            batch = []
            n = 0
        batch.append(data)
        n += len(data)
    if batch:
        yield b'{"records":[' + b",".join(batch) + b"]}"


def send(url, ca, token, source, asset, synthetic, records):
    u = urlsplit(url)
    if (
        u.scheme != "https"
        or not u.hostname
        or u.username
        or u.password
        or u.query
        or u.fragment
        or u.path not in ("", "/")
    ):
        raise ValueError("Требуется адрес HTTPS без учётных данных")
    if not re.fullmatch(r"[A-Za-z0-9_-]{64}", token):
        raise ValueError("Формат ключа источника")
    ctx = ssl.create_default_context(cafile=str(ca) if ca else None)
    con = HTTPSConnection(u.hostname, port=u.port, context=ctx, timeout=45)

    def call(method, path, body=None):
        con.request(
            method,
            path,
            body=body,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        r = con.getresponse()
        if r.status != 200:
            raise ValueError("SOC · HTTP " + str(r.status))
        return json.loads(r.read(1024 * 1024))

    try:
        scope = call("GET", "/api/v1/feed")
        if scope["asset"] != asset or scope["source"] != source or scope["synthetic"] is not synthetic:
            raise ValueError("Проверьте актив, источник и признак тестирования. Данные не отправлены.")
        result = []
        for batch in pages(records):
            response = call("POST", "/api/v1/events", batch)["results"]
            if len(response) != len(json.loads(batch)["records"]):
                raise ValueError("Сверьте размер пакета в SOC")
            result.extend(response)
        return result
    finally:
        con.close()


def main():
    p = argparse.ArgumentParser(description="Передача JSONL в один разрешённый поток SOC")
    p.add_argument("input", type=Path)
    p.add_argument("--url", required=True)
    p.add_argument("--ca", type=Path)
    p.add_argument("--asset", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--synthetic", action="store_true")
    p.add_argument("--send", action="store_true", help="Без флага выполняется только проверка файла")
    a = p.parse_args()
    rows = read_records(a.input)
    print(
        "SOC ·",
        a.asset,
        a.source,
        "тестовые" if a.synthetic else "рабочие",
        "· записей",
        len(rows),
        "· пакетов",
        sum(1 for _ in pages(rows)),
        "· SHA-256",
        sha256(a.input.read_bytes()).hexdigest(),
    )
    if a.send:
        values = send(a.url, a.ca, getpass("Ключ источника > "), a.source, a.asset, a.synthetic, rows)
        print("Результат", dict(Counter(v["status"] for v in values)))
        if any(v["status"] not in ("accepted", "duplicate") for v in values):
            raise SystemExit(3)


if __name__ == "__main__":
    main()
