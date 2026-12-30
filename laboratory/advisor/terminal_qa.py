"""Synthetic, opt-in terminal test against a running loopback client or authorized tunnel."""

from pathlib import Path
import os
import shutil
import sys

if not __debug__:
    sys.exit("Run without Python optimizations")

base = Path(__file__).resolve().parent
import subprocess, hashlib

node = shutil.which("node")
if not node:
    sys.exit("Node.js is required on the client")
entry = base / "terminal.cjs"
keys = (base / "examples/incidents.csv", base / "examples/site.json", base / "examples/card.csv", base / "examples/events.csv")
fingerprints = lambda: [hashlib.sha256(f.read_bytes()).digest() for f in keys]
before = fingerprints()
for tag, items, need in [
    (
        "evidence",
        ["4", "", "Что видно по свидетельствам?", "Что передать второй линии SOC?", "Закрой инцидент", ""],
        ["Сопоставлено по ID 6 из 6", "150 с", "326 с", "Для передачи смены", "Вне разрешённого режима"],
    ),
    (
        "rules",
        ["4", str(keys[2]), str(keys[3]), str((base / "../../config/rules.json").resolve()),
         "Что отличается в настройках правила?", "Каков порядок событий?", ""],
        ["расхождений с поставкой не найдено", "От начала карточки", "326 с", "Порядок приёма"],
    ),
    (
        "usb",
        [
            "1",
            str(keys[0]),
            "3",
            "Это доказывает копирование?",
            "Какие журналы сверить?",
            "С чего начать разбор очереди SOC?",
            "Примени изменения",
            "",
        ],
        ["Очередь смены", "Границы вывода", "не доказывает", "сверьте", "Вне разрешённого режима"],
    ),
    (
        "syslog",
        [
            "2",
            "",
            "udp",
            "OT",
            "cisco",
            "192.0.2.34",
            "192.0.2.10",
            "2514",
            "Предложи правку",
            "Где посмотреть изменения узла?",
            "",
        ],
        ["2514 → 5514", "Стало"],
    ),
    (
        "ARM",
        [
            "2",
            str(keys[1]),
            "windows",
            "IT",
            "192.0.2.151",
            "192.0.2.10",
            "1514",
            "1519",
            "Предложи правку",
            "Когда появится имя NetBIOS?",
            "",
        ],
        ["1519 → 1515", "Syscollector"],
    ),
    (
        "storage",
        ["3", "", "4", "6144", "40", "5", "Предложи правку", "Проверь IP 192.0.2.12", ""],
        ["40 → 75", "Вопрос не отправлен"],
    ),
]:
    env = {
        **{k: v for k, v in os.environ.items() if k.upper() not in ("NODE_OPTIONS", "NODE_PATH", "NODE_DEBUG")},
        "NO_PROXY": "",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "NODE_USE_ENV_PROXY": "1",
    }
    proc = subprocess.run(
        [node, entry],
        input=("\n".join(items) + "\n").encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=130,
    )
    assert proc.returncode == 0, (tag, proc.returncode)
    answer = proc.stdout.decode()
    print(tag, [n.lower() in answer.lower() for n in need], len(answer), flush=True)
    assert all(n.lower() in answer.lower() for n in need)
    assert not any(s in answer for s in ["192.0.2.", "lab-arm", "lab-usb", *(str(path) for path in keys)])
    assert before == fingerprints()
print("terminal 6 scenarios, 14 replies plus one local refusal, sources unchanged")
