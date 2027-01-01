"""Build navigable evidence notes after report.py check. No raw workstation data is read."""

import argparse
from collections import Counter
from pathlib import Path
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from laboratory.verification import report


def safe(text):
    return str(text).replace("|", r"\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def render(data, files):
    """Return canonical Markdown bytes from an already verified journal and source files."""
    checks = data["checks"]
    by = {x["id"]: x for x in checks}
    counts = Counter(x["status"] for x in checks)
    kinds = Counter(x["class"] for x in checks)
    measured = report.measured(data)

    def links(x):
        return " · ".join(f"[{int(Path(p).stem.split('-')[-1])}]({p})" for p in x["proof"])

    days = sorted(x["at"][:10] for x in checks)
    period = days[0] + (" – " + days[-1] if days[-1] != days[0] else "")
    version = data["version"]
    text = [
        "# Приёмка SOC " + version,
        "",
        f"В журнале {len(checks)} проверок. Период по UTC — {period}. Даты, состав стенда, ожидаемый и фактический результаты приведены для каждой строки в [журнале](acceptance.json).",
        "Одна строка соответствует сценарию или отдельной проверке. Несколько проверок могут опираться на один протокол. Счётчики не означают число независимых источников.",
        "",
        "| PASS | FAIL | BLOCKED | NOT TESTED |",
        "| ---: | ---: | ---: | ---: |",
        "| " + " | ".join(str(counts[k]) for k in ["PASS", "FAIL", "BLOCKED", "NOT TESTED"]) + " |",
        "",
        "[Указатель всех проверок](checks.md) · [Выписки из протоколов](proof/) · [Ведомость SHA-256](SHA256SUMS)",
        "",
        "## Что проверили на стенде",
        "",
        "| Проверка | Результат | Выписки |",
        "| --- | --- | --- |",
    ]
    if measured:
        location = text.index("## Что проверили на стенде")
        text[location:location] = [
            "В [автономном руководстве](SOC.html) откройте раздел 16. В окне журнала доступны поиск, отбор по статусу и типу проверки. По номеру испытания получаем ссылку на запись внутри файла.",
            "",
            "Показатели за 10 минут доступны в графиках руководства и в [файле измерений](series.json). Порядок расчёта приведён в [методике проверки](../laboratory/verification/README.md).",
            "",
        ]
    important = [
        "BOOT-001",
        "AUTO-001",
        "AUTO-002",
        "AUTO-010",
        "AUTO-011",
        "AUTO-014",
        "NB-LINUX",
        "NB-XP",
        "NB-W7",
        "NB-W10",
        "NB-TIME",
        "W7-009",
        "NB-REN",
        "NB-EVT",
        "NB-UI",
        "FIX-006",
        "FIX-007",
        "FIX-008",
        "FIX-009",
        "FIX-010",
        "FIX-011",
        "AI-001",
        "FIX-CLOCK",
        "ENV-001",
        "DIST-001",
        "XP-010",
        "W11-001",
        "W11-005",
        "W11-006",
        "NATIVE-003",
        "NET-001",
        "WEB-001",
        "RPT-001",
        "RPT-002",
        "RPT-005",
        "RPT-006",
        "SSO-001",
        "OPS-002",
        "OPS-009",
        "LOAD-002",
        "BENCH-001",
        "BENCH-002",
        "BENCH-003",
        "BENCH-004",
        "BENCH-005",
        "BENCH-006",
        "PUB-001",
        "PUB-002",
        "PUB-003",
    ]
    important.extend(
        r["id"]
        for r in checks
        if r["id"].startswith(("ASA-0", "USB-0", "UPD-0", "LIVE-0", "UPDATE-0")) and r["status"] == "PASS"
    )
    for i in dict.fromkeys(important):
        if i not in by or by[i]["status"] != "PASS":
            continue
        x = by[i]
        text.append(f"| {i} · {safe(x['name'])} | {safe(x['actual'])} | {links(x)} |")
    text += [
        "",
        "## Ограничения и прерванные испытания",
        "",
        "BLOCKED означает, что испытанию помешало отсутствие стенда, экспорта, права доступа или другой необходимой предпосылки, а также досрочное завершение по изменённому заданию. NOT TESTED означает, что сценарий не выполнялся. Строки с примерами сообщений не заменяют проверки реального оборудования.",
        "",
        "| Статус | Сценарий | Условие и результат | Выписки |",
        "| --- | --- | --- | --- |",
    ]
    for x in checks:
        if x["status"] != "PASS":
            text.append(
                f"| {x['status']} | {x['id']} · {safe(x['name'])} | {safe(x['actual'])} | {links(x)} |"
            )
    if measured and by.get("BENCH-000", {}).get("status") == "BLOCKED":
        text += [
            "",
            "Первый запуск BENCH-000 учитывается как отдельная прерванная попытка. "
            "Показатели BENCH-001–006 получены в повторном десятиминутном испытании. "
            "Разбор и воспроизведение измерений описаны в [методике](../laboratory/benchmark.md).",
        ]
    text += [
        "",
        "## Условия испытаний",
        "",
        "| Среда или класс данных | Всего | PASS | FAIL | BLOCKED | NOT TESTED |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for k, total in sorted(kinds.items()):
        states = Counter(entry["status"] for entry in checks if entry["class"] == k)
        text.append(
            f"| {safe(k)} | {total} | {states['PASS']} | {states['FAIL']} | "
            f"{states['BLOCKED']} | {states['NOT TESTED']} |"
        )
    text += ["", "| Компонент | Версия |", "| --- | --- |"]
    text.extend(f"| {safe(k)} | {safe(v)} |" for k, v in data["versions"].items())
    text += [
        "",
        "## Как повторить проверку комплекта",
        "",
        "Распакуйте исходники репозитория по метке версии. В корне выполните команды на Python 3.12. Проверка собирает установочный архив из файлов репозитория и сверяет результат с журналом.",
        "",
        chr(96) * 3 + "sh",
        "python3 -B laboratory/verification/report.py check verification",
        "python3 -B distribution/prepare.py --plan",
        "(cd verification && sha256sum -c SHA256SUMS)",
        chr(96) * 3,
        "",
        "Контрольная сумма установочного архива SOC-" + version + ".tar.gz",
        "",
        chr(96) * 3 + "text",
        data["sha256"],
        chr(96) * 3,
        "",
        "Выписка хранит номер проверки, результат и SHA-256 исходного артефакта. Персональные ключи установки, базы данных и закрытые журналы остаются в лаборатории. Сетевые адреса заменены примерами. Проверить содержимое первичного журнала по одной контрольной сумме нельзя.",
        "",
        "Для самостоятельного испытания разверните изолированный контур по [инструкции](../tests/README.md). Для разбора обнаруженных ошибок найдите в [указателе](checks.md) номера с префиксом `FIX-`. [Результаты пробных сборок](../laboratory/verification/builds.md) учитываются отдельно.",
        "",
        f"[Скачать руководство и журнал для просмотра без сети](https://github.com/Amtonsi/SOC/releases/download/v{version}/SOC-{version}-docs.zip) · [Статья](../article.md) · [Автономное развёртывание](../distribution/README.md)",
    ]
    index = [
        "# Указатель проверок SOC " + version,
        "",
        "[Сводка и ограничения](README.md) · [Данные в JSON](acceptance.json)",
        "",
        "Время указано по UTC. Идентификаторы и контрольные суммы приведены в связанных выписках. Для поиска выберите номер проверки или название источника.",
        "",
    ]
    for kind in kinds:
        index += [
            "## " + safe(kind),
            "",
            "| ID | Дата и время | Статус | Что проверяли | Выписки |",
            "| --- | --- | --- | --- | --- |",
        ]
        for x in checks:
            if x["class"] == kind:
                index.append(
                    f"| {x['id']} | {x['at'][:19].replace('T', ' ')} | {x['status']} | {safe(x['name'])} | {links(x)} |"
                )
        index.append("")
    notes = {}
    if report.matrix.complete(data):
        notes["transfer.md"] = report.matrix.markdown(data, files)
        text.extend(["", "[Матрица переноса и проверки по каждой функции](transfer.md)"])
        index[2] += " · [Матрица переноса](transfer.md)"
    notes["checks.md"] = "\n".join(index)
    notes["README.md"] = "\n".join(text)
    return {name: (body.strip() + "\n").encode("utf-8") for name, body in notes.items()}


def build(root, *, check_only=False):
    data = report.check(root)
    files = report.release.discover() if report.matrix.complete(data) else {}
    missing = {}
    for name, content in render(data, files).items():
        path = root / name
        if path.is_symlink():
            raise ValueError("Changed file " + name)
        if not path.exists():
            if check_only:
                raise ValueError("Missing file " + name)
            missing[path] = content
        elif not path.is_file() or path.read_bytes() != content:
            raise ValueError("Changed file " + name)
    for path, content in missing.items():
        with path.open("xb") as f:
            f.write(content)
    checks = data["checks"]
    kinds = {item["class"] for item in checks}
    print("Checks", len(checks), "classes", len(kinds), "summaries", len(data["proof_sha256"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--check", action="store_true", help="Verify existing Markdown without writing files")
    args = parser.parse_args()
    build(args.folder, check_only=args.check)
