"""Seal or verify a local SOC release directory without embedding host credentials or private test settings.
Run with Python 3.12 from the exact source tree, or the verified, unpacked release.
"""

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ops.bundle import verify as verify_media

from .guide import render
from .release import PREFIX, VERSION, archive, digest, discover, pack

STATUSES = ("PASS", "FAIL", "BLOCKED", "NOT TESTED")
FIELDS = {"id", "at", "name", "class", "status", "expected", "actual", "proof", "version", "sha256"}
ARCHIVE = PREFIX + ".tar.gz"


def require(value, message):
    if not value:
        raise ValueError(message)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def local_name(path):
    return bool(
        re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_./-]*", path)
        and all(x and not x.startswith(".") for x in path.split("/"))
    )


def proof_files(root):
    """Accept copied, sanitized evidence only. No network references, HTML or executable attachments."""
    base = root / "proof"
    require(base.is_dir() and not base.is_symlink() and base.resolve() == base, "Нет каталога proof")
    out = {}
    for path in sorted(base.rglob("*")):
        name = path.relative_to(root).as_posix()
        require(local_name(name) and not path.is_symlink() and path.resolve() == path, "Путь свидетельства")
        if path.is_dir():
            continue
        require(
            path.is_file()
            and path.suffix in (".txt", ".json", ".log", ".csv", ".png", ".md", ".pdf")
            and 0 < path.stat().st_size <= 32 * 1024 * 1024,
            "Формат свидетельства " + name,
        )
        out[name] = file_digest(path)
    return out


def validate(data, sha, proofs, offline):
    require(set(data) == {"version", "sha256", "offline_sha256", "versions", "checks"}, "Структура журнала")
    require(
        data["version"] == VERSION and data["sha256"] == sha and data["offline_sha256"] == offline,
        "Привязка журнала к поставке",
    )
    versions = data["versions"]
    require(
        isinstance(versions, dict)
        and versions
        and all(isinstance(x, str) and x.strip() for pair in versions.items() for x in pair),
        "Нет версий",
    )
    checks = data["checks"]
    require(isinstance(checks, list) and checks, "Нет записей")
    seen = set()
    used = set()
    for item in checks:
        require(isinstance(item, dict) and set(item) == FIELDS, "Состав полей испытания")
        require(
            all(isinstance(item[k], str) and item[k].strip() for k in FIELDS - {"proof"}), "Пустые значения"
        )
        number = item["id"]
        require(
            re.fullmatch(r"[A-Z][A-Z0-9-]{2,46}", number) and number not in seen, "Номер испытания " + number
        )
        seen.add(number)
        require(item["version"] == VERSION and item["sha256"] == sha, "Иная версия или хеш " + number)
        require(item["status"] in STATUSES, "Неизвестная оценка " + number)
        date = datetime.fromisoformat(item["at"])
        require(date.tzinfo and date.utcoffset() == timezone.utc.utcoffset(date), "Укажите дату UTC " + number)
        links = item["proof"]
        require(
            isinstance(links, list)
            and links
            and len(links) == len(set(links))
            and all(p in proofs and local_name(p) and p.startswith("proof/") for p in links),
            "Нет локального основания " + number,
        )
        used.update(links)
    require(used == set(proofs), "Есть непривязанные файлы")
    counts = Counter(t["status"] for t in checks)
    return {**data, "summary": {k: counts[k] for k in STATUSES}, "proof_sha256": proofs}


def json_unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Повтор ключа JSON")
        result[key] = value
    return result


def process(root, draft=None):
    root = root.expanduser().resolve(strict=True)
    files = discover()
    candidate = root / ARCHIVE
    sha = file_digest(candidate)
    require(sha == digest(archive(pack(files))), "Репозиторий и архив различаются")
    require(
        (root / (ARCHIVE + ".sha256")).read_bytes() == (sha + "  " + ARCHIVE + "\n").encode("ascii"),
        "Внешняя сумма",
    )
    checked = verify_media(root / "offline")
    offline = file_digest(root / "offline/SHA256SUMS")
    pinned = json.loads(files["manifests/release.json"])["offline"]
    require(offline == pinned["sha256sums"] and len(checked) == pinned["files"], "Носитель другой поставки")
    proofs = proof_files(root)
    path = root / "acceptance.json"
    if draft:
        require(not draft.resolve().is_relative_to(root), "Разместите черновик снаружи")
    data = json.loads((draft or path).read_bytes(), object_pairs_hook=json_unique)
    if not draft:
        data.pop("summary", None)
        data.pop("proof_sha256", None)
    complete = validate(data, sha, proofs, offline)
    expected = {
        "acceptance.json": (json.dumps(complete, ensure_ascii=False, indent=2) + "\n").encode("utf8"),
        "SOC.html": render(files, VERSION, complete).encode("utf8"),
    }
    visible = set(p.name for p in root.iterdir())
    allow = {ARCHIVE, ARCHIVE + ".sha256", "proof", "offline", "SHA256SUMS", *expected}
    require(
        visible <= allow and all(not p.is_symlink() and p.resolve() == p for p in root.iterdir()),
        "Неизвестные элементы в корне поставки",
    )
    manifest = {
        ARCHIVE: sha,
        ARCHIVE + ".sha256": file_digest(root / (ARCHIVE + ".sha256")),
        "offline/SHA256SUMS": offline,
        **proofs,
        **{k: digest(v) for k, v in expected.items()},
    }
    expected["SHA256SUMS"] = "".join(manifest[n] + "  " + n + "\n" for n in sorted(manifest)).encode("ascii")
    for name, body in expected.items():
        target = root / name
        if draft:
            tmp = target.with_name("." + name + ".tmp")
            with tmp.open("xb") as fp:
                fp.write(body)
            tmp.replace(target)
        require(target.read_bytes() == body, "Проверка файла " + name)
    print("SOC", VERSION, "SHA-256", sha)
    print("SHA256SUMS", file_digest(root / "SHA256SUMS"), "proofs", len(proofs))
    print(json.dumps(complete["summary"]))
    return complete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("--seal", type=Path, help="Сформировать файлы по внешнему черновику протокола")
    args = parser.parse_args()
    process(args.release, args.seal)


if __name__ == "__main__":
    main()
