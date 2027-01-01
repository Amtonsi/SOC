"""Сверка готового помощника или всех материалов выпуска SOC v0.1.6. Только локальное чтение."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

READY = {
    "SOC-Advisor-0.1.0.zip": (
        935133, "5f2bfcc4bb75f198720987b6660c81060f407e219fb15fbb57f308e272b2cbd0"
    ),
    "SOC-Advisor-0.1.0-linux-amd64.tar.gz": (
        60225928, "f5b95599d48be47e2fab76820de43be42d80c3b895744250274fc906016d7713"
    ),
    "Qwen3.5-0.8B-Q8_0.gguf": (
        811843840, "0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c"
    ),
}

INSTALLER = "SOC-0.1.6.tar.gz"
ASSETS = frozenset(READY) | {
    "Apache-2.0.txt", "LICENSE", "NOTICE.md",
    "SOC-0.1.6-article.docx", "SOC-0.1.6-article.pdf", "SOC-0.1.6-docs.zip",
    INSTALLER, INSTALLER + ".sha256",
    "SOC-Advisor-0.1.0-licenses.zip", "SOC-Advisor-0.1.0-runtime.zip",
    "SOC-Advisor-0.1.0-sources.zip", "SOC-Advisor-comparison.html",
    "SOC-history.zip", "SOC-laboratory.zip",
}


def require(test, message):
    if not test:
        raise ValueError(message)


def regular(path, limit):
    info = path.lstat()
    linked = getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    require(stat.S_ISREG(info.st_mode) and not linked, f"Нужен обычный файл {path.name}")
    require(0 < info.st_size <= limit, f"Недопустимый размер {path.name}")
    return info


def listing(folder, trusted):
    require(re.fullmatch("[0-9a-fA-F]{64}", trusted), "Укажите эталонный SHA-256 ведомости")
    path = folder / "SHA256SUMS"
    regular(path, 16384)
    with path.open("rb") as stream:
        data = stream.read(16385)
    require(len(data) <= 16384 and hashlib.sha256(data).hexdigest() == trusted.lower(),
            "Не совпадает контрольная сумма SHA256SUMS")
    expected = {}
    for row in data.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", row)
        require(match and match[2] in ASSETS and match[2] not in expected, "Проверьте строки SHA256SUMS")
        expected[match[2]] = match[1]
    require(expected.keys() == ASSETS, "Неполная ведомость выпуска")
    for name, (_, sha) in READY.items():
        require(expected[name] == sha, f"В ведомости указан другой файл {name}")
    return expected


def verify(folder, trusted=None):
    """Return only the requested set after all checks have passed. Do not open unrelated files."""
    require(folder.is_dir() and not folder.is_symlink() and not folder.is_junction(), "Проверьте каталог")
    folder = folder.resolve(strict=True)
    expected = listing(folder, trusted) if trusted is not None else {n: values[1] for n, values in READY.items()}
    result = {}
    for name, digest in expected.items():
        path = folder / name
        original = regular(path, 2**31 - 1)
        size = original.st_size
        if name in READY:
            require(size == READY[name][0], f"Не совпадает размер {name}")
        with path.open("rb") as stream:
            require(os.path.samestat(original, os.fstat(stream.fileno())), f"Изменился файл {name}")
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        after = regular(path, 2**31 - 1)
        require(os.path.samestat(original, after) and size == after.st_size
                and original.st_mtime_ns == after.st_mtime_ns, f"Изменился файл {name}")
        require(actual == digest, f"Не совпадает SHA-256 {name}")
        result[name] = (size, actual)
    if trusted is not None:
        # Match tools/release.py's exact ASCII record using the two digests already computed.
        line = (result[INSTALLER][1] + "  " + INSTALLER + "\n").encode("ascii")
        require(result[INSTALLER + ".sha256"] == (len(line), hashlib.sha256(line).hexdigest()),
                f"Файл {INSTALLER}.sha256 не соответствует установочному архиву")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("folder", type=Path, help="Каталог с тремя файлами помощника или материалами выпуска")
    parser.add_argument("--all", dest="checksum", metavar="SHA256",
                        help="Проверить SHA256SUMS по эталонной сумме и все 17 перечисленных файлов")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        parser.error("Для проверки требуется Python 3.12 или новее")
    try:
        result = verify(args.folder, args.checksum)
    except (ValueError, OSError) as error:
        print(f"Проверка не пройдена. {error}", file=sys.stderr)
        return 1
    for name, (_, digest) in result.items():
        print(digest + "  " + name)
    group = "Материалы выпуска по SHA256SUMS" if args.checksum else "Только комплект помощника"
    print(f"{group}. Проверено файлов {len(result)}, объём {sum(x[0] for x in result.values())} байт.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
