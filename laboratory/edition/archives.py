"""Build the documentation, assistant and complete laboratory ZIPs from a reviewed public Git commit.

Run in a fresh public checkout, outside the directory with restricted test records.
Only data tracked in HEAD are eligible for inclusion. No working-tree files are copied.
"""

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if not __package__:
    sys.path.insert(0, str(ROOT))

LIMIT = 128 * 1024**2
FIXED = (2026, 12, 29, 0, 0, 0)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def clean(name):
    return re.fullmatch(r"[a-zA-Z0-9_./@=+-]+", name) and all(
        p not in (".", "..", "", ".git") for p in name.split("/")
    )


def inputs():
    raw = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    require(0 < len(raw) < LIMIT, "Git archive size")
    files = {}
    with tarfile.open(mode="r:", fileobj=io.BytesIO(raw)) as src:
        for f in src:
            if f.isdir():
                continue
            require(f.isfile() and clean(f.name) and f.name not in files, f.name)
            require(f.size < 16 * 1024**2, f.name)
            files[f.name] = (src.extractfile(f).read(), bool(f.mode & 0o111))
    require(
        len({n.casefold() for n in files}) == len(files) and "SHA256SUMS" not in files,
        "Names",
    )
    return files


def manifest(files):
    return "".join(
        sha(blob) + "  " + k + "\n" for k, (blob, _) in sorted(files.items())
    ).encode("ascii")


DELIVERY = "laboratory/verification/advisor-delivery.json"
MEASURED = "5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2"
ACCEPTED = "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
RECORD = "068eb8b27259e64b3ab5155599ad6a654b9f4e3b7abb12a721941cd8256dde19"


def verified_delivery(files):
    """Keep the comparison baseline separate from the tested Docker delivery."""
    prefix = "laboratory/advisor/"
    pins = json.loads(files[prefix + "models.lock.json"][0])
    image = json.loads(files[prefix + "image.lock.json"][0])
    proof = files[DELIVERY][0]
    # The public tree uses LF. The original client may have written LF or CRLF.
    require(RECORD in (sha(proof), sha(proof.replace(b"\n", b"\r\n"))), "Delivery record")
    check = json.loads(proof)
    require(
        pins["version"] == check["assistant"] == "0.1.0"
        and pins["release"] == check["version"] == "0.1.6"
        and pins["soc_sha256"] == MEASURED
        and check["release"] == ACCEPTED
        and check["status"] == "PASS"
        and check["running_unchanged"] == 11
        and check["absent_before_load"] is True
        and check["recreate"] is True,
        "Delivery version or result",
    )
    require(
        check["imageId"] == image["imageId"] and check["tag"] == image["tag"],
        "Docker ID",
    )
    assets = {
        image["image"]["name"]: image["image"]["sha256"],
        pins["model"]["name"]: pins["model"]["sha256"],
    }
    require(
        check["model_sha256"] == pins["model"]["sha256"]
        and check["image_sha256"] == image["image"]["sha256"]
        and len(check["hashes"]) == 18
        and assets.items() <= check["hashes"].items(),
        "Docker and model pins",
    )
    for name, expected in check["hashes"].items():
        if name not in assets:
            require(sha(files[prefix + name][0]) == expected, name)
    support = {
        "ops/inputs.py": "0639a863d62df5b82ccc91cbc784e3549199c3185adcbbb36307ab672de77f02",
        "config/rules.json": "83ef668fcbcd2d8863e67012f735b396862cfd9e2259f37e9e86e73acaceecb6",
    }
    for name, expected in support.items():
        require(sha(files[name][0]) == expected, name)


def public_docs(files):
    version = files["VERSION"][0].decode("ascii").strip()
    require(version == "0.1.6", "version")
    ref = json.loads(files["verification/acceptance.json"][0])
    require(ref["version"] == version and ref["checks"], "acceptance")
    require(
        ref["sha256"] == ACCEPTED,
        "Release digest",
    )
    # Validate a regenerated guide, series and references against the exact HEAD data.
    from laboratory.verification import index, report

    require(report.matrix.complete(ref) and report.measured(ref), "Incomplete journal")
    folder = ROOT / "verification"
    require(report.check(folder) == ref, "Verified journal and HEAD differ")
    require(files["verification/.gitattributes"][0] == report.LICENSE_ATTR, "License Git attributes")
    require(
        (folder / "SHA256SUMS").read_bytes() == files["verification/SHA256SUMS"][0],
        "Verified report and HEAD differ",
    )
    notes = index.render(ref, {name: blob for name, (blob, _) in files.items()})
    for name in ("README.md", "checks.md", "transfer.md"):
        path = "verification/" + name
        require(path in files and files[path][0] == notes[name], "Verified Markdown and HEAD differ: " + path)
    checks = [x for x in ref["checks"] if x["id"] == "AI-001"]
    require(
        len(checks) == 1
        and checks[0]["status"] == "PASS"
        and checks[0]["sha256"] == ACCEPTED
        and all(n in ref["proof_sha256"] for n in checks[0]["proof"])
        and RECORD in {
            json.loads(files["verification/" + n][0])["original_sha256"]
            for n in checks[0]["proof"]
        },
        "Advisor installation record in the release journal",
    )
    notices = (
        "LICENSE",
        "NOTICE.md",
        "manifests/LICENSE.wazuh-docker",
        "manifests/sources.json",
        "soc/static/fonts/OFL.txt",
    )
    series = json.loads(files["verification/series.json"][0])
    require(
        series["release"] == ref["sha256"] and series["synthetic"] is True
        and len(series["minutes"]) == 10 and len(series["source_sha256"]) == 6
        and len(series["resources"]) >= 30,
        "Benchmark series",
    )
    names = {"SOC.html", "acceptance.json", "series.json", *notices, *ref["proof_sha256"]}
    require(
        all(re.fullmatch("proof/record-[0-9]+[.]json", k) for k in ref["proof_sha256"]),
        "Public reports only",
    )
    docs = {k: files["verification/" + k] for k in names}
    require(all(files[k] == docs[k] for k in notices), "Licensing terms mismatch")
    require(
        all(sha(docs[n][0]) == h for n, h in ref["proof_sha256"].items()),
        "Proof hashes",
    )
    require(
        manifest(docs) == files["verification/SHA256SUMS"][0], "Extra or altered input"
    )
    return docs


def require_laboratory_files(files):
    """Check the complete source bundle without adding files to the smaller ZIPs."""
    for name in [
        "laboratory/verification/advisor-delivery-m.json",
        "laboratory/verification/compatibility_m.py",
        "laboratory/verification/series-m.json",
        "laboratory/verification/builds.md",
        "laboratory/verification/builds.py",
        "laboratory/verification/report.py",
        "laboratory/verification/index.py",
        "laboratory/verification/matrix.py",
        "laboratory/verification/performance.py",
        "laboratory/verification/delivery.py",
        "laboratory/verification/repeat_exports.py",
        "laboratory/verification/check_run.py",
        "laboratory/verification/check_formats.py",
        "laboratory/verification/check_links.py",
        "laboratory/verification/test_check_links.py",
        "laboratory/verification/sources.md",
        "laboratory/verification/recovery.md",
        "laboratory/verification/exports.md",
        "laboratory/verification/linux.md",
        "laboratory/verification/syslog.md",
        "laboratory/verification/pack_inputs.py",
        "laboratory/verification/test_pack_inputs.py",
        "laboratory/verification/test_xp_encoding.py",
        "laboratory/verification/windows.md",
        "laboratory/verification/journal.css",
        "laboratory/verification/journal.js",
        "laboratory/verification/performance.css",
        "laboratory/verification/performance.js",
        "laboratory/stand/files.json",
        "article.md",
        "documents/article.docx",
        "documents/article.pdf",
        "laboratory/history.json",
        "distribution/prepare.py",
    ]:
        require(name in files and files[name][0], name)


def advisor(files):
    """Package the standalone prototype with its two installer reference files."""
    prefix = "laboratory/advisor/"
    verified_delivery(files)
    support = (
        "LICENSE",
        "NOTICE.md",
        "manifests/LICENSE.wazuh-docker",
        "manifests/sources.json",
        "soc/static/fonts/OFL.txt",
        "config/rules.json",
        "ops/inputs.py",
    )
    result = {name: files[name] for name in support}
    for name, (value, mode) in files.items():
        if name.startswith(prefix):
            require(
                Path(name).suffix
                in {
                    ".py",
                    ".cjs",
                    ".js",
                    ".md",
                    ".html",
                    ".css",
                    ".sh",
                    ".json",
                    ".csv",
                    ".svg",
                    ".png",
                    ".yaml",
                    ".cfg",
                    ".in",
                }
                or name == prefix + "Dockerfile",
                name,
            )
            require(0 < len(value) < 1024**2, name)
            result[name] = (value, mode)
    for n in (
        "README.md",
        "SECURITY.md",
        "VERIFICATION.md",
        "RESEARCH.md",
        "measurements.json",
        "scenarios-centos.json",
        "dialogue-centos.json",
        "replay_runs.py",
        "concurrency_qa.py",
        "cpu.lock.json",
        "test_ready.py",
        "first-handover-windows.json",
        "second-shift-windows.json",
        "handover.py",
        "handover-windows.json",
        "handover-centos.json",
        "prior-shift-windows.json",
        "ready.py",
        "image.lock.json",
        "READY.md",
        "shift-centos.json",
        "shift-windows.json",
        "casebook.js",
        "test_casebook.cjs",
        "examples/card.csv",
        "examples/events.csv",
        "SHIFT.md",
        "screens/evidence.png",
        "models.lock.json",
        "compose.yaml",
        "server.py",
        "stage.py",
        "build.sh",
        "test_advisor.py",
        "test_capacity.py",
        "test_image_audit.py",
        "comparison.html",
        "test_comparison.py",
    ):
        require(prefix + n in result, n)
    require(len(result) == 92 + len(support), "Advisor file count")
    result[DELIVERY] = files[DELIVERY]
    result["README.md"] = (
        (
            "# Помощник аналитика SOC 0.1.0\n\n"
            "Лабораторный прототип к SOC 0.1.6. Предложения проверяет и применяет "
            "администратор вручную.\n\n"
            "1. Сверьте контрольную сумму архива по ведомости выпуска. После распаковки "
            "проверьте файлы командой `sha256sum -c SHA256SUMS`.\n"
            "2. Откройте [руководство](laboratory/advisor/README.md) и "
            "[правила работы с данными](laboratory/advisor/SECURITY.md).\n"
            "3. Откройте [практикум смены](laboratory/advisor/SHIFT.md) и примеры "
            "из каталога `laboratory/advisor/examples`.\n\n"
            "В комплект включены исходные файлы, примеры, [сравнение моделей]"
            "(laboratory/advisor/RESEARCH.md), [интерактивный отчёт]"
            "(laboratory/advisor/comparison.html) и [результаты испытаний]"
            "(laboratory/advisor/VERIFICATION.md). Для CentOS доступен "
            "[проверенный образ и порядок запуска без сборки](laboratory/advisor/READY.md). "
            "Модель и образ лежат в [файлах выпуска](https://github.com/Amtonsi/SOC/releases/tag/v0.1.6). "
            "Размеры и хеши указаны в манифестах [модели](laboratory/advisor/models.lock.json) "
            "и [образа](laboratory/advisor/image.lock.json). "
            "Файлы `ops/inputs.py` и `config/rules.json` нужны для сравнения правил и расчётов. "
            "Установочный комплект платформы опубликован отдельно.\n\n"
            f"Сравнение моделей выполнено на архиве SOC с SHA-256 `{MEASURED[:12]}…`. "
            f"Для выпуска `{ACCEPTED[:12]}…` проверены [загрузка образа и два запуска Compose]"
            "(laboratory/verification/advisor-delivery.json). "
            "[Сопоставление сборок и условия испытаний]"
            "(https://github.com/Amtonsi/SOC/blob/v0.1.6/laboratory/verification/builds.md).\n\n"
            "[Лицензия](LICENSE) · [Происхождение материалов](NOTICE.md)\n"
        ).encode(),
        False,
    )
    return result


def pack(files):
    files = {**files, "SHA256SUMS": (manifest(files), False)}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w") as z:
        for name, (data, executable) in sorted(files.items()):
            require(clean(name), name)
            item = zipfile.ZipInfo(name, FIXED)
            item.create_system = 3
            item.external_attr = (0o100755 if executable else 0o100644) << 16
            z.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    result = buffer.getvalue()
    with zipfile.ZipFile(io.BytesIO(result)) as z:
        require(z.testzip() is None and z.namelist() == sorted(files), "ZIP")
        for name, (value, executable) in files.items():
            require(
                z.read(name) == value
                and bool(z.getinfo(name).external_attr >> 16 & 0o111) == executable,
                name,
            )
    return result


def main(dest, compare):
    require(re.fullmatch(r"[0-9a-f]{64}", RECORD), "Missing original AI-001 SHA-256")
    dest = dest.expanduser().absolute()
    require(
        dest.resolve() == dest and not dest.is_relative_to(ROOT), "Separate destination"
    )
    from laboratory.verification import pack_inputs

    files = inputs()
    require_laboratory_files(files)
    pack_inputs.check(files)
    docs = public_docs(files)
    bundles = {
        "SOC-0.1.6-docs.zip": pack(docs),
        "SOC-Advisor-0.1.0.zip": pack(advisor(files)),
        "SOC-laboratory.zip": pack(files),
    }
    if not compare:
        dest.mkdir(exist_ok=False)
    for name, data in bundles.items():
        path = dest / name
        require(path.resolve() == path, name)
        if not compare:
            with path.open("xb") as out:
                out.write(data)
        require(path.read_bytes() == data, "ZIP differs: " + name)
        print(sha(data) + "  " + name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--compare", action="store_true")
    args = parser.parse_args()
    main(args.folder, args.compare)
