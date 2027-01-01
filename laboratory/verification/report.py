"""Prepare a shareable, verifiable SOC report. Originals stay on the acceptance host.

Run from the repository root on Python 3.12. Never pass private evidence to the release upload command.
Use 'export' locally only after the private distribution has passed tools.evidence.
Use 'check' on a clean public checkout. The public record authenticates the links between
test results, the exact distribution and reference hashes. It cannot prove a private lab run.
"""

import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools import evidence, guide, release
from laboratory.verification import matrix, performance

FIELDS = ("version", "sha256", "offline_sha256", "versions", "checks")
# The upstream license carries CRLF. Keep its exact bytes in Git under verification/ too.
LICENSE_ATTR = b"manifests/LICENSE.wazuh-docker -text\n"
CONTROLLED = (
    r"(?i)-----BEGIN (?:[A-Z]+ )?PRIVATE KEY|https?://[^/ ]+@|\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]+"
    r"|[A-Z]:[\\/]+Users[\\/]+|(?:password|api[_-]?key|token|secret|cookie|bearer|authorization)\b"
    r"[\x22 \t]*[:=][ \t\x22\x27]*[a-z0-9+/_.-]{4,}|\bS-1-5-21-\d+|(?:[a-f0-9]{2}:){5}[a-f0-9]{2}"
)


def ensure(ok, label):
    if not ok:
        raise ValueError(label)


def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record_view(value):
    """Use example sites, never embed logs, response bodies, paths to machines or access material."""
    raw = json_bytes(value).decode()
    subnet = re.compile(r"(?<![\d.])192\.168\.\d{1,3}\.(?=\d)")
    prefixes = collections.Counter(subnet.findall(raw)).most_common()
    ensure(len(prefixes) <= 21, "Review subnet examples")
    aliases = {net: f"10.77.{40 + 10 * i}." for i, (net, _count) in enumerate(prefixes)}
    raw = subnet.sub(lambda m: aliases[m[0]], raw)
    ensure(not re.search(CONTROLLED, raw), "Check publication text")
    return json.loads(raw)


def portable(report):
    values = {name: report[name] for name in FIELDS}
    return record_view(values)


def references(private, files):
    refs = collections.defaultdict(list)
    view = portable(private)
    for source, item in zip(private["checks"], view["checks"], strict=True):
        for original in source["proof"]:
            refs[original].append(item)
    ensure(refs.keys() == files.keys(), "Evidence coverage")
    sources = {performance.source_path(k): k for k in performance.SOURCES} if measured(view) else {}
    ensure(sources.keys() <= files.keys(), "Trial source coverage")
    result = {}
    remap = {}
    for idx, name in enumerate(sorted(files), 1):
        path = f"proof/record-{idx:04d}.json"
        remap[name] = path
        subset = [
            {k: t[k] for k in ("id", "at", "name", "status", "expected", "actual")}
            for t in refs[name]
        ]
        result[path] = json_bytes(
            record_view(
                {
                    "scope": "Выписка из протокола, исходный файл хранится на стенде.",
                    "version": private["version"],
                    "archive_sha256": private["sha256"],
                    "original_sha256": files[name],
                    "original_format": Path(name).suffix.lstrip("."),
                    **({"original_source": sources[name]} if name in sources else {}),
                    "checks": subset,
                }
            )
        )
    for source, row in zip(private["checks"], view["checks"], strict=True):
        row["proof"] = [remap[n] for n in source["proof"]]
    public = evidence.validate(
        view,
        private["sha256"],
        {n: sha(b) for n, b in result.items()},
        private["offline_sha256"],
    )
    return result, public


def journal(records, original):
    """Add navigable IDs and local controls without altering the installation archive or its listing."""
    intro, *groups = original.split("<h4>")
    ensure(len(groups) == len(evidence.STATUSES), "Unexpected status groups")
    kinds = sorted({r["class"] for r in records["checks"]}, key=str.casefold)
    options = "".join('<option>' + guide.clean(k) + '</option>' for k in kinds)
    buttons = "".join(
        f'<button type="button" data-status="{key}" aria-controls="journal-results" aria-pressed="false">'
        f'{key or "Все"} <b>0</b></button>' for key in ("", *evidence.STATUSES)
    )
    controls = f"""
<div id="journal" role="region" aria-label="Журнал испытаний">
<div id="journal-controls" hidden>
<div role="group" aria-label="Статус проверки" class="journal-states">{buttons}</div>
<div class="journal-fields">
<label>Поиск по журналу<input type="search" id="journal-query" placeholder="Номер, источник или текст"
  aria-controls="journal-results" spellcheck="false" autocomplete="off"></label>
<label>Тип проверки<select id="journal-kind" aria-controls="journal-results">
<option value="">Все типы</option>{options}</select></label>
<button type="button" id="journal-reset">Сбросить</button>
</div></div>
<p id="journal-count" role="status" aria-atomic="true"></p>
<p id="journal-empty" class="note" hidden>Совпадений нет. Измените запрос или сбросьте фильтры.</p>
<div id="journal-results">
"""
    blocks = []
    for status, group in zip(evidence.STATUSES, groups, strict=True):
        ensure(group.startswith(guide.cell(status)), "Unexpected heading")
        ids = [r["id"] for r in records["checks"] if r["status"] == status]
        pattern = r"<tr><td><b>([A-Z][A-Z0-9-]{2,46})</b>"
        ensure(re.findall(pattern, group) == ids, "Missing journal IDs")
        group = re.sub(pattern, r'<tr id="check-\1"><td><a href="#check-\1"><b>\1</b></a>', group)
        group = re.sub(
            r"</a><br>((\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:\+00:00|Z))<br>",
            r'</a><br><time datetime="\1">\2 \3</time><br>',
            group,
        )
        blocks.append(f'<div data-group="{status}"><h4>{group}</div>')
    return intro + controls + "".join(blocks) + "</div></div>"


def journal_assets(html, files):
    root = Path(__file__).resolve().parent
    original = files["docs/guide.js"].decode("utf-8-sig")
    script = original + "\n;\n" + (root / "journal.js").read_text(encoding="utf-8")
    css = (root / "journal.css").read_text(encoding="utf-8")
    if '<div id="performance"' in html:
        script += "\n;\n" + (root / "performance.js").read_text(encoding="utf-8")
        css += "\n" + (root / "performance.css").read_text(encoding="utf-8")
    ensure("</script" not in script.lower() and "</style" not in css.lower(), "Asset delimiter")

    def policy(source):
        digest = guide.enc(hashlib.sha256(source.encode()).digest())
        return f"script-src 'sha256-{digest}'"

    for old, new in (
        (policy(original), policy(script)),
        ("<script>" + original + "</script>", "<script>" + script + "</script>"),
        ("</style>", "\n" + css + "</style>"),
    ):
        ensure(html.count(old) == 1, "Missing guide asset")
        html = html.replace(old, new)
    return html


def guide_bytes(records, files, series=None):
    section = "<h3>Подтверждение конкретной сборки</h3>"
    before = guide.render(files, release.VERSION, records)
    ensure(before.count(section) == 1, "Guide section")
    notice = (
        '<div class="note">Открытая редакция. По ссылкам доступны выписки с номерами проверок, '
        "результатами и контрольными суммами исходных файлов. Сетевые адреса лаборатории заменены "
        "примерами. Полные журналы и снимки экрана остаются в закрытом протоколе стенда. "
        "По выписке можно сверить опубликованные данные и хеш оригинала при наличии доступа к нему. "
        '<a href="#journal">Перейти к журналу испытаний</a></div>'
    )
    if series is not None:
        notice = notice.replace("</div>", ' · <a href="#performance">Показатели нагрузки</a></div>')
    if matrix.complete(records):
        before = matrix.extend(before, records, files)
        notice = notice.replace("</div>", ' · <a href="#transfer">Матрица переноса</a></div>')
    original = guide.evidence(records)
    ensure(before.count(original) == 1, "Guide journal")
    updated = journal(records, original).replace(section, section + notice)
    if series is not None:
        updated = updated.replace('<div id="journal"', performance.html(series, records["sha256"]) + '<div id="journal"', 1)
    return journal_assets(before.replace(original, updated), files).encode("utf8")


def measured(records):
    by_id = {item["id"]: item["status"] for item in records["checks"]}
    return all(by_id.get(f"BENCH-{i:03d}") == "PASS" for i in range(1, 7))


def output(records, files, series=None):
    ensure(measured(records) == (series is not None), "Series coverage")
    notices = (
        "LICENSE",
        "NOTICE.md",
        "manifests/LICENSE.wazuh-docker",
        "manifests/sources.json",
        "soc/static/fonts/OFL.txt",
    )
    return {
        "acceptance.json": json_bytes(records),
        "SOC.html": guide_bytes(records, files, series),
        **({performance.FILENAME: json_bytes(series)} if series is not None else {}),
        **{name: files[name] for name in notices},
    }


def write_new(root, name, value):
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    ensure(target.parent.resolve().is_relative_to(root), "Destination path")
    with target.open("xb") as stream:
        stream.write(value)


def export(source, target):
    source = source.resolve(strict=True)
    checked = evidence.process(source)
    ensure(not target.exists() and not target.is_symlink(), "Choose a new directory")
    target = target.resolve()
    ensure(
        not target.is_relative_to(source),
        "Separate the lab and publication directories",
    )
    docs, records = references(checked, checked["proof_sha256"])
    def trial_file(name):
        filename = performance.source_path(name)
        raw = (source / filename).read_bytes()
        ensure(sha(raw) == checked["proof_sha256"][filename], "Trial source checksum")
        return raw

    ensure(matrix.complete(records) and measured(records), "Final checks, transfer matrix and benchmark required")
    series = performance.extract(trial_file, checked["sha256"])
    docs.update(output(records, release.discover(), series))
    for name, blob in docs.items():
        write_new(target, name, blob)
    sums = "".join(sha(docs[n]) + "  " + n + "\n" for n in sorted(docs))
    write_new(target, "SHA256SUMS", sums.encode("ascii"))
    write_new(target, ".gitattributes", LICENSE_ATTR)
    return check(target)


def check(root):
    root = root.resolve(strict=True)
    attrs = root / ".gitattributes"
    ensure(not attrs.is_symlink() and (not attrs.exists() or attrs.read_bytes() == LICENSE_ATTR),
           "Report Git attributes")
    files = release.discover()
    checksum = sha(release.archive(release.pack(files)))
    offline = json.loads(files["manifests/release.json"])["offline"]["sha256sums"]
    p = root / "acceptance.json"
    document = json.loads(p.read_bytes(), object_pairs_hook=evidence.json_unique)
    docs = evidence.proof_files(root)
    report = evidence.validate(portable(document), checksum, docs, offline)
    ensure(report == document, "Journal is inconsistent")
    path = root / performance.FILENAME
    ensure(path.exists() == measured(report) and not path.is_symlink(), "Series availability")
    series = json.loads(path.read_bytes(), object_pairs_hook=evidence.json_unique) if path.exists() else None
    essential = output(report, files, series)
    originals = []
    for name, blob in essential.items():
        ensure((root / name).read_bytes() == blob, name)
    refs = collections.defaultdict(list)
    for item in report["checks"]:
        for path in item["proof"]:
            refs[path].append(
                {
                    k: item[k]
                    for k in ("id", "at", "name", "status", "expected", "actual")
                }
            )
    for path in docs:
        summary = json.loads(
            (root / path).read_bytes(), object_pairs_hook=evidence.json_unique
        )
        ensure(
            summary["archive_sha256"] == checksum
            and summary["version"] == release.VERSION,
            path,
        )
        ensure(summary["checks"] == refs[path], path)
        ensure(re.fullmatch("[0-9a-f]{64}", summary["original_sha256"]), path)
        if "original_source" in summary:
            ensure(series is not None, "Unexpected trial source")
            originals.append(summary)
        ensure(
            summary["original_format"]
            in {"log", "txt", "json", "md", "png", "pdf", "csv"},
            path,
        )
    if series is not None:
        performance.bind(series, originals)
    actual = {**docs, **{name: sha(b) for name, b in essential.items()}}
    manifest = "".join(actual[n] + "  " + n + "\n" for n in sorted(actual)).encode(
        "ascii"
    )
    ensure((root / "SHA256SUMS").read_bytes() == manifest, "Report hashes")
    matrix.check_optional(root, report, files)
    print(checksum, report["summary"], len(docs), "reference files")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("export")
    build.add_argument("private", type=Path)
    build.add_argument("out", type=Path)
    verify = modes.add_parser("check")
    verify.add_argument("folder", type=Path, default=ROOT / "verification", nargs="?")
    args = parser.parse_args()
    if args.mode == "export":
        export(args.private, args.out)
    else:
        check(args.folder)


if __name__ == "__main__":
    main()
