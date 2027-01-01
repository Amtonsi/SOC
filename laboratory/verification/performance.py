"""Public numeric projection of a ten-minute trial or a historical two-hour trial.

Only allowlisted numeric fields, fixed keys, SHA-256 values and the synthetic marker leave the lab.
Do not include subjects, request contents, host identity, wall clock times or workstation measurements.
"""

from datetime import datetime
import hashlib
import itertools
import json
import math
import re
import statistics


SOURCES = {
    "metrics.json": "BENCH-001",
    "minutes.jsonl": "BENCH-001",
    "index-final.json": "BENCH-002",
    "resources.jsonl": "BENCH-003",
    "index-after-reboot.json": "BENCH-005",
    "repeat-exports.json": "BENCH-006",
}
COUNTS = ("sent", "accepted", "dashboard", "exported", "received", "indexed", "found", "raw", "uids")
STATS = ("p50", "p95", "p99", "max")
MINUTES = 10
LEGACY_MINUTES = 120
PER_MINUTE = 1200
FILENAME = "series.json"
# Keep the standalone verifier independent of the report generator and the Git checkout.
CURRENT_RELEASE = "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
HISTORICAL_RELEASES = {
    "5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2",  # K
    "945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32",  # M
}


def require(condition, diagnosis):
    if not condition:
        raise ValueError(diagnosis)


def numeric(v, upper=10**8, lower=0):
    return type(v) in (int, float) and lower <= v <= upper and math.isfinite(v)


def fields(row, columns):
    require(isinstance(row, dict) and row.keys() == set(columns), "Unexpected public fields")


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)


def nearest_rank(values, rank):
    return sorted(values)[math.ceil(len(values) * rank) - 1]


def http_stats(values):
    return dict(p50=round(statistics.median(values), 3), p95=nearest_rank(values, 0.95),
                p99=nearest_rank(values, 0.99), max=max(values))


def check_index(measure):
    fields(measure, STATS)
    ordered = [measure[name] for name in STATS]
    require(all(numeric(v) for v in ordered) and ordered == sorted(ordered), "Index latency")


def trial_minutes(rows, release):
    require(isinstance(rows, list) and len(rows) in (MINUTES, LEGACY_MINUTES), "Minute coverage")
    count = len(rows)
    if release == CURRENT_RELEASE:
        require(count == MINUTES, "Current trial duration")
    elif release in HISTORICAL_RELEASES:
        require(count == LEGACY_MINUTES, "Historical trial duration")
    return count


def trial_rate(data, sent):
    seconds = data["seconds"]
    if "measured_eps" not in data:  # Earlier public series retained only the rounded duration.
        return round(sent / seconds, 3)
    # The client independently rounds elapsed seconds and sent / elapsed to three decimals.
    # The 1 ms duration bin spans < 0.000035 EPS even at 12,000 events over 590+ s.
    # A monotone rate can therefore round only to one of the two endpoint values.
    slow = round(sent / (seconds + 0.0005), 3)
    fast = round(sent / (seconds - 0.0005), 3)
    rate = data["measured_eps"]
    require(numeric(rate) and rate in (slow, fast), "Measured EPS")
    return rate


def resource_summary(rows, minutes=MINUTES):
    require(type(minutes) is int and minutes in (MINUTES, LEGACY_MINUTES), "Resource duration")
    duration = minutes * 60
    require(isinstance(rows, list) and 3 * minutes < len(rows) < 4000, "Resource coverage")
    buckets = [[] for _ in range(minutes)]
    previous = -100
    for row in rows:
        fields(row, ("elapsed", "interval_s", "cpu_percent", "available_mib", "containers_mib", "data_mib"))
        t = row["elapsed"]
        require(numeric(t, duration + 80, -30) and t > previous, "Measurement order")
        require(previous == -100 or t - previous < 20, "Gap in observer series")
        previous = t
        require(numeric(row["cpu_percent"], 100) and numeric(row["interval_s"], 20, 0.0001), "CPU")
        for k in ("available_mib", "containers_mib", "data_mib"):
            if k == "data_mib" and row[k] is None:
                continue
            require(type(row[k]) is int and numeric(row[k]), "Resource amount")
        if 0 <= t < duration:
            buckets[int(t // 60)].append(row)
    require(rows[0]["elapsed"] <= 2 and rows[-1]["elapsed"] >= duration - 2 and all(buckets), "Observer bounds")
    interval = sum(r["interval_s"] for r in rows)
    cpu = [r["cpu_percent"] for r in rows]
    data = [r["data_mib"] for r in rows if r["data_mib"] is not None]
    require(len(data) >= 2, "Data volume")
    result = {
        "samples": len(rows), "seconds": round(interval, 3),
        "cpu_average": round(sum(r["interval_s"] * r["cpu_percent"] for r in rows) / interval, 3),
        "cpu_p95": nearest_rank(cpu, 0.95), "cpu_peak": max(cpu),
        "ram_floor_mib": min(r["available_mib"] for r in rows),
        "containers_peak_mib": max(r["containers_mib"] for r in rows),
        "data_delta_mib": data[-1] - data[0], "data_initial_mib": data[0], "data_final_mib": data[-1],
    }
    return result, buckets


def summarize(data, release):
    columns = ("synthetic", "release", "source_sha256", "seconds", "index_ack_ms", "minutes", "resources")
    if isinstance(data, dict) and "measured_eps" in data:
        columns += ("measured_eps",)
    fields(data, columns)
    require(data["synthetic"] is True and data["release"] == release and digest(release), "Trial identity")
    fields(data["source_sha256"], SOURCES)
    hashes = list(data["source_sha256"].values())
    require(all(map(digest, hashes)) and len(set(hashes)) == len(hashes), "Original proof hashes")
    minutes = data["minutes"]
    count = trial_minutes(minutes, release)
    duration = count * 60
    grace = 10 if count == MINUTES else 70
    require(numeric(data["seconds"], duration + grace, duration - 10)
            and data["seconds"] == round(data["seconds"], 3),
            "Measured duration")
    require(count == LEGACY_MINUTES or "measured_eps" in data, "Missing measured EPS")
    check_index(data["index_ack_ms"])
    resources, buckets = resource_summary(data["resources"], count)
    series = []
    for i, (item, samples) in enumerate(zip(minutes, buckets, strict=True), 1):
        fields(item, ("minute", "counts", "http_ms", "index_ack_ms", "repeat_exported"))
        require(type(item["minute"]) is int and item["minute"] == i, "Minute number")
        fields(item["counts"], COUNTS)
        values = [item["repeat_exported"], *item["counts"].values()]
        require(all(type(n) is int and n == PER_MINUTE for n in values), "Delivery or repeat count")
        http = item["http_ms"]
        require(isinstance(http, list) and len(http) == 60 and all(map(numeric, http)), "HTTP timing")
        check_index(item["index_ack_ms"])
        series.append({
            "minute": i, "http": http_stats(http), "index": item["index_ack_ms"],
            "cpu_peak": max(s["cpu_percent"] for s in samples),
            "ram_floor": min(s["available_mib"] for s in samples),
            "containers_peak": max(s["containers_mib"] for s in samples),
        })
    for key in STATS:
        per_minute = [r["index"][key] for r in series]
        aggregate = data["index_ack_ms"][key]
        require(min(per_minute) <= aggregate <= max(per_minute), "Aggregate index delay")
        if key == "max":
            require(aggregate == max(per_minute), "Index maximum")
    all_http = list(itertools.chain.from_iterable(m["http_ms"] for m in minutes))
    totals = {k: sum(r["counts"][k] for r in minutes) for k in COUNTS}
    return {
        "series": series, "counts": totals, "resource": resources, "frames": len(all_http),
        "seconds": data["seconds"], "measured_eps": trial_rate(data, totals["sent"]),
        "http_ms": http_stats(all_http), "index_ack_ms": data["index_ack_ms"],
    }


def source_path(name):
    require(isinstance(name, str) and name in SOURCES, "Unknown trial source")
    return "proof/long-" + name + (".log" if name.endswith(".jsonl") else "")


def bind(data, references):
    """Match each named source to one public extract, including files shared by a check."""
    fields(data["source_sha256"], SOURCES)
    seen = set()
    for record in references:
        name = record["original_source"]
        expected_format = source_path(name).rsplit(".", 1)[1]
        require(name not in seen, "Duplicate trial source")
        seen.add(name)
        check = SOURCES[name]
        require(record["original_format"] == expected_format, "Source format " + name)
        require(record["original_sha256"] == data["source_sha256"][name], "Source digest " + name)
        require(any(row["id"] == check and row["status"] == "PASS" for row in record["checks"]),
                "Reference mismatch " + check)
    require(seen == SOURCES.keys(), "Trial source coverage")


def extract(read, release):
    """Read only six previously sealed sources through the caller's hash-checking adapter."""
    sources = {key: read(key) for key in SOURCES}
    hashes = {key: hashlib.sha256(raw).hexdigest() for key, raw in sources.items()}
    metrics = json.loads(sources["metrics.json"])
    require(metrics["status"] == "PASS" and metrics["identical_after_boot"] is True, "Completed trial")
    require(digest(release) and metrics["release"] == release and metrics["synthetic"] is True, "Trial source")
    minute_rows = [json.loads(row) for row in sources["minutes.jsonl"].splitlines()]
    count = trial_minutes(minute_rows, release)
    events = count * PER_MINUTE
    original = json.loads(sources["index-final.json"])
    rebooted = json.loads(sources["index-after-reboot.json"])
    repeated = json.loads(sources["repeat-exports.json"])
    for stage in (original, rebooted, repeated):
        require(stage["status"] == "PASS" and isinstance(stage["series"], list)
                and len(stage["series"]) == count, "Incomplete checks")
    require(original["series"] == rebooted["series"] and original["total"] == rebooted["total"],
            "Index changed after reboot")
    require(repeated["release"] == release and repeated["synthetic"] is True, "Repeat source")

    # Keep the previous two-hour export format readable when aggregate counts are absent.
    def check_count(record, key, expected):
        if count == MINUTES or key in record:
            require(type(record.get(key)) is int and record[key] == expected, "Trial count " + key)

    check_count(metrics, "minutes", count)
    check_count(metrics, "frames", count * 60)
    fields(metrics["counts"], COUNTS)
    for key in COUNTS:
        check_count(metrics["counts"], key, events)
    check_count(original["total"], "received", events)
    check_count(rebooted["total"], "received", events)
    check_count(repeated, "identical", count)
    check_count(repeated, "events", events)
    if count == MINUTES:
        for records, field in ((minute_rows, "subject"), (original["series"], "id_sha256"),
                               (repeated["series"], "sha256")):
            values = [r.get(field) for r in records]
            require(all(isinstance(v, str) and v for v in values) and len(set(values)) == count,
                    "Distinct minute records " + field)
    minutes = []
    for row, idx, rep in zip(minute_rows, original["series"], repeated["series"], strict=True):
        require(idx["ok"] is True and row["synthetic"] is True and row["subject"] == idx["subject"],
                "Index mapping")
        require(digest(idx["id_sha256"]) and idx["index_id_sha256"] == idx["id_sha256"], "Identifiers")
        check_count(rep, "events", PER_MINUTE)
        require(rep["identical"] is True and type(rep["minute"]) is int and rep["minute"] == row["minute"]
                and digest(rep["sha256"]) and rep["sha256"] == row["export_sha256"], "Repeat export")
        minutes.append({
            "minute": row["minute"], "counts": {k: row[k] if k in COUNTS[:4] else idx[k] for k in COUNTS},
            "http_ms": row["http_ms"], "index_ack_ms": {k: idx["ack_ms"][k] for k in STATS},
            "repeat_exported": rep["exported"],
        })
    first = datetime.fromisoformat(metrics["start"])
    resources = []
    for line in sources["resources.jsonl"].splitlines():
        row = json.loads(line)
        require(row["containers"] == 11 and row["vcpu"] == 6, "Resource context")
        resources.append({
            "elapsed": (datetime.fromisoformat(row["at"]) - first).total_seconds(),
            "interval_s": row["interval_s"], "cpu_percent": row["cpu_percent"],
            "available_mib": row["MemAvailable"], "containers_mib": row["working_set_mib"],
            "data_mib": row.get("data_mib"),
        })
    data = dict(synthetic=True, release=release, source_sha256=hashes, minutes=minutes, resources=resources,
                seconds=metrics["seconds"], measured_eps=metrics["measured_eps"],
                index_ack_ms={k: original["total"]["ack_ms"][k] for k in STATS})
    verified = summarize(data, release)
    for key in ("frames", "counts", "http_ms", "index_ack_ms"):
        require(verified[key] == metrics[key], "Recomputed " + key)
    for key, value in verified["resource"].items():
        require(value == metrics["resource"][key], "Recomputed resource " + key)
    return data


# The same values drive the chart, the keyboard view and the fallback table.
CHARTS = {
    "http": ("Ответ HTTPS", "p95", "мс"),
    "index": ("Индексация", "p95", "мс"),
    "cpu": ("Загрузка CPU", "пик", "%"),
    "memory": ("ОЗУ контейнеров", "пик", "МиБ"),
}


def local(value):
    return f"{value:,.3f}".rstrip("0").rstrip(".").replace(",", " ").replace(".", ",")


def series_values(board, key):
    if key in ("http", "index"):
        return [row[key]["p95"] for row in board["series"]]
    field = {"cpu": "cpu_peak", "memory": "containers_peak"}[key]
    return [row[field] for row in board["series"]]


def scale(values):
    """Use readable axis labels and include zero for rates and durations."""
    highest = max(values)
    rough = max(0.001, highest / 4)
    power = 10 ** math.floor(math.log10(rough))
    step = next(k * power for k in (1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 7.5, 8, 10) if k * power >= rough)
    return 0, step * 4


def plot(board, key):
    title, stat, unit = CHARTS[key]
    values = series_values(board, key)
    peak = max(values)
    minute = values.index(peak) + 1
    if key == "memory":
        low = max(0, math.floor(min(values) / 100) * 100 - 100)
        high = math.ceil(max(values) / 100) * 100 + 100
    else:
        low, high = scale(values)
    ticks = "".join(
        f'<span>{local(high - (high - low) * i / 4)}</span>' for i in range(5)
    )
    labels = (1, 3, 5, 8, 10) if len(values) == MINUTES else (1, 30, 60, 90, 120)
    axis = "".join(f"<span>{v}</span>" for v in labels)
    points = " ".join(f"{i*1000/(len(values)-1):.3f},{(high-y)*200/(high-low):.3f}"
                      for i, y in enumerate(values))
    digits = " ".join(str(x) for x in values)
    caption = f"{title} · {stat} за минуту, {unit}"
    return f"""
<div class="perf-figure" data-key="{key}" data-unit="{unit}" data-peak="{minute}" data-values="{digits}">
<div class="perf-caption"><b>{caption}</b><span>Максимум {local(peak)} {unit} · минута {minute}</span></div>
<div class="perf-axes">
<div class="perf-y" aria-hidden="true">{ticks}</div>
<div class="perf-grid">
<svg viewBox="0 0 1000 200" preserveAspectRatio="none" role="img" aria-label="{caption}">
<title>{caption}. Максимум {local(peak)} на минуте {minute}.</title>
<polygon points="0,200 {points} 1000,200" fill="currentColor" fill-opacity=".09"/>
<polyline points="{points}" fill="none" stroke="currentColor" stroke-width="2.2"
 vector-effect="non-scaling-stroke" stroke-linejoin="round"/></svg>
<div class="perf-mark" hidden></div>
<div class="perf-x" aria-hidden="true">{axis}</div></div></div>
</div>
"""


def grouped(value):
    return local(value).replace(" ", "&nbsp;")


def html(data, release):
    board = summarize(data, release)
    ram = board["resource"]
    count = len(board["series"])
    title = "Десять минут под нагрузкой" if count == MINUTES else "Два часа под нагрузкой"
    duration_attr = f' data-minutes="{count}"' if count == MINUTES else ""

    def fact(label, value, unit=""):
        return f"<div><dt>{label}</dt><dd>{local(value)} {unit}</dd></div>"

    sequence = [
        fact("События", board["counts"]["sent"]),
        fact("Скорость", board["measured_eps"], "EPS"),
        fact("Ответ HTTPS · p95", board["http_ms"]["p95"], "мс"),
        fact("Индексация · p95", board["index_ack_ms"]["p95"], "мс"),
        fact("CPU · среднее", ram["cpu_average"], "%"),
        fact("ОЗУ контейнеров · пик", ram["containers_peak_mib"], "МиБ"),
        fact("Доступно ОЗУ · минимум", ram["ram_floor_mib"], "МиБ"),
        fact("Прирост данных", ram["data_delta_mib"], "МиБ"),
    ]
    buttons = "".join(
        f'<button type="button" data-chart="{key}" aria-pressed="false" aria-controls="perf-plots">'
        f'{title}</button>' for key, (title, _stat, _unit) in CHARTS.items()
    )
    rows = []
    for r in board["series"]:
        cells = (r["minute"], r["http"]["p95"], r["index"]["p95"], r["cpu_peak"],
                 r["containers_peak"], r["ram_floor"])
        rows.append("<tr>" + "".join("<td>" + local(v) + "</td>" for v in cells) + "</tr>")
    graphs = "".join(plot(board, key) for key in CHARTS)
    return f"""
<div id="performance" role="region" aria-labelledby="perf-title"{duration_attr}>
<h3 id="perf-title">{title}</h3>
<p>Синтетический поток по HTTPS. Профиль standard, 6 vCPU, 12 ГиБ ОЗУ, 11 контейнеров.
За {grouped(board["seconds"])}&nbsp;с передано {grouped(board["frames"])} пакетов по 20 событий.
Во всех девяти точках контроля совпало число событий. После перезагрузки повторно проверены индекс и {count} выгрузок CSV. Нагрузка задана для испытания. Предел производительности сервера не измерялся.</p>
<dl class="perf-summary">{''.join(sequence)}</dl>
<div class="perf-box">
<div id="perf-choices" aria-label="Показатель на графике" role="group" hidden>{buttons}</div>
<div id="perf-plots">{graphs}</div>
<div id="perf-actions" hidden>
<label for="perf-range">Минута испытания</label>
<input type="range" id="perf-range" min="1" max="{count}" step="1" value="1">
<button type="button" id="perf-peak">К максимуму</button>
<output id="perf-live" for="perf-range" aria-live="polite"></output>
</div>
</div>
<p class="muted">По горизонтали отложены минуты. Для HTTPS считаем задержки 60 запросов каждой минуты.
Для индексации измеряем время от приёма до подтверждения записи для каждого из 1&nbsp;200 событий.
Не менее 95&nbsp;% измеренных задержек укладываются в значение p95.
Сводный p95 получен по всему набору. Привязка к минуте для запросов и событий определяется номером
серии, для ресурсов — временем наблюдения. Сводка учитывает все измерения ресурсов ({grouped(ram["samples"])}),
включая границы испытания. Шкала ОЗУ контейнеров ограничена диапазоном наблюдений с запасом по краям.</p>
<details id="perf-minutes"><summary>Все {count} минут в таблице</summary><div>
<div class="table" tabindex="0"><table>
<thead><tr><th scope="col">Мин.</th><th scope="col">HTTPS p95, мс</th>
<th scope="col">Индекс p95, мс</th><th scope="col">CPU пик, %</th>
<th scope="col">ОЗУ контейнеров, пик, МиБ</th><th scope="col">ОЗУ доступно, мин., МиБ</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div></div></details>
<p><a href="series.json">Измерения в JSON</a> · <a href="#check-BENCH-001">Условия испытания</a> ·
<a href="#check-BENCH-005">Сверка после перезагрузки</a> ·
<a href="#check-BENCH-006">Повторная выгрузка</a></p>
</div>"""
