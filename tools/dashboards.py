"""Build reproducible NDJSON using the saved-object schema from the verified Dashboard 2.19.7."""

import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc.indexer import PROPERTIES

ROOT = Path(__file__).resolve().parents[1]
ID = "soc-"
REF = "kibanaSavedObjectMeta.searchSourceJSON.index"
PATTERNS = {"events": "soc-events-*", "cases": "soc-incidents-v1", "assets": "soc-state-v1"}
VERSION = "2.19.7"
# id, title, projection, local filter, category, explanation
VIEWS = [
    (
        "overview",
        "Обзор SOC",
        "events",
        "",
        "source",
        "События поступают из сопоставленных источников. Число записей не равно числу инцидентов.",
    ),
    (
        "ot",
        "АСУ ТП",
        "assets",
        'zone: "OT" OR zone: "DMZ"',
        "segment",
        "Срез реестра OT и DMZ. Значение unknown означает, что ожидаемые потоки не назначены.",
    ),
    (
        "incidents",
        "Инциденты",
        "cases",
        "",
        "rule",
        "Интервал относится к последнему срабатыванию. Хронология и обработка доступны в портале.",
    ),
    (
        "assets",
        "Активы",
        "assets",
        "",
        "zone",
        "Текущая проекция активов. Время соответствует последнему обновлению среза.",
    ),
    (
        "systems",
        "Windows и Linux",
        "events",
        'source: "windows" OR source: "linux"',
        "kind",
        "События системных журналов, входов, задач и служб.",
    ),
    (
        "accounts",
        "Учётные записи",
        "events",
        'source: "password" OR source: "policy"',
        "kind",
        "Записи снимков и решений по политике. Состояние на последнем полном опросе доступно в портале.",
    ),
    (
        "usb",
        "СНИ и USB",
        "events",
        'source: "usb" OR kind: "file.access" OR kind: "usb.pnp"',
        "kind",
        "Старт и восстановление наблюдения отделены от подключения. Файловый доступ не доказывает завершение копирования.",
    ),
    (
        "network",
        "Cisco и сети",
        "events",
        'source: "cisco" OR source: "syslog"',
        "code",
        "Сообщения Cisco и других источников Syslog. Диаграмма кодов учитывает записи с распознанным кодом.",
    ),
    (
        "protection",
        "Kaspersky",
        "events",
        'source: "kaspersky"',
        "kind",
        "Без поступивших записей оценка защиты невозможна. Для KSC требуется согласованный экспорт.",
    ),
    (
        "integrity",
        "Целостность и уязвимости",
        "events",
        'source: "integrity"',
        "kind",
        "Обнаружения и устранения разделены. Для данных об уязвимостях требуется действующий источник.",
    ),
    (
        "zabbix",
        "Zabbix",
        "events",
        'source: "zabbix"',
        "asset",
        "Поступившие снимки мониторинга. Подробности по ресурсам доступны в карточке актива.",
    ),
    (
        "health",
        "Состояние SIEM",
        "events",
        'source: "soc" OR source: "agent"',
        "kind",
        "Связь, остановки и возобновления потоков. Сведения об очередях и сертификатах доступны в портале.",
    ),
    (
        "reports",
        "Отчётность",
        "events",
        "",
        "site",
        "Используйте фильтры объекта и времени. Выгрузка отчёта с проверкой прав доступна в портале.",
    ),
]


def js(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"))


def meta(query="", pattern=""):
    s = {"query": {"language": "kuery", "query": query}, "filter": []}
    if pattern:
        s["indexRefName"] = REF
    return {"kibanaSavedObjectMeta": {"searchSourceJSON": js(s)}}


def obj(t, key, a, refs=None):
    v = {"search": "7.9.3", "dashboard": "7.9.3", "visualization": "7.10.0", "index-pattern": "7.6.0"}
    return {"type": t, "id": ID + key, "attributes": a, "references": refs or [], "migrationVersion": {t: v[t]}}


def pattern_obj(key, name):
    fields = [
        {
            "name": "_source",
            "type": "_source",
            "searchable": False,
            "aggregatable": False,
            "readFromDocValues": False,
        }
    ]
    for k, p in {**PROPERTIES, "title.raw": {"type": "keyword"}}.items():
        typ = p["type"]
        if typ == "object":
            continue
        fields.append(
            dict(
                name=k,
                type={"keyword": "string", "text": "string", "long": "number"}.get(typ, typ),
                esTypes=[typ],
                searchable=True,
                aggregatable=typ != "text",
                readFromDocValues=typ != "text",
            )
        )
    return obj(
        "index-pattern",
        key + "-index",
        dict(title=name, fields=js(fields), timeFieldName="ts", fieldFormatMap="{}"),
    )


def agg(i, t, schema="metric", **options):
    return dict(id=str(i), type=t, schema=schema, enabled=True, params=options)


def bar_params(label):
    return dict(
        addTooltip=True,
        addLegend=False,
        legendPosition="right",
        type="histogram",
        mode="stacked",
        categoryAxes=[
            dict(
                id="CategoryAxis-1",
                type="category",
                position="bottom",
                show=True,
                labels={"show": True},
                scale={"type": "linear"},
            )
        ],
        valueAxes=[
            dict(
                id="ValueAxis-1",
                name="LeftAxis-1",
                type="value",
                position="left",
                show=True,
                labels={"show": True},
                scale={"type": "linear", "mode": "normal"},
            )
        ],
        seriesParams=[
            dict(
                show=True,
                type="histogram",
                mode="stacked",
                data=dict(id="1", label=label),
                valueAxis="ValueAxis-1",
            )
        ],
    )


def build():
    docs = [pattern_obj(key, name) for key, name in PATTERNS.items()]
    links = " · ".join(
        "[{}](/wazuh/app/dashboards#/view/{})".format(title, ID + key) for key, title, *_ in VIEWS
    )
    desc = "Для сохранения площадки, сегмента и актива при смене раздела используйте меню портала."
    for no, (key, title, projection, local, category, note) in enumerate(VIEWS, 1):
        panels = []
        refs = []

        def add(name, t, options, box, extra="", use_index=True):
            index = ID + projection + "-index"
            query = (
                " AND ".join("(" + s + ")" for s in ("NOT synthetic: true", local, extra) if s)
                if use_index
                else ""
            )
            title_id = "SOC " + str(no).zfill(2) + " · " + title + " · " + name
            attr = dict(title=title_id, description=note, version=1, **meta(query, index if use_index else ""))
            if t == "visualization":
                attr.update(uiStateJSON="{}", visState=js({"title": title_id, **options}))
            else:
                attr.update(options)
            n = str(len(panels) + 1)
            x, y, w, h = box
            docs.append(
                obj(
                    t,
                    key + "-p" + n,
                    attr,
                    [dict(id=index, type="index-pattern", name=REF)] if use_index else [],
                )
            )
            refs.append(dict(id=docs[-1]["id"], name="panel_" + n, type=t))
            panels.append(
                dict(
                    version=VERSION,
                    panelIndex=n,
                    panelRefName="panel_" + n,
                    gridData=dict(x=x, y=y, w=w, h=h, i=n),
                    embeddableConfig={"title": name},
                )
            )

        def chart(name, t, params, aggs, box, extra="", bind=True):
            add(name, "visualization", dict(type=t, params=params, aggs=aggs), box, extra, bind)

        chart(
            "Навигация",
            "markdown",
            dict(
                markdown="[Перейти в портал](/#section=" + key + ") · " + links + "\n\n" + note,
                fontSize=12,
                openLinksInNewTab=False,
            ),
            [],
            (0, 0, 48, 6),
            bind=False,
        )
        metric = dict(
            type="metric",
            addTooltip=True,
            addLegend=False,
            metric=dict(
                percentageMode=False,
                useRanges=False,
                metricColorMode="None",
                colorSchema="Green to Red",
                colorsRange=[{"from": 0, "to": 10000}],
                labels=dict(show=True),
                invertColors=False,
                style=dict(bgFill="#000000", bgColor=False, labelColor=False, subText="", fontSize=33),
            ),
        )
        last = {
            "cases": ("Открытые", 'NOT (status: "closed" OR status: "false_positive")'),
            "assets": ("Потоки с пропусками", 'status: "gap"'),
            "events": ("Проверить качество", 'NOT quality: "ok"'),
        }[projection]
        count = {"events": "События", "cases": "Инциденты", "assets": "Активы"}[projection]
        for j, (label, extra, measure) in enumerate(
            [
                (count, "", agg(1, "count", customLabel=count)),
                (
                    "Площадки" if projection == "assets" else "Разные активы",
                    "",
                    agg(
                        1,
                        "cardinality",
                        field="site" if projection == "assets" else "asset",
                        customLabel="Уникальные",
                    ),
                ),
                ("P1 и P2", "priority <= 2", agg(1, "count", customLabel="P1 и P2")),
                (last[0], last[1], agg(1, "count", customLabel=last[0])),
            ]
        ):
            chart(label, "metric", metric, [measure], (j * 12, 6, 12, 7), extra)
        axis = (
            agg(2, "terms", "segment", field="segment", size=12, order="desc", orderBy="1")
            if projection == "assets"
            else agg(
                2, "date_histogram", "segment", field="ts", interval="auto", min_doc_count=0, extended_bounds={}
            )
        )
        chart(
            "По сегментам" if projection == "assets" else "Динамика",
            "histogram",
            bar_params(count),
            [agg(1, "count", customLabel=count), axis],
            (0, 13, 30, 14),
        )
        chart(
            "Распределение",
            "table",
            dict(
                perPage=8,
                showPartialRows=False,
                showMetricsAtAllLevels=False,
                showTotal=False,
                totalFunc="sum",
                percentageCol="",
            ),
            [
                agg(1, "count", customLabel=count),
                agg(
                    2,
                    "terms",
                    "bucket",
                    field=category,
                    size=40,
                    order="desc",
                    orderBy="1",
                    customLabel={
                        "segment": "Сегмент",
                        "source": "Источник",
                        "rule": "Правило",
                        "asset": "Актив",
                        "site": "Площадка",
                        "zone": "Зона",
                        "code": "Код",
                        "kind": "Тип",
                    }[category],
                ),
            ],
            (30, 13, 18, 14),
        )
        columns = {
            "assets": ["site", "zone", "segment", "name", "os", "agent", "priority", "status", "missing"],
            "cases": ["priority", "title", "asset", "rule", "status", "owner", "occurrences", "id"],
            "events": ["asset", "source", "priority", "title", "quality", "kind", "id"],
        }[projection]
        add("Детализация", "search", dict(columns=columns, sort=[["ts", "desc"]], hits=0), (0, 27, 48, 18))
        docs.append(
            obj(
                "dashboard",
                key,
                dict(
                    title="SOC " + str(no).zfill(2) + " · " + title,
                    description=note + " " + desc,
                    hits=0,
                    version=1,
                    timeRestore=False,
                    refreshInterval={"pause": True, "value": 60000},
                    panelsJSON=js(panels),
                    optionsJSON=js({"useMargins": True, "hidePanelTitles": False}),
                    **meta(),
                ),
                refs,
            )
        )
    return docs


def write(dest=ROOT / "dashboards" / "soc.ndjson"):
    docs = build()
    ids = {(o["type"], o["id"]) for o in docs}
    if len(ids) != len(docs) or any((r["type"], r["id"]) not in ids for o in docs for r in o["references"]):
        raise ValueError("Нарушены связи сохранённых объектов")
    dest.parent.mkdir(exist_ok=True, parents=True)
    dest.write_text("".join(js(o) + "\n" for o in docs), encoding="utf8", newline="\n")
    print(len(docs), "objects,", len(VIEWS), "dashboards")


if __name__ == "__main__":
    write()
