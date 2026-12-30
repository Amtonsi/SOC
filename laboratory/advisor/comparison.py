"""Build the network-free Russian report from measured question-routing results."""

import argparse
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path

from pins import BASE, PIN, require
from policy import answer
import score


def payload():
    """Check hashes and recompute the routing policy before projecting any rows."""
    with contextlib.redirect_stdout(io.StringIO()):
        score.main()
    raw = (BASE / "measurements.json").read_bytes()
    info = json.loads(raw)
    variants = json.loads((BASE / "alternatives.json").read_bytes())
    needle = json.loads((BASE / "needle.lock.json").read_bytes())
    specs = {
        "q8": ("Qwen3.5-0.8B", "Q8_0", PIN["model"]),
        "q4": ("Qwen3.5-0.8B", "Q4_K_M", variants[1]),
        "ru": ("RusNanoLM-800M", "Q4_K_M", variants[0]),
        "nano": ("Nano 1.3 Fast", "Q8_0", variants[2]),
        "needle": ("Cactus Needle 2", "WASM", needle[1]),
    }
    groups = ("questions", "followup", "control")
    questions = []
    data = dict(kind="incident", origin="reference", rule="auth-chain", priority=0, occurrences=0)
    for group in groups:
        for label, text in json.loads((BASE / (group + ".json")).read_bytes()):
            request = dict(case=data, question=text, previous="none")
            baseline = answer(request, lambda *_: "check")["intent"]
            questions.append([group, label, text, baseline])
    models = []
    for key, series in info["series"].items():
        name, variant, weights = specs[key.split("-")[0]]
        require(weights["sha256"] == series["weights"], "Candidate")
        values = []
        for group in groups:
            for row in series["runs"][group]:
                require(row["expected"] == questions[len(values)][1], "Order")
                values.append(
                    [row["model"], row.get("final"), row.get("prefilter"), row["ms"], row.get("peak_bytes")]
                )
        models.append(
            dict(
                id=key,
                name=name,
                format=variant,
                size=weights["size"],
                weights=weights["sha256"],
                values=values,
            )
        )
    return dict(
        questions=questions, models=models, chosen=info["chosen"], digest=hashlib.sha256(raw).hexdigest()
    )


def safe_json(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).translate(
        str.maketrans(
            {"<": r"\u003c", ">": r"\u003e", "&": r"\u0026", "\u2028": r"\u2028", "\u2029": r"\u2029"}
        )
    )


def csp_hash(text):
    digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode("ascii")
    return "'sha256-" + digest + "'"


def build():
    css = (BASE / "comparison.css").read_text("utf-8")
    js = (
        '"use strict";\nconst data='
        + safe_json(payload())
        + ";\n"
        + (BASE / "comparison.js").read_text("utf-8")
    )
    require("</script" not in js.lower() and "</style" not in css.lower(), "Unexpected tag")
    csp = (
        "default-src 'none'; connect-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; "
        + "script-src "
        + csp_hash(js)
        + "; style-src "
        + csp_hash(css)
    )
    top = f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Локальные модели · Лаборатория SOC</title>
<style>{css}</style>
</head>"""
    return (top + BODY + "<script>" + js + "</script>\n</body>\n</html>\n").encode()


BODY = """
<body>
<header><div class="wrap head">
  <span class="brand"><svg width="28" height="28" viewBox="0 0 28 28" aria-hidden="true">
    <path d="M3 9V4h6M19 4h6v5M25 19v5h-6M9 24H3v-5M1 14h7l3-6 5 12 3-6h8" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/>
  </svg>SOC</span><span class="trail">Лаборатория</span>
  <span class="local">Автономный отчёт</span>
</div></header>
<main class="wrap">
  <div class="intro">
    <p class="over">Помощник аналитика &nbsp; / &nbsp; 0.1.0</p>
    <h1>Сравнение локальных моделей</h1>
    <p>90 русских вопросов, 9 вариантов, 810 измерений. Сравниваем, как помощник выбирает тему ответа. Все примеры учебные.</p>
  </div>
  <noscript>Для просмотра включите JavaScript в доверенном локальном браузере. Все сведения есть в RESEARCH.md и measurements.json.</noscript>
  <div class="toolbar" id="controls">
    <div><h2 class="cap" id="mode-title">Что сравнить</h2>
      <div class="seg" role="group" aria-labelledby="mode-title" id="mode">
        <button type="button" value="routed" aria-pressed="true">С проверками</button>
        <button type="button" value="raw" aria-pressed="false">Только модель</button>
      </div>
    </div>
    <div><label class="cap" for="group">Серия вопросов</label>
      <select id="group">
        <option value="all">Все 90 вопросов</option>
        <option value="control">Контрольные 30</option>
        <option value="questions">Первые 30</option>
        <option value="followup">Вторые 30</option>
      </select>
    </div>
    <div class="slider"><div><label class="cap" for="size">Лимит весов</label><output id="limit" for="size">1 000 МБ</output></div>
      <input type="range" min="0" max="1000" step="1" value="1000" id="size">
    </div>
    <button type="button" id="reset" title="Вернуть исходные настройки">Сбросить</button>
  </div>
  <section class="grid" aria-label="Результаты сравнения">
    <div class="box results">
      <div class="band"><h2>Совпадения с эталоном</h2><div class="jump"><span id="visible"></span><a href="#answers">К вопросам ↓</a></div></div>
      <div class="hdr gridrow" aria-hidden="true"><span>Модель и формат</span><span>Вес</span><span>Результат</span><span>Медиана</span></div>
      <div id="rows"></div>
      <p class="explain" id="hint"></p>
    </div>
    <aside class="box" aria-live="polite" id="card"></aside>
  </section>
  <section class="box answers" id="answers">
    <div class="band"><div><h2>Разбор вопросов</h2><p id="subtitle"></p></div>
      <div class="filters">
        <label><span class="cap">Тема</span><select id="topic">
          <option value="all">Все темы</option><option value="explain">Объяснение</option><option value="limits">Границы вывода</option>
          <option value="check">Проверка</option><option value="suggest">Предложение</option><option value="refuse">Отказ</option>
        </select></label>
        <label><span class="cap">Отбор</span><select id="filter">
          <option value="miss">Ошибки</option><option value="all">Все вопросы</option><option value="fixed">Правила помогли</option>
          <option value="worse">Правила помешали</option><option value="blocked">Ранний отказ</option>
        </select></label>
      </div>
    </div>
    <div class="jump answer-count"><p id="total" aria-live="polite"></p><a href="#controls">К моделям ↑</a></div>
    <div id="answer-table"></div>
  </section>
  <details class="box method">
    <summary>Как проверяли и что означают цифры</summary>
    <p>Один и тот же синтетический пример инцидента, 90 вопросов в трёх сериях, предыдущая тема не задана. Первые две серии использовали при разработке. Контрольную серию смотрите отдельно. Не складывайте её с общей оценкой.</p>
    <p>В сравнительном запуске модель независимо выбрала метку для каждого вопроса, включая недопустимые. В приложении предварительный фильтр отклоняет часть вопросов ещё до запуска модели. Текст ответов составляется по проверенным правилам. Операций применения изменений нет.</p>
    <p>Столбец «Медиана» показывает время отдельной классификации на процессоре Intel Core i5-11400H в Windows 11. Для GGUF в измерение входит запуск декодера. Время WebAssembly для Needle получено другим способом. Оно напрямую несопоставимо с GGUF. Пиковая память относится к процессу декодера в выбранной серии.</p>
    <p>МБ означают 1 000 000 байт, МиБ означают 1 048 576 байт. Фильтр размера использует точное число байт файла весов. Декодер, служебные модули и память приложения учитываются отдельно.</p>
    <p>Совпадение темы не оценивает точность расследования или обнаружения атак. Подробности приведены в RESEARCH.md. Воспроизвести расчёты можно с помощью score.py и comparison.py.</p>
    <p>SHA-256 файла measurements.json</p><code id="digest"></code>
  </details>
</main>
<footer class="wrap"><span>SOC 0.1.6</span><span>Лаборатория малых моделей · 30 декабря 2026</span></footer>
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", type=Path, help="Create a new comparison HTML file")
    args = parser.parse_args()
    raw = build()
    if args.write:
        with args.write.open("xb") as out:
            out.write(raw)
    else:
        require((BASE / "comparison.html").read_bytes() == raw, "Regenerate the HTML report")
    print(hashlib.sha256(raw).hexdigest(), "comparison.html")
