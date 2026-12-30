"use strict";
(() => {
  const $ = id => document.getElementById(id);
  const make = (tag, text, cls) => {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (cls) item.className = cls;
    return item;
  };
  const error = (id, text = "") => {
    $(id).hidden = !text;
    $(id).textContent = text;
  };
  const status = (text, pending = false) => {
    $("state").classList.toggle("busy", pending);
    $("state").textContent = text;
  };
  let catalog, demo, configuration, records, previous, connection = false, sizing = false;
  let review = null, queue = null, origin = "demo", busy = false, revision = 0;
  const questions = {
    incident: ["Что означает этот сигнал?", "Что проверить сначала?", "Что можно предложить?"],
    sizing: ["Хватает ли места на диске?", "Что проверить сначала?", "Предложи правку"],
    connection: ["Проверь настройки подключения", "Что нельзя подтвердить?", "Предложи правку"],
    usb: ["Это доказывает копирование?", "Какие журналы сверить?", "Что можно предложить?"],
  };
  function agent() { return ["linux", "windows"].includes($("channel").value); }
  function clear() {
    revision++;
    previous = "none";
    $("history").replaceChildren();
    $("older").hidden = true;
    $("older").open = false;
    $("olderLog").replaceChildren();
    $("intro").className = "";
    $("question").value = "";
    $("counter").textContent = "0 / 220";
    error("message");
    $("flow").scrollTop = 0;
  }
  function payload() {
    if (!connection) return records[Number($("rule").value)];
    if (sizing) return Reader.capacity(configuration, {
      cpu: $("cpu").valueAsNumber, ram_mib: $("ram").valueAsNumber,
      free_gib: $("free").valueAsNumber, observed: $("observed").valueAsNumber,
    }, origin);
    return Reader.project(configuration, {
      channel: $("channel").value, expected: $("zone").value, adapter: $("adapter").value,
      target: $("target").valueAsNumber, enroll: $("enroll").valueAsNumber,
      sender: $("sender").value.trim(), destination: $("destination").value.trim(),
    }, origin);
  }

  function buttons(prompts) {
    $("starters").replaceChildren();
    for (const text of prompts) {
      const btn = make("button", text);
      btn.type = "button";
      btn.addEventListener("click", () => {
        $("question").value = text;
        $("ask").requestSubmit();
      });
      $("starters").append(btn);
    }
  }
  function populate() {
    const rule = $("rule");
    rule.replaceChildren();
    records.forEach((x, i) => {
      const title = catalog.rules[x.rule].title;
      const display = x.origin === "csv" || x.origin === "training"
        ? "№ " + (i + 1) + " · " + title : title;
      rule.add(new Option(display, String(i)));
    });
    if (origin === "demo") rule.value = String(records.findIndex(x => x.rule === "usb-access"));
  }
  function showReview(info,current) {
    const card=Casebook.brief(review);
    const n=review.lines.length;
    const evidence=$("evidence");
    const mode=review.policy?"Копия rules.json":"Правила поставки";
    evidence.hidden=false;
    $("evidenceCount").textContent="Свидетельства · "+(review.paired?review.matched+" из ":"")+n;
    const details=$("evidenceRows");
    details.replaceChildren(make("p","Строки по времени события. Первое смещение отсчитывается от начала карточки. Второе показывает разницу до приёма."));
    for(const row of review.lines.slice(0,20)) details.append(make("p",Casebook.rowText(row),"entry"));
    if(n>20)details.append(make("p","Показаны первые 20 строк из "+n+". Полный список есть в SOC."));
    for(const line of card.facts)details.append(make("p",line));
    if(review.policy){
      details.append(make("h4","Сравнение с поставкой"));
      for(const line of Casebook.policyNotes(current,review))details.append(make("p",line));
    }
    const metrics=make("div",undefined,"metrics");
    for(const [name,value] of [
      ["Сопоставлено",review.matched+" / "+n],["Интервал",review.span+" с"],
      ["Макс. задержка",n&&review.negative<n?review.lag+" с":"—"]
    ]){
      const cell=make("div");
      cell.append(make("strong",value),make("span",name));
      metrics.append(cell);
    }
    info.append(metrics,make("p",review.finding.text),make("p",card.intro+" "+mode+".","subtle"));
    if(review.reordered||review.excluded||review.negative||review.matched<n){
      const hint=make("div",undefined,"notice");
      if(review.reordered)hint.append(make("div","Нарушен порядок доставки. Сверьте время события и приёма."));
      if(review.negative)hint.append(make("div","Проверьте часы источника. Встречается приём раньше события."));
      if(review.excluded)hint.append(make("div","Исключено из проверки типов и времени — "+review.excluded+"."));
      if(review.matched<n)hint.append(make("div",review.paired?"В выгрузке есть не все свидетельства.":"Для сверки типов добавьте CSV «События»."));
      info.append(hint);
    }
    buttons(["Что видно по свидетельствам?","Каков порядок событий?","Какие журналы сверить?",
             "Что передать второй линии SOC?",...(review.policy?["Что отличается в настройках правила?"]:[])]);
  }
  function show() {
    clear();
    const info = $("intro");
    const current = connection ? null : payload();
    const from = connection ? origin : current.origin;
    const tag = {demo: "Пример", training: "Учебный CSV", csv: "Из CSV", reference: "Справка", site: "Из файла"};
    $("origin").textContent = tag[from];
    const sub = {demo: "Учебный пример", training: "Учебные данные", csv: "Выбранный инцидент",
                 reference: "Справка по правилу", site: "Локальная копия настроек"};
    info.replaceChildren(make("div", sub[from], "kicker"));
    if (!connection) {
      const card = catalog.rules[current.rule];
      $("caseSummary").replaceChildren();
      function stat(label, value) {
        const div = make("div", label);
        div.append(make("strong", value));
        $("caseSummary").append(div);
      }
      stat("Код правила", current.rule);
      if (from !== "reference") {
        stat("Приоритет", "P" + current.priority);
        stat("Повторы", current.occurrences);
      }
      if(review){
        info.append(make("h3",card.title));
        showReview(info,current);
        return;
      }
      info.append(make("h3", card.title), make("p", card.match),
        make("p", from === "reference" ? "Выбрано описание правила. Чтобы разобрать конкретную строку, откройте CSV."
          : "Можно уточнить, что подтверждено, какие данные проверить и что предложить администратору.", "subtle"));
      const starters=current.rule === "usb-access" ? questions.usb : questions.incident;
      if(queue){
        $("evidence").hidden=false;
        $("evidenceCount").textContent="Очередь смены · открыто "+queue.active+" из "+queue.total;
        const rows=$("evidenceRows");
        rows.replaceChildren();
        for(const line of Casebook.queueNotes(queue))rows.append(make("p",line));
        for(const x of queue.next){
          const entry=make("button","№ "+x.n+" · P"+x.priority+" · "+catalog.rules[x.rule].title,"jump");
          entry.type="button";
          entry.addEventListener("click",()=>{
            $("rule").value=String(x.n-1);
            $("evidence").open=false;
            show();
            $("rule").focus();
          });
          rows.append(entry);
        }
        info.append(make("p","В отчёте открыто "+queue.active+" из "+queue.total+". Из открытых P1 — "+queue.critical+
          ", без ответственного — "+queue.unassigned+".","subtle"));
        buttons([...starters,"С чего начать разбор очереди SOC?"]);
      }else buttons(starters);
    } else if (sizing) {
      const v = configuration.sizing;
      $("capacityProfile").textContent = v.profile + " · " + v.eps + " событий/с · хранение " + v.days + " сут.";
      info.append(make("h3", "Достаточно ли ресурсов для новой установки?"),
        make("p", "Сверим профиль, процессоры, память и место под события. Рассчитаем запас на диске и оценим ограничение очереди по числу записей."),
        make("p", "Введите значения, доступные CentOS. Укажите свободное место на разделе данных и средний поток за смену. Доступ к серверу не требуется.", "subtle"));
      buttons(questions.sizing);
    } else {
      info.append(make("h3", agent() ? "Проверка регистрации АРМ" : "Приём Syslog от устройства"),
        make("p", agent() ? "Сопоставим адрес, порты связи и регистрации, профиль сети и ожидаемую зону АРМ."
          : "Сопоставим адрес отправителя, транспорт и порт приёма. Проверим явные маршруты и выбор зоны по сети."),
        make("p", from === "demo" ? "Используется учебная конфигурация. Меняйте поля отправителя или выберите свою копию site.json."
          : "Укажите параметры отправителя. Проверка выполняется по выбранным данным без обращения к оборудованию.", "subtle"));
      buttons(questions.connection);
    }
  }

  function channel() {
    $("adapterLabel").hidden = agent();
    $("enrollLabel").hidden = !agent();
    if (origin === "demo") {
      $("target").value = agent() ? 1514 : $("channel").value === "tls" ? 6514 : 5514;
      $("enroll").value = 1515;
      $("zone").value = agent() ? "IT" : "OT";
      $("sender").value = agent() ? "192.0.2.150" : "192.0.2.34";
      $("destination").value = "192.0.2.10";
    } else {
      $("target").value = "";
      $("enroll").value = "";
    }
    show();
  }
  function setMode(network) {
    sizing = network === "capacity";
    connection = Boolean(network);
    origin = "demo";
    configuration = demo;
    review = null;
    queue = null;
    $("evidence").hidden=true;
    $("evidence").open=false;
    $("evidenceCount").textContent="";
    $("evidenceRows").replaceChildren();
    $("tryCard").hidden=connection;
    $("file").multiple=!connection;
    records = Object.keys(catalog.rules).map(rule => rule === "usb-access"
      ? {kind: "incident", origin, rule, priority: 2, occurrences: 1}
      : {kind: "incident", origin: "reference", rule, priority: 0, occurrences: 0});
    $("file").value = "";
    error("fileError");
    $("channel").value = "udp";
    $("adapter").value = "cisco";
    $("capacityFields").hidden = !sizing;
    $("connectionFields").hidden = !connection || sizing;
    $("cpu").value = 4;
    $("ram").value = 6144;
    $("free").value = 40;
    $("observed").value = 5;
    $("incidentFields").hidden = connection;
    $("siteTab").setAttribute("aria-pressed", String(connection && !sizing));
    $("capacityTab").setAttribute("aria-pressed", String(sizing));
    $("incidentTab").setAttribute("aria-pressed", String(!connection));
    $("heading").textContent = sizing ? "Ресурсы сервера" : connection ? "Проверка подключения" : "Разбор инцидента";
    $("file").accept = connection ? ".json" : ".csv,.json";
    $("choice").textContent = connection ? "Открыть site.json" : "Открыть выгрузку SOC";
    $("fileNote").textContent = connection ? "Копия настроек без секретов, до 1 МБ. Разбор в браузере."
      : "Список инцидентов или CSV карточки. К карточке можно добавить CSV «События» и rules.json. Выберите вместе. До 2 МБ на CSV и 1 МБ на JSON.";
    populate();
    channel();
  }
  function pending(value) {
    busy = value;
    $("inputs").disabled = value;
    $("compose").disabled = value;
    $("reset").disabled = value;
    status(value ? "Обработка" : "Готов", value);
  }
  async function readFile(file) {
    const isJSON=/\.json$/i.test(file.name);
    if (!isJSON&&!/\.csv$/i.test(file.name)) throw new Error("Ожидается файл CSV или JSON.");
    if (!file.size||file.size > (isJSON ? 1_048_576 : 2_097_152)) throw new Error("Файл пуст или превышает лимит.");
    try {
      return new TextDecoder("utf-8", {fatal: true}).decode(await file.arrayBuffer());
    } catch { throw new Error("Не удалось прочитать файл в UTF-8."); }
  }
  async function demoCSV(path) {
    const res=await fetch(path,{credentials:"omit",redirect:"error",cache:"no-store",signal:AbortSignal.timeout(8000)});
    if(!res.ok)throw new Error();
    return await res.text();
  }
  async function openFile(example=false) {
    const files=Array.from($("file").files);
    $("file").value="";
    if (busy || (!example && !files.length) || (example && connection)) return;
    pending(true);
    clear();
    error("fileError");
    try {
      if (connection) {
        if(files.length!==1||!/\.json$/i.test(files[0].name)) throw new Error("Выберите одну копию site.json.");
        configuration = Reader.site(await readFile(files[0]));
        if (sizing && !configuration.sizing) throw new Error("Проверьте профиль и сроки хранения.");
        origin = "site";
        for (const name of ["sender", "destination", "target", "enroll", "cpu", "ram", "free", "observed"]) $(name).value = "";
      } else {
        const policy=files.filter(f=>/\.json$/i.test(f.name));
        if(files.length>3||policy.length>1)throw new Error("Выберите до двух CSV и одну копию rules.json.");
        let texts;
        if(example){
          try { texts=await Promise.all(["/case-demo.csv","/events-demo.csv"].map(demoCSV)); }
          catch { throw new Error("Не удалось загрузить учебную пару CSV."); }
        } else {
          texts=await Promise.all(files.filter(f=>!policy.includes(f)).map(readFile));
        }
        const parsed=Casebook.open(texts,catalog.rules,policy.length?await readFile(policy[0]):undefined);
        records=parsed.records;
        review=parsed.review;
        queue=parsed.queue;
        origin=records[0].origin;
        populate();
      }
      show();
      pending(false);
    } catch (e) {
      setMode(sizing ? "capacity" : connection);
      pending(false);
      error("fileError", e.message + " Данные не загружены. Показан пример.");
    }
  }
  function display(result) {
    const item = make("article", undefined, "result");
    item.append(make("div", result.focus + (result.source ? " · " + result.source : ""), "result-label"));
    if (result.intent !== "refuse") item.append(make("h3", result.title));
    result.sections.forEach(({heading, items}, n) => {
      const box = make("section", undefined, n ? "block" : "block first");
      box.append(make("h4", heading));
      if (items.length > 1) {
        const list = make("ol");
        for (const message of items) list.append(make("li", message));
        box.append(list);
      } else box.append(make("p", items[0]));
      item.append(box);
      if (!n) for (const diff of result.diffs) {
        const line = make("section", undefined, "delta");
        line.append(make("strong", diff.field), make("div", diff.old + " → " + diff.new, "comp"),
                    make("p", diff.warning), make("p", "Только предложение. Значение не менялось."));
        item.append(line);
      }
    });
    const via = {reference: "Справка по текущему правилу", policy: "Фильтр запроса", guard: "Модель и проверка запроса", model: "Модель выбрала тему"};
    item.append(make("div", [result.reference, via[result.via], "Текст из проверяемых правил"].filter(Boolean).join(" · "), "source"));
    return item;
  }
  async function send(event) {
    event.preventDefault();
    if (busy) return;
    const question = $("question").value.trim();
    error("message");
    let data;
    try {
      data = payload();
    } catch (e) { error("fileError", e.message); return; }
    error("fileError");
    if (!/^[А-Яа-яЁёA-Za-z0-9 .,!?\-]{3,220}$/.test(question) || /\w+\.\w+|\d{6}/.test(question)) {
      error("message", "Задайте короткий вопрос без адресов, команд, специальных символов и переводов строки.");
      $("flow").scrollTop = $("flow").scrollHeight;
      return;
    }
    const rev = revision;
    pending(true);
    let result;
    try {
      const response = await fetch("/api/ask", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({case: data, question, previous}), credentials: "omit", redirect: "error",
        cache: "no-store", signal: AbortSignal.timeout(52000)});
      if (response.status === 503) {
        if (revision === rev) {
          error("message", "Модель занята или временно недоступна. Вопрос остался в поле ввода. Повторите его через несколько секунд.");
          $("flow").scrollTop = $("flow").scrollHeight;
        }
        return;
      }
      if (!response.ok) throw new Error();
      result = await response.json();
    } catch {
      if (revision !== rev) return;
      error("message", "Локальный обработчик не ответил. Система не менялась. Проверьте запуск модели и повторите вопрос.");
      $("flow").scrollTop = $("flow").scrollHeight;
      return;
    } finally { pending(false); }
    if (revision !== rev) return;
    previous = result.intent;
    $("intro").className = "past";
    const log = $("history");
    const sent = make("p", previous === "refuse" ? "Запрос отклонён" : question, "outgoing");
    if (log.children.length) {
      const old = $("olderLog");
      old.append(...Array.from(log.children));
      while (old.children.length > 10) old.firstElementChild.remove();
      $("older").hidden = false;
      $("older").open = false;
      $("earlier").textContent = "Предыдущие ответы · " + old.children.length / 2;
    }
    log.append(sent, display(Casebook.enrich(result,data,review,question,queue)));
    $("question").value = "";
    $("counter").textContent = "0 / 220";
    const area = $("flow");
    if (area.getBoundingClientRect().top < 0 || window.innerWidth < 791) {
      area.scrollIntoView({block: "start"});
    }
    if (window.innerWidth >= 791) $("question").focus({preventScroll: true});
  }
  async function init() {
    const response = await fetch("/catalog", {credentials: "omit"});
    catalog = await response.json();
    demo = Reader.site(await (await fetch("/example.json", {credentials: "omit"})).text());
    $("version").textContent = "SOC " + catalog.release + " · Локальный прототип " + catalog.version;
    $("ask").addEventListener("submit", send);
    $("question").addEventListener("keydown", e => {
      if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); $("ask").requestSubmit(); }
    });
    $("question").addEventListener("input", () => { $("counter").textContent = $("question").value.length + " / 220"; });
    $("capacityTab").addEventListener("click", () => { if (!sizing) setMode("capacity"); });
    $("choose").addEventListener("click", () => $("file").click());
    $("file").addEventListener("change", () => openFile());
    $("tryCard").addEventListener("click", () => openFile(true));
    $("rule").addEventListener("change", show);
    $("channel").addEventListener("change", channel);
    for (const key of ["zone", "sender", "destination", "target", "adapter", "enroll", "cpu", "ram", "free", "observed"]) {
      $(key).addEventListener("input", () => { error("fileError"); show(); });
    }
    $("reset").addEventListener("click", () => setMode(sizing ? "capacity" : connection));
    $("incidentTab").addEventListener("click", () => { if (connection) setMode(false); });
    $("siteTab").addEventListener("click", () => { if (!connection || sizing) setMode(true); });
    setMode(false);
    pending(false);
  }
  init().catch(() => { status("Ошибка", true); error("message", "Не удалось загрузить локальные данные."); });
})();
