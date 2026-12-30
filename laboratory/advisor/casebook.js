"use strict";
// Analyst runbooks for SOC 0.1.6. Nothing here sends messages or loads files.
// Only the fixed incident projection also used for list CSV is eligible for an HTTP request.
const Casebook = (() => {
  const reader = typeof module === "undefined" ? Reader : require("./reader.js");
  const {csv}=reader;
  const requireInput = (ok, detail="Проверьте формат карточки и выгрузки событий SOC 0.1.6.") => {
    if (!ok) throw new Error(detail);
  };
  function plan(priority, seconds, minimum, where, blind, benign, escalate) {
    return Object.freeze({priority, seconds, minimum, where, blind, benign, escalate});
  }
  const plans = Object.freeze({
    "auth-chain": plan(2,600,5,
      "Windows и Linux → актив → события входа. Для Windows сверьте Security 4625 и 4624, тип входа, SID и источник. В Wazuh проверьте того же агента и время получения. Для Linux используйте журнал аутентификации.",
      "В CSV событий нет субъекта входа. В первичных записях подтвердите одну учётную запись, один источник и отсутствие промежуточного успеха. Успех после ошибок сам по себе не доказывает компрометацию.",
      "Проверьте смену пароля, подключение службы со старыми данными и повторный вход сотрудника.",
      "Передайте второй линии, если успешный вход не подтверждается владельцем или за ним изменились права. Приложите ссылки на связанные события в SOC."),
    "admin-change": plan(2,600,1,
      "Windows и Linux → событие изменения прав. Для локальной политики откройте «Учётные записи» и сравнение PasswordPolicy Universal до и после.",
      "Выгрузка не содержит полной заявки, прежнего состава группы и значений политики. Проверьте запись аудита, исполнителя и согласование.",
      "Сверьте регламентное назначение прав, плановую установку ПО или утверждённый возврат политики.",
      "Передайте владельцу доступа и второй линии несогласованное изменение привилегий или расхождение с заявкой."),
    "usb-access": plan(2,900,1,
      "СНИ и USB → сеанс носителя. Сверьте идентификатор, границы сеанса и букву тома. Для Windows проверьте событие 4663 и маску доступа при включённом аудите.",
      "Связь с конкретным носителем, доверенный список и путь назначения в выгрузке не подтверждены. Событие доступа не доказывает завершённое копирование.",
      "Проверьте разрешённое обслуживание. Не смешивайте подключение с уже присутствовавшим при запуске устройством.",
      "Передайте второй линии подтверждённый неразрешённый сеанс с доступом к защищённым данным. Завершение копирования указывайте только при отдельном подтверждении."),
    "protection-chain": plan(1,900,1,
      "В «Kaspersky» проверьте действие защиты. Сравните тот же актив в «Windows и Linux» и «Cisco и сети». Сверьте время и признак наблюдавшего межсетевого экрана.",
      "Требуется проверить привязку к конечному активу, поле observed_by, исключения и NAT. Адрес ретранслятора не устанавливает связь трёх источников.",
      "Проверьте согласованный тест САЗ и плановые работы в тот же период. Совпадение времени само по себе не устанавливает причину.",
      "Срочно передайте второй линии и владельцу актива подтверждённую цепочку. Для OT дополнительно привлеките ответственного за АСУ ТП."),
    malware: plan(2,600,1,
      "Kaspersky → актив → обнаружение. Сверьте продукт, объект, результат действия САЗ и время последнего сообщения. Сравните с событиями узла в Wazuh.",
      "По одному обнаружению нельзя определить запуск файла или результат лечения. Нужны сведения от управляемого узла и свежая запись защиты.",
      "Исключите согласованную проверку обнаружения и повторную доставку одного сообщения.",
      "Передайте повторную детекцию, неудачное действие защиты или недоступность важных сведений ответственному за САЗ и второй линии."),
    "log-cleared": plan(1,3600,1,
      "Windows и Linux → события журнала. Для очистки Security сверьте Windows 1102 и сопоставьте журнал с копией, ранее поступившей в Wazuh.",
      "Событие указывает на очистку, но не устанавливает мотив. Отсутствие записей после очистки не исключает действий в этот период.",
      "Проверьте заявку на обслуживание и сроки сохранения копии журнала.",
      "Срочно передайте необъяснённую очистку, особенно после входа с высокими правами. Укажите границы пропуска."),
    silence: plan(2,3600,1,
      "Состояние SIEM → источник и очередь. В «Активах» сверьте канал и последнее сообщение. В Zabbix проверьте доступность, в Wazuh статус агента, если он используется.",
      "Отсутствие журналов не доказывает остановку узла. Сверьте ожидаемую периодичность, обслуживание и срок контроля источника.",
      "Сопоставьте график отправки, плановое обслуживание и задержку ретранслятора.",
      "Передайте дежурному потерю видимости критичного сегмента или одновременную тишину нескольких источников с общей точкой приёма."),
    "agent-down": plan(2,600,1,
      "Активы → агент Wazuh. Сверьте идентификатор, последнее соединение и очередь менеджера. В Zabbix отдельно проверьте доступность узла.",
      "Отключение либо отсутствие агента не равносильно остановке машины. Для Windows проверьте привязку к имени NetBIOS и историю адресов.",
      "Сравните время с обслуживанием, переустановкой агента или выключением рабочего места.",
      "Передайте ответственному за агент длительную потерю связи при доступном узле или массовое отключение агентов."),
    segmentation: plan(1,600,1,
      "АСУ ТП → зоны. В «Cisco и сети» проверьте именно разрешённый поток, адреса до и после NAT, протокол, порт и направление.",
      "Сверьте сети и матрицу разрешённых взаимодействий площадки. В общей выгрузке отсутствуют сведения для полного пересчёта матрицы.",
      "Проверьте временное разрешение на обслуживание и актуальность привязки подсети к зоне.",
      "Передайте владельцу сети и специалисту АСУ ТП подтверждённый неразрешённый межзонный поток. Избегайте активных обращений в технологическую сеть."),
    drift: plan(2,3600,1,
      "Целостность и уязвимости → запись FIM. В Wazuh сверьте путь, действие и контрольную сумму с утверждённым эталоном SOC.",
      "Тип сообщения FIM не доказывает нарушение. Нужны эталонное значение, сравнение версий и заявка на изменение.",
      "Сопоставьте изменение с обновлением, резервным восстановлением и ротацией файлов.",
      "Передайте второй линии и владельцу конфигурации необъяснённое изменение или удаление защищённого файла."),
    vulnerability: plan(3,86400,1,
      "Целостность и уязвимости → актив → запись источника. Проверьте версию пакета, поставщика, дату инвентаризации и статус исправления.",
      "Сопоставление с бюллетенем не подтверждает эксплуатацию. Постоянно отсутствующая база сведений ограничивает оценку.",
      "Сверьте исправления, перенесённые поставщиком без изменения основной версии, и актуальность инвентаризации.",
      "Передайте владельцу актива подтверждённую применимость с учётом экспозиции и критичности. Для OT согласуйте дальнейший разбор с технологом."),
    "asa-deny": plan(3,60,10,
      "Cisco и сети → запреты ACL. Сверьте код ASA, наблюдавший межсетевой экран, инициатора, интерфейс, направление, правило и NAT.",
      "В CSV нет субъекта и полного поля observed_by. Серию требуется сравнить по одному инициатору и одному наблюдателю. Запрет не доказывает успешный доступ.",
      "Проверьте устаревшие параметры приложения, служебные попытки связи и смену сетевой политики.",
      "Передайте устойчивую серию с отклонением от матрицы или разрешённым потоком вслед за запретами сетевому аналитику."),
    availability: plan(2,600,1,
      "Zabbix → проблема → триггер и последний замер. В «Активах» сверьте узел, в «Состоянии SIEM» проверьте свежесть получения данных.",
      "Триггер диска или перезапуска не означает потерю узла. Нужны тип проблемы, время восстановления и независимое наблюдение.",
      "Исключите согласованное обслуживание и недоступность самой точки мониторинга.",
      "Передайте владельцу инфраструктуры подтверждённую недоступность или общий отказ наблюдения нескольких узлов."),
    "ot-alert": plan(2,600,1,
      "АСУ ТП → площадка → зона и актив. Сверьте метку пассивного датчика, направление и время с разрешённым журналом технологической смены.",
      "Пассивный сигнал не доказывает изменение процесса. Для вывода нужны подтверждение технолога, привязка к сегменту и качество времени.",
      "Сверьте регламентные операции, резервирование и утверждённые изменения режима.",
      "Передайте дежурному АСУ ТП и второй линии отклонение от согласованного режима. Только пассивная сверка без обращения к оборудованию.")
  });
  const sources = Object.freeze({agent:"Агент Wazuh",windows:"Windows",linux:"Linux",usb:"СНИ и USB",
    password:"Аудит паролей",policy:"Политика",cisco:"Cisco",syslog:"Syslog",kaspersky:"Kaspersky",
    json:"JSON",soc:"SOC",integrity:"Целостность",ot:"Датчик АСУ ТП",zabbix:"Zabbix"});
  const titles = Object.freeze({
    "auth.failure":"Отказ входа","auth.success":"Успешный вход","usb.connected":"Подключение СНИ",
    "usb.metadata":"Сведения о СНИ","usb.present_on_start":"СНИ при запуске",
    "usb.present_after_gap":"СНИ после перерыва","usb.disconnected":"Отключение СНИ",
    "usb.collector_gap":"Пропуск наблюдения","usb.collector_ready":"Возврат наблюдения",
    "file.access":"Доступ к файлу","log.cleared":"Очистка журнала","agent.disconnected":"Отключение агента",
    "agent.missing":"Агент отсутствует","soc.silence":"Нет сообщений","vulnerability.detected":"Запись об уязвимости",
    "zabbix.down":"Сигнал недоступности","zabbix.problem":"Триггер Zabbix","ot.alert":"Сигнал датчика",
    "protection.detection":"Обнаружение САЗ","file.integrity":"Изменение файла","admin.group":"Изменение группы",
    "admin.other":"Изменение прав","policy.applied":"Изменение политики","policy.rollback":"Возврат политики",
    "network.allow":"Разрешённый поток","network.deny":"Запрет ACL","network.config":"Событие конфигурации",
    "service.changed":"Изменение службы","task.changed":"Изменение задачи",other:"Другой тип"
  });
  const qualities = Object.freeze({"Получены":"ok","Задержка":"delayed","Неполные":"partial",
    "Из будущего":"future","По приёму":"receipt","Неизвестно":"unknown","bad_time":"bad_time","Пропуск":"gap"});
  const eventColumns=["Время","Приём","Площадка","Зона","Сегмент","Актив","Источник","Тип","Описание","Данные","Приоритет","ID"];
  const exact=(a,b)=>Array.isArray(a)&&a.length===b.length&&a.every((v,i)=>v===b[i]);
  const uuid=x=>/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(x);
  function timestamp(text) {
    const t=/^(\d{2})\.(\d{2})\.(\d{4}) (\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/.exec(text);
    requireInput(t, "Ожидаются дата, время и смещение часового пояса из CSV SOC.");
    const [d,m,y,h,i,s]=t.slice(1,7).map(Number),offset=Number(t[8])*60+Number(t[9]);
    const date=new Date(Date.UTC(y,m-1,d,h,i,s));
    requireInput(y>=1900&&y<2200&&h<24&&i<60&&s<60&&Number(t[9])<60&&offset<=840&&
      date.getUTCFullYear()===y&&date.getUTCMonth()===m-1&&date.getUTCDate()===d,"Некорректное время CSV.");
    return date.getTime()/1000-(t[7]==="+"?offset:-offset)*60;
  }
  function eventRows(rows, training) {
    const begin=exact(rows[0],["События"])?1:0;
    const header=training?["Синтетические данные",...eventColumns]:eventColumns;
    requireInput(exact(rows[begin],header),"Сверьте формат «События» и режим синтетических данных в обоих файлах.");
    let stop=rows.length;
    if(begin){
      const pos=rows.findIndex(row=>exact(row,["Изменения PasswordPolicy Universal"]));
      const next=rows.findIndex(row=>exact(row,["Сравнение параметров"]));
      requireInput(pos>1&&next>pos+1,"Некорректные разделы выгрузки событий.");
      // PasswordPolicy sections are unrelated to the event-ID join and never returned.
      const ref=["Событие","Актив","Заявка"];
      const prefix=training?["Синтетические данные"]:[];
      const changes=[...prefix,...ref,"Время","Узел","Действие","Исполнитель","Согласовал","SHA-256 отчёта"];
      const values=[...prefix,...ref,"Параметр","До","Выбрано","После","Результат"];
      requireInput(exact(rows[pos+1],changes)&&exact(rows[next+1],values));
      for(const [start,end,n] of [[pos+2,next,changes.length],[next+2,rows.length,values.length]]){
        for(let j=start;j<end;j++)requireInput(rows[j].length===n&&(!training||rows[j][0]==="ДА"));
      }
      stop=pos;
    }
    const table=new Map();
    for(const row of rows.slice(begin+1,stop)){
      requireInput(row.length===header.length&&(!training||row[0]==="ДА"));
      const r=row.slice(training?1:0);
      const key=r[11].toLowerCase();
      requireInput(uuid(key)&&!table.has(key)&&table.size<5000,"Неверный или повторный ID в выгрузке событий.");
      const kind=Object.hasOwn(titles,r[7])?r[7]:r[7].startsWith("admin.")?"admin.other":"other";
      const quality=Object.hasOwn(qualities,r[9])?qualities[r[9]]:"unknown";
      table.set(key,{at:timestamp(r[0]),received:timestamp(r[1]),asset:r[5],site:r[2],zone:r[3],source:r[6],kind,quality});
    }
    return table;
  }
  // Project only the selected rule. Other policy lists supply counts, never values.
  // This is not SOC's full policy validator and cannot attest which revision was active.
  function projection(text,rule,asset) {
    const cfg=reader.uniqueJSON(text);
    const need=ok=>requireInput(ok,"Сверьте структуру rules.json, состав и параметры правил SOC 0.1.6.");
    const obj=x=>x&&typeof x==="object"&&!Array.isArray(x);
    const str=(x,size=600)=>typeof x==="string"&&x.trim()&&x.length<=size&&!/[\p{C}\p{Zl}\p{Zp}]/u.test(x);
    const strings=xs=>Array.isArray(xs)&&xs.every(x=>str(x))&&new Set(xs).size===xs.length;
    const number=(x,a,b)=>Number.isSafeInteger(x)&&x>=a&&x<=b;
    const arrays=["rules","trusted_usb","approved_changes","networks","matrix","baseline"];
    need(obj(cfg)&&Object.keys(cfg).length===7&&cfg.version===1&&arrays.every(k=>Array.isArray(cfg[k]))&&
      strings(cfg.trusted_usb)&&strings(cfg.approved_changes)&&cfg.rules.length===Object.keys(plans).length);
    const valid=new Set();
    for(const r of cfg.rules){
      need(obj(r)&&typeof r.id==="string"&&Object.hasOwn(plans,r.id)&&!valid.has(r.id));
      const extra=Object.hasOwn(r,"problem_title");
      need(Object.keys(r).length===9+Number(extra)&&(!extra||(r.id==="availability"&&str(r.problem_title,100)))&&
        typeof r.enabled==="boolean"&&number(r.priority,1,4)&&number(r.window,1,604800)&&
        number(r.suppress,0,604800)&&number(r.threshold,1,1000)&&
        (r.threshold===1||["auth-chain","asa-deny"].includes(r.id))&&str(r.title,220)&&
        strings(r.exclude)&&typeof r.mitre==="string"&&/^(?:T\d{4}(?:\.\d{3})?)?$/.test(r.mitre));
      valid.add(r.id);
    }
    const r=cfg.rules.find(x=>x.id===rule);
    // reports.safe may add a leading quote, so don't infer equality for ambiguous values.
    const uncertain=asset.startsWith("'");
    return {enabled:r.enabled,priority:r.priority,seconds:r.window,minimum:r.threshold,suppress:r.suppress,
      exceptions:r.exclude.length,excluded:!uncertain&&r.exclude.includes(asset),uncertain,
      trusted:cfg.trusted_usb.length,approved:cfg.approved_changes.length,
      networks:cfg.networks.length,matrix:cfg.matrix.length,baseline:cfg.baseline.length};
  }
  function policyNotes(record,review) {
    const p=review?.policy, id=record.rule, base=plans[id];
    if(!p)return ["Использованы параметры поставки SOC 0.1.6. Для сравнения выберите CSV карточки вместе с локальной копией rules.json."];
    const diffs=[];
    function compare(label,original,current){
      if(original!==current)diffs.push(label+" — "+original+" → "+current+".");
    }
    compare("Состояние","включено",p.enabled?"включено":"отключено");
    compare("Приоритет","P"+base.priority,"P"+p.priority);
    compare("Окно",base.seconds+" с",p.seconds+" с");
    compare("Порог",base.minimum,p.minimum);
    compare("Объединение повторов","600 с",p.suppress+" с");
    compare("Исключения правила",0,p.exceptions);
    if(!diffs.length)diffs.push("По проверенным полям выбранного правила расхождений с поставкой не найдено.");
    if(p.excluded)diffs.push("Актив карточки прямо указан в исключениях.");
    else if(p.exceptions)diffs.push(p.uncertain?"Нужна ручная сверка имени актива в исключениях.":"Сверьте исключения для пары актива и субъекта по первичной записи.");
    if(p.priority!==record.priority)diffs.push("В карточке P"+record.priority+", в копии P"+p.priority+". Сверьте историю и время изменения приоритета.");
    if(id==="usb-access")diffs.push("Записей в списке доверенных СНИ — "+p.trusted+". Без идентификатора устройства применимость списка не определить.");
    if(id==="admin-change")diffs.push("Записей в списке одобренных изменений — "+p.approved+". Нужна сверка с заявкой.");
    if(id==="segmentation")diffs.push("Сетей — "+p.networks+", строк матрицы — "+p.matrix+". Для проверки нужны адреса, протокол и порт исходного потока.");
    if(id==="drift")diffs.push("Записей эталонов — "+p.baseline+". Сверьте актив, путь и SHA-256 с принятой версией файла.");
    diffs.push("Слева указаны значения поставки, справа — выбранной копии. Сверьте её с редакцией на момент события. Файл не менялся.");
    return diffs;
  }
  const states=["Новый","В работе","Ожидание","Локализован","Закрыт","Ложное срабатывание"];
  function listView(text,catalog){
    const rows=csv(text), records=reader.incidentRows(rows,catalog);
    const training=records[0].origin==="training";
    const active=[], ids=new Set(), counts=[0,0,0,0];
    let closed=0,falsePositive=0,unassigned=0;
    for(let n=1;n<rows.length;n++){
      const row=rows[n].slice(training?1:0);
      const from=timestamp(row[0]),to=timestamp(row[1]),key=row[9].toLowerCase(),status=row[5];
      requireInput(from<=to&&states.includes(status)&&uuid(key)&&!ids.has(key),
                   "Сверьте интервал, статус и уникальность ID в списке инцидентов.");
      ids.add(key);
      if(status==="Закрыт"){closed++;continue;}
      if(status==="Ложное срабатывание"){falsePositive++;continue;}
      const assigned=!["","—"].includes(row[6].trim());
      const {priority,rule}=records[n-1];
      if(!assigned)unassigned++;
      counts[priority-1]++;
      active.push({n,priority,rule,status,assigned,from});
    }
    // Queue is a local reading order. Never sort the actual records or write back to SOC.
    active.sort((a,b)=>a.priority-b.priority||Number(a.assigned)-Number(b.assigned)||a.from-b.from||a.n-b.n);
    const next=active.slice(0,3).map(({from,...publicFields})=>publicFields);
    return {records,review:null,queue:{total:records.length,training,counts,active:active.length,
      unassigned,closed,falsePositive,critical:counts[0],next}};
  }
  function queueNotes(q){
    const notes=[(q.training?"Учебные данные. ":"")+"В выбранном CSV "+q.total+" карточек. Открыто — "+q.active+
      ", из них без ответственного — "+q.unassigned+". Закрыто — "+q.closed+", ложных срабатываний — "+q.falsePositive+"."];
    if(q.active){
      notes.push("Открытые по приоритету. "+q.counts.map((v,i)=>"P"+(i+1)+" — "+v).join(", ")+".");
      notes.push("Сначала выше приоритет, затем карточки без ответственного, далее более раннее начало. Номер соответствует строке данных в исходном файле.");
      for(const x of q.next)notes.push("№ "+x.n+" · P"+x.priority+" · "+x.rule+" · "+x.status.toLowerCase()+
        (x.assigned?" · ответственный указан.":" · без ответственного."));
    }else notes.push("В этом файле нет открытых карточек. Проверьте период и фильтры перед передачей смены.");
    notes.push("Учтены только карточки из отчёта. Порядок просмотра согласуйте с регламентом смены и критичностью актива.");
    return notes;
  }
  function open(texts,catalog,policyText) {
    requireInput(Array.isArray(texts)&&texts.length>0&&texts.length<=2&&texts.every(t=>typeof t==="string"));
    if(texts.length===1&&!/^\uFEFF?"Карточка"(?:\r?\n|$)/.test(texts[0])){
      requireInput(policyText===undefined,"Вместе с rules.json выберите CSV из карточки инцидента.");
      return listView(texts[0],catalog);
    }
    const {record,review}=audit(texts,catalog,policyText);
    return {records:[record],review,queue:null};
  }
  function audit(texts, catalog, policyText) {
    requireInput(Array.isArray(texts)&&texts.length>=1&&texts.length<=2,"Выберите один CSV карточки и при необходимости один CSV событий.");
    const docs=texts.map(t=>csv(t));
    const cards=docs.filter(rows=>exact(rows[0],["Карточка"]));
    requireInput(cards.length===1,"Нужен один CSV из самой карточки инцидента.");
    const rows=cards[0], related=docs.find(r=>r!==rows);
    requireInput(exact(rows[1],["Параметр","Значение"]));
    const keys=["Начало","Последнее","Актив","Правило","Описание","Статус","Ответственный","Приоритет",
      "Повторы","ID","Синтетические данные","MITRE ATT&CK"];
    const fields=keys.map((key,i)=>{
      const item=rows[2+i];
      requireInput(item?.length===2&&item[0]===key);
      return item[1];
    });
    const rule=fields[3],training=fields[10]==="ДА";
    const first=timestamp(fields[0]), last=timestamp(fields[1]);
    requireInput(first<=last&&fields[2]&&Object.hasOwn(plans,rule)&&Object.hasOwn(catalog,rule),
      "Нужна карточка одного из 14 базовых правил SOC с корректным интервалом.");
    requireInput(uuid(fields[9])&&(training||fields[10]==="Нет")&&/^[1-4]$/.test(fields[7])&&
      /^[1-9]\d{0,9}$/.test(fields[8])&&Number(fields[8])<=2147483647);
    requireInput(states.includes(fields[5]));
    const record={kind:"incident",origin:training?"training":"csv",rule,priority:Number(fields[7]),occurrences:Number(fields[8])};
    const policy=policyText===undefined?null:projection(policyText,rule,fields[2]);
    const table=related?eventRows(related,training):new Map();
    requireInput(exact(rows[14],["Свидетельства"])&&exact(rows[15],["Время","Приём","Источник","Описание","ID","SHA-256"]));
    const edge=rows.findIndex(r=>exact(r,["Хронология"]));
    requireInput(edge>=16&&exact(rows[edge+1],["Время","Автор и действие","Сведения"]));
    for(let n=edge+2;n<rows.length;n++){
      requireInput(rows[n].length===3);
      timestamp(rows[n][0]);
    }
    const ids=new Set(),lines=[];
    let matched=0,digests=0,delayed=0,excluded=0,negative=0,scope;
    for(let n=16;n<edge;n++){
      const item=rows[n];
      requireInput(item.length===6&&Object.hasOwn(sources,item[2])&&uuid(item[4]));
      const id=item[4].toLowerCase(),at=timestamp(item[0]),received=timestamp(item[1]);
      requireInput(!ids.has(id)&&ids.size<5000,"В карточке повторяется ID свидетельства или превышен лимит.");
      ids.add(id);
      requireInput(item[5]==="—"||/^[0-9a-f]{64}$/i.test(item[5]),"В карточке некорректная отметка SHA-256.");
      if(item[5]!=="—")digests++;
      const e=table.get(id);
      if(e){
        requireInput(e.source===item[2]&&e.asset===fields[2]&&e.at===at&&e.received===received,
          "У одинакового ID различаются актив, источник или время. Сверьте обе выгрузки в SOC.");
        requireInput(!scope||(e.site===scope.site&&e.zone===scope.zone),"В событиях карточки разные площадки или зоны.");
        scope=e;
        matched++;
        if(e.quality==="delayed")delayed++;
        if(!usable(e)||received<at)excluded++;
      }
      if(received<at)negative++;
      lines.push({n:n-15,source:item[2],kind:e?e.kind:null,quality:e?e.quality:null,
        after:at-first,lag:received-at});
    }
    lines.sort((a,b)=>a.after-b.after||a.lag-b.lag||a.n-b.n);
    let latest=-Infinity,reordered=false,sameTime=false,prev=-Infinity;
    for(const x of lines){
      if(x.after>prev&&x.after+x.lag<latest)reordered=true;
      if(x.after===prev)sameTime=true;
      latest=Math.max(latest,x.after+x.lag);
      prev=x.after;
    }
    const outside=lines.filter(v=>v.after<0||v.after>last-first).length;
    const review={lines,policy,paired:Boolean(related),matched,digests,timeline:rows.length-edge-2,
      unrelated:table.size-matched,span:last-first,lag:Math.max(0,...lines.map(x=>x.lag)),
      delayed,excluded,negative,reordered,sameTime,assigned:!["","—"].includes(fields[6]),status:fields[5],
      outside,finding:outside?{state:"insufficient",text:"Часть свидетельств за пределами интервала карточки. Сверьте даты перед оценкой."}:match(rule,lines,policy)};
    return {record,review};
  }
  function usable(e){return ["ok","delayed"].includes(e.quality)&&(e.lag===undefined||e.lag>=0);}
  // These are necessary, visible conditions. The CSV does not expose all correlation fields.
  function match(rule, lines, policy=null) {
    const plan=policy||plans[rule];
    requireInput(Object.hasOwn(plans,rule));
    const span=plan.seconds;
    const events=lines.filter(usable).sort((a,b)=>a.after-b.after);
    const lack=text=>({state:"insufficient",text});
    const found=text=>({state:"observed",text});
    if(policy&&!plan.enabled)return lack("В выбранной копии правило отключено. Сверьте редакцию на время инцидента.");
    if(policy&&plan.excluded)return lack("Актив исключён в выбранной копии. Сверьте историю исключений.");
    if(!events.length)return lack("Недостаточно связанных строк с известными типами и пригодным временем.");
    if(rule==="auth-chain"){
      const cache=new Map();
      for(const e of events){
        if(!["auth.failure","auth.success"].includes(e.kind))continue;
        if(!cache.has(e.source))cache.set(e.source,{since:-Infinity,failed:[]});
        const s=cache.get(e.source);
        if(e.kind==="auth.failure"){
          if(e.after>s.since)s.failed.push(e.after);
        }else{
          const recent=s.failed.filter(t=>e.after>t&&e.after-t<=span);
          if(recent.length>=plan.minimum){
            const seconds=e.after-recent[recent.length-plan.minimum];
            return found("Число отказов перед успешным входом — "+plan.minimum+". Вся серия заняла "+seconds+" с. Источник — "+sources[e.source]+". Это совпадение типов и времени. Субъект входа требует отдельной сверки.");
          }
          s.failed=[];
          s.since=e.after;
        }
      }
      return lack("Серия отказов перед успехом от одного источника не подтверждена. Требуется отказов — "+plan.minimum+", окно — "+span+" с. Проверьте полноту и порядок записей.");
    }
    if(rule==="asa-deny"){
      const blocks=events.filter(x=>x.source==="cisco"&&x.kind==="network.deny");
      const n=plan.minimum;
      for(let i=n-1;i<blocks.length;i++){
        const seconds=blocks[i].after-blocks[i-n+1].after;
        if(seconds<=span)return found("Число запретов Cisco — "+n+" за "+seconds+" с. Уточните общего инициатора и точку наблюдения.");
      }
      return lack("Запретов Cisco с пригодным временем — "+blocks.length+". В окне "+span+" с не набрано "+n+".");
    }
    if(rule==="usb-access"){
      let mark=null;
      for(const e of [...lines].sort((a,b)=>a.after-b.after)){
        if(e.kind==="usb.connected")mark=usable(e)?e:null;
        else if(["usb.present_on_start","usb.present_after_gap","usb.disconnected","usb.collector_gap","usb.collector_ready"].includes(e.kind))mark=null;
        else if(e.kind==="file.access"&&usable(e)&&mark&&e.after>mark.after&&e.after-mark.after<=span)
          return found("После подключения СНИ прошло "+(e.after-mark.after)+" с до события файлового доступа. Уточните, что обе записи относятся к одному носителю.");
      }
      return lack("Подключение и последующий доступ к файлу в одном наблюдаемом интервале до "+span+" с не прослеживаются. Наличие СНИ при запуске не считается подключением.");
    }
    if(rule==="protection-chain"){
      const seen=new Map();
      const allowed={kaspersky:["protection.detection"],windows:["auth.success","auth.failure","service.changed","task.changed","file.access","admin.group"],
        cisco:["network.allow","network.deny"]};
      for(const e of events){
        if(!Object.hasOwn(allowed,e.source)||!allowed[e.source].includes(e.kind))continue;
        seen.set(e.source,e.after);
        if(seen.size===3){
          const seconds=e.after-Math.min(...seen.values());
          if(seconds<=span)return found("Есть три группы событий САЗ, Windows и Cisco в интервале "+seconds+" с. Проверьте привязку наблюдателя и общий актив.");
        }
      }
      const missing=Object.keys(allowed).filter(s=>!seen.has(s)).map(s=>sources[s]);
      return lack(missing.length?"Не нашлись связанные события требуемого типа от источников "+missing.join(", ")+".":"События трёх групп не укладываются в "+span+" с.");
    }
    const singles={
      "admin-change":["admin.group","admin.other","policy.applied","policy.rollback"],
      malware:["protection.detection"],"log-cleared":["log.cleared"],silence:["soc.silence"],
      "agent-down":["agent.missing","agent.disconnected"],segmentation:["network.allow"],
      drift:["file.integrity"],vulnerability:["vulnerability.detected"],availability:["zabbix.down","zabbix.problem"],"ot-alert":["ot.alert"]
    };
    const types=singles[rule];
    requireInput(Array.isArray(types));
    const select=events.filter(v=>types.includes(v.kind));
    if(!select.length)return lack("Не найден связанный тип из списка «"+types.map(t=>titles[t]).join("», «")+"» с пригодным временем.");
    return found("Связанные типы — "+Array.from(new Set(select.map(x=>titles[x.kind]))).join(", ")+". Строк с этими типами — "+select.length+".");
  }

  function rowText(x) {
    const after=(x.after<0?"−":"+")+Math.abs(x.after)+" с";
    const kind=x.kind?titles[x.kind]:"тип не сопоставлен";
    const condition=x.quality&& !usable(x)?" · проверить качество":x.quality==="delayed"?" · задержка":"";
    return "№ "+x.n+" · "+after+" · "+sources[x.source]+" · "+kind+" · приём "+(x.lag<0?"−":"+")+Math.abs(x.lag)+" с"+condition;
  }
  function brief(r) {
    const n=r.lines.length;
    const names=Array.from(new Set(r.lines.map(x=>sources[x.source])));
    const intro=(names.length?"Источники — "+names.join(", ")+". ":"В карточке нет строк свидетельств. ")+
      "Статус в файле — "+r.status.toLowerCase()+". "+(r.assigned?"Ответственный указан.":"Ответственный не указан.");
    const coverage=r.paired?"Сопоставлено по ID "+r.matched+" из "+n+". Строк вне карточки — "+r.unrelated+". Они исключены из разбора.":
      "Есть только карточка. Чтобы проверить типы и качество, выберите её вместе с CSV «События».";
    const facts=[coverage];
    if(r.policy)facts.push("Приложена локальная копия rules.json. Действующая редакция на момент события не подтверждена.");
    if(n&&r.paired&&r.matched<n)facts.push("Отсутствует в выгрузке событий — "+(n-r.matched)+". Сверьте актив, период, источник, права и режим времени.");
    if(r.excluded)facts.push("Для оценки последовательности исключено строк — "+r.excluded+". Проверьте качество и применение времени приёма.");
    if(r.outside)facts.push("За пределами интервала карточки — "+r.outside+". Сверьте группировку и время в SOC.");
    facts.push("В карточке есть отметка SHA-256 для "+r.digests+" из "+n+" строк. Содержимое исходных записей по хешам здесь не проверяется.");
    const clock=["Интервал карточки — "+r.span+" с. Строк в разделе «Хронология» — "+r.timeline+". "+
      (n?"Наибольшая неотрицательная разница между приёмом и событием — "+r.lag+" с.":"Нет времени свидетельств для сравнения.")];
    if(r.reordered)clock.push("Порядок приёма отличается от порядка событий. Проверьте очередь, задержку доставки и синхронизацию времени.");
    if(r.negative)clock.push("Приём раньше указанного времени события у "+r.negative+" строк. Проверьте часы узла и часовой пояс.");
    if(r.sameTime)clock.push("Есть одинаковые отметки времени с точностью до секунды. Порядок внутри секунды не установлен.");
    if(r.delayed)clock.push("Строк с отметкой «Задержка» — "+r.delayed+".");
    return {intro,facts,clock};
  }
  function enrich(reply,record,review,question,queue=null) {
    if(reply.intent==="refuse"||!record||record.kind!=="incident"||!Object.hasOwn(plans,record.rule))return reply;
    const plan=plans[record.rule], total=review?.lines.length||0;
    const q=question.toLowerCase().replaceAll("ё","е");
    const sections=[];
    const add=(heading,...items)=>sections.push({heading,items});
    const info=review?brief(review):null;
    if(queue&&/очеред|открыт|без ответственн|сводк|по смене|приоритетнее|перв[а-я]+ инцидент/.test(q)){
      add("Очередь смены",...queueNotes(queue));
      return {...reply,title:"Сводка по выгрузке",reference:"soc/query.py · выборка инцидентов",sections,diffs:[]};
    }
    const threshold=plan.minimum>1||["usb-access","protection-chain"].includes(record.rule);
    const basis=threshold?(review?.policy?"Окно в выбранной копии — "+review.policy.seconds+" с. ":"Окно правила из поставки — "+plan.seconds+" с. "):"";
    const limits=plan.blind+" Проверьте действующую редакцию правила и исключения.";
    if(/настройк|порог|отлича|исключени|редакц|политик.{0,6}правил/.test(q)){
      add("Сверка параметров правила",...policyNotes(record,review));
    }else if(/передат|эскалац|смен[еуые]|дежурн|второй лини|старше[йм]|сводк/.test(q)){
      const title=(record.origin==="training"||record.origin==="demo"?"Учебный пример. ":"")+record.rule;
      add("Для передачи смены",title+(record.priority?" · P"+record.priority+". Повторы в карточке — "+record.occurrences+".":" · Справка."),
          info?info.intro+" "+info.facts[0]:"В этом режиме свидетельства не загружены. Откройте CSV из самой карточки.",
          review?basis+review.finding.text:"Причина и статус инцидента не установлены.",
          ...(review?.reordered?["Порядок приёма отличается от порядка событий. Наибольшая задержка — "+review.lag+" с."]:[]),
          ...(review?.excluded?["Строк с неподходящим временем или качеством — "+review.excluded+"."]:[]),
          "Критерий эскалации. "+plan.escalate);
    }else if(/времен|задерж|очеред|порядок|хронолог|прием|последовательн/.test(q)){
      if(info){
        add("Время события и приёма",...info.clock);
        if(total)add("От начала карточки",...review.lines.slice(0,6).map(rowText),
          ...(total>6?["Ещё строк — "+(total-6)+". Полный перечень остаётся в карточке SOC."]:[]));
      }else add("Хронология","Сначала откройте CSV из карточки. В общем списке инцидентов нет времени приёма отдельных свидетельств.");
    }else if(/ложн|другие версии|безобидн|штатн|альтернатив/.test(q)){
      add("Альтернативная версия",plan.benign);
    }else if(/журнал|куда|где|источник|wazuh|zabbix|cisco|касперск|канал/.test(q)){
      add("Где искать в SOC",plan.where);
    }
    if(info){
      if(review.policy&&!sections.some(s=>s.heading==="Сверка параметров правила")&&reply.intent==="suggest")
        add("Сверка параметров правила",...policyNotes(record,review));
      if(!sections.some(s=>s.heading==="Для передачи смены")){
        add(review.finding.state==="observed"?"Что видно в выгрузке":"Чего не хватает",basis+review.finding.text,...info.facts);
      }
      if(!sections.some(s=>s.heading==="Время события и приёма")&&reply.intent==="explain")add("Доставка",...info.clock);
    }
    if(!sections.some(s=>s.heading==="Где искать в SOC")&&reply.intent==="check")add("Где искать в SOC",plan.where);
    if(info||reply.intent==="limits")add("Что подтвердить по первичным данным",limits);
    if(reply.intent==="suggest"&&!sections.some(s=>s.heading==="Для передачи смены"))add("Когда передать второй линии",plan.escalate);
    if(!sections.length)return reply;
    return {...reply,sections:[...sections,...reply.sections]};
  }
  return Object.freeze({audit,open,match,plans,brief,rowText,enrich,policyNotes,queueNotes});
})();
if (typeof module !== "undefined" && module.exports) module.exports=Casebook;
