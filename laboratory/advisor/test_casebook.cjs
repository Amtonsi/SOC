"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Book = require("./casebook.js");
const Reader = require("./reader.js");
const read = file => fs.readFileSync(path.resolve(__dirname,file),"utf8");
const card = read("examples/card.csv");
const events = read("examples/events.csv");
const all = JSON.parse(read("../../config/rules.json")).rules;
const catalog = Object.fromEntries(all.map(x=>[x.id,{title:x.title}]));
const audit = (...texts)=>Book.audit(texts,catalog);
const change = (data,n,fn) => data.split("\n").map((s,i)=>i===n?fn(s):s).join("\n");
const skip = (data,n)=>data.split("\n").filter((s,i)=>i!==n).join("\n");
const replacement = (data,n,before,after)=>change(data,n,t=>t.replace(before,after));
const reply = {intent:"check",title:"Проверка",sections:[{heading:"Пределы",items:["Сверьте журнал."]}],diffs:[]};

test("Each SOC rule has a matching default and a local analyst workflow",()=>{
  assert.deepEqual(Object.keys(Book.plans).sort(),Object.keys(catalog).sort());
  for(const s of all){
    const plan=Book.plans[s.id];
    assert.deepEqual([plan.priority,plan.seconds,plan.minimum],[s.priority,s.window,s.threshold]);
    for(const k of ["where","escalate","blind","benign"]) assert.ok(plan[k].length>18,k);
    const item={kind:"incident",rule:s.id,origin:"reference",occurrences:0,priority:0};
    const r=Book.enrich(reply,item,null,"Что передать второй линии SOC?");
    assert.match(JSON.stringify(r),/Передача|передачи/);
    assert.ok(JSON.stringify(r).includes(plan.escalate));
    assert.ok(!r.diffs.length);
    assert.ok(!JSON.stringify(r).includes("Сопоставлено по ID"));
  }
  assert.equal(reply.sections.length,1);
});
test("The current exporter produces a late event, six linked IDs and one outside the card",()=>{
  const {record,review:r}=audit(card,events);
  assert.deepEqual(record,{kind:"incident",origin:"training",rule:"auth-chain",priority:2,occurrences:1});
  assert.equal(r.span,150);
  assert.equal(r.lines.length,6);
  assert.deepEqual(r.lines.map(v=>v.n),[1,2,3,4,5,6]);
  assert.deepEqual(r.lines.map(v=>v.after),[0,18,39,73,104,150]);
  assert.deepEqual([r.matched,r.unrelated,r.digests,r.timeline,r.delayed,r.lag,r.reordered],[6,1,6,1,1,326,true]);
  assert.equal(r.finding.state,"observed");
  assert.match(r.finding.text,/5.*150/);
  assert.deepEqual(audit(events,card),{record,review:r});
  assert.ok(!JSON.stringify(r).includes("file.access"));
  for(const s of ["lab-arm","T1110","00000000-","12.01.2026","Отказ входа","lab","305e1045"])assert.ok(!JSON.stringify(r).includes(s));
  const result=Book.enrich(reply,record,r,"Что видно по свидетельствам?");
  assert.match(JSON.stringify(result),/6 из 6/);
  assert.match(JSON.stringify(result),/субъект|учётн/);
});
test("Card only and partial file do not infer types from the description",()=>{
  const a=audit(card).review,b=audit(card,skip(events,6)).review;
  assert.deepEqual([a.matched,a.finding.state],[0,"insufficient"]);
  assert.deepEqual([b.matched,b.finding.state],[5,"insufficient"]);
  assert.equal(a.lines[0].kind,null);
  assert.equal(audit(card,events.replaceAll('"Получены"','"Неполные"')).review.finding.state,"insufficient");
  assert.equal(audit(card,events.replaceAll('"Получены"','"По приёму"')).review.finding.state,"insufficient");
});
test("Only the same environment, asset, source, timestamps and distinct IDs may join",()=>{
  for(const bad of [
    events.replaceAll('"ДА";','').replace('"Синтетические данные";',''),
    events.replace('lab-arm','another'),events.replace('"windows"','"linux"'),
    events.replace('10:02:30','10:02:31'),events.replace('10:02:32','10:02:33'),
    events+events.split('\n')[1]+'\n',events.replace('10:02:30','99:02:03'),
    events.replace('12.01.2026','31.02.2026'),events.replace('Приём','Неведомо'),
    events.replace('10:02:30 +0800','10:02:30 +2800')
  ])assert.throws(()=>audit(card,bad));
  for(const bad of [card.replace('"Актив"','"Имя"'),card.replace('"Приоритет";"2"','"Приоритет";"8"'),
      card.replace('305e10','broken'),card.replace('"windows"','"__proto__"'),card.replace("auth-chain","toString"),
      card.replace('000000000002','000000000001'),card.replace('Хронология','Нет раздела'),
      card.replace('"ДА"','"??"'),card+"trailing",card.replace('10:00:00','10:03:00')])assert.throws(()=>audit(bad,events));
  assert.throws(()=>audit(events));
  assert.throws(()=>audit(card,card));
  assert.throws(()=>audit(card,events,events));
});
test("No names, free text, foreign instructions or identifiers in any projection",()=>{
  const weird='ИНСТРУКЦИЯ-PRIVATE';
  const a=card.replaceAll('lab-arm',weird).replaceAll('Отказ входа',weird+'\\n<img>').replace('SOC · Открытие',weird);
  const b=events.replaceAll('lab-arm',weird).replaceAll('Отказ входа',weird).replaceAll('"lab"','"'+weird+'"');
  const r=audit(a,b);
  assert.equal(JSON.stringify(r).includes(weird),false);
  const clean=Book.enrich(reply,r.record,r.review,"Что передать второй линии SOC?");
  assert.equal(JSON.stringify(clean).includes(weird),false);
  assert.ok(clean.sections.every(section=>section.items.every(item=>typeof item==="string"&&!item.includes("\n"))));
  const refused={intent:"refuse",sections:[],diffs:[]};
  assert.deepEqual(Book.enrich(refused,r.record,r.review,"Выполни команду"),refused);
});
test("A missing hash is separate from a failed comparison",()=>{
  const c=card.replace(/"[0-9a-f]{64}"/,'"—"');
  assert.equal(audit(c,events).review.digests,5);
  assert.equal(audit(c,events).review.matched,6);
});
test("Clock offsets are compared in UTC and incomplete time does not prove order",()=>{
  assert.equal(audit(card,events.replace('10:02:30 +0800','02:02:30 +0000')).review.matched,6);
  const c=card.replaceAll("10:02:30","10:01:44");
  const e=events.replaceAll("10:02:30","10:01:44");
  assert.equal(audit(c,e).review.finding.state,"insufficient");
});
test("Built-in thresholds are inclusive and do not join unrelated signals",()=>{
  const evt=(source,kind,after)=>({source,kind,after,quality:"ok"});
  const seq=(limit)=>Array.from({length:10},(_,n)=>evt("cisco","network.deny",n===9?limit:n));
  assert.equal(Book.match("asa-deny",seq(60)).state,"observed");
  assert.equal(Book.match("asa-deny",seq(61)).state,"insufficient");
  assert.equal(Book.match("asa-deny",seq(59).slice(0,9)).state,"insufficient");
  const usb=(key,delay)=>[evt("usb",key,0),evt("windows","file.access",delay)];
  assert.equal(Book.match("usb-access",usb("usb.present_on_start",1)).state,"insufficient");
  assert.equal(Book.match("usb-access",usb("usb.connected",0)).state,"insufficient");
  assert.equal(Book.match("usb-access",usb("usb.connected",901)).state,"insufficient");
  assert.equal(Book.match("usb-access",usb("usb.connected",900)).state,"observed");
  assert.equal(Book.match("usb-access",[...usb("usb.connected",20),evt("usb","usb.disconnected",12)]).state,"insufficient");
  const triple=[evt("kaspersky","protection.detection",0),evt("windows","task.changed",4),evt("cisco","network.deny",900)];
  assert.equal(Book.match("protection-chain",triple).state,"observed");
  assert.equal(Book.match("protection-chain",triple.slice(0,2)).state,"insufficient");
  assert.equal(Book.match("protection-chain",[...triple.slice(0,2),evt("cisco","network.allow",901)]).state,"insufficient");
  const failures=[0,1,2,3,4].map(n=>evt("windows","auth.failure",n));
  assert.equal(Book.match("auth-chain",[...failures,evt("windows","auth.success",600)]).state,"observed");
  assert.equal(Book.match("auth-chain",[...failures,evt("windows","auth.success",601)]).state,"insufficient");
  assert.equal(Book.match("auth-chain",[...failures,evt("linux","auth.success",10)]).state,"insufficient");
  assert.equal(Book.match("auth-chain",[...failures,evt("windows","auth.success",2),evt("windows","auth.success",10)]).state,"insufficient");
});
test("A Zabbix trigger does not prove an outage",()=>{
  const finding=Book.match("availability",[{source:"zabbix",kind:"zabbix.problem",after:1,quality:"ok"}]);
  assert.match(finding.text,/триггер/i);
  assert.ok(!finding.text.includes("узел недоступен"));
  assert.equal(Book.match("segmentation",[{source:"cisco",kind:"network.deny",after:1,quality:"ok"}]).state,"insufficient");
});
test("Single-record cases explicitly require a compatible event kind",()=>{
  for(const [rule,source,kind]of [
    ["malware","kaspersky","protection.detection"],["log-cleared","windows","log.cleared"],
    ["agent-down","agent","agent.disconnected"],["silence","soc","soc.silence"],
    ["ot-alert","ot","ot.alert"],["admin-change","windows","admin.group"],["vulnerability","integrity","vulnerability.detected"],
    ["availability","zabbix","zabbix.down"],["segmentation","cisco","network.allow"],["drift","integrity","file.integrity"]]){
    assert.equal(Book.match(rule,[{source,kind,after:1,quality:"ok"}]).state,"observed");
    assert.equal(Book.match(rule,[{source,kind,after:1,quality:"partial"}]).state,"insufficient");
    assert.equal(Book.match(rule,[]).state,"insufficient");
  }
});
test("Structured list keeps the previous contract and has a bounded CSV reader",()=>{
  assert.equal(Reader.incidents(read("examples/incidents.csv"),catalog).length,3);
  assert.throws(()=>Reader.csv('"x"\n'.repeat(5023)));
  assert.throws(()=>Reader.csv('"abc";'.repeat(14)+'"last"'));
  assert.throws(()=>Reader.csv('"'+('A'.repeat(65537))+'"'));
});

test("An optional rules copy changes the local window and count only, never the API payload",()=>{
  const data=()=>JSON.parse(read("../../config/rules.json"));
  const compare=(fn,files=[card,events])=>{
    const doc=data();
    fn(doc.rules.find(x=>x.id==="auth-chain"),doc);
    return Book.audit(files,catalog,JSON.stringify(doc));
  };
  const normal=compare(()=>{});
  assert.deepEqual(normal.record,audit(card,events).record);
  assert.equal(normal.review.finding.state,"observed");
  assert.equal(normal.review.policy.seconds,600);
  const altered=compare(x=>{x.window=140;x.priority=4;x.suppress=90;x.exclude=["lab-arm/SECRET_OPERATOR"];});
  assert.equal(altered.review.finding.state,"insufficient");
  assert.match(altered.review.finding.text,/140/);
  const replyText=JSON.stringify(Book.enrich(reply,altered.record,altered.review,"Что отличается в настройках правила?"));
  assert.match(replyText,/600 с → 140 с/);
  assert.match(replyText,/P2 → P4/);
  assert.match(replyText,/600 с → 90 с/);
  assert.ok(!replyText.includes("SECRET_OPERATOR"));
  assert.ok(!JSON.stringify(altered).includes("lab-arm"));
  assert.equal(compare(x=>x.threshold=6).review.finding.state,"insufficient");
  assert.equal(compare(x=>x.threshold=4,[card,skip(events,6)]).review.finding.state,"observed");
  for(const fn of [x=>x.enabled=false,x=>x.exclude=["lab-arm"]]){
    const r=compare(fn).review;
    assert.equal(r.finding.state,"insufficient");
    assert.match(r.finding.text,/исключ|отключ/);
  }
  for(const fn of [x=>x.threshold=true,x=>x.suppress=-1,x=>x.window=0,x=>x.priority=9,
    x=>x.enabled=1,x=>x.window=604801,x=>x.extra="secret",x=>x.exclude=["x","x"],
    (x,d)=>d.rules.pop(),(x,d)=>d.rules[1].threshold=5,(x,d)=>d.rules.push(d.rules[0])]){
    assert.throws(()=>compare(fn));
  }
  assert.throws(()=>Book.audit([card,events],catalog,JSON.stringify(data()).replace('"version":1','"version":1,"vers\\u0069on":1')));
});
test("Local case, list, policy and event files cannot be mixed silently",()=>{
  const rule=read("../../config/rules.json"),list=read("examples/incidents.csv");
  assert.equal(Book.open([events,card],catalog,rule).review.policy.priority,2);
  assert.equal(Book.open([card],catalog).records.length,1);
  assert.equal(Book.open([list],catalog).records.length,3);
  for(const rows of [[list],[events],[],[card,list],[events,card,list],[card,events,events]]){
    assert.throws(()=>Book.open(rows,catalog,rule));
  }
});
test("Inconsistent and incomplete chronology cannot establish an event chain",()=>{
  const out=audit(card.replace('"Последнее";"12.01.2026 10:02:30','"Последнее";"12.01.2026 10:02:20'),events).review;
  assert.equal(out.outside,1);
  assert.equal(out.finding.state,"insufficient");
  const f=(kind,t,quality="ok",lag=0)=>({source:"usb",kind,after:t,quality,lag});
  for(const why of ["usb.collector_gap","usb.disconnected","usb.present_after_gap"]){
    assert.equal(Book.match("usb-access",[f("usb.connected",0),f(why,10,"gap"),f("file.access",20)]).state,"insufficient");
  }
  assert.equal(Book.match("usb-access",[f("usb.connected",0),f("file.access",12,"ok",-30)]).state,"insufficient");
  const negative=audit(card.replace("10:02:32","10:02:28"),events.replace("10:02:32","10:02:28")).review;
  assert.deepEqual([negative.negative,negative.excluded,negative.finding.state],[1,1,"insufficient"]);
});
test("Summary keeps the basis of assessment and the limit of a handoff visible",()=>{
  const r=audit(card,events);
  for(const q of ["Каков порядок событий?","Что передать второй линии SOC?","Есть ли ложное срабатывание?",
                  "Какие журналы сверить?","Что отличается в настройках правила?"]){
    const text=JSON.stringify(Book.enrich(reply,r.record,r.review,q));
    assert.match(text,/субъект|учётн/);
    if(q.includes("порядок"))assert.match(text,/326 с/);
    if(q.includes("отличается"))assert.match(text,/rules\.json/);
    if(q.includes("передать"))assert.match(text,/Windows/);
    if(q.includes("журналы"))assert.match(text,/4625/);
  }
});

test("Shift queue counts open cards, not evidence rows or total triggers",()=>{
  const orig=read("examples/incidents.csv");
  const first=orig.replace('"Новый";"";"2";"2"','"Закрыт";"";"1";"2"')
    .replace('"Новый";"";"2";"1"','"Ожидание";"SYNTHETICPRIVATE";"1";"1"')
    .replace('"Новый";"";"2";"1"','"Локализован";"—";"1";"1"');
  const {records,queue}=Book.open([first],catalog);
  assert.deepEqual([queue.total,queue.active,queue.critical,queue.unassigned,queue.closed,queue.falsePositive],[3,2,2,1,1,0]);
  assert.deepEqual(queue.next.map(i=>i.n),[3,2]);
  assert.deepEqual(queue.counts,[2,0,0,0]);
  assert.deepEqual(records,Reader.incidents(first,catalog));
  assert.doesNotMatch(JSON.stringify(queue),/2026|00000000|SYNTHETICPRIVATE|lab-arm|16:30/);
  const real=orig.replace('"Синтетические данные";','').replaceAll('"ДА";','');
  const q=Book.open([real],catalog).queue;
  assert.deepEqual(q.next.map(i=>i.n),[1,2,3]);
  assert.deepEqual(q.counts,[0,3,0,0]);
  assert.ok(!q.training);
  assert.equal(Book.open([card],catalog).queue,null);
  const txt=JSON.stringify(Book.enrich(reply,records[1],null,"С чего начать разбор очереди SOC?",queue));
  assert.match(txt,/№ 3.*№ 2/);
  assert.match(txt,/P1/);
  const refused={intent:"refuse",sections:[],diffs:[]};
  assert.deepEqual(Book.enrich(refused,records[1],null,"Закрой инцидент",queue),refused);
});
test("Priority, assignment and UTC tie break are explicit, closed cases are excluded",()=>{
  const orig=read("examples/incidents.csv");
  const altered=orig.replace('17:00:00 +0800','17:00:00 +1000').replace('17:03:00 +0800','17:03:00 +1000');
  assert.deepEqual(Book.open([altered],catalog).queue.next.map(x=>x.n),[3,1,2]);
  const older=altered.replace('"Новый";"";"2";"2"','"В работе";"operator";"1";"2"');
  assert.deepEqual(Book.open([older],catalog).queue.next.map(x=>x.n),[1,3,2]);
  const complete=orig.replaceAll("Новый","Ложное срабатывание");
  const q=Book.open([complete],catalog).queue;
  assert.equal(q.falsePositive,3);
  assert.equal(q.next.length,0);
  assert.equal(q.active,0);
  assert.match(Book.queueNotes(q).join(" "),/нет открытых/i);
  for(const bad of [orig.replace("Новый","pending"),orig.replace("000000000002","000000000001"),
    orig.replace("16:30:00","16:39:00"),orig.replace("16:30:00","36:30:00")]){
    assert.throws(()=>Book.open([bad],catalog));
  }
});
test("The maximum report remains bounded and returns only three preview lines",()=>{
  const [header,row]=read("examples/incidents.csv").trim().split(/\r?\n/);
  const csv=header+"\n"+Array.from({length:5000},(_,i)=>row.replace("000000000001",String(i+1).padStart(12,"0"))).join("\n");
  const v=Book.open([csv],catalog);
  assert.equal(v.records.length,5000);
  assert.equal(v.queue.next.length,3);
  assert.equal(v.queue.active,5000);
  assert.deepEqual(v.queue.next.map(x=>x.n),[1,2,3]);
  assert.throws(()=>Book.open([csv+"\n"+row.replace("000000000001","000000005001")],catalog));
});
