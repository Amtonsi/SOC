"use strict";
// Optional terminal for one approved local copy. No browser, plugins or writes.
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const readline = require("node:readline");
const Reader = require("./reader.js");
const Casebook = require("./casebook.js");
const labels = ["check","limits","explain","suggest","refuse"];
const endpoint = "127.0.0.1:8846";
const need = condition => { if (!condition) throw new Error("Invalid local input or reply"); };

function readCopy(file, kind) {
  need(["csv","json"].includes(kind) && typeof file === "string" && file.length <= 1024);
  need(!/[\x00-\x1f\x7f]|^[\\/]{2}|(?:^|[\\/])\.\.?(?:[\\/]|$)/u.test(file));
  need(path.isAbsolute(file) && path.extname(file).toLowerCase() === "." + kind);
  if (process.platform === "win32") {
    need(/^[a-z]:\\/i.test(file) && !file.slice(2).includes(":"));
  }
  let current = path.parse(file).root;
  for (const part of file.slice(current.length).split(path.sep)) {
    need(part && part !== "." && part !== "..");
    if (process.platform === "win32") {
      need(!/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)|[. ]$/i.test(part));
    }
    current = path.join(current, part);
    need(!fs.lstatSync(current).isSymbolicLink());
  }
  const limit = kind === "csv" ? 2097152 : 1048576;
  const check = st => need(st.isFile() && st.size > 0 && st.size <= limit);
  const before = fs.statSync(file);
  check(before);
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) |
                         (fs.constants.O_NONBLOCK || 0));
  try {
    const st = fs.fstatSync(fd);
    check(st);
    need(st.dev === before.dev && st.ino === before.ino && st.size === before.size);
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < buf.length) {
      const count = fs.readSync(fd,buf,offset,buf.length-offset,null);
      need(count > 0);
      offset += count;
    }
    const after = fs.fstatSync(fd);
    need(st.size === after.size && st.mtimeMs === after.mtimeMs);
    return new TextDecoder("utf-8", {fatal:true}).decode(buf);
  } finally { fs.closeSync(fd); }
}

function terminalText(s) {
  need(typeof s === "string" && s.length <= 2048 && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(s));
  return s;
}
function checkQuestion(s) {
  return typeof s==="string" && /^[А-Яа-яЁёA-Za-z0-9 .,!?\-]{3,220}$/.test(s) &&
    !/\w+\.\w+|\d{6}|[\r\n]/u.test(s);
}
function callLocal(data) {
  const body = data ? Buffer.from(JSON.stringify(data)) : null;
  need(!body || body.length <= 4096);
  // Ignore proxy settings, supplied URLs and HTTP redirects. One destination for all requests.
  return new Promise((resolve,reject) => {
    const headers = {Host:endpoint, Origin:"http://"+endpoint, Connection:"close"};
    if (body) {
      headers["Content-Type"]="application/json";
      headers["Content-Length"]=String(body.length);
    }
    const agent = new http.Agent({keepAlive:false});
    agent.createConnection = () => net.createConnection({host:"127.0.0.1",port:8846,family:4});
    const request = http.request({hostname:"127.0.0.1",port:8846,path:body?"/api/ask":"/catalog",
        method:body?"POST":"GET",headers,agent,signal:AbortSignal.timeout(52000),maxHeaderSize:16384},
      response=>{
        const problem = () => {response.destroy();reject(new Error("Local reply rejected"));};
        if (response.statusCode === 503) {
          response.destroy();
          reject(Object.assign(new Error("Unavailable"), {code:"SOC_UNAVAILABLE"}));
          return;
        }
        if (response.statusCode!==200 || !/^application\/json(;|$)/i.test(response.headers["content-type"]||"")) {
          return problem();
        }
        const chunks=[];
        let total=0;
        response.on("error",reject);
        response.on("data",chunk=>{
          total+=chunk.length;
          if(total>65536) return problem();
          chunks.push(chunk);
        });
        response.on("end",()=>{
          try {
            need(response.complete);
            resolve(JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks))));
          } catch(e){reject(e);}
        });
      });
    request.on("error",reject);
    request.on("close",()=>agent.destroy());
    request.end(body || undefined);
  });
}
function display(result,write) {
  need(labels.includes(result.intent) && Array.isArray(result.sections) && Array.isArray(result.diffs));
  const show = text => write(terminalText(text));
  write("");
  show(terminalText(result.focus)+" · "+terminalText(result.title));
  if(result.source) show(result.source);
  for(const section of result.sections) {
    show(section.heading);
    need(Array.isArray(section.items));
    for(const line of section.items) show("  "+terminalText(line));
  }
  for(const delta of result.diffs) {
    need(result.intent==="suggest");
    show(terminalText(delta.field)+" · "+terminalText(delta.old)+" → "+terminalText(delta.new));
    show(delta.warning);
  }
  if(result.reference) show(result.reference);
  write("Все решения и изменения только вручную.");
}
async function run(ask,write,exchange) {
  const field = async hint => (await ask(hint+" > ")).trim();
  const number = async hint=>{
    const s=await field(hint);
    need(/^(?:0|[1-9]\d{0,9})$/.test(s));
    return Number(s);
  };
  write("SOC · Помощник аналитика · Только чтение");
  write("Используйте разрешённую локальную копию без секретов на отдельном рабочем месте.");
  write("Вопросы и выбранные признаки передаются локальному сервису. Пути и адреса остаются в терминале.");
  const meta=await exchange();
  need(meta.release==="0.1.6" && meta.version==="0.1.0" && Object.keys(meta.rules).length===14);
  const mode=await field("1. Инцидент   2. Подключение   3. Ресурсы сервера   4. Карточка и события");
  need(["1","2","3","4"].includes(mode));
  const incident=mode==="1"||mode==="4", name=mode==="4"?"card.csv":incident?"incidents.csv":"site.json";
  const file=await field("Полный путь к копии "+name+" без кавычек или Enter для учебного примера");
  const text=readCopy(file || path.join(__dirname,"examples",name),incident?"csv":"json");
  const origin=file?"site":"demo";
  let view,review=null,queue=null;
  if(mode==="4"){
    const texts=[text];
    const events=file?await field("Полный путь к CSV «События» или Enter для разбора одной карточки"):path.join(__dirname,"examples","events.csv");
    if(events)texts.push(readCopy(events,"csv"));
    const rules=file?await field("Полный путь к копии rules.json или Enter для параметров поставки"):"";
    const local=Casebook.audit(texts,meta.rules,rules?readCopy(rules,"json"):undefined);
    view=local.record;
    review=local.review;
    const info=Casebook.brief(review);
    write(terminalText(meta.rules[view.rule].title));
    write("Локальная сверка по времени события. Смещения от начала карточки и до приёма.");
    const items=[info.intro,...info.facts,...info.clock,...review.lines.slice(0,20).map(Casebook.rowText)];
    if(review.lines.length>20)items.push("Показаны первые 20 строк. Полный список есть в SOC.");
    for(const item of [...items,...Casebook.policyNotes(view,review),review.finding.text])write(terminalText(item));
    write("Примеры вопросов — «Каков порядок событий?» и «Что передать второй линии SOC?»");
  } else if(incident) {
    const parsed=Casebook.open([text],meta.rules);
    need(parsed.queue);
    const rows=parsed.records;
    queue=parsed.queue;
    for(const line of Casebook.queueNotes(queue))write(terminalText(line));
    const n=await number("Номер записи без заголовка от 1 до "+rows.length);
    need(n>0 && n<=rows.length);
    view=rows[n-1];
    write(terminalText(meta.rules[view.rule].title));
    write("Проверьте номер строки, правило и приоритет по исходному отчёту.");
  } else {
    const c=Reader.site(text);
    if(mode==="2") {
      const channel=(await field("Канал udp, tcp, tls, windows или linux")).toLowerCase();
      need(["udp","tcp","tls","windows","linux"].includes(channel));
      const agent=["windows","linux"].includes(channel);
      const expected=(await field("Зона по схеме IT, OT или DMZ")).toUpperCase();
      const adapter=agent?"syslog":(await field("Формат cisco или syslog")).toLowerCase();
      const sender=await field("IPv4 отправителя");
      const destination=await field("IPv4 получателя");
      const target=await number("Порт назначения");
      const enroll=agent?await number("Порт регистрации"):1;
      view=Reader.project(c,{channel,expected,adapter,sender,destination,target,enroll},origin);
    } else {
      const cpu=await number("Доступно vCPU");
      const ram_mib=await number("ОЗУ всего, МиБ");
      const free_gib=await number("Свободно на разделе данных, ГиБ");
      const observed=await number("Средний поток, событий/с");
      view=Reader.capacity(c,{cpu,ram_mib,free_gib,observed},origin);
    }
  }
  write("Для разбора будут отправлены только эти поля, вопрос и код предыдущей темы.");
  write(terminalText(JSON.stringify(view)));
  write("Задайте вопрос, например «Что проверить сначала?». Без имён, адресов, секретов и команд.");
  let previous="none";
  for (;;) {
    const question=await field("Вопрос или Enter для завершения");
    if(!question) return;
    if(!checkQuestion(question)) {
      write("Вопрос не отправлен. Используйте короткую фразу без адресов и специальных знаков.");
      continue;
    }
    let result;
    try {
      result=await exchange({case:view,question,previous});
    } catch (error) {
      if (error.code !== "SOC_UNAVAILABLE") throw error;
      write("Модель занята или временно недоступна. Через несколько секунд повторите вопрос. Карточка и предыдущая тема сохранены.");
      continue;
    }
    display(Casebook.enrich(result,view,review,question,queue),write);
    previous=result.intent;
  }
}
async function main() {
  const io=readline.createInterface({input:process.stdin,output:process.stdout,historySize:0,
     terminal:Boolean(process.stdin.isTTY && process.stdout.isTTY),crlfDelay:Infinity});
  const lines=io[Symbol.asyncIterator]();
  try {
    await run(async hint => {
      process.stdout.write(hint);
      const line=await lines.next();
      need(!line.done);
      return line.value;
    },text=>console.log(text),callLocal);
  } finally {io.close();}
}
if(require.main===module) {
  main().catch(()=>{
    console.error("Проверка прервана. Сверьте ввод, доступность локального помощника и формат копии SOC 0.1.6.");
    process.exitCode=1;
  });
}
module.exports={run,readCopy,terminalText,checkQuestion};
