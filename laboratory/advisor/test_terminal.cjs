"use strict";
// Pure terminal controller tests. These do not open a socket or launch the model.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {run, readCopy, checkQuestion, terminalText} = require("./terminal.cjs");
const catalog = Object.fromEntries(JSON.parse(fs.readFileSync(
  path.join(__dirname, "../../config/rules.json"))).rules.map(r => [r.id, {title: r.title}]));
const fixture = name => path.join(__dirname, "examples", name);
const csv = fixture("incidents.csv");
const site = fixture("site.json");
const sample = JSON.parse(fs.readFileSync(site));
const captured = {intent: "suggest", focus: "Предложение", title: "Проверка",
  sections: [{heading: "Канал", items: ["Пример"]}],
  diffs: [{field: "Порт", old: "2514", new: "5514", warning: "Только вручную"}],
  reference: "soc/devices.py"};

async function simulate(input, perform, example = false) {
  const lines = [], sent = [];
  const receive = async () => {
    assert(input.length > 0, "Unexpected prompt");
    return input.shift();
  };
  const exchange = async payload => {
    if (!payload) return {version: "0.1.0", release: "0.1.6", rules: catalog};
    sent.push(structuredClone(payload));
    return captured;
  };
  await run(receive, s => lines.push(s), exchange);
  assert(!input.length);
  for (const s of [JSON.stringify(sent), lines.join("\n")]) {
    for (const k of ["192.0.2.", "PRIVATEFIELD", "incidents.csv", "lab-arm", "site.json\\\\", "SYNTHETICPRIVATE"]) {
      assert(!s.includes(k));
    }
  }
  assert(sent.every(t=>Object.keys(t).sort().join() === "case,previous,question"));
  assert(lines.some(s => s.includes("2514 → 5514")) || !sent.length);
  if (sent.length) {
    assert(lines.some(s => s.includes("вручную")));
    if (example) assert(sent.every(t => t.case.origin === "demo" || t.case.origin === "training"));
    perform(sent);
  }
  return sent;
}

async function main() {
  const draft=["1", "", "1", "Что означает этот сигнал?", "Что дальше?", "Что дальше?", ""];
  const previous=[], output=[];
  await run(async()=>{assert(draft.length);return draft.shift();}, s=>output.push(s), async payload=>{
    if (!payload) return {version:"0.1.0", release:"0.1.6", rules:catalog};
    previous.push(payload.previous);
    if(previous.length===2) throw Object.assign(new Error("busy"), {code:"SOC_UNAVAILABLE"});
    return captured;
  });
  assert(!draft.length);
  assert.deepEqual(previous,["none","suggest","suggest"]);
  assert(output.some(s=>s.includes("занята") && s.includes("повторите")));
  assert(!output.join("").includes("busy"));
  assert.throws(() => readCopy("file:///var/log/site.json", "json"));
  assert.throws(() => readCopy("\\\\fileserver\\source\\site.json", "json"));
  assert.throws(() => readCopy(site, "csv"));
  assert.throws(() => readCopy(csv, "json"));
  assert.throws(() => readCopy("../examples/site.json", "json"));
  assert.throws(() => readCopy("site.json:bin", "json"));
  assert.deepEqual(JSON.parse(readCopy(site, "json")), sample);
  assert.throws(() => terminalText("text\u001b[2J"));
  assert.throws(() => terminalText("override\u202e"));
  assert.throws(() => terminalText("x".repeat(3000)));
  for (const q of ["IP 192.0.2.3", "host.zone", "!!!\n", "123456", "a".repeat(221)]) assert(!checkQuestion(q));
  assert(checkQuestion("Как проверить инцидент?"));

  await simulate(["1", "", "1", "Что означает этот сигнал?", "Что дальше?", ""], sent => {
    assert.deepEqual(sent[0].case,{kind:"incident", origin:"training",rule:"auth-chain", priority:2,occurrences:2});
    assert.equal(sent[0].previous,"none");
    assert.equal(sent[1].previous,"suggest");
    assert.deepEqual(sent[1].case,sent[0].case);
  }, true);
  await simulate(["1", csv, "3", "Что означает событие?", ""], sent => {
    assert.equal(sent[0].case.rule,"usb-access");
  });
  await simulate(["2", "", "udp", "OT", "cisco", "192.0.2.34","192.0.2.10","2514","Предложи правку",""], sent => {
    assert.equal(sent[0].case.target_port,2514);
    assert.equal(sent[0].case.server_port,5514);
    assert.equal(sent[0].case.route,"none");
  }, true);
  await simulate(["2", site, "windows", "it","192.0.2.151","192.0.2.10","1514","1519","Зачем NetBIOS?",""], sent=>{
    const data=sent[0].case;
    assert.equal(data.origin,"site");
    assert.equal(data.enroll_target,1519);
    assert.equal(data.enroll,1515);
    assert.equal(data.expected,"IT");
    assert.equal(data.destination,true);
  });
  await simulate(["3", "", "4","6144","40","5","Проверь ресурсы",""], sent => {
    assert.equal(sent[0].case.kind,"capacity");
    assert.equal(sent[0].case.free_gib,40);
  }, true);
  const verifyCard=sent=>{
    assert.deepEqual(sent[0].case,{kind:"incident",origin:"training",rule:"auth-chain",priority:2,occurrences:1});
    assert(!JSON.stringify(sent).includes("326"));
  };
  await simulate(["4","","Что передать второй линии SOC?",""],verifyCard,true);
  await simulate(["4",fixture("card.csv"),fixture("events.csv"),path.resolve(__dirname,"../../config/rules.json"),
    "Каков порядок событий?",""],verifyCard);
  await simulate(["4",fixture("card.csv"),"","","Какие журналы сверить?",""],verifyCard);
  await assert.rejects(simulate(["4",fixture("card.csv"),csv,"","Проверка",""]));
  const empty = await simulate(["1", "", "1", "Проверь 192.0.2.4", ""]);
  assert(!empty.length);
  await assert.rejects(simulate(["1", "", "0"]));
  await assert.rejects(simulate(["9"]));
  await assert.rejects(simulate(["3", "", "12.5"]));
  await assert.rejects(simulate(["2", "", "bogus"]));
  console.log("PASS · terminal · CSV, evidence, policy, syslog, agent, capacity, follow-up, cancellation and input restrictions");
}
main().catch(e => {console.error(e);process.exitCode=1;});
