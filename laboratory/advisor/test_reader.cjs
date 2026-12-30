"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Reader = require("./reader.js");
let count = 0;
const check = (name, run) => { run(); count++; console.log("ok", name); };
const load = file => fs.readFileSync(path.join(__dirname,"examples",file), "utf8");
const sample = load("site.json");
const csv = load("incidents.csv");
const catalog = {"auth-chain": {}, silence: {}, "usb-access": {}};
const parse = s => Reader.incidents(s, catalog);
const edit = change => {
  const v = JSON.parse(sample);
  change(v, v.onboarding);
  return JSON.stringify(v);
};
const test = (change, input = {}) => Reader.project(Reader.site(change ? edit(change) : sample), {
  channel: "udp", sender: "192.0.2.34", destination: "192.0.2.10", adapter: "cisco",
  target: 514, enroll: 1515, expected: "OT", ...input
}, "site");
const route = {network: "192.0.2.34/32", source: "cisco", asset: "private-device", transport: "tcp"};
check("quoted CSV, BOM and training marker", () => {
  assert.deepEqual(parse(csv.replace(/\r?\n/g, "\r\n"))[0],
    {kind: "incident", origin: "training", rule: "auth-chain", priority: 2, occurrences: 2});
  assert.equal(parse(csv).length, 3);
});
check("ordinary CSV", () => {
  const normal = csv.replace('"Синтетические данные";', "").replaceAll('"ДА";', "");
  assert.equal(parse(normal)[1].origin, "csv");
});
check("quoted multiline field and private values never projected", () => {
  const rows = parse(csv.replace("lab-arm", '=HYPERLINK(""test"");\r\n<unsafe>'));
  assert.deepEqual(rows, parse(csv));
  assert.doesNotMatch(JSON.stringify(rows), /private|lab-|2026|unsafe|HYPERLINK|00000000/);
});
check("reject non-incident export, unknown rule, malformed CSV and unsafe numbers", () => {
  for (const value of [csv.replace("Правило", "Канал"), csv.replace("auth-chain", "__proto__"),
    csv.replace('"2";"2"', '"2";"-2"'), csv.replace('"2";"2"', '"5";"2"'), csv.replace('"ДА";', ""),
    csv.replace("auth-chain", "unknown"), csv.replace('"lab-arm"', '"lab-arm'), csv + ";", "", "z".repeat(2097153)])
    assert.throws(() => parse(value));
});
check("private site and IP fields absent from result", () => {
  const data = test(v => { v.admin = "siteprivate"; v.ldap.host = "office"; });
  assert.doesNotMatch(JSON.stringify(data), /192\.0|siteprivate|office|main|segment|lab-arm/);
  assert.deepEqual(Object.keys(data).sort(), ["adapter", "alias", "auto", "channel", "destination", "enabled",
    "enroll", "enroll_target", "expected", "host_profile", "kind", "limit", "mutual", "origin", "peer",
    "profile", "profile_index", "route", "server_port", "target_port"]);
});
check("select OT profile and UDP port alias", () => {
  const d = test();
  assert.equal(d.profile, "OT");
  assert.equal(d.profile_index, 0);
  assert.equal(d.alias, true);
  assert.equal(d.server_port, 5514);
});
check("most specific profile overrides broad one", () => {
  const d = test((v, a) => a.profiles.push({...a.profiles[0], network: "192.0.2.34/32", zone: "DMZ"}));
  assert.equal(d.profile, "DMZ");
  assert.equal(d.host_profile, true);
  assert.equal(d.profile_index, 2);
});
check("profile fallback requires exactly one site", () => {
  assert.equal(test((v, a) => a.profiles = []).profile, "auto_it");
  assert.equal(test((v, a) => { a.profiles = []; v.sites.two = {}; }).profile, "missing");
  assert.equal(test((v, a) => a.profiles.shift()).profile, "missing");
});
check("explicit route before automatic detection, wrong transport, TLS relay", () => {
  assert.equal(test(v => v.syslog_routes = [route]).route, "conflict");
  assert.equal(test(v => v.syslog_routes = [route], {channel: "tcp"}).route, "direct");
  assert.equal(test(v => v.syslog_routes = [{...route, transport:"tls", relay:"192.0.2.35"}],
    {channel: "tls"}).route, "relay");
});
check("synthetic profile and route", () => {
  assert.equal(test((v, a) => a.profiles[0].synthetic = true).profile, "training");
  assert.equal(test(v => v.syslog_routes = [{...route, synthetic: true}], {channel:"tcp"}).route, "training");
});
check("reserved, outside and invalid addresses", () => {
  for (const sender of ["0.0.0.0", "127.0.0.1", "224.0.0.1", "192.0.2.10"])
    assert.equal(test(null, {sender}).peer, "excluded");
  assert.equal(test(null, {sender:"192.0.2.68"}).peer, "outside");
  for (const sender of ["", "999.0.0.1", "192.0.2.012", "1.2.3.4/32", "::1", "1.1.1.1\n"])
    assert.throws(() => test(null, {sender}));
});
check("TLS client validation and alias isolation", () => {
  const data = test(v => v.tls_clients = true, {channel: "tls"});
  assert.equal(data.server_port, 6514);
  assert.equal(data.alias, false);
  assert.equal(data.mutual, true);
});
check("ARM ignores Syslog overrides and uses both agent ports", () => {
  const data = test(v => v.syslog_routes = [route], {channel: "windows"});
  assert.equal(data.route, "none");
  assert.equal(data.server_port, 1514);
  assert.equal(data.enroll, 1515);
  assert.equal(data.alias, false);
  assert.equal(data.adapter, "windows");
});
check("aliased duplicate JSON keys, unsafe types, unknown site, overlapping routes and port collision", () => {
  assert.throws(() => Reader.site(sample.replace('"profile":', '"pr\\u006ffile": 1,"profile":')));
  for (const change of [
    v => v.ports.https = 514, v => v.ports.syslog_udp = 22, v => v.source_networks = ["0.0.0.0/0"],
    v => v.syslog_routes = [route, route], (v, a) => a.syslog = 0, (v, a) => a.port_514 = "true",
    (v, a) => a.profiles[0].network = "192.0.2.15/27", (v, a) => a.profiles[0].zone = "unknown",
    (v, a) => a.profiles[0].site = "missing", (v, a) => a.profiles[0].network = "192.0.2.64/27",
    (v, a) => a.profiles.push(a.profiles[0]), v => v.ports.agent = v.ports.enroll
  ]) assert.throws(() => test(change));
});
check("server capacity contains no host name, IP or other configuration fields", () => {
  const size = Reader.capacity(Reader.site(sample),
    {cpu:4, ram_mib:6144, free_gib:40, observed:5, additional:"private"}, "demo");
  assert.deepEqual(size, {kind:"capacity", origin:"demo", profile:"minimal", raw:14, days:30, eps:5,
    queue_mib:128, queue_records:50000, cpu:4, ram_mib:6144, free_gib:40, observed:5});
});
check("reject inconsistent retention, invalid user values and profile", () => {
  const values = {cpu:4, ram_mib:6144, free_gib:0, observed:5};
  for (const change of [v => v.raw_days=45, v => v.expected_eps=0, v => v.profile="unknown"])
    assert.throws(() => Reader.capacity(Reader.site(edit(change)), values, "site"));
  for (const wrong of [{cpu:false},{free_gib:-1},{observed:1.2},{ram_mib:NaN}])
    assert.throws(() => Reader.capacity(Reader.site(sample), {...values,...wrong}, "site"));
});
console.log("PASS", count);
