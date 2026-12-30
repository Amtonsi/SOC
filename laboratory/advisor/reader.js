// Local readers only. No network, DOM, storage, evaluation or file writes.
"use strict";
const Reader = (() => {
  const need = (ok, message = "Проверьте формат файла SOC 0.1.6.") => {
    if (!ok) throw new Error(message);
  };
  const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
  const port = value => integer(value, 1, 65535);
  const bool = value => typeof value === "boolean";
  const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const zones = ["IT", "OT", "DMZ"];
  const transports = ["udp", "tcp", "tls"];
  const header = ["Начало", "Последнее", "Актив", "Правило", "Описание", "Статус",
                  "Ответственный", "Приоритет", "Повторы", "ID"];
  function csv(text) {
    need(typeof text === "string" && text.length <= 2_097_152);
    text = text.replace(/^\uFEFF/, "");
    const rows = [];
    let line = [], pos = 0;
    // SOC exports quote every field. Ignore all free text, including embedded line breaks.
    while (pos < text.length) {
      need(line.length < 13 && text[pos++] === '"');
      let s = "";
      for (;;) {
        const next = text.indexOf('"', pos);
        need(next >= pos && next - pos + s.length <= 65536);
        s += text.slice(pos, next);
        pos = next + 1;
        if (text[pos] !== '"') break;
        s += '"';
        need(s.length <= 65536);
        pos++;
      }
      line.push(s);
      if (text[pos] === ";") {
        pos++;
        need(pos < text.length);
        continue;
      }
      if (pos < text.length) {
        if (text[pos] === "\r") pos++;
        need(text[pos++] === "\n");
      }
      need(rows.length < 5022 && s.length <= 65536, "Слишком много строк или слишком длинное поле CSV.");
      rows.push(line);
      line = [];
    }
    return rows;
  }
  function incidents(text, catalog) {
    return incidentRows(csv(text), catalog);
  }
  function incidentRows(rows, catalog) {
    const records = [];
    let offset = -1;
    for (const line of rows) {
      if (offset < 0) {
        offset = line[0] === "Синтетические данные" ? 1 : 0;
        need(line.length === header.length + offset && header.every((key, n) => line[n + offset] === key),
             "Выберите отчёт «Инциденты» в формате CSV. Журналы событий сюда не загружаются.");
      } else {
        need(line.length === header.length + offset && (!offset || line[0] === "ДА"));
        const rule = line[offset + 3], priority = line[offset + 7], count = line[offset + 8];
        need(Object.hasOwn(catalog, rule) && /^[1-4]$/.test(priority)
             && /^[1-9]\d{0,9}$/.test(count) && integer(Number(count), 1, 2147483647)
             && records.length < 5000, "Неизвестное правило или некорректные поля инцидента.");
        records.push({kind: "incident", origin: offset ? "training" : "csv",
                      rule, priority: Number(priority), occurrences: Number(count)});
      }
    }
    need(records.length, "В CSV нет строк инцидентов.");
    return records;
  }

  function ip(s) {
    need(typeof s === "string" && s.length <= 15, "Нужен адрес IPv4.");
    const parts = s.split(".");
    need(parts.length === 4 && parts.every(p => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256),
         "Проверьте IPv4 отправителя и адрес сервера.");
    return parts.reduce((n, p) => n * 256 + Number(p), 0);
  }
  function net(s) {
    need(typeof s === "string" && /^(?:[0-9.]+)\/(?:[1-9]|[12]\d|3[0-2])$/.test(s), "Проверьте сеть IPv4.");
    const [address, bits] = s.split("/");
    const start = ip(address), size = 2 ** (32 - Number(bits));
    need(start % size === 0, "В сети указан адрес узла.");
    return {start, end: start + size - 1, bits: Number(bits)};
  }
  const has = (n, x) => n.start <= x && x <= n.end;
  const subset = (ranges, n) => ranges.some(r => has(r, n.start) && has(r, n.end));

  function uniqueJSON(text) {
    // JSON.parse checks syntax. Check escaped aliases of duplicate keys as well.
    need(typeof text === "string" && text.length <= 1_048_576);
    text = text.replace(/^\uFEFF/, "");
    let value;
    try { value = JSON.parse(text); } catch { throw new Error("Не удалось прочитать JSON."); }
    const stack = [];
    const tokens = /"(?:[^"\\]|\\.)*"|[{}[\]:]/g;
    let last, match;
    while ((match = tokens.exec(text))) {
      const token = match[0];
      if (token === "{" || token === "[") {
        need(stack.length < 32);
        stack.push(new Set());
      } else if (token === "}" || token === "]") {
        stack.pop();
      } else if (token === ":") {
        const key = JSON.parse(last), keys = stack.at(-1);
        need(!keys.has(key) && key !== "__proto__", "Ключ JSON повторяется или запрещён.");
        keys.add(key);
      }
      last = token;
    }
    return value;
  }

  function site(text) {
    const c = uniqueJSON(text);
    need(object(c) && object(c.ports) && object(c.sites) && object(c.onboarding)
         && Array.isArray(c.sources) && c.sources.every(k => typeof k === "string")
         && Array.isArray(c.source_networks) && integer(c.source_networks.length, 1, 128)
         && Array.isArray(c.syslog_routes) && c.syslog_routes.length <= 2048 && bool(c.tls_clients));
    const p = c.ports, a = c.onboarding, names = Object.keys(c.sites);
    const tcp = [p.https, p.agent, p.enroll, p.syslog_tcp, p.syslog_tls];
    need(integer(names.length, 1, 1000)
         && [...tcp, p.syslog_udp].every(n => port(n) && n !== 22)
         && new Set(tcp).size === tcp.length
         && [a.port_514, a.syslog, a.agents].every(bool) && integer(a.limit, 1, 100000)
         && Array.isArray(a.profiles) && a.profiles.length <= 1024, "Проверьте порты и onboarding.");
    need(!a.port_514 || ![p.https, p.agent, p.enroll, p.syslog_tls].includes(514),
         "Порт TCP 514 пересекается с другим сервисом.");
    const ranges = c.source_networks.map(net), seen = new Set();
    const profiles = a.profiles.map((q, index) => {
      need(object(q) && zones.includes(q.zone) && typeof q.site === "string" && Object.hasOwn(c.sites, q.site)
           && typeof q.segment === "string" && q.segment.trim() && q.segment.length <= 96
           && (!Object.hasOwn(q, "synthetic") || bool(q.synthetic)), "Проверьте описание профиля.");
      const n = net(q.network);
      need(!seen.has(q.network) && subset(ranges, n), "Дубликат профиля или сеть вне source_networks.");
      seen.add(q.network);
      return {...n, index, zone: q.synthetic ? "training" : q.zone};
    }).sort((x, y) => y.bits - x.bits);
    const routes = c.syslog_routes.map(r => {
      need(object(r) && transports.includes(r.transport) && typeof r.source === "string" && c.sources.includes(r.source)
           && typeof r.asset === "string" && r.asset.length > 0
           && (!Object.hasOwn(r, "synthetic") || bool(r.synthetic)));
      const n = net(r.network);
      need(subset(ranges, n), "Маршрут вне разрешённых сетей.");
      const relay = Object.hasOwn(r, "relay");
      if (relay) {
        need(r.transport === "tls");
        ip(r.relay);
      }
      return {...n, transport: r.transport, adapter: r.source,
              mode: relay ? "relay" : r.synthetic ? "training" : "direct"};
    }).sort((x, y) => x.transport.localeCompare(y.transport) || x.start - y.start);
    for (let i = 1; i < routes.length; i++) {
      const prev = routes[i - 1], next = routes[i];
      need(prev.transport !== next.transport || prev.end < next.start, "Перекрываются явные маршруты.");
    }
    const sizing = {
      profile: c.profile, raw: c.raw_days, days: c.retention_days, eps: c.expected_eps,
      queue_mib: c.queue_mb, queue_records: c.queue_records,
    };
    const sized = ["minimal", "standard", "expanded"].includes(sizing.profile)
      && integer(sizing.raw, 1, 3650) && integer(sizing.days, sizing.raw, 3650)
      && integer(sizing.eps, 1, 100000) && integer(sizing.queue_mib, 10, 65536)
      && integer(sizing.queue_records, 100, 10000000);
    // Discard all other properties. The following representation stays in this tab.
    return {
      sizing: sized ? sizing : null, admin: ip(c.admin_ip), source: ip(c.source_ip), single: names.length === 1,
      ranges, profiles, routes, sources: new Set(c.sources),
      ports: {agent: p.agent, enroll: p.enroll, udp: p.syslog_udp, tcp: p.syslog_tcp, tls: p.syslog_tls},
      alias: a.port_514, syslog: a.syslog, agents: a.agents, limit: a.limit, mutual: c.tls_clients,
    };
  }

  function project(c, input, origin) {
    const {channel, expected, adapter, target, enroll, sender, destination} = input;
    const x = ip(sender), dest = ip(destination);
    const agent = ["windows", "linux"].includes(channel);
    need(zones.includes(expected) && (agent || transports.includes(channel))
         && ["syslog", "cisco"].includes(adapter) && ["site", "demo"].includes(origin));
    need(port(target) && (!agent || port(enroll)), "Укажите порт от 1 до 65535.");
    const excluded = [0, c.admin, c.source].includes(x) || x >>> 24 === 127 || x >>> 28 === 14;
    const peer = excluded ? "excluded" : c.ranges.some(n => has(n, x)) ? "allowed" : "outside";
    const permitted = peer === "allowed";
    const selected = permitted && c.profiles.find(p => has(p, x));
    const profile = selected ? selected.zone :
      permitted && !c.profiles.length && c.single ? "auto_it" : "missing";
    const assigned = agent || !permitted ? [] : c.routes.filter(r => has(r, x));
    const direct = assigned.find(r => r.transport === channel);
    const route = direct ? direct.mode : assigned.length ? "conflict" : "none";
    const source = agent ? channel : adapter;
    return {kind: "connection", origin, channel, peer, profile, expected, route, adapter: source,
      enabled: direct ? c.sources.has(direct.adapter) : c.sources.has(source),
      auto: agent ? c.agents : c.syslog, alias: ["udp", "tcp"].includes(channel) && c.alias,
      server_port: c.ports[agent ? "agent" : channel], target_port: target,
      enroll: agent ? c.ports.enroll : 1, enroll_target: agent ? enroll : 1,
      mutual: channel === "tls" && c.mutual, destination: c.source === dest,
      limit: c.limit, host_profile: Boolean(selected && selected.bits === 32),
      profile_index: selected ? selected.index : -1};
  }
  function capacity(c, values, origin) {
    need(c.sizing && ["demo","site"].includes(origin),
         "Проверьте профиль, скорость, лимиты очереди и сроки хранения в файле.");
    const {cpu, ram_mib, free_gib, observed} = values;
    need(integer(cpu, 1, 65536) && integer(ram_mib, 1, 2147483647)
         && integer(free_gib, 0, 2147483647) && integer(observed, 1, 100000),
         "Заполните целыми числами четыре поля ресурсов и потока.");
    return {kind: "capacity", origin, ...c.sizing, cpu, ram_mib, free_gib, observed};
  }
  return Object.freeze({csv, incidents, incidentRows, site, project, capacity, uniqueJSON});
})();
if (typeof module !== "undefined" && module.exports) module.exports = Reader;
