// Filebeat 7.10 script processor.
// Input MUST use ISO-8859-1 so every original byte remains recoverable.
// Valid UTF-8 is decoded unchanged. CP1251 fallback is restricted to
// classic WinEvtLog records with an explicit XP ID or SOC-issued XP manager name.
var targetAgents = [];
function register(params) { targetAgents = params.ids || []; }

function utf8(bytes, replaceInvalid) {
    var out = [], i = 0;
    while (i < bytes.length) {
        var a = bytes.charCodeAt(i), n = 0, point = 0;
        if (a < 128) { out.push(String.fromCharCode(a)); i++; continue; }
        if (a >= 194 && a <= 223) { n = 2; point = a & 31; }
        else if (a >= 224 && a <= 239) { n = 3; point = a & 15; }
        else if (a >= 240 && a <= 244) { n = 4; point = a & 7; }
        var valid = n !== 0 && i + n <= bytes.length;
        for (var k = 1; valid && k < n; k++) {
            var b = bytes.charCodeAt(i + k);
            if (b < 128 || b > 191) { valid = false; }
            else { point = (point << 6) | (b & 63); }
        }
        if (valid && ((n === 2 && point < 128) ||
            (n === 3 && point < 2048) || (n === 4 && point < 65536) ||
            (point >= 55296 && point <= 57343) || point > 1114111)) {
            valid = false;
        }
        if (!valid) {
            if (!replaceInvalid) { throw new Error("Invalid UTF-8 at byte " + i); }
            out.push("\ufffd"); i++; continue;
        }
        if (point < 65536) { out.push(String.fromCharCode(point)); }
        else {
            point -= 65536;
            out.push(String.fromCharCode(55296 + (point >> 10), 56320 + (point & 1023)));
        }
        i += n;
    }
    return out.join("");
}

var cp1251High = [
    0x0402,0x0403,0x201a,0x0453,0x201e,0x2026,0x2020,0x2021,
    0x20ac,0x2030,0x0409,0x2039,0x040a,0x040c,0x040b,0x040f,
    0x0452,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,
    0xfffd,0x2122,0x0459,0x203a,0x045a,0x045c,0x045b,0x045f,
    0x00a0,0x040e,0x045e,0x0408,0x00a4,0x0490,0x00a6,0x00a7,
    0x0401,0x00a9,0x0404,0x00ab,0x00ac,0x00ad,0x00ae,0x0407,
    0x00b0,0x00b1,0x0406,0x0456,0x0491,0x00b5,0x00b6,0x00b7,
    0x0451,0x2116,0x0454,0x00bb,0x0458,0x0405,0x0455,0x0457
];

function cp1251(bytes) {
    var out = [];
    for (var i = 0; i < bytes.length; i++) {
        var b = bytes.charCodeAt(i);
        if (b < 128) { out.push(String.fromCharCode(b)); }
        else if (b >= 192 && b <= 255) { out.push(String.fromCharCode(0x0410 + b - 192)); }
        else if (b <= 191) { out.push(String.fromCharCode(cp1251High[b - 128])); }
        else { throw new Error("Input was not byte-preserving Latin-1"); }
    }
    return out.join("");
}

function normalizeMessage(raw) {
    try { return utf8(raw, false); }
    catch (notUtf8) {
        var record;
        try { record = JSON.parse(raw); }
        catch (notJson) { return utf8(raw, true); }
        // This marker selects a decoder only. The SOC inventory still binds the manager-issued ID.
        var issuedXP = record.agent && /^socxp-[0-9a-f]{12}-[A-Za-z0-9][A-Za-z0-9_.-]{1,44}$/.test(record.agent.name);
        if (!record.agent || (!issuedXP && targetAgents.indexOf(record.agent.id) < 0) || record.location !== "WinEvtLog") {
            // Retain the ordinary UTF-8 replacement behavior for other sources.
            return utf8(raw, true);
        }
        // Decode each JSON string token separately: rule descriptions and
        // other manager-generated values may already contain proper UTF-8.
        // Keeping JSON escape sequences intact also preserves \uXXXX values.
        var normalized = raw.replace(/"(?:\\.|[^"\\])*"/g, function (token) {
            try { return utf8(token, false); }
            catch (legacyToken) { return cp1251(token); }
        });
        JSON.parse(normalized); // Reject malformed output before publishing.
        return normalized;
    }
}

function process(event) {
    var message = event.Get("message");
    if (typeof message === "string") {
        event.Put("message", normalizeMessage(message));
    }
}

function test() {
    var original = targetAgents;
    targetAgents = ["001"];
    function check(condition, label) {
        if (!condition) { throw new Error("Encoding self-test: " + label); }
    }
    var head = '{"agent":{"id":"001"},"location":"WinEvtLog","full_log":"';
    var legacy = head + '\xcf\xf0\xe8\xe2\xe5\xf2' + '"}';
    check(JSON.parse(normalizeMessage(legacy)).full_log === '\u041f\u0440\u0438\u0432\u0435\u0442', "CP1251 Russian");
    var unicode = head + '\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82' + '"}';
    check(JSON.parse(normalizeMessage(unicode)).full_log === '\u041f\u0440\u0438\u0432\u0435\u0442', "UTF8 Russian");
    var mixed = legacy.slice(0, -1) + ',"rule":{"description":"\xd0\xa2\xd0\xb5\xd1\x81\xd1\x82"},"escaped":"\\u0416"}';
    var parsed = JSON.parse(normalizeMessage(mixed));
    check(parsed.rule.description === '\u0422\u0435\u0441\u0442' && parsed.escaped === '\u0416', "mixed values and escapes");
    check(normalizeMessage('{"agent":{"id":"000"},"full_log":"ASCII"}') === '{"agent":{"id":"000"},"full_log":"ASCII"}', "ASCII unchanged");
    check(utf8('\xf0\x9f\x98\x80', false) === '\ud83d\ude00', "UTF8 supplementary character");
    check(utf8('\xc0\xaf', true) === '\ufffd\ufffd', "reject overlong UTF8");
    var other = legacy.replace('"001"', '"002"');
    check(JSON.parse(normalizeMessage(other)).full_log.indexOf('\ufffd') >= 0, "fallback restricted to XP");
    var issued = other.replace('"002"', '"002","name":"socxp-34d2150a7d19-ARM-5"');
    check(JSON.parse(normalizeMessage(issued)).full_log === '\u041f\u0440\u0438\u0432\u0435\u0442', "server XP package");
    check(JSON.parse(normalizeMessage(issued.replace("WinEvtLog", "other"))).full_log.indexOf('\ufffd') >= 0, "WinEvtLog only");
    check(JSON.parse(normalizeMessage(issued.replace("socxp-", "soc-"))).full_log.indexOf('\ufffd') >= 0, "unrelated identity");
    targetAgents = original;
}
