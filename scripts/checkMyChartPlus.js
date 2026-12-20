"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkMyChartPlus.js — MC (Dec 19 2026): My Chart's Chiron card (from NASA
   JPL Horizons data), the living sigil (the trace, taps, layers, Key, the
   explainer and the reading), the Cosmic Calendar (retrogrades, moons and
   portals, every row a personal reading) and the Ask Termaximus buttons.

   NAMED (Dec 19 2026, MC). BEFORE: none (a new check).

     J. the data: lib/data/chiron.json names its source, frame, step and range;
        the table at 25 off-grid instants and at the seekers' births is within
        0.01 degree of the Horizons answers (scripts/checkMyChartPlus.jpl.json);
        outside 1900-2100 it is null and the chart's Chiron "unavailable";
        nothing in lib/chiron.js or lib/skyCalendar.js reaches the network
     R. the routes (lifted from server.js): GET /api/oracle/natal carries
        chiron (sign, degree, whole-sign house, retrograde, aspects with
        lib/synastry's orbs, now, the return), house null with no birth time;
        GET /api/oracle/sky reads ?tz= (UTC when it is not a zone) and is a
        member route (lib/routeAccess.js)
     K. the calendar against astronomy-engine itself for a fixed hour: every
        new and full Moon, the equinoxes and solstices, the solar and lunar
        eclipses, every station (the retrograde rule flips there and nowhere
        else); number portals and universal numbers by the local date
     P. the page in headless Chromium (Playwright), the API answered here from
        the lifted routes, never the network: card order (Divine Triangle,
        Chiron, Your Sigil, Cosmic Calendar); the Chiron card shows the
        route's values, its tabs, aspects (each opens its meaning), Chiron now
        and the return, "unavailable" and no-time cases; the trace plays all 6
        strokes with captions from the seeker's own placements; taps on every
        planet, both axes and the figure add "In your sigil"; layers; Key
        holds the old list unchanged; both explainers open and close; the
        reading is the seeker's own (two seekers, two texts); every calendar
        row opens a reading with the right personal year, personal day and
        universal number; the Ask buttons open the Oracle with the question in
        its field, unsent (no POST /api/oracle); with the inserted cards and
        controls taken out, every element of the page keeps its box against
        frontend dbfaedb (390 and 1440); no page errors

     N. NAMED (Dec 19 2026, MCB): one personal day formula: the server's
        calculatePersonalDay (the daily invocation) and My Chart's
        mcpPersonalDay, both lifted, give the same personal day for 10 fixed
        dates and 3 seekers, and both equal the standard formula. BEFORE none

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   No model call, no sign-in, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const vm = require("vm");
const { execFileSync } = require("child_process");
const H = require("./_p21Harness");
const s = require("./_shared");

const MC = "mychart.html", OR = "oracle.html", CH = "@lib/chiron.js", SK = "@lib/skyCalendar.js", SV = "@server.js", RA = "@lib/routeAccess.js";
const BEFORE_REV = "dbfaedb";
const MUTATIONS = {
  // J: the data
  "chiron-table-nearest": [[CH, "  return { longitude: wrap(base + lon), latitude: lat };", "  return { longitude: wrap(base), latitude: TABLE.lat[i] / SCALE };"]],
  "chiron-outside-guessed": [[CH, "  if (!pos) return { available: false, reason: \"outside_table\", range: RANGE_TEXT };",
    "  if (!pos) return { available: true, source: \"NASA JPL Horizons\", longitude: 0, latitude: 0, sign: \"Aries\", degree: 0, retrograde: false, house: null, aspects: [], now: { available: false }, return: { available: false } };"]],
  "chiron-fetches": [[CH, "  const ms = msOf(when);\n  if (!inRange(ms)) return null;\n  const x", "  const ms = msOf(when);\n  if (typeof fetch === \"function\") { try { fetch(\"https://ssd.jpl.nasa.gov/api/horizons.api\"); } catch (e) { /* none */ } }\n  if (!inRange(ms)) return null;\n  const x"]],
  "chiron-orbs-wide": [[CH, "if (orb <= asp.orb) return", "if (orb <= asp.orb + 3) return"]],
  "chiron-house-dropped": [[CH, "  const house = timeKnown ? houseForLongitude(natal.houses, pos.longitude) : null;", "  const house = null;"]],
  "chiron-return-dropped": [[CH, "    if (passes.length) {", "    if (false) {"]],
  "chiron-now-stale": [[CH, "  const nowPos = chironPosition(nowMs);", "  const nowPos = chironPosition(nowMs - 365 * DAY);"]],
  // R: the routes
  "natal-no-chiron": [[SV, "      try { chart.chiron = require(\"./lib/chiron\").chironForChart(chart, new Date()); }", "      try { chart.chiron = undefined; }"]],
  "sky-tz-ignored": [[SV, "DateTime.now().setZone(req.query.tz).isValid) ? req.query.tz : \"UTC\";", "DateTime.now().setZone(req.query.tz).isValid) ? \"UTC\" : \"UTC\";"]],
  "sky-not-member": [[RA, "\"get /api/oracle/sky\" /* NAMED (Dec 19 2026, MC): My Chart's Cosmic Calendar. BEFORE absent */, ", ""]],
  // K: the calendar
  "moons-off": [[SK, "const ev = Astronomy.SearchMoonPhase(pk[0], t, 40);", "const ev = Astronomy.SearchMoonPhase(pk[0] + 10, t, 40);"]],
  "seasons-dropped": [[SK, "if (ms >= fromMs && ms < toMs) out.push({ kind: e[0]", "if (ms >= fromMs && ms < toMs && e[0] !== \"dec_solstice\") out.push({ kind: e[0]"]],
  "lunar-eclipses-dropped": [[SK, "  while (le && le.peak.date.getTime() < toMs) {", "  while (le && le.peak.date.getTime() < fromMs) {"]],
  "stations-off": [[SK, "const STEP_6H = 6 * 60 * 60 * 1000;", "const STEP_6H = 6 * 24 * 60 * 60 * 1000;"]],
  "portals-repeat-missed": [[SK, "  if (same) return { kind: \"repeat\",", "  if (false) return { kind: \"repeat\","]],
  "universal-masters-lost": [[SK, "  while (n > 9 && n !== 11 && n !== 22 && n !== 33) n = String(n)", "  while (n > 9) n = String(n)"]],
  // P: the page
  "chiron-card-moved": [[MC, "<div class=\"mychart-sigil-panel\" id=\"mcChironPanel\">", "<div class=\"mychart-sigil-panel\" id=\"mcChironPanel\" style=\"order: 9\">"]],
  "chiron-tab-stuck": [[MC, "mcpChironTab = t.getAttribute(\"data-mcp-tab\"); mcpRenderChiron();", "mcpRenderChiron();"]],
  "chiron-aspect-dead": [[MC, "if (t) mcpChironAspectOpen(t, parseInt(t.getAttribute(\"data-mcp-aspect\"), 10));", "if (false) mcpChironAspectOpen(t, 0);"]],
  "trace-skips-stroke": [[MC, "mcpTrace.timer = setTimeout(function () { mcpSetLineDraw(segs[i].line, 1); draw(i + 1); }, stepMs);", "mcpTrace.timer = setTimeout(function () { mcpSetLineDraw(segs[i].line, 1); draw(i + 2); }, stepMs);"]],
  "trace-caption-generic": [[MC, "\".</b> \" + mcpWhere(a) + \", to \" + mcpWhere(b) + \". \";", "\".</b> \";"]],
  "tap-no-sigil-lead": [[MC, "body.innerHTML = buildMcInfoHtml(type, data) + mcPlusTapLead(type, data) + buildMcAskBlockHtml(type, data);", "body.innerHTML = buildMcInfoHtml(type, data) + buildMcAskBlockHtml(type, data);"]],
  "outer-planet-tap-dead": [[MC, "        var p = mcpPlanet(data.name); if (!p) return \"\";", "        var p = SIGIL_CHALDEAN_ORDER.indexOf(data.name) < 0 ? null : mcpPlanet(data.name); if (!p) return \"\";"]],
  "axis-tap-dead": [[MC, "var ang = data.name === \"ASC\" ? lastNatalData.ascendant : lastNatalData.midheaven; if (!ang) return \"\";", "var ang = null; if (!ang) return \"\";"]],
  "figure-tap-dead": [[MC, "        if (lp == null || !MCP_FIGURE[lp]) return \"\";\n        html = \"<b>Your inner figure", "        if (true) return \"\";\n        html = \"<b>Your inner figure"]],
  "layer-trace-dead": [[MC, "      set('[data-mc-type=\"sigiltrace\"]', mcpLayers.trace);", "      set('[data-mc-type=\"sigiltrace\"]', true);"]],
  "layer-axes-dead": [[MC, "      set('[data-mc-kind=\"angle\"]', mcpLayers.axes);", "      set('[data-mc-kind=\"angle\"]', true);"]],
  "layer-figure-dead": [[MC, "      set('[data-mc-type=\"sigilfigure\"]', mcpLayers.figure);", "      set('[data-mc-type=\"sigilfigure\"]', true);"]],
  "key-shows-nothing": [[MC, "        if (open) kx.removeAttribute(\"hidden\"); else kx.setAttribute(\"hidden\", \"\");\n        kb.setAttribute", "        kb.setAttribute"]],
  "key-list-not-behind-key": [[MC, "      <div id=\"mcSigilKeyBox\" hidden>", "      <div id=\"mcSigilKeyBox\">"]],
  "explainer-never-closes": [[MC, "        if (open) box.removeAttribute(\"hidden\"); else box.setAttribute(\"hidden\", \"\");", "        box.removeAttribute(\"hidden\");"]],
  "reading-generic": [[MC, "      return out.map(function (t) { return '<div class=\"mc-info-body-text\">' + t + \"</div>\"; }).join(\"\");\n    }\n    function mcpSigilWhatHtml",
    "      return '<div class=\"mc-info-body-text\">' + MCP_SIGIL_WHAT.what + \"</div>\";\n    }\n    function mcpSigilWhatHtml"]],
  "sky-tab-stuck": [[MC, "mcpSkyTab = t.getAttribute(\"data-mcp-sky\"); mcpRenderSky();", "mcpRenderSky();"]],
  "row-no-reading": [[MC, "if (t && mcpRows[+t.getAttribute(\"data-mcp-row\")]) mcpRows", "if (false && t) mcpRows"]],
  "personal-year-wrong": [[MC, "return b ? mcpReduce(mcpReduce(b.m) + mcpReduce(b.d) + mcpReduce(y)) : null; }", "return b ? mcpReduce(mcpReduce(b.m) + mcpReduce(b.d) + mcpReduce(y + 1)) : null; }"]],
  "personal-day-wrong": [[MC, "mcpReduce(mcpReduce(py + mcpReduce(m)) + mcpReduce(d), true); }", "mcpReduce(mcpReduce(py + mcpReduce(m)) + mcpReduce(d + 1), true); }"]],
  "row-ask-sends": [[MC, "      if (type === \"mcplus\") { mcPlusOpenOracle(data.ask); return; }\n", ""]],
  "chiron-ask-empty": [[MC, "mcPlusOpenOracle(mcpChironQuestion());", "mcPlusOpenOracle(\"\");"]],
  "oracle-not-prefilled": [[OR, "        chatInput.value = String(ask).slice(0, 900);", "        chatInput.value = \"\";"]],
  // NAMED (Dec 19 2026, MCB): N, the server's old personal day formula restored. BEFORE none
  "personal-day-old-formula": [[SV, "  var personalYear = single(single(birthMonth) + single(birthDay) + single(todayYear));\n  var total = single(personalYear + single(todayMonth)) + single(todayDay);\n  while (total > 9 && total !== 11 && total !== 22) total = sumDigits(total);\n  return total;",
    "  return reduceNumber(todayMonth + todayDay + birthMonth + birthDay);"]],
  "page-moves": [[MC, "    <div class=\"my-chart-stage\" id=\"myChartStage\">", "    <div class=\"my-chart-stage\" id=\"myChartStage\" style=\"margin-bottom: 6px\">"]]
};
const T = H.setup(__filename, MUTATIONS, [MC, OR, CH, SK, SV, RA]);
const { FILES, check, finish, J } = T;
const FE = H.FRONTEND, REPO = H.REPO;
const rq = require("module").createRequire(path.join(REPO, "server.js"));
const Astronomy = rq("astronomy-engine"), { DateTime } = rq("luxon");
const JPL = JSON.parse(fs.readFileSync(path.join(__dirname, "checkMyChartPlus.jpl.json"), "utf8"));

let BEFORE = null;
try { BEFORE = execFileSync("git", ["-C", FE, "show", BEFORE_REV + ":" + MC], { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r\n/g, "\n"); } catch (e) { BEFORE = null; }

/* ══ the libraries, from this check's copies (so the mutations reach them); every require recorded ══ */
const REQUIRED = [], FETCHED = [];
function loadLib(key) {
  const mod = { exports: {} };
  const req = n => {
    REQUIRED.push(key + " -> " + n);
    if (n === "./data/chiron.json") return rq("./lib/data/chiron.json");
    if (n === "./synastry" || n === "./oracleChart") return rq("./lib/" + n.slice(2));
    return rq(n);
  };
  new vm.Script("(function (module, exports, require) {" + FILES[key] + "\n})", { filename: key }).runInThisContext()(mod, mod.exports, req);
  return mod.exports;
}
const realFetch = global.fetch;
global.fetch = function (u) { FETCHED.push(String(u)); return Promise.reject(new Error("no network in this check")); };
const CHIRON = loadLib(CH), SKYLIB = loadLib(SK);
const TABLE = rq("./lib/data/chiron.json");
const { ASPECTS } = rq("./lib/synastry");

/* ══ the world: a fixed instant, four seekers ══ */
const NOW = Date.parse("2026-12-19T15:00:00Z"), ZONE = "Europe/London";
const FixedDate = (() => { const D = Date; class F extends D { constructor(...a) { if (a.length) super(...a); else super(NOW); } static now() { return NOW; } } return F; })();
const SEEKERS = {
  a: { birth_name: "Ada Wynn Lunt", birth_date: "1940-11-12", birth_time: "14:30", birth_place: "Paris, France" },
  b: { birth_name: "Rio Vance Delmar", birth_date: "1984-04-22", birth_time: "09:40", birth_place: "Lisbon, Portugal" },
  bnt: { birth_name: "Rio Vance Delmar", birth_date: "1984-04-22", birth_time: null, birth_place: "Lisbon, Portugal" },
  old: { birth_name: "Ada Wynn Lunt", birth_date: "1899-06-01", birth_time: "10:00", birth_place: "Paris, France" }
};
const SRC = FILES[SV] || "";
let CURRENT = null;
const supabase = { from() { const q = { select() { return q; }, eq() { return q; }, single: async () => ({ data: CURRENT, error: null }) }; return q; } };
function srvRequire(n) { if (n === "./lib/chiron") return CHIRON; if (n === "./lib/skyCalendar") return SKYLIB; return rq(n); }
let natalRoute = null, skyRoute = null;
try { natalRoute = H.route(SRC, "get", "/api/oracle/natal", { supabase, Date: FixedDate, DateTime }, srvRequire); } catch (e) { natalRoute = null; console.log("    (natal route: " + e.message + ")"); }
try { skyRoute = H.route(SRC, "get", "/api/oracle/sky", { Date: FixedDate, DateTime }, srvRequire); } catch (e) { skyRoute = null; console.log("    (sky route: " + e.message + ")"); }
// numerology: the server's own functions (their closure, with the letter table's set-up)
let NUM = null;
try {
  const root = "this.__f = { computeAllNumerology, computeQuantumSynthesis, calculateLifePath, calculateNameNumber, extractBirthday };";
  let code = s.closureFor(SRC, root);
  const i = SRC.indexOf("(function () {\n  var alphabet = \"abcdefghijklmnopqrstuvwxyz\";");
  if (i >= 0) code = code + "\n\n" + SRC.slice(i, SRC.indexOf("}());", i) + 5);
  const c = { require: rq, console: { log() {}, warn() {}, error() {} }, Date, process: { env: {} } };
  vm.createContext(c); vm.runInContext(code, c); NUM = c.__f;
} catch (e) { console.log("    (numerology lift: " + e.message + ")"); }
function numerologyOf(k) {
  const sk = SEEKERS[k], f = NUM;
  const systems = f.computeAllNumerology(sk.birth_name, sk.birth_date, null, null, null);
  return JSON.parse(JSON.stringify({ birth_date: sk.birth_date, birth_name: sk.birth_name, birth_name_arabic: null, birth_name_greek: null, birth_name_hebrew: null,
    life_path: f.calculateLifePath(sk.birth_date), expression: f.calculateNameNumber(sk.birth_name, false), soul_urge: f.calculateNameNumber(sk.birth_name, true),
    birthday: f.extractBirthday(sk.birth_date), systems: systems, quantum: f.computeQuantumSynthesis(systems) }));
}
const W = { natal: {}, num: {}, sky: null, modelCalls: 0, outside: { after: new Set(), before: new Set() } };

/* ══ small independent arithmetic ══ */
const SIGNS = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
const wrap = d => ((d % 360) + 360) % 360;
const signOf = lon => SIGNS[Math.floor(wrap(lon) / 30)];
const sep = (a, b) => { const d = Math.abs(wrap(a) - wrap(b)); return d > 180 ? 360 - d : d; };
const angDiff = (a, b) => sep(a, b);
const wholeHouse = (lon, asc) => ((Math.floor(wrap(lon) / 30) - Math.floor(wrap(asc) / 30) + 12) % 12) + 1;
const ord = n => n + (n % 100 >= 11 && n % 100 <= 13 ? "th" : ["th", "st", "nd", "rd"][n % 10] || "th");
function reduce(n, masters) { n = Math.abs(n); while (n > 9 && !(masters && (n === 11 || n === 22 || n === 33))) n = String(n).split("").reduce((a, c) => a + Number(c), 0); return n; }
function personalYear(birth, y) { const [, bm, bd] = birth.split("-").map(Number); return reduce(reduce(bm) + reduce(bd) + reduce(y)); }
function personalDay(birth, y, m, d) { return reduce(reduce(personalYear(birth, y) + reduce(m)) + reduce(d), true); }
function universal(y, m, d) { return reduce(Number(String(y).split("").concat(String(m).split(""), String(d).split("")).reduce((a, c) => a + Number(c), 0)), true); }
function geoLon(name, ms) { return Astronomy.Ecliptic(Astronomy.GeoVector(Astronomy.Body[name], new Date(ms), true)).elon; }
function retroRule(name, ms) { let d = geoLon(name, ms + 6 * 3600000) - geoLon(name, ms); d = ((d + 180) % 360 + 360) % 360 - 180; return d < 0; }

/* ══ J. the data ══ */
function partJ() {
  console.log("\n══ J. the Chiron table (NASA JPL Horizons) ══");
  const sz = fs.statSync(path.join(REPO, "lib/data/chiron.json")).size;
  check("J1. lib/data/chiron.json names its source (JPL Horizons), quantity, UT, a 10-day step and 1900-2100 (" + TABLE.rows + " rows, " + sz + " bytes)",
    /Horizons/.test(TABLE.source || "") && !!TABLE.quantity && /^UT\b/.test(TABLE.time || "") && TABLE.stepDays === 10 && J(TABLE.valid) === J(["1900-01-01", "2100-12-31"]) && TABLE.lon.length === TABLE.rows && TABLE.lat.length === TABLE.rows,
    J({ source: TABLE.source, step: TABLE.stepDays, valid: TABLE.valid }));
  let worst = 0, worstLat = 0, bad = [];
  (JPL.accuracy || []).forEach(p => {
    const q = CHIRON.chironPosition(Date.parse(p.utc));
    const e = q ? angDiff(q.longitude, p.lon) : 99, el = q ? Math.abs(q.latitude - p.lat) : 99;
    worst = Math.max(worst, e); worstLat = Math.max(worstLat, el);
    if (e > 0.01 || el > 0.01) bad.push(p.utc + " " + e.toFixed(4));
  });
  check("J2. at " + (JPL.accuracy || []).length + " off-grid instants the table is within 0.01 degree of Horizons (worst longitude " + worst.toFixed(6) + ", latitude " + worstLat.toFixed(6) + ")",
    (JPL.accuracy || []).length === 25 && bad.length === 0, J(bad));
  const sb = [];
  (JPL.seekers || []).forEach(p => { const q = CHIRON.chironPosition(Date.parse(p.utc)); if (!q || angDiff(q.longitude, p.lon) > 0.01) sb.push(p.utc + " " + (q ? q.longitude : null) + " vs " + p.lon); });
  check("J3. at the seekers' births (" + (JPL.seekers || []).length + ") the table is within 0.01 degree of Horizons", (JPL.seekers || []).length >= 3 && sb.length === 0, J(sb));
  const out = [CHIRON.chironPosition(Date.parse("1899-12-31T23:59:00Z")), CHIRON.chironPosition(Date.parse("2101-01-01T00:00:00Z")), CHIRON.chironPosition(Date.parse("1850-01-01T00:00:00Z"))];
  check("J4. outside 1900-2100 the table gives nothing (never a guess)", out.every(x => x === null) && !!CHIRON.chironPosition(Date.parse("1900-01-01T00:00:00Z")) && !!CHIRON.chironPosition(Date.parse("2100-12-31T23:00:00Z")), J(out));
  const libs = (FILES[CH] || "") + (FILES[SK] || "");
  check("J5. no network: lib/chiron.js and lib/skyCalendar.js require nothing that reaches out and fetch nothing at run time",
    !REQUIRED.some(r => /-> (https?|net|tls|dns|node-fetch|undici|axios)$/.test(r)) && !/\bfetch\s*\(|XMLHttpRequest|https?:\/\//.test(libs.replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "")) && FETCHED.length === 0,
    J({ required: REQUIRED, fetched: FETCHED }));
}

/* ══ R. the routes ══ */
async function partR() {
  console.log("\n══ R. GET /api/oracle/natal and GET /api/oracle/sky (lifted from server.js) ══");
  check("R0. both routes lift from server.js, and the server's numerology functions", !!natalRoute && !!skyRoute && !!NUM, J({ natal: !!natalRoute, sky: !!skyRoute, num: !!NUM }));
  if (!natalRoute || !skyRoute || !NUM) return;
  for (const k of Object.keys(SEEKERS)) {
    CURRENT = Object.assign({ user_id: "u" }, SEEKERS[k]);
    const r = await natalRoute({});
    W.natal[k] = r.body; W.num[k] = numerologyOf(k);
  }
  const b = W.natal.b, ch = b && b.chiron, jb = (JPL.seekers || []).filter(p => p.utc === b.utc)[0];
  check("R1. the natal body carries chiron from NASA JPL Horizons: within 0.01 degree of Horizons at the birth, its sign and degree",
    !!ch && ch.available === true && ch.source === "NASA JPL Horizons" && !!jb && angDiff(ch.longitude, jb.lon) <= 0.01 && ch.sign === signOf(jb.lon) &&
    Math.abs(ch.degree - (wrap(jb.lon) % 30)) <= 0.011, J({ ch: ch && { lon: ch.longitude, sign: ch.sign, degree: ch.degree }, jpl: jb }));
  check("R2. its house is the whole-sign house from the Ascendant (" + (ch && ch.house) + ")", !!ch && ch.house === wholeHouse(ch.longitude, b.ascendant.longitude), J([ch && ch.house, b.ascendant && b.ascendant.longitude]));
  const retro = ((((CHIRON.chironPosition(Date.parse(b.utc) + 6 * 3600000).longitude - ch.longitude) + 540) % 360) - 180) < 0;
  check("R3. its retrograde flag is the 6-hour rule (" + ch.retrograde + ")", ch.retrograde === retro);
  const pts = b.planets.map(p => [p.name, p.longitude]).concat([["ASC", b.ascendant.longitude], ["MC", b.midheaven.longitude]]);
  const want = [];
  pts.forEach(([n, l]) => { const d = sep(ch.longitude, l); for (const a of ASPECTS) { if (Math.abs(d - a.angle) <= a.orb) { want.push(n + " " + a.name + " " + (Math.round(Math.abs(d - a.angle) * 100) / 100)); break; } } });
  const got = (ch.aspects || []).map(a => a.body + " " + a.aspect + " " + a.orb);
  check("R4. its aspects are every planet and angle within lib/synastry's orbs (" + got.length + ": " + got.join(", ") + ")", J(got.slice().sort()) === J(want.slice().sort()), J({ got, want }));
  // the orbs' edges: a point 0.5 inside each orb is that aspect, a point 0.5 outside is none
  const edge = { available: true, utc: b.utc, timeKnown: false, houses: null, planets: [] };
  ASPECTS.forEach((a, i) => { edge.planets.push({ name: "in" + i, longitude: wrap(ch.longitude + a.angle + a.orb - 0.5) }); edge.planets.push({ name: "out" + i, longitude: wrap(ch.longitude + a.angle + a.orb + 0.5) }); });
  const ea = CHIRON.chironForChart(edge, NOW).aspects.map(a => a.body + " " + a.aspect).sort();
  const ew = ASPECTS.map((a, i) => "in" + i + " " + a.name).sort();
  check("R4b. at each orb's edge (" + ASPECTS.map(a => a.name + " " + a.orb).join(", ") + "): 0.5 inside is the aspect, 0.5 outside is none", J(ea) === J(ew), J({ ea, ew }));
  const nowLon = CHIRON.chironPosition(NOW).longitude;
  check("R5. Chiron now is the table's position at the request (" + ch.now.sign + " " + ch.now.degree + ") and the member's house it crosses",
    ch.now.available && Math.abs(ch.now.longitude - nowLon) < 1e-9 && ch.now.house === wholeHouse(nowLon, b.ascendant.longitude), J(ch.now));
  const rt = ch.return || {}, rl = rt.available ? CHIRON.chironPosition(Date.parse(rt.date)).longitude : null;
  check("R6. the Chiron return: Chiron back on its birth longitude (within 0.01) between 45 and 55 (" + (rt.date || "none") + ", age " + rt.age + ", " + (rt.passes || []).length + " passes)",
    rt.available === true && angDiff(rl, ch.longitude) <= 0.01 && rt.age >= 45 && rt.age <= 55 && (rt.passes || []).every(d => angDiff(CHIRON.chironPosition(Date.parse(d)).longitude, ch.longitude) <= 0.01), J(rt));
  const nt = W.natal.bnt && W.natal.bnt.chiron;
  check("R7. with no birth time: no house for Chiron or Chiron now, no aspect to an angle, the Moon's aspect marked uncertain",
    !!nt && nt.available && nt.house === null && nt.now.house === null && !(nt.aspects || []).some(a => a.body === "ASC" || a.body === "MC") && (nt.aspects || []).filter(a => a.body === "Moon").every(a => a.uncertain === true), J(nt));
  const old = W.natal.old && W.natal.old.chiron;
  check("R8. born 1899-06-01: Chiron \"unavailable\" (outside_table, 1900-2100), the rest of the chart as before", !!old && old.available === false && old.reason === "outside_table" && old.range === "1900-2100" && W.natal.old.available === true, J(old));
  const r1 = await skyRoute({ query: { tz: ZONE } }), r2 = await skyRoute({ query: { tz: "Not/AZone" } }), r3 = await skyRoute({ query: {} });
  W.sky = r1.body;
  check("R9. GET /api/oracle/sky reads ?tz= (Europe/London), and answers in UTC when it is not a zone or missing",
    !!r1.body && r1.body.available === true && r1.body.zone === ZONE && r2.body.zone === "UTC" && r3.body.zone === "UTC", J([r1.body && r1.body.zone, r2.body && r2.body.zone, r3.body && r3.body.zone]));
  const stmt = H.routeStatement(SRC, "get", "/api/oracle/sky") || "";
  const ra = FILES[RA] || "", mem = ra.slice(ra.indexOf("const MEMBER = Object.freeze(["), ra.indexOf("]);", ra.indexOf("const MEMBER = Object.freeze([")));
  check("R10. it is signed-in only (requireAuth) and a member route in lib/routeAccess.js", /^app\.get\("\/api\/oracle\/sky", requireAuth,/.test(stmt) && mem.indexOf("\"get /api/oracle/sky\"") >= 0);
}

/* ══ K. the calendar against astronomy-engine ══ */
function partK() {
  console.log("\n══ K. the Cosmic Calendar against astronomy-engine (from " + (W.sky && W.sky.from) + ", " + ZONE + ") ══");
  const sky = W.sky;
  if (!sky) { check("K0. the sky was read", false); return; }
  const from = Date.parse(sky.from), to = Date.parse(sky.to);
  check("K0. the window is the hour of the request and the 366 days after it", from === Math.floor(NOW / 3600000) * 3600000 && to - from === 366 * 86400000, J([sky.from, sky.to]));
  // moons
  const want = [];
  [[0, "new"], [180, "full"]].forEach(([ang, kind]) => { let t = new Date(from); for (;;) { const ev = Astronomy.SearchMoonPhase(ang, t, 40); if (!ev || ev.date.getTime() >= to) break; want.push([kind, ev.date.getTime()]); t = new Date(ev.date.getTime() + 86400000); } });
  want.sort((a, b) => a[1] - b[1]);
  const got = (sky.moons || []).map(m => [m.kind, Date.parse(m.at)]);
  check("K1. every new and full Moon (" + got.length + ") at astronomy-engine's instant (within a minute), with its sign and percent lit",
    got.length === want.length && got.every((g, i) => g[0] === want[i][0] && Math.abs(g[1] - want[i][1]) <= 60000) &&
    (sky.moons || []).every(m => m.sign === signOf(geoLon("Moon", Date.parse(m.at))) && Math.abs(m.percentLit - (m.kind === "full" ? 100 : 0)) <= 1.5), J({ got: got.length, want: want.length }));
  const ws = [];
  for (let y = new Date(from).getUTCFullYear(); y <= new Date(to).getUTCFullYear(); y++) { const se = Astronomy.Seasons(y); [se.mar_equinox, se.jun_solstice, se.sep_equinox, se.dec_solstice].forEach(x => { const ms = x.date.getTime(); if (ms >= from && ms < to) ws.push(ms); }); }
  const gs = (sky.seasons || []).map(x => Date.parse(x.at));
  check("K2. the equinoxes and solstices (" + gs.length + ") at astronomy-engine's instants", gs.length === ws.length && gs.every((g, i) => Math.abs(g - ws[i]) <= 60000), J({ gs, ws }));
  const we = [];
  let le = Astronomy.SearchLunarEclipse(new Date(from)); while (le.peak.date.getTime() < to) { we.push(["lunar", le.peak.date.getTime()]); le = Astronomy.NextLunarEclipse(le.peak); }
  let se = Astronomy.SearchGlobalSolarEclipse(new Date(from)); while (se.peak.date.getTime() < to) { we.push(["solar", se.peak.date.getTime()]); se = Astronomy.NextGlobalSolarEclipse(se.peak); }
  we.sort((a, b) => a[1] - b[1]);
  const ge = (sky.eclipses || []).map(e => [e.type, Date.parse(e.at)]);
  check("K3. the solar and lunar eclipses (" + ge.length + ") at astronomy-engine's peaks", ge.length === we.length && ge.every((g, i) => g[0] === we[i][0] && Math.abs(g[1] - we[i][1]) <= 60000), J({ ge, we }));
  // stations: the rule flips at each, and the daily count of flips matches
  const st = sky.stations || [], badSt = [];
  st.forEach(x => { const t = Date.parse(x.at); if (retroRule(x.body, t - 1800000) === retroRule(x.body, t + 1800000) || retroRule(x.body, t + 1800000) !== (x.kind === "retrograde")) badSt.push(x.body + " " + x.at); });
  let flips = 0;
  ["Mercury", "Venus", "Mars", "Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"].forEach(n => { let prev = retroRule(n, from); for (let t = from + 86400000; t <= to; t += 86400000) { const r = retroRule(n, t); if (r !== prev) flips++; prev = r; } });
  check("K4. every station (" + st.length + ") is where the retrograde rule flips (30 minutes either side) and there are as many as a daily scan finds (" + flips + ")", st.length === flips && badSt.length === 0, J(badSt));
  const rp = sky.retrogrades || [];
  check("K5. each retrograde period runs from a retrograde station to a direct one (" + rp.length + ")", rp.length > 0 && rp.every(p => retroRule(p.body, Date.parse(p.start) + 3600000) && !retroRule(p.body, Date.parse(p.end) + 3600000)), J(rp.map(p => p.body + " " + p.start + " " + p.end)));
  // portals by the local date
  const wp = [], startDay = DateTime.fromMillis(from, { zone: ZONE }).startOf("day");
  for (let i = 0; i < 366; i++) { const d = startDay.plus({ days: i }), m = d.month, dd = d.day, dig = String(m) + String(dd);
    if (m === dd || /^(\d)\1*$/.test(dig)) wp.push(d.toISODate() + " " + (m === 8 && dd === 8 ? "lionsgate" : m === dd ? "mirror" : "repeat") + " " + universal(d.year, m, dd)); }
  const gp = (sky.portals || []).map(p => p.date + " " + p.kind + " " + p.universal);
  check("K6. the number portals (" + gp.length + "): month equals day, repeating digits (1/11, 11/1, 2/22 ...), 8/8 the Lion's Gate, by the local date, each with its universal number",
    J(gp) === J(wp) && gp.some(x => /-08-08 lionsgate/.test(x)) && gp.some(x => / repeat /.test(x)), J({ gp, wp }).slice(0, 400));
  const spots = [[2027, 11, 9, 22], [2026, 12, 1, 5], [2029, 9, 29, 33], [2027, 1, 1, 4]];
  check("K7. universal numbers keep 11, 22 and 33 (" + spots.map(x => x.slice(0, 3).join("-") + "=" + x[3]).join(", ") + ")",
    spots.every(x => SKYLIB.universalNumber(x[0], x[1], x[2]) === x[3] && universal(x[0], x[1], x[2]) === x[3]), J(spots.map(x => SKYLIB.universalNumber(x[0], x[1], x[2]))));
}

/* ══ N. one personal day formula (NAMED (Dec 19 2026, MCB)) ══ */
function partN() {
  console.log("\n══ N. the server's personal day (daily invocation) and My Chart's agree ══");
  let srvPd = null, pagePd = null;
  try { const c = { require: rq, console: { log() {}, warn() {}, error() {} }, Date }; vm.createContext(c); vm.runInContext(s.closureFor(SRC, "this.__pd = calculatePersonalDay;"), c); srvPd = c.__pd; } catch (e) { console.log("    (server lift: " + e.message + ")"); }
  try {
    const src = FILES[MC] || "", code = ["mcpReduce", "mcpBirth", "mcpPersonalYear", "mcpPersonalDay"].map(n => { const i = src.indexOf("    function " + n + "("); return src.slice(i, s.braceMatch(src, src.indexOf("{", i)) + 1); }).join("\n");
    const c = { numerologyData: null }; vm.createContext(c); vm.runInContext(code + "\nthis.__pd = function (nd, y, m, d) { numerologyData = nd; return mcpPersonalDay(y, m, d); };", c); pagePd = c.__pd;
  } catch (e) { console.log("    (page lift: " + e.message + ")"); }
  check("N0. both lift: the server's calculatePersonalDay and My Chart's mcpPersonalDay", typeof srvPd === "function" && typeof pagePd === "function");
  if (typeof srvPd !== "function" || typeof pagePd !== "function") return;
  const DATES = [[2026, 12, 19], [2027, 1, 1], [2027, 1, 11], [2027, 2, 9], [2027, 3, 20], [2027, 8, 8], [2027, 11, 11], [2028, 2, 29], [2029, 9, 29], [2030, 12, 31]];
  const BIRTHS = [SEEKERS.a.birth_date, SEEKERS.b.birth_date, "1999-11-29"];
  const rows = [], bad = [];
  BIRTHS.forEach(bd => DATES.forEach(([y, m, d]) => {
    const sv = srvPd(bd, new Date(y, m - 1, d, 12)), pg = pagePd({ birth_date: bd }, y, m, d), want = personalDay(bd, y, m, d);
    rows.push(bd + " " + y + "-" + m + "-" + d + " " + sv);
    if (sv !== pg || sv !== want) bad.push(bd + " " + [y, m, d].join("-") + " server " + sv + " page " + pg + " standard " + want);
  }));
  const masters = rows.filter(r => / (11|22)$/.test(r)).length;
  check("N1. for 10 fixed dates and 3 seekers (30 pairs, " + masters + " giving a master day) the server and My Chart give the same personal day, the standard one", bad.length === 0 && rows.length === 30 && masters > 0, J(bad));
}

/* ══ P. the page ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "seeker@example.test", full_name: "Test Seeker", username: "seeker", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg" };
function serve(before) {
  const root = path.resolve(FE);
  const srv = http.createServer((req, res) => {
    let p; try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (p.endsWith("/")) p += "index.html";
    const rel = p.replace(/^\/+/, "");
    if (before && rel === MC) { res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" }); res.end(BEFORE || ""); return; }
    if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain", "Cache-Control": "no-store" }); res.end(FILES[rel]); return; }
    const f = path.resolve(root, "." + p);
    if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(f).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(f).pipe(res);
  });
  return new Promise(ok => srv.listen(0, "127.0.0.1", () => ok(srv)));
}
async function answer(who, method, u) {
  const url = new URL(u), p = url.pathname;
  if (method === "POST" && p === "/api/oracle") { W.modelCalls++; return [200, { reply: "none" }]; }
  if (method !== "GET") return [200, {}];
  if (p === "/api/oracle/natal") return [200, W.natal[who]];
  if (p === "/api/oracle/numerology") return [200, W.num[who]];
  if (p === "/api/oracle/sky") { const r = await skyRoute({ query: Object.fromEntries(url.searchParams) }); return [200, r.body]; }
  if (p === "/api/oracle/sync") return [200, { synced: true, data: Object.assign({ user_id: ME.id }, SEEKERS[who]) }];
  if (p === "/api/oracle") return [200, { messages: [] }];
  if (p === "/api/moon") return [200, { phaseAngle: 98.7, illuminatedFraction: 0.577, waxing: true, phaseName: "Waxing Gibbous", date: new Date(NOW).toISOString() }];
  if (p === "/api/calendar/events") return [200, { events: [] }];
  return [200, {}];
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function open(browser, srv, who, w, o) {
  o = o || {};
  const phone = w <= 760;
  const ctx = await browser.newContext({ viewport: { width: w, height: phone ? 844 : 900 }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: ZONE });
  await ctx.route("**/*", async route => {
    const r = route.request(), u = r.url();
    if (u.startsWith("http://127.0.0.1:")) return route.continue();
    if (u.startsWith(API)) {
      if (r.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      const [code, b] = await answer(who, r.method(), u);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(b) }).catch(() => {});
    }
    W.outside[o.before ? "before" : "after"].add(u.split("?")[0]);
    return route.abort().catch(() => {});
  });
  await ctx.addInitScript(([me, t, nm, bd]) => { try { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", nm); localStorage.setItem("bf_oracle_date", bd); } catch (e) { /* none */ }
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; }; window.mcPlusTraceStepMs = 150; }, [ME, TOKEN, SEEKERS[who].birth_name, SEEKERS[who].birth_date]);
  const page = await ctx.newPage(), errors = [];
  await page.clock.setFixedTime(new Date(NOW));
  page.on("pageerror", e => errors.push(w + " " + who + (o.before ? " before" : "") + ": " + String(e.message).slice(0, 200)));
  await page.goto("http://127.0.0.1:" + srv.address().port + "/" + MC, { waitUntil: "load", timeout: 90000 });
  await page.waitForFunction(() => !!document.querySelector("#mychartSigilFigure svg"), null, { timeout: 30000 }).catch(() => {});
  await page.waitForFunction(() => { const l = document.getElementById("mcSkyList"); return !l || !!l.querySelector("[data-mcp-row]") || /could not/.test(l.textContent); }, null, { timeout: 20000 }).catch(() => {});
  await sleep(700);
  return { ctx, page, errors };
}
const NEW_IDS = ["mcChironPanel", "mcSkyPanel", "mcSigilTraceCap", "mcSigilCtl", "mcSigilLayersBox", "mcSigilKeyBox", "mcSigilWhatRow", "mcSigilReadingBox"];
// every element's box (page coordinates) keyed by its path; the inserted nodes taken out first (the Key's list put back where it was)
const boxesOf = (page, strip) => page.evaluate(([ids, strip]) => {
  if (strip) {
    const kb = document.getElementById("mcSigilKeyBox"), leg = document.getElementById("mychartSigilLegend");
    if (kb && leg) kb.parentNode.insertBefore(leg, kb);
    ids.forEach(id => { const e = document.getElementById(id); if (e) e.remove(); });
  }
  window.scrollTo(0, 0);
  const out = {};
  const walk = (el, key) => {
    const r = el.getBoundingClientRect();
    const moving = el.getAnimations && el.getAnimations().some(a => a.playState === "running");   // a running animation (the life marker's pulse) is measured mid-frame
    if ((r.width || r.height) && !moving) out[key] = [Math.round(r.left), Math.round(r.top + scrollY), Math.round(r.width), Math.round(r.height)].join(",");
    const seen = {};
    Array.from(el.children).forEach(c => { if (c.tagName === "SCRIPT" || c.tagName === "STYLE") return; const t = c.tagName + (c.id ? "#" + c.id : ""); seen[t] = (seen[t] || 0) + 1; walk(c, key + ">" + t + ":" + seen[t]); });
  };
  walk(document.body, "body");
  return out;
}, [NEW_IDS, !!strip]);
function boxDiff(a, b) {
  if (!a || !b) return ["no boxes"];
  const out = [];
  Object.keys(a).forEach(k => { if (a[k] !== b[k]) out.push(k.split(">").slice(-2).join(">") + " " + a[k] + " -> " + (b[k] || "gone")); });
  Object.keys(b).forEach(k => { if (!(k in a)) out.push(k.split(">").slice(-2).join(">") + " new " + b[k]); });
  return out.slice(0, 12).concat(out.length > 12 ? ["... " + out.length + " in all"] : []);
}
const txt = (page, id) => page.evaluate(i => { const e = document.getElementById(i); return e ? e.textContent.replace(/\s+/g, " ").trim() : null; }, id);
const panelText = page => page.evaluate(() => { const p = document.getElementById("mcInfoPanel"); return p && p.classList.contains("is-open") ? document.getElementById("mcInfoBody").textContent.replace(/\s+/g, " ").trim() : null; });
const closePanel = async page => { await page.evaluate(() => { const p = document.getElementById("mcInfoPanel"); if (p && p.classList.contains("is-open")) document.getElementById("mcInfoClose").click(); }); await sleep(60); };
const clickId = async (page, sel) => { await page.evaluate(sq => { const e = document.querySelector(sq); if (e) e.click(); }, sel); await sleep(80); };
const tapSvg = async (page, sel) => { await page.evaluate(sq => { const e = document.querySelector(sq); if (e) e.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); }, sel); await sleep(80); };

async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  let last = "";
  for (const exe of [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x)) {
    try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}

async function partP() {
  console.log("\n══ P. My Chart in headless Chromium ══");
  check("P0. the page before MC (" + BEFORE_REV + ":mychart.html) can be read", !!BEFORE);
  if (!W.natal.b || !W.sky) { check("P0b. the routes answered", false); return; }
  const L = await browserLaunch();
  if (!L.browser) { check("P0c. Chromium starts (PW_CHROMIUM_EXE)", false, L.err); return; }
  const browser = L.browser, srv = await serve(false), srvB = await serve(true), errors = [];
  try {
    const nb = W.natal.b, ch = nb.chiron;
    /* ── 390, seeker B ── */
    let { ctx, page, errors: e1 } = await open(browser, srv, "b", 390);
    const order = await page.evaluate(() => ["myChartStage", "mcChironPanel", "mychartSigilPanel", "mcSkyPanel"].map(id => { const e = document.getElementById(id); if (!e) return null; const r = e.getBoundingClientRect(); return [id, Math.round(r.top + scrollY), Math.round(r.height)]; }));
    // on a phone the stage sits in #mcZoom with its zoom hint after it (FX4B); the card comes after the hint
    const sibs = await page.evaluate(() => { const c = document.getElementById("mcChironPanel"), s = document.getElementById("mcSkyPanel"); return [c && c.previousElementSibling && c.previousElementSibling.id, c && c.nextElementSibling && c.nextElementSibling.id, s && s.previousElementSibling && s.previousElementSibling.id]; });
    check("P1. the order: the Divine Triangle, then Chiron, then Your Sigil, then the Cosmic Calendar (each below the last)",
      order.every(Boolean) && order[0][1] + order[0][2] <= order[1][1] && order[1][1] + order[1][2] <= order[2][1] && order[2][1] + order[2][2] <= order[3][1] && ["myChartStage", "mcZoomHint"].indexOf(sibs[0]) >= 0 && sibs[1] === "mychartSigilPanel" && sibs[2] === "mychartSigilPanel", J({ order, sibs }));
    const deg1 = (Math.round((wrap(ch.longitude) % 30) * 10) / 10).toFixed(1);
    const head = await txt(page, "mcChironHeading");
    check("P2. the Chiron card shows the route's Chiron: \"" + head + "\"", head === "Chiron in " + ch.sign + " " + deg1 + "°" + (ch.house ? " · " + ord(ch.house) + " House" : "") + (ch.retrograde ? " · Retrograde" : ""), head);
    const tabs = {};
    for (const t of ["wound", "gift", "path"]) { await clickId(page, '[data-mcp-tab="' + t + '"]'); tabs[t] = { text: await txt(page, "mcChironRead"), sel: await page.evaluate(x => document.querySelector('[data-mcp-tab="' + x + '"]').getAttribute("aria-selected"), t) }; }
    check("P3. The Wound, The Gift and The Path each show their own reading of Chiron in " + ch.sign + " and the " + ord(ch.house) + " house, the tab selected",
      ["wound", "gift", "path"].every(t => tabs[t].sel === "true" && tabs[t].text && tabs[t].text.indexOf("Chiron in " + ch.sign + ", your " + ord(ch.house) + " house") === 0) && new Set(Object.values(tabs).map(x => x.text)).size === 3 &&
      /return comes at age/.test(tabs.path.text), J(Object.values(tabs).map(x => (x.text || "").slice(0, 80))));
    const aspRows = await page.evaluate(() => Array.from(document.querySelectorAll("[data-mcp-aspect]")).map(e => e.textContent.replace(/\s+/g, " ").trim()));
    const aspOpen = [];
    for (let i = 0; i < aspRows.length; i++) { await clickId(page, '[data-mcp-aspect="' + i + '"]'); aspOpen.push(await panelText(page)); await closePanel(page); }
    const aw = { conjunction: "conjunct", opposition: "opposite" };
    check("P4. every aspect is listed (" + aspRows.length + ") and each tap opens its meaning", aspRows.length === ch.aspects.length && ch.aspects.every((a, i) => aspRows[i].indexOf("Chiron " + (aw[a.aspect] || a.aspect)) === 0) &&
      aspOpen.every((t, i) => !!t && t.indexOf("orb") > 0 && t.length > 200 && t.indexOf(ch.aspects[i].body === "ASC" ? "Ascendant" : ch.aspects[i].body === "MC" ? "Midheaven" : ch.aspects[i].body) >= 0), J({ aspRows, aspOpen: aspOpen.map(t => (t || "").slice(0, 60)) }));
    const nowT = await txt(page, "mcChironNow");
    check("P5. Chiron now (" + ch.now.sign + ", the " + ord(ch.now.house) + " house) and the return (" + ch.return.date.slice(0, 10) + ", age " + ch.return.age + ")",
      nowT.indexOf("Chiron now is in " + ch.now.sign + " " + (Math.round((wrap(ch.now.longitude) % 30) * 10) / 10).toFixed(1)) === 0 && nowT.indexOf("your " + ord(ch.now.house) + " house") > 0 &&
      nowT.indexOf("at age " + ch.return.age) > 0 && nowT.indexOf(new Date(ch.return.date).toLocaleDateString("en-US", { timeZone: ZONE, month: "short", day: "numeric", year: "numeric" })) > 0, nowT);
    const ex = [];
    for (const [b, x] of [["#mcChironWhatBtn", "mcChironWhat"], ["#mcSigilWhatBtn", "mcSigilWhat"]]) {
      await clickId(page, b); const o1 = await page.evaluate(([bb, xx]) => [document.getElementById(xx).hidden, document.querySelector(bb).getAttribute("aria-expanded"), document.getElementById(xx).textContent.length], [b, x]);
      await clickId(page, b); const o2 = await page.evaluate(([bb, xx]) => [document.getElementById(xx).hidden, document.querySelector(bb).getAttribute("aria-expanded")], [b, x]);
      ex.push([o1, o2]);
    }
    check("P6. \"What is Chiron?\" and \"What is a sigil, and how to use yours\" open and close", ex.every(([o1, o2]) => o1[0] === false && o1[1] === "true" && o1[2] > 400 && o2[0] === true && o2[1] === "false"), J(ex));
    // the trace
    await page.evaluate(() => {
      window.__caps = {};
      const cap = document.getElementById("mcSigilTraceCap");
      new MutationObserver(() => { const k = cap.getAttribute("data-mcp-stroke"); if (k != null) window.__caps[k] = cap.textContent.replace(/\s+/g, " ").trim(); }).observe(cap, { attributes: true, childList: true, subtree: true, characterData: true });
    });
    await clickId(page, "#mcSigilTrace");
    await page.waitForFunction(() => window.__caps && window.__caps.end, null, { timeout: 15000 }).catch(() => {});
    const caps = await page.evaluate(() => window.__caps);
    const segs = await page.evaluate(() => Array.from(document.querySelectorAll('#mychartSigilFigure [data-mc-type="sigiltrace"]')).map(g => [g.getAttribute("data-mc-from"), g.getAttribute("data-mc-to"), g.querySelector(".sigil-trace").getAttribute("stroke-dasharray")]));
    const pl = {}; nb.planets.forEach(p => { pl[p.name] = p; });
    const capOk = segs.length === 6 && segs.every((sg, i) => { const c = caps[String(i)] || ""; return c.indexOf("Stroke " + (i + 1) + " of 6: " + sg[0] + " to " + sg[1] + ".") === 0 && c.indexOf(sg[0] + " in " + pl[sg[0]].sign) > 0 && c.indexOf(sg[1] + " in " + pl[sg[1]].sign) > 0 && c.indexOf(ord(wholeHouse(pl[sg[0]].longitude, nb.ascendant.longitude)) + " house") > 0; });
    check("P7. Trace plays all 6 Chaldean strokes, each caption from the seeker's own placements (planet, sign, house), start to end, every stroke drawn at the end",
      capOk && !!caps.start && /^The trace begins at Saturn/.test(caps.start) && /^The trace ends at Moon/.test(caps.end || "") && segs.every(sg => sg[2] === null), J({ caps: Object.keys(caps), c0: (caps["0"] || "").slice(0, 160), segs }));
    // taps
    const tapBad = [];
    for (const p of nb.planets) { await tapSvg(page, '#mychartSigilFigure [data-mc-type="natal"][data-mc-name="' + p.name + '"]'); const t = await panelText(page); if (!t || t.indexOf("In your sigil" + p.name + " in " + p.sign) < 0) tapBad.push(p.name + ": " + (t || "none").slice(0, 80)); await closePanel(page); }
    check("P8. a tap on every planet (all 10, the outer ones too) adds \"In your sigil\": its sign, house and place on the trace", tapBad.length === 0, J(tapBad));
    const axes = [];
    for (const [n, re] of [["ASC", "Your Ascendant axis: " + signOf(nb.ascendant.longitude) + " rising"], ["MC", "Your Midheaven axis: " + signOf(nb.midheaven.longitude) + " at the top"]]) {
      await tapSvg(page, '#mychartSigilFigure [data-mc-kind="angle"][data-mc-name="' + n + '"]'); const t = await panelText(page); axes.push(!!t && t.indexOf("In your sigil" + re) >= 0); await closePanel(page);
    }
    await tapSvg(page, '#mychartSigilFigure [data-mc-type="sigilfigure"]'); const fig = await panelText(page); await closePanel(page);
    check("P9. a tap on either axis and on the figure reads it for the seeker (the axes' signs, the Life Path " + W.num.b.life_path + " figure)", axes.every(Boolean) && !!fig && fig.indexOf("In your sigilYour inner figure is") >= 0, J({ axes, fig: (fig || "").slice(0, 120) }));
    // layers
    const lay = [];
    for (const [k, sel] of [["trace", '[data-mc-type="sigiltrace"]'], ["axes", '[data-mc-kind="angle"]'], ["figure", '[data-mc-type="sigilfigure"]']]) {
      await clickId(page, '[data-mcp-layer="' + k + '"]'); const off = await page.evaluate(sq => Array.from(document.querySelectorAll("#mychartSigilFigure " + sq)).map(g => g.getAttribute("display")), sel);
      await clickId(page, '[data-mcp-layer="' + k + '"]'); const on = await page.evaluate(sq => Array.from(document.querySelectorAll("#mychartSigilFigure " + sq)).map(g => g.getAttribute("display")), sel);
      lay.push([k, off.length > 0 && off.every(x => x === "none") && on.every(x => x === null)]);
    }
    check("P10. the layers hide and show the trace, the axes and the Life Path figure", lay.every(x => x[1]), J(lay));
    // Key
    const k0 = await page.evaluate(() => { const kb = document.getElementById("mcSigilKeyBox"), leg = document.getElementById("mychartSigilLegend"); return [kb.hidden, kb.contains(leg), leg.getBoundingClientRect().height]; });
    await clickId(page, "#mcSigilKey");
    const k1 = await page.evaluate(() => [document.getElementById("mcSigilKeyBox").hidden, document.getElementById("mychartSigilLegend").innerHTML]);
    await clickId(page, "#mcSigilKey");
    const k2 = await page.evaluate(() => document.getElementById("mcSigilKeyBox").hidden);
    // the reading
    const readB = await txt(page, "mcSigilReading");
    // the calendar: every row of every tab
    const rowBad = [], counts = {}, sky = W.sky;
    const parseDate = h => { const m = /· ([A-Z][a-z]{2}) (\d{1,2}), (\d{4})$/.exec(h); if (!m) return null; return [Number(m[3]), ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].indexOf(m[1]) + 1, Number(m[2])]; };
    const today = DateTime.fromMillis(NOW, { zone: ZONE });
    const tabSel = {};
    for (const tab of ["retrogrades", "moons", "portals"]) {
      await clickId(page, '[data-mcp-sky="' + tab + '"]');
      tabSel[tab] = await page.evaluate(t => document.querySelector('[data-mcp-sky="' + t + '"]').classList.contains("is-selected"), tab);
      const n = await page.evaluate(() => document.querySelectorAll("#mcSkyList [data-mcp-row]").length); counts[tab] = n;
      for (let i = 0; i < n; i++) {
        await page.evaluate(k => document.querySelectorAll("#mcSkyList [data-mcp-row]")[k].click(), i); await sleep(40);
        const t = await panelText(page); await closePanel(page);
        if (!t) { rowBad.push(tab + " " + i + " no reading"); continue; }
        if (tab === "retrogrades" && i === n - 1) { if (!/Your natal retrogrades/.test(t)) rowBad.push("natal row"); continue; }
        let ymd;
        if (tab === "retrogrades") { const pr = sky.retrogrades[i]; const d = pr.started_before ? today : DateTime.fromISO(pr.start, { zone: ZONE }); ymd = [d.year, d.month, d.day]; }
        else { const h = t.split("Exact at")[0].split("Peak at")[0].split("Month and day")[0].split("Every digit")[0].split("The 8/8")[0]; ymd = parseDate(h.slice(0, 80).replace(/\s+$/, "")) || parseDate(t.slice(0, t.indexOf(",", t.indexOf("·")) + 6)); }
        if (!ymd) { rowBad.push(tab + " " + i + " no date in " + t.slice(0, 60)); continue; }
        const py = personalYear(SEEKERS.b.birth_date, ymd[0]), pd = personalDay(SEEKERS.b.birth_date, ymd[0], ymd[1], ymd[2]), u = universal(ymd[0], ymd[1], ymd[2]);
        if (t.indexOf("personal year " + py + ",") < 0 || t.indexOf("personal day " + pd + ":") < 0 || t.indexOf("universal number of the date is " + u + ":") < 0 || t.indexOf("For you") < 0 || t.indexOf("What to do") < 0)
          rowBad.push(tab + " " + i + " " + ymd.join("-") + " want PY" + py + " PD" + pd + " U" + u + ": " + (/personal year \d+/.exec(t) || [""])[0] + " " + (/personal day \d+/.exec(t) || [""])[0] + " " + (/date is \d+/.exec(t) || [""])[0]);
        if (tab === "moons") { const mo = sky.moons[i]; if (t.indexOf("your " + ord(wholeHouse(mo.longitude, nb.ascendant.longitude)) + " house") < 0) rowBad.push("moon " + i + " house"); }
      }
    }
    check("P11. Key holds the old symbol list: hidden behind Key at first, shown by Key, its list exactly the page's before MC, hidden again",
      k0[0] === true && k0[1] === true && k0[2] === 0 && k1[0] === false && !!W.legendBefore && k1[1] === W.legendBefore && k2 === true, J({ k0, k1: [k1[0], (k1[1] || "").length, (W.legendBefore || "").length], k2 }));
    check("P12. the three calendar tabs list every retrograde period (+ the natal row), every Moon, and every portal, season and eclipse",
      Object.values(tabSel).every(Boolean) && counts.retrogrades === sky.retrogrades.length + 1 && counts.moons === sky.moons.length && counts.portals === sky.portals.length + sky.seasons.length + sky.eclipses.length, J({ counts, tabSel }));
    check("P13. every row (" + (counts.retrogrades + counts.moons + counts.portals) + ") opens a personal reading: personal year, personal day and the date's universal number, right for its date; each Moon names the seeker's house",
      rowBad.length === 0 && counts.moons > 20, J(rowBad));
    // the Ask buttons
    const asks = [];
    const ask = async (how, want) => {
      const before = W.modelCalls;
      await how();
      await page.waitForURL(/oracle\.html/, { timeout: 15000 }).catch(() => {});
      await page.waitForFunction(() => !!document.getElementById("chatInput"), null, { timeout: 15000 }).catch(() => {});
      await sleep(900);
      const st = await page.evaluate(() => ({ path: location.pathname, search: location.search, val: (document.getElementById("chatInput") || {}).value || "" }));
      asks.push([st.path === "/" + OR && st.search === "" && want(st.val) && W.modelCalls === before, st.path, st.val.slice(0, 90)]);
      await page.goto("http://127.0.0.1:" + srv.address().port + "/" + MC, { waitUntil: "load" });
      await page.waitForFunction(() => !!document.querySelector("#mychartSigilFigure svg") && !!document.querySelector("#mcSkyList [data-mcp-row]"), null, { timeout: 30000 }).catch(() => {});
      await sleep(500);
    };
    await ask(() => clickId(page, "#mcChironAsk"), v => v.indexOf("Speak personally about my Chiron in " + ch.sign + " at " + deg1 + " degrees, in my " + ord(ch.house) + " house") === 0);
    await ask(() => clickId(page, "#mcSigilAsk"), v => v.indexOf("Read my sigil. The Chaldean trace runs from Saturn in " + pl.Saturn.sign) === 0);
    await ask(() => clickId(page, "#mcSkyAsk"), v => v.indexOf("What does this sky mean for me? In the next 30 days: ") === 0 && v.length > 60);
    await ask(async () => { await clickId(page, '[data-mcp-sky="moons"]'); await page.evaluate(() => document.querySelector("#mcSkyList [data-mcp-row]").click()); await sleep(250); await clickId(page, "#mcInfoBody .mc-ask-btn"); },
      v => v.indexOf("What does the " + (sky.moons[0].kind === "full" ? "Full" : "New") + " Moon in " + sky.moons[0].sign) === 0);
    check("P14. the four Ask Termaximus buttons (Chiron, sigil, sky, a calendar row) open the Oracle with the question in its field, unsent, the address cleaned",
      asks.length === 4 && asks.every(a => a[0]) && W.modelCalls === 0, J(asks));
    const boxes390 = await boxesOf(page, true);
    errors.push(...e1);
    await ctx.close();
    const bB = await open(browser, srvB, "b", 390, { before: true });
    const before390 = await boxesOf(bB.page, false); errors.push(...bB.errors); await bB.ctx.close();
    const d390 = boxDiff(before390, boxes390);
    check("P15.390 with the inserted cards and controls taken out, every element keeps its box (" + Object.keys(boxes390).length + " elements, against " + BEFORE_REV + ")", d390.length === 0, J(d390));
    /* ── the other seekers at 390 ── */
    const o1 = await open(browser, srv, "bnt", 390);
    const nt = { head: await txt(o1.page, "mcChironHeading"), lead: await txt(o1.page, "mcChironLead"), now: await txt(o1.page, "mcChironNow"), read: await txt(o1.page, "mcChironRead") };
    errors.push(...o1.errors); await o1.ctx.close();
    check("P16. with no birth time: no house anywhere on the card, and it says the birth time is needed",
      !!nt.head && !/House/.test(nt.head) && /birth time is needed to place it in a house/.test(nt.lead) && /birth time is needed to say which of your houses/.test(nt.now) && !/ house of /.test(nt.read.split(".")[0]), J(nt));
    const o2 = await open(browser, srv, "old", 390);
    const old = { lead: await txt(o2.page, "mcChironLead"), hidden: await o2.page.evaluate(() => document.getElementById("mcChironBody").hidden), sigil: await o2.page.evaluate(() => !!document.querySelector("#mychartSigilFigure svg")) };
    errors.push(...o2.errors); await o2.ctx.close();
    check("P17. born 1899: Chiron is \"not shown\" (the JPL data covers 1900-2100, nothing guessed); the sigil still draws", /not shown for this birth date/.test(old.lead) && /1900-2100/.test(old.lead) && old.hidden === true && old.sigil, J(old));
    /* ── 1440, seeker A ── */
    const dA = await open(browser, srv, "a", 1440);
    const readA = await txt(dA.page, "mcSigilReading");
    const headA = await txt(dA.page, "mcChironHeading");
    const orderA = await dA.page.evaluate(() => ["myChartStage", "mcChironPanel", "mychartSigilPanel", "mcSkyPanel"].map(id => { const r = document.getElementById(id).getBoundingClientRect(); return [Math.round(r.top + scrollY), Math.round(r.height), Math.round(r.left), Math.round(r.width)]; }));
    const pa = {}; W.natal.a.planets.forEach(p => { pa[p.name] = p; });
    check("P18. the reading is the seeker's own: two seekers, two different readings, each naming their own trace (Saturn in " + pl.Saturn.sign + " / " + pa.Saturn.sign + ")",
      !!readA && !!readB && readA !== readB && readB.indexOf("Your trace runs from Saturn in " + pl.Saturn.sign + " to Moon in " + pl.Moon.sign) >= 0 && readA.indexOf("Your trace runs from Saturn in " + pa.Saturn.sign + " to Moon in " + pa.Moon.sign) >= 0 &&
      readB.indexOf("The tension.") >= 0 && readB.indexOf("The inward current.") >= 0 && readB.indexOf("The centre.") >= 0, J({ a: (readA || "").slice(0, 120), b: (readB || "").slice(0, 120) }));
    check("P19. at 1440 the cards are in order, the width of Your Sigil and under it (" + headA + ")",
      orderA[0][0] + orderA[0][1] <= orderA[1][0] && orderA[1][0] + orderA[1][1] <= orderA[2][0] && orderA[2][0] + orderA[2][1] <= orderA[3][0] && orderA[1][2] === orderA[2][2] && orderA[1][3] === orderA[2][3] && orderA[3][3] === orderA[2][3] &&
      headA === "Chiron in " + W.natal.a.chiron.sign + " " + (Math.round((wrap(W.natal.a.chiron.longitude) % 30) * 10) / 10).toFixed(1) + "° · " + ord(W.natal.a.chiron.house) + " House", J({ orderA, headA }));
    const boxes1440 = await boxesOf(dA.page, true); errors.push(...dA.errors); await dA.ctx.close();
    const bA = await open(browser, srvB, "a", 1440, { before: true });
    const before1440 = await boxesOf(bA.page, false); errors.push(...bA.errors); await bA.ctx.close();
    const d1440 = boxDiff(before1440, boxes1440);
    check("P15.1440 with the inserted cards and controls taken out, every element keeps its box (" + Object.keys(boxes1440).length + " elements, against " + BEFORE_REV + ")", d1440.length === 0, J(d1440));
    const extra = [...W.outside.after].filter(u => !W.outside.before.has(u));
    check("P20. no outside request the page did not already make before MC (the API answered here; " + W.outside.after.size + " outside, all refused)", extra.length === 0, J(extra));
    check("P21. no page errors", errors.length === 0, J(errors));
    check("P22. no question sent: POST /api/oracle never called", W.modelCalls === 0, W.modelCalls);
  } finally {
    await browser.close().catch(() => {}); srv.close(); srvB.close();
  }
}

// the legend's markup on the page before MC, for P11 (390, seeker B)
async function legendBefore() {
  const L = await browserLaunch(); if (!L.browser) return;
  const srvB = await serve(true);
  try { const o = await open(L.browser, srvB, "b", 390, { before: true }); W.legendBefore = await o.page.evaluate(() => { const l = document.getElementById("mychartSigilLegend"); return l ? l.innerHTML : null; }); await o.ctx.close(); }
  finally { await L.browser.close().catch(() => {}); srvB.close(); }
}

(async () => {
  partJ();
  await partR();
  partK();
  partN();
  if (W.natal.b) await legendBefore();
  await partP();
  global.fetch = realFetch;
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
