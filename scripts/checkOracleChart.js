"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkOracleChart.js — OB (Dec 17 2026): Termaximus knows the whole chart.
   POST /api/oracle's system prompt carries a CHART block (lib/oracleChart.js)
   right after NATAL CHART with everything My Chart shows besides.

   NAMED (Dec 17 2026, OB). BEFORE: none (a new check).

   The route is lifted from server.js (as checkOracleAgentRecords lifts it) and
   run in a vm on an in-memory database, the clock fixed at 2026-12-17 12:00 UTC,
   the model a stub that records the system prompt: no model call, no network,
   no database. My Chart's own functions are lifted from mychart.html and run on
   the same seeker, so "the same as My Chart" is measured, not assumed.

     C1  the block is there, after NATAL CHART and before the enterprise state
     C2  the blueprint: 9 lines (letter, value, ages), the interior, the four
         centres, with My Chart's labels and values (Your Life Lesson 37/1 for
         the test seeker, My Chart's mcFullValue), and no "Divine Triangle"
         line left in the numerology block naming the simple triangle
     C3  the 9 major and 9 minor processes, every age and experience
     C4  the simple triangle, named apart: base, second row, apex, inclusion
         table, karmic lessons
     C5  planet houses equal My Chart's houseForLongitude; house rulers; the
         chart ruler; retrograde flags
     C6  aspects among the 10 planets and ASC/MC, every one and no other, with
         lib/synastry.js's orbs
     C7  the mean nodes and Lilith: as computed, and the node within 2 degrees
         of the Moon at its next ascending crossing (astronomy-engine), Lilith
         within 35 of the Moon at its next apogee; Chiron from NASA JPL data
         (NAMED (Dec 19 2026, MC): BEFORE "Chiron is not given"), within 0.01 of
         the Horizons value at the seeker's birth, and unavailable before 1900
     C17 the next 30 days (NAMED (Dec 19 2026, MC), new): stations, retrograde
         periods, new and full Moons with houses, seasons, eclipses, portals;
         NAMED (Dec 19 2026, MCB): C17c a valid IANA zone sent with the question
         (tz) dates the line by the member's calendar day and names the zone,
         C17d an invalid or missing one is UTC. BEFORE always UTC
     C8  the element and modality balance
     C9  the sigil equals My Chart's buildSigilSvg (trace, axes, figure) for
         the seeker's Life Path and for every Life Path 1-9, 11, 22, 33
     C10 the Tzolk'in equals My Chart's mayanFromJdn
     C11 the Hebrew, Greek and Arabic name values, each its own line
     C12 today's Moon and the slow planets' transits (orb 2), every one
     C13 saved partners: the seeker's own only, the 3 tightest aspects each,
         an unresolved one said so, a failed read said so
     C14 no birth time: no houses, rulers, angles or chart ruler; the NOON
         DEFAULT warning kept; the Moon's aspects marked
     C15 a CHART failure is said as unread and the reply still comes
     C16 no model call left the process; the prompt's size before and after
         (for the report)

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const H = require("./_p21Harness");
const s = require("./_shared");

const SERVER = "@server.js", LIB = "@lib/oracleChart.js", BRAIN = "@config/brain.js", MC = "mychart.html";
const BEFORE_REV = "37c26df";   // the backend before OB (the prompt's size before)
const MUTATIONS = {
  // C1
  "block-not-appended": [[SERVER, "        natalContext += buildOracleChartBlock({", "        void buildOracleChartBlock({"]],
  // C2
  "life-lesson-reduced-only": [[LIB, "  return (obj.unreduced === obj.reduced) ? String(obj.reduced) : (obj.unreduced + \"/\" + obj.reduced);", "  return String(obj.reduced);"]],
  "life-lesson-unlabelled": [[LIB, "\", Your Life Lesson \" + full(bp.centers.triangle)", "\", Apex \" + full(bp.centers.triangle)"]],
  "no-blueprint-lines": [[LIB, "    L.push(\"Divine Triangle blueprint (My Chart's figure): lines (letter value, ages): \" +", "    if (false) L.push(\"Divine Triangle blueprint (My Chart's figure): lines (letter value, ages): \" +"]],
  "no-interior": [[LIB, "    if (bp.interior) L.push(", "    if (false) L.push("]],
  "old-numerology-line": [[SERVER, "  /* NAMED (Dec 17 2026, OB): BEFORE a line here, \"Divine Triangle: base 11-3-5, apex 4, karmic lessons 6, 8, 9.\", named the",
    "  if (systems.divineTriangle) lines.push(\"Divine Triangle: base \" + (systems.divineTriangle.base || []).join(\"-\") + \", apex \" + systems.divineTriangle.apex + \".\");\n  /* NAMED (Dec 17 2026, OB): BEFORE a line here, \"Divine Triangle: base 11-3-5, apex 4, karmic lessons 6, 8, 9.\", named the"]],
  // C3
  "no-minor": [[LIB, "    if (pr.minor) L.push(", "    if (false) L.push("]],
  "processes-unsorted": [[LIB, "const rows = (res) => res.slice().sort((a, b) => a.age - b.age).map(", "const rows = (res) => res.slice().map("]],
  // C4
  "no-simple-triangle": [[LIB, "  if (dt) {\n    L.push(\"Simple birth-date triangle", "  if (false) {\n    L.push(\"Simple birth-date triangle"]],
  "simple-no-second-row": [[LIB, "      \", Second Row \" + (dt.secondRow || []).join(\"-\") + \", Apex \" + dt.apex + \"; Inclusion Table \" +", "      \", Apex \" + dt.apex + \"; Inclusion Table \" +"]],
  // C5
  "house-off-by-one": [[LIB, "      if (lon >= start && lon < end) return sorted[i].house;", "      if (lon >= start && lon < end) return sorted[(i + 1) % 12].house;"]],
  "no-house-rulers": [[LIB, "      L.push(\"House rulers: \" +", "      if (false) L.push(\"House rulers: \" +"]],
  "chart-ruler-modern-first": [[LIB, "L.push(\"Chart ruler: \" + where(cr[0]) + (cr[1] ?", "L.push(\"Chart ruler: \" + where(cr[1] || cr[0]) + (cr[1] ?"]],
  "no-retrograde": [[LIB, "    L.push(\"Retrograde at birth: \" +", "    if (false) L.push(\"Retrograde at birth: \" +"]],
  // C6
  "orbs-wider": [[LIB, "if (orb <= (orbs === undefined ? asp.orb : orbs)) return", "if (orb <= (orbs === undefined ? asp.orb + 2 : orbs)) return"]],
  "no-angle-aspects": [[LIB, "    if (timeKnown && natal.ascendant) pts.push({ name: \"ASC\", lon: natal.ascendant.longitude });\n    if (timeKnown && natal.midheaven) pts.push({ name: \"MC\", lon: natal.midheaven.longitude });\n    const asp", "    const asp"]],
  // C7
  "node-direction": [[LIB, "const node = wrap(125.0445479 - 1934.1362891 * T", "const node = wrap(125.0445479 + 1934.1362891 * T"]],
  "lilith-is-perigee": [[LIB, "lilith: wrap(perigee + 180)", "lilith: wrap(perigee)"]],
  "no-lilith": [[LIB, " + \", mean Black Moon Lilith \" + signDeg(nl.lilith) + h(nl.lilith) + \".\");", " + \".\");"]],
  // C8
  "modality-off": [[LIB, "el[i % 4]++; mo[i % 3]++;", "el[i % 4]++; mo[(i + 1) % 3]++;"]],
  // C9
  "sigil-order": [[LIB, "const SIGIL_CHALDEAN_ORDER = [\"Saturn\", \"Jupiter\", \"Mars\", \"Sun\", \"Venus\", \"Mercury\", \"Moon\"];", "const SIGIL_CHALDEAN_ORDER = [\"Saturn\", \"Jupiter\", \"Mars\", \"Venus\", \"Sun\", \"Mercury\", \"Moon\"];"]],
  "sigil-master-kept": [[LIB, "const SIGIL_MASTER_REDUCTION = { 11: 2, 22: 4, 33: 6 };", "const SIGIL_MASTER_REDUCTION = { 11: 2, 22: 4, 33: 3 };"]],
  "sigil-axis-short": [[LIB, "const a = sigilPoint(o.longitude, 140), b = sigilPoint(Number(o.longitude) + 180, 140);", "const a = sigilPoint(o.longitude, 130), b = sigilPoint(Number(o.longitude) + 180, 130);"]],
  // C10
  "tzolkin-off-by-one": [[LIB, "daySign: TZOLKIN_NAMES[mod(totalDays + 19, 20)]", "daySign: TZOLKIN_NAMES[mod(totalDays + 18, 20)]"]],
  // C11
  "name-values-hidden": [[LIB, "const nv = (o, what) => o && o.available ? \"total \" + o.total", "const nv = (o, what) => false ? \"total \" + o.total"]],
  "no-greek-line": [[LIB, "  L.push(\"Greek name (isopsephy): \" + nv(sys.isopsephy, \"Greek name\") + \".\");\n", ""]],
  // C12
  "no-moon-today": [[LIB, "    L.push(\"Moon today: \" +", "    if (false) L.push(\"Moon today: \" +"]],
  "transit-orb-wider": [[LIB, "const TRANSIT_ORB = 2;", "const TRANSIT_ORB = 4;"]],
  "moon-phase-name-moved": [[SERVER, "  if (phaseAngle < 180) return \"Waxing Gibbous\";", "  if (phaseAngle < 180) return \"Waxing\";"]],
  // C13
  "partners-of-everyone": [[SERVER, "          var partnerRows = await supabase.from(\"birth_records\").select(BIRTH_RECORD_FIELDS).eq(\"user_id\", req.user.id)\n", "          var partnerRows = await supabase.from(\"birth_records\").select(BIRTH_RECORD_FIELDS)\n"]],
  "partners-loosest": [[LIB, "const top = (s.aspects || []).slice(0, PARTNER_ASPECTS)", "const top = (s.aspects || []).slice(-PARTNER_ASPECTS)"]],
  "partners-read-failure-silent": [[SERVER, "if (partnerRows.error) { chartPartnersUnreadable = true;", "if (partnerRows.error) { chartPartnersUnreadable = false;"]],
  // C14
  "houses-without-time": [[LIB, "const timeKnown = !!(natal && natal.timeKnown && natal.houses);", "const timeKnown = !!(natal && natal.houses);"], [LIB, "    if (timeKnown) {\n      L.push(\"Planet houses (whole sign): \"", "    if (true) {\n      L.push(\"Planet houses (whole sign): \""]],
  "moon-uncertain-unmarked": [[LIB, " + (!timeKnown && (pts[i].name === \"Moon\" || pts[j].name === \"Moon\") ? \" (Moon uncertain)\" : \"\"));", ");"]],
  // C15
  // NAMED (Dec 19 2026, MC): C7c/C7d (Chiron) and C17 (the next 30 days). BEFORE none.
  "chiron-not-passed": [[SERVER, "          chiron: chartChiron, ahead: chartAhead", "          chiron: null, ahead: chartAhead"]],
  "no-chiron-line": [[LIB, "  if (natal && ch) {", "  if (false) {"]],
  "chiron-outside-guessed": [[LIB, "    if (!ch.available) L.push(\"Chiron: \" +", "    if (false) L.push(\"Chiron: \" +"]],
  "chiron-aspects-dropped": [[LIB, "(ch.aspects && ch.aspects.length ? ch.aspects.map(", "(false ? ch.aspects.map("]],
  "chiron-return-dropped": [[LIB, " + \"; \" + nw + \"; \" + rt + \".\");", " + \"; \" + nw + \".\");"]],
  "ahead-not-passed": [[SERVER, "          chiron: chartChiron, ahead: chartAhead", "          chiron: chartChiron, ahead: null"]],
  "ahead-moons-dropped": [[LIB, "\"; moons \" + (mo.length ? mo.join(\", \") : \"none\")", "\"; moons none\""]],
  "ahead-houses-unmarked": [[LIB, "hm = lon => (natal && timeKnown ? \" H\" + houseForLongitude(natal.houses, lon) : \"\");", "hm = lon => \"\";"]],
  "ahead-portals-dropped": [[LIB, "\"; portals \" + (po.length ? po.join(\", \") : \"none\")", "\"; portals none\""]],
  // NAMED (Dec 19 2026, MCB): the member's time zone (C17c, C17d). BEFORE none.
  "zone-not-read": [[SERVER, "DateTime.now().setZone(req.body.tz).isValid) ? req.body.tz : \"UTC\";", "DateTime.now().setZone(req.body.tz).isValid) ? \"UTC\" : \"UTC\";"]],
  "zone-unchecked": [[SERVER, "(typeof req.body.tz === \"string\" && req.body.tz.length <= 64 && DateTime.now().setZone(req.body.tz).isValid) ? req.body.tz", "(typeof req.body.tz === \"string\") ? req.body.tz"]],
  "zone-not-named": [[LIB, "L.push(\"Next 30 days (\" + zone + \"): stations", "L.push(\"Next 30 days (UTC): stations"]],
  "zone-dates-utc": [[LIB, "return t.isValid ? t.toISODate() : String(s).slice(0, 10); }", "return String(s).slice(0, 10); }"]],
  "chart-failure-unsaid": [[SERVER,"        natalContext += \"\\n\\nCHART: \" + ORACLE_UNREADABLE + \". Do not infer,", "        natalContext += \"\" && (\"\\n\\nCHART: \" + ORACLE_UNREADABLE + \". Do not infer,"], [SERVER, " transits or partners.\";\n      }\n    }\n", " transits or partners.\");\n      }\n    }\n"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIB, BRAIN, MC]);
const { FILES, check, finish, J, libRequire } = T;
const SRC = FILES[SERVER];
const REPO = H.REPO;
const rq = require("module").createRequire(path.join(REPO, "server.js"));
const Astronomy = rq("astronomy-engine");
const { ASPECTS } = rq("./lib/synastry");

/* ── config/brain.js and the lib, from their (possibly mutated) text ── */
const BRAIN_MOD = (() => { const m = { exports: {} }; vm.runInNewContext(FILES[BRAIN], { module: m, exports: m.exports, console, require: require("module").createRequire(path.join(REPO, "config", "brain.js")) /* TF 2026-12-20: brain.js requires lib/termaximusCore. BEFORE: no require in its vm */ }); return m.exports; })();
const CHART = libRequire("./lib/oracleChart");

/* ── the route, lifted (checkOracleAgentRecords' lifter) ── */
const STUBS = new Set(["supabase", "console", "process", "require", "module", "app", "Anthropic", "requireAuth",
  "requireActiveSubscription", "aiLimiter", "oracleChatLimiter", "buildAgentSystemPrompt", "useBillingPlans", "NO_EMOJI_RULE", "Buffer", "URL", "setTimeout", "setImmediate", "fetch", "Date"]);
function lifter(src) {
  const SPANS = [];
  const re = /^(?:(?:async )?function [A-Za-z_$][A-Za-z0-9_$]*[(]|app[.][a-z]+[(])/gm; let m;
  while ((m = re.exec(src))) { const end = s.braceMatch(src, src.indexOf("{", m.index)); if (end > 0) SPANS.push([m.index, end]); }
  // every top-level name indexed in one pass (the same first match a per-name search would find, far faster on server.js)
  const FN = new Map(), VARS = new Map();
  const rf = /^(?:async )?function ([A-Za-z_$][A-Za-z0-9_$]*)\(/gm, rv = /^(?:var|const|let) ([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*=[ \t]*/gm;
  while ((m = rf.exec(src))) if (!FN.has(m[1])) FN.set(m[1], m.index);
  while ((m = rv.exec(src))) { const at = m.index; if (!VARS.has(m[1]) && !SPANS.some(([a, b]) => at > a && at < b)) VARS.set(m[1], { index: at, 0: m[0] }); }
  function definitionOf(name) {
    let x = FN.has(name) ? { index: FN.get(name) } : null;
    if (x) return src.slice(x.index, s.braceMatch(src, src.indexOf(") {", x.index) + 2));
    x = VARS.get(name) || null;
    if (!x) return null;
    const brk = /;\n/g; brk.lastIndex = x.index + x[0].length; let b;
    while ((b = brk.exec(src))) { const next = src[b.index + b[0].length]; if (next === undefined || next === "\n" || /[^\s]/.test(next)) return src.slice(x.index, b.index + 1); }
    return null;
  }
  const uncommented = code => code.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'\\])\/\/[^\n]*/g, "$1");
  return function closure(root) {
    const have = new Map(), miss = new Set(), queue = [...new Set(uncommented(root).match(/[A-Za-z_$][A-Za-z0-9_$]*/g))];
    while (queue.length) {
      const name = queue.shift();
      if (have.has(name) || miss.has(name) || STUBS.has(name)) continue;   // a name looked up once (a local, a property) is not looked up again
      const def = definitionOf(name); if (!def) { miss.add(name); continue; }
      try { new vm.Script(def); } catch (e) { miss.add(name); continue; }
      have.set(name, def);
      new Set(uncommented(def).match(/[A-Za-z_$][A-Za-z0-9_$]*/g)).forEach(id => { if (!have.has(id) && !STUBS.has(id)) queue.push(id); });
    }
    return [...have.values()].sort((a, b) => src.indexOf(a) - src.indexOf(b)).join("\n\n") + "\n\n" + root;
  };
}
const SIG = 'app.post("/api/oracle", requireAuth, requireActiveSubscription, oracleChatLimiter, oracleChatUpload.array("files", 8), async function (req, res, next) {';
function liftRoute(src) {
  const at = src.indexOf(SIG); if (at < 0) return null;
  const route = src.slice(at, s.braceMatch(src, src.indexOf("{", src.indexOf("async function (req, res, next)", at))) + 2);
  const code = lifter(src)(route + "\n\nuseBillingPlans(PLAN_CONFIG);");
  // the letter values the blueprint reads are filled by a top-level IIFE, which the lifter does not take
  const i = src.indexOf("(function () {\n  var alphabet = \"abcdefghijklmnopqrstuvwxyz\";");
  return code + "\n\n" + (i < 0 ? "" : src.slice(i, src.indexOf("}());", i) + 5));
}
const LIFTED = liftRoute(SRC);
let BEFORE_SRC = null;
try { BEFORE_SRC = execFileSync("git", ["-C", REPO, "show", BEFORE_REV + ":server.js"], { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r\n/g, "\n"); } catch (e) { BEFORE_SRC = null; }

/* ── the in-memory database (checkOracleAgentRecords' fake) ── */
function fakeDb(seed, fail) {
  const tables = {};
  Object.keys(seed).forEach(t => { tables[t] = seed[t].map(r => JSON.parse(JSON.stringify(r))); });
  const log = [];
  function keep(q, row) {
    return q.filters.every(([op, col, val]) => {
      const v = row[col];
      if (op === "eq") return v === val;
      if (op === "neq") return v !== val;
      if (op === "in") return val.indexOf(v) !== -1;
      if (op === "is") return val === null ? v == null : v === val;
      if (op === "gte") return v != null && String(v) >= String(val);
      if (op === "lte") return v != null && String(v) <= String(val);
      return true;
    });
  }
  function answer(q) {
    log.push(q);
    const injected = fail && fail(q);
    if (injected) return Promise.resolve({ data: null, count: null, error: injected });
    const rows = tables[q.table] || (tables[q.table] = []);
    if (q.op === "insert" || q.op === "upsert") {
      const payload = [].concat(q.payload).map(p => Object.assign({ id: crypto.randomUUID() }, JSON.parse(JSON.stringify(p))));
      rows.push(...payload);
      return Promise.resolve({ data: q.single ? payload[0] : payload, error: null });
    }
    if (q.op === "update" || q.op === "delete") return Promise.resolve({ data: [], error: null });
    let hits = rows.filter(r => keep(q, r));
    const count = hits.length;
    const order = q.mods.find(m => m[0] === "order");
    if (order) hits = hits.slice().sort((a, b) => (a[order[1]] < b[order[1]] ? -1 : a[order[1]] > b[order[1]] ? 1 : 0) * (order[2] && order[2].ascending === false ? -1 : 1));
    const limit = q.mods.find(m => m[0] === "limit"); if (limit) hits = hits.slice(0, limit[1]);
    if (q.opts && q.opts.head) return Promise.resolve({ data: null, count, error: null });
    const copies = hits.map(r => JSON.parse(JSON.stringify(r)));
    if (q.single) {
      if (copies.length > 1) return Promise.resolve({ data: null, error: { message: "multiple rows" } });
      if (!copies.length && q.single === "single") return Promise.resolve({ data: null, error: { code: "PGRST116", message: "no rows" } });
      return Promise.resolve({ data: copies[0] || null, error: null, count: q.opts && q.opts.count ? count : null });
    }
    return Promise.resolve({ data: copies, count: q.opts && q.opts.count ? count : null, error: null });
  }
  function from(table) {
    const q = { table, op: "select", cols: null, opts: null, payload: null, filters: [], mods: [], single: false };
    const b = {
      select(cols, opts) { if (q.op === "select") { q.cols = cols || "*"; q.opts = opts || null; } return b; },
      insert(p) { q.op = "insert"; q.payload = p; return b; }, upsert(p) { q.op = "upsert"; q.payload = p; return b; },
      update(p) { q.op = "update"; q.payload = p; return b; }, delete() { q.op = "delete"; return b; },
      not() { return b; }, single() { q.single = "single"; return answer(q); }, maybeSingle() { q.single = "maybe"; return answer(q); },
      then(res, rej) { return answer(q).then(res, rej); }
    };
    ["eq", "neq", "in", "is", "like", "ilike", "gte", "lte", "gt", "lt"].forEach(op => { b[op] = function (col, val) { q.filters.push([op, col, val]); return b; }; });
    ["order", "limit", "range"].forEach(op => { b[op] = function () { q.mods.push([op].concat([].slice.call(arguments))); return b; }; });
    return b;
  }
  return { tables, log, client: { from, rpc: () => Promise.resolve({ data: null, error: { message: "no rpc" } }) } };
}

/* ── the world ── */
const OWNER = "aaaaaaaa-0000-4000-8000-000000000001", OTHER = "bbbbbbbb-0000-4000-8000-000000000002";
const NOW = Date.parse("2026-12-17T12:00:00.000Z");
const ADA = { user_id: OWNER, birth_name: "Ada Wynn Lunt", birth_date: "1940-11-12", birth_time: "14:30", birth_place: "Paris, France", current_location: "Leeds", path_focus: "Build", life_details: null };
const REC = (id, user, label, date, time, place, lat, lon, tz, conf, at) => ({ id, user_id: user, label, birth_name: label + " Example", birth_date: date, birth_time: time, place_query: place, place_label: place,
  latitude: lat, longitude: lon, timezone: tz, place_confidence: conf, created_at: at });
function world(sync) {
  return {
    users: [{ id: OWNER, role: "user" }], oracle_sync: [sync], business_profiles: [{ user_id: OWNER, business_name: "Acme Herbs" }],
    birth_records: [
      REC("r1", OWNER, "Sam", "1942-03-04", "08:15", "London", 51.5072, -0.1276, "Europe/London", "exact", "2026-12-01T00:00:00Z"),
      REC("r2", OWNER, "Kit", "1965-07-20", null, "Lyon", 45.764, 4.8357, "Europe/Paris", "exact", "2026-12-02T00:00:00Z"),
      REC("r3", OWNER, "Noor", "1990-01-01", null, "Atlantis", null, null, null, "unresolved", "2026-12-03T00:00:00Z"),
      REC("r9", OTHER, "Zed", "1970-05-05", "10:00", "Rome", 41.9, 12.5, "Europe/Rome", "exact", "2026-12-04T00:00:00Z")],
    model_calls: [], oracle_messages: [], agent_memory: []
  };
}
const ENV = { ANTHROPIC_API_KEY: "sk-check", PLATFORM_DAILY_SPEND_CAP_USD: "1000000", ENABLE_EMAIL_SEQUENCES: "true", MAIL_POSTAL_ADDRESS: "1 Example St" };
const FixedDate = (() => { const D = Date; class F extends D { constructor(...a) { if (a.length) super(...a); else super(NOW); } static now() { return NOW; } } return F; })();
let FETCHES = 0;
async function ask(code, seed, o) {
  o = o || {};
  const db = fakeDb(seed, o.fail);
  let captured = null, modelCalls = 0, chartArg = null;
  class Anthropic { constructor() { this.messages = { create: async (args) => { modelCalls++; if (!captured) captured = args; return { model: "claude-sonnet-5", usage: { input_tokens: 1, output_tokens: 1 }, content: [{ type: "text", text: "a reply" }] }; } }; } }
  const handlers = {}, logs = [];
  const build = o.chartThrows ? () => { throw new Error("chart broke"); } : (d) => { chartArg = d; return CHART.buildOracleChartBlock(d); };
  const ctx = {
    supabase: db.client, require: rq, module: {}, Date: FixedDate, Buffer, URL, setImmediate,
    setTimeout: () => 0, fetch: () => { FETCHES++; throw new Error("no network"); },
    process: { env: Object.assign({}, ENV) },
    console: { log: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")) },
    Anthropic, requireAuth() {}, requireActiveSubscription() {}, aiLimiter() {}, oracleChatLimiter() {},
    buildAgentSystemPrompt: BRAIN_MOD.buildAgentSystemPrompt, useBillingPlans: BRAIN_MOD.useBillingPlans, NO_EMOJI_RULE: BRAIN_MOD.NO_EMOJI_RULE,
    AsyncLocalStorage: require("async_hooks").AsyncLocalStorage,
    decodeHTML: rq("entities").decodeHTML, decodeHTMLAttribute: rq("entities").decodeHTMLAttribute,
    DateTime: rq("luxon").DateTime, encrypt: rq("./lib/apiKeyCrypto").encrypt, decrypt: rq("./lib/apiKeyCrypto").decrypt,
    OWNER_ACCOUNT_ID: rq("./lib/ownerAccount").OWNER_ACCOUNT_ID, computeSynastryAspects: rq("./lib/synastry").computeSynastryAspects,
    buildOracleChartBlock: build, isTestAccount: rq("./lib/testAccounts").isTestAccount,
    youtubeCaps: rq("./lib/youtubeQuota").youtubeCaps, youtubeUnitsToday: rq("./lib/youtubeQuota").youtubeUnitsToday,
    app: { post(p) { handlers[p] = arguments[arguments.length - 1]; }, get() {}, use() {} }
  };
  vm.createContext(ctx);
  vm.runInContext(code, ctx);
  const req = { user: { id: OWNER, role: "user" }, body: Object.assign({ message: "What does my chart say about this year?" }, o.tz !== undefined ? { tz: o.tz } : {}) /* NAMED (Dec 19 2026, MCB): o.tz, the device's zone. BEFORE the message only */, files: [], headers: {} };
  const res = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
  let error = null;
  await handlers["/api/oracle"](req, res, e => { error = e; });
  for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r));
  return { system: (captured ? (Array.isArray(captured.system) ? captured.system.map(function (b) { return b.text; }).join("") : captured.system) : "") /* TF 2026-12-20: the system prompt is two blocks (the cached prefix, the member part), read as one text. BEFORE: captured.system, a string */, modelCalls, chartArg, res, error, logs, db };
}
const blockOf = sys => { const i = sys.indexOf("\nCHART ("); if (i < 0) return ""; const j = sys.indexOf("\n\n", i + 1); return sys.slice(i + 1, j < 0 ? undefined : j); };
const lineOf = (b, start) => (b.split("\n").filter(l => l.indexOf(start) === 0)[0]) || "";

/* ── My Chart's own functions, lifted from mychart.html (its top-level definitions, 4 spaces in) ── */
function myChart() {
  const html = FILES[MC] || "";
  function matchClose(src, i) {   // from an opening { or [ at i, string- and comment-aware
    const open = src[i], close = open === "{" ? "}" : "]"; let d = 0;
    for (let k = i; k < src.length; k++) {
      const c = src[k];
      if (c === "/" && src[k + 1] === "/") { k = src.indexOf("\n", k); continue; }
      if (c === "/" && src[k + 1] === "*") { k = src.indexOf("*/", k) + 1; continue; }
      if (c === "\"" || c === "'" || c === "`") { for (k++; k < src.length && src[k] !== c; k++) if (src[k] === "\\") k++; continue; }
      if (c === open) d++; else if (c === close) { d--; if (!d) return k + 1; }
    }
    return -1;
  }
  function def(name) {
    let m = new RegExp("^    function " + name + "\\(", "m").exec(html);
    if (m) { const b = html.indexOf("{", html.indexOf(")", m.index)); return html.slice(m.index, matchClose(html, b)); }
    m = new RegExp("^    var " + name + "\\s*=\\s*", "m").exec(html);
    if (!m) return null;
    const at = m.index + m[0].length;
    if (html[at] === "{" || html[at] === "[") return html.slice(m.index, matchClose(html, at)) + ";";
    return html.slice(m.index, html.indexOf(";", at) + 1);
  }
  const have = new Map(), queue = ["buildSigilSvg", "houseForLongitude", "mcFullValue", "gregorianToJDN", "mayanFromJdn", "MC_INTERIOR_TITLES", "DT_LIFEMAP"];
  while (queue.length) {
    const n = queue.shift(); if (have.has(n)) continue;
    const d = def(n); if (!d || /\b(document|window)\./.test(d)) continue;   // the page's DOM-bound names: no pure function here needs them
    have.set(n, d);
    (d.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'\\])\/\/[^\n]*/g, "$1").replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, "\"\"").match(/[A-Za-z_$][A-Za-z0-9_$]*/g) || []).forEach(id => { if (!have.has(id)) queue.push(id); });
  }
  const ctx = { Math, Number, String, Array, Object, JSON, isFinite, parseInt, Infinity };
  vm.createContext(ctx);
  // each definition on its own: a page-bound one (a canvas, a listener) fails alone and is not needed by the pure functions
  [...have.values()].sort((a, b) => html.indexOf(a) - html.indexOf(b)).forEach(code => { try { vm.runInContext(code, ctx); } catch (e) { /* page-bound */ } });
  vm.runInContext("this.__mc = { buildSigilSvg, houseForLongitude, mcFullValue, gregorianToJDN, mayanFromJdn, MC_INTERIOR_TITLES, DT_LIFEMAP };", ctx);
  return ctx.__mc;
}
// what My Chart's SVG draws, as the lib's computeSigil gives it
function readSigilSvg(svg) {
  if (!svg) return null;
  const trace = [], axes = [], marks = [];
  const tr = /<g class="mc-tappable" data-mc-type="sigiltrace" data-mc-step="([^"]*)" data-mc-from="([^"]*)" data-mc-to="([^"]*)"><line class="sigil-trace" x1="([^"]+)" y1="([^"]+)" x2="([^"]+)" y2="([^"]+)"/g;
  let m;
  while ((m = tr.exec(svg))) trace.push({ from: m[2], to: m[3], step: m[1], x1: +m[4], y1: +m[5], x2: +m[6], y2: +m[7] });
  const ax = /data-mc-name="(ASC|MC)"[^>]*data-mc-kind="angle"><line class="sigil-axis" x1="([^"]+)" y1="([^"]+)" x2="([^"]+)" y2="([^"]+)"/g;
  while ((m = ax.exec(svg))) axes.push({ key: m[1], x1: +m[2], y1: +m[3], x2: +m[4], y2: +m[5] });
  const fig = svg.slice(svg.indexOf('data-mc-type="sigilfigure"'));
  if (svg.indexOf('data-mc-type="sigilfigure"') >= 0) {
    const mk = /<(polygon|line|circle) class="sigil-figure-mark" (?:points="([^"]+)"|x1="([^"]+)" y1="([^"]+)" x2="([^"]+)" y2="([^"]+)"|cx="([^"]+)" cy="([^"]+)" r="4")/g;
    while ((m = mk.exec(fig))) marks.push(m[1] === "polygon" ? "polygon " + m[2] : m[1] === "line" ? "line " + m[3] + "," + m[4] + " " + m[5] + "," + m[6] : "point " + m[7] + "," + m[8]);
  }
  return { trace, axes, marks, gold: /data-mc-type="sigilfigure">[\s\S]*r="78"/.test(svg) };
}

(async () => {
  console.log("\n══ the route, lifted; the clock fixed at 2026-12-17 12:00 UTC; the model a stub ══");
  if (!LIFTED) { check("POST /api/oracle is found in server.js", false); return finish(); }
  const MCF = myChart();
  const A = await ask(LIFTED, world(ADA));
  const block = blockOf(A.system), d = A.chartArg || {};
  check("the route answers with the stubbed reply (no error)", !A.error && A.res.statusCode === 200 && A.modelCalls === 1, A.error && (A.error.stack || A.error).toString().slice(0, 300));

  console.log("\n══ C1. the block ══");
  const iN = A.system.indexOf("\n\nNATAL CHART ("), iC = A.system.indexOf("\nCHART ("), iE = A.system.indexOf("LIVE STATE OF THE SEEKER'S ENTERPRISE");
  check("C1. the CHART block is in the prompt, after NATAL CHART and before the enterprise state", iN > 0 && iC > iN && (iE < 0 || iC < iE), J([iN, iC, iE]));

  console.log("\n══ C2. the Divine Triangle blueprint, as My Chart labels it ══");
  const bp = d.systems && d.systems.divineTriangleBlueprint;
  const wantLines = bp ? bp.lines.map(l => l.id + " " + l.letter.toUpperCase() + " " + (l.ordinal === l.reduced ? String(l.reduced) : l.ordinal + "/" + l.reduced) + " " + l.ageRange) : [];
  check("C2a. the 9 lines: letter, value (ordinal/reduced, My Chart's form) and ages, AB to IA", !!bp && wantLines.length === 9 && bp.lines.every(l => l.ordinal > 0) &&
    lineOf(block, "Divine Triangle blueprint (My Chart's figure): lines (letter value, ages): ") === "Divine Triangle blueprint (My Chart's figure): lines (letter value, ages): " + wantLines.join("; ") + ".", lineOf(block, "Divine Triangle blueprint"));
  const T_ = MCF.MC_INTERIOR_TITLES, SQ = MCF.DT_LIFEMAP && MCF.DT_LIFEMAP.squares, mf = o => MCF.mcFullValue(o, "?").display;
  check("C2b. the interior with My Chart's titles and values (" + (T_ ? [T_.AD, T_.DG, T_.AG].join(", ") : "?") + ")", !!bp && !!T_ &&
    lineOf(block, "Interior: ") === "Interior: " + T_.AD + " " + mf(bp.interior.AD) + ", " + T_.DG + " " + mf(bp.interior.DG) + ", " + T_.AG + " " + mf(bp.interior.AG) + ".", lineOf(block, "Interior: "));
  const lifeLesson = bp ? mf(bp.centers.triangle) : null;
  check("C2c. the four centres with My Chart's titles and values; the centre is Your Life Lesson " + lifeLesson + " (My Chart's mcFullValue), 37/1 for the test seeker", !!bp && !!SQ && lifeLesson === "37/1" &&
    lineOf(block, "Centres: ") === "Centres: " + SQ.youth.title + " " + mf(bp.centers.youth) + ", " + SQ.power.title + " " + mf(bp.centers.power) + ", " + SQ.wisdom.title + " " + mf(bp.centers.wisdom) + ", Your Life Lesson " + lifeLesson + " (the triangle's centre).",
    lineOf(block, "Centres: "));
  const numBlock = A.system.slice(A.system.indexOf("NUMEROLOGICAL SIGNATURE"), iN);
  check("C2d. the numerology block no longer calls the simple triangle \"Divine Triangle\" (its apex 4 read as the centre)", numBlock.length > 0 && numBlock.indexOf("Divine Triangle") === -1, numBlock.match(/[^\n]*Divine Triangle[^\n]*/));

  console.log("\n══ C3. the processes ══");
  const procWant = (list) => list.map(m => m.lineId + " " + m.results.slice().sort((a, b) => a.age - b.age).map(r => r.age + "=" + mf(r.type)).join(" ")).join("; ");
  const pr = bp && bp.processes;
  check("C3a. the 9 Major Process lines, every age and experience (sorted by age, My Chart's values)", !!pr && pr.major.length === 9 && pr.major.every(m => m.results.length === 6) &&
    lineOf(block, "Major Process (age=experience): ") === "Major Process (age=experience): " + procWant(pr.major) + ".", lineOf(block, "Major Process"));
  check("C3b. the 9 Minor Process lines, every age and experience", !!pr && pr.minor.length === 9 &&
    lineOf(block, "Minor Process (age=experience): ") === "Minor Process (age=experience): " + procWant(pr.minor) + ".", lineOf(block, "Minor Process"));

  console.log("\n══ C4. the simple birth-date triangle, named apart ══");
  check("C4. base 11-3-5, second row 5-8, apex 4, the inclusion table and karmic lessons 6, 8, 9, said NOT to be the Life Lesson",
    lineOf(block, "Simple birth-date triangle") === "Simple birth-date triangle (a separate figure; its apex is NOT the Life Lesson): Base (Month · Day · Year) 11-3-5, Second Row 5-8, Apex 4; Inclusion Table 1:2 2:1 3:2 4:1 5:4 6:0 7:1 8:0 9:0; Karmic Lessons 6, 8, 9.",
    lineOf(block, "Simple birth-date triangle"));

  console.log("\n══ C5. houses, rulers, retrograde ══");
  const natal = d.natal, planets = natal ? natal.planets : [];
  const houses = planets.map(p => p.name + " " + MCF.houseForLongitude(natal.houses, p.longitude));
  check("C5a. each planet's house equals My Chart's houseForLongitude (" + houses.join(", ") + ")", !!natal && planets.length === 10 && lineOf(block, "Planet houses (whole sign): ") === "Planet houses (whole sign): " + houses.join(", ") + ".", lineOf(block, "Planet houses"));
  const RUL = { Aries: "Mars", Taurus: "Venus", Gemini: "Mercury", Cancer: "Moon", Leo: "Sun", Virgo: "Mercury", Libra: "Venus", Scorpio: "Mars/Pluto", Sagittarius: "Jupiter", Capricorn: "Saturn", Aquarius: "Saturn/Uranus", Pisces: "Jupiter/Neptune" };
  check("C5b. the 12 house rulers (traditional/modern)", !!natal && lineOf(block, "House rulers: ") === "House rulers: " + natal.houses.map(h => h.house + " " + h.sign + " " + RUL[h.sign]).join("; ") + ".", lineOf(block, "House rulers"));
  check("C5c. the chart ruler: the Ascendant's (Aquarius) traditional ruler Saturn, then the modern Uranus, each with sign and house", lineOf(block, "Chart ruler: ") === "Chart ruler: Saturn in Taurus H4 (modern co-ruler Uranus in Taurus H4).", lineOf(block, "Chart ruler"));
  const retro = planets.filter(p => p.retrograde === true).map(p => p.name);
  check("C5d. the retrograde flags (" + retro.join(", ") + ")", retro.length > 0 && lineOf(block, "Retrograde at birth: ") === "Retrograde at birth: " + retro.join(", ") + ".", lineOf(block, "Retrograde"));

  console.log("\n══ C6. aspects ══");
  const sep = (a, b) => { const x = Math.abs(((a % 360) + 360) % 360 - ((b % 360) + 360) % 360); return x > 180 ? 360 - x : x; };
  const firstAspect = (a, b, orbFix) => { for (const k of ASPECTS) { const o = Math.abs(sep(a, b) - k.angle); if (o <= (orbFix === undefined ? k.orb : orbFix)) return [k.name, o]; } return null; };
  const ptsA = natal ? planets.map(p => [p.name, p.longitude]).concat([["ASC", natal.ascendant.longitude], ["MC", natal.midheaven.longitude]]) : [];
  const wantAsp = [];
  for (let i = 0; i < ptsA.length; i++) for (let j = i + 1; j < ptsA.length; j++) { const a = firstAspect(ptsA[i][1], ptsA[j][1]); if (a) wantAsp.push(ptsA[i][0] + " " + a[0] + " " + ptsA[j][0] + " " + (Math.round(a[1] * 100) / 100).toFixed(2)); }
  const aspLine = lineOf(block, "Aspects (");
  check("C6. every major aspect among the 10 planets, ASC and MC with lib/synastry's orbs, and no other (" + wantAsp.length + ")", wantAsp.length > 5 && wantAsp.some(x => /ASC|MC/.test(x)) &&
    aspLine === "Aspects (orb in degrees; orbs conjunction and opposition 8, square and trine 7, sextile 5): " + wantAsp.join("; ") + "." &&
    ASPECTS.map(a => a.orb).join() === "8,5,7,7,8", aspLine.slice(0, 300));

  console.log("\n══ C7. nodes and Lilith ══");
  const nl = natal ? CHART.meanNodeAndLilith(natal.utc) : null;
  const sd = lon => { const w = ((lon % 360) + 360) % 360, i = Math.floor(w / 30); return ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"][i] + " " + (Math.round((w - i * 30) * 10) / 10).toFixed(1); };
  const hh = lon => " H" + MCF.houseForLongitude(natal.houses, lon);
  check("C7a. the mean North and South Nodes and the mean Black Moon Lilith, with sign, degree and house", !!nl && lineOf(block, "Mean North Node ") ===
    "Mean North Node " + sd(nl.northNode) + hh(nl.northNode) + ", South Node " + sd(nl.southNode) + hh(nl.southNode) + ", mean Black Moon Lilith " + sd(nl.lilith) + hh(nl.lilith) + ".", lineOf(block, "Mean North Node"));
  let nodeGap = null, lilGap = null;
  try {
    let ev = Astronomy.SearchMoonNode(new Date(Date.parse(natal.utc) - 20 * 86400000));
    while (ev.kind !== Astronomy.NodeEventKind.Ascending) ev = Astronomy.NextMoonNode(ev);
    nodeGap = sep(CHART.meanNodeAndLilith(ev.time.date.toISOString()).northNode, Astronomy.EclipticGeoMoon(ev.time).lon);
    let ap = Astronomy.SearchLunarApsis(new Date(Date.parse(natal.utc) - 20 * 86400000));
    while (ap.kind !== Astronomy.ApsisKind.Apocenter) ap = Astronomy.NextLunarApsis(ap);
    lilGap = sep(CHART.meanNodeAndLilith(ap.time.date.toISOString()).lilith, Astronomy.EclipticGeoMoon(ap.time).lon);
  } catch (e) { nodeGap = "error " + e.message; }
  check("C7b. the mean node is within 2 degrees of the Moon at its next ascending crossing (astronomy-engine: " + (typeof nodeGap === "number" ? nodeGap.toFixed(2) : nodeGap) + "); mean Lilith within 35 of the Moon at its next apogee (" + (typeof lilGap === "number" ? lilGap.toFixed(1) : lilGap) + ")",
    typeof nodeGap === "number" && nodeGap <= 2 && typeof lilGap === "number" && lilGap <= 35);
  /* NAMED (Dec 19 2026, MC): BEFORE check("C7c. Chiron is not given (the code has no ephemeris for it)", A.system.indexOf("Chiron") === -1);
     AFTER Chiron is given from NASA JPL data (lib/chiron.js on lib/data/chiron.json): the line is rebuilt here from the table and
     this check's own aspect search, and the table's value at the seeker's birth is held to the Horizons value (a fixture,
     scripts/checkMyChartPlus.jpl.json, fetched once; no network here). */
  const JPL = JSON.parse(fs.readFileSync(path.join(__dirname, "checkMyChartPlus.jpl.json"), "utf8"));
  const CHI = rq("./lib/chiron");
  const birthIso = natal ? new Date(natal.utc).toISOString() : "";
  const jplA = JPL.seekers.filter(x => x.utc === birthIso)[0];
  const posA = natal ? CHI.chironPosition(birthIso) : null;
  let wantCh = null;
  if (posA) {
    const chAsp = ptsA.map(t => { const a = firstAspect(posA.longitude, t[1]); return a ? [a[1], a[0] + " " + t[0] + " " + (Math.round(a[1] * 100) / 100).toFixed(2)] : null; }).filter(Boolean).sort((x, y) => x[0] - y[0]);
    const nowP = CHI.chironPosition(NOW), ret = CHI.chironForChart(natal, NOW).return;
    wantCh = "Chiron (NASA JPL Horizons): " + sd(posA.longitude) + hh(posA.longitude) + (CHI.chironRetrograde(birthIso) ? " R" : "") + "; aspects " + (chAsp.length ? chAsp.map(x => x[1]).join(", ") : "none") +
      "; Chiron now " + sd(nowP.longitude) + (CHI.chironRetrograde(NOW) ? " R" : "") + ", transiting" + hh(nowP.longitude) + "; return " + ret.passes.map(x => x.slice(0, 10)).join(", ") + " (age " + ret.age + ").";
  }
  check("C7c. Chiron from NASA JPL data: the table at the seeker's birth is within 0.01 degree of Horizons (" + (posA && jplA ? Math.abs(posA.longitude - jplA.lon).toFixed(5) : "?") + "), and the line gives its sign, degree, house, aspects (lib/synastry's orbs), Chiron now and the return",
    !!posA && !!jplA && Math.abs(posA.longitude - jplA.lon) < 0.01 && lineOf(block, "Chiron (NASA JPL Horizons): ") === wantCh, J([lineOf(block, "Chiron"), wantCh]));
  const OLD = await ask(LIFTED, world(Object.assign({}, ADA, { birth_date: "1899-06-01" })));
  check("C7d. born before 1900 (outside the JPL table), Chiron is said unavailable, never guessed", lineOf(blockOf(OLD.system), "Chiron") === "Chiron: unavailable (the NASA JPL table covers 1900-2100). Do not guess it.", lineOf(blockOf(OLD.system), "Chiron"));

  /* NAMED (Dec 19 2026, MC): C17, the next 30 days. BEFORE none. The moons and the solstice are found here with astronomy-engine's
     own searches; the line must name each, with the seeker's house. */
  console.log("\n══ C17. the next 30 days ══");
  const SC = rq("./lib/skyCalendar"), ah = SC.skyCalendar(NOW, 30, "UTC"), aheadLine = lineOf(block, "Next 30 days (UTC): ");
  const ownMoons = [];
  [[0, "New"], [180, "Full"]].forEach(([deg, nm]) => { let t = new Date(NOW); for (;;) { const ev = Astronomy.SearchMoonPhase(deg, t, 40); if (!ev || ev.date.getTime() >= NOW + 30 * 86400000) break;
    const lon = Astronomy.Ecliptic(Astronomy.GeoVector(Astronomy.Body.Moon, ev.date, true)).elon; ownMoons.push([ev.date.getTime(), nm + " " + ev.date.toISOString().slice(0, 10) + " " + sd(lon) + hh(lon)]); t = new Date(ev.date.getTime() + 86400000); } });
  ownMoons.sort((x, y) => x[0] - y[0]);
  const sol = Astronomy.Seasons(2026).dec_solstice.date.toISOString().slice(0, 10);
  check("C17a. the moons in the next 30 days, as astronomy-engine finds them, each with sign, degree and the seeker's house (" + ownMoons.map(x => x[1]).join(", ") + ")",
    ownMoons.length >= 2 && aheadLine.indexOf("; moons " + ownMoons.map(x => x[1]).join(", ") + "; ") > 0, aheadLine.slice(0, 400));
  check("C17b. the December solstice (" + sol + "), every station and retrograde period, and the number portals (1/1, 1/11) are named",
    aheadLine.indexOf("; seasons December solstice " + sol + ";") > 0 && ah.stations.every(x => aheadLine.indexOf(x.body + " " + (x.kind === "retrograde" ? "R" : "D") + " " + x.at.slice(0, 10)) > 0) &&
    ah.retrogrades.length > 0 && ah.retrogrades.every(p => aheadLine.indexOf(p.body + " " + p.start.slice(0, 10) + " to " + p.end.slice(0, 10)) > 0) &&
    aheadLine.indexOf("1/1 portal 2027-01-01 (universal 4)") > 0 && aheadLine.indexOf("1/11 portal 2027-01-11 (universal 5)") > 0, aheadLine.slice(0, 500));

  /* NAMED (Dec 19 2026, MCB): C17c and C17d, the member's time zone. BEFORE none. Pacific/Kiritimati (UTC+14) moves an evening (UTC)
     event to the next calendar day, so the zone's dates differ from the UTC ones. */
  const KZ = "Pacific/Kiritimati", KA = await ask(LIFTED, world(ADA), { tz: KZ }), kLine = lineOf(blockOf(KA.system), "Next 30 days (" + KZ + "): ");
  const kAhead = SC.skyCalendar(NOW, 30, KZ), kDay = iso => rq("luxon").DateTime.fromISO(iso, { zone: KZ }).toISODate();
  const kMoons = kAhead.moons.map(m => (m.kind === "full" ? "Full " : "New ") + kDay(m.at) + " " + m.sign);
  const kShifted = kAhead.moons.concat(kAhead.stations).filter(x => kDay(x.at) !== x.at.slice(0, 10)).length;
  check("C17c. a valid zone sent with the question (" + KZ + ") names the line and dates it by the member's calendar day (" + kMoons.join(", ") + "; " + kShifted + " event(s) on another day than in UTC), the portals by that day",
    !!kLine && kShifted > 0 && kMoons.every(m => kLine.indexOf(m) > 0) && kAhead.stations.every(x => kLine.indexOf(x.body + " " + (x.kind === "retrograde" ? "R" : "D") + " " + kDay(x.at)) > 0) &&
    kAhead.portals.every(p => kLine.indexOf(p.name + " " + p.date) > 0), (lineOf(blockOf(KA.system), "Next 30 days") || "").slice(0, 300));
  const BAD = await ask(LIFTED, world(ADA), { tz: "Mars/Olympus_Mons" }), LONG = await ask(LIFTED, world(ADA), { tz: "Europe/London" + "x".repeat(60) });
  check("C17d. an invalid zone, one over 64 characters, or none at all is UTC (as GET /api/oracle/sky): the line says (UTC)",
    !!lineOf(blockOf(BAD.system), "Next 30 days (UTC): ") && !!lineOf(blockOf(LONG.system), "Next 30 days (UTC): ") && !!aheadLine, J([lineOf(blockOf(BAD.system), "Next 30 days").slice(0, 60), lineOf(blockOf(LONG.system), "Next 30 days").slice(0, 60)]));

  console.log("\n══ C8. balance ══");
  const el = [0, 0, 0, 0], mo = [0, 0, 0];
  planets.forEach(p => { const i = Math.floor(p.longitude / 30); el[i % 4]++; mo[i % 3]++; });
  check("C8. the element and modality balance of the 10 planets", lineOf(block, "Balance of the 10 planets: ") === "Balance of the 10 planets: Fire " + el[0] + ", Earth " + el[1] + ", Air " + el[2] + ", Water " + el[3] + "; Cardinal " + mo[0] + ", Fixed " + mo[1] + ", Mutable " + mo[2] + ".", lineOf(block, "Balance"));

  console.log("\n══ C9. the sigil, against My Chart's buildSigilSvg ══");
  const lp = d.lifePath;
  const same = (n, lpx) => { const mine = readSigilSvg(MCF.buildSigilSvg(n, lpx)), lib = CHART.computeSigil(n, lpx);
    return !!mine && !!lib && J(mine.trace) === J(lib.trace) && J(mine.axes) === J(lib.axes) && J(mine.marks) === J(lib.figure ? lib.figure.marks : []) && mine.gold === !!(lib.figure && lib.figure.master); };
  const mineA = readSigilSvg(MCF.buildSigilSvg(natal, lp));
  check("C9a. the seeker's sigil (Life Path " + lp + "): the same trace (from, to, step, coordinates), axes and figure as My Chart draws", same(natal, lp) && mineA.trace.length === 6 && mineA.axes.length === 2,
    J([mineA && mineA.trace.slice(0, 2), CHART.computeSigil(natal, lp).trace.slice(0, 2)]));
  const lps = [1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 22, 33], off = lps.filter(x => !same(natal, x));
  check("C9b. and for every Life Path 1-9, 11, 22, 33 (the figure's shape, master numbers in gold)", off.length === 0, J(off));
  check("C9c. the sigil's line names the Chaldean trace, the axes and the figure", lineOf(block, "Sigil (My Chart's): ") ===
    "Sigil (My Chart's): the trace in Chaldean order Saturn > Jupiter > Mars > Sun > Venus > Mercury > Moon (slowest to fastest; Uranus, Neptune and Pluto plotted, not traced); ASC and MC axes drawn; at its centre a single point from Life Path 1.", lineOf(block, "Sigil"));

  console.log("\n══ C10. the Tzolk'in, against My Chart's ══");
  const tzM = MCF.mayanFromJdn(MCF.gregorianToJDN(1940, 11, 12)).tzolkin, tzL = CHART.computeTzolkin("1940-11-12");
  const tzAll = ["1900-01-01", "1969-07-20", "2000-02-29", "2012-12-21", "2026-12-17"].filter(x => { const [y, m, dd] = x.split("-").map(Number), a = MCF.mayanFromJdn(MCF.gregorianToJDN(y, m, dd)).tzolkin, b = CHART.computeTzolkin(x); return !(a.name === b.daySign && a.number === b.tone && a.kin === b.kin); });
  check("C10. the seeker's Tzolk'in equals My Chart's (" + tzM.number + " " + tzM.name + " · Kin " + tzM.kin + "), and so do five other dates", tzL && tzM.name === tzL.daySign && tzM.number === tzL.tone && tzM.kin === tzL.kin && tzAll.length === 0 &&
    lineOf(block, "Tzolk'in (My Chart's): ") === "Tzolk'in (My Chart's): " + tzM.number + " " + tzM.name + " · Kin " + tzM.kin + ".", J([lineOf(block, "Tzolk'in"), tzAll]));

  console.log("\n══ C11. the name values ══");
  check("C11a. Hebrew, Greek and Arabic each have their own line; none saved for the test seeker says so",
    lineOf(block, "Hebrew name: ") === "Hebrew name: gematria not given (no Hebrew name saved); mispar gadol not given (no Hebrew name saved)." &&
    lineOf(block, "Greek name (isopsephy): ") === "Greek name (isopsephy): not given (no Greek name saved)." && lineOf(block, "Arabic name (abjad): ") === "Arabic name (abjad): not given (no Arabic name saved).");
  const N = await ask(LIFTED, world(Object.assign({}, ADA, { birth_name_hebrew: "עדה", birth_name_greek: "Αδα", birth_name_arabic: "عادة" })));
  const nb = blockOf(N.system), ns = (N.chartArg || {}).systems || {};
  const val = o => o && o.available ? "total " + o.total + ", reduced " + o.reduced : null;
  check("C11b. with the three names saved, each line gives its total and reduced value as computed (" + [val(ns.hebrewGematria), val(ns.isopsephy), val(ns.abjad)].join("; ") + ")",
    !!val(ns.hebrewGematria) && !!val(ns.misparGadol) && !!val(ns.isopsephy) && !!val(ns.abjad) &&
    lineOf(nb, "Hebrew name: ") === "Hebrew name: gematria " + val(ns.hebrewGematria) + "; mispar gadol " + val(ns.misparGadol) + "." &&
    lineOf(nb, "Greek name (isopsephy): ") === "Greek name (isopsephy): " + val(ns.isopsephy) + "." && lineOf(nb, "Arabic name (abjad): ") === "Arabic name (abjad): " + val(ns.abjad) + ".",
    J([lineOf(nb, "Hebrew"), lineOf(nb, "Greek"), lineOf(nb, "Arabic")]));

  console.log("\n══ C12. today's Moon and the transits ══");
  const ang = Astronomy.MoonPhase(new Date(NOW));
  const phase = ang <= 8 || ang >= 352 ? "New Moon" : Math.abs(ang - 90) <= 8 ? "First Quarter" : Math.abs(ang - 180) <= 8 ? "Full Moon" : Math.abs(ang - 270) <= 8 ? "Last Quarter" :
    ang < 90 ? "Waxing Crescent" : ang < 180 ? "Waxing Gibbous" : ang < 270 ? "Waning Gibbous" : "Waning Crescent";
  const lit = Math.round(Astronomy.Illumination(Astronomy.Body.Moon, new Date(NOW)).phase_fraction * 100);
  const moonLon = Astronomy.EclipticGeoMoon(Astronomy.MakeTime(new Date(NOW))).lon;
  check("C12a. today's Moon: " + phase + ", " + lit + "% lit (GET /api/moon's names and bounds), and its sign", lineOf(block, "Moon today: ").indexOf("Moon today: " + phase + ", " + lit + "% lit, in " + sd(moonLon).split(" ")[0]) === 0, lineOf(block, "Moon today"));
  // NAMED (Dec 17 2026, OB): moonPhaseNameOf, shared by GET /api/moon and the CHART block, names every phase angle as GET /api/moon did
  const phaseOf = x => x <= 8 || x >= 352 ? "New Moon" : Math.abs(x - 90) <= 8 ? "First Quarter" : Math.abs(x - 180) <= 8 ? "Full Moon" : Math.abs(x - 270) <= 8 ? "Last Quarter" :
    x < 90 ? "Waxing Crescent" : x < 180 ? "Waxing Gibbous" : x < 270 ? "Waning Gibbous" : "Waning Crescent";
  let mpn = null; try { const at = SRC.indexOf("function moonPhaseNameOf("); const c = {}; vm.runInNewContext(SRC.slice(at, s.braceMatch(SRC, SRC.indexOf("{", at)) + 1) + "\nthis.f = moonPhaseNameOf;", c); mpn = c.f; } catch (e) { mpn = null; }
  const badAngles = []; for (let x = 0; x < 360; x += 0.5) if (!mpn || mpn(x) !== phaseOf(x)) badAngles.push(x);
  check("C12c. the shared moonPhaseNameOf names every angle (each half degree) with GET /api/moon's eight names and bounds, and GET /api/moon uses it", !!mpn && badAngles.length === 0 &&
    /app\.get\("\/api\/moon"[\s\S]{0,4000}?var phaseName = moonPhaseNameOf\(phaseAngle\);/.test(SRC), J(badAngles.slice(0, 8)));
  const sky = d.sky && d.sky.planets || [];
  const wantTr = [];
  sky.filter(p => ["Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"].indexOf(p.name) !== -1).forEach(p => ptsA.forEach(t => { const a = firstAspect(p.longitude, t[1], 2); if (a) wantTr.push([a[1], p.name + (p.retrograde ? " (R)" : "") + " " + a[0] + " natal " + t[0] + " " + (Math.round(a[1] * 100) / 100).toFixed(2)]); }));
  wantTr.sort((x, y) => x[0] - y[0]);
  const trLine = lineOf(block, "Transits now ");
  check("C12b. every transit of Jupiter to Pluto to the natal planets and angles within 2 degrees, tightest first, and the sky now (" + wantTr.length + ")", sky.length === 10 &&
    trLine.indexOf("Transits now (Jupiter to Pluto, orb up to 2): " + (wantTr.length ? wantTr.map(x => x[1]).join("; ") : "none") + ". Sky now: ") === 0 && sky.every(p => trLine.indexOf(p.name + " " + sd(p.longitude)) > 0), trLine.slice(0, 300));

  console.log("\n══ C13. saved partners ══");
  const syn = rq("./lib/synastry").computeSynastryAspects;
  const top3 = (rec) => { const pd = rec.timeKnown, s3 = rec.synastry; return s3.aspects.slice(0, 3).map(a => a.from.planet + " " + a.aspect + " their " + a.to.planet + " " + (Math.round(a.orb * 100) / 100).toFixed(2) + (a.uncertain ? " (Moon uncertain)" : "")).join(", "); };
  const P = d.partners || [];
  const pLine = lineOf(block, "Saved partners");
  const sam = P.filter(p => p.label === "Sam")[0], kit = P.filter(p => p.label === "Kit")[0];
  check("C13a. the seeker's own saved records only (not another account's), newest first: Noor, Kit, Sam", J(P.map(p => p.label)) === J(["Noor", "Kit", "Sam"]) && pLine.indexOf("Zed") === -1, J(P.map(p => p.label)));
  check("C13b. each partner's 3 tightest aspects (lib/synastry's order), the time-unknown one marked, the unresolved one said so",
    !!sam && !!kit && sam.synastry.aspects.length > 3 && pLine === "Saved partners (synastry, the seeker's planet first, tightest 3): Noor: no chart (birth place not resolved); Kit (birth time unknown): " + top3(kit) + "; Sam: " + top3(sam) + ".", pLine.slice(0, 400));
  const F = await ask(LIFTED, world(ADA), { fail: q => q.table === "birth_records" ? { message: "the read failed" } : null });
  check("C13c. a failed read of the saved records is said as unread, never as none", lineOf(blockOf(F.system), "Saved partners") === "Saved partners: could not be read just now. Do not guess them." && !F.error, lineOf(blockOf(F.system), "Saved partners"));

  console.log("\n══ C14. no birth time ══");
  const NT = await ask(LIFTED, world(Object.assign({}, ADA, { birth_time: null })));
  const nt = blockOf(NT.system);
  check("C14a. no houses, planet houses, house rulers, angles or chart ruler; said once", nt.length > 0 && !/Planet houses|House rulers|Chart ruler|\bASC\b|\bMC\b| H\d/.test(nt) &&
    lineOf(nt, "No birth time: ") === "No birth time: no houses, planet houses, house rulers, angles or chart ruler (see NOON DEFAULT above).", nt.match(/[^\n]*(Planet houses|House rulers|Chart ruler|ASC| H\d)[^\n]*/));
  check("C14b. the NOON DEFAULT warning is kept, and every Moon aspect is marked uncertain", /NOON DEFAULT/.test(NT.system) &&
    lineOf(nt, "Aspects (").split("; ").filter(x => / Moon /.test(" " + x + " ")).every(x => /\(Moon uncertain\)/.test(x)) && / Moon /.test(lineOf(nt, "Aspects (")), lineOf(nt, "Aspects (").slice(0, 300));

  console.log("\n══ C15. a failure of the block ══");
  const X = await ask(LIFTED, world(ADA), { chartThrows: true });
  check("C15. a CHART that throws is said as unread, and the reply still comes", !X.error && X.res.statusCode === 200 && X.modelCalls === 1 &&
    X.system.indexOf("\n\nCHART: could not be read just now. Do not infer,") > 0, X.error && String(X.error));

  console.log("\n══ C16. no model call, and the size ══");
  check("C16a. no model call left the process: every call went to the stub, and nothing was fetched", FETCHES === 0 && [A, N, F, NT, X].every(r => r.modelCalls === 1), FETCHES);
  if (BEFORE_SRC) {
    const B = await ask(liftRoute(BEFORE_SRC), world(ADA));
    const add = A.system.length - B.system.length;
    console.log("    info  the test seeker's system prompt: before " + B.system.length + " characters, after " + A.system.length + " (+" + add + "); the CHART block " + block.length +
      "; at 4 characters a token about " + Math.round(add / 4) + " tokens added (about " + Math.round(add / 3) + " at 3, for figure-dense text)");
    // NAMED (Dec 19 2026, MC): the Chiron and next-30-days lines, measured for the report
    const mcAdd = lineOf(block, "Chiron").length + lineOf(block, "Next 30 days").length + 2;
    console.log("    info  MC adds " + mcAdd + " characters for the test seeker (Chiron " + lineOf(block, "Chiron").length + ", next 30 days " + lineOf(block, "Next 30 days").length + ", 2 newlines); the block without them " + (block.length - mcAdd));
    // NAMED (Dec 19 2026, MC): BEFORE "under 4,500 characters" (block.length < 4500); AFTER under 5,200 (Chiron and the next 30 days add about 560)
    check("C16b. the CHART block stays compact (under 5,200 characters for the test seeker, " + block.length + ")", block.length > 0 && block.length < 5200);
  } else check("C16b. the prompt before OB (" + BEFORE_REV + ":server.js) can be read for its size", false);
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
