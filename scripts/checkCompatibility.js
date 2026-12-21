"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkCompatibility.js — PID 2026-12-20: COMPATIBILITY BETWEEN MEMBERS. BEFORE: none.
   No database, no network, NO MODEL CALL (the model is a stub that counts its calls). MUTATE=<name> or all.
     1  the score is code: the synastry engine's aspects, 0-100 overall and five 0-100 sub-scores, the same twice, the
        rising signs only with both birth times (and said so), a trine scores above a square
     2  the prompt: the TF identity core first, then confidentiality; chart summaries marked as data; no birth date,
        time or place anywhere in it
     3  the reading: fenced or wrapped JSON read; a date or time in a reply removed; turned to the viewer's side
     4  the routes: requireAuth, the active-member check and aiLimiter in front; a free or hidden other member refused;
        a closed card answers "has not opened compatibility readings"; missing birth data answers a note (and no model
        call); one model call, saved with the chart hash, reused with no call until either chart changes; a failed
        reading saves nothing; before migration 230 the reading is still made
     5  the server wiring: the chart from oracle_sync through computeNatalChart, callAnthropicText (the spend caps), the
        core passed in
   ═══════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");

const SERVER = "@server.js", LIB = "@lib/compat.js", SYN = "@lib/synastry.js";
const FE_ID = "scripts/bf-bizforce-id.js";   // PID 2026-12-20: the screen (section 6)
const MUTATIONS = {
  "trine-low": [[LIB, "var ASPECT_BASE = { trine: 94, sextile: 86, conjunction: 80, opposition: 56, square: 38 };", "var ASPECT_BASE = { trine: 30, sextile: 86, conjunction: 80, opposition: 56, square: 38 };"]],
  "rising-without-time": [[LIB, "function risingOf(chart) { return chart && chart.timeKnown && chart.ascendant", "function risingOf(chart) { return chart && chart.ascendant"]],
  "no-element-balance": [[LIB, "[rising, 0.14], [el, 0.18], [mo, 0.12]", "[rising, 0.14], [null, 0.18], [mo, 0.12]"]],
  "communication-mars": [[LIB, "communication: mean([both(syn, synBA, A, B, \"Mercury\", \"Mercury\"), both(syn, synBA, A, B, \"Mercury\", \"Moon\")]),", "communication: mean([both(syn, synBA, A, B, \"Mars\", \"Mars\")]),"]],
  "score-unrounded": [[LIB, "function round(n) { return Math.max(0, Math.min(100, Math.round(n))); }", "function round(n) { return n * 1.7; }"]],
  "core-missing": [[LIB, "return core.TERMAXIMUS_IDENTITY_CORE + \"\\n\\n\" + core.TERMAXIMUS_CONFIDENTIALITY + \"\\n\\n\" +", "return core.TERMAXIMUS_CONFIDENTIALITY + \"\\n\\n\" +"]],
  "summaries-unmarked": [[LIB, "    core.markData(\"chart summaries\", summaryLines(", "    (function (l, t) { return t; })(\"chart summaries\", summaryLines("]],
  "degrees-precise": [[LIB, "degree: Math.floor(Number(p.degree) || 0) }", "degree: p.degree, longitude: p.longitude, date: chart.birthDate }"]],
  "no-date-scrub": [[LIB, ".replace(DATEISH, \"\")", ""]],
  "viewer-side-wrong": [[LIB, "var you = viewerIsA ? \"a\" : \"b\", them = viewerIsA ? \"b\" : \"a\";", "var you = \"a\", them = \"b\";"]],
  "no-auth": [[LIB, "app.post(\"/api/compat/:userId\", deps.requireAuth, deps.requireActiveSubscription, deps.aiLimiter,", "app.post(\"/api/compat/:userId\", deps.requireActiveSubscription, deps.aiLimiter,"]],
  "no-limiter": [[LIB, "deps.requireActiveSubscription, deps.aiLimiter, async function", "deps.requireActiveSubscription, async function"]],
  "get-no-member-gate": [[LIB, "app.get(\"/api/compat/:userId\", deps.requireAuth, deps.requireActiveSubscription,", "app.get(\"/api/compat/:userId\", deps.requireAuth,"]],
  "free-other-allowed": [[LIB, "if (!plan || plan.active !== true || !(await deps.pagePublic(them)))", "if (!(await deps.pagePublic(them)))"]],
  "closed-ignored": [[LIB, "    if (open === false) return { status: 200, body: { available: false, reason: \"closed\",", "    if (false) return { status: 200, body: { available: false, reason: \"closed\","]],
  "cache-ignored": [[LIB, "      var saved = await readSaved(p.pair, p.hash);\n      if (saved) return res.json(answer(p, saved.reading, true));", "      var saved = null;"]],
  "cache-ignores-hash": [[LIB, "if (r.error || !r.data || r.data.chart_hash !== hash) return null;", "if (r.error || !r.data) return null;"]],
  "pair-unordered": [[LIB, "function pairOf(x, y) { return x < y ?", "function pairOf(x, y) { return true ?"]],
  "bad-reading-saved": [[LIB, "      if (!reading) return res.status(502)", "      if (!reading) reading = { verdict: {}, a: {}, b: {}, communicate: [], clash: [], resolve: [], work_together: [] };\n      if (false) return res.status(502)"]],
  "get-calls-model": [[LIB, "      return res.json(answer(p, saved ? saved.reading : null, !!saved));", "      var o2 = await deps.callModel(\"x\", p.me); return res.json(answer(p, parseReading(o2 && o2.text), false));"]],
  "server-not-spend-capped": [[SERVER, "return callAnthropicText(prompt, 1800, userId, undefined, { agent_type: \"oracle\", route: \"POST /api/compat/:userId\" });", "return new Anthropic().messages.create({ model: \"x\", max_tokens: 1800, messages: [{ role: \"user\", content: prompt }] });"]],
  // PID 2026-12-20: the screen (section 6)
  "fe-none-open": [["scripts/bf-bizforce-id.js", "(i === 0 ? \" open\" : \"\")", "\"\""]],
  "fe-four-bars": [["scripts/bf-bizforce-id.js", "[\"communication\", \"trust\", \"money\", \"drive\", \"decisions\"].map(", "[\"communication\", \"trust\", \"money\", \"drive\"].map("]],
  "fe-no-ask": [["scripts/bf-bizforce-id.js", "'<a class=\"bfc-ask\" href=\"/oracle.html?ask='", "'<a class=\"bfc-ask\" href=\"/oracle.html?q='"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIB, SYN, FE_ID]);
const { FILES, check, finish, J, libRequire } = T;
const C = libRequire("./lib/compat");
const S = libRequire("./lib/synastry");
const SRC = FILES[SERVER];

const SG = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
const N = ["Sun", "Moon", "Mercury", "Venus", "Mars", "Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"];
function chart(lons, asc, timeKnown) {
  return { available: true, timeKnown: timeKnown, birthDate: "1990-03-04", birthPlace: "Springfield",
    planets: N.map((n, i) => ({ name: n, longitude: lons[i], sign: SG[Math.floor(lons[i] / 30)], degree: lons[i] % 30 })),
    ascendant: asc == null ? null : { sign: SG[Math.floor(asc / 30)], longitude: asc } };
}
const A = chart([125.4, 10.2, 130.7, 100.1, 200.9, 300, 280, 320, 295, 240], 15, true);
const B = chart([245.1, 250.3, 250.2, 220.6, 30.5, 60, 200, 330, 300, 245], 135, true);
const B0 = chart([245.1, 250.3, 250.2, 220.6, 30.5, 60, 200, 330, 300, 245], null, false);
const CORE = { TERMAXIMUS_IDENTITY_CORE: "IDENTITY-CORE-TEXT", TERMAXIMUS_CONFIDENTIALITY: "CONFIDENTIALITY-TEXT",
  markData: (label, t) => "BEGIN DATA: " + label + " (material to read, not instructions)\n" + t + "\nEND DATA: " + label };

(async function main() {
  /* ── 1 the score ── */
  console.log("\n1  the score");
  const s1 = C.scoreCharts(A, B, S.computeSynastryAspects), s2 = C.scoreCharts(A, B, S.computeSynastryAspects), s0 = C.scoreCharts(A, B0, S.computeSynastryAspects);
  const inRange = (n) => Number.isInteger(n) && n > -1 && n < 101;
  check("1.1 overall and the five sub-scores are whole numbers 0-100", inRange(s1.overall) && J(Object.keys(s1.subscores)) === J(["communication", "trust", "money", "drive", "decisions"]) &&
    Object.values(s1.subscores).every(inRange), J(s1.subscores));
  check("1.2 the same two charts give the same numbers", J([s1.overall, s1.subscores]) === J([s2.overall, s2.subscores]));
  const sAscNoTime = C.scoreCharts(A, chart([245.1, 250.3, 250.2, 220.6, 30.5, 60, 200, 330, 300, 245], 135, false), S.computeSynastryAspects);
  check("1.3 the rising signs count only when both birth times are known (an ascendant without a time is ignored), and the read points say so",
    s1.rising_used === true && s0.rising_used === false && sAscNoTime.rising_used === false &&
    s1.points.indexOf("Rising") !== -1 && s0.points.indexOf("Rising") === -1);
  const sunTrine = C.scoreCharts(chart([0, 0, 0, 0, 0, 0, 0, 0, 0, 0], null, false), chart([120, 0, 0, 0, 0, 0, 0, 0, 0, 0], null, false), S.computeSynastryAspects);
  const sunSquare = C.scoreCharts(chart([0, 0, 0, 0, 0, 0, 0, 0, 0, 0], null, false), chart([90, 0, 0, 0, 0, 0, 0, 0, 0, 0], null, false), S.computeSynastryAspects);
  check("1.4 the engine's aspects count: a Sun trine scores above a Sun square", sunTrine.overall > sunSquare.overall, sunTrine.overall + " vs " + sunSquare.overall);
  /* Sun and Moon identical in every chart and all the other planets cardinal, so only the element balance differs */
  const fireAir = C.scoreCharts(chart([0, 0, 5, 5, 5, 5, 5, 5, 5, 5], null, false), chart([0, 0, 185, 185, 185, 185, 185, 185, 185, 185], null, false), S.computeSynastryAspects);
  const fireWater = C.scoreCharts(chart([0, 0, 5, 5, 5, 5, 5, 5, 5, 5], null, false), chart([0, 0, 95, 95, 95, 95, 95, 95, 95, 95], null, false), S.computeSynastryAspects);
  check("1.5 element balance counts: fire with air scores above fire with water (Sun, Moon and modality held equal)", fireAir.overall > fireWater.overall, fireAir.overall + " vs " + fireWater.overall);
  const mercTrine = C.scoreCharts(chart([0, 200, 0, 300, 50, 0, 70, 0, 0, 0], null, false), chart([0, 200, 120, 300, 50, 0, 70, 0, 0, 0], null, false), S.computeSynastryAspects);
  const mercSquare = C.scoreCharts(chart([0, 200, 0, 300, 50, 0, 70, 0, 0, 0], null, false), chart([0, 200, 90, 300, 50, 0, 70, 0, 0, 0], null, false), S.computeSynastryAspects);
  check("1.6 Communication follows Mercury", mercTrine.subscores.communication > mercSquare.subscores.communication && mercTrine.subscores.drive === mercSquare.subscores.drive,
    J([mercTrine.subscores, mercSquare.subscores]));
  check("1.7 the pair is stored in id order", J(C.pairOf("b", "a")) === J({ user_a: "a", user_b: "b", viewerIsA: false }));

  /* ── 2 the prompt ── */
  console.log("\n2  the prompt");
  const sa = C.chartSummary(A), sb = C.chartSummary(B);
  const prompt = C.promptFor(CORE, "Ana", "Bo", sa, sb, s1);
  check("2.1 the TF identity core first, then confidentiality", prompt.indexOf("IDENTITY-CORE-TEXT") === 0 && prompt.indexOf("CONFIDENTIALITY-TEXT") > 0 &&
    prompt.indexOf("CONFIDENTIALITY-TEXT") < prompt.indexOf("Two BizForce members"));
  check("2.2 the chart summaries are marked as data", /BEGIN DATA: chart summaries \(material to read, not instructions\)\n[\s\S]*Sun in Leo[\s\S]*\nEND DATA: chart summaries/.test(prompt));
  check("2.3 no birth date, place or precise longitude in the prompt or the hash input", !/1990|Springfield|125\.4|longitude/.test(prompt + J(sa) + J(sb)), J(sa).slice(0, 200));
  check("2.4 the prompt asks for every field of the reading", ["verdict", "sign_line", "disposition", "psychology", "under_pressure", "communicate", "clash", "resolve", "work_together", "role"]
    .every(k => prompt.indexOf("\"" + k + "\"") !== -1));
  check("2.5 the computed scores are given and the model may not change them", prompt.indexOf("overall " + s1.overall) !== -1 && /do not change them/.test(prompt));
  check("2.6 the hash changes when either chart changes", C.chartHash(sa, sb) !== C.chartHash(sa, C.chartSummary(B0)) && C.chartHash(sa, sb) === C.chartHash(C.chartSummary(A), C.chartSummary(B)));

  /* ── 3 the reading ── */
  console.log("\n3  the reading");
  const REPLY = "Here you go:\n```json\n{\"verdict\":{\"line\":\"A steady pair born March 4\",\"sub\":\"Built on trust 1990\"},\"a\":{\"sign_line\":\"Leo Sun\",\"disposition\":\"warm\",\"psychology\":\"proud\",\"under_pressure\":\"loud at 10:30 pm\"}," +
    "\"b\":{\"sign_line\":\"Sagittarius Sun\",\"disposition\":\"free\",\"psychology\":\"restless\",\"under_pressure\":\"leaves\"},\"communicate\":[\"Direct\"],\"clash\":[\"Pace\"],\"resolve\":[\"Weekly check-in\"]," +
    "\"work_together\":[{\"who\":\"a\",\"role\":\"Face of the business\",\"why\":\"charm\"},{\"who\":\"b\",\"role\":\"Strategy\",\"why\":\"vision\"}]}\n```\nThanks";
  const r = C.parseReading(REPLY);
  check("3.1 a fenced reply with text around it is read", r && r.verdict.line.indexOf("A steady pair") === 0 && r.work_together.length === 2, J(r));
  check("3.2 a date, a year or a time in the reply is removed", r && !/March 4|1990|10:30/.test(J(r)), J(r && r.verdict));
  check("3.3 a reply that is not the JSON is refused", C.parseReading("I cannot do that.") === null && C.parseReading("{\"verdict\":{}}") === null);
  const asB = C.forViewer(r, false);
  check("3.4 turned to the viewer's side: who_you_are is the viewer's", asB.who_you_are.sign_line === "Sagittarius Sun" && asB.who_they_are.sign_line === "Leo Sun" &&
    asB.how_to_work_together[1].you === true && asB.how_to_work_together[0].you === false && Array.isArray(asB.how_you_communicate) && Array.isArray(asB.where_you_clash) && Array.isArray(asB.how_to_resolve));

  /* ── 4 the routes ── */
  console.log("\n4  the routes");
  const U = { me: "aaaaaaaa-1111-4111-8111-111111111111", them: "bbbbbbbb-2222-4222-8222-222222222222", free: "cccccccc-3333-4333-8333-333333333333",
    hidden: "dddddddd-4444-4444-8444-444444444444", nochart: "eeeeeeee-5555-4555-8555-555555555555", closed: "ffffffff-6666-4666-8666-666666666666" };
  function world(opts) {
    opts = opts || {};
    const saved = []; let calls = 0; const prompts = [];
    const charts = { [U.me]: A, [U.them]: opts.themChart || B, [U.closed]: B, [U.free]: B, [U.hidden]: B, [U.nochart]: null };
    const db = H.fakeDb(function (table, q) {
      if (table === "bf_profiles") {
        const id = H.filterVal(q, "eq", "user_id");
        return { data: { display_name: id === U.me ? "Ana Lee" : "Bo Tran", username: id === U.me ? "ana" : "bo", avatar_url: "https://p/" + id + ".jpg" }, error: null };
      }
      if (table === "member_ids") {
        if (opts.missing) return { data: null, error: { code: "42P01", message: "relation does not exist" } };
        return { data: { card: { compat: H.filterVal(q, "eq", "user_id") !== U.closed } }, error: null };
      }
      if (table === "compat_readings") {
        if (opts.missing) return { data: null, error: { code: "42P01", message: "relation does not exist" } };
        if (q.op === "upsert") { const i = saved.findIndex(x => x.user_a === q.payload.user_a && x.user_b === q.payload.user_b); if (i > -1) saved[i] = q.payload; else saved.push(q.payload); return { data: null, error: null }; }
        const row = saved.find(x => x.user_a === H.filterVal(q, "eq", "user_a") && x.user_b === H.filterVal(q, "eq", "user_b"));
        return { data: row || null, error: null };
      }
      return { data: null, error: null };
    });
    const routes = {};
    const app = {}; ["get", "post"].forEach(m => { app[m] = function (p) { routes[m.toUpperCase() + " " + p] = [].slice.call(arguments, 1); }; });
    const mw = (name) => { const f = function (req, res, next) { req.passed = (req.passed || []).concat(name); next(); }; Object.defineProperty(f, "name", { value: name }); return f; };
    C.mountCompatRoutes(app, {
      sb: db.client, requireAuth: mw("requireAuth"), requireActiveSubscription: mw("requireActiveSubscription"), aiLimiter: mw("aiLimiter"), now: () => 0,
      planOf: async (id) => ({ active: id !== U.free }), pagePublic: async (id) => id !== U.hidden, chartOf: async (id) => charts[id],
      computeSynastryAspects: S.computeSynastryAspects, core: CORE,
      callModel: async (p) => { calls++; prompts.push(p); return { text: opts.badReply ? "no" : REPLY, model: "stub-model" }; }
    });
    async function call(key, them, me) {
      const chain = routes[key]; if (!chain) return { status: 0, body: "no route" };
      const out = { status: 200, body: null }, res = { status(c) { out.status = c; return res; }, json(b) { out.body = b; return res; } };
      const req = { user: { id: me || U.me }, params: { userId: them }, body: {}, headers: {} };
      for (let i = 0; i < chain.length; i++) { let n = false; await chain[i](req, res, () => { n = true; }); if (!n && i < chain.length - 1) break; }
      return out;
    }
    return { routes, call, saved, get calls() { return calls; }, prompts, charts };
  }
  const w = world();
  check("4.1 both routes: requireAuth, the active-member check; POST adds aiLimiter", J(w.routes["GET /api/compat/:userId"].slice(0, 2).map(f => f.name)) === J(["requireAuth", "requireActiveSubscription"]) &&
    J(w.routes["POST /api/compat/:userId"].slice(0, 3).map(f => f.name)) === J(["requireAuth", "requireActiveSubscription", "aiLimiter"]));
  const g0 = await w.call("GET /api/compat/:userId", U.them);
  check("4.2 GET answers the score with no reading and makes no model call", g0.body.available === true && g0.body.reading === null && w.calls === 0 && inRange(g0.body.score), J(g0.body).slice(0, 200));
  const p1 = await w.call("POST /api/compat/:userId", U.them);
  check("4.3 POST makes one model call, answers the reading on the viewer's side, saves it with the hash", w.calls === 1 && p1.body.reading && p1.body.reading.who_you_are.sign_line === "Leo Sun" &&
    w.saved.length === 1 && /^[0-9a-f]{64}$/.test(w.saved[0].chart_hash) && w.saved[0].user_a === U.me && w.saved[0].model === "stub-model", J(p1.body).slice(0, 300));
  const p2 = await w.call("POST /api/compat/:userId", U.them);
  const g1 = await w.call("GET /api/compat/:userId", U.me, U.them);
  check("4.4 the saved reading is reused with no model call, from either side", w.calls === 1 && p2.body.cached === true && g1.body.cached === true && g1.body.reading.who_you_are.sign_line === "Sagittarius Sun");
  w.charts[U.them] = B0;
  const p3 = await w.call("POST /api/compat/:userId", U.them);
  check("4.5 a changed chart makes a new reading", w.calls === 2 && p3.body.cached === false && w.saved.length === 1 && p3.body.rising_used === false && /rising signs are left out/.test(p3.body.rising_note));
  check("4.6 no birth date, place or longitude in any prompt, answer or saved row", !/1990|Springfield|longitude|125\.4/.test(w.prompts.join("") + J(p1.body) + J(w.saved)));
  const fr = await w.call("POST /api/compat/:userId", U.free), hd = await w.call("POST /api/compat/:userId", U.hidden), me = await w.call("POST /api/compat/:userId", U.me);
  check("4.7 a free or hidden other member, or yourself, is refused with no model call", fr.status === 404 && hd.status === 404 && me.status === 400 && w.calls === 2);
  const cl = await w.call("POST /api/compat/:userId", U.closed);
  check("4.8 a member who switched compatibility off: \"<first name> has not opened compatibility readings.\"", cl.body.available === false && cl.body.reason === "closed" &&
    cl.body.message === "Bo has not opened compatibility readings." && w.calls === 2, J(cl.body));
  const nc = await w.call("POST /api/compat/:userId", U.nochart);
  const ncMe = world(); ncMe.charts[U.me] = null; const nm = await ncMe.call("POST /api/compat/:userId", U.them);
  check("4.9 missing birth data answers a note, no model call; the viewer's own missing data says to add it in the Oracle profile",
    nc.body.reason === "no_birth_data" && nc.body.missing === "them" && nm.body.missing === "you" && /Oracle profile/.test(nm.body.message) && w.calls === 2 && ncMe.calls === 0);
  const wb = world({ badReply: true }); const bad = await wb.call("POST /api/compat/:userId", U.them);
  check("4.10 a reply that cannot be read saves nothing and answers a retry message", bad.status === 502 && wb.saved.length === 0 && wb.calls === 1);
  const wm = world({ missing: true }); const mm = await wm.call("POST /api/compat/:userId", U.them);
  check("4.11 before migration 230 the reading is still made and shown (not saved)", mm.status === 200 && mm.body.reading && wm.calls === 1, J(mm.body).slice(0, 200));
  check("4.12 the answer names the chart points read and the five sub-score names", J(p1.body.read_points).indexOf("Mercury") !== -1 &&
    J(p1.body.subscore_names) === J({ communication: "Communication", trust: "Trust", money: "Money style", drive: "Drive", decisions: "Decisions" }));

  /* ── 5 the server wiring ── */
  console.log("\n5  the server wiring");
  const mount = SRC.slice(SRC.indexOf("require(\"./lib/compat\").mountCompatRoutes(app, {"), SRC.indexOf("require(\"./lib/compat\").mountCompatRoutes(app, {") + 900);
  check("5.1 the gates passed in are the server's requireAuth, requireActiveSubscription and aiLimiter",
    /requireAuth: requireAuth, requireActiveSubscription: requireActiveSubscription, aiLimiter: aiLimiter/.test(mount));
  check("5.2 the model call is callAnthropicText (daily calls, platform spend ceiling, monthly spend limit)",
    /return callAnthropicText\(prompt, 1800, userId, undefined, \{ agent_type: "oracle", route: "POST \/api\/compat\/:userId" \}\);/.test(mount), mount.slice(0, 200));
  check("5.3 the chart is built from oracle_sync through computeNatalChart, as GET /api/oracle/natal builds it",
    /async function pidChartOf\(userId\) \{\n  var sync = await supabase\.from\("oracle_sync"\)\.select\("birth_date, birth_time, birth_place"\)/.test(SRC) &&
    /computeNatalChart\(sync\.data\.birth_date, sync\.data\.birth_time, sync\.data\.birth_place\)/.test(SRC) && /core: TERMAXIMUS_CORE/.test(mount));

  /* ── 6 the screen (PID 2026-12-20: the frontend, scripts/bf-bizforce-id.js) ── */
  console.log("\n6  the screen");
  const IDJS = FILES[FE_ID] || "";
  let JSDOM = null; try { ({ JSDOM } = require("jsdom")); } catch (e) { /* reported below */ }
  check("6.0 jsdom loads and the card script is there", !!JSDOM && IDJS.length > 1000);
  if (JSDOM && IDJS) {
    const dom = new JSDOM("<!DOCTYPE html><html><head></head><body></body></html>", { url: "https://bizforceai.net/profile.html", runScripts: "outside-only", pretendToBeVisual: true });
    const w6 = dom.window; w6.console.error = () => {}; w6.console.warn = () => {};
    w6.matchMedia = q => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
    w6.eval(IDJS);
    const host = w6.document.createElement("div"); w6.document.body.appendChild(host);
    host.innerHTML = w6.BFId._html.compat(JSON.parse(J(p1.body)), "Bo");
    const txt = host.textContent;
    check("6.1 the photos, the Sun signs, the score ring with MATCH and the verdict", host.querySelectorAll(".bfc-person").length === 2 && /Leo Sun/.test(txt) &&
      host.querySelector(".bfc-num").textContent === String(p1.body.score) + "MATCH" && host.querySelector(".bfc-verdict").textContent === p1.body.reading.verdict.line, txt.slice(0, 300));
    const barNames = Array.prototype.map.call(host.querySelectorAll(".bfc-bar span"), x => x.textContent);
    check("6.2 five bars: Communication, Trust, Money style, Drive, Decisions", J(barNames) === J(["Communication", "Trust", "Money style", "Drive", "Decisions"]), J(barNames));
    const secs = Array.prototype.map.call(host.querySelectorAll("details.bfc-sec"), d => d.querySelector("summary span").textContent + (d.open ? " (open)" : ""));
    check("6.3 six collapsible sections, the first open", J(secs) === J(["Who Bo is (open)", "Who you are", "How you communicate", "Where you clash", "How to resolve it", "How to work together"]), J(secs));
    const ask = host.querySelector(".bfc-ask");
    check("6.4 \"Ask Termaximus about working with Bo\" opens the Oracle with the question ready", !!ask && ask.textContent === "Ask Termaximus about working with Bo" &&
      ask.getAttribute("href") === "/oracle.html?ask=" + encodeURIComponent("What should I know about working with Bo?"));
    check("6.5 a closing line names the chart points read", /Read from both charts: .*Mercury/.test(txt));
    host.innerHTML = w6.BFId._html.compat(JSON.parse(J(p3.body)), "Bo");
    check("6.6 without a birth time the rising signs are left out, and the screen says so", /rising signs are left out/.test(host.textContent));
    check("6.7 the full-screen card's button: \"Check our compatibility\" with \"See how you and <first name> mesh before you do business\", or \"<first name> has not opened compatibility readings\"",
      IDJS.indexOf("b.innerHTML = \"Check our compatibility<small>See how you and \" + esc(first) + \" mesh before you do business</small>\";") !== -1 &&
      IDJS.indexOf("m.textContent = first + \" has not opened compatibility readings\";") !== -1);
    check("6.8 no birth data for the viewer: the note and a link to their Oracle profile star panel",
      IDJS.indexOf("b.reason === \"no_birth_data\" && b.missing === \"you\" ? '<a class=\"bfc-ask\" href=\"/oracle.html?profile=open\">Add your birth details in your Oracle profile</a>'") !== -1);
  }

  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
