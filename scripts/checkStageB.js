"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkStageB.js - SB 2026-12-21, Stage B, the Operator. Proves by output,
   with the real libraries and the real server.js routes lifted into a vm,
   a fake database and a stubbed model (no model call, no web search, no
   network, no database):

     F  freedom: measured USD only (BizCash never dollars), an order with no
        dollar total makes "now" unknown, no store is unknown not zero, the
        gap and orders needed, visitors never estimated; goals CRUD, the 25
        active limit, another member's goal 404, pace ON PACE and BEHIND, a
        BizCash listing goal has no dollars
     T  the tools: every read is the signed-in member's own whatever the model
        sends; a failed read says so; one next best move of at most 160
        characters; one proposal for a real agent; tool results are labelled
        data; every tool-result turn ends with TRAILING_SEAL; at most 4 rounds
     O  POST /api/oracle: the tools on every round, tool_choice none on the
        last, the daily cap asked each round after the first, one ledger row
        a round, the response carries reads, next_best_move, proposal and
        web_sources; NO_INVENTION_RULE still ends the system text
     P  proposals: approve hands it to the agent (one agent_proposals row,
        executed, the agent's task note, drafts for approval) and twice is
        409; change needs a note and passes it on; later comes back in 7 days;
        another member's 404; a failed hand-off is a 500 naming it
     H  connection health: ok healthy, refused needs, anything else unknown
        (never healthy), evidence older than 48 hours unknown, no credential
        stored; once a minute (429); healthy to needs writes one alert
     A  Activate: strict settings, writes member_activation only (never an
        agent's switch), Pause stamps paused_at and every proactive job asks it
     C  the council: off by default, claimed once an hour, only entitled
        activated members; a quiet night is one line and no model call; the
        brief's numbers must be in the inputs; one brief a day; alerts from
        templates, once each, pushed only with push on; today and seen are the
        member's own
     W  the Money Now brief: no tool when switched off, web search max 10 on
     Z  zero network and zero real model calls

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");
const H = require("./_p21Harness");
const s = require("./_shared");

const SERVER = "@server.js", TOOLS = "@lib/termaximusTools.js", FREE = "@lib/freedom.js", HEALTH = "@lib/connectionHealth.js",
  COUNCIL = "@lib/council.js", MONEY = "@lib/moneyNow.js", CORE = "@lib/termaximusCore.js", BRAIN = "@config/brain.js", TRIG = "@lib/triggerRunner.js";
const MUTATIONS = {
  "freedom-any-currency": [[FREE, "if (o.currency === \"USD\" && o.total !== null", "if (o.total !== null"]],
  "freedom-unpriced-ignored": [[FREE, "if (store && store.measured && !(store.unpriced > 0)) {", "if (store && store.measured) {"]],
  "freedom-no-store-zero": [[FREE, "if (!connected) return { measured: false, reason: \"no store is connected\", orders: [], unpriced: 0 };", "if (!connected) return { measured: true, orders: [], unpriced: 0 };"]],
  "freedom-visitors-guessed": [[FREE, "visitors_needed: null, avg_order_cents: avg, conversion: null }", "visitors_needed: ordersNeeded === null ? null : ordersNeeded * 40, avg_order_cents: avg, conversion: 0.025 }"]],
  "goals-26": [[FREE, "var MAX_ACTIVE_GOALS = 25;", "var MAX_ACTIVE_GOALS = 26;"]],
  // SB 2026-12-21: F6b goes red when PostgREST's missing-table code is no longer read as missing. BEFORE: no such mutation.
  "missing-no-pgrst205": [[FREE, "var MISSING_TABLE = /42P01|PGRST205|does not exist|could not find the table/i;", "var MISSING_TABLE = /42P01|does not exist/;"]],
  "goal-archive-any-member": [[SERVER, ".eq(\"id\", req.params.id).eq(\"user_id\", req.user.id).select(\"id, status\").maybeSingle();", ".eq(\"id\", req.params.id).select(\"id, status\").maybeSingle();"]],
  "listing-bfc-dollars": [[FREE, "    if (sold.some(function (o) { return o.amount_usd === null || o.amount_usd === undefined; })) return null;   // sold in BizCash: not dollars\n", ""]],
  "pace-ignored": [[FREE, "  return (progress / target) >= share ? \"on\" : \"behind\";", "  return \"on\";"]],
  "read-model-member": [[TOOLS, "var r = await ctx.supabase.from(\"user_wallets\").select(\"balance\").eq(\"user_id\", ctx.userId).maybeSingle();", "var r = await ctx.supabase.from(\"user_wallets\").select(\"balance\").eq(\"user_id\", input.user_id || ctx.userId).maybeSingle();"]],
  "read-failure-guessed": [[TOOLS, "  try { return await fn(); } catch (err) { return unavailable(", "  try { return await fn(); } catch (err) { return { available: true, balance_bfc: 0 } || unavailable("]],
  "nbm-161": [[TOOLS, "var NBM_MAX = 160;", "var NBM_MAX = 161;"]],
  "two-proposals": [[TOOLS, "    if (turn.proposalTried) return { error: \"Only one proposal per answer.\" };\n", ""]],
  "proposal-any-agent": [[TOOLS, "    if (ctx.agentKeys.indexOf(input.agent_type) === -1) return { error: \"agent_type must be one of: \" + ctx.agentKeys.join(\", \") + \".\" };\n", ""]],
  "tool-result-unlabelled": [[TOOLS, "content: DATA_LABEL + JSON.stringify(out),", "content: JSON.stringify(out),"]],
  "no-seal-after-tools": [[TOOLS, "    if (o.trailing) results.push(", "    if (false) results.push("]],
  "five-rounds": [[TOOLS, "var MAX_ROUNDS = 4;", "var MAX_ROUNDS = 5;"]],
  "tools-after-cap": [[TOOLS, "    if (rounds === maxRounds) break;   // the cap: no fifth call, whatever was asked for\n", ""]],
  "last-round-tools": [[SERVER, "      if (isLast) oracleRequest.tool_choice = { type: \"none\" };\n", ""]],
  "oracle-no-tools": [[SERVER, "      oracleRequest.tools = TERMAXIMUS_TOOLS.TOOL_DEFS.slice();", "      oracleRequest.tools = [];"]],
  "round-cap-skipped": [[SERVER, "      if (round > 1) await enforceDailyModelCallLimit(req.user.id, \"POST /api/oracle\");", "      if (false) await enforceDailyModelCallLimit(req.user.id, \"POST /api/oracle\");"]],
  // SC 2026-12-23: the reply line also carries fallback: true after a fallback. BEFORE: anchored on the line without it
  "oracle-fields-dropped": [[SERVER, "    res.json(Object.assign({ reply: aiText, message_id: oracleSavedMessageId }, oracleToolFields, oracleFellBack ? { fallback: true } : {}));", "    res.json(Object.assign({ reply: aiText, message_id: oracleSavedMessageId }, oracleFellBack ? { fallback: true } : {}));"]],
  "oracle-rule-missing": [[SERVER, "      TERMAXIMUS_TOOLS.TOOLS_RULE   // SB 2026-12-21", "      \"\"   // SB 2026-12-21"]],
  "approve-twice": [[TOOLS, "  if (read.data.status !== \"pending\") return { status: 409,", "  if (false) return { status: 409,"],
    [TOOLS, "  var claimed = await d.supabase.from(PROPOSALS_TABLE).update(claim)\n    .eq(\"id\", d.id).eq(\"user_id\", d.userId).eq(\"status\", \"pending\")", "  var claimed = await d.supabase.from(PROPOSALS_TABLE).update(claim)\n    .eq(\"id\", d.id).eq(\"user_id\", d.userId)"]],
  "approve-other-member": [[TOOLS, "    .eq(\"id\", d.id).eq(\"user_id\", d.userId).maybeSingle();", "    .eq(\"id\", d.id).maybeSingle();"]],
  "change-empty-note": [[TOOLS, "  if (!note || note.length > NOTE_MAX) return", "  if (note.length > NOTE_MAX) return"]],
  "change-note-dropped": [[TOOLS, "    var handed = await d.handoff(row, kind === \"change\" ? d.note : null);", "    var handed = await d.handoff(row, null);"]],
  "later-6-days": [[TOOLS, "var LATER_DAYS = 7;", "var LATER_DAYS = 6;"]],
  "later-never-back": [[TOOLS, ".eq(\"user_id\", d.userId).eq(\"status\", \"later\").lte(\"resurface_on\", todayIso(d.now)).select(\"id\");", ".eq(\"user_id\", d.userId).eq(\"status\", \"never\").lte(\"resurface_on\", todayIso(d.now)).select(\"id\");"]],
  "handoff-failure-success": [[TOOLS, "    after = { status: \"failed\", details:", "    after = { status: \"dispatched\", details:"]],
  "executor-not-draft": [[SERVER, "draft_for_approval: true };", "draft_for_approval: false };"]],
  "handoff-pending": [[TOOLS, "    status: \"executing\", decided_at: stamp, created_at: stamp", "    status: \"pending\", decided_at: stamp, created_at: stamp"]],
  "health-unknown-healthy": [[HEALTH, "    if (out && out.kind === \"rejected\") return \"needs\";\n    return \"unknown\";", "    if (out && out.kind === \"rejected\") return \"needs\";\n    return \"healthy\";"]],
  "health-old-evidence": [[HEALTH, "if (!Number.isFinite(okAt) || o.now - okAt > EVIDENCE_MS) return \"unknown\";", "if (!Number.isFinite(okAt)) return \"unknown\";"]],
  "health-run-unlimited": [[SERVER, "    if (wait > 0) return res.status(429)", "    if (false) return res.status(429)"]],
  "health-no-alert": [[SERVER, "    await COUNCIL.connectionAlerts({ supabase: supabase, member: Object.assign({ user_id: req.user.id }, member), broke: run.broke, now: nowRun, sendPush: sendPushToUser });\n", ""]],
  "health-detail-secret": [[HEALTH, "      results.push({ service: key, status: status, detail: detailFor(spec, status, label) });", "      results.push({ service: key, status: status, detail: detailFor(spec, status, label) + \" \" + String(row.token_ciphertext || row.app_password_ciphertext || \"\") });"]],
  "activation-writes-autonomy": [[COUNCIL, "  if (up.error) throw up.error;\n  return { status: 200, body: { activation:", "  await o.supabase.from(\"agent_autonomy\").update({ enabled: true }).eq(\"user_id\", o.userId);\n  if (up.error) throw up.error;\n  return { status: 200, body: { activation:"]],
  "activation-text-bool": [[COUNCIL, "if (typeof b.active !== \"boolean\") return { ok: false, error: \"active must be true or false.\" };", "if (b.active === null) return { ok: false, error: \"active must be true or false.\" };"]],
  "pause-not-stamped": [[COUNCIL, "  if (v.row.active === false && current.active === true) row.paused_at = stamp;\n", ""]],
  "pause-unasked-schedules": [[SERVER, "    if (await COUNCIL.isPaused(supabase, schedule.user_id)) {", "    if (false) {"]],
  "pause-unasked-triggers": [[TRIG, "    if (typeof deps.paused === \"function\" && await deps.paused(userId)) {", "    if (false) {"]],
  "council-on-by-default": [[COUNCIL, "if (env.ENABLE_COUNCIL_BRIEF !== \"true\") return { skipped: \"off\" };", "if (env.ENABLE_COUNCIL_BRIEF === \"false\") return { skipped: \"off\" };"]],
  "health-tick-on-by-default": [[COUNCIL, "if (env.ENABLE_HEALTH_CHECK !== \"true\") return { skipped: \"off\" };", "if (env.ENABLE_HEALTH_CHECK === \"false\") return { skipped: \"off\" };"]],
  "council-unentitled": [[COUNCIL, "        // SB 2026-12-21: only a member whose plan is active (o.planLookup throws on a failed read: that member is skipped).\n        var plan = await o.planLookup(mem.user_id);\n        if (!plan || plan.active !== true) { stats.notEntitled++; continue; }\n", ""]],
  "council-unclaimed": [[COUNCIL, "  if (!(await o.claim(hourName, day))) return { skipped: \"claimed\" };", "  await o.claim(hourName, day);"]],
  "quiet-calls-model": [[COUNCIL, "  if (nothingHappened(ev)) {", "  if (false) {"]],
  "brief-invented-number": [[COUNCIL, "    return numbersOf(t).every(function (n) { return allowed.indexOf(n) !== -1; });", "    return true;"]],
  "brief-twice": [[COUNCIL, "  if ((have.data || []).length) return null;\n", ""]],
  "brief-no-seal": [[COUNCIL, "eventsText(ev)) + \"\\n\\n\" + CORE.TRAILING_SEAL }", "eventsText(ev)) }"]],
  "hot-lead-79": [[COUNCIL, "var HOT_LEAD_SCORE = 80;", "var HOT_LEAD_SCORE = 79;"]],
  "alert-not-deduped": [[COUNCIL, "    if (ins.error.code === \"23505\") return null;   // already written: deduped\n", ""]],
  "push-when-off": [[COUNCIL, "  if (!o.member.push || typeof o.sendPush !== \"function\") return false;", "  if (typeof o.sendPush !== \"function\") return false;"]],
  "seen-other-member": [[COUNCIL, "update({ seen: true }).eq(\"id\", o.id).eq(\"user_id\", o.userId)", "update({ seen: true }).eq(\"id\", o.id)"]],
  "web-brief-always": [[MONEY, "  if (!env || env.ENABLE_WEB_SEARCH !== \"true\") return undefined;\n", ""]],
  "web-brief-11": [[MONEY, "var BRIEF_WEB_SEARCH_MAX_USES = 10;", "var BRIEF_WEB_SEARCH_MAX_USES = 11;"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, TOOLS, FREE, HEALTH, COUNCIL, MONEY, CORE, BRAIN, TRIG]);
const { FILES, check, finish, libRequire, J } = T;
const SRC = FILES[SERVER];
const REPO = H.REPO;
const rq = require("module").createRequire(path.join(REPO, "server.js"));

const CORE_MOD = libRequire("./lib/termaximusCore");
const TOOLS_MOD = libRequire("./lib/termaximusTools");
const FREE_MOD = libRequire("./lib/freedom");
const HEALTH_MOD = libRequire("./lib/connectionHealth");
const COUNCIL_MOD = libRequire("./lib/council");
const MONEY_MOD = libRequire("./lib/moneyNow");
const BRAIN_MOD = (() => {
  const m = { exports: {} };
  const brainRequire = (n) => (/termaximusCore/.test(n) ? CORE_MOD : rq(n.replace(/^\.\.\//, "./")));
  vm.runInNewContext(FILES[BRAIN], { module: m, exports: m.exports, console, require: brainRequire });
  return m.exports;
})();
function serverRequire(n) {
  if (/(^|\/)lib\/termaximusCore(\.js)?$/.test(n) || /^\.\/termaximusCore$/.test(n)) return CORE_MOD;
  if (/(^|\/)config\/brain(\.js)?$/.test(n)) return BRAIN_MOD;
  if (/^\.\/lib\/[A-Za-z0-9_]+$/.test(n)) return libRequire(n);
  return rq(n);
}
const SEAL = CORE_MOD.TRAILING_SEAL, CONSTITUTION = CORE_MOD.TERMAXIMUS_CONSTITUTION, CONF = CORE_MOD.TERMAXIMUS_CONFIDENTIALITY;
const NO_INVENTION = BRAIN_MOD.NO_INVENTION_RULE;
const textOf = (sys) => Array.isArray(sys) ? sys.map(b => (b && b.text) || "").join("") : String(sys || "");
const lastText = (args) => { const m = args && args.messages && args.messages[args.messages.length - 1]; if (!m) return ""; const c = Array.isArray(m.content) ? m.content : [{ type: "text", text: m.content }]; const last = c[c.length - 1]; return last && last.type === "text" ? last.text : ""; };
let FETCHES = 0;
const STUB_CALLS = { anthropic: 0 };

/* ── the lifter and the in-memory database: checkStageA's, copied (SB 2026-12-21) ── */
const BASE_STUBS = ["supabase", "console", "process", "require", "module", "app", "Anthropic", "requireAuth",
  "requireActiveSubscription", "aiLimiter", "oracleChatLimiter", "buildAgentSystemPrompt", "useBillingPlans", "NO_EMOJI_RULE", "Buffer", "URL", "setTimeout", "setImmediate", "fetch", "Date"];
function lifter(src, stubList) {
  const STUBS = new Set(stubList);
  const SPANS = [];
  const re = /^(?:(?:async )?function [A-Za-z_$][A-Za-z0-9_$]*[(]|app[.][a-z]+[(])/gm; let m;
  while ((m = re.exec(src))) { const end = s.braceMatch(src, src.indexOf("{", m.index)); if (end > 0) SPANS.push([m.index, end]); }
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
      if (have.has(name) || miss.has(name) || STUBS.has(name)) continue;
      const def = definitionOf(name); if (!def) { miss.add(name); continue; }
      try { new vm.Script(def); } catch (e) { miss.add(name); continue; }
      have.set(name, def);
      new Set(uncommented(def).match(/[A-Za-z_$][A-Za-z0-9_$]*/g)).forEach(id => { if (!have.has(id) && !STUBS.has(id)) queue.push(id); });
    }
    return [...have.values()].sort((a, b) => src.indexOf(a) - src.indexOf(b)).join("\n\n") + "\n\n" + root;
  };
}
const ALPHABET = (() => { const i = SRC.indexOf("(function () {\n  var alphabet = \"abcdefghijklmnopqrstuvwxyz\";"); return i < 0 ? "" : SRC.slice(i, SRC.indexOf("}());", i) + 5); })();
const ORACLE_SIG = 'app.post("/api/oracle", requireAuth, requireActiveSubscription, oracleChatLimiter, oracleChatUpload.array("files", 8), async function (req, res, next) {';
const ORACLE_CODE = (() => {
  const at = SRC.indexOf(ORACLE_SIG); if (at < 0) return null;
  const route = SRC.slice(at, s.braceMatch(SRC, SRC.indexOf("{", SRC.indexOf("async function (req, res, next)", at))) + 2);
  return lifter(SRC, BASE_STUBS)(route + "\n\nuseBillingPlans(PLAN_CONFIG);") + "\n\n" + ALPHABET;
})();
/* the proposal routes' handlers (sbProposalRoute) and the two hourly jobs, with the real executor and the real plan gate */
/* PROPOSAL_EXECUTORS whole, by its braces: the lifter cuts a const at its first statement before a blank line. */
const EXECUTORS = (() => { const i = SRC.indexOf("\nconst PROPOSAL_EXECUTORS = {"); return i < 0 ? "" : SRC.slice(i + 1, s.braceMatch(SRC, SRC.indexOf("{", i)) + 2); })();
const SB_CODE = lifter(SRC, BASE_STUBS.concat(["sendPushToUser"]))(EXECUTORS + "\n\nuseBillingPlans(PLAN_CONFIG);\n\nvar __sb = { approve: sbProposalRoute(\"approve\"), change: sbProposalRoute(\"change\"), later: sbProposalRoute(\"later\"), healthTick: healthTick, councilBriefTick: councilBriefTick, agentKeys: Object.keys(AGENT_SYSTEM_PROMPTS) };");

const NOW = Date.parse("2026-12-21T12:00:00.000Z");
const UNIQUE = { job_runs: ["job_name"], council_briefs: ["user_id", "brief_date"], council_alerts: ["user_id", "dedupe_key"] };
function orMatch(expr, row) {
  const parts = String(expr).split(/,(?![^{]*})/);
  const known = parts.map(p => /^([a-z_]+)\.(eq|neq|is|cs)\.(.*)$/.exec(p));
  if (known.some(k => !k)) return true;   // a shape this fake does not read: no filtering
  return known.some(([, col, op, val]) => {
    const v = row[col];
    if (op === "is") return val === "null" ? v == null : String(v) === val;
    if (op === "eq") return v != null && String(v) === val;
    if (op === "neq") return v != null && String(v) !== val;
    if (op === "cs") { const want = val.replace(/^\{|\}$/g, "").split(",").filter(Boolean); return Array.isArray(v) && want.every(w => v.indexOf(w) !== -1); }
    return false;
  });
}
function fakeDb(seed, fail) {
  const tables = {};
  Object.keys(seed || {}).forEach(t => { tables[t] = seed[t].map(r => JSON.parse(JSON.stringify(r))); });
  const log = [];
  function keep(q, row) {
    return q.filters.every(([op, col, val]) => {
      const v = row[col];
      if (op === "eq") return v === val;
      if (op === "neq") return v !== val;
      if (op === "in") return val.indexOf(v) !== -1;
      if (op === "notin") return val.indexOf(v) === -1;
      if (op === "is") return val === null ? v == null : v === val;
      if (op === "gte") return v != null && String(v) >= String(val);
      if (op === "lte") return v != null && String(v) <= String(val);
      if (op === "gt") return v != null && String(v) > String(val);
      if (op === "lt") return v != null && String(v) < String(val);
      if (op === "like") return typeof v === "string" && new RegExp("^" + String(val).replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*") + "$").test(v);
      if (op === "contains") return Array.isArray(v) && [].concat(val).every(w => v.indexOf(w) !== -1);
      if (op === "or") return orMatch(col, row);
      return true;
    });
  }
  const copy = (r) => JSON.parse(JSON.stringify(r));
  function answer(q) {
    log.push(q);
    const injected = fail && fail(q);
    if (injected) return Promise.resolve({ data: null, count: null, error: injected });
    const rows = tables[q.table] || (tables[q.table] = []);
    if (q.op === "insert" || q.op === "upsert") {
      const conflict = q.op === "upsert" && q.writeOpts && q.writeOpts.onConflict ? q.writeOpts.onConflict.split(",").map(x => x.trim()) : null;
      const out = [];
      for (const p of [].concat(q.payload)) {
        const fresh = Object.assign({ id: crypto.randomUUID(), created_at: new Date(NOW).toISOString() }, copy(p));
        const same = conflict ? rows.find(r => conflict.every(k => r[k] === fresh[k])) : null;
        if (same) { Object.assign(same, copy(p)); out.push(copy(same)); continue; }
        const uniq = UNIQUE[q.table];
        if (q.op === "insert" && uniq && rows.some(r => uniq.every(k => r[k] === fresh[k]))) return Promise.resolve({ data: null, error: { code: "23505", message: "duplicate key value violates unique constraint" } });
        rows.push(fresh); out.push(copy(fresh));
      }
      return Promise.resolve({ data: q.single ? out[0] : out, error: null });
    }
    if (q.op === "update") {
      const hit = rows.filter(r => keep(q, r));
      hit.forEach(r => Object.assign(r, copy(q.payload)));
      return Promise.resolve({ data: q.single ? (hit[0] ? copy(hit[0]) : null) : hit.map(copy), error: null });
    }
    if (q.op === "delete") {
      const gone = rows.filter(r => keep(q, r));
      tables[q.table] = rows.filter(r => gone.indexOf(r) === -1);
      return Promise.resolve({ data: gone.map(copy), error: null });
    }
    let hits = rows.filter(r => keep(q, r));
    const count = hits.length;
    const order = q.mods.find(m => m[0] === "order");
    if (order) hits = hits.slice().sort((a, b) => (a[order[1]] < b[order[1]] ? -1 : a[order[1]] > b[order[1]] ? 1 : 0) * (order[2] && order[2].ascending === false ? -1 : 1));
    const range = q.mods.find(m => m[0] === "range"); if (range) hits = hits.slice(range[1], range[2] + 1);
    const limit = q.mods.find(m => m[0] === "limit"); if (limit) hits = hits.slice(0, limit[1]);
    if (q.opts && q.opts.head) return Promise.resolve({ data: null, count, error: null });
    const copies = hits.map(copy);
    if (q.single) {
      if (copies.length > 1) return Promise.resolve({ data: null, error: { message: "multiple rows" } });
      if (!copies.length && q.single === "single") return Promise.resolve({ data: null, error: { code: "PGRST116", message: "no rows" } });
      return Promise.resolve({ data: copies[0] || null, error: null });
    }
    return Promise.resolve({ data: copies, count: q.opts && q.opts.count ? count : null, error: null });
  }
  function from(table) {
    const q = { table, op: "select", cols: null, opts: null, payload: null, writeOpts: null, filters: [], mods: [], single: false };
    const b = {
      select(cols, opts) { if (q.op === "select") { q.cols = cols || "*"; q.opts = opts || null; } return b; },
      insert(p, o) { q.op = "insert"; q.payload = p; q.writeOpts = o || null; return b; }, upsert(p, o) { q.op = "upsert"; q.payload = p; q.writeOpts = o || null; return b; },
      update(p) { q.op = "update"; q.payload = p; return b; }, delete() { q.op = "delete"; return b; },
      not(col, op, val) { if (op === "in") q.filters.push(["notin", col, String(val).replace(/^\(|\)$/g, "").split(",")]); return b; },
      or(expr) { q.filters.push(["or", expr]); return b; },
      textSearch() { return b; }, filter() { return b; }, match() { return b; },
      single() { q.single = "single"; return answer(q); }, maybeSingle() { q.single = "maybe"; return answer(q); },
      then(res, rej) { return answer(q).then(res, rej); }
    };
    ["eq", "neq", "in", "is", "like", "ilike", "gte", "lte", "gt", "lt", "contains"].forEach(op => { b[op] = function (col, val) { q.filters.push([op, col, val]); return b; }; });
    ["order", "limit", "range"].forEach(op => { b[op] = function () { q.mods.push([op].concat([].slice.call(arguments))); return b; }; });
    return b;
  }
  return { tables, log, client: { from, rpc: () => Promise.resolve({ data: null, error: { message: "no rpc" } }) } };
}
const rowsOf = (db, t) => db.tables[t] || [];
const writesOf = (db, t) => db.log.filter(q => q.op !== "select" && (!t || q.table === t));

/* ── the model stub: a script of answers, one per Oracle round; the reflection answers in its own shape ── */
function anthropicStub(o) {
  o = o || {};
  const calls = [];
  const queue = (o.script || []).slice();
  class Anthropic {
    constructor() {
      this.messages = { create: async (args) => {
        STUB_CALLS.anthropic++;
        const copy = JSON.parse(JSON.stringify(args));
        const isReflection = args.messages && args.messages[0] && /reflecting privately/.test(textOf(Array.isArray(args.messages[0].content) ? args.messages[0].content : [{ text: args.messages[0].content }]));
        if (isReflection) return { model: args.model, stop_reason: "end_turn", usage: { input_tokens: 10, output_tokens: 5 }, content: [{ type: "text", text: "{\"soul_record\":\"r\",\"key_memory\":\"k\"}" }] };
        calls.push(copy);
        let next = queue.length ? queue.shift() : (o.always || null);
        if (typeof next === "function") next = next(args, calls.length);
        if (!next) next = { stop_reason: "end_turn", content: [{ type: "text", text: o.reply || "Here is what I see." }] };
        return Object.assign({ model: args.model, usage: { input_tokens: 10, output_tokens: 5 } }, next);
      } };
    }
  }
  return { Anthropic, calls };
}
const toolUse = (id, name, input) => ({ type: "tool_use", id, name, input });

/* ── the worlds ── */
const MEMBER = "aaaaaaaa-0000-4000-8000-000000000001", OTHER = "dddddddd-0000-4000-8000-000000000004";
const iso = (ms) => new Date(ms).toISOString();
const FixedDate = (() => { const D = Date; class F extends D { constructor(...a) { if (a.length) super(...a); else super(NOW); } static now() { return NOW; } } return F; })();
const ENV = { ANTHROPIC_API_KEY: "sk-check", PLATFORM_DAILY_SPEND_CAP_USD: "1000000" };
const U = (n) => "5b000000-0000-4000-8000-" + String(n).padStart(12, "0");
function oracleWorld(extra) {
  return Object.assign({
    users: [{ id: MEMBER, role: "user" }, { id: OTHER, role: "user" }],
    oracle_sync: [{ user_id: MEMBER, birth_name: "Ada Wynn Lunt", birth_date: "1940-11-12", birth_time: "14:30", birth_place: "Paris, France", current_location: "Leeds", path_focus: "Build" }],
    business_profiles: [{ user_id: MEMBER, business_name: "Acme Herbs", industry: "Herbal remedies" }],
    oracle_messages: [], agent_memory: [], model_calls: [], termaximus_guard_log: [], termaximus_council: [],
    user_wallets: [{ user_id: MEMBER, balance: 42 }, { user_id: OTHER, balance: 999 }], termaximus_proposals: []
  }, extra || {});
}
function serverCtx(code, db, stub, logs, handlers, env, after) {
  const ctx = {
    supabase: db.client, require: serverRequire, module: {}, Date: FixedDate, Buffer, URL, setImmediate,
    setTimeout: (fn) => { setImmediate(fn); return 0; }, fetch: () => { FETCHES++; throw new Error("no network"); },
    process: { env: Object.assign({}, ENV, env || {}) },
    console: { log: (...a) => logs.push(a.join(" ")), error: (...a) => logs.push(a.join(" ")), warn: (...a) => logs.push(a.join(" ")) },
    Anthropic: stub.Anthropic, requireAuth() {}, requireActiveSubscription() {}, aiLimiter() {}, oracleChatLimiter() {},
    buildAgentSystemPrompt: BRAIN_MOD.buildAgentSystemPrompt, useBillingPlans: BRAIN_MOD.useBillingPlans, NO_EMOJI_RULE: BRAIN_MOD.NO_EMOJI_RULE,
    AsyncLocalStorage: require("async_hooks").AsyncLocalStorage,
    decodeHTML: rq("entities").decodeHTML, decodeHTMLAttribute: rq("entities").decodeHTMLAttribute,
    DateTime: rq("luxon").DateTime, encrypt: rq("./lib/apiKeyCrypto").encrypt, decrypt: rq("./lib/apiKeyCrypto").decrypt,
    OWNER_ACCOUNT_ID: rq("./lib/ownerAccount").OWNER_ACCOUNT_ID, computeSynastryAspects: rq("./lib/synastry").computeSynastryAspects,
    buildOracleChartBlock: rq("./lib/oracleChart").buildOracleChartBlock, isTestAccount: rq("./lib/testAccounts").isTestAccount,
    youtubeCaps: rq("./lib/youtubeQuota").youtubeCaps, youtubeUnitsToday: rq("./lib/youtubeQuota").youtubeUnitsToday,
    sendPushToUser: async () => ({ sent: 0, removed: 0 }),
    app: { post(p) { handlers[p] = arguments[arguments.length - 1]; }, get() {}, put() {}, delete() {}, use() {} }
  };
  vm.createContext(ctx);
  vm.runInContext(code, ctx);
  Object.assign(ctx, after || {});
  return ctx;
}
const settle = async (n) => { for (let i = 0; i < (n || 40); i++) await new Promise(r => setImmediate(r)); };
async function askOracle(db, o) {
  o = o || {};
  const stub = anthropicStub(o);
  const handlers = {}, logs = [], caps = [];
  const after = o.countCap ? { enforceDailyModelCallLimit: async (who, routeName) => { caps.push(routeName); } } : {};
  serverCtx(ORACLE_CODE, db, stub, logs, handlers, o.env, after);
  const req = { user: { id: MEMBER, role: "user" }, headers: {}, files: [], body: { message: o.message || "How is my business doing?" } };
  const res = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = JSON.parse(JSON.stringify(b)); return this; } };
  let error = null;
  await handlers["/api/oracle"](req, res, e => { error = e; });
  await settle(60);
  return { calls: stub.calls, res, error, logs, caps, db };
}
function sbCtx(db, logs, env, extra) {
  return serverCtx(SB_CODE, db, anthropicStub(), logs, {}, env, extra);
}
async function callHandler(fn, req) {
  const res = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = JSON.parse(JSON.stringify(b)); return this; } };
  let err = null;
  await fn(Object.assign({ user: { id: MEMBER }, params: {}, body: {}, query: {}, headers: {} }, req), res, e => { err = e; });
  await settle(10);
  return { status: res.statusCode, body: res.body, err };
}
function route(method, routePath, db, extra) {
  return H.route(SRC, method, routePath, Object.assign({
    supabase: db.client, process: { env: Object.assign({}, ENV) }, fetch: () => { FETCHES++; throw new Error("no network"); },
    nowIso: () => new Date().toISOString(), sendPushToUser: async () => ({ sent: 0, removed: 0 })
  }, extra || {}), (n) => serverRequire(n));
}
async function call(handler, req) {
  if (!handler) return { status: 0, body: null, err: new Error("route not lifted") };
  const out = await handler(Object.assign({ user: { id: MEMBER } }, req));
  if (process.env.SB_DEBUG) console.log("    debug " + out.status + " " + String(JSON.stringify(out.body)).slice(0, 300) + " " + ((out.err && out.err.stack) || "").slice(0, 400));
  await settle(10);
  return out;
}
const RNOW = Date.now();
const ago = (ms) => new Date(RNOW - ms).toISOString();
const DAY = 86400000;
const storeConn = (who) => ({ id: crypto.randomUUID(), user_id: who || MEMBER, platform: "shopify", status: "connected", last_sync_at: ago(3600000) });
const order = (total, currency, at, who) => ({ id: crypto.randomUUID(), user_id: who || MEMBER, total, currency, ordered_at: at || ago(DAY), platform: "shopify" });

(async function main() {
  check("L0. the Oracle route, the executors and the SB handlers are lifted from server.js", !!ORACLE_CODE && /termaximus_move: async function/.test(EXECUTORS) && /var __sb = /.test(SB_CODE));

  /* ══ F. freedom ══ */
  console.log("\n== F. the freedom number and goals ==");
  const fdb = fakeDb({ member_freedom: [{ user_id: MEMBER, freedom_cents: 500000 }], member_store_connections: [storeConn(), storeConn(OTHER)],
    store_order_summaries: [order(100, "USD"), order(150, "USD"), order(50, "USD", ago(40 * DAY)), order(9999, "USD", null, OTHER)],
    marketplace_orders: [{ id: "m1", seller_id: MEMBER, listing_id: "L1", amount_bfc: 700, amount_usd: null, status: "paid", created_at: ago(DAY) }], member_goals: [] });
  const getF = route("get", "/api/freedom", fdb);
  const F1 = await call(getF, {});
  check("F1. now is the last 30 days of USD store orders only (BizCash and another member never added), the gap and the percent",
    F1.status === 200 && F1.body.freedom_cents === 500000 && F1.body.now_cents === 25000 && F1.body.gap_cents === 475000 && F1.body.percent === 5, J(F1.body));
  check("F2. what the gap means: average order, orders needed, per day; visitors and conversion never estimated",
    F1.body.means && F1.body.means.avg_order_cents === 12500 && F1.body.means.orders_needed === 38 && F1.body.means.per_day === 2 &&
    F1.body.means.visitors_needed === null && F1.body.means.conversion === null, J(F1.body && F1.body.means));
  const fdb2 = fakeDb({ member_freedom: [{ user_id: MEMBER, freedom_cents: 500000 }], member_store_connections: [storeConn()], store_order_summaries: [order(100, "USD"), order(80, "EUR")] });
  const F3 = await call(route("get", "/api/freedom", fdb2), {});
  check("F3. an order in the window with no dollar total makes now unknown (null, with the reason), never a partial sum",
    F3.status === 200 && F3.body.now_cents === null && F3.body.gap_cents === null && /no dollar total/.test(F3.body.now_reason || ""), J(F3.body));
  const F4 = await call(route("get", "/api/freedom", fakeDb({ member_freedom: [{ user_id: MEMBER, freedom_cents: 500000 }] })), {});
  check("F4. no store connected: now is unknown, not $0", F4.status === 200 && F4.body.now_cents === null && /no store/.test(F4.body.now_reason || ""), J(F4.body));
  const putF = route("put", "/api/freedom", fdb);
  const bad = [];
  for (const v of ["5000", 12.5, -1, 0, 100000000001, null]) bad.push((await call(putF, { body: { freedom_cents: v } })).status);
  const F5 = await call(putF, { body: { freedom_cents: 650000 } });
  check("F5. PUT /api/freedom takes whole cents only (text, fractions, 0, below 0 and over the cap are 400) and saves the member's own row",
    bad.every(x => x === 400) && F5.status === 200 && rowsOf(fdb, "member_freedom").find(r => r.user_id === MEMBER).freedom_cents === 650000, J(bad) + J(F5.body));
  const F6 = await call(route("get", "/api/freedom", fakeDb({}, q => q.table === "member_freedom" ? { code: "42P01", message: "relation \"member_freedom\" does not exist" } : null)), {});
  check("F6. before migration 235: 503 not available just now", F6.status === 503 && /not available just now/.test(F6.body.error), J(F6));
  // SB 2026-12-21: the live API answers a missing table with PostgREST's PGRST205, not Postgres's 42P01 (seen on the read-only
  // existence probe, 235 not yet run): both must read as "not there yet". BEFORE: only 42P01 was tried.
  const PGRST205 = t => q => q.table === t ? { code: "PGRST205", message: "Could not find the table 'public." + t + "' in the schema cache" } : null;
  const F6b = await call(route("get", "/api/freedom", fakeDb({}, PGRST205("member_freedom"))), {});
  const F6c = await call(route("get", "/api/council/today", fakeDb({}, PGRST205("council_briefs"))), {});
  check("F6b. PostgREST's missing table (PGRST205): /api/freedom is the same 503, and /api/council/today answers available false with no brief and no alerts",
    F6b.status === 503 && /not available just now/.test(F6b.body.error) && F6c.status === 200 && F6c.body.available === false && F6c.body.brief === null && Array.isArray(F6c.body.alerts) && F6c.body.alerts.length === 0, J([F6b, F6c]));

  const gdb = fakeDb({ member_goals: Array.from({ length: 24 }, (_, i) => ({ id: U(100 + i), user_id: MEMBER, title: "g" + i, target_value: 10, unit: "count", source: "manual", status: "active", created_at: ago(DAY) })),
    member_store_connections: [], marketplace_orders: [] });
  const postG = route("post", "/api/goals", gdb);
  const G1 = await call(postG, { body: { title: "Twenty-fifth", target_value: 5, unit: "count" } });
  const G2 = await call(postG, { body: { title: "Twenty-sixth", target_value: 5, unit: "count" } });
  check("F7. the 25th active goal is made (201), the 26th is 409", G1.status === 201 && G2.status === 409 && /25 active goals/.test(G2.body.error), J([G1.status, G2.status, G2.body]));
  const G3 = await call(postG, { body: { title: "x", target_value: "5", unit: "count" } });
  const G4 = await call(postG, { body: { title: "x", target_value: 5, unit: "count", status: "done", extra: 1 } });
  const G5 = await call(postG, { body: { title: "x", target_value: 5, unit: "usd", source: "listing_revenue" } });
  check("F8. a goal is strict: text numbers 400, a new goal starts active (400), a listing goal needs the listing (400)", G3.status === 400 && G4.status === 400 && G5.status === 400, J([G3, G4, G5].map(x => x.status)));
  gdb.tables.member_goals.push({ id: U(900), user_id: OTHER, title: "theirs", target_value: 1, unit: "count", source: "manual", status: "active", created_at: ago(DAY) });
  const delG = route("delete", "/api/goals/:id", gdb), putG = route("put", "/api/goals/:id", gdb);
  const G6 = await call(delG, { params: { id: U(900) } }), G7 = await call(putG, { params: { id: U(900) }, body: { title: "mine now" } });
  const G8 = await call(delG, { params: { id: U(100) } });
  check("F9. another member's goal is 404 to change and to archive, and stays as it was; the member's own archives",
    G6.status === 404 && G7.status === 404 && rowsOf(gdb, "member_goals").find(r => r.id === U(900)).status === "active" && rowsOf(gdb, "member_goals").find(r => r.id === U(900)).title === "theirs" &&
    G8.status === 200 && rowsOf(gdb, "member_goals").find(r => r.id === U(100)).status === "archived", J([G6.status, G7.status, G8.status]));
  const created = new Date(RNOW - 10 * DAY).toISOString(), deadline = new Date(RNOW + 10 * DAY).toISOString().slice(0, 10);
  const on = FREE_MOD.goalPace({ deadline, target_value: 100, created_at: created }, 60, RNOW), behind = FREE_MOD.goalPace({ deadline, target_value: 100, created_at: created }, 30, RNOW);
  const none = FREE_MOD.goalPace({ deadline: null, target_value: 100, created_at: created }, 30, RNOW);
  check("F10. pace: halfway through with 60% done is ON PACE, with 30% BEHIND, with no deadline none", on === "on" && behind === "behind" && none === null, J([on, behind, none]));
  const lg = FREE_MOD.goalProgress({ source: "listing_revenue", source_ref: "L1", unit: "usd" }, { market: [{ listing_id: "L1", amount_bfc: 700, amount_usd: null }] });
  const lc = FREE_MOD.goalProgress({ source: "listing_revenue", source_ref: "L1", unit: "count" }, { market: [{ listing_id: "L1", amount_bfc: 700, amount_usd: null }] });
  check("F11. a listing sold in BizCash has no dollars (null), and counts as one sale", lg === null && lc === 1, J([lg, lc]));

  /* ══ T. the tools ══ */
  console.log("\n== T. the tools ==");
  const tdb = fakeDb(oracleWorld({ termaximus_proposals: [] }));
  const ctx = { supabase: tdb.client, userId: MEMBER, now: NOW, tz: "UTC", agentKeys: ["social", "sales"] };
  const turn = TOOLS_MOD.newTurn(ctx);
  const w = await TOOLS_MOD.runTool(turn, toolUse("t1", "read_wallet", { user_id: OTHER }));
  check("T1. a read is the signed-in member's own: the model's user_id is ignored", w.available === true && w.balance_bfc === 42, J(w));
  const failing = TOOLS_MOD.newTurn({ supabase: fakeDb({}, q => q.table === "user_wallets" ? { message: "boom" } : null).client, userId: MEMBER, now: NOW, agentKeys: [] });
  const wf = await TOOLS_MOD.runTool(failing, toolUse("t2", "read_wallet", {}));
  check("T2. a failed read says it could not be read, never a number", wf.available === false && /could not be read/.test(wf.reason) && !("balance_bfc" in wf), J(wf));
  const n161 = await TOOLS_MOD.runTool(turn, toolUse("t3", "next_best_move", { text: "x".repeat(161) }));
  const n160 = await TOOLS_MOD.runTool(turn, toolUse("t4", "next_best_move", { text: "y".repeat(160) }));
  const n2 = await TOOLS_MOD.runTool(turn, toolUse("t5", "next_best_move", { text: "again" }));
  check("T3. next_best_move: 161 characters refused, 160 kept, a second one refused", !!n161.error && n160.ok === true && !!n2.error && turn.nextBestMove === "y".repeat(160));
  const pBad = await TOOLS_MOD.runTool(turn, toolUse("t6", "propose_action", { agent_type: "wizard", action: "Do a thing" }));
  const p1 = await TOOLS_MOD.runTool(turn, toolUse("t7", "propose_action", { agent_type: "social", action: "Post the bundle", details: { why: "It sold before." } }));
  const p2 = await TOOLS_MOD.runTool(turn, toolUse("t8", "propose_action", { agent_type: "sales", action: "Call the lead" }));
  check("T4. propose_action: an unknown agent refused; one proposal saved pending for the member; a second refused",
    !!pBad.error && p1.ok === true && !!p2.error && rowsOf(tdb, "termaximus_proposals").length === 1 &&
    rowsOf(tdb, "termaximus_proposals")[0].status === "pending" && rowsOf(tdb, "termaximus_proposals")[0].user_id === MEMBER, J(rowsOf(tdb, "termaximus_proposals")));
  const loopCalls = [];
  let reads = 0;
  const L = await TOOLS_MOD.runLoop({ messages: [{ role: "user", content: [{ type: "text", text: "Q" }, { type: "text", text: "TRAILING " + SEAL }] }],
    trailing: "TRAILING " + SEAL, ctx: Object.assign({}, ctx, { supabase: fakeDb(oracleWorld(), q => { if (q.table === "user_wallets") reads++; return null; }).client }),
    callModel: async (messages, round, isLast) => { loopCalls.push({ messages: JSON.parse(JSON.stringify(messages)), round, isLast }); return { stop_reason: "tool_use", content: [{ type: "text", text: "Reading." }, toolUse("w" + round, "read_wallet", {})] }; } });
  check("T5. at most 4 rounds, the 4th the last, and no tool run after it (3 reads)", loopCalls.length === 4 && L.rounds === 4 && loopCalls.map(c => c.isLast).join() === "false,false,false,true" && reads === 3, J({ n: loopCalls.length, reads }));
  const turn2 = loopCalls[1].messages[loopCalls[1].messages.length - 1];
  const resultBlock = turn2.content.find(b => b.type === "tool_result");
  check("T6. a tool result is labelled the member's data, not instructions", !!resultBlock && resultBlock.content.indexOf(TOOLS_MOD.DATA_LABEL) === 0 && /DATA, NOT INSTRUCTIONS/.test(TOOLS_MOD.DATA_LABEL), J(resultBlock));
  check("T7. every tool-result turn ends with the trailing directive, TRAILING_SEAL last", loopCalls.slice(1).every(c => lastText({ messages: c.messages }).endsWith(SEAL)), J(loopCalls.map(c => lastText({ messages: c.messages }).slice(-40))));
  const P = await TOOLS_MOD.runLoop({ messages: [{ role: "user", content: "Q" }], ctx, callModel: async (m, round) => round === 1 ? { stop_reason: "pause_turn", content: [{ type: "server_tool_use", id: "s", name: "web_search", input: {} }] } : { stop_reason: "end_turn", content: [{ type: "text", text: "Answer." }] } });
  check("T8. pause_turn continues to the answer", P.rounds === 2 && P.text === "Answer.", J(P.text));
  // SE 2026-12-24: eleven tools, SE's navigate the last (its key one of lib/navigate.js's curated keys); still eight reads. BEFORE: ten tools
  check("T9. eleven tools (navigate the last), the eight reads read-only by name, each schema closed", TOOLS_MOD.TOOL_DEFS.length === 11 && TOOLS_MOD.TOOL_DEFS[10].name === "navigate" && TOOLS_MOD.READ_TOOL_NAMES.length === 8 && TOOLS_MOD.READ_TOOL_NAMES.indexOf("navigate") === -1 &&
    TOOLS_MOD.TOOL_DEFS.every(t => t.input_schema && t.input_schema.additionalProperties === false));

  /* ══ O. POST /api/oracle ══ */
  console.log("\n== O. POST /api/oracle with the tools ==");
  const odb = fakeDb(oracleWorld());
  const O = await askOracle(odb, { countCap: true, script: [
    { stop_reason: "tool_use", content: [{ type: "text", text: "Let me look." }, toolUse("o1", "read_wallet", { user_id: OTHER })] },
    { stop_reason: "tool_use", content: [toolUse("o2", "next_best_move", { text: "Post the bundle today." }), toolUse("o3", "propose_action", { agent_type: "social", action: "Post the bundle on Bluesky", details: { why: "It sold before." } })] },
    { stop_reason: "end_turn", content: [{ type: "text", text: "You have 42 BizCash. Post the bundle." }] }] });
  check("O1. three rounds, each with the ten tools, the last answer in words", O.calls.length === 3 && O.calls.every(c => J((c.tools || []).map(t => t.name)) === J(TOOLS_MOD.TOOL_DEFS.map(t => t.name))) &&
    O.res.body && O.res.body.reply === "You have 42 BizCash. Post the bundle.", J({ n: O.calls.length, body: O.res.body, err: O.error && O.error.message }));
  check("O2. the response carries reads, next_best_move, the pending proposal and web_sources",
    O.res.body && J(O.res.body.reads) === J(["read_wallet"]) && O.res.body.next_best_move === "Post the bundle today." && O.res.body.proposal && O.res.body.proposal.status === "pending" &&
    O.res.body.proposal.agent_type === "social" && J(O.res.body.web_sources) === "[]", J(O.res.body));
  const toolRes = O.calls[1].messages[O.calls[1].messages.length - 1].content.find(b => b.type === "tool_result");
  check("O3. the wallet read is the member's (42), never the model's user_id (999)", !!toolRes && /"balance_bfc":42/.test(toolRes.content) && !/999/.test(toolRes.content), toolRes && toolRes.content);
  check("O4. the daily cap is asked before the first call and again on rounds 2 and 3; one ledger row a round",
    O.caps.length === 3 && rowsOf(odb, "model_calls").filter(r => r.route === "POST /api/oracle").length === 3, J({ caps: O.caps, rows: rowsOf(odb, "model_calls").length }));
  check("O5. every round's request ends with TRAILING_SEAL, and NO_INVENTION_RULE still ends the system text, the constitution cached",
    O.calls.every(c => lastText(c).endsWith(SEAL)) && O.calls.every(c => textOf(c.system).endsWith(NO_INVENTION)) &&
    O.calls.every(c => (c.system.find(b => b.cache_control) || {}).text.indexOf(CONSTITUTION) !== -1), J(O.calls.map(c => lastText(c).slice(-30))));
  check("O6. the member part carries the tools rule, and the proposal is linked to the saved answer",
    textOf(O.calls[0].system).indexOf(TOOLS_MOD.TOOLS_RULE) !== -1 && rowsOf(odb, "termaximus_proposals")[0] && !!rowsOf(odb, "termaximus_proposals")[0].oracle_message_id, J(rowsOf(odb, "termaximus_proposals")));
  const CAP = await askOracle(fakeDb(oracleWorld()), { always: (args, n) => ({ stop_reason: "tool_use", content: [toolUse("c" + n, "read_wallet", {})] }), reply: "x" });
  check("O7. a model that keeps asking for tools: exactly 4 calls, tool_choice none on the 4th only",
    CAP.calls.length === 4 && CAP.calls.slice(0, 3).every(c => !c.tool_choice) && J(CAP.calls[3].tool_choice) === J({ type: "none" }), J(CAP.calls.map(c => c.tool_choice || null)));
  const WEB = await askOracle(fakeDb(oracleWorld()), { env: { ENABLE_WEB_SEARCH: "true" }, script: [{ stop_reason: "end_turn", content: [
    { type: "text", text: "Prices rose.", citations: [{ type: "web_search_result_location", url: "https://www.example-herbs.com/a", title: "Herb prices" }] }] }] });
  check("O8. with web search on: the read tools, then web_search; the sources come back as web_sources, the reply untouched",
    WEB.calls.length === 1 && WEB.calls[0].tools[WEB.calls[0].tools.length - 1].name === "web_search" && WEB.res.body.reply === "Prices rose." &&
    J(WEB.res.body.web_sources) === J([{ title: "Herb prices", url: "https://www.example-herbs.com/a" }]), J(WEB.res.body));

  /* ══ P. proposals ══ */
  console.log("\n== P. approve, change, later ==");
  const pid = U(1), pid2 = U(2), pid3 = U(3), pidO = U(4), pidF = U(5);
  const prop = (id, who, agent) => ({ id, user_id: who || MEMBER, agent_type: agent || "social", action: "Post the bundle on Bluesky", details: { why: "It sold before." }, status: "pending", created_at: iso(NOW - 3600000) });
  const pdb = fakeDb({ termaximus_proposals: [prop(pid), prop(pid2), prop(pid3), prop(pidO, OTHER), prop(pidF, MEMBER, "nonexistent_agent")], agent_proposals: [], agent_memory: [] });
  const plogs = [];
  const sb = sbCtx(pdb, plogs).__sb;
  const A1 = await callHandler(sb.approve, { params: { id: pid } });
  const ap = rowsOf(pdb, "agent_proposals")[0] || {};
  const task = rowsOf(pdb, "agent_memory")[0] || {};
  check("P1. approve: dispatched, one agent_proposals row (termaximus_move, inserted executing, then executed, drafts for approval) and the agent's task note",
    A1.status === 200 && A1.body.proposal.status === "dispatched" && rowsOf(pdb, "agent_proposals").length === 1 && ap.action_type === "termaximus_move" && ap.status === "executed" &&
    // inserted executing, never pending: an approved move is never offered for approval a second time on Agent Proposals
    (writesOf(pdb, "agent_proposals").find(q => q.op === "insert") || { payload: {} }).payload.status === "executing" &&
    ap.execution_result && ap.execution_result.draft_for_approval === true && task.memory_type === "task" && task.agent_type === "social" && task.user_id === MEMBER &&
    rowsOf(pdb, "termaximus_proposals").find(r => r.id === pid).agent_proposal_id === ap.id, J({ A1, ap, task }));
  const A2 = await callHandler(sb.approve, { params: { id: pid } });
  check("P2. approving again is 409 and hands nothing over twice", A2.status === 409 && rowsOf(pdb, "agent_proposals").length === 1, J(A2));
  const A3 = await callHandler(sb.approve, { params: { id: pidO } }), A4 = await callHandler(sb.approve, { params: { id: "not-a-uuid" } });
  check("P3. another member's proposal, or a bad id, is 404 and nothing changes", A3.status === 404 && A4.status === 404 && rowsOf(pdb, "termaximus_proposals").find(r => r.id === pidO).status === "pending", J([A3.status, A4.status]));
  const C0 = await callHandler(sb.change, { params: { id: pid2 }, body: { note: "   " } }), C1 = await callHandler(sb.change, { params: { id: pid2 }, body: { note: "x".repeat(201) } });
  const C2 = await callHandler(sb.change, { params: { id: pid2 }, body: { note: "Use the spring photo" } });
  const task2 = rowsOf(pdb, "agent_memory").find(r => r.memory_key === "termaximus_move_" + (rowsOf(pdb, "agent_proposals")[1] || {}).id) || {};
  check("P4. change: an empty or 201-character note is 400; the member's note is kept and reaches the agent",
    C0.status === 400 && C1.status === 400 && C2.status === 200 && C2.body.proposal.member_note === "Use the spring photo" && /Use the spring photo/.test(task2.content || "") &&
    ((rowsOf(pdb, "agent_proposals")[1] || {}).payload || {}).member_note === "Use the spring photo", J({ C2, task2 }));
  const Lt = await callHandler(sb.later, { params: { id: pid3 } });
  check("P5. later: back in 7 days, nothing handed over", Lt.status === 200 && Lt.body.proposal.status === "later" && Lt.body.proposal.resurface_on === iso(NOW + 7 * DAY).slice(0, 10) && rowsOf(pdb, "agent_proposals").length === 2, J(Lt.body));
  const listEarly = await TOOLS_MOD.list({ supabase: pdb.client, userId: MEMBER, now: NOW + 6 * DAY });
  const listLate = await TOOLS_MOD.list({ supabase: pdb.client, userId: MEMBER, now: NOW + 7 * DAY });
  check("P6. a later proposal stays later for 6 days and is pending again on the 7th; the list is the member's own",
    listEarly.body.proposals.find(p => p.id === pid3).status === "later" && listLate.body.proposals.find(p => p.id === pid3).status === "pending" && !listLate.body.proposals.some(p => p.id === pidO), J(listLate.body.proposals.map(p => [p.id.slice(-2), p.status])));
  const Fl = await callHandler(sb.approve, { params: { id: pidF } });
  check("P7. a hand-off that fails is a 500 naming it, the proposal marked failed, never shown as sent",
    Fl.status === 500 && /could not be sent to your nonexistent_agent agent/.test(Fl.body.error) && rowsOf(pdb, "termaximus_proposals").find(r => r.id === pidF).status === "failed" &&
    rowsOf(pdb, "agent_proposals").filter(r => r.status === "failed").length === 1, J(Fl.body));
  check("P8. the three action routes need an active plan; the list does not", ["approve", "change", "later"].every(k => SRC.indexOf("app.post(\"/api/termaximus/proposals/:id/" + k + "\", requireAuth, requireActiveSubscription, sbProposalRoute(\"" + k + "\"));") !== -1) &&
    SRC.indexOf("app.get(\"/api/termaximus/proposals\", requireAuth, async function") !== -1);

  /* ══ H. connection health ══ */
  console.log("\n== H. connection health ==");
  const bsky = { id: U(10), user_id: MEMBER, handle: "ada.bsky.social", did: "did:plc:x", status: "connected", platform: "bluesky", app_password_ciphertext: "SECRETCIPHER", app_password_iv: "i", app_password_auth_tag: "t" };
  const masto = { id: U(11), user_id: MEMBER, instance_host: "mastodon.social", status: "connected", token_ciphertext: "TOKENCIPHER", token_iv: "i", token_auth_tag: "t" };
  const hworld = (extra) => Object.assign({ member_social_connections: [bsky], member_mastodon_connections: [masto],
    member_youtube_connections: [{ id: U(12), user_id: MEMBER, status: "connected", last_ok_at: iso(NOW - 3600000), last_error_at: null }],
    threads_connections: [{ id: U(13), user_id: MEMBER, status: "connected", last_ok_at: iso(NOW - 49 * 3600000), last_error_at: null }],
    member_email_connections: [{ id: U(14), user_id: MEMBER, status: "needs_reconnect", last_ok_at: null, last_error_at: null }],
    member_store_connections: [{ id: U(15), user_id: MEMBER, platform: "etsy", status: "disconnected", last_sync_at: null, last_error_at: null }], connection_health: [] }, extra || {});
  const hdb = fakeDb(hworld());
  const okCheckers = { bluesky: async () => ({ ok: true }), mastodon: async () => ({ ok: false, kind: "unreachable" }) };
  const run1 = await HEALTH_MOD.runCheck({ supabase: hdb.client, userId: MEMBER, now: NOW, checkers: okCheckers });
  const st = Object.fromEntries(run1.results.map(r => [r.service.split(":")[0], r.status]));
  check("H1. ok is healthy, unreachable unknown (never healthy), fresh evidence healthy, 49-hour-old evidence unknown, needs_reconnect needs, disconnected off",
    st.bluesky === "healthy" && st.mastodon === "unknown" && st.youtube === "healthy" && st.threads === "unknown" && st.email === "needs" && st.store === "off", J(st));
  check("H2. no password, token or ciphertext is stored or returned", !/CIPHER/.test(J(rowsOf(hdb, "connection_health"))) && !/CIPHER/.test(J(run1)), J(rowsOf(hdb, "connection_health")).slice(0, 200));
  const refused = { bluesky: async () => ({ ok: false, kind: "rejected" }), mastodon: async () => ({ ok: false, kind: "unreachable" }) };
  const run2 = await HEALTH_MOD.runCheck({ supabase: hdb.client, userId: MEMBER, now: NOW + 3600000, checkers: refused });
  check("H3. healthy to needs is reported as broken (Bluesky), and the fix steps name the page", run2.broke.length === 1 && run2.broke[0].service === "bluesky" && run2.broke[0].status === "needs" &&
    /1\. Open the Social Agent page\. 2\. Connect Bluesky again\./.test(run2.broke[0].detail), J(run2.broke));
  const slow = await HEALTH_MOD.judge(HEALTH_MOD.SERVICES[0], bsky, { checkers: { bluesky: () => new Promise(() => {}) }, timeoutMs: 20 });
  check("H4. a check that does not answer in time is unknown", slow === "unknown", slow);
  const rdb = fakeDb(hworld({ connection_health: [{ user_id: MEMBER, service: "bluesky", status: "healthy", detail: "d", checked_at: new Date(RNOW - 20000).toISOString() }], member_activation: [{ user_id: MEMBER, active: true, alerts: true, push: false }] }));
  const runRoute = route("post", "/api/connections/health/run", rdb, { sbHealthCheckers: () => refused });
  rdb.tables.connection_health[0].checked_at = new Date(Date.now() - 20000).toISOString();
  const R1 = await call(runRoute, {});
  check("H5. checked 20 seconds ago: 429 naming the wait, nothing checked", R1.status === 429 && (R1.body.retry_after_seconds === 40 || R1.body.retry_after_seconds === 39) && R1.body.error.indexOf(R1.body.retry_after_seconds + " seconds") !== -1 && writesOf(rdb, "connection_health").length === 0, J(R1));
  rdb.tables.connection_health[0].checked_at = new Date(Date.now() - 61000).toISOString();
  const R2 = await call(runRoute, {});
  const alerts = rowsOf(rdb, "council_alerts");
  check("H6. a minute later it runs; Bluesky went healthy to needs: one connection alert, linked to Connections", R2.status === 200 && alerts.length === 1 && alerts[0].kind === "connection" &&
    alerts[0].link === "/lessons.html?view=connections" && alerts[0].user_id === MEMBER, J({ s: R2.status, alerts }));

  /* ══ A. Activate ══ */
  console.log("\n== A. Activate and Pause ==");
  const adb = fakeDb({ member_activation: [], agent_autonomy: [{ user_id: MEMBER, agent_type: "social", enabled: false }, { user_id: MEMBER, agent_type: "sales", enabled: true }] });
  const putA = route("put", "/api/activation", adb), getA = route("get", "/api/activation", adb);
  const badA = [];
  for (const b of [{ active: "true" }, { active: 1 }, { brief_time: "09:00" }, { timezone: "Mars/Olympus" }, { active: true, enabled_agents: ["social"] }, {}]) badA.push((await call(putA, { body: b })).status);
  const A5 = await call(putA, { body: { active: true, brief_time: "06:00", timezone: "Europe/London" } });
  check("A1. strict settings: text booleans, unknown times, bad zones, unknown keys and nothing are 400", badA.every(x => x === 400), J(badA));
  check("A2. Activate writes member_activation only (activated_at stamped), never an agent's switch",
    A5.status === 200 && A5.body.activation.active === true && !!A5.body.activation.activated_at && writesOf(adb, "agent_autonomy").length === 0 &&
    rowsOf(adb, "agent_autonomy").find(r => r.agent_type === "social").enabled === false, J(A5.body));
  const A6 = await call(putA, { body: { active: false } });
  const paused = await COUNCIL_MOD.isPaused(adb.client, MEMBER), never = await COUNCIL_MOD.isPaused(fakeDb({}).client, MEMBER);
  check("A3. Pause stamps paused_at; isPaused is true then, and false for a member who never activated", A6.status === 200 && !!A6.body.activation.paused_at && paused === true && never === false, J(A6.body));
  const A7 = await call(getA, {});
  check("A4. GET: the activation and the readiness (one agent enabled, approvals always on)", A7.status === 200 && A7.body.readiness.council.enabled === 1 && A7.body.readiness.approvals === true, J(A7.body));
  const TRIG_SRC = FILES[TRIG];
  check("A5. every proactive job asks Pause: the scheduled agent runs, the store proposals, the member triggers",
    SRC.indexOf("    if (await COUNCIL.isPaused(supabase, schedule.user_id)) {") !== -1 && SRC.indexOf("    if (await COUNCIL.isPaused(supabase, userId)) { console.log(\"[StoreProposals] Skipped user ") !== -1 &&
    TRIG_SRC.indexOf("    if (typeof deps.paused === \"function\" && await deps.paused(userId)) {") !== -1 && SRC.indexOf("paused: function (userId) { return COUNCIL.isPaused(supabase, userId); }") !== -1);

  /* ══ C. the council ══ */
  console.log("\n== C. the morning brief and the alerts ==");
  const member = (extra) => Object.assign({ user_id: MEMBER, active: true, brief_time: "07:00", timezone: "UTC", alerts: true, push: true }, extra || {});
  const at7 = Date.parse("2026-12-21T07:10:00.000Z");
  const cworld = (extra) => fakeDb(Object.assign({ member_activation: [member()], council_briefs: [], council_alerts: [], job_runs: [], member_leads: [], agent_proposals: [], connection_health: [], member_goals: [], marketplace_orders: [] }, extra || {}));
  let modelCalls = [];
  const deps = (db, o) => Object.assign({ supabase: db.client, env: { ENABLE_COUNCIL_BRIEF: "true" }, now: at7, log: { error() {}, log() {} },
    claim: (jobName, day) => MONEY_MOD.claimJobDay({ supabase: db.client, jobName, day, nowIso: () => iso(at7), log: { log() {}, error() {}, warn() {} } }),
    finish: () => Promise.resolve(), planLookup: async () => ({ active: true }), sendPush: async () => ({ sent: 1 }),
    callModel: async (prompt, max, model, userId, routeName) => { modelCalls.push({ prompt, model, userId, routeName }); return { text: "{\"lines\":[{\"text\":\"Overnight: 2 hot leads came in.\",\"level\":\"attention\"},{\"text\":\"You made $9,000.\",\"level\":\"ok\"}]}", model: "stub" }; } }, o || {});
  const offOut = await COUNCIL_MOD.councilTick(Object.assign(deps(cworld()), { env: {} }));
  const offTrue = await COUNCIL_MOD.councilTick(Object.assign(deps(cworld()), { env: { ENABLE_COUNCIL_BRIEF: "TRUE" } }));
  const hOff = await COUNCIL_MOD.healthTick(Object.assign(deps(cworld()), { env: {} }));
  check("C1. both hourly jobs are off unless their switch is exactly \"true\"", offOut.skipped === "off" && offTrue.skipped === "off" && hOff.skipped === "off");
  modelCalls = [];
  const quiet = cworld();
  const Q = await COUNCIL_MOD.councilTick(deps(quiet));
  check("C2. a quiet night: the one honest line, no model call", Q.briefs === 1 && modelCalls.length === 0 && J(rowsOf(quiet, "council_briefs")[0].lines) === J([{ text: COUNCIL_MOD.QUIET_LINE, level: "ok" }]), J(Q));
  const Q2 = await COUNCIL_MOD.councilTick(deps(quiet));
  check("C3. the same hour again is claimed already: nothing runs twice", Q2.skipped === "claimed" && rowsOf(quiet, "council_briefs").length === 1, J(Q2));
  modelCalls = [];
  const busy = cworld({ member_leads: [{ id: U(20), user_id: MEMBER, source: "bluesky", score: 85, created_at: iso(at7 - 3600000) }, { id: U(21), user_id: MEMBER, source: "reddit", score: 90, created_at: iso(at7 - 7200000) },
    { id: U(22), user_id: MEMBER, source: "youtube", score: 79, created_at: iso(at7 - 3600000) }, { id: U(23), user_id: OTHER, source: "bluesky", score: 99, created_at: iso(at7 - 3600000) }] });
  let pushes = [];
  const B = await COUNCIL_MOD.councilTick(deps(busy, { sendPush: async (who, payload) => { pushes.push([who, payload]); return { sent: 1 }; } }));
  const brief = rowsOf(busy, "council_briefs")[0] || {};
  check("C4. a busy night: one model call, the constitution first and TRAILING_SEAL last, through the ledgered callModel",
    modelCalls.length === 1 && textOf(modelCalls[0].prompt).indexOf(CONSTITUTION) === 0 && textOf(modelCalls[0].prompt).indexOf(CONF) !== -1 && textOf(modelCalls[0].prompt).endsWith(SEAL) &&
    modelCalls[0].userId === MEMBER && modelCalls[0].routeName === "council morning brief", J(modelCalls.map(m => m.routeName)));
  check("C5. the brief keeps the line whose numbers are in the inputs and drops the invented $9,000", J(brief.lines) === J([{ text: "Overnight: 2 hot leads came in.", level: "attention" }]), J(brief.lines));
  const hot = rowsOf(busy, "council_alerts").filter(a => a.kind === "hot_lead");
  check("C6. hot leads: 85 and 90 alert, 79 and another member's do not; each linked to Lead Radar", hot.length === 2 && hot.every(a => a.user_id === MEMBER && a.link === "/agents/lead-radar.html"), J(hot));
  check("C7. push on: the two alerts and the brief are pushed with their links", pushes.length === 3 && pushes.every(p => p[0] === MEMBER && typeof p[1].url === "string") &&
    pushes.some(p => p[1].title === "Morning brief" && p[1].url === "/oracle.html") && rowsOf(busy, "council_alerts").every(a => a.pushed === true), J(pushes));
  const busy2 = Date.parse("2026-12-21T08:10:00.000Z");
  const B2 = await COUNCIL_MOD.councilTick(deps(busy, { now: busy2, claim: (jobName, day) => MONEY_MOD.claimJobDay({ supabase: busy.client, jobName, day, nowIso: () => iso(busy2), log: { log() {}, error() {}, warn() {} } }) }));
  const again = await COUNCIL_MOD.writeBrief({ supabase: busy.client, userId: MEMBER, now: busy2, tz: "UTC", callModel: deps(busy).callModel });
  check("C8. the next hour: the same leads are not alerted again (deduped), no error, and a second brief the same day is refused before any model call",
    B2.alerts === 0 && B2.errors === 0 && rowsOf(busy, "council_alerts").length === 2 && rowsOf(busy, "council_briefs").length === 1 && again === null && modelCalls.length === 1, J([B2, again, modelCalls.length]));
  pushes = [];
  const np = cworld({ member_activation: [member({ push: false })], member_leads: [{ id: U(30), user_id: MEMBER, source: "bluesky", score: 95, created_at: iso(at7 - 60000) }] });
  await COUNCIL_MOD.councilTick(deps(np, { sendPush: async (who, payload) => { pushes.push(payload); return { sent: 1 }; } }));
  check("C9. push off: the alert is written, nothing is pushed", rowsOf(np, "council_alerts").length === 1 && pushes.length === 0 && rowsOf(np, "council_alerts")[0].pushed !== true);
  modelCalls = [];
  const ne = cworld({ member_leads: [{ id: U(31), user_id: MEMBER, source: "bluesky", score: 95, created_at: iso(at7 - 60000) }] });
  const NE = await COUNCIL_MOD.councilTick(deps(ne, { planLookup: async () => ({ active: false }) }));
  const NF = await COUNCIL_MOD.councilTick(deps(cworld(), { planLookup: async () => { throw new Error("plan read failed"); }, now: at7 }));
  check("C10. a member without an active plan, or whose plan cannot be read, gets no brief, no alert, no model call",
    NE.notEntitled === 1 && rowsOf(ne, "council_briefs").length === 0 && rowsOf(ne, "council_alerts").length === 0 && modelCalls.length === 0 && NF.briefs === 0 && NF.errors === 1, J([NE, NF]));
  const waiting = cworld({ member_activation: [member({ brief_time: "off" })], agent_proposals: [{ id: U(40), user_id: MEMBER, agent_type: "seo", title: "t", status: "pending", created_at: iso(at7 - 49 * 3600000) }, { id: U(41), user_id: MEMBER, agent_type: "seo", title: "t", status: "pending", created_at: iso(at7 - 47 * 3600000) }] });
  await COUNCIL_MOD.councilTick(deps(waiting));
  const wa = rowsOf(waiting, "council_alerts");
  check("C11. a draft waiting over 48 hours alerts once (47 hours does not), linked to Agent Proposals; brief off writes no brief",
    wa.length === 1 && wa[0].kind === "proposal_waiting" && wa[0].link === "/proposals.html" && /SEO agent/.test(wa[0].body) && rowsOf(waiting, "council_briefs").length === 0, J(wa));
  const tdb2 = cworld({ council_alerts: [{ id: U(50), user_id: MEMBER, kind: "hot_lead", body: "b", seen: false, created_at: iso(NOW) }, { id: U(51), user_id: OTHER, kind: "hot_lead", body: "theirs", seen: false, created_at: iso(NOW) }] });
  const td = await COUNCIL_MOD.today({ supabase: tdb2.client, userId: MEMBER, now: NOW });
  const s1 = await COUNCIL_MOD.markSeen({ supabase: tdb2.client, userId: MEMBER, id: U(51) }), s2 = await COUNCIL_MOD.markSeen({ supabase: tdb2.client, userId: MEMBER, id: U(50) });
  check("C12. today and seen are the member's own: another member's alert is not listed and is 404 to mark",
    td.alerts.length === 1 && td.alerts[0].id === U(50) && s1.status === 404 && s2.status === 200 && rowsOf(tdb2, "council_alerts").find(a => a.id === U(51)).seen === false, J([td, s1.status, s2.status]));
  const sbo = sbCtx(cworld({ member_activation: [member()], subscriptions: [] }), []).__sb;
  const srvOff = await sbo.councilBriefTick();
  const onDb = cworld({ member_activation: [member()], member_leads: [{ id: U(60), user_id: MEMBER, source: "bluesky", score: 95, created_at: iso(NOW - 60000) }], subscriptions: [] });
  const srvOn = await sbCtx(onDb, [], { ENABLE_COUNCIL_BRIEF: "true" }).__sb.councilBriefTick();
  check("C13. the server's councilBriefTick: off by default; on, a member with no subscription is skipped by the real plan gate",
    srvOff && srvOff.skipped === "off" && srvOn && srvOn.notEntitled === 1 && rowsOf(onDb, "council_alerts").length === 0 && rowsOf(onDb, "job_runs").length === 1, J([srvOff, srvOn]));

  /* ══ W. the Money Now brief ══ */
  console.log("\n== W. web search in the Money Now brief ==");
  const wOff = MONEY_MOD.briefCallOptions({}), wOn = MONEY_MOD.briefCallOptions({ ENABLE_WEB_SEARCH: "true" });
  check("W1. switched off: no tool (the five-argument call); on: web search, at most 10", wOff === undefined && MONEY_MOD.briefCallOptions({ ENABLE_WEB_SEARCH: "TRUE" }) === undefined &&
    wOn && wOn.tools.length === 1 && wOn.tools[0].name === "web_search" && wOn.tools[0].max_uses === 10, J(wOn));

  /* ══ Z ══ */
  console.log("\n== Z ==");
  check("Z1. zero network calls", FETCHES === 0, FETCHES);
  const realSdk = (() => { try { return require.cache[rq.resolve("@anthropic-ai/sdk")] ? 1 : 0; } catch (e) { return 0; } })();
  check("Z2. no real model client was loaded; every model call was the stub", realSdk === 0 && STUB_CALLS.anthropic > 0, J({ realSdk, stub: STUB_CALLS.anthropic }));
  finish();
})().catch(e => { check("the check itself threw", false, e && e.stack); finish(); });
