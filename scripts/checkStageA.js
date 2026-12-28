"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkStageA.js — SA (Dec 21 2026): the Mind of Termaximus, run not read.

   SA 2026-12-21: a new check. BEFORE: none.

   POST /api/oracle and the model call the two weekly passes use (saModelCall,
   callAnthropicText, the daily cap and the model_calls ledger) are lifted from
   server.js with checkTermaximusMemory's lifter and run in a vm on an
   in-memory database with the model a stub. The SA routes run through
   _p21Harness.route; the four SA libs run from their (possibly mutated) text.
   No model call, no network, no database.

     C  the constitution: the core starts with pillar I; CONFIDENTIALITY is
        there; NO_INVENTION_RULE ends the Oracle's system text and TRAILING_SEAL
        ends what it is sent; the cached block carries the constitution
     S  the seal: an assembled Oracle prompt and an assembled agent prompt both
        carry pillars I and XI; SA's own three prompts open with the
        constitution and end with TRAILING_SEAL
     R  ratings: up; down with reasons; a bad reason 400; a 201-character note
        400; another member's answer 404; a member's own message 404; a second
        rating overwrites; the rating comes back with the history; the reply
        carries the saved message_id; the counts block from 3 ratings
     M  MONEY NOW: an estimate without a basis number becomes null; an unknown
        agent is dropped; the gap is null when the goal or the revenue is
        unknown; an unsubscribed member is answered 402; Start creates one
        PENDING proposal and nothing else; the tick is off by default; the
        job_runs claim holds once a day
     K  knowledge: chart items are not forgettable; another member's row 404;
        forget-all without confirm 400; forget-all keeps oracle_sync and
        business_profiles (the goal included)
        SAF 2026-12-21: forget-all also clears only this member's conversation
        and ratings, in order, returns the cleared counts, and a failed step is
        a 500 naming it, never success. BEFORE: it kept the conversation
     L  learning: 19 results waiting, 20 suggested with autonomy off, applied
        with it on; an invented evidence number dropped; Undo removes the lesson
        from the very next assembled prompt; a shared lesson reaches the other
        agent; "false" as text 400; no settings row reads false; the learning
        switch never writes the self-review switch
     G  the ledger: every new model call path writes model_calls with the 5th
        parameter's attribution and passes the daily cap; the 3rd parameter is
        unchanged
     Z  zero network and zero real model calls

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const path = require("path");
const vm = require("vm");
const crypto = require("crypto");
const cp = require("child_process");
const H = require("./_p21Harness");
const s = require("./_shared");

const SERVER = "@server.js", BRAIN = "@config/brain.js", CORE = "@lib/termaximusCore.js", RATINGS = "@lib/oracleRatings.js",
  MONEY = "@lib/moneyNow.js", KNOW = "@lib/oracleKnowledge.js", LEARN = "@lib/learningEngine.js";
const MUTATIONS = {
  "core-not-pillar-first": [[CORE, "const TERMAXIMUS_IDENTITY_CORE = TERMAXIMUS_CONSTITUTION;", "const TERMAXIMUS_IDENTITY_CORE = \"PREAMBLE.\\n\\n\" + TERMAXIMUS_CONSTITUTION;"]],
  "charter-no-pillar-xi": [[CORE, "TERMAXIMUS_PILLAR_I + \"\\n\\n\" + TERMAXIMUS_PILLAR_XI + \"\\n\\n\" + TERMAXIMUS_CONFIDENTIALITY;", "TERMAXIMUS_PILLAR_I + \"\\n\\n\" + TERMAXIMUS_CONFIDENTIALITY;"]],
  "rating-other-member": [[RATINGS, "    .eq(\"id\", value.message_id)\n    .eq(\"user_id\", userId)\n", "    .eq(\"id\", value.message_id)\n"],
    [RATINGS, "if (!msg.data || msg.data.user_id !== userId || msg.data.role !== \"assistant\")", "if (!msg.data || msg.data.role !== \"assistant\")"]],
  "rating-user-role": [[RATINGS, "if (!msg.data || msg.data.user_id !== userId || msg.data.role !== \"assistant\")", "if (!msg.data || msg.data.user_id !== userId)"]],
  "rating-any-reason": [[RATINGS, "if (typeof reasons[i] !== \"string\" || RATING_REASONS.indexOf(reasons[i]) === -1) {", "if (typeof reasons[i] !== \"string\") {"]],
  "rating-note-201": [[RATINGS, "const NOTE_MAX = 200;", "const NOTE_MAX = 201;"]],
  "rating-insert": [[RATINGS, "    .upsert({\n      user_id: userId,", "    .insert({\n      user_id: userId,"]],
  "rating-not-restored": [[SERVER, "return m && oracleRated[String(m.id)] ? Object.assign({}, m, { rating: oracleRated[String(m.id)] }) : m;", "return m;"]],
  // SB 2026-12-21: the reply now carries the tool fields too (Object.assign). BEFORE: the anchor was res.json({ reply: aiText, message_id: oracleSavedMessageId }).
  // SC 2026-12-23: the reply line also carries fallback: true after a fallback. BEFORE: anchored on the line without it
  "reply-no-message-id": [[SERVER, "res.json(Object.assign({ reply: aiText, message_id: oracleSavedMessageId }, oracleToolFields, oracleFellBack ? { fallback: true } : {}));", "res.json(Object.assign({ reply: aiText, message_id: null }, oracleToolFields, oracleFellBack ? { fallback: true } : {}));"]],
  "feedback-not-read": [[SERVER, "oracleTmReads[5], oracleTmReads[6]", "oracleTmReads[6]"]],
  "estimate-no-basis": [[MONEY, "        basis != null && Number.isFinite(basis) && numbers.indexOf(basis) !== -1) {", "        true) {"]],
  "unknown-agent-kept": [[MONEY, "if (typeof m.agent_type !== \"string\" || types.indexOf(m.agent_type) === -1) return;", "if (typeof m.agent_type !== \"string\") return;"]],
  "gap-unknown-revenue-zero": [[MONEY, "  if (revenueDollars == null || !Number.isFinite(Number(revenueDollars))) return null;\n", ""]],
  "start-no-subscription": [[SERVER, "app.post(\"/api/money-now/start\", requireAuth, requireActiveSubscription, async function", "app.post(\"/api/money-now/start\", requireAuth, async function"]],
  "start-approved": [[SERVER, "        status:        \"pending\",\n        created_at:    nowIso()\n      })\n      .select(\"id, agent_type, action_type, title, status\")", "        status:        \"approved\",\n        created_at:    nowIso()\n      })\n      .select(\"id, agent_type, action_type, title, status\")"]],
  "money-tick-on": [[MONEY, "if (env.ENABLE_MONEY_NOW !== \"true\") return { skipped: \"disabled\" };", "if (env.ENABLE_MONEY_NOW === \"false\") return { skipped: \"disabled\" };"]],
  "learning-tick-on": [[LEARN, "if (env.ENABLE_LEARNING_ENGINE !== \"true\") return { skipped: \"disabled\" };", "if (env.ENABLE_LEARNING_ENGINE === \"false\") return { skipped: \"disabled\" };"]],
  "claim-twice": [[MONEY, "    .or(\"last_run_on.is.null,last_run_on.neq.\" + day)\n", ""]],
  "chart-forgettable": [[KNOW, "clip(born, TEXT_MAX), \"From your Oracle profile\", s.updated_at, false));", "clip(born, TEXT_MAX), \"From your Oracle profile\", s.updated_at, true));"]],
  "forget-other-member": [[KNOW, "r = await supabase.from(\"agent_memory\").delete().eq(\"id\", id).eq(\"user_id\", userId)", "r = await supabase.from(\"agent_memory\").delete().eq(\"id\", id)"]],
  "forget-all-no-confirm": [[SERVER, "if (!req.body || req.body.confirm !== true) return res.status(400)", "if (!req.body) return res.status(400)"]],
  // SAF 2026-12-21: re-anchored on the new forgetAll's last line. BEFORE: anchored on "if (mem.error) throw mem.error;" of the old forgetAll
  "forget-all-profile": [[KNOW, "  return { ok: true, cleared: cleared };", "  await supabase.from(\"oracle_sync\").delete().eq(\"user_id\", userId);\n  return { ok: true, cleared: cleared };"]],
  // SAF 2026-12-21: the forget-all mutations of K7 to K12. BEFORE: none
  "forget-all-goal": [[KNOW, "  return { ok: true, cleared: cleared };", "  await supabase.from(\"business_profiles\").update({ revenue_goal: null }).eq(\"user_id\", userId);\n  return { ok: true, cleared: cleared };"]],
  "forget-all-keeps-messages": [[KNOW, "    [\"messages\", false, function () { return supabase.from(\"oracle_messages\").delete().eq(\"user_id\", userId).select(\"id\"); }],\n", ""]],
  "forget-all-other-messages": [[KNOW, "supabase.from(\"oracle_messages\").delete().eq(\"user_id\", userId)", "supabase.from(\"oracle_messages\").delete().neq(\"user_id\", \"\")"]],
  "forget-all-other-ratings": [[KNOW, "supabase.from(\"oracle_ratings\").delete().eq(\"user_id\", userId)", "supabase.from(\"oracle_ratings\").delete().neq(\"user_id\", \"\")"]],
  "forget-all-partial-success": [[KNOW, "    if (r.error) return { ok: false, step: name, error: String(r.error.message || r.error), cleared: cleared };", "    if (r.error) { cleared[name] = 0; continue; }"]],
  "forget-all-failure-200": [[SERVER, "return res.status(500).json({ forgotten: false, step: forgot.step,", "return res.status(200).json({ forgotten: true, step: forgot.step,"]],
  "forget-all-failure-unnamed": [[SERVER, "error: \"Forgetting stopped at the \" + forgot.step + \" step. \" +", "error: \"Something went wrong. \" +"]],
  "forget-all-no-counts": [[SERVER, "lessons: forgot.cleared.lessons, cleared: forgot.cleared });", "lessons: forgot.cleared.lessons });"]],
  "forget-all-memories-first": [[KNOW, "    [\"messages\", false, function () { return supabase.from(\"oracle_messages\").delete().eq(\"user_id\", userId).select(\"id\"); }],\n", ""],
    [KNOW, "    [\"lessons\", true, function ()", "    [\"messages\", false, function () { return supabase.from(\"oracle_messages\").delete().eq(\"user_id\", userId).select(\"id\"); }],\n    [\"lessons\", true, function ()"]],
  "apply-at-19": [[LEARN, "const MIN_APPLY_SAMPLE = 20;", "const MIN_APPLY_SAMPLE = 19;"]],
  "autonomy-ignored": [[LEARN, "return autonomy === true ? \"applied\" : \"suggested\";", "return \"suggested\";"]],
  "invented-evidence": [[LEARN, "if (evNumbers.some(function (n) { return numbers.indexOf(n) === -1; })) return;", ""]],
  "undone-still-read": [[LEARN, "      .eq(\"status\", \"applied\")\n      .or(", "      .in(\"status\", [\"applied\", \"undone\"])\n      .or("]],
  "shared-dropped": [[LEARN, "return l && (l.agent_type === agentType || (Array.isArray(l.shared_with) && l.shared_with.indexOf(agentType) !== -1));", "return l && l.agent_type === agentType;"]],
  "settings-text-accepted": [[LEARN, "typeof body.analytics_autonomy !== \"boolean\"", "body.analytics_autonomy === undefined"]],
  "settings-missing-true": [[LEARN, "return !!(r.data && r.data.analytics_autonomy === true);", "return !(r.data && r.data.analytics_autonomy === false);"]],
  "ledger-no-attribution": [[SERVER, "return callAnthropicText(prompt, maxTokens, userId || null, model, { user_id: userId || null, agent_type: agentType, route: route });", "return callAnthropicText(prompt, maxTokens, userId || null, model);"]],
  // CMD 2026-12-22: the anchor carries this week's order too; the mutant drops only the lessons. BEFORE: no order in either
  "lessons-unwired": [[SERVER, "specialistNotes, undefined, { agentType: agentType, lessons: agentLessons, order: agentWeekOrder });", "specialistNotes, undefined, { agentType: agentType, order: agentWeekOrder });"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, BRAIN, CORE, RATINGS, MONEY, KNOW, LEARN]);
const { FILES, check, finish, libRequire } = T;
const SRC = FILES[SERVER];
const REPO = H.REPO;
const rq = require("module").createRequire(path.join(REPO, "server.js"));

/* ── the core, the brain and the SA libs, from their (possibly mutated) text ── */
const CORE_MOD = libRequire("./lib/termaximusCore");
const RATINGS_MOD = libRequire("./lib/oracleRatings");
const MONEY_MOD = libRequire("./lib/moneyNow");
const KNOW_MOD = libRequire("./lib/oracleKnowledge");
const LEARN_MOD = libRequire("./lib/learningEngine");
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
const { TERMAXIMUS_CONSTITUTION: CONSTITUTION, TERMAXIMUS_PILLAR_I: PILLAR_I, TERMAXIMUS_PILLAR_XI: PILLAR_XI,
  TERMAXIMUS_IDENTITY_CORE: IDENTITY, TERMAXIMUS_CONFIDENTIALITY: CONF, TRAILING_SEAL: SEAL } = CORE_MOD;
const NO_INVENTION = BRAIN_MOD.NO_INVENTION_RULE;
const textOf = (sys) => Array.isArray(sys) ? sys.map(b => (b && b.text) || "").join("") : String(sys || "");
const lastMessageText = (args) => { const m = args && args.messages && args.messages[args.messages.length - 1]; return m ? textOf(Array.isArray(m.content) ? m.content : [{ text: m.content }]) : ""; };
let FETCHES = 0;
const STUB_CALLS = { anthropic: 0 };

/* ── the lifter (checkTermaximusMemory's) ── */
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
/* saModelCall and callAnthropicText, with the real daily cap and the real model_calls ledger. */
const LEDGER_CODE = lifter(SRC, BASE_STUBS)("useBillingPlans(PLAN_CONFIG);\n\nvar __sa = { saModelCall: saModelCall, callAnthropicText: callAnthropicText };");
/* the real subscription gate, with the plan reader and the gate log stubbed */
const GATE_CODE = lifter(SRC, BASE_STUBS.filter(n => n !== "requireActiveSubscription").concat(["getUserPlan", "recordGateDecision"]))("var __gate = requireActiveSubscription;");

/* ── the in-memory database: filters, or(), contains, upsert on a conflict key, unique keys ── */
const NOW = Date.parse("2026-12-21T12:00:00.000Z");
const UNIQUE = { job_runs: ["job_name"], money_now_briefs: ["week_start"] };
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
const writesOf = (db) => db.log.filter(q => q.op !== "select");

/* ── the model stub: the brief, the moves and the lessons answer in their own shapes ── */
function anthropicStub(o) {
  o = o || {};
  const calls = [];
  class Anthropic {
    constructor() {
      this.messages = { create: async (args) => {
        STUB_CALLS.anthropic++;
        calls.push(JSON.parse(JSON.stringify(args)));
        const all = JSON.stringify(args);
        let text = o.reply || "The stars are clear.";
        if (all.indexOf("MONEY NOW: THE WEEKLY BRIEF") !== -1) text = "Small software is working now (proven).";
        else if (all.indexOf("MONEY NOW: THIS MEMBER'S MOVES") !== -1) text = JSON.stringify([{ title: "Post the bundle", agent_type: "social", why: "It sold before.", estimate_cents: null, estimate_basis: null, estimate_label: "estimate not available" }]);
        else if (all.indexOf("LEARNING FROM RESULTS") !== -1) text = o.lessons || "[]";
        return { model: args.model, stop_reason: "end_turn", usage: { input_tokens: 10, output_tokens: 5 }, content: [{ type: "text", text }] };
      } };
    }
  }
  return { Anthropic, calls };
}

/* ── the worlds ── */
const MEMBER = "aaaaaaaa-0000-4000-8000-000000000001", OTHER = "dddddddd-0000-4000-8000-000000000004";
const iso = (ms) => new Date(ms).toISOString();
const FixedDate = (() => { const D = Date; class F extends D { constructor(...a) { if (a.length) super(...a); else super(NOW); } static now() { return NOW; } } return F; })();
const ENV = { ANTHROPIC_API_KEY: "sk-check", PLATFORM_DAILY_SPEND_CAP_USD: "1000000" };
const U = (n) => "5a000000-0000-4000-8000-" + String(n).padStart(12, "0");
function oracleWorld(extra) {
  return Object.assign({
    users: [{ id: MEMBER, role: "user" }, { id: OTHER, role: "user" }],
    oracle_sync: [{ user_id: MEMBER, birth_name: "Ada Wynn Lunt", birth_date: "1940-11-12", birth_time: "14:30", birth_place: "Paris, France", current_location: "Leeds", path_focus: "Build" }],
    business_profiles: [{ user_id: MEMBER, business_name: "Acme Herbs", industry: "Herbal remedies" }],
    oracle_messages: [], agent_memory: [], model_calls: [], termaximus_guard_log: [], termaximus_council: [], termaximus_web_searches: []
  }, extra || {});
}
function serverCtx(code, db, stub, logs, handlers, env, extra) {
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
    app: { post(p) { handlers[p] = arguments[arguments.length - 1]; }, get() {}, use() {} }
  };
  Object.assign(ctx, extra || {});
  vm.createContext(ctx);
  vm.runInContext(code, ctx);
  return ctx;
}
const settle = async (n) => { for (let i = 0; i < (n || 40); i++) await new Promise(r => setImmediate(r)); };
async function askOracle(db) {
  const stub = anthropicStub();
  const handlers = {}, logs = [];
  serverCtx(ORACLE_CODE, db, stub, logs, handlers);
  const req = { user: { id: MEMBER, role: "user" }, headers: {}, files: [], body: { message: "What does my chart say about this year?" } };
  const res = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
  let error = null;
  await handlers["/api/oracle"](req, res, e => { error = e; });
  await settle(60);
  const first = stub.calls[0] || null;
  return { first, blocks: first && Array.isArray(first.system) ? first.system : [], system: first ? textOf(first.system) : "", last: lastMessageText(first), res, error, logs };
}
const AGENTS = { sales: "x", seo: "x", social: "x", analytics: "x", content: "x" };
function route(method, routePath, db, extra) {
  return H.route(SRC, method, routePath, Object.assign({
    supabase: db.client, process: { env: Object.assign({}, ENV) }, fetch: () => { FETCHES++; throw new Error("no network"); },
    AGENT_SYSTEM_PROMPTS: AGENTS, nowIso: () => iso(NOW)
  }, extra || {}), (n) => serverRequire(n));
}
async function call(handler, req) {
  if (!handler) return { status: 0, body: null, err: new Error("route not lifted") };
  const out = await handler(Object.assign({ user: { id: MEMBER } }, req));
  if (process.env.SA_DEBUG) console.log("    debug " + out.status + " " + String(JSON.stringify(out.body)).slice(0, 300) + " " + ((out.err && out.err.stack) || "").slice(0, 400));
  await settle(10);
  return out;
}
/* The agent prompt as handleAiTaskRequest assembles it: the lessons read, then buildAgentSystemPrompt. */
async function agentPrompt(db, agentType) {
  const lessons = await LEARN_MOD.lessonsFor({ supabase: db.client, userId: MEMBER, agentType });
  return BRAIN_MOD.buildAgentSystemPrompt("AGENT BRAIN for " + agentType + ".", { business_name: "Acme Herbs" }, null, [], undefined, undefined, { agentType, lessons });
}
const proposals = (n, agent, status) => Array.from({ length: n }, (_, i) => ({ id: crypto.randomUUID(), user_id: MEMBER, agent_type: agent, status: status || "approved", decided_at: "2026-12-16T12:" + String(i % 60).padStart(2, "0") + ":00.000Z" }));
const lessonReply = (value, sample, extra) => JSON.stringify([Object.assign({ agent_type: "sales", title: "Lead with the bundle", body: "Members approved bundle offers.", evidence: { metric: "approved proposals", value, period: "week of 2026-12-14", sample_size: sample }, shared_with: [] }, extra || {})]);
const stubModel = (text) => async () => ({ text, model: "stub" });

(async function main() {
  console.log("\n== C, S: the constitution and the seal ==");
  check("C0. the Oracle route, the ledger path and the subscription gate are lifted", !!ORACLE_CODE && /var __sa = /.test(LEDGER_CODE) && /var __gate = /.test(GATE_CODE));
  check("C1. the core starts with pillar I, and pillar I is \"Never harm\"", IDENTITY.indexOf(PILLAR_I) === 0 && /^I\. Never harm\./.test(PILLAR_I) && CONSTITUTION.indexOf(PILLAR_I) === 0);
  const ow = fakeDb(oracleWorld());
  const A = await askOracle(ow);
  check("C2. CONFIDENTIALITY is in the Oracle's system text", A.system.indexOf(CONF) !== -1, A.error && A.error.message);
  check("C3. NO_INVENTION_RULE ends the Oracle's system text", NO_INVENTION && A.system.endsWith(NO_INVENTION), A.system.slice(-200));
  check("C4. TRAILING_SEAL is the very last text the Oracle is sent", A.last.endsWith(SEAL), A.last.slice(-200));
  const cached = A.blocks.find(b => b && b.cache_control);
  check("C5. the cached block carries the whole constitution", !!cached && cached.text.indexOf(CONSTITUTION) !== -1);
  check("S1. the assembled Oracle prompt carries pillars I and XI", A.system.indexOf(PILLAR_I) !== -1 && A.system.indexOf(PILLAR_XI) !== -1);
  const ap = await agentPrompt(fakeDb({}), "sales");
  check("S2. an assembled agent prompt carries pillars I and XI, CONFIDENTIALITY, and ends with NO_INVENTION_RULE",
    ap.indexOf(PILLAR_I) !== -1 && ap.indexOf(PILLAR_XI) !== -1 && ap.indexOf(CONF) !== -1 && ap.endsWith(NO_INVENTION));
  const own = [MONEY_MOD.briefPrompt("2026-12-21"), MONEY_MOD.movesPrompt({ brief: "b", inputs: "i", agentTypes: ["sales"] }), LEARN_MOD.lessonsPrompt({ inputs: "i", agentTypes: ["sales"] })];
  check("S3. SA's three prompts open with the constitution, carry CONFIDENTIALITY and end with TRAILING_SEAL",
    own.every(p => textOf(p).indexOf(CONSTITUTION) === 0 && textOf(p).indexOf(CONF) !== -1 && textOf(p).endsWith(SEAL)), own.map(p => textOf(p).slice(0, 40)).join(" | "));

  console.log("\n== R: ratings ==");
  const A1 = U(1), U1 = U(2), O1 = U(3);
  const rdb = fakeDb({ oracle_messages: [{ id: A1, user_id: MEMBER, role: "assistant", content: "x" }, { id: U1, user_id: MEMBER, role: "user", content: "q" }, { id: O1, user_id: OTHER, role: "assistant", content: "y" }], oracle_ratings: [] });
  const put = route("put", "/api/oracle/ratings", rdb);
  let r = await call(put, { body: { message_id: A1, rating: "up", user_id: OTHER } });
  check("R1. up: 200, stored under the session's member, never the body's", r.status === 200 && rowsOf(rdb, "oracle_ratings").length === 1 && rowsOf(rdb, "oracle_ratings")[0].user_id === MEMBER && rowsOf(rdb, "oracle_ratings")[0].rating === "up", JSON.stringify(r.body));
  r = await call(put, { body: { message_id: A1, rating: "down", reasons: ["Too long", "Not accurate"], note: "Shorter please." } });
  const one = rowsOf(rdb, "oracle_ratings");
  check("R2. down with reasons and a note: 200, stored", r.status === 200 && one.length === 1 && one[0].rating === "down" && JSON.stringify(one[0].reasons) === JSON.stringify(["Too long", "Not accurate"]) && one[0].note === "Shorter please.", JSON.stringify(one));
  check("R3. a second rating overwrites the first (one row per answer)", one.length === 1);
  const before = writesOf(rdb).length;
  r = await call(put, { body: { message_id: A1, rating: "down", reasons: ["Too rude"] } });
  check("R4. a reason outside the four: 400, nothing written", r.status === 400 && writesOf(rdb).length === before);
  r = await call(put, { body: { message_id: A1, rating: "down", note: "n".repeat(201) } });
  const r200 = await call(put, { body: { message_id: A1, rating: "down", note: "n".repeat(200) } });
  check("R5. a 201-character note: 400; 200 characters: 200", r.status === 400 && r200.status === 200, r.status + " " + r200.status);
  r = await call(put, { body: { message_id: O1, rating: "up" } });
  check("R6. another member's answer: 404, nothing stored for it", r.status === 404 && !rowsOf(rdb, "oracle_ratings").some(x => x.message_id === O1));
  r = await call(put, { body: { message_id: U1, rating: "up" } });
  check("R7. the member's own message (role user): 404", r.status === 404 && !rowsOf(rdb, "oracle_ratings").some(x => x.message_id === U1));
  const getOracle = route("get", "/api/oracle", rdb);
  r = await call(getOracle, {});
  const msgs = (r.body && r.body.messages) || [];
  const rated = msgs.find(m => m.id === A1), plain = msgs.find(m => m.id === U1);
  check("R8. the history carries the rating on the rated answer, and nothing on others", r.status === 200 && rated && rated.rating && rated.rating.rating === "down" && plain && plain.rating === undefined, JSON.stringify(msgs).slice(0, 300));
  const saved = rowsOf(ow, "oracle_messages").find(m => m.role === "assistant");
  check("R9. POST /api/oracle answers {reply, message_id}, the saved answer's id", A.res.body && typeof A.res.body.reply === "string" && saved && A.res.body.message_id === saved.id, JSON.stringify(A.res.body));
  const fdb = fakeDb(oracleWorld({ oracle_ratings: [1, 2, 3].map(i => ({ user_id: MEMBER, message_id: U(10 + i), rating: "down", reasons: ["Too long"], updated_at: iso(NOW - i * 1000) })) }));
  const F3 = await askOracle(fdb);
  const fdb2 = fakeDb(oracleWorld({ oracle_ratings: [1, 2].map(i => ({ user_id: MEMBER, message_id: U(10 + i), rating: "down", reasons: ["Too long"], updated_at: iso(NOW - i * 1000) })) }));
  const F2 = await askOracle(fdb2);
  const fb3 = RATINGS_MOD.feedbackText(rowsOf(fdb, "oracle_ratings"));
  check("R10. from 3 ratings the counts block is in the Oracle's prompt, before NO_INVENTION_RULE; under 3, none",
    !!fb3 && F3.system.indexOf(fb3) !== -1 && F3.system.indexOf(fb3) < F3.system.lastIndexOf(NO_INVENTION) && !RATINGS_MOD.feedbackText(rowsOf(fdb2, "oracle_ratings")) && F2.system.indexOf("Too long") === -1);

  console.log("\n== M: MONEY NOW ==");
  const mv = MONEY_MOD.validateMoves(JSON.stringify([
    { title: "A", agent_type: "sales", why: "w", estimate_cents: 50000, estimate_basis: null },
    { title: "B", agent_type: "seo", why: "w", estimate_cents: 50000, estimate_basis: 999 },
    { title: "C", agent_type: "social", why: "w", estimate_cents: 30000, estimate_basis: 12 },
    { title: "D", agent_type: "astrologer", why: "w", estimate_cents: null }
  ]), { agentTypes: ["sales", "seo", "social"], inputNumbers: [12, 340] });
  const byTitle = (t) => mv.find(m => m.title === t) || {};
  check("M1. an estimate with no basis number, or a basis not in the member's figures, becomes null (\"estimate not available\")",
    byTitle("A").estimate_cents === null && byTitle("B").estimate_cents === null && byTitle("A").estimate_label === MONEY_MOD.LABEL_NONE, JSON.stringify(mv));
  check("M2. a kept estimate (basis 12 is the member's) stays, and comes first", byTitle("C").estimate_cents === 30000 && mv[0].title === "C");
  const mvU = MONEY_MOD.validateMoves(JSON.stringify([{ title: "D", agent_type: "astrologer", why: "w", estimate_cents: null }, { title: "E", agent_type: "sales", why: "w", estimate_cents: null }]), { agentTypes: ["sales"], inputNumbers: [] });
  check("M3. an unknown agent type is dropped", !mv.some(m => m.title === "D") && mvU.length === 1 && mvU[0].title === "E", JSON.stringify(mvU));
  check("M4. the gap is null when the goal or the revenue is unknown, a number when both are",
    MONEY_MOD.computeGapCents(null, 1200) === null && MONEY_MOD.computeGapCents(500000, null) === null && MONEY_MOD.computeGapCents(500000, 1200) === 380000);
  const gdb = fakeDb({ business_profiles: [{ user_id: MEMBER, business_name: "Acme Herbs", updated_at: iso(NOW) }] });
  const grow = await MONEY_MOD.generateMemberMoves({ supabase: gdb.client, callModel: stubModel(JSON.stringify([{ title: "Post", agent_type: "social", why: "w", estimate_cents: null }])), userId: MEMBER, brief: "b", agentTypes: ["social"], now: NOW });
  check("M5. a member with no goal written: the stored week's gap is null", grow.gap_cents === null && rowsOf(gdb, "money_now_member").length === 1 && rowsOf(gdb, "money_now_member")[0].gap_cents === null);
  const routeHas = (sig) => SRC.indexOf(sig) !== -1;
  const gateLogs = [];
  const gateCtx = { console: { log() {}, error: (...a) => gateLogs.push(a.join(" ")), warn() {} }, process: { env: {} }, require: serverRequire, Date: FixedDate, setTimeout, setImmediate,
    getUserPlan: async () => ({ active: false, plan: null, inactive_reason: "no_subscription" }), recordGateDecision() {}, supabase: fakeDb({}).client };
  vm.createContext(gateCtx); vm.runInContext(GATE_CODE, gateCtx);
  const gres = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } };
  let nextCalled = false;
  await gateCtx.__gate({ user: { id: MEMBER }, method: "GET", route: { path: "/api/money-now" } }, gres, () => { nextCalled = true; });
  check("M6. an unsubscribed member is answered 402 by the gate both MONEY NOW routes carry, and never reaches them",
    gres.statusCode === 402 && !nextCalled && routeHas("app.get(\"/api/money-now\", requireAuth, requireActiveSubscription, async function") &&
    routeHas("app.post(\"/api/money-now/start\", requireAuth, requireActiveSubscription, async function"), gres.statusCode + " " + nextCalled);
  /* GIFT 2026-12-28: checkStageA.js moves follow the current week. BEFORE: fixed to the week of December 21.
     The app's own weekStartOf with no date, the way memberWeek calls it for the route. */
  const weekStart = MONEY_MOD.weekStartOf();
  const sdb = fakeDb({ money_now_member: [{ user_id: MEMBER, week_start: weekStart, gap_cents: null, moves: [{ title: "Post the bundle", agent_type: "social", why: "w", estimate_cents: null, estimate_label: "estimate not available" }] }], agent_proposals: [] });
  const startStub = anthropicStub();
  const start = route("post", "/api/money-now/start", sdb, { Anthropic: startStub.Anthropic });
  r = await call(start, { body: { move_index: 0 } });
  const w = writesOf(sdb);
  check("M7. Start creates exactly one PENDING proposal and nothing else (no run, no model call)",
    r.status === 200 && r.body && r.body.proposal && r.body.proposal.status === "pending" && w.length === 1 && w[0].table === "agent_proposals" && w[0].op === "insert" &&
    w[0].payload.status === "pending" && w[0].payload.user_id === MEMBER && startStub.calls.length === 0, JSON.stringify(r.body) + " " + JSON.stringify(w.map(q => q.table + ":" + q.op)));
  const r3 = await call(start, { body: { move_index: 3 } }), r1 = await call(start, { body: { move_index: 1 } });
  check("M8. Start with move_index 3: 400; a move that is not there: 404", r3.status === 400 && r1.status === 404 && writesOf(sdb).length === 1);
  const mdb = fakeDb({}, (q) => q.table === "money_now_member" ? { code: "42P01", message: "relation \"money_now_member\" does not exist" } : null);
  r = await call(route("get", "/api/money-now", mdb), {});
  check("M9. before migration 234: GET /api/money-now answers {available:false}, which the page hides", r.status === 200 && r.body && r.body.available === false);
  const tdb = fakeDb({});
  const offM = await MONEY_MOD.moneyNowTick({ supabase: tdb.client, env: {}, now: NOW, callModel: () => { throw new Error("called"); } });
  const offL = await LEARN_MOD.learningTick({ supabase: tdb.client, env: {}, now: NOW, callModel: () => { throw new Error("called"); } });
  check("M10. both ticks are off by default: no claim, no read, no model call", offM.skipped === "disabled" && offL.skipped === "disabled" && tdb.log.length === 0);
  const cdb = fakeDb({});
  const c1 = await MONEY_MOD.claimJobDay({ supabase: cdb.client, jobName: "weekly_money_now", day: "2026-12-21" });
  const c2 = await MONEY_MOD.claimJobDay({ supabase: cdb.client, jobName: "weekly_money_now", day: "2026-12-21" });
  const c3 = await MONEY_MOD.claimJobDay({ supabase: cdb.client, jobName: "weekly_money_now", day: "2026-12-28" });
  await MONEY_MOD.finishJobRun({ supabase: cdb.client, jobName: "weekly_money_now", nowIso: () => iso(NOW) });
  check("M11. the job_runs claim holds once a day (first wins, the same day loses, the next week wins) and is closed",
    c1 === true && c2 === false && c3 === true && rowsOf(cdb, "job_runs").length === 1 && rowsOf(cdb, "job_runs")[0].finished_at === iso(NOW), [c1, c2, c3].join(","));
  const claimSelf = (() => { const i = SRC.indexOf("async function claimSelfReviewDay() {"); return i < 0 ? "" : SRC.slice(i, s.braceMatch(SRC, SRC.indexOf("{", i)) + 1); })();
  check("M12. the claim is selfReview's (insert, 23505, the is-distinct-from-today update)", claimSelf.indexOf(".or(\"last_run_on.is.null,last_run_on.neq.\" + today)") !== -1 &&
    FILES[MONEY].indexOf(".or(\"last_run_on.is.null,last_run_on.neq.\" + day)") !== -1 && FILES[MONEY].indexOf("if (insertResult.error.code !== \"23505\")") !== -1);

  console.log("\n== K: what Termaximus knows ==");
  const MEM1 = U(21), MEM2 = U(22), SOUL = U(23), LES1 = U(24), OTHER_MEM = U(25);
  const kseed = () => ({
    oracle_sync: [{ user_id: MEMBER, birth_name: "Ada Wynn Lunt", birth_date: "1940-11-12", birth_time: "14:30", birth_place: "Paris", life_details: "My book.", updated_at: iso(NOW) }],
    business_profiles: [{ id: U(26), user_id: MEMBER, business_name: "Acme Herbs", revenue_goal: "$5,000 a month", updated_at: iso(NOW) }],
    oracle_messages: [{ id: U(27), user_id: MEMBER, role: "user", content: "hi" }],
    agent_memory: [
      { id: MEM1, user_id: MEMBER, agent_type: "oracle", memory_key: "oracle_distilled_1", content: "I sell herbs in Leeds.", created_at: iso(NOW - 1000) },
      { id: MEM2, user_id: MEMBER, agent_type: "oracle", memory_key: "oracle_distilled_2", content: "Mornings suit me.", created_at: iso(NOW - 2000) },
      { id: SOUL, user_id: MEMBER, agent_type: "oracle", memory_key: "oracle_soul_record", content: "Builds steadily.", updated_at: iso(NOW) },
      { id: OTHER_MEM, user_id: OTHER, agent_type: "oracle", memory_key: "oracle_distilled_1", content: "Not yours.", created_at: iso(NOW) }],
    agent_lessons: [{ id: LES1, user_id: MEMBER, agent_type: "sales", title: "Lead with the bundle", sample_size: 20, status: "applied", updated_at: iso(NOW) }]
  });
  const kdb = fakeDb(kseed());
  r = await call(route("get", "/api/oracle/knowledge", kdb), {});
  const g = (r.body && r.body.groups) || {};
  check("K1. chart and business items are never forgettable; what you told me and lessons are",
    r.status === 200 && (g.chart || []).length >= 1 && g.chart.every(x => x.forgettable === false) && (g.business || []).every(x => x.forgettable === false) &&
    (g.told || []).length === 3 && g.told.every(x => x.forgettable === true) && (g.learned || []).length === 1 && g.learned[0].forgettable === true, JSON.stringify(g).slice(0, 400));
  check("K2. no item carries a prompt, an instruction or another member's text", JSON.stringify(g).indexOf("Not yours") === -1 && JSON.stringify(g).indexOf(CONF.slice(0, 40)) === -1);
  const del = route("delete", "/api/oracle/knowledge/:kind/:id", kdb);
  const d1 = await call(del, { params: { kind: "memory", id: OTHER_MEM } });
  const d2 = await call(del, { params: { kind: "chart", id: "birth" } });
  check("K3. forgetting another member's memory: 404, their row stays; a chart item: 404", d1.status === 404 && d2.status === 404 && rowsOf(kdb, "agent_memory").some(x => x.id === OTHER_MEM));
  const d3 = await call(del, { params: { kind: "memory", id: MEM1 } });
  const d4 = await call(del, { params: { kind: "lesson", id: LES1 } });
  check("K4. forgetting one's own memory deletes it; one's own lesson becomes \"forgotten\"", d3.status === 200 && !rowsOf(kdb, "agent_memory").some(x => x.id === MEM1) &&
    d4.status === 200 && rowsOf(kdb, "agent_lessons")[0].status === "forgotten");
  /* SAF 2026-12-21: forget-all is tried on a seed with two members' conversations and ratings. BEFORE: on kseed() alone */
  const MSG_OTHER = U(28), RAT1 = U(29), RAT2 = U(30), RAT_OTHER = U(31);
  const aseed = () => Object.assign(kseed(), {
    oracle_messages: [{ id: U(27), user_id: MEMBER, role: "user", content: "hi" }, { id: U(32), user_id: MEMBER, role: "assistant", content: "Welcome." },
      { id: MSG_OTHER, user_id: OTHER, role: "user", content: "Not yours." }],
    oracle_ratings: [{ id: RAT1, user_id: MEMBER, message_id: U(32), rating: "up", reasons: [] }, { id: RAT2, user_id: MEMBER, message_id: U(27), rating: "down", reasons: ["Too long"] },
      { id: RAT_OTHER, user_id: OTHER, message_id: MSG_OTHER, rating: "up", reasons: [] }]
  });
  const adb = fakeDb(aseed());
  const fa = route("post", "/api/oracle/knowledge/forget-all", adb);
  const n1 = await call(fa, { body: {} }), n2 = await call(fa, { body: { confirm: "true" } });
  check("K5. forget-all without confirm: 400 (and confirm \"true\" as text: 400); nothing changed", n1.status === 400 && n2.status === 400 && writesOf(adb).length === 0);
  const syncBefore = JSON.stringify(rowsOf(adb, "oracle_sync")), profBefore = JSON.stringify(rowsOf(adb, "business_profiles"));   // SAF 2026-12-21. BEFORE: msgBefore too
  const writesBefore = writesOf(adb).length;
  r = await call(fa, { body: { confirm: true } });
  check("K6. forget-all: every Oracle memory of the member gone, the lesson forgotten, another member's memory kept",
    r.status === 200 && !rowsOf(adb, "agent_memory").some(x => x.user_id === MEMBER) && rowsOf(adb, "agent_memory").some(x => x.id === OTHER_MEM) && rowsOf(adb, "agent_lessons")[0].status === "forgotten", JSON.stringify(r.body));
  // SAF 2026-12-21: K7 keeps the profile and the goal, and no longer the conversation; K8 to K12 are new. BEFORE: K7 "keeps oracle_sync, business_profiles and the conversation exactly"
  check("K7. forget-all keeps oracle_sync and business_profiles exactly, the revenue goal included", JSON.stringify(rowsOf(adb, "oracle_sync")) === syncBefore &&
    JSON.stringify(rowsOf(adb, "business_profiles")) === profBefore && rowsOf(adb, "business_profiles")[0].revenue_goal === "$5,000 a month");
  check("K8. forget-all deletes only this member's conversation and ratings; the other member's message and rating survive",
    !rowsOf(adb, "oracle_messages").some(x => x.user_id === MEMBER) && !rowsOf(adb, "oracle_ratings").some(x => x.user_id === MEMBER) &&
    rowsOf(adb, "oracle_messages").length === 1 && rowsOf(adb, "oracle_messages")[0].id === MSG_OTHER &&
    rowsOf(adb, "oracle_ratings").length === 1 && rowsOf(adb, "oracle_ratings")[0].id === RAT_OTHER, JSON.stringify([rowsOf(adb, "oracle_messages"), rowsOf(adb, "oracle_ratings")]));
  // SC 2026-12-23: forget-all also clears the summary of the older conversation (oracle_summaries, a step before memories;
  // none here, so 0). BEFORE: {messages 2, ratings 2, memories 3, lessons 1}
  check("K9. forget-all returns the cleared counts {messages 2, ratings 2, summary 0, memories 3, lessons 1}",
    r.body && r.body.forgotten === true && JSON.stringify(r.body.cleared) === JSON.stringify({ messages: 2, ratings: 2, summary: 0, memories: 3, lessons: 1 }), JSON.stringify(r.body));
  // SC 2026-12-23: the summary (oracle_summaries) between ratings and memories. BEFORE: messages, ratings, memories, lessons
  check("K10. the steps run in order: messages, ratings, summary, memories, lessons",
    JSON.stringify(writesOf(adb).slice(writesBefore).map(q => q.table)) === JSON.stringify(["oracle_messages", "oracle_ratings", "oracle_summaries", "agent_memory", "agent_lessons"]), JSON.stringify(writesOf(adb).slice(writesBefore).map(q => q.table)));
  const failAt = (table) => (q) => q.table === table && q.op !== "select" ? { code: "XX000", message: "stubbed failure" } : null;
  const realErr = console.error; console.error = () => {};
  let kf1, kf2, kfdb1, kfdb2;
  try {
    kfdb1 = fakeDb(aseed(), failAt("oracle_messages"));
    kf1 = await call(route("post", "/api/oracle/knowledge/forget-all", kfdb1), { body: { confirm: true } });
    kfdb2 = fakeDb(aseed(), failAt("agent_memory"));
    kf2 = await call(route("post", "/api/oracle/knowledge/forget-all", kfdb2), { body: { confirm: true } });
  } finally { console.error = realErr; }
  check("K11. a failure at the messages step: 500 naming the step, nothing claimed, nothing cleared after it",
    kf1.status === 500 && kf1.body && kf1.body.forgotten !== true && kf1.body.step === "messages" && /messages step/.test(kf1.body.error || "") && /Nothing was cleared/.test(kf1.body.error || "") &&
    JSON.stringify(kf1.body.cleared) === "{}" && rowsOf(kfdb1, "oracle_ratings").length === 3 && rowsOf(kfdb1, "agent_memory").length === 4 && rowsOf(kfdb1, "agent_lessons")[0].status === "applied", JSON.stringify(kf1.body));
  check("K12. a failure at the memories step: 500 naming it and what was already cleared (messages 2, ratings 2); lessons untouched",
    kf2.status === 500 && kf2.body && kf2.body.forgotten !== true && kf2.body.step === "memories" && /memories step/.test(kf2.body.error || "") &&
    // SC 2026-12-23: cleared counts the summary too (0 here); the message the page shows is word for word as before. BEFORE: { messages 2, ratings 2 }
    /Already cleared: messages \(2\), ratings \(2\)\./.test(kf2.body.error || "") && JSON.stringify(kf2.body.cleared) === JSON.stringify({ messages: 2, ratings: 2, summary: 0 }) &&
    rowsOf(kfdb2, "agent_memory").length === 4 && rowsOf(kfdb2, "agent_lessons")[0].status === "applied", JSON.stringify(kf2.body));

  console.log("\n== L: the learning engine ==");
  async function learnCase(n, reply, autonomy) {
    const db = fakeDb({ agent_proposals: proposals(n, "sales"), agent_lessons: [], learning_settings: autonomy === undefined ? [] : [{ user_id: MEMBER, analytics_autonomy: autonomy }] });
    const rows = await LEARN_MOD.generateLessons({ supabase: db.client, callModel: stubModel(reply), userId: MEMBER, agentTypes: ["sales", "seo", "social"], now: NOW });
    return { rows, db };
  }
  const l19 = await learnCase(19, lessonReply(19, 19));
  const l20 = await learnCase(20, lessonReply(20, 20));
  const l20on = await learnCase(20, lessonReply(20, 20), true);
  check("L1. 19 results: waiting", l19.rows.length === 1 && l19.rows[0].status === "waiting", JSON.stringify(l19.rows));
  check("L2. 20 results with autonomy off (no settings row): suggested", l20.rows.length === 1 && l20.rows[0].status === "suggested" && l20.rows[0].applied_at === null);
  check("L3. 20 results with autonomy on: applied", l20on.rows.length === 1 && l20on.rows[0].status === "applied" && !!l20on.rows[0].applied_at);
  const lInv = await learnCase(20, lessonReply(87, 20));
  check("L4. an evidence number not in the member's outcomes is dropped (no lesson written)", lInv.rows.length === 0 && rowsOf(lInv.db, "agent_lessons").length === 0);
  const LA = U(31), LS = U(32);
  const pdb = fakeDb({ agent_lessons: [
    { id: LA, user_id: MEMBER, agent_type: "sales", title: "Lead with the bundle", body: "Members approved bundle offers.", evidence: { metric: "approved", value: 20, period: "week", sample_size: 20 }, shared_with: [], status: "applied", applied_at: iso(NOW - 5000) },
    { id: LS, user_id: MEMBER, agent_type: "sales", title: "Name the price early", body: "Rejected drafts hid the price.", evidence: { metric: "rejected", value: 20, period: "week", sample_size: 20 }, shared_with: ["seo"], status: "applied", applied_at: iso(NOW - 6000) }] });
  const p1 = await agentPrompt(pdb, "sales");
  const undo = route("post", "/api/lessons/:id/undo", pdb);
  r = await call(undo, { params: { id: LA } });
  const p2 = await agentPrompt(pdb, "sales");
  check("L5. Undo: 200, and the lesson is gone from the very next assembled prompt (above NO_INVENTION_RULE before)",
    p1.indexOf("Lead with the bundle") !== -1 && p1.indexOf("Lead with the bundle") < p1.lastIndexOf(NO_INVENTION) && r.status === 200 && p2.indexOf("Lead with the bundle") === -1 && p2.endsWith(NO_INVENTION), r.status);
  const pSeo = await agentPrompt(pdb, "seo"), pSocial = await agentPrompt(pdb, "social");
  check("L6. a lesson shared with seo appears in the seo agent's prompt, marked as the sales agent's, and not in social's",
    pSeo.indexOf("Name the price early") !== -1 && pSeo.indexOf("[learned by the sales agent]") !== -1 && pSocial.indexOf("Name the price early") === -1);
  check("L7. handleAiTaskRequest, the sales handoff and SEO pass their lessons to buildAgentSystemPrompt",
    // CMD 2026-12-22: each call also passes this week's order beside the lessons. BEFORE: "{ agentType: ..., lessons: ... }" ended at the lessons
    SRC.indexOf("specialistNotes, undefined, { agentType: agentType, lessons: agentLessons, order: agentWeekOrder });") !== -1 && /\{ agentType: "sales", lessons: salesLessons, order: salesWeekOrder \}/.test(SRC) && /\{ agentType: "seo", lessons: seoLessons, order: seoWeekOrder \}/.test(SRC));
  const sdb2 = fakeDb({ learning_settings: [], agent_autonomy: [{ user_id: MEMBER, agent_type: "analytics", enabled: true }] });
  const putS = route("put", "/api/learning-settings", sdb2), getS = route("get", "/api/learning-settings", sdb2);
  r = await call(getS, {});
  check("L8. no settings row reads false", r.status === 200 && r.body && r.body.analytics_autonomy === false, JSON.stringify(r.body));
  r = await call(putS, { body: { analytics_autonomy: "false" } });
  check("L9. \"false\" as text: 400, nothing written", r.status === 400 && writesOf(sdb2).length === 0);
  const autonomyBefore = JSON.stringify(rowsOf(sdb2, "agent_autonomy"));
  r = await call(putS, { body: { analytics_autonomy: true } });
  check("L10. the learning switch writes learning_settings only; the self-review switch (agent_autonomy) is unchanged",
    r.status === 200 && r.body.analytics_autonomy === true && writesOf(sdb2).every(q => q.table === "learning_settings") && JSON.stringify(rowsOf(sdb2, "agent_autonomy")) === autonomyBefore);

  console.log("\n== G: the ledger and the cap ==");
  async function ledgerRun(env, which) {
    const db = fakeDb({ subscriptions: [{ user_id: MEMBER, status: "active" }], agent_proposals: proposals(20, "sales"), model_calls: [], business_profiles: [{ user_id: MEMBER, business_name: "Acme Herbs", updated_at: iso(NOW) }] });
    const stub = anthropicStub({ lessons: lessonReply(20, 20) });
    const logs = [];
    const ctx = serverCtx(LEDGER_CODE, db, stub, logs, {}, env);
    const deps = { supabase: db.client, planLookup: async () => ({ active: true }), agentTypes: ["sales", "seo", "social"], env: {}, now: NOW, log: { log() {}, error: (...a) => logs.push(a.join(" ")) } };
    let out;
    if (which === "money") out = await MONEY_MOD.runMoneyNowPass(Object.assign({ callModel: ctx.__sa.saModelCall("oracle") }, deps)).catch(e => ({ thrown: e.message }));
    else out = await LEARN_MOD.runLearningPass(Object.assign({ callModel: ctx.__sa.saModelCall("analytics") }, deps)).catch(e => ({ thrown: e.message }));
    await settle(60);
    return { db, stub, out, logs };
  }
  const gm = await ledgerRun({}, "money"), gl = await ledgerRun({}, "learning");
  const mc = rowsOf(gm.db, "model_calls").concat(rowsOf(gl.db, "model_calls"));
  const has = (route, user, agent) => mc.some(x => x.route === route && x.user_id === user && x.agent_type === agent);
  check("G1. every new model call path writes model_calls with the 5th parameter's attribution (brief, moves, lessons)",
    has("moneyNow weekly brief", null, "oracle") && has("moneyNow member moves", MEMBER, "oracle") && has("learningEngine lessons", MEMBER, "analytics") && gm.stub.calls.length === 2 && gl.stub.calls.length === 1,
    JSON.stringify(mc.map(x => [x.route, x.user_id, x.agent_type])) + " " + JSON.stringify(gm.out) + " " + JSON.stringify(gl.out));
  const cm = await ledgerRun({ MODEL_CALLS_DAILY_LIMIT_PER_USER: "lots" }, "money"), cl = await ledgerRun({ MODEL_CALLS_DAILY_LIMIT_PER_USER: "lots" }, "learning");
  check("G2. every new path passes the daily cap: an unreadable limit refuses each before any model call, and nothing is stored",
    cm.stub.calls.length === 0 && cl.stub.calls.length === 0 && rowsOf(cm.db, "money_now_member").length === 0 && rowsOf(cm.db, "money_now_briefs").length === 0 && rowsOf(cl.db, "agent_lessons").length === 0 &&
    !!cm.out.thrown && cl.out.failed === 1, JSON.stringify(cm.out) + " " + JSON.stringify(cl.out));
  let headSig = "";
  try { headSig = cp.execFileSync("git", ["show", "HEAD:server.js"], { cwd: REPO, encoding: "utf8", maxBuffer: 1 << 28 }).split("\n").find(l => l.indexOf("async function callAnthropicText(") === 0) || ""; } catch (e) { headSig = ""; }
  const nowSig = SRC.split("\n").find(l => l.indexOf("async function callAnthropicText(") === 0) || "";
  /* SB 2026-12-21: SB adds a seventh parameter, `extra = undefined` (the Money Now brief's web search tool), and nothing
     else: the first six must be exactly HEAD's (or HEAD already has the seventh). BEFORE: the whole line had to equal HEAD's. */
  const SB_SEVENTH = ", extra = undefined) {";
  const sigOf = l => l.trim().replace(SB_SEVENTH, ") {");
  check("G3. callAnthropicText's signature is unchanged (the 3rd parameter still picks whose key pays), and saModelCall passes the member there",
    !!headSig && sigOf(headSig) === sigOf(nowSig) && nowSig.indexOf(SB_SEVENTH) !== -1 && SRC.indexOf("return callAnthropicText(prompt, maxTokens, userId || null, model, {") !== -1, nowSig);

  console.log("\n== Z ==");
  check("Z1. zero network calls", FETCHES === 0, FETCHES);
  check("Z2. every model call went to the stub (no key, no network)", STUB_CALLS.anthropic > 0 && FETCHES === 0);
  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
