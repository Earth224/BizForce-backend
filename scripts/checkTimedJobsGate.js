/* ═══════════════════════════════════════════════════════════════════════════
   checkTimedJobsGate.js — NAMED (Dec 13 2026, RVB): LOADING server.js SCHEDULES
   NOTHING; RUNNING IT AS THE SERVER SCHEDULES EVERY TIMED JOB, AS BEFORE.

   THE HOLE THIS CLOSES. About twenty checks load server.js. Before RVB the
   listen callback registered each timed job behind its settings switch alone,
   so a loaded server.js registered every job whose switch was on, and a check
   process alive at a job's minute ran that job against live data (the :35 order
   auto-complete, the :50 refund debts that call bfc_settle_refund_debt, the :20
   Verified reconcile, the ops-alert scan ...). RVB encloses those jobs in
   `if (require.main === module)`, the condition Lead Radar already used.

   HOW. Each run is a child process that loads server.js's source compiled as
   server.js (the source text may be a mutation), with:
     - the network blocked (http, https, net.connect, tls, fetch all throw),
       so nothing it starts can reach Supabase, Bluesky or anyone;
     - node-cron's schedule() replaced by a recorder that never arms;
     - every setInterval/setTimeout made by the repo's own code (not by a
       package in node_modules) recorded and never armed, so no job can fire;
     - every switch set explicitly in the child's environment (dotenv does not
       override a set variable), so the local .env decides nothing.
   "load" leaves require.main as the child (how a check loads server.js);
   "program" points process.mainModule at server.js first, so its
   `require.main === module` holds exactly as under `node server.js`.

     1. LOAD, every switch on: zero cron schedules and zero repo timers, and
        the one line "[startup] timed jobs not scheduled".
     2. PROGRAM, every switch on: exactly the full list below (16 cron
        schedules with their timings and zones, 6 timers with their periods).
     3. PROGRAM, every switch off: exactly the four jobs that have no switch
        (the 04:45 purge chain, reminders, the Shopify webhook sweep, Lead
        Radar), so every switch is still read.
   MUTATE=<name> applies one change to server.js's text in the children only
   (never on disk); MUTATE=all runs each. out-<job> moves that job's block out
   of the gate (and makes any guard of its own true); *-unguarded drops the
   guards that sit outside the block; gate-open opens the whole gate; the
   program-* ones drop or retime a job under `node server.js`.
   Writes nothing anywhere: no database, no network, no file but its temp folder.
   ═══════════════════════════════════════════════════════════════════════════ */
"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const MUT = require("./_shared");
const TC = require("./_tempClean"); TC.sweepStale("bf-timedjobs-");

const REPO = path.join(__dirname, "..");
const SERVER_PATH = path.join(REPO, "server.js");
const CRON_DIR = path.join(REPO, "node_modules", "node-cron");
const MUTATE = process.env.MUTATE || "";

/* The gate and the jobs inside it, each found by its first line (inside the gate only). */
const GATE_OPEN = "  if (require.main === module) {\n  // Daily Store Agent proposal pass.";
const INSIDE = {
  "store-proposals": "  if (process.env.ENABLE_STORE_PROPOSAL_JOB === \"true\") {",
  "self-review": "  if (process.env.ENABLE_SELF_REVIEW === \"true\") {",
  // SA 2026-12-21: MONEY NOW and the learning engine, each inside the gate (and so each an out-<job> mutation). BEFORE: not listed.
  "money-now": "  if (process.env.ENABLE_MONEY_NOW === \"true\") {",
  "learning-engine": "  if (process.env.ENABLE_LEARNING_ENGINE === \"true\") {",
  // CMD 2026-12-22: Termaximus's weekly orders, inside the gate. BEFORE: not listed.
  "command-orders": "  if (process.env.ENABLE_COMMAND_ORDERS === \"true\") {",
  // SC 2026-12-23: the message batch poll, inside the gate. BEFORE: not listed.
  "batch-poll": "  if (process.env.ENABLE_BATCH_JOBS === \"true\") {",
  // SB 2026-12-21: the connection health check and the council, each inside the gate. BEFORE: not listed.
  "health-check": "  if (process.env.ENABLE_HEALTH_CHECK === \"true\") {",
  "council-brief": "  if (process.env.ENABLE_COUNCIL_BRIEF === \"true\") {",
  "agent-schedules": "  if (process.env.ENABLE_AGENT_SCHEDULES === \"true\") {",
  "email-sequences": "  if (emailSequencesEnabled()) {",
  "youtube-retention": "  if (youtubeRetentionEnabled(process.env)) {",
  "ops-alerts": "  if (opsAlertsEnabled(process.env)) {",
  "storage-retry": "  if (process.env.ENABLE_STORAGE_DELETION_RETRY !== \"false\") {",
  "gate-sweep": "  if (require(\"./lib/gateDecisionsSweep\").gateDecisionsSweepEnabled(process.env)) {",
  "purge-chain": "  if (require.main === module) {\n    cron.schedule(\"45 4 * * *\"",
  "shopify-sweep": "  if (require.main === module) {\n    shutdownControl.trackInterval(\"shopifyWebhookSweepTick\"",
  "schema-check": "  if (require(\"./lib/schemaCheck\").schemaCheckEnabled(process.env)) {",
  "verified-sync": "  if (process.env.ENABLE_VERIFIED_SYNC !== \"false\") {",
  "order-autocomplete": "  if (require(\"./lib/orderFlow\").autoCompleteEnabled(process.env)) {",
  "refund-debts": "  if (require(\"./lib/orderFlow\").refundDebtsEnabled(process.env)) {",
  "live-lost": "  if (require(\"./lib/live\").enabled(process.env)) {",
  "store-sync": "  if (require(\"./lib/storeSync\").storeSyncEnabled(process.env)) {",
  "triggers": "  if (require(\"./lib/triggers\").triggersEnabled(process.env)) {",
  "nightly-backup": "  if (process.env.ENABLE_NIGHTLY_BACKUP === \"true\") {"
};
/* Guards outside the gate: the drip and reminder intervals (top level) and Lead Radar (in the listen callback). */
const OUTSIDE = {
  "drip-unguarded": ["if (require.main === module && process.env.ENABLE_DRIP_SCHEDULER === \"true\") {",
    "if (process.env.ENABLE_DRIP_SCHEDULER === \"true\") {"],
  "reminders-unguarded": ["if (require.main === module) {\n  shutdownControl.trackInterval(\"reminderTick\"",
    "if (true) {\n  shutdownControl.trackInterval(\"reminderTick\""],
  "radar-unguarded": ["  if (require.main === module) {\n    /* NAMED (Nov 23 2026, LR-2)", "  if (true) {\n    /* NAMED (Nov 23 2026, LR-2)"]
};
const PROGRAM_MUTATIONS = {
  "program-drops-orders": [INSIDE["order-autocomplete"], "  if (false) {"],
  "program-retimes-debts": ["    cron.schedule(\"50 * * * *\", function () {", "    cron.schedule(\"51 * * * *\", function () {"]
};
const MUTATIONS = ["gate-open"].concat(Object.keys(INSIDE).map(function (k) { return "out-" + k; }), Object.keys(OUTSIDE), Object.keys(PROGRAM_MUTATIONS));
if (MUTATE === "all") MUT.runAllMutations(__filename, MUTATIONS);
if (MUTATE && MUTATIONS.indexOf(MUTATE) === -1) { console.error("Unknown MUTATE=" + MUTATE + ". Known: " + MUTATIONS.join(", ")); process.exit(2); }

/* ── the full list, as server.js declares it (switch: the variable, and how it turns the job on) ── */
const LA = "America/Los_Angeles";
const EXPECTED_CRON = [
  // [expression, timezone, job, switch]
  ["0 6 * * *", LA, "daily Store Agent proposals", "ENABLE_STORE_PROPOSAL_JOB=true"],
  ["0 7 * * *", LA, "daily self-reviews", "ENABLE_SELF_REVIEW=true"],
  // SA 2026-12-21: BEFORE sixteen; AFTER eighteen, the two weekly Stage A jobs (Mondays, Los Angeles).
  ["30 6 * * 1", LA, "weekly MONEY NOW", "ENABLE_MONEY_NOW=true"],
  ["30 7 * * 1", LA, "weekly learning engine", "ENABLE_LEARNING_ENGINE=true"],
  // CMD 2026-12-22: BEFORE twenty; AFTER twenty-one, Termaximus's weekly orders (Mondays 08:00, Los Angeles).
  ["0 8 * * 1", LA, "weekly Termaximus orders", "ENABLE_COMMAND_ORDERS=true"],
  // SC 2026-12-23: BEFORE twenty-one; AFTER twenty-two, the message batch poll (every 15 minutes, UTC).
  ["*/15 * * * *", "UTC", "message batch poll", "ENABLE_BATCH_JOBS=true"],
  // SD 2026-12-24: BEFORE twenty-two; AFTER twenty-five, the three Stage D jobs (Los Angeles).
  ["45 7 * * 1", LA, "weekly collective totals", "ENABLE_COLLECTIVE=true"],
  ["15 6 * * *", LA, "daily buyers inside BizForce", "ENABLE_INSIDE_BUYERS=true"],
  ["45 6 * * *", LA, "daily referral rewards", "ENABLE_REFERRALS=true"],
  // SNH 2026-12-25: BEFORE twenty-five; AFTER twenty-six, expired stories (hourly, no switch: it only removes).
  ["40 * * * *", "UTC", "expired stories", "none"],
  // SL 2026-12-26: BEFORE twenty-six; AFTER twenty-seven, Signal Lift (every 15 minutes, UTC).
  ["*/15 * * * *", "UTC", "Signal Lift", "ENABLE_SIGNAL_LIFT=true"],
  // SB 2026-12-21: BEFORE eighteen; AFTER twenty, the two hourly Stage B jobs (UTC).
  ["0 * * * *", "UTC", "connection health check", "ENABLE_HEALTH_CHECK=true"],
  ["5 * * * *", "UTC", "council alerts and morning brief", "ENABLE_COUNCIL_BRIEF=true"],
  ["0 * * * *", "UTC", "agent schedules", "ENABLE_AGENT_SCHEDULES=true"],
  ["0 * * * *", "UTC", "email sequences", "ENABLE_EMAIL_SEQUENCES=true"],
  ["0 9 * * *", "UTC", "YouTube retention", "unless ENABLE_YOUTUBE_RETENTION=false"],
  ["*/30 * * * *", "UTC", "ops-alert scan", "unless ENABLE_OPS_ALERTS=false"],
  ["15 4 * * *", "UTC", "storage deletion retry", "unless ENABLE_STORAGE_DELETION_RETRY=false"],
  ["30 4 * * *", "UTC", "gate decisions sweep", "unless ENABLE_GATE_DECISIONS_SWEEP=false"],
  ["45 4 * * *", "UTC", "04:45 purge and retention chain", "none"],
  ["0 6 * * *", "UTC", "schema check", "unless ENABLE_SCHEMA_CHECK=false"],
  ["20 * * * *", "UTC", "Verified badge reconcile", "unless ENABLE_VERIFIED_SYNC=false"],
  ["35 * * * *", "UTC", "order auto-complete", "unless ENABLE_ORDER_AUTOCOMPLETE=false"],
  ["50 * * * *", "UTC", "refund debts", "unless ENABLE_REFUND_DEBTS=false"],
  ["0 5 * * *", "UTC", "store sync", "ENABLE_STORE_SYNC=true"],
  ["30 * * * *", "UTC", "member triggers", "ENABLE_TRIGGERS=true"],
  ["0 8 * * *", LA, "nightly backup (BACKUP_CRON, BACKUP_TIMEZONE)", "ENABLE_NIGHTLY_BACKUP=true"]
];
const EXPECTED_TIMERS = [
  // [kind, period ms, function name, file, job, switch]
  ["setInterval", 300000, "dripTick", "server.js", "drip emails", "ENABLE_DRIP_SCHEDULER=true"],
  ["setInterval", 60000, "reminderTick", "server.js", "calendar reminders", "none"],
  ["setInterval", 300000, "shopifyWebhookSweepTick", "server.js", "Shopify webhook sweep", "none"],
  ["setTimeout", 60000, "", "server.js", "schema check boot run", "unless ENABLE_SCHEMA_CHECK=false"],
  ["setInterval", 45000, "", "server.js", "Live lost streams", "LIVE_ENABLED=true and the four R2 keys"],
  ["setInterval", 300000, "radarTick", "leadRadar.js", "Lead Radar", "none"]
];
const NO_SWITCH_CRON = ["40 * * * *", "45 4 * * *"];   // SNH 2026-12-25: + expired stories. BEFORE: the purge chain alone
const NO_SWITCH_TIMERS = ["reminderTick", "shopifyWebhookSweepTick", "radarTick"];

/* ── the switches, all set explicitly ── */
// SA 2026-12-21: ENABLE_MONEY_NOW and ENABLE_LEARNING_ENGINE added (each exactly "true"). BEFORE: nine.
const ON_TRUE = ["ENABLE_STORE_PROPOSAL_JOB", "ENABLE_SELF_REVIEW", "ENABLE_AGENT_SCHEDULES", "ENABLE_EMAIL_SEQUENCES", "ENABLE_STORE_SYNC",
  "ENABLE_TRIGGERS", "ENABLE_NIGHTLY_BACKUP", "ENABLE_DRIP_SCHEDULER", "LIVE_ENABLED", "ENABLE_MONEY_NOW", "ENABLE_LEARNING_ENGINE",
  "ENABLE_HEALTH_CHECK", "ENABLE_COUNCIL_BRIEF",   // SB 2026-12-21: the two Stage B switches. BEFORE: eleven
  "ENABLE_COMMAND_ORDERS",   // CMD 2026-12-22: the weekly orders switch. BEFORE: thirteen
  "ENABLE_BATCH_JOBS",   // SC 2026-12-23: the message batch switch. BEFORE: fourteen
  "ENABLE_COLLECTIVE", "ENABLE_INSIDE_BUYERS", "ENABLE_REFERRALS",   // SD 2026-12-24: the three Stage D switches. BEFORE: fifteen
  "ENABLE_SIGNAL_LIFT"];   // SL 2026-12-26: the Signal Lift switch. BEFORE: eighteen
const ON_UNLESS_FALSE = ["ENABLE_YOUTUBE_RETENTION", "ENABLE_OPS_ALERTS", "ENABLE_STORAGE_DELETION_RETRY", "ENABLE_GATE_DECISIONS_SWEEP",
  "ENABLE_SCHEMA_CHECK", "ENABLE_VERIFIED_SYNC", "ENABLE_ORDER_AUTOCOMPLETE", "ENABLE_REFUND_DEBTS"];
const R2_KEYS = ["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_LIVE_BUCKET"];
function childEnv(on) {
  const env = Object.assign({}, process.env, { BLUESKY_IDENTIFIER: "", BLUESKY_APP_PASSWORD: "", PORT: "0",
    BACKUP_CRON: "0 8 * * *", BACKUP_TIMEZONE: LA, MUTATE: "" });
  ON_TRUE.concat(ON_UNLESS_FALSE).forEach(function (k) { env[k] = on ? "true" : "false"; });
  R2_KEYS.forEach(function (k) { env[k] = on ? "check-placeholder" : ""; });   // never used: the network is blocked
  return env;
}

/* ── the server.js text for this run ── */
let SRC = fs.readFileSync(SERVER_PATH, "utf8");
const CRLF = /\r\n/.test(SRC);
SRC = SRC.replace(/\r\n/g, "\n");
function gateSpan(src) {
  const open = src.indexOf(GATE_OPEN);
  if (open === -1 || src.indexOf(GATE_OPEN, open + 1) !== -1) return null;
  const close = src.indexOf("\n  } else {   // NAMED (Dec 13 2026, RVB): the end of the program-only timed jobs.", open);
  return close === -1 ? null : [open, close];
}
function blockAt(src, from, to, firstLine) {
  const a = src.indexOf(firstLine, from);
  if (a === -1 || a > to || src.indexOf(firstLine, a + 1) !== -1 && src.indexOf(firstLine, a + 1) < to) return null;
  let i = a, end = -1;
  for (;;) {
    const nl = src.indexOf("\n", i);
    if (nl === -1 || nl > to) return null;
    const next = src.indexOf("\n", nl + 1), line = src.slice(nl + 1, next === -1 ? src.length : next);
    if (line === "  }") { end = next; break; }
    i = nl + 1;
  }
  return [a, end + 1];
}
function mutated() {
  if (!MUTATE) return SRC;
  if (MUTATE === "gate-open") return MUT.replaceOnce(SRC, GATE_OPEN, GATE_OPEN.replace("if (require.main === module) {", "if (true) {"), MUTATE);
  if (OUTSIDE[MUTATE]) return MUT.replaceOnce(SRC, OUTSIDE[MUTATE][0], OUTSIDE[MUTATE][1], MUTATE);
  if (PROGRAM_MUTATIONS[MUTATE]) return MUT.replaceOnce(SRC, PROGRAM_MUTATIONS[MUTATE][0], PROGRAM_MUTATIONS[MUTATE][1], MUTATE);
  const job = MUTATE.replace(/^out-/, ""), span = gateSpan(SRC), b = span && blockAt(SRC, span[0], span[1], INSIDE[job]);
  if (!b) { console.log("MUTATION ANCHOR ERROR: " + MUTATE + ": the gate or the job's block was not found"); process.exit(MUT.MUTATION_ANCHOR_EXIT || 3); }
  const block = SRC.slice(b[0], b[1]).split("require.main === module").join("true");
  const before = SRC.slice(0, b[0]) + SRC.slice(b[1]);
  const at = before.indexOf("  /* NAMED (Dec 13 2026, RVB): EVERY TIMED JOB BELOW");
  return before.slice(0, at) + block + before.slice(at);
}
const RUN_SRC = mutated();

const TMP = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), "bf-timedjobs-")));
let failures = 0;   // NAMED (Dec 13 2026, FX): declared before the try, so the summary after its finally sees it. BEFORE declared further down
// NAMED (Dec 13 2026, FX): the folder is deleted in this try's finally, as every temp-folder script does (checkBizCashCoin T1).
// BEFORE only the exit handler of scripts/_tempClean.js deleted it.
try {
const SRC_FILE = path.join(TMP, "server.src.js");
fs.writeFileSync(SRC_FILE, CRLF ? RUN_SRC.replace(/\n/g, "\r\n") : RUN_SRC);
const CHILD = path.join(TMP, "child.js");
fs.writeFileSync(CHILD, `
"use strict";
const MODE = process.argv[2], SRC_FILE = process.argv[3];
const REPO = ${JSON.stringify(REPO)}, SERVER_PATH = ${JSON.stringify(SERVER_PATH)}, CRON_DIR = ${JSON.stringify(CRON_DIR)};
const path = require("path"), fs = require("fs"), Module = require("module");
const out = process.stdout.write.bind(process.stdout), logs = [], attempts = [];
console.log = (...a) => { logs.push(a.join(" ")); }; console.error = (...a) => { logs.push("ERR " + a.join(" ")); };
console.warn = (...a) => { logs.push("WARN " + a.join(" ")); }; console.info = console.log;
// the network, blocked
const block = (what) => function () { attempts.push(what); throw new Error("network blocked by checkTimedJobsGate: " + what); };
for (const [mod, fns] of [["http", ["request", "get"]], ["https", ["request", "get"]], ["net", ["connect", "createConnection"]], ["tls", ["connect"]]]) {
  const m = require(mod); fns.forEach(f => { m[f] = block(mod + "." + f); });
}
globalThis.fetch = (u) => { attempts.push("fetch"); return Promise.reject(new Error("network blocked by checkTimedJobsGate: fetch")); };
// node-cron's schedule, recorded and never armed
const cron = [], timers = [];
const nodeCron = require(CRON_DIR);
nodeCron.schedule = function (expression, fn, options) {
  cron.push({ expression: String(expression), timezone: (options && options.timezone) || null });
  return { start() {}, stop() {}, destroy() {}, getStatus() { return "recorded"; } };
};
// the repo's own timers, recorded and never armed
const real = { setInterval: global.setInterval, setTimeout: global.setTimeout, clearInterval: global.clearInterval, clearTimeout: global.clearTimeout };
const FAKE = Symbol("checkTimedJobsGate");
function callerFile() {
  const lines = String(new Error().stack).split("\\n").slice(3);
  for (const l of lines) {
    const m = /\\(?([A-Za-z]:[^():]+|\\/[^():]+):(\\d+):\\d+\\)?$/.exec(l.trim());
    if (!m) continue;
    if (m[1] === __filename) continue;
    return { file: m[1], line: Number(m[2]) };
  }
  return null;
}
function wrap(kind) {
  return function (fn, ms) {
    const c = callerFile();
    if (c && c.file.indexOf(REPO) === 0 && c.file.indexOf("node_modules") === -1) {
      timers.push({ kind, ms: Number(ms) || 0, name: (fn && fn.name) || "", file: path.basename(c.file), line: c.line });
      const h = { [FAKE]: true, ref() { return h; }, unref() { return h; }, hasRef() { return false; }, refresh() { return h; }, close() {}, [Symbol.toPrimitive]() { return 0; } };
      return h;
    }
    return real[kind].apply(global, arguments);
  };
}
global.setInterval = wrap("setInterval"); global.setTimeout = wrap("setTimeout");
global.clearInterval = function (h) { if (h && h[FAKE]) return; return real.clearInterval(h); };
global.clearTimeout = function (h) { if (h && h[FAKE]) return; return real.clearTimeout(h); };
let crashed = null;
process.on("uncaughtException", (e) => { crashed = String((e && e.message) || e); });
process.on("unhandledRejection", () => {});
// server.js's text, compiled as server.js; in "program" mode it is the main module, as under \`node server.js\`
const m = new Module(SERVER_PATH, null);
m.filename = SERVER_PATH; m.paths = Module._nodeModulePaths(REPO);
Module._cache[SERVER_PATH] = m;
if (MODE === "program") process.mainModule = m;
try { m._compile(fs.readFileSync(SRC_FILE, "utf8"), SERVER_PATH); m.loaded = true; } catch (e) { crashed = "compile: " + String((e && e.message) || e); }
const t0 = Date.now();
(function wait() {
  const listened = logs.some(l => /BizForce AI server running/.test(l));
  if (!listened && !crashed && Date.now() - t0 < 60000) return real.setTimeout(wait, 50);
  real.setTimeout(() => {
    out(JSON.stringify({ mode: MODE, isMain: require.main === m || process.mainModule === m, listened, crashed, cron, timers, networkAttempts: attempts.length,
      notScheduled: logs.filter(l => /timed jobs not scheduled/.test(l)).length }) + "\\n");
    process.exit(0);
  }, 1500);
})();
`);

function run(mode, on) {
  const r = spawnSync(process.execPath, [CHILD, mode, SRC_FILE], { cwd: REPO, env: childEnv(on), encoding: "utf8", timeout: 150000, maxBuffer: 32 << 20 });
  const line = String(r.stdout || "").trim().split("\n").filter(l => /^\{"mode"/.test(l)).pop();
  try { return JSON.parse(line); } catch (e) { return { error: "child: " + (String(r.stdout || "") + String(r.stderr || "")).slice(-600), status: r.status }; }
}

function check(label, ok, detail) {
  if (ok) console.log("    pass  " + label);
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + String(detail).slice(0, 900) + "]" : "")); }
}
const cronKey = c => c.expression + " " + c.timezone;
const timerKey = t => t.kind + " " + t.ms + " " + t.name + " " + t.file;
const sorted = a => a.slice().sort();
const same = (a, b) => JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));

console.log("checkTimedJobsGate" + (MUTATE ? "  (MUTATE=" + MUTATE + ")" : ""));
if (MUTATE) console.log("\n!! MUTATION: " + MUTATE);

console.log("\n══ 0. the gate in server.js ══");
const span = gateSpan(SRC);
check("0. server.js has the one program-only gate, closed by its NAMED else", !!span, span ? "" : "not found");
const gated = span ? SRC.slice(span[0], span[1]) : "";
check("0. every job block named here is inside the gate",
  Object.keys(INSIDE).every(k => span && blockAt(SRC, span[0], span[1], INSIDE[k]) !== null),
  Object.keys(INSIDE).filter(k => !(span && blockAt(SRC, span[0], span[1], INSIDE[k]))).join(", "));
const allCron = (SRC.match(/cron\.schedule\(/g) || []).length, gatedCron = (gated.match(/cron\.schedule\(/g) || []).length;
check("0. every cron.schedule call in server.js (" + allCron + ") is inside the gate", allCron === EXPECTED_CRON.length && gatedCron === allCron, gatedCron + " of " + allCron);

console.log("\n══ 1. loading server.js (as a check does), every switch on: nothing is scheduled ══");
const L = run("load", true);
console.log("    recorded: " + JSON.stringify(L).slice(0, 700));
check("1. the load finished and the server listened", !L.error && L.listened && !L.crashed && !L.isMain, L.error || L.crashed || JSON.stringify({ listened: L.listened, isMain: L.isMain }));
check("1. zero cron schedules", !L.error && L.cron.length === 0, L.cron && L.cron.map(cronKey).join(" | "));
check("1. zero timers from the repo's own code", !L.error && L.timers.length === 0, L.timers && L.timers.map(t => timerKey(t) + " @" + t.line).join(" | "));
check("1. it says so once: \"[startup] timed jobs not scheduled\"", !L.error && L.notScheduled === 1, L.notScheduled);

console.log("\n══ 2. server.js as the program (node server.js), every switch on: the full list ══");
const P = run("program", true);
console.log("    recorded: " + JSON.stringify(P).slice(0, 1500));
check("2. it ran as the main module and listened", !P.error && P.isMain && P.listened && !P.crashed, P.error || P.crashed || JSON.stringify({ listened: P.listened, isMain: P.isMain }));
check("2. exactly the " + EXPECTED_CRON.length + " cron schedules, each at its timing and zone",
  !P.error && same(P.cron.map(cronKey), EXPECTED_CRON.map(e => e[0] + " " + e[1])),
  P.cron && "got " + sorted(P.cron.map(cronKey)).join(" | "));
check("2. exactly the " + EXPECTED_TIMERS.length + " timers, each at its period",
  !P.error && same(P.timers.map(timerKey), EXPECTED_TIMERS.map(e => e[0] + " " + e[1] + " " + e[2] + " " + e[3])),
  P.timers && "got " + sorted(P.timers.map(timerKey)).join(" | "));

console.log("\n══ 3. server.js as the program, every switch off: only the jobs with no switch ══");
const O = run("program", false);
console.log("    recorded: " + JSON.stringify(O).slice(0, 700));
check("3. it ran as the main module and listened", !O.error && O.isMain && O.listened && !O.crashed, O.error || O.crashed);
check("3. the cron schedules are only " + NO_SWITCH_CRON.join(", "), !O.error && same(O.cron.map(c => c.expression), NO_SWITCH_CRON), O.cron && O.cron.map(cronKey).join(" | "));
check("3. the timers are only " + NO_SWITCH_TIMERS.join(", "), !O.error && same(O.timers.map(t => t.name), NO_SWITCH_TIMERS), O.timers && O.timers.map(timerKey).join(" | "));

console.log("\n══ 4. nothing reached the network ══");
check("4. every run's network attempts were blocked (none got out)", [L, P, O].every(r => !r.error), [L, P, O].map(r => r.networkAttempts).join(", ") + " blocked attempt(s)");

console.log("");
console.log("The jobs (the run-as-server list):");
EXPECTED_CRON.forEach(e => console.log("    cron " + JSON.stringify(e[0]) + " " + e[1] + "  " + e[2] + "  (switch: " + e[3] + ")"));
EXPECTED_TIMERS.forEach(e => console.log("    " + e[0] + " every " + (e[1] / 1000) + " s  " + e[4] + "  (switch: " + e[5] + ")"));
console.log("");
} finally {
  TC.remove(TMP);
}
if (failures) { console.log("CHECKS FAILED: " + failures + (MUTATE ? "  (MUTATE=" + MUTATE + ")" : "")); process.exit(1); }
console.log("ALL CHECKS PASSED" + (MUTATE ? "  (MUTATE=" + MUTATE + ")" : ""));
process.exit(0);
