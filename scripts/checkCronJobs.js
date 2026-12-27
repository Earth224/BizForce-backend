"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkCronJobs — the nine wall-clock jobs fire when server.js says they fire,
   across daylight-saving changes, and loading server.js as a check runs no
   job and no reminder pass.

   NAMED BEFORE → AFTER (YouTube retention build, Oct 2026, assertions changed
   on purpose). There were five cron.schedule calls, all off unless their
   variable is exactly "true", and loading server.js with the gates unset
   registered no task. A sixth, youtubeRetentionTick (09:00 UTC), is ON BY
   DEFAULT: only ENABLE_YOUTUBE_RETENTION="false" turns it off, because it
   is how stored YouTube data stays within YouTube's 30-day rule. So "exactly
   five calls" is now six; "gates unset: no task" is now "gates unset:
   exactly the retention task, and the five say disabled"; "gates set:
   exactly the five" is now the six; and new loads prove that only
   ENABLE_YOUTUBE_RETENTION="false" removes the task ("False" does not).
   Still no job RUNS while server.js loads.

   NAMED BEFORE → AFTER (owner alerts build, launch audit #6, Oct 2026). A
   seventh call, the ops alert scan (every 30 minutes, UTC), is also ON BY
   DEFAULT: only ENABLE_OPS_ALERTS="false" turns it off (lib/opsAlert.js says
   why). So:
     cron-count       BEFORE exactly six calls.          AFTER exactly seven.
     gates-unset      BEFORE exactly the retention task. AFTER the retention
                      task and the ops scan, nothing else.
     retention-false  BEFORE no task at all.             AFTER only the ops
                      scan; a new load with ENABLE_OPS_ALERTS="false" as well
                      registers no task at all.
     retention-False  BEFORE the retention task (1).     AFTER it and the ops
                      scan (2).
     gates-set        BEFORE exactly the six declared.   AFTER the seven.
   New: ENABLE_OPS_ALERTS "False" (not exactly "false") keeps the scan.

   NAMED BEFORE → AFTER (account files build, Oct 2026). An eighth call, the
   retry of files deleted accounts left in Storage (pendingStorageDeletionTick,
   04:15 UTC, lib/accountFiles.js), is also ON BY DEFAULT: only
   ENABLE_STORAGE_DELETION_RETRY="false" turns it off, because the delete
   promises those files go within a few days. So:
     cron-count       BEFORE exactly seven calls.        AFTER exactly eight.
     gates-unset      BEFORE the retention task and the  AFTER those and the
                      ops scan.                          storage retry.
     retention-false  BEFORE only the ops scan.          AFTER the ops scan and
                                                         the storage retry.
     both-false       BEFORE no task at all.             AFTER only the storage
                                                         retry; a new load with
                                                         all three "false"
                                                         registers none.
     ops-False        BEFORE only the ops scan.          AFTER it and the
                                                         storage retry.
     retention-False  BEFORE 2 tasks.                    AFTER 3.
     gates-logged     BEFORE 6 startup lines.            AFTER 7: the retry
                                                         says it is scheduled.
     gates-set        BEFORE exactly the seven.          AFTER the eight.
   New: ENABLE_STORAGE_DELETION_RETRY "False" keeps the retry.

   NAMED BEFORE → AFTER (intelligence layer B2, Nov 2026). A ninth call, the
   gate decisions sweep (04:30 UTC, lib/gateDecisionsSweep.js, its own
   job_runs claim), is also ON BY DEFAULT: only ENABLE_GATE_DECISIONS_SWEEP=
   "false" turns it off, because the 90-day retention must not wait on a
   variable. Every load below leaves that variable unset unless it says so, so
   the sweep joins every task list:
     cron-count       BEFORE exactly eight calls.        AFTER exactly nine.
     gates-unset      BEFORE three tasks.                AFTER four, with the sweep.
     retention-false  BEFORE the ops scan and the retry. AFTER those and the sweep.
     both-false       BEFORE only the storage retry.     AFTER it and the sweep.
     three-false      BEFORE no task at all.             AFTER only the sweep; a new
                                                         load with all four "false"
                                                         registers none.
     files-False      BEFORE the retry.                  AFTER it and the sweep.
     ops-False        BEFORE the scan and the retry.     AFTER those and the sweep.

   NAMED BEFORE → AFTER (intelligence layer B4, Nov 2026). A tenth call, the
   member-trigger pass (hourly at :30 UTC, lib/triggerRunner.js, claimed per
   hour through job_runs.hourly_triggers_h<hh>), is OFF BY DEFAULT like the
   first five: only ENABLE_TRIGGERS exactly "true" registers it, so it joins
   GATES and no default-on task list changes:
     cron-count       BEFORE exactly nine calls.         AFTER exactly ten.
     gates-logged     BEFORE 7 startup lines, 5 saying   AFTER 8, 6 saying disabled:
                      disabled.                          triggerTick says it too.
     gates-set        BEFORE the nine.                   AFTER the ten.
     retention-False  BEFORE 3 tasks.                    AFTER 4.
     gates-set        BEFORE exactly the eight.          AFTER the nine.
   The seven gate lines are unchanged; the sweep's own startup line is read
   separately. New: ENABLE_GATE_DECISIONS_SWEEP "False" keeps the sweep.

   THE HOST IS UTC, as production's is (no TZ is set on the Railway service and
   the container's clock is UTC). Every schedule is proved there, across both
   daylight-saving changes. The child's zone is checked, so a host zone that did
   not take effect fails rather than passing silently (Windows Node honours
   TZ=UTC but ignores other IANA names and falls back to the system zone).

   KNOWN, AND NOT ASSERTED: ON A HOST WHOSE OWN CLOCK OBSERVES DAYLIGHT TIME
   (America/Los_Angeles was measured), each node-cron version misses one run of
   the two hourly UTC jobs ("0 * * * *", { timezone: "UTC" }); the three daily
   Los Angeles jobs run correctly there under both versions.
     - node-cron 3.0.3, at the spring-forward: 2027-03-14T03:00:00Z is skipped
       (71 of 72 runs in the 72 hours around it, no spinning). TimeMatcher.apply
       formats the instant in the task's zone and re-parses the text as
       host-local time; "03/14/2027, 02:00" does not exist in Los Angeles and
       becomes 03:00 PDT, the same instant "…, 03:00" becomes, so the 03:00Z
       tick fails lastExecution < date_tmp and does not run.
     - node-cron 4.6.0, at the fall-back: 2026-11-01T09:00:00Z is skipped and
       the scheduler busy-spins through the repeated hour (71 of 72 runs,
       72,071 timer callbacks; node-cron logs "missed execution"). It sleeps
       until the next match computed in host-local time and, at the host's own
       fall-back, keeps re-arming at the same instant. This is why node-cron
       stays on 3.0.3.
   On a UTC host both versions run every one of these.

   THE SCHEDULES ARE READ FROM server.js, NOT RETYPED. Every cron.schedule(...)
   call is found in the source; its expression and its { timezone } are
   resolved from the literals or the variables they name (a variable read from
   the environment resolves to its default, and the variable is reported).

   THE REAL node-cron, A CONTROLLED CLOCK. Each schedule runs in a child process
   that replaces Date, setTimeout/clearTimeout and process.hrtime with one
   controllable clock BEFORE requiring node-cron; nothing node-cron provides is
   stubbed. Time only moves forward, and each timer callback costs 50 ms, as
   real work does, so a scheduler that re-arms at the same instant shows up as
   spinning rather than freezing the run. Each schedule is run for 72 hours
   around the end (2026-11-01) and the start (2027-03-14) of US daylight time,
   on a UTC host (the child's TZ, verified). The
   instants it ran are compared with every minute in the window whose
   wall-clock time IN THE DECLARED TIMEZONE matches node-cron's own reading of
   the expression (its convert-expression module).

   server.js IS LOADED THE WAY A CHECK LOADS IT, in a child with every outbound
   connection (http, https, net, tls, fetch) blocked and recorded: with the five
   ENABLE_* gates unset, as the suite runs, it registers only the default-on
   YouTube retention task and the default-on ops alert scan; with both of their
   variables exactly "false" as well, none;
   with all five set, exactly the seven the source declares; it runs none; and in neither case does it run a reminder pass. server.js IS ALSO RUN
   AS THE PROGRAM (node -r <blocker> server.js, the on-disk file, network
   blocked, Bluesky blanked), where the reminder pass does start: that is the
   production path, package.json "start" being "node server.js".

   WHAT THIS PROVES
     1. server.js has exactly eight cron.schedule calls; each passes only
        { timezone }, names a real IANA timezone, keeps no returned task, and
        sets none of scheduled, runOnInit or recoverMissedExecutions; nothing
        else calls cron.*.
     2. node-cron 3.0.3 is installed and accepts each expression.
     3. Under the controlled clock each task runs once at exactly each matching
        minute in its timezone, at no other, without spinning (at most one timer
        callback per simulated second), on a UTC host, across both changes; and
        a non-UTC job's minutes differ from the same expression read in UTC.
     4. Loading server.js as a check schedules none of the five opt-in jobs
        unless its gate is set, schedules the retention job and the ops alert
        scan unless each one's variable
        is exactly "false" (and the storage retry likewise), registers exactly
        the declared eight with the gates
        set, runs none, and runs no reminder pass. Running server.js as the program starts the
        reminder pass.

   MUTATE=<name> edits server.js IN MEMORY (the load children compile the edited
   text at server.js's own path; the as-the-program run uses the file on disk).
   MUTATE=all runs each in its own process and passes only if every one fails
   at least one check. A mutation whose search text does not match exactly once
   is an ERROR, never counted as caught.
   ══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const s = require("./_shared");

const REPO = path.join(__dirname, "..");
const SERVER_PATH = path.join(REPO, "server.js");
const CRON_DIR = path.join(REPO, "node_modules", "node-cron");
const MUTATE = process.env.MUTATE || "";
// NAMED (store connections, Nov 3 2026): BEFORE six opt-in gates; AFTER seven, ENABLE_STORE_SYNC (exactly "true") added.
// SA 2026-12-21: BEFORE seven; AFTER nine, ENABLE_MONEY_NOW and ENABLE_LEARNING_ENGINE (each exactly "true", off by default).
const GATES = ["ENABLE_STORE_PROPOSAL_JOB", "ENABLE_SELF_REVIEW", "ENABLE_AGENT_SCHEDULES", "ENABLE_EMAIL_SEQUENCES", "ENABLE_NIGHTLY_BACKUP", "ENABLE_TRIGGERS", "ENABLE_STORE_SYNC",
  "ENABLE_MONEY_NOW", "ENABLE_LEARNING_ENGINE",
  // SB 2026-12-21: BEFORE nine; AFTER eleven, ENABLE_HEALTH_CHECK and ENABLE_COUNCIL_BRIEF (each exactly "true", off by default).
  "ENABLE_HEALTH_CHECK", "ENABLE_COUNCIL_BRIEF",
  // CMD 2026-12-22: BEFORE eleven; AFTER twelve, ENABLE_COMMAND_ORDERS (exactly "true", off by default).
  "ENABLE_COMMAND_ORDERS",
  // SC 2026-12-23: BEFORE twelve; AFTER thirteen, ENABLE_BATCH_JOBS (exactly "true", off by default).
  "ENABLE_BATCH_JOBS",
  // SD 2026-12-24: BEFORE thirteen; AFTER sixteen, ENABLE_COLLECTIVE, ENABLE_INSIDE_BUYERS and ENABLE_REFERRALS (each exactly "true", off by default).
  "ENABLE_COLLECTIVE", "ENABLE_INSIDE_BUYERS", "ENABLE_REFERRALS",
  // SL 2026-12-26: BEFORE sixteen; AFTER seventeen, ENABLE_SIGNAL_LIFT (exactly "true", off by default).
  "ENABLE_SIGNAL_LIFT"];
// On by default: only the exact value "false" turns it off (lib/youtubeRetention.js).
const RETENTION_GATE = "ENABLE_YOUTUBE_RETENTION";
// On by default too: only the exact value "false" turns it off (lib/opsAlert.js).
const OPS_GATE = "ENABLE_OPS_ALERTS";
// And this one (lib/accountFiles.js): deleted accounts' files are promised to go within a few days.
const FILES_GATE = "ENABLE_STORAGE_DELETION_RETRY";
// And this one (lib/gateDecisionsSweep.js): gate decisions are kept 90 days, no longer.
const SWEEP_GATE = "ENABLE_GATE_DECISIONS_SWEEP";
// And this one (lib/schemaCheck.js): a missing table must be named whether or not anyone set a variable.
const SCHEMA_GATE = "ENABLE_SCHEMA_CHECK";
// NAMED (Nov 21 2026, P3-2): and the Verified badge's reconcile (lib/verified.js), on unless exactly "false". With the gates unset
// it is set "false" here unless a scenario names it, so every default-on scenario above it reads as it did before P3-2; the
// reconcile's own scenarios (verified-unset, verified-False, verified-false) are below.
const VERIFIED_GATE = "ENABLE_VERIFIED_SYNC";
// NAMED (Nov 29 2026, CB3): and the order jobs (lib/orderFlow.js), each on unless exactly "false": the auto-complete at :35 and the
// refund debts at :50 every hour UTC. Like the reconcile, each is set "false" here unless a scenario names it (orders-*, debts-*).
const ORDERS_GATE = "ENABLE_ORDER_AUTOCOMPLETE", DEBTS_GATE = "ENABLE_REFUND_DEBTS";

const MUTATIONS = {
  // the self-review job loses its timezone and runs on the host's clock
  "drop-a-timezone": ["    }, {\n      timezone: SELF_REVIEW_TIMEZONE\n    });\n", "    });\n"],
  // one expression is corrupted
  "corrupt-an-expression": ["    cron.schedule(\"0 7 * * *\", function () {\n", "    cron.schedule(\"0 77 * * *\", function () {\n"],
  // the reminder pass runs whenever server.js is loaded, a check included.
  // NAMED (Oct 27 2026, launch item #7): BEFORE the anchor was the bare setInterval line; AFTER the interval is registered
  // with lib/gracefulShutdown.js (shutdownControl.trackInterval) so a SIGTERM clears it, and the anchor says so.
  "unguard-reminders": ["if (require.main === module) {\n  shutdownControl.trackInterval(\"reminderTick\", setInterval(reminderTick, 60000));\n",
    "if (true) {\n  shutdownControl.trackInterval(\"reminderTick\", setInterval(reminderTick, 60000));\n"]
};

// One rule for every mutation runner (scripts/_shared.js): an unmatched search text is an ERROR, never a catch.
if (MUTATE === "all") s.runAllMutations(__filename, Object.keys(MUTATIONS));

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + String(detail).slice(0, 400) + "]" : "")); }
}

let SRC = fs.readFileSync(SERVER_PATH, "utf8").replace(/\r\n/g, "\n");
if (MUTATE) {
  const edit = MUTATIONS[MUTATE];
  if (!edit) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }
  SRC = s.replaceOnce(SRC, edit[0], edit[1], MUTATE);
  console.log("\n!! MUTATION: " + MUTATE + " (server.js, in memory)");
}

const cron = require(CRON_DIR);
// node-cron's own reading of an expression: six space-separated fields of comma lists.
const convertExpression = require(path.join(CRON_DIR, "src", "convert-expression"));
const { DateTime } = require(path.join(REPO, "node_modules", "luxon"));
// NAMED (Dec 10 2026, BZC): the scratch folder is deleted when the check finishes, also after an error or Ctrl+C (scripts/_tempClean.js)
const TC = require("./_tempClean"); TC.sweepStale("bf-cronjobs-");
const TMP = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), "bf-cronjobs-")));

/* ── reading the schedules from the source ─────────────────────────────── */
// The text of the argument list of a call starting at `open` (the "(" index).
function argsAt(src, open) {
  const close = s.braceMatch(src.replace(/\(/g, "{").replace(/\)/g, "}"), open);
  return src.slice(open + 1, close - 1);
}
function resolveValue(expr) {
  expr = expr.trim();
  let m = /^"([^"\\]*)"$/.exec(expr);
  if (m) return { value: m[1], from: "literal" };
  if (!/^[A-Za-z_$][\w$]*$/.test(expr)) return { value: null, from: "unresolvable: " + expr };
  const re = new RegExp("(?:^|\\n)\\s*(?:var|const|let)\\s+" + expr + "\\s*=\\s*([^;\\n]+);", "g");
  const defs = [...SRC.matchAll(re)].map(x => x[1].trim());
  if (defs.length !== 1) return { value: null, from: expr + " defined " + defs.length + " times" };
  m = /^"([^"\\]*)"$/.exec(defs[0]);
  if (m) return { value: m[1], from: expr };
  m = /^process\.env\.([A-Z_]+)\s*\|\|\s*"([^"\\]*)"$/.exec(defs[0]);
  if (m) return { value: m[2], from: expr + " (process.env." + m[1] + ", default)", env: m[1] };
  return { value: null, from: expr + " = " + defs[0] };
}
const calls = [];
{
  const re = /cron\.schedule\(/g; let m;
  while ((m = re.exec(SRC))) {
    const open = m.index + "cron.schedule".length;
    const args = argsAt(SRC, open);
    const first = args.slice(0, args.indexOf(","));
    const optMatch = /\},\s*(\{[\s\S]*\})\s*$/.exec(args);
    const optText = optMatch ? optMatch[1] : null;
    const tz = optText ? /^\{\s*timezone:\s*([^,\s}]+)\s*\}$/.exec(optText) : null;
    const lineStart = SRC.lastIndexOf("\n", m.index) + 1;
    calls.push({
      line: SRC.slice(0, m.index).split("\n").length,
      expression: resolveValue(first),
      optionsText: optText,
      timezone: tz ? resolveValue(tz[1]) : { value: null, from: optText ? "options without exactly one timezone: " + optText : "no options object" },
      isStatement: SRC.slice(lineStart, m.index).trim() === ""
    });
  }
}
function fieldsOf(expression) {
  try {
    const six = convertExpression(expression).split(" ");
    if (six.length !== 6) return null;
    return six.map(f => f.split(",").map(Number));
  } catch (e) { return null; }
}
function valid(expression) {
  try { return cron.validate(expression) === true; } catch (e) { return false; }
}

/* ── the controlled clock, in a child ──────────────────────────────────── */
const CLOCK_CHILD = `
const RealDate = Date;
const job = JSON.parse(process.argv[2]);
let NOW = RealDate.parse(job.start);
class FakeDate extends RealDate {
  constructor(...a) { if (a.length === 0) super(NOW); else super(...a); }
  static now() { return NOW; }
}
global.Date = FakeDate;
// process.hrtime on the same clock (node-cron 3 measures elapsed time with it).
const toHr = (ms) => [Math.floor(ms / 1000), Math.round((ms % 1000) * 1e6)];
const fakeHrtime = (prev) => {
  const now = toHr(NOW);
  if (!prev) return now;
  let s = now[0] - prev[0], n = now[1] - prev[1];
  if (n < 0) { s -= 1; n += 1e9; }
  return [s, n];
};
fakeHrtime.bigint = () => BigInt(NOW) * 1000000n;
process.hrtime = fakeHrtime;
let seq = 0; const timers = new Map();
const handle = (id) => ({ id, unref() { return this; }, ref() { return this; }, hasRef() { return false; }, refresh() { return this; }, [Symbol.toPrimitive]() { return id; } });
global.setTimeout = (fn, ms, ...args) => { const id = ++seq; timers.set(id, { due: NOW + Math.max(0, Number(ms) || 0), fn, args }); return handle(id); };
global.clearTimeout = (h) => { if (h) timers.delete(typeof h === "object" ? h.id : h); };
const cron = require(${JSON.stringify(CRON_DIR)});
const fired = [];
let task;
try {
  task = cron.schedule(job.expression, () => { fired.push(NOW); }, job.timezone ? { timezone: job.timezone } : undefined);
} catch (e) { process.stdout.write(JSON.stringify({ error: String(e && e.message || e) })); process.exit(0); }
const end = NOW + job.hours * 3600000;
let callbacks = 0;
for (;;) {
  let next = null;
  for (const [id, t] of timers) if (t.due <= end && (!next || t.due < next[1].due)) next = [id, t];
  if (!next) break;
  if (++callbacks > 600000) break;
  timers.delete(next[0]); NOW = Math.max(NOW, next[1].due);
  next[1].fn(...next[1].args);
  NOW += 50;
}
const tz = task.options && task.options.timezone;
task.stop();
process.stdout.write(JSON.stringify({ fired, timezone: tz, callbacks, hostZone: Intl.DateTimeFormat().resolvedOptions().timeZone }));
`;
const CLOCK_FILE = path.join(TMP, "clock.js");
fs.writeFileSync(CLOCK_FILE, CLOCK_CHILD);
// hostTz is the timezone of the machine running the scheduler (the child's TZ).
function runUnderClock(expression, timezone, start, hours, hostTz) {
  const env = Object.assign({}, process.env, { TZ: hostTz });
  const r = spawnSync(process.execPath, [CLOCK_FILE, JSON.stringify({ expression, timezone, start, hours })], { env, encoding: "utf8", timeout: 600000 });
  try { return JSON.parse(r.stdout); } catch (e) { return { error: "child: " + (r.stdout + r.stderr).slice(0, 300) }; }
}
// Every minute in the window whose wall-clock time in `zone` matches node-cron's own reading of the expression.
function expectedMinutes(expression, zone, start, hours) {
  const f = fieldsOf(expression);
  if (!f) return null;
  const [sec, min, hour, dom, month, dow] = f;
  const out = [];
  const t0 = Date.parse(start), end = t0 + hours * 3600000;
  for (let ms = Math.ceil(t0 / 60000) * 60000; ms <= end; ms += 60000) {
    const d = DateTime.fromMillis(ms, { zone });
    if (sec.includes(0) && min.includes(d.minute) && hour.includes(d.hour) && dom.includes(d.day) && month.includes(d.month) &&
      dow.includes(d.weekday % 7)) out.push(ms);
  }
  return out;
}

/* ── server.js loaded as a check loads it, in a child ───────────────────── */
const BLOCKER = `
const attempts = [];
const block = (what) => function () { attempts.push(what); throw new Error("network blocked by checkCronJobs: " + what); };
for (const [mod, fns] of [["http", ["request", "get"]], ["https", ["request", "get"]], ["net", ["connect", "createConnection"]], ["tls", ["connect"]]]) {
  const m = require(mod); fns.forEach(f => { m[f] = block(mod + "." + f); });
}
globalThis.fetch = (u) => { attempts.push("fetch " + String(u).split("?")[0]); return Promise.reject(new Error("network blocked by checkCronJobs: fetch")); };
const logs = [], out = process.stdout.write.bind(process.stdout);
console.log = (...a) => { logs.push(a.join(" ")); };
console.error = (...a) => { logs.push("ERR " + a.join(" ")); };
console.warn = (...a) => { logs.push("WARN " + a.join(" ")); };
process.env.PORT = "0";
global.__checkCronJobs = { attempts, logs, out };
`;
const LOAD_CHILD = `
require(${JSON.stringify(path.join(TMP, "blocker.js"))});
const { attempts, logs, out } = global.__checkCronJobs;
const path = require("path"), Module = require("module");
let crashed = null;
process.on("uncaughtException", (e) => { crashed = String(e && e.message || e); });
const cron = require(${JSON.stringify(CRON_DIR)});
// A passthrough count of task runs: node-cron's own method, still called.
const ScheduledTask = require(${JSON.stringify(path.join(CRON_DIR, "src", "scheduled-task"))});
let runs = 0;
const realNow = ScheduledTask.prototype.now;
ScheduledTask.prototype.now = function () { runs++; return realNow.apply(this, arguments); };
const file = ${JSON.stringify(SERVER_PATH)};
const m = new Module(file, module); m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file));
// NAMED (Dec 13 2026, RVB): "program" makes the compiled server.js the main module, so its require.main === module holds as
// under \`node server.js\` and its timed jobs register (a loaded server.js now schedules none). BEFORE no such argument: always a load.
if (process.argv[3] === "program") process.mainModule = m;
try { m._compile(require("fs").readFileSync(process.argv[2], "utf8"), file); } catch (e) { crashed = "load: " + (e && e.message || e); }
const t0 = Date.now();
(function wait() {
  const listened = logs.some(l => /BizForce AI server running/.test(l));
  if (!listened && !crashed && Date.now() - t0 < 30000) return setTimeout(wait, 50);
  setTimeout(() => {
    const tasks = [...cron.getTasks().values()].map(t => ({ pattern: t._scheduler && t._scheduler.timeMatcher.pattern, timezone: (t.options && t.options.timezone) || null }));
    out(JSON.stringify({ listened, crashed, tasks, runs, attempts,
      reminderLogs: logs.filter(l => /reminderScheduler|reminder scheduler/.test(l)),
      gates: logs.filter(l => /\\[startup\\] (storeProposalTick|selfReviewTick|agentScheduleTick|emailSequenceTick|runNightlyBackup|youtubeRetentionTick|pendingStorageDeletionTick|triggerTick|storeSyncTick) /.test(l)),
      sweepLogs: logs.filter(l => /gate decisions sweep (scheduled|disabled)/.test(l)),
      schemaLogs: logs.filter(l => /schema check (scheduled|disabled)/.test(l)),
      verifiedLogs: logs.filter(l => /Verified badge reconcile (scheduled|disabled)/.test(l)),
      orderLogs: logs.filter(l => /(Order auto-complete|Refund debts) (scheduled|disabled)/.test(l)),
      schemaRuns: logs.filter(l => /\\[SchemaCheck\\]/.test(l)),
      notScheduledLogs: logs.filter(l => /timed jobs not scheduled/.test(l)) }));   // NAMED (Dec 13 2026, RVB). BEFORE not collected
    process.exit(0);
  }, 1500);
})();
`;
// server.js as the program: the blocker preloaded, then node runs the file on disk.
const PROGRAM_PRELOAD = `
require(${JSON.stringify(path.join(TMP, "blocker.js"))});
const { attempts, logs, out } = global.__checkCronJobs;
const realSetTimeout = setTimeout;
const t0 = Date.now();
(function wait() {
  const listened = logs.some(l => /BizForce AI server running/.test(l));
  if (!listened && Date.now() - t0 < 30000) return realSetTimeout(wait, 50);
  realSetTimeout(() => {
    // NAMED (Nov 6 2026, card upgrades C2): AFTER the program run also lists node-cron's tasks, to prove the program-only purge.
    const cron = require(${JSON.stringify(CRON_DIR)});
    const tasks = [...cron.getTasks().values()].map(t => ({ pattern: t._scheduler && t._scheduler.timeMatcher.pattern, timezone: (t.options && t.options.timezone) || null }));
    out(JSON.stringify({ listened, isMain: true, attempts, tasks, reminderLogs: logs.filter(l => /reminderScheduler|reminder scheduler/.test(l)) }));
    process.exit(0);
  }, 1500);
})();
`;
fs.writeFileSync(path.join(TMP, "blocker.js"), BLOCKER);
const LOAD_FILE = path.join(TMP, "load.js");
const PROGRAM_FILE = path.join(TMP, "program.js");
const SRC_FILE = path.join(TMP, "server.src.js");
fs.writeFileSync(LOAD_FILE, LOAD_CHILD);
fs.writeFileSync(PROGRAM_FILE, PROGRAM_PRELOAD);
fs.writeFileSync(SRC_FILE, SRC);
function childEnv(gatesOn, retention, opsAlerts, filesRetry, sweep, schema, verified, orders, debts) {
  const env = Object.assign({}, process.env, { BLUESKY_IDENTIFIER: "", BLUESKY_APP_PASSWORD: "" });
  GATES.forEach(g => { if (gatesOn) env[g] = "true"; else delete env[g]; });
  if (retention === undefined) delete env[RETENTION_GATE]; else env[RETENTION_GATE] = retention;
  if (opsAlerts === undefined) delete env[OPS_GATE]; else env[OPS_GATE] = opsAlerts;
  if (filesRetry === undefined) delete env[FILES_GATE]; else env[FILES_GATE] = filesRetry;
  if (sweep === undefined) delete env[SWEEP_GATE]; else env[SWEEP_GATE] = sweep;
  if (schema === undefined) delete env[SCHEMA_GATE]; else env[SCHEMA_GATE] = schema;
  if (verified === undefined) { if (gatesOn) delete env[VERIFIED_GATE]; else env[VERIFIED_GATE] = "false"; }
  else if (verified === null) delete env[VERIFIED_GATE]; else env[VERIFIED_GATE] = verified;
  [[ORDERS_GATE, orders], [DEBTS_GATE, debts]].forEach(function (p) {   // NAMED (Nov 29 2026, CB3)
    if (p[1] === undefined) { if (gatesOn) delete env[p[0]]; else env[p[0]] = "false"; } else if (p[1] === null) delete env[p[0]]; else env[p[0]] = p[1];
  });
  delete env.BACKUP_CRON; delete env.BACKUP_TIMEZONE;
  return env;
}
function parseChild(r) {
  try { return JSON.parse(r.stdout); } catch (e) { return { error: "child: " + (String(r.stdout) + String(r.stderr)).slice(0, 400) }; }
}
// NAMED (Dec 13 2026, RVB): loadServer now runs server.js's text AS THE PROGRAM in the child (network still blocked, the same
// 1.5 s), because since RVB every timed job registers only then; loadAsCheck is the plain load a check does, which must
// register nothing. BEFORE loadServer was the plain load, and the jobs registered under their switches alone.
function loadAsCheck(gatesOn) {
  return parseChild(spawnSync(process.execPath, [LOAD_FILE, SRC_FILE, "load"], { cwd: REPO, env: childEnv(gatesOn), encoding: "utf8", timeout: 120000 }));
}
function loadServer(gatesOn, retention, opsAlerts, filesRetry, sweep, schema, verified, orders, debts) {
  return parseChild(spawnSync(process.execPath, [LOAD_FILE, SRC_FILE, "program"], { cwd: REPO, env: childEnv(gatesOn, retention, opsAlerts, filesRetry, sweep, schema, verified, orders, debts), encoding: "utf8", timeout: 120000 }));
}
function runServerAsProgram() {
  return parseChild(spawnSync(process.execPath, ["-r", PROGRAM_FILE, SERVER_PATH], { cwd: REPO, env: childEnv(false), encoding: "utf8", timeout: 120000 }));
}
const reminderRead = (attempts) => (attempts || []).some(a => /calendar_events/.test(a));

(async function main() {
  try {
    /* ── 1. the calls ─────────────────────────────────────────────────────── */
    console.log("\n══ 1. the cron.schedule calls in server.js ══");
    calls.forEach(c => console.log("    server.js:" + c.line + "  " + JSON.stringify(c.expression.value) + " from " + c.expression.from +
      ", timezone " + JSON.stringify(c.timezone.value) + " from " + c.timezone.from));
    // NAMED BEFORE → AFTER: was "exactly five"; the sixth is the YouTube retention job, the seventh the ops alert scan,
    // the eighth the storage-deletion retry, the ninth the gate decisions sweep, the tenth the member-trigger pass (cron-count).
    // NAMED (Nov 3 2026, the schema check): BEFORE "exactly ten"; AFTER "exactly eleven", the eleventh the schema check at 06:00 UTC.
    // NAMED (Nov 3 2026, store connections): BEFORE "exactly eleven"; AFTER "exactly twelve", the twelfth storeSyncTick at 05:00 UTC.
    // NAMED (Nov 6 2026, card upgrades C2): BEFORE "exactly twelve"; AFTER "exactly thirteen", the thirteenth the card leads
    // purge at 04:45 UTC, scheduled only when server.js is the program (checkCardLeads U4).
    // NAMED (Nov 21 2026, P3-2): BEFORE "exactly thirteen"; AFTER "exactly fourteen", the fourteenth the Verified badge's
    // reconcile at :20 every hour UTC (on unless ENABLE_VERIFIED_SYNC is exactly "false"; checkVerifiedBadge).
    // NAMED (Nov 29 2026, CB3): BEFORE "exactly fourteen"; AFTER "exactly sixteen", the order auto-complete at :35 and the refund
    // debts at :50 every hour UTC (checkOrderFlow H5).
    // SA 2026-12-21: BEFORE "exactly sixteen"; AFTER "exactly eighteen", MONEY NOW (Mondays 06:30) and the learning engine (Mondays 07:30).
    // SB 2026-12-21: BEFORE "exactly eighteen"; AFTER "exactly twenty", the connection health check (:00) and the council (:05), hourly UTC.
    // CMD 2026-12-22: BEFORE "exactly twenty"; AFTER "exactly twenty-one", Termaximus's weekly orders (Mondays 08:00 Los Angeles).
    // SC 2026-12-23: BEFORE "exactly twenty-one"; AFTER "exactly twenty-two", the message batch poll (every 15 minutes).
    // SD 2026-12-24: BEFORE "exactly twenty-two"; AFTER "exactly twenty-five", the collective pass, buyers inside BizForce and the referral rewards.
    // SNH 2026-12-25: BEFORE "exactly twenty-five"; AFTER "exactly twenty-six", expired stories (:40 every hour UTC, no switch: it only removes).
    // SL 2026-12-26: BEFORE "exactly twenty-six"; AFTER "exactly twenty-seven", Signal Lift (every 15 minutes, off by default).
    check("server.js has exactly twenty-seven cron.schedule calls", calls.length === 27, calls.length);
    check("each expression resolves from the source", calls.every(c => typeof c.expression.value === "string"), JSON.stringify(calls.map(c => c.expression)));
    check("each passes exactly one option, a timezone, resolved from the source",
      calls.every(c => typeof c.timezone.value === "string" && c.timezone.value.length > 0), JSON.stringify(calls.map(c => [c.line, c.timezone.from])));
    check("each timezone is a real IANA zone", calls.every(c => c.timezone.value && DateTime.now().setZone(c.timezone.value).isValid),
      calls.map(c => c.timezone.value).join(", "));
    const otherCron = [...SRC.matchAll(/\bcron\.([A-Za-z]+)/g)].map(m => m[1]).filter(n => n !== "schedule");
    check("nothing else calls cron.* (no validate, getTasks or task handling)", otherCron.length === 0, otherCron.join(", "));
    // NAMED (Oct 27 2026, launch item #7): BEFORE `cron` was node-cron itself. AFTER it is server.js's wrapper, whose one
    // method passes the same three arguments to node-cron and hands the task to lib/gracefulShutdown.js (trackJob), which
    // only ever calls task.stop() on SIGTERM; checkLaunchBlockB proves that. The call sites still keep nothing.
    check("server.js's cron is the shutdown-registering wrapper around node-cron, and nothing else",
      /\nconst nodeCron = require\("node-cron"\);\n/.test(SRC) &&
      /\nconst cron = \{\n  schedule: function \(expression, fn, options\) \{\n    return shutdownControl\.trackJob\(expression, nodeCron\.schedule\(expression, fn, options\)\);\n  \}\n\};\n/.test(SRC) &&
      (SRC.match(/\bnodeCron\./g) || []).length === 1);
    check("no call keeps the returned task (no now, start/stop or task events)", calls.every(c => c.isStatement));
    check("none sets scheduled, runOnInit or recoverMissedExecutions",
      !/\b(runOnInit|recoverMissedExecutions)\b/.test(SRC) && calls.every(c => !c.optionsText || !/scheduled\s*:/.test(c.optionsText)));

    /* ── 2. the installed library ─────────────────────────────────────────── */
    console.log("\n══ 2. node-cron 3.0.3 accepts them ══");
    const installed = require(path.join(CRON_DIR, "package.json")).version;
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO, "package.json"), "utf8"));
    const lock = JSON.parse(fs.readFileSync(path.join(REPO, "package-lock.json"), "utf8"));
    check("node-cron 3.0.3 is installed and locked (package.json allows " + pkg.dependencies["node-cron"] + ")",
      installed === "3.0.3" && lock.packages["node_modules/node-cron"].version === "3.0.3", installed + " / lock " + lock.packages["node_modules/node-cron"].version);
    calls.forEach(c => check("server.js:" + c.line + " " + JSON.stringify(c.expression.value) + " is a valid node-cron expression",
      typeof c.expression.value === "string" && valid(c.expression.value) && fieldsOf(c.expression.value) !== null));

    /* ── 3. the controlled clock ──────────────────────────────────────────── */
    // A UTC host, as production's. The DST-observing host is recorded in the header, not asserted.
    const HOSTS = ["UTC"];
    const WINDOWS = [["2026-10-30T23:59:30.000Z", "the end of daylight time"], ["2027-03-12T23:59:30.000Z", "the start of daylight time"]];
    const HOURS = 72;
    console.log("\n══ 3. under a controlled clock, " + HOURS + " hours around each DST change, on a UTC host ══");
    const minute = (ms) => Math.floor(ms / 60000) * 60000;
    const iso = (list) => (list || []).map(ms => new Date(ms).toISOString());
    for (const c of calls) {
      const label = "server.js:" + c.line + " " + JSON.stringify(c.expression.value) + " in " + JSON.stringify(c.timezone.value);
      if (typeof c.expression.value !== "string" || !c.timezone.value || !valid(c.expression.value)) {
        check(label + " runs at exactly its matching minutes", false, "no usable expression or timezone");
        continue;
      }
      if (c.timezone.value !== "UTC") {
        const want = expectedMinutes(c.expression.value, c.timezone.value, WINDOWS[0][0], HOURS);
        const asUtc = expectedMinutes(c.expression.value, "UTC", WINDOWS[0][0], HOURS);
        check(label + ": the timezone matters (its minutes differ from the same expression read in UTC)", JSON.stringify(asUtc) !== JSON.stringify(want));
      }
      for (const host of HOSTS) {
        for (const [start, what] of WINDOWS) {
          const ran = runUnderClock(c.expression.value, c.timezone.value, start, HOURS, host);
          const want = expectedMinutes(c.expression.value, c.timezone.value, start, HOURS) || [];
          const got = (ran.fired || []).map(minute);
          // At most one timer callback per simulated second (node-cron 3 polls once a second); more is the scheduler spinning.
          const spinning = typeof ran.callbacks !== "number" || ran.callbacks > HOURS * 3600 + 2 * want.length + 10;
          check(label + " on a " + host + " host, across " + what + ": runs once at each of the " + want.length +
            " matching minutes, at no other, without spinning",
            !ran.error && ran.hostZone === host && ran.timezone === c.timezone.value && want.length > 0 && JSON.stringify(got) === JSON.stringify(want) && !spinning,
            (ran.error || "") + (ran.hostZone !== host ? "the host zone did not take effect (TZ=" + host + " ran as " + ran.hostZone + "); " : "") + " ran " + got.length + " times, " + ran.callbacks + " timer callbacks; missing " +
            JSON.stringify(iso(want.filter(ms => got.indexOf(ms) === -1)).slice(0, 4)) + ", extra " + JSON.stringify(iso(got.filter(ms => want.indexOf(ms) === -1)).slice(0, 4)));
        }
      }
    }

    /* ── 4. loading server.js, and running it ─────────────────────────────── */
    // NAMED (Dec 13 2026, RVB): since RVB the jobs register only when server.js is the program, so the switch runs below are
    // the program (loadServer) and the plain load is proved to register nothing (loadAsCheck). Labels changed with it: BEFORE
    // "gates unset, as the suite runs: ...", "... and, loaded as a check, it never runs (no [SchemaCheck] line: the boot run is
    // only for the program)" and "...; loaded as a check it never runs" (three times).
    console.log("\n══ 4. loading server.js the way a check does (network blocked), and running it as the program ══");
    const off = loadServer(false);
    const retentionCall = calls.find(c => c.expression.value === "0 9 * * *" && c.timezone.value === "UTC");
    const retentionDeclared = retentionCall ? convertExpression(retentionCall.expression.value) + " @ UTC" : null;
    const opsCall = calls.find(c => c.expression.value === "*/30 * * * *" && c.timezone.value === "UTC");
    const opsDeclared = opsCall ? convertExpression(opsCall.expression.value) + " @ UTC" : null;
    const filesCall = calls.find(c => c.expression.value === "15 4 * * *" && c.timezone.value === "UTC");
    const filesDeclared = filesCall ? convertExpression(filesCall.expression.value) + " @ UTC" : null;
    const sweepCall = calls.find(c => c.expression.value === "30 4 * * *" && c.timezone.value === "UTC");
    const sweepDeclared = sweepCall ? convertExpression(sweepCall.expression.value) + " @ UTC" : null;
    // The schema check is the only "0 6 * * *" in UTC (the Store Agent's 0 6 is America/Los_Angeles).
    const schemaCall = calls.find(c => c.expression.value === "0 6 * * *" && c.timezone.value === "UTC");
    const schemaDeclared = schemaCall ? convertExpression(schemaCall.expression.value) + " @ UTC" : null;
    // NAMED (Dec 13 2026, RVB): every run below is server.js as the program, where the 04:45 purge always registers; the task
    // lists set it aside (it is proved on its own further down). BEFORE the runs were loads, where it never registered.
    const PURGE_TASK = convertExpression("45 4 * * *") + " @ UTC";
    const STORY_TASK = convertExpression("40 * * * *") + " @ UTC";   // SNH 2026-12-25: expired stories, registered whatever the switches say, set aside as the purge is and proved further down. BEFORE: none
    const taskList = (r) => (r.tasks || []).map(x => x.pattern + " @ " + x.timezone).filter(t => t !== PURGE_TASK && t !== STORY_TASK).sort();
    // NAMED BEFORE → AFTER: was "gates unset: registers no node-cron task" and "each of the five says it is disabled";
    // then exactly the retention task; then it and the ops alert scan; then those and the storage retry; then those and the
    // gate decisions sweep; NAMED (Nov 3 2026): BEFORE exactly four tasks; AFTER five, adding the schema check (gates-unset).
    check("gates unset, run as the program: the server comes up and registers exactly five tasks, the YouTube retention job at 09:00 UTC, the ops alert scan every 30 minutes UTC, the storage-deletion retry at 04:15 UTC, the gate decisions sweep at 04:30 UTC and the schema check at 06:00 UTC (all on by default)",
      off.listened === true && !off.crashed && !!retentionDeclared && !!opsDeclared && !!filesDeclared && !!sweepDeclared && !!schemaDeclared &&
      JSON.stringify(taskList(off)) === JSON.stringify([retentionDeclared, opsDeclared, filesDeclared, sweepDeclared, schemaDeclared].sort()), JSON.stringify(off).slice(0, 400));
    check("…the schema check says it is scheduled at 06:00 UTC with its own claim, and it never runs in the 1.5 s the child lives (no [SchemaCheck] line: the boot run waits 60 s)",
      Array.isArray(off.schemaLogs) && off.schemaLogs.length === 1 && /schema check scheduled — 06:00 UTC daily, claimed through job_runs.schema_check/.test(off.schemaLogs[0]) &&
      Array.isArray(off.schemaRuns) && off.schemaRuns.length === 0, JSON.stringify([off.schemaLogs, off.schemaRuns]));
    // NAMED BEFORE → AFTER: was 6 startup lines; then 7, the storage retry saying it is scheduled; now 8, triggerTick
    // saying it is disabled, 6 disabled in all (gates-logged).
    // NAMED (Nov 3 2026, store connections): BEFORE 8 lines, 6 disabled; AFTER 9 lines, 7 disabled, storeSyncTick saying it too.
    check("…each of the seven opt-in jobs says it is disabled, and the retention job and the storage retry say they are scheduled",
      Array.isArray(off.gates) && off.gates.length === 9 && off.gates.filter(l => / disabled /.test(l)).length === 7 &&
      off.gates.some(l => /triggerTick disabled \(ENABLE_TRIGGERS not exactly "true"\)/.test(l)) &&
      off.gates.some(l => /storeSyncTick disabled \(ENABLE_STORE_SYNC not exactly "true"\)/.test(l)) &&
      off.gates.some(l => /youtubeRetentionTick scheduled — 09:00 UTC daily/.test(l)) && off.gates.some(l => /pendingStorageDeletionTick scheduled — 04:15 UTC daily/.test(l)), JSON.stringify(off.gates));
    check("…and the gate decisions sweep says it is scheduled at 04:30 UTC with its own claim",
      Array.isArray(off.sweepLogs) && off.sweepLogs.length === 1 && /gate decisions sweep scheduled — 04:30 UTC daily, claimed through job_runs.gate_decisions_sweep/.test(off.sweepLogs[0]), JSON.stringify(off.sweepLogs));
    const retentionOff = loadServer(false, "false");
    // NAMED BEFORE → AFTER: was "no task at all", then only the ops alert scan, then it and the retry; the sweep too;
    // NAMED (Nov 3 2026): AFTER the schema check too (retention-false).
    check("ENABLE_YOUTUBE_RETENTION exactly \"false\": only the ops alert scan, the storage retry, the sweep and the schema check, and the retention job says it is disabled",
      retentionOff.listened === true && !retentionOff.crashed && JSON.stringify(taskList(retentionOff)) === JSON.stringify([opsDeclared, filesDeclared, sweepDeclared, schemaDeclared].sort()) &&
      (retentionOff.gates || []).some(l => /youtubeRetentionTick disabled/.test(l)), JSON.stringify(retentionOff).slice(0, 400));
    const bothOff = loadServer(false, "false", "false");
    // NAMED BEFORE → AFTER: was "no task at all", then only the storage retry; it and the sweep;
    // NAMED (Nov 3 2026): AFTER the schema check too (both-false).
    check("ENABLE_YOUTUBE_RETENTION and ENABLE_OPS_ALERTS both exactly \"false\": only the storage retry, the sweep and the schema check",
      bothOff.listened === true && !bothOff.crashed && JSON.stringify(taskList(bothOff)) === JSON.stringify([filesDeclared, sweepDeclared, schemaDeclared].sort()), JSON.stringify(bothOff).slice(0, 400));
    const allOff = loadServer(false, "false", "false", "false");
    // NAMED BEFORE → AFTER: was "no task at all"; the sweep has its own gate;
    // NAMED (Nov 3 2026): AFTER the sweep and the schema check, which has its own gate too (three-false).
    check("…and with ENABLE_STORAGE_DELETION_RETRY exactly \"false\" as well: only the sweep and the schema check, and the retry says it is disabled",
      allOff.listened === true && !allOff.crashed && JSON.stringify(taskList(allOff)) === JSON.stringify([sweepDeclared, schemaDeclared].sort()) &&
      (allOff.gates || []).some(l => /pendingStorageDeletionTick disabled/.test(l)), JSON.stringify(allOff).slice(0, 400));
    const fourOff = loadServer(false, "false", "false", "false", "false");
    // NAMED (Nov 3 2026): BEFORE "no task at all"; AFTER only the schema check (four-false).
    check("…and with ENABLE_GATE_DECISIONS_SWEEP exactly \"false\" as well: only the schema check, and the sweep says it is disabled",
      fourOff.listened === true && !fourOff.crashed && JSON.stringify(taskList(fourOff)) === JSON.stringify([schemaDeclared]) &&
      (fourOff.sweepLogs || []).some(l => /gate decisions sweep disabled/.test(l)), JSON.stringify(fourOff).slice(0, 400));
    const fiveOff = loadServer(false, "false", "false", "false", "false", "false");
    check("…and with ENABLE_SCHEMA_CHECK exactly \"false\" as well: no task at all, and the schema check says it is disabled",
      fiveOff.listened === true && !fiveOff.crashed && Array.isArray(fiveOff.tasks) && taskList(fiveOff).length === 0 &&   /* NAMED (Dec 13 2026, RVB): taskList, the purge aside. BEFORE fiveOff.tasks.length === 0 */
      (fiveOff.schemaLogs || []).some(l => /schema check disabled \(ENABLE_SCHEMA_CHECK is exactly "false"\)/.test(l)), JSON.stringify(fiveOff).slice(0, 400));
    // NAMED (Nov 21 2026, P3-2): the Verified badge's reconcile, on by default at :20 every hour UTC (verified-unset, verified-False,
    // verified-false). Every other default-on job is "false" here, so the reconcile stands alone.
    const verifiedCall = calls.find(c => c.expression.value === "20 * * * *" && c.timezone.value === "UTC");
    const verifiedDeclared = verifiedCall ? convertExpression(verifiedCall.expression.value) + " @ UTC" : null;
    const verifiedUnset = loadServer(false, "false", "false", "false", "false", "false", null);
    check("ENABLE_VERIFIED_SYNC unset: the Verified badge's reconcile is registered at :20 every hour UTC, alone, and says so; it never runs in the 1.5 s the child lives",
      verifiedUnset.listened === true && !verifiedUnset.crashed && !!verifiedDeclared && JSON.stringify(taskList(verifiedUnset)) === JSON.stringify([verifiedDeclared]) &&
      verifiedUnset.runs === 0 && (verifiedUnset.verifiedLogs || []).length === 1 && /Verified badge reconcile scheduled — :20 every hour UTC/.test(verifiedUnset.verifiedLogs[0]),
      JSON.stringify([verifiedUnset.tasks, verifiedUnset.verifiedLogs]));
    const verifiedFalsey = loadServer(false, "false", "false", "false", "false", "false", "False");
    check("ENABLE_VERIFIED_SYNC \"False\" (not exactly \"false\"): the reconcile is still registered",
      verifiedFalsey.listened === true && JSON.stringify(taskList(verifiedFalsey)) === JSON.stringify([verifiedDeclared]), JSON.stringify(verifiedFalsey.tasks));
    check("ENABLE_VERIFIED_SYNC exactly \"false\" (with every other default-on job off): no task, and the reconcile says it is disabled",
      (fiveOff.verifiedLogs || []).some(l => /Verified badge reconcile disabled \(ENABLE_VERIFIED_SYNC is exactly "false"\)/.test(l)), JSON.stringify(fiveOff.verifiedLogs));
    // NAMED (Nov 29 2026, CB3): the order jobs, each on by default (orders-unset, orders-False, orders-false, debts-unset, debts-false).
    // Every other default-on job is "false" here, so each stands alone.
    const declOf = (expr) => { const c = calls.find(x => x.expression.value === expr && x.timezone.value === "UTC"); return c ? convertExpression(c.expression.value) + " @ UTC" : null; };
    const ordersDeclared = declOf("35 * * * *"), debtsDeclared = declOf("50 * * * *");
    const ordersUnset = loadServer(false, "false", "false", "false", "false", "false", "false", null);
    check("ENABLE_ORDER_AUTOCOMPLETE unset: the order auto-complete is registered at :35 every hour UTC, alone, and says so; it never runs in the 1.5 s the child lives",
      ordersUnset.listened === true && !ordersUnset.crashed && !!ordersDeclared && JSON.stringify(taskList(ordersUnset)) === JSON.stringify([ordersDeclared]) && ordersUnset.runs === 0 &&
      (ordersUnset.orderLogs || []).some(l => /Order auto-complete scheduled — :35 every hour UTC/.test(l)), JSON.stringify([ordersUnset.tasks, ordersUnset.orderLogs]));
    const ordersFalsey = loadServer(false, "false", "false", "false", "false", "false", "false", "False");
    check("ENABLE_ORDER_AUTOCOMPLETE \"False\" (not exactly \"false\"): still registered",
      ordersFalsey.listened === true && JSON.stringify(taskList(ordersFalsey)) === JSON.stringify([ordersDeclared]), JSON.stringify(ordersFalsey.tasks));
    const debtsUnset = loadServer(false, "false", "false", "false", "false", "false", "false", "false", null);
    check("ENABLE_REFUND_DEBTS unset: the refund debts job is registered at :50 every hour UTC, alone, and says so; it never runs in the 1.5 s the child lives",
      debtsUnset.listened === true && !debtsUnset.crashed && !!debtsDeclared && JSON.stringify(taskList(debtsUnset)) === JSON.stringify([debtsDeclared]) && debtsUnset.runs === 0 &&
      (debtsUnset.orderLogs || []).some(l => /Refund debts scheduled — :50 every hour UTC/.test(l)), JSON.stringify([debtsUnset.tasks, debtsUnset.orderLogs]));
    check("both exactly \"false\" (with every other default-on job off): no task, and each says it is disabled",
      Array.isArray(fiveOff.tasks) && taskList(fiveOff).length === 0 /* NAMED (Dec 13 2026, RVB). BEFORE fiveOff.tasks.length === 0 */ && (fiveOff.orderLogs || []).some(l => /Order auto-complete disabled \(ENABLE_ORDER_AUTOCOMPLETE is exactly "false"\)/.test(l)) &&
      (fiveOff.orderLogs || []).some(l => /Refund debts disabled \(ENABLE_REFUND_DEBTS is exactly "false"\)/.test(l)), JSON.stringify(fiveOff.orderLogs));
    const schemaFalsey = loadServer(false, "false", "false", "false", "false", "False");
    check("ENABLE_SCHEMA_CHECK \"False\" (not exactly \"false\"): the schema check is still registered",
      schemaFalsey.listened === true && JSON.stringify(taskList(schemaFalsey)) === JSON.stringify([schemaDeclared]), JSON.stringify(schemaFalsey.tasks));
    const sweepFalsey = loadServer(false, "false", "false", "false", "False", "false");
    // NAMED (Nov 3 2026): BEFORE the schema check was not a variable here; AFTER it is set "false" so the sweep stands alone (sweep-False).
    check("ENABLE_GATE_DECISIONS_SWEEP \"False\" (not exactly \"false\"): the sweep is still registered",
      sweepFalsey.listened === true && JSON.stringify(taskList(sweepFalsey)) === JSON.stringify([sweepDeclared]), JSON.stringify(sweepFalsey.tasks));
    const filesFalsey = loadServer(false, "false", "false", "False");
    // NAMED BEFORE → AFTER: was the retry alone; it and the sweep; NAMED (Nov 3 2026): AFTER the schema check too (files-False).
    check("ENABLE_STORAGE_DELETION_RETRY \"False\" (not exactly \"false\"): the storage retry is still registered",
      filesFalsey.listened === true && JSON.stringify(taskList(filesFalsey)) === JSON.stringify([filesDeclared, sweepDeclared, schemaDeclared].sort()), JSON.stringify(filesFalsey.tasks));
    const opsFalsey = loadServer(false, "false", "False");
    // NAMED BEFORE → AFTER: was only the ops scan, then it and the storage retry; then those and the sweep;
    // NAMED (Nov 3 2026): AFTER the schema check too (ops-False).
    check("ENABLE_OPS_ALERTS \"False\" (not exactly \"false\"): the ops alert scan is still registered",
      opsFalsey.listened === true && JSON.stringify(taskList(opsFalsey)) === JSON.stringify([opsDeclared, filesDeclared, sweepDeclared, schemaDeclared].sort()), JSON.stringify(opsFalsey.tasks));
    const retentionFalsey = loadServer(false, "False");
    // NAMED BEFORE → AFTER: was 1 task, then 2, then 3, then 4; NAMED (Nov 3 2026): AFTER 5, the schema check too (retention-False).
    check("ENABLE_YOUTUBE_RETENTION \"False\" (not exactly \"false\"): the retention task is still registered, beside the ops scan, the storage retry, the sweep and the schema check",
      retentionFalsey.listened === true && JSON.stringify(taskList(retentionFalsey)) === JSON.stringify([retentionDeclared, opsDeclared, filesDeclared, sweepDeclared, schemaDeclared].sort()), JSON.stringify(retentionFalsey.tasks));
    // NAMED (Dec 13 2026, RVB): the plain load a check does, gates unset and set: no task at all, no reminder pass, and the one
    // "timed jobs not scheduled" line. BEFORE this assertion read `off` (then a load), with no task check.
    const asCheck = loadAsCheck(false), asCheckOn = loadAsCheck(true);
    check("loaded as a check (gates unset and set): no task at all, and it says the timed jobs are not scheduled",
      [asCheck, asCheckOn].every(r => r.listened === true && !r.crashed && Array.isArray(r.tasks) && r.tasks.length === 0 && (r.notScheduledLogs || []).length === 1),
      JSON.stringify([asCheck, asCheckOn].map(r => ({ tasks: r.tasks, notScheduled: r.notScheduledLogs, crashed: r.crashed, error: r.error }))));
    check("…and it runs no reminder pass (no calendar_events read, no pass logged; the guard says so)",
      asCheck.listened === true && !reminderRead(asCheck.attempts) && (asCheck.reminderLogs || []).length === 1 && /reminder scheduler not started/.test(asCheck.reminderLogs[0]),
      JSON.stringify({ attempts: asCheck.attempts, reminderLogs: asCheck.reminderLogs }));
    const on = loadServer(true);
    const asTask = c => (fieldsOf(c.expression.value) ? convertExpression(c.expression.value) : c.expression.value) + " @ " + c.timezone.value;
    const PROGRAM_ONLY = calls.filter(c => c.expression.value === "45 4 * * *" && c.timezone.value === "UTC").map(asTask);
    const declared = calls.map(asTask).filter(t => PROGRAM_ONLY.indexOf(t) === -1 && t !== STORY_TASK).sort();   // SNH 2026-12-25: the stories job aside. BEFORE: the purge alone
    const registered = taskList(on);   // NAMED (Dec 13 2026, RVB): the purge aside. BEFORE (on.tasks || []).map(t => t.pattern + " @ " + t.timezone).sort()
    // NAMED BEFORE → AFTER: was "exactly the five declared schedules", then six, seven, eight, nine, ten;
    // NAMED (Nov 3 2026): BEFORE ten; AFTER eleven, the schema check (gates-set).
    // NAMED (Nov 3 2026, store connections): BEFORE eleven; AFTER twelve, storeSyncTick at 05:00 UTC (gates-set).
    // NAMED (Nov 6 2026, card upgrades C2): BEFORE "the twelve declared schedules" were all of them; AFTER twelve of the thirteen,
    // the card leads purge (04:45 UTC, exactly one call) left out here because it registers only when server.js is the program;
    // the check below proves it is registered then.
    check("the card leads purge is exactly one call, at 04:45 UTC", PROGRAM_ONLY.length === 1, JSON.stringify(PROGRAM_ONLY));
    // NAMED (Nov 21 2026, P3-2): BEFORE twelve; AFTER thirteen, the Verified badge's reconcile (gates-set).
    // NAMED (Nov 29 2026, CB3): BEFORE thirteen; AFTER fifteen, the two order jobs (gates-set).
    // SA 2026-12-21: BEFORE fifteen; AFTER seventeen, MONEY NOW and the learning engine (gates-set).
    // SB 2026-12-21: BEFORE seventeen; AFTER nineteen, the health check and the council (gates-set).
    // CMD 2026-12-22: BEFORE nineteen; AFTER twenty, Termaximus's weekly orders (gates-set).
    // SC 2026-12-23: BEFORE twenty; AFTER twenty-one, the message batch poll (gates-set).
    // SD 2026-12-24: BEFORE twenty-one; AFTER twenty-four, the collective pass, buyers inside BizForce and the referral rewards (gates-set).
    // SL 2026-12-26: BEFORE twenty-four; AFTER twenty-five, Signal Lift (gates-set).
    check("gates set: exactly the twenty-five declared schedules other than the program-only purge are registered, with their expressions and timezones",
      on.listened === true && !on.crashed && registered.length === 25 && JSON.stringify(registered) === JSON.stringify(declared),
      JSON.stringify(on.crashed || on.error || registered.map(r => r.slice(0, 40))) + " vs " + JSON.stringify(declared.map(r => r.slice(0, 40))));
    // NAMED (Dec 13 2026, RVB): BEFORE "…none of them ran while server.js loaded, and still no reminder pass" on `on` (then a
    // load); AFTER the runs are the program, whose reminder pass starts, so the no-reminder half reads the load with gates set.
    check("…none of them ran in the 1.5 s the child lives, and the load with gates set runs no reminder pass",
      on.listened === true && on.runs === 0 && off.runs === 0 && !reminderRead(asCheckOn.attempts), JSON.stringify({ runs: on.runs, offRuns: off.runs, attempts: asCheckOn.attempts }));
    check("run as the program, gates set and unset: the 04:45 purge is registered once in each",
      [on, off].every(r => (r.tasks || []).filter(t => t.pattern + " @ " + t.timezone === PURGE_TASK).length === 1), JSON.stringify([on.tasks, off.tasks].map(ts => (ts || []).length)));
    // SNH 2026-12-25: BEFORE: no such job
    check("run as the program, gates set and unset: the expired-stories job is registered once in each, at :40 UTC, and is one call",
      calls.filter(c => asTask(c) === STORY_TASK).length === 1 && [on, off].every(r => (r.tasks || []).filter(t => t.pattern + " @ " + t.timezone === STORY_TASK).length === 1));
    check("loaded as a check: the expired-stories job is never registered", ![asCheck, asCheckOn].some(r => (r.tasks || []).some(t => t.pattern + " @ " + t.timezone === STORY_TASK)));
    const prog = runServerAsProgram();
    check("run as the program (node server.js, as production starts it): the reminder pass starts (it reads calendar_events, blocked here)",
      prog.listened === true && reminderRead(prog.attempts) && !(prog.reminderLogs || []).some(l => /not started/.test(l)),
      JSON.stringify(prog).slice(0, 400));
    const progTasks = (prog.tasks || []).map(t => t.pattern + " @ " + t.timezone);
    check("run as the program: the card leads purge is registered, once, at 04:45 UTC, with every gate unset",
      PROGRAM_ONLY.length === 1 && progTasks.filter(t => t === PROGRAM_ONLY[0]).length === 1, JSON.stringify(progTasks));
    // NAMED (Dec 13 2026, RVB): BEFORE this read `on` and `off` (then loads); AFTER the two plain loads.
    check("loaded as a check (gates set or unset): the card leads purge is never registered",
      PROGRAM_ONLY.length === 1 && ![asCheck, asCheckOn].some(r => (r.tasks || []).some(t => t.pattern + " @ " + t.timezone === PROGRAM_ONLY[0])));
    const net = [...new Set((asCheck.attempts || []).concat(asCheckOn.attempts || []))];   // NAMED (Dec 13 2026, RVB). BEFORE off and on
    console.log("    note  outbound attempts blocked while server.js loaded as a check: " + (net.join(", ") || "none"));
  } finally {
    TC.remove(TMP);   // NAMED (Dec 10 2026, BZC): with short retries. BEFORE fs.rmSync(TMP, { recursive: true, force: true }); (a held file threw)
  }

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures + " of " + (passes + failures)); process.exit(1); }
  console.log("ALL " + passes + " CHECKS PASSED");
  process.exit(0);
})().catch(e => { console.log("    FAIL  the check itself threw: " + (e && e.stack || e)); try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (x) {} process.exit(1); });
