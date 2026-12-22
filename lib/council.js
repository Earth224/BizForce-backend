/* lib/council.js - SB 2026-12-21: Activate BizForce, the morning brief and the council's alerts. BEFORE: no
   activation, no brief, no alerts; Termaximus only answered when asked.

   ACTIVATE never enables an agent: it only lets the member's ALREADY-enabled agents (agent_autonomy enabled = true, set
   by the member elsewhere) and the brief and alerts run. PAUSE (active false after being active) stops every proactive
   job for that member at once: isPaused() is asked by the scheduled agent runs, the executive cycles, the health check,
   the brief and the alerts. A member who never touched Activate keeps the schedules they already had.
   THE BRIEF: one per member per day, at the member's brief time in the member's zone, from MEASURED overnight events
   (the last 24 hours). Nothing happened -> one honest line, no model call. Otherwise one Haiku call that must answer
   strict JSON, up to 3 lines {text, level: ok|attention|problem}; a line with any number that is not in the inputs is
   dropped (and if every line is dropped the template lines are used). The call goes through the injected callModel,
   which passes the daily cap and writes the ledger.
   ALERTS: templates in Termaximus's voice, no model call, once per dedupe key, only for active members with alerts on:
   connection (from the health check), hot_lead (a Lead Radar lead scored 80 or more), goal_stalled (a goal BEHIND for 7
   days), proposal_waiting (an agent draft waiting over 48 hours).
   PUSH: through the injected sender (server.js's sendPushToUser over web-push and VAPID); marked pushed when sent.
   Injected helpers only: this file never requires server.js. */
"use strict";
var IANAZone = require("luxon").IANAZone;
var DateTime = require("luxon").DateTime;
var FREEDOM = require("./freedom");
var HEALTH = require("./connectionHealth");
var CORE = require("./termaximusCore");

var ACTIVATION_TABLE = "member_activation";
var BRIEFS_TABLE = "council_briefs";
var ALERTS_TABLE = "council_alerts";
var BRIEF_TIMES = ["06:00", "07:00", "08:00", "off"];
// SB 2026-12-21: the job_runs name prefixes, one per hour (HH UTC), declared the way the registry check reads them.
var COUNCIL_JOB_PREFIX = "council_brief_h";
var HEALTH_JOB_PREFIX = "hourly_health_h";
var LEVELS = ["ok", "attention", "problem"];
var ALERT_KINDS = ["connection", "hot_lead", "goal_stalled", "proposal_waiting"];
var BRIEF_MODEL = "claude-haiku-4-5-20251001";
var BRIEF_MAX_TOKENS = 600;
var BRIEF_MAX_PER_TICK_DEFAULT = 100;
var HEALTH_MAX_PER_TICK_DEFAULT = 50;
var HOT_LEAD_SCORE = 80;
var WAITING_MS = 48 * 3600000;
var STALLED_MS = 7 * 86400000;
var QUIET_LINE = "A quiet night. No new orders, leads, drafts or problems came in while you slept.";
var DEFAULTS = { active: false, activated_at: null, paused_at: null, brief_time: "07:00", timezone: "America/Los_Angeles", alerts: true, push: true };
var AGENT_NAMES = { seo: "SEO", rd: "R&D", vertical_marketing: "Vertical Marketing" };

function agentName(t) { return AGENT_NAMES[t] || String(t || "").charAt(0).toUpperCase() + String(t || "").slice(1); }
function validZone(tz) { return typeof tz === "string" && tz.length < 64 && IANAZone.isValidZone(tz); }
function localDate(now, tz) { return DateTime.fromMillis(now, { zone: validZone(tz) ? tz : DEFAULTS.timezone }).toISODate(); }
function localHour(now, tz) { return DateTime.fromMillis(now, { zone: validZone(tz) ? tz : DEFAULTS.timezone }).toFormat("HH") + ":00"; }
function maxPerTick(raw, dflt) { var n = Number(raw); return Number.isInteger(n) && n > 0 ? n : dflt; }

/* ── activation ─────────────────────────────────────────────────────────── */
async function readActivation(supabase, userId) {
  var r = await supabase.from(ACTIVATION_TABLE).select("active, activated_at, paused_at, brief_time, timezone, alerts, push, updated_at").eq("user_id", userId).maybeSingle();
  if (r.error) throw r.error;
  return r.data ? Object.assign({}, DEFAULTS, r.data) : Object.assign({}, DEFAULTS);
}
/* A member is paused when they switched Activate off after it had been on. Fails open for the old schedules (a failed
   read is not a pause), and the SB jobs read the row themselves. */
async function isPaused(supabase, userId) {
  try {
    var r = await supabase.from(ACTIVATION_TABLE).select("active, paused_at").eq("user_id", userId).maybeSingle();
    if (r.error || !r.data) return false;
    return r.data.active === false && !!r.data.paused_at;
  } catch (err) { return false; }
}
async function readiness(o) {
  var out = { freedom_set: null, freedom_cents: null, council: null, connections: null, approvals: true };
  try { var f = await FREEDOM.readFreedomCents(o.supabase, o.userId); out.freedom_set = f !== null; out.freedom_cents = f; } catch (e) { /* null: unknown */ }
  var a = await o.supabase.from("agent_autonomy").select("agent_type").eq("user_id", o.userId).eq("enabled", true).limit(50);
  if (!a.error) out.council = { enabled: (a.data || []).length, agents: (a.data || []).map(function (x) { return x.agent_type; }) };
  var h = await o.supabase.from(HEALTH.TABLE).select("status").eq("user_id", o.userId).limit(100);
  if (!h.error) out.connections = { healthy: (h.data || []).filter(function (x) { return x.status === "healthy"; }).length, total: (h.data || []).length };
  return out;
}
/* Strict: only these keys, booleans real booleans, brief_time one of the four, timezone a valid IANA name. */
function validateActivation(body) {
  var b = body && typeof body === "object" && !Array.isArray(body) ? body : null;
  if (!b) return { ok: false, error: "Send the settings as an object." };
  var allowed = ["active", "brief_time", "alerts", "push", "timezone"], row = {};
  var keys = Object.keys(b);
  for (var i = 0; i < keys.length; i++) if (allowed.indexOf(keys[i]) === -1) return { ok: false, error: "Unknown setting: " + keys[i] + "." };
  if (!keys.length) return { ok: false, error: "Nothing to change." };
  if (b.active !== undefined) { if (typeof b.active !== "boolean") return { ok: false, error: "active must be true or false." }; row.active = b.active; }
  if (b.alerts !== undefined) { if (typeof b.alerts !== "boolean") return { ok: false, error: "alerts must be true or false." }; row.alerts = b.alerts; }
  if (b.push !== undefined) { if (typeof b.push !== "boolean") return { ok: false, error: "push must be true or false." }; row.push = b.push; }
  if (b.brief_time !== undefined) { if (BRIEF_TIMES.indexOf(b.brief_time) === -1) return { ok: false, error: "brief_time must be 06:00, 07:00, 08:00 or off." }; row.brief_time = b.brief_time; }
  if (b.timezone !== undefined) { if (!validZone(b.timezone)) return { ok: false, error: "timezone must be a time zone name like America/Los_Angeles." }; row.timezone = b.timezone; }
  return { ok: true, row: row };
}
/* Writes ONLY member_activation. Never agent_autonomy. */
async function saveActivation(o) {
  var v = validateActivation(o.body);
  if (!v.ok) return { status: 400, body: { error: v.error } };
  var current = await readActivation(o.supabase, o.userId);
  var stamp = new Date(o.now).toISOString();
  var row = Object.assign({ user_id: o.userId, updated_at: stamp }, v.row);
  if (v.row.active === true && current.active !== true) { row.activated_at = stamp; row.paused_at = null; }
  if (v.row.active === false && current.active === true) row.paused_at = stamp;
  var up = await o.supabase.from(ACTIVATION_TABLE).upsert(row, { onConflict: "user_id" }).select("active, activated_at, paused_at, brief_time, timezone, alerts, push, updated_at").single();
  if (up.error) throw up.error;
  return { status: 200, body: { activation: Object.assign({}, DEFAULTS, up.data) } };
}
async function activeMembers(supabase, limit) {
  var r = await supabase.from(ACTIVATION_TABLE).select("user_id, brief_time, timezone, alerts, push").eq("active", true).limit(limit);
  if (r.error) throw r.error;
  return r.data || [];
}

/* ── the overnight events (measured) ────────────────────────────────────── */
async function overnight(o) {
  var since = new Date(o.now - 86400000).toISOString();
  var ev = { store_orders: null, store_cents: null, market_sales: null, market_bfc: null, hot_leads: null, waiting: null, problems: null, problem_names: [], behind: null, behind_titles: [] };
  try {
    var s = await FREEDOM.readStoreOrders(o.supabase, o.userId, since);
    if (s.measured) { ev.store_orders = s.orders.length + s.unpriced; ev.store_cents = s.unpriced ? null : s.orders.reduce(function (n, x) { return n + x.cents; }, 0); }
  } catch (e) { /* unknown */ }
  try { var m = await FREEDOM.readMarketSales(o.supabase, o.userId, since); ev.market_sales = m.length; ev.market_bfc = m.reduce(function (n, x) { return n + (Number(x.amount_bfc) || 0); }, 0); } catch (e) { /* unknown */ }
  var l = await o.supabase.from("member_leads").select("id").eq("user_id", o.userId).gte("created_at", since).gte("score", HOT_LEAD_SCORE).limit(100);
  if (!l.error) ev.hot_leads = (l.data || []).length;
  var p = await o.supabase.from("agent_proposals").select("id").eq("user_id", o.userId).eq("status", "pending").limit(100);
  if (!p.error) ev.waiting = (p.data || []).length;
  var h = await o.supabase.from(HEALTH.TABLE).select("service, status").eq("user_id", o.userId).in("status", ["needs", "off"]).limit(50);
  if (!h.error) { ev.problems = (h.data || []).length; ev.problem_names = (h.data || []).map(function (x) { return HEALTH.labelOf(x.service); }); }
  try {
    var goals = await FREEDOM.goalsWithProgress({ supabase: o.supabase, userId: o.userId, now: o.now, tz: o.tz, statuses: ["active"] });
    var behind = goals.filter(function (g) { return g.pace === "behind"; });
    ev.behind = behind.length; ev.behind_titles = behind.map(function (g) { return g.title; }).slice(0, 3);
  } catch (e) { /* unknown */ }
  return ev;
}
function nothingHappened(ev) {
  return !(ev.store_orders > 0) && !(ev.market_sales > 0) && !(ev.hot_leads > 0) && !(ev.waiting > 0) && !(ev.problems > 0) && !(ev.behind > 0);
}
function dollars(cents) { return "$" + (cents / 100).toFixed(2).replace(/\.00$/, "").replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
/* The template lines (used when the model is not needed, or every model line was dropped). */
function templateLines(ev) {
  var lines = [];
  var orders = (ev.store_orders || 0) + (ev.market_sales || 0);
  if (orders > 0) {
    var parts = [];
    if (ev.store_orders > 0) parts.push(ev.store_orders + " store order" + (ev.store_orders === 1 ? "" : "s") + (ev.store_cents !== null ? ", " + dollars(ev.store_cents) : ""));
    if (ev.market_sales > 0) parts.push(ev.market_sales + " Market sale" + (ev.market_sales === 1 ? "" : "s") + ", " + ev.market_bfc + " BFC");
    lines.push({ text: "Overnight: " + parts.join(" and ") + ".", level: "ok" });
  }
  if (ev.hot_leads > 0 || ev.waiting > 0) {
    var bits = [];
    if (ev.hot_leads > 0) bits.push(ev.hot_leads + " hot lead" + (ev.hot_leads === 1 ? "" : "s") + " came in");
    if (ev.waiting > 0) bits.push(ev.waiting + " draft" + (ev.waiting === 1 ? " is" : "s are") + " waiting for you");
    lines.push({ text: bits.join(", and ") + ".", level: "attention" });
  }
  if (ev.problems > 0) lines.push({ text: ev.problem_names.join(" and ") + " need" + (ev.problems === 1 ? "s" : "") + " a fix.", level: "problem" });
  else if (ev.behind > 0) lines.push({ text: ev.behind + " goal" + (ev.behind === 1 ? " is" : "s are") + " behind pace.", level: "attention" });
  return lines.slice(0, 3);
}
function eventsText(ev) {
  return [
    "store orders in the last 24 hours: " + (ev.store_orders === null ? "unknown" : ev.store_orders),
    "store order dollars: " + (ev.store_cents === null ? "unknown" : dollars(ev.store_cents)),
    "BizForce Market sales: " + (ev.market_sales === null ? "unknown" : ev.market_sales) + (ev.market_bfc ? " (" + ev.market_bfc + " BFC)" : ""),
    "hot leads (scored " + HOT_LEAD_SCORE + " or more): " + (ev.hot_leads === null ? "unknown" : ev.hot_leads),
    "agent drafts waiting for approval: " + (ev.waiting === null ? "unknown" : ev.waiting),
    "connections that need a fix: " + (ev.problems === null ? "unknown" : ev.problems) + (ev.problem_names.length ? " (" + ev.problem_names.join(", ") + ")" : ""),
    "goals behind pace: " + (ev.behind === null ? "unknown" : ev.behind) + (ev.behind_titles.length ? " (" + ev.behind_titles.join("; ") + ")" : "")
  ].join("\n");
}
var BRIEF_RULES = "Write this member's MORNING BRIEF from the overnight figures below, in your own voice, plainly. Answer with ONLY a JSON object: " +
  "{\"lines\": [{\"text\": <one sentence of at most 160 characters>, \"level\": \"ok\" or \"attention\" or \"problem\"}]}, at most 3 lines, the most important first. " +
  "Use only the figures given; never add a number that is not in them. No markdown, no emoji.";
function briefPrompt(ev) {
  return [
    { type: "text", text: CORE.TERMAXIMUS_CONSTITUTION + "\n\n" + CORE.TERMAXIMUS_CONFIDENTIALITY + "\n\n" + BRIEF_RULES, cache_control: { type: "ephemeral" } },
    { type: "text", text: CORE.markData("this member's overnight figures", eventsText(ev)) + "\n\n" + CORE.TRAILING_SEAL }
  ];
}
function numbersOf(text) {
  return (String(text).match(/\d[\d,]*(?:\.\d+)?/g) || []).map(function (n) { return Number(n.replace(/,/g, "")); });
}
/* Strict JSON, up to 3 lines, each number present in the inputs. */
function parseBrief(raw, ev) {
  var allowed = numbersOf(eventsText(ev));
  var m = /\{[\s\S]*\}/.exec(String(raw || ""));
  if (!m) return [];
  var parsed;
  try { parsed = JSON.parse(m[0]); } catch (e) { return []; }
  if (!parsed || !Array.isArray(parsed.lines)) return [];
  return parsed.lines.slice(0, 3).filter(function (l) {
    if (!l || typeof l.text !== "string" || LEVELS.indexOf(l.level) === -1) return false;
    var t = l.text.replace(/\s+/g, " ").trim();
    if (!t || t.length > 200) return false;
    return numbersOf(t).every(function (n) { return allowed.indexOf(n) !== -1; });
  }).map(function (l) { return { text: l.text.replace(/\s+/g, " ").trim(), level: l.level }; });
}
/* One member's brief for today, or null when one exists. callModel(prompt, maxTokens, model, userId, route) -> text. */
async function writeBrief(o) {
  var date = localDate(o.now, o.tz);
  var have = await o.supabase.from(BRIEFS_TABLE).select("id").eq("user_id", o.userId).eq("brief_date", date).limit(1);
  if (have.error) throw have.error;
  if ((have.data || []).length) return null;
  var ev = await overnight(o);
  var lines, model = null;
  if (nothingHappened(ev)) {
    lines = [{ text: QUIET_LINE, level: "ok" }];
  } else {
    var result = await o.callModel(briefPrompt(ev), BRIEF_MAX_TOKENS, BRIEF_MODEL, o.userId, "council morning brief");
    lines = parseBrief(result && typeof result.text === "string" ? result.text : "", ev);
    model = (result && result.model) || BRIEF_MODEL;
    if (!lines.length) lines = templateLines(ev);
  }
  var ins = await o.supabase.from(BRIEFS_TABLE).insert({ user_id: o.userId, brief_date: date, lines: lines, model: model }).select("id, brief_date, lines, created_at").single();
  if (ins.error) {
    if (ins.error.code === "23505") return null;   // another server wrote it first
    throw ins.error;
  }
  return ins.data;
}

/* ── alerts ─────────────────────────────────────────────────────────────── */
async function writeAlert(supabase, userId, a) {
  if (ALERT_KINDS.indexOf(a.kind) === -1) throw new Error("unknown alert kind " + a.kind);
  var ins = await supabase.from(ALERTS_TABLE).insert({ user_id: userId, kind: a.kind, body: a.body, link: a.link || null, dedupe_key: a.dedupe_key })
    .select("id, kind, body, link, dedupe_key, created_at").single();
  if (ins.error) {
    if (ins.error.code === "23505") return null;   // already written: deduped
    throw ins.error;
  }
  return ins.data;
}
function weekKey(now) { var d = new Date(now); var back = (d.getUTCDay() + 6) % 7; return new Date(now - back * 86400000).toISOString().slice(0, 10); }
/* The alert candidates from measured rows (templates only). */
async function alertCandidates(o) {
  var out = [];
  var since = new Date(o.now - 86400000).toISOString();
  var l = await o.supabase.from("member_leads").select("id, source, score").eq("user_id", o.userId).gte("created_at", since).gte("score", HOT_LEAD_SCORE).limit(20);
  if (!l.error) (l.data || []).forEach(function (lead) {
    out.push({ kind: "hot_lead", body: "A hot lead just came in on " + agentName(lead.source) + ", scored " + lead.score + ". Answer it while it is fresh.",
      link: "/agents/lead-radar.html", dedupe_key: "hot_lead:" + lead.id });
  });
  var p = await o.supabase.from("agent_proposals").select("id, agent_type, title, created_at").eq("user_id", o.userId).eq("status", "pending")
    .lt("created_at", new Date(o.now - WAITING_MS).toISOString()).limit(20);
  if (!p.error) (p.data || []).forEach(function (pr) {
    out.push({ kind: "proposal_waiting", body: "A draft from your " + agentName(pr.agent_type) + " agent has waited over 48 hours for you. Approve it, change it or let it go.",
      link: "/proposals.html", dedupe_key: "proposal_waiting:" + pr.id });
  });
  try {
    var goals = await FREEDOM.goalsWithProgress({ supabase: o.supabase, userId: o.userId, now: o.now, tz: o.tz, statuses: ["active"] });
    goals.forEach(function (g) {
      if (g.pace !== "behind" || !(o.now - Date.parse(g.created_at) > STALLED_MS)) return;
      // Behind a week ago even with today's progress: progress only grows, so it has been behind all week.
      if (FREEDOM.goalPace({ deadline: g.deadline, target_value: g.target_value, created_at: g.created_at }, g.progress, o.now - STALLED_MS) !== "behind") return;
      out.push({ kind: "goal_stalled", body: "Your goal \"" + g.title + "\" has been behind pace for 7 days. Open Freedom and we will close the gap together.",
        link: "/lessons.html?view=freedom", dedupe_key: "goal_stalled:" + g.id + ":" + weekKey(o.now) });
    });
  } catch (e) { /* no goal alert this hour */ }
  return out;
}
/* Push one item when the member has push on; returns true when sent. */
async function pushOne(o, payload) {
  if (!o.member.push || typeof o.sendPush !== "function") return false;
  try { var sent = await o.sendPush(o.member.user_id, payload); return !!(sent && (sent.sent > 0 || sent === true)); } catch (e) { return false; }
}

/* ── the hourly council tick: alerts for active members with alerts on, the brief at each member's hour ──── */
async function councilTick(o) {
  var env = o.env || {};
  if (env.ENABLE_COUNCIL_BRIEF !== "true") return { skipped: "off" };
  var now = typeof o.now === "number" ? o.now : Date.now();
  var hourName = COUNCIL_JOB_PREFIX + new Date(now).toISOString().slice(11, 13);
  var day = new Date(now).toISOString().slice(0, 10);
  if (!(await o.claim(hourName, day))) return { skipped: "claimed" };
  var stats = { briefs: 0, alerts: 0, pushed: 0, errors: 0, notEntitled: 0 }, errorMessage = null;
  try {
    var members = await activeMembers(o.supabase, maxPerTick(env.COUNCIL_BRIEF_MAX_PER_TICK, BRIEF_MAX_PER_TICK_DEFAULT));
    for (var i = 0; i < members.length; i++) {
      var mem = members[i];
      try {
        // SB 2026-12-21: only a member whose plan is active (o.planLookup throws on a failed read: that member is skipped).
        var plan = await o.planLookup(mem.user_id);
        if (!plan || plan.active !== true) { stats.notEntitled++; continue; }
        if (mem.alerts) {
          var cands = await alertCandidates({ supabase: o.supabase, userId: mem.user_id, now: now, tz: mem.timezone });
          for (var j = 0; j < cands.length; j++) {
            var a = await writeAlert(o.supabase, mem.user_id, cands[j]);
            if (!a) continue;
            stats.alerts++;
            if (await pushOne({ member: mem, sendPush: o.sendPush }, { title: "Termaximus", body: a.body, url: a.link || "/oracle.html" })) {
              stats.pushed++;
              await o.supabase.from(ALERTS_TABLE).update({ pushed: true }).eq("id", a.id).eq("user_id", mem.user_id);
            }
          }
        }
        if (mem.brief_time !== "off" && localHour(now, mem.timezone) === mem.brief_time) {
          var b = await writeBrief({ supabase: o.supabase, userId: mem.user_id, now: now, tz: mem.timezone, callModel: o.callModel });
          if (b) {
            stats.briefs++;
            if (await pushOne({ member: mem, sendPush: o.sendPush }, { title: "Morning brief", body: (b.lines[0] || {}).text || QUIET_LINE, url: "/oracle.html" })) stats.pushed++;
          }
        }
      } catch (err) {
        stats.errors++;
        (o.log || console).error("[council] member " + mem.user_id + " skipped: " + String((err && err.message) || err));
      }
    }
  } catch (err) {
    errorMessage = String((err && err.message) || err);
    (o.log || console).error("[council] tick failed: " + errorMessage);
  } finally {
    if (o.finish) await o.finish(hourName, errorMessage);
  }
  return stats;
}

/* ── the hourly health tick ─────────────────────────────────────────────── */
async function healthTick(o) {
  var env = o.env || {};
  if (env.ENABLE_HEALTH_CHECK !== "true") return { skipped: "off" };
  var now = typeof o.now === "number" ? o.now : Date.now();
  var hourName = HEALTH_JOB_PREFIX + new Date(now).toISOString().slice(11, 13);
  if (!(await o.claim(hourName, new Date(now).toISOString().slice(0, 10)))) return { skipped: "claimed" };
  var stats = { members: 0, alerts: 0, errors: 0, notEntitled: 0 }, errorMessage = null;
  try {
    var members = await activeMembers(o.supabase, maxPerTick(env.HEALTH_MAX_PER_TICK, HEALTH_MAX_PER_TICK_DEFAULT));
    for (var i = 0; i < members.length; i++) {
      var mem = members[i];
      try {
        // SB 2026-12-21: the same plan gate as the council tick.
        var plan = await o.planLookup(mem.user_id);
        if (!plan || plan.active !== true) { stats.notEntitled++; continue; }
        var run = await HEALTH.runCheck({ supabase: o.supabase, userId: mem.user_id, now: now, checkers: o.checkers });
        stats.members++;
        stats.alerts += await connectionAlerts({ supabase: o.supabase, member: mem, broke: run.broke, now: now, sendPush: o.sendPush });
      } catch (err) {
        stats.errors++;
        (o.log || console).error("[health] member " + mem.user_id + " skipped: " + String((err && err.message) || err));
      }
    }
  } catch (err) {
    errorMessage = String((err && err.message) || err);
  } finally {
    if (o.finish) await o.finish(hourName, errorMessage);
  }
  return stats;
}
/* The connection alerts for what broke (healthy -> needs/off), only with alerts on. */
async function connectionAlerts(o) {
  if (!o.member || !o.member.alerts || o.member.active === false) return 0;
  var n = 0;
  for (var i = 0; i < (o.broke || []).length; i++) {
    var a = await writeAlert(o.supabase, o.member.user_id, HEALTH.alertFor(o.broke[i], o.now));
    if (!a) continue;
    n++;
    if (await pushOne({ member: o.member, sendPush: o.sendPush }, { title: "Termaximus", body: a.body, url: a.link })) {
      await o.supabase.from(ALERTS_TABLE).update({ pushed: true }).eq("id", a.id).eq("user_id", o.member.user_id);
    }
  }
  return n;
}

/* ── the member's routes ────────────────────────────────────────────────── */
async function today(o) {
  var act = await readActivation(o.supabase, o.userId);
  var date = localDate(o.now, act.timezone);
  var b = await o.supabase.from(BRIEFS_TABLE).select("id, brief_date, lines, created_at").eq("user_id", o.userId).eq("brief_date", date).maybeSingle();
  if (b.error) throw b.error;
  var a = await o.supabase.from(ALERTS_TABLE).select("id, kind, body, link, created_at").eq("user_id", o.userId).eq("seen", false).order("created_at", { ascending: false }).limit(10);
  if (a.error) throw a.error;
  return { brief: b.data || null, alerts: a.data || [] };
}
async function markSeen(o) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(o.id || ""))) return { status: 404, body: { error: "Alert not found." } };
  var r = await o.supabase.from(ALERTS_TABLE).update({ seen: true }).eq("id", o.id).eq("user_id", o.userId).select("id").maybeSingle();
  if (r.error) throw r.error;
  if (!r.data) return { status: 404, body: { error: "Alert not found." } };
  return { status: 200, body: { seen: true } };
}

module.exports = {
  ACTIVATION_TABLE: ACTIVATION_TABLE, BRIEFS_TABLE: BRIEFS_TABLE, ALERTS_TABLE: ALERTS_TABLE, BRIEF_TIMES: BRIEF_TIMES, LEVELS: LEVELS,
  ALERT_KINDS: ALERT_KINDS, BRIEF_MODEL: BRIEF_MODEL, QUIET_LINE: QUIET_LINE, DEFAULTS: DEFAULTS, HOT_LEAD_SCORE: HOT_LEAD_SCORE,
  BRIEF_MAX_PER_TICK_DEFAULT: BRIEF_MAX_PER_TICK_DEFAULT, HEALTH_MAX_PER_TICK_DEFAULT: HEALTH_MAX_PER_TICK_DEFAULT, BRIEF_RULES: BRIEF_RULES,
  validZone: validZone, localDate: localDate, localHour: localHour, readActivation: readActivation, isPaused: isPaused,
  readiness: readiness, validateActivation: validateActivation, saveActivation: saveActivation, activeMembers: activeMembers,
  overnight: overnight, nothingHappened: nothingHappened, templateLines: templateLines, eventsText: eventsText, briefPrompt: briefPrompt,
  parseBrief: parseBrief, writeBrief: writeBrief, writeAlert: writeAlert, alertCandidates: alertCandidates, councilTick: councilTick,
  healthTick: healthTick, connectionAlerts: connectionAlerts, today: today, markSeen: markSeen
};
