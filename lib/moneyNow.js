"use strict";

/* ══ lib/moneyNow.js — MONEY NOW ═════════════════════════════════════════════
   SA 2026-12-21: the weekly platform brief (how money is being made now) and
   each subscribed member's three moves for the week. BEFORE: none; Termaximus
   had no current reading of the market and no weekly list of moves.

   - The platform brief: one Sonnet call a week for the whole platform, written
     to money_now_briefs. Skipped when this week's row exists.
   - Each member with an active (or trialing) subscription: one Haiku call a
     week, up to 3 moves as strict JSON, written to money_now_member. A move
     whose agent_type is not one of the 18 agents is dropped. An estimate is
     kept only when the number it is built on is one of the member's own
     figures in the inputs; otherwise it is null and labelled "slow build" or
     "estimate not available". The label of a kept estimate is written here,
     from the number, never by the model.
   - The freedom gap is computed here, never by a model: the member's stated
     monthly goal (business_profiles.revenue_goal, read only when it plainly
     says a monthly or yearly amount) minus the revenue recorded on BizForce in
     the last 30 days. NULL unless both are known.
   - moneyNowTick: off unless ENABLE_MONEY_NOW is exactly "true"; claims the
     day in job_runs as "weekly_money_now" the way selfReviewTick claims its
     day; at most MONEY_NOW_MAX_PER_TICK members (default 50); one member's
     failure never stops the others.

   Nothing here requires server.js. The model call is handed in (callModel),
   and server.js passes callAnthropicText with the member's id as the third
   argument (whose key pays, as the self-reviews do) and the ledger attribution
   as the fifth, so the daily cap and the model_calls ledger apply to every
   call. Every model call carries the constitution and CONFIDENTIALITY first. */

const CORE = require("./termaximusCore");
const { gatherReviewMetrics, gatherAgentBreakdown } = require("./selfReview");
const { isTestAccount } = require("./testAccounts");

const BRIEFS_TABLE = "money_now_briefs";
const MEMBER_TABLE = "money_now_member";
const JOB_NAME = "weekly_money_now";
const TIMEZONE = "America/Los_Angeles";
const DEFAULT_MAX_PER_TICK = 50;
const BRIEF_MODEL = "claude-sonnet-5";
const MOVES_MODEL = "claude-haiku-4-5-20251001";
const BRIEF_MAX_TOKENS = 1200;
const MOVES_MAX_TOKENS = 900;
const MAX_MOVES = 3;
const WINDOW_DAYS = 30;
const LABEL_SLOW = "slow build";
const LABEL_NONE = "estimate not available";
const ESTIMATE_CAP_CENTS = 1000000000;   // $10,000,000 a month: anything above is not an estimate
const TITLE_MAX = 120;
const WHY_MAX = 400;

/* ── dates ─────────────────────────────────────────────────────────────── */
function zonedParts(now, tz) {
  var d = now instanceof Date ? now : new Date(now == null ? Date.now() : now);
  var parts = new Intl.DateTimeFormat("en-US", { timeZone: tz || TIMEZONE, year: "numeric", month: "2-digit", day: "2-digit", weekday: "short" }).formatToParts(d);
  var get = function (t) { var p = parts.find(function (x) { return x.type === t; }); return p ? p.value : ""; };
  return { y: Number(get("year")), m: Number(get("month")), d: Number(get("day")), wd: get("weekday") };
}
function isoDate(y, m, d) {
  return String(y).padStart(4, "0") + "-" + String(m).padStart(2, "0") + "-" + String(d).padStart(2, "0");
}
/* The day it is in Los Angeles, "yyyy-MM-dd": the job_runs claim day. */
function dayIn(now, tz) {
  var p = zonedParts(now, tz);
  return isoDate(p.y, p.m, p.d);
}
/* The Monday that starts this week in Los Angeles, "yyyy-MM-dd". */
function weekStartOf(now, tz) {
  var p = zonedParts(now, tz);
  var back = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].indexOf(p.wd);
  if (back < 0) back = 0;
  var t = new Date(Date.UTC(p.y, p.m - 1, p.d) - back * 86400000);
  return isoDate(t.getUTCFullYear(), t.getUTCMonth() + 1, t.getUTCDate());
}

/* ── the job_runs claim, as selfReviewTick's claimSelfReviewDay does it ──── */
async function claimJobDay({ supabase, jobName, day, nowIso, log }) {
  var stamp = (nowIso || function () { return new Date().toISOString(); });
  var say = log || console;
  var insertResult = await supabase
    .from("job_runs")
    .insert({
      job_name:    jobName,
      last_run_on: day,
      started_at:  stamp(),
      finished_at: null,
      last_error:  null
    })
    .select("job_name");

  if (!insertResult.error) {
    return true;
  }

  // 23505 = unique_violation: the row exists. Anything else is a real failure,
  // and a failure to read the claim is never treated as holding it.
  if (insertResult.error.code !== "23505") {
    say.error("[" + jobName + "] Claim insert failed:", insertResult.error.message);
    return false;
  }

  var updateResult = await supabase
    .from("job_runs")
    .update({
      last_run_on: day,
      started_at:  stamp(),
      finished_at: null,
      last_error:  null
    })
    .eq("job_name", jobName)
    // "is distinct from today": a null last_run_on has never claimed and must win.
    .or("last_run_on.is.null,last_run_on.neq." + day)
    .select("job_name");

  if (updateResult.error) {
    say.error("[" + jobName + "] Claim update failed:", updateResult.error.message);
    return false;
  }

  return (updateResult.data || []).length > 0;
}

/* Closes the claimed row on success and on failure, as finishSelfReviewRun does. */
async function finishJobRun({ supabase, jobName, errorMessage, nowIso, log }) {
  var patch = { finished_at: (nowIso || function () { return new Date().toISOString(); })() };
  if (errorMessage) patch.last_error = String(errorMessage).slice(0, 2000);
  var result = await supabase.from("job_runs").update(patch).eq("job_name", jobName);
  if (result.error) (log || console).error("[" + jobName + "] Failed to record run completion:", result.error.message);
}

/* A per-tick ceiling read defensively: missing, blank, non-numeric, zero and
   negative all mean the default (as selfReviewMaxPerTick reads its own). */
function maxPerTick(raw, fallback) {
  var parsed = Number(raw);
  if (raw != null && String(raw).trim() !== "" && Number.isFinite(parsed) && parsed > 0) return Math.floor(parsed);
  return fallback;
}

/* ── the freedom gap ───────────────────────────────────────────────────── */
/* Cents a month from a goal the member wrote, or null. Only a text with exactly
   one amount and a plain period (a month, or a year divided by 12) is read;
   "5k to 10k", "$10,000" with no period, or anything else is null. */
function parseMonthlyGoalCents(text) {
  if (typeof text !== "string" || !text.trim()) return null;
  var s = text.toLowerCase().replace(/(\d),(?=\d{3}\b)/g, "$1");
  var amounts = s.match(/\d+(?:\.\d+)?\s*(?:k\b|thousand\b|m\b|million\b)?/g) || [];
  if (amounts.length !== 1) return null;
  var m = /(\d+(?:\.\d+)?)\s*(k\b|thousand\b|m\b|million\b)?/.exec(amounts[0]);
  var value = Number(m[1]);
  if (!Number.isFinite(value) || value <= 0) return null;
  if (m[2] === "k" || m[2] === "thousand") value *= 1000;
  if (m[2] === "m" || m[2] === "million") value *= 1000000;
  var monthly = /(per|a|an|each|\/)\s*(month|mo)\b|\bmonthly\b|\bmrr\b|\/\s*mo\b/.test(s);
  var yearly = /(per|a|an|each|\/)\s*(year|yr)\b|\byearly\b|\bannual(ly)?\b|\barr\b|\/\s*yr\b/.test(s);
  if (monthly === yearly) return null;
  var cents = Math.round((yearly ? value / 12 : value) * 100);
  return cents > 0 && cents <= ESTIMATE_CAP_CENTS ? cents : null;
}

/* SB 2026-12-21: the member's freedom number in cents, or null (none set, or the read failed). BEFORE: not read. */
async function memberFreedomCents(supabase, userId) {
  try {
    var r = await supabase.from("member_freedom").select("freedom_cents").eq("user_id", userId).maybeSingle();
    if (r.error || !r.data) return null;
    var c = Number(r.data.freedom_cents);
    return Number.isFinite(c) && c > 0 ? Math.round(c) : null;
  } catch (err) { return null; }
}

/* goal minus measured monthly revenue, in cents, never below 0; null unless both are known. */
function computeGapCents(goalCents, revenueDollars) {
  if (goalCents == null || !Number.isFinite(goalCents)) return null;
  if (revenueDollars == null || !Number.isFinite(Number(revenueDollars))) return null;
  return Math.max(0, Math.round(goalCents - Number(revenueDollars) * 100));
}

/* ── the moves ─────────────────────────────────────────────────────────── */
/* Every number written in the member's inputs, as numbers. */
function numbersIn(text) {
  var out = [];
  String(text || "").replace(/(\d),(?=\d{3}\b)/g, "$1").replace(/-?\d+(?:\.\d+)?/g, function (n) {
    var v = Number(n);
    if (Number.isFinite(v) && out.indexOf(v) === -1) out.push(v);
    return n;
  });
  return out;
}

function estimateLabel(cents) {
  var dollars = Math.round(cents / 100);
  return "about $" + dollars.toLocaleString("en-US") + "/mo";
}

/* The model's text to at most 3 checked moves, ordered by value (moves with a
   kept estimate first, largest first; then the rest in the model's order).
   Throws when the text is not a JSON list. */
function validateMoves(text, { agentTypes, inputNumbers }) {
  var raw = String(text || "").trim();
  var parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    var a = raw.indexOf("["), b = raw.lastIndexOf("]");
    if (a === -1 || b <= a) throw new Error("the moves were not a JSON list");
    parsed = JSON.parse(raw.slice(a, b + 1));
  }
  if (!Array.isArray(parsed)) throw new Error("the moves were not a JSON list");
  var types = agentTypes || [];
  var numbers = inputNumbers || [];
  var moves = [];
  parsed.forEach(function (m, index) {
    if (!m || typeof m !== "object") return;
    if (typeof m.agent_type !== "string" || types.indexOf(m.agent_type) === -1) return;   // unknown agent: dropped
    if (typeof m.title !== "string" || !m.title.trim() || typeof m.why !== "string" || !m.why.trim()) return;
    var cents = null, label;
    var basis = m.estimate_basis == null ? null : Number(m.estimate_basis);
    var wanted = m.estimate_cents == null ? null : Number(m.estimate_cents);
    if (wanted != null && Number.isInteger(wanted) && wanted > 0 && wanted <= ESTIMATE_CAP_CENTS &&
        basis != null && Number.isFinite(basis) && numbers.indexOf(basis) !== -1) {
      cents = wanted;
      label = estimateLabel(cents);
    } else {
      label = /slow/i.test(String(m.estimate_label || "")) ? LABEL_SLOW : LABEL_NONE;
    }
    moves.push({
      title: m.title.trim().slice(0, TITLE_MAX),
      agent_type: m.agent_type,
      why: m.why.trim().slice(0, WHY_MAX),
      estimate_cents: cents,
      estimate_label: label,
      _order: index
    });
  });
  moves.sort(function (x, y) {
    if (x.estimate_cents != null && y.estimate_cents != null) return y.estimate_cents - x.estimate_cents || x._order - y._order;
    if (x.estimate_cents != null) return -1;
    if (y.estimate_cents != null) return 1;
    return x._order - y._order;
  });
  return moves.slice(0, MAX_MOVES).map(function (m) { delete m._order; return m; });
}

/* ── prompts ───────────────────────────────────────────────────────────── */
const BRIEF_RULES =
  "MONEY NOW: THE WEEKLY BRIEF. Write this week's reading of how money is being made now, for every BizForce member at once. " +
  "Plain prose, no markdown, no headings, no lists, at most 350 words. Cover what is working now across the engines you know " +
  "(AI agents and automation, digital products, marketplaces and print on demand, faceless content, newsletters and search, " +
  "affiliate and membership income, live gifting and tipping, small software, royalties) and what is fading. Mark every claim " +
  "by its standing, in brackets after it: (proven), (emerging) or (speculative). Never invent a figure, a statistic, a date, a " +
  "person, a company's result, a quote or a source: when a claim would need a number you do not have, make it without the number. " +
  "Name scams and hype for what they are. No get-rich-quick, no guaranteed income. Write only the brief itself.";

const MOVES_RULES =
  "MONEY NOW: THIS MEMBER'S MOVES. From the brief and this member's own figures below, choose at most 3 moves for this week, " +
  "ordered by value, most valuable first. Each move is one concrete thing one of their agents can start, which the member approves " +
  "before anything happens. Answer with STRICT JSON only: a list, no prose, no code fences, in exactly this shape: " +
  "[{\"title\": \"short imperative title\", \"agent_type\": \"one of the agent types listed\", \"why\": \"one or two sentences, " +
  "using the member's figures when they matter\", \"estimate_cents\": <extra money a month in cents, an integer, or null>, " +
  "\"estimate_basis\": <the one number from the member's figures that the estimate is built on, or null>, \"estimate_label\": " +
  "\"slow build\" or \"estimate not available\" when estimate_cents is null}]. Give an estimate ONLY when it is built on one of the " +
  "member's own figures below, and name that figure in estimate_basis exactly as it is written; otherwise estimate_cents is null. " +
  "Never invent a figure.";

function briefPrompt(weekStart) {
  return [
    { type: "text", text: CORE.TERMAXIMUS_CONSTITUTION + "\n\n" + CORE.TERMAXIMUS_CONFIDENTIALITY + "\n\n" + BRIEF_RULES, cache_control: { type: "ephemeral" } },
    { type: "text", text: "This week begins on Monday " + weekStart + " (Los Angeles). " + CORE.TRAILING_SEAL }
  ];
}

function memberInputs({ metrics, unreadable, byAgent, profile }) {
  var lines = ["MEASURED ON BIZFORCE, LAST " + WINDOW_DAYS + " DAYS (records on this platform only; anything else the member does is not counted):"];
  var names = {
    aiTasks: "agent runs", agentProposals: "agent proposals", outreachSends: "outreach messages sent", contentLibrary: "content pieces saved",
    walletTransactions: "BizCash movements", revenueEvents: "revenue events", marketplaceOrdersAsSeller: "marketplace orders as seller"
  };
  Object.keys(names).forEach(function (k) {
    if (!metrics || !(k in metrics)) return;
    lines.push("- " + names[k] + ": " + (metrics[k] == null ? "unavailable" : metrics[k]));
  });
  if (metrics && "revenueTotal" in metrics) {
    lines.push("- revenue recorded: " + (metrics.revenueTotal == null ? "unavailable" : "$" + Number(metrics.revenueTotal).toFixed(2)));
  }
  if (byAgent) {
    Object.keys(byAgent).sort().forEach(function (agent) {
      var a = byAgent[agent], parts = [];
      if (a.tasks) parts.push(a.tasks.completed + " runs completed, " + a.tasks.failed + " failed");
      if (a.proposals) parts.push(a.proposals.approved + " proposals approved, " + a.proposals.rejected + " rejected, " + a.proposals.published + " published");
      lines.push("- " + agent + ": " + parts.join("; "));
    });
  }
  if (unreadable && unreadable.length) lines.push("- could not be read this time: " + unreadable.join(", "));
  lines.push("", "BUSINESS PROFILE (as the member wrote it):");
  var fields = ["business_name", "niche", "offer", "products_services", "target_audience", "revenue_goal", "monthly_revenue", "primary_goal"];
  var any = false;
  fields.forEach(function (f) {
    if (profile && typeof profile[f] === "string" && profile[f].trim()) { any = true; lines.push("- " + f.replace(/_/g, " ") + ": " + profile[f].trim().slice(0, 300)); }
  });
  if (!any) lines.push("- (none written)");
  return lines.join("\n");
}

function movesPrompt({ brief, inputs, agentTypes }) {
  return [
    { type: "text", text: CORE.TERMAXIMUS_CONSTITUTION + "\n\n" + CORE.TERMAXIMUS_CONFIDENTIALITY + "\n\n" + MOVES_RULES +
      "\n\nAGENT TYPES: " + (agentTypes || []).join(", ") + "\n\n" + CORE.markData("MONEY NOW brief", brief), cache_control: { type: "ephemeral" } },
    { type: "text", text: CORE.markData("this member's figures", inputs) + "\n\n" + CORE.TRAILING_SEAL }
  ];
}

/* ── the brief ─────────────────────────────────────────────────────────── */
async function readBrief({ supabase, weekStart }) {
  var r = await supabase.from(BRIEFS_TABLE).select("week_start, body, model, created_at").eq("week_start", weekStart).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}

/* This week's brief: read, or written once. {written, body}. Throws when it can
   neither be read nor written. */
/* SB 2026-12-21: with ENABLE_WEB_SEARCH exactly "true", the weekly platform brief (and only it; the member moves are
   unchanged) may search the web, at most BRIEF_WEB_SEARCH_MAX_USES times; the results are data (the brief's prompt
   already says so through TRAILING_SEAL). BEFORE: never a tool. */
var BRIEF_WEB_SEARCH_MAX_USES = 10;
function briefCallOptions(env) {
  if (!env || env.ENABLE_WEB_SEARCH !== "true") return undefined;
  return { tools: [require("./termaximusMemory").webSearchTool(BRIEF_MODEL, BRIEF_WEB_SEARCH_MAX_USES)] };
}
async function ensureBrief({ supabase, callModel, now, env }) {
  var weekStart = weekStartOf(now);
  var existing = await readBrief({ supabase: supabase, weekStart: weekStart });
  if (existing) return { written: false, body: existing.body, week_start: weekStart };
  var briefOpts = briefCallOptions(env);   // switched off: the call is exactly the five arguments it was
  var result = briefOpts ? await callModel(briefPrompt(weekStart), BRIEF_MAX_TOKENS, BRIEF_MODEL, null, "moneyNow weekly brief", briefOpts)
    : await callModel(briefPrompt(weekStart), BRIEF_MAX_TOKENS, BRIEF_MODEL, null, "moneyNow weekly brief");
  var body = result && typeof result.text === "string" ? result.text.trim() : "";
  if (!body) throw new Error("the model returned no brief");
  var ins = await supabase.from(BRIEFS_TABLE).insert({ week_start: weekStart, body: body, model: (result && result.model) || BRIEF_MODEL });
  if (ins.error) {
    if (ins.error.code === "23505") {
      var again = await readBrief({ supabase: supabase, weekStart: weekStart });
      if (again) return { written: false, body: again.body, week_start: weekStart };
    }
    throw ins.error;
  }
  return { written: true, body: body, week_start: weekStart };
}

/* ── one member ────────────────────────────────────────────────────────── */
async function readMemberRow({ supabase, userId, weekStart }) {
  var r = await supabase.from(MEMBER_TABLE).select("week_start, moves, gap_cents, model, created_at").eq("user_id", userId).eq("week_start", weekStart).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}

async function generateMemberMoves({ supabase, callModel, userId, brief, agentTypes, now }) {
  var end = now ? new Date(now) : new Date();
  var start = new Date(end.getTime() - WINDOW_DAYS * 86400000);
  var weekStart = weekStartOf(end);
  var gathered = await gatherReviewMetrics({ supabase: supabase, userId: userId, start: start, end: end });
  var breakdown = await gatherAgentBreakdown({ supabase: supabase, userId: userId, start: start, end: end });
  var prof = await supabase
    .from("business_profiles")
    .select("business_name, niche, offer, products_services, target_audience, revenue_goal, monthly_revenue, primary_goal, updated_at")
    .eq("user_id", userId)
    .order("updated_at", { ascending: false })
    .limit(1);
  if (prof.error) throw prof.error;
  var profile = (prof.data || [])[0] || null;
  var inputs = memberInputs({ metrics: gathered.metrics, unreadable: (gathered.unreadable || []).concat(breakdown.unreadable || []).map(String), byAgent: breakdown.by_agent, profile: profile });
  var result = await callModel(movesPrompt({ brief: brief, inputs: inputs, agentTypes: agentTypes }), MOVES_MAX_TOKENS, MOVES_MODEL, userId, "moneyNow member moves");
  // The basis numbers are the member's figures only: the heading line (its window length) is not one of them.
  var moves = validateMoves(result && result.text, { agentTypes: agentTypes, inputNumbers: numbersIn(inputs.split("\n").slice(1).join("\n")) });
  /* SB 2026-12-21: the goal is the member's freedom number (member_freedom, migration 235) when set, else the revenue
     goal they wrote, else unknown. A failed or missing member_freedom read falls back to the revenue goal. BEFORE: the
     revenue goal only. */
  var freedomGoalCents = await memberFreedomCents(supabase, userId);
  var gapCents = computeGapCents(freedomGoalCents !== null ? freedomGoalCents : parseMonthlyGoalCents(profile && profile.revenue_goal), gathered.metrics ? gathered.metrics.revenueTotal : null);
  var row = { user_id: userId, week_start: weekStart, moves: moves, gap_cents: gapCents, model: (result && result.model) || MOVES_MODEL };
  var up = await supabase.from(MEMBER_TABLE).upsert(row, { onConflict: "user_id,week_start" });
  if (up.error) throw up.error;
  return row;
}

/* ── the pass and the tick ─────────────────────────────────────────────── */
async function runMoneyNowPass({ supabase, callModel, planLookup, agentTypes, env, now, log }) {
  var say = log || console;
  var summary = { users: 0, generated: 0, skipped: 0, notEntitled: 0, testAccounts: 0, failed: 0, firstFailure: null, ceilingReached: false };
  var ceiling = maxPerTick(env && env.MONEY_NOW_MAX_PER_TICK, DEFAULT_MAX_PER_TICK);
  // SB 2026-12-21: env passed on, for the brief's web search switch. BEFORE: { supabase, callModel, now }
  var brief = await ensureBrief({ supabase: supabase, callModel: callModel, now: now, env: env });
  var weekStart = brief.week_start;
  var subs = await supabase.from("subscriptions").select("user_id, status").in("status", ["active", "trialing"]);
  if (subs.error) throw new Error("Failed to load subscriptions: " + subs.error.message);
  var seen = {};
  var ids = (subs.data || []).map(function (r) { return r.user_id; }).filter(function (id) { if (!id || seen[id]) return false; seen[id] = true; return true; });
  // The members this pass serves, test accounts left out (lib/testAccounts.js isTestAccount: no paid model call for them); the
  // owner is a member it serves, so isUncountedAccount (which is for counts) is not the filter here.
  ids = ids.filter(function (id) { if (isTestAccount({ id: id })) { summary.testAccounts++; return false; } return true; });
  summary.users = ids.length;
  for (var i = 0; i < ids.length; i++) {
    // SC 2026-12-23: members queued in a message batch (lib/batch.js) count toward the ceiling. BEFORE: summary.generated only
    if (summary.generated + (summary.queued || 0) >= ceiling) { summary.ceilingReached = true; break; }
    var userId = ids[i];
    try {
      var plan = await planLookup(userId);
      if (!plan || plan.active !== true) { summary.notEntitled++; continue; }
      if (await readMemberRow({ supabase: supabase, userId: userId, weekStart: weekStart })) { summary.skipped++; continue; }
      await generateMemberMoves({ supabase: supabase, callModel: callModel, userId: userId, brief: brief.body, agentTypes: agentTypes, now: now });
      summary.generated++;
    } catch (err) {
      // SC 2026-12-23: queued in a message batch (ENABLE_BATCH_JOBS) is not a failure. BEFORE: every throw counted as failed
      if (err && err.batchDeferred === true) { summary.queued = (summary.queued || 0) + 1; continue; }
      summary.failed++;
      var detail = err && (err.message || String(err));
      if (!summary.firstFailure) summary.firstFailure = "user " + userId + ": " + detail;
      say.error("[MoneyNow] user " + userId + " failed: " + detail);
    }
  }
  return summary;
}

var moneyNowRunning = false;
async function moneyNowTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (env.ENABLE_MONEY_NOW !== "true") return { skipped: "disabled" };
  if (moneyNowRunning) { say.log("[MoneyNow] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  moneyNowRunning = true;
  try {
    var day = dayIn(deps.now);
    var claimed = await claimJobDay({ supabase: deps.supabase, jobName: JOB_NAME, day: day, nowIso: deps.nowIso, log: say });
    if (!claimed) { say.log("[MoneyNow] Tick skipped — " + JOB_NAME + " already claimed for " + day); return { skipped: "claimed" }; }
    try {
      var summary = await runMoneyNowPass(deps);
      await finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, nowIso: deps.nowIso, log: say,
        errorMessage: summary.failed > 0 ? summary.failed + " failure(s) across " + summary.users + " user(s); first: " + summary.firstFailure : null });
      return summary;
    } catch (passErr) {
      var message = passErr && (passErr.message || String(passErr));
      say.error("[MoneyNow] Pass error:", message);
      await finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, errorMessage: message, nowIso: deps.nowIso, log: say });
      return { error: message };
    }
  } catch (err) {
    say.error("[MoneyNow] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    moneyNowRunning = false;
  }
}

/* ── for the Oracle and the routes ─────────────────────────────────────── */
/* The "MONEY NOW" block for Termaximus's context: "" when there is no brief this
   week or the read fails. Marked as data. */
async function briefBlock({ supabase, now }) {
  try {
    var row = await readBrief({ supabase: supabase, weekStart: weekStartOf(now) });
    if (!row || !row.body) return "";
    return "MONEY NOW (your newest reading of the market, week of " + row.week_start + "; it outranks what you remember):\n" + CORE.markData("MONEY NOW brief", row.body);
  } catch (e) {
    return "";
  }
}

/* GET /api/money-now: this week's row, or {available:false, reason}. Throws on a failed read. */
async function memberWeek({ supabase, userId, now }) {
  var weekStart = weekStartOf(now);
  var row = await readMemberRow({ supabase: supabase, userId: userId, weekStart: weekStart });
  if (!row) return { available: false, reason: "No moves yet for the week of " + weekStart + "." };
  var moves = Array.isArray(row.moves) ? row.moves : [];
  if (!moves.length) return { available: false, reason: "No moves this week." };
  return { available: true, week_start: row.week_start, gap_cents: row.gap_cents == null ? null : Number(row.gap_cents), moves: moves };
}

module.exports = {
  BRIEFS_TABLE, MEMBER_TABLE, JOB_NAME, TIMEZONE, DEFAULT_MAX_PER_TICK, BRIEF_MODEL, MOVES_MODEL, MAX_MOVES, LABEL_SLOW, LABEL_NONE,
  BRIEF_RULES, MOVES_RULES,
  dayIn, weekStartOf, claimJobDay, finishJobRun, maxPerTick,
  parseMonthlyGoalCents, computeGapCents, numbersIn, estimateLabel, validateMoves,
  briefPrompt, memberInputs, movesPrompt,
  readBrief, ensureBrief, readMemberRow, generateMemberMoves, runMoneyNowPass, moneyNowTick,
  briefBlock, memberWeek,
  // SB 2026-12-21: the freedom number read and the brief's web search options. BEFORE: not there
  memberFreedomCents, briefCallOptions, BRIEF_WEB_SEARCH_MAX_USES
};
