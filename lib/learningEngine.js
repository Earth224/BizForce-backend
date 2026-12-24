"use strict";

/* ══ lib/learningEngine.js — THE LEARNING MIND (pillar IX) ═══════════════════
   SA 2026-12-21: the council learns from each member's measured results.
   BEFORE: the weekly self-review offered lessons inside its own row
   (self_reviews.lessons, lib/lessons.js); nothing kept a lesson's status,
   nothing put a lesson into an agent's prompt, and nothing scored an agent
   week by week. lib/lessons.js and the self-review switch are unchanged.

   1. Scores, no model: for each member and each agent with decided outcomes
      in the last full week (Monday to Monday, Los Angeles), the share the
      member approved plus the helpful ratings, as a percent, with its sample
      size. NULL under 5 outcomes. Upserted into agent_scores.
        score = (approved + helpful) / (approved + rejected + helpful + not helpful) x 100
      "approved" counts the same proposal states the self-review counts
      (approved, executing, executed, failed: approved by the member, whatever
      happened next); ratings are agent_feedback up and down.
   2. Lessons, Haiku: at most 3 per member per week, only for agents with
      outcomes, strict JSON. A lesson is dropped when its agent_type or any
      shared_with is not one of the 18 agents, or when any number in its
      evidence is not in the inputs. The prompt carries the self-review's
      honesty line, verbatim.
   3. Status: a sample under 20 is "waiting"; otherwise "applied" when the
      member's learning_settings.analytics_autonomy is true, else "suggested".
   4. lessonsFor: an agent's applied lessons plus the applied lessons shared
      with it, newest first, at most 5. Read on every call, so an Undo takes
      the lesson out of the very next prompt. config/brain.js formats them.
   5. learningTick: off unless ENABLE_LEARNING_ENGINE is exactly "true";
      claims the day in job_runs as "weekly_learning" the way selfReviewTick
      claims its day; at most LEARNING_MAX_PER_TICK members get a model call
      (default 25); one member's failure never stops the others.
   The model call is handed in (callModel); server.js passes callAnthropicText
   with the member's id third and the ledger attribution fifth, so the daily
   cap and the model_calls ledger apply. Nothing here requires server.js. */

const CORE = require("./termaximusCore");
const MONEY = require("./moneyNow");
const { isTestAccount } = require("./testAccounts");

const LESSONS_TABLE = "agent_lessons";
const SCORES_TABLE = "agent_scores";
const SETTINGS_TABLE = "learning_settings";
const JOB_NAME = "weekly_learning";
const DEFAULT_MAX_PER_TICK = 25;
const LESSONS_MODEL = "claude-haiku-4-5-20251001";
const LESSONS_MAX_TOKENS = 1200;
const MAX_LESSONS_PER_WEEK = 3;
const MIN_SCORE_SAMPLE = 5;
const MIN_APPLY_SAMPLE = 20;
const MAX_INJECTED = 5;
const SCORE_WEEKS = 8;
const APPROVED_STATES = ["approved", "executing", "executed", "failed"];
const STATUSES = ["waiting", "suggested", "applied", "undone", "forgotten"];
const HONESTY_LINE = "a large number is not automatically good; treat a spike as a question rather than an achievement";
const PAGE = 1000;
const MAX_PAGES = 50;

/* ── the week ──────────────────────────────────────────────────────────── */
function addDays(iso, n) {
  var t = new Date(iso + "T00:00:00Z").getTime() + n * 86400000;
  return new Date(t).toISOString().slice(0, 10);
}
/* The last full week before now: {week_start, startIso, endIso} (Monday to Monday). The UTC instants of
   the Los Angeles Mondays are taken at 08:00 UTC, which is midnight in Los Angeles in winter and 01:00 in
   summer; a decision in that one hour lands in the neighbouring week. */
function lastFullWeek(now) {
  var thisMonday = MONEY.weekStartOf(now);
  var prevMonday = addDays(thisMonday, -7);
  return { week_start: prevMonday, startIso: prevMonday + "T08:00:00.000Z", endIso: thisMonday + "T08:00:00.000Z" };
}

/* ── reads ─────────────────────────────────────────────────────────────── */
async function readWindow(supabase, table, cols, timeCol, startIso, endIso, userId) {
  var rows = [];
  for (var page = 0; page < MAX_PAGES; page++) {
    var q = supabase.from(table).select(cols).gte(timeCol, startIso).lt(timeCol, endIso);
    if (userId) q = q.eq("user_id", userId);
    var r = await q.order(timeCol, { ascending: true }).range(page * PAGE, page * PAGE + PAGE - 1);
    if (r.error) throw new Error(table + " could not be read: " + r.error.message);
    var batch = r.data || [];
    rows = rows.concat(batch);
    if (batch.length < PAGE) return rows;
  }
  throw new Error(table + ": more than " + (MAX_PAGES * PAGE) + " rows in one week; a partial count is not used");
}

/* {userId: {agentType: {approved, rejected, helpful, not_helpful, reasons:{}}}} for one window. */
async function outcomesByMember({ supabase, startIso, endIso, userId, agentTypes }) {
  var proposals = await readWindow(supabase, "agent_proposals", "user_id, agent_type, status, decided_at", "decided_at", startIso, endIso, userId);
  var feedback = await readWindow(supabase, "agent_feedback", "user_id, agent_type, rating, reason, updated_at", "updated_at", startIso, endIso, userId);
  var out = {};
  var slot = function (row) {
    if (!row || !row.user_id || typeof row.agent_type !== "string") return null;
    if (agentTypes && agentTypes.indexOf(row.agent_type) === -1) return null;
    out[row.user_id] = out[row.user_id] || {};
    out[row.user_id][row.agent_type] = out[row.user_id][row.agent_type] || { approved: 0, rejected: 0, helpful: 0, not_helpful: 0, reasons: {} };
    return out[row.user_id][row.agent_type];
  };
  proposals.forEach(function (p) {
    var a = slot(p); if (!a) return;
    if (APPROVED_STATES.indexOf(p.status) !== -1) a.approved++;
    else if (p.status === "rejected") a.rejected++;
  });
  feedback.forEach(function (f) {
    var a = slot(f); if (!a) return;
    if (f.rating === "up") a.helpful++;
    else if (f.rating === "down") { a.not_helpful++; if (f.reason) a.reasons[f.reason] = (a.reasons[f.reason] || 0) + 1; }
  });
  return out;
}

/* ── scores ────────────────────────────────────────────────────────────── */
function scoreOf(o) {
  var sample = o.approved + o.rejected + o.helpful + o.not_helpful;
  if (sample < MIN_SCORE_SAMPLE) return { score: null, sample_size: sample };
  return { score: Math.round(((o.approved + o.helpful) / sample) * 10000) / 100, sample_size: sample };
}

async function writeScores({ supabase, userId, weekStart, byAgent }) {
  var rows = Object.keys(byAgent).sort().map(function (agent) {
    var s = scoreOf(byAgent[agent]);
    return { user_id: userId, agent_type: agent, week_start: weekStart, score: s.score, sample_size: s.sample_size };
  }).filter(function (r) { return r.sample_size > 0; });
  if (!rows.length) return rows;
  var up = await supabase.from(SCORES_TABLE).upsert(rows, { onConflict: "user_id,agent_type,week_start" });
  if (up.error) throw new Error("agent_scores could not be written: " + up.error.message);
  return rows;
}

/* ── lessons ───────────────────────────────────────────────────────────── */
const LESSONS_RULES =
  "LEARNING FROM RESULTS. Below are one member's measured outcomes for their agents. Find at most " + MAX_LESSONS_PER_WEEK + " lessons " +
  "their agents should carry into their next work: what the member approved or rated helpful, what they rejected or rated not quite, and " +
  "why. Remember: " + HONESTY_LINE + ". A lesson is about this member only. Use only the numbers written below, exactly as written; never " +
  "invent a figure. Answer with STRICT JSON only: a list, no prose, no code fences, in exactly this shape: " +
  "[{\"agent_type\": \"one of the agent types listed\", \"title\": \"one short sentence\", \"body\": \"one or two sentences: what to do differently and why\", " +
  "\"evidence\": {\"metric\": \"what was counted\", \"value\": <a number from below>, \"period\": \"the period it covers\", \"sample_size\": <a number from below>}, " +
  "\"shared_with\": [\"other agent types this lesson also helps\"]}]. An empty list is a good answer when nothing is clear.";

function lessonsInputs(weeks) {
  var lines = ["MEASURED OUTCOMES, BY WEEK AND AGENT (records on BizForce only):"];
  weeks.forEach(function (w) {
    Object.keys(w.byAgent).sort().forEach(function (agent) {
      var o = w.byAgent[agent];
      var reasons = Object.keys(o.reasons).sort().map(function (k) { return k + " " + o.reasons[k]; });
      lines.push("- week of " + w.week_start + ", " + agent + ": " + o.approved + " approved, " + o.rejected + " rejected, " + o.helpful + " rated helpful, " +
        o.not_helpful + " rated not helpful" + (reasons.length ? " (reasons: " + reasons.join(", ") + ")" : "") + "; " +
        (o.approved + o.rejected + o.helpful + o.not_helpful) + " outcomes in all");
    });
  });
  return lines.join("\n");
}

function lessonsPrompt({ inputs, agentTypes }) {
  return [
    { type: "text", text: CORE.TERMAXIMUS_CONSTITUTION + "\n\n" + CORE.TERMAXIMUS_CONFIDENTIALITY + "\n\n" + LESSONS_RULES + "\n\nAGENT TYPES: " + (agentTypes || []).join(", "), cache_control: { type: "ephemeral" } },
    { type: "text", text: CORE.markData("this member's measured outcomes", inputs) + "\n\n" + CORE.TRAILING_SEAL }
  ];
}

/* The model's text to at most 3 checked lessons. Throws when it is not a JSON list. */
function validateLessons(text, { agentTypes, withOutcomes, inputNumbers }) {
  var raw = String(text || "").trim();
  var parsed;
  try { parsed = JSON.parse(raw); } catch (e) {
    var a = raw.indexOf("["), b = raw.lastIndexOf("]");
    if (a === -1 || b <= a) throw new Error("the lessons were not a JSON list");
    parsed = JSON.parse(raw.slice(a, b + 1));
  }
  if (!Array.isArray(parsed)) throw new Error("the lessons were not a JSON list");
  var types = agentTypes || [], numbers = inputNumbers || [];
  var out = [];
  parsed.forEach(function (l) {
    if (out.length >= MAX_LESSONS_PER_WEEK || !l || typeof l !== "object") return;
    if (typeof l.agent_type !== "string" || types.indexOf(l.agent_type) === -1) return;
    if (withOutcomes && withOutcomes.indexOf(l.agent_type) === -1) return;
    if (typeof l.title !== "string" || !l.title.trim() || typeof l.body !== "string" || !l.body.trim()) return;
    var shared = l.shared_with == null ? [] : l.shared_with;
    if (!Array.isArray(shared) || shared.some(function (s) { return typeof s !== "string" || types.indexOf(s) === -1; })) return;
    var ev = l.evidence;
    if (!ev || typeof ev !== "object" || Array.isArray(ev)) return;
    var value = Number(ev.value), sample = Number(ev.sample_size);
    if (!Number.isFinite(value) || !Number.isFinite(sample) || !Number.isInteger(sample) || sample < 0) return;
    // every number in the evidence must be one of the inputs' numbers, the metric and period texts included
    var evNumbers = [value, sample].concat(MONEY.numbersIn(String(ev.metric || "") + " " + String(ev.period || "")));
    if (evNumbers.some(function (n) { return numbers.indexOf(n) === -1; })) return;
    out.push({
      agent_type: l.agent_type,
      title: l.title.trim().slice(0, 160),
      body: l.body.trim().slice(0, 600),
      evidence: { metric: String(ev.metric || "").slice(0, 120), value: value, period: String(ev.period || "").slice(0, 60), sample_size: sample },
      shared_with: shared.filter(function (s, i) { return s !== l.agent_type && shared.indexOf(s) === i; }),
      sample_size: sample
    });
  });
  return out;
}

function statusFor(sampleSize, autonomy) {
  if (!(sampleSize >= MIN_APPLY_SAMPLE)) return "waiting";
  return autonomy === true ? "applied" : "suggested";
}

/* The member's switch: true only when the row says true; no row is false. Throws on a failed read. */
async function readAutonomy({ supabase, userId }) {
  var r = await supabase.from(SETTINGS_TABLE).select("analytics_autonomy").eq("user_id", userId).maybeSingle();
  if (r.error) throw r.error;
  return !!(r.data && r.data.analytics_autonomy === true);
}

async function lessonsThisWeek({ supabase, userId, sinceIso }) {
  var r = await supabase.from(LESSONS_TABLE).select("id").eq("user_id", userId).gte("created_at", sinceIso);
  if (r.error) throw r.error;
  return (r.data || []).length;
}

/* One member's lessons for the week. Returns the rows written. */
async function generateLessons({ supabase, callModel, userId, agentTypes, now }) {
  var week = lastFullWeek(now);
  var already = await lessonsThisWeek({ supabase: supabase, userId: userId, sinceIso: MONEY.weekStartOf(now) + "T08:00:00.000Z" });
  if (already >= MAX_LESSONS_PER_WEEK) return [];
  var weeks = [];
  for (var i = 0; i < 4; i++) {
    var start = addDays(week.week_start, -7 * i);
    var w = await outcomesByMember({ supabase: supabase, userId: userId, agentTypes: agentTypes, startIso: start + "T08:00:00.000Z", endIso: addDays(start, 7) + "T08:00:00.000Z" });
    weeks.push({ week_start: start, byAgent: w[userId] || {} });
  }
  var withOutcomes = Object.keys(weeks[0].byAgent);
  if (!withOutcomes.length) return [];
  var inputs = lessonsInputs(weeks);
  var result = await callModel(lessonsPrompt({ inputs: inputs, agentTypes: agentTypes }), LESSONS_MAX_TOKENS, LESSONS_MODEL, userId, "learningEngine lessons");
  var lessons = validateLessons(result && result.text, { agentTypes: agentTypes, withOutcomes: withOutcomes, inputNumbers: MONEY.numbersIn(inputs.split("\n").slice(1).join("\n")) })
    .slice(0, MAX_LESSONS_PER_WEEK - already);
  if (!lessons.length) return [];
  var autonomy = await readAutonomy({ supabase: supabase, userId: userId });
  var stamp = (now ? new Date(now) : new Date()).toISOString();
  var rows = lessons.map(function (l) {
    var status = statusFor(l.sample_size, autonomy);
    return {
      user_id: userId, agent_type: l.agent_type, title: l.title, body: l.body, evidence: l.evidence, sample_size: l.sample_size,
      status: status, shared_with: l.shared_with, created_at: stamp, updated_at: stamp, applied_at: status === "applied" ? stamp : null
    };
  });
  var ins = await supabase.from(LESSONS_TABLE).insert(rows);
  if (ins.error) throw new Error("agent_lessons could not be written: " + ins.error.message);
  return rows;
}

/* ── the pass and the tick ─────────────────────────────────────────────── */
async function runLearningPass({ supabase, callModel, planLookup, agentTypes, env, now, log }) {
  var say = log || console;
  var summary = { users: 0, scored: 0, generated: 0, notEntitled: 0, testAccounts: 0, failed: 0, firstFailure: null, ceilingReached: false };
  var ceiling = MONEY.maxPerTick(env && env.LEARNING_MAX_PER_TICK, DEFAULT_MAX_PER_TICK);
  var week = lastFullWeek(now);
  var all = await outcomesByMember({ supabase: supabase, agentTypes: agentTypes, startIso: week.startIso, endIso: week.endIso });
  var ids = Object.keys(all).sort();
  summary.users = ids.length;
  for (var i = 0; i < ids.length; i++) {
    var userId = ids[i];
    try {
      await writeScores({ supabase: supabase, userId: userId, weekStart: week.week_start, byAgent: all[userId] });
      summary.scored++;
      // SC 2026-12-23: members queued in a message batch (lib/batch.js) count toward the ceiling. BEFORE: summary.generated only
      if (summary.generated + (summary.queued || 0) >= ceiling) { summary.ceilingReached = true; continue; }
      // Scores are counts with no model call; lessons are a paid model call, so a test account (lib/testAccounts.js) gets none.
      if (isTestAccount({ id: userId })) { summary.testAccounts++; continue; }
      var plan = await planLookup(userId);
      if (!plan || plan.active !== true) { summary.notEntitled++; continue; }
      await generateLessons({ supabase: supabase, callModel: callModel, userId: userId, agentTypes: agentTypes, now: now });
      summary.generated++;
    } catch (err) {
      // SC 2026-12-23: queued in a message batch (ENABLE_BATCH_JOBS) is not a failure. BEFORE: every throw counted as failed
      if (err && err.batchDeferred === true) { summary.queued = (summary.queued || 0) + 1; continue; }
      summary.failed++;
      var detail = err && (err.message || String(err));
      if (!summary.firstFailure) summary.firstFailure = "user " + userId + ": " + detail;
      say.error("[Learning] user " + userId + " failed: " + detail);
    }
  }
  return summary;
}

var learningRunning = false;
async function learningTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (env.ENABLE_LEARNING_ENGINE !== "true") return { skipped: "disabled" };
  if (learningRunning) { say.log("[Learning] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  learningRunning = true;
  try {
    var day = MONEY.dayIn(deps.now);
    var claimed = await MONEY.claimJobDay({ supabase: deps.supabase, jobName: JOB_NAME, day: day, nowIso: deps.nowIso, log: say });
    if (!claimed) { say.log("[Learning] Tick skipped — " + JOB_NAME + " already claimed for " + day); return { skipped: "claimed" }; }
    try {
      var summary = await runLearningPass(deps);
      await MONEY.finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, nowIso: deps.nowIso, log: say,
        errorMessage: summary.failed > 0 ? summary.failed + " failure(s) across " + summary.users + " user(s); first: " + summary.firstFailure : null });
      return summary;
    } catch (passErr) {
      var message = passErr && (passErr.message || String(passErr));
      say.error("[Learning] Pass error:", message);
      await MONEY.finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, errorMessage: message, nowIso: deps.nowIso, log: say });
      return { error: message };
    }
  } catch (err) {
    say.error("[Learning] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    learningRunning = false;
  }
}

/* ── for the prompts ───────────────────────────────────────────────────── */
/* An agent's applied lessons plus the applied lessons shared with it, newest first, at most 5.
   [] when there are none or the read fails (the agent's prompt is then what it was). */
async function lessonsFor({ supabase, userId, agentType }) {
  if (!supabase || !userId || typeof agentType !== "string" || !/^[a-z_]+$/.test(agentType)) return [];
  try {
    var r = await supabase
      .from(LESSONS_TABLE)
      .select("id, agent_type, title, body, evidence, shared_with, applied_at, updated_at")
      .eq("user_id", userId)
      .eq("status", "applied")
      .or("agent_type.eq." + agentType + ",shared_with.cs.{" + agentType + "}")
      .order("applied_at", { ascending: false, nullsFirst: false })
      .limit(MAX_INJECTED);
    if (r.error) return [];
    return (r.data || []).filter(function (l) {
      return l && (l.agent_type === agentType || (Array.isArray(l.shared_with) && l.shared_with.indexOf(agentType) !== -1));
    }).slice(0, MAX_INJECTED);
  } catch (e) {
    return [];
  }
}

/* ── for the routes ────────────────────────────────────────────────────── */
/* GET /api/lessons: the member's lessons (not forgotten) and 8 weeks of scores. Throws on a failed read. */
async function listForMember({ supabase, userId, now }) {
  var l = await supabase
    .from(LESSONS_TABLE)
    .select("id, agent_type, title, body, evidence, sample_size, status, shared_with, created_at, updated_at, applied_at, undone_at")
    .eq("user_id", userId)
    .neq("status", "forgotten")
    .order("created_at", { ascending: false })
    .limit(100);
  if (l.error) throw l.error;
  var thisMonday = MONEY.weekStartOf(now);
  var weeks = [];
  for (var i = SCORE_WEEKS; i >= 1; i--) weeks.push(addDays(thisMonday, -7 * i));
  var s = await supabase
    .from(SCORES_TABLE)
    .select("agent_type, week_start, score, sample_size")
    .eq("user_id", userId)
    .gte("week_start", weeks[0])
    .order("week_start", { ascending: true });
  if (s.error) throw s.error;
  return { lessons: l.data || [], weeks: weeks, scores: s.data || [] };
}

/* POST /api/lessons/:id/undo and /apply. {status:404} when the lesson is not the member's own in a
   state the move starts from; {status:200, lesson} when moved. Throws on a failed write. */
async function moveLesson({ supabase, userId, id, to, now }) {
  var from = to === "undone" ? ["applied"] : to === "applied" ? ["suggested", "undone"] : null;
  if (!from) throw new Error("moveLesson: to must be undone or applied");
  var stamp = (now ? new Date(now) : new Date()).toISOString();
  var patch = to === "undone" ? { status: "undone", undone_at: stamp, updated_at: stamp } : { status: "applied", applied_at: stamp, updated_at: stamp };
  var r = await supabase
    .from(LESSONS_TABLE)
    .update(patch)
    .eq("id", id)
    .eq("user_id", userId)
    .in("status", from)
    .select("id, agent_type, title, body, evidence, sample_size, status, shared_with, created_at, updated_at, applied_at, undone_at");
  if (r.error) throw r.error;
  var rows = r.data || [];
  if (!rows.length) return { status: 404 };
  return { status: 200, lesson: rows[0] };
}

/* PUT /api/learning-settings: a real boolean only. */
function validateSettings(body) {
  if (!body || typeof body !== "object" || typeof body.analytics_autonomy !== "boolean") {
    return { ok: false, status: 400, error: "analytics_autonomy must be true or false." };
  }
  return { ok: true, value: { analytics_autonomy: body.analytics_autonomy } };
}

async function writeSettings({ supabase, userId, value, now }) {
  var r = await supabase
    .from(SETTINGS_TABLE)
    .upsert({ user_id: userId, analytics_autonomy: value.analytics_autonomy, updated_at: (now ? new Date(now) : new Date()).toISOString() }, { onConflict: "user_id" })
    .select("analytics_autonomy")
    .single();
  if (r.error) throw r.error;
  return { analytics_autonomy: r.data ? r.data.analytics_autonomy === true : value.analytics_autonomy };
}

module.exports = {
  LESSONS_TABLE, SCORES_TABLE, SETTINGS_TABLE, JOB_NAME, DEFAULT_MAX_PER_TICK, LESSONS_MODEL, MAX_LESSONS_PER_WEEK,
  MIN_SCORE_SAMPLE, MIN_APPLY_SAMPLE, MAX_INJECTED, SCORE_WEEKS, APPROVED_STATES, STATUSES, HONESTY_LINE, LESSONS_RULES,
  lastFullWeek, outcomesByMember, scoreOf, writeScores, lessonsInputs, lessonsPrompt, validateLessons, statusFor,
  readAutonomy, generateLessons, runLearningPass, learningTick, lessonsFor, listForMember, moveLesson, validateSettings, writeSettings
};
