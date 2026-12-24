"use strict";
/* SC 2026-12-23: HALF-PRICE BATCH PROCESSING for the weekly jobs. BEFORE: every weekly job made one direct model call per
   member, at the full price.

   With ENABLE_BATCH_JOBS === "true" (default off), the per-member requests of the Money Now member moves, the learning
   lessons, the command orders and the self-review narratives are sent as ONE Anthropic message batch per run (half the
   price; results within 24 hours). The Money Now platform brief (web search) and the council morning brief stay direct.

   HOW, WITHOUT A SECOND WRITE PATH. Each job's own per-member function runs exactly as before, with a collecting
   callModel in place of the direct one:
     submit  the collector notes the request (prompt, model, max tokens) and stops that member's run with a BatchDeferred
             error (the passes count it as queued, not failed). After the pass: batch_jobs and batch_items are written,
             the batch is submitted and provider_batch_id stored. The daily cap is checked per member at this moment.
             A member whose own stored key pays goes direct (a batch is paid by the platform key). A member with an item
             still pending for the same job is not queued twice.
     poll    batchPollTick, every 15 minutes, claimed once per quarter hour through job_runs ("batch_poll"), the same
             switch. A batch that has ended: every succeeded result writes its model_calls row (batched true, the real
             tokens) and is applied by running the same per-member function again with a replaying callModel, so the
             answer goes through the SAME validator and write path as a direct call. The replay checks that the prompt
             is byte-identical (sha256 in payload.prompt_hash; the prompt itself is never stored) and the function runs
             with the submit time as its now; if the inputs changed, the item falls back to a direct call.
             errored, canceled or expired results, and items with no result, fall back to ONE direct call ("fell_back").
             A batch not ended 20 hours after it was created is cancelled and its items fall back; once it does end, its
             succeeded results only write their ledger rows (they were billed) and are not applied.
   Until migration 237 runs, the collector finds no batch_items table and every call goes direct, as before. */

const crypto = require("crypto");

const JOBS_TABLE = "batch_jobs";
const ITEMS_TABLE = "batch_items";
const POLL_JOB_NAME = "batch_poll";
const QUARTER_MS = 15 * 60 * 1000;
const STALE_MS = 20 * 60 * 60 * 1000;
const DEFAULT_MODEL = "claude-haiku-4-5-20251001";
const MAX_JOBS_PER_POLL = 20;
const MISSING_TABLE = /42P01|PGRST205|does not exist|Could not find the table/i;

/* route -> kind. Only these are batched; every other route the collector sees goes direct. */
const BATCHABLE = {
  "moneyNow member moves": "money_now_moves",
  "learningEngine lessons": "learning_lessons",
  "command weekly orders": "command_orders",
  "generateSelfReview (daily)": "self_review_daily",
  "generateSelfReview (weekly)": "self_review_weekly",
  "generateSelfReview (monthly)": "self_review_monthly"
};

function enabled(env) {
  return !!env && env.ENABLE_BATCH_JOBS === "true";
}

function kindOf(route) {
  return Object.prototype.hasOwnProperty.call(BATCHABLE, route) ? BATCHABLE[route] : null;
}

function missing(err) {
  return !!err && MISSING_TABLE.test(String((err.code || "") + " " + (err.message || "")));
}

function hashOf(prompt) {
  var text = Array.isArray(prompt) ? JSON.stringify(prompt) : String(prompt == null ? "" : prompt);
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

/* ^[a-zA-Z0-9_-]{1,64}$, as the Batches API requires; unique inside one batch (one item per member per kind). */
function customIdOf(kind, userId) {
  return (String(kind).replace(/[^a-z0-9_]/gi, "").slice(0, 20) + "-" + crypto.createHash("sha256").update(String(userId)).digest("hex").slice(0, 40));
}

function deferredError(kind, userId) {
  var e = new Error("queued in a message batch (" + kind + ")");
  e.batchDeferred = true;
  e.userId = userId;
  return e;
}

function isDeferred(err) {
  return !!err && err.batchDeferred === true;
}

function textOf(message) {
  return ((message && message.content) || []).filter(function (b) { return b && b.type === "text"; }).map(function (b) { return b.text; }).join("");
}

/* ── submit ─────────────────────────────────────────────────────────────────
   deps: { supabase, client (messages.batches: create, retrieve, results, cancel), direct (the job's own callModel),
           enforceCap(userId, route), isPlatformFunded(userId) -> boolean, contentFor(prompt, agentType),
           jobName, agentType, now, log } */
function collector(deps) {
  var d = deps || {};
  var say = d.log || console;
  var items = [];
  var deferred = {};
  var submitNow = (d.now ? new Date(d.now) : new Date()).toISOString();

  async function callModel(prompt, maxTokens, model, userId, route, extra) {
    var kind = kindOf(route);
    if (!kind || extra || !userId) return d.direct(prompt, maxTokens, model, userId, route, extra);
    if (deferred[userId + "|" + route]) throw deferredError(kind, userId);
    if (!(await d.isPlatformFunded(userId))) return d.direct(prompt, maxTokens, model, userId, route, extra);
    var pend = await d.supabase.from(ITEMS_TABLE).select("id").eq("user_id", userId).eq("kind", kind).eq("status", "pending").limit(1);
    if (pend.error && missing(pend.error)) return d.direct(prompt, maxTokens, model, userId, route, extra);
    if (pend.error) throw new Error("batch_items could not be read: " + pend.error.message);
    if ((pend.data || []).length) { deferred[userId + "|" + route] = true; throw deferredError(kind, userId); }
    await d.enforceCap(userId, route);   // the daily cap, per member, at submit time: a refusal throws, as a direct call would
    items.push({ custom_id: customIdOf(kind, userId), userId: userId, kind: kind, route: route, model: model || DEFAULT_MODEL,
      maxTokens: maxTokens, prompt: prompt, prompt_hash: hashOf(prompt) });
    deferred[userId + "|" + route] = true;
    throw deferredError(kind, userId);
  }

  function wasDeferred(userId, route) {
    return deferred[userId + "|" + route] === true;
  }

  /* Writes the job and its items and submits. Returns { status, requests, job_id }. A failed submit falls every item
     back to one direct call through fallBack (given by the caller: the job's own per-member function). */
  async function submit(fallBack) {
    if (!items.length) return { status: "empty", requests: 0 };
    var stamp = new Date().toISOString();
    var job = await d.supabase.from(JOBS_TABLE).insert({ job_name: d.jobName, status: "pending", request_count: items.length, created_at: stamp, updated_at: stamp }).select("id").single();
    if (job.error) {
      say.error("[Batch] " + d.jobName + ": batch_jobs could not be written (" + job.error.message + "); " + items.length + " request(s) go direct.");
      await fallBackAll(items, fallBack, say);
      return { status: "fell_back", requests: items.length };
    }
    var jobId = job.data.id;
    var rows = items.map(function (it) {
      return { batch_job_id: jobId, custom_id: it.custom_id, user_id: it.userId, kind: it.kind, status: "pending", created_at: stamp, updated_at: stamp,
        payload: { route: it.route, model: it.model, max_tokens: it.maxTokens, agent_type: d.agentType || null, prompt_hash: it.prompt_hash, now: submitNow } };
    });
    var ins = await d.supabase.from(ITEMS_TABLE).insert(rows);
    if (ins.error) {
      await d.supabase.from(JOBS_TABLE).update({ status: "failed", error: ("batch_items: " + ins.error.message).slice(0, 2000), updated_at: new Date().toISOString() }).eq("id", jobId);
      say.error("[Batch] " + d.jobName + ": batch_items could not be written; " + items.length + " request(s) go direct.");
      await fallBackAll(items, fallBack, say);
      return { status: "failed", requests: items.length, job_id: jobId };
    }
    try {
      var created = await d.client.create({ requests: items.map(function (it) {
        return { custom_id: it.custom_id, params: { model: it.model, max_tokens: it.maxTokens,
          messages: [{ role: "user", content: d.contentFor(it.prompt, d.agentType) }] } };
      }) });
      await d.supabase.from(JOBS_TABLE).update({ provider_batch_id: created && created.id, status: "submitted", updated_at: new Date().toISOString() }).eq("id", jobId);
      say.log("[Batch] " + d.jobName + ": " + items.length + " request(s) submitted as one batch.");
      return { status: "submitted", requests: items.length, job_id: jobId };
    } catch (subErr) {
      var msg = (subErr && (subErr.message || String(subErr))) || "submit failed";
      await d.supabase.from(JOBS_TABLE).update({ status: "failed", error: msg.slice(0, 2000), updated_at: new Date().toISOString() }).eq("id", jobId);
      say.error("[Batch] " + d.jobName + ": submit failed (" + msg + "); " + items.length + " request(s) go direct.");
      await fallBackAll(items.map(function (it, i) { return Object.assign({ itemRow: rows[i] }, it); }), fallBack, say, jobId, d.supabase);
      return { status: "failed", requests: items.length, job_id: jobId };
    }
  }

  return { callModel: callModel, wasDeferred: wasDeferred, submit: submit, items: items };
}

/* One direct call per item, through the job's own per-member function. Failures are logged, never thrown. */
async function fallBackAll(list, fallBack, say, jobId, supabase) {
  for (var i = 0; i < list.length; i++) {
    var it = list[i];
    try {
      if (typeof fallBack === "function") await fallBack(it.kind, it.userId, { route: it.route, now: null });
    } catch (e) {
      say.error("[Batch] direct fallback failed for user " + it.userId + " (" + it.kind + "): " + ((e && e.message) || e));
    }
    if (jobId && supabase) {
      await supabase.from(ITEMS_TABLE).update({ status: "fell_back", updated_at: new Date().toISOString() }).eq("batch_job_id", jobId).eq("custom_id", it.custom_id);
    }
  }
}

/* ── the quarter-hour claim ──────────────────────────────────────────────────
   job_runs.last_run_on is a date, so the quarter is claimed on started_at: the row is taken when its started_at is
   null or earlier than this quarter's start. True when this process holds the quarter. */
function quarterStart(now) {
  var t = (now ? new Date(now) : new Date()).getTime();
  return new Date(Math.floor(t / QUARTER_MS) * QUARTER_MS).toISOString();
}

async function claimQuarter({ supabase, jobName, now, log }) {
  var say = log || console;
  var stamp = (now ? new Date(now) : new Date()).toISOString();
  var q = quarterStart(now);
  var ins = await supabase.from("job_runs").insert({ job_name: jobName, last_run_on: stamp.slice(0, 10), started_at: stamp, finished_at: null, last_error: null }).select("job_name");
  if (!ins.error) return true;
  if (ins.error.code !== "23505") { say.error("[" + jobName + "] Claim insert failed:", ins.error.message); return false; }
  var up = await supabase.from("job_runs").update({ last_run_on: stamp.slice(0, 10), started_at: stamp, finished_at: null, last_error: null })
    .eq("job_name", jobName).or("started_at.is.null,started_at.lt." + q).select("job_name");
  if (up.error) { say.error("[" + jobName + "] Claim update failed:", up.error.message); return false; }
  return (up.data || []).length > 0;
}

/* ── poll ───────────────────────────────────────────────────────────────────
   deps: { supabase, client, env, now, log,
           record({ userId, agentType, route, model, usage }) -> writes the model_calls row (batched true, platform-funded),
           apply(kind, userId, { route, now }, callModel) -> runs the job's per-member function with the given callModel,
           fallBack(kind, userId, { route, now }) -> runs it with the job's direct callModel } */
async function pollOnce(deps) {
  var d = deps || {};
  var say = d.log || console;
  var nowMs = (d.now ? new Date(d.now) : new Date()).getTime();
  var summary = { jobs: 0, ended: 0, applied: 0, fellBack: 0, recorded: 0, expired: 0, failed: 0, firstFailure: null };
  var jobs = await d.supabase.from(JOBS_TABLE).select("id, job_name, provider_batch_id, status, created_at").in("status", ["submitted", "expired"])
    .order("created_at", { ascending: true }).limit(MAX_JOBS_PER_POLL);
  if (jobs.error && missing(jobs.error)) return Object.assign(summary, { skipped: "pending" });
  if (jobs.error) throw new Error("batch_jobs could not be read: " + jobs.error.message);
  var list = jobs.data || [];
  summary.jobs = list.length;
  for (var j = 0; j < list.length; j++) {
    var job = list[j];
    try {
      await pollJob(d, job, nowMs, summary, say);
    } catch (err) {
      summary.failed++;
      var detail = (err && (err.message || String(err))) || "unknown";
      if (!summary.firstFailure) summary.firstFailure = "batch " + job.id + ": " + detail;
      say.error("[Batch] batch " + job.id + " failed: " + detail);
      await d.supabase.from(JOBS_TABLE).update({ error: detail.slice(0, 2000), updated_at: new Date().toISOString() }).eq("id", job.id);
    }
  }
  return summary;
}

async function itemsOf(supabase, jobId) {
  var r = await supabase.from(ITEMS_TABLE).select("id, custom_id, user_id, kind, payload, status").eq("batch_job_id", jobId);
  if (r.error) throw new Error("batch_items could not be read: " + r.error.message);
  return r.data || [];
}

async function setItem(supabase, item, status) {
  item.status = status;
  await supabase.from(ITEMS_TABLE).update({ status: status, updated_at: new Date().toISOString() }).eq("id", item.id);
}

async function fallBackItem(d, item, summary, say) {
  try {
    await d.fallBack(item.kind, item.user_id, { route: item.payload && item.payload.route, now: item.payload && item.payload.now });
  } catch (e) {
    say.error("[Batch] direct fallback failed for user " + item.user_id + " (" + item.kind + "): " + ((e && e.message) || e));
  }
  summary.fellBack++;
  await setItem(d.supabase, item, "fell_back");
}

async function pollJob(d, job, nowMs, summary, say) {
  var batch = await d.client.retrieve(job.provider_batch_id);
  var ended = batch && batch.processing_status === "ended";
  if (!ended) {
    if (job.status === "submitted" && nowMs - Date.parse(job.created_at) > STALE_MS) {
      try { await d.client.cancel(job.provider_batch_id); } catch (cancelErr) { say.error("[Batch] cancel failed for batch " + job.id + ": " + ((cancelErr && cancelErr.message) || cancelErr)); }
      await d.supabase.from(JOBS_TABLE).update({ status: "expired", error: "not ended after 20 hours: cancelled, items sent direct", updated_at: new Date().toISOString() }).eq("id", job.id);
      summary.expired++;
      var stale = await itemsOf(d.supabase, job.id);
      for (var s = 0; s < stale.length; s++) if (stale[s].status === "pending") await fallBackItem(d, stale[s], summary, say);
    }
    return;
  }
  summary.ended++;
  var items = await itemsOf(d.supabase, job.id);
  var byId = {};
  items.forEach(function (it) { byId[it.custom_id] = it; });
  var seen = {};
  var results = 0;
  var stream = await d.client.results(job.provider_batch_id);
  for await (var r of stream) {
    results++;
    var item = r && byId[r.custom_id];
    if (!item) continue;
    seen[item.custom_id] = true;
    var type = r.result && r.result.type;
    var p = item.payload || {};
    if (type === "succeeded") {
      var message = r.result.message || {};
      // Billed either way: the ledger row first, with the real tokens.
      await d.record({ userId: item.user_id, agentType: p.agent_type || null, route: p.route, model: message.model || p.model, usage: message.usage });
      summary.recorded++;
      if (job.status === "expired" || item.status !== "pending") continue;   // already sent direct: recorded only
      await setItem(d.supabase, item, "succeeded");
      var changed = false;
      var called = false;
      var replay = async function (prompt) {
        called = true;
        if (hashOf(prompt) !== p.prompt_hash) { changed = true; throw new Error("inputs changed since the batch was submitted"); }
        return { text: textOf(message), model: message.model || p.model, stopReason: message.stop_reason };
      };
      try {
        await d.apply(item.kind, item.user_id, { route: p.route, now: p.now }, replay);
      } catch (applyErr) {
        if (!changed) say.error("[Batch] apply failed for user " + item.user_id + " (" + item.kind + "): " + ((applyErr && applyErr.message) || applyErr));
      }
      if (changed) { await fallBackItem(d, item, summary, say); continue; }
      summary.applied++;
      await setItem(d.supabase, item, "applied");
      if (!called) say.log("[Batch] user " + item.user_id + " (" + item.kind + "): nothing left to write; the answer was recorded and not used.");
    } else {
      if (job.status === "expired" || item.status !== "pending") continue;
      await setItem(d.supabase, item, type === "expired" ? "expired" : "errored");
      await fallBackItem(d, item, summary, say);
    }
  }
  if (job.status !== "expired") {
    for (var k = 0; k < items.length; k++) {
      if (!seen[items[k].custom_id] && items[k].status === "pending") await fallBackItem(d, items[k], summary, say);
    }
  }
  await d.supabase.from(JOBS_TABLE).update({ status: job.status === "expired" ? "fell_back" : "applied", result_count: results, updated_at: new Date().toISOString() }).eq("id", job.id);
}

var pollRunning = false;
async function batchPollTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (!enabled(env)) return { skipped: "disabled" };
  if (pollRunning) { say.log("[Batch] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  pollRunning = true;
  try {
    var claimed = await claimQuarter({ supabase: deps.supabase, jobName: POLL_JOB_NAME, now: deps.now, log: say });
    if (!claimed) return { skipped: "claimed" };
    var summary;
    var errorMessage = null;
    try {
      summary = await pollOnce(deps);
      if (summary.failed > 0) errorMessage = summary.failed + " batch(es) failed; first: " + summary.firstFailure;
    } catch (passErr) {
      errorMessage = (passErr && (passErr.message || String(passErr))) || "poll failed";
      say.error("[Batch] Poll error:", errorMessage);
      summary = { error: errorMessage };
    }
    var patch = { finished_at: new Date().toISOString() };
    if (errorMessage) patch.last_error = String(errorMessage).slice(0, 2000);
    var fin = await deps.supabase.from("job_runs").update(patch).eq("job_name", POLL_JOB_NAME);
    if (fin && fin.error) say.error("[" + POLL_JOB_NAME + "] Failed to record run completion:", fin.error.message);
    return summary;
  } catch (err) {
    say.error("[Batch] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    pollRunning = false;
  }
}

/* Runs one weekly tick with the collector in place of its callModel and submits what it collected. Switch off: the tick
   exactly as before. */
async function runBatched({ env, tickDeps, tick, collectorDeps, fallBack }) {
  if (!enabled(env)) return tick(tickDeps);
  var col = collector(Object.assign({ direct: tickDeps.callModel, now: tickDeps.now }, collectorDeps));
  var summary = await tick(Object.assign({}, tickDeps, { callModel: col.callModel }));
  var sub = await col.submit(fallBack);
  if (summary && typeof summary === "object") summary.batch = sub;
  return summary;
}

module.exports = {
  JOBS_TABLE, ITEMS_TABLE, POLL_JOB_NAME, BATCHABLE, STALE_MS, QUARTER_MS, DEFAULT_MODEL,
  enabled, kindOf, hashOf, customIdOf, isDeferred, textOf, collector, quarterStart, claimQuarter, pollOnce, batchPollTick, runBatched
};
