"use strict";

/* ══ lib/oracleKnowledge.js — WHAT TERMAXIMUS KNOWS ABOUT YOU ═════════════════
   SA 2026-12-21: everything Termaximus holds about one member, in four groups,
   and the member's power to forget. BEFORE: the member could see their Oracle
   profile and nothing else Termaximus kept; nothing could be forgotten.

     chart     from oracle_sync (the Oracle profile): read only; it changes
               when the member changes their profile
     business  from business_profiles and the last 30 days recorded on
               BizForce: read only (the member's data in BizForce stays)
     told      Termaximus's memories of what the member told him (agent_memory,
               agent_type "oracle": the distilled memories and his summary of
               their conversations): forgettable
     learned   lessons from the member's results (agent_lessons, applied or
               suggested): forgettable; a forgotten lesson is kept as
               "forgotten" and never used again
   Each item is {id, kind, text, source, date, forgettable}. No prompt, no
   instruction and no internal text is ever in an item.

   forgetItem deletes only the member's own row (id AND user_id). forgetAll
   clears, in this order, the member's conversation with Termaximus
   (oracle_messages) and their ratings of it (oracle_ratings), every Oracle
   memory row (the soul record included), then sets every lesson to
   "forgotten"; the chart, the profile (the revenue goal included) and the
   business data stay. Nothing here requires server.js.
   SAF 2026-12-21: forget-all also clears the conversation and its ratings, in
   order, and stops at a failed step. BEFORE: the conversation history stayed. */

const { gatherReviewMetrics } = require("./selfReview");

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ORACLE_AGENT_TYPE = "oracle";
const SOUL_KEY = "oracle_soul_record";
const TOLD_LIMIT = 50;
const TEXT_MAX = 300;
const FORGETTABLE_KINDS = ["memory", "lesson"];
const MISSING_TABLE = /42P01|PGRST205|does not exist|Could not find the table/i;

function clip(s, n) {
  var t = String(s == null ? "" : s).replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 3).trimEnd() + "..." : t;
}
function item(id, kind, text, source, date, forgettable) {
  return { id: String(id), kind: kind, text: text, source: source, date: date || null, forgettable: forgettable === true };
}

/* GET /api/oracle/knowledge. Throws on a failed read. */
async function knowledgeFor({ supabase, userId, now }) {
  var groups = { chart: [], business: [], told: [], learned: [] };

  var sync = await supabase.from("oracle_sync").select("birth_name, birth_date, birth_time, birth_place, life_details, updated_at").eq("user_id", userId).maybeSingle();
  if (sync.error) throw sync.error;
  var s = sync.data;
  if (s && (s.birth_date || s.birth_place || s.birth_time)) {
    var born = "Born " + [s.birth_date, s.birth_time, s.birth_place].filter(function (v) { return typeof v === "string" && v.trim(); }).map(function (v) { return v.trim(); }).join(", ");
    groups.chart.push(item("birth", "chart", clip(born, TEXT_MAX), "From your Oracle profile", s.updated_at, false));
  }
  if (s && s.birth_name && s.birth_date) {
    groups.chart.push(item("numbers", "chart", "Life Path, Expression, Soul Urge and the full Divine Triangle", "Calculated from your birth name and date", null, false));
  }
  if (s && typeof s.life_details === "string" && s.life_details.trim()) {
    groups.chart.push(item("book", "chart", "The Book of You, as you wrote it", "From your Oracle profile", s.updated_at, false));
  }

  var prof = await supabase.from("business_profiles").select("id, business_name, revenue_goal, updated_at").eq("user_id", userId).order("updated_at", { ascending: false }).limit(1);
  if (prof.error) throw prof.error;
  var p = (prof.data || [])[0];
  if (p && typeof p.revenue_goal === "string" && p.revenue_goal.trim()) {
    groups.business.push(item("goal", "business", clip("Goal: " + p.revenue_goal, TEXT_MAX), "From your business profile", p.updated_at, false));
  }
  if (p && typeof p.business_name === "string" && p.business_name.trim()) {
    groups.business.push(item("name", "business", clip("Business: " + p.business_name, TEXT_MAX), "From your business profile", p.updated_at, false));
  }
  var end = now ? new Date(now) : new Date();
  var got = await gatherReviewMetrics({ supabase: supabase, userId: userId, start: new Date(end.getTime() - 30 * 86400000), end: end });
  var m = got.metrics || {}, parts = [];
  if (m.marketplaceOrdersAsSeller != null) parts.push(m.marketplaceOrdersAsSeller + " marketplace " + (m.marketplaceOrdersAsSeller === 1 ? "order" : "orders"));
  if (m.revenueTotal != null) parts.push("$" + Number(m.revenueTotal).toLocaleString("en-US", { minimumFractionDigits: 0, maximumFractionDigits: 2 }) + " revenue recorded");
  if (m.aiTasks != null) parts.push(m.aiTasks + " agent " + (m.aiTasks === 1 ? "run" : "runs"));
  if (parts.length) groups.business.push(item("last30", "business", "Last 30 days: " + parts.join(", "), "From your records on BizForce", null, false));

  var soul = await supabase.from("agent_memory").select("id, content, updated_at").eq("user_id", userId).eq("agent_type", ORACLE_AGENT_TYPE).eq("memory_key", SOUL_KEY).maybeSingle();
  if (soul.error) throw soul.error;
  var told = await supabase.from("agent_memory").select("id, content, created_at").eq("user_id", userId).eq("agent_type", ORACLE_AGENT_TYPE)
    .like("memory_key", "oracle_distilled_%").order("created_at", { ascending: false }).limit(TOLD_LIMIT);
  if (told.error) throw told.error;
  (told.data || []).forEach(function (r) {
    if (r && typeof r.content === "string" && r.content.trim()) groups.told.push(item(r.id, "memory", clip(r.content, TEXT_MAX), "You told me", r.created_at, true));
  });
  if (soul.data && typeof soul.data.content === "string" && soul.data.content.trim()) {
    groups.told.push(item(soul.data.id, "memory", clip(soul.data.content, TEXT_MAX), "My summary of our conversations", soul.data.updated_at, true));
  }

  var lessons = await supabase.from("agent_lessons").select("id, agent_type, title, sample_size, status, updated_at").eq("user_id", userId)
    .in("status", ["applied", "suggested"]).order("updated_at", { ascending: false }).limit(50);
  // Until migration 234 is run the table is missing: no lessons yet, not a failure. Any other error is thrown.
  if (lessons.error && !MISSING_TABLE.test(String((lessons.error.code || "") + " " + (lessons.error.message || "")))) throw lessons.error;
  (lessons.data || []).forEach(function (l) {
    groups.learned.push(item(l.id, "lesson", clip(l.title, TEXT_MAX), "From " + (Number(l.sample_size) || 0) + " of your results", l.updated_at, true));
  });

  return { groups: groups };
}

/* DELETE /api/oracle/knowledge/:kind/:id. {status:404} unless one of the member's own forgettable rows
   changed; {status:200}. Throws on a failed write. */
async function forgetItem({ supabase, userId, kind, id, now }) {
  if (FORGETTABLE_KINDS.indexOf(kind) === -1 || typeof id !== "string" || !UUID_RE.test(id)) return { status: 404 };
  var r;
  if (kind === "memory") {
    r = await supabase.from("agent_memory").delete().eq("id", id).eq("user_id", userId).eq("agent_type", ORACLE_AGENT_TYPE).select("id");
  } else {
    var stamp = (now ? new Date(now) : new Date()).toISOString();
    r = await supabase.from("agent_lessons").update({ status: "forgotten", updated_at: stamp }).eq("id", id).eq("user_id", userId).neq("status", "forgotten").select("id");
  }
  if (r.error) throw r.error;
  return (r.data || []).length ? { status: 200 } : { status: 404 };
}

/* POST /api/oracle/knowledge/forget-all {confirm:true}.
   SAF 2026-12-21: four steps in order, each only on this member's rows (user_id): messages (oracle_messages),
   ratings (oracle_ratings), memories (agent_memory, agent_type "oracle", the soul record included), lessons
   (agent_lessons set to "forgotten"). Returns {ok:true, cleared:{messages, ratings, memories, lessons}} (counts), or,
   when a step fails, {ok:false, step, error, cleared} with only the steps already done in cleared: never success
   for a partial clear. oracle_ratings and agent_lessons not existing yet (234 not run) count as 0, as before.
   BEFORE: memories then lessons only; a failed write threw; it returned {memories, lessons}.
   SC 2026-12-23: a fifth step, summary (oracle_summaries, migration 237a: the summary of the older conversation),
   after ratings and before memories; cleared counts it (0 or 1), and 237 not run yet counts as 0.
   BEFORE: four steps, cleared {messages, ratings, memories, lessons}. */
async function forgetAll({ supabase, userId, now }) {
  var cleared = {};
  var missing = function (e) { return MISSING_TABLE.test(String((e.code || "") + " " + (e.message || ""))); };
  var stamp = (now ? new Date(now) : new Date()).toISOString();
  var steps = [
    ["messages", false, function () { return supabase.from("oracle_messages").delete().eq("user_id", userId).select("id"); }],
    ["ratings", true, function () { return supabase.from("oracle_ratings").delete().eq("user_id", userId).select("id"); }],
    ["summary", true, function () { return supabase.from("oracle_summaries").delete().eq("user_id", userId).select("user_id"); }],   // SC 2026-12-23. BEFORE: not there
    ["memories", false, function () { return supabase.from("agent_memory").delete().eq("user_id", userId).eq("agent_type", ORACLE_AGENT_TYPE).select("id"); }],
    ["lessons", true, function () { return supabase.from("agent_lessons").update({ status: "forgotten", updated_at: stamp }).eq("user_id", userId).neq("status", "forgotten").select("id"); }]
  ];
  for (var i = 0; i < steps.length; i++) {
    var name = steps[i][0], r;
    try { r = await steps[i][2](); } catch (e) { r = { error: e }; }
    if (r.error && steps[i][1] && missing(r.error)) { cleared[name] = 0; continue; }
    if (r.error) return { ok: false, step: name, error: String(r.error.message || r.error), cleared: cleared };
    cleared[name] = (r.data || []).length;
  }
  return { ok: true, cleared: cleared };
}

module.exports = { ORACLE_AGENT_TYPE, SOUL_KEY, FORGETTABLE_KINDS, knowledgeFor, forgetItem, forgetAll };
