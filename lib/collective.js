/* ══════════════════════════════════════════════════════════════════════════
   lib/collective.js — ACROSS BIZFORCE (SD, Dec 24 2026; migration 239a/239b).
   NAMED (Dec 24 2026, SD). BEFORE: none. Each member's council learned only from that member's own results.

   WHAT IT DOES. Once a week (Mondays 07:45 America/Los_Angeles, after the learning engine at 07:30 and before the orders
   at 08:00; OFF unless ENABLE_COLLECTIVE is exactly "true"; claimed in job_runs as weekly_collective) it measures a FIXED
   list of patterns over the last four weeks of real members' results. Each is a plain aggregation in this file: no model
   call, no web search, nothing paid. A pattern compares two groups of members (or one ratio inside each member), by
   business category and across all categories.

   THE PRIVACY RULE (the owner's, non-negotiable). An insight is written only when EVERY compared group has 10 or more
   members (MIN_GROUP; the table's own check says member_count > 9 too). Test accounts and the owner are never counted
   (lib/testAccounts.js isUncountedAccount). What is stored is totals: the group sizes, the measured lift and the dates.
   Never a name, an id or one member's numbers. Text comes from the fixed templates below, filled with those totals.

   THE HONESTY RULE. A difference is real only when both groups are non-empty, both averages are above zero, and one is
   at least MIN_LIFT (10 percent) above the other. Otherwise nothing is written. The patterns that cannot be measured
   honestly are not here: post time against visits (engine_visits holds no post and no hour) and reply speed against
   sales (nothing joins a lead to an order).

   THE ROUTES (requireAuth; the member's own choices only). GET /api/collective: this week's insights for the member's
   category and for all categories, minus the ones the member hid. POST /api/collective/:id/apply: one agent_lessons row,
   status "applied", agent_type from the insight, evidence copied with source "collective"; Undo is the same
   POST /api/lessons/:id/undo every lesson uses. POST /api/collective/:id/hide: Not for me.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";

const MONEY = require("./moneyNow");
const { isUncountedAccount } = require("./testAccounts");

const JOB_NAME = "weekly_collective";
const INSIGHTS_TABLE = "collective_insights";
const CHOICES_TABLE = "collective_choices";
const LESSONS_TABLE = "agent_lessons";
const MIN_GROUP = 10;          // every compared group: 10 or more members
const MIN_LIFT = 0.10;         // a real difference: one average at least 10 percent above the other
const WINDOW_DAYS = 28;        // four weeks
const PAGE = 1000;             // rows per read
const MAX_ROWS = 50000;        // per source, per pass
const ID_CHUNK = 200;
const SHORT_VIDEO_S = 30;      // under 30 seconds is short
const DETAILED_WORDS = 80;     // 80 words or more is a detailed listing
const FAST_REPLY_MS = 24 * 3600000;
const DAY = 86400000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* ── the patterns ─────────────────────────────────────────────────────────── */
/* kind "groups": a = members who did A, b = members who did B, each member's own average; the better group is named.
   kind "ratio": members with both; each member's A average over their B average; written only when A is higher. */
const PATTERNS = Object.freeze([
  { key: "bundle_order_value", agent_type: "sales", kind: "ratio",
    a: { title: "Bundles lift order value", body: "Members who sold two or more items in one order saw those orders average {pct}% more than their single-item orders, over 4 weeks." } },
  { key: "short_video_saves", agent_type: "content", kind: "groups",
    a: { title: "Short videos get saved more", body: "Videos under 30 seconds earned {pct}% more saves on average than longer ones, over 4 weeks." },
    b: { title: "Longer videos get saved more", body: "Videos of 30 seconds or more earned {pct}% more saves on average than shorter ones, over 4 weeks." } },
  { key: "detailed_listing_conversations", agent_type: "sales", kind: "groups",
    a: { title: "Detailed listings start more conversations", body: "Listings with 80 words or more in their description started {pct}% more buyer conversations on average than shorter ones, over 4 weeks." },
    b: { title: "Short listings start more conversations", body: "Listings under 80 words started {pct}% more buyer conversations on average than longer ones, over 4 weeks." } },
  { key: "fast_reply_response", agent_type: "sales", kind: "groups",
    a: { title: "Fast replies get more answers", body: "Leads contacted within 24 hours of their post answered {pct}% more often than leads contacted later, over 4 weeks." },
    b: { title: "Later replies get more answers", body: "Leads contacted after their first 24 hours answered {pct}% more often than leads contacted sooner, over 4 weeks." } }
]);
const NOT_MEASURABLE = Object.freeze([
  "post time against visits: engine_visits holds no post and no hour",
  "reply speed against sales: nothing joins a lead to an order"
]);

/* ── small helpers ────────────────────────────────────────────────────────── */
function num(v) { var n = Number(v); return Number.isFinite(n) ? n : null; }
function mean(list) { if (!list.length) return null; var s = 0; list.forEach(function (v) { s += v; }); return s / list.length; }
function categoryOf(profile) {
  var raw = profile ? (profile.industry || profile.business_type || "") : "";
  var c = String(raw).toLowerCase().replace(/\s+/g, " ").trim().slice(0, 60);
  return c || null;
}
function itemCount(lineItems) {
  if (!Array.isArray(lineItems)) return 0;
  var n = 0;
  lineItems.forEach(function (li) {
    var q = li && num(li.quantity);
    n += q !== null && q > 0 ? Math.round(q) : 1;
  });
  return n;
}
function words(text) { var t = String(text == null ? "" : text).trim(); return t ? t.split(/\s+/).length : 0; }
function fill(template, pct) { return template.replace("{pct}", String(pct)); }
function addTo(map, id, side, value) {
  if (!map.has(id)) map.set(id, { a: [], b: [] });
  map.get(id)[side].push(value);
}

/* Every row of a read, in pages. A read error throws. */
async function readAll(build, what) {
  var out = [];
  for (var from = 0; from < MAX_ROWS; from += PAGE) {
    var r = await build().range(from, from + PAGE - 1);
    if (r.error) throw new Error(what + ": " + r.error.message);
    var rows = r.data || [];
    out = out.concat(rows);
    if (rows.length < PAGE) break;
  }
  return out;
}

/* ── the four reads: userId -> { a: [values], b: [values] } ─────────────── */
async function readBundles(sb, sinceIso) {
  var rows = await readAll(function () {
    return sb.from("store_order_summaries").select("user_id, total, line_items, status, ordered_at").gt("ordered_at", sinceIso).order("ordered_at", { ascending: true });
  }, "store orders");
  var m = new Map();
  rows.forEach(function (o) {
    if (!o || !o.user_id || /cancel|refund|void/i.test(String(o.status || ""))) return;
    var total = num(o.total);
    if (total === null || !(total > 0)) return;
    var n = itemCount(o.line_items);
    if (n === 0) return;
    addTo(m, o.user_id, n > 1 ? "a" : "b", total);
  });
  return m;
}
async function readVideos(sb, sinceIso) {
  var rows = await readAll(function () {
    return sb.from("posts").select("author_id, video_duration_s, save_count, published_at").eq("status", "published").eq("audience", "public")
      .not("video_duration_s", "is", null).gt("published_at", sinceIso).order("published_at", { ascending: true });
  }, "video posts");
  var m = new Map();
  rows.forEach(function (p) {
    var d = p && num(p.video_duration_s), saves = p && num(p.save_count);
    if (!p || !p.author_id || d === null || !(d > 0) || saves === null) return;
    addTo(m, p.author_id, d < SHORT_VIDEO_S ? "a" : "b", saves);
  });
  return m;
}
async function readListings(sb, sinceIso) {
  var listings = await readAll(function () {
    return sb.from("marketplace_listings").select("id, seller_id, description, status").eq("status", "active").order("id", { ascending: true });
  }, "listings");
  var convs = await readAll(function () {
    return sb.from("listing_conversations").select("listing_id, created_at").gt("created_at", sinceIso).order("created_at", { ascending: true });
  }, "listing conversations");
  var byListing = new Map();
  convs.forEach(function (c) { if (c && c.listing_id) byListing.set(c.listing_id, (byListing.get(c.listing_id) || 0) + 1); });
  var m = new Map();
  listings.forEach(function (l) {
    if (!l || !l.seller_id) return;
    addTo(m, l.seller_id, words(l.description) >= DETAILED_WORDS ? "a" : "b", byListing.get(l.id) || 0);
  });
  return m;
}
async function readReplies(sb, sinceIso) {
  var rows = await readAll(function () {
    return sb.from("member_leads").select("user_id, posted_at, contacted_at, responded_at").not("contacted_at", "is", null)
      .gt("contacted_at", sinceIso).order("contacted_at", { ascending: true });
  }, "contacted leads");
  var per = new Map();   // userId -> { a: [answered 0/1], b: [...] } then rates
  rows.forEach(function (l) {
    var posted = Date.parse(l && l.posted_at), contacted = Date.parse(l && l.contacted_at);
    if (!l || !l.user_id || !Number.isFinite(posted) || !Number.isFinite(contacted) || contacted < posted) return;
    addTo(per, l.user_id, contacted - posted < FAST_REPLY_MS ? "a" : "b", l.responded_at ? 1 : 0);
  });
  return per;
}
const READS = { bundle_order_value: readBundles, short_video_saves: readVideos, detailed_listing_conversations: readListings, fast_reply_response: readReplies };

/* ── the measure ──────────────────────────────────────────────────────────── */
/* One pattern over a set of member ids. null when nothing real can be said (too few members, an empty or zero group, a
   difference under MIN_LIFT); else { side, pct, groups: { a, b }, members }. Only totals leave this function. */
function measure(pattern, data, ids) {
  if (pattern.kind === "ratio") {
    var ratios = [];
    ids.forEach(function (id) {
      var d = data.get(id);
      if (!d || !d.a.length || !d.b.length) return;
      var ma = mean(d.a), mb = mean(d.b);
      if (ma === null || mb === null || !(ma > 0) || !(mb > 0)) return;
      ratios.push(ma / mb);
    });
    if (ratios.length < MIN_GROUP) return null;
    var lift = mean(ratios) - 1;
    if (!(lift >= MIN_LIFT)) return null;
    return { side: "a", pct: Math.round(lift * 100), groups: { a: ratios.length, b: ratios.length }, members: ratios.length };
  }
  var as = [], bs = [], seen = new Set();
  ids.forEach(function (id) {
    var d = data.get(id);
    if (!d) return;
    if (d.a.length) { as.push(mean(d.a)); seen.add(id); }
    if (d.b.length) { bs.push(mean(d.b)); seen.add(id); }
  });
  if (as.length < MIN_GROUP || bs.length < MIN_GROUP) return null;
  var meanA = mean(as), meanB = mean(bs);
  if (!(meanA > 0) || !(meanB > 0)) return null;
  var up = meanA >= meanB ? meanA / meanB - 1 : meanB / meanA - 1;
  if (!(up >= MIN_LIFT)) return null;
  return { side: meanA >= meanB ? "a" : "b", pct: Math.round(up * 100), groups: { a: as.length, b: bs.length }, members: seen.size };
}

/* The insight row for one measured result, or null. The text is a fixed template filled with the measured percent. */
function insightRow(pattern, result, category, weekStart, fromDay, toDay) {
  if (!result) return null;
  var text = pattern[result.side];
  if (!text || !(result.members > MIN_GROUP - 1) || !(result.groups.a > MIN_GROUP - 1) || !(result.groups.b > MIN_GROUP - 1)) return null;
  return {
    week_start: weekStart, pattern_key: pattern.key, category: category, agent_type: pattern.agent_type,
    title: text.title.slice(0, 120), body: fill(text.body, result.pct).slice(0, 300), member_count: result.members,
    evidence: { pct: result.pct, side: result.side, groups: { a: result.groups.a, b: result.groups.b }, from: fromDay, to: toDay, window_days: WINDOW_DAYS }
  };
}

/* The counted members: every id with data, less test accounts, the owner and ids with no account row. */
async function countedMembers(sb, ids) {
  var keep = new Set();
  for (var i = 0; i < ids.length; i += ID_CHUNK) {
    var chunk = ids.slice(i, i + ID_CHUNK);
    var r = await sb.from("users").select("id, email").in("id", chunk);
    if (r.error) throw new Error("users: " + r.error.message);
    (r.data || []).forEach(function (u) { if (u && u.id && !isUncountedAccount(u)) keep.add(u.id); });
  }
  return keep;
}
async function categoriesOf(sb, ids) {
  var out = new Map();
  for (var i = 0; i < ids.length; i += ID_CHUNK) {
    var chunk = ids.slice(i, i + ID_CHUNK);
    var r = await sb.from("business_profiles").select("user_id, industry, business_type").in("user_id", chunk);
    if (r.error) throw new Error("business profiles: " + r.error.message);
    (r.data || []).forEach(function (p) { var c = categoryOf(p); if (p && p.user_id && c) out.set(p.user_id, c); });
  }
  return out;
}

/* ── the weekly pass ──────────────────────────────────────────────────────── */
async function runCollectivePass(deps) {
  var sb = deps.supabase;
  var nowMs = deps.now ? new Date(deps.now).getTime() : Date.now();
  var weekStart = MONEY.weekStartOf(new Date(nowMs));
  var sinceIso = new Date(nowMs - WINDOW_DAYS * DAY).toISOString();
  var fromDay = sinceIso.slice(0, 10), toDay = new Date(nowMs).toISOString().slice(0, 10);
  var data = {};
  var all = new Set();
  for (var i = 0; i < PATTERNS.length; i++) {
    data[PATTERNS[i].key] = await READS[PATTERNS[i].key](sb, sinceIso);
    data[PATTERNS[i].key].forEach(function (_v, id) { all.add(id); });
  }
  var counted = await countedMembers(sb, Array.from(all));
  var ids = Array.from(counted);
  var cats = await categoriesOf(sb, ids);
  var groups = [{ category: null, ids: ids }];
  var byCat = new Map();
  ids.forEach(function (id) { var c = cats.get(id); if (!c) return; if (!byCat.has(c)) byCat.set(c, []); byCat.get(c).push(id); });
  byCat.forEach(function (list, c) { if (list.length > MIN_GROUP - 1) groups.push({ category: c, ids: list }); });
  var rows = [];
  groups.forEach(function (g) {
    PATTERNS.forEach(function (p) {
      var row = insightRow(p, measure(p, data[p.key], g.ids), g.category, weekStart, fromDay, toDay);
      if (row) rows.push(row);
    });
  });
  var written = 0;
  if (rows.length) {
    var w = await sb.from(INSIGHTS_TABLE).upsert(rows, { onConflict: "week_start,pattern_key,category", ignoreDuplicates: true }).select("id");
    if (w.error) throw new Error("insights: " + w.error.message);
    written = (w.data || []).length;
  }
  return { week_start: weekStart, members: ids.length, groups: groups.length, insights: rows.length, written: written };
}

var collectiveRunning = false;
async function collectiveTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (env.ENABLE_COLLECTIVE !== "true") return { skipped: "disabled" };
  if (collectiveRunning) { say.log("[Collective] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  collectiveRunning = true;
  try {
    var day = MONEY.dayIn(deps.now || new Date());
    var claimed = await MONEY.claimJobDay({ supabase: deps.supabase, jobName: JOB_NAME, day: day, nowIso: deps.nowIso, log: say });
    if (!claimed) { say.log("[Collective] Tick skipped — " + JOB_NAME + " already claimed for " + day); return { skipped: "claimed" }; }
    try {
      var summary = await runCollectivePass(deps);
      await MONEY.finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, nowIso: deps.nowIso, log: say });
      return summary;
    } catch (passErr) {
      var message = passErr && (passErr.message || String(passErr));
      say.error("[Collective] Pass error:", message);
      await MONEY.finishJobRun({ supabase: deps.supabase, jobName: JOB_NAME, errorMessage: message, nowIso: deps.nowIso, log: say });
      return { error: message };
    }
  } catch (err) {
    say.error("[Collective] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    collectiveRunning = false;
  }
}

/* ── for the routes ───────────────────────────────────────────────────────── */
function evidenceLine(row) {
  var e = row && row.evidence && typeof row.evidence === "object" ? row.evidence : {};
  var where = row.category ? "in " + row.category : "across BizForce";
  var span = e.from && e.to ? ", " + dayLabel(e.from) + " to " + dayLabel(e.to) : "";
  return "From " + Number(row.member_count) + " members " + where + span;
}
function dayLabel(iso) {
  var d = new Date(String(iso).slice(0, 10) + "T12:00:00Z");
  return isNaN(d.getTime()) ? "" : d.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
}
async function memberCategory(sb, userId) {
  var r = await sb.from("business_profiles").select("industry, business_type").eq("user_id", userId).maybeSingle();
  if (r.error) throw r.error;
  return categoryOf(r.data);
}
/* The insights the member may see this week: their category's and the all-category ones. Throws on a failed read. */
async function visibleInsights(sb, userId, nowMs) {
  var weekStart = MONEY.weekStartOf(new Date(nowMs));
  var cat = await memberCategory(sb, userId);
  var q = sb.from(INSIGHTS_TABLE).select("id, week_start, pattern_key, category, agent_type, title, body, member_count, evidence, created_at")
    .eq("week_start", weekStart).order("created_at", { ascending: true }).limit(50);
  var r = await q;
  if (r.error) throw r.error;
  return (r.data || []).filter(function (row) {
    return row && Number(row.member_count) > MIN_GROUP - 1 && (row.category === null || (cat !== null && row.category === cat));
  });
}
async function listForMember({ supabase, userId, now }) {
  var nowMs = now ? new Date(now).getTime() : Date.now();
  var rows = await visibleInsights(supabase, userId, nowMs);
  var choices = new Map();
  if (rows.length) {
    var c = await supabase.from(CHOICES_TABLE).select("insight_id, choice, lesson_id").eq("user_id", userId).in("insight_id", rows.map(function (x) { return x.id; }));
    if (c.error) throw c.error;
    (c.data || []).forEach(function (x) { choices.set(x.insight_id, x); });
  }
  var out = rows.filter(function (row) { var ch = choices.get(row.id); return !ch || ch.choice !== "hidden"; }).map(function (row) {
    var ch = choices.get(row.id);
    return { id: row.id, title: row.title, body: row.body, agent_type: row.agent_type, member_count: Number(row.member_count),
      category: row.category, evidence_line: evidenceLine(row), applied: !!(ch && ch.choice === "applied"), lesson_id: ch && ch.lesson_id ? ch.lesson_id : null };
  });
  return { available: true, week_start: MONEY.weekStartOf(new Date(nowMs)), insights: out };
}
async function findVisible(supabase, userId, id, nowMs) {
  if (!UUID.test(String(id || ""))) return null;
  var rows = await visibleInsights(supabase, userId, nowMs);
  for (var i = 0; i < rows.length; i++) if (rows[i].id === id) return rows[i];
  return null;
}
/* POST /api/collective/:id/apply. {status:404} when the insight is not one this member can see this week, {status:409}
   when the member hid it; else one applied lesson (made once; a second Apply answers the same lesson). */
async function applyInsight({ supabase, userId, id, now }) {
  var nowMs = now ? new Date(now).getTime() : Date.now();
  var row = await findVisible(supabase, userId, id, nowMs);
  if (!row) return { status: 404 };
  var c = await supabase.from(CHOICES_TABLE).select("choice, lesson_id").eq("user_id", userId).eq("insight_id", id).maybeSingle();
  if (c.error) throw c.error;
  if (c.data && c.data.choice === "hidden") return { status: 409 };
  if (c.data && c.data.choice === "applied" && c.data.lesson_id) return { status: 200, lesson_id: c.data.lesson_id, already: true };
  var stamp = new Date(nowMs).toISOString();
  var evidence = Object.assign({}, row.evidence && typeof row.evidence === "object" ? row.evidence : {},
    { source: "collective", insight_id: row.id, pattern_key: row.pattern_key, member_count: Number(row.member_count), category: row.category || null });
  var l = await supabase.from(LESSONS_TABLE).insert({
    user_id: userId, agent_type: row.agent_type, title: row.title, body: row.body, evidence: evidence,
    sample_size: Number(row.member_count), status: "applied", applied_at: stamp, created_at: stamp, updated_at: stamp
  }).select("id").single();
  if (l.error) throw l.error;
  var w = await supabase.from(CHOICES_TABLE).upsert({ user_id: userId, insight_id: id, choice: "applied", lesson_id: l.data.id, created_at: stamp }, { onConflict: "user_id,insight_id" });
  if (w.error) throw w.error;
  return { status: 200, lesson_id: l.data.id };
}
/* POST /api/collective/:id/hide. {status:404} as above; else the member's choice is "hidden". */
async function hideInsight({ supabase, userId, id, now }) {
  var nowMs = now ? new Date(now).getTime() : Date.now();
  var row = await findVisible(supabase, userId, id, nowMs);
  if (!row) return { status: 404 };
  var w = await supabase.from(CHOICES_TABLE).upsert({ user_id: userId, insight_id: id, choice: "hidden", created_at: new Date(nowMs).toISOString() }, { onConflict: "user_id,insight_id" });
  if (w.error) throw w.error;
  return { status: 200 };
}

module.exports = {
  JOB_NAME, INSIGHTS_TABLE, CHOICES_TABLE, MIN_GROUP, MIN_LIFT, WINDOW_DAYS, SHORT_VIDEO_S, DETAILED_WORDS, FAST_REPLY_MS,
  PATTERNS, NOT_MEASURABLE, categoryOf, itemCount, words, measure, insightRow, countedMembers, readBundles, readVideos,
  readListings, readReplies, runCollectivePass, collectiveTick, evidenceLine, listForMember, applyInsight, hideInsight
};
