/* lib/freedom.js - SB 2026-12-21: the freedom number and the goal ledger. BEFORE: no such module; MONEY NOW read a gap
   from business_profiles.revenue_goal only.

   EVERY NUMBER IS MEASURED OR NULL. Nothing here estimates.
     now_cents        the member's USD store orders (store_order_summaries: Shopify, WooCommerce, Etsy) over the last 30
                      days, in cents. NULL when the member has no store connected (nothing to measure), or when any order
                      in the window has no USD total (the sum would be incomplete).
                      BizForce Market orders are BizCash (BFC), not dollars, and are never added to a dollar figure.
                      revenue_events is what members pay BizForce (Stripe), not what they earn, and is not read here.
     gap_cents        freedom minus now, never below 0; null unless both are known.
     avg_order_cents  now / the number of those orders; null with no orders.
     orders_needed    ceil(gap / avg); per_day ceil(orders_needed / 30).
     visitors_needed, conversion   always null: no per-member visitor count is measured anywhere in BizForce (recon SB
                      0b), so the page hides the visitors row. They are never estimated.
   Reads THROW on a failed read (the routes answer 500); a missing 235 table reads as "not available just now".
   Injected helpers only: this file never requires server.js. */
"use strict";
var DateTime = require("luxon").DateTime;

var FREEDOM_TABLE = "member_freedom";
var GOALS_TABLE = "member_goals";
var MAX_ACTIVE_GOALS = 25;
var FREEDOM_MAX_CENTS = 100000000000;   // $1,000,000,000 a month: a typo guard, not a judgement
var WINDOW_DAYS = 30;
var DEFAULT_TZ = "America/Los_Angeles";
var MARKET_SOLD = ["paid", "shipped", "delivered", "picked_up", "done", "completed"];
var GOAL_UNITS = ["usd_month", "usd", "count"];
var GOAL_SOURCES = ["manual", "revenue_month", "orders_count", "listing_revenue"];
var GOAL_STATUSES = ["active", "done", "archived"];
var MISSING_TABLE = /42P01|PGRST205|does not exist|could not find the table/i;

function missingTable(err) {
  return !!err && MISSING_TABLE.test(String((err.code || "") + " " + (err.message || "")));
}
function fail(what, err) {
  var e = new Error(what + " could not be read: " + String((err && err.message) || err));
  e.missingTable = missingTable(err);
  return e;
}
function zone(tz) {
  return (typeof tz === "string" && DateTime.now().setZone(tz).isValid) ? tz : DEFAULT_TZ;
}
function sinceIso(now, days) {
  return new Date(now - days * 86400000).toISOString();
}

/* ── measured reads ─────────────────────────────────────────────────────── */
async function readFreedomCents(supabase, userId) {
  var r = await supabase.from(FREEDOM_TABLE).select("freedom_cents").eq("user_id", userId).maybeSingle();
  if (r.error) throw fail("member_freedom", r.error);
  var c = r.data ? Number(r.data.freedom_cents) : null;
  return Number.isFinite(c) && c > 0 ? c : null;
}
async function storeConnected(supabase, userId) {
  var r = await supabase.from("member_store_connections").select("id").eq("user_id", userId).limit(1);
  if (r.error) throw fail("member_store_connections", r.error);
  return (r.data || []).length > 0;
}
/* USD store orders since `from` (ISO). { measured, orders:[{cents, at}], unpriced } */
async function readStoreOrders(supabase, userId, fromIso) {
  var connected = await storeConnected(supabase, userId);
  if (!connected) return { measured: false, reason: "no store is connected", orders: [], unpriced: 0 };
  var r = await supabase.from("store_order_summaries").select("total, currency, ordered_at, platform")
    .eq("user_id", userId).gte("ordered_at", fromIso).order("ordered_at", { ascending: false }).limit(5000);
  if (r.error) throw fail("store_order_summaries", r.error);
  var orders = [], unpriced = 0;
  (r.data || []).forEach(function (o) {
    var t = Number(o.total);
    if (o.currency === "USD" && o.total !== null && Number.isFinite(t) && t >= 0) orders.push({ cents: Math.round(t * 100), at: o.ordered_at, platform: o.platform });
    else unpriced++;
  });
  return { measured: true, orders: orders, unpriced: unpriced };
}
/* BizForce Market sales (BFC) since `from`. */
async function readMarketSales(supabase, userId, fromIso) {
  var r = await supabase.from("marketplace_orders").select("listing_id, amount_bfc, amount_usd, status, created_at")
    .eq("seller_id", userId).gte("created_at", fromIso).order("created_at", { ascending: false }).limit(5000);
  if (r.error) throw fail("marketplace_orders", r.error);
  return (r.data || []).filter(function (o) { return MARKET_SOLD.indexOf(o.status) !== -1; });
}

/* ── the freedom arithmetic (pure) ──────────────────────────────────────── */
function computeFreedom(o) {
  var freedom = (o && Number.isFinite(o.freedomCents) && o.freedomCents > 0) ? o.freedomCents : null;
  var store = o && o.store;
  var nowCents = null, count = null;
  if (store && store.measured && !(store.unpriced > 0)) {
    nowCents = store.orders.reduce(function (n, x) { return n + x.cents; }, 0);
    count = store.orders.length;
  }
  var gap = (freedom !== null && nowCents !== null) ? Math.max(0, freedom - nowCents) : null;
  var percent = (freedom !== null && nowCents !== null) ? Math.min(100, Math.round(nowCents * 100 / freedom)) : null;
  var avg = (nowCents !== null && count > 0) ? Math.round(nowCents / count) : null;
  var ordersNeeded = (gap !== null && avg !== null && avg > 0) ? Math.ceil(gap / avg) : null;
  var perDay = ordersNeeded !== null ? Math.ceil(ordersNeeded / WINDOW_DAYS) : null;
  return {
    freedom_cents: freedom, now_cents: nowCents, gap_cents: gap, percent: percent,
    means: { orders_needed: ordersNeeded, per_day: perDay, visitors_needed: null, avg_order_cents: avg, conversion: null },
    measured_orders: count
  };
}

/* ── goals ──────────────────────────────────────────────────────────────── */
function monthStartIso(now, tz) {
  return DateTime.fromMillis(now, { zone: zone(tz) }).startOf("month").toUTC().toISO();
}
/* The goal's progress in its own unit from measured rows, or null. measured = { store (since created), monthStore,
   market (since created) }, each as the reads above give them. */
function goalProgress(goal, measured) {
  var src = goal.source;
  if (src === "manual") {
    var mp = goal.manual_progress === null || goal.manual_progress === undefined ? null : Number(goal.manual_progress);
    return Number.isFinite(mp) ? mp : null;
  }
  if (src === "revenue_month") {
    if (goal.unit === "count") return null;
    var m = measured.monthStore;
    if (!m || !m.measured || m.unpriced > 0) return null;
    return m.orders.reduce(function (n, x) { return n + x.cents; }, 0) / 100;
  }
  if (src === "orders_count") {
    if (goal.unit !== "count") return null;
    var s = measured.store;
    var storeCount = (s && s.measured) ? s.orders.length + (s.unpriced || 0) : 0;
    return storeCount + (measured.market || []).length;
  }
  if (src === "listing_revenue") {
    var sold = (measured.market || []).filter(function (o) { return String(o.listing_id) === String(goal.source_ref || ""); });
    if (goal.unit === "count") return sold.length;
    if (sold.some(function (o) { return o.amount_usd === null || o.amount_usd === undefined; })) return null;   // sold in BizCash: not dollars
    return sold.reduce(function (n, o) { return n + Number(o.amount_usd); }, 0);
  }
  return null;
}
/* "on" (ON PACE), "behind" (BEHIND) or null (no deadline, or no progress). */
function goalPace(goal, progress, now) {
  if (!goal.deadline || progress === null || progress === undefined) return null;
  var target = Number(goal.target_value);
  if (!(target > 0)) return null;
  var start = Date.parse(goal.created_at);
  var end = Date.parse(goal.deadline + "T23:59:59Z");
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  var share = end > start ? Math.min(1, Math.max(0, (now - start) / (end - start))) : 1;
  return (progress / target) >= share ? "on" : "behind";
}
function shapeGoal(goal, progress, now) {
  var target = Number(goal.target_value);
  return {
    id: goal.id, title: goal.title, target_value: target, unit: goal.unit, deadline: goal.deadline || null,
    source: goal.source, source_ref: goal.source_ref || null, status: goal.status,
    progress: progress, percent: (progress !== null && target > 0) ? Math.min(100, Math.round(progress * 100 / target)) : null,
    pace: goalPace(goal, progress, now), created_at: goal.created_at
  };
}
async function readGoals(supabase, userId, statuses) {
  var r = await supabase.from(GOALS_TABLE).select("id, title, target_value, unit, deadline, source, source_ref, manual_progress, status, created_at, updated_at")
    .eq("user_id", userId).in("status", statuses || ["active", "done"]).order("created_at", { ascending: true }).limit(100);
  if (r.error) throw fail("member_goals", r.error);
  return r.data || [];
}
/* Each goal with its measured progress and pace. One read per source, not per goal. */
async function goalsWithProgress(o) {
  var goals = await readGoals(o.supabase, o.userId, o.statuses);
  if (!goals.length) return [];
  var oldest = goals.reduce(function (a, g) { return g.created_at < a ? g.created_at : a; }, goals[0].created_at);
  var needStore = goals.some(function (g) { return g.source === "orders_count"; });
  var needMonth = goals.some(function (g) { return g.source === "revenue_month"; });
  var needMarket = goals.some(function (g) { return g.source === "orders_count" || g.source === "listing_revenue"; });
  var store = needStore ? await readStoreOrders(o.supabase, o.userId, oldest) : null;
  var monthStore = needMonth ? await readStoreOrders(o.supabase, o.userId, monthStartIso(o.now, o.tz)) : null;
  var market = needMarket ? await readMarketSales(o.supabase, o.userId, oldest) : [];
  return goals.map(function (g) {
    var since = function (rowAt) { return String(rowAt) >= String(g.created_at); };
    var mine = {
      monthStore: monthStore,
      store: store ? { measured: store.measured, orders: store.orders.filter(function (x) { return since(x.at); }), unpriced: store.unpriced } : null,
      market: market.filter(function (x) { return since(x.created_at); })
    };
    return shapeGoal(g, goalProgress(g, mine), o.now);
  });
}

/* GET /api/freedom */
async function getFreedom(o) {
  var now = typeof o.now === "number" ? o.now : Date.now();
  var freedomCents = await readFreedomCents(o.supabase, o.userId);
  var store = await readStoreOrders(o.supabase, o.userId, sinceIso(now, WINDOW_DAYS));
  var out = computeFreedom({ freedomCents: freedomCents, store: store });
  out.goals = await goalsWithProgress({ supabase: o.supabase, userId: o.userId, now: now, tz: o.tz });
  out.now_reason = out.now_cents === null ? (store.measured ? "an order in the last 30 days has no dollar total" : store.reason) : null;
  return out;
}

/* ── validation (strict) ────────────────────────────────────────────────── */
function validFreedomCents(v) {
  return typeof v === "number" && Number.isInteger(v) && v > 0 && v <= FREEDOM_MAX_CENTS;
}
function cleanTitle(t) {
  if (typeof t !== "string") return null;
  var s = t.replace(/\s+/g, " ").trim();
  return s.length >= 1 && s.length <= 120 ? s : null;
}
function validDate(d) {
  if (d === null || d === undefined || d === "") return { ok: true, value: null };
  if (typeof d !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(d)) return { ok: false };
  var dt = DateTime.fromISO(d, { zone: "UTC" });
  return dt.isValid && dt.toISODate() === d ? { ok: true, value: d } : { ok: false };
}
function validAmount(v) {
  return typeof v === "number" && Number.isFinite(v) && v > 0 && v < 1e12 && Math.round(v * 100) === v * 100;
}
/* { ok, row } or { ok:false, error }. partial for PUT. */
function validateGoal(body, partial) {
  var b = body || {}, row = {};
  if (!partial || b.title !== undefined) { var t = cleanTitle(b.title); if (!t) return { ok: false, error: "A goal needs a title of 1 to 120 characters." }; row.title = t; }
  if (!partial || b.target_value !== undefined) { if (!validAmount(b.target_value)) return { ok: false, error: "The target must be a number above 0." }; row.target_value = b.target_value; }
  if (!partial || b.unit !== undefined) { if (GOAL_UNITS.indexOf(b.unit) === -1) return { ok: false, error: "The unit must be usd_month, usd or count." }; row.unit = b.unit; }
  if (b.deadline !== undefined) { var d = validDate(b.deadline); if (!d.ok) return { ok: false, error: "The deadline must be a date like 2027-03-31." }; row.deadline = d.value; }
  if (!partial || b.source !== undefined) {
    var src = b.source === undefined ? "manual" : b.source;
    if (GOAL_SOURCES.indexOf(src) === -1) return { ok: false, error: "The source must be manual, revenue_month, orders_count or listing_revenue." };
    row.source = src;
  }
  if (b.source_ref !== undefined) {
    if (b.source_ref !== null && (typeof b.source_ref !== "string" || b.source_ref.length > 100)) return { ok: false, error: "The source reference is too long." };
    row.source_ref = b.source_ref;
  }
  if (b.manual_progress !== undefined) {
    if (b.manual_progress !== null && !(typeof b.manual_progress === "number" && Number.isFinite(b.manual_progress) && b.manual_progress >= 0 && b.manual_progress < 1e12)) return { ok: false, error: "Progress must be a number of 0 or more." };
    row.manual_progress = b.manual_progress;
  }
  if (b.status !== undefined) { if (GOAL_STATUSES.indexOf(b.status) === -1) return { ok: false, error: "The status must be active, done or archived." }; row.status = b.status; }
  if (row.source === "listing_revenue" && !(typeof row.source_ref === "string" && row.source_ref)) return { ok: false, error: "A listing goal needs the listing." };
  return { ok: true, row: row };
}
async function countActiveGoals(supabase, userId) {
  var r = await supabase.from(GOALS_TABLE).select("id").eq("user_id", userId).eq("status", "active").limit(MAX_ACTIVE_GOALS + 1);
  if (r.error) throw fail("member_goals", r.error);
  return (r.data || []).length;
}

module.exports = {
  FREEDOM_TABLE: FREEDOM_TABLE, GOALS_TABLE: GOALS_TABLE, MAX_ACTIVE_GOALS: MAX_ACTIVE_GOALS, WINDOW_DAYS: WINDOW_DAYS,
  MARKET_SOLD: MARKET_SOLD, DEFAULT_TZ: DEFAULT_TZ,
  missingTable: missingTable, readFreedomCents: readFreedomCents, storeConnected: storeConnected,
  readStoreOrders: readStoreOrders, readMarketSales: readMarketSales, readGoals: readGoals,
  computeFreedom: computeFreedom, goalProgress: goalProgress, goalPace: goalPace, shapeGoal: shapeGoal,
  goalsWithProgress: goalsWithProgress, getFreedom: getFreedom, monthStartIso: monthStartIso, sinceIso: sinceIso,
  validFreedomCents: validFreedomCents, validateGoal: validateGoal, countActiveGoals: countActiveGoals, zone: zone
};
