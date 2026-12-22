/* lib/activation.js - ACT 2026-12-22: the Activate BizForce card's progress (GET /api/activation/progress) and step 9's
   "Do it now" (POST /api/activation/agents-on). BEFORE: no such module; SB's lib/council.js readiness() was the only
   setup reader, and it had no steps.

   EVERY STEP IS READ FROM THE MEMBER'S OWN REAL ROWS. A step with no row that proves it is NOT done; nothing is assumed.
     1 profile   business_profiles: business_name AND (offer OR products_services) not blank
     2 store     member_store_connections: a row with status "connected"
     3 socials   any of the seven member social tables with status "connected" (Facebook's "choosing" is not connected)
     4 payments  a user_wallets row (the BizCash wallet; no "active" column exists), BizCash not switched off
                 (member_support.accept_bizcash is not false), AND a saved USD link (PayPal, Cash App, Venmo or Zelle) in
                 member_support.links. Stripe is not available to members and is never required.
     5 product   marketplace_listings (seller_id) with status "active", or profile_products (user_id) with status "active"
     6 post      posts (author_id) with status "published"
     7 email     member_email_connections: a row with status "connected"
     8 goal      a member_freedom row (the money goal, freedom_cents > 0)
     9 agents    agent_autonomy enabled = true for every one of the 18 AGENT_SYSTEM_PROMPTS keys
   STATS: actions_today (ai_tasks created since midnight in the member's zone), leads_week (member_leads in the last 7
   days), revenue_week_cents (USD store orders in the last 7 days, read as lib/freedom.js reads them: null when no store is
   connected or an order has no dollar total). NEXT BEST MOVE: the newest pending Termaximus proposal (or a "later" one
   whose day has come), else null; next_best_move text is not stored anywhere, so it is never invented here.
   CHIPS: from connection_health (any needs/off -> "bad", all healthy -> "ok", nothing checked or anything unknown ->
   "unknown"); payments "ok" only when step 4 is done (no health row exists for payments), otherwise "unknown"; agents
   "ok" at 18 of 18, otherwise "bad". "unknown" is never "ok".
   A FAILED READ THROWS (the route answers 500). ACTIVE: at nine of nine, member_activation.active is set true ONCE (only
   when it was never activated: activated_at is null), through lib/council.js saveActivation. No server flag is read or
   written here. agentsOn writes agent_autonomy for the caller only; approval rules are not touched.
   Injected helpers only: this file never requires server.js. */
"use strict";
var DateTime = require("luxon").DateTime;
var FREEDOM = require("./freedom");
var HEALTH = require("./connectionHealth");
var COUNCIL = require("./council");

var STEP_COUNT = 9;
var USD_LINK_PROVIDERS = ["paypal", "cashapp", "venmo", "zelle"];
var SOCIAL_TABLES = ["member_social_connections", "member_mastodon_connections", "member_youtube_connections",
  "member_tiktok_connections", "member_instagram_connections", "member_facebook_pages", "threads_connections"];
var SOCIAL_SERVICES = ["bluesky", "mastodon", "youtube", "threads"];
var WEEK_MS = 7 * 86400000;
/* The nine steps in the approved order and wording (spec-16a), and the real page each "Do it now" opens. Step 9 has no
   page: its button calls POST /api/activation/agents-on. */
var STEPS = [
  { key: "profile", label: "Business profile", href: "/dashboard.html#businessProfileSection" },
  { key: "store", label: "Connect your store", href: "/store-agent.html#storeConnect" },
  { key: "socials", label: "Connect your socials", href: "/agents/social.html" },
  { key: "payments", label: "Turn on payments", href: "/profile.html#sec-support" },
  { key: "product", label: "Add your first product or listing", href: "/marketplace.html?create=product" },
  { key: "post", label: "Make your first post", href: "/compose.html" },
  { key: "email", label: "Connect your email", href: "/mailbox.html" },
  { key: "goal", label: "Set your money goal", href: "/lessons.html?view=freedom" },
  { key: "agents", label: "Switch on all 18 agents", href: null }
];

function failRead(what, err) {
  var e = new Error(what + " could not be read: " + String((err && err.message) || err));
  e.missingTable = FREEDOM.missingTable(err);
  return e;
}
function blank(v) { return typeof v !== "string" || !v.trim(); }
async function rowsOf(q, what) {
  var r = await q;
  if (r.error) throw failRead(what, r.error);
  return r.data || [];
}

/* ── the nine steps ─────────────────────────────────────────────────────── */
async function stepProfile(db, uid) {
  var r = await db.from("business_profiles").select("business_name, offer, products_services").eq("user_id", uid).maybeSingle();
  if (r.error) throw failRead("business_profiles", r.error);
  var p = r.data;
  return !!p && !blank(p.business_name) && (!blank(p.offer) || !blank(p.products_services));
}
async function connectedIn(db, table, uid) {
  var rows = await rowsOf(db.from(table).select("id").eq("user_id", uid).eq("status", "connected").limit(1), table);
  return rows.length > 0;
}
async function stepSocials(db, uid) {
  for (var i = 0; i < SOCIAL_TABLES.length; i++) if (await connectedIn(db, SOCIAL_TABLES[i], uid)) return true;
  return false;
}
async function stepPayments(db, uid) {
  var wallet = await rowsOf(db.from("user_wallets").select("id").eq("user_id", uid).limit(1), "user_wallets");
  if (!wallet.length) return false;
  var r = await db.from("member_support").select("*").eq("user_id", uid).maybeSingle();
  if (r.error) throw failRead("member_support", r.error);
  if (!r.data || r.data.accept_bizcash === false) return false;
  var links = Array.isArray(r.data.links) ? r.data.links : [];
  return links.some(function (l) { return !!l && USD_LINK_PROVIDERS.indexOf(l.provider) !== -1 && !blank(l.handle); });
}
async function stepProduct(db, uid) {
  var listed = await rowsOf(db.from("marketplace_listings").select("id").eq("seller_id", uid).eq("status", "active").limit(1), "marketplace_listings");
  if (listed.length) return true;
  var own = await rowsOf(db.from("profile_products").select("id").eq("user_id", uid).eq("status", "active").limit(1), "profile_products");
  return own.length > 0;
}
async function stepPost(db, uid) {
  var rows = await rowsOf(db.from("posts").select("id").eq("author_id", uid).eq("status", "published").limit(1), "posts");
  return rows.length > 0;
}
async function stepGoal(db, uid) {
  try { return (await FREEDOM.readFreedomCents(db, uid)) !== null; } catch (err) { throw failRead("member_freedom", err); }
}
/* The enabled agent keys among the 18. */
async function enabledAgents(db, uid, agentKeys) {
  var rows = await rowsOf(db.from("agent_autonomy").select("agent_type, enabled").eq("user_id", uid).limit(100), "agent_autonomy");
  var on = {};
  rows.forEach(function (x) { if (x && x.enabled === true && agentKeys.indexOf(x.agent_type) !== -1) on[x.agent_type] = true; });
  return Object.keys(on);
}

/* ── stats, the next move and the chips ─────────────────────────────────── */
async function stats(db, uid, now, tz) {
  var midnight = DateTime.fromMillis(now, { zone: FREEDOM.zone(tz) }).startOf("day").toUTC().toISO();
  var tasks = await rowsOf(db.from("ai_tasks").select("id").eq("user_id", uid).gte("created_at", midnight).limit(10000), "ai_tasks");
  var weekAgo = new Date(now - WEEK_MS).toISOString();
  var leads = await rowsOf(db.from("member_leads").select("id").eq("user_id", uid).gte("created_at", weekAgo).limit(10000), "member_leads");
  var store;
  try { store = await FREEDOM.readStoreOrders(db, uid, weekAgo); } catch (err) { throw failRead("store orders", err); }
  var revenue = (store.measured && !(store.unpriced > 0)) ? store.orders.reduce(function (n, x) { return n + x.cents; }, 0) : null;
  return { actions_today: tasks.length, leads_week: leads.length, revenue_week_cents: revenue };
}
async function nextMove(db, uid, now) {
  var today = new Date(now).toISOString().slice(0, 10);
  var rows = await rowsOf(db.from("termaximus_proposals").select("id, agent_type, action, details, status, resurface_on, created_at")
    .eq("user_id", uid).in("status", ["pending", "later"]).order("created_at", { ascending: false }).limit(20), "termaximus_proposals");
  var due = rows.filter(function (p) { return p.status === "pending" || (p.status === "later" && p.resurface_on && String(p.resurface_on) <= today); })[0];
  if (!due) return null;
  var d = due.details && typeof due.details === "object" ? due.details : {};
  return { id: due.id, text: String(due.action || ""), why: typeof d.why === "string" && d.why.trim() ? d.why.trim() : null, agent_type: due.agent_type };
}
function groupChip(rows) {
  if (!rows.length) return "unknown";
  if (rows.some(function (r) { return r.status === "needs" || r.status === "off"; })) return "bad";
  return rows.every(function (r) { return r.status === "healthy"; }) ? "ok" : "unknown";
}
async function health(db, uid) {
  var rows = await rowsOf(db.from(HEALTH.TABLE).select("service, status").eq("user_id", uid).limit(100), HEALTH.TABLE);
  var base = function (r) { return String(r.service || "").split(":")[0]; };
  return {
    chips: {
      store: groupChip(rows.filter(function (r) { return base(r) === "store"; })),
      socials: groupChip(rows.filter(function (r) { return SOCIAL_SERVICES.indexOf(base(r)) !== -1; })),
      email: groupChip(rows.filter(function (r) { return base(r) === "email"; }))
    },
    broken: rows.filter(function (r) { return r.status === "needs" || r.status === "off"; }).map(function (r) {
      var spec = HEALTH.serviceOf(r.service) || {};
      return { service: HEALTH.labelOf(r.service), status: r.status, detail: spec.powers || null };
    })
  };
}

/* GET /api/activation/progress. o = { supabase, userId, now, agentKeys }. */
async function progress(o) {
  var db = o.supabase, uid = o.userId, now = typeof o.now === "number" ? o.now : Date.now();
  var keys = o.agentKeys || [];
  var activation;
  try { activation = await COUNCIL.readActivation(db, uid); } catch (err) { throw failRead("member_activation", err); }
  var on = await enabledAgents(db, uid, keys);
  var done = {
    profile: await stepProfile(db, uid),
    store: await connectedIn(db, "member_store_connections", uid),
    socials: await stepSocials(db, uid),
    payments: await stepPayments(db, uid),
    product: await stepProduct(db, uid),
    post: await stepPost(db, uid),
    email: await connectedIn(db, "member_email_connections", uid),
    goal: await stepGoal(db, uid),
    agents: keys.length === 18 && on.length === keys.length
  };
  var steps = STEPS.map(function (s) { return { key: s.key, label: s.label, done: done[s.key] === true, href: s.href }; });
  var doneCount = steps.filter(function (s) { return s.done; }).length;
  if (doneCount === STEP_COUNT && activation.active !== true && !activation.activated_at) {
    var saved = await COUNCIL.saveActivation({ supabase: db, userId: uid, body: { active: true }, now: now });
    activation = saved.body.activation;
  }
  var h = await health(db, uid);
  return {
    steps: steps,
    done_count: doneCount,
    percent: Math.round(doneCount / STEP_COUNT * 100),
    active: activation.active === true,
    agents_on: on.length,
    stats: await stats(db, uid, now, activation.timezone),
    next_best_move: await nextMove(db, uid, now),
    chips: { store: h.chips.store, socials: h.chips.socials, payments: done.payments ? "ok" : "unknown", email: h.chips.email, agents: on.length === 18 ? "ok" : "bad" },
    broken: h.broken
  };
}

/* POST /api/activation/agents-on: the member's own tap. Every one of the 18 keys enabled for the caller only, real
   booleans. Nothing else is written: no approval rule, no other member, no server flag. */
async function agentsOn(o) {
  var keys = o.agentKeys || [];
  if (keys.length !== 18) throw new Error("the agent list is not the 18 agents");
  var stamp = new Date(typeof o.now === "number" ? o.now : Date.now()).toISOString();
  var up = await o.supabase.from("agent_autonomy").upsert(keys.map(function (k) {
    return { user_id: o.userId, agent_type: k, enabled: true, updated_at: stamp };
  }), { onConflict: "user_id,agent_type" }).select("agent_type, enabled");
  if (up.error) throw failRead("agent_autonomy", up.error);
  return (up.data || []).filter(function (x) { return x.enabled === true; }).length;
}

module.exports = {
  STEPS: STEPS, STEP_COUNT: STEP_COUNT, USD_LINK_PROVIDERS: USD_LINK_PROVIDERS, SOCIAL_TABLES: SOCIAL_TABLES,
  progress: progress, agentsOn: agentsOn, groupChip: groupChip
};
