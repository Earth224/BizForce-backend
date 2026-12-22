"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkActivation.js - ACT 2026-12-22, the Activate BizForce card's server
   side. Proves by output, with the real lib/activation.js and the real
   server.js routes lifted into a vm, over a fake database (no network, no
   model call, no web search, no push, no real database):

     S  each of the nine steps is done only from its own real rows, and a
        missing or wrong row is NOT done (never faked as done)
     P  done_count and percent exact (rounded done/9*100)
     M  the stats are measured: actions today in the member's zone, leads in
        7 days, USD store revenue in 7 days (null with no store or an order
        with no dollar total); the next best move is a pending proposal or
        null; the chips are never "ok" when unknown; broken connections listed
     A  at nine of nine member_activation.active is set true ONCE, never for a
        paused member, never below nine; no server flag is read
     G  agents-on: sign-in AND an active plan; exactly the 18 keys enabled for
        the caller only, real booleans, agent_autonomy the only table written
     R  a failed read is a 500 (next(err)), not a guess
     V  PUT /api/goals/:id manual_progress: 0 or more, at most 10x the target

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const crypto = require("crypto");
const H = require("./_p21Harness");
const s = require("./_shared");

const SERVER = "@server.js", ACT = "@lib/activation.js", FREE = "@lib/freedom.js", COUNCIL = "@lib/council.js", HEALTH = "@lib/connectionHealth.js";
const MUTATIONS = {
  "profile-name-only": [[ACT, "return !!p && !blank(p.business_name) && (!blank(p.offer) || !blank(p.products_services));", "return !!p && !blank(p.business_name);"]],
  "connected-any-status": [[ACT, "var rows = await rowsOf(db.from(table).select(\"id\").eq(\"user_id\", uid).eq(\"status\", \"connected\").limit(1), table);", "var rows = await rowsOf(db.from(table).select(\"id\").eq(\"user_id\", uid).limit(1), table);"]],
  "socials-no-instagram": [[ACT, "\"member_tiktok_connections\", \"member_instagram_connections\", \"member_facebook_pages\"", "\"member_tiktok_connections\", \"member_facebook_pages\""]],
  "payments-no-wallet": [[ACT, "  if (!wallet.length) return false;\n", ""]],
  "payments-stripe-counts": [[ACT, "var USD_LINK_PROVIDERS = [\"paypal\", \"cashapp\", \"venmo\", \"zelle\"];", "var USD_LINK_PROVIDERS = [\"paypal\", \"cashapp\", \"venmo\", \"zelle\", \"stripe\"];"]],
  "payments-bizcash-off-ignored": [[ACT, "if (!r.data || r.data.accept_bizcash === false) return false;", "if (!r.data) return false;"]],
  "product-pending-counts": [[ACT, "db.from(\"marketplace_listings\").select(\"id\").eq(\"seller_id\", uid).eq(\"status\", \"active\")", "db.from(\"marketplace_listings\").select(\"id\").eq(\"seller_id\", uid)"]],
  "post-any-status": [[ACT, "db.from(\"posts\").select(\"id\").eq(\"author_id\", uid).eq(\"status\", \"published\")", "db.from(\"posts\").select(\"id\").eq(\"author_id\", uid)"]],
  "agents-17-done": [[ACT, "agents: keys.length === 18 && on.length === keys.length", "agents: on.length >= 17"]],
  "agents-other-member": [[ACT, "db.from(\"agent_autonomy\").select(\"agent_type, enabled\").eq(\"user_id\", uid).limit(100)", "db.from(\"agent_autonomy\").select(\"agent_type, enabled\").limit(100)"]],
  "percent-floor": [[ACT, "percent: Math.round(doneCount / STEP_COUNT * 100),", "percent: Math.floor(doneCount / STEP_COUNT * 100),"]],
  "revenue-unmeasured-zero": [[ACT, "store.orders.reduce(function (n, x) { return n + x.cents; }, 0) : null;", "store.orders.reduce(function (n, x) { return n + x.cents; }, 0) : 0;"]],
  "actions-utc-day": [[ACT, "var midnight = DateTime.fromMillis(now, { zone: FREEDOM.zone(tz) }).startOf(\"day\").toUTC().toISO();", "var midnight = DateTime.fromMillis(now, { zone: \"UTC\" }).startOf(\"day\").toUTC().toISO();"]],
  "leads-all-time": [[ACT, "db.from(\"member_leads\").select(\"id\").eq(\"user_id\", uid).gte(\"created_at\", weekAgo)", "db.from(\"member_leads\").select(\"id\").eq(\"user_id\", uid)"]],
  "chip-unknown-ok": [[ACT, "  if (!rows.length) return \"unknown\";\n", "  if (!rows.length) return \"ok\";\n"]],
  "chip-mixed-ok": [[ACT, "return rows.every(function (r) { return r.status === \"healthy\"; }) ? \"ok\" : \"unknown\";", "return \"ok\";"]],
  "payments-chip-guessed": [[ACT, "payments: done.payments ? \"ok\" : \"unknown\"", "payments: \"ok\""]],
  "nbm-later-undue": [[ACT, "(p.status === \"later\" && p.resurface_on && String(p.resurface_on) <= today)", "p.status === \"later\""]],
  "active-every-time": [[ACT, "if (doneCount === STEP_COUNT && activation.active !== true && !activation.activated_at) {", "if (doneCount === STEP_COUNT && activation.active !== true) {"]],
  "active-at-eight": [[ACT, "if (doneCount === STEP_COUNT && activation.active !== true", "if (doneCount >= STEP_COUNT - 1 && activation.active !== true"]],
  "failed-read-guessed": [[ACT, "  if (r.error) throw failRead(what, r.error);\n  return r.data || [];", "  return r.data || [];"]],
  "agents-on-text-bool": [[ACT, "return { user_id: o.userId, agent_type: k, enabled: true, updated_at: stamp };", "return { user_id: o.userId, agent_type: k, enabled: \"true\", updated_at: stamp };"]],
  "agents-on-any-list": [[ACT, "  if (keys.length !== 18) throw new Error(\"the agent list is not the 18 agents\");\n", ""]],
  "agents-on-no-plan": [[SERVER, "app.post(\"/api/activation/agents-on\", requireAuth, requireActiveSubscription, async function", "app.post(\"/api/activation/agents-on\", requireAuth, async function"]],
  "manual-cap-removed": [[SERVER, "      if (!(patch.row.manual_progress <= targetFor * 10)) return res.status(400)", "      if (false) return res.status(400)"]],
  "manual-cap-stored-target-ignored": [[SERVER, "        targetFor = Number(goalNow.data.target_value);", "        targetFor = Infinity;"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, ACT, FREE, COUNCIL, HEALTH]);
const { FILES, check, finish, libRequire, J } = T;
const SRC = FILES[SERVER];
const ACTIVATION = libRequire("./lib/activation");

/* ── a fake database: filters, order, limit, upsert on conflict; fail(q) injects an error ── */
function fakeDb(seed, fail) {
  const tables = {};
  Object.keys(seed || {}).forEach(t => { tables[t] = seed[t].map(r => JSON.parse(JSON.stringify(r))); });
  const log = [];
  const copy = r => JSON.parse(JSON.stringify(r));
  const keep = (q, row) => q.filters.every(([op, col, val]) => {
    const v = row[col];
    if (op === "eq") return v === val;
    if (op === "in") return val.indexOf(v) !== -1;
    if (op === "gte") return v != null && String(v) >= String(val);
    if (op === "lte") return v != null && String(v) <= String(val);
    return true;
  });
  function answer(q) {
    log.push(q);
    const injected = fail && fail(q);
    if (injected) return Promise.resolve({ data: null, error: injected });
    const rows = tables[q.table] || (tables[q.table] = []);
    if (q.op === "upsert" || q.op === "insert") {
      const conflict = q.writeOpts && q.writeOpts.onConflict ? q.writeOpts.onConflict.split(",").map(x => x.trim()) : null;
      const out = [];
      for (const p of [].concat(q.payload)) {
        const same = conflict ? rows.find(r => conflict.every(k => r[k] === p[k])) : null;
        if (same) { Object.assign(same, copy(p)); out.push(copy(same)); continue; }
        const fresh = Object.assign({ id: crypto.randomUUID() }, copy(p));
        rows.push(fresh); out.push(copy(fresh));
      }
      return Promise.resolve({ data: q.single ? out[0] : out, error: null });
    }
    if (q.op === "update") {
      const hit = rows.filter(r => keep(q, r));
      hit.forEach(r => Object.assign(r, copy(q.payload)));
      return Promise.resolve({ data: q.single ? (hit[0] ? copy(hit[0]) : null) : hit.map(copy), error: null });
    }
    let hits = rows.filter(r => keep(q, r));
    const order = q.mods.find(m => m[0] === "order");
    if (order) hits = hits.slice().sort((a, b) => (a[order[1]] < b[order[1]] ? -1 : a[order[1]] > b[order[1]] ? 1 : 0) * (order[2] && order[2].ascending === false ? -1 : 1));
    const limit = q.mods.find(m => m[0] === "limit"); if (limit) hits = hits.slice(0, limit[1]);
    const copies = hits.map(copy);
    if (q.single) {
      if (copies.length > 1) return Promise.resolve({ data: null, error: { message: "multiple rows" } });
      if (!copies.length && q.single === "single") return Promise.resolve({ data: null, error: { code: "PGRST116", message: "no rows" } });
      return Promise.resolve({ data: copies[0] || null, error: null });
    }
    return Promise.resolve({ data: copies, error: null });
  }
  function from(table) {
    const q = { table, op: "select", payload: null, writeOpts: null, filters: [], mods: [], single: false };
    const b = {
      select() { return b; },
      insert(p, o) { q.op = "insert"; q.payload = p; q.writeOpts = o || null; return b; },
      upsert(p, o) { q.op = "upsert"; q.payload = p; q.writeOpts = o || null; return b; },
      update(p) { q.op = "update"; q.payload = p; return b; },
      single() { q.single = "single"; return answer(q); }, maybeSingle() { q.single = "maybe"; return answer(q); },
      then(res, rej) { return answer(q).then(res, rej); }
    };
    ["eq", "in", "gte", "lte"].forEach(op => { b[op] = function (col, val) { q.filters.push([op, col, val]); return b; }; });
    ["order", "limit"].forEach(op => { b[op] = function () { q.mods.push([op].concat([].slice.call(arguments))); return b; }; });
    return b;
  }
  return { tables, log, client: { from } };
}
const writesOf = db => db.log.filter(q => q.op !== "select");

/* ── the worlds ── */
const ME = "11111111-1111-4111-8111-111111111111", OTHER = "dddddddd-0000-4000-8000-000000000004";
const NOW = Date.parse("2026-12-21T20:00:00.000Z");   // 12:00 in America/Los_Angeles
const KEYS = (() => {
  const at = SRC.indexOf("const AGENT_SYSTEM_PROMPTS = {"), end = SRC.indexOf("\n};", at);
  return (SRC.slice(at, end).match(/^  ([a-z_]+): /gm) || []).map(x => x.trim().replace(/:$/, ""));
})();
const allAgents = uid => KEYS.map(k => ({ user_id: uid, agent_type: k, enabled: true }));
const iso = ms => new Date(ms).toISOString();
function fullWorld() {
  return {
    business_profiles: [{ user_id: ME, business_name: "Acme Herbs", offer: "Herbal tea", products_services: null }],
    member_store_connections: [{ id: "s1", user_id: ME, platform: "shopify", status: "connected" }],
    member_instagram_connections: [{ id: "i1", user_id: ME, status: "connected" }],
    user_wallets: [{ id: "w1", user_id: ME, balance: 5 }],
    member_support: [{ user_id: ME, links: [{ provider: "cashapp", handle: "$acme" }], accept_bizcash: true }],
    marketplace_listings: [{ id: "l1", seller_id: ME, status: "active" }],
    posts: [{ id: "p1", author_id: ME, status: "published" }],
    member_email_connections: [{ id: "e1", user_id: ME, status: "connected" }],
    member_freedom: [{ user_id: ME, freedom_cents: 620000 }],
    agent_autonomy: allAgents(ME)
  };
}
const without = (w, key, value) => { const c = JSON.parse(JSON.stringify(w)); c[key] = value; return c; };
async function progressOf(world, fail, now) {
  const db = fakeDb(world, fail);
  let out = null, err = null;
  try { out = await ACTIVATION.progress({ supabase: db.client, userId: ME, now: now || NOW, agentKeys: KEYS }); } catch (e) { err = e; }
  return { db, out, err };
}
const stepOf = (r, key) => r.out && r.out.steps.find(x => x.key === key);

/* ── the routes, lifted ── */
const STUBS = { AGENT_SYSTEM_PROMPTS: Object.fromEntries(KEYS.map(k => [k, "x"])) };
function routeWith(method, p, db) {
  return H.route(SRC, method, p, Object.assign({ supabase: db.client }, STUBS), libRequire);
}

(async function main() {
  check("K1. AGENT_SYSTEM_PROMPTS has the 18 agents", KEYS.length === 18 && new Set(KEYS).size === 18, J(KEYS));

  // S: every step from its own rows
  let r = await progressOf(fullWorld());
  check("S0. all nine sources present: nine of nine, in the approved order and wording",
    !!r.out && r.out.done_count === 9 && J(r.out.steps.map(x => x.label)) === J(["Business profile", "Connect your store", "Connect your socials", "Turn on payments",
      "Add your first product or listing", "Make your first post", "Connect your email", "Set your money goal", "Switch on all 18 agents"]) && r.out.steps.every(x => x.done === true), J(r.out || r.err && r.err.message));
  check("S0b. each Do it now opens a real page (step 9 calls the route instead)", !!r.out && J(r.out.steps.map(x => x.href)) === J(["/dashboard.html#businessProfileSection", "/store-agent.html#storeConnect",
    "/agents/social.html", "/profile.html#sec-support", "/marketplace.html?create=product", "/compose.html", "/mailbox.html", "/lessons.html?view=freedom", null]), J(r.out && r.out.steps.map(x => x.href)));
  r = await progressOf({});
  check("S1. nothing saved: no step is done, none faked", !!r.out && r.out.done_count === 0 && r.out.percent === 0 && r.out.steps.every(x => x.done === false), J(r.out || r.err && r.err.message));

  const notDone = async (name, world, key) => { const x = await progressOf(world); check(name, !!x.out && stepOf(x, key).done === false && x.out.done_count === 8, J(x.out ? x.out.steps.filter(z => !z.done).map(z => z.key) : x.err && x.err.message)); };
  await notDone("S2. a business name without what they sell is not done", without(fullWorld(), "business_profiles", [{ user_id: ME, business_name: "Acme", offer: " ", products_services: "" }]), "profile");
  const sp = await progressOf(without(fullWorld(), "business_profiles", [{ user_id: ME, business_name: "Acme", offer: null, products_services: "Teas" }]));
  check("S2b. products_services counts as what they sell", !!sp.out && stepOf(sp, "profile").done === true, J(sp.out && stepOf(sp, "profile")));
  await notDone("S3. a store that needs reconnecting is not connected", without(fullWorld(), "member_store_connections", [{ id: "s1", user_id: ME, platform: "shopify", status: "needs_reconnect" }]), "store");
  await notDone("S4. Facebook mid-choice is not a connected social", Object.assign(without(fullWorld(), "member_instagram_connections", []), { member_facebook_pages: [{ id: "f1", user_id: ME, status: "choosing" }] }), "socials");
  for (const t of ["member_social_connections", "member_mastodon_connections", "member_youtube_connections", "member_tiktok_connections", "member_instagram_connections", "member_facebook_pages", "threads_connections"]) {
    const w = without(fullWorld(), "member_instagram_connections", []); w[t] = [{ id: "x", user_id: ME, status: "connected" }];
    const x = await progressOf(w);
    check("S4b. a connected " + t + " row is a connected social", !!x.out && stepOf(x, "socials").done === true, J(x.out && stepOf(x, "socials")));
  }
  await notDone("S5. no BizCash wallet: payments not done", without(fullWorld(), "user_wallets", []), "payments");
  await notDone("S5b. a Stripe link alone is not a USD payment link (Stripe never required, never counted)", without(fullWorld(), "member_support", [{ user_id: ME, links: [{ provider: "stripe", handle: "acme" }], accept_bizcash: true }]), "payments");
  await notDone("S5c. BizCash switched off: payments not done", without(fullWorld(), "member_support", [{ user_id: ME, links: [{ provider: "paypal", handle: "acme" }], accept_bizcash: false }]), "payments");
  await notDone("S5d. no saved support row: payments not done", without(fullWorld(), "member_support", []), "payments");
  for (const pv of ["paypal", "cashapp", "venmo", "zelle"]) {
    const x = await progressOf(without(fullWorld(), "member_support", [{ user_id: ME, links: [{ provider: pv, handle: "acme" }] }]));
    check("S5e. a saved " + pv + " link with the wallet is payments on", !!x.out && stepOf(x, "payments").done === true, J(x.out && stepOf(x, "payments")));
  }
  await notDone("S6. a listing held for review is not live", without(fullWorld(), "marketplace_listings", [{ id: "l1", seller_id: ME, status: "pending" }]), "product");
  const pp = await progressOf(Object.assign(without(fullWorld(), "marketplace_listings", []), { profile_products: [{ id: "pp", user_id: ME, status: "active" }] }));
  check("S6b. an active profile product counts", !!pp.out && stepOf(pp, "product").done === true, J(pp.out && stepOf(pp, "product")));
  await notDone("S6c. another member's listing is not mine", without(fullWorld(), "marketplace_listings", [{ id: "l1", seller_id: OTHER, status: "active" }]), "product");
  await notDone("S7. a pending post is not a first post", without(fullWorld(), "posts", [{ id: "p1", author_id: ME, status: "pending" }]), "post");
  await notDone("S8. a disconnected mailbox is not connected", without(fullWorld(), "member_email_connections", [{ id: "e1", user_id: ME, status: "disconnected" }]), "email");
  await notDone("S9. no money goal: not done", without(fullWorld(), "member_freedom", []), "goal");
  await notDone("S10. 17 of 18 agents on is not all 18", without(fullWorld(), "agent_autonomy", allAgents(ME).slice(1)), "agents");
  await notDone("S10b. another member's 18 agents are not mine", without(fullWorld(), "agent_autonomy", allAgents(OTHER).concat(allAgents(ME).slice(2))), "agents");
  const dis = allAgents(ME); dis[3].enabled = false;
  await notDone("S10c. a row that is off is off", without(fullWorld(), "agent_autonomy", dis), "agents");

  // P: counts and percent
  const four = { business_profiles: fullWorld().business_profiles, member_store_connections: fullWorld().member_store_connections, posts: fullWorld().posts, member_freedom: fullWorld().member_freedom };
  r = await progressOf(four);
  check("P1. four of nine is 44 percent", !!r.out && r.out.done_count === 4 && r.out.percent === 44, J(r.out && [r.out.done_count, r.out.percent]));
  r = await progressOf(Object.assign({}, four, { member_email_connections: fullWorld().member_email_connections }));
  check("P2. five of nine is 56 percent (rounded, not floored)", !!r.out && r.out.done_count === 5 && r.out.percent === 56, J(r.out && [r.out.done_count, r.out.percent]));
  r = await progressOf(without(fullWorld(), "agent_autonomy", allAgents(ME).slice(0, 7)));
  check("P3. agents_on counts the enabled ones of 18", !!r.out && r.out.agents_on === 7 && r.out.chips.agents === "bad", J(r.out && [r.out.agents_on, r.out.chips.agents]));

  // M: stats
  const statsWorld = Object.assign(fullWorld(), {
    ai_tasks: [{ id: "t1", user_id: ME, created_at: "2026-12-21T09:00:00.000Z" }, { id: "t2", user_id: ME, created_at: "2026-12-21T19:00:00.000Z" },
      { id: "t3", user_id: ME, created_at: "2026-12-21T07:00:00.000Z" }, { id: "t4", user_id: OTHER, created_at: "2026-12-21T19:00:00.000Z" }],
    member_leads: [{ id: "a", user_id: ME, created_at: iso(NOW - 2 * 86400000) }, { id: "b", user_id: ME, created_at: iso(NOW - 8 * 86400000) }, { id: "c", user_id: OTHER, created_at: iso(NOW - 86400000) }],
    store_order_summaries: [{ user_id: ME, total: 12.5, currency: "USD", ordered_at: iso(NOW - 86400000) }, { user_id: ME, total: 30, currency: "USD", ordered_at: iso(NOW - 3 * 86400000) },
      { user_id: ME, total: 99, currency: "USD", ordered_at: iso(NOW - 9 * 86400000) }, { user_id: OTHER, total: 500, currency: "USD", ordered_at: iso(NOW - 86400000) }]
  });
  r = await progressOf(statsWorld);
  check("M1. actions today: since midnight in the member's zone (01:00 and 11:00 LA, not 23:00 the night before), mine only", !!r.out && r.out.stats.actions_today === 2, J(r.out && r.out.stats));
  check("M2. leads found: the last 7 days, mine only", !!r.out && r.out.stats.leads_week === 1, J(r.out && r.out.stats));
  check("M3. revenue this week: my USD store orders in 7 days, in cents", !!r.out && r.out.stats.revenue_week_cents === 4250, J(r.out && r.out.stats));
  r = await progressOf(without(statsWorld, "member_store_connections", []));
  check("M4. no store connected: revenue is null (unknown), never 0", !!r.out && r.out.stats.revenue_week_cents === null, J(r.out && r.out.stats));
  r = await progressOf(Object.assign({}, statsWorld, { store_order_summaries: statsWorld.store_order_summaries.concat([{ user_id: ME, total: 7, currency: "EUR", ordered_at: iso(NOW - 86400000) }]) }));
  check("M5. an order with no dollar total: revenue is null, not a partial sum", !!r.out && r.out.stats.revenue_week_cents === null, J(r.out && r.out.stats));

  // next best move
  const props = [{ id: "n1", user_id: ME, agent_type: "content", action: "Post the new mug video at 6 PM", details: { why: "Your audience peaks then." }, status: "pending", created_at: "2026-12-20T10:00:00Z" },
    { id: "n2", user_id: ME, agent_type: "sales", action: "Older", details: {}, status: "pending", created_at: "2026-12-19T10:00:00Z" },
    { id: "n3", user_id: ME, agent_type: "sales", action: "Later, not yet", details: {}, status: "later", resurface_on: "2026-12-28", created_at: "2026-12-21T10:00:00Z" },
    { id: "n4", user_id: OTHER, agent_type: "sales", action: "Not mine", details: {}, status: "pending", created_at: "2026-12-21T11:00:00Z" },
    { id: "n5", user_id: ME, agent_type: "sales", action: "Done already", details: {}, status: "dispatched", created_at: "2026-12-21T11:30:00Z" }];
  r = await progressOf(Object.assign(fullWorld(), { termaximus_proposals: props }));
  check("M6. next best move: my newest pending proposal (a later one not yet due, a done one and another member's are skipped)",
    !!r.out && J(r.out.next_best_move) === J({ id: "n1", text: "Post the new mug video at 6 PM", why: "Your audience peaks then.", agent_type: "content" }), J(r.out && r.out.next_best_move));
  r = await progressOf(Object.assign(fullWorld(), { termaximus_proposals: [Object.assign({}, props[2], { resurface_on: "2026-12-21" })] }));
  check("M7. a later proposal whose day has come is the next move", !!r.out && r.out.next_best_move && r.out.next_best_move.id === "n3", J(r.out && r.out.next_best_move));
  r = await progressOf(fullWorld());
  check("M8. no proposal: next_best_move is null, never invented", !!r.out && r.out.next_best_move === null, J(r.out && r.out.next_best_move));

  // chips
  check("M9. nothing checked yet: store, socials and email chips are unknown, never ok", !!r.out && r.out.chips.store === "unknown" && r.out.chips.socials === "unknown" && r.out.chips.email === "unknown" && J(r.out.broken) === "[]", J(r.out && r.out.chips));
  const hw = Object.assign(fullWorld(), { connection_health: [
    { user_id: ME, service: "store:shopify:abcd1234", status: "healthy" }, { user_id: ME, service: "bluesky", status: "healthy" }, { user_id: ME, service: "youtube", status: "unknown" },
    { user_id: ME, service: "email", status: "off" }, { user_id: OTHER, service: "store:etsy:ffff0000", status: "off" }] });
  r = await progressOf(hw);
  check("M10. chips: all healthy ok, a mix with unknown stays unknown, off is bad; another member's rows ignored",
    !!r.out && J(r.out.chips) === J({ store: "ok", socials: "unknown", payments: "ok", email: "bad", agents: "ok" }), J(r.out && r.out.chips));
  check("M11. broken lists what broke, with what it powers", !!r.out && J(r.out.broken) === J([{ service: "Your mailbox", status: "off", detail: "Your Mailbox: reading and answering customer email." }]), J(r.out && r.out.broken));
  r = await progressOf(without(fullWorld(), "user_wallets", []));
  check("M12. payments chip is unknown (grey) unless step 4 is measured done", !!r.out && r.out.chips.payments === "unknown", J(r.out && r.out.chips));

  // A: active once
  r = await progressOf(fullWorld());
  const actWrites = writesOf(r.db).filter(q => q.table === "member_activation");
  check("A1. nine of nine with no activation yet: active set true once (one upsert, real boolean, stamped)", !!r.out && r.out.active === true && actWrites.length === 1 &&
    actWrites[0].payload.active === true && actWrites[0].payload.user_id === ME && !!actWrites[0].payload.activated_at, J(actWrites.map(q => q.payload)));
  const after = Object.assign(fullWorld(), { member_activation: r.db.tables.member_activation });
  const again = await progressOf(after);
  check("A2. the second read writes nothing", !!again.out && again.out.active === true && writesOf(again.db).length === 0, J(writesOf(again.db)));
  const paused = await progressOf(Object.assign(fullWorld(), { member_activation: [{ user_id: ME, active: false, activated_at: "2026-12-01T00:00:00Z", paused_at: "2026-12-10T00:00:00Z" }] }));
  check("A3. a member who paused is never switched back on by the card", !!paused.out && paused.out.active === false && writesOf(paused.db).length === 0, J(writesOf(paused.db)));
  const eight = await progressOf(without(fullWorld(), "posts", []));
  check("A4. eight of nine: no activation write, active stays false", !!eight.out && eight.out.active === false && writesOf(eight.db).length === 0, J(writesOf(eight.db)));
  check("A5. the progress module reads no server flag (process.env) and writes only member_activation",
    FILES[ACT].indexOf("process.env") === -1 && writesOf(r.db).every(q => q.table === "member_activation"), J(writesOf(r.db).map(q => q.table)));

  // R: a failed read
  for (const t of ["business_profiles", "posts", "agent_autonomy", "ai_tasks", "connection_health", "termaximus_proposals", "member_support"]) {
    const x = await progressOf(fullWorld(), q => q.table === t && q.op === "select" ? { code: "XX000", message: "boom" } : null);
    check("R1. a failed " + t + " read throws (never a guess)", !x.out && !!x.err && /could not be read/.test(x.err.message), J(x.out ? "answered" : x.err && x.err.message));
  }
  {
    const db = fakeDb(fullWorld(), q => q.table === "posts" ? { code: "XX000", message: "boom" } : null);
    const get = routeWith("get", "/api/activation/progress", db);
    const out = get ? await get({ user: { id: ME } }) : null;
    check("R2. the route passes a failed read to next (a 500), no body", !!out && !!out.err && out.body === undefined, J(out && { status: out.status, err: out.err && out.err.message }));
    const db2 = fakeDb(fullWorld());
    const get2 = routeWith("get", "/api/activation/progress", db2);
    const ok = get2 ? await get2({ user: { id: ME } }) : null;
    check("R3. the route answers the caller's own progress with all 18 keys", !!ok && ok.status === 200 && !!ok.body && ok.body.done_count === 9 && ok.body.agents_on === 18, J(ok && { status: ok.status, err: ok.err && ok.err.message }));
  }

  // G: agents-on
  {
    const stmt = H.routeStatement(SRC, "post", "/api/activation/agents-on") || "";
    check("G1. agents-on needs sign-in AND an active plan", /^app\.post\("\/api\/activation\/agents-on", requireAuth, requireActiveSubscription, async function/.test(stmt), stmt.slice(0, 120));
    const getStmt = H.routeStatement(SRC, "get", "/api/activation/progress") || "";
    check("G1b. progress needs sign-in", /^app\.get\("\/api\/activation\/progress", requireAuth, async function/.test(getStmt), getStmt.slice(0, 120));
    const seed = { agent_autonomy: [{ user_id: ME, agent_type: "seo", enabled: false }, { user_id: OTHER, agent_type: "sales", enabled: false }], agent_approval_rules: [{ user_id: ME, agent_type: "seo", require_approval: true }] };
    const db = fakeDb(seed);
    const post = routeWith("post", "/api/activation/agents-on", db);
    const out = post ? await post({ user: { id: ME } }) : null;
    const w = writesOf(db);
    const mine = (db.tables.agent_autonomy || []).filter(x => x.user_id === ME);
    check("G2. one write, to agent_autonomy only, all 18 keys for the caller, enabled real true", !!out && out.status === 200 && out.body && out.body.agents_on === 18 && w.length === 1 && w[0].table === "agent_autonomy" &&
      w[0].op === "upsert" && w[0].writeOpts.onConflict === "user_id,agent_type" && w[0].payload.length === 18 && w[0].payload.every(p => p.user_id === ME && p.enabled === true) &&
      J(w[0].payload.map(p => p.agent_type).sort()) === J(KEYS.slice().sort()), J({ out: out && out.body, err: out && out.err && out.err.message, w: w.map(q => [q.table, q.op, q.payload && q.payload.length]) }));
    check("G3. the switch that was off is on; another member's row is untouched; the approval rule unchanged",
      mine.length === 18 && mine.every(x => x.enabled === true) && db.tables.agent_autonomy.find(x => x.user_id === OTHER).enabled === false &&
      J(db.tables.agent_approval_rules) === J(seed.agent_approval_rules), J(db.tables.agent_autonomy.filter(x => x.user_id === OTHER)));
    let threw = null;
    try { await ACTIVATION.agentsOn({ supabase: fakeDb({}).client, userId: ME, now: NOW, agentKeys: KEYS.slice(0, 17) }); } catch (e) { threw = e; }
    check("G4. agentsOn refuses a list that is not the 18 agents", !!threw, threw ? threw.message : "no throw");
  }

  // V: manual progress
  {
    const GOAL = "aaaaaaaa-1111-4111-8111-000000000001", OTHER_GOAL = "aaaaaaaa-1111-4111-8111-000000000002";
    const world = () => ({ member_goals: [{ id: GOAL, user_id: ME, title: "Sell 100 books", target_value: 100, unit: "count", source: "manual", manual_progress: null, status: "active" },
      { id: OTHER_GOAL, user_id: OTHER, title: "Theirs", target_value: 100, unit: "count", source: "manual", manual_progress: null, status: "active" }] });
    const put = async (id, body, seed) => { const db = fakeDb(seed || world()); const h = routeWith("put", "/api/goals/:id", db); return { db, out: h ? await h({ user: { id: ME }, params: { id }, body }) : null }; };
    let x = await put(GOAL, { manual_progress: 37 });
    check("V1. Update progress saves a number of 0 or more on my goal", !!x.out && x.out.status === 200 && x.db.tables.member_goals[0].manual_progress === 37, J(x.out && { s: x.out.status, b: x.out.body, e: x.out.err && x.out.err.message }));
    x = await put(GOAL, { manual_progress: 0 });
    check("V2. 0 is allowed", !!x.out && x.out.status === 200 && x.db.tables.member_goals[0].manual_progress === 0, J(x.out && x.out.body));
    x = await put(GOAL, { manual_progress: -1 });
    check("V3. below 0 is refused (400), nothing written", !!x.out && x.out.status === 400 && x.db.tables.member_goals[0].manual_progress === null, J(x.out && x.out.body));
    x = await put(GOAL, { manual_progress: "12" });
    check("V4. text is refused (400)", !!x.out && x.out.status === 400, J(x.out && x.out.body));
    x = await put(GOAL, { manual_progress: 1000 });
    check("V5. exactly ten times the stored target is allowed", !!x.out && x.out.status === 200 && x.db.tables.member_goals[0].manual_progress === 1000, J(x.out && x.out.body));
    x = await put(GOAL, { manual_progress: 1000.01 });
    check("V6. above ten times the stored target is refused (400), nothing written", !!x.out && x.out.status === 400 && /ten times/.test(x.out.body.error) && x.db.tables.member_goals[0].manual_progress === null, J(x.out && x.out.body));
    x = await put(GOAL, { manual_progress: 1500, target_value: 200 });
    check("V7. a new target in the same change sets the bound", !!x.out && x.out.status === 200 && x.db.tables.member_goals[0].manual_progress === 1500, J(x.out && x.out.body));
    x = await put(OTHER_GOAL, { manual_progress: 5 });
    check("V8. another member's goal is 404, untouched", !!x.out && x.out.status === 404 && x.db.tables.member_goals[1].manual_progress === null, J(x.out && x.out.body));
  }

  check("Z. no network, no model call: the module requires only luxon and its neighbours", !/require\("(?!luxon|\.\/freedom|\.\/connectionHealth|\.\/council)/.test(FILES[ACT]), "");
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
