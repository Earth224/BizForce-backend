"use strict";
/* ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
   checkOrderFlow.js — the order after the sale (CB3, Nov 29 2026; migration 212, lib/orderFlow.js, lib/buyFlow.js orderView,
   order.html, moderation.html). Built to the owner-approved boards CB3SellerShip, CB3BuyerShipped, CB3Refund, CB3Dispute,
   CB3ModDispute and CB3Pickup.

   WHAT THIS PROVES (over fixtures: no database, no network)
     A. MIGRATION 212, as text: paste-safe (no "<=", ">=", DO blocks, BEGIN or COMMIT, DROP FUNCTION); parts 212a to 212g once
        each, in order; every CHECK dropped IF EXISTS before it is added; the status rule; the two new tables with RLS on and
        nothing granted; EXECUTE to service_role only; 212f is 211e-2 with one change ('completed' -> 'paid').
     B. THE REFUND IN SQL: each rule of 212d and 212e is in the text (B1...), and this check's JS model of them (used below) is
        held to those lines, so the scenarios run on the functions as written.
     C. STATUS MOVES: each move only by the right side, for the right kind of order, from the right status; anyone else 404;
        the tracking number optional (USPS by default); the carriers' pages, none for Other.
     D. AUTO-COMPLETE: delivered 14 days after shipping and not before; picked up and done 14 days after paying; an order with
        an open dispute waits; closed 30 days after paying; no BizCash moves.
     E. DISPUTES: within 30 days of paying, one per order, the buyer only; reason and details checked; photos image only, 4 at
        most, stored privately under disputes/<order>/<account>/ and shown only as signed links; the seller answers once, each
        side once more after "Ask both for more", which the owner asks once.
     F. REFUNDS: the seller refunds in full until the order closes; stock restored; a lapsed buyer is refunded, a test buyer
        never; an owner refund with a short seller records the debt and pauses the seller's listings; debtTick settles it and
        puts them back on sale.
     G. NOTICES: every notice written, pushed and linked to the order page.
     H. THE SERVER: the routes, their groups, the jobs and their flags, the listing edit guard, the refunded download, the tables
        in backup, schemaCheck and Your data.
     I. THE PAGES: order.html and moderation.html carry the boards' words, sizes and colours and call the routes.
     J. THE VIEW: lib/buyFlow.js orderView draws each board's timeline and actions.

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════ */

const H = require("./_p21Harness");

const SERVER = "@server.js", M212 = "@supabase/migrations/212_orders_fulfilment.sql", M211 = "@supabase/migrations/211_orders_stock_shipping.sql";
const OF = "@lib/orderFlow.js", BF = "@lib/buyFlow.js", RA = "@lib/routeAccess.js", YD = "@lib/yourData.js", BK = "@lib/backup.js", SC = "@lib/schemaCheck.js";
const ORDER = "order.html", MOD = "moderation.html", PURCHASES = "my-purchases.html";

const MUTATIONS = {
  "sql-lte": [[M212, "  if p_mode = 'seller' and v_have < v_order.amount_bfc then", "  if p_mode = 'seller' and v_have <= v_order.amount_bfc then"]],
  "sql-no-test-refusal": [[M212, "  if bf_is_test_account(v_order.buyer_id) then\n    raise exception 'refund_test_buyer: a test account never receives BizCash';\n  end if;\n\n  v_reason", "  v_reason"]],
  "sql-seller-after-close": [[M212, "    if v_closed then\n      raise exception 'order closed';\n    end if;\n", ""]],
  "sql-owner-anyone": [[M212, "    if not exists (select 1 from users u where u.id = p_actor and u.role = 'admin') then\n      raise exception 'not the owner';\n    end if;\n", ""]],
  "sql-no-debt": [[M212, "    insert into marketplace_refund_debts (order_id, seller_id, buyer_id, amount_bfc, remaining_bfc)\n    values (p_order, v_order.seller_id, v_order.buyer_id, v_owed, v_owed)\n    returning id into v_debt;\n", ""]],
  "sql-no-pause": [[M212, "      set status = 'paused', paused_for_debt = true, updated_at = now()\n      where seller_id = v_order.seller_id and status = 'active';", "      set updated_at = now()\n      where seller_id = v_order.seller_id and status = 'active';"]],
  "sql-no-stock-back": [[M212, "          set stock = v_stock + 1,", "          set stock = v_stock,"]],
  "sql-no-restore": [[M212, "      set status = 'active', paused_for_debt = false, updated_at = now()\n      where seller_id = v_debt.seller_id and paused_for_debt = true and status = 'paused';", "      set updated_at = now()\n      where seller_id = v_debt.seller_id and paused_for_debt = true and status = 'paused';"]],
  "sql-buy-completed": [[M212, "  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'paid',", "  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'completed',"]],
  "sql-disputes-granted": [[M212, "REVOKE ALL ON TABLE public.marketplace_disputes FROM PUBLIC, anon, authenticated;", "GRANT SELECT ON TABLE public.marketplace_disputes TO authenticated;"]],
  "sql-grant-members": [[M212, "GRANT EXECUTE ON FUNCTION public.bfc_refund_order(uuid, uuid, text, text) TO service_role;", "GRANT EXECUTE ON FUNCTION public.bfc_refund_order(uuid, uuid, text, text) TO authenticated;"]],
  "sql-status-no-paid": [[M212, "    status IN ('paid', 'shipped', 'delivered', 'picked_up', 'done', 'refunded', 'completed')),", "    status IN ('shipped', 'delivered', 'picked_up', 'done', 'refunded', 'completed')),"]],
  "lib-buyer-ships": [[OF, "  ship:        { who: \"seller\", kind: \"ship\",    from: PAID,        to: \"shipped\",   stamp: \"shipped_at\" },", "  ship:        { who: \"buyer\", kind: \"ship\",    from: PAID,        to: \"shipped\",   stamp: \"shipped_at\" },"]],
  "lib-deliver-unshipped": [[OF, "  deliver:     { who: \"buyer\",  kind: \"ship\",    from: [\"shipped\"], to: \"delivered\", stamp: \"delivered_at\" },", "  deliver:     { who: \"buyer\",  kind: \"ship\",    from: PAID.concat([\"shipped\"]), to: \"delivered\", stamp: \"delivered_at\" },"]],
  "lib-any-kind": [[OF, "  if (kind !== m.kind) return { status: 409, body: { error: MESSAGES.wrongKind, reason: \"wrong_kind\" } };\n", ""]],
  "lib-auto-13": [[OF, "const AUTO_DAYS = 14, CLOSE_DAYS = 30;", "const AUTO_DAYS = 13, CLOSE_DAYS = 30;"]],
  "lib-window-31": [[OF, "function inDisputeWindow(order, nowMs) { const paid = ms(order && order.created_at); return paid !== null && !(nowMs - paid > CLOSE_DAYS * DAY_MS); }",
    "function inDisputeWindow(order, nowMs) { const paid = ms(order && order.created_at); return paid !== null && !(nowMs - paid > (CLOSE_DAYS + 2) * DAY_MS); }"]],
  "lib-two-disputes": [[OF, "  if (await readDispute(deps.sb, order.id)) return { status: 409, body: { error: MESSAGES.disputeTwice, reason: \"twice\" } };\n", ""]],
  "lib-seller-disputes": [[OF, "  if (role !== \"buyer\") return { status: 403, body: { error: MESSAGES.notYours, reason: \"not_yours\" } };\n  if (order.status === \"refunded\") return { status: 409, body: { error: MESSAGES.disputeRefunded", "  if (order.status === \"refunded\") return { status: 409, body: { error: MESSAGES.disputeRefunded"]],
  "lib-dispute-held-ships": [[OF, "    const held1 = await openDisputeOrders(deps.sb, (s.data || []).map(function (o) { return o.id; }));", "    const held1 = new Set();"]],
  "lib-no-close": [[OF, "      if (u.error) out.failed++; else out.closed++;", "      out.closed++;"], [OF, "      const u = await deps.sb.from(\"marketplace_orders\").update({ closed_at: at }).eq(\"id\", o.id).is(\"closed_at\", null);", "      const u = { error: null };"]],
  "lib-other-tracks": [[OF, "  other: { label: \"Other\", url: null }", "  other: { label: \"Other\", url: \"https://www.google.com/search?q=\" }"]],
  "lib-no-default-carrier": [[OF, "  const carrier = b.carrier === undefined || b.carrier === null || b.carrier === \"\" ? \"usps\" : b.carrier;", "  const carrier = b.carrier;"]],
  "lib-public-photos": [[OF, "    const r = await storage.from(PHOTO_BUCKET).createSignedUrls(mine, SIGNED_SECONDS);\n    if (r.error) throw r.error;\n    return (r.data || []).map(function (x) { return x && !x.error && typeof x.signedUrl === \"string\" ? x.signedUrl : null; }).filter(Boolean);",
    "    return mine.map(function (k) { return storage.from(PHOTO_BUCKET).getPublicUrl(k).data.publicUrl; });"]],
  "lib-photo-any-type": [[OF, "    if (PHOTO_EXTS.indexOf(c.ext) === -1) return { ok: false, status: 415, body: { error: MESSAGES.photoType, reason: \"type\" } };\n", ""]],
  "lib-photos-five": [[OF, "  if (list.length > PHOTOS_MAX) return", "  if (list.length > PHOTOS_MAX + 1) return"]],
  "lib-answer-twice": [[OF, "  else if (role === \"seller\" && asked && !d.seller_more) { textCol = \"seller_more\"; photoCol = \"seller_more_photos\"; }", "  else if (role === \"seller\") { textCol = \"seller_more\"; photoCol = \"seller_more_photos\"; }"]],
  "lib-ask-twice": [[OF, "    if (d.status !== \"open\" || d.info_asked_at) return { status: 409, body: { error: MESSAGES.askedOnce, reason: \"asked_once\" } };\n", ""]],
  "lib-no-owner-notice": [[OF, "  (ownerIds || []).filter(function (id) { return isUuid(id) && id !== o.seller_id && id !== o.buyer_id; }).forEach(", "  [].forEach("]],
  "lib-notice-unlinked": [[OF, "function link(order) { return isUuid(order && order.id) ? \"/order.html?id=\" + order.id : \"/my-purchases.html\"; }", "function link(order) { return \"/my-purchases.html\"; }"]],
  "lib-no-settle-notice": [[OF, "        if (order) await tell(deps, settledNotices(order));", "        if (order) await tell(deps, []);"]],
  "lib-closed-ignores-dispute": [[OF, "  return !disputeOpen(dispute) && paid !== null && nowMs - paid > CLOSE_DAYS * DAY_MS;", "  return paid !== null && nowMs - paid > CLOSE_DAYS * DAY_MS;"]],
  "view-seller-no-ship": [[BF, "      ship: !buyer && kind === \"ship\" && paid,", "      ship: false,"]],
  "view-no-track-link": [[BF, "    url: OF.trackUrl(o.carrier, o.tracking_number) } : null;", "    url: null } : null;"]],
  "view-service-as-pickup": [[BF, "  } else if (kind === \"service\") {", "  } else if (kind === \"never\") {"]],
  "route-member-only": [[RA, "  \"post /api/marketplace/orders/:id/step\", \"post /api/marketplace/orders/:id/refund\", ", "  "]],
  "route-admin-open": [[SERVER, "app.post(\"/api/admin/disputes/:id/decide\", requireAuth, requireAdmin, async function", "app.post(\"/api/admin/disputes/:id/decide\", requireAuth, async function"]],
  "server-debt-unpaused": [[SERVER, "        if (!owing.error && owing.data && owing.data.paused_for_debt === true) return res.status(409)", "        if (false) return res.status(409)"]],
  "server-refunded-download": [[SERVER, "    if (order.status === \"refunded\") return res.status(403).json({ error: \"This order was refunded, so its download is closed.\", reason: \"refunded\" });\n", ""]],
  "server-no-debt-job": [[SERVER, "    cron.schedule(\"50 * * * *\", function () {\n      require(\"./lib/orderFlow\").debtTick(", "    void (\"50 * * * *\", function () {\n      require(\"./lib/orderFlow\").debtTick("]],
  "page-refund-colour": [[ORDER, "      .o-btn.o-refund{color:#FCA5A5;border-color:#5B2333}", "      .o-btn.o-refund{color:#E6EAF5;border-color:#2B3A6B}"]],
  "page-no-track": [[ORDER, "(t.url ? ' <a class=\"o-track\" href=\"' + escapeHtml(t.url) + '\" target=\"_blank\" rel=\"noopener noreferrer\">Track</a>' : \"\")", "\"\""]],
  "page-carrier-wide": [[ORDER, "    .o-shiprow select{width:110px;flex:none}", "    .o-shiprow select{width:160px;flex:none}"]],
  "page-no-dispute-link": [[ORDER, "  if (a.dispute) foot.push('Problem with this order? <a class=\"o-cyan\" id=\"orderDisputeOpen\" href=\"#dispute\">Open a dispute</a>');", ""]],
  "mod-no-ask": [[MOD, "        (d.status === \"open\" ? '<button type=\"button\" class=\"md-gbtn\" data-decide=\"ask\">Ask both for more</button>' : \"\") : \"\") +", "        \"\" : \"\") +"]],
  "mod-refund-one-tap": [[MOD, "        if (act === \"refund\" && armed !== b) {", "        if (false) {"]],
  "yd-no-disputes": [[YD, "  { table: \"marketplace_disputes\", group: \"money\",", "  { table: \"marketplace_disputes_x\", group: \"money\","]]
};
const T = H.setup("checkOrderFlow.js", MUTATIONS, [SERVER, M212, M211, OF, BF, RA, YD, BK, SC, ORDER, MOD, PURCHASES]);
const { FILES, check, finish, has, count, J } = T;

const NOW = "2026-12-12T12:00:00.000Z", NOW_MS = Date.parse(NOW), DAY = 86400000;
const ago = (d) => new Date(NOW_MS - d * DAY).toISOString();
const BUYER = "11111111-1111-4111-8111-111111111111", SELLER = "22222222-2222-4222-8222-222222222222", STRANGER = "33333333-3333-4333-8333-333333333333";
const OWNER = "44444444-4444-4444-8444-444444444444", TEST_BUYER = "53e6b330-d31c-4958-a10b-516397e7b9c9", LAPSED = "55555555-5555-4555-8555-555555555555";
const L_MUG = "c3000000-0000-4000-8000-000000000001", L_VASE = "c3000000-0000-4000-8000-000000000002", L_SVC = "c3000000-0000-4000-8000-000000000003";
const L_PICK = "c3000000-0000-4000-8000-000000000004", L_EBOOK = "c3000000-0000-4000-8000-000000000005", L_OTHER = "c3000000-0000-4000-8000-000000000006";
const oid = (n) => "d3000000-0000-4000-8000-" + String(100000000000 + n);
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==", "base64");
const png = () => ({ fieldname: "photos", originalname: "a.png", mimetype: "image/png", buffer: Buffer.from(PNG), size: PNG.length });

/* ── the database: tables as arrays, every query filtered as PostgREST would ── */
function mkDb() {
  const t = {
    users: [{ id: BUYER, role: "user", email: "earth@example.com" }, { id: SELLER, role: "user", email: "maya@example.com" }, { id: STRANGER, role: "user", email: "s@example.com" },
      { id: OWNER, role: "admin", email: "owner@example.com" }, { id: TEST_BUYER, role: "user", email: "check@example.com" }, { id: LAPSED, role: "user", email: "lapsed@example.com" }],
    bf_profiles: [{ user_id: BUYER, display_name: "Earth Rose", username: "earthrose" }, { user_id: SELLER, display_name: "Maya Clay", username: "mayaclay" }],
    user_wallets: [{ user_id: SELLER, balance: 500 }, { user_id: BUYER, balance: 30 }],
    wallet_transactions: [],
    marketplace_listings: [
      { id: L_MUG, seller_id: SELLER, title: "Hand-thrown ceramic mug", status: "active", stock: 2, is_digital: false, listing_kind: "product", paused_for_debt: false, media: [] },
      { id: L_VASE, seller_id: SELLER, title: "Vase", status: "sold", stock: null, is_digital: false, listing_kind: "product", paused_for_debt: false, media: [] },
      { id: L_SVC, seller_id: SELLER, title: "Logo design", status: "active", stock: null, is_digital: false, listing_kind: "service", paused_for_debt: false, media: [] },
      { id: L_PICK, seller_id: SELLER, title: "Garden chair", status: "sold", stock: 0, is_digital: false, listing_kind: "product", local_pickup: true, paused_for_debt: false, media: [] },
      { id: L_EBOOK, seller_id: SELLER, title: "Glaze guide", status: "active", stock: null, is_digital: true, listing_kind: "product", paused_for_debt: false, media: [] },
      { id: L_OTHER, seller_id: SELLER, title: "Bowl", status: "active", stock: 4, is_digital: false, listing_kind: "product", paused_for_debt: false, media: [] }],
    marketplace_orders: [],
    marketplace_disputes: [], marketplace_refund_debts: [], notifications: [], moderation_logs: []
  };
  const db = { t, pushes: [], files: [], removed: [], publicCalls: 0, signs: 0, rpcCalls: [] };
  return db;
}
function addOrder(db, n, o) {
  const row = Object.assign({ id: oid(n), order_number: 10000 + n, buyer_id: BUYER, seller_id: SELLER, amount_bfc: 120, listing_title: "Hand-thrown ceramic mug",
    listing_id: L_MUG, status: "paid", is_digital: false, payment_method: "bfc", created_at: ago(13), shipped_at: null, carrier: null, tracking_number: null,
    delivered_at: null, refunded_at: null, refund_reason: null, closed_at: null, ship_name: null, ship_line1: null, ship_city: null, ship_region: null, ship_postal: null }, o || {});
  db.t.marketplace_orders.push(row);
  return row;
}
const SHIP_TO = { ship_name: "Earth Rose", ship_line1: "1234 Ocean View Blvd", ship_city: "San Diego", ship_region: "CA", ship_postal: "92101" };
const isTest = (db, id) => id === TEST_BUYER || db.t.users.some(u => u.id === id && /\+bftest[^@]*@|@bizforceai\.invalid$/i.test(String(u.email || "").trim()));
const wallet = (db, id) => { const w = db.t.user_wallets.find(x => x.user_id === id); return w ? w.balance : null; };
function credit(db, id, n) { const w = db.t.user_wallets.find(x => x.user_id === id); if (w) w.balance += n; else db.t.user_wallets.push({ user_id: id, balance: n }); }

/* The JS model of 212d bfc_refund_order, step by step as the SQL takes them (B holds it to the text). */
function refundModel(db, a) {
  if (!a.p_mode || ["seller", "owner"].indexOf(a.p_mode) === -1) throw new Error("refund mode unknown");
  const o = db.t.marketplace_orders.find(x => x.id === a.p_order);
  if (!o) throw new Error("order not found");
  if (o.status === "refunded") throw new Error("order already refunded");
  if ((o.payment_method || "bfc") !== "bfc" || !((o.amount_bfc || 0) > 0)) throw new Error("order not paid in bizcash");
  const d = db.t.marketplace_disputes.find(x => x.order_id === o.id) || null;
  const open = !!d && ["open", "info_requested"].indexOf(d.status) !== -1;
  const closed = !!o.closed_at || (!!d && ["refunded", "seller_won"].indexOf(d.status) !== -1) || (!open && Date.parse(o.created_at) < NOW_MS - 30 * DAY);
  if (a.p_mode === "seller") {
    if (!a.p_actor || a.p_actor !== o.seller_id) throw new Error("not the seller");
    if (closed) throw new Error("order closed");
  } else {
    if (!db.t.users.some(u => u.id === a.p_actor && u.role === "admin")) throw new Error("not the owner");
    if (!open) throw new Error("no open dispute");
  }
  if (isTest(db, o.buyer_id)) throw new Error("refund_test_buyer: a test account never receives BizCash");
  const reason = String(a.p_reason || "").trim() || null;
  if (reason && reason.length > 300) throw new Error("refund reason too long");
  const have = wallet(db, o.seller_id) || 0;
  if (a.p_mode === "seller" && have < o.amount_bfc) throw new Error("insufficient balance");
  const move = Math.min(Math.max(have, 0), o.amount_bfc), owed = o.amount_bfc - move;
  if (move > 0) {
    db.t.user_wallets.find(x => x.user_id === o.seller_id).balance -= move; credit(db, o.buyer_id, move);
    db.t.wallet_transactions.push({ user_id: o.seller_id, type: "debit", amount: move, description: "Marketplace refund: " + o.listing_title },
      { user_id: o.buyer_id, type: "credit", amount: move, description: "Marketplace refund: " + o.listing_title });
  }
  Object.assign(o, { status: "refunded", refunded_at: NOW, refund_reason: reason, closed_at: NOW });
  if (d && open) Object.assign(d, { status: "refunded", decided_by: a.p_actor, decided_at: NOW, updated_at: NOW });
  const L = o.listing_id ? db.t.marketplace_listings.find(x => x.id === o.listing_id) : null;
  if (L) {
    if (L.stock !== null && L.stock !== undefined) { L.stock = L.stock + 1; if (L.status === "sold") L.status = "active"; }
    else if (L.is_digital !== true && (L.listing_kind || "product") !== "service" && L.status === "sold") L.status = "active";
  }
  let debt = null;
  if (owed > 0) {
    debt = "e3000000-0000-4000-8000-" + String(100000000000 + db.t.marketplace_refund_debts.length + 1);
    db.t.marketplace_refund_debts.push({ id: debt, order_id: o.id, seller_id: o.seller_id, buyer_id: o.buyer_id, amount_bfc: owed, remaining_bfc: owed, status: "open", created_at: NOW, settled_at: null });
    db.t.marketplace_listings.filter(x => x.seller_id === o.seller_id && x.status === "active").forEach(x => { x.status = "paused"; x.paused_for_debt = true; });
  }
  return [{ refunded: move, owed: owed, debt_id: debt }];
}
/* 212e bfc_settle_refund_debt */
function settleModel(db, a) {
  const d = db.t.marketplace_refund_debts.find(x => x.id === a.p_debt);
  if (!d) throw new Error("debt not found");
  if (d.status === "settled") return [{ moved: 0, remaining: 0, settled: true, restored: 0 }];
  if (isTest(db, d.buyer_id)) throw new Error("refund_test_buyer: a test account never receives BizCash");
  const move = Math.min(Math.max(wallet(db, d.seller_id) || 0, 0), d.remaining_bfc), left = d.remaining_bfc - move;
  if (move > 0) {
    db.t.user_wallets.find(x => x.user_id === d.seller_id).balance -= move; credit(db, d.buyer_id, move);
    db.t.wallet_transactions.push({ user_id: d.seller_id, type: "debit", amount: move }, { user_id: d.buyer_id, type: "credit", amount: move });
    Object.assign(d, { remaining_bfc: left, status: left === 0 ? "settled" : "open", settled_at: left === 0 ? NOW : null });
  }
  let restored = 0;
  if (left === 0 && !db.t.marketplace_refund_debts.some(x => x.seller_id === d.seller_id && x.status === "open")) {
    db.t.marketplace_listings.filter(x => x.seller_id === d.seller_id && x.paused_for_debt === true && x.status === "paused").forEach(x => { x.status = "active"; x.paused_for_debt = false; restored++; });
  }
  return [{ moved: move, remaining: left, settled: left === 0, restored: restored }];
}

function fakeFor(db) {
  const match = (q, row) => q.filters.every(f => {
    const [m, c, v] = f;
    if (m === "eq") return row[c] === v;
    if (m === "neq") return row[c] !== v;
    if (m === "in") return Array.isArray(v) && v.indexOf(row[c]) !== -1;
    if (m === "lt") return row[c] !== null && row[c] !== undefined && row[c] < v;
    if (m === "is") return v === null ? row[c] === null || row[c] === undefined : row[c] === v;
    return true;   // order, limit
  });
  const fake = H.fakeDb((table, q) => {
    const rows = db.t[table];
    if (!rows) return { data: null, error: { message: "no table " + table } };
    const sortLimit = (list) => {
      const o = q.filters.find(f => f[0] === "order"), l = q.filters.find(f => f[0] === "limit");
      let out = list.slice();
      if (o) { const asc = !(o[2] && o[2].ascending === false); out.sort((x, y) => (x[o[1]] < y[o[1]] ? -1 : x[o[1]] > y[o[1]] ? 1 : 0) * (asc ? 1 : -1)); }
      if (l) out = out.slice(0, l[1]);
      return out;
    };
    const answer = (list) => {
      const copies = list.map(r => JSON.parse(JSON.stringify(r)));
      if (q.terminal === "maybeSingle") return { data: copies[0] || null, error: null };
      if (q.terminal === "single") return copies.length ? { data: copies[0], error: null } : { data: null, error: { message: "no row" } };
      return { data: copies, error: null };
    };
    if (q.op === "select") return answer(sortLimit(rows.filter(r => match(q, r))));
    if (q.op === "insert") {
      const list = Array.isArray(q.payload) ? q.payload : [q.payload];
      for (const p of list) {
        if (table === "marketplace_disputes" && rows.some(r => r.order_id === p.order_id)) return { data: null, error: { code: "23505", message: "duplicate key value violates unique constraint" } };
      }
      const made = list.map((p, i) => Object.assign({ id: "f3000000-0000-4000-8000-" + String(100000000000 + rows.length + i + 1) },
        table === "marketplace_disputes" ? { seller_reply: null, seller_photos: [], seller_replied_at: null, info_asked_at: null, buyer_more: null, buyer_more_photos: [], seller_more: null, seller_more_photos: [], decision_note: null, decided_by: null, decided_at: null } : {}, p));
      made.forEach(r => rows.push(r));
      return answer(made);
    }
    if (q.op === "update") {
      const hit = rows.filter(r => match(q, r));
      hit.forEach(r => Object.assign(r, q.payload));
      return answer(hit);
    }
    if (q.op === "delete") { const keep = rows.filter(r => !match(q, r)); db.t[table] = keep; return { data: null, error: null }; }
    return { data: null, error: null };
  });
  fake.client.rpc = async (name, args) => {
    db.rpcCalls.push({ name, args });
    try {
      if (name === "bfc_refund_order") return { data: refundModel(db, args), error: null };
      if (name === "bfc_settle_refund_debt") return { data: settleModel(db, args), error: null };
      return { data: null, error: { message: "unexpected rpc " + name } };
    } catch (e) { return { data: null, error: { message: e.message } }; }
  };
  fake.client.storage = { from(bucket) { return {
    upload: async (key, bytes, opts) => { db.files.push({ bucket, key, bytes, opts }); return { data: { path: key }, error: null }; },
    remove: async (keys) => { db.removed.push(...keys); return { data: null, error: null }; },
    createSignedUrls: async (keys, secs) => { db.signs++; return { data: keys.map(k => ({ path: k, signedUrl: "https://sb.test/storage/v1/object/sign/" + bucket + "/" + k + "?token=t&expires=" + secs, error: null })), error: null }; },
    getPublicUrl: (k) => { db.publicCalls++; return { data: { publicUrl: "https://sb.test/storage/v1/object/public/" + bucket + "/" + k } }; }
  }; } };
  return fake;
}
function depsFor(db, fake, userId) {
  return { sb: fake.client, push: async (u, p) => { db.pushes.push({ u, p }); }, nowIso: () => NOW, storage: fake.client.storage,
    guard: async () => null, account: async () => null, release: async () => {} , userId };
}

(async function main() {
  const sql = FILES[M212] || "", m211 = FILES[M211] || "", srv = FILES[SERVER] || "";
  const OFm = T.libRequire("./lib/orderFlow"), BFm = T.libRequire("./lib/buyFlow");

  // ── A. migration 212 as text ──
  console.log("\nA. migration 212, paste-safe");
  const code = sql.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
  check("A1. no \"<=\" or \">=\", no DO block, no BEGIN or COMMIT, no DROP FUNCTION", !/<=|>=/.test(code) && !/\bDO\s+\$/.test(code) && !/^\s*(BEGIN|COMMIT)\s*;/mi.test(code) && !/DROP\s+FUNCTION/i.test(code));
  const PARTS = ["212a", "212b", "212c", "212d", "212e", "212f", "212g"];
  const at = PARTS.map(p => sql.indexOf("-- ── " + p + " ── "));
  check("A2. parts 212a to 212g once each, in order", at.every((x, i) => x > 0 && (i === 0 || x > at[i - 1])) && PARTS.every(p => count(sql, "-- ── " + p + " ── ") === 1), J(at));
  check("A3. 212g is read-only (every line from its heading a comment or blank)", at[6] > 0 && sql.slice(at[6]).split("\n").every(l => !l.trim() || /^\s*--/.test(l)));
  const adds = (code.match(/ADD CONSTRAINT (\w+)/g) || []).map(x => x.split(" ")[2]);
  check("A4. every CHECK is dropped IF EXISTS right before it is added (" + adds.length + ")", adds.length === 5 && adds.every(n => has(code, "DROP CONSTRAINT IF EXISTS " + n + ",\n  ADD CONSTRAINT " + n + " CHECK")), J(adds));
  check("A5. the status rule: paid, shipped, delivered, picked_up, done, refunded and the old completed", has(sql, "status IN ('paid', 'shipped', 'delivered', 'picked_up', 'done', 'refunded', 'completed')"));
  check("A6. the columns: shipped_at, carrier, tracking_number, refunded_at, refund_reason, closed_at; paused_for_debt", ["shipped_at timestamptz", "carrier text", "tracking_number text", "refunded_at timestamptz", "refund_reason text", "closed_at timestamptz"]
    .every(c => has(sql, "ADD COLUMN IF NOT EXISTS " + c)) && has(sql, "ADD COLUMN IF NOT EXISTS paused_for_debt boolean NOT NULL DEFAULT false;"));
  check("A7. carriers usps, ups, fedex, dhl, other; tracking 1 to 60; a reason 1 to 300; paired columns need IS NOT NULL",
    has(sql, "(carrier IS NULL OR carrier IN ('usps', 'ups', 'fedex', 'dhl', 'other'))") && has(sql, "char_length(tracking_number) BETWEEN 1 AND 60") &&
    has(sql, "(status <> 'shipped' OR shipped_at IS NOT NULL)") && has(sql, "(status <> 'refunded' OR refunded_at IS NOT NULL)") && has(sql, "char_length(refund_reason) BETWEEN 1 AND 300"));
  check("A8. disputes: one per order (order_id UNIQUE), the four reasons, the four statuses, details 1 to 2000, 4 photos at most, decided exactly when decided",
    has(sql, "order_id           uuid NOT NULL UNIQUE REFERENCES public.marketplace_orders(id) ON DELETE CASCADE") && has(sql, "reason IN ('never_arrived', 'not_as_described', 'damaged', 'other')") &&
    has(sql, "status IN ('open', 'info_requested', 'refunded', 'seller_won')") && has(sql, "char_length(details) BETWEEN 1 AND 2000") &&
    count(sql, "jsonb_array_length(") === 4 && count(sql, "BETWEEN 0 AND 4") === 4 && has(sql, "((status IN ('refunded', 'seller_won')) = (decided_at IS NOT NULL))"));
  check("A9. both new tables: RLS on, everything revoked, nothing granted", ["marketplace_disputes", "marketplace_refund_debts"].every(t =>
    has(sql, "ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY;") && has(sql, "REVOKE ALL ON TABLE public." + t + " FROM PUBLIC, anon, authenticated;")) && !/GRANT\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\s+ON\s+TABLE/i.test(code));
  check("A10. the three functions: EXECUTE revoked from PUBLIC, anon, authenticated and granted to service_role only", [
    "bfc_refund_order(uuid, uuid, text, text)", "bfc_settle_refund_debt(uuid)", "bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text)"].every(f =>
    has(sql, "REVOKE EXECUTE ON FUNCTION public." + f + " FROM PUBLIC, anon, authenticated;") && has(sql, "GRANT EXECUTE ON FUNCTION public." + f + " TO service_role;")) &&
    (code.match(/GRANT EXECUTE ON FUNCTION[^;]*;/g) || []).every(g => / TO service_role;$/.test(g)));
  {
    const take = (s) => { const a = s.indexOf("CREATE OR REPLACE FUNCTION public.bfc_buy_listing("), b = s.indexOf("TO service_role;", a); return a < 0 || b < 0 ? null : s.slice(a, b); };
    const old = take(m211), neu = take(sql);
    check("A11. 212f is 211e-2 with 'completed' put back to 'paid' and nothing else (byte for byte)", !!old && !!neu && neu.split("'paid',").length === 2 && neu.split("'paid',").join("'completed',") === old && neu.indexOf("'completed'") === -1);
  }

  // ── B. the refund functions as text (the model below takes the same steps) ──
  console.log("\nB. 212d and 212e, the rules the model follows");
  const d212 = sql.slice(sql.indexOf("CREATE OR REPLACE FUNCTION public.bfc_refund_order("), sql.indexOf("CREATE OR REPLACE FUNCTION public.bfc_settle_refund_debt("));
  const e212 = sql.slice(sql.indexOf("CREATE OR REPLACE FUNCTION public.bfc_settle_refund_debt("), sql.indexOf("-- ── 212f ── "));
  const STEPS_D = ["select * into v_order from marketplace_orders where id = p_order for update;", "if v_order.status = 'refunded' then", "raise exception 'order not paid in bizcash';",
    "from marketplace_disputes d where d.order_id = p_order for update;", "or (not v_open and v_order.created_at < now() - interval '30 days');",
    "if p_actor is null or p_actor <> v_order.seller_id then", "    if v_closed then\n      raise exception 'order closed';",
    "if not exists (select 1 from users u where u.id = p_actor and u.role = 'admin') then", "    if not v_open then\n      raise exception 'no open dispute';",
    "  if bf_is_test_account(v_order.buyer_id) then\n    raise exception 'refund_test_buyer: a test account never receives BizCash';",
    "select balance into v_have from user_wallets where user_id = v_order.seller_id for update;", "  if p_mode = 'seller' and v_have < v_order.amount_bfc then\n    raise exception 'insufficient balance';",
    "v_move := least(greatest(v_have, 0), v_order.amount_bfc);", "values (v_order.seller_id, 'debit', v_move,", "values (v_order.buyer_id, 'credit', v_move,",
    "set status = 'refunded', refunded_at = now(), refund_reason = v_reason, closed_at = now()", "set status = 'refunded', decided_by = p_actor, decided_at = now(), updated_at = now()",
    "          set stock = v_stock + 1,\n              status = case when status = 'sold' then 'active' else status end,",
    "elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' and v_lstatus = 'sold' then",
    "    insert into marketplace_refund_debts (order_id, seller_id, buyer_id, amount_bfc, remaining_bfc)\n    values (p_order, v_order.seller_id, v_order.buyer_id, v_owed, v_owed)",
    "      set status = 'paused', paused_for_debt = true, updated_at = now()\n      where seller_id = v_order.seller_id and status = 'active';"];
  const posD = STEPS_D.map(x => d212.indexOf(x));
  check("B1. 212d takes the model's steps, each once, in order (" + STEPS_D.length + ")", posD.every((p, i) => p > 0 && d212.indexOf(STEPS_D[i], p + 1) < 0 && (i === 0 || p > posD[i - 1])),
    STEPS_D.filter((x, i) => posD[i] < 0 || (i && posD[i] < posD[i - 1])).join(" | "));
  check("B2. 212d never asks membership (rule 4) and never calls bfc_transfer (whose parties check refuses a lapsed buyer)", d212.indexOf("bf_is_member") < 0 && d212.indexOf("bfc_transfer") < 0 && d212.indexOf("bf_bfc_parties_check") < 0);
  const STEPS_E = ["select * into v_debt from marketplace_refund_debts where id = p_debt for update;", "if v_debt.status = 'settled' then", "if bf_is_test_account(v_debt.buyer_id) then",
    "select balance into v_have from user_wallets where user_id = v_debt.seller_id for update;", "v_move := least(greatest(coalesce(v_have, 0), 0), v_debt.remaining_bfc);",
    "status = case when v_left = 0 then 'settled' else 'open' end,",
    "if v_left = 0 and not exists (select 1 from marketplace_refund_debts where seller_id = v_debt.seller_id and status = 'open') then",
    "      set status = 'active', paused_for_debt = false, updated_at = now()\n      where seller_id = v_debt.seller_id and paused_for_debt = true and status = 'paused';"];
  const posE = STEPS_E.map(x => e212.indexOf(x));
  check("B3. 212e takes the model's steps, each once, in order (" + STEPS_E.length + ")", posE.every((p, i) => p > 0 && (i === 0 || p > posE[i - 1])), STEPS_E.filter((x, i) => posE[i] < 0).join(" | "));

  // ── C. status moves ──
  console.log("\nC. who moves an order, and when");
  {
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    const oShip = addOrder(db, 2, SHIP_TO), oPick = addOrder(db, 3, { listing_id: L_PICK, listing_title: "Garden chair" }), oSvc = addOrder(db, 4, { listing_id: L_SVC, listing_title: "Logo design" });
    const oDig = addOrder(db, 5, { listing_id: L_EBOOK, is_digital: true, listing_title: "Glaze guide" });
    let r = await OFm.move(dep, oShip.id, BUYER, "ship", {});
    check("C1. the buyer cannot mark it shipped (403)", r.status === 403 && oShip.status === "paid", J(r));
    r = await OFm.move(dep, oShip.id, STRANGER, "ship", {});
    check("C2. anyone else: 404, nothing changes", r.status === 404 && oShip.status === "paid", J(r));
    r = await OFm.move(dep, oShip.id, BUYER, "deliver", {});
    check("C3. delivered before shipped is refused (409 wrong_step)", r.status === 409 && r.body.reason === "wrong_step" && oShip.status === "paid", J(r));
    r = await OFm.move(dep, oShip.id, SELLER, "ship", { carrier: "fedx" });
    check("C4. a carrier that is not one of the five: 400", r.status === 400 && r.body.field === "carrier" && oShip.status === "paid", J(r));
    r = await OFm.move(dep, oShip.id, SELLER, "ship", { tracking_number: "9400<script>" });
    check("C5. a tracking number with other characters: 400", r.status === 400 && r.body.field === "tracking_number", J(r));
    r = await OFm.move(dep, oShip.id, SELLER, "ship", {});
    check("C6. the seller marks it shipped with no tracking number: USPS by default, none stored, shipped_at written", r.status === 200 && oShip.status === "shipped" &&
      oShip.carrier === "usps" && oShip.tracking_number === null && oShip.shipped_at === NOW, J(oShip));
    r = await OFm.move(dep, oShip.id, SELLER, "ship", {});
    check("C7. shipping twice is refused (409)", r.status === 409 && r.body.reason === "wrong_step", J(r));
    r = await OFm.move(dep, oShip.id, SELLER, "deliver", {});
    check("C8. the seller cannot mark it delivered (403)", r.status === 403 && oShip.status === "shipped", J(r));
    r = await OFm.move(dep, oShip.id, BUYER, "deliver", {});
    check("C9. the buyer marks it delivered: delivered_at written", r.status === 200 && oShip.status === "delivered" && oShip.delivered_at === NOW, J(oShip));
    r = await OFm.move(dep, oPick.id, BUYER, "deliver", {});
    check("C10. a pickup order has no Delivered step (409 wrong_kind)", r.status === 409 && r.body.reason === "wrong_kind", J(r));
    r = await OFm.move(dep, oPick.id, SELLER, "picked_up", {});
    check("C11. \"I picked it up\" is the buyer's (403 for the seller)", r.status === 403, J(r));
    r = await OFm.move(dep, oPick.id, SELLER, "handed_over", {});
    check("C12. the seller marks a pickup Handed over: picked_up", r.status === 200 && oPick.status === "picked_up" && oPick.delivered_at === NOW, J(oPick));
    r = await OFm.move(dep, oSvc.id, SELLER, "done", {});
    check("C13. \"It is done\" is the buyer's (403 for the seller)", r.status === 403 && oSvc.status === "paid", J(r));
    r = await OFm.move(dep, oSvc.id, BUYER, "picked_up", {});
    check("C14. a service has no pickup step (409 wrong_kind)", r.status === 409 && r.body.reason === "wrong_kind", J(r));
    r = await OFm.move(dep, oSvc.id, BUYER, "done", {});
    check("C15. the buyer marks a service done", r.status === 200 && oSvc.status === "done", J(oSvc));
    const moves = ["ship", "deliver", "picked_up", "handed_over", "done"];
    let any = false; for (const m of moves) for (const who of [BUYER, SELLER]) { const x = await OFm.move(dep, oDig.id, who, m, {}); if (x.status === 200) any = true; }
    check("C16. a digital order has no move at all (Paid, then Download)", !any && oDig.status === "paid");
    const T2 = addOrder(db, 6, Object.assign({ status: "completed" }, SHIP_TO));
    r = await OFm.move(dep, T2.id, SELLER, "ship", { carrier: "ups", tracking_number: "1Z 999 AA1 01 2345 6784" });
    check("C17. an order from before 212 ('completed') ships like a paid one; the number stored without spaces", r.status === 200 && T2.status === "shipped" && T2.carrier === "ups" && T2.tracking_number === "1Z999AA10123456784", J(T2));
    check("C18. the carriers' pages: USPS, UPS, FedEx, DHL link with the number; Other has none", OFm.trackUrl("usps", "9400") === "https://tools.usps.com/go/TrackConfirmAction?tLabels=9400" &&
      OFm.trackUrl("ups", "1Z9") === "https://www.ups.com/track?loc=en_US&tracknum=1Z9" && OFm.trackUrl("fedex", "77") === "https://www.fedex.com/fedextrack/?trknbr=77" &&
      /^https:\/\/www\.dhl\.com\/.*tracking-id=55$/.test(OFm.trackUrl("dhl", "55")) && OFm.trackUrl("other", "55") === null && OFm.trackUrl("usps", null) === null);
    check("C19. no move ever touched a wallet", wallet(db, SELLER) === 500 && wallet(db, BUYER) === 30 && db.t.wallet_transactions.length === 0 && db.rpcCalls.length === 0);
  }

  // ── D. auto-complete ──
  console.log("\nD. auto-complete (rules 1 and 2)");
  {
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    const s13 = addOrder(db, 10, Object.assign({ status: "shipped", shipped_at: ago(13.9), carrier: "usps", created_at: ago(16) }, SHIP_TO));
    const s15 = addOrder(db, 11, Object.assign({ status: "shipped", shipped_at: ago(14.1), carrier: "usps", created_at: ago(16) }, SHIP_TO));
    const sDisp = addOrder(db, 12, Object.assign({ status: "shipped", shipped_at: ago(20), carrier: "usps", created_at: ago(22) }, SHIP_TO));
    db.t.marketplace_disputes.push({ id: "f3000000-0000-4000-8000-000000000001", order_id: sDisp.id, buyer_id: BUYER, seller_id: SELLER, status: "open", reason: "never_arrived", details: "x", photos: [] });
    const p15 = addOrder(db, 13, { listing_id: L_PICK, created_at: ago(14.2) }), p13 = addOrder(db, 14, { listing_id: L_PICK, created_at: ago(13.5) });
    const v15 = addOrder(db, 15, { listing_id: L_SVC, created_at: ago(15) }), dig = addOrder(db, 16, { listing_id: L_EBOOK, is_digital: true, created_at: ago(20) });
    const unshipped = addOrder(db, 17, Object.assign({ created_at: ago(20) }, SHIP_TO));
    const old = addOrder(db, 18, { listing_id: L_EBOOK, is_digital: true, created_at: ago(31) }), oldDisp = addOrder(db, 19, Object.assign({ status: "shipped", shipped_at: ago(31), created_at: ago(31), carrier: "usps" }, SHIP_TO));
    db.t.marketplace_disputes.push({ id: "f3000000-0000-4000-8000-000000000002", order_id: oldDisp.id, buyer_id: BUYER, seller_id: SELLER, status: "info_requested", reason: "damaged", details: "x", photos: [] });
    const refundedOld = addOrder(db, 20, { status: "refunded", refunded_at: ago(40), closed_at: ago(40), created_at: ago(45) });
    const w0 = J(db.t.user_wallets);
    const n = await OFm.autoCompleteTick(dep);
    check("D1. shipped 14 days ago (and a bit): delivered", s15.status === "delivered" && s15.delivered_at === NOW, J(s15));
    check("D2. shipped 13.9 days ago: not yet", s13.status === "shipped" && s13.delivered_at === null);
    check("D3. an open dispute holds it, however long ago it shipped (also asked for more)", sDisp.status === "shipped" && oldDisp.status === "shipped" && !oldDisp.closed_at);
    check("D4. a pickup paid 14 days ago: picked up; 13.5 days: not yet", p15.status === "picked_up" && p15.delivered_at === NOW && p13.status === "paid");
    check("D5. a service paid 15 days ago: done", v15.status === "done" && v15.delivered_at === NOW, J(v15));
    check("D6. a digital order and an unshipped order that ships are never moved", dig.status === "paid" && unshipped.status === "paid");
    check("D7. closed 30 days after paying (no open dispute); younger orders and a disputed one stay open; a refunded one is left as it is",
      !!old.closed_at && !dig.closed_at && !s15.closed_at && !oldDisp.closed_at && refundedOld.closed_at === ago(40), J([old.closed_at, dig.closed_at]));
    check("D8. the counts, and no BizCash moved, no rpc called", n.delivered === 1 && n.picked_up === 1 && n.done === 1 && n.closed === 1 && n.failed === 0 && J(db.t.user_wallets) === w0 &&
      db.t.wallet_transactions.length === 0 && db.rpcCalls.length === 0, J(n));
    const noticeTo = (id, title) => db.t.notifications.filter(x => x.user_id === id && x.title === title && x.object_id === id);
    const dn = db.t.notifications.find(x => x.object_id === s15.id);
    check("D9. the seller is told it was marked delivered after 14 days, linked to the order", !!dn && dn.user_id === SELLER && dn.title === "Delivered" && /14 days after it shipped/.test(dn.message) && dn.link === "/order.html?id=" + s15.id, J(dn));
    const n2 = await OFm.autoCompleteTick(dep);
    check("D10. a second run changes nothing", n2.delivered === 0 && n2.picked_up === 0 && n2.done === 0 && n2.closed === 0, J(n2));
    void noticeTo;
  }

  // ── E. disputes ──
  console.log("\nE. disputes (rule 3) and their photos");
  {
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    const o = addOrder(db, 30, Object.assign({ status: "shipped", shipped_at: ago(11), carrier: "usps", tracking_number: "9400100000000000000000", created_at: ago(13) }, SHIP_TO));
    const late = addOrder(db, 31, Object.assign({ created_at: ago(30.5) }, SHIP_TO)), justIn = addOrder(db, 32, Object.assign({ created_at: ago(29.5) }, SHIP_TO));
    const card = addOrder(db, 33, { payment_method: "usd", amount_bfc: 0 });
    let r = await OFm.openDispute(dep, o.id, SELLER, { reason: "never_arrived", details: "x" }, []);
    check("E1. the seller cannot open one (403)", r.status === 403 && db.t.marketplace_disputes.length === 0, J(r));
    r = await OFm.openDispute(dep, o.id, STRANGER, { reason: "never_arrived", details: "x" }, []);
    check("E2. anyone else: 404", r.status === 404, J(r));
    r = await OFm.openDispute(dep, late.id, BUYER, { reason: "never_arrived", details: "Nothing came." }, []);
    check("E3. 30 and a half days after paying: refused (late)", r.status === 409 && r.body.reason === "late", J(r));
    r = await OFm.openDispute(dep, card.id, BUYER, { reason: "never_arrived", details: "Nothing came." }, []);
    check("E4. an order paid by card: refused (not BizCash)", r.status === 409 && r.body.reason === "not_bizcash", J(r));
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "lost", details: "x" }, []);
    check("E5. a reason outside the four: 400", r.status === 400 && r.body.field === "reason", J(r));
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "   " }, []);
    check("E6. empty details: 400", r.status === 400 && r.body.field === "details", J(r));
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "x" }, [png(), png(), png(), png(), png()]);
    check("E7. five photos: refused, nothing stored", r.status === 400 && r.body.reason === "photos_many" && db.files.length === 0, J(r));
    const txt = { fieldname: "photos", originalname: "a.png", mimetype: "image/png", buffer: Buffer.from("not a picture at all"), size: 20 };
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "x" }, [png(), txt]);
    check("E8. a file that is not a picture: refused (415), nothing stored", r.status === 415 && db.files.length === 0, J(r));
    const gif = { fieldname: "photos", originalname: "a.gif", mimetype: "image/gif", buffer: Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64"), size: 42 };
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "x" }, [gif]);
    check("E9. a GIF (a picture, but not JPEG, PNG or WebP): refused (415)", r.status === 415 && r.body.reason === "type" && db.files.length === 0, J(r));
    const big = png(); big.buffer = Buffer.concat([PNG, Buffer.alloc(600 * 1024)]);
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "x" }, [big]);
    check("E10. over 600 KB: refused (413)", r.status === 413 && db.files.length === 0, J(r));
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "never_arrived", details: "Shipped Dec 1, tracking shows no movement since." }, [png(), png()]);
    const dRow = db.t.marketplace_disputes[0];
    check("E11. the buyer opens it: open, never_arrived, the details, two photos", r.status === 200 && !!dRow && dRow.status === "open" && dRow.reason === "never_arrived" && dRow.photos.length === 2, J(r));
    check("E12. the photos are in the private bucket under disputes/<order>/<buyer>/<32 hex>.png, never under a public bucket",
      db.files.length === 2 && db.files.every(f => f.bucket === "bf-digital-goods" && new RegExp("^disputes/" + o.id + "/" + BUYER + "/[0-9a-f]{32}\\.png$").test(f.key) && f.opts.upsert === false), J(db.files));
    check("E13. the answer shows them only as signed links (sign/, a token, 600 s); no public URL was ever made",
      r.body.dispute.photos.length === 2 && r.body.dispute.photos.every(u => /\/object\/sign\/bf-digital-goods\/disputes\/.*\?token=t&expires=600$/.test(u)) && db.publicCalls === 0, J(r.body.dispute.photos));
    const fake2 = fakeFor(db);
    const forged = await OFm.signPhotos(fake2.client.storage, o.id, ["disputes/" + late.id + "/" + BUYER + "/" + "a".repeat(32) + ".png", "media/x.png", dRow.photos[0]]);
    check("E14. a stored name outside this order's folder is never signed", forged.length === 1 && forged[0].indexOf(dRow.photos[0]) !== -1, J(forged));
    const filesBefore = db.files.length;
    r = await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "Again." }, [png()]);
    check("E15. a second dispute on the order: refused (one per order) before any photo is stored", r.status === 409 && r.body.reason === "twice" && db.t.marketplace_disputes.length === 1 && db.files.length === filesBefore, J([r, db.files.length - filesBefore]));
    r = await OFm.openDispute(dep, justIn.id, BUYER, { reason: "other", details: "Wrong colour." }, []);
    check("E16. 29 and a half days after paying: opened", r.status === 200 && db.t.marketplace_disputes.length === 2, J(r));
    r = await OFm.answerDispute(dep, o.id, BUYER, { text: "More" }, []);
    check("E17. the buyer cannot add more before BizForce asks (409)", r.status === 409, J(r));
    r = await OFm.answerDispute(dep, o.id, SELLER, { text: "I shipped it on time. Here is the receipt." }, [png()]);
    check("E18. the seller answers: text, one photo (in the seller's folder), signed", r.status === 200 && dRow.seller_reply === "I shipped it on time. Here is the receipt." && dRow.seller_photos.length === 1 &&
      new RegExp("^disputes/" + o.id + "/" + SELLER + "/").test(dRow.seller_photos[0]) && /\/object\/sign\//.test(r.body.dispute.seller_photos[0]), J(dRow));
    r = await OFm.answerDispute(dep, o.id, SELLER, { text: "And again" }, []);
    check("E19. the seller answers once (409 the second time)", r.status === 409 && dRow.seller_reply === "I shipped it on time. Here is the receipt.", J(r));
    let dv = await OFm.disputeView(fake.client.storage, dRow, "seller");
    check("E20. the view: the seller can no longer answer; the buyer cannot yet", dv.can_answer === false && (await OFm.disputeView(fake.client.storage, dRow, "buyer")).can_answer === false);
    r = await OFm.decide(dep, dRow.id, OWNER, { action: "ask" });
    check("E21. the owner asks both for more: info_requested", r.status === 200 && dRow.status === "info_requested" && dRow.info_asked_at === NOW, J(r));
    r = await OFm.decide(dep, dRow.id, OWNER, { action: "ask" });
    check("E22. ...only once (409)", r.status === 409 && r.body.reason === "asked_once", J(r));
    r = await OFm.answerDispute(dep, o.id, BUYER, { text: "The tracking page says label created only." }, []);
    const r2 = await OFm.answerDispute(dep, o.id, SELLER, { text: "The post office receipt is attached." }, [png()]);
    check("E23. each side adds one more reply", r.status === 200 && r2.status === 200 && dRow.buyer_more === "The tracking page says label created only." && dRow.seller_more === "The post office receipt is attached.");
    const r3 = await OFm.answerDispute(dep, o.id, BUYER, { text: "x" }, []), r4 = await OFm.answerDispute(dep, o.id, SELLER, { text: "x" }, []);
    check("E24. ...and only one each", r3.status === 409 && r4.status === 409);
    r = await OFm.decide(dep, dRow.id, STRANGER, { action: "bogus" });
    check("E25. an unknown decision: 400", r.status === 400, J(r));
    r = await OFm.decide(dep, dRow.id, OWNER, { action: "seller", note: "The receipt shows it was posted." });
    check("E26. the owner sides with the seller: seller_won, decided, the order closed", r.status === 200 && dRow.status === "seller_won" && dRow.decided_by === OWNER && dRow.decided_at === NOW && o.closed_at === NOW, J(r));
    r = await OFm.decide(dep, dRow.id, OWNER, { action: "refund" });
    check("E27. a decided dispute cannot be decided again (409)", r.status === 409 && o.status === "shipped", J(r));
    check("E28. the decision is in moderation_logs", db.t.moderation_logs.some(l => l.admin_id === OWNER && l.action === "dispute_seller" && l.target_user_id === SELLER));
    const view = BFm.orderView(o, SELLER, { dispute: await OFm.disputeView(fake.client.storage, dRow, "seller"), now: NOW_MS });
    check("E29. after the decision the seller can no longer refund (closed)", view.actions.refund === false && view.closed === true, J(view.actions));
  }

  // ── F. refunds ──
  console.log("\nF. refunds (rules 2, 4 and 5)");
  {
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    db.t.marketplace_listings.find(l => l.id === L_MUG).stock = 0; db.t.marketplace_listings.find(l => l.id === L_MUG).status = "sold";
    const o = addOrder(db, 40, SHIP_TO);
    let r = await OFm.sellerRefund(dep, o.id, BUYER, {});
    check("F1. the buyer cannot refund (403)", r.status === 403 && o.status === "paid", J(r));
    r = await OFm.sellerRefund(dep, o.id, SELLER, { reason: "x".repeat(301) });
    check("F2. a reason over 300 characters: 400", r.status === 400, J(r));
    r = await OFm.sellerRefund(dep, o.id, SELLER, { reason: "Out of stock" });
    check("F3. the seller refunds in full: 120 BFC from the seller to the buyer", r.status === 200 && wallet(db, SELLER) === 380 && wallet(db, BUYER) === 150, J([r, db.t.user_wallets]));
    check("F4. ...with a debit and a credit row", db.t.wallet_transactions.length === 2 && db.t.wallet_transactions[0].user_id === SELLER && db.t.wallet_transactions[0].type === "debit" &&
      db.t.wallet_transactions[1].user_id === BUYER && db.t.wallet_transactions[1].type === "credit" && db.t.wallet_transactions.every(w => w.amount === 120));
    check("F5. ...the order refunded and closed, with the reason", o.status === "refunded" && o.refunded_at === NOW && o.closed_at === NOW && o.refund_reason === "Out of stock");
    const mug = db.t.marketplace_listings.find(l => l.id === L_MUG);
    check("F6. ...the stock back: 0 to 1, and the sold-out listing on sale again", mug.stock === 1 && mug.status === "active", J(mug));
    r = await OFm.sellerRefund(dep, o.id, SELLER, {});
    check("F7. a refunded order cannot be refunded again (409)", r.status === 409 && r.body.reason === "refunded" && wallet(db, BUYER) === 150, J(r));
    const vase = addOrder(db, 41, Object.assign({ listing_id: L_VASE, listing_title: "Vase" }, SHIP_TO));
    r = await OFm.sellerRefund(dep, vase.id, SELLER, {});
    check("F8. a physical item with no stock limit that was sold goes back on sale", r.status === 200 && db.t.marketplace_listings.find(l => l.id === L_VASE).status === "active");
    const ebook = addOrder(db, 42, { listing_id: L_EBOOK, is_digital: true });
    r = await OFm.sellerRefund(dep, ebook.id, SELLER, {});
    const eb = db.t.marketplace_listings.find(l => l.id === L_EBOOK);
    check("F9. a digital item with no stock stays as it was", r.status === 200 && eb.status === "active" && eb.stock === null);
    const closed = addOrder(db, 43, { created_at: ago(31) });
    r = await OFm.sellerRefund(dep, closed.id, SELLER, {});
    check("F10. 31 days after paying with no dispute the order is closed: the seller's refund is refused", r.status === 409 && r.body.reason === "closed" && closed.status === "paid", J(r));
    db.rpcCalls.length = 0;
    const closedDirect = await fake.client.rpc("bfc_refund_order", { p_order: closed.id, p_actor: SELLER, p_mode: "seller", p_reason: null });
    check("F11. ...and the database refuses it too ('order closed')", !!closedDirect.error && /order closed/.test(closedDirect.error.message));
    const openOld = addOrder(db, 44, { created_at: ago(35) });
    db.t.marketplace_disputes.push({ id: "f3000000-0000-4000-8000-000000000044", order_id: openOld.id, buyer_id: BUYER, seller_id: SELLER, status: "open", reason: "damaged", details: "x", photos: [] });
    r = await OFm.sellerRefund(dep, openOld.id, SELLER, {});
    check("F12. with an open dispute the order stays open past 30 days: the seller may refund, and the dispute is marked refunded", r.status === 200 && openOld.status === "refunded" &&
      db.t.marketplace_disputes.find(d => d.order_id === openOld.id).status === "refunded");
    credit(db, SELLER, 500);   // the four refunds above took 480 of the 500
    const lapsed = addOrder(db, 45, { buyer_id: LAPSED });
    r = await OFm.sellerRefund(dep, lapsed.id, SELLER, {});
    check("F13. a buyer whose membership lapsed (no wallet row, not a member) is refunded", r.status === 200 && wallet(db, LAPSED) === 120, J(r));
    const test = addOrder(db, 46, { buyer_id: TEST_BUYER }), before = wallet(db, SELLER);
    r = await OFm.sellerRefund(dep, test.id, SELLER, {});
    check("F14. a test-account buyer never receives BizCash: refused, nothing moved", r.status === 409 && r.body.reason === "test_buyer" && test.status === "paid" && wallet(db, SELLER) === before && wallet(db, TEST_BUYER) === null, J(r));
    db.t.users.push({ id: "66666666-6666-4666-8666-666666666666", role: "user", email: " Someone+BFtest7@example.com " });
    const test2 = addOrder(db, 47, { buyer_id: "66666666-6666-4666-8666-666666666666" });
    r = await OFm.sellerRefund(dep, test2.id, SELLER, {});
    check("F15. ...nor a +bftest address (trimmed, any case)", r.status === 409 && r.body.reason === "test_buyer", J(r));
    db.t.user_wallets.find(w => w.user_id === SELLER).balance = 50;
    const short = addOrder(db, 48, {});
    r = await OFm.sellerRefund(dep, short.id, SELLER, {});
    check("F16. a seller short of the amount cannot refund (409 short), nothing moved", r.status === 409 && r.body.reason === "short" && short.status === "paid" && wallet(db, SELLER) === 50, J(r));
  }
  {
    // the owner refund with a short seller (rule 5)
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    db.t.user_wallets.find(w => w.user_id === SELLER).balance = 45;
    const o = addOrder(db, 50, Object.assign({ status: "shipped", shipped_at: ago(11), carrier: "usps" }, SHIP_TO));
    db.t.marketplace_disputes.push({ id: "f3000000-0000-4000-8000-000000000050", order_id: o.id, buyer_id: BUYER, seller_id: SELLER, status: "open", reason: "never_arrived", details: "x", photos: [], info_asked_at: null });
    const dId = "f3000000-0000-4000-8000-000000000050";
    let r = await OFm.decide(dep, dId, SELLER, { action: "refund" });
    check("F17. only an admin decides a refund ('not the owner' from the database)", r.status === 403 && o.status === "shipped" && wallet(db, SELLER) === 45, J(r));
    const noD = addOrder(db, 51, {});
    const direct = await fake.client.rpc("bfc_refund_order", { p_order: noD.id, p_actor: OWNER, p_mode: "owner", p_reason: null });
    check("F18. the owner mode needs an open dispute", !!direct.error && /no open dispute/.test(direct.error.message) && noD.status === "paid");
    r = await OFm.decide(dep, dId, OWNER, { action: "refund", note: "No proof of posting." });
    const debt = db.t.marketplace_refund_debts[0];
    check("F19. the owner refunds: the seller's 45 moves now, 75 is recorded as owed", r.status === 200 && r.body.owed === 75 && wallet(db, SELLER) === 0 && wallet(db, BUYER) === 75 &&
      !!debt && debt.remaining_bfc === 75 && debt.amount_bfc === 75 && debt.status === "open" && o.status === "refunded", J([r.body.owed, db.t.user_wallets, debt]));
    const act = db.t.marketplace_listings.filter(l => l.seller_id === SELLER && l.paused_for_debt);
    check("F20. ...the seller's active listings are paused for the debt (the mug's stock back first, then paused too); sold ones are left",
      act.map(l => l.id).sort().join() === [L_MUG, L_SVC, L_EBOOK, L_OTHER].sort().join() && act.every(l => l.status === "paused") &&
      db.t.marketplace_listings.find(l => l.id === L_MUG).stock === 3 && db.t.marketplace_listings.find(l => l.id === L_PICK).status === "sold", J(db.t.marketplace_listings.map(l => [l.id.slice(-2), l.status, l.paused_for_debt])));
    check("F21. ...the dispute refunded and decided by the owner, the note kept", db.t.marketplace_disputes[0].status === "refunded" && db.t.marketplace_disputes[0].decided_by === OWNER && db.t.marketplace_disputes[0].decision_note === "No proof of posting.");
    let n = await OFm.debtTick(dep);
    check("F22. the debt job with the seller still at 0: nothing moves, the listings stay paused", n.checked === 1 && n.moved === 0 && debt.remaining_bfc === 75 && act.every(l => l.status === "paused"), J(n));
    credit(db, SELLER, 30);
    n = await OFm.debtTick(dep);
    check("F23. the seller earns 30: it goes to the buyer at once; 45 still owed, still paused", n.moved === 30 && debt.remaining_bfc === 45 && wallet(db, SELLER) === 0 && wallet(db, BUYER) === 105 && act.every(l => l.status === "paused"), J([n, debt]));
    credit(db, SELLER, 100);
    n = await OFm.debtTick(dep);
    check("F24. the seller has enough: the rest (45) is paid, the debt settled, every paused listing back on sale", n.moved === 45 && n.settled === 1 && n.restored === 4 && debt.status === "settled" &&
      debt.remaining_bfc === 0 && wallet(db, SELLER) === 55 && wallet(db, BUYER) === 150 && act.every(l => l.status === "active" && l.paused_for_debt === false), J([n, debt]));
    const settledTo = db.t.notifications.filter(x => x.title === "Your refund is complete" || x.title === "Refund paid");
    check("F25. ...and both are told, linked to the order", settledTo.length === 2 && settledTo.every(x => x.link === "/order.html?id=" + o.id && x.object_type === "order"), J(settledTo));
    n = await OFm.debtTick(dep);
    check("F26. a settled debt is not asked again", n.checked === 0 && n.moved === 0, J(n));
    check("F27. every BizCash move came in pairs (a debit and a credit of the same amount)", db.t.wallet_transactions.length === 6 &&
      [0, 2, 4].every(i => db.t.wallet_transactions[i].type === "debit" && db.t.wallet_transactions[i + 1].type === "credit" && db.t.wallet_transactions[i].amount === db.t.wallet_transactions[i + 1].amount));
  }

  // ── G. notices ──
  console.log("\nG. notices, in-app and pushed, each opening the order page");
  {
    const db = mkDb(), fake = fakeFor(db), dep = depsFor(db, fake);
    const o = addOrder(db, 60, SHIP_TO);
    await OFm.move(dep, o.id, SELLER, "ship", { carrier: "usps", tracking_number: "9400" });
    await OFm.move(dep, o.id, BUYER, "deliver", {});
    await OFm.openDispute(dep, o.id, BUYER, { reason: "damaged", details: "Cracked." }, []);
    const dRow = db.t.marketplace_disputes[0];
    await OFm.decide(dep, dRow.id, OWNER, { action: "ask" });
    await OFm.decide(dep, dRow.id, OWNER, { action: "refund" });
    const p = addOrder(db, 61, { listing_id: L_PICK }); await OFm.move(dep, p.id, BUYER, "picked_up", {});
    const v = addOrder(db, 62, { listing_id: L_SVC }); await OFm.move(dep, v.id, BUYER, "done", {});
    const rf = addOrder(db, 63, {}); await OFm.sellerRefund(dep, rf.id, SELLER, { reason: "Damaged in my studio" });
    const N = db.t.notifications, by = (u, t) => N.filter(x => x.user_id === u && x.title === t);
    check("G1. the buyer: \"Your order shipped\" (with USPS)", by(BUYER, "Your order shipped").length === 1 && /with USPS/.test(by(BUYER, "Your order shipped")[0].message));
    check("G2. the seller: Delivered, Picked up, Done", by(SELLER, "Delivered").length === 1 && by(SELLER, "Picked up").length === 1 && by(SELLER, "Done").length === 1);
    check("G3. the seller and the owner: a dispute was opened (the owner's opens Moderation's Disputes tab)", by(SELLER, "A dispute was opened").length === 1 &&
      by(OWNER, "New dispute to decide").length === 1 && by(OWNER, "New dispute to decide")[0].link === "/moderation.html?tab=disputes");
    check("G4. both: asked for more, and the decision", by(BUYER, "BizForce asked for more").length === 1 && by(SELLER, "BizForce asked for more").length === 1 &&
      by(BUYER, "Dispute decided: refunded").length === 1 && by(SELLER, "Dispute decided: refunded").length === 1);
    check("G5. both: the seller's refund (the buyer sees the reason)", by(BUYER, "You were refunded").length === 1 && /The seller said: Damaged in my studio/.test(by(BUYER, "You were refunded")[0].message) && by(SELLER, "Refund sent").length === 1);
    const party = N.filter(x => x.user_id !== OWNER);
    check("G6. every notice to a party is type order, names the order and links to /order.html?id=<it> (" + party.length + ")", party.length === 11 &&
      party.every(x => x.type === "order" && x.object_type === "order" && x.link === "/order.html?id=" + x.object_id && x.read === false), J(party.map(x => [x.title, x.link])));
    check("G7. every notice was pushed with the same title and link", db.pushes.length === N.length && N.every(x => db.pushes.some(q => q.u === x.user_id && q.p.title === x.title && q.p.url === x.link)), db.pushes.length + " of " + N.length);
    check("G8. Handed over (the seller's own tap) tells nobody", OFm.moveNotices("handed_over", p, false).length === 0);
  }

  // ── H. the server ──
  console.log("\nH. the server");
  const ROUTES = [["post", "/api/marketplace/orders/:id/step"], ["post", "/api/marketplace/orders/:id/refund"], ["post", "/api/marketplace/orders/:id/dispute"], ["post", "/api/marketplace/orders/:id/dispute/answer"],
    ["get", "/api/admin/disputes"], ["get", "/api/admin/disputes/:id"], ["post", "/api/admin/disputes/:id/decide"]];
  check("H1. the seven routes are in server.js, each once", ROUTES.every(([m, p]) => count(srv, "app." + m + "(\"" + p + "\",") === 1));
  const RAm = T.libRequire("./lib/routeAccess");
  check("H2. the four order routes are free (a lapsed member still finishes an order); the three dispute routes admin",
    ROUTES.slice(0, 4).every(([m, p]) => RAm.groupOf(m + " " + p) === "F") && ROUTES.slice(4).every(([m, p]) => RAm.groupOf(m + " " + p) === "A"), J(ROUTES.map(([m, p]) => RAm.groupOf(m + " " + p))));
  check("H3. each admin route is behind requireAuth and requireAdmin", ROUTES.slice(4).every(([m, p]) => has(srv, "app." + m + "(\"" + p + "\", requireAuth, requireAdmin, async function")));
  check("H4. the dispute routes take at most 4 photos of 600 KB (the post photo limit) in memory",
    has(srv, "multer({ storage: multer.memoryStorage(), limits: { fileSize: require(\"./lib/postMedia\").PHOTO_MAX_BYTES, files: 4 } });") &&
    has(srv, "disputePhotoUpload.array(\"photos\", 4)") && count(srv, "requireAuth, disputePhotos, async function") === 2);
  check("H5. the jobs: auto-complete at :35 and refund debts at :50, both hourly in UTC, each on unless its flag is exactly \"false\"",
    has(srv, "if (require(\"./lib/orderFlow\").autoCompleteEnabled(process.env)) {\n    cron.schedule(\"35 * * * *\", function () {") &&
    has(srv, "if (require(\"./lib/orderFlow\").refundDebtsEnabled(process.env)) {\n    cron.schedule(\"50 * * * *\", function () {") &&
    OFm.autoCompleteEnabled({}) && !OFm.autoCompleteEnabled({ ENABLE_ORDER_AUTOCOMPLETE: "false" }) && OFm.refundDebtsEnabled({ ENABLE_REFUND_DEBTS: "0" }) && !OFm.refundDebtsEnabled({ ENABLE_REFUND_DEBTS: "false" }));
  check("H6. a listing paused for a debt cannot be put back on sale by its seller (409 paused_for_debt)",
    has(srv, "if (!owing.error && owing.data && owing.data.paused_for_debt === true) return res.status(409).json({ error: require(\"./lib/orderFlow\").MESSAGES.pausedForDebt, reason: \"paused_for_debt\" });"));
  check("H7. a refunded order's file is not served", has(srv, "if (order.status === \"refunded\") return res.status(403).json({ error: \"This order was refunded, so its download is closed.\", reason: \"refunded\" });"));
  check("H8. orderFlow never makes a public URL (no getPublicUrl, no public bucket)", (FILES[OF] || "").indexOf("getPublicUrl") === -1 && (FILES[OF] || "").indexOf("bf-public") === -1 && has(FILES[OF], "const PHOTO_BUCKET = \"bf-digital-goods\";"));
  const ydm = T.libRequire("./lib/yourData");
  const ydT = (ydm.DATA || []).map(d => d.table);
  check("H9. backup, schemaCheck and Your data name both tables", has(FILES[BK], "  \"marketplace_disputes\",") && has(FILES[BK], "  \"marketplace_refund_debts\",") &&
    has(FILES[SC], "[\"marketplace_disputes\", \"212_orders_fulfilment.sql\"]") && has(FILES[SC], "[\"marketplace_refund_debts\", \"212_orders_fulfilment.sql\"]") &&
    ydT.indexOf("marketplace_disputes") !== -1 && ydT.indexOf("marketplace_refund_debts") !== -1, J(ydT.filter(t => /marketplace/.test(t))));
  {
    // the step and refund routes, run over the fixtures
    const db = mkDb(), fake = fakeFor(db);
    const o = addOrder(db, 70, SHIP_TO);
    const stubs = { supabase: fake.client, nowIso: () => NOW, sendPushToUser: async (u, p) => { db.pushes.push({ u, p }); }, storageGuard: async () => null,
      storageAccountReserve: async () => null, storageAccountRelease: async () => {}, requireAdmin: 0 };
    const step = H.route(srv, "post", "/api/marketplace/orders/:id/step", stubs, T.libRequire), refund = H.route(srv, "post", "/api/marketplace/orders/:id/refund", stubs, T.libRequire);
    const get = H.route(srv, "get", "/api/marketplace/orders/:id", stubs, T.libRequire);
    check("H10. the step, refund and order routes run in the vm", !!step && !!refund && !!get);
    if (step && refund && get) {
      let r = await step({ user: { id: SELLER }, params: { id: o.id }, body: { step: "ship", carrier: "usps", tracking_number: "9400 1000 0000 0000 0000 00" } });
      check("H11. POST step ship answers the redrawn view: shipped, Delivered current for the seller, Track to USPS", r.status === 200 && r.body.view && r.body.view.status === "shipped" &&
        r.body.view.timeline[1].state === "done" && r.body.view.tracking.url === "https://tools.usps.com/go/TrackConfirmAction?tLabels=9400100000000000000000", J(r.body));
      r = await get({ user: { id: BUYER }, params: { id: o.id } });
      check("H12. the buyer's order page: Mark delivered, the 14-day line, Open a dispute", r.status === 200 && r.body.view.actions.deliver === true && r.body.view.actions.dispute === true &&
        r.body.view.auto_note === "If you do nothing, it is marked delivered 14 days after it shipped.", J(r.body.view));
      r = await refund({ user: { id: SELLER }, params: { id: o.id }, body: { reason: "Damaged" } });
      check("H13. POST refund: the view is refunded, closed, no actions left but messaging", r.status === 200 && r.body.view.status === "refunded" && r.body.view.closed === true &&
        Object.keys(r.body.view.actions).every(k => r.body.view.actions[k] === false), J(r.body.view && r.body.view.actions));
      r = await step({ user: { id: STRANGER }, params: { id: o.id }, body: { step: "deliver" } });
      check("H14. a stranger: 404", r.status === 404, J(r));
    }
  }

  // ── I. the pages ──
  console.log("\nI. the pages");
  const P = FILES[ORDER] || "", M = FILES[MOD] || "", MP = FILES[PURCHASES] || "";
  check("I1. CB3SellerShip: \"Ship it\", TRACKING NUMBER (OPTIONAL), the carrier picker 110 px with USPS first, \"Paste the tracking number\", Mark shipped, Message buyer and Refund in full side by side (#FCA5A5 on #5B2333)",
    has(FILES[BF], "step(\"shipped\", \"Ship it\", null, \"current\", \"Mark it shipped when it is on its way\")") && has(P, "Tracking number (optional)</div>") && has(P, ".o-label{font-size:11px;font-weight:600;letter-spacing:1.6px;color:#8E9BBF;line-height:normal}") &&
    has(P, "var CARRIERS = [[\"usps\", \"USPS\"], [\"ups\", \"UPS\"], [\"fedex\", \"FedEx\"], [\"dhl\", \"DHL\"], [\"other\", \"Other\"]];") && has(P, ".o-shiprow select{width:110px;flex:none}") &&
    has(P, "placeholder=\"Paste the tracking number\"") && has(P, ">Mark shipped</button>") && has(P, "      .o-btn.o-refund{color:#FCA5A5;border-color:#5B2333}") && has(P, ">Refund in full</button>") && has(P, "      .o-row{gap:10px;flex-wrap:nowrap}"));
  check("I2. the board's sizes: fields 44 px on #0B1022 with #2B3A6B, the primary 48 px radius 14 #22D3EE to #8B5CF6 800 15 px, steps 22 px, the current dot #0F2A3A with a 2 px #22D3EE ring, connectors 2 x 14 #1B2547, gap 12",
    has(P, "      .o-fld{height:44px;min-height:44px;border-color:#2B3A6B;background:#0B1022;color:#E6EAF5;font-size:15px}") &&
    has(P, "      .o-pbtn{width:100%;height:48px;padding:0;border-radius:14px;background:linear-gradient(90deg,var(--bf-btn-a, #22D3EE),var(--bf-btn-b, #8B5CF6));color:var(--bf-btn-text, #070B18);font-size:15px;font-weight:800}") &&
    has(P, ".o-dot{width:22px;height:22px;border-radius:11px;") && has(P, "      .o-step.current .o-dot{background:#0F2A3A;border:2px solid var(--bf-accent-a, #22D3EE);color:var(--bf-accent-a, #22D3EE)}") &&
    has(P, "      .cb3 .o-line,.cb3 .o-line.done{height:14px;background:#1B2547}") && has(P, "      .order-body.cb3{gap:12px}"));
  check("I3. CB3BuyerShipped: the date, carrier and number with Track (cyan, the carrier's page, none for Other), Mark delivered, Message seller full width, the 14-day line, then \"Problem with this order? Open a dispute\"",
    has(P, "' <a class=\"o-track\" href=\"' + escapeHtml(t.url) + '\" target=\"_blank\" rel=\"noopener noreferrer\">Track</a>'") && has(P, "      .o-track{color:var(--bf-accent-a, #22D3EE);font-weight:400}") &&
    has(P, "a.deliver ? [\"deliver\", \"Mark delivered\"]") && has(P, "if (v.auto_note) foot.push(escapeHtml(v.auto_note));") && has(P, "foot.join(\"<br>\")") &&
    has(P, "'Problem with this order? <a class=\"o-cyan\" id=\"orderDisputeOpen\" href=\"#dispute\">Open a dispute</a>'"));
  check("I4. CB3Refund: a sheet over the dim layer, \"Refund in full?\", the board's sentence, the reason label and placeholder, \"Refund <n> BFC\" red, Cancel",
    has(P, "<h2 id=\"refundTitle\" tabindex=\"-1\">Refund in full?</h2>") && has(P, "  document.getElementById(\"refundTitle\").focus();") && has(P, "\" goes back to \" + escapeHtml(who) + \" and the order is closed as refunded. The item goes back on sale if it has stock. This cannot be undone.</p>\"") &&
    has(P, "Reason (optional, the buyer sees it)</div>") && has(P, "placeholder=\"Out of stock, damaged, other\"") && has(P, "<button type=\"button\" class=\"o-pbtn o-red\" id=\"refundGo\">Refund ' + escapeHtml(amount) + '</button>") &&
    has(P, ">Cancel</button>") && has(P, "background:rgba(3,5,12,.62)") && has(P, "border-radius:22px 22px 0 0;border:0;border-top:1px solid #2B3A6B;padding:10px 16px 24px") && has(P, "width:40px;height:5px") && has(P, "linear-gradient(90deg,#F87171,#DB2777)"));
  check("I5. CB3Dispute: the intro, WHAT HAPPENED with the four chips (Never arrived on), details 110 px, the dashed 56 px + tile with \"Add up to 4 photos\", Send to BizForce, the 30-day line; posted as multipart with the photos",
    has(P, "Tell BizForce what went wrong. The seller sees this and can answer. BizForce reviews both sides and decides.") && has(P, ">What happened</div>") &&
    has(P, "var REASONS = [[\"never_arrived\", \"Never arrived\"], [\"not_as_described\", \"Not as described\"], [\"damaged\", \"Damaged\"], [\"other\", \"Other\"]];") && has(P, "aria-pressed=\"' + (i ? \"false\" : \"true\") + '\"") &&
    has(P, "placeholder=\"Details (what you expected, what you got)\"") && has(P, "      textarea.o-fld{height:110px;min-height:110px;resize:none}") && has(P, ".o-add{width:56px;height:56px;flex:none;border:1px dashed #2B3A6B;") &&
    has(P, "Add up to 4 photos</span>") && has(P, ">Send to BizForce</button><div class=\"o-muted o-small o-center\">Open within 30 days of paying.</div>") &&
    has(P, "\"/dispute\", withPhotos(\"dispute\", { reason:") && has(P, "fd.append(\"photos\", b,") && has(P, "      .o-chip span{display:flex;align-items:center;height:38px;padding:0 14px;border-radius:18px;") && has(P, "      .o-add{width:58px;height:58px}"));
  check("I6. CB3Pickup: \"Local pickup\" on the item row, LOCAL PICKUP with the board's line, I picked it up; the seller's Handed over; a service's It is done",
    has(P, "if (v.kind === \"pickup\") bits.push(\"Local pickup\");") && has(P, "<div class=\"o-label\">Local pickup</div><div class=\"o-ship\">Arrange the time and place with the ") &&
    has(P, "[\"picked_up\", \"I picked it up\"]") && has(P, "[\"handed_over\", \"Handed over\"]") && has(P, "[\"done\", \"It is done\"]"));
  check("I7. the seller's Answer box: text and up to 4 photos to the answer route", has(P, "\"/dispute/answer\", withPhotos(\"answer\", { text: text })") && has(P, "photoPicker(\"answer\")"));
  check("I8. CB3ModDispute: the Disputes tab, \"Dispute\", the order label with its tag (#F2DC9A), the buyer (buyer) and seller (seller) cards, 44 px photos, the Timeline card, the three buttons",
    has(M, "data-tab=\"disputes\" aria-selected=\"false\">Disputes</button>") && has(M, "<h2 class=\"md-h\" id=\"mdTitle\">Dispute</h2>") && has(M, "background:#F2DC9A") &&
    has(M, "mdPart(x.buyer.name + \" (buyer)\", d.reason_label, d.details, d.photos)") && has(M, "mdPart(x.seller.name + \" (seller)\", \"\", d.seller_reply, d.seller_photos)") &&
    has(M, "      .md-thumbs img{width:44px;height:44px;border-radius:12px}") && has(M, "<div class=\"md-lbl\">Timeline</div>") && has(M, "\"Shipped \" + dayOnly(o.shipped_at) + (o.carrier_label && o.carrier !== \"other\" ? \" (\" + o.carrier_label + \")\" : \"\")") &&
    has(M, ">Refund the buyer in full</button>") && has(M, ">Side with the seller</button>") && has(M, "data-decide=\"ask\">Ask both for more</button>") && has(M, ".md-pbtn.md-red{background:linear-gradient(90deg,#F87171,#DB2777)}"));
  check("I9. the owner's refund asks for a second tap (it moves BizCash), and posts the decision", has(M, "        if (act === \"refund\" && armed !== b) {\n          armed = b; b.textContent = \"Tap again to refund \" + bfcWords(o.amount_bfc);") &&
    has(M, "call(\"POST\", \"/api/admin/disputes/\" + encodeURIComponent(d.id) + \"/decide\", { action: act })") && has(M, "selectTab(\"disputes\")"));
  check("I10. My Purchases names the new statuses", has(MP, "picked_up: \"Picked up\"") && has(MP, "escapeHtml(statusWords[p.status] || p.status || \"unknown\")"));

  // ── J. the view ──
  console.log("\nJ. orderView per board");
  {
    const base = { id: oid(80), order_number: 10002, buyer_id: BUYER, seller_id: SELLER, amount_bfc: 120, listing_title: "Hand-thrown ceramic mug", listing_id: L_MUG,
      status: "paid", is_digital: false, payment_method: "bfc", created_at: "2026-11-29T18:00:00.000Z" };
    const ppl = { seller: { name: "Maya Clay" }, buyer: { name: "Earth Rose" }, stock: 2, now: Date.parse("2026-12-02T12:00:00.000Z") };
    const sv = BFm.orderView(Object.assign({}, base, SHIP_TO), SELLER, ppl);
    check("J1. the seller, paid, ships: Paid done, Ship it current with the board's note, Delivered future; ship form and refund; 2 left",
      sv.timeline.map(s => s.label + ":" + s.state).join() === "Paid:done,Ship it:current,Delivered:future" && sv.timeline[1].note === "Mark it shipped when it is on its way" &&
      sv.actions.ship && sv.actions.refund && !sv.actions.dispute && sv.stock_left === 2 && sv.ship_name === "Earth Rose" && sv.ship_rest === "1234 Ocean View Blvd, San Diego, CA 92101", J(sv));
    const bv = BFm.orderView(Object.assign({}, base, SHIP_TO, { status: "shipped", shipped_at: "2026-12-01T15:00:00.000Z", carrier: "usps", tracking_number: "9400100000000000000000" }), BUYER, ppl);
    check("J2. the buyer, shipped: Paid, Shipped done with USPS and Track, Delivered current \"Tap when it arrives\"; Mark delivered and a dispute; no stock shown",
      bv.timeline.map(s => s.label + ":" + s.state).join() === "Paid:done,Shipped:done,Delivered:current" && bv.timeline[2].note === "Tap when it arrives" && bv.tracking.label === "USPS" &&
      bv.tracking.url === "https://tools.usps.com/go/TrackConfirmAction?tLabels=9400100000000000000000" && bv.actions.deliver && bv.actions.dispute && !bv.actions.refund && bv.stock_left === null, J(bv));
    const pv = BFm.orderView(Object.assign({}, base, { listing_id: L_PICK }), BUYER, ppl);
    check("J3. the buyer, pickup: Paid, Picked up current \"Tap when you have it\"; I picked it up; no ship-to", pv.kind === "pickup" && pv.timeline.map(s => s.label + ":" + s.state).join() === "Paid:done,Picked up:current" &&
      pv.timeline[1].note === "Tap when you have it" && pv.actions.picked_up && pv.ship_to === null, J(pv));
    const spv = BFm.orderView(Object.assign({}, base, { listing_id: L_PICK }), SELLER, ppl);
    check("J4. the seller, pickup: Handed over", spv.actions.handed_over && !spv.actions.picked_up);
    const svc = BFm.orderView(Object.assign({}, base, { listing_id: L_SVC }), BUYER, Object.assign({ listing_kind: "service" }, ppl));
    check("J5. a service: Paid, then Done (\"Tap when it is done\"); It is done", svc.kind === "service" && svc.timeline.map(s => s.label).join() === "Paid,Done" && svc.timeline[1].note === "Tap when it is done" && svc.actions.done, J(svc));
    const dig = BFm.orderView(Object.assign({}, base, { is_digital: true }), BUYER, ppl);
    check("J6. a digital order: Paid, then Download; no moves", dig.kind === "digital" && dig.timeline.map(s => s.label).join() === "Paid,Download" && dig.actions.download && !dig.actions.deliver && !dig.actions.done, J(dig));
    const late = BFm.orderView(Object.assign({}, base, SHIP_TO), BUYER, Object.assign({}, ppl, { now: Date.parse("2026-12-30T12:00:00.000Z") }));
    check("J7. 31 days after paying: no dispute link for the buyer, no refund for the seller", !late.actions.dispute && !BFm.orderView(Object.assign({}, base, SHIP_TO), SELLER, Object.assign({}, ppl, { now: Date.parse("2026-12-30T12:00:00.000Z") })).actions.refund);
    const card = BFm.orderView(Object.assign({}, base, { payment_method: "usd", amount_bfc: 0, is_digital: true, status: "completed" }), SELLER, ppl);
    check("J8. a card order (before 212, 'completed'): no BizCash refund, Paid then Download", !card.actions.refund && card.timeline.map(s => s.label).join() === "Paid,Download");
    const rv = BFm.orderView(Object.assign({}, base, SHIP_TO, { status: "refunded", refunded_at: "2026-12-02T10:00:00.000Z", refund_reason: "Out of stock", closed_at: "2026-12-02T10:00:00.000Z" }), BUYER, ppl);
    check("J9. refunded: Paid, Refunded; the reason; no action", rv.timeline.map(s => s.label).join() === "Paid,Refunded" && rv.refund.reason === "Out of stock" && Object.keys(rv.actions).every(k => !rv.actions[k]), J(rv));
    check("J10. anyone else still sees nothing", BFm.orderView(base, STRANGER, ppl) === null);
  }

  finish();
})().catch(e => { console.log("    FAIL  the check ran to the end  [" + (e && e.stack || e) + "]"); process.exit(1); });
