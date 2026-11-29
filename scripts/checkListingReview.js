#!/usr/bin/env node
/* ══════════════════════════════════════════════════════════════════════════
   scripts/checkListingReview.js — a listing the content filter is unsure of
   waits for review, like a post (CB1, Nov 28 2026, the owner's decision).

   BEFORE a listing whose text matched a review term (lib/contentPolicy.js,
   e.g. "wine") went up at once, status active, and waited in the moderation
   queue while public. AFTER:

     A. POST /api/marketplace/listings saves it as status pending, queues it
        (moderation_queue, source policy_screen, its findings) and answers 201
        { listing, review: true, message: LISTING_PENDING_MESSAGE }. Plain text
        is still active with no review field; a refused term still saves
        nothing.
     B. The Store agent's publish_listing does the same: pending and queued.
     C. PUT refuses a status change on a pending listing (409 listing_pending,
        nothing written); other edits of it, and a status change on an active
        listing, go through as before. update_listing refuses the same.
     D. Moderation (lib/moderation.js decide): keep puts a pending listing up
        (active) and tells the seller "Your listing is up" with its link; hide
        and remove leave it pending (never up) and take the existing path;
        keep on an active listing changes nothing on it.
     E. Public reads ask for status active, so a pending listing is not shown:
        every public GET route that reads marketplace_listings filters status
        active; the GET /api/marketplace/listings/:id route lifted over a
        pending row answers 404; migration 006's select policy is status
        'active' and 110 took anon's select away; bfc_buy_listing refuses
        any status but active.
     F. The seller sees "Waiting for review" (marketplace.html and
        garage-sale.html own-listing badge), and the create toast is the
        server's sentence for a held listing, else "Product listed!" or
        "Service listed!" by kind.
     G. The Store agent reads the categories table (lib/categories.js), with
        the old list of ten only when that read fails.

   In-memory database, no network, nothing written anywhere.
   MUTATE=<name> breaks one rule; each must turn the run red. MUTATE=all.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const MUT = require("./_shared");
const REPO = path.join(__dirname, "..");
const FE = path.join(REPO, "..", "BizForce-fronyend");

const SERVER_FILE = path.join(REPO, "server.js"), MOD_FILE = path.join(REPO, "lib", "moderation.js");
const MUTATIONS = {
  "create-always-active":   [SERVER_FILE, "tags, media: sanitizeMedia(req.body.media, req.user.id), status: listingHeld ? \"pending\" : \"active\",", "tags, media: sanitizeMedia(req.body.media, req.user.id), status: \"active\","],
  "create-no-review-body":  [SERVER_FILE, "    if (listingHeld) return res.status(201).json({ listing: data, review: true, message: LISTING_PENDING_MESSAGE });   // NAMED (CB1)\n", ""],
  "publish-always-active":  [SERVER_FILE, "media: sanitizeMedia(payload.media, proposal.user_id), status: listingHeld ? \"pending\" : \"active\",", "media: sanitizeMedia(payload.media, proposal.user_id), status: \"active\","],
  "put-pending-unlocked":   [SERVER_FILE, "      if (held.data && held.data.status === \"pending\") return res.status(409)", "      if (false) return res.status(409)"],
  "update-pending-unlocked": [SERVER_FILE, "      if (existing.status === \"pending\") throw new Error(\"update_listing: \" + LISTING_PENDING_LOCKED_MESSAGE);", "      if (false) throw new Error(\"update_listing: \" + LISTING_PENDING_LOCKED_MESSAGE);"],
  "kept-not-applied":       [MOD_FILE, "  if (row.object_type === \"listing\" && state === \"kept\") applied = await applyListingKept(sb, row, nowIso);\n", ""],
  "kept-any-status":        [MOD_FILE, "  if (!l.data || l.data.status !== \"pending\") return { changed: false };\n", "  if (!l.data) return { changed: false };\n"],
  "listing-notice-as-post": [MOD_FILE, "row.object_type === \"listing\" ? \"Your listing is up\" : \"Your post is up\"", "\"Your post is up\""],
  "categories-no-fallback": [SERVER_FILE, "    return MARKETPLACE_CATEGORIES.slice();\n  }\n}", "    throw catErr;\n  }\n}"],
  // NAMED (Nov 28 2026, CB1B): an edit that trips review on a live listing waits for review too (C5 to C10)
  "edit-review-stays-active":  [SERVER_FILE, "      if (screened.review && finalStatus === \"active\") updates.status = \"pending\";\n", ""],
  "edit-review-holds-paused":  [SERVER_FILE, "      if (screened.review && finalStatus === \"active\") updates.status = \"pending\";\n", "      if (screened.review) updates.status = \"pending\";\n"],
  "edit-review-no-message":    [SERVER_FILE, "    if (updates.status === \"pending\") return res.json({ listing: data, review: true, message: LISTING_EDIT_PENDING_MESSAGE });   // NAMED (Nov 28 2026, CB1B)\n", ""],
  "update-review-stays-active": [SERVER_FILE, "    const editHeld = !!screened.review && finalStatus === \"active\";", "    const editHeld = false;"],
  "update-review-holds-paused": [SERVER_FILE, "    const editHeld = !!screened.review && finalStatus === \"active\";", "    const editHeld = !!screened.review;"],
  "update-held-not-reversible": [SERVER_FILE, "      if (changedFields.indexOf(\"status\") === -1) changedFields.push(\"status\");\n", ""],
  "categories-old-list":    [SERVER_FILE, "    return (await require(\"./lib/categories\").list(supabase)).map(function (c) { return c.slug; });\n", "    return MARKETPLACE_CATEGORIES.slice();\n"]
};
const MUTATE = process.env.MUTATE || "";
if (MUTATE === "all") MUT.runAllMutations(__filename, Object.keys(MUTATIONS));
if (MUTATE && !MUTATIONS[MUTATE]) { console.error("Unknown MUTATE=" + MUTATE + ". Known: " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }

let SRC = fs.readFileSync(SERVER_FILE, "utf8").replace(/\r\n/g, "\n");
let MOD_SRC = fs.readFileSync(MOD_FILE, "utf8").replace(/\r\n/g, "\n");
if (MUTATE) {
  const [file, a, b] = MUTATIONS[MUTATE];
  if (file === SERVER_FILE) SRC = MUT.replaceOnce(SRC, a, b, MUTATE); else MOD_SRC = MUT.replaceOnce(MOD_SRC, a, b, MUTATE);
}

let failures = 0, passes = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + detail + "]" : "")); }
}
const J = JSON.stringify;

/* ── an in-memory database ──────────────────────────────────────────────── */
function fakeDb(seed, opts) {
  opts = opts || {};
  let seq = 0;
  const T = JSON.parse(JSON.stringify(seed || {}));
  if (!T.categories) T.categories = require("./_categories").rows();
  const log = [];
  function from(table) {
    if (!T[table]) T[table] = [];
    const q = { op: "select", f: [], payload: null, returning: false, order: null, limit: null };
    const api = {
      select() { if (q.op !== "select") q.returning = true; return api; },
      eq(c, v) { q.f.push(r => r[c] === v); return api; },
      neq(c, v) { q.f.push(r => r[c] !== v); return api; },
      in(c, vs) { q.f.push(r => vs.indexOf(r[c]) !== -1); return api; },
      is(c, v) { q.f.push(r => (r[c] === undefined ? null : r[c]) === v); return api; },
      or() { return api; }, ilike() { return api; }, gt() { return api; }, lt() { return api; }, range() { return api; },
      order(c, o) { q.order = [c, o && o.ascending === false]; return api; }, limit(n) { q.limit = n; return api; },
      insert(p) { q.op = "insert"; q.payload = p; return api; }, update(p) { q.op = "update"; q.payload = p; return api; },
      upsert(p) { q.op = "insert"; q.payload = p; return api; }, delete() { q.op = "delete"; return api; },
      maybeSingle() { return run("maybe"); }, single() { return run("single"); },
      then(res, rej) { return run("list").then(res, rej); }
    };
    function run(mode) {
      if (opts.failTable === table) return Promise.resolve({ data: null, error: { message: "fakeDb: " + table + " read failed" } });
      const hit = () => T[table].filter(r => q.f.every(f => f(r)));
      let rows;
      if (q.op === "select") {
        rows = hit();
        if (q.order) rows = rows.slice().sort((x, y) => (q.order[1] ? -1 : 1) * (x[q.order[0]] > y[q.order[0]] ? 1 : x[q.order[0]] < y[q.order[0]] ? -1 : 0));
        if (q.limit != null) rows = rows.slice(0, q.limit);
      } else {
        log.push({ table, op: q.op, payload: JSON.parse(JSON.stringify(q.payload || null)) });
        if (q.op === "insert") { rows = [].concat(q.payload).map(p => Object.assign({ id: "a0000000-0000-4000-8000-" + String(++seq).padStart(12, "0") }, p)); rows.forEach(r => T[table].push(r)); }
        else if (q.op === "update") { rows = hit(); rows.forEach(r => Object.assign(r, q.payload)); }
        else { rows = hit(); T[table] = T[table].filter(r => rows.indexOf(r) === -1); }
        if (!q.returning && mode === "list") return Promise.resolve({ data: null, error: null });
      }
      const copy = JSON.parse(JSON.stringify(rows));
      if (mode === "list") return Promise.resolve({ data: copy, error: null });
      if (copy.length > 1) return Promise.resolve({ data: null, error: { message: "more than one row" } });
      if (!copy.length) return Promise.resolve(mode === "single" ? { data: null, error: { message: "no rows", code: "PGRST116" } } : { data: null, error: null });
      return Promise.resolve({ data: copy[0], error: null });
    }
    return api;
  }
  return { client: { from, rpc: async () => ({ data: null, error: { message: "fakeDb: no rpc" } }) }, tables: T, log, writes: () => log.filter(l => l.table !== "gate_decisions") };
}

/* ── lifting (the way checkMarketplaceBfcOnly lifts the same routes) ─────── */
["insertListingWithSlug", "refuseUnlessSubscribed", "ownerPagePublic", "recordGateDecision", "ownerIsMember"].forEach(n => MUT.STUBS.add(n));
function routeSource(method, routePath) {
  const sig = "app." + method + "(\"" + routePath + "\",";
  const start = SRC.indexOf(sig);
  if (start === -1) throw new Error("route not found: " + method + " " + routePath);
  const fnAt = SRC.indexOf("async function (req, res, next) {", start);
  const end = MUT.braceMatch(SRC, SRC.indexOf("{", fnAt));
  return SRC.slice(start, end + 2);
}
const SELLER = "b0000000-0000-4000-8000-000000000001";
function context(db) {
  const realRequire = p => (p === "./lib/moderation" ? modLib() : require(p.indexOf("./") === 0 ? path.join(REPO, p) : p));
  return {
    supabase: db.client, nowIso: () => "2026-11-28T12:00:00.000Z",
    console: { log() {}, warn() {}, error() {} }, process: { env: {} },
    requireAuth: 0, requireActiveSubscription: 0,
    refuseUnlessSubscribed: async () => false, recordGateDecision: () => Promise.resolve(true), ownerPagePublic: async () => true,
    ownerIsMember: async () => true, isTestAccount: require("../lib/testAccounts").isTestAccount,
    require: realRequire,
    insertListingWithSlug: async function (row) { const r = await db.client.from("marketplace_listings").insert(Object.assign({ slug: "s-" + Date.now() }, row)).select("*").single(); return r; },
    JSON, Object, Array, Number, String, Math, Promise, Error, Date
  };
}
function liftRoute(method, routePath, db) {
  const ctx = context(db); let handler = null;
  ctx.app = {}; ["get", "post", "put", "delete"].forEach(m => { ctx.app[m] = function () { handler = arguments[arguments.length - 1]; }; });
  vm.createContext(ctx); vm.runInContext(MUT.closureWithCompliance(SRC, routeSource(method, routePath)), ctx);
  return handler;
}
function executor(name, db) {
  const start = SRC.indexOf("  " + name + ": async function (proposal) {");
  if (start === -1) throw new Error("executor not found: " + name);
  const end = MUT.braceMatch(SRC, SRC.indexOf("{", start));
  const ctx = context(db); vm.createContext(ctx);
  vm.runInContext(MUT.closureWithCompliance(SRC, "this.__exec = " + SRC.slice(start + 2 + name.length + 2, end) + ";"), ctx);
  return ctx.__exec;
}
function liftStoreCategories(db) {
  const ctx = context(db); vm.createContext(ctx);
  vm.runInContext(MUT.closureWithCompliance(SRC, "this.__cats = storeAgentCategories;"), ctx);
  return ctx.__cats;
}
/* lib/moderation.js as it stands (or mutated), loaded from its text with the real lib/safety.js beside it */
let MOD_LIB = null;
function modLib() {
  if (MOD_LIB) return MOD_LIB;
  const Module = require("module");
  const m = new Module(MOD_FILE, module); m.filename = MOD_FILE; m.paths = Module._nodeModulePaths(path.dirname(MOD_FILE));
  m._compile(MOD_SRC, MOD_FILE);
  return (MOD_LIB = m.exports);
}
async function call(handler, req) {
  const res = { statusCode: 200, body: undefined, status(c) { this.statusCode = c; return this; }, json(b) { this.body = JSON.parse(JSON.stringify(b)); return this; } };
  let nextErr = null;
  await handler(Object.assign({ user: { id: SELLER, email_verified_at: "2026-10-01T10:00:00.000Z" }, params: {}, query: {}, body: {}, headers: {} }, req), res, e => { nextErr = e || new Error("next"); });
  return { status: res.statusCode, body: res.body, err: nextErr && String(nextErr.message || nextErr) };
}

(async function main() {
  console.log("\n══ handler under test: " + (MUTATE ? "MUTATED (" + MUTATE + ")" : "server.js and lib/moderation.js as they stand") + " ══");
  const seedUsers = { users: [{ id: SELLER, email: "seller@example.com", role: "user", email_verified_at: "2026-10-01T10:00:00.000Z" }] };

  /* ── A ── */
  console.log("\n══ A. POST /api/marketplace/listings ══");
  let db = fakeDb(seedUsers);
  let create = liftRoute("post", "/api/marketplace/listings", db);
  let r = await call(create, { body: { title: "Hand-blown wine glasses", description: "A set of four.", category: "other", price_bfc: 300 } });
  let row = db.tables.marketplace_listings[0] || {};
  const queued = (db.tables.moderation_queue || [])[0] || {};
  check("A1. a review term (\"wine\") is saved as status pending", r.status === 201 && row.status === "pending", r.status + " " + J(r.body && r.body.error) + " " + row.status);
  check("A2. ...and answers { listing, review: true, message } with the waiting-for-review sentence",
    r.body && r.body.review === true && /waiting for review/.test(r.body.message || "") && r.body.listing && r.body.listing.status === "pending", J(r.body && { review: r.body.review, message: r.body.message }));
  check("A3. ...and is queued: moderation_queue, listing, source policy_screen, state waiting, with its finding",
    queued.object_type === "listing" && queued.object_id === row.id && queued.source === "policy_screen" && queued.state === "waiting" &&
    J(queued.screen_findings) === J([{ field: "title", rule: "prohibited", category: "alcohol", term: "wine" }]), J(queued));
  r = await call(create, { body: { title: "Lavender candles", description: "Hand poured.", category: "other", price_bfc: 120 } });
  const plain = db.tables.marketplace_listings[1] || {};
  check("A4. plain text is active, with no review field and nothing new in the queue",
    r.status === 201 && plain.status === "active" && r.body && r.body.review === undefined && db.tables.moderation_queue.length === 1, r.status + " " + plain.status + " " + J(r.body && r.body.review));
  const before = db.tables.marketplace_listings.length;
  const refusedTerm = require("../lib/contentPolicy").PROHIBITED.find(p => p.refuse.length).refuse[0];
  r = await call(create, { body: { title: "Selling " + refusedTerm, description: "", category: "other", price_bfc: 50 } });
  check("A5. a refused term (\"" + refusedTerm + "\") still saves nothing: 400", r.status === 400 && db.tables.marketplace_listings.length === before, r.status + " " + J(r.body));

  /* ── B ── */
  console.log("\n══ B. the Store agent's publish_listing ══");
  db = fakeDb(seedUsers);
  let pub = executor("publish_listing", db);
  const out = await pub({ id: "p1", user_id: SELLER, payload: { title: "Wine rack, oak", description: "Holds twelve.", category: "other", price_bfc: 400 } });
  row = db.tables.marketplace_listings[0] || {};
  check("B1. a review term is published as pending, and the proposal's result says so", row.status === "pending" && out.status === "pending" && out.created === true, J(out) + " " + row.status);
  check("B2. ...and queued for review", (db.tables.moderation_queue || []).length === 1 && db.tables.moderation_queue[0].object_id === row.id, J(db.tables.moderation_queue));
  await pub({ id: "p2", user_id: SELLER, payload: { title: "Oak shelf", description: "Solid.", category: "other", price_bfc: 400 } });
  check("B3. plain text is published active", (db.tables.marketplace_listings[1] || {}).status === "active", J(db.tables.marketplace_listings[1]));

  /* ── C ── */
  console.log("\n══ C. editing a pending listing ══");
  const PENDING_ID = "c0000000-0000-4000-8000-000000000001", ACTIVE_ID = "c0000000-0000-4000-8000-000000000002";
  const listings = () => ({ users: seedUsers.users, marketplace_listings: [
    { id: PENDING_ID, slug: "wine-glasses", seller_id: SELLER, title: "Wine glasses", description: "", category: "other", category_slug: "other", price_bfc: 300, status: "pending", tags: [] },
    { id: ACTIVE_ID, slug: "candles", seller_id: SELLER, title: "Candles", description: "", category: "other", category_slug: "other", price_bfc: 120, status: "active", tags: [] }] });
  db = fakeDb(listings());
  let put = liftRoute("put", "/api/marketplace/listings/:id", db);
  r = await call(put, { params: { id: PENDING_ID }, body: { status: "active" } });
  check("C1. setting a pending listing active is refused: 409 listing_pending, nothing written",
    r.status === 409 && r.body && r.body.reason === "listing_pending" && /waiting for review/.test(r.body.error) && db.writes().length === 0 && db.tables.marketplace_listings[0].status === "pending",
    r.status + " " + J(r.body) + " " + J(db.writes()));
  r = await call(put, { params: { id: PENDING_ID }, body: { status: "paused" } });
  check("C2. ...pausing it too", r.status === 409 && db.tables.marketplace_listings[0].status === "pending", r.status);
  r = await call(put, { params: { id: ACTIVE_ID }, body: { status: "paused" } });
  check("C3. an active listing can still be paused", r.status === 200 && db.tables.marketplace_listings[1].status === "paused", r.status + " " + J(r.body));
  db = fakeDb(listings());
  const upd = executor("update_listing", db);
  let thrown = null;
  try { await upd({ id: "p3", user_id: SELLER, payload: { listing_id: PENDING_ID, status: "active" } }); } catch (e) { thrown = e; }
  check("C4. update_listing refuses a status change on a pending listing, and writes nothing",
    thrown && /waiting for review/.test(thrown.message) && db.writes().length === 0, (thrown && thrown.message) + " " + J(db.writes()));

  /* NAMED (Nov 28 2026, CB1B): an edit of an ACTIVE listing that trips a review hit moves it to pending and queues it, like a new
     listing; the seller sees "Waiting for review" (F1, F4); Moderation keeping it sets it active again. */
  const PAUSED_ID = "c0000000-0000-4000-8000-000000000003";
  const live = () => { const t = listings(); t.marketplace_listings.push({ id: PAUSED_ID, slug: "lamp", seller_id: SELLER, title: "Lamp", description: "", category: "other", category_slug: "other", price_bfc: 90, status: "paused", tags: [] }); return t; };
  db = fakeDb(live());
  put = liftRoute("put", "/api/marketplace/listings/:id", db);
  r = await call(put, { params: { id: ACTIVE_ID }, body: { title: "Candles and wine glasses" } });
  const edited = db.tables.marketplace_listings[1], editQueue = (db.tables.moderation_queue || []).find(q => q.object_id === ACTIVE_ID) || {};
  check("C5. PUT: an edit of an active listing with a review term (\"wine\") saves the edit as pending, and answers review: true with the sentence",
    r.status === 200 && edited.status === "pending" && edited.title === "Candles and wine glasses" && r.body && r.body.review === true &&
    r.body.message === "Your changes were saved and the listing is waiting for review. It is back in the Market once it is approved." && r.body.listing.status === "pending", r.status + " " + edited.status + " " + J(r.body && { review: r.body.review, message: r.body.message }));
  check("C6. ...and it is queued: listing, source policy_screen, state waiting, with its finding",
    editQueue.object_type === "listing" && editQueue.source === "policy_screen" && editQueue.state === "waiting" && J(editQueue.screen_findings) === J([{ field: "title", rule: "prohibited", category: "alcohol", term: "wine" }]), J(editQueue));
  r = await call(put, { params: { id: PAUSED_ID }, body: { title: "Lamp for a wine cellar" } });
  check("C7. ...a paused listing with the same edit stays paused (it is not up), and is queued", r.status === 200 && db.tables.marketplace_listings[2].status === "paused" && r.body.review === undefined &&
    (db.tables.moderation_queue || []).some(q => q.object_id === PAUSED_ID && q.state === "waiting"), r.status + " " + db.tables.marketplace_listings[2].status);
  db = fakeDb(listings()); put = liftRoute("put", "/api/marketplace/listings/:id", db);
  r = await call(put, { params: { id: ACTIVE_ID }, body: { title: "Beeswax candles" } });
  check("C8. ...plain text keeps it active, with no review field and nothing queued", r.status === 200 && db.tables.marketplace_listings[1].status === "active" && r.body.review === undefined && !(db.tables.moderation_queue || []).length, r.status + " " + J(r.body && r.body.review));
  db = fakeDb(live());
  const upd2 = executor("update_listing", db);
  const held = await upd2({ id: "p4", user_id: SELLER, payload: { listing_id: ACTIVE_ID, description: "Smells of red wine" } });
  const held2 = await upd2({ id: "p5", user_id: SELLER, payload: { listing_id: PAUSED_ID, description: "For the wine cellar" } });
  check("C9. update_listing: the same edit of an active listing is pending, queued, says so, and is reversible (previous status active)",
    db.tables.marketplace_listings[1].status === "pending" && held.review === true && /waiting for review/.test(held.message || "") && held.previous.status === "active" && held.changed.status === "pending" &&
    (db.tables.moderation_queue || []).some(q => q.object_id === ACTIVE_ID && q.state === "waiting") && db.tables.marketplace_listings[2].status === "paused" && held2.review === undefined, J([held, held2, db.tables.marketplace_listings.map(l => l.status)]));
  const keptQ = (db.tables.moderation_queue || []).find(q => q.object_id === ACTIVE_ID);
  Object.assign(db.tables, { content_reports: [], copyright_notices: [], notifications: [], moderation_logs: [] });
  const kept = await modLib().decide(db.client, { action: "keep", id: keptQ && keptQ.id, adminId: "d0000000-0000-4000-8000-0000000000ad", nowIso: "2026-11-28T13:00:00.000Z", note: "" });
  check("C10. approving the held edit in Moderation sets the listing active again, and its seller is told", kept.status === 200 && db.tables.marketplace_listings[1].status === "active" &&
    db.tables.notifications.some(n => n.user_id === SELLER && n.title === "Your listing is up"), J(kept.status) + " " + db.tables.marketplace_listings[1].status);

  /* ── D ── */
  console.log("\n══ D. Moderation decides ══");
  const ADMIN = "d0000000-0000-4000-8000-0000000000ad";
  async function decideOn(status, action) {
    const QID = "e0000000-0000-4000-8000-000000000001";
    const d = fakeDb({ users: seedUsers.users, marketplace_listings: [{ id: PENDING_ID, slug: "wine-glasses", seller_id: SELLER, title: "Wine glasses", status: status }],
      moderation_queue: [{ id: QID, object_type: "listing", object_id: PENDING_ID, owner_id: SELLER, source: "policy_screen", state: "waiting", priority: 2, report_count: 0 }],
      content_reports: [], copyright_notices: [], notifications: [], moderation_logs: [] });
    const res = await modLib().decide(d.client, { action: action, id: QID, adminId: ADMIN, nowIso: "2026-11-28T13:00:00.000Z", note: "" });
    return { res, listing: d.tables.marketplace_listings[0], queue: d.tables.moderation_queue[0], notices: d.tables.notifications };
  }
  let dd = await decideOn("pending", "keep");
  check("D1. keep puts a pending listing up: active", dd.res.status === 200 && dd.listing.status === "active" && dd.queue.state === "kept", J(dd.res.status) + " " + dd.listing.status);
  check("D2. ...and the seller is told \"Your listing is up\", with the listing's link",
    dd.notices.length === 1 && dd.notices[0].user_id === SELLER && dd.notices[0].title === "Your listing is up" && dd.notices[0].message === "We reviewed it and it is in the Market now." && dd.notices[0].link === "/listing/wine-glasses",
    J(dd.notices));
  for (const action of ["hide", "remove"]) {
    dd = await decideOn("pending", action);
    check("D3. " + action + " leaves it pending (never up), and the queue row says " + (action === "hide" ? "hidden" : "removed"),
      dd.res.status === 200 && dd.listing.status === "pending" && dd.queue.state === (action === "hide" ? "hidden" : "removed") && !dd.notices.some(n => n.title === "Your listing is up"),
      dd.listing.status + " " + dd.queue.state + " " + J(dd.notices.map(n => n.title)));
  }
  dd = await decideOn("active", "keep");
  check("D4. keep on an active listing (a report, not a hold) changes nothing on it and says nothing about going up",
    dd.listing.status === "active" && !dd.notices.some(n => n.title === "Your listing is up"), dd.listing.status + " " + J(dd.notices.map(n => n.title)));
  dd = await decideOn("paused", "keep");
  check("D5. keep on a paused listing does not set it active", dd.listing.status === "paused", dd.listing.status);

  /* ── E ── */
  console.log("\n══ E. public reads ══");
  const publicReads = [];
  const re = /^app\.get\("([^"]+)",([^\n]*)/gm; let m;
  while ((m = re.exec(SRC))) {
    const end = MUT.braceMatch(SRC, SRC.indexOf("{", m.index)), body = SRC.slice(m.index, end);
    if (body.indexOf("from(\"marketplace_listings\")") === -1 || /requireAuth/.test(m[2])) continue;
    publicReads.push([m[1], (body.match(/from\("marketplace_listings"\)/g) || []).length, (body.match(/\.eq\("status", "active"\)/g) || []).length]);
  }
  console.log("    public GET routes reading marketplace_listings: " + J(publicReads));
  check("E1. every public GET route that reads marketplace_listings asks for status active, once per read",
    publicReads.length >= 2 && publicReads.every(x => x[2] >= x[1]), J(publicReads));
  db = fakeDb(listings());
  const one = liftRoute("get", "/api/marketplace/listings/:id", db);
  r = await call(one, { params: { id: PENDING_ID }, user: undefined });
  const r2 = await call(one, { params: { id: ACTIVE_ID }, user: undefined });
  check("E2. the public listing route answers 404 for a pending listing, and shows an active one",
    r.status === 404 && r2.status === 200, r.status + " / " + r2.status + " " + J(r2.body && Object.keys(r2.body)));
  const mig = f => fs.readFileSync(path.join(REPO, "supabase", "migrations", f), "utf8");
  check("E3. RLS: 006's select policy is status 'active', and 110 revoked anon's select",
    /CREATE POLICY[^;]*ON marketplace_listings[^;]*FOR SELECT[^;]*status = 'active'/i.test(mig("006_marketplace.sql").replace(/\s+/g, " ")) && /revoke select on (public\.)?marketplace_listings from anon/i.test(mig("110_marketplace_listings_revoke_anon_select.sql").replace(/\s+/g, " ")));
  check("E4. bfc_buy_listing (192) refuses any status but active", /if v_status <> 'active' then/.test(mig("192_buy_listing_digital.sql")));

  /* ── F ── */
  console.log("\n══ F. the seller's own pages ══");
  const BADGE = "var statusHtml = isOwn ? '<span class=\"status-badge status-' + escapeHtml(l.status) + '\">' + escapeHtml(l.status === \"pending\" ? \"Waiting for review\" : l.status) + '</span>' :";
  for (const f of ["marketplace.html", "garage-sale.html"]) {
    const t = fs.readFileSync(path.join(FE, f), "utf8").replace(/\r\n/g, "\n");
    check("F1. " + f + ": the seller's badge for a pending listing reads \"Waiting for review\", styled .status-pending", t.split(BADGE).length === 2 && /\.status-pending\{/.test(t));
  }
  const MK = fs.readFileSync(path.join(FE, "marketplace.html"), "utf8").replace(/\r\n/g, "\n");
  // NAMED (Nov 28 2026, CB1B): BEFORE an edit always said "Listing updated!"; AFTER an edit held for review says the server's sentence too
  check("F2. marketplace.html: a held listing's toast (new or edited) is the server's sentence; otherwise \"Listing updated!\", \"Product listed!\" or \"Service listed!\"",
    MK.indexOf("showToast((saved && saved.review && saved.message) ? saved.message : editingId ? \"Listing updated!\" : (createKind === \"service\" ? \"Service listed!\" : \"Product listed!\"), \"success\")") !== -1);
  const GS = fs.readFileSync(path.join(FE, "garage-sale.html"), "utf8").replace(/\r\n/g, "\n");
  check("F4. garage-sale.html: the same, \"Item updated!\" or \"Item posted!\" otherwise (NAMED CB1B)",
    GS.indexOf("    var saved = await res.json().catch(function () { return {}; });\n    showToast((saved && saved.review && saved.message) ? saved.message : editingId ? \"Item updated!\" : \"Item posted!\", \"success\");") !== -1);
  check("F3. marketplace.html: the dead ?purchase=success banner is gone", MK.indexOf("purchaseBanner") === -1 && MK.indexOf("purchase=success") === -1 && MK.indexOf("showPurchaseResultBanner") === -1);

  /* ── G ── */
  console.log("\n══ G. the Store agent's categories ══");
  db = fakeDb({});
  let cats = await liftStoreCategories(db)();
  const table = require("./_categories").rows().filter(c => c.active !== false).sort((a, b) => a.sort_order - b.sort_order).map(c => c.slug);
  check("G1. read from the categories table (" + table.length + " active)", J(cats) === J(table), J(cats));
  db = fakeDb({}, { failTable: "categories" });
  let catErr = null;
  try { cats = await liftStoreCategories(db)(); } catch (e) { cats = null; catErr = e; }
  const old = (/const MARKETPLACE_CATEGORIES = \[([^\]]*)\]/.exec(SRC) || [, ""])[1].split(",").map(x => x.trim().replace(/^"|"$/g, ""));
  check("G2. a failed read falls back to the old list of ten (it does not throw)", !catErr && J(cats) === J(old) && old.length === 10, catErr ? "threw: " + ((catErr && catErr.message) || J(catErr)) : J(cats));
  db = fakeDb(seedUsers);
  pub = executor("publish_listing", db);
  thrown = null;
  try { await pub({ id: "p9", user_id: SELLER, payload: { title: "Chair", description: "", category: table.find(c => old.indexOf(c) === -1), price_bfc: 10 } }); } catch (e) { thrown = e; }
  check("G3. publish_listing accepts a category on the table that the old ten lacked (\"" + table.find(c => old.indexOf(c) === -1) + "\")", !thrown && db.tables.marketplace_listings.length === 1, thrown && thrown.message);

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures + " of " + (failures + passes)); process.exit(1); }
  console.log("ALL " + passes + " CHECKS PASSED");
  process.exit(0);
})().catch(e => { console.error("The check threw: " + (e && e.stack || e)); process.exit(1); });
