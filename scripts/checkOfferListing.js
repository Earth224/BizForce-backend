#!/usr/bin/env node
/* ══════════════════════════════════════════════════════════════════════════
   scripts/checkOfferListing.js — the Create sheet, the one-step Offer and the
   dollar switch (CB4, Nov 30 2026; migration 213; the owner's boards CB4Hub,
   CB4Offer, CB4OfferExisting, CB4OfferNoPayout and CB4Posted).

     A. POST /api/marketplace/offer makes the listing and its Offer post in one
        step, linked (the post's listing_id, intent offer, the listing's
        category); an empty line is sent as the listing's title; the answer
        carries both and their links.
     B. Both or neither: a refusal by any post rule writes nothing; a post that
        fails after the listing is written (an error, a refusal, the review
        queue down) removes the listing and its queue row.
     C. A review hit (the combined text screened once) holds both: the listing
        pending, the post pending, each queued; Moderation's keep on either
        puts the other up too, decides its queue row and tells the owner.
     D. As today: a free account (403 members_only), an unconfirmed email
        (the route's own 403, even for a followers-only post) and the daily
        post limit (429) are refused, and nothing is written.
     E. "One of my listings": the composer lists only the member's own active
        listings; an Offer of someone else's, or of a pending one, is refused.
     F. The switch off (MARKET_DOLLARS_ENABLED not exactly "true"): a dollar or
        Hybrid price is refused (the one-step Offer and POST /api/marketplace/
        listings), nothing written; no page's markup has a Dollars or Hybrid
        row, and the composer draws only BizCash (its check drawn, not a
        control).
     G. The switch on, no connected payout account: the composer shows the
        connect state (greyed rows, the card), and a dollar price is refused
        (409 payout_not_connected), nothing written.
     H. Hybrid needs both parts above 0 (lib/offerListing.js readPrices and
        migration 213's CHECK, paste-safe).
     I. The Create sheet: the board's ten items; the Video item byte for byte
        as before; Offer and Need open the composer on that intent; the
        composer posts New listing to POST /api/marketplace/offer and One of
        my listings to POST /api/posts with the chosen listing_id.

   In-memory database (scripts/_p23Db.js), jsdom, no network, nothing written
   anywhere. MUTATE=<name> breaks one rule; each must turn the run red.
   MUTATE=all runs every one.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const H = require("./_p21Harness");
const S = require("./_shared");
const { memDb } = require("./_p23Db");
const CATEGORY_ROWS = require("./_categories").rows();

const SERVER = "@server.js", OL = "@lib/offerListing.js", POSTS = "@lib/posts.js", MOD = "@lib/moderation.js", ACCESS = "@lib/routeAccess.js";
const MIG = "@supabase/migrations/213_hybrid_price.sql";
const COMP = "scripts/bf-composer.js", BAR = "scripts/bf-tabbar.js", COMPOSE = "compose.html";
const MUTATIONS = {
  // A, B: one step, both or neither
  "offer-precheck-ignored":  [[OL, "      return r.status === 200 ? null : r;", "      return null;"]],
  "route-no-precheck":       [[SERVER, "    if (req.bfOfferStep) { const offerGate = await req.bfOfferStep.beforeWrite(screened); if (offerGate) return res.status(offerGate.status).json(offerGate.body); }\n", ""]],
  "route-no-post":           [[SERVER, "    if (req.bfOfferStep) return req.bfOfferStep.afterWrite(data, listingHeld, res);", "    if (false) return req.bfOfferStep.afterWrite(data, listingHeld, res);"]],
  "no-rollback":             [[OL, "        try { await hooks.removeListing(listing.id); }", "        try { }"]],
  "throw-no-rollback":       [[OL, "      catch (e) { failure = e; }", "      catch (e) { throw e; }"]],
  "orphan-left":             [[SERVER, "      if (orphan) {\n        try { await removeOfferListing(orphan, req.user.id); }", "      if (false) {\n        try { await removeOfferListing(orphan, req.user.id); }"]],
  "orphan-not-marked":       [[SERVER, "    if (req.bfOfferStep) req.bfOfferStep.written(data);", "    if (false) req.bfOfferStep.written(data);"]],
  "rollback-keeps-queue":    [[SERVER, "  const gone = await supabase.from(\"moderation_queue\").delete().eq(\"object_type\", \"listing\").eq(\"object_id\", listingId);\n  if (gone.error) throw gone.error;\n", ""]],
  "split-any-intent":        [[OL, "  post.intent = \"offer\";\n", ""]],
  "split-no-category":       [[OL, "  post.category = listing.category;\n", ""]],
  "split-empty-line":        [[OL, "  if (!text) post.body = typeof listing.title === \"string\" ? listing.title.trim() : \"\";\n", ""]],
  "post-not-linked":         [[OL, "Object.assign({}, post, { listing_id: listing.id }), { newListing: listing.id }", "Object.assign({}, post, { listing_id: CHECK_LISTING_ID }), { check: false }"]],
  // C: the review hit, together
  "screen-apart":            [[SERVER, "req.bfOfferStep ? req.bfOfferStep.screenFields() : {}", "{}"]],
  "post-screens-alone":      [[POSTS, "function screenText(deps, fields) { return deps.screened || CP.screenFields(", "function screenText(deps, fields) { return CP.screenFields("]],
  "pending-listing-refused": [[POSTS, "    if (opts.newListing && ls.data && ls.data.id === opts.newListing && ls.data.seller_id === userId && ls.data.status === \"pending\") ls.data = Object.assign({}, ls.data, { status: \"active\" });\n", ""]],
  "pair-not-kept":           [[MOD, "  const pairKept = state === \"kept\" && applied.published ? await keepOfferPair(sb, row, opts, nowIso) : [];", "  const pairKept = [];"]],
  "pair-post-side-off":      [[MOD, "    if (!l.data || l.data.seller_id !== p.data.author_id || l.data.status !== \"pending\") return [];", "    return [];"]],
  "pair-listing-side-off":   [[MOD, ".eq(\"intent\", \"offer\").eq(\"status\", \"pending\");", ".eq(\"intent\", \"offer\").eq(\"status\", \"published\");"]],
  "pair-queue-open":         [[MOD, "    const qu = await sb.from(\"moderation_queue\").update({ state: \"kept\", decided_by: opts.adminId,", "    const qu = await sb.from(\"moderation_queue\").update({ state: \"waiting\", decided_by: opts.adminId,"]],
  // D: as today
  "offer-route-no-email":    [[SERVER, "app.post(\"/api/marketplace/offer\", requireAuth, requireVerifiedEmail, async function", "app.post(\"/api/marketplace/offer\", requireAuth, async function"]],
  "offer-route-unlisted":    [[ACCESS, "  \"post /api/marketplace/offer\",", ""]],
  // E
  "offer-anyones-listing":   [[POSTS, "    if (!ls.data || ls.data.seller_id !== userId || ls.data.status !== \"active\") return", "    if (!ls.data || ls.data.status !== \"active\") return"]],
  // F, G, H: the switch
  "switch-truthy":           [[OL, "env.MARKET_DOLLARS_ENABLED === \"true\"", "!!env.MARKET_DOLLARS_ENABLED"]],
  "off-hybrid-allowed":      [[OL, "    if (hy) return { ok: false, status: 400, body: { error: LISTING_BFC_ONLY_MESSAGE, field: \"hybrid\" } };\n", ""]],
  "off-dollars-allowed":     [[SERVER, "    if (!createDollarsOn && listingPriceUsdRefused(req.body.price_usd)) return", "    if (false) return"]],
  "on-unconnected-allowed":  [[OL, "  if (!opts.connected) return", "  if (false) return"]],
  "hybrid-one-part":         [[OL, "    if (hc === null || hb === null) return", "    if (hc === null && hb === null) return"]],
  "hybrid-zero":             [[OL, "function wholeIn(v, max) { var n = Number(v); return Number.isInteger(n) && n > 0 && n <= max ? n : null; }", "function wholeIn(v, max) { var n = Number(v); return Number.isInteger(n) && n >= 0 && n <= max ? n : null; }"]],
  "mig-zero-parts":          [[MIG, "AND hybrid_usd_cents > 0 AND hybrid_bfc > 0", ""]],
  "composer-on-by-default":  [[COMP, "    var market = { dollars: false, payout_connected: false, connect_url: null };", "    var market = { dollars: true, payout_connected: true, connect_url: null };"]],
  "composer-trusts-any":     [[COMP, "market = { dollars: info.market.dollars === true,", "market = { dollars: !!info.market,"]],
  "composer-no-connect":     [[COMP, "    var on = market.dollars, can = on && market.payout_connected;", "    var on = market.dollars, can = on;"]],
  // I: the Create sheet and the composer's two ways
  // NAMED (Nov 30 2026, CB6): BEFORE the anchor was the Coming soon entry. AFTER the live entry, its line changed
  "video-tile-changed":      [[BAR, "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", href: \"/compose.html?video=1\",", "{ key: \"video\", title: \"Video\", sub: \"Short videos\", href: \"/compose.html?video=1\","]],
  "hub-offer-plain":         [[BAR, "href: \"/compose.html?intent=offer\", intent: \"offer\"", "href: \"/compose.html\", intent: \"offer\""]],
  // NAMED (Nov 30 2026, CB6): + video: composeVideo in the anchor
  "compose-ignores-intent":  [[COMPOSE, "{ postSlot: document.getElementById(\"composePost\"), intent: composeIntent, video: composeVideo }", "{ postSlot: document.getElementById(\"composePost\"), video: composeVideo }"]],
  "composer-new-to-posts":   [[COMP, "return postJson(\"/api/marketplace/offer\", { listing: listingBody, post: postBody });", "return postJson(\"/api/posts\", Object.assign({ intent: \"offer\" }, postBody));"]],
  "composer-mine-sticks":    [[COMP, "      if (n === \"bfcMine\") { listing.value = e.target.value; err.textContent = \"\"; linkedCategory(); }", "      if (n === \"bfcMine\") { err.textContent = \"\"; linkedCategory(); }"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, OL, POSTS, MOD, ACCESS, MIG, "@lib/emailVerification.js", COMP, BAR, COMPOSE]);
const { FILES, check, J } = T;
const P = T.libRequire("./lib/posts");
const OLL = T.libRequire("./lib/offerListing");
const MODL = T.libRequire("./lib/moderation");

const u = n => "bbbbbbbb-0000-4000-8000-" + String(n).padStart(12, "0");
const lid = n => "cccccccc-0000-4000-8000-" + String(n).padStart(12, "0");
const SELLER = u(1), FREE = u(2), UNVER = u(3), FULL = u(4), OTHER = u(5), ADMIN = u(99);
const NOW = "2026-11-30T12:00:00.000Z", OLD = "2026-01-01T00:00:00.000Z";
const L_MINE = lid(1), L_MINE2 = lid(2), L_MINE_PENDING = lid(3), L_OTHER = lid(4);

/* ── the world: members, a free account, one unconfirmed, one at the day's limit; listings of their own and someone else's ── */
function world() {
  const everyone = [SELLER, FREE, UNVER, FULL, OTHER];
  const listing = (id, seller, title, status, extra) => Object.assign({ id, seller_id: seller, slug: title.toLowerCase().replace(/[^a-z0-9]+/g, "-"), title, description: title + ".", listing_kind: "product",
    category: "food", category_slug: "food", price_bfc: 12, status, media: [], tags: [], created_at: OLD, updated_at: OLD }, extra || {});
  const today = Array.from({ length: 10 }, (_, i) => ({ id: "dddddddd-0000-4000-8000-" + String(i).padStart(12, "0"), author_id: FULL, kind: "text", body: "post " + i, audience: "public",
    status: "published", intent: "share", category: "food", created_at: "2026-11-30T0" + (i % 9) + ":00:00.000Z", published_at: "2026-11-30T0" + (i % 9) + ":00:00.000Z" }));
  const db = memDb({
    categories: CATEGORY_ROWS,
    users: everyone.map(id => ({ id, created_at: OLD, email_verified_at: id === UNVER ? null : OLD })),
    bf_profiles: everyone.map(id => ({ user_id: id, username: "u" + id.slice(-2), display_name: "N" + id.slice(-2), avatar_url: null, place_city: null, place_region: null })),
    marketplace_listings: [
      listing(L_MINE, SELLER, "Sourdough loaf", "active", { stock: 3, media: [{ url: "https://cdn.example/loaf.png", type: "image/png" }], created_at: "2026-11-02T00:00:00.000Z" }),
      listing(L_MINE2, SELLER, "Rye loaf", "active", { created_at: "2026-11-01T00:00:00.000Z" }),
      listing(L_MINE_PENDING, SELLER, "Wine jelly", "pending"),
      listing(L_OTHER, OTHER, "Plum jam", "active")],
    posts: today, post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [], notifications: [], moderation_queue: [], moderation_logs: [],
    follows: [], member_blocks: [], member_mutes: [], member_media: [], profiles: [], user_preferences: []
  });
  const free = new Set([FREE]);
  const deps = { sb: db.client, now: () => NOW, claims: () => null, ownerPublic: async () => true, push: async () => {}, env: {},
    tierOf: async id => (free.has(id) ? "free" : "member"), membersPanel: () => ({ title: "Members" }), background: () => {} };
  return { db, deps };
}

/* ── the routes: POST /api/marketplace/listings and POST /api/marketplace/offer from server.js (as it stands, or mutated), in one
   vm with an app whose router stack holds both, so the Offer route finds the listing route's handler as it does in the server ── */
function routes(w, env) {
  const SRC = FILES[SERVER];
  const stmts = [H.routeStatement(SRC, "post", "/api/marketplace/listings"), H.routeStatement(SRC, "post", "/api/marketplace/offer")];
  if (stmts.some(x => !x)) throw new Error("a route was not found in server.js");
  const stubs = {
    supabase: w.db.client, nowIso: () => NOW, postDeps: () => w.deps,
    requireAuth: (req, res, next) => next(),
    insertListingWithSlug: async function (row) { return w.db.client.from("marketplace_listings").insert(Object.assign({ slug: String(row.title || "x").toLowerCase().replace(/[^a-z0-9]+/g, "-") }, row)).select("*").single(); },
    getUserPlan: async () => ({ active: true, plan: "all_access", inactive_reason: null })
  };
  const stack = [];
  const reg = method => function () { const a = Array.prototype.slice.call(arguments); stack.push({ route: { path: a[0], methods: { [method]: true }, stack: a.slice(1).map(h => ({ handle: h })) } }); };
  const ctx = Object.assign({ console: { log() {}, warn() {}, error() {} }, process: { env: env || {} }, Promise, Date, Math, JSON, Number, String, Object, Array, Set, Map, RegExp, Error,
    require: T.libRequire, setTimeout, setImmediate }, stubs);
  ctx.app = { get: reg("get"), post: reg("post"), put: reg("put"), delete: reg("delete"), patch: reg("patch"), use() {}, _router: { stack } };
  vm.createContext(ctx);
  const compliance = S.complianceCode(SRC);
  if (compliance.code) vm.runInContext(compliance.code, ctx);
  const added = Object.keys(stubs).concat(compliance.names).filter(k => !S.STUBS.has(k));
  added.forEach(k => S.STUBS.add(k));
  let code;
  try { code = S.closureFor(SRC, stmts.join("\n")); } finally { added.forEach(k => S.STUBS.delete(k)); }
  vm.runInContext(code, ctx);
  Object.keys(stubs).forEach(k => { ctx[k] = stubs[k]; });
  return async function call(routePath, userId, body) {
    const layer = stack.find(l => l.route.path === routePath && l.route.methods.post);
    const user = (w.db.t.users || []).find(x => x.id === userId) || { id: userId };
    const req = { user: { id: userId, email_verified_at: user.email_verified_at }, body: body || {}, params: {}, query: {}, headers: {}, method: "POST", route: { path: routePath } };
    const res = { statusCode: 200, body: undefined, status(c) { this.statusCode = c; return this; }, json(b) { this.body = JSON.parse(JSON.stringify(b)); return this; } };
    let err = null, i = 0;
    const fns = layer.route.stack.map(x => x.handle);
    const next = async e => { if (e) { err = e; return; } const f = fns[i++]; if (f) await f(req, res, next); };
    await next();
    await settle(6);   // an error handed on by a handler that does not await next (the listing route's catch)
    return { status: res.statusCode, body: res.body, err: err && String(err.message || err) };
  };
}
const OFFER_BODY = (o) => ({ listing: Object.assign({ title: "Honey jar", description: "Wildflower honey, 340 g.", category: "food", price_bfc: 120, listing_kind: "product", stock: 3, local_pickup: false, media: [] }, (o && o.listing) || {}),
  post: Object.assign({ body: "Fresh from the hives this week.", audience: "public" }, (o && o.post) || {}) });
const counts = w => ({ listings: w.db.t.marketplace_listings.length, posts: w.db.t.posts.length, queue: (w.db.t.moderation_queue || []).length });
// nothing was written at all: the counts as before, and no write was even tried (a refusal answers before any insert)
const unchanged = (w, before) => J(counts(w)) === J(before) && w.db.writes().length === 0;
// the counts as before (a write made and then undone)
const undone = (w, before) => J(counts(w)) === J(before);

/* ── the browser files in jsdom ── */
let JSDOM;
try { ({ JSDOM } = require("jsdom")); } catch (e) { console.log("    FAIL  jsdom could not be loaded: " + e.message); process.exit(1); }
const settle = async n => { for (let i = 0; i < (n || 6); i++) await new Promise(r => setTimeout(r, 5)); };
async function composer(o) {
  o = o || {};
  const dom = new JSDOM("<!doctype html><html><head></head><body><div id=\"c\"></div></body></html>", { url: "https://bizforceai.net/compose.html", runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window, sent = [];
  w.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  w.matchMedia = q => ({ matches: /max-width: 760px/.test(q), media: q, addEventListener() {}, removeEventListener() {} });
  w.fetch = (url, init) => {
    const p = String(url).replace(/^https?:\/\/[^/]+/, ""), m = (init && init.method) || "GET";
    let body = {}; try { body = JSON.parse((init && init.body) || "{}"); } catch (e) { body = {}; }
    sent.push({ p, m, body });
    const ok = d => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(d) });
    if (p === "/api/categories") return ok({ categories: CATEGORY_ROWS.filter(c => c.active !== false).map(c => ({ slug: c.slug, name: c.name })) });
    if (p === "/api/posts/composer") return o.composerDown ? Promise.reject(new Error("down")) : ok({ place: null, offers: o.offers || [], market: o.market });
    if (p === "/api/marketplace/offer") return ok({ listing: { id: lid(90), slug: "honey-jar", title: body.listing && body.listing.title }, post: { id: u(90) }, review: false, listing_link: "/listing/honey-jar", post_link: "/p/" + u(90) });
    if (p === "/api/posts" && m === "POST") return ok({ post: { id: u(91) }, message: "Your post is up." });
    return ok({});
  };
  w.eval(FILES[COMP]);
  const el = w.document.getElementById("c");
  w.BFComposer.mount(el, { intent: o.intent || "offer", onDone: () => {}, onPosted: () => {} });
  w.document.dispatchEvent(new w.CustomEvent("bf-access", { detail: { tier: o.tier || "member" } }));
  await settle(8);
  return { w, el, sent, doc: w.document };
}
async function sheet(file, desktop) {
  const dom = new JSDOM("<!doctype html><html><head></head><body><main>x</main></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window, opened = [];
  w.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  w.matchMedia = q => ({ matches: desktop ? false : /max-width: 760px/.test(q), media: q, addEventListener() {}, removeEventListener() {} });
  w.fetch = () => Promise.resolve({ ok: true, json: () => Promise.resolve({ badge: 0 }) });
  w.BFComposer = { openModal: o => opened.push(o || null) };
  w.eval(file);
  await settle(4);
  const plus = w.document.querySelector("#bf-tabbar .bf-tab-plus");
  if (w.BFTabbar && w.BFTabbar.openCreate) w.BFTabbar.openCreate(plus);
  return { w, doc: w.document, opened };
}
// the Video item exactly as frontend 86949ed draws it (scripts/bf-tabbar.js at HEAD, rendered in jsdom on Nov 30 2026)
const VIDEO_BEFORE = '<li><div class="bf-create-opt is-soon" data-create="video" aria-disabled="true"><span class="bf-create-ic" style="color:#f472b6"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><rect x="3" y="6" width="13" height="12" rx="2"></rect><path d="M16 10l5-3v10l-5-3"></path></svg></span><span class="bf-create-t">Video</span><span class="bf-create-s">Short videos for your followers</span><span class="bf-create-soon">Coming soon</span></div></li>';

/* NAMED (Nov 30 2026, CB6): BEFORE CB4 held Video exactly as VIDEO_BEFORE (the owner's hold until video posts were built). AFTER CB6
   built them: the same icon, colour and title, now a link to the composer in video mode, its line the board's "Up to 60 seconds",
   no Coming soon tag. VIDEO_AFTER is VIDEO_BEFORE with exactly those three changes. */
const VIDEO_AFTER = VIDEO_BEFORE
  .split('<div class="bf-create-opt is-soon" data-create="video" aria-disabled="true">').join('<a class="bf-create-opt" data-create="video" href="/compose.html?video=1">')
  .split("Short videos for your followers").join("Up to 60 seconds")
  .split('<span class="bf-create-soon">Coming soon</span></div>').join("</a>");

(async function main() {
  console.log("\n══ checkOfferListing: " + (T.MUTATE ? "MUTATED (" + T.MUTATE + ")" : "the code as it stands") + " ══");

  /* ── A ── */
  console.log("\n══ A. one step: the listing and its Offer, linked ══");
  let w = world(), call = routes(w, {});
  let r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ post: { intent: "share", listing_id: L_OTHER } }));
  const made = w.db.t.marketplace_listings.find(l => l.title === "Honey jar") || {};
  const madePost = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  check("A1. 201 with both: the listing active, the post published", r.status === 201 && made.status === "active" && madePost.status === "published" && r.body && r.body.review === false, r.status + " " + J(r.body && (r.body.error || r.body.message)) + " " + made.status + " " + madePost.status);
  check("A2. ...linked: the post is intent offer, carries the new listing's id and its category (whatever intent or listing the client sent)",
    madePost.intent === "offer" && madePost.listing_id === made.id && madePost.category === "food" && made.seller_id === SELLER, J({ intent: madePost.intent, listing_id: madePost.listing_id, made: made.id }));
  check("A3. ...the answer carries the listing, the post, the sentence and the two links",
    r.body && r.body.listing && r.body.listing.id === made.id && r.body.post && r.body.post.id === madePost.id && r.body.message === OLL.MESSAGES.live &&
    r.body.listing_link === "/listing/" + made.slug && r.body.post_link === "/p/" + madePost.id, J(r.body && { l: r.body.listing_link, p: r.body.post_link, m: r.body.message }));
  check("A4. ...the listing keeps every field of POST /api/marketplace/listings (stock 3, ships, product, 120 BFC, no dollar price)",
    made.stock === 3 && made.local_pickup === false && made.listing_kind === "product" && made.price_bfc === 120 && made.price_usd === null && !("hybrid_usd_cents" in made), J(made));
  w = world(); call = routes(w, {});
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ post: { body: "   " } }));
  const titled = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  check("A5. an empty line is sent as the listing's title (a post needs words)", r.status === 201 && titled.body === "Honey jar", r.status + " " + J(titled.body));
  r = await call("/api/marketplace/offer", SELLER, { listing: "x" });
  check("A6. a body without { listing, post } is refused, nothing written", r.status === 400 && r.body.field === "listing" && w.db.t.marketplace_listings.length === 5, r.status + " " + J(r.body));

  /* ── B ── */
  let hl = {}, hp = {};
  console.log("\n══ B. both or neither ══");
  w = world(); call = routes(w, {});
  let before = counts(w);
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ post: { audience: "everyone" } }));
  check("B1. a post rule's refusal (the audience) is answered before anything is written", r.status === 400 && unchanged(w, before), r.status + " " + J(r.body) + " " + J(counts(w)));
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { title: "" } }));
  check("B2. a listing rule's refusal (no title) writes nothing either", r.status === 400 && unchanged(w, before), r.status + " " + J(r.body));
  w = world(); call = routes(w, {}); before = counts(w);
  w.db.failOn("posts", "insert");
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY());
  check("B3. the post's write fails after the listing is written: the listing is removed, the error goes on (500)", !!r.err && undone(w, before) && !w.db.t.marketplace_listings.some(l => l.title === "Honey jar"),
    J(r.err) + " " + J(counts(w)));
  // the Nth insert into moderation_queue fails (the listing's queue row is the first, the post's the second)
  const failQueueInsert = (w, nth) => { const realFrom = w.db.client.from; let n = 0;
    w.db.client.from = function (t) { const q = realFrom.call(this, t); if (t !== "moderation_queue") return q; const ins = q.insert; q.insert = function (p) { if (++n === nth) w.db.failOn("moderation_queue", "insert"); return ins.call(this, p); }; return q; }; };
  w = world(); call = routes(w, {}); before = counts(w);
  const SAFETY = require("../lib/safety"), realQueue = SAFETY.queueScreenFindings;
  SAFETY.queueScreenFindings = async function () { SAFETY.queueScreenFindings = realQueue; throw new Error("queue down"); };
  try { r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { description: "Pairs well with wine." } })); } finally { SAFETY.queueScreenFindings = realQueue; }
  check("B4. an error after the listing is written and before its post (its queue step throwing): the error goes on and the listing is removed",
    r.err === "queue down" && undone(w, before), r.status + " " + J(r.body) + " " + J(r.err) + " " + J(counts(w)));
  w = world(); call = routes(w, {}); before = counts(w);
  failQueueInsert(w, 1);
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { description: "Pairs well with wine." } }));
  hl = w.db.t.marketplace_listings.find(l => l.title === "Honey jar") || {}; hp = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  const onlyPostQueued = (w.db.t.moderation_queue || []).map(q => q.object_type).join();
  check("B4b. the listing's queue row is refused (the queue answers an error, as for any listing): both stay pending, the post's queue row stands for the pair",
    r.status === 201 && hl.status === "pending" && hp.status === "pending" && onlyPostQueued === "post", r.status + " " + J([hl.status, hp.status, onlyPostQueued]));
  w = world(); call = routes(w, {}); before = counts(w);
  failQueueInsert(w, 2);
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { description: "Pairs well with wine." } }));
  check("B5. the post's queue row fails after the listing was queued: the post's 503, the listing and its queue row removed",
    r.status === 503 && r.body.reason === "queue_unavailable" && undone(w, before), r.status + " " + J(r.body) + " " + J(counts(w)) + " " + J(w.db.t.moderation_queue));

  /* ── C ── */
  console.log("\n══ C. a review hit holds both; keeping one keeps both ══");
  w = world(); call = routes(w, {});
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { title: "Honey jar", description: "Pairs well with wine." } }));
  hl = w.db.t.marketplace_listings.find(l => l.title === "Honey jar") || {}; hp = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  let qL = (w.db.t.moderation_queue || []).find(q => q.object_type === "listing" && q.object_id === hl.id), qP = (w.db.t.moderation_queue || []).find(q => q.object_type === "post" && q.object_id === hp.id);
  check("C1. the listing's description trips review: both pending, both queued, the answer says so", r.status === 201 && hl.status === "pending" && hp.status === "pending" && !!qL && !!qP &&
    r.body.review === true && r.body.message === OLL.MESSAGES.pending, r.status + " " + J([hl.status, hp.status, !!qL, !!qP, r.body && r.body.review]));
  w = world(); call = routes(w, {});
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ post: { body: "Lovely with a glass of wine." } }));
  hl = w.db.t.marketplace_listings.find(l => l.title === "Honey jar") || {}; hp = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  check("C2. the post's line alone trips review: the listing waits too (the text is screened once, together)", r.status === 201 && hl.status === "pending" && hp.status === "pending", r.status + " " + J([hl.status, hp.status]));
  qP = (w.db.t.moderation_queue || []).find(q => q.object_type === "post" && q.object_id === hp.id) || {};
  let kept = await MODL.decide(w.db.client, { action: "keep", id: qP.id, adminId: ADMIN, nowIso: "2026-11-30T13:00:00.000Z", note: "", postDeps: w.deps });
  hl = w.db.t.marketplace_listings.find(l => l.id === hl.id) || {}; hp = w.db.t.posts.find(p => p.id === hp.id) || {};
  qL = (w.db.t.moderation_queue || []).find(q => q.object_type === "listing" && q.object_id === hl.id) || {};
  check("C3. keeping the post in Moderation puts the listing up too (active), and decides its queue row (kept)", kept.status === 200 && hp.status === "published" && hl.status === "active" && qL.state === "kept" && !!qL.decided_at,
    kept.status + " " + J([hp.status, hl.status, qL.state]));
  check("C4. ...the seller is told the listing is up, and the log names the pair", (w.db.t.notifications || []).some(n => n.user_id === SELLER && /Your listing is up/.test(J(n))) &&
    (w.db.t.moderation_logs || []).some(g => g.action === "moderation_keep" && g.target_user_id === SELLER && /kept with post/.test(g.reason || "")), J(w.db.t.notifications) + " " + J(w.db.t.moderation_logs));
  w = world(); call = routes(w, {});
  await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { description: "Pairs well with wine." } }));
  hl = w.db.t.marketplace_listings.find(l => l.title === "Honey jar") || {};
  qL = (w.db.t.moderation_queue || []).find(q => q.object_type === "listing" && q.object_id === hl.id) || {};
  kept = await MODL.decide(w.db.client, { action: "keep", id: qL.id, adminId: ADMIN, nowIso: "2026-11-30T13:00:00.000Z", note: "", postDeps: w.deps });
  hp = w.db.t.posts.find(p => p.author_id === SELLER) || {};
  qP = (w.db.t.moderation_queue || []).find(q => q.object_type === "post" && q.object_id === hp.id) || {};
  check("C5. keeping the listing puts its Offer post up too (published), its queue row kept", kept.status === 200 && (w.db.t.marketplace_listings.find(l => l.id === hl.id) || {}).status === "active" &&
    hp.status === "published" && qP.state === "kept", kept.status + " " + J([hp.status, qP.state]));
  w = world();
  w.db.t.posts.push({ id: u(77), author_id: OTHER, kind: "text", body: "jam", audience: "public", status: "pending", intent: "offer", listing_id: L_MINE_PENDING, category: "food", created_at: NOW });
  w.db.t.moderation_queue.push({ id: "eeeeeeee-0000-4000-8000-000000000001", object_type: "listing", object_id: L_MINE_PENDING, owner_id: SELLER, state: "waiting", source: "policy_screen", decided_at: null, created_at: NOW });
  kept = await MODL.decide(w.db.client, { action: "keep", id: "eeeeeeee-0000-4000-8000-000000000001", adminId: ADMIN, nowIso: "2026-11-30T13:00:00.000Z", note: "", postDeps: w.deps });
  check("C6. keeping a listing never puts up someone else's post that names it", kept.status === 200 && (w.db.t.posts.find(p => p.id === u(77)) || {}).status === "pending", J(kept.body));

  /* ── D ── */
  console.log("\n══ D. as today: free accounts, an unconfirmed email, the daily limit ══");
  w = world(); call = routes(w, {}); before = counts(w);
  r = await call("/api/marketplace/offer", FREE, OFFER_BODY());
  check("D1. a free account: 403 members_only with the members panel, nothing written", r.status === 403 && r.body.reason === "members_only" && !!r.body.members_panel && unchanged(w, before), r.status + " " + J(r.body));
  r = await call("/api/marketplace/offer", UNVER, OFFER_BODY({ post: { audience: "followers" } }));
  check("D2. an unconfirmed email: the route's own 403 (even for a followers-only post), nothing written",
    r.status === 403 && r.body.reason === "email_unverified" && r.body.blocked === "post /api/marketplace/offer" && unchanged(w, before), r.status + " " + J(r.body));
  r = await call("/api/marketplace/offer", FULL, OFFER_BODY());
  check("D3. ten posts today: 429 rate_limited, nothing written", r.status === 429 && r.body.reason === "rate_limited" && unchanged(w, before), r.status + " " + J(r.body));
  const RA = T.libRequire("./lib/routeAccess");
  const inM = J(RA).indexOf("post /api/marketplace/offer") !== -1 && (FILES[ACCESS] || "").indexOf("  \"post /api/marketplace/offer\",") !== -1;
  check("D4. the route is on lib/routeAccess.js's members' list (as POST /api/marketplace/listings)", inM);

  /* ── E ── */
  console.log("\n══ E. One of my listings ══");
  w = world();
  const info = await P.composerInfo(w.deps, SELLER);
  check("E1. the composer lists only the member's own active listings (newest first), with the photo and the stock left",
    info.status === 200 && J(info.body.offers.map(o => o.id)) === J([L_MINE, L_MINE2]) && info.body.offers[0].photo === "https://cdn.example/loaf.png" && info.body.offers[0].stock === 3 &&
    info.body.offers[1].stock === null, J(info.body.offers));
  const offer = id => P.createPost(w.deps, SELLER, { body: "Fresh today.", intent: "offer", category: "food", listing_id: id, audience: "public" });
  r = await offer(L_OTHER);
  const rPend = await offer(L_MINE_PENDING);
  check("E2. an Offer of someone else's listing, or of the member's own pending one, is refused", r.status === 400 && r.body.field === "listing_id" && rPend.status === 400 && rPend.body.field === "listing_id", J([r.body, rPend.body]));
  r = await offer(L_MINE2);
  const linked = w.db.t.posts.find(p => p.author_id === SELLER && p.listing_id === L_MINE2);
  check("E3. ...and of their own active one goes up, linked", r.status === 201 && !!linked && linked.intent === "offer", r.status + " " + J(r.body));

  /* ── F ── */
  console.log("\n══ F. the switch off ══");
  for (const env of [{}, { MARKET_DOLLARS_ENABLED: "1" }, { MARKET_DOLLARS_ENABLED: "TRUE" }]) {
    w = world(); call = routes(w, env); before = counts(w);
    const a = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { price_usd: 4000 } }));
    const b = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { hybrid_usd_cents: 2500, hybrid_bfc: 50 } }));
    const c = await call("/api/marketplace/listings", SELLER, OFFER_BODY({ listing: { hybrid_usd_cents: 2500, hybrid_bfc: 50 } }).listing);
    check("F1. MARKET_DOLLARS_ENABLED " + J(env.MARKET_DOLLARS_ENABLED) + ": a dollar price and a Hybrid price are refused (400, \"Listings are priced in BizCash only.\"), nothing written",
      [a, b, c].every(x => x.status === 400 && /priced in BizCash only/.test(x.body.error)) && a.body.field === "price_usd" && b.body.field === "hybrid" && unchanged(w, before), J([a.status, a.body, b.status, b.body, c.status]));
  }
  const FE = H.FRONTEND;
  const offenders = [];
  const uncomment = t => String(t || "").replace(/<!--[\s\S]*?-->/g, "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'\\])\/\/[^\n]*/g, "$1");
  const scan = (rel, raw) => { const text = uncomment(raw); if (/\bHybrid\b|hybrid_usd_cents|hybrid_bfc|bfcPay_usd|>\s*Dollars\s*</.test(text)) offenders.push(rel); };
  for (const f of fs.readdirSync(FE).filter(x => x.endsWith(".html"))) scan(f, f === COMPOSE ? FILES[COMPOSE] : fs.readFileSync(path.join(FE, f), "utf8"));
  for (const dir of ["agents", "scripts"]) {
    const d = path.join(FE, dir); if (!fs.existsSync(d)) continue;
    for (const f of fs.readdirSync(d).filter(x => /\.(html|js)$/.test(x))) { const rel = dir + "/" + f; if (rel === COMP) continue; scan(rel, rel === BAR ? FILES[BAR] : fs.readFileSync(path.join(d, f), "utf8")); }
  }
  check("F2. no page or script but the composer has a Dollars or Hybrid row in its markup (the listing forms, the listing page and checkout among them)", offenders.length === 0, offenders.join(", "));
  let c = await composer({ market: { dollars: false, payout_connected: false, connect_url: null } });
  const payOff = c.el.querySelector("#bfcPay");
  check("F3. the composer, switch off: one price row, BizCash, its check drawn (not a control); no Dollars, no Hybrid, no connect card",
    !!payOff && payOff.querySelectorAll(".bfc-prow").length === 1 && /BizCash/.test(payOff.textContent) && !/Dollars|Hybrid/.test(c.el.innerHTML) &&
    !payOff.querySelector("input[type=checkbox]") && !!payOff.querySelector(".bfc-dot.is-on") && !c.el.querySelector(".bfc-connect"), payOff && payOff.innerHTML.slice(0, 300));
  c = await composer({ composerDown: true });
  check("F4. ...and while the composer's info has not come (or failed): BizCash only", !/Dollars|Hybrid/.test(c.el.innerHTML) && c.el.querySelectorAll("#bfcPay .bfc-prow").length === 1);
  c = await composer({ market: { dollars: "yes" } });
  check("F5. ...and when the answer's switch is anything but true", !/Dollars|Hybrid/.test(c.el.innerHTML));

  /* ── G ── */
  console.log("\n══ G. the switch on, no payout account ══");
  w = world(); call = routes(w, { MARKET_DOLLARS_ENABLED: "true" }); before = counts(w);
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { price_usd: 4000 } }));
  const rh = await call("/api/marketplace/offer", SELLER, OFFER_BODY({ listing: { hybrid_usd_cents: 2500, hybrid_bfc: 50 } }));
  check("G1. a dollar price, and a Hybrid one: 409 payout_not_connected, nothing written", r.status === 409 && r.body.reason === "payout_not_connected" && rh.status === 409 && unchanged(w, before), J([r.status, r.body, rh.status]));
  r = await call("/api/marketplace/offer", SELLER, OFFER_BODY());
  check("G2. ...BizCash alone still works", r.status === 201, r.status + " " + J(r.body));
  const mk = await OLL.marketFor({ env: { MARKET_DOLLARS_ENABLED: "true" } }, SELLER);
  check("G3. the composer is told: dollars on, not connected (no payout accounts are built yet)", mk.dollars === true && mk.payout_connected === false && J(await OLL.marketFor({ env: {} }, SELLER)) === J({ dollars: false, payout_connected: false, connect_url: null }), J(mk));
  c = await composer({ market: { dollars: true, payout_connected: false, connect_url: null } });
  const rowsOn = Array.from(c.el.querySelectorAll("#bfcPay .bfc-prow"));
  check("G4. the composer shows the connect state: BizCash, Dollars and Hybrid, the two dollar rows greyed and shut, the card and its words",
    J(rowsOn.map(x => x.querySelector(".bfc-pname").textContent)) === J(["BizCash", "Dollars", "Hybrid"]) && rowsOn.slice(1).every(x => x.classList.contains("is-off") && Array.from(x.querySelectorAll("input")).every(i => i.disabled)) &&
    !!c.el.querySelector(".bfc-connect") && c.el.querySelector(".bfc-connect").textContent.indexOf("To take Dollars or Hybrid, connect a payout account once (about 5 minutes). BizCash works without it.") === 0 &&
    !c.el.querySelector(".bfc-connect a"), J(rowsOn.map(x => x.className)));
  c = await composer({ market: { dollars: true, payout_connected: true, connect_url: null } });
  const rowsCon = Array.from(c.el.querySelectorAll("#bfcPay .bfc-prow"));
  check("G5. ...connected (a later stage): the three rows live, the fee line, no connect card", rowsCon.length === 3 && rowsCon.every(x => !x.classList.contains("is-off")) && !c.el.querySelector(".bfc-connect") && /takes no fee/.test(c.el.textContent));

  /* ── H ── */
  console.log("\n══ H. Hybrid needs both parts ══");
  const on = { enabled: true, connected: true };
  const rp = b => OLL.readPrices(b, on);
  check("H1. both parts above 0: written as hybrid_usd_cents and hybrid_bfc", J(rp({ hybrid_usd_cents: 2500, hybrid_bfc: 50 }).columns) === J({ hybrid_usd_cents: 2500, hybrid_bfc: 50 }), J(rp({ hybrid_usd_cents: 2500, hybrid_bfc: 50 })));
  const bad = [{ hybrid_usd_cents: 2500 }, { hybrid_bfc: 50 }, { hybrid_usd_cents: 2500, hybrid_bfc: 0 }, { hybrid_usd_cents: 0, hybrid_bfc: 50 }, { hybrid_usd_cents: -5, hybrid_bfc: 50 }, { hybrid_usd_cents: 2500, hybrid_bfc: 1.5 }];
  check("H2. one part missing, 0, negative or not whole: 400 with the Hybrid sentence", bad.every(b => { const x = rp(b); return !x.ok && x.status === 400 && x.body.error === OLL.MESSAGES.hybrid; }), J(bad.map(rp)));
  check("H3. a dollar price is whole cents above 0", rp({ price_usd: 4000 }).columns.price_usd === 4000 && !rp({ price_usd: 40.5 }).ok && !rp({ price_usd: -1 }).ok);
  const mig = FILES[MIG] || "";
  check("H4. migration 213: both or neither, each above 0 (the CHECK), the columns added IF NOT EXISTS",
    /\(hybrid_usd_cents IS NULL AND hybrid_bfc IS NULL\)\s*OR\s*\(hybrid_usd_cents IS NOT NULL AND hybrid_bfc IS NOT NULL AND hybrid_usd_cents > 0 AND hybrid_bfc > 0\)/.test(mig) &&
    /ADD COLUMN IF NOT EXISTS hybrid_usd_cents integer/.test(mig) && /ADD COLUMN IF NOT EXISTS hybrid_bfc integer/.test(mig) && /DROP CONSTRAINT IF EXISTS marketplace_listings_hybrid_check/.test(mig));
  const code = mig.replace(/--[^\n]*/g, "");
  check("H5. ...paste-safe: no <=, no >=, no DO block, no BEGIN or COMMIT, no function change", !/<=|>=/.test(code) && !/\bDO\s+\$|\bBEGIN\b|\bCOMMIT\b|CREATE (OR REPLACE )?FUNCTION/i.test(code), code.slice(0, 200));

  /* ── I ── */
  console.log("\n══ I. the Create sheet and the composer's two ways ══");
  let sh = await sheet(FILES[BAR]);
  const items = Array.from(sh.doc.querySelectorAll("#bf-create [data-create]"));
  // SNH 2026-12-25: Story after Post (hidden until Stories is on). BEFORE: ten, Post then Video
  check("I1. the board's ten and Story, in its order, each a title and one line", J(items.map(x => x.getAttribute("data-create"))) === J(["post", "story", "video", "offer", "need", "product", "service", "garage", "campaign", "card", "agent"]) &&
    items.every(x => x.querySelector(".bf-create-t") && x.querySelector(".bf-create-s")) && /Member items unlock with membership/.test(sh.doc.getElementById("bf-create").textContent), J(items.map(x => x.getAttribute("data-create"))));
  const video = sh.doc.querySelector('#bf-create [data-create="video"]');
  check("I2. NAMED (CB6): the Video item is CB4's byte for byte but for three changes: a link to compose.html?video=1, the line \"Up to 60 seconds\", no Coming soon",
    !!video && VIDEO_AFTER !== VIDEO_BEFORE && video.closest("li").outerHTML === VIDEO_AFTER, video && video.closest("li").outerHTML);
  const offerA = sh.doc.querySelector('#bf-create a[data-create="offer"]'), needA = sh.doc.querySelector('#bf-create a[data-create="need"]');
  check("I3. on a phone Offer opens the composer on Offer (New listing), Need on Need", !!offerA && offerA.getAttribute("href") === "/compose.html?intent=offer" && !!needA && needA.getAttribute("href") === "/compose.html?intent=need");
  sh = await sheet(FILES[BAR], true);
  sh.doc.querySelector('#bf-create a[data-create="offer"]').click();
  await settle(2);
  check("I4. on a desktop Offer opens the composer's modal on Offer", J(sh.opened) === J([{ intent: "offer" }]), J(sh.opened));
  check("I5. compose.html hands ?intent= to the composer", (FILES[COMPOSE] || "").indexOf('var composeIntent = (new URLSearchParams(location.search).get("intent") || "").toLowerCase();') !== -1 &&
    // NAMED (Nov 30 2026, CB6): + video: composeVideo (?video=1)
    (FILES[COMPOSE] || "").indexOf('{ postSlot: document.getElementById("composePost"), intent: composeIntent, video: composeVideo }') !== -1);
  c = await composer({ market: { dollars: false }, offers: [] });
  const chosen = n => (c.el.querySelector('input[name="' + n + '"]:checked') || {}).value;
  check("I6. the composer opened on Offer: Offer and New listing chosen, THE LISTING card shown, the line \"Say something about it (optional)\"",
    chosen("bfcIntent") === "offer" && chosen("bfcMode") === "new" && !c.el.querySelector("#bfcLCard").hidden && c.el.querySelector("#bfcText").placeholder === "Say something about it (optional)");
  const set = (id, v) => { const x = c.el.querySelector("#" + id); x.value = v; x.dispatchEvent(new c.w.Event("input", { bubbles: true })); };
  set("bfcLTitle", "Honey jar"); set("bfcLDesc", "Wildflower honey."); set("bfcBfc", "120"); set("bfcStock", "3");
  const cat = c.el.querySelector('input[name="bfcCat"][value="food"]'); cat.checked = true; cat.dispatchEvent(new c.w.Event("change", { bubbles: true }));
  c.el.querySelector("form").dispatchEvent(new c.w.Event("submit", { bubbles: true, cancelable: true }));
  await settle(10);
  const sentOffer = c.sent.filter(x => x.m === "POST");
  check("I7. New listing posts once, to POST /api/marketplace/offer, { listing, post }: the title, the category, 120 BFC, stock 3, and the title as the line",
    sentOffer.length === 1 && sentOffer[0].p === "/api/marketplace/offer" && sentOffer[0].body.listing.title === "Honey jar" && sentOffer[0].body.listing.category === "food" &&
    sentOffer[0].body.listing.price_bfc === 120 && sentOffer[0].body.listing.stock === 3 && !("price_usd" in sentOffer[0].body.listing) && sentOffer[0].body.post.body === "Honey jar", J(sentOffer));
  const posted = c.doc.querySelector(".bfc-posted");
  check("I8. ...then the posted sheet: \"You are live\", the item and its price, View listing and View post to the answer's links",
    !!posted && /You are live/.test(posted.textContent) && /Honey jar/.test(posted.textContent) && /120 BFC/.test(posted.textContent) &&
    (posted.querySelector(".bfc-ph-g") || {}).getAttribute && posted.querySelector(".bfc-ph-g").getAttribute("href") === "/listing/honey-jar" && posted.querySelector(".bfc-ph-p").getAttribute("href") === "/p/" + u(90),
    posted && posted.textContent);
  c = await composer({ market: { dollars: false }, offers: [{ id: L_MINE, title: "Sourdough loaf", category: "food", price_bfc: 12, stock: 3 }, { id: L_MINE2, title: "Rye loaf", category: "food", price_bfc: 9, stock: null }] });
  const mode = c.el.querySelector('input[name="bfcMode"][value="mine"]'); mode.checked = true; mode.dispatchEvent(new c.w.Event("change", { bubbles: true }));
  await settle(2);
  const cards = Array.from(c.el.querySelectorAll("#bfcMine .bfc-mcard"));
  check("I9. One of my listings: the member's listings as cards with their prices and stock left", cards.length === 2 && /12 BFC · 3 left/.test(cards[0].textContent) && /9 BFC/.test(cards[1].textContent) && !/left/.test(cards[1].textContent) &&
    c.el.querySelector("#bfcLCard").hidden, J(cards.map(x => x.textContent)));
  const second = c.el.querySelector('input[name="bfcMine"][value="' + L_MINE2 + '"]'); second.checked = true; second.dispatchEvent(new c.w.Event("change", { bubbles: true }));
  c.el.querySelector("form").dispatchEvent(new c.w.Event("submit", { bubbles: true, cancelable: true }));
  await settle(10);
  const sentMine = c.sent.filter(x => x.m === "POST");
  check("I10. ...Post makes the Offer for the chosen one: POST /api/posts, intent offer, its listing_id and category, the title as the line",
    sentMine.length === 1 && sentMine[0].p === "/api/posts" && sentMine[0].body.intent === "offer" && sentMine[0].body.listing_id === L_MINE2 && sentMine[0].body.category === "food" && sentMine[0].body.body === "Rye loaf", J(sentMine));

  T.finish();
})().catch(e => { console.log("    FAIL  the check threw: " + (e && e.stack || e)); process.exit(1); });
