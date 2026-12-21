"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveProduct.js — MG-B (Dec 6 2026): photos, camera layouts and a
   pinned product with Buy over BizForce Live (lib/liveRoom.js product, the
   route in server.js, scripts/bf-live.js's host toolbar, compositor, slow
   note and viewer card, scripts/bf-checkout.js's onBought).

   Runs lib/liveRoom.js over the P2-3 in-memory database (scripts/_p23Db.js)
   with fake event-stream responses, and the page in jsdom with a fake fetch,
   a fake camera, a fake 2D context that records every draw and a fake
   encoder. Never the real database, never R2, never the network, no model.

     A. POST /api/live/:id/product: host only, the host's own active listing
        with a BizCash price and not hidden, one at a time, null unpins,
        ended and unknown lives, the Live switch; the event reaches every
        viewer at once; hello and the poll carry it for late joiners
     B. the route in server.js; no model call in the product path
     C. the host's tools (Photo, Layout, Product and nothing else; LT, Dec 7
        2026: in the Tools button's pop-up, no toolbar), the
        photo picker, one photo at a time, Your photos, the selection
        (outline, four dots, the hint, Remove) and pinch and drag
     D. the composite: each layout's rectangles at 390 and 430, the draw
        calls per layout, the outline never drawn, one photo drawn, a PNG's
        see-through parts kept (nothing filled under the photo; the photo's
        own canvas keeps alpha). MG-BB (Dec 7 2026): the stream is portrait
        (720 x 1280, here and in lib/live.js); the camera is drawn with
        cover in every layout, never stretched, for a portrait and a
        landscape camera; photos keep their own shape (contain), pinched
        too; only the composite is ever sent
     E. Pin a product: the host's active listings, Pin, pinned and Unpin,
        none; the host's card (LT: each Pin or Unpin closes the sheet)
     F. the viewer's card from hello and the event stream; Buy opens the
        Market's Checkout over the live and the live stays; a refusal shows
        the server's words; a free account gets the members sheet
     G. Slow connection: the rule, the note, the step from 1.2 to 0.8 Mbps
        once, a key frame after it
     H. the Live font rule: the new styles use the app's own font

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const SERVER = "@server.js", ROOM = "@lib/liveRoom.js", LIVE = "@lib/live.js";   // NAMED (Dec 7 2026, MG-BB): + LIVE
const FW = 720, FH = 1280;   // NAMED (Dec 7 2026, MG-BB): the portrait frame. BEFORE the checks below used 1280 x 720.
const BFLIVE = "scripts/bf-live.js", CHECKOUT = "scripts/bf-checkout.js";
const MUTATIONS = {
  // A
  "prod-any-user": [[ROOM, "    if (s.host_id !== userId) return fail(403, MESSAGES.productHost, \"not_host\");\n", ""]],
  "prod-others-listing": [[ROOM, "if (!row || row.seller_id !== userId || row.status", "if (!row || row.status"]],
  "prod-inactive": [[ROOM, " || row.status !== \"active\" || !(Number(row.price_bfc) > 0)) return fail(409", " || !(Number(row.price_bfc) > 0)) return fail(409"]],
  "prod-free-price": [[ROOM, " || !(Number(row.price_bfc) > 0)) return fail(409", ") return fail(409"]],
  "prod-hidden-ok": [[ROOM, "    if ((await SF.hiddenAmong(deps.sb, \"listing\", [row.id])).has(row.id)) return fail(409, MESSAGES.productNotYours, \"not_yours\");\n", ""]],
  "prod-ended-ok": [[ROOM, "    if (s.host_id !== userId) return fail(403, MESSAGES.productHost, \"not_host\");\n    if (s.state !== \"live\") return fail(410, MESSAGES.ended, \"ended\", { ended: true });\n", "    if (s.host_id !== userId) return fail(403, MESSAGES.productHost, \"not_host\");\n"]],
  "prod-no-event": [[ROOM, "{ r.product = data; publish(hub, r, { type: \"product\", data: { product: data } }); }", "{ r.product = data; }"]],
  "prod-unpin-silent": [[ROOM, "if (r.product) { r.product = null; publish(hub, r, { type: \"product\", data: { product: null } }); }", "if (r.product) { r.product = null; }"]],
  "prod-two-kept": [[ROOM, "if (!r.product || r.product.id !== data.id) { r.product = data;", "if (!r.product) { r.product = data;"]],
  // PIFX 2026-12-21: the hello and the poll carry the bag after the product, so both mutations keep it. BEFORE: the product ended each
  "prod-not-in-hello": [[ROOM, "resumed: !!resumable, product: r.product, bag: r.bag }, flags);", "resumed: !!resumable, bag: r.bag }, flags);"]],
  "prod-not-in-poll": [[ROOM, "flags: await flagsFor(deps, userId, s, r), product: r.product, bag: r.bag };", "flags: await flagsFor(deps, userId, s, r), bag: r.bag };"]],
  // B
  "prod-route-no-auth": [[SERVER, "app.post(\"/api/live/:id/product\", requireAuth, postRoute(", "app.post(\"/api/live/:id/product\", postRoute("]],
  // C
  // NAMED (Dec 7 2026, LT): Guests added to the Tools pop-up. BEFORE: [[BFLIVE, "ICON.bag + TEXT.product + '</button></div>' +", (the toolbar with a Guests button)]]
  "fe-guests": [[BFLIVE, "toolItem(\"product\", ICON.bag, TEXT.product) +", "toolItem(\"product\", ICON.bag, TEXT.product) + toolItem(\"guests\", ICON.bag, \"Guests\") +"]],
  "fe-picker-never": [[BFLIVE, "    if (!h.lay.photos.length) { photoPick(); return; }\n", "    if (!h.lay.photos.length) return;\n"]],
  "fe-hint-words": [[BFLIVE, "pinchHint: \"Pinch to resize, drag to move\",", "pinchHint: \"Pinch to make it any size. Drag it anywhere.\","]],
  "fe-no-remove": [[BFLIVE, "      else if (k === \"phremove\") { if (S.host) S.host.removePhoto(); phPlace(); }\n", ""]],
  "fe-no-pinch": [[BFLIVE, "var m = h.map(), k = a.n > 1 && a.d > 0 ? b.d / a.d : 1;", "var m = h.map(), k = 1;"]],
  "fe-remove-offscreen": [[BFLIVE, "    rm.style.left = \"clamp(8px, \" + Math.round(x + w - 84) + \"px, calc(100% - 100px))\";", "    rm.style.left = Math.round(x + w - 84) + \"px\";"]],
  "fe-sel-after-release": [[BFLIVE, "    if (ms) S.selT = setTimeout(function () { ph.classList.remove(\"is-sel\"); }, ms);\n", ""]],
  // D
  "fe-outline-in-video": [[BFLIVE, "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);", "    var p = L.photo; if (p) { g.drawImage(p.img, p.x, p.y, p.w, p.h); g.strokeStyle = \"#22D3EE\"; g.strokeRect(p.x, p.y, p.w, p.h); }"]],
  "fe-two-photos": [[BFLIVE, "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);", "    var p = L.photo; L.photos.forEach(function (q) { g.drawImage(q.img, 0, 0, q.nw, q.nh); });"]],
  "fe-png-filled": [[BFLIVE, "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);", "    var p = L.photo; if (p) { g.fillStyle = \"#000\"; g.fillRect(p.x, p.y, p.w, p.h); g.drawImage(p.img, p.x, p.y, p.w, p.h); }"]],
  "fe-png-opaque": [[BFLIVE, "        cv.getContext(\"2d\").drawImage(im, 0, 0, cv.width, cv.height);", "        cv.getContext(\"2d\", { alpha: false }).drawImage(im, 0, 0, cv.width, cv.height);"]],
  "fe-corner-big": [[BFLIVE, "    var w = V.w * 114 / 390, h = V.h * 152 / 844, y = V.y + V.h * 105 / 844;", "    var w = V.w * 200 / 390, h = V.h * 260 / 844, y = V.y + V.h * 105 / 844;"]],
  "fe-split-right": [[BFLIVE, "    if (cam === \"split\") return [V.x, V.y, V.w / 2, V.h];", "    if (cam === \"split\") return [V.x + V.w / 2, V.y, V.w / 2, V.h];"]],
  // NAMED (Dec 7 2026, MG-BB): Full now draws with cover; the mutation puts the stretch back. BEFORE: "fe-full-cover" (Full drawn with cover was the mutation).
  "fe-full-stretch": [[BFLIVE, "    if (L.cam === \"full\") cover(g, v, vw, vh, [0, 0, W, H]);", "    if (L.cam === \"full\") g.drawImage(v, 0, 0, W, H);"]],
  "fe-landscape": [[BFLIVE, "width: 720, height: 1280, bitrate: 1200000", "width: 1280, height: 720, bitrate: 1200000"]],
  "be-landscape": [[LIVE, "width: 720, height: 1280, bitrate: 1200000", "width: 1280, height: 720, bitrate: 1200000"]],
  "fe-cover-stretch": [[BFLIVE, "g.drawImage(src, (sw - cw) / 2, (sh - ch) / 2, cw, ch, r[0], r[1], r[2], r[3]);", "g.drawImage(src, 0, 0, sw, sh, r[0], r[1], r[2], r[3]);"]],
  "fe-cover-offcentre": [[BFLIVE, "g.drawImage(src, (sw - cw) / 2, (sh - ch) / 2, cw, ch, r[0], r[1], r[2], r[3]);", "g.drawImage(src, 0, 0, cw, ch, r[0], r[1], r[2], r[3]);"]],
  "fe-cover-contain": [[BFLIVE, "var s = Math.max(r[2] / sw, r[3] / sh), cw = r[2] / s", "var s = Math.min(r[2] / sw, r[3] / sh), cw = r[2] / s"]],
  "fe-photo-stretch": [[BFLIVE, "function fitIn(b, nw, nh) { var k = Math.min(b[2] / nw, b[3] / nh), w = nw * k, h = nh * k;", "function fitIn(b, nw, nh) { var w = b[2], h = b[3];"]],
  "fe-pinch-stretch": [[BFLIVE, "p.w = w; p.h = p.h * k;", "p.w = w;"]],
  // NAMED (Dec 7 2026, LT): the Corner camera is drawn through camDraw (the host's zoom). BEFORE: the anchor and its swap read cover(g, v, vw, vh, r)
  "fe-photo-under-corner": [[BFLIVE, "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);\n    if (L.cam === \"left\" || L.cam === \"right\") { g.save(); rounded(g, r, Math.min(r[2], r[3]) * 0.1); g.clip(); camDraw(g, v, vw, vh, r, L.zoom[L.cam]); g.restore(); }", "    if (L.cam === \"left\" || L.cam === \"right\") { g.save(); rounded(g, r, Math.min(r[2], r[3]) * 0.1); g.clip(); camDraw(g, v, vw, vh, r, L.zoom[L.cam]); g.restore(); }\n    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);"]],
  // NAMED (Dec 7 2026, MG-BB): only the composite is sent; the mutation sends the camera's own frame when there is no composite (as MG-B did).
  // BEFORE: [[BFLIVE, "try { f = new VideoFrame(drawn ? this.cv : this.video, { timestamp", "try { f = new VideoFrame(this.video, { timestamp"]]
  "fe-camera-frame": [[BFLIVE, "    if (!drawn) return;\n", ""], [BFLIVE, "try { f = new VideoFrame(this.cv, { timestamp", "try { f = new VideoFrame(drawn ? this.cv : this.video, { timestamp"]],
  // E
  "fe-pin-sold": [[BFLIVE, "return l && l.status === \"active\" && Number(l.price_bfc) > 0; });", "return l && Number(l.price_bfc) > 0; });"]],
  "fe-empty-words": [[BFLIVE, "noListings: \"You have no active listings\",", "noListings: \"No listings\","]],
  "fe-host-buy-button": [[BFLIVE, "    var mine = el.classList.contains(\"is-host\");\n", "    var mine = false;\n"]],
  // F
  "fe-no-card-event": [[BFLIVE, "    if (type === \"product\") { prodShow(d && d.product); return; }", "    if (type === \"product\") { return; }"]],
  "fe-no-card-hello": [[BFLIVE, "      if (d.product !== undefined) prodShow(d.product);\n", ""]],
  "fe-card-in-stage": [[BFLIVE, "'<div class=\"bflv-stage\"><video id=\"bflvVideo\" muted playsinline autoplay></video></div>", "'<div class=\"bflv-stage\"><video id=\"bflvVideo\" muted playsinline autoplay></video><div class=\"bflv-prod\" id=\"bflvProd\" hidden></div></div>"]],
  "fe-buy-leaves-live": [[CHECKOUT, "          if (x.ok && x.d && typeof x.d.order_id === \"string\" && typeof o.onBought === \"function\") { busy = false; close(); o.onBought(x.d); return; }\n", ""]],
  "fe-free-checkout": [[BFLIVE, "      if (a && a.tier === \"free\") {", "      if (false) {"]],
  "fe-buy-own-path": [[BFLIVE, "        window.BFCheckout.open({ listing: {", "        window.fetch(\"/api/live/buy\", { method: \"POST\" }); if (0) window.BFCheckout.open({ listing: {"]],
  // G
  "fe-slow-never": [[BFLIVE, "SLOW_BEHIND = 3,", "SLOW_BEHIND = 30,"]],
  "fe-slow-median-off": [[BFLIVE, "    return s[Math.floor(s.length / 2)] > PIECE_MS;\n", "    return false;\n"]],
  "fe-no-stepdown": [[BFLIVE, "if (!s.on && s.bad >= SLOW_ON) { s.on = true; this.stepDown();", "if (!s.on && s.bad >= SLOW_ON) { s.on = true;"]],
  "fe-rate-600": [[BFLIVE, "var SLOW_BPS = 800000,", "var SLOW_BPS = 600000,"]],
  "fe-no-key-after": [[BFLIVE, "this.bps = SLOW_BPS; this.forceKey = true;", "this.bps = SLOW_BPS;"]],
  "fe-slow-words": [[BFLIVE, "slowConn: \"Slow connection\",", "slowConn: \"Your connection is slow\","]],
  // H
  // NAMED (Dec 7 2026, LT): the Tools button's style (the toolbar button's style is gone). BEFORE: [[BFLIVE, "justify-content:center;gap:4px;padding:0;font-family:inherit;font-size:11.5px;font-weight:600;cursor:pointer}", (font-family:Inter)]]
  "fe-font": [[BFLIVE, "color:#fff;display:flex;align-items:center;justify-content:center;padding:0;cursor:pointer;font-family:inherit}", "color:#fff;display:flex;align-items:center;justify-content:center;padding:0;cursor:pointer;font-family:Inter}"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, ROOM, LIVE, BFLIVE, CHECKOUT]);
const { check, finish, J, has } = T;
const R = T.libRequire("./lib/liveRoom");

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), V1 = u(10), V2 = u(11), V3 = u(12), OTHER = u(13);
const S1 = u(501), SOLD = u(509);
const L1 = u(801), L2 = u(802), L3 = u(803), L4 = u(804), L5 = u(805), L6 = u(806);
const ENV = { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };
const T0 = "2026-12-06T12:00:00.000Z";
const PHOTO = "https://media.example.com/qj.jpg";

function world(opts) {
  opts = opts || {};
  const people = [HOST, V1, V2, V3, OTHER];
  const live = (id, host, extra) => Object.assign({ id, host_id: host, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0,
    next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null }, extra || {});
  const listing = (id, seller, extra) => Object.assign({ id, slug: "l-" + id.slice(-3), seller_id: seller, title: "Listing " + id.slice(-3), price_bfc: 50, status: "active", media: [],
    is_digital: false, listing_kind: "product", local_pickup: false, category: "books", category_slug: "books" }, extra || {});
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: id === HOST ? "Black Sun Circle" : "Member " + i, avatar_url: null })),
    profiles: [], follows: [], member_blocks: [], member_mutes: [], content_reports: [], notifications: [],
    moderation_queue: [{ object_type: "listing", object_id: L6, state: "hidden" }],
    marketplace_listings: [
      listing(L1, HOST, { title: "Quantum Jumping For The Chosen Ones", price_bfc: 120, media: [{ url: "http://insecure.example.com/a.jpg" }, { url: PHOTO }], is_digital: true }),
      listing(L2, HOST, { title: "War Horse Xtreme oil blend", price_bfc: 90 }),
      listing(L3, HOST, { title: "Sold one", status: "sold" }),
      listing(L4, HOST, { title: "Free one", price_bfc: 0 }),
      listing(L5, OTHER, { title: "Someone else's" }),
      listing(L6, HOST, { title: "Hidden one" })
    ],
    live_streams: [live(S1, HOST), live(SOLD, HOST, { state: "ended", ended_at: T0, ended_by: "host", last_seq: 5 })],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: []
  }, { now: () => new Date(W.clock).toISOString() });
  const W = { db, clock: Date.parse(T0), alerts: [], rpcs: [] };
  db.client.rpc = async function (name, args) {
    W.rpcs.push({ name, args });
    if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null };
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.hub = R.newHub({ timers: false });
  W.deps = {
    sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV, opts.env || {}), claims: () => null,
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false, membersPanel: () => ({ panel: true }),
    alerts: { raise: async (key, info) => { W.alerts.push({ key, info }); return { sent: true }; } },
    fetch: async () => ({ status: 204, ok: true })
  };
  W.deps.room = R.hooks(W.deps, W.hub);
  W.tick = ms => { W.clock += ms; };
  return W;
}
function stream(W, who, id, last) {
  const c = { chunks: [], status: null, headers: null, ended: false, fns: [] };
  c.res = { writeHead(s, h) { c.status = s; c.headers = h; }, write(t) { c.chunks.push(t); return true; }, end() { c.ended = true; }, on(ev, fn) { if (ev === "close") c.fns.push(fn); }, flushHeaders() {} };
  c.req = { on(ev, fn) { if (ev === "close") c.fns.push(fn); } };
  c.open = async () => { c.r = await R.openEvents(W.deps, W.hub, who, id, last, c.req, c.res); return c; };
  c.blocks = () => c.chunks.join("").split("\n\n").filter(Boolean).map(b => {
    const o = { event: "message", id: null, data: null };
    b.split("\n").forEach(l => { if (l.indexOf("event: ") === 0) o.event = l.slice(7); else if (l.indexOf("id: ") === 0) o.id = Number(l.slice(4)); else if (l.indexOf("data: ") === 0) o.data = JSON.parse(l.slice(6)); });
    return o;
  });
  c.hello = () => (c.blocks().find(b => b.event === "hello") || {}).data;
  c.events = () => [].concat.apply([], c.blocks().filter(b => b.event === "batch").map(b => b.data));
  c.products = () => c.events().filter(e => e.type === "product").map(e => e.data.product ? e.data.product.id : null);
  return c;
}
function ticks(W, sid, n) { const r = W.hub.rooms.get(sid); for (let i = 0; i < n; i++) { if (r) R.tick(W.deps, W.hub, r); W.tick(250); } }
const pin = (W, who, id, sid) => R.product(W.deps, W.hub, who, sid || S1, { listing_id: id });

(async function main() {
  /* ── A ── */
  console.log("\n══ A. POST /api/live/:id/product ══");
  {
    const W = world();
    const a = await stream(W, V1, S1).open(), b = await stream(W, V2, S1).open();
    const p1 = await pin(W, HOST, L1);
    check("A1. the host pins their own active listing: 200, the picture (the first https photo), title, price, link and seller; the Market's buy fields",
      p1.status === 200 && p1.body.product && p1.body.product.id === L1 && p1.body.product.title === "Quantum Jumping For The Chosen Ones" && p1.body.product.price_bfc === 120 &&
      p1.body.product.photo === PHOTO && p1.body.product.link === "/listing/l-801" && p1.body.product.seller.id === HOST && p1.body.product.seller.name === "Black Sun Circle" &&
      p1.body.product.is_digital === true && p1.body.product.listing_kind === "product" && p1.body.product.category === "books", J(p1));
    const before = [a.products().length, b.products().length];
    ticks(W, S1, 1);
    check("A2. the pin reaches every viewer on the event stream in the next 250 ms batch (within a second)",
      J(before) === J([0, 0]) && J(a.products()) === J([L1]) && J(b.products()) === J([L1]), J([before, a.products(), b.products()]));
    const p2 = await pin(W, HOST, L2); ticks(W, S1, 1);
    check("A3. one at a time: pinning another replaces it, and viewers get the new one", p2.status === 200 && p2.body.product.id === L2 && W.hub.rooms.get(S1).product.id === L2 &&
      J(a.products()) === J([L1, L2]), J([p2.body, a.products()]));
    const again = await pin(W, HOST, L2); ticks(W, S1, 1);
    check("A4. pinning the same one again sends nothing new", again.status === 200 && J(a.products()) === J([L1, L2]), J(a.products()));
    const late = await stream(W, V3, S1).open();
    check("A5. a late joiner gets the pinned product in hello", late.hello() && late.hello().product && late.hello().product.id === L2, J(late.hello() && late.hello().product));
    const polled = await R.poll(W.deps, W.hub, V3, S1);
    check("A6. and in the poll (GET /api/live/:id/comments), past 500 streams", polled.status === 200 && polled.body.product && polled.body.product.id === L2, J(polled.body && polled.body.product));
    const un = await pin(W, HOST, null); ticks(W, S1, 1);
    const late2 = await stream(W, V3, S1).open();
    check("A7. null unpins: 200 { product: null }, every viewer gets it, a late joiner sees none",
      un.status === 200 && un.body.product === null && J(a.products()) === J([L1, L2, null]) && J(b.products()) === J([L1, L2, null]) && late2.hello().product === null && W.hub.rooms.get(S1).product === null, J([un, a.products(), late2.hello().product]));
  }
  {
    const W = world();
    const ref = {};
    ref.viewer = await pin(W, V1, L5);
    ref.viewerOwn = await pin(W, OTHER, L5);
    ref.others = await pin(W, HOST, L5);
    ref.sold = await pin(W, HOST, L3);
    ref.free = await pin(W, HOST, L4);
    ref.hidden = await pin(W, HOST, L6);
    ref.missing = await pin(W, HOST, u(899));
    ref.bad = await pin(W, HOST, "not-a-uuid");
    ref.ended = await pin(W, HOST, L1, SOLD);
    ref.unknown = await pin(W, HOST, L1, u(599));
    const st = k => [ref[k].status, ref[k].body.reason];
    check("A8. host only: a viewer (even pinning their own listing) gets 403 \"Only the host can pin a product.\"",
      J(st("viewer")) === J([403, "not_host"]) && J(st("viewerOwn")) === J([403, "not_host"]) && ref.viewer.body.error === "Only the host can pin a product.", J([ref.viewer, ref.viewerOwn]));
    check("A9. only the host's own active listing with a BizCash price, not hidden: someone else's, sold, free, hidden or missing get 409 \"Pin one of your own active Market listings.\"",
      ["others", "sold", "free", "hidden", "missing"].every(k => J(st(k)) === J([409, "not_yours"]) && ref[k].body.error === "Pin one of your own active Market listings."), J(["others", "sold", "free", "hidden", "missing"].map(st)));
    check("A10. a listing id that is not an id: 400; an ended live: 410; an unknown live: 404",
      J(st("bad")) === J([400, "bad_listing"]) && J(st("ended")) === J([410, "ended"]) && J(st("unknown")) === J([404, "not_found"]), J([st("bad"), st("ended"), st("unknown")]));
    check("A11. nothing was pinned by any refusal", !W.hub.rooms.get(S1) || W.hub.rooms.get(S1).product === null, J(W.hub.rooms.get(S1) && W.hub.rooms.get(S1).product));
  }
  {
    const W = world({ env: { LIVE_ENABLED: "false" } });
    const off = await pin(W, HOST, L1);
    check("A12. behind the Live switch: off, the route answers 404 and nothing is pinned", off.status === 404 && !W.hub.rooms.get(S1), J(off));
  }

  /* ── B ── */
  console.log("\n══ B. the route ══");
  {
    const src = T.FILES[SERVER], room = T.FILES[ROOM];
    check("B1. POST /api/live/:id/product is login-only and calls lib/liveRoom.js product",
      has(src, "app.post(\"/api/live/:id/product\", requireAuth, postRoute(function (req) { return require(\"./lib/liveRoom\").product(liveDeps(), liveHub, req.user.id, req.params.id, req.body); }));"));
    const body = room.slice(room.indexOf("async function product("), room.indexOf("/* ══ POST /api/live/:id/comments/:cid/report"));
    check("B2. no model call, no R2 call and no money move in the product path (it only reads the listing and the moderation queue)",
      body.length > 500 && !/anthropic|claude|openai|model|r2|bfc_|rpc\(/i.test(body), body.length);
  }

  await frontend();
  finish();
})().catch(e => { console.error(e); check("the check ran to the end", false, e && e.stack); finish(); });

async function frontend() {
  const { JSDOM, VirtualConsole } = require("jsdom");
  const B = T.FILES[BFLIVE], CO = T.FILES[CHECKOUT];
  const ST = { id: S1, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null,
    watching: 18, server_now: Date.now(), host: { id: HOST, name: "Black Sun Circle" }, following: false, mine: false };
  const PROD = { id: L1, title: "Quantum Jumping For The Chosen Ones", price_bfc: 120, photo: PHOTO, link: "/listing/l-801", seller: { id: HOST, name: "Black Sun Circle" },
    is_digital: false, listing_kind: "product", local_pickup: false, category: "books", category_slug: "books" };
  const PROD2 = Object.assign({}, PROD, { id: L2, title: "War Horse Xtreme oil blend", price_bfc: 90, photo: null });
  function sse(blocks) { return blocks.map(b => (b.id ? "id: " + b.id + "\n" : "") + "event: " + b.event + "\ndata: " + JSON.stringify(b.data) + "\n\n").join(""); }
  const HELLO = (o) => ({ event: "hello", id: 100, data: Object.assign({ live: S1, you: V1, resumed: false, host_id: HOST, mine: false, can_comment: true, can_tip: true, muted: false, comments: [] }, o || {}) });
  /* A 2D context that records every call and every style set. */
  function fakeG(tag) {
    const ops = [];
    const g = new Proxy({ tag }, { get(t, k) { if (k === "ops") return ops; if (k in t) return t[k]; return (...a) => { ops.push([k].concat(a.map(x => x && x.tag ? x.tag : typeof x === "number" ? Math.round(x * 100) / 100 : x))); }; },
      set(t, k, v) { ops.push(["set", k, v]); return true; } });
    return g;
  }
  function dom(fetcher, opts) {
    opts = opts || {};
    const vc = new VirtualConsole(); const errors = [];
    vc.on("jsdomError", e => errors.push(e.message));
    const d = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"feedLive\">Live</button></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
    const w = d.window;
    w.localStorage.setItem("bf_token", "t");
    w.API_URL = "https://api.test";
    w.BFFeed = { soon: () => {} };
    w.calls = [];
    w.fetch = (url, o) => {
      o = o || {}; w.calls.push([o.method || "GET", String(url), o.body ? JSON.parse(o.body) : null]);
      const p = Promise.resolve(fetcher(String(url), o, w)).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, text: async () => a.text || "", arrayBuffer: async () => a.bytes }));
      p.catch(() => {}); return p;
    };
    w.MediaSource = function () {}; w.MediaSource.isTypeSupported = () => true;
    // a photo from the picker: 2560 x 1280, loaded at once; the canvases record their draws
    w.canvases = [];
    w.HTMLCanvasElement.prototype.getContext = function (type, o2) { const g = fakeG("photo"); w.canvases.push({ el: this, type, opts: o2, g }); this.tag = "photo"; return g; };
    w.URL.createObjectURL = () => "blob:https://bizforceai.net/p" + (w.calls.length + Math.random()).toString(36).slice(2, 6);
    w.URL.revokeObjectURL = () => {};
    // NAMED (Dec 7 2026, MG-BB): w.photoNat sets the picked photo's size (a tall one for the contain checks). BEFORE: always 2560 x 1280.
    w.photoNat = [2560, 1280];
    w.Image = function () { const im = this; Object.defineProperty(im, "src", { set(v) { im._src = v; setTimeout(() => { im.naturalWidth = w.photoNat[0]; im.naturalHeight = w.photoNat[1]; im.onload(); }, 0); } }); };
    if (opts.extra) opts.extra(w);
    if (opts.checkout !== false) w.eval(CO);
    w.eval(B);
    return { d, w, errors };
  }
  const settle = async n => { for (let i = 0; i < (n || 10); i++) await new Promise(r => setTimeout(r, 0)); };
  function base(eventsAnswer, more) {
    return (url, o, w) => {
      if (more) { const m = more(url, o, w); if (m) return m; }
      if (/\/events/.test(url)) return typeof eventsAnswer === "function" ? eventsAnswer(url, w) : eventsAnswer;
      if (/\/api\/live\/[^/]+$/.test(url)) return { status: 200, body: ST };
      if (/\/links\?/.test(url)) return { status: 200, body: { urls: {}, from: 0, count: 60 } };
      return { status: 200, body: {} };
    };
  }
  /* The host's live screen without a camera: the toolbar and its layers in #bflv, a real Host with a fake video, context and encoder. */
  // NAMED (Dec 7 2026, MG-BB): the frame is portrait (FW x FH); cam gives the camera's own size (default a landscape 1280 x 720 camera).
  // BEFORE: h.cv = { width: 1280, height: 720, ... } and the camera always 1280 x 720.
  function hostScreen(w, sw, sh, cam) {
    const S = w.BFLive.state();
    const root = w.document.createElement("div"); root.id = "bflv";
    root.innerHTML = '<div class="bflv-stage" id="bflvStage"></div>' + w.BFLive.hostTools();
    w.document.body.appendChild(root);
    const h = new w.BFLive.Host({});
    cam = cam || [1280, 720];
    h.live = true; h.id = S1; h.video = { tag: "camera", videoWidth: cam[0], videoHeight: cam[1], readyState: 4 };
    h.stage = { clientWidth: sw || 0, clientHeight: sh || 0 }; h.cv = { width: FW, height: FH, tag: "frame" }; h.cg = fakeG("frame");
    S.root = root; S.host = h;
    h.o.onSlow = function (on) { const e = w.document.getElementById("bflvSlow"); if (e) e.hidden = !on; };   // as startLive wires it
    w.BFLive.phWire();
    return { S, root, h };
  }
  function ptr(w, el, type, id, x, y) { const e = new w.MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y }); Object.defineProperty(e, "pointerId", { value: id }); el.dispatchEvent(e); }
  async function pickPhoto(w, root) {
    const input = root.querySelector("#bflvPick");
    Object.defineProperty(input, "files", { configurable: true, value: [{ name: "logo.png", type: "image/png" }] });
    input.dispatchEvent(new w.Event("change")); await settle(6);
  }

  /* ── C ── */
  console.log("\n══ C. the host's toolbar and the photo ══");
  {
    const { w, errors } = dom(base({ status: 200, text: "" }));
    const { root, h, S } = hostScreen(w);
    // NAMED (Dec 7 2026, LT): the tools are in the Tools button's pop-up (checkLiveTools.js checks the button itself). BEFORE: ".bflv-tools button" (the toolbar)
    const tools = Array.prototype.map.call(root.querySelectorAll("#bflvTpop [data-lv]"), b => b.textContent.trim());
    check("C1. the host's tools: Photo, Layout and Product, and nothing else (no Guests, Join, Grid or Corner stack)",
      J(tools) === J(["Photo", "Layout", "Product"]) && !/Guests|Join|Grid|stack/.test(root.textContent), J(tools));
    let asked = 0; root.querySelector("#bflvPick").click = () => { asked++; };
    root.querySelector('[data-lv="photo"]').click(); await settle(2);
    check("C2. Photo opens the phone's photo picker (any image) while there are no photos yet", asked === 1 && root.querySelector("#bflvPick").getAttribute("accept") === "image/*" && !S.sheet, asked);
    // the picker answers: the photo is drawn into its own canvas (alpha kept), at most 1280 on its long side, never uploaded
    w.calls.length = 0;
    const callsBefore = w.calls.length;
    root.querySelector("#bflvPick").dispatchEvent(new w.Event("change"));   // no file: nothing
    await pickPhoto(w, root);
    const ph = root.querySelector("#bflvPh"), p = h.lay.photo;
    check("C3. the photo appears large first (78% of the screen's width or 60% of its height, the camera around it), nothing uploaded",
      // NAMED (Dec 7 2026, MG-BB): the frame is FW x FH. BEFORE: 1280 * 0.78, 720 * 0.6, p.x + p.w < 1280, p.y + p.h < 720.
      p && p.src.nw === 1280 && p.src.nh === 640 && (Math.abs(p.w - FW * 0.78) < 1 || Math.abs(p.h - FH * 0.6) < 1) && p.w / p.h === 2 && p.x > 0 && p.y > 0 && p.x + p.w < FW && p.y + p.h < FH && w.calls.length === callsBefore && !ph.hidden, J([p && [p.x, p.y, p.w, p.h], w.calls]));
    const dots = ph.querySelectorAll(".bflv-dot"), rm = ph.querySelector(".bflv-rm"), hint = ph.querySelector(".bflv-hint");
    check("C4. MBPhotoSel: the outline, four corner dots, the hint \"Pinch to resize, drag to move\" and Remove on its corner, shown as it arrives",
      ph.classList.contains("is-sel") && dots.length === 4 && rm && rm.textContent === "Remove" && hint && hint.textContent === "Pinch to resize, drag to move" &&
      J(Array.prototype.map.call(dots, d => d.style.left + " " + d.style.top)) === J(["0px 0px", "100% 0px", "0px 100%", "100% 100%"]), ph.outerHTML.slice(0, 400));
    check("C5. the selection is a page element over the canvas, never inside the stage (so never in the video)", !root.querySelector("#bflvStage").contains(ph) && ph.parentNode === root);
    // a drag moves it anywhere; a pinch makes it any size
    const x0 = p.x, y0 = p.y, w0 = p.w;
    w.clearTimeout(S.selT); ph.classList.remove("is-sel");
    ptr(w, ph, "pointerdown", 1, 100, 100);
    const selWhileDown = ph.classList.contains("is-sel");
    ptr(w, ph, "pointermove", 1, 400, 330);
    ptr(w, ph, "pointerup", 1, 400, 330);
    const dragged = [p.x - x0, p.y - y0, p.w];
    ptr(w, ph, "pointerdown", 1, 500, 300); ptr(w, ph, "pointerdown", 2, 600, 300);
    ptr(w, ph, "pointermove", 2, 700, 300);
    ptr(w, ph, "pointerup", 2, 700, 300); ptr(w, ph, "pointerup", 1, 500, 300);
    const pinched = p.w / w0;
    ptr(w, ph, "pointerdown", 1, 500, 300); ptr(w, ph, "pointerdown", 2, 700, 300);
    ptr(w, ph, "pointermove", 2, 520, 300);
    ptr(w, ph, "pointerup", 2, 520, 300); ptr(w, ph, "pointerup", 1, 500, 300);
    check("C6. while a finger is on it the selection shows; a drag moves it (300, 230 frame pixels at scale 1), a pinch to twice the distance doubles it, and back down it shrinks",
      selWhileDown && Math.abs(dragged[0] - 300) < 0.01 && Math.abs(dragged[1] - 230) < 0.01 && dragged[2] === w0 && Math.abs(pinched - 2) < 0.01 && p.w < w0 * 2 * 0.2, J([selWhileDown, dragged, pinched, p.w / w0]));
    const selAfter = ph.classList.contains("is-sel");
    await new Promise(r => setTimeout(r, 2600));
    check("C7. after the finger lifts, the selection stays 2.5 s (so Remove can be tapped), then goes", selAfter && !ph.classList.contains("is-sel"), J([selAfter, ph.className]));
    // one photo at a time; Your photos
    await pickPhoto(w, root);
    const first = h.lay.photos[1], second = h.lay.photos[0];
    check("C8. one photo at a time: adding another replaces the one on screen; both stay in Your photos", h.lay.photo.src === second && h.lay.photos.length === 2 && first !== second, h.lay.photos.length);
    root.querySelector('[data-lv="photo"]').click(); await settle(2);
    const sh = S.sheet && S.sheet[1];
    const tiles = sh ? Array.prototype.map.call(sh.querySelectorAll(".bflv-pth"), t => [t.className, t.getAttribute("aria-pressed"), t.textContent.trim(), !!t.querySelector("img")]) : [];
    check("C9. once photos were added, Photo opens the Photo sheet: \"Your photos\", + Photo, then the photos of this live, the one on screen marked",
      sh && sh.querySelector(".bflv-lbl").textContent === "Your photos" && J(tiles) === J([["bflv-pth is-add", null, "Photo", false], ["bflv-pth", "true", "", true], ["bflv-pth", "false", "", true]]), J(tiles));
    sh.querySelector('[data-lvph="1"]').click(); await settle(2);
    check("C10. tapping one of Your photos puts it back on screen (and closes the sheet)", h.lay.photo.src === first && !S.sheet && h.lay.photos.length === 2);
    // dragged far past the right edge: Remove and the hint stay on the screen
    ptr(w, ph, "pointerdown", 1, 100, 100); ptr(w, ph, "pointermove", 1, 2000, 100); ptr(w, ph, "pointerup", 1, 2000, 100);
    const nc = st => ({ left: st.left.replace(/calc\((100% - \d+px)\)/, "$1"), top: st.top.replace(/calc\((100% - \d+px)\)/, "$1") });   // jsdom writes calc(100% - n) as 100% - n
    const rmS = nc(ph.querySelector(".bflv-rm").style), hiS = nc(ph.querySelector(".bflv-hint").style), px0 = parseFloat(ph.style.left), pw0 = parseFloat(ph.style.width);
    check("C13. a photo dragged past the screen's edge keeps Remove and the hint on the screen (clamped between 8 px and the right edge, under the top bar, above the toolbar)",
      /* NAMED (Dec 7 2026, MG-BB): BEFORE px0 + pw0 > 1280 */ px0 + pw0 > FW && rmS.left === "clamp(8px, " + Math.round(px0 + pw0 - 84) + "px, 100% - 100px)" && /^clamp\(64px, -?\d+px, 100% - 190px\)$/.test(rmS.top) &&
      /^clamp\(118px, -?\d+px, 100% - 118px\)$/.test(hiS.left) && /^clamp\(64px, -?\d+px, 100% - 150px\)$/.test(hiS.top), J([px0, pw0, rmS.left, rmS.top, hiS.left, hiS.top]));
    root.querySelector('[data-lv="phremove"]').click(); await settle(2);
    check("C11. Remove takes it off: no photo on screen, its selection gone", h.lay.photo === null && ph.hidden && !ph.classList.contains("is-sel"));
    check("C12. no page error", errors.filter(e => !/getContext|navigation/.test(e)).length === 0, J(errors));
  }

  /* ── D ── */
  console.log("\n══ D. the composite ══");
  {
    const { w } = dom(base({ status: 200, text: "" }));
    const F = w.BFLive;
    // NAMED (Dec 7 2026, MG-BB): the frame is FW x FH (BEFORE 1280, 720 here, in D5 to D7, D11 and D14)
    const scr = (sw, sh, cam) => { const m = F.viewOf(sw, sh), r = F.camRect(cam, m.V, FW, FH); return [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s].map(v => Math.round(v * 10) / 10); };
    check("D1. Corner left at 390 x 844: the camera box 114 x 152 at 15 px from the left and 105 px from the top (MG2Corner)", J(scr(390, 844, "left")) === J([15, 105, 114, 152]), J(scr(390, 844, "left")));
    check("D2. Corner right at 390 x 844: the same box 15 px from the right", J(scr(390, 844, "right")) === J([261, 105, 114, 152]), J(scr(390, 844, "right")));
    check("D3. Split at 390 x 844: the camera in the left half (MG3Split)", J(scr(390, 844, "split")) === J([0, 0, 195, 844]), J(scr(390, 844, "split")));
    check("D4. at 430 x 932 and 360 x 780 the boxes scale with the screen", J(scr(430, 932, "left")) === J(scr(390, 844, "left").map((v, i) => Math.round(v * (i % 2 ? 932 / 844 : 430 / 390) * 10) / 10)) &&
      J(scr(360, 780, "right")) === J(scr(390, 844, "right").map((v, i) => Math.round(v * (i % 2 ? 780 / 844 : 360 / 390) * 10) / 10)), J([scr(430, 932, "left"), scr(360, 780, "right")]));
    check("D5. Full: the camera over the whole portrait frame (720 x 1280)", J(F.camRect("full", F.viewOf(390, 844).V, FW, FH)) === J([0, 0, FW, FH]));
    const { root, h } = hostScreen(w, 390, 844);
    const draws = () => { h.cg.ops.length = 0; h.compose(); return h.cg.ops.filter(o => o[0] !== "set" || /fillStyle|strokeStyle/.test(o[1])); };
    const fullNo = draws();
    // a 1280 x 720 camera over the 720 x 1280 frame: its middle 405 x 720 scaled to fill (cover), the sides trimmed, never stretched
    const FULL_CAM = ["drawImage", "camera", 437.5, 0, 405, 720, 0, 0, FW, FH];
    check("D6. Full with no photo: one draw, the camera over the frame with cover (a landscape camera's middle, its sides trimmed)", J(fullNo) === J([FULL_CAM]), J(fullNo));
    await pickPhoto(w, root);
    const p = h.lay.photo, fullP = draws();
    check("D7. Full with a photo: the camera, then the photo in its own rectangle, nothing filled under it (a PNG's see-through parts show the camera), no outline",
      J(fullP) === J([FULL_CAM, ["drawImage", "photo"].concat([p.x, p.y, p.w, p.h].map(v => Math.round(v * 100) / 100))]), J(fullP));
    const pc = w.canvases.filter(c => c.el.tag === "photo" && c.g.ops.length);
    check("D8. the photo's own canvas keeps alpha (no opaque context, nothing filled before it is drawn)",
      pc.length >= 1 && pc.every(c => c.opts === undefined && J(c.g.ops.map(o => o[0])) === J(["drawImage"])), J(pc.map(c => [c.opts, c.g.ops])));
    await pickPhoto(w, root);
    const one = draws().filter(o => o[1] === "photo");
    check("D9. one photo at a time in the video: two added, one drawn", one.length === 1 && h.lay.photos.length === 2, J(one));
    // NAMED (Dec 7 2026, LT): Your camera is a sheet (LTLayout) and a chip closes it; layPick opens it and taps one. BEFORE: the #bflvLay panel
    // (its label "Your camera"), the Layout button lit (aria-pressed), and the chips' aria-pressed moved in the panel, which stayed open
    const sheetOf = () => w.BFLive.state().sheet && w.BFLive.state().sheet[1];
    const layPick = async k => { root.querySelector('[data-lv="layout"]').click(); await settle(1); const s0 = sheetOf(); s0.querySelector('[data-lvlay="' + k + '"]').click(); await settle(1); return s0; };
    root.querySelector('[data-lv="layout"]').click(); await settle(2);
    const lay = sheetOf(), chips = Array.prototype.map.call(lay.querySelectorAll("[data-lvlay]"), c => [c.textContent, c.getAttribute("aria-pressed")]);
    check("D10. Layout opens the Your camera sheet: Full, Corner left, Corner right, Split, Full chosen, and \"Tap one and this closes.\"",
      lay.querySelector("h2").textContent === "Your camera" && J(chips) === J([["Full", "true"], ["Corner left", "false"], ["Corner right", "false"], ["Split", "false"]]) &&
      lay.querySelector(".bflv-muted").textContent === "Tap one and this closes.", J(chips));
    lay.querySelector('[data-lvlay="left"]').click(); await settle(1);
    const m = F.viewOf(390, 844), cl = F.camRect("left", m.V, FW, FH).map(v => Math.round(v * 100) / 100), left = draws();
    const names = left.map(o => o[0] === "set" ? o[1] + "=" + o[2] : o[0] + (o[1] === "camera" || o[1] === "photo" ? ":" + o[1] : ""));
    check("D11. Corner left (switching is instant, on the next frame): a dark background, the photo as the main picture, then the camera clipped to its rounded box on top",
      h.lay.cam === "left" && J(names.slice(0, 3)) === J(["fillStyle=#0B0F1E", "fillRect", "drawImage:photo"]) && names.indexOf("clip") > 2 && names[names.length - 2] === "drawImage:camera" &&
      J(left[left.length - 2].slice(-4)) === J(cl) && J(chips.map(c => c[0])) === J(["Full", "Corner left", "Corner right", "Split"]) &&
      /* NAMED (Dec 7 2026, LT): the chip closed the sheet. BEFORE: the left chip pressed and Full not, in the panel left open */ !sheetOf(), J(names));
    const pl = h.lay.photo;
    check("D12. in a Corner the photo moves to the main place (84% of the screen's width, under the camera box)", Math.abs(pl.x + pl.w / 2 - (m.V.x + m.V.w / 2)) < 1 && pl.y >= m.V.y + m.V.h * 0.2, J([pl.x, pl.y, pl.w, pl.h]));
    root.querySelector('[data-lv="phremove"]').click();
    const leftNo = draws().map(o => o[0] === "set" ? o[1] : o[0] + (o[1] === "camera" ? ":camera" : ""));
    check("D13. Corner with no photo: the camera box over a dark background", J(leftNo.slice(0, 2)) === J(["fillStyle", "fillRect"]) && leftNo.indexOf("drawImage:camera") > 0 && leftNo.filter(x => x === "drawImage").length === 0, J(leftNo));
    root.querySelector('[data-lv="photo"]').click(); await settle(1);
    w.BFLive.state().sheet[1].querySelector('[data-lvph="0"]').click(); await settle(1);
    await layPick("split");   // NAMED (Dec 7 2026, LT): BEFORE lay.querySelector('[data-lvlay="split"]').click(); await settle(1);
    const sp = draws(), cs = F.camRect("split", m.V, FW, FH).map(v => Math.round(v * 100) / 100), cam = sp.find(o => o[1] === "camera"), ph = sp.find(o => o[1] === "photo");
    check("D14. Split: the camera fills the left half of the screen, the photo sits in the right half over the dark background",
      h.lay.cam === "split" && sp[1][0] === "fillRect" && J(cam.slice(-4)) === J(cs) && ph && ph[2] >= m.V.x + m.V.w / 2 && ph[2] + ph[4] <= m.V.x + m.V.w + 0.5, J(sp));
    check("D15. no draw is a line, a stroke or a dot: the outline, the corner dots, the hint and Remove are never in the video",
      [fullP, left, sp].every(l => !l.some(o => /stroke|arc\b|fillText|strokeRect/.test(o[0]) || o[1] === "strokeStyle")), J(sp.map(o => o[0])));
    const src = T.FILES[BFLIVE];
    check("D16. every frame sent is the composite (the canvas), and the replay kept for Save to my phone is made of those frames",
      // NAMED (Dec 7 2026, MG-BB): BEFORE has(src, "try { f = new VideoFrame(drawn ? this.cv : this.video, { timestamp: Math.round(ts) }); }")
      has(src, "try { f = new VideoFrame(this.cv, { timestamp: Math.round(ts) }); }") && has(src, "    if (!drawn) return;\n") && has(src, "var drawn = this.compose();") && has(src, "h.stageOn(root2.querySelector(\"#bflvStage\"), comp);"));

    /* NAMED (Dec 7 2026, MG-BB): portrait, never stretched, photos keep their shape, only the composite is sent */
    const LV = T.libRequire("./lib/live");
    const cvEl = { width: 0, height: 0, getContext: () => fakeG("x") };
    new F.Host({}).stageOn({ clientWidth: 390, clientHeight: 844 }, cvEl);
    check("D17. the stream is portrait, 720 x 1280 at 1.2 Mbps: the frame, the host's canvas, and the size lib/live.js gives the host",
      F.VIDEO.width === 720 && F.VIDEO.height === 1280 && F.VIDEO.bitrate === 1200000 && cvEl.width === 720 && cvEl.height === 1280 &&
      LV.VIDEO.width === 720 && LV.VIDEO.height === 1280 && LV.VIDEO.bitrate === 1200000, J([F.VIDEO, LV.VIDEO, cvEl.width, cvEl.height]));
    root.querySelector('[data-lv="phremove"]').click();
    const LAYS = ["full", "left", "right", "split"];
    const camRows = [];
    for (const cam of [[720, 1280], [1280, 720], [1920, 1080], [640, 480]]) {
      for (const lay of LAYS) {
        h.video.videoWidth = cam[0]; h.video.videoHeight = cam[1]; h.setLayout(lay);
        const c = draws().find(o => o[0] === "drawImage" && o[1] === "camera") || [];
        const [sx, sy, sw, sh, dx, dy, dw, dh] = c.slice(2);
        const ok = c.length === 10 && Math.abs((sw / sh) / (dw / dh) - 1) < 0.002 &&                       // the same shape in and out: never stretched
          sx >= -0.01 && sy >= -0.01 && sx + sw <= cam[0] + 0.01 && sy + sh <= cam[1] + 0.01 &&            // only the camera's own pixels
          Math.abs(sx - (cam[0] - sx - sw)) < 0.02 && Math.abs(sy - (cam[1] - sy - sh)) < 0.02 &&           // centred
          (Math.abs(sw - cam[0]) < 0.02 || Math.abs(sh - cam[1]) < 0.02) && dw > 0 && dh > 0;               // fills its box (cover), edges trimmed on one side only
        camRows.push([cam.join("x"), lay, ok, c.slice(2).map(v => Math.round(v))]);
      }
    }
    check("D18. the camera is drawn with cover in Full, Corner left, Corner right and Split, never stretched, for a portrait (720 x 1280), landscape (1280 x 720, 1920 x 1080) and 4:3 camera: the same shape in and out, centred, edges trimmed",
      camRows.length === 16 && camRows.every(r => r[2]), J(camRows.filter(r => !r[2])));
    // the approved boards' photo boxes (fractions of what the host's screen shows); a photo is contained in its box, keeping its own shape
    const BOX = { full: [0.11, 0.12, 0.78, 0.6], left: [0.08, 0.22, 0.84, 0.52], right: [0.08, 0.22, 0.84, 0.52], split: [0.52, 0.22, 0.44, 0.34] };
    const phRows = [];
    for (const nat of [[2560, 1280], [1280, 2560]]) {
      w.photoNat = nat; await pickPhoto(w, root);
      for (const lay of LAYS) {
        h.setLayout(lay);
        const q = draws().find(o => o[1] === "photo") || [], V = m.V, b = BOX[lay].map((f, i) => i % 2 ? (i === 1 ? V.y + V.h * f : V.h * f) : (i === 0 ? V.x + V.w * f : V.w * f));
        const [x, y, pw, phh] = q.slice(2);
        const ok = q.length === 6 && Math.abs((pw / phh) / (nat[0] / nat[1]) - 1) < 0.002 &&
          x >= b[0] - 0.02 && y >= b[1] - 0.02 && x + pw <= b[0] + b[2] + 0.02 && y + phh <= b[1] + b[3] + 0.02 &&
          (Math.abs(pw - b[2]) < 0.02 || Math.abs(phh - b[3]) < 0.02) && Math.abs((x - b[0]) - (b[0] + b[2] - x - pw)) < 0.05 && Math.abs((y - b[1]) - (b[1] + b[3] - y - phh)) < 0.05;
        phRows.push([nat.join("x"), lay, ok, q.slice(2).map(v => Math.round(v))]);
      }
    }
    check("D19. a wide and a tall photo keep their own shape in every layout: contained in the boards' box (fills it one way, centred), never stretched",
      phRows.length === 8 && phRows.every(r => r[2]), J(phRows.filter(r => !r[2])));
    h.setLayout("full");
    const pp = h.lay.photo, a0 = pp.w / pp.h, pw0 = pp.w, ph2 = root.querySelector("#bflvPh");
    ptr(w, ph2, "pointerdown", 1, 150, 300); ptr(w, ph2, "pointerdown", 2, 200, 300);
    ptr(w, ph2, "pointermove", 2, 250, 300);
    ptr(w, ph2, "pointerup", 2, 250, 300); ptr(w, ph2, "pointerup", 1, 150, 300);
    check("D20. a pinched photo keeps its shape (twice the size, the same width to height)", Math.abs(pp.w / pp.h / a0 - 1) < 0.001 && Math.abs(pp.w / pw0 - 2) < 0.01, J([a0, pw0, pp.w, pp.h]));
    const sent = [];
    w.VideoFrame = function (s) { this.src = s; this.close = () => {}; };
    h.venc = { encodeQueueSize: 0, state: "configured", encode: f => sent.push(f.src && f.src.tag) };
    h.stopping = false; h.p0 = w.performance.now() - 5000; h.fi = 0; h.lastPiece = -1;
    const cv0 = h.cv; h.cv = null; h.tick(); const without = sent.slice();
    h.cv = cv0; h.fi = 0; h.tick();
    check("D21. only the composite is ever sent: with no composite nothing is sent (never the camera's own frame, which the encoder would stretch); with it, the frame",
      without.length === 0 && J(sent) === J(["frame"]), J([without, sent]));
  }

  /* ── E ── */
  console.log("\n══ E. Pin a product ══");
  {
    const LISTINGS = [
      { id: L1, title: "Quantum Jumping For The Chosen Ones", price_bfc: 120, status: "active", media: [{ url: PHOTO }] },
      { id: L3, title: "Sold one", price_bfc: 40, status: "sold", media: [] },
      { id: L4, title: "Free one", price_bfc: 0, status: "active", media: [] },
      { id: L2, title: "War Horse Xtreme oil blend", price_bfc: 90, status: "active", media: [] },
      { id: L5, title: "Draft one", price_bfc: 30, status: "draft", media: [] }
    ];
    let mine = LISTINGS;
    const { w } = dom(base({ status: 200, text: "" }, (url, o) => {
      if (/\/api\/marketplace\/my-listings$/.test(url)) return { status: 200, body: { listings: mine } };
      if (/\/api\/live\/[^/]+\/product$/.test(url)) { const id = JSON.parse(o.body).listing_id; return { status: 200, body: { product: id === L1 ? PROD : id === L2 ? PROD2 : null } }; }
      return null;
    }));
    const { root, S } = hostScreen(w, 390, 844);
    w.BFLive.state().cm = { id: S1, host: true };
    root.querySelector('[data-lv="product"]').click(); await settle(6);
    const sh = () => S.sheet && S.sheet[1];
    // PIFX 2026-12-21 (Part G, spec-05): the sheet opens with "On screen" (the bag switch row), then "Pin a product" and its rows
    // in #bflvPins. BEFORE: the sheet opened with "Pin a product", and every row of the sheet was a listing
    const rows = () => Array.prototype.map.call(sh().querySelectorAll("#bflvPins .bflv-lrow"), r => [r.querySelector("b").textContent, r.querySelector(".bflv-muted").textContent.replace(/\u00a0/g, " "), r.querySelector(".bflv-pin").textContent, r.querySelector(".bflv-pin").className, !!r.querySelector("img.bflv-limg")]);
    check("E1. Product opens \"Pin a product\" with the host's own active listings that have a BizCash price: picture, title, price, Pin (from GET /api/marketplace/my-listings)",
      sh() && J(Array.prototype.map.call(sh().querySelectorAll("h2"), x => x.textContent)) === J(["On screen", "Pin a product"]) && sh().querySelector(".bflv-tsub").textContent === "Viewers see it on screen with a Buy button. One at a time." &&
      J(rows()) === J([["Quantum Jumping For The Chosen Ones", "120 BFC", "Pin", "bflv-pin", true], ["War Horse Xtreme oil blend", "90 BFC", "Pin", "bflv-pin", false]]) &&
      w.calls.some(c => c[0] === "GET" && /\/api\/marketplace\/my-listings$/.test(c[1])), J(sh() ? rows() : null));
    sh().querySelector('[data-lvpin="' + L1 + '"]').click(); await settle(6);
    const post = w.calls.filter(c => c[0] === "POST" && /\/product$/.test(c[1]));
    const card = root.querySelector("#bflvProd");
    // NAMED (Dec 7 2026, LT): Pin closes the sheet (LTDone); Product opens it again to read the rows. BEFORE: the rows were read in the same sheet, still open (here, in E4 and in E5)
    const closedPin = !S.sheet; root.querySelector('[data-lv="product"]').click(); await settle(6);
    check("E2. Pin posts { listing_id } to POST /api/live/:id/product; the row says \"120 BFC · pinned\" with Unpin (red); the Product button lit",
      closedPin && post.length === 1 && post[0][1] === "https://api.test/api/live/" + S1 + "/product" && post[0][2].listing_id === L1 &&
      J(rows()[0]) === J(["Quantum Jumping For The Chosen Ones", "120 BFC · pinned", "Unpin", "bflv-pin is-red", true]) && J(rows()[1].slice(2)) === J(["Pin", "bflv-pin", false]) &&
      root.querySelector('[data-lv="product"]').getAttribute("aria-pressed") === "true", J([post, rows()]));
    check("E3. LV5HostPinned: the host sees the card (picture, title, price, Buy shown, not a button for the host), above the toolbar, a page element outside the stage",
      !card.hidden && card.classList.contains("is-host") && card.querySelector("img").getAttribute("src") === PHOTO && card.querySelector(".bflv-pt b").textContent === PROD.title &&
      card.querySelector(".bflv-pt span").textContent === "120 BFC" && card.querySelector(".bflv-buy").tagName === "SPAN" && !card.querySelector("button") && !root.querySelector("#bflvStage").contains(card), card.innerHTML.slice(0, 300));
    sh().querySelector('[data-lvpin="' + L2 + '"]').click(); await settle(6);
    const closedPin2 = !S.sheet; root.querySelector('[data-lv="product"]').click(); await settle(6);   // NAMED (Dec 7 2026, LT): closed, then opened again
    check("E4. one at a time: pinning another replaces it on the card and in the rows", closedPin2 && card.querySelector(".bflv-pt b").textContent === PROD2.title && J(rows().map(r => r[2])) === J(["Pin", "Unpin"]), J(rows()));
    sh().querySelector('.bflv-pin.is-red').click(); await settle(6);
    const closedUnpin = !S.sheet; root.querySelector('[data-lv="product"]').click(); await settle(6);   // NAMED (Dec 7 2026, LT): closed, then opened again
    const last = w.calls.filter(c => c[0] === "POST" && /\/product$/.test(c[1])).pop();
    check("E5. Unpin posts listing_id null; the card goes; the Product button is no longer lit", closedUnpin && last[2].listing_id === null && card.hidden && root.querySelector('[data-lv="product"]').getAttribute("aria-pressed") === "false" && J(rows().map(r => r[2])) === J(["Pin", "Pin"]), J(last));
    w.BFLive.state().sheet.forEach(x => x.parentNode && x.parentNode.removeChild(x)); w.BFLive.state().sheet = null;
    mine = [LISTINGS[1], LISTINGS[2], LISTINGS[4]];
    root.querySelector('[data-lv="product"]').click(); await settle(6);
    const empty = sh().querySelector(".bflv-pempty");
    check("E6. MBPickerEmpty: with no active listings, \"You have no active listings\" and \"Add one from Create, then Product.\", no row",
      empty && empty.querySelector("b").textContent === "You have no active listings" && empty.querySelector(".bflv-muted").textContent === "Add one from Create, then Product." && !sh().querySelector("#bflvPins .bflv-lrow"),   // PIFX 2026-12-21: the listing rows only (the On screen row stays). BEFORE: no row at all
 sh().innerHTML.slice(0, 300));
  }

  /* ── F ── */
  console.log("\n══ F. the viewer's card and Buy over the live ══");
  {
    const { w } = dom(base({ status: 200, text: sse([HELLO({ product: PROD })]) }));
    await w.BFLive.watch(S1); await settle(20);
    const r = w.document.getElementById("bflv"), card = r.querySelector("#bflvProd"), bar = r.querySelector("#bflvCbar");
    // NAMED (Dec 12 2026, LG): the owner moved the viewer's card to the left, just above the comment bar (checkLiveGifts B1 proves the place), and the
    // Gifts button (viewers only) now sits between the card and the bar. BEFORE: "... the card shows bottom right just above the comment bar ..." and card.nextElementSibling === bar
    check("F1. TTViewer2: a late joiner's hello carries the pinned product; the card shows bottom left just above the comment bar: picture, title, price, Buy (a real button)",
      card && !card.hidden && !card.classList.contains("is-host") && card.querySelector("img").getAttribute("src") === PHOTO && card.querySelector(".bflv-pt b").textContent === PROD.title &&
      card.querySelector(".bflv-pt span").textContent === "120 BFC" && card.querySelector("button.bflv-buy").textContent === "Buy" && card.nextElementSibling && card.nextElementSibling.classList.contains("bflv-gift") && card.nextElementSibling.nextElementSibling === bar && r.classList.contains("has-prod"), card && card.outerHTML.slice(0, 400));
    check("F2. the card is an overlay, not drawn into the video: outside the stage", !r.querySelector(".bflv-stage").contains(card));
  }
  {
    let events = sse([HELLO()]);
    const { w } = dom(base({ status: 200, text: "" }, (url) => /\/events/.test(url) ? { status: 200, text: events } : null));
    await w.BFLive.watch(S1); await settle(20);
    const S = w.BFLive.state(), card = () => w.document.getElementById("bflvProd");
    const hidden0 = card().hidden;
    S.cm.room.feed(sse([{ event: "batch", id: 101, data: [{ id: 101, type: "product", data: { product: PROD } }] }]));
    const tb = () => (card().querySelector(".bflv-pt b") || {}).textContent, ti = () => (card().querySelector(".bflv-pimg") || {}).tagName;
    const shown = !card().hidden && tb() === PROD.title;
    S.cm.room.feed(sse([{ event: "batch", id: 102, data: [{ id: 102, type: "product", data: { product: PROD2 } }] }]));
    const swapped = tb() === PROD2.title && ti() === "SPAN";
    S.cm.room.feed(sse([{ event: "batch", id: 103, data: [{ id: 103, type: "product", data: { product: null } }] }]));
    check("F3. pin, another pin and unpin reach the viewer's card from the event stream at once (no reload)", hidden0 && shown && swapped && card().hidden, J([hidden0, shown, swapped, card().hidden]));
    w.document.getElementById("bflvCbox").dispatchEvent(new w.FocusEvent("focus"));
    S.cm.room.feed(sse([{ event: "batch", id: 104, data: [{ id: 104, type: "product", data: { product: PROD } }] }]));
    check("F4. while the viewer types, the card steps aside (the bar rises over the keyboard)", card().classList.contains("is-off"));
  }
  {
    // a member buys over the live: the Market's Checkout sheet, the same route; the live stays
    const shipped = [];
    const { w, errors } = dom(base({ status: 200, text: sse([HELLO({ product: PROD })]) }, (url, o) => {
      if (/\/api\/wallet$/.test(url)) return { status: 200, body: { balance: 1000 } };
      if (/\/api\/marketplace\/ship-address$/.test(url)) return { status: 200, body: { address: { name: "Maya Clay", line1: "1 Main St", line2: "", city: "Austin", state: "TX", zip: "78701" } } };
      if (/\/buy$/.test(url)) { shipped.push(JSON.parse(o.body)); return { status: 200, body: { balance: 880, order_id: u(9901), order_number: "BF-1001" } }; }
      return null;
    }));
    await w.BFLive.watch(S1); await settle(20);
    const S = w.BFLive.state(), viewer = S.viewer, href = w.location.href;
    w.document.querySelector('#bflvProd [data-lv="buy"]').click(); await settle(10);
    const co = w.document.getElementById("bf-checkout");
    check("F5. Buy opens the Market's own Checkout sheet over the live (the item, from the seller, ship-to by the Market's address rule, price, balance)",
      co && /Quantum Jumping For The Chosen Ones/.test(co.textContent) && /from Black Sun Circle/.test(co.textContent) && /Ship to/.test(co.textContent) && /Maya Clay/.test(co.textContent) &&
      /120 BFC/.test(co.textContent) && co.querySelector("#bfco-bal").textContent === "1,000 BFC" && co.querySelector("#bfco-after").textContent === "880 BFC" && Number(co.style.zIndex) > 85 &&
      w.document.getElementById("bflv") && !w.document.getElementById("bflv").hidden, co && co.textContent.slice(0, 300));
    co.querySelector("#bfco-go").click(); await settle(10);
    const buy = w.calls.filter(c => c[0] === "POST" && /\/buy$/.test(c[1]));
    check("F6. Confirm buys through the Market's route (POST /api/marketplace/listings/:id/buy) with the saved address, once",
      buy.length === 1 && buy[0][1] === "https://api.test/api/marketplace/listings/" + L1 + "/buy" && shipped[0].ship_to.name === "Maya Clay" && shipped[0].save_address === false, J(buy));
    const rf = w.document.getElementById("bflvRefused");
    check("F7. bought: the sheet closes and the live goes on (same page, the stream still playing), with \"Purchase complete. New balance: 880 BFC\"",
      !w.document.getElementById("bf-checkout") && w.location.href === href && S.viewer === viewer && viewer && !viewer.stop && w.document.getElementById("bflvVideo") &&
      rf && !rf.hidden && rf.textContent === "Purchase complete. New balance: 880 BFC" && !errors.some(e => /navigation/i.test(e)), J([rf && rf.textContent, errors]));
  }
  {
    const { w } = dom(base({ status: 200, text: sse([HELLO({ product: Object.assign({}, PROD, { is_digital: true }) })]) }, (url) => {
      if (/\/api\/wallet$/.test(url)) return { status: 200, body: { balance: 1000 } };
      if (/\/buy$/.test(url)) return { status: 403, body: { error: "Test accounts cannot buy. Nothing was charged.", reason: "test_account" } };
      return null;
    }));
    await w.BFLive.watch(S1); await settle(20);
    w.document.querySelector('#bflvProd [data-lv="buy"]').click(); await settle(10);
    const co = w.document.getElementById("bf-checkout");
    co.querySelector("#bfco-go").click(); await settle(10);
    check("F8. a refusal (a test account, as the Market refuses it) shows the server's words in the sheet; nothing else changes and the live stays",
      w.document.getElementById("bf-checkout") && co.querySelector("#bfco-err").textContent === "Test accounts cannot buy. Nothing was charged." && !/Ship to/.test(co.textContent) &&
      w.BFLive.state().viewer && w.document.getElementById("bflvVideo"), co.querySelector("#bfco-err").textContent);
    w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape" }));
    check("F9. Escape closes the Checkout sheet and returns to the live, not out of it", !w.document.getElementById("bf-checkout") && w.document.getElementById("bflvVideo") && w.BFLive.state().viewer);
  }
  {
    const shown = [];
    const { w } = dom(base({ status: 200, text: sse([HELLO({ product: PROD })]) }), { checkout: false, extra: w => {
      w.bfAccess = { ready: Promise.resolve({ tier: "free" }), showBuySheet: b => { shown.push(b); const v = w.document.createElement("div"); v.id = "bf-buy-sheet"; w.document.body.appendChild(v); return true; } };
    } });
    await w.BFLive.watch(S1); await settle(20);
    const btn = w.document.querySelector('#bflvProd [data-lv="buy"]');
    btn.click(); await settle(10);
    check("F10. a free account gets the existing members sheet (bfAccess.showBuySheet, as on a post) with the seller and listing on the button; no Checkout, no purchase",
      shown.length === 1 && shown[0] === btn && btn.getAttribute("data-seller-id") === HOST && btn.getAttribute("data-listing-id") === L1 && !w.document.getElementById("bf-checkout") && !w.BFCheckout &&
      !w.calls.some(c => /\/buy$/.test(c[1])) && Number(w.document.getElementById("bf-buy-sheet").style.zIndex) > 85, J([shown.length, w.calls.map(c => c[1])]));
  }

  /* ── G ── */
  console.log("\n══ G. Slow connection ══");
  {
    const { w } = dom(base({ status: 200, text: "" }));
    const F = w.BFLive;
    check("G1. the rule: behind when 3 or more pieces are still uploading, or the middle of the last puts took longer than a piece (1 s)",
      F.slowRule(3, []) === true && F.slowRule(2, [200, 300, 250]) === false && F.slowRule(0, [1500, 1600, 1400]) === true && F.slowRule(0, [1500, 1600]) === false && F.slowRule(0, [300, 1500, 1600, 200, 250]) === false &&
      F.SLOW_BEHIND === 3, J([F.slowRule(3, []), F.slowRule(0, [1500, 1600, 1400])]));
    const { h, root } = hostScreen(w, 390, 844);
    const cfgs = [];
    h.venc = { state: "configured", configure: c => cfgs.push(c) };
    const note = root.querySelector("#bflvSlow");
    const hidden0 = note.hidden;
    h.inflight = 3; h.slowCheck();
    const after1 = [note.hidden, cfgs.length];
    h.slowCheck();
    check("G2. MBSlow: after two slow seconds the host sees \"Slow connection\" under the timer (host only: a page element, never in the frame)",
      hidden0 && J(after1) === J([true, 0]) && !note.hidden && note.textContent === "Slow connection" && !root.querySelector("#bflvStage").contains(note), J([hidden0, after1, note.hidden]));
    check("G3. the stream steps down from 1.2 to 0.8 Mbps (the same codec and size) with a key frame next",
      F.VIDEO.bitrate === 1200000 && cfgs.length === 1 && cfgs[0].bitrate === 800000 && F.SLOW_BPS === 800000 && cfgs[0].codec === F.VIDEO.codec && /* NAMED (Dec 7 2026, MG-BB): BEFORE 1280 x 720 */ cfgs[0].width === FW && cfgs[0].height === FH && h.forceKey === true && h.bps === 800000, J(cfgs));
    h.inflight = 0; h.stats.put_ms.push(200, 210, 190);
    for (let i = 0; i < 4; i++) h.slowCheck();
    const still = !note.hidden; h.slowCheck();
    check("G4. the note goes after five good seconds", still && note.hidden, J([still, note.hidden]));
    h.inflight = 4; h.slowCheck(); h.slowCheck();
    check("G5. slow again: the note again, but the rate is stepped down only once", !note.hidden && cfgs.length === 1, cfgs.length);
    const src = T.FILES[BFLIVE];
    check("G6. the host's screen wires the note, the check runs every second while live and stops at the end; uploads in flight are counted until each settles",
      has(src, "h.o.onSlow = function (on) { var e = document.getElementById(\"bflvSlow\"); if (e) e.hidden = !on; };") && has(src, "this.slowT = setInterval(function () { self.slowCheck(); }, 1000);") &&
      has(src, "clearInterval(this.slowT);") && has(src, "this.inflight++;") && has(src, "job.then(function () { self.inflight--; });"));
  }

  /* ── H ── */
  console.log("\n══ H. the Live font rule ══");
  {
    const src = T.FILES[BFLIVE];
    const css = src.slice(src.indexOf("var CSS = ["), src.indexOf("].join(\"\\n\");", src.indexOf("var CSS = [")));
    const fams = (css.match(/font-family:[^;}"]+/g) || []);
    check("H1. every font in the Live styles is the app's own (font-family:inherit), no font added", css.length > 1000 && fams.length >= 8 && fams.every(f => f === "font-family:inherit") && !/@font-face|fonts\.googleapis/.test(src), J(fams.filter(f => f !== "font-family:inherit")));
  }
}
