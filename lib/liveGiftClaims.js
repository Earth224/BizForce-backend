"use strict";
/* GIFT 2026-12-28: ANIMATED GIFTS ON LIVE, REAL USD ONLY, AND THE HOST'S GIFTS PAGE (migration 244, ENABLE_LIVE_GIFTS exactly "true").
   BEFORE: none. The Gifts button opened the older gifts sheet (lib/liveGifts.js, LIVE_GIFTS_ENABLED), which is not touched.

   The money goes straight from the viewer to the host, through the host's own Cash App, PayPal or Zelle. BizForce never holds it and
   takes no share: a row says what the sender says they sent and what the host answered. BizCash never sends a gift.
     the sheet     GET  /api/live/:id/gift-sheet                      the eight gifts, their prices, the host's own wallets
     a gift        POST /api/live/:id/gift-claims                     signed in, on a running Live: a pending row; only the host hears it
     the queue     GET  /api/live/:id/gift-claims                     the host only: gifts and the bag's USD claims, oldest first
     the answer    POST /api/live/:id/gift-claims/:claimId/decide     the host only, once. Received: one event to everyone, which plays
                                                                      the gift and writes its chat line. Not received: nothing
     Gifts page    GET  /api/live-gifts/page                          the member's own totals, lists and what waits
   While the switch is off every route here answers 404 and nothing reads or writes the table. */
const { DateTime } = require("luxon");
const SF = require("./safety"), P = require("./posts"), L = require("./live"), G = require("./gifts"), LR = require("./liveRoom"), UC = require("./usdClaims");
const TABLE = "live_gift_claims", MAX_PENDING = 10, QTYS = Object.freeze([1, 5, 10]), OLD_MS = 48 * 3600000;
/* The one price list. The browser shows it and never sets it. Cheapest first; equal prices in the approved design's order. */
const CATALOGUE = Object.freeze([
  Object.freeze({ key: "spark", name: "Spark", cents: 100 }), Object.freeze({ key: "opal", name: "Black Opal", cents: 500 }),
  Object.freeze({ key: "orbit", name: "Orbit", cents: 800 }), Object.freeze({ key: "crown", name: "Gold Crown", cents: 1200 }),
  Object.freeze({ key: "pyramid", name: "Pyramid", cents: 1500 }), Object.freeze({ key: "blacksun", name: "Black Sun", cents: 2000 }),
  Object.freeze({ key: "blaster", name: "Cash Blaster", cents: 2500 }), Object.freeze({ key: "phoenix", name: "Phoenix", cents: 2500 })
]);
const MESSAGES = Object.freeze({ off: "This is not available yet.", notReady: "This needs a database update (migration 244).", gift: "Choose one of the gifts.", qty: "Choose 1, 5 or 10.",
  provider: "That member does not take that wallet.", self: "You cannot send a gift to your own live.", notFound: "This live is not available.", ended: "This live has ended.",
  cap: "Ten gifts are already waiting for the host. Wait for them to be confirmed.", decided: "That gift was already answered.", yesNo: "Say received or not." });
const PAGE = 1000, READ_MAX = 50000, LIST_MAX = 60, ITEMS_MAX = 100;

function enabled(env) { return String((env || process.env).ENABLE_LIVE_GIFTS || "") === "true"; }
function missing(err) { return !!err && (err.code === "PGRST205" || err.code === "42P01"); }
function fail(status, error, reason) { return { status: status, body: { error: error, reason: reason } }; }
function must(r) { if (r.error) throw r.error; return r.data; }
function giftOf(key) { return CATALOGUE.filter(function (g) { return g.key === key; })[0] || null; }
function wrap(run, live) {
  return async function (deps) {
    if (!enabled(deps.env) || (live && !L.enabled(deps.env))) return { status: 404, body: { on: false, error: MESSAGES.off } };
    try { return await run.apply(null, arguments); } catch (e) { if (missing(e)) return { status: 503, body: { on: false, error: MESSAGES.notReady, reason: "not_ready" } }; throw e; }
  };
}
async function stream(deps, id) { return SF.isUuid(id) ? must(await deps.sb.from("live_streams").select("id, host_id, title, state, ended_by").eq("id", id).maybeSingle()) : null; }
/* The host's own wallets that a gift can use, as { provider, label, url, handle, name }. */
async function walletsOf(deps, hostId) {
  return (await deps.usdLinks(hostId)).filter(function (l) { return Object.prototype.hasOwnProperty.call(UC.PROVIDERS, l.provider); });
}
/* What a waiting gift says: to the host alone. */
function shown(row, people, deps) {
  var g = giftOf(row.gift_key) || { key: row.gift_key, name: row.gift_key }, who = people[row.sender_id];
  var out = { id: row.id, kind: "gift", live_id: row.live_id, gift: g.key, gift_name: g.name, qty: row.qty, name: (who && who.name) || "A member", amount: G.money(row.total_usd_cents),
    provider: UC.PROVIDERS[row.provider] || row.provider, at: row.created_at };
  if (Date.parse(deps.now()) - Date.parse(row.created_at) > OLD_MS) out.old = true;
  return out;
}
async function waitingGifts(deps, col, id) {
  var rows = must(await deps.sb.from(TABLE).select("id, live_id, sender_id, gift_key, qty, total_usd_cents, provider, created_at").eq(col, id).eq("status", "pending").order("created_at", { ascending: true }).limit(200)) || [];
  var people = await P.peopleById(deps.sb, rows.map(function (r) { return r.sender_id; }));
  return rows.map(function (r) { return shown(r, people, deps); });
}
/* The host's one queue on a Live: the bag's claims (while that switch is on) and the gifts, oldest first. Without the table the bag's
   claims still show. */
async function queue(deps, liveId) {
  var usd = UC.enabled(deps.env) ? await UC.pendingFor(deps, liveId) : [], gifts = [];
  try { gifts = await waitingGifts(deps, "live_id", liveId); } catch (e) { if (!missing(e)) throw e; }
  return usd.concat(gifts).sort(function (a, b) { return Date.parse(a.at) - Date.parse(b.at); });
}

async function sheet(deps, userId, liveId) {
  var s = await stream(deps, liveId);
  if (!s || !(await L.canWatch(deps, await P.viewerContext(deps, userId), s))) return fail(404, MESSAGES.notFound, "not_found");
  return { status: 200, body: { on: true, host: await P.nameOf(deps, s.host_id), mine: s.host_id === userId, live: s.state === "live",
    gifts: CATALOGUE.map(function (g) { return { key: g.key, name: g.name, cents: g.cents }; }), quantities: QTYS.slice(), providers: await walletsOf(deps, s.host_id) } };
}

/* One claim at a time for each sender on each Live, so two sent together cannot both pass the limit (this service runs as one). */
const turns = new Map();
async function inTurn(key, run) {
  var before = turns.get(key) || Promise.resolve(), mine = before.then(run, run), held = mine.then(function () {}, function () {});
  turns.set(key, held);
  try { return await mine; } finally { if (turns.get(key) === held) turns.delete(key); }
}
async function claim(deps, hub, senderId, liveId, body) {
  var s = await stream(deps, liveId), b = body || {};
  if (!s) return fail(404, MESSAGES.notFound, "not_found");
  if (s.host_id === senderId) return fail(400, MESSAGES.self, "self");
  if (!(await L.canWatch(deps, await P.viewerContext(deps, senderId), s))) return fail(404, MESSAGES.notFound, "not_found");
  if (s.state !== "live") return fail(410, MESSAGES.ended, "ended");
  var g = giftOf(b.gift);
  if (!g) return fail(400, MESSAGES.gift, "gift");
  if (QTYS.indexOf(b.qty) === -1) return fail(400, MESSAGES.qty, "qty");
  if (!(await walletsOf(deps, s.host_id)).some(function (l) { return l.provider === b.provider; })) return fail(400, MESSAGES.provider, "provider");
  return inTurn(s.id + "|" + senderId, async function () {
    var mine = must(await deps.sb.from(TABLE).select("id").eq("live_id", s.id).eq("sender_id", senderId).eq("status", "pending").limit(MAX_PENDING)) || [];
    if (mine.length >= MAX_PENDING) return fail(429, MESSAGES.cap, "cap");
    var row = must(await deps.sb.from(TABLE).insert({ live_id: s.id, host_id: s.host_id, sender_id: senderId, gift_key: g.key, qty: b.qty, unit_usd_cents: g.cents, total_usd_cents: g.cents * b.qty,
      provider: b.provider, status: "pending", created_at: deps.now() }).select("id").single());
    LR.publish(hub, await LR.room(deps, hub, s), { type: "usd_claim", hostOnly: true, data: { pending: await queue(deps, s.id) } });
    return { status: 201, body: { id: row.id, status: "pending", gift: g.key, gift_name: g.name, qty: b.qty, amount: G.money(g.cents * b.qty), provider: UC.PROVIDERS[b.provider] } };
  });
}
async function pending(deps, hub, userId, liveId) {
  var s = await stream(deps, liveId);
  if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound, "not_found");
  return { status: 200, body: { on: true, pending: await queue(deps, s.id) } };
}
async function decide(deps, hub, userId, liveId, claimId, body) {
  var s = await stream(deps, liveId);
  if (!s || s.host_id !== userId || !SF.isUuid(claimId)) return fail(404, MESSAGES.notFound, "not_found");
  if (!body || typeof body.received !== "boolean") return fail(400, MESSAGES.yesNo, "received");
  var got = must(await deps.sb.from(TABLE).update({ status: body.received ? "received" : "not_received", decided_at: deps.now() }).eq("id", claimId).eq("live_id", s.id).eq("host_id", userId).eq("status", "pending")
    .select("id, sender_id, gift_key, qty, total_usd_cents")) || [];
  if (!got.length) return fail(409, MESSAGES.decided, "decided");
  var c = got[0], g = giftOf(c.gift_key), left = await queue(deps, s.id), live = s.state === "live";
  if (live) {
    var r = await LR.room(deps, hub, s), total = G.money(c.total_usd_cents);
    if (body.received) LR.publish(hub, r, { type: "usd_gift", from: c.sender_id, data: { name: await P.nameOf(deps, c.sender_id), gift: g.key, gift_name: g.name, qty: c.qty, amount: total,
      text: "sent " + g.name + (c.qty > 1 ? " x" + c.qty : "") + " (" + total + ")" } });
    LR.publish(hub, r, { type: "usd_claim", hostOnly: true, data: { pending: left } });
  }
  return { status: 200, body: { status: body.received ? "received" : "not_received", played: live && body.received, pending: left } };
}

/* ══ the Gifts page ══ the signed-in member's own only. Everything here is read; no BizCash moves. */
async function readAll(make, by) {
  var out = [];
  for (var from = 0; from < READ_MAX; from += PAGE) {
    var rows = must(await make().order(by || "created_at", { ascending: true }).order("id", { ascending: true }).range(from, from + PAGE - 1)) || [];
    out = out.concat(rows);
    if (rows.length < PAGE) break;
  }
  return out;
}
/* Whole dollars without cents, thousands with commas: $3,215 or $12.50. */
function dollars(cents) { return "$" + (cents / 100).toLocaleString("en-US", cents % 100 ? { minimumFractionDigits: 2, maximumFractionDigits: 2 } : {}); }
async function orNone(make) { try { return await readAll(make); } catch (e) { if (missing(e)) return []; throw e; } }
function groupOf(map, key, make) { if (!map.has(key)) map.set(key, Object.assign({ usd_cents: 0, bizcash: 0, people: new Set(), items: [] }, make())); return map.get(key); }
function put(g, it) { if (it.kind === "tip") g.bizcash += it.bizcash; else g.usd_cents += it.cents; g.people.add(it.from || "none"); g.items.push(it); }
async function page(deps, userId, zone) {
  var sb = deps.sb, now = DateTime.fromISO(deps.now(), { zone: "utc" }).setZone(zone);
  if (!now.isValid) { zone = "UTC"; now = DateTime.fromISO(deps.now(), { zone: "utc" }); }
  var day0 = now.startOf("day").toMillis(), week0 = now.startOf("week").toMillis();
  var gifts = await readAll(function () { return sb.from(TABLE).select("id, live_id, sender_id, gift_key, qty, total_usd_cents, created_at, decided_at").eq("host_id", userId).eq("status", "received"); });
  var lives = await readAll(function () { return sb.from("live_streams").select("id, title, started_at, ended_at").eq("host_id", userId); }, "started_at");
  var liveBy = {}, bag = [], bagWaits = []; lives.forEach(function (l) { liveBy[l.id] = l; });
  var ids = lives.map(function (l) { return l.id; });
  for (var i = 0; i < ids.length; i += 100) {
    var part = ids.slice(i, i + 100);
    bag = bag.concat(await orNone(function () { return sb.from(UC.TABLE).select("id, live_id, viewer_id, amount_cents, created_at, decided_at").in("live_id", part).eq("status", "received"); }));
    if (UC.enabled(deps.env)) bagWaits = bagWaits.concat(await orNone(function () { return sb.from(UC.TABLE).select("id, live_id, viewer_id, provider, amount_cents, created_at").in("live_id", part).eq("status", "pending"); }));
  }
  var liveTips = await orNone(function () { return sb.from("live_tips").select("id, stream_id, sender_id, amount, created_at").eq("receiver_id", userId); });
  var postTips = await orNone(function () { return sb.from("post_tips").select("id, sender_id, amount_bfc, created_at").eq("receiver_id", userId); });
  var waits = await waitingGifts(deps, "host_id", userId);
  // one line for each: when it was confirmed (a tip: when it was sent)
  var all = gifts.map(function (r) { var g = giftOf(r.gift_key) || {}; return { kind: "gift", from: r.sender_id, live: r.live_id, gift: r.gift_key, gift_name: g.name || r.gift_key, qty: r.qty, cents: r.total_usd_cents, at: r.decided_at || r.created_at }; })
    .concat(bag.map(function (r) { return { kind: "bag", from: r.viewer_id, live: r.live_id, cents: r.amount_cents, at: r.decided_at || r.created_at }; }))
    .concat(liveTips.map(function (r) { return { kind: "tip", from: r.sender_id, live: r.stream_id, bizcash: r.amount, at: r.created_at }; }))
    .concat(postTips.map(function (r) { return { kind: "tip", from: r.sender_id, live: null, bizcash: r.amount_bfc, at: r.created_at }; }));
  all.forEach(function (it) { it.ms = Date.parse(it.at); });
  all.sort(function (a, b) { return b.ms - a.ms; });
  var tiles = { usd: { today: 0, week: 0, all: 0 }, bizcash: { today: 0, week: 0, all: 0 } }, days = new Map(), streams = new Map(), senders = new Map();
  all.forEach(function (it) {
    var t = it.kind === "tip" ? tiles.bizcash : tiles.usd, n = it.kind === "tip" ? it.bizcash : it.cents;
    t.all += n; if (it.ms >= week0) t.week += n; if (it.ms >= day0) t.today += n;
    var day = DateTime.fromMillis(it.ms, { zone: zone }).toISODate();
    put(groupOf(days, day, function () { return { day: day }; }), it);
    if (it.live && liveBy[it.live]) put(groupOf(streams, it.live, function () { var l = liveBy[it.live]; return { id: l.id, title: l.title || null, started_at: l.started_at, ended_at: l.ended_at || null }; }), it);
    var s = groupOf(senders, it.from || "none", function () { return { user_id: it.from || null, gifts_cents: 0, bag_cents: 0 }; });
    put(s, it); if (it.kind === "gift") s.gifts_cents += it.cents; if (it.kind === "bag") s.bag_cents += it.cents;
  });
  var top = Array.from(senders.values()).sort(function (a, b) { return b.usd_cents - a.usd_cents || b.bizcash - a.bizcash; }).slice(0, LIST_MAX);
  var dayList = Array.from(days.values()).slice(0, LIST_MAX);
  var streamList = Array.from(streams.values()).sort(function (a, b) { return Date.parse(b.started_at) - Date.parse(a.started_at); }).slice(0, LIST_MAX);
  var who = {}, need = new Set();
  dayList.concat(streamList).forEach(function (g) { g.items.slice(0, ITEMS_MAX).forEach(function (it) { if (it.from) need.add(it.from); }); });
  top.forEach(function (s) { if (s.user_id) need.add(s.user_id); }); bagWaits.forEach(function (r) { if (r.viewer_id) need.add(r.viewer_id); });
  var list = Array.from(need);
  for (var k = 0; k < list.length; k += 100) Object.assign(who, await P.peopleById(sb, list.slice(k, k + 100)));
  function nameFor(id) { return (id && who[id] && who[id].name) || "A member"; }
  function item(it) {
    return it.kind === "gift" ? { kind: "gift", name: nameFor(it.from), gift: it.gift, gift_name: it.gift_name, qty: it.qty, amount: dollars(it.cents), at: it.at }
      : it.kind === "bag" ? { kind: "bag", name: nameFor(it.from), amount: dollars(it.cents), at: it.at } : { kind: "tip", name: nameFor(it.from), bizcash: it.bizcash, at: it.at };
  }
  function group(g, more) { return Object.assign(more, { usd: dollars(g.usd_cents), bizcash: g.bizcash, supporters: g.people.size, items: g.items.slice(0, ITEMS_MAX).map(item), more: Math.max(0, g.items.length - ITEMS_MAX) }); }
  waits = waits.concat(bagWaits.map(function (r) {
    var o = { id: r.id, kind: "bag", live_id: r.live_id, name: nameFor(r.viewer_id), amount: G.money(r.amount_cents), provider: UC.PROVIDERS[r.provider] || r.provider, at: r.created_at };
    if (now.toMillis() - Date.parse(r.created_at) > OLD_MS) o.old = true;
    return o;
  })).sort(function (a, b) { return Date.parse(a.at) - Date.parse(b.at); });
  return { status: 200, body: { on: true, zone: zone, today: now.toISODate(),
    tiles: { usd: { today: dollars(tiles.usd.today), week: dollars(tiles.usd.week), all: dollars(tiles.usd.all) }, bizcash: tiles.bizcash }, waiting: waits,
    days: dayList.map(function (g) { return group(g, { day: g.day }); }),
    streams: streamList.map(function (g) { return group(g, { id: g.id, title: g.title, started_at: g.started_at, ended_at: g.ended_at }); }),
    senders: top.map(function (s) { var p = (s.user_id && who[s.user_id]) || {}; return { user_id: s.user_id, name: nameFor(s.user_id), username: p.username || null, avatar_url: p.avatar_url || null, usd: dollars(s.usd_cents), bizcash: s.bizcash, gifts: dollars(s.gifts_cents), bag: dollars(s.bag_cents) }; }) } };
}
module.exports = { TABLE, CATALOGUE, QTYS, MAX_PENDING, MESSAGES, enabled, queue, sheet: wrap(sheet, true), claim: wrap(claim, true), pending: wrap(pending, true), decide: wrap(decide, true), page: wrap(page, false) };
