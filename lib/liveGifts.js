"use strict";
/* ══ NAMED (Dec 12 2026, LG): LIVE USD GIFTS, built with sending off ══════════════════════════════════════════════════
   A viewer sends a gift from the catalog (lib/liveGiftsCatalog.json: id, name, price_usd; the price is always the
   catalog's, never the client's) to the host of a running Live. One row in live_gift_sends (migration 220), then the
   gift goes to everyone in the Live on the SAME path BizCash tips use: liveRoom.room + liveRoom.publish on the server's
   liveHub, read by every viewer and the host from GET /api/live/:id/events.

   SENDING IS OFF. LIVE_GIFTS_ENABLED is not "true", so:
     - every member but the test account is refused: 403 { code: "gifts_soon" };
     - the test account (lib/testAccounts.js, TEST_ACCOUNTS.ids[0], 53e6b330) sends a 'test' gift: a row with status
       'test' and the gift on the live. A 'test' row is never money: nothing here or anywhere reads live_gift_sends for
       an earning, a balance, BizCash or a total.
   When LIVE_GIFTS_ENABLED is "true" (later), a send answers 501 { code: "payments_not_wired" }: no payment code yet.

   The order of the refusals: unknown gift 400; a live this member may not see 404; blocked either way 403; the live
   not running 409; the sender is the host 403; too fast (1 send per 1.5 s per sender per live) 429; then gifts_soon,
   the test send, or payments_not_wired. */
const CATALOG = require("./liveGiftsCatalog").gifts;   // the .json beside this file (no extension, so the checks' loader finds it too)
const { TEST_ACCOUNTS } = require("./testAccounts");

const TESTER_ID = TEST_ACCOUNTS.ids[0];
const RATE_MS = 1500;
const BY_ID = new Map(CATALOG.map(function (g) { return [g.id, g]; }));
const MESSAGES = {
  unknown: "That gift is not in the catalog.",
  notRunning: "This live is not running.",
  self: "You cannot send a gift to your own live.",
  blocked: "You cannot send a gift here.",
  soon: "Gifts open soon.",
  tooFast: "One gift at a time. Try again in a moment.",
  notWired: "Gifts cannot be paid for yet.",
  notReady: "Gifts are not ready yet."
};

function enabled(env) { return String((env || process.env).LIVE_GIFTS_ENABLED || "") === "true"; }
function isTester(userId) { return String(userId || "").toLowerCase() === TESTER_ID; }
function giftOf(id) { return typeof id === "string" && BY_ID.has(id) ? BY_ID.get(id) : null; }
function fail(status, error, code, extra) { return { status: status, body: Object.assign({ error: error, code: code }, extra || {}) }; }

function config(deps, userId) {
  return { status: 200, body: { enabled: enabled(deps.env), tester: isTester(userId) } };
}

// the rate memory: sender and live -> the last send's time (this process only, as the comment rate is)
function newRate() { return new Map(); }
function tooFast(rate, key, now) {
  var last = rate.get(key);
  if (last !== undefined && now - last < RATE_MS) return true;
  rate.set(key, now);
  if (rate.size > 5000) { rate.forEach(function (t, k) { if (now - t > RATE_MS) rate.delete(k); }); }
  return false;
}

/* deps: liveDeps() (sb, env, now). hub: the server's liveHub. rate: newRate(). */
async function send(deps, hub, rate, userId, liveId, body) {
  var R = require("./liveRoom"), P = require("./posts"), L = require("./live");
  if (!L.enabled(deps.env)) return { status: 404, body: { error: L.MESSAGES.off } };
  var gift = giftOf(body && body.gift_id);
  if (!gift) return fail(400, MESSAGES.unknown, "unknown_gift");
  var s = await loadStream(deps, liveId);
  if (!s) return fail(404, R.MESSAGES.notFound, "not_found");
  if (s.host_id !== userId) {
    var ctx = await P.viewerContext(deps, userId);
    if (ctx.blocked.has(s.host_id)) return fail(403, MESSAGES.blocked, "blocked");
    if (!(await L.canWatch(deps, ctx, s))) return fail(404, R.MESSAGES.notFound, "not_found");
  }
  if (s.state !== "live") return fail(409, MESSAGES.notRunning, "not_running");
  if (s.host_id === userId) return fail(403, MESSAGES.self, "self_gift");
  if (tooFast(rate, userId + ":" + s.id, Date.parse(nowOf(deps)) || Date.now())) return fail(429, MESSAGES.tooFast, "too_fast");
  if (enabled(deps.env)) return fail(501, MESSAGES.notWired, "payments_not_wired");
  if (!isTester(userId)) return fail(403, MESSAGES.soon, "gifts_soon");
  // the test send: one 'test' row with the catalog's price (never money), then the gift to everyone in the live
  var at = nowOf(deps);
  var ins = await deps.sb.from("live_gift_sends").insert({ live_id: s.id, sender_id: userId, host_id: s.host_id, gift_id: gift.id,
    price_usd: gift.price_usd, status: "test", created_at: at }).select("id").single();
  if (ins.error) {
    if (R.missingSchema(ins.error)) return fail(503, MESSAGES.notReady, "migration_220_not_applied");
    throw ins.error;
  }
  var who = { id: userId, username: null, name: "A member", avatar_url: null };
  try { var people = await P.peopleById(deps.sb, [userId]); if (people[userId]) who = people[userId]; } catch (e) { /* "A member" */ }
  var ev = { type: "gift", from: userId, data: { id: ins.data.id, gift_id: gift.id, name: gift.name, price_usd: gift.price_usd, test: true, at: at,
    user: { id: who.id, username: who.username || null, name: who.name || "A member", avatar_url: who.avatar_url || null } } };
  try { R.publish(hub, await R.room(deps, hub, s), ev); } catch (e) { /* the row stands */ }
  return { status: 200, body: { sent: gift.id, status: "test", id: ins.data.id } };
}

async function loadStream(deps, id) {
  if (!require("./safety").isUuid(id)) return null;
  var r = await deps.sb.from("live_streams").select("id, host_id, title, state, audience, ended_by").eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }

/* the routes, all signed in; mounted before GET /api/live/:id so "gifts" is never read as a live's id */
function mountLiveGiftRoutes(app, deps) {
  var rate = newRate();
  app.get("/api/live/gifts/config", deps.requireAuth, deps.route(function (req) { return config(deps.liveDeps(), req.user.id); }));
  app.post("/api/live/:liveId/gifts", deps.requireAuth, deps.route(function (req) { return send(deps.liveDeps(), deps.hub, rate, req.user.id, req.params.liveId, req.body); }));
}

module.exports = { TESTER_ID, RATE_MS, MESSAGES, CATALOG, enabled, isTester, giftOf, config, newRate, tooFast, send, mountLiveGiftRoutes };
