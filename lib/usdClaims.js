"use strict";
/* SNH 2026-12-25: USD GIFTS ON LIVE ARE CONFIRMED BY THE HOST (migration 233, ENABLE_USD_CONFIRM exactly "true").
   BEFORE: a viewer's "I sent it" went to the host as a notification only (POST /api/gifts/report, still so off Live).
   A viewer says they sent one (pending). Only the host hears it. Received: a gift line for everyone. Not received: nothing
   for anyone. BizCash gifts are not here: they stay instant. Stripe confirms itself once it is connected and is refused
   until then. Nothing about how the viewer paid is kept or shown beyond the wallet's name and the amount. */
const SF = require("./safety"), P = require("./posts"), L = require("./live"), G = require("./gifts"), LR = require("./liveRoom");
const MAX_PENDING_PER_VIEWER = 5, TABLE = "live_usd_claims";
const PROVIDERS = Object.freeze({ cashapp: "Cash App", paypal: "PayPal", zelle: "Zelle" });
const MESSAGES = Object.freeze({ off: "This is not available yet.", notReady: "This needs a database update (migration 233).", provider: "That member does not take that wallet.", amount: "Type the amount you sent, like 20 or 12.50.",
  self: "You cannot send a gift to your own live.", notFound: "This live is not available.", ended: "This live has ended.", cap: "Five gifts are already waiting for the host. Wait for them to be confirmed.", decided: "That gift was already answered.", yesNo: "Say received or not." });
function enabled(env) { return String((env || process.env).ENABLE_USD_CONFIRM || "") === "true"; }
function missing(err) { return !!err && (err.code === "PGRST205" || err.code === "42P01"); }
function fail(status, error, reason) { return { status: status, body: { error: error, reason: reason } }; }
function must(r) { if (r.error) throw r.error; return r.data; }
function wrap(run) {
  return async function (deps) {
    if (!enabled(deps.env) || !L.enabled(deps.env)) return { status: 404, body: { on: false, error: MESSAGES.off } };
    try { return await run.apply(null, arguments); } catch (e) { if (missing(e)) return { status: 503, body: { on: false, error: MESSAGES.notReady, reason: "not_ready" } }; throw e; }
  };
}
async function stream(deps, id) { return SF.isUuid(id) ? must(await deps.sb.from("live_streams").select("id, host_id, title, state, ended_by").eq("id", id).maybeSingle()) : null; }
async function pendingFor(deps, liveId) {
  var rows = must(await deps.sb.from(TABLE).select("id, viewer_id, provider, amount_cents, created_at").eq("live_id", liveId).eq("status", "pending").order("created_at", { ascending: true }).limit(200)) || [];
  var people = await P.peopleById(deps.sb, rows.map(function (r) { return r.viewer_id; }));
  return rows.map(function (r) { return { id: r.id, name: (people[r.viewer_id] && people[r.viewer_id].name) || "A member", amount: G.money(r.amount_cents), provider: PROVIDERS[r.provider] || r.provider, at: r.created_at }; });
}
/* GIFT 2026-12-28: the host's one queue also holds the animated gifts while ENABLE_LIVE_GIFTS is on (lib/liveGiftClaims.js). BEFORE: this
   file's own claims only, and still so while it is off. */
async function queue(deps, liveId) { var GC = require("./liveGiftClaims"); return GC.enabled(deps.env) ? GC.queue(deps, liveId) : pendingFor(deps, liveId); }
async function claim(deps, hub, viewerId, liveId, body) {
  var s = await stream(deps, liveId), b = body || {};
  if (!s) return fail(404, MESSAGES.notFound, "not_found");
  if (s.host_id === viewerId) return fail(400, MESSAGES.self, "self");
  if (!(await L.canWatch(deps, await P.viewerContext(deps, viewerId), s))) return fail(404, MESSAGES.notFound, "not_found");
  if (s.state !== "live") return fail(410, MESSAGES.ended, "ended");
  if (!Object.prototype.hasOwnProperty.call(PROVIDERS, b.provider) || (await deps.usdProviders(s.host_id)).indexOf(b.provider) === -1) return fail(400, MESSAGES.provider, "provider");
  var cents = G.centsOf(b.amount);
  if (cents === null) return fail(400, MESSAGES.amount, "amount");
  var mine = must(await deps.sb.from(TABLE).select("id").eq("live_id", s.id).eq("viewer_id", viewerId).eq("status", "pending").limit(MAX_PENDING_PER_VIEWER)) || [];
  if (mine.length >= MAX_PENDING_PER_VIEWER) return fail(429, MESSAGES.cap, "cap");
  var row = must(await deps.sb.from(TABLE).insert({ live_id: s.id, viewer_id: viewerId, provider: b.provider, amount_cents: cents, status: "pending", created_at: deps.now() }).select("id").single());
  LR.publish(hub, await LR.room(deps, hub, s), { type: "usd_claim", hostOnly: true, data: { pending: await queue(deps, s.id) } });
  return { status: 201, body: { id: row.id, status: "pending" } };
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
  var got = must(await deps.sb.from(TABLE).update({ status: body.received ? "received" : "not_received", decided_at: deps.now() }).eq("id", claimId).eq("live_id", s.id).eq("status", "pending").select("id, viewer_id, amount_cents")) || [];
  if (!got.length) return fail(409, MESSAGES.decided, "decided");
  var left = await queue(deps, s.id), c = got[0];
  if (s.state === "live") {
    var r = await LR.room(deps, hub, s);
    if (body.received) LR.publish(hub, r, { type: "usd", from: c.viewer_id, data: { name: c.viewer_id ? await P.nameOf(deps, c.viewer_id) : "A member", amount: G.money(c.amount_cents), text: "sent " + G.money(c.amount_cents) } });
    LR.publish(hub, r, { type: "usd_claim", hostOnly: true, data: { pending: left } });
  }
  return { status: 200, body: { status: body.received ? "received" : "not_received", pending: left } };
}
module.exports = { MAX_PENDING_PER_VIEWER, PROVIDERS, MESSAGES, TABLE, enabled, pendingFor, claim: wrap(claim), pending: wrap(pending), decide: wrap(decide) };
