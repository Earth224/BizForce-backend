"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   lib/liveGuests.js — NAMED (Dec 14 2026, MGC): Live guests (co-hosts), migration 223 (live_guests, live_streams.guest_layout,
   live_guest_seat) and 224 (live_guest_failures).

   Up to 3 guests join a host's live with camera and mic. The host's phone is the hub (the Dec 6 MG-READ2 design): each guest
   connects to the host by WebRTC, the host draws everyone into the one stream viewers already get (lib/live.js, R2), and this
   file only decides who may be a guest and relays the WebRTC set-up messages (offers, answers, candidates) between the host and
   a seated guest over the live's own event stream (lib/liveRoom.js). No video or sound passes through BizForce's server.

   Who may ask to join: anyone who can watch this live (a followers-only live: followers), signed in, not blocked either way, not
   banned, never on their own live. Test accounts may be guests (for checks and testing) and are never counted. The host accepts
   or declines a request, invites a follower who is watching, mutes a guest's mic, removes a guest, and picks the layout: boxes
   (the default) or grid, which every viewer sees, as it is drawn into the stream.

   A guest whose event stream closes is marked dropped and keeps the seat for HOLD_MS; back in time, they are on again, otherwise
   they have left. A guest whose WebRTC connection cannot be made (no relay at launch: the owner's answer 1, Dec 14 2026) is told
   "Can't connect right now", stays a viewer, and the failure is counted in live_guest_failures (the stream and the time only;
   never a test account). Before 224, failures are counted in this process's memory only.

   ICE servers: free STUN always (Cloudflare's, free and unlimited). A Cloudflare TURN relay is used ONLY when both
   CF_TURN_KEY_ID and CF_TURN_KEY_SECRET are set (none are at launch: no relay, nothing paid, no Cloudflare call); its short-lived
   credentials come from the documented generate-ice-servers call and are held for TURN_CACHE_MS.

   Before migration 223 every route answers 503 "Guests are not ready yet." (reason not_ready) once, with the ops alert
   schema:223_live_guests; Live itself, its comments and tips are untouched.
   ══════════════════════════════════════════════════════════════════════════ */
const L = require("./live");
const R = require("./liveRoom");
const P = require("./posts");
const SF = require("./safety");

const MAX_ON = 3;
const HOLD_MS = 30000;
const SIGNAL_MAX = 16000;
const SIGNAL_WINDOW_MS = 10000;
const SIGNAL_PER_WINDOW = 300;
const OPEN = ["requested", "invited", "on", "dropped"];
const SEATED = ["on", "dropped"];
// NAMED (Dec 16 2026, LDV): + the six desktop layouts (migration 225; scripts/bf-live.js DK_LAYS, the same order). BEFORE const LAYOUTS = ["boxes", "grid"];
const LAYOUTS = ["boxes", "boxes_left", "boxes_bottom", "boxes_top", "spotlight", "side", "grid", "grid_row"];
const STUN = Object.freeze([{ urls: ["stun:stun.cloudflare.com:3478"] }]);
const TURN_URL = "https://rtc.live.cloudflare.com/v1/turn/keys/";
const TURN_TTL = 86400;
const TURN_CACHE_MS = 12 * 60 * 60 * 1000;
const ALERT_KEY = "schema:223_live_guests";
const FAIL_ALERT_KEY = "schema:224_live_guest_failures";

const MESSAGES = Object.freeze({
  notReady: "Guests are not ready yet.",
  notFound: L.MESSAGES.notFound,
  ended: L.MESSAGES.ended,
  self: "You can't join your own live.",
  banned: "This account can't join a live.",
  blocked: "You can't join this live.",
  already: "You already asked to join.",
  alreadyOn: "You're already on this live.",
  full: "3 guests are already on screen.",
  notAsked: "That person hasn't asked to join.",
  notInvited: "You weren't invited to this live.",
  notGuest: "That member isn't a guest on this live.",
  hostOnly: "Only the host can do that.",
  notFollower: "Only followers who are watching can be invited.",
  // NAMED (Dec 16 2026, LDV): BEFORE "The layout is boxes or grid."
  badLayout: "That layout is not one of the eight guest layouts.",
  hostMuted: "The host muted your mic.",
  signal: "That message can't be sent.",
  slow: "Slow down a little",
  noConnect: "Can't connect right now"
});

function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function msOf(deps) { return Date.parse(nowOf(deps)); }
function fail(status, error, reason, extra) { return { status: status, body: Object.assign({ error: error, reason: reason }, extra || {}) }; }
function missing(err) {
  if (!err) return false;
  var code = err.code || "", text = String(err.message || err);
  return code === "PGRST205" || code === "42P01" || code === "PGRST204" || code === "42703" || code === "PGRST202" || code === "42883" ||
    /live_guests|guest_layout|live_guest_seat/.test(text) && /schema cache|does not exist|Could not find/i.test(text);
}
async function alertOnce(deps, hub, key, what) {
  hub.alerted = hub.alerted || {};
  if (hub.alerted[key]) return;
  hub.alerted[key] = true;
  if (deps.alerts && deps.alerts.raise) { try { await deps.alerts.raise(key, { what: what }); } catch (e) { /* never throws */ } }
}
async function run(deps, hub, fn) {
  if (!L.enabled(deps.env)) return { status: 404, body: { error: L.MESSAGES.off } };
  try { return await fn(); } catch (err) {
    if (missing(err)) {
      await alertOnce(deps, hub, ALERT_KEY, "BizForce Live guests are switched on with Live but migration 223 is not applied (" + (err.code || "") + "). Live, comments and tips work; guests are not offered.");
      return fail(503, MESSAGES.notReady, "not_ready");
    }
    throw err;
  }
}
async function isTest(deps, userId) { return typeof deps.isTest === "function" ? (await deps.isTest(userId)) === true : false; }
async function banned(deps, userId) { return typeof deps.banned === "function" ? (await deps.banned(userId)) === true : false; }

/* ══ the room's guests (memory, read once from the database per live) ══ */
async function load(deps, hub, r) {
  if (r.g) return r.g;
  var s = await deps.sb.from("live_streams").select("id, host_id, guest_layout").eq("id", r.id).maybeSingle();
  if (s.error) throw s.error;
  var q = await deps.sb.from("live_guests").select("id, user_id, state, muted, created_at, decided_at").eq("stream_id", r.id).in("state", OPEN).limit(200);
  if (q.error) throw q.error;
  if (r.g) return r.g;
  var rows = q.data || [];
  var hostId = s.data && s.data.host_id;
  var people = await P.peopleById(deps.sb, rows.map(function (x) { return x.user_id; }).concat(hostId ? [hostId] : []));
  var hp = (hostId && people[hostId]) || {};
  var g = { host: { id: hostId || null, name: hp.name || "The host", username: hp.username || null }, layout: LAYOUTS.indexOf(s.data && s.data.guest_layout) !== -1 ? s.data.guest_layout : "boxes", rows: new Map(), holds: new Map(), sig: new Map(), failed: new Set() };
  rows.forEach(function (x) { g.rows.set(x.user_id, rowOf(x, people[x.user_id])); });
  r.g = g;
  g.rows.forEach(function (row, uid) { if (row.state === "dropped") hold(deps, hub, r, uid); });
  return g;
}
function rowOf(x, who) {
  who = who || {};
  return { rid: x.id, id: x.user_id, state: x.state, muted: x.muted === true, hostMuted: false, at: x.decided_at || x.created_at,
    name: who.name || "A member", username: who.username || null, avatar_url: who.avatar_url || null };
}
function person(row) { return { id: row.id, name: row.name, username: row.username, avatar_url: row.avatar_url }; }
/* Who is on screen, in the order they were seated (the Boxes stack and the Grid follow it). */
function onList(g) {
  return Array.from(g.rows.values()).filter(function (x) { return SEATED.indexOf(x.state) !== -1; })
    .sort(function (a, b) { return String(a.at).localeCompare(String(b.at)); })
    .map(function (x) { return Object.assign(person(x), { muted: x.muted, dropped: x.state === "dropped" }); });
}
function snapshot(g) { var on = onList(g); return { layout: g.layout, host: g.host || null, on: on, spots_open: Math.max(0, MAX_ON - on.length) }; }
function waiting(g) { return Array.from(g.rows.values()).filter(function (x) { return x.state === "requested"; }).length; }
function mineOf(g, userId) { var x = g.rows.get(userId); return x ? { state: x.state, muted: x.muted, host_muted: x.hostMuted } : { state: null }; }
/* Everyone gets who is on screen and the layout; the host gets the waiting count. */
function tell(hub, r) {
  R.publish(hub, r, { type: "guests", data: snapshot(r.g) });
  R.publish(hub, r, { type: "guest_requests", hostOnly: true, data: { waiting: waiting(r.g) } });
}
function tellMe(hub, r, userId, extra) { R.publish(hub, r, { type: "guest_me", only: userId, data: Object.assign(mineOf(r.g, userId), extra || {}) }); }

async function setState(deps, g, row, state, extra) {
  // on and dropped keep the decided_at the seat set (223's times rule)
  var at = nowOf(deps), patch = Object.assign({ state: state }, extra || {});
  if (["left", "removed", "ended"].indexOf(state) !== -1) { patch.ended_at = at; patch.muted = false; }
  if (state === "declined") { patch.decided_at = at; patch.ended_at = at; }
  Object.keys(patch).forEach(function (k) { if (patch[k] === undefined) delete patch[k]; });
  var u = await deps.sb.from("live_guests").update(patch).eq("id", row.rid).in("state", OPEN).select("id");
  if (u.error) throw u.error;
  if (OPEN.indexOf(state) === -1) g.rows.delete(row.id); else { row.state = state; if (patch.muted !== undefined) row.muted = patch.muted; }
  return (u.data || []).length > 0;
}

/* The live as this person may see it, with its room; a refusal otherwise. */
async function stage(deps, hub, userId, id, opts) {
  opts = opts || {};
  if (!SF.isUuid(id)) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  var st = await deps.sb.from("live_streams").select("id, host_id, title, state, ended_by, audience").eq("id", id).maybeSingle();
  if (st.error) throw st.error;
  var s = st.data;
  if (!s) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  var host = s.host_id === userId;
  if (opts.host && !host) return { refusal: fail(403, MESSAGES.hostOnly, "not_host") };
  var ctx = null;
  if (!host) {
    ctx = await P.viewerContext(deps, userId);
    if (ctx.blocked.has(s.host_id)) return { refusal: fail(403, MESSAGES.blocked, "blocked") };
    if (!(await L.canWatch(deps, ctx, s))) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  }
  if (s.state !== "live") return { refusal: fail(410, MESSAGES.ended, "ended", { ended: true, by: s.ended_by }) };
  var r = await R.room(deps, hub, s);
  await load(deps, hub, r);
  return { s: s, r: r, g: r.g, host: host, ctx: ctx };
}
function uid(body) { var v = body && body.user_id; return SF.isUuid(v) ? v : null; }

/* ══ GET /api/live/:id/guests ══ the host: on screen, requests, invites and the followers watching now; anyone else: on screen and their own state. */
async function list(deps, hub, userId, id) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    var body = snapshot(a.g);
    if (!a.host) { body.me = mineOf(a.g, userId); return { status: 200, body: body }; }
    var rows = Array.from(a.g.rows.values());
    var asked = rows.filter(function (x) { return x.state === "requested"; }).sort(function (p, q) { return String(p.at).localeCompare(String(q.at)); });
    var follows = await followersOf(deps, a.s.host_id, asked.map(function (x) { return x.id; }));
    body.requests = asked.map(function (x) { return Object.assign(person(x), { follows_you: follows.has(x.id) }); });
    body.invited = rows.filter(function (x) { return x.state === "invited"; }).map(person);
    body.followers_watching = await watchingFollowers(deps, a.r, a.s.host_id);
    body.waiting = asked.length;
    return { status: 200, body: body };
  });
}
async function followersOf(deps, hostId, ids) {
  var out = new Set(); ids = ids.filter(SF.isUuid);
  if (!ids.length) return out;
  var f = await deps.sb.from("follows").select("follower_id, following_id").eq("following_id", hostId).in("follower_id", ids).limit(500);
  if (f.error) throw f.error;
  (f.data || []).forEach(function (x) { if (x.following_id === hostId) out.add(x.follower_id); });
  return out;
}
/* The host's followers whose event stream is open on this live now (test accounts included: they watch, never counted), not yet guests. */
async function watchingFollowers(deps, r, hostId) {
  var here = Array.from(new Set(Array.from(r.clients).filter(function (c) { return !c.host && !c.closed; }).map(function (c) { return c.user; })))
    .filter(function (u) { return u !== hostId && !(r.g.rows.has(u)); });
  if (!here.length) return [];
  var f = await followersOf(deps, hostId, here.slice(0, 500));
  var ids = here.filter(function (u) { return f.has(u); });
  var people = await P.peopleById(deps.sb, ids);
  return ids.map(function (u) { var p = people[u] || {}; return { id: u, name: p.name || "A member", username: p.username || null, avatar_url: p.avatar_url || null }; });
}

/* ══ POST /api/live/:id/guests/request ══ a viewer asks to join. */
async function request(deps, hub, userId, id) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    if (a.host) return fail(400, MESSAGES.self, "self");
    if (await banned(deps, userId)) return fail(403, MESSAGES.banned, "banned");
    var mine = a.g.rows.get(userId);
    if (mine && SEATED.indexOf(mine.state) !== -1) return fail(409, MESSAGES.alreadyOn, "already_on");
    if (mine && mine.state === "requested") return fail(409, MESSAGES.already, "already_requested");
    if (mine && mine.state === "invited") return join(deps, hub, userId, id);   // an invite already stands: asking is saying yes
    var ins = await deps.sb.from("live_guests").insert({ stream_id: a.s.id, user_id: userId, state: "requested", created_at: nowOf(deps) })
      .select("id, user_id, state, muted, created_at, decided_at").single();
    if (ins.error) { if (ins.error.code === "23505") return fail(409, MESSAGES.already, "already_requested"); throw ins.error; }
    var people = await P.peopleById(deps.sb, [userId]);
    a.g.rows.set(userId, rowOf(ins.data, people[userId]));
    R.publish(hub, a.r, { type: "guest_requests", hostOnly: true, data: { waiting: waiting(a.g), from: person(a.g.rows.get(userId)) } });
    tellMe(hub, a.r, userId);
    return { status: 201, body: { state: "requested" } };
  });
}

/* live_guest_seat (223d): the seat, at most MAX_ON, locked in the database so two accepts at once cannot pass 3. */
const SEAT_REFUSALS = Object.freeze({ live_not_found: [404, MESSAGES.notFound], self_guest: [400, MESSAGES.self], not_asked: [409, MESSAGES.notAsked], full: [409, MESSAGES.full] });
async function seat(deps, hub, a, who) {
  var on = onList(a.g).length;
  if (on >= MAX_ON) return fail(409, MESSAGES.full, "full");
  var rpc = await deps.sb.rpc("live_guest_seat", { p_stream: a.s.id, p_user: who });
  if (rpc.error) {
    if (missing(rpc.error)) throw rpc.error;
    var reason = String(rpc.error.message || "").split(":")[0].trim();
    if (SEAT_REFUSALS[reason]) return fail(SEAT_REFUSALS[reason][0], SEAT_REFUSALS[reason][1], reason);
    throw rpc.error;
  }
  var row = a.g.rows.get(who);
  if (row) { row.state = "on"; row.at = nowOf(deps); row.muted = false; row.hostMuted = false; }
  tellMe(hub, a.r, who, { host_id: a.s.host_id });
  tell(hub, a.r);
  return { status: 200, body: Object.assign({ state: "on" }, snapshot(a.g)) };
}
/* ══ POST /api/live/:id/guests/accept { user_id } ══ */
async function accept(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var who = uid(body), row = who && a.g.rows.get(who);
    if (!row || row.state !== "requested") return fail(409, MESSAGES.notAsked, "not_asked");
    return seat(deps, hub, a, who);
  });
}
/* ══ POST /api/live/:id/guests/join ══ the invited person says yes. */
async function join(deps, hub, userId, id) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    if (a.host) return fail(400, MESSAGES.self, "self");
    if (await banned(deps, userId)) return fail(403, MESSAGES.banned, "banned");
    var row = a.g.rows.get(userId);
    if (!row || row.state !== "invited") return fail(409, MESSAGES.notInvited, "not_invited");
    return seat(deps, hub, a, userId);
  });
}
/* ══ POST /api/live/:id/guests/decline { user_id } ══ */
async function decline(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var who = uid(body), row = who && a.g.rows.get(who);
    if (!row || row.state !== "requested") return fail(409, MESSAGES.notAsked, "not_asked");
    await setState(deps, a.g, row, "declined");
    tellMe(hub, a.r, who, { state: "declined" });
    R.publish(hub, a.r, { type: "guest_requests", hostOnly: true, data: { waiting: waiting(a.g) } });
    return { status: 200, body: { state: "declined" } };
  });
}
/* ══ POST /api/live/:id/guests/invite { user_id } ══ a follower who is watching now. */
async function invite(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var who = uid(body);
    if (!who || who === userId) return fail(400, MESSAGES.notFollower, "not_follower");
    var here = await watchingFollowers(deps, a.r, userId);
    var p = here.find(function (x) { return x.id === who; });
    if (!p) return fail(409, MESSAGES.notFollower, "not_follower");
    var ctx = await P.viewerContext(deps, who);
    if (ctx.blocked.has(userId) || !(await L.canWatch(deps, ctx, a.s)) || await banned(deps, who)) return fail(409, MESSAGES.notFollower, "not_follower");
    var ins = await deps.sb.from("live_guests").insert({ stream_id: a.s.id, user_id: who, state: "invited", created_at: nowOf(deps) })
      .select("id, user_id, state, muted, created_at, decided_at").single();
    if (ins.error) { if (ins.error.code === "23505") return fail(409, MESSAGES.already, "already_open"); throw ins.error; }
    a.g.rows.set(who, rowOf(ins.data, p));
    var hp = await P.peopleById(deps.sb, [userId]);
    tellMe(hub, a.r, who, { host: { id: userId, name: (hp[userId] && hp[userId].name) || "The host" } });
    return { status: 201, body: { state: "invited", user: p } };
  });
}
/* ══ POST /api/live/:id/guests/leave ══ the person themself: a request taken back, an invite said no to, or leaving the screen. */
async function leave(deps, hub, userId, id) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    var row = a.g.rows.get(userId);
    if (!row) return { status: 200, body: { state: null } };
    var was = row.state;
    clearHold(a.g, userId);
    await setState(deps, a.g, row, "left");
    tellMe(hub, a.r, userId, { state: "left" });
    if (SEATED.indexOf(was) !== -1) tell(hub, a.r); else R.publish(hub, a.r, { type: "guest_requests", hostOnly: true, data: { waiting: waiting(a.g) } });
    return { status: 200, body: { state: "left" } };
  });
}
/* ══ POST /api/live/:id/guests/remove { user_id } ══ the host's Remove from Live. */
async function remove(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var who = uid(body), row = who && a.g.rows.get(who);
    if (!row) return fail(404, MESSAGES.notGuest, "not_guest");
    clearHold(a.g, who);
    await setState(deps, a.g, row, "removed");
    tellMe(hub, a.r, who, { state: "removed" });
    tell(hub, a.r);
    return { status: 200, body: { state: "removed" } };
  });
}
/* ══ POST /api/live/:id/guests/mute { user_id, muted } ══ the host's Mute mic (and unmute); it holds until the host unmutes. */
async function mute(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var who = uid(body), row = who && a.g.rows.get(who);
    if (!row || SEATED.indexOf(row.state) === -1) return fail(404, MESSAGES.notGuest, "not_guest");
    var on = !(body && body.muted === false);
    var u = await deps.sb.from("live_guests").update({ muted: on }).eq("id", row.rid).in("state", SEATED).select("id");
    if (u.error) throw u.error;
    row.muted = on; row.hostMuted = on;
    tellMe(hub, a.r, who);
    tell(hub, a.r);
    return { status: 200, body: { user_id: who, muted: on } };
  });
}
/* ══ POST /api/live/:id/guests/mic { muted } ══ the guest's own mic button; never unmutes what the host muted. */
async function mic(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    var row = a.g.rows.get(userId);
    if (!row || SEATED.indexOf(row.state) === -1) return fail(404, MESSAGES.notGuest, "not_guest");
    var on = !(body && body.muted === false);
    if (!on && row.hostMuted) return fail(403, MESSAGES.hostMuted, "host_muted");
    var u = await deps.sb.from("live_guests").update({ muted: on }).eq("id", row.rid).in("state", SEATED).select("id");
    if (u.error) throw u.error;
    row.muted = on;
    tell(hub, a.r);
    return { status: 200, body: { muted: on } };
  });
}
/* ══ POST /api/live/:id/guests/layout { layout } ══ one of LAYOUTS, for everyone. NAMED (Dec 16 2026, LDV): BEFORE "boxes or grid, for everyone." */
async function layout(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id, { host: true });
    if (a.refusal) return a.refusal;
    var want = body && body.layout;
    if (LAYOUTS.indexOf(want) === -1) return fail(400, MESSAGES.badLayout, "bad_layout", { field: "layout" });
    var u = await deps.sb.from("live_streams").update({ guest_layout: want }).eq("id", a.s.id).select("id");
    if (u.error) throw u.error;
    if (a.g.layout !== want) { a.g.layout = want; R.publish(hub, a.r, { type: "guests", data: snapshot(a.g) }); }
    return { status: 200, body: { layout: want } };
  });
}

/* ══ POST /api/live/:id/signal { to, data } ══ WebRTC set-up, only between the host and a seated guest; never kept. */
async function signal(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    var to = body && body.to, data = body && body.data;
    var seated = function (u) { var x = a.g.rows.get(u); return !!x && SEATED.indexOf(x.state) !== -1; };
    var ok = a.host ? SF.isUuid(to) && seated(to) : to === a.s.host_id && seated(userId);
    if (!ok || !data || typeof data !== "object") return fail(403, MESSAGES.signal, "not_allowed");
    var text = JSON.stringify(data);
    if (text.length > SIGNAL_MAX) return fail(400, MESSAGES.signal, "too_big");
    var at = msOf(deps), list = (a.g.sig.get(userId) || []).filter(function (t) { return at - t < SIGNAL_WINDOW_MS; });
    if (list.length >= SIGNAL_PER_WINDOW) return fail(429, MESSAGES.slow, "slow");
    list.push(at); a.g.sig.set(userId, list);
    R.direct(hub, a.r, { type: "signal", only: to, data: { from: userId, d: data } });
    return { status: 202, body: { sent: true } };
  });
}

/* ══ POST /api/live/:id/guests/failed { user_id? } ══ the connection could not be made (no relay at launch): the guest stays a
   viewer and is told "Can't connect right now"; counted once per try (never a test account). The guest reports it, or the host
   for that guest. */
async function failed(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await stage(deps, hub, userId, id);
    if (a.refusal) return a.refusal;
    var who = a.host ? uid(body) : userId, row = who && a.g.rows.get(who);
    if (!row || SEATED.indexOf(row.state) === -1) return fail(404, MESSAGES.notGuest, "not_guest");
    var first = !a.g.failed.has(row.rid);
    a.g.failed.add(row.rid);
    clearHold(a.g, who);
    await setState(deps, a.g, row, "left");
    tellMe(hub, a.r, who, { state: "left", message: MESSAGES.noConnect, failed: true });
    tell(hub, a.r);
    var counted = false;
    if (first && !(await isTest(deps, who))) counted = await countFailure(deps, hub, a.s.id);
    return { status: 200, body: { state: "left", message: MESSAGES.noConnect, counted: counted } };
  });
}
async function countFailure(deps, hub, streamId) {
  var ins = await deps.sb.from("live_guest_failures").insert({ stream_id: streamId, created_at: nowOf(deps) }).select("id");
  if (ins.error) {
    if (missing(ins.error) || /live_guest_failures/.test(String(ins.error.message || ""))) {
      hub.guestFailedMemory = (hub.guestFailedMemory || 0) + 1;
      await alertOnce(deps, hub, FAIL_ALERT_KEY, "BizForce Live guests: a failed guest connection could not be counted because migration 224 (live_guest_failures) is not applied. Counted in memory until then.");
      return "memory";
    }
    throw ins.error;
  }
  return true;
}
/* This month's failed guest connections, for Moderation's Live tab (null before 224, plus what this process counted in memory). */
async function failedMonth(deps, hub) {
  var start = L.monthOf(nowOf(deps)) + "T00:00:00Z";
  var q = await deps.sb.from("live_guest_failures").select("id").gte("created_at", start).limit(100000);
  var mem = hub.guestFailedMemory || 0;
  if (q.error) return mem ? mem : null;
  return (q.data || []).length + mem;
}

/* ══ GET /api/live/ice ══ the ICE servers: free STUN; a Cloudflare relay only when a TURN key is set (none at launch). */
async function ice(deps, hub) {
  var env = deps.env || process.env, id = env.CF_TURN_KEY_ID, secret = env.CF_TURN_KEY_SECRET;
  if (!id || !secret || typeof deps.fetch !== "function") return { status: 200, body: { iceServers: STUN, relay: false } };
  hub.turn = hub.turn || {};
  var at = msOf(deps);
  if (hub.turn.list && at - hub.turn.at < TURN_CACHE_MS) return { status: 200, body: { iceServers: hub.turn.list, relay: true } };
  try {
    var res = await deps.fetch(TURN_URL + encodeURIComponent(id) + "/credentials/generate-ice-servers", {
      method: "POST", headers: { "Authorization": "Bearer " + secret, "Content-Type": "application/json" }, body: JSON.stringify({ ttl: TURN_TTL }) });
    if (res.status !== 201 && res.status !== 200) throw new Error("status " + res.status);
    var b = await res.json();
    var list = Array.isArray(b && b.iceServers) ? b.iceServers.filter(function (x) { return x && x.urls; }) : null;
    if (!list || !list.length) throw new Error("no iceServers");
    hub.turn = { list: list, at: at };
    return { status: 200, body: { iceServers: list, relay: true } };
  } catch (e) {
    console.warn("[liveGuests] the TURN relay could not be read (" + (e && e.message) + "); STUN only.");
    return { status: 200, body: { iceServers: STUN, relay: false } };
  }
}

/* ══ the room's hooks (lib/liveRoom.js): an event stream opens or closes, hello, the end ══ */
function clearHold(g, userId) { var t = g.holds.get(userId); if (t) { clearTimeout(t); g.holds.delete(userId); } }
function hold(deps, hub, r, userId) {
  var g = r.g; clearHold(g, userId);
  if (!hub.timers) return;
  var t = setTimeout(function () {
    g.holds.delete(userId);
    var row = g.rows.get(userId);
    if (!row || row.state !== "dropped" || hub.rooms.get(r.id) !== r) return;
    setState(deps, g, row, "left").then(function () { tell(hub, r); }).catch(function (e) { console.error("[liveGuests] hold:", (e && e.message) || e); });
  }, HOLD_MS);
  if (t.unref) t.unref();
  g.holds.set(userId, t);
}
function present(r, userId) { return Array.from(r.clients).some(function (c) { return c.user === userId && !c.closed; }); }
async function opened(deps, hub, r, client) {
  if (!r.g) { try { await load(deps, hub, r); } catch (e) { if (!missing(e)) console.error("[liveGuests] load:", (e && e.message) || e); return; } }
  var row = r.g.rows.get(client.user);
  if (row && row.state === "dropped") { clearHold(r.g, client.user); await setState(deps, r.g, row, "on"); tell(hub, r); }
}
async function closed(deps, hub, r, client) {
  if (!r.g || client.host) return;
  var row = r.g.rows.get(client.user);
  if (!row || row.state !== "on" || present(r, client.user)) return;
  await setState(deps, r.g, row, "dropped");
  tell(hub, r);
  hold(deps, hub, r, client.user);
}
function hello(r, userId, host) {
  if (!r.g) return null;
  var out = snapshot(r.g); out.me = mineOf(r.g, userId);
  if (host) out.waiting = waiting(r.g);
  return out;
}
/* The end of a live: every open row is ended. */
async function ended(deps, hub, row) {
  var r = hub.rooms.get(row.id);
  if (r && r.g) r.g.holds.forEach(function (t) { clearTimeout(t); });
  var u = await deps.sb.from("live_guests").update({ state: "ended", ended_at: nowOf(deps), muted: false }).eq("stream_id", row.id).in("state", OPEN).select("id");
  if (u.error) { if (missing(u.error)) return { ended: 0, skipped: "not_ready" }; throw u.error; }
  return { ended: (u.data || []).length };
}
/* The 45-second job: rows left open on lives that are no longer live (a restart, a lost stream) are ended. */
async function sweep(deps) {
  var open = await deps.sb.from("live_guests").select("stream_id").in("state", OPEN).limit(1000);
  if (open.error) { if (missing(open.error)) return { skipped: "not_ready" }; throw open.error; }
  var ids = Array.from(new Set((open.data || []).map(function (x) { return x.stream_id; })));
  if (!ids.length) return { ended: 0 };
  var st = await deps.sb.from("live_streams").select("id, state").in("id", ids);
  if (st.error) throw st.error;
  var live = new Set((st.data || []).filter(function (s) { return s.state === "live"; }).map(function (s) { return s.id; }));
  var n = 0;
  for (var sid of ids) {
    if (live.has(sid)) continue;
    var u = await deps.sb.from("live_guests").update({ state: "ended", ended_at: nowOf(deps), muted: false }).eq("stream_id", sid).in("state", OPEN).select("id");
    if (u.error) throw u.error;
    n += (u.data || []).length;
  }
  return { ended: n };
}
/* Wires the hooks into the hub (server.js, once). */
function attach(hub) {
  hub.guestHooks = { opened: opened, closed: closed, hello: hello, load: load, ended: ended, sweep: sweep };
  return hub;
}

function mountLiveGuestRoutes(app, o) {
  var D = o.liveDeps, hub = o.hub, A = o.requireAuth, route = o.route;
  app.get("/api/live/ice", A, route(function () { return ice(D(), hub); }));
  app.get("/api/live/:id/guests", A, route(function (req) { return list(D(), hub, req.user.id, req.params.id); }));
  app.post("/api/live/:id/guests/request", A, route(function (req) { return request(D(), hub, req.user.id, req.params.id); }));
  app.post("/api/live/:id/guests/accept", A, route(function (req) { return accept(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/decline", A, route(function (req) { return decline(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/invite", A, route(function (req) { return invite(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/join", A, route(function (req) { return join(D(), hub, req.user.id, req.params.id); }));
  app.post("/api/live/:id/guests/leave", A, route(function (req) { return leave(D(), hub, req.user.id, req.params.id); }));
  app.post("/api/live/:id/guests/remove", A, route(function (req) { return remove(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/mute", A, route(function (req) { return mute(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/mic", A, route(function (req) { return mic(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/layout", A, route(function (req) { return layout(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/guests/failed", A, route(function (req) { return failed(D(), hub, req.user.id, req.params.id, req.body); }));
  app.post("/api/live/:id/signal", A, route(function (req) { return signal(D(), hub, req.user.id, req.params.id, req.body); }));
}

module.exports = {
  MAX_ON, HOLD_MS, SIGNAL_MAX, SIGNAL_PER_WINDOW, OPEN, SEATED, LAYOUTS, STUN, TURN_URL, TURN_TTL, TURN_CACHE_MS, MESSAGES, ALERT_KEY, FAIL_ALERT_KEY,
  missing, load, snapshot, onList, list, request, accept, join, decline, invite, leave, remove, mute, mic, layout, signal, failed, countFailure, failedMonth, ice,
  opened, closed, hello, ended, sweep, attach, mountLiveGuestRoutes
};
