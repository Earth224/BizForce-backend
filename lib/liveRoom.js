"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   BIZFORCE LIVE: COMMENTS AND TIPS (MG-A, Dec 6 2026; the owner's boards
   TTViewer2, MAType, MARefused, MAViewerMenu, MAHostMenu and MATip; MG-READ2's
   prototype; migration 217). Behind Live's own switch (lib/live.js enabled):
   while Live is off every route here answers 404 like Live's.

   THE EVENT STREAM. GET /api/live/:id/events is Server-Sent Events from this
   server (never Supabase Realtime): the comments, the gold tip lines, a
   deleted comment, "you are muted" for the muted person only, the watching
   count for the host only, and "ended". A comment line (": hb") every 15
   seconds keeps the connection open; after about 14 minutes the server
   closes it and the page opens it again with Last-Event-ID (or
   ?last_event_id=, since the API's CORS list does not name that header), so
   nothing is missed: the last 500 events of a live are kept to resume from,
   and an id older than that gets the last 50 comments again. At most 500
   event streams per live; past that a viewer reads GET
   /api/live/:id/comments?after=<id> every 3 seconds instead.

   THE THROTTLE. A viewer receives at most 4 comments a second, in batches
   every 250 ms (one comment a batch; a backlog past 8 drops the oldest).
   Tips, the host's own comments, the viewer's own comments, deletions, mutes
   and the end always get through. The host receives every comment.

   THE RULES. A comment is 1 to 150 characters; 1 a second and 5 per 10
   seconds per person on a live ("Slow down a little"); Home's adult-text
   rule ("That can't be posted on BizForce"); never across a block either
   way, and never from someone the host muted on this live ("You can't
   comment on this live"). Hide this person is the member's own mutes
   (member_mutes, POST /api/mutes): their comments are left out for the one
   who hid them. Reports go to content_reports (object type 'live', the
   stream's id) with the comment's words copied into the detail, so they
   outlive the comment.

   TIPS ON LIVE follow CF1's rules exactly (lib/postTips.js): 1 to 1,000 BFC,
   members only, never a test account, never your own live, the daily cap and
   the new-account hold, no fee, final, and the host is told "<name> tipped
   you <n> BFC." The money moves only inside bfc_tip_live (migration 217e),
   through bfc_transfer, in one transaction with its live_tips row; then the
   gold line "<name> Tipped <n> BFC" goes to everyone watching.

   TEST ACCOUNTS watch and comment but are never counted: not in watching
   (lib/live.js status), not in the peak, not in comment_bytes.

   THE COUNTER. Every byte the event streams and the polling send (to anyone
   but a test account) is added to live_usage.comment_bytes for the UTC month
   (flushed by the 45-second Live job), shown on Moderation's Live tab next to
   the R2 counts. Railway bills egress at $0.05 a GB; the owner accepted it.

   THE END. When a live ends (the host, the owner, lost, the limit) its
   comments are deleted (live_comments) and every stream gets "ended"; the
   45-second job also deletes any comments left on an ended live. A report
   keeps the words in its own detail.

   ONE REPLICA. The rooms, the throttle, the rate limits and the resume buffer
   live in this process's memory: Railway's replicas for this service MUST
   stay at 1, or comments reach only the viewers on the same replica.

   Before migration 217 is applied Live itself works; these routes answer 503
   "Comments are not ready yet." (reason not_ready), the page shows no comment
   box and no Tip, and the ops alert live_comments_schema is raised once.
   deps = lib/live.js's deps (sb, now, env, tierOf, isTest, alerts, ...).
   ══════════════════════════════════════════════════════════════════════════ */
const L = require("./live");
const P = require("./posts");
const HT = require("./homeTabs");
const SF = require("./safety");

const COMMENT_MAX = 150;
const RATE_GAP_MS = 1000;
const RATE_WINDOW_MS = 10000;
const RATE_PER_WINDOW = 5;
const BATCH_MS = 250;
const VIEWER_PER_SECOND = 4;
const PER_BATCH = VIEWER_PER_SECOND * BATCH_MS / 1000;
const BACKLOG = 8;
const HEARTBEAT_MS = 15000;
const STREAM_MS = 14 * 60 * 1000;
const MAX_STREAMS = 500;
const POLL_MS = 3000;
const RING = 500;
const RESET_COMMENTS = 50;
const WATCHING_MS = 5000;
const TIP_MIN = 1;
const TIP_MAX = 1000;
const ALERT_KEY = "live_comments_schema";
const TIP_ALERT_KEY = "schema:217_live_tips";

const MESSAGES = Object.freeze({
  slow: "Slow down a little",
  adult: "That can't be posted on BizForce",
  cannot: "You can't comment on this live",
  long: "A comment is at most " + COMMENT_MAX + " characters.",
  empty: "Write a comment first.",
  notReady: "Comments are not ready yet.",
  notFound: L.MESSAGES.notFound,
  ended: L.MESSAGES.ended,
  notYours: L.MESSAGES.notYours,
  noComment: "That comment isn't here any more.",
  muteSelf: "You can't mute yourself.",
  noMember: "That member isn't available.",
  tipAmount: "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent.",
  tipMembersOnly: "Sending BizCash is for members. Nothing was sent.",
  tipSenderTest: "Test accounts cannot send tips. Nothing was sent.",
  tipNotAvailable: "This live is not available. Nothing was sent.",
  tipEnded: "This live has ended. Nothing was sent.",
  tipSelf: "You cannot tip your own live. Nothing was sent.",
  tipBalance: "You do not have that much BizCash. Nothing was sent.",
  tipLimits: "Tips are unavailable just now: a BizCash limit on the server is set wrong. Nothing was sent.",
  tipUnavailable: "Tips on Live are unavailable until a database update (migration 217) is applied. Nothing was sent.",
  tipRefused: "The tip could not be sent. Nothing was sent.",
  // NAMED (Dec 6 2026, MG-B): the pinned product (POST /api/live/:id/product)
  productHost: "Only the host can pin a product.",
  productNotYours: "Pin one of your own active Market listings.",
  // PIFX 2026-12-21: the donation bag on Live. BEFORE: none
  bagHost: "Only the host can show the donation bag.",
  bagPaid: "The donation bag on Live is part of the BizForce membership.",
  bagOnOff: "Say on or off.",
  // BAG 2026-12-28: BizCash meant for the bag. BEFORE: none
  bagUsdOnly: "The support bag takes real USD only. To send BizCash, use the tip button. Nothing was sent."
});

/* The reasons bfc_tip_live and bfc_transfer raise before the colon (215b's, with live_not_found for post_not_found). */
const REFUSAL_STATUS = Object.freeze({
  invalid_amount: 400, over_per_transfer_max: 400, over_daily_cap: 400, new_account_hold: 403, limits_invalid: 503,
  unknown_sender: 400, sender_test_account: 403, live_not_found: 404, self_tip: 400, recipient_test_account: 409,
  sender_not_member: 402, recipient_not_member: 409
});

function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function msOf(deps) { return Date.parse(nowOf(deps)); }
function fail(status, error, reason, extra) { return { status: status, body: Object.assign({ error: error, reason: reason }, extra || {}) }; }
function goldText(n) { return "Tipped " + Number(n).toLocaleString("en-US") + " BFC"; }
function tipNotice(name, n) { return name + " tipped you " + Number(n).toLocaleString("en-US") + " BFC."; }

/* ══ the hub: every room of this process ══ */
function newHub(opts) {
  opts = opts || {};
  return { rooms: new Map(), seq: Date.now(), bytes: { month: null, pending: 0 }, timers: opts.timers !== false, alerted: {} };
}

/* ══ errors: migration 217 not applied ══ */
function missingSchema(err) {
  if (!err) return false;
  var code = err.code || "", text = String(err.message || err);
  return code === "PGRST205" || code === "42P01" || code === "PGRST204" || code === "42703" ||
    /live_comments|live_comment_mutes|live_tips|comment_bytes/.test(text) && /schema cache|does not exist|Could not find/i.test(text);
}
async function alertOnce(deps, hub, key, what) {
  if (hub.alerted[key]) return;
  hub.alerted[key] = true;
  if (deps.alerts && deps.alerts.raise) { try { await deps.alerts.raise(key, { what: what }); } catch (e) { /* never throws */ } }
}
async function run(deps, hub, fn) {
  if (!L.enabled(deps.env)) return { status: 404, body: { error: L.MESSAGES.off } };
  try { return await fn(); } catch (err) {
    if (missingSchema(err) || L.missingSchema(err)) {
      await alertOnce(deps, hub, ALERT_KEY, "BizForce Live comments are switched on with Live but migration 217 is not applied (" + (err.code || "") + "). Live works; comments and Tip are not shown.");
      return fail(503, MESSAGES.notReady, "not_ready");
    }
    throw err;
  }
}

/* ══ a live as this person may see it ══ */
async function loadStream(deps, id) {
  if (!SF.isUuid(id)) return null;
  var r = await deps.sb.from("live_streams").select("id, host_id, title, state, ended_by").eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
/* { s, ctx } or a refusal. opts.live: it must still be live. */
async function access(deps, userId, id, opts) {
  opts = opts || {};
  var s = await loadStream(deps, id);
  if (!s) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  var ctx = await P.viewerContext(deps, userId);
  if (opts.blockedWords && s.host_id !== userId && ctx.blocked.has(s.host_id)) return { refusal: fail(403, MESSAGES.cannot, "blocked") };
  if (!(await L.canWatch(deps, ctx, s))) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  if (opts.live && s.state !== "live") return { refusal: fail(410, MESSAGES.ended, "ended", { ended: true, by: s.ended_by }) };
  return { s: s, ctx: ctx };
}
async function isTest(deps, userId) { return typeof deps.isTest === "function" ? (await deps.isTest(userId)) === true : false; }
async function tierOf(deps, userId) { return deps.tierOf ? deps.tierOf(userId) : "member"; }

/* ══ rooms ══ */
function nextId(hub) { hub.seq = Math.max(hub.seq + 1, Date.now()); return hub.seq; }
/* The room of a live: its per-live mutes and its last comments, read once from the database. */
async function room(deps, hub, s) {
  var r = hub.rooms.get(s.id);
  if (r) return r;
  var m = await deps.sb.from("live_comment_mutes").select("user_id").eq("stream_id", s.id).limit(5000);
  if (m.error) throw m.error;
  var c = await deps.sb.from("live_comments").select("id, user_id, kind, text, amount, created_at").eq("stream_id", s.id).order("created_at", { ascending: false }).limit(RESET_COMMENTS);
  if (c.error) throw c.error;
  if (hub.rooms.get(s.id)) return hub.rooms.get(s.id);
  r = { id: s.id, hostId: s.host_id, mutes: new Set((m.data || []).map(function (x) { return x.user_id; })), ring: [], clients: new Set(), rate: new Map(),
    timer: null, lastWatching: 0, watching: null, product: null, bag: null, bagAngle: null };   // PIFX 2026-12-21: + bag and bagAngle (memory, like product). BEFORE: without   // NAMED (Dec 6 2026, MG-B): + product, the pinned listing (memory only)
  var rows = (c.data || []).slice().reverse();
  var people = await P.peopleById(deps.sb, rows.map(function (x) { return x.user_id; }));
  rows.forEach(function (x) { r.ring.push({ id: nextId(hub), type: x.kind === "tip" ? "tip" : "comment", from: x.user_id, data: commentData(x, people[x.user_id], s.host_id) }); });
  hub.rooms.set(s.id, r);
  return r;
}
function person(p, id) { p = p || {}; return { id: id, name: p.name || "A member", avatar_url: p.avatar_url || null }; }
function commentData(row, who, hostId) {
  return { cid: row.id, kind: row.kind === "tip" ? "tip" : "comment", text: row.text, amount: row.amount || null, user: person(who, row.user_id),
    host: row.user_id === hostId, at: row.created_at };
}
/* Who an event goes to, and whether it skips the throttle. */
function wants(client, ev) {
  if (ev.only && ev.only !== client.user) return false;
  if (ev.hostOnly && !client.host) return false;
  // NAMED (Dec 12 2026, LG): a gift (lib/liveGifts.js) is left out for a viewer who blocked or hid its sender, as a tip is.
  // BEFORE: (ev.type === "comment" || ev.type === "tip")
  if ((ev.type === "comment" || ev.type === "tip" || ev.type === "gift" || ev.type === "usd" /* SNH 2026-12-25: a confirmed USD gift's line. BEFORE: the three before it */ || ev.type === "usd_gift" /* GIFT 2026-12-28: a confirmed animated gift. BEFORE: the others */) && !client.host && ev.from !== client.user && (client.blocked.has(ev.from) || client.hidden.has(ev.from))) return false;
  return true;
}
function urgent(client, ev) {
  return client.host || ev.type !== "comment" || ev.from === client.user || (ev.data && ev.data.host === true);
}
/* An event to everyone it is for: kept for resuming, queued for each stream. */
function publish(hub, r, ev) {
  ev.id = nextId(hub);
  r.ring.push(ev);
  if (r.ring.length > RING) r.ring.splice(0, r.ring.length - RING);
  r.clients.forEach(function (client) { if (wants(client, ev)) enqueue(client, ev); });
  return ev;
}
/* NAMED (Dec 14 2026, MGC): an event for one person that is never kept for resuming (a guest's WebRTC set-up, lib/liveGuests.js):
   queued now for that person's open streams only, with the last kept id so a resume still finds its place. BEFORE: none. */
function direct(hub, r, ev) {
  ev.id = r.ring.length ? r.ring[r.ring.length - 1].id : 0;
  r.clients.forEach(function (client) { if (wants(client, ev)) client.now.push(ev); });
  return ev;
}
function enqueue(client, ev) {
  if (urgent(client, ev)) client.now.push(ev);
  else { client.later.push(ev); if (client.later.length > BACKLOG) { client.dropped += client.later.length - BACKLOG; client.later.splice(0, client.later.length - BACKLOG); } }
}
function count(hub, client, text) { var n = Buffer.byteLength(text, "utf8"); if (!client.test) hub.bytes.pending += n; client.sent += n; return n; }
function write(hub, client, text) {
  if (client.closed) return;
  try { client.res.write(text); count(hub, client, text); if (client.res.flush) client.res.flush(); } catch (e) { client.closed = true; }
}
/* One batch: everything urgent, and at most one other comment (4 a second at a batch every 250 ms). */
function flushClient(hub, client) {
  var out = client.now.splice(0);
  var n = client.host ? client.later.length : PER_BATCH;
  out = out.concat(client.later.splice(0, n));
  if (!out.length) return;
  out.sort(function (a, b) { return a.id - b.id; });
  client.batches++;
  client.delivered += out.length;
  write(hub, client, "id: " + out[out.length - 1].id + "\nevent: batch\ndata: " + JSON.stringify(out.map(wire)) + "\n\n");
}
function wire(ev) { return { id: ev.id, type: ev.type, data: ev.data }; }
function tick(deps, hub, r) {
  r.clients.forEach(function (client) { flushClient(hub, client); });
  var host = Array.from(r.clients).find(function (c) { return c.host; });
  if (host && msOf(deps) - r.lastWatching > WATCHING_MS && !r.watchBusy) {
    r.lastWatching = msOf(deps); r.watchBusy = true;
    L.watchingOf(deps, r.id).then(function (n) {
      r.watchBusy = false;
      if (n !== r.watching) { r.watching = n; publish(hub, r, { type: "watching", hostOnly: true, data: { watching: n } }); }
    }).catch(function () { r.watchBusy = false; });
  }
}
function startTimer(deps, hub, r) {
  if (!hub.timers || r.timer) return;
  r.timer = setInterval(function () { tick(deps, hub, r); }, BATCH_MS);
  if (r.timer.unref) r.timer.unref();
}
function stopTimer(r) { if (r.timer && !r.clients.size) { clearInterval(r.timer); r.timer = null; } }

/* ══ GET /api/live/:id/events ══ Server-Sent Events. Answers { status, body } for a refusal, or null once the stream is open. */
async function openEvents(deps, hub, userId, id, lastEventId, req, res) {
  return run(deps, hub, async function () {
    var a = await access(deps, userId, id);
    if (a.refusal) return a.refusal;
    var s = a.s;
    if (s.state !== "live") return fail(410, MESSAGES.ended, "ended", { ended: true, by: s.ended_by });
    var r = await room(deps, hub, s);
    var host = s.host_id === userId;
    var viewers = Array.from(r.clients).filter(function (c) { return !c.host; }).length;
    if (!host && viewers >= MAX_STREAMS) return fail(429, "Too many event streams on this live.", "poll", { poll_ms: POLL_MS });
    var flags = await flagsFor(deps, userId, s, r);
    var client = { res: res, user: userId, host: host, test: await isTest(deps, userId), blocked: a.ctx.blocked, hidden: host ? new Set() : a.ctx.muted,
      now: [], later: [], dropped: 0, sent: 0, batches: 0, delivered: 0, closed: false, opened: msOf(deps) };
    res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-transform", "Connection": "keep-alive", "X-Accel-Buffering": "no" });
    if (res.flushHeaders) res.flushHeaders();
    r.clients.add(client);
    // NAMED (Dec 14 2026, MGC): Live guests (lib/liveGuests.js): a dropped guest who is back is on again, and hello carries who is on
    // screen, the layout and this person's own guest state. BEFORE: none
    var G = hub.guestHooks;
    if (G) { try { await G.opened(deps, hub, r, client); } catch (e) { /* guests never stop the stream */ } }
    // resume: everything after the last id seen, when this live still holds it; otherwise the last comments again
    var last = Number(lastEventId);
    var resumable = Number.isFinite(last) && last > 0 && r.ring.length && last >= r.ring[0].id - 1 && last <= r.ring[r.ring.length - 1].id;
    var hello = Object.assign({ live: s.id, you: userId, resumed: !!resumable, product: r.product, bag: r.bag }, flags);   // PIFX 2026-12-21: + bag. BEFORE: without   // NAMED (Dec 6 2026, MG-B): + product, for late joiners
    if (G) { var gh = G.hello(r, userId, host); if (gh) hello.guests = gh; }   // NAMED (Dec 14 2026, MGC)
    if (!resumable) hello.comments = r.ring.filter(function (ev) { return (ev.type === "comment" || ev.type === "tip") && wants(client, ev); }).slice(-RESET_COMMENTS).map(wire);
    write(hub, client, "id: " + (r.ring.length ? r.ring[r.ring.length - 1].id : 0) + "\nevent: hello\ndata: " + JSON.stringify(hello) + "\n\n");
    if (resumable) r.ring.forEach(function (ev) { if (ev.id > last && wants(client, ev) && !ev.gone) client.now.push(ev); });
    startTimer(deps, hub, r);
    function close() {
      if (client.closed && !r.clients.has(client)) return;
      client.closed = true; r.clients.delete(client);
      clearInterval(client.hb); clearTimeout(client.bye); stopTimer(r);
      // NAMED (Dec 14 2026, MGC): a guest whose last stream closed is marked dropped and keeps the seat for 30 s. BEFORE: none
      if (G) G.closed(deps, hub, r, client).catch(function (e) { console.error("[liveRoom] guest drop:", (e && e.message) || e); });
    }
    if (hub.timers) {
      client.hb = setInterval(function () { write(hub, client, ": hb\n\n"); }, HEARTBEAT_MS);
      client.bye = setTimeout(function () { flushClient(hub, client); write(hub, client, "event: bye\ndata: {}\n\n"); try { res.end(); } catch (e) { /* gone */ } close(); }, STREAM_MS);
      if (client.hb.unref) client.hb.unref();
      if (client.bye.unref) client.bye.unref();
    }
    client.close = close;
    if (req && req.on) req.on("close", close);
    if (res.on) res.on("close", close);
    return null;
  });
}
/* What the page may show this person: the comment box, Tip, and whether they are muted on this live. */
async function flagsFor(deps, userId, s, r) {
  var mine = s.host_id === userId;
  var canTip = false;
  if (!mine && (await tierOf(deps, userId)) === "member" && !(await isTest(deps, userId))) {
    try { canTip = (await tierOf(deps, s.host_id)) === "member" && !(await isTest(deps, s.host_id)); } catch (e) { canTip = false; }
  }
  var flags = { host_id: s.host_id, mine: mine, can_comment: true, can_tip: canTip, muted: r.mutes.has(userId) };
  if (require("./usdClaims").enabled(deps.env)) flags.usd_confirm = true;   // SNH 2026-12-25: only while ENABLE_USD_CONFIRM is "true". BEFORE: the five fields only
  if (require("./liveGiftClaims").enabled(deps.env)) flags.usd_gifts = true;   // GIFT 2026-12-28: only while ENABLE_LIVE_GIFTS is "true". BEFORE: the fields above only
  if (require("./sounds").enabled(deps.env)) { flags.sounds = true; flags.music = r.music || null; }   // MUSIC 2026-12-31: the host's music and its credit, only while ENABLE_SOUNDS is on. BEFORE: the fields above only
  return flags;
}

/* ══ GET /api/live/:id/comments?after=<id> ══ the polling fallback (past 500 event streams): every 3 seconds, at most 12 comments. */
async function poll(deps, hub, userId, id, after) {
  return run(deps, hub, async function () {
    var a = await access(deps, userId, id);
    if (a.refusal) return a.refusal;
    var s = a.s;
    if (s.state !== "live") return { status: 200, body: { ended: true, by: s.ended_by, events: [], poll_ms: POLL_MS } };
    var r = await room(deps, hub, s);
    var client = { user: userId, host: s.host_id === userId, blocked: a.ctx.blocked, hidden: a.ctx.muted, test: await isTest(deps, userId), sent: 0 };
    var from = Number(after);
    var list = r.ring.filter(function (ev) { return wants(client, ev) && !ev.gone && (!Number.isFinite(from) || ev.id > from); });
    if (!Number.isFinite(from) || !(from >= (r.ring.length ? r.ring[0].id - 1 : 0))) list = list.filter(function (ev) { return ev.type === "comment" || ev.type === "tip"; }).slice(-RESET_COMMENTS);
    var normal = 0, cap = VIEWER_PER_SECOND * POLL_MS / 1000;
    var out = list.slice().reverse().filter(function (ev) { if (urgent(client, ev)) return true; normal++; return normal <= cap; }).reverse();
    // NAMED (Dec 6 2026, MG-B): + product, the pinned listing (or null)
    var body = { events: out.map(wire), last_id: r.ring.length ? r.ring[r.ring.length - 1].id : 0, poll_ms: POLL_MS, flags: await flagsFor(deps, userId, s, r), product: r.product, bag: r.bag };   // PIFX 2026-12-21: + bag. BEFORE: without
    count(hub, client, JSON.stringify(body));
    return { status: 200, body: body };
  });
}

/* ══ POST /api/live/:id/comments { text } ══ */
function readText(raw) {
  if (typeof raw !== "string") return { error: MESSAGES.empty, reason: "empty" };
  var text = raw.replace(/[\r\n\t]+/g, " ").trim();
  if (!text) return { error: MESSAGES.empty, reason: "empty" };
  if (Array.from(text).length > COMMENT_MAX) return { error: MESSAGES.long, reason: "too_long" };
  return { text: text };
}
/* 1 a second and 5 per 10 seconds, per person on a live; only accepted comments count. */
function rateOk(r, userId, at) {
  var list = (r.rate.get(userId) || []).filter(function (t) { return at - t < RATE_WINDOW_MS; });
  r.rate.set(userId, list);
  if (list.length && at - list[list.length - 1] < RATE_GAP_MS) return false;
  return list.length < RATE_PER_WINDOW;
}
async function postComment(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var a = await access(deps, userId, id, { live: true, blockedWords: true });
    if (a.refusal) return a.refusal;
    var s = a.s;
    var v = readText(body && body.text);
    if (v.error) return fail(400, v.error, v.reason, { field: "text" });
    var r = await room(deps, hub, s);
    if (r.mutes.has(userId)) return fail(403, MESSAGES.cannot, "muted");
    var at = msOf(deps);
    if (!rateOk(r, userId, at)) return fail(429, MESSAGES.slow, "slow");
    if (HT.adultText([v.text])) return fail(400, MESSAGES.adult, "adult", { field: "text" });
    r.rate.get(userId).push(at);
    var ins = await deps.sb.from("live_comments").insert({ stream_id: s.id, user_id: userId, kind: "comment", text: v.text, created_at: nowOf(deps) })
      .select("id, user_id, kind, text, amount, created_at").single();
    if (ins.error) throw ins.error;
    var people = await P.peopleById(deps.sb, [userId]);
    var ev = publish(hub, r, { type: "comment", from: userId, data: commentData(ins.data, people[userId], s.host_id) });
    return { status: 201, body: { comment: wire(ev) } };
  });
}

/* ══ DELETE /api/live/:id/comments/:cid ══ the host's Delete comment: gone for everyone. */
async function deleteComment(deps, hub, userId, id, cid) {
  return run(deps, hub, async function () {
    var s = await loadStream(deps, id);
    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound, "not_found");
    if (!SF.isUuid(cid)) return fail(404, MESSAGES.noComment, "no_comment");
    var d = await deps.sb.from("live_comments").delete().eq("id", cid).eq("stream_id", s.id).select("id");
    if (d.error) throw d.error;
    if (!(d.data || []).length) return fail(404, MESSAGES.noComment, "no_comment");
    var r = s.state === "live" ? await room(deps, hub, s) : hub.rooms.get(s.id);
    if (r) {
      r.ring.forEach(function (ev) { if (ev.data && ev.data.cid === cid) ev.gone = true; });
      r.clients.forEach(function (c) { c.later = c.later.filter(function (ev) { return !(ev.data && ev.data.cid === cid); }); });
      publish(hub, r, { type: "deleted", data: { cid: cid } });
    }
    return { status: 200, body: { deleted: cid } };
  });
}

/* ══ POST /api/live/:id/mute { user_id } ══ the host's Mute this person, on this live only. */
async function mute(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var s = await loadStream(deps, id);
    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound, "not_found");
    if (s.state !== "live") return fail(410, MESSAGES.ended, "ended", { ended: true });
    var who = body && body.user_id;
    if (!SF.isUuid(who)) return fail(404, MESSAGES.noMember, "no_member");
    if (who === userId) return fail(400, MESSAGES.muteSelf, "self");
    var up = await deps.sb.from("live_comment_mutes").upsert({ stream_id: s.id, user_id: who, created_at: nowOf(deps) }, { onConflict: "stream_id,user_id", ignoreDuplicates: true });
    if (up.error) throw up.error;
    var r = await room(deps, hub, s);
    if (!r.mutes.has(who)) { r.mutes.add(who); publish(hub, r, { type: "muted", only: who, data: { muted: true, message: MESSAGES.cannot } }); }
    return { status: 201, body: { muted: who } };
  });
}

/* ══ NAMED (Dec 6 2026, MG-B): POST /api/live/:id/product { listing_id } ══ the host pins one of their own active Market listings
   (status 'active', a BizCash price, not hidden by moderation), or unpins with listing_id null. One at a time: a new pin replaces the
   last. It is held in the room (memory, like the rest of the room) and reaches every viewer on the event stream at once; late joiners
   get it in hello and in GET /comments. Viewers' Buy uses the Market's own POST /api/marketplace/listings/:id/buy. */
const PRODUCT_COLUMNS = "id, slug, seller_id, title, price_bfc, status, media, is_digital, listing_kind, local_pickup, category, category_slug";
/* A copy of lib/homeTabs.js firstPhoto (not exported there): the first https photo of a listing. */
function firstPhoto(media) {
  var m = Array.isArray(media) ? media : [];
  for (var i = 0; i < m.length; i++) if (m[i] && typeof m[i].url === "string" && /^https:\/\//.test(m[i].url)) return m[i].url;
  return null;
}
function productData(row, seller) {
  return { id: row.id, title: row.title || "", price_bfc: Number(row.price_bfc) || 0, photo: firstPhoto(row.media), link: "/listing/" + (row.slug || row.id),
    seller: person(seller, row.seller_id), is_digital: row.is_digital === true, listing_kind: row.listing_kind || null, local_pickup: row.local_pickup === true,
    category: row.category || null, category_slug: row.category_slug || null };
}
async function product(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var s = await loadStream(deps, id);
    if (!s) return fail(404, MESSAGES.notFound, "not_found");
    if (s.host_id !== userId) return fail(403, MESSAGES.productHost, "not_host");
    if (s.state !== "live") return fail(410, MESSAGES.ended, "ended", { ended: true });
    var want = body ? body.listing_id : undefined;
    var r = await room(deps, hub, s);
    if (want === null) {
      if (r.product) { r.product = null; publish(hub, r, { type: "product", data: { product: null } }); }
      return { status: 200, body: { product: null } };
    }
    if (!SF.isUuid(want)) return fail(400, MESSAGES.productNotYours, "bad_listing", { field: "listing_id" });
    var l = await deps.sb.from("marketplace_listings").select(PRODUCT_COLUMNS).eq("id", want).maybeSingle();
    if (l.error) throw l.error;
    var row = l.data;
    if (!row || row.seller_id !== userId || row.status !== "active" || !(Number(row.price_bfc) > 0)) return fail(409, MESSAGES.productNotYours, "not_yours");
    if ((await SF.hiddenAmong(deps.sb, "listing", [row.id])).has(row.id)) return fail(409, MESSAGES.productNotYours, "not_yours");
    var people = await P.peopleById(deps.sb, [userId]);
    var data = productData(row, people[userId]);
    if (!r.product || r.product.id !== data.id) { r.product = data; publish(hub, r, { type: "product", data: { product: data } }); }
    return { status: 200, body: { product: r.product } };
  });
}

/* ══ PIFX 2026-12-21: POST /api/live/:id/bag { on } ══ the host (a paid member) shows or hides their donation bag. Its angle
   (front, left or right) is picked at random once per Live and is the same for everyone in it, late joiners too (hello and
   GET /comments carry it). Held in the room's memory, like the pinned product, and written to live_streams (bag_on,
   bag_angle, migration 232) when that exists. BEFORE: none */
var BAG_ANGLES = ["front", "left", "right"];
async function bag(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    var s = await loadStream(deps, id);
    if (!s) return fail(404, MESSAGES.notFound, "not_found");
    if (s.host_id !== userId) return fail(403, MESSAGES.bagHost, "not_host");
    if (s.state !== "live") return fail(410, MESSAGES.ended, "ended", { ended: true });
    if (!body || typeof body.on !== "boolean") return fail(400, MESSAGES.bagOnOff, "bad_bag", { field: "on" });
    if (body.on && (await tierOf(deps, userId)) !== "member") return fail(403, MESSAGES.bagPaid, "not_paid");
    var r = await room(deps, hub, s);
    if (!r.bagAngle) r.bagAngle = BAG_ANGLES.indexOf(s.bag_angle) !== -1 ? s.bag_angle : BAG_ANGLES[typeof deps.randomInt === "function" ? deps.randomInt(3) : require("crypto").randomInt(3)];
    var was = r.bag;
    r.bag = { on: body.on, angle: r.bagAngle };
    try { await deps.sb.from("live_streams").update({ bag_on: body.on, bag_angle: r.bagAngle }).eq("id", s.id); } catch (e) { /* memory holds it */ }
    if (!was || was.on !== r.bag.on) publish(hub, r, { type: "bag", data: { bag: r.bag } });
    return { status: 200, body: { bag: r.bag } };
  });
}

/* ══ MUSIC 2026-12-31: POST /api/live/:id/music { sound_id } ══ the host (a member) plays a BizForce Sound on their Live, or stops it (null).
   Every viewer is told which, for the credit line; the sound itself is mixed into the Live's own audio on the host's device
   (scripts/bf-live.js). Held in the room's memory, like the pinned product, so it ends with the Live. BEFORE: none */
async function music(deps, hub, userId, id, body) {
  var S = require("./sounds");
  return run(deps, hub, async function () {
    if (!S.enabled(deps.env)) return fail(404, S.MESSAGES.off, "sounds_off");
    var s = await loadStream(deps, id);
    if (!s) return fail(404, MESSAGES.notFound, "not_found");
    if (s.host_id !== userId) return fail(403, S.MESSAGES.liveHost, "not_host");
    if (s.state !== "live") return fail(410, MESSAGES.ended, "ended", { ended: true });
    var want = body ? body.sound_id : undefined, r = await room(deps, hub, s);
    if (want === null) { setMusic(hub, r, null); return { status: 200, body: { music: null } }; }
    if ((await tierOf(deps, userId)) !== "member") return fail(403, S.MESSAGES.liveMembers, "members_only");
    var got = await S.forLive(deps, want);
    if (!got.now) return got;
    setMusic(hub, r, got.now);
    return { status: 200, body: { music: r.music } };
  });
}
function setMusic(hub, r, now) {
  var was = r.music || null;
  r.music = now;
  if ((was && was.id) !== (now && now.id)) publish(hub, r, { type: "music", data: { music: now } });
}
/* A sound removed for a copyright notice stops on every Live that plays it (lib/sounds.js onGone). */
function musicGone(hub, soundId) { hub.rooms.forEach(function (r) { if (r.music && r.music.id === soundId) setMusic(hub, r, null); }); }

/* ══ POST /api/live/:id/comments/:cid/report { reason, detail } ══ the comment's words are copied into the report. */
async function report(deps, hub, userId, id, cid, body) {
  return run(deps, hub, async function () {
    var a = await access(deps, userId, id);
    if (a.refusal) return a.refusal;
    var s = a.s;
    body = body || {};
    if (SF.REASONS.indexOf(body.reason) === -1) return fail(400, SF.MESSAGES.badReason, "bad_reason", { field: "reason" });
    var extra = typeof body.detail === "string" ? body.detail.trim() : "";
    if (!SF.isUuid(cid)) return fail(404, MESSAGES.noComment, "no_comment");
    var c = await deps.sb.from("live_comments").select("id, user_id, kind, text, created_at").eq("id", cid).eq("stream_id", s.id).maybeSingle();
    if (c.error) throw c.error;
    if (!c.data) return fail(404, MESSAGES.noComment, "no_comment");
    if (c.data.user_id === userId) return fail(400, SF.MESSAGES.ownItem, "own");
    var name = await P.nameOf(deps, c.data.user_id);
    var detail = ("Live comment by " + name + " (" + c.data.user_id + ") at " + c.data.created_at + ": \"" + c.data.text + "\"" + (extra ? "\n\n" + extra : "")).slice(0, SF.DETAIL_MAX);
    var ins = await deps.sb.from("content_reports").insert({ reporter_id: userId, object_type: "live", object_id: s.id, owner_id: c.data.user_id, reason: body.reason,
      detail: detail, status: "open", created_at: nowOf(deps) }).select("id").single();
    if (ins.error) {
      if (ins.error.code === "23505") return fail(409, SF.MESSAGES.already, "already_reported");
      throw ins.error;
    }
    await SF.raiseQueue(deps.sb, { object_type: "live", object_id: s.id, owner_id: s.host_id, source: "report", priority: SF.priorityFor(body.reason), reports: 1 }, nowOf(deps));
    return { status: 201, body: { reported: true, message: SF.MESSAGES.reported, id: ins.data && ins.data.id } };
  });
}

/* ══ POST /api/live/:id/tip { amount } ══ CF1's rules, through bfc_tip_live (217e); then the gold line to everyone. */
function readAmount(raw) {
  var n = typeof raw === "number" ? raw : (typeof raw === "string" && /^\s*\d{1,7}\s*$/.test(raw) ? Number(raw) : NaN);
  return Number.isInteger(n) && n >= TIP_MIN && n <= TIP_MAX ? n : null;
}
function rpcMissing(error) {
  var e = error || {};
  return e.code === "PGRST202" || e.code === "42883" || /could not find the function/i.test(String(e.message || ""));
}
async function tip(deps, hub, userId, id, body) {
  return run(deps, hub, async function () {
    /* BAG 2026-12-28: BizCash that names the support bag as its target is refused before anything is read or moved. The tip button names
       no target ({ amount } only) and goes on as before. BEFORE: a target was never read. */
    if (body && (body.target === "bag" || body.target === "live_bag")) return fail(400, MESSAGES.bagUsdOnly, "bag_usd_only", { field: "target" });
    var amount = readAmount(body && body.amount);
    if (amount === null) return fail(400, MESSAGES.tipAmount, "invalid_amount", { field: "amount" });
    if ((await tierOf(deps, userId)) !== "member") return { status: 403, body: { error: MESSAGES.tipMembersOnly, reason: "members_only", members_panel: deps.membersPanel ? deps.membersPanel() : null } };
    if (await isTest(deps, userId)) return fail(403, MESSAGES.tipSenderTest, "sender_test_account");
    var a = await access(deps, userId, id);
    if (a.refusal) return fail(404, MESSAGES.tipNotAvailable, "not_available");
    var s = a.s;
    if (s.state !== "live") return fail(410, MESSAGES.tipEnded, "ended", { ended: true });
    if (s.host_id === userId) return fail(400, MESSAGES.tipSelf, "self_tip");
    var M = require("./membership");
    if (await isTest(deps, s.host_id)) return { status: 409, body: M.recipientTestBody("support") };
    if ((await tierOf(deps, s.host_id)) !== "member") return { status: 409, body: M.recipientFreeBody("support") };
    var EV = require("./emailVerification");
    if (!(await EV.verifiedById(deps.sb, s.host_id))) return { status: 409, body: EV.recipientUnverifiedBody("receive_bizcash") };
    var limits = require("./bfcTransferLimits").bfcTransferLimits(deps.env || process.env);
    if (limits.error) { console.error("[POST /api/live/:id/tip] " + limits.error + " - nothing was sent."); return fail(503, MESSAGES.tipLimits, "limits_invalid"); }
    var rpc = await deps.sb.rpc("bfc_tip_live", { p_from: userId, p_stream: s.id, p_amount: amount,
      p_max_per_tip: Math.min(TIP_MAX, limits.max), p_daily_cap: limits.dailyCap, p_hold_days: limits.holdDays });
    if (rpc.error) {
      var message = String(rpc.error.message || "");
      if (rpcMissing(rpc.error)) {
        await alertOnce(deps, hub, TIP_ALERT_KEY, "Tips on Live are refused: migration 217 (live_tips, bfc_tip_live) has not been applied.");
        return fail(503, MESSAGES.tipUnavailable, "migration_217_not_applied");
      }
      if (/insufficient balance|sender wallet not found/i.test(message)) return fail(400, MESSAGES.tipBalance, "insufficient_balance");
      var reason = message.split(":")[0].trim();
      if (Object.prototype.hasOwnProperty.call(REFUSAL_STATUS, reason)) {
        var sentence = message.slice(reason.length + 1).trim();
        return fail(REFUSAL_STATUS[reason], sentence.charAt(0).toUpperCase() + sentence.slice(1) + ". Nothing was sent.", reason);
      }
      console.error("[POST /api/live/:id/tip] bfc_tip_live refused: " + message);
      return fail(400, MESSAGES.tipRefused, "refused");
    }
    var balance = Number(Array.isArray(rpc.data) ? rpc.data[0] : rpc.data);
    var who = "A member";
    try { who = await P.nameOf(deps, userId); } catch (e) { /* "A member" */ }
    // the host is told; a notice that cannot be written never undoes the tip (tips are final)
    var row = { user_id: s.host_id, type: "live_tip", title: "A tip", message: tipNotice(who, amount), read: false, actor_id: userId,
      object_type: null, object_id: null, link: "/home.html?live=" + s.id, created_at: nowOf(deps) };
    try {
      var n = await deps.sb.from("notifications").insert(row);
      if (n && n.error) console.warn("[liveRoom] the tip notice could not be written (" + (n.error.code || "error") + "); the tip stands.");
      else if (typeof deps.push === "function") { try { await deps.push(s.host_id, { title: row.title, body: row.message, url: row.link }); } catch (e) { /* the notice stands */ } }
    } catch (e) { console.warn("[liveRoom] the tip notice could not be written; the tip stands."); }
    // the gold line, to everyone watching (a line that cannot be kept is still sent)
    var line = { id: null, user_id: userId, kind: "tip", text: goldText(amount), amount: amount, created_at: nowOf(deps) };
    try {
      var c = await deps.sb.from("live_comments").insert({ stream_id: s.id, user_id: userId, kind: "tip", text: line.text, amount: amount, created_at: line.created_at }).select("id").single();
      if (!c.error && c.data) line.id = c.data.id;
    } catch (e) { /* sent all the same */ }
    try {
      var r = await room(deps, hub, s);
      publish(hub, r, { type: "tip", from: userId, data: commentData(line, { name: who }, s.host_id) });
    } catch (e) { /* the tip stands */ }
    return { status: 200, body: { sent: amount, to: "the host", balance: Number.isFinite(balance) ? balance : null, gold: goldText(amount),
      message: "Sent " + amount.toLocaleString("en-US") + " BFC." } };
  });
}

/* ══ the end ══ every stream gets "ended", the room closes, and the live's comments are deleted. */
async function ended(deps, hub, row) {
  var r = hub.rooms.get(row.id);
  if (r) {
    publish(hub, r, { type: "ended", data: { ended: true, by: row.ended_by } });
    r.clients.forEach(function (c) { flushClient(hub, c); write(hub, c, "event: bye\ndata: {}\n\n"); try { c.res.end(); } catch (e) { /* gone */ } if (c.close) c.close(); });
    if (r.timer) { clearInterval(r.timer); r.timer = null; }
    hub.rooms.delete(row.id);
  }
  // NAMED (Dec 14 2026, MGC): every open guest row of the live is ended (lib/liveGuests.js); a failure there never stops the end. BEFORE: none
  if (hub.guestHooks) { try { await hub.guestHooks.ended(deps, hub, row); } catch (e) { console.error("[liveRoom] guests at the end:", (e && e.message) || e); } }
  var d = await deps.sb.from("live_comments").delete().eq("stream_id", row.id).select("id");
  if (d.error) { if (missingSchema(d.error)) return { deleted: 0, skipped: "not_ready" }; throw d.error; }
  return { deleted: (d.data || []).length };
}
/* The 45-second job: comments left on an ended live are deleted, rooms of lives no longer live are closed, and the bytes are written. */
async function sweep(deps, hub) {
  var out = { comments: 0, rooms: 0 };
  var left = await deps.sb.from("live_comments").select("stream_id").limit(1000);
  if (left.error) { if (missingSchema(left.error)) return { skipped: "not_ready" }; throw left.error; }
  var ids = Array.from(new Set((left.data || []).map(function (x) { return x.stream_id; })));
  var states = {};
  if (ids.length || hub.rooms.size) {
    var all = ids.concat(Array.from(hub.rooms.keys()));
    var st = await deps.sb.from("live_streams").select("id, state, ended_by").in("id", Array.from(new Set(all)));
    if (st.error) throw st.error;
    (st.data || []).forEach(function (s) { states[s.id] = s; });
  }
  for (var id of ids) {
    if (states[id] && states[id].state === "live") continue;
    var d = await deps.sb.from("live_comments").delete().eq("stream_id", id).select("id");
    if (d.error) throw d.error;
    out.comments += (d.data || []).length;
  }
  for (var rid of Array.from(hub.rooms.keys())) {
    if (!states[rid] || states[rid].state !== "live") { await ended(deps, hub, { id: rid, ended_by: states[rid] ? states[rid].ended_by : "lost" }); out.rooms++; }
  }
  out.bytes = await flushBytes(deps, hub);
  // NAMED (Dec 14 2026, MGC): guest rows left open on lives no longer live are ended. BEFORE: none
  if (hub.guestHooks) { try { out.guests = await hub.guestHooks.sweep(deps); } catch (e) { console.error("[liveRoom] guest sweep:", (e && e.message) || e); } }
  return out;
}
/* Adds what was sent since the last flush to live_usage.comment_bytes for this UTC month (only this process writes that column). */
async function flushBytes(deps, hub) {
  var n = Math.round(hub.bytes.pending);
  if (!n) return 0;
  var month = L.monthOf(nowOf(deps));
  var add = await deps.sb.rpc("live_usage_add", { p_month: month, p_class_a: 0, p_class_b: 0 });
  if (add.error) throw add.error;
  var cur = await deps.sb.from("live_usage").select("month, comment_bytes").eq("month", month).maybeSingle();
  if (cur.error) {
    if (missingSchema(cur.error)) { await alertOnce(deps, hub, ALERT_KEY, "BizForce Live comments: live_usage.comment_bytes is missing (migration 217d not applied)."); return 0; }
    throw cur.error;
  }
  var up = await deps.sb.from("live_usage").update({ comment_bytes: (Number(cur.data && cur.data.comment_bytes) || 0) + n }).eq("month", month).select("month");
  if (up.error) throw up.error;
  hub.bytes.pending -= n;
  return n;
}
/* What lib/live.js calls: the end of a live, the job, and the bytes not yet written (Moderation's Live tab). */
function hooks(deps, hub) {
  return {
    ended: function (row) { return ended(deps, hub, row); },
    sweep: function () { return sweep(deps, hub); },
    pendingBytes: function () { return Math.round(hub.bytes.pending); }
  };
}

module.exports = {
  music, musicGone,   // MUSIC 2026-12-31: BEFORE: none
  COMMENT_MAX, RATE_GAP_MS, RATE_WINDOW_MS, RATE_PER_WINDOW, BATCH_MS, VIEWER_PER_SECOND, BACKLOG, HEARTBEAT_MS, STREAM_MS, MAX_STREAMS, POLL_MS, RING, RESET_COMMENTS,
  TIP_MIN, TIP_MAX, MESSAGES, REFUSAL_STATUS, ALERT_KEY,
  direct,   // NAMED (Dec 14 2026, MGC)
  newHub, missingSchema, readText, readAmount, goldText, tipNotice, room, publish, flushClient, tick, openEvents, poll, postComment, deleteComment, mute, report, tip,
  product, productData, firstPhoto, PRODUCT_COLUMNS,   // NAMED (Dec 6 2026, MG-B)
  bag, BAG_ANGLES,   // PIFX 2026-12-21. BEFORE: none
  ended, sweep, flushBytes, hooks
};
