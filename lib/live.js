"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   BIZFORCE LIVE (FL1, Dec 4 2026; LIVE-READ2's design; the owner's eleven
   Live boards). OFF until the owner switches it on: LIVE_ENABLED is exactly
   "true" AND R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY and
   R2_LIVE_BUCKET are all set. While it is off every /api/live route answers
   404 "Live is not switched on" and nothing here touches R2.

   HOW A STREAM MOVES. The host's phone cuts its camera into 1-second pieces
   (fragmented MP4, H.264 720p portrait at 1.2 Mbps and AAC at 96 kbps, a key frame at
   every piece start) and PUTs each one straight to Cloudflare R2 by a link
   this server signs (SigV4, below; no SDK). Keys live/<id>/<seq>.m4s and
   live/<id>/init.mp4, Content-Type video/mp4 signed into the link, links good
   for 2 minutes. The host asks for upload links 10 at a time (the heartbeat);
   a viewer asks for viewing links 60 at a time and reads the pieces straight
   from the R2 endpoint (never a cached domain). BizForce stores no video:
   every piece is deleted when the stream ends (by the host, the owner, the
   monthly limit, or the lost-stream job 45 seconds after the last
   heartbeat), and the bucket's 1-day lifecycle rule on live/ is the backstop.

   THE COUNTER (migration 216, live_usage and live_usage_add). R2's free tier
   is 1,000,000 Class A and 10,000,000 Class B operations a month. Every link
   is counted when it is issued: 1 Class A an upload link, 1.2 Class B a
   viewing link (LIVE-READ2 measured 1.15 reads a piece). At 700,000 A or
   7,000,000 B the owner gets an ops alert; at 800,000 or 8,000,000 no new
   stream starts (LVResting, until the 1st); at 900,000 or 9,000,000 no more
   links are issued and running streams end. The month is the UTC month, so
   the counter starts again on the 1st.

   WHO. Going live: a member (the owner pass counts), not banned, not a test
   account (checks excepted), one stream at a time, a title of at most 80
   characters that passes Home's adult-text rule. Watching: a signed-in
   account; a followers-only stream for its host's followers; never across a
   block either way; a muted host is left out of Live now; a stream hidden by
   moderation is not shown. Reports go to content_reports with object type
   "live" (lib/safety.js).

   Before migration 216 is applied every route answers 503 "Live is not ready
   yet." and raises the ops alert live_schema; nothing crashes.
   deps = { sb, now, env, tierOf, isTest, banned, alerts, fetch, endpoint,
            limits, allowTest, later }.
   ══════════════════════════════════════════════════════════════════════════ */
const crypto = require("crypto");
const P = require("./posts");
const HT = require("./homeTabs");
const SF = require("./safety");

const PIECE_MS = 1000;
// NAMED (Dec 7 2026, MG-BB): the stream is portrait, 720 x 1280, as scripts/bf-live.js sends it. BEFORE: width: 1280, height: 720.
const VIDEO = { codec: "avc1.42001f", width: 720, height: 1280, bitrate: 1200000, framerate: 30 };
const AUDIO = { codec: "mp4a.40.2", sampleRate: 48000, numberOfChannels: 1, bitrate: 96000 };
const UPLOAD_BATCH = 10;
const VIEW_BATCH = 60;
const LINK_SECONDS = 120;
const LOST_SECONDS = 45;
const WATCH_FRESH_SECONDS = 30;
// NAMED (Dec 19 2026, LX, migration 227a): a Live's title is at most 32 characters (the cover's title in the LIVE grid). BEFORE const TITLE_MAX = 80;
const TITLE_MAX = 32;
const CLASS_B_PER_VIEW_LINK = 1.2;
const MAX_SEQ = 86400;
const AHEAD_SECONDS = 20;
const DELETE_PARALLEL = 8;
const LIMITS = { alertA: 700000, alertB: 7000000, restA: 800000, restB: 8000000, stopA: 900000, stopB: 9000000 };
const AUDIENCES = ["public", "followers"];
const CONTENT_TYPE = "video/mp4";
const R2_KEYS = ["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_LIVE_BUCKET"];
const RECONCILE_JOB = "live_reconcile";

const MESSAGES = {
  off: "Live is not switched on",
  notReady: "Live is not ready yet.",
  membersOnly: "Going live is for members.",
  banned: "This account can't go live.",
  testAccount: "Test accounts can't go live.",
  already: "You are already live.",
  titleLong: "The title is at most " + TITLE_MAX + " characters.",
  titleAdult: "That title can't be used on BizForce.",
  badAudience: "Choose Everyone or Followers.",
  notFound: "This live isn't available.",
  ended: "This live has ended.",
  notYours: "This isn't your live.",
  badSeq: "That piece number is not valid.",
  limit: "Live has reached this month's limit.",
  notStarted: "This live has not started yet.",
  // NAMED (Dec 19 2026, LX): a cover that is not one of the host's own photos. BEFORE none
  cover: "Choose a cover from your own photos."
};

/* ── the switch ── */
function enabled(env) {
  env = env || {};
  return env.LIVE_ENABLED === "true" && R2_KEYS.every(function (k) { return typeof env[k] === "string" && env[k].trim() !== ""; });
}
function off() { return { status: 404, body: { error: MESSAGES.off } }; }
function fail(status, error, extra) { return { status: status, body: Object.assign({ error: error }, extra || {}) }; }
function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function isUuid(v) { return SF.isUuid(v); }
function limitsOf(deps) { return Object.assign({}, LIMITS, deps.limits || {}); }

/* ══ SigV4 (AWS Signature Version 4, which R2 speaks), by hand with Node's crypto ══ */
function rfc3986(s) {
  return encodeURIComponent(s).replace(/[!'()*]/g, function (c) { return "%" + c.charCodeAt(0).toString(16).toUpperCase(); });
}
function hmac(key, s) { return crypto.createHmac("sha256", key).update(s, "utf8").digest(); }
function sha256hex(s) { return crypto.createHash("sha256").update(s, "utf8").digest("hex"); }
function signingKey(secret, date, region, service) {
  return hmac(hmac(hmac(hmac("AWS4" + secret, date), region), service), "aws4_request");
}
/* The canonical request, the string to sign and the signature of one request.
   o = { method, path (already encoded), query {k: v} (not yet encoded), headers {lowercase name: value},
         payloadHash, amzDate "YYYYMMDDTHHMMSSZ", region, service, secret, accessKey } */
function signParts(o) {
  var q = o.query || {};
  var cq = Object.keys(q).sort().map(function (k) { return rfc3986(k) + "=" + rfc3986(String(q[k])); }).join("&");
  var names = Object.keys(o.headers).map(function (h) { return h.toLowerCase(); }).sort();
  var hv = {};
  Object.keys(o.headers).forEach(function (h) { hv[h.toLowerCase()] = String(o.headers[h]).trim().replace(/\s+/g, " "); });
  var ch = names.map(function (h) { return h + ":" + hv[h] + "\n"; }).join("");
  var signed = names.join(";");
  var canonical = [o.method, o.path, cq, ch, signed, o.payloadHash].join("\n");
  var date = o.amzDate.slice(0, 8);
  var scope = date + "/" + o.region + "/" + o.service + "/aws4_request";
  var toSign = ["AWS4-HMAC-SHA256", o.amzDate, scope, sha256hex(canonical)].join("\n");
  var signature = crypto.createHmac("sha256", signingKey(o.secret, date, o.region, o.service)).update(toSign, "utf8").digest("hex");
  return { canonical: canonical, toSign: toSign, signature: signature, signedHeaders: signed, scope: scope, query: cq };
}
function amzDateOf(iso) { return new Date(iso).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, ""); }
function encodePath(p) { return p.split("/").map(rfc3986).join("/"); }
/* A presigned URL (query-string auth). o = { method, host, scheme, path (unencoded, starts with /), headers (signed, besides host),
   accessKey, secret, region, service, amzDate, expires } */
function presign(o) {
  var headers = Object.assign({ host: o.host }, o.headers || {});
  var query = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": o.accessKey + "/" + o.amzDate.slice(0, 8) + "/" + o.region + "/" + o.service + "/aws4_request",
    "X-Amz-Date": o.amzDate,
    "X-Amz-Expires": String(o.expires),
    "X-Amz-SignedHeaders": Object.keys(headers).map(function (h) { return h.toLowerCase(); }).sort().join(";")
  };
  var path = encodePath(o.path);
  var s = signParts({ method: o.method, path: path, query: query, headers: headers, payloadHash: "UNSIGNED-PAYLOAD",
    amzDate: o.amzDate, region: o.region, service: o.service, secret: o.secret });
  return (o.scheme || "https") + "://" + o.host + path + "?" + s.query + "&X-Amz-Signature=" + s.signature;
}
/* R2's S3 endpoint for this account (path style: /<bucket>/<key>); deps.endpoint replaces it in checks (the fake R2). */
function r2Of(deps) {
  var env = deps.env || {};
  var ep = deps.endpoint || ("https://" + env.R2_ACCOUNT_ID + ".r2.cloudflarestorage.com");
  var m = /^(https?):\/\/([^/]+)$/.exec(ep);
  return { scheme: m[1], host: m[2], bucket: env.R2_LIVE_BUCKET, accessKey: env.R2_ACCESS_KEY_ID, secret: env.R2_SECRET_ACCESS_KEY };
}
function keyOf(id, seq) { return "live/" + id + "/" + (seq === "init" ? "init.mp4" : seq + ".m4s"); }
function linkFor(deps, method, id, seq) {
  var r = r2Of(deps);
  return presign({ method: method, host: r.host, scheme: r.scheme, path: "/" + r.bucket + "/" + keyOf(id, seq),
    headers: method === "PUT" ? { "content-type": CONTENT_TYPE } : {},
    accessKey: r.accessKey, secret: r.secret, region: "auto", service: "s3", amzDate: amzDateOf(nowOf(deps)), expires: LINK_SECONDS });
}

/* ══ errors: migration 216 not applied ══ */
function missingSchema(err) {
  if (!err) return false;
  var code = err.code || "", text = String(err.message || err);
  return code === "PGRST205" || code === "42P01" || code === "PGRST202" || code === "42883" ||
    /live_streams|live_watch|live_usage/.test(text) && /schema cache|does not exist|Could not find/i.test(text);
}
async function run(deps, fn) {
  if (!enabled(deps.env)) return off();
  try { return await fn(); } catch (err) {
    if (missingSchema(err)) {
      if (deps.alerts && deps.alerts.raise) {
        try { await deps.alerts.raise("live_schema", { what: "BizForce Live is switched on but migration 216 is not applied (" + (err.code || "") + ")." }); } catch (e) { /* never throws */ }
      }
      return fail(503, MESSAGES.notReady, { reason: "not_ready" });
    }
    throw err;
  }
}

/* ══ the counter ══ */
function monthOf(iso) { return String(iso).slice(0, 7) + "-01"; }
function nextMonthOf(iso) {
  var d = new Date(iso); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toISOString().slice(0, 10);
}
async function usageNow(deps) {
  var r = await deps.sb.from("live_usage").select("month, class_a, class_b").eq("month", monthOf(nowOf(deps))).maybeSingle();
  if (r.error) throw r.error;
  return { a: r.data ? Number(r.data.class_a) : 0, b: r.data ? Number(r.data.class_b) : 0 };
}
/* Counts links as they are issued (one atomic call, live_usage_add) and says whether they may be issued. */
async function count(deps, a, b) {
  var r = await deps.sb.rpc("live_usage_add", { p_month: monthOf(nowOf(deps)), p_class_a: a, p_class_b: b });
  if (r.error) throw r.error;
  var row = Array.isArray(r.data) ? r.data[0] : r.data;
  var u = { a: Number(row && row.class_a) || 0, b: Number(row && row.class_b) || 0 };
  var L = limitsOf(deps);
  if ((u.a >= L.alertA || u.b >= L.alertB) && deps.alerts && deps.alerts.raise) {
    try {
      await deps.alerts.raise("live_usage:" + monthOf(nowOf(deps)), { what: "BizForce Live has used " + u.a + " of 1,000,000 uploads (Class A) and " +
        Math.round(u.b) + " of 10,000,000 views (Class B) on R2 this month. New streams stop at 800,000 or 8,000,000; links stop at 900,000 or 9,000,000." });
    } catch (e) { /* never throws */ }
  }
  return { a: u.a, b: u.b, stop: u.a >= L.stopA || u.b >= L.stopB };
}
function resting(deps, u) { var L = limitsOf(deps); return u.a >= L.restA || u.b >= L.restB; }

/* ══ streams ══ */
// NAMED (Dec 19 2026, LX, migration 227a): + cover_url. BEFORE the same list without it
const STREAM_COLUMNS = "id, host_id, title, audience, state, piece_ms, started_at, t0, heartbeat_at, next_seq, last_seq, ended_at, ended_by, peak_viewers, pieces_deleted_at, cover_url";
async function loadStream(deps, id) {
  if (!isUuid(id)) return null;
  var r = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function watchingOf(deps, id) {
  var since = new Date(Date.parse(nowOf(deps)) - WATCH_FRESH_SECONDS * 1000).toISOString();
  var r = await deps.sb.from("live_watch").select("viewer_id").eq("stream_id", id).gt("last_at", since);
  if (r.error) throw r.error;
  return (r.data || []).length;
}
/* May this viewer watch this stream? (blocks either way, followers-only, moderation) */
async function canWatch(deps, ctx, s) {
  if (!s) return false;
  if (s.host_id === ctx.viewer) return true;
  if (ctx.blocked.has(s.host_id)) return false;
  if (s.audience === "followers" && !ctx.following.has(s.host_id)) return false;
  var hidden = await SF.hiddenAmong(deps.sb, "live", [s.id]);
  return !hidden.has(s.id);
}
function validateStart(b) {
  b = b || {};
  var title = b.title === undefined || b.title === null ? "" : b.title;
  if (typeof title !== "string") return { error: MESSAGES.titleLong, field: "title" };
  title = title.trim().replace(/\s+/g, " ");
  if (Array.from(title).length > TITLE_MAX) return { error: MESSAGES.titleLong, field: "title" };
  if (title && HT.adultText([title])) return { error: MESSAGES.titleAdult, field: "title" };
  var audience = b.audience === undefined ? "public" : b.audience;
  if (AUDIENCES.indexOf(audience) === -1) return { error: MESSAGES.badAudience, field: "audience" };
  // NAMED (Dec 19 2026, LX): + cover_media_id, one of the host's own photos (POST /api/posts/photos); none means the profile photo.
  // BEFORE return { title: title || null, audience: audience };
  var cover = b.cover_media_id === undefined || b.cover_media_id === null || b.cover_media_id === "" ? null : b.cover_media_id;
  if (cover !== null && !isUuid(cover)) return { error: MESSAGES.cover, field: "cover_media_id" };
  return { title: title || null, audience: audience, cover_media_id: cover };
}
/* NAMED (Dec 19 2026, LX, migration 227a): the cover's public link: the host's own image in the media library (member_media), never
   a link the page sends. null when no cover was chosen; { error } when the id is not the host's own image. BEFORE none */
async function coverUrl(deps, userId, mediaId) {
  if (!mediaId) return { url: null };
  var r = await deps.sb.from("member_media").select("id, user_id, path, kind").eq("id", mediaId).eq("user_id", userId).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || r.data.user_id !== userId || r.data.kind !== "image") return { error: MESSAGES.cover };
  var url = require("./memberMedia").publicItem(r.data, ((deps.env || {}).SUPABASE_URL) || "").url;
  if (typeof url !== "string" || url.indexOf("https://") !== 0 || url.length > 2000) return { error: MESSAGES.cover };
  return { url: url };
}
async function hostRefusal(deps, userId) {
  if (!deps.allowTest && deps.isTest && await deps.isTest(userId)) return fail(403, MESSAGES.testAccount, { reason: "test_account" });
  if (deps.banned && await deps.banned(userId)) return fail(403, MESSAGES.banned, { reason: "banned" });
  var tier = deps.tierOf ? await deps.tierOf(userId) : "free";
  if (tier !== "member") return fail(403, MESSAGES.membersOnly, { reason: "members_only" });
  return null;
}
function uploadLinks(deps, id, from, n, withInit) {
  var urls = {};
  if (withInit) urls.init = linkFor(deps, "PUT", id, "init");
  for (var k = from; k < from + n; k++) urls[k] = linkFor(deps, "PUT", id, k);
  return urls;
}

/* GET /api/live: Live now, and what this account may do. */
async function liveNow(deps, viewerId) {
  return run(deps, async function () {
    var ctx = await P.viewerContext(deps, viewerId);
    var u = await usageNow(deps);
    var r = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("state", "live").order("started_at", { ascending: false }).limit(100);
    if (r.error) throw r.error;
    var rows = [];
    for (var s of (r.data || [])) {
      if (!s.t0 && s.host_id !== ctx.viewer) continue;
      if (s.host_id !== ctx.viewer && ctx.muted.has(s.host_id)) continue;
      if (await canWatch(deps, ctx, s)) rows.push(s);
    }
    // NAMED (Dec 19 2026, LX): + the viewer, for Go live's cover (the profile photo by default) and the host's Share card. BEFORE the hosts only
    var people = await P.peopleById(deps.sb, rows.map(function (s) { return s.host_id; }).concat(isUuid(viewerId) ? [viewerId] : []));
    var streams = [];
    for (var s2 of rows) {
      // NAMED (Dec 19 2026, LX): + cover_url (null: the host's profile photo). BEFORE the row without it
      streams.push({ id: s2.id, title: s2.title, audience: s2.audience, started_at: s2.t0 || s2.started_at, watching: await watchingOf(deps, s2.id),
        host: people[s2.host_id] || { id: s2.host_id, name: "A member" }, mine: s2.host_id === ctx.viewer, cover_url: s2.cover_url || null });
    }
    var refusal = await hostRefusal(deps, viewerId);
    var rest = resting(deps, u);
    return { status: 200, body: { on: true, streams: streams, can_go_live: !refusal && !rest, why_not: refusal ? refusal.body.reason : rest ? "resting" : null,
      resting_until: rest ? nextMonthOf(nowOf(deps)) : null, piece_ms: PIECE_MS, video: VIDEO, audio: AUDIO,
      me: people[viewerId] ? { id: viewerId, name: people[viewerId].name || null, avatar_url: people[viewerId].avatar_url || null } : null } };   // NAMED (Dec 19 2026, LX). BEFORE none
  });
}

/* POST /api/live/start { title, audience } */
async function start(deps, userId, body) {
  return run(deps, async function () {
    var refusal = await hostRefusal(deps, userId);
    if (refusal) return refusal;
    var v = validateStart(body);
    if (v.error) return fail(400, v.error, { field: v.field });
    var u = await usageNow(deps);
    if (resting(deps, u)) return fail(423, MESSAGES.limit, { reason: "resting", resting_until: nextMonthOf(nowOf(deps)) });
    var mine = await deps.sb.from("live_streams").select("id").eq("host_id", userId).eq("state", "live").limit(1);
    if (mine.error) throw mine.error;
    if ((mine.data || []).length) return fail(409, MESSAGES.already, { reason: "already_live", id: mine.data[0].id });
    var cov = await coverUrl(deps, userId, v.cover_media_id);   // NAMED (Dec 19 2026, LX). BEFORE none
    if (cov.error) return fail(400, cov.error, { field: "cover_media_id" });
    var at = nowOf(deps);
    // NAMED (Dec 19 2026, LX): + cover_url when a cover was chosen (none: the column stays NULL, the profile photo). BEFORE the row without it
    var row = { host_id: userId, title: v.title, audience: v.audience, state: "live", piece_ms: PIECE_MS,
      started_at: at, heartbeat_at: at, next_seq: UPLOAD_BATCH, peak_viewers: 0 };
    if (cov.url) row.cover_url = cov.url;
    var ins = await deps.sb.from("live_streams").insert(row).select(STREAM_COLUMNS).single();
    if (ins.error) {
      if (ins.error.code === "23505") return fail(409, MESSAGES.already, { reason: "already_live" });
      throw ins.error;
    }
    var c = await count(deps, UPLOAD_BATCH + 1, 0);
    if (c.stop) { await endStream(deps, ins.data, "limit"); return fail(423, MESSAGES.limit, { reason: "limit" }); }
    // NAMED (Dec 19 2026, LX): + title and cover_url, for the host's Share card. BEFORE the answer without them
    return { status: 201, body: { id: ins.data.id, piece_ms: PIECE_MS, video: VIDEO, audio: AUDIO, link_seconds: LINK_SECONDS,
      urls: uploadLinks(deps, ins.data.id, 0, UPLOAD_BATCH, true), next_from: UPLOAD_BATCH, title: v.title, cover_url: cov.url || null } };
  });
}

/* POST /api/live/:id/begin { elapsed_ms }: how long ago piece 0 started on the host's phone (0 to 60 s). t0 is kept on the
   server's clock (now less that), so neither the host's nor a viewer's clock has to be right; a viewer reads server_now. */
async function begin(deps, userId, id, body) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound);
    if (s.state !== "live") return fail(410, MESSAGES.ended, { ended: true, by: s.ended_by });
    var elapsed = Number(body && body.elapsed_ms);
    if (!isFinite(elapsed) || elapsed < 0 || elapsed > 60000) elapsed = 0;
    var t0 = Date.parse(nowOf(deps)) - Math.round(elapsed);
    var r = await deps.sb.from("live_streams").update({ t0: new Date(t0).toISOString(), heartbeat_at: nowOf(deps) }).eq("id", id).eq("state", "live").select("id");
    if (r.error) throw r.error;
    return { status: 200, body: { ok: true, t0: new Date(t0).toISOString() } };
  });
}

/* POST /api/live/:id/heartbeat { from }: the next 10 upload links from piece "from", and the viewers. Without "from" it only says
   the host is still there (no links, nothing counted). */
async function heartbeat(deps, userId, id, body) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound);
    if (s.state !== "live") return { status: 200, body: { ended: true, by: s.ended_by, urls: {} } };
    var only = !body || body.from === undefined || body.from === null;
    var from = only ? s.next_seq : Number(body.from);
    if (!Number.isInteger(from) || from < 0 || from > s.next_seq || from > MAX_SEQ) return fail(400, MESSAGES.badSeq);
    if (s.t0) {
      var elapsed = Math.floor((Date.parse(nowOf(deps)) - Date.parse(s.t0)) / PIECE_MS);
      if (from > elapsed + AHEAD_SECONDS) return fail(400, MESSAGES.badSeq);
    }
    var watching = await watchingOf(deps, id);
    var c = only ? { stop: false } : await count(deps, UPLOAD_BATCH, 0);
    if (c.stop) { await endStream(deps, s, "limit"); return { status: 200, body: { ended: true, by: "limit", urls: {} } }; }
    var upd = await deps.sb.from("live_streams").update({ heartbeat_at: nowOf(deps), next_seq: only ? s.next_seq : Math.max(s.next_seq, from + UPLOAD_BATCH),
      peak_viewers: Math.max(s.peak_viewers || 0, watching) }).eq("id", id).eq("state", "live").select("id");
    if (upd.error) throw upd.error;
    if (!(upd.data || []).length) { var again = await loadStream(deps, id); return { status: 200, body: { ended: true, by: again ? again.ended_by : null, urls: {} } }; }
    if (only) return { status: 200, body: { urls: {}, next_from: s.next_seq, watching: watching } };
    return { status: 200, body: { urls: uploadLinks(deps, id, from, UPLOAD_BATCH, false), next_from: from + UPLOAD_BATCH, watching: watching } };
  });
}

/* Ends a stream (host, owner, lost, limit) and deletes its pieces. */
async function endStream(deps, s, by, lastSeq) {
  var at = nowOf(deps);
  var last = Number.isInteger(lastSeq) ? Math.max(-1, Math.min(lastSeq, s.next_seq - 1)) : (s.t0 ? Math.min(s.next_seq - 1, Math.floor((Date.parse(at) - Date.parse(s.t0)) / PIECE_MS) - 1) : -1);
  var r = await deps.sb.from("live_streams").update({ state: "ended", ended_at: at, ended_by: by, last_seq: last }).eq("id", s.id).eq("state", "live").select(STREAM_COLUMNS);
  if (r.error) throw r.error;
  var row = (r.data || [])[0] || Object.assign({}, s, { state: "ended", ended_at: at, ended_by: by, last_seq: last });
  var del = deletePieces(deps, row);
  if (deps.later) deps.later(del); else await del;
  // NAMED (Dec 6 2026, MG-A): the live's comments are deleted and every event stream is told it ended (lib/liveRoom.js);
  // a failure there never keeps a stream from ending
  if (deps.room && deps.room.ended) { try { await deps.room.ended(row); } catch (e) { console.error("[live] comments at the end:", (e && e.message) || e); } }
  return row;
}
/* Deletes every key a link was issued for (init and 0 .. next_seq - 1); a missing key is fine. */
async function deletePieces(deps, s) {
  if (!enabled(deps.env) || !deps.fetch) return { deleted: 0, failed: 0, skipped: true };
  var keys = ["init"];
  for (var k = 0; k < (s.next_seq || 0); k++) keys.push(k);
  var failed = 0, deleted = 0, i = 0;
  async function worker() {
    while (i < keys.length) {
      var key = keys[i++];
      try {
        var res = await deps.fetch(linkFor(deps, "DELETE", s.id, key), { method: "DELETE" });
        if (res.status === 204 || res.status === 200 || res.status === 404) deleted++; else failed++;
      } catch (e) { failed++; }
    }
  }
  var workers = [];
  for (var w = 0; w < DELETE_PARALLEL; w++) workers.push(worker());
  await Promise.all(workers);
  if (!failed) {
    var r = await deps.sb.from("live_streams").update({ pieces_deleted_at: nowOf(deps) }).eq("id", s.id).select("id");
    if (r.error) throw r.error;
  }
  return { deleted: deleted, failed: failed };
}

/* POST /api/live/:id/end { last }: the host ends; the numbers for LVEndHost. */
async function end(deps, userId, id, body) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound);
    var row = s.state === "live" ? await endStream(deps, s, "host", Number(body && body.last)) : s;
    var from = Date.parse(row.t0 || row.started_at), to = Date.parse(row.ended_at || nowOf(deps));
    return { status: 200, body: { ended: true, by: row.ended_by, length_s: Math.max(0, Math.round((to - from) / 1000)), peak_viewers: row.peak_viewers || 0 } };
  });
}

/* GET /api/live/:id: what a viewer needs; it also counts the viewer as watching. */
async function status(deps, viewerId, id) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    var ctx = await P.viewerContext(deps, viewerId);
    if (!s || !(await canWatch(deps, ctx, s))) return fail(404, MESSAGES.notFound);
    // NAMED (Dec 6 2026, MG-A): a test account watches but is never counted (watching, the peak, any statistic); BEFORE every viewer was
    if (s.state === "live" && s.host_id !== viewerId && !(deps.isTest && await deps.isTest(viewerId))) {
      var at = nowOf(deps);
      var w = await deps.sb.from("live_watch").upsert({ stream_id: s.id, viewer_id: viewerId, last_at: at }, { onConflict: "stream_id,viewer_id", ignoreDuplicates: false }).select("stream_id");
      if (w.error) throw w.error;
    }
    var people = await P.peopleById(deps.sb, [s.host_id]);
    return { status: 200, body: { id: s.id, title: s.title, audience: s.audience, state: s.state, piece_ms: s.piece_ms, t0: s.t0 ? Date.parse(s.t0) : null,
      last: s.state === "ended" ? s.last_seq : null, ended_by: s.ended_by, watching: await watchingOf(deps, s.id), server_now: Date.parse(nowOf(deps)),
      host: people[s.host_id] || { id: s.host_id, name: "A member" }, following: ctx.following.has(s.host_id), mine: s.host_id === viewerId,
      cover_url: s.cover_url || null } };   // NAMED (Dec 19 2026, LX): + cover_url. BEFORE the answer ended at mine
  });
}

/* GET /api/live/:id/links?from=k: 60 viewing links (and the init piece's). */
async function viewLinks(deps, viewerId, id, rawFrom) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    var ctx = await P.viewerContext(deps, viewerId);
    if (!s || !(await canWatch(deps, ctx, s))) return fail(404, MESSAGES.notFound);
    if (s.state !== "live") return { status: 200, body: { ended: true, last: s.last_seq, urls: {} } };
    if (!s.t0) return fail(409, MESSAGES.notStarted, { reason: "not_started" });
    var from = Number(rawFrom);
    var elapsed = Math.floor((Date.parse(nowOf(deps)) - Date.parse(s.t0)) / PIECE_MS);
    if (!/^\d{1,6}$/.test(String(rawFrom)) || from > elapsed + 5 || from > MAX_SEQ) return fail(400, MESSAGES.badSeq);
    var c = await count(deps, 0, CLASS_B_PER_VIEW_LINK * (VIEW_BATCH + 1));
    if (c.stop) { await endStream(deps, s, "limit"); return { status: 200, body: { ended: true, by: "limit", urls: {} } }; }
    var urls = { init: linkFor(deps, "GET", id, "init") };
    for (var k = from; k < from + VIEW_BATCH; k++) urls[k] = linkFor(deps, "GET", id, k);
    return { status: 200, body: { urls: urls, from: from, count: VIEW_BATCH } };
  });
}

/* ══ the owner (Moderation's Live tab) ══ */
async function adminOverview(deps) {
  return run(deps, async function () {
    var live = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("state", "live").order("started_at", { ascending: false }).limit(100);
    if (live.error) throw live.error;
    var since = new Date(Date.parse(nowOf(deps)) - 7 * 86400000).toISOString();
    var reps = await deps.sb.from("content_reports").select("object_id, reason, created_at").eq("object_type", "live").gt("created_at", since).limit(500);
    if (reps.error) throw reps.error;
    var byStream = {};
    (reps.data || []).forEach(function (x) { (byStream[x.object_id] = byStream[x.object_id] || []).push(x.reason); });
    var recentIds = Object.keys(byStream).filter(isUuid);
    var recent = { data: [] };
    if (recentIds.length) {
      recent = await deps.sb.from("live_streams").select(STREAM_COLUMNS).in("id", recentIds);
      if (recent.error) throw recent.error;
    }
    var hosts = (live.data || []).concat(recent.data || []).map(function (s) { return s.host_id; });
    var people = await P.peopleById(deps.sb, hosts);
    var u = await usageNow(deps);
    var L = limitsOf(deps);
    function row(s) { return { id: s.id, title: s.title, state: s.state, audience: s.audience, started_at: s.t0 || s.started_at, ended_at: s.ended_at, ended_by: s.ended_by,
      host: people[s.host_id] || { id: s.host_id, name: "A member" }, reports: (byStream[s.id] || []).length, reasons: byStream[s.id] || [] }; }
    var liveRows = [];
    for (var s of (live.data || [])) { var r2 = row(s); r2.watching = await watchingOf(deps, s.id); liveRows.push(r2); }
    // what is left before links stop: Class A at 3,600 a stream-hour; Class B at 1.2 x 3,600 a viewer-hour
    var hoursA = Math.max(0, Math.floor((L.stopA - u.a) / 3600)), hoursB = Math.max(0, Math.floor((L.stopB - u.b) / (CLASS_B_PER_VIEW_LINK * 3600)));
    // NAMED (Dec 6 2026, MG-A): the bytes Live's comments sent this month (migration 217d), read on its own so that before 217 the tab
    // still loads (null: not counted yet)
    var cb = await deps.sb.from("live_usage").select("comment_bytes").eq("month", monthOf(nowOf(deps))).maybeSingle();
    var commentBytes = cb.error ? null : (Number(cb.data && cb.data.comment_bytes) || 0) + (deps.room && deps.room.pendingBytes ? deps.room.pendingBytes() : 0);
    // NAMED (Dec 14 2026, MGC): guest connections that could not be made this month (migration 224; null before it). BEFORE: none
    var guestFailed = null;
    if (deps.guests && deps.guests.failedMonth) { try { guestFailed = await deps.guests.failedMonth(); } catch (e) { guestFailed = null; } }
    return { status: 200, body: { live: liveRows, recent: (recent.data || []).sort(function (a, b) { return (byStream[b.id] || []).length - (byStream[a.id] || []).length; }).map(row),
      month: { month: monthOf(nowOf(deps)), class_a: u.a, class_b: Math.round(u.b), stop_a: L.stopA, stop_b: L.stopB, stream_hours_left: hoursA, viewer_hours_left: hoursB, comment_bytes: commentBytes, guest_failed: guestFailed,   // NAMED (Dec 14 2026, MGC): + guest_failed
        resting: resting(deps, u), resting_until: resting(deps, u) ? nextMonthOf(nowOf(deps)) : null } } };
  });
}
/* POST /api/admin/live/:id/end: the owner's End stream; the next link batch is refused and the pieces are deleted. */
async function adminEnd(deps, id) {
  return run(deps, async function () {
    var s = await loadStream(deps, id);
    if (!s) return fail(404, MESSAGES.notFound);
    if (s.state !== "live") return { status: 200, body: { ended: true, by: s.ended_by } };
    var row = await endStream(deps, s, "owner");
    return { status: 200, body: { ended: true, by: row.ended_by } };
  });
}

/* ══ the jobs ══ */
/* Every 45 seconds: a stream with no heartbeat for 45 seconds ends ("lost"); every ended stream whose pieces are not yet
   deleted is deleted again; over the monthly stop, running streams end ("limit"). */
async function lostTick(deps) {
  if (!enabled(deps.env)) return { skipped: "off" };
  var out = { lost: 0, limit: 0, retried: 0 };
  var before = new Date(Date.parse(nowOf(deps)) - LOST_SECONDS * 1000).toISOString();
  var u = await usageNow(deps);
  var L = limitsOf(deps);
  var over = u.a >= L.stopA || u.b >= L.stopB;
  var live = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("state", "live").limit(500);
  if (live.error) throw live.error;
  for (var s of (live.data || [])) {
    if (over) { await endStream(Object.assign({}, deps, { later: null }), s, "limit"); out.limit++; }
    else if (s.heartbeat_at < before) { await endStream(Object.assign({}, deps, { later: null }), s, "lost"); out.lost++; }
  }
  var left = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("state", "ended").is("pieces_deleted_at", null).limit(50);
  if (left.error) throw left.error;
  for (var e of (left.data || [])) { await deletePieces(deps, e); out.retried++; }
  // NAMED (Dec 5 2026, FL1 STEP 8): the second sweep. A stream ended by the owner, the limit or as lost can still receive pieces
  // the host's phone uploads with links it already holds (each good for LINK_SECONDS), after the first delete. Once every such
  // link has expired, its pieces are deleted again. The window is two ticks wide, so each stream is swept at least once.
  var sweepTo = new Date(Date.parse(nowOf(deps)) - LINK_SECONDS * 1000).toISOString();
  var sweepFrom = new Date(Date.parse(sweepTo) - 2 * LOST_SECONDS * 1000).toISOString();
  var late = await deps.sb.from("live_streams").select(STREAM_COLUMNS).eq("state", "ended").in("ended_by", ["owner", "limit", "lost"])
    .gt("ended_at", sweepFrom).lte("ended_at", sweepTo).limit(50);
  if (late.error) throw late.error;
  out.swept = 0;
  for (var z of (late.data || [])) { await deletePieces(deps, z); out.swept++; }
  // NAMED (Dec 6 2026, MG-A): comments left on an ended live are deleted, and the comment bytes are written (lib/liveRoom.js sweep)
  if (deps.room && deps.room.sweep) { try { out.comments = await deps.room.sweep(); } catch (e) { console.error("[live] comments sweep:", (e && e.message) || e); } }
  return out;
}
/* Daily: brings the counter up to what Cloudflare measured (never down). Skips cleanly without CLOUDFLARE_ANALYTICS_TOKEN. */
const CLASS_A_ACTIONS = ["PutObject", "CopyObject", "CompleteMultipartUpload", "CreateMultipartUpload", "UploadPart", "UploadPartCopy",
  "ListMultipartUploads", "ListParts", "ListObjects", "ListObjectsV2", "ListBuckets", "PutBucketCors", "PutBucketLifecycleConfiguration"];
const CLASS_B_ACTIONS = ["GetObject", "HeadObject", "HeadBucket", "GetBucketCors", "GetBucketLifecycleConfiguration", "GetBucketLocation"];
async function reconcile(deps) {
  var env = deps.env || {};
  if (!enabled(env)) return { skipped: "off" };
  if (!env.CLOUDFLARE_ANALYTICS_TOKEN) return { skipped: "no_token" };
  if (!deps.fetch) return { skipped: "no_fetch" };
  var at = nowOf(deps), month = monthOf(at);
  var query = "query($a:String!,$f:Date!,$t:Date!,$b:String!){viewer{accounts(filter:{accountTag:$a}){r2OperationsAdaptiveGroups(limit:1000,filter:{date_geq:$f,date_leq:$t,bucketName:$b}){sum{requests}dimensions{actionType}}}}}";
  var res = await deps.fetch("https://api.cloudflare.com/client/v4/graphql", { method: "POST",
    headers: { "Authorization": "Bearer " + env.CLOUDFLARE_ANALYTICS_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ query: query, variables: { a: env.R2_ACCOUNT_ID, f: month, t: at.slice(0, 10), b: env.R2_LIVE_BUCKET } }) });
  if (!res.ok) return { skipped: "http_" + res.status };
  var j = await res.json();
  var groups = (((((j || {}).data || {}).viewer || {}).accounts || [])[0] || {}).r2OperationsAdaptiveGroups;
  if (!Array.isArray(groups)) return { skipped: "no_data" };
  var a = 0, b = 0;
  groups.forEach(function (g) {
    var n = Number(g && g.sum && g.sum.requests) || 0, t = g && g.dimensions && g.dimensions.actionType;
    if (CLASS_A_ACTIONS.indexOf(t) !== -1) a += n; else if (CLASS_B_ACTIONS.indexOf(t) !== -1) b += n;
  });
  var u = await usageNow(deps);
  var addA = Math.max(0, a - u.a), addB = Math.max(0, b - u.b);
  if (addA || addB) await count(deps, addA, addB);
  return { measured_a: a, measured_b: b, added_a: addA, added_b: addB };
}

module.exports = {
  coverUrl,   // NAMED (Dec 19 2026, LX). BEFORE none
  PIECE_MS, VIDEO, AUDIO, UPLOAD_BATCH, VIEW_BATCH, LINK_SECONDS, LOST_SECONDS, WATCH_FRESH_SECONDS, TITLE_MAX, CLASS_B_PER_VIEW_LINK, LIMITS,
  AUDIENCES, CONTENT_TYPE, R2_KEYS, RECONCILE_JOB, MESSAGES, CLASS_A_ACTIONS, CLASS_B_ACTIONS,
  enabled, rfc3986, signParts, presign, amzDateOf, keyOf, linkFor, missingSchema, monthOf, nextMonthOf, usageNow, count, resting,
  validateStart, canWatch, watchingOf, liveNow, start, begin, heartbeat, endStream, deletePieces, end, status, viewLinks, adminOverview, adminEnd, lostTick, reconcile
};
