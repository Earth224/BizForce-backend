"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   SOUNDS (MUSIC 2026-12-31, migration 245; the owner's spec-27). BEFORE: none.
   Music for video posts and Lives. OFF until ENABLE_SOUNDS is exactly "true":
   until then every route here answers 404 "Sounds are not on yet", no post
   carries a sound and no Live plays one. Only the rights boxes on a profile's
   Upload Track are always on (saveTrack, editTrack).

   TWO KINDS. library: the BizForce Sounds, brought in by the owner with
   scripts/sounds/import.js, licensed CC0 or CC BY and nothing else
   (LICENSES, licenseOk; migration 245 holds the same rule). original: a
   member's own profile track, after they confirmed their rights and ticked
   "Let me use it as a sound on my posts"; only its owner may use it, and
   never on a Live.

   THE CREDIT goes with every sound that is shown: shown() always carries the
   artist, the license and, for a library sound, Openverse's own attribution.

   REMOVED. A copyright notice the owner upholds sets sounds.status "removed"
   (applyDecision, called by lib/moderation.js), a counter-notice that stands
   brings it back (restored, called by lib/safety.js). The status is kept on
   the sound itself, because the queue's rows are deleted after a year.
   Everything reads through usable(): a removed sound, and one hidden while
   reports are looked at, is on no post and in no list; a Live that plays it
   stops (onGone). The post keeps its clip.

   FILES. A library sound is a file in the owner's R2 bucket
   (R2_SOUNDS_BUCKET), played by a link signed here for LINK_SECONDS; the
   source site is never linked for playing. An original plays from the
   member's own uploaded file.

   SCANNING. There is no paid scan. soundScan(file) is the one place a
   scanner would go: it says "not scanned" today, and nothing else changes
   the day it says more.
   ══════════════════════════════════════════════════════════════════════════ */
const SF = require("./safety");

const LICENSES = ["cc0", "by"];
const LINK_SECONDS = 600;
const PAGE = 30;
const GRID_PAGE = 12;
const SEARCH_MAX = 80;
const R2_KEYS = ["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_SOUNDS_BUCKET"];
const COLUMNS = "id, kind, title, artist, duration_ms, r2_key, track_id, owner_id, cover_a, cover_b, status, removed_reason, use_count, created_at, " +
  "license, license_version, license_url, creator, creator_url, source, source_id, source_url, attribution";
/* the covers' colours (the approved mock-up's five pairs), picked by the sound's own id so they never change */
const COVERS = [["#22D3EE", "#8B5CF6"], ["#F2C46B", "#EC4899"], ["#FBBF24", "#34D399"], ["#60A5FA", "#1E3A8A"], ["#F87171", "#7C3AED"]];

const MESSAGES = {
  off: "Sounds are not on yet.",
  notReady: "Sounds are not ready just now. Try again later.",
  gone: "This sound was removed.",
  notFound: "That sound isn't available.",
  notYours: "That sound belongs to another member. Choose a BizForce Sound or one of your own.",
  clipOnly: "A sound goes with a clip you upload. Nothing was posted.",
  start: "Choose a part inside the sound. Nothing was posted.",
  volume: "A volume is from 0 to 100. Nothing was posted.",
  rights: "Tick that you made this track, or have the rights to share it. Nothing was saved.",
  liveHost: "Only the host can play music on a Live.",
  liveMembers: "Music on a Live is part of the BizForce membership.",
  liveLibrary: "Only BizForce Sounds can play on a Live.",
  title: "title is required",
  audio: "audio_url is required"
};

function enabled(env) { return !!env && env.ENABLE_SOUNDS === "true"; }
function fail(status, error, reason, more) { return { status: status, body: Object.assign({ error: error, reason: reason }, more || {}) }; }
function off() { return fail(404, MESSAGES.off, "sounds_off"); }
function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function isInt(v, lo, hi) { return typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi; }
/* Openverse's codes, compared exactly: "by" is in, "by-sa", "BY-NC", "pdm", "sampling+" and everything else is out. */
function licenseOk(code) { return LICENSES.indexOf(code) !== -1; }
function coverFor(id) { var n = 0, s = String(id || ""); for (var i = 0; i < s.length; i++) n = (n * 31 + s.charCodeAt(i)) % 9973; return COVERS[n % COVERS.length]; }
function httpsUrl(v) { return typeof v === "string" && /^https?:\/\/[^\s"'<>]+$/.test(v) ? v : null; }

/* A member's own file: uploaded here, never a link to somewhere else. */
function ownFile(env, v) { var base = String((env && env.SUPABASE_URL) || "").replace(/\/+$/, ""); return base && httpsUrl(v) && v.indexOf(base + "/storage/v1/object/public/") === 0 ? v : null; }

/* The scanning hook (the owner's Option A: no paid scan). file = { url | bytes, title, artist, owner_id }. */
async function soundScan(file) { void file; return { scanned: false, result: "not scanned" }; }

/* Migration 245 is not applied (or its column is missing). */
function missingSchema(err) {
  if (!err) return false;
  var code = err.code || "", text = String(err.message || err);
  return code === "PGRST205" || code === "42P01" || code === "PGRST200" || ((code === "PGRST204" || code === "42703") && /sound|rights_confirmed_at|use_as_sound/.test(text)) ||
    (/\bsounds\b|post_sounds/.test(text) && /schema cache|does not exist|Could not find/i.test(text));
}
var told = {};
function tellOnce(key, line) { if (told[key]) return; told[key] = true; console.error(line); }
async function run(deps, fn) {
  if (!enabled(deps.env)) return off();
  try { return await fn(); } catch (err) {
    if (!missingSchema(err)) throw err;
    tellOnce("schema", "[sounds] switched on, but migration 245 is not applied (" + (err.code || "error") + ").");
    return fail(503, MESSAGES.notReady, "not_ready");
  }
}

/* ══ what a sound says of itself ══ */
function licenseLabel(row) {
  if (row.kind === "original") return "Original sound";
  if (row.license === "cc0") return "CC0";
  return "CC BY" + (row.license_version ? " " + row.license_version : "");
}
/* The sentence on the sound's page. A CC0 work needs no credit and gets one all the same. */
function creditLine(row, handle) {
  if (row.kind === "original") return "Original sound by " + (handle ? "@" + handle : row.artist || "a BizForce member") + ". Only they can use it.";
  return "Credit: \"" + row.title + "\" by " + (row.creator || row.artist) + ", " + (row.license === "cc0" ? "CC0, free for any use" : "licensed " + licenseLabel(row)) + ".";
}
function shown(row, handle) {
  var c = coverFor(row.id);
  return { id: row.id, kind: row.kind, title: row.title, artist: row.artist || row.creator || "", duration_ms: Number(row.duration_ms) || 0,
    cover: [row.cover_a || c[0], row.cover_b || c[1]], license: row.kind === "library" ? row.license : null, license_label: licenseLabel(row),
    license_url: row.kind === "library" ? httpsUrl(row.license_url) : null, handle: row.kind === "original" ? handle || null : null, uses: Number(row.use_count) || 0 };
}
/* The full attribution, for the sound's own page. */
function credit(row, handle) {
  return { line: creditLine(row, handle), attribution: row.kind === "library" ? row.attribution || null : null, creator: row.creator || null,
    creator_url: httpsUrl(row.creator_url), source: row.source || null, source_url: httpsUrl(row.source_url), license_url: row.kind === "library" ? httpsUrl(row.license_url) : null };
}

/* ══ reading ══ */
/* Of these rows, the ones anyone may be shown or hear. A library row with a license that is not on the list is never one. */
async function usable(sb, rows) {
  var list = (rows || []).filter(function (r) { return r && r.status === "active" && (r.kind === "original" || (r.kind === "library" && licenseOk(r.license))); });
  if (!list.length) return [];
  var hidden = await SF.hiddenAmong(sb, "sound", list.map(function (r) { return r.id; }));
  return list.filter(function (r) { return !hidden.has(r.id); });
}
async function load(sb, id) {
  if (!SF.isUuid(id)) return null;
  var r = await sb.from("sounds").select(COLUMNS).eq("id", String(id).toLowerCase()).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function handlesFor(sb, rows) {
  var ids = [...new Set((rows || []).filter(function (r) { return r.kind === "original" && r.owner_id; }).map(function (r) { return r.owner_id; }))], out = {};
  if (!ids.length) return out;
  var p = await sb.from("bf_profiles").select("user_id, username").in("user_id", ids);
  if (p.error) throw p.error;
  (p.data || []).forEach(function (x) { out[x.user_id] = x.username || null; });
  return out;
}

/* The sounds of these posts, { post id: sound with start_ms and the two volumes }. Off, or on a failed read, none: a post is
   never lost for its sound. */
async function forPosts(deps, posts) {
  if (!enabled(deps.env)) return null;
  var ids = (posts || []).filter(function (p) { return p && p.kind === "video" && p.video_path; }).map(function (p) { return p.id; }), out = {};
  if (!ids.length) return out;
  try {
    var ps = await deps.sb.from("post_sounds").select("post_id, sound_id, start_ms, clip_volume, music_volume").in("post_id", ids);
    if (ps.error) throw ps.error;
    var rows = ps.data || [];
    if (!rows.length) return out;
    var s = await deps.sb.from("sounds").select(COLUMNS).in("id", [...new Set(rows.map(function (r) { return r.sound_id; }))]);
    if (s.error) throw s.error;
    var ok = await usable(deps.sb, s.data), hs = await handlesFor(deps.sb, ok), by = {};
    ok.forEach(function (r) { by[r.id] = r; });
    rows.forEach(function (r) {
      var x = by[r.sound_id]; if (!x) return;
      out[r.post_id] = Object.assign(shown(x, hs[x.owner_id]), { start_ms: Number(r.start_ms) || 0, clip_volume: Number(r.clip_volume), music_volume: Number(r.music_volume) });
    });
  } catch (e) { tellOnce("posts:" + ((e && e.code) || "error"), "[sounds] the posts' sounds could not be read (" + ((e && (e.code || e.message)) || "error") + "); the posts were shown without them."); }
  return out;
}

/* GET /api/sounds?q=&cursor= : the library, the most used first. */
function words(q) { return typeof q === "string" ? q.replace(/[%_,()"'\\*:]/g, " ").replace(/\s+/g, " ").trim().slice(0, SEARCH_MAX) : ""; }
function pageOf(raw) { var n = Number(raw); return raw !== undefined && raw !== "" && isInt(n, 1, 1000) ? n : 0; }
async function library(deps, userId, query) {
  return run(deps, async function () {
    var q = words(query && query.q), page = pageOf(query && query.cursor);
    var s = deps.sb.from("sounds").select(COLUMNS).eq("kind", "library").eq("status", "active").in("license", LICENSES);
    if (q) s = s.or("title.ilike.%" + q + "%,artist.ilike.%" + q + "%");
    var r = await s.order("use_count", { ascending: false }).order("id", { ascending: true }).range(page * PAGE, page * PAGE + PAGE);
    if (r.error) throw r.error;
    var rows = r.data || [], ok = await usable(deps.sb, rows.slice(0, PAGE));
    return { status: 200, body: { sounds: ok.map(function (x) { return shown(x); }), next_cursor: rows.length > PAGE ? String(page + 1) : null } };
  });
}
/* GET /api/sounds/mine : the member's own originals, newest first. */
async function mine(deps, userId, query) {
  return run(deps, async function () {
    var q = words(query && query.q).toLowerCase();
    var r = await deps.sb.from("sounds").select(COLUMNS).eq("kind", "original").eq("owner_id", userId).eq("status", "active").order("created_at", { ascending: false }).limit(200);
    if (r.error) throw r.error;
    var ok = await usable(deps.sb, (r.data || []).filter(function (x) { return x.owner_id === userId; })), hs = await handlesFor(deps.sb, ok);
    if (q) ok = ok.filter(function (x) { return (x.title + " " + (x.artist || "")).toLowerCase().indexOf(q) !== -1; });
    return { status: 200, body: { sounds: ok.map(function (x) { return shown(x, hs[x.owner_id]); }), next_cursor: null } };
  });
}
/* A removed (or hidden) sound says so; one that never was is not found. */
async function one(deps, id) {
  var row = await load(deps.sb, id);
  if (!row) return { refusal: fail(404, MESSAGES.notFound, "not_found") };
  if (!(await usable(deps.sb, [row])).length) return { refusal: fail(410, MESSAGES.gone, "removed", { removed: true }) };
  return { row: row };
}
/* GET /api/sounds/:id : public to read. */
async function page(deps, viewerId, id) {
  return run(deps, async function () {
    var got = await one(deps, id);
    if (got.refusal) return got.refusal;
    var h = (await handlesFor(deps.sb, [got.row]))[got.row.owner_id], grid = await postsWith(deps, viewerId, got.row, "");
    return { status: 200, body: { sound: shown(got.row, h), credit: credit(got.row, h), can_use: got.row.kind === "library" || (!!viewerId && got.row.owner_id === viewerId), posts: grid.posts, next_cursor: grid.next } };
  });
}
/* GET /api/sounds/:id/posts?cursor= : the public posts that use it. */
async function posts(deps, viewerId, id, cursor) {
  return run(deps, async function () {
    var got = await one(deps, id);
    if (got.refusal) return got.refusal;
    var grid = await postsWith(deps, viewerId, got.row, cursor);
    return { status: 200, body: { posts: grid.posts, next_cursor: grid.next } };
  });
}
/* The first post that used the sound leads the first page, marked first; every other post follows newest first. Only public,
   published clips whose author's page is open, never one the viewer may not see. */
async function postsWith(deps, viewerId, row, cursor) {
  var P = require("./posts"), at = pageOf(cursor);
  var q = function () { return deps.sb.from("post_sounds").select("post_id, created_at").eq("sound_id", row.id); };
  var f = await q().order("created_at", { ascending: true }).order("post_id", { ascending: true }).limit(1);
  if (f.error) throw f.error;
  var firstId = f.data && f.data[0] && f.data[0].post_id;
  if (!firstId) return { posts: [], next: null };
  var r = await q().neq("post_id", firstId).order("created_at", { ascending: false }).order("post_id", { ascending: false }).range(at * GRID_PAGE, at * GRID_PAGE + GRID_PAGE);
  if (r.error) throw r.error;
  var rest = (r.data || []).slice(0, GRID_PAGE).map(function (x) { return x.post_id; }), ids = (at === 0 ? [firstId] : []).concat(rest);
  return { posts: await P.publicClips(deps, viewerId, ids, firstId), next: (r.data || []).length > GRID_PAGE ? String(at + 1) : null };
}
/* GET /api/sounds/:id/play : a link to the file, good for LINK_SECONDS. */
function r2Of(deps) {
  var env = deps.env || {}, m = /^(https?):\/\/([^/]+)$/.exec(deps.endpoint || ("https://" + env.R2_ACCOUNT_ID + ".r2.cloudflarestorage.com"));
  return { scheme: m[1], host: m[2], bucket: env.R2_SOUNDS_BUCKET, accessKey: env.R2_ACCESS_KEY_ID, secret: env.R2_SECRET_ACCESS_KEY };
}
function r2Ready(env) { return R2_KEYS.every(function (k) { return !!env && typeof env[k] === "string" && env[k].trim() !== ""; }); }
function linkFor(deps, method, key, headers) {
  var L = require("./live"), r = r2Of(deps);
  return L.presign({ method: method, host: r.host, scheme: r.scheme, path: "/" + r.bucket + "/" + key, headers: headers || {}, accessKey: r.accessKey, secret: r.secret,
    region: "auto", service: "s3", amzDate: L.amzDateOf(nowOf(deps)), expires: LINK_SECONDS });
}
async function play(deps, id) {
  return run(deps, async function () {
    var got = await one(deps, id);
    if (got.refusal) return got.refusal;
    if (got.row.kind === "original") {
      var t = await deps.sb.from("bf_music_tracks").select("id, user_id, audio_url").eq("id", got.row.track_id).maybeSingle();
      if (t.error) throw t.error;
      var u = t.data && t.data.user_id === got.row.owner_id ? ownFile(deps.env, t.data.audio_url) : null;
      return u ? { status: 200, body: { url: u, expires_s: LINK_SECONDS } } : fail(404, MESSAGES.notFound, "not_found");
    }
    if (!r2Ready(deps.env)) return fail(503, MESSAGES.notReady, "not_ready");
    return { status: 200, body: { url: linkFor(deps, "GET", got.row.r2_key), expires_s: LINK_SECONDS } };
  });
}

/* ══ a post's sound ══ */
/* body.sound on POST /api/posts: { id, start_ms, clip_volume, music_volume }. null when none was sent; { refusal } or { chosen }. */
async function choose(deps, userId, body) {
  var w = body && body.sound;
  if (w === undefined || w === null) return null;
  return run(deps, async function () {
    if (typeof w !== "object" || Array.isArray(w) || !SF.isUuid(w.id)) return fail(400, MESSAGES.notFound, "bad_sound", { field: "sound" });
    if (!body.video || body.kind !== "video") return fail(400, MESSAGES.clipOnly, "clip_only", { field: "sound" });
    if (!isInt(w.clip_volume, 0, 100) || !isInt(w.music_volume, 0, 100)) return fail(400, MESSAGES.volume, "bad_volume", { field: "sound" });
    var got = await one(deps, w.id);
    if (got.refusal) return got.refusal;
    if (got.row.kind === "original" && got.row.owner_id !== userId) return fail(403, MESSAGES.notYours, "not_yours", { field: "sound" });
    if (!isInt(w.start_ms, 0, Math.max(0, Number(got.row.duration_ms) - 1))) return fail(400, MESSAGES.start, "bad_start", { field: "sound" });
    return { chosen: { sound_id: got.row.id, start_ms: w.start_ms, clip_volume: w.clip_volume, music_volume: w.music_volume } };
  }).then(function (r) { return r.chosen ? r : { refusal: r }; });
}
async function attach(deps, postId, chosen) {
  var i = await deps.sb.from("post_sounds").insert(Object.assign({ post_id: postId, created_at: nowOf(deps) }, chosen));
  if (i.error) throw i.error;
  await recount(deps.sb, chosen.sound_id);
}
/* A deleted post no longer counts. */
async function detach(deps, postId) {
  if (!enabled(deps.env)) return;
  try {
    var d = await deps.sb.from("post_sounds").delete().eq("post_id", postId).select("sound_id");
    if (d.error) throw d.error;
    if (d.data && d.data[0]) await recount(deps.sb, d.data[0].sound_id);
  } catch (e) { console.warn("[sounds] a deleted post's sound could not be let go (" + ((e && (e.code || e.message)) || "error") + ")."); }
}
async function recount(sb, soundId) {
  try {
    var c = await sb.from("post_sounds").select("post_id", { count: "exact", head: true }).eq("sound_id", soundId);
    if (c.error) throw c.error;
    if (typeof c.count === "number") { var u = await sb.from("sounds").update({ use_count: c.count }).eq("id", soundId); if (u.error) throw u.error; }
  } catch (e) { console.warn("[sounds] a sound's count could not be written (" + ((e && (e.code || e.message)) || "error") + "); the post stands."); }
}

/* ══ the profile's tracks (always on) ══ */
/* Save a new track: { title, audio_url, artist, cover_url, duration_secs, rights_confirmed, use_as_sound }. Refused without the
   rights. Before migration 245 the track is saved as it always was, without the two new columns. */
function trackSecs(v) { var n = Number(v); return v && isFinite(n) && n > 0 && n < 36000 ? n : null; }
function dropNew(row) { var o = Object.assign({}, row); delete o.rights_confirmed_at; delete o.use_as_sound; return o; }
async function saveTrack(deps, userId, body, safeText) {
  body = body || {};
  var title = safeText(body.title, 200), audio = safeText(body.audio_url, 500);
  if (!title) return { status: 400, body: { error: MESSAGES.title } };
  if (!audio) return { status: 400, body: { error: MESSAGES.audio } };
  if (body.rights_confirmed !== true) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });
  await soundScan({ url: audio, title: title, owner_id: userId });
  var last = await deps.sb.from("bf_music_tracks").select("sort_order").eq("user_id", userId).order("sort_order", { ascending: false }).limit(1).maybeSingle();
  var row = { user_id: userId, title: title, artist: safeText(body.artist, 200), audio_url: audio, cover_url: safeText(body.cover_url, 500),
    duration_secs: trackSecs(body.duration_secs) ? Math.round(trackSecs(body.duration_secs)) : null, sort_order: last.data ? last.data.sort_order + 1 : 0,
    rights_confirmed_at: nowOf(deps), use_as_sound: body.use_as_sound === true };
  var r = await deps.sb.from("bf_music_tracks").insert(row).select("*").single();
  if (r.error && missingSchema(r.error)) r = await deps.sb.from("bf_music_tracks").insert(dropNew(row)).select("*").single();
  if (r.error) throw r.error;
  await syncTrack(deps, r.data, trackSecs(body.duration_secs));
  return { status: 201, body: { track: r.data } };
}
/* Edit: the rights are confirmed again with every save from the window; moving a track in the list alone asks nothing. */
async function editTrack(deps, userId, id, body) {
  body = body || {};
  var patch = {}, keys = ["title", "artist", "audio_url", "cover_url", "duration_secs", "sort_order"];
  keys.forEach(function (k) { if (Object.prototype.hasOwnProperty.call(body, k)) patch[k] = body[k]; });
  var moved = Object.keys(patch).every(function (k) { return k === "sort_order"; }) && body.use_as_sound === undefined && body.rights_confirmed === undefined;
  if (!moved) {
    if (body.rights_confirmed !== true) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });
    patch.rights_confirmed_at = nowOf(deps);
    if (typeof body.use_as_sound === "boolean") patch.use_as_sound = body.use_as_sound;
    if (patch.duration_secs !== undefined) patch.duration_secs = trackSecs(patch.duration_secs) ? Math.round(trackSecs(patch.duration_secs)) : null;
    if (patch.audio_url) await soundScan({ url: patch.audio_url, title: patch.title, owner_id: userId });
  }
  var put = function (p) { return deps.sb.from("bf_music_tracks").update(p).eq("id", id).eq("user_id", userId).select("*").single(); };
  var r = await put(patch);
  if (r.error && missingSchema(r.error)) r = await put(dropNew(patch));
  if (r.error) throw r.error;
  if (!moved) await syncTrack(deps, r.data, trackSecs(body.duration_secs));
  return { status: 200, body: { track: r.data } };
}
async function deleteTrack(deps, userId, id) {
  var d = await deps.sb.from("bf_music_tracks").delete().eq("id", id).eq("user_id", userId).select("id");
  if (d.error) throw d.error;
  if ((d.data || []).length) await quietly(async function () { await stopOriginal(deps, id, userId); });
  return { status: 200, body: { success: true } };
}
async function quietly(fn) {
  try { await fn(); } catch (e) { if (!missingSchema(e)) console.warn("[sounds] a track's sound could not be written (" + ((e && (e.code || e.message)) || "error") + "); the track stands."); }
}
/* The track's sound follows its two boxes. One removed for a copyright notice never comes back by an edit. */
async function syncTrack(deps, t, secs) {
  if (!t || t.use_as_sound === undefined) return;   // before migration 245
  await quietly(async function () {
    if (!(t.use_as_sound === true && t.rights_confirmed_at)) return stopOriginal(deps, t.id, t.user_id);
    var ms = Math.round((secs || Number(t.duration_secs) || 0) * 1000);
    if (!(ms > 0) || !ownFile(deps.env, t.audio_url)) return;   // its length is not known, or the file is not one uploaded here: the track is saved, and is no sound until it is
    var had = await deps.sb.from("sounds").select("id, status, removed_reason").eq("track_id", t.id).maybeSingle();
    if (had.error) throw had.error;
    var f = { title: t.title, artist: t.artist || null, duration_ms: ms }, w;
    if (had.data) {
      if (had.data.status === "removed" && had.data.removed_reason !== "owner") return;
      w = await deps.sb.from("sounds").update(Object.assign(f, { status: "active", removed_reason: null })).eq("id", had.data.id);
    } else {
      var c = coverFor(t.id);
      w = await deps.sb.from("sounds").insert(Object.assign(f, { kind: "original", owner_id: t.user_id, track_id: t.id, cover_a: c[0], cover_b: c[1], status: "active", created_at: nowOf(deps) }));
    }
    if (w.error) throw w.error;
  });
}
async function stopOriginal(deps, trackId, userId) {
  var u = await deps.sb.from("sounds").update({ status: "removed", removed_reason: "owner" }).eq("track_id", trackId).eq("owner_id", userId).eq("status", "active").select("id");
  if (u.error) throw u.error;
}
/* The profile's public list leaves out a track whose sound was removed for a notice: it is the same recording. */
async function withoutRemoved(deps, tracks) {
  var list = tracks || [], ids = list.filter(function (t) { return t.use_as_sound === true; }).map(function (t) { return t.id; });
  if (!ids.length) return list;
  try {
    var r = await deps.sb.from("sounds").select("track_id, status, removed_reason").in("track_id", ids).eq("status", "removed");
    if (r.error) throw r.error;
    var bad = new Set((r.data || []).filter(function (x) { return x.status === "removed" && x.removed_reason !== "owner"; }).map(function (x) { return x.track_id; }));
    return list.filter(function (t) { return !bad.has(t.id); });
  } catch (e) { if (!missingSchema(e)) console.warn("[sounds] the removed tracks could not be read (" + ((e && (e.code || e.message)) || "error") + ")."); return list; }
}

/* ══ copyright and reports ══ */
/* What the moderation page shows of a sound (lib/safety.js describeObject). A library sound has no owner on BizForce. */
async function itemFor(sb, id) {
  var row;
  try { row = await load(sb, id); } catch (e) { if (missingSchema(e)) return null; throw e; }
  if (!row) return null;
  return { owner_id: row.owner_id || null, title: row.title, text: row.kind === "library" ? row.attribution || "" : "Original sound" + (row.artist ? " by " + row.artist : ""), link: "/sound.html?id=" + row.id, media: [] };
}
var goneListeners = [];
function onGone(fn) { goneListeners.push(fn); }
function gone(id) { goneListeners.forEach(function (f) { try { f(id); } catch (e) { /* a Live never stops a decision */ } }); }
/* The owner's decision on a sound (lib/moderation.js decide): removed takes it down everywhere; hidden does the same through the
   queue's state; keep brings it back, unless its own member took it down. */
async function applyDecision(sb, row, state) {
  var s = await load(sb, row.object_id);
  if (!s) return { changed: false };
  if (state === "removed") {
    var u = await sb.from("sounds").update({ status: "removed", removed_reason: "notice" }).eq("id", s.id);
    if (u.error) throw u.error;
  } else if (state === "kept" && s.status === "removed" && s.removed_reason !== "owner") await restored(sb, s.id);
  if (state !== "kept") gone(s.id);
  return { changed: true };
}
/* A counter-notice that stood (lib/safety.js restoreTick). An original whose track was deleted since stays down. */
async function restored(sb, id) {
  var s = await load(sb, id);
  if (!s || s.status !== "removed" || s.removed_reason === "owner") return false;
  var u = await sb.from("sounds").update({ status: "active", removed_reason: null }).eq("id", s.id);
  if (u.error) throw u.error;
  return true;
}

/* ══ a Live's music (lib/liveRoom.js music): the library only ══ */
async function forLive(deps, id) {
  return run(deps, async function () {
    var got = await one(deps, id);
    if (got.refusal) return got.refusal;
    if (got.row.kind !== "library") return fail(403, MESSAGES.liveLibrary, "library_only");
    return { now: shown(got.row) };
  });
}

module.exports = { LICENSES, LINK_SECONDS, PAGE, GRID_PAGE, R2_KEYS, COLUMNS, COVERS, MESSAGES, enabled, licenseOk, licenseLabel, coverFor, soundScan, missingSchema, shown, credit, creditLine,
  usable, forPosts, library, mine, page, posts, play, linkFor, r2Ready, choose, attach, detach, recount, saveTrack, editTrack, deleteTrack, syncTrack, withoutRemoved,
  itemFor, onGone, applyDecision, restored, forLive };
