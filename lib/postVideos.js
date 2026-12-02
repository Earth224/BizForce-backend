"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   VIDEO POSTS (CB6, Nov 30 2026; migration 214). A post of kind "video" is
   EITHER a short clip the member's phone made smaller and uploaded, OR a
   YouTube or TikTok link that the provider hosts.

   WHY THIS SHAPE: Supabase is on the Free plan (1 GB of files, 5 GB of egress
   a month) and the owner will not pay for more. So a clip is made small on the
   phone, loaded only when it is on screen, and a longer video is a link.

   A CLIP (the owner's rule 4: over 60 seconds is refused, with a link
   suggested):
     1. IN THE BROWSER (scripts/bf-composer.js): the clip's length is read
        (over CLIP_MAX_MS refused there); at most 720p and about 1.2 Mbps it is
        uploaded as it is, else it is re-encoded to that with the browser's own
        APIs; a small poster (its first frame) is made. No paid service and no
        server-side transcoding.
     2. POST /api/posts/video/upload-url { mime, bytes, duration_ms, width,
        height, poster_mime, poster_bytes }: the declared type (MP4 or WebM),
        size (under CLIP_MAX_BYTES, 15 MB) and length are checked; the shared
        storage guard and the account's storage are asked for both files; two
        signed upload URLs are made in bf-public at
        post-video/<user id>/<32 hex>.<mp4|webm> and the same name .jpg|.webp.
        The browser PUTs both.
     3. POST /api/posts { kind: "video", video: { path, poster_path,
        duration_ms, width, height }, ... }: lib/posts.js asks checkClip, which
        READS THE STORED CLIP AS A STREAM (memberVideos.openStream and
        measureStream, never whole in memory): at most CLIP_MAX_BYTES, its
        first bytes sniffed (memberVideos.sniffVideo: MP4 or WebM only, and the
        type its name says), its length read from the file the way
        lib/memberVideos.js does (an MP4's moov > mvhd, durationReader; a WebM
        has none to read, so the browser's measured length is taken only when
        memberVideos.browserDuration finds it plausible for the size). Over 60
        seconds, too big, not a video, or a length that cannot be known: both
        files are deleted, their storage released, and the post refused. The
        poster must be a JPEG or WebP under POSTER_MAX_BYTES.
        NAMED (Dec 1 2026, CB7, the owner's decision 2): THE CODEC. The video
        track's sample entry is read from moov in the same pass (videoCodec,
        through durationReader's onMoov). A QuickTime file (brand "qt  ")
        stored under .mp4 is accepted when its video track is H.264 (avc1):
        the phone sends a small iPhone .mov as it is, as video/mp4. HEVC
        (hvc1, hev1) is refused in any file: Android and Chrome on Windows
        cannot play it. BEFORE the sniff had to equal the name's type, so a
        .mov was always refused, and an HEVC MP4 passed.
   A LINK: youtube.com/watch?v=, youtu.be/, youtube.com/shorts/ and
   tiktok.com/@user/video/<id> are parsed here to the provider and the video id
   ONLY (never a whole URL, never HTML); vm.tiktok.com and tiktok.com/t/ short
   links are resolved on the server (lib/guardedFetch.js, every hop checked) to
   the full address, then parsed. Any other address is refused. The title, the
   channel and the thumbnail come from the provider's public oEmbed, read on the
   server and kept OEMBED_CACHE_MS; when it does not answer the post is still
   made, and the feed draws a plain card. A YouTube thumbnail is always
   img.youtube.com/vi/<id>/hqdefault.jpg (the address the site already allows).
   The feed plays a link in the provider's own player (YouTube's no-cookie
   player, TikTok's official embed), made only when the post is on screen.

   DELETING (the author): the clip and its poster are deleted from storage at
   once (deleteClipFiles), unless an open report or a live copyright notice
   holds the post, in which case lib/postRetention.js deletes them once nothing
   holds it. A post moderation removed keeps its files PHOTO_RELEASE_DAYS, then
   the same step deletes them. A file Storage refuses to delete goes to
   pending_storage_deletions (lib/accountFiles.js), which retries it.

   THE STORAGE METER (the owner's rule 2): the bytes of every clip whose files
   are still stored, against the plan's 1 GB (PLAN_BYTES), shown in the Command
   Center's platform section. At ALERT_SHARE (80%) the ops alert
   post_video_storage is raised; under it, the alert is resolved.

   NOTHING HERE TALKS TO THE NETWORK by itself: the Supabase client, its
   storage, the outbound requests and the alerts are passed in (deps), so
   scripts/checkVideoPosts.js runs all of it against fixtures.
   ══════════════════════════════════════════════════════════════════════════ */
const crypto = require("crypto");
const MV = require("./memberVideos");

const BUCKET = "bf-public";
const FOLDER = "post-video";
const MB = 1024 * 1024;
const CLIP_MAX_BYTES = 15 * MB;
const CLIP_MAX_MS = 60000;
const CLIP_MAX_EDGE = 4096;
const POSTER_MAX_BYTES = 300 * 1024;
// What the browser aims for (scripts/bf-composer.js reads these through GET /api/posts/composer's video)
const TARGET_SHORT_EDGE = 720;
const TARGET_BITRATE = 1200000;
const TARGET_AUDIO_BITRATE = 96000;
const PLAN_BYTES = 1024 * MB;
const ALERT_SHARE = 0.8;
const ALERT_KEY = "post_video_storage";
const OEMBED_CACHE_MS = 24 * 60 * 60 * 1000;
const OEMBED_CACHE_MAX = 500;
const OEMBED_TIMEOUT_MS = 6000;
const TITLE_MAX = 300, CHANNEL_MAX = 200, THUMB_MAX = 2000;
const LINK_MAX = 500;
const PAGE = 1000, MAX_PAGES = 100;

const CLIP_TYPES = Object.freeze({ "video/mp4": "mp4", "video/webm": "webm" });
const POSTER_TYPES = Object.freeze({ "image/jpeg": "jpg", "image/webp": "webp" });
const CLIP_RE = /^post-video\/([0-9a-f-]{36})\/([0-9a-f]{32})\.(mp4|webm)$/;
const POSTER_RE = /^post-video\/([0-9a-f-]{36})\/([0-9a-f]{32})\.(jpg|webp)$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const YOUTUBE_ID_RE = /^[A-Za-z0-9_-]{11}$/;
const TIKTOK_ID_RE = /^[0-9]{1,30}$/;
const PROVIDERS = ["youtube", "tiktok"];

const LINK_HINT = "For a longer video, post a YouTube or TikTok link instead.";
const MESSAGES = Object.freeze({
  tooLong: "A clip is at most 60 seconds. " + LINK_HINT,
  /* NAMED (Dec 1 2026, CB7B, owner decision 4): the composer's words (scripts/bf-composer.js VMSG), the link hint said once.
     BEFORE tooBig "A clip is at most 15 MB after your phone makes it smaller. " + LINK_HINT and cantShrink "This phone can't
     make the clip smaller, and it is over 15 MB or 60 seconds. " + LINK_HINT */
  tooBig: "This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead.",
  cantShrink: "This phone can't prepare this clip. Post a YouTube or TikTok link instead.",
  type: "A clip must be an MP4 or WebM video.",
  notVideo: "That file isn't an MP4 or WebM video, so it was deleted.",
  lengthUnknown: "The clip's length couldn't be read, so it was deleted. Try again, or post a YouTube or TikTok link.",
  sizeBad: "Say the clip's size in bytes.",
  lengthBad: "Say the clip's length in milliseconds.",
  dims: "Say the clip's width and height in pixels.",
  poster: "The clip's preview picture must be a JPEG or WebP under 300 KB.",
  posterGone: "The clip's preview picture hasn't reached storage. Try again.",
  notYours: "That clip isn't one you uploaded.",
  missing: "The clip hasn't reached storage yet. Try again.",
  unreadable: "The clip couldn't be read just now, so nothing was posted. Try again in a minute.",
  prepare: "The upload couldn't be prepared just now. Try again.",
  link: "Paste a YouTube or TikTok video link: youtube.com/watch, youtu.be, youtube.com/shorts or tiktok.com/@name/video.",
  shortLink: "That TikTok short link couldn't be opened. Paste the video's full link from TikTok's Share, Copy link.",
  oneVideo: "A video post has a clip or a link, not both.",
  noVideo: "Add a clip or a YouTube or TikTok link to post a video.",
  videoPhotos: "A video post has no photos."
});

function refusal(status, error, reason, field) {
  var body = { error: error, reason: reason };
  if (field) body.field = field;
  return { status: status, body: body };
}
function isInt(v, lo, hi) { return typeof v === "number" && Number.isInteger(v) && v >= lo && v <= hi; }

/* ── paths ── */
function newName(randomBytes) { return (randomBytes || crypto.randomBytes)(16).toString("hex"); }
function clipPath(userId, name, ext) { return FOLDER + "/" + userId + "/" + name + "." + ext; }
function clipOwned(path, userId) {
  var m = CLIP_RE.exec(String(path || ""));
  return !!m && UUID_RE.test(String(userId)) && m[1] === userId;
}
function posterOwned(path, userId) {
  var m = POSTER_RE.exec(String(path || ""));
  return !!m && UUID_RE.test(String(userId)) && m[1] === userId;
}
function publicUrl(path, base) {
  if (!path || typeof base !== "string" || !/^https:\/\//.test(base)) return null;
  return base.replace(/\/+$/, "") + "/storage/v1/object/public/" + BUCKET + "/" + path;
}

/* ── 2. the upload URLs ── */
/* deps = { storage, guard(bytes), account(bucket, path, bytes), release(bucket, path), randomBytes? }. { status, body }. */
async function uploadUrl(deps, userId, input) {
  var b = input || {};
  var ext = typeof b.mime === "string" ? CLIP_TYPES[b.mime] : undefined;
  if (!ext) return refusal(400, MESSAGES.type, "type", "mime");
  if (!isInt(b.bytes, 1, Number.MAX_SAFE_INTEGER)) return refusal(400, MESSAGES.sizeBad, "bad_size", "bytes");
  if (b.bytes > CLIP_MAX_BYTES) return refusal(413, MESSAGES.tooBig, "too_big", "bytes");
  if (!isInt(b.duration_ms, 1, MV.DURATION_MAX_MS)) return refusal(400, MESSAGES.lengthBad, "bad_length", "duration_ms");
  if (b.duration_ms > CLIP_MAX_MS) return refusal(422, MESSAGES.tooLong, "too_long", "duration_ms");
  if (!isInt(b.width, 1, CLIP_MAX_EDGE) || !isInt(b.height, 1, CLIP_MAX_EDGE)) return refusal(400, MESSAGES.dims, "bad_dims", "width");
  var pext = typeof b.poster_mime === "string" ? POSTER_TYPES[b.poster_mime] : undefined;
  if (!pext || !isInt(b.poster_bytes, 1, POSTER_MAX_BYTES)) return refusal(400, MESSAGES.poster, "poster", "poster_mime");
  var full = await deps.guard(b.bytes + b.poster_bytes);
  if (full) return full;
  var name = newName(deps.randomBytes);
  var path = clipPath(userId, name, ext), poster = clipPath(userId, name, pext);
  var counted = await deps.account(BUCKET, path, b.bytes);
  if (counted) return counted;
  var countedPoster = await deps.account(BUCKET, poster, b.poster_bytes);
  if (countedPoster) { await deps.release(BUCKET, path); return countedPoster; }
  var a = await deps.storage.from(BUCKET).createSignedUploadUrl(path);
  var p = a && !a.error ? await deps.storage.from(BUCKET).createSignedUploadUrl(poster) : null;
  if (!a || a.error || !a.data || typeof a.data.signedUrl !== "string" || !p || p.error || !p.data || typeof p.data.signedUrl !== "string") {
    await deps.release(BUCKET, path);
    await deps.release(BUCKET, poster);
    return refusal(503, MESSAGES.prepare, "storage");
  }
  return { status: 200, body: { clip: { upload_url: a.data.signedUrl, path: path, mime: b.mime }, poster: { upload_url: p.data.signedUrl, path: poster, mime: b.poster_mime },
    max_bytes: CLIP_MAX_BYTES, max_ms: CLIP_MAX_MS } };
}

/* ── 3. the stored clip, checked before the post is made ── */
function sniffPoster(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "jpg";
  if (buf.toString("latin1", 0, 4) === "RIFF" && buf.toString("latin1", 8, 12) === "WEBP") return "webp";
  return null;
}
async function removeBoth(deps, paths) {
  var list = paths.filter(Boolean);
  try {
    var r = await deps.storage.from(BUCKET).remove(list);
    if (r && r.error) throw r.error;
  } catch (e) {
    if (typeof deps.queueDeletion === "function") await deps.queueDeletion(list.map(function (x) { return { bucket: BUCKET, path: x }; }), e);
  }
  for (var i = 0; i < list.length; i++) { if (typeof deps.release === "function") await deps.release(BUCKET, list[i]); }
}
/* The clip as a Node stream from bf-public, or null when it is not there. */
async function openClip(storage, path) {
  var got = await storage.from(BUCKET).download(path).asStream();
  if (!got || got.error || !got.data) return null;
  var body = got.data;
  if (typeof body.getReader === "function") return require("stream").Readable.fromWeb(body);
  if (typeof body.on === "function" && typeof body.pipe === "function") return body;
  return null;
}
/* NAMED (Dec 1 2026, CB7): the video track's sample entry type (avc1, hvc1, hev1, ...) in moov's body (its children), or null:
   the first trak whose mdia > hdlr handler is "vide", its mdia > minf > stbl > stsd's first entry. Every box bounded by its parent. */
function boxKids(b, s, e, cb) {
  var p = s;
  while (p + 8 <= e) {
    var len = b.readUInt32BE(p), t = b.toString("latin1", p + 4, p + 8), hd = 8;
    if (len === 1) { if (p + 16 > e) return; var big = b.readBigUInt64BE(p + 8); if (big > BigInt(e - p)) return; len = Number(big); hd = 16; }
    else if (len === 0) len = e - p;
    if (len < hd || p + len > e) return;
    if (cb(t, p + hd, p + len) === false) return;
    p += len;
  }
}
function videoCodec(body) {
  if (!Buffer.isBuffer(body)) return null;
  var found = null;
  boxKids(body, 0, body.length, function (t, s, e) {
    if (t !== "trak") return;
    var vide = false, codec = null;
    boxKids(body, s, e, function (t2, s2, e2) {
      if (t2 !== "mdia") return;
      boxKids(body, s2, e2, function (t3, s3, e3) {
        if (t3 === "hdlr" && e3 - s3 >= 12) vide = body.toString("latin1", s3 + 8, s3 + 12) === "vide";
        if (t3 === "minf") boxKids(body, s3, e3, function (t4, s4, e4) {
          if (t4 === "stbl") boxKids(body, s4, e4, function (t5, s5, e5) { if (t5 === "stsd" && e5 - s5 >= 16) codec = body.toString("latin1", s5 + 12, s5 + 16); });
        });
      });
    });
    if (vide && codec) { found = codec; return false; }
  });
  return found;
}
const HEVC_CODECS = Object.freeze(["hvc1", "hev1"]);
/* NAMED (Dec 1 2026, CB7, the owner's decision 2): what the sniff and the codec allow for the name's type. BEFORE sniff === ext. */
function sniffOk(sniff, ext, codec) {
  if (HEVC_CODECS.indexOf(codec) !== -1) return false;
  if (sniff === ext) return true;
  return ext === "mp4" && sniff === "mov" && codec === "avc1";
}
/* deps = { storage, release, queueDeletion? }; video = { path, poster_path, duration_ms, width, height }.
   { fields } (the posts columns) or { refusal: { status, body } } (both files deleted when they were read and refused). */
async function checkClip(deps, userId, video) {
  var v = video || {};
  if (!clipOwned(v.path, userId) || !posterOwned(v.poster_path, userId)) return { refusal: refusal(403, MESSAGES.notYours, "not_yours", "video") };
  if (CLIP_RE.exec(v.path)[2] !== POSTER_RE.exec(v.poster_path)[2]) return { refusal: refusal(403, MESSAGES.notYours, "not_yours", "video") };
  if (!isInt(v.width, 1, CLIP_MAX_EDGE) || !isInt(v.height, 1, CLIP_MAX_EDGE)) return { refusal: refusal(400, MESSAGES.dims, "bad_dims", "video") };
  var ext = CLIP_RE.exec(v.path)[3];
  var stream;
  try { stream = await openClip(deps.storage, v.path); } catch (e) { return { refusal: refusal(503, MESSAGES.unreadable, "unreadable") }; }
  if (!stream) return { refusal: refusal(404, MESSAGES.missing, "missing", "video") };
  var m, codec = null;
  // NAMED (Dec 1 2026, CB7): the video track's codec from moov, in the same pass
  try { m = await MV.measureStream(stream, CLIP_MAX_BYTES, ext === "webm" ? null : MV.durationReader({ onMoov: function (body) { codec = videoCodec(body); } })); }
  catch (e) { return { refusal: refusal(503, MESSAGES.unreadable, "unreadable") }; }
  var no = null;
  if (m.tooBig) no = refusal(413, MESSAGES.tooBig, "too_big", "video");
  else if (!sniffOk(MV.sniffVideo(m.head), ext, codec)) no = refusal(415, MESSAGES.notVideo, "not_video", "video");
  var ms = no ? null : (m.durationMs !== null ? m.durationMs : MV.browserDuration(v.duration_ms, m.bytes));
  if (!no && ms === null) no = refusal(422, MESSAGES.lengthUnknown, "length_unknown", "video");
  if (!no && ms > CLIP_MAX_MS) no = refusal(422, MESSAGES.tooLong, "too_long", "video");
  if (!no) {
    var pg = await deps.storage.from(BUCKET).download(v.poster_path);
    if (!pg || pg.error || !pg.data) no = refusal(404, MESSAGES.posterGone, "poster_missing", "video");
    else {
      var buf = Buffer.from(await pg.data.arrayBuffer());
      if (buf.length > POSTER_MAX_BYTES || sniffPoster(buf) !== POSTER_RE.exec(v.poster_path)[3]) no = refusal(415, MESSAGES.poster, "poster", "video");
    }
  }
  if (no) {
    await removeBoth(deps, [v.path, v.poster_path]);
    no.body.deleted = true;
    return { refusal: no };
  }
  return { fields: { video_path: v.path, video_poster_path: v.poster_path, video_bytes: m.bytes, video_duration_s: Math.round(ms / 10) / 100,
    video_width: v.width, video_height: v.height } };
}

/* ── links ── */
/* { provider, id } for a full link, { short: url } for a TikTok short link to resolve, or null for anything else. */
function parseLink(raw) {
  if (typeof raw !== "string") return null;
  var s = raw.trim();
  if (!s || s.length > LINK_MAX) return null;
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  var u;
  try { u = new URL(s); } catch (e) { return null; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (u.username || u.password || (u.port && u.port !== "443" && u.port !== "80")) return null;
  var host = u.hostname.toLowerCase(), parts = u.pathname.split("/").filter(Boolean);
  if (host === "youtu.be") return parts.length === 1 && YOUTUBE_ID_RE.test(parts[0]) ? { provider: "youtube", id: parts[0] } : null;
  if (host === "youtube.com" || host === "www.youtube.com" || host === "m.youtube.com") {
    if (parts.length === 1 && parts[0] === "watch") { var v = u.searchParams.get("v"); return v && YOUTUBE_ID_RE.test(v) ? { provider: "youtube", id: v } : null; }
    if (parts.length === 2 && parts[0] === "shorts" && YOUTUBE_ID_RE.test(parts[1])) return { provider: "youtube", id: parts[1] };
    return null;
  }
  if (host === "tiktok.com" || host === "www.tiktok.com" || host === "m.tiktok.com") {
    if (parts.length === 3 && /^@[A-Za-z0-9._]{1,40}$/.test(parts[0]) && parts[1] === "video" && TIKTOK_ID_RE.test(parts[2])) return { provider: "tiktok", id: parts[2], user: parts[0] };
    if (parts.length === 2 && parts[0] === "t" && /^[A-Za-z0-9]{4,20}$/.test(parts[1])) return { short: "https://www.tiktok.com/t/" + parts[1] + "/" };
    return null;
  }
  if (host === "vm.tiktok.com" || host === "vt.tiktok.com") return parts.length === 1 && /^[A-Za-z0-9]{4,20}$/.test(parts[0]) ? { short: "https://" + host + "/" + parts[0] + "/" } : null;
  return null;
}
/* A short link's full address: deps.fetchPage (lib/guardedFetch.js guardedFetch: every hop checked) follows the redirects; the
   first address on the way that parses as a TikTok video is the one. A refusal still carries the chain it followed. */
async function resolveShort(deps, url) {
  if (typeof deps.fetchPage !== "function") return null;
  var chain = [];
  try {
    var r = await deps.fetchPage(url, { timeoutMs: OEMBED_TIMEOUT_MS });
    chain = (r && r.chain ? r.chain.map(function (c) { return c.url; }) : []).concat(r && r.url ? [r.url] : []);
  } catch (e) { chain = e && e.chain ? e.chain.map(function (c) { return c.url; }) : []; }
  for (var i = 0; i < chain.length; i++) {
    var p = parseLink(chain[i]);
    if (p && p.provider === "tiktok") return p;
  }
  return null;
}

var oembedCache = new Map();
function cut(s, n) { return typeof s === "string" && s.trim() ? Array.from(s.replace(/\s+/g, " ").trim()).slice(0, n).join("") : null; }
function youtubeThumb(id) { return "https://img.youtube.com/vi/" + id + "/hqdefault.jpg"; }
/* { title, channel, thumb } from the provider's public oEmbed, or null when it does not answer. Kept OEMBED_CACHE_MS. */
async function oembed(deps, link) {
  var key = link.provider + ":" + link.id, nowMs = typeof deps.clock === "function" ? deps.clock() : Date.now();
  var hit = oembedCache.get(key);
  if (hit && nowMs - hit.at < OEMBED_CACHE_MS) return hit.value;
  if (typeof deps.request !== "function") return null;
  var target = link.provider === "youtube" ? "https://www.youtube.com/watch?v=" + link.id : "https://www.tiktok.com/" + (link.user || "@") + "/video/" + link.id;
  var url = (link.provider === "youtube" ? "https://www.youtube.com/oembed?format=json&url=" : "https://www.tiktok.com/oembed?url=") + encodeURIComponent(target);
  var value = null;
  try {
    var r = await deps.request(url, { method: "GET", headers: { "Accept": "application/json" }, timeoutMs: OEMBED_TIMEOUT_MS });
    var j = r && r.status === 200 && r.json && typeof r.json === "object" ? r.json : null;
    if (j) {
      var thumb = link.provider === "youtube" ? youtubeThumb(link.id) : (typeof j.thumbnail_url === "string" && /^https:\/\//.test(j.thumbnail_url) && j.thumbnail_url.length <= THUMB_MAX ? j.thumbnail_url : null);
      value = { title: cut(j.title, TITLE_MAX), channel: cut(j.author_name, CHANNEL_MAX), thumb: thumb };
    }
  } catch (e) { value = null; }
  if (value) {
    if (oembedCache.size >= OEMBED_CACHE_MAX) oembedCache.delete(oembedCache.keys().next().value);
    oembedCache.set(key, { at: nowMs, value: value });
  }
  return value;
}
function clearCache() { oembedCache.clear(); }
/* The posts columns for a link, or { refusal }. A failed oEmbed still makes the post (title, channel null; YouTube keeps its
   thumbnail, which is built from the id). */
async function linkFields(deps, raw) {
  var p = parseLink(raw);
  if (p && p.short) {
    p = await resolveShort(deps, p.short);
    if (!p) return { refusal: refusal(400, MESSAGES.shortLink, "short_link", "video_link") };
  }
  if (!p || !p.provider) return { refusal: refusal(400, MESSAGES.link, "link", "video_link") };
  var o = await oembed(deps, p);
  return { fields: { video_provider: p.provider, video_provider_id: p.id, video_title: o ? o.title : null, video_channel: o ? o.channel : null,
    video_thumb_url: o ? o.thumb : (p.provider === "youtube" ? youtubeThumb(p.id) : null) } };
}

/* The composer's link card before posting (POST /api/posts/video/link): the same reading as a post's link, nothing stored.
   { status, body: { video: { kind: "link", provider, id, title, channel, thumb_url, embed_url } } } or a refusal. */
async function linkPreview(deps, input) {
  var raw = input && typeof input.url === "string" ? input.url : "";
  if (!raw.trim()) return refusal(400, MESSAGES.link, "link", "url");
  var got = await linkFields(deps, raw);
  if (got.refusal) return got.refusal;
  var f = got.fields;
  return { status: 200, body: { video: shown({ kind: "video", video_provider: f.video_provider, video_provider_id: f.video_provider_id, video_title: f.video_title,
    video_channel: f.video_channel, video_thumb_url: f.video_thumb_url }, null) } };
}

/* What a reader is shown of a post's video (null when it has none, or its files are gone). */
function shown(row, base) {
  if (!row || row.kind !== "video") return null;
  if (row.video_path) {
    if (row.video_files_deleted_at) return null;
    return { kind: "clip", url: publicUrl(row.video_path, base), poster_url: publicUrl(row.video_poster_path, base), duration_s: Number(row.video_duration_s) || 0,
      width: row.video_width, height: row.video_height };
  }
  if (PROVIDERS.indexOf(row.video_provider) !== -1) {
    var yt = row.video_provider === "youtube";
    var okId = yt ? YOUTUBE_ID_RE.test(row.video_provider_id) : TIKTOK_ID_RE.test(row.video_provider_id);
    if (!okId) return null;
    return { kind: "link", provider: row.video_provider, id: row.video_provider_id, title: row.video_title || null, channel: row.video_channel || null,
      thumb_url: row.video_thumb_url || null, embed_url: embedUrl(row.video_provider, row.video_provider_id) };
  }
  return null;
}
/* The provider's own player: YouTube's no-cookie player, TikTok's official embed player. Built from the id alone. */
function embedUrl(provider, id) {
  if (provider === "youtube" && YOUTUBE_ID_RE.test(id)) return "https://www.youtube-nocookie.com/embed/" + id + "?playsinline=1&rel=0&modestbranding=1";
  if (provider === "tiktok" && TIKTOK_ID_RE.test(id)) return "https://www.tiktok.com/player/v1/" + id + "?music_info=0&description=0";
  return null;
}

/* ── deleting a clip's files ── */
/* deps = { sb, storage, release, queueDeletion?, now() }. Deletes the clip and its poster and records it on the post
   (video_files_deleted_at). { deleted: true } or { deleted: false } when the post has no stored clip. */
async function deleteClipFiles(deps, post) {
  if (!post || !post.video_path || post.video_files_deleted_at) return { deleted: false };
  await removeBoth(deps, [post.video_path, post.video_poster_path]);
  var u = await deps.sb.from("posts").update({ video_files_deleted_at: deps.now() }).eq("id", post.id).is("video_files_deleted_at", null);
  if (u && u.error) throw u.error;
  return { deleted: true };
}

/* ── the storage meter ── */
/* { bytes, clips, limit_bytes, percent, alert_percent, alerting } over every clip whose files are still stored. Throws when
   unreadable (the Command Center then says it could not be read). */
async function meter(sb) {
  var bytes = 0, clips = 0;
  for (var page = 0; page < MAX_PAGES; page++) {
    var r = await sb.from("posts").select("id, video_bytes").not("video_path", "is", null).is("video_files_deleted_at", null)
      .order("id", { ascending: true }).range(page * PAGE, page * PAGE + PAGE - 1);
    if (r.error) throw r.error;
    var rows = r.data || [];
    rows.forEach(function (x) { bytes += Number(x.video_bytes) || 0; clips++; });
    if (rows.length < PAGE) return meterOf(bytes, clips);
  }
  throw new Error("posts has more video rows than the meter reads");
}
function meterOf(bytes, clips) {
  return { bytes: bytes, clips: clips, limit_bytes: PLAN_BYTES, percent: Math.round(bytes * 1000 / PLAN_BYTES) / 10,
    alert_percent: ALERT_SHARE * 100, alerting: bytes >= PLAN_BYTES * ALERT_SHARE };
}
/* Raises the ops alert at ALERT_SHARE and over, resolves it under. alerts = lib/opsAlert.js's instance. Never throws. */
async function noteMeter(alerts, m) {
  try {
    if (!alerts || !m) return null;
    if (m.alerting) {
      await alerts.raise(ALERT_KEY, { what: "Post videos use " + m.percent + "% of the storage plan",
        error: "Post video clips hold " + Math.round(m.bytes / MB) + " MB of the plan's " + Math.round(PLAN_BYTES / MB) + " MB (" + m.clips + " clips). The alert is at " + (ALERT_SHARE * 100) + "%.",
        fingerprint: "post_video_storage:" + Math.floor(m.percent / 5) * 5, where: "Command Center, the platform section's Post videos line", log_tag: "[PostVideos][STORAGE]" });
      return "raised";
    }
    await alerts.resolve(ALERT_KEY);
    return "resolved";
  } catch (e) {
    console.error("[PostVideos] the storage alert could not be noted (" + ((e && e.message) || e) + ").");
    return null;
  }
}
/* The meter, then the alert, after a clip is posted: never awaited by the route, never fails the post. */
function startMeter(deps) {
  if (!deps || !deps.sb || !deps.alerts) return null;
  return meter(deps.sb).then(function (m) { return noteMeter(deps.alerts, m); }).catch(function (e) {
    console.warn("[PostVideos] the storage meter could not be read (" + ((e && (e.code || e.message)) || "error") + ").");
    return null;
  });
}

/* What the composer is told (GET /api/posts/composer video). */
function composerLimits() {
  return { max_bytes: CLIP_MAX_BYTES, max_ms: CLIP_MAX_MS, short_edge: TARGET_SHORT_EDGE, bitrate: TARGET_BITRATE, audio_bitrate: TARGET_AUDIO_BITRATE,
    poster_max_bytes: POSTER_MAX_BYTES, types: Object.keys(CLIP_TYPES) };
}

module.exports = {
  BUCKET, FOLDER, CLIP_MAX_BYTES, CLIP_MAX_MS, CLIP_MAX_EDGE, POSTER_MAX_BYTES, TARGET_SHORT_EDGE, TARGET_BITRATE, TARGET_AUDIO_BITRATE,
  PLAN_BYTES, ALERT_SHARE, ALERT_KEY, OEMBED_CACHE_MS, CLIP_TYPES, POSTER_TYPES, CLIP_RE, POSTER_RE, YOUTUBE_ID_RE, TIKTOK_ID_RE, PROVIDERS,
  MESSAGES, LINK_HINT, HEVC_CODECS,
  videoCodec, sniffOk,   // NAMED (Dec 1 2026, CB7)
  clipOwned, posterOwned, publicUrl, uploadUrl, sniffPoster, checkClip, parseLink, resolveShort, oembed, clearCache, linkFields, linkPreview, shown, embedUrl,
  deleteClipFiles, meter, meterOf, noteMeter, startMeter, composerLimits
};
