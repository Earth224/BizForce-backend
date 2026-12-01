#!/usr/bin/env node
/* ══════════════════════════════════════════════════════════════════════════
   scripts/checkVideoPosts.js — video posts (CB6, Nov 30 2026; migration 214;
   lib/postVideos.js; the owner's boards CB6Upload, CB6Shrinking, CB6Link,
   CB6Feed and CB6FeedLink).

     A. THE UPLOAD ADDRESSES (POST /api/posts/video/upload-url): a 42 s clip
        within 15 MB gets two signed addresses under post-video/<id>/, the clip
        and its picture named alike; 61 s is refused with the sentence that
        suggests a YouTube or TikTok link; 16 MB, another type and a big
        picture are refused; a full storage guard or account signs nothing.
     B. THE STORED CLIP (lib/postVideos.js checkClip), read as a stream: a
        42 s MP4 the phone's own writer made (scripts/bf-video-shrink.js mp4)
        passes with its length read from the file; 61 s, 16 MB, a fake MP4
        (refused by its first bytes), a wrong picture and another member's
        files are refused, and a refused clip's two files are deleted.
     C. LINKS: youtube.com/watch, youtu.be, youtube.com/shorts and
        tiktok.com/@user/video/<id> parse to the provider and the id, any other
        address is refused; a vm.tiktok.com short link is followed on the
        server; only the provider, the id and the oEmbed title, channel and
        thumbnail are stored; a failed oEmbed still makes a plain card; oEmbed
        is cached; the players are youtube-nocookie.com and TikTok's own.
     D. POSTS (lib/posts.js, in memory): a clip post and a link post are made;
        the caption is screened like every post; a free account may post a
        video as its share post (a text one still may not); photos with a
        video, both kinds, or neither are refused; deleting a clip post
        deletes both files, unless a report holds it; the one-step Offer keeps
        a video post a video.
     E. RETENTION (lib/postRetention.js): an author-removed post's files go at
        once, a moderation-removed one's after 30 days, never while held;
        clips never posted are swept after 24 hours, named ones never.
     F. THE METER: 80% of the 1 GB plan alerts and raises the ops alert, 79%
        does not (and resolves it); the meter sums every stored clip.
     G. THE FEED (scripts/bf-feed.js in jsdom): a clip is <video preload="none">
        with no address until it is on screen; nothing loads and no player is
        made for a post off screen; it plays muted; one plays at a time; a link's
        player is made on screen and removed off it; the mute button turns
        sound on.
     H. THE COMPOSER (scripts/bf-composer.js in jsdom, video mode): the boards'
        words; a 75 s 1080p clip is refused before anything is sent; a 40 s
        1080p clip is made smaller to 720p, its two files sent, then Post makes
        a video post; a link shows its card and posts the link; a free account
        may post a video. The Create sheet's Video opens video mode.
        THE SECOND SHRINK PASS (CB6B, Dec 1 2026, the owner's decision 1): a
        first pass under 15 MB does no second pass; a first pass over 15 MB is
        made smaller again from the original at a bitrate chosen from the first
        result (to land under about 14 MB) and 540p when the encoder overshot,
        with "Making it smaller (second pass)"; a second pass under 15 MB
        uploads; one still over is refused with the link suggestion.
     I. MIGRATION 214 AND THE CSP: paste-safe; the CHECKs as the code; frame-src
        gains only www.tiktok.com.

   Fixtures only: no network, no database, no model calls. MUTATE=<name>
   breaks one rule; each must turn the run red. MUTATE=all runs every one.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";
const vm = require("vm");
const { Readable } = require("stream");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");
const CATEGORY_ROWS = require("./_categories").rows();

const PVF = "@lib/postVideos.js", POSTS = "@lib/posts.js", RET = "@lib/postRetention.js", OL = "@lib/offerListing.js", MVF = "@lib/memberVideos.js";
const MIG = "@supabase/migrations/214_video_posts.sql";
const FEED = "scripts/bf-feed.js", COMP = "scripts/bf-composer.js", SHRINK = "scripts/bf-video-shrink.js", BAR = "scripts/bf-tabbar.js", HEAD = "_headers", COMPOSE = "compose.html";
const MUTATIONS = {
  // A: the upload addresses
  "upload-length-unchecked": [[PVF, "  if (b.duration_ms > CLIP_MAX_MS) return refusal(422, MESSAGES.tooLong, \"too_long\", \"duration_ms\");\n", ""]],
  "upload-size-unchecked":   [[PVF, "  if (b.bytes > CLIP_MAX_BYTES) return refusal(413, MESSAGES.tooBig, \"too_big\", \"bytes\");\n", ""]],
  "upload-any-type":         [[PVF, "  if (!ext) return refusal(400, MESSAGES.type, \"type\", \"mime\");", "  if (!ext) ext = \"mp4\";"]],
  // B: the stored clip
  "stored-length-unchecked": [[PVF, "  if (!no && ms > CLIP_MAX_MS) no = refusal(422, MESSAGES.tooLong, \"too_long\", \"video\");\n", ""]],
  "stored-size-unchecked":   [[PVF, "  if (m.tooBig) no = refusal(413, MESSAGES.tooBig, \"too_big\", \"video\");", "  if (false) no = null;"]],
  "no-sniff":                [[PVF, "  else if (MV.sniffVideo(m.head) !== ext) no = refusal(415, MESSAGES.notVideo, \"not_video\", \"video\");", "  else if (false) no = null;"]],
  "refused-files-kept":      [[PVF, "    await removeBoth(deps, [v.path, v.poster_path]);\n    no.body.deleted = true;", "    no.body.deleted = true;"]],
  "poster-unchecked":        [[PVF, "      if (buf.length > POSTER_MAX_BYTES || sniffPoster(buf) !== POSTER_RE.exec(v.poster_path)[3]) no =", "      if (false) no ="]],
  "others-files":            [[PVF, "  if (!clipOwned(v.path, userId) || !posterOwned(v.poster_path, userId)) return", "  if (false) return"]],
  "length-from-browser":     [[PVF, "  var ms = no ? null : (m.durationMs !== null ? m.durationMs : MV.browserDuration(v.duration_ms, m.bytes));", "  var ms = no ? null : MV.browserDuration(v.duration_ms, m.bytes);"]],
  // C: links
  "shorts-refused":          [[PVF, "    if (parts.length === 2 && parts[0] === \"shorts\" && YOUTUBE_ID_RE.test(parts[1])) return { provider: \"youtube\", id: parts[1] };\n", ""]],
  "youtu-be-refused":        [[PVF, "  if (host === \"youtu.be\") return parts.length === 1 && YOUTUBE_ID_RE.test(parts[0]) ? { provider: \"youtube\", id: parts[0] } : null;", "  if (host === \"youtu.be\") return null;"]],
  "tiktok-refused":          [[PVF, "    if (parts.length === 3 && /^@[A-Za-z0-9._]{1,40}$/.test(parts[0]) && parts[1] === \"video\" && TIKTOK_ID_RE.test(parts[2])) return { provider: \"tiktok\", id: parts[2], user: parts[0] };\n", ""]],
  "any-host":                [[PVF, "  return null;\n}\n/* A short link's full address", "  return parts.length ? { provider: \"youtube\", id: \"dQw4w9WgXcQ\" } : null;\n}\n/* A short link's full address"]],
  "short-unresolved":        [[PVF, "    if (p && p.provider === \"tiktok\") return p;", "    if (false) return p;"]],
  "oembed-fail-refuses":     [[PVF, "  var o = await oembed(deps, p);\n", "  var o = await oembed(deps, p);\n  if (!o) return { refusal: refusal(502, MESSAGES.link, \"oembed\", \"video_link\") };\n"]],
  "oembed-uncached":         [[PVF, "  if (hit && nowMs - hit.at < OEMBED_CACHE_MS) return hit.value;\n", ""]],
  "embed-with-cookies":      [[PVF, "\"https://www.youtube-nocookie.com/embed/\"", "\"https://www.youtube.com/embed/\""]],
  // D: posts
  "kinds-no-video":          [[POSTS, "const KINDS_NOW = [\"text\", \"photo\", \"video\"];", "const KINDS_NOW = [\"text\", \"photo\"];"]],
  "video-with-photos":       [[POSTS, "    if (media.length) return { status: 400, error: PV.MESSAGES.videoPhotos, field: \"media\" };\n", ""]],
  "both-videos":             [[POSTS, "    if (hasClip && hasLink) return { status: 400, error: PV.MESSAGES.oneVideo, field: \"video\" };\n", ""]],
  "free-video-refused":      [[POSTS, "if (v.intent === \"share\" && v.kind !== \"photo\" && v.kind !== \"video\") return", "if (v.intent === \"share\" && v.kind !== \"photo\") return"]],
  "caption-unscreened":      [[POSTS, "  var screened = screenText(deps, { body: v.body });\n  if (!screened.ok)", "  var screened = { ok: true };\n  if (!screened.ok)"]],
  "clip-unchecked":          [[POSTS, "    var got = v.video ? await PV.checkClip(videoDeps(deps), userId, v.video) :", "    var got = v.video ? { fields: { video_path: v.video.path, video_poster_path: v.video.poster_path, video_bytes: 1, video_duration_s: 1, video_width: 1, video_height: 1 } } :"]],
  "delete-post-keeps-clip":  [[POSTS, "      if (!held.has(post.id)) await PV.deleteClipFiles(videoDeps(deps), post);\n", ""]],
  "delete-ignores-hold":     [[POSTS, "      if (!held.has(post.id)) await PV.deleteClipFiles(videoDeps(deps), post);", "      if (true) await PV.deleteClipFiles(videoDeps(deps), post);"]],
  "decorate-no-video":       [[POSTS, "      video: PV.shown(p, deps.env && deps.env.SUPABASE_URL),", "      video: null,"]],
  "delete-keeps-files":      [[PVF, "  await removeBoth(deps, [post.video_path, post.video_poster_path]);\n  var u = await", "  var u = await"]],
  "offer-video-to-text":     [[OL, "if (post.kind !== \"video\" && (!Array.isArray(post.media) || !post.media.length)) {", "if ((!Array.isArray(post.media) || !post.media.length)) {"]],
  // E: retention
  "retention-author-waits":  [[RET, "return p.removed_reason === \"author\" || (p.removed_at && p.removed_at < cutoff);", "return p.removed_at && p.removed_at < cutoff;"]],
  "retention-ignores-hold":  [[RET, "    if (held.has(rows[i].id)) continue;\n", ""]],
  "sweep-named-too":         [[RET, "  var gone = old.filter(function (p) { return !named.has(p); });", "  var gone = old;"]],
  "sweep-young-too":         [[RET, "isFinite(at) && at < cutoff && old.length < SWEEP_MAX", "isFinite(at) && old.length < SWEEP_MAX"]],
  // F: the meter
  "meter-alerts-at-79":      [[PVF, "alerting: bytes >= PLAN_BYTES * ALERT_SHARE }", "alerting: bytes >= PLAN_BYTES * 0.79 }"]],
  "meter-alerts-over-80":    [[PVF, "alerting: bytes >= PLAN_BYTES * ALERT_SHARE }", "alerting: bytes > PLAN_BYTES * ALERT_SHARE }"]],
  "alert-never-raised":      [[PVF, "    if (m.alerting) {", "    if (false) {"]],
  // G: the feed
  "feed-preload-auto":       [[FEED, "'<video preload=\"none\" muted playsinline loop'", "'<video preload=\"auto\" muted playsinline loop'"]],
  "feed-src-at-once":        [[FEED, "' aria-label=\"Video\"></video>'", "' src=\"' + esc(safeUrl(v.url)) + '\" aria-label=\"Video\"></video>'"]],
  "feed-sound-on":           [[FEED, "  var video = { sound: false, active: null, io: null, seen: new Map() };", "  var video = { sound: true, active: null, io: null, seen: new Map() };"]],
  "feed-two-at-once":        [[FEED, "    if (video.active && video.active !== box) stopVideo(video.active);\n", ""]],
  "feed-player-at-once":     [[FEED, "    video.io.observe(box);\n", "    video.io.observe(box);\n    if (box.getAttribute(\"data-video\") === \"link\") startVideo(box);\n"]],
  "feed-player-stays":       [[FEED, "    if (fr) fr.parentNode.removeChild(fr);   // the player goes with the post off screen\n", ""]],
  "feed-mute-dead":          [[FEED, "    box.querySelector(\".bfp-mute\").addEventListener(\"click\", toggle);\n", ""]],
  // H: the composer and the shrinker
  "composer-no-length":      [[COMP, "        if (plan.action === \"too_long\") throw new Error(VMSG.tooLong);\n", ""]],
  "composer-post-early":     [[COMP, "    function setBusy(on) { vbusy = on; post.disabled = on; }", "    function setBusy(on) { vbusy = on; }"]],
  "composer-free-photo":     [[COMP, "if (tier === \"free\" && intent() === \"share\" && !photos.length && !isVideo) {", "if (tier === \"free\" && intent() === \"share\" && !photos.length) {"]],
  "composer-no-link-card":   [[COMP, "        vlink = d.video; vCard(d.video);", "        vlink = d.video;"]],
  "shrink-as-is-always":     [[SHRINK, "    if (okType && short <= L.short_edge && bps <= L.bitrate * 1.35 && info.bytes <= L.max_bytes) return { action: \"as_is\" };", "    if (okType) return { action: \"as_is\" };"]],
  "shrink-keeps-1080":       [[SHRINK, "var short = Math.min(info.width, info.height), k = short > L.short_edge ? L.short_edge / short : 1;", "var short = Math.min(info.width, info.height), k = 1;"]],
  "shrink-mvhd-zero":        [[SHRINK, "u32(1000), u32(Math.round(durationMs)), u32(0x10000)", "u32(1000), u32(0), u32(0x10000)"]],
  "no-second-pass":          [[COMP, "            var two = S.secondPass(info, vlimits, first.blob.size);", "            var two = null;"]],
  "second-pass-always":      [[SHRINK, "    if (!(firstBytes > L.max_bytes) || !info || !(info.duration_ms > 0)) return null;", "    if (!info || !(info.duration_ms > 0)) return null;"]],
  "second-pass-same-rate":   [[SHRINK, "    var bitrate = Math.max(SECOND_MIN_BPS, Math.floor(room / over * SECOND_MARGIN));", "    var bitrate = L.bitrate;"]],
  "second-pass-keeps-720":   [[SHRINK, "    var edge = Math.min(L.short_edge, low ? SECOND_LOW_EDGE : L.short_edge);", "    var edge = L.short_edge;"]],
  "second-pass-always-540":  [[SHRINK, "    var low = over > SECOND_DROP_OVER || bitrate < L.bitrate * SECOND_DROP_BELOW;", "    var low = true;"]],
  "second-pass-first-limits":[[COMP, "            return S.shrink(f, info, two.L, function (share)", "            return S.shrink(f, info, vlimits, function (share)"]],
  "second-pass-no-line":     [[COMP, "    shrinking2: \"Making it smaller (second pass)\"", "    shrinking2: \"Making it smaller\""]],
  "too-big-uploads":         [[COMP, "        if (out.blob.size > vlimits.max_bytes) throw new Error(VMSG.tooBig);\n", ""]],
  "create-video-soon":       [[BAR, "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", href: \"/compose.html?video=1\", modal: { video: true },", "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", soon: true,"]],
  // I: migration 214 and the CSP
  "mig-61-seconds":          [[MIG, "AND video_duration_s > 0 AND NOT (video_duration_s > 60)", "AND video_duration_s > 0 AND NOT (video_duration_s > 61)"]],
  "mig-any-provider":        [[MIG, "AND video_provider IN ('youtube', 'tiktok')", "AND video_provider IS NOT NULL"]],
  "csp-no-tiktok":           [[HEAD, "https://player.vimeo.com https://www.tiktok.com;", "https://player.vimeo.com;"]]
};
const T = H.setup(__filename, MUTATIONS, [PVF, POSTS, RET, OL, MVF, MIG, FEED, COMP, SHRINK, BAR, HEAD, COMPOSE, "@lib/postMedia.js", "@lib/membership.js"]);
const { FILES, check, J, has } = T;
const PV = T.libRequire("./lib/postVideos");
const MV = T.libRequire("./lib/memberVideos");
const P = T.libRequire("./lib/posts");
const R = T.libRequire("./lib/postRetention");
const OLL = T.libRequire("./lib/offerListing");

const u = n => "eeeeeeee-0000-4000-8000-" + String(n).padStart(12, "0");
const ME = u(1), FREE = u(2), OTHER = u(3), ADMIN = u(9);
const NOW = "2026-11-30T12:00:00.000Z", OLD = "2026-01-01T00:00:00.000Z";
const NAME = "0123456789abcdef0123456789abcdef", NAME2 = "fedcba9876543210fedcba9876543210";
const clipPath = (uid, name, ext) => "post-video/" + uid + "/" + (name || NAME) + "." + (ext || "mp4");
const MB = 1048576;
const settle = async n => { for (let i = 0; i < (n || 6); i++) await new Promise(r => setTimeout(r, 5)); };

/* ── fixtures: MP4s written by the phone's own writer (bf-video-shrink.js mp4), a WebM head, pictures ── */
const shrinkCtx = { window: {}, Uint8Array, Array, Math, Number, String, Object, Promise, Error, Blob: function () {} };
vm.createContext(shrinkCtx);
vm.runInContext(FILES[SHRINK] || "", shrinkCtx);
const SH = shrinkCtx.window.BFVideoShrink;
const AVCC = [1, 0x42, 0, 0x1f, 0xff, 0xe1, 0, 4, 0x67, 0x42, 0, 0x1f, 1, 0, 4, 0x68, 0xce, 0x3c, 0x80];
function mp4Of(seconds, totalBytes) {
  const n = Math.max(1, Math.round(seconds)), each = Math.max(16, Math.floor(totalBytes / n));
  const sample = new Uint8Array(each);
  return Buffer.from(SH.mp4([{ kind: "video", timescale: 1000000, deltas: Array(n).fill(1000000), sizes: Array(n).fill(each), sync: [1], data: Array(n).fill(sample),
    width: 720, height: 1280, avcC: new Uint8Array(AVCC) }], seconds * 1000));
}
const WEBM_HEAD = Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 0x9f, 0x42, 0x86, 0x81, 0x01, 0x42, 0xf7, 0x81, 0x01, 0x42, 0x82, 0x84, 0x77, 0x65, 0x62, 0x6d]);
const webmOf = bytes => Buffer.concat([WEBM_HEAD, Buffer.alloc(bytes - WEBM_HEAD.length)]);
const WEBP = Buffer.concat([Buffer.from("RIFF"), Buffer.from([0x40, 0, 0, 0]), Buffer.from("WEBPVP8 "), Buffer.alloc(52)]);
const JPEG = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(60)]);
const FAKE_MP4 = Buffer.concat([Buffer.from("This file only says it is a video. "), Buffer.alloc(200000)]);

/* ── a fake Storage (bf-public): signed addresses, the stream download, the picture download, remove, list ── */
function storage(files) {
  const log = { signed: [], removed: [], streamed: [], listed: [] };
  const chunks = b => { const out = []; for (let i = 0; i < b.length; i += 65536) out.push(b.subarray(i, i + 65536)); return out; };
  const api = {
    log, files,
    from(bucket) {
      return {
        createSignedUploadUrl: async p => { log.signed.push(bucket + "/" + p); return { data: { signedUrl: "https://x.supabase.co/storage/v1/upload/sign/" + bucket + "/" + p + "?token=t", path: p }, error: null }; },
        download: p => {
          const b = files[p];
          const answer = b ? { data: { arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.length) }, error: null } : { data: null, error: { message: "Object not found" } };
          return { then: (a, c) => Promise.resolve(answer).then(a, c), asStream: async () => { log.streamed.push(p); return b ? { data: Readable.from(chunks(b)), error: null } : { data: null, error: { message: "Object not found" } }; } };
        },
        remove: async list => { log.removed.push(...list); list.forEach(p => { delete files[p]; }); return { data: list.map(name => ({ name })), error: null }; },
        list: async (prefix, opts) => {
          log.listed.push(prefix);
          const depth = prefix.split("/").length;
          const seen = new Map();
          Object.keys(files).filter(k => k.indexOf(prefix + "/") === 0).forEach(k => {
            const rest = k.split("/").slice(depth);
            if (rest.length === 1) seen.set(rest[0], { name: rest[0], id: "f-" + rest[0], created_at: (files.__at && files.__at[k]) || NOW });
            else if (!seen.has(rest[0])) seen.set(rest[0], { name: rest[0], id: null });
          });
          return { data: Array.from(seen.values()).slice(0, (opts && opts.limit) || 100), error: null };
        }
      };
    }
  };
  return api;
}
const released = [];
const vdeps = st => ({ storage: st, release: async (b, p) => { released.push(b + "/" + p); return null; }, queueDeletion: null });

/* ── the in-memory world for lib/posts.js ── */
function world(o) {
  o = o || {};
  const everyone = [ME, FREE, OTHER, ADMIN];
  const db = memDb({
    categories: CATEGORY_ROWS,
    users: everyone.map(id => ({ id, created_at: OLD, email_verified_at: OLD })),
    bf_profiles: everyone.map(id => ({ user_id: id, username: "u" + id.slice(-2), display_name: "N" + id.slice(-2), avatar_url: null, place_city: null, place_region: null })),
    posts: o.posts || [], post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [], notifications: [], moderation_queue: [], moderation_logs: [],
    follows: [], member_blocks: [], member_mutes: [], member_media: [], profiles: [], user_preferences: [], marketplace_listings: [],
    content_reports: o.reports || [], copyright_notices: []
  });
  const st = storage(o.files || {});
  const alerts = { raised: [], resolved: [], raise: async (k, x) => { alerts.raised.push([k, x]); }, resolve: async k => { alerts.resolved.push(k); } };
  const deps = { sb: db.client, now: () => NOW, claims: t => /miracle cure/i.test(t) ? { error: "That claim can't be posted.", violations: ["miracle cure"] } : null,
    ownerPublic: async () => true, push: async () => {}, env: { SUPABASE_URL: "https://x.supabase.co" },
    tierOf: async id => (id === FREE ? "free" : "member"), membersPanel: () => ({ title: "Members" }), background: () => {},
    storage: st, release: async (b, p) => { released.push(b + "/" + p); return null; }, alerts,
    request: o.request || (async () => ({ status: 200, json: { title: "Throwing a mug on the wheel, start to finish", author_name: "Maya Clay Studio", thumbnail_url: "https://p16.tiktokcdn.com/x.jpeg" } })),
    fetchPage: o.fetchPage || null };
  return { db, deps, st, alerts };
}
const CLIP = (uid, name) => ({ path: clipPath(uid || ME, name), poster_path: clipPath(uid || ME, name, "webp"), duration_ms: 42000, width: 720, height: 1280 });

(async function main() {
  console.log("\n══ checkVideoPosts: " + (T.MUTATE ? "MUTATED (" + T.MUTATE + ")" : "the code as it stands") + " ══");
  if (!SH || typeof SH.mp4 !== "function") { check("the phone's MP4 writer loads (bf-video-shrink.js)", false); T.finish(); return; }

  /* ── A ── */
  console.log("\n══ A. the upload addresses ══");
  const up = async (b, extra) => {
    const st = storage({}), rel = [];
    const d = Object.assign({ storage: st, guard: async () => null, account: async () => null, release: async (bk, p) => { rel.push(p); } }, extra || {});
    const r = await PV.uploadUrl(d, ME, Object.assign({ mime: "video/mp4", bytes: 9 * MB, duration_ms: 42000, width: 720, height: 1280, poster_mime: "image/webp", poster_bytes: 30000 }, b));
    return { r, st, rel };
  };
  let a = await up({});
  const cp = a.r.body && a.r.body.clip, pp = a.r.body && a.r.body.poster;
  check("A1. a 42 s clip of 9 MB: 200 and two signed addresses in bf-public under post-video/<member>/, the clip .mp4 and its picture .webp named alike",
    a.r.status === 200 && !!cp && !!pp && /^post-video\/eeeeeeee-0000-4000-8000-000000000001\/[0-9a-f]{32}\.mp4$/.test(cp.path) && pp.path === cp.path.replace(/\.mp4$/, ".webp") &&
    J(a.st.log.signed) === J(["bf-public/" + cp.path, "bf-public/" + pp.path]), J(a.r));
  a = await up({ duration_ms: 61000 });
  check("A2. 61 s: 422 too_long, the sentence suggesting a YouTube or TikTok link, nothing signed",
    a.r.status === 422 && a.r.body.reason === "too_long" && a.r.body.error === PV.MESSAGES.tooLong && /YouTube or TikTok link/.test(a.r.body.error) && /60 seconds/.test(a.r.body.error) && a.st.log.signed.length === 0, J(a.r));
  a = await up({ bytes: 16 * MB });
  check("A3. 16 MB: 413 too_big, nothing signed", a.r.status === 413 && a.r.body.reason === "too_big" && a.st.log.signed.length === 0, J(a.r));
  a = await up({ bytes: 15 * MB });
  check("A4. exactly 15 MB is the most a clip may be: signed", a.r.status === 200, J(a.r));
  a = await up({ mime: "video/quicktime" });
  check("A5. another type (a QuickTime clip): 400, nothing signed", a.r.status === 400 && a.r.body.reason === "type" && a.st.log.signed.length === 0, J(a.r));
  a = await up({ poster_bytes: 400000 });
  check("A6. a picture over 300 KB: 400, nothing signed", a.r.status === 400 && a.st.log.signed.length === 0, J(a.r));
  a = await up({}, { guard: async () => ({ status: 507, body: { error: "Storage is full." } }) });
  check("A7. the shared storage guard full: its answer, nothing signed", a.r.status === 507 && a.st.log.signed.length === 0, J(a.r));
  let calls = 0;
  a = await up({}, { account: async () => (++calls === 2 ? { status: 413, body: { error: "Your storage is full." } } : null) });
  check("A8. the account refuses the picture: the clip's reservation released, nothing signed", a.r.status === 413 && a.rel.length === 1 && /\.mp4$/.test(a.rel[0]) && a.st.log.signed.length === 0, J([a.r, a.rel]));

  /* ── B ── */
  console.log("\n══ B. the stored clip, read as a stream ══");
  const m42 = mp4Of(42, 6 * MB);
  check("B1. the phone's MP4 writer: ftyp isom, moov before mdat (it starts playing at once), the server's sniff says mp4 and its reader reads 42 s",
    m42.toString("latin1", 4, 8) === "ftyp" && m42.toString("latin1", 8, 12) === "isom" && m42.indexOf("moov") < m42.indexOf("mdat") && MV.sniffVideo(m42) === "mp4" &&
    (() => { const rd = MV.durationReader(); rd.push(m42); return rd.result() === 42000; })(), m42.toString("latin1", 0, 40));
  const clipCase = async (buf, ext, poster, extra) => {
    released.length = 0;
    const v = Object.assign(CLIP(ME), { path: clipPath(ME, NAME, ext || "mp4"), poster_path: clipPath(ME, NAME, (poster && poster.ext) || "webp") }, extra || {});
    const files = {}; files[v.path] = buf; files[v.poster_path] = (poster && poster.buf) || WEBP;
    const st = storage(files);
    const r = await PV.checkClip(vdeps(st), ME, v);
    return { r, st, v, files, rel: released.slice() };
  };
  let b = await clipCase(m42);
  check("B2. a 42 s, 6 MB MP4 at 720 x 1280: accepted; its length (42.00) and size read from the stored file; nothing deleted",
    !!b.r.fields && b.r.fields.video_duration_s === 42 && b.r.fields.video_bytes === m42.length && b.r.fields.video_width === 720 && b.r.fields.video_height === 1280 &&
    b.st.log.streamed.length === 1 && b.st.log.removed.length === 0, J(b.r));
  b = await clipCase(mp4Of(42, 6 * MB), "mp4", null, { duration_ms: 20000 });
  check("B3. the file's own length wins over the browser's (it said 20 s; the file says 42)", !!b.r.fields && b.r.fields.video_duration_s === 42, J(b.r));
  b = await clipCase(mp4Of(61, 2 * MB));
  check("B4. a 61 s clip: 422 too_long with the link suggestion, and both its files deleted and released",
    b.r.refusal && b.r.refusal.status === 422 && b.r.refusal.body.reason === "too_long" && /YouTube or TikTok link/.test(b.r.refusal.body.error) &&
    J(b.st.log.removed.sort()) === J([b.v.path, b.v.poster_path].sort()) && b.rel.length === 2 && b.r.refusal.body.deleted === true, J([b.r, b.st.log.removed]));
  b = await clipCase(mp4Of(42, 16 * MB));
  check("B5. a 16 MB clip: 413 too_big, both files deleted", b.r.refusal && b.r.refusal.status === 413 && b.st.log.removed.length === 2, J(b.r));
  b = await clipCase(FAKE_MP4);
  check("B6. a fake MP4 (an .mp4 name, not a video inside): refused by its first bytes, 415 not_video, both files deleted",
    b.r.refusal && b.r.refusal.status === 415 && b.r.refusal.body.reason === "not_video" && b.st.log.removed.length === 2, J(b.r));
  b = await clipCase(webmOf(3 * MB), "webm", null, { duration_ms: 30000 });
  check("B7. a WebM (a phone's recorder): its length is the browser's when plausible (30 s for 3 MB), accepted", !!b.r.fields && b.r.fields.video_duration_s === 30, J(b.r));
  b = await clipCase(webmOf(3 * MB), "webm", null, { duration_ms: 61000 });
  check("B8. a WebM the browser measured at 61 s: refused too_long, deleted", b.r.refusal && b.r.refusal.body.reason === "too_long" && b.st.log.removed.length === 2, J(b.r));
  b = await clipCase(m42, "mp4", { buf: JPEG, ext: "webp" });
  check("B9. a picture that is not what its name says (a JPEG named .webp): refused, both files deleted", b.r.refusal && b.r.refusal.status === 415 && b.st.log.removed.length === 2, J(b.r));
  {
    released.length = 0;
    const files = {}; files[clipPath(OTHER)] = m42; files[clipPath(OTHER, NAME, "webp")] = WEBP;
    const st = storage(files);
    const r = await PV.checkClip(vdeps(st), ME, CLIP(OTHER));
    check("B10. another member's files: 403, never read, never deleted", r.refusal && r.refusal.status === 403 && st.log.streamed.length === 0 && st.log.removed.length === 0, J(r));
  }

  /* ── C ── */
  console.log("\n══ C. links ══");
  const forms = [
    ["https://www.youtube.com/watch?v=dQw4w9WgXcQ", "youtube", "dQw4w9WgXcQ"], ["youtube.com/watch?v=dQw4w9WgXcQ&t=42s", "youtube", "dQw4w9WgXcQ"],
    ["https://m.youtube.com/watch?v=7sKp2xA9Qe0", "youtube", "7sKp2xA9Qe0"], ["https://youtu.be/7sKp2xA9Qe0?si=abc", "youtube", "7sKp2xA9Qe0"],
    ["https://www.youtube.com/shorts/aB3_-x9QeZ0", "youtube", "aB3_-x9QeZ0"], ["https://www.tiktok.com/@maya.clay/video/7301234567890123456", "tiktok", "7301234567890123456"],
    ["tiktok.com/@maya_clay/video/7301234567890123456?is_from_webapp=1", "tiktok", "7301234567890123456"]];
  const parsed = forms.map(f => { const p = PV.parseLink(f[0]); return p ? [p.provider, p.id] : null; });
  check("C1. youtube.com/watch, youtu.be, youtube.com/shorts and tiktok.com/@user/video/<id>, with or without https and www, parse to the provider and the id",
    J(parsed) === J(forms.map(f => [f[1], f[2]])), J(parsed));
  const others = ["https://vimeo.com/123456", "https://www.youtube.com/channel/UCabc", "https://youtu.be/short", "https://www.tiktok.com/@maya", "https://example.com/watch?v=dQw4w9WgXcQ",
    "javascript:alert(1)", "https://youtube.com.evil.test/watch?v=dQw4w9WgXcQ", "https://user:pw@youtube.com/watch?v=dQw4w9WgXcQ", "https://www.youtube.com/embed/dQw4w9WgXcQ", ""];
  check("C2. any other address is refused (Vimeo, a channel, a bad id, a profile, another host, a look-alike host, credentials, an embed, nothing)",
    others.every(x => PV.parseLink(x) === null), J(others.map(x => PV.parseLink(x))));
  {
    const w = world({ fetchPage: async url => ({ url: "https://www.tiktok.com/@maya.clay/video/7301234567890123456?_r=1", chain: [{ url }] }) });
    const r = await PV.linkFields(w.deps, "https://vm.tiktok.com/ZMabc123/");
    check("C3. a vm.tiktok.com short link is followed on the server (guardedFetch) to the video, and stored as the provider and the id",
      r.fields && r.fields.video_provider === "tiktok" && r.fields.video_provider_id === "7301234567890123456", J(r));
    const w2 = world({ fetchPage: async () => ({ url: "https://www.tiktok.com/login", chain: [] }) });
    const r2 = await PV.linkFields(w2.deps, "https://vm.tiktok.com/ZMabc123/");
    check("C4. a short link that leads anywhere else is refused", r2.refusal && r2.refusal.status === 400, J(r2));
    check("C5. only the provider, the id, and oEmbed's title, channel and thumbnail are stored (never the address)",
      J(Object.keys(r.fields).sort()) === J(["video_channel", "video_provider", "video_provider_id", "video_thumb_url", "video_title"]), J(r.fields));
  }
  PV.clearCache();
  {
    const asked = [];
    const w = world({ request: async (url) => { asked.push(url); throw new Error("oEmbed down"); } });
    const yt = await PV.linkFields(w.deps, "https://youtu.be/7sKp2xA9Qe0");
    const tt = await PV.linkFields(w.deps, "https://www.tiktok.com/@maya.clay/video/7301234567890123456");
    check("C6. oEmbed failing gives a plain card, never a refusal: no title or channel; YouTube's thumbnail from the id; TikTok none",
      yt.fields && yt.fields.video_title === null && yt.fields.video_channel === null && yt.fields.video_thumb_url === "https://img.youtube.com/vi/7sKp2xA9Qe0/hqdefault.jpg" &&
      tt.fields && tt.fields.video_title === null && tt.fields.video_thumb_url === null, J([yt, tt]));
    check("C7. oEmbed is asked only of youtube.com/oembed and tiktok.com/oembed", asked.length === 2 && /^https:\/\/www\.youtube\.com\/oembed\?/.test(asked[0]) && /^https:\/\/www\.tiktok\.com\/oembed\?/.test(asked[1]), J(asked));
  }
  PV.clearCache();
  {
    let n = 0;
    const w = world({ request: async () => { n++; return { status: 200, json: { title: "Throwing a mug", author_name: "Maya Clay Studio" } }; } });
    const r1 = await PV.linkFields(w.deps, "https://youtu.be/7sKp2xA9Qe0");
    await PV.linkFields(w.deps, "https://www.youtube.com/watch?v=7sKp2xA9Qe0");
    check("C8. oEmbed is cached: the same video read twice asks once; the title and channel kept", n === 1 && r1.fields.video_title === "Throwing a mug" && r1.fields.video_channel === "Maya Clay Studio", n);
    const pv = await PV.linkPreview(w.deps, { url: "https://youtu.be/7sKp2xA9Qe0" });
    check("C9. the composer's card (POST /api/posts/video/link): the title, the channel, the thumbnail and the player, nothing stored",
      pv.status === 200 && pv.body.video.kind === "link" && pv.body.video.title === "Throwing a mug" && pv.body.video.embed_url === "https://www.youtube-nocookie.com/embed/7sKp2xA9Qe0?playsinline=1&rel=0&modestbranding=1" &&
      w.db.writes().length === 0, J(pv));
  }
  check("C10. the players: YouTube's no-cookie player and TikTok's own embed player, built from the id alone",
    PV.embedUrl("youtube", "7sKp2xA9Qe0").indexOf("https://www.youtube-nocookie.com/embed/7sKp2xA9Qe0?") === 0 &&
    PV.embedUrl("tiktok", "7301234567890123456").indexOf("https://www.tiktok.com/player/v1/7301234567890123456?") === 0 && PV.embedUrl("youtube", "x\"><script>") === null);

  /* ── D ── */
  console.log("\n══ D. posts ══");
  PV.clearCache();
  const clipFiles = () => { const f = {}; f[clipPath(ME)] = mp4Of(42, 6 * MB); f[clipPath(ME, NAME, "webp")] = WEBP; return f; };
  const BODY = o => Object.assign({ kind: "video", body: "Throwing a mug", audience: "public", intent: "share", category: CATEGORY_ROWS[0].slug }, o);
  let w = world({ files: clipFiles() });
  let r = await P.createPost(w.deps, ME, BODY({ video: CLIP(ME) }));
  const row = w.db.t.posts[0] || {};
  check("D1. a clip post: 201, kind video, the row names the clip, its picture, 42 s, its size, 720 x 1280",
    r.status === 201 && row.kind === "video" && row.video_path === clipPath(ME) && row.video_poster_path === clipPath(ME, NAME, "webp") && Number(row.video_duration_s) === 42 &&
    row.video_width === 720 && row.video_height === 1280 && row.video_provider == null, r.status + " " + J(r.body && r.body.error) + " " + J(row));
  check("D2. ...the answer shows it as a clip: its public address and its picture's",
    r.body && r.body.post && r.body.post.video && r.body.post.video.kind === "clip" && r.body.post.video.url === "https://x.supabase.co/storage/v1/object/public/bf-public/" + clipPath(ME) &&
    r.body.post.video.poster_url === "https://x.supabase.co/storage/v1/object/public/bf-public/" + clipPath(ME, NAME, "webp"), J(r.body && r.body.post && r.body.post.video));
  w = world();
  r = await P.createPost(w.deps, ME, BODY({ video_link: "https://youtu.be/7sKp2xA9Qe0" }));
  const lrow = w.db.t.posts[0] || {};
  check("D3. a link post: 201, the provider and the id stored, no clip", r.status === 201 && lrow.video_provider === "youtube" && lrow.video_provider_id === "7sKp2xA9Qe0" && lrow.video_path == null &&
    r.body.post.video && r.body.post.video.kind === "link", r.status + " " + J(lrow));
  w = world({ files: clipFiles() });
  r = await P.createPost(w.deps, ME, BODY({ body: "This mug is a miracle cure", video: CLIP(ME) }));
  check("D4. the caption is screened like every post: a refused claim is not posted, and the clip is not even read",
    r.status === 400 && w.db.t.posts.length === 0 && w.st.log.streamed.length === 0, r.status + " " + J(r.body));
  w = world({ files: (() => { const f = {}; f[clipPath(FREE)] = mp4Of(42, 6 * MB); f[clipPath(FREE, NAME, "webp")] = WEBP; return f; })() });
  r = await P.createPost(w.deps, FREE, BODY({ video: CLIP(FREE), body: "" }));
  const rText = await P.createPost(world().deps, FREE, { kind: "text", body: "Words only", audience: "public", intent: "share", category: CATEGORY_ROWS[0].slug });
  check("D5. a free account may post a short video as its share post (no photo); a text-only share post is still for members",
    r.status === 201 && rText.status === 403 && rText.body.reason === "photo_required", r.status + " " + J(r.body && r.body.error) + " / " + rText.status);
  const v = P.validateNew;
  check("D6. a video with photos, with both a clip and a link, or with neither, is refused",
    v(BODY({ video: CLIP(ME), media: [{ media_id: u(7) }] })).field === "media" && v(BODY({ video: CLIP(ME), video_link: "https://youtu.be/7sKp2xA9Qe0" })).field === "video" &&
    v(BODY({})).field === "video" && v({ kind: "text", body: "x", intent: "share", category: CATEGORY_ROWS[0].slug, video_link: "https://youtu.be/7sKp2xA9Qe0" }).field === "kind");
  w = world({ files: (() => { const f = clipFiles(); f[clipPath(ME)] = FAKE_MP4; return f; })() });
  r = await P.createPost(w.deps, ME, BODY({ video: CLIP(ME) }));
  check("D7. a refused clip makes no post, and its files are deleted", r.status === 415 && w.db.t.posts.length === 0 && w.st.log.removed.length === 2, r.status + " " + J(r.body));
  // deletion
  const POST_ID = u(50);
  const stored = (extra) => Object.assign({ id: POST_ID, author_id: ME, kind: "video", body: "x", audience: "public", status: "published", intent: "share", category: CATEGORY_ROWS[0].slug,
    created_at: OLD, published_at: OLD, video_path: clipPath(ME), video_poster_path: clipPath(ME, NAME, "webp"), video_bytes: 6 * MB, video_duration_s: 42, video_width: 720, video_height: 1280 }, extra || {});
  w = world({ posts: [stored()], files: clipFiles() });
  released.length = 0;
  r = await P.deletePost(w.deps, ME, POST_ID);
  check("D8. deleting a clip post deletes both its files, releases them, and marks the post's files deleted",
    r.status === 200 && J(w.st.log.removed.slice().sort()) === J([clipPath(ME), clipPath(ME, NAME, "webp")].sort()) && released.length === 2 && !!w.db.t.posts[0].video_files_deleted_at,
    J([r, w.st.log.removed, w.db.t.posts[0].video_files_deleted_at]));
  w = world({ posts: [stored()], files: clipFiles(), reports: [{ id: u(60), object_type: "post", object_id: POST_ID, status: "open" }] });
  r = await P.deletePost(w.deps, ME, POST_ID);
  check("D9. ...but not while an open report holds the post (retention deletes them once nothing does)", r.status === 200 && w.st.log.removed.length === 0 && !w.db.t.posts[0].video_files_deleted_at, J(w.st.log.removed));
  w = world({ posts: [stored({ video_path: null, video_poster_path: null, video_bytes: null, video_duration_s: null, video_width: null, video_height: null, video_provider: "youtube", video_provider_id: "7sKp2xA9Qe0" })] });
  r = await P.deletePost(w.deps, ME, POST_ID);
  check("D10. deleting a link post touches no storage", r.status === 200 && w.st.log.removed.length === 0, J(w.st.log));
  const sb = OLL.splitBody({ listing: { title: "Mug", category: "home" }, post: { kind: "video", video_link: "https://youtu.be/7sKp2xA9Qe0", body: "" } });
  check("D11. the one-step Offer keeps a video post a video, its video the post's media", sb.ok && sb.post.kind === "video" && sb.post.video_link === "https://youtu.be/7sKp2xA9Qe0" && sb.post.intent === "offer", J(sb));

  /* ── E ── */
  console.log("\n══ E. retention ══");
  {
    const day = 86400000, at = d => new Date(Date.parse(NOW) - d * day).toISOString();
    const rows = [stored({ id: u(51), status: "removed", removed_reason: "author", removed_at: at(1) }),
      stored({ id: u(52), status: "removed", removed_reason: "moderation", removed_at: at(10), video_path: clipPath(ME, NAME2), video_poster_path: clipPath(ME, NAME2, "webp") }),
      stored({ id: u(53), status: "removed", removed_reason: "moderation", removed_at: at(31), video_path: clipPath(ME, "1".repeat(32)), video_poster_path: clipPath(ME, "1".repeat(32), "webp") }),
      stored({ id: u(54), status: "removed", removed_reason: "moderation", removed_at: at(40), video_path: clipPath(ME, "2".repeat(32)), video_poster_path: clipPath(ME, "2".repeat(32), "webp") })];
    const ww = world({ posts: rows, reports: [{ id: u(61), object_type: "post", object_id: u(54), status: "open" }] });
    const out = await R.deleteRemovedClips({ supabase: ww.db.client, storage: ww.st, release: async () => null }, NOW);
    const gone = ww.st.log.removed;
    check("E1. retention: an author-removed post's files at once, a moderation-removed one's after 30 days, never one an open report holds",
      out.deleted === 2 && gone.indexOf(clipPath(ME)) !== -1 && gone.indexOf(clipPath(ME, "1".repeat(32))) !== -1 && gone.indexOf(clipPath(ME, NAME2)) === -1 && gone.indexOf(clipPath(ME, "2".repeat(32))) === -1,
      J([out, gone]));
  }
  {
    const files = {}, ageMs = h => new Date(Date.parse(NOW) - h * 3600000).toISOString();
    files[clipPath(ME, "a".repeat(32))] = m42; files[clipPath(ME, "a".repeat(32), "webp")] = WEBP;   // never posted, 30 h old
    files[clipPath(ME, "b".repeat(32))] = m42; files[clipPath(ME, "b".repeat(32), "webp")] = WEBP;   // posted
    files[clipPath(OTHER, "c".repeat(32))] = m42;                                                   // never posted, 2 h old
    files.__at = {}; Object.keys(files).forEach(k => { if (k !== "__at") files.__at[k] = /\/c{32}/.test(k) ? ageMs(2) : ageMs(30); });
    const ww = world({ posts: [stored({ id: u(55), video_path: clipPath(ME, "b".repeat(32)), video_poster_path: clipPath(ME, "b".repeat(32), "webp") })], files });
    released.length = 0;
    const out = await R.sweepUnpostedClips({ supabase: ww.db.client, storage: ww.st, release: async (bk, p) => { released.push(p); } }, NOW);
    check("E2. clips never posted are swept after 24 hours and released; a posted clip and a 2-hour-old upload are kept",
      out.swept === 2 && J(ww.st.log.removed.slice().sort()) === J([clipPath(ME, "a".repeat(32)), clipPath(ME, "a".repeat(32), "webp")].sort()) && released.length === 2, J([out, ww.st.log.removed]));
  }

  /* ── F ── */
  console.log("\n══ F. the storage meter ══");
  const GB = 1073741824;
  const at80 = PV.meterOf(GB * 0.8, 100), at79 = PV.meterOf(Math.ceil(GB * 0.79), 99), at799 = PV.meterOf(Math.floor(GB * 0.8) - 1, 99);
  check("F1. exactly 80% of the 1 GB plan alerts; 79% does not, nor one byte under 80%", at80.alerting === true && at79.alerting === false && at799.alerting === false && at80.limit_bytes === GB && at80.alert_percent === 80, J([at80, at79]));
  {
    const al = { raised: [], resolved: [], raise: async (k, x) => { al.raised.push([k, x]); }, resolve: async k => { al.resolved.push(k); } };
    const n1 = await PV.noteMeter(al, at80), n2 = await PV.noteMeter(al, at79);
    check("F2. at 80% the ops alert post_video_storage is raised, naming the Command Center; at 79% it is resolved",
      n1 === "raised" && n2 === "resolved" && al.raised.length === 1 && al.raised[0][0] === "post_video_storage" && /Command Center/.test(al.raised[0][1].where) && J(al.resolved) === J(["post_video_storage"]), J(al));
    const ww = world({ posts: [stored({ id: u(56), video_bytes: 300 * MB }), stored({ id: u(57), video_bytes: 200 * MB, video_path: clipPath(ME, NAME2), video_poster_path: clipPath(ME, NAME2, "webp") }),
      stored({ id: u(58), video_bytes: 100 * MB, video_files_deleted_at: NOW }), stored({ id: u(59), video_path: null, video_poster_path: null, video_bytes: null })] });
    const m = await PV.meter(ww.db.client);
    check("F3. the meter sums every clip whose files are still stored (500 MB, 2 clips), not deleted files or link posts", m.bytes === 500 * MB && m.clips === 2 && m.alerting === false, J(m));
  }

  /* ── G ── */
  console.log("\n══ G. the feed ══");
  const { JSDOM } = require("jsdom");
  {
    const dom = new JSDOM("<!doctype html><html><head></head><body><div id=\"f\"></div></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", pretendToBeVisual: true });
    const fw = dom.window, observers = [], plays = [];
    fw.IntersectionObserver = function (cb) { const o = { cb, targets: [], observe(t) { this.targets.push(t); }, unobserve() {}, disconnect() {} }; observers.push(o); return o; };
    fw.HTMLMediaElement.prototype.play = function () { this._playing = true; plays.push(this); return Promise.resolve(); };
    fw.HTMLMediaElement.prototype.pause = function () { this._playing = false; };
    fw.matchMedia = q => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {} });
    fw.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
    fw.eval(FILES[FEED]);
    const base = id => ({ id, kind: "video", body: "", audience: "public", status: "published", intent: "share", author: { id: OTHER, name: "Black Sun Circle" }, like_count: 0, comment_count: 0, save_count: 0, share_count: 0, photos: [] });
    const clipPost = id => Object.assign(base(id), { video: { kind: "clip", url: "https://x.supabase.co/storage/v1/object/public/bf-public/" + clipPath(OTHER), poster_url: "https://x.supabase.co/p.webp", duration_s: 42, width: 720, height: 1280 } });
    const linkPost = id => Object.assign(base(id), { video: { kind: "link", provider: "youtube", id: "7sKp2xA9Qe0", title: "Throwing a mug", channel: "Maya", thumb_url: "https://img.youtube.com/vi/7sKp2xA9Qe0/hqdefault.jpg", embed_url: PV.embedUrl("youtube", "7sKp2xA9Qe0") } });
    const f = fw.document.getElementById("f");
    const A = fw.BFFeed.postEl(clipPost(u(70))), B = fw.BFFeed.postEl(clipPost(u(71))), L = fw.BFFeed.postEl(linkPost(u(72))), OFF = fw.BFFeed.postEl(clipPost(u(73)));
    [A, B, L, OFF].forEach(x => f.appendChild(x));
    const box = x => x.querySelector(".bfp-video"), vid = x => x.querySelector("video");
    check("G1. a clip is <video preload=\"none\" muted playsinline> with its picture and NO address until it is on screen",
      vid(A).getAttribute("preload") === "none" && vid(A).hasAttribute("muted") && vid(A).hasAttribute("playsinline") && !vid(A).hasAttribute("src") && vid(A).getAttribute("poster") === "https://x.supabase.co/p.webp",
      vid(A).outerHTML);
    check("G2. a link shows its thumbnail and the YouTube tag; no player is made yet", !L.querySelector("iframe") && !!L.querySelector("img.bfp-vthumb") && L.querySelector(".bfp-vtag").textContent === "YouTube");
    const io = observers[0];
    const see = list => io.cb(list.map(([el, ratio]) => ({ target: box(el), isIntersecting: ratio > 0, intersectionRatio: ratio })));
    see([[A, 0.9]]);
    await settle(2);
    check("G3. on screen: the clip gets its address and plays, MUTED by default", vid(A).getAttribute("src") === clipPost(u(70)).video.url && vid(A)._playing === true && vid(A).muted === true, J([vid(A).getAttribute("src"), vid(A).muted]));
    see([[A, 0.1], [B, 0.95]]);
    await settle(2);
    const playing = [A, B, OFF].filter(x => vid(x)._playing);
    check("G4. one plays at a time: the next one on screen plays, the one scrolled away stops", playing.length === 1 && playing[0] === B && vid(A)._playing === false, playing.length);
    see([[B, 0], [L, 0.9]]);
    await settle(2);
    const fr = L.querySelector("iframe");
    check("G5. a link on screen: its provider's own player is made then (youtube-nocookie.com, muted, playing), and the clip stops",
      !!fr && fr.getAttribute("src").indexOf("https://www.youtube-nocookie.com/embed/7sKp2xA9Qe0?") === 0 && /&autoplay=1&mute=1/.test(fr.getAttribute("src")) && vid(B)._playing === false, fr && fr.getAttribute("src"));
    see([[L, 0]]);
    await settle(2);
    check("G6. scrolled away, the link's player is removed", !L.querySelector("iframe"));
    check("G7. a post never on screen loads nothing and makes nothing: no address, never played", !vid(OFF).hasAttribute("src") && plays.indexOf(vid(OFF)) === -1 && !OFF.querySelector("iframe"));
    see([[A, 0.9]]);
    await settle(2);
    A.querySelector(".bfp-mute").dispatchEvent(new fw.MouseEvent("click", { bubbles: true, cancelable: true }));
    check("G8. the mute button turns sound on (pressed, \"Turn sound off\")", vid(A).muted === false && A.querySelector(".bfp-mute").getAttribute("aria-pressed") === "true" &&
      A.querySelector(".bfp-mute").getAttribute("aria-label") === "Turn sound off");
    const tk = fw.BFFeed.postEl(Object.assign(base(u(74)), { video: { kind: "link", provider: "tiktok", id: "7301234567890123456", embed_url: PV.embedUrl("tiktok", "7301234567890123456") } }));
    check("G9. a TikTok link: TikTok's tag and its tall player box", tk.querySelector(".bfp-vtag").textContent === "TikTok" && box(tk).classList.contains("is-tiktok"));
  }

  /* ── H ── */
  console.log("\n══ H. the composer in video mode ══");
  async function composer(o) {
    o = o || {};
    const dom = new JSDOM("<!doctype html><html><head></head><body><div id=\"c\"></div></body></html>", { url: "https://bizforceai.net/compose.html?video=1", runScripts: "outside-only", pretendToBeVisual: true });
    const cw = dom.window, sent = [], puts = [], shrunk = [];
    cw.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
    cw.matchMedia = q => ({ matches: true, media: q, addEventListener() {}, removeEventListener() {} });
    cw.URL.createObjectURL = () => "blob:https://bizforceai.net/x"; cw.URL.revokeObjectURL = () => {};
    cw.fetch = (url, init) => {
      const p = String(url).replace(/^https?:\/\/[^/]+/, ""), m = (init && init.method) || "GET";
      let body = {}; try { body = JSON.parse((init && init.body) || "{}"); } catch (e) { body = {}; }
      sent.push({ p, m, body });
      const ok = d => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(d) });
      if (p === "/api/categories") return ok({ categories: CATEGORY_ROWS.filter(c => c.active !== false).map(c => ({ slug: c.slug, name: c.name })) });
      if (p === "/api/posts/composer") return ok({ place: null, offers: [], market: { dollars: false }, video: PV.composerLimits() });
      if (p === "/api/posts/video/upload-url") return ok({ clip: { upload_url: "https://x.supabase.co/up/clip", path: clipPath(ME), mime: body.mime }, poster: { upload_url: "https://x.supabase.co/up/poster", path: clipPath(ME, NAME, "webp"), mime: body.poster_mime } });
      if (p === "/api/posts/video/link") return ok({ video: { kind: "link", provider: "youtube", id: "7sKp2xA9Qe0", title: "Throwing a mug on the wheel, start to finish", channel: "Maya Clay Studio", thumb_url: "https://img.youtube.com/vi/7sKp2xA9Qe0/hqdefault.jpg", embed_url: PV.embedUrl("youtube", "7sKp2xA9Qe0") } });
      if (p === "/api/posts" && m === "POST") return ok({ post: { id: u(80) }, message: "Your post is up." });
      return ok({});
    };
    cw.XMLHttpRequest = function () { const x = this; x.upload = {}; x.open = (m, u2) => { x.m = m; x.u = u2; }; x.setRequestHeader = () => {}; x.send = blob => { puts.push({ m: x.m, u: x.u, size: blob.size }); setTimeout(() => { if (x.upload.onprogress) x.upload.onprogress({ lengthComputable: true, loaded: 1, total: 1 }); x.status = 200; x.onload(); }, 1); }; };
    cw.eval(FILES[SHRINK]);
    const S = cw.BFVideoShrink;
    S.probe = async () => o.probe;
    S.shrink = async (file, info, L, onProgress) => { shrunk.push({ info, L, size: S.sizeFor(info, L) }); if (onProgress) onProgress(0.64); const sz = S.sizeFor(info, L);
      const n = Array.isArray(o.outBytes) ? o.outBytes[shrunk.length - 1] : o.outBytes;   // CB6B: one size per pass
      if (n === "hang") return new Promise(() => {});
      return { blob: new cw.Blob([new Uint8Array(n || 6 * MB)]), type: "video/mp4", width: sz.w, height: sz.h, duration_ms: info.duration_ms, path: "webcodecs" }; };
    S.poster = async () => ({ blob: new cw.Blob([new Uint8Array(20000)]), type: "image/webp" });
    cw.eval(FILES[COMP]);
    const el = cw.document.getElementById("c");
    cw.BFComposer.mount(el, { video: true, onDone: () => {} });
    cw.document.dispatchEvent(new cw.CustomEvent("bf-access", { detail: { tier: o.tier || "member" } }));
    await settle(8);
    const choose = async () => {
      const inp = el.querySelector("#bfcVFile");
      Object.defineProperty(inp, "files", { value: [new cw.File([new Uint8Array(16)], "clip.mp4", { type: "video/mp4" })], configurable: true });
      inp.dispatchEvent(new cw.Event("change", { bubbles: true }));
      await settle(12);
    };
    const pickCat = () => { const c = el.querySelector('input[name="bfcCat"]'); c.checked = true; c.dispatchEvent(new cw.Event("change", { bubbles: true })); };
    const submit = async () => { el.querySelector("form").dispatchEvent(new cw.Event("submit", { bubbles: true, cancelable: true })); await settle(10); };
    return { cw, el, sent, puts, shrunk, choose, pickCat, submit, post: el.querySelector("#bfcPost") || el.ownerDocument.getElementById("bfcPost") };
  }
  let c = await composer({ probe: { duration_ms: 75000, width: 1920, height: 1080, type: "video/mp4", bytes: 140 * MB } });
  const words = c.el.textContent;
  check("H1. video mode carries the boards' words: Upload a clip, YouTube or TikTok link, the 60 seconds line, the link line",
    /Upload a clip/.test(words) && /YouTube or TikTok link/.test(words) && /Up to 60 seconds\. Your phone makes it smaller before it uploads/.test(words) &&
    /Any length\. It plays in the BizForce feed; YouTube or TikTok hosts it\./.test(words) && c.el.querySelector("form").classList.contains("is-video") &&
    !!c.el.querySelector("#bfcPhotosSec") && c.el.querySelector("#bfcPhotosSec").hidden === true, words.slice(0, 300));
  await c.choose();
  check("H2. a 75 s 1080p clip is refused on the phone with the link suggestion; nothing is shrunk, asked for or sent",
    c.el.querySelector("#bfcVErr").textContent === "A clip is at most 60 seconds. For a longer video, post a YouTube or TikTok link instead." && c.shrunk.length === 0 && c.puts.length === 0 &&
    !c.sent.some(s => s.p === "/api/posts/video/upload-url"), c.el.querySelector("#bfcVErr").textContent);
  c = await composer({ probe: { duration_ms: 40000, width: 1920, height: 1080, type: "video/mp4", bytes: 95 * MB } });
  c.pickCat();
  await c.choose();
  const asked = c.sent.find(s => s.p === "/api/posts/video/upload-url");
  check("H3. a 40 s 1080p clip is made smaller to 1280 x 720 (720 on its short edge) at about 1.2 Mbps, then its upload addresses asked for with the smaller size",
    c.shrunk.length === 1 && J(c.shrunk[0].size) === J({ w: 1280, h: 720 }) && c.shrunk[0].L.bitrate === 1200000 && !!asked && asked.body.width === 1280 && asked.body.height === 720 &&
    asked.body.bytes === 6 * MB && asked.body.duration_ms === 40000 && asked.body.poster_mime === "image/webp", J([c.shrunk.map(x => x.size), asked && asked.body]));
  check("H4. ...both files PUT to their addresses, then Post is enabled, the length 0:40 and Change video shown",
    c.puts.length === 2 && c.puts[0].u === "https://x.supabase.co/up/clip" && c.puts[1].u === "https://x.supabase.co/up/poster" && c.post.disabled === false &&
    c.el.querySelector(".bfc-vlen").textContent === "0:40" && /Change video/.test(c.el.querySelector("#bfcVBox").textContent) && /about 6 MB/.test(c.el.querySelector("#bfcVNote").textContent),
    J([c.puts, c.post.disabled]));
  await c.submit();
  const made = c.sent.filter(s => s.p === "/api/posts" && s.m === "POST").pop();
  check("H5. Post makes a video post naming the uploaded clip and picture, no photos",
    !!made && made.body.kind === "video" && made.body.video.path === clipPath(ME) && made.body.video.poster_path === clipPath(ME, NAME, "webp") && made.body.video.duration_ms === 40000 &&
    J(made.body.media) === "[]", J(made && made.body));
  {
    const k = await composer({ probe: { duration_ms: 40000, width: 1920, height: 1080, type: "video/mp4", bytes: 95 * MB } });
    let release;
    k.cw.BFVideoShrink.shrink = (file, info, L, onProgress) => { onProgress(0.64); return new Promise(r2 => { release = r2; }); };
    await k.choose();
    check("H6. while it is made smaller: \"Making it smaller\", the share and \"then uploading about 6 MB\", the keep-open line, and Post disabled",
      /Making it smaller/.test(k.el.querySelector("#bfcVBox").textContent) && /64% · then uploading about 6 MB/.test(k.el.querySelector("#bfcVBox").textContent) &&
      k.el.querySelector("#bfcVNote").textContent === "Keep this screen open. You can write your caption while it works." && k.post.disabled === true, k.el.querySelector("#bfcVBox").textContent);
    if (release) release({ blob: new k.cw.Blob([new Uint8Array(10)]), type: "video/mp4", width: 1280, height: 720, duration_ms: 40000 });
  }
  c = await composer({ probe: { duration_ms: 40000, width: 1280, height: 720, type: "video/mp4", bytes: 4 * MB } });
  await c.choose();
  check("H7. a clip already 720p and about 1 Mbps goes as it is: nothing re-encoded, its own 4 MB asked for", c.shrunk.length === 0 && (c.sent.find(s => s.p === "/api/posts/video/upload-url") || { body: {} }).body.bytes === 16,
    J(c.shrunk));
  c = await composer({});
  c.pickCat();
  const lr = c.el.querySelector('input[name="bfcVSrc"][value="link"]'); lr.checked = true; lr.dispatchEvent(new c.cw.Event("change", { bubbles: true }));
  const url = c.el.querySelector("#bfcVUrl"); url.value = "https://youtu.be/7sKp2xA9Qe0"; url.dispatchEvent(new c.cw.Event("change", { bubbles: true }));
  await settle(6);
  const card = c.el.querySelector("#bfcVCard");
  check("H8. a link shows its card: the thumbnail, the red YouTube tag, the title, \"Maya Clay Studio · Plays from YouTube\"",
    !card.hidden && card.querySelector(".bfc-vtag").textContent === "YouTube" && card.querySelector("b").textContent === "Throwing a mug on the wheel, start to finish" &&
    card.querySelector(".bfc-vmeta span").textContent === "Maya Clay Studio · Plays from YouTube" && !!card.querySelector("img") && c.el.querySelector("#bfcVClip").hidden === true, card.innerHTML.slice(0, 300));
  await c.submit();
  const lmade = c.sent.filter(s => s.p === "/api/posts" && s.m === "POST").pop();
  check("H9. Post sends the link, kind video, no clip", !!lmade && lmade.body.kind === "video" && lmade.body.video_link === "https://youtu.be/7sKp2xA9Qe0" && !lmade.body.video, J(lmade && lmade.body));
  c = await composer({ tier: "free", probe: { duration_ms: 40000, width: 1280, height: 720, type: "video/mp4", bytes: 4 * MB } });
  c.pickCat();
  await c.choose();
  await c.submit();
  check("H10. a free account's video share post is sent (no photo needed)", c.sent.some(s => s.p === "/api/posts" && s.m === "POST" && s.body.kind === "video") && c.el.querySelector("#bfcErr").textContent === "",
    c.el.querySelector("#bfcErr").textContent);
  check("H11. the Create sheet's Video is \"Video\" / \"Up to 60 seconds\" and opens compose.html?video=1; compose.html titles it New video",
    has(FILES[BAR], "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", href: \"/compose.html?video=1\", modal: { video: true },") && !/key: "video"[^}]*soon: true/.test(FILES[BAR] || "") &&
    has(FILES[COMPOSE], "document.querySelector(\".compose-top h1\").textContent = \"New video\"") && has(FILES[COMPOSE], "video: composeVideo }"));

  /* ── H, the second shrink pass (CB6B) ── */
  {
    const L = Object.assign({}, PV.composerLimits()), MB15 = PV.CLIP_MAX_BYTES, info60 = { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB };
    const under = SH.secondPass(info60, L, MB15 - 1), atLimit = SH.secondPass(info60, L, MB15);
    const busy = SH.secondPass(info60, L, Math.round(16.8 * MB));
    const landed = busy ? (busy.bitrate * ((Math.round(16.8 * MB) * 8 / 60 - 96000) / L.bitrate) + 96000) * 60 / 8 : 0;
    check("H12. the second pass's sums: a first pass at or under 15 MB has none; a 60 s first pass of 16.8 MB (the encoder at about 1.9 times its asked 1.2 Mbps) gets a lower bitrate, 540p, and would land under 14 MB if the encoder overshoots the same way again",
      under === null && atLimit === null && !!busy && busy.short_edge === 540 && busy.bitrate < L.bitrate && busy.bitrate > 250000 && busy.L.bitrate === busy.bitrate && busy.L.short_edge === 540 &&
      busy.L.max_bytes === L.max_bytes && landed < 14 * MB && busy.target_bytes === 14 * MB && J(SH.sizeFor(info60, busy.L)) === J({ w: 960, h: 540 }), J([L, under, atLimit, busy, Math.round(landed)]));
    const near = SH.secondPass(info60, Object.assign({}, L, { bitrate: 2000000 }), Math.round(15.5 * MB));
    check("H13. ...an encoder only a little over its asked rate keeps 720p on the second pass (the lower size only when it overshot or the cut is deep)",
      !!near && near.short_edge === 720 && near.bitrate < 2000000, J(near));
  }
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [Math.round(16.8 * MB), 11 * MB] });
  c.pickCat();
  await c.choose();
  const asked2 = c.sent.find(s => s.p === "/api/posts/video/upload-url");
  check("H14. a first pass over 15 MB triggers a second pass from the original, at the lower bitrate and 540p; the second pass's 11 MB is asked for and both files PUT",
    c.shrunk.length === 2 && c.shrunk[0].L.bitrate === 1200000 && c.shrunk[1].L.bitrate < 1200000 && J(c.shrunk[1].size) === J({ w: 960, h: 540 }) && c.shrunk[1].info.bytes === 160 * MB &&
    !!asked2 && asked2.body.bytes === 11 * MB && asked2.body.width === 960 && asked2.body.height === 540 && c.puts.length === 2 && c.post.disabled === false && c.el.querySelector("#bfcVErr").textContent === "",
    J([c.shrunk.map(x => [x.L.bitrate, x.size]), asked2 && asked2.body, c.el.querySelector("#bfcVErr").textContent]));
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [Math.round(16.8 * MB), "hang"] });
  await c.choose();
  check("H15. ...during the second pass the Shrinking screen keeps its look and says \"Making it smaller (second pass)\", about 14 MB to upload, Post disabled",
    /^Making it smaller \(second pass\)/.test(c.el.querySelector("#bfcVBox").textContent) && !!c.el.querySelector("#bfcVBox .bfc-vbar") && /64% · then uploading about 14 MB/.test(c.el.querySelector("#bfcVBox").textContent) &&
    c.post.disabled === true, c.el.querySelector("#bfcVBox").textContent);
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [Math.round(16.8 * MB), Math.round(15.2 * MB)] });
  await c.choose();
  check("H16. a second pass still over 15 MB is refused with the too-big message and the link suggestion; nothing is asked for or sent",
    c.shrunk.length === 2 && c.el.querySelector("#bfcVErr").textContent === "This clip is still over 15 MB after making it smaller. Post a YouTube or TikTok link instead." &&
    !c.sent.some(s => s.p === "/api/posts/video/upload-url") && c.puts.length === 0, J([c.shrunk.length, c.el.querySelector("#bfcVErr").textContent]));
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [14 * MB] });
  await c.choose();
  check("H17. a first pass under 15 MB does no second pass: one shrink, its 14 MB asked for",
    c.shrunk.length === 1 && (c.sent.find(s => s.p === "/api/posts/video/upload-url") || { body: {} }).body.bytes === 14 * MB, J(c.shrunk.length));

  /* ── I ── */
  console.log("\n══ I. migration 214 and the CSP ══");
  const sql = (FILES[MIG] || "").split("\n").map(l => l.replace(/--.*$/, "")).join("\n");
  check("I1. 214 is paste-safe: no <= or >=, no DO block, no BEGIN or COMMIT; each CHECK dropped IF EXISTS before it is added; columns IF NOT EXISTS",
    !!FILES[MIG] && !/<=|>=/.test(sql) && !/\bDO\b/i.test(sql) && !/\bBEGIN\b|\bCOMMIT\b/i.test(sql) &&
    ["posts_video_clip_check", "posts_video_link_check", "posts_video_one_check"].every(n => sql.indexOf("DROP CONSTRAINT IF EXISTS " + n) !== -1 && sql.indexOf("DROP CONSTRAINT IF EXISTS " + n) < sql.indexOf("ADD CONSTRAINT " + n)) &&
    (sql.match(/ADD COLUMN IF NOT EXISTS video_/g) || []).length === 12 && !/ADD COLUMN video_/.test(sql));
  check("I2. the CHECKs say what the code says: at most 60 seconds written NOT (> 60), under 15 MB + 1 byte, YouTube or TikTok only",
    has(sql, "AND video_duration_s > 0 AND NOT (video_duration_s > 60)") && has(sql, "AND video_bytes > 0 AND video_bytes < " + (PV.CLIP_MAX_BYTES + 1)) &&
    has(sql, "AND video_provider IN ('youtube', 'tiktok')") && PV.CLIP_MAX_MS === 60000);
  const frame = (/frame-src (https:[^;]+);/.exec(FILES[HEAD] || "") || [])[1];
  check("I3. the CSP's frame-src gains www.tiktok.com and nothing else", frame === "https://www.youtube-nocookie.com https://player.vimeo.com https://www.tiktok.com", frame);
  T.finish();
})().catch(e => { check("the run finished", false, (e && e.stack) || e); T.finish(); });
