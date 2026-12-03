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
        NAMED (Dec 1 2026, CB7, the owner's boards CB7Preparing,
        CB7SecondPass, CB7Stalled, CB7TapStart, CB7SetAside, CB7LinkBadge and
        CB7FeedLinkBadge, and decisions 2 to 4; CB6-IOS-READ2's iPhone stall):
        "Preparing your video" (second pass "..., almost there") with the
        percent alone and no MB figure anywhere; a held clip then a link: Post
        free, the clip's work cancelled once, nothing redrawn, asked for or
        sent, the link posted alone; the set-aside screen; the shrinker's
        watchdog on a fake clock (no first frame in 12 s, no progress for 15 s,
        60 s of progress never stopped), the Stalled line, the Start tap and
        the ways' order; an H.264 .mov as is as video/mp4, HEVC never as is;
        a file over 200 MB never read whole; the sound and the poster limited
        to 20 s; the second pass at 24 fps with frames dropped evenly; the
        work video attached before play() and removed after; cancel closes
        everything; the step log only with vlog=1; the server takes an H.264
        .mov as mp4 and refuses HEVC; the link badges in BizForce colours.
     K. THE SOUND KEPT (CB8, Dec 2 2026, the owner's rule "keep the sound, no
        silent version"; CB7-SOUND-READ): codecOf reads the sound from the
        clip's own boxes (K1); a clip whose boxes say sound never comes out
        without it: nothing decoded moves to the next way (K2), an encoder that
        writes nothing fails the way (K3), a result with no sound track is
        refused and the member sees the existing refusal (K4); the camera's AAC
        is copied as it is, its edit list kept (K5); the second pass counts it
        at its own rate (K6); a clip with no sound still posts (K7); the new
        step-log lines only with vlog=1 (K8); the writer's other outputs as
        c31c075's, and as is unchanged (K9).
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
// NAMED (Dec 2 2026, CB8): K reads files, git (c31c075's writer) and the iPhone-style fixtures
const fs = require("fs"), path = require("path"), os = require("os");
const { execFileSync } = require("child_process");
const F = require("./_movFixture");

const PVF = "@lib/postVideos.js", POSTS = "@lib/posts.js", RET = "@lib/postRetention.js", OL = "@lib/offerListing.js", MVF = "@lib/memberVideos.js";
const MIG = "@supabase/migrations/214_video_posts.sql";
const FEED = "scripts/bf-feed.js", COMP = "scripts/bf-composer.js", SHRINK = "scripts/bf-video-shrink.js", BAR = "scripts/bf-tabbar.js", HEAD = "_headers", COMPOSE = "compose.html";
// NAMED (Dec 1 2026, CB7B): the public /p/ page, the privacy text's source and the built privacy.html
const PP = "@lib/postPage.js", LEGAL = "@lib/legalPages.js", PRIV = "privacy.html";
const MUTATIONS = {
  // A: the upload addresses
  "upload-length-unchecked": [[PVF, "  if (b.duration_ms > CLIP_MAX_MS) return refusal(422, MESSAGES.tooLong, \"too_long\", \"duration_ms\");\n", ""]],
  "upload-size-unchecked":   [[PVF, "  if (b.bytes > CLIP_MAX_BYTES) return refusal(413, MESSAGES.tooBig, \"too_big\", \"bytes\");\n", ""]],
  "upload-any-type":         [[PVF, "  if (!ext) return refusal(400, MESSAGES.type, \"type\", \"mime\");", "  if (!ext) ext = \"mp4\";"]],
  // B: the stored clip
  "stored-length-unchecked": [[PVF, "  if (!no && ms > CLIP_MAX_MS) no = refusal(422, MESSAGES.tooLong, \"too_long\", \"video\");\n", ""]],
  "stored-size-unchecked":   [[PVF, "  if (m.tooBig) no = refusal(413, MESSAGES.tooBig, \"too_big\", \"video\");", "  if (false) no = null;"]],
  // NAMED (Dec 1 2026, CB7): BEFORE anchored on "else if (MV.sniffVideo(m.head) !== ext)"; the sniff now goes through sniffOk with the codec
  "no-sniff":                [[PVF, "  else if (!sniffOk(MV.sniffVideo(m.head), ext, codec)) no = refusal(415, MESSAGES.notVideo, \"not_video\", \"video\");", "  else if (false) no = null;"]],
  "server-hevc-ok":          [[PVF, "  if (HEVC_CODECS.indexOf(codec) !== -1) return false;\n", ""]],   // NAMED (Dec 1 2026, CB7)
  "server-mov-refused":      [[PVF, "  return ext === \"mp4\" && sniff === \"mov\" && codec === \"avc1\";", "  return false;"]],   // NAMED (Dec 1 2026, CB7)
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
  // NAMED (Dec 1 2026, CB7): BEFORE anchored on "function setBusy(on) { vbusy = on; post.disabled = on; }"
  "composer-post-early":     [[COMP, "    function setBusy(on) { vbusy = on; post.disabled = on && vsrc() === \"clip\"; }", "    function setBusy(on) { vbusy = on; }"]],
  "composer-free-photo":     [[COMP, "if (tier === \"free\" && intent() === \"share\" && !photos.length && !isVideo) {", "if (tier === \"free\" && intent() === \"share\" && !photos.length) {"]],
  "composer-no-link-card":   [[COMP, "        vlink = d.video; vCard(d.video);", "        vlink = d.video;"]],
  // NAMED (Dec 1 2026, CB7, the owner's decision 2): BEFORE anchored on the 720p / bitrate as-is line, which is gone
  "shrink-as-is-always":     [[SHRINK, "    if (asIsOk(info, L)) return { action: \"as_is\" };", "    return { action: \"as_is\" };"]],
  "shrink-keeps-1080":       [[SHRINK, "var short = Math.min(info.width, info.height), k = short > L.short_edge ? L.short_edge / short : 1;", "var short = Math.min(info.width, info.height), k = 1;"]],
  "shrink-mvhd-zero":        [[SHRINK, "u32(1000), u32(Math.round(durationMs)), u32(0x10000)", "u32(1000), u32(0), u32(0x10000)"]],
  // NAMED (Dec 2 2026, CB8): BEFORE anchored on "var two = S.secondPass(info, vlimits, first.blob.size);" (the call now passes the copied sound's rate)
  "no-second-pass":          [[COMP, "            var two = S.secondPass(info, vlimits, first.blob.size, first.sound_bps);", "            var two = null;"]],
  "second-pass-always":      [[SHRINK, "    if (!(firstBytes > L.max_bytes) || !info || !(info.duration_ms > 0)) return null;", "    if (!info || !(info.duration_ms > 0)) return null;"]],
  "second-pass-same-rate":   [[SHRINK, "    var bitrate = Math.max(SECOND_MIN_BPS, Math.floor(room / over * SECOND_MARGIN));", "    var bitrate = L.bitrate;"]],
  "second-pass-keeps-720":   [[SHRINK, "    var edge = Math.min(L.short_edge, low ? SECOND_LOW_EDGE : L.short_edge);", "    var edge = L.short_edge;"]],
  "second-pass-always-540":  [[SHRINK, "    var low = over > SECOND_DROP_OVER || bitrate < L.bitrate * SECOND_DROP_BELOW;", "    var low = true;"]],
  "second-pass-first-limits":[[COMP, "            return S.shrink(f, info, two.L, function (share)", "            return S.shrink(f, info, vlimits, function (share)"]],
  // NAMED (Dec 1 2026, CB7, the owner's board CB7SecondPass): BEFORE "Making it smaller (second pass)" to "Making it smaller"
  "second-pass-no-line":     [[COMP, "    shrinking2: \"Preparing your video, almost there\",", "    shrinking2: \"Preparing your video\","]],
  // NAMED (Dec 1 2026, CB7): the iPhone clip fix, each must turn the run red
  "link-no-cancel":          [[COMP, "        if (link && vbusy) vCancel();", "        if (false) vCancel();"]],
  "busy-any-pane":           [[COMP, "post.disabled = on && vsrc() === \"clip\"; }", "post.disabled = on; }"]],
  "upload-not-aborted":      [[COMP, "      if (vxhr) { try { vxhr.abort(); } catch (x) { /* done */ } vxhr = null; }\n      vaside = true;", "      vaside = true;"]],
  "first-frame-120s":        [[SHRINK, "var FIRST_FRAME_MS = 12000,", "var FIRST_FRAME_MS = 120000,"]],
  "stall-150s":              [[SHRINK, "STALL_MS = 15000,", "STALL_MS = 150000,"]],
  "overall-cap-off":         [[SHRINK, "CAP_MS = 3 * info.duration_ms + 30000;", "CAP_MS = 1e9;"]],
  "work-video-detached":     [[SHRINK, "    (document.body || document.documentElement).appendChild(v);\n", ""]],
  "work-video-loadeddata":   [[SHRINK, "      whenMeta(v).then(function () {\n        ctx.log(\"metadata\"", "      once(v, \"loadeddata\").then(function () {\n        ctx.log(\"metadata\""]],
  "ways-swapped":            [[SHRINK, "        if (c.webcodecs) steps.push(\"webcodecs\");\n        if (c.recorder && typeof opts.tap === \"function\") steps.push(\"recorder\");",
                                       "        if (c.recorder && typeof opts.tap === \"function\") steps.push(\"recorder\");\n        if (c.webcodecs) steps.push(\"webcodecs\");"]],
  // NAMED (Dec 2 2026, CB8): BEFORE anchored on "if (!sound && info.has_audio === true) {...}" (the rule is now soundOptional)
  "silent-version":          [[SHRINK, "          if (!sound && !silentOk) { log(\"sound\", \"not decoded\"); next(i + 1); return; }", ""]],
  "big-file-read":           [[SHRINK, "        if (file.size > BIG_READ_BYTES) {", "        if (false) {"]],
  "sound-no-limit":          [[SHRINK, "    return within(work, SOUND_MS, \"sound\").then(", "    return work.then("]],
  "poster-no-limit":         [[SHRINK, "      t = setTimeout(function () { log(\"poster\", \"no picture in \"", "      t = 0 && setTimeout(function () { log(\"poster\", \"no picture in \""]],
  "poster-no-seek":          [[SHRINK, "        v.currentTime = Math.min(0.1, (v.duration || 1) / 10);\n", ""]],
  "cancel-keeps-encoder":    [[SHRINK, "      ctx.onCancel(function () { stop(); dropWork(v); try { if (venc.state !== \"closed\") venc.close(); } catch (e) { /* closed */ } });", "      ctx.onCancel(function () { stop(); });"]],
  "tap-awaits-first":        [[SHRINK, "      ctx.tap(function inTap() {", "      ctx.tap(function inTap() { Promise.resolve().then(function () { inTapBody(); }); }); function inTapBody() {"],
                              [SHRINK, "        if (p && p.catch) p.catch(function (e) { bad(e); });\n      });\n    });", "        if (p && p.catch) p.catch(function (e) { bad(e); });\n      }\n    });"]],
  "hevc-as-is":              [[SHRINK, "    if (!(info.bytes <= L.max_bytes) || isHevc(info.codec)) return false;", "    if (!(info.bytes <= L.max_bytes)) return false;"]],
  "mov-sent-as-mov":         [[SHRINK, "  function uploadType(info) { return info && info.type === \"video/quicktime\" ? \"video/mp4\" : info && info.type; }", "  function uploadType(info) { return info && info.type; }"]],
  "second-pass-30fps":       [[SHRINK, "  var SECOND_FPS = 24;", "  var SECOND_FPS = 30;"]],
  "frames-not-dropped":      [[SHRINK, "        if (!keep(ts)) return;\n", ""]],
  "mb-line-kept":            [[COMP, "            vnote.textContent = VIDEO.readyNote;\n            vlog(\"ready\"", "            vnote.textContent = VIDEO.clipNote + \" (about \" + Math.max(1, Math.round(out.blob.size / 1048576)) + \" MB).\";\n            vlog(\"ready\""]],
  "no-set-aside":            [[COMP, "        if (!link && vaside) vSetAside();", "        if (false) vSetAside();"]],
  "stall-line-gone":         [[COMP, "        onStall: function () { if (job === vjob) vWork(title, 0, VIDEO.stalled); },", "        onStall: function () { },"]],
  "vlog-always":             [[COMP, "var vlogOn = isVideo && /[?&]vlog=1(&|$)/.test(", "var vlogOn = isVideo || /[?&]vlog=1(&|$)/.test("]],
  "badge-red":               [[COMP, "padding:2px 6px;border:1px solid var(--bf-accent-a, #22d3ee);border-radius:6px;background:#0f2a3a;color:var(--bf-accent-a, #22d3ee)}", "padding:3px 7px;border-radius:6px;background:#e11d48;color:#fff}"],
                              [FEED, "padding:2px 6px;border:1px solid var(--bf-accent-a, #22d3ee);border-radius:6px;background:#0f2a3a;color:var(--bf-accent-a, #22d3ee);pointer-events:none}", "padding:3px 7px;border-radius:6px;background:#e11d48;color:#fff;pointer-events:none}"]],
  "badge-wider":             [[FEED, "padding:2px 6px;border:1px solid var(--bf-accent-a, #22d3ee)", "padding:2px 7px;border:1px solid var(--bf-accent-a, #22d3ee)"]],
  // NAMED (Dec 1 2026, CB7B, the owner's decisions 1 to 6): each puts the words or colours from before back
  "clip-note-old":           [[COMP, "    clipNote: \"Up to 60 seconds.\",", "    clipNote: \"Up to 60 seconds. Your phone makes it smaller before it uploads.\","]],
  "too-big-old":             [[COMP, "    tooBig: \"This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead.\",", "    tooBig: \"This clip is still over 15 MB after making it smaller. Post a YouTube or TikTok link instead.\","]],
  "cant-shrink-old":         [[COMP, "    cantShrink: \"This phone can't prepare this clip. Post a YouTube or TikTok link instead.\",", "    cantShrink: \"This phone can't make this clip smaller, and it is over 15 MB as it is. Post a YouTube or TikTok link instead.\","]],
  "server-too-big-old":      [[PVF, "  tooBig: \"This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead.\",", "  tooBig: \"A clip is at most 15 MB after your phone makes it smaller. \" + LINK_HINT,"]],
  "server-cant-shrink-old":  [[PVF, "  cantShrink: \"This phone can't prepare this clip. Post a YouTube or TikTok link instead.\",", "  cantShrink: \"This phone can't make the clip smaller, and it is over 15 MB or 60 seconds. \" + LINK_HINT,"]],
  "server-hint-twice":       [[PVF, "  tooBig: \"This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead.\",", "  tooBig: \"This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead. \" + LINK_HINT,"]],
  "post-page-badge-red":     [[PP, "padding:2px 6px;border:1px solid #22d3ee;border-radius:6px;background:#0f2a3a;color:#22d3ee;", "padding:3px 7px;border-radius:6px;background:#e11d48;"]],
  "post-page-badge-wider":   [[PP, "padding:2px 6px;border:1px solid #22d3ee;", "padding:3px 7px;border:1px solid #22d3ee;"]],
  "privacy-always-smaller":  [[LEGAL, "upload to a post is usually made smaller on your device", "upload to a post is made smaller on your device"]],
  "privacy-page-old":        [[PRIV, "A clip you upload to a post is usually made smaller on your device", "A clip you upload to a post is made smaller on your device"]],
  "too-big-uploads":         [[COMP, "        if (out.blob.size > vlimits.max_bytes) throw new Error(VMSG.tooBig);\n", ""]],
  "create-video-soon":       [[BAR, "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", href: \"/compose.html?video=1\", modal: { video: true },", "{ key: \"video\", title: \"Video\", sub: \"Up to 60 seconds\", soon: true,"]],
  // NAMED (Dec 2 2026, CB8, the owner's rule "keep the sound, no silent version"): K1 to K9, each must turn the run red
  "k1-sound-always-null":    [[SHRINK, "      if (b) { info.codec = stsdCodec(b); soundInto(info, b); }", "      if (b) { info.codec = stsdCodec(b); }"]],
  "k1-skip-soun-test":       [[SHRINK, "    var all = traks(b), soun = all.filter(function (x) { return x.handler === \"soun\"; });", "    var all = traks(b), soun = all.filter(function (x) { return true; });"]],
  "k2-has-audio-hint":       [[SHRINK, "          if (!sound && !silentOk) { log(\"sound\", \"not decoded\"); next(i + 1); return; }", "          if (!sound && info.has_audio === true) { log(\"sound\", \"not decoded\"); next(i + 1); return; }"]],
  "k2-recorder-hint":        [[SHRINK, "        if (!routed && !soundOptional(info)) {", "        if (!routed && info.has_audio !== false) {"]],
  "k3-encoder-silent-ok":    [[SHRINK, "        if (!t.sizes.length) return bad(new Error(\"no_sound_written\"));", "        if (!t.sizes.length) return ok(null);"]],
  "k4-no-result-check":      [[SHRINK, "            if (has === false) { log(name, \"failed: no sound in the result\"); next(i + 1); return; }\n", ""]],
  "k5-drop-track":           [[SHRINK, "          var tracks = [vt].concat(at2 ? [at2] : []);", "          var tracks = [vt];"]],
  "k5-count-off-by-one":     [[SHRINK, "deltas: src.deltas.slice(first, last + 1), sizes: src.sizes.slice(first, last + 1), data: src.data.slice(first, last + 1),",
                                       "deltas: src.deltas.slice(first, last), sizes: src.sizes.slice(first, last), data: src.data.slice(first, last),"]],
  "k5-wrong-asc":            [[SHRINK, "sampleRate: t.sampleRate, channels: t.channels, asc: t.asc,", "sampleRate: t.sampleRate, channels: t.channels, asc: new Uint8Array([0x12, 0x10]),"]],
  "k5-ignore-elst":          [[SHRINK, "    if (el) {\n      var ef = fullAt(b, el[0])", "    if (false) {\n      var ef = fullAt(b, el[0])"]],
  "k5-no-copy":              [[SHRINK, "        var copy = info.sound === true && info.sound_codec === \"mp4a\" ?", "        var copy = false ?"]],
  "k6-audio-96000":          [[SHRINK, "audio = soundBps > 0 ? soundBps : (L.audio_bitrate || 96000);", "audio = L.audio_bitrate || 96000;"]],
  "k6-composer-no-sound-bps":[[COMP, "            var two = S.secondPass(info, vlimits, first.blob.size, first.sound_bps);", "            var two = S.secondPass(info, vlimits, first.blob.size);"]],
  "k7-refuse-soundless":     [[SHRINK, "  function soundOptional(info) { return !!info && (info.sound === false || (info.sound !== true && info.has_audio === false)); }", "  function soundOptional(info) { return false; }"]],
  "k8-vlog-always":          [[COMP, "var vlogOn = isVideo && /[?&]vlog=1(&|$)/.test(", "var vlogOn = isVideo || /[?&]vlog=1(&|$)/.test("]],
  "k8-boxes-no-sound":       [[COMP, "codec \" + c.codec + \", sound \" + info.sound + (info.sound_codec ? \" \" + info.sound_codec : \"\"));", "codec \" + c.codec);"]],
  "k9-elst-for-all":         [[SHRINK, "        if (t.edit) {\n          var e = t.edit,", "        if (!vid) {\n          var e = t.edit,"]],
  // I: migration 214 and the CSP
  "mig-61-seconds":          [[MIG, "AND video_duration_s > 0 AND NOT (video_duration_s > 60)", "AND video_duration_s > 0 AND NOT (video_duration_s > 61)"]],
  "mig-any-provider":        [[MIG, "AND video_provider IN ('youtube', 'tiktok')", "AND video_provider IS NOT NULL"]],
  "csp-no-tiktok":           [[HEAD, "https://player.vimeo.com https://www.tiktok.com;", "https://player.vimeo.com;"]]
};
const T = H.setup(__filename, MUTATIONS, [PVF, POSTS, RET, OL, MVF, MIG, FEED, COMP, SHRINK, BAR, HEAD, COMPOSE, "@lib/postMedia.js", "@lib/membership.js", PP, LEGAL, PRIV]);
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
  // NAMED (Dec 1 2026, CB7B, owner decision 4): BEFORE no words pinned here; AFTER the composer's tooBig, the link hint once
  check("A3. 16 MB: 413 too_big, nothing signed, the member reads \"This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead.\"",
    a.r.status === 413 && a.r.body.reason === "too_big" && a.st.log.signed.length === 0 &&
    a.r.body.error === "This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead." && a.r.body.error.split("YouTube or TikTok link").length === 2, J(a.r));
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
  // NAMED (Dec 1 2026, CB7, the owner's boards CB7LinkBadge and CB7FeedLinkBadge): a rule's text as the page's stylesheet holds it,
  // and the badge's: #0f2a3a, cyan words, a 1 px cyan border, radius 6, padded 2px 6px (with the border, the old 3px 7px box)
  const cssRule = (w, sel) => { for (const sh of Array.from(w.document.styleSheets)) for (const r of Array.from(sh.cssRules || [])) if (r.selectorText === sel) return r.style.cssText; return null; };
  const badgeCss = t => !!t && /background(-color)?: (#0f2a3a|rgb\(15, 42, 58\))/i.test(t) && /(^|; )color: var\(--bf-accent-a, #22d3ee\)/.test(t) &&
    /border: 1px solid var\(--bf-accent-a, #22d3ee\)/.test(t) && /border-radius: 6px/.test(t) && /padding: 2px 6px/.test(t) && !/e11d48|box-shadow|color: (#fff|rgb\(255, 255, 255\))/.test(t);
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
    fw.fetch = () => new Promise(() => {});   // the feed adds its stylesheet when it mounts; nothing is loaded
    fw.BFFeed.mount(fw.document.createElement("div"), {});
    const ftag = cssRule(fw, ".bfp-vtag"), ftk = cssRule(fw, ".bfp-vtag.is-tiktok");
    check("G10. CB7: the feed's YouTube and TikTok badge in BizForce colours (#0f2a3a, cyan words and a 1 px cyan border, radius 6), the same box and place as before (2px 6px plus the border = 3px 7px; left 58, top 19); no TikTok-only colours",
      badgeCss(ftag) && /left: 58px/.test(ftag) && /top: 19px/.test(ftag) && ftk === null && L.querySelector(".bfp-vtag").textContent === "YouTube", J([ftag, ftk]));
  }

  /* ── H ── */
  console.log("\n══ H. the composer in video mode ══");
  // NAMED (Dec 1 2026, CB7): an element's text, or null when it is not there (a check fails, the run goes on)
  const txt = (root, sel) => { const e = root.querySelector(sel); return e ? e.textContent : null; };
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
      if (n === "fail") throw new Error("The video couldn't be played to make it smaller.");   // NAMED (Dec 1 2026, CB7B): every way failed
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
    // NAMED (Dec 1 2026, CB7B, owner decision 1): BEFORE /Up to 60 seconds\. Your phone makes it smaller before it uploads/; AFTER the
    // line under the choice is exactly "Up to 60 seconds."
    /Upload a clip/.test(words) && /YouTube or TikTok link/.test(words) && txt(c.el, "#bfcVNote") === "Up to 60 seconds." && !/makes it smaller/.test(words) &&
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
  check("H4. ...both files PUT to their addresses, then Post is enabled, the length 0:40 and Change video shown, the line under it \"Up to 60 seconds.\"",
    c.puts.length === 2 && c.puts[0].u === "https://x.supabase.co/up/clip" && c.puts[1].u === "https://x.supabase.co/up/poster" && c.post.disabled === false &&
    c.el.querySelector(".bfc-vlen").textContent === "0:40" && /Change video/.test(c.el.querySelector("#bfcVBox").textContent) && c.el.querySelector("#bfcVNote").textContent === "Up to 60 seconds.",   // NAMED (Dec 1 2026, CB7, the owner's boards): BEFORE /about 6 MB/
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
    // NAMED (Dec 1 2026, CB7, the owner's board CB7Preparing): BEFORE "Making it smaller" and "64% · then uploading about 6 MB"
    check("H6. while it is prepared: \"Preparing your video\", the bar, the percent alone (\"64%\"), the keep-open line, and Post disabled",
      txt(k.el, "#bfcVBox .bfc-vwork") === "Preparing your video" && !!k.el.querySelector("#bfcVBox .bfc-vbar") && txt(k.el, "#bfcVBox .bfc-vnote") === "64%" &&
      k.el.querySelector("#bfcVNote").textContent === "Keep this screen open. You can write your caption while it works." && k.post.disabled === true, k.el.querySelector("#bfcVBox").textContent);
    if (release) release({ blob: new k.cw.Blob([new Uint8Array(10)]), type: "video/mp4", width: 1280, height: 720, duration_ms: 40000 });
  }
  c = await composer({ probe: { duration_ms: 40000, width: 1280, height: 720, type: "video/mp4", bytes: 4 * MB } });
  await c.choose();
  check("H7. a clip of 60 s or less and 15 MB or less, an MP4, goes as it is: nothing re-encoded, its own bytes asked for",   // NAMED (Dec 1 2026, CB7, the owner's decision 2): BEFORE "already 720p and about 1 Mbps" c.shrunk.length === 0 && (c.sent.find(s => s.p === "/api/posts/video/upload-url") || { body: {} }).body.bytes === 16,
    J(c.shrunk));
  c = await composer({});
  c.pickCat();
  const lr = c.el.querySelector('input[name="bfcVSrc"][value="link"]'); lr.checked = true; lr.dispatchEvent(new c.cw.Event("change", { bubbles: true }));
  const url = c.el.querySelector("#bfcVUrl"); url.value = "https://youtu.be/7sKp2xA9Qe0"; url.dispatchEvent(new c.cw.Event("change", { bubbles: true }));
  await settle(6);
  const card = c.el.querySelector("#bfcVCard");
  check("H8. a link shows its card: the thumbnail, the YouTube tag (CB7: in BizForce colours, H33), the title, \"Maya Clay Studio · Plays from YouTube\"",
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
  // NAMED (Dec 1 2026, CB7, the owner's board CB7SecondPass): BEFORE "Making it smaller (second pass)" and "64% · then uploading about 14 MB"
  check("H15. ...during the second pass the screen keeps its look and says \"Preparing your video, almost there\", the percent alone, Post disabled",
    txt(c.el, "#bfcVBox .bfc-vwork") === "Preparing your video, almost there" && !!c.el.querySelector("#bfcVBox .bfc-vbar") && txt(c.el, "#bfcVBox .bfc-vnote") === "64%" &&
    c.post.disabled === true, c.el.querySelector("#bfcVBox").textContent);
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [Math.round(16.8 * MB), Math.round(15.2 * MB)] });
  await c.choose();
  check("H16. a second pass still over 15 MB is refused with the too-big message and the link suggestion; nothing is asked for or sent",
    // NAMED (Dec 1 2026, CB7B, owner decision 2): BEFORE "This clip is still over 15 MB after making it smaller. Post a YouTube or TikTok link instead."
    c.shrunk.length === 2 && c.el.querySelector("#bfcVErr").textContent === "This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead." &&
    !c.sent.some(s => s.p === "/api/posts/video/upload-url") && c.puts.length === 0, J([c.shrunk.length, c.el.querySelector("#bfcVErr").textContent]));
  c = await composer({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [14 * MB] });
  await c.choose();
  check("H17. a first pass under 15 MB does no second pass: one shrink, its 14 MB asked for",
    c.shrunk.length === 1 && (c.sent.find(s => s.p === "/api/posts/video/upload-url") || { body: {} }).body.bytes === 14 * MB, J(c.shrunk.length));

  /* ── H, CB7 (Dec 1 2026): the iPhone clip fix ── */
  console.log("\n══ H. CB7: the iPhone clip fix ══");
  const flush = async n => { for (let i = 0; i < (n || 8); i++) await new Promise(r => setImmediate(r)); };
  /* A fake clock on a jsdom window (its own setTimeout, setInterval, Date.now, performance.now). advance(ms) runs every timer due,
     in time order, letting promises settle between them. Node's own timers are untouched. */
  function fakeClock(w) {
    let now = 0, seq = 0;
    const q = new Map(), T0 = Date.parse(NOW);
    w.setTimeout = (fn, ms) => { const id = ++seq; q.set(id, { at: now + Math.max(0, Number(ms) || 0), fn }); return id; };
    w.setInterval = (fn, ms) => { const id = ++seq, every = Math.max(1, Number(ms) || 0); q.set(id, { at: now + every, fn, every }); return id; };
    w.clearTimeout = w.clearInterval = id => { q.delete(id); };
    if (w.Date !== Date) w.Date.now = () => T0 + now;
    try { Object.defineProperty(w.performance, "now", { configurable: true, value: () => now }); } catch (e) { /* kept */ }
    return {
      get now() { return now; },
      async advance(ms) {
        const end = now + ms;
        for (;;) {
          let id = null, e = null;
          for (const [k, v] of q) if (v.at <= end && (!e || v.at < e.at)) { id = k; e = v; }
          if (!e) break;
          now = e.at;
          if (e.every) e.at += e.every; else q.delete(id);
          try { e.fn(); } catch (x) { /* the timer's own error */ }
          await flush(4);
        }
        now = end;
        await flush(4);
      }
    };
  }
  /* The media parts jsdom does not have, recorded in rec: play() with where the element is, load, pause, seeking, frames by
     requestVideoFrameCallback (driven by frames()), a canvas, the encoders, a recorder, an AudioContext. */
  function mediaLab(w, rec, log) {
    const MP = w.HTMLMediaElement.prototype, VP = w.HTMLVideoElement.prototype;
    w.URL.createObjectURL = () => "blob:https://bizforceai.net/clip"; w.URL.revokeObjectURL = () => {};
    MP.load = function () { rec.push(["load", this.isConnected]); };
    MP.pause = function () { rec.push(["pause"]); };
    MP.play = function () {
      const cs = this.style;
      rec.push(["play", { inDoc: this.isConnected, position: cs.position, w: cs.width, h: cs.height, opacity: cs.opacity, pe: cs.pointerEvents, display: cs.display,
        muted: this.muted, inline: this.playsInline === true || this.hasAttribute("playsinline") }]);
      return Promise.resolve();
    };
    Object.defineProperty(MP, "readyState", { configurable: true, get() { return this.__rs || 0; } });
    Object.defineProperty(MP, "duration", { configurable: true, get() { return this.__dur || NaN; } });
    Object.defineProperty(MP, "currentTime", { configurable: true, get() { return this.__ct || 0; }, set(v) { this.__ct = v; rec.push(["seek", v]); } });
    Object.defineProperty(MP, "ended", { configurable: true, get() { return !!this.__ended; } });
    Object.defineProperty(VP, "videoWidth", { configurable: true, get() { return 1920; } });
    Object.defineProperty(VP, "videoHeight", { configurable: true, get() { return 1080; } });
    VP.requestVideoFrameCallback = function (cb) { this.__rvfc = cb; return 1; };
    VP.cancelVideoFrameCallback = function () { this.__rvfc = null; };
    w.HTMLCanvasElement.prototype.getContext = () => ({ drawImage() {} });
    w.HTMLCanvasElement.prototype.toBlob = function (cb, type) { cb(new w.Blob([new Uint8Array(1200)], { type })); };
    w.HTMLCanvasElement.prototype.captureStream = () => ({ addTrack() {}, getTracks() { return []; } });
    w.VideoFrame = function (src, init) { this.timestamp = init.timestamp; this.close = () => {}; };
    w.VideoEncoder = function (init) {
      const me = this; me.state = "unconfigured"; me.encodeQueueSize = 0; me.frames = []; log.venc.push(me);
      me.configure = c => { me.cfg = c; me.state = "configured"; };
      me.encode = f => { me.frames.push(f.timestamp); };
      me.flush = () => { me.frames.forEach((ts, i) => init.output({ byteLength: 10, copyTo() {}, timestamp: ts, type: i === 0 ? "key" : "delta" }, i === 0 ? { decoderConfig: { description: new Uint8Array(AVCC) } } : {})); return Promise.resolve(); };
      me.close = () => { me.closed = true; me.state = "closed"; rec.push(["venc.close"]); };
    };
    w.VideoEncoder.isConfigSupported = c => Promise.resolve({ supported: true, config: c });
    w.AudioData = function () { this.close = () => {}; };
    w.AudioEncoder = function () { const me = this; log.aenc.push(me); me.configure = () => {}; me.encode = () => {}; me.flush = () => Promise.resolve(); me.close = () => { me.closed = true; }; };
    w.AudioEncoder.isConfigSupported = () => Promise.resolve({ supported: true });
    w.MediaRecorder = function (stream, o2) {
      const me = this; me.state = "inactive"; me.mimeType = o2.mimeType; log.rec.push(me);
      me.start = () => { me.state = "recording"; rec.push(["rec.start"]); };
      me.stop = () => { me.state = "inactive"; me.stopped = true; rec.push(["rec.stop"]); if (me.onstop) me.onstop(); };
    };
    w.MediaRecorder.isTypeSupported = t => t === "video/mp4";
    w.AudioContext = function () {
      const me = this; me.state = "suspended"; log.actx.push(me); rec.push(["actx.new"]);
      me.resume = () => { rec.push(["actx.resume"]); me.state = "running"; return Promise.resolve(); };
      me.close = () => { me.closed = true; rec.push(["actx.close"]); return Promise.resolve(); };
      me.createMediaElementSource = () => ({ connect() {} });
      me.createMediaStreamDestination = () => ({ stream: { getAudioTracks() { return [{}]; } } });
      me.decodeAudioData = () => { rec.push(["decodeAudioData"]); };   // never answers (the iPhone that never decodes)
    };
  }
  /* The real shrinker (scripts/bf-video-shrink.js) in its own jsdom window with a fake clock and mediaLab */
  function lab() {
    const dom = new JSDOM("<!doctype html><html><head></head><body></body></html>", { url: "https://bizforceai.net/compose.html?video=1", runScripts: "outside-only", pretendToBeVisual: true });
    const w = dom.window, rec = [], log = { venc: [], aenc: [], rec: [], actx: [] };
    const clock = fakeClock(w);
    mediaLab(w, rec, log);
    w.eval(FILES[SHRINK]);
    return { w, S: w.BFVideoShrink, clock, rec, log, work: () => w.document.querySelector(".bfvs-work") };
  }
  async function frames(X, from, to, fps) {
    for (let i = from; i < to; i++) { const v = X.work(), cb = v && v.__rvfc; if (!cb) return i - from; v.__rvfc = null; cb(0, { mediaTime: i / fps }); await flush(2); }
    return to - from;
  }
  // an event on the work video, when there is one (a mutation that never attaches it must fail its check, not crash the run)
  const fire = (X, ev) => { const v = X.work(); if (v) v.dispatchEvent(new X.w.Event(ev)); return !!v; };
  const L7 = Object.assign({}, PV.composerLimits());
  const INFO7 = { duration_ms: 1000, width: 1920, height: 1080, type: "video/quicktime", bytes: 40 * MB, has_audio: false };
  /* One way's stub: what it does with its ctx, and the order the ways started in */
  const stubWays = (X, order, wc, recd) => {
    X.S.methods.webcodecs = (file, info, L, size, sound, ctx) => { order.push("webcodecs"); return wc(ctx, size, info); };
    X.S.methods.recorder = (file, info, L, size, ctx) => { order.push("recorder"); return recd(ctx, size, info); };
  };
  const doneOut = (X, size, info, way) => ({ blob: new X.w.Blob([new Uint8Array(1000)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: way });
  const never = () => new Promise(() => {});
  const tapped = X => (ctx, size, info) => new Promise(ok => ctx.tap(() => { X.inTap = X.rec.length; ctx.progress(0.5); ok(doneOut(X, size, info, "mediarecorder")); }));

  // H18-H19: the WebCodecs way's work video and frames, for real (the media steps stubbed)
  {
    const X = lab();
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => Promise.resolve(null);
    let out = null, err = null;
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), INFO7, Object.assign({}, L7, { fps: 24 }), null, { tap() {} }).then(r => { out = r; }, e => { err = e; });
    await flush();
    const v = X.work(), loadAt = X.rec.findIndex(r => r[0] === "load"), beforeMeta = !!v && v.isConnected && !X.rec.some(r => r[0] === "play") && loadAt !== -1 && X.rec[loadAt][1] === true;
    fire(X, "loadedmetadata");   // never loadeddata, as on the iPhone
    await flush();
    const play = (X.rec.find(r => r[0] === "play") || [])[1];
    const got = await frames(X, 0, 30, 30);
    if (v) v.__ended = true;
    fire(X, "ended");
    await flush(16);
    const enc = X.log.venc[0] || {};
    check("H18. CB7: the work video is attached to the page (2 x 2 px, fixed, opacity 0.01, no pointer events, never display none), muted and inline, loaded, played straight after loadedmetadata (no loadeddata), and removed when done",
      beforeMeta && !!play && play.inDoc && play.position === "fixed" && play.w === "2px" && play.h === "2px" && play.opacity === "0.01" && play.pe === "none" && play.display !== "none" &&
      play.muted && play.inline && !!out && !err && !X.work(), J([beforeMeta, play, X.rec.slice(0, 6), got, out && out.path, err && String(err)]));
    const gaps = (enc.frames || []).slice(1).map((t, i) => t - enc.frames[i]);
    const X30 = lab();
    X30.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X30.S.decodeSound = () => Promise.resolve(null);
    X30.S.shrink(new X30.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { tap() {} });
    await flush();
    fire(X30, "loadedmetadata"); await flush();
    await frames(X30, 0, 30, 30);
    const enc30 = X30.log.venc[0] || {};
    check("H19. CB7: at 24 fps (the second pass) the encoder is told 24 and 24 of a second's 30 frames are kept, evenly (each 1/30 or 2/30 s apart); at the first pass's 30, all 30",
      enc.cfg && enc.cfg.framerate === 24 && (enc.frames || []).length === 24 && !!out && out.frames === 24 && out.fps === 24 && gaps.every(g => [33333, 33334, 66666, 66667].indexOf(g) !== -1) &&
      enc30.cfg && enc30.cfg.framerate === 30 && (enc30.frames || []).length === 30, J([enc.cfg && enc.cfg.framerate, enc.frames, enc30.cfg && enc30.cfg.framerate, (enc30.frames || []).length]));
    const tp = SH.secondPass({ duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, L7, Math.round(16.8 * MB));
    check("H20. CB7: the second pass asks for 24 fps on top of its lower bitrate and 540p (the owner's decision 3)", !!tp && tp.fps === 24 && tp.L.fps === 24 && tp.L.short_edge === 540 && tp.L.bitrate < L7.bitrate, J(tp));
  }
  // H21-H23: the watchdog on the fake clock
  {
    const X = lab(), order = [], stalls = [];
    let taps = 0, out = null, err = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: true });
    X.S.decodeSound = () => Promise.resolve(null);
    stubWays(X, order, never, tapped(X));
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { onStall: () => stalls.push(X.clock.now), tap: start => { taps++; X.start = start; } }).then(r => { out = r; }, e => { err = e; });
    await flush();
    await X.clock.advance(11900);
    const at119 = [stalls.length, order.join(",")];
    await X.clock.advance(200);
    const at121 = [stalls.length, order.join(",")];
    await X.clock.advance(2500);
    const waiting = [order.join(","), taps];
    await X.clock.advance(600000);   // the tap is waited for without a limit
    const later = [!!out, !!err];
    if (X.start) X.start();
    await flush(16);
    check("H21. CB7: a way with no first frame in 12 s is cancelled (not at 11.9 s, at 12 s), the Stalled note given, and the next way (the Start tap) begins after it; the tap is waited for without a limit, and the clip is made after it",
      J(at119) === J([0, "webcodecs"]) && J(at121) === J([1, "webcodecs"]) && stalls[0] === 12000 && J(waiting) === J(["webcodecs,recorder", 1]) && J(later) === J([false, false]) &&
      !!out && out.path === "mediarecorder" && !err, J([at119, at121, stalls, waiting, later, out && out.path, err && String(err)]));
  }
  {
    const X = lab(), order = [], stalls = [];
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: true });
    X.S.decodeSound = () => Promise.resolve(null);
    stubWays(X, order, ctx => { X.w.setTimeout(() => ctx.progress(0.1), 1000); return never(); }, tapped(X));
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { onStall: () => stalls.push(X.clock.now), tap: () => {} });
    await flush();
    await X.clock.advance(1000 + 14900);
    const before = stalls.length;
    await X.clock.advance(200);
    const X2 = lab(), order2 = [], stalls2 = [];
    let out2 = null;
    X2.S.caps = () => Promise.resolve({ webcodecs: true, recorder: true });
    X2.S.decodeSound = () => Promise.resolve(null);
    stubWays(X2, order2, (ctx, size, info) => new Promise(ok => { let n = 0; const iv = X2.w.setInterval(() => { n++; ctx.progress(Math.min(0.99, n / 61)); if (n >= 60) { X2.w.clearInterval(iv); ok(doneOut(X2, size, info, "webcodecs")); } }, 1000); }), tapped(X2));
    X2.S.shrink(new X2.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { duration_ms: 60000 }), L7, null, { onStall: () => stalls2.push(X2.clock.now), tap: () => {} }).then(r => { out2 = r; });
    await flush();
    await X2.clock.advance(61000);
    check("H22. CB7: progress at 1 s then none: still working 14.9 s after it, cancelled with the Stalled note at 15 s; a way that moves every second for 60 s is never stopped and finishes",
      before === 0 && stalls.length === 1 && stalls[0] === 16000 && order.join(",") === "webcodecs" && stalls2.length === 0 && order2.join(",") === "webcodecs" && !!out2 && out2.path === "webcodecs",
      J([before, stalls, order, stalls2, order2, out2 && out2.path]));
  }
  {
    const X = lab(), order = [];
    let err = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => Promise.resolve(null);
    stubWays(X, order, ctx => { const iv = X.w.setInterval(() => ctx.progress(Math.random()), 10000); return never(); }, tapped(X));
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { tap: () => {} }).catch(e => { err = e; });   // 1 s: the cap is 3 x 1 s + 30 s
    await flush();
    await X.clock.advance(32900);
    const before = !!err;
    await X.clock.advance(200);
    check("H23. CB7: one overall cap of 3 x the clip's length plus 30 s (33 s for a 1 s clip), then a refusal (the composer's existing one)", !before && !!err && err.message === "too_slow", J([before, err && err.message]));
  }
  // H24-H25: the ways' order under the browser's capabilities; the sound first only for WebCodecs; over 200 MB never read
  {
    const run = async (caps, wcFails, size, hasAudio) => {
      const X = lab(), order = [];
      let reads = 0, out = null, err = null;
      X.S.caps = () => Promise.resolve(caps);
      X.S.decodeSound = () => { reads++; return Promise.resolve(null); };
      stubWays(X, order, (ctx, sz, info) => wcFails ? Promise.reject(new Error("encoder")) : Promise.resolve(doneOut(X, sz, info, "webcodecs")), tapped(X));
      const file = { size: size || 40 * MB, type: "video/quicktime" };
      X.S.shrink(file, Object.assign({}, INFO7, { has_audio: hasAudio === undefined ? false : hasAudio }), L7, null, { tap: start => start() }).then(r => { out = r; }, e => { err = e; });
      await flush(16);
      return { order: order.join(","), reads, out: out && out.path, err: err && err.message };
    };
    const a = await run({ webcodecs: true, recorder: true }, false), b = await run({ webcodecs: true, recorder: true }, true), c = await run({ webcodecs: false, recorder: true }, false);
    const d = await run({ webcodecs: true, recorder: false }, true), e = await run({ webcodecs: false, recorder: false }, false), f = await run({ webcodecs: true, recorder: true }, false, 0, true);
    check("H24. CB7: the ways in order: WebCodecs with AAC, then the tap-started recorder, then a refusal; the file read for its sound only before WebCodecs; a clip with sound the browser cannot decode skips to the recorder (the sound is kept, never a silent version)",
      J(a) === J({ order: "webcodecs", reads: 1, out: "webcodecs", err: null }) && J(b) === J({ order: "webcodecs,recorder", reads: 1, out: "mediarecorder", err: null }) &&
      J(c) === J({ order: "recorder", reads: 0, out: "mediarecorder", err: null }) && J(d) === J({ order: "webcodecs", reads: 1, out: null, err: "no_way" }) &&
      J(e) === J({ order: "", reads: 0, out: null, err: "no_way" }) && J(f) === J({ order: "recorder", reads: 1, out: "mediarecorder", err: null }), J([a, b, c, d, e, f]));
    const big = await run({ webcodecs: true, recorder: true }, false, 201 * MB);
    check("H25. CB7: an original over 200 MB is never read whole: WebCodecs (which needs the sound read) is skipped for the recorder, and it is not refused for that alone",
      J(big) === J({ order: "recorder", reads: 0, out: "mediarecorder", err: null }), J(big));
  }
  // H26-H27: the sound and the poster each within 20 s; the poster sought after loadedmetadata
  {
    const X = lab();
    let err = null, ok = null;
    X.S.decodeSound(new X.w.Blob([new Uint8Array(100)])).then(r => { ok = r; }, e => { err = e; });
    await flush(16);
    const asked = X.rec.some(r => r[0] === "decodeAudioData");
    await X.clock.advance(19900);
    const before = !!err || ok !== null;
    await X.clock.advance(200);
    check("H26. CB7: decodeAudioData that never answers is given up at 20 s (not before) and its AudioContext closed",
      asked && !before && !!err && /no answer in 20 s/.test(err.message) && X.log.actx.length === 1 && X.log.actx[0].closed === true, J([asked, before, err && err.message, X.log.actx.map(a => a.closed)]));
  }
  {
    const X = lab();
    let err = null, pic = null;
    X.S.poster(new X.w.Blob([new Uint8Array(100)])).then(r => { pic = r; }, e => { err = e; });
    await flush();
    const attached = !!X.work();
    await X.clock.advance(19900);
    const before = !!err || !!pic;
    await X.clock.advance(200);
    const timedOut = !!err && err.message === "The preview picture couldn't be made." && !X.work();
    const Y = lab();
    let pic2 = null;
    Y.S.poster(new Y.w.Blob([new Uint8Array(100)])).then(r => { pic2 = r; });
    await flush();
    fire(Y, "loadedmetadata"); await flush();
    const sought = Y.rec.some(r => r[0] === "seek" && r[1] > 0), early = !!pic2;
    fire(Y, "seeked"); await flush(12);
    const Z = lab();
    let pic3 = null;
    Z.S.poster(new Z.w.Blob([new Uint8Array(100)])).then(r => { pic3 = r; });
    await flush();
    fire(Z, "loadedmetadata"); await flush();
    await Z.clock.advance(5000);
    await frames(Z, 0, 1, 30); await flush(12);
    check("H27. CB7: the poster's work video is attached; it seeks after loadedmetadata and draws on seeked; a phone that never seeks is played muted for its first frame after 5 s; a poster that never comes is given up at 20 s (not before) and its video removed",
      attached && !before && timedOut && sought && !early && !!pic2 && pic2.type === "image/webp" && !Y.work() && Z.rec.some(r => r[0] === "play") && !!pic3 && !Z.work(),
      J([attached, before, err && err.message, sought, early, pic2 && pic2.type, !!pic3]));
  }
  // H28: cancel stops everything
  {
    const X = lab(), ac = new X.w.AbortController();
    let err = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => Promise.resolve(null);
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { signal: ac.signal, tap() {} }).catch(e => { err = e; });
    await flush();
    fire(X, "loadedmetadata"); await flush();
    await frames(X, 0, 5, 30);
    ac.abort(); await flush();
    const wc = { err: err && err.name, work: !!X.work(), paused: X.rec.some(r => r[0] === "pause"), venc: X.log.venc[0] && X.log.venc[0].closed };
    const Y = lab(), ac2 = new Y.w.AbortController();
    let err2 = null, seqTap = null;
    Y.S.caps = () => Promise.resolve({ webcodecs: false, recorder: true });
    Y.S.shrink(new Y.w.Blob([new Uint8Array(64)]), INFO7, L7, null, { signal: ac2.signal, tap: start => { const n = Y.rec.length; start(); seqTap = Y.rec.slice(n).map(r => r[0]); } }).catch(e => { err2 = e; });
    await flush();
    await frames(Y, 0, 3, 30);
    ac2.abort(); await flush();
    const rd = { err: err2 && err2.name, work: !!Y.work(), stopped: !!Y.log.rec[0] && Y.log.rec[0].stopped === true, actx: !!Y.log.actx[0] && Y.log.actx[0].closed === true };
    check("H28. CB7: cancel (an AbortSignal) pauses and removes the work video and closes the encoder; on the recorder way it stops the recorder and closes the AudioContext; inside the Start tap the AudioContext is made and resumed and play() called before anything waits",
      J(wc) === J({ err: "AbortError", work: false, paused: true, venc: true }) && J(rd) === J({ err: "AbortError", work: false, stopped: true, actx: true }) &&
      !!seqTap && seqTap.indexOf("actx.new") === 0 && seqTap.indexOf("actx.resume") === 1 && seqTap.indexOf("play") > 1, J([wc, rd, seqTap]));
  }
  // H29-H35: the composer (scripts/bf-composer.js in jsdom) with the shrinker's media steps stubbed
  async function composer7(o) {
    o = o || {};
    const dom = new JSDOM("<!doctype html><html><head></head><body><div id=\"c\"></div></body></html>", { url: "https://bizforceai.net/compose.html?video=1" + (o.vlog ? "&vlog=1" : ""), runScripts: "outside-only", pretendToBeVisual: true });
    const cw = dom.window, sent = [], puts = [], xhrs = [], shrunk = [], X = { cancels: 0, onp: null, release: null, w: cw };
    cw.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
    cw.matchMedia = q => ({ matches: true, media: q, addEventListener() {}, removeEventListener() {} });
    const clock = o.clock ? fakeClock(cw) : null;
    cw.URL.createObjectURL = () => "blob:https://bizforceai.net/x"; cw.URL.revokeObjectURL = () => {};
    cw.fetch = (url, init) => {
      const p = String(url).replace(/^https?:\/\/[^/]+/, ""), m = (init && init.method) || "GET";
      let body = {}; try { body = JSON.parse((init && init.body) || "{}"); } catch (e) { body = {}; }
      sent.push({ p, m, body });
      const ok = d => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(d) });
      if (p === "/api/categories") return ok({ categories: CATEGORY_ROWS.filter(c => c.active !== false).map(c => ({ slug: c.slug, name: c.name })) });
      if (p === "/api/posts/composer") return ok({ place: null, offers: [], market: { dollars: false }, video: PV.composerLimits() });
      if (p === "/api/posts/video/upload-url") return ok({ clip: { upload_url: "https://x.supabase.co/up/clip", path: clipPath(ME), mime: body.mime }, poster: { upload_url: "https://x.supabase.co/up/poster", path: clipPath(ME, NAME, "webp"), mime: body.poster_mime } });
      if (p === "/api/posts/video/link") return ok({ video: { kind: "link", provider: o.tiktok ? "tiktok" : "youtube", id: "7sKp2xA9Qe0", title: "Throwing a mug on the wheel, start to finish", channel: "Maya Clay Studio", thumb_url: null, embed_url: PV.embedUrl("youtube", "7sKp2xA9Qe0") } });
      if (p === "/api/posts" && m === "POST") return ok({ post: { id: u(80) }, message: "Your post is up." });
      return ok({});
    };
    cw.XMLHttpRequest = function () {
      const x = this; xhrs.push(x); x.upload = {}; x.headers = {};
      x.open = (m, u2) => { x.m = m; x.u = u2; };
      x.setRequestHeader = (k, v) => { x.headers[k] = v; };
      x.abort = () => { x.aborted = true; if (x.onabort) x.onabort(); };
      x.send = blob => {
        puts.push({ m: x.m, u: x.u, size: blob.size, type: x.headers["Content-Type"] });
        if (o.holdPut && /\/clip$/.test(x.u)) return;
        setTimeout(() => { if (x.aborted) return; if (x.upload.onprogress) x.upload.onprogress({ lengthComputable: true, loaded: 1, total: 1 }); x.status = 200; x.onload(); }, 1);
      };
    };
    cw.eval(FILES[SHRINK]);
    const S = cw.BFVideoShrink;
    S.probe = async () => Object.assign({}, o.probe);
    S.codecOf = async () => Object.assign({ brand: null, codec: null }, o.codec);
    S.poster = async () => ({ blob: new cw.Blob([new Uint8Array(20000)]), type: "image/webp" });
    if (o.ways) {
      const w7 = o.ways(cw, X);
      S.caps = () => Promise.resolve(w7.caps); S.decodeSound = w7.decodeSound || (() => Promise.resolve(null));   // NAMED (Dec 2 2026, CB8): BEFORE always null
      if (w7.copySound) S.copySound = w7.copySound;   // NAMED (Dec 2 2026, CB8)
      S.methods.webcodecs = w7.webcodecs; S.methods.recorder = w7.recorder;
    } else {
      S.shrink = (file, info, L, onp, opts) => {
        shrunk.push({ info, L, size: S.sizeFor(info, L) });
        if (opts && opts.signal) opts.signal.addEventListener("abort", () => { X.cancels++; });
        X.onp = onp; if (onp) onp(0.64);
        const sz = S.sizeFor(info, L), n = Array.isArray(o.outBytes) ? o.outBytes[shrunk.length - 1] : o.outBytes;
        const res = () => Object.assign({ blob: new cw.Blob([new Uint8Array(n || 6 * MB)]), type: "video/mp4", width: sz.w, height: sz.h, duration_ms: info.duration_ms, path: "webcodecs" },
          o.soundBps ? { sound_bps: o.soundBps } : {});   // NAMED (Dec 2 2026, CB8): a copied sound's rate, when a check gives one
        if (n === "hang") return new Promise(() => {});
        if (o.hold) return new Promise(r => { X.release = () => r(res()); });
        return Promise.resolve(res());
      };
    }
    cw.eval(FILES[COMP]);
    const el = cw.document.getElementById("c");
    cw.BFComposer.mount(el, { video: true, onDone: () => {} });
    cw.document.dispatchEvent(new cw.CustomEvent("bf-access", { detail: { tier: o.tier || "member" } }));
    await settle(8);
    if (clock) await clock.advance(1000);
    const t = s => { const e = el.querySelector(s); return e ? e.textContent : null; };
    return {
      cw, el, sent, puts, xhrs, shrunk, X, clock, post: el.querySelector("#bfcPost"),
      choose: async (name, type) => {
        const inp = el.querySelector("#bfcVFile");
        Object.defineProperty(inp, "files", { value: [new cw.File([new Uint8Array(16)], name || "clip.mp4", { type: type || "video/mp4" })], configurable: true });
        inp.dispatchEvent(new cw.Event("change", { bubbles: true }));
        await settle(12);
      },
      src: async v => { const r = el.querySelector('input[name="bfcVSrc"][value="' + v + '"]'); r.checked = true; r.dispatchEvent(new cw.Event("change", { bubbles: true })); await settle(4); },
      link: async () => { const url = el.querySelector("#bfcVUrl"); url.value = "https://youtu.be/7sKp2xA9Qe0"; url.dispatchEvent(new cw.Event("change", { bubbles: true })); await settle(6); },
      pickCat: () => { const c = el.querySelector('input[name="bfcCat"]'); c.checked = true; c.dispatchEvent(new cw.Event("change", { bubbles: true })); },
      submit: async () => { el.querySelector("form").dispatchEvent(new cw.Event("submit", { bubbles: true, cancelable: true })); await settle(10); },
      box: () => ({ work: t("#bfcVBox .bfc-vwork"), line: t("#bfcVBox .bfc-vnote"), btn: t("#bfcVBox .bfc-vstart"), all: el.querySelector("#bfcVBox").textContent.replace(/\s+/g, " ").trim(), html: el.querySelector("#bfcVBox").innerHTML, under: t("#bfcVNote") })
    };
  }
  const screens = [];   // every box and line the clip flow showed, for H32
  const seen = c => { const b = c.box(); screens.push(b.all, b.under); return b; };
  const HEVC7 = { duration_ms: 30000, width: 1920, height: 1080, type: "video/quicktime", bytes: 48 * MB, has_audio: false };
  {
    const c = await composer7({ probe: HEVC7, codec: { brand: "qt  ", codec: "hvc1" }, hold: true });
    c.pickCat();
    await c.choose("IMG_0001.MOV", "video/quicktime");
    const held = seen(c), heldPost = c.post.disabled;
    await c.src("link");
    const after = c.box(), afterPost = c.post.disabled, cancels = c.X.cancels;
    if (c.X.onp) c.X.onp(0.9);
    await settle(2);
    const redraw = c.box();
    if (c.X.release) c.X.release();
    await settle(16);
    const sentAfter = c.sent.filter(s => s.p === "/api/posts/video/upload-url").length + c.puts.length;
    await c.link();
    await c.submit();
    const made = c.sent.filter(s => s.p === "/api/posts" && s.m === "POST").pop();
    check("H29. CB7: a clip held while it is prepared, then the link: Post is free at once (it was disabled), the clip's work cancelled once, its later progress and its finishing draw nothing and send nothing (no upload-url, no PUT)",
      heldPost === true && afterPost === false && cancels === 1 && redraw.html === after.html && sentAfter === 0 && held.work === "Preparing your video" && held.line === "64%",
      J([heldPost, afterPost, cancels, redraw.html === after.html, sentAfter, held]));
    check("H30. CB7: ...and Post then sends the link alone: kind video, video_link, no clip, no photos",
      !!made && made.body.kind === "video" && made.body.video_link === "https://youtu.be/7sKp2xA9Qe0" && !made.body.video && J(made.body.media) === "[]", J(made && made.body));
    await c.src("clip");
    const aside = seen(c);
    check("H31. CB7: back on Upload a clip, the set-aside board: a \"Choose a video\" button for the file picker, \"The clip was set aside when you chose a link. Choose it again to post it.\", \"Up to 60 seconds.\" under it, Post free, nothing sent",
      aside.btn === "Choose a video" && c.el.querySelector("#bfcVBox .bfc-vstart").getAttribute("for") === "bfcVFile" && aside.line === "The clip was set aside when you chose a link. Choose it again to post it." &&
      aside.under === "Up to 60 seconds." && c.post.disabled === false && !c.puts.length, J([aside, c.post.disabled]));
  }
  {
    // the clip pane hidden: a clip that arrives then (a picker answering late) never disables the link's Post
    const c = await composer7({ probe: HEVC7, codec: { brand: "qt  ", codec: "hvc1" }, hold: true });
    await c.src("link");
    await c.choose("IMG_0002.MOV", "video/quicktime");
    const linkPost = c.post.disabled;
    // an upload under way, then the link: the PUT is aborted and nothing more is sent
    const d = await composer7({ probe: { duration_ms: 20000, width: 1920, height: 1080, type: "video/quicktime", bytes: 10 * MB, has_audio: true }, codec: { brand: "qt  ", codec: "avc1" }, holdPut: true });
    await d.choose("IMG_0003.MOV", "video/quicktime");
    const putting = d.puts.length === 1 && d.post.disabled === true;
    await d.src("link");
    await settle(8);
    check("H32. CB7: setBusy disables Post only while the clip pane shows (a clip arriving while the link shows leaves Post free); a link chosen mid-upload aborts the clip's PUT and sends nothing more",
      linkPost === false && putting && d.xhrs[0].aborted === true && d.puts.length === 1 && d.post.disabled === false, J([linkPost, putting, d.xhrs.map(x => x.aborted), d.puts.length, d.post.disabled]));
  }
  {
    // the watchdog through the composer, on the fake clock: the Stalled line, then the Start board, then ready
    const ways = (cw, X) => ({ caps: { webcodecs: true, recorder: true }, webcodecs: () => new Promise(() => {}),
      recorder: (file, info, L, size, ctx) => new Promise(ok => ctx.tap(() => { X.inTap = true; ctx.progress(0.6); X.ok = () => ok({ blob: new cw.Blob([new Uint8Array(3 * MB)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: "mediarecorder" }); })) });
    const c = await composer7({ probe: HEVC7, codec: { brand: "qt  ", codec: "hvc1" }, ways, clock: true });
    await c.choose("IMG_0004.MOV", "video/quicktime");
    await c.clock.advance(11900);
    const s119 = seen(c);
    await c.clock.advance(200);
    const s121 = seen(c);
    await c.clock.advance(2500);
    const tap = seen(c), tapLine = c.el.querySelector("#bfcVBox .bfc-vtap");
    const startBtn = c.el.querySelector("#bfcVStart");
    if (startBtn) startBtn.dispatchEvent(new c.cw.MouseEvent("click", { bubbles: true, cancelable: true }));
    const moving = seen(c);
    if (c.X.ok) c.X.ok();
    await settle(20);
    const done = seen(c);
    check("H33. CB7: through the composer: \"Preparing your video\" 0% at 11.9 s; at 12 s the Stalled board (\"Still at 0%. Trying another way.\", the bar at 0); then the Start board (\"Your phone needs a tap to start. Keep this screen open.\" and Start); after the tap the percent alone, then ready",
      s119.work === "Preparing your video" && s119.line === "0%" && s121.work === "Preparing your video" && s121.line === "Still at 0%. Trying another way." && !!c.el &&
      tap.work === "Preparing your video" && !!tapLine && tapLine.textContent === "Your phone needs a tap to start. Keep this screen open." && tap.btn === "Start" &&
      c.X.inTap === true && moving.work === "Preparing your video" && moving.line === "60%" && /Change video/.test(done.all) && done.under === "Up to 60 seconds." && c.post.disabled === false,
      J([s119, s121, tap, moving, done]));
  }
  {
    // AS IS: an H.264 .mov of 15 MB or less goes as it is, as video/mp4; HEVC never
    const mov = await composer7({ probe: { duration_ms: 20000, width: 1920, height: 1080, type: "video/quicktime", bytes: 10 * MB }, codec: { brand: "qt  ", codec: "avc1" } });
    await mov.choose("IMG_0005.MOV", "video/quicktime");
    const a = mov.sent.find(s => s.p === "/api/posts/video/upload-url");
    const hm = await composer7({ probe: { duration_ms: 20000, width: 1920, height: 1080, type: "video/quicktime", bytes: 10 * MB }, codec: { brand: "qt  ", codec: "hvc1" } });
    await hm.choose("IMG_0006.MOV", "video/quicktime");
    const h4 = await composer7({ probe: { duration_ms: 20000, width: 1920, height: 1080, type: "video/mp4", bytes: 10 * MB }, codec: { brand: "isom", codec: "hvc1" } });
    await h4.choose("clip.mp4", "video/mp4");
    const ah = h4.sent.find(s => s.p === "/api/posts/video/upload-url");
    check("H34. CB7: a 20 s 10 MB H.264 .mov (brand qt, avc1) goes as it is, uploaded as video/mp4 (its own bytes, PUT as video/mp4); an HEVC .mov and an HEVC .mp4 of the same size are prepared, never sent as they are",
      mov.shrunk.length === 0 && !!a && a.body.mime === "video/mp4" && a.body.bytes === 16 && mov.puts[0] && mov.puts[0].type === "video/mp4" && mov.puts[0].size === 16 &&
      hm.shrunk.length === 1 && h4.shrunk.length === 1 && !!ah && ah.body.bytes === 6 * MB, J([mov.shrunk.length, a && a.body, mov.puts, hm.shrunk.length, h4.shrunk.length]));
    const P7 = (o2) => SH.plan(Object.assign({ duration_ms: 20000, width: 1920, height: 1080, type: "video/quicktime", bytes: 10 * MB, brand: "qt  ", codec: "avc1" }, o2), L7).action;
    check("H35. CB7: the as-is rule: 60 s or less, 15 MB or less, MP4 or WebM, or a QuickTime .mov (brand qt) whose video is H.264; never HEVC; a .mov whose codec cannot be read is prepared",
      P7({}) === "as_is" && P7({ duration_ms: 60000, bytes: L7.max_bytes }) === "as_is" && P7({ bytes: L7.max_bytes + 1 }) === "shrink" && P7({ duration_ms: 60001 }) === "too_long" &&
      P7({ codec: "hvc1" }) === "shrink" && P7({ codec: "hev1" }) === "shrink" && P7({ codec: null }) === "shrink" && P7({ brand: "isom" }) === "shrink" &&
      P7({ type: "video/mp4", brand: "isom" }) === "as_is" && P7({ type: "video/mp4", brand: "isom", codec: "hvc1" }) === "shrink" && P7({ type: "video/webm", brand: null, codec: null }) === "as_is" &&
      SH.uploadType({ type: "video/quicktime" }) === "video/mp4", "");
  }
  {
    // the step log: only with vlog=1
    const off = await composer7({ probe: HEVC7, codec: { brand: "qt  ", codec: "hvc1" }, hold: true });
    const before = off.el.querySelector("#bfcVideo").children.length;
    await off.choose("IMG_0007.MOV", "video/quicktime");
    const offLog = { log: !!off.el.querySelector("#bfcVLog, .bfc-vlog"), kids: off.el.querySelector("#bfcVideo").children.length - before };
    const on = await composer7({ probe: HEVC7, codec: { brand: "qt  ", codec: "hvc1" }, hold: true, vlog: true });
    await on.choose("IMG_0007.MOV", "video/quicktime");
    await on.src("link");
    const lines = Array.from(on.el.querySelectorAll("#bfcVLog li")).map(l => l.textContent);
    check("H36. CB7: without vlog=1 no step log is drawn or added; with compose.html?video=1&vlog=1 each step is listed under the video with its ms and result",
      J(offLog) === J({ log: false, kids: 0 }) && ["chosen", "shrinker", "probe", "boxes", "plan", "set aside"].every(w => lines.some(l => l.indexOf(w + " · ") === 0 && / · \d+ ms · /.test(l))) &&
      lines.some(l => /^plan · \d+ ms · shrink$/.test(l)), J([offLog, lines]));
  }
  // the words: exactly the boards', and no MB figure anywhere in the clip flow
  {
    const k = await composer7({ probe: { duration_ms: 60000, width: 1920, height: 1080, type: "video/mp4", bytes: 160 * MB }, outBytes: [Math.round(16.8 * MB), "hang"] });
    await k.choose();
    seen(k);
    const r = await composer7({ probe: { duration_ms: 40000, width: 1920, height: 1080, type: "video/mp4", bytes: 95 * MB } });
    await r.choose();
    const ready = seen(r);
    const words = r.el.textContent + " " + screens.join(" ");
    check("H37. CB7: the clip flow's words are the boards' (ready: \"Up to 60 seconds.\") and no MB figure is shown anywhere in it (" + screens.length + " screens and lines read)",
      ready.under === "Up to 60 seconds." && screens.some(x => /^Preparing your video, almost there/.test(x)) && !/\bMB\b/.test(screens.join(" ")) && !/\d\s*MB\b/.test(words),
      J([screens.filter(x => /MB/.test(x)), /\d\s*MB\b/.exec(words)]));
  }
  // the server: an H.264 .mov stored as .mp4 is taken, HEVC is not
  {
    const variant = (buf, qt, hevc) => {
      const b2 = Buffer.from(buf);
      if (qt) { b2.write("qt  ", 8, "latin1"); b2.write("qt  ", 16, "latin1"); }
      if (hevc) { const a = b2.indexOf("avc1", 40, "latin1"), c2 = b2.indexOf("avcC", a, "latin1"); b2.write("hvc1", a, "latin1"); b2.write("hvcC", c2, "latin1"); }
      return b2;
    };
    const base = mp4Of(20, 4 * MB), m1 = variant(base, true, false), m2 = variant(base, true, true), m3 = variant(base, false, true);
    const codecOf = buf => { let c = null; const rd = MV.durationReader({ onMoov: x => { c = PV.videoCodec(x); } }); rd.push(buf); return [MV.sniffVideo(buf), c, rd.result()]; };
    const r1 = await clipCase(m1), r2 = await clipCase(m2), r3 = await clipCase(m3);
    check("H38. CB7: the server reads the video track's codec in the same pass: an H.264 QuickTime .mov stored as .mp4 is accepted (20 s); an HEVC .mov and an HEVC .mp4 are refused not_video and both files deleted",
      J(codecOf(m1)) === J(["mov", "avc1", 20000]) && J(codecOf(m2)) === J(["mov", "hvc1", 20000]) && J(codecOf(m3)) === J(["mp4", "hvc1", 20000]) &&
      !!r1.r.fields && r1.r.fields.video_duration_s === 20 && r1.st.log.removed.length === 0 &&
      !!r2.r.refusal && r2.r.refusal.body.reason === "not_video" && r2.st.log.removed.length === 2 && !!r3.r.refusal && r3.r.refusal.body.reason === "not_video" && r3.st.log.removed.length === 2,
      J([codecOf(m1), codecOf(m2), codecOf(m3), r1.r.fields || r1.r.refusal, r2.r.refusal, r3.r.refusal]));
  }
  // the link badge in BizForce colours, the same box as before (the composer's card)
  {
    const c = await composer7({});
    await c.src("link");
    await c.link();
    const tag = cssRule(c.cw, ".bfc-vtag"), tk = cssRule(c.cw, ".bfc-vtag.is-tiktok");
    check("H39. CB7: the composer card's YouTube and TikTok badge in BizForce colours (#0f2a3a, cyan words and a 1 px cyan border, radius 6), the same box as before (padding 2px 6px plus the 1 px border = the old 3px 7px; 11 px 700 on 14 px); no TikTok-only colours",
      badgeCss(tag) && /font-size: 11px/.test(tag) && /line-height: 14px/.test(tag) && /left: 10px/.test(tag) && /top: 10px/.test(tag) && tk === null &&
      txt(c.el, "#bfcVCard .bfc-vtag") === "YouTube", J([tag, tk]));
  }

  /* NAMED (Dec 1 2026, CB7B, the owner's decisions 1 to 6, approved Dec 1 2026). The words a member reads, exactly; the server
     says what the app says; the public /p/ page's badge in BizForce colours with the same box; the privacy sentence. BEFORE:
     clipNote "Up to 60 seconds. Your phone makes it smaller before it uploads." tooBig "...after making it smaller. ..."
     cantShrink "This phone can't make this clip smaller, and it is over 15 MB as it is. ..." the server's "A clip is at most 15 MB
     after your phone makes it smaller. " and "This phone can't make the clip smaller, and it is over 15 MB or 60 seconds. " each
     + "For a longer video, post a YouTube or TikTok link instead." the /p/ badge red (#e11d48, white, 3px 7px), and privacy's
     "A clip you upload to a post is made smaller on your device before it is sent". */
  {
    c = await composer({ probe: { duration_ms: 40000, width: 1920, height: 1080, type: "video/mp4", bytes: 60 * MB }, outBytes: ["fail"] });
    await c.choose();
    check("H40. CB7B: a clip this phone cannot prepare is refused with exactly \"This phone can't prepare this clip. Post a YouTube or TikTok link instead.\", the line under the choice exactly \"Up to 60 seconds.\"; nothing asked for or sent",
      txt(c.el, "#bfcVErr") === "This phone can't prepare this clip. Post a YouTube or TikTok link instead." && txt(c.el, "#bfcVNote") === "Up to 60 seconds." &&
      !c.sent.some(s => s.p === "/api/posts/video/upload-url") && c.puts.length === 0, J([txt(c.el, "#bfcVErr"), txt(c.el, "#bfcVNote")]));
    c = await composer({ probe: { duration_ms: 75000, width: 1920, height: 1080, type: "video/mp4", bytes: 140 * MB } });
    await c.choose();
    check("H41. CB7B: after a refusal the line under the choice is again exactly \"Up to 60 seconds.\"",
      !!txt(c.el, "#bfcVErr") && txt(c.el, "#bfcVNote") === "Up to 60 seconds.", J([txt(c.el, "#bfcVErr"), txt(c.el, "#bfcVNote")]));
    const once = t => typeof t === "string" && t.split("YouTube or TikTok link").length === 2;
    check("H42. CB7B: the server's tooBig and cantShrink are the composer's, word for word, the link hint once in each",
      PV.MESSAGES.tooBig === "This clip is still over 15 MB after preparing it. Post a YouTube or TikTok link instead." &&
      PV.MESSAGES.cantShrink === "This phone can't prepare this clip. Post a YouTube or TikTok link instead." && once(PV.MESSAGES.tooBig) && once(PV.MESSAGES.cantShrink) &&
      (FILES[COMP] || "").indexOf("    tooBig: " + JSON.stringify(PV.MESSAGES.tooBig) + ",") !== -1 &&
      (FILES[COMP] || "").indexOf("    cantShrink: " + JSON.stringify(PV.MESSAGES.cantShrink) + ",") !== -1, J([PV.MESSAGES.tooBig, PV.MESSAGES.cantShrink]));
    const PPM = T.libRequire("./lib/postPage");
    const page = PPM.renderPostPage({ id: u(81), body: "A mug on the wheel", created_at: NOW, author: { username: "maya", display_name: "Maya" },
      video: { kind: "link", provider: "youtube", id: "7sKp2xA9Qe0", title: "Throwing a mug", thumb_url: "https://img.youtube.com/vi/7sKp2xA9Qe0/hqdefault.jpg" } });
    const pw = new JSDOM(page, { url: "https://bizforceai.net/p/" + u(81) }).window;
    const pt = cssRule(pw, ".pp-video span");
    check("H43. CB7B: the public /p/ page's YouTube and TikTok badge in BizForce colours (#0f2a3a, #22d3ee words, 1px solid #22d3ee, radius 6px), the same box as before (padding 2px 6px plus the 1 px border = the old 3px 7px; 11 px 700 on 14 px, at 10 px, 10 px); no red left on the page",
      !!pt && /background(-color)?: (#0f2a3a|rgb\(15, 42, 58\))/i.test(pt) && /(^|; )color: (#22d3ee|rgb\(34, 211, 238\))/i.test(pt) && /border: 1px solid (#22d3ee|rgb\(34, 211, 238\))/i.test(pt) &&
      /border-radius: 6px/.test(pt) && /padding: 2px 6px/.test(pt) && /left: 10px/.test(pt) && /top: 10px/.test(pt) && /font: 700 11px ?\/ ?14px/.test(pt) &&
      !/e11d48/i.test(page) && txt(pw.document, ".pp-video span") === "Watch on YouTube", J([pt, txt(pw.document, ".pp-video span")]));
    const SENT = "A clip you upload to a post is usually made smaller on your device before it is sent, is stored with your post, and its files are deleted when you delete the post.";
    check("H44. CB7B: privacy says a clip is \"usually made smaller on your device before it is sent\" (a small H.264 clip goes as it is), in lib/legalPages.js and the built privacy.html, the rest of the sentence unchanged",
      (FILES[LEGAL] || "").indexOf("upload to a post is usually made smaller on your device before it is sent, is stored with your post, and its files are deleted when you delete the post.\";") !== -1 &&
      (FILES[PRIV] || "").indexOf(SENT) !== -1 && !/is made smaller on your device/.test(FILES[PRIV] || "") && (FILES[LEGAL] || "").indexOf("\"upload to a post is made smaller") === -1);
  }

  /* ── K. CB8 (Dec 2 2026, the owner's rule "keep the sound, no silent version"; CB7-SOUND-READ found the owner's three Dec 2
     clips posted with no sound track): the sound read from the clip's own boxes, the camera's AAC copied as it is, a soundless
     result never accepted for a clip that has sound, the second pass counting the copied sound, the step log's new lines ── */
  console.log("\n══ K. CB8: the clip's sound kept ══");
  // the shrinker in a plain vm with real timers and Node's Blob: the boxes, the copy and the writer run on real bytes
  const kCtx = { window: {}, Uint8Array, Float32Array, Array, Math, Number, String, Object, Promise, Error, Blob, setTimeout, clearTimeout };
  vm.createContext(kCtx);
  vm.runInContext(FILES[SHRINK] || "", kCtx);
  const KS = kCtx.window.BFVideoShrink;
  const kBlob = buf => new Blob([buf]);
  const ASC = F.ascFor(48000, 2), AAC_S = 1024 / 48000;
  const kVideo = s => ({ kind: "video", timescale: 1000000, deltas: Array(s * 30).fill(33333), sizes: Array(s * 30).fill(40), sync: [1], data: Array(s * 30).fill(new Uint8Array(40)),
    width: 720, height: 1280, avcC: new Uint8Array(AVCC) });
  const kAudio = n => ({ kind: "audio", timescale: 48000, deltas: Array(n).fill(1024), sizes: Array.from({ length: n }, (_, i) => 100 + i % 30),
    data: Array.from({ length: n }, (_, i) => new Uint8Array(100 + i % 30).fill(i & 255)), sampleRate: 48000, channels: 2, asc: new Uint8Array(ASC) });
  /* an iPhone-style clip (scripts/_movFixture.js): s seconds of 30 fps video and of 48 kHz AAC in a QuickTime v1 entry (its esds
     in a wave box), chunked and interleaved, moov last; o.iso an ISO .mp4 (v0 entry, moov first); o.prime an edit list starting
     2048 samples in (the encoder's priming); o.delay an empty edit first; o.meta a timed-metadata trak; o.apac / o.apacFirst an
     APAC trak after / before the AAC one; o.apacOnly APAC alone; o.noSound none; o.co64 co64 chunk offsets */
  function movFix(o) {
    o = o || {};
    const s = o.seconds || 4, vN = s * 30, aN = Math.ceil(s * 48000 / 1024) + (o.prime ? 2 : 0);
    const vsz = Array.from({ length: vN }, (_, i) => 300 + (i % 50));
    const video = { handler: "vide", entry: F.videoEntry(o.h264 ? "avc1" : "hvc1", 1920, 1080, o.h264 ? "avcC" : "hvcC", Buffer.from(AVCC)), timescale: 600, deltas: Array(vN).fill(20), sizes: vsz,
      data: vsz.map((n, i) => Buffer.alloc(n, i & 255)), sync: [1], width: 1920, height: 1080 };
    const asz = Array.from({ length: aN }, (_, i) => 200 + ((i * 7) % 90));
    const sound = { handler: "soun", entry: F.mp4aEntry({ version: o.iso ? 0 : 1, channels: 2, rate: 48000, asc: ASC }), timescale: 48000, deltas: Array(aN).fill(1024), sizes: asz,
      data: asz.map((n, i) => Buffer.alloc(n, (i * 3 + 1) & 255)) };
    if (o.prime) sound.elst = [{ ms: s * 1000, mediaTime: 2048 }];
    if (o.delay) sound.elst = [{ ms: o.delay, mediaTime: -1 }, { ms: s * 1000, mediaTime: 0 }];
    const apac = { handler: "soun", entry: F.apacEntry(), timescale: 48000, deltas: Array(8).fill(1024), sizes: Array(8).fill(40), data: Array(8).fill(Buffer.alloc(40, 9)), flags: 0 };
    const meta = { handler: "meta", entry: F.mebxEntry(), timescale: 600, deltas: [s * 600], sizes: [12], data: [Buffer.alloc(12, 1)] };
    const tracks = [video].concat(o.apacFirst ? [apac] : [], o.noSound ? [] : o.apacOnly ? [apac] : [sound], o.apac ? [apac] : [], o.meta ? [meta] : []);
    return { buf: F.buildMov({ tracks, co64: !!o.co64, brand: o.iso ? "isom" : "qt  ", moovFirst: !!o.iso }), sound };
  }
  const soun = buf => (F.readTracks(Buffer.from(buf)) || []).filter(t => t.handler === "soun");
  // K1: the sound flag from the file's own boxes
  {
    const got = [];
    const kOf = async (name, buf) => { const c = await KS.codecOf(kBlob(buf)); got.push([name, c.sound, c.sound_codec, c.sound_bps]); return c; };
    const owner = await kOf("the phone's own writer, video only (the shape of the owner's Dec 2 clips)", mp4Of(20, 2 * MB));
    const OWNER_FILE = path.join(os.homedir(), "Downloads", "cb7-sound", "5c19f5f609b1fd6cacdfadaf01e6a116.mp4");
    const ownerReal = fs.existsSync(OWNER_FILE) ? await kOf("the owner's downloaded clip", fs.readFileSync(OWNER_FILE)) : null;
    const control = await kOf("the writer with an AAC track (control-tone's shape)", Buffer.from(SH.mp4([kVideo(2), kAudio(94)], 2000)));
    const f1 = movFix(), m1 = await kOf("iPhone-style .mov, mp4a", f1.buf);
    const m2 = await kOf("...and a metadata trak", movFix({ meta: true }).buf);
    const m3 = await kOf("...an APAC trak before the mp4a one, co64", movFix({ apacFirst: true, meta: true, co64: true }).buf);
    const m4 = await kOf("...an APAC trak after it", movFix({ apac: true }).buf);
    const ap = await kOf("APAC alone", movFix({ apacOnly: true }).buf);
    const ns = await kOf("a .mov with no sound trak", movFix({ noSound: true }).buf);
    const wm = await kOf("a WebM", webmOf(4096));
    const bps1 = Math.round(f1.sound.sizes.reduce((a, c) => a + c, 0) * 8 / (f1.sound.deltas.reduce((a, c) => a + c, 0) / 48000));
    if (!ownerReal) console.log("   (the owner's downloaded clip is not on this machine; the writer's own video-only MP4 stands for it)");
    check("K1. CB8: codecOf reads the sound from the boxes: the owner's clip" + (ownerReal ? " (Downloads\\cb7-sound, read)" : "") + " and the writer's video-only MP4 false; control-tone's shape true/mp4a; an iPhone-style .mov (QuickTime v1 entry, esds in wave) true/mp4a with its own bits a second, also with a metadata trak and with an APAC trak before or after the AAC one; APAC alone true/apac; no sound trak false; a WebM null",
      owner.sound === false && owner.codec === "avc1" && (!ownerReal || (ownerReal.sound === false && ownerReal.codec === "avc1")) && control.sound === true && control.sound_codec === "mp4a" &&
      [m1, m2, m3, m4].every(c => c.sound === true && c.sound_codec === "mp4a" && c.brand === "qt  " && c.codec === "hvc1") && m1.sound_bps === bps1 &&
      ap.sound === true && ap.sound_codec === "apac" && ns.sound === false && wm.sound === null, J(got));
  }
  // K2: the boxes say sound, the browser cannot say, nothing decodes: never the WebCodecs way; the recorder's gate the same
  {
    const X = lab(), order = [], logs = [];
    let err = null, out = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => Promise.resolve(null);
    stubWays(X, order, (ctx, size, info) => Promise.resolve(doneOut(X, size, info, "webcodecs")), tapped(X));
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { has_audio: null, sound: true, sound_codec: "apac" }), L7, null, { tap() {}, log: (s, r) => logs.push(s + ": " + r) })
      .then(r => { out = r; }, e => { err = e; });
    await flush(16);
    const Y = lab(), ylogs = [];
    let yerr = null, yout = null;
    Y.S.caps = () => Promise.resolve({ webcodecs: false, recorder: true });
    const AC = Y.w.AudioContext;
    Y.w.AudioContext = function () { AC.call(this); this.createMediaElementSource = () => { throw new Error("no route"); }; };
    Y.S.shrink(new Y.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { has_audio: false, sound: true, sound_codec: "mp4a" }), L7, null, { tap: start => start(), log: (s, r) => ylogs.push(s + ": " + r) })
      .then(r => { yout = r; }, e => { yerr = e; });
    await flush(16);
    check("K2. CB8: boxes sound true, has_audio null, the sound not decoded: \"sound not decoded\", the WebCodecs way never starts, no way left (no_way); the recorder refuses when the sound cannot be routed and the boxes say sound, even when the browser's hint says none",
      order.length === 0 && !out && !!err && err.message === "no_way" && logs.indexOf("sound: not decoded") !== -1 &&
      !yout && !!yerr && yerr.message === "no_way" && ylogs.indexOf("recorder: failed: no_sound_route") !== -1, J([order, logs, err && err.message, ylogs, yerr && yerr.message]));
  }
  // K3: an AudioEncoder that writes nothing fails the way
  {
    const X = lab(), logs = [];
    let err = null, out = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    const ab = { numberOfChannels: 2, sampleRate: 48000, length: 4800, getChannelData: () => new Float32Array(4800) };
    X.S.decodeSound = () => Promise.resolve(ab);
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { has_audio: null, sound: true, sound_codec: "apac" }), L7, null, { tap() {}, log: (s, r) => logs.push(s + ": " + r) })
      .then(r => { out = r; }, e => { err = e; });
    await flush();
    fire(X, "loadedmetadata"); await flush();
    await frames(X, 0, 30, 30);
    const v = X.work(); if (v) v.__ended = true;
    fire(X, "ended");
    await flush(24);
    let direct = null;
    await X.S.encodeSound(ab, L7).then(r => { direct = r; }, e => { direct = e.message; });
    check("K3. CB8: the sound decoded but the AAC encoder writes no chunks: the WebCodecs way fails no_sound_written (no video-only file), and with no way left the refusal; encodeSound itself rejects no_sound_written",
      !out && !!err && err.message === "no_way" && logs.indexOf("webcodecs: failed: no_sound_written") !== -1 && direct === "no_sound_written", J([logs, err && err.message, direct]));
  }
  // K4: a way that hands back a video-only MP4 for a clip with sound
  {
    const X = lab(), order = [], logs = [];
    let err = null, out = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: true });
    X.S.decodeSound = () => Promise.resolve({ numberOfChannels: 2 });
    const vOnly = (size, info, way) => ({ blob: new X.w.Blob([mp4Of(1, 20000)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: way });
    stubWays(X, order, (ctx, size, info) => Promise.resolve(vOnly(size, info, "webcodecs")), (ctx, size, info) => new Promise(ok => ctx.tap(() => { ctx.progress(0.5); ok(vOnly(size, info, "mediarecorder")); })));
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { has_audio: null, sound: true, sound_codec: "apac" }), L7, null, { tap: start => start(), log: (s, r) => logs.push(s + ": " + r) })
      .then(r => { out = r; }, e => { err = e; });
    await flush(24);
    const ways = cw => ({ caps: { webcodecs: true, recorder: false }, decodeSound: () => Promise.resolve({ numberOfChannels: 2 }),
      webcodecs: (file, info, L, size) => Promise.resolve({ blob: new cw.Blob([mp4Of(1, 20000)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: "webcodecs" }),
      recorder: () => Promise.reject(new Error("unused")) });
    const c = await composer7({ probe: Object.assign({}, HEVC7, { has_audio: null }), codec: { brand: "qt  ", codec: "hvc1", sound: true, sound_codec: "apac" }, ways });
    await c.choose("IMG_0008.MOV", "video/quicktime");
    await settle(20);
    check("K4. CB8: a way whose result has no sound track is \"<way> failed: no sound in the result\" and the next way; with none left the refusal, and the member sees exactly \"This phone can't prepare this clip. Post a YouTube or TikTok link instead.\" with nothing asked for or sent",
      J(order) === J(["webcodecs", "recorder"]) && !out && !!err && err.message === "no_way" && logs.indexOf("webcodecs: failed: no sound in the result") !== -1 && logs.indexOf("recorder: failed: no sound in the result") !== -1 &&
      txt(c.el, "#bfcVErr") === "This phone can't prepare this clip. Post a YouTube or TikTok link instead." && !c.sent.some(s => s.p === "/api/posts/video/upload-url") && c.puts.length === 0,
      J([order, logs, err && err.message, txt(c.el, "#bfcVErr"), c.puts.length]));
  }
  // K5: the camera's AAC copied: the same samples, the same bytes, the same AudioSpecificConfig, lined up with the video
  {
    const rows = [], vid4 = 120 * 33333;
    const caseOf = async (name, fix, durUs, want) => {
      const src = fix.sound, tr = await KS.copySound(kBlob(fix.buf));
      const fit = tr && KS.fitSound(tr, 0, durUs);
      let out = null, e2 = null;
      try { out = fit ? soun(Buffer.from(KS.mp4([kVideo(Math.round(durUs / 1e6)), fit], Math.round(durUs / 1000))))[0] : null; } catch (x) { e2 = String(x); }
      const n = want.count, first = want.first || 0;
      const sameBytes = !!out && out.samples.length === n && out.samples.every((x, i) => x.equals(src.data[first + i]));
      const presented = out ? (out.elst.length ? out.elst.reduce((a, x) => a + x.ms, 0) / 1000 : out.deltas.reduce((a, x) => a + x, 0) / 48000) : -1;
      const ok = sameBytes && !!out.asc && out.asc.equals(ASC) && Math.abs(presented - durUs / 1e6) <= AAC_S + 0.001 && J(out.elst) === J(want.elst || []);
      rows.push({ name, ok, source: src.sizes.length, copied: tr && tr.sizes.length, out: out && out.samples.length, want: n, elst: out && out.elst, asc: out && out.asc && out.asc.toString("hex"), presented, e2 });
      return ok;
    };
    const aN = s => Math.ceil(s * 48000 / 1024);
    const a = await caseOf(".mov, QuickTime v1 entry, metadata trak", movFix({ meta: true }), vid4, { count: aN(4) });
    const b = await caseOf(".mp4, ISO entry, moov first", movFix({ iso: true }), vid4, { count: aN(4) });
    const p = await caseOf(".mov with an edit list starting 2048 in (priming)", movFix({ prime: true }), vid4, { count: aN(4) + 2, elst: [{ ms: Math.round((aN(4) * 1024) * 1000 / 48000), mediaTime: 2048 }] });
    const d = await caseOf(".mov with a 100 ms empty edit first", movFix({ delay: 100 }), vid4,
      { count: Math.ceil((4 - 0.1) * 48000 / 1024), elst: [{ ms: 100, mediaTime: -1 }, { ms: Math.round(Math.ceil((4 - 0.1) * 48000 / 1024) * 1024 * 1000 / 48000), mediaTime: 0 }] });
    const t2 = await caseOf("the same .mov for a 2 s video (trimmed at its end)", movFix({ apacFirst: true, co64: true }), 60 * 33333, { count: Math.ceil(60 * 33333 / 1e6 * 48000 / 1024) });
    // through the real WebCodecs way: copied, no decode, written, and the result read back
    const X = lab(), logs = [];
    let out = null, err = null, decodes = 0;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => { decodes++; return Promise.resolve(null); };
    const fx = movFix({ meta: true });
    X.S.shrink(new X.w.Blob([fx.buf]), Object.assign({}, INFO7, { duration_ms: 4000, bytes: fx.buf.length, has_audio: null, sound: true, sound_codec: "mp4a" }), L7, null, { tap() {}, log: (s, r) => logs.push(s + ": " + r) })
      .then(r => { out = r; }, e => { err = e; });
    await flush(24);
    fire(X, "loadedmetadata"); await flush();
    await frames(X, 0, 120, 30);
    const v = X.work(); if (v) v.__ended = true;
    fire(X, "ended");
    await flush(24);
    const back = out ? soun(Buffer.from(await out.blob.arrayBuffer()))[0] : null;
    const way = !!back && back.samples.length === aN(4) && back.samples.every((x, i) => x.equals(fx.sound.data[i])) && back.asc.equals(ASC) && decodes === 0 &&
      logs.indexOf("sound: copied, mp4a, " + aN(4) + " samples") !== -1 && out.sound_bps === Math.round(fx.sound.sizes.reduce((s, x) => s + x, 0) * 8 / (out.duration_ms / 1000));
    check("K5. CB8: the camera's AAC is copied as it is from a .mov (QuickTime v1 entry, metadata trak) and an .mp4: the same sample count, the same sample bytes and the same AudioSpecificConfig, its length the video's within one AAC frame; an edit list (priming 2048 in, a 100 ms empty edit) is kept; samples past a shorter video's end left out; through the real WebCodecs way with no decodeAudioData, \"sound copied, mp4a, <n> samples\" and its own bits a second",
      a && b && p && d && t2 && way, J([rows, logs, err && err.message, back && back.samples.length, decodes, out && out.sound_bps]));
  }
  // K6: the second pass counts the copied sound at its own rate
  {
    const info60 = { duration_ms: 60000, width: 1920, height: 1080, type: "video/quicktime", bytes: 160 * MB };
    const first = Math.round(16.8 * MB), dflt = SH.secondPass(info60, L7, first), copied = SH.secondPass(info60, L7, first, 256000);
    const want = bps => { const s = 60, over = Math.max(1, Math.max(1, first * 8 / s - bps) / L7.bitrate), room = Math.max(1, SH.SECOND_TARGET_BYTES * 8 / s - bps); return Math.max(250000, Math.floor(room / over * 0.92)); };
    const c = await composer7({ probe: Object.assign({}, info60, { has_audio: true }), outBytes: [first, 12 * MB], soundBps: 256000 });
    await c.choose("IMG_0009.MOV", "video/quicktime");
    check("K6. CB8: secondPass counts the first pass's copied sound at its own rate (256 kbps: " + (copied && copied.bitrate) + " bps against " + (dflt && dflt.bitrate) + " at 96 kbps), and the composer passes it",
      !!dflt && !!copied && dflt.bitrate === want(L7.audio_bitrate || 96000) && copied.bitrate === want(256000) && copied.bitrate < dflt.bitrate && c.shrunk.length === 2 && c.shrunk[1].L.bitrate === copied.bitrate,
      J([dflt && dflt.bitrate, copied && copied.bitrate, want(256000), c.shrunk.map(x => x.L.bitrate)]));
  }
  // K7: a clip with no sound still posts, video only
  {
    const X = lab(), logs = [];
    let out = null, err = null;
    X.S.caps = () => Promise.resolve({ webcodecs: true, recorder: false });
    X.S.decodeSound = () => Promise.resolve(null);
    X.S.shrink(new X.w.Blob([new Uint8Array(64)]), Object.assign({}, INFO7, { has_audio: false, sound: false, sound_codec: null }), L7, null, { tap() {}, log: (s, r) => logs.push(s + ": " + r) })
      .then(r => { out = r; }, e => { err = e; });
    await flush();
    fire(X, "loadedmetadata"); await flush();
    await frames(X, 0, 30, 30);
    const v = X.work(); if (v) v.__ended = true;
    fire(X, "ended");
    await flush(24);
    const tr = out ? F.readTracks(Buffer.from(await out.blob.arrayBuffer())) : null;
    const ways = cw => ({ caps: { webcodecs: true, recorder: false },
      webcodecs: (file, info, L, size) => Promise.resolve({ blob: new cw.Blob([mp4Of(1, 20000)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: "webcodecs" }),
      recorder: () => Promise.reject(new Error("unused")) });
    const c = await composer7({ probe: Object.assign({}, HEVC7, { has_audio: false }), codec: { brand: "qt  ", codec: "hvc1", sound: false }, ways });
    await c.choose("IMG_0010.MOV", "video/quicktime");
    await settle(20);
    check("K7. CB8: a clip with no sound (boxes false, has_audio false) is still prepared video only and posts: the real WebCodecs way writes one video track (\"sound none\"), and the composer ends ready with both files sent",
      !!out && !err && out.path === "webcodecs" && !!tr && tr.length === 1 && tr[0].handler === "vide" && logs.indexOf("sound: none") !== -1 && /Change video/.test(c.box().all) && c.puts.length === 2,
      J([logs, err && err.message, tr && tr.map(t => t.handler), c.box().all, c.puts.length]));
  }
  // K8: the new step-log lines, only with vlog=1
  {
    const run = async (vlog, which) => {
      const ways = cw => ({ caps: { webcodecs: true, recorder: false },
        copySound: () => Promise.resolve({ kind: "audio", copied: true, sizes: [1, 2, 3, 4, 5] }),
        decodeSound: () => Promise.resolve(which === "nodecode" ? null : { numberOfChannels: 2 }),
        webcodecs: (file, info, L, size) => Promise.resolve({ blob: new cw.Blob([which === "copy" ? Buffer.from(SH.mp4([kVideo(1), kAudio(47)], 1000)) : mp4Of(1, 20000)], { type: "video/mp4" }),
          type: "video/mp4", width: size.w, height: size.h, duration_ms: info.duration_ms, path: "webcodecs" }),
        recorder: () => Promise.reject(new Error("unused")) });
      const c = await composer7({ vlog, probe: Object.assign({}, HEVC7, { has_audio: null }), codec: { brand: "qt  ", codec: "hvc1", sound: true, sound_codec: which === "copy" ? "mp4a" : "apac" }, ways });
      await c.choose("IMG_0011.MOV", "video/quicktime");
      await settle(20);
      return { lines: Array.from(c.el.querySelectorAll("#bfcVLog li")).map(l => l.textContent), drawn: !!c.el.querySelector("#bfcVLog, .bfc-vlog") };
    };
    const on = { copy: await run(true, "copy"), nodecode: await run(true, "nodecode"), noresult: await run(true, "noresult") };
    const off = [await run(false, "copy"), await run(false, "nodecode"), await run(false, "noresult")];
    const hasLine = (r, re) => r.lines.some(l => re.test(l));
    check("K8. CB8: with vlog=1 the new lines \"sound · <ms> · copied, mp4a, 5 samples\", \"sound · <ms> · not decoded\" and \"webcodecs · <ms> · failed: no sound in the result\", and the boxes line \"..., codec hvc1, sound true mp4a\"; without vlog=1 none of it is drawn",
      hasLine(on.copy, /^sound · \d+ ms · copied, mp4a, 5 samples$/) && hasLine(on.copy, /^boxes · \d+ ms · brand qt {2}, codec hvc1, sound true mp4a$/) && hasLine(on.nodecode, /^sound · \d+ ms · not decoded$/) &&
      hasLine(on.noresult, /^webcodecs · \d+ ms · failed: no sound in the result$/) && hasLine(on.noresult, /^boxes · \d+ ms · brand qt {2}, codec hvc1, sound true apac$/) &&
      off.every(r => !r.drawn && r.lines.length === 0), J([on, off]));
  }
  // K9: the writer's other outputs are byte for byte c31c075's (video only, the encoded AAC); as is still sends the file itself
  {
    let same = false, why = "";
    try {
      const old = execFileSync("git", ["show", "c31c075:scripts/bf-video-shrink.js"], { cwd: H.FRONTEND, maxBuffer: 1 << 26 }).toString("utf8");
      const oCtx = { window: {}, Uint8Array, Array, Math, Number, String, Object, Promise, Error, Blob: function () {} };
      vm.createContext(oCtx); vm.runInContext(old, oCtx);
      const OLD = oCtx.window.BFVideoShrink;
      const ins = [[[kVideo(3)], 3000], [[kVideo(2), kAudio(94)], 2000], [[kVideo(1), Object.assign(kAudio(47), { channels: 1, asc: new Uint8Array([0x11, 0x88]) })], 1000]];
      same = ins.every(([t, ms]) => Buffer.from(OLD.mp4(t, ms)).equals(Buffer.from(SH.mp4(t, ms))));
      why = ins.map(([t, ms]) => Buffer.from(OLD.mp4(t, ms)).equals(Buffer.from(SH.mp4(t, ms)))).join(",");
    } catch (e) { why = String(e); }
    const mov = await composer7({ probe: { duration_ms: 20000, width: 1920, height: 1080, type: "video/quicktime", bytes: 10 * MB, has_audio: true }, codec: { brand: "qt  ", codec: "avc1", sound: true, sound_codec: "mp4a" } });
    await mov.choose("IMG_0012.MOV", "video/quicktime");
    check("K9. CB8: mp4() writes a video-only clip and one with an encoded AAC track (stereo and mono) byte for byte as c31c075 did; a small H.264 .mov with sound still goes as it is (the original file, its sound with it), nothing prepared",
      same && mov.shrunk.length === 0 && !!mov.puts[0] && mov.puts[0].size === 16 && mov.puts[0].type === "video/mp4", J([why, mov.shrunk.length, mov.puts]));
  }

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
