"use strict";
// LANG 2026-12-26: sw.js SHELL_REV "la1" (the app's languages). BEFORE: "sl1"
// MUSIC 2026-12-31: sw.js SHELL_REV "snd1" (music and sounds). BEFORE: "ft2"
// FT2 2026-12-31: sw.js SHELL_REV "ft2" (one support bag, the lit guest layout, the Executive Agent footer). BEFORE: "ft1"
// FT 2026-12-30: sw.js SHELL_REV "ft1" (the finishing touches). BEFORE: "fix2"
// FIX2 2026-12-29: sw.js SHELL_REV "fix2" (the owner's eight items). BEFORE: "fix1"
// FIX1 2026-12-28: sw.js SHELL_REV "fix1" (Back and a tap outside close every sheet, and the fixes with them). BEFORE: "bg2"
// BAGF 2026-12-28: sw.js SHELL_REV "bg2" (the support bag on a Live reacts only to confirmed USD). BEFORE: "bg1"
// BAG 2026-12-28: sw.js SHELL_REV "bg1" (the support bag on a Live, real USD only). BEFORE: "gf1"
// GIFT 2026-12-28: sw.js SHELL_REV "gf1" (live gifts). BEFORE: "lf1"
// LANGF 2026-12-27: sw.js SHELL_REV "lf1" (the last of the app's own words). BEFORE: "la1"
// SL 2026-12-26: sw.js SHELL_REV "sl1" (Signal Lift on your own posts and in Settings). BEFORE: "pol1"
// POL 2026-12-25: sw.js SHELL_REV "pol1" (the loading screen, the header photo, the theme, the profile's Side look, the help card). BEFORE: "snh1"
/* ═══════════════════════════════════════════════════════════════════════════════
   checkCommentMedia.js — MS (Dec 12 2026): messages and comments in the starry black glass, photos and GIFs in comments,
   likes on comments (migration 221, parts a to f).

   NAMED (Dec 12 2026, MS). BEFORE: none (a new check). Nothing reaches a server and GIPHY is never called: the data half
   runs lib/gifs.js with a stub in place of GIPHY and lib/posts.js on the in-memory database (_p23Db.js); the page half
   runs the real home.html (Talk), inbox.html and messages.html in headless Chromium with every request answered here.

     S. the files: 221 in the repo byte-identical to Downloads\ms-migration-221.sql, paste-safe, the never-neither rule,
        the likes table (both keys cascade, RLS on, no grants); the routes signed in; the key read only from
        process.env.GIPHY_API_KEY and never logged or answered; photos only on the posts' photo path (JPEG, PNG, WebP,
        1600 px, 600 KB); backup, Your Data (deleted with the account, media cleared) and the schema check; the star
        layer the same string in bf-feed.js, inbox.html and messages.html; "Powered by GIPHY"; SHELL_REV "ms"; no font
        added, no emoji
     D. the data: GIFs off with no key; GIPHY's answer trimmed to id, preview, url, w, h (GIPHY hosts only); saved
        answers (trending and the chips 6 hours, a word 1 hour) never call GIPHY; 90 calls an hour then { limited } with
        the saved Trending; 20 a minute per member; the key in no answer and no log line; a comment's GIF must be
        GIPHY's; a photo must be the member's own JPEG, PNG or WebP; text, media or both, never neither; likes: the
        toggle, the count, one batched read, who liked never answered, blocked either way refused, the hourly limit,
        members only; a deleted comment loses its media and its likes
     B. the page: Talk at 360, 390 and 430 (the black glass and stars, "N comments", the X, avatar rows with the heart,
        the photo 92x118 and the GIF 112 wide with its tag, the input bar, nothing overlapping or off screen); a photo
        resized to 1600 px under 600 KB and uploaded on the posts' path; the GIF sheet (430, the chips, 3 columns,
        Powered by GIPHY, busy); the attachment preview; the like toggle; no GIF button when off; reduce motion (a still
        GIF until tapped); the inbox.html conversation and messages.html thread in the board's values, the Inbox list
        and the conversation list unchanged; no page errors; 18 GIFs stay in 3 columns and scroll down (B21, NAMED Dec 12 2026, MS)
   ═══════════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const POSTS = "@lib/posts.js", GIFS = "@lib/gifs.js", SERVER = "@server.js", MIG = "@supabase/migrations/221_ms_comment_media.sql";
const BACKUP = "@lib/backup.js", YOURDATA = "@lib/yourData.js", SCHEMA = "@lib/schemaCheck.js", POSTMEDIA = "@lib/postMedia.js";
const FEED = "scripts/bf-feed.js", INBOX = "inbox.html", MSGS = "messages.html", SW = "sw.js", HOME = "home.html";

const MUTATIONS = {
  "neither-ok": [[POSTS, "  if (!text && !media.row) return fail(400, MESSAGES.commentEmpty, { field: \"body\" });\n", ""]],
  "gif-any-host": [[GIFS, "const MEDIA_HOST_RE = /^(media[0-9]?|i)\\.giphy\\.com$/;", "const MEDIA_HOST_RE = /./;"]],
  "photo-any-owner": [[POSTS, ".eq(\"id\", m.media_id).eq(\"user_id\", viewerId).maybeSingle();", ".eq(\"id\", m.media_id).maybeSingle();"], [POSTS, "if (!it || it.user_id !== viewerId || [", "if (!it || ["]],
  "photo-any-type": [[POSTS, "[\"image/jpeg\", \"image/png\", \"image/webp\"].indexOf(it.mime) === -1", "false"]],
  "no-save": [[GIFS, "  save(k, gifs, ms, at);\n", ""]],
  "chips-short": [[GIFS, "var k = q ? \"s:\" + q : \"t\", ms = !q || CHIPS.indexOf(q) !== -1 ? LONG_MS : SHORT_MS;", "var k = q ? \"s:\" + q : \"t\", ms = !q ? LONG_MS : SHORT_MS;"]],
  "no-hour-cap": [[GIFS, "const HOURLY_CAP = 90;", "const HOURLY_CAP = 100000;"]],
  "no-member-cap": [[GIFS, "const MEMBER_PER_MINUTE = 20;", "const MEMBER_PER_MINUTE = 100000;"]],
  "key-in-answer": [[GIFS, "  return { status: 200, body: { gifs: gifs } };", "  return { status: 200, body: { gifs: gifs, key: key } };"]],
  "key-logged": [[GIFS, "if (deps.log) deps.log(\"gifs: GIPHY answered \" + (r && r.status)); return null; }", "if (deps.log) deps.log(\"gifs: GIPHY answered \" + (r && r.status) + \" \" + path + \"?\" + qs); return null; }"]],
  "off-ignored": [[GIFS, "  if (!key) return { status: 200, body: { off: true, gifs: [] } };\n", ""]],
  "full-giphy-item": [[GIFS, "  return { id: item.id, preview: preview, url: url, w: w, h: h };", "  return Object.assign({}, item, { id: item.id, preview: preview, url: url, w: w, h: h });"]],
  "who-liked": [[POSTS, "  return { status: 200, body: { comment_id: c.id, like_count: Number(n.count) || 0, liked_by_me: !!on } };", "  return { status: 200, body: { comment_id: c.id, like_count: Number(n.count) || 0, liked_by_me: !!on, member_id: ctx.viewer } };"]],
  "no-batch": [[POSTS, "  var r = await sb.from(\"post_comment_likes\").select(\"comment_id, member_id\").in(\"comment_id\", list).limit(10000);\n",
    "  var r = { data: [] };\n  for (const one of list) { var q1 = await sb.from(\"post_comment_likes\").select(\"comment_id, member_id\").eq(\"comment_id\", one); r.data = r.data.concat(q1.data || []); }\n"]],
  "blocked-like": [[POSTS, "  if (c.author_id && ctx.blocked.has(c.author_id)) return notAvailable();\n  var post = await loadPost(deps.sb, c.post_id);\n  if (!post || post.status !== \"published\" || ctx.blocked.has(post.author_id) ||",
    "  var post = await loadPost(deps.sb, c.post_id);\n  if (!post || post.status !== \"published\" ||"]],
  "no-like-rate": [[POSTS, "const COMMENT_LIKES_PER_HOUR = 200;", "const COMMENT_LIKES_PER_HOUR = 100000;"]],
  "like-free": [[POSTS, "  var rule = await commentRule(deps, ctx.viewer, post);\n  if (rule) return membersOnly(deps, rule, \"members_only\");\n  if (on) {", "  if (on) {"]],
  "delete-keeps-media": [[POSTS, "update(Object.assign({ status: \"deleted\", body: DELETED_BODY }, NO_MEDIA))", "update({ status: \"deleted\", body: DELETED_BODY })"]],
  "delete-keeps-likes": [[POSTS, "  var dl = await deps.sb.from(\"post_comment_likes\").delete().eq(\"comment_id\", commentId);\n  if (dl.error) throw dl.error;\n", ""]],
  "gifs-no-auth": [[SERVER, "app.get(\"/api/gifs/search\", requireAuth, postRoute(", "app.get(\"/api/gifs/search\", postRoute("]],
  "no-giphy-credit": [[FEED, "<p class=\"bfp-gifs-by\">Powered by GIPHY</p>", "<p class=\"bfp-gifs-by\">Powered by GIFs</p>"]],
  "stars-drift": [[INBOX, "<circle cx=\\\"126.3\\\"", "<circle cx=\\\"126.4\\\""]],
  "thread-bubble-old": [[INBOX, "#paneOpen.is-thread .msg.mine .msg-bubble{border-radius:18px 18px 6px 18px;", "#paneOpen.is-thread .msg.mine .msg-bubble{border-radius:16px;"]],
  "messages-old": [[MSGS, ".thread-pane{position:relative;isolation:isolate;background:#020204}", ".thread-pane{position:relative;isolation:isolate;background:rgba(10,15,35,.82)}"]],
  "inbox-list-restyled": [[INBOX, "    #paneOpen.is-thread{position:relative;isolation:isolate;background:#020204}", "    #paneOpen{position:relative;isolation:isolate;background:#020204}\n    #paneList{background:#020204}"]],
  "sheet-old-bg": [[FEED, "\"#bfp-talk{isolation:isolate;overflow:hidden;background:rgba(0,0,0,.74);", "\"#bfp-talk{isolation:isolate;overflow:hidden;background:#0b1022;"]],
  "no-avatar": [[FEED, "'\" data-comment=\"' + esc(c.id) + '\">' + av + '<div class=\"bfp-c-main\">'", "'\" data-comment=\"' + esc(c.id) + '\"><div class=\"bfp-c-main\">'"]],
  "photo-1080": [[FEED, "var PHOTO_EDGE = 1600,", "var PHOTO_EDGE = 1080,"]],
  "photo-other-path": [[FEED, "return window.fetch(api() + \"/api/posts/photos\", { method: \"POST\", headers: { \"Authorization\": \"Bearer \" + token() }, body: fd })\n      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) {\n        if (!r.ok || !d || !d.item",
    "return window.fetch(api() + \"/api/comments/photos\", { method: \"POST\", headers: { \"Authorization\": \"Bearer \" + token() }, body: fd })\n      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) {\n        if (!r.ok || !d || !d.item"]],
  "accept-gif": [[FEED, "accept=\"image/jpeg,image/png,image/webp\"", "accept=\"image/jpeg,image/png,image/webp,image/gif\""]],
  "gif-plays-reduced": [[FEED, "  function gifSrc(u) { return stillMotion() ? gifStill(u) : u; }", "  function gifSrc(u) { return u; }"]],
  // NAMED (Dec 12 2026, MS): B21
  "gif-columns-on-scroller": [[FEED, "\"#bfp-gifs .bfp-gifs-cols{columns:3;column-gap:6px}\",", "\"#bfp-gifs .bfp-gifs-cols{}\", \"#bfp-gifs .bfp-gifs-grid{columns:3;column-gap:6px}\","]],
  "gif-button-always": [[FEED, "talk.querySelector(\"#bfpTalkGif\").hidden = !gifsOn; }", "talk.querySelector(\"#bfpTalkGif\").hidden = false; }"]],
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): the mutation anchor follows sw.js. BEFORE "fx"; AFTER "mg"
  // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
  // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
  // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
  // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
  // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
  // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
  // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
  // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"lg\";"]]
};

const T = H.setup(__filename, MUTATIONS, [POSTS, GIFS, SERVER, MIG, BACKUP, YOURDATA, SCHEMA, POSTMEDIA, FEED, INBOX, MSGS, SW, HOME]);
const { FILES, check, finish, J } = T;
const FE = H.FRONTEND;
const code = t => String(t || "").replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter(l => !/^\s*\/\//.test(l)).map(l => l.replace(/\s\/\/ .*$/, "")).join("\n");
const DL_MIG = "C:/Users/ALGORITHM/Downloads/ms-migration-221.sql";
const KEY = "TESTKEYgiphy0123456789abcdef";
const GID = "3o7TKSjRrfIPjeiVyM";
const EMOJI = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{1F000}-\u{1F2FF}]/u;
function starsOf(src) {
  const m = String(src || "").match(/var COS_STARS = ("(?:[^"\\]|\\.)*");/);
  if (!m) return null;
  try { return JSON.parse(m[1]); } catch (e) { return null; }
}
function msBlock(src, from, to) { const a = src.indexOf(from); if (a < 0) return ""; const b = src.indexOf(to, a); return b < 0 ? "" : src.slice(a, b); }

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const mig = FILES[MIG] || "", srv = FILES[SERVER] || "", gifs = FILES[GIFS] || "", posts = FILES[POSTS] || "", feed = FILES[FEED] || "";
  let dl = null; try { dl = fs.readFileSync(DL_MIG, "utf8").replace(/\r\n/g, "\n"); } catch (e) { /* not there */ }
  check("S1. migration 221 is in the repo (supabase/migrations/221_ms_comment_media.sql), byte-identical to Downloads\\ms-migration-221.sql, parts 221a to 221f" + (dl === null ? " (the Downloads copy is not on this machine: the repo copy alone)" : ""),
    mig.length > 0 && (dl === null || dl === mig) && ["221a", "221b", "221c", "221d", "221e:", "221f:"].every(p => mig.indexOf(p) !== -1), J([mig.length, dl && dl.length]));
  check("S2. 221 is paste-safe: no \"<=\", \">=\", DO block, BEGIN or COMMIT", !/<=|>=|\bDO\s|\bBEGIN\b|\bCOMMIT\b/.test(mig));
  check("S3. THE RULE: text, media or both, never neither (post_comments_text_or_media), media_url only with media_kind, the kind photo or gif",
    /ADD CONSTRAINT post_comments_text_or_media\s+CHECK \(char_length\(body\) > 0 OR media_kind IS NOT NULL\)/.test(mig) &&
    /CHECK \(\(media_kind IS NULL\) = \(media_url IS NULL\)\)/.test(mig) && /CHECK \(media_kind IS NULL OR media_kind IN \('photo', 'gif'\)\)/.test(mig));
  check("S4. post_comment_likes: both keys ON DELETE CASCADE (a deleted comment or account takes its likes), primary key (comment_id, member_id), RLS on, PUBLIC, anon and authenticated revoked",
    /comment_id\s+uuid\s+NOT NULL REFERENCES public\.post_comments\(id\) ON DELETE CASCADE/.test(mig) && /member_id\s+uuid\s+NOT NULL REFERENCES public\.users\(id\) ON DELETE CASCADE/.test(mig) &&
    /PRIMARY KEY \(comment_id, member_id\)/.test(mig) && /ALTER TABLE public\.post_comment_likes ENABLE ROW LEVEL SECURITY;/.test(mig) && /REVOKE ALL ON TABLE public\.post_comment_likes FROM PUBLIC, anon, authenticated;/.test(mig));
  const routes = ["app.post(\"/api/comments/:id/like\", requireAuth,", "app.delete(\"/api/comments/:id/like\", requireAuth,", "app.get(\"/api/gifs/trending\", requireAuth,", "app.get(\"/api/gifs/search\", requireAuth,"];
  check("S5. the routes are signed in: POST and DELETE /api/comments/:id/like, GET /api/gifs/trending and /api/gifs/search", routes.every(r => srv.indexOf(r) !== -1), J(routes.filter(r => srv.indexOf(r) === -1)));
  const keyLines = code(srv).split("\n").filter(l => /GIPHY_API_KEY/.test(l));
  check("S6. THE KEY: the server reads it in one place (gifDeps, process.env.GIPHY_API_KEY) and lib/posts.js only as true or false; lib/gifs.js never console-logs and never puts the key in a log line or an answer body",
    keyLines.length === 1 && /key: function \(\) \{ return process\.env\.GIPHY_API_KEY \|\| ""; \}/.test(keyLines[0]) && !/console\./.test(code(gifs)) &&
    (code(posts).match(/GIPHY_API_KEY/g) || []).length === 2 && /gifs_on: !!\(deps\.env && typeof deps\.env\.GIPHY_API_KEY === "string" && deps\.env\.GIPHY_API_KEY\.trim\(\)\)/.test(posts), J(keyLines));
  check("S7. PHOTOS ONLY ON THE POSTS' PATH: Talk uploads to /api/posts/photos and nowhere else, accepts JPEG, PNG and WebP only, 1600 px, 600 KB; the posts' path still JPEG, PNG and WebP",
    (code(feed).match(/\/api\/posts\/photos/g) || []).length === 1 && feed.indexOf("accept=\"image/jpeg,image/png,image/webp\"") !== -1 && /var PHOTO_EDGE = 1600, PHOTO_MAX_BYTES = 600 \* 1024,/.test(feed) &&
    /PHOTO_EXTS = \["jpg", "png", "webp"\]|PHOTO_EXTS = \['jpg', 'png', 'webp'\]/.test(FILES[POSTMEDIA] || ""), J((FILES[POSTMEDIA] || "").match(/PHOTO_EXTS = [^;]*;/)));
  check("S8. the GIF host rule: lib/gifs.js accepts media.giphy.com, media0 to media9 and i.giphy.com, nothing else; GIFs are never stored (no storage call)",
    gifs.indexOf("const MEDIA_HOST_RE = /^(media[0-9]?|i)\\.giphy\\.com$/;") !== -1 && !/storage|upload|bf-public/.test(code(gifs)));
  const yd = FILES[YOURDATA] || "";
  check("S9. data: backup has post_comment_likes; Your Data lists it (deleted with the account, before post_comments) and clears a deleted member's comment media and likes; the schema check knows 221",
    /"post_comment_likes",\s+\/\/ NAMED \(Dec 12 2026, MS/.test(FILES[BACKUP] || "") && /table: "post_comment_likes".*owner: \["member_id"\].*onDelete: "delete"/.test(yd) &&
    yd.indexOf("\"post_comment_likes\",   // NAMED (Dec 12 2026, MS, migration 221e)") !== -1 && /update\(\{ status: "deleted", body: "\[deleted\]", author_id: null, media_kind: null, media_url: null, media_w: null, media_h: null, gif_id: null \}\)/.test(yd) &&
    /from\("post_comment_likes"\)\.delete\(\)\.in\("comment_id", c\)/.test(yd) &&
    /\["post_comment_likes", "221_ms_comment_media\.sql"\]/.test(FILES[SCHEMA] || "") && /\["post_comments", \["media_kind", "media_url", "media_w", "media_h", "gif_id"\], "221_ms_comment_media\.sql"\]/.test(FILES[SCHEMA] || ""));
  const a = starsOf(feed), b = starsOf(FILES[INBOX]), c = starsOf(FILES[MSGS]);
  check("S10. THE STAR LAYER: COS_STARS is one string in bf-feed.js (exported as BFFeed.cosStars), inbox.html and messages.html, character for character",
    !!a && a.length > 1000 && a === b && a === c && /cosStars: COS_STARS,/.test(feed), J([a && a.length, b && b.length, c && c.length]));
  check("S11. \"Powered by GIPHY\" is in the GIF sheet (GIPHY requires it)", feed.indexOf("<p class=\"bfp-gifs-by\">Powered by GIPHY</p>") !== -1);
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): BEFORE "fx"; AFTER "mg" (Live guests in bf-live.js, Talk's photo tap beside GIF in bf-feed.js)
  // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
  // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
  // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
  // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
  // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
  // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
  // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
  // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  check("S12. sw.js SHELL_REV is \"ms\"", /var SHELL_REV = "snd1";/.test(FILES[SW] || ""));
  const css = [msBlock(feed, "Talk in the cosmic sheet's black glass", "/* a small dialog (edit, delete) and the photo viewer */"), msBlock(FILES[INBOX] || "", "NAMED (Dec 12 2026, MS, board ms-1 left phone)", "</style>"), msBlock(FILES[MSGS] || "", "NAMED (Dec 12 2026, MS, board ms-1 left phone)", "</style>")];
  const fonts = css.join("\n").match(/font-family:[^;"}]*/g) || [];
  check("S13. NO FONT ADDED: the MS style blocks set font-family only to inherit and use no font shorthand", css.every(x => x.length > 500) && fonts.every(f => f === "font-family:inherit") && !/[{;]font:/.test(css.join("\n")), J(fonts));
  const cyan = ["\"#bfp-talk .bfp-send{flex:none;width:42px;height:42px;min-width:42px;min-height:42px;padding:0;border-radius:21px;background:rgba(0,0,0,.55);border:1.5px solid #22D3EE;box-shadow:0 0 12px rgba(34,211,238,.16)",
    "\"#bfp-talk .bfp-attach-pic{position:relative;flex:none;width:64px;height:80px;border-radius:10px;border:1.5px solid #22D3EE;", "border-radius:21px;background:rgba(0,0,0,.45);border:1.5px solid #22D3EE;box-shadow:0 0 12px rgba(34,211,238,.16)"];
  const mineIn = "background:rgba(0,0,0,.55);border:1.5px solid #22D3EE;box-shadow:0 0 12px rgba(34,211,238,.16)";
  check("S15. the 1.5px cyan edges as declared (Chromium at device scale 2 computes them as 1px, so the page half reads them here): Talk's send, the attachment preview, the GIF search, and my bubbles and the send on both thread pages",
    cyan.every(x => feed.indexOf(x) !== -1) && /\.msg\.mine \.msg-bubble\{border-radius:18px 18px 6px 18px;background:rgba\(0,0,0,\.55\);border:1\.5px solid #22D3EE;box-shadow:0 0 12px rgba\(34,211,238,\.16\)\}/.test(FILES[INBOX] || "") &&
    (FILES[MSGS] || "").indexOf(".thread-pane .msg-mine .msg-bubble{" + mineIn + ";border-radius:18px 18px 6px 18px}") !== -1 && (FILES[INBOX] || "").split(mineIn).length === 3 && (FILES[MSGS] || "").split(mineIn).length === 3, "");
  const added = [feed, FILES[INBOX], FILES[MSGS], gifs, posts].map(t => String(t || "")).join("\n");
  check("S14. no emoji in the changed files", !EMOJI.test(added), J((added.match(EMOJI) || [])[0]));
}

/* ══ D. the data ══ */
const P = T.libRequire("./lib/posts");
const G = T.libRequire("./lib/gifs");
function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const ME = u(1), AUTHOR = u(2), FAN = u(3), BLOCKER = u(4), BLOCKED = u(5), FREE = u(6), STRANGER = u(7);
const POST = u(101), C1 = u(201), C2 = u(202), C3 = u(203), PHOTO_MINE = u(301), PHOTO_THEIRS = u(302), PHOTO_GIF = u(303);
const T0 = "2026-12-12T12:00:00.000Z";
function giphyItem(id, host) {
  const h = host || "media1.giphy.com";
  return { id, title: "secret title", user: { username: "someone" }, analytics: { onload: { url: "https://giphy-analytics.giphy.com/x" } },
    images: { fixed_width: { url: "https://" + h + "/media/" + id + "/200w.gif?cid=x&rid=200w.gif", width: "200", height: "150" },
      fixed_width_small: { url: "https://" + h + "/media/" + id + "/100w.gif?cid=x", width: "100", height: "75" } } };
}
function gifWorld(opts) {
  opts = opts || {};
  const W = { clock: Date.parse(T0), calls: [], logs: [] };
  W.deps = { key: () => opts.noKey ? "" : KEY, now: () => W.clock, log: line => W.logs.push(line),
    fetchJson: async url => { W.calls.push(url); if (opts.fail) return { status: 500, body: { message: "bad" } }; return { status: 200, body: { data: (opts.items || [giphyItem("aaa111"), giphyItem("bbb222"), giphyItem("ccc333", "evil.example.com")]) } }; } };
  return W;
}
function postWorld(opts) {
  opts = opts || {};
  const people = [ME, AUTHOR, FAN, BLOCKER, BLOCKED, FREE, STRANGER];
  const seed = {
    users: people.map(id => ({ id, created_at: "2026-01-01T00:00:00.000Z", email_verified_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null })), profiles: [],
    posts: [{ id: POST, author_id: AUTHOR, kind: "text", body: "Cake", audience: "public", status: "published", like_count: 0, comment_count: 3, save_count: 0, share_count: 0, created_at: T0, published_at: T0, removed_at: null }],
    post_comments: [
      { id: C1, post_id: POST, author_id: AUTHOR, parent_id: null, body: "Is the cake ready?", status: "published", created_at: "2026-12-12T11:00:00.000Z", media_kind: null, media_url: null, media_w: null, media_h: null, gif_id: null },
      { id: C2, post_id: POST, author_id: BLOCKED, parent_id: null, body: "hi", status: "published", created_at: "2026-12-12T11:01:00.000Z", media_kind: null, media_url: null, media_w: null, media_h: null, gif_id: null },
      { id: C3, post_id: POST, author_id: STRANGER, parent_id: null, body: "", status: "published", created_at: "2026-12-12T11:02:00.000Z", media_kind: "gif", media_url: "https://media1.giphy.com/media/" + GID + "/200w.gif", media_w: 200, media_h: 150, gif_id: GID }],
    post_comment_likes: (opts.likes || []), member_blocks: [{ blocker_id: ME, blocked_id: BLOCKED }, { blocker_id: BLOCKER, blocked_id: ME }], member_mutes: [], follows: [], notifications: [], moderation_queue: [],
    member_media: [
      { id: PHOTO_MINE, user_id: ME, path: "library/" + ME + "/a.webp", kind: "image", mime: "image/webp" },
      { id: PHOTO_THEIRS, user_id: FAN, path: "library/" + FAN + "/b.webp", kind: "image", mime: "image/webp" },
      { id: PHOTO_GIF, user_id: ME, path: "library/" + ME + "/c.gif", kind: "image", mime: "image/gif" }]
  };
  const W = { clock: T0 };
  W.db = memDb(seed, { now: () => W.clock });
  W.deps = { sb: W.db.client, now: () => W.clock, claims: () => null, ownerPublic: async () => true, push: async () => {}, env: opts.env || { GIPHY_API_KEY: KEY },
    base: "https://proj.supabase.co", tierOf: async id => id === FREE ? "free" : "member", membersPanel: () => ({ panel: true }) };
  return W;
}

async function dataChecks() {
  console.log("\n══ D. the data ══");
  G.reset();
  const off = await G.trending(gifWorld({ noKey: true }).deps, ME);
  const offW = gifWorld({ noKey: true }); await G.search(offW.deps, ME, "wow");
  check("D1. no GIPHY_API_KEY: { off: true } and GIPHY is not called", off.status === 200 && off.body.off === true && offW.calls.length === 0, J(off));

  G.reset();
  const W = gifWorld();
  const t1 = await G.trending(W.deps, ME);
  const url0 = W.calls[0] || "";
  const keys = (t1.body.gifs || []).map(g => Object.keys(g).sort().join(","));
  check("D2. trending asks GIPHY once with the key, pg-13 and 24, and answers only id, preview, url, w, h (a non-GIPHY host dropped)",
    W.calls.length === 1 && /^https:\/\/api\.giphy\.com\/v1\/gifs\/trending\?/.test(url0) && url0.indexOf("api_key=" + KEY) !== -1 && /rating=pg-13/.test(url0) && /limit=24/.test(url0) &&
    t1.body.gifs.length === 2 && keys.every(k => k === "h,id,preview,url,w"), J([W.calls.length, t1.body]));
  const t2 = await G.trending(W.deps, FAN);
  check("D3. A SAVED ANSWER NEVER CALLS GIPHY: a second trending (another member) answers from the saved one", W.calls.length === 1 && t2.body.saved === true && t2.body.gifs.length === 2, J(W.calls.length));
  await G.search(W.deps, ME, "Wow"); await G.search(W.deps, ME, "pizza");
  const before = W.calls.length;
  W.clock += 59 * 60 * 1000; await G.search(W.deps, FAN, "pizza"); await G.search(W.deps, FAN, "wow");
  const at59 = W.calls.length - before;
  W.clock += 2 * 60 * 1000; await G.search(W.deps, STRANGER, "pizza"); await G.search(W.deps, STRANGER, "wow");
  const at61 = W.calls.length - before;
  W.clock += 5 * 60 * 60 * 1000; await G.trending(W.deps, BLOCKER); await G.search(W.deps, BLOCKER, "wow");
  const at6h = W.calls.length - before;
  check("D4. saved for 1 hour for a word, 6 hours for trending and the chip words: at 59 min no call, at 61 min the word again (not the chip), past 6 hours trending and the chip again",
    before === 3 && at59 === 0 && at61 === 1 && at6h === 3, J([before, at59, at61, at6h]));

  G.reset();
  const C = gifWorld();
  for (let i = 0; i < 90; i++) await G.search(C.deps, u(1000 + Math.floor(i / 10)), "w" + i);
  const savedThen = await G.search(C.deps, u(2000), "w5");
  const limited = await G.search(C.deps, u(2001), "brand new");
  check("D5. 90 GIPHY CALLS AN HOUR: after 90, a saved answer is still served, a new word answers { limited: true } without calling GIPHY",
    C.calls.length === 90 && savedThen.body.saved === true && limited.status === 200 && limited.body.limited === true && Array.isArray(limited.body.gifs), J([C.calls.length, limited.body]));
  await G.trending(C.deps, u(2002));
  const tlim = await G.search(C.deps, u(2002), "another new one");
  check("D6. while limited, the sheet's \"busy\" answer carries the saved Trending GIFs when there are any", tlim.body.limited === true && C.calls.length === 90, J([C.calls.length, tlim.body.gifs && tlim.body.gifs.length]));
  C.clock += 60 * 60 * 1000;
  await G.search(C.deps, u(2003), "next hour");
  check("D7. the next hour GIPHY is called again", C.calls.length === 91, J(C.calls.length));

  G.reset();
  const M = gifWorld(); const answers = [];
  for (let i = 0; i < 21; i++) answers.push(await G.search(M.deps, ME, "x" + i));
  const other = await G.search(M.deps, FAN, "y");
  M.clock += 61 * 1000; const later = await G.search(M.deps, ME, "z");
  check("D8. 20 GIF requests a minute per member: the 21st answers 429 (another member is not held back); a minute later it works again",
    answers.slice(0, 20).every(a => a.status === 200) && answers[20].status === 429 && other.status === 200 && later.status === 200, J(answers.map(a => a.status)));

  G.reset();
  const F = gifWorld({ fail: true });
  const failed = await G.trending(F.deps, ME);
  const all = J([t1, t2, limited, failed, off]) + J(W.logs.concat(C.logs, M.logs, F.logs));
  check("D9. THE KEY IS IN NO ANSWER AND NO LOG LINE (a failed GIPHY request logs its status only)", failed.status === 502 && F.logs.length === 1 && all.indexOf(KEY) === -1, J(F.logs));
  const g = G.checkGif;
  const okG = g({ gif_id: GID, url: "https://media2.giphy.com/media/" + GID + "/200w.gif", w: 200, h: 150 });
  check("D10. a comment's GIF must be GIPHY's: the id in the path on a GIPHY media host over https, a size 1 to 10000; another host, http, another id or a bad size refused",
    !!okG && okG.gif_id === GID && !g({ gif_id: GID, url: "https://evil.example.com/media/" + GID + "/200w.gif", w: 200, h: 150 }) && !g({ gif_id: GID, url: "http://media2.giphy.com/media/" + GID + "/200w.gif", w: 200, h: 150 }) &&
    !g({ gif_id: GID, url: "https://media2.giphy.com/media/other/200w.gif", w: 200, h: 150 }) && !g({ gif_id: "../x", url: "https://media2.giphy.com/media/x/200w.gif", w: 200, h: 150 }) &&
    !g({ gif_id: GID, url: "https://media2.giphy.com/media/" + GID + "/200w.gif", w: 0, h: 150 }) && !g({ gif_id: GID, url: "https://giphy.com.evil.example/media/" + GID + "/200w.gif", w: 200, h: 150 }));

  const PW = postWorld();
  const add = b => P.addComment(PW.deps, ME, POST, b);
  const neither = await add({ body: "  " });
  const textOnly = await add({ body: "Hello" });
  const gifOnly = await add({ body: "", media: { kind: "gif", gif_id: GID, url: "https://media1.giphy.com/media/" + GID + "/200w.gif", w: 200, h: 150 } });
  const both = await add({ body: "Mine", media: { kind: "photo", media_id: PHOTO_MINE, w: 1600, h: 1200 } });
  check("D11. TEXT, MEDIA OR BOTH, NEVER NEITHER: an empty comment 400; text only, a GIF only and a photo with text 201, each stored and answered with its media",
    neither.status === 400 && textOnly.status === 201 && textOnly.body.comment.media === null && gifOnly.status === 201 && gifOnly.body.comment.media.kind === "gif" && gifOnly.body.comment.media.gif_id === GID &&
    both.status === 201 && both.body.comment.media.kind === "photo" && both.body.comment.media.url === "https://proj.supabase.co/storage/v1/object/public/bf-public/library/" + ME + "/a.webp" && both.body.comment.media.w === 1600,
    J([neither.status, textOnly.status, gifOnly.body, both.body && both.body.comment && both.body.comment.media]));
  const evil = await add({ body: "x", media: { kind: "gif", gif_id: GID, url: "https://evil.example.com/media/" + GID + "/200w.gif", w: 200, h: 150 } });
  const theirs = await add({ body: "x", media: { kind: "photo", media_id: PHOTO_THEIRS, w: 100, h: 100 } });
  const gifPhoto = await add({ body: "x", media: { kind: "photo", media_id: PHOTO_GIF, w: 100, h: 100 } });
  const urlPhoto = await add({ body: "x", media: { kind: "photo", url: "https://evil.example.com/a.webp", w: 100, h: 100 } });
  check("D12. refused 400 (nothing stored): a GIF on another host, a photo from another member's library, a library GIF as a photo, a photo given by URL",
    [evil, theirs, gifPhoto, urlPhoto].every(r => r.status === 400) && PW.db.t.post_comments.length === 6, J([evil.status, theirs.status, gifPhoto.status, urlPhoto.status, PW.db.t.post_comments.length]));

  const LW = postWorld();
  const like = (who, id, on) => P.likeComment(LW.deps, who, id, on);
  const l1 = await like(ME, C1, true), l2 = await like(ME, C1, true), l3 = await like(FAN, C1, true), l4 = await like(ME, C3, true), l5 = await like(ME, C3, false);
  check("D13. the like toggle: a like counts once however often it is sent; another member's like adds one; an unlike takes yours away; the answer is the count and your state only",
    l1.status === 200 && l1.body.like_count === 1 && l1.body.liked_by_me === true && l2.body.like_count === 1 && l3.body.like_count === 2 && l5.body.like_count === 0 && l5.body.liked_by_me === false &&
    [l1, l2, l3, l4, l5].every(r => Object.keys(r.body).sort().join(",") === "comment_id,like_count,liked_by_me"), J([l1.body, l2.body, l3.body, l5.body]));
  LW.db.clearLog();
  const list = await P.listComments(LW.deps, ME, POST);
  const likeReads = LW.db.log.filter(q => q.table === "post_comment_likes").length;
  const c1 = (list.body.comments || []).find(x => x.id === C1), c3 = (list.body.comments || []).find(x => x.id === C3);
  check("D14. ONE BATCHED READ: GET comments reads post_comment_likes once for the page, and answers like_count and liked_by_me on each comment",
    likeReads === 1 && c1 && c1.like_count === 2 && c1.liked_by_me === true && c3 && c3.like_count === 0 && c3.liked_by_me === false && c3.media && c3.media.kind === "gif", J([likeReads, c1, c3 && c3.media]));
  const asFan = await P.listComments(LW.deps, FAN, POST);
  check("D15. WHO LIKED IS NEVER RETURNED: no answer (the list or the toggle) carries the id of a member who liked and did not write",
    J(list.body).indexOf(FAN) === -1 && J(asFan.body).indexOf(FAN) === -1 && J([l1, l2, l3, l4, l5]).indexOf(FAN) === -1 && J(asFan.body).indexOf(ME) === -1, "");
  const bl1 = await like(ME, C2, true);
  const BW = postWorld();
  BW.db.t.member_blocks.push({ blocker_id: AUTHOR, blocked_id: FAN });
  const bl2 = await P.likeComment(BW.deps, FAN, C3, true);
  const bl3 = await P.likeComment(BW.deps, BLOCKER, C1, true);
  check("D16. BLOCKED EITHER WAY REFUSED: a comment by someone you blocked, on a post by someone who blocked you, and the like by someone the commenter blocked; nothing stored",
    bl1.status !== 200 && bl2.status !== 200 && bl3.status === 200 && BW.db.t.post_comment_likes.filter(x => x.member_id === FAN).length === 0, J([bl1.status, bl2.status, bl3.status]));
  const BW2 = postWorld(); BW2.db.t.member_blocks.push({ blocker_id: STRANGER, blocked_id: FAN });
  const bl4 = await P.likeComment(BW2.deps, FAN, C3, true);
  check("D17. and the other way: the comment's author blocked you", bl4.status !== 200 && BW2.db.t.post_comment_likes.length === 0, J(bl4));
  const many = []; for (let i = 0; i < 200; i++) many.push({ comment_id: u(5000 + i), member_id: ME, created_at: "2026-12-12T11:30:00.000Z" });
  const RW = postWorld({ likes: many });
  const rl = await P.likeComment(RW.deps, ME, C1, true);
  const un = await P.likeComment(RW.deps, ME, C1, false);
  check("D18. the per-member limit: the 201st like in an hour answers 429; an unlike is never limited", rl.status === 429 && un.status === 200, J([rl, un.status]));
  const fr = await P.likeComment(postWorld().deps, FREE, C1, true);
  check("D19. members only, as commenting: a free account on a member's post answers 403 members_only", fr.status === 403 && fr.body.reason === "members_only", J(fr));

  const DW = postWorld({ likes: [{ comment_id: C3, member_id: ME, created_at: T0 }, { comment_id: C3, member_id: FAN, created_at: T0 }, { comment_id: C1, member_id: FAN, created_at: T0 }] });
  const del = await P.deleteComment(DW.deps, STRANGER, C3);
  const row = DW.db.t.post_comments.find(x => x.id === C3);
  check("D20. DELETING A COMMENT clears its photo or GIF and removes its likes (others' likes on other comments stay)",
    del.status === 200 && row.status === "deleted" && row.media_kind === null && row.media_url === null && row.media_w === null && row.media_h === null && row.gif_id === null &&
    DW.db.t.post_comment_likes.filter(x => x.comment_id === C3).length === 0 && DW.db.t.post_comment_likes.length === 1, J([row, DW.db.t.post_comment_likes.length]));
  const GW = postWorld({ env: {} });
  const gl = await P.listComments(GW.deps, ME, POST);
  check("D21. GET comments says gifs_on true only when the key is set (true or false, never the key)", gl.body.gifs_on === false && list.body.gifs_on === true && J(list.body).indexOf(KEY) === -1, J([gl.body.gifs_on, list.body.gifs_on]));
}

/* ══ B. the page ══ */
const PME = "11111111-1111-4111-8111-111111111111", POTHER = "22222222-2222-4222-8222-222222222222", PPOST = "44444444-4444-4444-8444-444444444444";
const TOKEN = "x." + Buffer.from(J({ id: PME })).toString("base64").replace(/=+$/, "") + ".y", ME_USER = { id: PME, name: "Rose Earth", username: "rose", email: "rose@example.test" };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon" };
const PNG1 = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");
const GURL = id => "https://media1.giphy.com/media/" + id + "/200w.gif?cid=x";
const PURL = "https://proj.supabase.co/storage/v1/object/public/bf-public/library/" + POTHER + "/p.webp";
const person = (id, name) => ({ id, name, username: name.toLowerCase().replace(/ /g, ""), avatar_url: null, link: "/@" + name.toLowerCase().replace(/ /g, ""), verified: null });
const COMMENTS = [
  { id: "c1", parent_id: null, deleted: false, body: "Is the cake available Saturday?", author: person(POTHER, "Maya Clay"), created_at: new Date(Date.now() - 120000).toISOString(), mine: false, can_hide: false, media: null, like_count: 24, liked_by_me: false },
  { id: "c2", parent_id: null, deleted: false, body: "Mine came out like this", author: person("55555555-5555-4555-8555-555555555555", "Luna Sweets"), created_at: new Date(Date.now() - 3600000).toISOString(), mine: false, can_hide: false,
    media: { kind: "photo", url: PURL, w: 1200, h: 1600, gif_id: null }, like_count: 31, liked_by_me: false },
  { id: "c3", parent_id: null, deleted: false, body: "", author: person("66666666-6666-4666-8666-666666666666", "Darnell King"), created_at: new Date(Date.now() - 7200000).toISOString(), mine: false, can_hide: false,
    media: { kind: "gif", url: GURL(GID), w: 200, h: 150, gif_id: GID }, like_count: 18, liked_by_me: false },
  { id: "c4", parent_id: "c1", deleted: false, body: "Yes, from 10 am.", author: person(PME, "Rose Earth"), created_at: new Date(Date.now() - 60000).toISOString(), mine: true, can_hide: false, media: null, like_count: 0, liked_by_me: false }
];
const TRENDING = ["aaa111", "bbb222", "ccc333", "ddd444", "eee555", "fff666"].map((id, i) => ({ id, preview: "https://media1.giphy.com/media/" + id + "/100w.gif", url: GURL(id), w: 200, h: 120 + i * 20 }));
// NAMED (Dec 12 2026, MS): 18 GIFs, more than the sheet shows at once (B21)
const MANY_GIFS = Array.from({ length: 18 }, (x, i) => ({ id: "many" + i, preview: "https://media1.giphy.com/media/many" + i + "/100w.gif", url: GURL("many" + i), w: 200, h: 120 + (i % 4) * 20 }));
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) { try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; } }
  return { err: "no headless Chromium could start: " + last };
}
async function openPage(browser, w, file, o) {
  o = o || {};
  const R = { calls: [], uploads: [], posted: [], images: [] };
  const ctx = await browser.newContext({ viewport: { width: w, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, serviceWorkers: "block", reducedMotion: o.reduced ? "reduce" : "no-preference" });
  await ctx.addInitScript("localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");");
  await ctx.route("**/*", async r => {
    let url; try { url = new URL(r.request().url()); } catch (e) { return r.abort(); }
    const p = url.pathname, m = r.request().method(), json = (x, s) => r.fulfill({ status: s || 200, contentType: "application/json", body: J(x) });
    if (/\.giphy\.com$/.test(url.hostname) || url.hostname === "proj.supabase.co") { R.images.push(url.toString()); return r.fulfill({ status: 200, contentType: "image/png", body: PNG1 }); }
    if (p.startsWith("/api/")) {
      R.calls.push(m + " " + p + url.search);
      if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
      if (p === "/api/posts/" + PPOST + "/comments" && m === "GET") return json({ comments: COMMENTS, next_after: null, comment_count: 178, can_comment: true, comment_rule: null, gifs_on: o.gifsOff ? false : true });
      if (p === "/api/posts/" + PPOST + "/comments" && m === "POST") {
        const b = JSON.parse(r.request().postData() || "{}"); R.posted.push(b);
        const media = b.media ? (b.media.kind === "gif" ? { kind: "gif", url: b.media.url, w: b.media.w, h: b.media.h, gif_id: b.media.gif_id } : { kind: "photo", url: PURL, w: b.media.w, h: b.media.h, gif_id: null }) : null;
        return json({ comment: { id: "n" + R.posted.length, parent_id: null, deleted: false, body: b.body, author: person(PME, "Rose Earth"), created_at: new Date().toISOString(), mine: true, can_hide: false, media, like_count: 0, liked_by_me: false } }, 201);
      }
      if (p === "/api/posts/photos") { const buf = r.request().postDataBuffer(); R.uploads.push({ bytes: buf ? buf.length : 0, head: buf ? buf.slice(0, 400).toString("latin1") : "" }); return json({ item: { id: "77777777-7777-4777-8777-777777777777", url: PURL } }); }
      if (/^\/api\/comments\/[^/]+\/like$/.test(p)) return json({ comment_id: p.split("/")[3], like_count: m === "POST" ? 25 : 24, liked_by_me: m === "POST" });
      if (p === "/api/gifs/trending") return json({ gifs: o.manyGifs ? MANY_GIFS : TRENDING });   // NAMED (Dec 12 2026, MS): 18 for B21
      if (p === "/api/gifs/search") return json(url.searchParams.get("q") === "busy" ? { limited: true, error: "Search is busy, try again shortly.", gifs: TRENDING.slice(0, 3) } : { gifs: TRENDING.slice(2) });
      if (p === "/api/inbox/person/" + POTHER) return json({ person: { id: POTHER, name: "Maya Clay", username: "maya", avatar_url: null } });
      if (p === "/api/messages/" + POTHER) return json({ messages: [
        { id: "m1", sender_id: POTHER, receiver_id: PME, content: "Hi! Is the lemon curd cake available Saturday?", created_at: "2026-12-12T09:41:00.000Z" },
        { id: "m2", sender_id: PME, receiver_id: POTHER, content: "Hi Maya, yes, I bake them fresh that morning. Pickup is from 10 am in Chula Vista. Want me to hold one for you?", created_at: "2026-12-12T09:43:00.000Z" }], has_more: false });
      if (p === "/api/inbox/conversations") return json({ conversations: [{ other_id: POTHER, name: "Maya Clay", username: "maya", avatar_url: null, last: "Hi!", last_at: "2026-12-12T09:43:00.000Z", unread: 0 }], next_cursor: null });
      if (p === "/api/conversations") return json({ conversations: [{ sender_id: POTHER, receiver_id: PME, content: "Hi!", created_at: "2026-12-12T09:43:00.000Z" }] });
      if (p === "/api/profile/by-id/" + POTHER) return json({ profile: { user_id: POTHER, full_name: "Maya Clay" } });
      if (p === "/api/feed/following") return json({ posts: [], next_cursor: null });
      if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
      return json({});
    }
    if (url.hostname === "bizforceai.net") {
      const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html", body = serveText(rel);
      return body == null ? r.fulfill({ status: 404, body: "" }) : r.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return r.abort();
  });
  const page = await ctx.newPage(); const errors = [];
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/" + file, { waitUntil: "load", timeout: 30000 });
  return { ctx, page, errors, R };
}
async function openTalk(browser, w, o) {
  const v = await openPage(browser, w, "home.html", o);
  await v.page.waitForFunction("window.BFFeed && window.BFFeed.openTalk", null, { timeout: 20000 });
  await v.page.evaluate(id => window.BFFeed.openTalk(id), PPOST);
  await v.page.waitForFunction("document.querySelectorAll('#bfpTalkList .bfp-c').length === 4", null, { timeout: 20000 });
  await v.page.waitForTimeout(300);
  return v;
}
const MEASURE = `() => {
  const q = s => document.querySelector(s), cs = e => e ? getComputedStyle(e) : null;
  const box = e => { if (!e) return null; const b = e.getBoundingClientRect(); if (!b.width || !b.height) return null; return { l: b.left, t: b.top, r: b.right, b: b.bottom, w: b.width, h: b.height }; };
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  const talk = q("#bfp-talk"), s = cs(talk);
  const rows = Array.prototype.map.call(document.querySelectorAll("#bfpTalkList .bfp-c"), li => {
    const av = li.querySelector(".bfp-c-av"), hb = li.querySelector(".bfp-c-like"), md = li.querySelector(".bfp-c-media");
    return { av: box(av), avR: av && cs(av).borderRadius, heart: box(hb), heartN: hb && hb.textContent, main: box(li.querySelector(".bfp-c-main")), media: box(md),
      mediaCss: md && [cs(md).borderRadius, cs(md).borderTopWidth, cs(md).borderTopColor].join(" "), tag: !!(md && md.querySelector(".bfp-gif-tag")), img: md && md.querySelector("img") && md.querySelector("img").getAttribute("src") };
  });
  const x = q("#bfpTalkClose"), send = q("#bfpTalkSend"), bx = q(".bfp-box");
  return { vw: innerWidth, vh: innerHeight, bg: s.backgroundColor, blur: s.backdropFilter || s.webkitBackdropFilter, stars: !!talk.querySelector(":scope > svg circle"), title: q("#bfp-talk-title").textContent,
    sheet: box(talk), x: box(x), rows, box: box(bx), boxCss: bx && [cs(bx).height, cs(bx).backgroundColor, cs(bx).borderTopWidth, cs(bx).borderTopColor].join(" "),
    photoBtn: box(q("#bfpTalkPhoto")), gifBtn: box(q("#bfpTalkGif")), send: box(send), sendCss: [cs(send).borderRadius, cs(send).borderTopWidth, cs(send).borderTopColor, cs(send).backgroundColor].join(" "),
    form: box(q("#bfpTalkForm")), formCss: [cs(q("#bfpTalkForm")).backgroundColor, cs(q("#bfpTalkForm")).borderTopColor].join(" ") };
}`;
const inside = (a, b, pad) => !!a && !!b && a.l >= b.l - (pad || 0) && a.r <= b.r + (pad || 0) && a.t >= b.t - (pad || 0) && a.b <= b.b + (pad || 0);
const over = (a, b) => !!a && !!b && a.l < b.r - 0.5 && b.l < a.r - 0.5 && a.t < b.b - 0.5 && b.t < a.b - 0.5;

async function inBrowser() {
  console.log("\n══ B. the page ══");
  const L = await browserLaunch();
  if (L.err) { check("B0. a headless Chromium runs the pages", false, L.err); return; }
  const browser = L.browser;
  const errs = [];
  try {
    const at = {};
    for (const w of [360, 390, 430]) {
      const v = await openTalk(browser, w);
      at[w] = await v.page.evaluate(eval(MEASURE)); errs.push.apply(errs, v.errors);
      if (w === 390) at.v390 = v; else await v.ctx.close();
    }
    const m = at[390];
    check("B1. Talk at 390 is the cosmic sheet's black glass (rgba(0,0,0,.74), blur 22) with its star layer, \"178 comments\" and the 34 px round X",
      m.bg === "rgba(0, 0, 0, 0.74)" && /blur\(22px\)/.test(m.blur || "") && m.stars && m.title === "178 comments" && m.x && Math.round(m.x.w) === 34 && Math.round(m.x.h) === 34, J([m.bg, m.blur, m.stars, m.title, m.x]));
    const r0 = m.rows[0], r3 = m.rows[1], r1 = m.rows[2], r2 = m.rows[3];   // c1, its reply c4, the photo c2, the GIF c3 (replies under their comment)
    check("B2. every row has the author's round avatar (34 px, 28 for a reply) and the heart with its count on the right (34 px wide, its centre 25 px from the edge as on the board)",
      m.rows.every(r => r.av && r.heart && r.heart.l > r.main.r - 0.5 && /50%|17px|14px/.test(r.avR)) && Math.round(r0.av.w) === 34 && Math.round(r3.av.w) === 28 && /^\s*24\s*$/.test(r0.heartN) && Math.round(r0.heart.w) === 34 && Math.abs((r0.heart.l + r0.heart.r) / 2 - (m.vw - 25)) < 2, J(m.rows.map(r => [r.avR, r.heart && r.heart.r, r.heartN])));
    check("B3. a photo shows at 92x118, radius 10, 1px rgba(255,255,255,.12); a GIF 112 wide at its own height ratio (84 for 200x150), radius 12, with the GIF tag",
      r1.media && Math.round(r1.media.w) === 92 && Math.round(r1.media.h) === 118 && /^10px 1px rgba\(255, 255, 255, 0\.12\)$/.test(r1.mediaCss) &&
      r2.media && Math.round(r2.media.w) === 112 && Math.round(r2.media.h) === 84 && /^12px /.test(r2.mediaCss) && r2.tag && r2.img === GURL(GID), J([r1.media, r1.mediaCss, r2.media, r2.mediaCss, r2.img]));
    check("B4. the input bar: glass with the cyan line; the box 42 px rgba(0,0,0,.45) 1px rgba(255,255,255,.16) with the photo and GIF buttons inside it; the round 42 px send with the 1.5px cyan edge",
      /^rgba\(0, 0, 0, 0\.74\) rgba\(34, 211, 238, 0\.28\)$/.test(m.formCss) && /^42px rgba\(0, 0, 0, 0\.45\) 1px rgba\(255, 255, 255, 0\.16\)$/.test(m.boxCss) &&
      inside(m.photoBtn, m.box) && inside(m.gifBtn, m.box) && m.send && Math.round(m.send.w) === 42 && Math.round(m.send.h) === 42 && /^21px 1(\.5)?px rgb\(34, 211, 238\)/.test(m.sendCss) && m.send.l >= m.box.r, J([m.formCss, m.boxCss, m.photoBtn, m.gifBtn, m.box, m.send, m.sendCss]));
    const layoutOk = w => { const a = at[w]; const items = a.rows.map(r => r.heart).concat([a.box, a.send, a.x]); return a.rows.every(r => !over(r.heart, r.main) && !over(r.heart, r.media)) && items.every(b => b && b.l >= 0 && b.r <= a.vw + 0.5) && inside(a.send, a.sheet, 0.5) && !over(a.send, a.box); };
    check("B5. at 360, 390 and 430 nothing overlaps (the heart never on the text or picture, the send beside the box) and nothing leaves the screen", [360, 390, 430].every(layoutOk), J([360, 390, 430].map(w => [w, at[w].send, at[w].box])));

    const v = at.v390, page = v.page;
    await page.click(".bfp-c[data-comment='c1'] .bfp-c-like");
    await page.waitForFunction("document.querySelector(\".bfp-c[data-comment='c1'] .bfp-c-like\").getAttribute('aria-pressed') === 'true'", null, { timeout: 5000 });
    await page.waitForTimeout(200);
    const liked = await page.evaluate(() => { const b = document.querySelector(".bfp-c[data-comment='c1'] .bfp-c-like"); return [b.getAttribute("aria-pressed"), b.textContent.trim(), getComputedStyle(b).color]; });
    check("B6. the heart toggles your like: POST /api/comments/c1/like, pressed, the count 25, cyan", v.R.calls.indexOf("POST /api/comments/c1/like") !== -1 && liked[0] === "true" && liked[1] === "25" && liked[2] === "rgb(34, 211, 238)", J([liked, v.R.calls.filter(c => /like/.test(c))]));
    await page.click(".bfp-c[data-comment='c2'] .bfp-c-media");
    const viewer = await page.evaluate(() => { const x = document.querySelector("#bfp-viewer"); return x && !x.hidden ? x.querySelector("img").getAttribute("src") : null; });
    check("B7. tapping a comment's photo opens the app's photo viewer with it", viewer === PURL, J(viewer));
    await page.keyboard.press("Escape");

    await page.click("#bfpTalkGif");
    await page.waitForFunction("document.querySelectorAll('#bfpGifsGrid .bfp-gif').length === 6", null, { timeout: 10000 });
    const gs = await page.evaluate(() => {
      const s = document.querySelector("#bfp-gifs"), c = getComputedStyle(s), q = document.querySelector(".bfp-gifs-q"), by = document.querySelector(".bfp-gifs-by"), b = s.getBoundingClientRect(), bb = by.getBoundingClientRect();
      return { h: Math.round(b.height), bg: c.backgroundColor, blur: c.backdropFilter, qBorder: getComputedStyle(q).borderTopWidth + " " + getComputedStyle(q).borderTopColor, cols: getComputedStyle(document.querySelector("#bfpGifsGrid .bfp-gifs-cols")).columnCount,   /* NAMED (Dec 12 2026, MS): BEFORE #bfpGifsGrid */
        chips: Array.prototype.map.call(document.querySelectorAll("[data-gif-chip]"), x => x.textContent), on: (document.querySelector(".bfp-gifs-chip.is-on") || {}).textContent,
        by: by.textContent, byIn: bb.top >= b.top && bb.bottom <= b.bottom + 0.5 && getComputedStyle(by).visibility === "visible" };
    });
    check("B8. THE GIF SHEET: 430 px, rgba(0,0,0,.86) blur 22, the cyan-edged search, Trending / Yes / Thank you / Wow / Love it (Trending on), 3 columns, \"Powered by GIPHY\" at its foot",
      gs.h === 430 && gs.bg === "rgba(0, 0, 0, 0.86)" && /blur\(22px\)/.test(gs.blur) && /^1(\.5)?px rgb\(34, 211, 238\)$/.test(gs.qBorder) && J(gs.chips) === J(["Trending", "Yes", "Thank you", "Wow", "Love it"]) &&
      gs.on === "Trending" && gs.cols === "3" && gs.by === "Powered by GIPHY" && gs.byIn && v.R.calls.indexOf("GET /api/gifs/trending") !== -1, J(gs));
    await page.fill("#bfpGifsQ", "busy");
    await page.waitForFunction("document.querySelector('#bfpGifsNote').textContent.length > 0", null, { timeout: 5000 });
    const busy = await page.evaluate(() => [document.querySelector("#bfpGifsNote").textContent, document.querySelectorAll("#bfpGifsGrid .bfp-gif").length]);
    check("B9. a busy search says \"Search is busy, try again shortly\" over the saved Trending GIFs", busy[0] === "Search is busy, try again shortly" && busy[1] === 3, J(busy));
    await page.click("[data-gif-chip='wow']");
    await page.waitForFunction("document.querySelectorAll('#bfpGifsGrid .bfp-gif').length === 4", null, { timeout: 5000 });
    await page.click("#bfpGifsGrid .bfp-gif");
    const att = await page.evaluate(() => { const a = document.querySelector("#bfpAttach"), p = document.querySelector(".bfp-attach-pic"), b = p.getBoundingClientRect(), c = getComputedStyle(p);
      return { shown: !a.hidden, sheet: document.querySelector("#bfp-gifs").hidden, w: Math.round(b.width), h: Math.round(b.height), edge: c.borderTopWidth + " " + c.borderTopColor, tag: !document.querySelector("#bfpAttachTag").hidden,
        t: document.querySelector("#bfpAttachT").textContent, x: !!document.querySelector("#bfpAttachX") }; });
    check("B10. tapping a GIF attaches it: the sheet closes, the 64x80 preview with the cyan edge, the small X and the GIF tag, \"GIF attached\"",
      att.shown && att.sheet && att.w === 64 && att.h === 80 && /^1(\.5)?px rgb\(34, 211, 238\)$/.test(att.edge) && att.tag && att.t === "GIF attached" && att.x, J(att));
    await page.click("#bfpTalkSend");
    await page.waitForFunction("document.querySelectorAll('#bfpTalkList .bfp-c').length === 5", null, { timeout: 5000 });
    const p1 = v.R.posted[0] || {};
    check("B11. a GIF comment sends GIPHY's id, URL and size (never a copy) and shows in the list with its tag; the preview clears",
      p1.media && p1.media.kind === "gif" && p1.media.gif_id === "ccc333" && p1.media.url === GURL("ccc333") && p1.media.w === 200 && p1.body === "" && v.R.uploads.length === 0 &&
      await page.evaluate(() => document.querySelector("#bfpAttach").hidden && !!document.querySelector(".bfp-c[data-comment='n1'] .bfp-c-media.is-gif .bfp-gif-tag")), J(p1));

    await page.evaluate(() => new Promise(res => {
      const c = document.createElement("canvas"); c.width = 2400; c.height = 1800; const g = c.getContext("2d");
      const gr = g.createLinearGradient(0, 0, 2400, 1800); gr.addColorStop(0, "#3b2a1a"); gr.addColorStop(1, "#d9a066"); g.fillStyle = gr; g.fillRect(0, 0, 2400, 1800);
      let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
      for (let i = 0; i < 6000; i++) { g.fillStyle = "hsl(" + Math.floor(rnd() * 360) + ",60%," + Math.floor(20 + rnd() * 60) + "%)"; g.fillRect(rnd() * 2400, rnd() * 1800, 4 + rnd() * 30, 4 + rnd() * 30); }
      c.toBlob(b => { const f = new File([b], "big.png", { type: "image/png" }); const dt = new DataTransfer(); dt.items.add(f);
        const inp = document.querySelector("#bfpTalkFile"); inp.files = dt.files; inp.dispatchEvent(new Event("change")); res(); }, "image/png");
    }));
    await page.waitForFunction("!document.querySelector('#bfpAttach').hidden", null, { timeout: 20000 });
    const pa = await page.evaluate(() => [document.querySelector("#bfpAttachT").textContent, document.querySelector("#bfpAttachTag").hidden]);
    await page.fill("#bfpTalkInput", "Here is mine from last week");
    await page.click("#bfpTalkSend");
    await page.waitForFunction("document.querySelectorAll('#bfpTalkList .bfp-c').length === 6", null, { timeout: 20000 });
    const up = v.R.uploads[0] || {}, p2 = v.R.posted[1] || {};
    check("B12. A PHOTO (2400x1800): \"Photo attached\" (no GIF tag); on send uploaded once on the posts' path (POST /api/posts/photos, field file, WebP), under 600 KB, 1600 px on the long side; the comment names the library item",
      pa[0] === "Photo attached" && pa[1] === true && v.R.uploads.length === 1 && /name="file"/.test(up.head) && /image\/webp/.test(up.head) && up.bytes < 600 * 1024 &&
      p2.media && p2.media.kind === "photo" && p2.media.media_id === "77777777-7777-4777-8777-777777777777" && Math.max(p2.media.w, p2.media.h) === 1600 && Math.min(p2.media.w, p2.media.h) === 1200 && p2.body === "Here is mine from last week",
      J([pa, v.R.uploads.length, up.bytes, p2]));
    await v.ctx.close();

    const off = await openTalk(browser, 390, { gifsOff: true });
    const offBtn = await off.page.evaluate(() => document.querySelector("#bfpTalkGif").hidden && !document.querySelector("#bfpTalkPhoto").hidden);
    check("B13. GIFs off (no key on the server): no GIF button; the photo button stays", offBtn === true && off.R.calls.every(c => !/\/api\/gifs\//.test(c)), J(off.R.calls.filter(c => /gifs/.test(c))));
    errs.push.apply(errs, off.errors); await off.ctx.close();

    const rd = await openTalk(browser, 390, { reduced: true });
    const still = await rd.page.evaluate(() => document.querySelector(".bfp-c[data-comment='c3'] .bfp-c-media img").getAttribute("src"));
    await rd.page.click(".bfp-c[data-comment='c3'] .bfp-c-media");
    const played = await rd.page.evaluate(() => document.querySelector(".bfp-c[data-comment='c3'] .bfp-c-media img").getAttribute("src"));
    await rd.page.click("#bfpTalkGif");
    await rd.page.waitForFunction("document.querySelectorAll('#bfpGifsGrid .bfp-gif img').length === 6", null, { timeout: 10000 });
    const gridStill = await rd.page.evaluate(() => Array.prototype.every.call(document.querySelectorAll("#bfpGifsGrid .bfp-gif img"), i => /_s\.gif/.test(i.getAttribute("src"))));
    check("B14. REDUCE MOTION: a comment's GIF shows GIPHY's still frame until tapped, then plays; the sheet's GIFs are still",
      /\/200w_s\.gif\?cid=x$/.test(still) && played === GURL(GID) && gridStill, J([still, played, gridStill]));
    errs.push.apply(errs, rd.errors); await rd.ctx.close();

    const ib = await openPage(browser, 390, "inbox.html?with=" + POTHER);
    await ib.page.waitForFunction("document.querySelector('#paneOpen.is-thread') && document.querySelectorAll('#openBody .msg').length === 2 && document.querySelector('#openAv .avatar')", null, { timeout: 20000 });
    const th = await ib.page.evaluate(() => {
      const q = s => document.querySelector(s), cs = e => getComputedStyle(e);
      const theirs = q(".msg:not(.mine) .msg-bubble"), mine = q(".msg.mine .msg-bubble"), head = q("#paneOpen .pane-head"), comp = q("#compose"), ta = q("#composeInput"), send = q("#sendBtn"), msg = q(".msg.mine"), body = q("#openBody");
      return { bg: cs(q("#paneOpen")).backgroundColor, stars: !!q("#paneOpen .thread-stars svg circle") && cs(q("#paneOpen .thread-stars")).display === "block",
        head: [cs(head).backgroundColor, cs(head).backdropFilter, cs(head).borderBottomWidth, cs(head).borderBottomColor].join(" "), back: cs(q("#paneBack")).color, av: Math.round(q("#openAv .avatar").getBoundingClientRect().width),
        theirs: [cs(theirs).backgroundColor, cs(theirs).borderTopWidth, cs(theirs).borderTopColor, cs(theirs).borderRadius, cs(theirs).fontSize, cs(theirs).color].join(" "),
        mine: [cs(mine).backgroundColor, cs(mine).borderTopWidth, cs(mine).borderTopColor, cs(mine).boxShadow, cs(mine).borderRadius].join(" "),
        ratio: msg.getBoundingClientRect().width / body.clientWidth, time: cs(q(".msg-time")).fontSize,
        comp: [cs(comp).backgroundColor, cs(comp).borderTopColor].join(" "), ta: [Math.round(ta.getBoundingClientRect().height), cs(ta).backgroundColor, cs(ta).borderTopColor].join(" "),
        send: [Math.round(send.getBoundingClientRect().width), Math.round(send.getBoundingClientRect().height), cs(send).borderTopWidth, cs(send).borderTopColor, cs(send).borderRadius].join(" "), word: send.textContent.trim() };
    });
    check("B15. INBOX CONVERSATION (inbox.html ?with): #020204 with the star layer, the glass header with the cyan line, the cyan back chevron and the 38 px avatar",
      th.bg === "rgb(2, 2, 4)" && th.stars && /^rgba\(0, 0, 0, 0\.74\) blur\(22px\) 1px rgba\(34, 211, 238, 0\.28\)$/.test(th.head) && th.back === "rgb(34, 211, 238)" && th.av === 38, J(th));
    check("B16. the bubbles: theirs rgba(255,255,255,.06) 1px .14 radius 18 18 18 6; mine rgba(0,0,0,.55) 1.5px cyan glow radius 18 18 6 18; 14.5px #F2F4FA; at most 74% wide; 11px times",
      th.theirs === "rgba(255, 255, 255, 0.06) 1px rgba(255, 255, 255, 0.14) 18px 18px 18px 6px 14.5px rgb(242, 244, 250)" &&
      /^rgba\(0, 0, 0, 0\.55\) 1(\.5)?px rgb\(34, 211, 238\) rgba\(34, 211, 238, 0\.16\) 0px 0px 12px 0px 18px 18px 6px( 18px)?$/.test(th.mine) && th.ratio <= 0.745 && th.time === "11px", J([th.theirs, th.mine, th.ratio, th.time]));
    check("B17. the input bar: glass with the cyan line, the 42 px box rgba(0,0,0,.45), the round 42 px send with the cyan edge (\"Send\" kept for screen readers)",
      th.comp === "rgba(0, 0, 0, 0.74) rgba(34, 211, 238, 0.28)" && th.ta === "42 rgba(0, 0, 0, 0.45) rgba(255, 255, 255, 0.16)" && /^42 42 1(\.5)?px rgb\(34, 211, 238\) 21px$/.test(th.send) && th.word === "Send", J([th.comp, th.ta, th.send, th.word]));
    await ib.page.click("#paneBack");
    const listNow = await ib.page.evaluate(() => [document.querySelector("#paneOpen").classList.contains("is-thread"), getComputedStyle(document.querySelector("#paneOpen")).backgroundColor,
      getComputedStyle(document.querySelector("#paneList")).backgroundColor, getComputedStyle(document.querySelector("#paneOpen .thread-stars")).display, document.querySelector("#openAv").innerHTML]);
    check("B18. THE INBOX LIST IS UNCHANGED: the list pane rgba(10,15,35,.82); closing the conversation takes the look away (approvals and notifications open in the pane as before)",
      listNow[0] === false && listNow[1] === "rgba(10, 15, 35, 0.82)" && listNow[2] === "rgba(10, 15, 35, 0.82)" && listNow[3] === "none" && listNow[4] === "", J(listNow));
    errs.push.apply(errs, ib.errors); await ib.ctx.close();

    const mg = await openPage(browser, 390, "messages.html");
    await mg.page.waitForFunction("typeof window.openThread === 'function'", null, { timeout: 20000 });
    await mg.page.evaluate(id => window.openThread(id), POTHER);
    await mg.page.waitForFunction("document.querySelectorAll('#threadMessages .msg-row').length === 2", null, { timeout: 20000 });
    const mt = await mg.page.evaluate(() => {
      const q = s => document.querySelector(s), cs = e => getComputedStyle(e);
      const theirs = q(".msg-theirs .msg-bubble"), mine = q(".msg-mine .msg-bubble"), head = q("#threadHeader"), bar = q(".compose-bar"), inp = q("#composeInput"), send = q("#sendBtn");
      return { bg: cs(q(".thread-pane")).backgroundColor, stars: !!q(".thread-pane .thread-stars svg circle"), conv: cs(q(".conv-pane")).backgroundColor,
        head: [cs(head).backgroundColor, cs(head).borderBottomColor].join(" "), theirs: [cs(theirs).backgroundColor, cs(theirs).borderRadius, cs(theirs).fontSize].join(" "),
        mine: [cs(mine).backgroundColor, cs(mine).borderTopWidth, cs(mine).borderTopColor, cs(mine).borderRadius].join(" "), row: cs(q(".msg-row")).maxWidth, time: cs(q(".msg-time")).fontSize,
        bar: [cs(bar).backgroundColor, cs(bar).borderTopColor].join(" "), inp: [Math.round(inp.getBoundingClientRect().height), cs(inp).borderRadius, cs(inp).backgroundColor].join(" "),
        send: [Math.round(send.getBoundingClientRect().width), Math.round(send.getBoundingClientRect().height), cs(send).borderTopColor].join(" ") };
    });
    check("B19. MESSAGES.HTML THREAD in the board's values (#020204 and stars, glass header and bar, the bubbles, 74%, 11px times, the 42 px box and round send); the conversation list unchanged",
      mt.bg === "rgb(2, 2, 4)" && mt.stars && mt.conv === "rgba(10, 15, 35, 0.82)" && mt.head === "rgba(0, 0, 0, 0.74) rgba(34, 211, 238, 0.28)" && mt.theirs === "rgba(255, 255, 255, 0.06) 18px 18px 18px 6px 14.5px" &&
      /^rgba\(0, 0, 0, 0\.55\) 1(\.5)?px rgb\(34, 211, 238\) 18px 18px 6px( 18px)?$/.test(mt.mine) && mt.row === "74%" && mt.time === "11px" && mt.bar === "rgba(0, 0, 0, 0.74) rgba(34, 211, 238, 0.28)" &&
      mt.inp === "42 21px rgba(0, 0, 0, 0.45)" && mt.send === "42 42 rgb(34, 211, 238)", J(mt));
    errs.push.apply(errs, mg.errors); await mg.ctx.close();
    // NAMED (Dec 12 2026, MS): B21, found by the STEP 12 shots: with more GIFs than fit, they went on into columns off the screen
    const mg2 = await openTalk(browser, 390, { manyGifs: true });
    await mg2.page.click("#bfpTalkGif");
    await mg2.page.waitForFunction("document.querySelectorAll('#bfpGifsGrid .bfp-gif').length === 18", null, { timeout: 10000 });
    const many = await mg2.page.evaluate(() => { const g = document.querySelector("#bfpGifsGrid"), gr = g.getBoundingClientRect();
      const bs = Array.prototype.map.call(g.querySelectorAll(".bfp-gif"), e => e.getBoundingClientRect());
      return { vw: innerWidth, off: bs.filter(b => b.left < gr.left - 0.5 || b.right > gr.right + 0.5).length, lefts: Array.from(new Set(bs.map(b => Math.round(b.left)))).length,
        scrolls: g.scrollHeight > g.clientHeight + 10, wide: g.scrollWidth <= g.clientWidth + 1 };
    });
    check("B21. 18 GIFs: every one inside the sheet in 3 columns, the sheet scrolls down and never sideways", many.off === 0 && many.lefts === 3 && many.scrolls && many.wide, J(many));
    errs.push.apply(errs, mg2.errors); await mg2.ctx.close();
    check("B20. no page errors (Talk at three widths, GIFs off, reduce motion, the inbox and messages pages)", errs.length === 0, J(errs));
  } finally { await browser.close(); }
}

(async function () {
  statics();
  await dataChecks();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
