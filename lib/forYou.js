"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   FOR YOU (FL1, Dec 4 2026; the owner's boards Feed, FYEmpty and FYEnd;
   SOON-READ's Design A with the automatic switch to Design B). No migration:
   it reads what is already stored. server.js holds the thin route
   (GET /api/feed/foryou); every rule is here, run by scripts/checkForYou.js
   against the in-memory database. deps = lib/posts.js's deps.

   WHO IS LEFT OUT, in both designs: the viewer's own posts (the owner's
   decision, Dec 4 2026), the people the viewer follows (they are on
   Following), test-account authors (lib/testAccounts.js), adult text (Local's
   rule, lib/homeTabs.js adultText), and everything lib/posts.js visiblePosts
   leaves out of a feed (not published, hidden or removed by moderation, a
   block either way, muted, the author's pages not public, followers-only).
   Only PUBLIC published posts are read.

   THE AUTHOR CAP. At most AUTHOR_CAP (2) posts by one author in a page of
   FEED_PAGE (10); after the first page, never the same author twice in a row
   (the cursor carries the last author shown). A post the cap passes over is
   not shown in this visit.

   DESIGN A (the default). The newest public posts first, read SCAN (50) at a
   time over up to ROUNDS (3) reads, as Local does. The cursor:
   "a~<published_at>_<id>~<last author>".

   DESIGN B, chosen on the first page only, and only when the last WINDOW_DAYS
   (14) hold at least B_MIN_POSTS (30) public posts (test authors left out) AND
   at least one like, save, comment, share or tip on them from an account that
   is neither the post's author nor a test account. Otherwise Design A. The
   newest WINDOW_MAX (200) public posts of the window are scored:
     score = (1 + likes + 2 saves + 2 comments + 3 shares + 3 tips)
             / (hours since published + 2) ^ 1.5
   counted only from rows by accounts that are not the author and not test
   accounts, and only rows made before the visit started; x1.3 when the post's
   category is one the viewer posted in or liked in the last 60 days; x1.2 when
   the post is within the viewer's Local reach (lib/homeTabs.js). Then the
   same filters and author cap. The order is fixed for the visit: the cursor
   "b~<visit start>~<offset>~<last author>" carries the visit's start (every
   count is read as of then) and where the next page starts.
   ══════════════════════════════════════════════════════════════════════════ */
const P = require("./posts");
const HT = require("./homeTabs");
const G = require("./geo");
const SF = require("./safety");
const { isTestAccount } = require("./testAccounts");

const FEED_PAGE = 10;
const AUTHOR_CAP = 2;
const SCAN = 50;
const ROUNDS = 3;
const WINDOW_DAYS = 14;
const WINDOW_MAX = 200;
const B_MIN_POSTS = 30;
const AFFINITY_DAYS = 60;
const CATEGORY_BOOST = 1.3;
const LOCAL_BOOST = 1.2;
const W = { like: 1, save: 2, comment: 2, share: 3, tip: 3 };
const HOUR = 3600000, DAY = 86400000;
const CURSOR_MAX = 160;

const MESSAGES = { cursor: "That page marker is not valid. Reload to start again." };

function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function isUuid(v) { return SF.isUuid(v); }
function fail(status, error) { return { status: status, body: { error: error } }; }

/* ── the cursor ── */
function encodeA(at, id, lastAuthor) { return "a~" + P.encodeCursor(at, id) + "~" + (lastAuthor || ""); }
function encodeB(start, offset, lastAuthor) { return "b~" + start + "~" + offset + "~" + (lastAuthor || ""); }
function decode(raw) {
  if (raw === undefined || raw === null || raw === "") return { none: true };
  var s = String(raw);
  if (s.length > CURSOR_MAX) return null;
  var parts = s.split("~");
  if (parts.length !== 4 && !(parts[0] === "a" && parts.length === 3)) return null;
  var last = parts[parts.length - 1];
  if (last && !isUuid(last)) return null;
  if (parts[0] === "a" && parts.length === 3) {
    var c = P.decodeCursor(parts[1]);
    if (!c || c.none) return null;
    return { mode: "a", at: c.at, id: c.id, last: last || null };
  }
  if (parts[0] === "b" && parts.length === 4) {
    var off = Number(parts[2]);
    if (isNaN(Date.parse(parts[1])) || !/^\d{1,4}$/.test(parts[2]) || off > WINDOW_MAX) return null;
    return { mode: "b", start: parts[1], offset: off, last: last || null };
  }
  return null;
}

/* ── test accounts among these ids (lib/testAccounts.js: the check id or a test email) ── */
async function testIdsAmong(sb, ids) {
  var list = [...new Set((ids || []).filter(isUuid))];
  var out = new Set();
  for (var i = 0; i < list.length; i += 200) {
    var chunk = list.slice(i, i + 200);
    var r = await sb.from("users").select("id, email").in("id", chunk);
    if (r.error) throw r.error;
    var seen = {};
    (r.data || []).forEach(function (u) { seen[u.id] = true; if (isTestAccount({ id: u.id, email: u.email })) out.add(u.id); });
    chunk.forEach(function (id) { if (!seen[id] && isTestAccount({ id: id })) out.add(id); });
  }
  return out;
}

/* ── the author cap: at most AUTHOR_CAP an author in a page; after the first page never the same author twice in a row ── */
function capPick(list, firstPage, lastAuthor, want) {
  var kept = [], per = {}, prev = lastAuthor || null, examined = 0;
  for (var i = 0; i < list.length && kept.length < want; i++) {
    examined = i + 1;
    var a = list[i].author_id;
    if ((per[a] || 0) >= AUTHOR_CAP) continue;
    if (!firstPage && prev && a === prev) continue;
    per[a] = (per[a] || 0) + 1;
    kept.push(list[i]);
    prev = a;
  }
  return { kept: kept, examined: examined, last: prev };
}

/* Of these rows, the ones For You may show this viewer, in order. */
async function eligible(deps, ctx, rows, tests) {
  var pre = rows.filter(function (p) {
    return p && p.status === "published" && p.audience === "public" && p.author_id !== ctx.viewer && !ctx.following.has(p.author_id) &&
      !tests.has(p.author_id) && !HT.adultText([p.body]);
  });
  return P.visiblePosts(deps, ctx, pre, { feed: true });
}

/* ── the switch: Design B only with enough activity ── */
async function windowRows(deps, startIso) {
  var since = new Date(Date.parse(startIso) - WINDOW_DAYS * DAY).toISOString();
  var r = await deps.sb.from("posts").select(P.POST_COLUMNS + ", need_lat, need_lng").eq("status", "published").eq("audience", "public")
    .gt("published_at", since).lte("published_at", startIso)
    .order("published_at", { ascending: false }).order("id", { ascending: false }).limit(WINDOW_MAX);
  if (r.error) throw r.error;
  return r.data || [];
}
/* The engagement rows on these posts made before the visit started, by accounts that are not the author and not tests. */
async function engagement(deps, posts, startIso) {
  var ids = posts.map(function (p) { return p.id; });
  var author = {};
  posts.forEach(function (p) { author[p.id] = p.author_id; });
  var empty = { likes: {}, saves: {}, comments: {}, shares: {}, tips: {}, any: 0 };
  if (!ids.length) return empty;
  var startDay = String(startIso).slice(0, 10);
  var got = await Promise.all([
    deps.sb.from("post_likes").select("post_id, user_id, created_at").in("post_id", ids).lte("created_at", startIso),
    deps.sb.from("post_saves").select("post_id, user_id, created_at").in("post_id", ids).lte("created_at", startIso),
    deps.sb.from("post_comments").select("post_id, author_id, status, created_at").in("post_id", ids).eq("status", "published").lte("created_at", startIso),
    deps.sb.from("post_share_days").select("post_id, user_id, day").in("post_id", ids).lte("day", startDay),
    deps.sb.from("post_tips").select("post_id, sender_id, created_at").in("post_id", ids).lte("created_at", startIso)
  ]);
  got.forEach(function (g) { if (g.error) throw g.error; });
  var who = [];
  var sets = [[got[0].data, "user_id"], [got[1].data, "user_id"], [got[2].data, "author_id"], [got[3].data, "user_id"], [got[4].data, "sender_id"]];
  sets.forEach(function (s) { (s[0] || []).forEach(function (x) { who.push(x[s[1]]); }); });
  var tests = await testIdsAmong(deps.sb, who);
  var out = { likes: {}, saves: {}, comments: {}, shares: {}, tips: {}, any: 0 };
  var names = ["likes", "saves", "comments", "shares", "tips"];
  sets.forEach(function (s, i) {
    (s[0] || []).forEach(function (x) {
      var u = x[s[1]];
      if (!u || u === author[x.post_id] || tests.has(u)) return;
      out[names[i]][x.post_id] = (out[names[i]][x.post_id] || 0) + 1;
      out.any++;
    });
  });
  return out;
}
function scoreOf(p, e, startIso) {
  var hours = Math.max(0, (Date.parse(startIso) - Date.parse(p.published_at)) / HOUR);
  var n = 1 + W.like * (e.likes[p.id] || 0) + W.save * (e.saves[p.id] || 0) + W.comment * (e.comments[p.id] || 0) +
    W.share * (e.shares[p.id] || 0) + W.tip * (e.tips[p.id] || 0);
  return n / Math.pow(hours + 2, 1.5);
}
/* The categories the viewer posted in or liked in the last AFFINITY_DAYS. */
async function viewerCategories(deps, viewerId, startIso) {
  var since = new Date(Date.parse(startIso) - AFFINITY_DAYS * DAY).toISOString();
  var out = new Set();
  var got = await Promise.all([
    deps.sb.from("posts").select("category").eq("author_id", viewerId).gt("created_at", since).limit(500),
    deps.sb.from("post_likes").select("post_id").eq("user_id", viewerId).gt("created_at", since).limit(500)
  ]);
  if (got[0].error) throw got[0].error;
  if (got[1].error) throw got[1].error;
  (got[0].data || []).forEach(function (x) { if (x.category) out.add(x.category); });
  var liked = (got[1].data || []).map(function (x) { return x.post_id; }).filter(isUuid);
  if (liked.length) {
    var r = await deps.sb.from("posts").select("id, category").in("id", liked);
    if (r.error) throw r.error;
    (r.data || []).forEach(function (x) { if (x.category) out.add(x.category); });
  }
  return out;
}
async function useB(deps, win, startIso, tests) {
  var pub = win.filter(function (p) { return !tests.has(p.author_id); });
  if (pub.length < B_MIN_POSTS) return null;
  var e = await engagement(deps, pub, startIso);
  return e.any > 0 ? { posts: pub, e: e } : null;
}

/* ── the pages ── */
async function pageA(deps, ctx, c) {
  var firstPage = !!c.none;
  var kept = [], lastRead = null, readAll = false, last = c.last || null, lastKeptRow = null;
  var at = c.none ? null : { at: c.at, id: c.id };
  var tests = new Set();
  for (var round = 0; round < ROUNDS && kept.length < FEED_PAGE && !readAll; round++) {
    var q = deps.sb.from("posts").select(P.POST_COLUMNS).eq("status", "published").eq("audience", "public");
    var from = lastRead ? { at: lastRead.published_at, id: lastRead.id } : at;
    if (from) q = q.or("published_at.lt." + JSON.stringify(String(from.at)) + ",and(published_at.eq." + JSON.stringify(String(from.at)) + ",id.lt." + from.id + ")");
    var r = await q.order("published_at", { ascending: false }).order("id", { ascending: false }).limit(SCAN);
    if (r.error) throw r.error;
    var rows = r.data || [];
    if (rows.length < SCAN) readAll = true;
    if (rows.length) lastRead = rows[rows.length - 1];
    (await testIdsAmong(deps.sb, rows.map(function (p) { return p.author_id; }))).forEach(function (id) { tests.add(id); });
    var shown = await eligible(deps, ctx, rows, tests);
    // the cap counts this page's posts so far
    var pick = capPick(kept.concat(shown), firstPage, c.last || null, FEED_PAGE);
    kept = pick.kept; last = pick.last;
    if (kept.length) lastKeptRow = kept[kept.length - 1];
  }
  var next = null;
  if (kept.length === FEED_PAGE && lastKeptRow) next = encodeA(lastKeptRow.published_at, lastKeptRow.id, last);
  else if (!readAll && lastRead) next = encodeA(lastRead.published_at, lastRead.id, last);
  return { design: "a", kept: kept, next: next };
}
async function pageB(deps, ctx, start, offset, lastAuthor, ready) {
  var b = ready;
  var tests = null;
  if (!b) {
    var win = await windowRows(deps, start);
    tests = await testIdsAmong(deps.sb, win.map(function (p) { return p.author_id; }));
    b = await useB(deps, win, start, tests);
    if (!b) return null;
  }
  tests = tests || await testIdsAmong(deps.sb, b.posts.map(function (p) { return p.author_id; }));
  var cats = ctx.viewer ? await viewerCategories(deps, ctx.viewer, start) : new Set();
  var vp = ctx.viewer ? await HT.viewerPlace(deps, ctx.viewer) : { centre: null };
  var places = vp.centre ? await HT.placesOf(deps.sb, b.posts.map(function (p) { return p.author_id; })) : {};
  var scored = b.posts.map(function (p, i) {
    var s = scoreOf(p, b.e, start);
    if (p.category && cats.has(p.category)) s *= CATEGORY_BOOST;
    if (vp.centre) { var there = HT.postPlace(p, places); if (there && G.withinReach(vp.reach, vp.centre, there)) s *= LOCAL_BOOST; }
    return { p: p, s: s, i: i };
  }).sort(function (x, y) { return y.s - x.s || x.i - y.i; }).map(function (x) { return x.p; });
  var shown = await eligible(deps, ctx, scored, tests);
  var rest = shown.slice(offset);
  var pick = capPick(rest, offset === 0, lastAuthor, FEED_PAGE);
  var nextOffset = offset + pick.examined;
  var next = nextOffset < shown.length && pick.kept.length ? encodeB(start, nextOffset, pick.last) : null;
  return { design: "b", kept: pick.kept, next: next };
}

async function forYouFeed(deps, viewerId, rawCursor) {
  var c = decode(rawCursor);
  if (!c) return fail(400, MESSAGES.cursor);
  var ctx = await P.viewerContext(deps, viewerId);
  var page = null;
  if (c.none) {
    var start = nowOf(deps);
    page = await pageB(deps, ctx, start, 0, null, null);
    if (!page) page = await pageA(deps, ctx, c);
  } else if (c.mode === "b") {
    page = await pageB(deps, ctx, c.start, c.offset, c.last, null);
    if (!page) page = { design: "b", kept: [], next: null };
  } else page = await pageA(deps, ctx, c);
  var posts = await P.decorate(deps, ctx, page.kept);
  var body = { tab: "foryou", design: page.design, posts: posts, next_cursor: page.next };
  if (c.none) body.empty = posts.length === 0;
  return { status: 200, body: body };
}

module.exports = {
  FEED_PAGE, AUTHOR_CAP, SCAN, ROUNDS, WINDOW_DAYS, WINDOW_MAX, B_MIN_POSTS, AFFINITY_DAYS, CATEGORY_BOOST, LOCAL_BOOST, W, MESSAGES,
  decode, encodeA, encodeB, testIdsAmong, capPick, eligible, windowRows, engagement, scoreOf, viewerCategories, useB, forYouFeed
};
