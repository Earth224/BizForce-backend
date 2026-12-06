"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkForYou.js — FL1 (Dec 4 2026): the For You tab (lib/forYou.js, GET
   /api/feed/foryou; the owner's boards Feed, FYEmpty and FYEnd).

   Runs lib/forYou.js over the P2-3 in-memory database (scripts/_p23Db.js).
   Never the real database, never the network.

     A. Design A: who is left out (the viewer, the followed, test accounts,
        adult text, hidden, blocked either way, muted, followers-only, not
        published), newest first, the author cap, the cursor
     B. the switch to Design B and Design B's order: the score, the
        category and Local boosts, test and self engagement ignored, one
        fixed order per visit
     C. the route (server.js)
     D. the frontend: the tab, the panel, the boards' words, the feed's
        foryou path; Following and Local unchanged

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const SERVER = "@server.js", FY = "@lib/forYou.js";
const TABS = "scripts/bf-home-tabs.js", HOMEPAGE = "home.html", FEED = "scripts/bf-feed.js";
const MUTATIONS = {
  // A
  "own-posts-shown": [[FY, "p.author_id !== ctx.viewer && !ctx.following.has(p.author_id)", "!ctx.following.has(p.author_id)"]],
  "followed-shown": [[FY, "p.author_id !== ctx.viewer && !ctx.following.has(p.author_id) &&", "p.author_id !== ctx.viewer &&"]],
  "test-authors-shown": [[FY, "      !tests.has(p.author_id) && !HT.adultText([p.body]);", "      !HT.adultText([p.body]);"]],
  "test-email-ignored": [[FY, "if (isTestAccount({ id: u.id, email: u.email })) out.add(u.id);", "if (isTestAccount({ id: u.id })) out.add(u.id);"]],
  "adult-shown": [[FY, "      !tests.has(p.author_id) && !HT.adultText([p.body]);", "      !tests.has(p.author_id);"]],
  "no-visibility": [[FY, "  return P.visiblePosts(deps, ctx, pre, { feed: true });", "  return pre;"]],
  "muted-shown": [[FY, "  return P.visiblePosts(deps, ctx, pre, { feed: true });", "  return P.visiblePosts(deps, ctx, pre, {});"]],
  // NAMED (Dec 4 2026, FL1): no followers-only-read mutation: reading followers-only rows changes nothing (visiblePosts drops them and the
  // followed are left out), so it is an equivalent mutation
  "cap-3": [[FY, "const AUTHOR_CAP = 2;", "const AUTHOR_CAP = 3;"]],
  "repeat-allowed": [[FY, "    if (!firstPage && prev && a === prev) continue;\n", ""]],
  "cursor-forgets-author": [[FY, "  if (kept.length === FEED_PAGE && lastKeptRow) next = encodeA(lastKeptRow.published_at, lastKeptRow.id, last);", "  if (kept.length === FEED_PAGE && lastKeptRow) next = encodeA(lastKeptRow.published_at, lastKeptRow.id, null);"]],
  "oldest-first": [[FY, "    var r = await q.order(\"published_at\", { ascending: false }).order(\"id\", { ascending: false }).limit(SCAN);", "    var r = await q.order(\"published_at\", { ascending: true }).order(\"id\", { ascending: true }).limit(SCAN);"]],
  "one-round": [[FY, "const ROUNDS = 3;", "const ROUNDS = 1;"]],
  "bad-cursor-accepted": [[FY, "  if (!c) return fail(400, MESSAGES.cursor);", "  if (!c) c = { none: true };"]],
  "no-next": [[FY, "  else if (!readAll && lastRead) next = encodeA(lastRead.published_at, lastRead.id, last);", ""]],
  "empty-flag-missing": [[FY, "  if (c.none) body.empty = posts.length === 0;", ""]],
  // B
  "b-at-10": [[FY, "const B_MIN_POSTS = 30;", "const B_MIN_POSTS = 10;"]],
  "b-without-engagement": [[FY, "  return e.any > 0 ? { posts: pub, e: e } : null;", "  return { posts: pub, e: e };"]],
  "self-engagement-counts": [[FY, "      if (!u || u === author[x.post_id] || tests.has(u)) return;", "      if (!u || tests.has(u)) return;"]],
  "test-engagement-counts": [[FY, "      if (!u || u === author[x.post_id] || tests.has(u)) return;", "      if (!u || u === author[x.post_id]) return;"]],
  "share-weight-1": [[FY, "const W = { like: 1, save: 2, comment: 2, share: 3, tip: 3 };", "const W = { like: 1, save: 2, comment: 2, share: 1, tip: 3 };"]],
  "tips-ignored": [[FY, "W.share * (e.shares[p.id] || 0) + W.tip * (e.tips[p.id] || 0);", "W.share * (e.shares[p.id] || 0);"]],
  "gravity-1": [[FY, "  return n / Math.pow(hours + 2, 1.5);", "  return n / Math.pow(hours + 2, 1);"]],
  "no-category-boost": [[FY, "    if (p.category && cats.has(p.category)) s *= CATEGORY_BOOST;\n", ""]],
  "no-local-boost": [[FY, "if (there && G.withinReach(vp.reach, vp.centre, there)) s *= LOCAL_BOOST;", "if (there && G.withinReach(vp.reach, vp.centre, there)) s *= 1;"]],
  "later-engagement-counts": [[FY, "    deps.sb.from(\"post_likes\").select(\"post_id, user_id, created_at\").in(\"post_id\", ids).lte(\"created_at\", startIso),", "    deps.sb.from(\"post_likes\").select(\"post_id, user_id, created_at\").in(\"post_id\", ids),"]],
  "b-visit-restarts": [[FY, "    page = await pageB(deps, ctx, c.start, c.offset, c.last, null);", "    page = await pageB(deps, ctx, nowOf(deps), c.offset, c.last, null);"]],
  "b-no-author-cap": [[FY, "  var pick = capPick(rest, offset === 0, lastAuthor, FEED_PAGE);", "  var pick = { kept: rest.slice(0, FEED_PAGE), examined: Math.min(rest.length, FEED_PAGE), last: null };"]],
  "b-window-30-days": [[FY, "const WINDOW_DAYS = 14;", "const WINDOW_DAYS = 30;"]],
  // C
  "route-unauthed": [[SERVER, "app.get(\"/api/feed/foryou\", requireAuth, postRoute(", "app.get(\"/api/feed/foryou\", postRoute("]],
  // D
  "tab-still-soon": [[HOMEPAGE, "id=\"tabForYou\" aria-selected=\"false\" aria-controls=\"homeForYou\">For You</button>", "id=\"tabForYou\" aria-selected=\"false\" data-soon=\"foryou\">For You</button>"]],
  "empty-words-changed": [[TABS, "    fyEmptyTitle: \"Nothing new from people you don't follow yet\",", "    fyEmptyTitle: \"Nothing here yet\","]],
  "end-words-changed": [[TABS, "    fyEndSub: \"You have seen every new post from people you do not follow. Here are a few more people to follow.\"", "    fyEndSub: \"That is all.\""]],
  "feed-foryou-to-following": [[FEED, "(opts.foryou === true ? call(\"GET\", \"/api/feed/foryou\" + page) :", "(opts.foryou === true ? call(\"GET\", \"/api/feed/following\" + page) :"]],
  "foryou-not-started": [[TABS, "    if (name === \"foryou\") startForYou();   // NAMED (Dec 4 2026, FL1)\n", ""]],
  "desktop-foryou": [[TABS, "    if (name === \"foryou\" && !phone()) name = \"following\";", "    if (false) name = \"following\";"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, FY, TABS, HOMEPAGE, FEED]);
const { check, finish, J, has } = T;
const FYL = T.libRequire("./lib/forYou");
const CHECK_ID = "53e6b330-d31c-4958-a10b-516397e7b9c9";

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const V = u(1), FOL = u(2), BLK = u(3), BLKBY = u(4), MUT = u(5), TEST = u(6), BAN = u(7);
const AUTH = []; for (let i = 0; i < 12; i++) AUTH.push(u(100 + i));
const NOW = "2026-12-04T12:00:00.000Z";
function at(minutesAgo) { return new Date(Date.parse(NOW) - minutesAgo * 60000).toISOString(); }
let nextPost = 1000;
function post(author, minutesAgo, extra) {
  const id = u(nextPost++);
  return Object.assign({ id, author_id: author, kind: "share", intent: "share", body: "A post " + id.slice(-4), status: "published", audience: "public",
    category: "art", published_at: at(minutesAgo), created_at: at(minutesAgo), updated_at: at(minutesAgo) }, extra || {});
}
function world(posts, more) {
  more = more || {};
  const people = [V, FOL, BLK, BLKBY, MUT, TEST, BAN, CHECK_ID].concat(AUTH);
  const db = memDb(Object.assign({
    users: people.map(id => ({ id, email: id === TEST ? "someone+bftest@example.com" : "p" + id.slice(-4) + "@example.com" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null })),
    profiles: [], posts, post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [], post_tips: [], notifications: [],
    follows: [{ follower_id: V, following_id: FOL }],
    member_blocks: [{ blocker_id: V, blocked_id: BLK }, { blocker_id: BLKBY, blocked_id: V }],
    member_mutes: [{ muter_id: V, muted_id: MUT }],
    moderation_queue: [], marketplace_listings: [], home_prefs: [], geo_cache: [], lead_fingerprints: [], user_preferences: []
  }, more));
  const banned = new Set([BAN]);
  return { db, deps: { sb: db.client, now: () => NOW, env: {}, claims: () => null, ownerPublic: async id => !banned.has(id), tierOf: async () => "member" } };
}
async function page(w, cursor) {
  const r = await FYL.forYouFeed(w.deps, V, cursor);
  return r;
}
const idsOf = r => (r.body.posts || []).map(p => p.id);
const authorsOf = r => (r.body.posts || []).map(p => (p.author && p.author.id) || p.author_id);

(async function main() {
  /* ── A ── */
  console.log("\n══ A. Design A: who is left out, newest first, the author cap, the cursor ══");
  {
    const out = [
      post(V, 1), post(FOL, 2), post(BLK, 3), post(BLKBY, 4), post(MUT, 5), post(TEST, 6), post(CHECK_ID, 7), post(BAN, 8),
      post(AUTH[0], 9, { body: "xxx porn videos" }), post(AUTH[0], 10, { audience: "followers" }), post(AUTH[0], 11, { status: "draft" }), post(AUTH[1], 12)
    ];
    const hiddenOne = out[11];
    const keep = [post(AUTH[2], 13), post(AUTH[3], 14)];
    const w = world(out.concat(keep), { moderation_queue: [{ id: u(9000), object_type: "post", object_id: hiddenOne.id, state: "hidden" }] });
    const r = await page(w);
    check("A1. left out: the viewer's own posts, the followed, blocked either way, muted, a test account (+bftest email) and the check account, a banned author's, adult text, followers-only, a draft, hidden by moderation",
      r.status === 200 && J(idsOf(r)) === J(keep.map(p => p.id)), J({ got: idsOf(r), want: keep.map(p => p.id) }));
    check("A2. the body says design a, tab foryou, and is not empty", r.body.design === "a" && r.body.tab === "foryou" && r.body.empty === false && r.body.next_cursor === null, J(r.body.design));
  }
  {
    // 12 authors, posts every minute; author 0 posts 4 in a row at the top
    const ps = [post(AUTH[0], 1), post(AUTH[0], 2), post(AUTH[0], 3), post(AUTH[0], 4)];
    for (let i = 0; i < 30; i++) ps.push(post(AUTH[1 + (i % 11)], 5 + i));
    const w = world(ps);
    const r1 = await page(w);
    const a1 = authorsOf(r1);
    check("A3. newest first, at most 2 posts by one author in a page of 10 (author 0's third and fourth are passed over)",
      r1.body.posts.length === 10 && a1.filter(a => a === AUTH[0]).length === 2 && J(idsOf(r1).slice(0, 2)) === J([ps[0].id, ps[1].id]) && idsOf(r1).indexOf(ps[2].id) === -1,
      J(a1.map(a => a.slice(-3))));
    const r2 = await page(w, r1.body.next_cursor);
    const a2 = authorsOf(r2);
    check("A4. the cursor pages on: 10 more, none repeated, older than the first page", r2.status === 200 && r2.body.posts.length === 10 && idsOf(r2).every(id => idsOf(r1).indexOf(id) === -1),
      J(idsOf(r2).length));
    check("A5. after the first page never the same author twice in a row, across the page boundary too",
      a2.every((a, i) => i === 0 ? a !== a1[a1.length - 1] : a !== a2[i - 1]), J([a1[a1.length - 1].slice(-3)].concat(a2.map(a => a.slice(-3)))));
    check("A6. the cursor is a~<time>_<id>~<last author>", /^a~[0-9T:.\-Z]+_[0-9a-f-]{36}~[0-9a-f-]{36}$/.test(r1.body.next_cursor), r1.body.next_cursor);
    let cur = r2.body.next_cursor, n = 20, guard = 0;
    while (cur && guard++ < 10) { const rx = await page(w, cur); n += rx.body.posts.length; cur = rx.body.next_cursor; }
    check("A7. paging to the end ends (next_cursor null)", cur === null && n > 20 && n <= 34, n);
  }
  {
    // page 1: ten authors once each; then author 0 twice in a row and author 11 once
    const ps = []; for (let i = 1; i <= 10; i++) ps.push(post(AUTH[i], i));
    const x1 = post(AUTH[0], 11), x2 = post(AUTH[0], 12), y = post(AUTH[11], 13);
    const w = world(ps.concat([x1, x2, y]));
    const r1 = await page(w), r2 = await page(w, r1.body.next_cursor);
    check("A5b. after the first page, a second post by the same author straight after the first is passed over (author 0's second)",
      r1.body.posts.length === 10 && J(idsOf(r2)) === J([x1.id, y.id]), J(idsOf(r2).map(x => x.slice(-4))));
  }
  {
    // 160 rows, all but the oldest left out (followed): three reads of 50 reach past 150
    const ps = []; for (let i = 0; i < 120; i++) ps.push(post(FOL, i + 1));
    ps.push(post(AUTH[4], 200));
    const w = world(ps);
    const r = await page(w);
    check("A8. up to 3 reads of 50: a post behind 120 left-out rows is still found", J(idsOf(r)) === J([ps[120].id]), J(idsOf(r)));
    const ps2 = []; for (let i = 0; i < 200; i++) ps2.push(post(FOL, i + 1));
    ps2.push(post(AUTH[4], 300));
    const w2 = world(ps2);
    const r2 = await page(w2);
    check("A9. past 150 left-out rows the page is empty but the cursor goes on", r2.body.posts.length === 0 && /^a~/.test(r2.body.next_cursor || ""), r2.body.next_cursor);
    const r3 = await page(w2, r2.body.next_cursor);
    check("A10. and the next page finds it", J(idsOf(r3)) === J([ps2[200].id]), J(idsOf(r3)));
  }
  {
    const w = world([post(FOL, 1), post(V, 2)]);
    const r = await page(w);
    check("A11. nothing to show: empty true (FYEmpty)", r.status === 200 && r.body.posts.length === 0 && r.body.empty === true && r.body.next_cursor === null, J(r.body));
    const bad = await page(w, "a~nonsense");
    const bad2 = await page(w, "x".repeat(200));
    check("A12. a bad cursor is refused (400, the message)", bad.status === 400 && bad2.status === 400 && bad.body.error === FYL.MESSAGES.cursor, J([bad.status, bad2.status]));
  }

  /* ── B ── */
  console.log("\n══ B. the switch to Design B, and its order ══");
  function busy(n, extra) { const ps = []; for (let i = 0; i < n; i++) ps.push(post(AUTH[i % 12], 60 * (i + 1), extra && extra(i))); return ps; }
  {
    const ps = busy(29);
    const w = world(ps, { post_likes: [{ post_id: ps[5].id, user_id: AUTH[0], created_at: at(1) }] });
    check("B1. 29 public posts in 14 days: Design A, even with engagement", (await page(w)).body.design === "a");
    const ps2 = busy(30);
    const w2 = world(ps2, { post_likes: [{ post_id: ps2[0].id, user_id: ps2[0].author_id, created_at: at(1) }, { post_id: ps2[1].id, user_id: TEST, created_at: at(1) }] });
    check("B2. 30 posts but the only likes are the author's own and a test account's: Design A", (await page(w2)).body.design === "a");
    const ps3 = busy(31, i => i === 0 ? { author_id: TEST } : null);
    const w3 = world(ps3, { post_likes: [{ post_id: ps3[3].id, user_id: AUTH[0], created_at: at(1) }] });
    check("B3. 31 posts of which one is a test account's (30 counted) with another member's like: Design B", (await page(w3)).body.design === "b");
    const old = busy(30).map((p, i) => Object.assign(p, { published_at: at(60 * 24 * 15 + i), created_at: at(60 * 24 * 15 + i) }));
    const w4 = world(old, { post_likes: [{ post_id: old[0].id, user_id: AUTH[5], created_at: at(1) }] });
    check("B4. 30 posts older than 14 days: Design A", (await page(w4)).body.design === "a");
  }
  {
    // 30 posts, each by a different-ish author, an hour apart; the 20th (old) gets a lot of engagement
    const ps = busy(30);
    const star = ps[19], tipped = ps[25];
    const likes = [AUTH[0], AUTH[1], AUTH[2], AUTH[3]].filter(a => a !== star.author_id).map(a => ({ post_id: star.id, user_id: a, created_at: at(5) }));
    const shares = [{ post_id: star.id, user_id: AUTH[6], day: NOW.slice(0, 10) }, { post_id: star.id, user_id: AUTH[7], day: NOW.slice(0, 10) }];
    const w = world(ps, { post_likes: likes, post_share_days: shares, post_tips: [{ post_id: tipped.id, sender_id: AUTH[8], created_at: at(3) }] });
    const r = await page(w);
    const hours = (Date.parse(NOW) - Date.parse(star.published_at)) / 3600000;
    const expectStar = (1 + likes.length + 3 * 2) / Math.pow(hours + 2, 1.5);
    const fresh = 1 / Math.pow(1 + 2, 1.5);
    check("B5. Design B: score = (1 + likes + 2 saves + 2 comments + 3 shares + 3 tips) / (hours + 2)^1.5; the engaged older post ranks by it",
      r.body.design === "b" && Math.abs(FYL.scoreOf(star, { likes: { [star.id]: likes.length }, saves: {}, comments: {}, shares: { [star.id]: 2 }, tips: {} }, NOW) - expectStar) < 1e-12 &&
      (expectStar > fresh ? idsOf(r)[0] === star.id : idsOf(r).indexOf(star.id) > 0), J({ first: idsOf(r)[0].slice(-4), star: star.id.slice(-4), expectStar, fresh }));
    check("B6. the weights: like 1, save 2, comment 2, share 3, tip 3", J(FYL.W) === J({ like: 1, save: 2, comment: 2, share: 3, tip: 3 }));
    const e = await FYL.engagement(w.deps, ps, NOW);
    check("B7. a tip counts (3)", e.tips[tipped.id] === 1 && FYL.scoreOf(tipped, e, NOW) > FYL.scoreOf(ps[26], e, NOW) * 2, J(e.tips));
    check("B8. the cursor is b~<visit start>~<offset>~<last author>", /^b~2026-12-04T12:00:00.000Z~\d+~[0-9a-f-]{36}$/.test(r.body.next_cursor || ""), r.body.next_cursor);
    // a like made after the visit started does not change the next page
    const before = await page(w, r.body.next_cursor);
    w.db.t.post_likes.push({ post_id: ps[29].id, user_id: AUTH[9], created_at: "2026-12-04T12:30:00.000Z" }, { post_id: ps[29].id, user_id: AUTH[10], created_at: "2026-12-04T12:30:00.000Z" });
    w.deps.now = () => "2026-12-04T12:40:00.000Z";
    const after = await page(w, r.body.next_cursor);
    check("B9. one fixed order per visit: likes after the visit started and a later clock change nothing on the next page", J(idsOf(before)) === J(idsOf(after)) && idsOf(after).length === 10,
      J([idsOf(before).map(x => x.slice(-4)), idsOf(after).map(x => x.slice(-4))]));
    const all = idsOf(r).concat(idsOf(before));
    check("B10. pages do not repeat posts", new Set(all).size === all.length, all.length);
    const authorsB = authorsOf(r);
    check("B11. the author cap holds in Design B (2 a page)", Object.values(authorsB.reduce((m, a) => (m[a] = (m[a] || 0) + 1, m), {})).every(n => n <= 2), J(authorsB.map(a => a.slice(-3))));
  }
  {
    // the category boost: the viewer posted in "food" lately; two equal posts, the food one first
    const ps = busy(30);
    ps.forEach(p => { p.published_at = at(600); p.created_at = at(600); });
    ps[10].category = "food";
    const mine = post(V, 60 * 24 * 10, { category: "food" });
    const w = world(ps.concat([mine]), { post_likes: [{ post_id: ps[2].id, user_id: AUTH[11] === ps[2].author_id ? AUTH[10] : AUTH[11], created_at: at(1) }] });
    const r = await page(w);
    const cats = await FYL.viewerCategories(w.deps, V, NOW);
    check("B12. x1.3 for a category the viewer posted in (in the last 60 days): it rises above equal posts", r.body.design === "b" && cats.has("food") && idsOf(r).indexOf(ps[10].id) === 1 && FYL.CATEGORY_BOOST === 1.3,
      J({ at: idsOf(r).indexOf(ps[10].id), cats: Array.from(cats) }));
    const liked = world(ps.concat([post(AUTH[3], 60 * 24 * 90, { category: "music" })]), { post_likes: [{ post_id: ps[2].id, user_id: AUTH[11] === ps[2].author_id ? AUTH[10] : AUTH[11], created_at: at(1) }] });
    liked.db.t.post_likes.push({ post_id: ps[20].id, user_id: V, created_at: at(60) });
    const c2 = await FYL.viewerCategories(liked.deps, V, NOW);
    check("B13. a category the viewer liked counts too; one posted in 90 days ago does not", c2.has("art") && !c2.has("music"), J(Array.from(c2)));
  }
  {
    // the Local boost: the viewer's place San Diego; one author there
    const ps = busy(30);
    ps.forEach(p => { p.published_at = at(600); p.created_at = at(600); });
    const near = ps[15];
    const w = world(ps, {
      post_likes: [{ post_id: ps[2].id, user_id: AUTH[11] === ps[2].author_id ? AUTH[10] : AUTH[11], created_at: at(1) }],
      bf_profiles: [V, FOL, BLK, BLKBY, MUT, TEST, BAN, CHECK_ID].concat(AUTH).map((id, i) => Object.assign({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null },
        id === V ? { place_city: "San Diego", place_lat: 32.72, place_lng: -117.16, local_opt_in: true } : id === near.author_id ? { place_city: "La Jolla", place_lat: 32.84, place_lng: -117.27, local_opt_in: true } : {})),
      home_prefs: [{ user_id: V, reach: "25" }]
    });
    const r = await page(w);
    const nearAll = ps.filter(p => p.author_id === near.author_id).map(p => p.id).sort().reverse();   // equal times: id descending, as the window is read
    check("B14. x1.2 within the viewer's Local reach: the nearby author's posts (all of them, two a page) rise above equal posts", r.body.design === "b" && J(idsOf(r).slice(1, 3)) === J(nearAll.slice(0, 2)) && FYL.LOCAL_BOOST === 1.2,
      J({ got: idsOf(r).slice(0, 4).map(x => x.slice(-4)), near: nearAll.map(x => x.slice(-4)) }));
  }

  /* ── C ── */
  console.log("\n══ C. the route ══");
  const S = T.FILES[SERVER];
  check("C1. GET /api/feed/foryou: signed in, lib/forYou.js forYouFeed with Home's deps, the viewer and the cursor",
    has(S, "app.get(\"/api/feed/foryou\", requireAuth, postRoute(function (req) { return require(\"./lib/forYou\").forYouFeed(homeDeps(), req.user.id, req.query.cursor); }));"));
  check("C2. no migration: For You reads only tables that exist (posts, likes, saves, comments, shares, tips, users, profiles)",
    !/from\("(?!posts"|post_likes"|post_saves"|post_comments"|post_share_days"|post_tips"|users")/.test(T.FILES[FY]));

  /* ── D ── */
  console.log("\n══ D. the frontend ══");
  const HP = T.FILES[HOMEPAGE], TB = T.FILES[TABS], FD = T.FILES[FEED];
  check("D1. the For You tab no longer opens the Coming soon sheet: no data-soon, aria-controls the panel; its class (phone-only) and words unchanged, so the row does not move",
    has(HP, "<button type=\"button\" class=\"feed-tab is-soon\" role=\"tab\" id=\"tabForYou\" aria-selected=\"false\" aria-controls=\"homeForYou\">For You</button>") && !/id="tabForYou"[^>]*data-soon/.test(HP));
  check("D2. the panel: #homeForYou with its state board and its feed", has(HP, "<div id=\"homeForYou\" class=\"bfh-panel\" role=\"tabpanel\" aria-labelledby=\"tabForYou\" hidden>") &&
    has(HP, "<section id=\"homeForYouState\" class=\"bfh-follow\" aria-label=\"People to follow\" hidden></section>") && has(HP, "<div id=\"homeForYouFeed\"></div>"));
  check("D3. FYEmpty and FYEnd word for word", has(TB, "fyEmptyTitle: \"Nothing new from people you don't follow yet\",") &&
    has(TB, "fyEmptySub: \"Posts from across BizForce show here, newest first. Here are a few people near you and in what you do.\",") &&
    has(TB, "fyEndTitle: \"You are all caught up.\",") && has(TB, "fyEndSub: \"You have seen every new post from people you do not follow. Here are a few more people to follow.\""));
  check("D4. the tab is a fourth tab, started on choosing it, on phones only (desktop falls back to Following)",
    has(TB, "var TABS = [\"local\", \"following\", \"market\", \"foryou\"];") && has(TB, "    if (name === \"foryou\") startForYou();") && has(TB, "    if (name === \"foryou\" && !phone()) name = \"following\";") &&
    has(TB, "tab.id === \"tabForYou\" ? \"foryou\""));
  check("D5. the boards reuse the suggested people list (GET /api/home/suggestions, personRow) and the people icon",
    has(TB, "call(\"GET\", \"/api/home/suggestions\").then(function (r) {\n      var el = $(listId);") && has(TB, "personRow(p, line([p.category, p.area]))") && has(TB, "svg(ICON.people, 30)"));
  check("D6. the feed: full-screen cards (the board Feed) from /api/feed/foryou; FYEnd as a last slide in place of the line",
    has(TB, "window.BFFeed.mount($(\"homeForYouFeed\"), { full: true, foryou: true,") && has(FD, "(opts.foryou === true ? call(\"GET\", \"/api/feed/foryou\" + page) :") &&
    has(FD, "if (state.done && state.count && typeof opts.onEnd === \"function\")"));
  check("D7. Following and Local read as before (local option and the line unchanged when no onEnd is given)",
    has(FD, "opts.local === true ? call(\"GET\", \"/api/feed/local\" + page) : call(\"GET\", \"/api/feed/following\" + page)") &&
    has(FD, "          sentinel.textContent = state.count ? (opts.endText || \"You are all caught up.\") : \"\";"));
  finish();
})().catch(e => { console.log("CRASH " + (e && e.stack || e)); process.exit(1); });
