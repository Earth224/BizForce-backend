"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   SL 2026-12-26: SIGNAL LIFT (migration 242). BEFORE: none.

   A paid member's public post that real people engage with is taken beyond the app: its own public page is put in front of
   Google and Bing, and, when the member asks, it is cross-posted to their other accounts with a link back.

   THE SCORE. likes x1 + comments x3 + saves x4 + shares x5, one of each action per person, and only OTHER people. Never
   counted: the post's owner; an account linked to the owner (their referral line, a shared address, a shared browser);
   an account younger than 7 days; a banned or paused account; a test account; a deleted one. The line is 100.

   THE SWITCHES. signal_lift_settings, one row per member, off until they turn it on. A post that crosses the line is
   written to post_lifts once. Master on: it is lifted. Master off: one in-app notice, once per post.

   A LIFT reuses what is already there: the post's page /p/<id> (lib/postPage.js), the posts sitemap, robots.txt and the
   IndexNow queue (lib/indexNow.js). While a lifted post is down (the member turned it off, or it may no longer be shown)
   its page is noindex and out of the sitemap (takenDown, read by lib/posts.js indexablePost). The post's own "Show in
   Google", when a member turned it off, is respected: it is never put back by a lift.

   CROSS-POSTING goes through the existing posting paths only (deps.filers): each platform's own rules, screens and
   approval stand. A post is offered to a platform once, and only within a day of being lifted.

   NOTHING HERE RUNS unless ENABLE_SIGNAL_LIFT is exactly "true" and migration 242 is applied. No address, sign-in or
   browser detail is ever returned or logged.

   deps: { sb, env, now() -> iso, tierOf(id), isTest(id), ownerPublic(id), indexability(id), connections(id), authorOf(id),
           membersPanel(), indexNow (lib/indexNow.js createQueue), filers, payoutConnected(id), resetSitemap(), log }
   ══════════════════════════════════════════════════════════════════════════ */
const PP = require("./postPage");
const PUB = require("./publicPages");
const IX = require("./indexNow");
const { SCROLLBARS } = require("./scrollbars");
const { isTestAccount } = require("./testAccounts");

const SETTINGS = "signal_lift_settings", LIFTS = "post_lifts";
const JOB_NAME = "signal_lift";
const WEIGHTS = { likes: 1, saves: 4, shares: 5, comments: 3 };
const LINE = 100;
const YOUNG_MS = 7 * 86400000, WINDOW_MS = 7 * 86400000, CROSS_WINDOW_MS = 86400000;
const PLATFORMS = ["instagram", "tiktok", "youtube", "facebook", "bluesky", "mastodon"];
const SWITCHES = ["master", "web", "shop", "live", "cross"];
const DEFAULTS = { master: false, web: true, shop: true, live: true, cross: false, cross_platforms: [] };
const LINE_STEPS = 10, LINE_MAX = 2000;
const PAGE = 1000, IN_CHUNK = 150;
/* price_usd was free text for whole dollars until listings became BizCash only (LR-4B); a row from before the dollar switch
   (migration 213) is never published as a dollar price. */
const DOLLARS_SINCE = "2026-11-30T00:00:00.000Z";
const FEED_PATH = "/shopping-feed.xml", FEED_MAX = 5000;
const POST_COLUMNS = "id, author_id, kind, body, status, audience, search_visible, seo_title, seo_description, published_at, created_at, like_count, save_count, share_count, comment_count, video_provider, video_provider_id";
const LIFT_COLUMNS = "post_id, user_id, score, crossed_at, lifted_at, unlifted_at, indexnow_at, crossposts, updated_at";
const SETTINGS_LINK = "/settings.html#signal-lift";
const NOTICE = {
  qualifies: { type: "signal_lift_qualifies", title: "This post qualifies for Signal Lift.", message: "Turn Signal Lift on to take it to Google, Bing and your other platforms.", link: SETTINGS_LINK },
  lifted: { type: "signal_lift_lifted", title: "Your post was lifted." }
};
const MESSAGES = {
  notYours: "That post is not here.",
  type: "Each Signal Lift switch is on or off.",
  platforms: "Choose from Instagram, TikTok, YouTube, Facebook, Bluesky and Mastodon.",
  pending: "Signal Lift is not ready yet. Nothing was saved.",
  empty: "Send at least one Signal Lift setting."
};
const SKIP = {
  not_connected: "This account is not connected.",
  reconnect: "This account needs reconnecting.",
  tiktok: "TikTok takes a video from Your videos, and asks you to choose who can see each post. Post it from the Social Agent.",
  youtube: "YouTube takes a video from Your videos. Post it from the Social Agent.",
  instagram: "Instagram takes JPEG photos, or a video from Your videos.",
  facebook_video: "Facebook takes a video from Your videos. Post it from the Social Agent."
};

function enabled(env) { return !!env && env.ENABLE_SIGNAL_LIFT === "true"; }
function missing(err) { return !!err && (/^(PGRST205|42P01|PGRST204|42703)$/.test(String(err.code || "")) || /does not exist|Could not find the/i.test(String(err.message || ""))); }
function isUuid(v) { return PP.isPostId(v); }
function nowOf(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function chunks(list, n) { const out = []; for (let i = 0; i < list.length; i += n) out.push(list.slice(i, i + n)); return out; }
function warn(deps, m) { ((deps.log && deps.log.warn) || console.warn)("[signalLift] " + m); }

/* Every row of a query, a page at a time. make() builds it afresh for each page. */
async function allRows(make) {
  const out = [];
  for (let from = 0; ; from += PAGE) {
    const r = await make().range(from, from + PAGE - 1);
    if (r.error) throw r.error;
    (r.data || []).forEach(x => out.push(x));
    if ((r.data || []).length < PAGE) return out;
  }
}
/* The rows of ids, in chunks. soft: a table that is not there yet reads as no rows. */
async function rowsFor(deps, table, cols, col, ids, soft, tie) {
  const out = [];
  for (const part of chunks(ids, IN_CHUNK)) {
    try { (await allRows(() => { const q = deps.sb.from(table).select(cols).in(col, part).order(col, { ascending: true }); return tie ? q.order(tie, { ascending: true }) : q; })).forEach(r => out.push(r)); }
    catch (e) { if (soft && missing(e)) return []; throw e; }
  }
  return out;
}

/* ── the settings ── */
function settingsFrom(row) {
  const s = Object.assign({}, DEFAULTS, { cross_platforms: [] });
  if (row) { SWITCHES.forEach(k => { if (typeof row[k] === "boolean") s[k] = row[k]; }); if (Array.isArray(row.cross_platforms)) s.cross_platforms = row.cross_platforms.filter(p => PLATFORMS.indexOf(p) !== -1); }
  return s;
}
const SETTING_COLUMNS = "user_id, master, web, shop, live, cross, cross_platforms, updated_at";
/* { ready, settings }: ready is false while migration 242 is not applied. */
async function readSettings(deps, userId) {
  const r = await deps.sb.from(SETTINGS).select(SETTING_COLUMNS).eq("user_id", userId).maybeSingle();
  if (r.error) { if (missing(r.error)) return { ready: false, settings: settingsFrom(null) }; throw r.error; }
  return { ready: true, settings: settingsFrom(r.data) };
}
async function settingsOf(deps, userIds) {
  const out = {};
  (await rowsFor(deps, SETTINGS, SETTING_COLUMNS, "user_id", userIds)).forEach(r => { out[r.user_id] = settingsFrom(r); });
  return id => out[id] || settingsFrom(null);
}

/* Which of ids moderation hid or removed. Unlike lib/safety.js hiddenAmong, a read that fails throws: nothing is lifted on a guess. */
async function hiddenIds(deps, type, ids) {
  return new Set((await rowsFor(deps, "moderation_queue", "id, object_type, object_id, state", "object_id", ids, false, "id"))
    .filter(r => r.object_type === type && (r.state === "hidden" || r.state === "removed")).map(r => r.object_id));
}

/* ── who counts ── */
/* The owner's referral line: who invited them, up to the top, and everyone invited down from them. */
async function referralLine(deps, ownerId) {
  const line = new Set();
  try {
    let up = ownerId;
    for (let i = 0; i < LINE_STEPS; i++) {
      const r = await deps.sb.from("referrals").select("referrer_id, invitee_id").eq("invitee_id", up).maybeSingle();
      if (r.error) throw r.error;
      if (!r.data || !r.data.referrer_id || line.has(r.data.referrer_id) || r.data.referrer_id === ownerId) break;
      up = r.data.referrer_id; line.add(up);
    }
    let level = [ownerId];
    for (let j = 0; j < LINE_STEPS && level.length && line.size < LINE_MAX; j++) {
      const rows = await rowsFor(deps, "referrals", "referrer_id, invitee_id", "referrer_id", level, false, "invitee_id");
      level = rows.map(x => x.invitee_id).filter(id => id && id !== ownerId && !line.has(id));
      level.forEach(id => line.add(id));
    }
  } catch (e) { if (!missing(e)) throw e; }   // migration 239 is not applied: no referrals to read
  return line;
}
function addressSets(users, sessions, pushes) {
  const ips = {}, devices = {};
  const add = (map, id, v) => { const s = typeof v === "string" ? v.trim() : ""; if (s) (map[id] = map[id] || new Set()).add(s); };
  users.forEach(u => { add(ips, u.id, u.signup_ip); add(ips, u.id, u.last_login_ip); });
  sessions.forEach(s => add(ips, s.user_id, s.ip));
  pushes.forEach(p => add(devices, p.user_id, p.endpoint));
  return { ips, devices };
}
function share(a, b) { if (!a || !b) return false; for (const v of a) if (b.has(v)) return true; return false; }

/* id -> why it does not count, for each of ids that does not. Everyone else is a real person. */
async function notCounted(deps, ownerId, ids) {
  const out = new Map();
  if (!ids.length) return out;
  const all = [ownerId].concat(ids);
  const users = await rowsFor(deps, "users", "id, email, role, banned_at, created_at, signup_ip, last_login_ip", "id", all);
  const sessions = await rowsFor(deps, "auth_sessions", "id, user_id, ip", "user_id", all, true, "id");
  const pushes = await rowsFor(deps, "push_subscriptions", "id, user_id, endpoint", "user_id", all, true, "id");
  const pauses = await rowsFor(deps, "safety_pauses", "user_id, lifted_at", "user_id", ids, true);
  const line = await referralLine(deps, ownerId);
  const paused = new Set(pauses.filter(p => !p.lifted_at).map(p => p.user_id));
  const byId = {}; users.forEach(u => { byId[u.id] = u; });
  const { ips, devices } = addressSets(users, sessions, pushes);
  const nowMs = Date.parse(nowOf(deps));
  ids.forEach(id => {
    const u = byId[id];
    const test = !!u && isTestAccount(u);
    const why = !u || u.role === "deleted" ? "gone" : u.banned_at ? "banned" : paused.has(id) ? "paused" : test ? "test"
      : line.has(id) || share(ips[ownerId], ips[id]) || share(devices[ownerId], devices[id]) ? "linked"
      : !(nowMs - Date.parse(u.created_at) >= YOUNG_MS) ? "young" : null;
    if (why) out.set(id, why);
  });
  return out;
}

/* { score, counts, people, filtered: { likes, saves, shares, comments, total } } for one post. */
async function scoreOf(deps, post) {
  const of = (table, cols, order) => allRows(() => { let q = deps.sb.from(table).select(cols).eq("post_id", post.id); if (table === "post_comments") q = q.eq("status", "published"); order.forEach(c => { q = q.order(c, { ascending: true }); }); return q; });
  const acts = {
    likes: (await of("post_likes", "user_id", ["user_id"])).map(r => r.user_id),
    saves: (await of("post_saves", "user_id", ["user_id"])).map(r => r.user_id),
    shares: (await of("post_share_days", "user_id, day", ["user_id", "day"])).map(r => r.user_id),
    comments: (await of("post_comments", "id, author_id", ["id"])).map(r => r.author_id)
  };
  const who = {}; const everyone = new Set();
  Object.keys(acts).forEach(k => { who[k] = new Set(acts[k].filter(id => id && id !== post.author_id)); who[k].forEach(id => everyone.add(id)); });
  const out = await notCounted(deps, post.author_id, Array.from(everyone));
  const counts = {}, filtered = { total: 0 }; let score = 0;
  Object.keys(WEIGHTS).forEach(k => {
    const kept = Array.from(who[k]).filter(id => !out.has(id));
    counts[k] = kept.length; filtered[k] = who[k].size - kept.length; filtered.total += filtered[k];
    score += kept.length * WEIGHTS[k];
  });
  return { score, counts, people: everyone.size - out.size, filtered };
}

/* ── may this post be lifted? ── */
/* The account half: null when it may, else why not. cache: one answer per account per pass. */
async function accountRefusal(deps, userId, cache) {
  cache = cache || {};
  if (userId in cache) return cache[userId];
  let why = null;
  if (await deps.isTest(userId)) why = "test_account";
  else if ((await deps.ownerPublic(userId)) !== true) why = "not_public";   // banned, deleted, or hidden by moderation
  else {
    const p = await deps.sb.from("profiles").select("user_id, profile_visibility").eq("user_id", userId).maybeSingle();
    if (p.error) throw p.error;
    const v = p.data && p.data.profile_visibility;
    if (v && v !== "public") why = "private_account";
    else {
      const ps = await rowsFor(deps, "safety_pauses", "user_id, lifted_at", "user_id", [userId], true);
      if (ps.some(x => !x.lifted_at)) why = "paused";
      else if ((await deps.tierOf(userId)) !== "member") why = "not_paid";
    }
  }
  cache[userId] = why;
  return why;
}
async function refusalFor(deps, post, cache) {
  if (!post) return "gone";
  if (post.status !== "published") return post.status === "hidden" ? "hidden" : "not_published";
  if (post.audience !== "public") return "private_post";
  if ((await hiddenIds(deps, "post", [post.id])).has(post.id)) return "hidden";
  return accountRefusal(deps, post.author_id, cache);
}

/* ── telling Bing ── */
/* The addresses IndexNow really took. It sends each address once a UTC day; one already sent today waits for tomorrow's tick, unless
   it is in upNow: a page that is up and never came down was announced as it is, so today's notice counts. */
async function tellBing(deps, urls, upNow) {
  const told = new Set();
  if (!urls.length || !deps.indexNow || !IX.enabled(deps.env)) return told;
  const today = IX.dayOf(Date.parse(nowOf(deps)));
  const seen = await deps.sb.from("indexnow_sent").select("url, sent_on").in("url", urls);
  if (seen.error) { warn(deps, "indexnow_sent could not be read (" + (seen.error.code || "error") + "); Bing is told on a later tick."); return told; }
  const already = new Set((seen.data || []).filter(r => r.sent_on === today).map(r => r.url));
  urls.forEach(u => { if (already.has(u) && upNow.has(u)) told.add(u); });
  const fresh = urls.filter(u => !already.has(u));
  if (!fresh.length) return told;
  deps.indexNow.queue(fresh);
  let r = null;
  for (let i = 0; i < 3; i++) { r = await deps.indexNow.flush(); if (!deps.indexNow.pending().some(u => fresh.indexOf(u) !== -1)) break; }
  if (r && (r.status === 200 || r.status === 202)) fresh.forEach(u => told.add(u));
  return told;
}

/* ── the cross-post's text ── */
/* The post's words and the link back, within max as count() counts them. */
function composeText(body, url, max, count) {
  const words = String(body || "").trim();
  if (!words) return url;
  if (count(words + "\n\n" + url) <= max) return words + "\n\n" + url;
  const chars = Array.from(words);
  let lo = 0, hi = chars.length;
  while (lo < hi) { const mid = Math.ceil((lo + hi) / 2); if (count(chars.slice(0, mid).join("").trim() + "...\n\n" + url) <= max) lo = mid; else hi = mid - 1; }
  return lo ? chars.slice(0, lo).join("").trim() + "...\n\n" + url : url;
}
/* For the Bluesky and Mastodon executors: a proposal filed by a lift is held to the post as it is now. Throws when it may not go. */
async function verifySource(deps, ownerId, postId, text, max, count) {
  const post = isUuid(postId) ? await loadPost(deps, postId) : null;
  if (!post || post.author_id !== ownerId) throw new Error("the lifted post is missing or not this member's.");
  const why = await refusalFor(deps, post);
  if (why) throw new Error("the lifted post may no longer be shared (" + why + ").");
  const r = await deps.sb.from(LIFTS).select(LIFT_COLUMNS).eq("post_id", postId).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || !r.data.lifted_at) throw new Error("that post was not lifted.");
  if (composeText(post.body, PP.postUrl(post.id), max, count) !== text) throw new Error("the post changed after this was filed.");
  return true;
}
async function photoIds(deps, postId) {
  const r = await deps.sb.from("post_media").select("media_id, idx").eq("post_id", postId).order("idx", { ascending: true });
  if (r.error) throw r.error;
  return (r.data || []).map(x => x.media_id);
}
/* One platform, through its existing path: { state: posted | waiting | skipped | failed, reason }. Never throws. */
async function crossTo(deps, platform, post) {
  try {
    const url = PP.postUrl(post.id), video = post.kind === "video";
    if (platform === "tiktok") return { state: "skipped", reason: SKIP.tiktok };
    if (platform === "youtube") return { state: "skipped", reason: SKIP.youtube };
    const filer = deps.filers && deps.filers[platform];
    if (!filer) return { state: "skipped", reason: SKIP.not_connected };
    if (platform === "bluesky" || platform === "mastodon") return await filer({ userId: post.author_id, postId: post.id, compose: (max, count) => composeText(post.body, url, max, count) });
    const photos = await photoIds(deps, post.id);
    if (platform === "instagram" && (video || !photos.length)) return { state: "skipped", reason: SKIP.instagram };
    if (platform === "facebook" && video) return { state: "skipped", reason: SKIP.facebook_video };
    const max = platform === "instagram" ? 2200 : 5000;
    return await filer({ userId: post.author_id, photos, text: composeText(post.body, url, max, s => s.length) });
  } catch (e) {
    warn(deps, "cross-post to " + platform + " failed: " + ((e && e.message) || e));
    return { state: "failed", reason: "It could not be filed. Nothing was posted." };
  }
}

/* ── lifting and taking down ── */
async function loadPost(deps, id) {
  const r = await deps.sb.from("posts").select(POST_COLUMNS).eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function updateLift(deps, row, patch) {
  Object.assign(row, patch);
  const r = await deps.sb.from(LIFTS).update(Object.assign({ updated_at: nowOf(deps) }, patch)).eq("post_id", row.post_id);
  if (r.error) throw r.error;
}
async function notify(deps, userId, postId, n) {
  const r = await deps.sb.from("notifications").insert({ user_id: userId, type: n.type, title: n.title, message: n.message, link: n.link, read: false, object_type: "post", object_id: postId });
  if (r.error) warn(deps, "a notice could not be saved (" + (r.error.code || "error") + ").");
}
function liftedMessage(row, cross) {
  const up = !row.unlifted_at, posted = Object.keys(cross).filter(k => cross[k].state === "posted").length;
  let m = up ? "It now has its own public page, " + (row.indexnow_at ? "Bing has been told, and it is" : "and it is") + " in Google's sitemap." : "Its public page is not shown on Google or Bing, as your settings ask.";
  if (posted) m += " Cross-posted to " + posted + " account" + (posted === 1 ? "" : "s") + ".";
  return m;
}
/* Brings every lift row (of one member, or all) to what its settings and its post say now. opts: { userId, cross, notices }. */
async function reconcile(deps, opts) {
  opts = opts || {};
  const sum = { lifted: 0, down: 0, up: 0, told: 0, posted: 0, waiting: 0, skipped: 0, failed: 0 };
  const rows = await allRows(() => { let q = deps.sb.from(LIFTS).select(LIFT_COLUMNS); if (opts.userId) q = q.eq("user_id", opts.userId); return q.order("crossed_at", { ascending: true }).order("post_id", { ascending: true }); });
  if (!rows.length) return sum;
  const setting = await settingsOf(deps, Array.from(new Set(rows.map(r => r.user_id))));
  const posts = {}; (await rowsFor(deps, "posts", POST_COLUMNS, "id", rows.map(r => r.post_id))).forEach(p => { posts[p.id] = p; });
  const cache = {}, fresh = [], live = [];
  for (const row of rows) {
    try {
      const s = setting(row.user_id), post = posts[row.post_id], now = nowOf(deps);
      const ok = s.master && (await refusalFor(deps, post, cache)) === null;
      const show = ok && s.web && post.search_visible === true;
      if (!row.lifted_at) {
        if (!ok) continue;
        await updateLift(deps, row, { lifted_at: now, unlifted_at: show ? null : now });
        sum.lifted++; fresh.push(row);
      } else if (!row.unlifted_at && !show) { await updateLift(deps, row, { unlifted_at: now }); sum.down++; }
      else if (row.unlifted_at && show) { await updateLift(deps, row, { unlifted_at: null, indexnow_at: null }); sum.up++; }
      if (ok) live.push(row);
    } catch (e) { sum.failed++; warn(deps, "post " + row.post_id + ": " + ((e && e.message) || e)); }
  }
  if (sum.lifted || sum.down || sum.up) { if (deps.resetSitemap) deps.resetSitemap(); }
  // Bing: a page that went up and was not told, or went down since it was last told
  const due = rows.filter(r => r.lifted_at && (r.unlifted_at ? !r.indexnow_at || Date.parse(r.indexnow_at) < Date.parse(r.unlifted_at) : !r.indexnow_at));
  const told = await tellBing(deps, due.map(r => PP.postUrl(r.post_id)), new Set(fresh.filter(r => !r.unlifted_at).map(r => PP.postUrl(r.post_id))));
  for (const row of due) if (told.has(PP.postUrl(row.post_id))) { await updateLift(deps, row, { indexnow_at: nowOf(deps) }); sum.told++; }
  if (opts.cross) for (const row of live) {
    const s = setting(row.user_id);
    if (!s.cross || Date.parse(nowOf(deps)) - Date.parse(row.lifted_at) > CROSS_WINDOW_MS) continue;
    const done = Object.assign({}, row.crossposts || {});
    for (const platform of s.cross_platforms) {
      if (done[platform]) continue;
      // claimed before anything is filed, so a pass that stops half way never posts twice
      done[platform] = { state: "failed", reason: "It was started and did not finish. Nothing is retried.", at: nowOf(deps) };
      await updateLift(deps, row, { crossposts: Object.assign({}, done) });
      done[platform] = Object.assign(await crossTo(deps, platform, posts[row.post_id]), { at: nowOf(deps) });
      await updateLift(deps, row, { crossposts: Object.assign({}, done) });
      sum[done[platform].state]++;
    }
  }
  if (opts.notices) for (const row of fresh) await notify(deps, row.user_id, row.post_id, Object.assign({}, NOTICE.lifted, { message: liftedMessage(row, row.crossposts || {}), link: "/p/" + row.post_id }));
  return sum;
}

/* New crossings: public posts of the last 7 days by paid members, not yet in post_lifts. */
async function findCrossings(deps) {
  const since = new Date(Date.parse(nowOf(deps)) - WINDOW_MS).toISOString();
  const list = await allRows(() => deps.sb.from("posts").select(POST_COLUMNS).eq("status", "published").eq("audience", "public").gte("published_at", since).order("published_at", { ascending: false }).order("id", { ascending: true }));
  // the post's own counters hold every action, counted or not, so a post under the line there is under it here
  const near = list.filter(p => (p.like_count || 0) * WEIGHTS.likes + (p.save_count || 0) * WEIGHTS.saves + (p.share_count || 0) * WEIGHTS.shares + (p.comment_count || 0) * WEIGHTS.comments >= LINE);
  const have = new Set((await rowsFor(deps, LIFTS, "post_id", "post_id", near.map(p => p.id))).map(r => r.post_id));
  const sum = { looked: list.length, crossed: 0, told: 0, failed: 0 }, cache = {};
  const fresh = near.filter(p => !have.has(p.id));
  const setting = fresh.length ? await settingsOf(deps, Array.from(new Set(fresh.map(p => p.author_id)))) : null;
  for (const post of fresh) {
    try {
      if (await refusalFor(deps, post, cache)) continue;
      const s = await scoreOf(deps, post);
      if (s.score < LINE) continue;
      const now = nowOf(deps);
      const ins = await deps.sb.from(LIFTS).insert({ post_id: post.id, user_id: post.author_id, score: s.score, crossed_at: now, crossposts: {}, updated_at: now });
      if (ins.error) { if (ins.error.code === "23505") continue; throw ins.error; }
      sum.crossed++;
      if (!setting(post.author_id).master) { await notify(deps, post.author_id, post.id, NOTICE.qualifies); sum.told++; }
    } catch (e) { sum.failed++; warn(deps, "post " + post.id + ": " + ((e && e.message) || e)); }
  }
  return sum;
}

let running = false;
/* Every 15 minutes, claimed per quarter hour in job_runs. Never rejects. */
async function signalLiftTick(deps) {
  const say = deps.log || console;
  if (!enabled(deps.env)) return { skipped: "disabled" };
  if (running) return { skipped: "running" };
  running = true;
  try {
    const probe = await deps.sb.from(LIFTS).select("post_id").limit(1);
    if (probe.error) return { skipped: missing(probe.error) ? "pending" : "unreadable" };
    if (!(await require("./batch").claimQuarter({ supabase: deps.sb, jobName: JOB_NAME, now: new Date(nowOf(deps)), log: say }))) return { skipped: "claimed" };
    let summary, error = null;
    try {
      const crossings = await findCrossings(deps);
      summary = { crossings, lifts: await reconcile(deps, { cross: true, notices: true }) };
      if (crossings.failed) error = crossings.failed + " post(s) could not be scored";
    } catch (e) { error = (e && e.message) || String(e); summary = { error }; say.error("[signalLift] the pass failed: " + error); }
    const fin = await deps.sb.from("job_runs").update(Object.assign({ finished_at: nowOf(deps) }, error ? { last_error: String(error).slice(0, 2000) } : {})).eq("job_name", JOB_NAME);
    if (fin.error) say.error("[signalLift] the run could not be recorded: " + (fin.error.code || "error"));
    return summary;
  } catch (e) { say.error("[signalLift] tick error: " + ((e && e.message) || e)); return { error: (e && e.message) || String(e) }; }
  finally { running = false; }
}

/* ── the takedown, read by the page and the sitemap ── */
/* Which of these posts were lifted and are now down. None while the job is off or 242 is not applied. */
async function takenDownAmong(deps, ids) {
  if (!enabled(deps.env)) return new Set();
  return new Set((await rowsFor(deps, LIFTS, "post_id, unlifted_at", "post_id", ids, true)).filter(r => r.unlifted_at).map(r => r.post_id));
}

/* ── the member's routes ── */
async function connectedMap(deps, userId) {
  const c = (await deps.connections(userId)) || {};
  const m = await deps.sb.from("member_mastodon_connections").select("user_id, status").eq("user_id", userId).maybeSingle();
  if (m.error && !missing(m.error)) throw m.error;
  const out = {}; PLATFORMS.forEach(p => { out[p] = p === "mastodon" ? !!(m.data && m.data.status === "connected") : c[p] === true; });
  return out;
}
async function settingsBody(deps, userId, read) {
  const r = read || await readSettings(deps, userId);
  return Object.assign({ ready: r.ready, available: enabled(deps.env), paid: (await deps.tierOf(userId)) === "member", connected: await connectedMap(deps, userId) }, r.settings);
}
/* GET /api/signal-lift */
async function getSettings(deps, userId) { return { status: 200, body: await settingsBody(deps, userId) }; }
/* PUT /api/signal-lift: any of the five switches and cross_platforms. */
async function putSettings(deps, userId, raw) {
  const b = raw && typeof raw === "object" ? raw : {}, patch = {};
  for (const k of SWITCHES) if (b[k] !== undefined) { if (typeof b[k] !== "boolean") return { status: 400, body: { error: MESSAGES.type, field: k } }; patch[k] = b[k]; }
  if (b.cross_platforms !== undefined) {
    if (!Array.isArray(b.cross_platforms) || b.cross_platforms.some(p => PLATFORMS.indexOf(p) === -1)) return { status: 400, body: { error: MESSAGES.platforms, field: "cross_platforms" } };
    patch.cross_platforms = PLATFORMS.filter(p => b.cross_platforms.indexOf(p) !== -1);
  }
  if (!Object.keys(patch).length) return { status: 400, body: { error: MESSAGES.empty } };
  if ((await deps.tierOf(userId)) !== "member") return { status: 402, body: deps.membersPanel() };
  const cur = await readSettings(deps, userId);
  if (!cur.ready) return { status: 503, body: { error: MESSAGES.pending, reason: "pending" } };
  const next = Object.assign({}, cur.settings, patch);
  const w = await deps.sb.from(SETTINGS).upsert(Object.assign({ user_id: userId, updated_at: nowOf(deps) }, next), { onConflict: "user_id" });
  if (w.error) throw w.error;
  let moved = null;
  if (enabled(deps.env)) {
    try { moved = await reconcile(deps, { userId }); }
    catch (e) { warn(deps, "the settings were saved; the next tick applies them (" + ((e && e.message) || e) + ")."); }
  }
  return { status: 200, body: Object.assign(await settingsBody(deps, userId, { ready: true, settings: next }), { saved: true, lifted: moved ? moved.lifted : 0, told: moved ? moved.told : 0, down: moved ? moved.down : 0 }) };
}
function hostLabel(url) { return url.replace(/^https:\/\//, ""); }
/* GET /api/posts/:id/reach: the post's owner only. */
async function reach(deps, userId, postId) {
  const post = isUuid(postId) ? await loadPost(deps, postId) : null;
  if (!post || post.author_id !== userId || post.status === "removed") return { status: 404, body: { error: MESSAGES.notYours } };
  const s = await scoreOf(deps, post), set = await readSettings(deps, userId);
  let row = null;
  if (set.ready) { const r = await deps.sb.from(LIFTS).select(LIFT_COLUMNS).eq("post_id", postId).maybeSingle(); if (r.error) throw r.error; row = r.data; }
  const why = await refusalFor(deps, post), url = PP.postUrl(post.id);
  const lifted = !!(row && row.lifted_at && set.settings.master && why === null), up = lifted && !row.unlifted_at;
  const body = { ready: set.ready, available: enabled(deps.env), line: LINE, score: s.score, counts: s.counts, weights: WEIGHTS, people: s.people, filtered: s.filtered,
    crossed: !!row, lifted, why, master: set.settings.master, paid: (await deps.tierOf(userId)) === "member", results: null, steps: null, preview: null };
  if (deps.authorOf) {
    const cross = (row && row.crossposts) || {};
    body.steps = { page: { done: up, url: hostLabel(url), link: url }, bing: { done: !!(up && row.indexnow_at) }, google: { done: up },
      cross: { on: set.settings.cross, platforms: PLATFORMS.filter(p => cross[p]).map(p => ({ platform: p, state: cross[p].state, reason: cross[p].reason || null })) } };
    const shown = { body: post.body, author: { name: null } };
    shown.author = (await deps.authorOf(userId)) || shown.author;
    shown.video = post.kind === "video" ? {} : null;
    body.preview = { title: post.seo_title || PP.titleFor(shown), url: hostLabel(url), description: post.seo_description || PP.descriptionFor(shown) };
  }
  return { status: 200, body };
}

/* ── Lives ── */
/* Whether this host's Lives may carry the live broadcast data now: lifted member, "live" on, and everything an account needs. */
async function hostLifted(deps, hostId) {
  const s = await readSettings(deps, hostId);
  if (!s.ready || !s.settings.master || !s.settings.live) return false;
  const r = await deps.sb.from(LIFTS).select("post_id, lifted_at").eq("user_id", hostId).not("lifted_at", "is", null).limit(1);
  if (r.error) throw r.error;
  return !!(r.data || []).length && (await accountRefusal(deps, hostId)) === null;
}
const LIVE_COLUMNS = "id, host_id, title, audience, state, started_at, t0, ended_at, cover_url";
/* { state: "live", ... } | { state: "ended" } | null (404). */
async function livePage(deps, id) {
  if (!enabled(deps.env) || !isUuid(id)) return null;
  const r = await deps.sb.from("live_streams").select(LIVE_COLUMNS).eq("id", id).maybeSingle();
  if (r.error) { if (missing(r.error)) return null; throw r.error; }
  const s = r.data;
  if (!s || s.audience !== "public" || (await hiddenIds(deps, "live", [s.id])).has(s.id) || !(await hostLifted(deps, s.host_id))) return null;
  if (s.state !== "live" || !s.t0) return { state: "ended" };
  const host = (await deps.authorOf(s.host_id)) || {};
  return { state: "live", id: s.id, title: s.title, started_at: s.t0, cover_url: s.cover_url, host };
}
function liveUrl(id) { return PUB.SITE + "/live/" + id; }
function liveData(v) {
  const name = v.title || (v.host.name || "A member") + " is live on BizForce", image = PUB.httpsUrl(v.cover_url) || PUB.httpsUrl(v.host.avatar_url) || PUB.DEFAULT_IMAGE;
  return { "@context": "https://schema.org", "@type": "VideoObject", name, description: "A Live by " + (v.host.name || "a member") + " on BizForce.", thumbnailUrl: [image], uploadDate: v.started_at, url: liveUrl(v.id),
    publication: { "@type": "BroadcastEvent", name, isLiveBroadcast: true, startDate: v.started_at } };
}
function renderLivePage(v) {
  const on = !!v && v.state === "live", esc = PUB_ESC, data = on ? liveData(v) : null;
  const title = on ? data.name : v ? "This Live has ended" : "No Live found";
  const desc = on ? data.description : v ? "This Live on BizForce has ended." : "There is no Live at this link.";
  const url = on ? liveUrl(v.id) : PUB.SITE + "/";
  return ['<!DOCTYPE html>', '<html lang="en" data-bf-page="live">', '<head>', '  <meta charset="UTF-8"/>', '  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>',
    '  <title>' + esc(title) + ' | BizForce</title>', '  <meta name="description" content="' + esc(desc) + '"/>', '  <meta name="robots" content="' + (on ? "index, follow" : "noindex") + '"/>',
    '  <link rel="canonical" href="' + esc(url) + '"/>', '  <meta property="og:type" content="video.other"/>', '  <meta property="og:title" content="' + esc(title) + '"/>', '  <meta property="og:description" content="' + esc(desc) + '"/>',
    '  <meta property="og:url" content="' + esc(url) + '"/>', '  <meta property="og:image" content="' + esc(on ? data.thumbnailUrl[0] : PUB.DEFAULT_IMAGE) + '"/>', '  <link rel="icon" href="/icons/favicon-32.png"/>',
    on ? '  <script type="application/ld+json">' + PUB.jsonLd(data) + '</script>' : "",
    '  <style>*{box-sizing:border-box}body{margin:0;background:#070b18;color:#e8e8ff;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Arial,sans-serif}main{max-width:600px;margin:0 auto;padding:24px 16px 48px}',
    '    h1{font-size:1.3rem;overflow-wrap:anywhere}img{display:block;width:100%;max-height:520px;object-fit:cover;border-radius:12px}a{color:#9ec5ff}.lv-tag{display:inline-block;padding:3px 9px;border-radius:12px;background:#e11d48;color:#fff;font-weight:700;font-size:12px}',
    '    .lv-btn{display:inline-flex;align-items:center;min-height:44px;padding:0 18px;border-radius:12px;background:#2b3a8f;border:1px solid #4a5ab8;color:#e8e8ff;font-weight:600;text-decoration:none}',
    '    @media (max-width: 760px){.bf-legal-footer a{display:inline-flex;align-items:center;justify-content:center;min-width:44px;min-height:44px}}</style>',
    '<style id="bf-scrollbars">', SCROLLBARS, '</style>', '</head>', '<body>', '<main id="livePage" data-state="' + (on ? "live" : v ? "ended" : "none") + '">',
    on ? '  <img src="' + esc(data.thumbnailUrl[0]) + '" alt=""/>\n  <p><span class="lv-tag">LIVE</span></p>' : "", '  <h1>' + esc(title) + '</h1>',
    on ? '  <p>' + (v.host.username ? '<a href="/@' + esc(v.host.username) + '">' + esc(v.host.name || "A member") + '</a>' : esc(v.host.name || "A member")) + ' on BizForce</p>\n  <p><a class="lv-btn" href="/home.html?live=' + esc(v.id) + '">Watch on BizForce</a></p>\n  <p>Watching needs a free BizForce account.</p>' : '  <p>' + esc(desc) + '</p>\n  <p><a href="/">BizForce AI</a></p>',
    '</main>', '<footer class="bf-legal-footer" data-bf-legal-footer></footer>', '<script src="/scripts/bf-legal-footer.js"></script>', '</body>', '</html>', ''].filter(l => l !== "" ).join("\n") + "\n";
}
const PUB_ESC = require("./supportLinks").escapeHtml;
/* The Live pages that carry the data now, for the sitemap. */
async function liveUrls(deps) {
  if (!enabled(deps.env)) return [];
  const r = await deps.sb.from("live_streams").select(LIVE_COLUMNS).eq("state", "live").eq("audience", "public").limit(500);
  if (r.error) { if (missing(r.error)) return []; throw r.error; }
  const out = [];
  for (const s of r.data || []) { const v = await livePage(deps, s.id); if (v && v.state === "live") out.push({ loc: liveUrl(s.id), lastmod: s.t0 }); }
  return out;
}

/* ── the Google Shopping feed ── */
/* The free-listings product feed: listings with a real dollar price only. BizCash and Hybrid listings are left out. */
async function shopItems(deps) {
  if (!enabled(deps.env) || !require("./offerListing").dollarsEnabled(deps.env)) return [];
  let on;
  try { on = await allRows(() => deps.sb.from(SETTINGS).select("user_id, master, shop").eq("master", true).eq("shop", true).order("user_id", { ascending: true })); }
  catch (e) { if (missing(e)) return []; throw e; }
  const out = [];
  for (const s of on) {
    if (out.length >= FEED_MAX) break;
    if ((await accountRefusal(deps, s.user_id)) !== null || !(await deps.indexability(s.user_id)).indexable || (await deps.payoutConnected(s.user_id)) !== true) continue;
    const r = await deps.sb.from("marketplace_listings").select("id, slug, title, description, media, price_usd, stock, listing_kind, status, seller_id, created_at, paused_for_debt").eq("seller_id", s.user_id).eq("status", "active").gte("created_at", DOLLARS_SINCE).limit(500);
    if (r.error) throw r.error;
    const list = (r.data || []).filter(l => l.listing_kind !== "service" && l.paused_for_debt !== true && Number.isInteger(l.price_usd) && l.price_usd > 0 && PUB.firstPhoto(l.media));
    const hidden = await hiddenIds(deps, "listing", list.map(l => l.id));
    const seller = (await deps.authorOf(s.user_id)) || {};
    for (const l of list) {
      if (hidden.has(l.id) || out.length >= FEED_MAX) continue;
      const rv = await deps.sb.rpc("review_summary", { p_listing: l.id, p_seller: null });
      if (rv.error) throw rv.error;
      const sm = (Array.isArray(rv.data) ? rv.data[0] : rv.data) || {}, n = Number(sm.review_count) || 0;
      out.push({ id: l.id, title: PUB.cut(l.title, 150), description: PUB.cut(l.description || l.title, 4900), link: PUB.listingUrl(l), image: PUB.firstPhoto(l.media),
        price: (l.price_usd / 100).toFixed(2) + " USD", stock: l.stock === null || l.stock === undefined ? null : Number(l.stock), brand: PUB.cut(seller.name || "BizForce member", 70), stars: n ? Number(sm.average_stars) : null, reviews: n });
    }
  }
  return out;
}
function shopXml(items) {
  const e = PUB_ESC, row = (k, v) => "      <" + k + ">" + e(String(v)) + "</" + k + ">\n";
  return '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:g="http://base.google.com/ns/1.0" xmlns:bf="https://bizforceai.net/ns/feed">\n  <channel>\n    <title>BizForce Market</title>\n    <link>' + PUB.SITE + '</link>\n    <description>Members\' products on the BizForce Market, priced in US dollars.</description>\n' +
    items.map(i => "    <item>\n" + row("g:id", i.id) + row("g:title", i.title) + row("g:description", i.description) + row("g:link", i.link) + row("g:image_link", i.image) + row("g:price", i.price) +
      row("g:availability", i.stock === 0 ? "out_of_stock" : "in_stock") + (i.stock === null ? "" : row("g:quantity", i.stock)) + row("g:brand", i.brand) + row("g:identifier_exists", "no") +
      (i.stars === null ? "" : row("bf:star_rating", i.stars.toFixed(1)) + row("bf:review_count", i.reviews)) + "    </item>\n").join("") + "  </channel>\n</rss>\n";
}

module.exports = { SETTINGS, LIFTS, JOB_NAME, WEIGHTS, LINE, PLATFORMS, SWITCHES, DEFAULTS, NOTICE, MESSAGES, SKIP, FEED_PATH, SETTINGS_LINK, DOLLARS_SINCE,
  enabled, missing, scoreOf, notCounted, refusalFor, composeText, verifySource, reconcile, findCrossings, signalLiftTick, takenDownAmong,
  getSettings, putSettings, reach, livePage, liveUrl, renderLivePage, liveUrls, shopItems, shopXml };
