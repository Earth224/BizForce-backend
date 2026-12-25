/* ══════════════════════════════════════════════════════════════════════════
   lib/insideBuyers.js — BUYERS INSIDE BIZFORCE (SD, Dec 24 2026; migration 239c).
   NAMED (Dec 24 2026, SD). BEFORE: Lead Radar's BizForce Needs found public need posts by category only; Market searches
   were not recorded anywhere, and saves of a member's listings were not counted for them.

   THREE THINGS, EACH FOR ONE MEMBER, NEVER ACROSS MEMBERS' PRIVATE DATA.
   (a) PUBLIC feed posts from other accounts that ask for something the member offers (their Lead Radar Fingerprint words,
       which are built from their business profile and listings), last 7 days, become member_leads rows source "bizforce"
       linking to the public post: the same rows, the same unique key and the same treatment Lead Radar gives its own
       BizForce Needs leads (no model score: Lead Radar scores Bluesky and Threads only, so there is no model call here),
       under Lead Radar's own daily cap (LEAD_RADAR_DAILY_SCORE_CAP, scoreCap) counted over the member's BizForce leads
       of the day. Never the member's own posts, never a blocked account either way, never a Not for me word.
   (b) Market searches from other accounts, last 7 days, that hold one of the member's words: a COUNT of searchers only.
   (c) Saves of the member's own listings by other accounts, last 30 days, with no order for that listing: a COUNT only.
   Who searched, what else they searched and who saved are never returned. The search log is written server-side only
   (logSearch), from GET /api/search and GET /api/marketplace/listings, and is never shown.

   The daily pass (06:15 America/Los_Angeles) is OFF unless ENABLE_INSIDE_BUYERS is exactly "true", and is claimed in
   job_runs as daily_inside_buyers. GET /api/inside-buyers answers available false while the switch is off.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";

const MONEY = require("./moneyNow");
const RADAR = require("./memberRadar");
const FP = require("./leadFingerprint");

const JOB_NAME = "daily_inside_buyers";
const SEARCHES_TABLE = "market_searches";
const POSTS_DAYS = 7;
const SEARCH_DAYS = 7;
const SAVES_DAYS = 30;
const SHOWN_POSTS = 3;
const QUERY_MAX = 120;
const SCAN = 2000;
const DAY = 86400000;
const TEXT_MAX = 2000;
/* A public post that is not marked as a need still asks for something when it says so in these words. */
const NEED_WORDS = /(^|[^a-z])(looking for|in search of|i need|we need|need a|need an|need some|anyone know|anyone recommend|can anyone recommend|recommend a|where can i (buy|find|get)|want to buy)([^a-z]|$)/i;
const MISSING = /42P01|PGRST205|does not exist|Could not find the table/i;

function clip(t, max) { return Array.from(String(t == null ? "" : t)).slice(0, max || TEXT_MAX).join(""); }
function asksForSomething(post) { return !!post && (post.intent === "need" || NEED_WORDS.test(String(post.body || ""))); }
function startOfDayIso(nowMs) { return MONEY.dayIn(new Date(nowMs)) + "T00:00:00Z"; }

/* ── the search log ───────────────────────────────────────────────────────── */
/* Records one Market search: the text (at most 120 characters) and the searcher. Never throws, never waits on anyone:
   a missing table (239 not applied) or any error writes nothing.
   SE 2026-12-24: opts.signedOut true (POST /api/market-searches, the Market box signed out) writes the search with no user
   (user_id null, which 239c allows); searchCount counts members, so these are kept and never counted. BEFORE: a search
   with no user wrote nothing. */
function logSearch(sb, userId, q, opts) {
  try {
    var query = clip(String(q == null ? "" : q).replace(/\s+/g, " ").trim(), QUERY_MAX);
    var signedOut = !userId && !!(opts && opts.signedOut === true);
    if (!sb || (!userId && !signedOut) || query.length < 2) return Promise.resolve(false);
    return Promise.resolve(sb.from(SEARCHES_TABLE).insert({ user_id: userId || null, query: query }))
      .then(function (r) { return !(r && r.error); }, function () { return false; });
  } catch (e) {
    return Promise.resolve(false);
  }
}
/* The searches the two routes log: a search text on the first page of All or Listings. */
function shouldLogSearch(route, query) {
  var q = String((query && query.q) || "").trim();
  if (q.length < 2 || (query && query.cursor)) return false;
  if (route === "listings") return true;
  var scope = String((query && query.scope) || "all");
  return route === "search" && (scope === "all" || scope === "listings");
}

/* ── (a) public need posts as leads ───────────────────────────────────────── */
async function capturePosts(deps, members, nowMs) {
  var sb = deps.sb;
  var on = members.filter(function (m) { return m.fp.sources.bizforce && m.fp.keywords.length; });
  if (!on.length) return { members: 0, captured: 0 };
  var since = new Date(nowMs - POSTS_DAYS * DAY).toISOString();
  var r = await sb.from("posts").select("id, author_id, body, intent, category, need_place, published_at")
    .eq("status", "published").eq("audience", "public").gt("published_at", since).order("published_at", { ascending: false }).limit(SCAN);
  if (r.error) throw r.error;
  var posts = (r.data || []).filter(asksForSomething);
  if (!posts.length) return { members: on.length, captured: 0 };
  var authors = posts.map(function (p) { return p.author_id; }).filter(function (v, i, a) { return v && a.indexOf(v) === i; });
  var b = await sb.from("member_blocks").select("blocker_id, blocked_id").in("blocker_id", authors.concat(on.map(function (m) { return m.user_id; }))).limit(5000);
  if (b.error) throw b.error;
  var blocked = new Set((b.data || []).map(function (x) { return x.blocker_id + ">" + x.blocked_id; }));
  var cap = RADAR.scoreCap(deps.env && deps.env.LEAD_RADAR_DAILY_SCORE_CAP);
  var dayStart = startOfDayIso(nowMs);
  var captured = 0;
  for (var i = 0; i < on.length; i++) {
    var m = on[i];
    var today = await sb.from("member_leads").select("id").eq("user_id", m.user_id).eq("source", "bizforce").gt("created_at", dayStart).limit(cap + 1);
    if (today.error) throw today.error;
    var room = cap - (today.data || []).length;
    if (room < 1) continue;
    var rows = [];
    for (var j = 0; j < posts.length && rows.length < room; j++) {
      var p = posts[j];
      if (!p.author_id || p.author_id === m.user_id) continue;
      if (blocked.has(m.user_id + ">" + p.author_id) || blocked.has(p.author_id + ">" + m.user_id)) continue;
      if (RADAR.hitsNotForMe(p.body, m.fp.not_for_me)) continue;
      var word = RADAR.matchKeyword(p.body, m.fp.keywords);
      if (!word) continue;
      rows.push({
        user_id: m.user_id, source: "bizforce", external_id: p.id, url: "/home.html?post=" + p.id,
        author_handle: "A member", author_place: p.need_place ? clip(p.need_place, 120) : null,
        text: clip(p.body), posted_at: p.published_at, matched_keyword: clip(word, 200),
        match_reason: clip("Asked on the BizForce feed: " + word, 200),
        score: null, scored_at: new Date(nowMs).toISOString(), outreach_safe: null, reply_invited: null, status: "new"
      });
    }
    if (!rows.length) continue;
    var w = await sb.from("member_leads").upsert(rows, { onConflict: "user_id,source,external_id", ignoreDuplicates: true }).select("id");
    if (w.error) throw w.error;
    captured += (w.data || []).length;
  }
  return { members: on.length, captured: captured };
}

async function runInsideBuyersPass(deps) {
  var nowMs = deps.now ? new Date(deps.now).getTime() : Date.now();
  var members = await RADAR.activeMembers(deps);
  return capturePosts(deps, members, nowMs);
}

var insideRunning = false;
async function insideBuyersTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (env.ENABLE_INSIDE_BUYERS !== "true") return { skipped: "disabled" };
  if (insideRunning) { say.log("[InsideBuyers] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  insideRunning = true;
  try {
    var day = MONEY.dayIn(deps.now || new Date());
    var claimed = await MONEY.claimJobDay({ supabase: deps.sb, jobName: JOB_NAME, day: day, nowIso: deps.nowIso, log: say });
    if (!claimed) { say.log("[InsideBuyers] Tick skipped — " + JOB_NAME + " already claimed for " + day); return { skipped: "claimed" }; }
    try {
      var summary = await runInsideBuyersPass(deps);
      await MONEY.finishJobRun({ supabase: deps.sb, jobName: JOB_NAME, nowIso: deps.nowIso, log: say });
      return summary;
    } catch (passErr) {
      var message = passErr && (passErr.message || String(passErr));
      say.error("[InsideBuyers] Pass error:", message);
      await MONEY.finishJobRun({ supabase: deps.sb, jobName: JOB_NAME, errorMessage: message, nowIso: deps.nowIso, log: say });
      return { error: message };
    }
  } catch (err) {
    say.error("[InsideBuyers] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    insideRunning = false;
  }
}

/* ── GET /api/inside-buyers ───────────────────────────────────────────────── */
/* (b) How many OTHER members searched the Market for one of the member's words in 7 days, and the word most searched.
   The word is the member's own; the searchers and their search text never leave this function. */
async function searchCount(sb, userId, keywords, nowMs) {
  if (!keywords.length) return { count: 0, word: null };
  var since = new Date(nowMs - SEARCH_DAYS * DAY).toISOString();
  var r = await sb.from(SEARCHES_TABLE).select("user_id, query").gt("created_at", since).order("created_at", { ascending: false }).limit(SCAN * 5);
  if (r.error) throw r.error;
  var searchers = new Set(), byWord = {};
  (r.data || []).forEach(function (s) {
    if (!s || !s.user_id || s.user_id === userId) return;
    var w = RADAR.matchKeyword(s.query, keywords);
    if (!w) return;
    searchers.add(s.user_id);
    (byWord[w] = byWord[w] || new Set()).add(s.user_id);
  });
  var word = null, most = 0;
  Object.keys(byWord).forEach(function (w) { if (byWord[w].size > most) { most = byWord[w].size; word = w; } });
  return { count: searchers.size, word: word };
}
/* (c) How many OTHER members saved one of the member's own listings in 30 days and have no order for it; the listing
   most saved that way (the member's own title). The savers never leave this function. */
async function savesNotBought(sb, userId, nowMs) {
  var l = await sb.from("marketplace_listings").select("id, title").eq("seller_id", userId).limit(SCAN);
  if (l.error) throw l.error;
  var listings = l.data || [];
  if (!listings.length) return { count: 0, listing: null };
  var ids = listings.map(function (x) { return x.id; });
  var since = new Date(nowMs - SAVES_DAYS * DAY).toISOString();
  var s = await sb.from("listing_saves").select("listing_id, user_id").in("listing_id", ids).gt("created_at", since).limit(SCAN * 5);
  if (s.error) throw s.error;
  var saves = (s.data || []).filter(function (x) { return x && x.user_id && x.user_id !== userId; });
  if (!saves.length) return { count: 0, listing: null };
  var o = await sb.from("marketplace_orders").select("listing_id, buyer_id, status").in("listing_id", ids).limit(SCAN * 5);
  if (o.error) throw o.error;
  var bought = new Set((o.data || []).filter(function (x) { return x && !/cancel|refund|void/i.test(String(x.status || "")); })
    .map(function (x) { return x.listing_id + ">" + x.buyer_id; }));
  var savers = new Set(), byListing = {};
  saves.forEach(function (x) {
    if (bought.has(x.listing_id + ">" + x.user_id)) return;
    savers.add(x.user_id);
    (byListing[x.listing_id] = byListing[x.listing_id] || new Set()).add(x.user_id);
  });
  var top = null, most = 0;
  Object.keys(byListing).forEach(function (id) { if (byListing[id].size > most) { most = byListing[id].size; top = id; } });
  var title = null;
  listings.forEach(function (x) { if (x.id === top) title = clip(x.title, 120); });
  return { count: savers.size, listing: title, listing_count: most };
}
async function shownPosts(sb, userId, nowMs) {
  var since = new Date(nowMs - POSTS_DAYS * DAY).toISOString();
  var r = await sb.from("member_leads").select("id, text, posted_at, status").eq("user_id", userId).eq("source", "bizforce")
    .neq("status", "dismissed").gt("posted_at", since).order("posted_at", { ascending: false }).limit(SHOWN_POSTS);
  if (r.error) throw r.error;
  return (r.data || []).map(function (x) { return { text: clip(x.text, 300), source: "BizForce feed", time: x.posted_at, lead_id: x.id }; });
}
async function forMember({ sb, userId, env, now }) {
  if (!env || env.ENABLE_INSIDE_BUYERS !== "true") return { available: false };
  var nowMs = now ? new Date(now).getTime() : Date.now();
  var f = await sb.from("lead_fingerprints").select("*").eq("user_id", userId).maybeSingle();
  if (f.error) throw f.error;
  var fp = FP.shape(f.data);
  var searches;
  try {
    searches = await searchCount(sb, userId, fp.keywords, nowMs);
  } catch (e) {
    if (!MISSING.test(String((e && e.code) || "") + " " + String((e && e.message) || ""))) throw e;
    return { available: false };
  }
  var saves = await savesNotBought(sb, userId, nowMs);
  var posts = await shownPosts(sb, userId, nowMs);
  return {
    available: true,
    searches_count: searches.count, searches_word: searches.word,
    saves_not_bought: saves.count, saves_listing: saves.listing, saves_listing_count: saves.listing_count || 0,
    posts: posts
  };
}

module.exports = {
  JOB_NAME, SEARCHES_TABLE, POSTS_DAYS, SEARCH_DAYS, SAVES_DAYS, SHOWN_POSTS, NEED_WORDS,
  asksForSomething, logSearch, shouldLogSearch, capturePosts, runInsideBuyersPass, insideBuyersTick,
  searchCount, savesNotBought, shownPosts, forMember
};
