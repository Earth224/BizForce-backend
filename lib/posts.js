"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   POSTS AND THE SOCIAL GRAPH (P2-3, Nov 20 2026; migrations 193 and 194).
   server.js holds thin routes; every rule is here, so the checks run it
   against a fake database. deps = { sb, now() (an ISO string), claims (the
   server's health-claims screen, passed to lib/contentPolicy.js), ownerPublic
   (userId -> true while that member's pages are public: ownerPagePublic),
   push (userId, payload -> Web Push to the member's own subscribed devices;
   a member who never opted in has none), env }.

   POSTS. Kinds now: text and photo (KINDS_NOW); every other kind is refused
   until its block. A body is at most BODY_MAX (4000 since LX; 2200 before) characters and goes
   through the content policy screen: a refusal is its one sentence; an
   unclear match saves the post as pending with a moderation queue item
   (source policy_screen). Everything else is published at once.
   NAMED (Nov 20 2026, P3-1, instant use): BEFORE a member whose account was
   younger than the BizCash hold (7 days) posted as pending with a queue item
   (source new_member). AFTER there is no posting hold: a new account posts at
   once, still through the content screen, reports and auto-hide. Old
   new_member queue rows stay readable. A PUBLIC post needs a confirmed email
   (users.email_verified_at, lib/emailVerification.js): 403 email_unverified,
   nothing saved; a followers-only post does not. The audience is
   public or followers. The place is copied from the author's profile only
   while "Show my posts in Local" (local_opt_in) is on. Ten posts a day.
   Edit (the body only, the author only) is screened again; a finding sends
   the post back to pending. Delete (the author) marks it removed; its photos
   stay linked for PHOTO_KEEP_DAYS (30), then lib/postRetention.js releases
   them to the media library's own rules.

   WHO SEES A POST (canSee). Its author, unless removed. Anyone else only when
   it is published, moderation has not hidden it, neither has blocked the
   other, the author's pages are public, and it is public or they follow the
   author. Feeds also leave out members the viewer muted.

   THE FOLLOWING FEED. Posts by people the viewer follows and the viewer's
   own, newest first, FEED_PAGE (10) at a time with a cursor
   (published_at, id). Under FIND_PEOPLE_UNDER (3) follows it carries
   suggestions: members with a public page, Verified first (P3-2, lib/verified.js),
   then those with recent posts.

   TALK. Comments oldest first, one level of replies (a reply to a reply
   joins the top comment), 1000 characters, screened (an unclear match is
   published and queued), 60 an hour. The author deletes their own (a
   tombstone, "[deleted]", keeps the replies in place); the post's author can
   hide a comment on their own post.

   LIKE (200 an hour), SAVE, SHARE (one counted share per member per post per
   day, post_share_days) and FOLLOW (100 a day). The counts on a post are kept
   by migration 194's triggers. A block either way refuses every one of them
   with NOT_AVAILABLE, and a new block removes the follows between the two.

   NOTICES. A like (grouped: one notice per post per LIKE_GROUP_MS, its text
   counting the likes since), a comment, a reply, a follow, and moderation
   decisions (lib/moderation.js), each with actor_id, object_type, object_id
   and link. A Web Push goes with each new notice to the devices the member
   subscribed (a grouped like pushes only once).

   NAMED (Nov 23 2026, P3-3, the owner's rules): EVERY NEW POST HAS AN INTENT
   AND A CATEGORY. BEFORE intent defaulted to share and a post had no category.
   AFTER intent is required (share: show your work; offer: sell or book; need:
   ask for help) and so is a category from the one shared list (the categories
   table, lib/categories.js). An Offer is members only and links one of the
   member's own active listings or services (listing_id). A Need may be text;
   its place (need_place, up to 80 characters) and when (need_when: today,
   week or any) are the Need's alone. The poster can mark a Need Found and
   reopen it (posts.need_found_at, migration 202). A published public Need
   tells members who offer in its category (lib/needAlerts.js), after it is
   saved; that never delays or fails the post. The feed shows the category,
   a Need's place and when, and to a member who offers in its category the
   "I can help" strip (can_help). Edit still changes the text only.

   NAMED (Nov 30 2026, CB6, migration 214, the owner's rules): VIDEO POSTS. BEFORE a post was text or photo. AFTER it may also
   be a video (KINDS_NOW + "video"): a short clip the phone made smaller (body.video, checked by lib/postVideos.js checkClip:
   at most 60 seconds, under 15 MB, MP4 or WebM, read from the stored file) or a YouTube or TikTok link (body.video_link, the
   provider and the id only). A video post has no photos; its text is its caption, optional, screened like every post. A
   free account may post a short video as its share post (lib/membership.js FREE_INCLUDES "posting photos ... and short
   video"). Deleting a clip post deletes its files (unless a report or notice holds it); the storage meter runs after each
   clip is posted (lib/postVideos.js startMeter).
   ══════════════════════════════════════════════════════════════════════════ */
const CP = require("./contentPolicy");
const CAT = require("./categories");   // NAMED (Nov 23 2026, P3-3): the one category list
const SF = require("./safety");
const IN = require("./inbox");
const MM = require("./memberMedia");
const PV = require("./postVideos");   // NAMED (Nov 30 2026, CB6): video posts

const KINDS_NOW = ["text", "photo", "video"];   // NAMED (Nov 30 2026, CB6): + video (migration 214). BEFORE ["text", "photo"].
const KINDS_ALL = ["text", "photo", "video", "product", "service", "listing", "campaign", "garage", "card"];
const AUDIENCES = ["public", "followers"];
// NAMED (Dec 19 2026, LX, migration 227b): a post's description (text, photo and video posts, and every other kind) is at most 4,000
// characters. BEFORE const BODY_MAX = 2200;
const BODY_MAX = 4000;
const COMMENT_MAX = 1000;
/* NAMED (Nov 21 2026, P3-1B): a post's intent (migration 200: share, offer, need) and a member's search fields (posts.search_visible,
   seo_title under 71 characters, seo_description under 161). An offer post is members only (selling). */
const INTENTS = ["share", "offer", "need"];
const SEO_TITLE_MAX = 70;
const SEO_DESCRIPTION_MAX = 160;
const PHOTOS_MAX = 4;
const FEED_PAGE = 10;
const FEED_SCAN = 30;
const LIST_PAGE = 30;
const COMMENTS_PAGE = 100;
const PEOPLE_PAGE = 50;
const POSTS_PER_DAY = 10;
const COMMENTS_PER_HOUR = 60;
const LIKES_PER_HOUR = 200;
const FOLLOWS_PER_DAY = 100;
const FIND_PEOPLE_UNDER = 3;
const SUGGEST_MAX = 8;
const SUGGEST_RECENT_DAYS = 30;
const LIKE_GROUP_MS = 60 * 60 * 1000;
const PHOTO_KEEP_DAYS = 30;
const DELETED_BODY = "[deleted]";
const HOUR = 3600000, DAY = 86400000;
// NAMED (Nov 21 2026, FX2): + listing_id (migration 193), so a post that carries a linked listing shows its product strip
const POST_COLUMNS = "id, author_id, kind, body, audience, status, place_city, place_region, place_country, like_count, comment_count, save_count, share_count, created_at, published_at, removed_at, listing_id, intent, search_visible, seo_title, seo_description" +   // NAMED (Nov 21 2026, P3-1B): + intent and the search fields (migration 200)
  ", category, need_place, need_when, need_found_at" +   // NAMED (Nov 23 2026, P3-3): + the category, a Need's place and when (migration 200) and Found (202)
  ", video_path, video_poster_path, video_bytes, video_duration_s, video_width, video_height, video_files_deleted_at" +   // NAMED (Nov 30 2026, CB6): + the clip (214)
  ", video_provider, video_provider_id, video_title, video_channel, video_thumb_url";   // NAMED (Nov 30 2026, CB6): + the link (214)
// NAMED (Nov 23 2026, P3-3): a Need's place and when
const NEED_PLACE_MAX = 80;
const NEED_WHENS = ["today", "week", "any"];
// NAMED (Dec 12 2026, MS, migration 221): + the comment's photo or GIF. BEFORE "id, post_id, author_id, parent_id, body, status, created_at"
const COMMENT_COLUMNS = "id, post_id, author_id, parent_id, body, status, created_at, media_kind, media_url, media_w, media_h, gif_id";
// NAMED (Dec 12 2026, MS): likes on comments (post_comment_likes, 221e), at most this many a member an hour. BEFORE none
const COMMENT_LIKES_PER_HOUR = 200;
// NAMED (Dec 12 2026, MS): the media columns a deleted comment is cleared to. BEFORE none
const NO_MEDIA = { media_kind: null, media_url: null, media_w: null, media_h: null, gif_id: null };

const MESSAGES = {
  notAvailable: SF.MESSAGES.notAvailable,
  kind: "Only text, photo and video posts can be made now. Other kinds of post arrive later.",   // NAMED (Nov 30 2026, CB6): BEFORE "Only text and photo posts can be made now. ..."
  audience: "Choose who sees it: public or followers.",
  bodyType: "The post's text must be text.",
  bodyLong: "A post is at most " + BODY_MAX + " characters.",
  textEmpty: "Write something to post.",
  photosNone: "A photo post needs at least one photo.",
  photosMany: "A post has at most " + PHOTOS_MAX + " photos.",
  textPhotos: "A text post has no photos. Choose a photo post to add them.",
  postsDay: "You can make " + POSTS_PER_DAY + " posts a day. Try again tomorrow.",
  commentEmpty: "Write something to send.",
  commentLong: "A comment is at most " + COMMENT_MAX + " characters.",
  commentsHour: "You can send " + COMMENTS_PER_HOUR + " comments an hour. Try again later.",
  likesHour: "You can like " + LIKES_PER_HOUR + " posts an hour. Try again later.",
  followsDay: "You can follow " + FOLLOWS_PER_DAY + " members a day. Try again tomorrow.",
  pending: "Your post was saved and is waiting for review. It goes public once it is approved.",
  published: "Your post is up.",
  editPending: "Your change was saved and is waiting for review before others see it.",
  self: "You can't follow yourself.",
  noMember: "That member isn't available.",
  cursor: "That page marker isn't valid.",
  notYours: "That isn't yours to change.",
  removed: "Your post was deleted.",
  commentGone: "That comment isn't available.",
  // NAMED (Dec 12 2026, MS): a comment's photo or GIF, and likes on comments. BEFORE none
  commentMedia: "That photo or GIF can not be used. Choose another.",
  commentLikesHour: "You can like " + COMMENT_LIKES_PER_HOUR + " comments an hour. Try again later.",
  // NAMED (Nov 21 2026, P3-1B)
  intent: "Choose what the post is: share, offer or need.",
  offerMembers: "Offer posts are for members: selling is part of membership. Nothing was posted.",
  listingBad: "That listing isn't one of your active listings. Nothing was posted.",
  seoTitle: "A search title is at most " + SEO_TITLE_MAX + " characters.",
  seoDescription: "A search description is at most " + SEO_DESCRIPTION_MAX + " characters.",
  searchType: "Show in Google is on or off.",
  searchMembers: "Showing a post in Google is for members. Nothing was changed.",
  // NAMED (Nov 23 2026, P3-3)
  category: "Choose a category for the post. Nothing was posted.",
  categoryBad: "That category isn't on the list. Choose one from the list. Nothing was posted.",
  offerListing: "An Offer post links one of your active listings or services. Choose one. Nothing was posted.",
  needListing: "A Need post asks for help, so it links no listing. Nothing was posted.",
  needPlace: "Where is at most " + NEED_PLACE_MAX + " characters.",
  needWhen: "When is today, this week or any time.",
  needOnly: "Where and When are only for a Need post.",
  foundNeed: "Only a Need post can be marked Found."
};

function now(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function ago(deps, ms) { return new Date(Date.parse(now(deps)) - ms).toISOString(); }
function chars(s) { return Array.from(String(s)).length; }
function isUuid(v) { return SF.isUuid(v); }
/* NAMED (Nov 30 2026, CB4): deps.screened, when set (lib/offerListing.js, the one-step Offer), is the screen of the post's text
   together with its listing's, made once; the post uses that answer and is not screened again. BEFORE every call screened here. */
function screenText(deps, fields) { return deps.screened || CP.screenFields(fields, { claims: deps.claims, surface: "public" }); }
function fail(status, error, extra) { return { status: status, body: Object.assign({ error: error }, extra || {}) }; }
/* NAMED (Nov 30 2026, CB6): what lib/postVideos.js needs from the server (postDeps): Storage, the account's storage release,
   the deletion queue and the clock. */
function videoDeps(deps) {
  return { sb: deps.sb, storage: deps.storage, now: function () { return now(deps); },
    release: typeof deps.release === "function" ? deps.release : function () { return null; },
    queueDeletion: typeof deps.queueDeletion === "function" ? deps.queueDeletion : null };
}
// A client whose update is a no-op: for files whose post row was already deleted (createPost's undo).
function noRowSb() { return { from: function () { return { update: function () { return { eq: function () { return { is: function () { return Promise.resolve({ error: null }); } }; } }; } }; } }; }
function notAvailable() { return fail(404, MESSAGES.notAvailable, { reason: "not_available" }); }

/* ── cursors: "<iso>_<uuid>" ── */
function encodeCursor(at, id) { return at && id ? String(at) + "_" + id : null; }
function decodeCursor(raw) {
  if (raw === undefined || raw === null || raw === "") return { none: true };
  var s = String(raw), i = s.lastIndexOf("_");
  if (i < 1 || s.length > 80) return null;
  var at = s.slice(0, i), id = s.slice(i + 1);
  if (isNaN(Date.parse(at)) || !isUuid(id)) return null;
  return { at: at, id: id };
}
/* A timestamp inside an or() filter, double-quoted: it holds ":" and may hold "+". */
function quoted(at) { return '"' + String(at) + '"'; }
/* Rows newer-first by (col, id), after the cursor. */
function afterCursor(q, col, c) {
  if (!c || c.none) return q;
  return q.or(col + ".lt." + quoted(c.at) + ",and(" + col + ".eq." + quoted(c.at) + ",id.lt." + c.id + ")");
}

/* ── counts for the rate limits ── */
async function countSince(sb, table, col, id, sinceIso) {
  var r = await sb.from(table).select(col, { count: "exact", head: true }).eq(col, id).gt("created_at", sinceIso);
  if (r.error) throw r.error;
  if (typeof r.count !== "number") throw new Error(table + " count unavailable");
  return r.count;
}

/* ── the viewer's relations, read once per request ── */
async function viewerContext(deps, viewerId) {
  var ctx = { viewer: isUuid(viewerId) ? viewerId : null, blocked: new Set(), muted: new Set(), following: new Set(), publicCache: {} };
  if (!ctx.viewer) return ctx;
  var r = await Promise.all([SF.blockedIds(deps.sb, ctx.viewer), SF.mutedIds(deps.sb, ctx.viewer), followingIds(deps.sb, ctx.viewer)]);
  ctx.blocked = r[0]; ctx.muted = r[1]; ctx.following = r[2];
  return ctx;
}
async function followingIds(sb, userId) {
  var out = new Set();
  var r = await sb.from("follows").select("follower_id, following_id").eq("follower_id", userId).limit(5000);
  if (r.error) throw r.error;
  (r.data || []).forEach(function (f) { if (f && f.follower_id === userId && isUuid(f.following_id)) out.add(f.following_id); });
  return out;
}
async function authorPublic(deps, ctx, authorId) {
  if (authorId === ctx.viewer) return true;
  if (!(authorId in ctx.publicCache)) ctx.publicCache[authorId] = deps.ownerPublic ? deps.ownerPublic(authorId) : Promise.resolve(false);
  return (await ctx.publicCache[authorId]) === true;
}

/* Which of these posts the viewer may see. opts.feed also leaves out the muted. */
async function visiblePosts(deps, ctx, rows, opts) {
  opts = opts || {};
  var list = (rows || []).filter(Boolean);
  var hidden = await SF.hiddenAmong(deps.sb, "post", list.map(function (p) { return p.id; }));
  var out = [];
  for (var i = 0; i < list.length; i++) {
    var p = list[i];
    if (ctx.viewer && p.author_id === ctx.viewer) {
      if (p.status === "removed") continue;
      if (opts.publishedOnly && p.status !== "published") continue;
      out.push(p);
      continue;
    }
    if (p.status !== "published" || hidden.has(p.id)) continue;
    if (ctx.blocked.has(p.author_id)) continue;
    if (opts.feed && ctx.muted.has(p.author_id)) continue;
    if (p.audience !== "public" && !(ctx.viewer && ctx.following.has(p.author_id))) continue;
    if (!(await authorPublic(deps, ctx, p.author_id))) continue;
    out.push(p);
  }
  return out;
}
async function canSee(deps, ctx, post) { return post ? (await visiblePosts(deps, ctx, [post])).length === 1 : false; }

async function loadPost(sb, id) {
  if (!isUuid(id)) return null;
  var r = await sb.from("posts").select(POST_COLUMNS).eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}

/* ── people ── */
async function peopleById(sb, ids) {
  var list = [...new Set((ids || []).filter(isUuid))];
  var out = {};
  if (!list.length) return out;
  var r = await Promise.all([
    sb.from("bf_profiles").select("user_id, username, display_name, avatar_url, verified_reason").in("user_id", list),
    sb.from("profiles").select("user_id, full_name, business_name, logo_url").in("user_id", list)
  ]);
  if (r[0].error) throw r[0].error;
  if (r[1].error) throw r[1].error;
  var bf = {}, legacy = {};
  (r[0].data || []).forEach(function (x) { bf[x.user_id] = x; });
  (r[1].data || []).forEach(function (x) { legacy[x.user_id] = x; });
  list.forEach(function (id) {
    var p = IN.personFrom(bf[id], legacy[id]);
    // NAMED (Nov 21 2026, P3-2): verified is the Verified badge's reason (lib/verified.js), or null
    out[id] = { id: id, username: p.username, name: p.name, avatar_url: p.avatar_url,
      link: p.username ? "/@" + p.username : "/profile.html?id=" + id, verified: require("./verified").reasonOf(bf[id]) };
  });
  return out;
}

/* ── photos: post_media rows and their member_media files ── */
async function photosFor(deps, postIds) {
  var out = {};
  var ids = (postIds || []).filter(isUuid);
  if (!ids.length) return out;
  var pm = await deps.sb.from("post_media").select("post_id, media_id, thumb_media_id, idx").in("post_id", ids);
  if (pm.error) throw pm.error;
  var mediaIds = [];
  (pm.data || []).forEach(function (r) { mediaIds.push(r.media_id); if (r.thumb_media_id) mediaIds.push(r.thumb_media_id); });
  var files = {};
  if (mediaIds.length) {
    var mm = await deps.sb.from("member_media").select("id, path, alt_text").in("id", [...new Set(mediaIds)]);
    if (mm.error) throw mm.error;
    (mm.data || []).forEach(function (m) { files[m.id] = m; });
  }
  var base = deps.env && deps.env.SUPABASE_URL;
  (pm.data || []).slice().sort(function (a, b) { return a.idx - b.idx; }).forEach(function (r) {
    var full = files[r.media_id], thumb = files[r.thumb_media_id] || full;
    if (!full) return;
    (out[r.post_id] = out[r.post_id] || []).push({ idx: r.idx, url: MM.publicUrlFor(full.path, base), thumb_url: MM.publicUrlFor(thumb.path, base), alt: full.alt_text || "" });
  });
  return out;
}

/* What a member is shown of posts: the author, the photos, the counts, and the viewer's own like and save. */
/* NAMED (Nov 21 2026, FX2): the linked listings of these posts, for the feed's product strip: only an active listing is shown
   (one that was sold out, paused or removed shows no strip), with its title, its price in BFC, its first photo and its page. */
async function listingsFor(deps, rows) {
  var ids = [...new Set(rows.map(function (p) { return p.listing_id; }).filter(isUuid))];
  if (!ids.length) return {};
  var r = await deps.sb.from("marketplace_listings").select("id, slug, title, price_bfc, media, status").in("id", ids).eq("status", "active");
  if (r.error) throw r.error;
  var out = {};
  (r.data || []).forEach(function (l) {
    var m = Array.isArray(l.media) ? l.media : [];
    var photo = m.length && m[0] && typeof m[0].url === "string" && /^https:\/\//.test(m[0].url) ? m[0].url : null;
    out[l.id] = { id: l.id, title: l.title || "", price_bfc: Number(l.price_bfc) || 0, photo: photo, link: "/listing/" + (l.slug || l.id) };
  });
  return out;
}

async function decorate(deps, ctx, rows) {
  var list = rows || [];
  if (!list.length) return [];
  var ids = list.map(function (p) { return p.id; });
  var got = await Promise.all([
    peopleById(deps.sb, list.map(function (p) { return p.author_id; })),
    photosFor(deps, ids),
    ctx.viewer ? deps.sb.from("post_likes").select("post_id").eq("user_id", ctx.viewer).in("post_id", ids) : Promise.resolve({ data: [] }),
    ctx.viewer ? deps.sb.from("post_saves").select("post_id").eq("user_id", ctx.viewer).in("post_id", ids) : Promise.resolve({ data: [] }),
    listingsFor(deps, list)   // NAMED (Nov 21 2026, FX2)
  ]);
  if (got[2].error) throw got[2].error;
  if (got[3].error) throw got[3].error;
  var liked = new Set((got[2].data || []).map(function (r) { return r.post_id; }));
  var saved = new Set((got[3].data || []).map(function (r) { return r.post_id; }));
  var extra = await intentParts(deps, ctx, list);   // NAMED (Nov 23 2026, P3-3)
  var tipOk = await require("./postTips").canTipFor(deps, ctx.viewer, list);   // NAMED (Dec 3 2026, CF1, migration 215): Tip BizCash
  var ownTips = await require("./postTips").ownTipsFor(deps, ctx.viewer, list);   // NAMED (Dec 10 2026, CT): the owner's own tip numbers
  var sounds = await require("./sounds").forPosts(deps, list);   // MUSIC 2026-12-31: read only while ENABLE_SOUNDS is on. BEFORE: none
  return list.map(function (p) {
    var mine = !!ctx.viewer && p.author_id === ctx.viewer;
    var parts = extra(p, mine);
    return {
      video: PV.shown(p, deps.env && deps.env.SUPABASE_URL),   // NAMED (Nov 30 2026, CB6): the clip or the link, or null
      id: p.id, kind: p.kind, body: p.body || "", audience: p.audience, status: mine ? p.status : "published",
      author: got[0][p.author_id] || { id: p.author_id, username: null, name: "Member", avatar_url: null, link: "/profile.html?id=" + p.author_id },
      photos: got[1][p.id] || [],
      like_count: Number(p.like_count) || 0, comment_count: Number(p.comment_count) || 0, save_count: Number(p.save_count) || 0, share_count: Number(p.share_count) || 0,
      created_at: p.created_at, published_at: p.published_at || null,
      liked: liked.has(p.id), saved: saved.has(p.id), mine: mine, following: !!ctx.viewer && ctx.following.has(p.author_id),
      link: "/p/" + p.id,
      listing: (p.listing_id && got[4][p.listing_id]) || null,   // NAMED (Nov 21 2026, FX2): the product strip's listing, or null
      // NAMED (Nov 21 2026, P3-1B): the intent; the search fields only for the author (Edit post fills them)
      intent: INTENTS.indexOf(p.intent) !== -1 ? p.intent : "share",
      search: mine ? { visible: p.search_visible !== false, title: p.seo_title || null, description: p.seo_description || null } : undefined,
      // NAMED (Nov 23 2026, P3-3): the category ({ slug, name } or null for an older post), a Need's parts, and the strip
      category: parts.category, need: parts.need, can_help: parts.can_help,
      // NAMED (Dec 3 2026, CF1): true only when a paid member (not a test account) views a published post by another member
      // who is neither free nor a test account (lib/postTips.js canTipFor, the owner's tip rules 1 and 2)
      can_tip: tipOk(p, mine),
      // NAMED (Dec 10 2026, CT): only in the author's own copy of the post: { count, total } of the tips it got (post_tips), for the
      // rail's Tip BFC slot ("12 tips") and its note ("12 tips · 340 BFC received"); undefined (left out of the JSON) for anyone else
      own_tips: ownTips(p, mine),
      // MUSIC 2026-12-31: the sound of an uploaded clip, with its credit, where it starts and the two volumes (lib/sounds.js); left out of the JSON
      // for a post without one, a removed sound, and every post while ENABLE_SOUNDS is off. BEFORE: none
      sound: (sounds && sounds[p.id]) || undefined
    };
  });
}

/* NAMED (Nov 23 2026, P3-3): the category's name (the one list; an unreadable list shows the slug), a Need's place (as typed, and
   its city: the text up to the first comma, which the feed shows), when and Found, and can_help: true only for a signed-in MEMBER
   who is not the poster, on an open Need, when they offer in its category (lib/needAlerts.js offeredBy: an active listing or
   service filed under it, or an Offer post in it in the last 90 days). Read once per answer, and only when a Need needs it. */
async function intentParts(deps, ctx, list) {
  var cats = [];
  if (list.some(function (p) { return p.category; })) { try { cats = await CAT.list(deps.sb); } catch (e) { cats = []; } }
  var open = list.filter(function (p) { return p.intent === "need" && !p.need_found_at && p.category && ctx.viewer && p.author_id !== ctx.viewer; });
  var offers = new Set();
  if (open.length && (await tierOf(deps, ctx.viewer)) === "member") offers = await require("./needAlerts").offeredBy(deps.sb, ctx.viewer, now(deps));
  return function (p, mine) {
    var category = p.category ? { slug: p.category, name: CAT.nameOf(cats, p.category) || p.category } : null;
    var need = p.intent === "need" ? { place: p.need_place || null, city: p.need_place ? String(p.need_place).split(",")[0].trim() || null : null,
      when: NEED_WHENS.indexOf(p.need_when) !== -1 ? p.need_when : "any", found: !!p.need_found_at } : null;
    var canHelp = !!need && !need.found && !mine && !!p.category && offers.has(p.category);
    return { category: category, need: need, can_help: canHelp };
  };
}

/* ── notices ── */
async function notice(deps, row, pushIt) {
  try {
    var ins = await deps.sb.from("notifications").insert(Object.assign({ read: false, created_at: now(deps) }, row));
    if (ins.error) { console.warn("[posts] a notice could not be written (" + (ins.error.code || "error") + "); the action stands."); return false; }
  } catch (e) { console.warn("[posts] a notice could not be written; the action stands."); return false; }
  if (pushIt && typeof deps.push === "function") {
    try { await deps.push(row.user_id, { title: row.title, body: row.message, url: row.link || "/inbox.html?tab=notifications" }); }
    catch (e) { console.warn("[posts] a push could not be sent; the notice stands."); }
  }
  return true;
}
async function nameOf(deps, userId) { var p = await peopleById(deps.sb, [userId]); return (p[userId] && p[userId].name) || "A member"; }

/* A like: one notice per post per LIKE_GROUP_MS, counting the likes since it began. */
async function likeNotice(deps, post, likerId) {
  if (post.author_id === likerId) return;
  var who = await nameOf(deps, likerId);
  var since = ago(deps, LIKE_GROUP_MS);
  var open = await deps.sb.from("notifications").select("id, created_at").eq("user_id", post.author_id).eq("type", "like")
    .eq("object_type", "post").eq("object_id", post.id).gt("created_at", since).order("created_at", { ascending: false }).limit(1);
  if (open.error) { console.warn("[posts] the like notice could not be read; none was written."); return; }
  var row = (open.data || [])[0];
  if (!row) {
    await notice(deps, { user_id: post.author_id, type: "like", title: "New like", message: who + " liked your post.", actor_id: likerId,
      object_type: "post", object_id: post.id, link: "/home.html?post=" + post.id }, true);
    return;
  }
  var n = await deps.sb.from("post_likes").select("post_id", { count: "exact", head: true }).eq("post_id", post.id).gt("created_at", row.created_at);
  // the like that opened the notice is not newer than it, so every like counted here (this one included) is one more liker
  // than the notice named: the others are this count minus this like, plus the first one
  var others = Math.max(0, typeof n.count === "number" ? n.count : 1);
  var text = who + (others ? " and " + others + " other" + (others === 1 ? "" : "s") : "") + " liked your post.";
  var u = await deps.sb.from("notifications").update({ message: text, actor_id: likerId, read: false }).eq("id", row.id);
  if (u.error) console.warn("[posts] the like notice could not be updated; the like stands.");
}

/* ── creating, editing and deleting ── */
function validateNew(b) {
  b = b || {};
  var kind = b.kind === undefined ? "text" : b.kind;
  if (KINDS_NOW.indexOf(kind) === -1) return { status: 400, error: MESSAGES.kind, field: "kind" };
  var audience = b.audience === undefined || b.audience === null ? "public" : b.audience;
  if (AUDIENCES.indexOf(audience) === -1) return { status: 400, error: MESSAGES.audience, field: "audience" };
  var body = b.body === undefined || b.body === null ? "" : b.body;
  if (typeof body !== "string") return { status: 400, error: MESSAGES.bodyType, field: "body" };
  body = body.trim();
  if (chars(body) > BODY_MAX) return { status: 400, error: MESSAGES.bodyLong, field: "body" };
  var media = b.media === undefined || b.media === null ? [] : b.media;
  if (!Array.isArray(media)) return { status: 400, error: MESSAGES.photosNone, field: "media" };
  /* NAMED (Nov 30 2026, CB6): a video post carries exactly one of a clip (video) or a link (video_link), no photos; its text is
     an optional caption. Any other kind carries neither. */
  var hasClip = b.video !== undefined && b.video !== null, hasLink = b.video_link !== undefined && b.video_link !== null && b.video_link !== "";
  if (kind !== "video" && (hasClip || hasLink)) return { status: 400, error: PV.MESSAGES.noVideo, field: "kind" };
  if (kind === "video") {
    if (media.length) return { status: 400, error: PV.MESSAGES.videoPhotos, field: "media" };
    if (hasClip && hasLink) return { status: 400, error: PV.MESSAGES.oneVideo, field: "video" };
    if (!hasClip && !hasLink) return { status: 400, error: PV.MESSAGES.noVideo, field: "video" };
    if (hasClip && (typeof b.video !== "object" || Array.isArray(b.video))) return { status: 400, error: PV.MESSAGES.noVideo, field: "video" };
    if (hasLink && typeof b.video_link !== "string") return { status: 400, error: PV.MESSAGES.link, field: "video_link" };
  } else if (kind === "text") {
    if (!body) return { status: 400, error: MESSAGES.textEmpty, field: "body" };
    if (media.length) return { status: 400, error: MESSAGES.textPhotos, field: "media" };
  } else {
    if (!media.length) return { status: 400, error: MESSAGES.photosNone, field: "media" };
    if (media.length > PHOTOS_MAX) return { status: 400, error: MESSAGES.photosMany, field: "media" };
  }
  // NAMED (Nov 21 2026, P3-1B): intent, listing_id, and the search fields (checked here; who may set them is createPost's)
  // NAMED (Nov 23 2026, P3-3): BEFORE a missing intent read as share. AFTER it is required, and so is a category (its slug's form
  // here; that it is on the list is createPost's). A Need links no listing; Where and When are a Need's alone.
  var intent = b.intent;
  if (INTENTS.indexOf(intent) === -1) return { status: 400, error: MESSAGES.intent, field: "intent" };
  var listingId = b.listing_id === undefined || b.listing_id === null || b.listing_id === "" ? null : b.listing_id;
  if (listingId !== null && !isUuid(listingId)) return { status: 400, error: MESSAGES.listingBad, field: "listing_id" };
  if (intent === "need" && listingId !== null) return { status: 400, error: MESSAGES.needListing, field: "listing_id" };
  var category = b.category === undefined || b.category === null || b.category === "" ? null : b.category;
  if (category === null) return { status: 400, error: MESSAGES.category, field: "category" };
  if (!CAT.isSlug(category)) return { status: 400, error: MESSAGES.categoryBad, field: "category" };
  var need = validateNeedFields(b, intent);
  if (need.error) return need;
  var search = validateSearch(b);
  if (search.error) return search;
  return { kind: kind, audience: audience, body: body, media: media, intent: intent, listing_id: listingId, search: search.fields, category: category, need: need.fields,
    video: kind === "video" && hasClip ? b.video : null, video_link: kind === "video" && hasLink ? b.video_link : null };   // NAMED (Nov 30 2026, CB6)
}

/* NAMED (Nov 23 2026, P3-3): a Need's place (trimmed, spaces folded, up to NEED_PLACE_MAX characters; empty is none) and when
   (today, week or any; absent reads as any). Either one on a share or offer post is refused. */
function validateNeedFields(b, intent) {
  var hasPlace = b.need_place !== undefined && b.need_place !== null && b.need_place !== "";
  var hasWhen = b.need_when !== undefined && b.need_when !== null && b.need_when !== "";
  if (intent !== "need") {
    if (hasPlace || hasWhen) return { status: 400, error: MESSAGES.needOnly, field: hasPlace ? "need_place" : "need_when" };
    return { fields: null };
  }
  var place = null;
  if (hasPlace) {
    if (typeof b.need_place !== "string") return { status: 400, error: MESSAGES.needPlace, field: "need_place" };
    place = b.need_place.replace(/\s+/g, " ").trim();
    if (chars(place) > NEED_PLACE_MAX) return { status: 400, error: MESSAGES.needPlace, field: "need_place" };
    place = place || null;
  }
  var when = hasWhen ? b.need_when : "any";
  if (NEED_WHENS.indexOf(when) === -1) return { status: 400, error: MESSAGES.needWhen, field: "need_when" };
  return { fields: { need_place: place, need_when: when } };
}

/* NAMED (Nov 21 2026, P3-1B): a member's search fields. Absent keys are left out (fields), so an edit changes only what it names.
   An empty title or description is stored as null (the post page then uses the post's own first words). */
function validateSearch(b) {
  var fields = {};
  if (b.search_visible !== undefined) {
    if (typeof b.search_visible !== "boolean") return { status: 400, error: MESSAGES.searchType, field: "search_visible" };
    fields.search_visible = b.search_visible;
  }
  var pairs = [["seo_title", SEO_TITLE_MAX, MESSAGES.seoTitle], ["seo_description", SEO_DESCRIPTION_MAX, MESSAGES.seoDescription]];
  for (var i = 0; i < pairs.length; i++) {
    var k = pairs[i][0], v = b[k];
    if (v === undefined) continue;
    if (v !== null && typeof v !== "string") return { status: 400, error: pairs[i][2], field: k };
    v = v === null ? "" : v.replace(/\s+/g, " ").trim();
    if (chars(v) > pairs[i][1]) return { status: 400, error: pairs[i][2], field: k };
    fields[k] = v || null;
  }
  return { fields: fields };
}

/* NAMED (Nov 21 2026, P3-1B): the account's tier, "member" or "free" (server.js accessTier over getUserPlan, deps.tierOf).
   Without deps.tierOf (the older checks' test deps) every account reads as a member, as before P3-1B. */
async function tierOf(deps, userId) { return deps.tierOf ? deps.tierOf(userId) : "member"; }
function membersOnly(deps, sentence, reason) {
  return { status: 403, body: { error: sentence, reason: reason, members_panel: deps.membersPanel ? deps.membersPanel() : null } };
}

/* P3-1: a public post needs a confirmed email; read fresh, and a read error throws (the route answers 500, nothing saved). */
async function authorVerified(deps, userId) {
  return require("./emailVerification").verifiedById(deps.sb, userId);
}

async function placeFor(sb, userId) {
  var p = await sb.from("bf_profiles").select("place_city, place_region, place_country, local_opt_in").eq("user_id", userId).maybeSingle();
  if (p.error) throw p.error;
  var r = p.data;
  if (!r || r.local_opt_in !== true) return { place_city: null, place_region: null, place_country: null };
  return { place_city: r.place_city || null, place_region: r.place_region || null, place_country: r.place_country || null };
}

/* NAMED (Nov 30 2026, CB4): opts (lib/offerListing.js, the one-step Offer; absent for POST /api/posts, which is unchanged):
     opts.check       every rule is checked and nothing is written; a pass answers 200 { ok: true }. The linked listing is not
                      looked up (it is not written yet);
     opts.newListing  the id of the listing the same step just wrote: it may be waiting for review (pending) with this post. */
async function createPost(deps, userId, body, opts) {
  opts = opts || {};
  var PM = require("./postMedia");
  var v = validateNew(body);
  if (v.error) return fail(v.status, v.error, { field: v.field });
  /* NAMED (Nov 21 2026, P3-1B, the owner's rules): a free account's share post carries at least one photo (text-only is for
     members; a Need may be text); offer posts, a linked listing and the search fields are members only. */
  var FR = require("./membership").FREE_RULES;
  var tier = await tierOf(deps, userId);
  if (tier !== "member") {
    if (v.intent === "offer") return membersOnly(deps, MESSAGES.offerMembers, "members_only");
    if (v.listing_id) return membersOnly(deps, FR.listing_link, "members_only");
    // NAMED (Nov 30 2026, CB6): a short video is a free account's share post too (FREE_INCLUDES). BEFORE only a photo post was.
    if (v.intent === "share" && v.kind !== "photo" && v.kind !== "video") return membersOnly(deps, FR.share_photo, "photo_required");
    if (Object.keys(v.search).length) return membersOnly(deps, MESSAGES.searchMembers, "members_only");
  }
  // NAMED (Nov 23 2026, P3-3): an Offer links one of the member's own active listings or services
  if (v.intent === "offer" && !v.listing_id) return fail(400, MESSAGES.offerListing, { field: "listing_id" });
  if (v.listing_id && !opts.check) {
    var ls = await deps.sb.from("marketplace_listings").select("id, seller_id, status").eq("id", v.listing_id).maybeSingle();
    if (ls.error) throw ls.error;
    // NAMED (Nov 30 2026, CB4): the step's own new listing, waiting for review with this post, counts as active here
    if (opts.newListing && ls.data && ls.data.id === opts.newListing && ls.data.seller_id === userId && ls.data.status === "pending") ls.data = Object.assign({}, ls.data, { status: "active" });
    if (!ls.data || ls.data.seller_id !== userId || ls.data.status !== "active") return fail(400, MESSAGES.listingBad, { field: "listing_id" });
  }
  // NAMED (Nov 23 2026, P3-3): the category must be on the one list (the categories table); a read error throws (500, nothing saved)
  if (!(await CAT.find(deps.sb, v.category))) return fail(400, MESSAGES.categoryBad, { field: "category" });
  var screened = screenText(deps, { body: v.body });
  if (!screened.ok) return { status: 400, body: CP.refusalBody(screened) };
  if (v.audience === "public" && !(await authorVerified(deps, userId))) return { status: 403, body: require("./emailVerification").unverifiedBody("post_public") };
  if (await countSince(deps.sb, "posts", "author_id", userId, ago(deps, DAY)) >= POSTS_PER_DAY) return fail(429, MESSAGES.postsDay, { reason: "rate_limited" });
  var photos = [];
  if (v.kind === "photo") {
    var checked = await PM.checkForPost(deps.sb, userId, v.media);
    if (checked.error) return fail(checked.status, checked.error, { field: "media", reason: checked.reason });
    photos = checked.photos;
  }
  /* MUSIC 2026-12-31: the sound chosen for the clip: who may use it, where it starts and the volumes are checked before the clip is read
     (lib/sounds.js choose). BEFORE: none */
  var sound = await require("./sounds").choose(deps, userId, body);
  if (sound && sound.refusal) return sound.refusal;
  /* NAMED (Nov 30 2026, CB6): the video, after every cheaper rule: a clip is read from storage and checked (refused: both its
     files deleted); a link is parsed to the provider and id, and its title read from the provider's oEmbed. In the one-step
     Offer's check the clip is checked too, so a bad clip stops the Offer before its listing is written. */
  var videoFields = null;
  if (v.kind === "video") {
    var got = v.video ? await PV.checkClip(videoDeps(deps), userId, v.video) : await PV.linkFields(deps, v.video_link);
    if (got.refusal) return got.refusal;
    videoFields = got.fields;
  }
  if (opts.check) return { status: 200, body: { ok: true } };   // NAMED (Nov 30 2026, CB4): the one-step Offer's check, before anything is written
  var findings = screened.review ? screened.review.findings : null;
  var at = now(deps);
  var place = await placeFor(deps.sb, userId);
  var row = Object.assign({ author_id: userId, kind: v.kind, body: v.body, audience: v.audience,
    status: findings ? "pending" : "published", published_at: findings ? null : at, created_at: at }, place);
  // NAMED (Nov 21 2026, P3-1B): the intent and link; a member's search fields (Show in Google on unless they turn it off); a free
  // account's post is stored with search_visible false, so joining later never puts its old posts in Google on its own.
  row.intent = v.intent;
  if (v.listing_id) row.listing_id = v.listing_id;
  row.category = v.category;   // NAMED (Nov 23 2026, P3-3)
  if (v.need) { row.need_place = v.need.need_place; row.need_when = v.need.need_when; }
  Object.assign(row, tier === "member" ? Object.assign({ search_visible: true }, v.search) : { search_visible: false });
  if (videoFields) Object.assign(row, videoFields);   // NAMED (Nov 30 2026, CB6)
  var ins = await deps.sb.from("posts").insert(row).select(POST_COLUMNS).single();
  if (ins.error) throw ins.error;
  var post = ins.data;
  async function undo() {
    await deps.sb.from("post_media").delete().eq("post_id", post.id);
    await deps.sb.from("posts").delete().eq("id", post.id).eq("author_id", userId);
    if (post.video_path) await PV.deleteClipFiles(Object.assign(videoDeps(deps), { sb: noRowSb() }), post);   // NAMED (Nov 30 2026, CB6): the row is gone; its files follow
  }
  if (photos.length) {
    var links = photos.map(function (p, i) { return { post_id: post.id, media_id: p.media_id, thumb_media_id: p.thumb_media_id || null, idx: i }; });
    var pm = await deps.sb.from("post_media").insert(links);
    if (pm.error) { await undo(); throw pm.error; }
  }
  if (sound) { try { await require("./sounds").attach(deps, post.id, sound.chosen); } catch (e) { await undo(); throw e; } }   // MUSIC 2026-12-31: BEFORE: none
  if (findings) {
    var q = null;
    try {
      q = await SF.queueScreenFindings(deps.sb, { object_type: "post", object_id: post.id, owner_id: userId }, findings, at);
    } catch (e) { q = null; }
    if (!q) { await undo(); return fail(503, "Your post couldn't be sent for review just now, so it wasn't saved. Try again in a minute.", { reason: "queue_unavailable" }); }
  }
  var ctx = await viewerContext(deps, userId);
  var shown = await decorate(deps, ctx, [post]);
  startNeedAlerts(deps, post);   // NAMED (Nov 23 2026, P3-3): after the save, never awaited
  if (post.video_path) { var mj = PV.startMeter({ sb: deps.sb, alerts: deps.alerts }); if (mj && typeof deps.background === "function") deps.background(mj); }   // NAMED (Nov 30 2026, CB6): the storage meter and its alert, never awaited
  require("./homeTabs").startNeedPoint(deps, post);   // NAMED (Nov 25 2026, H1): a Need's city point (lib/geo.js), never awaited
  return { status: 201, body: { post: shown[0], message: post.status === "pending" ? MESSAGES.pending : MESSAGES.published, held: false, review: !!findings } };
}

/* NAMED (Nov 23 2026, P3-3): a published public Need tells the members who offer in its category (lib/needAlerts.js). It starts
   after the answer is on its way (setImmediate), is never awaited by the route, and a failure is logged and nothing else:
   the post stands. deps.background(job), when given (the checks), receives the job so it can be awaited. Without deps.tierOf
   nobody reads as a member, so nothing is sent. */
function startNeedAlerts(deps, post) {
  if (!post || post.intent !== "need" || post.status !== "published" || post.audience !== "public") return null;
  var job = new Promise(function (resolve) { setImmediate(resolve); }).then(function () {
    return require("./needAlerts").alertNeed({ sb: deps.sb, now: function () { return now(deps); }, tierOf: deps.tierOf || null,
      names: async function (ids) { var p = await peopleById(deps.sb, ids), out = {}; ids.forEach(function (id) { out[id] = p[id] && p[id].name; }); return out; },
      categoryName: async function (slug) { var c = await CAT.find(deps.sb, slug); return c ? c.name : null; } }, post);
  }).catch(function (e) {
    console.warn("[need-alerts] the alerts for a Need could not be sent (" + ((e && (e.code || e.message)) || "error") + "); the post stands.");
    return null;
  });
  if (typeof deps.background === "function") deps.background(job);
  return job;
}

/* NAMED (Nov 23 2026, P3-3): the poster marks a Need Found (on) or reopens it (off). Only the author, only a Need, never a removed
   post. A Found Need shows FOUND, has no "I can help" strip, and sends no alerts. */
async function markFound(deps, userId, postId, on) {
  var post = await loadPost(deps.sb, postId);
  if (!post || post.author_id !== userId || post.status === "removed") return notAvailable();
  if (post.intent !== "need") return fail(400, MESSAGES.foundNeed, { field: "intent" });
  var u = await deps.sb.from("posts").update({ need_found_at: on ? now(deps) : null }).eq("id", post.id).eq("author_id", userId).select(POST_COLUMNS).single();
  if (u.error) throw u.error;
  var ctx = await viewerContext(deps, userId);
  return { status: 200, body: { post: (await decorate(deps, ctx, [u.data]))[0], found: !!on } };
}

/* NAMED (Nov 23 2026, P3-3): what the composer needs beyond the category list: the member's own place (to prefill a Need's Where;
   the city and region as typed in the profile) and their active listings and services (an Offer's picker, with each one's
   category, the Offer's default). */
async function composerInfo(deps, userId) {
  var r = await Promise.all([
    deps.sb.from("bf_profiles").select("place_city, place_region").eq("user_id", userId).maybeSingle(),
    deps.sb.from("marketplace_listings").select("id, title, listing_kind, category_slug, price_bfc, created_at").eq("seller_id", userId).eq("status", "active")
      .order("created_at", { ascending: false }).limit(50)
  ]);
  if (r[0].error) throw r[0].error;
  if (r[1].error) throw r[1].error;
  var pr = r[0].data || {};
  /* NAMED (Nov 30 2026, CB4): "One of my listings" shows each listing's first photo, its prices and the stock left, and the price
     rows follow the dollar switch (lib/offerListing.js marketFor). The extra fields are read apart, by id, so the list above is
     the same query as before; the dollar columns are read only while the switch is on (migration 213 must be applied first). */
  var OL = require("./offerListing"), market = await OL.marketFor(deps, userId), extra = {};
  var ownIds = (r[1].data || []).map(function (l) { return l.id; });
  if (ownIds.length) {
    var more = await deps.sb.from("marketplace_listings").select("id, slug, media, stock, local_pickup, is_digital" + (market.dollars ? ", price_usd, hybrid_usd_cents, hybrid_bfc" : ""))
      .in("id", ownIds).eq("seller_id", userId);
    if (more.error) throw more.error;
    (more.data || []).forEach(function (m) { extra[m.id] = m; });
  }
  function firstPhoto(m) { var a = m && Array.isArray(m.media) ? m.media : []; return a.length && a[0] && typeof a[0].url === "string" && a[0].url.indexOf("https://") === 0 ? a[0].url : null; }
  var place = Array.from([pr.place_city, pr.place_region].map(function (x) { return String(x || "").replace(/\s+/g, " ").trim(); }).filter(Boolean).join(", ")).slice(0, NEED_PLACE_MAX).join("") || null;
  return { status: 200, body: { place: place, offers: (r[1].data || []).map(function (l) {
    var m = extra[l.id] || {};
    return { id: l.id, title: l.title || "", kind: l.listing_kind === "service" ? "service" : "product", category: l.category_slug || null, price_bfc: Number(l.price_bfc) || 0,
      // NAMED (Nov 30 2026, CB4)
      photo: firstPhoto(m), stock: Number.isInteger(m.stock) ? m.stock : null, slug: m.slug || null, local_pickup: m.local_pickup === true, digital: m.is_digital === true,
      price_usd: market.dollars && Number(m.price_usd) > 0 ? Number(m.price_usd) : null,
      hybrid: market.dollars && Number(m.hybrid_usd_cents) > 0 && Number(m.hybrid_bfc) > 0 ? { usd_cents: Number(m.hybrid_usd_cents), bfc: Number(m.hybrid_bfc) } : null };
  }), market: market, video: PV.composerLimits(), sounds: require("./sounds").enabled(deps.env) || undefined /* MUSIC 2026-12-31: Add sound, only while ENABLE_SOUNDS is on. BEFORE: none */ } };   // NAMED (Nov 30 2026, CB6): + the clip limits the composer aims for
}

/* NAMED (Dec 3 2026, CF1, board CFEdit): Edit post may change a post's category (every post: required and on the one list, as when
   posting) and a Need's Where and When (validateNeedFields, as when posting; Where at most 80 characters, empty is none; When
   today, week or any). A key that is not sent leaves its column as it is; Where or When on a Share or Offer post is refused. Photos
   still cannot be changed. { fields } or { status, error, field }. */
async function editIntentFields(deps, post, b) {
  var fields = {};
  if (b.category !== undefined) {
    var category = b.category === null || b.category === "" ? null : b.category;
    if (category === null) return { status: 400, field: "category", error: MESSAGES.category };
    if (!CAT.isSlug(category)) return { status: 400, field: "category", error: MESSAGES.categoryBad };
    if (category !== post.category && !(await CAT.find(deps.sb, category))) return { status: 400, error: MESSAGES.categoryBad, field: "category" };
    if (category !== post.category) fields.category = category;
  }
  var sentPlace = b.need_place !== undefined, sentWhen = b.need_when !== undefined;
  if (sentPlace || sentWhen) {
    var merged = { need_place: sentPlace ? b.need_place : post.need_place, need_when: sentWhen ? b.need_when : post.need_when };
    if (post.intent !== "need") merged = { need_place: sentPlace ? b.need_place : null, need_when: sentWhen ? b.need_when : null };
    var need = validateNeedFields(merged, post.intent === "need" ? "need" : post.intent);
    if (need.error) return need;
    if (need.fields) {
      if (need.fields.need_place !== (post.need_place || null)) fields.need_place = need.fields.need_place;
      if (need.fields.need_when !== post.need_when) fields.need_when = need.fields.need_when;
    }
  }
  return { fields: fields };
}

async function editPost(deps, userId, postId, body) {
  var post = await loadPost(deps.sb, postId);
  if (!post || post.author_id !== userId || post.status === "removed") return notAvailable();
  // NAMED (Nov 21 2026, P3-1B): Edit post may change a member's search fields; text stays required as before
  var search = validateSearch(body || {});
  if (search.error) return fail(search.status, search.error, { field: search.field });
  if (Object.keys(search.fields).length && (await tierOf(deps, userId)) !== "member") return membersOnly(deps, MESSAGES.searchMembers, "members_only");
  var text = body && body.body;
  if (typeof text !== "string") return fail(400, MESSAGES.bodyType, { field: "body" });
  text = text.trim();
  if (chars(text) > BODY_MAX) return fail(400, MESSAGES.bodyLong, { field: "body" });
  if (post.kind === "text" && !text) return fail(400, MESSAGES.textEmpty, { field: "body" });
  /* NAMED (Nov 23 2026, P3-3B): Edit post may change who sees it (public or followers). Public needs a confirmed email, as a new public post does. */
  var audience = body && body.audience !== undefined && body.audience !== null ? body.audience : post.audience;
  if (AUDIENCES.indexOf(audience) === -1) return fail(400, MESSAGES.audience, { field: "audience" });
  if (audience === "public" && post.audience !== "public" && !(await authorVerified(deps, userId))) return { status: 403, body: require("./emailVerification").unverifiedBody("post_public") };
  var more = await editIntentFields(deps, post, body || {});   // NAMED (Dec 3 2026, CF1, board CFEdit)
  if (more.error) return fail(more.status, more.error, { field: more.field });
  var screened = screenText(deps, { body: text });
  if (!screened.ok) return { status: 400, body: CP.refusalBody(screened) };
  var findings = screened.review ? screened.review.findings : null;
  var patch = Object.assign({ body: text }, search.fields);   // NAMED (Nov 21 2026, P3-1B)
  if (audience !== post.audience) patch.audience = audience;   // NAMED (Nov 23 2026, P3-3B)
  Object.assign(patch, more.fields);   // NAMED (Dec 3 2026, CF1): the category, and a Need's Where and When, when sent
  if (findings && post.status === "published") patch.status = "pending";
  var u = await deps.sb.from("posts").update(patch).eq("id", post.id).eq("author_id", userId).select(POST_COLUMNS).single();
  if (u.error) throw u.error;
  if (findings) {
    var q = await SF.queueScreenFindings(deps.sb, { object_type: "post", object_id: post.id, owner_id: userId }, findings, now(deps));
    if (!q) {
      await deps.sb.from("posts").update({ body: post.body, status: post.status, audience: post.audience,   // NAMED (Nov 23 2026, P3-3B): + audience
        category: post.category, need_place: post.need_place, need_when: post.need_when }).eq("id", post.id).eq("author_id", userId);   // NAMED (Dec 3 2026, CF1): + the intent fields
      return fail(503, "Your change couldn't be sent for review just now, so it wasn't saved. Try again in a minute.", { reason: "queue_unavailable" });
    }
  }
  // NAMED (Nov 23 2026, P3-3B): a Need that this edit made published and public (Followers to Public) sends its alerts (once: lib/needAlerts.js)
  if (!(post.status === "published" && post.audience === "public")) startNeedAlerts(deps, u.data);
  var ctx = await viewerContext(deps, userId);
  return { status: 200, body: { post: (await decorate(deps, ctx, [u.data]))[0], message: findings ? MESSAGES.editPending : null } };
}

async function deletePost(deps, userId, postId) {
  var post = await loadPost(deps.sb, postId);
  if (!post || post.author_id !== userId || post.status === "removed") return notAvailable();
  var u = await deps.sb.from("posts").update({ status: "removed", removed_at: now(deps), removed_reason: "author" }).eq("id", post.id).eq("author_id", userId).select("id");
  if (u.error) throw u.error;
  if (post.video_path) await require("./sounds").detach(deps, post.id);   // MUSIC 2026-12-31: the deleted post lets its sound go. BEFORE: none
  /* NAMED (Nov 30 2026, CB6): a clip's files are deleted now, unless an open report or a live copyright notice holds the post
     (lib/postRetention.js deletes them once nothing does). A failure to delete never undoes the delete: the files go to the
     deletion queue (lib/postVideos.js). */
  if (post.video_path && !post.video_files_deleted_at) {
    try {
      var held = await require("./postRetention").heldAmong(deps.sb, "post", [post.id]);
      if (!held.has(post.id)) await PV.deleteClipFiles(videoDeps(deps), post);
    } catch (e) { console.warn("[posts] a deleted video post's files were left for retention (" + ((e && (e.code || e.message)) || "error") + ")."); }
  }
  return { status: 200, body: { deleted: true, message: MESSAGES.removed } };
}

/* ── reading ── */
async function getPost(deps, viewerId, postId) {
  var ctx = await viewerContext(deps, viewerId);
  var post = await loadPost(deps.sb, postId);
  if (!(await canSee(deps, ctx, post))) return notAvailable();
  return { status: 200, body: { post: (await decorate(deps, ctx, [post]))[0] } };
}

/* MUSIC 2026-12-31: of these posts, in this order, the public clips this viewer may see, for a sound's page (lib/sounds.js). BEFORE: none */
async function publicClips(deps, viewerId, ids, firstId) {
  if (!ids.length) return [];
  var r = await deps.sb.from("posts").select(POST_COLUMNS).in("id", ids);
  if (r.error) throw r.error;
  var ctx = await viewerContext(deps, viewerId), by = {};
  (await visiblePosts(deps, ctx, r.data || [], { publishedOnly: true })).forEach(function (p) { if (p.kind === "video" && p.video_path && p.audience === "public") by[p.id] = p; });
  return ids.map(function (id) { return by[id]; }).filter(Boolean).map(function (p) {
    var v = PV.shown(p, deps.env && deps.env.SUPABASE_URL) || {};
    return { id: p.id, link: "/p/" + p.id, poster_url: v.poster_url || null, duration_s: v.duration_s || 0, first: p.id === firstId };
  });
}

async function postsByAuthor(deps, viewerId, authorId, rawCursor) {
  if (!isUuid(authorId)) return notAvailable();
  var c = decodeCursor(rawCursor);
  if (!c) return fail(400, MESSAGES.cursor);
  var ctx = await viewerContext(deps, viewerId);
  var own = ctx.viewer === authorId;
  if (!own && (ctx.blocked.has(authorId) || !(await authorPublic(deps, ctx, authorId)))) return notAvailable();
  var q = deps.sb.from("posts").select(POST_COLUMNS).eq("author_id", authorId).in("status", own ? ["published", "pending", "hidden"] : ["published"]);
  var r = await afterCursor(q, "created_at", c).order("created_at", { ascending: false }).order("id", { ascending: false }).limit(LIST_PAGE + 1);
  if (r.error) throw r.error;
  var rows = r.data || [];
  var page = rows.slice(0, LIST_PAGE);
  var shown = await visiblePosts(deps, ctx, page);
  var last = page[page.length - 1];
  return { status: 200, body: { posts: await decorate(deps, ctx, shown), next_cursor: rows.length > LIST_PAGE && last ? encodeCursor(last.created_at, last.id) : null } };
}

async function savedPosts(deps, viewerId, rawCursor) {
  var c = decodeCursor(rawCursor);
  if (!c) return fail(400, MESSAGES.cursor);
  var ctx = await viewerContext(deps, viewerId);
  var q = deps.sb.from("post_saves").select("post_id, created_at").eq("user_id", ctx.viewer);
  if (!c.none) q = q.lt("created_at", c.at);
  var r = await q.order("created_at", { ascending: false }).limit(LIST_PAGE + 1);
  if (r.error) throw r.error;
  var saves = (r.data || []);
  var page = saves.slice(0, LIST_PAGE);
  var ids = page.map(function (s) { return s.post_id; });
  var rows = [];
  if (ids.length) {
    var p = await deps.sb.from("posts").select(POST_COLUMNS).in("id", ids);
    if (p.error) throw p.error;
    var byId = {};
    (p.data || []).forEach(function (x) { byId[x.id] = x; });
    rows = ids.map(function (id) { return byId[id]; }).filter(Boolean);
  }
  var shown = await visiblePosts(deps, ctx, rows, { publishedOnly: true });
  var last = page[page.length - 1];
  return { status: 200, body: { posts: await decorate(deps, ctx, shown), next_cursor: saves.length > LIST_PAGE && last ? encodeCursor(last.created_at, last.post_id) : null } };
}

async function anyPosts(sb) {
  var r = await sb.from("posts").select("id", { count: "exact", head: true }).eq("status", "published").eq("audience", "public");
  if (r.error) throw r.error;
  return typeof r.count === "number" ? r.count > 0 : true;
}

/* Members to follow: a public page, not the viewer, not followed, blocked or muted; those with recent posts first. */
function VERIFIED_RANK(p) { return require("./verified").reasonOf(p) ? 1 : 0; }
async function suggestions(deps, ctx) {
  var r = await deps.sb.from("bf_profiles").select("user_id, username, display_name, avatar_url, updated_at, verified_reason").not("username", "is", null)
    .order("updated_at", { ascending: false }).limit(60);
  if (r.error) throw r.error;
  var cand = (r.data || []).filter(function (p) {
    return isUuid(p.user_id) && p.user_id !== ctx.viewer && !ctx.following.has(p.user_id) && !ctx.blocked.has(p.user_id) && !ctx.muted.has(p.user_id);
  });
  var hidden = await SF.hiddenAmong(deps.sb, "profile", cand.map(function (p) { return p.user_id; }));
  var shown = [];
  for (var i = 0; i < cand.length; i++) {
    if (hidden.has(cand[i].user_id)) continue;
    if (await authorPublic(deps, ctx, cand[i].user_id)) shown.push(cand[i]);
  }
  var counts = {};
  if (shown.length) {
    var recent = await deps.sb.from("posts").select("author_id").in("author_id", shown.map(function (p) { return p.user_id; }))
      .eq("status", "published").eq("audience", "public").gt("published_at", ago(deps, SUGGEST_RECENT_DAYS * DAY)).limit(1000);
    if (recent.error) throw recent.error;
    (recent.data || []).forEach(function (x) { counts[x.author_id] = (counts[x.author_id] || 0) + 1; });
  }
  return shown.map(function (p, i) { return { p: p, i: i, n: counts[p.user_id] || 0 }; })
    // NAMED (Nov 21 2026, P3-2): Verified first (lib/verified.js), then the recent posts, then the order read
    .sort(function (a, b) { return VERIFIED_RANK(b.p) - VERIFIED_RANK(a.p) || b.n - a.n || a.i - b.i; }).slice(0, SUGGEST_MAX)
    .map(function (x) { return { user_id: x.p.user_id, username: x.p.username, name: x.p.display_name || "@" + x.p.username, avatar_url: x.p.avatar_url || null,
      link: "/@" + x.p.username, recent_posts: x.n, verified: require("./verified").reasonOf(x.p) }; });
}

async function followingFeed(deps, viewerId, rawCursor) {
  var c = decodeCursor(rawCursor);
  if (!c) return fail(400, MESSAGES.cursor);
  var ctx = await viewerContext(deps, viewerId);
  var authors = [ctx.viewer].concat([...ctx.following]);
  var q = deps.sb.from("posts").select(POST_COLUMNS).in("author_id", authors).eq("status", "published");
  var r = await afterCursor(q, "published_at", c).order("published_at", { ascending: false }).order("id", { ascending: false }).limit(FEED_SCAN);
  if (r.error) throw r.error;
  var rows = r.data || [];
  var shown = (await visiblePosts(deps, ctx, rows, { feed: true })).slice(0, FEED_PAGE);
  var lastShown = shown[shown.length - 1], lastRead = rows[rows.length - 1];
  var next = null;
  if (shown.length === FEED_PAGE && lastShown) next = encodeCursor(lastShown.published_at, lastShown.id);
  else if (rows.length === FEED_SCAN && lastRead) next = encodeCursor(lastRead.published_at, lastRead.id);
  var body = { tab: "following", posts: await decorate(deps, ctx, shown), next_cursor: next, following_count: ctx.following.size };
  if (c.none) {
    body.any_posts = await anyPosts(deps.sb);
    if (ctx.following.size < FIND_PEOPLE_UNDER) body.suggestions = await suggestions(deps, ctx);
  }
  return { status: 200, body: body };
}

/* ── Talk ── */
/* NAMED (Dec 12 2026, MS, migration 221): a comment's photo or GIF as Talk draws it, or null. BEFORE none */
function commentMedia(x) {
  if (!x || (x.media_kind !== "photo" && x.media_kind !== "gif") || !x.media_url) return null;
  return { kind: x.media_kind, url: x.media_url, w: Number(x.media_w) || null, h: Number(x.media_h) || null, gif_id: x.media_kind === "gif" ? x.gif_id || null : null };
}
/* NAMED (Dec 12 2026, MS, 221e): like counts for these comments and which this viewer liked, in ONE query. Who liked is read
   only to count; it never leaves this function. BEFORE none */
async function commentLikes(sb, viewerId, ids) {
  var out = { count: {}, mine: new Set() };
  var list = [...new Set((ids || []).filter(isUuid))];
  if (!list.length) return out;
  var r = await sb.from("post_comment_likes").select("comment_id, member_id").in("comment_id", list).limit(10000);
  if (r.error) throw r.error;
  (r.data || []).forEach(function (l) {
    if (!l) return;
    out.count[l.comment_id] = (out.count[l.comment_id] || 0) + 1;
    if (viewerId && l.member_id === viewerId) out.mine.add(l.comment_id);
  });
  return out;
}
/* NAMED (Dec 12 2026, MS): the photo or GIF a new comment carries: { row } (the columns to store), { none } or { bad }.
   A photo is the member's OWN Media Library item uploaded on the posts' photo path (POST /api/posts/photos, its limits and
   checks): JPEG, PNG or WebP. A GIF must be GIPHY's (lib/gifs.js checkGif: the id, a GIPHY media host, the size). BEFORE none */
async function newCommentMedia(deps, viewerId, m) {
  if (m === undefined || m === null) return { none: true };
  if (typeof m !== "object") return { bad: true };
  var w = Number(m.w), h = Number(m.h);
  var sized = Number.isInteger(w) && Number.isInteger(h) && w > 0 && h > 0 && w < 10001 && h < 10001;
  if (m.kind === "gif") {
    var g = require("./gifs").checkGif({ gif_id: m.gif_id, url: m.url, w: m.w, h: m.h });
    if (!g) return { bad: true };
    return { row: { media_kind: "gif", media_url: g.url, media_w: g.w, media_h: g.h, gif_id: g.gif_id } };
  }
  if (m.kind === "photo") {
    if (!isUuid(m.media_id) || !sized) return { bad: true };
    var r = await deps.sb.from("member_media").select("id, user_id, path, kind, mime").eq("id", m.media_id).eq("user_id", viewerId).maybeSingle();
    if (r.error) throw r.error;
    var it = r.data;
    if (!it || it.user_id !== viewerId || ["image/jpeg", "image/png", "image/webp"].indexOf(it.mime) === -1) return { bad: true };
    var url = require("./memberMedia").publicUrlFor(it.path, deps.base);
    if (!url || !/^https:\/\//.test(url)) return { bad: true };
    return { row: { media_kind: "photo", media_url: url, media_w: w, media_h: h, gif_id: null } };
  }
  return { bad: true };
}

async function listComments(deps, viewerId, postId, rawAfter) {
  var ctx = await viewerContext(deps, viewerId);
  var post = await loadPost(deps.sb, postId);
  if (!(await canSee(deps, ctx, post))) return notAvailable();
  var q = deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("post_id", post.id).in("status", ["published", "deleted"]);
  if (rawAfter) {
    var a = decodeCursor(rawAfter);
    if (!a || a.none) return fail(400, MESSAGES.cursor);
    q = q.or("created_at.gt." + quoted(a.at) + ",and(created_at.eq." + quoted(a.at) + ",id.gt." + a.id + ")");
  }
  var r = await q.order("created_at", { ascending: true }).order("id", { ascending: true }).limit(COMMENTS_PAGE + 1);
  if (r.error) throw r.error;
  var rows = r.data || [];
  var page = rows.slice(0, COMMENTS_PAGE);
  var hidden = await SF.hiddenAmong(deps.sb, "comment", page.map(function (x) { return x.id; }));
  var kept = page.filter(function (x) {
    if (hidden.has(x.id)) return false;
    if (x.status === "deleted") return true;
    return !(x.author_id && (ctx.blocked.has(x.author_id) || ctx.muted.has(x.author_id)));
  });
  var people = await peopleById(deps.sb, kept.map(function (x) { return x.author_id; }));
  var postMine = ctx.viewer === post.author_id;
  var rule = await commentRule(deps, ctx.viewer, post);   // NAMED (Nov 21 2026, P3-1B)
  var last = page[page.length - 1];
  // NAMED (Dec 12 2026, MS): each comment's like count and whether this viewer liked it, read in one batched query. BEFORE none
  var likes = await commentLikes(deps.sb, ctx.viewer, kept.filter(function (x) { return x.status !== "deleted"; }).map(function (x) { return x.id; }));
  return { status: 200, body: { comments: kept.map(function (x) {
    if (x.status === "deleted") return { id: x.id, parent_id: x.parent_id || null, deleted: true, body: DELETED_BODY, author: null, created_at: x.created_at, mine: false, can_hide: false,
      media: null, like_count: 0, liked_by_me: false };
    var mine = !!ctx.viewer && x.author_id === ctx.viewer;
    // NAMED (Dec 12 2026, MS): + media, like_count and liked_by_me. BEFORE the row ended at can_hide
    return { id: x.id, parent_id: x.parent_id || null, deleted: false, body: x.body, author: people[x.author_id] || null, created_at: x.created_at,
      mine: mine, can_hide: postMine && !mine, media: commentMedia(x), like_count: likes.count[x.id] || 0, liked_by_me: likes.mine.has(x.id) };
  }), next_after: rows.length > COMMENTS_PAGE && last ? encodeCursor(last.created_at, last.id) : null, comment_count: Number(post.comment_count) || 0,
    // NAMED (Nov 21 2026, P3-1B): whether this viewer may comment here, and if not the sentence Talk shows (with Join)
    // NAMED (Nov 22 2026, FX3): BEFORE comment_rule was the refusal itself. AFTER the sentence for before an attempt.
    can_comment: !rule, comment_rule: rule ? require("./membership").TALK_MEMBERS_ONLY : null,
    // NAMED (Dec 12 2026, MS): whether GIFs are on (GIPHY_API_KEY is set): true or false only, never the key. BEFORE none
    gifs_on: !!(deps.env && typeof deps.env.GIPHY_API_KEY === "string" && deps.env.GIPHY_API_KEY.trim()) } };
}

/* NAMED (Nov 21 2026, P3-1B): the sentence that refuses this viewer's comment on this post, or null. A free viewer may comment
   on a free author's post (their own too); never on a paid member's. */
async function commentRule(deps, viewerId, post) {
  if (!viewerId || !post) return null;
  if ((await tierOf(deps, viewerId)) === "member") return null;
  if (post.author_id === viewerId) return null;
  if ((await tierOf(deps, post.author_id)) !== "member") return null;
  return require("./membership").FREE_RULES.comment_member_post;
}

async function addComment(deps, viewerId, postId, b) {
  b = b || {};
  var ctx = await viewerContext(deps, viewerId);
  var post = await loadPost(deps.sb, postId);
  if (!(await canSee(deps, ctx, post)) || post.status !== "published") return notAvailable();
  // NAMED (Nov 21 2026, P3-1B, the owner's rule): a free account comments only on posts by other free accounts
  var rule = await commentRule(deps, ctx.viewer, post);
  if (rule) return membersOnly(deps, rule, "members_only");
  var text = typeof b.body === "string" ? b.body.trim() : "";
  // NAMED (Dec 12 2026, MS, migration 221): text, a photo or GIF, or both; never neither. BEFORE text was required:
  // "if (!text) return fail(400, MESSAGES.commentEmpty, { field: "body" });"
  var media = await newCommentMedia(deps, ctx.viewer, b.media);
  if (media.bad) return fail(400, MESSAGES.commentMedia, { field: "media" });
  if (!text && !media.row) return fail(400, MESSAGES.commentEmpty, { field: "body" });
  if (chars(text) > COMMENT_MAX) return fail(400, MESSAGES.commentLong, { field: "body" });
  var parent = null;
  if (b.parent_id !== undefined && b.parent_id !== null && b.parent_id !== "") {
    if (!isUuid(b.parent_id)) return fail(404, MESSAGES.commentGone);
    var pr = await deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("id", b.parent_id).maybeSingle();
    if (pr.error) throw pr.error;
    parent = pr.data;
    if (!parent || parent.post_id !== post.id || parent.status === "removed" || parent.status === "hidden") return fail(404, MESSAGES.commentGone);
    if (parent.parent_id) {   // one level: a reply to a reply joins the top comment
      var top = await deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("id", parent.parent_id).maybeSingle();
      if (top.error) throw top.error;
      if (!top.data || top.data.post_id !== post.id) return fail(404, MESSAGES.commentGone);
      parent = Object.assign({}, top.data, { reply_to_author: parent.author_id });
    }
    if (parent.author_id && ctx.blocked.has(parent.author_id)) return notAvailable();
    if (parent.reply_to_author && ctx.blocked.has(parent.reply_to_author)) return notAvailable();
  }
  // NAMED (Dec 12 2026, MS): a media-only comment has no text to screen. BEFORE "var screened = screenText(deps, { body: text });"
  var screened = text ? screenText(deps, { body: text }) : { ok: true };
  if (!screened.ok) return { status: 400, body: CP.refusalBody(screened) };
  if (await countSince(deps.sb, "post_comments", "author_id", ctx.viewer, ago(deps, HOUR)) >= COMMENTS_PER_HOUR) return fail(429, MESSAGES.commentsHour, { reason: "rate_limited" });
  // NAMED (Dec 12 2026, MS): + the media columns (all null without media). BEFORE the insert ended at created_at
  var ins = await deps.sb.from("post_comments").insert(Object.assign({ post_id: post.id, author_id: ctx.viewer, parent_id: parent ? parent.id : null, body: text, status: "published", created_at: now(deps) },
    media.row || NO_MEDIA))
    .select(COMMENT_COLUMNS).single();
  if (ins.error) throw ins.error;
  var row = ins.data;
  if (screened.review) await SF.queueScreenFindings(deps.sb, { object_type: "comment", object_id: row.id, owner_id: ctx.viewer }, screened.review.findings, now(deps));
  var who = await nameOf(deps, ctx.viewer);
  var link = "/home.html?post=" + post.id + "&talk=1";
  var told = {};
  told[ctx.viewer] = true;
  var replyTo = parent ? (parent.reply_to_author || parent.author_id) : null;
  if (replyTo && !told[replyTo]) {
    told[replyTo] = true;
    await notice(deps, { user_id: replyTo, type: "reply", title: "New reply", message: who + " replied to your comment.", actor_id: ctx.viewer, object_type: "comment", object_id: row.id, link: link }, true);
  }
  if (!told[post.author_id]) {
    await notice(deps, { user_id: post.author_id, type: "comment", title: "New comment", message: who + " commented on your post.", actor_id: ctx.viewer, object_type: "comment", object_id: row.id, link: link }, true);
  }
  var people = await peopleById(deps.sb, [ctx.viewer]);
  // NAMED (Dec 12 2026, MS): + media, like_count and liked_by_me. BEFORE the comment ended at can_hide
  return { status: 201, body: { comment: { id: row.id, parent_id: row.parent_id || null, deleted: false, body: row.body, author: people[ctx.viewer] || null, created_at: row.created_at, mine: true, can_hide: false,
    media: commentMedia(row), like_count: 0, liked_by_me: false } } };
}

async function deleteComment(deps, viewerId, commentId) {
  if (!isUuid(commentId)) return fail(404, MESSAGES.commentGone);
  var r = await deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("id", commentId).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || r.data.author_id !== viewerId || r.data.status === "deleted") return fail(404, MESSAGES.commentGone);
  // NAMED (Dec 12 2026, MS, the owner's answer 3): deleting a comment clears its photo or GIF (the file stays in the member's Media
  // Library, as post photos do) and removes its likes. BEFORE update({ status: "deleted", body: DELETED_BODY }), likes none
  var u = await deps.sb.from("post_comments").update(Object.assign({ status: "deleted", body: DELETED_BODY }, NO_MEDIA)).eq("id", commentId).eq("author_id", viewerId);
  if (u.error) throw u.error;
  var dl = await deps.sb.from("post_comment_likes").delete().eq("comment_id", commentId);
  if (dl.error) throw dl.error;
  return { status: 200, body: { deleted: true } };
}

/* NAMED (Dec 12 2026, MS, 221e): like or unlike a comment. Whoever may comment on the post may like its comments (commentRule);
   blocked either way is refused (the comment's author or the post's); at most COMMENT_LIKES_PER_HOUR new likes a member an hour.
   The answer is the count and this viewer's state only: who liked is never returned. BEFORE none */
async function likeComment(deps, viewerId, commentId, on) {
  if (!isUuid(commentId)) return fail(404, MESSAGES.commentGone);
  var ctx = await viewerContext(deps, viewerId);
  if (!ctx.viewer) return fail(404, MESSAGES.commentGone);
  var r = await deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("id", commentId).maybeSingle();
  if (r.error) throw r.error;
  var c = r.data;
  if (!c || c.status !== "published") return fail(404, MESSAGES.commentGone);
  if (c.author_id && ctx.blocked.has(c.author_id)) return notAvailable();
  var post = await loadPost(deps.sb, c.post_id);
  if (!post || post.status !== "published" || ctx.blocked.has(post.author_id) || !(await canSee(deps, ctx, post))) return notAvailable();
  var rule = await commentRule(deps, ctx.viewer, post);
  if (rule) return membersOnly(deps, rule, "members_only");
  if (on) {
    var had = await deps.sb.from("post_comment_likes").select("comment_id").eq("comment_id", c.id).eq("member_id", ctx.viewer).maybeSingle();
    if (had.error) throw had.error;
    if (!had.data) {
      if (await countSince(deps.sb, "post_comment_likes", "member_id", ctx.viewer, ago(deps, HOUR)) >= COMMENT_LIKES_PER_HOUR) return fail(429, MESSAGES.commentLikesHour, { reason: "rate_limited" });
      var ins = await deps.sb.from("post_comment_likes").insert({ comment_id: c.id, member_id: ctx.viewer, created_at: now(deps) });
      if (ins.error && ins.error.code !== "23505") throw ins.error;
    }
  } else {
    var del = await deps.sb.from("post_comment_likes").delete().eq("comment_id", c.id).eq("member_id", ctx.viewer);
    if (del.error) throw del.error;
  }
  var n = await deps.sb.from("post_comment_likes").select("comment_id", { count: "exact", head: true }).eq("comment_id", c.id);
  if (n.error) throw n.error;
  return { status: 200, body: { comment_id: c.id, like_count: Number(n.count) || 0, liked_by_me: !!on } };
}

async function hideComment(deps, viewerId, commentId) {
  if (!isUuid(commentId)) return fail(404, MESSAGES.commentGone);
  var r = await deps.sb.from("post_comments").select(COMMENT_COLUMNS).eq("id", commentId).maybeSingle();
  if (r.error) throw r.error;
  var c = r.data;
  if (!c || c.status !== "published" || c.author_id === viewerId) return fail(404, MESSAGES.commentGone);
  var post = await loadPost(deps.sb, c.post_id);
  if (!post || post.author_id !== viewerId) return fail(404, MESSAGES.commentGone);
  var u = await deps.sb.from("post_comments").update({ status: "hidden" }).eq("id", c.id).eq("post_id", post.id);
  if (u.error) throw u.error;
  return { status: 200, body: { hidden: true } };
}

/* ── Like, Save, Share ── */
async function countsOf(sb, postId) {
  var r = await sb.from("posts").select("like_count, comment_count, save_count, share_count").eq("id", postId).maybeSingle();
  if (r.error) throw r.error;
  var p = r.data || {};
  return { like_count: Number(p.like_count) || 0, comment_count: Number(p.comment_count) || 0, save_count: Number(p.save_count) || 0, share_count: Number(p.share_count) || 0 };
}

async function react(deps, viewerId, postId, table, on) {
  var ctx = await viewerContext(deps, viewerId);
  var post = await loadPost(deps.sb, postId);
  if (!(await canSee(deps, ctx, post)) || post.status !== "published") return notAvailable();
  var added = false;
  if (on) {
    var had = await deps.sb.from(table).select("post_id").eq("post_id", post.id).eq("user_id", ctx.viewer).maybeSingle();
    if (had.error) throw had.error;
    if (!had.data) {
      if (table === "post_likes" && await countSince(deps.sb, "post_likes", "user_id", ctx.viewer, ago(deps, HOUR)) >= LIKES_PER_HOUR) return fail(429, MESSAGES.likesHour, { reason: "rate_limited" });
      var ins = await deps.sb.from(table).insert({ post_id: post.id, user_id: ctx.viewer, created_at: now(deps) });
      if (ins.error && ins.error.code !== "23505") throw ins.error;
      added = !ins.error;
    }
  } else {
    var del = await deps.sb.from(table).delete().eq("post_id", post.id).eq("user_id", ctx.viewer);
    if (del.error) throw del.error;
  }
  if (added && table === "post_likes") await likeNotice(deps, post, ctx.viewer);
  var counts = await countsOf(deps.sb, post.id);
  var out = Object.assign({ post_id: post.id }, counts);
  out[table === "post_likes" ? "liked" : "saved"] = !!on;
  return { status: 200, body: out };
}
function like(deps, viewerId, postId, on) { return react(deps, viewerId, postId, "post_likes", on); }
function save(deps, viewerId, postId, on) { return react(deps, viewerId, postId, "post_saves", on); }

/* One counted share per member per post per (UTC) day. */
async function share(deps, viewerId, postId) {
  var ctx = await viewerContext(deps, viewerId);
  var post = await loadPost(deps.sb, postId);
  if (!(await canSee(deps, ctx, post)) || post.status !== "published") return notAvailable();
  var day = now(deps).slice(0, 10);
  var up = await deps.sb.from("post_share_days").upsert({ post_id: post.id, user_id: ctx.viewer, day: day }, { onConflict: "post_id,user_id,day", ignoreDuplicates: true });
  if (up.error) throw up.error;
  return { status: 200, body: Object.assign({ post_id: post.id, link: "/p/" + post.id }, await countsOf(deps.sb, post.id)) };
}

/* ── Follow ── */
async function targetOf(sb, body) {
  body = body || {};
  if (isUuid(body.user_id)) {
    var u = await sb.from("users").select("id").eq("id", body.user_id).maybeSingle();
    if (u.error) throw u.error;
    return u.data ? u.data.id : null;
  }
  if (typeof body.handle === "string" && /^@?[a-z0-9_-]{3,30}$/i.test(body.handle.trim())) {
    var p = await sb.from("bf_profiles").select("user_id").ilike("username", body.handle.trim().replace(/^@/, "")).maybeSingle();
    if (p.error) throw p.error;
    return p.data ? p.data.user_id : null;
  }
  return null;
}

async function follow(deps, viewerId, body) {
  var target = await targetOf(deps.sb, body);
  if (!target) return fail(404, MESSAGES.noMember);
  if (target === viewerId) return fail(400, MESSAGES.self);
  if (await SF.blockedEitherWay(deps.sb, viewerId, target)) return notAvailable();
  var had = await deps.sb.from("follows").select("following_id").eq("follower_id", viewerId).eq("following_id", target).maybeSingle();
  if (had.error) throw had.error;
  if (!had.data) {
    if (await countSince(deps.sb, "follows", "follower_id", viewerId, ago(deps, DAY)) >= FOLLOWS_PER_DAY) return fail(429, MESSAGES.followsDay, { reason: "rate_limited" });
    var ins = await deps.sb.from("follows").insert({ follower_id: viewerId, following_id: target, created_at: now(deps) });
    if (ins.error && ins.error.code !== "23505") throw ins.error;
    if (!ins.error) {
      var who = await peopleById(deps.sb, [viewerId]);
      var me = who[viewerId] || { name: "A member", link: "/profile.html?id=" + viewerId };
      await notice(deps, { user_id: target, type: "follow", title: "New follower", message: me.name + " started following you.", actor_id: viewerId,
        object_type: "follow", object_id: viewerId, link: me.link }, true);
    }
  }
  return { status: 201, body: { user_id: target, following: true } };
}

async function unfollow(deps, viewerId, targetId) {
  if (!isUuid(targetId)) return fail(404, MESSAGES.noMember);
  var del = await deps.sb.from("follows").delete().eq("follower_id", viewerId).eq("following_id", targetId);
  if (del.error) throw del.error;
  return { status: 200, body: { user_id: targetId, following: false } };
}

/* A new block removes the follows between the two, both ways. */
async function unfollowBoth(sb, a, b) {
  if (!isUuid(a) || !isUuid(b)) return;
  var d = await sb.from("follows").delete().or("and(follower_id.eq." + a + ",following_id.eq." + b + "),and(follower_id.eq." + b + ",following_id.eq." + a + ")");
  if (d.error) console.error("[posts] the follows between two members could not be removed after a block (" + (d.error.code || "error") + ").");
}

async function followGate(deps, ctx, userId) {
  if (!isUuid(userId)) return false;
  if (ctx.viewer === userId) return true;
  if (ctx.blocked.has(userId)) return false;
  if (ctx.viewer && await SF.blockedEitherWay(deps.sb, ctx.viewer, userId)) return false;
  return authorPublic(deps, ctx, userId);
}

async function followCounts(deps, viewerId, userId) {
  var ctx = await viewerContext(deps, viewerId);
  if (!(await followGate(deps, ctx, userId))) return notAvailable();
  var r = await Promise.all([
    deps.sb.from("follows").select("follower_id, following_id").eq("following_id", userId).limit(5000),
    deps.sb.from("follows").select("follower_id, following_id").eq("follower_id", userId).limit(5000)
  ]);
  if (r[0].error) throw r[0].error;
  if (r[1].error) throw r[1].error;
  var followers = (r[0].data || []).filter(function (f) { return f.following_id === userId && !ctx.blocked.has(f.follower_id); });
  var following = (r[1].data || []).filter(function (f) { return f.follower_id === userId && !ctx.blocked.has(f.following_id); });
  return { status: 200, body: { user_id: userId, followers: followers.length, following: following.length,
    i_follow: !!ctx.viewer && followers.some(function (f) { return f.follower_id === ctx.viewer; }),
    follows_me: !!ctx.viewer && following.some(function (f) { return f.following_id === ctx.viewer; }), self: ctx.viewer === userId } };
}

async function followList(deps, viewerId, userId, which, rawCursor) {
  if (which !== "followers" && which !== "following") return notAvailable();
  var c = decodeCursor(rawCursor);
  if (!c) return fail(400, MESSAGES.cursor);
  var ctx = await viewerContext(deps, viewerId);
  if (!(await followGate(deps, ctx, userId))) return notAvailable();
  var mineCol = which === "followers" ? "following_id" : "follower_id", theirCol = which === "followers" ? "follower_id" : "following_id";
  var q = deps.sb.from("follows").select("follower_id, following_id, created_at").eq(mineCol, userId);
  if (!c.none) q = q.lt("created_at", c.at);
  var r = await q.order("created_at", { ascending: false }).limit(PEOPLE_PAGE + 1);
  if (r.error) throw r.error;
  var rows = r.data || [];
  var page = rows.slice(0, PEOPLE_PAGE);
  var kept = page.filter(function (f) { return f[mineCol] === userId && !ctx.blocked.has(f[theirCol]); });
  var people = await peopleById(deps.sb, kept.map(function (f) { return f[theirCol]; }));
  var last = page[page.length - 1];
  return { status: 200, body: { which: which, people: kept.map(function (f) {
    var id = f[theirCol], p = people[id] || { id: id, username: null, name: "Member", avatar_url: null, link: "/profile.html?id=" + id };
    return Object.assign({ user_id: id, i_follow: ctx.following.has(id), self: id === ctx.viewer }, p);
  }), next_cursor: rows.length > PEOPLE_PAGE && last ? encodeCursor(last.created_at, last[theirCol]) : null } };
}

/* ── moderation (lib/moderation.js decide): a decision on a post or a comment sets its status ── */
/* NAMED (Nov 23 2026, P3-3B): deps (lib/moderation.js decide's opts.postDeps, the server's postDeps) let an approved Need send its alerts; without
   them (no tier lookup) the alerts fail closed and nobody is told. */
async function applyDecision(sb, row, state, nowIso, deps) {
  if (row.object_type === "post") {
    var p = await loadPost(sb, row.object_id);
    if (!p || (p.status === "removed" && state !== "removed")) return { changed: false };
    var patch = state === "kept" ? { status: "published", published_at: p.published_at || nowIso }
      : state === "hidden" ? { status: "hidden" } : { status: "removed", removed_at: p.removed_at || nowIso, removed_reason: "moderation" };
    var u = await sb.from("posts").update(patch).eq("id", p.id);
    if (u.error) throw u.error;
    // NAMED (Nov 23 2026, P3-3B): a Need that this decision made published (approved) sends its alerts when it is public (once: lib/needAlerts.js)
    if (state === "kept" && p.status !== "published") startNeedAlerts(Object.assign({ sb: sb, now: function () { return nowIso; } }, deps || {}, { sb: sb }), Object.assign({}, p, patch));
    return { changed: true, published: state === "kept" && p.status === "pending", link: "/p/" + p.id };
  }
  if (row.object_type === "comment") {
    var c = await sb.from("post_comments").select("id, post_id, status").eq("id", row.object_id).maybeSingle();
    if (c.error) throw c.error;
    if (!c.data || c.data.status === "deleted") return { changed: false };
    var to = state === "kept" ? "published" : state;
    var cu = await sb.from("post_comments").update({ status: to }).eq("id", c.data.id);
    if (cu.error) throw cu.error;
    return { changed: true, published: false, link: "/home.html?post=" + c.data.post_id + "&talk=1" };
  }
  return { changed: false };
}

/* ── the public page (lib/postPage.js renders it) ── */
/* NAMED (Nov 21 2026, P3-1B): a post page Google may index: published, PUBLIC, not hidden by moderation, its author's page public,
   the author a paid member (deps.tierOf), and search_visible on. Every other post page stays noindex. */
async function indexablePost(deps, post) {
  if (!post || post.status !== "published" || post.audience !== "public" || post.search_visible !== true) return false;
  if (!deps.tierOf) return false;
  // SL 2026-12-26: a lifted post whose page is down (the member turned Signal Lift or "Show lifted posts" off) is noindex and out of the
  // sitemap (lib/signalLift.js takenDownAmong; it reads nothing while ENABLE_SIGNAL_LIFT is off). BEFORE: return (tierOf === "member")
  if ((await deps.tierOf(post.author_id)) !== "member") return false;
  return !(deps.takenDownAmong && (await deps.takenDownAmong([post.id])).has(post.id));
}

async function publicPost(deps, postId) {
  var post = await loadPost(deps.sb, postId);
  if (!post || post.status !== "published" || post.audience !== "public") return null;
  if ((await SF.hiddenAmong(deps.sb, "post", [post.id])).has(post.id)) return null;
  if (!(deps.ownerPublic && (await deps.ownerPublic(post.author_id)) === true)) return null;
  var ctx = { viewer: null, blocked: new Set(), muted: new Set(), following: new Set(), publicCache: {} };
  var shown = (await decorate(deps, ctx, [post]))[0];
  // NAMED (Nov 21 2026, P3-1B): seo is set only when Google may index the page (indexablePost); else null and the page stays noindex
  shown.seo = (await indexablePost(deps, post)) ? { title: post.seo_title || null, description: post.seo_description || null } : null;
  return shown;
}

module.exports = {
  KINDS_NOW, KINDS_ALL, videoDeps, AUDIENCES, BODY_MAX, COMMENT_MAX, PHOTOS_MAX, FEED_PAGE, FEED_SCAN, LIST_PAGE, COMMENTS_PAGE, PEOPLE_PAGE,
  POSTS_PER_DAY, COMMENTS_PER_HOUR, LIKES_PER_HOUR, FOLLOWS_PER_DAY, FIND_PEOPLE_UNDER, SUGGEST_MAX, LIKE_GROUP_MS, PHOTO_KEEP_DAYS,
  DELETED_BODY, POST_COLUMNS, MESSAGES, INTENTS, SEO_TITLE_MAX, SEO_DESCRIPTION_MAX,   // NAMED (Nov 21 2026, P3-1B)
  chars, encodeCursor, decodeCursor, validateNew, authorVerified, placeFor, viewerContext, visiblePosts, canSee, loadPost, peopleById, photosFor,
  decorate, likeNotice, createPost, editPost, deletePost, getPost, postsByAuthor, savedPosts, anyPosts, suggestions, followingFeed,
  listComments, addComment, deleteComment, hideComment, like, save, share, follow, unfollow, unfollowBoth, followCounts, followList,
  applyDecision, publicPost, validateSearch, tierOf, commentRule, indexablePost,   // NAMED (Nov 21 2026, P3-1B)
  publicClips,   // MUSIC 2026-12-31: BEFORE: none
  nameOf,   // NAMED (Dec 3 2026, CF1): the tip notice names the sender as the feed does
  likeComment, commentMedia, commentLikes, newCommentMedia, COMMENT_COLUMNS, COMMENT_LIKES_PER_HOUR, NO_MEDIA,   // NAMED (Dec 12 2026, MS). BEFORE none
  NEED_PLACE_MAX, NEED_WHENS, validateNeedFields, intentParts, startNeedAlerts, markFound, composerInfo   // NAMED (Nov 23 2026, P3-3)
};
