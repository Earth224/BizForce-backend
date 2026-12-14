"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   NAMED (Dec 13 2026, RV, migration 222): REVIEWS FROM BUYERS, on listings and on sellers. BEFORE: none (lib/safety.js
   listed "review" as a report type for when this table existed).

   THE OWNER'S RULES (Dec 13 2026):
     1. Only the buyer of a reviewable order writes its review, once (order_id is UNIQUE; a second is a 409). Reviewable:
          an order that ships, a pickup or a service: status delivered, picked_up or done;
          a digital order: status paid or completed with is_digital true;
          never refunded; an order with an open dispute only after the dispute is decided and the order is not refunded.
     2. Members only (every write); signed out or free gets the members panel. Blocked either way: not available.
     3. 1 to 5 stars, up to 1000 characters (screened as comments are), up to 3 photos, each the buyer's own member_media
        row from the posts' photo path (POST /api/posts/photos: JPEG, PNG or WebP, 600 KB; the browser shrinks to 1600 px).
     4. The buyer edits or deletes their own (delete sets status deleted and clears the text, photos and reply). A deleted
        review can be written again for the same order; a hidden or removed one cannot.
     5. The seller alone replies, one reply, which they may change or delete.
     6. Reports go through lib/safety.js (object type "review"); a hidden or removed review leaves the summary
        (review_summary, 222c, also skips the moderation queue's hidden and removed rows) and the lists.
     7. Lists: newest first, paged, one batched read of names and pictures, reviews by anyone blocked either way with the
        viewer left out. Mutes do not hide reviews. Every review is from a buyer: verified is always true.
     8. A listing or seller with no published reviews: count 0 and no average; the pages show nothing.
     9. REVIEWS_PER_HOUR new reviews (by created_at) and REPLIES_PER_HOUR replies (by seller_reply_at) per member per hour (429).
   ══════════════════════════════════════════════════════════════════════════ */
const CP = require("./contentPolicy");
const SF = require("./safety");

const STARS_MIN = 1, STARS_MAX = 5;
const BODY_MAX = 1000, REPLY_MAX = 1000, PHOTOS_MAX = 3;
const PAGE = 10;
const REVIEWS_PER_HOUR = 10, REPLIES_PER_HOUR = 30;
const HOUR = 3600000;
const FILTERS = ["all", "photos", "5", "4", "low"];
const SHIPPED_DONE = ["delivered", "picked_up", "done"];
const DIGITAL_DONE = ["paid", "completed"];
const OPEN_DISPUTE = ["open", "info_requested"];
const PHOTO_MIMES = ["image/jpeg", "image/png", "image/webp"];
const COLUMNS = "id, order_id, listing_id, seller_id, buyer_id, stars, body, photos, seller_reply, seller_reply_at, status, created_at, updated_at";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STAR_WORDS = ["", "Poor", "Fair", "Good", "Really good", "Excellent"];

const MESSAGES = {
  notAvailable: "This isn't available.",
  notYours: "Only the buyer of this order can review it.",
  notYet: "You can review this once the order is complete.",
  refunded: "A refunded order can't be reviewed.",
  disputeOpen: "You can review this once the dispute is decided.",
  already: "You have already reviewed this order. You can edit your review.",
  stars: "Choose 1 to 5 stars.",
  bodyLong: "A review is at most " + BODY_MAX + " characters.",
  photos: "Up to " + PHOTOS_MAX + " photos, each one you uploaded here.",
  reviewGone: "This review isn't available.",
  replyEmpty: "Write a reply first.",
  replyLong: "A reply is at most " + REPLY_MAX + " characters.",
  sellerOnly: "Only the seller can reply to this review.",
  reviewsHour: "You can post " + REVIEWS_PER_HOUR + " reviews an hour. Try again later.",
  repliesHour: "You can post " + REPLIES_PER_HOUR + " replies an hour. Try again later.",
  filter: "That filter isn't one of All, With photos, 5 stars, 4 stars or 3 and below.",
  cursor: "That page marker isn't valid.",
  membersOnly: "Reviews are for BizForce members. Join to review what you bought."
};

function isUuid(v) { return typeof v === "string" && UUID_RE.test(v); }
function now(deps) { return deps.now ? deps.now() : new Date().toISOString(); }
function ago(deps, ms) { return new Date(Date.parse(now(deps)) - ms).toISOString(); }
function fail(status, error, extra) { return { status: status, body: Object.assign({ error: error }, extra || {}) }; }
function notAvailable() { return fail(404, MESSAGES.notAvailable, { reason: "not_available" }); }
function chars(s) { return Array.from(String(s || "")).length; }
function quoted(at) { return '"' + String(at) + '"'; }
function encodeCursor(at, id) { return String(at) + "_" + id; }
function decodeCursor(raw) {
  if (raw === undefined || raw === null || raw === "") return { none: true };
  var s = String(raw), i = s.lastIndexOf("_");
  if (i < 1 || s.length > 80) return null;
  var at = s.slice(0, i), id = s.slice(i + 1);
  if (isNaN(Date.parse(at)) || !isUuid(id)) return null;
  return { at: at, id: id };
}
function membersOnly(deps) {
  return { status: 403, body: { error: MESSAGES.membersOnly, reason: "members_only", members_panel: deps.membersPanel ? deps.membersPanel() : null } };
}
async function isMember(deps, viewerId) {
  if (!isUuid(viewerId) || typeof deps.tierOf !== "function") return false;
  return (await deps.tierOf(viewerId)) === "member";
}
function screen(deps, text) { return deps.screened || CP.screenFields({ body: text }, { claims: deps.claims, surface: "public" }); }

/* ── the order: may this buyer review it now? ── */
async function openDispute(sb, orderId) {
  var d = await sb.from("marketplace_disputes").select("id, status").eq("order_id", orderId).maybeSingle();
  if (d.error) throw d.error;
  return !!(d.data && OPEN_DISPUTE.indexOf(d.data.status) !== -1);
}
/* null when reviewable, else the sentence that says why not. The order's own fields only, plus its dispute. */
async function notReviewable(sb, o) {
  if (!o) return MESSAGES.notAvailable;
  if (o.status === "refunded" || o.refunded_at) return MESSAGES.refunded;
  var done = o.is_digital === true ? DIGITAL_DONE.indexOf(o.status) !== -1 : SHIPPED_DONE.indexOf(o.status) !== -1;
  if (!done) return MESSAGES.notYet;
  if (await openDispute(sb, o.id)) return MESSAGES.disputeOpen;
  return null;
}
async function loadOrder(sb, orderId) {
  if (!isUuid(orderId)) return null;
  var r = await sb.from("marketplace_orders").select("id, listing_id, buyer_id, seller_id, status, is_digital, refunded_at, listing_title, created_at").eq("id", orderId).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function loadReview(sb, id) {
  if (!isUuid(id)) return null;
  var r = await sb.from("listing_reviews").select(COLUMNS).eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function blockedBetween(sb, a, b) {
  if (!isUuid(a) || !isUuid(b)) return false;
  return !!(await SF.blockedEitherWay(sb, a, b));
}

/* ── photos: up to 3 of the buyer's own member_media rows, read in one query ── */
async function checkPhotos(deps, viewerId, raw) {
  if (raw === undefined || raw === null) return { photos: [] };
  if (!Array.isArray(raw) || raw.length > PHOTOS_MAX) return { bad: true };
  var ids = [];
  for (var i = 0; i < raw.length; i++) {
    var p = raw[i], w = p && Number(p.w), h = p && Number(p.h);
    if (!p || typeof p !== "object" || !isUuid(p.media_id) || !(Number.isInteger(w) && Number.isInteger(h) && w > 0 && h > 0 && w < 10001 && h < 10001)) return { bad: true };
    if (ids.indexOf(p.media_id) !== -1) return { bad: true };
    ids.push(p.media_id);
  }
  if (!ids.length) return { photos: [] };
  var r = await deps.sb.from("member_media").select("id, user_id, path, mime").in("id", ids).eq("user_id", viewerId);
  if (r.error) throw r.error;
  var byId = {};
  (r.data || []).forEach(function (m) { if (m.user_id === viewerId) byId[m.id] = m; });
  var MM = require("./memberMedia");
  var out = [];
  for (var j = 0; j < raw.length; j++) {
    var m = byId[raw[j].media_id];
    if (!m || PHOTO_MIMES.indexOf(m.mime) === -1) return { bad: true };
    var url = MM.publicUrlFor(m.path, deps.base);
    if (!url || !/^https:\/\//.test(url)) return { bad: true };
    out.push({ media_id: m.id, url: url, w: Number(raw[j].w), h: Number(raw[j].h) });
  }
  return { photos: out };
}
function shownPhotos(list) {
  return (Array.isArray(list) ? list : []).filter(function (p) { return p && typeof p.url === "string" && /^https:\/\//.test(p.url); })
    .slice(0, PHOTOS_MAX).map(function (p) { return { url: p.url, w: Number(p.w) || null, h: Number(p.h) || null }; });
}
function ownPhotos(list) {
  return (Array.isArray(list) ? list : []).filter(function (p) { return p && isUuid(p.media_id) && typeof p.url === "string" && /^https:\/\//.test(p.url); })
    .slice(0, PHOTOS_MAX).map(function (p) { return { media_id: p.media_id, url: p.url, w: Number(p.w) || null, h: Number(p.h) || null }; });
}
function validStars(v) { var n = Number(v); return Number.isInteger(n) && n >= STARS_MIN && n <= STARS_MAX ? n : null; }

/* ── what a review looks like to a viewer ── */
function shape(row, person, viewerId) {
  return {
    id: row.id, stars: row.stars, body: row.body || "", photos: shownPhotos(row.photos),
    reply: row.seller_reply ? { body: row.seller_reply, at: row.seller_reply_at } : null,
    created_at: row.created_at, updated_at: row.updated_at, verified: true,
    author: person || null, mine: !!viewerId && row.buyer_id === viewerId, can_reply: !!viewerId && row.seller_id === viewerId
  };
}

/* ── writing ── */
async function writeReview(deps, viewerId, orderId, b) {
  b = b || {};
  if (!(await isMember(deps, viewerId))) return membersOnly(deps);
  var o = await loadOrder(deps.sb, orderId);
  if (!o) return notAvailable();
  if (o.buyer_id !== viewerId) return fail(403, MESSAGES.notYours, { reason: "not_buyer" });
  if (await blockedBetween(deps.sb, viewerId, o.seller_id)) return notAvailable();
  var why = await notReviewable(deps.sb, o);
  if (why) return fail(409, why, { reason: "not_reviewable" });
  var ex = await deps.sb.from("listing_reviews").select(COLUMNS).eq("order_id", o.id).maybeSingle();
  if (ex.error) throw ex.error;
  if (ex.data && ex.data.status !== "deleted") return fail(409, MESSAGES.already, { reason: "already_reviewed", review_id: ex.data.status === "published" ? ex.data.id : null });
  var parsed = await parseFields(deps, viewerId, b);
  if (parsed.error) return parsed.error;
  if (await reviewsThisHour(deps, viewerId) >= REVIEWS_PER_HOUR) return fail(429, MESSAGES.reviewsHour, { reason: "rate_limited" });
  var at = now(deps), row;
  var fields = { stars: parsed.stars, body: parsed.body, photos: parsed.photos, status: "published", seller_reply: null, seller_reply_at: null, created_at: at, updated_at: at };
  if (ex.data) {   // a review the buyer deleted is written again on the same row
    var up = await deps.sb.from("listing_reviews").update(fields).eq("id", ex.data.id).eq("status", "deleted").select(COLUMNS).maybeSingle();
    if (up.error) throw up.error;
    if (!up.data) return fail(409, MESSAGES.already, { reason: "already_reviewed" });
    row = up.data;
  } else {
    var ins = await deps.sb.from("listing_reviews").insert(Object.assign({ order_id: o.id, listing_id: o.listing_id || null, seller_id: o.seller_id, buyer_id: viewerId }, fields))
      .select(COLUMNS).single();
    if (ins.error) {
      if (ins.error.code === "23505") return fail(409, MESSAGES.already, { reason: "already_reviewed" });
      throw ins.error;
    }
    row = ins.data;
  }
  if (parsed.screened.review) await SF.queueScreenFindings(deps.sb, { object_type: "review", object_id: row.id, owner_id: viewerId }, parsed.screened.review.findings, at);
  await notice(deps, { user_id: o.seller_id, type: "review", title: "New review", message: (await nameOf(deps, viewerId)) + " gave " + (o.listing_title || "your listing") + " " + row.stars + " " + (row.stars === 1 ? "star" : "stars") + ".",
    actor_id: viewerId, object_type: "review", object_id: row.id, link: linkFor(row) });
  var people = await peopleOf(deps, [viewerId]);
  return { status: 201, body: { review: shape(row, people[viewerId], viewerId) } };
}
async function parseFields(deps, viewerId, b) {
  var stars = validStars(b.stars);
  if (stars === null) return { error: fail(400, MESSAGES.stars, { field: "stars" }) };
  var body = typeof b.body === "string" ? b.body.trim() : (b.body === undefined || b.body === null ? "" : null);
  if (body === null) return { error: fail(400, MESSAGES.bodyLong, { field: "body" }) };
  if (chars(body) > BODY_MAX) return { error: fail(400, MESSAGES.bodyLong, { field: "body" }) };
  var ph = await checkPhotos(deps, viewerId, b.photos);
  if (ph.bad) return { error: fail(400, MESSAGES.photos, { field: "photos" }) };
  var screened = body ? screen(deps, body) : { ok: true };
  if (!screened.ok) return { error: { status: 400, body: CP.refusalBody(screened) } };
  return { stars: stars, body: body, photos: ph.photos, screened: screened };
}
async function reviewsThisHour(deps, viewerId) {
  var r = await deps.sb.from("listing_reviews").select("id", { count: "exact", head: true }).eq("buyer_id", viewerId).gt("created_at", ago(deps, HOUR));
  if (r.error) throw r.error;
  if (typeof r.count !== "number") throw new Error("listing_reviews count unavailable");
  return r.count;
}
async function repliesThisHour(deps, viewerId) {
  var r = await deps.sb.from("listing_reviews").select("id", { count: "exact", head: true }).eq("seller_id", viewerId).gt("seller_reply_at", ago(deps, HOUR));
  if (r.error) throw r.error;
  if (typeof r.count !== "number") throw new Error("listing_reviews count unavailable");
  return r.count;
}

async function editReview(deps, viewerId, reviewId, b) {
  b = b || {};
  if (!(await isMember(deps, viewerId))) return membersOnly(deps);
  var r = await loadReview(deps.sb, reviewId);
  if (!r || r.buyer_id !== viewerId || r.status !== "published") return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  if (await blockedBetween(deps.sb, viewerId, r.seller_id)) return notAvailable();
  var parsed = await parseFields(deps, viewerId, b);
  if (parsed.error) return parsed.error;
  var at = now(deps);
  var u = await deps.sb.from("listing_reviews").update({ stars: parsed.stars, body: parsed.body, photos: parsed.photos, updated_at: at })
    .eq("id", r.id).eq("buyer_id", viewerId).eq("status", "published").select(COLUMNS).maybeSingle();
  if (u.error) throw u.error;
  if (!u.data) return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  if (parsed.screened.review) await SF.queueScreenFindings(deps.sb, { object_type: "review", object_id: r.id, owner_id: viewerId }, parsed.screened.review.findings, at);
  var people = await peopleOf(deps, [viewerId]);
  return { status: 200, body: { review: shape(u.data, people[viewerId], viewerId) } };
}

async function deleteReview(deps, viewerId, reviewId) {
  if (!isUuid(viewerId)) return membersOnly(deps);
  var r = await loadReview(deps.sb, reviewId);
  if (!r || r.buyer_id !== viewerId || r.status === "deleted") return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  var u = await deps.sb.from("listing_reviews").update({ status: "deleted", body: "", photos: [], seller_reply: null, seller_reply_at: null, updated_at: now(deps) })
    .eq("id", r.id).eq("buyer_id", viewerId).select("id").maybeSingle();
  if (u.error) throw u.error;
  if (!u.data) return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  return { status: 200, body: { deleted: true } };
}

async function reply(deps, viewerId, reviewId, b) {
  b = b || {};
  if (!(await isMember(deps, viewerId))) return membersOnly(deps);
  var r = await loadReview(deps.sb, reviewId);
  if (!r || r.status !== "published") return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  if (r.seller_id !== viewerId) return fail(403, MESSAGES.sellerOnly, { reason: "not_seller" });
  if (await blockedBetween(deps.sb, viewerId, r.buyer_id)) return notAvailable();
  var text = typeof b.body === "string" ? b.body.trim() : "";
  if (!text) return fail(400, MESSAGES.replyEmpty, { field: "body" });
  if (chars(text) > REPLY_MAX) return fail(400, MESSAGES.replyLong, { field: "body" });
  var screened = screen(deps, text);
  if (!screened.ok) return { status: 400, body: CP.refusalBody(screened) };
  if (await repliesThisHour(deps, viewerId) >= REPLIES_PER_HOUR) return fail(429, MESSAGES.repliesHour, { reason: "rate_limited" });
  var at = now(deps), first = !r.seller_reply;
  var u = await deps.sb.from("listing_reviews").update({ seller_reply: text, seller_reply_at: at, updated_at: at })
    .eq("id", r.id).eq("seller_id", viewerId).eq("status", "published").select(COLUMNS).maybeSingle();
  if (u.error) throw u.error;
  if (!u.data) return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  if (screened.review) await SF.queueScreenFindings(deps.sb, { object_type: "review", object_id: r.id, owner_id: viewerId }, screened.review.findings, at);
  if (first && r.buyer_id) await notice(deps, { user_id: r.buyer_id, type: "review", title: "The seller replied", message: (await nameOf(deps, viewerId)) + " replied to your review.",
    actor_id: viewerId, object_type: "review", object_id: r.id, link: linkFor(r) });
  var people = await peopleOf(deps, [u.data.buyer_id]);
  return { status: 200, body: { review: shape(u.data, people[u.data.buyer_id], viewerId) } };
}

async function deleteReply(deps, viewerId, reviewId) {
  if (!isUuid(viewerId)) return membersOnly(deps);
  var r = await loadReview(deps.sb, reviewId);
  if (!r || r.status !== "published" || !r.seller_reply) return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  if (r.seller_id !== viewerId) return fail(403, MESSAGES.sellerOnly, { reason: "not_seller" });
  var u = await deps.sb.from("listing_reviews").update({ seller_reply: null, seller_reply_at: null, updated_at: now(deps) })
    .eq("id", r.id).eq("seller_id", viewerId).select("id").maybeSingle();
  if (u.error) throw u.error;
  return { status: 200, body: { reply_deleted: true } };
}

/* ── a report: lib/safety.js fileReport, object type "review" ── */
async function report(deps, viewerId, reviewId, b) {
  b = b || {};
  if (!isUuid(reviewId)) return fail(404, MESSAGES.reviewGone, { reason: "not_available" });
  return SF.fileReport(deps.sb, viewerId, { object_type: "review", object_id: reviewId, reason: b.reason, detail: b.detail }, now(deps));
}

/* ── reading ── */
async function list(deps, viewerId, where, rawFilter, rawBefore) {
  var filter = rawFilter === undefined || rawFilter === null || rawFilter === "" ? "all" : String(rawFilter);
  if (FILTERS.indexOf(filter) === -1) return fail(400, MESSAGES.filter, { field: "filter" });
  var c = decodeCursor(rawBefore);
  if (!c) return fail(400, MESSAGES.cursor);
  var key = where.listing_id ? "listing_id" : "seller_id", id = where.listing_id || where.seller_id;
  if (!isUuid(id)) return notAvailable();
  var viewer = isUuid(viewerId) ? viewerId : null;
  if (key === "seller_id" && viewer && await blockedBetween(deps.sb, viewer, id)) return notAvailable();
  if (key === "listing_id") {
    var hl = await SF.hiddenAmong(deps.sb, "listing", [id]);
    if (hl.has(id)) return notAvailable();
  }
  var q = deps.sb.from("listing_reviews").select(COLUMNS).eq(key, id).eq("status", "published");
  if (filter === "photos") q = q.neq("photos", "[]");
  else if (filter === "5") q = q.eq("stars", 5);
  else if (filter === "4") q = q.eq("stars", 4);
  else if (filter === "low") q = q.lt("stars", 4);
  if (!c.none) q = q.or("created_at.lt." + quoted(c.at) + ",and(created_at.eq." + quoted(c.at) + ",id.lt." + c.id + ")");
  var r = await q.order("created_at", { ascending: false }).order("id", { ascending: false }).limit(PAGE + 1);
  if (r.error) throw r.error;
  var rows = r.data || [], page = rows.slice(0, PAGE);
  var hidden = await SF.hiddenAmong(deps.sb, "review", page.map(function (x) { return x.id; }));
  var blocked = viewer ? await SF.blockedIds(deps.sb, viewer) : new Set();
  var kept = page.filter(function (x) {
    if (hidden.has(x.id)) return false;
    if (x.buyer_id && blocked.has(x.buyer_id)) return false;
    if (key === "listing_id" && x.seller_id && blocked.has(x.seller_id)) return false;
    return true;
  });
  var people = await peopleOf(deps, kept.map(function (x) { return x.buyer_id; }));
  var last = page[page.length - 1];
  return { status: 200, body: { reviews: kept.map(function (x) { return shape(x, people[x.buyer_id], viewer); }), filter: filter,
    next_before: rows.length > PAGE && last ? encodeCursor(last.created_at, last.id) : null } };
}

/* The summary through review_summary (222c). No published reviews: count 0, average null; the page shows nothing. */
async function summary(deps, where) {
  var listing = where.listing_id || null, seller = where.seller_id || null;
  if (!isUuid(listing) && !isUuid(seller)) return notAvailable();
  if (listing && !isUuid(listing)) return notAvailable();
  if (seller && !isUuid(seller)) return notAvailable();
  var r = await deps.sb.rpc("review_summary", { p_listing: listing, p_seller: seller });
  if (r.error) throw r.error;
  var s = Array.isArray(r.data) ? r.data[0] : r.data;
  var count = s ? Number(s.review_count) || 0 : 0;
  var stars = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
  if (count) [5, 4, 3, 2, 1].forEach(function (n) { stars[n] = Number(s["stars_" + n]) || 0; });
  var avg = count && s.average_stars !== null && s.average_stars !== undefined ? Math.round(Number(s.average_stars) * 10) / 10 : null;
  return { status: 200, body: { count: count, average: avg, stars: stars } };
}

/* The buyer's own orders and whether each may be reviewed now, with what the Write a review sheet shows. One read each. */
async function mine(deps, viewerId) {
  if (!isUuid(viewerId)) return notAvailable();
  var o = await deps.sb.from("marketplace_orders").select("id, listing_id, buyer_id, seller_id, status, is_digital, refunded_at, listing_title, created_at")
    .eq("buyer_id", viewerId).order("created_at", { ascending: false }).limit(200);
  if (o.error) throw o.error;
  var orders = o.data || [];
  if (!orders.length) return { status: 200, body: { orders: {} } };
  var ids = orders.map(function (x) { return x.id; });
  var rv = await deps.sb.from("listing_reviews").select(COLUMNS).in("order_id", ids);
  if (rv.error) throw rv.error;
  var dp = await deps.sb.from("marketplace_disputes").select("order_id, status").in("order_id", ids);
  if (dp.error) throw dp.error;
  var ls = await listingPhotos(deps.sb, orders.map(function (x) { return x.listing_id; }));
  var byOrder = {}, open = {};
  (rv.data || []).forEach(function (x) { byOrder[x.order_id] = x; });
  (dp.data || []).forEach(function (x) { if (OPEN_DISPUTE.indexOf(x.status) !== -1) open[x.order_id] = true; });
  var sellers = await peopleOf(deps, orders.map(function (x) { return x.seller_id; }));
  var out = {};
  orders.forEach(function (x) {
    var done = x.is_digital === true ? DIGITAL_DONE.indexOf(x.status) !== -1 : SHIPPED_DONE.indexOf(x.status) !== -1;
    var reviewable = done && x.status !== "refunded" && !x.refunded_at && !open[x.id];
    var rev = byOrder[x.id];
    var s = sellers[x.seller_id];
    out[x.id] = {
      reviewable: reviewable,
      // the buyer's own photos keep their media_id, so an edit can send the ones kept back unchanged
      review: rev && rev.status === "published" ? { id: rev.id, stars: rev.stars, body: rev.body || "", photos: ownPhotos(rev.photos) } : null,
      locked: !!(rev && (rev.status === "hidden" || rev.status === "removed")),
      title: x.listing_title || "your item", photo: ls[x.listing_id] || null, bought_at: x.created_at,
      seller_name: s ? (s.name || (s.username ? "@" + s.username : null)) : null
    };
  });
  return { status: 200, body: { orders: out } };
}
async function listingPhotos(sb, ids) {
  var list = [...new Set((ids || []).filter(isUuid))], out = {};
  if (!list.length) return out;
  var r = await sb.from("marketplace_listings").select("id, media").in("id", list);
  if (r.error) throw r.error;
  (r.data || []).forEach(function (l) {
    var m = (Array.isArray(l.media) ? l.media : []).filter(function (x) { return x && typeof x.url === "string" && /^https:\/\//.test(x.url) && (!x.type || /image|photo/.test(String(x.type))); })[0];
    if (m) out[l.id] = m.url;
  });
  return out;
}

/* ── moderation: an owner's decision on a review sets its status, as posts' do (lib/moderation.js) ── */
async function applyDecision(sb, row, state) {
  if (!row || row.object_type !== "review" || !isUuid(row.object_id)) return { changed: false };
  var r = await sb.from("listing_reviews").select("id, listing_id, status").eq("id", row.object_id).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || r.data.status === "deleted") return { changed: false };
  if (r.data.status === "removed" && state !== "removed") return { changed: false };
  var to = state === "kept" ? "published" : state;
  if (["published", "hidden", "removed"].indexOf(to) === -1) return { changed: false };
  var u = await sb.from("listing_reviews").update({ status: to }).eq("id", r.data.id);
  if (u.error) throw u.error;
  return { changed: true, published: false, link: r.data.listing_id ? "/listing.html?id=" + r.data.listing_id : null };
}
/* lib/safety.js's item lookup for a reported review: its buyer, text, photos and listing. */
async function itemFor(sb, id) {
  var r = await sb.from("listing_reviews").select("id, listing_id, buyer_id, stars, body, photos, status").eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || r.data.status === "deleted") return null;
  return { owner_id: r.data.buyer_id, title: "A " + r.data.stars + "-star review", text: r.data.body || "",
    link: r.data.listing_id ? "/listing.html?id=" + r.data.listing_id : null, media: shownPhotos(r.data.photos).map(function (p) { return { url: p.url, type: "image" }; }) };
}

/* ── small helpers ── */
function linkFor(row) { return row.listing_id ? "/listing.html?id=" + row.listing_id + "#reviews" : "/my-purchases.html"; }
async function peopleOf(deps, ids) { return require("./posts").peopleById(deps.sb, ids); }
async function nameOf(deps, id) { return require("./posts").nameOf(deps, id); }
async function notice(deps, row) {
  try {
    var ins = await deps.sb.from("notifications").insert(Object.assign({ read: false, created_at: now(deps) }, row));
    if (ins.error) { console.warn("[reviews] a notice could not be written (" + (ins.error.code || "error") + "); the review stands."); return false; }
  } catch (e) { console.warn("[reviews] a notice could not be written; the review stands."); return false; }
  if (typeof deps.push === "function") {
    try { await deps.push(row.user_id, { title: row.title, body: row.message, url: row.link || "/inbox.html?tab=notifications" }); }
    catch (e) { console.warn("[reviews] a push could not be sent; the notice stands."); }
  }
  return true;
}

module.exports = {
  STARS_MIN, STARS_MAX, BODY_MAX, REPLY_MAX, PHOTOS_MAX, PAGE, REVIEWS_PER_HOUR, REPLIES_PER_HOUR, FILTERS, SHIPPED_DONE, DIGITAL_DONE,
  OPEN_DISPUTE, STAR_WORDS, COLUMNS, MESSAGES,
  notReviewable, checkPhotos, shape, writeReview, editReview, deleteReview, reply, deleteReply, report, list, summary, mine,
  applyDecision, itemFor, encodeCursor, decodeCursor
};
