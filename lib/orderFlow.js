"use strict";

/* NAMED (Nov 29 2026, CB3, migration 212): an order after the sale. Built to the owner-approved boards CB3SellerShip,
   CB3BuyerShipped, CB3Refund, CB3Dispute, CB3ModDispute and CB3Pickup.

   THE OWNER'S RULES:
     1. a shipped order becomes Delivered 14 days after it shipped; a pickup or service order becomes Picked up / Done 14 days
        after it was paid, if nobody taps (autoCompleteTick, hourly; no BizCash moves). An order with an open dispute waits.
     2. the seller can refund in full any time until the order is closed (closed = 30 days after paying with no open dispute,
        or a dispute decided; a refund closes it too);
     3. the buyer opens one dispute per order within 30 days of paying; the seller can answer; the owner decides in Moderation
        (Refund the buyer in full / Side with the seller / Ask both for more, once, which lets each side add one more reply);
     4. a refund reaches a buyer whose membership has since lapsed; a test account never receives BizCash (212d refuses it);
     5. an owner-decided refund with a seller short of BizCash moves what the seller has now, records the rest
        (marketplace_refund_debts), pauses the seller's active listings, and debtTick (hourly, ENABLE_REFUND_DEBTS) completes
        the rest as soon as the seller has it; then the paused listings go back on sale (212e).

   WHO MOVES AN ORDER (and from which status; 'completed' is the status orders had before 212 and counts as paid):
     ship         the seller, an order that ships, paid -> shipped (carrier and tracking number optional; USPS by default)
     deliver      the buyer, an order that ships, shipped -> delivered
     picked_up    the buyer ("I picked it up"), a local pickup order, paid -> picked_up
     handed_over  the seller ("Handed over"), a local pickup order, paid -> picked_up
     done         the buyer ("It is done"), a service order, paid -> done
   A digital order has no move: Paid, then Download (My Purchases).

   THE ORDER'S KIND is read, never stored: digital when is_digital; a service when its listing's listing_kind is 'service';
   ships when the order carries a ship-to name (211e-2 stores one exactly when the item ships); otherwise local pickup.

   DISPUTE PHOTOS are private: up to 4 per reply, JPEG, PNG or WebP, 600 KB at most (the post photo rules, lib/postMedia.js),
   sniffed and stripped of metadata (lib/memberMedia.js checkFile), stored in the private bf-digital-goods bucket under
   disputes/<order id>/<account id>/<32 random hex>.<ext>, and shown only as 10-minute signed links to the buyer, the seller
   and the owner. No public URL is ever made. */

const crypto = require("crypto");
const MM = require("./memberMedia");
const PM = require("./postMedia");
const IB = require("./inbound");

const DAY_MS = 24 * 60 * 60 * 1000;
const AUTO_DAYS = 14, CLOSE_DAYS = 30;
const PAID = ["paid", "completed"];
const OPEN_DISPUTE = ["open", "info_requested"];
const PHOTO_BUCKET = "bf-digital-goods";
const PHOTO_FOLDER = "disputes";
const PHOTOS_MAX = 4;
const PHOTO_EXTS = ["jpg", "png", "webp"];
const SIGNED_SECONDS = 600;
const TEXT_MAX = 2000, TRACK_MAX = 60, REASON_MAX = 300, NOTE_MAX = 1000;

const CARRIERS = Object.freeze({
  usps:  { label: "USPS",  url: "https://tools.usps.com/go/TrackConfirmAction?tLabels=" },
  ups:   { label: "UPS",   url: "https://www.ups.com/track?loc=en_US&tracknum=" },
  fedex: { label: "FedEx", url: "https://www.fedex.com/fedextrack/?trknbr=" },
  dhl:   { label: "DHL",   url: "https://www.dhl.com/us-en/home/tracking/tracking-express.html?submit=1&tracking-id=" },
  other: { label: "Other", url: null }
});
const REASONS = Object.freeze({ never_arrived: "Never arrived", not_as_described: "Not as described", damaged: "Damaged", other: "Other" });

const MOVES = Object.freeze({
  ship:        { who: "seller", kind: "ship",    from: PAID,        to: "shipped",   stamp: "shipped_at" },
  deliver:     { who: "buyer",  kind: "ship",    from: ["shipped"], to: "delivered", stamp: "delivered_at" },
  picked_up:   { who: "buyer",  kind: "pickup",  from: PAID,        to: "picked_up", stamp: "delivered_at" },
  handed_over: { who: "seller", kind: "pickup",  from: PAID,        to: "picked_up", stamp: "delivered_at" },
  done:        { who: "buyer",  kind: "service", from: PAID,        to: "done",      stamp: "delivered_at" }
});

const MESSAGES = {
  notFound: "That order could not be found.",
  notYours: "Only the other side of this order can do that.",
  wrongKind: "That step is not part of this order.",
  wrongStep: "This order is not at that step. Reload the page to see where it is.",
  changed: "This order changed just now. Reload the page.",
  carrier: "Choose USPS, UPS, FedEx, DHL or Other.",
  tracking: "A tracking number is letters, numbers, spaces and dashes, up to 60.",
  refundReason: "The reason is at most 300 characters.",
  refunded: "This order was already refunded.",
  closed: "This order is closed, so it can no longer be refunded here.",
  short: "Your wallet does not hold enough BizCash for this refund yet.",
  testBuyer: "This buyer is a test account, and a test account never receives BizCash.",
  notBizcash: "This order was not paid with BizCash, so it cannot be refunded here.",
  unavailable: "Refunds are not available just now. Try again soon.",
  disputeLate: "A dispute can be opened within 30 days of paying.",
  disputeTwice: "This order already has a dispute.",
  disputeRefunded: "This order was refunded, so there is nothing to dispute.",
  disputeCard: "This order was paid by card, so BizForce cannot take a dispute about it here. Write to support from Help.",
  disputeReason: "Choose what happened: Never arrived, Not as described, Damaged or Other.",
  disputeDetails: "Tell BizForce what happened, in up to 2,000 characters.",
  disputeNone: "This order has no dispute.",
  answerText: "Write your answer, in up to 2,000 characters.",
  answerDone: "You cannot add more to this dispute now.",
  photosMany: "Add up to 4 photos.",
  photoType: "A photo must be a JPEG, PNG or WebP picture.",
  photoBig: "A photo is at most 600 KB. The page makes photos smaller before sending them; if this one is still too big, try another.",
  photoStored: "A photo could not be stored. Try again.",
  decideAction: "Choose Refund the buyer in full, Side with the seller, or Ask both for more.",
  decideNote: "The note is at most 1,000 characters.",
  decided: "This dispute was already decided.",
  askedOnce: "Both sides were already asked for more.",
  pausedForDebt: "This listing is paused until the rest of a refund is paid from your wallet. It goes back on sale by itself then."
};

function isUuid(v) { return typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v); }
function ms(iso) { const t = Date.parse(iso || ""); return isNaN(t) ? null : t; }
function clip(s, n) { s = String(s == null ? "" : s); return s.length > n ? s.slice(0, n - 1) + "..." : s; }
function bfc(n) { return Math.round(Number(n) || 0).toLocaleString("en-US") + " BFC"; }
function trimText(v) { return typeof v === "string" ? v.replace(/\r\n/g, "\n").trim() : ""; }
function link(order) { return isUuid(order && order.id) ? "/order.html?id=" + order.id : "/my-purchases.html"; }
function numberText(o) { const n = Number(o && o.order_number); return Number.isInteger(n) && n > 0 ? "BF-" + n : null; }

function kindOf(order, listingKind) {
  const o = order || {};
  if (o.is_digital === true) return "digital";
  if (listingKind === "service") return "service";
  if (typeof o.ship_name === "string" && o.ship_name.trim()) return "ship";
  return "pickup";
}
function roleOf(order, userId) {
  const o = order || {};
  if (!userId) return null;
  if (userId === o.buyer_id) return "buyer";
  if (userId === o.seller_id) return "seller";
  return null;
}
function disputeOpen(dispute) { return !!dispute && OPEN_DISPUTE.indexOf(dispute.status) !== -1; }
function isBizcash(order) { const o = order || {}; return (o.payment_method || "bfc") === "bfc" && Number(o.amount_bfc) > 0; }
/* Rule 2: closed = refunded, a dispute decided, closed_at written, or 30 days after paying with no open dispute. */
function isClosed(order, dispute, nowMs) {
  const o = order || {};
  if (o.closed_at || o.status === "refunded") return true;
  if (dispute && (dispute.status === "refunded" || dispute.status === "seller_won")) return true;
  const paid = ms(o.created_at);
  return !disputeOpen(dispute) && paid !== null && nowMs - paid > CLOSE_DAYS * DAY_MS;
}
function inDisputeWindow(order, nowMs) { const paid = ms(order && order.created_at); return paid !== null && !(nowMs - paid > CLOSE_DAYS * DAY_MS); }

function trackUrl(carrier, number) {
  const c = CARRIERS[carrier];
  if (!c || !c.url || typeof number !== "string" || !number) return null;
  return c.url + encodeURIComponent(number);
}
/* The ship form: { ok, carrier, tracking } or { ok: false, status, error, field }. The carrier defaults to USPS (the board). */
function readShip(body) {
  const b = body || {};
  const carrier = b.carrier === undefined || b.carrier === null || b.carrier === "" ? "usps" : b.carrier;
  if (typeof carrier !== "string" || !Object.prototype.hasOwnProperty.call(CARRIERS, carrier)) return { ok: false, status: 400, error: MESSAGES.carrier, field: "carrier" };
  let t = b.tracking_number;
  if (t === undefined || t === null) t = "";
  if (typeof t !== "string") return { ok: false, status: 400, error: MESSAGES.tracking, field: "tracking_number" };
  t = t.trim().replace(/\s+/g, " ");
  if (t && (t.length > TRACK_MAX || !/^[A-Za-z0-9 -]+$/.test(t))) return { ok: false, status: 400, error: MESSAGES.tracking, field: "tracking_number" };
  return { ok: true, carrier: carrier, tracking: t ? t.replace(/ /g, "") : null };
}

/* null when the move is allowed, else the refusal { status, body }. */
function moveRefusal(action, order, role, kind) {
  const m = MOVES[action];
  if (!m) return { status: 400, body: { error: MESSAGES.wrongStep, reason: "unknown_step" } };
  if (!role) return { status: 404, body: { error: MESSAGES.notFound } };
  if (role !== m.who) return { status: 403, body: { error: MESSAGES.notYours, reason: "not_yours" } };
  if (kind !== m.kind) return { status: 409, body: { error: MESSAGES.wrongKind, reason: "wrong_kind" } };
  if (m.from.indexOf(order.status) === -1) return { status: 409, body: { error: MESSAGES.wrongStep, reason: "wrong_step" } };
  return null;
}

/* ── notices (in-app and Web Push), each opening the order page ── */
function notice(userId, title, message, order, actorId) {
  return { user_id: userId, type: "order", title: title, message: clip(message, 1000), actor_id: isUuid(actorId) ? actorId : null,
    object_type: "order", object_id: isUuid(order && order.id) ? order.id : null, link: link(order) };
}
function itemOf(o) { return clip((o && o.listing_title) || "your order", 120); }
function moveNotices(action, order, auto) {
  const o = order || {}, item = itemOf(o), num = numberText(o);
  const n = num ? " (Order " + num + ")" : "";
  if (action === "ship") {
    const c = CARRIERS[o.carrier];
    return [notice(o.buyer_id, "Your order shipped", item + n + " is on its way" + (c && o.carrier !== "other" ? " with " + c.label : "") + ".", o, o.seller_id)];
  }
  if (action === "deliver") return [notice(o.seller_id, "Delivered", auto ? item + n + " was marked delivered 14 days after it shipped." : "The buyer marked " + item + n + " delivered.", o, auto ? null : o.buyer_id)];
  if (action === "picked_up") return [notice(o.seller_id, "Picked up", auto ? item + n + " was marked picked up 14 days after it was paid." : "The buyer picked up " + item + n + ".", o, auto ? null : o.buyer_id)];
  if (action === "done") return [notice(o.seller_id, "Done", auto ? item + n + " was marked done 14 days after it was paid." : "The buyer marked " + item + n + " done.", o, auto ? null : o.buyer_id)];
  return [];   // handed_over: the seller tapped it, nobody else is told
}
function refundNotices(order, reason) {
  const o = order || {}, item = itemOf(o), amount = bfc(o.amount_bfc);
  return [notice(o.buyer_id, "You were refunded", amount + " for " + item + " is back in your wallet." + (reason ? " The seller said: " + clip(reason, 300) : ""), o, o.seller_id),
    notice(o.seller_id, "Refund sent", "You refunded " + amount + " to the buyer of " + item + ". The order is closed.", o, null)];
}
function disputeOpenedNotices(order, ownerIds) {
  const o = order || {}, item = itemOf(o), num = numberText(o);
  const out = [notice(o.seller_id, "A dispute was opened", "The buyer opened a dispute about " + item + (num ? " (Order " + num + ")" : "") + ". You can answer it on the order page.", o, o.buyer_id)];
  (ownerIds || []).filter(function (id) { return isUuid(id) && id !== o.seller_id && id !== o.buyer_id; }).forEach(function (id) {
    out.push(Object.assign(notice(id, "New dispute to decide", "A dispute about " + item + (num ? " (Order " + num + ")" : "") + " is waiting in Moderation.", o, o.buyer_id), { link: "/moderation.html?tab=disputes" }));
  });
  return out;
}
function decidedNotices(order, outcome, owed, note) {
  const o = order || {}, item = itemOf(o), amount = bfc(o.amount_bfc), extra = note ? " BizForce said: " + clip(note, 300) : "";
  if (outcome === "refunded") {
    return [notice(o.buyer_id, "Dispute decided: refunded", "BizForce refunded you in full for " + item + ": " + amount + (owed > 0 ? ", " + bfc(Number(o.amount_bfc) - owed) + " now and the rest as soon as the seller has it." : " is back in your wallet.") + extra, o, null),
      notice(o.seller_id, "Dispute decided: refunded", "BizForce refunded the buyer of " + item + " in full (" + amount + ")." + (owed > 0 ? " Your wallet was short by " + bfc(owed) + "; your listings are paused until it is paid, and it is taken from your wallet as soon as you have it." : "") + extra, o, null)];
  }
  if (outcome === "seller_won") {
    return [notice(o.buyer_id, "Dispute decided", "BizForce reviewed both sides of the dispute about " + item + " and sided with the seller. The order is closed." + extra, o, null),
      notice(o.seller_id, "Dispute decided", "BizForce reviewed both sides of the dispute about " + item + " and sided with you. The order is closed." + extra, o, null)];
  }
  // info_requested
  return [notice(o.buyer_id, "BizForce asked for more", "BizForce needs more about the dispute over " + item + ". Add one more reply on the order page." + extra, o, null),
    notice(o.seller_id, "BizForce asked for more", "BizForce needs more about the dispute over " + item + ". Add one more reply on the order page." + extra, o, null)];
}
function settledNotices(order) {
  const o = order || {}, item = itemOf(o);
  return [notice(o.buyer_id, "Your refund is complete", "The rest of your refund for " + item + " is in your wallet.", o, null),
    notice(o.seller_id, "Refund paid", "The refund for " + item + " is paid in full. Listings paused for it are back on sale.", o, null)];
}
async function tell(deps, rows) {
  for (const row of rows || []) await IB.notify(deps.sb, deps.push, row);
}
async function ownerIds(sb) {
  const r = await sb.from("users").select("id").eq("role", "admin");
  if (r.error) { console.warn("[orders] the owner accounts could not be read:", r.error.message || r.error); return []; }
  return (r.data || []).map(function (u) { return u.id; }).filter(isUuid);
}

/* ── reading an order for its parties ── */
async function readOrder(sb, orderId) {
  if (!isUuid(orderId)) return null;
  const r = await sb.from("marketplace_orders").select("*").eq("id", orderId).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}
async function listingKindOf(sb, order) {
  if (!order || !isUuid(order.listing_id)) return null;
  const r = await sb.from("marketplace_listings").select("listing_kind").eq("id", order.listing_id).maybeSingle();
  if (r.error) throw r.error;
  return r.data ? r.data.listing_kind || null : null;
}
async function readDispute(sb, orderId) {
  const r = await sb.from("marketplace_disputes").select("*").eq("order_id", orderId).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}

/* A status move. deps = { sb, push, nowIso }. { status, body: { order } } or the refusal. */
async function move(deps, orderId, userId, action, body) {
  const order = await readOrder(deps.sb, orderId);
  const role = roleOf(order, userId);
  if (!order || !role) return { status: 404, body: { error: MESSAGES.notFound } };
  const kind = kindOf(order, await listingKindOf(deps.sb, order));
  const refusal = moveRefusal(action, order, role, kind);
  if (refusal) return refusal;
  const m = MOVES[action], at = deps.nowIso();
  const patch = { status: m.to };
  patch[m.stamp] = at;
  if (action === "ship") {
    const s = readShip(body);
    if (!s.ok) return { status: s.status, body: { error: s.error, field: s.field } };
    patch.carrier = s.carrier; patch.tracking_number = s.tracking;
  }
  const u = await deps.sb.from("marketplace_orders").update(patch).eq("id", order.id).in("status", m.from).select("*").maybeSingle();
  if (u.error) throw u.error;
  if (!u.data) return { status: 409, body: { error: MESSAGES.changed, reason: "changed" } };
  await tell(deps, moveNotices(action, u.data, false));
  return { status: 200, body: { order: u.data } };
}

/* The refund rpc's refusal words, as answers. */
function refundRefusal(error) {
  const m = String((error && error.message) || "");
  if (error && (error.code === "PGRST202" || /Could not find the function/i.test(m))) return { status: 503, body: { error: MESSAGES.unavailable, reason: "refund_unavailable" } };
  if (m.indexOf("order already refunded") !== -1) return { status: 409, body: { error: MESSAGES.refunded, reason: "refunded" } };
  if (m.indexOf("order closed") !== -1) return { status: 409, body: { error: MESSAGES.closed, reason: "closed" } };
  if (m.indexOf("insufficient balance") !== -1) return { status: 409, body: { error: MESSAGES.short, reason: "short" } };
  if (m.indexOf("refund_test_buyer") !== -1) return { status: 409, body: { error: MESSAGES.testBuyer, reason: "test_buyer" } };
  if (m.indexOf("order not paid in bizcash") !== -1) return { status: 409, body: { error: MESSAGES.notBizcash, reason: "not_bizcash" } };
  if (m.indexOf("not the seller") !== -1 || m.indexOf("not the owner") !== -1) return { status: 403, body: { error: MESSAGES.notYours, reason: "not_yours" } };
  if (m.indexOf("no open dispute") !== -1) return { status: 409, body: { error: MESSAGES.decided, reason: "decided" } };
  if (m.indexOf("order not found") !== -1) return { status: 404, body: { error: MESSAGES.notFound } };
  return null;
}
function rpcRow(data) { return Array.isArray(data) ? data[0] || null : data || null; }

/* The seller's full refund (CB3Refund). */
async function sellerRefund(deps, orderId, userId, body) {
  const order = await readOrder(deps.sb, orderId);
  const role = roleOf(order, userId);
  if (!order || !role) return { status: 404, body: { error: MESSAGES.notFound } };
  if (role !== "seller") return { status: 403, body: { error: MESSAGES.notYours, reason: "not_yours" } };
  const reason = trimText(body && body.reason);
  if (reason.length > REASON_MAX) return { status: 400, body: { error: MESSAGES.refundReason, field: "reason" } };
  if (order.status === "refunded") return { status: 409, body: { error: MESSAGES.refunded, reason: "refunded" } };
  if (!isBizcash(order)) return { status: 409, body: { error: MESSAGES.notBizcash, reason: "not_bizcash" } };
  if (isClosed(order, await readDispute(deps.sb, order.id), Date.parse(deps.nowIso()))) return { status: 409, body: { error: MESSAGES.closed, reason: "closed" } };
  const r = await deps.sb.rpc("bfc_refund_order", { p_order: order.id, p_actor: userId, p_mode: "seller", p_reason: reason || null });
  if (r.error) { const known = refundRefusal(r.error); if (known) return known; throw r.error; }
  const after = await readOrder(deps.sb, order.id);
  await tell(deps, refundNotices(after || order, reason || null));
  return { status: 200, body: { order: after, refunded: (rpcRow(r.data) || {}).refunded || 0 } };
}

/* ── dispute photos: private, signed only ── */
function photoKey(orderId, userId, ext, randomBytes) {
  return PHOTO_FOLDER + "/" + String(orderId).toLowerCase() + "/" + String(userId).toLowerCase() + "/" + Buffer.from((randomBytes || crypto.randomBytes)(16)).toString("hex") + "." + ext;
}
const PHOTO_KEY_RE = /^disputes\/[0-9a-f-]{36}\/[0-9a-f-]{36}\/[0-9a-f]{32}\.(jpg|png|webp)$/;
function isPhotoKey(key, orderId) { return typeof key === "string" && PHOTO_KEY_RE.test(key) && key.split("/")[1] === String(orderId || "").toLowerCase(); }
/* Checks every file first (nothing is stored when one is refused), then stores them. deps = { storage, guard, account, release }.
   { ok: true, keys } or { ok: false, status, body }. */
async function storePhotos(deps, orderId, userId, files) {
  const list = Array.isArray(files) ? files : [];
  if (list.length > PHOTOS_MAX) return { ok: false, status: 400, body: { error: MESSAGES.photosMany, reason: "photos_many" } };
  const checked = [];
  for (const f of list) {
    if (f && f.buffer && f.buffer.length > PM.PHOTO_MAX_BYTES) return { ok: false, status: 413, body: { error: MESSAGES.photoBig, reason: "too_big" } };
    let c;
    try { c = MM.checkFile(f); } catch (refusal) {
      if (refusal instanceof MM.MediaRefused) return { ok: false, status: refusal.status, body: { error: refusal.message, reason: refusal.reason } };
      throw refusal;
    }
    if (PHOTO_EXTS.indexOf(c.ext) === -1) return { ok: false, status: 415, body: { error: MESSAGES.photoType, reason: "type" } };
    if (c.size > PM.PHOTO_MAX_BYTES) return { ok: false, status: 413, body: { error: MESSAGES.photoBig, reason: "too_big" } };
    checked.push(c);
  }
  const keys = [];
  const undo = async function () {
    if (keys.length) { try { await deps.storage.from(PHOTO_BUCKET).remove(keys); } catch (e) { /* the release below still runs */ } }
    for (const k of keys) await deps.release(PHOTO_BUCKET, k);
  };
  for (const c of checked) {
    const full = await deps.guard(c.size);
    if (full) { await undo(); return { ok: false, status: full.status, body: full.body }; }
    const key = photoKey(orderId, userId, c.ext);
    const counted = await deps.account(PHOTO_BUCKET, key, c.size);
    if (counted) { await undo(); return { ok: false, status: counted.status, body: counted.body }; }
    const put = await deps.storage.from(PHOTO_BUCKET).upload(key, c.bytes, { contentType: c.mime, upsert: false });
    if (put.error) { await deps.release(PHOTO_BUCKET, key); await undo(); return { ok: false, status: 502, body: { error: MESSAGES.photoStored } }; }
    keys.push(key);
  }
  return { ok: true, keys: keys, undo: undo };
}
/* Short signed links for the keys of this order (any other key is dropped). Never a public URL. */
async function signPhotos(storage, orderId, keys) {
  const mine = (Array.isArray(keys) ? keys : []).filter(function (k) { return isPhotoKey(k, orderId); }).slice(0, PHOTOS_MAX);
  if (!mine.length) return [];
  try {
    const r = await storage.from(PHOTO_BUCKET).createSignedUrls(mine, SIGNED_SECONDS);
    if (r.error) throw r.error;
    return (r.data || []).map(function (x) { return x && !x.error && typeof x.signedUrl === "string" ? x.signedUrl : null; }).filter(Boolean);
  } catch (e) { console.warn("[orders] dispute photos could not be signed:", (e && e.message) || e); return []; }
}

/* What a party (or the owner) sees of a dispute. viewer: "buyer", "seller" or "owner". */
async function disputeView(storage, dispute, viewer) {
  const d = dispute;
  if (!d) return null;
  const open = OPEN_DISPUTE.indexOf(d.status) !== -1;
  const asked = d.status === "info_requested";
  const sign = function (k) { return signPhotos(storage, d.order_id, k); };
  return {
    id: d.id, status: d.status, reason: d.reason, reason_label: REASONS[d.reason] || "Other", details: d.details || "", photos: await sign(d.photos),
    created_at: d.created_at || null, seller_reply: d.seller_reply || null, seller_photos: await sign(d.seller_photos), seller_replied_at: d.seller_replied_at || null,
    info_asked_at: d.info_asked_at || null, buyer_more: d.buyer_more || null, buyer_more_photos: await sign(d.buyer_more_photos),
    seller_more: d.seller_more || null, seller_more_photos: await sign(d.seller_more_photos),
    decision_note: d.decision_note || null, decided_at: d.decided_at || null,
    can_answer: viewer === "seller" ? open && (!d.seller_reply || (asked && !d.seller_more)) : (viewer === "buyer" ? asked && !d.buyer_more : false)
  };
}

/* The buyer opens a dispute (CB3Dispute). deps = { sb, push, nowIso, storage, guard, account, release }. */
async function openDispute(deps, orderId, userId, body, files) {
  const order = await readOrder(deps.sb, orderId);
  const role = roleOf(order, userId);
  if (!order || !role) return { status: 404, body: { error: MESSAGES.notFound } };
  if (role !== "buyer") return { status: 403, body: { error: MESSAGES.notYours, reason: "not_yours" } };
  if (order.status === "refunded") return { status: 409, body: { error: MESSAGES.disputeRefunded, reason: "refunded" } };
  if (!isBizcash(order)) return { status: 409, body: { error: MESSAGES.disputeCard, reason: "not_bizcash" } };
  if (!inDisputeWindow(order, Date.parse(deps.nowIso()))) return { status: 409, body: { error: MESSAGES.disputeLate, reason: "late" } };
  const reason = body && body.reason;
  if (typeof reason !== "string" || !Object.prototype.hasOwnProperty.call(REASONS, reason)) return { status: 400, body: { error: MESSAGES.disputeReason, field: "reason" } };
  const details = trimText(body && body.details);
  if (!details || details.length > TEXT_MAX) return { status: 400, body: { error: MESSAGES.disputeDetails, field: "details" } };
  if (await readDispute(deps.sb, order.id)) return { status: 409, body: { error: MESSAGES.disputeTwice, reason: "twice" } };
  const stored = await storePhotos(deps, order.id, userId, files);
  if (!stored.ok) return { status: stored.status, body: stored.body };
  const at = deps.nowIso();
  const ins = await deps.sb.from("marketplace_disputes").insert({ order_id: order.id, buyer_id: order.buyer_id, seller_id: order.seller_id, reason: reason,
    details: details, photos: stored.keys, status: "open", created_at: at, updated_at: at }).select("*").single();
  if (ins.error) {
    await stored.undo();
    if (ins.error.code === "23505") return { status: 409, body: { error: MESSAGES.disputeTwice, reason: "twice" } };
    throw ins.error;
  }
  await tell(deps, disputeOpenedNotices(order, await ownerIds(deps.sb)));
  return { status: 200, body: { dispute: await disputeView(deps.storage, ins.data, "buyer") } };
}

/* The seller's answer, or one more reply from either side after "Ask both for more". */
async function answerDispute(deps, orderId, userId, body, files) {
  const order = await readOrder(deps.sb, orderId);
  const role = roleOf(order, userId);
  if (!order || !role) return { status: 404, body: { error: MESSAGES.notFound } };
  const d = await readDispute(deps.sb, order.id);
  if (!d) return { status: 404, body: { error: MESSAGES.disputeNone } };
  const text = trimText(body && body.text);
  if (!text || text.length > TEXT_MAX) return { status: 400, body: { error: MESSAGES.answerText, field: "text" } };
  const asked = d.status === "info_requested";
  let textCol = null, photoCol = null;
  if (role === "seller" && OPEN_DISPUTE.indexOf(d.status) !== -1 && !d.seller_reply) { textCol = "seller_reply"; photoCol = "seller_photos"; }
  else if (role === "seller" && asked && !d.seller_more) { textCol = "seller_more"; photoCol = "seller_more_photos"; }
  else if (role === "buyer" && asked && !d.buyer_more) { textCol = "buyer_more"; photoCol = "buyer_more_photos"; }
  if (!textCol) return { status: 409, body: { error: MESSAGES.answerDone, reason: "answer_done" } };
  const stored = await storePhotos(deps, order.id, userId, files);
  if (!stored.ok) return { status: stored.status, body: stored.body };
  const at = deps.nowIso();
  const patch = { updated_at: at };
  patch[textCol] = text; patch[photoCol] = stored.keys;
  if (textCol === "seller_reply") patch.seller_replied_at = at;
  const u = await deps.sb.from("marketplace_disputes").update(patch).eq("id", d.id).eq("status", d.status).is(textCol, null).select("*").maybeSingle();
  if (u.error) { await stored.undo(); throw u.error; }
  if (!u.data) { await stored.undo(); return { status: 409, body: { error: MESSAGES.answerDone, reason: "answer_done" } }; }
  return { status: 200, body: { dispute: await disputeView(deps.storage, u.data, role) } };
}

/* ── the owner, in Moderation (CB3ModDispute) ── */
const DECISIONS = Object.freeze({ refund: "refunded", seller: "seller_won", ask: "info_requested" });
async function ownerDisputeView(deps, d) {
  const order = await readOrder(deps.sb, d.order_id);
  const names = {};
  try {
    const p = await deps.sb.from("bf_profiles").select("user_id, display_name, username").in("user_id", [d.buyer_id, d.seller_id]);
    (p.data || []).forEach(function (x) { names[x.user_id] = x.display_name || (x.username ? "@" + x.username : null); });
  } catch (e) { /* the names stay out */ }
  const o = order || {};
  return { dispute: await disputeView(deps.storage, d, "owner"), order: { id: o.id || d.order_id, number: numberText(o), title: o.listing_title || "", amount_bfc: Number(o.amount_bfc) || 0,
    status: o.status || null, paid_at: o.created_at || null, shipped_at: o.shipped_at || null, carrier: o.carrier || null,
    carrier_label: CARRIERS[o.carrier] ? CARRIERS[o.carrier].label : null, tracking_number: o.tracking_number || null, delivered_at: o.delivered_at || null },
    buyer: { id: d.buyer_id, name: names[d.buyer_id] || "The buyer" }, seller: { id: d.seller_id, name: names[d.seller_id] || "The seller" } };
}
/* The list: waiting (open and info_requested, oldest first) or decided (newest first), 50 at most. */
async function ownerList(deps, which) {
  let q = deps.sb.from("marketplace_disputes").select("*");
  q = which === "decided" ? q.in("status", ["refunded", "seller_won"]).order("decided_at", { ascending: false }) : q.in("status", OPEN_DISPUTE).order("created_at", { ascending: true });
  const r = await q.limit(50);
  if (r.error) throw r.error;
  const out = [];
  for (const d of r.data || []) out.push(await ownerDisputeView(deps, d));
  return { status: 200, body: { disputes: out } };
}
async function ownerItem(deps, disputeId) {
  if (!isUuid(disputeId)) return { status: 404, body: { error: MESSAGES.disputeNone } };
  const r = await deps.sb.from("marketplace_disputes").select("*").eq("id", disputeId).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data) return { status: 404, body: { error: MESSAGES.disputeNone } };
  return { status: 200, body: await ownerDisputeView(deps, r.data) };
}
async function decide(deps, disputeId, adminId, body) {
  const action = body && body.action;
  if (!Object.prototype.hasOwnProperty.call(DECISIONS, action || "")) return { status: 400, body: { error: MESSAGES.decideAction, field: "action" } };
  const note = trimText(body && body.note);
  if (note.length > NOTE_MAX) return { status: 400, body: { error: MESSAGES.decideNote, field: "note" } };
  if (!isUuid(disputeId)) return { status: 404, body: { error: MESSAGES.disputeNone } };
  const r = await deps.sb.from("marketplace_disputes").select("*").eq("id", disputeId).maybeSingle();
  if (r.error) throw r.error;
  const d = r.data;
  if (!d) return { status: 404, body: { error: MESSAGES.disputeNone } };
  if (OPEN_DISPUTE.indexOf(d.status) === -1) return { status: 409, body: { error: MESSAGES.decided, reason: "decided" } };
  const order = await readOrder(deps.sb, d.order_id);
  if (!order) return { status: 404, body: { error: MESSAGES.notFound } };
  const at = deps.nowIso();
  let owed = 0;
  if (action === "refund") {
    const rp = await deps.sb.rpc("bfc_refund_order", { p_order: order.id, p_actor: adminId, p_mode: "owner", p_reason: null });
    if (rp.error) { const known = refundRefusal(rp.error); if (known) return known; throw rp.error; }
    owed = Number((rpcRow(rp.data) || {}).owed) || 0;
    if (note) { const n = await deps.sb.from("marketplace_disputes").update({ decision_note: note, updated_at: at }).eq("id", d.id); if (n.error) throw n.error; }
  } else if (action === "seller") {
    const u = await deps.sb.from("marketplace_disputes").update({ status: "seller_won", decided_by: adminId, decided_at: at, decision_note: note || null, updated_at: at })
      .eq("id", d.id).in("status", OPEN_DISPUTE).select("id").maybeSingle();
    if (u.error) throw u.error;
    if (!u.data) return { status: 409, body: { error: MESSAGES.decided, reason: "decided" } };
    const c = await deps.sb.from("marketplace_orders").update({ closed_at: at }).eq("id", order.id).is("closed_at", null);
    if (c.error) throw c.error;
  } else {
    if (d.status !== "open" || d.info_asked_at) return { status: 409, body: { error: MESSAGES.askedOnce, reason: "asked_once" } };
    const u = await deps.sb.from("marketplace_disputes").update({ status: "info_requested", info_asked_at: at, decision_note: note || null, updated_at: at })
      .eq("id", d.id).eq("status", "open").select("id").maybeSingle();
    if (u.error) throw u.error;
    if (!u.data) return { status: 409, body: { error: MESSAGES.decided, reason: "decided" } };
  }
  const log = await deps.sb.from("moderation_logs").insert({ admin_id: adminId, target_user_id: order.seller_id, action: "dispute_" + action,
    reason: ("order " + order.id + (note ? ": " + note : "")).slice(0, 1000), created_at: at });
  if (log.error) console.error("[orders] AUDIT ROW LOST for the dispute decision on order " + order.id + "; the decision stands.");
  await tell(deps, decidedNotices(order, DECISIONS[action], owed, note || null));
  return ownerItem(deps, d.id).then(function (x) { if (x.status === 200) x.body.owed = owed; return x; });
}

/* ── the hourly jobs (in-process; server.js schedules them) ── */
function autoCompleteEnabled(env) { return (env || {}).ENABLE_ORDER_AUTOCOMPLETE !== "false"; }
function refundDebtsEnabled(env) { return (env || {}).ENABLE_REFUND_DEBTS !== "false"; }
async function openDisputeOrders(sb, ids) {
  if (!ids.length) return new Set();
  const r = await sb.from("marketplace_disputes").select("order_id").in("order_id", ids).in("status", OPEN_DISPUTE);
  if (r.error) throw r.error;
  return new Set((r.data || []).map(function (x) { return x.order_id; }));
}
let autoRunning = false;
/* Rules 1 and 2. Moves no BizCash. deps = { sb, push, nowIso }. */
async function autoCompleteTick(deps) {
  if (autoRunning) return { skipped: true };
  autoRunning = true;
  const out = { delivered: 0, picked_up: 0, done: 0, closed: 0, failed: 0 };
  try {
    const now = Date.parse(deps.nowIso()), at = deps.nowIso();
    const cutoff = new Date(now - AUTO_DAYS * DAY_MS).toISOString(), closeCut = new Date(now - CLOSE_DAYS * DAY_MS).toISOString();
    // shipped 14 days ago -> delivered
    const s = await deps.sb.from("marketplace_orders").select("*").eq("status", "shipped").lt("shipped_at", cutoff).order("shipped_at", { ascending: true }).limit(200);
    if (s.error) throw s.error;
    const held1 = await openDisputeOrders(deps.sb, (s.data || []).map(function (o) { return o.id; }));
    for (const o of s.data || []) {
      if (held1.has(o.id)) continue;
      const u = await deps.sb.from("marketplace_orders").update({ status: "delivered", delivered_at: at }).eq("id", o.id).eq("status", "shipped").select("*").maybeSingle();
      if (u.error || !u.data) { if (u.error) out.failed++; continue; }
      out.delivered++;
      await tell(deps, moveNotices("deliver", u.data, true));
    }
    // a pickup or service order paid 14 days ago -> picked up / done
    const p = await deps.sb.from("marketplace_orders").select("*").in("status", PAID).eq("is_digital", false).lt("created_at", cutoff).order("created_at", { ascending: true }).limit(200);
    if (p.error) throw p.error;
    const rows = (p.data || []).filter(function (o) { return !(typeof o.ship_name === "string" && o.ship_name.trim()); });
    const listingIds = [...new Set(rows.map(function (o) { return o.listing_id; }).filter(isUuid))];
    const kinds = {};
    if (listingIds.length) {
      const k = await deps.sb.from("marketplace_listings").select("id, listing_kind").in("id", listingIds);
      if (k.error) throw k.error;
      (k.data || []).forEach(function (l) { kinds[l.id] = l.listing_kind; });
    }
    const held2 = await openDisputeOrders(deps.sb, rows.map(function (o) { return o.id; }));
    for (const o of rows) {
      if (held2.has(o.id)) continue;
      const kind = kindOf(o, kinds[o.listing_id] || null);
      if (kind !== "pickup" && kind !== "service") continue;
      const to = kind === "service" ? "done" : "picked_up";
      const u = await deps.sb.from("marketplace_orders").update({ status: to, delivered_at: at }).eq("id", o.id).in("status", PAID).select("*").maybeSingle();
      if (u.error || !u.data) { if (u.error) out.failed++; continue; }
      out[to]++;
      await tell(deps, moveNotices(kind === "service" ? "done" : "picked_up", u.data, true));
    }
    // 30 days after paying with no open dispute -> closed
    const c = await deps.sb.from("marketplace_orders").select("id").is("closed_at", null).neq("status", "refunded").lt("created_at", closeCut).order("created_at", { ascending: true }).limit(500);
    if (c.error) throw c.error;
    const held3 = await openDisputeOrders(deps.sb, (c.data || []).map(function (o) { return o.id; }));
    for (const o of c.data || []) {
      if (held3.has(o.id)) continue;
      const u = await deps.sb.from("marketplace_orders").update({ closed_at: at }).eq("id", o.id).is("closed_at", null);
      if (u.error) out.failed++; else out.closed++;
    }
    return out;
  } finally { autoRunning = false; }
}
let debtRunning = false;
/* Rule 5: each open debt, oldest first, gets what its seller has now (212e). deps = { sb, push }. */
async function debtTick(deps) {
  if (debtRunning) return { skipped: true };
  debtRunning = true;
  const out = { checked: 0, moved: 0, settled: 0, restored: 0, failed: 0 };
  try {
    const r = await deps.sb.from("marketplace_refund_debts").select("id, order_id").eq("status", "open").order("created_at", { ascending: true }).limit(100);
    if (r.error) throw r.error;
    for (const debt of r.data || []) {
      out.checked++;
      const s = await deps.sb.rpc("bfc_settle_refund_debt", { p_debt: debt.id });
      if (s.error) { out.failed++; console.warn("[orders] a refund debt could not be settled:", s.error.message || s.error); continue; }
      const row = rpcRow(s.data) || {};
      out.moved += Number(row.moved) || 0;
      out.restored += Number(row.restored) || 0;
      if (row.settled === true && Number(row.moved) > 0) {
        out.settled++;
        const order = await readOrder(deps.sb, debt.order_id);
        if (order) await tell(deps, settledNotices(order));
      }
    }
    return out;
  } finally { debtRunning = false; }
}

module.exports = { CARRIERS, REASONS, MOVES, MESSAGES, PAID, OPEN_DISPUTE, AUTO_DAYS, CLOSE_DAYS, PHOTO_BUCKET, PHOTO_FOLDER, PHOTOS_MAX, SIGNED_SECONDS,
  TEXT_MAX, TRACK_MAX, REASON_MAX, NOTE_MAX, DECISIONS, kindOf, roleOf, isClosed, inDisputeWindow, disputeOpen, isBizcash, trackUrl, readShip, moveRefusal,
  moveNotices, refundNotices, disputeOpenedNotices, decidedNotices, settledNotices, refundRefusal, photoKey, isPhotoKey, storePhotos, signPhotos,
  disputeView, move, sellerRefund, openDispute, answerDispute, ownerList, ownerItem, decide, autoCompleteEnabled, refundDebtsEnabled,
  autoCompleteTick, debtTick, readDispute };
