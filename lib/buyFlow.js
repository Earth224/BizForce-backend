"use strict";
/* ═════════════════════════════════════════════════════════════════════════
   lib/buyFlow.js — Buy with BizCash from the listing page (CB2, Nov 28 2026; migration 211).

   THE OWNER'S DECISIONS: the listing page buys directly; checkout collects a ship-to address for physical items; an order shows
   Paid, then Shipped and Delivered (those two arrive in CB3); listings have a stock count; the buyer gets a notice. The BizCash
   rules of CB1 and migration 209 are not touched here: the money moves only inside bfc_buy_listing, through bfc_transfer.

   WHAT LIVES HERE (server.js calls each; scripts/checkBuyFlow.js proves them):
     readShipTo(body, needed)   the ship-to fields of POST /api/marketplace/listings/:id/buy, checked: each trimmed, none longer
                                than its limit (the same limits as migration 211's CHECKs), name, street, city, state and ZIP
                                required for a listing that is not digital; a digital listing stores no address.
     rpcArgs(buyer, listing, s) the nine arguments of bfc_buy_listing (211e).
     rpcResult(data)            211e's one row { balance, order_id, order_number }, or null.
     savedAddressRow(user, s)   the marketplace_buyer_addresses row for "Save this address for next time".
     savedAddressView(row)      that row as the checkout reads it.
     readStock(body)            a listing's stock from the create and edit forms: absent, null (no limit) or 0 to 9999.
     orderLink(id)              /order.html?id=<id>, the order page (buyer and seller).
     orderNumberText(n)         "BF-<number>".
     buyerNotice(order, seller) the buyer's in-app notice and push, "Your order is in", linking to the order page.
     orderView(order, viewer, people)  what GET /api/marketplace/orders/:id answers beside the order: the viewer's role, the
                                number, the item, the timeline (Paid with its date; Shipped and Delivered not yet in CB2) and
                                the ship-to, for the buyer and the seller only.
   ═════════════════════════════════════════════════════════════════════════ */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const isUuid = (v) => typeof v === "string" && UUID_RE.test(v);

/* the ship-to fields: [request key, column, longest, required for a physical item, the words the form shows] */
const SHIP_FIELDS = Object.freeze([
  ["name",    "ship_name",    100, true,  "Full name"],
  ["line1",   "ship_line1",   120, true,  "Street address"],
  ["line2",   "ship_line2",   120, false, "Apartment, suite"],
  ["city",    "ship_city",     80, true,  "City"],
  ["region",  "ship_region",   80, true,  "State"],
  ["postal",  "ship_postal",   20, true,  "ZIP"],
  ["country", "ship_country",   2, false, "Country"]
]);

const MESSAGES = Object.freeze({
  shipRequired: "Add where it ships: your name, street, city, state and ZIP. Nothing was charged.",
  shipTooLong: "is too long. Nothing was charged.",
  shipCountry: "Country is a two-letter code, like US. Nothing was charged.",
  soldOut: "This listing is sold out. Nothing was charged.",
  unavailable: "Buying is being updated. Try again in a few minutes. Nothing was charged.",
  stockBad: "Stock is a whole number from 0 to 9999, or empty for no limit.",
  pickupBad: "Local pickup is yes or no."   // NAMED (Nov 29 2026, CB2B)
});

/* NAMED (Nov 29 2026, CB2B, the owner's answer 1; migration 211e-2): an item ships, and so needs a ship-to address, when it is
   not digital, not a service, not local pickup and not a garage sale item. The same rule, word for word, as 211e-2's v_ship:
     coalesce(is_digital, false) = false and coalesce(listing_kind, 'product') <> 'service' and coalesce(local_pickup, false) = false
     and coalesce(category, '') <> 'garage_sale' and coalesce(category_slug, '') <> 'garage_sale'
   The buy route, the order and the checkout sheet all decide with it. */
function needsAddress(listing) {
  const l = listing || {};
  return l.is_digital !== true && (l.listing_kind || "product") !== "service" && l.local_pickup !== true &&
    l.category !== "garage_sale" && l.category_slug !== "garage_sale";
}

/* NAMED (Nov 29 2026, CB2B, answer 5): local_pickup on create and edit. A garage sale listing is always pickup; otherwise absent
   leaves it (undefined), true or false sets it, anything else is refused. { ok, value } or { ok: false, status, error, field } */
function readPickup(body, categorySlug) {
  if (categorySlug === "garage_sale") return { ok: true, value: true };
  const v = body ? body.local_pickup : undefined;
  if (v === undefined) return { ok: true, value: undefined };
  if (v !== true && v !== false) return { ok: false, status: 400, error: MESSAGES.pickupBad, field: "local_pickup" };
  return { ok: true, value: v };
}
const STOCK_MAX = 9999;

function clean(v) {
  if (v === undefined || v === null) return "";
  // control characters out (a pasted address may carry a tab or a line break), spaces collapsed, trimmed
  return String(v).replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
}

/* { ok: true, ship: {ship_name...} | null } or { ok: false, status: 400, error, field } */
function readShipTo(body, needed) {
  if (!needed) return { ok: true, ship: null };
  const src = body && body.ship_to && typeof body.ship_to === "object" ? body.ship_to : {};
  const ship = {};
  for (const [key, col, max, required, words] of SHIP_FIELDS) {
    let v = clean(src[key]);
    if (key === "country") v = v.toUpperCase();
    if (v.length > max) return { ok: false, status: 400, error: words + " " + MESSAGES.shipTooLong, field: "ship_to." + key };
    if (required && !v) return { ok: false, status: 400, error: MESSAGES.shipRequired, field: "ship_to." + key };
    if (key === "country" && v && !/^[A-Z]{2}$/.test(v)) return { ok: false, status: 400, error: MESSAGES.shipCountry, field: "ship_to.country" };
    ship[col] = v || null;
  }
  return { ok: true, ship: ship };
}

function rpcArgs(buyerId, listingId, ship) {
  const s = ship || {};
  return { p_buyer: buyerId, p_listing_id: listingId,
    p_ship_name: s.ship_name || null, p_ship_line1: s.ship_line1 || null, p_ship_line2: s.ship_line2 || null, p_ship_city: s.ship_city || null,
    p_ship_region: s.ship_region || null, p_ship_postal: s.ship_postal || null, p_ship_country: s.ship_country || null };
}

/* 211e RETURNS TABLE: PostgREST answers an array of one row (or the row itself) */
function rpcResult(data) {
  const row = Array.isArray(data) ? data[0] : data;
  if (!row || typeof row !== "object") return null;
  const balance = Number(row.balance), num = Number(row.order_number);
  if (!Number.isFinite(balance) || !isUuid(row.order_id) || !(Number.isInteger(num) && num > 0)) return null;
  return { balance: balance, order_id: row.order_id, order_number: num };
}

/* PostgREST's answer when the function with these arguments does not exist (211 not applied) */
function rpcMissing(error) {
  const e = error || {};
  return e.code === "PGRST202" || /could not find the function/i.test(String(e.message || ""));
}

function savedAddressRow(userId, ship, at) {
  const row = { user_id: userId, updated_at: at };
  SHIP_FIELDS.forEach(([, col]) => { row[col] = ship ? ship[col] || null : null; });
  return row;
}
function savedAddressView(row) {
  if (!row || !row.ship_name || !row.ship_line1) return null;
  const out = {};
  SHIP_FIELDS.forEach(([key, col]) => { out[key] = row[col] || ""; });
  return out;
}

/* { ok, value } where value undefined is "not given" (an edit leaves it), null is no limit */
function readStock(body) {
  if (!body || !Object.prototype.hasOwnProperty.call(body, "stock")) return { ok: true, value: undefined };
  const v = body.stock;
  if (v === null || v === "") return { ok: true, value: null };
  const n = typeof v === "number" ? v : (typeof v === "string" && /^\s*\d+\s*$/.test(v) ? Number(v) : NaN);
  if (!Number.isInteger(n) || n < 0 || n > STOCK_MAX) return { ok: false, status: 400, error: MESSAGES.stockBad, field: "stock" };
  return { ok: true, value: n };
}

const orderLink = (id) => isUuid(id) ? "/order.html?id=" + id : "/my-purchases.html";
const orderNumberText = (n) => (Number.isInteger(Number(n)) && Number(n) > 0) ? "BF-" + Number(n) : "";
const bfc = (n) => Math.round(Number(n)).toLocaleString("en-US") + " BFC";
const clip = (t, n) => { const s = clean(t); return s.length > n ? s.slice(0, n - 1) + "…" : s; };

function buyerNotice(order, sellerName) {
  const o = order || {};
  const amount = Number(o.amount_bfc) > 0 ? bfc(o.amount_bfc) : "";
  const num = orderNumberText(o.order_number);
  return { user_id: o.buyer_id, type: "order", title: "Your order is in",
    message: clip(o.listing_title || "Your purchase", 120) + (amount ? " for " + amount : "") + "." + (num ? " Order " + num + "." : "") +
      (sellerName ? " " + clip(sellerName, 60) + " has been told." : ""),
    actor_id: isUuid(o.seller_id) ? o.seller_id : null, object_type: "order", object_id: isUuid(o.id) ? o.id : null, link: orderLink(o.id) };
}

function shipText(o) {
  const cityLine = [o.ship_city, [o.ship_region, o.ship_postal].filter(Boolean).join(" ")].filter(Boolean).join(", ");
  const parts = [o.ship_name, o.ship_line1, o.ship_line2, cityLine, o.ship_country && o.ship_country !== "US" ? o.ship_country : null].filter(Boolean);
  return parts.length ? parts.join(", ") : null;
}

/* people: { seller: {name, handle}, buyer: {name, handle}, photo } */
function orderView(order, viewerId, people) {
  const o = order || {}, p = people || {};
  const role = viewerId && viewerId === o.buyer_id ? "buyer" : (viewerId && viewerId === o.seller_id ? "seller" : null);
  if (!role) return null;
  const digital = o.is_digital === true;
  const timeline = [{ step: "paid", label: "Paid", at: o.created_at || null, done: true }];
  // NAMED (CB2): Shipped and Delivered arrive in CB3 (the seller marks shipped, the buyer marks delivered); until then not yet
  if (!digital) timeline.push({ step: "shipped", label: "Shipped", at: null, done: false }, { step: "delivered", label: "Delivered", at: null, done: false });
  const other = role === "buyer" ? p.seller : p.buyer;
  return {
    role: role, id: o.id, number: orderNumberText(o.order_number), title: o.listing_title || "", amount_bfc: Number(o.amount_bfc) || 0,
    listing_id: o.listing_id || null, photo: typeof p.photo === "string" ? p.photo : null, is_digital: digital, paid_at: o.created_at || null,
    timeline: timeline, ship_to: digital ? null : shipText(o),
    other: { id: role === "buyer" ? o.seller_id : o.buyer_id, name: (other && other.name) || (role === "buyer" ? "the seller" : "the buyer"), handle: (other && other.handle) || null }
  };
}

module.exports = { SHIP_FIELDS, MESSAGES, STOCK_MAX, needsAddress, readPickup, readShipTo, rpcArgs, rpcResult, rpcMissing, savedAddressRow, savedAddressView, readStock,
  orderLink, orderNumberText, buyerNotice, orderView, shipText, isUuid };
