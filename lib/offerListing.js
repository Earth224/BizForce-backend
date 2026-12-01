"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   THE ONE-STEP OFFER AND THE DOLLAR SWITCH (CB4, Nov 30 2026; migration 213).

   ONE STEP, BOTH OR NEITHER. POST /api/marketplace/offer makes a member's
   listing and their Offer post together. It runs the listing route's own
   handler (server.js POST /api/marketplace/listings, every rule exactly as
   there) with req.bfOfferStep set to the step made here, which joins it at
   three points:
     screenFields()   the post's text is screened WITH the listing's title,
                      description and tags, in the one policyScreen call;
     beforeWrite()    after every listing rule and the screen, before anything
                      is written: lib/posts.js createPost in check mode, with
                      intent offer (every post rule: membership, the category,
                      the audience, a public post's confirmed email, the daily
                      post limit); a refusal answers and nothing is written;
     written()        the listing is written; until afterWrite has made the
                      post, orphan() names it, and the Offer route removes it
                      if the handler ends in an error (its queue row failing);
     afterWrite()     after the listing is written: the post is made, linked
                      to it (listing_id); if that fails in any way the listing
                      (and its queue row, when it waits for review) is removed,
                      so nothing half-made is left.
   A review hit holds BOTH (the listing pending, the post pending, each
   queued); lib/moderation.js approves the other one with the one approved.
   The post's text is optional in the composer; an empty one is sent as the
   listing's title (a text post needs words: lib/posts.js validateNew).

   THE DOLLAR SWITCH. MARKET_DOLLARS_ENABLED, compared === "true", default off.
   Off: no Dollars or Hybrid row anywhere, and the server refuses a dollar
   price (as before: LISTING_BFC_ONLY_MESSAGE) and a Hybrid price (the same
   sentence). On: a seller with a connected payout account may price in
   dollars (price_usd, cents), Hybrid (hybrid_usd_cents + hybrid_bfc, both
   above 0) and BizCash, any of them; a seller without one is refused
   (payout_not_connected) and the composer shows the connect state. Payout
   accounts (Stripe Connect) are not built yet, so no seller is connected
   until deps.payoutConnected answers otherwise.
   ══════════════════════════════════════════════════════════════════════════ */

const USD_CENTS_MAX = 1000000;   // $10,000.00
const HYBRID_BFC_MAX = 1000000;
const CHECK_LISTING_ID = "00000000-0000-4000-8000-000000000000";
const LISTING_BFC_ONLY_MESSAGE = "Listings are priced in BizCash only.";

const MESSAGES = {
  live: "Your listing is in the Market, and your Offer is in the feed.",
  pending: "Your listing and your Offer go live together once they are approved.",
  payout: "To take Dollars or Hybrid, connect a payout account once. BizCash works without it. Nothing was saved.",
  usd: "A dollar price is a whole number of cents from 1 to " + USD_CENTS_MAX + ".",
  hybrid: "Hybrid needs both a dollar part and a BizCash part above 0.",
  shape: "Send the listing and the post: { listing: {...}, post: {...} }.",
  unavailable: "Offers can't be made just now. Nothing was saved. Try again in a minute."
};

function dollarsEnabled(env) { return !!env && env.MARKET_DOLLARS_ENABLED === "true"; }

function given(v) { return v !== undefined && v !== null && v !== "" && Number(v) !== 0; }

function wholeIn(v, max) { var n = Number(v); return Number.isInteger(n) && n > 0 && n <= max ? n : null; }

/* The dollar and Hybrid parts of a listing body. Answers { ok: true, priced, columns } (columns: what to write; {} when there is
   nothing to write, so a listing saves before 213 too) or { ok: false, status, body }. While the switch is off, a dollar price is
   left to the route's own refusal (exactly as before) and a Hybrid price is refused with the same sentence. */
function readPrices(body, opts) {
  body = body || {};
  opts = opts || {};
  var usd = given(body.price_usd), hy = given(body.hybrid_usd_cents) || given(body.hybrid_bfc);
  if (!opts.enabled) {
    if (hy) return { ok: false, status: 400, body: { error: LISTING_BFC_ONLY_MESSAGE, field: "hybrid" } };
    return { ok: true, priced: false, columns: {} };
  }
  if (!usd && !hy) return { ok: true, priced: false, columns: {} };
  if (!opts.connected) return { ok: false, status: 409, body: { error: MESSAGES.payout, reason: "payout_not_connected", field: usd ? "price_usd" : "hybrid" } };
  var columns = {};
  if (usd) {
    var cents = wholeIn(body.price_usd, USD_CENTS_MAX);
    if (cents === null) return { ok: false, status: 400, body: { error: MESSAGES.usd, field: "price_usd" } };
    columns.price_usd = cents;
  }
  if (hy) {
    var hc = wholeIn(body.hybrid_usd_cents, USD_CENTS_MAX), hb = wholeIn(body.hybrid_bfc, HYBRID_BFC_MAX);
    if (hc === null || hb === null) return { ok: false, status: 400, body: { error: MESSAGES.hybrid, field: "hybrid" } };
    columns.hybrid_usd_cents = hc;
    columns.hybrid_bfc = hb;
  }
  return { ok: true, priced: true, columns: columns };
}

/* Whether a seller has a connected payout account. Not built yet (Stripe Connect): false unless deps.payoutConnected says so. */
async function payoutConnected(deps, userId) {
  if (!deps || typeof deps.payoutConnected !== "function") return false;
  try { return (await deps.payoutConnected(userId)) === true; } catch (e) { return false; }
}

/* What the composer is told about the price rows: the switch, and whether this seller can take dollars. */
async function marketFor(deps, userId) {
  var on = dollarsEnabled(deps && deps.env);
  return { dollars: on, payout_connected: on ? await payoutConnected(deps, userId) : false, connect_url: null };
}

/* The request body of POST /api/marketplace/offer: { listing: {...}, post: {...} }. The post takes the listing's category and
   intent offer; any listing_id or intent it sends is ignored. */
function splitBody(raw) {
  var b = raw && typeof raw === "object" ? raw : {};
  if (!b.listing || typeof b.listing !== "object" || Array.isArray(b.listing) || (b.post !== undefined && (typeof b.post !== "object" || b.post === null || Array.isArray(b.post)))) {
    return { ok: false, status: 400, body: { error: MESSAGES.shape, field: "listing" } };
  }
  var listing = Object.assign({}, b.listing);
  var post = Object.assign({}, b.post || {});
  delete post.listing_id;
  post.intent = "offer";
  post.category = listing.category;
  var text = typeof post.body === "string" ? post.body.trim() : "";
  if (!text) post.body = typeof listing.title === "string" ? listing.title.trim() : "";
  // NAMED (Nov 30 2026, CB6): BEFORE a post without photos was always text. AFTER a video post (its clip or link) stays a video;
  // lib/posts.js checks it, in the check before the listing is written too
  if (post.kind !== "video" && (!Array.isArray(post.media) || !post.media.length)) { post.kind = "text"; post.media = []; }
  return { ok: true, listing: listing, post: post };
}

/* The step the listing handler runs (see the header). deps: the post deps (lib/posts.js); hooks.removeListing(listingId) deletes
   the listing and its queue row. */
function offerStep(deps, userId, post, hooks) {
  var PO = require("./posts");
  var screened = null, wrote = null;
  return {
    written: function (listing) { wrote = listing && listing.id ? listing.id : null; },
    orphan: function () { return wrote; },
    screenFields: function () { return { body: post.body }; },
    beforeWrite: async function (combined) {
      screened = combined;
      // the listing is not written yet: a stand-in id passes the Offer's "links a listing" rule, and check mode never looks it up
      var r = await PO.createPost(Object.assign({}, deps, { screened: combined }), userId, Object.assign({}, post, { listing_id: CHECK_LISTING_ID }), { check: true });
      return r.status === 200 ? null : r;
    },
    afterWrite: async function (listing, held, res) {
      var made = null, failure = null;
      try { made = await PO.createPost(Object.assign({}, deps, { screened: screened }), userId, Object.assign({}, post, { listing_id: listing.id }), { newListing: listing.id }); }
      catch (e) { failure = e; }
      wrote = null;   // handled here, whatever the outcome
      if (failure || !made || made.status !== 201) {
        try { await hooks.removeListing(listing.id); }
        catch (e2) { console.error("[offer] the listing " + listing.id + " could not be removed after its post failed (" + ((e2 && e2.message) || e2) + ")."); }
        if (failure) throw failure;
        return res.status(made.status).json(made.body);
      }
      return res.status(201).json({ listing: listing, post: made.body.post, review: !!held, message: held ? MESSAGES.pending : MESSAGES.live,
        listing_link: "/listing/" + (listing.slug || listing.id), post_link: "/p/" + made.body.post.id });
    }
  };
}

module.exports = { CHECK_LISTING_ID, USD_CENTS_MAX, HYBRID_BFC_MAX, MESSAGES, dollarsEnabled, readPrices, payoutConnected, marketFor, splitBody, offerStep };
