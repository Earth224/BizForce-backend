"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   lib/membership.js — free accounts and the one membership (P3-1, Nov 20 2026).

   THE OWNER'S DECISIONS, IN ONE PLACE. One membership, priced in server.js
   PLAN_CONFIG.all_access (real money only; BizCash never pays for it). A free
   account gets FREE_INCLUDES; membership adds MEMBER_ADDS. These sentences are
   read by:
     - server.js membersPanel(): the body every member-only refusal (402)
       carries, so the app can draw the "Members get this" panel without a
       second copy of the list;
     - lib/legalPages.js: the Terms' free-account paragraph;
     - scripts/checkFreeAccount.js: the route groups behind each line.
   The price is never typed here: the caller passes PLAN_CONFIG's figure.

   STORAGE PER ACCOUNT, across every bucket (lib/storageAccount.js): free
   STORAGE_FREE_BYTES, member STORAGE_MEMBER_BYTES; the owner account is exempt.
   The shared 920 MB guard (lib/storageGuard.js) stays above both.
   ══════════════════════════════════════════════════════════════════════════ */

const MB = 1024 * 1024;
const STORAGE_FREE_BYTES = 50 * MB;
const STORAGE_MEMBER_BYTES = 500 * MB;

/* NAMED (Nov 21 2026, P3-1B, the owner's final rules; they REPLACE P3-1's free list). BEFORE a free account could also
   sell and list in the Market (garage sales and services too), receive tips and donations, and message anyone. AFTER
   selling, every form of BizCash, commenting on a paid member's post and starting a conversation are members only. */
const FREE_INCLUDES = Object.freeze([
  "an account, a profile and @handle (name, photo, bio and banner, inside 50 MB)",
  "posting photos (a share post needs at least one photo) and short video",
  "posting a Need: asking for help, with text and an optional photo",
  "liking, saving, sharing and following, and watching the feed",
  "browsing the Market and viewing listings; buying by card arrives later",
  "commenting on posts by other free accounts",
  "replying in a conversation a member started with you",
  "the safety tools (report, block and mute), Settings, Your data, Billing and the Inbox"
]);

/* NAMED (Nov 21 2026, P3-1C, the owner's final rule): members start with 1,000 BizCash, given once when an account becomes
   a member (lib/memberWelcome.js); free accounts hold none. One sentence, said the same way on the members panel, the wallet
   and the Terms. */
const MEMBER_BFC_SENTENCE = "Members start with 1,000 BizCash. Free accounts do not hold BizCash.";

const MEMBER_ADDS = Object.freeze([
  "selling: offer posts, Market listings, garage sales and services, and linking a product or service to a post",
  // NAMED (P3-1C): BEFORE "BizCash in every form: receiving tips, donations, support and sales, sending it, and the wallet".
  "BizCash in every form, starting with 1,000 BizCash: receiving tips, donations, support and sales, sending it, and the wallet",
  "text-only posts, commenting on members' posts and starting conversations",
  "showing your posts in Google, with your own search title and description",
  "the 18 AI agents and every agent page, HQ and the orbit, and the Oracle",
  "social publishing and auto-posting, store connections and analytics",
  "the business tools: CRM, prospects, ICP, inventory, calendar, BizDoc, BizBook, cover wraps, certifications, Inner IQ and the Guide",
  "music uploads, digital cards and Google Wallet passes, campaigns and media library uploads outside posts",
  // NAMED (Nov 24 2026, LR-2B): the owner's wording, added with TERMS_VERSION "2026-11-24".
  "Lead Radar: people asking for what you offer, found from your Fingerprint, with every reply approved by you"
]);

/* NAMED (Nov 21 2026, P3-1B): the sentences of the rules the server holds inside a free account's own requests. */
const FREE_RULES = Object.freeze({
  share_photo: "A free account's share post needs at least one photo. Text-only posts are for members. Nothing was posted.",
  listing_link: "Linking a product or service to a post is for members. Nothing was posted.",
  comment_member_post: "Comments on members' posts are for members. You can comment on posts by other free accounts. Nothing was posted.",
  start_conversation: "Starting a conversation is for members. You can reply when a member messages you first. Nothing was sent.",
  // NAMED (P3-1C): a free account's BizCash, said once.
  bizcash: MEMBER_BFC_SENTENCE
});
/* NAMED (Nov 22 2026, FX3): what Talk tells a free account on a member's post BEFORE it tries to comment (GET .../comments
   comment_rule, shown with Join). BEFORE Talk showed FREE_RULES.comment_member_post, which ends "Nothing was posted." before
   anything was tried. The refusal after an attempt keeps that sentence. Said here once; scripts/bf-feed.js shows the server's copy. */
const TALK_MEMBERS_ONLY = "Comments on members' posts are for members. Join to add yours.";
/* What the payer is told when the account that would receive BizCash is a free account (nothing moves). */
const RECIPIENT_FREE = Object.freeze({
  transfer: "This account is a free account, and free accounts cannot receive BizCash. Nothing was sent.",
  support: "This account is a free account, and free accounts cannot receive support or tips in BizCash. Nothing was sent.",
  donation: "This campaign's owner is a free account, and free accounts cannot receive donations in BizCash. Nothing was sent.",
  purchase: "This listing's seller is a free account, and free accounts cannot receive BizCash for a sale. Nothing was charged."
});
function recipientFreeBody(kind) {
  return { error: RECIPIENT_FREE[kind] || RECIPIENT_FREE.transfer, reason: "recipient_free" };
}
/* NAMED (Nov 28 2026, CB1, the owner's decision): test accounts (lib/testAccounts.js) never receive BizCash. What the payer
   is told; nothing moves. Asked before the free-account rule, so a test account that is entitled is refused too. The
   database refuses the same (migration 209, bf_bfc_parties_check, reason recipient_test_account). */
const RECIPIENT_TEST = Object.freeze({
  transfer: "This account is a test account, and test accounts cannot receive BizCash. Nothing was sent.",
  support: "This account is a test account, and test accounts cannot receive support or tips in BizCash. Nothing was sent.",
  donation: "This campaign's owner is a test account, and test accounts cannot receive donations in BizCash. Nothing was sent.",
  purchase: "This listing's seller is a test account, and test accounts cannot receive BizCash for a sale. Nothing was charged."
});
function recipientTestBody(kind) {
  return { error: RECIPIENT_TEST[kind] || RECIPIENT_TEST.transfer, reason: "recipient_test_account" };
}

const JOIN_URL = "/billing.html";

/* What a member-only refusal carries. price: PLAN_CONFIG.all_access.price. */
function membersPanel(price, interval) {
  const per = interval || "month";
  return {
    title: "Members get this",
    price_usd: Number(price),
    price_text: "$" + Number(price) + " a " + per,
    adds: MEMBER_ADDS.slice(),
    join_url: JOIN_URL,
    join_label: "Join"
  };
}

/* The panel at the price in code: PLAN_CONFIG.all_access in server.js, read by lib/legalPages.js codeFacts. Cached. */
let fromCode = null;
function membersPanelFromCode() {
  if (!fromCode) { const f = require("./legalPages").codeFacts(); fromCode = { price: f.price, interval: f.interval }; }
  return membersPanel(fromCode.price, fromCode.interval);
}

/* NAMED (Nov 28 2026, CB1B): migration 209b wrote the server's grace numbers into bf_is_member as literals (3 days for
   active/trialing, 14 for past_due). If either env var moves them, the app and the database disagree about who is a member.
   This answers null while they agree, else the ops alert to raise at boot (the app keeps running). */
const SQL_GRACE_DAYS = 3, SQL_PAST_DUE_GRACE_DAYS = 14;
function graceDriftAlert(graceDays, pastDueDays) {
  if (graceDays === SQL_GRACE_DAYS && pastDueDays === SQL_PAST_DUE_GRACE_DAYS) return null;
  const now = "SUBSCRIPTION_GRACE_DAYS " + graceDays + ", SUBSCRIPTION_PAST_DUE_GRACE_DAYS " + pastDueDays;
  return {
    what: "The subscription grace days differ from migration 209b's: migration 209b must be re-run with the new numbers",
    error: now + " (209b has " + SQL_GRACE_DAYS + " and " + SQL_PAST_DUE_GRACE_DAYS + ")",
    fingerprint: graceDays + "/" + pastDueDays,
    where: "supabase/migrations/209_money_safety.sql part b: change its intervals to these numbers and paste it in the SQL editor, or unset the env vars",
    log_tag: "[membership] GRACE DRIFT"
  };
}

function storageLimitFor(tier) {
  return tier === "member" ? STORAGE_MEMBER_BYTES : STORAGE_FREE_BYTES;
}

module.exports = {
  FREE_INCLUDES, MEMBER_ADDS, MEMBER_BFC_SENTENCE, FREE_RULES, TALK_MEMBERS_ONLY, RECIPIENT_FREE, recipientFreeBody, RECIPIENT_TEST, recipientTestBody, JOIN_URL, membersPanel, membersPanelFromCode,
  STORAGE_FREE_BYTES, STORAGE_MEMBER_BYTES, storageLimitFor, MB,
  SQL_GRACE_DAYS, SQL_PAST_DUE_GRACE_DAYS, graceDriftAlert
};
