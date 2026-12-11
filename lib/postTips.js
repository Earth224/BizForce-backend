/* lib/postTips.js — Tip BizCash on a post (CF1, Dec 3 2026; migration 215, boards CFTipSheet and CFTipSent).

   THE OWNER'S RULES (approved Dec 3 2026), each refused here before anything moves and again in the database:
     1. only a paid member sends a tip (BizCash is members-only); a free account gets the members panel, a test account a refusal;
     2. only a member receives one: a post by a free or test account shows no Tip button (canTip) and is refused here;
     3. 1 to 1,000 BFC, whole numbers; never your own post; never more than the sender has (bfc_transfer);
     4. no fee: the whole amount moves;
     5. the author is told in the app: "<name> tipped you <n> BFC.";
     6. tips are final: there is no refund path.
   The money moves only inside bfc_tip_post (migration 215b), through bfc_transfer and bf_bfc_parties_check, in one transaction
   with its post_tips row. Until 215 is applied the database has no bfc_tip_post: the route answers 503 with words a member can
   read, raises one ops alert (deduped by lib/opsAlert.js), and nothing moves.

   deps: { sb, now, tierOf, membersPanel, alerts, env, push } (server.js postDeps), plus isTest(userId), an async test-account
   reading (server.js bfcReceiverIsTest: lib/testAccounts.js over the users row). */

"use strict";

const LIMITS = require("./bfcTransferLimits");

const TIP_MIN = 1;
const TIP_MAX = 1000;
const ALERT_KEY = "schema:215_post_tips";

const MESSAGES = Object.freeze({
  amount: "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent.",
  membersOnly: "Sending BizCash is for members. Nothing was sent.",
  senderTest: "Test accounts cannot send tips. Nothing was sent.",
  notAvailable: "This post is not available. Nothing was sent.",
  self: "You cannot tip your own post. Nothing was sent.",
  balance: "You do not have that much BizCash. Nothing was sent.",
  limits: "Tips are unavailable just now: a BizCash limit on the server is set wrong. Nothing was sent.",
  unavailable: "Tips are unavailable until a database update (migration 215) is applied. Nothing was sent.",
  refused: "The tip could not be sent. Nothing was sent."
});

/* The reasons bfc_tip_post and bfc_transfer raise before the colon, and the status each answers. */
const REFUSAL_STATUS = Object.freeze({
  invalid_amount: 400,
  over_per_transfer_max: 400,
  over_daily_cap: 400,
  new_account_hold: 403,
  limits_invalid: 503,
  unknown_sender: 400,
  sender_test_account: 403,
  post_not_found: 404,
  self_tip: 400,
  recipient_test_account: 409,
  sender_not_member: 402,
  recipient_not_member: 409
});

// a name that already ends its sentence ("Marcus R.") takes no second period
function endStop(name) { return /[.!?]$/.test(name) ? name : name + "."; }
function notice(name, amount) { return name + " tipped you " + amount.toLocaleString("en-US") + " BFC."; }

/* A whole number 1 to 1,000, given as a number or as digits; anything else is null. */
function readAmount(raw) {
  var n = typeof raw === "number" ? raw : (typeof raw === "string" && /^\s*\d{1,7}\s*$/.test(raw) ? Number(raw) : NaN);
  return Number.isInteger(n) && n >= TIP_MIN && n <= TIP_MAX ? n : null;
}

function fail(status, error, reason, extra) { return { status: status, body: Object.assign({ error: error, reason: reason }, extra || {}) }; }

/* PostgREST's answer when bfc_tip_post does not exist (215 not applied). */
function rpcMissing(error) {
  var e = error || {};
  return e.code === "PGRST202" || e.code === "42883" || /could not find the function/i.test(String(e.message || ""));
}

async function isTest(deps, userId) { return typeof deps.isTest === "function" ? (await deps.isTest(userId)) === true : false; }
async function tierOf(deps, userId) { return deps.tierOf ? deps.tierOf(userId) : "member"; }

/* Rules 1 and 2 for a list of posts: a function (post, mine) giving whether the viewer is shown a working Tip button.
   Asked once per viewer and once per author on the page. */
async function canTipFor(deps, viewerId, posts) {
  var list = (posts || []).filter(function (p) { return p && p.author_id && p.author_id !== viewerId; });
  if (!viewerId || !list.length) return function () { return false; };
  if ((await tierOf(deps, viewerId)) !== "member" || (await isTest(deps, viewerId))) return function () { return false; };
  var authors = [...new Set(list.map(function (p) { return p.author_id; }))];
  var ok = {};
  await Promise.all(authors.map(async function (id) {
    try { ok[id] = (await tierOf(deps, id)) === "member" && !(await isTest(deps, id)); } catch (e) { ok[id] = false; }
  }));
  return function (p, mine) { return !mine && p.status === "published" && ok[p.author_id] === true; };
}

/* NAMED (Dec 10 2026, CT): Tip BFC on the member's OWN posts shows how many tips the post got and how much BFC came in ("12 tips",
   "12 tips · 340 BFC received"). Read from post_tips (the rows bfc_tip_post writes) for the viewer's own posts only, where the viewer
   is the receiver: a function (post, mine) giving { count, total } for the viewer's own post, and undefined for anyone else's, so the
   numbers are only ever in the owner's own copy of the post. Read in pages of 1,000 rows. Before migration 215 (no post_tips), or a
   failed read: { count: null, total: null } (the slot shows no number). BEFORE: none. */
const OWN_PAGE = 1000, OWN_PAGES_MAX = 50;
async function ownTipsFor(deps, viewerId, posts) {
  var ids = [...new Set((posts || []).filter(function (p) { return p && p.id && viewerId && p.author_id === viewerId; }).map(function (p) { return p.id; }))];
  if (!ids.length) return function () { return undefined; };
  var sums = {}, ok = true;
  ids.forEach(function (id) { sums[id] = { count: 0, total: 0 }; });
  try {
    for (var page = 0; page < OWN_PAGES_MAX; page++) {
      var r = await deps.sb.from("post_tips").select("id, post_id, amount_bfc").eq("receiver_id", viewerId).in("post_id", ids)
        .order("id", { ascending: true }).range(page * OWN_PAGE, page * OWN_PAGE + OWN_PAGE - 1);
      if (r.error) { ok = false; break; }
      var rows = r.data || [];
      rows.forEach(function (t) { var s = sums[t.post_id]; if (s) { s.count++; s.total += Number(t.amount_bfc) || 0; } });
      if (rows.length < OWN_PAGE) break;
    }
  } catch (e) { ok = false; }
  return function (p, mine) {
    if (!mine || !p || p.author_id !== viewerId) return undefined;
    return ok && sums[p.id] ? { count: sums[p.id].count, total: sums[p.id].total } : { count: null, total: null };
  };
}

/* POST /api/posts/:id/tip { amount }. { status, body }: 200 { sent, to, balance, message }. */
async function tipPost(deps, senderId, postId, body) {
  var amount = readAmount(body && body.amount);
  if (amount === null) return fail(400, MESSAGES.amount, "invalid_amount", { field: "amount" });
  if ((await tierOf(deps, senderId)) !== "member") {
    return { status: 403, body: { error: MESSAGES.membersOnly, reason: "members_only", members_panel: deps.membersPanel ? deps.membersPanel() : null } };
  }
  if (await isTest(deps, senderId)) return fail(403, MESSAGES.senderTest, "sender_test_account");

  // the post as this sender may see it (blocks, audience, a removed or held post): otherwise not available
  var seen = await require("./posts").getPost(deps, senderId, postId);
  if (seen.status !== 200) return fail(404, MESSAGES.notAvailable, "not_available");
  var post = seen.body.post, author = post.author || {};
  if (post.mine || author.id === senderId) return fail(400, MESSAGES.self, "self_tip");

  var M = require("./membership");
  if (await isTest(deps, author.id)) return { status: 409, body: M.recipientTestBody("support") };
  if ((await tierOf(deps, author.id)) !== "member") return { status: 409, body: M.recipientFreeBody("support") };
  var EV = require("./emailVerification");
  if (!(await EV.verifiedById(deps.sb, author.id))) return { status: 409, body: EV.recipientUnverifiedBody("receive_bizcash") };

  var limits = LIMITS.bfcTransferLimits(deps.env || process.env);
  if (limits.error) {
    console.error("[POST /api/posts/:id/tip] " + limits.error + " — nothing was sent.");
    return fail(503, MESSAGES.limits, "limits_invalid");
  }
  var rpc = await deps.sb.rpc("bfc_tip_post", { p_from: senderId, p_post: post.id, p_amount: amount,
    p_max_per_tip: Math.min(TIP_MAX, limits.max), p_daily_cap: limits.dailyCap, p_hold_days: limits.holdDays });
  if (rpc.error) {
    var message = String(rpc.error.message || "");
    if (rpcMissing(rpc.error)) {
      console.error("[POST /api/posts/:id/tip] bfc_tip_post is missing — supabase/migrations/215_post_tips.sql has not been applied.");
      if (deps.alerts && typeof deps.alerts.raise === "function") {
        try {
          await deps.alerts.raise(ALERT_KEY, { what: "Tip BizCash is refused: migration 215 (post_tips, bfc_tip_post) has not been applied",
            error: message || "bfc_tip_post not found", fingerprint: "bfc_tip_post_missing",
            where: "Supabase SQL editor: paste supabase/migrations/215_post_tips.sql parts 215a, 215b, then check with 215c",
            log_tag: "[POST /api/posts/:id/tip]" });
        } catch (e) { /* the refusal stands */ }
      }
      return fail(503, MESSAGES.unavailable, "migration_215_not_applied");
    }
    if (/insufficient balance|sender wallet not found/i.test(message)) return fail(400, MESSAGES.balance, "insufficient_balance");
    var reason = message.split(":")[0].trim();
    if (Object.prototype.hasOwnProperty.call(REFUSAL_STATUS, reason)) {
      var sentence = message.slice(reason.length + 1).trim();
      return fail(REFUSAL_STATUS[reason], sentence.charAt(0).toUpperCase() + sentence.slice(1) + ". Nothing was sent.", reason);
    }
    console.error("[POST /api/posts/:id/tip] bfc_tip_post refused: " + message);
    return fail(400, MESSAGES.refused, "refused");
  }
  var balance = Number(Array.isArray(rpc.data) ? rpc.data[0] : rpc.data);

  // rule 5: the author is told; a notice that cannot be written never undoes the tip (tips are final)
  var who = "A member";
  try { who = await require("./posts").nameOf(deps, senderId); } catch (e) { /* the notice names "A member" */ }
  var at = typeof deps.now === "function" ? deps.now() : new Date().toISOString();
  var row = { user_id: author.id, type: "post_tip", title: "A tip", message: notice(who, amount), read: false,
    actor_id: senderId, object_type: "post", object_id: post.id, link: "/home.html?post=" + post.id, created_at: at };
  try {
    var ins = await deps.sb.from("notifications").insert(row);
    if (ins && ins.error) console.warn("[postTips] the tip notice could not be written (" + (ins.error.code || "error") + "); the tip stands.");
    else if (typeof deps.push === "function") {
      try { await deps.push(author.id, { title: row.title, body: row.message, url: row.link }); } catch (e) { /* the notice stands */ }
    }
  } catch (e) { console.warn("[postTips] the tip notice could not be written; the tip stands."); }

  return { status: 200, body: { sent: amount, to: author.name || "the author", balance: Number.isFinite(balance) ? balance : null,
    message: "Sent " + amount.toLocaleString("en-US") + " BFC to " + endStop(author.name || "the author") } };
}

module.exports = { TIP_MIN, TIP_MAX, MESSAGES, REFUSAL_STATUS, ALERT_KEY, readAmount, notice, canTipFor, tipPost, rpcMissing, ownTipsFor };   // NAMED (Dec 10 2026, CT): + ownTipsFor
