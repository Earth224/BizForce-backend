/* ══════════════════════════════════════════════════════════════════════════
   lib/referrals.js — INVITE AND EARN (SD, Dec 24 2026; migration 239d/239e/239f).
   NAMED (Dec 24 2026, SD). BEFORE: no referral codes, no referrals, no reward.

   THE CODE. One per member, from their handle (bf_profiles.username, else profiles.username), lower case, [a-z0-9-],
   3 to 32 characters, unique (a number is added on a clash). Made on the first GET /api/referrals. The link is
   https://bizforceai.net/join/<code>: join.html keeps the code for 30 days and opens the existing sign-up, which sends it
   as ref. Only POST /api/auth/register reads it, so only a NEW account can be referred. An unknown code, the member's own
   code, or an account older than the visit is ignored without a word.

   THE REWARD. 250 BizCash to the REFERRER, never to the invitee, through the existing wallet credit function
   (bfc_credit). Its ledger row is type "reward" (the only credit types bfc_credit and wallet_transactions_type_check
   allow) with the description "referral_reward:<referral id>", the way member_welcome is recorded; migration 239f's
   unique index lets that description exist once, so a referral can be paid once whatever runs twice.
   The daily pass (06:45 America/Los_Angeles; OFF unless ENABLE_REFERRALS is exactly "true"; claimed in job_runs as
   daily_referrals) moves each referral:
     joined   -> paid      when the invitee holds a REAL paid subscription: entitled (getUserPlan active), not exempt
                           (never admin or the owner pass), a Stripe subscription id, not a test or owner account, and
                           at least one recorded payment above zero (revenue_events; a 100%-off code never pays).
     paid     -> rewarded  once the invitee has stayed entitled 30 days from their first payment, with no refund or
                           cancellation before that, and the referrer is a real paid member now, and the referrer has
                           had fewer than MONTHLY_CAP rewards this calendar month (else it waits).
     paid     -> void      a refund or dispute recorded before the reward, or the subscription lost or set to cancel.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";

const MONEY = require("./moneyNow");
const { isUncountedAccount } = require("./testAccounts");

const JOB_NAME = "daily_referrals";
const CODES_TABLE = "referral_codes";
const REFERRALS_TABLE = "referrals";
const REWARD_BIZCASH = 250;
const HOLD_DAYS = 30;
const MONTHLY_CAP = 50;              // rewards per referrer per calendar month
const REF_KEEP_DAYS = 30;            // join.html keeps the code this long
const LINK_BASE = "https://bizforceai.net/join/";
const LEDGER_TYPE = "reward";
const LEDGER_PREFIX = "referral_reward:";
const CODE_RE = /^[a-z0-9-]{3,32}$/;
const REFUND_EVENTS = Object.freeze(["charge.refunded", "charge.refund.created", "charge.refund.updated", "charge.dispute.created", "charge.dispute.closed"]);
const DAY = 86400000;
const SCAN = 2000;
const MISSING = /42P01|PGRST205|does not exist|Could not find the table/i;

function missing(err) { return !!err && MISSING.test(String(err.code || "") + " " + String(err.message || "")); }

/* ── the code ─────────────────────────────────────────────────────────────── */
function codeBase(handle) {
  var c = String(handle == null ? "" : handle).toLowerCase().replace(/^@/, "").replace(/[^a-z0-9-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 28).replace(/-$/, "");
  return c.length > 2 ? c : ("member" + (c ? "-" + c : "")).slice(0, 28);
}
function validCode(code) { return typeof code === "string" && CODE_RE.test(code); }
async function handleOf(sb, userId) {
  var a = await sb.from("bf_profiles").select("username").eq("user_id", userId).maybeSingle();
  if (a.error) throw a.error;
  if (a.data && a.data.username) return a.data.username;
  var b = await sb.from("profiles").select("username").eq("id", userId).maybeSingle();
  if (b.error) throw b.error;
  return b.data && b.data.username ? b.data.username : "";
}
/* The member's code, made on first ask. Throws on a failed read or write (a missing table included). */
async function ensureCode(sb, userId, rand) {
  var have = await sb.from(CODES_TABLE).select("code, visits").eq("user_id", userId).maybeSingle();
  if (have.error) throw have.error;
  if (have.data) return have.data;
  var base = codeBase(await handleOf(sb, userId));
  var tries = [base];
  for (var n = 2; n < 10; n++) tries.push(base.slice(0, 28) + "-" + n);
  tries.push(base.slice(0, 26) + "-" + (rand || function () { return Math.random().toString(16).slice(2, 6); })());
  for (var i = 0; i < tries.length; i++) {
    var w = await sb.from(CODES_TABLE).insert({ user_id: userId, code: tries[i] }).select("code, visits").single();
    if (!w.error) return w.data;
    if (w.error.code !== "23505") throw w.error;
    var again = await sb.from(CODES_TABLE).select("code, visits").eq("user_id", userId).maybeSingle();
    if (again.error) throw again.error;
    if (again.data) return again.data;   // made by a request that ran at the same time
  }
  throw new Error("no free referral code for this member");
}

/* ── the join visit and the sign-up ───────────────────────────────────────── */
/* One visit that reached sign-up, counted on the code with no identity. Never throws; true when counted. */
async function recordVisit({ sb, env, code }) {
  try {
    if (!env || env.ENABLE_REFERRALS !== "true" || !validCode(code)) return false;
    for (var attempt = 0; attempt < 3; attempt++) {
      var r = await sb.from(CODES_TABLE).select("user_id, visits").eq("code", code).maybeSingle();
      if (r.error || !r.data) return false;
      var was = Number(r.data.visits) || 0;
      var u = await sb.from(CODES_TABLE).update({ visits: was + 1 }).eq("user_id", r.data.user_id).eq("visits", was).select("user_id");
      if (u.error) return false;
      if ((u.data || []).length) return true;
    }
    return false;
  } catch (e) {
    return false;
  }
}
/* A new account's referral. Ignored silently (false) when the switch is off, the code is invalid or unknown, it is
   the account's own code, or the account is older than the visit. Never throws: sign-up never fails for this. */
async function attachOnSignup({ sb, env, inviteeId, inviteeCreatedAt, ref, refAt }) {
  try {
    if (!env || env.ENABLE_REFERRALS !== "true" || !inviteeId) return false;
    var code = String(ref == null ? "" : ref).toLowerCase().trim();
    if (!validCode(code)) return false;
    var created = Date.parse(inviteeCreatedAt), visited = Date.parse(refAt);
    if (Number.isFinite(created) && Number.isFinite(visited) && created < visited - 5 * 60000) return false;
    if (Number.isFinite(visited) && visited < Date.now() - REF_KEEP_DAYS * DAY) return false;
    var r = await sb.from(CODES_TABLE).select("user_id").eq("code", code).maybeSingle();
    if (r.error || !r.data || r.data.user_id === inviteeId) return false;
    var w = await sb.from(REFERRALS_TABLE).insert({ referrer_id: r.data.user_id, invitee_id: inviteeId, status: "joined" });
    return !w.error;
  } catch (e) {
    return false;
  }
}

/* ── GET /api/referrals ───────────────────────────────────────────────────── */
async function forMember({ sb, env, userId }) {
  if (!env || env.ENABLE_REFERRALS !== "true") return { available: false };
  var code;
  try {
    code = await ensureCode(sb, userId);
  } catch (e) {
    if (missing(e)) return { available: false };
    throw e;
  }
  var r = await sb.from(REFERRALS_TABLE).select("status, reward_bizcash").eq("referrer_id", userId).limit(SCAN);
  if (r.error) throw r.error;
  var rows = r.data || [];
  var joined = 0, waiting = 0, rewarded = 0;
  rows.forEach(function (x) {
    if (x.status !== "void") joined++;
    if (x.status === "joined" || x.status === "paid") waiting++;
    if (x.status === "rewarded") rewarded += Number(x.reward_bizcash) || 0;
  });
  return { available: true, code: code.code, link: LINK_BASE + code.code, invited: Number(code.visits) || 0, joined: joined, rewarded_total: rewarded, waiting: waiting, reward_bizcash: REWARD_BIZCASH };
}

/* ── the daily pass ───────────────────────────────────────────────────────── */
/* Whether an account pays for real now. deps.userRow(id) -> {id,email}|null, deps.planOf(id) -> getUserPlan's answer. */
async function paidState(deps, userId) {
  var user = await deps.userRow(userId);
  if (!user || isUncountedAccount(user)) return { paid: false, reason: "not_counted" };
  var plan = await deps.planOf(userId);
  var sub = plan && plan.subscription;
  if (!plan || plan.active !== true || plan.exempt === true) return { paid: false, reason: "not_entitled" };
  if (!sub || !sub.stripe_subscription_id) return { paid: false, reason: "no_stripe_subscription" };
  var ev = await deps.sb.from("revenue_events").select("amount, event_type, created_at").eq("user_id", userId).order("created_at", { ascending: true }).limit(500);
  if (ev.error) throw ev.error;
  var rows = ev.data || [];
  var refund = rows.some(function (x) { return Number(x.amount) < 0 || REFUND_EVENTS.indexOf(String(x.event_type)) !== -1; });
  var first = null;
  rows.forEach(function (x) { if (first === null && Number(x.amount) > 0) first = x.created_at; });
  if (first === null) return { paid: false, reason: "no_payment", refund: refund };
  return { paid: true, firstPaidAt: first, refund: refund, cancelling: sub.cancel_at_period_end === true };
}
function monthStartIso(nowMs) {
  var day = MONEY.dayIn(new Date(nowMs));
  return day.slice(0, 8) + "01T00:00:00Z";
}
async function rewardsThisMonth(sb, referrerId, nowMs) {
  var r = await sb.from(REFERRALS_TABLE).select("id").eq("referrer_id", referrerId).eq("status", "rewarded").gt("rewarded_at", monthStartIso(nowMs)).limit(MONTHLY_CAP + 1);
  if (r.error) throw r.error;
  return (r.data || []).length;
}
async function setStatus(sb, row, from, patch) {
  var u = await sb.from(REFERRALS_TABLE).update(patch).eq("id", row.id).eq("status", from).select("id");
  if (u.error) throw u.error;
  return (u.data || []).length > 0;
}
/* One referral, one step. Answers what happened: "paid", "rewarded", "void", or "wait:<why>". */
async function stepReferral(deps, row, nowMs) {
  var stamp = new Date(nowMs).toISOString();
  if (row.status === "joined") {
    var s = await paidState(deps, row.invitee_id);
    if (!s.paid) return "wait:" + s.reason;
    return (await setStatus(deps.sb, row, "joined", { status: "paid", updated_at: stamp })) ? "paid" : "wait:moved";
  }
  if (row.status !== "paid") return "wait:" + row.status;
  var inv = await paidState(deps, row.invitee_id);
  if (inv.refund) return (await setStatus(deps.sb, row, "paid", { status: "void", void_reason: "refund", updated_at: stamp })) ? "void" : "wait:moved";
  if (!inv.paid || inv.cancelling) return (await setStatus(deps.sb, row, "paid", { status: "void", void_reason: "cancelled", updated_at: stamp })) ? "void" : "wait:moved";
  if (Date.parse(inv.firstPaidAt) + HOLD_DAYS * DAY > nowMs) return "wait:holding";
  var ref = await paidState(deps, row.referrer_id);
  if (!ref.paid) return "wait:referrer_not_paid";
  if ((await rewardsThisMonth(deps.sb, row.referrer_id, nowMs)) > MONTHLY_CAP - 1) return "wait:monthly_cap";
  var memo = LEDGER_PREFIX + row.id;
  var amount = Number(row.reward_bizcash) || REWARD_BIZCASH;
  var c = await deps.credit(row.referrer_id, amount, LEDGER_TYPE, memo);
  if (c && c.error && c.error.code !== "23505") throw new Error("the referral reward could not be credited: " + c.error.message);
  var tx = await deps.sb.from("wallet_transactions").select("id").eq("user_id", row.referrer_id).eq("type", LEDGER_TYPE).eq("description", memo).limit(1);
  if (tx.error) throw tx.error;
  var txId = tx.data && tx.data[0] ? String(tx.data[0].id) : null;
  return (await setStatus(deps.sb, row, "paid", { status: "rewarded", rewarded_at: stamp, wallet_tx_id: txId, updated_at: stamp })) ? "rewarded" : "wait:moved";
}
async function runReferralPass(deps) {
  var nowMs = deps.now ? new Date(deps.now).getTime() : Date.now();
  var r = await deps.sb.from(REFERRALS_TABLE).select("id, referrer_id, invitee_id, status, reward_bizcash, created_at").in("status", ["joined", "paid"]).order("created_at", { ascending: true }).limit(SCAN);
  if (r.error) throw r.error;
  var out = { seen: 0, paid: 0, rewarded: 0, void: 0, waiting: 0, failed: 0, firstFailure: null };
  for (var i = 0; i < (r.data || []).length; i++) {
    out.seen++;
    try {
      var got = await stepReferral(deps, r.data[i], nowMs);
      if (got === "paid" || got === "rewarded" || got === "void") out[got]++; else out.waiting++;
    } catch (e) {
      out.failed++;
      if (!out.firstFailure) out.firstFailure = (e && e.message) || String(e);
    }
  }
  return out;
}
var referralRunning = false;
async function referralTick(deps) {
  var env = (deps && deps.env) || {};
  var say = (deps && deps.log) || console;
  if (env.ENABLE_REFERRALS !== "true") return { skipped: "disabled" };
  if (referralRunning) { say.log("[Referrals] Tick skipped — previous run still in progress"); return { skipped: "running" }; }
  referralRunning = true;
  try {
    var day = MONEY.dayIn(deps.now || new Date());
    var claimed = await MONEY.claimJobDay({ supabase: deps.sb, jobName: JOB_NAME, day: day, nowIso: deps.nowIso, log: say });
    if (!claimed) { say.log("[Referrals] Tick skipped — " + JOB_NAME + " already claimed for " + day); return { skipped: "claimed" }; }
    try {
      var summary = await runReferralPass(deps);
      await MONEY.finishJobRun({ supabase: deps.sb, jobName: JOB_NAME, nowIso: deps.nowIso, log: say,
        errorMessage: summary.failed > 0 ? summary.failed + " failure(s); first: " + summary.firstFailure : null });
      return summary;
    } catch (passErr) {
      var message = passErr && (passErr.message || String(passErr));
      say.error("[Referrals] Pass error:", message);
      await MONEY.finishJobRun({ supabase: deps.sb, jobName: JOB_NAME, errorMessage: message, nowIso: deps.nowIso, log: say });
      return { error: message };
    }
  } catch (err) {
    say.error("[Referrals] Tick error:", (err && err.message) || err);
    return { error: (err && err.message) || String(err) };
  } finally {
    referralRunning = false;
  }
}

module.exports = {
  JOB_NAME, CODES_TABLE, REFERRALS_TABLE, REWARD_BIZCASH, HOLD_DAYS, MONTHLY_CAP, REF_KEEP_DAYS, LINK_BASE, LEDGER_TYPE,
  LEDGER_PREFIX, CODE_RE, REFUND_EVENTS, codeBase, validCode, ensureCode, recordVisit, attachOnSignup, forMember,
  paidState, stepReferral, runReferralPass, referralTick
};
