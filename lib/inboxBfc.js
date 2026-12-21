/* lib/inboxBfc.js — the newest "BFC came in" notice of a member (CT, Dec 10 2026).

   NAMED (Dec 10 2026, CT). BEFORE: none (a new file). GET /api/inbox/counts gives it as bfc_in, and scripts/bf-coin-sound.js plays
   sound A Sparkle once for each new one while BizForce is open and visible (the app's existing polling path; no new server push).

   The notices that mean BizCash came in to the member, each written only to the member who received it:
     post_tip  lib/postTips.js     "<name> tipped you <n> BFC." (the post's author)
     live_tip  lib/liveRoom.js     "<name> tipped you <n> BFC." (the live's host)
     support   server.js           "@<name> supported you with <n> BFC" (the transfer's receiver)
     donation  lib/inbound.js      "<n> BFC to <campaign>." (the campaign's owner: bfc_transfer to them at once, migration 148)
     sale      lib/inbound.js      "Someone bought <item> for <n> BFC." (the seller: bfc_buy_listing pays them at once, migration 212)
   Never "order" (the buyer's own purchase) or any notice for BFC the member sent. */
"use strict";

const BFC_IN_TYPES = Object.freeze(["post_tip", "live_tip", "support", "donation", "sale"]);

/* { id, at, age_s } of the member's newest such notice (read or unread), or null; a failed read is null */
async function newestIn(sb, userId, nowMs) {
  if (!userId) return null;
  try {
    const r = await sb.from("notifications").select("id, created_at").eq("user_id", userId).in("type", BFC_IN_TYPES)
      .order("created_at", { ascending: false }).limit(1);
    if (r.error || !(r.data || []).length || r.data[0].id == null) return null;
    const row = r.data[0], at = Date.parse(row.created_at);
    return { id: String(row.id), at: row.created_at, age_s: Number.isFinite(at) ? Math.max(0, Math.round(((nowMs || Date.now()) - at) / 1000)) : null };
  } catch (e) { return null; }
}

/* PIFX 2026-12-21: gift_in, the newest gift to the member (a BizCash gift: support, a post tip, a Live tip; or a "Did you send
   it?" USD report, gift_report), for the "Gift received" toast (scripts/bf-gifts.js), on the same poll. BEFORE: none */
const GIFT_IN_TYPES = Object.freeze(["support", "post_tip", "live_tip", "gift_report"]);
async function newestGift(sb, userId, nowMs) {
  if (!userId) return null;
  try {
    const r = await sb.from("notifications").select("id, created_at").eq("user_id", userId).in("type", GIFT_IN_TYPES)
      .order("created_at", { ascending: false }).limit(1);
    if (r.error || !(r.data || []).length || r.data[0].id == null) return null;
    const row = r.data[0], at = Date.parse(row.created_at);
    return { id: String(row.id), at: row.created_at, age_s: Number.isFinite(at) ? Math.max(0, Math.round(((nowMs || Date.now()) - at) / 1000)) : null };
  } catch (e) { return null; }
}

module.exports = { BFC_IN_TYPES, newestIn, GIFT_IN_TYPES, newestGift };   // PIFX 2026-12-21: + GIFT_IN_TYPES, newestGift. BEFORE: the first two
