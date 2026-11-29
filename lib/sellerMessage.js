"use strict";
/* NAMED (Nov 28 2026, CB1B, the owner's choice A, verbatim): "Let free accounts start a conversation with a seller about a
   listing (only from a listing, rate-limited)."

   POST /api/messages may name the listing a message is about (listing_id). This file decides, for that route:
   - A free account may START a conversation only when the request names a listing that is public now (status active, its
     seller's pages public, not hidden by moderation), the receiver is that listing's seller, and the sender's email is
     confirmed. The route has already refused a block either way and screened the text with the content policy.
   - A free account starts at most FREE_NEW_PER_DAY such conversations in 24 hours, and sends at most FREE_PER_HOUR
     messages an hour (any message). A member is unchanged.
   - Once the conversation exists (a listing_conversations row, buyer = the free account, seller = the receiver), the free
     account may reply in it, and only in it: the row is for that pair. The P3-1B rule (a free account replies when a
     member messaged them first) is unchanged.
   - A member's message that names a listing of the receiver's that is public now records it too; one that names any
     other listing is sent exactly as before, with no listing recorded.
   Every other new-conversation path stays members only (lib/membership.js FREE_RULES.start_conversation).

   listing_conversations (migration 210): one row per buyer and seller, the latest listing named. Both see it at the top of
   the conversation (GET /api/messages/:userId "about"). Until 210 is applied the table cannot be read: a free account's
   start is refused with "unavailable" (nothing is sent), and a member's message is sent as before. */

const FREE_NEW_PER_DAY = 5;
const FREE_PER_HOUR = 20;
const TABLE = "listing_conversations";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const MESSAGES = Object.freeze({
  listing_not_available: "This listing is not available to message about. Nothing was sent.",
  not_the_seller: "You can message the seller of this listing only. Nothing was sent.",
  new_per_day: "A free account can start " + FREE_NEW_PER_DAY + " conversations with sellers in 24 hours. Try again tomorrow, or reply in a conversation you have. Nothing was sent.",
  per_hour: "A free account can send " + FREE_PER_HOUR + " messages an hour. Try again later. Nothing was sent.",
  unavailable: "Messages to sellers cannot be started just now. Try again later. Nothing was sent."
});

function isUuid(v) { return typeof v === "string" && UUID.test(v); }

/* The listing a request names: null when none was given; { bad: true } when one was given that is not an id. */
function listingIdOf(body) {
  const v = body ? body.listing_id : undefined;
  if (v === undefined || v === null || v === "") return null;
  return isUuid(v) ? { id: v.toLowerCase() } : { bad: true };
}

/* Pure. facts: { tier ("member" | other), verified, theyMessagedFirst, conversation (the pair's row or null),
   listing ({ given, bad, row, isPublic }), newInDay, sentInHour, receiverId }.
   Answers { ok: true, record: "start" | "name" | null } or { ok: false, status, body }. */
function decide(f) {
  const L = f.listing || { given: false };
  const listingFits = !!(L.given && !L.bad && L.row && L.isPublic === true && L.row.status === "active" && L.row.seller_id === f.receiverId);
  if (f.tier === "member") return { ok: true, record: listingFits ? "name" : null };
  if (!(f.sentInHour < FREE_PER_HOUR)) return refuse(429, "free_hourly_limit", MESSAGES.per_hour, { limit: FREE_PER_HOUR });
  if (f.conversation) return { ok: true, record: listingFits ? "name" : null };   // a reply in its own conversation
  if (f.theyMessagedFirst) return { ok: true, record: listingFits ? "name" : null };   // P3-1B: a member messaged them first
  if (!L.given) return { ok: false, status: 403, body: null, membersOnly: true };   // the route answers members_only, as before
  if (L.bad || !L.row || L.isPublic !== true || L.row.status !== "active") return refuse(404, "listing_not_available", MESSAGES.listing_not_available);
  if (L.row.seller_id !== f.receiverId) return refuse(403, "not_the_seller", MESSAGES.not_the_seller);
  if (!f.verified) return { ok: false, status: 403, body: null, unverified: true };   // the route answers email_unverified
  if (!(f.newInDay < FREE_NEW_PER_DAY)) return refuse(429, "free_daily_seller_limit", MESSAGES.new_per_day, { limit: FREE_NEW_PER_DAY });
  return { ok: true, record: "start" };
}
function refuse(status, reason, error, extra) { return { ok: false, status: status, body: Object.assign({ error: error, reason: reason }, extra || {}) }; }

function sinceIso(nowMs, ms) { return new Date(nowMs - ms).toISOString(); }

/* The reads decide() needs. Any read error throws (the route refuses with 500, nothing is sent), except the table itself not
   being there yet (migration 210), which answers { missing: true }. */
function tableMissing(err) {
  const s = String((err && (err.code + " " + err.message)) || "");
  return /42P01|PGRST205|does not exist|Could not find the table/i.test(s);
}
async function pairRow(sb, buyerId, sellerId) {
  const r = await sb.from(TABLE).select("buyer_id, seller_id, listing_id, created_at").eq("buyer_id", buyerId).eq("seller_id", sellerId).maybeSingle();
  if (r.error) { if (tableMissing(r.error)) return { missing: true }; throw r.error; }
  return { row: r.data || null };
}
async function startedInDay(sb, buyerId, nowMs) {
  const r = await sb.from(TABLE).select("seller_id", { count: "exact", head: true }).eq("buyer_id", buyerId).gte("created_at", sinceIso(nowMs, 24 * 3600 * 1000));
  if (r.error) { if (tableMissing(r.error)) return { missing: true }; throw r.error; }
  if (typeof r.count !== "number") throw new Error("listing_conversations count unavailable");
  return { count: r.count };
}
async function sentInHour(sb, senderId, nowMs) {
  const r = await sb.from("messages").select("id", { count: "exact", head: true }).eq("sender_id", senderId).gte("created_at", sinceIso(nowMs, 3600 * 1000));
  if (r.error) throw r.error;
  if (typeof r.count !== "number") throw new Error("messages count unavailable");
  return r.count;
}
async function listingRow(sb, id) {
  const r = await sb.from("marketplace_listings").select("id, title, status, seller_id").eq("id", id).maybeSingle();
  if (r.error) throw r.error;
  return r.data || null;
}

/* Writes the pair's row: a start inserts it (a failure throws: nothing is sent), a member or a reply names the latest
   listing (upsert; a failure is logged by the caller and the message stands). */
async function recordStart(sb, buyerId, sellerId, listingId, nowIso) {
  const r = await sb.from(TABLE).insert({ buyer_id: buyerId, seller_id: sellerId, listing_id: listingId, created_at: nowIso, updated_at: nowIso });
  if (r.error) throw r.error;
}
async function recordName(sb, buyerId, sellerId, listingId, nowIso) {
  const r = await sb.from(TABLE).upsert({ buyer_id: buyerId, seller_id: sellerId, listing_id: listingId, updated_at: nowIso }, { onConflict: "buyer_id,seller_id" });
  if (r.error && !tableMissing(r.error)) throw r.error;
}

/* What both people see at the top of their conversation: the listing it is about, when one was named. Either direction.
   Never throws: no row, no table or a read error is null. */
async function aboutFor(sb, meId, otherId) {
  try {
    const r = await sb.from(TABLE).select("buyer_id, seller_id, listing_id, updated_at")
      .or("and(buyer_id.eq." + meId + ",seller_id.eq." + otherId + "),and(buyer_id.eq." + otherId + ",seller_id.eq." + meId + ")")
      .order("updated_at", { ascending: false }).limit(1);
    if (r.error || !r.data || !r.data.length || !r.data[0].listing_id) return null;
    const row = r.data[0];
    const l = await sb.from("marketplace_listings").select("id, title").eq("id", row.listing_id).maybeSingle();
    if (l.error || !l.data) return null;
    return { listing_id: l.data.id, title: String(l.data.title || "").slice(0, 200), link: "/listing/" + l.data.id, seller_id: row.seller_id };
  } catch (e) { return null; }
}

module.exports = { FREE_NEW_PER_DAY, FREE_PER_HOUR, TABLE, MESSAGES, isUuid, listingIdOf, decide, tableMissing, pairRow, startedInDay,
  sentInHour, listingRow, recordStart, recordName, aboutFor };
