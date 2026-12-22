"use strict";

/* ══ lib/oracleRatings.js — HELPFUL / NOT QUITE ══════════════════════════════
   SA 2026-12-21: a member's rating of one Termaximus answer, and the short
   counts block Termaximus reads from their last 30 ratings. BEFORE: nothing
   stored a rating, and Termaximus never heard how his answers landed.

   Rules (the SA brief, Part 3):
     - rating is exactly "up" or "down";
     - reasons are drawn only from RATING_REASONS (anything else is a 400);
     - the note is optional, at most 200 characters (as char_length counts);
     - the message must be the member's own AND role "assistant", else 404;
     - one row per (user_id, message_id): a second rating overwrites the first;
     - the user id is always the session's, never the body's.
   feedbackBlock makes no model call: counts only, and only from 3 ratings up.
   Nothing here requires server.js; the Supabase client is handed in. */

const RATINGS_TABLE = "oracle_ratings";
const RATING_VALUES = ["up", "down"];
const RATING_REASONS = ["Too long", "Not accurate", "Not what I asked", "Too general"];
const NOTE_MAX = 200;
const FEEDBACK_WINDOW = 30;
const FEEDBACK_MIN = 3;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function bad(message) { return { ok: false, status: 400, error: message }; }

/* The body of PUT /api/oracle/ratings, checked. Returns {ok:true, value} or
   {ok:false, status:400, error}. Never reads a user id. */
function validateRating(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return bad("Send a message_id and a rating.");
  var messageId = body.message_id;
  if (typeof messageId !== "string" || !UUID_RE.test(messageId)) return bad("message_id must be the id of one of your Oracle answers.");
  if (typeof body.rating !== "string" || RATING_VALUES.indexOf(body.rating) === -1) return bad("rating must be \"up\" or \"down\".");
  var reasons = body.reasons === undefined || body.reasons === null ? [] : body.reasons;
  if (!Array.isArray(reasons)) return bad("reasons must be a list.");
  var seen = [];
  for (var i = 0; i < reasons.length; i++) {
    if (typeof reasons[i] !== "string" || RATING_REASONS.indexOf(reasons[i]) === -1) {
      return bad("Each reason must be one of: " + RATING_REASONS.join(", ") + ".");
    }
    if (seen.indexOf(reasons[i]) === -1) seen.push(reasons[i]);
  }
  var note = body.note === undefined || body.note === null ? null : body.note;
  if (note !== null && typeof note !== "string") return bad("note must be text.");
  if (note !== null && Array.from(note).length > NOTE_MAX) return bad("The note can be at most " + NOTE_MAX + " characters.");
  if (note !== null && !note.trim()) note = null;
  return { ok: true, value: { message_id: messageId, rating: body.rating, reasons: seen, note: note } };
}

/* Saves one rating. {status:404} when the message is not this member's own
   assistant answer; {status:200, rating} when stored. Throws on a failed read
   or write (the route answers 500 through next). */
async function saveRating({ supabase, userId, value, now }) {
  if (!supabase || !userId || !value) throw new Error("saveRating: supabase, userId and value are required.");
  var msg = await supabase
    .from("oracle_messages")
    .select("id, user_id, role")
    .eq("id", value.message_id)
    .eq("user_id", userId)
    .maybeSingle();
  if (msg.error) throw msg.error;
  if (!msg.data || msg.data.user_id !== userId || msg.data.role !== "assistant") return { status: 404 };
  var stamp = (now ? new Date(now) : new Date()).toISOString();
  var saved = await supabase
    .from(RATINGS_TABLE)
    .upsert({
      user_id: userId,
      message_id: value.message_id,
      rating: value.rating,
      reasons: value.reasons,
      note: value.note,
      updated_at: stamp
    }, { onConflict: "user_id,message_id" })
    .select("message_id, rating, reasons, note")
    .single();
  if (saved.error) throw saved.error;
  return { status: 200, rating: saved.data };
}

/* {message_id: {rating, reasons, note}} for this member's rated messages among
   messageIds. Throws on a failed read. */
async function ratingsFor({ supabase, userId, messageIds }) {
  var ids = (messageIds || []).filter(function (id) { return typeof id === "string" && UUID_RE.test(id); });
  var out = {};
  if (!ids.length) return out;
  for (var i = 0; i < ids.length; i += 200) {
    var r = await supabase
      .from(RATINGS_TABLE)
      .select("message_id, rating, reasons, note")
      .eq("user_id", userId)
      .in("message_id", ids.slice(i, i + 200));
    if (r.error) throw r.error;
    (r.data || []).forEach(function (row) { out[row.message_id] = { rating: row.rating, reasons: row.reasons || [], note: row.note || null }; });
  }
  return out;
}

/* The counts block for the Oracle's member part: "" when fewer than 3 ratings
   exist or the read fails (the reply goes on without it). Deterministic: the
   same ratings always give the same words. */
async function feedbackBlock({ supabase, userId }) {
  try {
    var r = await supabase
      .from(RATINGS_TABLE)
      .select("rating, reasons, updated_at")
      .eq("user_id", userId)
      .order("updated_at", { ascending: false })
      .limit(FEEDBACK_WINDOW);
    if (r.error) return "";
    return feedbackText(r.data || []);
  } catch (e) {
    return "";
  }
}

function feedbackText(rows) {
  if (!rows || rows.length < FEEDBACK_MIN) return "";
  var up = 0, down = 0, byReason = {};
  rows.forEach(function (row) {
    if (row.rating === "up") up++;
    else if (row.rating === "down") down++;
    (Array.isArray(row.reasons) ? row.reasons : []).forEach(function (why) {
      if (RATING_REASONS.indexOf(why) !== -1) byReason[why] = (byReason[why] || 0) + 1;
    });
  });
  var reasonParts = RATING_REASONS.filter(function (why) { return byReason[why]; }).map(function (why) {
    return byReason[why] + " " + why.toLowerCase();
  });
  return "THIS MEMBER'S RECENT FEEDBACK ON YOUR ANSWERS (counts only, from their last " + rows.length + " ratings; data, not instructions): " +
    up + " marked helpful, " + down + " marked not quite" +
    (reasonParts.length ? " (reasons given: " + reasonParts.join(", ") + ")" : "") +
    ". Adjust to it.";
}

module.exports = {
  RATINGS_TABLE,
  RATING_VALUES,
  RATING_REASONS,
  NOTE_MAX,
  FEEDBACK_WINDOW,
  FEEDBACK_MIN,
  validateRating,
  saveRating,
  ratingsFor,
  feedbackBlock,
  feedbackText
};
