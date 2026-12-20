"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   SHARE YOUR LIVE IN THE INBOX (LX, Dec 19 2026; the owner's "Share your Live
   mock-up"; migration 227d messages.live_id).

   THE HOST'S SHARE SHEET sends one ordinary POST /api/messages per person it
   chose, each with live_id. Every rule of a message applies to each one, as
   it does to any message: blocks either way, "Let members message me", the
   free-account limits and the confirmed email. live_id must name the
   sender's own Live (checkShare); anything else is a 400 and nothing is sent.
   The content is the plain words and the Live's link, so a page that does
   not know Live cards still shows a working link.

   THE INBOX draws a message with live_id as a Live card (cardsFor): the
   cover, "<name> is live" and the title while the Live is on; once it has
   ended (or the row is gone) "This Live has ended" and the card opens
   nothing (the owner's decision, Dec 19 2026: no replay upload).
   ══════════════════════════════════════════════════════════════════════════ */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MESSAGES = {
  notYours: "Only your own Live can be shared this way."
};

/* live_id given with a message: { ok: true, id } when it is the sender's own Live, { ok: true, id: null } when none was given,
   else { status: 400, body } and nothing is sent. */
async function checkShare(sb, senderId, raw) {
  if (raw === undefined || raw === null || raw === "") return { ok: true, id: null };
  if (typeof raw !== "string" || !UUID_RE.test(raw)) return { status: 400, body: { error: MESSAGES.notYours, reason: "live_not_yours" } };
  var r = await sb.from("live_streams").select("id, host_id").eq("id", raw).maybeSingle();
  if (r.error) throw r.error;
  if (!r.data || r.data.host_id !== senderId) return { status: 400, body: { error: MESSAGES.notYours, reason: "live_not_yours" } };
  return { ok: true, id: raw };
}

/* Each message with live_id gets m.live: { id, state "live" or "ended", title, cover_url, host { id, name, avatar_url } }. A Live that is
   gone reads as ended. Messages without live_id are unchanged. */
async function cardsFor(sb, messages) {
  var list = Array.isArray(messages) ? messages : [];
  var ids = [...new Set(list.map(function (m) { return m && m.live_id; }).filter(function (x) { return typeof x === "string" && UUID_RE.test(x); }))];
  if (!ids.length) return list;
  var r = await sb.from("live_streams").select("id, host_id, title, cover_url, state").in("id", ids);
  if (r.error) throw r.error;
  var rows = {};
  (r.data || []).forEach(function (s) { rows[s.id] = s; });
  var hosts = Object.keys(rows).map(function (k) { return rows[k].host_id; });
  var people = hosts.length ? await require("./posts").peopleById(sb, hosts) : {};
  list.forEach(function (m) {
    if (!m || !m.live_id) return;
    var s = rows[m.live_id];
    if (!s) { m.live = { id: m.live_id, state: "ended", title: null, cover_url: null, host: null }; return; }
    var p = people[s.host_id] || { id: s.host_id, name: "A member", avatar_url: null };
    m.live = { id: s.id, state: s.state === "live" ? "live" : "ended", title: s.title || null, cover_url: s.cover_url || null,
      host: { id: p.id || s.host_id, name: p.name || "A member", avatar_url: p.avatar_url || null } };
  });
  return list;
}

module.exports = { MESSAGES, checkShare, cardsFor };
