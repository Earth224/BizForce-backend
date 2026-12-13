"use strict";
/* ════════════════════════════════════════════════════════════════════════
   GIFS FOR COMMENTS (MS, Dec 12 2026). NAMED (Dec 12 2026, MS). BEFORE: none (a new file).

   GET /api/gifs/trending and GET /api/gifs/search?q= (server.js, requireAuth) ask GIPHY with the server's own key
   (process.env.GIPHY_API_KEY, read through deps.key()), rating pg-13, 24 at a time, and answer only what the sheet
   draws: { id, preview, url, w, h } for each GIF. The key never leaves this file: it is in the request to GIPHY
   only, never in an answer, an error or a log line (a failed request logs its status, nothing else).

   SAVED ANSWERS. Trending and the four chip words (Yes, Thank you, Wow, Love it) are kept 6 hours; any other word
   1 hour. A saved answer never calls GIPHY.

   GIPHY'S CALLS ARE COUNTED per clock hour. At HOURLY_CAP (90) calls in the hour, GIPHY is not called again until
   the hour ends: saved answers are still served, and a new word answers { limited: true } with the saved Trending
   GIFs (if any) so the sheet can say "Search is busy, try again shortly" under them.

   PER MEMBER at most MEMBER_PER_MINUTE (20) GIF requests a minute (trending and search together): the 21st answers
   429. With no key the answer is { off: true } (the comments sheet hides its GIF button).

   A COMMENT'S GIF (lib/posts.js addComment) must be GIPHY's: checkGif requires the id (letters and digits), an
   https URL on a GIPHY media host whose path names that id, and a size of 1 to 10000 px. GIPHY's own URL is
   stored and shown; the GIF is never copied to our storage.
   ════════════════════════════════════════════════════════════════════════ */

const API = "https://api.giphy.com/v1/gifs/";
const LIMIT = 24;
const RATING = "pg-13";
const CHIPS = ["yes", "thank you", "wow", "love it"];
const LONG_MS = 6 * 60 * 60 * 1000;
const SHORT_MS = 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;
const HOURLY_CAP = 90;
const MEMBER_PER_MINUTE = 20;
const SAVED_MAX = 400;
const Q_MAX = 50;
const ID_RE = /^[A-Za-z0-9]{1,64}$/;
const MEDIA_HOST_RE = /^(media[0-9]?|i)\.giphy\.com$/;

const MESSAGES = {
  busy: "Search is busy, try again shortly.",
  member: "Too many GIF searches. Wait a minute and try again.",
  failed: "GIFs could not be loaded. Try again.",
  bad: "That GIF can not be used. Choose another."
};

// The process's own state: the saved answers, GIPHY's calls this hour, and each member's requests this minute.
var S = { saved: new Map(), hour: -1, calls: 0, members: new Map() };
function reset() { S = { saved: new Map(), hour: -1, calls: 0, members: new Map() }; }
function stats() { return { saved: S.saved.size, hour: S.hour, calls: S.calls }; }

function nowMs(deps) { return deps && typeof deps.now === "function" ? Number(deps.now()) : Date.now(); }
function keyOf(deps) { var k = deps && typeof deps.key === "function" ? deps.key() : ""; return typeof k === "string" ? k.trim() : ""; }
function word(raw) { return String(raw == null ? "" : raw).replace(/\s+/g, " ").trim().toLowerCase().slice(0, Q_MAX); }

function mediaUrl(u, id) {
  if (typeof u !== "string" || u.length > 2048) return null;
  var url;
  try { url = new URL(u); } catch (e) { return null; }
  if (url.protocol !== "https:" || !MEDIA_HOST_RE.test(url.hostname) || url.username || url.password || url.port) return null;
  if (id && url.pathname.split("/").indexOf(id) === -1) return null;
  return url.toString();
}
function size(v) { var n = Number(v); return Number.isInteger(n) && n > 0 && n < 10001 ? n : null; }

/* One GIPHY item as the sheet draws it, or null when anything is missing or not GIPHY's. */
function shape(item) {
  if (!item || !ID_RE.test(String(item.id || ""))) return null;
  var im = item.images || {}, fw = im.fixed_width || {}, small = im.fixed_width_small || im.fixed_width_downsampled || fw;
  var url = mediaUrl(fw.url, item.id), preview = mediaUrl(small.url, item.id), w = size(fw.width), h = size(fw.height);
  if (!url || !preview || !w || !h) return null;
  return { id: item.id, preview: preview, url: url, w: w, h: h };
}

function save(k, gifs, ms, at) {
  if (S.saved.size >= SAVED_MAX && !S.saved.has(k)) S.saved.delete(S.saved.keys().next().value);   // the oldest saved answer goes first
  S.saved.set(k, { gifs: gifs, until: at + ms });
}
function saved(k, at) { var e = S.saved.get(k); if (!e) return null; if (e.until <= at) { S.saved.delete(k); return null; } return e.gifs; }

function memberOver(memberId, at) {
  var m = String(memberId || "");
  var list = (S.members.get(m) || []).filter(function (t) { return at - t < MINUTE_MS; });
  if (list.length >= MEMBER_PER_MINUTE) { S.members.set(m, list); return true; }
  list.push(at); S.members.set(m, list);
  if (S.members.size > 5000) S.members.delete(S.members.keys().next().value);
  return false;
}
/* GIPHY may be called now: counts the call when it may. */
function mayCall(at) {
  var h = Math.floor(at / HOUR_MS);
  if (h !== S.hour) { S.hour = h; S.calls = 0; }
  if (S.calls >= HOURLY_CAP) return false;
  S.calls++;
  return true;
}

async function giphy(deps, path, params) {
  var qs = Object.keys(params).map(function (k) { return encodeURIComponent(k) + "=" + encodeURIComponent(params[k]); }).join("&");
  var r;
  try { r = await deps.fetchJson(API + path + "?" + qs); }
  catch (e) { if (deps.log) deps.log("gifs: GIPHY request failed"); return null; }   // the error itself is never logged (its URL holds the key)
  if (!r || r.status !== 200 || !r.body || !Array.isArray(r.body.data)) { if (deps.log) deps.log("gifs: GIPHY answered " + (r && r.status)); return null; }
  return r.body.data.map(shape).filter(Boolean).slice(0, LIMIT);
}

async function answer(deps, memberId, q) {
  var key = keyOf(deps);
  if (!key) return { status: 200, body: { off: true, gifs: [] } };
  var at = nowMs(deps);
  if (memberOver(memberId, at)) return { status: 429, body: { error: MESSAGES.member, reason: "rate_limited" } };
  var k = q ? "s:" + q : "t", ms = !q || CHIPS.indexOf(q) !== -1 ? LONG_MS : SHORT_MS;
  var have = saved(k, at);
  if (have) return { status: 200, body: { gifs: have, saved: true } };
  if (!mayCall(at)) return { status: 200, body: { limited: true, error: MESSAGES.busy, gifs: saved("t", at) || [] } };
  var gifs = await giphy(deps, q ? "search" : "trending", Object.assign({ api_key: key, limit: LIMIT, rating: RATING }, q ? { q: q, lang: "en" } : {}));
  if (!gifs) return { status: 502, body: { error: MESSAGES.failed } };
  save(k, gifs, ms, at);
  return { status: 200, body: { gifs: gifs } };
}
function trending(deps, memberId) { return answer(deps, memberId, ""); }
function search(deps, memberId, raw) { var q = word(raw); return answer(deps, memberId, q); }

/* A comment's GIF, checked: { gif_id, url, w, h } or null. */
function checkGif(m) {
  if (!m || typeof m !== "object") return null;
  var id = String(m.gif_id || "");
  if (!ID_RE.test(id)) return null;
  var url = mediaUrl(m.url, id), w = size(m.w), h = size(m.h);
  if (!url || !w || !h) return null;
  return { gif_id: id, url: url, w: w, h: h };
}

module.exports = { API, LIMIT, RATING, CHIPS, LONG_MS, SHORT_MS, HOURLY_CAP, MEMBER_PER_MINUTE, MEDIA_HOST_RE, MESSAGES,
  trending, search, checkGif, shape, word, reset, stats };
