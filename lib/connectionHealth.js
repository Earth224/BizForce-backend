/* lib/connectionHealth.js - SB 2026-12-21: the health check of each MEMBER connection. BEFORE: no such check; each
   connection only kept its own status column.

   ONLY THE MEMBER'S OWN CONNECTIONS (recon SB 0d): Bluesky (member_social_connections), Mastodon
   (member_mastodon_connections), YouTube (member_youtube_connections), Threads (threads_connections), the mailbox
   (member_email_connections) and the stores (member_store_connections: Shopify, WooCommerce, Etsy). Platform services
   that run on BizForce's own keys (Stripe, Resend email, Twilio SMS, the platform Lead Radar account) are never shown as
   a member's connection; Stripe Connect is not built and Zernio was removed.
   HOW EACH IS CHECKED (read only, 5 seconds at most each):
     live      Bluesky (one sign-in with the stored app password) and Mastodon (verify_credentials), through injected
               checkers. ok -> healthy; refused -> needs; anything else -> unknown.
     evidence  YouTube, Threads and the mailbox (last_ok_at) and the stores (last_sync_at): their own jobs already talk
               to the service; a success in the last 48 hours with no error after it -> healthy, otherwise unknown.
               Testing these again here would refresh or rewrite tokens, which a read-only check must not do.
   A stored status of needs_reconnect -> needs; disconnected -> off. unknown is never shown as healthy.
   NO CREDENTIAL OR TOKEN is ever returned, logged or stored here: detail is template text only. Injected helpers only:
   this file never requires server.js. */
"use strict";

var TABLE = "connection_health";
var TIMEOUT_MS = 5000;
var RUN_EVERY_MS = 60000;
var EVIDENCE_MS = 48 * 3600000;
var STATUSES = ["healthy", "needs", "off", "unknown"];

var SERVICES = [
  { key: "bluesky", label: "Bluesky", table: "member_social_connections", platform: "bluesky", mode: "live",
    cols: "id, user_id, handle, did, status, app_password_ciphertext, app_password_iv, app_password_auth_tag",
    powers: "Lead Radar replies and your posts on Bluesky.", page: "/agents/social.html", pageName: "the Social Agent page" },
  { key: "mastodon", label: "Mastodon", table: "member_mastodon_connections", mode: "live",
    cols: "id, user_id, instance_host, status, token_ciphertext, token_iv, token_auth_tag",
    powers: "Your posts on Mastodon.", page: "/agents/social.html", pageName: "the Social Agent page" },
  { key: "youtube", label: "YouTube", table: "member_youtube_connections", mode: "evidence", okCol: "last_ok_at",
    cols: "id, user_id, status, last_ok_at, last_error_at",
    powers: "Lead Radar video search and your video uploads.", page: "/agents/social.html", pageName: "the Social Agent page" },
  { key: "threads", label: "Threads", table: "threads_connections", mode: "evidence", okCol: "last_ok_at",
    cols: "id, user_id, status, last_ok_at, last_error_at",
    powers: "Lead Radar on Threads.", page: "/integrations.html", pageName: "Integrations" },
  { key: "email", label: "Your mailbox", table: "member_email_connections", mode: "evidence", okCol: "last_ok_at",
    cols: "id, user_id, status, last_ok_at, last_error_at",
    powers: "Your Mailbox: reading and answering customer email.", page: "/mailbox.html", pageName: "Mailbox" },
  { key: "store", label: "Store", table: "member_store_connections", mode: "evidence", okCol: "last_sync_at", many: true,
    cols: "id, user_id, platform, status, last_sync_at, last_error_at",
    powers: "Your store orders and stock, and the measured revenue on Freedom.", page: "/store-agent.html", pageName: "the Store Agent page" }
];
var STORE_LABELS = { shopify: "Shopify store", woocommerce: "WooCommerce store", etsy: "Etsy shop" };

function serviceOf(key) {
  var base = String(key || "").split(":")[0];
  for (var i = 0; i < SERVICES.length; i++) if (SERVICES[i].key === base) return SERVICES[i];
  return null;
}
function labelOf(key) {
  var parts = String(key || "").split(":");
  if (parts[0] === "store") return STORE_LABELS[parts[1]] || "Store";
  var s = serviceOf(key);
  return s ? s.label : key;
}
/* The exact words for each state. Template text only. */
function detailFor(spec, status, label) {
  if (status === "healthy") return "Powers: " + spec.powers + " Everything is answering normally.";
  if (status === "needs") return "Powers: " + spec.powers + " Its sign-in no longer works. 1. Open " + spec.pageName + ". 2. Connect " + label + " again. 3. Come back and tap Check again.";
  if (status === "off") return "Powers: " + spec.powers + " It is disconnected. Reconnect to turn it back on.";
  return "Powers: " + spec.powers + " BizForce could not check it just now. It is not shown as healthy until a check answers.";
}

function withTimeout(promise, ms) {
  var timer;
  return Promise.race([
    Promise.resolve(promise).finally(function () { clearTimeout(timer); }),
    new Promise(function (resolve) { timer = setTimeout(function () { resolve({ ok: false, kind: "timeout" }); }, ms); })
  ]);
}

/* One stored row -> healthy / needs / off / unknown. */
async function judge(spec, row, o) {
  if (row.status === "disconnected") return "off";
  if (row.status === "needs_reconnect") return "needs";
  if (row.status !== "connected") return "unknown";
  if (spec.mode === "live") {
    var checker = o.checkers && o.checkers[spec.key];
    if (typeof checker !== "function") return "unknown";
    var out;
    try { out = await withTimeout(checker(row), o.timeoutMs || TIMEOUT_MS); } catch (err) { return "unknown"; }
    if (out && out.ok === true) return "healthy";
    if (out && out.kind === "rejected") return "needs";
    return "unknown";
  }
  var okAt = Date.parse(row[spec.okCol]);
  var errAt = Date.parse(row.last_error_at);
  if (!Number.isFinite(okAt) || o.now - okAt > EVIDENCE_MS) return "unknown";
  if (Number.isFinite(errAt) && errAt > okAt) return "unknown";
  return "healthy";
}

/* Every connection the member has, judged. Rows read with credentials stay in memory only. */
async function checkAll(o) {
  var results = [];
  for (var i = 0; i < SERVICES.length; i++) {
    var spec = SERVICES[i];
    var q = o.supabase.from(spec.table).select(spec.cols).eq("user_id", o.userId);
    if (spec.platform) q = q.eq("platform", spec.platform);
    var r = await q.limit(spec.many ? 20 : 1);
    if (r.error) {
      results.push({ service: spec.key, status: "unknown", detail: detailFor(spec, "unknown", spec.label), unread: true });
      continue;
    }
    for (var j = 0; j < (r.data || []).length; j++) {
      var row = r.data[j];
      var key = spec.many ? spec.key + ":" + String(row.platform || "store") + ":" + String(row.id).slice(0, 8) : spec.key;
      var label = labelOf(key);
      var status = await judge(spec, row, o);
      results.push({ service: key, status: status, detail: detailFor(spec, status, label) });
    }
  }
  return results;
}

/* The checked results stored; rows for connections the member no longer has are removed; a change from healthy to
   needs or off is returned in `broke` (the caller writes the alert). */
async function runCheck(o) {
  var now = typeof o.now === "number" ? o.now : Date.now();
  var prev = await o.supabase.from(TABLE).select("service, status").eq("user_id", o.userId).limit(100);
  if (prev.error) throw prev.error;
  var before = {};
  (prev.data || []).forEach(function (p) { before[p.service] = p.status; });
  var results = await checkAll({ supabase: o.supabase, userId: o.userId, now: now, checkers: o.checkers, timeoutMs: o.timeoutMs });
  var stamp = new Date(now).toISOString();
  var keep = results.filter(function (x) { return !x.unread; });
  if (keep.length) {
    var up = await o.supabase.from(TABLE).upsert(keep.map(function (x) {
      return { user_id: o.userId, service: x.service, status: x.status, detail: x.detail, checked_at: stamp };
    }), { onConflict: "user_id,service" });
    if (up.error) throw up.error;
  }
  var gone = Object.keys(before).filter(function (k) { return !results.some(function (x) { return x.service === k; }); });
  if (gone.length) {
    var del = await o.supabase.from(TABLE).delete().eq("user_id", o.userId).in("service", gone);
    if (del.error) throw del.error;
  }
  var broke = keep.filter(function (x) { return before[x.service] === "healthy" && (x.status === "needs" || x.status === "off"); });
  return { results: results.map(shape), broke: broke.map(shape), checked_at: stamp };
}

function shape(x) {
  var spec = serviceOf(x.service) || { powers: "", page: null };
  return { service: x.service, label: labelOf(x.service), status: x.status, detail: x.detail || null, powers: spec.powers,
    page: spec.page, checked_at: x.checked_at || null };
}

/* GET: the stored rows with what each powers. */
async function stored(o) {
  var r = await o.supabase.from(TABLE).select("service, status, detail, checked_at").eq("user_id", o.userId).order("service", { ascending: true }).limit(100);
  if (r.error) throw r.error;
  return (r.data || []).map(shape);
}

/* At most once a minute per member, from the stored checked_at (so it holds across servers). */
async function waitSeconds(o) {
  var r = await o.supabase.from(TABLE).select("checked_at").eq("user_id", o.userId).order("checked_at", { ascending: false }).limit(1);
  if (r.error) throw r.error;
  var last = r.data && r.data[0] ? Date.parse(r.data[0].checked_at) : NaN;
  if (!Number.isFinite(last)) return 0;
  var left = RUN_EVERY_MS - (o.now - last);
  return left > 0 ? Math.ceil(left / 1000) : 0;
}

/* The connection alert's words (Termaximus's voice, no model call) and its dedupe key. */
function alertFor(x, now) {
  var label = labelOf(x.service);
  var body = x.status === "off"
    ? "Your " + label + " connection is off. " + (serviceOf(x.service) || {}).powers + " Reconnect it to turn this back on."
    : "Your " + label + " connection needs you. Its sign-in stopped working, so " + lowerFirst((serviceOf(x.service) || {}).powers || "it") + " waits until it is fixed.";
  return { kind: "connection", body: body, link: "/lessons.html?view=connections", dedupe_key: "connection:" + x.service + ":" + new Date(now).toISOString().slice(0, 10) };
}
function lowerFirst(s) { s = String(s || "").replace(/\.$/, ""); return s.charAt(0).toLowerCase() + s.slice(1); }

module.exports = {
  TABLE: TABLE, TIMEOUT_MS: TIMEOUT_MS, RUN_EVERY_MS: RUN_EVERY_MS, EVIDENCE_MS: EVIDENCE_MS, STATUSES: STATUSES,
  SERVICES: SERVICES, serviceOf: serviceOf, labelOf: labelOf, detailFor: detailFor, judge: judge, checkAll: checkAll,
  runCheck: runCheck, stored: stored, waitSeconds: waitSeconds, alertFor: alertFor, withTimeout: withTimeout
};
