"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLive.js — FL1 (Dec 4 2026): BizForce Live (lib/live.js, the /api/live
   routes, migration 216, scripts/bf-live.js, Moderation's Live tab).

   Runs lib/live.js over the P2-3 in-memory database (scripts/_p23Db.js) with
   live_usage_add answered in memory, and a fake R2 (every DELETE recorded,
   nothing sent). The frontend engines run in jsdom with fake WebCodecs, a
   fake MediaSource, a fake OPFS and a fake clock. Never the real database,
   never R2, never Cloudflare.

     A. the switch: off unless LIVE_ENABLED is exactly "true" and the four R2
        keys are set; off, every route answers 404 and nothing is called
     B. SigV4: AWS's published examples; the links (keys, Content-Type, 2
        minutes, the R2 endpoint, batches of 10 and 60)
     C. the counter: what each link counts, the alert, resting, the stop, the
        month
     D. the host: who may go live, the title, one at a time, begin, the
        heartbeat, ending (pieces deleted, the length and the peak)
     E. watching: who may watch, Live now, the count, the viewing links
     F. the owner: Moderation's Live tab data and End stream
     G. the jobs: lost streams after 45 s, deletes tried again, the
        reconcile without a token
     H. before migration 216: 503 "Live is not ready yet." and the alert
     I. migration 216: paste-safe, RLS, grants, the paired CHECKs
     J. reports: a live stream is reportable
     K. the routes (server.js), the headers, Moderation's tab
     L. the frontend in jsdom: the switch keeps the Coming soon sheet, the
        screens' words, the pieces, the host engine (1-second pieces with a
        key frame first, links, the heartbeat, the replay in OPFS and its
        MP4), the viewer engine (Waiting after two missing pieces), the clip
        engine's box writer copied unedited

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");
const crypto = require("crypto");
const path = require("path");
const { execFileSync } = require("child_process");

const SERVER = "@server.js", LIVE = "@lib/live.js", SAFETY = "@lib/safety.js", M216 = "@supabase/migrations/216_live.sql";
const BFLIVE = "scripts/bf-live.js", HOMEPAGE = "home.html", MOD = "moderation.html", SHRINK = "scripts/bf-video-shrink.js", HEADERS = "_headers", SAFEJS = "scripts/bf-safety.js";
const MUTATIONS = {
  // A
  "switch-any-value": [[LIVE, "  return env.LIVE_ENABLED === \"true\" && R2_KEYS.every(", "  return !!env.LIVE_ENABLED && R2_KEYS.every("]],
  "switch-ignores-keys": [[LIVE, "  return env.LIVE_ENABLED === \"true\" && R2_KEYS.every(function (k) { return typeof env[k] === \"string\" && env[k].trim() !== \"\"; });", "  return env.LIVE_ENABLED === \"true\";"]],
  "off-runs-anyway": [[LIVE, "  if (!enabled(deps.env)) return off();\n  try {", "  try {"]],
  // B
  "sig-wrong-scope": [[LIVE, "  return hmac(hmac(hmac(hmac(\"AWS4\" + secret, date), region), service), \"aws4_request\");", "  return hmac(hmac(hmac(hmac(\"AWS4\" + secret, date), region), service), \"aws4\");"]],
  "sig-query-unsorted": [[LIVE, "  var cq = Object.keys(q).sort().map(", "  var cq = Object.keys(q).map("]],
  "sig-no-rfc3986": [[LIVE, "  return encodeURIComponent(s).replace(/[!'()*]/g,", "  return encodeURIComponent(s).replace(/[]/g,"]],
  "put-content-type-unsigned": [[LIVE, "    headers: method === \"PUT\" ? { \"content-type\": CONTENT_TYPE } : {},", "    headers: {},"]],
  "links-10-minutes": [[LIVE, "const LINK_SECONDS = 120;", "const LINK_SECONDS = 600;"]],
  "key-wrong": [[LIVE, "function keyOf(id, seq) { return \"live/\" + id + \"/\" + (seq === \"init\" ? \"init.mp4\" : seq + \".m4s\"); }", "function keyOf(id, seq) { return id + \"/\" + seq; }"]],
  "upload-batch-30": [[LIVE, "const UPLOAD_BATCH = 10;", "const UPLOAD_BATCH = 30;"]],
  "view-batch-10": [[LIVE, "const VIEW_BATCH = 60;", "const VIEW_BATCH = 10;"]],
  "cached-domain": [[LIVE, "  var ep = deps.endpoint || (\"https://\" + env.R2_ACCOUNT_ID + \".r2.cloudflarestorage.com\");", "  var ep = deps.endpoint || (\"https://live.bizforceai.net\");"]],
  // C
  "view-counts-1": [[LIVE, "const CLASS_B_PER_VIEW_LINK = 1.2;", "const CLASS_B_PER_VIEW_LINK = 1;"]],
  "start-uncounted": [[LIVE, "    var c = await count(deps, UPLOAD_BATCH + 1, 0);\n    if (c.stop) { await endStream(deps, ins.data, \"limit\");", "    var c = { stop: false };\n    if (c.stop) { await endStream(deps, ins.data, \"limit\");"]],
  "keepalive-counts": [[LIVE, "    var c = only ? { stop: false } : await count(deps, UPLOAD_BATCH, 0);", "    var c = await count(deps, UPLOAD_BATCH, 0);"]],
  "no-alert": [[LIVE, "  if ((u.a >= L.alertA || u.b >= L.alertB) && deps.alerts && deps.alerts.raise) {", "  if (false) {"]],
  "rest-at-900k": [[LIVE, "const LIMITS = { alertA: 700000, alertB: 7000000, restA: 800000,", "const LIMITS = { alertA: 700000, alertB: 7000000, restA: 900000,"]],
  "stop-ignores-b": [[LIVE, "  return { a: u.a, b: u.b, stop: u.a >= L.stopA || u.b >= L.stopB };", "  return { a: u.a, b: u.b, stop: u.a >= L.stopA };"]],
  "stop-keeps-stream": [[LIVE, "    if (c.stop) { await endStream(deps, s, \"limit\"); return { status: 200, body: { ended: true, by: \"limit\", urls: {} } }; }\n    var upd", "    if (c.stop) { return { status: 200, body: { ended: true, by: \"limit\", urls: {} } }; }\n    var upd"]],
  "month-local": [[LIVE, "function monthOf(iso) { return String(iso).slice(0, 7) + \"-01\"; }", "function monthOf(iso) { var d = new Date(iso); return d.getFullYear() + \"-\" + String(d.getMonth() + 1).padStart(2, \"0\") + \"-01\"; }"]],
  "resting-until-wrong": [[LIVE, "return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toISOString().slice(0, 10);", "return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 15)).toISOString().slice(0, 10);"]],
  // D
  "free-can-host": [[LIVE, "  if (tier !== \"member\") return fail(403, MESSAGES.membersOnly, { reason: \"members_only\" });\n", ""]],
  "banned-can-host": [[LIVE, "  if (deps.banned && await deps.banned(userId)) return fail(403, MESSAGES.banned, { reason: \"banned\" });\n", ""]],
  "test-can-host": [[LIVE, "  if (!deps.allowTest && deps.isTest && await deps.isTest(userId)) return fail(403, MESSAGES.testAccount, { reason: \"test_account\" });\n", ""]],
  "two-at-once": [[LIVE, "    if ((mine.data || []).length) return fail(409, MESSAGES.already, { reason: \"already_live\", id: mine.data[0].id });\n", ""]],
  // NAMED (Dec 19 2026, LX, migration 227a): the title is at most 32. BEFORE "title-100": [[LIVE, "const TITLE_MAX = 80;", "const TITLE_MAX = 100;"]]
  "title-33": [[LIVE, "const TITLE_MAX = 32;", "const TITLE_MAX = 33;"]],
  "title-adult": [[LIVE, "  if (title && HT.adultText([title])) return { error: MESSAGES.titleAdult, field: \"title\" };", "  if (false) return { error: MESSAGES.titleAdult, field: \"title\" };"]],
  "seq-skip-ahead": [[LIVE, "from < 0 || from > s.next_seq || from > MAX_SEQ", "from < 0 || from > MAX_SEQ"]],
  "not-deleted-on-end": [[LIVE, "  var del = deletePieces(deps, row);\n  if (deps.later) deps.later(del); else await del;\n", ""]],
  "delete-skips-init": [[LIVE, "  var keys = [\"init\"];\n", "  var keys = [];\n"]],
  "delete-marked-on-failure": [[LIVE, "  if (!failed) {\n    var r = await deps.sb.from(\"live_streams\").update({ pieces_deleted_at", "  if (true) {\n    var r = await deps.sb.from(\"live_streams\").update({ pieces_deleted_at"]],
  "host-end-any": [[LIVE, "    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound);\n    var row = s.state === \"live\"", "    if (!s) return fail(404, MESSAGES.notFound);\n    var row = s.state === \"live\""]],
  "peak-not-kept": [[LIVE, "      peak_viewers: Math.max(s.peak_viewers || 0, watching) }).eq(\"id\", id)", "      peak_viewers: s.peak_viewers || 0 }).eq(\"id\", id)"]],
  // E
  "followers-only-open": [[LIVE, "  if (s.audience === \"followers\" && !ctx.following.has(s.host_id)) return false;\n", ""]],
  "blocked-can-watch": [[LIVE, "  if (ctx.blocked.has(s.host_id)) return false;\n", ""]],
  "hidden-can-watch": [[LIVE, "  var hidden = await SF.hiddenAmong(deps.sb, \"live\", [s.id]);\n  return !hidden.has(s.id);", "  return true;"]],
  "muted-listed": [[LIVE, "      if (s.host_id !== ctx.viewer && ctx.muted.has(s.host_id)) continue;\n", ""]],
  "watch-not-counted": [[LIVE, "      var w = await deps.sb.from(\"live_watch\").upsert(", "      var w = { error: null } || await deps.sb.from(\"live_watch\").upsert("]],
  "view-links-ahead": [[LIVE, "if (!/^\\d{1,6}$/.test(String(rawFrom)) || from > elapsed + 5 || from > MAX_SEQ)", "if (!/^\\d{1,6}$/.test(String(rawFrom)) || from > MAX_SEQ)"]],
  "ended-still-links": [[LIVE, "    if (s.state !== \"live\") return { status: 200, body: { ended: true, last: s.last_seq, urls: {} } };\n", ""]],
  // F
  "owner-end-keeps-links": [[LIVE, "    var row = await endStream(deps, s, \"owner\");", "    var row = s;"]],
  "month-hours-wrong": [[LIVE, "var hoursA = Math.max(0, Math.floor((L.stopA - u.a) / 3600))", "var hoursA = Math.max(0, Math.floor((L.stopA - u.a) / 360))"]],
  // G
  "lost-90": [[LIVE, "const LOST_SECONDS = 45;", "const LOST_SECONDS = 90;"]],
  "no-retry": [[LIVE, "  for (var e of (left.data || [])) { await deletePieces(deps, e); out.retried++; }", ""]],
  "reconcile-without-token": [[LIVE, "  if (!env.CLOUDFLARE_ANALYTICS_TOKEN) return { skipped: \"no_token\" };\n", ""]],
  "reconcile-lowers": [[LIVE, "  var addA = Math.max(0, a - u.a), addB = Math.max(0, b - u.b);", "  var addA = a - u.a, addB = b - u.b;"]],
  // H
  "schema-crash": [[LIVE, "    if (missingSchema(err)) {", "    if (false) {"]],
  // I
  "m216-no-rls": [[M216, "ALTER TABLE public.live_usage ENABLE ROW LEVEL SECURITY;\n", ""]],
  "m216-anon-execute": [[M216, "REVOKE EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) FROM PUBLIC, anon, authenticated;", "REVOKE EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) FROM anon;"]],
  "m216-half-ended": [[M216, "OR (state = 'ended' AND ended_at IS NOT NULL AND ended_by IS NOT NULL AND last_seq IS NOT NULL", "OR (state = 'ended' AND ended_at IS NOT NULL"]],
  "m216-ge": [[M216, "CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 80)", "CHECK (title IS NULL OR (char_length(title) >= 1 AND char_length(title) <= 80))"]],
  "m216-no-live-report": [[M216, "    CHECK (object_type IN ('post','comment','profile','listing','campaign','message','review','live'));", "    CHECK (object_type IN ('post','comment','profile','listing','campaign','message','review'));"]],
  "m216-two-live": [[M216, "CREATE UNIQUE INDEX IF NOT EXISTS live_streams_one_live_idx ON public.live_streams (host_id) WHERE state = 'live';\n", ""]],
  // J
  // NAMED (Dec 13 2026, RV): the list now ends with review. BEFORE the anchor ended at \"live\"];
  "live-not-reportable": [[SAFETY, "const REPORTABLE_NOW = [\"post\", \"comment\", \"profile\", \"listing\", \"campaign\", \"message\", \"live\", \"review\"];", "const REPORTABLE_NOW = [\"post\", \"comment\", \"profile\", \"listing\", \"campaign\", \"message\", \"review\"];"]],
  // K
  "admin-unguarded": [[SERVER, "app.post(\"/api/admin/live/:id/end\", requireAuth, requireAdmin, postRoute(", "app.post(\"/api/admin/live/:id/end\", requireAuth, postRoute("]],
  "camera-everywhere": [[HEADERS, "Permissions-Policy: camera=(self), microphone=(self),", "Permissions-Policy: camera=*, microphone=(self),"]],
  "mod-tab-first": [[MOD, "      <button type=\"button\" class=\"tab-btn\" role=\"tab\" data-tab=\"waiting\" aria-selected=\"true\">Waiting</button>\n", "      <button type=\"button\" class=\"tab-btn\" role=\"tab\" data-tab=\"live\" aria-selected=\"false\">Live</button>\n      <button type=\"button\" class=\"tab-btn\" role=\"tab\" data-tab=\"waiting\" aria-selected=\"true\">Waiting</button>\n"]],
  // L
  "off-no-sheet": [[BFLIVE, "      if (r.status === 404 || (!r.ok && r.status !== 503)) { if (window.BFFeed && window.BFFeed.soon) window.BFFeed.soon(\"live\", btn); return \"soon\"; }", "      if (r.status === 404 || (!r.ok && r.status !== 503)) { return \"soon\"; }"]],
  // NAMED (Dec 9 2026, LC): the badge's rule ends with font-family:inherit now (the app's own font). BEFORE the anchor ended "white-space:nowrap}"
  "tag-colour": [[BFLIVE, "background:#E11D48;color:#fff;padding:3px 7px;border-radius:6px;white-space:nowrap;font-family:inherit}", "background:#EF4444;color:#fff;padding:3px 7px;border-radius:6px;white-space:nowrap;font-family:inherit}"]],
  "empty-words": [[BFLIVE, "    empty: \"No one is live right now.\",", "    empty: \"Nobody is live.\","]],
  "no-key-first": [[BFLIVE, "      if (vs.length && vs[0].key) this.emit(this.cut, vs, as, nextKey.ts);", "      if (vs.length) this.emit(this.cut, vs, as, nextKey.ts);"]],
  "piece-2s": [[BFLIVE, "  var PIECE_MS = 1000;", "  var PIECE_MS = 2000;"]],
  "waiting-after-one": [[BFLIVE, "        if (missedInRow >= 2) { V.waiting_shown++;", "        if (missedInRow >= 1) { V.waiting_shown++;"]],
  "replay-in-memory": [[BFLIVE, "      p.samples.forEach(function (s) {\n        var at = self.keep.write(s.data);", "      p.samples.forEach(function (s) {\n        self.mem = (self.mem || []).concat([s.data]); var at = self.keep.write(s.data);"]],
  "replay-uploaded": [[BFLIVE, "    if (navigator.canShare && navigator.share && navigator.canShare({ files: [f] })) {", "    fetch(api() + \"/api/live/replay\", { method: \"POST\", body: f });\n    if (navigator.canShare && navigator.share && navigator.canShare({ files: [f] })) {"]],
  "save-no-limit": [[BFLIVE, "    if ((performance.now() - this.p0) > SAVE_MAX_MS) { this.saved.cut = true; return; }\n", ""]],
  "stco-unshifted": [[BFLIVE, "u32s(t.offsets.map(function (o) { return o + base; }))", "u32s(t.offsets)"]],
  "copy-edited": [[BFLIVE, "  var MATRIX = [].concat(u32(0x10000), u32(0), u32(0), u32(0), u32(0x10000), u32(0), u32(0), u32(0), u32(0x40000000));\n  function runs", "  var MATRIX = [].concat(u32(0x10000), u32(0), u32(0), u32(0), u32(0x10000), u32(0), u32(0), u32(0), u32(0x40000001));\n  function runs"]],
  "mms-remote-playback": [[BFLIVE, "    video.disableRemotePlayback = true;\n    var ms = new MS();", "    var ms = new MS();"]],
  "mms-appends-anyway": [[BFLIVE, "  async function untilStreaming() { var n = 0; while (!streaming && !self.stop && n++ < 100) await wait(50); }", "  async function untilStreaming() { }"]],
  "no-wake-lock": [[BFLIVE, "      wake(true);\n    }).catch(function () { btn.disabled = false; msg.textContent = TEXT.loadErr; });", "    }).catch(function () { btn.disabled = false; msg.textContent = TEXT.loadErr; });"]],
  "no-second-sweep": [[LIVE, "  for (var z of (late.data || [])) { await deletePieces(deps, z); out.swept++; }", "  for (var z of (late.data || [])) { out.swept++; }"]],
  "sweep-too-early": [[LIVE, "  var sweepTo = new Date(Date.parse(nowOf(deps)) - LINK_SECONDS * 1000).toISOString();", "  var sweepTo = nowOf(deps);"]],
  "sweep-host-ended": [[LIVE, ".in(\"ended_by\", [\"owner\", \"limit\", \"lost\"])", ".in(\"ended_by\", [\"owner\", \"limit\", \"lost\", \"host\"])"]],
  "mod-msg-wiped": [[MOD, "loadLive(msg.textContent); }", "loadLive(); }"]],
  "mod-msg-not-shown": [[MOD, "    if (done) { var dm = document.getElementById(\"lvMsg\"); dm.className = \"msg ok\"; dm.textContent = done; }\n", ""]],
  "old-phone-can-host": [[BFLIVE, "    if (typeof VideoEncoder === \"undefined\" || typeof AudioEncoder === \"undefined\"", "    if (typeof VideoEncoder === \"undefined\""]],
  // NAMED (Dec 7 2026, MG-BB): the stream and the saved video are portrait (L15, L16b)
  "stream-landscape": [[BFLIVE, "width: 720, height: 1280, bitrate: 1200000", "width: 1280, height: 720, bitrate: 1200000"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIVE, SAFETY, M216, BFLIVE, HOMEPAGE, MOD, SHRINK, HEADERS, SAFEJS]);
const { check, finish, J, has } = T;
const L = T.libRequire("./lib/live");
const SF = T.libRequire("./lib/safety");

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), FREE = u(2), BAN = u(3), TESTER = u(4), V1 = u(10), V2 = u(11), FOLLOWER = u(12), BLOCKER = u(13), MUTER = u(14), HOST2 = u(20);
const ENV = { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };
const T0 = "2026-12-04T12:00:00.000Z";

function world(opts) {
  opts = opts || {};
  const people = [HOST, FREE, BAN, TESTER, V1, V2, FOLLOWER, BLOCKER, MUTER, HOST2];
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null })),
    profiles: [], follows: [{ follower_id: FOLLOWER, following_id: HOST }],
    member_blocks: [{ blocker_id: BLOCKER, blocked_id: HOST }], member_mutes: [{ muter_id: MUTER, muted_id: HOST }],
    moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [], live_watch: [], live_usage: opts.usage ? [opts.usage] : []
  });
  const W = { db, clock: Date.parse(T0), fetches: [], alerts: [], rpcs: [], later: [] };
  db.client.rpc = async function (name, args) {
    W.rpcs.push({ name, args });
    if (W.rpcFail) return { data: null, error: W.rpcFail };
    if (name !== "live_usage_add") return { data: null, error: { message: "no function" } };
    let row = db.t.live_usage.find(r => r.month === args.p_month);
    if (!row) { row = { month: args.p_month, class_a: 0, class_b: 0 }; db.t.live_usage.push(row); }
    row.class_a = Number(row.class_a) + Math.max(0, args.p_class_a || 0); row.class_b = Number(row.class_b) + Math.max(0, args.p_class_b || 0);
    return { data: [{ class_a: row.class_a, class_b: row.class_b }], error: null };
  };
  W.deps = {
    sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV, opts.env || {}), claims: () => null,
    ownerPublic: async () => true, tierOf: async id => (id === FREE ? "free" : "member"), isTest: async id => id === TESTER, banned: async id => id === BAN,
    alerts: { raise: async (key, info) => { W.alerts.push({ key, info }); return { sent: true }; } },
    fetch: async (url, o) => { W.fetches.push({ url, method: (o && o.method) || "GET" }); return { status: W.deleteStatus || 204, ok: true }; },
    limits: opts.limits
  };
  W.tick = ms => { W.clock += ms; };
  W.stream = id => db.t.live_streams.find(s => s.id === id);
  return W;
}
const usageOf = W => W.db.t.live_usage[0] || { class_a: 0, class_b: 0 };

(async function main() {
  /* ── A ── */
  console.log("\n══ A. the switch ══");
  check("A1. on only when LIVE_ENABLED is exactly \"true\" and all four R2 keys are set",
    L.enabled(ENV) && !L.enabled(Object.assign({}, ENV, { LIVE_ENABLED: "TRUE" })) && !L.enabled(Object.assign({}, ENV, { LIVE_ENABLED: "1" })) && !L.enabled({}) &&
    L.R2_KEYS.every(k => !L.enabled(Object.assign({}, ENV, { [k]: "" })) && !L.enabled(Object.assign({}, ENV, { [k]: undefined }))) && J(L.R2_KEYS) === J(["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_LIVE_BUCKET"]));
  {
    const W = world({ env: { LIVE_ENABLED: "false" } });
    const rs = [await L.liveNow(W.deps, V1), await L.start(W.deps, HOST, { title: "x" }), await L.begin(W.deps, HOST, u(99), {}), await L.heartbeat(W.deps, HOST, u(99), { from: 0 }),
      await L.end(W.deps, HOST, u(99), {}), await L.status(W.deps, V1, u(99)), await L.viewLinks(W.deps, V1, u(99), "0"), await L.adminOverview(W.deps), await L.adminEnd(W.deps, u(99))];
    const lost = await L.lostTick(W.deps), rec = await L.reconcile(W.deps);
    check("A2. off: every route answers 404 \"Live is not switched on\", the jobs skip, and nothing is read, written, counted or sent to R2",
      rs.every(r => r.status === 404 && r.body.error === "Live is not switched on") && lost.skipped === "off" && rec.skipped === "off" &&
      W.db.log.length === 0 && W.rpcs.length === 0 && W.fetches.length === 0, J(rs.map(r => r.status)));
  }

  /* ── B ── */
  console.log("\n══ B. SigV4 and the links ══");
  {
    const url = L.presign({ method: "GET", host: "examplebucket.s3.amazonaws.com", path: "/test.txt", accessKey: "AKIAIOSFODNN7EXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1", service: "s3", amzDate: "20130524T000000Z", expires: 86400 });
    check("B1. AWS's presigned URL example (S3, GET /test.txt, 2013-05-24, 86400 s): signature aeeed9bb...f604d404, and the whole URL",
      url === "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", url);
    const g = L.signParts({ method: "GET", path: "/", query: {}, headers: { host: "example.amazonaws.com", "x-amz-date": "20150830T123600Z" },
      payloadHash: crypto.createHash("sha256").update("").digest("hex"), amzDate: "20150830T123600Z", region: "us-east-1", service: "service", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" });
    check("B2. AWS's SigV4 test suite get-vanilla: signature 5fa00fa3...fbf31", g.signature === "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", g.signature);
    const q = L.signParts({ method: "GET", path: "/", query: { "Param2": "value2", "Param1": "value1" }, headers: { host: "example.amazonaws.com", "x-amz-date": "20150830T123600Z" },
      payloadHash: crypto.createHash("sha256").update("").digest("hex"), amzDate: "20150830T123600Z", region: "us-east-1", service: "service", secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" });
    check("B3. AWS's SigV4 test suite get-vanilla-query-order-key-case: signature b97d918c...6b8d", q.signature === "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500", q.signature);
    check("B4. RFC 3986 encoding: ! ' ( ) * are escaped, a space is %20", L.rfc3986("a b!'()*") === "a%20b%21%27%28%29%2A");
  }
  {
    const W = world();
    const r = await L.start(W.deps, HOST, { title: "Live from the studio", audience: "public" });
    const id = r.body.id, put = r.body.urls[0], init = r.body.urls.init;
    const pu = new URL(put);
    check("B5. start: the init link and 10 upload links (pieces 0 to 9), next_from 10", r.status === 201 && Object.keys(r.body.urls).length === 11 && r.body.urls[9] && !r.body.urls[10] && r.body.next_from === 10, J(Object.keys(r.body.urls)));
    check("B6. a piece's link: the R2 endpoint of the account (path style /<bucket>/live/<id>/<seq>.m4s), never a cached domain; init is live/<id>/init.mp4",
      pu.host === "acct123.r2.cloudflarestorage.com" && pu.pathname === "/bizforce-live/live/" + id + "/0.m4s" && new URL(init).pathname === "/bizforce-live/live/" + id + "/init.mp4", pu.host + pu.pathname);
    check("B7. the upload link signs Content-Type (video/mp4) with the host; region auto, service s3; good for 2 minutes",
      pu.searchParams.get("X-Amz-SignedHeaders") === "content-type;host" && pu.searchParams.get("X-Amz-Expires") === "120" && /\/auto\/s3\/aws4_request$/.test(pu.searchParams.get("X-Amz-Credential")) &&
      pu.searchParams.get("X-Amz-Credential").indexOf("AKIDLIVE/20261204/") === 0 && L.CONTENT_TYPE === "video/mp4", put);
    const ss = L.signParts({ method: "PUT", path: pu.pathname, query: Object.fromEntries([...pu.searchParams].filter(([k]) => k !== "X-Amz-Signature")), headers: { host: pu.host, "content-type": "video/mp4" },
      payloadHash: "UNSIGNED-PAYLOAD", amzDate: pu.searchParams.get("X-Amz-Date"), region: "auto", service: "s3", secret: "secretLIVE" });
    check("B8. the signature verifies (recomputed as R2 does); a different Content-Type would not", ss.signature === pu.searchParams.get("X-Amz-Signature") &&
      L.signParts({ method: "PUT", path: pu.pathname, query: Object.fromEntries([...pu.searchParams].filter(([k]) => k !== "X-Amz-Signature")), headers: { host: pu.host, "content-type": "text/html" },
        payloadHash: "UNSIGNED-PAYLOAD", amzDate: pu.searchParams.get("X-Amz-Date"), region: "auto", service: "s3", secret: "secretLIVE" }).signature !== ss.signature);
    await L.begin(W.deps, HOST, id, { elapsed_ms: 2000 });
    W.tick(5000);
    const s1 = await L.status(W.deps, V1, id);
    const vl = await L.viewLinks(W.deps, V1, id, "0");
    const gu = new URL(vl.body.urls[0]);
    check("B9. viewing links: 60 a batch (0 to 59) and the init's, GET, host only, 2 minutes, the R2 endpoint", vl.status === 200 && Object.keys(vl.body.urls).length === 61 && vl.body.urls[59] && !vl.body.urls[60] &&
      gu.host === "acct123.r2.cloudflarestorage.com" && gu.searchParams.get("X-Amz-SignedHeaders") === "host" && gu.searchParams.get("X-Amz-Expires") === "120" && s1.status === 200, J(Object.keys(vl.body.urls).length));
  }

  /* ── C ── */
  console.log("\n══ C. the counter ══");
  {
    const W = world();
    const r = await L.start(W.deps, HOST, { title: "Counting" });
    const afterStart = J(usageOf(W));
    await L.begin(W.deps, HOST, r.body.id, { elapsed_ms: 0 });
    W.tick(3000);
    await L.heartbeat(W.deps, HOST, r.body.id, {});
    const afterKeep = Number(usageOf(W).class_a);
    await L.heartbeat(W.deps, HOST, r.body.id, { from: 10 });
    const afterHb = Number(usageOf(W).class_a);
    await L.status(W.deps, V1, r.body.id);
    await L.viewLinks(W.deps, V1, r.body.id, "0");
    check("C1. counted as issued: start 11 Class A (init + 10), a keep-alive heartbeat nothing, a batch of 10 upload links 10, a batch of 60 viewing links 73.2 Class B (61 x 1.2), in live_usage_add for the UTC month",
      afterStart === J({ month: "2026-12-01", class_a: 11, class_b: 0 }) && afterKeep === 11 && afterHb === 21 && Math.abs(Number(usageOf(W).class_b) - 73.2) < 1e-9 &&
      W.rpcs.every(x => x.name === "live_usage_add" && x.args.p_month === "2026-12-01"), J({ afterStart, afterKeep, afterHb, b: usageOf(W).class_b }));
    check("C2. the limits: alert 700,000 A or 7,000,000 B; rest 800,000 or 8,000,000; stop 900,000 or 9,000,000", J(L.LIMITS) === J({ alertA: 700000, alertB: 7000000, restA: 800000, restB: 8000000, stopA: 900000, stopB: 9000000 }));
  }
  {
    const W = world({ usage: { month: "2026-12-01", class_a: 699995, class_b: 0 } });
    await L.start(W.deps, HOST, {});
    const W2 = world({ usage: { month: "2026-12-01", class_a: 0, class_b: 6999990 } });
    const s2 = await L.start(W2.deps, HOST, {});
    await L.begin(W2.deps, HOST, s2.body.id, {}); W2.tick(2000);
    await L.viewLinks(W2.deps, V1, s2.body.id, "0");
    check("C3. reaching 700,000 Class A or 7,000,000 Class B raises the ops alert live_usage:<month>", W.alerts.some(a => a.key === "live_usage:2026-12-01") && W2.alerts.some(a => a.key === "live_usage:2026-12-01") &&
      /700,000|800,000/.test(W.alerts[0].info.what), J(W.alerts));
  }
  {
    const W = world({ usage: { month: "2026-12-01", class_a: 800000, class_b: 0 } });
    const r = await L.start(W.deps, HOST, {});
    const now = await L.liveNow(W.deps, V1);
    const Wb = world({ usage: { month: "2026-12-01", class_a: 0, class_b: 8000000 } });
    const rb = await L.start(Wb.deps, HOST, {});
    check("C4. at 800,000 A or 8,000,000 B no new stream starts (423, resting until the 1st of next month, UTC); Live now says resting (LVResting)",
      r.status === 423 && r.body.reason === "resting" && r.body.resting_until === "2027-01-01" && rb.status === 423 && now.body.why_not === "resting" && now.body.can_go_live === false &&
      now.body.resting_until === "2027-01-01" && W.db.t.live_streams.length === 0, J([r.body, now.body.why_not]));
  }
  {
    const W = world({ usage: { month: "2026-12-01", class_a: 799985, class_b: 0 } });
    const r = await L.start(W.deps, HOST, {});
    const id = r.body.id;
    await L.begin(W.deps, HOST, id, {}); W.tick(3000);
    W.db.t.live_usage[0].class_a = 899995;
    const hb = await L.heartbeat(W.deps, HOST, id, { from: 10 });
    check("C5. at 900,000 A no more links: the heartbeat answers ended (limit), the stream ends and its pieces are deleted",
      hb.status === 200 && hb.body.ended === true && hb.body.by === "limit" && J(hb.body.urls) === "{}" && W.stream(id).state === "ended" && W.stream(id).ended_by === "limit" &&
      W.fetches.some(f => f.method === "DELETE"), J(hb.body));
    const W2 = world({ usage: { month: "2026-12-01", class_a: 0, class_b: 0 } });
    const r2 = await L.start(W2.deps, HOST, {});
    await L.begin(W2.deps, HOST, r2.body.id, {}); W2.tick(2000);
    W2.db.t.live_usage[0].class_b = 8999990;
    const vl = await L.viewLinks(W2.deps, V1, r2.body.id, "0");
    check("C6. at 9,000,000 B no more viewing links: ended (limit), the stream ends", vl.body.ended === true && J(vl.body.urls) === "{}" && W2.stream(r2.body.id).ended_by === "limit", J(vl.body));
    const W3 = world();
    const r3 = await L.start(W3.deps, HOST, {});
    W3.db.t.live_usage[0].class_a = 900000;
    const lt = await L.lostTick(W3.deps);
    check("C7. over the stop, the 45-second job ends running streams (limit)", lt.limit === 1 && W3.stream(r3.body.id).ended_by === "limit", J(lt));
  }
  {
    check("C8. the month is the UTC month: 2026-12-31T23:30-08:00 is January's; resting until the 1st of the next month",
      L.monthOf("2027-01-01T07:30:00.000Z") === "2027-01-01" && L.monthOf("2026-12-31T23:59:59.000Z") === "2026-12-01" && L.nextMonthOf("2026-12-15T00:00:00.000Z") === "2027-01-01" &&
      L.nextMonthOf("2027-01-31T23:00:00.000Z") === "2027-02-01");
    const W = world({ usage: { month: "2026-11-01", class_a: 899999, class_b: 0 } });
    const r = await L.start(W.deps, HOST, {});
    check("C9. a new month starts from 0 (last month's row is not read)", r.status === 201 && W.db.t.live_usage.find(x => x.month === "2026-12-01").class_a === 11, J(W.db.t.live_usage));
  }

  /* ── D ── */
  console.log("\n══ D. the host ══");
  {
    const W = world();
    const f = await L.start(W.deps, FREE, {}), b = await L.start(W.deps, BAN, {}), t = await L.start(W.deps, TESTER, {});
    const tAllowed = await L.start(Object.assign({}, W.deps, { allowTest: true }), TESTER, {});
    check("D1. members only (403 members_only), never a banned account (banned), never a test account outside checks (test_account)",
      f.status === 403 && f.body.reason === "members_only" && b.status === 403 && b.body.reason === "banned" && t.status === 403 && t.body.reason === "test_account" && tAllowed.status === 201,
      J([f.body, b.body, t.body]));
    // NAMED (Dec 19 2026, LX, migration 227a): 33 refused and 32 kept. BEFORE "x".repeat(81) refused and "y".repeat(80) kept ("at most 80")
    const long = await L.start(W.deps, HOST, { title: "x".repeat(33) }), adult = await L.start(W.deps, HOST, { title: "Free porn here" }), aud = await L.start(W.deps, HOST, { audience: "friends" });
    const ok80 = await L.start(W.deps, HOST, { title: "y".repeat(32), audience: "followers" });
    const again = await L.start(W.deps, HOST, { title: "Again" });
    check("D2. a title of at most 32 characters, Home's adult-text rule, Everyone or Followers; one stream at a time (409)",
      long.status === 400 && adult.status === 400 && adult.body.error === L.MESSAGES.titleAdult && aud.status === 400 && ok80.status === 201 && again.status === 409 && again.body.reason === "already_live",
      J([long.status, adult.status, aud.status, ok80.status, again.status]));
    const id = ok80.body.id;
    check("D3. the row: live, 1-second pieces, next_seq 10, the title and audience", J([W.stream(id).state, W.stream(id).piece_ms, W.stream(id).next_seq, W.stream(id).audience]) === J(["live", 1000, 10, "followers"]));
    W.tick(1000);
    await L.begin(W.deps, HOST, id, { elapsed_ms: 1500 });
    check("D4. begin: t0 on the server's clock, less the host's elapsed time", W.stream(id).t0 === new Date(Date.parse(T0) + 1000 - 1500).toISOString(), W.stream(id).t0);
    const skip = await L.heartbeat(W.deps, HOST, id, { from: 20 });
    const other = await L.heartbeat(W.deps, V1, id, { from: 10 });
    W.tick(3000);
    const hb = await L.heartbeat(W.deps, HOST, id, { from: 10 });
    check("D5. the heartbeat: links only from what was issued (no skipping ahead), only to the host; 10 more from 10",
      skip.status === 400 && other.status === 404 && hb.status === 200 && Object.keys(hb.body.urls).length === 10 && hb.body.urls[10] && hb.body.next_from === 20 && W.stream(id).next_seq === 20, J([skip.status, other.status, Object.keys(hb.body.urls)]));
    await L.status(W.deps, FOLLOWER, id);
    W.tick(1000);
    await L.heartbeat(W.deps, HOST, id, {});
    check("D6. the peak viewers is kept by the heartbeat", W.stream(id).peak_viewers === 1, W.stream(id).peak_viewers);
    W.tick(40000);
    const notMine = await L.end(W.deps, V1, id, { last: 3 });
    const e = await L.end(W.deps, HOST, id, { last: 15 });
    const dels = W.fetches.filter(x => x.method === "DELETE").map(x => new URL(x.url).pathname);
    check("D7. End live: only the host's; ended by host, its last piece; the length (seconds since t0) and the peak for LVEndHost",
      notMine.status === 404 && e.status === 200 && e.body.ended === true && e.body.by === "host" && e.body.length_s === 46 && e.body.peak_viewers === 1 && W.stream(id).last_seq === 15 && W.stream(id).ended_by === "host",
      J(e.body));
    check("D8. every piece a link was issued for (0 to 19) and the init are deleted from R2 when the stream ends; the row records it",
      dels.length === 21 && dels.indexOf("/bizforce-live/live/" + id + "/init.mp4") !== -1 && dels.indexOf("/bizforce-live/live/" + id + "/19.m4s") !== -1 && !!W.stream(id).pieces_deleted_at, dels.length);
    const after = await L.heartbeat(W.deps, HOST, id, { from: 20 });
    check("D9. after the end the heartbeat gives no links", after.body.ended === true && J(after.body.urls) === "{}");
  }

  /* ── E ── */
  console.log("\n══ E. watching ══");
  {
    const W = world();
    const pub = await L.start(W.deps, HOST, { title: "Open" });
    await L.begin(W.deps, HOST, pub.body.id, {});
    const fo = await L.start(W.deps, HOST2, { title: "Friends", audience: "followers" });
    await L.begin(W.deps, HOST2, fo.body.id, {});
    W.db.t.follows.push({ follower_id: FOLLOWER, following_id: HOST2 });
    W.tick(2000);
    const st = id => L.status(W.deps, V1, id);
    check("E1. a public stream: any signed-in account; a followers-only stream: its host's followers only",
      (await st(pub.body.id)).status === 200 && (await st(fo.body.id)).status === 404 && (await L.status(W.deps, FOLLOWER, fo.body.id)).status === 200);
    check("E2. never across a block, either way", (await L.status(W.deps, BLOCKER, pub.body.id)).status === 404 && (await L.viewLinks(W.deps, BLOCKER, pub.body.id, "0")).status === 404);
    const ln = await L.liveNow(W.deps, MUTER), lv = await L.liveNow(W.deps, V1), lf = await L.liveNow(W.deps, FOLLOWER);
    check("E3. Live now: a muted host left out; followers-only only to followers; the watching count and the host",
      !ln.body.streams.some(s => s.id === pub.body.id) && lv.body.streams.map(s => s.id).join() === pub.body.id && lf.body.streams.length === 2 &&
      lv.body.streams[0].watching === 1 && lv.body.streams[0].host.name === "Member 0" && lv.body.can_go_live === true, J(lv.body.streams));
    W.db.t.moderation_queue.push({ id: u(500), object_type: "live", object_id: pub.body.id, state: "hidden" });
    check("E4. a stream hidden by moderation is not shown or watchable", (await st(pub.body.id)).status === 404 && !(await L.liveNow(W.deps, V2)).body.streams.some(s => s.id === pub.body.id));
    W.db.t.moderation_queue.length = 0;
    await L.status(W.deps, V2, pub.body.id);
    W.tick(31000);
    await L.status(W.deps, V1, pub.body.id);
    const s3 = await L.status(W.deps, V1, pub.body.id);
    check("E5. watching counts viewers seen in the last 30 seconds (the status the viewer reads every 5 s); the host is not counted",
      s3.body.watching === 1 && W.db.t.live_watch.length === 3, J([s3.body.watching, W.db.t.live_watch.length]));
    const ahead = await L.viewLinks(W.deps, V1, pub.body.id, "200"), bad = await L.viewLinks(W.deps, V1, pub.body.id, "-1");
    check("E6. viewing links only up to 5 pieces ahead of now; a bad number is refused", ahead.status === 400 && bad.status === 400);
    check("E7. the status has what the viewer needs: t0 (ms), piece_ms 1000, server_now, the host, following", s3.body.piece_ms === 1000 && typeof s3.body.t0 === "number" && typeof s3.body.server_now === "number" && s3.body.following === false);
    await L.end(W.deps, HOST, pub.body.id, {});
    const ended = await L.viewLinks(W.deps, V1, pub.body.id, "0");
    check("E8. an ended stream gives no viewing links (ended, last)", ended.body.ended === true && J(ended.body.urls) === "{}" && typeof ended.body.last === "number");
    const notYet = await L.start(W.deps, V2, {});
    check("E9. a stream that has not begun (no t0) is not in Live now for others, and gives no viewing links (409)",
      !(await L.liveNow(W.deps, V1)).body.streams.some(s => s.id === notYet.body.id) && (await L.viewLinks(W.deps, V1, notYet.body.id, "0")).status === 409);
  }

  /* ── F ── */
  console.log("\n══ F. the owner ══");
  {
    const W = world({ usage: { month: "2026-12-01", class_a: 123456, class_b: 1234567 } });
    const r = await L.start(W.deps, HOST, { title: "Linework session" });
    await L.begin(W.deps, HOST, r.body.id, {});
    const old = { id: u(700), host_id: HOST2, title: "Fades", audience: "public", state: "ended", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0, next_seq: 10, last_seq: 9,
      ended_at: T0, ended_by: "host", peak_viewers: 3, pieces_deleted_at: T0 };
    W.db.t.live_streams.push(old);
    W.db.t.content_reports.push({ id: u(800), object_type: "live", object_id: old.id, reason: "spam", created_at: T0 });
    W.tick(60000);
    const o = await L.adminOverview(W.deps);
    check("F1. Live now (with End stream), Recent with reports, This month: uploads and views of 900,000 and 9,000,000, and the hours left",
      o.status === 200 && o.body.live.length === 1 && o.body.live[0].title === "Linework session" && o.body.recent.length === 1 && o.body.recent[0].reports === 1 &&
      o.body.month.class_a === 123467 && o.body.month.stop_a === 900000 && o.body.month.stop_b === 9000000 && o.body.month.stream_hours_left === Math.floor((900000 - 123467) / 3600) &&
      o.body.month.viewer_hours_left === Math.floor((9000000 - 1234567) / (1.2 * 3600)), J(o.body.month));
    const e = await L.adminEnd(W.deps, r.body.id);
    const hb = await L.heartbeat(W.deps, HOST, r.body.id, { from: 10 });
    check("F2. the owner's End stream: the next link batch is refused (ended by owner) and the pieces are deleted",
      e.status === 200 && e.body.by === "owner" && hb.body.ended === true && hb.body.by === "owner" && W.fetches.filter(f => f.method === "DELETE").length === 11, J([e.body, hb.body]));
  }

  /* ── G ── */
  console.log("\n══ G. the jobs ══");
  {
    const W = world();
    const a = await L.start(W.deps, HOST, {}), b = await L.start(W.deps, HOST2, {});
    W.tick(30000);
    await L.heartbeat(W.deps, HOST2, b.body.id, {});
    W.tick(16000);
    const t1 = await L.lostTick(W.deps);
    check("G1. a stream with no heartbeat for 45 seconds ends (lost) and its pieces are deleted; one with a recent heartbeat goes on",
      t1.lost === 1 && W.stream(a.body.id).ended_by === "lost" && W.stream(b.body.id).state === "live" && !!W.stream(a.body.id).pieces_deleted_at && L.LOST_SECONDS === 45, J(t1));
    W.deleteStatus = 500;
    await L.end(W.deps, HOST2, b.body.id, {});
    check("G2. a delete R2 refuses leaves pieces_deleted_at empty", W.stream(b.body.id).pieces_deleted_at == null);
    W.deleteStatus = 204;
    const t2 = await L.lostTick(W.deps);
    check("G3. the next run deletes them again and records it", t2.retried === 1 && !!W.stream(b.body.id).pieces_deleted_at, J(t2));
    {
      // NAMED (Dec 5 2026, FL1 STEP 8): the browser run found pieces the host uploaded after the owner's End stream with links it
      // still held; the second sweep deletes them once every link has expired.
      const W4 = world();
      const o = await L.start(W4.deps, HOST, {}), hst = await L.start(W4.deps, HOST2, {});
      await L.adminEnd(W4.deps, o.body.id); await L.end(W4.deps, HOST2, hst.body.id, {});
      const del0 = W4.fetches.filter(f => f.method === "DELETE").length;
      W4.tick(60000);
      const early = await L.lostTick(W4.deps), del1 = W4.fetches.filter(f => f.method === "DELETE").length;
      W4.tick(70000);
      const late = await L.lostTick(W4.deps), dels = W4.fetches.filter(f => f.method === "DELETE").slice(del1);
      check("G3b. the second sweep: before the links expire (60 s) nothing; after (130 s) the owner-ended stream's pieces are deleted again; the host-ended one is not",
        early.swept === 0 && del1 === del0 && late.swept === 1 && dels.length === 11 && dels.every(f => f.url.indexOf("/live/" + o.body.id + "/") !== -1), J([early, late, dels.length]));
    }
    const rc = await L.reconcile(W.deps);
    check("G4. the daily reconcile skips cleanly without CLOUDFLARE_ANALYTICS_TOKEN (no request)", rc.skipped === "no_token" && !W.fetches.some(f => /cloudflare\.com/.test(f.url)), J(rc));
    const W2 = world({ env: { CLOUDFLARE_ANALYTICS_TOKEN: "tok" }, usage: { month: "2026-12-01", class_a: 100, class_b: 5000 } });
    W2.deps.fetch = async (url, o) => { W2.fetches.push({ url, body: o.body }); return { ok: true, status: 200, json: async () => ({ data: { viewer: { accounts: [{ r2OperationsAdaptiveGroups: [
      { sum: { requests: 150 }, dimensions: { actionType: "PutObject" } }, { sum: { requests: 1000 }, dimensions: { actionType: "GetObject" } }, { sum: { requests: 9 }, dimensions: { actionType: "DeleteObject" } }] }] } } }) }; };
    const r2 = await L.reconcile(W2.deps);
    check("G5. with a token: the counter is raised to what Cloudflare measured (Class A 150 > 100) and never lowered (Class B 1,000 < 5,000); deletes are free",
      r2.added_a === 50 && r2.added_b === 0 && Number(usageOf(W2).class_a) === 150 && Number(usageOf(W2).class_b) === 5000 && /api\.cloudflare\.com\/client\/v4\/graphql/.test(W2.fetches[0].url), J(r2));
  }

  /* ── H ── */
  console.log("\n══ H. before migration 216 ══");
  {
    const W = world();
    for (let i = 0; i < 10; i++) {   // memDb refuses once per failOn
      W.db.failOn("live_usage", "select", { code: "PGRST205", message: "Could not find the table 'public.live_usage' in the schema cache" });
      W.db.failOn("live_streams", "select", { code: "PGRST205", message: "Could not find the table 'public.live_streams' in the schema cache" });
    }
    const rs = [await L.liveNow(W.deps, V1), await L.start(W.deps, HOST, {}), await L.status(W.deps, V1, u(5)), await L.adminOverview(W.deps)];
    check("H1. switched on without 216: every route answers 503 \"Live is not ready yet.\" (no crash) and raises the ops alert live_schema",
      rs.every(r => r.status === 503 && r.body.error === "Live is not ready yet.") && W.alerts.some(a => a.key === "live_schema"), J(rs.map(r => r.status)));
    const W2 = world();
    W2.rpcFail = { code: "PGRST202", message: "Could not find the function public.live_usage_add" };
    const r2 = await L.start(W2.deps, HOST, {});
    check("H2. the counter function missing is the same 503", r2.status === 503, r2.status);
    const W3 = world();
    W3.db.failOn("live_streams", "select", { code: "XX000", message: "boom" });
    let threw = false; try { await L.liveNow(W3.deps, V1); } catch (e) { threw = true; }
    check("H3. any other error is not hidden (it reaches the route's error handler)", threw);
  }

  /* ── I ── */
  console.log("\n══ I. migration 216 ══");
  {
    const M = T.FILES[M216] || "";
    const code = M.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
    check("I1. paste-safe: no \"<=\" or \">=\", no DO blocks, no BEGIN or COMMIT", !/<=|>=/.test(M) && !/\bDO\s*\$|\bDO\s+\$\$/i.test(code) && !/^\s*(BEGIN|COMMIT)\s*;/im.test(code));
    const adds = code.match(/ADD CONSTRAINT (\w+)/g) || [];
    check("I2. every CHECK is dropped IF EXISTS before it is added, in the same ALTER TABLE", adds.length >= 9 && adds.every(a => { const n = a.split(" ")[2]; return code.indexOf("DROP CONSTRAINT IF EXISTS " + n + ",\n  ADD CONSTRAINT " + n) !== -1; }), adds.length);
    check("I3. IF NOT EXISTS on every table and index", (code.match(/CREATE TABLE /g) || []).length === 3 && (code.match(/CREATE TABLE IF NOT EXISTS/g) || []).length === 3 &&
      (code.match(/CREATE (UNIQUE )?INDEX /g) || []).length === (code.match(/CREATE (UNIQUE )?INDEX IF NOT EXISTS/g) || []).length);
    check("I4. RLS on and no grants on live_streams, live_watch and live_usage", ["live_streams", "live_watch", "live_usage"].every(t => code.indexOf("ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY;") !== -1 &&
      code.indexOf("REVOKE ALL ON TABLE public." + t + " FROM PUBLIC, anon, authenticated;") !== -1) && !/GRANT [^;]* ON TABLE/.test(code));
    check("I5. live_usage_add: CREATE OR REPLACE, SECURITY DEFINER, search_path set, EXECUTE for service_role only, one atomic upsert",
      /CREATE OR REPLACE FUNCTION public\.live_usage_add\(p_month date, p_class_a numeric, p_class_b numeric\)/.test(code) && /SECURITY DEFINER\n SET search_path TO 'public'/.test(code) &&
      code.indexOf("REVOKE EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) FROM PUBLIC, anon, authenticated;") !== -1 &&
      code.indexOf("GRANT EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) TO service_role;") !== -1 && /ON CONFLICT \(month\) DO UPDATE/.test(code));
    check("I6. paired columns with IS NOT NULL: an ended stream has ended_at, ended_by and last_seq together; a live one none of them",
      code.indexOf("(state = 'live' AND ended_at IS NULL AND ended_by IS NULL AND last_seq IS NULL AND pieces_deleted_at IS NULL)") !== -1 &&
      code.indexOf("OR (state = 'ended' AND ended_at IS NOT NULL AND ended_by IS NOT NULL AND last_seq IS NOT NULL") !== -1 && code.indexOf("ended_by IN ('host','owner','lost','limit')") !== -1);
    check("I7. one live stream per host (a unique index on host_id where live); 1-second pieces only; a title of 1 to 80 characters",
      code.indexOf("CREATE UNIQUE INDEX IF NOT EXISTS live_streams_one_live_idx ON public.live_streams (host_id) WHERE state = 'live';") !== -1 && code.indexOf("CHECK (piece_ms = 1000)") !== -1 &&
      code.indexOf("CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 80)") !== -1);
    check("I8. content_reports: 'live' added to the object types (the old list kept)", code.indexOf("CHECK (object_type IN ('post','comment','profile','listing','campaign','message','review','live'))") !== -1);
    const parts = M.match(/-- ── 216[a-z] ──/g) || [];
    check("I9. the parts 216a to 216e in order; the last is read-only, one result with UNION ALL", J(parts.map(p => p.slice(6, 10))) === J(["216a", "216b", "216c", "216d", "216e"]) &&
      (() => { const last = M.slice(M.indexOf("-- ── 216e ──")); return !/\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP|GRANT|REVOKE)\b/.test(last.split("\n").filter(l => !/^\s*--/.test(l)).join("\n").replace(/'[^']*'/g, "''")) && (last.match(/UNION ALL/g) || []).length >= 15; })());
    // NAMED (Dec 6 2026, MG-A): 217 (Live comments) now follows 216; BEFORE the newest had to be 216
    // NAMED (Dec 11 2026, SCM-2, migration 218): 218_scm_listing_counts.sql (Market listings' like_count and save_count, kept by triggers) is allowed too and is the highest. BEFORE 217 was the highest.
    // NAMED (Dec 11 2026, AU, migration 219): 219_au_audience.sql (member_leads for BizForce members, audience_drafts, user_preferences au_hint_seen_at and accept_messages, messages indexes, au_audience) is allowed too and is the highest. BEFORE 218 was the highest.
    // NAMED (Dec 14 2026, MGC, migrations 223 and 224): 223_mgc_live_guests.sql (live_guests, guest_layout, live_guest_seat) and 224_mgc_live_guest_failures.sql (live_guest_failures) are allowed too; 224 is the highest. BEFORE 222 was the highest.
    // NAMED (Dec 16 2026, LDV, migration 225): 225_ldv_live_layouts.sql (live_streams.guest_layout's rule widened to the 8 guest layouts) is allowed too; 225 is the highest. BEFORE 224 was the highest.
    check("I10. the migration is 216, after 215, and only 217 (MG-A) follows it", /216_live\.sql$/.test(M216) && require("fs").readdirSync(path.join(__dirname, "..", "supabase", "migrations")).filter(f => /^\d{3}_.*\.sql$/.test(f)).map(f => +f.slice(0, 3)).sort((a, b) => b - a)[0] === 245 /* MUSIC 2026-12-31: migration 245. BEFORE: 244 */ /* GIFT 2026-12-28: migration 244. BEFORE: 243 */ /* LANG 2026-12-26: migration 243. BEFORE: 242 */ /* SL 2026-12-26: migration 242. BEFORE: 241 */ /* POL 2026-12-25: migration 241. BEFORE: 240 */ /* SNHF 2026-12-25: migration 240. BEFORE: 239 */ /* SD 2026-12-24: migration 239 (233 stays reserved for SNH). BEFORE: 238 */ /* FW 2026-12-23: migration 238 (233 stays reserved for SNH). BEFORE: 237 */ /* SC 2026-12-23: migration 237 (233 stays reserved for SNH). BEFORE: 236 */ /* CMD 2026-12-22: migration 236 (233 stays reserved for SNH). BEFORE: 235 */ /* SB 2026-12-21: migration 235 (233 stays reserved for SNH). BEFORE: 234 */ /* SA 2026-12-21: migration 234 (233 is reserved for SNH). BEFORE: 232 */ /* PIFX 2026-12-21: migration 232. BEFORE: 231 */ /* PIDB 2026-12-20: migration 231. BEFORE: 230 */ /* PID 2026-12-20: migration 230. BEFORE: 229 */ /* TM 2026-12-20: migration 229. BEFORE: 228 */ /* TF 2026-12-20: migration 228. BEFORE: 227 */ /* NAMED (Dec 19 2026, LX, migration 227_live_extras.sql): BEFORE 225 */ /* NAMED (Dec 16 2026, LDV): BEFORE 224 */ /* NAMED (Dec 14 2026, MGC): BEFORE 222 */ /* NAMED (Dec 13 2026, RV, migration 222): BEFORE 221 */ /* NAMED (Dec 12 2026, MS, migration 221): BEFORE 220 */ /* NAMED (Dec 12 2026, LG, migration 220): BEFORE 219 */ /* NAMED (Dec 11 2026, AU): BEFORE 218 */ /* NAMED (Dec 11 2026, SCM-2): BEFORE 217 */);
  }

  /* ── J ── */
  console.log("\n══ J. reports ══");
  {
    check("J1. a live stream can be reported (object type live) and named (\"live\")", SF.REPORTABLE_NOW.indexOf("live") !== -1 && SF.OBJECT_TYPES.indexOf("live") !== -1 && SF.validateReport({ object_type: "live", object_id: u(5), reason: "spam" }).object_type === "live");
    const db = memDb({ live_streams: [{ id: u(5), host_id: HOST, title: "Studio", state: "ended" }], content_reports: [], moderation_queue: [], notifications: [] });
    const r = await SF.fileReport(db.client, V1, { object_type: "live", object_id: u(5), reason: "spam" }, T0);
    const own = await SF.fileReport(db.client, HOST, { object_type: "live", object_id: u(5), reason: "spam" }, T0);
    check("J2. the report is filed against the host (content_reports and the queue); the host cannot report their own", r.status === 201 && db.t.content_reports[0].owner_id === HOST &&
      db.t.content_reports[0].object_type === "live" && db.t.moderation_queue[0].object_type === "live" && own.status === 400, J([r.status, own.status]));
  }

  /* ── K ── */
  console.log("\n══ K. the routes, the headers, Moderation ══");
  {
    const S = T.FILES[SERVER];
    const routes = [["get", "/api/live", "liveNow(liveDeps(), req.user.id)"], ["post", "/api/live/start", "start(liveDeps(), req.user.id, req.body)"],
      ["post", "/api/live/:id/begin", "begin(liveDeps(), req.user.id, req.params.id, req.body)"], ["post", "/api/live/:id/heartbeat", "heartbeat(liveDeps(), req.user.id, req.params.id, req.body)"],
      ["post", "/api/live/:id/end", "end(liveDeps(), req.user.id, req.params.id, req.body)"], ["get", "/api/live/:id", "status(liveDeps(), req.user.id, req.params.id)"],
      ["get", "/api/live/:id/links", "viewLinks(liveDeps(), req.user.id, req.params.id, req.query.from)"]];
    check("K1. the seven /api/live routes, each signed in (requireAuth) and through lib/live.js", routes.every(([m, p, c]) => has(S, "app." + m + "(\"" + p + "\", requireAuth, postRoute(function (req) { return require(\"./lib/live\")." + c + "; }));")));
    check("K2. the owner's two routes: signed in and admin", has(S, "app.get(\"/api/admin/live\", requireAuth, requireAdmin, postRoute(function () { return require(\"./lib/live\").adminOverview(liveDeps()); }));") &&
      has(S, "app.post(\"/api/admin/live/:id/end\", requireAuth, requireAdmin, postRoute(function (req) { return require(\"./lib/live\").adminEnd(liveDeps(), req.params.id); }));"));
    check("K3. the jobs only while Live is on: the 45-second lost-stream job and the reconcile once a UTC day",
      has(S, "  if (require(\"./lib/live\").enabled(process.env)) {\n    let liveReconciledDay = null;") && has(S, "}, require(\"./lib/live\").LOST_SECONDS * 1000));") && has(S, "if (liveReconciledDay !== day) {"));
    check("K4. no new dependency: lib/live.js requires only Node's crypto and BizForce's own files", (T.FILES[LIVE].match(/require\("([^"]+)"\)/g) || []).every(r => /require\("(crypto|\.\/[a-zA-Z]+)"\)/.test(r)));
    const HD = T.FILES[HEADERS];
    check("K5. the camera and microphone for this site only; R2 in connect-src and media-src (report-only)", has(HD, "Permissions-Policy: camera=(self), microphone=(self), geolocation=(self), payment=(), usb=(), serial=(), hid=()") &&
      /connect-src [^;]*https:\/\/\*\.r2\.cloudflarestorage\.com;/.test(HD) && /media-src [^;]*https:\/\/\*\.r2\.cloudflarestorage\.com;/.test(HD));
    const MD = T.FILES[MOD];
    check("K6. Moderation's Live tab after the existing tabs, which do not move", has(MD, "data-tab=\"disputes\" aria-selected=\"false\">Disputes</button><!-- NAMED (Nov 29 2026, CB3): order disputes -->\n      <button type=\"button\" class=\"tab-btn\" role=\"tab\" data-tab=\"decided\" aria-selected=\"false\">Decided</button>\n      <button type=\"button\" class=\"tab-btn\" role=\"tab\" data-tab=\"live\" aria-selected=\"false\">Live</button>"));
    check("K6b. one Live tab, and Waiting is still the first tab", (MD.match(/data-tab="live"/g) || []).length === 1 &&
      MD.indexOf("data-tab=\"waiting\"") < MD.indexOf("data-tab=\"reports\"") && MD.indexOf("data-tab=\"waiting\"") === MD.indexOf("data-tab="));
    check("K7. the tab's words (LVMod) and End stream in #7F1D1D and #FCA5A5; the red LIVE tag", has(MD, "Live now</p>") && has(MD, "Recent, with reports</p>") && has(MD, "This month</p>") &&
      has(MD, "'\">End stream</button></article>'") && has(MD, ".lv-end{min-height:36px;padding:0 12px;border-radius:12px;border:1px solid #7F1D1D;background:transparent;color:#FCA5A5;") &&
      has(MD, "background:#E11D48;color:#fff;padding:3px 7px;border-radius:6px") && has(MD, "call(\"POST\", \"/api/admin/live/\" + encodeURIComponent(b.getAttribute(\"data-lvend\")) + \"/end\")"));
    // NAMED (Dec 5 2026, FL1 STEP 8): the browser run found the owner's message wiped by the redraw; it is now written after it
    check("K7b. after End stream the owner keeps seeing \"The stream has ended and its pieces are deleted.\" (written again after the list is redrawn)",
      has(MD, "loadLive(msg.textContent); }") && has(MD, "    area.innerHTML = html;\n    if (done) { var dm = document.getElementById(\"lvMsg\"); dm.className = \"msg ok\"; dm.textContent = done; }\n"));
  }

  /* ── L ── */
  console.log("\n══ L. the frontend ══");
  await frontend();
  finish();
})().catch(e => { console.log("    FAIL  the check ran to the end  [" + (e && e.stack || e) + "]"); process.exit(1); });

/* ══ the frontend in jsdom ══ */
async function frontend() {
  const { JSDOM, VirtualConsole } = require("jsdom");
  const B = T.FILES[BFLIVE], HP = T.FILES[HOMEPAGE];
  check("L1. Home's Live button opens BFLive (the switch decides); the script is loaded", has(HP, "document.getElementById(\"feedLive\").addEventListener(\"click\", function () { if (window.BFLive) window.BFLive.open(this); else window.BFFeed.soon(\"live\", this); });") &&
    has(HP, "<script src=\"/scripts/bf-live.js\"></script>"));
  // the box writer: a copy of the clip engine's lines, unedited; and the clip engine unchanged
  const shrink = T.FILES[SHRINK];
  const from = shrink.indexOf("  function u8(n) { return [n & 255]; }"), to = shrink.indexOf("  /* tracks: [{ kind:");
  const copy = shrink.slice(from, to);
  check("L2. the MP4 box writer is a copy of bf-video-shrink.js (u8 .. esds), unedited", copy.length > 2000 && has(B, copy), copy.length);
  let headShrink = null;
  try { headShrink = execFileSync("git", ["-C", path.join(__dirname, "..", "..", "BizForce-fronyend"), "show", "6fb8733:scripts/bf-video-shrink.js"], { encoding: "utf8" }).replace(/\r\n/g, "\n"); } catch (e) { headShrink = null; }
  check("L3. the clip engine (bf-video-shrink.js) is byte for byte as at 6fb8733", headShrink !== null && headShrink === shrink);

  function dom(fetcher, extra) {
    const vc = new VirtualConsole();
    const errors = [];
    vc.on("jsdomError", e => errors.push(e.message));
    const d = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"feedLive\">Live</button></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
    const w = d.window;
    w.localStorage.setItem("bf_token", "t");
    w.API_URL = "https://api.test";
    w.soonCalls = [];
    w.BFFeed = { soon: (k, from) => w.soonCalls.push([k, from && from.id]) };
    w.fetch = (url, o) => { const p = Promise.resolve(fetcher(String(url), o || {})).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, arrayBuffer: async () => a.bytes })); p.catch(() => {}); return p; };
    if (extra) extra(w);
    w.eval(B);
    return { d, w, errors };
  }
  const tick = () => new Promise(r => setImmediate(r));   // not setTimeout: about 15 ms each on Windows
  async function settle(n) { for (let i = 0; i < (n || 6); i++) await tick(); }

  {
    const calls = [];
    const { w } = dom((url, o) => { calls.push([o.method || "GET", url]); return { status: 404, body: { error: "Live is not switched on" } }; });
    const r = await w.BFLive.open(w.document.getElementById("feedLive"));
    check("L4. switch off: the server's 404 opens today's Coming soon sheet exactly (BFFeed.soon(\"live\", the button)); no Live screen",
      r === "soon" && J(w.soonCalls) === J([["live", "feedLive"]]) && (!w.document.getElementById("bflv") || w.document.getElementById("bflv").hidden) && J(calls) === J([["GET", "https://api.test/api/live"]]), J(w.soonCalls));
  }
  {
    const { w } = dom(() => ({ status: 200, body: { on: true, streams: [], can_go_live: true, why_not: null } }));
    await w.BFLive.open(w.document.getElementById("feedLive"));
    const root = w.document.getElementById("bflv");
    check("L5. switch on, nobody live: Live now with Go live and LVEmpty's words", root && !root.hidden && /Live now/.test(root.textContent) && /No one is live right now\./.test(root.textContent) &&
      /When members go live, they show here\./.test(root.textContent) && !!root.querySelector("[data-lv=golive]") && w.soonCalls.length === 0, root && root.textContent);
    await w.BFLive.goLive();
    const sheet = w.document.querySelector(".bflv-sheet");
    check("L6. a phone that cannot encode AAC (no AudioEncoder: before iOS 26): LVOldPhone's words and Close", sheet && /Going live needs iOS 26 or later\. You can still watch\./.test(sheet.textContent) && /Close/.test(sheet.textContent), sheet && sheet.textContent);
  }
  {
    // H.264 encoding and frames but no AudioEncoder; then an AudioEncoder without AAC: both are the old phone
    const fakes = (aac, noAudioEncoder) => w => {
      w.VideoEncoder = { isConfigSupported: async () => ({ supported: true }) }; w.VideoFrame = function () {}; w.AudioData = function () {};
      if (!noAudioEncoder) w.AudioEncoder = { isConfigSupported: async () => ({ supported: aac }) };
      Object.defineProperty(w.navigator, "mediaDevices", { value: { getUserMedia: async () => ({}) }, configurable: true });
    };
    const r = [];
    for (const [aac, none] of [[false, true], [false, false]]) {
      const { w } = dom(() => ({ status: 200, body: { on: true, streams: [], can_go_live: true, why_not: null } }), fakes(aac, none));
      await w.BFLive.open(w.document.getElementById("feedLive"));
      let out; try { out = await w.BFLive.goLive(); } catch (e) { out = "threw " + e.message; }
      const sh = w.document.querySelector(".bflv-sheet");
      r.push(out === "old" && sh && /Going live needs iOS 26 or later/.test(sh.textContent));
    }
    check("L6b. H.264 but no AudioEncoder, or an AudioEncoder without AAC: LVOldPhone", r.every(Boolean), J(r));
  }
  {
    const started = new Date(Date.now() - 12 * 60000).toISOString();
    const { w } = dom(() => ({ status: 200, body: { on: true, can_go_live: true, why_not: null, streams: [{ id: u(5), title: "Reading from Quantum Jumping, chapter 3", watching: 18, started_at: started, host: { id: HOST, name: "Black Sun Circle" } }] } }));
    await w.BFLive.open(w.document.getElementById("feedLive"));
    const row = w.document.querySelector("[data-lvwatch]");
    const tag = row && row.querySelector(".bflv-tag");
    // NAMED (Dec 19 2026, LX): Live now is the LIVE grid's tile (cover or profile photo, the LIVE tag, "18 watching", the title, the host).
    // BEFORE the row's "avatar, name, the LIVE tag, the title, \"18 watching · started 12 min ago\"" (/18 watching · started 12 min ago/)
    check("L7. Live now's tile (LVNow, LX): the host, the LIVE tag, the title and \"18 watching\"", row && row.classList.contains("bflv-tile") && /Black Sun Circle/.test(row.textContent) && tag && tag.textContent === "LIVE" &&
      /Reading from Quantum Jumping, chapter 3/.test(row.textContent) && /18 watching/.test(row.textContent), row && row.textContent);
    check("L8. the red LIVE tag: #E11D48, white, 800 11px, letter-spacing 1px, radius 6px; End live and End stream #7F1D1D border, #FCA5A5 text",
      has(B, ".bflv-tag{display:inline-block;font:800 11px/1.2 Inter,sans-serif;letter-spacing:1px;background:#E11D48;color:#fff;padding:3px 7px;border-radius:6px;") &&
      has(B, ".bflv-end{height:36px;padding:0 14px;border-radius:18px;border:1px solid #7F1D1D;background:rgba(0,0,0,.55);color:#FCA5A5;"));
  }
  {
    const { w } = dom(() => ({ status: 200, body: { on: true, can_go_live: false, why_not: "resting", resting_until: "2027-01-01", streams: [] } }));
    await w.BFLive.open(w.document.getElementById("feedLive"));
    const root = w.document.getElementById("bflv");
    check("L9. resting (LVResting): \"Live is resting until 1 January.\", \"It comes back by itself at the start of the month.\", no Go live",
      /Live is resting until 1 January\./.test(root.textContent) && /It comes back by itself at the start of the month\./.test(root.textContent) && !root.querySelector("[data-lv=golive]"), root.textContent);
  }
  const TX = (() => { const { w } = dom(() => ({ status: 404 })); return w.BFLive.TEXT; })();
  check("L10. the boards' words: LVHost, LVWatch, LVWaiting, LVEndHost, LVEndViewer, LVGoLive",
    TX.keepOpen === "Keep BizForce open while you are live." && TX.tapSound === "Tap for sound" && TX.waiting("Black Sun Circle") === "Waiting for Black Sun Circle" &&
    TX.endedHost === "Your live has ended" && TX.save === "Save to my phone" && TX.saveNote === "Your replay is saved only on your phone. BizForce keeps nothing." && TX.done === "Done" &&
    TX.endedViewer("Black Sun Circle") === "Black Sun Circle's live has ended" && TX.follow === "Follow" && TX.backToNow === "Back to Live now" && TX.titlePh === "Title, for example: Live from the studio" &&
    TX.who === "Who can watch" && TX.everyone === "Everyone" && TX.followers === "Followers" && TX.switchCam === "Switch camera" && TX.endLive === "End live");

  /* the pieces and the host engine, with fake WebCodecs and a fake OPFS */
  function boxes(buf, start, end) {
    const out = []; let at = start || 0; const stop = end === undefined ? buf.length : end;
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    while (at + 8 <= stop) { const size = dv.getUint32(at), type = String.fromCharCode(buf[at + 4], buf[at + 5], buf[at + 6], buf[at + 7]); out.push({ type, at, size }); if (size < 8) break; at += size; }
    return out;
  }
  function find(buf, pathTypes) {
    let lvl = boxes(buf), b = null;
    for (const t of pathTypes) { b = lvl.find(x => x.type === t); if (!b) return null; const hdr = ["stsd"].indexOf(t) !== -1 ? 16 : 8; lvl = boxes(buf, b.at + hdr, b.at + b.size); }
    return b;
  }
  const OPFS = {};
  function fakeOpfs(w) {
    const dir = {
      keys: async function* () { for (const k of Object.keys(OPFS)) yield k; },
      removeEntry: async k => { delete OPFS[k]; },
      getFileHandle: async (name) => {
        OPFS[name] = OPFS[name] || new Uint8Array(0);
        return {
          createWritable: async () => ({ write: async ({ position, data }) => { const need = position + data.length; if (OPFS[name].length < need) { const n = new Uint8Array(need); n.set(OPFS[name]); OPFS[name] = n; } OPFS[name].set(data, position); }, close: async () => {} }),
          getFile: async () => new w.File([OPFS[name]], name)
        };
      }
    };
    Object.defineProperty(w.navigator, "storage", { value: { getDirectory: async () => dir }, configurable: true });
    // fake WebCodecs and audio: the check feeds the encoders' output by hand
    class Enc { constructor(o) { this.o = o; this.state = "unconfigured"; this.encodeQueueSize = 0; } configure() { this.state = "configured"; } encode() {} async flush() {} close() { this.state = "closed"; } }
    w.VideoEncoder = Enc; w.AudioEncoder = Enc;
    w.AudioContext = class { constructor() { this.sampleRate = 48000; this.state = "running"; this.destination = {}; }
      createScriptProcessor() { return { connect() {}, disconnect() {} }; } createGain() { return { gain: {}, connect() {} }; } createMediaStreamSource() { return { connect() {}, disconnect() {} }; } close() {} };
  }
  {
    OPFS["bf-live-old.raw"] = new Uint8Array(5);
    const puts = [], hbs = [], begins = [], all = [];
    const { w } = dom((url, o) => {
      all.push((o.method || "GET") + " " + url);
      if (/\/api\/live\/start$/.test(url)) { const urls = { init: "https://r2.test/init" }; for (let k = 0; k < 10; k++) urls[k] = "https://r2.test/p" + k; return { status: 201, body: { id: u(77), urls, next_from: 10 } }; }
      if (/\/heartbeat$/.test(url)) { const b = JSON.parse(o.body); hbs.push(b); const urls = {}; if (b.from !== undefined) for (let k = b.from; k < b.from + 10; k++) urls[k] = "https://r2.test/p" + k; return { status: 200, body: { urls, next_from: b.from !== undefined ? b.from + 10 : 10, watching: 2 } }; }
      if (/\/begin$/.test(url)) { begins.push(JSON.parse(o.body)); return { status: 200, body: { ok: true } }; }
      if (/\/end$/.test(url)) return { status: 200, body: { ended: true, by: "host", length_s: 25, peak_viewers: 2 } };
      if (/^https:\/\/r2\.test\//.test(url)) { puts.push({ url, type: o.headers && o.headers["Content-Type"], bytes: o.body }); return { status: 200 }; }
      return { status: 404 };
    }, fakeOpfs);
    const host = new w.BFLive.Host({});
    const r = await host.start("Studio", "public");
    await settle();
    check("L11. a replay left from an earlier stream is removed from OPFS when a new one starts", r.ok && !OPFS["bf-live-old.raw"] && ("bf-live-" + u(77) + ".raw") in OPFS, J(Object.keys(OPFS)));
    // drive the cutter by hand: 25 seconds of 30 fps video (a key frame at each second) and AAC frames
    host.live = true; host.stopping = false; host.avcC = new Uint8Array([1, 66, 0, 31, 255, 225, 0, 4, 103, 66, 0, 31, 1, 0, 4, 104, 206, 60, 128]); host.asc = new Uint8Array([0x11, 0x88]); host.rate = 48000;
    host.p0 = w.performance.now();
    clearInterval(host.timer); clearInterval(host.hb);
    const vid = [], aud = [];
    for (let f = 0; f < 25 * 30; f++) { const ts = Math.round(f * 1e6 / 30); vid.push({ ts, key: f % 30 === 0, data: new Uint8Array([f & 255, (f >> 8) & 255, 7, 7, 7]) }); }
    for (let a = 0; a * 1024 * 1e6 / 48000 < 25.2e6; a++) aud.push({ ts: Math.round(a * 1024 * 1e6 / 48000), data: new Uint8Array([9, a & 255]) });
    let vi = 0, ai = 0;
    for (let t = 0; t < 25e6; t += 100000) {
      while (vi < vid.length && vid[vi].ts < t) host.vq.push(vid[vi++]);
      while (ai < aud.length && aud[ai].ts < t) host.aq.push(aud[ai++]);
      host.tryCut();
      await settle(2);
    }
    while (vi < vid.length) host.vq.push(vid[vi++]); while (ai < aud.length) host.aq.push(aud[ai++]);
    host.vq.push({ ts: 25e6, key: true, data: new Uint8Array([1]) }); host.aq.push({ ts: 25.3e6, data: new Uint8Array([1]) });
    host.tryCut();
    await settle(20);
    const pieceKs = puts.filter(p => /\/p\d+$/.test(p.url)).map(p => +p.url.split("/p")[1]).sort((a, b) => a - b);
    check("L12. 25 one-second pieces, 0 to 24, each PUT to its own link with Content-Type video/mp4; the init first, then begin with the elapsed time",
      J(pieceKs) === J(Array.from({ length: 25 }, (x, i) => i)) && puts[0].url === "https://r2.test/init" && puts.every(p => p.type === "video/mp4") && begins.length === 1 && typeof begins[0].elapsed_ms === "number", J(pieceKs));
    check("L13. upload links asked 10 at a time, only when fewer than 6 are left (from 10, 20)", hbs.filter(b => b.from !== undefined).map(b => b.from).join() === "10,20", J(hbs));
    const p3 = puts.find(p => p.url === "https://r2.test/p3").bytes;
    const moof = boxes(p3)[0], mdat = boxes(p3)[1];
    const trun = find(p3, ["moof", "traf", "trun"]);
    const dv = new DataView(p3.buffer, p3.byteOffset);
    const count = dv.getUint32(trun.at + 12), firstFlags = dv.getUint32(trun.at + 20 + 8), secondFlags = dv.getUint32(trun.at + 20 + 12 + 8);
    const tfdt = find(p3, ["moof", "traf", "tfdt"]);
    const base = dv.getUint32(tfdt.at + 16);
    check("L14. a piece is moof + mdat: 30 video samples, the first a key frame (sync), the rest not; its time starts at its second (tfdt 270000 at 90 kHz)",
      moof.type === "moof" && mdat.type === "mdat" && count === 30 && firstFlags === 0x02000000 && secondFlags === 0x01010000 && base === 270000 && mdat.at + mdat.size === p3.length, J({ count, firstFlags, base }));
    const init = puts[0].bytes;
    const trex = boxes(init, find(init, ["moov", "mvex"]).at + 8, find(init, ["moov", "mvex"]).at + find(init, ["moov", "mvex"]).size).filter(b => b.type === "trex").length;
    // NAMED (Dec 7 2026, MG-BB): the avc1 size is read (720 x 1280, portrait). BEFORE the label said 1280x720 and the size was not read.
    const avcSize = bs => { const a = find(bs, ["moov", "trak", "mdia", "minf", "stbl", "stsd", "avc1"]); if (!a) return null; const d = new DataView(bs.buffer, bs.byteOffset); return [d.getUint16(a.at + 32), d.getUint16(a.at + 34)]; };
    check("L15. the init piece: ftyp and moov with a portrait avc1 track (720x1280) and an mp4a track, and mvex (fragmented)", boxes(init).map(b => b.type).join() === "ftyp,moov" && trex === 2 &&
      J(avcSize(init)) === J([720, 1280]), J([boxes(init).map(b => b.type).join(), avcSize(init)]));
    // the replay
    const r2 = await host.end();
    const file = host.replay();
    const bytes = new Uint8Array(await file.arrayBuffer());
    const top = boxes(bytes).map(b => b.type);
    const stco = find(bytes, ["moov", "trak", "mdia", "minf", "stbl", "stco"]), stsz = find(bytes, ["moov", "trak", "mdia", "minf", "stbl", "stsz"]);
    const dv2 = new DataView(bytes.buffer, bytes.byteOffset);
    const n = dv2.getUint32(stco.at + 12), off0 = dv2.getUint32(stco.at + 16), off31 = dv2.getUint32(stco.at + 16 + 31 * 4), size31 = dv2.getUint32(stsz.at + 20 + 31 * 4);
    const stss = find(bytes, ["moov", "trak", "mdia", "minf", "stbl", "stss"]);
    check("L16. Save to my phone: one MP4 (ftyp, mdat, moov) of the 25 pieces' 750 video samples; each sample's offset points at its bytes (frame 31 found where stco says); 25 key frames",
      r2 && r2.ok && file.type === "video/mp4" && /^BizForce-live-\d{4}-\d{2}-\d{2}\.mp4$/.test(file.name) && J(top) === J(["ftyp", "mdat", "moov"]) && n === 750 &&
      bytes[off0] === 0 && bytes[off31] === 31 && bytes[off31 + 2] === 7 && size31 === 5 && dv2.getUint32(stss.at + 12) === 25, J({ top, n, at31: bytes[off31] }));
    check("L16b. (MG-BB) the saved video is portrait: its avc1 track is 720x1280", J(avcSize(bytes)) === J([720, 1280]), J(avcSize(bytes)));
    check("L17. the replay's samples were written to OPFS as they were made (the raw file holds them all), and nothing else holds them",
      OPFS["bf-live-" + u(77) + ".raw"].length === host.keep.at && host.keep.at > 750 * 5 && host.mem === undefined, host.keep.at);
    let shared = null, downloaded = null;
    w.navigator.canShare = o => !!(o.files && o.files.length === 1);
    w.navigator.share = async o => { shared = o; };
    w.BFLive.state().replay = file;
    const before = all.length;
    const how = w.BFLive.saveReplay();
    await settle();
    check("L18. Save to my phone uses the share sheet with the file; never an upload (no request is made)", how === "share" && shared && shared.files[0] === file &&
      all.length === before, J(all.slice(before)));
    delete w.navigator.canShare; w.URL.createObjectURL = () => "blob:x"; w.URL.revokeObjectURL = () => {};
    w.HTMLAnchorElement.prototype.click = function () { downloaded = this.download; };
    const how2 = w.BFLive.saveReplay();
    check("L19. without file sharing: a download of the same file", how2 === "download" && downloaded === file.name, how2);
    check("L20. at most 60 minutes are kept for the replay; past that the end card says only the first 60 minutes were kept",
      w.BFLive.SAVE_MAX_MS === 3600000 && TX.savedPart === "Only the first 60 minutes were kept on your phone." && has(B, "if ((performance.now() - this.p0) > SAVE_MAX_MS) { this.saved.cut = true; return; }"));
  }

  {
    // back from the background: a piece whose first frame is not a key frame is not sent; the next one, which starts with one, is
    const puts = [];
    const { w } = dom((url, o) => {
      if (url.endsWith("/api/live/start")) { const urls = { init: "https://r2.test/init" }; for (let k = 0; k < 10; k++) urls[k] = "https://r2.test/p" + k; return { status: 201, body: { id: u(78), urls, next_from: 10 } }; }
      if (url.startsWith("https://r2.test/")) { puts.push(url); return { status: 200 }; }
      return { status: 200, body: {} };
    }, fakeOpfs);
    const host = new w.BFLive.Host({});
    await host.start("Back", "public"); await settle();
    clearInterval(host.timer); clearInterval(host.hb);
    host.avcC = new Uint8Array([1, 66, 0, 31]); host.asc = new Uint8Array([0x11, 0x88]); host.rate = 48000; host.p0 = w.performance.now();
    for (let f = 0; f < 90; f++) host.vq.push({ ts: Math.round(f * 1e6 / 30), key: f === 30 || f === 60, data: new Uint8Array([f]) });
    for (let a = 0; a < 150; a++) host.aq.push({ ts: Math.round(a * 1024 * 1e6 / 48000), data: new Uint8Array([a & 255]) });
    host.tryCut(); await settle(10);
    check("L20b. a piece that does not start with a key frame (the phone was away) is not sent; the next one, which does, is", puts.indexOf("https://r2.test/p0") === -1 && puts.indexOf("https://r2.test/p1") !== -1, J(puts));
  }

  /* the viewer engine, with a fake MediaSource and a fake clock */
  {
    let clock = Date.parse("2026-12-04T12:00:00.000Z");
    const timers = []; let tid = 0;
    const bytesOf = k => new Uint8Array([k & 255, 1, 2, 3]);
    const appended = [], waiting = [];
    const missing = new Set([8, 9, 10, 15]);
    let links = 0;
    const { w } = dom((url) => {
      if (/\/links\?from=(\d+)$/.test(url)) { links++; const f = +/from=(\d+)/.exec(url)[1]; const urls = { init: "https://r2.test/init" }; for (let k = f; k < f + 60; k++) urls[k] = "https://r2.test/p" + k; return { status: 200, body: { urls } }; }
      if (url === "https://r2.test/init") return { status: 200, bytes: new Uint8Array([9, 9]).buffer };
      const m = /\/p(\d+)$/.exec(url);
      if (m) {
        const k = +m[1], madeAt = Date.parse("2026-12-04T12:00:00.000Z") + (k + 1) * 1000 + 300;
        if (missing.has(k) || clock < madeAt || k > 20) return { status: 404 };
        return { status: 200, bytes: bytesOf(k).buffer };
      }
      return { status: 404 };
    }, (w) => {
      w.Date.now = () => clock;
      w.setTimeout = (fn, ms) => { timers.push({ at: clock + Math.max(0, ms || 0), fn, id: ++tid }); return tid; };
      w.clearTimeout = id => { const i = timers.findIndex(t => t.id === id); if (i !== -1) timers.splice(i, 1); };
      w.setInterval = () => 0; w.clearInterval = () => {};
      class SB { constructor() { this.updating = false; this.ranges = []; this.l = {}; this.buffered = { length: 1, start: () => 0, end: () => appended.length }; }
        addEventListener(t, f) { this.l[t] = f; } appendBuffer(b) { appended.push(Array.from(new Uint8Array(b))); const f = this.l.updateend; this.l = {}; Promise.resolve().then(() => f && f()); } remove() {} }
      class MS { constructor() { this.l = {}; } addEventListener(t, f) { this.l[t] = f; if (t === "sourceopen") Promise.resolve().then(f); } addSourceBuffer() { return new SB(); } endOfStream() { this.ended = true; } static isTypeSupported() { return true; } }
      w.MediaSource = MS; w.URL.createObjectURL = () => "blob:ms";
    });
    const video = w.document.createElement("video");
    video.play = async () => {};
    const v = new w.BFLive.Viewer({ onWaiting: on => waiting.push([Math.round((clock - Date.parse("2026-12-04T12:00:00.000Z")) / 100) / 10, on]) });
    // joins at 4.5 s; the server's clock equals this phone's
    clock += 4500;
    const st = { id: u(77), t0: Date.parse("2026-12-04T12:00:00.000Z"), piece_ms: 1000, server_now: clock };
    const run = v.run(video, st);
    for (let i = 0; i < 4000 && clock < Date.parse("2026-12-04T12:00:25.000Z"); i++) {
      await settle(3);
      if (!timers.length) continue;
      timers.sort((a, b) => a.at - b.at);
      const t = timers.shift(); clock = Math.max(clock, t.at); t.fn();
      if (v.V.last_k === 20) { v.stop = true; }
    }
    v.close();
    const ks = appended.slice(1).map(a => a[0]);
    check("L21. the viewer: no playlist; it joins near the newest piece and appends each piece in order as it is made, after the init",
      J(appended[0]) === J([9, 9]) && ks[0] <= 3 && ks.every((k, i) => i === 0 || k > ks[i - 1]) && ks.indexOf(11) !== -1 && ks.indexOf(20) !== -1, J(ks));
    check("L22. a lost piece is skipped (8, 9, 10 and 15 never arrive)", ks.indexOf(8) === -1 && ks.indexOf(9) === -1 && ks.indexOf(10) === -1 && ks.indexOf(15) === -1 && J(v.V.skipped.filter(k => k < 21)) === J([8, 9, 10, 15]), J(v.V.skipped));   // the fake serves nothing past 20
    const on = waiting.filter(x => x[1]), off = waiting.filter(x => !x[1] && x[0] > 9);
    check("L23. \"Waiting for <name>\" after two missing pieces in a row (9 after 8), not after one alone (15), and gone when a piece arrives", on.length >= 1 && on[0][0] > 10 && off.length >= 1 && off[0][0] > on[0][0] &&
      !on.some(x => x[0] > 13), J(waiting));
    check("L24. viewing links asked 60 at a time (one batch for pieces 0 to 59)", links === 1, links);
    check("L25. ManagedMediaSource: remote playback off, appends only while it is streaming", has(B, "video.disableRemotePlayback = true;") &&
      has(B, "ms.addEventListener(\"startstreaming\", function () { streaming = true; });") && has(B, "ms.addEventListener(\"endstreaming\", function () { streaming = false; });") && has(B, "await untilStreaming();\n        await append(buf);"));
    void run;
  }
  {
    // ManagedMediaSource (an iPhone): nothing is appended until it says it is streaming
    let clock = Date.parse("2026-12-04T12:00:10.000Z");
    const timers = []; let tid = 0; const appendsAt = [];
    let msRef = null;
    const { w } = dom((url) => {
      if (/links\?from=/.test(url)) { const urls = { init: "https://r2.test/init" }; for (let k = 0; k < 60; k++) urls[k] = "https://r2.test/p" + k; return { status: 200, body: { urls } }; }
      if (url === "https://r2.test/init") return { status: 200, bytes: new Uint8Array([9, 9]).buffer };
      return { status: 200, bytes: new Uint8Array([1]).buffer };
    }, (w) => {
      w.Date.now = () => clock;
      w.setTimeout = (fn, ms) => { timers.push({ at: clock + Math.max(0, ms || 0), fn, id: ++tid }); return tid; };
      w.setInterval = () => 0; w.clearInterval = () => {};
      class SB { constructor() { this.updating = false; this.l = {}; this.buffered = { length: 1, start: () => 0, end: () => 1 }; }
        addEventListener(t, f) { this.l[t] = f; } appendBuffer() { appendsAt.push(clock); const f = this.l.updateend; this.l = {}; Promise.resolve().then(() => f && f()); } remove() {} }
      class MMS { constructor() { this.l = {}; this.streaming = false; msRef = this; } addEventListener(t, f) { (this.l[t] = this.l[t] || []).push(f); if (t === "sourceopen") Promise.resolve().then(f); }
        addSourceBuffer() { return new SB(); } endOfStream() {} static isTypeSupported() { return true; } }
      w.ManagedMediaSource = MMS; w.URL.createObjectURL = () => "blob:mms";
    });
    const video = w.document.createElement("video"); video.play = async () => {};
    const v = new w.BFLive.Viewer({});
    v.run(video, { id: u(79), t0: Date.parse("2026-12-04T12:00:00.000Z"), piece_ms: 1000, server_now: clock }).catch(() => {});
    const startAt = clock + 3000;
    for (let i = 0; i < 600 && clock < startAt + 3000; i++) {
      await settle(3);
      if (msRef && !msRef.streaming && clock >= startAt) { msRef.streaming = true; (msRef.l.startstreaming || []).forEach(f => f()); }
      if (!timers.length) continue;
      timers.sort((a, b) => a.at - b.at); const t = timers.shift(); clock = Math.max(clock, t.at); t.fn();
    }
    v.close();
    check("L25b. ManagedMediaSource: the first append waits for startstreaming; remote playback is off", appendsAt.length > 1 && appendsAt[0] >= startAt && video.disableRemotePlayback === true && v.V.mse === "ManagedMediaSource",
      J({ first: appendsAt[0] - startAt, n: appendsAt.length }));
  }
  check("L26. the host: a screen Wake Lock while live; back from the background the camera is asked for again and the next frame is a key frame; the address never changes",
    has(B, "navigator.wakeLock.request(\"screen\")") && has(B, "    wake(true); S.host.resume();") && has(B, "      wake(true);\n    }).catch(function () { btn.disabled = false; msg.textContent = TEXT.loadErr; });") && has(B, "if (self.live) { self.wireAudio(); self.forceKey = true; }") && !/history\.(push|replace)State|location\.(href|assign|replace)\s*[=(]/.test(B));
  // NAMED (Dec 13 2026, RV): BEFORE the map ended at live ("message: \"message\", live: \"live\" };"); AFTER RV adds review after it
  check("L27. bf-safety names a live stream for Report and Block", has(T.FILES[SAFEJS], "message: \"message\", live: \"live\", review: \"review\", sound: \"sound\" };") /* MUSIC 2026-12-31: + sound. BEFORE: ends at review */);
}
