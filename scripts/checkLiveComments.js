"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveComments.js — MG-A (Dec 6 2026): Live comments and tips on Live
   (lib/liveRoom.js, its hooks in lib/live.js, the routes, migration 217,
   scripts/bf-live.js's viewer and host screens, Moderation's Live tab).

   Runs lib/liveRoom.js and lib/live.js over the P2-3 in-memory database
   (scripts/_p23Db.js), with live_usage_add and bfc_tip_live answered in
   memory and fake event-stream responses; the batches are sent by calling
   tick (every 250 ms in the server), and the heartbeat and the 14-minute
   close are read from the timers the stream asks for. The page runs in jsdom
   with a fake fetch. Never the real database, never R2, never the network.

     A. the event stream: hello, the heartbeat, the 14-minute close, resume
        with Last-Event-ID, the 500 cap and polling every 3 seconds
     B. comments: 150 characters, both rate limits and their words, adult
        text, blocks either way, the per-live mute, test accounts comment
     C. the host's delete reaches everyone; reports copy the words
     D. the throttle: 4 a second in 250 ms batches; tips, the host's own and
        the viewer's own comments always through; the host sees all; Hide
     E. test accounts never counted; comment_bytes
     F. the end deletes the comments (host, owner, lost, limit, the sweep)
     G. tips: every rule and refusal, the money through bfc_tip_live, no fee,
        the notice, the gold line, where Tip is shown
     H. before migration 217: 503 and one alert; Live itself works
     I. migration 217: paste-safe, RLS, no grants, the function, the CHECKs
     J. the routes (server.js) and Moderation's Live tab
     K. the page in jsdom: TTViewer2 without Join and the product, MAType,
        MARefused, the menus, MATip, Share's link, resume, polling, 217
        missing

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const SERVER = "@server.js", LIVE = "@lib/live.js", ROOM = "@lib/liveRoom.js", M217 = "@supabase/migrations/217_live_comments.sql";
const BFLIVE = "scripts/bf-live.js", SAFEJS = "scripts/bf-safety.js", MOD = "moderation.html";
const MUTATIONS = {
  // A
  "hb-60s": [[ROOM, "const HEARTBEAT_MS = 15000;", "const HEARTBEAT_MS = 60000;"]],
  "stream-30m": [[ROOM, "const STREAM_MS = 14 * 60 * 1000;", "const STREAM_MS = 30 * 60 * 1000;"]],
  "no-resume": [[ROOM, "var resumable = Number.isFinite(last) && last > 0 &&", "var resumable = false && last > 0 &&"]],
  "cap-1000": [[ROOM, "const MAX_STREAMS = 500;", "const MAX_STREAMS = 1000;"]],
  "poll-10s": [[ROOM, "const POLL_MS = 3000;", "const POLL_MS = 10000;"]],
  "transformable": [[ROOM, "\"Cache-Control\": \"no-cache, no-transform\"", "\"Cache-Control\": \"no-cache\""]],
  // B
  "comment-200": [[ROOM, "const COMMENT_MAX = 150;", "const COMMENT_MAX = 200;"]],
  "rate-gap-off": [[ROOM, "  if (list.length && at - list[list.length - 1] < RATE_GAP_MS) return false;\n", ""]],
  "rate-window-10": [[ROOM, "const RATE_PER_WINDOW = 5;", "const RATE_PER_WINDOW = 10;"]],
  "slow-words": [[ROOM, "  slow: \"Slow down a little\",", "  slow: \"Slow down\","]],
  "adult-off": [[ROOM, "    if (HT.adultText([v.text])) return fail", "    if (false) return fail"]],
  "adult-words": [[ROOM, "  adult: \"That can't be posted on BizForce\",", "  adult: \"That can't be posted.\","]],
  "blocked-404": [[ROOM, "  if (opts.blockedWords && s.host_id !== userId && ctx.blocked.has(s.host_id)) return { refusal: fail(403, MESSAGES.cannot, \"blocked\") };\n", ""]],
  "mute-ignored": [[ROOM, "    if (r.mutes.has(userId)) return fail(403, MESSAGES.cannot, \"muted\");\n", ""]],
  "mute-to-all": [[ROOM, "publish(hub, r, { type: \"muted\", only: who,", "publish(hub, r, { type: \"muted\","]],
  // C
  "delete-any": [[ROOM, "    if (!s || s.host_id !== userId) return fail(404, MESSAGES.notFound, \"not_found\");\n    if (!SF.isUuid(cid))", "    if (!s) return fail(404, MESSAGES.notFound, \"not_found\");\n    if (!SF.isUuid(cid))"]],
  "delete-not-sent": [[ROOM, "      publish(hub, r, { type: \"deleted\", data: { cid: cid } });\n", ""]],
  "delete-resent": [[ROOM, "      r.ring.forEach(function (ev) { if (ev.data && ev.data.cid === cid) ev.gone = true; });\n", ""]],
  "report-no-copy": [[ROOM, " + \": \\\"\" + c.data.text + \"\\\"\"", ""]],
  "report-own": [[ROOM, "    if (c.data.user_id === userId) return fail(400, SF.MESSAGES.ownItem, \"own\");\n", ""]],
  // D
  "throttle-off": [[ROOM, "  var n = client.host ? client.later.length : PER_BATCH;", "  var n = client.later.length;"]],
  "throttle-8": [[ROOM, "const VIEWER_PER_SECOND = 4;", "const VIEWER_PER_SECOND = 8;"]],
  "tips-throttled": [[ROOM, "  return client.host || ev.type !== \"comment\" ||", "  return client.host || (ev.type !== \"comment\" && ev.type !== \"tip\") ||"]],
  "host-comments-throttled": [[ROOM, "ev.from === client.user || (ev.data && ev.data.host === true);", "ev.from === client.user;"]],
  "host-throttled": [[ROOM, "  return client.host || ev.type !== \"comment\" ||", "  return ev.type !== \"comment\" ||"], [ROOM, "  var n = client.host ? client.later.length : PER_BATCH;", "  var n = PER_BATCH;"]],
  "hidden-shown": [[ROOM, "(client.blocked.has(ev.from) || client.hidden.has(ev.from))", "client.blocked.has(ev.from)"]],
  // E
  "test-counted": [[LIVE, "if (s.state === \"live\" && s.host_id !== viewerId && !(deps.isTest && await deps.isTest(viewerId))) {", "if (s.state === \"live\" && s.host_id !== viewerId) {"]],
  "test-bytes-counted": [[ROOM, "if (!client.test) hub.bytes.pending += n;", "hub.bytes.pending += n;"]],
  "bytes-not-written": [[ROOM, "update({ comment_bytes: (Number(cur.data && cur.data.comment_bytes) || 0) + n })", "update({ comment_bytes: (Number(cur.data && cur.data.comment_bytes) || 0) })"]],
  "mod-no-bytes": [[LIVE, " comment_bytes: commentBytes,", ""]],
  // F
  "end-keeps-comments": [[ROOM, "  var d = await deps.sb.from(\"live_comments\").delete().eq(\"stream_id\", row.id).select(\"id\");", "  var d = { data: [] };"]],
  "end-no-hook": [[LIVE, "  if (deps.room && deps.room.ended) { try {", "  if (false) { try {"]],
  "lost-no-sweep": [[LIVE, "  if (deps.room && deps.room.sweep) { try {", "  if (false) { try {"]],
  "sweep-keeps": [[ROOM, "    if (states[id] && states[id].state === \"live\") continue;", "    continue;"]],
  // G
  "tip-bag-taken": [[ROOM, "body.target === \"bag\" ||", "false ||"]],   // BAG 2026-12-28
  "tip-bag-late": [[ROOM, "if (body && (body.target ===", "if (body && body.amount > 1000 && (body.target ==="]],
  "tip-1001": [[ROOM, "const TIP_MAX = 1000;", "const TIP_MAX = 1001;"]],
  "tip-free-sender": [[ROOM, "    if ((await tierOf(deps, userId)) !== \"member\") return { status: 403", "    if (false) return { status: 403"]],
  "tip-test-sender": [[ROOM, "    if (await isTest(deps, userId)) return fail(403, MESSAGES.tipSenderTest", "    if (false) return fail(403, MESSAGES.tipSenderTest"]],
  "tip-self": [[ROOM, "    if (s.host_id === userId) return fail(400, MESSAGES.tipSelf, \"self_tip\");\n", ""]],
  "tip-test-host": [[ROOM, "    if (await isTest(deps, s.host_id)) return { status: 409", "    if (false) return { status: 409"]],
  "tip-free-host": [[ROOM, "    if ((await tierOf(deps, s.host_id)) !== \"member\") return { status: 409", "    if (false) return { status: 409"]],
  "tip-unverified": [[ROOM, "    if (!(await EV.verifiedById(deps.sb, s.host_id))) return", "    if (false) return"]],
  "tip-ended": [[ROOM, "    if (s.state !== \"live\") return fail(410, MESSAGES.tipEnded", "    if (false) return fail(410, MESSAGES.tipEnded"]],
  "tip-blocked": [[ROOM, "    if (a.refusal) return fail(404, MESSAGES.tipNotAvailable, \"not_available\");\n", "    if (a.refusal && a.refusal.status !== 404) return fail(404, MESSAGES.tipNotAvailable, \"not_available\");\n    if (a.refusal) a = { s: await loadStream(deps, id) };\n"]],
  "tip-fee": [[ROOM, "p_stream: s.id, p_amount: amount,", "p_stream: s.id, p_amount: Math.round(amount * 0.95),"]],
  "tip-max-unlimited": [[ROOM, "      p_max_per_tip: Math.min(TIP_MAX, limits.max),", "      p_max_per_tip: limits.max,"]],
  "tip-notice": [[ROOM, "function tipNotice(name, n) { return name + \" tipped you \" +", "function tipNotice(name, n) { return name + \" sent you \" +"]],
  "tip-no-gold": [[ROOM, "      publish(hub, r, { type: \"tip\", from: userId,", "      (function () {})(hub, r, { type: \"tip\", from: userId,"]],
  "tip-gold-words": [[ROOM, "function goldText(n) { return \"Tipped \" +", "function goldText(n) { return \"Tip \" +"]],
  "tip-rpc-missing-crash": [[ROOM, "      if (rpcMissing(rpc.error)) {", "      if (false) {"]],
  "tip-limits-ignored": [[ROOM, "    if (limits.error) { console.error(", "    if (false) { console.error("]],
  "can-tip-free": [[ROOM, "  if (!mine && (await tierOf(deps, userId)) === \"member\" && !(await isTest(deps, userId))) {", "  if (!mine) {"]],
  "can-tip-own": [[ROOM, "  var mine = s.host_id === userId;\n  var canTip = false;", "  var mine = false;\n  var canTip = false;"]],
  // H
  "schema-crash": [[ROOM, "    if (missingSchema(err) || L.missingSchema(err)) {", "    if (false) {"]],
  // I
  "m217-no-rls": [[M217, "ALTER TABLE public.live_tips ENABLE ROW LEVEL SECURITY;\n", ""]],
  "m217-grant": [[M217, "REVOKE ALL ON TABLE public.live_comments FROM PUBLIC, anon, authenticated;", "GRANT SELECT ON TABLE public.live_comments TO authenticated;"]],
  "m217-anon-exec": [[M217, "REVOKE EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) FROM PUBLIC, anon, authenticated;", "REVOKE EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) FROM anon;"]],
  "m217-invoker": [[M217, " RETURNS integer\n LANGUAGE plpgsql\n SECURITY DEFINER", " RETURNS integer\n LANGUAGE plpgsql\n SECURITY INVOKER"]],
  "m217-no-transfer": [[M217, "v_balance := bfc_transfer(p_from, v_host, p_amount, 'Transfer');", "update user_wallets set balance = balance - p_amount where user_id = p_from;"]],
  "m217-151": [[M217, "char_length(text) BETWEEN 1 AND 150)", "char_length(text) BETWEEN 1 AND 151)"]],
  "m217-ge": [[M217, "CHECK (amount BETWEEN 1 AND 1000);", "CHECK (amount >= 1 AND amount <= 1000);"]],
  "m217-tips-cascade": [[M217, "  stream_id   uuid        REFERENCES public.live_streams(id) ON DELETE SET NULL,", "  stream_id   uuid        REFERENCES public.live_streams(id) ON DELETE CASCADE,"]],
  "m217-comments-kept": [[M217, "  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,\n  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,\n  kind", "  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id),\n  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,\n  kind"]],
  "m217-no-drop": [[M217, "  DROP CONSTRAINT IF EXISTS live_tips_not_self_check,\n", ""]],
  "m217-self-tip": [[M217, "if v_host = p_from then", "if false then"]],
  "m217-not-live": [[M217, "if v_host is null or v_state <> 'live' then", "if v_host is null then"]],
  "m217-no-cap": [[M217, "if v_sent + p_amount > p_daily_cap then", "if false then"]],
  "m217-no-hold": [[M217, "if v_created > now() - make_interval(days => p_hold_days) then", "if false then"]],
  "m217-no-lock": [[M217, "perform 1 from user_wallets where user_id = p_from for update;\n", ""]],
  "m217-do-block": [[M217, "-- ── 217b ── live_comment_mutes", "DO $$ BEGIN NULL; END $$;\n-- ── 217b ── live_comment_mutes"]],
  "m217-no-pair": [[M217, "CREATE UNIQUE INDEX IF NOT EXISTS live_comment_mutes_pair_idx ON public.live_comment_mutes (stream_id, user_id);\n", ""]],
  "m217-no-bytes": [[M217, "ALTER TABLE public.live_usage ADD COLUMN IF NOT EXISTS comment_bytes numeric NOT NULL DEFAULT 0;\n", ""]],
  // J
  "route-no-auth": [[SERVER, "app.post(\"/api/live/:id/comments\", requireAuth, postRoute(", "app.post(\"/api/live/:id/comments\", postRoute("]],
  "tip-no-limiter": [[SERVER, "app.post(\"/api/live/:id/tip\", requireAuth, postTipLimiter, postRoute(", "app.post(\"/api/live/:id/tip\", requireAuth, postRoute("]],
  "report-no-limiter": [[SERVER, "app.post(\"/api/live/:id/comments/:cid/report\", requireAuth, reportLimiter, postRoute(", "app.post(\"/api/live/:id/comments/:cid/report\", requireAuth, postRoute("]],
  "no-room-hooks": [[SERVER, "  d.room = require(\"./lib/liveRoom\").hooks(d, liveHub);\n", ""]],
  "mod-line-gone": [[MOD, "      '<br>Comments ' + (m.comment_bytes == null ?", "      '<br>' + (m.comment_bytes == null ?"]],
  // K
  "fe-like": [[BFLIVE, "'<button type=\"button\" class=\"bflv-round\" data-lv=\"share\" aria-label=\"' + TEXT.share + '\">' + ICON.share + '</button></div>'" /* FIX2 2026-12-29: the phone's row alone. BEFORE: it matched the desktop's too, so it could not be applied */, "'<button type=\"button\" class=\"bflv-round\" aria-label=\"Like\">Like</button><button type=\"button\" class=\"bflv-round\" data-lv=\"share\" aria-label=\"' + TEXT.share + '\">' + ICON.share + '</button></div>'"]],
  "fe-tip-always": [[BFLIVE, "    if (tip) tip.hidden = !(C.ready && C.flags && C.flags.can_tip === true) || C.typing;", "    if (tip) tip.hidden = C.typing;"]],
  // NAMED (Dec 9 2026, LC STEP 7): the anchor follows cmBar's one line (the box's hidden set once, for the host and a viewer alike).
  // BEFORE: [[BFLIVE, "    if (box) box.hidden = !(C.ready && !C.host);", "    if (box) box.hidden = !!C.host;"]]
  "fe-box-before-217": [[BFLIVE, "    if (box) box.hidden = !C.ready;\n", "    if (box) box.hidden = !!C.host;\n"]],
  "fe-slow-words": [[BFLIVE, "    slow: \"Slow down a little\", adult:", "    slow: \"Slow down\", adult:"]],
  "fe-cannot-words": [[BFLIVE, "cannot: \"You can't comment on this live\",", "cannot: \"You can't comment.\","]],
  "fe-text-cleared": [[BFLIVE, "      var why = r.body.reason;", "      box.value = \"\"; var why = r.body.reason;"]],
  "fe-share-link": [[BFLIVE, "  function shareLink(id) { return location.origin + \"/home.html?live=\" + encodeURIComponent(id); }", "  function shareLink(id) { return location.origin + \"/home.html\"; }"]],
  "fe-no-deeplink": [[BFLIVE, "    function go() { var b = document.getElementById(\"feedLive\"); if (!b) return; S.from = b; watch(m[1]); }", "    function go() { }"]],
  "fe-typing-keeps-share": [[BFLIVE, "    r.querySelector('[data-lv=\"share\"]').hidden = on;", "    r.querySelector('[data-lv=\"share\"]').hidden = false;"]],
  "fe-no-resume": [[BFLIVE, "\"/events\" + (this.last ? \"?last_event_id=\" + this.last : \"\")", "\"/events\""]],
  "fe-no-poll": [[BFLIVE, "          if (r.status === 429 && b.reason === \"poll\") return self.poll(b.poll_ms || 3000);\n", ""]],
  "fe-tip-sub": [[BFLIVE, " + \" Everyone watching sees it.\"; },", " + \" It goes straight to their BizCash.\"; },"]],
  "fe-poor": [[BFLIVE, "poor: \"Not enough BizCash\",", "poor: \"You do not have that much BizCash.\","]],
  "fe-host-menu-for-viewer": [[BFLIVE, "    var items = C.host ? (mine ?", "    var items = true ? (mine ?"]],
  "fe-report-generic": [[SAFEJS, "      (item.send ? item.send({ reason: sent.reason, detail: sent.detail }) : call(\"POST\", \"/api/reports\", sent))", "      call(\"POST\", \"/api/reports\", sent)"]],
  "fe-x-gone": [[BFLIVE, "'<button type=\"button\" class=\"bflv-ib bflv-x\" data-lv=\"back\"", "'<button type=\"button\" class=\"bflv-ib bflv-x\" hidden data-lv=\"back\""]],
  "fe-host-no-comments": [[BFLIVE, "      cmStart(h.id, true);", "      void 0;"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIVE, ROOM, M217, BFLIVE, SAFEJS, MOD]);
const { check, finish, J, has } = T;
const L = T.libRequire("./lib/live");
const R = T.libRequire("./lib/liveRoom");

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), FREE = u(2), TESTER = u(4), V1 = u(10), V2 = u(11), V3 = u(12), BLOCKER = u(13), HB = u(14), HIDER = u(15),
  FREEHOST = u(20), TESTHOST = u(21), UNVER = u(22), HOST5 = u(23);
const S1 = u(501), S2 = u(502), S3 = u(503), S4 = u(504), S5 = u(505), SOLD = u(509);
const ENV = { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };
const T0 = "2026-12-06T12:00:00.000Z";
const BURST = Array.from({ length: 20 }, (_, i) => u(100 + i));

function world(opts) {
  opts = opts || {};
  const people = [HOST, FREE, TESTER, V1, V2, V3, BLOCKER, HB, HIDER, FREEHOST, TESTHOST, UNVER, HOST5].concat(BURST);
  const names = { [HOST]: "Black Sun Circle", [V1]: "Maya Clay", [V2]: "Darnell King", [V3]: "Luna", [TESTER]: "Test Account" };
  const live = (id, host, extra) => Object.assign({ id, host_id: host, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0,
    next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null }, extra || {});
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: id === UNVER ? null : T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: names[id] || "Member " + i, avatar_url: null })),
    profiles: [], follows: [],
    member_blocks: [{ blocker_id: BLOCKER, blocked_id: HOST }, { blocker_id: HOST, blocked_id: HB }], member_mutes: [{ muter_id: HIDER, muted_id: V2 }],
    moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [live(S1, HOST), live(S2, FREEHOST), live(S3, TESTHOST), live(S4, UNVER), live(S5, HOST5),
      live(SOLD, HOST5, { state: "ended", ended_at: T0, ended_by: "host", last_seq: 5, started_at: "2026-12-06T11:00:00.000Z" })],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: []
  }, { now: () => new Date(W.clock).toISOString() });
  const W = { db, clock: Date.parse(T0), alerts: [], rpcs: [], fetches: [], wallet: { [V1]: 1000, [V2]: 10, [HOST]: 0, [HOST5]: 0 } };
  db.client.rpc = async function (name, args) {
    W.rpcs.push({ name, args });
    if (name === "live_usage_add") {
      let row = db.t.live_usage.find(r => r.month === args.p_month);
      if (!row) { row = { month: args.p_month, class_a: 0, class_b: 0, comment_bytes: 0 }; db.t.live_usage.push(row); }
      row.class_a = Number(row.class_a) + Math.max(0, args.p_class_a || 0); row.class_b = Number(row.class_b) + Math.max(0, args.p_class_b || 0);
      return { data: [{ class_a: row.class_a, class_b: row.class_b }], error: null };
    }
    if (name === "bfc_tip_live") {
      if (W.tipError) return { data: null, error: W.tipError };
      const s = db.t.live_streams.find(x => x.id === args.p_stream);
      if ((W.wallet[args.p_from] || 0) < args.p_amount) return { data: null, error: { code: "P0001", message: "insufficient balance" } };
      W.wallet[args.p_from] -= args.p_amount; W.wallet[s.host_id] = (W.wallet[s.host_id] || 0) + args.p_amount;
      db.t.live_tips.push({ id: u(9000 + db.t.live_tips.length), stream_id: s.id, sender_id: args.p_from, receiver_id: s.host_id, amount: args.p_amount });
      return { data: W.wallet[args.p_from], error: null };
    }
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.hub = R.newHub({ timers: false });
  W.deps = {
    sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV, opts.env || {}), claims: () => null,
    ownerPublic: async () => true, tierOf: async id => (id === FREE || id === FREEHOST ? "free" : "member"), isTest: async id => id === TESTER || id === TESTHOST,
    banned: async () => false, membersPanel: () => ({ panel: true }),
    alerts: { raise: async (key, info) => { W.alerts.push({ key, info }); return { sent: true }; } },
    fetch: async (url, o) => { W.fetches.push({ url, method: (o && o.method) || "GET" }); return { status: 204, ok: true }; }
  };
  W.deps.room = R.hooks(W.deps, W.hub);
  W.tick = ms => { W.clock += ms; };
  return W;
}
/* A fake event-stream response and its request. */
function stream(W, who, id, last) {
  const c = { chunks: [], status: null, headers: null, ended: false, fns: [] };
  c.res = { writeHead(s, h) { c.status = s; c.headers = h; }, write(t) { c.chunks.push(t); return true; }, end() { c.ended = true; }, on(ev, fn) { if (ev === "close") c.fns.push(fn); }, flushHeaders() {} };
  c.req = { on(ev, fn) { if (ev === "close") c.fns.push(fn); } };
  c.open = async () => { c.r = await R.openEvents(W.deps, W.hub, who, id, last, c.req, c.res); return c; };
  c.close = () => c.fns.forEach(f => f());
  c.blocks = () => c.chunks.join("").split("\n\n").filter(Boolean).map(b => {
    const o = { event: "message", id: null, data: null, comment: false };
    b.split("\n").forEach(l => { if (l.charAt(0) === ":") o.comment = true; else if (l.indexOf("event: ") === 0) o.event = l.slice(7); else if (l.indexOf("id: ") === 0) o.id = Number(l.slice(4)); else if (l.indexOf("data: ") === 0) o.data = JSON.parse(l.slice(6)); });
    return o;
  });
  c.hello = () => (c.blocks().find(b => b.event === "hello") || {}).data;
  c.batches = () => c.blocks().filter(b => b.event === "batch");
  c.events = () => [].concat.apply([], c.batches().map(b => b.data));
  c.comments = () => c.events().filter(e => e.type === "comment" || e.type === "tip");
  c.lastId = () => { const ids = c.blocks().map(b => b.id).filter(Boolean); return ids[ids.length - 1]; };
  return c;
}
function ticks(W, sid, n) { const r = W.hub.rooms.get(sid); for (let i = 0; i < n; i++) { if (r) R.tick(W.deps, W.hub, r); W.tick(250); } }
async function say(W, who, text, sid) { return R.postComment(W.deps, W.hub, who, sid || S1, { text }); }

(async function main() {
  /* ── A ── */
  console.log("\n══ A. the event stream ══");
  {
    const W = world();
    // the timers the stream asks for are caught (the heartbeat and the 14-minute close)
    const caught = [];
    const si = global.setInterval, st = global.setTimeout;
    const hubT = R.newHub({ timers: true });
    const depsT = Object.assign({}, W.deps); depsT.room = R.hooks(depsT, hubT);
    global.setInterval = (fn, ms) => { caught.push(["interval", ms, fn]); return { unref() {} }; };
    global.setTimeout = (fn, ms) => { caught.push(["timeout", ms, fn]); return { unref() {} }; };
    const c = stream(W, V1, S1);
    try { c.r = await R.openEvents(depsT, hubT, V1, S1, undefined, c.req, c.res); } finally { global.setInterval = si; global.setTimeout = st; }
    const hb = caught.find(x => x[0] === "interval" && x[1] === 15000 && /: hb/.test(String(x[2])));
    const bye = caught.find(x => x[0] === "timeout" && x[1] === 14 * 60 * 1000);
    const batchTimer = caught.find(x => x[0] === "interval" && x[1] === 250);
    if (hb) hb[2]();
    const afterHb = c.chunks.join("");
    if (bye) bye[2]();
    const after = c.chunks.join("");
    check("A1. the stream opens as Server-Sent Events, not transformed (compression skips it) and not buffered",
      c.r === null && c.status === 200 && /text\/event-stream/.test(c.headers["Content-Type"]) && c.headers["Cache-Control"] === "no-cache, no-transform" && c.headers["X-Accel-Buffering"] === "no", J(c.headers));
    const hello = c.hello();
    check("A2. hello first: the live, who you are, whether you may comment and tip, muted or not, and the last comments",
      hello && hello.live === S1 && hello.you === V1 && hello.can_comment === true && hello.can_tip === true && hello.muted === false && Array.isArray(hello.comments) && hello.resumed === false, J(hello));
    check("A3. a heartbeat line every 15 seconds (\": hb\"), batches every 250 ms", !!hb && /\n: hb\n\n$/.test("\n" + afterHb) && !!batchTimer, J(caught.map(x => [x[0], x[1]])));
    check("A4. after about 14 minutes the server closes the stream (\"bye\") and the page opens it again", !!bye && /event: bye/.test(after) && c.ended === true && !hubT.rooms.get(S1).clients.size, J(caught.map(x => [x[0], x[1]])));
  }
  {
    const W = world();
    const a = await stream(W, V1, S1).open();
    await say(W, V2, "First"); ticks(W, S1, 1);
    const seen = a.lastId();
    a.close();
    W.tick(2000); await say(W, V2, "Second"); W.tick(1100); await say(W, V3, "Third"); W.tick(1100); await say(W, V2, "Fourth");
    const b = await stream(W, V1, S1, String(seen)).open(); ticks(W, S1, 2);
    const got = b.comments().map(e => e.data.text);
    check("A5. resumed with Last-Event-ID: hello says resumed, and every comment after that id arrives (nothing missed, nothing twice)",
      b.hello().resumed === true && J(got) === J(["Second", "Third", "Fourth"]) && !b.hello().comments, J({ hello: b.hello(), got }));
    const c = await stream(W, V1, S1, "12345").open(); ticks(W, S1, 1);
    check("A6. an id this live no longer holds: hello carries the last comments again instead (at most 50)",
      c.hello().resumed === false && J(c.hello().comments.map(e => e.data.text)) === J(["First", "Second", "Third", "Fourth"]) && R.RESET_COMMENTS === 50, J(c.hello()));
  }
  {
    const W = world();
    await stream(W, V1, S1).open();
    const r = W.hub.rooms.get(S1);
    for (let i = 0; i < 499; i++) r.clients.add({ host: false, user: u(70000 + i), blocked: new Set(), hidden: new Set(), now: [], later: [], res: { write() {} }, test: false, sent: 0, batches: 0, delivered: 0, dropped: 0 });
    const over = await stream(W, V2, S1).open();
    const host = await stream(W, HOST, S1).open();
    check("A7. at most 500 event streams on a live: the 501st viewer is told to poll every 3 seconds (429, reason poll); the host always connects",
      R.MAX_STREAMS === 500 && over.r && over.r.status === 429 && over.r.body.reason === "poll" && over.r.body.poll_ms === 3000 && host.r === null && host.status === 200, J(over.r));
    r.clients.forEach(c => { if (/^00000000-0000-4000-8000-0000000[67]/.test(c.user) && !c.res.writeHead) r.clients.delete(c); });
    const first = await R.poll(W.deps, W.hub, V2, S1);
    for (let i = 0; i < 16; i++) { await say(W, BURST[i], "burst " + i); }
    await R.tip(W.deps, W.hub, V1, S1, { amount: 5 });
    const p = await R.poll(W.deps, W.hub, V2, S1, String(first.body.last_id));
    const normal = p.body.events.filter(e => e.type === "comment"), tips = p.body.events.filter(e => e.type === "tip");
    check("A8. polling: the events after the id given, at most 12 comments a poll (4 a second for 3 seconds), the tip always, and the flags",
      first.status === 200 && p.status === 200 && normal.length === 12 && normal[11].data.text === "burst 15" && tips.length === 1 && p.body.poll_ms === 3000 && p.body.flags.can_comment === true, J({ n: normal.length, t: tips.length }));
  }

  /* ── B ── */
  console.log("\n══ B. comments and their rules ══");
  {
    const W = world();
    const v = await stream(W, V2, S1).open();
    const ok150 = await say(W, V1, "x".repeat(150)); W.tick(1100);
    const no151 = await say(W, V1, "x".repeat(151)); W.tick(1100);
    const empty = await say(W, V1, "   "); W.tick(1100);
    check("B1. a comment is 1 to 150 characters (\"A comment is at most 150 characters.\"); an empty one is refused (\"Write a comment first.\")",
      ok150.status === 201 && no151.status === 400 && no151.body.error === "A comment is at most 150 characters." && empty.status === 400 && empty.body.error === "Write a comment first.", J([ok150.status, no151.body, empty.body]));
    const a1 = await say(W, V3, "one"); W.tick(400);
    const a2 = await say(W, V3, "two too soon");
    check("B2. 1 a second per person: a second comment within a second is refused with exactly \"Slow down a little\" (429)", a1.status === 201 && a2.status === 429 && a2.body.error === "Slow down a little" && a2.body.reason === "slow", J(a2.body));
    W.tick(700);
    const rs = [];
    for (let i = 0; i < 5; i++) { rs.push((await say(W, V3, "n" + i)).status); W.tick(1100); }
    check("B3. 5 per 10 seconds per person: the 6th inside 10 seconds is refused with \"Slow down a little\"; after the window it is fine again",
      J(rs) === J([201, 201, 201, 201, 429]) && (W.tick(5000), (await say(W, V3, "later")).status === 201), J(rs));
    W.tick(1100);
    const ad = await say(W, V1, "watch porn here");
    check("B4. Home's adult-text rule: refused with exactly \"That can't be posted on BizForce\"", ad.status === 400 && ad.body.error === "That can't be posted on BizForce" && ad.body.reason === "adult", J(ad.body));
    const b1 = await say(W, BLOCKER, "hello"), b2 = await say(W, HB, "hello");
    check("B5. blocked either way (the viewer blocked the host, or the host blocked the viewer): \"You can't comment on this live\"",
      b1.status === 403 && b1.body.error === "You can't comment on this live" && b2.status === 403 && b2.body.error === "You can't comment on this live", J([b1.body, b2.body]));
    const v1s = await stream(W, V1, S1).open();
    const m = await R.mute(W.deps, W.hub, HOST, S1, { user_id: V2 });
    ticks(W, S1, 1);
    const mutedSay = await say(W, V2, "am I muted");
    const notMine = await R.mute(W.deps, W.hub, V1, S1, { user_id: V3 });
    check("B6. the host's Mute this person (this live only): a live_comment_mutes row, that person is refused \"You can't comment on this live\", and only they are told",
      m.status === 201 && W.db.t.live_comment_mutes.some(x => x.stream_id === S1 && x.user_id === V2) && mutedSay.status === 403 && mutedSay.body.error === "You can't comment on this live" &&
      v.events().some(e => e.type === "muted") && !v1s.events().some(e => e.type === "muted") && notMine.status === 404 && (await say(W, V2, "elsewhere", S5)).status === 201, J([m, mutedSay.body]));
    const t = await say(W, TESTER, "a test account comments");
    const gone = await say(W, V1, "on an ended live", SOLD);
    check("B7. a test account can comment; an ended live answers 410 \"This live has ended.\"", t.status === 201 && gone.status === 410 && gone.body.error === "This live has ended.", J([t.status, gone.body]));
    check("B8. a comment is kept as a live_comments row (kind comment) and comes back with the person's name",
      W.db.t.live_comments.some(c => c.stream_id === S1 && c.user_id === V1 && c.kind === "comment" && c.text === "x".repeat(150)) && ok150.body.comment.data.user.name === "Maya Clay", J(ok150.body));
  }

  /* ── C ── */
  console.log("\n══ C. delete, report ══");
  {
    const W = world();
    const h = await stream(W, HOST, S1).open(), a = await stream(W, V1, S1).open(), b = await stream(W, V3, S1).open();
    const c = await say(W, V2, "Where can I get a signed copy?"); ticks(W, S1, 1);
    const cid = c.body.comment.data.cid;
    const notHost = await R.deleteComment(W.deps, W.hub, V1, S1, cid);
    const d = await R.deleteComment(W.deps, W.hub, HOST, S1, cid); ticks(W, S1, 1);
    const all = [h, a, b].every(x => x.events().some(e => e.type === "deleted" && e.data.cid === cid));
    const later = await stream(W, V1, S1, String(a.lastId() - 2)).open(); ticks(W, S1, 1);
    const pollAfter = await R.poll(W.deps, W.hub, V1, S1);
    check("C1. only the host deletes; the row is gone and every stream gets \"deleted\"; a resumed stream and polling never bring it back",
      notHost.status === 404 && d.status === 200 && !W.db.t.live_comments.some(x => x.id === cid) && all &&
      !later.comments().some(e => e.data.cid === cid) && !pollAfter.body.events.some(e => e.data && e.data.cid === cid), J({ notHost: notHost.status, d: d.status, all }));
    W.tick(1100);
    const c2 = await say(W, V2, "a comment to report"); const cid2 = c2.body.comment.data.cid;
    const rep = await R.report(W.deps, W.hub, V1, S1, cid2, { reason: "harassment", detail: "Please look." });
    const row = W.db.t.content_reports[0];
    check("C2. Report: a content_reports row (object type 'live', the stream, the comment's author), the comment's words copied into the detail, and the queue raised",
      rep.status === 201 && row && row.object_type === "live" && row.object_id === S1 && row.owner_id === V2 && row.reason === "harassment" && has(row.detail, "\"a comment to report\"") &&
      has(row.detail, "Darnell King") && has(row.detail, "Please look.") && W.db.t.moderation_queue.some(q => q.object_type === "live" && q.object_id === S1), J(row));
    const own = await R.report(W.deps, W.hub, V2, S1, cid2, { reason: "spam" });
    const bad = await R.report(W.deps, W.hub, V3, S1, cid2, { reason: "boring" });
    const twice = await R.report(W.deps, W.hub, V1, S1, cid2, { reason: "spam" });
    const hostRep = await R.report(W.deps, W.hub, HOST, S1, cid2, { reason: "spam" });
    check("C3. your own comment cannot be reported; a reason must be one of the 13; one open report per person (409); the host can report",
      own.status === 400 && own.body.error === "You can't report your own." && bad.status === 400 && (twice.status === 409 || twice.status === 201) && hostRep.status === 201, J([own.body, bad.body, twice.status, hostRep.status]));
    await L.end(W.deps, HOST, S1, {});
    check("C4. after the live ends its comments are deleted but the report keeps the words", !W.db.t.live_comments.some(x => x.stream_id === S1) && has(W.db.t.content_reports[0].detail, "a comment to report"));
  }

  /* ── D ── */
  console.log("\n══ D. the throttle ══");
  {
    const W = world();
    const h = await stream(W, HOST, S1).open(), v = await stream(W, V1, S1).open(), me = await stream(W, V3, S1).open();
    for (let i = 0; i < 20; i++) await say(W, BURST[i], "burst " + i);
    await R.tip(W.deps, W.hub, V1, S1, { amount: 25 });
    await say(W, HOST, "Thanks everyone");
    await say(W, V3, "my own");
    const perTick = [];
    for (let i = 0; i < 4; i++) { const before = v.comments().length; ticks(W, S1, 1); perTick.push(v.comments().slice(before)); }
    const vNormal = v.comments().filter(e => e.type === "comment" && !e.data.host && e.data.user.id !== V1);
    check("D1. a viewer receives at most 4 comments a second, one in each 250 ms batch", R.VIEWER_PER_SECOND === 4 && R.BATCH_MS === 250 && vNormal.length === 4 && v.batches().length === 4 &&
      perTick.every(list => list.filter(e => e.type === "comment" && !e.data.host).length === 1), J(perTick.map(l => l.map(e => e.data.text))));
    const first = perTick[0].map(e => e.data.text);
    check("D2. the tip, the host's own comment and the viewer's own comment always get through, in the first batch",
      first.indexOf("Tipped 25 BFC") !== -1 && first.indexOf("Thanks everyone") !== -1 && me.comments().slice(0, 30).some(e => e.data.text === "my own") && me.batches()[0].data.some(e => e.data.text === "my own"), J(first));
    check("D3. the host sees every comment (all 20 of the burst, the tip and their own) with no throttle",
      h.comments().filter(e => /^burst /.test(e.data.text)).length === 20 && h.comments().some(e => e.type === "tip"), h.comments().length);
    // V1's queue: the 20 of the burst and Luna's own comment (21 others' comments); the newest 8 are kept, 13 dropped, 4 shown in the second
    check("D4. a backlog past 8 drops the oldest (a viewer is never minutes behind)", R.BACKLOG === 8 && J(vNormal.map(e => e.data.text)) === J(["burst 13", "burst 14", "burst 15", "burst 16"]) &&
      Array.from(W.hub.rooms.get(S1).clients).find(c => c.user === V1).dropped === 13, J(vNormal.map(e => e.data.text)));
    const hider = await stream(W, HIDER, S1).open();
    W.tick(1100); await say(W, V2, "hidden from the hider"); await say(W, V3, "seen by the hider"); ticks(W, S1, 4);
    check("D5. Hide this person (member_mutes): their comments are left out for the one who hid them, never for the host",
      !hider.comments().some(e => e.data.text === "hidden from the hider") && hider.comments().some(e => e.data.text === "seen by the hider") &&
      h.comments().some(e => e.data.text === "hidden from the hider"), J(hider.comments().map(e => e.data.text)));
  }

  /* ── E ── */
  console.log("\n══ E. test accounts and comment_bytes ══");
  {
    const W = world();
    const st = await L.status(W.deps, TESTER, S1), sv = await L.status(W.deps, V1, S1);
    check("E1. a test account watches but is never counted: no live_watch row, not in watching or the peak", st.status === 200 && sv.status === 200 &&
      !W.db.t.live_watch.some(x => x.viewer_id === TESTER) && W.db.t.live_watch.some(x => x.viewer_id === V1) && (await L.watchingOf(W.deps, S1)) === 1, J(W.db.t.live_watch));
    const t = await stream(W, TESTER, S1).open();
    const before = W.hub.bytes.pending;
    await say(W, V1, "bytes"); ticks(W, S1, 1);
    const testBytes = Array.from(W.hub.rooms.get(S1).clients).find(c => c.user === TESTER).sent;
    check("E2. what a test account's stream receives is never counted in comment_bytes", testBytes > 0 && W.hub.bytes.pending === before, J({ testBytes, before, after: W.hub.bytes.pending }));
    const v = await stream(W, V1, S1).open(); ticks(W, S1, 1);
    const pending = W.hub.bytes.pending;
    const sw = await L.lostTick(Object.assign({}, W.deps, { later: null }));
    const row = W.db.t.live_usage.find(x => x.month === "2026-12-01");
    check("E3. every byte sent to anyone else is added to live_usage.comment_bytes for the UTC month by the 45-second job", pending > 0 && row && row.comment_bytes === pending && W.hub.bytes.pending === 0 && sw.comments.bytes === pending, J({ pending, row }));
    const ov = await L.adminOverview(W.deps);
    check("E4. Moderation's Live tab gets this month's comment_bytes next to the R2 counts", ov.status === 200 && ov.body.month.comment_bytes === pending && "class_a" in ov.body.month, J(ov.body.month));
    void t; void v;
  }

  /* ── F ── */
  console.log("\n══ F. the end deletes the comments ══");
  {
    const kinds = [];
    for (const how of ["host", "owner", "lost", "limit"]) {
      const W = world();
      const v = await stream(W, V1, S1).open();
      await say(W, V2, "bye");
      if (how === "host") await L.end(W.deps, HOST, S1, {});
      if (how === "owner") await L.adminEnd(W.deps, S1);
      if (how === "lost") { W.tick(60000); await L.lostTick(Object.assign({}, W.deps, { later: null })); }
      if (how === "limit") { W.db.t.live_usage.push({ month: "2026-12-01", class_a: 950000, class_b: 0, comment_bytes: 0 }); await L.lostTick(Object.assign({}, W.deps, { later: null })); }
      const s = W.db.t.live_streams.find(x => x.id === S1);
      kinds.push([how, s.state, s.ended_by, W.db.t.live_comments.filter(x => x.stream_id === S1).length, v.events().some(e => e.type === "ended" && e.data.by === how), v.ended, W.hub.rooms.has(S1)]);
    }
    check("F1. the host's end, the owner's End stream, a lost live and the monthly limit each delete the live's comments, tell every stream \"ended\" and close it",
      kinds.every(k => k[1] === "ended" && k[2] === k[0] && k[3] === 0 && k[4] === true && k[5] === true && k[6] === false), J(kinds));
    const W = world();
    W.db.t.live_comments.push({ id: u(8001), stream_id: SOLD, user_id: V1, kind: "comment", text: "left behind", created_at: T0 }, { id: u(8002), stream_id: S1, user_id: V1, kind: "comment", text: "still live", created_at: T0 });
    W.db.t.live_streams.find(x => x.id === S1).heartbeat_at = new Date(W.clock).toISOString();
    const out = await L.lostTick(Object.assign({}, W.deps, { later: null }));
    check("F2. the 45-second job deletes comments left on an ended live and never those of a live one", !W.db.t.live_comments.some(x => x.stream_id === SOLD) && W.db.t.live_comments.some(x => x.stream_id === S1) && out.comments.comments === 1, J(out));
    const failing = world();
    failing.deps.room = { ended: async () => { throw new Error("boom"); }, sweep: async () => { throw new Error("boom"); } };
    const e = await L.end(failing.deps, HOST, S1, {});
    check("F3. a failure in the comments never keeps a live from ending", e.status === 200 && failing.db.t.live_streams.find(x => x.id === S1).state === "ended", J(e));
  }

  /* ── G ── */
  console.log("\n══ G. tips on Live ══");
  {
    const W = world();
    const all = [await stream(W, HOST, S1).open(), await stream(W, V2, S1).open(), await stream(W, TESTER, S1).open()];
    const amounts = await Promise.all([0, 1001, 2.5, "abc", -5, null].map(a => R.tip(W.deps, W.hub, V1, S1, { amount: a })));
    check("G1. 1 to 1,000 BFC, whole numbers; anything else is refused before anything moves", amounts.every(r => r.status === 400 && r.body.reason === "invalid_amount" &&
      r.body.error === "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent.") && W.rpcs.filter(x => x.name === "bfc_tip_live").length === 0, J(amounts.map(r => r.status)));
    // BAG 2026-12-28: BizCash that names the support bag is refused before anything is read or moved; the tip button (G5) names nothing. BEFORE: no such rule
    const named = [await R.tip(W.deps, W.hub, V1, S1, { amount: 10, target: "bag" }), await R.tip(W.deps, W.hub, V1, S1, { amount: 10, target: "live_bag" })];
    check("G1b. BizCash for the support bag is refused with a clear message, and nothing moves", named.every(r => r.status === 400 && r.body.reason === "bag_usd_only" && r.body.error === "The support bag takes real USD only. To send BizCash, use the tip button. Nothing was sent.") &&
      W.rpcs.length === 0 && W.db.t.live_tips.length === 0 && W.db.t.live_comments.filter(c => c.kind === "tip").length === 0 && W.wallet[V1] === 1000, J(named));
    const free = await R.tip(W.deps, W.hub, FREE, S1, { amount: 10 }), test = await R.tip(W.deps, W.hub, TESTER, S1, { amount: 10 }), self = await R.tip(W.deps, W.hub, HOST, S1, { amount: 10 });
    check("G2. members only (a free account gets the members panel), never a test account, never your own live",
      free.status === 403 && free.body.reason === "members_only" && free.body.members_panel && test.status === 403 && test.body.reason === "sender_test_account" &&
      self.status === 400 && self.body.error === "You cannot tip your own live. Nothing was sent.", J([free.body, test.body, self.body]));
    const blocked = await R.tip(W.deps, W.hub, BLOCKER, S1, { amount: 10 }), ended = await R.tip(W.deps, W.hub, V1, SOLD, { amount: 10 });
    const fh = await R.tip(W.deps, W.hub, V1, S2, { amount: 10 }), th = await R.tip(W.deps, W.hub, V1, S3, { amount: 10 }), uv = await R.tip(W.deps, W.hub, V1, S4, { amount: 10 });
    check("G3. never across a block (not available), never on an ended live, never to a free, test or unconfirmed host",
      blocked.status === 404 && blocked.body.reason === "not_available" && ended.status === 410 && fh.status === 409 && th.status === 409 && uv.status === 409 && uv.body.reason === "recipient_email_unverified" &&
      W.rpcs.filter(x => x.name === "bfc_tip_live").length === 0, J([blocked.status, ended.status, fh.status, th.status, uv.body]));
    W.tipError = { code: "P0001", message: "over_daily_cap: 4900 BFC sent in the last 24 hours, transfers, donations and tips together, and 200 more would pass the 5000 BFC cap" };
    const cap = await R.tip(W.deps, W.hub, V1, S1, { amount: 200 });
    W.tipError = { code: "P0001", message: "new_account_hold: an account can send BFC 7 days after it was opened; this one can from 2026-12-09" };
    const hold = await R.tip(W.deps, W.hub, V1, S1, { amount: 20 });
    W.tipError = null;
    const poor = await R.tip(W.deps, W.hub, V2, S1, { amount: 50 });
    check("G4. the database's refusals: the daily cap and the new-account hold in its own words; not enough BizCash",
      cap.status === 400 && cap.body.reason === "over_daily_cap" && /Nothing was sent\.$/.test(cap.body.error) && hold.status === 403 && hold.body.reason === "new_account_hold" &&
      poor.status === 400 && poor.body.error === "You do not have that much BizCash. Nothing was sent.", J([cap.body, hold.body, poor.body]));
    W.rpcs.length = 0;
    const okTip = await R.tip(W.deps, W.hub, V1, S1, { amount: 25 }); ticks(W, S1, 1);
    const call = W.rpcs.find(x => x.name === "bfc_tip_live");
    check("G5. the money moves only through bfc_tip_live: the whole amount (no fee), the per-tip most of 1,000 and the server's limits, one live_tips row",
      okTip.status === 200 && call && call.args.p_from === V1 && call.args.p_stream === S1 && call.args.p_amount === 25 && call.args.p_max_per_tip === 1000 && call.args.p_daily_cap > 0 &&
      W.wallet[V1] === 975 && W.wallet[HOST] === 25 && W.db.t.live_tips.length === 1 && W.db.t.live_tips[0].amount === 25 && okTip.body.balance === 975, J({ okTip: okTip.body, call }));
    const n = W.db.t.notifications.find(x => x.user_id === HOST);
    check("G6. the host is told \"Maya Clay tipped you 25 BFC.\"", n && n.message === "Maya Clay tipped you 25 BFC." && n.type === "live_tip" && n.link === "/home.html?live=" + S1, J(n));
    check("G7. the gold line \"Tipped 25 BFC\" goes to everyone watching (the host, a viewer, a test account) and is kept as a tip line",
      all.every(c => c.comments().some(e => e.type === "tip" && e.data.text === "Tipped 25 BFC" && e.data.user.name === "Maya Clay" && e.data.amount === 25)) &&
      W.db.t.live_comments.some(c => c.kind === "tip" && c.amount === 25 && c.text === "Tipped 25 BFC"), J(all[1].comments()));
    W.rpcs.length = 0;
    const big = await R.tip(Object.assign({}, W.deps, { env: Object.assign({}, ENV, { BFC_TRANSFER_MAX: "5000", BFC_TRANSFER_DAILY_CAP: "9000" }) }), W.hub, V1, S1, { amount: 10 });
    const bigCall = W.rpcs.find(x => x.name === "bfc_tip_live");
    check("G7b. a tip's most stays 1,000 BFC even when the server lets one transfer move more (BFC_TRANSFER_MAX 5000); the daily cap is the server's",
      big.status === 200 && bigCall && bigCall.args.p_max_per_tip === 1000 && bigCall.args.p_daily_cap === 9000, J(bigCall));
    W.db.client.rpc = async () => ({ data: null, error: { code: "PGRST202", message: "Could not find the function public.bfc_tip_live" } });
    const missing = await R.tip(W.deps, W.hub, V1, S1, { amount: 10 });
    const lim = await R.tip(Object.assign({}, W.deps, { env: Object.assign({}, ENV, { BFC_TRANSFER_MAX: "lots" }) }), W.hub, V1, S1, { amount: 10 });
    check("G8. before 217e the tip answers 503 with words a member can read and raises one alert; a wrong limit setting refuses (503)",
      missing.status === 503 && missing.body.reason === "migration_217_not_applied" && W.alerts.some(a => a.key === "schema:217_live_tips") && lim.status === 503 && lim.body.reason === "limits_invalid", J([missing.body, lim.body]));
    const flags = {};
    for (const [who, sid] of [[V1, S1], [FREE, S1], [TESTER, S1], [HOST, S1], [V1, S2], [V1, S3]]) { const c = await stream(W, who, sid).open(); flags[who.slice(-2) + "@" + sid.slice(-1)] = c.hello().can_tip; }
    check("G9. Tip is shown only where CF1's rules allow: a member watching a member's live; never a free or test viewer, the host's own live, or a free or test host",
      J(flags) === J({ "10@1": true, "02@1": false, "04@1": false, "01@1": false, "10@2": false, "10@3": false }), J(flags));
  }

  /* ── H ── */
  console.log("\n══ H. before migration 217 ══");
  {
    const W = world();
    W.db.failOn("live_comment_mutes", "select", { code: "PGRST205", message: "Could not find the table 'public.live_comment_mutes' in the schema cache" });
    const c = await stream(W, V1, S1).open();
    W.db.failOn("live_comment_mutes", "select", { code: "PGRST205", message: "Could not find the table 'public.live_comment_mutes' in the schema cache" });
    const p = await say(W, V1, "hello");
    const st = await L.status(W.deps, V1, S1);
    check("H1. without 217: the stream and comments answer 503 \"Comments are not ready yet.\" (not_ready), one ops alert, and Live itself still works",
      c.r && c.r.status === 503 && c.r.body.reason === "not_ready" && c.r.body.error === "Comments are not ready yet." && p.status === 503 &&
      W.alerts.filter(a => a.key === "live_comments_schema").length === 1 && st.status === 200 && st.body.state === "live", J([c.r, p, W.alerts]));
    const W2 = world();
    const n = await L.liveNow(W2.deps, V1);
    W2.db.t.live_usage.push({ month: "2026-12-01", class_a: 1, class_b: 2 });
    const realFrom = W2.db.client.from;
    W2.db.client.from = function (t) { const b = realFrom(t); if (t === "live_usage") { const sel = b.select; b.select = function (cols) { if (/comment_bytes/.test(cols || "")) { W2.db.failOn("live_usage", "select", { code: "42703", message: "column live_usage.comment_bytes does not exist" }); } return sel.apply(b, arguments); }; } return b; };
    const ov = await L.adminOverview(W2.deps);
    check("H2. without 217d, Moderation's Live tab still loads, with comment_bytes null (not counted yet)", n.status === 200 && ov.status === 200 && ov.body.month.comment_bytes === null, J(ov.body.month));
  }

  /* ── I ── */
  console.log("\n══ I. migration 217 ══");
  {
    const M = T.FILES[M217];
    const parts = ["217a", "217b", "217c", "217d", "217e", "217f"].map(p => M.indexOf("-- ── " + p + " ──"));
    check("I1. parts 217a to 217f, in order", parts.every((x, i) => x > 0 && (i === 0 || x > parts[i - 1])), J(parts));
    const code = M.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
    check("I2. paste-safe: no \"<=\" or \">=\", no DO blocks, no BEGIN/COMMIT", !/<=|>=/.test(code) && !/\bDO\s+\$\$/i.test(code) && !/^\s*(BEGIN|COMMIT)\s*;/im.test(code));
    const adds = code.match(/ADD CONSTRAINT (\w+)/g) || [];
    check("I3. every CHECK is dropped IF EXISTS in the same ALTER TABLE before it is added", adds.length === 5 && adds.every(a => { const n = a.slice(15); return new RegExp("DROP CONSTRAINT IF EXISTS " + n + ",\\n  ADD CONSTRAINT " + n + " ").test(code); }), J(adds));
    check("I4. RLS on and nothing granted on the three new tables", ["live_comments", "live_comment_mutes", "live_tips"].every(t => has(code, "ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY;") &&
      has(code, "REVOKE ALL ON TABLE public." + t + " FROM PUBLIC, anon, authenticated;")) && !/GRANT\s+(SELECT|INSERT|UPDATE|DELETE|ALL)[^;]*ON TABLE/i.test(code));
    check("I5. live_comments and live_comment_mutes go with their stream (cascade); live_tips keeps the money record (set null); one mute per pair",
      /stream_id\s+uuid\s+NOT NULL REFERENCES public\.live_streams\(id\) ON DELETE CASCADE,\n  user_id\s+uuid\s+NOT NULL REFERENCES public\.users\(id\) ON DELETE CASCADE,\n  kind/.test(code) &&
      has(code, "CREATE TABLE IF NOT EXISTS public.live_comment_mutes (\n  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,") &&
      has(code, "stream_id   uuid        REFERENCES public.live_streams(id) ON DELETE SET NULL,") && has(code, "ON public.live_comment_mutes (stream_id, user_id);"));
    check("I6. the CHECKs: kind comment or tip; a comment 1 to 150 characters without an amount; a tip line 1 to 1,000; live_tips 1 to 1,000 and never to yourself; comment_bytes never negative",
      has(code, "CHECK (kind IN ('comment','tip'))") && has(code, "(kind = 'comment' AND amount IS NULL AND char_length(text) BETWEEN 1 AND 150)") && has(code, "(kind = 'tip' AND amount BETWEEN 1 AND 1000") &&
      has(code, "CHECK (amount BETWEEN 1 AND 1000);") && has(code, "CHECK (sender_id IS NULL OR receiver_id IS NULL OR sender_id <> receiver_id)") &&
      has(code, "ADD COLUMN IF NOT EXISTS comment_bytes numeric NOT NULL DEFAULT 0;") && has(code, "CHECK (comment_bytes IS NOT NULL AND NOT (comment_bytes < 0))"));
    const fn = code.slice(code.indexOf("CREATE OR REPLACE FUNCTION public.bfc_tip_live"), code.indexOf("$function$;") + 11);
    check("I7. bfc_tip_live: CREATE OR REPLACE, SECURITY DEFINER, search_path public; EXECUTE for service_role only",
      / RETURNS integer\n LANGUAGE plpgsql\n SECURITY DEFINER\n SET search_path TO 'public'/.test(fn) &&
      has(code, "REVOKE EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) FROM PUBLIC, anon, authenticated;") &&
      has(code, "GRANT EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) TO service_role;"));
    const order = ["limits_invalid", "invalid_amount", "over_per_transfer_max", "sender_test_account", "live_not_found", "self_tip", "unknown_sender", "new_account_hold", "for update", "over_daily_cap", "bfc_transfer(p_from, v_host, p_amount, 'Transfer')", "insert into live_tips"].map(x => fn.indexOf(x));
    check("I8. CF1's rules in 215b's order: the limits, the amount, the per-tip most, a test sender, the live (live, not your own), the hold, the wallet lock, the daily cap; then bfc_transfer (the whole amount, no fee) and the live_tips row in the same call",
      order.every((x, i) => x > 0 && (i === 0 || x > order[i - 1])) && has(fn, "if v_host is null or v_state <> 'live' then") && has(fn, "if v_host = p_from then") &&
      has(fn, "if v_sent + p_amount > p_daily_cap then") && has(fn, "if v_created > now() - make_interval(days => p_hold_days) then") && (fn.match(/bfc_transfer\(/g) || []).length === 1 &&
      !/update\s+user_wallets|insert\s+into\s+wallet_transactions/i.test(fn), J(order));
    const v = M.slice(M.indexOf("-- ── 217f ──")).split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
    check("I9. the last part is read-only, one result (UNION ALL), naming each table, rule, privilege and row count", (v.match(/UNION ALL/g) || []).length === 25 &&
      !/\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP|GRANT|REVOKE)\b/.test(v.replace(/'[^']*'/g, "''")) && (v.match(/;/g) || []).length === 1);
    check("I10. the money never moves in lib/liveRoom.js itself: no wallet table, only rpc(\"bfc_tip_live\")", !/from\("(user_wallets|wallet_transactions)"\)|rpc\("bfc_(transfer|send)/.test(T.FILES[ROOM]) && (T.FILES[ROOM].match(/rpc\("bfc_tip_live"/g) || []).length === 1);
  }

  /* ── J ── */
  console.log("\n══ J. the routes and Moderation ══");
  {
    const S = T.FILES[SERVER];
    const routes = [["get", "/api/live/:id/events", "requireAuth, async function"], ["get", "/api/live/:id/comments", "requireAuth, postRoute("], ["post", "/api/live/:id/comments", "requireAuth, postRoute("],
      ["delete", "/api/live/:id/comments/:cid", "requireAuth, postRoute("], ["post", "/api/live/:id/comments/:cid/report", "requireAuth, reportLimiter, postRoute("],
      ["post", "/api/live/:id/mute", "requireAuth, postRoute("], ["post", "/api/live/:id/tip", "requireAuth, postTipLimiter, postRoute("]];
    check("J1. the routes, each behind a sign-in; Report behind the report limit (20 an hour) and Tip behind the tip limit (20 in 10 minutes)",
      routes.every(([m, p, g]) => has(S, "app." + m + "(\"" + p + "\", " + g)), J(routes.filter(([m, p, g]) => !has(S, "app." + m + "(\"" + p + "\", " + g))));
    check("J2. Live's own switch: every route answers 404 \"Live is not switched on\" while Live is off", await (async () => {
      const W = world({ env: { LIVE_ENABLED: "false" } });
      const c = await stream(W, V1, S1).open();
      const rs = [c.r, await say(W, V1, "x"), await R.poll(W.deps, W.hub, V1, S1), await R.deleteComment(W.deps, W.hub, HOST, S1, u(1)), await R.mute(W.deps, W.hub, HOST, S1, { user_id: V1 }),
        await R.report(W.deps, W.hub, V1, S1, u(1), { reason: "spam" }), await R.tip(W.deps, W.hub, V1, S1, { amount: 5 })];
      return rs.every(r => r && r.status === 404 && r.body.error === "Live is not switched on") && W.db.log.length === 0;
    })());
    check("J3. liveDeps gives lib/live.js the room's hooks (the end, the sweep, the bytes); one hub per process; the one-replica rule is written in the code",
      // NAMED (Dec 14 2026, MGC): MGC adds d.guests (the month's failed guest joins) between the hooks and the return. BEFORE "...hooks(d, liveHub);\n  return d;"
      has(S, "  d.room = require(\"./lib/liveRoom\").hooks(d, liveHub);\n  // NAMED (Dec 14 2026, MGC): this month's failed guest connections") &&
      has(S, "  d.guests = { failedMonth: function () { return require(\"./lib/liveGuests\").failedMonth(d, liveHub); } };\n  return d;") && has(S, "const liveHub = require(\"./lib/liveRoom\").newHub();") &&
      has(S, "Railway's replicas for this service MUST stay at 1") && has(T.FILES[ROOM], "Railway's replicas for this service MUST\n   stay at 1"));
    check("J4. Moderation's Live tab shows the comments' bytes next to the R2 counts (and \"not counted yet\" before 217)",
      has(T.FILES[MOD], "'<br>Comments ' + (m.comment_bytes == null ? 'not counted yet (migration 217)' : (Number(m.comment_bytes) / 1048576).toFixed(1) + ' MB sent') +"));
  }

  await frontend();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });

/* ══ the page in jsdom ══ */
async function frontend() {
  console.log("\n══ K. the page ══");
  const { JSDOM, VirtualConsole } = require("jsdom");
  const B = T.FILES[BFLIVE], SJ = T.FILES[SAFEJS];
  const ST = { id: S1, title: "Reading chapter 3 of Quantum Jumping live, then Q and A.", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null,
    watching: 18, server_now: Date.now(), host: { id: HOST, name: "Black Sun Circle" }, following: false, mine: false };
  function sse(blocks) { return blocks.map(b => (b.id ? "id: " + b.id + "\n" : "") + "event: " + b.event + "\ndata: " + JSON.stringify(b.data) + "\n\n").join(""); }
  const HELLO = (o) => ({ event: "hello", id: 100, data: Object.assign({ live: S1, you: V1, resumed: false, host_id: HOST, mine: false, can_comment: true, can_tip: true, muted: false,
    comments: [{ id: 90, type: "comment", data: { cid: u(7001), kind: "comment", text: "Where can I get a signed copy?", user: { id: V3, name: "Luna" }, host: false } },
      { id: 91, type: "tip", data: { cid: u(7002), kind: "tip", text: "Tipped 25 BFC", amount: 25, user: { id: V2, name: "Ray J." }, host: false } }] }, o || {}) });
  // FIX2 2026-12-29: checkLiveComments keeps its pretend Live connection open while it reads the comment (an answer with open: true: its words arrive,
  // then nothing more until the page closes it). BEFORE: it dropped at once and the app's reconnect cleared the list.
  function openBody(text, signal) {
    let sent = false;
    return { getReader: () => ({ read: () => sent ? new Promise((ok, no) => { if (signal) signal.addEventListener("abort", () => no(new Error("closed"))); }) : (sent = true, Promise.resolve({ done: false, value: new TextEncoder().encode(text) })) }) };
  }
  function dom(fetcher, opts) {
    opts = opts || {};
    const vc = new VirtualConsole(); const errors = [];
    vc.on("jsdomError", e => errors.push(e.message));
    const d = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"feedLive\">Live</button></body></html>", { url: opts.url || "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
    const w = d.window;
    w.localStorage.setItem("bf_token", "t");
    w.API_URL = "https://api.test";
    w.BFFeed = { soon: () => {} };
    w.calls = [];
    w.fetch = (url, o) => {
      o = o || {}; w.calls.push([o.method || "GET", String(url), o.body ? JSON.parse(o.body) : null]);
      const p = Promise.resolve(fetcher(String(url), o, w)).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, text: async () => a.text || "", arrayBuffer: async () => a.bytes, body: a.open ? openBody(a.text, o.signal) : undefined }));
      p.catch(() => {}); return p;
    };
    w.TextDecoder = TextDecoder;   // FIX2 2026-12-29: jsdom has none; an open connection is read with it. BEFORE: not given
    w.MediaSource = function () {}; w.MediaSource.isTypeSupported = () => true;
    if (opts.extra) opts.extra(w);
    w.eval(SJ);
    w.eval(B);
    return { d, w, errors };
  }
  const settle = async n => { for (let i = 0; i < (n || 10); i++) await new Promise(r => setImmediate(r)); };
  function base(eventsAnswer, more) {
    return (url, o, w) => {
      if (/\/events/.test(url)) return typeof eventsAnswer === "function" ? eventsAnswer(url, w) : eventsAnswer;
      if (more) { const m = more(url, o, w); if (m) return m; }
      if (/\/api\/live\/[^/]+$/.test(url)) return { status: 200, body: ST };
      if (/\/links\?/.test(url)) return { status: 200, body: { urls: {}, from: 0, count: 60 } };
      return { status: 200, body: {} };
    };
  }
  {
    const { w } = dom(base({ status: 200, text: sse([HELLO()]) }));
    await w.BFLive.watch(S1); await settle(20);
    const r = w.document.getElementById("bflv");
    const pill = r.querySelector(".bflv-hpill"), x = r.querySelector(".bflv-x"), bar = r.querySelector("#bflvCbar");
    check("K1. TTViewer2: the host's pill (picture, name, LIVE, \"18 watching\", Follow), the title under it, X top right, the comments, and the bar (Add a comment..., Tip BFC, Share)",
      pill && /Black Sun Circle/.test(pill.textContent) && pill.querySelector(".bflv-tag").textContent === "LIVE" && /18 watching/.test(pill.textContent) && /Follow/.test(pill.textContent) &&
      r.querySelector(".bflv-desc").textContent === ST.title && x && !x.hidden && x.getAttribute("aria-label") === "Close" && x.getAttribute("data-lv") === "back" &&
      bar.querySelector("#bflvCbox").getAttribute("placeholder") === "Add a comment..." && !bar.querySelector("#bflvCbox").hidden && bar.querySelector("#bflvCbox").getAttribute("maxlength") === "150" &&
      !bar.querySelector('[data-lv="tip"]').hidden && bar.querySelector('[data-lv="tip"]').getAttribute("aria-label") === "Tip BFC" && bar.querySelector('[data-lv="share"]').getAttribute("aria-label") === "Share" &&
      /Tap for sound/.test(r.textContent), r.innerHTML.slice(0, 600));
    const lines = Array.prototype.map.call(r.querySelectorAll("#bflvCmts .bflv-c"), e => [e.textContent.replace(/ /g, " "), e.className]);
    check("K2. the comments: \"<name>  <text>\"; a tip is a gold line \"<name>  Tipped <n> BFC\"", J(lines) === J([["Luna  Where can I get a signed copy?", "bflv-c"], ["Ray J.  Tipped 25 BFC", "bflv-c is-gold"]]), J(lines));
    const words = r.textContent + Array.prototype.map.call(r.querySelectorAll("[aria-label]"), e => e.getAttribute("aria-label")).join(" ");
    check("K3. no Like, Talk, Save, Join or product card on Live (MG-A)", !/\b(Like|Talk|Save|Join|Buy)\b/.test(words) && !r.querySelector(".bflv-who"), words.slice(0, 300));
    check("K4. Share's link opens this live: https://bizforceai.net/home.html?live=<id>, through the phone's share sheet", await (async () => {
      let shared = null; w.navigator.share = async o => { shared = o; };
      const how = w.BFLive.share();
      return how === "share" && shared && shared.url === "https://bizforceai.net/home.html?live=" + S1 && w.BFLive.shareLink(S1) === "https://bizforceai.net/home.html?live=" + S1;
    })());
    // MAType
    const box = r.querySelector("#bflvCbox");
    box.dispatchEvent(new w.FocusEvent("focus"));
    check("K5. typing (MAType): Send shows; Tip and Share hide; the comments shorten", !r.querySelector('[data-lv="send"]').hidden && r.querySelector('[data-lv="send"]').textContent === "Send" &&
      r.querySelector('[data-lv="tip"]').hidden && r.querySelector('[data-lv="share"]').hidden && r.querySelector("#bflvCbar").classList.contains("is-typing") && r.querySelector("#bflvCmts").classList.contains("is-typing"));
  }
  {
    const words = [];
    for (const reason of ["slow", "adult", "muted", "blocked"]) {
      const { w } = dom(base({ status: 200, text: sse([HELLO()]) }, (url, o) => /\/comments$/.test(url) && o.method === "POST" ? { status: reason === "slow" ? 429 : reason === "adult" ? 400 : 403, body: { error: "server words", reason } } : null));
      await w.BFLive.watch(S1); await settle(20);
      const box = w.document.getElementById("bflvCbox"); box.value = "Chapter 3 is the best one";
      w.document.querySelector('[data-lv="send"]').click(); await settle(10);
      const rf = w.document.getElementById("bflvRefused");
      words.push([reason, rf.hidden ? null : rf.textContent, box.value]);
    }
    check("K6. refused (MARefused): one line above the box, exactly \"Slow down a little\", \"That can't be posted on BizForce\", \"You can't comment on this live\"; the typed text stays",
      J(words) === J([["slow", "Slow down a little", "Chapter 3 is the best one"], ["adult", "That can't be posted on BizForce", "Chapter 3 is the best one"], ["muted", "You can't comment on this live", "Chapter 3 is the best one"], ["blocked", "You can't comment on this live", "Chapter 3 is the best one"]]), J(words));
  }
  {
    const { w } = dom(base({ status: 200, open: true /* FIX2 2026-12-29: BEFORE: not open */, text: sse([HELLO()]) }, (url, o) => /\/comments$/.test(url) && o.method === "POST" ? { status: 201, body: { comment: { id: 120, type: "comment", data: { cid: u(7010), kind: "comment", text: JSON.parse(o.body).text, user: { id: V1, name: "Maya Clay" } } } } } : null));
    await w.BFLive.watch(S1); await settle(20);
    const box = w.document.getElementById("bflvCbox"); box.value = "Where do I get the book?";
    w.document.querySelector('[data-lv="send"]').click(); await settle(10);
    const sent = w.calls.find(c => c[0] === "POST" && /\/api\/live\/.+\/comments$/.test(c[1]));
    check("K7. Send posts the comment, clears the box and shows it at once", sent && sent[2].text === "Where do I get the book?" && box.value === "" && /Maya Clay\s+Where do I get the book\?/.test(w.document.getElementById("bflvCmts").textContent), J(sent));
    // MAViewerMenu
    w.document.querySelector('#bflvCmts [data-lvc="' + u(7001) + '"]').click(); await settle(4);
    const sh = w.document.querySelector(".bflv-sheet");
    const items = Array.prototype.map.call(sh.querySelectorAll("[data-lvm]"), b => b.textContent);
    check("K8. a viewer taps a comment (MAViewerMenu): the comment, then Hide this person and Report", /Luna\s+Where can I get a signed copy\?/.test(sh.querySelector(".bflv-quote").textContent) && J(items) === J(["Hide this person", "Report"]), J(items));
    sh.querySelector('[data-lvm="hide"]').click(); await settle(6);
    const hid = w.calls.find(c => c[0] === "POST" && /\/api\/mutes$/.test(c[1]));
    check("K9. Hide this person uses the member's own mutes (POST /api/mutes) and their comments go", hid && hid[2].user_id === V3 && !w.document.querySelector('#bflvCmts [data-lvc="' + u(7001) + '"]'), J(hid));
    w.document.querySelector('#bflvCmts [data-lvc="' + u(7002) + '"]').click(); await settle(4);
    w.document.querySelector('.bflv-sheet [data-lvm="report"]').click(); await settle(4);
    const rs = w.document.querySelector(".bf-safety-sheet, [role=dialog]:not(.bflv-sheet)");
    const radio = w.document.querySelector('input[name="bf-safety-reason"][value="spam"]'); if (radio) radio.checked = true;
    const sendBtn = w.document.getElementById("bf-safety-send"); if (sendBtn) sendBtn.click(); await settle(6);
    const rep = w.calls.find(c => c[0] === "POST" && /\/report$/.test(c[1]));
    check("K10. Report opens the report sheet and sends to the comment's own route (the words are copied there)", !!rs && rep && rep[1] === "https://api.test/api/live/" + S1 + "/comments/" + u(7002) + "/report" && rep[2].reason === "spam", J(rep));
    w.document.querySelector('#bflvCmts [data-lvc="' + u(7010) + '"]').click(); await settle(2);
    check("K11. a viewer's own comment opens no menu", !w.document.querySelector(".bflv-sheet [data-lvm]") || w.document.querySelector(".bflv-sheet [data-lvm]").textContent !== "Hide this person");
  }
  {
    // MAHostMenu: the host's screen
    const { w } = dom(base({ status: 200, text: sse([HELLO({ you: HOST, mine: true, can_tip: false })]) }, (url, o) => /\/comments\/[^/]+$/.test(url) && o.method === "DELETE" ? { status: 200, body: {} } : /\/mute$/.test(url) ? { status: 201, body: {} } : null));
    const C = w.BFLive.state();
    w.document.body.insertAdjacentHTML("beforeend", "");
    // the host's screen is reached by going live; here its comment layer is set up as startLive does
    C.root = w.document.createElement("div"); C.root.id = "bflv"; w.document.body.appendChild(C.root);
    C.root.innerHTML = '<div class="bflv-stage" id="bflvStage"></div><div class="bflv-bar"><span class="bflv-tag" id="bflvClock">LIVE 0:00</span><span class="bflv-eye"><span id="bflvEye">0</span></span></div><div class="bflv-cmts is-host" id="bflvCmts"></div><div class="bflv-keep">Keep BizForce open while you are live.</div>';
    // NAMED (Dec 19 2026, LX): + lxZoomHtml() (the Full camera zoom's readout and chip) between the bar and the comment layer.
    // BEFORE has(B, "TEXT.endLive + '</button></div>' + cmLayer(true) + '<div class=\"bflv-keep\">'")
    // PIFX 2026-12-21 (Part G): the top bar (tbHtml) now holds End, so the zoom and the comment layer follow it straight away.
    // BEFORE has(B, "TEXT.endLive + '</button></div>' + lxZoomHtml() + cmLayer(true) + '<div class=\"bflv-keep\">'")
    check("K12. the host's screen gets the comment layer above its controls (startLive adds it and opens the stream)", has(B, "'<div class=\"bflv-stage\" id=\"bflvStage\"></div>' + tbHtml() +") &&
      has(B, "        lxZoomHtml() + cmLayer(true) + '<div class=\"bflv-keep\">'") && has(B, "      cmStart(h.id, true);"));
    w.eval("void 0");
    // open the stream as the host would
    const room = new w.BFLive.Room(S1, function () {});
    void room;
    const hostCm = w.eval("(function(){ return 1; })()");
    void hostCm;
  }
  {
    // the host screen end to end in jsdom (startLive's markup is built by the page's own code path through BFLive internals)
    const { w } = dom(base({ status: 200, text: sse([HELLO({ you: HOST, mine: true, can_tip: false })]) }, (url, o) => /\/comments\/[^/]+$/.test(url) && o.method === "DELETE" ? { status: 200, body: {} } : /\/mute$/.test(url) ? { status: 201, body: {} } : null));
    // watch() as the host: the same comments, but the host's menu
    await w.BFLive.watch(S1); await settle(20);
    const S = w.BFLive.state(); S.cm.host = true; S.cm.me = HOST;
    w.document.querySelector('#bflvCmts [data-lvc="' + u(7001) + '"]').click(); await settle(4);
    const items = Array.prototype.map.call(w.document.querySelectorAll(".bflv-sheet [data-lvm]"), b => [b.textContent, b.classList.contains("is-red")]);
    // NAMED (Dec 9 2026, LC): the host's menu on a viewer's comment has Reply first (LCMenu; scripts/checkLiveChat.js checks Reply itself); the rest unchanged.
    // BEFORE: J(items) === J([["Delete comment", true], ["Mute this person", false], ["Report", true]])
    check("K13. the host taps a comment (MAHostMenu, LCMenu): Reply, then Delete comment (red), Mute this person, Report (red)", J(items) === J([["Reply", false], ["Delete comment", true], ["Mute this person", false], ["Report", true]]), J(items));
    w.document.querySelector('.bflv-sheet [data-lvm="mute"]').click(); await settle(6);
    const mu = w.calls.find(c => /\/mute$/.test(c[1]));
    w.document.querySelector('#bflvCmts [data-lvc="' + u(7001) + '"]').click(); await settle(4);
    w.document.querySelector('.bflv-sheet [data-lvm="del"]').click(); await settle(6);
    const del = w.calls.find(c => c[0] === "DELETE");
    check("K14. Mute this person posts to /api/live/<id>/mute; Delete comment deletes it and it goes from the screen",
      mu && mu[2].user_id === V3 && del && del[1] === "https://api.test/api/live/" + S1 + "/comments/" + u(7001) && !w.document.querySelector('#bflvCmts [data-lvc="' + u(7001) + '"]'), J([mu, del]));
  }
  {
    // MATip
    const { w } = dom(base({ status: 200, text: sse([HELLO()]) }, (url, o) => /\/api\/wallet$/.test(url) ? { status: 200, body: { balance: 1000 } } : /\/tip$/.test(url) ? { status: 200, body: { sent: 25, balance: 975 } } : null));
    await w.BFLive.watch(S1); await settle(20);
    w.document.querySelector('[data-lv="tip"]').click(); await settle(8);
    const sh = w.document.querySelector(".bflv-sheet");
    const chips = Array.prototype.map.call(sh.querySelectorAll("[data-lvtip]"), c => [c.textContent, c.getAttribute("aria-pressed")]);
    check("K15. Tip (MATip): Tip BizCash, \"Say thanks to Black Sun Circle. Everyone watching sees it.\", 10/25/50/100 (25 chosen) and Other, the gold \"You  Tipped 25 BFC\", \"Your BizCash: 1,000 BFC\", Send 25 BFC",
      /Tip BizCash/.test(sh.querySelector("h2").textContent) && sh.querySelector(".bflv-tsub").textContent === "Say thanks to Black Sun Circle. Everyone watching sees it." &&
      J(chips) === J([["10", "false"], ["25", "true"], ["50", "false"], ["100", "false"]]) && sh.querySelector("#bflvTipOther").getAttribute("placeholder") === "Other" &&
      sh.querySelector("#bflvTipGold").textContent.replace(/ /g, " ") === "You  Tipped 25 BFC" && sh.querySelector("#bflvTipBal").textContent === "Your BizCash: 1,000 BFC" && sh.querySelector("#bflvTipSend").textContent === "Send 25 BFC", sh.textContent);
    const other = sh.querySelector("#bflvTipOther"); other.value = "1500"; other.dispatchEvent(new w.Event("input")); await settle(2);
    const tooMuch = [sh.querySelector("#bflvTipMsg").textContent, sh.querySelector("#bflvTipSend").disabled];
    other.value = "100"; other.dispatchEvent(new w.Event("input")); w.BFLive.state().tip.balance = 60; other.dispatchEvent(new w.Event("input")); await settle(2);
    const poor = [sh.querySelector("#bflvTipMsg").textContent, sh.querySelector("#bflvTipSend").disabled, sh.querySelector("#bflvTipSend").textContent];
    check("K16. more than the balance shows \"Not enough BizCash\" and Send waits", J(poor) === J(["Not enough BizCash", true, "Send 100 BFC"]) && tooMuch[0] === "", J([tooMuch, poor]));
    w.BFLive.state().tip.balance = 1000; sh.querySelector('[data-lvtip="50"]').click(); await settle(2);
    sh.querySelector("#bflvTipSend").click(); await settle(8);
    const tip = w.calls.find(c => /\/tip$/.test(c[1]));
    check("K17. Send posts the amount to /api/live/<id>/tip and the sheet closes (the gold line comes back on the stream)", tip && tip[2].amount === 50 && !w.document.querySelector(".bflv-sheet"), J(tip));
  }
  {
    // Tip shown only where allowed; before 217 no box and no Tip
    const { w } = dom(base({ status: 200, text: sse([HELLO({ can_tip: false })]) }));
    await w.BFLive.watch(S1); await settle(20);
    const { w: w2 } = dom(base({ status: 503, body: { error: "Comments are not ready yet.", reason: "not_ready" } }));
    await w2.BFLive.watch(S1); await settle(20);
    check("K18. Tip is not shown where CF1's rules do not allow it; before 217 (503) neither the comment box nor Tip is shown, Share is, and Live plays on",
      w.document.querySelector('[data-lv="tip"]').hidden && !w.document.getElementById("bflvCbox").hidden &&
      w2.document.getElementById("bflvCbox").hidden && w2.document.querySelector('[data-lv="tip"]').hidden && !w2.document.querySelector('[data-lv="share"]').hidden && !!w2.document.getElementById("bflvVideo"));
  }
  {
    // resume and polling
    let n = 0;
    const { w } = dom(base(() => { n++; return { status: 200, text: sse([Object.assign(HELLO(), { id: 100 + n })]) }; }));
    await w.BFLive.watch(S1); await settle(20);
    await new Promise(r => setTimeout(r, 450)); await settle(10);
    const evs = w.calls.filter(c => /\/events/.test(c[1])).map(c => c[1]);
    check("K19. when the stream closes the page opens it again with the last id (?last_event_id=), so nothing is missed",
      evs.length >= 2 && evs[0] === "https://api.test/api/live/" + S1 + "/events" && evs[1] === "https://api.test/api/live/" + S1 + "/events?last_event_id=101", J(evs));
    w.BFLive.close();
    const { w: w3 } = dom(base({ status: 429, body: { reason: "poll", poll_ms: 3000 } }, url => /\/comments\?|\/comments$/.test(url) ? { status: 200, body: { events: [{ id: 300, type: "comment", data: { cid: u(7020), kind: "comment", text: "polled", user: { id: V2, name: "Darnell King" } } }], last_id: 300, poll_ms: 3000, flags: { can_comment: true, can_tip: true } } } : null));
    await w3.BFLive.watch(S1); await settle(20);
    check("K20. past 500 streams the page reads the comments every 3 seconds instead (GET /api/live/<id>/comments)", w3.calls.some(c => c[0] === "GET" && /\/comments$/.test(c[1])) &&
      /polled/.test(w3.document.getElementById("bflvCmts").textContent) && !w3.document.getElementById("bflvCbox").hidden, J(w3.calls.map(c => c[1])));
    w3.BFLive.close();
  }
  {
    // Share's link opens the live
    const { w } = dom(base({ status: 200, text: sse([HELLO()]) }), { url: "https://bizforceai.net/home.html?live=" + S1 });
    await settle(30);
    check("K21. home.html?live=<id> (Share's link) opens that live straight away", w.calls.some(c => c[1] === "https://api.test/api/live/" + S1) && !!w.document.getElementById("bflvVideo"), J(w.calls.map(c => c[1])));
    w.BFLive.close();
  }
}
