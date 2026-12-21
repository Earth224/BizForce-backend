"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveGuests.js — MGC (Dec 14 2026): Live guests (co-hosts), migrations
   223 and 224, lib/liveGuests.js, its hooks in lib/liveRoom.js, server.js and
   lib/live.js, and the page (scripts/bf-live.js; boards guests-1.png and
   guests-2.png), with the owner's answers of Dec 14 2026: no relay at launch,
   Boxes (the Dec 6 Corner stack, draggable, kept clear) as the default, video
   return with the sound-only fallback, Grid replacing the camera layouts.

     S. the server, over the in-memory database (scripts/_p23Db.js): who may
        ask (watchers only, never across a block, never banned, never one's
        own live; test accounts may), accept through live_guest_seat and at
        most 3, decline, invite (followers watching), join, leave, remove, the
        host's mute holding, the layout, WebRTC set-up relayed only between the
        host and a seated guest and never kept, drops held 30 s, failed joins
        counted once (never a test account; in memory before 224), the ICE
        servers (STUN; a Cloudflare relay only with both TURN settings, the
        documented call), the end and the sweep, before 223, the wiring, the
        migrations
     D. the page in headless Chromium (the real scripts/bf-live.js, served with
        any mutation): the host's bar (the LIVE pill and End live never move),
        the Guests sheet (spots bar, chips, Decline and a solid Accept, the
        LAYOUT picker), the Boxes stack and Grid cells, dragging kept clear,
        the HOST tag and red mic drawn into the stream, the tap menu, Request
        to join under the X and under a title, the guest's controls clear of
        the comments, Tip, Share and Gifts, every tap area 44 px, Talk's photo
        button 44 x 44 beside GIF
     B. a real live in Chromium over WebRTC (fake cameras, a tone per person):
        three guests connect, each hears everyone but themself (mix-minus),
        a muted guest leaves every mix, the sound-only fallback, a guest who
        cannot connect sees "Can't connect right now" and is counted, "You"
        over one's own tag, Remove and Leave

   Never the real database, never R2, never Cloudflare, never the network
   (everything runs on 127.0.0.1), no model. Needs Playwright's Chromium
   (PW_CHROMIUM_EXE); D and B fail, never pass, without it.
   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const http = require("http"), fs = require("fs"), path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const LIVE = "scripts/bf-live.js", FEED = "scripts/bf-feed.js", MOD = "moderation.html";
const GL = "@lib/liveGuests.js", RM = "@lib/liveRoom.js", LV = "@lib/live.js", SRV = "@server.js";
const M223 = "@supabase/migrations/223_mgc_live_guests.sql", M224 = "@supabase/migrations/224_mgc_live_guest_failures.sql";
const MUTATIONS = {
  // S
  "ask-across-block": [[GL, "    if (ctx.blocked.has(s.host_id)) return { refusal: fail(403, MESSAGES.blocked, \"blocked\") };", "    if (false) return { refusal: fail(403, MESSAGES.blocked, \"blocked\") };"]],
  "followers-only-open": [[GL, "    if (!(await L.canWatch(deps, ctx, s))) return { refusal: fail(404, MESSAGES.notFound, \"not_found\") };\n  }", "  }"]],
  "banned-may-ask": [[GL, "    if (a.host) return fail(400, MESSAGES.self, \"self\");\n    if (await banned(deps, userId)) return fail(403, MESSAGES.banned, \"banned\");\n    var mine", "    if (a.host) return fail(400, MESSAGES.self, \"self\");\n    var mine"]],
  "self-may-ask": [[GL, "    if (a.host) return fail(400, MESSAGES.self, \"self\");\n    if (await banned(deps, userId)) return fail(403, MESSAGES.banned, \"banned\");\n    var mine", "    if (await banned(deps, userId)) return fail(403, MESSAGES.banned, \"banned\");\n    var mine"]],
  "seat-memory-only": [[GL, "  var rpc = await deps.sb.rpc(\"live_guest_seat\", { p_stream: a.s.id, p_user: who });", "  var rpc = { error: null };"]],
  "fourth-to-database": [[GL, "  if (on >= MAX_ON) return fail(409, MESSAGES.full, \"full\");\n", ""]],
  "signal-anyone": [[GL, "    var ok = a.host ? SF.isUuid(to) && seated(to) : to === a.s.host_id && seated(userId);", "    var ok = a.host ? SF.isUuid(to) : to === a.s.host_id;"]],
  "signal-kept": [[GL, "    R.direct(hub, a.r, { type: \"signal\"", "    R.publish(hub, a.r, { type: \"signal\""]],
  "signal-to-all": [[RM, "  r.clients.forEach(function (client) { if (wants(client, ev)) client.now.push(ev); });", "  r.clients.forEach(function (client) { client.now.push(ev); });"]],
  "signal-any-size": [[GL, "    if (text.length > SIGNAL_MAX) return fail(400, MESSAGES.signal, \"too_big\");\n", ""]],
  "signal-no-rate": [[GL, "    if (list.length >= SIGNAL_PER_WINDOW) return fail(429, MESSAGES.slow, \"slow\");\n", ""]],
  "host-mute-undone": [[GL, "    if (!on && row.hostMuted) return fail(403, MESSAGES.hostMuted, \"host_muted\");\n", ""]],
  "anyone-mutes": [[GL, "async function mute(deps, hub, userId, id, body) {\n  return run(deps, hub, async function () {\n    var a = await stage(deps, hub, userId, id, { host: true });", "async function mute(deps, hub, userId, id, body) {\n  return run(deps, hub, async function () {\n    var a = await stage(deps, hub, userId, id);"]],
  "layout-anything": [[GL, "    if (LAYOUTS.indexOf(want) === -1) return fail(400, MESSAGES.badLayout, \"bad_layout\", { field: \"layout\" });\n", ""]],
  "drop-is-leave": [[GL, "  await setState(deps, r.g, row, \"dropped\");", "  await setState(deps, r.g, row, \"left\");"]],
  "fail-counts-tests": [[GL, "    if (first && !(await isTest(deps, who))) counted", "    if (first) counted"]],
  "turn-with-id-only": [[GL, "  if (!id || !secret || typeof deps.fetch !== \"function\")", "  if (!id || typeof deps.fetch !== \"function\")"]],
  "turn-ttl-too-long": [[GL, "const TURN_TTL = 86400;", "const TURN_TTL = 259200;"]],
  "end-leaves-open": [[RM, "  if (hub.guestHooks) { try { await hub.guestHooks.ended(deps, hub, row); }", "  if (false) { try { await hub.guestHooks.ended(deps, hub, row); }"]],
  "sweep-leaves-open": [[RM, "  if (hub.guestHooks) { try { out.guests = await hub.guestHooks.sweep(deps); }", "  if (false) { try { out.guests = await hub.guestHooks.sweep(deps); }"]],
  "hello-no-guests": [[RM, "    if (G) { var gh = G.hello(r, userId, host); if (gh) hello.guests = gh; }", "    if (false) { var gh = G.hello(r, userId, host); if (gh) hello.guests = gh; }"]],
  "waiting-to-everyone": [[GL, "    R.publish(hub, a.r, { type: \"guest_requests\", hostOnly: true, data: { waiting: waiting(a.g), from:", "    R.publish(hub, a.r, { type: \"guest_requests\", data: { waiting: waiting(a.g), from:"]],
  "invite-anyone": [[GL, "    var p = here.find(function (x) { return x.id === who; });\n    if (!p) return fail(409, MESSAGES.notFollower, \"not_follower\");", "    var p = here.find(function (x) { return x.id === who; }) || { id: who, name: \"A member\" };"]],
  // D
  // PIFX 2026-12-21: the Guests pill is a 40 px button in the new top bar, so its two mutations aim there. BEFORE: pill-squeezes-end
  // made the old pill rigid so it pushed End live
  "guests-loses-circle": [[LIVE, "\"#bflv .bflv-tbr1 .bflv-gpill.bflv-tbi{flex:none;", "\"#bflv .bflv-tbr1 .bflv-gpill.bflv-tbi-gone{flex:none;"]],
  "guests-tap-40": [[LIVE, "\"#bflv .bflv-tbr1 .bflv-gpill.bflv-tbi::before{left:50%;right:auto;top:50%;bottom:auto;width:44px;height:44px;", "\"#bflv .bflv-tbr1 .bflv-gpill.bflv-tbi::before{left:50%;right:auto;top:50%;bottom:auto;width:40px;height:40px;"]],
  "boxes-on-left": [[LIVE, "    for (var i = 0; i < n; i++) out.push([GREF.w - GBOX.right - w,", "    for (var i = 0; i < n; i++) out.push([GBOX.right,"]],
  "corner-overlap": [[LIVE, "    if (cam === \"right\") { top = 265;", "    if (false) { top = 265;"]],
  // NAMED (Dec 15 2026, FX4): the anchor follows gClamp's real leftBottom. BEFORE "    if (x < GCLEAR.leftX && y + h > GCLEAR.leftBottom) y = Math.max(GCLEAR.top, GCLEAR.leftBottom - h);\n"
  // NAMED (Dec 16 2026, FX5): the anchor follows gClamp's leftX. BEFORE "    if (x < GCLEAR.leftX && y + h > leftBottom) y = Math.max(GCLEAR.top, leftBottom - h);\n"
  "drag-over-comments": [[LIVE, "    if (x < leftX && y + h > leftBottom) y = Math.max(GCLEAR.top, leftBottom - h);\n", ""]],
  // NAMED (Dec 16 2026, FX5): the owner's two decisions undone: the Corner right SE stack kept at 72 x 104 (or at 64 x 92 with the 8 gaps); the stack never
  // narrowed beside the comment list; the left-side drag line fixed at 270. BEFORE (none)
  "se-stack-72-floor": [[LIVE, "    if (lim && cam === \"right\" && n === GMAX && top + n * h + (n - 1) * gap > bottom) {", "    if (false) {"]],
  "se-stack-gap-8": [[LIVE, "      if (h < GBOX_SE.h) { gap = GBOX_SE.gap;", "      if (h < GBOX_SE.h) { gap = GBOX.gap;"]],
  "stack-over-comments": [[LIVE, "    if (n > 0 && w > wMax && top + n * h + (n - 1) * gap > (lim ? lim.leftBottom : GCLEAR.leftBottom)) {", "    if (false) {"]],
  "drag-line-fixed-270": [[LIVE, "    var leftX = lim && lim.leftX > GCLEAR.leftX ? lim.leftX : GCLEAR.leftX;\n", "    var leftX = GCLEAR.leftX;\n"]],
  "grid-keeps-photo": [[LIVE, "    var p = gGrid(h) ? null : h.lay.photo; if (!p) { ph.hidden = true;", "    var p = h.lay.photo; if (!p) { ph.hidden = true;"]],
  // NAMED (Dec 15 2026, FX3): the anchor follows the host tag's added t.tagTop. BEFORE "r.tag = gTag(g, r, k, me.name || TEXT.gYou, true, false);"
  "no-host-tag": [[LIVE, "r.tag = gTag(g, r, k, me.name || TEXT.gYou, true, false, t.tagTop);", "r.tag = gTag(g, r, k, me.name || TEXT.gYou, false, false, t.tagTop);"]],
  "no-muted-mic": [[LIVE, "    if (muted) {\n      var mx = cx + nw + pad + 7 * k", "    if (false) {\n      var mx = cx + nw + pad + 7 * k"]],
  "accept-not-solid": [[LIVE, "border-radius:18px;border:0;background:#22D3EE;color:#070B18;font-family:inherit;font-size:13.5px;font-weight:800;flex:none;cursor:pointer}", "border-radius:18px;border:0;background:transparent;color:#FFFFFF;font-family:inherit;font-size:13.5px;font-weight:800;flex:none;cursor:pointer}"]],
  "menu-no-profile": [[LIVE, "      '<button type=\"button\" role=\"menuitem\" class=\"bflv-gmi\" data-lv=\"g-profile\" data-uid=\"' + esc(uid) + '\">' + TEXT.gProfile + '</button>' +\n", ""]],
  "pill-over-title": [[LIVE, "    if (j) j.style.top = top === null ? \"\" : top + \"px\";", "    if (j) j.style.top = \"\";"]],
  "pill-on-own-live": [[LIVE, "    b.hidden = !(G.snap && gOk() && !st.mine && !guest && me.state !== \"invited\");", "    b.hidden = !(G.snap && gOk() && !guest && me.state !== \"invited\");"]],
  "controls-over-boxes": [[LIVE, "\".bflv-gctl{position:absolute;left:12px;top:calc(152px + env(safe-area-inset-top, 0px));", "\".bflv-gctl{position:absolute;right:13px;top:calc(152px + env(safe-area-inset-top, 0px));"]],
  // NAMED (Dec 14 2026, MGCB): the three board fixes. BEFORE none
  "grid-2x2-tall": [[LIVE, "  var GGRID4 = [[8, 100, 185, 208], [197, 100, 185, 208], [8, 314, 185, 208], [197, 314, 185, 208]];", "  var GGRID4 = [[8, 100, 185, 296], [197, 100, 185, 296], [8, 402, 185, 296], [197, 402, 185, 296]];"]],
  // NAMED (Dec 14 2026, FX2): the Grid fitted to the real screen. BEFORE (none)
  // NAMED (Dec 15 2026, FX3): the anchor follows gTiles' new line. BEFORE "var fit = on.length === 1 ? null : gFitGrid(h), cells" -> GGRID4
  "grid-fixed-208": [[LIVE, "var one = on.length === 1, fit = gFitGrid(h, one), cells", "var one = on.length === 1, fit = { cells: one ? GGRID1 : GGRID4, tagTop: false }, cells"]],
  // NAMED (Dec 15 2026, FX3): a pinned product ignored; Grid with 1 guest never sized. BEFORE (none)
  // NAMED (Dec 15 2026, FX4): the anchor takes gFitGrid's next lines (gBoxLim reads has-prod the same way). BEFORE its first line alone
  "ignores-has-prod": [[LIVE, "var root = S.root, prod = !!(root && root.classList.contains(\"has-prod\"));\n    if (!c || c.sw !== sw || c.sh !== sh || c.prod !== prod || now - c.at > 500) {\n      var bar = gBar();", "var root = S.root, prod = false;\n    if (!c || c.sw !== sw || c.sh !== sh || c.prod !== prod || now - c.at > 500) {\n      var bar = gBar();"]],
  // NAMED (Dec 15 2026, FX4): the 1-guest tiles ignore the pinned product (gGrid1For's end as if none). BEFORE the anchor
  // "    if (!prod || !(sw > 0) || !(sh > 0)) return { cells: GGRID1, tagTop: false };" -> "    return { cells: GGRID1, tagTop: false };" (now grid1-always)
  "prod-1guest-unsized": [[LIVE, "Math.floor(gGridEnd(sh, bar, prod) - GGRID1[0][1])", "Math.floor(gGridEnd(sh, bar, false) - GGRID1[0][1])"]],
  // NAMED (Dec 15 2026, FX4): Grid with 1 guest is GGRID1 always; sized only with a product (FX3); the boxes' fixed 648 (and 484) limits; a stack that never shrinks
  "grid1-always": [[LIVE, "    if (!(sw > 0) || !(sh > 0)) return { cells: GGRID1, tagTop: false };", "    return { cells: GGRID1, tagTop: false };"]],
  "grid1-only-with-prod": [[LIVE, "    if (!(sw > 0) || !(sh > 0)) return { cells: GGRID1, tagTop: false };", "    if (!prod || !(sw > 0) || !(sh > 0)) return { cells: GGRID1, tagTop: false };"]],
  "boxes-fixed-648": [[LIVE, "    return { bottom: Math.min(GCLEAR.bottom, Math.floor(GREF.h * (edge - GGRID_LIST.gap) / sh)), leftBottom:", "    return { bottom: GCLEAR.bottom, leftBottom:"]],
  "boxes-left-fixed-484": [[LIVE, "leftBottom: Math.min(GCLEAR.leftBottom, Math.floor(GREF.h * (listTop - GGRID_LIST.gap) / sh)) };", "leftBottom: GCLEAR.leftBottom };"]],
  "stack-never-shrinks": [[LIVE, "    if (n > 0 && top + n * h + (n - 1) * GBOX.gap > bottom) {", "    if (false) {"]],
  "fit-ignores-bar": [[LIVE, "(bar > 0 ? bar : 0)", "0"]],
  "tags-not-top": [[LIVE, "y = top ? r[1] + 6 * k : r[1] + r[3] - 6 * k - th;", "y = r[1] + r[3] - 6 * k - th;"]],
  "no-140-floor": [[LIVE, "    if (tagTop) h = GGRID_MIN;\n", ""]],
  "grid-262": [[LIVE, "  var GGRID4 = [[8, 100, 185, 208], [197, 100, 185, 208], [8, 314, 185, 208], [197, 314, 185, 208]];", "  var GGRID4 = [[8, 100, 185, 262], [197, 100, 185, 262], [8, 368, 185, 262], [197, 368, 185, 262]];"]],
  "sheet-navy": [[LIVE, "\".bflv-gsheet{isolation:isolate;background:rgba(0,0,0,.74);", "\".bflv-gsheet{isolation:isolate;background:#0D1328;"]],
  "sheet-no-stars": [[LIVE, "      var s = sheet(gStars() + '<div class=\"bflv-gbody\">'", "      var s = sheet('<div class=\"bflv-gbody\">'"]],
  "chip-filled": [[LIVE, "\".bflv-gchip[aria-pressed=true]{background:rgba(0,0,0,.45);border:1.5px solid #22D3EE;color:#FFFFFF;padding:0 13.5px}\",", "\".bflv-gchip[aria-pressed=true]{}\","]],
  "talk-photo-36": [[FEED, "\"#bfp-talk .bfp-tool:has(~ .bfp-tool:not([hidden]))::before{right:0;left:-8px}\",", "\"#bfp-talk .bfp-tool:has(~ .bfp-tool:not([hidden]))::before{right:0}\","]],
  // B
  "mixminus-own-voice": [[LIVE, "      ps.forEach(function (q) { if (q !== p && q.gain) q.gain.connect(p.dest); });", "      ps.forEach(function (q) { if (q.gain) q.gain.connect(p.dest); });"]],
  "muted-still-mixed": [[LIVE, "p.gain.gain.value = muted[p.uid] ? 0 : 1;", "p.gain.gain.value = 1;"]],
  // NAMED (Dec 15 2026, FX2): B5 times the host's decision and the guest's follow. BEFORE (none)
  "stall-too-soon": [[LIVE, "      if (self.still >= G_STALL_MS) gSoundOnly(self);", "      if (self.still >= 2000) gSoundOnly(self);"]],
  "guest-ignores-sound": [[LIVE, "    else if (d.mode === \"sound\") gGuestSound();", "    else if (false) gGuestSound();"]],
  "no-sound-only": [[LIVE, "      if (self.still >= G_STALL_MS) gSoundOnly(self);", "      if (false) gSoundOnly(self);"]],
  "no-connect-timeout": [[LIVE, "    gp.fail = setTimeout(function () { if (G.gp === gp && gp.state !== \"connected\") gFailed(); }, G_CONNECT_MS);", "    gp.fail = 0;"]],
  "you-not-covering": [[LIVE, "    y.style.width = Math.round(t[2] * m.s) + \"px\";", "    y.style.width = \"\";"]]
};
const T = H.setup(__filename, MUTATIONS, [LIVE, FEED, MOD, GL, RM, LV, SRV, M223, M224]);
const { check, J, has, FILES } = T;
const R = T.libRequire("./lib/liveRoom");
const G = T.libRequire("./lib/liveGuests");
const L = T.libRequire("./lib/live");
const FRONT = H.FRONTEND;
const ONLY = (process.env.GUESTS_ONLY || "SDB").toUpperCase();

const u = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const HOST = u(1), G1 = u(11), G2 = u(12), G3 = u(13), V4 = u(14), TESTER = u(15), BLK = u(16), BAN = u(17), STRANGER = u(18), HOSTB = u(19);
const S1 = u(500), SF = u(501), SEND = u(502);
const NAMES = { [HOST]: "Earth Rose", [G1]: "Darnell King", [G2]: "Luna Sweets", [G3]: "Maya Clay", [V4]: "Sam Ortiz", [TESTER]: "Test Account", [HOSTB]: "Other Host" };
const TONES = { [HOST]: 440, [G1]: 554, [G2]: 659, [G3]: 784, [V4]: 880 };

function world(opts) {
  opts = opts || {};
  const T0 = new Date(Date.now() - 60000).toISOString();
  const people = [HOST, G1, G2, G3, V4, TESTER, BLK, BAN, STRANGER, HOSTB];
  const live = (id, host, extra) => Object.assign({ id, host_id: host, title: opts.title === undefined ? "Reading chapter 3" : opts.title, audience: "public", state: "live", piece_ms: 1000,
    started_at: T0, t0: T0, heartbeat_at: T0, next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null, guest_layout: "boxes" }, extra || {});
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: NAMES[id] || "Member " + i, avatar_url: null })),
    profiles: [], follows: [{ follower_id: G3, following_id: HOST }, { follower_id: V4, following_id: HOST }, { follower_id: TESTER, following_id: HOST }, { follower_id: G1, following_id: HOSTB }],
    member_blocks: [{ blocker_id: HOST, blocked_id: BLK }], member_mutes: [], moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [live(S1, HOST), live(SF, HOSTB, { audience: "followers" }), live(SEND, HOST, { state: "ended", ended_at: T0, ended_by: "host" })],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: [],
    live_guests: opts.no223 ? undefined : [], live_guest_failures: opts.no224 ? undefined : []
  });
  if (opts.no223) delete db.t.live_guests;
  if (opts.no224) delete db.t.live_guest_failures;
  const W = { db, rpcs: [], alerts: [], fetches: [], clock: null };
  const orig = db.client.from.bind(db.client);
  db.client.from = function (t) {
    if ((opts.no223 && t === "live_guests") || (opts.no224 && t === "live_guest_failures")) {
      const err = { data: null, error: { code: "42P01", message: "relation \"public." + t + "\" does not exist" } };
      const b = new Proxy({}, { get: (o, k) => k === "then" ? (ok => ok(err)) : () => b });
      return b;
    }
    return orig(t);
  };
  db.client.rpc = async function (name, args) {
    W.rpcs.push({ name, args });
    if (name === "live_guest_seat") {   // 223d's rules, as the database holds them
      if (opts.no223) return { data: null, error: { code: "PGRST202", message: "Could not find the function public.live_guest_seat" } };
      const s = db.t.live_streams.find(x => x.id === args.p_stream);
      if (!s || s.state !== "live") return { data: null, error: { code: "P0001", message: "live_not_found: this live is not available" } };
      if (s.host_id === args.p_user) return { data: null, error: { code: "P0001", message: "self_guest: the host cannot be their own guest" } };
      const row = db.t.live_guests.find(x => x.stream_id === s.id && x.user_id === args.p_user && (x.state === "requested" || x.state === "invited"));
      if (!row) return { data: null, error: { code: "P0001", message: "not_asked: this person has not asked to join and was not invited" } };
      if (db.t.live_guests.filter(x => x.stream_id === s.id && (x.state === "on" || x.state === "dropped")).length > 2) return { data: null, error: { code: "P0001", message: "full: 3 guests are already on screen" } };
      row.state = "on"; row.decided_at = new Date().toISOString();
      return { data: "on", error: null };
    }
    if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null };
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.hub = G.attach(R.newHub({ timers: opts.timers === true }));
  W.deps = { sb: db.client, env: Object.assign({ LIVE_ENABLED: "true", R2_ACCOUNT_ID: "a", R2_ACCESS_KEY_ID: "b", R2_SECRET_ACCESS_KEY: "c", R2_LIVE_BUCKET: "d" }, opts.env || {}),
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async id => id === TESTER, banned: async id => id === BAN,
    alerts: { raise: async (key, info) => { W.alerts.push({ key, info }); return { sent: true }; } },
    fetch: async (url, o) => { W.fetches.push({ url, o }); return W.answer ? W.answer(url, o) : { status: 500, json: async () => ({}) }; } };
  if (opts.now) W.deps.now = opts.now;
  W.deps.room = R.hooks(W.deps, W.hub);
  W.rows = who => db.t.live_guests.filter(x => !who || x.user_id === who);
  return W;
}
/* A fake event stream (as checkLiveComments'), for the server's own events. */
function stream(W, who, id) {
  const c = { chunks: [], fns: [] };
  c.res = { writeHead() {}, write(t) { c.chunks.push(t); return true; }, end() {}, on(ev, fn) { if (ev === "close") c.fns.push(fn); }, flushHeaders() {} };
  c.req = { on(ev, fn) { if (ev === "close") c.fns.push(fn); } };
  c.open = async () => { c.r = await R.openEvents(W.deps, W.hub, who, id, null, c.req, c.res); return c; };
  c.close = () => c.fns.forEach(f => f());
  c.blocks = () => c.chunks.join("").split("\n\n").filter(Boolean).map(b => { const o = { event: "message", data: null }; b.split("\n").forEach(l => { if (l.indexOf("event: ") === 0) o.event = l.slice(7); else if (l.indexOf("data: ") === 0) o.data = JSON.parse(l.slice(6)); }); return o; });
  c.hello = () => (c.blocks().find(b => b.event === "hello") || {}).data;
  c.events = () => [].concat.apply([], c.blocks().filter(b => b.event === "batch").map(b => b.data));
  c.of = t => c.events().filter(e => e.type === t);
  return c;
}
function flush(W, id) { const r = W.hub.rooms.get(id); if (r) R.tick(W.deps, W.hub, r); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function serverChecks() {
  console.log("\n══ S. the server ══");
  {
    const W = world();
    const host = await stream(W, HOST, S1).open(), g1 = await stream(W, G1, S1).open(), v4 = await stream(W, V4, S1).open();
    const hl = host.hello();
    check("S1. hello carries the guests (layout boxes, none on, 3 spots) and, for the host, the waiting count; for a viewer their own state",
      hl && hl.guests && hl.guests.layout === "boxes" && hl.guests.on.length === 0 && hl.guests.spots_open === 3 && hl.guests.waiting === 0 &&
      g1.hello().guests.me.state === null && g1.hello().guests.waiting === undefined, J([hl && hl.guests, g1.hello().guests]));
    const r1 = await G.request(W.deps, W.hub, G1, S1), again = await G.request(W.deps, W.hub, G1, S1);
    const self = await G.request(W.deps, W.hub, HOST, S1), ban = await G.request(W.deps, W.hub, BAN, S1), blk = await G.request(W.deps, W.hub, BLK, S1);
    const tst = await G.request(W.deps, W.hub, TESTER, S1);
    flush(W, S1);
    check("S2. a viewer asks (201 requested); again is 409 already_requested; the host 400 self; a banned account 403 banned; across a block 403 blocked; a test account may ask",
      r1.status === 201 && r1.body.state === "requested" && again.status === 409 && again.body.reason === "already_requested" && self.status === 400 && self.body.reason === "self" &&
      ban.status === 403 && ban.body.reason === "banned" && blk.status === 403 && blk.body.reason === "blocked" && tst.status === 201 &&
      W.rows(HOST).length === 0 && W.rows(BAN).length === 0 && W.rows(BLK).length === 0, J([r1, again.body, self.body, ban.body, blk.body, tst.status]));
    const fo = await G.request(W.deps, W.hub, STRANGER, SF), fok = await G.request(W.deps, W.hub, G1, SF), ended = await G.request(W.deps, W.hub, G2, SEND);
    check("S3. a followers-only live: a follower may ask, anyone else 404 (as for watching); an ended live 410",
      fo.status === 404 && fok.status === 201 && ended.status === 410, J([fo, fok.status, ended.status]));
    const wq = host.of("guest_requests"), vq = v4.of("guest_requests").concat(g1.of("guest_requests"));
    check("S4. the host's count goes up with each request (only the host gets it); the asker gets their own state only",
      wq.length >= 2 && wq[wq.length - 1].data.waiting === 2 && vq.length === 0 && g1.of("guest_me").length === 1 && g1.of("guest_me")[0].data.state === "requested" && v4.of("guest_me").length === 0,
      J([wq.map(e => e.data.waiting), vq.length, g1.of("guest_me")]));
    const notHost = await G.accept(W.deps, W.hub, G1, S1, { user_id: TESTER });
    const acc = await G.accept(W.deps, W.hub, HOST, S1, { user_id: G1 });
    flush(W, S1);
    const seatCall = W.rpcs.find(x => x.name === "live_guest_seat");
    check("S5. only the host accepts (403 not_host); Accept seats through live_guest_seat (the stream and the person) and the row is on, decided",
      notHost.status === 403 && notHost.body.reason === "not_host" && acc.status === 200 && seatCall && seatCall.args.p_stream === S1 && seatCall.args.p_user === G1 &&
      W.rows(G1).filter(x => x.stream_id === S1)[0].state === "on" && !!W.rows(G1).filter(x => x.stream_id === S1)[0].decided_at, J([notHost.body, acc, W.rows(G1)]));
    const seen = v4.of("guests"), mine = g1.of("guest_me");
    check("S6. everyone gets who is on screen (in order, with names); the guest gets their own state on with the host's id",
      seen.length && seen[seen.length - 1].data.on.map(x => x.name).join() === "Darnell King" && seen[seen.length - 1].data.host.name === "Earth Rose" &&
      mine[mine.length - 1].data.state === "on" && mine[mine.length - 1].data.host_id === HOST, J([seen.map(e => e.data), mine]));
    // two more, then a fourth refused before the database is asked
    await G.request(W.deps, W.hub, G2, S1); await G.request(W.deps, W.hub, G3, S1); await G.request(W.deps, W.hub, V4, S1);
    await G.accept(W.deps, W.hub, HOST, S1, { user_id: G2 }); await G.accept(W.deps, W.hub, HOST, S1, { user_id: G3 });
    const before = W.rpcs.filter(x => x.name === "live_guest_seat").length;
    const four = await G.accept(W.deps, W.hub, HOST, S1, { user_id: V4 });
    check("S7. at most 3 on screen: a fourth Accept is 409 full (\"3 guests are already on screen.\") and never reaches the database",
      four.status === 409 && four.body.reason === "full" && four.body.error === "3 guests are already on screen." && W.rpcs.filter(x => x.name === "live_guest_seat").length === before &&
      W.rows(V4)[0].state === "requested", J([four, before]));
    // the database's own refusal is read (two accepts at once: the room thought there was a spot)
    W.hub.rooms.get(S1).g.rows.get(G3).state = "requested";
    const raced = await G.accept(W.deps, W.hub, HOST, S1, { user_id: V4 });
    W.hub.rooms.get(S1).g.rows.get(G3).state = "on";
    check("S8. when the database says full (live_guest_seat's own count), the answer is 409 full and nothing changes",
      raced.status === 409 && raced.body.reason === "full" && W.rows(V4)[0].state === "requested", J([raced, W.rows(V4)]));
    const dec = await G.decline(W.deps, W.hub, HOST, S1, { user_id: V4 }); flush(W, S1);
    const v4me = v4.of("guest_me");
    check("S9. Decline: declined, with both times (223's rule); the person is told declined",
      dec.status === 200 && W.rows(V4)[0].state === "declined" && !!W.rows(V4)[0].decided_at && !!W.rows(V4)[0].ended_at && v4me[v4me.length - 1].data.state === "declined", J([dec, W.rows(V4), v4me]));
    // signalling
    const big = { sdp: { type: "offer", sdp: "x".repeat(17000) } };
    const s1 = await G.signal(W.deps, W.hub, HOST, S1, { to: G1, data: { sdp: { type: "answer", sdp: "v=0" } } });
    const s2 = await G.signal(W.deps, W.hub, G1, S1, { to: HOST, data: { cand: { candidate: "c" } } });
    const s3 = await G.signal(W.deps, W.hub, V4, S1, { to: HOST, data: { sdp: {} } });
    const s4 = await G.signal(W.deps, W.hub, G1, S1, { to: G2, data: { sdp: {} } });
    const s5 = await G.signal(W.deps, W.hub, HOST, S1, { to: V4, data: { sdp: {} } });
    const s6 = await G.signal(W.deps, W.hub, G1, S1, { to: HOST, data: big });
    flush(W, S1);
    const ring = W.hub.rooms.get(S1).ring.filter(e => e.type === "signal");
    check("S10. WebRTC set-up goes only between the host and a seated guest (a viewer, guest to guest, host to a viewer: 403); at most 16,000 characters",
      s1.status === 202 && s2.status === 202 && s3.status === 403 && s4.status === 403 && s5.status === 403 && s6.status === 400 && s6.body.reason === "too_big", J([s1, s2, s3, s4, s5, s6].map(x => [x.status, x.body.reason])));
    check("S11. a signal reaches only its one person and is never kept for resuming",
      g1.of("signal").length === 1 && g1.of("signal")[0].data.from === HOST && host.of("signal").length === 1 && v4.of("signal").length === 0 && ring.length === 0,
      J([g1.of("signal").length, host.of("signal").length, v4.of("signal").length, ring.length]));
    let last = null;
    for (let i = 0; i < 305; i++) last = await G.signal(W.deps, W.hub, G2, S1, { to: HOST, data: { cand: { candidate: "c" + i } } });
    check("S12. at most 300 set-up messages in 10 seconds per person (429 slow)", last.status === 429 && last.body.reason === "slow", J(last));
    // mute: the host's holds
    const mNot = await G.mute(W.deps, W.hub, G1, S1, { user_id: G2, muted: true });
    const m1 = await G.mute(W.deps, W.hub, HOST, S1, { user_id: G2, muted: true });
    const un = await G.mic(W.deps, W.hub, G2, S1, { muted: false });
    const selfMute = await G.mic(W.deps, W.hub, G1, S1, { muted: true }), selfUn = await G.mic(W.deps, W.hub, G1, S1, { muted: false });
    flush(W, S1);
    const g2row = W.rows(G2)[0];
    check("S13. only the host mutes a guest (403); the host's mute holds (the guest's own unmute is 403 host_muted); a guest mutes and unmutes their own mic",
      mNot.status === 403 && m1.status === 200 && g2row.muted === true && un.status === 403 && un.body.reason === "host_muted" && un.body.error === "The host muted your mic." &&
      selfMute.status === 200 && selfUn.status === 200 && W.rows(G1).filter(x => x.stream_id === S1)[0].muted === false, J([mNot.status, m1, un, selfMute.status, selfUn.status]));
    // NAMED (Dec 16 2026, LDV): one of the 8 desktop layouts (spotlight) accepted first, then grid. BEFORE grid alone
    const spot = await G.layout(W.deps, W.hub, HOST, S1, { layout: "spotlight" }), spotKept = W.db.t.live_streams.find(s => s.id === S1).guest_layout;
    const lay = await G.layout(W.deps, W.hub, HOST, S1, { layout: "grid" }), bad = await G.layout(W.deps, W.hub, HOST, S1, { layout: "stack" }), notH = await G.layout(W.deps, W.hub, G1, S1, { layout: "boxes" });
    flush(W, S1);
    const vg = v4.of("guests");
    // NAMED (Dec 16 2026, LDV): the 8 layouts (lib/liveGuests.js LAYOUTS; checkLiveDesktop S1 and S2 take each). BEFORE "boxes or grid only"
    check("S14. the layout: one of the 8 only (400), the host only (403), kept on live_streams.guest_layout and sent to everyone",
      spot.status === 200 && spotKept === "spotlight" && lay.status === 200 && bad.status === 400 && notH.status === 403 && W.db.t.live_streams.find(s => s.id === S1).guest_layout === "grid" && vg[vg.length - 1].data.layout === "grid",
      J([lay, bad.status, notH.status]));
    // drop and back
    g1.close(); flush(W, S1);
    await sleep(20);
    const dropped = W.rows(G1).filter(x => x.stream_id === S1)[0].state;
    const back = await stream(W, G1, S1).open();
    const rejoined = W.rows(G1).filter(x => x.stream_id === S1)[0].state;
    check("S15. a guest whose stream closes is dropped (\"Reconnecting\") and keeps the seat; back, they are on again",
      dropped === "dropped" && rejoined === "on" && back.hello().guests.me.state === "on", J([dropped, rejoined]));
    // remove and leave
    const rem = await G.remove(W.deps, W.hub, HOST, S1, { user_id: G3 }), lv = await G.leave(W.deps, W.hub, G2, S1);
    check("S16. Remove from Live: removed (ended, unmuted); Leave: left; both told; the spot opens",
      rem.status === 200 && W.rows(G3)[0].state === "removed" && !!W.rows(G3)[0].ended_at && lv.status === 200 && W.rows(G2)[0].state === "left" && W.rows(G2)[0].muted === false &&
      G.snapshot(W.hub.rooms.get(S1).g).spots_open === 2, J([W.rows(G3), W.rows(G2)]));
    // invite: followers watching only
    const tstS = await stream(W, TESTER, S1).open();
    const withdrawn = await G.leave(W.deps, W.hub, TESTER, S1);   // the test account asked in S2; asking again later is by invite
    const i1 = await G.invite(W.deps, W.hub, HOST, S1, { user_id: G2 });
    const listH = await G.list(W.deps, W.hub, HOST, S1);
    const i2 = await G.invite(W.deps, W.hub, HOST, S1, { user_id: TESTER });
    flush(W, S1);
    const inv = tstS.of("guest_me");
    const j0 = await G.join(W.deps, W.hub, V4, S1), j1 = await G.join(W.deps, W.hub, TESTER, S1);
    check("S17. Invite: only a follower whose stream is open on this live (G2 does not follow: 409); the list shows them; the invited person is told with the host's name and may Join",
      i1.status === 409 && listH.body.followers_watching.some(x => x.id === TESTER) && !listH.body.followers_watching.some(x => x.id === G2) &&
      i2.status === 201 && inv.length && inv[inv.length - 1].data.state === "invited" && inv[inv.length - 1].data.host.name === "Earth Rose" &&
      withdrawn.status === 200 && j0.status === 409 && j0.body.reason === "not_invited" && j1.status === 200 && W.rows(TESTER).filter(x => x.state === "on").length === 1, J([i1.body, i2, inv, j0.body, j1.status]));
    // the end
    await L.end(W.deps, HOST, S1, { last: 5 });
    const open = W.rows().filter(x => x.stream_id === S1 && ["requested", "invited", "on", "dropped"].indexOf(x.state) !== -1);
    check("S18. the live ends: every open guest row is ended", open.length === 0 && W.rows(G1).filter(x => x.stream_id === S1)[0].state === "ended", J(W.rows()));
    tstS.close(); back.close(); host.close(); v4.close();
  }
  {
    const W = world();
    W.db.t.live_guests.push({ id: u(900), stream_id: SEND, user_id: G1, state: "on", muted: false, created_at: new Date().toISOString(), decided_at: new Date().toISOString(), ended_at: null });
    const sw = await W.deps.room.sweep();
    check("S19. the 45-second job ends guest rows left open on a live that is no longer live", W.rows(G1)[0].state === "ended" && sw.guests && sw.guests.ended === 1, J([sw, W.rows(G1)]));
  }
  {
    // held seats, with the timers caught
    const caught = [], st = global.setTimeout;
    global.setTimeout = function (fn, ms) { if (ms === G.HOLD_MS) { caught.push(fn); return { unref() {} }; } return st.apply(this, arguments); };
    const W = world({ timers: true });
    const g = await stream(W, G1, S1).open();
    await G.request(W.deps, W.hub, G1, S1); await G.accept(W.deps, W.hub, HOST, S1, { user_id: G1 });
    g.close(); await sleep(20);
    caught.forEach(f => f()); await sleep(20);
    global.setTimeout = st;
    W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); r.clients.forEach(c => { clearInterval(c.hb); clearTimeout(c.bye); }); });
    check("S20. the seat is held 30 s (HOLD_MS): not back in time, the guest has left", G.HOLD_MS === 30000 && caught.length === 1 && W.rows(G1)[0].state === "left", J([caught.length, W.rows(G1)]));
  }
  {
    // failed joins
    const W = world();
    await stream(W, HOST, S1).open();
    for (const p of [G1, TESTER]) { await G.request(W.deps, W.hub, p, S1); await G.accept(W.deps, W.hub, HOST, S1, { user_id: p }); }
    const f1 = await G.failed(W.deps, W.hub, G1, S1, {}), f2 = await G.failed(W.deps, W.hub, G1, S1, {}), ft = await G.failed(W.deps, W.hub, HOST, S1, { user_id: TESTER });
    const month = await G.failedMonth(W.deps, W.hub);
    check("S21. a join that cannot connect: the guest is a viewer again (left), told \"Can't connect right now\", counted once with the stream and the time only; never a test account",
      f1.status === 200 && f1.body.message === "Can't connect right now" && f1.body.counted === true && f2.status === 404 && ft.status === 200 && ft.body.counted === false &&
      W.db.t.live_guest_failures.length === 1 && J(Object.keys(W.db.t.live_guest_failures[0]).sort()) === J(["created_at", "id", "stream_id"]) && month === 1 && W.rows(G1)[0].state === "left",
      J([f1.body, f2.status, ft.body, W.db.t.live_guest_failures, month]));
    const W2 = world({ no224: true });
    await stream(W2, HOST, S1).open();
    await G.request(W2.deps, W2.hub, G1, S1); await G.accept(W2.deps, W2.hub, HOST, S1, { user_id: G1 });
    const f3 = await G.failed(W2.deps, W2.hub, G1, S1, {});
    const m2 = await G.failedMonth(W2.deps, W2.hub);
    check("S22. before migration 224: counted in memory, the ops alert schema:224_live_guest_failures once, and the guest is still told",
      f3.status === 200 && f3.body.counted === "memory" && m2 === 1 && W2.alerts.filter(a => a.key === "schema:224_live_guest_failures").length === 1, J([f3.body, m2, W2.alerts]));
  }
  {
    // ICE servers
    const W = world();
    const a = await G.ice(W.deps, W.hub);
    const W1 = world({ env: { CF_TURN_KEY_ID: "key123" } }); const b = await G.ice(W1.deps, W1.hub);
    check("S23. no TURN key: free STUN only (stun.cloudflare.com:3478), relay false, and Cloudflare is never called (also with an id but no secret)",
      a.status === 200 && J(a.body.iceServers) === J([{ urls: ["stun:stun.cloudflare.com:3478"] }]) && a.body.relay === false && W.fetches.length === 0 && b.body.relay === false && W1.fetches.length === 0,
      J([a.body, b.body, W.fetches.length, W1.fetches.length]));
    // the docs' own answer (developers.cloudflare.com/realtime/turn/generate-credentials/: 201, iceServers an array)
    const DOC = { iceServers: [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:443"] },
      { urls: ["turn:turn.cloudflare.com:3478?transport=udp", "turn:turn.cloudflare.com:3478?transport=tcp", "turns:turn.cloudflare.com:5349?transport=tcp", "turn:turn.cloudflare.com:53?transport=udp", "turn:turn.cloudflare.com:80?transport=tcp", "turns:turn.cloudflare.com:443?transport=tcp"],
        username: "bc91b63e2b5d759f8eb9f3b58062439e0a0e15893d76317d833265ad08d6631099ce7c7087caabb31ad3e1c386424e3e", credential: "ebd71f1d3edbc2b0edae3cd5a6d82284aeb5c3b8fdaa9b8e3bf9cec683e0d45fe9f5b44e5145db3300f06c250a15b4a0" }] };
    const W2 = world({ env: { CF_TURN_KEY_ID: "key123", CF_TURN_KEY_SECRET: "sec456" } });
    W2.answer = () => ({ status: 201, json: async () => DOC });
    const c = await G.ice(W2.deps, W2.hub), c2 = await G.ice(W2.deps, W2.hub);
    const call = W2.fetches[0] || { o: {} };
    check("S24. with both TURN settings: one documented call (POST .../turn/keys/<id>/credentials/generate-ice-servers, Bearer secret, {\"ttl\": 86400}, at most 48 h), its iceServers array handed out, held for later",
      call.url === "https://rtc.live.cloudflare.com/v1/turn/keys/key123/credentials/generate-ice-servers" && call.o.method === "POST" && call.o.headers.Authorization === "Bearer sec456" &&
      J(JSON.parse(call.o.body)) === J({ ttl: 86400 }) && G.TURN_TTL <= 48 * 3600 && c.body.relay === true && J(c.body.iceServers) === J(DOC.iceServers) && c2.body.relay === true && W2.fetches.length === 1,
      J([call, c.body.relay, W2.fetches.length]));
    const W3 = world({ env: { CF_TURN_KEY_ID: "key123", CF_TURN_KEY_SECRET: "sec456" } });
    W3.answer = () => ({ status: 401, json: async () => ({}) });
    const w = console.warn; console.warn = () => {};
    const d = await G.ice(W3.deps, W3.hub);
    console.warn = w;
    check("S25. the relay's call refused: STUN only (no relay), never an error to the page", d.status === 200 && d.body.relay === false && J(d.body.iceServers) === J(G.STUN), J(d.body));
  }
  {
    const W = world({ no223: true });
    const h = await stream(W, HOST, S1).open();
    const r1 = await G.request(W.deps, W.hub, G1, S1), r2 = await G.list(W.deps, W.hub, HOST, S1);
    check("S26. before migration 223: 503 \"Guests are not ready yet.\" (not_ready), the alert schema:223_live_guests once; the live's stream still opens, without guests",
      r1.status === 503 && r1.body.reason === "not_ready" && r1.body.error === "Guests are not ready yet." && r2.status === 503 && W.alerts.filter(a => a.key === "schema:223_live_guests").length === 1 &&
      h.r === null && h.hello() && h.hello().guests === undefined, J([r1, W.alerts, h.hello()]));
    const off = world({ env: { LIVE_ENABLED: "false" } });
    const o = await G.request(off.deps, off.hub, G1, S1);
    check("S27. with Live switched off every guest route is 404, as Live's own", o.status === 404, J(o));
  }
  {
    const S = FILES[SRV] || "", lv = FILES[LV] || "", md = FILES[MOD] || "";
    const at = S.indexOf("require(\"./lib/liveGuests\").mountLiveGuestRoutes(app"), getLive = S.indexOf("app.get(\"/api/live/:id\", requireAuth");
    check("S28. server.js: the hooks attached to the one liveHub, the routes mounted before GET /api/live/:id (so \"ice\" is never a live's id), the month's failures for Moderation",
      has(S, "require(\"./lib/liveGuests\").attach(liveHub);") && at !== -1 && getLive !== -1 && at < getLive &&
      has(S, "d.guests = { failedMonth: function () { return require(\"./lib/liveGuests\").failedMonth(d, liveHub); } };") &&
      has(lv, "comment_bytes: commentBytes, guest_failed: guestFailed,") && has(md, "'<br>Guests who could not connect ' + (m.guest_failed == null ? 'not counted yet (migration 224)' : lvNum(m.guest_failed))"),
      J([at, getLive]));
    const routes = ["get(\"/api/live/ice\"", "get(\"/api/live/:id/guests\"", "post(\"/api/live/:id/guests/request\"", "post(\"/api/live/:id/guests/accept\"", "post(\"/api/live/:id/guests/decline\"",
      "post(\"/api/live/:id/guests/invite\"", "post(\"/api/live/:id/guests/join\"", "post(\"/api/live/:id/guests/leave\"", "post(\"/api/live/:id/guests/remove\"", "post(\"/api/live/:id/guests/mute\"",
      "post(\"/api/live/:id/guests/mic\"", "post(\"/api/live/:id/guests/layout\"", "post(\"/api/live/:id/guests/failed\"", "post(\"/api/live/:id/signal\""];
    const gl = FILES[GL] || "";
    check("S29. every guest route is signed in (requireAuth) and mounted once", routes.every(r => (gl.split("app." + r + ", A, route(").length - 1) === 1), J(routes.filter(r => (gl.split("app." + r + ", A, route(").length - 1) !== 1)));
    const m3 = FILES[M223] || "", m4 = FILES[M224] || "";
    const parts = t => t.split(/\n-- ── 22[34][a-e] ── /).slice(1);
    const bad = t => /<=|>=|\bDO \$|\bBEGIN;|\bCOMMIT;/.test(t.replace(/^--.*$/gm, ""));
    check("S30. migrations 223 and 224 are paste-safe (no \"<=\", \">=\", DO or BEGIN/COMMIT outside comments), RLS on with no grants, each ending with a read-only check that counts 0 rows",
      parts(m3).length === 5 && parts(m4).length === 2 && !bad(m3) && !bad(m4) && has(m4, "ALTER TABLE public.live_guest_failures ENABLE ROW LEVEL SECURITY;") &&
      has(m4, "REVOKE ALL ON TABLE public.live_guest_failures FROM PUBLIC, anon, authenticated;") && /'rows \(expect 0\)'[^\n]*;\s*$/.test(m4) && /'rows \(expect 0\)'[^\n]*;\s*$/.test(m3) &&
      !/user_id/.test(m4.split("-- ── 224b")[0].replace(/^--.*$/gm, "")), J([parts(m3).length, parts(m4).length]));
  }
}

/* ══ the browser ══ */
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".png": "image/png", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".json": "application/json", ".webp": "image/webp" };
const COS_STARS = (function () { const m = /var COS_STARS = ("(?:[^"\\]|\\.)*");/.exec(FILES[FEED] || ""); return m ? JSON.parse(m[1]) : ""; })();   // NAMED (Dec 14 2026, MGCB)
const PAGE = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  '<link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css">' +
  '<style>html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Arial,sans-serif;color:#e8e8ff;background:#070b18}</style></head><body>' +
  '<script>window.API_URL=location.origin;localStorage.setItem("bf_token",new URLSearchParams(location.search).get("as"));</script>' +
  // NAMED (Dec 14 2026, MGCB): BFFeed.cosStars, read from bf-feed.js's own COS_STARS (home.html loads bf-feed.js). BEFORE none
  '<script>window.BFFeed = { cosStars: ' + JSON.stringify(COS_STARS).replace(/</g, "\\u003c") + ' };</script><script src="/scripts/bf-live.js"></script></body></html>';
function body(req) { return new Promise(ok => { let b = ""; req.on("data", c => { b += c; }); req.on("end", () => { try { ok(b ? JSON.parse(b) : {}); } catch (e) { ok({}); } }); }); }
function serve(W) {
  const ROUTES = [
    ["GET", /^\/api\/live\/ice$/, () => G.ice(W.deps, W.hub)],
    ["GET", /^\/api\/live\/([^/]+)\/guests$/, (who, m) => G.list(W.deps, W.hub, who, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/guests\/(request|join|leave)$/, (who, m) => G[m[2]](W.deps, W.hub, who, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/guests\/(accept|decline|invite|remove|mute|mic|layout|failed)$/, (who, m, b) => G[m[2]](W.deps, W.hub, who, m[1], b)],
    ["POST", /^\/api\/live\/([^/]+)\/signal$/, (who, m, b) => G.signal(W.deps, W.hub, who, m[1], b)],
    ["POST", /^\/api\/live\/start$/, () => ({ status: 200, body: { id: S1, urls: { init: "/r2/init" }, next_from: 0 } })],
    ["GET", /^\/api\/live\/([^/]+)\/links$/, () => ({ status: 200, body: { urls: {}, next_from: 0 } })],
    ["GET", /^\/api\/live\/([^/]+)$/, (who, m) => L.status(W.deps, who, m[1])]
  ];
  const served = { [LIVE]: FILES[LIVE], [FEED]: FILES[FEED] };
  return new Promise(ok => {
    const s = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://x"), p = url.pathname, who = String(req.headers.authorization || "").replace(/^Bearer /, "");
      try {
        if (p === "/stage.html") { res.writeHead(200, { "Content-Type": "text/html" }); res.end(PAGE); return; }
        if (p.startsWith("/r2/")) { res.writeHead(200); res.end(); return; }
        if (/^\/api\/live\/[^/]+\/events$/.test(p)) {
          const r = await R.openEvents(W.deps, W.hub, who, p.split("/")[3], req.headers["last-event-id"] || url.searchParams.get("last_event_id"), req, res);
          if (r) { res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); }
          return;
        }
        if (p.startsWith("/api/")) {
          const b = req.method === "POST" ? await body(req) : {};
          for (const [m, re, fn] of ROUTES) { const mm = req.method === m && re.exec(p); if (mm) { const r = await fn(who, mm, b); res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); return; } }
          res.writeHead(200, { "Content-Type": "application/json" }); res.end("{}"); return;
        }
        const rel = decodeURIComponent(p).replace(/^\/+/, "");
        if (served[rel] !== undefined) { res.writeHead(200, { "Content-Type": "text/javascript" }); res.end(served[rel]); return; }
        const f = path.join(FRONT, rel);
        if (!f.startsWith(path.normalize(FRONT)) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
        res.writeHead(200, { "Content-Type": TYPES[path.extname(f)] || "application/octet-stream" }); fs.createReadStream(f).pipe(res);
      } catch (e) { W.errors = (W.errors || []).concat(String(e && e.stack || e).slice(0, 300)); try { res.writeHead(500); res.end("{}"); } catch (x) { /* sent */ } }
    });
    s.listen(0, "127.0.0.1", () => ok(s));
  });
}
/* Each person's microphone is a tone of their own (TONES); the camera is Chromium's fake one. One page may drop every ICE candidate (no path). */
function initScript(arg) {
  const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async function (c) {
    const s = c && c.video ? await real({ video: c.video }) : new MediaStream();
    if (c && c.audio) {
      const ac = new AudioContext(), o = ac.createOscillator(), g = ac.createGain(), d = ac.createMediaStreamDestination();
      o.frequency.value = arg.tone; g.gain.value = 0.25; o.connect(g); g.connect(d); o.start(); (window.__tones = window.__tones || []).push(ac);
      s.addTrack(d.stream.getAudioTracks()[0]);
    }
    return s;
  };
  if (arg.noPath) {
    RTCPeerConnection.prototype.addIceCandidate = function () { return Promise.resolve(); };
    const d = Object.getOwnPropertyDescriptor(RTCPeerConnection.prototype, "onicecandidate");
    Object.defineProperty(RTCPeerConnection.prototype, "onicecandidate", { set() { /* none sent */ }, get() { return null; }, configurable: true });
    void d;
  }
}
/* Which tones are in a stream's sound (an analyser over 1.5 s): { hz: dB above the floor } */
const HEAR = function (sel) {
  const el = document.querySelector(sel); if (!el || !el.srcObject) return Promise.resolve(null);
  const t = el.srcObject.getAudioTracks()[0]; if (!t) return Promise.resolve(null);
  const ac = new AudioContext(), src = ac.createMediaStreamSource(new MediaStream([t])), an = ac.createAnalyser(); an.fftSize = 8192; an.smoothingTimeConstant = 0; src.connect(an);
  const bins = new Float32Array(an.frequencyBinCount), acc = new Float32Array(an.frequencyBinCount); let n = 0;
  const gp = window.BFLive && window.BFLive.state().g && window.BFLive.state().g.gp, energy = () => gp && gp.pc ? gp.pc.getStats().then(r => { let e = null; r.forEach(x => { if (x.type === "inbound-rtp" && x.kind === "audio") e = x.totalAudioEnergy; }); return e; }) : Promise.resolve(null);
  return energy().then(e0 => new Promise(ok => {
    // NAMED (Dec 14 2026, MGCB): a fresh Web Audio tap on a remote WebRTC track can read nothing (every bin -Infinity) for its first second or
    // two while the element plays the sound and WebRTC counts its energy (seen: energy 0.82 in such a window). So the 1.5 s average starts at
    // the first frame with any sound, waiting at most 3 s; a feed that is really silent never starts and reads null (a failure).
    // BEFORE the average started at once (a late tap read null: B2, B3 and B5 failed about 1 run in 5).
    // NAMED (Dec 15 2026, FX2): wait up to 8 s. Under load the tap stayed silent for the whole 3 s in 3 of 4 runs while WebRTC counted
    // 1.14 to 1.16 of sound energy on the same track. BEFORE waited < 3000
    let started = 0, waited = 0;
    const iv = setInterval(() => {
      an.getFloatFrequencyData(bins);
      if (!started) { let any = false; for (let i = 0; i < bins.length; i++) if (bins[i] > -Infinity) { any = true; break; } if (!any) { waited += 100; if (waited < 8000) return; } started = Date.now(); }
      for (let i = 0; i < bins.length; i++) acc[i] += bins[i]; n++;
      if (Date.now() - started >= 1500) finish();
    }, 100);
    const finish = () => {
      clearInterval(iv); const hz = ac.sampleRate / an.fftSize, out = {};
      const avg = Array.from(acc, v => v / n), sorted = avg.slice().sort((a, b) => a - b), floor = sorted[Math.floor(sorted.length / 2)];
      [440, 554, 659, 784, 880].forEach(f => { const b = Math.round(f / hz); out[f] = Math.round(Math.max(avg[b - 1], avg[b], avg[b + 1]) - floor); });
      out._ = [el.paused, el.muted, el.readyState, t.muted, t.readyState, t.enabled, ac.state, el.srcObject.getAudioTracks().length, el.isConnected];
      out.waited = waited;
      ac.close(); energy().then(e1 => { out.energy = e0 === null || e1 === null ? null : +(e1 - e0).toFixed(4); ok(out); });
    };
  }));
};
async function browserChecks() {
  let pw; try { pw = require("playwright"); } catch (e) { check("D0. Playwright is installed", false, e.message); return; }
  let browser;
  for (const exe of [process.env.PW_CHROMIUM_EXE, undefined]) {
    if (browser) break;
    try { browser = await pw.chromium.launch({ headless: true, executablePath: exe, args: ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream", "--autoplay-policy=no-user-gesture-required"] }); } catch (e) { /* the next */ }
  }
  if (!browser) { check("D0. Chromium starts (PW_CHROMIUM_EXE)", false, "no browser"); return; }
  const W = world({ title: "Reading chapter 3", timers: true }), srv = await serve(W), base = "http://127.0.0.1:" + srv.address().port, P = {}, errs = {};
  async function open(who, opt) {
    opt = opt || {};
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, permissions: ["camera", "microphone"] });
    await ctx.addInitScript(initScript, { tone: TONES[who] || 300, noPath: !!opt.noPath });
    const page = await ctx.newPage(); errs[who] = [];
    page.on("pageerror", e => errs[who].push(String(e.message || e).split("\n")[0]));
    await page.goto(base + "/stage.html?as=" + who, { waitUntil: "load" });
    P[who] = page; return page;
  }
  const box = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); if (!e || e.hidden) return null; const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom)]; }, sel);
  const over = (a, b) => !!a && !!b && a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];
  // NAMED (Dec 15 2026, FX3): every step waits for the state it needs instead of a fixed sleep. The third guest sometimes never joined (B1
  // in FX2, D5 here): a join or invite was read, or accepted, before it had landed (a fixed 300 to 800 ms; the server sends events in
  // 250 ms batches and is slower under load), so the accept was refused or the Join button was not there yet. waitRow polls the server's
  // own row; cl waits for the host's Accept button. Each wait is capped (10 s), so a real failure still fails.
  // BEFORE const cl = id => P[HOST].evaluate(click the Accept button if it is there), fixed sleeps after each step
  const waitRow = async (who, states, ms) => { const end = Date.now() + (ms || 10000); while (Date.now() < end) { if (W.rows(who).some(x => states.indexOf(x.state) !== -1)) return true; await sleep(100); } return false; };
  const cl = async id => {
    await P[HOST].waitForFunction(i => !!document.querySelector('[data-lv="g-accept"][data-uid="' + i + '"]'), id, { timeout: 10000, polling: 100 }).catch(() => {});
    const b = await P[HOST].evaluate(i => { var b = document.querySelector('[data-lv="g-accept"][data-uid="' + i + '"]'); if (b) b.click(); return !!b; }, id);
    return b && await waitRow(id, ["on"], 10000);
  };
  try {
    const host = await open(HOST);
    await host.evaluate(() => window.BFLive.goLive());
    await host.waitForFunction(() => { var v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 20000 });
    await host.evaluate(() => document.querySelector('[data-lv="start"]').click());
    await host.waitForSelector("#bflvGpill", { timeout: 20000 });
    await sleep(1200);
    if (ONLY.indexOf("D") !== -1) {
      console.log("\n══ D. the page ══");
      // D1: the bar with and without the pill, at the short and the worst-case clock
      const bar = await host.evaluate(() => {
        const q = s => { const r = document.querySelector(s).getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]; };
        const p = document.getElementById("bflvGpill"), out = [];
        // PIFX 2026-12-21 (Part G, spec-06): the top bar's host block and End (.bflv-tbx), and the Guests button's 44 px tap (its ::before).
        // BEFORE: the LIVE pill and End live (.bflv-end), and whether the pill dropped its word (is-tight)
        const tap = () => { const c = getComputedStyle(p, "::before"); return [Math.round(parseFloat(c.width)), Math.round(parseFloat(c.height))]; };
        const take = () => { p.style.display = "none"; const a = [q("#bflvLpill"), q(".bflv-tbx")]; p.style.display = ""; window.BFLive.gFit(); const b = [q("#bflvLpill"), q(".bflv-tbx")]; out.push([a, b, tap(), q("#bflvGpill")]); };
        take();
        window.BFLive.gState().waiting = 3; const n = document.getElementById("bflvGnum"); n.hidden = false; n.textContent = "3"; take();
        document.getElementById("bflvClock").textContent = "1:02:33"; document.getElementById("bflvEye").textContent = "12,345"; take();
        document.getElementById("bflvClock").textContent = "00:00"; document.getElementById("bflvEye").textContent = "0"; n.hidden = true; window.BFLive.gState().waiting = 0; window.BFLive.gFit();
        return out;
      });
      check("D1. the Guests button never moves or squeezes the host's block or End (the same boxes without it, at 0 and 3 waiting and at 1:02:33 with 12,345 watching); a 40 px circle with a 44 px tap",
        bar.every(x => J(x[0]) === J(x[1])) && bar.every(x => x[2][0] >= 44 && x[2][1] >= 44 && x[3][2] === 40 && x[3][3] === 40), J(bar));
      // G1 and G2 ask; the sheet
      const g1 = await open(G1), g2 = await open(G2), g3 = await open(G3);
      for (const p of [g1, g2, g3]) { await p.evaluate(id => window.BFLive.watch(id), S1); await p.waitForSelector(".bflv-hpill", { timeout: 20000 }); }
      await sleep(800);
      const geo = await g1.evaluate(() => { const b = s => { const e = document.querySelector(s); if (!e || e.hidden) return null; const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom)]; };
        return { join: b("#bflvJoin"), x: b(".bflv-x"), pill: b(".bflv-hpill"), desc: b(".bflv-desc"), text: document.getElementById("bflvJoinT").textContent, h: getComputedStyle(document.getElementById("bflvJoin"), "::before").top }; });
      check("D2. Request to join: shown to a viewer, under the title (a title is shown) at the right, clear of the host's pill, the X and the title; 36 px with a 44 px tap",
        geo.join && geo.text === "Request to join" && geo.desc && geo.join[1] >= geo.desc[3] && geo.join[2] <= 390 && !over(geo.join, geo.x) && !over(geo.join, geo.pill) && !over(geo.join, geo.desc) &&
        geo.join[3] - geo.join[1] === 36 && geo.h === "-4px", J(geo));
      const own = await g1.evaluate(() => { const s = window.BFLive.state(); s.watching.mine = true; window.BFLive.gViewer(); const h = document.getElementById("bflvJoin").hidden; s.watching.mine = false; window.BFLive.gViewer(); return h; });
      check("D3. never on one's own live", own === true, own);
      await g1.click("#bflvJoin"); await g2.click("#bflvJoin"); await waitRow(G1, ["requested"]); await waitRow(G2, ["requested"]); await sleep(700);   // NAMED (Dec 15 2026, FX3): waitRow first. BEFORE sleep(700) alone
      const pressed = await g1.evaluate(() => [document.getElementById("bflvJoin").getAttribute("aria-pressed"), document.getElementById("bflvJoinT").textContent]);
      await host.evaluate(() => window.BFLive.gSheet("requests")); await sleep(700);
      const sh = await host.evaluate(() => {
        const s = document.querySelector(".bflv-gsheet"); if (!s) return null;
        const acc = s.querySelector(".bflv-gacc"), dec = s.querySelector(".bflv-gdec"), cs = getComputedStyle(acc), bs = getComputedStyle(acc, "::before"), r = acc.getBoundingClientRect();
        return { title: s.querySelector(".bflv-ghead").textContent, segs: s.querySelectorAll(".bflv-gseg").length, on: s.querySelectorAll(".bflv-gseg.is-on").length,
          chips: Array.from(s.querySelectorAll(".bflv-gchip")).map(c => c.textContent + (c.getAttribute("aria-pressed") === "true" ? "*" : "")), rows: s.querySelectorAll(".bflv-grow").length,
          acc: [cs.backgroundColor, cs.color, Math.round(r.height), bs.top, bs.bottom], dec: dec.textContent, lay: Array.from(s.querySelectorAll(".bflv-glay")).map(b => b.textContent + (b.getAttribute("aria-pressed") === "true" ? "*" : "")),
          note: s.textContent.indexOf("Guests join with camera and mic. You can mute or remove anyone at any time.") !== -1, layNote: s.textContent.indexOf("Switch any time. Everyone watching sees the same layout.") !== -1,
          pill: document.getElementById("bflvGnum").textContent };
      });
      check("D4. the asker's pill reads Requested; the host's count shows 2; the Guests sheet: 3 of 3 spots open, the spots bar, Requests (2) / Invite / On screen (0), Decline and a solid #22D3EE Accept with #070B18 text (44 px tap), the LAYOUT picker with Boxes chosen, both notes",
        J(pressed) === J(["true", "Requested"]) && sh && sh.pill === "2" && sh.title === "Guests3 of 3 spots open" && sh.segs === 3 && sh.on === 0 && J(sh.chips) === J(["Requests (2)*", "Invite", "On screen (0)"]) &&
        sh.rows === 2 && sh.acc[0] === "rgb(34, 211, 238)" && sh.acc[1] === "rgb(7, 11, 24)" && sh.acc[2] === 36 && sh.acc[3] === "-4px" && sh.acc[4] === "-4px" && sh.dec === "Decline" &&
        J(sh.lay) === J(["Boxes*", "Grid"]) && sh.note && sh.layNote, J([pressed, sh]));
      // NAMED (Dec 14 2026, MGCB): BFFeed.cosSheet's black glass and star layer; the chosen chip in the app's chip style, its box unchanged
      const glass = await host.evaluate(stars => {
        const s = document.querySelector(".bflv-gsheet"), cs = getComputedStyle(s), sv = s.querySelector(":scope > svg");
        const c = s.querySelector('.bflv-gchip[aria-pressed="true"]'), cc = getComputedStyle(c), r1 = c.getBoundingClientRect();
        c.setAttribute("aria-pressed", "false"); const off = getComputedStyle(c).backgroundColor; c.setAttribute("aria-pressed", "true");
        // the declared rules (a 1.5 px border is drawn 1.5 px on 2x and 3x phones; at this page's 1x Chromium rounds it to 1 px)
        const rule = sel => { for (const sh of document.styleSheets) { let rs; try { rs = sh.cssRules; } catch (e) { continue; } for (const r of rs) if (r.selectorText === sel) return r.style; } return null; };
        const on = rule('.bflv-gchip[aria-pressed="true"]'), base = rule(".bflv-chip");
        const box = st => parseFloat(st.borderLeftWidth) + parseFloat(st.paddingLeft);
        return { bg: cs.backgroundColor, blur: cs.backdropFilter || cs.webkitBackdropFilter, top: [cs.borderTopWidth, cs.borderTopColor], stars: !!sv && sv.outerHTML === new DOMParser().parseFromString(stars, "text/html").body.firstChild.outerHTML && stars.length > 1000,
          chip: [cc.backgroundColor, on && on.borderTopWidth, cc.borderTopColor, cc.color], same: !!on && !!base && box(on) === box(base) && base.borderLeftWidth === "1px" && r1.height === s.querySelector('.bflv-gchip[aria-pressed="false"]').getBoundingClientRect().height, off };
      }, COS_STARS);
      check("D15. the Guests sheet is BFFeed.cosSheet's black glass (rgba(0,0,0,.74), blur 22px, a 1px rgba(34,211,238,.28) top edge) with its own star layer; the chosen chip is rgba(0,0,0,.45) with a 1.5px #22D3EE border and white text, the same size as an unchosen one",
        glass.bg === "rgba(0, 0, 0, 0.74)" && glass.blur === "blur(22px)" && J(glass.top) === J(["1px", "rgba(34, 211, 238, 0.28)"]) && glass.stars &&
        J(glass.chip) === J(["rgba(0, 0, 0, 0.45)", "1.5px", "rgb(34, 211, 238)", "rgb(255, 255, 255)"]) && glass.same && glass.off !== "rgba(0, 0, 0, 0.45)", J(glass));
      await cl(G1); await sleep(500);
      await host.evaluate(() => window.BFLive.gSheet("requests")); await sleep(500);
      await cl(G2); await sleep(500);
      await host.evaluate(() => window.BFLive.gSheet("invite")); await sleep(600);
      const invRows = await host.evaluate(() => Array.from(document.querySelectorAll(".bflv-gsheet .bflv-grow b")).map(b => b.textContent));
      await host.evaluate(id => { var b = document.querySelector('[data-lv="g-invite"][data-uid="' + id + '"]'); if (b) b.click(); }, G3);
      // NAMED (Dec 15 2026, FX3): wait for the invite on G3's page (its sheet with Join), at most 10 s. BEFORE await sleep(800)
      await g3.waitForFunction(() => { const s = document.querySelector(".bflv-gsheet"); return !!(s && s.querySelector("h2") && s.querySelector('[data-lv="g-join"]')); }, null, { timeout: 10000, polling: 100 }).catch(() => {});
      const invited = await g3.evaluate(() => { const s = document.querySelector(".bflv-gsheet"); return s ? s.querySelector("h2").textContent : null; });
      await g3.evaluate(() => { var b = document.querySelector('[data-lv="g-join"]'); if (b) b.click(); });
      await waitRow(G3, ["on"]);   // NAMED (Dec 15 2026, FX3): G3 seated before going on. BEFORE (none)
      await host.evaluate(() => { var c = document.querySelector('[data-lv="sheetclose"]'); if (c) c.click(); });
      await host.waitForFunction(() => { const g = window.BFLive.state().g; return g && Object.keys(g.peers).length === 3 && Object.keys(g.peers).every(k => g.peers[k].state === "connected" && g.peers[k].video && g.peers[k].video.videoWidth > 0); }, null, { timeout: 30000 }).catch(() => {});
      check("D5. Invite lists the followers who are watching (Maya Clay); the invite reads \"Earth Rose invited you to join their live\" with Join",
        J(invRows) === J(["Maya Clay"]) && invited === "Earth Rose invited you to join their live", J([invRows, invited]));
      // the Boxes stack and Grid cells
      const lay = await host.evaluate(() => {
        const B = window.BFLive, h = B.state().host, m = h.map(), V = m.V;
        const st3 = B.gStack(3, "full"), stR = B.gStack(3, "right"), cam = B.camRect("right", { x: 0, y: 0, w: 390, h: 844 }, 390, 844);
        const sc = r => [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s].map(Math.round);
        return { st3, stR, cam, rects: Object.keys(h.gRects || {}).map(k => sc(h.gRects[k])), clamp: B.gClamp(20, 600, 104, 150), clampR: B.gClamp(300, 600, 104, 150), G1: B.GGRID1, G4: B.GGRID4 };
      });
      const ov = (a, b) => a[0] < b[0] + b[2] && b[0] < a[0] + a[2] && a[1] < b[1] + b[3] && b[1] < a[1] + a[3];
      check("D6. Boxes (the default): three 104 x 150 boxes down the right side, 12 px in, 8 apart, from 111 px (as guests-2.png), on the host's screen where drawn; with the camera in Corner right they start under it, smaller, never over it",
        J(lay.st3) === J([[274, 111, 104, 150], [274, 269, 104, 150], [274, 427, 104, 150]]) && J(lay.rects) === J(lay.st3) &&
        lay.stR.every(r => !ov(r, lay.cam) && r[0] + r[2] === 378 && r[1] + r[3] <= 648), J(lay));
      check("D7. a dragged box stays clear: never below the product card and Tools (bottom 648), never over the comments on the left (bottom 484 there)",
        J(lay.clamp) === J([20, 334]) && J(lay.clampR) === J([274, 498]), J([lay.clamp, lay.clampR]));
      // drag the first box with the pointer
      const s0 = await host.evaluate(id => { const B = window.BFLive, h = B.state().host, m = h.map(), t = B.gTiles(h).find(x => x.id === id), f = B.gFrame(m.V, t.r); return [m.ox + (f[0] + f[2] / 2) * m.s, m.oy + (f[1] + f[3] / 2) * m.s]; }, G1);
      await host.mouse.move(s0[0], s0[1]); await host.mouse.down(); await host.mouse.move(s0[0] - 120, s0[1] + 200, { steps: 8 }); await host.mouse.move(s0[0] - 230, s0[1] + 600, { steps: 8 }); await host.mouse.up();
      const dragged = await host.evaluate(id => { const b = window.BFLive.state().g.boxes[id]; return b ? [Math.round(b.x), Math.round(b.y)] : null; }, G1);
      const menuAfterDrag = await host.evaluate(() => !!document.getElementById("bflvGmenu"));
      check("D8. the host drags a box with one finger (no menu after a drag); dropped low on the left it stays above the comments",
        dragged && dragged[0] >= 12 && dragged[0] < 270 && dragged[1] + 150 <= 484 && !menuAfterDrag, J([dragged, menuAfterDrag]));
      await host.evaluate(id => { delete window.BFLive.state().g.boxes[id]; }, G1);
      // NAMED (Dec 15 2026, FX4): the live host in Boxes with a product pinned and its card shown, at the nine sizes; the home bar emulated on the probe and on
      // the card's and Tools' CSS bottoms (as env(safe-area-inset-bottom) moves them on an iPhone). The limits are gBoxLimFor's from the
      // card's and Tools' real tops; the three boxes drawn are the stack at those limits, each ending 6 px above the card and Tools; boxes
      // dragged far down end 6 px above the card (right) and above the raised comment list (left). BEFORE (none)
      const SIZES8P = [[360, 780, 0], [390, 844, 0], [390, 844, 34], [430, 932, 0], [430, 932, 34], [375, 812, 0], [375, 812, 34], [375, 667, 0], [375, 667, 34]], boxP = [];
      await host.evaluate(() => { document.getElementById("bflv").classList.add("has-prod"); const p = document.getElementById("bflvProd"); p.hidden = false; p.classList.remove("is-off");
        const s = document.createElement("style"); s.id = "fx4Bar"; document.head.appendChild(s); });
      for (const [w, h, bar] of SIZES8P) {
        await host.setViewportSize({ width: w, height: h });
        await host.evaluate(b => { const p = document.getElementById("bflvGsafe"); if (p) p.style.height = b + "px";
          document.getElementById("fx4Bar").textContent = "#bflv .bflv-prod.is-host{bottom:" + (108 + b) + "px !important}#bflv .bflv-tbtn{bottom:" + (30 + b) + "px !important}"; }, bar);
        await sleep(800);
        boxP.push(await host.evaluate(async ([ids, w, h, bar]) => {
          const B = window.BFLive, st = B.state(), hh = st.host, m = hh.map(), top0 = hh.stage.getBoundingClientRect().top;
          const cardTop = document.getElementById("bflvProd").getBoundingClientRect().top - top0, toolsTop = document.querySelector("#bflv .bflv-tbtn").getBoundingClientRect().top - top0;
          const lim = B.gBoxLim(hh), want = B.gBoxLimFor(w, h, bar, true, cardTop, toolsTop);
          const sc = r => r ? [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s] : null, end = r => r ? +(r[1] + r[3]).toFixed(2) : null;
          const stack = B.gStack(3, hh.lay ? hh.lay.cam : "full", lim).map(r => sc(B.gFrame(m.V, r))), got = ids.map(id => sc((hh.gRects || {})[id]));
          const same = got.every((r, i) => r && r.every((v, j) => Math.abs(v - stack[i][j]) < 0.05));
          // NAMED (Dec 16 2026, FX5): a third box dragged down just left of the drag line (lim.leftX - 1); the drawn boxes' left edges; the host's list's
          // real right edge (its CSS left + width at this size); the Corner right stack of 3 at these limits, on screen. BEFORE only the boxes at x 20 and 300
          st.g.boxes[ids[0]] = { x: 20, y: 9999 }; st.g.boxes[ids[1]] = { x: 300, y: 9999 }; st.g.boxes[ids[2]] = { x: lim.leftX - 1, y: 9999 };
          await new Promise(r => setTimeout(r, 400));
          const dl = sc((hh.gRects || {})[ids[0]]), dr = sc((hh.gRects || {})[ids[1]]), dm = sc((hh.gRects || {})[ids[2]]);
          delete st.g.boxes[ids[0]]; delete st.g.boxes[ids[1]]; delete st.g.boxes[ids[2]];
          const cm = getComputedStyle(document.getElementById("bflvCmts")), listRight = parseFloat(cm.left) + parseFloat(cm.width);
          const right = B.gStack(3, "right", lim).map(r => sc(B.gFrame(m.V, r)));
          return { size: w + "x" + h + "/" + bar, cardTop: +cardTop.toFixed(2), toolsTop: +toolsTop.toFixed(2), lim, limOk: JSON.stringify(lim) === JSON.stringify(want), same,
            ends: got.map(end), box: got[0] && [Math.round(got[0][2] * 390 / w), Math.round(got[0][3] * 844 / h)], dl: end(dl), dlx: dl && +dl[0].toFixed(1), dr: end(dr), listTop: h - 200 - bar - 200,
            listRight, lefts: got.map(r => r && +r[0].toFixed(2)), dm: end(dm), dmx: dm && +dm[0].toFixed(2), rightEnd: end(right[2]), rightBox: [Math.round(right[0][2] * 390 / w), Math.round(right[0][3] * 844 / h)] };
        }, [[G1, G2, G3], w, h, bar]));
      }
      await host.evaluate(() => { document.getElementById("bflv").classList.remove("has-prod"); document.getElementById("bflvProd").hidden = true; document.getElementById("fx4Bar").remove();
        const p = document.getElementById("bflvGsafe"); if (p) p.style.height = ""; });
      await host.setViewportSize({ width: 390, height: 844 }); await sleep(800);
      const e6 = (v, t) => v !== null && v <= t - 6 + 0.01;   // 0.01 px: float rounding on an exact 6 px
      check("D8p. the live host in Boxes with a product pinned (its card shown): the limits come from the card's and Tools' real tops, the three boxes drawn end 6 px above them, and boxes dragged down end 6 px above the card (right) and the raised comment list (left), at all nine sizes; every drawn box beside the full comment list is 6 px right of it (narrowed at 360 and 375 wide), a box dragged just left of the drag line stays above the list, and the Corner right stack of 3 ends 6 px above the card (64 x 92 on the SE with the home bar)",
        boxP.length === 9 && boxP.every(x => x.limOk && x.same && x.ends.every(e => e6(e, x.cardTop) && e6(e, x.toolsTop)) && e6(x.dr, x.cardTop) && e6(x.dl, x.listTop) && x.dlx < 250 &&
          // NAMED (Dec 16 2026, FX5): every drawn box that ends below the list's top - 6 is 6 px right of the list; a box dragged down just left of the drag
          // line stays 6 px above the list; the Corner right stack of 3 ends 6 px above the card and Tools (the SE with the home bar too, 64 x 92). BEFORE (none)
          x.ends.every((e, i) => e <= x.listTop - 6 + 0.01 || x.lefts[i] >= x.listRight + 6 - 0.01) && e6(x.dm, x.listTop) && e6(x.dm, x.cardTop) && e6(x.rightEnd, x.cardTop) && e6(x.rightEnd, x.toolsTop)) &&
        // NAMED (Dec 16 2026, FX5): the limits add leftX and the Corner right box; the 3-box stack narrows at 360 and 375 wide. BEFORE "634/404 104x150", "648/438 104x150",
        // "616/404 104x150", "648/476 104x150", "637/445 104x150", "642/422 104x150", "607/386 104x150", "598/330 104x150", "555/287 98x142"
        J(boxP.map(x => x.lim.bottom + "/" + x.lim.leftBottom + "/" + x.lim.leftX + " " + x.box.join("x") + " r" + x.rightBox.join("x"))) === J(["634/404/291 87x126 r81x117", "648/438/270 104x150 r85x122",
          "616/404/270 104x150 r77x111", "648/476/270 104x150 r85x122", "637/445/270 104x150 r82x118", "642/422/279 99x143 r83x120", "607/386/279 99x143 r75x108", "598/330/279 99x143 r73x105", "555/287/279 98x142 r64x92"]),
        J(boxP));
      // NAMED (Dec 14 2026, MGCB): the 2 x 2 tiles 208 tall (rows 100 and 314). BEFORE 296 tall (rows 100 and 402)
      check("D9. Grid cells: 1 guest side by side (two 185 x 427, unchanged), 2 or 3 a 2 x 2 grid (185 x 208), 8 px in from each side",
        J(lay.G1) === J([[8, 100, 185, 427], [197, 100, 185, 427]]) && J(lay.G4) === J([[8, 100, 185, 208], [197, 100, 185, 208], [8, 314, 185, 208], [197, 314, 185, 208]]), J([lay.G1, lay.G4]));
      // NAMED (Dec 14 2026, MGCB): no name tag or muted mic is ever under the comments, on the host's screen or a viewer's, at 360 x 780 (no home
      // bar) and 390 x 844 and 430 x 932 (with and without a 34 px one): each list's highest top is the screen height less its CSS bottom (plus
      // the home bar) and its max-height; it covers the screen from its left to its left + width
      // NAMED (Dec 14 2026, FX2): the cells come from gGrid4For (the real screen) and the sizes add 375 x 812 (iPhone mini) and 375 x 667
      // (iPhone SE), with and without the home bar; the bottom row ends at least 6 px above each list it lies under, not only its tags.
      // BEFORE the cells were B.GGRID4 at every size, only the three sizes, and only the tags were checked
      const listOf = p => p.evaluate(() => { const cs = getComputedStyle(document.getElementById("bflvCmts")); return { bottom: parseFloat(cs.bottom), maxH: parseFloat(cs.maxHeight), left: parseFloat(cs.left), width: parseFloat(cs.width) }; });
      const lists = { host: await listOf(host), viewer: await listOf(g1) };
      const clear = { lists, out: [] };
      for (const who of ["host", "viewer"]) clear.out = clear.out.concat(await host.evaluate(L => {
        const B = window.BFLive, out = [], bottom = L.bottom, maxH = L.maxH, left = L.left, width = L.width;
        [[360, 780, [0]], [390, 844, [0, 34]], [430, 932, [0, 34]], [375, 812, [0, 34]], [375, 667, [0, 34]]].forEach(([w, h, bars]) => bars.forEach(bar => {
          const m = B.viewOf(w, h), k = m.V.w / 390, fit = B.gGrid4For(w, h, bar);
          fit.cells.concat(B.GGRID1).forEach((cell, i) => {
            const f = B.gFrame(m.V, cell), tagTop = f[1] + f[3] - 6 * k - 20 * k, tagBottom = f[1] + f[3] - 6 * k;
            const sx = m.ox + f[0] * m.s, sBottom = m.oy + tagBottom * m.s, listTop = h - bottom - bar - maxH, tileBottom = m.oy + (f[1] + f[3]) * m.s;
            const underLeft = sx < left + width;   // the list spans the screen's left 12 .. 182
            out.push({ who: L.who, w, h, bar, i: i < 4 ? "g4-" + i : "g1-" + (i - 4), cellH: cell[3], tagTop: fit.tagTop, under: underLeft && (sBottom > listTop || (i >= 2 && i < 4 && tileBottom > listTop - 6)), sBottom: Math.round(sBottom), tileBottom: +tileBottom.toFixed(1), listTop: Math.round(listTop) });
          });
        }));
        return out;
      }, Object.assign({ who }, lists[who])));
      const g4 = clear.out.filter(x => /^g4/.test(x.i));
      // the tile heights per size (host's view; the same for the viewer's rows): 208 unchanged at 360 x 780, 390 x 844 and 430 x 932 with no home bar
      const heights = {}; g4.filter(x => x.who === "host" && x.i === "g4-2").forEach(x => { heights[x.w + "x" + x.h + "/" + x.bar] = x.cellH + (x.tagTop ? " top" : ""); });
      const HEIGHTS = { "360x780/0": "208", "390x844/0": "208", "390x844/34": "204", "430x932/0": "208", "430x932/34": "208", "375x812/0": "208", "375x812/34": "197", "375x667/0": "181", "375x667/34": "160" };
      // NAMED (Dec 15 2026, FX3): with a product pinned. Each page's lists are read from its real CSS with has-prod set on its #bflv (then
      // taken off); the 2 x 2 (gGrid4For) and 1-guest (gGrid1For) cells at every size, with and without the home bar: each row's tags clear of
      // both lists, the bottom row ending 6 px above them (at 140 its tags on top instead); with no product pinned GGRID4 and GGRID1 themselves.
      // BEFORE (none: the pinned product was not covered)
      const pinOn = (p, on) => p.evaluate(v => { document.getElementById("bflv").classList.toggle("has-prod", v); }, on);
      await pinOn(host, true); await pinOn(g1, true);
      const listsP = { host: await listOf(host), viewer: await listOf(g1) };
      await pinOn(host, false); await pinOn(g1, false);
      const pinned = await host.evaluate(LP => {
        const B = window.BFLive, out = [];
        [[360, 780, [0]], [390, 844, [0, 34]], [430, 932, [0, 34]], [375, 812, [0, 34]], [375, 667, [0, 34]]].forEach(([w, h, bars]) => bars.forEach(bar => {
          const m = B.viewOf(w, h), k = m.V.w / 390;
          [["g4", B.gGrid4For(w, h, bar, true), [2, 3]], ["g1", B.gGrid1For(w, h, bar, true), [0, 1]]].forEach(([kind, fit, low]) => fit.cells.forEach((cell, i) => {
            const f = B.gFrame(m.V, cell), sx = m.ox + f[0] * m.s, tileBottom = m.oy + (f[1] + f[3]) * m.s, top = fit.tagTop && low.indexOf(i) !== -1;
            const tagBottom = m.oy + (top ? f[1] + 6 * k + 20 * k : f[1] + f[3] - 6 * k) * m.s;
            ["host", "viewer"].forEach(who => {
              const L = LP[who], listTop = h - L.bottom - bar - L.maxH, under = sx < L.left + L.width;
              out.push({ who, size: w + "x" + h + "/" + bar, kind, i, cellH: cell[3], tagTop: fit.tagTop, bad: under && (tagBottom > listTop + 0.01 || (!fit.tagTop && low.indexOf(i) !== -1 && tileBottom > listTop - 6 + 0.01)),   /* 0.01 px: float rounding on an exact 6 px */ tileBottom: +tileBottom.toFixed(1), tagBottom: +tagBottom.toFixed(1), listTop });
            });
          }));
        }));
        const same4 = [[360, 780], [390, 844], [430, 932]].every(([w, h]) => B.gGrid4For(w, h, 0, false).cells === B.GGRID4 && B.gGrid4For(w, h, 0).cells === B.GGRID4);
        // NAMED (Dec 15 2026, FX4): with none pinned, GGRID1 itself where it clears (FX4 sizes it elsewhere; D16b). BEFORE at all nine sizes
        const same1 = [[390, 844, 0], [430, 932, 0], [430, 932, 34], [375, 812, 0]].every(([w, h, b]) => B.gGrid1For(w, h, b, false).cells === B.GGRID1);
        return { out, same4, same1 };
      }, listsP);
      const pH = {}; pinned.out.filter(x => x.who === "host" && x.i === 1).forEach(x => { pH[x.size] = (pH[x.size] ? pH[x.size] + " | " : "") + x.kind + " " + x.cellH + (x.tagTop ? " top" : ""); });
      const PH = { "360x780/0": "g4 149 | g1 304", "390x844/0": "g4 166 | g1 338", "390x844/34": "g4 149 | g1 304", "430x932/0": "g4 185 | g1 376", "430x932/34": "g4 169 | g1 345",
        "375x812/0": "g4 158 | g1 322", "375x812/34": "g4 140 | g1 286", "375x667/0": "g4 140 top | g1 230", "375x667/34": "g4 140 top | g1 187" };
      check("D16p. with a product pinned (the host's comments 200 px up, a viewer's 152), Grid with 2 or 3 and with 1 guest are sized so each bottom row ends at least 6 px above both lists at their tallest and no tag is under them (at 140 the tags go on top), at 360 x 780, 390 x 844, 430 x 932, 375 x 812 and 375 x 667 with and without a 34 px home bar; with none pinned, GGRID4 and GGRID1 themselves",
        J(listsP.host) === J({ bottom: 200, maxH: 200, left: 12, width: 250 }) && J(listsP.viewer) === J({ bottom: 152, maxH: 200, left: 12, width: 170 }) &&
        pinned.same4 && pinned.same1 && pinned.out.length === 108 && pinned.out.every(x => !x.bad) && J(pH) === J(PH),
        J([listsP, pinned.same4, pinned.same1, pinned.out.filter(x => x.bad), pH]));
      // NAMED (Dec 15 2026, FX4): the boxes' limits and stack at the nine sizes, a product pinned and not. The card's and Tools' CSS (read with has-prod set) give
      // their tops on each screen (plus the home bar); every stack (1 to 3 boxes, the camera full or in Corner right) is at least 72 x 104 and
      // ends 6 px above the card and Tools; a box dragged down ends 6 px above them (right) and the comment list at its tallest (left). With
      // no product, the limits and stacks are the FX3 ones (648 and 484) except the left limit on the SE. The one stack that cannot fit is
      // listed: Corner right with 3 guests on the SE with the home bar (three 72 x 104 boxes under the camera reach 593). BEFORE (none)
      const css7 = await host.evaluate(() => { const r = document.getElementById("bflv"), had = r.classList.contains("has-prod"); r.classList.add("has-prod");
        const cs = getComputedStyle(document.getElementById("bflvProd")), t = document.querySelector("#bflv .bflv-tbtn");
        const o = { card: { bottom: parseFloat(cs.bottom), height: parseFloat(cs.height) }, tools: { bottom: parseFloat(getComputedStyle(t).bottom), height: Math.round(t.getBoundingClientRect().height) } };
        if (!had) r.classList.remove("has-prod"); return o; });
      // NAMED (Dec 16 2026, FX5, the owner's two decisions): (1) the Corner right stack of 3 on the SE with the home bar and a product pinned is 64 x 92 with gaps of
      // 7 and ends 6 px above the card (no stack is over the card now; nothing else is under 72 x 104); (2) every box of every stack that reaches the host's
      // full comment list's height (within 6 px) has its left edge at least 6 px right of the list (its CSS left + width), and a box dragged anywhere across
      // that ends below the list's top - 6 has too (the drag line leftX: 291 at 360 wide, 279 at 375, 270 at 390 and 430). Each stack's three sizes are
      // pinned. BEFORE the row held only the 3-box sizes and the bottom/leftBottom limits, D7p required every stack with no product to equal gStack(n, cam),
      // allowed 72 x 104 everywhere and expected the one overlap "375x667/34 P right 3 by 23.6"; boxes beside the list were not checked
      const lim7 = await host.evaluate(([C, LS, LP]) => {
        const B = window.BFLive, rows = {}, bad = [], over = [], small = [], side = [];
        [[360, 780, 0], [390, 844, 0], [390, 844, 34], [430, 932, 0], [430, 932, 34], [375, 812, 0], [375, 812, 34], [375, 667, 0], [375, 667, 34]].forEach(([w, h, bar]) => [false, true].forEach(prod => {
          const size = w + "x" + h + "/" + bar, toolsTop = h - C.tools.bottom - bar - C.tools.height, cardTop = h - C.card.bottom - bar - C.card.height;
          const edge = prod ? Math.min(cardTop, toolsTop) : toolsTop, L = B.gBoxLimFor(w, h, bar, prod, -1, toolsTop), list = prod ? LP.host : LS.host, listTop = h - list.bottom - bar - list.maxH;
          const listRight = list.left + Math.min(list.width, w - 90), px = y => h * y / 844, sx = x => w * x / 390;
          const nearList = (x, y, bh) => px(y + bh) > listTop - 6 + 0.01 && sx(x) < listRight + 6 - 0.01;
          let row = (prod ? "P " : "N ") + L.bottom + "/" + L.leftBottom + "/" + L.leftX;
          ["full", "right"].forEach(cam => {
            row += " " + cam[0];
            [1, 2, 3].forEach(n => {
              const st = B.gStack(n, cam, L), gap = n > 1 ? st[1][1] - st[0][1] - st[0][3] : 8;
              row += " " + st[0][2] + "x" + st[0][3] + (gap !== 8 ? "/" + gap : "");
              st.forEach(r => { if (r[2] < 72 || r[3] < 104) small.push(size + (prod ? " P " : " N ") + cam + " " + n + " " + r[2] + "x" + r[3]); if (nearList(r[0], r[1], r[3])) side.push(size + (prod ? " P " : " N ") + cam + " " + n); });
              const e = px(st[n - 1][1] + st[n - 1][3]); if (e > edge - 6 + 0.01) over.push(size + (prod ? " P " : " N ") + cam + " " + n + " by " + (e - edge).toFixed(1));
              const dr = B.gClamp(300, 9999, st[0][2], st[0][3], L), dl = B.gClamp(20, 9999, st[0][2], st[0][3], L);
              if (px(dr[1] + st[0][3]) > edge - 6 + 0.01 || px(dl[1] + st[0][3]) > Math.min(edge, listTop) - 6 + 0.01) bad.push(size + " drag " + cam + " " + n);
              [20, 250, 262, 270, 274, 280, 285, L.leftX - 1, L.leftX, 300, 378].forEach(x => { const c = B.gClamp(x, 9999, st[0][2], st[0][3], L);
                if (nearList(c[0], c[1], st[0][3]) || px(c[1] + st[0][3]) > edge - 6 + 0.01) bad.push(size + (prod ? " P " : " N ") + "drag x " + x + " " + cam + " " + n); });
            });
          });
          rows[size] = (rows[size] ? rows[size] + " | " : "") + row;
        }));
        return { rows, bad, over, small, side };
      }, [css7, lists, listsP]);
      check("D7p. the guest boxes keep to the real layout: their limits come from the pinned card's and Tools' tops (6 px above) and the comment list's; every stack ends 6 px above the card and Tools (the Corner right SE stack too, 64 x 92 with gaps of 7, the only one under 72 x 104); every box beside the host's full comment list is at least 6 px right of it (stacks narrowed, keeping their shape), dragged boxes too, at the nine sizes with a product pinned and not",
        J(css7) === J({ card: { bottom: 108, height: 80 }, tools: { bottom: 30, height: css7.tools.height } }) && lim7.bad.length === 0 && lim7.over.length === 0 && lim7.side.length === 0 &&
        J(lim7.small) === J(["375x667/34 P right 3 64x92", "375x667/34 P right 3 64x92", "375x667/34 P right 3 64x92"]) &&
        J(lim7.rows) === J({
          "360x780/0": "N 648/484/291 f 104x150 104x150 87x126 r 85x122 85x122 85x122 | P 634/404/291 f 104x150 87x126 87x126 r 85x122 85x122 81x117",
          "390x844/0": "N 648/484/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122 | P 648/438/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122",
          "390x844/34": "N 648/484/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122 | P 616/404/270 f 104x150 104x150 104x150 r 85x122 85x122 77x111",
          "430x932/0": "N 648/484/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122 | P 648/476/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122",
          "430x932/34": "N 648/484/270 f 104x150 104x150 104x150 r 85x122 85x122 85x122 | P 637/445/270 f 104x150 104x150 104x150 r 85x122 85x122 82x118",
          "375x812/0": "N 648/484/279 f 104x150 104x150 99x143 r 85x122 85x122 85x122 | P 642/422/279 f 104x150 104x150 99x143 r 85x122 85x122 83x120",
          "375x812/34": "N 648/484/279 f 104x150 104x150 99x143 r 85x122 85x122 85x122 | P 607/386/279 f 104x150 99x143 99x143 r 85x122 85x122 75x108",
          "375x667/0": "N 648/469/279 f 104x150 104x150 99x143 r 85x122 85x122 85x122 | P 598/330/279 f 104x150 99x143 99x143 r 85x122 85x122 73x105",
          "375x667/34": "N 648/426/279 f 104x150 104x150 99x143 r 85x122 85x122 85x122 | P 555/287/279 f 104x150 99x143 98x142 r 85x122 85x122 64x92/7" }),
        J([css7, lim7]));
      // NAMED (Dec 16 2026, FX5): where the stack already clears the list by 6 px (390 and 430 wide, with and without the home bar, a product pinned and
      // not), the same stacks and dragged boxes as FX4 (frontend 2d2e617, its gStack, gClamp and gBoxLimFor run beside today's from the served file):
      // every stack of 1 to 3, the camera full and Corner right, and gClamp over a grid of 104 x 150, 87 x 126 and 72 x 104 boxes; with no limits
      // (D6, D7) the same at every size. BEFORE (none)
      const same7 = (() => {
        const vm = require("vm"), { execFileSync } = require("child_process");
        const load = src => { const a = src.indexOf("  var GMAX = 3,"), b = src.indexOf("  /* Every tile in screen-of-the-boards units");
          return a < 0 || b < a ? null : vm.runInNewContext(src.slice(a, b) + "\n;({ gStack: gStack, gClamp: gClamp, gBoxLimFor: gBoxLimFor });", {}); };
        let OLD, NEW;
        try { OLD = load(execFileSync("git", ["-C", FRONT, "show", "2d2e617:" + LIVE], { encoding: "utf8" })); NEW = load(FILES[LIVE]); } catch (e) { return { err: e.message }; }
        if (!OLD || !NEW) return { err: "slice" };
        const out = { stacks: 0, drags: 0, diff: [] };
        [[390, 844, 0], [390, 844, 34], [430, 932, 0], [430, 932, 34]].forEach(([w, h, bar]) => [false, true].forEach(prod => {
          const tt = h - 30 - bar - 68, Lo = OLD.gBoxLimFor(w, h, bar, prod, -1, tt), Ln = NEW.gBoxLimFor(w, h, bar, prod, -1, tt), size = w + "x" + h + "/" + bar + (prod ? " P" : " N");
          if (Lo.bottom !== Ln.bottom || Lo.leftBottom !== Ln.leftBottom) out.diff.push(size + " lim");
          ["full", "right"].forEach(cam => [1, 2, 3].forEach(n => { out.stacks++; if (JSON.stringify(OLD.gStack(n, cam, Lo)) !== JSON.stringify(NEW.gStack(n, cam, Ln))) out.diff.push(size + " " + cam + " " + n); }));
          for (let x = 0; x <= 390; x += 5) for (let y = 0; y <= 844; y += 20) [[104, 150], [87, 126], [72, 104]].forEach(([bw, bh]) => { out.drags++;
            if (JSON.stringify(OLD.gClamp(x, y, bw, bh, Lo)) !== JSON.stringify(NEW.gClamp(x, y, bw, bh, Ln))) out.diff.push(size + " drag " + x + "," + y + " " + bw); });
        }));
        ["full", "right"].forEach(cam => [1, 2, 3].forEach(n => { if (JSON.stringify(OLD.gStack(n, cam)) !== JSON.stringify(NEW.gStack(n, cam))) out.diff.push("nolim " + cam + " " + n); }));
        out.diff = out.diff.slice(0, 20);
        return out;
      })();
      check("D7q. at 390 and 430 wide (with and without the home bar, a product pinned and not) the boxes are FX4's (frontend 2d2e617) exactly: 48 stacks and 81,528 dragged positions the same; with no limits, every stack the same",
        !same7.err && same7.stacks === 48 && same7.drags === 81528 && same7.diff.length === 0, J(same7));
      const fit140 = await host.evaluate(() => { const r = window.BFLive.gGrid4For(360, 600, 34); return [r.cells[2][3], r.tagTop, window.BFLive.gGrid4For(390, 844, 0).cells === window.BFLive.GGRID4]; });
      check("D16. Grid with 2 or 3, sized from the real screen: its bottom row ends at least 6 px above the comment list at its tallest and no name tag (with its muted mic) is under it, on the host's screen (90 px up, 12 to 262 px across) and a viewer's (80 px up, 12 to 182 px), at most 200 px tall, at 360 x 780, 390 x 844, 430 x 932, 375 x 812 and 375 x 667 with and without a 34 px home bar (no bar at 360); 208 tall where it was, never under 140 (tags on top there)",
        J(lists.host) === J({ bottom: 90, maxH: 200, left: 12, width: 250 }) && J(lists.viewer) === J({ bottom: 80, maxH: 200, left: 12, width: 170 }) && g4.length === 72 && g4.every(x => !x.under) &&
        J(heights) === J(HEIGHTS) && J(fit140) === J([140, true, true]),
        J([lists, g4.filter(x => x.under), heights, fit140]));
      // NAMED (Dec 15 2026, FX4): Grid with 1 guest and no product, sized from the real screen (gGrid1For): its tiles end 6 px above both lists at their tallest
      // and no tag is under them, at the nine sizes; GGRID1 itself where it already clears. BEFORE (none: D16 drew GGRID1 at every size, unchecked)
      const one0 = await host.evaluate(LS => {
        const B = window.BFLive, out = [], hts = {};
        [[360, 780, 0], [390, 844, 0], [390, 844, 34], [430, 932, 0], [430, 932, 34], [375, 812, 0], [375, 812, 34], [375, 667, 0], [375, 667, 34]].forEach(([w, h, bar]) => {
          const m = B.viewOf(w, h), k = m.V.w / 390, fit = B.gGrid1For(w, h, bar, false);
          hts[w + "x" + h + "/" + bar] = (fit.cells === B.GGRID1 ? "GGRID1" : String(fit.cells[0][3])) + (fit.tagTop ? " top" : "");
          fit.cells.forEach((cell, i) => {
            const f = B.gFrame(m.V, cell), sx = m.ox + f[0] * m.s, tileBottom = m.oy + (f[1] + f[3]) * m.s, tagBottom = m.oy + (fit.tagTop ? f[1] + 26 * k : f[1] + f[3] - 6 * k) * m.s;
            ["host", "viewer"].forEach(who => { const L = LS[who], listTop = h - L.bottom - bar - L.maxH, under = sx < L.left + L.width;
              out.push({ who, size: w + "x" + h + "/" + bar, i, bad: under && (tagBottom > listTop + 0.01 || (!fit.tagTop && tileBottom > listTop - 6 + 0.01)), tileBottom: +tileBottom.toFixed(1), listTop }); });
          });
        });
        return { out, hts };
      }, lists);
      check("D16b. Grid with 1 guest and no product, sized from the real screen: its tiles end at least 6 px above the host's and a viewer's comment list at their tallest and no tag is under them, at the nine sizes; GGRID1 itself where it already clears (390 x 844, 430 x 932 with and without the home bar, 375 x 812)",
        one0.out.length === 36 && one0.out.every(x => !x.bad) &&
        J(one0.hts) === J({ "360x780/0": "423", "390x844/0": "GGRID1", "390x844/34": "414", "430x932/0": "GGRID1", "430x932/34": "GGRID1", "375x812/0": "GGRID1", "375x812/34": "400", "375x667/0": "369", "375x667/34": "326" }),
        J([one0.out.filter(x => x.bad), one0.hts]));
      // a photo, then Grid: the photo goes; the composite's tags
      await host.evaluate(() => { const h = window.BFLive.state().host, c = document.createElement("canvas"); c.width = 200; c.height = 200; c.getContext("2d").fillRect(0, 0, 200, 200);
        if (!document.getElementById("bflvPh")) { const d = document.createElement("div"); d.id = "bflvPh"; d.className = "bflv-ph"; d.innerHTML = '<button class="bflv-rm"></button><span class="bflv-hint"></span>'; window.BFLive.state().root.appendChild(d); }
        h.addPhoto({ img: c, nw: 200, nh: 200 }); window.BFLive.phPlace(); });
      const phBoxes = await host.evaluate(() => !document.getElementById("bflvPh").hidden);
      await host.evaluate(() => window.BFLive.gAct("g-lay-grid", document.body)); await sleep(400);
      await host.evaluate(id => { const b = document.createElement("b"); b.setAttribute("data-uid", id); b.setAttribute("data-muted", "0"); return window.BFLive.gAct("g-mute", b); }, G2);
      await sleep(1500);
      const px = await host.evaluate(ids => {
        const B = window.BFLive, h = B.state().host, g = h.cg, R = h.gRects, k = h.map().V.w / 390;
        const at = (x, y) => Array.from(g.getImageData(Math.round(x), Math.round(y), 1, 1).data).slice(0, 3);
        const ht = R.host.tag, t2 = R[ids[1]].tag;
        // the HOST box: 7k in from the tag's left, its top edge band (above the word); the red mic: 8k in from the tag's right end, mid-height
        return { grid: B.gGrid(h), host: at(ht[0] + 8 * k, ht[1] + 5 * k), mic: at(t2[0] + t2[2] - 8 * k, t2[1] + t2[3] / 2), cam: B.camBox(), photo: document.getElementById("bflvPh").hidden };
      }, [G1, G2]);
      const near = (c, t) => c && Math.abs(c[0] - t[0]) < 40 && Math.abs(c[1] - t[1]) < 40 && Math.abs(c[2] - t[2]) < 40;
      check("D10. Grid replaces the camera layouts and the photo (no camera zoom box, the photo's outline hidden); the stream carries the cyan HOST tag and a muted guest's red mic",
        phBoxes === true && px.grid === true && px.cam === null && px.photo === true && near(px.host, [34, 211, 238]) && near(px.mic, [225, 29, 72]), J([phBoxes, px]));
      // NAMED (Dec 14 2026, FX2): the live host at each size (its home bar emulated on the hidden probe the page reads): the tiles drawn are
      // gGrid4For's cells; at 360 x 780, 390 x 844 and 430 x 932 with no home bar exactly the 208 px GGRID4 (the same rectangles and tags as
      // before FX2); at 360 x 600 with a 34 px bar 140 px with the bottom row's tags (and muted mic) at the top of their tiles. BEFORE (none)
      const SIZES17 = [[360, 780, 0], [390, 844, 0], [430, 932, 0], [390, 844, 34], [375, 812, 0], [375, 812, 34], [375, 667, 0], [375, 667, 34], [360, 600, 34]], fitted = [];
      for (const [w, h, bar] of SIZES17) {
        await host.setViewportSize({ width: w, height: h });
        await host.evaluate(b => { const p = document.getElementById("bflvGsafe"); if (p) p.style.height = b + "px"; }, bar);
        await sleep(800);
        fitted.push(await host.evaluate(([ids, w, h, bar]) => {
          const B = window.BFLive, hh = B.state().host, m = hh.map(), k = m.V.w / 390, R = hh.gRects || {}, fit = B.gGrid4For(w, h, bar);
          const sc = r => r ? [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s].map(v => +v.toFixed(2)) : null;
          const want = fit.cells.slice(1).map(c => sc(B.gFrame(m.V, c))), got = ids.map(id => sc(R[id])), tags = ids.map(id => sc(R[id] && R[id].tag));
          const tagOk = ids.map((id, i) => { const r = got[i], t = tags[i]; if (!r || !t) return false; const top = fit.tagTop && i >= 1; return Math.abs(t[1] - (top ? r[1] + 6 * k * m.s : r[1] + r[3] - 6 * k * m.s - t[3])) < 0.05; });
          const listTop = h - 90 - bar - 200, ends = got.slice(1).map(r => r && +(r[1] + r[3]).toFixed(1)), tagEnds = tags.slice(1).map(t => t && +(t[1] + t[3]).toFixed(1));
          // NAMED (Dec 15 2026, FX4): and its 1-guest tiles (gTiles with one seated, in the same moment) are gGrid1For's with no product. BEFORE (none)
          const st1 = B.state(), all = st1.g.snap.on; st1.g.snap.on = all.slice(0, 1); let one; try { one = B.gTiles(hh); } finally { st1.g.snap.on = all; }
          const fit1 = B.gGrid1For(w, h, bar, false), oneOk = J2(one.map(t => t.r)) === J2(fit1.cells) && one.every(t => !!t.tagTop === fit1.tagTop), cellH1 = fit1.cells[0][3];
          return { size: w + "x" + h + "/" + bar, stage: [hh.stage.clientWidth, hh.stage.clientHeight], same: J2(got) === J2(want), tagOk, tagTop: fit.tagTop, cellH: fit.cells[2][3], ends, tagEnds, listTop, oneOk, cellH1,
            g4: fit.cells === B.GGRID4, raw: ids.map(id => R[id] ? Array.from(R[id]).concat(Array.from(R[id].tag || [])).map(v => +v.toFixed(3)) : null) };
          function J2(x) { return JSON.stringify(x); }
        }, [[G1, G2, G3], w, h, bar]));
      }
      // NAMED (Dec 15 2026, FX3): the same live host with a product pinned (has-prod on its #bflv, as prodShow sets it): the 2 x 2 drawn is
      // gGrid4For's pinned cells, the bottom row 6 px above the raised list (tags on top at 140); and its tiles for 1 guest (gTiles with one
      // seated, taken in the same moment) are gGrid1For's. BEFORE (none)
      const SIZES17P = [[360, 780, 0], [390, 844, 0], [430, 932, 0], [390, 844, 34], [430, 932, 34], [375, 812, 0], [375, 812, 34], [375, 667, 0], [375, 667, 34]], fittedP = [];
      await host.evaluate(() => { document.getElementById("bflv").classList.add("has-prod"); });
      for (const [w, h, bar] of SIZES17P) {
        await host.setViewportSize({ width: w, height: h });
        await host.evaluate(b => { const p = document.getElementById("bflvGsafe"); if (p) p.style.height = b + "px"; }, bar);
        await sleep(800);
        fittedP.push(await host.evaluate(([ids, w, h, bar]) => {
          const B = window.BFLive, st = B.state(), hh = st.host, m = hh.map(), k = m.V.w / 390, R = hh.gRects || {}, fit = B.gGrid4For(w, h, bar, true), fit1 = B.gGrid1For(w, h, bar, true);
          const sc = r => r ? [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s].map(v => +v.toFixed(2)) : null;
          const want = fit.cells.slice(1).map(c => sc(B.gFrame(m.V, c))), got = ids.map(id => sc(R[id])), tags = ids.map(id => sc(R[id] && R[id].tag));
          const tagOk = ids.map((id, i) => { const r = got[i], t = tags[i]; if (!r || !t) return false; const top = fit.tagTop && i >= 1; return Math.abs(t[1] - (top ? r[1] + 6 * k * m.s : r[1] + r[3] - 6 * k * m.s - t[3])) < 0.05; });
          const listTop = h - 200 - bar - 200, ends = got.slice(1).map(r => r && +(r[1] + r[3]).toFixed(1)), tagEnds = tags.slice(1).map(t => t && +(t[1] + t[3]).toFixed(1));
          const all = st.g.snap.on; st.g.snap.on = all.slice(0, 1); let one; try { one = B.gTiles(hh); } finally { st.g.snap.on = all; }
          const oneOk = JSON.stringify(one.map(t => t.r)) === JSON.stringify(fit1.cells) && one.every(t => !!t.tagTop === fit1.tagTop);
          return { size: w + "x" + h + "/" + bar, root: st.root && st.root.id, same: JSON.stringify(got) === JSON.stringify(want), tagOk, tagTop: fit.tagTop, cellH: fit.cells[2][3], cellH1: fit1.cells[1][3], oneOk, ends, tagEnds, listTop };
        }, [[G1, G2, G3], w, h, bar]));
      }
      await host.evaluate(() => { document.getElementById("bflv").classList.remove("has-prod"); });
      check("D17p. the live host with a product pinned: the 2 x 2 drawn is fitted to the raised comment list (bottom row 6 px above it, or its tags on top at 140) and Grid with 1 guest takes gGrid1For's tiles, at all nine sizes",
        fittedP.length === 9 && fittedP.every(x => x.root === "bflv" && x.same && x.tagOk.every(Boolean) && x.oneOk) &&
        fittedP.filter(x => !x.tagTop).every(x => x.ends.every(e => e <= x.listTop - 6)) && fittedP.filter(x => x.tagTop).every(x => x.tagEnds.every(e => e <= x.listTop)) &&
        J(fittedP.map(x => x.cellH + (x.tagTop ? " top" : "") + "/" + x.cellH1)) === J(["149/304", "166/338", "185/376", "149/304", "169/345", "158/322", "140/286", "140 top/230", "140 top/187"]),
        J(fittedP));
      await host.setViewportSize({ width: 390, height: 844 }); await host.evaluate(() => { const p = document.getElementById("bflvGsafe"); if (p) p.style.height = ""; }); await sleep(800);
      const f17 = s => fitted.find(x => x.size === s);
      check("D17. the live host's Grid at each size: the tiles drawn are the ones fitted to its screen and home bar; the bottom row ends at least 6 px above the host's comment list (tags too), except at 140 px where its tags and mic go on top; at 360 x 780, 390 x 844 and 430 x 932 (no home bar) the 208 px GGRID4 itself",
        fitted.length === 9 && fitted.every(x => x.same && x.tagOk.every(Boolean) && x.stage[0] === +x.size.split("x")[0]) &&
        fitted.filter(x => !x.tagTop).every(x => x.ends.every(e => e <= x.listTop - 6)) && fitted.filter(x => x.tagTop).every(x => x.tagEnds.every(e => e <= x.listTop)) &&
        J(fitted.map(x => x.cellH + (x.tagTop ? " top" : ""))) === J(["208", "208", "208", "204", "208", "197", "181", "160", "140 top"]) &&
        ["360x780/0", "390x844/0", "430x932/0"].every(s => f17(s).g4) &&
        // NAMED (Dec 15 2026, FX4): 1 guest, no product. BEFORE (none)
        fitted.every(x => x.oneOk) && J(fitted.map(x => x.cellH1)) === J([423, 427, 427, 414, 427, 400, 369, 326, 279]),
        J(fitted.map(x => { const y = Object.assign({}, x); delete y.raw; return y; })));
      // the tap menu
      const s3 = await host.evaluate(id => { const B = window.BFLive, h = B.state().host, m = h.map(), t = B.gTiles(h).find(x => x.id === id), f = B.gFrame(m.V, t.r); return [m.ox + (f[0] + f[2] / 2) * m.s, m.oy + (f[1] + f[3] / 2) * m.s]; }, G3);
      await host.mouse.click(s3[0], s3[1]); await sleep(300);
      const menu = await host.evaluate(() => { const m = document.getElementById("bflvGmenu"), s = document.getElementById("bflvGsel"); return m ? { items: Array.from(m.querySelectorAll("button")).map(b => [b.textContent, Math.round(b.getBoundingClientRect().height), getComputedStyle(b).color]), sel: !!s, selB: s && getComputedStyle(s).borderTopColor } : null; });
      await host.mouse.click(30, 760); await sleep(200);
      const closed = await host.evaluate(() => !document.getElementById("bflvGmenu"));
      check("D11. the host taps a guest's tile: Mute mic / View profile / Remove from Live (red), each 44 px, the tile edged in cyan; a tap elsewhere closes it",
        menu && J(menu.items.map(x => x[0])) === J(["Mute mic", "View profile", "Remove from Live"]) && menu.items.every(x => x[1] >= 44) && menu.items[2][2] === "rgb(252, 165, 165)" &&
        menu.sel && menu.selB === "rgb(34, 211, 238)" && closed, J([menu, closed]));
      // the guest's controls
      const gg = await g1.evaluate(() => { const b = s => { const e = document.querySelector(s); if (!e || e.hidden) return null; const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom)]; };
        return { with: b("#bflvGwith"), withT: (document.getElementById("bflvGwith") || {}).textContent, ctl: b("#bflvGctl"), btns: Array.from(document.querySelectorAll("#bflvGctl button")).map(x => [x.getAttribute("aria-label") || x.textContent, Math.round(x.getBoundingClientRect().height), getComputedStyle(x, "::before").top]),
          cmts: b("#bflvCmts"), gift: b(".bflv-gift"), bar: b("#bflvCbar"), prod: b("#bflvProd"), desc: b(".bflv-desc"), pill: b(".bflv-hpill"), x: b(".bflv-x"), join: b("#bflvJoin"),
          leave: getComputedStyle(document.querySelector(".bflv-gleave")).borderTopColor }; });
      check("D12. the guest sees \"You are live with Earth Rose\", their mic, camera, flip and a red-edged Leave, top left under the title, clear of the comments, Gifts, Tip, Share and the bar; Request to join is gone; every tap 44 px",
        gg.withT === "You are live with Earth Rose" && gg.ctl && J(gg.btns.map(x => x[0])) === J(["Mute your mic", "Turn off your camera", "Flip camera", "Leave"]) &&
        gg.btns.every(x => x[1] >= 44 || (x[1] === 36 && x[2] === "-4px")) && gg.leave === "rgb(225, 29, 72)" && gg.join === null &&
        [gg.cmts, gg.gift, gg.bar, gg.desc, gg.pill, gg.x].every(o => !over(gg.ctl, o) && !over(gg.with, o)) && gg.ctl[0] === 12, J(gg));
      // Talk's photo button beside GIF
      const talk = await host.evaluate(src => {
        const rules = []; const re = /"(#bfp-talk [^"\\]*(?:\\.[^"\\]*)*)"/g; let m; while ((m = re.exec(src))) { try { rules.push(JSON.parse('"' + m[1] + '"')); } catch (e) { /* skip */ } }
        const st = document.createElement("style"); st.textContent = rules.join("\n"); document.head.appendChild(st);
        const d = document.createElement("div"); d.id = "bfp-talk"; d.style.cssText = "position:fixed;left:0;top:0;width:390px;z-index:2147483647;background:#070B18";
        d.innerHTML = '<div class="bfp-row" style="display:flex"><div class="bfp-box" style="display:flex;align-items:center;flex:1"><textarea class="bfp-input" rows="1"></textarea><button type="button" class="bfp-tool" id="tP">P</button><button type="button" class="bfp-tool" id="tG">G</button></div></div>';
        document.body.appendChild(d);
        const p = document.getElementById("tP"), r = p.getBoundingClientRect(), bs = getComputedStyle(p, "::before");
        const hit = (x, y) => { const e = document.elementFromPoint(x, y); return e && (e.id || e.className); };
        const out = { w: r.width, h: r.height, left: bs.left, right: bs.right, top: bs.top, bottom: bs.bottom, in8: hit(r.left - 4, r.top + r.height / 2), out9: hit(r.left - 10, r.top + r.height / 2), gif: hit(r.right + 2, r.top + r.height / 2) };
        document.getElementById("tG").hidden = true; out.alone = [getComputedStyle(p, "::before").left, getComputedStyle(p, "::before").right];
        d.remove(); st.remove(); return out;
      }, FILES[FEED]);
      check("D13. Talk: with GIF shown, Photo's tap area takes the last 8 px of the text box's (44 x 44, nothing moves); its look is still 36 x 40; without GIF it is as before",
        talk.w === 36 && talk.h === 40 && talk.left === "-8px" && talk.right === "0px" && talk.top === "-2px" && talk.bottom === "-2px" && talk.in8 === "tP" && /bfp-input/.test(talk.out9) && talk.gif === "tG" &&
        J(talk.alone) === J(["0px", "-8px"]), J(talk));
      await host.evaluate(() => window.BFLive.gAct("g-lay-boxes", document.body));
      await host.evaluate(id => { const b = document.createElement("b"); b.setAttribute("data-uid", id); b.setAttribute("data-muted", "1"); return window.BFLive.gAct("g-mute", b); }, G2);
      await sleep(1200);
    }
    if (ONLY.indexOf("B") !== -1) {
      console.log("\n══ B. a live over WebRTC ══");
      if (!P[G1]) {   // B on its own: three guests ask and are taken
        for (const g of [G1, G2, G3]) { const p = await open(g); await p.evaluate(id => window.BFLive.watch(id), S1); await p.waitForSelector(".bflv-hpill", { timeout: 20000 }); }
        await sleep(800);
        // NAMED (Dec 15 2026, FX3): accept only once the ask has landed. BEFORE await sleep(300) then G.accept, its answer unread
        for (const g of [G1, G2, G3]) { await P[g].click("#bflvJoin"); await waitRow(g, ["requested"]); await G.accept(W.deps, W.hub, HOST, S1, { user_id: g }); }
      }
      const ok3 = await P[HOST].waitForFunction(() => { const g = window.BFLive.state().g; return g && Object.keys(g.peers).length === 3 && Object.keys(g.peers).every(k => g.peers[k].state === "connected" && g.peers[k].video && g.peers[k].video.videoWidth > 0); }, null, { timeout: 30000 }).then(() => true, () => false);
      const rets = [];
      for (const g of [G1, G2, G3]) rets.push(await P[g].waitForFunction(() => { const r = document.getElementById("bflvRet"); return r && r.classList.contains("is-video") && r.videoWidth === 360 && r.srcObject.getAudioTracks().length === 1; }, null, { timeout: 20000 }).then(() => true, () => false));
      check("B1. three guests connect by WebRTC: the host draws each camera; each guest gets the return feed (the composite, 360 x 640, and sound)", ok3 && rets.every(Boolean), J([ok3, rets]));
      await sleep(2500);
      const ear = {}; for (const g of [G1, G2, G3]) ear[g] = await P[g].evaluate(HEAR, "#bflvRet");
      // the host's tone (440) is in every return; "loud" is within 15 dB of it, "quiet" at least 30 dB under it (an absent tone reads 45 to 60 under)
      const loud = (e, f) => !!e && e[f] >= e[440] - 15 && e[440] >= 60, quiet = (e, f) => !!e && e[f] <= e[440] - 30;
      check("B2. mix-minus: each guest hears the host and the other guests, never their own voice",
        loud(ear[G1], 440) && loud(ear[G1], 784) && quiet(ear[G1], 554) && loud(ear[G3], 440) && loud(ear[G3], 554) && quiet(ear[G3], 784) && loud(ear[G2], 440) && quiet(ear[G2], 659), J(ear));
      // the host mutes G2 (the tap menu's Mute mic)
      await P[HOST].evaluate(id => { const b = document.createElement("b"); b.setAttribute("data-uid", id); b.setAttribute("data-muted", "0"); return window.BFLive.gAct("g-mute", b); }, G2);
      await sleep(1500);
      const g2view = await P[G2].evaluate(() => [document.querySelector('[data-lv="g-mic"]').getAttribute("aria-pressed"), window.BFLive.state().g.me.host_muted]);
      // the host's side holds on its own: G2's page keeps sending its voice (a changed page could), and still no one hears it
      await P[G2].evaluate(() => { const gp = window.BFLive.state().g.gp; gp.camS.getAudioTracks().forEach(t => { t.enabled = true; }); });
      await sleep(800);
      const earM = {}; for (const g of [G1, G3]) earM[g] = await P[g].evaluate(HEAR, "#bflvRet");
      check("B3. the host's mute: the guest's mic shows muted (host_muted) and their voice is in no one's mix (it was before), even if their page kept sending it", loud(ear[G1], 659) && quiet(earM[G1], 659) && quiet(earM[G3], 659) && loud(earM[G1], 784) && J(g2view) === J(["true", true]), J([earM, g2view]));
      // "You" over one's own tag
      await sleep(600);
      const you = await P[G1].evaluate(() => { const y = document.getElementById("bflvGyou"), g = window.BFLive.state().g.gp, st = document.querySelector(".bflv-stage"); if (!y || y.hidden || !g || !g.tag) return null;
        const m = window.BFLive.viewOf(st.clientWidth, st.clientHeight), t = g.tag, r = y.getBoundingClientRect(); return { tag: [m.ox + t[0] * m.s, m.oy + t[1] * m.s, t[2] * m.s, t[3] * m.s].map(Math.round), you: [r.left, r.top, r.width, r.height].map(Math.round), text: y.textContent }; });
      check("B4. \"You\" lies over the guest's own name tag in the return feed (the tag's own box)", you && you.text === "You" && you.tag.every((v, i) => Math.abs(v - you.you[i]) <= 1), J(you));
      // the sound-only fallback: G3's video send encodes nothing
      await P[HOST].evaluate(id => { const p = window.BFLive.state().g.peers[id]; p.pc.getStats = () => Promise.resolve(new Map([["v", { type: "outbound-rtp", kind: "video", framesEncoded: 7 }]])); }, G3);
      // NAMED (Dec 15 2026, FX2): timed from the host's own decision. The host decides after three stalled polls of its 2 s stats timer
      // (G_STALL_MS); on a busy machine that timer runs late (7.1 to 11.5 s seen), which pushed the guest's switch past the old 15 s window
      // counted from the stall, the one failure: [false, "sound", ...], the host deciding during the wait. Now: the host decides (within 30 s)
      // and not before its stall rule allows (3.9 s, stricter than before), then the guest follows within 5 s of that decision.
      // BEFORE: the guest switched within 15 s of the stall (P[G3].waitForFunction(..., { timeout: 15000 })), then the host's mode was read
      const tStall = Date.now();
      const hostAt = await P[HOST].waitForFunction(id => window.BFLive.state().g.peers[id].mode === "sound", G3, { timeout: 30000, polling: 100 }).then(() => Date.now() - tStall, () => null);
      const tHost = Date.now();
      const sound = hostAt !== null && await P[G3].waitForFunction(() => { const r = document.getElementById("bflvRet"), g = window.BFLive.state().g.gp; return g && g.mode === "sound" && r && !r.classList.contains("is-video"); }, null, { timeout: 5000, polling: 100 }).then(() => true, () => false);
      const follow = Date.now() - tHost;
      const hostMode = await P[HOST].evaluate(id => window.BFLive.state().g.peers[id].mode, G3);
      const ear3 = await P[G3].evaluate(HEAR, "#bflvRet");
      check("B5. when the host's phone cannot encode another video, that guest gets sound only (they watch the ordinary stream) and still hears everyone",
        hostAt !== null && hostAt >= 3900 && sound && follow <= 5000 && hostMode === "sound" && loud(ear3, 440) && loud(ear3, 554), J([sound, hostMode, hostAt, follow, ear3]));
      // Remove, Leave
      await P[HOST].evaluate(id => { const b = document.createElement("b"); b.setAttribute("data-uid", id); return window.BFLive.gAct("g-remove", b); }, G3); await sleep(1200);
      const g3s = await P[G3].evaluate(() => [window.BFLive.state().g.me.state, (document.getElementById("bflvRefused") || {}).textContent, !!document.getElementById("bflvRet"), document.getElementById("bflvJoin").hidden]);
      await P[G2].evaluate(() => document.querySelector('[data-lv="g-leave"]').click()); await sleep(1200);
      const g2s = await P[G2].evaluate(() => [window.BFLive.state().g.me.state, !!document.getElementById("bflvRet"), document.getElementById("bflvGctl").hidden, document.getElementById("bflvJoin").hidden]);
      const hostPeers = await P[HOST].evaluate(() => Object.keys(window.BFLive.state().g.peers).length);
      check("B6. Remove from Live: the guest is told \"The host removed you from the live.\" and is a viewer again; Leave: a viewer again; the host's connections to them close",
        J(g3s) === J(["removed", "The host removed you from the live.", false, false]) && J(g2s) === J(["left", false, true, false]) && hostPeers === 1, J([g3s, g2s, hostPeers]));
      // cannot connect: V4's network passes no path (no relay at launch)
      const v4 = await open(V4, { noPath: true });
      await v4.evaluate(id => window.BFLive.watch(id), S1); await v4.waitForSelector(".bflv-hpill", { timeout: 20000 }); await sleep(600);
      await v4.click("#bflvJoin"); await waitRow(V4, ["requested"]);   // NAMED (Dec 15 2026, FX3): BEFORE await sleep(400)
      const acc4 = await G.accept(W.deps, W.hub, HOST, S1, { user_id: V4 });
      const failed = await v4.waitForFunction(() => (document.getElementById("bflvRefused") || {}).textContent === "Can't connect right now", null, { timeout: 30000 }).then(() => true, () => false);
      await sleep(800);
      const v4s = await v4.evaluate(() => [window.BFLive.state().g.me.state, !!document.getElementById("bflvRet"), document.getElementById("bflvGctl").hidden]);
      check("B7. no relay: a guest whose connection cannot be made sees \"Can't connect right now\" after 20 s and stays a viewer; the live goes on; the failure is counted once (the stream and the time)",
        acc4.status === 200 && failed && J(v4s) === J(["left", false, true]) && W.db.t.live_guest_failures.length === 1 && W.db.t.live_guest_failures[0].stream_id === S1 &&
        W.rows(V4).filter(x => x.state === "left").length === 1 && await P[HOST].evaluate(() => window.BFLive.state().host.live === true), J([acc4.status, failed, v4s, W.db.t.live_guest_failures]));
    }
    const allErrs = Object.keys(errs).reduce((a, k) => a.concat(errs[k]), []);
    check("D14. no page error on any page, no server error", allErrs.length === 0 && !(W.errors || []).length, J([allErrs, W.errors]));
  } catch (e) {
    check("D/B. the browser run completes", false, String(e && e.stack || e).slice(0, 400));
  } finally {
    await browser.close().catch(() => {});
    srv.close();
    W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); r.clients.forEach(c => { try { if (c.close) c.close(); } catch (e) { /* gone */ } }); if (r.g) r.g.holds.forEach(t => clearTimeout(t)); });
  }
}

(async function main() {
  if (ONLY.indexOf("S") !== -1) await serverChecks();
  if (ONLY.indexOf("D") !== -1 || ONLY.indexOf("B") !== -1) await browserChecks();
  T.finish();
})().catch(e => { check("the check runs to the end", false, String(e && e.stack || e)); T.finish(); });
