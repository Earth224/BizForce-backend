"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveDesktop.js — LDV (Dec 16 2026): desktop Live (scripts/bf-live.js,
   the owner's boards live-desktop.png 1-3, live-desktop-2.png 4-6 and
   live-framing.png 7), lib/liveGuests.js's 8 layouts and migration 225, with
   the owner's answers of Dec 16 2026: a desktop host sends 1280 x 720 (the
   same codec, bitrate and frame rate), a phone host 720 x 1280; an upright
   stream on the desktop player is Fit (blurred sides, the default) or Fill
   (cropped to the full width), a wide one fills the player; Message only
   opens Inbox; desktop from 1024 px wide; framing in memory only.

     S. the server and the files: the 8 layouts (lib/liveGuests.js, the
        page's DK_LAYS and 225's CHECK, in one order), the layout route takes
        each and refuses anything else, 225 paste-safe, every desktop CSS rule
        scoped to the desktop, its colours the Live screens' own
     D. the desktop page in headless Chromium (the real bf-live.js, served
        with any mutation) at 1280, 1440 and 1920: the shell, the player, the
        title row and the chat panel; Standard, Theater, Full screen (the
        see-through chat, Hide chat, Exit); Fit and Fill; Message; the gift
        picker inside the panel; comments, Follow and Share by the phone's
        routes; the host's 1280 x 720 stream, bar and Guests tab; the 8 layouts
        clear of every control, the card, the comments and the panel; dragging
        in the Boxes layouts; framing (1.0 to 3.0, plus and minus, the wheel,
        drag, Reset, Done, per layout, a guest's tile, a guest's own framing by
        signal); below 1024 px the phone's screen
     B. the phone's Live screens pixel-identical before LDV (the frontend at
        66dd3b5) and now, at 360, 390 and 430 wide: Live now, Go live, the
        host's live (Boxes and Grid with guests), the Guests sheet, the viewer
        with a pinned product and with an upright stream playing; a phone viewer of a wide stream sees
        it whole (fitted to the width)

   Never the real database, never R2, never Cloudflare, never the network
   (everything runs on 127.0.0.1), no model. Needs Playwright's Chromium
   (PW_CHROMIUM_EXE); D and B fail, never pass, without it.
   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   DESK_ONLY=S, D or B (any of them) runs those sections; LDV_SHOTS=<folder>
   saves the board shots (1440 x 900) while D runs.
   ════════════════════════════════════════════════════════════════════════ */
const http = require("http"), fs = require("fs"), path = require("path"), cp = require("child_process");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const LIVE = "scripts/bf-live.js", FEED = "scripts/bf-feed.js", GIFTS = "scripts/bf-gifts.js", TABSJ = "scripts/bf-home-tabs.js";   // NAMED (Dec 17 2026, LDVF): + TABSJ. BEFORE without
const GL = "@lib/liveGuests.js", RM = "@lib/liveRoom.js", LV = "@lib/live.js", M225 = "@supabase/migrations/225_ldv_live_layouts.sql";
const BEFORE_LDV = "66dd3b5";   // the frontend at FX5, before LDV
const MUTATIONS = {
  // S
  "layouts-two-only": [[GL, "const LAYOUTS = [\"boxes\", \"boxes_left\", \"boxes_bottom\", \"boxes_top\", \"spotlight\", \"side\", \"grid\", \"grid_row\"];", "const LAYOUTS = [\"boxes\", \"grid\"];"]],
  "layout-anything": [[GL, "    if (LAYOUTS.indexOf(want) === -1) return fail(400, MESSAGES.badLayout, \"bad_layout\", { field: \"layout\" });\n", ""]],
  "css-unscoped": [[LIVE, "    \"#bflv.bflv-dk .bfdk-sp{flex:1}\",", "    \".bfdk-sp{flex:1}\","]],
  "css-new-colour": [[LIVE, "\"#bflv.bflv-dk .bfdk-hw{display:inline-flex;align-items:center;height:30px;padding:0 12px;border-radius:15px;background:#0D1328;", "\"#bflv.bflv-dk .bfdk-hw{display:inline-flex;align-items:center;height:30px;padding:0 12px;border-radius:15px;background:#123456;"]],
  // D
  "desktop-from-900": [[LIVE, "  var DK_MIN = 1024;", "  var DK_MIN = 900;"]],
  "wide-is-portrait": [[LIVE, "  var WIDE = Object.assign({}, VIDEO, { width: 1280, height: 720 });", "  var WIDE = Object.assign({}, VIDEO);"]],
  "wide-higher-bitrate": [[LIVE, "  var WIDE = Object.assign({}, VIDEO, { width: 1280, height: 720 });", "  var WIDE = Object.assign({}, VIDEO, { width: 1280, height: 720, bitrate: 2500000 });"]],
  "init-portrait": [[LIVE, "liveInit({ width: vidOf(this).width, height: vidOf(this).height,", "liveInit({ width: VIDEO.width, height: VIDEO.height,"]],
  "host-not-wide": [[LIVE, "      S.host.wide = S.dk;", "      S.host.wide = false;"]],
  // NAMED (Dec 17 2026, LDVF): the anchor + "&& !guests" (fix 6). BEFORE "    if (up && !hosting && S.dkFit === \"fill\") { sw = aw; sh = aw * fh / fw; }"
  "fill-is-fit": [[LIVE, "    if (up && !hosting && S.dkFit === \"fill\" && !guests) { sw = aw; sh = aw * fh / fw; }", "    if (false) { sw = aw; sh = aw * fh / fw; }"]],
  "fit-default-fill": [[LIVE, "if (!host) S.dkFit = \"fit\";", "if (!host) S.dkFit = \"fill\";"]],
  "fit-for-wide": [[LIVE, "    r.classList.toggle(\"is-upright\", up && !hosting);", "    r.classList.toggle(\"is-upright\", !hosting);"]],
  "wide-player-084": [[LIVE, "Math.min(w * fh / fw, room)", "Math.min(w * 0.84, room)"]],
  // PID 2026-12-20: Share your Live back on the bottom row, left of Tools (B6)
  "pid-share-beside-tools": [[LIVE, "    \"@media (max-width: 760px){#bflv:not(.bflv-dk) .bflv-xsw{right:14px;width:50px;bottom:calc(106px + env(safe-area-inset-bottom, 0px))}}\",\n", ""]],
  "theater-keeps-nav": [[LIVE, "    \"#bflv.bflv-dk.is-theater .bfdk-nav{display:none}\",\n", ""]],
  // NAMED (Dec 17 2026, LDVF): an upright stream only (fix 4: a wide one fills the monitor under the chat), caught by D27. BEFORE the anchor "    if (full && !r.classList..."
  "full-under-chat": [[LIVE, "    if (full && up && !r.classList.contains(\"chat-off\")) { var ch = document.getElementById(\"bfdkChat\"); if (ch) aw = ", "    if (false) { var ch = document.getElementById(\"bfdkChat\"); if (ch) aw = "]],
  "chat-opaque-full": [[LIVE, "width:340px;margin:0;z-index:6;background:rgba(11,16,34,.55);", "width:340px;margin:0;z-index:6;background:#0B1022;"]],
  "message-sends": [[LIVE, "'<a class=\"bfdk-ob bfdk-msg\" href=", "'<a class=\"bfdk-ob bfdk-msg\" onclick=\"fetch(`/api/messages`, { method: `POST`, keepalive: true, headers: { Authorization: `Bearer ` + localStorage.getItem(`bf_token`) }, body: `{}` })\" href="]],
  "message-elsewhere": [[LIVE, "href=\"/inbox.html?with=' + esc(encodeURIComponent(host.id))", "href=\"/messages.html?to=' + esc(encodeURIComponent(host.id))"]],
  "gifts-not-in-panel": [[LIVE, ".then(dkPanelSheet); })", "; })"]],
  "no-top-band": [[LIVE, "  var DK = { W: 1280, H: 720, top: 96,", "  var DK = { W: 1280, H: 720, top: 24,"]],
  "no-corner-reserve": [[LIVE, "ctlX: 680, ctlY: 624,", "ctlX: 1280, ctlY: 720,"]],
  "drag-free": [[LIVE, "      var c = dkClamp(grab.r0[0] + dx / grab.g.s, grab.r0[1] + dy / grab.g.s, grab.r0[2], grab.r0[3]);", "      var c = [grab.r0[0] + dx / grab.g.s, grab.r0[1] + dy / grab.g.s];"],
    [LIVE, "        if (b && b.lay === lay) { var c = dkClamp(b.x, b.y, r[2], r[3]); r[0] = c[0]; r[1] = c[1]; }", "        if (b && b.lay === lay) { r[0] = b.x; r[1] = b.y; }"]],
  "drag-in-grid": [[LIVE, "      if (!grab.g.t.drag) return;\n", ""], [LIVE, "    out.push({ id: \"host\", r: cells[0], host: true });\n    on.forEach(function (x, i) { out.push({ id: x.id, r: cells[i + 1], guest: x }); });",
    "    out.push({ id: \"host\", r: cells[0], host: true });\n    on.forEach(function (x, i) { var r = cells[i + 1].slice(), b = (S.dkBoxes || {})[x.id]; if (b) { r[0] = b.x; r[1] = b.y; } out.push({ id: x.id, r: r, guest: x }); });"]],
  "zoom-no-max": [[LIVE, "    z.k = Math.min(Math.max(Number(z.k) || 1, DK_ZMIN), ZOOM_MAX);", "    z.k = Math.max(Number(z.k) || 1, DK_ZMIN);"]],
  "zoom-below-1": [[LIVE, "  var DK_ZMIN = 1, DK_ZSTEP = 0.1,", "  var DK_ZMIN = 0.5, DK_ZSTEP = 0.1,"]],
  "frame-empty-edges": [[LIVE, "z.fx = Math.min(Math.max(Number(z.fx) || 0, -mx), mx); z.fy = Math.min(Math.max(Number(z.fy) || 0, -my), my);", "z.fx = Math.min(Math.max(Number(z.fx) || 0, -0.5), 0.5); z.fy = Math.min(Math.max(Number(z.fy) || 0, -0.5), 0.5);"]],
  "frame-one-for-all-layouts": [[LIVE, "  function dkZ(lay, who) { var m = S.dkZ && S.dkZ[lay];", "  function dkZ(lay, who) { var m = S.dkZ && S.dkZ.all;"], [LIVE, "(S.dkZ[lay] || (S.dkZ[lay] = {}))[who] = z;", "(S.dkZ.all || (S.dkZ.all = {}))[who] = z;"]],
  "frame-not-drawn": [[LIVE, "      if (t.full) { camDraw(g, v, vw, vh, [0, 0, W, H], dkZ(lay, \"host\")); return; }", "      if (t.full) { camDraw(g, v, vw, vh, [0, 0, W, H], null); return; }"]],
  "frame-no-reset": [[LIVE, "    else if (S.dkZ && S.dkZ[F.lay]) delete S.dkZ[F.lay][F.who];\n    dkFramePlace();\n    return F.z;", "    dkFramePlace();\n    return F.z;"]],
  "guest-frame-ignored": [[LIVE, "    else if (d.frame) dkFrameIn(from, d.frame);", "    else if (false) dkFrameIn(from, d.frame);"]],
  "guest-frame-unseated": [[LIVE, "DK_LAYS.indexOf(f.lay) === -1 || !gSeated(from)) return false;", "DK_LAYS.indexOf(f.lay) === -1) return false;"]],
  "guest-frame-not-sent": [[LIVE, "      if (send || now - (F.sent || 0) >= 200) { F.sent = now; gSig(S.g.gp.host, { frame: { lay: F.lay, k: F.z.k, fx: F.z.fx, fy: F.z.fy } }); }", "      if (send || now - (F.sent || 0) >= 200) { F.sent = now; }"]],
  "menu-no-adjust": [[LIVE, "      (S.dk ? '<button type=\"button\" role=\"menuitem\" class=\"bflv-gmi\" data-lv=\"g-frame\"", "      (false ? '<button type=\"button\" role=\"menuitem\" class=\"bflv-gmi\" data-lv=\"g-frame\""]],
  "picker-two-layouts": [[LIVE, "    if (S.dk) return html + dkLayHtml(b.layout) + '<p class=\"bflv-msg\" id=\"bflvGmsg\" role=\"status\"></p>';\n", ""]],
  // B
  // NAMED (Dec 17 2026, LDVF): the fixes 1 to 7 (D24 to D30)
  "ctl-always-shown": [[LIVE, "    \"#bflv.bflv-dk .bfdk-br,#bflv.bflv-dk .bfdk-fb{opacity:0;transition:opacity .25s}\",\n", ""]],
  "ctl-never-hide": [[LIVE, "    S.dkCtlT = setTimeout(function () { p.classList.remove(\"is-ctl\"); }, DK_IDLE);", "    S.dkCtlT = 0;"]],
  "ctl-keyboard-hidden": [[LIVE, ".bfdk-player.is-ctl .bfdk-br,#bflv.bflv-dk .bfdk-br:focus-within,", ".bfdk-player.is-ctl .bfdk-br,"]],
  "ctl-mouse-ignored": [[LIVE, "    dkCtlWire();   // NAMED (Dec 17 2026, LDVF) (fix 1). BEFORE none\n", ""]],
  "grid-wide-cells": [[LIVE, "tw = Math.round(th * DK.tr)", "tw = (aw - g) / 2"]],
  "spotlight-small-boxes": [[LIVE, "var sw3 = (aw - 2 * g) / 3,", "var sw3 = DK.bw,"]],
  "spotlight-from-left": [[LIVE, "sx = L + (aw - (n * sw3 + (n - 1) * g)) / 2;", "sx = L;"]],
  "spotlight-into-corner": [[LIVE, "out.push([sx + i * (sw3 + g), T + ah - DK.sh, sw3, DK.sh]);", "out.push([sx + i * (sw3 + g), DK.H - DK.bottom - DK.sh, sw3, DK.sh]);"]],
  "side-host-taller": [[LIVE, "      out = [[L, T, half, ah]];\n      if (n === 1)", "      out = [[L, T, half, DK.H - DK.bottom - T]];\n      if (n === 1)"]],
  "grid-row-43": [[LIVE, "Math.round(w * 32 / 35)", "Math.round(w * 3 / 4)"]],
  "say-in-chat-pane": [[LIVE, "if (host) cl = cl.slice(0, cl.length - hs.length);", "if (host) hs = \"\";"]],
  "full-wide-beside-chat": [[LIVE, "    if (full && up && !r.classList.contains(\"chat-off\"))", "    if (full && !r.classList.contains(\"chat-off\"))"]],
  "no-frame-buttons": [[LIVE, "    var stg = document.getElementById(\"bflvStage\"); if (!S.dk || !stg) return [];", "    var stg = document.getElementById(\"bflvStage\"); if (true) return [];"]],
  "frame-bar-not-on-tile": [[LIVE, "    if (bar && p && !bar.hidden) {\n      var bw = bar.offsetWidth", "    if (false) {\n      var bw = bar.offsetWidth"]],
  "frame-button-is-tile": [[LIVE, "      if (e.target && e.target.closest && e.target.closest(\".bfdk-fb\")) return;", ""]],
  "frame-view-switch-shown": [[LIVE, "#bflv.bflv-dk .bfdk-player.is-framing .bfdk-br,", "#bflv.bflv-dk .bfdk-player.is-framing .bfdk-zz,"]],
  "fill-crops-guests": [[LIVE, "S.dkFit === \"fill\" && !guests) {", "S.dkFit === \"fill\") {"]],
  "following-to-home": [[LIVE, "a(DKT.following, \"/home.html?tab=following\")", "a(DKT.following, \"/home.html\")"]],
  "home-ignores-tab": [[TABSJ, "asked && TABS.indexOf(asked[1]) !== -1 ? asked[1] : keptTab();", "keptTab();"]],
  "phone-gets-desktop": [[LIVE, "  var DK_MIN = 1024;", "  var DK_MIN = 300;"]],
  "phone-sheet-card": [[LIVE, "    if (S.dk) { dkStyle(); s.classList.add(\"bflv-dksheet\"); }", "    { dkStyle(); s.classList.add(\"bflv-dksheet\"); }"]],
  "phone-wide-cropped": [[LIVE, "      if (S.dk) dkStart(false); else video.addEventListener(\"resize\", wideFit);", "      if (S.dk) dkStart(false);"]],
  "phone-wide-fit-always": [[LIVE, "    var v = S.video, st = v && v.parentNode; if (!v || !st || !S.root || !(v.videoWidth > v.videoHeight)) return false;", "    var v = S.video, st = v && v.parentNode; if (!v || !st || !S.root) return false;"],
    [LIVE, "      if (S.dk) dkStart(false); else video.addEventListener(\"resize\", wideFit);", "      if (S.dk) dkStart(false); else { video.addEventListener(\"resize\", wideFit); setTimeout(wideFit, 300); }"]]
};
// NAMED (Dec 17 2026, LDVF): + TABSJ (fix 7, Home opens the tab its address names). BEFORE [LIVE, FEED, GIFTS, GL, RM, LV, M225]
const T = H.setup(__filename, MUTATIONS, [LIVE, FEED, GIFTS, GL, RM, LV, M225, TABSJ]);
const { check, J, has, FILES } = T;
const R = T.libRequire("./lib/liveRoom");
const G = T.libRequire("./lib/liveGuests");
const L = T.libRequire("./lib/live");
const FRONT = H.FRONTEND || process.env.BIZFORCE_FRONTEND_DIR || path.join(__dirname, "..", "..", "BizForce-fronyend");
const ONLY = (process.env.DESK_ONLY || "SDB").toUpperCase();
const SHOTS = process.env.LDV_SHOTS || "";
const LAYS8 = ["boxes", "boxes_left", "boxes_bottom", "boxes_top", "spotlight", "side", "grid", "grid_row"];

const u = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const HOST = u(1), G1 = u(11), G2 = u(12), G3 = u(13), V4 = u(14), V5 = u(15), HOSTB = u(19);
const S1 = u(500), S2 = u(501);
const NAMES = { [HOST]: "Earth Rose", [G1]: "Darnell King", [G2]: "Luna Sweets", [G3]: "Maya Clay", [V4]: "Sam Ortiz", [V5]: "Ava Reyes", [HOSTB]: "Maya Clay" };
const sleep = ms => new Promise(r => setTimeout(r, ms));
// waits (never a fixed sleep) for what the server must see: up to ms, then whatever is there
async function until(fn, ms) { const end = Date.now() + (ms || 10000); let v; while (!(v = fn()) && Date.now() < end) await sleep(50); return v; }
// NAMED (Dec 17 2026, LDVF): the see-through chat of full screen and what it holds (board 5)
const OVER_FULL = ["#bfdkChat", "#bflvProd", "#bflvCmts", "#bflvCbar"];
const over = (a, b) => !!a && !!b && a[0] < b[2] - 0.5 && b[0] < a[2] - 0.5 && a[1] < b[3] - 0.5 && b[1] < a[3] - 0.5;

function world(minutes) {
  const T0 = new Date(Date.now() - (minutes || 42) * 60000).toISOString();
  const people = [HOST, G1, G2, G3, V4, V5, HOSTB];
  const live = (id, host, extra) => Object.assign({ id, host_id: host, title: "Glazing night: new mug collection", audience: "public", state: "live", piece_ms: 1000,
    started_at: T0, t0: T0, heartbeat_at: T0, next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null, guest_layout: "boxes" }, extra || {});
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: NAMES[id] || "Member " + i, avatar_url: null })),
    profiles: [], follows: [{ follower_id: G3, following_id: HOST }], member_blocks: [], member_mutes: [], moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [live(S1, HOST), live(S2, HOSTB, { title: "Throwing bowls" })],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: [], live_guests: [], live_guest_failures: []
  });
  const W = { db, reqs: [], puts: {}, errors: [] };
  db.client.rpc = async function (name) {
    if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null };
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.hub = G.attach(R.newHub({ timers: true }));
  W.deps = { sb: db.client, env: { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "a", R2_ACCESS_KEY_ID: "b", R2_SECRET_ACCESS_KEY: "c", R2_LIVE_BUCKET: "d" },
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false,
    alerts: { raise: async () => ({ sent: true }) }, fetch: async () => ({ status: 500, json: async () => ({}) }) };
  W.deps.room = R.hooks(W.deps, W.hub);
  return W;
}

/* ══ S ══ */
async function serverChecks() {
  console.log("\n══ S. the server and the files ══");
  const live = FILES[LIVE] || "", m225 = FILES[M225] || "";
  const pageLays = (/var DK_LAYS = (\[[^\]]*\]);/.exec(live) || [])[1];
  const sqlLays = (/ADD CONSTRAINT live_streams_guest_layout_check CHECK \(guest_layout IN \(([^)]*)\)\)/.exec(m225) || [])[1];
  check("S1. the 8 layouts in one order: lib/liveGuests.js LAYOUTS, the page's DK_LAYS and migration 225's CHECK",
    J(G.LAYOUTS) === J(LAYS8) && !!pageLays && J(JSON.parse(pageLays)) === J(LAYS8) && !!sqlLays && J(sqlLays.split(",").map(s => s.trim().replace(/'/g, ""))) === J(LAYS8), J([G.LAYOUTS, pageLays, sqlLays]));
  const W = world(), out = [];
  for (const k of LAYS8) { const r = await G.layout(W.deps, W.hub, HOST, S1, { layout: k }); out.push([k, r.status, W.db.t.live_streams.find(s => s.id === S1).guest_layout]); }
  const bad = await G.layout(W.deps, W.hub, HOST, S1, { layout: "stack" }), empty = await G.layout(W.deps, W.hub, HOST, S1, {}), notH = await G.layout(W.deps, W.hub, G1, S1, { layout: "side" });
  check("S2. the layout route takes each of the 8 (kept on live_streams.guest_layout) and refuses anything else (400 bad_layout) and anyone but the host (403)",
    out.every(x => x[1] === 200 && x[2] === x[0]) && bad.status === 400 && bad.body.reason === "bad_layout" && bad.body.error === "That layout is not one of the eight guest layouts." &&
    empty.status === 400 && notH.status === 403, J([out, bad, empty.status, notH.status]));
  W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); });
  const parts = m225.split(/\n-- ── 225[ab] ── /).slice(1);
  const unsafe = t => /<=|>=|\bDO \$|\bBEGIN;|\bCOMMIT;/.test(t.replace(/^--.*$/gm, ""));
  check("S3. migration 225 is paste-safe (no \"<=\", \">=\", DO or BEGIN/COMMIT outside comments): 225a widens the one rule by name, 225b only reads",
    parts.length === 2 && !unsafe(m225) && /DROP CONSTRAINT IF EXISTS live_streams_guest_layout_check,\s*\n\s*ADD CONSTRAINT live_streams_guest_layout_check CHECK/.test(parts[0]) &&
    !/\b(ALTER|UPDATE|INSERT|DELETE|DROP|CREATE)\b/.test(parts[1].replace(/^--.*$/gm, "")), J(parts.map(p => p.length)));
  const css = (/var DK_CSS = \[\n([\s\S]*?)\n  \]\.join\("\\n"\);/.exec(live) || [])[1] || "";
  const rules = css.split("\n").map(l => l.trim()).filter(Boolean).map(l => JSON.parse(l.replace(/,$/, "")));
  const unscoped = rules.filter(r => r.split("{")[0].split(",").some(sel => !/^\s*(#bflv\.bflv-dk(?=\s*$|[ .:])|\.bflv-sheet\.bflv-dksheet\b)/.test(sel)));
  check("S4. every desktop CSS rule is scoped to the desktop (#bflv.bflv-dk or a desktop sheet), so nothing of the phone's Live changes",
    rules.length > 80 && unscoped.length === 0, J([rules.length, unscoped.slice(0, 3)]));
  const phoneCss = (/var CSS = \[([\s\S]*?)\n  \]\.join\("\\n"\);/.exec(live) || [])[1] || "";
  // a colour is its red, green and blue: "#0B1022" and "rgba(11,16,34,.55)" are the one colour, see-through
  const rgbOf = s => { const out = [];
    (s.match(/#[0-9A-Fa-f]{6}\b|#[0-9A-Fa-f]{3}\b/g) || []).forEach(h => { h = h.slice(1); if (h.length === 3) h = h.replace(/./g, "$&$&"); out.push([0, 2, 4].map(i => parseInt(h.slice(i, i + 2), 16)).join(",")); });
    (s.match(/rgba?\(\s*\d+\s*,\s*\d+\s*,\s*\d+/g) || []).forEach(x => out.push(x.replace(/rgba?\(|\s+/g, "")));
    return out; };
  const known = new Set(rgbOf(phoneCss)), mine = rgbOf(css).filter(c => !known.has(c));
  check("S5. the desktop's colours are the Live screens' own (each one, by its red, green and blue, already in the phone's Live CSS; the owner's approval, Dec 16 2026)", phoneCss.length > 1000 && mine.length === 0, J([phoneCss.length, mine]));
}

/* ══ the browser ══ */
const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".png": "image/png", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".json": "application/json", ".webp": "image/webp" };
const COS_STARS = (function () { const m = /var COS_STARS = ("(?:[^"\\]|\\.)*");/.exec(FILES[FEED] || ""); return m ? JSON.parse(m[1]) : ""; })();
const HEAD = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  '<link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css">' +
  '<style>html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Arial,sans-serif;color:#e8e8ff;background:#070b18}</style></head><body>' +
  '<script>window.API_URL=location.origin;var q=new URLSearchParams(location.search);localStorage.setItem("bf_token",q.get("as"));' +
  'localStorage.setItem("bf_user",JSON.stringify({id:q.get("as"),name:q.get("name")||"Earth Rose"}));</script>';
// the phone's page, as checkLiveGuests serves it; the desktop's loads the real bf-feed.js (the gift picker's sheet)
const PHONE_PAGE = HEAD + '<script>window.BFFeed = { cosStars: ' + JSON.stringify(COS_STARS).replace(/</g, "\\u003c") + ' };</script><script src="/scripts/bf-live.js"></script></body></html>';
const DESK_PAGE = HEAD + '<script src="/scripts/bf-feed.js"></script><script src="/scripts/bf-live.js"></script></body></html>';
function body(req) { return new Promise(ok => { const c = []; req.on("data", x => c.push(x)); req.on("end", () => ok(Buffer.concat(c))); }); }
function serve(W) {
  const json = b => { try { return b.length ? JSON.parse(b.toString("utf8")) : {}; } catch (e) { return {}; } };
  const ROUTES = [
    ["GET", /^\/api\/live$/, async who => { const r = await L.liveNow(W.deps, who); if (r.status === 200 && r.body && r.body.streams) r.body.streams.forEach(s => { s.watching = s.id === S1 ? 1204 : 87; }); return r; }],
    ["GET", /^\/api\/live\/ice$/, () => G.ice(W.deps, W.hub)],
    ["GET", /^\/api\/live\/gifts\/config$/, () => ({ status: 200, body: { enabled: false, tester: false } })],
    ["GET", /^\/api\/live\/([^/]+)\/guests$/, (who, m) => G.list(W.deps, W.hub, who, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/guests\/(request|join|leave)$/, (who, m) => G[m[2]](W.deps, W.hub, who, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/guests\/(accept|decline|invite|remove|mute|mic|layout|failed)$/, (who, m, b) => G[m[2]](W.deps, W.hub, who, m[1], b)],
    ["POST", /^\/api\/live\/([^/]+)\/signal$/, (who, m, b) => G.signal(W.deps, W.hub, who, m[1], b)],
    ["POST", /^\/api\/live\/start$/, () => ({ status: 200, body: { id: S1, urls: { init: "/r2/init" }, next_from: 0 } })],
    ["GET", /^\/api\/live\/([^/]+)\/links$/, () => ({ status: 200, body: { urls: {}, next_from: 0 } })],
    // the status with a fixed count, so every page and both versions read the same "watching"
    ["GET", /^\/api\/live\/([^/]+)$/, async (who, m) => { const r = await L.status(W.deps, who, m[1]); if (r.status === 200 && r.body) { r.body.watching = 1204; r.body.following = false; } return r; }]
  ];
  return new Promise(ok => {
    const s = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://x"), p = url.pathname, who = String(req.headers.authorization || "").replace(/^Bearer /, "");
      try {
        if (p === "/stage.html") { res.writeHead(200, { "Content-Type": "text/html" }); res.end(url.searchParams.get("v") === "phone" ? PHONE_PAGE : DESK_PAGE); return; }
        if (p === "/inbox.html") { res.writeHead(200, { "Content-Type": "text/html" }); res.end("<!DOCTYPE html><title>Inbox</title><p>Inbox</p>"); return; }
        if (p.startsWith("/r2/")) { const b = await body(req); if (req.method === "PUT") W.puts[p] = b; res.writeHead(200); res.end(); return; }
        if (/^\/api\/live\/[^/]+\/events$/.test(p)) {
          const r = await R.openEvents(W.deps, W.hub, who, p.split("/")[3], req.headers["last-event-id"] || url.searchParams.get("last_event_id"), req, res);
          if (r) { res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); }
          return;
        }
        if (p.startsWith("/api/")) {
          const raw = req.method === "GET" ? Buffer.alloc(0) : await body(req), b = json(raw);
          W.reqs.push({ who, method: req.method, path: p, body: b });
          for (const [m, re, fn] of ROUTES) { const mm = req.method === m && re.exec(p); if (mm) { const r = await fn(who, mm, b); res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); return; } }
          res.writeHead(200, { "Content-Type": "application/json" }); res.end("{}"); return;
        }
        const rel = decodeURIComponent(p).replace(/^\/+/, "");
        if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": "text/javascript" }); res.end(FILES[rel]); return; }
        const f = path.join(FRONT, rel);
        if (!f.startsWith(path.normalize(FRONT)) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
        res.writeHead(200, { "Content-Type": TYPES[path.extname(f)] || "application/octet-stream" }); fs.createReadStream(f).pipe(res);
      } catch (e) { W.errors.push(String(e && e.stack || e).slice(0, 300)); try { res.writeHead(500); res.end("{}"); } catch (x) { /* sent */ } }
    });
    s.listen(0, "127.0.0.1", () => ok(s));
  });
}
/* The camera is a still picture (a gradient, a disc, a square), the same in every frame and every run; the mic is silent. */
function initScript() {
  navigator.mediaDevices.getUserMedia = async function (c) {
    const s = new MediaStream();
    if (c && c.video) {
      const w = (c.video.width && c.video.width.ideal) || 1280, h = (c.video.height && c.video.height.ideal) || 720;
      const cv = document.createElement("canvas"); cv.width = w; cv.height = h; const g = cv.getContext("2d");
      const draw = () => { const gr = g.createLinearGradient(0, 0, w, h); gr.addColorStop(0, "#3A2A6B"); gr.addColorStop(1, "#0B4A5A"); g.fillStyle = gr; g.fillRect(0, 0, w, h);
        g.fillStyle = "#E6C07B"; g.beginPath(); g.arc(w / 2, h * 0.42, Math.min(w, h) * 0.18, 0, 7); g.fill(); g.fillStyle = "#FFFFFF"; g.fillRect(w * 0.1, h * 0.1, w * 0.08, h * 0.08); };
      draw(); setInterval(draw, 100);
      cv.captureStream(30).getVideoTracks().forEach(t => s.addTrack(t));
    }
    if (c && c.audio) { const ac = new AudioContext(), o = ac.createOscillator(), g = ac.createGain(), d = ac.createMediaStreamDestination(); g.gain.value = 0; o.connect(g); g.connect(d); o.start(); s.addTrack(d.stream.getAudioTracks()[0]); }
    return s;
  };
  try { Object.defineProperty(navigator, "share", { value: undefined, configurable: true }); } catch (e) { /* none */ }
  try { Object.defineProperty(navigator, "clipboard", { value: { writeText: () => Promise.resolve() }, configurable: true }); } catch (e) { /* none */ }
}
/* A viewer's video: an upright (720 x 1280) or wide (1280 x 720) still picture in place of the pieces, so the player has the stream's shape. */
const FEEDV = function (wh) {
  const S = window.BFLive.state(); if (S.viewer) S.viewer.close();
  const v = document.getElementById("bflvVideo"), cv = document.createElement("canvas"); cv.width = wh[0]; cv.height = wh[1]; const g = cv.getContext("2d");
  const draw = () => { const gr = g.createLinearGradient(0, 0, 0, wh[1]); gr.addColorStop(0, "#2A1F5C"); gr.addColorStop(1, "#140F2E"); g.fillStyle = gr; g.fillRect(0, 0, wh[0], wh[1]);
    g.fillStyle = "#1B1640"; g.beginPath(); g.arc(wh[0] / 2, wh[1] * 0.45, Math.min(wh[0], wh[1]) * 0.12, 0, 7); g.fill(); g.beginPath(); g.arc(wh[0] / 2, wh[1] * 0.95, Math.min(wh[0], wh[1]) * 0.3, 0, 7); g.fill(); };
  draw(); clearInterval(window.__feedT); window.__feedT = setInterval(draw, 100);
  v.removeAttribute("src"); v.srcObject = cv.captureStream(30); v.muted = true;
  return v.play().then(() => new Promise(ok => { const t = () => v.videoWidth === wh[0] ? ok([v.videoWidth, v.videoHeight]) : setTimeout(t, 50); t(); }));
};
/* Every tile on screen and every control, panel and card it must never cover. */
const GEO = function (anyTiles) {
  const B = window.BFLive, S = B.state(), dk = B.dk, stg = document.getElementById("bflvStage"), sb = stg.getBoundingClientRect(), s = sb.width / dk.DK.W;
  const R = e => { const r = e.getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom].map(x => Math.round(x * 10) / 10); };
  const vis = e => !!e && !e.hidden && getComputedStyle(e).display !== "none" && getComputedStyle(e).visibility !== "hidden" && e.getBoundingClientRect().width > 0;
  // NAMED (Dec 17 2026, LDVF): + anyTiles, a viewer's tiles from the layout the page holds (fix 6). BEFORE the host's only
  const tiles = anyTiles || S.host && S.host.live ? dk.tiles(S.host).filter(t => !t.full).map(t => [sb.left + t.r[0] * s, sb.top + t.r[1] * s, sb.left + (t.r[0] + t.r[2]) * s, sb.top + (t.r[1] + t.r[3]) * s].map(x => Math.round(x * 10) / 10).concat(t.id)) : [];
  const ctl = [];
  document.querySelectorAll("#bfdkPlayer .bfdk-hpill, #bfdkPlayer .bfdk-tr > *, #bfdkPlayer .bfdk-br button, #bfdkPlayer .bflv-pill").forEach(e => { if (vis(e)) ctl.push(R(e).concat(e.getAttribute("data-lv") || e.id || e.className)); });
  ["#bfdkChat", "#bflvProd", "#bflvCmts", "#bflvCbar"].forEach(q => { const e = document.querySelector(q); if (vis(e)) ctl.push(R(e).concat(q)); });
  return { tiles, ctl, pl: R(document.getElementById("bfdkPlayer")), sb: R(stg), cls: document.getElementById("bflv").className, fs: !!document.fullscreenElement };
};
async function launch() {
  let pw; try { pw = require("playwright"); } catch (e) { return null; }
  for (const exe of [process.env.PW_CHROMIUM_EXE, undefined]) {
    try { return await pw.chromium.launch({ headless: true, executablePath: exe, args: ["--autoplay-policy=no-user-gesture-required"] }); } catch (e) { /* the next */ }
  }
  return null;
}

async function deskChecks(browser) {
  console.log("\n══ D. the desktop page ══");
  const W = world(), srv = await serve(W), base = "http://127.0.0.1:" + srv.address().port, errs = [], ctxs = [];
  const shot = async (page, name) => { if (!SHOTS) return; fs.mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: path.join(SHOTS, name + ".png") }); };
  async function open(who, vp, phone) {
    const ctx = await browser.newContext(Object.assign({ viewport: vp, deviceScaleFactor: 1 }, phone ? { isMobile: true, hasTouch: true } : {})); ctxs.push(ctx);
    await ctx.addInitScript(initScript); ctx.setDefaultTimeout(10000); ctx.setDefaultNavigationTimeout(30000);
    const page = await ctx.newPage();
    page.on("pageerror", e => errs.push(who.slice(-3) + " " + String(e.message || e).split("\n")[0]));
    await page.goto(base + "/stage.html?as=" + who + "&name=" + encodeURIComponent(NAMES[who] || "Member"), { waitUntil: "load" });
    return page;
  }
  try {
    // ── the viewer (board 1) ──
    const v = await open(V4, { width: 1440, height: 900 });
    await v.evaluate(() => window.BFLive.open());
    await v.waitForSelector("#bfdkNow .bfdk-nw", { timeout: 15000 });
    const list = await v.evaluate(() => ({ cls: document.getElementById("bflv").className, nav: Array.from(document.querySelectorAll(".bfdk-nav .bfdk-nl")).map(a => [a.textContent, a.getAttribute("href")]),
      now: Array.from(document.querySelectorAll("#bfdkNow .bfdk-nw")).map(b => b.textContent), rows: document.querySelectorAll(".bfdk-main .bflv-tile").length /* NAMED (Dec 19 2026, LX): the LIVE grid's tiles. BEFORE ".bfdk-main .bflv-row" */,
      search: (document.querySelector(".bfdk-search") || {}).textContent, logo: (document.querySelector(".bfdk-logo") || {}).textContent }));
    check("D1. Live now on desktop: the site's shell (BizForceAI, the search, Home, Live, Market, Following, Inbox, Profile) and LIVE NOW beside today's list",
      /bflv-dk/.test(list.cls) && J(list.nav) === J([["Home", "/home.html"], ["Live", null], ["Market", "/marketplace.html"], ["Following", "/home.html?tab=following"] /* NAMED (Dec 17 2026, LDVF) (fix 7): BEFORE "/home.html" */, ["Inbox", "/inbox.html"], ["Profile", "/profile.html"]]) &&
      list.now.length === 2 && list.now.some(t => /Earth Rose/.test(t) && /1\.2K/.test(t)) && list.rows === 2 && list.search === "Search lives, people, products" && list.logo === "BizForceAI", J(list));
    await v.evaluate(id => window.BFLive.watch(id), S1);
    await v.waitForSelector("#bfdkPlayer", { timeout: 15000 });
    await v.waitForFunction(() => { const b = document.getElementById("bflvCbox"); return b && !b.hidden; }, null, { timeout: 15000 });
    await v.evaluate(() => window.BFLive.prodShow({ id: "00000000-0000-4000-8000-000000000900", title: "Hand-thrown mug", price_bfc: 24, photo: null, seller: { id: "00000000-0000-4000-8000-000000000001", name: "Earth Rose" } }));
    await v.evaluate(FEEDV, [720, 1280]); await sleep(400);
    // the default, before any click: Fit (the owner's decision 2)
    const fit0 = await v.evaluate(() => ({ s: window.BFLive.state().dkFit, fit: document.querySelector("[data-lv=dk-fit]").getAttribute("aria-pressed"), fill: document.querySelector("[data-lv=dk-fill]").getAttribute("aria-pressed"), p: window.BFLive.dk.place() }));
    const vw = await v.evaluate(() => {
      const R = q => { const e = document.querySelector(q); if (!e || e.hidden || getComputedStyle(e).display === "none") return null; const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom)]; };
      const t = q => { const e = document.querySelector(q); return e ? e.textContent.trim() : null; };
      return { nav: R(".bfdk-nav"), player: R("#bfdkPlayer"), chat: R("#bfdkChat"), info: R(".bfdk-info"), follow: t(".bfdk-info [data-lvfollow]"), msg: t(".bfdk-info a.bfdk-msg"),
        share: !!document.querySelector(".bfdk-info [data-lv=dk-share]"), prod: R("#bfdkChat #bflvProd"), buy: t("#bflvProd .bflv-buy"), cmts: R("#bfdkChat #bflvCmts"), box: R("#bfdkChat #bflvCbox"),
        gifts: t("#bfdkChat [data-lv=gifts]"), send: (e => e && getComputedStyle(e).display !== "none" ? 1 : null)(document.querySelector("#bfdkChat [data-lv=send]")), shr: !!document.querySelector("#bfdkChat [data-lv=share]"), pill: R("#bfdkPlayer .bfdk-hpill"), join: R("#bflvJoin"),
        title: t(".bfdk-ttl b"), sub: t(".bfdk-ttl span"), watching: t(".bfdk-wn"), ph: document.getElementById("bflvCbox").placeholder, max: document.getElementById("bflvCbox").maxLength };
    });
    check("D2. the viewer (board 1): the stream in the middle, the title row (Follow, Message, Share), the chat panel at the right (the pinned product and Buy on top, the comments, the box, Gifts, Share, Send)",
      vw.nav && vw.player && vw.chat && vw.nav[2] <= vw.player[0] && vw.player[2] < vw.chat[0] && vw.chat[2] === 1420 && vw.info[1] >= vw.player[3] && vw.follow === "Follow" && vw.msg === "Message" && vw.share &&
      vw.prod && vw.buy === "Buy" && vw.cmts && vw.prod[3] <= vw.cmts[1] + 1 && vw.box && vw.cmts[3] <= vw.box[1] + 1 && vw.gifts === "Gifts" && vw.send && vw.shr && vw.pill && vw.join &&
      vw.title === "Glazing night: new mug collection" && /^Earth Rose · started 4\d min ago$/.test(vw.sub) && vw.watching === "1.2K watching" && vw.ph === "Say something..." && vw.max === 150, J(vw));
    await shot(v, "board1-viewer");
    // ── Fit and Fill (an upright stream) at each width ──
    const fit = [];
    for (const vp of [[1280, 800], [1440, 900], [1920, 1080]]) {
      await v.setViewportSize({ width: vp[0], height: vp[1] }); await sleep(300);
      await v.click("[data-lv=dk-fit]"); await sleep(250);
      const a = await v.evaluate(() => { const p = window.BFLive.dk.place(); return { p, cls: document.getElementById("bflv").className, pressed: document.querySelector("[data-lv=dk-fit]").getAttribute("aria-pressed"), blur: getComputedStyle(document.getElementById("bfdkBlur")).filter, shown: getComputedStyle(document.querySelector(".bfdk-fit")).display }; });
      await v.click("[data-lv=dk-fill]"); await sleep(250);
      const b = await v.evaluate(() => ({ p: window.BFLive.dk.place(), pressed: document.querySelector("[data-lv=dk-fill]").getAttribute("aria-pressed") }));
      fit.push([vp[0], a, b]);
    }
    await v.click("[data-lv=dk-fit]"); await sleep(200);
    const fitOk = fit.every(([w, a, b]) => {
      const A = a.p, B = b.p, ap = A.player, as = A.stage, bs = B.stage;
      return /is-upright/.test(a.cls) && a.shown === "flex" && a.pressed === "true" && /blur/.test(a.blur) && as[3] === ap[1] && Math.abs(as[2] - ap[1] * 9 / 16) <= 1 && Math.abs(as[0] - (ap[0] - as[2]) / 2) <= 1 &&
        b.pressed === "true" && bs[2] === ap[0] && Math.abs(bs[3] - ap[0] * 16 / 9) <= 1 && bs[1] < 0;
    });
    const fresh = fit0.s === "fit" && fit0.fit === "true" && fit0.fill === "false" && fit0.p.stage[3] === fit0.p.player[1] && fit0.p.stage[2] < fit0.p.player[0] ? "fit" : J(fit0);
    check("D3. Fit and Fill (an upright stream, 1280, 1440 and 1920 wide): Fit, the default, shows it whole and upright in the middle over the blurred picture; Fill crops it to the full width",
      fitOk && fresh === "fit", J(fit.map(x => [x[0], x[1].p, x[2].p.stage, x[1].pressed, x[2].pressed])));
    // ── a wide stream fills the player ──
    await v.setViewportSize({ width: 1440, height: 900 }); await v.evaluate(FEEDV, [1280, 720]); await sleep(400);
    const wide = await v.evaluate(() => ({ p: window.BFLive.dk.place(), cls: document.getElementById("bflv").className, fitShown: getComputedStyle(document.querySelector(".bfdk-fit")).display }));
    check("D4. a wide (desktop host's) stream fills a 16:9 player (no Fit or Fill)",
      wide.p.stage[0] === 0 && wide.p.stage[1] === 0 && Math.abs(wide.p.stage[2] - wide.p.player[0]) <= 1 && Math.abs(wide.p.stage[3] - wide.p.player[1]) <= 1 && Math.abs(wide.p.player[1] - wide.p.player[0] * 9 / 16) <= 1 &&
      !/is-upright/.test(wide.cls) && wide.fitShown === "none", J(wide));
    // ── Message: Inbox with the host, nothing sent ──
    const before = W.reqs.length;
    await Promise.all([v.waitForURL(/\/inbox\.html\?with=/, { timeout: 10000 }).catch(() => {}), v.click(".bfdk-info a.bfdk-msg")]);
    const sent = W.reqs.slice(before).filter(r => r.method !== "GET" && r.who === V4);
    check("D5. Message opens Inbox with the host (/inbox.html?with=<host>) and sends nothing (the owner's decision 3)", v.url().endsWith("/inbox.html?with=" + HOST) && sent.length === 0, J([v.url(), sent]));

    // ── a second viewer: the views, the gift picker, the phone's routes ──
    const v2 = await open(V5, { width: 1440, height: 900 });
    await v2.evaluate(id => window.BFLive.watch(id), S1);
    await v2.waitForSelector("#bfdkPlayer", { timeout: 15000 });
    await v2.waitForFunction(() => { const b = document.getElementById("bflvCbox"); return b && !b.hidden; }, null, { timeout: 15000 });
    await v2.evaluate(FEEDV, [1280, 720]); await sleep(300);
    const std = await v2.evaluate(GEO);
    await v2.click("[data-lv=dk-view-theater]"); await sleep(300);
    const th = await v2.evaluate(() => ({ g: null, nav: getComputedStyle(document.querySelector(".bfdk-nav")).display, p: window.BFLive.dk.place(), cls: document.getElementById("bflv").className }));
    await v2.click("[data-lv=dk-view-full]"); await sleep(700);
    const fu = await v2.evaluate(() => { const c = document.getElementById("bfdkChat"), st = document.getElementById("bflvStage").getBoundingClientRect(), cr = c.getBoundingClientRect();
      return { fs: !!document.fullscreenElement, cls: document.getElementById("bflv").className, bg: getComputedStyle(c).backgroundColor, st: [st.left, st.right], chat: [cr.left, cr.right], top: getComputedStyle(document.querySelector(".bfdk-top")).display,
        exit: getComputedStyle(document.querySelector("[data-lv=dk-exitfull]")).display, hide: getComputedStyle(document.querySelector("[data-lv=dk-hidechat]")).display }; });
    await shot(v2, "board5-full");
    await v2.click("[data-lv=dk-hidechat]"); await sleep(300);
    const off = await v2.evaluate(() => ({ chat: getComputedStyle(document.getElementById("bfdkChat")).display, show: getComputedStyle(document.querySelector("[data-lv=dk-showchat]")).display, p: window.BFLive.dk.place(), w: innerWidth }));
    await v2.click("[data-lv=dk-showchat]"); await sleep(200);
    await v2.click("[data-lv=dk-exitfull]"); await sleep(600);
    const back = await v2.evaluate(() => ({ fs: !!document.fullscreenElement, cls: document.getElementById("bflv").className }));
    check("D6. Standard, Theater and Full screen: Theater hides the left column and widens the player; Full screen is the browser's, the chat see-through over the stream (LDVF fix 4; BEFORE beside it), Hide chat, Show chat and Exit full screen",
      th.nav === "none" && th.p.player[0] > std.pl[2] - std.pl[0] && /is-theater/.test(th.cls) && fu.fs && /is-full/.test(fu.cls) && /rgba\(11, 16, 34, 0\.55\)/.test(fu.bg) && fu.st[0] === 0 && fu.st[1] === 1440 && fu.chat[0] < fu.st[1] /* NAMED (Dec 17 2026, LDVF) (fix 4): the stream under the see-through chat. BEFORE fu.st[1] <= fu.chat[0] */ && fu.top === "none" &&
      fu.exit !== "none" && fu.hide !== "none" && off.chat === "none" && off.show !== "none" && off.p.area === off.w && !back.fs && !/is-full|is-theater/.test(back.cls), J([th, fu, off, back]));
    // gifts
    await v2.click("#bfdkChat [data-lv=gifts]");
    const gift = await v2.waitForSelector(".bfcs-gifts .bflg-tile", { timeout: 15000 }).then(() => v2.evaluate(() => {
      const s = document.querySelector(".bfcs-gifts"), r = s.getBoundingClientRect(), c = document.getElementById("bfdkChat").getBoundingClientRect();
      return { inPanel: !!s.closest("#bfdkChat"), dims: document.querySelectorAll(".bfcs-dim").length, chips: Array.from(s.querySelectorAll(".bflg-chip")).map(x => x.textContent),
        cols: getComputedStyle(s.querySelector(".bflg-grid")).gridTemplateColumns.split(" ").length, box: [r.left >= c.left - 1, r.right <= c.right + 1, r.bottom <= c.bottom + 1, r.top > c.top] };
    }), () => null);
    if (gift) { await v2.click(".bfcs-gifts .bflg-pick"); await sleep(200); }
    const sel = gift ? await v2.evaluate(() => { const t = document.querySelector(".bfcs-gifts .bflg-tile.is-sel"); return t ? getComputedStyle(t.querySelector(".bflg-send")).display + "|" + t.querySelector(".bflg-send").textContent : null; }) : null;
    await shot(v2, "board2-gifts");
    check("D7. the gift picker opens inside the chat panel (board 2): bf-gifts.js's own tabs and tiles (All and the prices, 4 columns), a chosen tile's outlined Send, no page dim",
      !!gift && gift.inPanel && gift.dims === 0 && gift.chips[0] === "All" && gift.chips.length >= 7 && gift.cols === 4 && gift.box.every(Boolean) && sel === "block|Send", J([gift, sel]));
    await v2.evaluate(() => { const x = document.querySelector(".bfcs-gifts .bfcs-x"); if (x) x.click(); }); await sleep(500);
    // the phone's routes: a comment, Follow, Share
    const r0 = W.reqs.length;
    const sawP = p => () => W.reqs.slice(r0).some(r => r.who === V5 && r.method === "POST" && r.path === p);
    await v2.fill("#bflvCbox", "the colors on this are crazy"); await v2.click("#bfdkChat [data-lv=send]"); await until(sawP("/api/live/" + S1 + "/comments"));
    await v2.click(".bfdk-info [data-lvfollow]"); await until(sawP("/api/follows"));
    const shr = await v2.evaluate(() => window.BFLive.dk.act("dk-share"));
    const mine = W.reqs.slice(r0).filter(r => r.who === V5 && r.method === "POST").map(r => [r.path, r.body]);
    check("D8. a comment, Follow and Share on desktop go by the phone's own routes and rules (POST /api/live/<id>/comments, POST /api/follows, the share sheet or a copied link; the box takes 150 characters)",
      mine.some(x => x[0] === "/api/live/" + S1 + "/comments" && x[1].text === "the colors on this are crazy") && mine.some(x => x[0] === "/api/follows" && x[1].user_id === HOST) && (shr === "copy" || shr === "share"), J([mine, shr]));

    // ── the host (boards 3, 4, 6, 7) ──
    const h = await open(HOST, { width: 1440, height: 900 });
    await h.evaluate(() => window.BFLive.open()); await h.waitForSelector("#bfdkNow .bfdk-nw", { timeout: 15000 });
    await h.evaluate(() => window.BFLive.goLive());
    await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 20000 });
    const card = await h.evaluate(() => { const s = document.querySelector(".bflv-sheet"), r = s.getBoundingClientRect(); return { cls: s.className, mid: [Math.round(r.left + r.width / 2), Math.round(r.width)] }; });
    await h.evaluate(() => document.querySelector('[data-lv="start"]').click());
    await h.waitForSelector("#bfdkPlayer", { timeout: 20000 });
    await until(() => W.puts["/r2/init"], 20000);
    await h.waitForFunction(() => window.BFLive.state().host.stats.frames > 10, null, { timeout: 20000 }).catch(() => {});
    const hs = await h.evaluate(() => { const S = window.BFLive.state(), t = q => { const e = document.querySelector(q); return e ? e.textContent.trim() : null; };
      return { cv: [S.host.cv.width, S.host.cv.height], wide: S.host.wide, w: J2(window.BFLive.dk.WIDE), v: J2(window.BFLive.VIDEO), errs: S.host.stats.errors.slice(0, 3), frames: S.host.stats.frames,
        bar: Array.from(document.querySelectorAll(".bfdk-hbar button")).filter(b => !b.closest("#bfdkCamPop")).map(b => b.textContent), pop: Array.from(document.querySelectorAll("#bfdkCamPop button")).map(b => b.textContent), popHidden: !!document.getElementById("bfdkCamPop").hidden, live: t(".bfdk-hlive"), tabs: Array.from(document.querySelectorAll(".bfdk-tab")).map(b => b.textContent),
        gpill: !!document.querySelector("#bfdkPlayer .bfdk-tr #bflvGpill"), say: document.getElementById("bflvCbox").placeholder };
      function J2(o) { return [o.codec, o.width, o.height, o.bitrate, o.framerate]; } });
    const init = W.puts["/r2/init"], avc = init ? init.lastIndexOf(Buffer.from("avc1")) : -1, iw = avc > 0 ? init.readUInt16BE(avc + 4 + 24) : 0, ih = avc > 0 ? init.readUInt16BE(avc + 4 + 26) : 0;
    check("D9. a desktop host sends 1280 x 720 (the composite, the encoder and the stream's own header), the phone's codec, bitrate and frame rate; Go live is a centred card",
      J(hs.cv) === J([1280, 720]) && hs.wide === true && J(hs.w) === J([hs.v[0], 1280, 720, hs.v[3], hs.v[4]]) && J(hs.v.slice(1, 3)) === J([720, 1280]) && iw === 1280 && ih === 720 && hs.errs.length === 0 && hs.frames > 10 &&
      /bflv-dksheet/.test(card.cls) && card.mid[0] === 720 && card.mid[1] === 440, J([hs, iw, ih, card, init ? init.length : null, Object.keys(W.puts)]));
    if (!(hs.wide === true && hs.cv[0] === 1280)) throw new Error("the host is not sending 1280 x 720: " + J(hs));
    check("D10. the host's bar (board 3): LIVE and the time, the watching count, Pin product, Camera layout, End live; the panel's Chat and Guests tabs; the Guests pill on the stream",
      J(hs.bar) === J(["Share", "Pin product", "Camera layout", "End live"]) /* NAMED (Dec 19 2026, LX): + Share (the Share your Live mock-up). BEFORE ["Pin product", "Camera layout", "End live"] */ && J(hs.pop) === J(["Adjust camera", "Photo"]) && hs.popHidden && /^LIVE\d\d:\d\d$/.test(hs.live) && J(hs.tabs) === J(["Chat", "Guests"]) && hs.gpill && hs.say === "Say something...", J(hs));
    // the Guests tab and its 8 layouts
    await h.click("[data-lv=dk-tab-guests]");
    await h.waitForSelector("#bfdkGbody .bfdk-lay", { timeout: 10000 });
    const lays = await h.evaluate(() => Array.from(document.querySelectorAll("#bfdkGbody .bfdk-lay")).map(b => [b.getAttribute("data-lv").slice(6), b.textContent, b.querySelectorAll(".bfdk-lpic i").length, b.getAttribute("aria-pressed")]));
    const chips = await h.evaluate(() => Array.from(document.querySelectorAll("#bfdkGbody .bflv-gchip")).map(c => c.textContent));
    const picked = [];
    /* FT 2026-12-30: a tap lights its button at once; the server's word of it makes the screen read the guests again and draw the buttons afresh. The next tap waits for
       that reading, as a person does: an answer about the choice before, still on its way, would draw the old one (this flickered under load). A button that is
       not lit then still fails. BEFORE: the first moment it was lit, then read once more, with older answers still coming */
    const rd = { n: 0, open: 0, at: 0 }, isRead = q => q.method() === "GET" && /\/api\/live\/[^/]+\/guests$/.test(q.url()), readOver = q => { if (isRead(q)) { rd.open--; rd.at = Date.now(); } };
    const begun = q => { if (isRead(q)) { rd.n++; rd.open++; } }; h.on("request", begun); h.on("requestfinished", readOver); h.on("requestfailed", readOver);
    for (const k of LAYS8) { const n0 = rd.n, same = W.db.t.live_streams.find(s => s.id === S1).guest_layout === k; await h.click("#bfdkGbody [data-lv=g-lay-" + k + "]"); await until(() => W.db.t.live_streams.find(s => s.id === S1).guest_layout === k, 10000);
      const read = await until(() => (same || rd.n > n0) && rd.open === 0 && Date.now() - rd.at > 400, 15000);
      picked.push([k, W.db.t.live_streams.find(s => s.id === S1).guest_layout, read === false ? "not read again" : await h.evaluate(k2 => document.querySelector("[data-lv=g-lay-" + k2 + "]").getAttribute("aria-pressed"), k)]); }
    h.off("request", begun); h.off("requestfinished", readOver); h.off("requestfailed", readOver);
    check("D11. the Guests tab (board 6): Requests, Invite, On screen and the 8 pictured layouts; a click sets the layout for everyone (the server keeps it)",
      J(lays.map(x => x[0])) === J(LAYS8) && J(lays.map(x => x[1])) === J(["Boxes right", "Boxes left", "Boxes bottom", "Boxes top", "Spotlight", "Side by side", "Grid 2 x 2", "Grid row"]) &&
      lays.every(x => x[2] === 4) && lays[0][3] === "true" && chips.length === 3 && /Requests/.test(chips[0]) && chips[1] === "Invite" && /On screen/.test(chips[2]) && picked.every(x => x[1] === x[0] && x[2] === "true"),
      J([picked.filter(x => !(x[1] === x[0] && x[2] === "true")), chips, lays.filter(x => x[2] !== 4), lays.map(x => x[1]).join("|")]));
    // three guests on screen (the server's snapshot as the page holds it; their tiles are drawn whether or not a camera arrives)
    await h.evaluate(g => { const G = window.BFLive.gState(); G.snap = Object.assign({}, G.snap, { on: g, host: { name: "Earth Rose" } }); },
      [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }]);
    await h.evaluate(() => window.BFLive.prodShow({ id: "00000000-0000-4000-8000-000000000900", title: "Hand-thrown mug", price_bfc: 24, photo: null, seller: { id: "00000000-0000-4000-8000-000000000001" } }));
    const bad = [], sizes = [];
    for (const vp of [[1280, 800], [1440, 900], [1920, 1080]]) {
      await h.setViewportSize({ width: vp[0], height: vp[1] });
      for (const view of ["standard", "theater", "full"]) {
        await h.evaluate(x => window.BFLive.dk.view(x), view); await sleep(view === "full" ? 700 : 300);
        for (const k of LAYS8) {
          for (const n of [1, 2, 3]) {
            await h.evaluate(([k2, n2, all]) => { const G = window.BFLive.gState(); G.snap.layout = k2; G.snap.on = all.slice(0, n2); }, [k, n, [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }]]);
            await sleep(30);
            const g = await h.evaluate(GEO);
            if (view === "full" && !g.fs) bad.push([vp[0], view, "no full screen"]);
            // NAMED (Dec 17 2026, LDVF) (fix 4 against fix 6): in full screen the see-through chat and what is in it lie over the stream (board 5), so they are not counted
            // there; every control still is. BEFORE every one counted in every view
            g.tiles.forEach(t => { g.ctl.forEach(c => { if (view === "full" && OVER_FULL.indexOf(c[4]) !== -1) return; if (over(t, c)) bad.push([vp[0], view, k, n, t[4], c[4]]); });
              if (t[0] < g.sb[0] - 0.5 || t[2] > g.sb[2] + 0.5 || t[1] < g.sb[1] - 0.5 || t[3] > g.sb[3] + 0.5) bad.push([vp[0], view, k, n, t[4], "outside"]); });
            if (k === "boxes" && n === 3) sizes.push([vp[0], view, g.tiles.length, g.sb.map(Math.round)]);
          }
        }
      }
      await h.evaluate(() => window.BFLive.dk.view("standard")); await sleep(400);
    }
    check("D12. the 8 layouts with 1, 2 and 3 guests at 1280, 1440 and 1920 wide, Standard, Theater and Full screen: no tile, tag or box covers the host's pill, the Guests pill, the view switch, the chat panel, the pinned product or the comments",
      bad.length === 0 && sizes.length === 9 && sizes.every(s => s[2] === 3), J([bad.slice(0, 6), bad.length, sizes]));
    // shots of boards 3, 4 and 6
    await h.setViewportSize({ width: 1440, height: 900 }); await sleep(300);
    await h.evaluate(() => { const G = window.BFLive.gState(); G.snap.layout = "grid"; }); await sleep(300);
    const t3 = await h.evaluate(() => { const S = window.BFLive.state(), b = document.getElementById("bflvStage").getBoundingClientRect(), s = b.width / 1280, t = window.BFLive.dk.tiles(S.host)[3]; return [b.left + (t.r[0] + t.r[2] / 2) * s, b.top + (t.r[1] + t.r[3] / 2) * s]; });
    await h.mouse.click(t3[0], t3[1]); await sleep(300);
    const menu = await h.evaluate(() => Array.from(document.querySelectorAll("#bflvGmenu .bflv-gmi")).map(b => [b.textContent, b.getAttribute("data-lv")]));
    await shot(h, "board3-host-grid-menu");
    check("D13. a tap on a guest's tile (Grid) opens the phone's menu with Adjust camera added on desktop (Mute mic, View profile, Adjust camera, Remove from Live)",
      J(menu.map(m => m[1])) === J(["g-mute", "g-profile", "g-frame", "g-remove"]) && menu[2][0] === "Adjust camera", J(menu));
    // the host frames a guest's tile (a phone guest's as well: any tile)
    await h.click("#bflvGmenu [data-lv=g-frame]"); await sleep(200);
    await h.click("[data-lv=dk-zin]"); await h.click("[data-lv=dk-zin]"); await sleep(100);
    const gz = await h.evaluate(id => { const z = window.BFLive.dk.z(); return [window.BFLive.state().dkF && window.BFLive.state().dkF.who === id, z.grid && z.grid[id] && z.grid[id].k, !!document.getElementById("bfdkFsel")]; }, G3);
    await h.click("[data-lv=dk-zdone]"); await sleep(100);
    check("D14. Adjust camera on a guest's tile: the outline on that tile, and its framing kept for that person in that layout (any guest, a phone's too)", gz[0] === true && gz[1] === 1.2 && gz[2] === true, J(gz));
    // board 4 (Standard, Boxes bottom) and board 6 (Boxes left, the picker)
    await h.evaluate(() => { const G = window.BFLive.gState(); G.snap.layout = "boxes_bottom"; window.BFLive.dk.tab("chat"); }); await sleep(300); await shot(h, "board4-standard-boxes-bottom");
    await h.click("[data-lv=dk-tab-guests]"); await sleep(300); await h.click("#bfdkGbody [data-lv=g-lay-boxes_left]"); await sleep(500);
    // NAMED (Dec 17 2026, LDVF) (step 11): the guests drawn in the layout for the shot (the server's reply to the click holds none). BEFORE the shot with no guests
    await h.evaluate(all => { window.BFLive.gState().snap.on = all; }, [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }]); await sleep(400);
    await shot(h, "board6-layout-picker");
    // dragging (Boxes layouts): into the corner of the view switch and up into the top band, the box stays clear; Grid does not move
    const drag = [];
    for (const [k, to] of [["boxes_bottom", "corner"], ["boxes", "top"], ["boxes_left", "corner"], ["grid", "corner"]]) {
      await h.evaluate(([k2, all]) => { const G = window.BFLive.gState(); G.snap.layout = k2; G.snap.on = all; window.BFLive.state().dkBoxes = {}; }, [k, [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }]]); await sleep(150);
      const a = await h.evaluate(GEO), t = a.tiles.filter(x => x[4] === G1)[0];
      if (!t) throw new Error("no tile for the first guest in " + k + ": " + J(a.tiles));
      const from = [(t[0] + t[2]) / 2, (t[1] + t[3]) / 2];
      const dest = to === "corner" ? [a.sb[2] - 10, a.sb[3] - 10] : [a.sb[0] + 5, a.sb[1] + 5];
      await h.mouse.move(from[0], from[1]); await h.mouse.down(); for (let i = 1; i <= 12; i++) await h.mouse.move(from[0] + (dest[0] - from[0]) * i / 12, from[1] + (dest[1] - from[1]) * i / 12); await h.mouse.up(); await sleep(150);
      const b = await h.evaluate(GEO), t2 = b.tiles.filter(x => x[4] === G1)[0];
      drag.push([k, to, t.slice(0, 4).map(Math.round), t2.slice(0, 4).map(Math.round), b.ctl.filter(c => over(t2, c)).map(c => c[4]), !!(await h.evaluate(() => document.getElementById("bflvGmenu")))]);
      await h.evaluate(() => { const m = document.getElementById("bflvGmenu"); if (m) m.remove(); const s = document.getElementById("bflvGsel"); if (s) s.remove(); });
    }
    check("D15. dragging a box (the Boxes layouts) moves it and keeps it clear of the view switch and the top band; a tiled layout's tile does not move",
      drag.slice(0, 3).every(d => J(d[2]) !== J(d[3]) && d[4].length === 0 && !d[5]) && drag[1][3][0] < drag[1][2][0] && drag[1][3][1] === drag[1][2][1] && J(drag[3][2]) === J(drag[3][3]) && drag[3][4].length === 0 && !drag[3][5], J(drag));
    // framing the host's own camera (board 7)
    await h.evaluate(() => { const G = window.BFLive.gState(); G.snap.layout = "boxes"; window.BFLive.state().dkBoxes = {}; window.BFLive.dk.tab("chat"); }); await sleep(200);
    const px = () => h.evaluate(() => { const d = window.BFLive.state().host.cg.getImageData(640, 120, 1, 1).data; return [d[0], d[1], d[2]]; });
    const p0 = await px();
    await h.click("#bfdkCamBtn"); await sleep(150);
    const pop = await h.evaluate(() => Array.from(document.querySelectorAll("#bfdkCamPop .bflv-mi")).map(b => b.textContent));
    await h.click("#bfdkCamPop [data-lv=dk-adjust]"); await sleep(200);
    const ui = await h.evaluate(() => { const z = document.getElementById("bfdkZoom"), o = document.getElementById("bfdkFsel"); return { min: z.min, max: z.max, v: z.value, out: !!o, drag: o && o.textContent, bar: document.getElementById("bfdkFrame").textContent }; });
    await shot(h, "board7b-own-camera");   // NAMED (Dec 17 2026, LDVF): board 7 itself is shot in D28 (a guest's tile, by its frame button). BEFORE "board7-framing"
    for (let i = 0; i < 30; i++) await h.click("[data-lv=dk-zin]");
    const kMax = await h.evaluate(() => window.BFLive.state().dkF.z.k);
    await sleep(300); const p3 = await px();
    for (let i = 0; i < 30; i++) await h.click("[data-lv=dk-zout]");
    const kMin = await h.evaluate(() => window.BFLive.state().dkF.z.k);
    const fsel = await h.evaluate(() => { const r = document.getElementById("bfdkFsel").getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; });
    await h.mouse.move(fsel[0], fsel[1]); await h.mouse.wheel(0, -100); await sleep(100); await h.mouse.wheel(0, -100); await sleep(100);
    const kWheel = await h.evaluate(() => window.BFLive.state().dkF.z.k);
    await h.mouse.move(fsel[0], fsel[1]); await h.mouse.down(); await h.mouse.move(fsel[0] + 900, fsel[1] + 900, { steps: 8 }); await h.mouse.up(); await sleep(100);
    const zd = await h.evaluate(() => Object.assign({}, window.BFLive.state().dkF.z));
    await h.evaluate(() => { const r = document.getElementById("bfdkZoom"); r.value = "250"; r.dispatchEvent(new Event("input", { bubbles: true })); });
    const kSlider = await h.evaluate(() => window.BFLive.state().dkF.z.k);
    // the cover limit: at k the picture (1280 x 720 in a 1280 x 720 tile) may move (k - 1) / 2 of the tile each way
    const lim = 0.5 * (1.2 - 1);
    // per layout: boxes keeps 2.5; spotlight's own; back to boxes, 2.5 again
    await h.click("[data-lv=dk-zdone]"); await sleep(100);
    await h.evaluate(() => { window.BFLive.gState().snap.layout = "spotlight"; }); await sleep(150);
    await h.evaluate(() => window.BFLive.dk.act("dk-adjust")); await h.click("[data-lv=dk-zin]"); await h.click("[data-lv=dk-zdone]");
    const perLay = await h.evaluate(() => { const z = window.BFLive.dk.z(); return [z.boxes && z.boxes.host && z.boxes.host.k, z.spotlight && z.spotlight.host && z.spotlight.host.k]; });
    await h.evaluate(() => { window.BFLive.gState().snap.layout = "boxes"; }); await sleep(150);
    await h.evaluate(() => window.BFLive.dk.act("dk-adjust"));
    const reopened = await h.evaluate(() => window.BFLive.state().dkF.z.k);
    await h.click("[data-lv=dk-zreset]"); await sleep(50);
    const reset = await h.evaluate(() => [window.BFLive.state().dkF.z.k, !!(window.BFLive.dk.z().boxes || {}).host]);
    await h.click("[data-lv=dk-zdone]"); await sleep(50);
    const done = await h.evaluate(() => [!!window.BFLive.state().dkF, document.getElementById("bfdkFrame").hidden, !!document.getElementById("bfdkFsel")]);
    check("D16. Camera layout opens Adjust camera and Photo; framing (board 7): the outline and \"Drag to move\", the bar's minus, slider (1.0 to 3.0), plus, Reset and Done",
      J(pop) === J(["Adjust camera", "Photo"]) && ui.min === "100" && ui.max === "300" && ui.v === "100" && ui.out && ui.drag === "Drag to move" && /Adjust camera/.test(ui.bar) && /Reset/.test(ui.bar) && /Done/.test(ui.bar), J([pop, ui]));
    check("D17. the zoom stays between 1.0 and 3.0 (plus, minus, the wheel, the slider); a drag moves the picture only as far as it still covers its tile",
      kMax === 3 && kMin === 1 && Math.abs(kWheel - 1.2) < 1e-9 && kSlider === 2.5 && Math.abs(Math.abs(zd.fx) - lim) < 1e-9 && Math.abs(Math.abs(zd.fy) - lim) < 1e-9, J([kMax, kMin, kWheel, zd, kSlider]));
    check("D18. the framing is drawn into the stream itself (every viewer sees it), kept per layout (Boxes 2.5, Spotlight its own), Reset back to the automatic fit, Done closes",
      J(p0) !== J(p3) && J(perLay) === J([2.5, 1.1]) && reopened === 2.5 && reset[0] === 1 && reset[1] === false && done[0] === false && done[1] === true && done[2] === false, J([p0, p3, perLay, reopened, reset, done]));
    // a desktop guest's own framing, by signal: the room's own signal event (the one POST /api/live/<id>/signal sends) reaches the host's page
    await h.evaluate(all => { const G = window.BFLive.gState(); G.snap.on = all; }, [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }]);
    R.direct(W.hub, W.hub.rooms.get(S1), { type: "signal", only: HOST, data: { from: G1, d: { frame: { lay: "side", k: 2.2, fx: 0, fy: 0 } } } });
    const viaSig = await h.waitForFunction(a => { const z = window.BFLive.dk.z().side; return z && z[a] && z[a].k; }, G1, { timeout: 8000 }).then(x => x.jsonValue(), () => null);
    await h.evaluate(a => window.BFLive.dk.frameIn(a, { lay: "side", reset: true }), G1);
    const fi = await h.evaluate(([a, b, c]) => { const dk = window.BFLive.dk; const r1 = dk.frameIn(a, { lay: "side", k: 9, fx: 5, fy: -5 }), z = dk.z().side && dk.z().side[a];
      const r2 = dk.frameIn(a, { lay: "stack", k: 2 }), r3 = dk.frameIn(c, { lay: "side", k: 2 }); dk.frameIn(a, { lay: "side", reset: true });
      return [r1, z && z.k, z && z.fx, z && z.fy, r2, r3, !!(dk.z().side || {})[a], !!(dk.z().side || {})[c]]; }, [G1, G2, u(77)]);
    check("D19. a desktop guest's own framing reaches the host by signal: clamped (zoom 3.0 at most, the picture covering the tile), per layout, Reset; an unknown layout or a person not on screen is refused",
      viaSig === 2.2 && fi[0] === true && fi[1] === 3 && fi[2] === 0 && fi[3] === 0 && fi[4] === false && fi[5] === false && fi[6] === false && fi[7] === false, J([viaSig, fi]));
    // the guest's side: Adjust camera beside their controls on a wide live; their framing is sent to the host
    await v2.evaluate(([host]) => { const G = window.BFLive.gState(); G.snap = Object.assign({}, G.snap || {}, { layout: "boxes" }); G.gp = { host: host, mode: "video", tile: [1056, 96, 200, 150], tag: [1067, 198, 80, 37], camS: null }; document.getElementById("bflvGctl").hidden = false; }, [HOST]);
    await sleep(300);
    const gb = await v2.evaluate(() => { const b = document.getElementById("bfdkGadj"); return b ? [b.hidden, b.getAttribute("aria-label")] : null; });
    const rs = W.reqs.length;
    const sigs = () => W.reqs.slice(rs).filter(r => r.who === V5 && r.path === "/api/live/" + S1 + "/signal").map(r => r.body);
    let live = [];
    if (gb && !gb[0]) { await v2.click("#bfdkGadj"); await sleep(150); await v2.click("[data-lv=dk-zin]");
      live = (await until(() => sigs().some(s => s.data && s.data.frame && s.data.frame.k === 1.1) ? sigs() : null, 3000)) || [];   // sent while the zoom moves, before Done
      await v2.click("[data-lv=dk-zdone]"); await until(() => sigs().length > live.length, 3000); }
    const sig = sigs();
    await v2.evaluate(() => { window.BFLive.gState().gp = null; });
    check("D20. a desktop guest on a wide live gets Adjust camera beside mic, camera and flip; their zoom goes to the host by signal ({ frame: { lay, k, fx, fy } })",
      !!gb && gb[0] === false && gb[1] === "Adjust camera" && live.some(s => s.data.frame.k === 1.1) && sig.length > live.length && sig.every(s => s.to === HOST && s.data && s.data.frame && s.data.frame.lay === "boxes") && sig[sig.length - 1].data.frame.k === 1.1, J([gb, live, sig]));
    // ══ NAMED (Dec 17 2026, LDVF): one check per fix (D24 to D30) ══
    const ALL3 = [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }, { id: G3, name: "Maya Clay" }];
    const IDLE = await h.evaluate(() => window.BFLive.dk.IDLE);
    // fix 1 (board 1): the view controls rest hidden; a mouse move shows them, 3 s without one hides them; the keyboard reaches them
    const v3 = await open(V4, { width: 1440, height: 900 });
    await v3.evaluate(id => window.BFLive.watch(id), S1);
    await v3.waitForSelector("#bfdkPlayer", { timeout: 15000 });
    await v3.waitForFunction(() => { const b = document.getElementById("bflvCbox"); return b && !b.hidden; }, null, { timeout: 15000 });
    await v3.evaluate(FEEDV, [720, 1280]); await sleep(IDLE + 500);
    const op = () => v3.evaluate(() => getComputedStyle(document.querySelector("#bfdkPlayer .bfdk-br")).opacity);
    const rest = await op();
    const pc = await v3.evaluate(() => { const r = document.getElementById("bfdkPlayer").getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; });
    await v3.mouse.move(pc[0], pc[1]); await v3.mouse.move(pc[0] + 20, pc[1] + 10); await sleep(500);
    const moved = await op();
    await sleep(IDLE + 600);
    const idle = await op();
    const keys = await v3.evaluate(() => Array.from(document.querySelectorAll("#bfdkPlayer .bfdk-br button")).filter(b => getComputedStyle(b).display !== "none" && getComputedStyle(b.parentNode).display !== "none").map(b => [b.textContent, b.tabIndex, b.disabled]));
    await v3.evaluate(() => document.querySelector("[data-lv=dk-view-theater]").focus()); await sleep(IDLE + 600);
    const kb = [await op(), await v3.evaluate(() => document.activeElement && document.activeElement.getAttribute("data-lv"))];
    await v3.evaluate(() => { if (document.activeElement) document.activeElement.blur(); });
    check("D24. (LDVF fix 1, board 1) the view controls (Fit, Fill, Standard, Theater, Full screen) rest hidden, show on a mouse move over the player, hide 3 s after the last one, and show while the keyboard is in them (all in the tab order)",
      rest === "0" && moved === "1" && idle === "0" && kb[0] === "1" && kb[1] === "dk-view-theater" && IDLE === 3000 && keys.length === 5 && keys.every(k => k[1] === 0 && !k[2]), J([rest, moved, idle, kb, keys, IDLE]));

    // fix 2 (boards 3 and 6): the layouts as the boards draw them
    const geo = await h.evaluate(() => { const dk = window.BFLive.dk, o = {}; ["boxes", "boxes_left", "boxes_bottom", "boxes_top", "spotlight", "side", "grid", "grid_row"].forEach(k => { o[k] = [1, 2, 3].map(n => k.indexOf("boxes") === 0 ? dk.boxes(k, n) : dk.cells(k, n)); }); return o; });
    const eq = (a, b) => Math.abs(a - b) <= 1;
    const g3 = geo.grid[2], g1 = geo.grid[0], sp3 = geo.spotlight[2], sp1 = geo.spotlight[0], sd1 = geo.side[0], gr3 = geo.grid_row[2], bt = geo.boxes_top[2];
    const fix2 = {
      grid: g3.length === 4 && g3.every(r => r[3] > r[2] && eq(r[2], g3[0][2]) && eq(r[3], g3[0][3]) && Math.abs(r[2] / r[3] - 0.7) < 0.01) && eq(g3[0][0], 1280 - (g3[1][0] + g3[1][2])) && g3[0][1] >= 96 && eq(g3[3][1] + g3[3][3], 624),
      grid1: g1.length === 2 && g1.every(r => r[3] > r[2]) && eq(g1[0][0], 1280 - (g1[1][0] + g1[1][2])),
      spot: sp3.length === 4 && eq(sp3[1][0], 24) && eq(sp3[3][0] + sp3[3][2], 1256) && eq(sp3[1][2], sp3[3][2]) && sp3[1][1] === sp3[3][1] && eq(sp3[1][1] + sp3[1][3], 624) && sp3[0][2] === 1232 && sp3[0][1] + sp3[0][3] < sp3[1][1],
      spot1: sp1.length === 2 && eq(sp1[1][0] + sp1[1][2] / 2, 640),
      side: sd1.length === 2 && J(sd1[0].slice(2)) === J(sd1[1].slice(2)),
      row: gr3.length === 4 && gr3.every(r => r[3] / r[2] > 0.9 && r[3] / r[2] < 0.93),
      top: eq(bt[0][0], 1280 - (bt[2][0] + bt[2][2])), bottom: geo.boxes_bottom[2][0][0] === 24, left: geo.boxes_left[2][0][0] === 24, right: geo.boxes[2][0][0] + geo.boxes[2][0][2] === 1256 };
    await h.evaluate(all => { const G = window.BFLive.gState(); G.snap.layout = "grid"; G.snap.on = all; window.BFLive.dk.view("standard"); window.BFLive.dk.tab("chat"); }, ALL3); await sleep(300);
    const scr = await h.evaluate(GEO), gt = scr.tiles;
    fix2.screen = gt.length === 4 && gt.every(x => x[3] - x[1] > x[2] - x[0]) && Math.abs((gt[0][0] - scr.sb[0]) - (scr.sb[2] - gt[1][2])) <= 1.5;
    check("D25. (LDVF fix 2, boards 3 and 6) Grid is four upright tiles centred in the stream (board 3); Spotlight's row spans the width, Side by side's two boxes are equal, Grid row's tiles near-square, Boxes top centred, Boxes bottom from the left (board 4), Boxes left and right at their edges",
      Object.values(fix2).every(Boolean), J([fix2, g3, sp3, sd1, gr3]));

    // fix 3 (boards 3 and 6): the Guests tab above the host's box and Send, which still work
    await h.click("[data-lv=dk-tab-guests]"); await h.waitForSelector("#bfdkGbody .bfdk-lay", { timeout: 10000 });
    await h.evaluate(all => { window.BFLive.gState().snap.on = all; }, ALL3);
    if (await h.isVisible("#bflvCbox")) await h.fill("#bflvCbox", "welcome in, Maya"); await sleep(150);   // a hidden box fails D26 itself, not the run
    const say = await h.evaluate(() => { const vis = e => !!e && !e.hidden && getComputedStyle(e).display !== "none" && e.getBoundingClientRect().height > 0;
      const R = e => { const r = e.getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom].map(Math.round); };
      const b = document.getElementById("bflvCbar"), gp = document.getElementById("bfdkGpane"), ch = document.getElementById("bfdkChat");
      return { bar: vis(b), box: vis(document.getElementById("bflvCbox")), send: vis(document.querySelector("#bflvCbar [data-lv=send]")), gpane: vis(gp), chatPane: vis(document.getElementById("bfdkChatPane")),
        inChat: ch.contains(b), below: R(b)[1] >= R(gp)[3] - 1, inside: R(b)[3] <= R(ch)[3] + 1, tab: document.querySelector("[data-lv=dk-tab-guests]").getAttribute("aria-selected") }; });
    const rq = W.reqs.length;
    if (say.send) await h.click("#bflvCbar [data-lv=send]");
    const hc = await until(() => W.reqs.slice(rq).find(r => r.who === HOST && r.method === "POST" && r.path === "/api/live/" + S1 + "/comments"), 5000);
    await shot(h, "board3b-guests-tab");
    check("D26. (LDVF fix 3, boards 3 and 6) the Guests tab sits above the host's comment box and Send, which stay shown and working under it (a comment goes by POST /api/live/<id>/comments)",
      say.bar && say.box && say.send && say.gpane && !say.chatPane && say.inChat && say.below && say.inside && say.tab === "true" && !!hc && hc.body.text === "welcome in, Maya", J([say, hc && hc.body]));
    await h.evaluate(() => window.BFLive.dk.tab("chat"));

    // fix 4 (board 5): full screen fills the monitor; the see-through chat over it
    await v3.setViewportSize({ width: 1440, height: 810 }); await v3.evaluate(FEEDV, [1280, 720]); await sleep(300);
    await v3.click("[data-lv=dk-view-full]"); await sleep(700);
    const f4 = await v3.evaluate(() => { const st = document.getElementById("bflvStage").getBoundingClientRect(), c = document.getElementById("bfdkChat").getBoundingClientRect(), top = document.elementFromPoint(c.left + c.width / 2, c.top + c.height / 2);
      return { fs: !!document.fullscreenElement, st: [st.left, st.top, st.right, st.bottom].map(Math.round), chat: [Math.round(c.left), Math.round(c.right)], over: !!(top && top.closest("#bfdkChat")), bg: getComputedStyle(document.getElementById("bfdkChat")).backgroundColor }; });
    await shot(v3, "board5b-full-16x9");   // NAMED (Dec 17 2026, LDVF): 1440 x 810, a 16:9 monitor (board5-full is D6's, 1440 x 900)
    await v3.evaluate(FEEDV, [720, 1280]); await sleep(300);
    const f4u = await v3.evaluate(() => { const p = window.BFLive.dk.place(), c = document.getElementById("bfdkChat").getBoundingClientRect(), bl = document.getElementById("bfdkBlur").getBoundingClientRect();
      return { p, chatL: Math.round(c.left), blur: [bl.left <= 0, bl.right >= innerWidth, bl.top <= 0, bl.bottom >= innerHeight] }; });
    await v3.evaluate(() => window.BFLive.dk.act("dk-fill")); await sleep(250);   // the choice itself (D3 and D24 press the buttons)
    const f4f = await v3.evaluate(() => window.BFLive.dk.place());
    await v3.evaluate(() => { window.BFLive.dk.act("dk-fit"); window.BFLive.dk.view("standard"); }); await sleep(600);
    check("D27. (LDVF fix 4, board 5) full screen: a wide stream fills a 16:9 monitor edge to edge, the see-through chat over it at the right; an upright one is Fit (whole, the blurred picture across the monitor) or Fill (the full width left of the chat), as the viewer chose",
      f4.fs && J(f4.st) === J([0, 0, 1440, 810]) && f4.chat[0] < f4.st[2] && f4.over && /0\.55/.test(f4.bg) &&
      f4u.p.stage[0] + f4u.p.stage[2] <= f4u.chatL && f4u.p.stage[3] === f4u.p.player[1] && f4u.blur.every(Boolean) && f4u.p.fit === "fit" && f4f.fit === "fill" && f4f.stage[2] === f4f.area && f4f.area <= f4u.chatL, J([f4, f4u, f4f]));

    // fix 5 (board 7): a frame button on each tile; it opens the zoom bar on that tile
    await h.evaluate(all => { const G = window.BFLive.gState(); G.snap.layout = "grid"; G.snap.on = all; }, ALL3); await sleep(IDLE + 500);
    const FB = () => h.evaluate(() => { const S = window.BFLive.state(), stg = document.getElementById("bflvStage").getBoundingClientRect(), s = stg.width / 1280;
      const tiles = window.BFLive.dk.tiles(S.host).map(x => ({ id: x.id, r: [stg.left + x.r[0] * s, stg.top + x.r[1] * s, stg.left + (x.r[0] + x.r[2]) * s, stg.top + (x.r[1] + x.r[3]) * s] }));
      return { tiles, b: Array.from(document.querySelectorAll("#bfdkFbs .bfdk-fb")).map(b => { const r = b.getBoundingClientRect(); return { who: b.getAttribute("data-dkwho"), r: [r.left, r.top, r.right, r.bottom], op: getComputedStyle(b).opacity, label: b.getAttribute("aria-label") }; }) }; });
    const fbG = await FB();
    const inTile = x => x.b.every(b => { const tt = x.tiles.find(y => y.id === b.who); return tt && b.r[0] >= tt.r[0] - 0.5 && b.r[2] <= tt.r[2] + 0.5 && b.r[1] >= tt.r[1] - 0.5 && b.r[3] <= tt.r[3] + 0.5; });
    const hpc = await h.evaluate(() => { const r = document.getElementById("bfdkPlayer").getBoundingClientRect(); return [r.left + 30, r.top + r.height / 2]; });
    await h.mouse.move(hpc[0], hpc[1]); await h.mouse.move(hpc[0] + 10, hpc[1] + 5); await sleep(450);
    const fbOn = (await FB()).b.map(b => b.op);
    if (await h.$('#bfdkFbs [data-dkwho="' + G3 + '"]')) await h.click('#bfdkFbs [data-dkwho="' + G3 + '"]'); await sleep(300);   // no button fails D28 itself, not the run
    const f5 = await h.evaluate(id => { const S = window.BFLive.state(), bar = document.getElementById("bfdkFrame"), br = bar.getBoundingClientRect(), p = document.getElementById("bfdkPlayer").getBoundingClientRect(), stg = document.getElementById("bflvStage").getBoundingClientRect(), s = stg.width / 1280,
        x = window.BFLive.dk.tiles(S.host).find(y => y.id === id), tr = [stg.left + x.r[0] * s, stg.top + x.r[1] * s, stg.left + (x.r[0] + x.r[2]) * s, stg.top + (x.r[1] + x.r[3]) * s];
      return { who: S.dkF && S.dkF.who, shown: !bar.hidden, inPlayer: !!bar.parentNode && bar.parentNode.id === "bfdkPlayer", bar: [br.left, br.top, br.right, br.bottom].map(Math.round), tile: tr.map(Math.round), p: [p.left, p.right].map(Math.round),
        menu: !!document.getElementById("bflvGmenu"), sw: getComputedStyle(document.querySelector("#bfdkPlayer .bfdk-br")).display, fsel: !!document.getElementById("bfdkFsel") }; }, G3);
    const bcx = (f5.bar[0] + f5.bar[2]) / 2, tcx = (f5.tile[0] + f5.tile[2]) / 2;
    const onTile = f5.bar[3] <= f5.tile[3] + 1 && f5.bar[1] >= f5.tile[1] - 1 && (Math.abs(bcx - tcx) <= 1.5 || f5.bar[0] === f5.p[0] + 8 || f5.bar[2] === f5.p[1] - 8);
    await shot(h, "board7-framing");
    await h.evaluate(() => window.BFLive.dk.act("dk-zdone")); await sleep(200);
    await h.evaluate(() => { window.BFLive.gState().snap.layout = "boxes"; }); await sleep(300);
    const fbB = await FB();
    check("D28. (LDVF fix 5, board 7) a frame button on each tile (the host's and every guest's; the host's whole picture too), hidden at rest like the view switch; pressed, it opens the zoom bar on that tile (no tile menu), the view switch hidden while framing",
      fbG.b.length === 4 && inTile(fbG) && fbG.b.every(b => b.op === "0") && fbOn.length === 4 && fbOn.every(o => o === "1") && fbG.b.some(b => b.label === "Adjust camera: Maya Clay") &&
      f5.who === G3 && f5.shown && f5.inPlayer && onTile && !f5.menu && f5.sw === "none" && f5.fsel && fbB.b.length === 4 && inTile(fbB), J([fbG.b.map(b => [b.who.slice(-3), b.r.map(Math.round), b.op]), fbOn, f5, fbB.b.map(b => [b.who.slice(-3), b.r.map(Math.round)])]));

    // fix 6: no guest tile under the controls, the card, the comments or the panel, in Fill as in Fit
    const bad6 = [], ups = [];
    await v3.evaluate(FEEDV, [1280, 720]); await v3.evaluate(() => window.BFLive.dk.act("dk-fill"));
    await v3.evaluate(() => window.BFLive.prodShow({ id: "00000000-0000-4000-8000-000000000900", title: "Hand-thrown mug", price_bfc: 24, photo: null, seller: { id: "00000000-0000-4000-8000-000000000001", name: "Earth Rose" } }));
    for (const vp of [[1280, 800], [1440, 900], [1920, 1080]]) {
      await v3.setViewportSize({ width: vp[0], height: vp[1] });
      for (const view of ["standard", "theater", "full"]) {
        await v3.evaluate(x => window.BFLive.dk.view(x), view); await sleep(view === "full" ? 700 : 300);
        // a wide (desktop host's) stream, the viewer's choice Fill: the 8 layouts with 1 to 3 guests
        await v3.evaluate(FEEDV, [1280, 720]); await sleep(150);
        for (const k of LAYS8) for (const n of [1, 2, 3]) {
          await v3.evaluate(([k2, n2, all]) => { const G = window.BFLive.gState(); G.snap = Object.assign({}, G.snap || {}, { layout: k2, on: all.slice(0, n2) }); window.BFLive.dk.place(); }, [k, n, ALL3]);
          const g = await v3.evaluate(GEO, true);
          g.tiles.forEach(x => g.ctl.forEach(c => { if (view === "full" && OVER_FULL.indexOf(c[4]) !== -1) return; if (over(x, c)) bad6.push([vp[0], view, "wide", k, n, x[4].slice(-3), c[4]]); }));
        }
        // an upright (phone host's) stream with guests (its Boxes and Grid): Fill shows it whole, and the guests' band of it is clear
        await v3.evaluate(FEEDV, [720, 1280]); await sleep(150);
        for (const k of ["boxes", "grid"]) for (const n of [1, 2, 3]) {
          await v3.evaluate(([k2, n2, all]) => { const G = window.BFLive.gState(); G.snap = Object.assign({}, G.snap || {}, { layout: k2, on: all.slice(0, n2) }); }, [k, n, ALL3]);
          const g = await v3.evaluate(() => { const p = window.BFLive.dk.place(), geo = null; return p; });
          const c = await v3.evaluate(GEO);
          // the phone's guest tiles lie between 100 and 648 of 844 down and 8 to 382 of 390 across (bf-live.js GGRID / GCLEAR)
          const sb = c.sb, zone = [sb[0] + (sb[2] - sb[0]) * 8 / 390, sb[1] + (sb[3] - sb[1]) * 100 / 844, sb[0] + (sb[2] - sb[0]) * 382 / 390, sb[1] + (sb[3] - sb[1]) * 648 / 844];
          if (!(g.stage[3] === g.player[1] || (view === "full" && g.stage[3] === g.player[1]))) bad6.push([vp[0], view, "upright", k, n, "cropped", g.stage]);
          c.ctl.forEach(x => { if (over(zone, x)) bad6.push([vp[0], view, "upright", k, n, "zone", x[4]]); });
          ups.push(g.fit === "fill" && g.guests);
        }
        await v3.evaluate(() => { const G = window.BFLive.gState(); G.snap.on = []; });
        const back = await v3.evaluate(() => window.BFLive.dk.place());
        if (!(back.stage[2] === back.area)) bad6.push([vp[0], view, "upright", "no guests", "Fill not back", back.stage, back.area]);
      }
      await v3.evaluate(() => window.BFLive.dk.view("standard")); await sleep(400);
    }
    check("D29. (LDVF fix 6) Fill as well as Fit: at 1280, 1440 and 1920, in all 3 views, no guest tile under the controls, the card, the comments or the panel (a wide stream's 8 layouts with 1 to 3 guests; an upright stream with guests shows whole, its guests' band clear, and Fill returns when they leave)",
      bad6.length === 0 && ups.length === 54 && ups.every(Boolean), J([bad6.slice(0, 8), bad6.length, ups.length]));
    await v3.evaluate(() => window.BFLive.dk.act("dk-fit"));

    // fix 7: Following opens the Following feed
    const hx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 }); ctxs.push(hx);
    await hx.addInitScript(id => { try { localStorage.setItem("bf_home_tab", "market"); localStorage.setItem("bf_token", id); } catch (e) { /* none */ } }, V4);
    const hp = await hx.newPage();
    await hp.goto(base + "/home.html?tab=following", { waitUntil: "load" }).catch(() => {});
    const tab = await hp.waitForFunction(() => window.BFHomeTabs && window.BFHomeTabs.active(), null, { timeout: 15000 }).then(x => x.jsonValue(), () => null);
    const navF = await h.evaluate(() => { const a = Array.from(document.querySelectorAll(".bfdk-nav .bfdk-nl")).find(x => x.textContent === "Following"); return a ? a.getAttribute("href") : null; });
    check("D30. (LDVF fix 7) the left column's Following opens the Following feed, /home.html?tab=following: Home's Following tab, the one the phone's Following opens (bf-home-tabs.js opens the tab the address names)",
      navF === "/home.html?tab=following" && tab === "following", J([navF, tab, hp.url()]));

    // below 1024 px: the phone's screen
    const p1023 = await open(V4, { width: 1023, height: 800 });
    await p1023.evaluate(id => window.BFLive.watch(id), S1); await p1023.waitForSelector(".bflv-hpill", { timeout: 15000 });
    const ph = await p1023.evaluate(() => ({ cls: document.getElementById("bflv").className, dk: !!document.querySelector(".bfdk-main,.bfdk-top"), x: !!document.querySelector(".bflv-x"), style: !!document.getElementById("bflv-dk-style") }));
    const p1024 = await open(V4, { width: 1024, height: 800 });
    await p1024.evaluate(id => window.BFLive.watch(id), S1); await p1024.waitForSelector(".bflv-hpill", { timeout: 15000 });
    const dk1024 = await p1024.evaluate(() => document.getElementById("bflv").className);
    check("D21. desktop Live starts at 1024 px wide; at 1023 the screen is today's (no desktop class, element or style)", ph.cls === "bflv-cover" && !ph.dk && ph.x && !ph.style && /bflv-dk/.test(dk1024), J([ph, dk1024]));
    // PIFX 2026-12-21 (Part G): End asks first ("End your Live?" with the stats), then End Live ends it. BEFORE: End live ended at once
    await h.evaluate(() => document.querySelector("[data-lv=endask]").click()); await sleep(600);
    await h.evaluate(() => document.querySelector("[data-lv=endlive]").click()); await sleep(1200);
    const end = await h.evaluate(() => ({ cls: document.getElementById("bflv").className, card: !!document.querySelector(".bfdk-main .bflv-card"), fs: !!document.fullscreenElement }));
    check("D22. End live: the phone's end card inside the desktop shell", /bflv-dk/.test(end.cls) && end.card && !end.fs, J(end));
  } catch (e) {
    const st = String(e && e.stack || e), at = (/checkLiveDesktop\.js:(\d+)/.exec(st) || [])[1];
    check("D. the desktop run completes", false, "line " + at + ": " + st.split("\n")[0].slice(0, 300));
  } finally {
    check("D23. no page error and no server error", errs.length === 0 && W.errors.length === 0, J([errs.slice(0, 5), W.errors.slice(0, 3)]));
    for (const c of ctxs) await c.close().catch(() => {});
    srv.close();
    W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); r.clients.forEach(c => { try { if (c.close) c.close(); } catch (e) { /* gone */ } }); });
  }
}

/* ══ B. the phone's Live screens, before LDV and now ══ */
/* Where two shots differ: the count of pixels and the box around them (png-js decodes; the shots are the same size). */
function pdiff(a, b) {
  return new Promise(ok => { let PNG; try { PNG = require("png-js"); } catch (e) { ok("no png-js"); return; }
    const A = new PNG(a), B = new PNG(b);
    if (A.width !== B.width || A.height !== B.height) { ok([A.width, A.height, B.width, B.height]); return; }
    A.decode(pa => B.decode(pb => { let n = 0, x0 = 1e9, y0 = 1e9, x1 = -1, y1 = -1;
      for (let i = 0; i < pa.length; i += 4) if (pa[i] !== pb[i] || pa[i + 1] !== pb[i + 1] || pa[i + 2] !== pb[i + 2]) { n++; const p = i / 4, x = p % A.width, y = (p / A.width) | 0; x0 = Math.min(x0, x); y0 = Math.min(y0, y); x1 = Math.max(x1, x); y1 = Math.max(y1, y); }
      ok({ n, box: [x0, y0, x1, y1] }); })); });
}
/* FT 2026-12-30: the viewer's comment box ends in a curve, and Chromium now and then draws that curve's soft edge a shade differently (nine pixels, FIX2's
   record: x 239 to 241 of a box ending at 244), on the page before LDV as on the page now. That end alone (the box's last 6 px) is masked: a difference is let
   through only when every differing pixel is inside it and the box itself is in the same place and size in both runs. BEFORE: any pixel failed (the flicker) */
const END_PX = 6;
function onlyInEnd(d, ra, rb) {
  return !!d && Array.isArray(d.box) && Array.isArray(ra) && Array.isArray(rb) && J(ra) === J(rb) &&
    d.box[0] >= ra[0] + ra[2] - END_PX && d.box[2] <= ra[0] + ra[2] && d.box[1] >= ra[1] && d.box[3] <= ra[1] + ra[3];
}
async function phoneChecks(browser) {
  console.log("\n══ B. the phone's Live screens, pixel for pixel ══");
  let old = null;
  try { old = cp.execFileSync("git", ["show", BEFORE_LDV + ":" + LIVE], { cwd: FRONT, encoding: "utf8", maxBuffer: 1 << 26 }).replace(/\r\n/g, "\n"); } catch (e) { old = null; }
  if (!old) { check("B0. the page before LDV (" + BEFORE_LDV + ") is readable", false, "git show failed"); return; }
  const errs = [], srvErrs = [];
  const GUESTS = [{ id: G1, name: "Darnell King" }, { id: G2, name: "Luna Sweets", muted: true }];
  // each run its own world, started 42.5 minutes ago at that moment, so both runs read "43 min ago" and their own room's count
  async function run(vp, text, wideOut, geoOut) {   // PID 2026-12-20: geoOut, the host's Share, Tools and chat boxes. BEFORE no fourth argument
    const W = world(42.5), srv = await serve(W), base = "http://127.0.0.1:" + srv.address().port;
    const ctx = await browser.newContext({ viewport: vp, isMobile: true, hasTouch: true, deviceScaleFactor: 1 });
    await ctx.addInitScript(initScript);
    await ctx.route("**/scripts/bf-live.js", r => r.fulfill({ status: 200, contentType: "text/javascript", body: text }));
    // the watching count and the clock set again just before each shot: the room's own count (0) may arrive at any moment in either run
    const out = {}, snap = async (page, k) => { await sleep(900);
      // and the text caret hidden in both runs (it blinks on its own clock)
      // NAMED (Dec 19 2026, LX): LX's Share button (bottom row, left of Tools) hidden in the shots, so the rest of the host's screen is still compared pixel for pixel. BEFORE nothing hidden
      // PIFX 2026-12-21 (Part G, spec-06): the host's top bar (the LIVE pill's row before, the new top bar now) hidden in both runs too, so the
      // rest of each screen is still compared pixel for pixel; checkLiveTopBar proves the bar. BEFORE the bar was in the shots
      await page.evaluate(() => { const tb = document.querySelector("#bflv .bflv-bar"); if (tb) tb.style.visibility = "hidden"; });
      await page.evaluate(() => { const c = document.getElementById("bflvClock"); if (c) c.textContent = "42:18"; const xs = document.querySelector(".bflv-xsw"); if (xs) xs.style.visibility = "hidden";
        if (!document.getElementById("ldvNoCaret")) { const s = document.createElement("style"); s.id = "ldvNoCaret"; s.textContent = "*{caret-color:transparent !important}"; document.head.appendChild(s); } });
      // a settled screen: two shots 250 ms apart the same (a transition still running under load is waited out), at most 10 tries
      await sleep(120); let s0 = await page.screenshot();
      for (let i = 0; i < 10; i++) { await sleep(250); const s1 = await page.screenshot(); if (s1.equals(s0)) break; s0 = s1; }
      out["box:" + k] = await page.evaluate(() => { const e = document.getElementById("bflvCbox"); if (!e) return null; const r = e.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; });   // FT 2026-12-30. BEFORE: not measured
      out[k] = s0; };
    try {
      const h = await ctx.newPage(); h.on("pageerror", e => errs.push(String(e.message || e).split("\n")[0]));
      await h.goto(base + "/stage.html?v=phone&as=" + HOST, { waitUntil: "load" });
      await h.evaluate(() => window.BFLive.open()); await h.waitForSelector(".bflv-row, .bflv-tile", { timeout: 15000 }) /* NAMED (Dec 19 2026, LX): the page before LDV has rows, the page now the LIVE grid's tiles. BEFORE ".bflv-row" */; await snap(h, "now");
      await h.click("[data-lv=golive]"); await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 20000 }); await snap(h, "golive");
      await h.evaluate(() => document.querySelector('[data-lv="start"]').click()); await h.waitForSelector("#bflvClock", { timeout: 20000 });
      await h.evaluate(() => { const S = window.BFLive.state(); clearInterval(S.clock); document.getElementById("bflvClock").textContent = "42:18"; });
      await h.waitForFunction(() => { const b = document.getElementById("bflvCbar"); return b && !b.hidden; }, null, { timeout: 15000 }).catch(() => {});
      await snap(h, "host");
      // PID 2026-12-20: the boxes of Share your Live, Tools and the chat (the comments and the comment bar), on the host's live screen. BEFORE not measured
      if (geoOut) geoOut.push(await h.evaluate(() => { const bx = el => { if (!el) return null; const q = el.getBoundingClientRect(); return q.width > 0 && q.height > 0 ? [q.left, q.top, q.right, q.bottom] : null; };
        return { share: bx(document.querySelector(".bflv-xsw")), tools: bx(document.querySelector(".bflv-tbtn")), vw: innerWidth, vh: innerHeight,
          chat: [].slice.call(document.querySelectorAll(".bflv-cmts, #bflvCbar")).map(bx).filter(Boolean) }; }));
      await h.evaluate(g => { const G = window.BFLive.gState(); G.snap = Object.assign({}, G.snap, { layout: "boxes", on: g, host: { name: "Earth Rose" } }); }, GUESTS); await snap(h, "host-boxes");
      await h.evaluate(() => { window.BFLive.gState().snap.layout = "grid"; }); await snap(h, "host-grid");
      await h.evaluate(() => window.BFLive.gSheet("requests")); await h.waitForSelector(".bflv-gsheet .bflv-glay", { timeout: 10000 }); await snap(h, "guests-sheet");
      const v = await ctx.newPage(); v.on("pageerror", e => errs.push(String(e.message || e).split("\n")[0]));
      await v.goto(base + "/stage.html?v=phone&as=" + V4, { waitUntil: "load" });
      await v.evaluate(id => window.BFLive.watch(id), S1); await v.waitForSelector(".bflv-hpill", { timeout: 15000 });
      await v.waitForFunction(() => { const b = document.getElementById("bflvCbox"); return b && !b.hidden; }, null, { timeout: 15000 }).catch(() => {});
      await v.evaluate(() => window.BFLive.prodShow({ id: "00000000-0000-4000-8000-000000000900", title: "Hand-thrown mug", price_bfc: 24, photo: null, seller: { id: "00000000-0000-4000-8000-000000000001" } }));
      await snap(v, "viewer");
      // an upright stream playing (a phone host's): the same screen before LDV and now
      await v.evaluate(FEEDV, [720, 1280]); await snap(v, "viewer-upright");
      // a wide stream (a desktop host's), on the page now only: fitted to the width, centred, whole
      if (wideOut) { await v.evaluate(FEEDV, [1280, 720]); await sleep(400);
        wideOut.push(await v.evaluate(() => { const s = document.getElementById("bflvVideo").parentNode.getBoundingClientRect(), r = document.getElementById("bflv").getBoundingClientRect(); return [vw(r.width), vw(r.height), vw(s.top - r.top), vw(s.height), vw(s.width)]; function vw(x) { return Math.round(x); } })); }
    } finally {
      await ctx.close().catch(() => {}); srv.close(); W.errors.forEach(e => srvErrs.push(e));
      W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); r.clients.forEach(c => { try { if (c.close) c.close(); } catch (e) { /* gone */ } }); });
    }
    return out;
  }
  { const R = [12, 712, 232, 44], at = (x0, y0, x1, y1) => ({ n: 9, box: [x0, y0, x1, y1] });
    check("B8. the mask is the curved end of the comment box alone: the nine pixels FIX2 recorded pass; one pixel to the left, above or outside the box, or a box moved by 1 px, still fails",
      onlyInEnd(at(239, 722, 241, 745), R, R.slice()) && !onlyInEnd(at(237, 722, 241, 745), R, R) && !onlyInEnd(at(239, 711, 241, 745), R, R) && !onlyInEnd(at(239, 722, 245, 745), R, R) && !onlyInEnd(at(239, 722, 241, 745), R, [13, 712, 232, 44]) && !onlyInEnd([360, 780, 390, 844], R, R)); }   // FT 2026-12-30
  try {
    const now = FILES[LIVE];
    const WIDTHS = (process.env.DESK_B_WIDTHS || "360,390,430").split(",").map(Number);
    for (const vp of [{ width: 360, height: 780 }, { width: 390, height: 844 }, { width: 430, height: 932 }].filter(v => WIDTHS.indexOf(v.width) !== -1)) {
      const wide = [], geo = [], a = await run(vp, old), b = await run(vp, now, wide, geo), keys = ["now", "golive", "host", "host-boxes", "host-grid", "guests-sheet", "viewer", "viewer-upright"];
      // NAMED (Dec 19 2026, LX): Live now (the LIVE grid) and Go live (the cover and the 32-character title) change by design and are left out; both must
      // still be there and differ. BEFORE every key had to be identical
      const LX_CHANGED = ["now", "golive"], lxOk = LX_CHANGED.every(k => a[k] && b[k] && !a[k].equals(b[k]));
      const diff0 = keys.filter(k => LX_CHANGED.indexOf(k) === -1 && (!a[k] || !b[k] || !a[k].equals(b[k]))).concat(lxOk ? [] : ["lx-not-changed"]), diff = [];
      for (const k of diff0) { const d = /^viewer/.test(k) && a[k] && b[k] ? await pdiff(a[k], b[k]) : null; if (onlyInEnd(d, a["box:" + k], b["box:" + k])) console.log("    note  " + vp.width + " " + k + ": " + d.n + " pixels of the comment box's curved end differ (masked)"); else diff.push(k); }   // FT 2026-12-30. BEFORE: diff was diff0
      if (SHOTS && diff.length) { fs.mkdirSync(SHOTS, { recursive: true }); diff.forEach(k => { if (a[k]) fs.writeFileSync(path.join(SHOTS, "b" + vp.width + "-" + k + "-before.png"), a[k]); if (b[k]) fs.writeFileSync(path.join(SHOTS, "b" + vp.width + "-" + k + "-now.png"), b[k]); }); }
      check("B" + (vp.width === 360 ? 1 : vp.width === 390 ? 2 : 3) + ". " + vp.width + " wide: Live now, Go live, the host's live (alone, Boxes and Grid with guests), the Guests sheet, the viewer with a pinned product and the viewer of a playing upright stream are pixel-identical before LDV and now",
        diff.length === 0 && keys.every(k => a[k] && a[k].length > 1000), J(await Promise.all(diff.map(async k => [k, a[k] && b[k] ? await pdiff(a[k], b[k]) : "missing"]))));
      const w = wide[0];
      // PID 2026-12-20: on a phone Share your Live sits directly above Tools on the right, never over the chat. BEFORE: left of Tools on the bottom row
      const g = geo[0], over = (x, y) => x[0] < y[2] && y[0] < x[2] && x[1] < y[3] && y[1] < x[3];
      const sx = g && g.share, tx = g && g.tools;
      check("B6. " + vp.width + " wide: Share your Live is directly above Tools (the same centre, its bottom 0 to 16 px above Tools), inside the screen and over no part of the chat",
        !!sx && !!tx && Math.abs((sx[0] + sx[2]) / 2 - (tx[0] + tx[2]) / 2) <= 1 && sx[3] <= tx[1] + 0.5 && tx[1] - sx[3] <= 16 && sx[2] <= g.vw && sx[1] >= 0 &&
        g.chat.length > 0 && g.chat.every(c => !over(sx, c)), J(g));
      check("B4. " + vp.width + " wide: a phone viewer of a wide (desktop host's) stream sees it whole, fitted to the width and centred",
        !!w && w[4] === w[0] && Math.abs(w[3] - Math.round(w[0] * 9 / 16)) <= 1 && Math.abs(w[2] - Math.round((w[1] - w[3]) / 2)) <= 1, J(wide));
    }
  } catch (e) {
    check("B. the phone run completes", false, String(e && e.stack || e).slice(0, 500));
  } finally {
    check("B5. no page error and no server error on the phone pages", errs.length === 0 && srvErrs.length === 0, J([errs.slice(0, 5), srvErrs.slice(0, 3)]));
  }
}

(async function main() {
  if (ONLY.indexOf("S") !== -1) await serverChecks();
  if (ONLY.indexOf("D") !== -1 || ONLY.indexOf("B") !== -1) {
    const browser = await launch();
    if (!browser) { check("D0. Chromium starts (PW_CHROMIUM_EXE)", false, "no browser"); T.finish(); return; }
    try {
      if (ONLY.indexOf("D") !== -1) await deskChecks(browser);
      if (ONLY.indexOf("B") !== -1) await phoneChecks(browser);
    } finally { await browser.close().catch(() => {}); }
  }
  T.finish();
})().catch(e => { check("the check runs to the end", false, String(e && e.stack || e)); T.finish(); });
