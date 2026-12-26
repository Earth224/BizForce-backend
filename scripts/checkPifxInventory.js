"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkPifxInventory.js — PIFX 2026-12-21: THE GUARD. BEFORE: none.
   Records, in headless Chromium, every control and visible field (buttons, switches, sliders, inputs, tabs, links, detail rows,
   sheet actions) by role, label and id on every page and panel the PIFX brief touches:
     id-owner*       bizforce-id.html as the owner (each signature tab, the full-size viewer)
     id-visitor*     the ID viewer a visitor opens from the profile, and the compatibility screen
     profile-owner*  profile.html as the owner, the Edit profile sheet, More design options and each of its tabs
     profile-visitor profile.html as a visitor (the support box)
     live-host*      the phone Live screen as the host (the top bar, Guests, Tools, Pin product, the end card)
     live-viewer     the phone Live screen as a viewer
     post-rail       a post's right-hand column in full-screen view
   PIFX_RECORD=before writes scripts/pifx-inventory-before.json (committed before the build). Otherwise it records again and
   FAILS if any control of the before file is missing, except the brief's six intended removals (ALLOWED below), and the
   replaced ones must have their equivalents. PIFX_AFTER_OUT=<file> also writes the after list. MUTATE=<name> or all.
   Every request is answered here (the frontend's files, a fake API, the real lib/live.js, lib/liveRoom.js and
   lib/liveGuests.js over the in-memory database); any other host is refused.
   ═══════════════════════════════════════════════════════════════════════════ */
const http = require("http"), fs = require("fs"), path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const PAGE_ID = "bizforce-id.html", PROFILE = "profile.html", IDJS = "scripts/bf-bizforce-id.js", LIVEJS = "scripts/bf-live.js", SUPJS = "scripts/bf-support.js",
  SHEET = "scripts/bf-profile-sheet.js", EDITOR = "scripts/bf-profile-editor.js", FEEDJS = "scripts/bf-feed.js";
const MUTATIONS = {
  "verify-dropped": [[PAGE_ID, "<input id=\"idcVerify\"", "<input hidden id=\"idcVerify\""]],
  "flip-dropped": [[PAGE_ID, "<button type=\"button\" id=\"idcFlip\">", "<button hidden type=\"button\" id=\"idcFlip\">"]],
  "compat-dropped": [[IDJS, "      if (data.compat_open) {", "      if (false) {"]],
  "headline-dropped": [[SUPJS, "{ id: \"supHeadline\", type: \"text\"", "{ id: \"supHeadline\", hidden: \"hidden\", type: \"text\""]],
  "guests-tab-dropped": [[LIVEJS, "data-lv=\"g-tab-' + k + '\"", "hidden data-lv=\"g-tab-' + k + '\""]]
};
const T = H.setup(__filename, MUTATIONS, [PAGE_ID, PROFILE, IDJS, LIVEJS, SUPJS, SHEET, EDITOR, FEEDJS]);
const { FILES, check, finish, J, libRequire } = T;
const R = libRequire("./lib/liveRoom"), G = libRequire("./lib/liveGuests"), L = libRequire("./lib/live");
const FE = H.FRONTEND;
const BEFORE_FILE = path.join(__dirname, "pifx-inventory-before.json");
const RECORD = process.env.PIFX_RECORD === "before";

const u = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const ME = u(1), OTHER = u(2), V4 = u(14), S1 = u(500);
const NAMES = { [ME]: "Earth Rose", [OTHER]: "Lee Ceramics", [V4]: "Sam Ortiz" };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const API_HOST = "dynamic-prosperity-production-5382.up.railway.app";   // the pages' API_URL; answered here, never reached
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS" };
const outside = [];

/* ── the six intended removals of the brief (Part 0.4 a to f) ── */
const ALLOWED = [
  /* PIFX 2026-12-21 (after the first compare): (a) covers the box on every scene of the profile page (the ID viewer scenes open there too); (b) covers the
     whole "id-owner/draw" scene, which is the Draw yours mode itself and cannot be opened any more; (f) covers the visitor's old
     support links and BizCash form (in every scene of the visitor's profile page), replaced by the bag. BEFORE: (a) owner scenes only, (b) the tab and its pane, (f) owner only */
  ["a", "the profile page's Shareable Card box", c => /^(profile-|id-visitor)/.test(c.scene) && c.sec === "sec-card"],
  ["b", "the ID signature Draw yours mode", c => /^id-owner/.test(c.scene) && (c.id === "idcTabDraw" || c.sec === "idcPaneDraw" || c.scene === "id-owner/draw")],
  ["c", "the Show my handwritten signature to others switch", c => /^id-owner/.test(c.scene) && c.id === "idcSigPublic"],
  ["d", "dragging the signature on the ID (Reset position)", c => /^id-owner/.test(c.scene) && c.id === "idcResetPos"],
  ["e", "the old Live top pills (LIVE timer, Guests, End live)", c => /^live-host/.test(c.scene) && (c.sec === "bflvLpill" || c.id === "bflvGpill" || c.lv === "g-sheet" || c.lv === "endlive")],
  ["f", "the old outlined support-link inputs and plain purple buttons", c => (/^profile-owner/.test(c.scene) && (c.sec === "supportSettings" || c.sec === "supportOwnLink")) ||
    (/^(profile|id)-visitor/.test(c.scene) && c.sec === "supportPublic")]
];
/* PIFX 2026-12-21: a control the brief changes but keeps counts as present when its stand-in is in the same scene: one with the
   same id (a new label from the spec), or the named stand-in below. BEFORE: a changed label counted as a missing control */
const KEPT = [
  /* POL 2026-12-25: Edit profile's Top choice: the pill reads "Banner". BEFORE: "Show banner" */
  ["pol", "the Banner pill, was Show banner", c => /^profile-owner\/edit/.test(c.scene) && c.role === "button" && c.label === "Show banner", c => c.role === "button" && c.label === "Banner"],
  ["B.2", "Adjust shows only with an ID photo (no default photo now); without one the card offers ADD PHOTO", c => c.id === "idcAdjust", c => c.id === "idcAdjust" || /add photo/i.test(c.label)],
  ["E", "the panel's Close is now Cancel, at the top", c => c.sec === "pdEditor" && c.label === "Close", c => c.sec === "pdEditor" && c.id === "pdeCancel"],
  ["E", "each section's Show tick is now a switch, same label", c => c.sec === "pdEditor" && c.role === "checkbox" && /^Show /.test(c.label), (c, g) => c.sec === "pdEditor" && c.role === "switch" && c.label === g.label]
];
const keptBy = (g, all) => {
  if (g.id && !/~/.test(g.id) && all.some(c => c.scene === g.scene && c.id === g.id && c.role === g.role)) return ["same id", "the same control, relabelled"];
  if (!g.id && all.some(c => c.scene === g.scene && c.id && c.role === g.role && c.label === g.label && c.sec === g.sec)) return ["given an id", "the same control, now with an id"];
  const k = KEPT.find(x => x[2](g) && all.some(c => c.scene === g.scene && x[3](c, g)));
  return k ? [k[0], k[1]] : null;
};
/* what must stand in for a replaced control after the build */
const EQUIVALENTS = [
  ["e", "live-host", "Guests", c => /guests/i.test(c.label)],
  ["e", "live-host", "End", c => /^end/i.test(c.label) || /end live/i.test(c.label)],
  ["f", "profile-owner", "Copy", c => /^copy/i.test(c.label)],
  ["f", "profile-owner", "Share", c => /^share/i.test(c.label)],
  ["f", "profile-owner", "Add a payment link", c => /add a payment link/i.test(c.label)],
  ["f", "profile-owner", "the headline", c => c.id === "supHeadline"],
  ["f", "profile-owner", "Save", c => /^save/i.test(c.label) && /^support/i.test(c.sec || "")],
  ["f", "profile-visitor", "the donation bag", c => /^support /i.test(c.label) && c.sec === "supportPublic"],   // PIFX 2026-12-21. BEFORE: none
  ["f", "profile-visitor/bag", "BizCash and USD in the bag's sheet", c => /^bizcash$/i.test(c.label) && c.role === "tab"],
  ["d", "id-owner", "Size", c => c.id === "idcSize"],
  ["d", "id-owner", "Angle", c => c.id === "idcAngle"]
];

/* ── the in-page recorder ── */
const RECORDER = function (scene) {
  const SEL = "button,a[href],input,select,textarea,summary,[role=button],[role=switch],[role=tab],[role=slider],[role=checkbox],[role=radio],[role=link],[role=menuitem],[role=option],[data-lv],[contenteditable=true],.bfid-label";
  const vis = e => { if (e.closest("[hidden]") || e.closest("[aria-hidden=true]") && !e.matches("input")) return false; const cs = getComputedStyle(e); if (cs.visibility === "hidden" || cs.display === "none") return false;
    const r = e.getBoundingClientRect(); if (e.matches("input[type=radio],input[type=checkbox],input[type=file]")) { const l = e.closest("label") || (e.id && document.querySelector("label[for='" + e.id + "']")); return !!l || r.width > 0; } return r.width > 0 && r.height > 0; };
  const roleOf = e => e.getAttribute("role") || (e.matches(".bfid-label") ? "detail" : e.tagName === "A" ? "link" : e.tagName === "SELECT" ? "combobox" : e.tagName === "TEXTAREA" ? "textbox" :
    e.tagName === "INPUT" ? ({ range: "slider", checkbox: "checkbox", radio: "radio", button: "button", submit: "button", file: "file", color: "color" }[e.type] || "textbox") : e.tagName === "SUMMARY" ? "button" : "button");
  const txt = s => String(s || "").replace(/\s+/g, " ").trim().slice(0, 70);
  const labelOf = e => { const a = e.getAttribute("aria-label"); if (a) return txt(a); const lb = e.getAttribute("aria-labelledby"); if (lb) { const t = lb.split(/\s+/).map(i => (document.getElementById(i) || {}).textContent || "").join(" "); if (txt(t)) return txt(t); }
    if (e.id) { const l = document.querySelector("label[for='" + e.id + "']"); if (l && txt(l.textContent)) return txt(l.textContent); }
    if (e.matches("input,select,textarea")) { const l = e.closest("label"); if (l && txt(l.textContent)) return txt(l.textContent); return txt(e.getAttribute("placeholder") || e.getAttribute("title") || e.name || ""); }
    return txt(e.textContent) || txt(e.getAttribute("title") || (e.querySelector("img[alt]") || {}).alt || ""); };
  const secOf = e => { const s = e.closest("[id^=sec-],#supportSettings,#supportOwnLink,#supportPublic,#idcPaneDraw,#idcPaneUpload,#idcPaneType,#bflvLpill,#pdEditor,.pfsh,#bfidViewer,.bfid-overlay"); return s ? (s.id || s.className.split(" ")[0]) : ""; };
  const out = [], seen = new Set();
  document.querySelectorAll(SEL).forEach(e => {
    if (!vis(e)) return;
    const c = { scene, role: roleOf(e), label: labelOf(e).replace(/\d/g, "#"), id: (e.id || "").replace(/^sup[a-z0-9]{5,}([A-Z]?)$/, "sup~$1"), lv: e.getAttribute("data-lv") || "", sec: secOf(e) };
    const k = [c.scene, c.role, c.label, c.id, c.lv].join("|");
    if (!seen.has(k)) { seen.add(k); out.push(c); }
  });
  return out;
};
const keyOf = c => [c.scene, c.role, c.label, c.id, c.lv].join("|");

/* ── the world: the profile, the support settings, the ID, the live room ── */
function world() {
  const T0 = new Date(Date.now() - 12 * 60000).toISOString();
  const people = [ME, OTHER, V4];
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: ["rose", "lee", "sam"][i], display_name: NAMES[id], avatar_url: null })),
    profiles: [], follows: [], member_blocks: [], member_mutes: [], moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [{ id: S1, host_id: OTHER, title: "Glazing night", audience: "public", state: "live", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0, next_seq: 10, last_seq: null,
      ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null, guest_layout: "boxes" }],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: [], live_guests: [], live_guest_failures: []
  });
  db.client.rpc = async name => name === "live_usage_add" ? { data: [{ class_a: 0, class_b: 0 }], error: null } : { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  const W = { db, errors: [] };
  W.hub = G.attach(R.newHub({ timers: true }));
  W.deps = { sb: db.client, env: { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "a", R2_ACCESS_KEY_ID: "b", R2_SECRET_ACCESS_KEY: "c", R2_LIVE_BUCKET: "d" },
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false,
    alerts: { raise: async () => ({ sent: true }) }, fetch: async () => ({ status: 500, json: async () => ({}) }) };
  W.deps.room = R.hooks(W.deps, W.hub);
  return W;
}
const CARD = { colour: "bizforce", imagery: "none", finish: "holo", show: { business: true, title: true, city: true, since: true, sun: true }, business: "Earth Rose Studio", title: "Founder", city: "Chula Vista, CA",
  signature: "Earth Rose", font: "allison", ink: "silver", size: 1, angle: -4, business_button: true, compat: true, flourish: false };
function idAnswer(who, self) {
  return { member: true, holder_member: true, self, signed_in: true, id_number: "BF-7K2M-Q9XD", issued_at: "2026-12-20T00:00:00Z", card: JSON.parse(J(CARD)),
    holder: { name: NAMES[who], handle: who === ME ? "rose" : "lee", photo: null, banner: null, member_since: "2026-02-03T00:00:00Z" }, sun: "Pisces", business_card: { url: "/c/rose" }, compat_open: true };
}
const PROFILE_ROW = who => ({ user_id: who, display_name: NAMES[who], username: who === ME ? "rose" : "lee", bio: "Founder of a small studio.", avatar_url: null, banner_url: null, website: "https://bizforceai.net",
  profile_public: true, show_music: true, show_products: true, show_portfolio: true, show_videos: true, profile_design: null });
const SUPPORT_ME = { links: [{ provider: "cashapp", value: "$earthrose" }, { provider: "paypal", value: "earthrose" }], headline: "Help me build the studio", page_on: true, page_live: true, discoverable: false,
  support_url: "https://bizforceai.net/support/rose", providers: [{ provider: "paypal", label: "PayPal", example: "paypal.me/name" }, { provider: "cashapp", label: "Cash App", example: "$cashtag" },
    { provider: "stripe", label: "Stripe", example: "buy.stripe.com/..." }], max_links: 5 };
const POST = { id: u(900), author: { id: OTHER, name: "Lee Ceramics", username: "lee", avatar_url: null }, body: "New mugs out of the kiln today.", created_at: new Date(Date.now() - 3600e3).toISOString(),
  media: [], likes: 3, liked: false, comments: 1, saves: 0, saved: false, can_tip: true, tips: 0, kind: "post" };

const TYPES = { ".js": "text/javascript", ".css": "text/css", ".html": "text/html", ".png": "image/png", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".json": "application/json", ".webp": "image/webp", ".ico": "image/x-icon" };
const STAGE = (scripts, extra) => '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
  '<link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css"><style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;color:#e8e8ff;background:#070b18}</style></head><body>' +
  '<script>window.API_URL=location.origin;var q=new URLSearchParams(location.search);localStorage.setItem("bf_token",q.get("as"));localStorage.setItem("bf_user",JSON.stringify({id:q.get("as"),name:q.get("name")||"Earth Rose"}));</script>' +
  (extra || "") + scripts.map(s => '<script src="/' + s + '"></script>').join("") + "</body></html>";
function body(req) { return new Promise(ok => { const c = []; req.on("data", x => c.push(x)); req.on("end", () => ok(Buffer.concat(c))); }); }
function serve(W) {
  const ROUTES = [
    ["GET", /^\/api\/live$/, async who => L.liveNow(W.deps, who)],
    ["GET", /^\/api\/live\/ice$/, () => G.ice(W.deps, W.hub)],
    ["GET", /^\/api\/live\/gifts\/config$/, () => ({ status: 200, body: { enabled: false, tester: false } })],
    ["GET", /^\/api\/live\/([^/]+)\/guests$/, (who, m) => G.list(W.deps, W.hub, who, m[1])],
    ["POST", /^\/api\/live\/start$/, () => ({ status: 200, body: { id: S1, urls: { init: "/r2/init" }, next_from: 0 } })],
    ["GET", /^\/api\/live\/([^/]+)\/links$/, () => ({ status: 200, body: { urls: {}, next_from: 0 } })],
    ["GET", /^\/api\/live\/([^/]+)$/, async (who, m) => { const r = await L.status(W.deps, who, m[1]); if (r.status === 200 && r.body) r.body.watching = 12; return r; }],
    ["GET", /^\/api\/auth\/me$/, who => ({ status: 200, body: { user: { id: who, email: "rose@example.com", name: NAMES[who] }, access: { active: true, reason: "subscription", tier: "member", email_verified: true } } })],
    ["GET", /^\/api\/bfp\/profile\/me$/, who => ({ status: 200, body: { profile: PROFILE_ROW(who), design_photo_url: null, verified: null } })],
    ["GET", /^\/api\/bfp\/profile\/me\/stats$/, () => ({ status: 200, body: { sales: 1, bizcash: 1000 } })],
    ["GET", /^\/api\/bfp\/profile\/([0-9a-f-]{36})$/, (who, m) => ({ status: 200, body: { profile: PROFILE_ROW(m[1]), design_photo_url: null, verified: null,
      support_links: [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$leeceramics" }] } })],
    ["GET", /^\/api\/bfp\/profile\/([0-9a-f-]{36})\/stats$/, () => ({ status: 200, body: { sales: 4 } })],
    ["GET", /^\/api\/bfp\/(pproducts|pportfolio|videos|music)(\/public\/.*)?$/, (who, m) => ({ status: 200, body: { products: [], items: [], videos: [], tracks: [] } })],
    ["GET", /^\/api\/support\/me$/, () => ({ status: 200, body: JSON.parse(J(SUPPORT_ME)) })],
    /* PIFX 2026-12-21: the visitor's bag reads the member's support settings here. BEFORE: none */
    ["GET", /^\/api\/support\/of\/([0-9a-f-]{36})$/, (who, m) => ({ status: 200, body: { on: true, headline: "Help me fire the next kiln", accept_bizcash: true, name: NAMES[m[1]], username: "lee",
      links: [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$leeceramics" }, { provider: "zelle", label: "Zelle", url: null, handle: "lee@example.com", name: "Lee Ceramics" }] } })],
    ["GET", /^\/api\/(avatars|gifts\/recent)(\?.*)?$/, () => ({ status: 200, body: { people: {}, gifts: [], sounds: true } })],
    ["GET", /^\/api\/id\/me$/, () => ({ status: 200, body: idAnswer(ME, true) })],
    ["GET", /^\/api\/id\/of\/([0-9a-f-]{36})$/, (who, m) => ({ status: 200, body: idAnswer(m[1], m[1] === who) })],
    ["GET", /^\/api\/id\/signature\/me$/, () => ({ status: 404, body: { error: "none" } })],
    ["GET", /^\/api\/compat\/([0-9a-f-]{36})$/, () => ({ status: 200, body: { score: 78, parts: [], people: { you: { name: "Earth Rose", sun: null }, them: { name: "Lee Ceramics", sun: "Leo" } } } })],
    ["GET", /^\/api\/follows\/.*$/, () => ({ status: 200, body: { following: false, followers: 0, following_count: 0, people: [] } })],
    ["GET", /^\/api\/posts\/.*$/, () => ({ status: 200, body: { posts: [] } })],
    ["GET", /^\/api\/marketplace\/my-listings$/, () => ({ status: 200, body: { listings: [{ id: u(800), title: "Hand-thrown mug", price_bfc: 24, status: "active", photos: [] }] } })],
    ["GET", /^\/api\/wallet$/, () => ({ status: 200, body: { balance: 1000 } })],
    ["GET", /^\/api\/themes$/, () => ({ status: 200, body: { themes: [] } })],
    ["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: { ok: true, preferences: {} } })]
  ];
  return new Promise(ok => {
    const s = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://x"), p = url.pathname, who = String(req.headers.authorization || "").replace(/^Bearer /, "");
      try {
        if (p === "/__stage_live.html") { res.writeHead(200, { "Content-Type": "text/html" }); res.end(STAGE(["scripts/bf-live.js"], '<script>window.BFFeed={cosStars:""};</script>')); return; }
        if (p === "/__stage_post.html") { res.writeHead(200, { "Content-Type": "text/html" }); res.end(STAGE(["scripts/bf-feed.js"])); return; }
        if (p.startsWith("/r2/")) { await body(req); res.writeHead(200); res.end(); return; }
        if (/^\/api\/live\/[^/]+\/events$/.test(p)) {
          const r = await R.openEvents(W.deps, W.hub, who, p.split("/")[3], req.headers["last-event-id"] || url.searchParams.get("last_event_id"), req, res);
          if (r) { res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); }
          return;
        }
        if (req.method === "OPTIONS") { res.writeHead(204, CORS); res.end(); return; }
        if (p.startsWith("/api/")) {
          if (req.method !== "GET") await body(req);
          for (const [m, re, fn] of ROUTES) { const mm = req.method === m && re.exec(p); if (mm) { const r = await fn(who, mm); res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); return; } }
          res.writeHead(200, { "Content-Type": "application/json" }); res.end(req.method === "GET" ? "{}" : "{\"ok\":true}"); return;
        }
        const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html";
        if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain" }); res.end(FILES[rel]); return; }
        const f = path.join(FE, rel);
        if (!f.startsWith(path.normalize(FE)) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
        res.writeHead(200, { "Content-Type": TYPES[path.extname(f)] || "application/octet-stream" }); fs.createReadStream(f).pipe(res);
      } catch (e) { W.errors.push(String(e && e.stack || e).slice(0, 300)); try { res.writeHead(500); res.end("{}"); } catch (x) { /* sent */ } }
    });
    s.listen(0, "127.0.0.1", () => ok(s));
  });
}
function initScript() {
  navigator.mediaDevices.getUserMedia = async function (c) {
    const s = new MediaStream();
    if (c && c.video) { const cv = document.createElement("canvas"); cv.width = 720; cv.height = 1280; const g = cv.getContext("2d"); const d = () => { g.fillStyle = "#3A2A6B"; g.fillRect(0, 0, 720, 1280); }; d(); setInterval(d, 100); cv.captureStream(30).getVideoTracks().forEach(t => s.addTrack(t)); }
    if (c && c.audio) { const ac = new AudioContext(), o = ac.createOscillator(), g = ac.createGain(), dd = ac.createMediaStreamDestination(); g.gain.value = 0; o.connect(g); g.connect(dd); o.start(); s.addTrack(dd.stream.getAudioTracks()[0]); }
    return s;
  };
  try { Object.defineProperty(navigator, "share", { value: undefined, configurable: true }); } catch (e) { /* none */ }
}
async function launch() {
  let pw; try { pw = require("playwright"); } catch (e) { return null; }
  for (const exe of [process.env.PW_CHROMIUM_EXE, undefined]) {
    try { return await pw.chromium.launch({ headless: true, executablePath: exe, args: ["--autoplay-policy=no-user-gesture-required"] }); } catch (e) { /* the next */ }
  }
  return null;
}

(async function () {
  const browser = await launch();
  if (!browser) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const W = world(), srv = await serve(W), base = "http://127.0.0.1:" + srv.address().port, errs = [], ctxs = [], all = [], ran = [];
  async function open(who, file, vp, phone) {
    const ctx = await browser.newContext(Object.assign({ viewport: vp || { width: 390, height: 844 }, deviceScaleFactor: 1, serviceWorkers: "block" }, phone !== false ? { isMobile: true, hasTouch: true } : {})); ctxs.push(ctx);
    await ctx.addInitScript(initScript);
    await ctx.addInitScript(a => { try { localStorage.setItem("bf_token", a.who); localStorage.setItem("bf_user", JSON.stringify({ id: a.who, name: a.name })); } catch (e) { /* none */ } }, { who, name: NAMES[who] });
    ctx.setDefaultTimeout(15000);
    /* the pages' API host is answered by this server; every other outside host is refused and recorded */
    await ctx.route("**/*", async r => {
      let url; try { url = new URL(r.request().url()); } catch (e) { return r.abort(); }
      if (url.origin === base || url.protocol === "data:" || url.protocol === "blob:") return r.continue();
      if (url.hostname === API_HOST) {
        const resp = await r.fetch({ url: base + url.pathname + url.search }).catch(() => null);
        if (!resp) return r.abort();
        return r.fulfill({ response: resp, headers: Object.assign({}, resp.headers(), CORS) });
      }
      outside.push(url.hostname + url.pathname.slice(0, 40));
      return r.abort();
    });
    const page = await ctx.newPage();
    page.on("pageerror", e => errs.push(file + " " + String(e.message || e).split("\n")[0]));
    // a fresh context's first page can stall: up to 60 s, then once more
    await page.goto(base + "/" + file, { waitUntil: "load", timeout: 60000 }).catch(() => page.goto(base + "/" + file, { waitUntil: "load", timeout: 60000 }));
    return page;
  }
  const take = async (page, scene) => { await sleep(350);
    const got = await page.evaluate(RECORDER, scene); all.push(...got); ran.push([scene, got.length]);
    if (process.env.PIFX_DEBUG) console.log("DEBUG", scene, await page.evaluate(() => document.body.innerText.replace(/\s+/g, " ").slice(0, 260)));
    return got; };
  const step = async (name, fn) => { try { await fn(); } catch (e) { errs.push("scene " + name + ": " + String(e.message || e).split("\n")[0]); } };
  const esc = async page => { await page.keyboard.press("Escape"); await sleep(300); };
  const click = async (page, sel) => { await page.evaluate(s => { const e = document.querySelector(s); if (e) e.click(); return !!e; }, sel); await sleep(400); };
  const clickText = async (page, sel, re) => { await page.evaluate(a => { const r = new RegExp(a.re, "i"); const e = [...document.querySelectorAll(a.sel)].find(x => r.test(x.textContent.trim())); if (e) e.click(); }, { sel, re }); await sleep(400); };
  try {
    /* ── the ID page, the owner ── */
    await step("id-owner", async () => {
      const p = await open(ME, PAGE_ID + "?as=" + ME);
      await p.waitForSelector("#idcEditor:not([hidden])", { timeout: 20000 }).catch(async e => {
        if (process.env.PIFX_DEBUG) console.log("DEBUG id page", await p.evaluate(() => document.body.innerText.replace(/\s+/g, " ").slice(0, 300)));
        throw e; });
      await take(p, "id-owner");
      for (const [tab, scene] of [["idcTabDraw", "id-owner/draw"], ["idcTabUpload", "id-owner/upload"], ["idcTabType", "id-owner/type"]]) {
        if (await p.$("#" + tab)) { await click(p, "#" + tab); await take(p, scene); }
      }
      await click(p, "#idcFull"); await take(p, "id-owner/viewer"); await esc(p);
    });
    /* ── the profile, a visitor: the support box, the ID viewer, compatibility ── */
    await step("profile-visitor", async () => {
      const p = await open(ME, PROFILE + "?id=" + OTHER);
      /* PIFX 2026-12-21: wait for the storefront link and the bag (each drawn after a fetch) instead of trusting the sleep alone,
         which a loaded machine outran. BEFORE: the sleep only */
      for (const sel of ["a.pfs-store", "#supBagBtn"]) await p.waitForSelector(sel, { timeout: 15000 }).catch(() => null);
      await sleep(2500);
      await take(p, "profile-visitor");
      if (await p.$("#supBagBtn")) { await click(p, "#supBagBtn"); await sleep(500); await take(p, "profile-visitor/bag"); await esc(p); }   // PIFX 2026-12-21. BEFORE: none
      await click(p, ".bfid-chip"); await sleep(600); await take(p, "id-visitor/viewer");
      await click(p, "#bfidCompat"); await sleep(800); await take(p, "id-visitor/compat"); await esc(p); await esc(p);
    });
    /* ── the profile, the owner: the page, Edit profile, More design options and each tab ── */
    await step("profile-owner", async () => {
      const p = await open(ME, PROFILE);
      await sleep(2500);
      await take(p, "profile-owner");
      await click(p, "#pfsEdit"); if (!(await p.evaluate(() => window.BFProfileSheet && window.BFProfileSheet.isOpen()))) await click(p, "#editBtn");
      await sleep(600); await take(p, "profile-owner/edit");
      await click(p, "#pfshDesign"); await sleep(600);
      if (await p.evaluate(() => !document.querySelector("#pdEditor") || document.querySelector("#pdEditor").hidden)) await p.evaluate(() => window.BFProfileEditor && window.BFProfileEditor.open && window.BFProfileEditor.open());
      await sleep(600);
      for (const t of ["Theme", "Banner", "Photo", "Layout", "Sections", "Grid"]) { await clickText(p, "#pdEditor [role=tab], #pdEditor button", "^" + t); await take(p, "profile-owner/design/" + t.toLowerCase()); }
      await esc(p);
    });
    /* ── Live, the host (phone) ── */
    await step("live-host", async () => {
      const p = await open(ME, "__stage_live.html?as=" + ME);
      await p.evaluate(() => window.BFLive.goLive());
      await p.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 20000 });
      await take(p, "live-host/golive");
      await click(p, "[data-lv=start]");
      await p.waitForSelector("#bflvStage", { timeout: 20000 }); await sleep(1500);
      await take(p, "live-host");
      await click(p, "#bflvGpill, [data-lv=g-sheet], [data-lv=guests]"); await take(p, "live-host/guests"); await esc(p); await click(p, ".bflv-sheet [data-lv=close], [data-lv=sheetclose]");
      await click(p, ".bflv-tbtn button, [data-lv=tools]"); await take(p, "live-host/tools");
      await click(p, "[data-lv=product]"); await sleep(800); await take(p, "live-host/pin"); await esc(p);
    });
    /* ── Live, a viewer (phone) ── */
    await step("live-viewer", async () => {
      const p = await open(V4, "__stage_live.html?as=" + V4);
      await p.evaluate(id => window.BFLive.watch(id), S1);
      await p.waitForSelector(".bflv-hpill, .bflv-top", { timeout: 20000 }); await sleep(1200);
      await take(p, "live-viewer");
    });
    /* ── a post's right-hand column, full screen ── */
    await step("post-rail", async () => {
      const p = await open(ME, "__stage_post.html?as=" + ME);
      await p.evaluate(post => { const f = document.createElement("div"); f.className = "bfp-feed is-full"; document.body.appendChild(f); const el = window.BFFeed.postEl(post); if (el) f.appendChild(el); }, POST);
      await take(p, "post-rail");
    });
  } finally {
    for (const c of ctxs) await c.close().catch(() => {});
    await browser.close().catch(() => {});
    srv.close(); W.hub.rooms && W.hub.rooms.forEach && W.hub.rooms.forEach(r => { if (r.timer) clearInterval(r.timer); });
  }

  console.log("scenes:", J(ran));
  if (process.env.PIFX_DEBUG) console.log("ERRORS", J(errs.slice(0, 20)), J(W.errors.slice(0, 5)));
  if (outside.length) console.log("refused outside requests:", J([...new Set(outside)].slice(0, 20)));
  check("I0 every scene opened and recorded controls (no scene error)", errs.filter(e => /^scene /.test(e)).length === 0 && ran.length >= 12 && ran.every(r => r[1] > 0), J({ errs: errs.slice(0, 8), ran }));
  if (RECORD) {
    fs.writeFileSync(BEFORE_FILE, JSON.stringify({ recorded: new Date().toISOString().slice(0, 10), note: "PIFX 2026-12-21: the guard's before list (frontend b0181be)", controls: all }, null, 1) + "\n");
    console.log("WROTE", BEFORE_FILE, all.length, "controls");
    return finish();
  }
  if (process.env.PIFX_AFTER_OUT) fs.writeFileSync(process.env.PIFX_AFTER_OUT, JSON.stringify({ controls: all }, null, 1));
  let before = null; try { before = JSON.parse(fs.readFileSync(BEFORE_FILE, "utf8")).controls; } catch (e) { /* none */ }
  check("I1 the before list is there (scripts/pifx-inventory-before.json)", Array.isArray(before) && before.length > 100, before ? before.length : "missing");
  if (!before) return finish();
  const now = new Set(all.map(keyOf)), gone = before.filter(c => !now.has(keyOf(c)));
  const unexplained = gone.filter(c => !ALLOWED.some(a => a[2](c)) && !keptBy(c, all));
  const kept = {}; gone.forEach(c => { if (ALLOWED.some(a => a[2](c))) return; const k = keptBy(c, all); if (k) (kept[k[0]] = kept[k[0]] || []).push(c.label + " -> " + k[1]); });
  console.log("kept, changed by the brief:", J(kept));
  check("I2 nothing recorded before the build is missing, except the brief's six intended removals (a to f)", unexplained.length === 0, J(unexplained.slice(0, 12)) + (unexplained.length > 12 ? " ... " + unexplained.length : ""));
  const byLetter = {}; gone.forEach(c => { const a = ALLOWED.find(x => x[2](c)); if (a) (byLetter[a[0]] = byLetter[a[0]] || []).push(c.label || c.id); });
  console.log("intended removals:", J(byLetter));
  // only for a letter whose controls are gone: what replaced them must be there
  const missingEq = EQUIVALENTS.filter(e => byLetter[e[0]] && !all.some(c => c.scene.indexOf(e[1]) === 0 && e[3](c)));
  check("I3 each replaced control has its equivalent after the build (Guests and End on Live; Copy, Share, Add a payment link, the headline and Save in the support box; Size and Angle on the ID)",
    missingEq.length === 0, J(missingEq.map(e => e[0] + ": " + e[2])));
  finish();
})().catch(e => { check("the guard ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
