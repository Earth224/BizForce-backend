/* scripts/_pifxWorld.js — PIFX 2026-12-21: the PIFX checks' shared world, taken from scripts/checkPifxInventory.js (the guard): the
   in-memory database with the real live libraries, a local server for the frontend files and the API (W.extra routes answer first;
   W.calls records every API call with its body), a headless Chromium, and open(who, file, viewport, phone) signed in as "who".
   Nothing leaves the machine: the pages' API host is answered here and every other host is refused (outside lists them). */
"use strict";
const http = require("http"), fs = require("fs"), path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");
module.exports = function pifxWorld(T) {
  const { J, libRequire, FILES } = T;
  const R = libRequire("./lib/liveRoom"), G = libRequire("./lib/liveGuests"), L = libRequire("./lib/live");
  const FE = H.FRONTEND;
const u = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const ME = u(1), OTHER = u(2), V4 = u(14), S1 = u(500);
const NAMES = { [ME]: "Earth Rose", [OTHER]: "Lee Ceramics", [V4]: "Sam Ortiz" };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const API_HOST = "dynamic-prosperity-production-5382.up.railway.app";   // the pages' API_URL; answered here, never reached
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS" };
const outside = [];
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
/* SNH 2026-12-25: with W.jwt the member's token has the real three parts, so the phone profile knows its owner. BEFORE: none */
const tokenOf = who => "h." + Buffer.from(JSON.stringify({ id: who })).toString("base64") + ".s";
const whoOf = t => { const m = /^h\.([^.]+)\.s$/.exec(t); return m ? JSON.parse(Buffer.from(m[1], "base64").toString()).id : t; };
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
      const url = new URL(req.url, "http://x"), p = url.pathname, who = whoOf(String(req.headers.authorization || "").replace(/^Bearer /, ""));   // SNH 2026-12-25: + a token shaped like the real one (W.jwt). BEFORE: the bare id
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
          let bodyIn = null; if (req.method !== "GET") { const raw = await body(req); try { bodyIn = JSON.parse(String(raw) || "null"); } catch (e) { bodyIn = String(raw); } }
          (W.calls = W.calls || []).push({ m: req.method, p: p, q: req.url.slice(p.length), who: who, body: bodyIn });
          for (const [m, re, fn] of (W.extra || []).concat(ROUTES)) { const mm = req.method === m && re.exec(p); if (mm) { const r = await fn(who, mm, bodyIn, req.url); res.writeHead(r.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(r.body)); return; } }
          res.writeHead(200, { "Content-Type": "application/json" }); res.end(req.method === "GET" ? "{}" : "{\"ok\":true}"); return;
        }
        const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html";
        if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain" }); res.end(FILES[rel]); return; }
        const f = path.join(FE, rel);
        if (!f.startsWith(path.normalize(FE)) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
        res.writeHead(200, { "Content-Type": TYPES[path.extname(f)] || "application/octet-stream" }); fs.createReadStream(f).pipe(res);
      } catch (e) { W.errors.push(String(e && e.stack || e).slice(0, 300)); try { res.writeHead(500); res.end("{}"); } catch (x) { /* sent */ } }
    });
    s.keepAliveTimeout = 600000;   // SL 2026-12-26: a stalled machine reused a connection the server had already closed, so a request failed and the page went into its offline mode. BEFORE: Node's 5 s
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


  async function start() {
    const browser = await launch();
    if (!browser) return null;
    const W = world(), srv = await serve(W), base = "http://127.0.0.1:" + srv.address().port, errs = [], ctxs = [];
  async function open(who, file, vp, phone) {
    const ctx = await browser.newContext(Object.assign({ viewport: vp || { width: 390, height: 844 }, deviceScaleFactor: 1, serviceWorkers: "block", reducedMotion: W.still ? "reduce" : "no-preference" /* SNH 2026-12-25: W.still. BEFORE: always no-preference */ }, W.locale ? { locale: W.locale } : {} /* LANG 2026-12-26: W.locale, the phone's language. BEFORE: always the browser's own */, phone !== false ? { isMobile: true, hasTouch: true } : {})); ctxs.push(ctx);
    await ctx.addInitScript(initScript);
    await ctx.addInitScript(a => { try { localStorage.setItem("bf_token", a.token); Object.keys(a.store).forEach(k => localStorage.setItem(k, a.store[k])); localStorage.setItem("bf_user", JSON.stringify({ id: a.who, name: a.name })); } catch (e) { /* none */ } }, { who, name: NAMES[who], token: W.jwt ? tokenOf(who) : who, store: W.store || {} });   // SNH 2026-12-25: + W.store, more saved values. BEFORE: the token and the user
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
    // SNH 2026-12-25: W.quick: up to three tries of 15 s before those two. BEFORE: the two only
    // POL 2026-12-25: a fresh context is an app open, so the loading screen plays: the page is handed over once it is gone. BEFORE: handed over at load
    const gone = () => page.waitForFunction(() => !document.getElementById("bfOpening"), null, { timeout: 8000, polling: 100 }).catch(() => null);
    for (let i = 0; W.quick && i < 3; i++) if (await page.goto(base + "/" + file, { waitUntil: "load", timeout: 15000 }).then(() => true, () => false)) { await gone(); return page; }
    await page.goto(base + "/" + file, { waitUntil: "load", timeout: 60000 }).catch(() => page.goto(base + "/" + file, { waitUntil: "load", timeout: 60000 }));
    await gone();
    return page;
  }
    async function stop() { for (const c of ctxs) await c.close().catch(() => null); await browser.close().catch(() => null); srv.close(); }
    return { W, base, errs, open, stop, browser };
  }
  /* a library's routes, called as Express would: mini().app to mount them, mini().call(method, url, who, body) */
  function mini() {
    const routes = [], app = {};
    ["get", "post", "put", "delete"].forEach(m => { app[m] = (p, ...fns) => routes.push({ m: m.toUpperCase(), p, fn: fns[fns.length - 1] }); });
    async function call(m, url, who, body) {
      const [pp, qs] = String(url).split("?");
      for (const r of routes) {
        if (r.m !== m) continue;
        const keys = [], mm = new RegExp("^" + r.p.replace(/:([a-zA-Z_]+)/g, (x, k) => { keys.push(k); return "([^/]+)"; }) + "$").exec(pp);
        if (!mm) continue;
        const params = {}, query = {}; keys.forEach((k, i) => { params[k] = decodeURIComponent(mm[i + 1]); }); new URLSearchParams(qs || "").forEach((v, k) => { query[k] = v; });
        let status = 200, out = null;
        const res = { status(x) { status = x; return res; }, json(b) { out = b; return res; }, set() { return res; } };
        await r.fn({ params, query, body: body || {}, user: who ? { id: who } : null }, res);
        return { status, body: out };
      }
      return { status: 404, body: null };
    }
    return { app, call };
  }
  return { u, ME, OTHER, V4, S1, NAMES, sleep, API_HOST, CORS, outside, world, serve, initScript, launch, start, mini, PROFILE_ROW, R, G, L };
};
