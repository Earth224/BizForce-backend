"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkSignalLiftPages.js - SL 2026-12-26: Signal Lift on the pages, in headless Chromium over the in-memory world
   (scripts/_pifxWorld.js) and the real lib/signalLift.js. BEFORE: none.

     F  your own post: the gear, Reach and its ring, the Reach sheet and every way to close it, the toasts; nobody else's post
     G  where they sit: on phones and a desktop, over nothing else
     S  Settings: the switches, the chips, a free account, a save that fails, before migration 242
     K  the legal footer under the content on reset-password, verify-email and vitality on phones
     N  no page error, no other host

   No network, no model, no IndexNow, no platform. PART=F,G,S,K runs only those; MUTATE=<name> applies one mutation;
   SHOTS=<folder> also saves pictures there.
   ═════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness"), path = require("path");
const FD = "scripts/bf-feed.js", SL = "scripts/bf-signal-lift.js", ST = "settings.html", RP = "reset-password.html", VE = "verify-email.html", VI = "vitality.html";
const COL = "@media (max-width:760px){body{flex-direction:column}}";
const MUTATIONS = {
  "f-everyones-post": [[FD, `return p.mine === true && (!p.status || p.status === "published");`, `return !p.status || p.status === "published";`]],
  "f-pending-too": [[FD, `return p.mine === true && (!p.status || p.status === "published");`, `return p.mine === true;`]],
  "f-ring-empty": [[FD, `(LIFT_RING * (1 - part)).toFixed(1)`, `String(LIFT_RING)`]],
  "f-no-lifted-tag": [[FD, `(r.lifted === true ? ' <span class="bfsl-tag">LIFTED</span>' : "")`, `""`]],
  "f-no-filtered": [[FD, `if (f.total) h +=`, `if (false) h +=`]],
  "f-off-hidden": [[FD, `if (!r.master) h +=`, `if (false) h +=`]],
  "f-steps-all-done": [[FD, `'<li class="' + (ok ? "is-done" : "") + '">`, `'<li class="is-done">`]],
  "f-x-dead": [[FD, `el.querySelector(".bfcs-x").addEventListener("click", function () { close(); });`, ``]],
  "f-dim-dead": [[FD, `dim.addEventListener("click", function () { close(); });`, ``]],
  "f-escape-dead": [[FD, `if (e.key === "Escape" || e.key === "Esc") {`, `if (false) {`]],
  "f-toast-stays": [[FD, `setTimeout(function () { t.classList.remove("is-on"); setTimeout(`, `setTimeout(function () { return; setTimeout(`]],
  "f-notice-unread": [[FD, `call("PUT", "/api/notifications/" + encodeURIComponent(x.id) + "/read")`, `Promise.resolve()`]],
  "f-old-notice": [[FD, `return v.read !== true && (v.type`, `return (v.type`]],
  "f-no-own-tap": [[FD, `if (on) liftOwnTap(id, kind);`, ``]],
  "g-gear-on-rail": [[FD, `    "@media (max-height:760px){.bfp-feed.is-full .bfsl-gear{right:80px}}",\n`, ``]],
  "g-gear-on-menu": [[FD, `.bfsl-gear{position:absolute;top:14px;right:62px;`, `.bfsl-gear{position:absolute;top:14px;right:14px;`]],
  "g-name-under-gear": [[FD, `    ".bfp-feed:not(.is-full) .bfp-post.has-lift .bfp-who{padding-right:48px}",\n`, ``]],
  "g-gear-oval": [[FD, `height:40px;min-width:40px;min-height:40px;`, `height:40px;`]],
  "g-small-tap": [[FD, `    ".bfsl-gear::before{content:\\"\\";position:absolute;inset:-3px}",\n`, ``]],
  "s-switch-tall": [[SL, `height:30px;min-height:30px;margin:0;padding:0;`, `height:30px;margin:0;padding:0;`]],
  "s-switch-tap": [[SL, `    ".sl-sw::before{content:\\"\\";position:absolute;inset:-7px 0}",\n`, ``]],
  "s-free-can": [[SL, `state.paid === true && state.ready === true, open`, `state.ready === true, open`]],
  "s-subs-open": [[SL, `b.disabled = busy || (k === "master" ? !can : !open);`, `b.disabled = busy || !can;`]],
  "s-old-read-wins": [[SL, `      if (mine !== reads) return;\n`, ``]],
  "s-not-put-back": [[SL, `state = was; draw(); say((typeof`, `draw(); say((typeof`]],
  "s-chip-for-all": [[SL, `var on = state.connected && state.connected[p[0]] === true,`, `var on = true,`]],
  "s-no-hash": [[SL, `  byHash();\n})();`, `})();`]],
  "s-no-toast": [[SL, `if (r.d.lifted > 0) toast(`, `if (false) toast(`]],
  "s-says-bing": [[SL, `(r.d.told > 0 ? " and Bing has been told." : ".")`, `" and Bing has been told."`]],
  "k-reset": [[RP, COL, ``]], "k-verify": [[VE, COL, ``]], "k-vitality": [[VI, COL, ``]]
};
const T = H.setup(__filename, MUTATIONS, [FD, SL, ST, RP, VE, VI]);
const { finish, J, MUTATE, FILES, libRequire } = T;
/* a mutated run stops at its first failure (the check that caught it) */
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T);
const { ME, OTHER, NAMES, u, sleep } = P;
const LIFT = libRequire("./lib/signalLift");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["F", "G", "S", "K"];
const until = async (fn, ms) => { for (let i = 0; i < (ms || 20000) / 100; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(100); } return false; };
const MINE = u(901), THEIRS = u(902), WAITING = u(903), HOUR = 3600e3, DAY = 24 * HOUR;
const shown = (id, o) => Object.assign({ id, kind: "text", intent: "share", status: "published", mine: true, body: "Glazing night: the new mug collection is out.", author: { id: ME, name: NAMES[ME], username: "rose", link: "/@rose" }, photos: [],
  like_count: 12, comment_count: 3, save_count: 2, share_count: 1, liked: false, saved: false, published_at: new Date(Date.now() - HOUR).toISOString() }, o || {});
FILES["__feed.html"] = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css">' +
  '<style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;background:#070b18;color:#e8e8ff}#w{max-width:640px;margin:0 auto}</style></head><body><div id="w"><div class="bfp-feed" id="feed"></div></div>' +
  '<script>window.API_URL=location.origin;</script><script src="/scripts/bf-safety.js"></script><script src="/scripts/bf-feed.js"></script></body></html>';

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.jwt = true; W.W.quick = true; W.W.store = {};
  const t = W.W.db.t, client = W.W.db.client;
  let tier = "member", pending = false, putFails = false, slowRead = false;
  /* 35 people of long standing; no two share an address */
  const crowd = Array.from({ length: 35 }, (x, i) => u(100 + i));
  t.users.forEach((x, i) => { x.signup_ip = "10.9.0." + i; });
  crowd.forEach((id, i) => t.users.push({ id, email: "c" + i + "@example.com", role: "user", banned_at: null, created_at: "2026-01-01T00:00:00.000Z", signup_ip: "10.8.0." + i }));
  const world = o => {
    o = o || {};
    t.posts = [{ id: MINE, author_id: ME, kind: "text", body: "Glazing night: the new mug collection is out.", status: "published", audience: "public", search_visible: true, seo_title: null, seo_description: null, published_at: new Date(Date.now() - HOUR).toISOString(), created_at: new Date().toISOString() }];
    t.post_likes = crowd.slice(0, 12).map(id => ({ post_id: MINE, user_id: id })); t.post_saves = crowd.slice(0, o.saves === undefined ? 2 : o.saves).map(id => ({ post_id: MINE, user_id: id }));
    t.post_share_days = [{ post_id: MINE, user_id: crowd[0], day: "2026-12-25" }]; t.post_comments = [0, 1, 2].map(i => ({ id: u(700 + i), post_id: MINE, author_id: crowd[i], status: "published" }));
    crowd.forEach((id, i) => { t.users.find(x => x.id === id).created_at = i < (o.young || 0) ? new Date(Date.now() - DAY).toISOString() : "2026-01-01T00:00:00.000Z"; });
    t.signal_lift_settings = o.settings ? [Object.assign({ user_id: ME, master: true, web: true, shop: true, live: true, cross: false, cross_platforms: [] }, o.settings)] : [];
    t.post_lifts = o.lift ? [Object.assign({ post_id: MINE, user_id: ME, score: 101, crossed_at: new Date().toISOString(), lifted_at: new Date().toISOString(), unlifted_at: null, indexnow_at: new Date().toISOString(), crossposts: {} }, o.lift)] : [];
    t.notifications = o.notices || []; t.member_mastodon_connections = [];
    tier = o.tier || "member"; pending = !!o.pending; putFails = false;
  };
  const gone = () => { const e = { data: null, error: { code: "PGRST205", message: "Could not find the table" } }, b = new Proxy({}, { get: (x, k) => k === "then" ? (a, c) => Promise.resolve(e).then(a, c) : () => b }); return b; };
  const deps = { sb: { from: n => pending && /^(signal_lift_settings|post_lifts)$/.test(n) ? gone() : client.from(n) }, env: { ENABLE_SIGNAL_LIFT: "true" }, now: () => new Date().toISOString(), tierOf: async () => tier, isTest: async () => false, ownerPublic: async () => true,
    connections: async () => ({ bluesky: true, instagram: true }), authorOf: async id => ({ id, name: NAMES[id], username: "rose" }), membersPanel: () => ({ error: "For members." }), indexNow: null, log: { warn() {}, error() {} } };
  W.W.extra = [
    ["GET", /^\/api\/posts\/([0-9a-f-]{36})\/reach$/, (who, m) => LIFT.reach(deps, who, m[1])],
    ["POST", /^\/api\/posts\/([0-9a-f-]{36})\/(like|save)$/, () => ({ status: 200, body: { like_count: 13, save_count: 3 } })],
    ["GET", /^\/api\/signal-lift$/, async who => { const r = await LIFT.getSettings(deps, who); if (slowRead) await sleep(1500); return r; }],
    ["PUT", /^\/api\/signal-lift$/, (who, m, body) => putFails ? { status: 500, body: { error: "It could not be saved." } } : LIFT.putSettings(deps, who, body)],
    ["GET", /^\/api\/audience\/hint$/, () => ({ status: 200, body: { seen: true } })],
    ["GET", /^\/api\/notifications$/, () => ({ status: 200, body: { notifications: t.notifications } })],
    ["PUT", /^\/api\/notifications\/([^/]+)\/read$/, (who, m) => { t.notifications.filter(x => x.id === m[1]).forEach(x => { x.read = true; }); return { status: 200, body: { ok: true } }; }]
  ];
  const calls = (m, re) => (W.W.calls || []).filter(c => c.m === m && re.test(c.p)).length;
  const pages = [];
  const open = async (file, vp, phone) => { while (pages.length > 1) await pages.shift().context().close().catch(() => null); 
    /* a machine that stalls for ten seconds puts the page in its own offline mode (scripts/bf-offline.js), which locks every button until a reload: then it is opened again */
    for (let i = 0; ; i++) {
      const p = await W.open(ME, file, vp || { width: 390, height: 844 }, phone); await sleep(250);
      if (i > 4 || !(await p.evaluate(() => !!document.getElementById("bf-offline-banner")))) { pages.push(p); return p; }
      await p.context().close().catch(() => null);
    }
  };
  const shot = async (p, name) => { if (process.env.SHOTS) await p.screenshot({ path: path.join(process.env.SHOTS, name + ".png") }).catch(() => null); };
  const feed = async (list, vp, phone, full) => {
    const p = await open("__feed.html", vp, phone);
    await p.evaluate(a => { const f = document.getElementById("feed"); window.BFFeed.addStyle(); if (a.full) { document.body.appendChild(f); f.classList.add("is-full"); } a.list.forEach(x => f.appendChild(window.BFFeed.postEl(x))); }, { list, full: !!full });
    return p;
  };
  const text = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); return e ? e.innerText.replace(/\s+/g, " ").trim() : null; }, sel);
  /* what is drawn (width x height) and what a finger can hit (with the ::before around it) */
  const sizes = (p, sels) => p.evaluate(a => a.map(s => { const e = document.querySelector(s); if (!e) return s + " missing"; const b = e.getBoundingClientRect(), c = getComputedStyle(e), q = getComputedStyle(e, "::before"), on = q.content !== "none" && q.position === "absolute" && c.position !== "static"; const pad = k => on ? Math.max(0, -parseFloat(q[k]) || 0) : 0, bw = on ? parseFloat(c.borderTopWidth) * 2 : 0; return [Math.round(b.width), Math.round(b.height), Math.round(b.height - bw + pad("top") + pad("bottom")) >= 44]; }), sels);
  try {
    if (PARTS.includes("F")) await partF();
    if (PARTS.includes("G")) await partG();
    if (PARTS.includes("S")) await partS();
    if (PARTS.includes("K")) await partK();
    check("N1. the pages raised no script error", W.errs.length === 0 && W.W.errors.length === 0, J([W.errs.slice(0, 4), W.W.errors.slice(0, 2)]));
    check("N2. nothing asked another host", P.outside.every(h => /^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)), J([...new Set(P.outside)].slice(0, 5)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();

  async function partF() {
    world({ young: 2 });
    let p = await feed([shown(MINE), shown(THEIRS, { mine: false, author: { id: OTHER, name: "Lee Ceramics", username: "lee" } }), shown(WAITING, { status: "pending" })]);
    const has = await p.evaluate(() => Array.from(document.querySelectorAll(".bfp-post")).map(x => [x.querySelectorAll(".bfsl-gear").length, x.querySelectorAll(".bfsl-reach").length]));
    check("F1. the gear and Reach are on your own published post only: not a member's, not one waiting for review", J(has) === J([[1, 1], [0, 0], [0, 0]]), J(has));
    const gear = await p.evaluate(() => { const g = document.querySelector(".bfsl-gear"); return [g.getAttribute("href"), g.getAttribute("aria-label")]; });
    check("F2. the gear opens Signal Lift in Settings", J(gear) === J(["/settings.html#signal-lift", "Open Signal Lift settings"]), J(gear));
    // 12 likes, 2 saves, 1 share, 3 comments; the first two people are a day old: 10 + 0 + 0 + 3 = 13
    const ring = () => p.evaluate(() => Number(document.querySelector(".bfsl-ring").getAttribute("stroke-dashoffset")));
    check("F3. the ring is the real score of 100", await until(async () => Math.abs(await ring() - 69.1 * .87) < .2), await ring());
    check("F4. the score is read once while the post is on screen", calls("GET", /\/reach$/) === 1, calls("GET", /\/reach$/));
    await p.click(".bfsl-reach"); await until(async () => /of 100 to lift/.test(await text(p, "#bfslBody") || ""));
    let s = await text(p, "#bfslBody");
    check("F5. the sheet: momentum, the four filtered counts and the people", /MOMENTUM 13 of 100 to lift/i.test(s) && /10 real people/.test(s) && /10 Likes x1 0 Saves x4 0 Shares x5 1 Comments x3/.test(s), s);
    check("F6. what was filtered is said", /were filtered out and do not count\./.test(s) && /7 actions from linked or brand-new accounts/.test(s), s);
    check("F7. Signal Lift off: it says so, with the way in", /Signal Lift is off\. Posts that cross the line can be lifted to Google, Bing and your other platforms\. Turn it on to take your posts beyond the app\. Open Signal Lift/.test(s) && await p.evaluate(() => document.querySelector("#bfslBody .bfsl-go").getAttribute("href")) === "/settings.html#signal-lift", s);
    check("F8. the search preview is the post's own", /Search result preview/i.test(s) && /bizforceai\.net \u203a p/.test(s) && /Glazing night/.test(s), s);
    await shot(p, "sheet-off");
    const shut = () => until(async () => await p.evaluate(() => !document.querySelector(".bfcs") && !document.querySelector(".bfcs-dim")), 2500);
    await p.click(".bfcs-x", { timeout: 3000 }).catch(() => null); check("F9. X closes it, and it is gone", await shut());
    await p.click(".bfsl-reach"); await sleep(400); await p.mouse.click(195, 20); check("F10. a tap outside closes it", await shut());
    await p.click(".bfsl-reach"); await sleep(400); await p.keyboard.press("Escape"); check("F11. Escape closes it", await shut());
    await p.evaluate(() => { document.querySelector('.bfp-act[data-act="save"]').click(); });
    check("F12. your own save says it never counts", await until(async () => /^Your own saves never count toward Signal Lift\. Only other real people do\.$/.test(await text(p, ".bfsl-toast") || "")), await text(p, ".bfsl-toast"));

    world({ saves: 25, settings: { cross: true, cross_platforms: ["bluesky", "facebook", "tiktok"] }, lift: { crossposts: { bluesky: { state: "posted" }, facebook: { state: "waiting" }, tiktok: { state: "skipped", reason: "TikTok takes a video." } } },
      notices: [{ id: "n1", type: "signal_lift_lifted", title: "Your post was lifted.", message: "It now has its own public page, Bing has been told, and it is in Google's sitemap.", read: false }, { id: "n0", type: "signal_lift_qualifies", title: "Old", message: "old", read: true }] });
    p = await feed([shown(MINE)]);
    check("F13. a lifted post: the LIFTED tag and a full ring", await until(async () => await text(p, ".bfsl-reach") === "Reach LIFTED" && await ring() === 0), await text(p, ".bfsl-reach"));
    check("F14. the lifted toast, in the notice's words", await until(async () => await text(p, ".bfsl-toast.is-g") === "Your post was lifted. It now has its own public page, Bing has been told, and it is in Google's sitemap."), await text(p, ".bfsl-toast"));
    await shot(p, "toast-lifted");
    check("F15. the notice is marked read", await until(() => t.notifications[0].read === true, 3000));
    check("F16. the toast goes by itself", await until(async () => await p.evaluate(() => !document.querySelector(".bfsl-toast")), 7000));
    await p.click(".bfsl-reach"); await until(async () => /Where it went/i.test(await text(p, "#bfslBody") || "")); s = await text(p, "#bfslBody");
    const done = () => p.evaluate(() => Array.from(document.querySelectorAll(".bfsl-steps li")).map(x => x.classList.contains("is-done")));
    check("F17. where it went: page, Bing, the sitemap and each platform with its state", J(await done()) === J([true, true, true, true]) && s.indexOf("bizforceai.net/p/" + MINE) !== -1 && /Cross-posted TikTok: TikTok takes a video\. Facebook \(waiting for your approval\)\. Bluesky RESULTS/i.test(s), s);
    check("F18. no search figure is made up", /- Shown in search - Clicks from search - Visits from other platforms/.test(s) && /not connected to BizForce yet/.test(s), s);
    await shot(p, "sheet-lifted");

    world({ settings: {}, notices: [{ id: "n0", type: "signal_lift_lifted", title: "Your post was lifted.", message: "old", read: true }] });
    p = await feed([shown(MINE)]); await sleep(1200);
    check("F19. a notice already read is not told again", await p.evaluate(() => !document.querySelector(".bfsl-toast")));
    await p.click(".bfsl-reach"); await until(async () => /Where it went/i.test(await text(p, "#bfslBody") || ""));
    check("F20. on, and not lifted: every step still waits", J(await done()) === J([false, false, false, false]) && /Cross-posted Off in Settings/.test(await text(p, "#bfslBody")), J(await done()));

    world({ saves: 25, lift: { lifted_at: null, indexnow_at: null }, notices: [{ id: "n2", type: "signal_lift_qualifies", title: "This post qualifies for Signal Lift.", message: "Turn Signal Lift on to take it to Google, Bing and your other platforms.", read: false }] });
    p = await feed([shown(MINE)]);
    check("F21. the qualifies toast, with Open Signal Lift", await until(async () => await text(p, ".bfsl-toast") === "This post qualifies for Signal Lift. Turn Signal Lift on to take it to Google, Bing and your other platforms. Open Signal Lift") && await p.evaluate(() => document.querySelector(".bfsl-toast .bfsl-go").getAttribute("href")) === "/settings.html#signal-lift", await text(p, ".bfsl-toast"));
    await shot(p, "toast-qualifies");
    await p.click(".bfsl-reach"); await until(async () => /already qualifies/.test(await text(p, "#bfslBody") || "")); check("F22. and the sheet says it already qualifies", /This post already qualifies\. Turn it on/.test(await text(p, "#bfslBody")));
  }

  async function partG() {
    world({});
    for (const [w, h, full, phone] of [[360, 640, true, true], [375, 667, true, true], [390, 844, true, true], [430, 932, true, true], [390, 844, false, true], [360, 740, false, true], [1440, 900, false, false]]) {
      const long = "A member with a very long display name indeed";
      const p = await feed([shown(MINE, { kind: full ? "video" : "text", video: full ? { kind: "clip", url: "/none.mp4", width: 720, height: 1280 } : null, author: { id: ME, name: long, username: "rose", link: "/@rose" } })], { width: w, height: h }, phone, full);
      const r = await p.evaluate(() => {
        const box = s => Array.from(document.querySelectorAll(s)).filter(e => e.offsetParent !== null && getComputedStyle(e).visibility !== "hidden").map(e => { const b = e.getBoundingClientRect(); return { s, l: b.left, t: b.top, r: b.right, b: b.bottom }; }).filter(b => b.r > b.l && b.b > b.t);
        const rng = document.createRange(), nm = document.querySelector(".bfp-name"); rng.selectNodeContents(nm); const nb = rng.getBoundingClientRect();
        const others = [].concat(box(".bfp-act"), box(".bfp-rail-av"), box(".bfp-mute"), box(".bfp-menu button"), box(".bfp-text"), [{ s: "name", l: nb.left, t: nb.top, r: nb.right, b: nb.bottom }]);
        const hit = (a, b) => a.l < b.r - .5 && b.l < a.r - .5 && a.t < b.b - .5 && b.t < a.b - .5;
        const out = [];
        [[".bfsl-gear", box(".bfsl-gear")[0]], [".bfsl-reach", box(".bfsl-reach")[0]]].forEach(([n, b]) => { if (!b) { out.push(n + " missing"); return; } if (b.l < 0 || b.r > innerWidth || b.t < 0) out.push(n + " off the screen"); others.forEach(o => { if (hit(b, o)) out.push(n + " over " + o.s); }); });
        if (document.documentElement.scrollWidth > innerWidth) out.push("the page is wider than the screen");
        return out;
      });
      check("G1. " + w + " x " + h + (full ? ", full screen" : ", a card") + ": the gear and Reach lie over nothing", r.length === 0, J(r));
      await shot(p, "post-" + w + "x" + h + (full ? "-full" : "-card"));
      if (h > 640 && (w === 360 || w === 390 || w === 1440) && !full) {
        await p.click(".bfsl-reach"); await until(async () => /of 100/.test(await text(p, "#bfslBody") || ""));
        const q = await p.evaluate(() => { const s = document.querySelector(".bfsl-sheet").getBoundingClientRect(), l = document.querySelector("#bfslBody"); return { h: s.height / innerHeight, bottom: Math.abs(s.bottom - innerHeight) < 1.5, wide: l.scrollWidth <= l.clientWidth, w: s.width }; });
        if (phone) { const z = await sizes(p, [".bfsl-gear", ".bfsl-reach", ".bfsl-sheet .bfcs-x", "#bfslBody .bfsl-go"]); check("G3. " + w + ": the gear, Reach, X and Open Signal Lift are drawn at the approved sizes and hit at 44 px", J(z.map(x => x[1])) === J([40, 38, 36, 36]) && z[0][0] === 40 && z[2][0] === 36 && z.every(x => x[2] === true), J(z)); }
        await sleep(300); check("G2. " + w + ": the sheet fits: at most 86% high, on the bottom edge, nothing cut at the side", q.h <= .861 && q.wide && q.w <= 480.5, J(q));
      }
    }
  }

  async function partS() {
    world({ saves: 25, lift: { lifted_at: null, indexnow_at: null } });
    let p = await open("settings.html#signal-lift");
    const sw = () => p.evaluate(() => Array.from(document.querySelectorAll("#panel-signal-lift [data-sl]")).map(b => [b.getAttribute("data-sl"), b.getAttribute("aria-checked") === "true", b.disabled]));
    const active = () => p.evaluate(() => { const x = document.querySelector(".settings-panel.active"); return x && x.id; });
    const ready = () => until(async () => (await sw())[0][2] === false);
    check("S1. settings.html#signal-lift opens the section", await until(async () => await active() === "panel-signal-lift"), await active());
    await ready();
    check("S2. off by default: only the master switch can be used", J(await sw()) === J([["master", false, false], ["web", true, true], ["shop", true, true], ["live", true, true], ["cross", false, true]]), J(await sw()));
    const tx = await text(p, "#panel-signal-lift");
    check("S3. the approved words, the PAID PLANS tag and the privacy line", /^Signal Lift PAID PLANS/.test(tx) && ["Show lifted posts on Google and Bing Each lifted post gets its own public page.", "Market listings on Google Shopping Price, stock and your star rating, free listings.", "Push my Lives to Google while live A Live that takes off can show in search while it is on.", "Cross-post lifted posts to my accounts With a link back to your BizForce page.", "Private accounts and private posts are never published. You can turn any of this off at any time, and lifted pages come down from search when you do."].every(x => tx.indexOf(x) !== -1), tx);
    const chips = () => p.evaluate(() => Array.from(document.querySelectorAll("#slChips > *")).map(x => x.tagName === "A" ? x.textContent + " " + x.getAttribute("href") : x.textContent + " " + x.getAttribute("aria-pressed") + (x.disabled ? " off" : "")));
    check("S4. a chip only for a connected account; the others say Connect and open their card", J(await chips()) === J(["Instagram false off", "Connect TikTok /agents/social.html#ttConnect", "Connect YouTube /agents/social.html#ytConnect", "Connect Facebook /agents/social.html#fbConnect", "Bluesky false off", "Connect Mastodon /agents/social.html#mastoConnect"]), J(await chips()));
    await shot(p, "settings-off");
    await p.click('[data-sl="master"]');
    check("S5. on: saved, the parts open, and a post that had crossed is lifted and told, without naming Bing when it was not told", await until(async () => t.signal_lift_settings.length === 1 && t.signal_lift_settings[0].master === true && (await sw()).every(x => !x[2]) && await text(p, ".sl-toast") === "Your post was lifted. Its public page is live."), J([await sw(), await text(p, ".sl-toast")]));
    await p.click('[data-sl="cross"]'); await until(async () => (await sw())[4][1] === true && (await chips())[0] === "Instagram false");
    await p.click('[data-sl-platform="bluesky"]');
    check("S6. a chip chooses its platform", await until(async () => J(t.signal_lift_settings[0].cross_platforms) === J(["bluesky"]) && (await chips())[4] === "Bluesky true"), J(await chips()));
    await shot(p, "settings-on");
    putFails = true; await p.click('[data-sl="web"]');
    check("S7. a save that fails puts the switch back and says so", await until(async () => /could not be saved/.test(await text(p, "#slMsg") || "") && (await sw())[1][1] === true && (await sw())[1][2] === false), J([await sw(), await text(p, "#slMsg")]));
    putFails = false; slowRead = true; await p.evaluate(() => window.BFSignalLift.load()); await sleep(300); await p.click('[data-sl="shop"]'); await until(() => t.signal_lift_settings[0].shop === false); await sleep(1700); slowRead = false;
    check("S14. a slow read that started before a save does not undo it on the page", (await sw())[2][1] === false, J(await sw()));
    await p.click('[data-sl="master"]'); check("S8. off again: the lifted page comes down", await until(async () => t.signal_lift_settings[0].master === false && !!t.post_lifts[0].unlifted_at && (await sw())[1][2] === true), J(t.post_lifts));
    await p.evaluate(() => document.querySelector('.sidebar-item[data-target="privacy"]').click()); check("S9. another section closes it", await active() === "panel-privacy");

    world({ tier: "free" }); p = await open("settings.html#signal-lift"); await until(async () => /paid plans/.test(await text(p, "#slMsg") || ""));
    check("S10. a free account sees the section with every switch disabled", (await sw()).length === 5 && (await sw()).every(x => x[2]) && /PAID PLANS/.test(await text(p, "#signalLiftHeading")), J(await sw()));
    world({ pending: true }); p = await open("settings.html#signal-lift"); check("S11. before migration 242 it says it is not ready, and nothing can be turned on", await until(async () => /not ready yet/.test(await text(p, "#slMsg") || "")) && (await sw()).every(x => x[2]), await text(p, "#slMsg"));
    for (const [w, phone] of [[360, true], [430, true], [1440, false]]) {
      world({ settings: { cross: true } }); p = await open("settings.html#signal-lift", { width: w, height: 900 }, phone); await ready();
      const wide = await p.evaluate(() => { const c = document.querySelector("#panel-signal-lift"), b = c.getBoundingClientRect(); return Array.from(c.querySelectorAll("*")).filter(e => e.getBoundingClientRect().right > b.right + .5 || e.getBoundingClientRect().left < b.left - .5).map(e => e.className).slice(0, 4); });
      check("S12. " + w + ": nothing leaves the section's sides", wide.length === 0, J(wide));
      const z = await sizes(p, ['[data-sl="master"]', ".sl-chip"]); check("S13. " + w + ": the switches are 50 x 30 and the chips 30 high, as approved" + (phone ? ", hit at 44 px" : ""), J(z[0].slice(0, 2)) === J([50, 30]) && z[1][1] === 30 && (!phone || (z[0][2] && z[1][2])), J(z)); await shot(p, "settings-" + w);
    }
  }

  async function partK() {
    for (const [file, box] of [[RP, ".box"], [VE, ".box"], [VI, null]]) {
      if (MUTATE && file !== { "k-reset": RP, "k-verify": VE, "k-vitality": VI }[MUTATE]) continue;
      for (const w of [360, 390, 430, 1440]) {
        const p = await open(file, { width: w, height: w === 1440 ? 900 : 844 }, w !== 1440);
        const r = await p.evaluate(s => { const f = document.querySelector(".bf-legal-footer"), b = s ? document.querySelector(s) : Array.from(document.body.children).filter(e => e !== f && !/SCRIPT|STYLE/.test(e.tagName) && getComputedStyle(e).position !== "fixed" && e.getBoundingClientRect().height > 100)[0]; const x = f.getBoundingClientRect(), y = b.getBoundingClientRect(); return { under: x.top >= y.bottom - .5, side: x.left >= y.right - .5 || x.right <= y.left + .5, wide: document.documentElement.scrollWidth <= innerWidth, dir: getComputedStyle(document.body).flexDirection }; }, box);
        if (w === 1440) check("K2. " + file + " at 1440 is laid out as it was", r.dir === "row", J(r));
        else check("K1. " + file + " at " + w + ": the legal footer is under the content, and nothing is wider than the screen", r.under && !r.side && r.wide, J(r));
        if (w === 390) await shot(p, "footer-" + file.replace(".html", ""));
      }
    }
  }
})();
