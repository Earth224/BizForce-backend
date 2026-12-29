"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkPolPages.js - POL 2026-12-25: the POL block on the pages, in headless Chromium over the in-memory world
   (scripts/_pifxWorld.js) and the real lib/stories.js. BEFORE: none.

     O  the loading screen (scripts/bf-opening.js): up from the first frame, once per app open, the member's colours, never
        longer than the load plus 0.3 s, still with reduced motion, never on somebody else's page
     H  the account button's photo (scripts/bf-header-photo.js): the three choices, saved, and every way to close the sheet
     T  the Guide tab and the Termaximus switch follow every theme; with none they are as before
     F  the profile in both layouts and both tops, as its owner and a visitor: BizCash only for the owner; the ring, the shape
        and the quote bubble in each
     A  the help card under a decline on the agent pages
     N  no page error, no other host

   No network, no model, no push, no email, no BizCash, no upload. PART=O,H,T,F,A runs only those parts; MUTATE=<name> applies
   one mutation; SHOTS=<folder> also saves pictures there.
   ═════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness"), path = require("path");
const { memDb } = require("./_p23Db");
const OP = "scripts/bf-opening.js", TH = "scripts/bf-theme.js", HP = "scripts/bf-header-photo.js", DS = "dashboard.html", GD = "scripts/termaximus-guide.js", SH = "scripts/bf-profile-shell.js", AP = "scripts/agent-profile.js", SEO = "agents/seo.html", CO = "agents/content.html", ST = "scripts/bf-profile-sheet.js";
const MUTATIONS = {
  // O
  "o-every-page": [[OP, `window.sessionStorage.setItem("bf_open", "done");`, ``]],
  "o-new-tab-too": [[TH, `if (String(doc.referrer || "").indexOf(win.location.origin + "/") === 0)`, `if (false)`]],
  "o-too-long": [[OP, `var CAP = 1500`, `var CAP = 4000`]],
  "o-after-load-long": [[OP, `TAIL = 300`, `TAIL = 1100`]],
  "o-default-colours": [[TH, `if (!a || !b) return { a: "#22D3EE"`, `if (true) return { a: "#22D3EE"`]],
  "o-never-still": [[TH, `o.still = reducedMotion(win);`, `o.still = false;`]],
  "o-late": [[TH, `      doc.write('<scr' + 'ipt src="/scripts/bf-opening.js"></scr' + 'ipt>');`, `      setTimeout(function () { var s = doc.createElement("script"); s.src = "/scripts/bf-opening.js"; doc.head.appendChild(s); }, 400);`]],
  "o-not-black": [[OP, `overflow:hidden;background:#000;`, `overflow:hidden;background:#070b18;`]],
  "o-on-others": [[TH, ` || publicView(key, win) || /[?&]bf_preview`, ` || /[?&]bf_preview`]],
  "o-visitor-too": [[TH, `if (!uid && !app && key !== "app.html") return false;`, ``]],
  "o-no-word": [[OP, `word.classList.add("on"); ready.classList.add("on");`, `word.classList.add("on");`]],
  "o-mist-in-front": [[OP, `    "#tmx-presence-root{visibility:hidden!important}",\n`, ``]],
  "h-mist-in-front": [[HP, `bottom:0;z-index:2147483647;`, `bottom:0;z-index:2147482001;`], [HP, `inset:0;z-index:2147483647;`, `inset:0;z-index:2147482000;`]],
  "h-x-white": [[HP, `border:0;border-radius:22px;background:transparent;`, `border-radius:22px;`]],
  "o-ready-first": [[OP, `READY_AT = 650`, `READY_AT = 100`]],
  "o-hand-over-restarts": [[TH, `if (!(at > 0 && now - at < 5000 && now >= at)) {`, `if (true) {`]],
  // H
  "h-not-saved": [[HP, `save({ header_photo_mode: what })`, `take({ header_photo_mode: what, avatar_url: me && me.profile }); closeMenu(true); Promise.resolve()`]],
  "h-no-scrim": [[HP, `if (open && !scrim) {`, `if (false) {`]],
  "h-x-dead": [[HP, `menu.querySelector(".bfhp-x").addEventListener("click", function () { closeMenu(true); });`, ``]],
  "h-escape-dead": [[DS, `if (e.key === "Escape") close(true);`, ``]],
  "h-outside-dead": [[DS, `if (!menu.contains(e.target) && e.target !== av) close(false);`, ``]],
  "h-no-photo-saved": [[HP, `if (what === "profile" && me && !me.profile) {`, `if (false) {`]],
  "h-wrong-path": [[HP, `header_photo_path: decodeURIComponent(path[1])`, `header_photo_path: url`]],
  "h-silent-fail": [[HP, `say(e.message || "That could not be saved. Try again."); throw e;`, `throw e;`]],
  "h-anyone-copy": [[HP, `c.uid === uid()) me = c;`, `c.uid) me = c;`]],
  "h-broken-shown": [[HP, `im.onerror = function () {`, `im.onerror = function () { av.style.setProperty("--bfhp-photo", cssUrl(u)); av.classList.add("has-photo"); return;`]],
  "h-desktop-dead": [[DS, `return onPhone() || !!window.BFHeaderPhoto;`, `return onPhone();`]],
  "h-menu-lost": [[DS, `  menu.appendChild(settings);\n`, ``]],
  // T
  "t-guide-fixed": [[GD, `var(--bf-guide-a, var(--bf-accent-a, #22d3ee))var(--bf-guide-mid, ), var(--bf-guide-b, var(--bf-accent-b, #a855f7))`, `var(--bf-guide-a, #22d3ee)var(--bf-guide-mid, ), var(--bf-guide-b, #a855f7)`]],
  "t-guide-default-moved": [[GD, `var(--bf-guide-a, var(--bf-accent-a, #22d3ee))var(--bf-guide-mid, )`, `var(--bf-guide-a, var(--bf-accent-a, #00e5ff))var(--bf-guide-mid, )`]],
  "t-on-fixed": [[DS, `linear-gradient(90deg,var(--bf-accent-a, #00d9ff),`, `linear-gradient(90deg,#00d9ff,`]],
  "t-off-fixed": [[DS, `background:var(--tmx-off, rgba(255,255,255,.12));`, `background:rgba(255,255,255,.12);`]],
  "t-off-default-moved": [[DS, `color-mix(in srgb,var(--bf-accent-b) 22%,#1a1f35)`, `color-mix(in srgb,var(--bf-accent-b, #a855f7) 22%,#1a1f35)`]],
  // F
  "f-bizcash-to-all": [[SH, `if (owner && state.member === true && typeof s.bizcash`, `if (typeof s.bizcash`]],
  "f-side-small": [[SH, `margin-bottom:26px;width:128px;height:128px}`, `margin-bottom:26px;width:92px;height:92px}`]],
  "f-side-name-twice": [[SH, `    "html[data-pd-layout=side] .pfs-title{visibility:hidden}",\n`, ``]],
  /* FIX1 2026-12-28: the owner: the fade stays in every layout. BEFORE: "f-side-faded", Side had none */
  "f-side-hard": [[SH, `.pfs-banner{height:calc(170px + env(safe-area-inset-top, 0px))}`, `.pfs-banner{height:calc(170px + env(safe-area-inset-top, 0px));mask-image:none}`]],
  "f-blank-empty": [[SH, `background:linear-gradient(180deg,#0d1124,#070913);pointer-events:none}`, `pointer-events:none}`]],
  "f-stats-spread": [[SH, `    "html[data-pd-layout=side] .pfs-stats>li{flex:0 0 auto}",\n`, ``]],
  "f-old-names": [[ST, `data-v="false">Banner</button>`, `data-v="false">Show banner</button>`]],
  // A
  "a-tool-no-card": [[AP, `          helpUnder(document.getElementById(toolDomId(tool.id, "msg")), res.data);`, ``]],
  "a-task-no-card": [[AP, `      helpUnder(document.getElementById("apMsg"), e.answer);`, ``]],
  "a-any-error": [[AP, `answer.safety_help !== true) return;`, `false) return;`]],
  "a-seo-optimize": [[SEO, `window.bfHelpUnder(document.getElementById("seoOptMsg"), e.answer);`, `;`]],
  "a-seo-post": [[SEO, `window.bfHelpUnder(document.getElementById("seoPostMsg"), e.answer);`, `;`]],
  "a-content-article": [[CO, `no.answer = data; throw no; }   // POL 2026-12-25: + the answer, for the help card. BEFORE: the words only\n          pollForResult(`, `throw no; }\n          pollForResult(`]],
  "a-content-sms": [[CO, `no.answer = data; throw no; }   // POL 2026-12-25: + the answer, for the help card. BEFORE: the words only\n          pollForSmsResult(`, `throw no; }\n          pollForSmsResult(`]]
};
const T = H.setup(__filename, MUTATIONS, [OP, TH, HP, DS, GD, SH, AP, SEO, CO, ST]);
const { finish, J, MUTATE, FILES } = T;
/* a mutated run stops at its first failure (the check that caught it) */
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T);
const { ME, OTHER, NAMES, sleep } = P;
const S = require("../lib/stories");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["O", "H", "T", "F", "A"];
const API = "https://dynamic-prosperity-production-5382.up.railway.app", SVG = c => '<svg xmlns="http://www.w3.org/2000/svg" width="400" height="400" viewBox="0 0 400 400"><rect width="400" height="400" fill="' + c + '"/><circle cx="200" cy="160" r="70" fill="#eee"/></svg>';
FILES["__face.svg"] = SVG("#4a6a3a"); FILES["__banner.svg"] = SVG("#1d3b6a"); FILES["avatars/" + ME + "/1_header.svg"] = SVG("#8a3a5a");
const FACE = API + "/__face.svg", BANNER = API + "/__banner.svg", MINE = "avatars/" + ME + "/1_header.svg";
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==", "base64");
const until = async (fn, ms) => { for (let i = 0; i < (ms || 8000) / 100; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(100); } return false; };
const themeState = theme => ({ themes: [{ id: "th-1", name: "Mine", theme }], default_theme_id: "th-1", page_themes: {} });

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.jwt = true; W.W.quick = true; W.W.store = {};
  const calls = (m, re, from) => (W.W.calls || []).slice(from || 0).filter(c => c.m === m && re.test(c.p)), mark = () => (W.W.calls || []).length;
  const pages = [];
  const open = async (who, file, vp, phone) => { while (pages.length > 1) await pages.shift().context().close().catch(() => null); const p = await W.open(who, file, vp, phone); pages.push(p); return p; };
  const shot = async (p, name) => { if (process.env.SHOTS) await p.screenshot({ path: path.join(process.env.SHOTS, name + ".png") }).catch(() => null); };
  try {
    if (PARTS.includes("O")) await partO();
    if (PARTS.includes("H")) await partH();
    if (PARTS.includes("T")) await partT();
    if (PARTS.includes("F")) await partF();
    if (PARTS.includes("A")) await partA();
    check("N1. the pages raised no script error", W.errs.length === 0 && W.W.errors.length === 0, J([W.errs.slice(0, 4), W.W.errors.slice(0, 2)]));
    const odd = P.outside.filter(h => !/^(upload\.wikimedia\.org)/.test(h));
    check("N2. nothing asked another host", odd.every(h => /^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)), J([...new Set(odd)].slice(0, 5)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();

  /* ── O: the loading screen. Every frame is written down from the page's start ── */
  function watch() {
    const log = window.__op = [], cls = window.__cls = []; let beat = Date.now(); window.__gap = 0;
    // the longest time the page kept its own timers waiting: a busy machine is not a slow loading screen
    setInterval(() => { const n = Date.now(); if (document.getElementById("bfOpening")) window.__gap = Math.max(window.__gap, n - beat); else if (window.BFOpening && window.BFOpening.endedAt && !window.__last) window.__last = window.__gap = Math.max(window.__gap, n - beat); beat = n; }, 10);
    new MutationObserver(l => l.forEach(m => { const c = m.target.classList; if (c && c.contains("on") && /op-(word|ready)/.test(m.target.className)) cls.push(c.contains("op-word") ? "word" : "ready"); })).observe(document, { subtree: true, attributes: true, attributeFilter: ["class"] });
    const tick = () => {
      const el = document.getElementById("bfOpening"), body = document.body;
      log.push({ t: Date.now(), up: !!el, bg: el ? getComputedStyle(el).backgroundColor : null, word: el ? +getComputedStyle(el.querySelector(".op-word")).opacity : 0, ready: el ? +getComputedStyle(el.querySelector(".op-ready")).opacity : 0, page: !!(body && body.children.length && body.getBoundingClientRect().height > 0) });
      if (log.length < 900) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
  /* A fresh page's own files can stall on this kind of machine (scripts/_pifxWorld.js open): then it is opened again from the start. */
  async function visit(o) {
    for (let i = 0; ; i++) {
      const page = await visitOnce(o);
      if (i > 4 || await page.waitForFunction(() => !!window.BFTheme || document.readyState !== "loading", null, { timeout: 8000 }).then(() => true, () => false)) return page;
      await page.context().close().catch(() => null);
    }
  }
  async function visitOnce(o) {
    const ctx = await W.browser.newContext({ viewport: o.vp || { width: 390, height: 844 }, serviceWorkers: "block", reducedMotion: o.still ? "reduce" : "no-preference" });
    pages.push({ context: () => ctx });
    if (o.standalone) await ctx.addInitScript(() => { Object.defineProperty(navigator, "standalone", { value: true, configurable: true }); });
    await ctx.addInitScript(watch);
    if (o.stay) await ctx.addInitScript(() => { const r = Node.prototype.removeChild; Node.prototype.removeChild = function (n) { return n && (n.id === "bfOpening" || n.id === "bfopening-css") ? n : r.call(this, n); }; });
    if (o.who) await ctx.addInitScript(a => { localStorage.setItem("bf_token", a.token); localStorage.setItem("bf_user", JSON.stringify({ id: a.who, name: "Earth Rose" })); if (a.theme) localStorage.setItem("bf_theme", a.theme); },
      { who: o.who, token: "h." + Buffer.from(J({ id: o.who })).toString("base64") + ".s", theme: o.theme ? J({ v: 1, uid: o.themeOf || o.who, fetched_at: Date.now() + 3600e3, state: themeState(o.theme) }) : null });
    await ctx.route("**/*", async r => {
      const u = new URL(r.request().url());
      if (u.origin === W.base) { if (o.slow && /\/css\/bf-phone\.css$/.test(u.pathname)) return r.continue(); if (o.slow && /apple-touch-icon|\.png$/.test(u.pathname)) await sleep(o.slow); return r.continue().catch(() => null); }
      if (u.origin === API) { const x = await r.fetch({ url: W.base + u.pathname + u.search }).catch(() => null); return x ? r.fulfill({ response: x, headers: Object.assign({}, x.headers(), { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" }) }).catch(() => null) : r.abort().catch(() => null); }
      if (u.protocol === "data:" || u.protocol === "blob:") return r.continue();
      P.outside.push(u.hostname + u.pathname.slice(0, 40)); return r.abort();
    });
    const page = await ctx.newPage(), left = page.__left = new Set(); page.on("request", q => left.add(q.url())); ["requestfinished", "requestfailed"].forEach(e => page.on(e, q => left.delete(q.url())));
    page.on("pageerror", e => W.errs.push(o.file + " " + String(e.message || e).split("\n")[0]));
    if (o.hold) await ctx.route(/\/__hold\.svg/, async r => { await sleep(o.hold); r.fulfill({ status: 200, contentType: "image/svg+xml", body: SVG("#000") }).catch(() => null); });
    if (o.hold) await ctx.addInitScript(() => { const i = new Image(); i.src = "/__hold.svg"; window.__hold = i; });
    await page.goto(W.base + "/" + o.file, { waitUntil: "commit", timeout: 60000 });
    return page;
  }
  async function report(p) { await until(() => p.evaluate(() => !!(window.BFOpening && window.BFOpening.endedAt)), 9000); return p.evaluate(() => ({ o: window.BFOpening || null, log: window.__op, cls: window.__cls, gap: window.__gap, path: location.pathname, left: !!document.getElementById("bfOpening") || !!document.getElementById("bfopening-css"), key: sessionStorage.getItem("bf_open") })); }
  async function partO() {
    const slack = r => 120 + r.gap;
    let p = await visit({ who: ME, file: "dashboard.html" });
    let r = await report(p); const L = r.log, first = L.findIndex(f => f.up), last = L.map(f => f.up).lastIndexOf(true);
    check("O1. a signed-in member's app open: it is up before the page draws anything (never a flash of the page or an empty dark screen)", first !== -1 && !L.slice(0, first).some(f => f.page), J([first, L.slice(0, 3)]));
    check("O2. on pure black", L.slice(first, last + 1).every(f => !f.up || f.bg === "rgb(0, 0, 0)"), J(L[first]));
    check("O3. the word fades in, then OPENING shows, then it is gone with nothing left behind", r.cls.includes("word") && r.cls.includes("ready") && !r.left && r.key === "done", J([r.cls, Math.max(...L.map(f => f.word)), Math.max(...L.map(f => f.ready)), r.left, r.key, { shown: r.o.shownAt - r.o.at, load: r.o.loadedAt - r.o.shownAt, end: r.o.endedAt - r.o.shownAt }, L.filter(f => f.up).map(f => f.t - r.o.shownAt)]));
    const over = r.o.endedAt - Math.max(r.o.loadedAt || r.o.endedAt, r.o.shownAt), total = r.o.endedAt - r.o.shownAt;
    check("O4. gone 0.3 s after the load, or 1.5 s after it appeared, whichever is first", (r.o.loadedAt ? over <= 300 + slack(r) : true) && total <= 1500 + slack(r) && total >= 250, J({ over, total, gap: r.gap }));
    check("O5. with no theme of theirs: the default colours", J([r.o.a, r.o.b, r.o.c]) === J(["#22D3EE", "#4F7BFF", "#7C5CFF"]), J(r.o));
    const go = async (page, act) => { for (let i = 0; ; i++) { page.__left.clear(); await act().catch(() => null); if (await page.waitForFunction(() => document.readyState === "complete", null, { timeout: 10000 }).then(() => true, () => false)) return; if (i > 4) throw new Error("still loading: " + [...page.__left].slice(0, 6).join(" ")); } };
    await go(p, () => p.goto(W.base + "/wallet.html", { waitUntil: "commit", timeout: 60000 })); await sleep(500);
    let again = await p.evaluate(() => ({ o: window.BFOpening || null, up: window.__op.some(f => f.up) }));
    check("O6. the next page of the same open does not play it", !again.o && !again.up, J(again));
    await go(p, () => p.reload({ waitUntil: "commit", timeout: 60000 })); again = await p.evaluate(() => !!window.BFOpening); check("O7. nor does a reload", !again);
    let tab = null; for (let i = 0; i < 5; i++) { [tab] = await Promise.all([p.context().waitForEvent("page"), p.evaluate(() => { const a = document.createElement("a"); a.href = "/wallet.html"; a.target = "_blank"; a.rel = "noopener"; /* its own session, as a real new tab */ document.body.appendChild(a); a.click(); })]); if (await tab.waitForFunction(() => document.readyState !== "loading" && location.pathname === "/wallet.html", null, { timeout: 10000, polling: 200 }).then(() => true, () => false)) break; await tab.close(); }
    check("O8. nor does a tab opened from a BizForce page", !(await tab.evaluate(() => !!window.BFOpening)));
    await p.context().close();

    // a page that is slow to load
    p = await visit({ who: ME, file: "dashboard.html", hold: 4500 }); r = await report(p);
    check("O9. a slow page never holds the member: 1.5 s at most, before the page has loaded", !r.o.loadedAt && r.o.endedAt - r.o.shownAt <= 1500 + slack(r), J([r.o, r.gap])); await p.context().close();

    // / hands over to HQ
    p = await visit({ who: ME, file: "" }); await until(() => p.evaluate(() => location.pathname === "/dashboard.html"), 9000); r = await report(p);
    check("O10. / for a member goes on to HQ in one open: it carries on there and never shows twice", r.path === "/dashboard.html" && r.o && r.o.shownAt - r.o.at >= 0 && r.o.shownAt > r.o.at && r.o.endedAt - r.o.shownAt <= 1500 + slack(r), J([r.o, r.gap])); await p.context().close();

    // the member's colours; another member's saved theme is not theirs
    p = await visit({ who: ME, file: "dashboard.html", theme: { v: 1, accent_a: "#ffb000", accent_mid: "#ff5a3c", accent_b: "#e0103a" } }); r = await report(p);
    const worn = await p.evaluate(() => [getComputedStyle(document.documentElement).getPropertyValue("--bf-accent-a").trim(), getComputedStyle(document.documentElement).getPropertyValue("--bf-accent-b").trim()]);
    check("O11. the atom and the word wear the member's own theme", J([r.o.a, r.o.c]) === J(worn) && /^#ffb000$/i.test(r.o.a) && r.o.a !== r.o.b, J([r.o, worn])); await p.context().close();
    p = await visit({ who: ME, file: "dashboard.html", theme: { v: 1, accent_a: "#ffb000", accent_b: "#e0103a" }, themeOf: OTHER }); r = await report(p);
    check("O12. not a theme another member left on this device", r.o.a === "#22D3EE", J(r.o)); await p.context().close();

    // fully drawn at its end
    p = await visit({ who: ME, file: "dashboard.html", stay: true }); await report(p); await sleep(500); const full = await p.evaluate(() => { const e = document.getElementById("bfOpening"), q = s => +getComputedStyle(e.querySelector(s)).opacity, c = e.querySelector("canvas").getContext("2d").getImageData(180, 180, 1, 1).data; const at = s => parseFloat(e.ownerDocument.getElementById("bfopening-css").textContent.split(s + "{")[1].split("bfopIn ")[1].split("linear ")[1]); return { wordAt: at(".op-word"), readyAt: at(".op-ready"), word: q(".op-word"), ready: q(".op-ready"), text: e.textContent, core: c[3], stars: e.querySelectorAll("circle").length, z: document.elementFromPoint(195, 400) === e || e.contains(document.elementFromPoint(195, 400)), mist: (m => !m || getComputedStyle(m).visibility === "hidden")(document.getElementById("tmx-presence-root")) }; });
    check("O15. the word fades in first, OPENING after it, and at its end both are there with the atom over the stars, in front of everything", full.wordAt < full.readyAt && full.readyAt <= 650 && full.word === 1 && full.ready === 1 && /BIZFORCE AI\s*OPENING/.test(full.text) && full.core > 200 && full.stars >= 288 && full.z && full.mist, J(full)); await shot(p, "O-390"); await p.context().close();

    // reduced motion
    p = await visit({ who: ME, file: "dashboard.html", still: true });
    await until(() => p.evaluate(() => !!document.querySelector("#bfOpening canvas")), 5000);
    const s1 = await p.evaluate(async () => { const el = document.getElementById("bfOpening"); if (!el) return null; const c = el.querySelector("canvas"), a = c.toDataURL(); await new Promise(z => setTimeout(z, 120)); const tw = el.querySelector(".tw"); return { same: a === c.toDataURL(), drawn: a.length > 3000, tw: getComputedStyle(tw).animationName, fade: getComputedStyle(el.querySelector(".op-word")).transitionDuration, word: el.querySelector(".op-word").classList.contains("on") }; });
    check("O13. reduced motion: one still picture, nothing turns, twinkles or fades", s1 && s1.same && s1.drawn && s1.tw === "none" && /^0s/.test(s1.fade) && s1.word, J(s1)); await report(p); await p.context().close();

    // who does not see it
    for (const [why, o, want] of [["a visitor to the front page", { file: "" }, false], ["another member's profile", { who: ME, file: "profile.html?id=" + OTHER }, false], ["the trust page", { who: ME, file: "trust.html" }, false], ["the sign-in page", { file: "app.html" }, true], ["the installed app with nobody signed in", { file: "", standalone: true }, true]]) {
      p = await visit(o); await p.waitForLoadState("load").catch(() => null); await sleep(200);
      const got = await p.evaluate(() => !!window.BFOpening); check("O14. " + why + ": " + (want ? "plays" : "does not play"), got === want, String(got)); await p.context().close();
    }
    if (process.env.SHOTS) for (const [n, o] of [["O-1440", { vp: { width: 1440, height: 900 } }], ["O-phoenix", { theme: { v: 1, accent_a: "#ffb000", accent_mid: "#ff5a3c", accent_b: "#e0103a" } }]]) { p = await visit(Object.assign({ who: ME, file: "dashboard.html", stay: true }, o)); await until(() => p.evaluate(() => !!(window.BFOpening && window.BFOpening.endedAt)), 6000); await shot(p, n); await p.context().close(); }
  }

  /* ── H: the account button ── */
  async function partH() {
    let row = { header_photo_mode: null, header_photo_path: null, header_photo_url: null, avatar_url: null }, broken = false;
    W.W.extra = [["GET", /^\/api\/bfp\/profile\/me$/, who => ({ status: 200, body: { profile: Object.assign({ user_id: who, display_name: NAMES[who], username: "rose" }, row) } })],
      ["PUT", /^\/api\/bfp\/profile\/me$/, (who, m, b) => { if (broken) return { status: 503, body: { error: "The header photo cannot be saved yet. Nothing was changed.", reason: "header_photo_unavailable" } }; Object.assign(row, b); row.header_photo_url = row.header_photo_path ? API + "/" + row.header_photo_path : null; return { status: 200, body: { ok: true, profile: Object.assign({ user_id: who }, row) } }; }],
      ["POST", /^\/api\/bfp\/upload-url$/, () => ({ status: 200, body: { signedUrl: API + "/api/__put", path: MINE, publicUrl: API + "/storage/v1/object/public/bf-public/" + MINE } })], ["POST", /^\/api\/bfp\/upload-check$/, () => ({ status: 200, body: { ok: true } })]];
    const btn = p => p.evaluate(() => { const a = document.getElementById("userAvatar"), c = getComputedStyle(a), r = a.getBoundingClientRect(); return { text: a.textContent, photo: a.classList.contains("has-photo"), bg: c.backgroundImage, w: r.width, h: r.height, color: c.color, border: c.borderTopWidth }; });
    const sheet = p => p.evaluate(() => { const m = document.getElementById("bfAvatarMenu"), r = m.getBoundingClientRect(), s = document.querySelector(".bfhp-scrim"); return { open: getComputedStyle(m).display !== "none", scrim: !!s, r: { x: r.x, y: r.y, w: r.width, b: r.bottom }, H: innerHeight, W: innerWidth, items: [...m.querySelectorAll(".bfhp-opt,:scope > a,:scope > button")].map(x => x.lastChild.textContent.trim()), checked: [...m.querySelectorAll("[aria-checked=true]")].map(x => x.getAttribute("data-photo")).join(), x: getComputedStyle(m.querySelector(".bfhp-x")).backgroundColor, front: (t => !t || (+getComputedStyle(m).zIndex >= +getComputedStyle(t).zIndex && !!(t.compareDocumentPosition(m) & 4)))(document.getElementById("tmx-presence-root")), msg: m.querySelector(".bfhp-msg").textContent, tall: [...m.querySelectorAll("button,a")].every(x => x.getBoundingClientRect().height >= 44) }; });
    const tap = (p, sel) => p.evaluate(s => document.querySelector(s).click(), sel);
    const OPT = w => '#bfAvatarMenu [data-photo="' + w + '"]', ready = p => p.waitForFunction(() => !!document.querySelector("#bfAvatarMenu.bfhp") && !document.getElementById("bfOpening"), null, { timeout: 20000 });
    let p = await open(ME, "dashboard.html"); await ready(p); await sleep(900);
    let b = await btn(p); const plain = b;
    check("H1. nothing chosen: the button is the initials, 44 px, with today's own background", /^[A-Z]{1,2}$/.test(b.text) && !b.photo && b.w === 44 && b.h === 44 && !/url\(/.test(b.bg) && b.border === "1px", J(b));
    await p.tap("#userAvatar"); await sleep(400); let s = await sheet(p); await shot(p, "H-sheet-390");
    check("H2. a tap opens the sheet at the screen's bottom, the screen dimmed behind it: the three choices, Settings and Sign Out, each at least 44 px tall, my initial chosen", s.open && s.scrim && s.r.x === 0 && s.r.w === s.W && Math.abs(s.r.b - s.H) <= 1 && J(s.items) === J(["Use my profile photo", "Choose a photo", "Keep my initial", "Settings", "Sign Out"]) && s.checked === "initial" && s.tall && s.front, J(s));
    for (const [how, act] of [["its X", () => p.tap("#bfAvatarMenu .bfhp-x")], ["a tap outside", () => p.touchscreen.tap(195, 60)], ["Escape", async () => { await p.evaluate(() => document.activeElement && document.activeElement.blur()); await p.keyboard.press("Escape"); }]]) {
      if (!(await sheet(p)).open) { await p.tap("#userAvatar"); await sleep(350); }
      const was = (await sheet(p)).open; await act(); await sleep(250); s = await sheet(p); check("H3. " + how + " closes it, and nothing stays in front of the page", was && !s.open && !s.scrim, J(s));
    }
    let n = mark(); await tap(p, "#userAvatar"); await sleep(300); await tap(p, OPT("profile")); await sleep(400); s = await sheet(p);
    check("H4. no profile photo yet: it says so, saves nothing and stays open", s.open && /no profile photo yet/i.test(s.msg) && calls("PUT", /profile\/me/, n).length === 0, J(s)); await p.keyboard.press("Escape");
    // with a profile photo
    row.avatar_url = FACE; p = await open(ME, "dashboard.html"); await ready(p); await sleep(900); b = await btn(p);
    check("H5. a member with a profile photo who chose nothing still sees the initials", !b.photo && b.text === plain.text && b.bg === plain.bg, J(b));
    n = mark(); await tap(p, "#userAvatar"); await sleep(300); await tap(p, OPT("profile")); await until(async () => (await btn(p)).photo, 5000); b = await btn(p); s = await sheet(p); await shot(p, "H-profile-390");
    check("H6. Use my profile photo: saved, the sheet closes, the photo fills the button at the same size", J(calls("PUT", /profile\/me/, n).map(c => c.body)) === J([{ header_photo_mode: "profile" }]) && !s.open && !s.scrim && b.photo && /__face\.svg/.test(b.bg) && b.w === 44 && b.h === 44, J([calls("PUT", /profile\/me/, n).map(c => c.body), s.open, b]));
    // choose a photo
    n = mark(); await tap(p, "#userAvatar"); await sleep(300); const chooser = p.waitForEvent("filechooser", { timeout: 15000 }).then(f => f.setFiles({ name: "me.png", mimeType: "image/png", buffer: PNG }).then(() => true), () => false);
    await tap(p, OPT("custom")); const chose = await chooser; const crop = await until(() => p.evaluate(() => { const c = document.getElementById("bfcrop"); return !!c && !c.hidden && !!c.querySelector(".bfc-frame.is-circle"); }), 20000); await sleep(300);
    const under = await sheet(p); await p.evaluate(() => document.querySelector("#bfcrop .bfc-use").click()); await until(async () => /1_header/.test((await btn(p)).bg), 8000); b = await btn(p); s = await sheet(p);
    const puts = calls("PUT", /profile\/me/, n).map(c => c.body), up = calls("POST", /upload-url$/, n).map(c => c.body.folder);
    check("H7. Choose a photo: the square crop, the profile photo's own upload, saved by its path, then on the button and the sheet closed", chose && crop && !under.open && J(up) === J(["avatars"]) && calls("POST", /upload-check$/, n).length === 1 && J(puts) === J([{ header_photo_mode: "custom", header_photo_path: MINE }]) && b.photo && !s.open, J([chose, crop, up, puts, b, s.open]));
    // the next open, from the copy before the server answers; not another member's
    const kept = await p.evaluate(() => localStorage.getItem("bf_header_photo"));
    p = await open(ME, "dashboard.html"); check("H8. the next open shows it", await until(async () => (await btn(p)).photo, 6000), J(row));
    const hold = row; row = { avatar_url: null }; W.W.store = { bf_header_photo: J(Object.assign(JSON.parse(kept), { uid: "someone-else" })) }; W.W.extra.unshift(["GET", /^\/api\/bfp\/profile\/me$/, async who => { await sleep(4000); return { status: 200, body: { profile: { user_id: who } } }; }]);
    p = await open(ME, "dashboard.html"); await ready(p); await sleep(900); check("H9. a copy another member left on this device is never shown", !(await btn(p)).photo); row = hold; W.W.store = {}; W.W.extra.shift();
    // back to the initial
    p = await open(ME, "dashboard.html"); await ready(p); await until(async () => (await btn(p)).photo, 6000); n = mark(); await tap(p, "#userAvatar"); await sleep(300); s = await sheet(p); await tap(p, OPT("initial")); await sleep(600); b = await btn(p);
    check("H10. Keep my initial: saved, and the button is exactly as it began", s.checked === "custom" && J(calls("PUT", /profile\/me/, n).map(c => c.body)) === J([{ header_photo_mode: "initial" }]) && J(b) === J(plain), J([s.checked, b, plain]));
    // it cannot be saved
    broken = true; await tap(p, "#userAvatar"); await sleep(300); await tap(p, OPT("profile")); await until(async () => !!(await sheet(p)).msg, 4000); s = await sheet(p); b = await btn(p);
    check("H11. before the database update: the sheet says it cannot be saved yet, stays open, and the button does not change", s.open && /cannot be saved yet/.test(s.msg) && J(b) === J(plain), J([s, b])); await p.keyboard.press("Escape"); await sleep(200); check("H12. and still closes", !(await sheet(p)).open); broken = false;
    // a photo that is gone
    row = { header_photo_mode: "profile", avatar_url: API + "/__gone.svg" }; p = await open(ME, "dashboard.html"); await ready(p); await sleep(1200); b = await btn(p);
    check("H13. a photo that cannot be shown leaves the initials", !b.photo && b.text === plain.text && b.bg === plain.bg, J(b));
    // the desktop
    row = { avatar_url: FACE, header_photo_mode: "profile" }; p = await open(ME, "dashboard.html", { width: 1440, height: 900 }, false); await ready(p); await until(async () => (await btn(p)).photo, 6000); const d1 = await btn(p); await p.click("#userAvatar", { timeout: 40000 }); await sleep(400); s = await sheet(p); await shot(p, "H-sheet-1440");
    await p.keyboard.press("Escape"); await sleep(200); const d2 = await sheet(p);
    check("H14. on a desktop the same menu opens under the button, inside the window, and closes", d1.photo && d1.w === 36 && s.open && s.front && s.x === "rgba(0, 0, 0, 0)" && s.items.length === 5 && s.r.x > 900 && s.r.x + s.r.w <= 1440 && s.r.b <= 900 && !d2.open && !d2.scrim, J([d1, s, d2.open]));
    W.W.extra = null;
  }

  /* ── T: the Guide tab and the switch ── */
  async function partT() {
    const p = await open(ME, "dashboard.html", { width: 1440, height: 900 }, false); await p.waitForSelector("#tmx-guide-tab-text", { state: "attached", timeout: 20000 }); await p.waitForFunction(() => !document.getElementById("bfOpening"));
    const read = theme => p.evaluate(async st => {
      window.BFTheme.applyState(st || { themes: [] }); await new Promise(z => setTimeout(z, 60));
      const root = getComputedStyle(document.documentElement), v = k => root.getPropertyValue(k).trim(), hex = h => { const m = /^#(..)(..)(..)$/.exec(h); return m ? "rgb(" + [1, 2, 3].map(i => parseInt(m[i], 16)).join(", ") + ")" : h; };
      const sl = document.querySelector(".topbar-tmx-slider"), inp = sl.previousElementSibling, was = inp.checked; sl.style.transition = "none";
      inp.checked = false; const off = getComputedStyle(sl), o = { bg: off.backgroundColor, img: off.backgroundImage, line: off.borderTopColor }; inp.checked = true; const on = getComputedStyle(sl).backgroundImage; inp.checked = was;
      // the same two parts drawn with the colours they had before
      const old = document.createElement("i"); old.style.cssText = "position:absolute;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.1)"; document.body.appendChild(old); const oc = getComputedStyle(old), was0 = { bg: oc.backgroundColor, img: oc.backgroundImage, line: oc.borderTopColor };
      old.style.background = "linear-gradient(90deg,#00d9ff,#a855f7)"; const was1 = oc.backgroundImage; old.style.background = "linear-gradient(180deg, #22d3ee, #a855f7)"; const was2 = oc.backgroundImage; old.remove();
      return { tab: getComputedStyle(document.getElementById("tmx-guide-tab-text")).backgroundImage, off: o, on, was0, was1, was2, a: hex(v("--bf-accent-a")), b: hex(v("--bf-accent-b")), ga: hex(v("--bf-guide-a")), gb: hex(v("--bf-guide-b")) };
    }, theme ? themeState(theme) : null);
    let r = await read(null);
    check("T1. no theme: the Guide tab's words and the switch, on and off, are exactly the colours they were", r.tab === r.was2 && J(r.off) === J(r.was0) && r.on === r.was1, J(r));
    r = await read({ v: 1, accent_a: "#ffb000", accent_mid: "#ff5a3c", accent_b: "#e0103a" });
    check("T2. a theme that left the Guide's own section alone: the tab follows its accents", !r.ga && r.a === "rgb(255, 176, 0)" && r.tab.includes(r.a) && r.tab.includes(r.b) && !r.tab.includes("34, 211, 238"), J(r));
    const list = await p.evaluate(() => window.BFTheme.PRESETS.map(x => [x.id, x.theme])), bad = [], offs = new Set();
    for (const [id, theme] of list) {
      r = await read(theme); if (id === "original") { if (r.tab !== r.was2 || J(r.off) !== J(r.was0) || r.on !== r.was1) bad.push([id, r]); continue; }
      const tabOk = r.tab.includes(r.ga || r.a) && r.tab.includes(r.gb || r.b), onOk = r.on.includes(r.a) && r.on.includes(r.b) && !r.on.includes("0, 217, 255"), offOk = r.off.bg !== r.was0.bg && r.off.line !== r.was0.line && r.off.bg !== "rgba(0, 0, 0, 0)"; offs.add(r.off.bg);
      if (!tabOk || !onOk || !offOk) bad.push([id, tabOk, onOk, offOk, r]);
    }
    check("T3. in every one of the " + list.length + " themes the tab and the switch, on and off, wear the theme (Original as before)", list.length === 11 && bad.length === 0 && offs.size >= 8, J([bad.slice(0, 1), offs.size]));
    if (process.env.SHOTS) { await read(list.find(x => x[0] === "phoenix")[1]); await shot(p, "T-phoenix-1440"); await p.evaluate(() => { const i = document.querySelector(".topbar-tmx-switch input"); i.checked = !i.checked; }); await shot(p, "T-phoenix-switched-1440"); }
  }

  /* ── F: the profile ── */
  async function partF() {
    const db = memDb({ users: [ME, OTHER].map(id => ({ id, role: "user", email_verified_at: "2026-01-01T00:00:00Z", banned_at: null })), bf_profiles: [[ME, "rose"], [OTHER, "lee"]].map(x => ({ user_id: x[0], username: x[1], display_name: NAMES[x[0]] })), profiles: [], follows: [], member_blocks: [], member_mutes: [], stories: [], story_views: [], story_reactions: [], story_answers: [], story_settings: [], safety_events: [], safety_pauses: [], notifications: [], marketplace_listings: [] });
    const D = { sb: db.client, now: () => new Date().toISOString(), env: { ENABLE_STORIES: "true", ENABLE_SAFETY_GATE: "true" }, base: "https://x.supabase.co", ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, claims: () => null, push: async () => null, removeFiles: async () => ({ ok: true }), safety: { sb: db.client, env: {}, now: () => new Date().toISOString(), push: async () => null, email: async () => null, log: () => {} } };
    const real = process.env.ENABLE_STORIES; process.env.ENABLE_STORIES = "true";
    await S.create(D, OTHER, { kind: "text", audience: "everyone", quote: "Kiln day", layers: [{ type: "text", text: "Kiln", x: 195, y: 300, bg: false }] });
    await S.create(D, ME, { kind: "text", audience: "everyone", quote: "Kiln day", layers: [{ type: "text", text: "Kiln", x: 195, y: 300, bg: false }] });
    let design = null, banner = BANNER, pic = FACE;
    const row = who => ({ user_id: who, display_name: NAMES[who], username: who === ME ? "earth-rose" : "lee", bio: "Founder of a small studio.", avatar_url: pic, banner_url: banner, profile_public: true, show_products: true, show_portfolio: true, show_videos: true, show_music: true, profile_design: design });
    W.W.extra = [["GET", /^\/api\/auth\/me$/, who => ({ status: 200, body: { user: { id: who, email: "rose@example.com", name: NAMES[who] }, access: { active: true, reason: "subscription", tier: "member", email_verified: true, stories: true } } })],
      ["GET", /^\/api\/avatars$/, (who, m, b, url) => { const people = {}; String(new URLSearchParams(String(url).split("?")[1] || "").get("ids") || "").split(",").filter(Boolean).forEach(id => { people[id] = { shape: "hex", live: null, post: null }; }); return { status: 200, body: { people } }; }],
      ["GET", /^\/api\/stories\/of\/([^/]+)$/, (who, m) => S.of(D, who, m[1])],
      // the server never sends a visitor BizCash; the page would not show it even so
      ["GET", /^\/api\/bfp\/profile\/([0-9a-f-]{36})\/stats$/, () => ({ status: 200, body: { stats: { sales: 4, bizcash: 777 } } })],
      ["GET", /^\/api\/bfp\/profile\/me$/, who => ({ status: 200, body: { profile: row(who), design_photo_url: null, verified: null } })],
      ["GET", /^\/api\/bfp\/profile\/([0-9a-f-]{36})$/, (who, m) => ({ status: 200, body: { profile: row(m[1]), design_photo_url: null, verified: null, support_links: [] } })]];
    const DESIGN = (layout, blank) => layout === "center" && !blank ? null : { v: 1, layout: layout === "side" ? "side" : "standard", banner: { blank } };
    const measure = p => p.evaluate(() => {
      const q = s => [...document.querySelectorAll(s)].find(x => x.getBoundingClientRect().width > 0), b = s => { const e = q(s); if (!e) return null; const r = e.getBoundingClientRect(); return { x: Math.round(r.x), y: Math.round(r.y + scrollY), w: Math.round(r.width), h: Math.round(r.height), r: Math.round(r.right), b: Math.round(r.bottom + scrollY) }; };
      const pfs = document.querySelector(".pfs"), before = getComputedStyle(pfs, "::before"), title = document.querySelector(".pfs-title"), ban = document.querySelector(".pfs-banner"), bshown = !!(ban && ban.getBoundingClientRect().height);
      const cs = (s, k) => { const e = q(s); return e ? getComputedStyle(e)[k] : null; };
      return { av: b(".pfs-av"), side: b(".pfs-sideid"), name: b(".pfs-sideid b"), handle: b(".pfs-sideid>span"), title: getComputedStyle(title).visibility, stats: [...document.querySelectorAll(".pfs-stats>li")].filter(x => x.getBoundingClientRect().width).map(x => { const r = x.getBoundingClientRect(); return { t: x.textContent.trim(), x: Math.round(r.x), order: +getComputedStyle(x).order }; }).sort((x, y) => x.x - y.x),
        banner: bshown ? b(".pfs-banner") : null, mask: bshown ? getComputedStyle(ban).maskImage : null, panel: before.content !== "none" && before.display !== "none" ? { h: before.height, img: before.backgroundImage } : null, num: cs(".pfs-num", "fontSize"), font: cs(".pfs-sideid b", "fontSize"),
        gold: cs(".pfs-num.is-bfc", "color"), all: /bizcash/i.test((document.querySelector(".pfs-stats") || {}).textContent || "") || !!document.querySelector(".pfs a[href='wallet.html']"), wide: document.documentElement.scrollWidth <= innerWidth,
        ring: (q("[data-bf-av-story]") || { getAttribute() {} }).getAttribute("data-bf-av-story"), shape: !!q("[data-bfav-shape=hex]"), quote: b(".bfst-qb"), edit: !!q("#pfsEdit"), layout: document.documentElement.getAttribute("data-pd-layout") };
    });
    const base = {};
    for (const who of ["owner", "visitor"]) for (const layout of ["center", "side"]) for (const blank of [false, true]) {
      design = DESIGN(layout, blank); const at = who + ", " + (layout === "side" ? "Side" : "Centered") + " + " + (blank ? "Blank" : "Banner") + ": ";
      const p = await open(ME, "profile.html" + (who === "visitor" ? "?id=" + OTHER : "")); await p.waitForSelector(".pfs-av", { state: "attached", timeout: 25000 });
      await until(() => p.evaluate(() => !!document.querySelector(".bfst-qb") && !!document.querySelector("[data-bfav-shape=hex]") && !document.getElementById("bfOpening")), 12000); await sleep(400);
      const m = await measure(p); await shot(p, "F-" + who + "-" + layout + "-" + (blank ? "blank" : "banner"));
      check("F1. " + at + "BizCash and the Wallet are " + (who === "owner" ? "there for the owner" : "nowhere"), m.all === (who === "owner") && m.edit === (who === "owner"), J(m.stats));
      check("F2. " + at + "the photo keeps its shape, the Story ring and the quote bubble, which is whole on the screen", m.shape && /^(new|seen)$/.test(m.ring || "") && m.quote && m.quote.x >= 0 && m.quote.r <= 390 && m.quote.y >= 0 && m.wide, J([m.shape, m.ring, m.quote, m.wide]));
      if (layout === "center") {
        check("F3. " + at + "the photo in the middle at 92 px, the name above it", m.av.w === 92 && Math.abs(m.av.x + 46 - 195) <= 1 && m.title === "visible" && !m.side, J(m)); if (!blank) base[who] = m; else check("F4. " + at + "everything else stands where it did with a banner", J([m.av, m.stats]) === J([base[who].av, base[who].stats]), J([m.av, base[who].av]));
      } else {
        check("F5. " + at + "spec-22's Side: the photo 128 px at the right over the bottom of a 170 px top, the name 30 px at the left under it, no name in the top row", m.av.w === 128 && m.av.r === 374 && m.av.y === 112 && m.av.b === 240 && m.title === "hidden" && m.name.x === 16 && m.font === "30px" && m.name.r <= m.av.x && m.handle.b <= 268 && m.name.y >= 170 && (blank ? parseFloat(m.panel.h) === 170 : m.banner.b === 170 && /linear-gradient/.test(m.mask)), J(m));
        check("F6. " + at + "the counts from the left, 22 px apart, 21 px numbers", m.stats[0].x === 16 && m.num === "21px" && m.stats[m.stats.length - 1].x < 300 && (who === "visitor" || m.gold === "rgb(242, 196, 107)"), J(m.stats));
      }
      check("F7. " + at + (blank ? "the plain dark top, no banner picture" : "the banner picture"), blank ? !m.banner && !!m.panel && /13, 17, 36.*7, 9, 19/.test(m.panel.img) : !!m.banner && !m.panel, J([m.banner, m.panel]));
      if (layout === "side" && !blank && who === "owner") for (const w of [360, 430]) { await p.setViewportSize({ width: w, height: 844 }); await sleep(300); const x = await measure(p); check("F8. " + at + "at " + w + " px nothing overlaps or runs off", x.name.r <= x.av.x && x.av.r === w - 16 && x.wide && x.stats.every((s, i) => !i || s.x > x.stats[i - 1].x), J([x.name, x.av, x.wide])); }
    }
    // Side with a long name and no banner picture or photo
    design = DESIGN("side", false); banner = null; pic = null; const long = NAMES[ME]; NAMES[ME] = "Bartholomew Featherstonehaugh Ceramics"; let p = await open(ME, "profile.html"); await p.waitForSelector(".pfs-av", { state: "attached", timeout: 25000 }); await sleep(1500); const g = await measure(p); await shot(p, "F-long"); NAMES[ME] = long;
    check("F9. a long name grows upward beside the photo and touches neither it nor the top row; with no banner picture the dark top stands in", g.name.r <= g.av.x && g.name.y >= 56 && g.panel && g.wide, J(g));
    // the choices themselves
    banner = BANNER; pic = FACE; design = null; p = await open(ME, "profile.html"); await p.waitForSelector("#pfsEdit", { timeout: 25000 }); await p.waitForFunction(() => !document.getElementById("bfOpening")); await sleep(1200); await p.evaluate(() => document.querySelector("#pfsEdit").click()); await until(() => p.evaluate(() => !!document.querySelector(".pfsh-cards")), 8000); await sleep(400);
    const c = await p.evaluate(() => ({ heads: [...document.querySelectorAll(".pfsh-h")].map(x => x.textContent), cards: [...document.querySelectorAll(".pfsh-cards")][0].textContent, pills: [...document.querySelectorAll('[data-pill="banner"]')].map(x => x.textContent) })); await shot(p, "F-edit");
    check("F10. Edit profile: Layout (Centered, Side) and Top (Banner, Blank)", c.heads.includes("Layout") && c.heads.includes("Top") && /Centered/.test(c.cards) && /Side/.test(c.cards) && J(c.pills) === J(["Banner", "Blank"]), J(c));
    // the desktop
    for (const [layout, blank] of [["center", false], ["side", false], ["side", true]]) { design = DESIGN(layout, blank); p = await open(ME, "profile.html?id=" + OTHER, { width: 1440, height: 900 }, false); await p.waitForSelector(".pf-banner", { state: "attached", timeout: 25000 }); await sleep(1500); await shot(p, "F-1440-" + layout + (blank ? "-blank" : ""));
      const d = await p.evaluate(() => ({ bg: getComputedStyle(document.querySelector(".pf-banner")).backgroundImage, wide: document.documentElement.scrollWidth <= innerWidth, cash: /bizcash/i.test(document.querySelector(".pfs-stats") ? document.querySelector(".pfs-stats").textContent : "") }));
      check("F11. a visitor on a desktop, " + layout + (blank ? " + blank" : "") + ": fits, no BizCash" + (blank ? ", the plain dark top" : ""), d.wide && !d.cash && (!blank || /13, 17, 36/.test(d.bg)), J(d)); }
    if (real === undefined) delete process.env.ENABLE_STORIES; else process.env.ENABLE_STORIES = real;
    W.W.extra = null;
  }

  /* ── A: the help card on the agent pages ── */
  async function partA() {
    const NO = "I'm not able to help with that."; let mode = "help";
    const say = () => mode === "help" ? { status: 422, body: { reply: NO, answer: NO, message: NO, error: NO, safety_help: true, surface: "agent_task" } } : { status: 400, body: { error: "Too long." } };
    W.W.extra = [["POST", /^\/api\/ai\/tasks$/, say], ["POST", /^\/api\/agents\/[^/]+\/[^/]+$/, say]];
    const seen = (p, sel) => p.evaluate(s => { const m = document.querySelector(s), c = m && m.querySelector(".bfhelp"); if (!c) return { card: false, text: m ? m.textContent.trim() : null }; const r = c.getBoundingClientRect(), t = document.createRange(); t.selectNodeContents(m.firstChild); const w = t.getBoundingClientRect(); return { card: true, n: document.querySelectorAll(".bfhelp").length, text: c.textContent, under: r.top >= w.bottom - 1, w: r.width, color: getComputedStyle(c).color, border: getComputedStyle(c).borderTopColor, fits: r.right <= innerWidth, shown: r.height > 60 }; }, sel);
    const good = s => s.card && s.n === 1 && s.under && s.fits && s.shown && /988/.test(s.text) && /911/.test(s.text) && s.color === "rgb(227, 230, 240)" && s.border === "rgba(232, 196, 106, 0.32)";
    const one = async (name, file, sel, act, pic) => {
      const p = await open(ME, file); await p.waitForFunction(() => !document.getElementById("bfOpening"), null, { timeout: 20000 }); await sleep(1500);
      // the tab it is on, as the member opens it
      await p.evaluate(s => { let e = document.querySelector(s.replace(":not(:empty)", "")); while (e) { if (e.hidden && e.getAttribute("role") === "tabpanel") { const t = document.querySelector('[aria-controls="' + e.id + '"]'); if (t) t.click(); } e = e.parentElement; } }, sel); await sleep(200);
      mode = "help"; await p.evaluate(act); await until(async () => (await seen(p, sel)).card, 6000); await sleep(150); const a = await seen(p, sel);
      if (process.env.SHOTS) { await p.evaluate(s => document.querySelector(s).scrollIntoView({ block: "center" }), sel); await sleep(200); await shot(p, "A-" + pic); }
      check("A1. " + name + ": a decline shows the help card (988 and 911) under its words", good(a), J(a));
      mode = "error"; await p.evaluate(act); await until(async () => /Too long/.test((await seen(p, sel)).text || ""), 6000); const b = await seen(p, sel);
      check("A2. " + name + ": the next run takes it away, and any other error shows no card", !b.card && /Too long/.test(b.text || ""), J(b));
    };
    await one("an agent's task", "ads-agent.html", "#apMsg", () => { document.querySelector("#apTaskPrompt").value = "test words"; document.querySelector("#apLaunchBtn").click(); }, "task");
    await one("an agent's own tool", "ads-agent.html", ".ap-tool-msg:not(:empty)", () => { const b = [...document.querySelectorAll("[data-tool-run]")][0], card = b.closest(".ap-tool"); if (card.querySelector(".ap-tool-body").hidden) card.querySelector("[data-tool-toggle]").click(); [...card.querySelectorAll("input,textarea")].forEach(i => { if (i.type === "checkbox") return; i.value = i.type === "number" ? "5" : i.type === "url" ? "https://example.com" : "test words"; i.dispatchEvent(new Event("input", { bubbles: true })); }); b.click(); }, "tool");
    await one("the SEO report", "agents/seo.html", "#seoOptMsg", () => { document.getElementById("seoOptUrl").value = "https://example.com"; document.getElementById("seoOptBtn").click(); }, "seo");
    await one("the SEO post", "agents/seo.html", "#seoPostMsg", () => { const r = document.getElementById("seoPostModePlatform"); r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); document.getElementById("seoPostBtn").click(); }, "seo-post");
    await one("the article", "agents/content.html", "#contentOutput, .content-output", () => { document.getElementById("contentKeyword").value = "test words"; document.getElementById("contentLaunchBtn").click(); }, "article");
    await one("the SMS campaign", "agents/content.html", "#smsOutput", () => { document.getElementById("smsPurpose").value = "test words"; document.getElementById("smsLaunchBtn").click(); }, "sms");
    W.W.extra = null;
  }
})();
