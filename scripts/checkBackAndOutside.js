"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkBackAndOutside.js - FIX1 2026-12-28: Back and a tap outside (scripts/bf-back.js), and what the same block put right on the
   posts and the profile, in headless Chromium over the in-memory world (scripts/_pifxWorld.js). BEFORE: none.

     B  Back: closes what is open and stays, then leaves; nothing left behind; two layers; a view that asks first; one that opened by
        itself; a browser that answers late; the page not moved; a link inside a sheet
     O  a tap outside that brings no click (Safari) is given one, once, and only outside
     P  posts: your own support bag opens your Gifts, no gear, YouTube's player clear of every control and never under 200 x 200
     S  the wiring: every page loads it, it is kept offline, the banner's fade, the mailbox in front of its cover

   No network, no model. PART=B,O,P,S runs only those; MUTATE=<name> applies one mutation.
   ═══════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const BK = "scripts/bf-back.js", FD = "scripts/bf-feed.js", TH = "scripts/bf-theme.js", SW = "sw.js", PR = "profile.html", SH = "scripts/bf-profile-shell.js", DS = "dashboard.html", LS = "listing.html", SE = "seller.html", TP = "scripts/termaximus-presence.js", TG = "scripts/termaximus-guide.js";
const MUTATIONS = {
  "b-no-step": [[BK, `history.pushState({ bfBack: have }, "");`, ``]],
  "b-step-left": [[BK, `else if (open.length < have && !keep && depth() === have) back(have - open.length);`, ``]],
  "b-late-answer": [[BK, `look(); } }, 10000);`, `look(); } }, 900);`]],
  "b-clock-mark": [[BK, `var id = going = ++asked;`, `var id = going = Date.now();`]],
  "b-page-moves": [[BK, `try { history.scrollRestoration = "manual"; } catch (e) { /* an old browser */ }`, ``]],
  "b-under-lost": [[BK, `open.splice(Math.min(under, open.length), 0, o);`, `open.push(o);`]],
  "b-touched-forgotten": [[BK, `if (pressed) auto = auto.filter(function (el) { return !el.contains(pressed); });`, ``]],
  "b-hidden-label": [[BK, ` && !el.classList.contains("is-open"))`, `)`]],
  "o-no-click": [[BK, `["mousedown", "mouseup", "click"].forEach(`, `[].forEach(`]],
  "o-twice": [[BK, `if (clicked - made < 600 && touched < made) {`, `if (false) {`]],
  "o-next-tap-eaten": [[BK, `clicked - made < 600 && touched < made`, `clicked - made < 1600`]],
  "o-inside-too": [[BK, `el.tagName === "IFRAME" || inside(el)`, `el.tagName === "IFRAME"`]],
  /* FIX2 2026-12-29: the slot has one maker. BEFORE: railAvatar's own line */ "p-own-bag-hidden": [[FD, `if (!/^[0-9a-f-]{36}$/i.test(String(a.id || ""))) return "";`, `if (!/^[0-9a-f-]{36}$/i.test(String(a.id || "")) || a.id === me) return "";`]],
  "p-own-bag-gives": [[FD, `if (own) { location.href = "/gifts.html"; return; }`, ``]],
  "p-gear-back": [[FD, `if (liftOwn(p)) liftMount(el);`, `if (liftOwn(p)) { liftMount(el); el.insertAdjacentHTML("beforeend", '<a class="bfsl-gear" href="/settings.html#signal-lift">x</a>'); }`]],
  "p-yt-fills": [[FD, `(yt ? " is-yt" : " is-tiktok")`, `(yt ? "" : " is-tiktok")`]],
  "s-not-loaded": [[TH, `s.src = "/scripts/bf-back.js"`, `s.src = ""`]],
  "s-chat-alone": [[TP, `_bfBack.src = "/scripts/bf-back.js";`, ``]],
  "s-guide-alone": [[TG, `_bfBack.src = "/scripts/bf-back.js";`, ``]],
  "s-side-hard": [[SH, `"html[data-pd-layout=side] .pfs-banner{height:calc(170px + env(safe-area-inset-top, 0px))}",`, `"html[data-pd-layout=side] .pfs-banner{height:calc(170px + env(safe-area-inset-top, 0px));mask-image:none}",`]],
  "s-cover-no-tap": [[DS, `pointer-events: auto !important;`, ``]]
};
const T = H.setup(__filename, MUTATIONS, [BK, FD, TH, SW, PR, SH, DS, LS, SE, TP, TG]);
const { finish, J, MUTATE, FILES } = T;
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T), { ME, OTHER, NAMES, u, sleep } = P;
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["B", "O", "P", "S"];
const until = async (fn, ms) => { for (let i = 0; i < (ms || 3000) / 60; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(60); } return false; };

/* a page with one of each: a dialog, a sheet over it, a view that asks before it goes, one that is there from the start, one labelled hidden while open */
FILES["__back.html"] = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{margin:0;min-height:3000px;font:16px system-ui;background:#070b18;color:#fff}button{height:44px;min-width:44px}.modal-overlay{position:fixed;inset:0;display:none;background:rgba(0,0,0,.6)}.modal-overlay.open{display:block}
.box{position:absolute;left:40px;right:40px;top:200px;height:200px;background:#123}#homeSheet,#bflv,.bflv-sheet,#oracleProfilePanel{position:fixed;left:40px;right:40px;top:260px;height:120px;background:#234;display:none}
#bflv{inset:0;height:auto}.on{display:block!important}</style></head><body>
<button id="a">Open</button><button id="live">Live</button><button id="orc">Star</button><p id="plain">plain words</p>
<div class="modal-overlay" id="m"><div class="box"><button class="modal-close" id="x">x</button><button id="more">More</button><a id="go" href="/__two.html">Go</a></div></div>
<div id="homeSheet"><button id="homeSheetClose">x</button></div><div id="bflv"><button data-lv="endask" id="ask">End</button><p id="in">in the live</p></div><div class="bflv-sheet"><button data-lv="sheetclose" id="sx">x</button></div>
<div id="oracleProfilePanel" aria-hidden="true"><button id="oracleProfileClose">x</button></div>
<script>var $=function(i){return document.getElementById(i)},C=window.C=[];
$("a").onclick=function(){$("m").classList.add("open")};$("x").onclick=function(){$("m").classList.remove("open")};$("m").onclick=function(e){if(e.target===this)$("x").click()};
$("more").onclick=function(){$("homeSheet").classList.add("on")};$("homeSheetClose").onclick=function(){$("homeSheet").classList.remove("on")};
$("live").onclick=function(){$("bflv").classList.add("on")};$("ask").onclick=function(){document.querySelector(".bflv-sheet").classList.add("on")};$("sx").onclick=function(){document.querySelector(".bflv-sheet").classList.remove("on")};
$("orc").onclick=function(){$("oracleProfilePanel").classList.add("on","is-open")};$("oracleProfileClose").onclick=function(){$("oracleProfilePanel").classList.remove("on","is-open")};
document.addEventListener("click",function(e){C.push((e.isTrusted?"":"*")+(e.target.id||e.target.tagName))},true);
if(/live=1/.test(location.search))$("bflv").classList.add("on");
var lag=/lag=(\\d+)/.exec(location.search);if(lag){var g=history.go.bind(history);history.go=function(n){setTimeout(function(){g(n)},+lag[1])}}</script>
<script src="/scripts/bf-back.js"></script></body></html>`;
FILES["__two.html"] = "<!DOCTYPE html><html><body>two</body></html>";
FILES["__feed.html"] = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css">' +
  '<style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;background:#070b18;color:#e8e8ff}#w{max-width:640px;margin:0 auto}</style></head><body><div id="w"><div class="bfp-feed" id="feed"></div></div>' +
  '<script>window.API_URL=location.origin;</script><script src="/scripts/bf-safety.js"></script><script src="/scripts/bf-feed.js"></script></body></html>';

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.jwt = true; W.W.quick = true; W.W.store = {};
  W.W.extra = [["GET", /^\/api\/support\/of\/([0-9a-f-]{36})$/, () => ({ status: 200, body: { on: true, links: [{ provider: "paypal", label: "PayPal", url: "https://paypal.me/x" }] } })], ["GET", /^\/api\/posts\/([0-9a-f-]{36})\/reach$/, () => ({ status: 200, body: { score: 40, line: 100, lifted: false, counts: {}, steps: [] } })]];
  const vp = { width: 390, height: 844 }, open = async (q, phone) => { const p = await W.open(ME, "__back.html" + (q || ""), vp, phone); await sleep(300); return p; };
  const on = (p, s) => p.evaluate(s => { const e = document.querySelector(s); return !!(e && e.getBoundingClientRect().height); }, s), off = (p, s) => until(async () => !(await on(p, s)));
  const back = async p => { await p.goBack({ timeout: 4000 }).catch(() => null); await sleep(850); }, here = p => /__back/.test(p.url()), st = p => p.evaluate(() => [BFBack.steps(), BFBack.open()]);
  const real = () => W.errs.filter(e => !/getUserMedia/.test(e));   // the world's stand-in camera, on the empty page Back leads to
  const done = p => p.context().close().catch(() => null);
  try {
    if (PARTS.includes("B")) await partB();
    if (PARTS.includes("O")) await partO();
    if (PARTS.includes("P")) await partP();
    if (PARTS.includes("S")) partS();
    check("N1. the pages raised no script error", real().length === 0, J(real().slice(0, 4)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 900)); }
  finally { await W.stop(); }
  finish();

  async function partB() {
    let p = await open(); await p.click("#a"); await sleep(200); const s1 = await st(p); await back(p);
    check("B1. Back closes the open dialog and stays on the page", J(s1) === "[1,1]" && await off(p, "#m") && here(p), J([s1, p.url()]));
    await back(p); check("B2. a second Back leaves", !here(p), p.url()); await done(p);
    p = await open(); for (let i = 0; i < 5; i++) { await p.click("#a"); await sleep(180); await p.click("#x"); await sleep(260); } const s2 = await st(p); await back(p);
    check("B3. opened and closed five times by its X, nothing is left behind: one Back leaves", J(s2) === "[0,0]" && !here(p), J([s2, p.url()])); await done(p);
    p = await open(); await p.click("#a"); await sleep(180); await p.click("#more"); await sleep(200); const s3 = await st(p); await back(p); const mid = [await on(p, "#homeSheet"), await on(p, "#m")]; await back(p);
    check("B4. a sheet over a dialog: Back closes the sheet, then the dialog", J(s3) === "[2,2]" && J(mid) === "[false,true]" && !(await on(p, "#m")) && here(p), J([s3, mid])); await done(p);
    p = await open(); await p.click("#live"); await sleep(200); await back(p); const q1 = [await on(p, "#bflv"), await on(p, ".bflv-sheet")]; await back(p); const q2 = [await on(p, "#bflv"), await on(p, ".bflv-sheet")]; await back(p); const q3 = await on(p, ".bflv-sheet");
    check("B5. a Live that asks first: Back asks, Back again takes the question away, and the Live stays", J([q1, q2, q3]) === "[[true,true],[true,false],true]" && here(p), J([q1, q2, q3])); await done(p);
    p = await open("?live=1"); await sleep(1700); const a1 = await st(p); await p.click("#in"); await sleep(200); const a2 = await st(p); await back(p);
    check("B6. a view that opened by itself holds no step until it is touched; then Back answers to it", J([a1, a2]) === "[[0,0],[1,1]]" && here(p) && await on(p, ".bflv-sheet"), J([a1, a2, p.url()])); await done(p);
    p = await open("?lag=1600"); await p.click("#a"); await sleep(200); await p.click("#x"); await sleep(150); await p.click("#a"); await sleep(2600); const kept = await on(p, "#m"); await back(p);
    check("B7. a browser that answers late: the sheet opened meanwhile stays open, and Back closes it", kept && !(await on(p, "#m")) && here(p), J([kept, p.url()])); await done(p);
    p = await open(); await p.click("#a"); await sleep(200); await p.evaluate(() => scrollTo(0, 700)); await sleep(150); await p.click("#x"); await sleep(700); const y = await p.evaluate(() => Math.round(scrollY)); await sleep(400); const mode = await p.evaluate(() => history.scrollRestoration);
    check("B8. a step taken back does not move the page, and the browser's own way with scrolling returns", y === 700 && mode === "auto", J([y, mode])); await done(p);
    p = await open(); await p.click("#a"); await sleep(200); await p.click("#go"); await sleep(500); const two = /__two/.test(p.url()); await back(p);
    check("B9. a link inside a sheet leads where it says, and Back returns to the page", two && here(p), J([two, p.url()])); await done(p);
    p = await open("?lag=1500"); await p.evaluate(() => { const n = Date.now(); Date.now = () => n; }); const flick = async () => { await p.click("#a"); await sleep(60); await p.click("#x"); }; await flick(); await sleep(9100); await flick(); await sleep(2900);
    check("B11. each step waited for has a mark of its own, even on a clock that stands still: an old wait never frees a new one, and the page stays", here(p) && J(await st(p)) === "[0,0]", p.url()); await done(p);
    p = await open(); await p.click("#orc"); await sleep(250); await back(p);
    check("B10. a panel labelled hidden while it is open (the Oracle star's, on a wide screen) closes with Back too", !(await on(p, "#oracleProfilePanel")) && here(p), p.url()); await done(p);
  }

  async function partO() {
    const p = await open("", true);
    /* Safari's silence: a touch with no click after it */
    const touch = s => p.evaluate(s => { const e = typeof s === "string" ? document.querySelector(s) : document.elementFromPoint(s[0], s[1]), r = typeof s === "string" ? e.getBoundingClientRect() : null, x = r ? r.left + 20 : s[0], y = r ? r.top + 20 : s[1], t = new Touch({ identifier: 1, target: e, clientX: x, clientY: y });
      e.dispatchEvent(new TouchEvent("touchstart", { bubbles: true, cancelable: true, touches: [t], changedTouches: [t] })); e.dispatchEvent(new TouchEvent("touchend", { bubbles: true, cancelable: true, touches: [], changedTouches: [t] })); }, s);
    await p.tap("#a"); await sleep(400); await p.evaluate(() => { C.length = 0; }); await touch([195, 60]); await sleep(700);
    check("O1. a tap on the dimmed page that brings no click closes the dialog all the same", !(await on(p, "#m")), J(await p.evaluate(() => C)));
    await p.tap("#a"); await sleep(400); await p.evaluate(() => { C.length = 0; }); await touch(".box"); await sleep(700);
    check("O2. a tap inside is left alone", await on(p, "#m") && (await p.evaluate(() => C.length)) === 0, J(await p.evaluate(() => C)));
    await touch([195, 60]); await sleep(500); await p.evaluate(() => { C.length = 0; }); await p.mouse.click(195, 700); await sleep(200);
    check("O3. and when the real click comes after all, once is enough", J(await p.evaluate(() => C)) === "[]", J(await p.evaluate(() => C)));
    await sleep(900); await p.evaluate(() => { C.length = 0; }); await touch("#plain"); await sleep(700); check("O4. with nothing open, a tap is only a tap", J(await p.evaluate(() => C)) === "[]", J(await p.evaluate(() => C))); await done(p);
  }

  async function partP() {
    const post = (id, o) => Object.assign({ id, kind: "text", intent: "share", status: "published", mine: true, body: "Glazing night: the new mug collection is out.", author: { id: ME, name: NAMES[ME], username: "rose", link: "/@rose" }, photos: [], like_count: 12, comment_count: 3, save_count: 2, share_count: 1, liked: false, saved: false, published_at: new Date(Date.now() - 36e5).toISOString() }, o || {});
    const yt = { kind: "video", video: { kind: "link", provider: "youtube", embed_url: "https://www.youtube-nocookie.com/embed/abcdefghijk", url: "https://youtu.be/abcdefghijk", thumbnail_url: null } };
    const feed = async (list, full, size) => { const p = await W.open(ME, "__feed.html", size || vp, size && size.width > 1000 ? false : undefined); await sleep(250); await p.evaluate(a => { const f = document.getElementById("feed"); window.BFFeed.addStyle(); if (a.full) { document.body.appendChild(f); f.classList.add("is-full"); } a.list.forEach(x => f.appendChild(window.BFFeed.postEl(x))); }, { list, full }); await sleep(900); return p; };
    let p = await feed([post(u(901))], true); const bag = await until(() => on(p, ".bfp-bagslot button"), 6000), gear = await p.evaluate(() => document.querySelectorAll(".bfsl-gear").length), label = await p.evaluate(() => { const b = document.querySelector(".bfp-bagslot button"); return b && b.getAttribute("aria-label"); });
    check("P1. your own post shows your support bag, and no gear", bag && label === "Your support bag. Open your Gifts." && gear === 0, J([bag, label, gear]));
    await p.route("**/gifts.html*", r => r.fulfill({ contentType: "text/html", body: "gifts" })); await p.evaluate(() => document.querySelector(".bfp-bagslot button").click());
    check("P2. your tap on it opens your Gifts page", await until(() => /\/gifts\.html/.test(p.url()), 5000), p.url()); await done(p);
    for (const [full, size] of [[true, { width: 390, height: 844 }], [true, { width: 360, height: 640 }], [false, { width: 390, height: 844 }], [false, { width: 1440, height: 900 }]]) {
      p = await feed([post(u(902), yt)], full, size); const r = await p.evaluate(() => { const v = document.querySelector(".bfp-video .bfp-vthumb, .bfp-video iframe"); if (!v) return ["no player"]; const b = v.getBoundingClientRect(), out = [Math.round(b.width), Math.round(b.height)];
        const rng = document.createRange(); document.querySelectorAll(".bfp-act,.bfp-rail-av,.bfp-mute,.bfp-vtag,.bfp-name,.bfp-text,.bfsl-reach,.bfp-bagslot button,.bfp-menu button").forEach(e => { rng.selectNodeContents(e); let q = e.getBoundingClientRect(); if (/name|text/.test(e.className)) q = rng.getBoundingClientRect(); if (q.width && q.height && q.left < b.right - 1 && b.left < q.right - 1 && q.top < b.bottom - 1 && b.top < q.bottom - 1) out.push(e.className); }); return out; });
      check("P3. " + size.width + (full ? ", full screen" : ", a card") + ": YouTube's player is at least 200 x 200, 16:9 or taller, and nothing of the app's lies over it", r.length === 2 && r[0] >= 200 && r[1] >= 200 && r[0] / r[1] < 1.8, J(r)); await done(p);
    }
  }

  function partS() {
    const has = (f, x) => (FILES[f] || "").indexOf(x) !== -1;
    check("S1. every app page loads it (scripts/bf-theme.js), the seller and listing pages by their own tag, and it is kept for offline", has(TH, `s.src = "/scripts/bf-back.js"`) && [LS, SE].every(f => has(f, '<script src="/scripts/bf-back.js"')) && has(SW, `"/scripts/bf-back.js"`));
    const bring = `if (!window.BFBack && !document.querySelector('script[src*="bf-back.js"]')) { var _bfBack = document.createElement("script"); _bfBack.src = "/scripts/bf-back.js";`;
    check("S1b. Termaximus and the Guide bring it to a page that has not loaded it", has(TP, bring) && has(TG, bring));
    const fade = "linear-gradient(#000 0,#000 50%,rgba(0,0,0,.55) 75%,transparent 100%)";
    check("S2. the profile's banner fades in every layout: the phone's rule and a desktop's, no layout without it but Blank and Minimal", has(SH, "mask-image:" + fade) && !/mask-image:none/.test((FILES[SH] || "").replace(/\/\/[^\n]*/g, "")) && has(PR, "html:not([data-pd-banner-blank=on]):not([data-pd-layout=minimal]) .pf-banner") && has(PR, "mask-image: " + fade));
    check("S3. the AI Mailbox is the page's own child, in front of its cover, and the cover takes the tap that closes it", has(DS, "document.body.appendChild(aiMailboxPanel)") && /body\.ai-mailbox-open::before \{[^}]*pointer-events: auto !important/.test(FILES[DS] || ""));
  }
})();
