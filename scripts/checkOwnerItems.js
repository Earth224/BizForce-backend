"use strict";
/* checkOwnerItems.js - FIX2 2026-12-29: the owner's eight items, in headless Chromium over the in-memory world (scripts/_pifxWorld.js). BEFORE: none.

     D  dropdowns: dark with light words and readable options even where a page says nothing, a page's own colours win, Safari's own rule
     G  the Guide's tab: every line that began under it has room, on phones and on tablets, on the right in Arabic
     M  the music window: a finger near a small key presses the nearest one, a mouse does not, Seek answers beside its bar
     W  Termaximus goes under an open window and comes back
     Q  the digital card: no QR box and a note until the card has a link
     B  a desktop post's support bag: its place, its size, its window, your own, none when Support is off; a phone's post as it was
     S  the Live's words, and their translations

   No network, no model. PART=D,M runs only those; MUTATE=<name> applies one mutation. */
const H = require("./_p21Harness");
const TH = "scripts/bf-theme.js", PH = "css/bf-phone.css", TG = "scripts/termaximus-guide.js", BX = "scripts/bf-boombox.js", BK = "scripts/bf-back.js", TP = "scripts/termaximus-presence.js", DC = "digital-cards.html", FD = "scripts/bf-feed.js", BG = "scripts/bf-bag.js", LV = "scripts/bf-live.js";
const DICT = ["es", "ar", "zh"].flatMap(l => ["i18n/" + l + "/shared.json", "i18n/" + l + "/digital-cards.json"]);
const MUTATIONS = {
  "d-no-rule": [[TH, "sel.textContent = SELECTS;", ""]],
  "d-options-white": [[TH, ":where(select) :where(option,optgroup){background-color:#0b1020;color:#e8e8ff}", ""]],
  "d-beats-the-page": [[TH, ":where(select){color-scheme:dark;background-color:#0b1020;color:#e8e8ff}", "select{color-scheme:dark;background-color:#0b1020!important;color:#e8e8ff}"]],
  "d-safari-lost": [[TH, "select\" + OWN_ARROW + \"{-webkit-appearance:none!important;appearance:none!important;", "select\" + OWN_ARROW + \"{"]],
  "g-phone-line": [[PH, "  #autonomyNote { padding-inline-start: 16px; }\n", ""]],
  "g-tablet-line": [[TG, "#lessons > .small, #lessonList > .state,", "#lessons > .nothing,"]],
  "g-left-only": [[PH, "#mbPrivacyLine, #mbAttachLine { padding-inline-start: 16px; }", "#mbPrivacyLine, #mbAttachLine { padding-left: 16px; }"]],
  "g-exec-footer": [[PH, "  body:has(#execDeck) .bf-legal-footer nav {", "  body:has(#nothing) .bf-legal-footer nav {"]],
  "g-exec-footer-arabic": [[PH, "html[dir=\"rtl\"] body:has(#execDeck) .bf-legal-footer nav {", "html[dir=\"rtl\"] body:has(#nothing) .bf-legal-footer nav {"]],
  "g-hq-line": [[PH, "#aiTaskSection > .bf-section-header > .bf-section-title, #commandCenterSection .bf-section-header-copy", "#aiTaskSection > .nothing, #commandCenterSection .bf-section-header-copy"]],
  "g-card-line": [[PH, "#cardEdTabs .cust-lbl, #cardEdTabs .ed-note,", "#cardEdTabs .cust-lbl,"]],
  "g-hq-tablet": [[TG, "#aiTaskSection > .bf-section-header > .bf-section-title,", "#aiTaskSection > .nothing,"]],
  "m-not-nearest": [[BX, "if (d < far) { far = d; best = k; }", "best = k;"]],
  "m-mouse-too": [[BX, "finger = e.pointerType === \"touch\" &&", "finger = "]],
  "m-moved-click": [[BX, "x = finger.x, y = finger.y;", "x = e.clientX, y = e.clientY;"]],
  "m-seek-deaf": [[BX, "best.dispatchEvent(new Event(\"input\", { bubbles: true }));", ""]],
  "w-stays-over": [[TP, "html.bf-window-open #tmx-presence-root { z-index: var(--bf-window-z, 46) !important; }", ""]],
  "w-never-back": [[BK, "html.classList.toggle(\"bf-window-open\", w.length > 0);", "if (w.length) html.classList.add(\"bf-window-open\");"]],
  "w-one-too-high": [[BK, "String(low - 1)", "String(low + 1)"]],
  "q-empty-box": [[DC, "!showQr || !cardQrUrl()", "!showQr"]],
  "q-no-note": [[DC, "if (sn) sn.hidden = !!cardQrUrl();", ""]],
  "q-not-told": [[DC, "  applyQrSettings();   // FIX2", "  // FIX2"]],
  "b-after-time": [[FD, "      bagSlot(p, \"bfp-bagact\") +   // FIX2 2026-12-29: BEFORE: none\n", ""]],
  "b-size": [[FD, "size: row ? 40 : 46", "size: 46"]],
  "b-bottom-sheet": [[FD, "usdOnly: true, win: row,", "usdOnly: true,"]],
  "b-on-phone": [[FD, ".bfp-feed.is-full .bfp-bagact{display:none}", ".bfp-feed.is-full .x{display:none}"]],
  "b-card-row-lost": [[BG, "o.liveBag || o.win", "o.liveBag"]],
  "b-own-gives": [[FD, `if (own) { location.href = "/gifts.html"; return; }`, ``]],
  "s-old-words": [[LV, "send you real money (USD).</span>", "send you BizCash or money.</span>"]]
};
const T = H.setup(__filename, MUTATIONS, [TH, PH, TG, BX, BK, TP, DC, FD, BG, LV].concat(DICT));
const { finish, J, MUTATE, FILES } = T;
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T), { ME, OTHER, NAMES, u, sleep } = P;
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["D", "G", "M", "W", "Q", "B", "S"];
const until = async (fn, ms) => { for (let i = 0; i < (ms || 4000) / 60; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(60); } return false; };
const HEAD = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">';
FILES["__sel.html"] = HEAD + '<style>#own{background:#102a44;color:#ffffff}</style><script src="/scripts/bf-theme.js"></script></head><body><select id="bare"><option>One</option><option disabled>Two</option></select><select id="own"><option>One</option></select></body></html>';
FILES["__music.html"] = HEAD + '</head><body style="margin:0;background:#070b18"><script>window.API_URL=location.origin;</script></body></html>';
FILES["__win.html"] = HEAD + '<style>body{margin:0;min-height:900px}.modal-overlay{position:fixed;inset:0;z-index:200;display:none}.modal-overlay.open{display:block}.low{position:fixed;inset:0;z-index:30;display:none}.low.on{display:block}</style></head><body><button id="a">Open</button><button id="b">Low</button><div class="modal-overlay" id="m"><button class="modal-close" id="x">x</button></div><div class="low" id="l" aria-modal="true"><button id="lx">x</button></div><div id="tmx-presence-root" style="position:fixed;width:50px;height:50px"></div>' +
  '<script>var $=function(i){return document.getElementById(i)};$("a").onclick=function(){$("m").classList.add("open")};$("x").onclick=function(){$("m").classList.remove("open")};$("b").onclick=function(){$("l").classList.add("on")};$("lx").onclick=function(){$("l").classList.remove("on")}</script><script src="/scripts/bf-back.js"></script></body></html>';
FILES["__feed.html"] = HEAD + '<link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css"><style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;background:#070b18;color:#e8e8ff}#w{max-width:640px;margin:0 auto}</style></head><body><div id="w"><div class="bfp-feed" id="feed"></div></div><script>window.API_URL=location.origin;</script><script src="/scripts/bf-safety.js"></script><script src="/scripts/bf-feed.js"></script></body></html>';

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.jwt = true; W.W.quick = true; W.W.store = {};
  const OFF = u(77);
  W.W.extra = [["GET", /^\/api\/support\/of\/([0-9a-f-]{36})$/, (...a) => ({ status: 200, body: a.some(x => { try { return (J(x) + String(x)).indexOf(OFF) !== -1; } catch (e) { return false; } }) ? { on: false, links: [] } : { on: true, links: [{ provider: "paypal", label: "PayPal", url: "https://paypal.me/x" }] } })]];
  const phone = { width: 390, height: 844 }, desk = { width: 1440, height: 900 }, done = p => p.context().close().catch(() => null);
  try {
    for (const k of PARTS) await ({ D, G, M, W: Win, Q, B, S })[k]();
    const real = W.errs.filter(e => !/getUserMedia/.test(e)); check("N1. the pages raised no script error", real.length === 0, J(real.slice(0, 4)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 700)); }
  finally { await W.stop(); }
  finish();

  async function D() {
    const p = await W.open(ME, "__sel.html", desk, false); await sleep(400);
    const r = await p.evaluate(() => { const c = q => { const s = getComputedStyle(document.querySelector(q)); return [s.backgroundColor, s.color]; }; return { bare: c("#bare"), opt: c("#bare option"), dis: c("#bare option:disabled"), own: c("#own"), scheme: getComputedStyle(document.getElementById("bare")).colorScheme, css: (document.getElementById("bf-select-rule") || {}).textContent || "" }; });
    check("D1. a dropdown no page styles is dark with light words, and so are its options", r.scheme === "dark" && J(r.bare) === J(["rgb(11, 16, 32)", "rgb(232, 232, 255)"]) && J(r.opt) === J(r.bare) && r.dis[0] === r.bare[0], J(r).slice(0, 400));
    check("D2. a page's own colours win", J(r.own) === J(["rgb(16, 42, 68)", "rgb(255, 255, 255)"]), J(r.own));
    check("D3. Safari alone draws it from the page, with its arrow, on the left in Arabic; the dropdowns that draw their own arrow are left alone", /@supports \(background:-webkit-named-image\(i\)\)\{select(:not\([^)]*\]?\))+\{-webkit-appearance:none!important;appearance:none!important;/.test(r.css) && /html\[dir=rtl\] select[^{]*\{background-position:left 10px center!important/.test(r.css) && [".cust-select", ".bp-select", ".sf-control", ".sales-pipeline-item-select", ".oracle-profile-num-select"].every(c => r.css.indexOf(":not(" + c + ")") !== -1)); await done(p);
  }
  function G() {
    const phoneCss = FILES[PH], tab = FILES[TG].slice(FILES[TG].indexOf("@media (min-width: 761px) and (max-width: 1231px)"), FILES[TG].indexOf("#tmx-guide-root.tmx-guide-free .tmx-guide-section--insights { display: none; }"));
    const L = ["#paneDocuments .newdoc-strip-head", "#paneEbook .template-cat-head", ".coverlib-header > div > .ebook-title", ".crm-filter-group:has(> #statusFilterLabel)", ".iv-toolbar > #itemCount", "#itemPager", "#lessons > .small", "#lessonList > .state", "#scoreList > .state", "#mbPrivacyLine", "#mbAttachLine", ".ml-bar > #mlUsage", "#mlStripNote", "#mlLinkNote", "#mlGrid > .ml-empty", "#autonomyNote", ".page:has(#neverExported) > .lede", ".page:has(#neverExported) > #loadStatus"];
    const room = (css, q) => css.split("}").some(b => { const i = b.lastIndexOf("{"); return i !== -1 && b.slice(0, i).replace(/\/\*[\s\S]*?\*\//g, "").replace(/["\n]/g, " ").split(/,(?![^(]*\))/).some(s => s.trim() === q || s.trim().endsWith("{ " + q)) && /padding-inline(-start)?: (10|16|24)px/.test(b.slice(i)); });
    const no = L.filter(q => !room(phoneCss, q)), no2 = L.filter(q => !room(tab, q));
    check("G1. on a phone each of these lines begins clear of the Guide's tab, on whichever side it is", no.length === 0 && /#lrList \.lr-empty \{ padding-inline-start: 16px/.test(phoneCss), J(no)); check("G2. and on a tablet", no2.length === 0, J(no2));
    /* FT2 2026-12-31: the Executive Agent page's footer. BEFORE: not held */
    const ex = ["  body:has(#execDeck) .bf-legal-footer nav { padding-inline-start: clamp(0px, calc((390px - 100vw) * 99), 16px); }", "  html[dir=\"rtl\"] body:has(#execDeck) .bf-legal-footer nav { padding-inline-start: 16px; }"].map(l => phoneCss.split(l).length === 2);
    check("G4. the Executive Agent page's footer has the same room beside the Guide's tab (English on the narrowest phones, Arabic on every phone)", ex.every(Boolean), J(ex));
    /* FT 2026-12-30: HQ's four headings and the Digital Cards editor. BEFORE: not held */
    const HQ = ["#hqViewRow > #hqSetTitle", "#aiTaskSection > .bf-section-header > .bf-section-title", "#commandCenterSection .bf-section-header-copy > .bf-section-title", "#commandCenterSection .bf-section-header #ccStatus"], CARD = [".preview-panel:has(#cardEdTabs) .preview-label", ".preview-panel:has(#cardEdTabs) > #saveStatus", "#cardEdTabs .cust-lbl", "#cardEdTabs .ed-note", "#cardEdTabs #stillImgName", "#cardEdTabs .media-ctrl-row", "#cardEdTabs .qr-show-row"];
    const no3 = HQ.concat(CARD).filter(q => !room(phoneCss, q)), no4 = HQ.slice(1, 3).filter(q => !room(tab, q)); check("G3. HQ's four headings and the card editor's lines too, on a phone; HQ's two wide ones on a tablet", no3.length === 0 && no4.length === 0, J([no3, no4]));
  }
  async function M() {
    for (const touch of [true, false]) { const p = await W.open(ME, "music-popout.html", touch ? phone : desk, touch); await until(() => p.evaluate(() => !!document.querySelector(".bbx-keys button")), 9000); await sleep(900);
      const at = await p.evaluate(() => { window.G = []; document.querySelectorAll(".bbx").forEach(b => b.addEventListener("click", e => { const k = e.target.closest("button"); if (k) { G.push(k.dataset.act); e.stopPropagation(); e.preventDefault(); } }, true)); const s = document.querySelector(".bfm-seek"); s.setAttribute("max", "200"); Object.defineProperty(s, "max", { get: () => "200", set: () => {} }); /* no track here: the page would set it back to 0 */ s.value = "20"; s.addEventListener("input", () => G.push("seek " + Math.round(+s.value))); const o = {}; document.querySelectorAll(".bbx-keys button,.bfm-seek").forEach(k => { const r = k.getBoundingClientRect(); o[k.dataset.act || "seek"] = [r.left + r.width / 2, r.top + r.height / 2, r.width]; }); return o; });
      const press = async (x, y) => { await p.evaluate(() => { G.length = 0; const s = document.querySelector(".bfm-seek"); s.max = "200"; s.value = "20"; }); if (touch) await p.touchscreen.tap(x, y); else await p.mouse.click(x, y); await sleep(250); return p.evaluate(() => G.join()); };
      if (!touch) { const r = await press(at.stop[0], at.stop[1] - 21); check("M3. a mouse is as it was: only a click on the key itself", r === "" || at.stop[2] > 40, r); await done(p); continue; }
      const got = []; for (const k of ["prev", "toggle", "stop", "next"]) for (const dy of [-20, 0, 20]) { const r = await press(at[k][0], at[k][1] + dy); if (r !== k) got.push([k, dy, r]); }
      check("M1. a finger up to 20 px above or below a small key presses that key", got.length === 0, J(got));
      /* the browser moves a click onto a neighbour; where the finger went down decides */
      const moved = await p.evaluate(a => { G.length = 0; const box = document.querySelector(".bbx"), n = document.querySelector("[data-act=prev]"); return [a.stop, a.prev].length; }, at); const r2 = await press((at.toggle[0] + at.stop[0]) / 2 + 3, at.stop[1] + 20);
      check("M2. between two keys the nearer one answers, wherever the browser puts the click", moved === 2 && r2 === "stop", r2);
      const s = await press(at.seek[0], at.seek[1] - 21); check("M4. a tap 21 px above the Seek bar's middle seeks to the middle", /^seek (9\d|10\d|11\d)$/.test(s), s); await done(p); }
    const c = FILES[BX]; check("M5. the finger's own place is what is measured, not the click's", /x = finger\.x, y = finger\.y;/.test(c));
  }
  async function Win() {
    const p = await W.open(ME, "__win.html", { width: 1024, height: 768 }, false); await sleep(300);
    const css = (FILES[TP].match(/html\.bf-window-open #tmx-presence-root \{[^}]*\}/) || [""])[0]; await p.addStyleTag({ content: "#tmx-presence-root{z-index:2147483647}" + css });
    const z = () => p.evaluate(() => [getComputedStyle(document.getElementById("tmx-presence-root")).zIndex, document.documentElement.classList.contains("bf-window-open")]);
    const a = await z(); await p.click("#a"); await sleep(400); const b = await z(); await p.click("#x"); const back = await until(async () => J(await z()) === J(a), 3000);
    check("W1. a window opens: Termaximus is under it; it closes: Termaximus is back on top", J(a) === '["2147483647",false]' && J(b) === '["46",true]' && back, J([a, b, await z()]));
    await p.click("#b"); await sleep(400); const c = await z(); await p.click("#lx"); check("W2. a window on a low layer of its own: Termaximus is under that too", J(c) === '["29",true]' && await until(async () => J(await z()) === J(a), 3000), J(c)); await done(p);
  }
  async function Q() {
    const p = await W.open(ME, "digital-cards.html", desk, false); await until(() => p.evaluate(() => typeof setShowQr === "function" && !!document.getElementById("cardPreview")), 9000); await sleep(1200);
    const st = () => p.evaluate(() => [document.getElementById("cardPreview").classList.contains("qr-off"), document.getElementById("qrSaveNote").hidden, document.getElementById("qrSaveNote").textContent]);
    const [a, b, c] = [await p.evaluate(() => { activeSlug = null; activeShareToken = null; setShowQr(true); }).then(() => sleep(300)).then(st), await p.evaluate(() => { activeShareToken = "stand-in"; generateQR(); }).then(() => sleep(500)).then(st), await p.evaluate(() => setShowQr(false)).then(st)];
    check("Q1. not saved yet: no QR box even when it is on, and the note says why", a[0] === true && a[1] === false && a[2] === "Save your card to get its QR.", J(a));
    check("Q2. saved: the box is there and the note is gone; switched off: no box and no note", J(b.slice(0, 2)) === "[false,true]" && J(c.slice(0, 2)) === "[true,true]", J([b, c])); await done(p);
  }
  async function B() {
    const post = (id, who, mine) => ({ id, kind: "text", intent: "share", status: "published", mine, body: "Glazing night.", author: { id: who, name: mine ? NAMES[ME] : "Lee Ceramics", username: "lee", link: "/@lee" }, photos: [], like_count: 12, comment_count: 3, save_count: 2, share_count: 1, liked: false, saved: false, published_at: new Date(Date.now() - 36e5).toISOString() });
    const feed = async size => { const p = await W.open(ME, "__feed.html", size, size === phone ? undefined : false); await sleep(250); await p.evaluate(a => { const f = document.getElementById("feed"); window.BFFeed.addStyle(); document.body.appendChild(f); f.classList.add("is-full"); a.forEach(x => f.appendChild(window.BFFeed.postEl(x))); }, [post(u(901), OTHER, false), post(u(902), ME, true), post(u(903), OFF, false)]); await until(() => p.evaluate(() => document.querySelectorAll(".bfp-bagact button,.bfp-bagact .bfbg-bag").length >= 2), 6000); await sleep(300); return p; };
    let p = await feed(desk); const row = await p.evaluate(() => [...document.querySelectorAll(".bfp-actions")].map(a => { const v = [...a.children].filter(x => x.getClientRects().length), i = v.findIndex(x => x.classList.contains("bfp-bagact")), b = i === -1 ? null : v[i].firstChild.getBoundingClientRect(); return i === -1 ? null : [v[i - 1].dataset.act, v[i + 1].className, Math.round(b.width), Math.round(b.height)]; }));
    check("B1. a desktop post: the bag right after Share and before the time, 40 px; none when that member's Support is off", J(row) === J([["share", "bfp-time", 40, 40], ["share", "bfp-time", 40, 40], null]), J(row));
    const press = n => p.evaluate(i => (document.querySelectorAll(".bfp-bagact")[i].firstChild).click(), n); const how = [];
    for (const k of ["x", "outside", "back", "escape"]) { await press(0); await sleep(500); const o = await p.evaluate(() => { const s = document.querySelector(".bfbg-sheet"); if (!s) return null; const r = s.getBoundingClientRect(); return [Math.abs((r.top + r.bottom) / 2 - innerHeight / 2) < 4, Math.abs((r.left + r.right) / 2 - innerWidth / 2) < 12, Math.round(r.width), /Card or Apple Pay/.test(s.textContent) && /once Stripe is connected/.test(s.textContent) && /USD/.test(s.textContent), !s.querySelector("[data-amt]")]; });
      if (k === "x") await p.evaluate(() => document.getElementById("bfbgX").click()); else if (k === "outside") await p.mouse.click(20, 450); else if (k === "back") await p.goBack().catch(() => null); else await p.keyboard.press("Escape"); const shut = await until(() => p.evaluate(() => !document.querySelector(".bfbg-sheet")), 3000); await sleep(400); how.push([k, o, shut && /__feed/.test(p.url())]); }
    check("B2. a visitor's click opens the USD window in the centre, with the greyed card row; the X, a click outside, Back and Escape each close it", how.every(h => J(h[1]) === "[true,true,480,true,true]" && h[2]), J(how));
    await p.route("**/gifts.html*", r => r.fulfill({ contentType: "text/html", body: "gifts" })); await press(1); check("B3. your own opens your Gifts page", await until(() => /\/gifts\.html/.test(p.url()), 5000), p.url()); await done(p);
    p = await feed(phone); const ph = await p.evaluate(() => [[...document.querySelectorAll(".bfp-bagact")].filter(x => x.getClientRects().length).length, [...document.querySelectorAll(".bfp-bagslot")].filter(x => x.firstChild).map(x => Math.round(x.firstChild.getBoundingClientRect().width))]); check("B4. a phone's post keeps its one bag above the photo, 46 px, and none in the row", ph[0] === 0 && J(ph[1]) === "[46,46]", J(ph)); await done(p);
  }
  function S() {
    const w = "Viewers tap it to send you real money (USD).", n = "Save your card to get its QR.", d = l => Object.assign({}, JSON.parse(FILES["i18n/" + l + "/shared.json"]), JSON.parse(FILES["i18n/" + l + "/digital-cards.json"]));
    check("S1. the On screen sheet says real money only", FILES[LV].indexOf("'<span class=\"bflv-muted\">" + w + "</span>") !== -1 && !/<span class="bflv-muted">Viewers tap it to send you BizCash/.test(FILES[LV]));
    check("S2. both new lines are in Spanish, Arabic and Chinese", ["es", "ar", "zh"].every(l => { const x = d(l); return x[w] && x[n] && x[w] !== w && x[n] !== n; }));
  }
})();