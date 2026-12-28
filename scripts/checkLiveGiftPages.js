"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkLiveGiftPages.js - GIFT 2026-12-28: Live gifts in real USD on the
   pages (spec-25), in headless Chromium over the in-memory world
   (scripts/_pifxWorld.js) and the real lib/liveGiftClaims.js,
   lib/usdClaims.js and lib/liveRoom.js. BEFORE: none.

      F  the files: the approved effects are carried over, names go in as
         text, no filter on a picture, nothing loads on another page
      O  the switch off: the Gifts button is what it was, nothing loads
      V  the gift sheet at 360, 390, 430 and 1440: opens, closes by X, by a
         tap outside, by Back and by Escape; gift, how many, provider, "Did
         you send it?", "I sent it", "Sent to ... to confirm"; no wallets;
         the support bag
      H  the host's prompt: only the host, the picture, both buttons; after
         Received the same effect plays on a second screen
      E  all eight effects start to finish, the big ones one at a time and
         in order, nothing left, taps still reach the Live's controls; the
         sound follows the mute; Arabic lanes on the right; reduced motion
      G  the Gifts page: tiles, switch, rows, Waiting to confirm, the empty
         line; its row in Support settings; the "Gift received" notice
      L  Spanish, Arabic and Chinese: every word of the page, the sheet and the
         chat line, the gifts' names and people's names as they are
      N  no page error, no other host

   No network, no payment, no provider link opened, no push, no email.
   PART=F,O,V,H,E,D,G,T,L runs only those parts. MUTATE=<name> applies one mutation.
   ═════════════════════════════════════════════════════════════════════ */
const fs = require("fs"), path = require("path"), H = require("./_p21Harness");
const LV = "scripts/bf-live.js", LG = "scripts/bf-live-gifts.js", CS = "css/bf-live-gifts.css", BG = "scripts/bf-bag.js", SU = "scripts/bf-support.js", GP = "gifts.html", SW = "sw.js";
const MUTATIONS = {
  "f-name-as-code": [[LG, "b.textContent=who;", "b.innerHTML=who;"]],
  "f-picture-filter": [[CS, ".gx{position:relative;display:block}", ".gx{position:relative;display:block;filter:drop-shadow(0 0 4px #000)}"]],
  "f-precache-pictures": [[SW, "  \"/scripts/bf-live-gifts.js\", ", "  \"/assets/live-gifts/orbit.webp\", \"/scripts/bf-live-gifts.js\", "]],
  "o-always-new": [[LV, "if (C.flags && C.flags.usd_gifts === true) return liveGiftOpen(st, btn);", "return liveGiftOpen(st, btn);"]],
  "o-loads-anyway": [[LV, "      if (d.usd_gifts === true) liveGiftReady(C);\n", "      liveGiftReady(C);\n"]],
  "v-x-dead": [[LG, "sheet.querySelector(\"#bfgxX\").addEventListener(\"click\", function () { close(); });", ""]],
  "v-outside-dead": [[LG, "scrim.addEventListener(\"click\", function () { close(); });", ""]],
  "v-back-leaves": [[LG, "if (sheet) close(true); });", "});"]],
  "v-late-back": [[LG, "  if (leaving) { after = function () { open(o); }; return; }\n", ""]],
  "v-escape-ends-live": [[LG, "{ e.preventDefault(); e.stopPropagation(); close(); }", "{ close(); }"], [LG, "document.addEventListener(\"keydown\", onKey, true);\n  scrim", "document.addEventListener(\"keydown\", onKey);\n  scrim"]],
  "v-qty-lost": [[LG, "{ gift: sel.key, qty: qty, provider: prov }", "{ gift: sel.key, qty: 1, provider: prov }"]],
  "v-ask-early": [[LG, "id=\"bfgxAsk\" hidden>", "id=\"bfgxAsk\">"], [LG, "sum(); q(\"bfgxAsk\").hidden = true;", "sum();"]],
  "v-amount-lost": [[LG, "u.replace(/\\/$/, \"\") + \"/\" + dollars;", "u;"]],
  "v-card-live": [[LG, "id=\"bfgxCard\" disabled>", "id=\"bfgxCard\">"]],
  "v-send-no-wallet": [[LG, "  if (!pays.length) {", "  if (false) {"]],
  "v-any-dead": [[LG, "\n  q(\"bfgxAny\").addEventListener(\"click\", function () { close(false, o.onBag); });", "\n  q(\"bfgxAny\").addEventListener(\"click\", function () { close(false); });"]],
  "h-no-picture": [[LV, "window.BFLiveGifts.pic(g.gift)", "\"\""]],
  "h-wrong-route": [[LV, "(gift ? \"/gift-claims/\" : \"/usd-claims/\")", "\"/usd-claims/\""]],
  "h-no-play": [[LV, "G.play(d, liveGiftCtx());", "G.name(d.gift);"]],
  "h-waiting-lost": [[LV, "if (C.host && (d.usd_confirm === true || d.usd_gifts === true)) usdWaiting(C, 0);", ""]],
  "e-late-styles": [[LG, "box.style.cssText='position:absolute;inset:0;pointer-events:none;overflow:hidden';", ""]],
  "e-plays-unstyled": [[LG, "if (l.bfReady) then(); else", "if (true) then(); else"]],
  "e-overlap": [[LG, "if(!busy)next()}", "next()}"]],
  "e-left-behind": [[LG, "setTimeout(()=>d.remove(),640)}", "}"]],
  "e-eats-taps": [[CS, ".bfgx{position:absolute;inset:0;z-index:45;pointer-events:none;", ".bfgx{position:absolute;inset:0;z-index:45;pointer-events:auto!important;"], [CS, ".bfgx .fx{position:absolute;inset:0;z-index:45;pointer-events:none;", ".bfgx .fx{position:absolute;inset:0;z-index:45;pointer-events:auto;"]],
  "e-loud-when-muted": [[LG, "&&!!(opts.canSound&&opts.canSound())}", "}"]],
  "e-stays-after-close": [[LV, "if (window.BFLiveGifts) window.BFLiveGifts.stop(); /*", "/*"]],
  "d-not-scaled": [[LG, "K=Math.min(w/390,h/844)", "K=1"]],
  "d-arabic-left": [[LG, "box.className='bfgx'+(RT?' is-rtl':'')", "box.className='bfgx'"], [LG, "box.classList.toggle('is-rtl',RT);", ""]],
  "d-reduced-moves": [[LG, "if(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)", "if(false)"]],
  "g-code-in-name": [[GP, "esc(w.name) + \" says they sent \"", "w.name + \" says they sent \""]],
  "g-wrong-route": [[GP, "(w.kind === \"gift\" ? \"/gift-claims/\" : \"/usd-claims/\")", "\"/usd-claims/\""]],
  "g-rows-shut": [[GP, "$(b.getAttribute(\"data-x\")).hidden = !open;", ""]],
  "l-gift-name-translated": [[LG, "'<b translate=\"no\">' + esc(giftName(g.key))", "'<b>' + esc(giftName(g.key))"]],
  "l-line-not-translated": [[LV, "data-i18n-yes", "data-i18n-no"]],
  "t-row-when-off": [[SU, "if (d.gifts_page === true) {", "if (true) {"]],
  "t-toast-dead": [[BG, "if (toastGo && !hosting()) window.location.href = toastGo;", ""]],
  "t-toast-ends-live": [[BG, "if (toastGo && !hosting())", "if (toastGo)"]]
};
const T = H.setup(__filename, MUTATIONS, [LV, LG, CS, BG, SU, GP, SW]);
const { finish, J, MUTATE, FILES } = T;
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T), { ME, OTHER, V4, S1, sleep } = P;
const GC = T.libRequire("./lib/liveGiftClaims"), U = T.libRequire("./lib/usdClaims");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["F", "O", "V", "H", "E", "D", "G", "T", "L"];
const until = async (fn, ms) => { for (let i = 0; i < (ms || 8000) / 100; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(100); } return false; };
const BIG = ["crown", "pyramid", "phoenix", "blacksun", "blaster"], LINKS = [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$rose", handle: "$rose" }, { provider: "paypal", label: "PayPal", url: "https://paypal.me/rose", handle: "rose" }, { provider: "zelle", label: "Zelle", url: null, handle: "rose@example.test", name: "Earth Rose" }];

(async function () {
  try { if (PARTS.includes("F")) partF(); } catch (e) { return finish(); }
  if (PARTS.length === 1 && PARTS[0] === "F") return finish();
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.quick = true;
  const D = W.W.deps, HUB = W.W.hub, sb = D.sb; let wallets = LINKS, recent = [], giftsPage = true;
  Object.assign(D.env, { ENABLE_USD_CONFIRM: "true", ENABLE_LIVE_GIFTS: "true" });
  D.now = () => new Date().toISOString(); D.usdLinks = async () => wallets; D.usdProviders = async () => wallets.map(w => w.provider);
  await sb.from("live_streams").update({ host_id: ME }).eq("id", S1);
  const SUPPORT = () => ({ links: [], headline: "", page_on: true, page_live: true, discoverable: false, providers: [{ provider: "cashapp", label: "Cash App", example: "$cashtag" }], max_links: 5 });
  W.W.extra = [
    ["GET", /^\/api\/live\/([^/]+)\/gift-sheet$/, (who, m) => GC.sheet(D, who, m[1])], ["POST", /^\/api\/live\/([^/]+)\/gift-claims$/, (who, m, b) => GC.claim(D, HUB, who, m[1], b)],
    ["GET", /^\/api\/live\/([^/]+)\/gift-claims$/, (who, m) => GC.pending(D, HUB, who, m[1])], ["POST", /^\/api\/live\/([^/]+)\/gift-claims\/([^/]+)\/decide$/, (who, m, b) => GC.decide(D, HUB, who, m[1], m[2], b)],
    ["GET", /^\/api\/live-gifts\/page$/, who => GC.page(D, who, "America/Los_Angeles")], ["POST", /^\/api\/live\/([^/]+)\/bag$/, (who, m, b) => P.R.bag(D, HUB, who, m[1], b)],
    ["GET", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m) => U.pending(D, HUB, who, m[1])], ["POST", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m, b) => U.claim(D, HUB, who, m[1], b)],
    ["POST", /^\/api\/live\/([^/]+)\/usd-claims\/([^/]+)\/decide$/, (who, m, b) => U.decide(D, HUB, who, m[1], m[2], b)],
    ["GET", /^\/api\/support\/me$/, () => ({ status: 200, body: Object.assign(SUPPORT(), giftsPage ? { gifts_page: true } : {}) })],
    ["GET", /^\/api\/gifts\/recent$/, () => ({ status: 200, body: Object.assign({ gifts: recent, sounds: true }, giftsPage ? { page: true } : {}) })]
  ];
  const calls = (m, re, from) => (W.W.calls || []).slice(from || 0).filter(c => c.m === m && re.test(c.p)), mark = () => (W.W.calls || []).length;
  const pages = [], open = async (who, file, vp, phone) => { while (pages.length > 1) await pages.shift().context().close().catch(() => null); const p = await W.open(who, file, vp, phone); pages.push(p); return p; };
  const watching = async (who, vp, phone, first) => { const v = await open(who, "__stage_live.html?as=" + who, vp, phone); if (first) await first(v); await v.evaluate(id => window.BFLive.watch(id), S1); await v.waitForSelector(phone === false ? ".bfdk-gb" : ".bflv-gift", { timeout: 20000 }); return v; };
  const ready = v => until(() => v.evaluate(() => !!(window.BFLiveGifts && window.BFLiveGifts._state().mounted)), 12000);
  // this machine sometimes holds a page's own files for half a minute: a screen whose gift script has not come is opened afresh, three times at most
  const live = async (who, vp, phone, first) => { let v; for (let i = 0; i < 3; i++) { v = await watching(who, vp, phone, first); if (await ready(v)) return v; } return v; };
  const on = v => v.evaluate(() => ({ sheet: !!document.getElementById("bfgxSheet"), scrim: !!document.getElementById("bfgxScrim"), live: !!(window.BFLive.state().watching && document.querySelector("#bflvVideo")), step: !!(history.state && history.state.bfgxSheet) }));
  const openSheet = async (v, desk) => { await v.evaluate(s => document.querySelector(s).click(), desk ? ".bfdk-gb" : ".bflv-gift"); return until(() => v.evaluate(() => !!document.querySelector("#bfgxGrid,#bfgxNone")), 10000); };
  // the Gifts page, opened again (three times at most) when this machine holds its first answers back
  const gifts = async (who, vp, phone, ok) => { let g; for (let i = 0; i < 3; i++) { g = await open(who, "gifts.html", vp, phone); if (await until(() => g.evaluate(ok), 15000)) break; } return g; };
  const shot = async (p, n) => { if (process.env.SHOTS) await p.screenshot({ path: path.join(process.env.SHOTS, n + ".png") }).catch(() => null); };
  try {
    if (PARTS.includes("O")) await partO();
    if (PARTS.includes("V")) await partV();
    if (PARTS.includes("H")) await partH();
    if (PARTS.includes("E")) await partE();
    if (PARTS.includes("D")) await partD();
    if (PARTS.includes("G")) await partG();
    if (PARTS.includes("T")) await partT();
    if (PARTS.includes("L")) await partL();
    check("N1. the pages raised no script error", W.errs.length === 0 && W.W.errors.length === 0, J([W.errs.slice(0, 4), W.W.errors.slice(0, 2)]));
    check("N2. nothing asked another host", P.outside.filter(h => !/^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)).length === 0, J([...new Set(P.outside)].slice(0, 5)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();

  /* ── O: the switch off ── */
  async function partO() {
    delete D.env.ENABLE_LIVE_GIFTS;
    const v = await watching(V4); await sleep(1500); const n = mark();
    await v.evaluate(() => { window.BFFeed.cosSheet = o => { window.__old = o.id; return { el: document.createElement("div"), close() {} }; }; document.querySelector(".bflv-gift").click(); }); await until(() => v.evaluate(() => window.__old === "bfcs-gifts"), 12000);
    const s = await v.evaluate(() => ({ old: window.__old === "bfcs-gifts", fresh: !!document.getElementById("bfgxSheet"), js: !!window.BFLiveGifts, css: !!document.getElementById("bfgxCss"), pics: performance.getEntriesByType("resource").filter(r => /live-gifts/.test(r.name)).length }));
    check("O1. with the switch off the Gifts button opens what it opened before, and nothing of this feature loads", s.old && !s.fresh && !s.js && !s.css && s.pics === 0 && calls("GET", /gift-(sheet|claims)$/, n).length === 0, J(s));
    const g = await gifts(ME, null, undefined, () => /not turned on/.test(document.getElementById("line").textContent));
    check("O2. the Gifts page says it is not turned on, and shows nothing", await g.evaluate(() => /Gifts are not turned on yet\./.test(document.getElementById("line").textContent) && document.getElementById("view").hidden && document.getElementById("ownTag").hidden));
    D.env.ENABLE_LIVE_GIFTS = "true";
  }

  /* ── V: the sheet ── */
  async function partV() {
    for (const [w, h, desk] of [[360, 740], [390, 844], [430, 932], [1440, 900, true]]) {
      const at = " (" + w + ")", v = await live(V4, { width: w, height: h }, desk ? false : undefined);
      check("V1. Gifts opens \"Send a gift\"" + at, await openSheet(v, desk)); await sleep(200); await shot(v, "sheet1-" + w);
      const s1 = await v.evaluate(() => { const s = document.getElementById("bfgxSheet"), r = s.getBoundingClientRect(), g = [...s.querySelectorAll(".gi")], b = g.map(x => x.getBoundingClientRect()); return { names: g.map(x => x.querySelector("b").textContent + " " + x.querySelector("span").textContent).join(","), send: s.querySelector("#bfgxSend").textContent, pressed: g.findIndex(x => x.getAttribute("aria-pressed") === "true"), pics: [...s.querySelectorAll(".gi img")].filter(i => i.complete && i.naturalWidth > 0).length, all: s.querySelectorAll(".gi img").length, wide: s.scrollWidth <= s.clientWidth + 1, in: r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight + 1, four: b.filter(x => Math.abs(x.top - b[0].top) < 2).length, text: s.textContent }; });
      check("V2. the eight gifts, cheapest first, four to a row, their pictures and prices, the gold button" + at, s1.names === "Spark $1,Black Opal $5,Orbit $8,Gold Crown $12,Pyramid $15,Black Sun $20,Cash Blaster $25,Phoenix $25" && s1.send === "Send Spark, $1" && s1.pressed === 0 && s1.pics === s1.all && s1.four === 4 && s1.wide && s1.in && /To Earth Rose/.test(s1.text) && /Real USD, straight to Earth Rose/.test(s1.text), J(s1));
      const shut = async () => { await sleep(350); const x = await on(v); return !x.sheet && !x.scrim && x.live && !x.step; };
      const ways = {};
      await v.evaluate(() => document.getElementById("bfgxX").click()); ways.x = await shut();
      await openSheet(v, desk); await v.mouse.click(12, 60); ways.outside = await shut();
      await openSheet(v, desk); await v.evaluate(() => history.back()); ways.back = await shut();
      await openSheet(v, desk); await v.keyboard.press("Escape"); ways.escape = await shut();
      check("V3. it closes by X, by a tap outside, by Back and by Escape, and the Live stays on each time" + at, ways.x && ways.outside && ways.back && ways.escape, J(ways));
      if (w === 390) {
        await openSheet(v); await v.evaluate(() => { document.getElementById("bfgxX").click(); document.querySelector(".bflv-gift").click(); }); await sleep(900); const again = await on(v);
        check("V3b. closed and opened again at once, it stays open", again.sheet && again.live && again.step, J(again)); await v.evaluate(() => { const x = document.getElementById("bfgxX"); if (x) x.click(); }); await shut();
      }
      await openSheet(v, desk);
      await v.evaluate(() => { document.querySelector('[data-g="orbit"]').click(); }); const send = await v.evaluate(() => document.getElementById("bfgxSend").textContent);
      await v.evaluate(() => document.getElementById("bfgxSend").click());
      const q1 = await v.evaluate(() => document.getElementById("bfgxSum").textContent); await v.evaluate(() => document.querySelector('[data-q="5"]').click());
      const s2 = await v.evaluate(() => { const s = document.getElementById("bfgxSheet"), c = document.getElementById("bfgxCard"); return { sum: document.getElementById("bfgxSum").textContent, rows: [...s.querySelectorAll("#bfgx2 .bfbg-pay")].map(x => x.textContent.trim()), cash: s.querySelector('[data-gprov="cashapp"]').href, pay: s.querySelector('[data-gprov="paypal"]').href, blank: s.querySelector('[data-gprov="paypal"]').target + s.querySelector('[data-gprov="paypal"]').rel, ask: document.getElementById("bfgxAsk").hidden, card: c.disabled && Number(getComputedStyle(c).opacity) < 0.6, wide: s.scrollWidth <= s.clientWidth + 1, note: s.textContent }; });
      await shot(v, "sheet2-" + w);
      check("V4. how many (x1, x5, x10) and the total follow the gift" + at, send === "Send Orbit, $8" && /^Orbit, \$8Choose how you pay$/.test(q1) && /^Orbit x5, \$40/.test(s2.sum), J([send, q1, s2.sum]));
      check("V5. the host's own providers, each with the amount; card greyed until Stripe is connected; no question yet" + at, J(s2.rows) === J(["$Cash App", "PPayPal", "SCard or Apple Payonce Stripe is connected", "ZZelle"]) && s2.cash === "https://cash.app/$rose/40" && s2.pay === "https://paypal.me/rose/40USD" && /_blank.*noopener/.test(s2.blank) && s2.ask && s2.card && s2.wide && /Opens the provider with the amount\. The payment goes straight to Earth Rose; BizForce never holds it\./.test(s2.note), J(s2));
      const n = mark();
      await v.evaluate(() => { const a = document.querySelector('[data-gprov="cashapp"]'); a.addEventListener("click", e => e.preventDefault()); a.click(); }); await sleep(100);
      const asked = await v.evaluate(() => !document.getElementById("bfgxAsk").hidden && /Did you send it\?Let Earth Rose know so your gift plays on the Live\.I sent it/.test(document.getElementById("bfgxAsk").textContent));
      const zOpen = await v.evaluate(() => { const z = document.querySelector('[data-gprov="zelle"]'); z.click(); const o = !document.getElementById("bfgxZ").hidden; z.click(); return o && document.getElementById("bfgxZ").hidden; });
      await v.evaluate(() => { document.querySelector('[data-gprov="cashapp"]').click(); document.getElementById("bfgxSent").click(); }); await until(() => v.evaluate(() => !document.getElementById("bfgx3").hidden), 10000);
      const c = calls("POST", /gift-claims$/, n)[0], end = await v.evaluate(() => document.getElementById("bfgx3").hidden || getComputedStyle(document.querySelector("#bfgx3 b")).display !== "block" ? "" : document.getElementById("bfgx3").textContent); await shot(v, "sheet3-" + w);
      check("V6. \"Did you send it?\" comes after a provider is opened; Zelle opens and closes" + at, asked && zOpen, J([asked, zOpen]));
      check("V7. \"I sent it\" tells the host, and says so" + at, c && c.body.gift === "orbit" && c.body.qty === 5 && c.body.provider === "cashapp" && end === "Sent to Earth Rose to confirmYour gift plays for everyone as soon as Earth Rose confirms it arrived.Back to the Live", J([c && c.body, end]));
      await v.evaluate(() => document.getElementById("bfgxDone").click()); check("V8. Back to the Live" + at, await shut());
      if (w === 390) {
        await openSheet(v); await v.evaluate(() => document.getElementById("bfgxAny").click()); await until(() => v.evaluate(() => !!document.getElementById("bfbgSheet")), 8000); await sleep(900);
        const bag = await v.evaluate(() => ({ bag: !!document.getElementById("bfbgSheet"), usd: !!document.querySelector("#bfbgSheet [data-prov]") && !document.querySelector("#bfbgSendBC,#bfbgTabBC"), mine: !!document.getElementById("bfgxSheet") }));
        check("V9. Any amount opens the support bag, USD only, and it stays open", bag.bag && !bag.mine && bag.usd, J(bag)); /* BAG 2026-12-28: BEFORE: on its USD tab */ await v.keyboard.press("Escape"); await sleep(300);
        wallets = []; await openSheet(v); const none = await v.evaluate(() => ({ t: document.getElementById("bfgxBody").textContent, send: !!document.getElementById("bfgxSend") })); wallets = LINKS;
        check("V10. a host with no wallet: it says so, with no Send button", /^Earth Rose hasn't set up USD gifts yet/.test(none.t) && !none.send, J(none));
        const inLive = await v.evaluate(() => { window.BFLiveGifts.stop(); return !document.getElementById("bfgxSheet"); }); check("V11. when the Live closes the sheet closes with it", inLive);
      }
      await sb.from("live_gift_claims").delete().eq("live_id", S1);
    }
  }

  /* ── H: the host's prompt, and the effect on every screen ── */
  async function partH() {
    await sb.from("live_gift_claims").delete().eq("live_id", S1);
    const first = await GC.claim(D, HUB, OTHER, S1, { gift: "orbit", qty: 5, provider: "cashapp" });
    const h = await open(ME, "__stage_live.html?as=" + ME); await h.evaluate(() => window.BFLive.goLive());
    await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 25000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click()); await h.waitForSelector("#bflvStage", { timeout: 25000 });
    const late = await until(() => h.evaluate(() => !!document.querySelector("#bflvConf .gx img")), 20000); await sleep(400); await shot(h, "prompt-390");
    const v = await live(V4); await ready(h);
    await GC.claim(D, HUB, V4, S1, { gift: "crown", qty: 1, provider: "zelle" });
    await until(() => h.evaluate(() => /1 of 2/.test((document.querySelector("#bflvConf") || {}).textContent || "")), 45000);
    const ask = await h.evaluate(() => { const c = document.querySelector("#bflvConf"); if (!c) return null; const r = c.getBoundingClientRect(), i = c.querySelector(".gx img"); return { t: c.textContent, pic: i && i.getAttribute("src"), seen: !!i && i.naturalWidth > 0, in: r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight, z: getComputedStyle(c).zIndex }; });
    const other = await v.evaluate(() => ({ conf: !!document.querySelector("#bflvConf"), said: /says they sent/.test(document.body.textContent) }));
    check("H1. a gift waiting before the host's screen opened is asked about, with its picture", first.status === 201 && late, J(first));
    check("H2. the approved prompt, its words, and the gift's name, how many and total; 1 of 2; nobody else sees it", ask && /ONLY YOU CAN SEE THIS/.test(ask.t) && /Lee Ceramics says they sent Orbit x5, \$40/.test(ask.t) && /By Cash App\. Check your Cash App app, then confirm\./.test(ask.t) && /1 of 2/.test(ask.t) && /orbit\.webp$/.test(ask.pic) && ask.seen && ask.in && !other.conf && !other.said, J([ask, other]));
    for (const p of [h, v]) await p.evaluate(() => { window.__plays = []; const g = window.BFLiveGifts, f = g.play; g.play = (d, o) => { window.__plays.push(d.gift + "x" + d.qty + " " + d.name); return f(d, o); }; });
    await h.evaluate(() => document.querySelector('#bflvConf [data-usd="1"]').click());
    const both = await until(async () => (await h.evaluate(() => window.__plays.length)) === 1 && (await v.evaluate(() => window.__plays.length)) === 1, 45000); for (const p of [h, v]) await until(() => p.evaluate(() => !!document.querySelector(".bfgx .fxlane")), 5000);
    const lane = p => p.evaluate(() => { const l = document.querySelector(".bfgx .fxlane"); return { plays: window.__plays, lane: l && l.textContent, line: [...document.querySelectorAll(".bflv-c.is-usd")].map(x => x.textContent.replace(/\s+/g, " ")).join("|") }; });
    const a = await lane(h), b = await lane(v); await shot(v, "orbit-viewer-390");
    check("H3. after Received the same effect plays on the host's and the second viewer's screen, once", both && J(a.plays) === J(["orbitx5 Lee Ceramics"]) && J(a.plays) === J(b.plays) && /Lee Ceramicssent Orbit/.test(a.lane) && /Lee Ceramicssent Orbit/.test(b.lane), J([a, b]));
    check("H4. and the chat says it in the gift line's style", /Lee Ceramics sent Orbit x5 \(\$40\)/.test(a.line) && /Lee Ceramics sent Orbit x5 \(\$40\)/.test(b.line), J([a.line, b.line]));
    await until(() => h.evaluate(() => /Sam Ortiz says they sent Gold Crown, \$12/.test((document.querySelector("#bflvConf") || {}).textContent || "")), 45000);
    const next = await h.evaluate(() => (document.querySelector("#bflvConf") || {}).textContent || ""); await h.evaluate(() => { const x = document.querySelector('#bflvConf [data-usd="0"]'); if (x) x.click(); });
    await until(() => h.evaluate(() => !document.querySelector("#bflvConf")), 45000); await sleep(1200);
    const quiet = await v.evaluate(() => window.__plays.length === 1 && !/Gold Crown/.test(document.body.textContent)), rows = (await sb.from("live_gift_claims").select("gift_key, status")).data;
    check("H5. the next one comes up; Not received shows nothing to anyone", /Sam Ortiz says they sent Gold Crown, \$12/.test(next) && quiet && J(rows.map(r => r.gift_key + " " + r.status).sort()) === J(["crown not_received", "orbit received"]), J([next, quiet, rows]));
  }

  /* ── E: the eight effects; D: the desktop player, Arabic, reduced motion ── */
  function play(p, list, mute) { return p.evaluate(a => { const S = window.BFLive.state(), c = { root: document.getElementById("bfdkPlayer") || S.root, canSound: () => !a.mute, mic: () => false }; a.list.forEach(x => window.BFLiveGifts.play({ gift: x[0], qty: x[1], name: x[2] || "marcus", amount: x[3] || "$" + x[1] }, c)); }, { list, mute: !!mute }); }
  function state(p) { return p.evaluate(() => window.BFLiveGifts._state()); }
  function idle(s) { return !s.big && !s.waiting && !s.left && !s.particles && !s.bills; }
  async function partE() {
    // the stylesheet comes late: the layer never takes a tap, and the gift waits for its styles
    const slow = await live(V4, null, undefined, p => p.route("**/css/bf-live-gifts.css", async r => { await sleep(4000); await r.fallback(); })); await play(slow, [["orbit", 1, "marcus", "$8"]]); await sleep(300);
    const early = await slow.evaluate(() => { const r = document.querySelector(".bflv-gift").getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return { tap: !!(t && t.closest(".bflv-gift")), lanes: document.querySelectorAll(".fxlane").length, on: t && String(t.className) }; }); const then = await until(() => slow.evaluate(() => { const l = document.querySelector(".fxlane"); return !!l && getComputedStyle(l).position === "absolute"; }), 40000);
    check("E0. before its styles arrive the layer takes no tap, and the gift waits for them", early.tap && early.lanes === 0 && then, J([early, then]));
    const v = await live(V4); await v.mouse.click(195, 300); await sleep(200);
    // all eight: the three small ones together, the five big ones one at a time in the order they came
    await v.evaluate(() => { window.__tops = []; window.__two = 0; window.__out = 0; window.__iv = setInterval(() => { const t = document.querySelectorAll(".bfgx .fxtop"); if (t.length > 1) window.__two++; if (t.length) { const n = t[t.length - 1].querySelector("small").textContent; if (window.__tops[window.__tops.length - 1] !== n) window.__tops.push(n); } }, 60); });
    await play(v, [["spark", 5, "dana.k", "$5"], ["opal", 1, "j.reyes", "$5"], ["orbit", 1, "tasha.m", "$8"], ["crown", 1, "marcus", "$12"], ["pyramid", 1, "marcus", "$15"], ["phoenix", 1, "marcus", "$25"], ["blacksun", 1, "marcus", "$20"], ["blaster", 1, "marcus", "$25"]]);
    await until(() => v.evaluate(() => document.querySelectorAll(".bfgx .fxlane").length === 2), 30000); await sleep(900); await shot(v, "effects-start"); const mid = await v.evaluate(() => { const hit = s => { const e = document.querySelector(s); if (!e || !e.getBoundingClientRect().width) return "none"; const r = e.getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return e === t || e.contains(t) || (t ? t.tagName + "." + t.className + "#" + t.id : "nothing"); }; const l = [...document.querySelectorAll(".bfgx .fxlane")]; return { x: hit("[data-lv=back]"), gift: hit(".bflv-gift"), share: hit(".bflv-cbar [data-lv=share]"), st: window.BFLiveGifts._state(), lanes: l.map(e => e.textContent), left: l.map(e => Math.round(e.getBoundingClientRect().left)), count: (l[0] && l[0].querySelector(".cnt") || {}).textContent }; });
    check("E1. taps reach the Live's controls while gifts play", mid.x === true && mid.gift === true && mid.share === true && !idle(mid.st), J(mid));
    check("E2. the small gifts' lanes sit on the left, with a combo count", mid.lanes.length === 2 && mid.left.every(x => x >= 0 && x <= 12) && /^x[1-5]$/.test(mid.count), J(mid));
    for (const [n, ms] of [["crown", 1200], ["pyramid", 4600], ["phoenix", 6200], ["blacksun", 6400], ["blaster", 7600]]) { await sleep(ms); await shot(v, "effect-" + n); }
    const done = await until(async () => idle(await state(v)), 25000), tops = await v.evaluate(() => { clearInterval(window.__iv); return { tops: window.__tops, two: window.__two, left: document.querySelectorAll(".bfgx .fx > :not(canvas)").length }; });
    check("E3. the five big gifts play one at a time, in the order they came", J(tops.tops) === J(["sent Gold Crown", "sent Pyramid", "sent Phoenix", "sent Black Sun", "sent Cash Blaster"]) && tops.two === 0, J(tops));
    check("E4. all eight run to the end and nothing stays on screen", done && tops.left === 0, J([await state(v), tops]));
    // the sound
    await play(v, [["spark", 1]]); await sleep(300); const loud = await state(v); await play(v, [["spark", 1]], true); await sleep(100); const hush = await state(v);
    check("E5. the gift's sound plays only while the Live's own sound is on", loud.sound === "running" && loud.gain > 0.7 && hush.gain === 0, J([loud, hush]));
    // a name is text
    await play(v, [["crown", 1, "<img src=x onerror=window.__hit=1>", "$12"]]); await sleep(500); const name = await v.evaluate(() => ({ hit: window.__hit, img: !!document.querySelector(".fxtop b img"), t: (document.querySelector(".fxtop b") || {}).textContent }));
    check("E6. a name is shown as text, never as code", !name.hit && !name.img && /^<img/.test(name.t || ""), J(name));
    // the Live closes in the middle of an effect
    await v.evaluate(() => document.querySelector("[data-lv=back]").click()); await sleep(300); const gone = await v.evaluate(() => ({ n: document.querySelectorAll(".bfgx").length, st: window.BFLiveGifts._state() }));
    check("E7. closing the Live ends the effect at once", gone.n === 0 && !gone.st.mounted && gone.st.waiting === 0, J(gone));
  }
  async function partD() {
    // the desktop player
    const d = await live(V4, { width: 1440, height: 900 }, false); await play(d, [["opal", 1], ["pyramid", 1]]); await until(() => d.evaluate(() => !!document.querySelector(".fxtop b") && !!document.querySelector(".bfgx .fxsp")), 30000); await sleep(1200); await shot(d, "effect-desktop");
    const fit = await d.evaluate(() => { const p = document.getElementById("bfdkPlayer").getBoundingClientRect(), b = document.querySelector(".bfgx").getBoundingClientRect(), s = [...document.querySelectorAll(".bfgx .fxsp")].map(e => e.getBoundingClientRect()), t = document.querySelector(".fxtop b"), k = t ? t.getBoundingClientRect().height : 0; return { p: [p.width, p.height].map(Math.round), b: [b.width, b.height].map(Math.round), in: s.length > 0 && s.every(r => r.left >= p.left - 2 && r.right <= p.right + 2 && r.top >= p.top - 40 && r.bottom <= p.bottom + 40), scale: window.BFLiveGifts._state().scale, text: k }; });
    check("E8. on desktop the effects are inside the player and scaled to it, the banner still readable", Math.abs(fit.p[0] - fit.b[0]) <= 3 && Math.abs(fit.p[1] - fit.b[1]) <= 3 && fit.in && fit.scale < 0.99 && fit.text >= 12, J(fit));
    // Arabic: the lanes on the right edge
    const r = await live(OTHER); await r.evaluate(() => { document.documentElement.dir = "rtl"; }); await play(r, [["orbit", 1, "marcus", "$8"]]); await until(() => r.evaluate(() => !!document.querySelector(".fxlane")), 30000); await sleep(900); await shot(r, "effect-arabic");
    const rt = await r.evaluate(() => { const l = document.querySelector(".fxlane"); if (!l) return null; const x = l.getBoundingClientRect(); return { gap: Math.round(innerWidth - x.right), left: Math.round(x.left) }; });
    check("E9. in Arabic the lanes sit on the right edge", rt && rt.gap >= 0 && rt.gap <= 12 && rt.left > 60, J(rt));
    // reduced motion
    W.W.still = true; const q = await live(V4); await play(q, [["blacksun", 1, "marcus", "$20"], ["spark", 5, "dana.k", "$5"]]); await until(() => q.evaluate(() => !!document.querySelector(".fxtop")), 30000); await sleep(400); await shot(q, "effect-reduced");
    const calm = await q.evaluate(() => { const x = window.BFLiveGifts._state(), c = document.querySelectorAll(".fxcalm img"); return { p: x.particles, b: x.bills, pics: c.length, top: document.querySelectorAll(".fxtop").length, dim: document.querySelectorAll(".fxdim,.fxsp,.fxring").length }; });
    const calmDone = await until(async () => idle(await state(q)), 9000); W.W.still = false;
    check("E10. with reduced motion the picture shows still for a moment, one gift at a time, no particles", calm.p === 0 && calm.b === 0 && calm.pics === 2 && calm.top === 1 && calm.dim === 0 && calmDone, J([calm, calmDone]));
  }

  /* ── L: the languages ── */
  async function partL() {
    const t = "live_gift_claims", now = Date.now(), iso = ms => new Date(ms).toISOString(); await sb.from(t).delete().eq("live_id", S1);
    const row = (n, who, gift, cents, qty, status, at) => ({ id: P.u(740 + n), live_id: S1, host_id: ME, sender_id: who, gift_key: gift, qty, unit_usd_cents: cents, total_usd_cents: cents * qty, provider: "cashapp", status, created_at: iso(at), decided_at: status === "pending" ? null : iso(at) });
    for (const x of [row(1, OTHER, "phoenix", 2500, 1, "received", now - 1000), row(2, V4, "orbit", 800, 5, "received", now - 40 * 864e5), row(3, OTHER, "orbit", 800, 5, "pending", now - 3 * 864e5), row(4, V4, "spark", 100, 1, "pending", now - 5000)]) await sb.from(t).insert(x);
    /* BAG 2026-12-28: + the words that wait for the next translation. BEFORE: names only */ const names = /\(including earlier bag gifts\)|Lee Ceramics|Sam Ortiz|Earth Rose|Glazing night|Black Opal|Gold Crown|Black Sun|Cash Blaster|Spark|Orbit|Pyramid|Phoenix|Cash App|PayPal|Zelle|Stripe|Apple Pay|BizForce AI|BizForce|BizCash|BIZCASH|USD|\bBC\b|\bx\d+/g;
    const words = (p, sel) => p.evaluate(q => { const o = []; document.querySelectorAll(q).forEach(r => { const w = document.createTreeWalker(r, 4); let n; while ((n = w.nextNode())) { const e = n.parentElement; if (n.data.trim() && !e.closest("script,style,svg,[hidden]")) o.push(n.data.trim()); } }); return o; }, sel);
    let own = /(?!)/g;   // h and min are Spanish too
    const english = list => list.map(x => x.replace(names, "").replace(own, "")).filter(x => /\b(the|your|gift|gifts|sent|says|they|day|stream|sender|today|week|time|confirm|received|not|live|supporters?|how|pay|send|back|more|older|than|tips?|bag|profile|only|you|to|real|straight|any|amount|once|connected|opens|did|it|message|inbox|h|min)\b/i.test(x));
    for (const lang of ["es", "ar", "zh"]) {
      own = lang === "es" ? /\b(h|min)\b/g : /(?!)/g;
      W.W.extra.unshift(["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: { ok: true, preferences: { app_languages_enabled: true, app_language: lang }, app_languages_enabled: true, app_language: lang } })]);
      // a stalled answer leaves the app in English for the session, by design: then the page is opened again, three times at most
      const inLang = async () => { let x; for (let i = 0; i < 3; i++) { x = await open(ME, "gifts.html"); if (await until(() => x.evaluate(l => document.documentElement.lang.slice(0, 2) === l && !document.getElementById("view").hidden, lang), 12000)) break; } return x; };
      let g = await inLang();
      await until(() => g.evaluate(l => document.documentElement.lang.slice(0, 2) === l && !document.getElementById("view").hidden && document.querySelectorAll("#wList .ls").length === 2, lang), 30000); await sleep(1200); await shot(g, "gifts-" + lang);
      const left = english(await words(g, ".page")), more = [];
      for (const [end, n] of [[now - 11 * 60000, 1], [now - 60000, 2]]) { await sb.from("live_streams").update({ state: "ended", started_at: iso(n === 1 ? now - 12 * 60000 : now - 90 * 60000), ended_at: iso(end) }).eq("id", S1); const k = await inLang(); await k.evaluate(() => document.querySelector('[data-v="streams"]').click()); await sleep(600); more.push(...english(await words(k, "#hList"))); }
      await sb.from("live_streams").update({ state: "live", started_at: iso(now - 12 * 60000), ended_at: null }).eq("id", S1); g = await inLang(); await until(() => g.evaluate(l => document.documentElement.lang.slice(0, 2) === l && !document.getElementById("view").hidden && document.querySelectorAll("#wList .ls").length === 2, lang), 30000); await sleep(800);
      for (const v of ["streams", "senders"]) { await g.evaluate(x => { document.querySelector('[data-v="' + x + '"]').click(); document.querySelector("#hList .gr").click(); }, v); await sleep(500); more.push(...english(await words(g, "#hList"))); }
      const as = await g.evaluate(() => ({ dir: document.documentElement.dir, names: /Lee Ceramics/.test(document.getElementById("wList").textContent) && /Orbit x5/.test(document.getElementById("wList").textContent), wide: document.documentElement.scrollWidth <= innerWidth, title: document.title }));
      check("L1. the Gifts page has no English word left, and names stay (" + lang + ")", !left.length && !more.length && as.names && as.wide && (as.dir === "rtl") === (lang === "ar"), J([left, more, as]));
      const v = await watching(V4); await v.evaluate(() => { const e = document.createElement("script"); e.src = "/scripts/i18n.js"; e.setAttribute("data-page", "home"); document.head.appendChild(e); });
      await until(() => v.evaluate(l => document.documentElement.lang.slice(0, 2) === l, lang), 30000); await ready(v); await openSheet(v); await sleep(900); await shot(v, "sheet-" + lang);
      const s1 = english(await words(v, "#bfgxSheet")); await v.evaluate(() => { document.querySelector('[data-g="phoenix"]').click(); }); await sleep(300);
      const pick = await v.evaluate(() => ({ names: [...document.querySelectorAll('#bfgxGrid .gi b[translate="no"]')].map(b => b.textContent).join(), send: document.getElementById("bfgxSend").textContent })); await v.evaluate(() => { document.getElementById("bfgxSend").click(); document.querySelector('[data-gprov="zelle"]').click(); }); await sleep(600);
      const s2 = english(await words(v, "#bfgxSheet")); await v.keyboard.press("Escape"); await sleep(400);
      check("L2. the sheet has no English word left, and the eight names stay (" + lang + ")", !s1.length && !s2.length && pick.names === "Spark,Black Opal,Orbit,Gold Crown,Pyramid,Black Sun,Cash Blaster,Phoenix" && /Phoenix/.test(pick.send) && !/^Send/.test(pick.send), J([s1, s2, pick]));
      const c = await GC.claim(D, HUB, OTHER, S1, { gift: "orbit", qty: 5, provider: "cashapp" }); await GC.decide(D, HUB, ME, S1, c.body.id, { received: true }); await until(() => v.evaluate(() => !!document.querySelector(".fxlane") && !!document.querySelector(".bflv-c.is-usd")), 45000); await sleep(700); await shot(v, "line-" + lang);
      const said = await v.evaluate(() => ({ line: document.querySelector(".bflv-c.is-usd").textContent, lane: (document.querySelector(".fxlane") || {}).textContent, right: !!document.querySelector(".bfgx.is-rtl") }));
      check("L3. the chat line and the lane say it in the member's language (" + lang + ")", /Lee Ceramics/.test(said.line) && /Orbit x5/.test(said.line) && !/\bsent\b/.test(said.line + said.lane) && /Orbit/.test(said.lane) && said.right === (lang === "ar"), J(said));
      W.W.extra.shift();
    }
  }

  /* ── G: the Gifts page ── */
  async function partG() {
    const t = "live_gift_claims"; await sb.from(t).delete().eq("live_id", S1); const now = Date.now(), iso = ms => new Date(ms).toISOString();
    const row = (n, who, gift, cents, qty, status, at) => ({ id: P.u(700 + n), live_id: S1, host_id: ME, sender_id: who, gift_key: gift, qty, unit_usd_cents: cents, total_usd_cents: cents * qty, provider: "cashapp", status, created_at: iso(at), decided_at: status === "pending" ? null : iso(at) });
    for (const x of [row(1, OTHER, "phoenix", 2500, 1, "received", now - 1000), row(2, V4, "orbit", 800, 5, "received", now - 40 * 864e5), row(3, OTHER, "orbit", 800, 5, "pending", now - 3 * 864e5), row(4, V4, "spark", 100, 1, "pending", now - 5000)]) await sb.from(t).insert(x);
    await sb.from("live_usd_claims").insert({ id: P.u(720), live_id: S1, host_id: ME, viewer_id: V4, amount_cents: 2500, provider: "zelle", status: "received", created_at: iso(now - 2000), decided_at: iso(now - 2000) });
    await sb.from("live_tips").insert({ id: P.u(721), stream_id: S1, sender_id: OTHER, receiver_id: ME, host_id: ME, amount: 250, created_at: iso(now - 3000) });
    for (const w of [360, 390, 430, 1440]) {
      const at = " (" + w + ")", g = await gifts(ME, { width: w, height: 844 }, w > 900 ? false : undefined, () => !document.getElementById("view").hidden && !!document.querySelector("#hList .gr")); await sleep(300); await shot(g, "gifts-" + w);
      const a = await g.evaluate(() => ({ u: ["uD", "uA"].map(i => document.getElementById(i).textContent), b: ["tD", "tA"].map(i => document.getElementById(i).textContent), wait: [...document.querySelectorAll("#wList .ls")].map(x => x.textContent), own: !document.getElementById("ownTag").hidden, wide: document.documentElement.scrollWidth <= innerWidth, day: (document.querySelector("#hList .gr") || {}).textContent }));
      check("G1. the tiles: USD confirmed (gifts and bag) and BizCash tips" + at, J(a.u) === J(["$50", "$90"]) && J(a.b) === J(["250", "250"]) && a.own && a.wide, J(a));
      check("G2. Waiting to confirm, the old one marked" + at, a.wait.length === 2 && /older than 2 days/.test(a.wait[0]) && /Lee Ceramics says they sent Orbit x5, \$40Check your Cash App, then confirm\.Not receivedReceived$/.test(a.wait[0]) && /Sam Ortiz says they sent Spark, \$1/.test(a.wait[1]) && !/older/.test(a.wait[1]), J(a.wait));
      const views = await g.evaluate(() => { const out = {}; ["days", "streams", "senders"].forEach(v => { document.querySelector('[data-v="' + v + '"]').click(); const b = document.querySelector("#hList .gr"), d = document.getElementById(b.getAttribute("data-x")); const shut = d.hidden; b.click(); const opened = !d.hidden && b.getAttribute("aria-expanded") === "true", text = d.textContent, title = b.textContent, link = d.querySelector("a") && d.querySelector("a").getAttribute("href"); b.click(); out[v] = { ok: shut && opened && d.hidden, title, text, link, on: document.querySelector('[data-v="' + v + '"]').getAttribute("aria-pressed") }; }); return out; });
      check("G3. by day, by stream, by sender; each row opens and closes" + at, ["days", "streams", "senders"].every(v => views[v].ok && views[v].on === "true"), J(views));
      check("G4. what each row says" + at, /^Today, .*2 supporters\$50250 BC tips/.test(views.days.title) && /Lee Ceramics, Phoenix\$25/.test(views.days.text) && /Sam Ortiz, support bag\$25/.test(views.days.text) && /Lee Ceramics, BizCash tip250 BC/.test(views.days.text) && /^Glazing night/.test(views.streams.title) && /Top supporter/.test(views.senders.title) && /Gifts on Live\$\d+Support bag and profile\$\d+BizCash tips \(including earlier bag gifts\)\d+ BCMessage .*Open Inbox/.test(views.senders.text) /* BAG 2026-12-28: BEFORE: BizCash tips alone */ && /^\/inbox\.html\?with=/.test(views.senders.link || ""), J(views));
      if (w !== 390) continue;
      await g.evaluate(() => document.querySelector('#wList .ls [data-got="0"]').click()); await until(() => g.evaluate(() => document.querySelectorAll("#wList .ls").length === 1), 8000); const no = await g.evaluate(() => (document.querySelector(".gp-toast") || {}).textContent);
      await g.evaluate(() => document.querySelector('#wList .ls [data-got="1"]').click()); await until(() => g.evaluate(() => !!document.querySelector("#wList .empty")), 8000);
      const end = await g.evaluate(() => ({ toast: (document.querySelector(".gp-toast") || {}).textContent, empty: (document.querySelector("#wList .empty") || {}).textContent, today: document.getElementById("uD").textContent }));
      check("G5. Not received and Received work, the tiles follow, and the empty line shows", no === "Removed. It was not shown on the Live." && end.toast === "Received. It is playing on your Live." && end.empty === "Nothing waiting. New USD gifts show here." && end.today === "$51", J([no, end]));
      for (const [i, s] of [[3, "pending"], [4, "pending"]]) await sb.from(t).update({ status: s, decided_at: null }).eq("id", P.u(700 + i));
    }
    // someone else's page is their own, and a name is text
    await sb.from("bf_profiles").update({ display_name: "<b id=bad>x</b>" }).eq("user_id", V4); const s = await gifts(ME, null, undefined, () => document.querySelectorAll("#wList .ls").length === 2);
    check("G6. a member's name is shown as text", await s.evaluate(() => !document.getElementById("bad") && /<b id=bad>/.test(document.getElementById("wList").textContent))); await sb.from("bf_profiles").update({ display_name: "Sam Ortiz" }).eq("user_id", V4);
    const o = await gifts(OTHER, null, undefined, () => !document.getElementById("view").hidden);
    check("G7. another member sees only their own (nothing here)", await o.evaluate(() => document.getElementById("uA").textContent === "$0" && !document.querySelector("#wList .ls") && !document.querySelector("#hList .gr")));
  }
  async function partT() {
    const now = Date.now(), iso = ms => new Date(ms).toISOString();
    // the way in
    const row1 = async () => { const p = await open(ME, "__stage_live.html?as=" + ME); await p.addScriptTag({ url: "/scripts/bf-support.js" }); await p.evaluate(() => { const d = document.createElement("div"); d.id = "sup"; document.body.appendChild(d); (window.BFSupport || window.BfSupport).mountSettings(d); }); await until(() => p.evaluate(() => !!document.getElementById("supGiftSounds")), 10000); await shot(p, "support-" + giftsPage); return p.evaluate(() => { const a = document.getElementById("supGiftsPage"); return a ? a.getAttribute("href") + " " + a.textContent + " " + Math.round(a.getBoundingClientRect().height) : null; }); };
    const inn = await row1(); giftsPage = false; const outt = await row1(); giftsPage = true;
    check("G8. Support settings has a Gifts row only while it is on", inn && /^\/gifts\.html Gifts (4[4-9]|5\d)$/.test(inn) && outt === null, J([inn, outt]));
    recent = [{ kind: "usd", text: "Sam Ortiz says they sent $20 through Cash App.", amount: "$20", at: iso(now) }];
    const tap = async live => { const p = await open(ME, "__stage_live.html?as=" + ME); await p.addScriptTag({ url: "/scripts/bf-bag.js" }); if (live) await p.evaluate(() => { window.BFLive.state().host = { live: true, stopPreview() {} }; }); await p.evaluate(() => window.BFBag.received()); await until(() => p.evaluate(() => !!document.querySelector("#bfbgToast.is-on")), 5000); await p.evaluate(() => document.getElementById("bfbgToast").click()); await sleep(1500); return p.url(); };
    const went = await tap(false), stayed = await tap(true);
    check("G9. a tap on \"Gift received\" opens the Gifts page, but never takes a host off their own Live", /gifts\.html$/.test(went) && /__stage_live/.test(stayed), J([went, stayed])); recent = [];
  }
})();

/* ── F: the files ── */
function partF() {
  const js = FILES[LG], css = FILES[CS], sw = FILES[SW], fe = H.FRONTEND, dir = path.join(fe, "assets/live-gifts");
  check("F1. the twelve pictures", J(fs.readdirSync(dir).sort()) === J(["bill", "blacksun_c", "blacksun_d", "crown", "gun", "opal", "orbit", "phoenix_b", "phoenix_l", "phoenix_r", "pyramid", "spark"].map(x => x + ".webp")));
  check("F2. a name goes into the effects as text", /b\.textContent=who;/.test(js) && !/'\+who\+'/.test(js) && !/innerHTML ?= ?who/.test(js));
  const rules = css.replace(/\/\*[\s\S]*?\*\//g, "").split("}").filter(r => /filter:/.test(r)).map(r => r.split("{")[0].trim());
  check("F3. no filter on a gift picture (only the beam, the flame, the title and the banner's glass)", rules.length === 4 && rules.every(r => /\.(fxbeam|fxflame|fxtitle i|fxtop)$/.test(r)) && !/\.filter ?=/.test(js), J(rules));
  const list = /var STATIC_FILES = \[([\s\S]*?)\n\];/.exec(sw)[1];
  check("F4. the pictures are kept once read, never fetched ahead for everyone", !/assets\/live-gifts/.test(list.replace(/\/\/.*$/gm, "")) && /\/\^\\\/assets\\\/live-gifts\\\/\[\\w-\]\+\\\.webp\$\/\.test\(url\.pathname\)\) return "static"/.test(sw));
  const uses = fs.readdirSync(fe).filter(f => /\.html$/.test(f)).filter(f => /bf-live-gifts|assets\/live-gifts/.test(fs.readFileSync(path.join(fe, f), "utf8")));
  check("F5. no page but gifts.html names the script, and gifts.html does not load the effects' pictures ahead", J(uses) === J(["gifts.html"]) && !/BFLiveGifts\.(ready|play|open)/.test(FILES[GP]), J(uses));
  check("F6. the prices are the server's: none in the page's script", !/\b(100|500|800|1200|1500|2000|2500)\b.*(Spark|Opal|Orbit|Crown|Pyramid|Sun|Phoenix|Blaster)/.test(js.split("function at(key)")[0]) && /g\.cents/.test(js));
}
