/* scripts/checkLiveSupportBag.js: BAG 2026-12-28: THE SUPPORT BAG ON A LIVE IS REAL USD ONLY, AND ITS SHEET OPENS IN FRONT OF THE LIVE.
   At 360, 390, 430 and 1440, opened from the bag and from "Any amount" in the gift sheet:
     B1 in front: what a finger meets at the sheet is the sheet, and the Live goes on behind it
     B2 USD only: no BizCash, no switch; the host's wallets, then Card or Apple Pay greyed until Stripe is connected
     B3 it closes by X, by a tap outside, by Back and by Escape, and the Live stays on each time
     B4 a wallet, "Did you send it?", "I sent it": the host is told; confirmed, the bag celebrates with the USD sound
     B5 the BizCash tip button sends { amount } alone, as before, and the tip goes through
     B6 the same sheet from "Any amount"
     B7 a host with no wallet: one line in the note style, nothing to press but Close
     B8 a host whose own Stripe link is set keeps that row, with no greyed one beside it
     B9 Arabic runs right to left
     BAGF 2026-12-28: R: what the bag reacts to, on a viewer's screen and on the host's (the bag itself is watched: its class, its aura, its motes, its sounds):
     R1 a BizCash tip lands (its line, its coin effect, the host's chip) and the bag does nothing at all
     R2 the host's "Gift received" notice, BizCash or USD not confirmed yet, does nothing to the bag
     R3 a USD donation: nothing while it waits; confirmed, one celebration with the USD sound
     R4 a USD gift: the same; "Not received": nothing
     R5 with the confirm switched off, the giver's own "I sent it" does nothing to the bag
     R6 the three lines in Spanish, Arabic and Chinese
   PART=360,390,430,1440,X,R runs parts; MUTATE=<name> runs with one change. SHOTS=<folder> keeps pictures. */
"use strict";
const path = require("path"), H = require("./_p21Harness"), BG = "scripts/bf-bag.js", LB = "scripts/bf-live-bag.js", LV = "scripts/bf-live.js";
const MUTATIONS = {
  "390-bizcash-from-the-bag": [[LB, "liveBag: true, recipientId: hid,", "acceptBizcash: true, sendBizcash: function () { return o.tip(1); }, recipientId: hid,"]],
  "390-bizcash-from-any-amount": [[LV, "liveBag: true, recipientId: host.id,", "acceptBizcash: true, sendBizcash: function () {}, recipientId: host.id,"]],
  "390-behind-the-live": [[BG, "sheet.style.zIndex = \"2147483240\";", ""]],
  "390-scrim-behind": [[BG, "scrim.style.zIndex = \"2147483230\";", ""]],
  "390-card-not-greyed": [[BG, "disabled style=\"opacity:.45;cursor:default\"", ""]],
  "X-silent-when-no-wallet": [[BG, "if (!canBC && !canUSD && !o.liveBag) return null;", "if (!canBC && !canUSD) return null;"]],
  "R-tip-moves-the-bag": [[LV, "if (C.host) tbBc(Number(d.amount) || 0); }", "if (C.host) tbBc(Number(d.amount) || 0); if (window.BFBag) window.BFBag.celebrate(document.getElementById(\"bflvBagBtn\"), \"bc\"); }"]],
  "R-notice-moves-the-bag": [[LB, "wrap.appendChild(bag);", "bag.setAttribute(\"data-bfbg-own\", \"1\"); wrap.appendChild(bag);"]],
  "R-report-moves-the-bag": [[LV, "|| 0)) * 100) / 100; }   // BAGF 2026-12-28: a report", "|| 0)) * 100) / 100; if (window.BFLiveBag) window.BFLiveBag.gift(\"usd\"); }   // a report"]],
  "R-own-report-moves-the-bag": [[BG, "if (!o.liveBag) celebrate(o.bagEl, \"usd\");", "celebrate(o.bagEl, \"usd\");"]],
  "R-gift-silent": [[LV, "if (window.BFLiveBag) window.BFLiveBag.gift(\"usd\");   // BAGF 2026-12-28: the bag celebrates with", "window.BFBag.celebrate(document.getElementById(\"bflvBagBtn\"), \"usd\", { silent: true });   // with"]],
  "X-two-card-rows": [[BG, /* FIX2 2026-12-29: a desktop post's window has the row too. BEFORE: "o.liveBag && ..." */ " && !links.some(function (l) { return l.provider === \"stripe\"; }) ?", " ?"]]
};
const T = H.setup(__filename, MUTATIONS, [BG, LB, LV]), { finish, J, MUTATE } = T;
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T), { ME, V4, S1, sleep } = P, GC = T.libRequire("./lib/liveGiftClaims"), U = T.libRequire("./lib/usdClaims");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.split("-")[0]] : ["360", "390", "430", "1440", "X", "R"];
const until = async (fn, ms) => { for (let i = 0; i < (ms || 8000) / 100; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(100); } return false; };
const LINKS = [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$rose", handle: "rose" }, { provider: "paypal", label: "PayPal", url: "https://paypal.me/rose", handle: "rose" }, { provider: "zelle", label: "Zelle", url: null, handle: "rose@example.test", name: "Earth Rose" }];

(async function () {
  const W = await P.start(); if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.quick = true; const D = W.W.deps, HUB = W.W.hub, sb = D.sb; let links = LINKS, page = null, tipSaid = null;
  Object.assign(D.env, { ENABLE_USD_CONFIRM: "true", ENABLE_LIVE_GIFTS: "true" }); D.now = () => new Date().toISOString(); D.usdLinks = async () => links; D.usdProviders = async () => links.map(l => l.provider);
  // the wallet's move is answered here and nothing real moves: it writes its live_tips row, as the database's function does
  const rpc0 = sb.rpc; let moved = null; sb.rpc = async (name, args) => { if (name !== "bfc_tip_live") return rpc0(name, args); moved = args; await sb.from("live_tips").insert({ stream_id: args.p_stream, sender_id: args.p_from, receiver_id: ME, amount: args.p_amount }); return { data: 975, error: null }; };
  await sb.from("live_streams").update({ host_id: ME }).eq("id", S1); await P.R.bag(D, HUB, ME, S1, { on: true });
  const base = [["GET", /^\/api\/support\/of\/([0-9a-f-]{36})$/, () => ({ status: 200, body: { on: true, accept_bizcash: true, links } })], ["POST", /^\/api\/live\/([^/]+)\/tip$/, async (who, m, b) => { const r = await P.R.tip(D, HUB, who, m[1], b); tipSaid = r; return r; }],
    ["GET", /^\/api\/live\/([^/]+)\/gift-sheet$/, (who, m) => GC.sheet(D, who, m[1])], ["GET", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m) => U.pending(D, HUB, who, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m, b) => U.claim(D, HUB, who, m[1], b)]];
  W.W.extra = base.slice();
  const calls = (re, from) => (W.W.calls || []).slice(from).filter(c => c.m === "POST" && re.test(c.p)), mark = () => (W.W.calls || []).length;
  // a stalled machine can hold a page's own files for half a minute: opened afresh then, three times at most
  const live = async (vp, phone) => { for (let i = 0; i < 3; i++) { if (page) await page.context().close().catch(() => null); page = await W.open(V4, "__stage_live.html?as=" + V4, vp, phone); await page.addStyleTag({ content: "*,*::before,*::after{box-sizing:border-box}" }); /* as home.html, the only page a Live opens on */ await page.evaluate(id => window.BFLive.watch(id), S1);
    if (await until(() => page.evaluate(() => !!document.querySelector("#bflvBagBtn") && !!(window.BFLiveGifts && window.BFLiveGifts._state().mounted)), 20000)) break; } await sleep(500); return page; };
  const up = v => until(() => v.evaluate(() => !!document.getElementById("bfbgSheet")), 40000), fromBag = async v => { await v.evaluate(() => document.getElementById("bflvBagBtn").click()); const o = await up(v); await sleep(200); return o; };
  const fromGift = async (v, desk) => { await v.evaluate(s => document.querySelector(s).click(), desk ? ".bfdk-gb" : ".bflv-gift"); await until(() => v.evaluate(() => !!document.getElementById("bfgxAny")), 40000); await v.evaluate(() => document.getElementById("bfgxAny").click()); const o = await up(v); await sleep(300); return o; };
  const look = v => v.evaluate(() => { const s = document.getElementById("bfbgSheet"); if (!s) return {}; const top = (x, y) => { const e = document.elementFromPoint(x, y); return e && e.closest("#bfbgSheet") ? "sheet" : e && e.id === "bfbgScrim" ? "scrim" : e && (e.id || e.className); }, at = q => { const r = s.querySelector(q).getBoundingClientRect(); return top(r.left + r.width / 2, r.top + r.height / 2); };
    const c = document.getElementById("bfbgCard"); return { x: at("#bfbgX"), row: s.querySelector(".bfbg-pay") ? at(".bfbg-pay") : null, out: top(12, 60), live: !!(window.BFLive.state().watching && document.querySelector("#bflvVideo")), rows: [...s.querySelectorAll(".bfbg-pay")].map(e => e.textContent.trim()), text: s.textContent, bc: s.querySelectorAll("#bfbgTabBC,#bfbgTabUSD,#bfbgBC,#bfbgSendBC,[data-amt],.bfbg-wt").length,
      card: c ? c.disabled && Number(getComputedStyle(c).opacity) < 0.6 : null, wide: s.scrollWidth <= s.clientWidth + 1, over: [...s.querySelectorAll("*")].filter(e => e.getBoundingClientRect().right > s.getBoundingClientRect().right - 10).map(e => e.tagName + "." + e.className + " " + Math.round(e.getBoundingClientRect().width) + " " + getComputedStyle(e).boxSizing), sw: [s.scrollWidth, s.clientWidth], hidden: s.querySelector("#bfbgUSD").hidden, dir: getComputedStyle(s).direction, title: s.querySelector(".bfbg-shh b").textContent }; });
  const front = l => l.x === "sheet" && (l.row === null || l.row === "sheet") && l.out === "scrim" && l.live, ROWS = J(["$Cash App", "PPayPal", "ZZelle", "SCard or Apple Payonce Stripe is connected"]);
  const usdOnly = l => l.bc === 0 && !/BizCash/i.test(l.text) && !l.hidden && l.card === true && l.wide && J(l.rows) === ROWS && l.title === "Support Earth Rose";
  const shot = async (v, n) => { if (process.env.SHOTS) await v.screenshot({ path: path.join(process.env.SHOTS, n + ".png") }).catch(() => null); };
  try {
    for (const [w, h, desk] of [[360, 740], [390, 844], [430, 932], [1440, 900, true]]) if (PARTS.includes(String(w))) {
      const at = " (" + w + ")", v = await live({ width: w, height: h }, desk ? false : undefined), opened = await fromBag(v), l = await look(v); await shot(v, "bag-" + w);
      check("B1. the bag's sheet opens in front of the Live, which goes on behind it" + at, opened && front(l), J([l.x, l.row, l.out, l.live]));
      check("B2. real USD only: the host's wallets, Card or Apple Pay greyed, no BizCash and no switch" + at, usdOnly(l), J([l.bc, l.hidden, l.card, l.wide, l.sw, l.over, l.title, l.rows, l.text.match(/.{0,40}BizCash.{0,40}/i)]));
      const shut = async () => { await sleep(350); return v.evaluate(() => !document.getElementById("bfbgSheet") && !document.getElementById("bfbgScrim") && !!(window.BFLive.state().watching && document.querySelector("#bflvVideo")) && !(history.state && history.state.bfbgSheet)); }, ways = {};
      await v.evaluate(() => document.getElementById("bfbgX").click()); ways.x = await shut();
      await fromBag(v); await v.mouse.click(12, 60); ways.outside = await shut();
      await fromBag(v); await v.evaluate(() => history.back()); ways.back = await shut();
      await fromBag(v); await v.keyboard.press("Escape"); ways.escape = await shut();
      check("B3. it closes by X, by a tap outside, by Back and by Escape, and the Live stays on each time" + at, ways.x && ways.outside && ways.back && ways.escape, J(ways));
      await fromBag(v); const z = await v.evaluate(() => { const ask = () => !document.getElementById("bfbgAsk").hidden, b = document.getElementById("bfbgZelle"), was = ask(); b.click(); const o = !document.getElementById("bfbgZBox").hidden && /rose@example\.test/.test(document.getElementById("bfbgZBox").textContent); b.click(); return [was, o, document.getElementById("bfbgZBox").hidden, ask()]; });
      await v.evaluate(() => document.getElementById("bfbgX").click()); await shut(); await fromBag(v);
      const pays = await v.evaluate(() => ["paypal", "cashapp"].map(p => { const a = document.querySelector('#bfbgSheet a[data-prov="' + p + '"]'); a.addEventListener("click", e => e.preventDefault()); a.click(); return a.href + " " + a.target + " " + !document.getElementById("bfbgAsk").hidden; }));
      const n = mark(); await v.evaluate(() => { document.getElementById("bfbgUsdAmt").value = "20"; document.getElementById("bfbgISent").click(); }); await until(() => v.evaluate(() => !document.getElementById("bfbgThx").hidden), 10000);
      const c = calls(/./, n), done = await v.evaluate(() => document.getElementById("bfbgThx").textContent); await shot(v, "sent-" + w); await v.evaluate(() => document.getElementById("bfbgThxDone").click()); const back = await shut();
      check("B4. every wallet row works, \"Did you send it?\" follows, and \"I sent it\" tells the host" + at, J(z) === J([false, true, true, true]) && J(pays) === J(["https://paypal.me/rose _blank true", "https://cash.app/$rose _blank true"]) && c.length === 1 && /usd-claims$/.test(c[0].p) && c[0].body.provider === "cashapp" && String(c[0].body.amount) === "20" && /^Thank you\.Earth Rose will check and confirm it/.test(done) && back, J([z, pays, c, done, back]));
      const wait = (await U.pending(D, HUB, ME, S1)).body.pending[0]; await v.evaluate(() => { window.__c = []; const was = window.BFBag.celebrate; window.BFBag.celebrate = function (b, k, o) { const r = was.apply(this, arguments); window.__c.push([b && b.id, k, !!(o && o.silent), b.className]); return r; }; });
      const p0 = await v.evaluate(() => JSON.stringify(window.BFBag._state().played)); await U.decide(D, HUB, ME, S1, wait.id, { received: true }); await until(() => v.evaluate(() => window.__c.length > 0), 15000); await sleep(400); const cel = await v.evaluate(() => [window.__c, JSON.stringify(window.BFBag._state().played)]);
      check("B4b. confirmed, the bag celebrates once, with the USD sound" + at, cel[0].length === 1 && cel[0][0][0] === "bflvBagBtn" && cel[0][0][1] === "usd" && !cel[0][0][2] && cel[1] !== p0, J([cel, p0]));
      const m = mark(), tips = (await sb.from("live_tips").select("*")).data.length; const tip = await v.evaluate(() => { const b = [...document.querySelectorAll('[data-lv="tip"]')].find(x => x.offsetParent !== null || !x.hidden); if (!b) return false; b.click(); return true; });
      await until(() => v.evaluate(() => { const b = document.getElementById("bflvTipSend"); return b && !b.disabled; }), 10000); const words = await v.evaluate(() => (document.getElementById("bflvTipSend") || {}).textContent); await v.evaluate(() => document.getElementById("bflvTipSend").click()); await until(() => calls(/\/tip$/, m).length, 8000); const gone = await until(() => v.evaluate(() => !document.getElementById("bflvTipSend")), 8000);
      const sent = calls(/\/tip$/, m), after = (await sb.from("live_tips").select("*")).data.length; check("B5. the BizCash tip button opens and sends as before: { amount } alone, and the tip goes through" + at, tip && words === "Send 25 BFC" && sent.length === 1 && J(sent[0].body) === J({ amount: 25 }) && gone && after === tips + 1 && tipSaid.status === 200 && tipSaid.body.sent === 25 && moved.p_amount === 25 && moved.p_from === V4, J([tip, words, sent.map(x => x.body), gone, tips, after, tipSaid]));
      const any = await fromGift(v, desk), g = await look(v); await shot(v, "any-" + w); await v.keyboard.press("Escape"); check("B6. \"Any amount\" opens the same sheet: in front, USD only, and Escape closes it" + at, any && front(g) && usdOnly(g) && await shut(), J([any, g.x, g.row, g.out, g.live, g.bc, g.hidden, g.card, g.wide, g.title, g.rows]));
    }
    if (PARTS.includes("X")) {
      links = []; let v = await live({ width: 390, height: 844 }), o = await fromBag(v), l = await look(v); const none = await v.evaluate(() => { const n = document.getElementById("bfbgNone"); return n && [n.textContent, n.className, document.querySelectorAll("#bfbgGive button,#bfbgGive a,#bfbgGive input").length]; }); await shot(v, "none"); await v.keyboard.press("Escape"); await sleep(300);
      check("B7. a host with no wallet: \"Earth Rose hasn't set up USD support yet\" in the note style, in front, and it closes", o && front(l) && J(none) === J(["Earth Rose hasn't set up USD support yet", "bfbg-note", 0]) && await v.evaluate(() => !document.getElementById("bfbgSheet")), J([o, l, none]));
      links = LINKS.concat({ provider: "stripe", label: "Stripe", url: "https://buy.stripe.com/test" }); await fromBag(v); l = await look(v); check("B8. a host's own Stripe link keeps its row, with no greyed one beside it", l.card === null && l.rows.filter(r => /Card or Apple Pay|Stripe/.test(r)).length === 1 && l.rows.length === 4, J(l.rows)); await v.keyboard.press("Escape"); links = LINKS;
      W.W.extra = [["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: { ok: true, preferences: { app_languages_enabled: true, app_language: "ar" }, app_languages_enabled: true, app_language: "ar" } })]].concat(base);
      v = await live({ width: 390, height: 844 }); await v.evaluate(() => { const e = document.createElement("script"); e.src = "/scripts/i18n.js"; e.setAttribute("data-page", "home"); document.head.appendChild(e); }); await until(() => v.evaluate(() => document.documentElement.dir === "rtl"), 30000);
      o = await fromBag(v); await sleep(900); l = await look(v); await shot(v, "ar"); check("B9. in Arabic the sheet runs right to left, in front, with the same rows", o && front(l) && l.dir === "rtl" && l.bc === 0 && l.rows.length === 4 && !/Did you send|Card or Apple/.test(l.text), J(l));
    }
    if (PARTS.includes("R")) await partR();
    check("the pages raised no script error, and nothing asked another host", W.errs.length === 0 && W.W.errors.length === 0 && P.outside.filter(h => !/^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)).length === 0, J([W.errs.slice(0, 4), W.W.errors.slice(0, 2), [...new Set(P.outside)].slice(0, 4)]));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1000)); }
  finally { await W.stop(); }
  finish();

  /* BAGF 2026-12-28 ── R: what the bag reacts to ── */
  async function partR() {
    let recent = [], claimsOn = true, lang = null; await sb.from("live_gift_claims").delete().eq("live_id", S1);
    const mine = [["GET", /^\/api\/gifts\/recent$/, () => ({ status: 200, body: { gifts: recent, sounds: true } })], ["POST", /^\/api\/gifts\/report$/, () => ({ status: 200, body: { ok: true, amount: "$20", provider: "Cash App" } })],
      ["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: lang ? { ok: true, preferences: { app_languages_enabled: true, app_language: lang }, app_languages_enabled: true, app_language: lang } : { ok: true, preferences: {} } })],
      ["GET", /^\/api\/live\/([^/]+)\/gift-claims$/, (who, m) => GC.pending(D, HUB, who, m[1])]];
    W.W.extra = mine.concat(base);
    // the bag itself is watched: anything put on it, any change of its class or colour, any mote, either sound
    const watch = p => p.evaluate(() => { const b = document.getElementById("bflvBagBtn"); window.__seen = []; if (window.__mo) window.__mo.forEach(m => m.disconnect());
      const a = new MutationObserver(l => l.forEach(x => { if (x.type === "childList") [...x.addedNodes].forEach(n => window.__seen.push("+" + n.className)); else if (x.attributeName === "class" ? b.classList.contains("is-recv") : /--glow/.test(b.getAttribute("style") || "")) window.__seen.push(x.attributeName); }));
      a.observe(b, { childList: true, attributes: true, attributeFilter: ["class", "style"] }); const c = new MutationObserver(l => l.forEach(x => [...x.addedNodes].forEach(n => { if (n.className === "bfbg-mote") window.__seen.push("mote"); }))); c.observe(document.body, { childList: true });
      window.__mo = [a, c]; window.__p0 = Object.assign({}, window.BFBag._state().played); return !!b; });
    const saw = p => p.evaluate(() => { const n = window.BFBag._state().played, s = window.__seen; return { any: s.length, aura: s.filter(x => /^\+bfbg-aura/.test(x)).length, usd: s.filter(x => x === "+bfbg-aura usd").length, motes: s.filter(x => x === "mote").length, bcSound: n.bc - window.__p0.bc, usdSound: n.usd - window.__p0.usd }; });
    const still = s => s.any === 0 && s.bcSound === 0 && s.usdSound === 0, once = s => s.aura === 1 && s.usd === 1 && s.motes === 12 && s.usdSound === 1 && s.bcSound === 0;
    const both = async () => [await saw(v), await saw(h)], arm = async () => { await watch(v); await watch(h); }, landed = p => until(async () => (await saw(p)).aura > 0, 25000);
    const h = await W.open(ME, "__stage_live.html?as=" + ME); await h.evaluate(() => window.BFLive.goLive()); await h.waitForFunction(() => { const x = document.getElementById("bflvPrev"); return x && x.readyState >= 2; }, null, { timeout: 40000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click()); await h.waitForSelector("#bflvStage", { timeout: 40000 }); page = null; const v = await live({ width: 390, height: 844 }); await P.R.bag(D, HUB, ME, S1, { on: true });
    const bags = await until(() => h.evaluate(() => !!document.querySelector("#bflvBagBtn")), 40000); check("R0. the bag is on the viewer's screen and on the host's", bags && await v.evaluate(() => !!document.querySelector("#bflvBagBtn")));

    await arm(); const lines = p => p.evaluate(() => (document.getElementById("bflvCmts").textContent.match(/Tipped 25 BFC/g) || []).length), l0 = [await lines(v), await lines(h)], t = await P.R.tip(D, HUB, V4, S1, { amount: 25 });
    await until(async () => (await lines(v)) > l0[0] && (await lines(h)) > l0[1], 25000); await sleep(1500);
    const seen = await Promise.all([v, h].map(p => p.evaluate(() => { const f = window.BFLive.state().fx; return { fx: f ? Object.keys(f.seen).length : 0, chip: (document.getElementById("bflvBcN") || {}).textContent || null }; }))), r1 = await both();
    check("R1. a BizCash tip lands: its line, its coin effect and the host's chip, as before; the bag does nothing at all, on both screens", t.status === 200 && (await lines(v)) === l0[0] + 1 && (await lines(h)) === l0[1] + 1 && seen[0].fx === 1 && seen[1].fx === 1 && seen[1].chip === "25" && r1.every(still), J([t.status, seen, r1]));

    const notice = async g => { recent = [g]; await arm(); await h.evaluate(() => window.BFBag.received("2026-12-28T00:00:00Z")); await sleep(700); const s = await saw(h); s.toast = await h.evaluate(() => (document.getElementById("bfbgToast") || {}).textContent || ""); return s; };
    const nb = await notice({ id: "n1", kind: "bizcash", name: "Sam Ortiz", amount: 25, text: "x" }); await sleep(4800); const nu = await notice({ id: "n2", kind: "usd", name: "Sam Ortiz", amount: null, text: "Sam Ortiz says they sent you $20. Check Cash App to confirm." });
    check("R2. the host's notice of BizCash, or of USD not confirmed yet, shows as before and does nothing to the bag", nb.any === 0 && nb.bcSound === 0 && /sent you 25 BizCash/.test(nb.toast) && nu.any === 0 && /says they sent you \$20/.test(nu.toast), J([nb, nu]));

    const wait = async f => { await arm(); const c = await f(); await sleep(1500); const w = await both(); return [c, w]; };
    const [d, dw] = await wait(() => U.claim(D, HUB, V4, S1, { provider: "cashapp", amount: "20" })), dp = (await U.pending(D, HUB, ME, S1)).body.pending[0]; await U.decide(D, HUB, ME, S1, dp.id, { received: true }); await landed(v); await landed(h); await sleep(2500); const d2 = await both();
    check("R3. a USD donation: nothing while it waits; confirmed, the bag celebrates once with its USD sound, on both screens", d.status < 300 && dw.every(still) && d2.every(once), J([d.status, dw, d2]));
    const [g, gw] = await wait(() => GC.claim(D, HUB, V4, S1, { gift: "spark", qty: 1, provider: "cashapp" })), gid = (await sb.from("live_gift_claims").select("*").eq("live_id", S1).eq("status", "pending")).data[0]; await GC.decide(D, HUB, ME, S1, gid.id, { received: true }); await landed(v); await landed(h); await sleep(2500); const g2 = await both();
    const no = await wait(async () => { await GC.claim(D, HUB, V4, S1, { gift: "spark", qty: 1, provider: "cashapp" }); const x = (await sb.from("live_gift_claims").select("*").eq("live_id", S1).eq("status", "pending")).data[0]; return GC.decide(D, HUB, ME, S1, x.id, { received: false }); });
    check("R4. a USD gift: nothing while it waits; confirmed, one celebration with the USD sound, on both screens; Not received: nothing", g.status < 300 && gw.every(still) && g2.every(once) && no[1].every(still), J([g.status, gw, g2, no[1]]));

    await v.evaluate(() => { window.BFLive.state(); window.BFBag.openSheet({ name: "Earth Rose", liveBag: true, links: [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$rose" }], recipientId: "00000000-0000-4000-8000-000000000001", context: "live", usdClaim: null, bagEl: document.getElementById("bflvBagBtn") }); });
    await watch(v); await v.evaluate(() => { const a = document.querySelector("#bfbgSheet a[data-prov]"); a.addEventListener("click", e => e.preventDefault()); a.click(); document.getElementById("bfbgUsdAmt").value = "20"; document.getElementById("bfbgISent").click(); }); await until(() => v.evaluate(() => !document.getElementById("bfbgThx").hidden), 15000); await sleep(600); const r5 = await saw(v), said = await v.evaluate(() => document.getElementById("bfbgThx").textContent); await v.keyboard.press("Escape");
    check("R5. with the confirm switched off, \"I sent it\" thanks the giver and does nothing to the bag", /Thank you\./.test(said) && still(r5), J([said, r5])); await h.context().close().catch(() => null);

    if (MUTATE) return;   // the words are not what the breaks change
    const NONE = "Earth Rose hasn't set up USD support yet", NO = P.R.MESSAGES.bagUsdOnly, got = {}; links = [];
    for (lang of ["es", "ar", "zh"]) { const p = await live({ width: 390, height: 844 }); await p.evaluate(() => { const e = document.createElement("script"); e.src = "/scripts/i18n.js"; e.setAttribute("data-page", "home"); document.head.appendChild(e); }); await until(() => p.evaluate(l => document.documentElement.lang.indexOf(l) === 0, lang), 40000); await fromBag(p);
      await p.evaluate(t => { const e = document.createElement("p"); e.id = "__no"; e.textContent = t; document.getElementById("bfbgSheet").appendChild(e); }, NO); await until(() => p.evaluate(a => document.getElementById("bfbgNone").textContent !== a[0] && document.getElementById("__no").textContent !== a[1], [NONE, NO]), 20000); await shot(p, "none-" + lang);
      const x = await p.evaluate(() => [document.getElementById("bfbgNone").textContent, document.getElementById("__no").textContent]); await page.context().close(); page = null;
      let y = ""; const q = await W.open(ME, "gifts.html"); await until(async () => { y = await q.evaluate(() => { const e = [...document.querySelectorAll(".lb span")][0]; return e ? e.textContent : ""; }); return y && y !== "(including earlier bag gifts)"; }, 20000); await q.context().close(); got[lang] = x.concat(y); }
    const own = { es: /[a-z]/i, ar: /[\u0600-\u06FF]/, zh: /[\u4E00-\u9FFF]/ }; lang = null; links = LINKS;
    check("R6. the bag's line, the server's refusal and the Gifts page's label are in Spanish, Arabic and Chinese, the host's name as it is", Object.keys(own).every(l => got[l].every((x, i) => own[l].test(x) && x !== [NONE, NO, "(including earlier bag gifts)"][i]) && /Earth Rose/.test(got[l][0]) && /BizCash/.test(got[l][1])), J(got)); console.log("    " + J(got));
  }
})();
