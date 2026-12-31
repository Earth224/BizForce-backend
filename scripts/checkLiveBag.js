/* scripts/checkLiveBag.js — PIFX 2026-12-21 (Part G, spec-05): the donation bag on a Live.
     L1 the server (lib/liveRoom.js bag): only the host, only a paid member, only on or off; on gives one of the three angles
        and tells everyone watching
     L2 the host turns it on from Pin product's "On screen" row (Show my donation bag, PAID); it shows on the host's screen;
        the host's tap on it opens the same sheet; off takes it away
     L3 a viewer sees it above the right-hand column, clear of the buttons, the comments and the product
     L3b dropped onto a button, the bag snaps to the nearest clear place
     L4 a viewer's tap (and, after a drag, a press with no pointer) opens the bag's sheet with the host's wallets; Escape closes it
        BAG 2026-12-28: real USD only (scripts/checkLiveSupportBag.js has the rest). BEFORE: BizCash too, sent as a Live tip
     L5 the arrow keys move it and the place is kept; Home puts it back
     L6 the host turning it off takes it from the viewer's screen; leaving the Live takes it away too
   Run: node scripts/checkLiveBag.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const LIVEJS = "scripts/bf-live.js", LBAG = "scripts/bf-live-bag.js";
const MUTATIONS = {
  "bag-free-members": [["@lib/liveRoom.js", 'if (body.on && (await tierOf(deps, userId)) !== "member") return fail(403, MESSAGES.bagPaid, "not_paid");', ""]],
  "bag-anyone": [["@lib/liveRoom.js", 'if (s.host_id !== userId) return fail(403, MESSAGES.bagHost, "not_host");', ""]],
  "bag-event-ignored": [[LIVEJS, 'if (type === "bag") { bagSet(d && d.bag); return; }', 'if (type === "bag") { return; }']],
  /* FIX1 2026-12-28: the host's bag by default, and their tap opens their Gifts. BEFORE: neither */
  "bag-not-by-itself": [[LIVEJS, 'if (type === "hello" && d && !d.bag && C.host) bagDefault(C, d.you || C.me);', '']],
  "host-tap-on-screen": [[LIVEJS, 'onHostTap: giftsSheet });', 'onHostTap: pinSheet });']],
  "bag-over-buttons": [[LBAG, "function clear(x, y, bl) { var b = box(x, y); return !bl.some(function (k) { return hit(b, k); }); }", "function clear(x, y, bl) { return true; }"]],
  "bag-place-forgotten": [[LBAG, "var p = within(M.x + d[0], M.y + d[1]); put(p[0], p[1]); keep();", "var p = within(M.x + d[0], M.y + d[1]); put(p[0], p[1]);"]],
  "click-eaten-forever": [[LBAG, "function eat() { b.__noClick = true; clearTimeout(b.__eatT); b.__eatT = setTimeout(function () { b.__noClick = false; }, 450); }", "function eat() { b.__noClick = true; }"]],
  "bag-stays-after-live": [[LIVEJS, "function cmStop() { voiceStop(); if (window.BFLiveBag) window.BFLiveBag.unmount(); gStop();", "function cmStop() { voiceStop(); gStop();"]]
};
const T = H.setup(__filename, MUTATIONS, [LIVEJS, LBAG, "@lib/liveRoom.js"]);
const { check, finish, J } = T;
const P = require("./_pifxWorld")(T);
const sleep = P.sleep;

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const D = W.W.deps, HUB = W.W.hub, sb = D.sb, S1 = P.S1, ME = P.ME, V4 = P.V4, OTHER = P.OTHER;
  await sb.from("live_streams").update({ host_id: ME }).eq("id", S1);
  W.W.extra = [["POST", /^\/api\/live\/([^/]+)\/bag$/, (who, m, b) => P.R.bag(D, HUB, who, m[1], b)]];
  try {
    /* L1: the server */
    const free = Object.assign({}, D, { tierOf: async () => "free" });
    const r = await Promise.all([P.R.bag(D, HUB, OTHER, S1, { on: true }), P.R.bag(free, HUB, ME, S1, { on: true }), P.R.bag(D, HUB, ME, S1, { on: "yes" })]);
    check("L1a. refused: someone not the host (403 not_host), a free member (403 not_paid), anything but on or off (400)",
      J(r.map(x => x.status + ":" + (x.body && x.body.reason))) === J(["403:not_host", "403:not_paid", "400:bad_bag"]), J(r.map(x => [x.status, x.body])));

    /* L2: the host */
    const h = await W.open(ME, "__stage_live.html?as=" + ME);
    await h.evaluate(() => window.BFLive.goLive());
    await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 25000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click());   // pressed as the guard presses it (the bare stage page)
    await h.waitForSelector("#bflvStage", { timeout: 25000 }); await sleep(1500);
    const openPin = async () => { await h.evaluate(() => { const t = document.querySelector(".bflv-tbtn button, [data-lv=tools]"); if (t) t.click(); }); await sleep(400);
      await h.evaluate(() => { const t = document.querySelector("[data-lv=product]"); if (t) t.click(); }); await h.waitForSelector("[data-lv=bagtoggle]", { timeout: 6000 }).catch(() => null); };
    await openPin();
    /* FT2 2026-12-31: up to 12 s for the bag to come on by itself; if it never does, L2a fails. BEFORE: read about 2 s in, whatever this
       machine's stalled connection was doing (once, the Live's event stream had not even reached the check's server) */
    await h.waitForFunction(() => { const b = document.querySelector("[data-lv=bagtoggle]"); return b && b.getAttribute("aria-checked") === "true"; }, null, { timeout: 12000 }).catch(() => null);
    const row =await h.evaluate(() => { const sw = document.querySelector("[data-lv=bagtoggle]"), r = sw && sw.closest(".bflv-lrow"); return { t: r && r.textContent.replace(/\s+/g, " "), role: sw && sw.getAttribute("role"), on: sw && sw.getAttribute("aria-checked"), head: (document.querySelector(".bflv-sheet h2") || {}).textContent }; });
    /* FIX1 2026-12-28: it is on by itself; the switch turns it off, and on again. BEFORE: off at first */
    const swIs = v => h.waitForFunction(v => { const b = document.querySelector("[data-lv=bagtoggle]"); return b && !b.disabled && b.getAttribute("aria-checked") === v && !!document.querySelector("#bflvBag") === (v === "true"); }, v, { timeout: 8000 }).then(() => true, () => false);
    await h.click("[data-lv=bagtoggle]"); const wentOff = await swIs("false");
    await h.click("[data-lv=bagtoggle]"); await swIs("true");
    await h.waitForSelector("#bflvBag", { timeout: 15000 }).catch(() => null);
    const hostBag = await h.evaluate(() => ({ bag: !!document.querySelector("#bflvBag"), on: (document.querySelector("[data-lv=bagtoggle]") || {}).getAttribute && document.querySelector("[data-lv=bagtoggle]").getAttribute("aria-checked") }));
    check("L2a. Pin product opens with \"On screen\": Show my donation bag, PAID, a switch, on by itself while the Support page is on",
      /On screen/.test(row.head || "") && /Show my donation bag/.test(row.t || "") && /PAID/.test(row.t || "") && row.role === "switch" && row.on === "true", J(row));
    check("L2b. the switch takes the bag away and brings it back, and says so", wentOff && hostBag.bag && hostBag.on === "true", J(hostBag));
    const angle = (await P.R.bag(D, HUB, ME, S1, { on: true })).body.bag.angle;
    check("L1b. on gives one of the three angles, the same each time", P.R.BAG_ANGLES.indexOf(angle) !== -1 && P.R.BAG_ANGLES.length === 3, J([angle, P.R.BAG_ANGLES]));
    await h.keyboard.press("Escape"); await sleep(300);
    await h.evaluate(() => { const s = document.querySelector(".bflv-sheet"); if (s) document.querySelector(".bflv-dim").click(); });
    await sleep(300);
    await h.evaluate(() => document.querySelector("#bflvBagBtn").click()); await sleep(700);   // a click without a pointer opens at once
    /* FIX1 2026-12-28: the host's own Gifts, over the Live. BEFORE: the On screen sheet */
    const hostTap = await h.waitForFunction(() => { const f = document.getElementById("bflvGv"); return !!(f && f.offsetHeight > 100 && document.getElementById("bflvStage")); }, null, { timeout: 9000 }).then(() => true, () => false);
    check("L2c. the host's tap on the bag opens their Gifts over the Live, which goes on", hostTap);
    await h.evaluate(() => { const d = document.querySelector(".bflv-dim"); if (d) d.click(); }); await sleep(300);

    /* L3 to L5: a viewer */
    const v = await W.open(V4, "__stage_live.html?as=" + V4);
    await v.evaluate(id => window.BFLive.watch(id), S1);
    await v.waitForSelector("#bflvBag", { timeout: 20000 }).catch(() => null);
    await sleep(1200);
    const place = await v.evaluate(() => {
      const b = document.querySelector("#bflvBagBtn"); if (!b) return { bag: false };
      const r = b.getBoundingClientRect(), hit = (a, c) => a.left < c.right && a.right > c.left && a.top < c.bottom && a.bottom > c.top;
      /* every control on the screen (buttons, links, fields), the comments and the product */
      const over = [...document.querySelectorAll("button, a[href], input, #bflvCmts, .bflv-c, .bflv-prod")]
        .filter(e => !e.closest("#bflvBag") && e.offsetParent !== null).filter(e => hit(r, e.getBoundingClientRect())).map(e => e.className || e.id);
      const rail = document.querySelector(".bflv-gift");   // the right-hand column's top: Gifts, above Tip and Share
      const rr = rail && rail.getBoundingClientRect();
      return { bag: true, over, x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), railX: rr && Math.round(rr.left), above: rr ? r.bottom <= rr.top + 1 : null, right: r.left > innerWidth / 2 };
    });
    check("L3. the viewer sees the bag on the right, above the right-hand column, over no button, comment or product",
      place.bag && place.over.length === 0 && place.right && place.above === true, J(place));
    /* L3b: dropped onto a button of the right-hand column, it snaps to the nearest clear place (pointer events with their
       page positions, as a finger gives them) */
    const drop = await v.evaluate(async () => {
      const sl = ms => new Promise(r => setTimeout(r, ms)), b = document.querySelector("#bflvBagBtn");
      const t = document.querySelector(".bflv-gift");   // dropped right onto Gifts
      if (!b || !t) return { none: !t };
      const r0 = b.getBoundingClientRect(), rt = t.getBoundingClientRect(), x0 = r0.left + r0.width / 2, y0 = r0.top + r0.height / 2;
      const ev = (type, x, y) => b.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, pointerId: 7, pointerType: "touch", isPrimary: true, button: 0, clientX: x, clientY: y }));
      ev("pointerdown", x0, y0);
      for (let i = 1; i <= 6; i++) { ev("pointermove", x0 + (rt.left + rt.width / 2 - x0) * i / 6, y0 + (rt.top + rt.height / 2 - y0) * i / 6); await sl(16); }
      ev("pointerup", rt.left + rt.width / 2, rt.top + rt.height / 2); await sl(250);
      const r = b.getBoundingClientRect(), hit = (a, c) => a.left < c.right && a.right > c.left && a.top < c.bottom && a.bottom > c.top;
      const over = [...document.querySelectorAll("button, a[href], input, #bflvCmts, .bflv-c, .bflv-prod")]
        .filter(e => !e.closest("#bflvBag") && e.offsetParent !== null).filter(e => hit(r, e.getBoundingClientRect())).map(e => e.className || e.id);
      return { moved: Math.abs(r.top - r0.top) + Math.abs(r.left - r0.left) > 4, over, kept: localStorage.getItem("bf_lvbag_viewer") };
    });
    check("L3b. dropped onto a button of the right-hand column, the bag snaps to a clear place and the place is kept", drop.moved && drop.over && drop.over.length === 0 && !!drop.kept, J(drop));
    await v.evaluate(() => { localStorage.removeItem("bf_lvbag_viewer"); window.BFLiveBag.reset(); });
    await sleep(700);   // past the moment a lift's click is eaten: the press below (a click with no pointer, as from a keyboard) must open the sheet
    await v.evaluate(() => document.querySelector("#bflvBagBtn").click());
    await v.waitForSelector("#bfbgSheet", { timeout: 8000 }).catch(() => null);
    const sh = await v.evaluate(() => { const s = document.querySelector("#bfbgSheet"); return s ? { t: s.textContent.replace(/\s+/g, " "), cash: !!s.querySelector("[data-prov=cashapp]"), zelle: !!s.querySelector("#bfbgZelle"), bc: !!s.querySelector("#bfbgSendBC") } : null; });
    await v.keyboard.press("Escape"); await sleep(400);
    const shut = await v.evaluate(() => !document.querySelector("#bfbgSheet"));
    check("L4a. the viewer's tap opens the bag's sheet with Earth Rose's wallets (Cash App, Zelle) and no BizCash",   // BAG 2026-12-28: BEFORE: and BizCash
      sh && sh.cash && sh.zelle && !sh.bc && !/BizCash/.test(sh.t), J(sh && Object.assign({}, sh, { t: sh.t.slice(0, 120) })));
    check("L4b. Escape closes the sheet", shut);   // BAG 2026-12-28: BEFORE: + BizCash from the bag goes as a Live tip
    const k0 = await v.evaluate(() => { const b = document.querySelector("#bflvBagBtn"); b.focus(); return b.getBoundingClientRect().left; });
    await v.keyboard.press("ArrowLeft"); await v.keyboard.press("ArrowLeft"); await sleep(200);
    const k1 = await v.evaluate(() => ({ x: document.querySelector("#bflvBagBtn").getBoundingClientRect().left, kept: localStorage.getItem("bf_lvbag_viewer") }));
    await v.keyboard.press("Home"); await sleep(200);
    const k2 = await v.evaluate(() => ({ x: document.querySelector("#bflvBagBtn").getBoundingClientRect().left, kept: localStorage.getItem("bf_lvbag_viewer") }));
    check("L5. the arrow keys move the bag and the place is kept; Home puts it back", k1.x < k0 - 4 && !!k1.kept && Math.abs(k2.x - k0) < 2 && k2.kept === null, J([k0, k1, k2]));

    /* L6 */
    await P.R.bag(D, HUB, ME, S1, { on: false });
    await v.waitForFunction(() => !document.querySelector("#bflvBag"), null, { timeout: 8000 }).catch(() => null);
    const offV = await v.evaluate(() => !document.querySelector("#bflvBag"));
    await P.R.bag(D, HUB, ME, S1, { on: true });
    await v.waitForSelector("#bflvBag", { timeout: 8000 }).catch(() => null);
    const backOn = await v.evaluate(() => !!document.querySelector("#bflvBag"));
    await v.evaluate(() => { const b = document.querySelector("[data-lv=back]"); if (b) b.click(); });   // the viewer's Back out of the Live
    await sleep(800);
    const left = await v.evaluate(() => ({ bag: !!document.querySelector("#bflvBag"), live: !!document.querySelector("#bflvVideo"), held: !!(window.BFLiveBag && window.BFLiveBag.isOn()) }));
    check("L6. turned off, the bag leaves the viewer's screen (and returns when turned on); leaving the Live takes it away",
      offV && backOn && !left.live && !left.bag && !left.held, J([offV, backOn, left]));
    check("the pages raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the Live pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
