/* scripts/checkLiveOnce.js — FT2 2026-12-31: ONE SUPPORT BAG, AND THE LIT LAYOUT IS THE ONE EVERYONE SEES. BEFORE: no such check.
     O1 Lives started one after another (LIVE_STARTS, 4 by default), every second one with the bag's scripts slow to come: each host's screen
        has exactly one bag from the moment it shows, and each of the bag's two scripts is on the page once
     O2 the bag turned off while its script is still loading: none appears afterwards; turned on again: one
     O3 the switch off and on 10 times: none, then one, each time, and never two at any moment
     O4 the guest layout, 20 quick taps, with every answer late and the older ones latest: the lit button is the newest tap all the way,
        and the server, which tells everyone watching, ends on the same one; the requests go one at a time, so none overtakes another
     O5 a layout the server refuses: the lit button goes back to the one everyone has
     O6 an older, slower answer about the guests never replaces a newer one
   No live rows, nothing leaves the machine.
   Run: node scripts/checkLiveOnce.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const LIVEJS = "scripts/bf-live.js", LBAG = "scripts/bf-live-bag.js";
const MUTATIONS = {
  "two-mounts-two-bags": [[LBAG, "if (mine !== turn || !o.root.isConnected) return null;", "if (!o.root.isConnected) return null;"]],
  "off-while-waiting": [[LBAG, "    turn++;   // FT2 2026-12-31: a mount still waiting is off too.", "    // a mount still waiting is off too."]],
  "script-for-every-ask": [[LIVEJS, "if (!S.liveBagP) S.liveBagP = new Promise(", "S.liveBagP = new Promise("]],
  "older-tap-stands": [[LIVEJS, "return G.layMine || k; }", "return k; }"]],
  "taps-all-at-once": [[LIVEJS, "    if (G.layBusy) return G.layBusy;\n", ""]],
  "refused-stays-lit": [[LIVEJS, "if (G.layTold) show(G.layTold); }", "}"]],
  "older-answer-wins": [[LIVEJS, "if (S.g !== G || n < (G.askDone || 0)) return null;", "if (S.g !== G) return null;"]]
};
const T = H.setup(__filename, MUTATIONS, [LIVEJS, LBAG]);
const { check, finish, J } = T;
const P = require("./_pifxWorld")(T);
const sleep = P.sleep, STARTS = Number(process.env.LIVE_STARTS || 4);

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const D = W.W.deps, HUB = W.W.hub, sb = D.sb, S1 = P.S1, ME = P.ME, G = P.G;
  await sb.from("live_streams").update({ host_id: ME }).eq("id", S1);
  const slow = { layout: null, guests: null, refuse: false, list: null, now: 0, most: 0 };
  W.W.extra = [["POST", /^\/api\/live\/([^/]+)\/bag$/, (who, m, b) => P.R.bag(D, HUB, who, m[1], b)],
    ["GET", /^\/api\/live\/([^/]+)\/guests$/, async (who, m) => { const w = slow.guests ? slow.guests() : 0, r = await G.list(D, HUB, who, m[1]), a = { status: r.status, body: JSON.parse(J(r.body)) }; if (slow.list) Object.assign(a.body, slow.list()); await sleep(w); return a; }],   // read now, answered late: an old answer
    ["POST", /^\/api\/live\/([^/]+)\/guests\/layout$/, async (who, m, b) => { slow.most = Math.max(slow.most, ++slow.now); try { if (slow.layout) await sleep(slow.layout()); if (slow.refuse) return { status: 500, body: { error: "Try again" } }; return await G.layout(D, HUB, who, m[1], b); } finally { slow.now--; } }]];
  const told = async () => (await G.list(D, HUB, ME, S1)).body.layout;

  /* a host's Live: the page watches every change, so a second bag is seen even when it lasts a moment */
  async function live(late) {
    /* every Live begins with neither on nor off said, as a new Live does */
    HUB.rooms && HUB.rooms.delete && HUB.rooms.delete(S1); await sb.from("live_streams").update({ bag_on: null }).eq("id", S1);
    const h = await W.open(ME, "__stage_live.html?as=" + ME);
    if (late) await h.route(/\/scripts\/(bf-live-bag|bf-bag)\.js/, async r => { await sleep(late); await r.continue().catch(() => null); });
    await h.evaluate(() => { window.__most = 0; new MutationObserver(() => { window.__most = Math.max(window.__most, document.querySelectorAll(".bflb").length); }).observe(document.documentElement, { childList: true, subtree: true }); window.BFLive.goLive(); });
    await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 25000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click());
    await h.waitForSelector("#bflvStage", { timeout: 25000 });
    return { h, tags: () => h.evaluate(() => ["/scripts/bf-live-bag.js", "/scripts/bf-bag.js"].map(n => [...document.scripts].filter(s => new URL(s.src || "x:").pathname === n).length)), bags: () => h.evaluate(() => [document.querySelectorAll(".bflb").length, window.__most]), end: () => h.context().close() };
  }
  try {
    /* O1 */
    const seen = [];
    for (let i = 0; i < STARTS; i++) {
      const L = await live(i % 2 ? 350 : 0);
      await L.h.waitForSelector(".bflb", { timeout: 15000 }).catch(() => null); await sleep(900);
      seen.push((await L.bags()).concat(await L.tags())); await L.end();
    }
    check("O1. " + STARTS + " Lives started in a row: one bag on each host's screen, never two, and each of its scripts on the page once", seen.length === STARTS && seen.every(x => J(x) === "[1,1,1,1]"), J(seen));

    /* O2 */
    let L = await live(1500), h = L.h;
    await h.waitForFunction(() => [...document.scripts].some(s => /\/bf-bag\.js/.test(s.src)), null, { timeout: 15000 });   // the bag's second script is on its way: the mount is waiting for it
    const before = await L.bags(); await P.R.bag(D, HUB, ME, S1, { on: false });
    await sleep(4200); const offLate = await L.bags();
    await P.R.bag(D, HUB, ME, S1, { on: true }); await h.waitForSelector(".bflb", { timeout: 9000 }).catch(() => null); await sleep(500); const onAgain = await L.bags();
    check("O2. turned off while its script is still on the way, no bag appears; turned on again, one", before[0] === 0 && J(offLate) === "[0,0]" && J(onAgain) === "[1,1]", J([before, offLate, onAgain]));

    /* O3: the switch itself */
    await h.evaluate(() => { const t = document.querySelector(".bflv-tbtn button, [data-lv=tools]"); if (t) t.click(); }); await sleep(400);
    await h.evaluate(() => { const t = document.querySelector("[data-lv=product]"); if (t) t.click(); }); await h.waitForSelector("[data-lv=bagtoggle]", { timeout: 6000 });
    const flips = [];
    for (let i = 0; i < 20; i++) {
      const want = i % 2 ? 1 : 0; await h.evaluate(() => { window.__most = 0; document.querySelector("[data-lv=bagtoggle]").click(); });
      await h.waitForFunction(n => { const b = document.querySelector("[data-lv=bagtoggle]"); return b && !b.disabled && b.getAttribute("aria-checked") === String(!!n) && document.querySelectorAll(".bflb").length === n; }, want, { timeout: 6000 }).catch(() => null);
      await sleep(150); flips.push((await L.bags()).join("/"));
    }
    check("O3. the switch off and on 10 times: none, then one, each time, and never two", flips.every((x, i) => i % 2 ? x === "1/1" : /^0\/[01]$/.test(x)), J(flips));
    await h.evaluate(() => { const d = document.querySelector(".bflv-dim"); if (d) d.click(); }); await sleep(400);

    /* O4: every answer late, the older ones latest */
    await h.evaluate(() => window.BFLive.gAct("g-sheet", document.body)); await h.waitForSelector(".bflv-gsheet [data-lv=g-lay-grid]", { timeout: 9000 });
    let nG = 0, nL = 0; slow.guests = () => Math.max(40, 1400 - 70 * nG++); slow.layout = () => Math.max(30, 700 - 60 * nL++);
    const run = await h.evaluate(async () => {
      const lit = () => [...document.querySelectorAll(".bflv-gsheet .bflv-glay")].filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.getAttribute("data-lv").slice(6)).join("+"), wrong = []; let want = "", n = 0;
      const look = () => { n++; if (want && lit() !== want) wrong.push([want, lit()]); }, t = setInterval(look, 10);
      for (let i = 0; i < 20; i++) { want = i % 2 ? "boxes" : "grid"; if (i === 19) want = "grid"; const b = document.querySelector(".bflv-gsheet [data-lv=g-lay-" + want + "]"); b.click(); look(); await new Promise(r => setTimeout(r, 45 + (i % 4) * 30)); }
      await new Promise(r => setTimeout(r, 3500)); clearInterval(t); look(); return { want, lit: lit(), n, wrong: wrong.length, first: wrong.slice(0, 3) };
    });
    const server = await told();
    check("O4. 20 quick layout taps with late answers: the lit button is the newest tap at every look, everyone is told the same layout, and the requests go one at a time", run.n > 100 && run.wrong === 0 && run.lit === run.want && server === run.lit && slow.most === 1, J([run, server, slow.most]));

    /* O5 */
    slow.guests = slow.layout = null; slow.refuse = true;
    const back = await h.evaluate(async () => { document.querySelector(".bflv-gsheet [data-lv=g-lay-boxes]").click(); await new Promise(r => setTimeout(r, 900)); return [...document.querySelectorAll(".bflv-gsheet .bflv-glay")].filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.getAttribute("data-lv").slice(6)).join("+"); });
    slow.refuse = false; const has = await told();
    check("O5. a layout the server refuses: the lit button goes back to the layout everyone has", back === "grid" && has === "grid", J([back, has]));

    /* O6: the first answer is the older one, and comes last */
    let k = 0; const who = n => ({ requests: n ? [{ id: P.V4, name: "Sam Ortiz", follows_you: true }] : [], waiting: n }), delays = [900, 50];
    slow.guests = () => delays[k] || 0; slow.list = () => who(k++ ? 1 : 0);
    await h.evaluate(() => { window.BFLive.gAct("g-tab-requests", document.body); setTimeout(() => window.BFLive.gAct("g-tab-requests", document.body), 60); }); await sleep(1700);
    const rows = await h.evaluate(() => (document.querySelector(".bflv-gsheet .bflv-gbody") || {}).textContent || "");
    check("O6. an older answer about the guests that comes late does not replace the newer one", k === 2 && /Sam Ortiz/.test(rows), J([k, rows.slice(0, 160)]));
    await L.end();
    check("the pages raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the Live pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
