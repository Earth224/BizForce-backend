/* scripts/checkLiveTopBar.js — PIFX 2026-12-21 (Part G, spec-06 Option A): the host's top bar on a phone Live.
     T1 left: the host's photo, name, a red dot with LIVE and the running time, and the gold BizCash chip; right: the viewers'
        faces with the count, Guests and End (an X); the old LIVE pill and the old End live button are gone
     T2 the time runs
     T3 a comment puts the person's face in the bar; a tip counts in the gold chip and the chip pops
     T4 the viewers button lists who has chatted, and closes
     T5 Guests opens the guest requests, and closes
     T6 End asks first, "End your Live?", with the Live time, who is watching, the BizCash received and the USD reported;
        Keep going, X and Escape leave the Live running; End Live ends it
   Every event comes through the real live room (lib/liveRoom.js) over the page's own event stream.
   Run: node scripts/checkLiveTopBar.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const LIVEJS = "scripts/bf-live.js";
const MUTATIONS = {
  "end-at-once": [[LIVEJS, 'else if (k === "endask") endAsk();', 'else if (k === "endask") endHost();']],
  "keep-going-ends": [[LIVEJS, '<button type="button" class="bflv-keep2" data-lv="sheetclose">Keep going</button>', '<button type="button" class="bflv-keep2" data-lv="endlive">Keep going</button>']],
  "tip-not-counted": [[LIVEJS, "if (C.host) tbBc(Number(d.amount) || 0);", "if (C.host) void 0;"]],
  "no-faces": [[LIVEJS, "if ((type === \"comment\" || type === \"tip\") && d && d.user && C.host) tbFace(d.user);", ""]],
  "viewers-dead": [[LIVEJS, 'else if (k === "viewers") viewersSheet();', 'else if (k === "viewers") void 0;']],
  "old-end-button": [[LIVEJS, '\'<button type="button" class="bflv-tbx" data-lv="endask" aria-label="\' + TEXT.endLive + \'">\' + ICON.x + \'</button></div>\' +',
    '\'<button type="button" class="bflv-end" data-lv="endlive">\' + TEXT.endLive + \'</button></div>\' +']]
};
const T = H.setup(__filename, MUTATIONS, [LIVEJS]);
const { check, finish, J } = T;
const P = require("./_pifxWorld")(T);
const sleep = P.sleep;

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const D = W.W.deps, HUB = W.W.hub, sb = D.sb, S1 = P.S1, ME = P.ME, V4 = P.V4;
  await sb.from("live_streams").update({ host_id: ME }).eq("id", S1);   // the signed-in member hosts this Live
  const rpc0 = sb.rpc;
  sb.rpc = async (name, args) => name === "bfc_tip_live" ? { data: 975, error: null } : rpc0(name, args);   // the tip's wallet move, answered here; nothing real moves
  W.W.extra = [["POST", /^\/api\/live\/([^/]+)\/(end|stop)$/, () => ({ status: 200, body: { length_s: 5, peak_viewers: 1 } })]];
  try {
    const p = await W.open(ME, "__stage_live.html?as=" + ME);
    await p.evaluate(() => window.BFLive.goLive());
    await p.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 25000 });
    /* on this bare stage page the Go live sheet shrinks to its camera preview (720 px), which puts Go live below the fold; it is pressed as the guard presses it */
    await p.evaluate(() => document.querySelector("[data-lv=start]").click());
    await p.waitForSelector("#bflvStage", { timeout: 25000 }); await sleep(1500);
    const bar = await p.evaluate(() => {
      const q = s => document.querySelector(s), lp = q("#bflvLpill"), x = q(".bflv-tbar [data-lv=endask]");
      return { name: lp && lp.textContent.replace(/\s+/g, " ").trim(), photo: !!(lp && lp.querySelector(".bflv-tbav > *")), dot: !!q("#bflvLpill .bflv-ldot"),
        viewers: !!q(".bflv-tbar [data-lv=viewers] #bflvEye"), guests: !!q(".bflv-tbar #bflvGpill[data-lv=g-sheet]"), end: x && x.getAttribute("aria-label"), endIsX: !!(x && x.querySelector("svg")) && !/\w/.test(x.textContent),
        chip: q("#bflvBc") && q("#bflvBc").textContent.replace(/\s+/g, " ").trim(), oldEnd: !!q(".bflv-end, [data-lv=endlive]"), oldPill: !!q(".bflv-hpill, .bflv-tag"),
        t0: (q("#bflvClock") || {}).textContent };
    });
    check("T1. the bar: the photo (or initials), Earth Rose, the red dot, LIVE and the time; viewers, Guests and an X for End; the gold chip at 0 BizCash; no old pill or End live button",
      /Earth Rose/.test(bar.name || "") && /LIVE/.test(bar.name || "") && bar.photo && bar.dot && bar.viewers && bar.guests && /end live/i.test(bar.end || "") && bar.endIsX && bar.chip === "0 BizCash" && !bar.oldEnd && !bar.oldPill, J(bar));
    await sleep(2200);
    const t1 = await p.textContent("#bflvClock");
    check("T2. the Live's time runs", /^\d\d:\d\d$/.test(t1) && t1 !== "00:00", J([bar.t0, t1]));

    /* the page's event stream may still be connecting on a busy machine: the comment is sent again (up to 4 times) until its face
       shows, which also proves the stream is up before the one tip is sent */
    let c = null;
    for (let i = 0; i < 4; i++) {
      c = await P.R.postComment(D, HUB, V4, S1, { text: "Hello from Sam " + i });
      if (await p.waitForFunction(() => (document.getElementById("bflvFaces") || {}).children.length > 0, null, { timeout: 6000 }).then(() => true, () => false)) break;
    }
    const faces = await p.evaluate(() => document.getElementById("bflvFaces").children.length);
    const tp = await P.R.tip(D, HUB, V4, S1, { amount: 25 });
    await p.waitForFunction(() => (document.getElementById("bflvBcN") || {}).textContent === "25", null, { timeout: 15000 }).catch(() => null);
    const chip = await p.evaluate(() => ({ n: document.getElementById("bflvBcN").textContent, pop: document.getElementById("bflvBc").classList.contains("is-pop"), label: document.getElementById("bflvBc").getAttribute("aria-label") }));
    check("T3. a comment puts Sam's face in the bar; a 25 BizCash tip counts in the chip, which pops",
      (c.status === 200 || c.status === 201) && faces >= 1 && tp.status === 200 && chip.n === "25" && chip.pop && /25/.test(chip.label), J([c.status, faces, tp.status, tp.body && tp.body.error, chip]));

    const sheetOpen = () => p.evaluate(() => { const s = document.querySelector(".bflv-sheet"); return s && !s.hidden && getComputedStyle(s).display !== "none" ? s.textContent.replace(/\s+/g, " ") : null; });
    /* a tap that cannot land (the control is not there) fails the check it belongs to, not the whole run */
    const tap = (sel, o) => p.click(sel, Object.assign({ timeout: 4000 }, o || {})).then(() => true, () => false);
    const closeX = async () => { await tap(".bflv-sheet [data-lv=sheetclose], .bflv-sheet [data-lv=close]"); await sleep(400); };
    await tap(".bflv-tbar [data-lv=viewers]"); await p.waitForSelector(".bflv-sheet", { timeout: 5000 }).catch(() => null); await sleep(200);
    const vs = await sheetOpen(); await closeX(); const vsShut = !(await sheetOpen());
    check("T4. the viewers button lists who has chatted (Sam Ortiz) and closes", /Watching now/.test(vs || "") && /Sam Ortiz/.test(vs || "") && vsShut, J([vs, vsShut]));
    await tap(".bflv-tbar #bflvGpill"); await p.waitForSelector(".bflv-sheet", { timeout: 5000 }).catch(() => null); await sleep(200);
    const gs = await sheetOpen(); await tap(".bflv-dim", { position: { x: 12, y: 12 } }); await sleep(400); const gsShut = !(await sheetOpen());   // the guest sheet (MGC) closes by a tap outside
    check("T5. Guests opens the guest requests, and a tap outside closes it", !!gs && gsShut, J([gs && gs.slice(0, 80), gsShut]));

    const ways = {};
    for (const [k, act] of [["keep", () => tap(".bflv-sheet .bflv-keep2")], ["x", () => closeX()], ["esc", () => p.keyboard.press("Escape")]]) {
      await tap(".bflv-tbar [data-lv=endask]"); await p.waitForSelector(".bflv-sheet", { timeout: 5000 }).catch(() => null); await sleep(200);
      const t = await sheetOpen(); await act(); await sleep(400);
      ways[k] = /End your Live\?/.test(t || "") && !(await sheetOpen()) && await p.evaluate(() => !!document.getElementById("bflvStage"));
      if (k === "keep") ways.stats = t;
    }
    const ended0 = (W.W.calls || []).filter(x => x.m === "POST" && /\/(end|stop)$/.test(x.p)).length;
    check("T6a. End asks first, with the Live time, who is watching, 25 BizCash received and the USD reported",
      /Live time/.test(ways.stats || "") && /Watching now/.test(ways.stats || "") && /25\s*BizCash received/.test(ways.stats || "") && /\$0\s*USD reported/.test(ways.stats || ""), J(ways.stats));
    check("T6b. Keep going, X and Escape each leave the Live running", ways.keep && ways.x && ways.esc && ended0 === 0, J([ways.keep, ways.x, ways.esc, ended0]));
    await tap(".bflv-tbar [data-lv=endask]"); await p.waitForSelector(".bflv-sheet", { timeout: 5000 }).catch(() => null); await sleep(200);
    await tap(".bflv-sheet [data-lv=endlive]"); await sleep(1500);
    const after = await p.evaluate(() => ({ stage: !!document.getElementById("bflvStage"), text: document.body.textContent.replace(/\s+/g, " ").slice(0, 300) }));
    check("T6c. End Live ends the Live", !after.stage, J(after));
    check("the page raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the Live page ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
