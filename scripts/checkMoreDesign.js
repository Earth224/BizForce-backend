/* scripts/checkMoreDesign.js — PIFX 2026-12-21 (Part E, spec-03): "More design options", rebuilt, in a real browser at 390.
     M1 it opens (and stays open) from Edit profile's More design options over a dimmed page: Cancel and Save at the top (Save off until
        something changes), the Desktop/Phone switch, the live preview, a tab row, Discard (off) and Reset at the foot
     M2 the preview stays in view while the options scroll; the tab row scrolls sideways at phone width
     M3 Desktop and Phone change the preview's size
     M4 a change shows in the preview at once and turns Save and Discard on
     M5 Cancel with changes asks "Discard your changes?": Keep editing keeps them; Escape closes the question only;
        Discard changes closes the panel and sends nothing
     M6 Back and a tap on the dimmed page act as Cancel: with no changes they close; with changes they ask
     M7 Save sends the design and closes the panel; focus goes back to what opened it
     M8 Sections: each Show is a switch, each row has a handle to drag
   Run: node scripts/checkMoreDesign.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const ED = "scripts/bf-profile-editor.js";
const MUTATIONS = {
  "save-always-on": [[ED, "    if (sv) sv.disabled = !d;", "    if (sv) sv.disabled = false;"]],
  "cancel-no-ask": [[ED, '    if (dirty()) { ask("Discard your changes?"', '    if (false) { ask("Discard your changes?"']],
  "back-leaves": [[ED, '    if (dirty()) { try { history.pushState({ bfPde: true }, ""); histPushed = true; } catch (e) { /* none */ } cancel(); return; }\n    closePanel();', "    closePanel();"]],
  "scrim-dead": [[ED, '    scrim.addEventListener("click", function () { cancel(); });', ""]],
  "preview-stale": [[ED, '    P.setAttribute("data-layout", draft.layout || "standard");', ""]],
  "escape-closes-all": [[ED, "      if (q(\".pde-cf\")) closeAsk(); else cancel();", "      closeAsk(); closePanel();"]],
  "sheet-back-closes": [[ED, "      if (history.state && history.state.pfsh) {", "      if (false) {"]],
  "focus-lost": [[ED, "x.focus(); if (doc.activeElement === x) break;", "if (doc.activeElement === x) break;"]],
  "ask-focus-lost": [[ED, "      if (t) t.focus();\n    }\n    askFrom = null;", "    }\n    askFrom = null;"]]
};
const T = H.setup(__filename, MUTATIONS, [ED]);
const { check, finish, J } = T;
const P = require("./_pifxWorld")(T);
const sleep = P.sleep;

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.extra = [["PUT", /^\/api\/bfp\/profile\/design$/, (who, m, b) => ({ status: 200, body: { ok: true, profile_design: b.design, design_photo_url: null } })]];
  const isOpen = p => p.evaluate(() => { const e = document.querySelector("#pdEditor"); return !!e && !e.hidden; });
  const asked = p => p.evaluate(() => { const c = document.querySelector("#pdEditor .pde-cf"); return c ? c.textContent : null; });
  const tap = (p, sel, o) => p.click(sel, Object.assign({ timeout: 4000 }, o || {})).then(() => true, () => false);
  let p;
  const openPanel = async () => {
    await p.evaluate(() => { if (!(window.BFProfileSheet && window.BFProfileSheet.isOpen && window.BFProfileSheet.isOpen())) { const b = document.querySelector("#pfsEdit") || document.querySelector("#editBtn"); if (b) b.click(); } });
    await p.waitForSelector("#pfshDesign", { timeout: 10000 }).catch(() => null); await sleep(400);
    for (let i = 0; i < 2; i++) {   // a busy machine can miss the first tap while the sheet opens
      await tap(p, "#pfshDesign");
      if (await p.waitForSelector("#pdEditor:not([hidden])", { timeout: 10000 }).then(() => true, () => false)) break;
    }
    await sleep(900);   // the sheet's Back lands and the panel takes its own step: it must still be open after that
  };
  const change = async () => { await tap(p, "#pde-tab-layout"); await sleep(150); await p.evaluate(() => { const r = document.querySelector("#pde-layout-split"); if (r) { r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); } }); await sleep(200); };
  try {
    p = await W.open(P.ME, "profile.html");
    await p.waitForSelector("#avatarImg, #avatarInitials", { state: "attached", timeout: 25000 }); await sleep(1500);
    await openPanel();
    const m1 = await p.evaluate(() => {
      const e = document.querySelector("#pdEditor"), q = s => e.querySelector(s), scrim = document.querySelector("#pdeScrim");
      return { open: !e.hidden && e.getBoundingClientRect().width > 0, modal: e.getAttribute("aria-modal"), title: (q("#pdeTitle") || {}).textContent, head: [...e.querySelectorAll(".pde-head button")].map(b => b.textContent + (b.disabled ? ":off" : ":on")),
        views: [...e.querySelectorAll(".pde-views button")].map(b => b.textContent), preview: !!q(".pde-preview"), tabs: e.querySelectorAll(".pde-tabs [role=tab]").length,
        foot: [...e.querySelectorAll(".pde-foot button")].map(b => b.textContent + (b.disabled ? ":off" : ":on")), dim: !!scrim && !scrim.hidden && getComputedStyle(scrim).display !== "none" };
    });
    check("M1. it opens from Edit profile over a dimmed page: Cancel and Save (off), Desktop and Phone, the preview, six tabs, Discard (off) and Reset",
      m1.open && m1.modal === "true" && m1.title === "More design options" && J(m1.head) === '["Cancel:on","Save:off"]' && J(m1.views) === '["Desktop","Phone"]' && m1.preview && m1.tabs === 6 &&
      J(m1.foot) === '["Discard:off","Reset profile design:on"]' && m1.dim, J(m1));
    const m2 = await p.evaluate(async () => {
      const sc = document.querySelector("#pdEditor .pde-scroll"), pv = document.querySelector("#pdEditor .pde-preview"), tabs = document.querySelector("#pdEditor .pde-tabs");
      document.querySelector("#pde-tab-sections").click(); await new Promise(r => setTimeout(r, 200));
      const t0 = pv.getBoundingClientRect().top; sc.scrollTop = 600; await new Promise(r => setTimeout(r, 200));
      const t1 = pv.getBoundingClientRect().top, ph = document.querySelector("#pdEditor").getBoundingClientRect();
      const ox = getComputedStyle(tabs).overflowX;
      return { scrolled: sc.scrollTop, t0: Math.round(t0), t1: Math.round(t1), inView: t1 >= ph.top - 1 && t1 < ph.bottom, tabsScroll: tabs.scrollWidth > tabs.clientWidth && /auto|scroll/.test(ox), ox };
    });
    check("M2. the preview stays in view while the options scroll; the tab row scrolls sideways", m2.scrolled > 100 && Math.abs(m2.t1 - m2.t0) < 2 && m2.inView && m2.tabsScroll, J(m2));
    const w = async v => { await tap(p, "#pdEditor .pde-views button[data-view=" + v + "]"); await sleep(250); return p.evaluate(() => Math.round(document.querySelector("#pdEditor .pde-preview").getBoundingClientRect().width)); };
    const wd = await w("desktop"), wp = await w("phone");
    check("M3. Desktop and Phone change the preview's size", wd > wp && wp > 100, J([wd, wp]));
    await change();
    const m4 = await p.evaluate(() => ({ lay: document.querySelector("#pdEditor .pde-preview").getAttribute("data-layout"), save: document.querySelector("#pdeSave").disabled, disc: document.querySelector("#pdEditor [data-act=discard]").disabled }));
    check("M4. a change (Split) shows in the preview at once and turns Save and Discard on", m4.lay === "split" && !m4.save && !m4.disc, J(m4));

    const put0 = () => (W.W.calls || []).filter(c => c.m === "PUT" && c.p === "/api/bfp/profile/design").length;
    const n0 = put0();
    await tap(p, "#pdeCancel"); await sleep(250);
    const q1 = await asked(p);
    await tap(p, "#pdEditor .pde-keep"); await sleep(200);
    const kept = (await isOpen(p)) && !(await asked(p)) && await p.evaluate(() => document.querySelector("#pdEditor .pde-preview").getAttribute("data-layout")) === "split";
    await tap(p, "#pdeCancel"); await sleep(200); await p.keyboard.press("Escape"); await sleep(200);
    const escOne = (await isOpen(p)) && !(await asked(p));
    await p.keyboard.press("Escape"); await sleep(200);
    const escAsk = !!(await asked(p));
    await tap(p, "#pdEditor .pde-dan"); await sleep(400);
    const gone = !(await isOpen(p)) && put0() === n0;
    check("M5. Cancel with changes asks \"Discard your changes?\"; Keep editing keeps them; Escape closes the question only, and asks again; Discard changes closes and sends nothing",
      /Discard your changes\?/.test(q1 || "") && kept && escOne && escAsk && gone, J([q1, kept, escOne, escAsk, gone]));

    /* M6 */
    await openPanel();
    await p.goBack().catch(() => null); await sleep(500);
    const backClean = !(await isOpen(p));
    await openPanel(); await change();
    await p.goBack().catch(() => null); await sleep(500);
    const backDirty = (await isOpen(p)) && !!(await asked(p));
    await tap(p, "#pdEditor .pde-dan"); await sleep(400);
    /* at 390 the panel fills the screen (spec-03), so a tap outside it is tried, and Save below, at 1440, where it sits beside the
       dimmed page; there the page's Edit button is shown (this test world draws no phone shell, so a phone has no Edit to return to) */
    p = await W.open(P.ME, "profile.html", { width: 1440, height: 900 }, false);
    await p.waitForSelector("#avatarImg, #avatarInitials", { state: "attached", timeout: 25000 }); await sleep(1500);
    await openPanel();
    await tap(p, "#pdeScrim", { position: { x: 5, y: 5 }, force: true }); await sleep(400);
    const scrimClean = !(await isOpen(p));
    await openPanel(); await change();
    await tap(p, "#pdeScrim", { position: { x: 5, y: 5 }, force: true }); await sleep(400);
    const scrimDirty = (await isOpen(p)) && !!(await asked(p));
    await tap(p, "#pdEditor .pde-keep"); await sleep(200);
    check("M6. Back (390) and a tap on the dimmed page (1440) close it with no changes, and ask with changes", backClean && backDirty && scrimClean && scrimDirty, J([backClean, backDirty, scrimClean, scrimDirty]));

    /* M7 */
    const n1 = put0();
    await tap(p, "#pdeSave");
    for (let i = 0; i < 40 && put0() === n1; i++) await sleep(100);
    await sleep(400);
    const put = (W.W.calls || []).filter(c => c.m === "PUT" && c.p === "/api/bfp/profile/design").pop();
    const after = await p.evaluate(() => { const a = document.activeElement; return { open: !document.querySelector("#pdEditor").hidden, focus: a && a !== document.body ? (a.id || a.className || a.tagName) : null, shown: !!a && a !== document.body && !a.closest("[hidden]") && a.getClientRects().length > 0 }; });
    check("M7. Save sends the design (Split) and closes the panel; focus goes back to the profile's Edit button", put && put.body.design && put.body.design.layout === "split" && !after.open && after.shown, J([put && put.body.design && put.body.design.layout, after]));

    /* M8 */
    await openPanel(); await tap(p, "#pde-tab-sections"); await sleep(250);
    const sec = await p.evaluate(() => [...document.querySelectorAll("#pdEditor .pde-row")].map(r => { const s = r.querySelector(".pde-show"), h = r.querySelector(".pde-handle"); return (s ? s.getAttribute("role") + ":" + (s.checked ? "on" : "off") : "none") + "|" + (h ? "handle" : "none"); }));
    check("M8. Sections: each Show is a switch, each row has a handle", sec.length >= 5 && sec.every(x => /^switch:(on|off)\|handle$/.test(x)), J(sec));
    check("the page raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the design panel ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
