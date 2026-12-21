/* scripts/checkFooter.js — PIFX 2026-12-21 (Part D): the legal footer sits at the bottom of the screen on short pages.
   On each page below, at 360, 390, 430 and 1440 wide:
     F1 a short page: the footer's bottom is the bottom of the page's own area (the screen less the body's bottom margin and padding,
        which pages keep for a phone's bottom bar), within 1 px; and the page does not scroll for it
     F2 a long page: the footer comes after everything else, as before; nothing of the page is under it
     F3 it is never fixed to the screen (it scrolls with the page), and pages whose body is a flex or grid box, or does not
        scroll, are left as they were
     F5 what follows the footer (the Guide's spacer, the tab bar's spacer, added after the page loads and then grown) keeps
        its room below it: the footer ends that spacer's height above the bottom of the page's area (the screen less the body's
        bottom margin and padding), as at the end of a long page, so it is never under the Guide button or the tab bar
   Run: node scripts/checkFooter.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const FOOT = "scripts/bf-legal-footer.js";
const MUTATIONS = {
  "no-push-down": [[FOOT, '"body.bf-foot-shell>.bf-legal-footer{position:sticky;top:calc(100vh - var(--bf-foot-h,90px));top:calc(100dvh - var(--bf-foot-h,90px))}" +', '"" +']],
  "margins-ignored": [[FOOT, 'b.style.setProperty("--bf-foot-m", (px(cs.marginTop) + px(cs.marginBottom) + px(cs.paddingTop) + px(cs.paddingBottom) + px(cs.borderTopWidth) + px(cs.borderBottomWidth)) + "px");', 'b.style.setProperty("--bf-foot-m", "0px");']],
  "footer-fixed": [[FOOT, '"body.bf-foot-shell>.bf-legal-footer{position:sticky;', '"body.bf-foot-shell>.bf-legal-footer{position:fixed;bottom:0;left:0;right:0;']],
  "height-unmeasured": [[FOOT, "    function measure() {", "    function measure() { return;"]],
  "spacer-ignored": [[FOOT, 'px(global.getComputedStyle(f).marginBottom) + after() + below()) + "px"); }', 'px(global.getComputedStyle(f).marginBottom) + below()) + "px"); }']],
  "gap-ignored-with-spacer": [[FOOT, 'px(global.getComputedStyle(f).marginBottom) + after() + below()) + "px"); }', 'px(global.getComputedStyle(f).marginBottom) + after()) + "px"); }']],
  "spacer-unwatched": [[FOOT, "new global.MutationObserver(function () { watch(); measure(); })", "new global.MutationObserver(function () { })"]]
};
const T = H.setup(__filename, MUTATIONS, [FOOT]);
const { FILES, check, finish, J } = T;
const P = require("./_pifxWorld")(T);
const sleep = P.sleep;
const WIDTHS = [[360, 740], [390, 844], [430, 932], [1440, 900]];
const PAGES = (process.env.FOOTER_PAGES || "contact.html,copyright.html,privacy.html,billing.html").split(",");

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  /* two pages made here, one short and one long, each with the page's own body margin and padding */
  const page = (body, style, footStyle) => '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="margin:12px;padding:6px 0 10px;' + (style || "") + '">' + body +
    '<footer class="bf-legal-footer" data-bf-legal-footer' + (footStyle ? ' style="' + footStyle + '"' : "") + '></footer><script src="/scripts/bf-legal-footer.js"></script></body></html>';
  FILES["__foot_short.html"] = page("<h1>Short</h1><p>Two lines.</p>", "", "height:40px;padding:0;overflow:hidden;box-sizing:border-box");   // a footer shorter than the 90 px it is first given: its own height must be measured, or it floats 50 px up
  FILES["__foot_long.html"] = page('<h1>Long</h1><div style="height:2400px;background:#123">tall</div><p id="last">The end of the page.</p>');
  FILES["__foot_flex.html"] = page("<main>Flex body</main>", "display:flex;flex-direction:column");
  /* the Guide's way: a spacer appended to the body after the footer once the page has loaded (80 px), then grown when the tab bar shows (136 px) */
  FILES["__foot_spacer.html"] = page("<h1>Short</h1><p>With the Guide's spacer.</p>").replace("</body>",
    '<script>setTimeout(function(){var s=document.createElement("div");s.id="sp";s.style.height="80px";document.body.appendChild(s);setTimeout(function(){s.style.height="136px";},300);},300);</script></body>');
  const measure = p => p.evaluate(() => {
    const ancestors = e => { const out = []; for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) out.push(a); return out; };
    const f = document.querySelector(".bf-legal-footer"); if (!f) return { none: true };
    const r = f.getBoundingClientRect(), se = document.scrollingElement;
    /* what comes before the footer in the page's own flow (fixed and sticky bars, such as a phone's bottom bar, are left out) */
    const before = [...document.body.querySelectorAll("*")].filter(e => (e.compareDocumentPosition(f) & Node.DOCUMENT_POSITION_FOLLOWING) && !f.contains(e) && e.tagName !== "SCRIPT" && e.getClientRects().length &&
      !e.closest("[style*=fixed]") && ![e, ...ancestors(e)].some(a => /fixed|sticky/.test(getComputedStyle(a).position))).map(e => e.getBoundingClientRect().bottom);
    const bs = getComputedStyle(document.body), gap = ["marginBottom", "paddingBottom", "borderBottomWidth"].reduce((t, k) => t + (parseFloat(bs[k]) || 0), 0);
    return { gap, bottom: Math.round(r.bottom * 10) / 10, top: Math.round(r.top), vh: innerHeight, sh: se.scrollHeight, pos: getComputedStyle(f).position, shell: document.body.classList.contains("bf-foot-shell"), lastBottom: Math.round(Math.max(0, ...before)) };
  });
  const bad = { short: [], long: [], fixed: [], flex: [], real: [], spacer: [] };
  try {
    for (const [w, h] of WIDTHS) {
      const p = await W.open(P.ME, "__foot_short.html", { width: w, height: h }, w < 800);
      await p.waitForSelector(".bf-legal-footer", { timeout: 15000 }).catch(() => null); await sleep(400);
      const s = await measure(p);
      if (s.none || Math.abs(s.bottom - (s.vh - s.gap)) > 1 || s.sh > s.vh || !s.shell) bad.short.push(w + ":" + J(s));
      if (s.pos === "fixed") bad.fixed.push(w + ":short");
      await p.close();
      const l = await W.open(P.ME, "__foot_long.html", { width: w, height: h }, w < 800);
      await l.waitForSelector(".bf-legal-footer", { timeout: 15000 }).catch(() => null); await sleep(400);
      const top0 = await measure(l);
      await l.evaluate(() => window.scrollTo(0, document.scrollingElement.scrollHeight)); await sleep(300);
      const end = await measure(l);
      if (top0.none || end.none || top0.top < top0.vh || end.top < end.lastBottom - 0.5) bad.long.push(w + ":" + J([top0, end]));
      if (end.pos === "fixed") bad.fixed.push(w + ":long");
      await l.close();
      const fx = await W.open(P.ME, "__foot_flex.html", { width: w, height: h }, w < 800);
      await fx.waitForSelector(".bf-legal-footer", { timeout: 15000 }).catch(() => null); await sleep(300);
      const f3 = await measure(fx);
      if (f3.shell) bad.flex.push(w);
      await fx.close();
      const sp = await W.open(P.ME, "__foot_spacer.html", { width: w, height: h }, w < 800);
      await sp.waitForSelector("#sp", { timeout: 15000 }).catch(() => null); await sleep(900);
      const s5 = await sp.evaluate(() => { const f = document.querySelector(".bf-legal-footer").getBoundingClientRect(), s = document.getElementById("sp").getBoundingClientRect(), se = document.scrollingElement;
        const bs = getComputedStyle(document.body), gap = ["marginBottom", "paddingBottom", "borderBottomWidth"].reduce((t, k) => t + (parseFloat(bs[k]) || 0), 0);
        return { fb: Math.round(f.bottom * 10) / 10, sh: s.height, gap, vh: innerHeight, scroll: se.scrollHeight }; });
      if (Math.abs(s5.fb - (s5.vh - s5.gap - s5.sh)) > 1 || s5.sh !== 136 || s5.scroll > s5.vh) bad.spacer.push(w + ":" + J(s5));
      await sp.close();
      /* the app's own pages that use the footer: when short, at the bottom; when long, after everything */
      for (const name of PAGES) {
        const rp = await W.open(P.ME, name, { width: w, height: h }, w < 800);
        await rp.waitForSelector(".bf-legal-footer", { timeout: 20000 }).catch(() => null); await sleep(900);
        const m = await measure(rp);
        if (!m.none && m.shell) {
          await rp.evaluate(() => window.scrollTo(0, document.scrollingElement.scrollHeight)); await sleep(250);
          const e = await measure(rp);
          const short = m.sh <= m.vh + 1;
          if ((short && Math.abs(m.bottom - (m.vh - m.gap)) > 1) || e.top < e.lastBottom - 0.5 || e.pos === "fixed") bad.real.push(name + "@" + w + ":" + J([m, e]));
        }
        await rp.close();
      }
    }
    check("F1. a short page: the footer sits at the bottom of the page's area at 360, 390, 430 and 1440, and the page does not scroll for it", bad.short.length === 0, J(bad.short.slice(0, 3)));
    check("F2. a long page: the footer comes after everything, below the first screen, nothing under it", bad.long.length === 0, J(bad.long.slice(0, 2)));
    check("F3a. the footer is never fixed to the screen", bad.fixed.length === 0, J(bad.fixed));
    check("F3b. a page whose body is a flex box is left as it was", bad.flex.length === 0, J(bad.flex));
    check("F4. the app's pages (" + PAGES.join(", ") + "): at the bottom when short, after everything when long", bad.real.length === 0, J(bad.real.slice(0, 3)));
    check("F5. a spacer added after the footer, then grown, keeps its room: the footer ends that spacer's height above the page's area's bottom, at 360, 390, 430 and 1440", bad.spacer.length === 0, J(bad.spacer.slice(0, 3)));
    check("the pages raised no script error from the footer", !W.errs.some(e => /bf-legal-footer/.test(e)), J(W.errs.filter(e => /bf-legal-footer/.test(e)).slice(0, 3)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
