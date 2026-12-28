"use strict";
/* LANG 2026-12-26: THE APP'S LANGUAGE IN A REAL BROWSER. BEFORE: no such check. (Needs Playwright: PW_CHROMIUM_EXE or its own.)
   One headless Chromium over the frontend files, with this file's own few words as the dictionaries; the API host is answered here
   and every other host is refused.

   S  Settings: "App language" stands directly above "Oracle and agent language", in the same shape; nothing else moves but down;
      with the switch off it is not there; choosing one saves it and changes the page without a sign-out
   Q  the first-open question on a phone: on screen, its two buttons 44 px or taller, right to left in Arabic, closed by a tap
      outside and by Back, and not asked again
   R  Arabic: the Guide's tab on the right edge, the Guide and the Create sheet open where they should and close, the tab bar and the
      arrows turned round, a progress ring filling the other way with its number upright, no sideways scroll
   L  the one request a signed-in tab makes to learn the switch: after the page has loaded, never holding it, a failure or no answer
      is "off", once per tab session whatever happens to it
   LANG_SHOTS=<folder> keeps pictures. */
const fs = require("fs"), path = require("path"), J = JSON.stringify, SHOTS = process.env.LANG_SHOTS || "";
const WORDS = { es: { "App language": "Idioma de la app", "Agent card order": "Orden de los agentes", "Settings": "Ajustes", "The Privacy Policy and Terms are in English, which is the official version.": "La Política de privacidad y los Términos están en inglés, que es la versión oficial." },
  ar: { "App language": "لغة التطبيق", "Agent card order": "ترتيب الوكلاء", "Settings": "الإعدادات" }, zh: { "App language": "应用语言", "Agent card order": "智能体排序", "Settings": "设置" } };
const FILES = {}; Object.keys(WORDS).forEach(l => { FILES["i18n/" + l + "/shared.json"] = J(WORDS[l]); });
const P = require("./_pifxWorld.js")({ J, FILES, libRequire: p => require(path.resolve(__dirname, "..", p)) });
let ran = 0, failed = 0;
function check(name, ok, detail) { ran++; if (!ok) failed++; console.log("    " + (ok ? "pass  " : "FAIL  ") + name + (ok ? "" : "  [" + String(detail === undefined ? "" : detail).slice(0, 900) + "]")); }
const PHONE = { width: 390, height: 844 }, DESK = { width: 1440, height: 900 };
const shot = async (page, n) => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: path.join(SHOTS, n + ".png") }); } };

const label = (page, want) => page.waitForFunction(w => document.getElementById("appLangSelect").closest(".form-group").querySelector("label").textContent === w, want, { timeout: 25000 }).catch(() => null);   // this machine can hold a fresh browser's requests for ten seconds; they then finish
/* the page's own way to the control: whatever hides it is opened by the button that names it */
const reveal = page => page.evaluate(async () => {
  const wait = ms => new Promise(r => setTimeout(r, ms)), el = document.getElementById("langSelect"); let tries = 0; const did = [];
  while (!el.getClientRects().length && tries++ < 5) { let h = el; while (h && !(getComputedStyle(h).display === "none")) h = h.parentElement; if (!h) break;
    const s = h.id.replace(/^panel-/, "");
    const b = document.querySelector('button[data-target="' + s + '"],button[data-tab="' + s + '"],button[data-section="' + s + '"],[href="#' + s + '"],[aria-controls="' + h.id + '"],[data-tab="' + h.id + '"],[href="#' + h.id + '"],[data-target="' + h.id + '"],[data-panel="' + h.id + '"]') || (h.previousElementSibling && h.previousElementSibling.matches("button,summary,[role=button]") ? h.previousElementSibling : null);
    did.push((h.id || h.className) + (b ? " by " + (b.id || b.textContent.trim().slice(0, 20)) : " no button")); if (!b) break; b.click(); await wait(300); }
  el.scrollIntoView({ block: "center" }); await wait(200); return { shown: !!el.getClientRects().length, did };
});
const measure = page => page.evaluate(() => {
  const box = e => { const r = e.getBoundingClientRect(); return [r.left, r.top + scrollY, r.width, r.height].map(v => Math.round(v * 10) / 10); }, lang = document.getElementById("langSelect"), grp = lang.closest(".form-group"), app = document.getElementById("appLangSelect");
  const look = e => { const c = getComputedStyle(e); return [c.fontFamily, c.fontSize, c.fontWeight, c.color, c.backgroundColor, c.border, c.borderRadius, c.padding, c.minHeight].join("|"); };
  const all = [...grp.parentElement.children].filter(e => e.getClientRects().length), mine = app && app.closest(".form-group");
  return { app: app && { group: box(mine), sel: box(app), look: look(app), label: mine.querySelector("label").textContent, labelLook: look(mine.querySelector("label")), note: mine.querySelector(".pref-note").textContent.trim(), noteLook: look(mine.querySelector(".pref-note")), before: mine.nextElementSibling === grp, value: app.value,
      options: [...app.options].map(o => o.value + "=" + o.textContent), no: app.getAttribute("translate") },
    group: box(grp), sel: box(lang), look: look(lang), labelLook: look(grp.querySelector("label")), note: grp.querySelector(".pref-note").textContent.trim(), noteLook: look(grp.querySelector(".pref-note")), noteH: box(grp.querySelector(".pref-note"))[3], sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth,
    above: all.slice(0, all.indexOf(mine || grp)).map(box), below: all.slice(all.indexOf(grp) + 1).map(box) };
});

(async () => {
  const S = await P.start(); if (!S) { console.log("    FAIL  no browser could be started"); process.exit(1); }
  let on = true, app = null; S.W.still = true; S.W.quick = true;
  S.W.extra = [["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: Object.assign({ termaximus_active: true, notifications_enabled: true, preferred_language: null, agent_card_order: "importance", available_languages: { en: "English", es: "Spanish" } }, { app_languages_enabled: on, app_language: on ? app : null }) })],
    ["PUT", /^\/api\/user\/preferences$/, (who, m, b) => { if (b && "app_language" in b) app = b.app_language; return { status: 200, body: { saved: true } }; }], ["GET", /^\/api\/app-languages$/, () => ({ status: 200, body: { app_languages_enabled: on } })]];
  const puts = () => (S.W.calls || []).filter(c => c.m === "PUT" && c.p === "/api/user/preferences").map(c => c.body);

  console.log("\n== S. Settings ==");
  for (const [n, vp, phone] of [["a phone (390)", PHONE, true], ["a small phone (360)", { width: 360, height: 780 }, true], ["the desktop (1440)", DESK, false]]) {
    on = false; const a = await S.open(P.ME, "settings.html", vp, phone); await P.sleep(700); const ra = await reveal(a), A = await measure(a); await shot(a, "settings-off-" + vp.width);
    on = true; app = "en"; const b = await S.open(P.ME, "settings.html", vp, phone); await P.sleep(700); const rb = await reveal(b), B = await measure(b); await shot(b, "settings-on-" + vp.width);
    check("S1 " + n + ", the switch off: no App language, the other control and its note as they are today", ra.shown && !A.app && /The interface itself stays in English\./.test(A.note), J([ra, A.note]));
    check("S2 " + n + ", on: App language directly above, the same width, height, type, colours and note style", rb.shown && B.app && B.app.before && B.app.label === "App language" && B.app.look === B.look && B.app.labelLook === B.labelLook && B.app.noteLook === B.noteLook && B.app.sel[0] === B.sel[0] && B.app.sel[2] === B.sel[2] && B.app.sel[3] === B.sel[3], J([rb, B.app, B.sel, B.look]));
    if (!B.app) continue;
    check("S3 " + n + ": English, Español, العربية, 中文, marked translate=\"no\", with the line about the Privacy Policy and Terms", J(B.app.options) === J(["en=English", "es=Español", "ar=العربية", "zh=中文"]) && B.app.no === "no" && B.app.value === "en" && B.app.note === "The Privacy Policy and Terms are in English, which is the official version.", J(B.app));
    const d = B.group[1] - A.group[1], e = d + B.noteH - A.noteH, near = (x, y) => Math.abs(x - y) <= 1;
    check("S4 " + n + ": nothing moved but down by the new control, nothing squeezed, no sideways scroll", A.above.length === B.above.length && A.above.every((x, i) => x.every((v, k) => near(v, B.above[i][k]))) && J([A.sel[0], A.sel[2], A.sel[3], A.group[2]]) === J([B.sel[0], B.sel[2], B.sel[3], B.group[2]]) && d > 60 && A.below.length === B.below.length &&
      A.below.every((x, i) => near(x[0], B.below[i][0]) && near(x[1] + e, B.below[i][1]) && near(x[2], B.below[i][2]) && near(x[3], B.below[i][3])) && B.sw <= B.cw, J([d, e, A.above, B.above, A.below, B.below, B.sw, B.cw]));
    check("S5 " + n + ": the other note no longer says the interface stays in English", !/stays in English/.test(B.note) && /App language above sets the interface\./.test(B.note), B.note);
    if (vp !== DESK) { const before = puts().length, url = b.url(); await b.evaluate(() => { window.__same = 1; }); await b.selectOption("#appLangSelect", "es"); const t1 = Date.now(); await label(b, WORDS.es["App language"]); console.log("          (words on screen after " + (Date.now() - t1) + " ms)");
      const x = await b.evaluate(() => ({ same: window.__same === 1, lang: document.documentElement.lang, label: document.getElementById("appLangSelect").closest(".form-group").querySelector("label").textContent, saved: document.getElementById("appLangSaved").textContent, note: document.getElementById("appLangSelect").closest(".form-group").querySelector(".pref-note").textContent.trim(), token: !!localStorage.getItem("bf_token"), local: localStorage.getItem("bf_app_lang") }));
      check("S6 " + n + ": Español is saved once and the page is in Spanish at once, still signed in", J(puts().slice(before)) === J([{ app_language: "es" }]) && x.same && x.lang === "es" && x.label === "Idioma de la app" && /^La Política/.test(x.note) && x.token && x.local === "es" && b.url() === url, J([puts().slice(before), x]));
      await b.selectOption("#appLangSelect", "ar"); await label(b, WORDS.ar["App language"]); const y = await b.evaluate(() => ({ dir: document.documentElement.dir, l: document.getElementById("appLangSelect").closest(".form-group").querySelector("label").textContent, sw: document.documentElement.scrollWidth - document.documentElement.clientWidth, name: [...document.getElementById("appLangSelect").options].map(o => o.textContent).join() })); await shot(b, "settings-ar-" + vp.width);
      check("S7 " + n + ": العربية turns the page right to left with no sideways scroll, and the list still names each language in itself", y.dir === "rtl" && y.l === "لغة التطبيق" && y.sw <= 0 && y.name === "English,Español,العربية,中文", J(y));
      await b.selectOption("#appLangSelect", "en"); await label(b, "App language"); await b.evaluate(() => { document.getElementById("appLangSaved").style.display = "none"; });   // its "Saved" line keeps its place once shown, as every other setting's does; taken out to compare the rest
      const z = await measure(b); check("S8 " + n + ": back to English, every box is where it was", J([z.app.group, z.group, z.below]) === J([B.app.group, B.group, B.below]) && z.app.label === "App language", J([z.app.group, B.app.group, z.group, B.group])); }
    await a.context().close(); await b.context().close();
  }

  console.log("\n== Q. the first-open question ==");
  for (const [l, loc, w] of [["es", "es-MX", 390], ["ar", "ar-EG", 360], ["zh", "zh-CN", 390]]) {
    on = true; app = null; S.W.locale = loc; const p = await S.open(P.ME, "home.html", { width: w, height: 780 }, true); await p.waitForSelector("#bfLangAsk", { timeout: 9000 }).catch(() => null); await P.sleep(400); await shot(p, "ask-" + l);
    const q = await p.evaluate(() => { const b = document.querySelector("#bfLangAsk .bx"); if (!b) return null; const r = x => { const o = x.getBoundingClientRect(); return [o.left, o.top, o.right, o.bottom].map(Math.round); }; return { box: r(b), yes: r(b.querySelector(".yes")), keep: r(b.querySelector(".keep")), t: b.querySelector("b").textContent, w: innerWidth, h: innerHeight, dir: getComputedStyle(b).direction, sw: document.documentElement.scrollWidth, font: getComputedStyle(b).fontFamily === getComputedStyle(document.body).fontFamily }; });
    check("Q1 " + l + " at " + w + ": on screen, two buttons of 44 px or more, the app's own font, " + (l === "ar" ? "right to left" : "left to right"), !!q && q.box[0] >= 0 && q.box[2] <= q.w && q.box[1] >= 0 && q.box[3] <= q.h && q.yes[3] - q.yes[1] >= 44 && q.keep[3] - q.keep[1] >= 44 && q.font && q.dir === (l === "ar" ? "rtl" : "ltr") && (l === "ar" ? q.yes[0] < q.keep[0] : q.yes[0] > q.keep[0]) && q.sw <= q.w, J(q));
    if (!q) continue; const n = puts().length, at = p.url();
    if (l === "es") await p.mouse.click(20, 740); else if (l === "ar") await p.goBack().catch(() => null); else await p.click("#bfLangAsk .yes");
    await P.sleep(500); const g = await p.evaluate(() => ({ open: !!document.getElementById("bfLangAsk"), local: localStorage.getItem("bf_app_lang"), lang: document.documentElement.lang })), want = l === "zh" ? "zh" : "en";
    check("Q2 " + l + ": " + { es: "a tap outside closes it and keeps English", ar: "Back closes it on the same page and keeps English", zh: "是 saves Chinese and the page changes" }[l], !g.open && g.local === want && J(puts().slice(n)) === J([{ app_language: want }]) && p.url() === at && (l !== "zh" || g.lang === "zh-Hans"), J([g, puts().slice(n), p.url(), at]));
    await p.reload({ waitUntil: "load" }); await P.sleep(1500); check("Q3 " + l + ": not asked again after a reload", !(await p.$("#bfLangAsk"))); await p.context().close();
  }
  delete S.W.locale;

  console.log("\n== R. Arabic, right to left ==");
  for (const [n, vp, phone] of [["a phone (390)", PHONE, true], ["the desktop (1440)", DESK, false]]) {
    const seen = {}; for (const l of ["en", "ar"]) { on = true; app = l; const p = await S.open(P.ME, "billing.html", vp, phone); await p.waitForFunction(() => !!document.getElementById("tmx-guide-tab"), null, { timeout: 15000 }).catch(() => null); if (l === "ar") await p.waitForFunction(() => { const c = document.getElementById("bfrtl-css"); return document.documentElement.dir === "rtl" && c && c.sheet; }, null, { timeout: 25000 }).catch(() => null); await P.sleep(500);
      const box = s => p.evaluate(x => { const e = document.querySelector(x); if (!e) return null; const r = e.getBoundingClientRect(), c = getComputedStyle(e); return r.width && c.visibility !== "hidden" ? [r.left, r.right, r.top, r.bottom].map(Math.round) : null; }, s), o = seen[l] = { tab: await box("#tmx-guide-tab"), sw: await p.evaluate(() => document.documentElement.scrollWidth - innerWidth), bar: await p.evaluate(() => [...document.querySelectorAll("#bf-tabbar .bf-tab,.bf-tabbar .bf-tab")].map(e => Math.round(e.getBoundingClientRect().left))) };
      await p.evaluate(() => document.getElementById("tmx-guide-tab").click()); await P.sleep(500); o.guide = await box("#tmx-guide-panel"); o.open = await p.evaluate(() => document.getElementById("tmx-guide-root").classList.contains("tmx-guide-open") && +getComputedStyle(document.getElementById("tmx-guide-panel")).opacity > 0.9); await shot(p, "guide-" + l + "-" + vp.width); await p.evaluate(() => document.getElementById("tmx-guide-tab").click()); await P.sleep(500); o.shut = await p.evaluate(() => !document.getElementById("tmx-guide-root").classList.contains("tmx-guide-open")); o.tab2 = await box("#tmx-guide-tab");
      if (phone) { const plus = await p.evaluate(() => { const b = [...document.querySelectorAll("button.bf-tab")][0]; if (b) b.click(); return !!b; }); await P.sleep(500); o.create = plus && await box("#bf-create"); await shot(p, "create-" + l + "-" + vp.width); await p.evaluate(() => { const b = document.getElementById("bf-create-backdrop"); if (b) b.click(); }); await P.sleep(400); o.gone = !(await box("#bf-create")); }
      o.ring = await p.evaluate(() => { const d = document.createElement("div"); d.innerHTML = '<svg width="40" height="40" viewBox="0 0 40 40"><circle cx="20" cy="20" r="16" fill="none" stroke="#fff" transform="rotate(-90 20 20)"/><text x="20" y="24">25</text></svg><svg id="chev" width="20" height="20" viewBox="0 0 24 24"><polyline points="9 18 15 12 9 6"/></svg>'; document.body.appendChild(d); const m = s => new DOMMatrix(getComputedStyle(d.querySelector(s)).transform === "none" ? "" : getComputedStyle(d.querySelector(s)).transform), c = m("circle"), t = m("text"), v = m("#chev"); const r = [Math.sign(c.a * c.d - c.b * c.c), Math.sign(t.a), Math.sign(v.a)]; d.remove(); return r; });
      await p.context().close(); }
    const e = seen.en, a = seen.ar, w = vp.width, mir = (x, y) => !!x && !!y && Math.abs(y[0] - (w - x[1])) <= 2 && Math.abs(y[1] - (w - x[0])) <= 2;
    check("R1 " + n + ": the Guide's tab is on the right edge (on the left in English), before and after it is used", !!a.tab && a.tab[1] === w && e.tab[0] === 0 && a.tab2 && a.tab2[1] === w, J([e.tab, a.tab, a.tab2]));
    check("R2 " + n + ": the Guide opens on screen, at the mirror of its English place, and closes", a.open && e.open && mir(e.guide, a.guide) && a.guide[0] >= 0 && a.guide[1] <= w && a.shut, J([e.guide, a.guide, a.open, a.shut]));
    check("R3 " + n + ": no sideways scroll", a.sw <= 0, a.sw);
    if (phone) { check("R4 " + n + ": the Create sheet opens at the foot of the screen, full width, as in English, and closes", !!a.create && J(a.create) === J(e.create) && a.gone, J([e.create, a.create, a.gone])); check("R5 " + n + ": the tab bar runs from right to left", e.bar.length > 3 && a.bar.length === e.bar.length && e.bar.every((x, i) => !i || x > e.bar[i - 1]) && a.bar.every((x, i) => !i || x < a.bar[i - 1]), J([e.bar, a.bar])); }
    check("R6 " + n + ": a progress ring fills the other way and its number stays upright; a chevron points the other way", J(a.ring) === J([-1, 1, -1]) && J(e.ring) === J([1, 1, 1]), J([e.ring, a.ring]));
  }
  console.log("\n== L. learning the switch: one request, after the page, a failure is off ==");
  {
    const GETP = c => c.m === "GET" && c.p === "/api/user/preferences", count = () => (S.W.calls || []).filter(GETP).length, was = S.W.extra[0], state = p => p.evaluate(() => ({ lang: document.documentElement.lang, dir: document.documentElement.dir, css: !!document.getElementById("bfrtl-css"), saved: localStorage.getItem("bf_app_lang"), shown: getComputedStyle(document.body).visibility === "visible", on: window.BFI18n.enabled, ask: !!document.getElementById("bfLangAsk") }));
    const base = p => new URL(p.url()).origin, to = async (p, f) => { const t = Date.now(); await p.goto(base(p) + "/" + f, { waitUntil: "load", timeout: 60000 }); return Date.now() - t; };
    const until = async (f, ms) => { const t = Date.now(); while (!f() && Date.now() - t < ms) await P.sleep(100); return f(); };
    on = false; app = null; let n = count(); const p = await S.open(P.ME, "billing.html", PHONE, true); await until(() => count() > n, 20000); await P.sleep(800);
    const at = await p.evaluate(() => { const r = performance.getEntriesByType("resource").filter(x => /\/api\/user\/preferences$/.test(x.name)), v = performance.getEntriesByType("navigation")[0]; return { asked: r.map(x => Math.round(x.startTime)), loaded: Math.round(v.loadEventStart) }; });
    check("L1 the switch off: asked once, and only after the page's load event", at.asked.length === 1 && at.asked[0] >= at.loaded && at.loaded > 0, J(at));
    for (const f of ["services.html", "billing.html", "receipts.html"]) { await to(p, f); await P.sleep(700); }
    const a = await state(p); check("L2 the switch off: three more pages in the same tab ask nothing, and nothing on them is touched", count() - n === 1 && a.on === false && !a.dir && !a.css && !a.ask && a.saved === null, J([count() - n, a]));
    const fresh = () => p.evaluate(() => { localStorage.setItem("bf_app_lang", "es"); sessionStorage.removeItem("bf_app_lang_seen"); });
    S.W.extra[0] = [was[0], was[1], () => ({ status: 500, body: { error: "no" } })]; await fresh(); n = count(); await to(p, "billing.html"); await until(() => count() > n, 20000); await P.sleep(800); const b = await state(p); for (const f of ["services.html", "billing.html"]) { await to(p, f); await P.sleep(700); } const b2 = await state(p);
    check("L3 a failure is off: English at once and on the next pages, asked once, the member's saved choice kept for the next session", [b, b2].every(x => x.on === false && x.lang !== "es" && x.shown && !x.ask && x.saved === "es") && count() - n === 1, J([b, b2, count() - n]));
    let let_go = null; const held = new Promise(r => { let_go = r; }); S.W.extra[0] = [was[0], was[1], async () => { await held; return { status: 200, body: { app_languages_enabled: true, app_language: "es" } }; }];
    await fresh(); n = count(); const took = await to(p, "billing.html"); await until(() => count() > n, 20000); const h = await p.evaluate(() => ({ ready: document.readyState, shown: true })); await p.waitForFunction(() => window.BFI18n.enabled === false, null, { timeout: 15000 }).catch(() => null); const c = await state(p);
    check("L4 a server that never answers: the page has loaded and shows before it, and after 8 seconds it is off", h.ready === "complete" && c.on === false && c.lang !== "es" && c.shown && count() - n === 1, J([took, h, c, count() - n]));
    await fresh(); n = count(); await to(p, "billing.html"); await until(() => count() > n, 20000); for (const f of ["services.html", "receipts.html"]) { await to(p, f); await P.sleep(700); }
    check("L5 the page left before the answer came: not asked a second time", count() - n === 1, count() - n);
    let_go(); await P.sleep(300); S.W.extra[0] = was; await p.context().close();
  }
  check("Z1 no page threw, and nothing left the machine but refused font or image hosts", S.errs.length === 0 && !P.outside.some(h => /anthropic|supabase|resend|stripe/.test(h)), J([S.errs.slice(0, 4), P.outside.slice(0, 5)]));
  await S.stop(); console.log(failed ? "\nCHECKS FAILED: " + failed + " of " + ran : "\nALL CHECKS PASSED (" + ran + ")"); process.exit(failed ? 1 : 0);
})().catch(e => { console.log("    FAIL  the check itself threw: " + (e.stack || e)); process.exit(1); });
