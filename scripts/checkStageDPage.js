"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkStageDPage.js - SD 2026-12-24: Stage D on the pages, the owner's
   approved spec-19, in headless Chromium: BUYERS INSIDE BIZFORCE on the
   Oracle page (oracle.html), Across BizForce this week and Invite and earn
   (lessons.html), Lead Radar opening on ?source= (agents/lead-radar.html)
   and the invite code carried through sign-up (app.html, _redirects).

   SD 2026-12-24: a new check. BEFORE: none.

   The check's copy of each page is served here; the API host is answered by
   this check and every other host is refused. No sign-in, no network, no
   model, no web search, no push, no BizCash.

     B  the buyers card: after the MORNING BRIEF card, its words, the
        server's text as text, See them in Lead Radar, hidden when empty,
        switched off or failing, the gold button's size
     L  Across BizForce: between the orders and What your council learned,
        its words and tags, Apply to my council (APPLIED, the buttons gone,
        the toast, the lessons read again), Not for me (gone, the toast, the
        section hidden when the last one goes), a failure says so, hidden
        when there are none
     V  Invite and earn: after Add a goal, its words, the link with Copy,
        SHARE MY INVITE (the share sheet, else a copy), the three counts,
        the waiting line; hidden when switched off or failing
     G  Lead Radar opens on ?source=bizforce; anything else opens on All
     J  the join link: _redirects; app.html keeps the code 30 days, counts
        one visit, sends ref and ref_at with Create Account, forgets it
        after; an invalid or old code is not used
     N  no page error, no other host, nothing traps

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const OR = "oracle.html", LS = "lessons.html", LR = "agents/lead-radar.html", AP = "app.html", RD = "_redirects";
const MUTATIONS = {
  "sd-card-before-brief": [[OR, "sbAfter(card, document.getElementById(\"sbBrief\") || document.getElementById(\"saMoneyNow\") || greetingWrap);", "sbAfter(card, greetingWrap);"]],
  "sd-card-when-empty": [[OR, "      if (!searches && !saves && !posts.length) return;\n", ""]],
  "sd-card-when-off": [[OR, ".then(function (d) { if (d && d.available === true) sdRenderBuyers(d); })", ".then(function (d) { if (d) sdRenderBuyers(d); })"]],
  "sd-post-as-html": [[OR, "        var span = sbEl(\"span\", null, text);\n", "        var span = sbEl(\"span\"); span.innerHTML = text;\n"]],
  "sd-button-nowhere": [[OR, "      go.addEventListener(\"click\", function () { window.location.href = \"/agents/lead-radar.html?source=bizforce\"; });\n", ""]],
  "sd-button-all-leads": [[OR, "window.location.href = \"/agents/lead-radar.html?source=bizforce\";", "window.location.href = \"/agents/lead-radar.html\";"]],
  "sd-searches-dropped": [[OR, "      if (searches) line(", "      if (false) line("]],
  "sd-saves-dropped": [[OR, "      if (saves) line(", "      if (false) line("]],
  "sd-button-small": [[OR, "    .sd-inb { margin-top: 10px; height: 34px;", "    .sd-inb { margin-top: 10px; height: 24px;"]],
  "ab-always-shown": [[LS, "      document.getElementById(\"sdAcross\").hidden = !items.length;", "      document.getElementById(\"sdAcross\").hidden = false;"]],
  "ab-apply-not-posted": [[LS, "api(\"/api/collective/\" + encodeURIComponent(x.id) + \"/apply\", { method: \"POST\" })", "api(\"/api/collective/\" + encodeURIComponent(x.id) + \"/apply\")"]],
  "ab-apply-tag-stays": [[LS, "        first.className = \"g\";\n        first.textContent = \"APPLIED\";\n", ""]],
  "ab-apply-buttons-stay": [[LS, "        if (ac.parentNode) ac.parentNode.removeChild(ac);\n", ""]],
  "ab-apply-no-reload": [[LS, "        toast(\"Applied to your council, with Undo in your lessons.\");\n        loadLessons();\n", "        toast(\"Applied to your council, with Undo in your lessons.\");\n"]],
  "ab-hide-stays": [[LS, "        if (list) list.removeChild(card);\n", ""]],
  "ab-hide-section-stays": [[LS, "        if (list && !list.children.length) document.getElementById(\"sdAcross\").hidden = true;\n", ""]],
  "ab-title-as-html": [[LS, "  card.appendChild(el(\"b\", null, String(x.title || \"\")));\n", "  var tb = el(\"b\"); tb.innerHTML = String(x.title || \"\"); card.appendChild(tb);\n"]],
  "ab-fail-silent": [[LS, "      .catch(function () { busy(false); toast(\"That could not be applied just now.\"); });", "      .catch(function () {});"]],
  "iv-always": [[LS, "if (res.ok && res.d && res.d.available === true && typeof res.d.link === \"string\") { sdRef = res.d; show(); }", "if (res.ok && res.d) { sdRef = res.d; show(); }"], [LS, "if (sdRef && sdRef.available === true && host.isConnected", "if (sdRef && host.isConnected"]],
  "iv-copy-nothing": [[LS, "  cpy.addEventListener(\"click\", function () { sdCopy(link, \"Invite link copied\"); });\n", ""]],
  "iv-share-no-fallback": [[LS, "    sdCopy(link, \"Invite link copied\");\n  });\n  fz.appendChild(shr);", "  });\n  fz.appendChild(shr);"]],
  "iv-counts-swapped": [[LS, "[[r.invited, \"Invited\"], [r.joined, \"Joined\"]", "[[r.joined, \"Invited\"], [r.invited, \"Joined\"]"]],
  "iv-waiting-dropped": [[LS, "  if (waiting) {\n    var w = el(", "  if (false) {\n    var w = el("]],
  "iv-link-short": [[LS, ".fz .link{display:flex;align-items:center;gap:8px;margin-top:12px;padding:0 6px 0 12px;height:44px;", ".fz .link{display:flex;align-items:center;gap:8px;margin-top:12px;padding:0 6px 0 12px;height:30px;"]],
  "iv-no-notice": [[LS, "  if (note && note.textContent) { var nt = el(", "  if (false) { var nt = el("]],
  "lr-source-ignored": [[LR, "      if (SOURCES.some(function (x) { return x[0] === sdSource; })) S.source = sdSource;\n", ""]],
  "lr-any-source": [[LR, "      if (SOURCES.some(function (x) { return x[0] === sdSource; })) S.source = sdSource;", "      if (sdSource) S.source = sdSource;"]],
  "ap-ref-not-kept": [[AP, "    try { localStorage.setItem(SD_REF_KEY, JSON.stringify({ code: code, at: new Date().toISOString() })); } catch (e) { /* not kept */ }\n", ""]],
  "ap-visit-not-counted": [[AP, "      fetch(API_URL + \"/api/referrals/visit\", { method: \"POST\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ code: code }), keepalive: true }).catch(function () {});\n", ""]],
  "ap-ref-not-sent": [[AP, "}, sdRefKept() ? { ref: sdRefKept().code, ref_at: sdRefKept().at } : {}))", "}, {}))"]],
  "ap-ref-any": [[AP, "    if (!/^[a-z0-9-]{3,32}$/.test(code)) return;\n", "    if (!code) return;\n"]],
  "ap-ref-reused": [[AP, "        try { localStorage.removeItem(SD_REF_KEY); } catch (e) {", "        try { void 0; } catch (e) {"]],
  "ap-ref-expired-sent": [[AP, " || !(Date.parse(k.at) > Date.now() - SD_REF_DAYS * 86400000)) return null;", ") return null;"]],
  "rd-no-join": [[RD, "/join/:code /app.html?tab=create&ref=:code 302\n", ""]]
};
const T = H.setup(__filename, MUTATIONS, [OR, LS, LR, AP, RD]);
const { FILES, check, finish, J, MUTATE } = T;
const FE = H.FRONTEND;
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const FIX = (() => { const t = fs.readFileSync(path.join(__dirname, "checkOraclePhone.js"), "utf8"); const m = /\nconst FIX = (\{.*\});\n/.exec(t); return m ? JSON.parse(m[1]) : null; })();
const ME = { id: "aaaaaaaa-0000-4000-8000-0000000000d1", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const HOURS = h => new Date(Date.now() - h * 3600000).toISOString();
const BUYERS = { available: true, searches_count: 4, searches_word: "natural vitality oil", saves_not_bought: 2, saves_listing: "War Horse Xtreme", saves_listing_count: 2,
  posts: [{ text: "Looking for books on the Hermetic principles. <b>now</b>", source: "BizForce feed", time: HOURS(3), lead_id: "l1" }] };
const BRIEF = { brief: { id: "b1", lines: [{ text: "Two new leads overnight.", level: "ok" }], created_at: HOURS(2) }, alerts: [] };
const INS = [{ id: "c0000000-0000-4000-8000-000000000001", title: "Bundles lift order value", body: "Members who sold two or more items in one order saw those orders average 31% more than their single-item orders, over 4 weeks.", agent_type: "sales", member_count: 48, category: "health and wellness", evidence_line: "From 48 members in health and wellness, Nov 23 to Dec 20", applied: false },
  { id: "c0000000-0000-4000-8000-000000000002", title: "Short videos get saved more <i>x</i>", body: "Videos under 30 seconds earned 40% more saves on average than longer ones, over 4 weeks.", agent_type: "content", member_count: 120, category: null, evidence_line: "From 120 members across BizForce, Nov 26 to Dec 24", applied: false }];
const REF = { available: true, code: "earth-rose", link: "https://bizforceai.net/join/earth-rose", invited: 3, joined: 1, rewarded_total: 250, waiting: 1, reward_bizcash: 250 };
const FREEDOM = { freedom_cents: 620000, now_cents: 284000, gap_cents: 336000, percent: 46, means: { orders_needed: null }, measured_orders: 41, now_reason: null, goals: [] };

function answer(W, S, method, p, body, q) {
  if (method !== "GET" || /^\/api\/(collective|inside-buyers|referrals|lessons|leads)/.test(p)) W.calls.push({ method, p, q, body });
  if (p === "/api/inside-buyers") return S.buyers || [200, BUYERS];
  if (p === "/api/council/today") return S.today || [200, BRIEF];
  if (p === "/api/collective") return S.collective || [200, { available: true, insights: INS }];
  if (/^\/api\/collective\/[^/]+\/(apply|hide)$/.test(p)) return S.move || [200, { lesson_id: "l-new" }];
  if (p === "/api/referrals") return S.referrals || [200, REF];
  if (p === "/api/referrals/visit") return [204, null];
  if (p === "/api/freedom") return [200, FREEDOM];
  if (p === "/api/lessons") return [200, { weeks: [], lessons: [], scores: [] }];
  if (p === "/api/orders") return [200, { orders: [] }];
  if (p === "/api/leads") return [200, { leads: [], stats: { new: 0 }, sources_on: { bizforce: true, bluesky: true, youtube: false, threads: false } }];
  if (p === "/api/auth/register") return [201, { token: TOKEN, refresh_token: "r", user: ME, profile: {}, email_verification_required: true }];
  if (p === "/api/first-win") return [200, { show: false }];
  if (p === "/api/oracle/knowledge" && method === "GET") return [200, { groups: { chart: [], business: [], told: [], learned: [] } }];
  if (FIX && FIX[p] && method === "GET") return [200, FIX[p]];
  return [200, {}];
}
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg", ".ico": "image/x-icon" };
function serve() {
  const root = path.resolve(FE);
  const srv = http.createServer((req, res) => {
    let p; try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (p.endsWith("/")) p += "index.html";
    const rel = p.replace(/^\/+/, "");
    if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" }); res.end(FILES[rel]); return; }
    const f = path.resolve(root, "." + p);
    if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(f).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(f).pipe(res);
  });
  return new Promise(ok => srv.listen(0, "127.0.0.1", () => ok(srv)));
}
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) {
    try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
let OTHER_HOSTS = 0; const OTHER_SEEN = []; const ERRORS = [];
async function open(browser, srv, page, w, h, S) {
  const phone = w <= 760;
  S = S || {};
  const W = { calls: [], navs: [] };
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: "America/Los_Angeles" });
  await ctx.grantPermissions(["clipboard-read", "clipboard-write"]).catch(() => {});
  const base = "http://127.0.0.1:" + srv.address().port;
  const own = "/" + page.split("?")[0];
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith(base)) {
      const url = new URL(u);
      if (rq.isNavigationRequest() && rq.frame() === rq.frame().page().mainFrame() && url.pathname !== own) {
        W.navs.push(url.pathname + url.search);
        return route.fulfill({ status: 200, contentType: "text/html", body: "<!DOCTYPE html><title>away</title>" });
      }
      return route.continue();
    }
    if (u.startsWith(API)) {
      if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = rq.postData(); }
      const url = new URL(u);
      const [code, b] = answer(W, S, rq.method(), url.pathname, body, url.search);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: b === null ? "" : JSON.stringify(b) }).catch(() => { /* page gone */ });
    }
    OTHER_HOSTS++; if (OTHER_SEEN.length < 20) OTHER_SEEN.push(u.slice(0, 90));
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t, signedOut, kept, share]) => {
    try {
      if (!signedOut) { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", "Ada Wynn Lunt"); localStorage.setItem("bf_oracle_date", "1940-11-12"); }
      if (kept) localStorage.setItem("bf_ref", kept);
    } catch (e) { /* none */ }
    window.__shared = [];
    if (share === "yes") navigator.share = function (d) { window.__shared.push(d); return Promise.resolve(); };
    if (share === "no") { try { delete Navigator.prototype.share; } catch (e) { /* none */ } try { navigator.share = undefined; } catch (e) { /* none */ } }
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; };
  }, [ME, TOKEN, !!S.signedOut, S.kept || null, S.share || "no"]);
  const pg = await ctx.newPage();
  pg.on("pageerror", e => ERRORS.push(page + " " + w + ": " + String(e.message).slice(0, 200)));
  await pg.goto(base + "/" + page, { waitUntil: "load", timeout: 90000 });
  if (page === OR) await pg.waitForFunction(() => { const c = document.getElementById("chatScreen"); return c && !c.classList.contains("hidden"); }, null, { timeout: 15000 }).catch(() => {});
  await sleep(page === OR ? 1800 : 1000);
  return { ctx, p: pg, W, phone, S, w };
}
async function tap(o, sel) {
  const l = o.p.locator(sel).first();
  await l.scrollIntoViewIfNeeded();
  if (o.phone) await l.tap(); else await l.click();
  await sleep(450);
}
const free = p => p.evaluate(() => { const e = document.elementFromPoint(innerWidth / 2, innerHeight / 2); return !!e && !e.closest("#sbScrim:not([hidden]), #gs:not([hidden]), .tst.on, #oracleProfilePanel.is-open"); });

(async () => {
  const L = await browserLaunch();
  if (L.err) { check("a headless Chromium starts", false, L.err); finish(); return; }
  const browser = L.browser;
  const srv = await serve();
  const widths = MUTATE ? [390] : [390, 1440];
  // under a mutation, only the sections whose page it changes (each mutation changes one file)
  const MFILE = MUTATE ? MUTATIONS[MUTATE][0][0] : null;
  const runs = files => !MFILE || files.indexOf(MFILE) !== -1;
  try {
    /* ── B: the buyers card ── */
    if (runs([OR])) for (const w of [390, 1440]) {   // both widths always: the button's 34 px shows on desktop only
      console.log("\n== B. oracle.html at " + w + " ==");
      const o = await open(browser, srv, OR, w, w > 760 ? 900 : 844);
      const r = await o.p.evaluate(() => {
        const c = document.getElementById("sdBuyers");
        if (!c) return null;
        const btn = c.querySelector("button"), cs = getComputedStyle(btn);
        return { prevId: c.previousElementSibling ? c.previousElementSibling.id : null, cls: c.className,
          head: Array.prototype.map.call(c.querySelectorAll(".sb-hd > *"), e => e.textContent), lines: Array.prototype.map.call(c.querySelectorAll("li > span"), e => e.textContent),
          small: Array.prototype.map.call(c.querySelectorAll("li small"), e => e.textContent), bold: c.querySelectorAll("li b").length, btn: btn.textContent,
          btnH: Math.round(btn.getBoundingClientRect().height), radius: cs.borderTopLeftRadius, bg: cs.backgroundImage, font: cs.fontFamily === getComputedStyle(document.body).fontFamily };
      });
      check("B1." + w + " the card comes right after the MORNING BRIEF card, in its list style (sb-mb), headed BUYERS INSIDE BIZFORCE / This week", !!r && r.prevId === "sbBrief" && r.cls === "sb-mb" && J(r.head) === J(["BUYERS INSIDE BIZFORCE", "This week"]), J(r));
      check("B2." + w + " spec-19's three lines: the search count with the member's word, the post with BizForce feed and its age, the saves with the listing",
        !!r && r.lines.length === 3 && r.lines[0] === "4 members searched the Market for \u201Cnatural vitality oil\u201D." && /^A member posted: \u201CLooking for books on the Hermetic principles\. <b>now<\/b>\.\u201D BizForce feed, 3 hours ago$/.test(r.lines[1]) &&
        r.lines[2] === "2 members saved War Horse Xtreme but have not bought." && J(r.small) === J(["BizForce feed, 3 hours ago"]), J(r && r.lines));
      check("B3." + w + " the server's text is text (no element made from it)", !!r && r.bold === 0);
      check("B4." + w + " See them in Lead Radar: the gold button, 34 px (44 px on a phone, the page's own tap-target rule), round, the page's own font", !!r && r.btn === "See them in Lead Radar" && r.btnH === (w > 760 ? 34 : 44) && r.radius === "17px" && /linear-gradient/.test(r.bg) && r.font, J(r));
      await tap(o, "#inbBtn");
      check("B5." + w + " it opens Lead Radar on the BizForce leads", J(o.W.navs) === J(["/agents/lead-radar.html?source=bizforce"]), J(o.W.navs));
      await o.ctx.close();
    }
    if (runs([OR])) {
      const none = await open(browser, srv, OR, 390, 844, { buyers: [200, { available: true, searches_count: 0, saves_not_bought: 0, posts: [] }] });
      const off = await open(browser, srv, OR, 390, 844, { buyers: [200, { available: false, searches_count: 2, saves_not_bought: 1, posts: [] }] });
      const bad = await open(browser, srv, OR, 390, 844, { buyers: [500, { error: "x" }] });
      const nb = await open(browser, srv, OR, 390, 844, { today: [200, { brief: null, alerts: [] }], buyers: [200, { available: true, searches_count: 1, searches_word: null, saves_not_bought: 1, saves_listing: "A", saves_listing_count: 0, posts: [] }] });
      const got = async o => o.p.evaluate(() => !!document.getElementById("sdBuyers"));
      const nbr = await nb.p.evaluate(() => { const c = document.getElementById("sdBuyers"); return c ? { prev: c.previousElementSibling && (c.previousElementSibling.id || c.previousElementSibling.className), lines: Array.prototype.map.call(c.querySelectorAll("li > span"), e => e.textContent) } : null; });
      check("B6 hidden when nothing to show, when switched off (available false) and when the read fails", !(await got(none)) && !(await got(off)) && !(await got(bad)));
      check("B7 with no brief it follows the Oracle's opening cards; one member and no word read plainly", !!nbr && nbr.prev !== "sbBrief" && J(nbr.lines) === J(["1 member searched the Market for what you offer.", "1 member saved your listings but has not bought."]), J(nbr));
      for (const o of [none, off, bad, nb]) await o.ctx.close();
    }

    /* ── L: Across BizForce ── */
    if (runs([LS])) for (const w of widths) {
      console.log("\n== L. lessons.html at " + w + " ==");
      const o = await open(browser, srv, LS, w, w > 760 ? 900 : 844);
      const r = await o.p.evaluate(() => {
        const sec = document.getElementById("sdAcross");
        const all = Array.prototype.slice.call(document.querySelectorAll("#lessons > *"));
        const i = all.indexOf(sec);
        const before = all.slice(0, i).map(e => e.id || e.textContent.trim().slice(0, 30)), after = all[i + 1] ? all[i + 1].textContent.trim() : null;
        const cards = Array.prototype.map.call(sec.querySelectorAll("#acrossList > .ls"), c => ({ tags: Array.prototype.map.call(c.querySelectorAll(".tg i"), t => t.textContent + "|" + t.className), title: c.querySelector("b").textContent,
          titleEls: c.querySelector("b").children.length, body: c.querySelector("p").textContent, evd: c.querySelector(".evd").textContent, btns: Array.prototype.map.call(c.querySelectorAll(".ac button"), b => b.textContent + "|" + b.className) }));
        return { hidden: sec.hidden, head: sec.querySelector(".sh2").textContent, sub: sec.querySelector("p.small").textContent, ordersBefore: before.indexOf("orderList") !== -1, after: after, cards };
      });
      check("L1." + w + " Across BizForce this week sits after Termaximus's orders and before What your council learned, with spec-19's sub line",
        !r.hidden && r.head === "Across BizForce this week" && r.sub === "What is working for members like you, from anonymous totals. Never a name, never a single member's numbers." && r.ordersBefore && r.after === "What your council learned", J(r));
      const c0 = r.cards[0] || {};
      check("L2." + w + " each card: ACROSS BIZFORCE, the agent, the member count; the title, the body, the evidence line; Apply to my council (the bright one) and Not for me",
        r.cards.length === 2 && J(c0.tags) === J(["ACROSS BIZFORCE|", "SALES|u", "48 MEMBERS|u"]) && c0.title === "Bundles lift order value" && /average 31% more/.test(c0.body) &&
        c0.evd === "From 48 members in health and wellness, Nov 23 to Dec 20" && J(c0.btns) === J(["Apply to my council|ok", "Not for me|"]), J(r.cards));
      check("L3." + w + " the server's text is text", r.cards[1] && r.cards[1].title === "Short videos get saved more <i>x</i>" && r.cards[1].titleEls === 0, J(r.cards[1]));
      const lessonReads = o.W.calls.filter(c => c.p === "/api/lessons").length;
      await tap(o, "#acrossList > .ls:nth-child(1) [data-apc]");
      const a = await o.p.evaluate(() => { const c = document.querySelector("#acrossList > .ls"); return { tag: c.querySelector(".tg i").textContent + "|" + c.querySelector(".tg i").className, btns: c.querySelectorAll(".ac button").length, toast: document.getElementById("tst").textContent }; });
      await sleep(300);
      const posted = o.W.calls.filter(c => c.method === "POST" && c.p === "/api/collective/" + INS[0].id + "/apply").length;
      check("L4." + w + " Apply to my council: posted once; the tag reads APPLIED, the buttons go, spec-19's toast; the lessons are read again (Undo is there)",
        posted === 1 && a.tag === "APPLIED|g" && a.btns === 0 && a.toast === "Applied to your council, with Undo in your lessons." && o.W.calls.filter(c => c.p === "/api/lessons").length === lessonReads + 1, J([posted, a]));
      await sleep(1800);
      await tap(o, "#acrossList > .ls:nth-child(2) [data-nx]");
      const h = await o.p.evaluate(() => ({ n: document.querySelectorAll("#acrossList > .ls").length, toast: document.getElementById("tst").textContent, hidden: document.getElementById("sdAcross").hidden }));
      check("L5." + w + " Not for me: posted; the card goes, spec-19's toast; the section stays while a card is left",
        o.W.calls.some(c => c.method === "POST" && c.p === "/api/collective/" + INS[1].id + "/hide") && h.n === 1 && h.toast === "Hidden. Termaximus will not suggest it again." && h.hidden === false, J(h));
      check("N1." + w + " lessons.html: nothing covers the page afterwards", await (async () => { await sleep(1800); return free(o.p); })());
      await o.ctx.close();
    }
    if (runs([LS])) {
      const one = await open(browser, srv, LS, 390, 844, { collective: [200, { available: true, insights: [INS[0]] }] });
      await tap(one, "[data-nx]");
      const lastGone = await one.p.evaluate(() => document.getElementById("sdAcross").hidden);
      const fail = await open(browser, srv, LS, 390, 844, { move: [500, { error: "x" }] });
      await tap(fail, "#acrossList > .ls:nth-child(1) [data-apc]");
      const f = await fail.p.evaluate(() => { const c = document.querySelector("#acrossList > .ls"); return { btns: Array.prototype.map.call(c.querySelectorAll(".ac button"), b => b.disabled), tag: c.querySelector(".tg i").textContent, toast: document.getElementById("tst").textContent }; });
      const empty = await open(browser, srv, LS, 390, 844, { collective: [200, { available: true, insights: [] }] });
      const pend = await open(browser, srv, LS, 390, 844, { collective: [200, { available: false, insights: [] }] });
      const bad = await open(browser, srv, LS, 390, 844, { collective: [500, { error: "x" }] });
      const hid = async o => o.p.evaluate(() => document.getElementById("sdAcross").hidden);
      check("L6 Not for me on the last card hides the section", lastGone === true);
      check("L7 a failed Apply says so and keeps the card and its buttons", J(f.btns) === J([false, false]) && f.tag === "ACROSS BIZFORCE" && f.toast === "That could not be applied just now.", J(f));
      check("L8 hidden when there are none, before migration 239 and when the read fails", (await hid(empty)) && (await hid(pend)) && (await hid(bad)));
      for (const o of [one, fail, empty, pend, bad]) await o.ctx.close();
    }

    /* ── V: Invite and earn ── */
    if (runs([LS])) for (const w of widths) {
      console.log("\n== V. lessons.html?view=freedom at " + w + " ==");
      const o = await open(browser, srv, LS + "?view=freedom", w, w > 760 ? 900 : 844, { share: "no" });
      await tap(o, "#aseg [data-a=freedom]");
      await sleep(600);
      const r = await o.p.evaluate(() => {
        const head = document.getElementById("sdInvite");
        if (!head) return null;
        const fz = head.nextElementSibling, kids = Array.prototype.slice.call(document.getElementById("freedomBody").children);
        const lk = fz.querySelector(".link"), sh = document.getElementById("shr");
        return { afterAdd: kids[kids.indexOf(head) - 1] && kids[kids.indexOf(head) - 1].id, head: head.textContent, lb: fz.querySelector(".lb").textContent, sub: fz.querySelector(".sub").textContent,
          link: document.getElementById("lnk").textContent, cpy: document.getElementById("cpy").textContent, shr: sh.textContent, shrH: Math.round(sh.getBoundingClientRect().height), linkH: Math.round(lk.getBoundingClientRect().height),
          counts: Array.prototype.map.call(fz.querySelectorAll(".row > div"), d => d.querySelector("b").textContent + "|" + d.querySelector("span").textContent),
          waiting: (fz.querySelectorAll(":scope > .sub")[1] || {}).textContent, note: fz.lastElementChild.className + "|" + fz.lastElementChild.textContent, noteFree: !document.getElementById("sdBfcNote").offsetHeight, hscroll: document.documentElement.scrollWidth > innerWidth + 1 };
      });
      check("V1." + w + " Invite and earn after Add a goal, spec-19's words: the 250 BizCash line, the rule line, the link with Copy, SHARE MY INVITE, the three counts, the waiting line and the BizCash notice last (its kept copy hidden)",
        !!r && r.afterAdd === "addG" && r.head === "Invite and earn" && r.lb === "250 BIZCASH FOR EACH MEMBER YOU BRING" && r.sub === "Paid once their first month's membership payment clears. BizCash never pays for membership." &&
        r.link === "bizforceai.net/join/earth-rose" && r.cpy === "Copy" && r.shr === "SHARE MY INVITE" && J(r.counts) === J(["3|Invited", "1|Joined", "250|BizCash earned"]) &&
        r.waiting === "1 waiting: pays when their first month clears." &&
        r.note === "bfc-notice|BizCash (BFC) is an in-app credit for use on BizForceAI only. It has no cash value, cannot be bought, sold, exchanged or withdrawn for money, and its rules or availability may change." && r.noteFree && r.linkH === 44 && r.shrH === 46 && !r.hscroll, J(r));
      await tap(o, "#cpy");
      const c1 = await o.p.evaluate(async () => ({ toast: document.getElementById("tst").textContent, clip: await navigator.clipboard.readText().catch(() => null) }));
      check("V2." + w + " Copy puts the whole link on the clipboard, with spec-19's toast", c1.toast === "Invite link copied" && c1.clip === "https://bizforceai.net/join/earth-rose", J(c1));
      await sleep(1800);
      await o.p.evaluate(() => navigator.clipboard.writeText("")).catch(() => {});
      await tap(o, "#shr");
      const s1 = await o.p.evaluate(async () => ({ toast: document.getElementById("tst").textContent, clip: await navigator.clipboard.readText().catch(() => null) }));
      check("V3." + w + " SHARE MY INVITE with no share sheet copies the link, with the toast", s1.toast === "Invite link copied" && s1.clip === "https://bizforceai.net/join/earth-rose", J(s1));
      check("N2." + w + " lessons.html Freedom: nothing covers the page", await (async () => { await sleep(1800); return free(o.p); })());
      await o.ctx.close();
    }
    if (runs([LS])) {
      const sh = await open(browser, srv, LS + "?view=freedom", 390, 844, { share: "yes" });
      await tap(sh, "#aseg [data-a=freedom]"); await sleep(600);
      await tap(sh, "#shr");
      const shared = await sh.p.evaluate(() => window.__shared);
      const off = await open(browser, srv, LS + "?view=freedom", 390, 844, { referrals: [200, { available: false }] });
      await tap(off, "#aseg [data-a=freedom]"); await sleep(600);
      const bad = await open(browser, srv, LS + "?view=freedom", 390, 844, { referrals: [500, { error: "x" }] });
      await tap(bad, "#aseg [data-a=freedom]"); await sleep(600);
      const shown = async o => o.p.evaluate(() => !!document.getElementById("sdInvite") || !!document.getElementById("shr"));
      const addStill = await off.p.evaluate(() => !!document.getElementById("addG"));
      check("V4 SHARE MY INVITE opens the phone's share sheet with the link", shared.length === 1 && shared[0].url === "https://bizforceai.net/join/earth-rose", J(shared));
      check("V5 hidden while switched off (available false) or when the read fails; Add a goal is still there", !(await shown(off)) && !(await shown(bad)) && addStill);
      for (const o of [sh, off, bad]) await o.ctx.close();
    }

    /* ── G: Lead Radar ── */
    if (runs([LR])) {
      const a = await open(browser, srv, LR + "?source=bizforce", 390, 844);
      const b = await open(browser, srv, LR, 390, 844);
      const c = await open(browser, srv, LR + "?source=evil", 390, 844);
      const first = o => (o.W.calls.find(x => x.p === "/api/leads") || {}).q;
      const pressed = await a.p.evaluate(() => { const on = document.querySelector("#lrChips [aria-pressed=true], #lrChips .on, #lrChips [aria-selected=true]"); return on ? on.textContent.trim() : null; });
      check("G1 Lead Radar opens on ?source=bizforce: the first read asks for BizForce leads and the Inside BizForce chip is the chosen one", /^\?source=bizforce/.test(first(a) || "") && /Inside BizForce/.test(pressed || ""), J([first(a), pressed]));
      check("G2 with no source, or one it does not know, it opens on All", /^\?source=all/.test(first(b) || "") && /^\?source=all/.test(first(c) || ""), J([first(b), first(c)]));
      for (const o of [a, b, c]) await o.ctx.close();
    }

    /* ── J: the join link and sign-up ── */
    if (runs([AP, RD])) {
      const rd = FILES[RD] || "";
      check("J1 _redirects: /join/<code> opens Create Account with the code, before the catch-all", /^\/join\/:code \/app\.html\?tab=create&ref=:code 302$/m.test(rd) && rd.indexOf("/join/:code") < rd.indexOf("/* /app.html 200"));
      const o = await open(browser, srv, AP + "?tab=create&ref=earth-rose", 390, 844, { signedOut: true });
      const kept = await o.p.evaluate(() => { try { return JSON.parse(localStorage.getItem("bf_ref")); } catch (e) { return null; } });
      const createOn = await o.p.evaluate(() => document.getElementById("registerForm").classList.contains("active"));
      const visits = o.W.calls.filter(c => c.p === "/api/referrals/visit");
      check("J2 the invite opens Create Account, keeps the code with when it was kept, and counts one visit (the code only)", createOn && !!kept && kept.code === "earth-rose" && Date.parse(kept.at) > Date.now() - 60000 &&
        visits.length === 1 && J(visits[0].body) === J({ code: "earth-rose" }), J([createOn, kept, visits]));
      await o.p.fill("#rb", "Rose Works"); await o.p.fill("#re", "rose@example.test"); await o.p.fill("#rp", "a-long-password-1");
      await o.p.locator("#rterms").check().catch(() => o.p.evaluate(() => { document.getElementById("rterms").checked = true; }));
      await o.p.locator("#registerBtn").click();
      await sleep(1200);
      const reg = o.W.calls.find(c => c.p === "/api/auth/register");
      const after = await o.p.evaluate(() => { try { return localStorage.getItem("bf_ref"); } catch (e) { return "unreadable"; } });
      check("J3 Create Account sends ref and ref_at with the four fields, and the code is forgotten after", !!reg && reg.body.ref === "earth-rose" && reg.body.ref_at === kept.at && reg.body.business_name === "Rose Works" && reg.body.accept_terms === true && after === null, J([reg && reg.body, after]));
      await o.ctx.close();
      const bad = await open(browser, srv, AP + "?tab=create&ref=" + encodeURIComponent("<x>"), 390, 844, { signedOut: true });
      const badKept = await bad.p.evaluate(() => localStorage.getItem("bf_ref"));
      const old = await open(browser, srv, AP + "?tab=create", 390, 844, { signedOut: true, kept: JSON.stringify({ code: "earth-rose", at: new Date(Date.now() - 40 * 86400000).toISOString() }) });
      await old.p.fill("#rb", "Old Works"); await old.p.fill("#re", "old@example.test"); await old.p.fill("#rp", "a-long-password-1");
      await old.p.locator("#rterms").check().catch(() => old.p.evaluate(() => { document.getElementById("rterms").checked = true; }));
      await old.p.locator("#registerBtn").click();
      await sleep(1200);
      const oldReg = old.W.calls.find(c => c.p === "/api/auth/register");
      check("J4 an invalid code is never kept or counted; a code kept more than 30 days ago is not sent", badKept === null && bad.W.calls.filter(c => c.p === "/api/referrals/visit").length === 0 &&
        !!oldReg && !("ref" in oldReg.body) && !("ref_at" in oldReg.body), J([badKept, oldReg && oldReg.body]));
      await bad.ctx.close(); await old.ctx.close();
    }
    check("N3 no page error on any page", ERRORS.length === 0, J(ERRORS.slice(0, 5)));
    console.log("  (every other host refused: " + OTHER_HOSTS + " request(s), e.g. " + J(OTHER_SEEN.slice(0, 3)) + ")");
  } catch (e) {
    check("the check ran to the end", false, e && e.stack ? e.stack.split("\n").slice(0, 4).join(" | ") : e);
  } finally {
    await browser.close().catch(() => {});
    srv.close();
  }
  finish();
})();
