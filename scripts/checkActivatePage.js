"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkActivatePage.js - ACT 2026-12-22: the Activate BizForce card
   (dashboard.html, the owner's approved spec-16a style A and spec-16b) and
   HQ's ACT pieces (lessons.html), in headless Chromium.

   ACT 2026-12-22: a new check. BEFORE: none.

   The check's copies of the pages are served here; the API host is answered
   by this check and every other host is refused. No sign-in, no network, no
   model, no web search, no push.

     C  dashboard.html at 390 and 1440: the card directly above Business
        Profile at its width; 44 percent: the ring, the words, NEXT STEP (the
        first step not done) with Do it now and Ask Termaximus, All steps /
        Hide steps, the dots (done, current, upcoming); Do it now opens the
        step's page; step 9 posts agents-on, the ring fills, the light-ring
        burst once per member, then BIZFORCE ACTIVE; the active card: LIVE
        only when active, lit dots = agents_on, the three stats (a dash when
        null), NEXT BEST MOVE with Do it and Why?, the chips (unknown grey,
        never green), the red alert with Fix it with Termaximus, a chip opens
        Connections, View agent activity; a 402 says so; a failed read says
        so; the server's text is text; a return to the page reads again
     U  lessons.html: a manual goal opens Update progress (Progress so far,
        Save, X, a tap outside, Escape), a measured goal does not; an iPhone
        without the Home Screen app gets the one line and no switch; a denied
        permission turns Phone notifications back off with a note
     N  nothing traps; no page error from these pieces

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const DB = "dashboard.html", LS = "lessons.html";
const MUTATIONS = {
  "act-next-not-first-undone": [[DB, "  function current(d) { for (var i = 0; i < d.steps.length; i++) if (!d.steps[i].done) return i; return -1; }", "  function current(d) { for (var i = d.steps.length - 1; i >= 0; i--) if (!d.steps[i].done) return i; return -1; }"]],
  "act-card-never-shown": [[DB, "    card.innerHTML = state.shown === \"active\" ? activeHtml(d) : setupHtml(d, p === undefined ? d.percent : p);\n    section.hidden = false;", "    card.innerHTML = state.shown === \"active\" ? activeHtml(d) : setupHtml(d, p === undefined ? d.percent : p);"]],
  "act-ask-unprefilled": [[DB, "  function askTermaximus(text) { window.location.href = \"/oracle.html?ask=\" + encodeURIComponent(text); }", "  function askTermaximus(text) { window.location.href = \"/oracle.html\"; }"]],
  "act-agents-no-post": [[DB, "if (step.key === \"agents\") agentsOn(t); else if (step.href)", "if (false) agentsOn(t); else if (step.href)"]],
  "act-burst-every-time": [[DB, "return Array.isArray(seen) && seen.indexOf(memberKey()) !== -1; } catch (e) { return false; }", "return false; } catch (e) { return false; }"]],
  "act-unknown-chip-green": [[DB, "cls = v === \"ok\" ? \"ck\" : v === \"bad\" ? \"ck bad\" : \"ck unk\";", "cls = v === \"bad\" ? \"ck bad\" : \"ck\";"]],
  "act-null-stat-zero": [[DB, "var st = d.stats || {}, dash = \"-\";", "var st = d.stats || {}, dash = \"0\";"]],
  "act-nbm-as-html": [[DB, "<b>' + esc(d.next_best_move.text) + '</b>", "<b>' + d.next_best_move.text + '</b>"]],
  "act-no-reread": [[DB, "  document.addEventListener(\"visibilitychange\", function () { if (document.visibilityState === \"visible\") again(); });\n", ""]],
  "act-toggle-stuck": [[DB, "if (act === \"toggle\") { state.open = !state.open;", "if (act === \"toggle\") { state.open = true;"]],
  "act-chip-nowhere": [[DB, "    if (act === \"chip\") { window.location.href = \"/lessons.html?view=connections\"; return; }\n", ""]],
  "act-live-when-paused": [[DB, "(d.active ? '<span class=\"live\"><i></i>LIVE</span>' : '')", "'<span class=\"live\"><i></i>LIVE</span>'"]],
  "act-alert-dropped": [[DB, "    if (broken.length) {\n      var b0 = broken[0];", "    if (false) {\n      var b0 = broken[0];"]],
  "act-activity-home": [[DB, "if (act === \"activity\") window.location.href = \"/analytics-dashboard.html\";", "if (act === \"activity\") window.location.href = \"/dashboard.html\";"]],
  // (no mutation on the lit dots: the active card shows only at 100 percent, and step 9 is done only with all 18 on)
  "act-402-silent": [[DB, "        if (r.status === 402) state.note =", "        if (false) state.note ="]],
  "act-not-directly-above": [[DB, "<section id=\"businessProfileSection\" class=\"bf-section\">", "<section id=\"actSpacer\" class=\"bf-section\"><p>x</p></section>\n<section id=\"businessProfileSection\" class=\"bf-section\">"]],
  "prog-any-goal": [[LS, "  if (g.source === \"manual\" && g.id) {", "  if (g.id) {"]],
  "prog-negative-sent": [[LS, "    if (!isFinite(prog) || prog < 0) return sbSheetError(\"Type a number of 0 or more.\");", "    if (!isFinite(prog)) return sbSheetError(\"Type a number of 0 or more.\");"]],
  "prog-wrong-field": [[LS, "body: { manual_progress: Math.round(prog * 100) / 100 } });", "body: { progress: Math.round(prog * 100) / 100 } });"]],
  // CMD 2026-12-22: the sheet's title also names "Edit order", so the anchor carries it. BEFORE: ': "Add a goal";' followed "Update progress"
  "prog-title-wrong": [[LS, "sbSheetMode === \"prog\" ? \"Update progress\" : sbSheetMode === \"order\" ? \"Edit order\" : \"Add a goal\";", "sbSheetMode === \"prog\" ? \"Add a goal\" : sbSheetMode === \"order\" ? \"Edit order\" : \"Add a goal\";"]],
  "iphone-line-everywhere": [[LS, "  return ios && !installed;", "  return true;"]],
  "iphone-installed-ignored": [[LS, "  var installed = navigator.standalone === true || (!!window.matchMedia && window.matchMedia(\"(display-mode: standalone)\").matches);", "  var installed = false;"]]
};
const T = H.setup(__filename, MUTATIONS, [DB, LS]);
const { FILES, check, finish, J, MUTATE } = T;
const ONLY = MUTATE && MUTATIONS[MUTATE] ? MUTATIONS[MUTATE][0][0] : null;
const RUN_DB = !ONLY || ONLY === DB, RUN_LS = !ONLY || ONLY === LS;
const SIZES = ONLY ? [[390, 844]] : [[390, 844], [1440, 900]];
const FE = H.FRONTEND;
// the mock-up's 40 px buttons; bf-phone.css lifts every button to 44 px under 760 px (the app's phone tap rule), kept
const BTN_H = w => w <= 760 ? "44px" : "40px";

/* ══ the world ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
// the account fixtures the other page checks use (the access check, the profile)
const FIX = (() => { const t = fs.readFileSync(path.join(__dirname, "checkOraclePhone.js"), "utf8"); const m = /\nconst FIX = (\{.*\});\n/.exec(t); return m ? JSON.parse(m[1]) : null; })();
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const STEP_DEFS = [["profile", "Business profile", "/dashboard.html#businessProfileSection"], ["store", "Connect your store", "/store-agent.html#storeConnect"],
  ["socials", "Connect your socials", "/agents/social.html"], ["payments", "Turn on payments", "/profile.html#sec-support"], ["product", "Add your first product or listing", "/marketplace.html?create=product"],
  ["post", "Make your first post", "/compose.html"], ["email", "Connect your email", "/mailbox.html"], ["goal", "Set your money goal", "/lessons.html?view=freedom"], ["agents", "Switch on all 18 agents", null]];
function progress(doneKeys, extra) {
  const steps = STEP_DEFS.map(([key, label, href]) => ({ key, label, done: doneKeys.indexOf(key) !== -1, href }));
  const n = steps.filter(s => s.done).length;
  return Object.assign({ steps, done_count: n, percent: Math.round(n / 9 * 100), active: n === 9, agents_on: doneKeys.indexOf("agents") !== -1 ? 18 : 3,
    stats: { actions_today: 47, leads_week: 12, revenue_week_cents: 124000 },
    next_best_move: { id: "p1", text: "Post the new mug video at 6 PM", why: "Your audience peaks then, and three leads asked about mugs this week.", agent_type: "content" },
    chips: { store: "ok", socials: "ok", payments: "ok", email: "ok", agents: n === 9 ? "ok" : "bad" }, broken: [] }, extra || {});
}
const FOUR = ["profile", "post", "email", "goal"];                // 44 percent; the first step not done is "store"
const EIGHT = ["profile", "store", "socials", "payments", "product", "post", "email", "goal"];
const ALL = EIGHT.concat(["agents"]);
const GOALS = [
  { id: "5b000000-0000-4000-8000-000000000301", title: "War Horse to $3,000/mo", target_value: 3000, unit: "usd_month", deadline: "2027-03-31", source: "revenue_month", status: "active", progress: 2790, percent: 93, pace: "on", created_at: "2026-12-01T00:00:00Z" },
  { id: "5b000000-0000-4000-8000-000000000302", title: "100 book copies sold", target_value: 100, unit: "count", deadline: "2027-02-28", source: "manual", status: "active", progress: 22, percent: 22, pace: "behind", created_at: "2026-12-01T00:00:00Z" }];
const FREEDOM = { freedom_cents: 620000, now_cents: 284000, gap_cents: 336000, percent: 46, means: { orders_needed: null, per_day: null, visitors_needed: null, avg_order_cents: null, conversion: null }, measured_orders: 41, now_reason: null, goals: GOALS };
const ACT = { active: false, activated_at: null, paused_at: null, brief_time: "07:00", timezone: "America/Los_Angeles", alerts: true, push: false, updated_at: null };

function answer(W, S, method, p, body) {
  if (method !== "GET") W.writes.push({ method, p, body });
  if (p === "/api/activation/progress") {
    W.progressGets++;
    const q = S.progress || [[200, progress(FOUR)]];
    return q.length > 1 ? q.shift() : q[0];
  }
  if (p === "/api/activation/agents-on") return S.agentsOn || [200, { agents_on: 18 }];
  if (p === "/api/freedom") return [200, FREEDOM];
  if (/^\/api\/goals\/[^/]+$/.test(p) && method === "PUT") return [200, { goal: Object.assign({}, GOALS[1], body) }];
  if (p === "/api/activation") return method === "GET" ? [200, { activation: S.act || ACT, readiness: {} }] : [200, { activation: Object.assign({}, S.act || ACT, body) }];
  if (p === "/api/lessons") return [200, { weeks: [], lessons: [], scores: [] }];
  if (p === "/api/learning-settings") return [200, { analytics_autonomy: false }];
  if (p === "/api/agent-autonomy") return [200, { autonomy: [] }];
  if (p === "/api/connections/health") return [200, { connections: [] }];
  if (p === "/api/push/public-key") return [200, { publicKey: "BAAA" }];
  if (FIX && FIX[p] && method === "GET") return [200, FIX[p]];
  return [200, {}];
}
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg" };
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
async function waitFor(fn, ms) { const end = Date.now() + (ms || 5000); while (Date.now() < end) { if (await fn()) return true; await sleep(100); } return false; }
const IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
let OTHER_HOSTS = 0;
const RETRIES = [];
/* A page opened with the API answered here. Navigating away from it (Do it now, Ask Termaximus, a chip) is recorded in W.navs
   and answered with an empty page, so where a button goes is read without loading that page. */
async function open(browser, srv, page, w, h, S) {
  const phone = w <= 760;
  S = S || {};
  const W = { writes: [], navs: [], progressGets: 0 };
  const opts = { viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: "America/Los_Angeles" };
  if (S.ua) opts.userAgent = S.ua;
  const ctx = await browser.newContext(opts);
  const base = "http://127.0.0.1:" + srv.address().port;
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith(base)) {
      const url = new URL(u);
      if (rq.isNavigationRequest() && rq.frame() === rq.frame().page().mainFrame() && url.pathname !== "/" + page.split("?")[0]) {
        W.navs.push(url.pathname + url.search + url.hash);
        return route.fulfill({ status: 200, contentType: "text/html", body: "<!DOCTYPE html><title>away</title>" });
      }
      return route.continue();
    }
    if (u.startsWith(API)) {
      if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = rq.postData(); }
      const [code, b] = answer(W, S, rq.method(), new URL(u).pathname, body);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(b) }).catch(() => { /* page gone */ });
    }
    OTHER_HOSTS++;
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t, seen]) => {
    try { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); if (seen) localStorage.setItem("bf_act_burst", JSON.stringify([me.id])); } catch (e) { /* none */ }
    window.__burstSeen = 0;
    new MutationObserver(() => { if (document.querySelector("#bfAct canvas.burst")) window.__burstSeen++; }).observe(document, { childList: true, subtree: true });
  }, [ME, TOKEN, !!S.seen]);
  if (S.init) await ctx.addInitScript(S.init);
  const pg = await ctx.newPage(), errors = [];
  pg.on("pageerror", e => errors.push(String(e.stack || e.message).slice(0, 300)));
  await pg.goto(base + "/" + page, { waitUntil: "load", timeout: 90000 });
  await sleep(page === DB ? 1600 : 900);
  // the dashboard keeps laying itself out after load (cards and sections move); wait until the card and the page height
  // hold still for a second, so a tap lands where it was aimed
  if (page === DB) {
    let last = "", still = 0;
    const end = Date.now() + 15000;
    while (Date.now() < end && still < 5) {
      const now = await pg.evaluate(() => { const c = document.getElementById("bfAct"), b = c && c.getBoundingClientRect(); return [b ? Math.round(b.top + scrollY) : -1, b ? Math.round(b.height) : -1, document.documentElement.scrollHeight, c ? c.innerHTML.length : 0].join(","); }).catch(() => "x");
      still = now === last ? still + 1 : 0; last = now;
      await sleep(200);
    }
  }
  return { ctx, p: pg, errors, W, phone, S, base };
}
const rect = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left, y: b.top + scrollY, w: b.width, h: b.height }; }, sel);
// Playwright's own tap/click: it scrolls, waits for the element to stand still and checks nothing covers it (a tap at
// fixed coordinates missed when the dashboard shifted under it)
async function tap(o, sel) {
  const l = o.p.locator(sel).first();
  if (!(await l.count())) throw new Error("no element " + sel + " on " + o.p.url() + " after " + J(o.W.navs) + " " + J(await o.p.evaluate(() => { const c = document.getElementById("bfAct"); return c ? c.innerHTML.slice(0, 300) : null; }).catch(e => String(e))));
  if (o.phone) await l.tap({ timeout: 8000 }); else await l.click({ timeout: 8000 });
  await sleep(400);
}
async function tapGoesTo(browser, srv, w, h, S, sel) {
  const o = await open(browser, srv, DB, w, h, S);
  await o.p.waitForSelector(sel, { timeout: 6000 }).catch(() => {});
  try { await tap(o, sel); } catch (e) { await o.ctx.close(); return "no element " + sel; }
  await waitFor(() => o.W.navs.length > 0, 6000);
  if (!o.W.navs.length) {
    // a tap the busy dashboard swallowed (seen under load): note what was under it, try once more; a dead button fails both
    const under = await o.p.evaluate(s => { const e = document.querySelector(s); if (!e) return "gone"; const b = e.getBoundingClientRect(), u = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2); return u === e || e.contains(u) ? "the button" : (u ? u.tagName + "#" + u.id + "." + u.className : "nothing"); }, sel).catch(x => String(x));
    RETRIES.push(sel + " (under the tap: " + under + ")");
    try { await tap(o, sel); } catch (e) { /* counted below */ }
    await waitFor(() => o.W.navs.length > 0, 6000);
  }
  await sleep(300);
  // the page it went to, with its #hash (a request never carries the hash)
  const where = o.W.navs.length ? (u => u.pathname + u.search + u.hash)(new URL(o.p.url())) : null;
  await o.ctx.close();
  return where;
}
/* An error from these pieces only: the stack names the page and a line inside the ACT block. */
function actLines(file, startMark, endMark) {
  const t = FILES[file] || "", a = t.indexOf(startMark), b = t.indexOf(endMark, a);
  if (a === -1 || b === -1) return [0, 0];
  return [t.slice(0, a).split("\n").length, t.slice(0, b).split("\n").length];
}
const DB_LINES = actLines(DB, "<!-- ACT 2026-12-22: the ACTIVATE BIZFORCE card", "<section id=\"businessProfileSection\"");
const ourErrors = (errors, file, range) => errors.filter(e => {
  if (!range) return true;
  const m = new RegExp(file.replace(".", "\\.") + ":(\\d+)").exec(e);
  return m && Number(m[1]) >= range[0] && Number(m[1]) <= range[1];
});
const card = p => p.evaluate(() => {
  const c = document.getElementById("bfAct"); if (!c) return null;
  const q = s => c.querySelector(s), tx = s => (q(s) ? q(s).textContent : null);
  return { head: tx(".ah .t"), cnt: tx(".cnt"), pct: tx(".ring b"), line: q(".row > div:last-child > div") ? q(".row > div:last-child > div").textContent : null,
    sub: q(".row .sub") ? q(".row .sub").textContent : null, nextK: tx(".next .k"), nextB: tx(".next b"), nextSub: tx(".next > .sub"),
    btns: Array.prototype.map.call(c.querySelectorAll(".next .btns button"), b => b.textContent), toggle: tx("[data-act=toggle]"),
    stepsShown: q(".steps") ? getComputedStyle(q(".steps")).display : null,
    dots: Array.prototype.map.call(c.querySelectorAll(".st"), s => s.className.replace("st", "").trim() || "up"),
    live: !!q(".live"), litDots: c.querySelectorAll(".orbit circle[fill='#22D3EE'], .orbit circle[fill='#7C5CFF']").length, allDots: c.querySelectorAll(".orbit circle").length,
    core: tx(".core b"), stats: Array.prototype.map.call(c.querySelectorAll(".stats b"), b => b.textContent),
    chips: Array.prototype.map.call(c.querySelectorAll(".ck"), b => b.className + ":" + b.textContent), alert: q(".alert.on") ? q(".alert.on").textContent : null,
    activity: tx("[data-act=activity]") };
});
const covered = p => p.evaluate(() => {
  const e = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  const bad = e && e.closest("#gs:not([hidden]), .tst.on, canvas.burst");
  return { free: !!e && !bad, at: e ? (e.id || e.className || e.tagName) : null };
});

async function dashboardFlows(browser, srv, w, h, R) {
  const r = R["d" + w] = { errors: [] };
  const o = await open(browser, srv, DB, w, h);
  await o.p.waitForSelector("#bfAct .next .gbtn", { timeout: 15000 }).catch(() => {});
  r.place = await o.p.evaluate(() => {
    const s = document.getElementById("activateSection"), bp = document.getElementById("businessProfileSection");
    const c = document.getElementById("bfAct").getBoundingClientRect(), panel = bp.querySelector(".bf-profile-panel").getBoundingClientRect();
    let nx = s.nextElementSibling; while (nx && nx.tagName !== "SECTION") nx = nx.nextElementSibling;   // the card's own script sits between
    return { next: nx && nx.id, hidden: s.hidden, left: Math.round(c.left), width: Math.round(c.width), pLeft: Math.round(panel.left), pWidth: Math.round(panel.width),
      gap: Math.round(panel.top - c.bottom), docW: document.documentElement.scrollWidth, vw: innerWidth };
  });
  r.c44 = await card(o.p);
  r.look = await o.p.evaluate(() => {
    const cs = s => getComputedStyle(document.querySelector("#bfAct " + s));
    return { radius: cs("").borderRadius, pad: cs("").padding, ring: [cs(".ring").width, cs(".ring").height], gbtn: [cs(".gbtn").height, cs(".gbtn").borderRadius, cs(".gbtn").fontSize, cs(".gbtn").fontWeight],
      obtn: [cs(".obtn").height, cs(".obtn").color], k: [cs(".next .k").fontSize, cs(".next .k").letterSpacing, cs(".next .k").color], tStyle: cs(".ah .t").fontSize };
  });
  await tap(o, "#bfAct [data-act=toggle]");
  r.open = await card(o.p);
  await tap(o, "#bfAct [data-act=toggle]");
  r.closed = await card(o.p);
  // a return to the page reads again
  const before = o.W.progressGets;
  await o.p.evaluate(() => { Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
  await sleep(5200);
  await o.p.evaluate(() => { Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true }); document.dispatchEvent(new Event("visibilitychange")); });
  await waitFor(() => o.W.progressGets > before, 3000);
  r.reread = o.W.progressGets - before;
  r.trap = await covered(o.p);
  r.errors = r.errors.concat(o.errors);
  await o.ctx.close();

  r.goNext = await tapGoesTo(browser, srv, w, h, {}, "#bfAct .next .gbtn");
  r.ask = await tapGoesTo(browser, srv, w, h, {}, "#bfAct .next .obtn");
  // a step in All steps: open the list first
  {
    const x = await open(browser, srv, DB, w, h);
    await x.p.waitForSelector("#bfAct [data-act=toggle]", { timeout: 6000 }).catch(() => {});
    await tap(x, "#bfAct [data-act=toggle]");
    await tap(x, "#bfAct .st:nth-child(3) .go");   // Connect your socials, not done
    await waitFor(() => x.W.navs.length > 0, 3000);
    r.goList = x.W.navs[0] || null;
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }

  // step 9: agents-on, the ring fills, the burst once, BIZFORCE ACTIVE
  {
    const x = await open(browser, srv, DB, w, h, { progress: [[200, progress(EIGHT)], [200, progress(ALL)]] });
    await x.p.waitForSelector("#bfAct .next .gbtn", { timeout: 6000 }).catch(() => {});
    r.c89 = await card(x.p);
    await tap(x, "#bfAct .next .gbtn");
    await waitFor(() => x.W.writes.some(q => q.p === "/api/activation/agents-on"), 3000);
    await x.p.waitForSelector("#bfAct .live", { timeout: 6000 }).catch(() => {});
    await sleep(900);
    r.on = { writes: x.W.writes.map(q => q.method + " " + q.p), navs: x.W.navs.slice(), burst: await x.p.evaluate(() => window.__burstSeen > 0), active: await card(x.p),
      seen: await x.p.evaluate(() => localStorage.getItem("bf_act_burst")) };
    r.atrap = await covered(x.p);
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
    const y = await open(browser, srv, DB, w, h, { progress: [[200, progress(ALL)]], seen: true });
    await y.p.waitForSelector("#bfAct .live", { timeout: 6000 }).catch(() => {});
    await sleep(800);
    r.again = { burst: await y.p.evaluate(() => window.__burstSeen > 0), head: (await card(y.p)).head };
    r.errors = r.errors.concat(y.errors);
    await y.ctx.close();
  }

  // the active card: unknown chips grey, a broken one red with the alert, dashes for unknown stats, paused has no LIVE
  const brokenWorld = { seen: true, progress: [[200, progress(ALL, { stats: { actions_today: 47, leads_week: null, revenue_week_cents: null },
    chips: { store: "ok", socials: "bad", payments: "unknown", email: "unknown", agents: "ok" }, broken: [{ service: "Bluesky", status: "off", detail: "Lead Radar replies and your posts on Bluesky." }],
    next_best_move: { id: "p2", text: "<img src=x onerror=\"window.__xss=1\">Post at 6 PM", why: null, agent_type: "content" } })]] };
  {
    const x = await open(browser, srv, DB, w, h, brokenWorld);
    await x.p.waitForSelector("#bfAct .chips", { timeout: 6000 }).catch(() => {});
    r.broken = await card(x.p);
    r.xss = await x.p.evaluate(() => !!window.__xss);
    r.chipLook = await x.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#bfAct .ck i"), i => getComputedStyle(i).backgroundColor));
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }
  r.fix = await tapGoesTo(browser, srv, w, h, brokenWorld, "#bfAct .alert button");
  r.chip = await tapGoesTo(browser, srv, w, h, brokenWorld, "#bfAct .ck.bad");
  r.doit = await tapGoesTo(browser, srv, w, h, { seen: true, progress: [[200, progress(ALL)]] }, "#bfAct .next .gbtn");
  r.why = await tapGoesTo(browser, srv, w, h, { seen: true, progress: [[200, progress(ALL)]] }, "#bfAct .next .obtn");
  r.activity = await tapGoesTo(browser, srv, w, h, { seen: true, progress: [[200, progress(ALL)]] }, "#bfAct [data-act=activity]");
  {
    const x = await open(browser, srv, DB, w, h, { seen: true, progress: [[200, progress(ALL, { active: false })]] });
    await x.p.waitForSelector("#bfAct .chips", { timeout: 6000 }).catch(() => {});
    r.paused = await card(x.p);
    await x.ctx.close();
  }
  {
    const x = await open(browser, srv, DB, w, h, { progress: [[200, progress(EIGHT)]], agentsOn: [402, { error: "subscription required" }] });
    await x.p.waitForSelector("#bfAct .next .gbtn", { timeout: 6000 }).catch(() => {});
    await tap(x, "#bfAct .next .gbtn");
    await sleep(900);
    r.n402 = await x.p.evaluate(() => { const n = document.querySelector("#bfAct .next [role=status]"); return n ? n.textContent : null; });
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }
  {
    const x = await open(browser, srv, DB, w, h, { progress: [[500, { error: "Internal" }]] });
    await sleep(600);
    r.fail = await x.p.evaluate(() => [document.getElementById("activateSection").hidden, document.querySelector("#bfAct .sub") ? document.querySelector("#bfAct .sub").textContent : null]);
    await x.ctx.close();
  }
}

async function lessonsFlows(browser, srv, w, h, R) {
  const r = R["l" + w] = { errors: [] };
  const o = await open(browser, srv, LS + "?view=freedom", w, h);
  if (!(await o.p.waitForSelector("#freedomBody .gl", { timeout: 8000 }).catch(() => null)))
    throw new Error("no goal rows: " + JSON.stringify(await o.p.evaluate(() => [location.href, document.getElementById("freedomBody") && document.getElementById("freedomBody").textContent.slice(0, 200)])) + " " + JSON.stringify(o.errors));
  // the goal rows by their order (nth-of-type counts every div)
  await o.p.evaluate(() => Array.prototype.forEach.call(document.querySelectorAll("#freedomBody .gl"), (g, i) => g.setAttribute("data-chk-i", String(i))));
  const gs = () => o.p.evaluate(() => { const a = document.activeElement; return { open: !document.getElementById("gs").hidden, title: document.getElementById("gsT").textContent,
    label: document.querySelector("#gsProg label") ? document.querySelector("#gsProg label").textContent : null, prog: !document.getElementById("gsProg").hidden, goal: !document.getElementById("gsGoal").hidden,
    free: !document.getElementById("gsFree").hidden, value: document.getElementById("pIn").value, note: document.getElementById("gsNote").textContent,
    act: a ? (a.id || (a.className + ":" + a.textContent.trim().slice(0, 12))) : null }; });
  await tap(o, "#freedomBody .gl[data-chk-i=\"0\"]");
  r.measured = await gs();
  await tap(o, "#freedomBody .gl[data-chk-i=\"1\"]");
  r.opened = await gs();
  await o.p.keyboard.press("Escape"); await sleep(300);
  r.esc = await gs();
  await tap(o, "#freedomBody .gl[data-chk-i=\"1\"]");
  await tap(o, "#gsX");
  r.x = await gs();
  await tap(o, "#freedomBody .gl[data-chk-i=\"1\"]");
  await o.p.mouse.click(5, 5).catch(() => {}); if (o.phone) await o.p.touchscreen.tap(5, 5); await sleep(300);
  r.out = await gs();
  await tap(o, "#freedomBody .gl[data-chk-i=\"1\"]");
  await o.p.fill("#pIn", "-3");
  await tap(o, "#gSave");
  r.neg = Object.assign(await gs(), { writes: o.W.writes.length });
  await o.p.fill("#pIn", "30");
  await tap(o, "#gSave");
  await sleep(400);
  r.save = Object.assign(await gs(), { writes: o.W.writes.map(q => q.method + " " + q.p + " " + JSON.stringify(q.body)) });
  r.trap = await covered(o.p);
  r.errors = r.errors.concat(o.errors);
  await o.ctx.close();
  // Phone notifications: an iPhone without the Home Screen app, the same iPhone installed, a computer, a denied permission
  const pushRow = p => p.evaluate(() => ({ line: document.getElementById("pushSmall").textContent, sw: !!document.querySelector("#swPush button"), note: document.getElementById("settingsNote").textContent,
    on: document.querySelector("#swPush button") ? document.querySelector("#swPush button").getAttribute("aria-checked") : null }));
  for (const [key, S] of [["iphone", { ua: IPHONE_UA }], ["iphoneHome", { ua: IPHONE_UA, init: () => { Object.defineProperty(navigator, "standalone", { get: () => true }); } }], ["computer", {}]]) {
    const x = await open(browser, srv, LS + "?view=settings", w, h, S);
    await sleep(600);
    r[key] = await pushRow(x.p);
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }
  {
    const x = await open(browser, srv, LS + "?view=settings", w, h, { init: () => { try { Object.defineProperty(Notification, "permission", { get: () => "denied" }); } catch (e) { /* none */ } } });
    await x.p.waitForSelector("#swPush button", { timeout: 6000 }).catch(() => {});
    await tap(x, "#swPush button");
    await sleep(600);
    r.denied = Object.assign(await pushRow(x.p), { writes: x.W.writes.length });
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }
}

(async function main() {
  console.log("== the Activate card and HQ's ACT pieces in headless Chromium (the check's copies; the API answered here) ==");
  const L = await browserLaunch();
  if (L.err) { check("a headless Chromium starts", false, L.err); return finish(); }
  const srv = await serve();
  const R = {};
  try {
    for (const [w, h] of SIZES) {
      if (RUN_DB) await dashboardFlows(L.browser, srv, w, h, R);
      if (RUN_LS) await lessonsFlows(L.browser, srv, w, h, R);
    }
  } catch (e) { check("the flows ran to the end", false, (e && e.stack) || e); }
  await L.browser.close().catch(() => {});
  srv.close();

  for (const w of (RUN_DB ? SIZES.map(x => x[0]) : [])) {
    const r = R["d" + w] || {};
    console.log("\n== C. dashboard.html at " + w + " ==");
    const pl = r.place || {};
    check("C1." + w + " the card sits directly above Business Profile, at its width, nothing wider than the screen", pl.next === "businessProfileSection" && pl.hidden === false && pl.left === pl.pLeft && pl.width === pl.pWidth &&
      pl.gap > 0 && pl.gap <= 48 && pl.docW <= pl.vw, J(pl));
    const c = r.c44 || {};
    check("C2." + w + " 44 percent: the ring, the words and the count", c.head === "ACTIVATE BIZFORCE" && c.cnt === "4 of 9 steps" && c.pct === "44%" && c.line === "Your business is 44% connected" &&
      c.sub === "Finish setup so Termaximus and all 18 agents can work your business and start making money.", J(c));
    check("C3." + w + " NEXT STEP is the first step not done, with its words, Do it now and Ask Termaximus", c.nextK === "NEXT STEP" && c.nextB === "Connect your store" &&
      c.nextSub === "Shopify, Etsy, Amazon or your own site, so agents can see products and orders." && J(c.btns) === J(["Do it now", "Ask Termaximus"]), J(c));
    check("C4." + w + " the steps start hidden behind All steps; the dots: done, current, upcoming", c.toggle === "All steps" && c.stepsShown === "none" &&
      J(c.dots) === J(["done", "cur", "up", "up", "up", "done", "done", "done", "up"]), J([c.toggle, c.stepsShown, c.dots]));
    check("C5." + w + " All steps opens the list (Hide steps), Hide steps closes it", !!r.open && r.open.stepsShown === "block" && r.open.toggle === "Hide steps" && !!r.closed && r.closed.stepsShown === "none" && r.closed.toggle === "All steps", J([r.open && r.open.toggle, r.closed && r.closed.toggle]));
    const lk = r.look || {};
    check("C6." + w + " the mock-up's sizes: 24 px corners, 16 px padding, an 86 px ring, 40 px buttons (44 on a phone, the app's tap rule), the 10 px NEXT STEP label", lk.radius === "24px" && lk.pad === "16px" && J(lk.ring) === J(["86px", "86px"]) &&
      J(lk.gbtn) === J([BTN_H(w), "20px", "13px", "800"]) && J(lk.obtn) === J([BTN_H(w), "rgb(185, 174, 255)"]) && J(lk.k) === J(["10px", "1.4px", "rgb(34, 211, 238)"]) && lk.tStyle === "14px", J(lk));
    check("C7." + w + " Do it now opens the step's real page (next step and a step in the list)", r.goNext === "/store-agent.html#storeConnect" && r.goList === "/agents/social.html", J([r.goNext, r.goList]));
    check("C8." + w + " Ask Termaximus opens Termaximus with \"Walk me through: <step>\" in the box", r.ask === "/oracle.html?ask=" + encodeURIComponent("Walk me through: Connect your store"), J(r.ask));
    check("C9." + w + " a return to the page reads the steps again", r.reread >= 1, J(r.reread));
    check("C10." + w + " eight of nine: \"One step left\", and NEXT STEP is Switch on all 18 agents", !!r.c89 && r.c89.pct === "89%" && r.c89.sub === "One step left: switch on all 18 agents." && r.c89.nextB === "Switch on all 18 agents" &&
      r.c89.nextSub === "Sales, SEO, Content, Leads and the rest start working.", J(r.c89));
    const on = r.on || {};
    check("C11." + w + " step 9's Do it now posts agents-on (no page opened), reads again, the burst plays, then BIZFORCE ACTIVE with LIVE", J(on.writes) === J(["POST /api/activation/agents-on"]) && J(on.navs) === "[]" && on.burst === true &&
      !!on.active && on.active.head === "BIZFORCE ACTIVE" && on.active.live === true && on.seen === J([ME.id]), J(on));
    check("C12." + w + " the active card: 18 lit agent dots, 18 in the core, the three stats, NEXT BEST MOVE, five green chips, no alert, View agent activity",
      !!on.active && on.active.litDots === 18 && on.active.allDots === 18 && on.active.core === "18" && J(on.active.stats) === J(["47", "12", "$1,240"]) && on.active.nextK === "TERMAXIMUS: NEXT BEST MOVE" &&
      on.active.nextB === "Post the new mug video at 6 PM" && J(on.active.btns) === J(["Do it", "Why?"]) && J(on.active.chips) === J(["ck:Store", "ck:Socials", "ck:Payments", "ck:Email", "ck:18 agents"]) &&
      on.active.alert === null && on.active.activity === "View agent activity", J(on.active));
    check("C13." + w + " the burst plays once per member: seen, the card opens straight to BIZFORCE ACTIVE", !!r.again && r.again.burst === false && r.again.head === "BIZFORCE ACTIVE", J(r.again));
    const b = r.broken || {};
    check("C14." + w + " unknown is grey (never green), bad is red, a dash for an unknown stat", J(b.chips) === J(["ck:Store", "ck bad:Socials", "ck unk:Payments", "ck unk:Email", "ck:18 agents"]) &&
      J(b.stats) === J(["47", "-", "-"]) && !!r.chipLook && r.chipLook[2] !== r.chipLook[0] && r.chipLook[3] === r.chipLook[2] && r.chipLook[1] !== r.chipLook[0], J([b.chips, b.stats, r.chipLook]));
    check("C15." + w + " a broken connection shows the red alert with Fix it with Termaximus", b.alert === "Bluesky disconnected. Lead Radar replies and your posts on Bluesky. Fix it with Termaximus", J(b.alert));
    check("C16." + w + " the server's text is shown as text, never run", r.xss === false && /^<img src=x/.test(b.nextB || ""), J([r.xss, b.nextB]));
    check("C17." + w + " Fix it, a chip, Do it, Why? and View agent activity each open their place", r.fix === "/oracle.html?ask=" + encodeURIComponent("Walk me through fixing my Bluesky connection.") &&
      r.chip === "/lessons.html?view=connections" && r.doit === "/oracle.html?ask=" + encodeURIComponent("Take me through your next best move: Post the new mug video at 6 PM") &&
      r.why === "/oracle.html?ask=" + encodeURIComponent("Why is this my next best move: Post the new mug video at 6 PM?") && r.activity === "/analytics-dashboard.html", J([r.fix, r.chip, r.doit, r.why, r.activity]));
    check("C18." + w + " paused at 100 percent: BIZFORCE ACTIVE without the LIVE pill", !!r.paused && r.paused.head === "BIZFORCE ACTIVE" && r.paused.live === false, J(r.paused));
    check("C19." + w + " a 402 on step 9 says the subscription is needed", r.n402 === "Switching on the agents needs the All Access subscription. Start it on Billing.", J(r.n402));
    check("C20." + w + " a failed read says so in the card", !!r.fail && r.fail[0] === false && r.fail[1] === "Your setup progress could not be loaded just now. Reload the page to try again.", J(r.fail));
    check("N1." + w + " dashboard.html: nothing covers the page after the flows and the burst", !!r.trap && r.trap.free && !!r.atrap && r.atrap.free, J([r.trap, r.atrap]));
    const mine = ourErrors(r.errors || [], DB, DB_LINES);
    check("N2." + w + " dashboard.html: no page error from the Activate card", mine.length === 0, J(mine));
  }
  for (const w of (RUN_LS ? SIZES.map(x => x[0]) : [])) {
    const r = R["l" + w] || {};
    console.log("\n== U. lessons.html at " + w + " ==");
    check("U1." + w + " a measured goal opens nothing", !!r.measured && r.measured.open === false, J(r.measured));
    check("U2." + w + " a manual goal opens Update progress: one field, Progress so far, today's number, focus in it", !!r.opened && r.opened.open && r.opened.title === "Update progress" && r.opened.label === "Progress so far" &&
      r.opened.prog && !r.opened.goal && !r.opened.free && r.opened.value === "22" && r.opened.act === "pIn", J(r.opened));
    check("U3." + w + " Escape, the X and a tap outside each close it", !!r.esc && !r.esc.open && !!r.x && !r.x.open && !!r.out && !r.out.open, J([r.esc, r.x, r.out]));
    check("U4." + w + " below 0 is refused in the sheet, nothing sent", !!r.neg && r.neg.open && r.neg.note === "Type a number of 0 or more." && r.neg.writes === 0, J(r.neg));
    check("U5." + w + " Save sends manual_progress for that goal and closes the sheet", !!r.save && !r.save.open && J(r.save.writes) === J(["PUT /api/goals/5b000000-0000-4000-8000-000000000302 {\"manual_progress\":30}"]), J(r.save));
    const line = "On iPhone, add BizForce to your Home Screen first: Share, then Add to Home Screen.";
    check("U6." + w + " an iPhone without BizForce on the Home Screen: the one line, no switch", !!r.iphone && r.iphone.line === line && r.iphone.sw === false, J(r.iphone));
    check("U7." + w + " the iPhone app from the Home Screen, and a computer: the switch, no line", !!r.iphoneHome && r.iphoneHome.sw === true && r.iphoneHome.line !== line && !!r.computer && r.computer.sw === true && r.computer.line === "Brief and alerts on your phone's lock screen.", J([r.iphoneHome, r.computer]));
    check("U8." + w + " a denied permission turns Phone notifications back off with a short note, nothing saved", !!r.denied && r.denied.on === "false" && /^Notifications are blocked/.test(r.denied.note) && r.denied.writes === 0, J(r.denied));
    check("N3." + w + " lessons.html: nothing covers the page after Update progress", !!r.trap && r.trap.free, J(r.trap));
    check("N4." + w + " lessons.html: no page error", (r.errors || []).length === 0, J(r.errors));
  }
  console.log("    note  requests to other hosts refused: " + OTHER_HOSTS);
  console.log("    note  taps tried twice: " + (RETRIES.length ? RETRIES.join("; ") : "none"));
  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
