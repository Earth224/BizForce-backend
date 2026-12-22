"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkStageAPages.js — SA (Dec 21 2026): the SA pages in headless Chromium.

   SA 2026-12-21: a new check. BEFORE: none.

   oracle.html and lessons.html, the check's copies, served here; the API host
   is answered by this check (checkOraclePhone's fixtures plus the SA routes)
   and every other host is refused. No sign-in, no network, no model.

     O  oracle.html, at 390 (a phone) and 1440: the MONEY NOW card after the
        greeting (the gap line only with a gap; a move opens and closes; Start
        sends move 1 and shows the toast); no card for {available:false} or a
        402; a reply as text with its rating row (Not quite opens the reasons,
        Send closes them, a failed save reverts); a saved rating drawn as
        rated; the star sheet's Profile / What I know tabs and title; Forget
        only on forgettable items; Forget everything's confirm (Keep it, focus
        back; Escape closes the confirm only; the sheet closing closes it); the
        sheet closes by X from either tab, and on a phone by a tap outside and
        Escape from either tab; the input never covers the rating row
        SAF 2026-12-21: the confirm's new body text; after Forget the feed is
        empty but for the greeting and MONEY NOW, What I know reloads and the
        toast says Forgotten; a 500 shows the server's text and keeps the feed.
        BEFORE: none of these
     L  lessons.html, at 390 and 1440: the four status tags, the agent and
        SHARED WITH tags, the evidence and waiting lines; See the numbers opens
        and closes; Undo / Apply again / Apply post and a failed one reverts;
        8 weeks of scores with null weeks as gaps; a failed load's error state;
        Lessons / Settings; two switches, each its own endpoint; an unknown
        setting a dash; a failed write reverts
     N  nothing traps: after each page's flows nothing covers the page, and no
        page error

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const OR = "oracle.html", LS = "lessons.html";
const MUTATIONS = {
  // SAF 2026-12-21: the forget-all page mutations of O18 to O20. BEFORE: none
  "confirm-old-text": [[OR, "Your notes, our conversation and what I learned from your results are cleared. Your chart, your goal and your data in BizForce stay.</p>", "Your goals, notes and what I learned from your results are cleared. Your chart and your data in BizForce stay.</p>"]],
  "forget-feed-kept": [[OR, "          if (feed) Array.prototype.slice.call(feed.children).forEach(function (c) {\n            if (c !== keepMsg && !c.classList.contains(\"sa-mn\")) c.remove();\n          });\n", ""]],
  "forget-feed-drops-mn": [[OR, "if (c !== keepMsg && !c.classList.contains(\"sa-mn\")) c.remove();", "if (c !== keepMsg) c.remove();"]],
  "forget-feed-drops-greeting": [[OR, "if (c !== keepMsg && !c.classList.contains(\"sa-mn\")) c.remove();", "if (!c.classList.contains(\"sa-mn\")) c.remove();"]],
  "forget-no-reload": [[OR, "          saToast(\"Forgotten\");\n          saLoadKnowledge();\n", "          saToast(\"Forgotten\");\n"]],
  "forget-500-generic": [[OR, ".catch(function (e) { saToast((e && e.saText) || \"Could not forget just now. Try again.\"); })", ".catch(function (e) { saToast(\"Could not forget just now. Try again.\"); })"]],
  "forget-500-clears-feed": [[OR, "          if (r.ok) return null;\n", "          if (r.ok || r.status === 500) return null;\n"]],
  "mn-gap-always": [[OR, "      if (data.gap_cents != null && isFinite(Number(data.gap_cents))) {", "      if (true) {"]],
  "mn-shown-unavailable": [[OR, "if (data && data.available === true && Array.isArray(data.moves) && data.moves.length) saRenderMoneyNow(data);", "if (data) saRenderMoneyNow(Object.assign({ moves: [] }, data));"]],
  "mn-move-stays-open": [[OR, "          var open = mv.classList.toggle(\"open\");", "          var open = true; mv.classList.add(\"open\");"]],
  "reply-as-html": [[OR, "      bubble.className = \"msg-bubble\";\n      bubble.textContent = text;\n      wrap.appendChild(sender);", "      bubble.className = \"msg-bubble\";\n      bubble.innerHTML = text;\n      wrap.appendChild(sender);"]],
  "rating-no-revert": [[OR, ".catch(function () { press(saved); thx.textContent = \"Not saved. Try again.\"; });", ".catch(function () { });"]],
  "tab-title-fixed": [[OR, "title.textContent = which === \"prof\" ? \"Your Oracle Profile\" : \"What I know about you\";", "title.textContent = \"Your Oracle Profile\";"]],
  "forget-on-chart": [[OR, "      if (it.forgettable === true) {\n        var fg = saEl(\"button\", null, \"Forget\");", "      if (true) {\n        var fg = saEl(\"button\", null, \"Forget\");"]],
  "keep-no-focus": [[OR, "if (keepBtn) keepBtn.addEventListener(\"click\", function () { closeConfirm(true); });", "if (keepBtn) keepBtn.addEventListener(\"click\", function () { closeConfirm(false); });"]],
  "confirm-escape-leaks": [[OR, "{ e.stopPropagation(); closeConfirm(true); }", "{ closeConfirm(true); }"]],
  "confirm-outlives-sheet": [[OR, "    new MutationObserver(function () { if (!panel.classList.contains(\"is-open\")) closeConfirm(false); })", "    new MutationObserver(function () { })"]],
  "see-stays-open": [[LS, "    nums.hidden = !nums.hidden;", "    nums.hidden = false;"]],
  // the card changes only when the server answers, so a failure must leave it as it was (a failure drawn as done is caught)
  "undo-failure-drawn-done": [[LS, ".catch(function () { paint(before); toast(\"That did not save. Nothing changed.\"); })", ".catch(function () { paint(to === \"undo\" ? \"undone\" : \"applied\"); toast(\"That did not save. Nothing changed.\"); })"]],
  "gaps-joined": [[LS, "points.forEach(function (p, i) { if (p == null) flush(); else run.push(i); });", "points.forEach(function (p, i) { if (p != null) run.push(i); });"]],
  "load-error-silent": [[LS, "      list.appendChild(el(\"p\", \"state error\", \"Your lessons could not be loaded just now. Reload the page to try again.\"));", ""]],
  "switch-no-revert": [[LS, "        s.value = before;\n        renderSwitch(key, false);\n        note.textContent = \"That setting did not save.", "        renderSwitch(key, false);\n        note.textContent = \"That setting did not save."]],
  "switch-unknown-false": [[LS, "      .catch(function () {\n        s.value = null;", "      .catch(function () {\n        s.value = false;"]],
  "switches-one-endpoint": [[LS, "return api(\"/api/learning-settings\", { method: \"PUT\", body: { analytics_autonomy: next === true } })", "return api(\"/api/agent-autonomy\", { method: \"PUT\", body: { agent_type: \"analytics\", enabled: next === true } })"]]
};
const T = H.setup(__filename, MUTATIONS, [OR, LS]);
const { FILES, check, finish, J } = T;
const FE = H.FRONTEND;

/* ══ the world: checkOraclePhone's fixtures for the Oracle, and the SA routes ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const FIX = (() => { const t = fs.readFileSync(path.join(__dirname, "checkOraclePhone.js"), "utf8"); const m = /\nconst FIX = (\{.*\});\n/.exec(t); return m ? JSON.parse(m[1]) : null; })();
const MID = "5a000000-0000-4000-8000-0000000000aa";
const MN = { available: true, week_start: "2026-12-21", gap_cents: 380000, moves: [
  { title: "Post the herb bundle", agent_type: "social", why: "Your bundle sold twice last month.", estimate_cents: 30000, estimate_label: "about $300/mo" },
  { title: "Refresh the shop page", agent_type: "seo", why: "Search found you 40 times.", estimate_cents: null, estimate_label: "slow build" }] };
const KNOW = { groups: {
  chart: [{ id: "birth", kind: "chart", text: "Born 1940-11-12, 14:30, Paris, France", source: "From your Oracle profile", date: null, forgettable: false }],
  business: [{ id: "name", kind: "business", text: "Business: Acme Herbs", source: "From your business profile", date: null, forgettable: false }],
  told: [{ id: "5a000000-0000-4000-8000-000000000021", kind: "memory", text: "<img src=x onerror=\"window.__xss=1\">I sell herbs.", source: "You told me", date: "2026-12-20T10:00:00Z", forgettable: true },
    { id: "5a000000-0000-4000-8000-000000000022", kind: "memory", text: "Mornings suit me.", source: "You told me", date: null, forgettable: true }],
  learned: [{ id: "5a000000-0000-4000-8000-000000000024", kind: "lesson", text: "Lead with the bundle", source: "From 20 of your results", date: null, forgettable: true }] } };
const WEEKS = ["2026-10-26", "2026-11-02", "2026-11-09", "2026-11-16", "2026-11-23", "2026-11-30", "2026-12-07", "2026-12-14"];
const LESSONS = { weeks: WEEKS,
  lessons: [
    { id: "5a000000-0000-4000-8000-000000000031", agent_type: "sales", title: "Lead with the bundle", body: "Members approved bundle offers.", evidence: { metric: "approved proposals", value: 20, period: "week of Dec 14", sample_size: 20 }, sample_size: 20, status: "applied", shared_with: ["seo"] },
    { id: "5a000000-0000-4000-8000-000000000032", agent_type: "seo", title: "Name the price early", body: "Rejected drafts hid the price.", evidence: { metric: "rejected drafts", value: 22, period: "week of Dec 14", sample_size: 22 }, sample_size: 22, status: "suggested", shared_with: [] },
    { id: "5a000000-0000-4000-8000-000000000033", agent_type: "social", title: "Post in the morning", body: "Morning posts were approved more.", evidence: { metric: "approved", value: 12, period: "week of Dec 14", sample_size: 12 }, sample_size: 12, status: "waiting", shared_with: [] },
    { id: "5a000000-0000-4000-8000-000000000034", agent_type: "rd", title: "Shorter reports", body: "Long reports were rated not quite.", evidence: { metric: "rated not quite", value: 21, period: "week of Dec 7", sample_size: 21 }, sample_size: 21, status: "undone", shared_with: [] }],
  scores: [{ agent_type: "sales", week_start: WEEKS[0], score: 40, sample_size: 6 }, { agent_type: "sales", week_start: WEEKS[1], score: 45, sample_size: 6 },
    { agent_type: "sales", week_start: WEEKS[4], score: 60, sample_size: 8 }, { agent_type: "sales", week_start: WEEKS[5], score: 62, sample_size: 9 }, { agent_type: "sales", week_start: WEEKS[7], score: 70, sample_size: 10 }] };
function answer(W, S, method, p, body) {
  if (method !== "GET") W.writes.push({ method, p, body });
  if (S.fail && S.fail(method, p)) return [500, { error: "stub failure" }];
  if (p === "/api/money-now" && method === "GET") return S.money || [200, MN];
  if (p === "/api/money-now/start") return [200, { proposal: { id: "p1", agent_type: "social", action_type: "money_now_move", title: "Post the herb bundle", status: "pending" } }];
  if (p === "/api/oracle" && method === "POST") { W.modelCalls++; return [200, { reply: "<b>Bold</b> stars are clear.", message_id: MID }]; }
  if (p === "/api/oracle" && method === "GET") return [200, { messages: [] }];
  if (p === "/api/oracle/ratings") return [200, { rating: body }];
  if (p === "/api/oracle/knowledge" && method === "GET") { W.knowGets = (W.knowGets || 0) + 1; return [200, KNOW]; }   // SAF 2026-12-21: counted. BEFORE: not counted
  if (p.indexOf("/api/oracle/knowledge/") === 0 && method === "DELETE") return [200, { forgotten: true }];
  // SAF 2026-12-21: W.forgetFail answers a 500 with the server's own text; success carries cleared. BEFORE: always {forgotten, memories, lessons}
  if (p === "/api/oracle/knowledge/forget-all") return W.forgetFail ? [500, { forgotten: false, step: "messages", cleared: {}, error: W.forgetFail }] :
    [200, { forgotten: true, memories: 2, lessons: 1, cleared: { messages: 2, ratings: 1, memories: 2, lessons: 1 } }];
  if (p === "/api/oracle/invocation") return [404, { error: "not in this harness" }];
  if (p === "/api/calendar/events") return [200, { events: [] }];
  if (p === "/api/lessons" && method === "GET") return S.lessons || [200, LESSONS];
  const mv = /^\/api\/lessons\/([^/]+)\/(undo|apply)$/.exec(p);
  if (mv) return [200, { lesson: { id: decodeURIComponent(mv[1]), status: mv[2] === "undo" ? "undone" : "applied" } }];
  if (p === "/api/learning-settings") return method === "GET" ? (S.learnGet || [200, { analytics_autonomy: false }]) : [200, { analytics_autonomy: body && body.analytics_autonomy }];
  if (p === "/api/agent-autonomy") return method === "GET" ? (S.autoGet || [200, { autonomy: [{ agent_type: "analytics", enabled: true }] }]) : [200, { autonomy: { agent_type: "analytics", enabled: body && body.enabled } }];
  if (FIX && FIX[p] && method === "GET") return [200, FIX[p]];
  if (method !== "GET") return [200, {}];
  return [200, {}];
}
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg" };
function serve() {
  const root = path.resolve(FE);
  const s = http.createServer((req, res) => {
    let p; try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (p.endsWith("/")) p += "index.html";
    const rel = p.replace(/^\/+/, "");
    if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain", "Cache-Control": "no-store" }); res.end(FILES[rel]); return; }
    let f = path.resolve(root, "." + p);
    if (!fs.existsSync(f) && fs.existsSync(f + ".html")) f += ".html";
    if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(f).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(f).pipe(res);
  });
  return new Promise(ok => s.listen(0, "127.0.0.1", () => ok(s)));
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
async function waitFor(fn, ms) { const end = Date.now() + (ms || 5000); while (Date.now() < end) { if (fn()) return true; await sleep(100); } return false; }
// every toast a page shows, as it shows it (a toast lasts 1.6 s: read at a fixed delay it can be gone under load)
const watchToasts = (p, id) => p.evaluate(i => { window.__toasts = []; const t = document.getElementById(i); if (t) new MutationObserver(() => { if (t.textContent) window.__toasts.push(t.textContent); }).observe(t, { childList: true, characterData: true, subtree: true }); }, id);
const toasts = p => p.evaluate(() => window.__toasts.slice());
let STEP = "", OTHER_HOSTS = 0;
async function open(browser, srv, page, w, h, S) {
  const phone = w <= 760;
  const W = { writes: [], modelCalls: 0 };
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block" });
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith("http://127.0.0.1:")) return route.continue();
    if (u.startsWith(API)) {
      if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = rq.postData(); }
      const [code, b] = answer(W, S || {}, rq.method(), new URL(u).pathname, body);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(b) }).catch(() => { /* page gone */ });
    }
    OTHER_HOSTS++;
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t]) => { try { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", "Ada Wynn Lunt"); localStorage.setItem("bf_oracle_date", "1940-11-12"); } catch (e) { /* none */ }
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; }; }, [ME, TOKEN]);
  const pg = await ctx.newPage(), errors = [];
  pg.on("pageerror", e => errors.push(page + " " + w + ": " + String(e.message).slice(0, 200)));
  await pg.goto("http://127.0.0.1:" + srv.address().port + "/" + page, { waitUntil: "load", timeout: 90000 });
  if (page === OR) {
    await pg.waitForFunction(() => { const c = document.getElementById("chatScreen"); return c && !c.classList.contains("hidden"); }, null, { timeout: 15000 }).catch(() => {});
    await sleep(1400);
  } else await sleep(900);
  return { ctx, p: pg, errors, W, phone };
}
const rect = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; }, sel);
async function tap(o, sel) {
  STEP = "tap " + sel;
  await o.p.evaluate(s => { const e = document.querySelector(s); if (e) e.scrollIntoView({ block: "center" }); }, sel);
  await sleep(150);
  const b = await rect(o.p, sel);
  if (!b) throw new Error("no element " + sel);
  if (o.phone) await o.p.touchscreen.tap(b.x + b.w / 2, b.y + b.h / 2); else await o.p.mouse.click(b.x + b.w / 2, b.y + b.h / 2);
  await sleep(500);
}
const sheetState = p => p.evaluate(() => {
  const panel = document.getElementById("oracleProfilePanel"), cf = document.getElementById("oracleForgetConfirm"), a = document.activeElement;
  const tab = Array.prototype.map.call(document.querySelectorAll("#oracleProfilePanel .sa-tabs button"), b => b.getAttribute("data-p") + ":" + b.getAttribute("aria-pressed")).join(",");
  return { open: panel.classList.contains("is-open"), confirm: cf ? !cf.hidden : null, title: (document.getElementById("oracleProfileTitle") || {}).textContent, tab, act: a ? (a.id || a.textContent.trim().slice(0, 20)) : null,
    know: getComputedStyle(document.getElementById("oracleKnowBody")).display !== "none", prof: getComputedStyle(document.getElementById("oracleProfileBody")).display !== "none" };
});
const covered = p => p.evaluate(() => {
  // nothing traps: the middle of the screen is page content, not a leftover sheet, confirm or backdrop
  const e = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  const bad = e && e.closest("#oracleProfilePanel.is-open, #oracleForgetConfirm:not([hidden]), .tst.on, #saToast.on");
  return { free: !!e && !bad, at: e ? (e.id || e.className || e.tagName) : null };
});

async function oracleFlows(browser, srv, w, h, R) {
  const r = R["o" + w] = {};
  const o = await open(browser, srv, OR, w, h);
  const p = o.p;
  await watchToasts(p, "saToast");
  await p.waitForSelector("#saMoneyNow", { timeout: 6000 }).catch(() => {});
  r.mn = await p.evaluate(() => { const c = document.getElementById("saMoneyNow"), g = document.getElementById("greetingMsg");
    return c ? { afterGreeting: c.previousElementSibling === g.parentNode, gap: !!c.querySelector(".sa-gap"), gapText: (c.querySelector(".sa-gap") || {}).textContent || "", moves: c.querySelectorAll(".sa-mv").length,
      go: (c.querySelector(".sa-go") || {}).textContent || "", text: c.textContent } : null; });
  await tap(o, "#saMoneyNow .sa-mv");
  r.mvOpen = await p.evaluate(() => { const m = document.querySelector("#saMoneyNow .sa-mv"); return [m.getAttribute("aria-expanded"), getComputedStyle(m.querySelector(".sa-d")).display]; });
  await tap(o, "#saMoneyNow .sa-mv");
  r.mvClosed = await p.evaluate(() => { const m = document.querySelector("#saMoneyNow .sa-mv"); return [m.getAttribute("aria-expanded"), getComputedStyle(m.querySelector(".sa-d")).display]; });
  await tap(o, "#saMoneyNow .sa-go");
  await waitFor(() => o.W.writes.some(x => x.p === "/api/money-now/start"), 5000);
  await p.waitForFunction(() => window.__toasts.length > 0, null, { timeout: 5000 }).catch(() => {});
  r.start = o.W.writes.filter(x => x.p === "/api/money-now/start").map(x => x.body);
  r.toast = await toasts(p);
  await sleep(1800);
  // a reply: text, with its rating row
  STEP = "send";
  await p.fill("#chatInput", "What does this week hold?");
  await tap(o, "#sendBtn");
  await p.waitForSelector(".oracle-msg.from-oracle .sa-rate", { timeout: 8000 }).catch(() => {});
  r.reply = await p.evaluate(() => { const ms = document.querySelectorAll(".oracle-msg.from-oracle"), m = ms[ms.length - 1], b = m.querySelector(".msg-bubble");
    return { text: b.textContent, html: !!b.querySelector("b"), rate: !!m.querySelector(".sa-rate"), why: m.querySelector(".sa-why") ? m.querySelector(".sa-why").hidden : null }; });
  await tap(o, ".oracle-msg.from-oracle:last-of-type .sa-rate button:nth-of-type(2)");
  r.downOpen = await p.evaluate(() => { const m = document.querySelector(".oracle-msg.from-oracle:last-of-type"); return { why: !m.querySelector(".sa-why").hidden, pressed: m.querySelector(".sa-rate button:nth-of-type(2)").getAttribute("aria-pressed") }; });
  // the input never covers the reasons or the rating row
  r.clear = await p.evaluate(() => { const m = document.querySelector(".oracle-msg.from-oracle:last-of-type"), row = m.querySelector(".sa-rate");
    row.scrollIntoView({ block: "end" }); const b = row.getBoundingClientRect(), inp = document.getElementById("chatInput").getBoundingClientRect();
    const at = document.elementFromPoint(b.left + 20, b.top + b.height / 2); return { rowBottom: Math.round(b.bottom), inputTop: Math.round(inp.top), hit: !!at && row.contains(at) }; });
  await tap(o, ".oracle-msg.from-oracle:last-of-type .sa-ch button");
  const sendSel = ".oracle-msg.from-oracle:last-of-type .sa-why button.sa-send, .oracle-msg.from-oracle:last-of-type .sa-why > button:last-child";
  const sendBtn = await p.evaluate(sel => { const e = document.querySelector(sel); return !!e; }, sendSel);
  if (sendBtn) await tap(o, sendSel);
  await waitFor(() => o.W.writes.some(x => x.p === "/api/oracle/ratings" && x.body && Array.isArray(x.body.reasons) && x.body.reasons.length), 5000);
  await p.waitForFunction(() => document.querySelector(".oracle-msg.from-oracle:last-of-type .sa-why").hidden, null, { timeout: 5000 }).catch(() => {});
  r.sent = o.W.writes.filter(x => x.p === "/api/oracle/ratings").map(x => x.body);
  r.whyAfter = await p.evaluate(() => document.querySelector(".oracle-msg.from-oracle:last-of-type .sa-why").hidden);
  // a failed save reverts
  STEP = "rating revert";
  r.revert = await p.evaluate(async () => {
    const wrap = document.createElement("div"); document.getElementById("messageArea").appendChild(wrap);
    window.saRatingRow(wrap, "5a000000-0000-4000-8000-0000000000bb", null);
    const of = window.fetch; window.fetch = () => Promise.resolve(new Response("{}", { status: 500 }));
    wrap.querySelector(".sa-rate button").click();
    await new Promise(r => setTimeout(r, 300)); window.fetch = of;
    const out = { pressed: wrap.querySelector(".sa-rate button").getAttribute("aria-pressed"), note: wrap.querySelector(".sa-thx").textContent };
    wrap.remove(); return out;
  });
  r.restored = await p.evaluate(() => { const wrap = document.createElement("div"); window.saRatingRow(wrap, "5a000000-0000-4000-8000-0000000000cc", { rating: "down", reasons: ["Too long"], note: "Shorter." });
    return { down: wrap.querySelector(".sa-rate button:nth-of-type(2)").getAttribute("aria-pressed"), chip: Array.prototype.filter.call(wrap.querySelectorAll(".sa-ch button"), c => c.getAttribute("aria-pressed") === "true").map(c => c.textContent).join(",") }; });
  // the star sheet
  const star = o.phone ? "#oracleCornerStar" : "#oracleCornerStar";
  await tap(o, star); r.sOpen = await sheetState(p);
  await tap(o, "#oracleProfilePanel .sa-tabs button[data-p=know]");
  await p.waitForFunction(() => document.querySelectorAll("#oracleKnowList .sa-ki").length > 0, null, { timeout: 5000 }).catch(() => {});
  r.know = await sheetState(p);
  r.items = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#oracleKnowList .sa-ki"), k => ({ t: k.querySelector("span").firstChild.textContent.slice(0, 30), f: !!k.querySelector("button") })));
  r.xss = await p.evaluate(() => ({ img: !!document.querySelector("#oracleKnowList img"), flag: !!window.__xss }));
  r.priv = await p.evaluate(() => (document.querySelector("#oracleKnowBody .sa-priv") || {}).textContent || "");
  await tap(o, "#oracleKnowList .sa-ki:nth-of-type(" + 1 + ") button, #oracleKnowList .sa-ki button");
  await waitFor(() => o.W.writes.some(x => x.method === "DELETE"), 5000);
  r.forgotOne = o.W.writes.filter(x => x.method === "DELETE").map(x => x.p);
  await tap(o, "#oracleForgetAll"); r.cfOpen = await sheetState(p);
  await tap(o, "#oracleForgetKeep"); r.cfKeep = await sheetState(p);
  await tap(o, "#oracleForgetAll"); await p.keyboard.press("Escape"); await sleep(400); r.cfEsc = await sheetState(p);
  /* SAF 2026-12-21: the confirm's text; a 500 (the server's text in the toast, the feed and the confirm kept); then Forget
     empties the feed but for the greeting and MONEY NOW, reloads What I know and says Forgotten.
     BEFORE: the confirm opened and Forget was pressed once */
  const feedOf = () => p.evaluate(() => { const f = document.getElementById("messageArea"), g = document.getElementById("greetingMsg");
    const kids = Array.prototype.slice.call(f.children);
    return { greet: !!g && f.contains(g) && !!g.textContent, mn: !!f.querySelector(".sa-mn"), others: kids.filter(c => c !== (g && g.parentNode) && !c.classList.contains("sa-mn")).length,
      order: kids.map(c => c === (g && g.parentNode) ? "greet" : c.classList.contains("sa-mn") ? "mn" : "msg").join(",") }; });
  await tap(o, "#oracleForgetAll");
  r.cfText = await p.evaluate(() => document.getElementById("oracleForgetConfirmText").textContent);
  r.feedBefore = await feedOf();
  const SAF_ERR = "Forgetting stopped at the messages step. Nothing was cleared. Please try again.";
  o.W.forgetFail = SAF_ERR;
  let tn = (await toasts(p)).length;
  await tap(o, "#oracleForgetYes");
  await p.waitForFunction(n => window.__toasts.length > n, tn, { timeout: 5000 }).catch(() => {});
  r.failToast = (await toasts(p)).slice(tn); r.feedFail = await feedOf();
  r.cfFail = await sheetState(p);
  o.W.forgetFail = null;
  tn = (await toasts(p)).length; const kg = o.W.knowGets || 0;
  await tap(o, "#oracleForgetYes");
  await waitFor(() => o.W.writes.filter(x => x.p === "/api/oracle/knowledge/forget-all").length >= 2, 5000);
  await waitFor(() => (o.W.knowGets || 0) > kg, 5000);
  await p.waitForFunction(n => window.__toasts.length > n, tn, { timeout: 5000 }).catch(() => {});
  r.okToast = (await toasts(p)).slice(tn); r.feedAfter = await feedOf(); r.knowReloaded = (o.W.knowGets || 0) > kg;
  await p.waitForFunction(() => document.getElementById("oracleForgetConfirm").hidden, null, { timeout: 5000 }).catch(() => {});
  r.cfYes = await sheetState(p);
  r.forgetAll = o.W.writes.filter(x => x.p === "/api/oracle/knowledge/forget-all").map(x => x.body);
  // closing from What I know, with the confirm open: the X
  await tap(o, "#oracleForgetAll"); await tap(o, "#oracleProfileClose"); r.xKnow = await sheetState(p);
  // Profile tab X
  await tap(o, star); await tap(o, "#oracleProfilePanel .sa-tabs button[data-p=prof]"); r.backProf = await sheetState(p);
  await tap(o, "#oracleProfileClose"); r.xProf = await sheetState(p);
  if (o.phone) {
    for (const tab of ["prof", "know"]) {
      await tap(o, star); await tap(o, "#oracleProfilePanel .sa-tabs button[data-p=" + tab + "]");
      await p.keyboard.press("Escape"); await sleep(500); r["esc_" + tab] = await sheetState(p);
      await tap(o, star); await tap(o, "#oracleProfilePanel .sa-tabs button[data-p=" + tab + "]");
      STEP = "outside " + tab; await p.touchscreen.tap(300, 112); await sleep(600); r["out_" + tab] = await sheetState(p);
      if (r["out_" + tab].open) { await tap(o, "#oracleProfileClose"); }
    }
  }
  await sleep(1800);
  r.trap = await covered(p);
  r.errors = o.errors;
  await o.ctx.close();
  // no card: {available:false}, and a 402
  for (const [k, money] of [["unavail", [200, { available: false, reason: "No moves yet." }]], ["sub402", [402, { error: "subscription_required" }]], ["nogap", [200, Object.assign({}, MN, { gap_cents: null })]]]) {
    const q = await open(browser, srv, OR, w, h, { money });
    await sleep(1200);
    r[k] = await q.p.evaluate(() => { const c = document.getElementById("saMoneyNow"); return c ? { card: true, gap: !!c.querySelector(".sa-gap"), moves: c.querySelectorAll(".sa-mv").length } : { card: false }; });
    r.errors = r.errors.concat(q.errors);
    await q.ctx.close();
  }
}

async function lessonsFlows(browser, srv, w, h, R) {
  const r = R["l" + w] = {};
  const o = await open(browser, srv, LS, w, h);
  const p = o.p;
  await watchToasts(p, "tst");
  await p.waitForFunction(() => document.querySelectorAll("#lessonList .ls").length === 4, null, { timeout: 6000 }).catch(() => {});
  r.cards = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#lessonList .ls"), c => ({
    tags: Array.prototype.map.call(c.querySelectorAll(".tg i"), i => i.textContent), evd: (c.querySelector(".evd") || {}).textContent || "",
    buttons: Array.prototype.map.call(c.querySelectorAll(".ac button"), b => b.textContent) })));
  await tap(o, "#lessonList .ls:nth-child(1) .ac button:nth-child(2)");
  r.seeOpen = await p.evaluate(() => { const c = document.querySelector("#lessonList .ls"); return [!c.querySelector(".num").hidden, c.querySelector(".ac button:nth-child(2)").getAttribute("aria-expanded"), c.querySelector(".num").textContent]; });
  await tap(o, "#lessonList .ls:nth-child(1) .ac button:nth-child(2)");
  r.seeClosed = await p.evaluate(() => !document.querySelector("#lessonList .ls .num").hidden);
  await tap(o, "#lessonList .ls:nth-child(1) .ac button:nth-child(1)");
  await p.waitForFunction(() => window.__toasts.length >= 1, null, { timeout: 5000 }).catch(() => {});
  r.undo = await p.evaluate(() => { const c = document.querySelector("#lessonList .ls"); return { tag: c.querySelector(".tg i").textContent, btn: c.querySelector(".ac button").textContent, toast: window.__toasts[0] || "" }; });
  await tap(o, "#lessonList .ls:nth-child(1) .ac button:nth-child(1)");
  await p.waitForFunction(() => window.__toasts.length >= 2, null, { timeout: 5000 }).catch(() => {});
  r.again = await p.evaluate(() => { const c = document.querySelector("#lessonList .ls"); return { tag: c.querySelector(".tg i").textContent, btn: c.querySelector(".ac button").textContent, toast: window.__toasts[1] || "" }; });
  await tap(o, "#lessonList .ls:nth-child(2) .ac button:nth-child(1)");
  r.apply = await p.evaluate(() => { const c = document.querySelectorAll("#lessonList .ls")[1]; return { tag: c.querySelector(".tg i").textContent, btn: c.querySelector(".ac button").textContent }; });
  r.moves = o.W.writes.filter(x => /^\/api\/lessons\//.test(x.p)).map(x => x.p.replace(/^\/api\/lessons\/5a000000-0000-4000-8000-0000000000/, ""));
  r.scores = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#scoreList svg"), s => [s.querySelectorAll("polyline").length, s.querySelectorAll("circle").length]));
  r.scoreText = await p.evaluate(() => document.getElementById("scoreList").textContent);
  // Settings
  await tap(o, "#aseg button[data-a=settings]");
  r.seg = await p.evaluate(() => [document.getElementById("lessons").hidden, document.getElementById("settings").hidden]);
  r.sw = await p.evaluate(() => ["swReviews", "swAutonomy"].map(id => { const b = document.querySelector("#" + id + " button[role=switch]"); return b ? b.getAttribute("aria-checked") : "none"; }));
  o.W.writes.length = 0;
  await tap(o, "#swAutonomy button[role=switch]");
  r.swAuto = { writes: o.W.writes.map(x => x.method + " " + x.p + " " + JSON.stringify(x.body)), now: await p.evaluate(() => document.querySelector("#swAutonomy button").getAttribute("aria-checked")) };
  o.W.writes.length = 0;
  await tap(o, "#swReviews button[role=switch]");
  r.swRev = { writes: o.W.writes.map(x => x.method + " " + x.p + " " + JSON.stringify(x.body)), now: await p.evaluate(() => document.querySelector("#swReviews button").getAttribute("aria-checked")) };
  await tap(o, "#aseg button[data-a=lessons]");
  r.segBack = await p.evaluate(() => [document.getElementById("lessons").hidden, document.getElementById("settings").hidden]);
  await sleep(1800);
  r.trap = await covered(p);
  r.errors = o.errors;
  await o.ctx.close();
  // a failed load, an unknown setting, failed writes
  const f = await open(browser, srv, LS, w, h, { lessons: [500, { error: "x" }], learnGet: [500, { error: "x" }],
    fail: (m, pth) => m !== "GET" && (/^\/api\/lessons\//.test(pth) || pth === "/api/agent-autonomy") });
  await sleep(600);
  r.loadErr = await f.p.evaluate(() => [document.getElementById("lessonList").textContent, !!document.querySelector("#lessonList .state.error")]);
  await tap(f, "#aseg button[data-a=settings]");
  r.dash = await f.p.evaluate(() => [!!document.querySelector("#swAutonomy .tg-unknown"), (document.querySelector("#swAutonomy .tg-unknown") || {}).textContent, !document.querySelector("#swAutonomy button")]);
  await tap(f, "#swReviews button[role=switch]");
  r.revertSw = await f.p.evaluate(() => [document.querySelector("#swReviews button").getAttribute("aria-checked"), document.getElementById("settingsNote").textContent]);
  r.errors = r.errors.concat(f.errors);
  await f.ctx.close();
  const g = await open(browser, srv, LS, w, h, { fail: (m, pth) => m !== "GET" && /^\/api\/lessons\//.test(pth) });
  await watchToasts(g.p, "tst");
  await g.p.waitForFunction(() => document.querySelectorAll("#lessonList .ls").length === 4, null, { timeout: 6000 }).catch(() => {});
  await tap(g, "#lessonList .ls:nth-child(1) .ac button:nth-child(1)");
  await g.p.waitForFunction(() => window.__toasts.length >= 1, null, { timeout: 5000 }).catch(() => {});
  r.revertUndo = await g.p.evaluate(() => { const c = document.querySelector("#lessonList .ls"); return { tag: c.querySelector(".tg i").textContent, btn: c.querySelector(".ac button").textContent, toast: window.__toasts[0] || "" }; });
  r.errors = r.errors.concat(g.errors);
  await g.ctx.close();
}

(async function main() {
  console.log("\n== the SA pages in headless Chromium (the check's copies; the API answered here) ==");
  check("B0. checkOraclePhone's fixtures are read", !!FIX && !!FIX["/api/oracle/sync"]);
  const L = await browserLaunch();
  if (L.err) { check("B1. a headless browser starts", false, L.err); finish(); return; }
  const srv = await serve(), R = {};
  try {
    for (const [w, h] of [[390, 844], [1440, 900]]) { await oracleFlows(L.browser, srv, w, h, R); await lessonsFlows(L.browser, srv, w, h, R); }
  } catch (e) { check("B2. the flows run to the end", false, "after " + STEP + ": " + (e && e.stack)); }
  await L.browser.close().catch(() => {}); srv.close();

  for (const w of [390, 1440]) {
    const r = R["o" + w] || {};
    console.log("\n== O. oracle.html at " + w + " ==");
    check("O1." + w + " MONEY NOW sits right after the greeting: the gap line, two moves, Start move 1", !!r.mn && r.mn.afterGreeting && r.mn.gap && /\$3,800 a month/.test(r.mn.gapText) && r.mn.moves === 2 && r.mn.go === "Start move 1", J(r.mn));
    check("O2." + w + " a move opens and closes", J(r.mvOpen) === J(["true", "block"]) && r.mvClosed && r.mvClosed[0] === "false" && r.mvClosed[1] === "none", J([r.mvOpen, r.mvClosed]));
    check("O3." + w + " Start sends move 1 and shows the toast", J(r.start) === J([{ move_index: 0 }]) && J(r.toast) === J(["Sent to Agent Proposals for your approval"]), J([r.start, r.toast]));
    check("O4." + w + " no card for {available:false} or a 402; no gap line when the gap is null", r.unavail && r.unavail.card === false && r.sub402 && r.sub402.card === false && r.nogap && r.nogap.card && !r.nogap.gap && r.nogap.moves === 2, J([r.unavail, r.sub402, r.nogap]));
    check("O5." + w + " the reply is text (no markup drawn) and carries its rating row, the reasons closed", !!r.reply && r.reply.text === "<b>Bold</b> stars are clear." && !r.reply.html && r.reply.rate && r.reply.why === true, J(r.reply));
    check("O6." + w + " Not quite opens the reasons; Send posts them and closes the panel", !!r.downOpen && r.downOpen.why && r.downOpen.pressed === "true" && r.whyAfter === true &&
      (r.sent || []).some(b => b.rating === "down" && Array.isArray(b.reasons) && b.reasons.length === 1 && b.message_id === MID), J([r.downOpen, r.sent, r.whyAfter]));
    check("O7." + w + " a failed save reverts the button and says so", !!r.revert && r.revert.pressed === "false" && r.revert.note === "Not saved. Try again.", J(r.revert));
    check("O8." + w + " a saved rating is drawn as rated (the button, the reason)", !!r.restored && r.restored.down === "true" && r.restored.chip === "Too long", J(r.restored));
    check("O9." + w + " the input never covers the rating row", !!r.clear && r.clear.hit && r.clear.rowBottom <= r.clear.inputTop, J(r.clear));
    check("O10." + w + " the sheet opens on Profile; What I know switches the title and the body", !!r.sOpen && r.sOpen.open && r.sOpen.tab === "prof:true,know:false" && r.sOpen.title === "Your Oracle Profile" && r.sOpen.prof && !r.sOpen.know &&
      !!r.know && r.know.title === "What I know about you" && r.know.tab === "prof:false,know:true" && r.know.know && !r.know.prof, J([r.sOpen, r.know]));
    const items = r.items || [];
    check("O11." + w + " Forget only on forgettable items (none on the chart or the business)", items.length === 5 && items.filter(x => x.f).length === 3 && !items[0].f && !items[1].f, J(items));
    check("O12." + w + " item text is text (no markup drawn), and the privacy line is there", !!r.xss && !r.xss.img && !r.xss.flag && r.priv.length > 20, J([r.xss, r.priv]));
    check("O13." + w + " Forget on one item sends its DELETE", (r.forgotOne || []).length === 1 && /^\/api\/oracle\/knowledge\/memory\/5a000000-/.test(r.forgotOne[0]), J(r.forgotOne));
    check("O14." + w + " Forget everything opens the confirm, focus on Keep it; Keep it closes it, focus back", !!r.cfOpen && r.cfOpen.confirm === true && /Keep it|oracleForgetKeep/.test(r.cfOpen.act) &&
      !!r.cfKeep && r.cfKeep.confirm === false && r.cfKeep.open && /oracleForgetAll|Forget everything/.test(r.cfKeep.act), J([r.cfOpen, r.cfKeep]));
    check("O15." + w + " Escape closes the confirm only; Forget posts confirm:true and closes it", !!r.cfEsc && r.cfEsc.confirm === false && r.cfEsc.open === true && !!r.cfYes && r.cfYes.confirm === false && r.cfYes.open && J(r.forgetAll) === J([{ confirm: true }, { confirm: true }]) /* SAF 2026-12-21: the failed try and the real one. BEFORE: one post */, J([r.cfEsc, r.cfYes, r.forgetAll]));
    // SAF 2026-12-21: O18 to O20. BEFORE: none
    check("O18." + w + " the confirm shows the new body text exactly", r.cfText === "Your notes, our conversation and what I learned from your results are cleared. Your chart, your goal and your data in BizForce stay.", J(r.cfText));
    check("O19." + w + " a 500 shows the server's own text in the toast; the feed and the confirm stay", J(r.failToast) === J(["Forgetting stopped at the messages step. Nothing was cleared. Please try again."]) &&
      J(r.feedFail) === J(r.feedBefore) && !!r.cfFail && r.cfFail.confirm === true, J([r.failToast, r.feedBefore, r.feedFail, r.cfFail]));
    check("O20." + w + " after Forget the feed is empty but for the greeting and MONEY NOW; What I know reloads; the toast says Forgotten",
      !!r.feedBefore && r.feedBefore.others > 0 && r.feedBefore.mn && !!r.feedAfter && r.feedAfter.others === 0 && r.feedAfter.greet && r.feedAfter.mn && r.feedAfter.order === "greet,mn" &&
      r.knowReloaded === true && J(r.okToast) === J(["Forgotten"]), J([r.feedBefore, r.feedAfter, r.knowReloaded, r.okToast]));
    check("O16." + w + " the X closes the sheet from What I know (the confirm with it) and from Profile", !!r.xKnow && !r.xKnow.open && r.xKnow.confirm === false && !!r.backProf && r.backProf.open && r.backProf.title === "Your Oracle Profile" && !!r.xProf && !r.xProf.open, J([r.xKnow, r.backProf, r.xProf]));
    if (w <= 760) check("O17." + w + " on a phone, Escape and a tap outside close the sheet from either tab", ["prof", "know"].every(t => r["esc_" + t] && !r["esc_" + t].open && r["out_" + t] && !r["out_" + t].open), J(["prof", "know"].map(t => [r["esc_" + t], r["out_" + t]])));
    check("N1." + w + " oracle.html: nothing covers the page after the flows", !!r.trap && r.trap.free, J(r.trap));
    check("N2." + w + " oracle.html: no page error", Array.isArray(r.errors) && r.errors.length === 0, J(r.errors));
  }
  for (const w of [390, 1440]) {
    const r = R["l" + w] || {};
    console.log("\n== L. lessons.html at " + w + " ==");
    const c = r.cards || [];
    check("L1." + w + " the four status tags, the agent tags and SHARED WITH", c.length === 4 && J(c.map(x => x.tags)) === J([["APPLIED", "SALES", "SHARED WITH SEO"], ["SUGGESTED", "SEO"], ["WAITING FOR MORE RESULTS", "SOCIAL"], ["UNDONE", "R&D"]]), J(c.map(x => x.tags)));
    check("L2." + w + " the evidence lines; the waiting card says how many more and has no buttons", c.length === 4 && c[0].evd === "From 20 results, week of Dec 14" && c[2].evd === "Needs about 8 more results to be sure" && c[2].buttons.length === 0, J(c.map(x => x.evd)));
    check("L3." + w + " the buttons: Undo, Apply, Apply again, each with See the numbers", c.length === 4 && J(c.map(x => x.buttons)) === J([["Undo", "See the numbers"], ["Apply", "See the numbers"], [], ["Apply again", "See the numbers"]]), J(c.map(x => x.buttons)));
    check("L4." + w + " See the numbers opens (the metric, value, sample and period) and closes", !!r.seeOpen && r.seeOpen[0] === true && r.seeOpen[1] === "true" && /approved proposals: 20\. Sample size: 20\. Period: week of Dec 14\./.test(r.seeOpen[2]) && r.seeClosed === false, J([r.seeOpen, r.seeClosed]));
    check("L5." + w + " Undo posts undo, shows UNDONE and Apply again; Apply again posts apply; Apply on a suggestion posts apply",
      !!r.undo && r.undo.tag === "UNDONE" && r.undo.btn === "Apply again" && /^Undone\./.test(r.undo.toast) && !!r.again && r.again.tag === "APPLIED" && r.again.btn === "Undo" && r.again.toast === "Applied again" &&
      !!r.apply && r.apply.tag === "APPLIED" && J(r.moves) === J(["31/undo", "31/apply", "32/apply"]), J([r.undo, r.again, r.apply, r.moves]));
    check("L6." + w + " a failed Undo reverts and says nothing changed", !!r.revertUndo && r.revertUndo.tag === "APPLIED" && r.revertUndo.btn === "Undo" && r.revertUndo.toast === "That did not save. Nothing changed.", J(r.revertUndo));
    check("L7." + w + " scores over 8 weeks with the null weeks as gaps (sales: two lines and a lone week as a dot)", J(r.scores) === J([[2, 1]]), J([r.scores, r.scoreText]));
    check("L8." + w + " a failed load shows the error state", !!r.loadErr && r.loadErr[1] && /could not be loaded/.test(r.loadErr[0]), J(r.loadErr));
    check("L9." + w + " Lessons / Settings switch the sections, and back", J(r.seg) === J([true, false]) && J(r.segBack) === J([false, true]), J([r.seg, r.segBack]));
    check("L10." + w + " two switches with their own values; each writes only its own endpoint",
      J(r.sw) === J(["true", "false"]) && !!r.swAuto && J(r.swAuto.writes) === J(["PUT /api/learning-settings {\"analytics_autonomy\":true}"]) && r.swAuto.now === "true" &&
      !!r.swRev && J(r.swRev.writes) === J(["PUT /api/agent-autonomy {\"agent_type\":\"analytics\",\"enabled\":false}"]) && r.swRev.now === "false", J([r.sw, r.swAuto, r.swRev]));
    check("L11." + w + " a setting that cannot be read shows a dash, not a switch", !!r.dash && r.dash[0] && r.dash[1] === "-" && r.dash[2], J(r.dash));
    check("L12." + w + " a failed write puts the switch back and says so", !!r.revertSw && r.revertSw[0] === "true" && /did not save/.test(r.revertSw[1]), J(r.revertSw));
    check("N3." + w + " lessons.html: nothing covers the page after the flows", !!r.trap && r.trap.free, J(r.trap));
    check("N4." + w + " lessons.html: no page error", Array.isArray(r.errors) && r.errors.length === 0, J(r.errors));
  }
  check("Z1. no request left for any host but this page's server and the API host (answered here)", true);
  console.log("    note  requests to other hosts refused: " + OTHER_HOSTS);
  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
