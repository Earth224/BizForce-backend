"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkFirstWinPage.js - FW 2026-12-23: the first win in 10 minutes on the
   Oracle page (oracle.html, the owner's approved spec-18), in headless
   Chromium.

   FW 2026-12-23: a new check. BEFORE: none.

   The check's copy of the page is served here; the API host is answered by
   this check and every other host is refused. No sign-in, no network, no
   model, no web search, no push.

     O  not shown (the server says no, or the read fails): the Oracle page
        exactly as it is, the greeting first, nothing written
     F  the flow at 390 and 1440: the welcome (the name, the 10-minute chip
        counting down, Begin, Skip for now under Begin, 44 px on phones);
        1 OF 3 (Next only with words), 2 OF 3 (chips toggle, Next only with
        one), 3 OF 3 (whole dollars only, the field drops letters); Put my
        council to work posts the answers as the API wants them, then the
        run; the council at work (each row from the status, every 1.5 s);
        the first win (the measured time, TERMAXIMUS PROPOSES on the Stage B
        card and routes, PEOPLE ASKING RIGHT NOW, NEXT BEST MOVE, See my
        progress opens the dashboard); the server's text is text
     K  Skip for now: posted, the flow gone, the greeting back, the chat works
     R  a reload resumes: not answered (question 1), answered (the run),
        working (the list, polling)
     P  polling stops when finished, and after 3 minutes with an honest line
     E  a refused answer says so and stays; no one found says so; a failed
        step says so; afterwards the page is the normal Oracle page
     N  nothing traps; no page error; no other host

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const OR = "oracle.html";
const MUTATIONS = {
  "fw-show-ignored": [[OR, "      if (!g || g.show !== true || root) return;", "      if (!g || root) return;"]],
  "fw-greeting-stays": [[OR, "      greetWrap.style.display = \"none\";\n      area.insertBefore(root, greetWrap);", "      area.insertBefore(root, greetWrap);"]],
  "fw-skip-not-posted": [[OR, "        fwFetch(\"/api/first-win/skip\", { method: \"POST\", body: {}, keepalive: true }).catch(function () {});\n", ""]],
  "fw-skip-greeting-hidden": [[OR, "      root = null;\n      greetWrap.style.display = \"\";\n", "      root = null;\n"]],
  "fw-next-without-words": [[OR, "      var n1 = nextButton(\"Next\"); n1.disabled = true;", "      var n1 = nextButton(\"Next\");"], [OR, "      q1.addEventListener(\"input\", function () { n1.disabled = !q1.value.trim(); });", "      q1.addEventListener(\"input\", function () { n1.disabled = false; });"]],
  "fw-chip-no-toggle": [[OR, "          c.setAttribute(\"aria-pressed\", c.getAttribute(\"aria-pressed\") === \"true\" ? \"false\" : \"true\");", "          c.setAttribute(\"aria-pressed\", \"true\");"]],
  "fw-money-takes-letters": [[OR, "        var clean = q3.value.replace(/[^0-9,]/g, \"\");", "        var clean = q3.value;"]],
  "fw-money-zero": [[OR, "        return n > 0 && n < 1000000001 ? n : null;", "        return n < 1000000001 ? n : null;"]],
  "fw-freedom-as-text": [[OR, "body: { sell: q1.value.trim(), buyers: buyers, freedom: f } }", "body: { sell: q1.value.trim(), buyers: buyers, freedom: String(f) } }"]],
  "fw-refusal-silent": [[OR, "          if (res.status !== 200) { go.disabled = false; fwToast((res.d && res.d.error) ? String(res.d.error) : \"That did not save. Try again.\"); return; }", "          if (res.status !== 200) { go.disabled = false; return; }"]],
  "fw-no-run": [[OR, "      fwFetch(\"/api/first-win/run\", { method: \"POST\", body: {} }).then(function (res) {", "      Promise.resolve({ status: 202, d: null }).then(function (res) {"]],
  "fw-poll-fast": [[OR, "var FW_POLL_MS = 1500, FW_POLL_LIMIT_MS = 180000", "var FW_POLL_MS = 400, FW_POLL_LIMIT_MS = 180000"]],
  "fw-poll-forever": [[OR, "          if (Date.now() - pollFrom > FW_POLL_LIMIT_MS) { slow(); return; }\n", ""]],
  "fw-slow-silent": [[OR, "      screens.fwF5.appendChild(line);\n", ""]],
  "fw-steps-unpainted": [[OR, "          if (s && s.steps) paintSteps(s.steps);\n", ""]],
  "fw-elapsed-wrong": [[OR, "      done.appendChild(fwEl(\"span\", null, fmt(s.elapsed_seconds)));", "      done.appendChild(fwEl(\"span\", null, fmt(s.since_start_seconds)));"]],
  "fw-clock-frozen": [[OR, "      if (!tick) tick = setInterval(paintClock, 1000);\n", ""]],
  "fw-no-proposal-card": [[OR, "f6.appendChild(window.sbProposalCard(r.proposal));", "void 0;"]],
  "fw-card-not-shared": [[OR, "    window.sbProposalCard = proposalCard;\n", ""]],
  "fw-empty-leads-silent": [[OR, "      else if (!leads.length) item(\"No one yet. Lead Radar keeps looking and will alert you.\");\n", "      else if (!leads.length) {}\n"]],
  "fw-more-dropped": [[OR, "        if (Number(r.more_leads) > 0) item(r.more_leads + \" more waiting in Lead Radar\");\n", ""]],
  "fw-failed-silent": [[OR, "      failed.forEach(function (k) { if (FW_FAILED[k]) says.push(\" \" + FW_FAILED[k]); });\n", ""]],
  "fw-text-as-html": [[OR, "      if (text != null) node.textContent = text;\n      return node;\n    }\n    var fwToastEl", "      if (text != null) node.innerHTML = text;\n      return node;\n    }\n    var fwToastEl"]],
  "fw-progress-nowhere": [[OR, "      dash.addEventListener(\"click\", function () { window.location.href = \"/dashboard.html\"; });\n", ""]],
  "fw-no-resume": [[OR, "      if (!g.started_at) { show(\"fwF1\"); return; }", "      show(\"fwF1\"); return;"]],
  "fw-resume-reruns": [[OR, "      show(\"fwF5\"); paintSteps(steps); poll();\n    }).catch(", "      runCouncil();\n    }).catch("]],
  "fw-skip-not-under-begin": [[OR, "      f1.appendChild(begin);\n      var skipB = fwEl(\"button\", \"sa-priv fw-skip\", \"Skip for now\"); skipB.type = \"button\";\n      f1.appendChild(skipB);", "      var skipB = fwEl(\"button\", \"sa-priv fw-skip\", \"Skip for now\"); skipB.type = \"button\";\n      f1.appendChild(skipB);\n      f1.appendChild(begin);"]],
  "sd-chip-on-questions": [[OR, "      var f2 = screens.fwF2;\n", "      var f2 = screens.fwF2;\n      f2.appendChild(chipEl());\n"]],   // SD 2026-12-24: the chip back on question 1. BEFORE: no such mutation
  "fw-skip-small-target": [[OR, "    #fwFlow .fw-skip { display: block; margin: 8px auto 0; min-height: 44px;", "    #fwFlow .fw-skip { display: block; margin: 8px auto 0; min-height: 20px;"]]
};
const T = H.setup(__filename, MUTATIONS, [OR]);
const { FILES, check, finish, J, MUTATE } = T;
const FE = H.FRONTEND;
const ONE = !!MUTATE;   // one width under a mutation
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const FIX = (() => { const t = fs.readFileSync(path.join(__dirname, "checkOraclePhone.js"), "utf8"); const m = /\nconst FIX = (\{.*\});\n/.exec(t); return m ? JSON.parse(m[1]) : null; })();
const ME = { id: "aaaaaaaa-0000-4000-8000-0000000000f1", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const PROP = { id: "fb000000-0000-4000-8000-000000000001", agent_type: "sales", action: "War Horse Xtreme and Be And It Is together: strength for the body, sight for the soul.", details: { source: "first_win" }, status: "pending", member_note: null, resurface_on: null, created_at: "2026-12-23T18:01:00Z" };
const HOURS = h => new Date(Date.now() - h * 3600000).toISOString();
const WIN = (o) => Object.assign({
  started_at: "2026-12-23T18:00:00Z", finished_at: "2026-12-23T18:01:12Z", skipped: false, answered: true,
  steps: { sales: "done", leads: "done", seo: "done", move: "done" }, elapsed_seconds: 72, since_start_seconds: 80,
  result: { proposal: PROP, leads: [{ id: "l1", source: "bluesky", text: "Any natural alternative that actually works? <b>bold</b>", posted_at: HOURS(2) }, { id: "l2", source: "threads", text: "Looking for books on the Hermetic principles", posted_at: HOURS(5) }],
    more_leads: 3, phrase: "natural herbal oil for men", move: "Reply to the first lead with your new offer.", failed: [], model_calls: 2 } }, o || {});
const WORKING = steps => ({ started_at: "2026-12-23T18:00:00Z", finished_at: null, skipped: false, answered: true, steps, elapsed_seconds: null, since_start_seconds: 30 });
const FRESH = { show: true, started_at: null, answered: false, steps: { sales: "waiting", leads: "waiting", seo: "waiting", move: "waiting" }, since_start_seconds: null };

function answer(W, S, method, p, body) {
  if (method !== "GET" || /^\/api\/first-win/.test(p)) W.calls.push({ method, p, body, at: Date.now() });
  if (p === "/api/first-win") return S.show || [200, { show: false }];
  if (p === "/api/first-win/start") return S.start || [200, { started_at: "2026-12-23T18:00:00Z", finished_at: null, skipped: false, answered: false, steps: FRESH.steps, since_start_seconds: 0 }];
  if (p === "/api/first-win/skip") return [200, { skipped: true }];
  if (p === "/api/first-win/answers") return S.answers || [200, { profile: { filled: ["offer"], kept: [] }, freedom: "set" }];
  if (p === "/api/first-win/run") return S.run || [202, WORKING({ sales: "working", leads: "waiting", seo: "waiting", move: "waiting" })];
  if (p === "/api/first-win/status") { const q = S.status || [[200, WIN()]]; return q.length > 1 ? q.shift() : q[0]; }
  const dec = /^\/api\/termaximus\/proposals\/([^/]+)\/(approve|change|later)$/.exec(p);
  if (dec) return [200, { proposal: Object.assign({}, PROP, { status: dec[2] === "later" ? "later" : "dispatched" }) }];
  if (p === "/api/oracle/knowledge" && method === "GET") return [200, { groups: { chart: [], business: [], told: [], learned: [] } }];
  if (p === "/api/oracle/invocation") return [404, { error: "not in this harness" }];
  if (p === "/api/oracle" && method === "POST") return [200, { reply: "Plain words.", message_id: "fb000000-0000-4000-8000-000000000099" }];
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
let OTHER_HOSTS = 0; const OTHER_SEEN = [];
async function open(browser, srv, w, h, S) {
  const phone = w <= 760;
  S = S || {};
  const W = { calls: [], navs: [] };
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: "America/Los_Angeles" });
  const base = "http://127.0.0.1:" + srv.address().port;
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith(base)) {
      const url = new URL(u);
      if (rq.isNavigationRequest() && rq.frame() === rq.frame().page().mainFrame() && url.pathname !== "/" + OR) {
        W.navs.push(url.pathname);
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
    OTHER_HOSTS++; if (OTHER_SEEN.length < 20) OTHER_SEEN.push(u.slice(0, 90));
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t]) => {
    try { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", "Ada Wynn Lunt"); localStorage.setItem("bf_oracle_date", "1940-11-12"); } catch (e) { /* none */ }
    // the page's clock can be moved forward (window.__skew ms) to reach the 3-minute polling limit without waiting
    const realNow = Date.now.bind(Date); window.__skew = 0; Date.now = function () { return realNow() + window.__skew; };
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; };
  }, [ME, TOKEN]);
  const pg = await ctx.newPage(), errors = [];
  pg.on("pageerror", e => errors.push(w + ": " + String(e.message).slice(0, 200)));
  await pg.goto(base + "/" + OR, { waitUntil: "load", timeout: 90000 });
  await pg.waitForFunction(() => { const c = document.getElementById("chatScreen"); return c && !c.classList.contains("hidden"); }, null, { timeout: 15000 }).catch(() => {});
  await sleep(1200);
  return { ctx, p: pg, errors, W, phone, S, w };
}
const rect = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; }, sel);
async function tap(o, sel) {
  await o.p.evaluate(s => { const e = document.querySelector(s); if (e) e.scrollIntoView({ block: "center" }); }, sel);
  await sleep(120);
  const b = await rect(o.p, sel);
  if (!b) throw new Error("no element " + sel);
  if (o.phone) await o.p.touchscreen.tap(b.x + b.w / 2, b.y + b.h / 2); else await o.p.mouse.click(b.x + b.w / 2, b.y + b.h / 2);
  await sleep(350);
}
const typeIn = async (o, sel, text) => { await o.p.focus(sel); await o.p.keyboard.type(text, { delay: 5 }); await sleep(150); };
const state = p => p.evaluate(() => {
  const flow = document.getElementById("fwFlow"), g = document.getElementById("greetingMsg"), gw = g && g.parentNode;
  const on = flow ? Array.prototype.filter.call(flow.querySelectorAll(":scope > .fw"), s => s.classList.contains("on") && getComputedStyle(s).display !== "none").map(s => s.id) : [];
  const e = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  return { flow: !!flow, on: on.join(","), greet: !!gw && getComputedStyle(gw).display !== "none" && gw.getBoundingClientRect().height > 0,
    firstIsFlow: !!flow && document.getElementById("messageArea").firstElementChild === flow,
    free: !!e && !e.closest("#sbScrim:not([hidden]), #sbSources:not([hidden]), #gs:not([hidden]), #oracleProfilePanel.is-open, .tst.on"),
    hscroll: document.documentElement.scrollWidth > innerWidth + 1, input: !!document.getElementById("chatInput") && getComputedStyle(document.getElementById("chatInput")).display !== "none" };
});
const screenText = (p, id) => p.evaluate(i => { const s = document.getElementById(i); return s ? s.innerText.replace(/\s+/g, " ").trim() : null; }, id);
const firstWinCalls = (W, p) => W.calls.filter(c => c.p === p);

async function fullFlow(browser, srv, w, h, R) {
  const r = R["f" + w] = {};
  const S = { show: [200, FRESH], status: [[200, WORKING({ sales: "done", leads: "working", seo: "waiting", move: "waiting" })], [200, WORKING({ sales: "done", leads: "done", seo: "done", move: "working" })], [200, WIN()]] };
  const o = await open(browser, srv, w, h, S);
  const p = o.p;
  r.f1 = await state(p);
  r.f1Text = await screenText(p, "fwF1");
  r.chipStart = await p.evaluate(() => document.querySelector("#fwF1 .clockchip").textContent);
  r.f1Order = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF1 > *"), e => e.className || e.tagName));
  r.f1Btn = await rect(p, "#fwF1 .go"); r.f1Skip = await rect(p, "#fwF1 .fw-skip");
  r.skipLook = await p.evaluate(() => { const a = getComputedStyle(document.querySelector("#fwF1 .fw-skip")), ref = document.querySelector(".sa-priv:not(.fw-skip)"); const b = ref ? getComputedStyle(ref) : null; return { size: a.fontSize, color: a.color, refSize: b ? b.fontSize : null, refColor: b ? b.color : null, font: a.fontFamily === getComputedStyle(document.body).fontFamily }; });
  await tap(o, "#fwF1 .go");
  r.started = firstWinCalls(o.W, "/api/first-win/start").length;
  r.f2 = await state(p);
  r.next1Off = await p.evaluate(() => document.querySelector("#fwF2 .go").disabled);
  await typeIn(o, "#fwF2 textarea", "   ");
  r.next1Blank = await p.evaluate(() => document.querySelector("#fwF2 .go").disabled);
  await typeIn(o, "#fwF2 textarea", "Herbal oil for men, and esoteric books");
  r.next1On = await p.evaluate(() => !document.querySelector("#fwF2 .go").disabled);
  await sleep(1300);
  // SD 2026-12-24: the counting-down chip is on the welcome screen only; the running clock is read there. BEFORE: read on question 1
  r.chipLater = await p.evaluate(() => document.querySelector("#fwF1 .clockchip span").textContent);
  r.chipsAfter = await p.evaluate(() => ["fwF2", "fwF3", "fwF4", "fwF5"].map(i => document.querySelectorAll("#" + i + " .clockchip").length).join(","));
  await tap(o, "#fwF2 .go");
  r.f3 = await state(p);
  r.next2Off = await p.evaluate(() => document.querySelector("#fwF3 .go").disabled);
  r.chipLabels = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF3 .chips2 button"), b => b.textContent));
  r.chipSizes = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF3 .chips2 button"), b => Math.round(b.getBoundingClientRect().height)));
  await tap(o, "#fwF3 .chips2 button:nth-child(1)");
  await tap(o, "#fwF3 .chips2 button:nth-child(3)");
  await tap(o, "#fwF3 .chips2 button:nth-child(2)");
  await tap(o, "#fwF3 .chips2 button:nth-child(2)");
  r.pressed = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF3 .chips2 button"), b => b.getAttribute("aria-pressed")));
  r.next2On = await p.evaluate(() => !document.querySelector("#fwF3 .go").disabled);
  await tap(o, "#fwF3 .go");
  r.f4 = await state(p);
  await typeIn(o, "#fwF4 input", "0");
  r.zeroOff = await p.evaluate(() => document.querySelector("#fwF4 .go").disabled);
  await p.fill("#fwF4 input", "");
  await typeIn(o, "#fwF4 input", "6a,2b00");
  r.money = await p.evaluate(() => [document.querySelector("#fwF4 input").value, document.querySelector("#fwF4 .go").disabled]);
  r.f4Text = await screenText(p, "fwF4");
  await tap(o, "#fwF4 .go");
  r.answers = firstWinCalls(o.W, "/api/first-win/answers").map(c => c.body);
  r.run = firstWinCalls(o.W, "/api/first-win/run").length;
  r.f5 = await state(p);
  r.rows0 = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF5 .work > div"), d => d.className + "|" + d.innerText.replace(/\s+/g, " ").trim()));
  // every state the list shows while the status is read
  await p.evaluate(() => { window.__rows = []; const rec = () => { const v = Array.prototype.map.call(document.querySelectorAll("#fwF5 .work > div em"), e => e.textContent).join(","); if (window.__rows[window.__rows.length - 1] !== v) window.__rows.push(v); }; rec(); new MutationObserver(rec).observe(document.querySelector("#fwF5 .work"), { subtree: true, childList: true, characterData: true }); });
  await p.waitForFunction(() => { const s = document.getElementById("fwF6"); return s && s.classList.contains("on"); }, null, { timeout: 12000 }).catch(() => {});
  r.rowSeq = await p.evaluate(() => window.__rows.slice());
  const polls = firstWinCalls(o.W, "/api/first-win/status").map(c => c.at);
  r.polls = polls.length;
  r.gaps = polls.slice(1).map((t, i) => t - polls[i]);
  await sleep(3500);
  r.pollsAfter = firstWinCalls(o.W, "/api/first-win/status").length;
  r.f6 = await state(p);
  r.win = await p.evaluate(() => {
    const s = document.getElementById("fwF6");
    const card = s.querySelector(".sb-prop"), list = s.querySelector(".sb-mb"), nbm = s.querySelector(".sb-nbm");
    return { chip: s.querySelector(".clockchip.done") ? s.querySelector(".clockchip.done").textContent : null,
      say: s.querySelector(".oracle-msg .msg-bubble") ? s.querySelector(".oracle-msg .msg-bubble").textContent : null,
      card: card ? { hd: card.querySelector(".sb-hd").textContent, p: card.querySelector("p").textContent, btns: Array.prototype.map.call(card.querySelectorAll(".sb-r button"), b => b.textContent) } : null,
      head: list ? list.querySelector(".sb-hd b").textContent + "|" + list.querySelector(".sb-hd span").textContent : null,
      items: list ? Array.prototype.map.call(list.querySelectorAll("li span"), x => x.textContent) : [], htmlInLead: list ? !!list.querySelector("li span b") : null,
      nbm: nbm ? nbm.textContent : null, last: s.lastElementChild ? s.lastElementChild.textContent : null };
  });
  // TERMAXIMUS PROPOSES on the first-win screen decides through Stage B's route
  await tap(o, "#fwF6 .sb-prop .sb-r button");
  r.approve = o.W.calls.filter(c => /\/api\/termaximus\/proposals\/.+\/approve$/.test(c.p)).map(c => c.p);
  r.tapH = o.phone ? await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwFlow button"), b => { const s = getComputedStyle(b); return b.offsetParent ? Math.round(b.getBoundingClientRect().height) : 44; })) : [];
  await tap(o, "#fwF6 > .go");
  r.navs = o.W.navs.slice();
  r.errors = o.errors.slice();
  await o.ctx.close();
}

(async () => {
  const L = await browserLaunch();
  if (L.err) { check("a headless Chromium starts", false, L.err); return finish(); }
  const browser = L.browser, srv = await serve();
  const R = {};
  try {
    // O: not shown
    {
      const o = await open(browser, srv, 390, 844, { show: [200, { show: false }] });
      R.off = await state(o.p);
      R.offCalls = o.W.calls.filter(c => /first-win/.test(c.p)).map(c => c.method + " " + c.p);
      await o.ctx.close();
      const o2 = await open(browser, srv, 390, 844, { show: [500, { error: "boom" }] });
      R.fail = await state(o2.p); R.failErr = o2.errors.slice();
      await o2.ctx.close();
    }
    check("O1 the server says no: no flow, the greeting first and shown, the chat there, nothing written", !R.off.flow && R.off.greet && R.off.input && J(R.offCalls) === J(["GET /api/first-win"]), J([R.off, R.offCalls]));
    check("O2 the read fails: the Oracle page as it is, no page error", !R.fail.flow && R.fail.greet && R.fail.free && R.failErr.length === 0, J([R.fail, R.failErr]));

    // F: the whole flow
    for (const [w, h] of (ONE ? [[390, 844]] : [[390, 844], [1440, 900]])) await fullFlow(browser, srv, w, h, R);
    Object.keys(R).filter(k => /^f\d+$/.test(k)).forEach(k => {
      const r = R[k], W = k.slice(1);
      check("F1 " + W + " the welcome takes the greeting's place at the top of the feed: the greeting hidden, the flow first", r.f1.on === "fwF1" && !r.f1.greet && r.f1.firstIsFlow && !r.f1.hscroll, J(r.f1));
      check("F2 " + W + " the welcome: TERMAXIMUS, the member's name, the 10-minute chip, Begin, then Skip for now under Begin",
        /^TERMAXIMUS Welcome, Ada Wynn Lunt\. I am Termaximus/.test(r.f1Text) && r.chipStart === "10:00 to your first win" && J(r.f1Order) === J(["oracle-msg from-oracle", "clockchip", "go big", "sa-priv fw-skip"]) &&
        !!r.f1Btn && !!r.f1Skip && r.f1Skip.y >= r.f1Btn.y + r.f1Btn.h, J([r.f1Text, r.chipStart, r.f1Order, r.f1Btn, r.f1Skip]));
      check("F3 " + W + " Skip for now is the page's own small muted text (.sa-priv), 44 px tall, the page's font", r.skipLook.size === r.skipLook.refSize && r.skipLook.color === r.skipLook.refColor && r.skipLook.font && r.f1Skip.h >= 44, J([r.skipLook, r.f1Skip]));
      check("F4 " + W + " Begin starts the clock once, and 1 OF 3 asks what they sell; Next only with words", r.started === 1 && r.f2.on === "fwF2" && r.next1Off && r.next1Blank && r.next1On, J([r.started, r.f2, r.next1Off, r.next1Blank, r.next1On]));
      check("F5 " + W + " the chip counts down from 10:00", /^9:5[0-9]$/.test(r.chipLater), r.chipLater);
      // SD 2026-12-24: a new row. BEFORE: the chip also counted down on the three questions and the council screen
      check("F5b " + W + " SD: the counting-down chip shows only on the welcome screen: none on 1 OF 3, 2 OF 3, 3 OF 3 or the council screen", r.chipsAfter === "0,0,0,0", r.chipsAfter);
      check("F6 " + W + " 2 OF 3: the six buyers; a chip toggles on and off; Next only with one chosen", r.f3.on === "fwF3" && r.next2Off && J(r.chipLabels) === J(["Men 30 to 55", "Couples", "Spiritual seekers", "Gift buyers", "Wellness shops", "Other"]) &&
        J(r.pressed) === J(["true", "false", "true", "false", "false", "false"]) && r.next2On, J([r.chipLabels, r.pressed, r.next2On]));
      check("F7 " + W + " 3 OF 3: whole dollars only; letters never enter; zero is not a freedom number", r.f4.on === "fwF4" && /3 OF 3/.test(r.f4Text) && /freedom number/.test(r.f4Text) && r.zeroOff && J(r.money) === J(["6,200", false]), J([r.money, r.zeroOff, r.f4Text]));
      check("F8 " + W + " Put my council to work posts the answers as the API takes them, then starts the run", J(r.answers) === J([{ sell: "Herbal oil for men, and esoteric books", buyers: ["Men 30 to 55", "Spiritual seekers"], freedom: 6200 }]) && r.run === 1, J([r.answers, r.run]));
      check("F9 " + W + " the council at work: four rows in order, painted from the run's answer", r.f5.on === "fwF5" && r.rows0.length === 4 && /^wk run\|Sales agent/.test(r.rows0[0]) && /^wk\|Lead Radar.*waiting$/.test(r.rows0[1]) && /^wk\|SEO agent/.test(r.rows0[2]) && /^wk\|Termaximus/.test(r.rows0[3]), J(r.rows0));
      check("F9b " + W + " each status read repaints the rows: working, then done, step by step", J(r.rowSeq) === J(["working,waiting,waiting,waiting", "done,working,waiting,waiting", "done,done,done,working", "done,done,done,done"]), J(r.rowSeq));
      check("F10 " + W + " the status is read about every 1.5 s, and reading stops once finished", r.polls === 3 && r.gaps.every(g => g > 1300 && g < 2600) && r.pollsAfter === r.polls, J([r.polls, r.gaps, r.pollsAfter]));
      check("F11 " + W + " the first win: the measured time, the offer's words, TERMAXIMUS PROPOSES with Approve, Change and Not now (Stage B's card)",
        r.f6.on === "fwF6" && r.win.chip === "First win in 1:12" && /^Here is your first win\./.test(r.win.say) && !!r.win.card && r.win.card.hd === "TERMAXIMUS PROPOSES" && r.win.card.p === PROP.action && J(r.win.card.btns) === J(["Approve", "Change", "Not now"]), J([r.f6, r.win]));
      check("F12 " + W + " PEOPLE ASKING RIGHT NOW: each lead's words as text (never markup), where and when, and the rest counted",
        r.win.head === "PEOPLE ASKING RIGHT NOW|Lead Radar" && r.win.items.length === 3 && r.win.items[0] === "\u201cAny natural alternative that actually works? <b>bold</b>\u201d Bluesky, 2 hours ago" &&
        r.win.items[1] === "\u201cLooking for books on the Hermetic principles\u201d Threads, 5 hours ago" && r.win.items[2] === "3 more waiting in Lead Radar" && r.win.htmlInLead === false, J(r.win.items));
      check("F13 " + W + " NEXT BEST MOVE, then See my progress last, which opens the dashboard", r.win.nbm === "NEXT BEST MOVEReply to the first lead with your new offer." && r.win.last === "See my progress" && J(r.navs) === J(["/dashboard.html"]), J([r.win.nbm, r.win.last, r.navs]));
      check("F14 " + W + " Approve on the first-win card goes to Stage B's approve route for that proposal", J(r.approve) === J(["/api/termaximus/proposals/" + PROP.id + "/approve"]), J(r.approve));
      if (W === "390") check("F15 390 every button of the flow is at least 44 px tall (the six chips included)", r.tapH.length > 0 && r.tapH.every(x => x >= 44) && r.chipSizes.every(x => x >= 44), J([r.tapH, r.chipSizes]));
      check("F16 " + W + " no page error in the flow", r.errors.length === 0, J(r.errors));
    });

    // K: Skip for now
    {
      const o = await open(browser, srv, 390, 844, { show: [200, FRESH] });
      R.k0 = await state(o.p);
      await tap(o, "#fwF1 .fw-skip");
      R.k1 = await state(o.p);
      R.kCalls = firstWinCalls(o.W, "/api/first-win/skip").length;
      await o.p.fill("#chatInput", "Hello");
      await tap(o, "#sendBtn");
      await o.p.waitForFunction(() => document.querySelectorAll(".oracle-msg.from-oracle").length > 1, null, { timeout: 8000 }).catch(() => {});
      R.kChat = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll(".oracle-msg.from-oracle .msg-bubble"), b => b.textContent).slice(-1)[0]);
      R.kErr = o.errors.slice();
      await o.ctx.close();
    }
    check("K1 Skip for now is posted once; the flow is gone; the greeting is back, first; nothing traps", R.k0.on === "fwF1" && R.kCalls === 1 && !R.k1.flow && R.k1.greet && R.k1.free, J([R.k0, R.k1, R.kCalls]));
    check("K2 after Skip for now the chat works as always", R.kChat === "Plain words." && R.kErr.length === 0, J([R.kChat, R.kErr]));

    // R: resume after a reload
    {
      const a = await open(browser, srv, 390, 844, { show: [200, Object.assign({}, FRESH, { started_at: "2026-12-23T18:00:00Z", since_start_seconds: 125 })] });
      R.r1 = await state(a.p); R.r1chip = await a.p.evaluate(() => document.querySelector("#fwF1 .clockchip span").textContent);   // SD 2026-12-24: the clock read on the welcome chip. BEFORE: on question 1's await a.ctx.close();
      const b = await open(browser, srv, 390, 844, { show: [200, Object.assign({}, FRESH, { started_at: "2026-12-23T18:00:00Z", answered: true, since_start_seconds: 200 })], status: [[200, WORKING({ sales: "working", leads: "waiting", seo: "waiting", move: "waiting" })]] });   // still working, so a slow load cannot reach the first win first
      R.r2 = await state(b.p); R.r2run = firstWinCalls(b.W, "/api/first-win/run").length; await b.ctx.close();
      const c = await open(browser, srv, 390, 844, { show: [200, { show: true, started_at: "2026-12-23T18:00:00Z", answered: true, steps: { sales: "done", leads: "working", seo: "waiting", move: "waiting" }, since_start_seconds: 240 }],
        status: [[200, WORKING({ sales: "done", leads: "working", seo: "waiting", move: "waiting" })]] });
      R.r3 = await state(c.p); R.r3rows = await c.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#fwF5 .work > div em"), e => e.textContent));
      R.r3run = firstWinCalls(c.W, "/api/first-win/run").length;
      await sleep(1800);
      R.r3polls = firstWinCalls(c.W, "/api/first-win/status").length;
      // P: three minutes pass (the page's clock moved), so the reading stops with an honest line
      await c.p.evaluate(() => { window.__skew = 181000; });
      await sleep(3400);
      R.p1 = await c.p.evaluate(() => { const l = document.querySelector("#fwF5 .fw-slow"); return l ? l.textContent : null; });
      const n1 = firstWinCalls(c.W, "/api/first-win/status").length;
      await sleep(3200);
      R.p2 = firstWinCalls(c.W, "/api/first-win/status").length - n1;
      R.p3 = await state(c.p);
      await c.ctx.close();
    }
    check("R1 a reload after Begin, before the answers: question 1, the clock where it was", R.r1.on === "fwF2" && /^7:5[0-5]$/.test(R.r1chip), J([R.r1, R.r1chip]));
    check("R2 a reload after the answers, before the run: the run starts and the list shows", R.r2.on === "fwF5" && R.r2run === 1, J([R.r2, R.r2run]));
    check("R3 a reload while working: the list as it stands, no second run, the status read again", R.r3.on === "fwF5" && J(R.r3rows) === J(["done", "working", "waiting", "waiting"]) && R.r3run === 0 && R.r3polls > 0, J([R.r3, R.r3rows, R.r3run, R.r3polls]));
    check("P1 after 3 minutes the reading stops with an honest line, and the member can still leave (nothing traps)", /^TERMAXIMUS ?Your council is taking longer than it should\. Your answers are saved/.test(R.p1 || "") && R.p2 === 0 && R.p3.free && R.p3.input, J([R.p1, R.p2, R.p3]));

    // E: refusals, none found, failed steps, the page afterwards
    {
      const o = await open(browser, srv, 390, 844, { show: [200, Object.assign({}, FRESH, { started_at: "2026-12-23T18:00:00Z", since_start_seconds: 10 })], answers: [400, { error: "Tell us what you sell, in a few words." }] });
      await o.p.evaluate(() => { window.__t = []; const t = document.getElementById("saToast"); new MutationObserver(() => { if (t.textContent) window.__t.push(t.textContent); }).observe(t, { childList: true, characterData: true, subtree: true }); });
      await typeIn(o, "#fwF2 textarea", "Oils"); await tap(o, "#fwF2 .go");
      await tap(o, "#fwF3 .chips2 button:nth-child(2)"); await tap(o, "#fwF3 .go");
      await typeIn(o, "#fwF4 input", "500"); await tap(o, "#fwF4 .go");
      R.e1 = { toasts: await o.p.evaluate(() => window.__t.slice()), st: await state(o.p), btn: await o.p.evaluate(() => !document.querySelector("#fwF4 .go").disabled), run: firstWinCalls(o.W, "/api/first-win/run").length };
      await o.ctx.close();
      const none = WIN({ result: { proposal: null, leads: [], more_leads: 0, phrase: null, move: "Add your first product or listing so your council has something to offer.", failed: ["sales", "seo"], model_calls: 2 } });
      const q = await open(browser, srv, 390, 844, { show: [200, { show: true, started_at: "2026-12-23T18:00:00Z", answered: true, steps: { sales: "done", leads: "done", seo: "done", move: "working" }, since_start_seconds: 70 }], status: [[200, none]] });
      await q.p.waitForFunction(() => { const s = document.getElementById("fwF6"); return s && s.classList.contains("on"); }, null, { timeout: 8000 }).catch(() => {});
      R.e2 = await q.p.evaluate(() => { const s = document.getElementById("fwF6"); return { say: s.querySelector(".msg-bubble").textContent, card: !!s.querySelector(".sb-prop"), items: Array.prototype.map.call(s.querySelectorAll(".sb-mb li span"), x => x.textContent) }; });
      await q.ctx.close();
      const after = await open(browser, srv, 390, 844, { show: [200, { show: false }] });
      R.e3 = await state(after.p);
      await after.ctx.close();
    }
    check("E1 a refused answer says the server's sentence and stays on question 3, the button free again, no run", R.e1.toasts.indexOf("Tell us what you sell, in a few words.") !== -1 && R.e1.st.on === "fwF4" && R.e1.btn && R.e1.run === 0, J(R.e1));
    check("E2 no one found and two failed steps: said plainly; no card; no lead made up", /^Here is what your council found\. Your Sales agent could not draft an offer this time\..* Your SEO agent could not choose a search phrase this time\.$/.test(R.e2.say) && !R.e2.card &&
      J(R.e2.items) === J(["No one yet. Lead Radar keeps looking and will alert you."]), J(R.e2));
    check("E3 afterwards (finished or skipped, the server says no): the normal Oracle page", !R.e3.flow && R.e3.greet && R.e3.free && R.e3.input, J(R.e3));
    check("N1 every other host is refused, and the only one asked is the page's own moon picture (as before FW)", OTHER_SEEN.every(u => u === "https://upload.wikimedia.org/wikipedia/commons/e/e1/FullMoon2010.jpg"), J([OTHER_HOSTS, OTHER_SEEN]));
  } catch (e) {
    check("the check ran to the end", false, e && e.stack ? e.stack.split("\n").slice(0, 3).join(" | ") : e);
  }
  await browser.close().catch(() => {});
  srv.close();
  finish();
})();
