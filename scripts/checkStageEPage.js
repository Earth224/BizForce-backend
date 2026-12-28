"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkStageEPage.js - SE 2026-12-24: Stage E on the pages, the owner's
   approved spec-20 and spec-20b, in headless Chromium: talk to navigate and
   voice on the Oracle page (oracle.html) and in the Guide
   (scripts/termaximus-presence.js), the trust page (trust.html) and its
   Trust link (scripts/bf-legal-footer.js), the Market box's searches
   (marketplace.html) and the referral line on the wallet (wallet.html,
   scripts/termaximus-guide.js).

   SE 2026-12-24: a new check. BEFORE: none.

   The check's copy of each file is served here; the API host is answered by
   this check (the Guide's rule by the backend's own lib/navigate.js) and
   every other host is refused. Speech recognition and speech synthesis are
   stubs in the page (the browser's own are never used). No sign-in, no
   network, no model, no push, no BizCash.

     O  the Oracle: the mic left of Send only where the browser can listen
        (Listening..., the waveform, the words fill and send, tap again or 8
        seconds of silence stops, an error is one line and the mic resets);
        Read aloud under an answer (speaks it, tap again stops, one at a
        time, a new message stops it, hidden without speech synthesis);
        "take me to Lead Radar" answered with no request, "Going to Lead
        Radar in 3" counting 3, 2, 1 and opening it; Cancel; one countdown
        at a time; the server's navigate only for a curated key, at the
        list's own address; nothing voice sends to the server
     G  the Guide: the mic in its ask box, the chip after its answer,
        closing the mist cancels
     T  the trust page, signed out and in: four cards, each How opens and
        closes, the privacy link, the Trust link, no call to the API
     F  the Trust link beside Privacy on another page
     M  the Market box: only the settled search is sent, once
     W  the wallet: the referral card and the Guide's line only when
        GET /api/referrals answers available
     N  no page error, no other host

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const OR = "oracle.html", TRU = "trust.html", CT = "contact.html", MK = "marketplace.html", WL = "wallet.html";
const NJ = "scripts/bf-navigate.js", VJ = "scripts/bf-voice.js", PR = "scripts/termaximus-presence.js", TG = "scripts/termaximus-guide.js", LF = "scripts/bf-legal-footer.js";
const MUTATIONS = {
  "nv-count-2": [[NJ, "  var SECONDS = 3;", "  var SECONDS = 2;"]],
  "nv-no-cancel": [[NJ, "    stop.addEventListener(\"click\", function (e) { e.stopPropagation(); if (current === mine) cancel(); });\n", ""]],
  "nv-two-at-once": [[NJ, "    if (!host || !d) return null;\n    cancel();\n", "    if (!host || !d) return null;\n"]],
  "nv-server-href": [[NJ, "        api.go(d.href);", "        api.go(nav.href);"]],
  "nv-any-key": [[NJ, "    var d = nav && typeof nav.key === \"string\" ? byKey(nav.key) : null;", "    var d = nav ? { key: nav.key, label: nav.label, href: nav.href } : null;"]],
  "vo-mic-always": [[VJ, "    if (!micSupported() || !o || !o.bar || !o.input) return null;", "    if (!o || !o.bar || !o.input) return null;"]],
  "vo-no-send": [[VJ, "          if (o.onFinal) o.onFinal(o.input.value);\n", ""]],
  "vo-no-silence": [[VJ, "  var SILENCE_MS = 8000;", "  var SILENCE_MS = 80000;"]],
  "vo-error-silent": [[VJ, "        if (code !== \"aborted\" && o.onError) o.onError(ERRORS[code] || ERRORS.other);", "        if (false && o.onError) o.onError(ERRORS[code] || ERRORS.other);"]],
  "vo-tap-no-stop": [[VJ, "      if (on) finish(); else start();", "      if (!on) start();"]],
  "vo-spk-no-stop": [[VJ, "      if (speaking && speaking.btn === btn) { stopReading(); return; }\n", ""]],
  "vo-spk-two": [[VJ, "      if (speaking && speaking.btn === btn) { stopReading(); return; }\n      stopReading();\n", "      if (speaking && speaking.btn === btn) { stopReading(); return; }\n      if (speaking) speaking = null;\n"]],
  "vo-synth-always": [[VJ, "    if (!synthSupported()) return null;\n    addStyle();\n    var row", "    addStyle();\n    var row"]],
  "or-mic-first": [[OR, "var seMic = window.bfVoice ? window.bfVoice.attachMic({ bar: sendBtn.parentNode, input: chatInput, before: sendBtn,", "var seMic = window.bfVoice ? window.bfVoice.attachMic({ bar: sendBtn.parentNode, input: chatInput, before: chatInput,"]],
  "or-no-rule": [[OR, "      var seNav = (!hasFiles && window.bfNavigate) ? window.bfNavigate.resolve(text, true) : null;", "      var seNav = null;"]],
  "or-send-keeps-chip": [[OR, "      if (window.bfNavigate) window.bfNavigate.cancel();\n      if (window.bfVoice) window.bfVoice.stopReading();", "      if (window.bfVoice) window.bfVoice.stopReading();"]],
  "or-no-read": [[OR, "      if (seRead) { wrap.appendChild(seRead);", "      if (false) { wrap.appendChild(seRead);"]],
  "pr-no-chip": [[PR, "      if (res.data && res.data.navigate) tmxSeNavigate(guideAnswer, res.data.navigate);", "      if (false) tmxSeNavigate(guideAnswer, res.data.navigate);"]],
  "pr-close-keeps": [[PR, "    _chatOpen = false;\n    tmxSeStop();", "    _chatOpen = false;"]],
  "pr-no-mic": [[PR, "      if (window.bfVoice && !_seGuideMic) {", "      if (false) {"]],
  "tr-no-how": [[TRU, "<details><summary>How</summary><p>Every connection uses HTTPS.", "<div><p>Every connection uses HTTPS."], [TRU, "Any key you connect is encrypted before it is saved.</p></details>", "Any key you connect is encrypted before it is saved.</p></div>"]],
  "lf-trust-gone": [[LF, "    [\"Trust\", \"/trust.html\"],   // SE", "    // SE"]],
  "mk-each-key": [[MK, "  box.addEventListener(\"input\", function () { clearTimeout(settle); settle = setTimeout(settled, 1500); });", "  box.addEventListener(\"input\", function () { settled(); });"]],
  "mk-repeat": [[MK, "    if (q.length < 3 || q.toLowerCase() === sent) return;", "    if (q.length < 3) return;"]],
  "wl-always": [[WL, "  if (on && card) card.style.display = \"\";", "  if (card) card.style.display = \"\";"]],
  "tg-always": [[TG, "    seReferralsAsked.then(function (on) {\n      if (!on) return;", "    seReferralsAsked.then(function (on) {"]]
};
const T = H.setup(__filename, MUTATIONS, [OR, TRU, CT, MK, WL, NJ, VJ, PR, TG, LF]);
const { FILES, MUTATE, check, finish, J } = T;
const NAV = require(path.join(H.REPO, "lib", "navigate"));
const FE = H.FRONTEND;
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const TOKEN = "t.e.s";
const ME = { id: "11111111-1111-4111-8111-111111111111", email: "ada@example.test", username: "ada", full_name: "Ada Wynn Lunt", created_at: "2026-01-02T00:00:00Z", plan: "member" };
const REPLY = "Two orders came in overnight, $136 together. Your Sales agent has a bundle draft waiting for your approval.";

function answer(W, S, method, p, body, raw, auth) {
  W.calls.push({ method, p, body: typeof raw === "string" ? raw.slice(0, 2000) : raw, auth: auth || null });
  if (p === "/api/auth/me") return [200, { user: ME, access: { tier: S.tier || "member", email_verified: true }, email_verified: true }];
  if (p === "/api/oracle" && method === "POST") {
    W.oracle = (W.oracle || 0) + 1;
    const said = String(raw || "");
    if (/where do I see my chart/.test(said)) return [200, { reply: "Opening My Chart for you.", message_id: "mc", reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: { key: "mychart", label: "My Chart", href: S.offHref ? "https://evil.example/" : "/mychart.html" } }];
    if (/send me somewhere odd/.test(said)) return [200, { reply: "Opening it.", message_id: "mo", reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: { key: "evil", label: "Evil", href: "https://evil.example/" } }];
    return [200, { reply: REPLY, message_id: "m" + W.oracle, reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: null }];
  }
  if (p === "/api/guide/ask") {
    const nav = NAV.resolve(body && body.question, (S.tier || "member") === "member");
    return [200, nav ? { steps: [], link: nav.link || null, note: nav.note, known: true, dropped: 0, navigate: nav.navigate || null } : { steps: [], link: null, note: "I would look on the Market.", known: true }];
  }
  if (p === "/api/referrals") return [200, S.ref ? { available: true, code: "ada", link: "https://bizforceai.net/join/ada", invited: 0, joined: 0, rewarded_total: 0, waiting: 0, reward_bizcash: 250 } : { available: false }];
  if (p === "/api/market-searches") return [204, null];
  if (p === "/api/first-win") return [200, { show: false }];
  if (p === "/api/oracle" && method === "GET") return [200, { messages: [] }];
  return [200, {}];
}
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg", ".ico": "image/x-icon" };
function serve() {
  const root = path.resolve(FE);
  const srv = http.createServer((req, res) => {
    let p; try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (p.endsWith("/")) p += "index.html";
    const rel = p.replace(/^\/+/, "");
    if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain", "Cache-Control": "no-store" }); res.end(FILES[rel]); return; }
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
async function open(browser, srv, page, w, S) {
  S = S || {};
  const phone = w <= 760;
  const W = { calls: [], navs: [] };
  const ctx = await browser.newContext({ viewport: { width: w, height: phone ? 844 : 900 }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: "America/Los_Angeles", reducedMotion: "reduce" });
  const base = "http://127.0.0.1:" + srv.address().port;
  const own = "/" + page;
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
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = null; }
      const url = new URL(u);
      const [code, b] = answer(W, S, rq.method(), url.pathname, body, rq.postData(), (await rq.allHeaders()).authorization);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: b === null ? "" : JSON.stringify(b) }).catch(() => { /* page gone */ });
    }
    if (rq.isNavigationRequest()) { W.navs.push(u); return route.fulfill({ status: 200, contentType: "text/html", body: "<!DOCTYPE html><title>away</title>" }); }
    if (/^https:\/\/upload\.wikimedia\.org\//.test(u)) return route.abort().catch(() => { /* the Oracle page's moon picture, already there: refused, not counted */ });
    OTHER_HOSTS++; if (OTHER_SEEN.length < 20) OTHER_SEEN.push(u.slice(0, 90));
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t, signedOut, speech, synth]) => {
    try { if (!signedOut) { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", "Ada Wynn Lunt"); localStorage.setItem("bf_oracle_date", "1940-11-12"); } } catch (e) { /* none */ }
    window.__rec = []; window.__speak = []; window.__cancel = 0;
    function FakeRec() { window.__rec.push(this); this.started = false; this.aborted = false; this.stopped = false; }
    FakeRec.prototype.start = function () { this.started = true; };
    FakeRec.prototype.stop = function () { this.stopped = true; if (this.onend) this.onend(); };
    FakeRec.prototype.abort = function () { this.aborted = true; };
    const def = (k, v) => { try { Object.defineProperty(window, k, { value: v, configurable: true, writable: true }); } catch (e) { /* none */ } };
    if (speech === "yes") { def("webkitSpeechRecognition", FakeRec); def("SpeechRecognition", undefined); } else { def("webkitSpeechRecognition", undefined); def("SpeechRecognition", undefined); }
    if (synth === "yes") {
      def("speechSynthesis", { speak(u) { window.__speak.push({ text: u.text, lang: u.lang || "" }); window.__u = u; }, cancel() { window.__cancel++; const u = window.__u; window.__u = null; if (u && u.onend) u.onend(); } });
      def("SpeechSynthesisUtterance", function (text) { this.text = text; });
    } else { def("speechSynthesis", undefined); def("SpeechSynthesisUtterance", undefined); }
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; };
  }, [ME, TOKEN, !!S.signedOut, S.speech || "yes", S.synth || "yes"]);
  const pg = await ctx.newPage();
  pg.on("pageerror", e => ERRORS.push(page + " " + w + ": " + String(e.message).slice(0, 200)));
  await pg.goto(base + own, { waitUntil: "load", timeout: 90000 });
  if (page === OR) await pg.waitForFunction(() => { const c = document.getElementById("chatScreen"); return c && !c.classList.contains("hidden"); }, null, { timeout: 15000 }).catch(() => {});
  await sleep(page === OR ? 1600 : 900);
  return { ctx, p: pg, W, phone, S, w };
}
async function send(o, text) {
  await o.p.fill("#chatInput", text);
  await o.p.press("#chatInput", "Enter");
  await sleep(700);
}
const last = o => o.p.evaluate(() => {
  const all = document.querySelectorAll("#messageArea .oracle-msg.from-oracle"), m = all[all.length - 1];
  if (!m) return null;
  const chip = m.querySelector(".se-navc"), spk = m.querySelector(".se-spk");
  return { bubble: m.querySelector(".msg-bubble").textContent, chip: chip ? chip.textContent : null, gone: chip ? chip.classList.contains("gone") : null, spk: spk ? spk.textContent : null, pressed: spk ? spk.getAttribute("aria-pressed") : null };
});
const micState = o => o.p.evaluate(() => {
  const m = document.querySelector(".oracle-input-bar .se-mic"), wv = document.querySelector(".oracle-input-bar .se-wave"), inp = document.getElementById("chatInput");
  return m ? { pressed: m.getAttribute("aria-pressed"), wave: getComputedStyle(wv).display, ph: inp.getAttribute("placeholder"), listening: inp.parentNode.classList.contains("se-listening"), recs: window.__rec.length,
    lastAborted: window.__rec.length ? window.__rec[window.__rec.length - 1].aborted : null } : null;
});
const FINAL = text => `(() => { const r = window.__rec[window.__rec.length - 1]; const res = [{ transcript: ${JSON.stringify(text)} }]; res.isFinal = true; r.onresult({ resultIndex: 0, results: [res] }); })()`;
const oraclePosts = o => o.W.calls.filter(c => c.method === "POST" && c.p === "/api/oracle");

(async () => {
  const L = await browserLaunch();
  if (L.err) { check("a headless Chromium starts", false, L.err); finish(); return; }
  const browser = L.browser;
  const srv = await serve();
  const MFILE = MUTATE ? MUTATIONS[MUTATE][0][0] : null;
  const runs = files => !MFILE || files.indexOf(MFILE) !== -1;
  const widths = MUTATE ? [390] : [390, 1440];
  try {
    /* ── O: the Oracle ── */
    if (runs([OR, NJ, VJ])) for (const w of widths) {
      console.log("\n== O. oracle.html at " + w + " ==");
      let o = await open(browser, srv, OR, w);
      const bar = await o.p.evaluate(() => {
        const b = document.querySelector(".oracle-input-bar"), m = b.querySelector(".se-mic"), r = m ? m.getBoundingClientRect() : null;
        return { order: Array.prototype.map.call(b.children, c => c.id || c.className.split(" ")[0]), w: r && Math.round(r.width), h: r && Math.round(r.height), label: m && m.getAttribute("aria-label"),
          color: m && getComputedStyle(m).color, radius: m && getComputedStyle(m).borderTopLeftRadius, wave: getComputedStyle(b.querySelector(".se-wave")).display };
      });
      check("O1." + w + " the mic sits left of Send in the input bar, spec-20's 34 px gold circle (44 px on phones, the shared tap-target rule in css/bf-phone.css), the waveform hidden until listening",
        J(bar.order) === J(["attachFileInput", "attachBtn", "chatInput", "se-wave", "se-mic", "sendBtn"]) && bar.w === (w <= 760 ? 44 : 34) && bar.h === bar.w && bar.label === "Speak" && bar.color === "rgb(232, 196, 106)" && bar.radius === "17px" && bar.wave === "none", J(bar));
      await o.p.click(".oracle-input-bar .se-mic"); await sleep(250);
      const on = await micState(o);
      check("O2." + w + " a tap listens: pressed, \"Listening...\" in the field, the waveform shows, the browser's recognition starts", !!on && on.pressed === "true" && on.ph === "Listening..." && on.listening && on.wave === "flex" && on.recs === 1 && await o.p.evaluate(() => window.__rec[0].started), J(on));
      await o.p.evaluate(FINAL("what did my council do overnight")); await sleep(900);
      const after = await micState(o), posts1 = oraclePosts(o);
      check("O3." + w + " the final words fill the field and send; the mic resets", posts1.length === 1 && /what did my council do overnight/.test(posts1[0].body) && after.pressed === "false" && after.ph === "Speak your question to the Oracle\u2026" && !after.listening && after.wave === "none", J([after, posts1.length]));
      const a1 = await last(o);
      check("O4." + w + " Read aloud under the answer (spec-20's gold pill)", !!a1 && a1.bubble === REPLY && a1.spk === "Read aloud" && a1.pressed === "false" && a1.chip === null, J(a1));
      await o.p.click("#messageArea .oracle-msg.from-oracle:last-of-type .se-spk"); await sleep(250);
      const sp1 = await o.p.evaluate(() => ({ s: window.__speak.slice(), c: window.__cancel }));
      const a2 = await last(o);
      await o.p.click("#messageArea .oracle-msg.from-oracle:last-of-type .se-spk"); await sleep(250);
      const a3 = await last(o), c3 = await o.p.evaluate(() => window.__cancel);
      check("O5." + w + " Read aloud speaks the answer (Stop while it does) and a second tap stops it", sp1.s.length === 1 && sp1.s[0].text === REPLY && a2.pressed === "true" && a2.spk === "Stop" && a3.pressed === "false" && a3.spk === "Read aloud" && c3 > sp1.c, J([sp1, a2, a3, c3]));
      await send(o, "and what about leads?");
      await o.p.evaluate(() => { const b = document.querySelectorAll("#messageArea .se-spk"); b[0].click(); }); await sleep(200);
      await o.p.evaluate(() => { const b = document.querySelectorAll("#messageArea .se-spk"); b[1].click(); }); await sleep(200);
      const two = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#messageArea .se-spk"), b => b.getAttribute("aria-pressed")));
      await send(o, "thank you");
      const three = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#messageArea .se-spk"), b => b.getAttribute("aria-pressed")));
      check("O6." + w + " one voice at a time: starting a second stops the first, and a new message stops it", J(two) === J(["false", "true"]) && J(three) === J(["false", "false", "false"]), J([two, three]));
      await o.p.click(".oracle-input-bar .se-mic"); await sleep(200);
      await o.p.click(".oracle-input-bar .se-mic"); await sleep(250);
      const tapped = await micState(o);
      check("O7." + w + " tapping the mic again stops listening", tapped.pressed === "false" && !tapped.listening && tapped.lastAborted === true, J(tapped));
      await o.p.click(".oracle-input-bar .se-mic"); await sleep(200);
      await o.p.evaluate(() => window.__rec[window.__rec.length - 1].onerror({ error: "not-allowed" })); await sleep(250);
      const er = await micState(o), note = await o.p.evaluate(() => document.getElementById("attachNotice").textContent);
      check("O8." + w + " a refused microphone: one short line in the attach notice, and the mic resets", note === "Microphone access is off, so I cannot listen. You can type instead." && er.pressed === "false" && !er.listening, J([note, er]));
      if (w === widths[0]) {
        await o.p.click(".oracle-input-bar .se-mic"); await sleep(8400);
        const quiet = await micState(o);
        check("O9 8 seconds without words stops listening", quiet.pressed === "false" && !quiet.listening && quiet.lastAborted === true, J(quiet));
      }
      const before = o.W.calls.length;
      await o.p.click(".oracle-input-bar .se-mic"); await sleep(200);
      await o.p.evaluate(() => window.__rec[window.__rec.length - 1].onerror({ error: "no-speech" })); await sleep(300);
      check("O10." + w + " listening sends nothing to BizForce (no request while the mic is on)", o.W.calls.length === before, J(o.W.calls.slice(before)));
      /* the server's navigate */
      await send(o, "where do I see my chart");
      const sv = await last(o);
      check("O11." + w + " the server's navigate (the tool's answer) shows the chip under the answer: Going to My Chart in 3, with Cancel", !!sv && sv.bubble === "Opening My Chart for you." && /^Going to My Chart in [32]Cancel$/.test(sv.chip) && sv.spk === null, J(sv));
      await o.p.click("#messageArea .se-navc button"); await sleep(250);
      const cx = await last(o);
      await sleep(3300);
      check("O12." + w + " Cancel stops it: \"Cancelled. You stay here.\", nothing opens", cx.chip === "Cancelled. You stay here." && cx.gone === true && o.W.navs.length === 0, J([cx, o.W.navs]));
      await send(o, "send me somewhere odd");
      const odd = await last(o);
      await sleep(3300);
      check("O13." + w + " a navigate the list does not hold shows no chip and opens nothing", odd.chip === null && o.W.navs.length === 0, J([odd, o.W.navs]));
      await send(o, "where do I see my chart");
      await send(o, "thanks");
      const cs = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#messageArea .se-navc"), c => c.textContent));
      await sleep(3300);
      check("O14." + w + " a new message stops a running countdown", cs.length === 2 && cs[1] === "Cancelled. You stay here." && o.W.navs.length === 0, J([cs, o.W.navs]));
      /* the rule, last: it leaves the page */
      const postsBefore = oraclePosts(o).length;
      await send(o, "Take me to Lead Radar");
      const nv = await last(o), n1 = await o.p.evaluate(() => { const c = document.querySelectorAll("#messageArea .se-navc"); return c[c.length - 1].querySelector("em").textContent; });
      await sleep(1000);
      const n2 = await o.p.evaluate(() => { const c = document.querySelectorAll("#messageArea .se-navc"); return c[c.length - 1].querySelector("em").textContent; }).catch(() => "?");
      await sleep(1000);
      const n3 = await o.p.evaluate(() => { const c = document.querySelectorAll("#messageArea .se-navc"); return c[c.length - 1].querySelector("em").textContent; }).catch(() => "?");
      await sleep(1600);
      check("O15." + w + " \"Take me to Lead Radar\": answered with no request, \"Opening Lead Radar for you.\", Going to Lead Radar in 3, 2, 1, then Lead Radar opens in the same tab",
        oraclePosts(o).length === postsBefore && !!nv && nv.bubble === "Opening Lead Radar for you." && /^Going to Lead Radar in [32]Cancel$/.test(nv.chip) && J([n1, n2, n3]) === J(["3", "2", "1"]) && J(o.W.navs) === J(["/agents/lead-radar.html"]),
        J([nv, n1, n2, n3, o.W.navs, oraclePosts(o).length - postsBefore]));
      await o.ctx.close();
      /* one at a time, and the server's address never used */
      o = await open(browser, srv, OR, w, { offHref: true });
      await send(o, "open my chart");
      await send(o, "go to the wallet");
      const both = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#messageArea .se-navc"), c => c.textContent));
      await sleep(3400);
      check("O16." + w + " one countdown at a time: a second stops the first, and only the second opens", both.length === 2 && both[0] === "Cancelled. You stay here." && J(o.W.navs) === J(["/wallet.html"]), J([both, o.W.navs]));
      await o.ctx.close();
      o = await open(browser, srv, OR, w, { offHref: true });
      await send(o, "where do I see my chart");
      await sleep(3400);
      check("O17." + w + " the page opens the list's own address, never the one the answer sent", J(o.W.navs) === J(["/mychart.html"]), J(o.W.navs));
      await o.ctx.close();
      o = await open(browser, srv, OR, w, { speech: "no", synth: "no" });
      await send(o, "what did my council do overnight");
      const none = await o.p.evaluate(() => ({ mic: document.querySelectorAll(".se-mic, .se-wave").length, spk: document.querySelectorAll(".se-spk, .se-ra").length,
        order: Array.prototype.map.call(document.querySelector(".oracle-input-bar").children, c => c.id) }));
      check("O18." + w + " without speech recognition no mic is made at all, and without speech synthesis no Read aloud", none.mic === 0 && none.spk === 0 && J(none.order) === J(["attachFileInput", "attachBtn", "chatInput", "sendBtn"]), J(none));
      const direct = await o.p.evaluate(() => { const a = document.createElement("div"), b = document.createElement("div"); document.body.appendChild(a); document.body.appendChild(b);
        window.bfNavigate.countdown(a, { key: "wallet" }); window.bfNavigate.countdown(b, { key: "market" }); window.__ab = [a, b]; return true; });
      await sleep(1200);
      const ab = await o.p.evaluate(() => window.__ab.map(x => x.textContent));
      await sleep(2300);
      check("O19." + w + " bf-navigate.js itself keeps one countdown: a second says the first is cancelled, only the second opens", direct && ab[0] === "Cancelled. You stay here." && /^Going to Market in [21]Cancel$/.test(ab[1]) && J(o.W.navs) === J(["/marketplace.html"]), J([ab, o.W.navs]));
      await o.ctx.close();
    }

    /* ── G: the Guide ── */
    if (runs([PR, NJ, VJ])) {
      console.log("\n== G. the Guide on wallet.html at 390 ==");
      const o = await open(browser, srv, WL, 390);
      await o.p.evaluate(() => document.getElementById("tmx-presence-root").click()); await sleep(1500);
      const g = await o.p.evaluate(() => { const f = document.getElementById("tmx-guide-foot"); return f ? Array.prototype.map.call(f.children, c => c.id || c.className) : null; });
      check("G1 the mic sits left of the Guide's send button once the mist opens", !!g && J(g.slice(-3)) === J(["se-wave", "se-mic", "tmx-guide-send"]), J(g));
      await o.p.fill("#tmx-guide-input", "take me to the market");
      await o.p.evaluate(() => document.getElementById("tmx-guide-send").click()); await sleep(900);
      const ans = await o.p.evaluate(() => { const a = document.getElementById("tmx-guide-answer"); const c = a.querySelector(".se-navc"); return { note: (a.querySelector(".tmx-guide-note") || {}).textContent, chip: c ? c.textContent : null }; });
      check("G2 the Guide's answer: \"Opening Market for you.\" and Going to Market in 3 with Cancel", ans.note === "Opening Market for you." && /^Going to Market in [32]Cancel$/.test(ans.chip), J(ans));
      await o.p.evaluate(() => document.getElementById("tmx-presence-root").click()); await sleep(3500);
      const shut = await o.p.evaluate(() => { const c = document.querySelector("#tmx-guide-answer .se-navc"); return c ? c.textContent : null; });
      check("G3 closing the mist cancels the countdown; nothing opens", shut === "Cancelled. You stay here." && o.W.navs.length === 0, J([shut, o.W.navs]));
      await o.ctx.close();
    }

    /* ── T and F: the trust page and the Trust link ── */
    if (runs([TRU, LF])) for (const [w, signedOut] of (MUTATE ? [[390, true]] : [[390, true], [1440, true], [390, false]])) {
      console.log("\n== T. trust.html at " + w + (signedOut ? ", signed out" : ", signed in") + " ==");
      const o = await open(browser, srv, TRU, w, { signedOut });
      const t = await o.p.evaluate(() => ({ cards: Array.prototype.map.call(document.querySelectorAll(".card.tc .t"), e => e.textContent), how: document.querySelectorAll(".card.tc details").length,
        link: (document.querySelector(".card.tc a.outl") || {}).getAttribute && document.querySelector(".card.tc a.outl").getAttribute("href"),
        foot: Array.prototype.map.call(document.querySelectorAll(".bf-legal-footer nav a"), a => a.textContent + " " + a.getAttribute("href")), wide: document.documentElement.scrollWidth <= innerWidth }));
      check("T1." + w + (signedOut ? "o" : "i") + " the four cards, the privacy link, the Trust link beside Privacy, nothing wider than the screen",
        J(t.cards) === J(["ENCRYPTED", "NEVER SOLD", "TERMAXIMUS GUARDS YOU", "QUESTIONS"]) && t.how === 2 && t.link === "/privacy.html" && t.wide &&
        J(t.foot) === J(["Terms /terms", "Privacy /privacy", "Trust /trust.html", "Refunds /refund", "Contact /contact", "Your data /your-data.html"]), J(t));
      const toggles = [];
      for (let i = 0; i < t.how; i++) {
        const sel = ".card.tc details >> nth=" + i;
        await o.p.locator(sel + " >> summary").click(); await sleep(200);
        const opened = await o.p.locator(sel).evaluate(d => d.open && getComputedStyle(d.querySelector("p")).display !== "none");
        await o.p.locator(sel + " >> summary").click(); await sleep(200);
        const closed = await o.p.locator(sel).evaluate(d => !d.open);
        toggles.push(opened && closed);
      }
      check("T2." + w + (signedOut ? "o" : "i") + " each How opens and closes", toggles.length === 2 && toggles.every(Boolean), J(toggles));
      check("T3." + w + (signedOut ? "o" : "i") + " the page calls nothing of its own (signed in, only the shared footer's terms check and the language script's one read of the member's settings, as on every page)", o.W.calls.filter(c => c.p !== "/api/me/terms" && c.p !== "/api/user/preferences").length === 0 && o.W.calls.filter(c => c.p === "/api/user/preferences").length <= 1 /* LANG 2026-12-26: + that one read, once a session. BEFORE only the terms check */ && (signedOut ? o.W.calls.length === 0 : true), J(o.W.calls.map(c => c.p)));
      await o.ctx.close();
    }
    if (runs([LF])) {
      const o = await open(browser, srv, CT, 390, { signedOut: true });
      const f = await o.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll(".bf-legal-footer nav a"), a => a.textContent));
      check("F1 another page's footer: Terms, Privacy, Trust, Refunds, Contact, Your data", J(f) === J(["Terms", "Privacy", "Trust", "Refunds", "Contact", "Your data"]), J(f));
      await o.ctx.close();
    }

    /* ── M: the Market box ── */
    if (runs([MK])) for (const signedOut of [false, true]) {
      console.log("\n== M. marketplace.html, " + (signedOut ? "signed out" : "signed in") + " ==");
      const o = await open(browser, srv, MK, 1440, { signedOut });
      if (signedOut) { check("M0o signed out, the Market page sends the visitor to app.html as before, so its box is for signed-in visitors (the route itself takes signed-out searches, S2 in checkStageE)", J(o.W.navs) === J(["/app.html"]), J(o.W.navs)); await o.ctx.close(); continue; }
      const sent = () => o.W.calls.filter(c => c.p === "/api/market-searches");
      await o.p.type("#searchInput", "na", { delay: 90 }); await sleep(1800);
      const s0 = sent().length;
      await o.p.type("#searchInput", "tural oil", { delay: 90 });
      const s1 = sent().length;
      await sleep(1800);
      const s2 = sent().map(c => [c.body, c.auth]);
      await o.p.press("#searchInput", "Enter"); await sleep(600);
      const s3 = sent().length;
      await o.p.type("#searchInput", " x", { delay: 60 }); await o.p.press("#searchInput", "Enter"); await sleep(1900);
      const s4 = sent().map(c => c.body);
      const box = await o.p.evaluate(() => document.getElementById("searchInput").value);
      check("M1" + (signedOut ? "o" : "i") + " only the settled search goes: none under 3 characters or while typing, one 1.5 s after the last key, Enter once, the same text not twice" + (signedOut ? ", with no sign-in" : ", with the member's sign-in"),
        s0 === 0 && s1 === 0 && s2.length === 1 && s2[0][0] === "{\"q\":\"natural oil\"}" && (signedOut ? !s2[0][1] : s2[0][1] === "Bearer " + TOKEN) && s3 === 1 && J(s4) === J(["{\"q\":\"natural oil\"}", "{\"q\":\"natural oil x\"}"]) && box === "natural oil x", J([s0, s1, s2, s3, s4, box]));
      await o.ctx.close();
    }

    /* ── W: the wallet's referral line ── */
    if (runs([WL, TG])) for (const ref of [false, true]) {
      console.log("\n== W. wallet.html, referrals " + (ref ? "available" : "not available") + " ==");
      const o = await open(browser, srv, WL, 390, { ref });
      await sleep(600);
      const r = await o.p.evaluate(() => { const c = document.getElementById("seReferralEarn"); const tips = Array.prototype.map.call(document.querySelectorAll(".tmx-guide-list li"), l => l.textContent);
        return { shown: !!c && getComputedStyle(c).display !== "none", text: c && c.querySelector(".earn-text").textContent, cards: document.querySelectorAll(".earn-card").length, tip: tips.filter(t => /Invite a member/.test(t)) }; });
      check("W1" + (ref ? "a" : "n") + (ref ? " available: the card \"Invite a member / 250 BizCash when their first month's membership clears\" and the Guide's line, once" : " not available: the section and the Guide's tips exactly as before"),
        ref ? (r.shown && r.text === "Invite a member250 BizCash when their first month's membership clears" && r.tip.length === 1 && /active\. Invite a member: 250 BizCash when their first month's membership clears\.$/.test(r.tip[0]))
          : (!r.shown && r.tip.length === 0 && r.cards === 3), J(r));
      await o.ctx.close();
    }

    check("N1 no page error on any page", ERRORS.length === 0, J(ERRORS));
    check("N2 no request left for any other host", OTHER_HOSTS === 0, J(OTHER_SEEN));
  } catch (e) {
    check("the check ran to the end", false, e && e.stack ? e.stack.split("\n").slice(0, 4).join(" | ") : e);
  }
  await browser.close().catch(() => {});
  srv.close();
  finish();
})();
