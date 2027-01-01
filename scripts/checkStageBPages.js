"use strict";
// LANG 2026-12-26: sw.js SHELL_REV "la1" (the app's languages). BEFORE: "sl1"
// MUSIC 2026-12-31: sw.js SHELL_REV "snd1" (music and sounds). BEFORE: "ft2"
// FT2 2026-12-31: sw.js SHELL_REV "ft2" (one support bag, the lit guest layout, the Executive Agent footer). BEFORE: "ft1"
// FT 2026-12-30: sw.js SHELL_REV "ft1" (the finishing touches). BEFORE: "fix2"
// FIX2 2026-12-29: sw.js SHELL_REV "fix2" (the owner's eight items). BEFORE: "fix1"
// FIX1 2026-12-28: sw.js SHELL_REV "fix1" (Back and a tap outside close every sheet, and the fixes with them). BEFORE: "bg2"
// BAGF 2026-12-28: sw.js SHELL_REV "bg2" (the support bag on a Live reacts only to confirmed USD). BEFORE: "bg1"
// BAG 2026-12-28: sw.js SHELL_REV "bg1" (the support bag on a Live, real USD only). BEFORE: "gf1"
// GIFT 2026-12-28: sw.js SHELL_REV "gf1" (live gifts). BEFORE: "lf1"
// LANGF 2026-12-27: sw.js SHELL_REV "lf1" (the last of the app's own words). BEFORE: "la1"
// SL 2026-12-26: sw.js SHELL_REV "sl1" (Signal Lift on your own posts and in Settings). BEFORE: "pol1"
// POL 2026-12-25: sw.js SHELL_REV "pol1" (the loading screen, the header photo, the theme, the profile's Side look, the help card). BEFORE: "snh1"
/* ════════════════════════════════════════════════════════════════════════
   checkStageBPages.js — SB (Dec 21 2026): the SB pages in headless Chromium.

   SB 2026-12-21: a new check. BEFORE: none.

   oracle.html, lessons.html, dashboard.html and sw.js, the check's copies,
   served here; the API host is answered by this check (checkOraclePhone's
   fixtures plus the SB routes) and every other host is refused. No sign-in,
   no network, no model, no web search.

     O  oracle.html at 390 and 1440: MORNING BRIEF after MONEY NOW with its
        three dots; the ALERT cards (Fix it marks seen and opens the fix; a
        link that is not this site's own path has no button); none for
        {available:false}; an answer's READ chips above the reply (unknown
        reads dropped), READ: THE WEB opening the Sources sheet (only http(s)
        links, text as text, a new tab), the sheet closing by X, Escape and a
        tap outside with focus back on the chip; NEXT BEST MOVE; TERMAXIMUS
        PROPOSES: Not now, Change then Send change (an empty change is not
        sent), Approve, a failure keeps the buttons, a 409 shows the decided
        state; no card for a decided proposal; a plain reply gets none of these
     L  lessons.html at 390 and 1440: no ?view keeps Lessons; ?view= opens
        each view; Freedom's card, What the gap means (no visitors row), the
        goal ledger; the sheet for the freedom number and Add a goal (X, a tap
        outside, Escape; focus back; errors shown in the sheet); the unset
        state; a 503's text; Connections' rows, open and close, Check again,
        Run check now and its 429; Activate's readiness, ACTIVATE BIZFORCE and
        Pause, the brief time, Alerts and Phone notifications (a failed save
        reverts); Activate unavailable
     D  dashboard.html: the Freedom card right after Lessons. ACT 2026-12-22: the Freedom card is gone, and Activate's
        readiness, ACTIVATE BIZFORCE and Pause with it; the brief time, Alerts and Phone notifications are Settings rows
        with Council active (scripts/checkActivatePage.js checks the Activate card). BEFORE: D held the card.
     W  sw.js in a sandbox: a push keeps only this site's own path; a tap
        opens it in an open window or a new one; no url keeps the old "/"
     N  nothing traps: after each page's flows nothing covers the page, and no
        page error

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const vm = require("vm");
const H = require("./_p21Harness");

const OR = "oracle.html", LS = "lessons.html", DB = "dashboard.html", SW = "sw.js";
const MUTATIONS = {
  "brief-before-money": [[OR, "      var anchor = document.getElementById(\"saMoneyNow\") || greetingWrap;", "      var anchor = greetingWrap;"]],
  "brief-levels-flat": [[OR, "          var dot = sbEl(\"i\", SB_LEVEL[l && l.level] || null);", "          var dot = sbEl(\"i\", null);"]],
  "brief-as-html": [[OR, "          li.appendChild(sbEl(\"span\", null, String((l && l.text) || \"\")));", "          var sp = sbEl(\"span\"); sp.innerHTML = String((l && l.text) || \"\"); li.appendChild(sp);"]],
  "brief-when-unavailable": [[OR, ".then(function (data) { if (data && data.available !== false) sbRenderToday(data); })", ".then(function (data) { if (data) sbRenderToday(data); })"]],
  "alert-any-link": [[OR, "      return typeof link === \"string\" && /^\\/(?!\\/)[A-Za-z0-9._~\\-\\/?=&%]*$/.test(link) ? link : null;", "      return typeof link === \"string\" ? link : null;"]],
  "alert-not-seen": [[OR, "            sbFetch(\"/api/council/alerts/\" + encodeURIComponent(a.id) + \"/seen\", { method: \"POST\", keepalive: true }).catch(function () {});\n", ""]],
  "reads-unfiltered": [[OR, "var reads = Array.isArray(data.reads) ? data.reads.filter(function (r) { return SB_READ_LABELS[r]; }) : [];", "var reads = Array.isArray(data.reads) ? data.reads : [];"]],
  "reads-after-reply": [[OR, "        wrap.insertBefore(row, bubble || null);", "        wrap.appendChild(row);"]],
  "source-any-url": [[OR, "      try { var u = new URL(String(url)); return (u.protocol === \"https:\" || u.protocol === \"http:\") ? u.href : null; } catch (e) { return null; }", "      return String(url);"]],
  "source-same-tab": [[OR, "        a.href = href; a.target = \"_blank\"; a.rel = \"noopener noreferrer\";", "        a.href = href;"]],
  "sheet-no-escape": [[OR, "      if (e.key === \"Escape\" && !sheet.hidden) { e.stopPropagation(); closeSources(); }", "      if (false) { closeSources(); }"]],
  "sheet-no-outside": [[OR, "    scrim.addEventListener(\"click\", closeSources);\n", ""]],
  "sheet-focus-lost": [[OR, "      if (sheetFrom && sheetFrom.focus) sheetFrom.focus({ preventScroll: true });\n", ""]],
  "nbm-dropped": [[OR, "        wrap.appendChild(nbm);\n", ""]],
  "prop-any-status": [[OR, "if (data.proposal && data.proposal.id && data.proposal.status === \"pending\") wrap.appendChild(proposalCard(data.proposal));", "if (data.proposal && data.proposal.id) wrap.appendChild(proposalCard(data.proposal));"]],
  "change-sends-at-once": [[OR, "        if (!card.classList.contains(\"edit\")) {\n          card.classList.add(\"edit\"); ch.textContent = \"Send change\";\n          input.focus();\n          return;\n        }\n", ""]],
  "change-empty-sent": [[OR, "        if (!note) { sbToast(\"Type what should change.\"); input.focus(); return; }\n", ""]],
  "later-wrong-route": [[OR, "      no.addEventListener(\"click\", function () { decide(\"later\", {}, \"\"); });", "      no.addEventListener(\"click\", function () { decide(\"approve\", {}, \"\"); });"]],
  "fail-drawn-done": [[OR, "            sbToast((res.d && res.d.error) ? String(res.d.error) : \"That did not save. Try again.\");", "            card.classList.add(\"done\");"]],
  "decided-409-ignored": [[OR, "            if (res.status === 409 && res.d && res.d.proposal && shown(res.d.proposal.status)) return;\n", ""]],
  "appendmsg-no-return": [[OR, "      return wrap;   // SB 2026-12-21: returned for window.sbAnswer. BEFORE: returned nothing.\n", ""]],
  "lessons-default-freedom": [[LS, "sbShowView(new URLSearchParams(window.location.search).get(\"view\") || \"lessons\");", "sbShowView(new URLSearchParams(window.location.search).get(\"view\") || \"freedom\");"]],
  "view-ignored": [[LS, "sbShowView(new URLSearchParams(window.location.search).get(\"view\") || \"lessons\");", "sbShowView(\"lessons\");"]],
  // ACT 2026-12-22: one segment row now. BEFORE "segments-not-shared" (the #bseg, #aseg selector).
  "segment-not-pressed": [[LS, "    x.setAttribute(\"aria-pressed\", x.getAttribute(\"data-a\") === view ? \"true\" : \"false\");", "    x.setAttribute(\"aria-pressed\", \"false\");"]],
  "visitors-row": [[LS, "    line(\"That is about\", m.per_day.toLocaleString(\"en-US\") + \" a day\");\n", "    line(\"That is about\", m.per_day.toLocaleString(\"en-US\") + \" a day\");\n    line(\"Visitors needed at your rate\", String(m.visitors_needed));\n"]],
  "goal-title-html": [[LS, "  t.appendChild(el(\"span\", null, String(g.title || \"\")));", "  var tt = el(\"span\"); tt.innerHTML = String(g.title || \"\"); t.appendChild(tt);"]],
  "pace-dropped": [[LS, "  if (g.pace === \"behind\") t.appendChild(el(\"em\", \"be\", \"BEHIND\"));\n", ""]],
  "freedom-dollars-not-cents": [[LS, "req = api(\"/api/freedom\", { method: \"PUT\", body: { freedom_cents: Math.round(dollars * 100) } });", "req = api(\"/api/freedom\", { method: \"PUT\", body: { freedom_cents: Math.round(dollars) } });"]],
  "goal-always-count": [[LS, "unit: monthly ? \"usd_month\" : (money ? \"usd\" : \"count\")", "unit: \"count\""]],
  "goal-empty-sent": [[LS, "    if (!title) return sbSheetError(\"Name your goal.\");\n", ""]],
  "sheet-error-closes": [[LS, "      if (!res.ok) return sbSheetError(res.d && res.d.error ? String(res.d.error) : \"That did not save. Try again.\");\n", "      if (!res.ok) { sbCloseSheet(); return; }\n"]],
  "gs-no-escape": [[LS, "  if (e.key === \"Escape\" && !document.getElementById(\"gs\").hidden) { e.stopPropagation(); sbCloseSheet(); }", "  if (false) { sbCloseSheet(); }"]],
  "gs-no-outside": [[LS, "<div class=\"bk\" data-gx></div>", "<div class=\"bk\"></div>"]],
  "gs-focus-lost": [[LS, "  if (sbSheetFrom && document.body.contains(sbSheetFrom)) sbSheetFrom.focus({ preventScroll: true });\n", ""]],
  "unknown-as-healthy": [[LS, "unknown: { c: \"u\", t: \"UNKNOWN\" } };", "unknown: { c: \"\", t: \"HEALTHY\" } };"]],
  "conn-stays-open": [[LS, "    var open = row.classList.toggle(\"open\");\n    head.setAttribute(\"aria-expanded\", open ? \"true\" : \"false\");", "    row.classList.add(\"open\");\n    head.setAttribute(\"aria-expanded\", \"true\");"]],
  "check-again-missing": [[LS, "  if (c.status === \"needs\") {", "  if (false) {"]],
  "run-429-generic": [[LS, "      if (!res.ok) { toast(res.d && res.d.error ? String(res.d.error) : \"The check did not run. Try again.\"); return; }", "      if (!res.ok) { toast(\"The check did not run. Try again.\"); return; }"]],
  // ACT 2026-12-22: Council active in Settings sends the zone. BEFORE: ACTIVATE BIZFORCE did (sbSetActive).
  "activate-no-zone": [[LS, "    if (next) { try { var tz = Intl.DateTimeFormat().resolvedOptions().timeZone; if (tz) body.timezone = String(tz).slice(0, 64); } catch (e) { /* the saved zone stays */ } }\n", ""]],
  "pause-sends-true": [[LS, "    var body = { active: next };", "    var body = { active: true };"]],
  "brief-time-no-revert": [[LS, ".catch(function () { sel.disabled = false; sel.value = before; sbActNote(", ".catch(function () { sel.disabled = false; sbActNote("]],
  "switch-no-revert": [[LS, "        b.setAttribute(\"aria-checked\", next ? \"false\" : \"true\");\n        b.disabled = false;\n        sbActNote(", "        b.disabled = false;\n        sbActNote("]],
  // ACT 2026-12-22: BEFORE "readiness-all-ok" (the readiness list is gone) and "dash-card-gone" (the Freedom card is gone).
  "activate-view-dropped": [[LS, "  if (view === \"activate\") view = \"settings\";", "  if (false) view = \"settings\";"]],
  "dash-freedom-card-back": [[DB, "<!-- ACT 2026-12-22: the Freedom card removed", "<div class=\"bf-feature-card card bf-card\" data-card=\"freedom\"><a href=\"/lessons.html?view=freedom\" class=\"bf-btn\">Open Freedom</a></div>\n<!-- ACT 2026-12-22: the Freedom card removed"]],
  "sw-any-url": [[SW, "  var url = (typeof data.url === \"string\" && /^\\/(?!\\/)/.test(data.url)) ? data.url : \"/\";", "  var url = typeof data.url === \"string\" ? data.url : \"/\";"]],
  "sw-click-ignores-url": [[SW, "          if (target !== \"/\" && \"navigate\" in c) {", "          if (false) {"]],
  "sw-open-root": [[SW, "        return self.clients.openWindow(target);", "        return self.clients.openWindow(\"/\");"]]
};
const T = H.setup(__filename, MUTATIONS, [OR, LS, DB, SW]);
const { FILES, check, finish, J, MUTATE } = T;
/* One mutation's run covers only the file it changes, at 390: sw.js and dashboard.html need no browser. A full run covers
   both pages at 390 and 1440. */
const ONLY = MUTATE && MUTATIONS[MUTATE] ? MUTATIONS[MUTATE][0][0] : null;
const RUN_OR = !ONLY || ONLY === OR, RUN_LS = !ONLY || ONLY === LS;
const SIZES = ONLY ? [[390, 844]] : [[390, 844], [1440, 900]];
const FE = H.FRONTEND;

/* ══ the world: checkOraclePhone's fixtures for the Oracle, and the SB routes ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const FIX = (() => { const t = fs.readFileSync(path.join(__dirname, "checkOraclePhone.js"), "utf8"); const m = /\nconst FIX = (\{.*\});\n/.exec(t); return m ? JSON.parse(m[1]) : null; })();
const MN = { available: true, week_start: "2026-12-21", gap_cents: 380000, moves: [{ title: "Post the herb bundle", agent_type: "social", why: "Your bundle sold twice.", estimate_cents: 30000, estimate_label: "about $300/mo" }] };
const BRIEF = { id: "5b000000-0000-4000-8000-000000000001", brief_date: "2026-12-22", created_at: "2026-12-22T15:00:00.000Z", lines: [
  { text: "2 orders came in overnight, $136 together.", level: "ok" },
  { text: "<i>Your Sales agent</i> has a draft waiting for you.", level: "attention" },
  { text: "Your Bluesky connection needs a fix.", level: "problem" }] };
const ALERTS = [
  { id: "5b000000-0000-4000-8000-0000000000a1", kind: "connection", body: "Your Bluesky connection needs you.", link: "/lessons.html?view=connections", created_at: "2026-12-22T11:12:00Z" },
  { id: "5b000000-0000-4000-8000-0000000000a2", kind: "hot_lead", body: "A hot lead is waiting.", link: "//evil.example/x", created_at: "2026-12-22T10:00:00Z" }];
const PID = n => "5b000000-0000-4000-8000-0000000001" + String(n).padStart(2, "0");
const prop = (n, status) => ({ id: PID(n), agent_type: "sales", action: "Have your Sales agent draft a two-item bundle listing at $89.", details: {}, status: status || "pending", member_note: null, resurface_on: null, created_at: "2026-12-22T15:00:00Z" });
const ANSWER = n => ({ reply: "You sold 41 at an average of $68.", message_id: "5b000000-0000-4000-8000-0000000002" + String(n).padStart(2, "0"),
  reads: ["read_orders", "read_goals", "read_secrets"], next_best_move: "Bundle War Horse Xtreme with the book.", proposal: prop(n),
  web_sources: [{ title: "<b>Bundles</b> lift order value", url: "https://example.test/bundles" }, { title: "bad", url: "javascript:alert(1)" }] });
const FREEDOM = { freedom_cents: 620000, now_cents: 284000, gap_cents: 336000, percent: 46,
  means: { orders_needed: 50, per_day: 2, visitors_needed: null, avg_order_cents: 6800, conversion: null }, measured_orders: 41, now_reason: null,
  goals: [{ id: "5b000000-0000-4000-8000-000000000301", title: "War Horse Xtreme to $3,000/mo", target_value: 3000, unit: "usd_month", deadline: "2027-03-31", source: "revenue_month", status: "active", progress: 2790, percent: 93, pace: "on", created_at: "2026-12-01T00:00:00Z" },
    { id: "5b000000-0000-4000-8000-000000000302", title: "<img src=x onerror=\"window.__xss=1\">100 book copies sold", target_value: 100, unit: "count", deadline: "2027-02-28", source: "manual", status: "active", progress: 22, percent: 22, pace: "behind", created_at: "2026-12-01T00:00:00Z" },
    { id: "5b000000-0000-4000-8000-000000000303", title: "Done goal", target_value: 1, unit: "count", deadline: null, source: "manual", status: "done", progress: 1, percent: 100, pace: null, created_at: "2026-12-01T00:00:00Z" }] };
const UNSET = { freedom_cents: null, now_cents: null, gap_cents: null, percent: null, means: { orders_needed: null, per_day: null, visitors_needed: null, avg_order_cents: null, conversion: null }, measured_orders: null, now_reason: "no store is connected", goals: [] };
const CONNS = [
  { service: "bluesky", label: "Bluesky", status: "healthy", detail: "Powers: Lead Radar replies and your posts on Bluesky. Everything is answering normally.", powers: "Lead Radar replies.", page: "/agents/social.html", checked_at: null },
  { service: "mastodon", label: "Mastodon", status: "needs", detail: "Powers: Your posts on Mastodon. Its sign-in no longer works.", powers: "Your posts on Mastodon.", page: "/agents/social.html", checked_at: null },
  { service: "store:etsy", label: "Etsy shop", status: "off", detail: "Powers: Your store orders. It is disconnected. Reconnect to turn it back on.", powers: "Your store orders.", page: "/store-agent.html", checked_at: null },
  { service: "youtube", label: "YouTube", status: "unknown", detail: null, powers: "Lead Radar video search.", page: "/agents/social.html", checked_at: null }];
const ACT = { active: false, activated_at: null, paused_at: null, brief_time: "07:00", timezone: "America/Los_Angeles", alerts: true, push: true, updated_at: null };
const READY = { freedom_set: true, freedom_cents: 620000, council: { enabled: 6, agents: ["sales", "seo", "content", "store", "social", "rd"] }, connections: { healthy: 1, total: 4 }, approvals: true };
function answer(W, S, method, p, body) {
  if (method !== "GET") W.writes.push({ method, p, body });
  if (S.fail && S.fail(method, p)) return [500, { error: "stub failure" }];
  if (p === "/api/money-now" && method === "GET") return [200, MN];
  if (p === "/api/council/today") return S.today || [200, { brief: BRIEF, alerts: ALERTS }];
  if (/^\/api\/council\/alerts\/[^/]+\/seen$/.test(p)) return [200, { seen: true }];
  if (p === "/api/oracle" && method === "POST") { W.modelCalls++; const q = S.answers || []; return [200, q.length ? q.shift() : { reply: "Plain words.", message_id: "5b000000-0000-4000-8000-000000000299" }]; }
  if (p === "/api/oracle" && method === "GET") return [200, { messages: [] }];
  const dec = /^\/api\/termaximus\/proposals\/([^/]+)\/(approve|change|later)$/.exec(p);
  if (dec) {
    if (S.decide) { const r = S.decide(dec[2]); if (r) return r; }
    return [200, { proposal: Object.assign(prop(0), { id: decodeURIComponent(dec[1]), status: dec[2] === "later" ? "later" : "dispatched" }) }];
  }
  if (p === "/api/oracle/knowledge" && method === "GET") return [200, { groups: { chart: [], business: [], told: [], learned: [] } }];
  if (p === "/api/oracle/invocation") return [404, { error: "not in this harness" }];
  if (p === "/api/calendar/events") return [200, { events: [] }];
  if (p === "/api/lessons" && method === "GET") return [200, { weeks: [], lessons: [], scores: [] }];
  if (p === "/api/learning-settings") return [200, { analytics_autonomy: false }];
  if (p === "/api/agent-autonomy") return [200, { autonomy: [] }];
  if (p === "/api/freedom") { if (method === "GET") { W.freedomGets = (W.freedomGets || 0) + 1; return S.freedom || [200, FREEDOM]; } return [200, { freedom_cents: body && body.freedom_cents, updated_at: "2026-12-22T15:00:00Z" }]; }
  if (p === "/api/goals" && method === "POST") return S.goalPost || [201, { goal: Object.assign({ id: PID(90) }, body) }];
  if (p === "/api/connections/health") return S.conns || [200, { connections: CONNS }];
  if (p === "/api/connections/health/run") return S.run || [200, { connections: CONNS, checked_at: "2026-12-22T15:00:00Z" }];
  if (p === "/api/activation") {
    if (method === "GET") return S.act || [200, { activation: ACT, readiness: READY }];
    if (S.actFail && S.actFail(body)) return [500, { error: "That did not save." }];
    W.act = Object.assign({}, W.act || ACT, body);
    if (body && body.active === true) W.act.activated_at = "2026-12-22T15:00:00Z";
    return [200, { activation: W.act }];
  }
  if (p === "/api/push/public-key") return [200, { publicKey: "BAAA" }];
  if (p === "/api/push/subscribe") return [200, { ok: true }];
  if (FIX && FIX[p] && method === "GET") return [200, FIX[p]];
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
  S = S || {};   // kept on the page's handle, so a flow can change the stub mid-way
  const W = { writes: [], modelCalls: 0 };
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block", timezoneId: "America/Los_Angeles" });
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith("http://127.0.0.1:")) return route.continue();
    if (u.startsWith(API)) {
      if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = rq.postData(); }
      const [code, b] = answer(W, S, rq.method(), new URL(u).pathname, body);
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
  return { ctx, p: pg, errors, W, phone, S };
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
const covered = p => p.evaluate(() => {
  // nothing traps: the middle of the screen is page content, not a leftover sheet, scrim or backdrop
  const e = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
  const bad = e && e.closest("#sbScrim:not([hidden]), #sbSources:not([hidden]), #gs:not([hidden]), #oracleProfilePanel.is-open, .tst.on, #saToast.on");
  return { free: !!e && !bad, at: e ? (e.id || e.className || e.tagName) : null };
});
const lastMsg = ".oracle-msg.from-oracle:last-of-type";
async function send(o, text) {
  const n = await o.p.evaluate(() => document.querySelectorAll(".oracle-msg.from-oracle").length);
  await o.p.fill("#chatInput", text);
  await tap(o, "#sendBtn");
  await o.p.waitForFunction(k => document.querySelectorAll(".oracle-msg.from-oracle").length > k && !document.getElementById("sendBtn").disabled, n, { timeout: 8000 }).catch(() => {});
  await sleep(300);
}
const propState = p => p.evaluate(sel => { const m = document.querySelector(sel), c = m && m.querySelector(".sb-prop"); if (!c) return null;
  return { cls: c.className, st: c.querySelector(".sb-st").textContent, ch: c.querySelectorAll(".sb-r button")[1].textContent, chgShown: getComputedStyle(c.querySelector(".sb-chg")).display !== "none",
    rowShown: getComputedStyle(c.querySelector(".sb-r")).display !== "none", disabled: Array.prototype.some.call(c.querySelectorAll(".sb-r button"), b => b.disabled) }; }, lastMsg);
const sheetOpen = p => p.evaluate(() => { const a = document.activeElement; return { open: !document.getElementById("sbSources").hidden, scrim: !document.getElementById("sbScrim").hidden, act: a ? (a.id || a.textContent.trim().slice(0, 20)) : null,
  profile: document.getElementById("oracleProfilePanel").classList.contains("is-open") }; });

async function oracleFlows(browser, srv, w, h, R) {
  const r = R["o" + w] = {};
  const o = await open(browser, srv, OR, w, h, { answers: [ANSWER(1), ANSWER(2), ANSWER(3), ANSWER(4), Object.assign(ANSWER(5), { proposal: prop(5, "dispatched") }), { reply: "Plain words.", message_id: "5b000000-0000-4000-8000-000000000298" }],
    decide: kind => (o && o.S.failNext) ? (o.S.failNext = false, [500, { error: "stub failure" }]) : (o && o.S.decided && kind === "approve") ? (o.S.decided = false, [409, { error: "This proposal was already decided.", proposal: Object.assign(prop(0), { status: "dispatched" }) }]) : null });
  const p = o.p;
  await watchToasts(p, "saToast");
  await p.waitForSelector("#sbBrief", { timeout: 6000 }).catch(() => {});
  await p.waitForSelector("#saMoneyNow", { timeout: 6000 }).catch(() => {});
  await sleep(300);
  r.feed = await p.evaluate(() => { const area = document.getElementById("messageArea"), g = document.getElementById("greetingMsg").parentNode;
    const kids = Array.prototype.slice.call(area.children).filter(c => getComputedStyle(c).display !== "none" || c.id === "sbAlerts");
    const order = []; Array.prototype.forEach.call(area.querySelectorAll(":scope > *, #sbAlerts > *"), c => { if (c === g) order.push("greet"); else if (c.id === "saMoneyNow") order.push("mn"); else if (c.id === "sbBrief") order.push("brief"); else if (c.classList.contains("sb-alert")) order.push("alert"); });
    const b = document.getElementById("sbBrief");
    return { order: order.join(","), kids: kids.length, head: b ? b.querySelector(".sb-hd b").textContent : null, when: b ? b.querySelector(".sb-hd span").textContent : null,
      dots: b ? Array.prototype.map.call(b.querySelectorAll("li i"), i => i.className) : [], lines: b ? Array.prototype.map.call(b.querySelectorAll("li span"), s => s.textContent) : [], italic: b ? !!b.querySelector("li span i") : null,
      alerts: Array.prototype.map.call(document.querySelectorAll(".sb-alert"), a => ({ label: a.querySelector("b").textContent, text: a.textContent, btn: a.querySelector("button") ? a.querySelector("button").textContent : null })) }; });
  // an answer with everything
  STEP = "answer 1";
  await send(o, "How do I get War Horse to $3,000 a month?");
  r.ans = await p.evaluate(sel => { const m = document.querySelector(sel), b = m.querySelector(".msg-bubble"), rd = m.querySelector(".sb-reads");
    return { reads: rd ? Array.prototype.map.call(rd.children, c => c.tagName + ":" + c.textContent) : null, before: !!rd && !!(rd.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING),
      nbm: m.querySelector(".sb-nbm") ? m.querySelector(".sb-nbm").textContent : null, nbmAfter: !!m.querySelector(".sb-nbm") && !!(b.compareDocumentPosition(m.querySelector(".sb-nbm")) & Node.DOCUMENT_POSITION_FOLLOWING),
      prop: m.querySelector(".sb-prop") ? { hd: m.querySelector(".sb-prop .sb-hd").textContent, p: m.querySelector(".sb-prop p").textContent, small: m.querySelector(".sb-prop small").textContent,
        btns: Array.prototype.map.call(m.querySelectorAll(".sb-prop .sb-r button"), x => x.textContent) } : null }; }, lastMsg);
  // the Sources sheet: X, Escape, a tap outside; focus back on the chip
  STEP = "sources";
  const chip = lastMsg + " .sb-reads button";
  await tap(o, chip);
  r.srcOpen = await sheetOpen(p);
  r.srcLinks = await p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#sbSourcesList a"), a => ({ text: a.firstChild.textContent, href: a.getAttribute("href"), target: a.target, rel: a.rel, html: !!a.querySelector("b") })));
  await tap(o, "#sbSourcesX");
  r.srcX = await sheetOpen(p);
  await tap(o, chip);
  await p.keyboard.press("Escape"); await sleep(300);
  r.srcEsc = await sheetOpen(p);
  await tap(o, chip);
  STEP = "outside";
  if (o.phone) await p.touchscreen.tap(Math.round(w / 2), 30); else await p.mouse.click(Math.round(w / 2), 30);
  await sleep(400);
  r.srcOut = await sheetOpen(p);
  // Not now
  STEP = "later";
  await tap(o, lastMsg + " .sb-prop .sb-r button:nth-child(3)");
  await waitFor(() => o.W.writes.some(x => /\/later$/.test(x.p)), 4000);
  r.later = await propState(p);
  // Change, then Send change
  STEP = "change";
  await send(o, "And the book?");
  o.W.writes.length = 0;
  await tap(o, lastMsg + " .sb-prop .sb-r button:nth-child(2)");
  r.chg1 = Object.assign(await propState(p), { writes: o.W.writes.length, focus: await p.evaluate(() => document.activeElement && document.activeElement.tagName) });
  await tap(o, lastMsg + " .sb-prop .sb-r button:nth-child(2)");
  r.chgEmpty = { writes: o.W.writes.length, toasts: await toasts(p) };
  await p.fill(lastMsg + " .sb-prop .sb-chg input", "price $95");
  await tap(o, lastMsg + " .sb-prop .sb-r button:nth-child(2)");
  await waitFor(() => o.W.writes.some(x => /\/change$/.test(x.p)), 4000);
  r.chg2 = Object.assign(await propState(p), { writes: o.W.writes.map(x => x.p.replace(/^.*proposals\//, "") + " " + JSON.stringify(x.body)) });
  // Approve
  STEP = "approve";
  await send(o, "Do it.");
  o.W.writes.length = 0;
  await tap(o, lastMsg + " .sb-prop .sb-r .sb-ap");
  await waitFor(() => o.W.writes.some(x => /\/approve$/.test(x.p)), 4000);
  await sleep(300);
  r.ap = Object.assign(await propState(p), { writes: o.W.writes.map(x => x.p.replace(/^.*proposals\//, "")) });
  // a failure keeps the buttons and says so
  STEP = "fail";
  await send(o, "Again.");
  o.S.failNext = true;
  await p.evaluate(() => { window.__toasts.length = 0; });
  await tap(o, lastMsg + " .sb-prop .sb-r .sb-ap");
  await p.waitForFunction(() => window.__toasts.length > 0, null, { timeout: 4000 }).catch(() => {});
  r.fail = Object.assign(await propState(p), { toasts: await toasts(p) });
  // a 409 shows the decided state
  o.S.decided = true;
  await tap(o, lastMsg + " .sb-prop .sb-r .sb-ap");
  await sleep(600);
  r.dec = await propState(p);
  // a decided proposal draws no card; a plain reply gets nothing extra
  await send(o, "And then?");
  r.noCard = await p.evaluate(sel => !document.querySelector(sel).querySelector(".sb-prop") && !!document.querySelector(sel).querySelector(".sb-nbm"), lastMsg);
  await send(o, "Thanks.");
  r.plain = await p.evaluate(sel => { const m = document.querySelector(sel); return { reads: !!m.querySelector(".sb-reads"), nbm: !!m.querySelector(".sb-nbm"), prop: !!m.querySelector(".sb-prop"), rate: !!m.querySelector(".sa-rate") }; }, lastMsg);
  r.xss = await p.evaluate(() => !!window.__xss);
  await sleep(1900);
  r.trap = await covered(p);
  r.modelCalls = o.W.modelCalls;
  // Fix it: marks the alert seen and opens the fix (last: it leaves the page)
  STEP = "fix it";
  o.W.writes.length = 0;
  await tap(o, ".sb-alert button");
  await p.waitForURL(/lessons\.html\?view=connections/, { timeout: 6000 }).catch(() => {});
  r.fix = { url: p.url().replace(/^http:\/\/127\.0\.0\.1:\d+/, ""), seen: o.W.writes.filter(x => /\/seen$/.test(x.p)).map(x => x.method + " " + x.p) };
  r.errors = o.errors.slice();
  await o.ctx.close();
  // {available:false} and a failed load: no brief, no alerts
  for (const [key, today] of [["unavail", [200, { brief: BRIEF, alerts: ALERTS, available: false }]], ["fail500", [500, { error: "x" }]], ["empty", [200, { brief: null, alerts: [] }]]]) {
    const u = await open(browser, srv, OR, w, h, { today });
    await sleep(900);
    r[key] = await u.p.evaluate(() => ({ brief: !!document.getElementById("sbBrief"), alerts: document.querySelectorAll(".sb-alert").length }));
    r.errors = r.errors.concat(u.errors);
    await u.ctx.close();
  }
}

// ACT 2026-12-22: four views and one row. BEFORE: five views (activate too) over #bseg and #aseg.
const viewState = p => p.evaluate(() => ({ shown: ["freedom", "connections", "lessons", "settings"].filter(v => !document.getElementById(v).hidden).join(","),
  pressed: Array.prototype.filter.call(document.querySelectorAll("#aseg button"), b => b.getAttribute("aria-pressed") === "true").map(b => b.textContent).join(",") }));
const gsState = p => p.evaluate(() => { const a = document.activeElement; return { open: !document.getElementById("gs").hidden, title: document.getElementById("gsT").textContent, note: document.getElementById("gsNote").textContent, act: a ? (a.id || a.textContent.trim().slice(0, 20)) : null }; });
async function lessonsFlows(browser, srv, w, h, R) {
  const r = R["l" + w] = {};
  // no ?view: Lessons, as before
  const d = await open(browser, srv, LS, w, h);
  r.def = await viewState(d.p);
  await tap(d, "#aseg button[data-a=freedom]");   // ACT 2026-12-22: BEFORE #bseg button[data-v=activate]
  r.toAct = await viewState(d.p);
  await tap(d, "#aseg button[data-a=settings]");
  r.toSet = await viewState(d.p);
  r.errors = d.errors.slice();
  await d.ctx.close();
  for (const v of ["connections", "activate", "lessons", "settings", "freedom"]) {   // ACT 2026-12-22: BEFORE without freedom
    const x = await open(browser, srv, LS + "?view=" + v, w, h);
    r["v_" + v] = await viewState(x.p);
    r.errors = r.errors.concat(x.errors);
    await x.ctx.close();
  }
  // Freedom
  STEP = "freedom";
  const o = await open(browser, srv, LS + "?view=freedom", w, h);
  const p = o.p;
  await watchToasts(p, "tst");
  await p.waitForSelector("#freedomBody .fz .big", { timeout: 6000 }).catch(() => {});
  r.fz = await p.evaluate(() => { const b = document.getElementById("freedomBody");
    return { view: ["freedom", "lessons"].map(v => document.getElementById(v).hidden).join(","), lb: b.querySelector(".lb").textContent, big: b.querySelector(".big").textContent,
      row: Array.prototype.map.call(b.querySelectorAll(".fz .row div"), d => d.textContent), bar: b.querySelector(".fz .bar i").style.width, sub: b.querySelectorAll(".fz > .sub")[1].textContent,
      heads: Array.prototype.map.call(b.querySelectorAll(".sh2"), x => x.textContent), mean: Array.prototype.map.call(b.querySelectorAll(".mean div"), d => d.textContent),
      goals: Array.prototype.map.call(b.querySelectorAll(".gl"), g => ({ t: g.querySelector(".t span").textContent, pace: g.querySelector(".t em") ? g.querySelector(".t em").textContent : null, s: g.querySelector(".s").textContent, w: g.querySelector(".bar i").style.width })),
      add: (b.querySelector(".addg") || {}).textContent, xss: !!window.__xss }; });
  // the freedom number sheet: Escape closes it, focus back on Edit; then Save sends cents
  await tap(o, "#edF");
  r.fOpen = await gsState(p);
  r.fVal = await p.evaluate(() => document.getElementById("fIn").value);
  await p.keyboard.press("Escape"); await sleep(300);
  r.fEsc = await gsState(p);
  await tap(o, "#edF");
  await p.fill("#fIn", "7,000");
  await tap(o, "#gSave");
  await waitFor(() => o.W.writes.some(x => x.p === "/api/freedom"), 4000);
  await sleep(500);
  r.fSave = { st: await gsState(p), writes: o.W.writes.filter(x => x.p === "/api/freedom").map(x => x.method + " " + JSON.stringify(x.body)), gets: o.W.freedomGets, toasts: await toasts(p) };
  // Add a goal: empty is refused in the sheet; a count goal; a monthly dollar goal; X and a tap outside close it
  STEP = "goal";
  await tap(o, "#addG");
  r.gOpen = await gsState(p);
  o.W.writes.length = 0;
  await tap(o, "#gSave");
  r.gEmpty = Object.assign(await gsState(p), { writes: o.W.writes.length });
  await p.fill("#gName", "Book to 50 copies a month");
  await p.fill("#gTarget", "50");
  await p.fill("#gBy", "2027-03-31");
  await tap(o, "#gSave");
  await waitFor(() => o.W.writes.some(x => x.p === "/api/goals"), 4000);
  await sleep(500);
  await tap(o, "#addG");
  await p.fill("#gName", "War Horse");
  await p.fill("#gTarget", "$3,000/mo");
  await tap(o, "#gSave");
  await waitFor(() => o.W.writes.filter(x => x.p === "/api/goals").length >= 2, 4000);
  await sleep(500);
  r.goals = o.W.writes.filter(x => x.p === "/api/goals").map(x => x.body);
  await tap(o, "#addG");
  await tap(o, "#gsX");
  r.gX = await gsState(p);
  await tap(o, "#addG");
  if (o.phone) await p.touchscreen.tap(Math.round(w / 2), 30); else await p.mouse.click(Math.round(w / 2), 30);
  await sleep(400);
  r.gOut = await gsState(p);
  await sleep(1800);
  r.trap = await covered(p);
  r.errors = r.errors.concat(o.errors);
  await o.ctx.close();
  // a 409 stays in the sheet with the server's words; the unset state; a 503's own text
  const q = await open(browser, srv, LS + "?view=freedom", w, h, { goalPost: [409, { error: "You have 25 active goals, the most there can be. Finish or archive one first." }] });
  await q.p.waitForSelector("#addG", { timeout: 6000 }).catch(() => {});
  await tap(q, "#addG");
  await q.p.fill("#gName", "One more"); await q.p.fill("#gTarget", "5");
  await tap(q, "#gSave"); await sleep(500);
  r.g409 = await gsState(q.p);
  r.errors = r.errors.concat(q.errors);
  await q.ctx.close();
  const u = await open(browser, srv, LS + "?view=freedom", w, h, { freedom: [200, UNSET] });
  await u.p.waitForSelector("#freedomBody .fz .big", { timeout: 6000 }).catch(() => {});
  r.unset = await u.p.evaluate(() => { const b = document.getElementById("freedomBody"); return { big: b.querySelector(".big").textContent, row: Array.prototype.map.call(b.querySelectorAll(".fz .row b"), d => d.textContent), sub: b.querySelectorAll(".fz > .sub")[1].textContent, mean: !!b.querySelector(".mean"), empty: (b.querySelector(".state") || {}).textContent || "" }; });
  r.errors = r.errors.concat(u.errors);
  await u.ctx.close();
  const n = await open(browser, srv, LS + "?view=freedom", w, h, { freedom: [503, { error: "Freedom is not available just now." }] });
  await sleep(600);
  r.f503 = await n.p.evaluate(() => [document.getElementById("freedomBody").textContent, !!document.querySelector("#freedomBody .state.error")]);
  r.errors = r.errors.concat(n.errors);
  await n.ctx.close();

  // Connections
  STEP = "connections";
  const c = await open(browser, srv, LS + "?view=connections", w, h, { });
  await watchToasts(c.p, "tst");
  await c.p.waitForSelector("#connList .cn", { timeout: 6000 }).catch(() => {});
  r.conns = await c.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#connList .cn"), x => ({ nm: x.querySelector(".nm").firstChild.textContent, ago: x.querySelector(".nm small").textContent, dot: x.querySelector(".dot").className, stt: x.querySelector(".stt").textContent,
    btn: x.querySelector(".dt button") ? x.querySelector(".dt button").textContent : null })));
  await tap(c, "#connList .cn:nth-child(2) > button");
  r.cOpen = await c.p.evaluate(() => { const x = document.querySelector("#connList .cn:nth-child(2)"); return [x.querySelector(":scope > button").getAttribute("aria-expanded"), getComputedStyle(x.querySelector(".dt")).display, x.querySelector(".dt").textContent]; });
  c.W.writes.length = 0;
  await tap(c, "#connList .cn:nth-child(2) .dt button");
  await waitFor(() => c.W.writes.some(x => x.p === "/api/connections/health/run"), 4000);
  r.again = c.W.writes.map(x => x.method + " " + x.p);
  await sleep(400);
  await tap(c, "#connList .cn:nth-child(1) > button");
  await tap(c, "#connList .cn:nth-child(1) > button");
  r.cClosed = await c.p.evaluate(() => { const x = document.querySelector("#connList .cn:nth-child(1)"); return [x.querySelector(":scope > button").getAttribute("aria-expanded"), getComputedStyle(x.querySelector(".dt")).display]; });
  await c.p.evaluate(() => { window.__toasts.length = 0; });
  await tap(c, "#runC");
  await c.p.waitForFunction(() => window.__toasts.length >= 2, null, { timeout: 4000 }).catch(() => {});
  r.run = await toasts(c.p);
  r.cTrap = (await sleep(1900), await covered(c.p));
  r.errors = r.errors.concat(c.errors);
  await c.ctx.close();
  const k = await open(browser, srv, LS + "?view=connections", w, h, { run: [429, { error: "Checked a moment ago. Try again in 42 seconds.", retry_after_seconds: 42 }] });
  await watchToasts(k.p, "tst");
  await k.p.waitForSelector("#connList .cn", { timeout: 6000 }).catch(() => {});
  await tap(k, "#runC");
  await k.p.waitForFunction(() => window.__toasts.length >= 2, null, { timeout: 4000 }).catch(() => {});
  r.r429 = { toasts: await toasts(k.p), rows: await k.p.evaluate(() => document.querySelectorAll("#connList .cn").length), btn: await k.p.evaluate(() => document.getElementById("runC").disabled) };
  r.errors = r.errors.concat(k.errors);
  await k.ctx.close();

  // ACT 2026-12-22: Council active, Morning brief, Alerts and Phone notifications in Settings. BEFORE: the Activate screen
  // (its readiness list, ACTIVATE BIZFORCE, Pause and the same three settings).
  STEP = "settings";
  const a = await open(browser, srv, LS + "?view=settings", w, h, { actFail: b => b && b.brief_time === "08:00" });
  await watchToasts(a.p, "tst");
  await a.p.waitForSelector("#swActive button", { timeout: 6000 }).catch(() => {});
  await a.p.waitForSelector("#swReviews button", { timeout: 6000 }).catch(() => {});
  r.rows = await a.p.evaluate(() => Array.prototype.map.call(document.querySelectorAll("#settings .tgl b"), b => b.textContent));
  r.pre = await a.p.evaluate(() => [document.getElementById("briefTime").value, document.querySelector("#swActive button").getAttribute("aria-checked"),
    document.querySelector("#swAlerts button").getAttribute("aria-checked"), document.querySelector("#swPush button").getAttribute("aria-checked")]);
  r.look = await a.p.evaluate(() => {
    // the shape against Self-reviews' switch; the fill against a switch in the same state (off: Council active and Self-reviews;
    // on: Alerts and Phone notifications, the old Activate screen's own two)
    const keyOf = el => { const c = getComputedStyle(el); return [el.className, c.width, c.height, c.borderRadius, el.getAttribute("role")].join("|"); };
    const fillOf = s => { const c = getComputedStyle(document.querySelector(s + " button")); return c.backgroundColor + "|" + c.backgroundImage; };
    const rowOf = el => { const c = getComputedStyle(el); return [el.className, c.padding, c.borderRadius, c.borderTopColor, c.backgroundColor, c.marginBottom].join("|"); };
    const ref = document.querySelector("#swReviews button"), refRow = ref.closest(".tgl");
    return { switches: ["#swActive", "#swAlerts", "#swPush"].map(s => keyOf(document.querySelector(s + " button")) === keyOf(ref)).concat([fillOf("#swActive") === fillOf("#swReviews"), fillOf("#swAlerts") === fillOf("#swPush")]),
      rows: ["#swActive", "#briefTime", "#swAlerts", "#swPush"].map(s => rowOf(document.querySelector(s).closest(".tgl")) === rowOf(refRow)) };
  });
  a.W.writes.length = 0;
  await tap(a, "#swActive button");
  await waitFor(() => a.W.writes.length > 0, 4000); await sleep(400);
  r.on = { writes: a.W.writes.map(x => JSON.stringify(x.body)), now: await a.p.evaluate(() => document.querySelector("#swActive button").getAttribute("aria-checked")) };
  a.W.writes.length = 0;
  await tap(a, "#swActive button");
  await waitFor(() => a.W.writes.length > 0, 4000); await sleep(400);
  r.off = { writes: a.W.writes.map(x => JSON.stringify(x.body)), now: await a.p.evaluate(() => document.querySelector("#swActive button").getAttribute("aria-checked")), toasts: await toasts(a.p) };
  a.W.writes.length = 0;
  await a.p.selectOption("#briefTime", "06:00"); await sleep(500);
  await a.p.selectOption("#briefTime", "08:00"); await sleep(600);
  r.brief = { writes: a.W.writes.map(x => JSON.stringify(x.body)), value: await a.p.evaluate(() => document.getElementById("briefTime").value), note: await a.p.evaluate(() => document.getElementById("settingsNote").textContent) };
  a.W.writes.length = 0;
  await tap(a, "#swAlerts button");
  r.alerts = { writes: a.W.writes.map(x => JSON.stringify(x.body)), now: await a.p.evaluate(() => document.querySelector("#swAlerts button").getAttribute("aria-checked")) };
  a.W.writes.length = 0;
  await tap(a, "#swPush button");
  await a.p.evaluate(() => { try { delete window.PushManager; } catch (e) { /* none */ } });
  await tap(a, "#swPush button");
  r.push = { writes: a.W.writes.map(x => x.p + " " + JSON.stringify(x.body)), now: await a.p.evaluate(() => document.querySelector("#swPush button").getAttribute("aria-checked")) };
  r.aTrap = (await sleep(1900), await covered(a.p));
  r.errors = r.errors.concat(a.errors);
  await a.ctx.close();
  // a failed switch reverts; the settings unavailable
  const f = await open(browser, srv, LS + "?view=settings", w, h, { actFail: () => true });
  await f.p.waitForSelector("#swAlerts button", { timeout: 6000 }).catch(() => {});
  await tap(f, "#swAlerts button"); await sleep(400);
  r.swFail = await f.p.evaluate(() => [document.querySelector("#swAlerts button").getAttribute("aria-checked"), document.getElementById("settingsNote").textContent]);
  r.errors = r.errors.concat(f.errors);
  await f.ctx.close();
  const z = await open(browser, srv, LS + "?view=settings", w, h, { act: [503, { error: "Activate is not available just now." }] });
  await sleep(700);
  r.a503 = await z.p.evaluate(() => [["#swActive", "#swAlerts", "#swPush"].map(s => document.querySelector(s + " .tg-unknown") ? "-" : "?").join(""), document.getElementById("briefTime").disabled, document.getElementById("settingsNote").className]);
  r.errors = r.errors.concat(z.errors);
  await z.ctx.close();
}

/* sw.js in a sandbox: the push and notificationclick handlers with fake clients */
async function swRun() {
  const handlers = {}, shown = [], calls = [];
  const mkClient = id => ({ id, focus() { calls.push(id + " focus"); return Promise.resolve(this); }, navigate(u) { calls.push(id + " navigate " + u); return Promise.resolve(this); } });
  let list = [];
  const self = { addEventListener: (t, f) => { handlers[t] = f; }, registration: { showNotification: (t, o) => { shown.push([t, o]); return Promise.resolve(); } },
    clients: { matchAll: () => Promise.resolve(list), openWindow: u => { calls.push("open " + u); return Promise.resolve(null); }, claim: () => Promise.resolve() }, skipWaiting: () => Promise.resolve(), location: { origin: "https://bizforceai.net" } };
  const ctx = { self, caches: { open: () => Promise.resolve({ addAll: () => Promise.resolve(), put: () => Promise.resolve() }), keys: () => Promise.resolve([]), match: () => Promise.resolve(null), delete: () => Promise.resolve(true) },
    fetch: () => Promise.reject(new Error("no network")), console, URL, Promise, Response: function () {}, Request: function () {} };
  vm.createContext(ctx);
  vm.runInContext(FILES[SW], ctx, { filename: "sw.js" });
  const out = {};
  async function push(data) { let w; handlers.push({ data: { json: () => data }, waitUntil: x => { w = x; } }); await w; return shown[shown.length - 1][1].data; }
  async function click(data, clients) { list = clients; calls.length = 0; let w; handlers.notificationclick({ notification: { data, close() {} }, waitUntil: x => { w = x; } }); await w; return calls.slice(); }
  out.dataGood = await push({ title: "Termaximus", body: "b", url: "/lessons.html?view=connections" });
  out.dataEvil = await push({ title: "Termaximus", body: "b", url: "//evil.example/x" });
  out.dataNone = await push({ title: "BizForce", body: "b" });
  out.clickOpenWin = await click({ url: "/oracle.html" }, [mkClient("w1")]);
  out.clickNoWin = await click({ url: "/oracle.html" }, []);
  out.clickRoot = await click({ url: "/" }, [mkClient("w1")]);
  out.clickNoData = await click(undefined, []);
  out.clickEvil = await click({ url: "https://evil.example/" }, []);
  return out;
}

(async function main() {
  console.log("\n== the SB pages in headless Chromium (the check's copies; the API answered here) ==");
  check("B0. checkOraclePhone's fixtures are read", !!FIX && !!FIX["/api/oracle/sync"]);
  let SWR = null;
  try { SWR = await swRun(); } catch (e) { SWR = { err: String(e && e.stack || e) }; }
  const R = {};
  if (RUN_OR || RUN_LS) {
    const L = await browserLaunch();
    if (L.err) { check("B1. a headless browser starts", false, L.err); finish(); return; }
    const srv = await serve();
    try {
      for (const [w, h] of SIZES) { if (RUN_OR) await oracleFlows(L.browser, srv, w, h, R); if (RUN_LS) await lessonsFlows(L.browser, srv, w, h, R); }
    } catch (e) { check("B2. the flows run to the end", false, "after " + STEP + ": " + (e && e.stack)); }
    await L.browser.close().catch(() => {}); srv.close();
  }

  for (const w of (RUN_OR ? SIZES.map(x => x[0]) : [])) {
    const r = R["o" + w] || {};
    console.log("\n== O. oracle.html at " + w + " ==");
    const f = r.feed || {};
    check("O1." + w + " the feed opens greeting, MONEY NOW, MORNING BRIEF, then the alerts", f.order === "greet,mn,brief,alert,alert", J(f));
    check("O2." + w + " MORNING BRIEF: its head and time, three lines as text with the ok, attention and problem dots",
      f.head === "MORNING BRIEF" && f.when === "Tue Dec 22, 7:00 AM" && J(f.dots) === J(["", "a", "r"]) && f.lines && f.lines[1] === "<i>Your Sales agent</i> has a draft waiting for you." && f.italic === false, J(f));
    check("O3." + w + " ALERT cards: the label, the body as text, Fix it on a connection; no button for a link that is not this site's own path",
      J(f.alerts) === J([{ label: "ALERT", text: "ALERTYour Bluesky connection needs you.Fix it", btn: "Fix it" }, { label: "ALERT", text: "ALERTA hot lead is waiting.", btn: null }]), J(f.alerts));
    check("O4." + w + " Fix it marks the alert seen and opens the fix", !!r.fix && r.fix.url === "/lessons.html?view=connections" && J(r.fix.seen) === J(["POST /api/council/alerts/" + ALERTS[0].id + "/seen"]), J(r.fix));
    check("O5." + w + " no brief and no alerts for {available:false}, a failed load or an empty day", J([r.unavail, r.fail500, r.empty]) === J([{ brief: false, alerts: 0 }, { brief: false, alerts: 0 }, { brief: false, alerts: 0 }]), J([r.unavail, r.fail500, r.empty]));
    const an = r.ans || {};
    check("O6." + w + " READ chips above the reply (an unknown read dropped), READ: THE WEB a button", J(an.reads) === J(["SPAN:READ: ORDERS", "SPAN:READ: YOUR GOALS", "BUTTON:READ: THE WEB"]) && an.before === true, J(an));
    check("O7." + w + " NEXT BEST MOVE after the reply", an.nbm === "NEXT BEST MOVEBundle War Horse Xtreme with the book." && an.nbmAfter === true, J(an));
    check("O8." + w + " TERMAXIMUS PROPOSES: the action, the approval line, Approve / Change / Not now",
      !!an.prop && an.prop.hd === "TERMAXIMUS PROPOSES" && an.prop.p === "Have your Sales agent draft a two-item bundle listing at $89." && an.prop.small === "Nothing goes live until you approve the draft." && J(an.prop.btns) === J(["Approve", "Change", "Not now"]), J(an.prop));
    check("O9." + w + " the Sources sheet: only the http(s) source, its title as text, a new tab without the opener; focus on its X",
      !!r.srcOpen && r.srcOpen.open && r.srcOpen.scrim && r.srcOpen.act === "sbSourcesX" && J(r.srcLinks) === J([{ text: "<b>Bundles</b> lift order value", href: "https://example.test/bundles", target: "_blank", rel: "noopener noreferrer", html: false }]), J([r.srcOpen, r.srcLinks]));
    check("O10." + w + " X, Escape and a tap outside each close the sheet, focus back on the chip, the profile sheet untouched",
      [r.srcX, r.srcEsc, r.srcOut].every(s => s && !s.open && !s.scrim && s.act === "READ: THE WEB" && !s.profile), J([r.srcX, r.srcEsc, r.srcOut]));
    check("O11." + w + " Not now posts later and greys the card: \"Saved for later. I will bring it back next week.\"", !!r.later && /\blater\b/.test(r.later.cls) && r.later.st === "Saved for later. I will bring it back next week." && !r.later.rowShown, J(r.later));
    check("O12." + w + " Change opens the box and becomes Send change, sends nothing; an empty change is not sent", !!r.chg1 && /\bedit\b/.test(r.chg1.cls) && r.chg1.ch === "Send change" && r.chg1.chgShown && r.chg1.writes === 0 && r.chg1.focus === "INPUT" &&
      !!r.chgEmpty && r.chgEmpty.writes === 0 && (r.chgEmpty.toasts || []).indexOf("Type what should change.") !== -1, J([r.chg1, r.chgEmpty]));
    check("O13." + w + " Send change posts the note and says so", !!r.chg2 && /\bdone\b/.test(r.chg2.cls) && r.chg2.st === "Changed and sent to your Sales agent. You will approve the draft." && J(r.chg2.writes) === J([PID(2) + "/change {\"note\":\"price $95\"}"]), J(r.chg2));
    check("O14." + w + " Approve posts approve and says the agent drafts for approval", !!r.ap && /\bdone\b/.test(r.ap.cls) && r.ap.st === "Sent to your Sales agent. You will approve the draft before it goes live." && J(r.ap.writes) === J([PID(3) + "/approve"]), J(r.ap));
    check("O15." + w + " a failed decision keeps the buttons and says so", !!r.fail && !/\bdone\b/.test(r.fail.cls) && r.fail.rowShown && !r.fail.disabled && J(r.fail.toasts) === J(["stub failure"]), J(r.fail));
    check("O16." + w + " a 409 shows the decided state", !!r.dec && /\bdone\b/.test(r.dec.cls) && /^Sent to your Sales agent/.test(r.dec.st), J(r.dec));
    check("O17." + w + " a decided proposal draws no card; a plain reply gets no chips, line or card (its rating row stays)", r.noCard === true && J(r.plain) === J({ reads: false, nbm: false, prop: false, rate: true }), J([r.noCard, r.plain]));
    check("O18." + w + " no markup from the server ran", r.xss === false, J(r.xss));
    check("N1." + w + " oracle.html: nothing covers the page after the flows", !!r.trap && r.trap.free, J(r.trap));
    check("N2." + w + " oracle.html: no page error", Array.isArray(r.errors) && r.errors.length === 0, J(r.errors));
  }
  for (const w of (RUN_LS ? SIZES.map(x => x[0]) : [])) {
    const r = R["l" + w] || {};
    console.log("\n== L. lessons.html at " + w + " ==");
    // ACT 2026-12-22: one row; Freedom tapped. BEFORE: Activate tapped in the second row.
    check("L1." + w + " no ?view shows Lessons, as before; the one row shows one view", !!r.def && r.def.shown === "lessons" && r.def.pressed === "Lessons" && !!r.toAct && r.toAct.shown === "freedom" && r.toAct.pressed === "Freedom" &&
      !!r.toSet && r.toSet.shown === "settings" && r.toSet.pressed === "Settings", J([r.def, r.toAct, r.toSet]));
    // ACT 2026-12-22: ?view=activate lands on Settings; freedom too. BEFORE: activate opened the Activate screen.
    check("L2." + w + " ?view= opens connections, lessons, settings and freedom; ?view=activate opens Settings", ["connections", "lessons", "settings", "freedom"].every(v => r["v_" + v] && r["v_" + v].shown === v && r["v_" + v].pressed.toLowerCase() === v) &&
      !!r.v_activate && r.v_activate.shown === "settings" && r.v_activate.pressed === "Settings", J(["connections", "activate", "lessons", "settings", "freedom"].map(v => r["v_" + v])));
    const fz = r.fz || {};
    check("L3." + w + " Freedom: the number, now (30 days), the gap, the bar and 46% of the way", fz.view === "false,true" && fz.lb === "YOUR FREEDOM NUMBER" && fz.big === "$6,200 a month" &&
      J(fz.row) === J(["$2,840Now, measured (30 days)", "$3,360The gap"]) && fz.bar === "46%" && fz.sub === "46% of the way", J(fz));
    check("L4." + w + " What the gap means in orders and per day, with no visitors row", J(fz.mean) === J(["More orders at your $68 average50 a month", "That is about2 a day"]) && J(fz.heads) === J(["What the gap means", "Goal ledger"]), J([fz.mean, fz.heads]));
    check("L5." + w + " the goal ledger: active goals only, ON PACE / BEHIND, By date and now, titles as text",
      J(fz.goals) === J([{ t: "War Horse Xtreme to $3,000/mo", pace: "ON PACE", s: "By Mar 31 · now $2,790", w: "93%" }, { t: "<img src=x onerror=\"window.__xss=1\">100 book copies sold", pace: "BEHIND", s: "By Feb 28 · now 22", w: "22%" }]) && fz.add === "Add a goal" && fz.xss === false, J(fz.goals));
    check("L6." + w + " Edit opens the freedom sheet with today's number, focus in it; Escape closes it, focus back on Edit",
      !!r.fOpen && r.fOpen.open && r.fOpen.title === "Your freedom number" && r.fOpen.act === "fIn" && r.fVal === "6200" && !!r.fEsc && !r.fEsc.open && r.fEsc.act === "edF", J([r.fOpen, r.fVal, r.fEsc]));
    check("L7." + w + " Save sends cents, closes the sheet, reloads Freedom and says Saved", !!r.fSave && !r.fSave.st.open && J(r.fSave.writes) === J(["PUT {\"freedom_cents\":700000}"]) && r.fSave.gets >= 2 && (r.fSave.toasts || []).indexOf("Saved") !== -1, J(r.fSave));
    check("L8." + w + " Add a goal: an empty goal is refused in the sheet and nothing is sent", !!r.gOpen && r.gOpen.open && r.gOpen.title === "Add a goal" && r.gOpen.act === "gName" && !!r.gEmpty && r.gEmpty.open && r.gEmpty.note === "Name your goal." && r.gEmpty.writes === 0, J([r.gOpen, r.gEmpty]));
    check("L9." + w + " a count goal and a monthly dollar goal, each manual", J(r.goals) === J([{ title: "Book to 50 copies a month", target_value: 50, unit: "count", deadline: "2027-03-31", source: "manual" }, { title: "War Horse", target_value: 3000, unit: "usd_month", deadline: null, source: "manual" }]), J(r.goals));
    check("L10." + w + " the X and a tap outside close the goal sheet, focus back on Add a goal", !!r.gX && !r.gX.open && r.gX.act === "addG" && !!r.gOut && !r.gOut.open && r.gOut.act === "addG", J([r.gX, r.gOut]));
    check("L11." + w + " a refused goal keeps the sheet open with the server's words", !!r.g409 && r.g409.open && r.g409.note === "You have 25 active goals, the most there can be. Finish or archive one first.", J(r.g409));
    check("L12." + w + " unset: Not set yet, dashes, how to start, no gap meaning, an empty ledger line", !!r.unset && r.unset.big === "Not set yet" && J(r.unset.row) === J(["-", "-"]) && r.unset.sub === "Set your freedom number to see how far you are." && r.unset.mean === false && /^No goals yet/.test(r.unset.empty), J(r.unset));
    check("L13." + w + " a 503 shows the server's own words as an error", !!r.f503 && r.f503[0] === "Freedom is not available just now." && r.f503[1], J(r.f503));
    const cn = r.conns || [];
    check("L14." + w + " Connections: each row's name, time, dot and state; Check again on needs, Reconnect on off",
      J(cn) === J([{ nm: "Bluesky", ago: "Not checked yet", dot: "dot", stt: "HEALTHY", btn: null }, { nm: "Mastodon", ago: "Not checked yet", dot: "dot a", stt: "NEEDS YOU", btn: "Check again" },
        { nm: "Etsy shop", ago: "Not checked yet", dot: "dot r", stt: "OFF", btn: "Reconnect" }, { nm: "YouTube", ago: "Not checked yet", dot: "dot u", stt: "UNKNOWN", btn: null }]), J(cn));
    check("L15." + w + " a row opens to what it powers and the fix, and closes", !!r.cOpen && r.cOpen[0] === "true" && r.cOpen[1] === "block" && /^Powers: Your posts on Mastodon\./.test(r.cOpen[2]) && J(r.cClosed) === J(["false", "none"]), J([r.cOpen, r.cClosed]));
    check("L16." + w + " Check again runs the check", J(r.again) === J(["POST /api/connections/health/run"]), J(r.again));
    check("L17." + w + " Run check now says Checking..., then how many were checked", J(r.run) === J(["Checking...", "Checked all 4 connections just now"]), J(r.run));
    check("L18." + w + " a 429 shows the server's wait and keeps the rows", !!r.r429 && J(r.r429.toasts) === J(["Checking...", "Checked a moment ago. Try again in 42 seconds."]) && r.r429.rows === 4 && r.r429.btn === false, J(r.r429));
    // ACT 2026-12-22: L19-L26 are the Settings rows. BEFORE: Activate's readiness, ACTIVATE BIZFORCE and Pause, and the same settings.
    check("L19." + w + " Settings: Council active, Morning brief, Alerts and Phone notifications first, then the two switches", J(r.rows) === J(["Council active", "Morning brief", "Alerts", "Phone notifications", "Self-reviews", "Analytics autonomy"]), J(r.rows));
    check("L20." + w + " before: Council active off, 7:00 AM, Alerts and Phone notifications on", J(r.pre) === J(["07:00", "false", "true", "true"]), J(r.pre));
    check("L20b." + w + " the three new switches and the four rows look exactly like Self-reviews' switch and row", !!r.look && r.look.switches.every(Boolean) && r.look.rows.every(Boolean), J(r.look));
    check("L21." + w + " Council active on sends active with the time zone; off sends active false (a pause); each says so",
      !!r.on && r.on.writes.length === 1 && /^\{"active":true,"timezone":"[A-Za-z_\/+-]+"\}$/.test(r.on.writes[0]) && r.on.now === "true" &&
      !!r.off && J(r.off.writes) === J(["{\"active\":false}"]) && r.off.now === "false" && (r.off.toasts || []).indexOf("BizForce is active") !== -1 && (r.off.toasts || []).indexOf("Paused. Your council is resting.") !== -1, J([r.on, r.off]));
    check("L22." + w + " the brief time saves; a failed save puts it back and says so", !!r.brief && J(r.brief.writes) === J(["{\"brief_time\":\"06:00\"}", "{\"brief_time\":\"08:00\"}"]) && r.brief.value === "06:00" && /did not save/.test(r.brief.note), J(r.brief));
    check("L23." + w + " Alerts off saves alerts:false", !!r.alerts && J(r.alerts.writes) === J(["{\"alerts\":false}"]) && r.alerts.now === "false", J(r.alerts));
    check("L24." + w + " Phone notifications off saves push:false; back on (no push in this browser) saves push:true", !!r.push && J(r.push.writes) === J(["/api/activation {\"push\":false}", "/api/activation {\"push\":true}"]) && r.push.now === "true", J(r.push));
    check("L25." + w + " a failed switch puts it back and says so", !!r.swFail && r.swFail[0] === "true" && /did not save/i.test(r.swFail[1]), J(r.swFail));
    check("L26." + w + " the settings unavailable: a dash for each switch, the brief time cannot change, an error line", !!r.a503 && r.a503[0] === "---" && r.a503[1] === true && /error/.test(r.a503[2]), J(r.a503));
    check("N3." + w + " lessons.html: nothing covers the page after Freedom, Connections and Settings", [r.trap, r.cTrap, r.aTrap].every(t => t && t.free), J([r.trap, r.cTrap, r.aTrap]));
    check("N4." + w + " lessons.html: no page error", Array.isArray(r.errors) && r.errors.length === 0, J(r.errors));
  }
  console.log("\n== D. dashboard.html ==");
  {
    const s = FILES[DB] || "";
    // ACT 2026-12-22: the Freedom card and its Open Freedom link are gone; Lessons is followed by Integrations again. BEFORE: D1/D2
    // held the card right after Lessons.
    const lessons = s.indexOf("data-card=\"lessons\""), next = s.indexOf("data-card=\"integrations\"");
    check("D1. the Freedom card is gone: no card, no Open Freedom link, Lessons then Integrations", s.indexOf("data-card=\"freedom\"") === -1 && s.indexOf(">Open Freedom<") === -1 &&
      lessons !== -1 && next > lessons && s.slice(lessons, next).split("bf-feature-card").length === 2, J([lessons, next]));
  }
  console.log("\n== W. sw.js ==");
  {
    const s = SWR || {};
    check("W1. a push keeps only this site's own path as its url (else \"/\")", !s.err && J([s.dataGood, s.dataEvil, s.dataNone]) === J([{ url: "/lessons.html?view=connections" }, { url: "/" }, { url: "/" }]), J(s));
    check("W2. a tap opens the url in an open window (navigate, then focus) or a new window", J(s.clickOpenWin) === J(["w1 navigate /oracle.html", "w1 focus"]) && J(s.clickNoWin) === J(["open /oracle.html"]), J([s.clickOpenWin, s.clickNoWin]));
    check("W3. no url keeps the old behaviour: focus an open window, or open \"/\"; another site's url is never opened", J(s.clickRoot) === J(["w1 focus"]) && J(s.clickNoData) === J(["open /"]) && J(s.clickEvil) === J(["open /"]), J([s.clickRoot, s.clickNoData, s.clickEvil]));
    // ACT 2026-12-22: "act1". BEFORE: "sb1".
    // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
    // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
    // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
    // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
    // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
    check("W4. sw.js SHELL_REV \"snd1\"", /\nvar SHELL_REV = "snd1";[ \t]*(?:\/\/[^\n]*)?\nvar CACHE = "bf-shell-" \+ BUILD \+ "-" \+ SHELL_REV;/.test(FILES[SW] || ""));
  }
  const calls = Object.keys(R).filter(k => k[0] === "o").map(k => R[k].modelCalls);
  if (RUN_OR) check("Z1. no request left for any host but this page's server and the API host (answered here); the Oracle answered by the stub only", calls.length === SIZES.length && calls.every(n => n === 6), J(calls));
  console.log("    note  requests to other hosts refused: " + OTHER_HOSTS);
  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
