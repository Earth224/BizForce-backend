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
   checkLikeSave.js — LT (Dec 17 2026): Like and Save answer the tap at once,
   with the Light Thread and its sound (scripts/bf-pop.js), on For You and the
   Market rail, at 390 x 844, in a real browser over the local files only.

   NAMED (Dec 17 2026, LT). BEFORE: none (a new check).

     S. the files: bf-pop.js loaded just before bf-feed.js on home.html,
        profile.html and audience.html; precached; SHELL_REV "id3" (PIDB; BEFORE PID's); the
        effect's and the sound's numbers as specified
     B. the page in headless Chromium (Playwright's; the check's files served,
        so mutations reach it; the API host answered here, never the network):
        pointerup to the first filled frame under 16 ms (median of 10, Like
        and Save, For You and Market); the number moves by exactly 1 and back;
        the rail and the post do not move; the canvas is gone after 1100 ms
        (and none on turning off); the pop's keyframes and easing; the sound's
        voices; a 40 px swipe, a 12 px drag and a long press do not like; one
        tap is one request and the click after it reaches no handler; Enter
        and Space still work; a network failure puts the state and the number
        back with no note, a refusal with a reason puts them back and shows it
        (NAMED Dec 17 2026, LTB; BEFORE "a failed request puts the state and
        the number back with no note"); reduced motion: no canvas, no animation, the state
        still turns; no page errors

   LT_SHOTS=<dir> also writes the For You and Market shots (mid-ring at 300 ms
   and at rest, Like and Save).
   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   Never the real database, never R2, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const H = require("./_p21Harness");

const POP = "scripts/bf-pop.js", FEED = "scripts/bf-feed.js", HTAB = "scripts/bf-home-tabs.js", HOME = "home.html", PROFILE = "profile.html", AUD = "audience.html", SW = "sw.js";
const MUTATIONS = {
  // B1: the state waits (as before LT, for the server)
  "fill-waits-server": [[FEED, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    setTimeout(function () { set(on, Math.max(0, was + (on ? 1 : -1))); }, 150);\n"]],
  "market-fill-waits-server": [[HTAB, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    setTimeout(function () { set(on, Math.max(0, was + (on ? 1 : -1))); }, 150);\n"]],
  "pop-not-loaded": [[HOME, "<script src=\"/scripts/bf-pop.js\"></script>", ""]],
  // B2: the number
  "count-plus-two": [[FEED, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    set(on, Math.max(0, was + (on ? 2 : -1)));\n"]],
  "market-count-waits": [[HTAB, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    set(on, was);\n"]],
  // B3: nothing moves
  "canvas-in-flow": [[POP, "    document.body.appendChild(cv);\n", "    btn.parentNode.insertBefore(cv, btn);\n"], [POP, "\"position:fixed;left:\"", "\"position:relative;display:block;left:\""]],
  "press-shifts-rail": [[POP, "{transform:scale(.94)}\";", "{transform:scale(.94)}\" + \".bfp-act[aria-pressed=true],.bfm-act[aria-pressed=true]{margin-top:3px !important}\";"]],
  // B4: the canvas
  "canvas-stays": [[POP, "      if (p >= 1) end(); else requestAnimationFrame(frame);\n", "      if (p < 1) requestAnimationFrame(frame);\n"], [POP, "    setTimeout(end, TOTAL + 150);", ""]],
  "ring-on-unlike": [[POP, "    if (!still()) { if (on) { pop(btn); thread(btn); } else dip(btn); }", "    if (!still()) { thread(btn); if (on) pop(btn); else dip(btn); }"]],
  "thread-off-centre": [[POP, "\"px;top:\" + (cy - BOX / 2)", "\"px;top:\" + (cy - BOX / 2 + 14)"]],
  "dpr-unbounded": [[POP, "Math.min(2, window.devicePixelRatio || 1)", "(window.devicePixelRatio || 1) * 1.5"]],
  "no-ring-drawn": [[POP, "          g.beginPath(); g.arc(BOX / 2, BOX / 2, R, a0, a1, false); g.stroke();", ""]],
  // B5: the pop
  "easing-on-timeline": [[POP, "ic.animate([{ transform: \"scale(.9)\", easing: EASE }, { transform: \"scale(1.12)\", offset: .4, easing: EASE }, { transform: \"scale(1)\" }], { duration: 280 });",
    "ic.animate([{ transform: \"scale(.9)\" }, { transform: \"scale(1.12)\", offset: .4 }, { transform: \"scale(1)\" }], { duration: 280, easing: EASE });"]],
  "no-dip": [[POP, "    if (!still()) { if (on) { pop(btn); thread(btn); } else dip(btn); }", "    if (!still()) { if (on) { pop(btn); thread(btn); } }"]],
  // B6: the sound
  "save-same-pitch": [[POP, "soundOn(kind === \"save\" ? .84 : 1)", "soundOn(1)"]],
  "no-sub": [[POP, "    s.start(t2); s.stop(t2 + .6);\n", ""]],
  // B7: swipes, drags and long presses
  "move-ignored": [[POP, "    if (Math.hypot(e.clientX - G.x, e.clientY - G.y) >= MOVE) { G.off = true; press(G.btn, false); }", "    /* moves ignored */"], [POP, " && Math.hypot(e.clientX - g.x, e.clientY - g.y) < MOVE", ""]],
  "cancel-click-passes": [[POP, "    if (!ok) { eat(g.btn); return; }", "    if (!ok) return;"]],
  "long-press-likes": [[POP, " && now() - g.t < LONG;", ";"]],
  // B8: one tap, one like
  "double-fire": [[POP, "    if (fresh) { e.stopImmediatePropagation(); e.preventDefault(); }", "    if (fresh && false) { e.stopImmediatePropagation(); e.preventDefault(); }"]],
  // B9: keys
  "keyboard-dead": [[FEED, "    if (kind === \"like\" || kind === \"save\") toggle(post, kind, act);", "    if (kind === \"like\" || kind === \"save\") return;"]],
  // NAMED (Dec 17 2026, LTB): B10 is split: B10a a network failure (quiet), B10b a refusal with a reason (the reason shown). BEFORE three
  // mutations on the one line "      if (!r.ok) { set(!on, was); return; }": fail-keeps-state, market-fail-keeps-state, fail-shows-note
  // B10a: no answer at all
  "network-keeps-state": [[FEED, "    }).catch(function () { btn._ltBusy = false; set(!on, was); });", "    }).catch(function () { btn._ltBusy = false; });"]],
  "network-shows-note": [[FEED, "    }).catch(function () { btn._ltBusy = false; set(!on, was); });", "    }).catch(function () { btn._ltBusy = false; set(!on, was); note(el, \"That did not work. Check your connection.\"); });"]],
  "market-network-keeps-state": [[HTAB, "    }).catch(function () { btn._ltBusy = false; set(!on, was); });", "    }).catch(function () { btn._ltBusy = false; });"]],
  "market-network-shows-note": [[HTAB, "    }).catch(function () { btn._ltBusy = false; set(!on, was); });", "    }).catch(function () { btn._ltBusy = false; set(!on, was); cardNote(card, \"That did not work. Check your connection.\"); });"]],
  // B10b: a refusal with its reason
  "refusal-keeps-state": [[FEED, "      if (!r.ok) { set(!on, was); if (refusal(r)) note(el, r.body.error); return; }", "      if (!r.ok) { if (refusal(r)) note(el, r.body.error); return; }"]],
  "refusal-reason-hidden": [[FEED, "      if (!r.ok) { set(!on, was); if (refusal(r)) note(el, r.body.error); return; }", "      if (!r.ok) { set(!on, was); return; }"]],
  "market-refusal-keeps-state": [[HTAB, "      if (!r.ok) { set(!on, was); if (r.status >= 400", "      if (!r.ok) { if (r.status >= 400"]],
  "market-refusal-reason-hidden": [[HTAB, " && r.body.error !== \"\") cardNote(card, r.body.error); return; }", " && r.body.error !== \"\") {} return; }"]],
  // B11: reduced motion
  "reduced-motion-ignored": [[POP, "  function still() { return !!(window.matchMedia", "  function still() { return false && !!(window.matchMedia"]],
  // B12: page errors
  "page-error": [[POP, "    sound(on, kind);\n  }", "    sound(on, kind);\n    window.__ltMissing.x = 1;\n  }"]],
  // S
  "not-loaded-on-profile": [[PROFILE, "<script src=\"/scripts/bf-pop.js\"></script>", ""]],
  "not-precached": [[SW, "  \"/scripts/bf-pop.js\",", ""]],
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"ld\";"]],
  "reverb-shorter": [[POP, "Math.round(ctx.sampleRate * 2.4)", "Math.round(ctx.sampleRate * 1.2)"]]
};
const T = H.setup(__filename, MUTATIONS, [POP, FEED, HTAB, HOME, PROFILE, AUD, SW]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const SHOTS = process.env.LT_SHOTS || "";

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const pop = FILES[POP] || "", sw = FILES[SW] || "";
  const before = f => /<script src="\/scripts\/bf-pop\.js"><\/script>[^\n]*\n<script src="\/scripts\/bf-feed\.js"><\/script>/.test(FILES[f] || "");
  check("S1. bf-pop.js is loaded just before bf-feed.js on home.html, profile.html and audience.html", [HOME, PROFILE, AUD].every(before), J([HOME, PROFILE, AUD].map(before)));
  // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
  // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
  // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  check("S2. sw.js SHELL_REV \"snd1\" and bf-pop.js precached", /\nvar SHELL_REV = "snd1";/.test(sw) && has(sw, "  \"/scripts/bf-pop.js\","));
  const want = ["MOVE = 10, LONG = 600, EAT = 700, TOTAL = 900, SPLIT = .55, SEGS = 40, DOTS = 28, BOX = 240", "EASE = \"cubic-bezier(.3,.7,.4,1)\"",
    "C1 = [0x22, 0xD3, 0xEE], C2 = [0x4F, 0x7B, 0xFF], C3 = [0x7C, 0x5C, 0xFF]", "Math.min(2, window.devicePixelRatio || 1)", "R = 32 * (Math.max(r.width, r.height) / 52)",
    "g.lineWidth = 1.2;", "d = out3(q) * 28, al = .9 * (1 - q)", "1.1, 0, 2 * Math.PI", "mix-blend-mode:screen", "pointer-events:none",
    "comp.threshold.value = -14; comp.ratio.value = 4;", "master.gain.value = .9;", "Math.round(ctx.sampleRate * 2.4)", "Math.pow(1 - i / len, 3.2)", "ret.gain.value = .55;",
    "bp.type = \"bandpass\"; bp.Q.value = 3;", "bp.frequency.setValueAtTime(220, t); bp.frequency.exponentialRampToValueAtTime(1300, t + .32);", "env(ag, t, .07, .16, .26);", "send(ag, .9, .6);",
    "t2 = t + .30, f = 164.8 * m", "o.type = \"triangle\"", "lp.frequency.value = 4 * f;", "env(tg, t2, .16, .004, .9);", "send(tg, .7, .85);",
    "s.frequency.setValueAtTime(58 * m, t2); s.frequency.exponentialRampToValueAtTime(50 * m, t2 + .5);", "env(sg, t2, .22, .004, .5);", "send(sg, 1, .15);",
    "o.type = \"sine\"; o.frequency.value = 330;", "env(g, t, .03, .005, .115);", "soundOn(kind === \"save\" ? .84 : 1)",
    "{ transform: \"scale(.9)\", easing: EASE }, { transform: \"scale(1.12)\", offset: .4, easing: EASE }, { transform: \"scale(1)\" }], { duration: 280 }",
    "{ transform: \"scale(1)\" }, { transform: \"scale(.86)\" }, { transform: \"scale(1)\" }], { duration: 160 }",
    "touch-action:manipulation;-webkit-tap-highlight-color:transparent;-webkit-user-select:none;user-select:none", "{transform:scale(.94)}"];
  const miss = want.filter(w => !has(pop, w));
  check("S3. bf-pop.js carries the specified numbers (gesture 10 px / 600 ms; thread 900 ms, 55 percent, 40 segments, 28 dots, 240 px, 1.2 px, 32 px for 52, 1.1 px, 28 px; colours; pop and dip; the compressor, reverb, air, tone, sub and off voices)",
    miss.length === 0, J(miss));
}

/* ══ the world: the frontend's files (the check's copies for its own), the API answered here ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "v@example.test", full_name: "Vera Viewer", username: "vera", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const pid = n => "dddddddd-0000-4000-8000-" + String(n).padStart(12, "0"), lid = n => "cccccccc-0000-4000-8000-" + String(n).padStart(12, "0"), uid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
const T0 = "2026-12-17T10:00:00.000Z";
const REASON = "Confirm your email to like and save.";   // NAMED (Dec 17 2026, LTB): the refusal's reason B10b expects shown. BEFORE none
function world() {
  return {
    posts: [1, 2, 3].map(n => ({ id: pid(n), author: { id: uid(n + 1), name: "Maker " + n, username: "maker" + n, avatar_url: null }, author_id: uid(n + 1), body: "Fresh glaze test " + n, intent: "share",
      created_at: T0, like_count: 12, comment_count: 3, share_count: 1, save_count: 4, liked: false, saved: false, media: [], mine: false })),
    listings: [1, 2, 3].map(n => ({ id: lid(n), title: "Hand-thrown mug " + n, price_bfc: 24, kind: "physical", photo: null, link: "/listing/" + lid(n), category: { slug: "art", name: "Art & Crafts" },
      seller: { id: uid(n + 1), name: "Maker " + n, username: "maker" + n }, following: false, liked: false, saved: false, like_count: 7, save_count: 2, created_at: T0 })),
    calls: [], fail: false, delay: 150
  };
}
function answer(W, method, p) {
  if (p === "/api/auth/me") return [200, { user: ME, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } }];
  if (/^\/api\/feed\/(foryou|following|local)$/.test(p)) return [200, { posts: W.posts, next_cursor: null }];
  if (p === "/api/home/market") return [200, { listings: W.listings, next_cursor: null }];
  if (p === "/api/home/tabs") return [200, { market_new: false, reach: "25" }];
  const m = /^\/api\/(posts|listings)\/([^/]+)\/(like|save)$/.exec(p);
  if (m) {
    W.calls.push(method + " " + m[1] + " " + m[3]);
    // NAMED (Dec 17 2026, LTB): W.fail "refuse" answers a 403 with a reason; "network" gets no answer (the route aborts it, below).
    // BEFORE if (W.fail) return [500, { error: "The check's server said no." }];
    if (W.fail === "refuse") return [403, { error: REASON }];
    if (W.fail === "network") return [0, {}];   // aborted by the route: nothing stored
    const x = (m[1] === "posts" ? W.posts : W.listings).find(y => y.id === m[2]) || {}, k = m[3] === "like" ? "like_count" : "save_count", on = method === "POST";
    x[k] = Math.max(0, (x[k] || 0) + (on ? 1 : -1)); x[m[3] === "like" ? "liked" : "saved"] = on;
    return [200, { ok: true, like_count: x.like_count, save_count: x.save_count, comment_count: x.comment_count, share_count: x.share_count }];
  }
  if (p === "/api/user/preferences") return [200, { ok: true, preferences: {} }];
  return [200, method === "GET" ? {} : { ok: true }];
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
// in the page: the oscillators started (type and first frequency), the clicks that reached past the capture phase, pointerup times
const PROBE = () => {
  window.__osc = []; window.__clicks = 0; window.__up = 0;
  const AC = window.AudioContext || window.webkitAudioContext;
  if (AC) {
    const co = AC.prototype.createOscillator;
    AC.prototype.createOscillator = function () {
      const o = co.call(this), f = o.frequency, sv = f.setValueAtTime.bind(f), st = o.start.bind(o);
      let first = null;
      f.setValueAtTime = function (v, t) { if (first === null) first = v; return sv(v, t); };
      o.start = function (t) { window.__osc.push({ type: o.type, f: Math.round((first === null ? f.value : first) * 10) / 10 }); return st(t); };
      return o;
    };
  }
  window.addEventListener("click", e => { if (e.target && e.target.closest && e.target.closest(".bfp-act,.bfm-act")) window.__clicks++; });
  document.addEventListener("pointerup", () => { window.__up = performance.now(); }, true);
};
const med = a => { const s = a.slice().sort((x, y) => x - y); return s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2; };
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function open(browser, W, srv, tab, o) {
  o = o || {};
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, serviceWorkers: "block", reducedMotion: o.reduced ? "reduce" : "no-preference" });
  await ctx.route(API + "/**", async route => {
    const rq = route.request(), u = new URL(rq.url());
    if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
    const [code, b] = answer(W, rq.method(), u.pathname);
    if (/\/(like|save)$/.test(u.pathname) && W.delay) await sleep(W.delay);
    if (/\/(like|save)$/.test(u.pathname) && W.fail === "network") return route.abort("internetdisconnected").catch(() => { /* page gone */ });   // NAMED (Dec 17 2026, LTB). BEFORE none
    route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(b) }).catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t]) => { try { localStorage.setItem("bf_token", "x.eyJpZCI6ImEifQ.y"); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_home_tab", t); } catch (e) { /* none */ } }, [ME, tab]);
  await ctx.addInitScript(PROBE);
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(tab + ": " + String(e.message).slice(0, 200)));
  await page.goto("http://127.0.0.1:" + srv.address().port + "/home.html?tab=" + tab, { waitUntil: "load" });
  const sel = tab === "market" ? ".bfm-act[data-mact=like]" : ".bfp-act[data-act=like]";
  await page.waitForFunction(s => [...document.querySelectorAll(s)].some(x => { const r = x.getBoundingClientRect(); return r.width > 0 && r.top >= 0 && r.bottom <= innerHeight; }), sel, { timeout: 15000 }).catch(() => {});
  await sleep(600);
  return { ctx, page, errors };
}
// the visible button of a kind, tagged with an id; its icon's centre
async function target(page, tab, kind) {
  const sel = tab === "market" ? ".bfm-act[data-mact=" + kind + "]" : ".bfp-act[data-act=" + kind + "]", id = "lt-" + tab + "-" + kind;
  return page.evaluate(([s, id]) => {
    const e = [...document.querySelectorAll(s)].find(x => { const r = x.getBoundingClientRect(); return r.width > 0 && r.top >= 0 && r.bottom <= innerHeight; });
    if (!e) return null;
    const old = document.getElementById(id);
    if (old && old !== e) old.removeAttribute("id");   // after a swipe the visible button may be another post's: one id, one button
    e.id = id;
    const r = (e.querySelector(".bfpb-ic") || e).getBoundingClientRect();
    return { id, x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width };
  }, [sel, id]);
}
const stateOf = (page, id) => page.evaluate(id => {
  const e = document.getElementById(id), c = e && e.querySelector("[data-count],[data-mcount]");
  return e ? { pressed: e.getAttribute("aria-pressed"), count: c ? c.textContent : null } : null;
}, id);
// boxes of the card or post holding the button and of every element in it (the avatar, the rail, the words, every button), all but the
// icon's own insides (.bfpb-ic scales by a transform while it pops, which moves no other box)
const boxes = (page, id) => page.evaluate(id => {
  const e = document.getElementById(id), card = e && (e.closest(".bfp-post") || e.closest(".bfm-card"));
  if (!card) return null;
  const b = x => { const r = x.getBoundingClientRect(); return [r.x, r.y, r.width, r.height].map(v => Math.round(v * 100) / 100); };
  return [b(card)].concat([...card.querySelectorAll("*")].filter(x => !x.closest(".bfpb-ic")).map(b));
}, id);
const canvases = page => page.evaluate(() => [...document.querySelectorAll("canvas.bfpop-thread")].map(c => {
  const r = c.getBoundingClientRect(), cs = getComputedStyle(c);
  let lit = 0;
  try { const g = c.getContext("2d"), d = g.getImageData(0, 0, c.width, c.height).data; for (let i = 3; i < d.length; i += 4) if (d[i] > 0) lit++; } catch (e) { lit = -1; }
  return { parent: c.parentNode === document.body ? "body" : (c.parentNode && c.parentNode.className) || "?", pos: cs.position, pe: cs.pointerEvents, blend: cs.mixBlendMode, w: c.width, h: c.height,
    cx: r.x + r.width / 2, cy: r.y + r.height / 2, cw: r.width, lit };
}));
// one tap; the time from pointerup to the first frame (its timestamp) where the icon's fill has changed
async function timedTap(page, t) {
  await page.evaluate(id => {
    const base = document.getElementById(id).querySelector(".bfpb-base"); window.__f0 = getComputedStyle(base).fill; window.__ff = 0; window.__up = 0;
    const loop = ts => { if (window.__up && getComputedStyle(base).fill !== window.__f0) { window.__ff = Math.max(0, ts - window.__up); window.__ffDone = true; return; } requestAnimationFrame(loop); };
    window.__ffDone = false; requestAnimationFrame(loop);
  }, t.id);
  await page.touchscreen.tap(t.x, t.y);
  await page.waitForFunction(() => window.__ffDone === true, null, { timeout: 3000 }).catch(() => {});
  return page.evaluate(() => window.__ffDone ? Math.round(window.__ff * 10) / 10 : 9999);
}
const settled = async (W, n) => { for (let i = 0; i < 40 && W.calls.length < n; i++) await sleep(25); await sleep(W.delay + 120); };

async function rail(browser, W, srv, tab, M) {
  const S = await open(browser, W, srv, tab), page = S.page;
  M[tab] = {};
  for (const kind of ["like", "save"]) {
    const t = await target(page, tab, kind);
    if (!t) { M[tab][kind] = null; continue; }
    const R = M[tab][kind] = { taps: [], counts: [], calls0: W.calls.length };
    for (let i = 0; i < 10; i++) {
      const s0 = await stateOf(page, t.id);
      R.taps.push(await timedTap(page, t));
      const s1 = await stateOf(page, t.id);
      await settled(W, R.calls0 + 2 * i + 1);
      await page.touchscreen.tap(t.x, t.y);
      await settled(W, R.calls0 + 2 * i + 2);
      const s2 = await stateOf(page, t.id);
      if (i < 3) R.counts.push([s0, s1, s2]);
    }
    R.calls = W.calls.slice(R.calls0);
    R.clicks = await page.evaluate(() => window.__clicks);
  }
  // nothing moves while the effect plays, the canvas, the pop, the sound, and the canvas gone after 1100 ms
  const t = await target(page, tab, "like");
  if (t) {
    const b0 = await boxes(page, t.id);
    await page.evaluate(() => { window.__osc = []; });
    await page.touchscreen.tap(t.x, t.y);
    const anims = await page.evaluate(id => (document.getElementById(id).querySelector(".bfpb-ic").getAnimations() || []).map(a => {
      const k = a.effect.getKeyframes(), tm = a.effect.getTiming();
      return { d: tm.duration, ease: tm.easing, k: k.map(x => [Math.round(x.computedOffset * 100) / 100, x.transform, x.easing]) };
    }), t.id);
    await sleep(300);
    const mid = { b: await boxes(page, t.id), cv: await canvases(page) };
    if (SHOTS && tab) { /* shots are taken in their own pass (shots below) */ }
    await sleep(800);
    const rest = { b: await boxes(page, t.id), cv: await canvases(page), osc: await page.evaluate(() => window.__osc.slice()) };
    await settled(W, 0);
    await page.evaluate(() => { window.__osc = []; });
    await page.touchscreen.tap(t.x, t.y);   // off
    const offAnims = await page.evaluate(id => (document.getElementById(id).querySelector(".bfpb-ic").getAnimations() || []).map(a => ({ d: a.effect.getTiming().duration, k: a.effect.getKeyframes().map(x => x.transform) })), t.id);
    await sleep(120);
    const off = { cv: await canvases(page), anims: offAnims };
    await sleep(300);
    off.osc = await page.evaluate(() => window.__osc.slice());
    await settled(W, 0);
    // Save's voices
    const ts = await target(page, tab, "save");
    await page.evaluate(() => { window.__osc = []; });
    if (ts) await page.touchscreen.tap(ts.x, ts.y);
    await sleep(450);
    const saveOsc = await page.evaluate(() => window.__osc.slice());
    await settled(W, 0);
    if (ts) { await page.touchscreen.tap(ts.x, ts.y); await settled(W, 0); }
    M[tab].fx = { t, b0, anims, mid, rest, off, saveOsc, b1: await boxes(page, t.id) };
  }
  // NAMED (Dec 17 2026, LTB): two failures. A network failure (no answer): the state turns at once, then quietly back, no note. A refusal
  // with a reason (403): back too, and the reason in the post's or card's note. BEFORE one failure (a 500), expected quiet.
  if (t) {
    const noteOf = () => page.evaluate(id => { const e = document.getElementById(id), c = e.closest(".bfp-post") || e.closest(".bfm-card"), n = c && c.querySelector(".bfp-note,.bfm-note"); return n ? n.textContent : ""; }, t.id);
    for (const mode of ["network", "refuse"]) {
      const s0 = await stateOf(page, t.id);
      W.fail = mode;
      await page.touchscreen.tap(t.x, t.y);
      const s1 = await stateOf(page, t.id);
      await sleep(W.delay + 350);
      const s2 = await stateOf(page, t.id);
      const note = await noteOf();
      W.fail = false;
      M[tab][mode] = { s0, s1, s2, note };
    }
  }
  M[tab].errors = S.errors;
  await S.ctx.close();
}

// For You only: swipes, drags, long presses, keys, double fire
async function gestures(browser, W, srv, M) {
  const S = await open(browser, W, srv, "foryou"), page = S.page, t = await target(page, "foryou", "like");
  if (!t) { M.g = null; await S.ctx.close(); return; }
  const G = M.g = {};
  const c0 = W.calls.length, s0 = await stateOf(page, t.id);
  // a 40 px swipe up that starts on the heart (the feed scrolls; no like)
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: t.x, y: t.y, id: 1 }] });
  for (let i = 1; i <= 8; i++) { await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: t.x, y: t.y - i * 5, id: 1 }] }); await sleep(16); }
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  await sleep(500);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.evaluate(id => { const e = document.getElementById(id); e.scrollIntoView({ block: "center" }); }, t.id).catch(() => {});
  await sleep(300);
  const t2 = await target(page, "foryou", "like") || t;
  G.swipe = { calls: W.calls.slice(c0), s0, s1: await stateOf(page, t2.id) };
  // a 12 px mouse drag inside the button (the pointer stays on it, so a click follows)
  const c1 = W.calls.length;
  await page.mouse.move(t2.x, t2.y); await page.mouse.down();
  for (let i = 1; i <= 4; i++) { await page.mouse.move(t2.x, t2.y + i * 3); await sleep(16); }
  await page.mouse.up();
  await sleep(W.delay + 200);
  G.drag = { calls: W.calls.slice(c1), s: await stateOf(page, t2.id) };
  // a long press (700 ms)
  const c2 = W.calls.length;
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: t2.x, y: t2.y, id: 2 }] });
  await sleep(700);
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  await sleep(W.delay + 200);
  G.long = { calls: W.calls.slice(c2), s: await stateOf(page, t2.id) };
  // one tap: one request, and the click after it reaches no handler
  const c3 = W.calls.length, k0 = await page.evaluate(() => window.__clicks);
  await page.touchscreen.tap(t2.x, t2.y);
  await sleep(W.delay + 250);
  G.one = { calls: W.calls.slice(c3), clicks: (await page.evaluate(() => window.__clicks)) - k0, s: await stateOf(page, t2.id) };
  await page.touchscreen.tap(t2.x, t2.y); await sleep(W.delay + 250);
  // Enter and Space
  const c4 = W.calls.length;
  await page.focus("#" + t2.id); await page.keyboard.press("Enter");
  await sleep(W.delay + 200);
  const sk1 = await stateOf(page, t2.id);
  await page.focus("#" + t2.id); await page.keyboard.press(" ");
  await sleep(W.delay + 200);
  G.keys = { calls: W.calls.slice(c4), s1: sk1, s2: await stateOf(page, t2.id), s0: G.one.s };
  M.gErrors = S.errors;
  await S.ctx.close();
}

async function reduced(browser, W, srv, M) {
  const S = await open(browser, W, srv, "foryou", { reduced: true }), page = S.page, t = await target(page, "foryou", "like");
  if (!t) { M.red = null; await S.ctx.close(); return; }
  const s0 = await stateOf(page, t.id);
  await page.touchscreen.tap(t.x, t.y);
  const s1 = await stateOf(page, t.id);
  const anims = await page.evaluate(id => document.getElementById(id).querySelector(".bfpb-ic").getAnimations().length, t.id);
  const cv = [];
  for (const ms of [60, 240, 300]) { await sleep(ms); cv.push((await canvases(page)).length); }
  M.red = { s0, s1, anims, cv };
  await settled(W, 0);
  await page.touchscreen.tap(t.x, t.y); await settled(W, 0);
  M.redErrors = S.errors;
  await S.ctx.close();
}

// LT_SHOTS: For You and Market at 390, mid-ring (300 ms) and at rest, Like and Save
async function shots(browser, W, srv) {
  fs.mkdirSync(SHOTS, { recursive: true });
  for (const tab of ["foryou", "market"]) {
    const S = await open(browser, W, srv, tab), page = S.page;
    for (const kind of ["like", "save"]) {
      const t = await target(page, tab, kind);
      if (!t) continue;
      await page.touchscreen.tap(t.x, t.y);
      await sleep(300);
      await page.screenshot({ path: path.join(SHOTS, tab + "-" + kind + "-mid-300ms.png") });
      await sleep(1100);
      await page.screenshot({ path: path.join(SHOTS, tab + "-" + kind + "-rest.png") });
      await settled(W, 0);
    }
    await S.ctx.close();
  }
}

/* ══ B. the page ══ */
async function inBrowser() {
  console.log("\n══ B. the page in a real browser (390 x 844) ══");
  const L = await browserLaunch();
  if (L.err) { check("B. a headless Chromium starts", false, L.err); return; }
  const W = world(), srv = await serve(), M = {};
  try {
    await rail(L.browser, W, srv, "foryou", M);
    await rail(L.browser, W, srv, "market", M);
    await gestures(L.browser, W, srv, M);
    await reduced(L.browser, W, srv, M);
    if (SHOTS) await shots(L.browser, W, srv);
  } catch (e) { check("B. the page runs to the end", false, e && e.stack); }
  await L.browser.close().catch(() => {}); srv.close();

  const rails = ["foryou", "market"], kinds = ["like", "save"];
  const got = (tab, k) => M[tab] && M[tab][k];
  const meds = rails.map(tab => kinds.map(k => got(tab, k) ? med(got(tab, k).taps) : null));
  check("B1. pointerup to the first filled frame under 16 ms (median of 10): For You Like and Save, Market Like and Save",
    meds.every(r => r.every(v => v !== null && v < 16)), J({ medians: meds, taps: rails.map(tab => kinds.map(k => got(tab, k) && got(tab, k).taps)) }));
  const step = r => { const n = x => Number(String(x).replace(/[^0-9]/g, "")); return r && r.every(([a, b, c]) => a.pressed === "false" && b.pressed === "true" && c.pressed === "false" && n(b.count) === n(a.count) + 1 && n(c.count) === n(a.count)); };
  check("B2. the number moves by exactly 1 on the tap (in the same frame as the fill) and back by 1 on the next tap, For You and Market, Like and Save",
    rails.every(tab => kinds.every(k => step(got(tab, k) && got(tab, k).counts))), J(rails.map(tab => kinds.map(k => got(tab, k) && got(tab, k).counts && got(tab, k).counts[0]))));
  const fx = tab => M[tab] && M[tab].fx;
  check("B3. the post or card and every element in it (avatar, rail, words, buttons; not the icon's insides) keep their boxes: before the tap, mid-effect (300 ms), at rest and after turning off (For You and Market)",
    rails.every(tab => fx(tab) && fx(tab).b0 && J(fx(tab).b0) === J(fx(tab).mid.b) && J(fx(tab).b0) === J(fx(tab).rest.b) && J(fx(tab).b0) === J(fx(tab).b1)),
    J(rails.map(tab => fx(tab) && [fx(tab).b0, fx(tab).mid.b])));
  const cvOk = (tab) => {
    const f = fx(tab), c = f && f.mid.cv[0];
    return !!c && f.mid.cv.length === 1 && c.parent === "body" && c.pos === "fixed" && c.pe === "none" && c.blend === "screen" && c.w === 480 && c.h === 480 && c.cw === 240 &&
      Math.abs(c.cx - f.t.x) < 1 && Math.abs(c.cy - f.t.y) < 1 && c.lit > 0;
  };
  check("B4. turning on draws the Light Thread: one 240 px canvas (480 at 2x), fixed on body, centred on the icon, no pointer events, blend screen, lit mid-way; gone after 1100 ms; none on turning off",
    rails.every(tab => cvOk(tab) && fx(tab).rest.cv.length === 0 && fx(tab).off.cv.length === 0), J(rails.map(tab => fx(tab) && { mid: fx(tab).mid.cv, rest: fx(tab).rest.cv.length, off: fx(tab).off.cv.length, at: [fx(tab).t.x, fx(tab).t.y] })));
  const E = "cubic-bezier(0.3, 0.7, 0.4, 1)";
  const popOk = tab => { const a = fx(tab) && fx(tab).anims.find(x => x.d === 280); return !!a && a.ease === "linear" && J(a.k) === J([[0, "scale(0.9)", E], [0.4, "scale(1.12)", E], [1, "scale(1)", "linear"]]); };
  const dipOk = tab => { const a = fx(tab) && fx(tab).off.anims.find(x => x.d === 160); return !!a && J(a.k) === J(["scale(1)", "scale(0.86)", "scale(1)"]); };
  check("B5. the pop: scale .9, 1.12 at .4, 1 over 280 ms with the easing on each keyframe (the timeline linear); turning off dips 1, .86, 1 over 160 ms",
    rails.every(tab => popOk(tab) && dipOk(tab)), J(rails.map(tab => fx(tab) && [fx(tab).anims, fx(tab).off.anims])));
  const os = l => J((l || []).map(o => o.type + " " + o.f).sort());
  check("B6. the sound's voices: Like on a triangle 164.8 Hz and a sine 58 Hz; Save on 138.4 and 48.7 (x .84); off one sine 330 Hz",
    rails.every(tab => fx(tab) && os(fx(tab).rest.osc) === J(["sine 58", "triangle 164.8"]) && os(fx(tab).saveOsc) === J(["sine 48.7", "triangle 138.4"]) && os(fx(tab).off.osc) === J(["sine 330"])),
    J(rails.map(tab => fx(tab) && [fx(tab).rest.osc, fx(tab).saveOsc, fx(tab).off.osc])));
  const g = M.g;
  check("B7. a 40 px swipe that starts on the heart, a 12 px drag and a 700 ms press do not like (no request, still unpressed)",
    !!g && g.swipe.calls.length === 0 && g.swipe.s1.pressed === "false" && g.drag.calls.length === 0 && g.drag.s.pressed === "false" && g.long.calls.length === 0 && g.long.s.pressed === "false",
    J(g && { swipe: g.swipe, drag: g.drag, long: g.long }));
  check("B8. one tap is one like: one request, and its click reaches no other handler (20 taps per button above: 20 requests, no clicks)",
    !!g && J(g.one.calls) === J(["POST posts like"]) && g.one.clicks === 0 && g.one.s.pressed === "true" &&
    rails.every(tab => kinds.every(k => got(tab, k) && got(tab, k).calls.length === 20 && got(tab, k).clicks === 0)),
    J(g && { one: g.one, per: rails.map(tab => kinds.map(k => got(tab, k) && [got(tab, k).calls.length, got(tab, k).clicks])) }));
  check("B9. Enter and Space still turn Like (one request each)",
    !!g && J(g.keys.calls) === J(["POST posts like", "DELETE posts like"]) && g.keys.s1.pressed === "true" && g.keys.s2.pressed === "false", J(g && g.keys));
  // NAMED (Dec 17 2026, LTB): B10 split in two. BEFORE check("B10. a failed request: the state turned at once, then quietly back with the
  // number, and no note (For You and Market)", ...) over a 500
  const back = f => !!f && f.s0.pressed === "false" && f.s1.pressed === "true" && f.s2.pressed === "false" && f.s2.count === f.s0.count;
  check("B10a. a network failure (no answer): the state turned at once, then quietly back with the number, and no note (For You and Market)",
    rails.every(tab => M[tab] && back(M[tab].network) && M[tab].network.note === ""), J(rails.map(tab => M[tab] && M[tab].network)));
  check("B10b. a refusal with a reason (403, \"" + REASON + "\"): back with the number, and that reason in the post's or card's note (For You and Market)",
    rails.every(tab => M[tab] && back(M[tab].refuse) && M[tab].refuse.note === REASON), J(rails.map(tab => M[tab] && M[tab].refuse)));
  check("B11. reduced motion: no canvas, no animation, and the state still turns at once",
    !!M.red && M.red.s1.pressed === "true" && M.red.s0.pressed === "false" && M.red.anims === 0 && M.red.cv.every(n => n === 0), J(M.red));
  const errs = [].concat((M.foryou || {}).errors || [], (M.market || {}).errors || [], M.gErrors || [], M.redErrors || []);
  check("B12. no page errors", errs.length === 0, J(errs));
}

(async () => {
  statics();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
