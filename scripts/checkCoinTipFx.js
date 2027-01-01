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
   checkCoinTipFx.js — CT (Dec 10 2026): the coin tip effect on Live, the
   BFC sounds, and Tip BFC on the owner's own posts, exactly as approved
   (Downloads\design\ct\project: coin-tip-effect.html, the reference; its
   signature in scripts/checkCoinTipFx.ref.json, taken from that file's own
   build(fx) with its Math.random numbers marked).

   NAMED (Dec 10 2026, CT). BEFORE: none (a new check).

     S. the files: the coin files (150 and 34, each 1x 2x 3x, Lanczos from
        coin-master.png), the three approved sounds unchanged, bf-coin-sound.js
        loaded by bf-session.js, SHELL_REV "ct" and everything new precached,
        the effect's layer page-only and never in the way of a tap
     A. the effect in the page (scripts/bf-live.js in jsdom, element.animate
        recorded): a live tip plays it; the same one, spark for spark, for two
        viewers and the host; the three effects' timings, keyframes, sparks
        and colours are the reference's; never for the comments a stream or
        the first poll sends back; one after another, in order, at most 5
        waiting and "+N more"; prefers-reduced-motion: a fade, no spin; the
        sound: the host hears it, a muted viewer does not, nothing before the
        first tap; the host's composite (the stream) never draws it
     B. "you received BFC" (scripts/bf-coin-sound.js, lib/inboxBfc.js, GET
        /api/inbox/counts): only the member's own received notices, once per
        event, never while hidden, never before the first tap, never a stale one
     C. Tip BFC on your own post (lib/postTips.js ownTipsFor, lib/posts.js,
        scripts/bf-feed.js): the count and total only in the owner's copy,
        right (1,200 tips: every page read), the slot's words, the tap note for
        about 3 s, the rail unmoved

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   Never the real database, never R2, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const BFLIVE = "scripts/bf-live.js", SOUND = "scripts/bf-coin-sound.js", FEED = "scripts/bf-feed.js", SESSION = "scripts/bf-session.js", SAFEJS = "scripts/bf-safety.js", SW = "sw.js";
const TIPS = "@lib/postTips.js", POSTS = "@lib/posts.js", INBFC = "@lib/inboxBfc.js", SERVER = "@server.js";
const MUTATIONS = {
  // A
  "no-effect": [[BFLIVE, "if (type === \"tip\" && !backlog && d && !(!C.host", "if (false && type === \"tip\" && !backlog && d && !(!C.host"]],
  "viewer-random-pick": [[BFLIVE, "function fxPick(key) { return FX_KINDS[fxHash(key) % 3]; }", "function fxPick(key) { return FX_KINDS[Math.floor(Math.random() * 3)]; }"]],
  "viewer-random-sparks": [[BFLIVE, "rnd = fxRand(fxHash(it.key) ^ 0x9E3779B9)", "rnd = Math.random"]],
  "fx-in-stream": [[BFLIVE, "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);\n", "    var p = L.photo; if (p) g.drawImage(p.img, p.x, p.y, p.w, p.h);\n    var fxi = document.querySelector(\".bflv-fx img\"); if (fxi) g.drawImage(fxi, 285, 565, 150, 150);\n"]],
  "fx-blocks-taps": [[BFLIVE, "\"#bflv .bflv-fx{position:absolute;inset:0;z-index:19;pointer-events:none;overflow:hidden}\",", "\"#bflv .bflv-fx{position:absolute;inset:0;z-index:19;overflow:hidden}\","],
    [BFLIVE, "    \"#bflv .bflv-fx *{pointer-events:none}\",\n", ""]],
  "sound-when-muted": [[BFLIVE, "    if (!C.host && !(S.video && S.video.muted === false)) return null;\n", ""]],
  "preload-holds-load": [[SOUND, "    if (document.readyState === \"complete\") preload(); else window.addEventListener(\"load\", preload);\n", "    preload();\n"]],
  "sound-before-tap": [[SOUND, "    if (!S.unlocked) { S.refused.push(", "    if (false) { S.refused.push("]],
  "queue-out-of-order": [[BFLIVE, "var it = F.q.shift(); if (!it) return;", "var it = F.q.pop(); if (!it) return;"]],
  "queue-grows": [[BFLIVE, "    if (waiting >= FX_MAX) {", "    if (false) {"]],
  "queue-overlaps": [[BFLIVE, "    if (!F.playing) fxNext();", "    fxNext();"]],
  "reduced-spins": [[BFLIVE, "    if (reduced) {\n      var rc", "    if (false) {\n      var rc"]],
  "timing-off": [[BFLIVE, "var FX_T = 2600,", "var FX_T = 2000,"]],
  "backlog-plays": [[BFLIVE, "self.on(e.type, e.data, e.id, backlog); });", "self.on(e.type, e.data, e.id); });"]],
  // B
  "received-sent-too": [[INBFC, ".eq(\"user_id\", userId).in(\"type\", BFC_IN_TYPES)", ".eq(\"actor_id\", userId).in(\"type\", BFC_IN_TYPES)"]],
  "received-order-too": [[INBFC, "const BFC_IN_TYPES = Object.freeze([\"post_tip\", \"live_tip\", \"support\", \"donation\", \"sale\"]);", "const BFC_IN_TYPES = Object.freeze([\"post_tip\", \"live_tip\", \"support\", \"donation\", \"sale\", \"order\"]);"]],
  "received-twice": [[SOUND, "    writeMark(k, bfcIn);\n    if (!(Number(bfcIn.age_s)", "    if (!(Number(bfcIn.age_s)"]],
  "received-while-hidden": [[SOUND, "    if (document.visibilityState === \"hidden\") return \"hidden\";\n", ""],
    [SOUND, "    if (document.visibilityState === \"hidden\") { S.refused.push({ name: name, why: why, reason: \"hidden\", at: Date.now() }); return false; }\n", ""],
    [SOUND, "    if (document.visibilityState === \"hidden\" || !token() ||", "    if (!token() ||"]],
  // C
  "own-count-to-others": [[TIPS, "    if (!mine || !p || p.author_id !== viewerId) return undefined;", "    if (!p) return undefined;"]],
  "own-shown-on-others": [[FEED, "var own = p && p.mine === true && p.own_tips", "var own = p && p.own_tips"]],
  "own-count-wrong": [[TIPS, "s.count++; s.total += Number(t.amount_bfc) || 0;", "s.count++; s.total += 1;"]],
  "own-count-first-page": [[TIPS, "      if (rows.length < OWN_PAGE) break;\n", "      break;\n"]],
  // NAMED (Dec 11 2026, TP): the own post's tap opens the wallet sheet, the count is the label. BEFORE "note-missing" (ownTipNote's tap
  // removed) and "rail-moves" (the count's absolute placing removed)
  "sheet-missing": [[FEED, "if (act.getAttribute(\"data-own\") === \"1\") ownSheet(post, act); else ", ""]],
  "note-back": [[FEED, "if (act.getAttribute(\"data-own\") === \"1\") ownSheet(post, act); else ", "if (act.getAttribute(\"data-own\") === \"1\") { var nt = document.createElement(\"div\"); nt.id = \"bfp-own-tip\"; nt.textContent = \"You can't tip your own post\"; document.body.appendChild(nt); } else "]],
  "rail-moves": [[FEED, "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{color:#F2DC9A}\"", "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{position:absolute;top:61px;color:#F2DC9A}\""]],
  "label-words": [[FEED, "(has ? '<span class=\"bfp-tip-n\">' + esc(n(own.count)) + '</span>' : '<span>Tip BFC</span>')", "'<span>Tip BFC</span>' + (has ? '<span class=\"bfp-tip-n\">' + esc(tipCount(own.count)) + '</span>' : \"\")"]]
};

const T = H.setup(__filename, MUTATIONS, [BFLIVE, SOUND, FEED, SESSION, SAFEJS, SW, TIPS, POSTS, INBFC, SERVER]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const REF = JSON.parse(fs.readFileSync(path.join(__dirname, "checkCoinTipFx.ref.json"), "utf8"));
const { JSDOM, VirtualConsole } = require("jsdom");
const u = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const settle = async n => { for (let i = 0; i < (n || 10); i++) await new Promise(r => setImmediate(r)); };
const wait = ms => new Promise(r => setTimeout(r, ms));
const quiet = async fn => { const w = console.warn, e = console.error; console.warn = () => {}; console.error = () => {}; try { return await fn(); } finally { console.warn = w; console.error = e; } };

/* ══ S. the files ══ */
function pngSize(file) { const b = fs.readFileSync(file); return [b.readUInt32BE(16), b.readUInt32BE(20)]; }
const SOUNDS = { "bfc-sparkle.mp3": "96af5dadabb77ad8", "bfc-warp.mp3": "f172a8d41008b584", "bfc-bloom.mp3": "c8fb5ef814dceb80" };   // the approved mp3s' sha256 (first 16)
function statics() {
  console.log("\n══ S. the files ══");
  const sizes = [34, 68, 102, 150, 300, 450].map(n => { const f = path.join(FE, "images", "bizcash", "coin-" + n + ".png"); return [n, fs.existsSync(f) ? pngSize(f) : null]; });
  check("S1. the effect's coin files: 150 and 34 px, each at 1x, 2x and 3x (coin-34, 68, 102, 150, 300, 450), each exactly its size", sizes.every(([n, s]) => s && s[0] === n && s[1] === n), J(sizes));
  const snd = Object.keys(SOUNDS).map(f => { const p = path.join(FE, "audio", "bfc", f); if (!fs.existsSync(p)) return [f, null]; const b = fs.readFileSync(p);
    return [f, crypto.createHash("sha256").update(b).digest("hex").slice(0, 16), b.length, b.slice(0, 3).toString("hex")]; });
  check("S2. the three approved sounds unchanged (A Sparkle, B Warp, C Bloom, mp3, small)", snd.every(([f, h, n]) => h === SOUNDS[f] && n < 100000), J(snd));
  const B = FILES[BFLIVE] || "", S = FILES[SOUND] || "";
  check("S3. bf-coin-sound.js loads the three sounds, once each, from /audio/bfc/", has(S, "sparkle: \"/audio/bfc/bfc-sparkle.mp3\", warp: \"/audio/bfc/bfc-warp.mp3\", bloom: \"/audio/bfc/bfc-bloom.mp3\"") && has(S, "a.preload = \"auto\""));
  check("S4. bf-session.js loads bf-coin-sound.js on every signed-in page", /function loadCoinSound\(\) \{[\s\S]{0,200}tag\.src = "\/scripts\/bf-coin-sound\.js";/.test(FILES[SESSION] || "") && has(FILES[SESSION], "    loadCoinSound();"));
  const sw = FILES[SW] || "";
  const want = ["/images/bizcash/coin-34.png", "/images/bizcash/coin-68.png", "/images/bizcash/coin-102.png", "/images/bizcash/coin-150.png", "/images/bizcash/coin-300.png", "/images/bizcash/coin-450.png",
    "/audio/bfc/bfc-sparkle.mp3", "/audio/bfc/bfc-warp.mp3", "/audio/bfc/bfc-bloom.mp3", "/scripts/bf-coin-sound.js", "/scripts/bf-live.js", "/scripts/bf-feed.js"];
  // NAMED (Dec 10 2026, PB): BEFORE "ct"; AFTER "pb" (PB: the fuller post buttons: maroon Like with the Sunburst, cosmic Save, white Share with its swoosh, the 40 px coin).
  // NAMED (Dec 11 2026, SCM-2): BEFORE "pb"; AFTER "scm" (save counts on posts and Market listings, the Market listing rail as PB's buttons)
  // NAMED (Dec 11 2026, TP): BEFORE "scm"; AFTER "tp" (the own-post wallet sheet, the Tip sheet, the shared cosmic sheet). GL: BEFORE "tp"; AFTER "gl" (the glass finish)
  // NAMED (Dec 11 2026, AU): BEFORE "gl"; AFTER "au" (Who engaged, Your audience, the agent reach-out)
  // NAMED (Dec 12 2026, LG): BEFORE "au"; AFTER "lg" (Live gifts: the Gifts button, the pinned card, bf-gifts.js)
  // NAMED (Dec 12 2026, MS): BEFORE "lg"; AFTER "ms" (messages and comments: the starry black glass, photos and GIFs in comments)
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): BEFORE "fx"; AFTER "mg" (Live guests in bf-live.js, Talk's photo tap beside GIF in bf-feed.js)
  // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
  // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
  // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
  // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
  // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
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
  check("S5. sw.js SHELL_REV \"snd1\" and every new file precached", /\nvar SHELL_REV = "snd1";/.test(sw) && want.every(f => has(sw, "\"" + f + "\"")), J(want.filter(f => !has(sw, "\"" + f + "\""))));
  check("S6. the effect's layer: page-only, over the whole Live screen (z-index 19, under the Tools dim's 20 and the sheets), and nothing in it takes a tap",
    has(B, "\"#bflv .bflv-fx{position:absolute;inset:0;z-index:19;pointer-events:none;overflow:hidden}\",") && has(B, "\"#bflv .bflv-fx *{pointer-events:none}\",") &&
    has(B, "if (!layer) { layer = document.createElement(\"div\"); layer.className = \"bflv-fx\"; layer.setAttribute(\"aria-hidden\", \"true\"); r.appendChild(layer); }"));
  const compose = (B.match(/Host\.prototype\.compose = function \(\) \{[\s\S]*?\n  \};/) || [""])[0];
  check("S7. the host's composite (what the stream carries) draws only the camera and the photo: nothing of the effect", compose && !/bflv-fx|fx[A-Z]|bizcash/.test(compose), compose.slice(0, 200));
  check("S8. the effect picks from the tip's own id, never from Math.random", has(B, "function fxPick(key) { return FX_KINDS[fxHash(key) % 3]; }") && !/function fx[A-Za-z]*\([^)]*\) \{[^\n]*Math\.random/.test(B) &&
    !/Math\.random/.test((B.match(/function fxBuild\([\s\S]*?\n    return A;\n  \}/) || [""])[0]));
  check("S10. the sounds preload once, only after the page's load event (a media element still fetching holds its page's load event: every signed-in page would wait on the sounds)",
    has(S, "    if (document.readyState === \"complete\") preload(); else window.addEventListener(\"load\", preload);\n") && (S.match(/preload\(\);/g) || []).length === 1);
  const route = H.routeStatement(FILES[SERVER] || "", "get", "/api/inbox/counts") || "";
  check("S9. GET /api/inbox/counts gives bfc_in, the caller's own newest received-BFC notice (lib/inboxBfc.js), no new server push",
    has(route, "counts.bfc_in = await require(\"./lib/inboxBfc\").newestIn(supabase, req.user.id, Date.now());"), route.slice(-400));
}

/* ══ A. the effect in the page ══ */
const LIVE = u(9001), HOST = u(9002), V1 = u(9003), V2 = u(9004), V3 = u(9005);
const ST = { id: LIVE, title: "Reading chapter 3 live", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null,
  watching: 3, server_now: Date.now(), host: { id: HOST, name: "Maya Clay Studio" }, following: false, mine: false };
function sse(blocks) { return blocks.map(b => (b.id ? "id: " + b.id + "\n" : "") + "event: " + b.event + "\ndata: " + JSON.stringify(b.data) + "\n\n").join(""); }
const HELLO = (o) => ({ event: "hello", id: 100, data: Object.assign({ live: LIVE, you: V1, resumed: false, host_id: HOST, mine: false, can_comment: true, can_tip: true, muted: false,
  comments: [{ id: 91, type: "tip", data: { cid: u(7002), kind: "tip", text: "Tipped 25 BFC", amount: 25, user: { id: V3, name: "Old Tip" }, host: false } }] }, o || {}) });
const tipEv = (n, name, amount) => ({ id: 100 + n, type: "tip", data: { cid: u(8000 + n), kind: "tip", text: "Tipped " + amount + " BFC", amount, user: { id: u(8500 + n), name }, host: false } });
const BATCH = list => ({ event: "batch", id: list[list.length - 1].id, data: list });

function dom(fetcher, opts) {
  opts = opts || {};
  const vc = new VirtualConsole(); const errors = [];
  vc.on("jsdomError", e => { if (!/Not implemented/.test(e.message)) errors.push(e.message); });
  const d = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"feedLive\">Live</button></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
  const w = d.window;
  w.localStorage.setItem("bf_token", "t");
  w.localStorage.setItem("bf_user", JSON.stringify({ id: opts.me || V1 }));
  w.API_URL = "https://api.test";
  w.BFFeed = { soon: () => {} };
  w.MediaSource = function () {}; w.MediaSource.isTypeSupported = () => true;
  w.matchMedia = q => ({ matches: !!(opts.reduced && /prefers-reduced-motion: reduce/.test(q)), media: q, addEventListener() {}, removeEventListener() {} });
  w.anims = [];
  w.Element.prototype.animate = function (k, o) { w.anims.push({ el: this, k: JSON.parse(JSON.stringify(k)), o: JSON.parse(JSON.stringify(o || {})) }); return { cancel() {}, pause() {}, currentTime: 0 }; };
  w.plays = [];
  w.HTMLMediaElement.prototype.play = function () { w.plays.push({ src: this.getAttribute("src") || this.src, muted: this.muted, at: Date.now() }); return Promise.resolve(); };
  w.HTMLMediaElement.prototype.pause = function () {}; w.HTMLMediaElement.prototype.load = function () {};
  w.delays = [];
  const realST = w.setTimeout.bind(w);
  // the effect's own 2.6 s step is shortened to 30 ms here (every delay it asks for is recorded first), so a queue plays out quickly
  w.setTimeout = function (f, ms) { w.delays.push(ms); return realST(f, opts.fast && ms === opts.fast ? 30 : ms); };
  let first = true;
  w.fetch = (url, o) => {
    url = String(url); o = o || {};
    if (/\/events/.test(url)) { if (!first) return new Promise(() => {}); first = false; }
    const p = Promise.resolve(fetcher(url, o, w)).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, text: async () => a.text || "", arrayBuffer: async () => a.bytes }));
    p.catch(() => {}); return p;
  };
  w.visible = true;
  Object.defineProperty(w.document, "visibilityState", { configurable: true, get: () => (w.visible ? "visible" : "hidden") });
  w.eval(FILES[SAFEJS]);
  w.eval(FILES[SOUND]);
  w.eval(FILES[BFLIVE]);
  return { d, w, errors };
}
function base(eventsAnswer, more) {
  return (url, o, w) => {
    if (/\/events/.test(url)) return typeof eventsAnswer === "function" ? eventsAnswer(url, w) : eventsAnswer;
    if (more) { const m = more(url, o, w); if (m) return m; }
    if (/\/api\/inbox\/counts/.test(url)) return { status: 200, body: { badge: 0, bfc_in: null } };
    if (/\/api\/live\/[^/]+$/.test(url)) return { status: 200, body: ST };
    if (/\/links\?/.test(url)) return { status: 200, body: { urls: {}, from: 0, count: 60 } };
    return { status: 200, body: {} };
  };
}
const FAST = 2600 + 150;
async function until(fn, ms) { const t = Date.now(); while (Date.now() - t < (ms || 8000)) { if (fn()) return true; await wait(20); } return false; }
const sigOf = a => ({ cls: a.el.className, style: { bg: a.el.style.background, shadow: a.el.style.boxShadow, filter: a.el.style.filter, blend: a.el.style.mixBlendMode, w: a.el.style.width, h: a.el.style.height, m: a.el.style.margin }, k: a.k, o: a.o });
const NUM = /(-?\d*\.?\d+(?:e-?\d+)?)/;
function masked(rec, random) { const t = JSON.stringify(rec).split(NUM); random.forEach(i => { t[2 * i + 1] = "R"; }); return t.join(""); }
function firstDiff(a, b) { let i = 0; while (i < a.length && a[i] === b[i]) i++; return i >= a.length && a.length === b.length ? null : [a.slice(Math.max(0, i - 80), i + 80), b.slice(Math.max(0, i - 80), i + 80)]; }

async function effect() {
  console.log("\n══ A. the effect in the page ══");
  // A1: a live tip plays the effect, with its label; the hello's old tip does not
  const tips3 = [tipEv(1, "Ray J.", 25), tipEv(2, "Luna Star", 100), tipEv(3, "Pat", 10)];
  const viewers = [];
  for (const me of [V1, V2, HOST]) {
    const v = dom(base({ status: 200, text: sse([HELLO({ you: me }), BATCH(tips3)]) }), { me, fast: FAST });
    await v.w.BFLive.watch(LIVE);
    if (me === HOST) { const S = v.w.BFLive.state(); if (S.cm) { S.cm.host = true; S.cm.me = HOST; } }
    viewers.push(v);
  }
  for (const v of viewers) await until(() => { const F = v.w.BFLive.state().fx; return F && F.played.length === 3 && !F.playing; }, 10000);
  const v1 = viewers[0], F1 = v1.w.BFLive.state().fx || { played: [] };
  check("A1. a tip that arrives in a live plays the coin effect, one per tip, the old tip in the hello never",
    F1.played.length === 3 && F1.played.every(p => /^c:/.test(p.key)) && !F1.played.some(p => p.key === "c:" + u(7002)), J(F1.played.map(p => [p.key, p.fx])));
  const labels = [];
  { const w = v1.w, saw = []; w.anims.filter(a => a.el.className === "bflv-fxl").forEach(a => saw.push(a.el.textContent.replace(/\s+/g, " ").trim())); labels.push(...saw); }
  check("A2. its label: \"<initials> <name> sent <amount> BFC\" (coin-tip-effect.html's pill)", J(labels) === J(["RJRay J. sent 25 BFC", "LSLuna Star sent 100 BFC", "PPat sent 10 BFC"]), J(labels));
  const seq = viewers.map(v => { const F = v.w.BFLive.state().fx || { played: [] }; return F.played.map(p => p.key + ":" + p.fx); });
  const anim = viewers.map(v => J(v.w.anims.filter(a => /^bflv-fx/.test(a.el.className)).map(sigOf)));
  check("A3. the same effects, in the same order, spark for spark, for two viewers and the host (from the tip's id, never Math.random)",
    J(seq[0]) === J(seq[1]) && J(seq[0]) === J(seq[2]) && anim[0] === anim[1] && anim[0] === anim[2] && anim[0].length > 1000, J(seq));
  check("A4. in the order they came, one after another: each step is the effect's 2.6 s and 150 ms more (never two at once)",
    J(F1.played.map(p => p.key)) === J(tips3.map(t => "c:" + t.data.cid)) && v1.w.delays.filter(ms => ms === FAST).length >= 3 &&
    v1.w.document.querySelectorAll("#bflv .bflv-fx").length === 1, J([F1.played.map(p => p.key), v1.w.delays.filter(ms => ms === FAST).length]));
  const kinds = { spin: 0, trip: 0, drop: 0 };
  for (let i = 0; i < 600; i++) kinds[v1.w.BFLive.fxPick("c:" + u(20000 + i))]++;
  check("A5. each tip gets one of the three, picked at random from its id (600 ids: each at least a fifth)", Object.values(kinds).every(n => n >= 120), J(kinds));
  // A6: the reference's own keyframes
  for (const fx of ["spin", "trip", "drop"]) {
    const w = v1.w; w.anims = [];
    const st = w.document.createElement("div");
    w.BFLive.fxBuild(st, { key: "c:ref", fx, name: "Luna", amount: 25, more: 0 }, false);
    const mine = w.anims.map(sigOf), ref = REF.effects[fx];
    let bad = mine.length !== ref.length ? ["count " + mine.length + " vs " + ref.length] : null;
    if (!bad) for (let i = 0; i < ref.length; i++) {
      const r = Object.assign({}, ref[i]); const rnd = r.random; delete r.random;
      const a = masked(mine[i], rnd), b = masked(r, rnd);
      if (a !== b) { bad = [i, firstDiff(a, b)]; break; }
    }
    check("A6. " + fx + ": every animation is coin-tip-effect.html's (2600 ms; the offsets, easings, delays, transforms, filters, colours; only its random numbers differ)", !bad, J(bad));
  }
  // A7: reduced motion
  {
    const v = dom(base({ status: 200, text: sse([HELLO(), BATCH([tipEv(4, "Ray J.", 25)])]) }), { reduced: true });
    await v.w.BFLive.watch(LIVE); await until(() => { const F = v.w.BFLive.state().fx; return F && F.played.length === 1; }, 5000);
    const a = v.w.anims.filter(x => /^bflv-fx/.test(x.el.className));
    const coin = a.find(x => x.el.className === "bflv-fxc");
    check("A7. prefers-reduced-motion: the coin fades in and out with the label; no spin, shake, rings or sparks",
      a.length === 2 && coin && coin.k.every(k => !("transform" in k) && !("filter" in k)) && !v.w.document.querySelector(".bflv-fxp,.bflv-fxr") && (v.w.BFLive.state().fx.played[0] || {}).reduced === true,
      J(a.map(x => [x.el.className, x.k])));
    v.w.BFLive.close();
  }
  // A8: the queue: at most 5, "+N more" on the last label
  {
    const eight = [1, 2, 3, 4, 5, 6, 7, 8].map(n => tipEv(10 + n, "Fan " + n, n));
    const v = dom(base({ status: 200, text: sse([HELLO(), BATCH(eight)]) }), { fast: FAST });
    v.w.fxHold = true;
    await v.w.BFLive.watch(LIVE); await until(() => { const F = v.w.BFLive.state().fx; return F && F.playing; }, 5000);
    const F = v.w.BFLive.state().fx, n0 = F.q.length + (F.playing ? 1 : 0), last = F.q[F.q.length - 1] || {};
    await until(() => F.played.length >= 5 && !F.playing, 8000);
    const lastLabel = v.w.anims.filter(a => a.el.className === "bflv-fxl").map(a => a.el.textContent.replace(/\s+/g, " ").trim()).pop();
    check("A8. 8 tips at once: 5 play (the one playing counts), in order; the other 3 are \"+3 more\" on the last label",
      n0 === 5 && last.more === 3 && F.played.length === 5 && J(F.played.map(p => p.name)) === J(["Fan 1", "Fan 2", "Fan 3", "Fan 4", "Fan 5"]) && /Fan 5 sent 5 BFC \+3 more$/.test(lastLabel || ""),
      J([n0, last.more, F.played.map(p => p.name), lastLabel]));
    v.w.BFLive.close();
  }
  // A9: the first poll's comments (backlog) never play; a tip in a later poll does
  {
    let polls = 0;
    const v = dom(base({ status: 429, body: { reason: "poll", poll_ms: 40 } }, (url) => {
      if (/\/comments/.test(url)) { polls++;
        if (!/after=/.test(url)) return { status: 200, body: { events: [tipEv(30, "Old", 5)], last_id: 130, poll_ms: 40, flags: { you: V1, host_id: HOST, can_comment: true, can_tip: true, muted: false } } };
        return { status: 200, body: { events: polls === 2 ? [tipEv(31, "New", 7)] : [], last_id: 131, poll_ms: 40 } }; }
      return null;
    }));
    await v.w.BFLive.watch(LIVE); await until(() => polls >= 4, 5000);
    const F = v.w.BFLive.state().fx || { played: [] };
    check("A9. polling: the tips the first poll sends back never play; a tip in a later poll does", F.played.length === 1 && F.played[0].name === "New", J(F.played.map(p => p.name)));
    v.w.BFLive.close();
  }
  // A10: the sound: a muted viewer hears nothing; before the first tap nothing plays; after the tap and "Tap for sound", the effect's own sound
  {
    let send = null;
    const v = dom(base(() => new Promise(r => { send = r; })), { fast: FAST });
    await v.w.BFLive.watch(LIVE); await settle(10);
    send({ status: 200, text: sse([HELLO(), BATCH([tipEv(40, "A", 1)])]) });
    await until(() => (v.w.BFLive.state().fx || { played: [] }).played.length === 1, 3000);
    const S = v.w.BFLive.state(), video = S.video;
    const noTap = (S.fx.played[0] || {}).sound === null && v.w.plays.length === 0;
    v.w.document.dispatchEvent(new v.w.Event("pointerdown"));   // the first tap
    const unlockPlays = v.w.plays.length;   // the unlock starts each file muted inside the tap
    S.fx.played.length = 0; v.w.plays.length = 0; S.fx.seen = {};
    v.w.BFLive.cmOn("tip", tipEv(41, "B", 2).data, 141);
    await until(() => S.fx.played.length === 1, 3000);
    const mutedViewer = video && video.muted === true && S.fx.played[0].sound === null && v.w.plays.length === 0;
    const pill = v.w.document.getElementById("bflvPill");
    pill.removeAttribute("data-waiting");   // jsdom has no pieces, so the viewer may say "waiting"; a real viewer taps "Tap for sound" once it plays
    pill.click(); await settle(4);   // "Tap for sound"
    await until(() => !S.fx.playing && !S.fx.q.length, 3000);
    v.w.plays.length = 0;
    v.w.BFLive.cmOn("tip", tipEv(42, "C", 3).data, 142);
    await until(() => S.fx.played.length === 2, 3000);
    const p2 = S.fx.played[1] || {}, want = "/audio/bfc/bfc-" + ({ spin: "sparkle", trip: "warp", drop: "bloom" })[p2.fx] + ".mp3";
    check("A10. sound: nothing before the person's first tap; nothing while the viewer has the live muted; then the effect's own sound (A Sparkle, B Warp, C Bloom), once",
      noTap && unlockPlays === 3 && mutedViewer && video.muted === false && p2.sound && v.w.plays.length === 1 && v.w.plays[0].src === want && v.w.plays[0].muted === false,
      J({ noTap, unlockPlays, mutedViewer, videoMuted: video && video.muted, p2, plays: v.w.plays }));
    // the host hears it (the host has no live mute), once the page may play audio
    const S2 = S; S2.cm.host = true; v.w.plays.length = 0;
    v.w.BFLive.cmOn("tip", tipEv(43, "D", 4).data, 143);
    await until(() => S2.fx.played.length === 3, 4000);
    check("A11. the host hears the effect's sound", !!(S2.fx.played[2] || {}).sound && v.w.plays.length === 1, J([S2.fx.played[2], v.w.plays]));
    v.w.BFLive.close();
  }
  // A12: the stream: the host's composite with an effect on screen draws the camera only
  {
    const v = dom(base({ status: 200, text: sse([HELLO(), BATCH([tipEv(50, "Ray J.", 25)])]) }));
    await v.w.BFLive.watch(LIVE); await until(() => { const F = v.w.BFLive.state().fx; return F && F.playing; }, 5000);
    const drawn = [];
    const g = new Proxy({}, { get: (t, k) => k === "drawImage" ? (...a) => drawn.push(a[0] && (a[0].tagName === "IMG" ? "IMG " + a[0].getAttribute("src") : a[0].tagName || "video")) : (typeof k === "string" && /^(fillStyle|strokeStyle|lineWidth|globalAlpha)$/.test(k) ? t[k] : () => {}), set: (t, k, val) => { t[k] = val; return true; } });
    const h = new v.w.BFLive.Host({}), stage = v.w.document.createElement("div");
    h.stageOn(stage, { width: 0, height: 0, getContext: () => g });
    h.video = { tagName: "VIDEO", videoWidth: 720, videoHeight: 1280 };
    let ok = false; try { ok = h.compose(); } catch (e) { drawn.push("threw " + e.message); }
    const fxOn = !!v.w.document.querySelector("#bflv .bflv-fx img");
    check("A12. with an effect on screen, the host's composite (the stream) draws the camera and nothing of the effect", ok && fxOn && drawn.length >= 1 && drawn.every(x => x === "VIDEO"), J([ok, fxOn, drawn]));
    v.w.BFLive.close();
  }
}

/* ══ B. "you received BFC" ══ */
async function received() {
  console.log("\n══ B. you received BFC ══");
  const ME = u(1), OTHER = u(2);
  const IB = T.libRequire("./lib/inboxBfc");
  const n = (id, user, actor, type, at) => ({ id: u(id), user_id: user, actor_id: actor, type, title: "x", message: "x", read: false, created_at: at });
  const db = memDb({ notifications: [
    n(101, ME, OTHER, "post_tip", "2026-12-10T10:00:00.000Z"), n(102, ME, OTHER, "live_tip", "2026-12-10T10:05:00.000Z"),
    n(103, OTHER, ME, "support", "2026-12-10T10:09:00.000Z"),   // BFC the member SENT (the other's notice)
    n(104, ME, OTHER, "order", "2026-12-10T10:08:00.000Z"),     // the member's own purchase: BFC out
    n(105, ME, OTHER, "like", "2026-12-10T10:07:00.000Z") ] });
  const r = await IB.newestIn(db.client, ME, Date.parse("2026-12-10T10:06:00.000Z"));
  check("B1. bfc_in: the member's own newest received-BFC notice (a post tip, a live tip, support, a donation, a sale); never BFC they sent, a purchase or a like",
    r && r.id === u(102) && r.age_s === 60 && J(IB.BFC_IN_TYPES) === J(["post_tip", "live_tip", "support", "donation", "sale"]), J(r));
  const none = await IB.newestIn(memDb({ notifications: [n(106, OTHER, ME, "post_tip", "2026-12-10T10:00:00.000Z")] }).client, ME, Date.now());
  check("B2. a member who only sent BFC has no bfc_in", none === null, J(none));
  // the page
  function page(answer) {
    const vc = new VirtualConsole();
    const d = new JSDOM("<!DOCTYPE html><html><head></head><body></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
    const w = d.window;
    w.localStorage.setItem("bf_token", "t"); w.localStorage.setItem("bf_user", JSON.stringify({ id: ME })); w.API_URL = "https://api.test";
    w.plays = []; w.HTMLMediaElement.prototype.play = function () { w.plays.push(this.getAttribute("src") + (this.muted ? " (muted)" : "")); return Promise.resolve(); };
    w.HTMLMediaElement.prototype.pause = function () {}; w.HTMLMediaElement.prototype.load = function () {};
    w.visible = true; Object.defineProperty(w.document, "visibilityState", { configurable: true, get: () => (w.visible ? "visible" : "hidden") });
    w.asked = 0; w.fetch = (url) => { w.asked++; return Promise.resolve({ ok: true, status: 200, json: async () => ({ badge: 0, bfc_in: answer() }) }); };
    w.eval(FILES[SOUND]);
    return w;
  }
  let cur = { id: u(201), at: "2026-12-10T10:00:00.000Z", age_s: 30 };
  const w = page(() => cur);
  await settle(10);
  const first = w.BFCoinSound.state().last;
  w.document.dispatchEvent(new w.Event("pointerdown")); w.plays.length = 0;
  cur = { id: u(202), at: "2026-12-10T10:01:00.000Z", age_s: 5 }; w.BFCoinSound.poll(); await settle(10);
  const second = w.BFCoinSound.state().last, playsNew = w.plays.slice();
  w.BFCoinSound.poll(); await settle(10); w.BFCoinSound.poll(); await settle(10);
  check("B3. the first answer only sets the mark (no sound); a new one plays A Sparkle once; the same one again never",
    first === "first" && second === "new" && J(playsNew) === J(["/audio/bfc/bfc-sparkle.mp3"]) && J(w.plays) === J(["/audio/bfc/bfc-sparkle.mp3"]) && w.BFCoinSound.state().last === "same",
    J({ first, second, playsNew, plays: w.plays, last: w.BFCoinSound.state().last }));
  const w2 = page(() => cur); await settle(10);
  w2.document.dispatchEvent(new w2.Event("pointerdown")); w2.plays.length = 0;
  w2.BFCoinSound.poll(); await settle(10);
  check("B4. once per event across tabs: another tab with the same mark stays silent", w2.plays.length === 0, J(w2.plays));
  w.visible = false; w.plays.length = 0; const asked = w.asked;
  cur = { id: u(203), at: "2026-12-10T10:02:00.000Z", age_s: 3 }; w.BFCoinSound.poll(); await settle(10);
  const hiddenHeard = w.BFCoinSound.heard(cur);
  const hiddenPlay = w.BFCoinSound.play("sparkle", "x");
  check("B5. while the page is hidden: no asking, no sound (the event is marked, so it never plays later)", w.asked === asked && hiddenHeard === "hidden" && hiddenPlay === false && w.plays.length === 0, J({ asked: w.asked - asked, hiddenHeard, plays: w.plays }));
  w.visible = true; w.plays.length = 0;
  cur = { id: u(204), at: "2026-12-10T10:03:00.000Z", age_s: 600 }; w.BFCoinSound.poll(); await settle(10);
  check("B6. an event 10 minutes old when first seen is marked, unheard", w.BFCoinSound.state().last === "stale" && w.plays.length === 0, J([w.BFCoinSound.state().last, w.plays]));
  const w3 = page(() => cur); await settle(10);
  w3.localStorage.setItem("bf_bfc_heard:" + ME, JSON.stringify({ id: u(1), at: "2026-12-10T09:00:00.000Z" }));
  cur = { id: u(205), at: "2026-12-10T10:04:00.000Z", age_s: 2 }; w3.BFCoinSound.poll(); await settle(10);
  check("B7. before the person's first tap on the page: no sound (iOS)", w3.plays.length === 0 && w3.BFCoinSound.state().refused.some(x => x.reason === "no tap yet"), J([w3.plays, w3.BFCoinSound.state().refused]));
}

/* ══ C. Tip BFC on your own post ══ */
async function ownPost() {
  console.log("\n══ C. Tip BFC on your own post ══");
  const P = T.libRequire("./lib/posts");
  const ME = "11111111-1111-4111-8111-111111111111", AUTH = "22222222-2222-4222-8222-222222222222", FAN = "33333333-3333-4333-8333-333333333333";
  const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
  const OLD = "2026-01-01T00:00:00.000Z";
  function world(tips, opts) {
    opts = opts || {};
    const ids = [ME, AUTH, FAN];
    const post = (id, author) => ({ id, author_id: author, kind: "text", body: "Hello", audience: "public", status: "published", like_count: 0, comment_count: 0, save_count: 0, share_count: 0,
      created_at: "2026-12-02T10:00:00.000Z", published_at: "2026-12-02T10:00:00.000Z", removed_at: null });
    const db = memDb({ categories: require("./_categories").rows(), notifications: [], moderation_queue: [], post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [],
      follows: [], member_blocks: [], member_mutes: [], member_media: [], profiles: [], post_tips: tips,
      users: ids.map(id => ({ id, created_at: OLD, email_verified_at: OLD, email: "m@example.com" })),
      bf_profiles: ids.map((id, i) => ({ user_id: id, username: "u" + i, display_name: "U" + i, avatar_url: null, updated_at: OLD })),
      posts: [post(pid(1), ME), post(pid(2), AUTH), post(pid(3), ME)] });
    if (opts.fail) db.failOn("post_tips", "select");
    return { db, deps: { sb: db.client, now: () => "2026-12-10T12:00:00.000Z", claims: () => null, ownerPublic: async () => true, env: {}, tierOf: async () => "member", isTest: async () => false } };
  }
  const t = (n, post, from, to, amount) => ({ id: "bbbbbbbb-0000-4000-8000-" + String(n).padStart(12, "0"), post_id: post, sender_id: from, receiver_id: to, amount_bfc: amount, created_at: OLD });
  const tips = [t(1, pid(1), AUTH, ME, 10), t(2, pid(1), FAN, ME, 25), t(3, pid(1), AUTH, ME, 5), t(4, pid(2), ME, AUTH, 7), t(5, pid(2), FAN, AUTH, 50)];
  const get = async (w, viewer, id) => { const r = await quiet(() => P.getPost(w.deps, viewer, id)); return r.body && r.body.post ? JSON.parse(JSON.stringify(r.body.post)) : r; };
  const w = world(tips);
  const own = await get(w, ME, pid(1)), other = await get(w, ME, pid(2)), seenByAuth = await get(w, AUTH, pid(1)), none = await get(w, ME, pid(3)), authOwn = await get(w, AUTH, pid(2));
  check("C1. your own post: own_tips { count, total } from post_tips (3 tips, 40 BFC; none yet: 0 and 0)", J(own.own_tips) === J({ count: 3, total: 40 }) && J(none.own_tips) === J({ count: 0, total: 0 }), J([own.own_tips, none.own_tips]));
  check("C2. never on anyone else's copy: not on the post you view of someone else, not on your post as someone else sees it",
    !("own_tips" in other) && !("own_tips" in seenByAuth) && J(authOwn.own_tips) === J({ count: 2, total: 57 }), J([other.own_tips, seenByAuth.own_tips, authOwn.own_tips]));
  const many = []; for (let i = 0; i < 1200; i++) many.push(t(100 + i, pid(3), FAN, ME, 1 + (i % 3)));
  const w2 = world(many), big = await get(w2, ME, pid(3));
  check("C3. 1,200 tips on one post: every page of post_tips is read (1,200 tips, 2,400 BFC)", J(big.own_tips) === J({ count: 1200, total: 2400 }), J(big.own_tips));
  const w3 = world(tips, { fail: true }), failed = await get(w3, ME, pid(1));
  check("C4. post_tips unreadable (before migration 215): the post still answers, with no number", failed && failed.id === pid(1) && J(failed.own_tips) === J({ count: null, total: null }), J(failed.own_tips || failed));
  // a list with your posts and someone else's together (a feed), decorated for you and for them
  const ctxOf = viewer => ({ viewer, blocked: new Set(), muted: new Set(), following: new Set(), publicCache: {} });
  const rows = w.db.t.posts.slice();
  const mineList = JSON.parse(JSON.stringify(await quiet(() => P.decorate(w.deps, ctxOf(ME), rows))));
  const theirList = JSON.parse(JSON.stringify(await quiet(() => P.decorate(w.deps, ctxOf(AUTH), rows))));
  const by = (list, id) => list.find(p => p.id === id) || {};
  check("C5. in a feed (your posts and theirs together): your numbers only on your posts in your copy; theirs only on theirs in their copy",
    J(by(mineList, pid(1)).own_tips) === J({ count: 3, total: 40 }) && !("own_tips" in by(mineList, pid(2))) &&
    !("own_tips" in by(theirList, pid(1))) && !("own_tips" in by(theirList, pid(3))) && J(by(theirList, pid(2)).own_tips) === J({ count: 2, total: 57 }),
    J([mineList.map(p => [p.id.slice(-2), p.own_tips]), theirList.map(p => [p.id.slice(-2), p.own_tips])]));

  // the page
  const vc = new VirtualConsole();
  const d = new JSDOM("<!doctype html><html><head></head><body><div id=\"f\"></div></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
  const pw = d.window;
  pw.matchMedia = q => ({ matches: true, media: q, addEventListener() {}, removeEventListener() {} });
  pw.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  pw.fetch = () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
  pw.eval(FILES[FEED]);
  const f = pw.document.getElementById("f"); f.classList.add("bfp-feed", "is-full");
  pw.BFFeed.addStyle(); pw.BFFeed.setMember(true);
  const mk = (id, extra) => Object.assign({ id, kind: "text", body: "Hello", audience: "public", status: "published", intent: "share", author: { id: ME, name: "Rose" },
    like_count: 0, comment_count: 0, save_count: 0, share_count: 0, photos: [], mine: true, can_tip: false }, extra || {});
  const add = p => { const x = pw.BFFeed.postEl(p); f.appendChild(x); return x; };
  const a = add(mk(pid(11), { own_tips: { count: 12, total: 340 } })), b = add(mk(pid(12), { own_tips: { count: 1, total: 25 } })), c = add(mk(pid(13), { own_tips: { count: 0, total: 0 } }));
  const nul = add(mk(pid(14), { own_tips: { count: null, total: null } }));
  const theirs = add(mk(pid(15), { mine: false, author: { id: AUTH, name: "Tom" }, can_tip: true, own_tips: { count: 9, total: 90 } }));
  const tb = x => x.querySelector(".bfp-tip"), cnt = x => (x.querySelector(".bfp-tip .bfp-tip-n") || {}).textContent || null;
  pw.BFFeed.setMember(true);
  // NAMED (Dec 11 2026, TP, board TPOwn): the label is the count, the number only; the words "Tip BFC" only when it could not be read.
  // BEFORE "C6. ...the coin, \"Tip BFC\", and under it in gold \"12 tips\", \"1 tip\", \"0 tips\" (no number when unknown)"
  const lab = x => tb(x).textContent.replace(/\s+/g, " ").trim();
  check("C6. your own post's Tip BFC: seen and tappable, the coin, and as its label the count only: \"12\", \"1\", \"0\" (the words \"Tip BFC\" when unknown)",
    [a, b, c, nul].every(x => tb(x).classList.contains("is-own") && !tb(x).disabled && tb(x).querySelector("img.bf-coin")) &&
    cnt(a) === "12" && cnt(b) === "1" && cnt(c) === "0" && cnt(nul) === null && lab(a) === "12" && lab(c) === "0" && lab(nul) === "Tip BFC", J([cnt(a), cnt(b), cnt(c), cnt(nul), lab(a), lab(nul)]));
  check("C7. someone else's post is unchanged: the paid member's Tip BFC, no count", !tb(theirs).classList.contains("is-own") && tb(theirs).classList.contains("is-member") && cnt(theirs) === null, tb(theirs).outerHTML.slice(0, 300));
  // NAMED (Dec 11 2026, TP): the tap opens the wallet sheet (checkTipSheet.js holds the sheet itself); the note and its words are gone.
  // BEFORE C8 (the note "You can't tip your own post" with the count and total) and C9 (...for about 3 seconds)
  tb(a).click(); await settle(4);
  const sheet = pw.document.getElementById("bfcs-own");
  check("C8. tapping it opens the wallet sheet (#bfcs-own), and no note", !!sheet && !pw.document.getElementById("bfp-own-tip") && !/tip your own/i.test(pw.document.body.textContent), J(!!sheet));
  await wait(3300);
  check("C9. ...and after 3 s there is still no note, nor its words anywhere in bf-feed.js", !pw.document.getElementById("bfp-own-tip") && !/can.t tip your own|bfp-own-tip\{|ownTipNote\(/.test((FILES[FEED] || "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "")), "");
  const css = FILES[FEED] || "";
  // NAMED (Dec 10 2026, PB): the slot is 61 px now (the 42 px icon, 3 px, the 16 px word) and the rail's gap 15 px: the count at top 61px, in that gap.
  // BEFORE "...in the 18 px gap under the 50 px slot..." with top:50px
  // NAMED (Dec 11 2026, TP): the count is the label, in the label's own place, gold #F2DC9A (board TPOwn). BEFORE the count absolutely placed under the slot
  check("C10. the rail does not move: the count is the slot's label in its place, gold #F2DC9A; the own slot adds only visibility and a position",
    has(css, "\".bfp-feed.is-full .bfp-tip.is-own{visibility:visible;position:relative}\",") &&
    has(css, "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{color:#F2DC9A}\",") && !/\.bfp-tip-n\{[^}]*position:absolute/.test(css.replace(/\/\*[\s\S]*?\*\//g, "")));   // the rules, not the NAMED notes that quote the BEFORE
}

(async () => {
  statics();
  await effect();
  await received();
  await ownPost();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
