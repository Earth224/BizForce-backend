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
/* ═════════════════════════════════════════════════════════════════════════
   checkTipSheet.js — TP (Dec 11 2026): Tip BFC fixed and redesigned, exactly
   as the owner's boards (Downloads\tp-boards\project: TPOwn, TPOwnAll, TPSend,
   TPSent and tp-final.png).

   NAMED (Dec 11 2026, TP). BEFORE: none (a new check). TPB (Dec 11 2026): S11 the
   exact coin files, S12 and B13 no label on a post tip's effect. Real money is never
   moved: the backend half reads lib/postTips.js tipsReceived on the in-memory
   database (_p23Db.js); the page half runs the real home.html in headless
   Chromium with every API answered here (the tip route is a stand-in that
   counts the requests; nothing reaches a server).

     S. the files: the old own-post note gone (code, CSS and words); ONE shared
        sheet (cosSheet, BFFeed.cosSheet) used by both sheets; the approved
        style values exactly; the boards' star layer copied exactly; the
        coin tip effect reused from bf-live.js (never a copy); the send path
        the existing POST /api/posts/:id/tip, unchanged; the new read route
        GET /api/tips/received (requireAuth, read only); SHELL_REV "tp"
     D. the data (tipsReceived on the in-memory database): This post (the
        owner's own post only; another's answers 404), All tips (this month,
        Pacific time, with each post's title), newest first, the senders'
        names; batched (the same few reads for 3 tips or 60, never one per
        row); owner-only (receiver_id always the signed-in member); read
        only; every page counted (1,200 tips); a failed read answers 503
     B. the page (390, and the fit at 360 and 430): the own post's label is
        its count; its tap opens the wallet sheet (the balance, This post,
        All tips, the rows, Open my wallet) and no note; it reads again on
        every open; the Tip sheet (5 / 10 / 25 / 50 / 100, Other as a whole
        number, the balance, Send N BFC); a refusal on the page and from the
        server, nothing sent; a double tap sends once; sent: the sheet folds,
        Live's effect and sound, the Sent note fading by itself after about
        3 s; the four ways to close, each removing the sheet and the dim,
        and the feed scrolling after; a short slow drag does not close; the
        computed style values; the stars behind the text; no page errors

   Run: node scripts/checkTipSheet.js   (MUTATE=<name> or MUTATE=all)
   ═════════════════════════════════════════════════════════════════════════ */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const FEED = "scripts/bf-feed.js", LIVE = "scripts/bf-live.js", SW = "sw.js", TIPS = "@lib/postTips.js", SERVER = "@server.js";
const MUTATIONS = {
  // S: the old note, the shared sheet, the effect
  "note-back": [[FEED, "if (act.getAttribute(\"data-own\") === \"1\") ownSheet(post, act); else ", "if (act.getAttribute(\"data-own\") === \"1\") { var nt = document.createElement(\"div\"); nt.id = \"bfp-own-tip\"; nt.textContent = \"You can't tip your own post\"; document.body.appendChild(nt); } else "]],
  "own-opens-nothing": [[FEED, "if (act.getAttribute(\"data-own\") === \"1\") ownSheet(post, act); else ", "if (act.getAttribute(\"data-own\") === \"1\") {} else "]],
  "no-effect": [[FEED, "if (window.BFLive && typeof window.BFLive.postTipFx === \"function\")", "if (false)"]],
  "effect-own-copy": [[LIVE, "    it.anims = fxBuild(layer.firstChild, it, reduced); it.reduced = reduced; it.at = Date.now();\n", "    it.anims = []; it.reduced = reduced; it.at = Date.now();\n"]],   // NAMED (Dec 11 2026, TPB): the anchor is the one line (Fix B added lines after it)
  "no-sound": [[LIVE, "    it.sound = snd && snd.play(FX_SOUND[it.fx], \"post-tip\") ? FX_SOUND[it.fx] : null;", "    it.sound = null;"]],
  // D: the data
  "receiver-unscoped": [[TIPS, "    var b = deps.sb.from(\"post_tips\").select(cols).eq(\"receiver_id\", viewerId);", "    var b = deps.sb.from(\"post_tips\").select(cols);"]],
  "others-post-read": [[TIPS, "    if (!own.data || own.data.author_id !== viewerId) return fail(404, RECEIVED_MESSAGES.post, \"not_found\");", "    if (!own.data) return fail(404, RECEIVED_MESSAGES.post, \"not_found\");"]],
  "query-per-row": [[TIPS, "  try { people = await require(\"./posts\").peopleById(deps.sb, tips.map(function (t) { return t.sender_id; })); } catch (e) { people = {}; }", "  try { for (const t of tips) Object.assign(people, await require(\"./posts\").peopleById(deps.sb, [t.sender_id])); } catch (e) { people = {}; }"]],
  "first-page-only": [[TIPS, "    rows.forEach(function (t) { count++; total += Number(t.amount_bfc) || 0; });\n    if (rows.length < OWN_PAGE) break;", "    rows.forEach(function (t) { count++; total += Number(t.amount_bfc) || 0; });\n    break;"]],
  "month-not-pacific": [[TIPS, "  for (var h = 7; h <= 8; h++) {", "  for (var h = 8; h <= 8; h++) {"]],
  "oldest-first": [[TIPS, ".order(\"created_at\", { ascending: false }).limit(RECEIVED_ROWS);", ".order(\"created_at\", { ascending: true }).limit(RECEIVED_ROWS);"]],
  "unreadable-as-empty": [[TIPS, "    if (r.error) return fail(503, RECEIVED_MESSAGES.unreadable, \"unreadable\");\n    var rows = r.data || [];\n    rows.forEach(function (t) { count++;", "    var rows = r.data || [];\n    rows.forEach(function (t) { count++;"]],
  "route-open": [[SERVER, "app.get(\"/api/tips/received\", requireAuth, postRoute(", "app.get(\"/api/tips/received\", postRoute("]],
  // B: the wallet sheet
  "all-tab-reads-post": [[FEED, "var q = t === \"all\" ? \"scope=all\" : \"scope=post&post=\"", "var q = false ? \"scope=all\" : \"scope=post&post=\""]],
  "not-fresh-on-open": [[FEED, "  function ownSheet(el, from) {", "  var OWN_CACHE = {};\n  function ownSheet(el, from) {"], [FEED, "    var cache = {}, tab = \"post\";", "    var cache = OWN_CACHE, tab = \"post\";"]],
  "balance-missing": [[FEED, "      if (Number.isFinite(b)) { balEl.classList.remove(\"is-down\"); balEl.innerHTML = esc(n(b)) + ' <span>BFC</span>'; }", "      if (Number.isFinite(b)) { balEl.classList.remove(\"is-down\"); }"]],
  "wallet-link-wrong": [[FEED, "<a class=\"cbtn\" href=\"/wallet.html\">", "<a class=\"cbtn\" href=\"/profile.html\">"]],
  "all-no-title": [[FEED, "var who = x.sender || {}, title = t === \"all\" && x.post && x.post.title ? \" · on \" + x.post.title : \"\";", "var who = x.sender || {}, title = \"\";"]],
  "amount-not-white": [[FEED, "\".bfcs-plus{flex:none;font-weight:800;font-size:15px;color:#fff;", "\".bfcs-plus{flex:none;font-weight:800;font-size:15px;color:#F2DC9A;"]],
  // B: the Tip sheet
  "send-twice": [[FEED, "      if (state.sending || sheet.closed()) return;   // one tap sends once: a second tap while sending does nothing\n", ""], [FEED, "      state.sending = true; btn.disabled = true; errEl.textContent = \"\";", "      errEl.textContent = \"\";"]],
  "over-balance-sent": [[FEED, "      if (state.balance !== null && v > state.balance) { errEl.textContent = TIP.balance; return; }\n", ""]],
  "refusal-silent": [[FEED, "errEl.textContent = (r.body && r.body.error) || TIP.failed; return; }", "errEl.textContent = \"\"; return; }"]],
  "other-takes-decimals": [[FEED, "      var digits = other.value.replace(/\\D+/g, \"\").slice(0, 4);", "      var digits = other.value.replace(/[^\\d.]+/g, \"\").slice(0, 4);"]],
  "sheet-stays-open": [[FEED, "        sheet.close();\n        if (window.BFLive", "        if (window.BFLive"]],
  "note-stays": [[FEED, "    setTimeout(function () { if (note.parentNode) note.parentNode.removeChild(note); if (sentEl === note) sentEl = null; }, SENT_MS + 450);\n", ""]],
  "note-too-long": [[FEED, "var SENT_MS = 3000, sentEl = null;", "var SENT_MS = 6000, sentEl = null;"]],
  "amounts-old": [[FEED, "chips: [5, 10, 25, 50, 100], start: 25,", "chips: [10, 25, 50, 100], start: 25,"]],
  // B: closing
  "close-hides-only": [[FEED, "    function gone() { [el, dim].forEach(function (x) { if (x.parentNode) x.parentNode.removeChild(x); }); if (o.onClose) o.onClose(); }", "    function gone() { [el, dim].forEach(function (x) { x.style.visibility = \"hidden\"; }); if (o.onClose) o.onClose(); }"]],
  "dim-left-behind": [[FEED, "    function gone() { [el, dim].forEach(", "    function gone() { [el].forEach("]],
  "no-escape": [[FEED, "    document.addEventListener(\"keydown\", onKey, true);\n", ""]],
  "no-dim-close": [[FEED, "    dim.addEventListener(\"click\", function () { close(); });\n", ""]],
  "no-x-close": [[FEED, "    el.querySelector(\".bfcs-x\").addEventListener(\"click\", function () { close(); });\n", ""]],
  "no-swipe-close": [[FEED, "      if (dy > 80 || quick) close(); else", "      if (false) close(); else"]],
  "short-drag-closes": [[FEED, "      if (dy > 80 || quick) close(); else", "      if (dy > 10 || quick) close(); else"]],
  // B: the style
  "sheet-gradient": [[FEED, "border-radius:22px 22px 0 0;background:rgba(0,0,0,.74);\" +", "border-radius:22px 22px 0 0;background:linear-gradient(180deg,#0d1328,#070b18);\" +"]],
  "no-blur": [[FEED, "      \"-webkit-backdrop-filter:blur(22px);backdrop-filter:blur(22px);border-top:1px solid rgba(34,211,238,.28);", "      \"border-top:1px solid rgba(34,211,238,.28);"]],
  "dim-darker": [[FEED, "z-index:2147483270;background:rgba(0,0,0,.35);", "z-index:2147483270;background:rgba(3,5,12,.62);"]],
  "handle-old": [[FEED, "border-radius:3px;background:rgba(255,255,255,.3);margin:0 auto 12px}", "border-radius:3px;background:#2b3a6b;margin:0 auto 12px}"]],
  "cbtn-filled": [[FEED, "\".bfcs .cbtn{background:rgba(0,0,0,.55);", "\".bfcs .cbtn{background:#22D3EE;"]],
  "chip-on-thin": [[FEED, "\".bfcs-chip.is-on{border:1.5px solid #22D3EE;", "\".bfcs-chip.is-on{border:1px solid #22D3EE;"]],
  "chip-old-fill": [[FEED, "\".bfcs-chip{background:rgba(0,0,0,.45);border:1px solid rgba(255,255,255,.16);", "\".bfcs-chip{background:rgba(14,20,40,.8);border:1px solid #2b3a6b;"]],
  // NAMED (Dec 12 2026, MS): the anchor starts at .bfcs-x's own top:14px;z-index:1, since the Talk sheet's X (MS) has the same glass;
  // BEFORE "padding:0;border-radius:17px;background:rgba(0,0,0,.45);" and "padding:0;border-radius:17px;background:#fff;"
  "x-not-glass": [[FEED, "top:14px;z-index:1;width:34px;height:34px;padding:0;border-radius:17px;background:rgba(0,0,0,.45);", "top:14px;z-index:1;width:34px;height:34px;padding:0;border-radius:17px;background:#fff;"]],
  "note-not-glass": [[FEED, "padding:12px 14px;border-radius:16px;background:rgba(0,0,0,.74);", "padding:12px 14px;border-radius:16px;background:#0f2a3a;"]],
  "font-changed": [[FEED, "\"color:#E6EAF5;font-family:inherit;text-align:left;animation:bfcs-in", "\"color:#E6EAF5;font-family:Inter,sans-serif;text-align:left;animation:bfcs-in"]],
  "stars-over-text": [[FEED, "height:100%;z-index:-1;pointer-events:none", "height:100%;z-index:3;pointer-events:none"]],
  "stars-changed": [[FEED, "<circle cx=\\\"126.3\\\" cy=\\\"96.5\\\"", "<circle cx=\\\"126.4\\\" cy=\\\"96.5\\\""]],
  // NAMED (Dec 11 2026, TPB): Fix A (exact coin files) and Fix B (no label on a post tip's effect; Live's own keep theirs)
  "fx-label-shown": [[LIVE, "    if (lab) { it.anims = (it.anims || []).filter(", "    if (false) { it.anims = (it.anims || []).filter("]],
  "live-label-dropped": [[LIVE, "    var lab = el(\"bflv-fxl\", fxLabel(it));", "    var lab = document.createElement(\"div\");"]],
  "coin-not-precached": [[SW, "\"/images/bizcash/coin-72.png\", ", ""]],
  "coin-not-exact": [[FEED, "'<div class=\"bfcs-coin\">' + coinImg(72) + '</div>'", "'<div class=\"bfcs-coin\">' + coinImg(72).replace(/ 3x\"/, \" 3x, /images/bizcash/coin-224.png 224w\\\"\") + '</div>'"]],
  // NAMED (Dec 11 2026, GL): the mutation anchor follows SHELL_REV: BEFORE "tp"; AFTER "gl"
  // NAMED (Dec 11 2026, AU): BEFORE "gl"; AFTER "au" (Who engaged, Your audience, the agent reach-out)
  // NAMED (Dec 12 2026, LG): BEFORE "au"; AFTER "lg" (Live gifts: the Gifts button, the pinned card, bf-gifts.js)
  // NAMED (Dec 12 2026, MS): BEFORE "lg"; AFTER "ms" (messages and comments: the starry black glass, photos and GIFs in comments)
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): the mutation anchor follows sw.js. BEFORE "fx"; AFTER "mg"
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
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"scm\";"]]
};
const T = H.setup(__filename, MUTATIONS, [FEED, LIVE, SW, TIPS, SERVER]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const code = t => String(t || "").replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter(l => !/^\s*\/\//.test(l)).map(l => l.replace(/\s\/\/ .*$/, "")).join("\n");
const fnBody = (t, name) => { const i = t.indexOf("function " + name + "("); if (i === -1) return ""; const j = t.indexOf("\n  }\n", i); return t.slice(i, j === -1 ? undefined : j + 4); };

/* the boards' star layer: sha256 of the exact <svg> in TPOwn, TPOwnAll and TPSend (one and the same, 4,108 bytes) */
const STARS_SHA = "c0e9d146df8bb437a20c29e56ae7aa3025594cd963166eec6fcbd0df41d8e1aa";
const BOARDS = "C:/Users/ALGORITHM/Downloads/tp-boards/project";

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const F = FILES[FEED] || "", c = code(F), L = FILES[LIVE] || "", srv = FILES[SERVER] || "", tips = FILES[TIPS] || "";
  check("S1. the own-post note is gone: no ownTipNote, no #bfp-own-tip (code or CSS), and no \"can't tip your own post\" words in bf-feed.js's code",
    !/ownTipNote\s*\(|bfp-own-tip|tip your own|can.t tip/i.test(c), J((c.match(/ownTipNote\s*\(|bfp-own-tip|tip your own|can.t tip/gi) || []).slice(0, 5)));
  const ownTap = /else if \(kind === "tip"\) \{ if \(act\.getAttribute\("data-own"\) === "1"\) ownSheet\(post, act\); else if \(MEMBER === true && act\.getAttribute\("data-tip"\) === "1"\) tipSheet\(post, act\); \}/.test(c);
  check("S2. the own post's coin opens the wallet sheet (ownSheet); another's, for a paid member, the Tip sheet (tipSheet)", ownTap);
  const uses = n => (c.match(new RegExp("cosSheet\\(\\{ id: \"" + n + "\"", "g")) || []).length;
  check("S3. ONE shared sheet: cosSheet defined once, exported as BFFeed.cosSheet, used by both sheets; the old #bfp-tip sheet and its CSS gone",
    (c.match(/function cosSheet\(/g) || []).length === 1 && /cosSheet: cosSheet,/.test(c) && uses("bfcs-own") === 1 && uses("bfcs-tip") === 1 && !/#bfp-tip|bfp-tip-sent|bfp-tip-back/.test(c),
    J({ own: uses("bfcs-own"), tip: uses("bfcs-tip") }));
  const rules = [
    "\".bfcs{position:fixed;z-index:2147483271;left:0;right:0;bottom:0;margin:0 auto;max-width:480px;max-height:calc(100% - 24px);box-sizing:border-box;isolation:isolate;overflow:hidden;\" +",
    "\"display:flex;flex-direction:column;padding:10px 16px calc(24px + env(safe-area-inset-bottom, 0px));border-radius:22px 22px 0 0;background:rgba(0,0,0,.74);\" +",
    "\"-webkit-backdrop-filter:blur(22px);backdrop-filter:blur(22px);border-top:1px solid rgba(34,211,238,.28);box-shadow:0 -10px 34px rgba(0,0,0,.5);\" +",
    "\"color:#E6EAF5;font-family:inherit;text-align:left;animation:bfcs-in .24s ease-out;transition:transform .24s ease-in}\",",
    "\".bfcs-dim{position:fixed;inset:0;z-index:2147483270;background:rgba(0,0,0,.35);",
    "\".bfcs-grab{flex:none;width:40px;height:5px;border-radius:3px;background:rgba(255,255,255,.3);margin:0 auto 12px}\",",
    "padding:0;border-radius:17px;background:rgba(0,0,0,.45);border:1px solid rgba(255,255,255,.16);",
    "\".bfcs .cbtn{background:rgba(0,0,0,.55);border:1.5px solid #22D3EE;color:#fff;box-shadow:0 0 12px rgba(34,211,238,.2);font-family:inherit;",
    "\".bfcs-chip{background:rgba(0,0,0,.45);border:1px solid rgba(255,255,255,.16);color:#E6EAF5;font-family:inherit;",
    "\".bfcs-chip.is-on{border:1.5px solid #22D3EE;color:#fff;box-shadow:0 0 10px rgba(34,211,238,.22)}\",",
    "\"display:flex;align-items:center;gap:10px;padding:12px 14px;border-radius:16px;background:rgba(0,0,0,.74);-webkit-backdrop-filter:blur(18px);backdrop-filter:blur(18px);\" +",
    "\"border:1.5px solid #22D3EE;box-shadow:0 0 16px rgba(34,211,238,.2);color:#E6EAF5;font-family:inherit;pointer-events:none;transition:opacity .4s ease-in}\","
  ];
  const miss = rules.filter(r => !has(F, r));
  check("S4. the approved style exactly: the sheet (rgba(0,0,0,.74), blur 22px with -webkit-, the cyan top line, the shadow, radius 22 22 0 0), the dim .35, the handle, the X's black glass, .cbtn, the tabs and amounts and the chosen one, the Sent note",
    miss.length === 0, J(miss.map(r => r.slice(0, 90))));
  const bfcsRules = F.match(/"[^"\n]*\.bfcs[^"\n]*"/g) || [];
  const fonts = (F.match(/"[^"\n]*\.bfcs[^"\n]*"/g) || []).join("").match(/font-family:[^;}"]*/g) || [];
  check("S5. no gradients in any sheet rule, no font but inherit, no emoji in bf-feed.js", bfcsRules.length > 40 && !bfcsRules.some(r => /gradient/.test(r)) && fonts.every(f => f === "font-family:inherit") &&
    !/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(F), J({ rules: bfcsRules.length, fonts: [...new Set(fonts)] }));
  const lit = /var COS_STARS = ("(?:[^"\\]|\\.)*");/.exec(F);
  let stars = null; try { stars = lit ? JSON.parse(lit[1]) : null; } catch (e) { stars = null; }
  const sha = stars ? crypto.createHash("sha256").update(stars, "utf8").digest("hex") : null;
  const boardSvg = (() => { try { const b = fs.readFileSync(path.join(BOARDS, "TPOwn.dc.html"), "utf8"); const m = /<svg style="position:absolute;inset:0;width:100%;height:100%;z-index:-1;pointer-events:none"[\s\S]*?<\/svg>(?=<span|<div)/.exec(b); return m && m[0]; } catch (e) { return null; } })();
  check("S6. the star layer is the boards' exactly (" + (boardSvg ? "against TPOwn.dc.html and its hash" : "against its hash; the boards are not on this machine") + "): " +
    (stars ? (stars.match(/<circle /g) || []).length + " pinpoints, " + (stars.match(/<g>/g) || []).length + " glints" : "none"), !!stars && sha === STARS_SHA && (!boardSvg || boardSvg === stars) &&
    /z-index:-1;pointer-events:none/.test(stars), J({ sha }));
  const fx = fnBody(L, "postTipFx");
  check("S7. the sent effect is Live's own (BFLive.postTipFx: fxPick, fxBuild and FX_SOUND, its layer removed when done); bf-feed.js draws no effect of its own",
    /fx: fxPick\(key\)/.test(fx) && /it\.anims = fxBuild\(layer\.firstChild, it, reduced\)/.test(fx) && /snd\.play\(FX_SOUND\[it\.fx\], "post-tip"\)/.test(fx) && /removeChild\(layer\)/.test(fx) &&
    /postTipFx: postTipFx,/.test(L) && !/fxBuild|\.animate\(\[/.test(fnBody(c, "tipSheet") + fnBody(c, "tipSent")), fx.slice(0, 120));
  const tipFn = fnBody(c, "tipSheet");
  check("S8. sending is the existing route only: one POST /api/posts/:id/tip with { amount } (lib/postTips.js tipPost unchanged in server.js)",
    (tipFn.match(/call\("POST"/g) || []).length === 1 && /call\("POST", "\/api\/posts\/" \+ encodeURIComponent\(p\.id\) \+ "\/tip", \{ amount: v \}\)/.test(tipFn) &&
    has(srv, "app.post(\"/api/posts/:id/tip\", requireAuth, postTipLimiter, postRoute(function (req) { return require(\"./lib/postTips\").tipPost(postDeps(), req.user.id, req.params.id, req.body); }));") &&
    !/call\("POST"/.test(fnBody(c, "ownSheet")));
  const rf = fnBody(tips, "tipsReceived");
  check("S9. GET /api/tips/received: signed in (requireAuth), the signed-in member's id only, and read only (no insert, update, delete, upsert or rpc)",
    has(srv, "app.get(\"/api/tips/received\", requireAuth, postRoute(function (req) { return require(\"./lib/postTips\").tipsReceived(postDeps(), req.user.id, req.query); }));") &&
    rf.length > 500 && !/\.(insert|update|delete|upsert|rpc)\(/.test(rf));
  // NAMED (Dec 11 2026, GL): BEFORE "tp"; AFTER "gl" (the glass finish on the pressed Like and Save, real stars in Save)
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
  check("S10. sw.js SHELL_REV \"snd1\"", /var SHELL_REV = "snd1";/.test(FILES[SW] || ""));
  // NAMED (Dec 11 2026, TPB, Fix A): every sheet coin exact. BEFORE (TP) 72, 24 and 18 were drawn from the nearest larger existing files
  const sizes = [...new Set([...c.matchAll(/coinImg\((\d+)\)/g)].map(m => +m[1]))].sort((x, y) => x - y);
  const files = sizes.flatMap(d => [d, 2 * d, 3 * d]), shipped = fs.readdirSync(path.join(FE, "images", "bizcash"));
  const lacking = files.filter(n => !shipped.includes("coin-" + n + ".png") || !(FILES[SW] || "").includes("\"/images/bizcash/coin-" + n + ".png\""));
  check("S11. every coin in the sheets is coinImg(D), exactly coin-D, 2D and 3D, each shipped and precached (" + sizes.join(", ") + "); no width-descriptor fallback left",
    J(sizes) === J([18, 20, 24, 28, 40, 72]) && lacking.length === 0 && !/coinAt|COIN_FILES| \d+w"/.test(c), J({ sizes, lacking }));
  // NAMED (Dec 11 2026, TPB, Fix B): Live's own tips keep the label exactly (fxBuild unchanged); only postTipFx takes it away
  check("S12. Live's tips keep their label (fxBuild draws it as before); a post tip's effect takes the label and its animation away",
    /\n    var lab = el\("bflv-fxl", fxLabel\(it\)\);/.test(L) && /var lab = layer\.querySelector\("\.bflv-fxl"\);\n    if \(lab\) \{ it\.anims = \(it\.anims \|\| \[\]\)\.filter\(/.test(fx));
}

/* ══ D. the data ══ */
const ME = "11111111-1111-4111-8111-111111111111", LEE = "22222222-2222-4222-8222-222222222222", OTHER = "33333333-3333-4333-8333-333333333333";
const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
const uid = n => "cccccccc-0000-4000-8000-" + String(n).padStart(12, "0");
const tid = n => "dddddddd-0000-4000-8000-" + String(n).padStart(12, "0");
async function data() {
  console.log("\n══ D. the data ══");
  const TP = T.libRequire("./lib/postTips");
  const NOW = "2026-12-11T18:00:00.000Z";
  const fans = [["Maya Clay", 1], ["Lee Ceramics", 2], ["Darnell King", 3], ["Ava Reyes", 4], ["Jordan Tate", 5]];
  const seed = () => ({
    posts: [{ id: pid(1), author_id: ME, body: "Lemon curd cakes this weekend\nPre-order by Friday", status: "published" }, { id: pid(2), author_id: ME, body: "Morning bake", status: "published" },
      { id: pid(3), author_id: ME, body: "Sourdough loaf", status: "published" }, { id: pid(9), author_id: LEE, body: "Hand-thrown mugs", status: "published" }],
    post_tips: [
      { id: tid(1), post_id: pid(1), sender_id: uid(1), receiver_id: ME, amount_bfc: 25, created_at: "2026-12-11T17:58:00.000Z" },
      { id: tid(2), post_id: pid(1), sender_id: uid(2), receiver_id: ME, amount_bfc: 100, created_at: "2026-12-11T17:00:00.000Z" },
      { id: tid(3), post_id: pid(1), sender_id: uid(3), receiver_id: ME, amount_bfc: 50, created_at: "2026-12-10T18:00:00.000Z" },
      { id: tid(4), post_id: pid(2), sender_id: uid(4), receiver_id: ME, amount_bfc: 10, created_at: "2026-12-11T13:00:00.000Z" },
      { id: tid(5), post_id: pid(3), sender_id: uid(5), receiver_id: ME, amount_bfc: 5, created_at: "2026-12-09T18:00:00.000Z" },
      { id: tid(6), post_id: pid(3), sender_id: uid(1), receiver_id: ME, amount_bfc: 40, created_at: "2026-12-01T07:30:00.000Z" },   // Nov 30, 23:30 in Los Angeles: last month
      { id: tid(7), post_id: pid(9), sender_id: ME, receiver_id: LEE, amount_bfc: 25, created_at: "2026-12-11T10:00:00.000Z" },      // a tip the member SENT
      { id: tid(8), post_id: pid(9), sender_id: uid(2), receiver_id: LEE, amount_bfc: 999, created_at: "2026-12-11T11:00:00.000Z" }  // someone else's
    ],
    bf_profiles: fans.map(([nm, i]) => ({ user_id: uid(i), username: nm.toLowerCase().replace(/\s+/g, ""), display_name: nm, avatar_url: i === 1 ? "https://cdn.example.test/maya.jpg" : null, verified_reason: null })),
    profiles: []
  });
  const run = async (q, s, viewer) => { const db = memDb(s || seed()); const r = await TP.tipsReceived({ sb: db.client, now: () => NOW }, viewer || ME, q); return { r, db }; };

  const a = await run({ scope: "post", post: pid(1) });
  const rows = a.r.body.tips || [];
  check("D1. This post (the owner's): 3 tips, 175 BFC, newest first, each with the sender's name, the time and the amount",
    a.r.status === 200 && a.r.body.count === 3 && a.r.body.total === 175 && J(rows.map(t => [t.sender.name, t.amount, t.at])) === J([["Maya Clay", 25, "2026-12-11T17:58:00.000Z"], ["Lee Ceramics", 100, "2026-12-11T17:00:00.000Z"], ["Darnell King", 50, "2026-12-10T18:00:00.000Z"]]) &&
    rows[0].sender.avatar_url === "https://cdn.example.test/maya.jpg" && rows[1].sender.avatar_url === null, J(a.r));
  const o = await run({ scope: "post", post: pid(9) });
  check("D2. another member's post answers 404 and reads no tips", o.r.status === 404 && !o.db.log.some(q => q.table === "post_tips"), J([o.r.status, o.db.log.map(q => q.table)]));
  const bad = await run({ scope: "post", post: "x" });
  check("D3. no post, or not an id: 404", bad.r.status === 404 && (await run({ scope: "post" })).r.status === 404);
  const all = await run({ scope: "all" });
  const ar = all.r.body.tips || [];
  check("D4. All tips: this month in Los Angeles (from Dec 1 08:00 UTC), every own post, only tips TO the member: 5 tips, 190 BFC, each with its post's title",
    all.r.status === 200 && all.r.body.since === "2026-12-01T08:00:00.000Z" && all.r.body.count === 5 && all.r.body.total === 190 &&
    J(ar.map(t => [t.sender.name, t.amount, t.post.title])) === J([["Maya Clay", 25, "Lemon curd cakes this weekend"], ["Lee Ceramics", 100, "Lemon curd cakes this weekend"], ["Ava Reyes", 10, "Morning bake"], ["Darnell King", 50, "Lemon curd cakes this weekend"], ["Jordan Tate", 5, "Sourdough loaf"]]), J(all.r.body));
  const july = memDb({ posts: [{ id: pid(1), author_id: ME, body: "x" }], post_tips: [{ id: tid(1), post_id: pid(1), sender_id: uid(1), receiver_id: ME, amount_bfc: 7, created_at: "2026-07-01T07:30:00.000Z" }], bf_profiles: [], profiles: [] });
  const jr = await TP.tipsReceived({ sb: july.client, now: () => "2026-07-20T12:00:00.000Z" }, ME, { scope: "all" });
  check("D5. ...and in summer time the month starts at 07:00 UTC (a tip at 00:30 on July 1 in Los Angeles counts)", jr.body.since === "2026-07-01T07:00:00.000Z" && jr.body.count === 1, J(jr.body));
  // batched: 3 tips or 60 tips from 30 people over 3 posts, the same reads
  const big = seed(); big.post_tips = []; for (let i = 0; i < 60; i++) big.post_tips.push({ id: tid(100 + i), post_id: pid(1 + (i % 3)), sender_id: uid(10 + (i % 30)), receiver_id: ME, amount_bfc: 1 + (i % 7), created_at: new Date(Date.parse(NOW) - i * 6e4).toISOString() });
  const shape = db => J(db.log.map(q => q.table + ":" + q.op));
  const p3 = await run({ scope: "post", post: pid(1) }), p60 = await run({ scope: "post", post: pid(1) }, big), a3 = await run({ scope: "all" }), a60 = await run({ scope: "all" }, big);
  const ptReads = db => db.log.filter(q => q.table === "post_tips");
  const scoped = db => ptReads(db).every(q => J(q.filters).includes("receiver_id") && J(q.filters).includes(ME));
  check("D6. batched, never a query per row: This post " + p3.db.log.length + " reads for 3 tips and " + p60.db.log.length + " for 20; All tips " + a3.db.log.length + " for 5 and " + a60.db.log.length + " for 60 (" + shape(a60.db) + ")",
    shape(p3.db) === shape(p60.db) && shape(a3.db) === shape(a60.db) && p3.db.log.length <= 5 && a3.db.log.length <= 5 && (a60.r.body.tips || []).length === 50 && a60.r.body.count === 60, J([shape(p60.db), shape(a60.db)]));
  check("D7. owner-only: every post_tips read is receiver_id = the signed-in member; and read only (no write at all)",
    [a, all, p60, a60].every(x => scoped(x.db) && x.db.writes().length === 0), J(ptReads(a60.db).map(q => q.filters)));
  const many = seed(); many.post_tips = []; for (let i = 0; i < 1200; i++) many.post_tips.push({ id: "eeeeeeee-0000-4000-8000-" + String(i).padStart(12, "0"), post_id: pid(1), sender_id: uid(1), receiver_id: ME, amount_bfc: 2, created_at: new Date(Date.parse(NOW) - i * 1e3).toISOString() });
  const m = await run({ scope: "post", post: pid(1) }, many);
  check("D8. 1,200 tips: every page counted (1,200 tips, 2,400 BFC), the newest 50 listed", m.r.body.count === 1200 && m.r.body.total === 2400 && m.r.body.tips.length === 50, J([m.r.body.count, m.r.body.total]));
  const fdb = memDb(seed()); fdb.failOn("post_tips", "select");
  const f = await TP.tipsReceived({ sb: fdb.client, now: () => NOW }, ME, { scope: "post", post: pid(1) });
  check("D9. a failed read answers 503 \"Tips could not be read just now.\" (never an empty list)", f.status === 503 && f.body.error === "Tips could not be read just now.", J(f));
}

/* ══ B. the page ══ */
const TOKEN = "x.eyJpZCI6IjExMTExMTExLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSJ9.y";
const ME_USER = { id: ME, name: "Earth Rose", username: "rose", email: "rose@example.test" };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon", ".mp3": "audio/mpeg" };
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
const P1 = pid(21), P2 = pid(22), P3 = pid(23), CLOCK = Date.now();
const ago = ms => new Date(CLOCK - ms).toISOString();
const postOf = (id, o) => Object.assign({ id, author: { id: LEE, name: "Lee Ceramics", handle: "lee" }, body: "Hand-thrown mugs, new glaze", photos: [], like_count: 1284, comment_count: 178, save_count: 412, share_count: 3,
  liked: false, saved: false, can_tip: true, audience: "public", intent: "share", kind: "post", mine: false, following: true, created_at: ago(36e5), published_at: ago(36e5) }, o || {});
const tipOf = (n, name, ms, amt, title) => ({ id: tid(n), amount: amt, at: ago(ms), sender: { id: uid(n), name, avatar_url: null }, post: { id: P1, title: title || null } });
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) {
    try { const b = await pw.chromium.launch({ headless: true, executablePath: exe }); return { browser: b }; } catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
async function open(browser, w, h) {
  const G = { calls: [], posts: [], hold: null, refuse: null, balance: 2415, postTips: 3 };
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, serviceWorkers: "block",
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1" });
  const errors = [];
  await ctx.addInitScript("try{localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");}catch(e){}");
  await ctx.route("**/*", async route => {
    let u; try { u = new URL(route.request().url()); } catch (e) { return route.abort(); }
    const p = u.pathname, m = route.request().method(), json = (b, st) => route.fulfill({ status: st || 200, contentType: "application/json", body: JSON.stringify(b) });
    if (p.startsWith("/api/")) {
      G.calls.push(m + " " + p + u.search);
      if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
      if (p === "/api/feed/following") return json({ posts: [postOf(P1, { mine: true, author: { id: ME, name: "Earth Rose" }, body: "Lemon curd cakes this weekend", can_tip: false, own_tips: { count: 3, total: 175 } }), postOf(P2), postOf(P3)], next_cursor: null });
      if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
      if (p === "/api/wallet") return json({ balance: G.balance });
      if (p === "/api/tips/received") {
        if (u.searchParams.get("scope") === "all") return json({ scope: "all", count: 23, total: 1240, since: ago(9e8), tips: [tipOf(1, "Maya Clay", 12e4, 25, "Lemon curd cakes"), tipOf(2, "Lee Ceramics", 36e5, 100, "Lemon curd cakes"), tipOf(4, "Ava Reyes", 18e6, 10, "Morning bake")] });
        const list = [tipOf(1, "Maya Clay", 12e4, 25), tipOf(2, "Lee Ceramics", 36e5, 100), tipOf(3, "Darnell King", 864e5, 50)];
        if (G.postTips === 4) list.unshift(tipOf(9, "Jordan Tate", 3e4, 5));
        return json({ scope: "post", count: G.postTips, total: G.postTips === 4 ? 180 : 175, since: null, tips: list });
      }
      const tm = /^\/api\/posts\/([^/]+)\/tip$/.exec(p);
      if (tm && m === "POST") {
        const body = JSON.parse(route.request().postData() || "{}"); G.posts.push({ post: tm[1], body });
        if (G.hold) await G.hold;
        if (G.refuse) return json(G.refuse.body, G.refuse.status);
        G.balance -= body.amount;
        return json({ sent: body.amount, to: "Lee Ceramics", balance: G.balance, message: "Sent " + body.amount + " BFC to Lee Ceramics." });
      }
      return json({});
    }
    if (u.hostname === "bizforceai.net") {
      const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html", body = serveText(rel);
      return body == null ? route.fulfill({ status: 404, body: "" }) : route.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return route.abort();
  });
  const page = await ctx.newPage();
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/home.html", { waitUntil: "load", timeout: 30000 });
  await page.waitForFunction("document.querySelectorAll('.bfp-feed.is-full .bfp-post').length>=3 && document.querySelector('.bfp-tip.is-member')", null, { timeout: 20000 });
  await page.waitForTimeout(300);
  return { ctx, page, errors, G };
}
const coinTap = async (o, id) => {
  const c = await o.page.evaluate(id => { const e = document.querySelector('.bfp-post[data-post="' + id + '"] .bfp-act[data-act=tip]'); e.scrollIntoView({ block: "center" }); return true; }, id);
  await o.page.waitForTimeout(350);
  const r = await o.page.evaluate(id => { const e = document.querySelector('.bfp-post[data-post="' + id + '"] .bfp-act[data-act=tip]'); const b = e.getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; }, id);
  await o.page.touchscreen.tap(r[0], r[1]); await o.page.waitForTimeout(450); return c;
};
const gone = o => o.page.evaluate(() => document.querySelectorAll(".bfcs,.bfcs-dim").length === 0);
const SWIPE = `(async function(dist, ms){var el=document.querySelector('.bfcs');if(!el)return 'none';var r=el.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+30;
  function ev(t,yy){var tc=new Touch({identifier:7,target:el,clientX:x,clientY:yy});el.dispatchEvent(new TouchEvent(t,{touches:t==='touchend'?[]:[tc],targetTouches:t==='touchend'?[]:[tc],changedTouches:[tc],bubbles:true,cancelable:true}));}
  ev('touchstart',y);var n=10;for(var i=1;i<=n;i++){await new Promise(function(f){setTimeout(f,ms/n);});ev('touchmove',y+dist*i/n);}ev('touchend',y+dist);return 'ok';})`;
const FEEDOK = `(function(){var p=document.querySelector('.bfp-feed .bfp-post'),s=p&&p.parentElement;while(s&&s!==document.body){var cs=getComputedStyle(s);if(/(auto|scroll)/.test(cs.overflowY)&&s.scrollHeight>s.clientHeight)break;s=s.parentElement;}
  if(!s||s===document.body)s=document.scrollingElement;var hit=document.elementFromPoint(innerWidth/2,innerHeight/2);
  var fixedOver=[].filter.call(document.body.children,function(e){var c=getComputedStyle(e);return c.position==='fixed'&&c.display!=='none'&&c.visibility!=='hidden'&&/bfcs|bfp-own/.test(e.className+' '+e.id);}).length;
  return {top:s.scrollTop,inFeed:!!(hit&&hit.closest('.bfp-feed')),fixedOver:fixedOver};})()`;
async function feedScrolls(o) {
  const a = await o.page.evaluate(FEEDOK);
  // a wheel turn on the feed (headless Chromium's synthetic touch scroll does not move this feed even before any sheet opens; the finger is the iPhone's to prove)
  await o.page.mouse.move(140, 520); await o.page.mouse.wheel(0, a.top > 0 ? -600 : 600);   // up when the feed is already scrolled (it may be at its end)
  await o.page.waitForTimeout(800);
  const b = await o.page.evaluate(FEEDOK);
  return { ok: a.inFeed && a.fixedOver === 0 && Math.abs(b.top - a.top) > 100, a, b };
}
async function inBrowser() {
  console.log("\n══ B. the page ══");
  const L = await browserLaunch();
  if (L.err) { check("B0. a headless Chromium starts", false, L.err); return; }
  const browser = L.browser;
  try {
    const o = await open(browser, 390, 844), pg = o.page;
    // B1 to B4: the wallet sheet
    const label = await pg.evaluate(id => { const b = document.querySelector('.bfp-post[data-post="' + id + '"] .bfp-tip'); return { t: b.textContent.trim(), own: b.classList.contains("is-own"), aria: b.getAttribute("aria-label") }; }, P1);
    await coinTap(o, P1);
    const own = await pg.evaluate(() => {
      const s = document.getElementById("bfcs-own"); if (!s) return null;
      const q = x => s.querySelector(x), t = x => (q(x) || {}).textContent, coin = q(".bfcs-coin img.bf-coin");
      return { role: s.getAttribute("role"), coin: coin && [Math.round(coin.getBoundingClientRect().width), coin.getAttribute("srcset")], cap: t(".bfcs-cap"), bal: t("#bfcsBal"), balColor: getComputedStyle(q("#bfcsBal")).color, bfc: q("#bfcsBal span") && getComputedStyle(q("#bfcsBal span")).color,
        tabs: [].map.call(s.querySelectorAll(".bfcs-tab"), b => b.textContent + (b.classList.contains("is-on") ? "*" : "")), sum: [t("#bfcsSum span"), t("#bfcsSum b")],
        rows: [].map.call(s.querySelectorAll(".bfcs-row"), r => [r.querySelector(".bfcs-who b").textContent, r.querySelector(".bfcs-who .bfcs-muted").textContent, r.querySelector(".bfcs-plus").textContent.trim(), !!r.querySelector(".bfcs-plus img.bf-coin"), !!r.querySelector(".bfcs-av"), getComputedStyle(r.querySelector(".bfcs-plus")).color]),
        wallet: q(".bfcs-foot a.cbtn") && [q(".bfcs-foot a.cbtn").textContent, q(".bfcs-foot a.cbtn").getAttribute("href")], note: !!document.getElementById("bfp-own-tip"), words: /tip your own/i.test(document.body.textContent) };
    });
    check("B1. your own post: the coin's label is the count only (\"3\"); tapping it opens the wallet sheet, and no note, no \"can't tip\" words",
      label.t === "3" && label.own && !!own && own.role === "dialog" && !own.note && !own.words, J({ label, note: own && own.note }));
    check("B2. the wallet sheet: the coin at 72 px, YOUR BIZCASH BALANCE, \"2,415 BFC\" in white with BFC muted, This post (chosen) and All tips, \"3 tips on this post\" and \"175 BFC\"",
      !!own && own.coin[0] === 72 && own.coin[1] === "/images/bizcash/coin-72.png 1x, /images/bizcash/coin-144.png 2x, /images/bizcash/coin-216.png 3x" && own.cap === "YOUR BIZCASH BALANCE" && own.bal === "2,415 BFC" && own.balColor === "rgb(255, 255, 255)" && own.bfc === "rgb(169, 179, 204)" &&
      J(own.tabs) === J(["This post*", "All tips"]) && J(own.sum) === J(["3 tips on this post", "175 BFC"]), J(own && { coin: own.coin, cap: own.cap, bal: own.bal, tabs: own.tabs, sum: own.sum }));
    check("B3. the rows: avatar, name, time ago, \"+amount\" in white with the small coin, newest first; Open my wallet links to wallet.html",
      !!own && J(own.rows.map(r => r.slice(0, 3))) === J([["Maya Clay", "2m ago", "+25"], ["Lee Ceramics", "1h ago", "+100"], ["Darnell King", "1d ago", "+50"]]) && own.rows.every(r => r[3] && r[4] && r[5] === "rgb(255, 255, 255)") &&
      J(own.wallet) === J(["Open my wallet", "/wallet.html"]), J(own && { rows: own.rows, wallet: own.wallet }));
    await pg.tap(".bfcs-tab[data-tab=all]"); await pg.waitForTimeout(400);
    const allT = await pg.evaluate(() => { const s = document.getElementById("bfcs-own"); return { tabs: [].map.call(s.querySelectorAll(".bfcs-tab"), b => b.textContent + (b.classList.contains("is-on") ? "*" : "")), sum: [s.querySelector("#bfcsSum span").textContent, s.querySelector("#bfcsSum b").textContent], rows: [].map.call(s.querySelectorAll(".bfcs-row"), r => r.querySelector(".bfcs-who .bfcs-muted").textContent) }; });
    check("B4. All tips: read with scope=all; \"23 tips this month\" and \"1,240 BFC\"; each row \"<time> ago · on <post title>\"",
      o.G.calls.some(c => c === "GET /api/tips/received?scope=all") && J(allT.tabs) === J(["This post", "All tips*"]) && J(allT.sum) === J(["23 tips this month", "1,240 BFC"]) &&
      J(allT.rows) === J(["2m ago · on Lemon curd cakes", "1h ago · on Lemon curd cakes", "5h ago · on Morning bake"]), J(allT));
    // closing 1: the X
    await pg.tap(".bfcs-x"); await pg.waitForTimeout(400);
    const c1 = await gone(o);
    // a new tip arrives; the sheet reads again when it opens
    o.G.postTips = 4;
    const before = o.G.calls.filter(c => /^GET \/api\/tips\/received\?scope=post/.test(c)).length;
    await coinTap(o, P1);
    const fresh = await pg.evaluate(() => { const s = document.getElementById("bfcs-own"); return s && [s.querySelector("#bfcsSum span").textContent, s.querySelector(".bfcs-row .bfcs-who b").textContent]; });
    const after = o.G.calls.filter(c => /^GET \/api\/tips\/received\?scope=post/.test(c)).length;
    const railNow = await pg.evaluate(id => document.querySelector('.bfp-post[data-post="' + id + '"] .bfp-tip').textContent.trim(), P1);
    check("B5. the list reads again every time the sheet opens, so a new tip shows (\"4 tips on this post\", Jordan Tate first; the rail's label follows, \"4\")",
      after === before + 1 && J(fresh) === J(["4 tips on this post", "Jordan Tate"]) && railNow === "4", J({ before, after, fresh, railNow }));
    // closing 2: Escape
    await pg.keyboard.press("Escape"); await pg.waitForTimeout(400);
    const c2 = await gone(o);
    // closing 3: the dim
    await coinTap(o, P1); await pg.touchscreen.tap(195, 80); await pg.waitForTimeout(400);
    const c3 = await gone(o);
    // a short, slow drag settles back
    await coinTap(o, P1);
    await pg.evaluate(SWIPE + "(40, 600)"); await pg.waitForTimeout(400);
    const stays = await pg.evaluate(() => { const s = document.querySelector(".bfcs"); return !!s && s.style.transform === "" && !s.classList.contains("is-out"); });
    // closing 4: a swipe down
    await pg.evaluate(SWIPE + "(220, 200)"); await pg.waitForTimeout(450);
    const c4 = await gone(o);
    check("B6. the wallet sheet closes with the X, Escape, a tap on the dim and a swipe down, each removing the sheet and the dim from the page; a short slow drag settles back",
      c1 && c2 && c3 && c4 && stays, J({ x: c1, esc: c2, dim: c3, swipe: c4, shortDragStays: stays }));
    const fs1 = await feedScrolls(o);
    check("B7. after closing, the feed is under the finger and scrolls at once (no layer left over it)", fs1.ok, J(fs1));

    // B8 on: the Tip sheet
    await coinTap(o, P2);
    const tip = await pg.evaluate(() => {
      const s = document.getElementById("bfcs-tip"); if (!s) return null; const t = x => (s.querySelector(x) || {}).textContent;
      return { head: [t(".bfcs-head .bfcs-muted"), t(".bfcs-head b")], amts: [].map.call(s.querySelectorAll(".bfcs-amt"), b => (b.textContent || b.querySelector("input").placeholder) + (b.classList.contains("is-on") ? "*" : "")),
        coins: s.querySelectorAll(".bfcs-amt img.bf-coin").length, bal: t("#bfcsTipBal"), send: t("#bfcsSend"), fine: t(".bfcs-fine"), sendCoin: !!s.querySelector("#bfcsSend img.bf-coin") };
    });
    check("B8. Tip <name>: \"Tip\" over \"Lee Ceramics\", 5 / 10 / 25 (chosen) / 50 / 100 / Other each with the coin, \"Your balance: 2,415 BFC\", \"Send 25 BFC\", \"Sent instantly from your wallet.\"",
      !!tip && J(tip.head) === J(["Tip", "Lee Ceramics"]) && J(tip.amts) === J(["5", "10", "25*", "50", "100", "Other"]) && tip.coins === 6 && tip.bal === "Your balance: 2,415 BFC" && tip.send === "Send 25 BFC" &&
      tip.fine === "Sent instantly from your wallet." && tip.sendCoin, J(tip));
    await pg.tap("#bfcsOther"); await pg.keyboard.type("12.5x"); await pg.waitForTimeout(150);
    const oth = await pg.evaluate(() => [document.getElementById("bfcsOther").value, document.querySelector(".bfcs-amt-other").classList.contains("is-on"), document.querySelectorAll(".bfcs-amt.is-on").length, document.getElementById("bfcsSend").textContent]);
    check("B9. Other is a number field, whole BFC only: typing \"12.5x\" leaves \"125\", Other is the one chosen, \"Send 125 BFC\"", J(oth) === J(["125", true, 1, "Send 125 BFC"]), J(oth));
    await pg.fill("#bfcsOther", ""); await pg.keyboard.type("3000"); await pg.tap("#bfcsSend"); await pg.waitForTimeout(250);
    const big = await pg.evaluate(() => document.getElementById("bfcsErr").textContent);
    // not enough BFC: the sheet opened with 20 BFC, Send 25
    o.G.balance = 20; await pg.keyboard.press("Escape"); await pg.waitForTimeout(300); await coinTap(o, P2);
    await pg.tap("#bfcsSend"); await pg.waitForTimeout(250);
    const over = await pg.evaluate(() => [document.getElementById("bfcsErr").textContent, document.getElementById("bfcsTipBal").textContent, getComputedStyle(document.getElementById("bfcsErr")).display]);
    check("B10. refused on the page, nothing sent: 3,000 (over 1,000) with the amount words; 25 with 20 BFC \"You do not have that much BizCash. Nothing was sent.\", the balance unchanged",
      big === "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent." && over[0] === "You do not have that much BizCash. Nothing was sent." && over[1] === "Your balance: 20 BFC" && over[2] !== "none" && o.G.posts.length === 0, J({ big, over }));
    o.G.balance = 2415; await pg.keyboard.press("Escape"); await pg.waitForTimeout(300); await coinTap(o, P2);
    o.G.refuse = { status: 400, body: { error: "This is over today's BizCash limit. Nothing was sent.", reason: "over_daily_cap" } };
    await pg.tap(".bfcs-amt[data-v=\"50\"]"); await pg.tap("#bfcsSend"); await pg.waitForTimeout(400);
    const ref = await pg.evaluate(() => [document.getElementById("bfcsErr").textContent, document.getElementById("bfcsTipBal").textContent, !!document.getElementById("bfcs-tip"), document.getElementById("bfcsSend").disabled, !!document.getElementById("bfcs-sent")]);
    check("B11. a refusal from the server: its own words in the sheet, the sheet stays, Send works again, the balance unchanged, no Sent note",
      J(ref) === J(["This is over today's BizCash limit. Nothing was sent.", "Your balance: 2,415 BFC", true, false, false]) && o.G.posts.length === 1, J(ref));
    o.G.refuse = null; o.G.posts.length = 0;
    let release; o.G.hold = new Promise(r => { release = r; });
    await pg.tap(".bfcs-amt[data-v=\"25\"]");
    const sendBox = await pg.evaluate(() => { const r = document.getElementById("bfcsSend").getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; });
    await pg.touchscreen.tap(sendBox[0], sendBox[1]); await pg.waitForTimeout(40);
    const dis = await pg.evaluate(() => document.getElementById("bfcsSend").disabled);
    await pg.touchscreen.tap(sendBox[0], sendBox[1]); await pg.waitForTimeout(40);
    await pg.evaluate(() => document.getElementById("bfcsSend") && document.getElementById("bfcsSend").click());
    await pg.waitForTimeout(300);
    const sentWhileHeld = o.G.posts.length;
    release(); o.G.hold = null;
    await pg.waitForTimeout(900);
    check("B12. a double tap sends once: the button is disabled from the first tap; three taps, one POST /api/posts/<id>/tip with { amount: 25 }",
      dis === true && sentWhileHeld === 1 && o.G.posts.length === 1 && J(o.G.posts[0]) === J({ post: P2, body: { amount: 25 } }), J({ dis, sentWhileHeld, posts: o.G.posts }));
    const done = await pg.evaluate(() => {
      const n = document.getElementById("bfcs-sent"), fx = document.querySelector(".bflv-fx-post"), S = window.BFCoinSound && window.BFCoinSound.state ? window.BFCoinSound.state() : null;
      const heard = S ? [].concat(S.played || [], S.refused || []).filter(x => x.why === "post-tip").map(x => x.name) : null;
      return { label: !!document.querySelector(".bflv-fx-post .bflv-fxl") || /sent \d/i.test(fx ? fx.textContent : ""), sheet: document.querySelectorAll(".bfcs,.bfcs-dim").length, fx: !!fx && !!fx.querySelector(".bflv-fxc img, .bflv-fxs *"), layers: document.querySelectorAll(".bflv-fx-post").length,
        note: n && [n.getAttribute("role"), (n.querySelector("b") || {}).textContent, (n.querySelector(".bfcs-muted") || {}).textContent, !!n.querySelector("img.bf-coin")], heard };
    });
    // NAMED (Dec 11 2026, TPB, Fix B): + the effect shows no label ("You sent N BFC"); the Sent note says it
    check("B13. sent: the sheet folds away, Live's coin tip effect plays once with no label, its sound is asked for (bf-coin-sound.js, \"post-tip\"), and \"Sent 25 BFC to Lee Ceramics\" / \"New balance: 2,390 BFC\" shows",
      done.sheet === 0 && done.fx && done.label === false && done.layers === 1 && Array.isArray(done.heard) && done.heard.length === 1 && ["sparkle", "warp", "bloom"].includes(done.heard[0]) &&
      J(done.note) === J(["status", "Sent 25 BFC to Lee Ceramics", "New balance: 2,390 BFC", true]), J(done));
    await pg.waitForTimeout(1900);
    const at3 = await pg.evaluate(() => !!document.getElementById("bfcs-sent"));
    await pg.waitForTimeout(1400);
    const at45 = await pg.evaluate(() => [!!document.getElementById("bfcs-sent"), document.querySelectorAll(".bflv-fx-post").length]);
    check("B14. the Sent note fades by itself after about 3 s (there at 2.8 s, gone by 4.2 s), and the effect's layer is gone too", at3 === true && at45[0] === false && at45[1] === 0, J({ at3, at45 }));
    // the Tip sheet: the four ways to close
    const closes = {};
    for (const how of ["x", "esc", "dim", "swipe"]) {
      await coinTap(o, P3);
      if (how === "x") await pg.tap(".bfcs-x"); else if (how === "esc") await pg.keyboard.press("Escape"); else if (how === "dim") await pg.touchscreen.tap(195, 60); else await pg.evaluate(SWIPE + "(220, 200)");
      await pg.waitForTimeout(450); closes[how] = await gone(o);
    }
    check("B15. the Tip sheet closes the same four ways, each removing it and the dim", Object.values(closes).every(Boolean), J(closes));
    const fs2 = await feedScrolls(o);
    check("B16. ...and the feed scrolls at once after", fs2.ok, J(fs2));
    // the computed style
    await coinTap(o, P2);
    const st = await pg.evaluate(() => {
      const s = document.querySelector(".bfcs"), cs = getComputedStyle(s), d = getComputedStyle(document.querySelector(".bfcs-dim")), x = getComputedStyle(s.querySelector(".bfcs-x")),
        b = getComputedStyle(s.querySelector(".cbtn")), on = getComputedStyle(s.querySelector(".bfcs-amt.is-on")), off = getComputedStyle(s.querySelector(".bfcs-amt:not(.is-on)")), g = getComputedStyle(s.querySelector(".bfcs-grab"));
      // a border's declared width from its own rule (Chromium snaps a computed 1.5px to whole pixels; the phone draws 1.5)
      const decl = sel => { for (const sh of document.styleSheets) { let rs; try { rs = sh.cssRules; } catch (e) { continue; } for (const r of rs) if (r.selectorText === sel) return r.style.borderTopWidth; } return null; };
      const svg = s.querySelector("svg[viewBox='0 0 390 640']"), name = s.querySelector(".bfcs-head b"), r = name.getBoundingClientRect(), hit = document.elementFromPoint(r.left + 4, r.top + r.height / 2);
      return { bg: cs.backgroundColor, bgImg: cs.backgroundImage, blur: cs.backdropFilter || cs.webkitBackdropFilter, bt: [cs.borderTopWidth, cs.borderTopColor], shadow: cs.boxShadow, radius: [cs.borderTopLeftRadius, cs.borderTopRightRadius, cs.borderBottomLeftRadius],
        dim: d.backgroundColor, grab: g.backgroundColor, x: [x.backgroundColor, x.borderTopColor], btn: [b.backgroundColor, decl(".bfcs .cbtn"), b.borderTopColor, b.color, b.boxShadow, b.backgroundImage],
        on: [decl(".bfcs-chip.is-on"), on.borderTopColor, on.boxShadow], off: [off.backgroundColor, off.borderTopWidth, off.borderTopColor], font: [cs.fontFamily, getComputedStyle(document.body).fontFamily],
        stars: svg && [getComputedStyle(svg).zIndex, getComputedStyle(svg).pointerEvents, svg.querySelectorAll("circle").length], hit: hit && hit.tagName };
    });
    const want = { bg: "rgba(0, 0, 0, 0.74)", bgImg: "none", blur: "blur(22px)", bt: ["1px", "rgba(34, 211, 238, 0.28)"], shadow: "rgba(0, 0, 0, 0.5) 0px -10px 34px 0px", radius: ["22px", "22px", "0px"], dim: "rgba(0, 0, 0, 0.35)", grab: "rgba(255, 255, 255, 0.3)",
      x: ["rgba(0, 0, 0, 0.45)", "rgba(255, 255, 255, 0.16)"], btn: ["rgba(0, 0, 0, 0.55)", "1.5px", "rgb(34, 211, 238)", "rgb(255, 255, 255)", "rgba(34, 211, 238, 0.2) 0px 0px 12px 0px", "none"],
      on: ["1.5px", "rgb(34, 211, 238)", "rgba(34, 211, 238, 0.22) 0px 0px 12px 0px"], off: ["rgba(0, 0, 0, 0.45)", "1px", "rgba(255, 255, 255, 0.16)"] };
    const diff = Object.keys(want).filter(k => J(st[k]) !== J(want[k]));
    check("B17. the computed style is the approved one: the sheet, the dim, the handle, the X, .cbtn, the chosen and the other amounts; no gradient", diff.length === 0, J(diff.map(k => [k, st[k]])));
    check("B18. the app's own font (font-family inherit), and the stars behind the content (z-index -1, never over the text, never tapped)",
      st.font[0] === st.font[1] && !!st.stars && st.stars[0] === "-1" && st.stars[1] === "none" && st.stars[2] > 50 && st.hit === "B", J({ font: st.font, stars: st.stars, hit: st.hit }));
    await pg.keyboard.press("Escape"); await pg.waitForTimeout(300);
    // Open my wallet
    await coinTap(o, P1);
    await Promise.all([pg.waitForURL(/\/wallet\.html$/, { timeout: 15000 }).catch(() => {}), pg.tap(".bfcs-foot a.cbtn")]);
    const url = pg.url();
    check("B19. Open my wallet opens the existing wallet page (wallet.html)", /\/wallet\.html$/.test(url), url);
    check("B20. no page errors (390)", o.errors.length === 0, J(o.errors));
    await o.ctx.close();
    // the fit at 360 and 430
    const fit = {};
    for (const [w, h] of [[360, 640], [430, 932]]) {
      const q = await open(browser, w, h);
      const one = async (id, sel) => { await coinTap(q, id); const r = await q.page.evaluate(sel => { const s = document.querySelector(sel); if (!s) return null; const b = s.getBoundingClientRect(), f = s.querySelector(".bfcs-foot").getBoundingClientRect(), last = s.querySelector(".bfcs-row:last-child, .bfcs-tipbal");
        return { w: Math.round(b.width), over: s.scrollWidth > s.clientWidth + 1, footIn: f.bottom <= b.bottom + 0.5 && f.top >= b.top, top: Math.round(b.top), lastAboveFoot: !last || last.getBoundingClientRect().top < f.top }; }, sel); await q.page.keyboard.press("Escape"); await q.page.waitForTimeout(300); return r; };
      fit[w] = { own: await one(P1, "#bfcs-own"), tip: await one(P2, "#bfcs-tip"), errors: q.errors.slice() };
      await q.ctx.close();
    }
    const fitOk = f => f && f.w > 300 && !f.over && f.footIn && f.top >= 0 && f.lastAboveFoot;
    check("B21. both sheets fit at 360 x 640 and 430 x 932 (no sideways overflow, the button inside the sheet, the sheet on screen), no page errors",
      [360, 430].every(w => fitOk(fit[w].own) && fitOk(fit[w].tip) && fit[w].errors.length === 0), J(fit));
  } finally { await browser.close().catch(() => {}); }
}

(async () => {
  statics();
  await data();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
