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
/* ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════
   checkLiveGifts.js — LG (Dec 12 2026): Live USD gifts, built with sending off, and the owner's pinned-card placement.

   NAMED (Dec 12 2026, LG). BEFORE: none (a new check). Nothing reaches a server, nothing is paid and nothing is sent:
   the data half runs lib/liveGifts.js and lib/liveRoom.js on the in-memory database (_p23Db.js) with the server's
   own hub; the page half runs the real home.html viewer in headless Chromium with every API answered here.

     S. the files: migration 220 in the repo byte-identical to Downloads\lg-migration-220.sql; the catalog the same in
        the server, the app and the owner's bundle (the 36 ids and prices); the routes signed in and before /api/live/:id;
        live_gift_sends never read as money (one insert in the whole server); backup, Your Data and the schema check
        know the table; the gift event filtered like a tip; sw.js SHELL_REV "lg" and no gift file in the precache;
        bf-gifts.js loaded only with a Live screen; the in-place rule (no keyframe moves more than 12 px); the owner's
        card, Buy and comment values; no emoji, no font
     D. the data: config (enabled, tester); the refusals in order (unknown 400, not found 404, blocked either way 403,
        not running 409, the host 403, too fast 429, payments_not_wired 501, gifts_soon 403); a test row only for
        53e6b330, with the catalog's price whatever the page says, never "paid"; the gift to everyone in the live and
        not to a viewer who hid the sender; migration 220 missing 503
     B. the page (360, 390, 430): the Gifts button for viewers only, never on one's own live; the card left under the
        comments with a short, medium and long name, Buy solid cyan 40 px, nothing overlapping, the comments 12 px
        above the card and back where they were when unpinned; the picker (440, chips, 4 columns, 112 px tiles, the
        chosen tile, Send); "Gifts open soon" removed after 2.5 s; a tester's send carries the gift id only; playback
        (the filter's progress, in place, pins removed from the page, several gifts: pins at once and effects in turn,
        a gift sent twice plays once, a gift from the backlog never plays); the sound only with the live's sound on;
        reduced motion keeps the forming and drops the shake; no page errors
   ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const GIFTS = "@lib/liveGifts.js", CATJ = "@lib/liveGiftsCatalog.json", ROOM = "@lib/liveRoom.js", LIVE = "@lib/live.js", SERVER = "@server.js", MIG = "@supabase/migrations/220_lg_live_gifts.sql";
const BACKUP = "@lib/backup.js", YOURDATA = "@lib/yourData.js", SCHEMA = "@lib/schemaCheck.js";
const BFLIVE = "scripts/bf-live.js", BFG = "scripts/bf-gifts.js", SW = "sw.js", FECAT = "assets/gifts/gifts.json", HOME = "home.html";

const MUTATIONS = {
  "client-price": [[GIFTS, "    price_usd: gift.price_usd, status: \"test\"", "    price_usd: Number(body.price_usd) || gift.price_usd, status: \"test\""]],
  "anyone-sends": [[GIFTS, "  if (!isTester(userId)) return fail(403, MESSAGES.soon, \"gifts_soon\");\n", ""]],
  "self-gift": [[GIFTS, "  if (s.host_id === userId) return fail(403, MESSAGES.self, \"self_gift\");\n", ""]],
  "blocked-ok": [[GIFTS, "    if (ctx.blocked.has(s.host_id)) return fail(403, MESSAGES.blocked, \"blocked\");\n", ""]],
  "no-rate": [[GIFTS, "const RATE_MS = 1500;", "const RATE_MS = 0;"]],
  "enabled-sends": [[GIFTS, "  if (enabled(deps.env)) return fail(501, MESSAGES.notWired, \"payments_not_wired\");\n", ""]],
  "paid-row": [[GIFTS, "price_usd: gift.price_usd, status: \"test\", created_at: at", "price_usd: gift.price_usd, status: \"paid\", created_at: at"]],
  "money-read": [[GIFTS, "function config(deps, userId) {\n", "function config(deps, userId) {\n  deps.sb.from(\"live_gift_sends\").select(\"price_usd\");\n"]],
  "wants-drops-gift": [[ROOM, "(ev.type === \"comment\" || ev.type === \"tip\" || ev.type === \"gift\")", "(ev.type === \"comment\" || ev.type === \"tip\")"]],
  "catalog-drift": [[CATJ, "\"id\": \"lion\",\n   \"name\": \"Lion\",\n   \"price_usd\": 25", "\"id\": \"lion\",\n   \"name\": \"Lion\",\n   \"price_usd\": 20"]],
  "button-for-host": [[BFLIVE, "        (st.mine ? \"\" : '<button type=\"button\" class=\"bflv-gift\"", "        (false ? \"\" : '<button type=\"button\" class=\"bflv-gift\""]],
  "precache-gifts": [[SW, "  \"/scripts/bf-live.js\",", "  \"/scripts/bf-live.js\", \"/scripts/bf-gifts.js\","]],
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
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"au\";"]],
  "translate-big": [[BFG, "82%{transform:translateX(12px) scale(1.07)}", "82%{transform:translateX(40px) scale(1.07)}"]],
  "pin-stays": [[BFG, "    if (rec.el.parentNode) { var w = rec.el.parentNode; w.removeChild(rec.el);", "    if (rec.el.parentNode) { var w = rec.el.parentNode; rec.el.hidden = true;"]],
  "note-stays": [[BFG, "    setTimeout(function () { if (n.parentNode) n.parentNode.removeChild(n); }, NOTE_MS);", "    setTimeout(function () { n.hidden = true; }, NOTE_MS);"]],
  "send-price": [[BFG, "/gifts\", { gift_id: id })", "/gifts\", { gift_id: id, price_usd: g.price_usd })"]],
  "card-old-corner": [[BFLIVE, "\".bflv-prod:not(.is-host){right:auto;left:12px;bottom:calc(80px", "\".bflv-prod:not(.is-host){right:12px;left:auto;bottom:calc(78px"]],
  "buy-outline": [[BFLIVE, "border-radius:12px;border:0;background:#22D3EE;color:#070B18;font-size:14px", "border-radius:12px;border:1.5px solid #22D3EE;background:transparent;color:#070B18;font-size:14px"]],
  "comments-not-lifted": [[BFLIVE, "\"#bflv.has-prod .bflv-cmts:not(.is-host){bottom:calc(152px", "\"#bflv.has-prod .bflv-cmts:not(.is-host){bottom:calc(80px"]],
  "shake-reduced": [[BFG, "    if (g.action === \"roar\" && !calm) setTimeout(", "    if (g.action === \"roar\") setTimeout("], [BFG, "  function shake(root) {\n    if (reduced()) return;\n", "  function shake(root) {\n"]],
  "no-dedupe": [[BFLIVE, "    if (C.gifts[key]) return false;\n", ""]],
  "sound-when-muted": [[BFLIVE, "return !!C && (C.host || !!(S.video && S.video.muted === false));", "return !!C;"]],
  "backlog-plays": [[BFLIVE, "    var C = S.cm; if (!C || !d || backlog) return false;", "    var C = S.cm; if (!C || !d) return false;"]],
  "effects-together": [[BFG, "      G.q.push(it);\n      if (!G.playing) next();", "      play(it);"]],
  "no-filter": [[BFG, "        if (fa) fa.setAttribute(\"intercept\", (-7.8 + 6.5 * p).toFixed(4));", "        if (fa) fa.setAttribute(\"intercept\", \"0\");"]]
};

const T = H.setup(__filename, MUTATIONS, [GIFTS, CATJ, ROOM, LIVE, SERVER, MIG, BACKUP, YOURDATA, SCHEMA, BFLIVE, BFG, SW, FECAT, HOME]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const code = t => String(t || "").replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter(l => !/^\s*\/\//.test(l)).map(l => l.replace(/\s\/\/ .*$/, "")).join("\n");
const DL_MIG = "C:/Users/ALGORITHM/Downloads/lg-migration-220.sql";
const DL_CAT = "C:/Users/ALGORITHM/Downloads/lg-assets-final2/project/gifts.json";
const TESTER = "53e6b330-d31c-4958-a10b-516397e7b9c9";
const IDS = ["coffee", "tea", "smoothie", "protein_shake", "water", "soda", "beer", "cigar", "cigarette", "black_and_mild", "lightning", "rain", "thunder", "sunshine", "storm",
  "the_sun", "the_moon", "the_stars", "venus", "shooting_star", "chameleon", "orangutan", "mountain_lion", "panther", "tiger", "dolphins", "hawk", "crow", "bull", "orca",
  "mystical_cat", "mushrooms", "lion", "falcon", "pyramid", "sphinx"];

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const lib = FILES[GIFTS] || "", srv = FILES[SERVER] || "", room = FILES[ROOM] || "", bfl = FILES[BFLIVE] || "", bfg = FILES[BFG] || "", sw = FILES[SW] || "";
  let dl = null; try { dl = fs.readFileSync(DL_MIG, "utf8"); } catch (e) { dl = null; }
  const mig = FILES[MIG] || "";
  check("S1. migration 220 is in the repo as supabase/migrations/220_lg_live_gifts.sql, byte-identical to Downloads\\lg-migration-220.sql (" + (dl === null ? "the Downloads copy is not on this machine" : "found") + "): live_gift_sends, live_id nullable ON DELETE SET NULL, status test, paid or refunded, RLS on, no grants",
    !!mig && (dl === null || dl.replace(/\r\n/g, "\n") === mig) && /CREATE TABLE IF NOT EXISTS public\.live_gift_sends/.test(mig) &&
    /live_id\s+uuid\s+REFERENCES public\.live_streams\(id\) ON DELETE SET NULL,/.test(mig) && /CHECK \(status IN \('test','paid','refunded'\)\)/.test(mig) &&
    /ENABLE ROW LEVEL SECURITY/.test(mig) && /REVOKE ALL ON TABLE public\.live_gift_sends FROM PUBLIC, anon, authenticated/.test(mig) && !/CASCADE|\bDO\b|\bBEGIN\b|\bCOMMIT\b/.test(mig));
  let be = [], fe = [], own = null;
  try { be = JSON.parse(FILES[CATJ]).gifts; } catch (e) { be = []; }
  try { fe = JSON.parse(FILES[FECAT]).gifts; } catch (e) { fe = []; }
  try { own = JSON.parse(fs.readFileSync(DL_CAT, "utf8")).gifts; } catch (e) { own = null; }
  const key = list => J((list || []).map(g => [g.id, g.name, g.price_usd]));
  check("S2. ONE CATALOG: the server's lib/liveGiftsCatalog.json, the app's assets/gifts/gifts.json and the owner's bundle have the same 36 gifts, names and prices (" + (own === null ? "the bundle is not on this machine" : "bundle found") + ")",
    be.length === 36 && key(be) === key(fe) && (own === null || key(own) === key(be)), J({ be: be.length, fe: fe.length }));
  check("S3. the 36 ids, in order, and the prices: 10 at $1, 5 each at $5, $10, $15, $20, 6 at $25; pin_seconds 5, 5, 8, 12, 16, 20",
    J(be.map(g => g.id)) === J(IDS) && J([1, 5, 10, 15, 20, 25].map(p => be.filter(g => g.price_usd === p).length)) === J([10, 5, 5, 5, 5, 6]) &&
    fe.every(g => g.pin_seconds === { 1: 5, 5: 5, 10: 8, 15: 12, 20: 16, 25: 20 }[g.price_usd]));
  check("S4. the routes: GET /api/live/gifts/config and POST /api/live/:liveId/gifts, both requireAuth, mounted before GET /api/live/:id (so \"gifts\" is never read as a live's id)",
    /app\.get\("\/api\/live\/gifts\/config", deps\.requireAuth,/.test(lib) && /app\.post\("\/api\/live\/:liveId\/gifts", deps\.requireAuth,/.test(lib) &&
    /require\("\.\/lib\/liveGifts"\)\.mountLiveGiftRoutes\(app, \{ requireAuth: requireAuth, route: postRoute, liveDeps: liveDeps, hub: liveHub \}\);/.test(srv) &&
    srv.indexOf("mountLiveGiftRoutes(app") > srv.indexOf("const liveHub = require(\"./lib/liveRoom\").newHub();") && srv.indexOf("mountLiveGiftRoutes(app") < srv.search(/app\.get\("\/api\/live\/:id"/));
  // every lib file and server.js: the only use of live_gift_sends is the insert in lib/liveGifts.js (plus backup, Your Data, the schema check)
  const uses = [];
  const libDir = path.join(H.REPO, "lib");
  fs.readdirSync(libDir).filter(f => /\.js$/.test(f)).forEach(f => {
    const k = "@lib/" + f, t = FILES[k] != null ? FILES[k] : fs.readFileSync(path.join(libDir, f), "utf8");
    (code(t).match(/from\("live_gift_sends"\)/g) || []).forEach(() => uses.push(f));
  });
  (code(srv).match(/live_gift_sends/g) || []).forEach(() => uses.push("server.js"));
  check("S5. A GIFT IS NEVER MONEY HERE: live_gift_sends is written once (the insert in lib/liveGifts.js) and read nowhere: no wallet, balance, BizCash, earning or total reads it",
    J(uses) === J(["liveGifts.js"]) && /\.insert\(\{ live_id: s\.id, sender_id: userId, host_id: s\.host_id, gift_id: gift\.id,/.test(lib) && !/bizcash|wallet|balance|earning/i.test(code(lib)), J(uses));
  check("S6. Your Data, the backup and the schema check know live_gift_sends (the sender's and the host's rows, deleted with the account; migration 220)",
    /\{ table: "live_gift_sends", group: "business", what: "Gifts on Live: [^"]*", owner: \["sender_id", ?"host_id"\], members: \["sender_id", ?"host_id"\], onDelete: "delete" \}/.test(FILES[YOURDATA] || "") &&
    /"live_gift_sends"/.test(FILES[BACKUP] || "") && /\["live_gift_sends", "220_lg_live_gifts\.sql"\]/.test(FILES[SCHEMA] || ""));
  check("S7. a gift event is filtered like a tip: a viewer who hid or blocked its sender never gets it (liveRoom wants)", has(room, "(ev.type === \"comment\" || ev.type === \"tip\" || ev.type === \"gift\" || ev.type === \"usd\""));   // SNH 2026-12-25: + a confirmed USD gift's line. BEFORE: the three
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
  check("S8. sw.js SHELL_REV \"snd1\"; bf-gifts.js and /assets/gifts/ are not in the shell's precache", /\nvar SHELL_REV = "snd1";[ \t]*(?:\/\/[^\n]*)?\nvar CACHE = "bf-shell-" \+ BUILD \+ "-" \+ SHELL_REV;/.test(sw) &&
    !/["']\/scripts\/bf-gifts\.js["']|["']\/assets\/gifts/.test(code(sw)));
  check("S9. bf-gifts.js loads only with a Live screen (a script element made by bf-live.js, never a page's script tag); the gift files only when the picker opens or a gift plays",
    /s\.src = "\/scripts\/bf-gifts\.js";/.test(bfl) && !/bf-gifts\.js/.test(FILES[HOME] || "") && /var BASE = "\/assets\/gifts\/"/.test(bfg) && /giftsJs\(\)\.catch/.test(bfl));
  // the in-place rule: every translate in bf-gifts.js's keyframes is 12 px or less
  const trs = (bfg.match(/translate[XY]?\((-?[\d.]+)px(?:,\s*(-?[\d.]+)px)?\)/g) || []).map(s => s.match(/-?[\d.]+/g).map(Number)).reduce((a, b) => a.concat(b), []);
  const acts = ["breathe", "pulse", "lean", "lunge", "leap", "flap", "caw", "roar", "slowzoom"].every(a => has(bfg, ".bflg-act.a-" + a + "{animation:bflg-"));
  check("S10. IN PLACE: no keyframe moves a gift more than 12 px (scale, rotate, shake and brightness only), all nine actions are there, and the forming filter is the spec's (fractal noise 0.045, 3 octaves, slope 10, intercept -7.8 + 6.5p, 1.2 s)",
    trs.length > 0 && trs.every(v => Math.abs(v) <= 12) && acts && has(bfg, '<feTurbulence type="fractalNoise" baseFrequency="0.045" numOctaves="3"') && has(bfg, 'values="0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  1 0 0 0 0"') &&
    has(bfg, '<feFuncA type="linear" slope="10" intercept="-7.8"/>') && has(bfg, '(-7.8 + 6.5 * p)') && has(bfg, "FORM_MS = 1200") && has(bfg, 'color-interpolation-filters="sRGB"'), J({ maxPx: Math.max.apply(null, trs.map(Math.abs)), acts }));
  check("S11. the owner's card (Dec 12): left 12 px, bottom = the bar's 24 + 42 + 14 (same safe area), as wide as it needs but 12 px short of the Gifts button, 60 px; Buy solid #22D3EE, #070B18 text, no border, 40 px, 20 px each side, radius 12, 800 14px; the comments 12 px above it while pinned; the Gifts button 46 px above Share",
    has(bfl, '".bflv-prod:not(.is-host){right:auto;left:12px;bottom:calc(80px + env(safe-area-inset-bottom, 0px));width:max-content;max-width:calc(100% - 82px);height:60px;padding:0 10px;gap:10px}"') &&
    has(bfl, '".bflv-prod:not(.is-host) .bflv-buy{height:40px;min-height:0;padding:0 20px;border-radius:12px;border:0;background:#22D3EE;color:#070B18;font-size:14px;font-weight:800}"') &&
    has(bfl, '"#bflv.has-prod .bflv-cmts:not(.is-host){bottom:calc(152px + env(safe-area-inset-bottom, 0px))}"') &&
    has(bfl, ".bflv-gift{position:absolute;right:12px;bottom:calc(80px + env(safe-area-inset-bottom, 0px));width:46px;height:46px;border-radius:23px;") &&
    has(bfl, "background:rgba(0,0,0,.55);-webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);border:1.5px solid #22D3EE;box-shadow:0 0 14px rgba(34,211,238,.35);") &&
    /\.bflv-prod\{position:absolute;right:12px;bottom:calc\(78px \+ env\(safe-area-inset-bottom, 0px\)\);width:min\(216px,calc\(100% - 174px\)\)/.test(bfl) && has(bfl, '".bflv-prod.is-host{left:16px;right:16px;width:auto;height:80px;'));
  const emoji = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u;
  check("S12. no emoji and no font added (bf-gifts.js inherits the app's font); sending stays off: LIVE_GIFTS_ENABLED \"true\" answers payments_not_wired, never a charge",
    !emoji.test(bfg + lib) && !/\bInter\b|Space Grotesk|fonts\.googleapis|font-family:(?!inherit)/.test(bfg) && /return String\(\(env \|\| process\.env\)\.LIVE_GIFTS_ENABLED \|\| ""\) === "true";/.test(lib) && !/stripe|charge|payment_intent/i.test(code(lib)));
}

/* ══ D. the data ══ */
const L = T.libRequire("./lib/live");
const R = T.libRequire("./lib/liveRoom");
const G = T.libRequire("./lib/liveGifts");
function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), V1 = u(10), V2 = u(11), BLOCKER = u(12), BLOCKED = u(13), HIDER = u(14), S1 = u(501), S2 = u(502), S3 = u(503);
const T0 = "2026-12-12T12:00:00.000Z";
const ENV = { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };
function world(opts) {
  opts = opts || {};
  const people = [HOST, V1, V2, BLOCKER, BLOCKED, HIDER, TESTER];
  const streamRow = (id, state) => ({ id, host_id: HOST, title: "Bake", audience: "public", state, piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0, next_seq: 10, last_seq: null, ended_at: state === "live" ? null : T0, ended_by: null, peak_viewers: 0, pieces_deleted_at: null });
  const seed = {
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null })),
    profiles: [], follows: [], member_mutes: [{ muter_id: HIDER, muted_id: TESTER }], moderation_queue: [], content_reports: [], notifications: [],
    member_blocks: [{ blocker_id: BLOCKER, blocked_id: HOST }, { blocker_id: HOST, blocked_id: BLOCKED }],
    live_streams: [streamRow(S1, "live"), streamRow(S2, "ended")], live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: []
  };
  if (!opts.noTable) seed.live_gift_sends = [];
  const W = { clock: Date.parse(T0) };
  const db = memDb(seed, { now: () => new Date(W.clock).toISOString() });
  W.db = db;
  if (opts.noTable) { const from = db.client.from; db.client.from = t => { if (t === "live_gift_sends") { const b = from(t); b.single = () => Promise.resolve({ data: null, error: { code: "PGRST205", message: "Could not find the table 'public.live_gift_sends' in the schema cache" } }); return b; } return from(t); }; }
  db.client.rpc = async function (name) { if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null }; return { data: null, error: { code: "PGRST202", message: "no " + name } }; };
  W.hub = R.newHub({ timers: false });
  W.deps = { sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV, opts.env || {}), claims: () => null,
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false, membersPanel: () => ({ panel: true }),
    alerts: { raise: async () => ({ sent: true }) }, fetch: async () => ({ status: 204, ok: true }) };
  W.deps.room = R.hooks(W.deps, W.hub);
  W.rate = G.newRate();
  W.send = (who, live, body) => G.send(W.deps, W.hub, W.rate, who, live, body);
  W.tick = ms => { W.clock += ms; };
  return W;
}
function stream(W, who, id) {
  const c = { chunks: [], fns: [] };
  c.res = { writeHead(s) { c.status = s; }, write(t) { c.chunks.push(t); return true; }, end() { c.ended = true; }, on(ev, fn) { if (ev === "close") c.fns.push(fn); }, flushHeaders() {} };
  c.req = { on(ev, fn) { if (ev === "close") c.fns.push(fn); } };
  c.open = async () => { c.r = await R.openEvents(W.deps, W.hub, who, id, undefined, c.req, c.res); return c; };
  c.events = () => [].concat.apply([], c.chunks.join("").split("\n\n").filter(Boolean).map(b => { let ev = "message", d = null; b.split("\n").forEach(l => { if (l.indexOf("event: ") === 0) ev = l.slice(7); else if (l.indexOf("data: ") === 0) d = JSON.parse(l.slice(6)); }); return ev === "batch" ? d : ev === "message" && d && d.type ? [d] : []; }));
  c.gifts = () => c.events().filter(e => e.type === "gift");
  return c;
}
function ticks(W, sid, n) { const r = W.hub.rooms.get(sid); for (let i = 0; i < n; i++) { if (r) R.tick(W.deps, W.hub, r); W.tick(250); } }

async function dataChecks() {
  console.log("\n══ D. the data ══");
  const W = world();
  const cfgT = G.config(W.deps, TESTER), cfgM = G.config(W.deps, V1), cfgOn = G.config({ env: { LIVE_GIFTS_ENABLED: "true" } }, V1);
  check("D1. config: sending off for everyone (enabled false); tester true only for 53e6b330; LIVE_GIFTS_ENABLED \"true\" turns enabled on",
    J(cfgT.body) === J({ enabled: false, tester: true }) && J(cfgM.body) === J({ enabled: false, tester: false }) && cfgOn.body.enabled === true && G.TESTER_ID === TESTER, J([cfgT.body, cfgM.body, cfgOn.body]));
  const v1 = await stream(W, V1, S1).open(), hid = await stream(W, HIDER, S1).open(), hostS = await stream(W, HOST, S1).open();
  // a member: gifts_soon, nothing written, nothing on the live
  const m = await W.send(V1, S1, { gift_id: "lion" });
  check("D2. GIFTS OPEN SOON: any member but the tester gets 403 gifts_soon; no row, no gift on the live", m.status === 403 && m.body.code === "gifts_soon" && W.db.t.live_gift_sends.length === 0, J(m));
  // the tester: one test row with the catalog's price whatever the page says
  W.tick(2000);
  const t = await W.send(TESTER, S1, { gift_id: "lion", price_usd: 1, price: 0 });
  ticks(W, S1, 2);
  const row = W.db.t.live_gift_sends[0] || {};
  check("D3. the tester's send: 200, one row with status 'test' (never 'paid'), the catalog's price $25 (the page said 1), the sender, the host and the live",
    t.status === 200 && t.body.status === "test" && W.db.t.live_gift_sends.length === 1 && row.status === "test" && row.price_usd === 25 && row.gift_id === "lion" &&
    row.sender_id === TESTER && row.host_id === HOST && row.live_id === S1, J({ t, row }));
  const ev = v1.gifts()[0];
  check("D4. the gift goes to everyone in the live on the tips' path (the host and a viewer get one \"gift\" event: id, gift_id, name, price_usd from the catalog, test, at, user)",
    !!ev && v1.gifts().length === 1 && hostS.gifts().length === 1 && ev.data.id === row.id && ev.data.gift_id === "lion" && ev.data.name === "Lion" && ev.data.price_usd === 25 && ev.data.test === true &&
    typeof ev.data.at === "string" && ev.data.user && ev.data.user.id === TESTER && "username" in ev.data.user && "avatar_url" in ev.data.user, J(ev));
  check("D5. a viewer who hid the sender never gets the gift (as a tip)", hid.gifts().length === 0, J(hid.gifts()));
  const fast = await W.send(TESTER, S1, { gift_id: "coffee" });
  W.tick(G.RATE_MS + 10);
  const again = await W.send(TESTER, S1, { gift_id: "coffee" });
  check("D6. too fast: a second gift within 1.5 s is 429 too_fast and not written; after 1.5 s it goes", fast.status === 429 && fast.body.code === "too_fast" && again.status === 200 && W.db.t.live_gift_sends.length === 2, J([fast.status, again.status]));
  W.tick(2000);
  const self = await W.send(HOST, S1, { gift_id: "coffee" });
  check("D7. the host cannot gift their own live: 403 self_gift", self.status === 403 && self.body.code === "self_gift", J(self));
  const b1 = await W.send(BLOCKER, S1, { gift_id: "coffee" }), b2 = await W.send(BLOCKED, S1, { gift_id: "coffee" });
  check("D8. blocked either way is refused: 403 blocked (the viewer blocked the host, the host blocked the viewer)", b1.status === 403 && b1.body.code === "blocked" && b2.status === 403 && b2.body.code === "blocked", J([b1, b2]));
  const unk = await W.send(TESTER, S1, { gift_id: "diamond" }), nf = await W.send(TESTER, S3, { gift_id: "coffee" }), ended = await W.send(TESTER, S2, { gift_id: "coffee" }), bad = await W.send(TESTER, "nope", { gift_id: "coffee" });
  check("D9. an unknown gift 400 unknown_gift; a live that does not exist 404; an ended live 409 not_running", unk.status === 400 && unk.body.code === "unknown_gift" && nf.status === 404 && bad.status === 404 && ended.status === 409 && ended.body.code === "not_running", J([unk.status, nf.status, bad.status, ended.status]));
  const W2 = world({ env: { LIVE_GIFTS_ENABLED: "true" } });
  const on1 = await W2.send(V1, S1, { gift_id: "coffee" }); W2.tick(2000); const on2 = await W2.send(TESTER, S1, { gift_id: "coffee" });
  check("D10. switched on (LIVE_GIFTS_ENABLED \"true\") a send answers 501 payments_not_wired for everyone and writes nothing: no payment code yet", on1.status === 501 && on1.body.code === "payments_not_wired" && on2.status === 501 && W2.db.t.live_gift_sends.length === 0, J([on1, on2.status]));
  const W3 = world({ env: { LIVE_ENABLED: "false" } });
  const off = await W3.send(TESTER, S1, { gift_id: "coffee" });
  const W4 = world({ noTable: true });
  const miss = await W4.send(TESTER, S1, { gift_id: "coffee" });
  check("D11. Live switched off: 404; migration 220 not applied: 503 migration_220_not_applied", off.status === 404 && miss.status === 503 && miss.body.code === "migration_220_not_applied", J([off.status, miss]));
  const rows = W.db.t.live_gift_sends;
  check("D12. TEST ROWS ONLY FOR 53e6b330: every row written in D is the tester's, status 'test'", rows.length === 2 && rows.every(r => r.sender_id === TESTER && r.status === "test"), J(rows.map(r => [r.sender_id.slice(0, 8), r.status])));
}

/* ══ B. the page ══ */
const ME = "11111111-1111-4111-8111-111111111111", HOSTP = "22222222-2222-4222-8222-222222222222", LIVEID = "33333333-3333-4333-8333-333333333333";
const TOKEN = "x." + Buffer.from(J({ id: ME })).toString("base64").replace(/=+$/, "") + ".y", ME_USER = { id: ME, name: "Maya Clay", username: "maya", email: "maya@example.test" };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".mp3": "audio/mpeg", ".ico": "image/x-icon" };
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
const hostP = { id: HOSTP, name: "Luna Sweets", username: "luna.sweets", avatar_url: null };
const cmt = (n, name, text) => ({ id: n, type: "comment", data: { cid: "c" + n, user: { id: "u" + n, name }, text, kind: "comment", created_at: new Date().toISOString() } });
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) { try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; } }
  return { err: "no headless Chromium could start: " + last };
}
async function viewer(browser, w, o) {
  o = o || {};
  const Gs = { calls: [], files: [], opens: 0 };
  const hello = { you: ME, muted: false, can_tip: true, product: o.product || null, comments: [cmt(1, "luna.sweets", "this is fire"), cmt(2, "darnell", "lets gooo"), cmt(3, "Kai Morgan", "Hi from San Diego")] };
  const ctx = await browser.newContext({ viewport: { width: w, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, serviceWorkers: "block", reducedMotion: o.reduced ? "reduce" : "no-preference" });
  await ctx.addInitScript("localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");" +
    "(function(){var M=window.ManagedMediaSource||window.MediaSource;if(M&&M.isTypeSupported){M.isTypeSupported=function(){return true};}})();");
  await ctx.route("**/*", async r => {
    let url; try { url = new URL(r.request().url()); } catch (e) { return r.abort(); }
    const p = url.pathname, m = r.request().method(), json = (x, s) => r.fulfill({ status: s || 200, contentType: "application/json", body: J(x) });
    if (p.startsWith("/api/")) {
      Gs.calls.push(m + " " + p + (m === "POST" ? " " + (r.request().postData() || "") : ""));
      if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
      if (p === "/api/live/gifts/config") return json(o.cfg || { enabled: false, tester: false });
      if (p === "/api/live/" + LIVEID + "/gifts") return json({ sent: "x", status: "test", id: "g1" });
      if (p === "/api/live/" + LIVEID) return json({ id: LIVEID, state: "live", host: hostP, title: null, watching: 1200, mine: !!o.mine, following: true, audience: "public" });
      if (p === "/api/live/" + LIVEID + "/events") { Gs.opens++; return r.fulfill({ status: 200, contentType: "text/event-stream", body: "id: 3\nevent: hello\ndata: " + J(Gs.opens > 1 ? Object.assign({}, hello, { resumed: true }) : hello) + "\n\n" }); }
      if (p === "/api/live/" + LIVEID + "/comments") return json({ events: [], last: 3 });
      if (p === "/api/feed/following") return json({ posts: [], next_cursor: null });
      if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
      return json({});
    }
    if (url.hostname === "bizforceai.net") {
      if (p.indexOf("/assets/gifts/") === 0 || p === "/scripts/bf-gifts.js") Gs.files.push(p);
      const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html", body = serveText(rel);
      return body == null ? r.fulfill({ status: 404, body: "" }) : r.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return r.abort();
  });
  const page = await ctx.newPage(); const errors = [];
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/home.html", { waitUntil: "load", timeout: 30000 });
  await page.waitForFunction("window.BFLive && window.BFLive.watch", null, { timeout: 20000 });
  const before = Gs.files.slice();
  await page.evaluate(id => window.BFLive.watch(id), LIVEID);
  await page.waitForFunction("document.querySelector('#bflvCbar') && document.querySelectorAll('#bflvCmts .bflv-c').length >= 3", null, { timeout: 20000 });
  if (o.product) await page.waitForFunction("document.querySelector('#bflvProd:not([hidden])')", null, { timeout: 20000 });
  await page.waitForFunction("!!window.BFGifts", null, { timeout: 20000 });
  await page.waitForTimeout(400);
  return { ctx, page, errors, Gs, before };
}
const DECL = "(sel, prop) => { for (const sh of document.styleSheets) { let rs; try { rs = sh.cssRules; } catch (e) { continue; } for (const r of rs) if (r.selectorText === sel) return r.style.getPropertyValue(prop); } return null; }";
const BOX = "e => { if (!e || e.hidden) return null; const b = e.getBoundingClientRect(); if (!b.width) return null; return { l: b.left, t: b.top, r: b.right, b: b.bottom }; }";
async function layout(page) {
  return page.evaluate(([src, decl]) => {
    const box = eval("(" + src + ")"), q = s => document.querySelector(s);
    const o = { buy: box(q('#bflvProd [data-lv="buy"]')), card: box(q("#bflvProd")), gifts: box(q('[data-lv="gifts"]')), share: box(q('#bflvCbar [data-lv="share"]')), tip: box(q('#bflvCbar [data-lv="tip"]')),
      cbox: box(q("#bflvCbox")), list: box(q("#bflvCmts")), comments: Array.prototype.map.call(document.querySelectorAll("#bflvCmts .bflv-c"), box), vw: innerWidth, vh: innerHeight };
    const t = q("#bflvProd .bflv-pt b"); o.ell = t ? t.scrollWidth > t.clientWidth : null;
    const b = q('#bflvProd [data-lv="buy"]'); if (b) { const c = getComputedStyle(b); o.buyCss = [c.height, c.paddingLeft, c.paddingRight, c.borderRadius, c.backgroundColor, c.color, c.borderTopWidth, c.fontWeight, c.fontSize].join(" "); }
    const g = q('[data-lv="gifts"]'); if (g) { const c = getComputedStyle(g), d = eval("(" + decl + ")"); o.giftCss = [c.width, c.height, d(".bflv-gift", "border-top-width"), c.borderTopColor, c.backgroundColor].join(" "); }
    return o;
  }, [BOX, DECL]);
}
function clashes(m) {
  const items = [["Buy", m.buy], ["Gifts", m.gifts], ["Share", m.share], ["Tip BFC", m.tip], ["comment box", m.cbox], ["card", m.card]];
  (m.comments || []).forEach((c, i) => items.push(["comment " + (i + 1), c]));
  const bad = [];
  items.forEach(([n, a], i) => {
    if (!a) return;
    if (a.l < -0.5 || a.t < -0.5 || a.r > m.vw + 0.5 || a.b > m.vh + 0.5) bad.push(n + " off screen");
    items.slice(i + 1).forEach(([n2, c]) => { if (!c || (n + n2 === "Buycard")) return; if (a.l < c.r - 0.5 && c.l < a.r - 0.5 && a.t < c.b - 0.5 && c.t < a.b - 0.5) bad.push(n + " / " + n2); });
  });
  return bad;
}
const GIFT = (id, n, extra) => Object.assign({ id: "gift-" + id + "-" + n, gift_id: id, name: id, price_usd: 1, test: true, at: new Date().toISOString(), user: { id: "u9", username: "luna.sweets", name: "luna.sweets", avatar_url: null } }, extra || {});

async function inBrowser() {
  console.log("\n══ B. the page ══");
  const Lb = await browserLaunch();
  if (Lb.err) { check("B0. a headless Chromium starts", false, Lb.err); return; }
  const browser = Lb.browser;
  try {
    // B1-B3: the card with a short, a medium and a long name at 360, 390 and 430
    const NAMES = [["short", "Mug"], ["medium", "Handmade Mug"], ["long", "Sword Vitality X Premium Forged Steel Edition"]];
    const res = [], buyCss = [], giftCss = [];
    let none0 = null, back = [];
    for (const w of [360, 390, 430]) {
      const n0 = await viewer(browser, w);
      const m0 = await layout(n0.page); if (w === 390) none0 = m0;
      res.push([w, "none", clashes(m0)]); giftCss.push(m0.giftCss);
      await n0.ctx.close();
      for (const [k, title] of NAMES) {
        const v = await viewer(browser, w, { product: { id: "p-" + k, title, price_bfc: 24, photo: null, link: "/listing/x", seller: hostP, is_digital: false, listing_kind: "product", local_pickup: true } });
        const m = await layout(v.page);
        const bad = clashes(m);
        if (m.card && m.gifts && m.gifts.l - m.card.r < 11.5) bad.push("card within 12 px of Gifts");
        if (m.card && m.list && Math.abs(m.card.t - m.list.b - 12) > 0.6) bad.push("comments " + (m.card.t - m.list.b) + " px above the card");
        if (m.card && (Math.abs(m.card.l - 12) > 0.5 || Math.abs(m.card.b - (m.vh - 80)) > 0.5 || Math.abs(m.card.b - m.card.t - 60) > 0.5)) bad.push("card not left 12, bottom 80, 60 tall " + J(m.card));
        if (k === "long" && !m.ell) bad.push("long name without ...");
        if (k !== "long" && m.ell) bad.push(k + " name cut");
        res.push([w, k, bad]); buyCss.push(m.buyCss);
        const un = await v.page.evaluate(src => { window.BFLive.prodShow(null); return eval("(" + src + ")")(document.getElementById("bflvCmts")); }, BOX);
        back.push(J(un) === J(m0.list));
        await v.ctx.close();
      }
    }
    const badAll = res.filter(x => x[2].length);
    check("B1. THE CARD AT 360, 390 AND 430 with a short, a medium and a long name: left 12 px, bottom 80 px, 60 px tall, 12 px or more short of the Gifts button, the long name ends in \"...\"; Buy, Gifts, Share, Tip BFC, the comment box and every comment fully on screen and never overlapping",
      res.length === 12 && badAll.length === 0, J(badAll));
    check("B2. Buy is solid #22D3EE with #070B18 text, no border, 40 px tall, 20 px each side, radius 12, 800 14px (every size)",
      buyCss.length === 9 && buyCss.every(x => x === "40px 20px 20px 12px rgb(34, 211, 238) rgb(7, 11, 24) 0px 800 14px"), J(buyCss[0]));
    check("B3. the comments sit 12 px above the card while it is pinned and return exactly to where they were when it is unpinned", back.length === 9 && back.every(Boolean), J(back));
    check("B4. the Gifts button: 46 px, black glass, the 1.5 px cyan ring, its right edge with Share's, bottom 80 px, at every size",
      giftCss.every(x => x === "46px 46px 1.5px rgb(34, 211, 238) rgba(0, 0, 0, 0.55)") && !!none0 && Math.abs(none0.gifts.r - none0.share.r) < 0.5 && Math.abs(none0.gifts.b - (none0.vh - 80)) < 0.5, J({ giftCss: giftCss[0], g: none0 && none0.gifts, s: none0 && none0.share }));

    // B5: one's own live: no Gifts button
    const mine = await viewer(browser, 390, { mine: true });
    const mineBtn = await mine.page.evaluate(() => !!document.querySelector('[data-lv="gifts"]'));
    await mine.ctx.close();
    check("B5. the Gifts button is for viewers only: never on one's own live", mineBtn === false);

    // B6-B10: the picker, the note, a tester's send
    const v = await viewer(browser, 390);
    const lazy = v.before.length === 0 && v.Gs.files.length === 1 && v.Gs.files[0] === "/scripts/bf-gifts.js";
    check("B6. LAZY: no gift file before the Live screen opens; with it only bf-gifts.js, never a picture or a sound until the picker opens or a gift plays", lazy, J({ before: v.before, after: v.Gs.files }));
    await v.page.click('[data-lv="gifts"]');
    await v.page.waitForSelector("#bfcs-gifts .bflg-tile", { timeout: 15000 });
    const pk = await v.page.evaluate(() => {
      const s = document.getElementById("bfcs-gifts"), r = s.getBoundingClientRect(), tile = s.querySelector(".bflg-tile"), img = tile.querySelector("img"), chip = s.querySelector(".bflg-chip:not(.is-on)"), cs = getComputedStyle(chip);
      return { h: Math.round(r.height), hd: s.querySelector(".bflg-hd b").textContent + "|" + s.querySelector(".bflg-hd span").textContent, chips: Array.prototype.map.call(s.querySelectorAll(".bflg-chip"), x => x.textContent).join(","),
        on: s.querySelector(".bflg-chip.is-on").textContent, chipCss: [cs.height, cs.backgroundColor, cs.borderTopWidth, cs.borderTopColor].join(" "), tiles: s.querySelectorAll(".bflg-tile").length,
        cols: getComputedStyle(s.querySelector(".bflg-grid")).gridTemplateColumns.split(" ").length, gap: getComputedStyle(s.querySelector(".bflg-grid")).columnGap, tileH: Math.round(tile.getBoundingClientRect().height),
        img: [img.getBoundingClientRect().width, img.getAttribute("src")].join(" "), groups: Array.prototype.map.call(s.querySelectorAll(".bflg-gh"), x => x.textContent).join(","),
        name: getComputedStyle(tile.querySelector(".bflg-n")).fontWeight + " " + getComputedStyle(tile.querySelector(".bflg-n")).fontSize + " " + getComputedStyle(tile.querySelector(".bflg-n")).color,
        price: getComputedStyle(tile.querySelector(".bflg-p")).fontWeight + " " + getComputedStyle(tile.querySelector(".bflg-p")).fontSize + " " + getComputedStyle(tile.querySelector(".bflg-p")).color,
        list: getComputedStyle(s.querySelector(".bflg-list")).overflowY, fade: /gradient/.test(getComputedStyle(s.querySelector(".bflg-list")).webkitMaskImage || getComputedStyle(s.querySelector(".bflg-list")).maskImage),
        bal: /balance|BizCash|total/i.test(s.textContent) };
    });
    check("B7. THE PICKER (gift-picker.png): 440 px, \"Gifts\" \"to @luna.sweets\", chips All, $1 ... $25 (30 px, black glass, All chosen with the cyan border), 4 columns 6 px apart, 112 px tiles with the 256 icon at 64 px, the name 600 11.5px #E6EAF5, the price 800 11.5px #F2DC9A; All grouped $1 GIFTS ... $25 GIFTS, scrolling inside with the bottom fading; no balance or totals",
      pk.h === 440 && pk.hd === "Gifts|to @luna.sweets" && pk.chips === "All,$1,$5,$10,$15,$20,$25" && pk.on === "All" && pk.chipCss === "30px rgba(0, 0, 0, 0.45) 1px rgba(255, 255, 255, 0.16)" && pk.tiles === 36 && pk.cols === 4 && pk.gap === "6px" &&
      pk.tileH === 112 && pk.img === "64 /assets/gifts/icons/01_coffee_256.png" && pk.groups === "$1 GIFTS,$5 GIFTS,$10 GIFTS,$15 GIFTS,$20 GIFTS,$25 GIFTS" && pk.name === "600 11.5px rgb(230, 234, 245)" &&
      pk.price === "800 11.5px rgb(242, 220, 154)" && pk.list === "auto" && pk.fade && !pk.bal, J(pk));
    await v.page.click('[data-bflg-chip="25"]'); await v.page.click('[data-bflg-pick="lion"]'); await v.page.waitForTimeout(250);
    const sel = await v.page.evaluate(decl => { const d = eval("(" + decl + ")"), t = document.querySelector('.bflg-tile[data-bflg="lion"]'), c = getComputedStyle(t), s = t.querySelector(".bflg-send"), sc = getComputedStyle(s), img = t.querySelector("img");
      return { tiles: document.querySelectorAll("#bfcs-gifts .bflg-tile").length, border: d(".bflg-tile", "border-top-width") + " " + c.borderTopColor, glow: /inset/.test(c.boxShadow), img: img.getBoundingClientRect().width, name: getComputedStyle(t.querySelector(".bflg-n")).visibility, price: getComputedStyle(t.querySelector(".bflg-p")).visibility,
        send: [sc.display, Math.round(s.getBoundingClientRect().width), Math.round(s.getBoundingClientRect().height), sc.backgroundColor, d(".bflg-send", "border-top-width"), sc.borderTopColor, sc.fontWeight, sc.fontSize, s.textContent].join(" ") }; }, DECL);
    check("B8. a chosen tile ($25 chip, Lion): the 1.5 px cyan border and inner glow, the icon at 68 px, Send (70 x 28, black glass, 1.5 px cyan, 800 12.5px) in place of the name, no price",
      sel.tiles === 6 && sel.border === "1.5px rgb(34, 211, 238)" && sel.glow && sel.img === 68 && sel.name === "hidden" && sel.price === "hidden" && sel.send === "block 70 28 rgba(0, 0, 0, 0.55) 1.5px rgb(34, 211, 238) 800 12.5px Send", J(sel));
    await v.page.click('[data-bflg-send="lion"]'); await v.page.waitForTimeout(300);
    const n1 = await v.page.evaluate(() => Array.prototype.map.call(document.querySelectorAll(".bflg-note"), x => x.textContent));
    await v.page.waitForTimeout(2500);
    const n2 = await v.page.evaluate(() => document.querySelectorAll(".bflg-note").length);
    check("B9. SENDING OFF: Send shows the black glass note \"Gifts open soon\" and the note is REMOVED from the page after 2.5 s; nothing is posted", J(n1) === J(["Gifts open soon"]) && n2 === 0 && !v.Gs.calls.some(c => /^POST .*\/gifts/.test(c)), J({ n1, n2, calls: v.Gs.calls.filter(c => /gifts/.test(c)) }));
    const files0 = v.Gs.files.slice();
    await v.page.keyboard.press("Escape"); await v.page.waitForTimeout(400);
    await v.ctx.close();
    const t = await viewer(browser, 390, { cfg: { enabled: false, tester: true } });
    await t.page.click('[data-lv="gifts"]'); await t.page.waitForSelector("#bfcs-gifts .bflg-tile", { timeout: 15000 }); await t.page.waitForTimeout(300);
    await t.page.click('[data-bflg-pick="tea"]'); await t.page.click('[data-bflg-send="tea"]'); await t.page.waitForTimeout(500);
    const posts = t.Gs.calls.filter(c => /^POST .*\/gifts/.test(c)), closed = await t.page.evaluate(() => !document.getElementById("bfcs-gifts"));
    check("B10. the tester's Send posts the gift's id only (never a price) to POST /api/live/:id/gifts and the sheet closes; the picker loaded the icons only (no picture, no sound)",
      J(posts) === J(["POST /api/live/" + LIVEID + "/gifts {\"gift_id\":\"tea\"}"]) && closed && files0.some(f => /icons\/.*_256\.png$/.test(f)) && !files0.some(f => /\/images\/|\/sounds\//.test(f)), J({ posts, closed, files: files0.filter(f => !/_256/.test(f)) }));
    await t.ctx.close();

    // B11-B17: playback
    const p = await viewer(browser, 390);
    // a first tap on the Live screen (above "Tap for sound", which stays muted) starts the page's audio; the live is still muted
    await p.page.touchscreen.tap(200, 250); await p.page.waitForTimeout(200);
    await p.page.evaluate(([d]) => window.BFLive.cmOn("gift", d, 50, false), [GIFT("coffee", 1, { name: "Coffee", price_usd: 1 })]);
    await p.page.waitForSelector(".bflg-one", { state: "attached", timeout: 10000 });
    const samples = [];
    const t0 = Date.now();
    for (const at of [300, 1500, 2500, 4300, 4800]) {
      const w8 = t0 + at - Date.now(); if (w8 > 0) await p.page.waitForTimeout(w8);
      samples.push(await p.page.evaluate(() => { const one = document.querySelector(".bflg-one"), f = one && one.querySelector("feFuncA"), pc = one && one.querySelector(".bflg-piece"), b = pc && pc.getBoundingClientRect();
        return { on: !!one, i: f ? Number(f.getAttribute("intercept")) : null, c: b ? [b.left + b.width / 2, b.top + b.height / 2] : null, pins: document.querySelectorAll(".bflg-pin").length, img: one && one.querySelector(".bflg-img") ? one.querySelector(".bflg-img").style.filter : null }; }));
    }
    await p.page.waitForTimeout(800);
    const after = await p.page.evaluate(() => ({ one: !!document.querySelector(".bflg-one"), pins: document.querySelectorAll(".bflg-pin").length, wrap: !!document.querySelector(".bflg-pins"), stage: !!document.querySelector(".bflg-stage"),
      gold: Array.prototype.map.call(document.querySelectorAll("#bflvCmts .bflv-c.is-gold"), x => x.textContent.replace(/\s+/g, " ")) }));
    const i = samples.map(s => s.i);
    const centres = samples.filter(s => s.c).map(s => s.c);
    const moved = centres.length ? Math.max.apply(null, centres.map(c => Math.hypot(c[0] - centres[0][0], c[1] - centres[0][1]))) : 99;
    check("B11. FORMING IN PLACE: the filter's intercept climbs from -7.8 to -1.3 over the first 1.2 s, holds, and falls back over the last 1.2 s; the picture carries the filter",
      samples[0].on && i[0] > -7.8 && i[0] < -4 && Math.abs(i[1] + 1.3) < 0.01 && Math.abs(i[2] + 1.3) < 0.01 && i[3] < -2 && i[4] < i[3] && /url\("?#bflgf/.test(samples[0].img || ""), J(i));
    check("B12. IN PLACE: the gift's centre moves no more than 12 px while it plays", centres.length >= 4 && moved <= 12, J({ moved }));
    check("B13. the pin shows while the gift plays and the effect and the pin are REMOVED from the page when it ends; the gold line \"luna.sweets sent Coffee\" in the comments",
      samples.every(s => s.pins === 1) && !after.one && after.pins === 0 && !after.wrap && !after.stage && J(after.gold) === J(["luna.sweets sent Coffee"]), J(after));
    // several gifts: pins at once, effects one after another; a gift twice plays once; a backlog gift never plays
    await p.page.evaluate(([a, b, c, d]) => { window.BFLive.cmOn("gift", a, 60, false); window.BFLive.cmOn("gift", b, 61, false); window.BFLive.cmOn("gift", c, 62, false); window.BFLive.cmOn("gift", d, 63, true); },
      [GIFT("tea", 2, { name: "Tea", price_usd: 1 }), GIFT("rain", 3, { name: "Rain", price_usd: 5 }), GIFT("tea", 2, { name: "Tea", price_usd: 1 }), GIFT("beer", 4, { name: "Beer", price_usd: 1 })]);
    await p.page.waitForTimeout(700);
    const many = await p.page.evaluate(() => ({ pins: Array.prototype.map.call(document.querySelectorAll(".bflg-pin"), x => x.textContent), ones: Array.prototype.map.call(document.querySelectorAll(".bflg-one"), x => x.getAttribute("data-gift")),
      gold: Array.prototype.map.call(document.querySelectorAll("#bflvCmts .bflv-c.is-gold"), x => x.textContent.replace(/\s+/g, " ")), big: Array.prototype.map.call(document.querySelectorAll(".bflg-pin"), x => getComputedStyle(x).borderTopWidth) }));
    check("B14. SEVERAL GIFTS: both pins at once (a $5 pin with the 1 px border), one big effect at a time in the order they came; a gift that arrives twice plays once; a gift from the backlog never plays",
      many.pins.length === 2 && /Tea/.test(many.pins[0]) && /Rain/.test(many.pins[1]) && J(many.ones) === J(["tea"]) && many.gold.length === 3 && !many.gold.some(x => /Beer/.test(x)) && many.big.every(x => x === "1px"), J(many));
    await p.page.waitForFunction("document.querySelector('.bflg-one') && document.querySelector('.bflg-one').getAttribute('data-gift') === 'rain'", null, { timeout: 9000 });
    const rain = await p.page.evaluate(() => { const cv = document.querySelector(".bflg-one canvas.bflg-cv"); return { cv: !!cv, blend: cv && getComputedStyle(cv).mixBlendMode, mask: cv && /radial/.test(getComputedStyle(cv).webkitMaskImage || getComputedStyle(cv).maskImage) }; });
    check("B15. the weather gifts draw on a canvas over the screen with a soft radial mask in screen blend (Rain, after Tea ended)", rain.cv && rain.blend === "screen" && rain.mask, J(rain));
    // the sound: refused while the live is muted, played once with the sound on (after a tap)
    await p.page.waitForFunction("!document.querySelector('.bflg-one')", null, { timeout: 9000 });
    const s0 = await p.page.evaluate(() => { const G = window.BFGifts.state(); return { refused: G.refused.map(x => x.why), sounds: G.sounds.length, ac: window.BFLive.giftAudio() && window.BFLive.giftAudio().state }; });
    await p.page.evaluate(([d]) => { window.BFLive.state().video.muted = false; window.BFLive.cmOn("gift", d, 70, false); }, [GIFT("lion", 5, { name: "Lion", price_usd: 25 })]);
    await p.page.waitForTimeout(600);
    const s1 = await p.page.evaluate(() => { const G = window.BFGifts.state(); return { sounds: G.sounds.map(x => x.sound + ":" + x.gift), refused: G.refused.length, shake: !!document.querySelector(".bflg-shake") }; });
    check("B16. THE SOUND: never while the live is muted (refused \"muted\"), once with the sound on as the gift starts forming (Lion: price25_legend.mp3)",
      s0.sounds === 0 && s0.refused.length >= 3 && s0.refused.slice(-1)[0] === "muted" && s0.ac === "running" && J(s1.sounds) === J(["sounds/price25_legend.mp3:lion"]) && s1.refused === s0.refused.length, J({ s0, s1 }));
    const files1 = p.Gs.files.slice();
    check("B17. a gift loads its picture and its sound only when it plays (the coffee, tea and lion pictures; the $25 sound)", files1.indexOf("/assets/gifts/images/01_coffee.png") !== -1 && files1.indexOf("/assets/gifts/sounds/price25_legend.mp3") !== -1 &&
      files1.indexOf("/assets/gifts/images/01_beer.png") === -1, J(files1.filter(f => !/icons/.test(f))));
    await p.page.waitForTimeout(1500);
    const roar = await p.page.evaluate(() => ({ calm: window.BFGifts.state().played.slice(-1)[0].reduced }));
    const pErr = p.errors.slice();
    await p.ctx.close();
    // reduced motion: forming stays, the shake goes
    const rm = await viewer(browser, 390, { reduced: true });
    await rm.page.evaluate(() => { window.__shakes = 0; const add = DOMTokenList.prototype.add; DOMTokenList.prototype.add = function () { if (Array.prototype.indexOf.call(arguments, "bflg-shake") !== -1) window.__shakes++; return add.apply(this, arguments); }; });
    await rm.page.evaluate(([d]) => window.BFLive.cmOn("gift", d, 80, false), [GIFT("lion", 6, { name: "Lion", price_usd: 25 })]);
    await rm.page.waitForTimeout(600);
    const r1 = await rm.page.evaluate(() => { const f = document.querySelector(".bflg-one feFuncA"); return Number(f && f.getAttribute("intercept")); });
    await rm.page.waitForTimeout(2200);
    const r2 = await rm.page.evaluate(() => ({ i: Number(document.querySelector(".bflg-one feFuncA").getAttribute("intercept")), shakes: window.__shakes, calm: window.BFGifts.state().played.slice(-1)[0].reduced }));
    const rmErr = rm.errors.slice();
    await rm.ctx.close();
    // the same lion without reduced motion shakes once
    const sh = await viewer(browser, 390);
    await sh.page.evaluate(() => { window.__shakes = 0; const add = DOMTokenList.prototype.add; DOMTokenList.prototype.add = function () { if (Array.prototype.indexOf.call(arguments, "bflg-shake") !== -1) window.__shakes++; return add.apply(this, arguments); }; });
    await sh.page.evaluate(([d]) => window.BFLive.cmOn("gift", d, 81, false), [GIFT("lion", 7, { name: "Lion", price_usd: 25 })]);
    await sh.page.waitForTimeout(2800);
    const shakes = await sh.page.evaluate(() => window.__shakes);
    const shErr = sh.errors.slice();
    await sh.ctx.close();
    check("B18. REDUCED MOTION: the gift still forms (the filter climbs to -1.3) and there is no shake; without it the roar shakes the screen once",
      r1 > -7.8 && r1 < -1.3 && Math.abs(r2.i + 1.3) < 0.01 && r2.shakes === 0 && r2.calm === true && shakes >= 1 && roar.calm === false, J({ r1, r2, shakes }));
    check("B19. no page errors (the viewer, the picker, playback)", v.errors.length === 0 && t.errors.length === 0 && pErr.length === 0 && rmErr.length === 0 && shErr.length === 0 && mine.errors.length === 0,
      J(v.errors.concat(t.errors, pErr, rmErr, shErr, mine.errors)));
  } finally { await browser.close(); }
}

(async function () {
  statics();
  await dataChecks();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
