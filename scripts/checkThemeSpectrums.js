/* scripts/checkThemeSpectrums.js — Block 4d: three-colour spectrums, the ten
   designed presets, every gradient on the app's pages following the theme,
   corner opacity and size, the photo editor, and the four motion styles.

   ══ What it proves ══════════════════════════════════════════════════════════
     S  THE DEFAULT IS TODAY'S, BYTE FOR BYTE. Every frontend file changed since
        frontend ${BEFORE} reads, with every Block 4d token resolved to its own
        fallback (scripts/_unthemed.js), exactly as it did then; the files
        edited by hand are named, each with its own proof. With no theme the
        engine sets no new token, and its tokens and readability for today's
        look are the old engine's, key for key.
     N  NOTHING LEFT IN THE OLD PALETTE. A scan of every frontend .html, .css
        and .js finds no #22d3ee, #a855f7, #06b6d4, #8b5cf6, #00e5ff, #7b2ff7
        (or their rgb()/rgba() channels) that is not a token's fallback, a
        guarded BFTheme.color() fallback, or on the named allow-list: the
        engine's own defaults, the backdrop's token values, public pages, a
        digital card's own look and a profile's own accent (both the member's
        data, shown as theirs).
     P  TEN DESIGNED PRESETS, plus Original: each complete (every preset key,
        each a valid value the server accepts unchanged), readable on noir as
        it is (no shade, no element corrected), and smooth: no two adjacent
        stops of any of its spectrums more than ${SMOOTH} apart in OKLab (the
        original two-stop blend is 0.358).
     M  THE MIDDLE TONE, recomputed from its documented words (OKLCH: mean
        lightness, mean chroma lifted 15%, hue at the midpoint of the shorter
        arc, a near-grey end giving no hue, brought into sRGB by lowering
        chroma), on the server and in the page alike; and a middle stop on the
        line (the ends' sRGB midpoint, within 2) draws nothing new.
     V  THE VALIDATOR'S NEW FIELDS: each number clamped to its range, each
        enum and colour refused when wrong, naming the key.
     O  CORNER OPACITY AND SIZE: opacity 0 draws nothing at the glow's centre,
        100 draws the colour itself; size moves where the glow fades out; the
        studio's sliders run 0–100% and 10–100%.
     F  THE PHOTO EDITOR: fill, fit and custom zoom, the focal point, blur (the
        layer grown so no soft rim shows) and feathered edges, as pure CSS from
        validated numbers, clamped; and readability still holds with them.
     A  MOTION: the four styles animate transform and opacity only, on the
        glow layer alone, at a pace and amplitude that is clearly visible at
        the default; paused while the tab is hidden; off under reduced motion
        (in the CSS and in the tokens).
     E  BFTheme.setLiveEnergy(0..1) exists, is clamped, and feeds the motion.
     L  OLD THEMES LOAD IDENTICALLY: a theme saved before Block 4d gives the
        same tokens from the new engine as from the old one, as saved and
        after the server's validator.

   MUTATE=<name> edits the files IN MEMORY; MUTATE=all runs each in its own
   process. BIZFORCE_FRONTEND_DIR overrides the frontend location. No network,
   no database. */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { execFileSync } = require("child_process");
const s = require("./_shared");
const { unthemed } = require("./_unthemed");

const REPO = path.join(__dirname, "..");
const FRONTEND = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const BEFORE = "5dcfa3c";   // the frontend before Block 4d
const AFTER = "74f1d37";    // the frontend commit that landed Block 4d
const SMOOTH = 0.36;
const MUTATE = process.env.MUTATE || "";
const THEME = "scripts/bf-theme.js", STUDIO = "scripts/bf-theme-studio.js", SETTINGS = "settings.html", LIB = "lib/themes.js";
const PROFILE_JS = "scripts/agent-profile.js";
const UID = "aaaaaaaa-0000-4000-8000-000000000001";   // a member, for photo paths in their own folder

/* Each mutation: [file, from, to]. Every one must make a check fail. */
const MUTATIONS = {
  // a heading left on a hard-coded gradient
  "heading-hard-coded": [["bizdoc.html",
    ".modal-title{font-size:1.15rem;font-weight:800;background:linear-gradient(135deg,var(--bf-accent-a3, #00e5ff)var(--bf-accent-mid, ),var(--bf-accent-b, #a855f7))",
    ".modal-title{font-size:1.15rem;font-weight:800;background:linear-gradient(135deg,#00e5ff,#a855f7)"]],
  // a preset missing an element
  "preset-missing-element": [[THEME, "glow_mid_alpha: 0.05, mid_auto: false, match_all: false, btn_a: \"#986805\", btn_mid: \"#e0103a\", ",
    "glow_mid_alpha: 0.05, mid_auto: false, match_all: false, btn_a: \"#986805\", "]],
  // the corner opacity not applied
  "opacity-not-applied": [[THEME, "\"--bf-glow-a-alpha\": String(t.glow_a_alpha),", "\"--bf-glow-a-alpha\": String(DEFAULT_THEME.glow_a_alpha),"]],
  // the photo's focal point ignored
  "photo-position-ignored": [[THEME, String.raw`"    var(--bf-bg-image) var(--bf-bg-pos, center) / var(--bf-bg-size, cover) no-repeat,\n" +`,
    String.raw`"    var(--bf-bg-image) center / var(--bf-bg-size, cover) no-repeat,\n" +`]],
  // the feathered edge missing
  "feather-missing": [[THEME, String.raw`"    var(--bf-bg-feather, linear-gradient(transparent, transparent)),\n" +` + "\n", ""]],
  // motion left running under reduced motion
  "motion-under-reduced": [[THEME, String.raw`"  :root[data-bf-alive=\"1\"][data-bf-motion] body::before { inset: 0; animation: none; will-change: auto; }\n" +` + "\n", ""]],
  // motion animating a layout property
  // NAMED (Dec 16 2026, LDV): the LDV exemption covers only rules scoped to the desktop: the same rule unscoped is a leftover
  "ldv-rule-unscoped": [["scripts/bf-live.js", "    \"#bflv.bflv-dk .bfdk-lpic i{position:absolute;", "    \".bfdk-lpic i{position:absolute;"]],
  "motion-layout-property": [[THEME, String.raw`"  50%  { transform: rotate(0deg) scale(`, String.raw`"  50%  { width: 110%; transform: rotate(0deg) scale(`]]
};
if (MUTATE === "all") s.runAllMutations(__filename, Object.keys(MUTATIONS));

const lf = t => t.replace(/\r\n/g, "\n");
function walk(dir, out) {
  for (const n of fs.readdirSync(dir)) {
    if (n === "node_modules" || n.startsWith(".")) continue;
    const p = path.join(dir, n), st = fs.statSync(p);
    if (st.isDirectory()) walk(p, out); else if (/\.(html|js|css)$/.test(n)) out.push(path.relative(FRONTEND, p).replace(/\\/g, "/"));
  }
  return out;
}
if (!fs.existsSync(path.join(FRONTEND, THEME))) { console.log("    FAIL  frontend not found at " + FRONTEND + " (set BIZFORCE_FRONTEND_DIR)"); process.exit(1); }
const FILES = {};
walk(FRONTEND, []).forEach(f => { FILES[f] = lf(fs.readFileSync(path.join(FRONTEND, f), "utf8")); });
FILES[LIB] = lf(fs.readFileSync(path.join(REPO, LIB), "utf8"));
function gitShow(commit, f) {
  try { return lf(execFileSync("git", ["-C", FRONTEND, "show", commit + ":" + f], { encoding: "utf8", maxBuffer: 64 << 20, stdio: ["ignore", "pipe", "ignore"] })); }
  catch (e) { return null; }
}

if (MUTATE) {
  const edits = MUTATIONS[MUTATE];
  if (!edits) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }
  for (const [file, from, to] of edits) FILES[file] = s.replaceOnce(FILES[file], from, to, MUTATE + " in " + file);
  console.log("\n!! MUTATION: " + MUTATE);
}

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + String(detail).slice(0, 400) + "]" : "")); }
}

/* bf-theme.js in a small window: its document root's style and attributes are
   plain records, so what the engine sets is read back exactly. */
function loadEngine(src, opts) {
  opts = opts || {};
  const props = {}, attrs = {}, listeners = {};
  const root = {
    style: { setProperty(k, v) { props[k] = String(v); }, removeProperty(k) { delete props[k]; }, getPropertyValue(k) { return props[k] || ""; } },
    getAttribute(k) { return k in attrs ? attrs[k] : null; }, setAttribute(k, v) { attrs[k] = String(v); }, removeAttribute(k) { delete attrs[k]; }
  };
  const doc = {
    documentElement: root, readyState: "complete", hidden: !!opts.hidden,
    getElementById() { return null; }, createElement() { return {}; }, head: { insertBefore() {}, appendChild() {}, firstChild: null },
    addEventListener(n, f) { (listeners[n] = listeners[n] || []).push(f); }
  };
  const store = {};
  const win = {
    document: doc, location: { pathname: opts.path || "/crm.html", search: "", href: "https://bizforceai.net" + (opts.path || "/crm.html") },
    localStorage: { getItem(k) { return k in store ? store[k] : null; }, setItem(k, v) { store[k] = String(v); }, removeItem(k) { delete store[k]; } },
    matchMedia: q => ({ matches: !!opts.reduce && /prefers-reduced-motion: reduce/.test(q), addEventListener() {} }),
    getComputedStyle: () => ({ getPropertyValue: k => props[k] || "" }),
    atob: x => Buffer.from(x, "base64").toString("binary"), URL, URLSearchParams
  };
  win.window = win;
  const ctx = vm.createContext(Object.assign(win, { Object, Math, JSON, String, Number, Array, Promise, isFinite, Date, RegExp, Error, parseInt, parseFloat }));
  vm.runInContext(src, ctx);
  return { BT: win.BFTheme, props, attrs, listeners, doc, win };
}
let ENG, LIBX;
try { ENG = loadEngine(FILES[THEME]); } catch (e) { console.log("    FAIL  bf-theme.js did not run: " + e.message); process.exit(1); }
try {
  const Module = require("module"), file = path.join(REPO, LIB), m = new Module(file, module);
  m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file)); m._compile(FILES[LIB], file); LIBX = m.exports;
} catch (e) { console.log("    FAIL  lib/themes.js did not load: " + e.message); process.exit(1); }
const BT = ENG.BT, D = BT.DEFAULT_THEME;
const full = t => Object.assign({}, D, t);

/* ── OKLab, from Björn Ottosson's matrices, independent of both engines ─── */
const lin = c => { c /= 255; return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4); };
const unlin = c => 255 * (c <= 0.0031308 ? 12.92 * c : 1.055 * Math.pow(c, 1 / 2.4) - 0.055);
const rgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
function oklab(h) {
  const [r, g, b] = rgb(h).map(lin);
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const q = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  return [0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * q, 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * q, 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * q];
}
function oklch(h) { const [L, a, b] = oklab(h); return [L, Math.hypot(a, b), (Math.atan2(b, a) * 180 / Math.PI + 360) % 360]; }
function srgbOfOklch(L, C, H) {
  const a = C * Math.cos(H * Math.PI / 180), b = C * Math.sin(H * Math.PI / 180);
  const l = Math.pow(L + 0.3963377774 * a + 0.2158037573 * b, 3), m = Math.pow(L - 0.1055613458 * a - 0.0638541728 * b, 3), q = Math.pow(L - 0.0894841775 * a - 1.2914855480 * b, 3);
  return [4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * q, -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * q, -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * q];
}
const inGamut = c => c.every(x => x >= -1e-4 && x <= 1 + 1e-4);
const dist = (x, y) => { const p = oklab(x), q = oklab(y); return Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2]); };
const hueGap = (x, y) => Math.abs(((y - x + 540) % 360) - 180);
/* The documented middle tone, from its own words: what it should be before rounding. */
function documentedMid(A, B) {
  const p = oklch(A), q = oklch(B);
  const L = (p[0] + q[0]) / 2;
  let C = (p[1] + q[1]) / 2, H;
  if (p[1] < 0.02 && q[1] < 0.02) H = p[2];
  else { C *= 1.15; H = p[1] < 0.02 ? q[2] : q[1] < 0.02 ? p[2] : (p[2] + (((q[2] - p[2] + 540) % 360) - 180) / 2 + 360) % 360; }
  return { L, C, H, grey: p[1] < 0.02 && q[1] < 0.02 };
}

/* ── S. the default is today's ────────────────────────────────────────── */
console.log("\n══ S. with no theme, every page is what it was at " + BEFORE + ", byte for byte ══");
/* The files Block 4d edited by hand, each with its own proof below or in checkThemes.js. */
const HAND = {
  [THEME]: "the engine: its tokens and readability for today's look are the old engine's (S3)",
  [STUDIO]: "the studio: section C of checkThemes.js runs it",
  [SETTINGS]: "the studio's page: checkThemes.js C and H3 pin its look, its preview and every theme line",
  "scripts/termaximus-guide.js": "two settings tips rewritten: checkThemes.js H3 pins its CSS, checkGuideStandard its tips",
  [PROFILE_JS]: "a chart colour left as var() by the browser is resolved (S2)"
};
/* NAMED BEFORE → AFTER (Oct 30 2026, the BizForce music player). BEFORE: S1 diffed the WORKING TREE against
   ${BEFORE}, so every later frontend edit (the music player's dashboard section, the rebuilt Terms) read as a
   Block 4d conversion gone wrong. AFTER: it proves Block 4d's own commit, ${BEFORE}..${AFTER}: the files that
   commit changed, as that commit left them. Later edits are proved by their own checks; the palette scan (N)
   still reads the working tree. */
let diffFiles = [];
try { diffFiles = execFileSync("git", ["-C", FRONTEND, "diff", "--name-only", BEFORE, AFTER], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("\n").filter(Boolean); }
catch (e) { diffFiles = null; }
const proofWrong = [];
let proved = 0;
(diffFiles || []).forEach(f => {
  if (HAND[f] || !(f in FILES)) return;
  const was = gitShow(BEFORE, f);
  if (was === null) { proofWrong.push(f + ": new since " + BEFORE); return; }
  proved++;
  const at4d = gitShow(AFTER, f);
  if (at4d === null) { proofWrong.push(f + ": missing at " + AFTER); return; }
  const now = unthemed(at4d);
  if (now !== was) {
    const a = now.split("\n"), b = was.split("\n"); let i = 0; while (i < a.length && a[i] === b[i]) i++;
    proofWrong.push(f + " line " + (i + 1) + ": " + JSON.stringify((a[i] || "").slice(0, 120)) + " was " + JSON.stringify((b[i] || "").slice(0, 120)));
  }
});
check("S1. every one of the " + proved + " files Phase C converted reads, each token at its fallback, exactly as it did at " + BEFORE + " (as " + AFTER + " left it)",
  diffFiles !== null && proved >= 60 && proofWrong.length === 0, proofWrong.slice(0, 4).join(" || "));
check("S1. the files edited by hand are only the named five, each proved on its own: " + Object.keys(HAND).join(", "),
  diffFiles !== null && diffFiles.filter(f => HAND[f]).length === Object.keys(HAND).length);
const oldProfile = gitShow(BEFORE, PROFILE_JS) || "";
const NEW_V = /    var v = function \(name, fallback\) \{\n[\s\S]*?\n    \};\n/;
const OLD_V = "    var v = function (name, fallback) { var x = cs ? String(cs.getPropertyValue(name) || \"\").trim() : \"\"; return x || fallback; };\n";
/* NAMED BEFORE → AFTER (B2, Nov 1 2026). BEFORE the file was compared as it stands. AFTER B2 added "Why?" to the agent
   page in four places: the schedule card's button, a link beside each queued proposal and each run, and the
   whyLinkHtml/loadWhy section before the boot line (checkGates P11 pins them). Each is cut out, exactly once, before
   the comparison, so the proof of Block 4d's one hand edit is unchanged. A missing or doubled addition fails S2. */
function withoutB2(text) {
  let t = text, ok = true;
  const cut = (from, to) => { const a = t.indexOf(from); const b = a < 0 ? -1 : t.indexOf(to, a); if (a < 0 || b < 0 || t.indexOf(from, a + 1) !== -1) { ok = false; return; } t = t.slice(0, a) + t.slice(b + to.length); };
  cut("      /* A run that did not go ahead: \"Why?\" opens", "        lastEl.appendChild(why);\n      }\n");
  cut("            (d.proposal_id ? whyLinkHtml(\"proposal:\" + d.proposal_id) : '') +\n", "\n");
  cut("          (t.id ? whyLinkHtml(\"ai_task:\" + t.id) : '') +\n", "\n");
  cut("  /* ── \"Why?\" (scripts/bf-why.js)", "  document.addEventListener(\"DOMContentLoaded\", loadWhy);\n\n");
  return ok ? t : null;
}
/* NAMED BEFORE → AFTER (B5, Nov 1 2026). BEFORE the file was compared with B2's additions cut. AFTER the schedule card
   also names a pause by a trigger: SCHED_WORDS gains pausedTrigger, and renderScheduleState picks it when paused_reason
   is "trigger" (checkTriggers U9 pins both). Each is put back to its old text, exactly once, before the comparison. */
function withoutB5(text) {
  if (text === null) return null;
  let t = text, ok = true;
  const back = (now, was) => { const a = t.indexOf(now); if (a < 0 || t.indexOf(now, a + 1) !== -1) { ok = false; return; } t = t.slice(0, a) + was + t.slice(a + now.length); };
  back("    lapsed:         \"Paused while your subscription is inactive. Resumes automatically when it's active again.\",\n    pausedTrigger:  \"Paused by one of your triggers. It will not run until you press Resume.\"\n",
    "    lapsed:         \"Paused while your subscription is inactive. Resumes automatically when it's active again.\"\n");
  back("        : row.paused_reason === \"trigger\" ? SCHED_WORDS.pausedTrigger : SCHED_WORDS.pausedOwner);\n", "        : SCHED_WORDS.pausedOwner);\n");
  return ok ? t : null;
}
/* NAMED BEFORE → AFTER (B8/B9, Nov 1 2026). BEFORE the file was compared with B2's additions cut and B5's put back.
   AFTER the learning panel also offers the weekly review's lessons, in four additions: the #apLearnLessons slot, its
   render call in renderLearning, the lessonsHtml section before loadLearning, and the "Add it" click branch
   (checkPlanCycles U16 to U19 pin them). Each is cut out, exactly once, before the comparison. */
function withoutB8(text) {
  if (text === null) return null;
  let t = text, ok = true;
  const cut = (piece) => { const a = t.indexOf(piece); if (a < 0 || t.indexOf(piece, a + 1) !== -1) { ok = false; return; } t = t.slice(0, a) + t.slice(a + piece.length); };
  cut("        '<div id=\"apLearnLessons\"></div>' +\n");
  cut("    var lessonBox = document.getElementById(\"apLearnLessons\");\n    if (lessonBox) lessonBox.innerHTML = lessonsHtml(data.lessons, data.lessons_from);\n\n");
  const a = t.indexOf("  /* LESSONS, offered and never saved by being shown."), b = a < 0 ? -1 : t.indexOf("  function loadLearning() {\n", a);
  if (a < 0 || b < 0) ok = false; else t = t.slice(0, a) + t.slice(b);
  cut("      } else if (t.getAttribute(\"data-accept-lesson\")) {\n        addPref(t.getAttribute(\"data-accept-lesson\"), \"lesson\");\n");
  return ok ? t : null;
}
/* NAMED BEFORE → AFTER (store connections, Nov 3 2026). BEFORE the file was compared with B2's, B5's and B8/B9's changes set
   aside. AFTER the Store signature also shows a "Stock source" tile (manual / Shopify / WooCommerce) right after its
   Inventory tile (checkStoreConnections R5 pins it). That one addition is cut out, exactly once, before the comparison. */
function withoutStoreSource(text) {
  if (text === null) return null;
  // NAMED (Nov 6 2026, store changes, migration 175): BEFORE the cut began at the comment "...a store they connected
  // (read-only).". AFTER that comment says the store is changed only with approval; the cut is the same block, exactly once.
  const from = "      // Where the stock comes from: what the member entered, or a store they connected (changed only with approval, migration 175).\n";
  const to = "\"Entered on your Inventory page\"));\n";
  const a = text.indexOf(from), b = a < 0 ? -1 : text.indexOf(to, a);
  if (a < 0 || b < 0 || text.indexOf(from, a + 1) !== -1) return null;
  return text.slice(0, a) + text.slice(b + to.length);
}
/* NAMED BEFORE → AFTER (Nov 11 2026, agent tabs). BEFORE the file was compared with B2's, B5's, B8/B9's and the Stock source
   changes set aside. AFTER the agent pages sit in tab folders (Run, Schedule, Activity, Learning, Business and a page's own
   tab) and the duplicate Live Status panel is gone (checkAgentTabs T1 to T9 pin it). Every hunk of that change, read from
   git diff ecfd367, is put back to its old text, exactly once; the 146-line AGENT TABS block is cut by its first and last
   lines and its exact line count. So the file compared below is ecfd367's, byte for byte, and S2 means what it meant. */
function withoutAgentTabs(text) {
  let t = text, ok = true;
  const back = (now, was) => { const a = t.indexOf(now); if (a < 0 || t.indexOf(now, a + 1) !== -1) { ok = false; return; } t = t.slice(0, a) + was + t.slice(a + now.length); };
  // cut(from, to, n): the n lines that begin with `from` (found exactly once) and end with `to`
  const cut = (from, to, n) => { const a = t.indexOf(from); let e = a; for (let k = 0; a >= 0 && k < n && e !== -1; k++) { e = t.indexOf("\n", e); if (e !== -1) e++; }
    if (a < 0 || e === -1 || t.indexOf(from, a + 1) !== -1 || !t.slice(a, e).endsWith(to)) { ok = false; return; } t = t.slice(0, a) + t.slice(e); };
  back("  // NAMED (Nov 11 2026, agent tabs): Launch Task is on the Run tab now, not above.\n  var LAUNCH_WORDS = DECK ? \"send it a task from the Command tab\" : \"press Launch Task on the Run tab\";\n",
    "  var LAUNCH_WORDS = DECK ? \"send it a task from the Command tab\" : \"press Launch Task above\";\n");
  back("         Autonomous mode and Scheduled runs, and goes to the Settings tab)\n         NAMED (Nov 11 2026, agent tabs): on every other page the launcher and\n         this agent's tools are one card (#apRunSection, the Run tab) and\n         Autonomous mode with Scheduled runs another (#apScheduleSection, the\n         Schedule tab), by the owner's request. The deck's card is unchanged. */\n      '<div class=\"ap-section\"' + (DECK ? ' id=\"apSettingsSection\"' : ' id=\"apRunSection\"') + '>',\n",
    "         Autonomous mode and Scheduled runs, and goes to the Settings tab) */\n      '<div class=\"ap-section\"' + (DECK ? ' id=\"apSettingsSection\"' : '') + '>',\n");
  back("          '</p>',\n          /* NOTHING AT ALL when this agent has no tools. Twelve of the eighteen\n             agents have none, and a \"coming soon\" panel on twelve pages is worse\n             than an absence: it takes up the same room as a working control,\n             invites a click that does nothing, and has to be maintained. An agent\n             with no tools configured renders no markup here, no heading, and no\n             divider. */\n          TOOLS.length ? toolsMarkup() : \"\",\n          '</div>',\n          '</div>',\n          '<div class=\"ap-section\" id=\"apScheduleSection\">',\n          '<div class=\"ap-card\">'\n",
    "          '</p>'\n");
  back("          /* NAMED (Nov 11 2026, agent tabs): outside the command deck this is the\n             Schedule tab's own card now; the reasoning below still holds for the\n             switch and the schedule, which stay together.\n             IN THIS CARD, NOT A PANEL OF ITS OWN. Running the agent by hand\n",
    "          /* IN THIS CARD, NOT A PANEL OF ITS OWN. Running the agent by hand\n");
  back("              'No schedule set. This ' + esc(AGENT_LABEL) + ' runs only when you ' + (DECK ? LAUNCH_WORDS : 'launch it from the Run tab') + '.',\n",
    "              'No schedule set. This ' + esc(AGENT_LABEL) + ' runs only when you ' + (DECK ? LAUNCH_WORDS : 'launch it above') + '.',\n");
  back("          /* The tools are drawn in the Run card above (none on the command deck). */\n",
    "          /* STILL THE SAME CARD, and NOTHING AT ALL when this agent has no tools.\n             Twelve of the eighteen agents have none, and a \"coming soon\" panel on\n             twelve pages is worse than an absence: it takes up the same room as a\n             working control, invites a click that does nothing, and has to be\n             maintained. An agent with no tools configured renders no markup here,\n             no heading, and no divider. */\n          TOOLS.length ? toolsMarkup() : \"\",\n");
  back("      /* ── 2. Live status ── REMOVED (Nov 11 2026, agent tabs) on every page:\n         the Live Activity strip's Now card under the page header already says\n         what the agent is doing, once (the command deck never had one). */\n",
    "      /* ── 2. Live status ── (none on the command deck: the panel under the\n         page header already says what the agent is doing, once) */\n      DECK ? '' : [\n      '<div class=\"ap-section\">',\n        '<div class=\"ap-card\">',\n          '<h2 class=\"ap-section-label\">Live Status</h2>',\n          '<div class=\"ap-live-row\">',\n            '<div class=\"ap-dot idle\" id=\"apDot\"></div>',\n            '<span class=\"ap-live-label\" id=\"apLiveLabel\">Idle</span>',\n          '</div>',\n          '<div class=\"ap-live-meta\" id=\"apLiveMeta\">No active task</div>',\n        '</div>',\n      '</div>'\n      ].join(\"\"),\n");
  back("    // The tab folders (none on the command deck, which has its own); before the tools bind, so #tool=<id> finds its tab.\n    agTabs = buildAgentTabs(page) || agTabs;\n\n",
    "");
  cut("  /* ══ AGENT TABS (Nov 11 2026, agent tabs) ════════════════════════════════\n",
    "\n", 146);
  back("    if (head) revealInTab(head);   // the Run tab (Nov 11 2026, agent tabs)\n",
    "");
  back("  /* NAMED (Nov 11 2026, agent tabs): the Live Status panel is gone, so a task\n     launched here reports on the Live Activity strip's Now card instead, until\n     the strip's next read of /live says what the server knows. */\n",
    "");
  back("    liveSet(\"now\", label || \"Idle\", meta || \"\", dotCls === \"running\" ? \"is-running\" : null);\n",
    "    var dot   = document.getElementById(\"apDot\");\n    var lbl   = document.getElementById(\"apLiveLabel\");\n    var meta2 = document.getElementById(\"apLiveMeta\");\n    if (dot)   dot.className   = \"ap-dot \" + (dotCls || \"idle\");\n    if (lbl)   lbl.textContent = label || \"Idle\";\n    if (meta2) meta2.textContent = meta || \"\";\n");
  back("        // On every other agent page it sits in the Schedule tab: open that.\n        revealInTab(card);\n",
    "");
  back("      revealInTab(target);   // in its tab, wherever that is (Nov 11 2026, agent tabs)\n",
    "");
  return ok ? t : null;
}
/* NAMED BEFORE → AFTER (Nov 11 2026, polish). BEFORE the file was compared with the changes above set aside. AFTER the live
   status line also wraps below 560 px (browserCheckAgents pins it in a browser): its comment and its one rule, three lines
   placed right after the 560 px grid rule, are taken out, exactly once, so S2 means what it meant. */
function withoutPolishWrap(text) {
  if (text === null) return null;
  const add = "        // NAMED (Nov 11 2026, polish): on a phone the status line wraps (\"Retrying in 120s - the request did not complete\" ran\n" +
    "        // past the edge at 390 px on every agent page); wider screens keep it on one line.\n" +
    "        '@media (max-width:560px){.ap-live-status{white-space:normal;overflow-wrap:anywhere;min-width:0}}' +\n";
  const grid = "        '@media (max-width:560px){.ap-live-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}' +\n";
  return text.split(grid + add).length === 2 ? text.split(grid + add).join(grid) : null;
}
/* NAMED (Nov 19 2026, LOGO2): LOGO1 set aside its three edits to this file here (withoutLogo1). LOGO2 put the file back
   to 8d29b93's, the round .ap-spinner and "Running…" as before, so there is nothing of LOGO1 to set aside. */
/* NAMED (Nov 19 2026, PH1): the agent pages on a phone. Two additions are taken out, exactly once, so S2 means what it
   meant: the live tiles' phone rules (a comment and three rules, right after the 560 px status rule: the figure and its
   line wrap in full up to 760 px, one column at 390 px and below) and the tab row's phone rule (its edge fade), appended to
   the tab folders' style. scripts/checkPhoneLayout.js and browserCheckPhone.js pin them. */
function withoutPh1(text) {
  if (text === null) return null;
  const A0 = "        // PH1 (Nov 19 2026, the agent pages on a phone).", A1 = "        '@media (max-width:390px){.ap-live-grid{grid-template-columns:1fr}}' +\n";
  const a = text.indexOf(A0), b = a < 0 ? -1 : text.indexOf(A1, a);
  if (a < 0 || b < 0 || text.indexOf(A0, a + 1) !== -1 || text.slice(a, b).split("\n").length !== 7) return null;
  let t = text.slice(0, a) + text.slice(b + A1.length);
  const B0 = "      \"#apScheduleSection .ap-auto{margin-top:0;padding-top:0;border-top:0}\" +\n      /* PH1 (Nov 19 2026): on a phone the Run, Schedule, Activity and Learning tabs";
  const B1 = "mask-image:linear-gradient(90deg,#000 calc(100% - 32px),transparent)}}\";\n";
  const c = t.indexOf(B0), d = c < 0 ? -1 : t.indexOf(B1, c);
  if (c < 0 || d < 0 || t.indexOf(B0, c + 1) !== -1) return null;
  return t.slice(0, c) + "      \"#apScheduleSection .ap-auto{margin-top:0;padding-top:0;border-top:0}\";\n" + t.slice(d + B1.length);
}
/* NAMED (Nov 23 2026, LR-1): the Lead Radar figures table lost its two Mastodon rows (Mastodon lead search is removed).
   They are put back here, exactly once, right after the Bluesky row, so S2 means what it meant. */
function withLr1MastodonRows(text) {
  if (text === null) return null;
  const at = '      row("Bluesky", r.bluesky);\n';
  if (text.split(at).length !== 2 || text.indexOf('row("Mastodon"') !== -1) return null;
  return text.replace(at, at + '      row("Mastodon", r.mastodon);\n      row("Bluesky + Mastodon", r.bluesky_and_mastodon);\n');
}
/* NAMED (Nov 23 2026, LR-2): every member's radar figures now come by source, so the table gained an Inside BizForce row
   before Bluesky and a Threads row after it (each with its comment line). They are taken out here, exactly once, so S2
   means what it meant. */
function withoutLr2Rows(text) {
  if (text === null) return null;
  const add = "      // NAMED (Nov 23 2026, LR-2): the member's own leads, so Inside BizForce and Threads rows join (when the server sends them).\n" +
    "      if (r.bizforce) row(\"Inside BizForce\", r.bizforce);\n      row(\"Bluesky\", r.bluesky);\n      if (r.threads) row(\"Threads\", r.threads);\n";
  return text.split(add).length === 2 ? text.replace(add, "      row(\"Bluesky\", r.bluesky);\n") : null;
}
/* NAMED (Dec 11 2026, AU, Part 5): the radar table's "Your audience" row (one line after Threads), undone first, found exactly once.
   BEFORE no AU line. */
function withoutAuRow(text) {
  if (text === null) return null;
  const add = "      if (r.member) row(\"Your audience\", r.member);   // NAMED (Dec 11 2026, AU, Part 5): members from Your audience. BEFORE none\n";
  return text.split(add).length === 2 ? text.replace(add, "") : null;
}
/* SNH 2026-12-25: the wrapper round the task input (the pause card stands in its place) and the one line a paused account's 423 runs, undone
   first, each found exactly once. BEFORE: no SNH line. */
const SNH_PROFILE = [["          '<h2 class=\"ap-section-label\">Run ' + esc(AGENT_LABEL) + ' Task</h2>',\n          // SNH 2026-12-25: the task input in one wrapper that takes no box of its own, so the pause card can stand in its place. BEFORE: no wrapper\n          '<div data-bf-oracle-input style=\"display:contents\">',\n          '<div class=\"ap-row\">',\n","          '<h2 class=\"ap-section-label\">Run ' + esc(AGENT_LABEL) + ' Task</h2>',\n          '<div class=\"ap-row\">',\n"],["          '<button type=\"button\" class=\"ap-btn\" id=\"apLaunchBtn\">Launch Task</button>',\n          '</div>',\n          '<div class=\"ap-msg\" id=\"apMsg\"></div>',\n","          '<button type=\"button\" class=\"ap-btn\" id=\"apLaunchBtn\">Launch Task</button>',\n          '<div class=\"ap-msg\" id=\"apMsg\"></div>',\n"],["    .then(function (res) {\n      if (res.data && res.data.paused === true) { var hs = document.createElement(\"script\"); hs.src = \"/scripts/bf-help.js\"; hs.onload = function () { if (window.BFHelp) window.BFHelp.paused(); }; document.head.appendChild(hs); }   // SNH 2026-12-25: 423. BEFORE: the error line only\n      if (!res.ok) throw new Error(res.data.error || (\"Server error \" + res.status));\n","    .then(function (res) {\n      if (!res.ok) throw new Error(res.data.error || (\"Server error \" + res.status));\n"]];
function withoutSnh(text) { return SNH_PROFILE.reduce((t, [a, b]) => t === null || t.split(a).length !== 2 ? null : t.split(a).join(b), text); }
/* POL 2026-12-25: the help card under a decline (its helper, and the three places that use it), undone first, each found exactly once; checkPolPages
   part A checks what it does. BEFORE: no POL line. */
function withoutPol(text) {
  const a = text.indexOf("  /* POL 2026-12-25: THE HELP CARD under a decline"), end = "  window.bfHelpUnder = helpUnder;\n\n", b = text.indexOf(end);
  if (a === -1 || b < a) return null;
  return [["          helpUnder(document.getElementById(toolDomId(tool.id, \"msg\")), res.data);   // POL 2026-12-25. BEFORE: the words only\n", ""],
    ["      helpUnder(document.getElementById(\"apMsg\"), e.answer);   // POL 2026-12-25. BEFORE: the words only\n", ""],
    ["      if (!res.ok) { var no = new Error(res.data.error || (\"Server error \" + res.status)); no.answer = res.data; throw no; }   // POL 2026-12-25: + the answer, for the help card. BEFORE: the words only\n",
      "      if (!res.ok) throw new Error(res.data.error || (\"Server error \" + res.status));\n"]
  ].reduce((t, [x, y]) => t === null || t.split(x).length !== 2 ? null : t.split(x).join(y), text.slice(0, a) + text.slice(b + end.length));
}
const profilePolish = withoutPolishWrap(withoutPh1(withLr1MastodonRows(withoutLr2Rows(withoutAuRow(withoutSnh(withoutPol(FILES[PROFILE_JS]) || ""))))));
const profileNow = profilePolish === null ? null : withoutStoreSource(withoutB8(withoutB5(withoutB2(withoutAgentTabs(profilePolish)))));
check("S2. " + PROFILE_JS + ": the one hand edit is sigTheme's colour reader, which hands a chart a colour, never var(); the rest reads as it did (B2's four \"Why?\" additions, B5's trigger pause words, B8/B9's four lesson additions, the Stock source tile, the agent tabs and the polish's status-line wrap set aside)",
  profileNow !== null && NEW_V.test(profileNow) && unthemed(profileNow.replace(NEW_V, () => OLD_V)) === oldProfile && oldProfile.indexOf(OLD_V) !== -1);
const OLD = (() => { const t = gitShow(BEFORE, THEME); try { return t ? loadEngine(t) : null; } catch (e) { return null; } })();
const sameJson = (x, y) => JSON.stringify(x) === JSON.stringify(y);
/* Every key the old answer has, the new one has with the same value (the new one may say more: each element's
   middle, and the accents). */
const within = (was, now) => was !== null && typeof was === "object" ? !!now && typeof now === "object" && Object.keys(was).every(k => within(was[k], now[k])) : was === now;
check("S3. today's look: the new engine's tokens are the old engine's, key for key, and so is every figure of its readability",
  !!OLD && sameJson(BT.tokensFor(D, null, ENG.win), OLD.BT.tokensFor(OLD.BT.DEFAULT_THEME, null, OLD.win)) &&
  within(OLD.BT.readability(OLD.BT.DEFAULT_THEME), BT.readability(D)));
const defTok = BT.tokensFor(D, null, ENG.win);
check("S3. ... it sets no element token, no accent, no middle stop and no photo or motion token",
  BT.ELEMENT_TOKENS.every(t => !(t in defTok)) && BT.BACKDROP_4D_TOKENS.every(t => !(t in defTok)));
const ruleRoot = (() => { const m = /^:where\(:root\) \{([^}]*)\}/m.exec(BT.RULE); const o = {}; if (m) m[1].replace(/(--[a-z0-9-]+):\s*([^;]+);/g, (x, k, v) => { o[k] = v.trim(); }); return o; })();
check("S3. the rule's own defaults draw today's backdrop: the centre glow off, the corners at today's reach",
  ruleRoot["--bf-glow-m-alpha"] === "0" && ruleRoot["--bf-glow-a-reach"] === "38%" && ruleRoot["--bf-glow-b-reach"] === "40%" && ruleRoot["--bf-glow-m-reach"] === "45%");
check("S3. every middle stop on a page is var(--…-mid, ) with nothing as its fallback, so with no theme it draws nothing",
  Object.keys(FILES).every(f => !/var\(--(?:bf-(?:accent|btn|mark|guide)|tmx-chat-glow)-mid,(?! \))/.test(FILES[f])));

/* ── N. nothing left in the old palette ───────────────────────────────── */
console.log("\n══ N. no original-palette colour left on an app page that is not a token ══");
const HEXES = ["22d3ee", "06b6d4", "00e5ff", "a855f7", "8b5cf6", "7b2ff7"];
const CHANNELS = ["34,211,238", "6,182,212", "0,229,255", "168,85,247", "139,92,246", "123,47,247"];
const LIT = new RegExp("#(?:" + HEXES.join("|") + ")(?![0-9a-z])|rgba?\\(\\s*(?:" + CHANNELS.map(k => k.split(",").join("\\s*,\\s*")).join("|") + ")", "gi");
/* Ranges of `text` that are a rule whose selector matches `sel`, or a keyframes block. */
function ruleRanges(text, sel, keyframes) {
  const r = []; let m;
  if (keyframes) {
    const kf = /@keyframes\s+[\w-]+\s*\{/g;
    while ((m = kf.exec(text))) { let d = 0, j = m.index + m[0].length - 1; for (; j < text.length; j++) { if (text[j] === "{") d++; else if (text[j] === "}") { d--; if (d === 0) break; } } r.push([m.index, j + 1]); }
  }
  const rule = /([^{}]+)\{([^{}]*)\}/g;
  while ((m = rule.exec(text))) if (sel.test(m[1])) r.push([m.index, m.index + m[0].length]);
  return r;
}
const UNTHEMED_PAGES = LIBX.UNTHEMED;
/* The allow-list, each entry named. */
const ALLOWED_FILES = { [THEME]: "the engine: the token defaults themselves" };
const lineAt = (t, i) => t.slice(t.lastIndexOf("\n", i) + 1, t.indexOf("\n", i) === -1 ? t.length : t.indexOf("\n", i));
function allowedAt(f, t, i) {
  const before = t.slice(Math.max(0, i - 90), i);
  if (/var\(--[a-z0-9-]+,\s*$/i.test(before)) return "a token's fallback";
  if (/BFTheme\.color\((["'])--bf-accent-[a-z0-9]+\1, \1$/.test(before) || /BFTheme\.color\((["'])--bf-accent-[a-z0-9]+\1, \1[^"']*\1\) : \1$/.test(before)) return "a guarded BFTheme.color() fallback";
  if (/--bf-glow-[a-z0-9-]+\s*:\s*[^;{}]*$/.test(before)) return "a backdrop token's own value";
  if (/(?:\svalue|\sdata-color)=["']$/.test(before)) return "a colour input's starting value";
  if (/%23$/.test(before)) return "a data URI";
  const comments = /\/\*[\s\S]*?\*\/|<!--[\s\S]*?-->/g; let m;
  while ((m = comments.exec(t))) { if (m.index > i) break; if (i < m.index + m[0].length) return "a comment"; }
  if (f === "digital-cards.html") {
    if (ruleRanges(t, /\.card-|\.texture-|\.text-fx-|\.theme-btn|\.cust-/, true).some(([a, b]) => i >= a && i < b)) return "a digital card's own look";
  }
  if (f === "profile.html" && /accent|--pa\b|data-color|colorPicker/.test(lineAt(t, i))) return "the profile's own accent (the member's data)";
  /* NAMED BEFORE → AFTER (Oct 31 2026, profile designs). BEFORE: no such exception. AFTER: a profile design's
     default ring colour, ring_color "#22d3ee" in DEFAULT, mirrored exactly from lib/profileDesign.js
     DEFAULT_DESIGN (checkProfileDesign D0): the member's data, like the profile's own accent, not a page colour. */
  if (f === "scripts/bf-profile-design.js" && /^\s*photo: \{ size: "m", shape: "circle", ring: "solid", ring_width: 3, ring_glow: 0\.5, ring_color: "#22d3ee" \},$/.test(lineAt(t, i)))
    return "a profile design's default ring colour (the member's data)";
  /* NAMED (Nov 18 2026, LOGO1): the brand marks keep the brand's own gradient and dot colours whatever the member's theme;
     a logo is not themed. Only the two colour tables of scripts/bf-marks.js.
     NAMED (Nov 19 2026, LOGO2): bf-marks.js draws only the Layered Stack now; its one colour table is TONES (DOTS is gone). */
  if (f === "scripts/bf-marks.js" && /^\s*var TONES = \{/.test(lineAt(t, i))) return "the brand mark's own colours (a logo is not themed)";
  /* NAMED (Dec 10 2026, CT): the coin tip effect on Live keeps the approved effect's own colours (coin-tip-effect.html: its gold and
     cyan sparks, rings and glows, copied exactly; checkCoinTipFx A6), whatever the member's theme: an approved animation is not themed.
     Only scripts/bf-live.js, only inside the effect's block (var FX_GOLD to the end of fxBuild). BEFORE: no such exception. */
  if (f === "scripts/bf-live.js") { const a0 = t.indexOf("  var FX_GOLD = "), b0 = t.indexOf("\n    return A;\n  }", a0);
    if (a0 !== -1 && b0 !== -1 && i >= a0 && i < b0) return "the coin tip effect's approved colours"; }
  /* NAMED (Dec 11 2026, TP): the cosmic sheet (the wallet sheet, the Tip sheet and the Sent note; boards TPOwn, TPOwnAll, TPSend, TPSent)
     keeps the owner's approved values exactly (the #22D3EE line, border and glow on black glass; checkTipSheet S4 and B17), whatever the
     member's theme, as the coin tip effect does. Only scripts/bf-feed.js, only inside the sheet's CSS block ("@keyframes bfcs-in" to the
     Sent note's last rule). BEFORE: no such exception. */
  if (f === "scripts/bf-feed.js") { const a1 = t.indexOf("\"@keyframes bfcs-in"), b1 = t.indexOf("\".bfcs-note b{display:block;font-size:14.5px}\"", a1);
    if (a1 !== -1 && b1 !== -1 && i >= a1 && i < b1) return "the cosmic sheet's approved colours"; }
  /* NAMED (Dec 11 2026, AU): Who engaged, Your audience and the agent reach-out keep the owner's approved black-glass values exactly
     (boards AUPost to AU2Track: the #22D3EE tag, borders and glow on black glass, the Sales Agent ring's own gradient; checkAudience
     S9, B8 to B11 and B21), whatever the member's theme, as the cosmic sheet does. Only bf-feed.js's AU block (".bfau-h{" to the
     Sales ring's last rule) and audience.html's own AU style block. BEFORE: no such exception. */
  if (f === "scripts/bf-feed.js") { const a2 = t.indexOf("\".bfau-h{"), b2 = t.indexOf("\".bfau-sales.is-36 svg{", a2);
    if (a2 !== -1 && b2 !== -1 && i >= a2 && i < b2) return "the AU pages' approved colours"; }
  if (f === "audience.html") { const a3 = t.indexOf("/* NAMED (Dec 11 2026, AU, boards AUAudience"), b3 = t.indexOf("</style>", a3);
    if (a3 !== -1 && b3 !== -1 && i >= a3 && i < b3) return "the AU pages' approved colours"; }
  /* NAMED (Dec 12 2026, LG, the owner's STEP 9 decision): the viewer's Buy on the pinned card is solid #22D3EE with #070B18 text, an
     approved colour, same treatment as the AU and TP exemptions, limited to the Buy rule: only scripts/bf-live.js, only the one line
     ".bflv-prod:not(.is-host) .bflv-buy{...}". BEFORE: no such exception (the Buy used var(--bf-accent-a, #22D3EE)). */
  if (f === "scripts/bf-live.js" && /^\s*"\.bflv-prod:not\(\.is-host\) \.bflv-buy\{/.test(lineAt(t, i))) return "the pinned card's approved Buy";
  /* NAMED (Dec 12 2026, LG-2): "LG gifts: owner approved Dec 12 2026". Live gifts keep the owner's approved values exactly, whatever
     the member's theme, as the coin tip effect and the cosmic sheet do. Limited to exactly: all of scripts/bf-gifts.js (the picker's
     #22D3EE chips, tiles, Send and pin borders, and the gift effect palettes; boards gift-picker.png and gift-effects.png), and in
     scripts/bf-live.js only two lines: the Gifts icon (its cyan bow) and the Gifts button's rule (its #22D3EE ring and glow; board
     gift-button.png). No other file or line. BEFORE: no such exception (bf-gifts.js did not exist). */
  if (f === "scripts/bf-gifts.js") return "LG gifts: owner approved Dec 12 2026";
  if (f === "scripts/bf-live.js" && (/^\s*gift: '<svg /.test(lineAt(t, i)) ||
    /^\s*"background:rgba\(0,0,0,\.55\);-webkit-backdrop-filter:blur\(10px\);backdrop-filter:blur\(10px\);border:1\.5px solid #22D3EE;/.test(lineAt(t, i))))
    return "LG gifts: owner approved Dec 12 2026";
  /* NAMED (Dec 13 2026, MS): "MS threads and comments: owner approved Dec 13 2026". Message threads and Talk keep the owner's
     approved starry black-glass values exactly (the #22D3EE lines, borders, glows and likes; boards ms-1, cm-1 and cm-2), whatever
     the member's theme, as the LG gifts and the cosmic sheet do. Limited to exactly: in scripts/bf-feed.js the MS Talk block (its
     NAMED comment to the photo viewer's comment), only rules scoped to #bfp-talk or #bfp-gifs; in inbox.html the MS thread block
     (its NAMED comment to </style>), only rules scoped to #paneOpen.is-thread; in messages.html the MS thread block (its NAMED
     comment to </style>), only rules scoped to .thread-pane. No other file or line. BEFORE: no such exception. */
  const msBlock = (a, b, scope) => { const ln = lineAt(t, i); return a !== -1 && b !== -1 && i >= a && i < b && scope.test(ln); };
  if (f === "scripts/bf-feed.js") { const a4 = t.indexOf("/* NAMED (Dec 12 2026, MS, boards ms-1 right phone, cm-1 and cm-2)");
    if (msBlock(a4, t.indexOf("/* a small dialog (edit, delete) and the photo viewer */", a4), /^\s*"#bfp-(?:talk|gifs)[\s.:#\[{,]/))
      return "MS threads and comments: owner approved Dec 13 2026"; }
  if (f === "inbox.html") { const a5 = t.indexOf("/* NAMED (Dec 12 2026, MS, board ms-1 left phone): an open CONVERSATION");
    if (msBlock(a5, t.indexOf("</style>", a5), /^\s*#paneOpen\.is-thread[\s.:#\[{,>]/))
      return "MS threads and comments: owner approved Dec 13 2026"; }
  if (f === "messages.html") { const a6 = t.indexOf("/* NAMED (Dec 12 2026, MS, board ms-1 left phone): the thread pane");
    if (msBlock(a6, t.indexOf("</style>", a6), /^\s*\.thread-pane[\s.:#\[{,>]/))
      return "MS threads and comments: owner approved Dec 13 2026"; }
  /* NAMED (Dec 13 2026, RV): "RV reviews: owner approved Dec 13 2026". Reviews keep the owner's approved values exactly (the gold
     #F2DC9A stars and bars; the #22D3EE Verified tag, reply line, selected chip, text box edge and Post review button with #070B18
     text; board reviews-1.png), whatever the member's theme, as the MS threads and the LG gifts do. Limited to exactly: in
     scripts/bf-reviews.js the RV_CSS block (from "var RV_CSS = [" to its "].join"), only rules scoped to .bfrv-, #bfrv- or
     #pfsReviews. No other file or line. BEFORE: no such exception. */
  if (f === "scripts/bf-reviews.js") { const a7 = t.indexOf("var RV_CSS = [");
    if (msBlock(a7, t.indexOf("].join(", a7), /^\s*"(?:\.bfrv-|#bfrv-|#pfsReviews)[\w\s.:#\[{,=>()-]/))
      return "RV reviews: owner approved Dec 13 2026"; }
  /* NAMED (Dec 14 2026, MGC): "MGC guests: owner approved Dec 14 2026". Live guests keep the owner's approved values exactly (the
     #22D3EE pill edges, the solid #22D3EE Accept with #070B18 text, the spots bar, the selected layout, the cyan HOST tag and tile
     edges drawn into the stream; boards guests-1.png and guests-2.png), whatever the member's theme, as the LG gifts and the RV
     reviews do. Limited to exactly two places in scripts/bf-live.js: the MGC CSS block (its NAMED comment to its ".bflv-gnum[hidden],"
     rule), only rules scoped to .bflv-g or .bflv-jpill; and the LIVE GUESTS drawing section (its NAMED heading to "/* Watching
     (LVWatch"), which draws into the host's composite. No other file or line. BEFORE: no such exception. */
  if (f === "scripts/bf-live.js") { const a8 = t.indexOf("// NAMED (Dec 14 2026, MGC): Live guests (guests-1.png");
    if (msBlock(a8, t.indexOf("\".bflv-gnum[hidden],", a8), /^\s*"\.bflv-(?:g|jpill)/)) return "MGC guests: owner approved Dec 14 2026";
    const a9 = t.indexOf("/* ══ NAMED (Dec 14 2026, MGC): LIVE GUESTS"), b9 = t.indexOf("  /* Watching (LVWatch", a9);
    if (a9 !== -1 && b9 !== -1 && i >= a9 && i < b9) return "MGC guests: owner approved Dec 14 2026"; }
  /* NAMED (Dec 16 2026, LDV): "LDV desktop Live: owner approved Dec 16 2026". Desktop Live keeps the owner's approved values
     exactly (the #22D3EE selected view, layout pictures and framing outline, the starry #0B1022 chat panel, see-through in full
     screen; boards live-desktop.png, live-desktop-2.png and live-framing.png), whatever the member's theme, as the MGC guests do.
     Limited to exactly two places in scripts/bf-live.js: the DK_CSS block (from "var DK_CSS = [" to its "].join("), only rules
     scoped to #bflv.bflv-dk or .bflv-sheet.bflv-dksheet; and the desktop composite's drawing (from "function dkCompose(" to
     "function dkStyle("), which draws into the host's 1280 x 720 stream. No other file or line. BEFORE: no such exception. */
  if (f === "scripts/bf-live.js") { const a10 = t.indexOf("  var DK_CSS = [");
    if (msBlock(a10, t.indexOf("].join(", a10), /^\s*"(?:#bflv\.bflv-dk[\s.:#\[{,>]|\.bflv-sheet\.bflv-dksheet[\s.:#\[{,>])/)) return "LDV desktop Live: owner approved Dec 16 2026";
    const a11 = t.indexOf("  function dkCompose("), b11 = t.indexOf("  function dkStyle(", a11);
    if (a11 !== -1 && b11 !== -1 && i >= a11 && i < b11) return "LDV desktop Live: owner approved Dec 16 2026"; }
  /* PID 2026-12-20: "PID ID card and editor: brief Dec 20 2026". The BizForce ID card, its customizer, the public ID check, the
     Edit profile sheet, the cropper and the inline mode's bar keep the brief's exact values (the #22D3EE, #4F7BFF and #7C5CFF
     gradient on Save, Done and the selected cards, the cyan section headings, the five card colours), whatever the member's
     theme, as the RV reviews do: the card is the member's own chosen look, and the editor matches the approved design. Limited
     to exactly: bizforce-id.html and id.html (whole pages); scripts/bf-bizforce-id.js, scripts/bf-profile-sheet.js and
     scripts/bf-crop.js (whole files); in profile.html only the inline bar's rules (.pf-inline-bar, .pf-ib-). No other file or
     line. BEFORE: no such exception. */
  // PIFX 2026-12-21: + scripts/bf-id-scan.js (whole file), the customizer's Scan to connect panel and its preview (Part B.5), and
  // scripts/bf-profile-editor.js (whole file), More design options rebuilt to spec-03 (the same Save gradient and selected cards as
  // the Edit profile sheet beside it); the same card and editor. BEFORE: the five files above
  if (f === "bizforce-id.html" || f === "id.html" || f === "scripts/bf-bizforce-id.js" || f === "scripts/bf-profile-sheet.js" || f === "scripts/bf-crop.js" || f === "scripts/bf-id-scan.js" || f === "scripts/bf-profile-editor.js") return "PID ID card and editor: brief Dec 20 2026";
  if (f === "profile.html" && /^\s*\.pf-(?:inline-bar|ib-)|^\s*\.pf-inline-bar \.pf-ib-/.test(lineAt(t, i))) return "PID ID card and editor: brief Dec 20 2026";
  /* PIDB 2026-12-20: "PIDB signature and ghost: brief Dec 20 2026". The signature switch, fonts dropdown, pad and upload (the
     BizForce gradient on the selected switch and Use signature, the cyan group headings, the dark pad) and the ghost cut-out
     keep the brief's exact values whatever the member's theme, as the PID card and editor do. Limited to exactly:
     scripts/bf-signature.js, scripts/bf-ghost.js and css/bf-signature-fonts.css (whole files). No other file or line.
     BEFORE: no such exception. */
  if (f === "scripts/bf-signature.js" || f === "scripts/bf-ghost.js" || f === "css/bf-signature-fonts.css") return "PIDB signature and ghost: brief Dec 20 2026";
  /* PIFX 2026-12-21: "PIFX donation bag: brief Dec 21 2026". The donation bag and its sheet (spec-09 and spec-02: the bag's chroma
     glow and ring of light when a gift lands, the BizCash and USD tabs in the BizForce gradient, the provider marks, the toast) keep
     the brief's exact values whatever the member's theme, as the PID card and editor do: the bag is one drawn object, the same on
     every page. Limited to exactly scripts/bf-bag.js (whole file); its focus ring is the theme's accent. No other file or line.
     BEFORE: no such exception. */
  if (f === "scripts/bf-bag.js") return "PIFX donation bag: brief Dec 21 2026";
  /* PIFX 2026-12-21: and the owner's support settings in spec-02's style (Part C.1), the bag's other half: in scripts/bf-support.js
     only the .sps- rules (lines beginning ".sps-) and the provider mark's fallback (var look = LOOK[l.provider]). The visitor block
     and everything else in that file stay themed. BEFORE: no such exception */
  if (f === "scripts/bf-support.js" && /^\s*"\.sps-|^\s*var look = LOOK\[l\.provider\]/.test(lineAt(t, i))) return "PIFX donation bag: brief Dec 21 2026";
  /* SNH 2026-12-25: "SNH Safety log, help card and Stories: owner approved Dec 25 2026". The three new files keep the approved values of spec-21
     and spec-11 exactly, as the block says (copy them exactly). BEFORE: no such files. */
  if (/^(?:safety-log\.html|scripts\/bf-help\.js|scripts\/bf-stories\.js)$/.test(f)) return "SNH Safety log, help card and Stories: owner approved Dec 25 2026";
  /* GIFT 2026-12-28: "GIFT live gifts: owner approved Dec 28 2026". The gift sheet, the effects and the Gifts page keep the approved values of spec-25
     and its effects code exactly, as the block says (copy them exactly); focus rings are the theme's accent. Limited to these three new files.
     BEFORE: no such files. */
  if (/^(?:gifts\.html|scripts\/bf-live-gifts\.js|css\/bf-live-gifts\.css)$/.test(f)) return "GIFT live gifts: owner approved Dec 28 2026";
  /* ACT 2026-12-22: "ACT Activate card: owner approved Dec 22 2026". The ACTIVATE BIZFORCE card keeps the owner's approved
     spec-16a (style A, ring only) and spec-16b values exactly (the #4ADEB0, #22D3EE and #7C5CFF ring and buttons, the cyan
     NEXT STEP label, the LIVE pill, the agent dots, the chips, the red alert, the light-ring burst), whatever the member's
     theme, as the PIFX donation bag does. Limited to exactly the card's block in dashboard.html: from its ACT comment to
     <section id="businessProfileSection" (its style, section and script). No other file or line. BEFORE: no such exception. */
  if (f === "dashboard.html") { const a12 = t.indexOf("<!-- ACT 2026-12-22: the ACTIVATE BIZFORCE card"), b12 = t.indexOf("<section id=\"businessProfileSection\"", a12);
    if (a12 !== -1 && b12 !== -1 && i >= a12 && i < b12) return "ACT Activate card: owner approved Dec 22 2026"; }
  /* SL 2026-12-26: "SL Signal Lift: owner approved Dec 26 2026". Signal Lift keeps the approved values of spec-23 (the cyan, blue and violet ring, meter,
     LIFTED tag, buttons and toast edge), as the block says (copy it exactly); its labels and focus rings are the theme's accent. Limited to the settings
     section's own script and, in scripts/bf-feed.js, the .bfsl- rules and the ring's gradient. BEFORE: no such exception. */
  /* LANG 2026-12-26: css/bf-rtl.css is written by scripts/i18n/rtl.js from the rules that are already there: a mirrored border
     keeps the colour of the border it mirrors, so each colour in it is one the scan has already judged at its source
     (checkI18n holds the file to what rtl.js writes). BEFORE: no such file. */
  /* MUSIC 2026-12-31: "MUSIC music and sounds: owner approved Dec 31 2026". The record, the covers, the credit and the two boxes keep the approved values of
     spec-27, as the block says (copy it exactly). Limited to its own file, its own page and the lines of the two boxes. BEFORE: no such file. */
  if (/^(?:sound\.html|scripts\/bf-sounds\.js)$/.test(f)) return "MUSIC music and sounds: owner approved Dec 31 2026";
  if (f === "profile.html" && /^\s*\.sn-/.test(lineAt(t, i))) return "MUSIC music and sounds: owner approved Dec 31 2026";
  if (f === "css/bf-rtl.css") return "LANG the mirrored copy of a rule already named";
  if (f === "scripts/bf-signal-lift.js") return "SL Signal Lift: owner approved Dec 26 2026";
  if (f === "scripts/bf-feed.js" && /^\s*"\.(?:bfsl-|is-done \.bfsl-|bfcs\.bfsl-)|<linearGradient id="bfsl-rg">/.test(lineAt(t, i))) return "SL Signal Lift: owner approved Dec 26 2026";
  return null;
}
const leftover = [], allowedCount = {};
let scanned = 0;
Object.keys(FILES).forEach(f => {
  if (f === LIB || ALLOWED_FILES[f]) return;
  if (/\.html$/.test(f) && UNTHEMED_PAGES.indexOf(path.basename(f)) !== -1) return;
  scanned++;
  const t = FILES[f]; let m; LIT.lastIndex = 0;
  while ((m = LIT.exec(t))) {
    const why = allowedAt(f, t, m.index);
    if (why) { allowedCount[why] = (allowedCount[why] || 0) + 1; continue; }
    leftover.push(f + ":" + t.slice(0, m.index).split("\n").length + " " + lineAt(t, m.index).trim().slice(0, 100));
  }
});
check("N1. the scan of " + scanned + " frontend files finds no original-palette colour outside the token defaults, public pages and the named exceptions (" +
  Object.keys(allowedCount).map(k => k + " " + allowedCount[k]).join("; ") + ")", leftover.length === 0 && scanned >= 80, leftover.slice(0, 5).join(" || "));
check("N1. ... and it would see one: the scan finds each of the six colours and their channels in the engine's defaults",
  HEXES.every(h => new RegExp("#" + h).test(FILES[THEME])) && CHANNELS.every(c => LIT.test(c.replace(/,/g, ", ").replace(/^/, "rgba(")) && !(LIT.lastIndex = 0)));
const chartGuards = Object.keys(FILES).filter(f => /BFTheme\.color\(["']--bf-accent-/.test(FILES[f]));
check("N2. charts and canvas colours read the tokens through BFTheme.color(), guarded so a page without the engine still draws (" + chartGuards.length + " files)",
  chartGuards.length >= 5 && chartGuards.every(f => (FILES[f].match(/BFTheme\.color\(/g) || []).length === (FILES[f].match(/typeof BFTheme !== "undefined" \? BFTheme\.color\(/g) || []).length));
ENG.props["--bf-accent-a"] = "#ff0000";
check("N2. BFTheme.color() gives the theme's colour when set, at the fallback's alpha for an rgba() fallback, and the fallback when not",
  BT.color("--bf-accent-a", "#22d3ee") === "#ff0000" && BT.color("--bf-accent-a", "rgba(34,211,238,0.35)") === "rgba(255, 0, 0, 0.35)" && BT.color("--bf-accent-b", "#a855f7") === "#a855f7",
  BT.color("--bf-accent-a", "rgba(34,211,238,0.35)"));
delete ENG.props["--bf-accent-a"];

/* ── P. the presets ───────────────────────────────────────────────────── */
console.log("\n══ P. Original and the ten designed presets: complete, readable on noir, smooth ══");
const P = BT.PRESETS;
const IDS = ["original", "solar-flare", "deep-reef", "nebula", "emerald-throne", "obsidian-rose", "arctic", "phoenix", "amethyst", "black-sun", "mono-silver"];
check("P1. eleven presets: Original and the ten designed (" + P.map(p => p.name).join(", ") + ")", sameJson(P.map(p => p.id), IDS));
const HEXK = k => typeof D[k] === "string" && /^#/.test(D[k]);
const incomplete = P.filter(p => BT.PRESET_KEYS.some(k => !(k in p.theme) || (HEXK(k) ? !/^#[0-9a-f]{6}$/.test(p.theme[k]) : typeof p.theme[k] !== typeof D[k])) ||
  Object.keys(p.theme).some(k => BT.PRESET_KEYS.indexOf(k) === -1)).map(p => p.id);
check("P2. each is complete: every one of the " + BT.PRESET_KEYS.length + " preset keys (corners, middle tone, every element and its middle, the accents, the mist), each a valid value",
  incomplete.length === 0 && ["glow_mid", "btn_mid", "accent_a", "accent_mid", "accent_b", "chat_glow_mid", "mist_whisper"].every(k => BT.PRESET_KEYS.indexOf(k) !== -1), incomplete.join(","));
const notAccepted = P.filter(p => { const v = LIBX.validateTheme(full(p.theme), UID); return !v.theme || BT.PRESET_KEYS.some(k => v.theme[k] !== p.theme[k]); }).map(p => p.id);
check("P2. ... and the server accepts each as it is, every value kept", notAccepted.length === 0, notAccepted.join(","));
const unreadable = P.map(p => { const r = BT.readability(full(p.theme)); return { id: p.id, r }; })
  .filter(x => x.r.scrim > 0 || x.r.elementsFixed || x.r.ratios.text < 7 || x.r.ratios.muted < 4.5).map(x => x.id + " (scrim " + x.r.scrim + ", text " + x.r.ratios.text.toFixed(2) + ", muted " + x.r.ratios.muted.toFixed(2) + ")");
check("P3. each is readable on noir as designed: body text 7:1, muted 4.5:1, and no shade or element correction needed", unreadable.length === 0, unreadable.join("; "));
const SPECTRA = [["glow_a", "glow_mid", "glow_b"], ["btn_a", "btn_mid", "btn_b"], ["mark_a", "mark_mid", "mark_b"], ["guide_a", "guide_mid", "guide_b"], ["accent_a", "accent_mid", "accent_b"], ["chat_glow_a", "chat_glow_mid", "chat_glow_b"]];
let worstStep = 0;
const rough = [];
P.filter(p => p.id !== "original").forEach(p => SPECTRA.forEach(sp => {
  for (let i = 0; i < 2; i++) { const d = dist(p.theme[sp[i]], p.theme[sp[i + 1]]); worstStep = Math.max(worstStep, d); if (d > SMOOTH) rough.push(p.id + " " + sp[i] + "→" + sp[i + 1] + " " + d.toFixed(3)); }
}));
const originalBlend = dist("#00e5ff", "#a855f7");
check("P4. each designed preset is smooth: no adjacent stops of its six spectrums more than " + SMOOTH + " apart in OKLab (worst " + worstStep.toFixed(3) +
  "; the original two-stop blend is " + originalBlend.toFixed(3) + ")", rough.length === 0 && originalBlend < SMOOTH, rough.join("; "));
check("P4. ... each has a real middle: its middle tone is off the line between its corners, so its spectrums have three colours",
  P.filter(p => p.id !== "original").every(p => !BT.onTheLine(p.theme.glow_a, p.theme.glow_mid, p.theme.glow_b)));
const distinctCorners = new Set(P.map(p => p.theme.glow_a + p.theme.glow_mid + p.theme.glow_b)).size;
check("P5. the eleven are distinct, and Original is today's look exactly", distinctCorners === 11 &&
  BT.PRESET_KEYS.every(k => k === "mid_auto" || P[0].theme[k] === D[k]) && sameJson(BT.tokensFor(full(P[0].theme), null, ENG.win), defTok));

/* ── M. the middle tone ───────────────────────────────────────────────── */
console.log("\n══ M. the middle tone: the OKLCH midpoint, on the server and in the page ══");
const PAIRS = [["#00e5ff", "#a855f7"], ["#ff7a18", "#ff2e63"], ["#ffb000", "#6b1f73"], ["#000000", "#ffffff"], ["#808080", "#ff0000"], ["#ff0000", "#00ffff"],
  ["#123456", "#fedcba"], ["#34d399", "#22c55e"], ["#0a0a0a", "#0b0b0b"], ["#3ff5e0", "#7a5a12"], ["#e8f8ff", "#3b6e9e"], ["#eef1f6", "#4a505b"]];
for (let i = 0; i < 28; i++) { const r = () => "#" + Math.floor(((Math.sin(i * 7.31 + PAIRS.length) + 1) / 2) * 0xffffff).toString(16).padStart(6, "0"); const a = r(); i++; PAIRS.push([a, r()]); }
const midWrong = [];
PAIRS.forEach(([A, B]) => {
  const got = LIBX.midTone(A, B), page = BT.midTone(A, B);
  if (got !== page) { midWrong.push(A + "+" + B + ": server " + got + ", page " + page); return; }
  if (!/^#[0-9a-f]{6}$/.test(got)) { midWrong.push(A + "+" + B + ": " + got); return; }
  const want = documentedMid(A, B), [L, C, H] = oklch(got);
  if (Math.abs(L - want.L) > 0.02) midWrong.push(A + "+" + B + " lightness " + L.toFixed(3) + " vs " + want.L.toFixed(3));
  if (C > want.C + 0.012) midWrong.push(A + "+" + B + " chroma " + C.toFixed(3) + " over " + want.C.toFixed(3));
  if (!want.grey && C > 0.04 && hueGap(H, want.H) > 4) midWrong.push(A + "+" + B + " hue " + H.toFixed(1) + " vs " + want.H.toFixed(1));
  // chroma lowered only as far as sRGB needs: 0.01 more would be out of gamut, or none was lowered
  if (!want.grey && C < want.C - 0.012 && inGamut(srgbOfOklch(want.L, C + 0.01, want.H))) midWrong.push(A + "+" + B + " chroma lowered more than sRGB needs (" + C.toFixed(3) + ")");
});
check("M1. the middle tone is the documented OKLCH midpoint (mean lightness, chroma lifted 15%, the shorter hue arc, into sRGB by lowering chroma), server and page alike (" + PAIRS.length + " pairs)",
  midWrong.length === 0, midWrong.slice(0, 4).join("; "));
const grey = documentedMid("#808080", "#ff0000"), gotGrey = oklch(LIBX.midTone("#808080", "#ff0000"));
check("M1. a near-grey end gives no hue: grey and red meet at red's hue", hueGap(gotGrey[2], oklch("#ff0000")[2]) < 4 && hueGap(grey.H, oklch("#ff0000")[2]) < 0.01);
check("M1. two greys stay grey, with no lift", oklch(LIBX.midTone("#000000", "#ffffff"))[1] < 0.01);
const onLine = BT.mixHex("#ff7a18", "#ff2e63", 0.5);
const offTok = BT.tokensFor(full({ btn_a: "#ff7a18", btn_mid: "#22c55e", btn_b: "#ff2e63" }), null, ENG.win);
const onTok = BT.tokensFor(full({ btn_a: "#ff7a18", btn_mid: onLine, btn_b: "#ff2e63" }), null, ENG.win);
check("M2. a middle stop on the line (the ends' midpoint " + onLine + ") draws nothing new: no middle token; one off it is a third stop (\", #hex\")",
  !("--bf-btn-mid" in onTok) && offTok["--bf-btn-mid"] === ", #22c55e" && BT.onTheLine("#ff7a18", "#fd5640", "#ff2e63") && !BT.onTheLine("#ff7a18", "#ff5841", "#ff2e63") &&
  ["#ff7a18", "#ff2e63", "#fd5640", "#ff5841"].every(x => LIBX.onTheLine("#ff7a18", x, "#ff2e63") === BT.onTheLine("#ff7a18", x, "#ff2e63")));
const auto = LIBX.validateTheme(full({ glow_a: "#ff7a18", glow_b: "#ff2e63", mid_auto: true, glow_mid: "#000000" }), UID).theme;
const own = LIBX.validateTheme(full({ glow_a: "#ff7a18", glow_b: "#ff2e63", mid_auto: false, glow_mid: "#123abc" }), UID).theme;
check("M3. with \"Derive from corners\" on, the middle tone is always midTone(A, B); turned off, the member's own is kept, on the server and in the page",
  auto.glow_mid === LIBX.midTone("#ff7a18", "#ff2e63") && own.glow_mid === "#123abc" &&
  BT.normalTheme(full({ glow_a: "#ff7a18", glow_b: "#ff2e63", mid_auto: true, glow_mid: "#000000" })).glow_mid === auto.glow_mid &&
  BT.normalTheme(full({ glow_a: "#ff7a18", glow_b: "#ff2e63", mid_auto: false, glow_mid: "#123abc" })).glow_mid === "#123abc");
const mt = BT.tokensFor(full({ glow_mid: "#22c55e", mid_auto: false, glow_mid_alpha: 0.2 }), null, ENG.win);
check("M4. the middle tone reaches the backdrop: a centre glow in it, at its own strength", mt["--bf-glow-m-rgb"] === "34, 197, 94" && mt["--bf-glow-m-alpha"] === "0.2" &&
  /radial-gradient\(circle at var\(--bf-glow-m-at\), rgba\(var\(--bf-glow-m-rgb\), var\(--bf-glow-m-alpha\)\), transparent var\(--bf-glow-m-reach\)\)/.test(BT.RULE));

/* ── V. the validator's new fields ────────────────────────────────────── */
console.log("\n══ V. lib/themes.js: the new fields, validated ══");
const v = x => LIBX.validateTheme(full(x), UID);
const clampWrong = [];
Object.keys(LIBX.RANGES).forEach(k => {
  const [lo, hi] = LIBX.RANGES[k];
  const a = v({ [k]: lo - 1000 }), b = v({ [k]: hi + 1000 }), c = v({ [k]: "5" }), d = v({ [k]: NaN });
  if (!a.theme || a.theme[k] !== lo) clampWrong.push(k + " low");
  if (!b.theme || b.theme[k] !== hi) clampWrong.push(k + " high");
  if (!c.error || c.key !== k) clampWrong.push(k + " text accepted");
  if (!d.error || d.key !== k) clampWrong.push(k + " NaN accepted");
  if (JSON.stringify(BT.RANGES[k]) !== JSON.stringify(LIBX.RANGES[k])) clampWrong.push(k + " page range differs");
});
check("V1. every number is clamped to its range, the same in the page (" + Object.keys(LIBX.RANGES).join(", ") + "), and text or NaN is refused naming the key",
  clampWrong.length === 0 && ["glow_a_size", "glow_mid_size", "photo_zoom", "photo_x", "photo_blur", "photo_feather", "motion_speed", "motion_intensity", "glow_mid_alpha"].every(k => LIBX.RANGES[k]), clampWrong.join(", "));
const enumWrong = [["photo_fit", "stretch"], ["photo_fit", "Fill"], ["motion", "spin"], ["motion", ""], ["mid_auto", "yes"], ["glow_mid", "#FFF"], ["glow_mid", "red;}"],
  ["btn_mid", "var(--x)"], ["accent_a", "url(x)"], ["accent_mid", 255], ["chat_glow_mid", "#12345"]].filter(([k, bad]) => { const r = v({ [k]: bad }); return !r.error || r.key !== k; });
check("V2. a wrong fit, motion style, middle-tone switch or middle/accent colour is refused, naming the key (11 cases)", enumWrong.length === 0, enumWrong.map(x => x.join("=")).join(", "));
const good = v({ photo_fit: "custom", photo_zoom: 150, photo_x: 20, photo_y: 80, photo_blur: 6, photo_feather: 25, motion: "nebula", motion_speed: 2, motion_intensity: 1,
  glow_a_size: 60, glow_mid_alpha: 0.3, accent_a: "#ff7a18", mid_auto: false, glow_mid: "#123abc" }).theme;
check("V2. ... and good values are kept exactly", !!good && good.photo_fit === "custom" && good.photo_zoom === 150 && good.motion === "nebula" && good.motion_speed === 2 &&
  good.glow_a_size === 60 && good.accent_a === "#ff7a18" && good.glow_mid === "#123abc");
check("V3. the page reads a stored theme the same way: unknown enum values fall back to the default, numbers clamp",
  BT.normalTheme(full({ photo_fit: "stretch", motion: "spin", photo_blur: 99, glow_a_alpha: 7 })).photo_fit === "fill" &&
  BT.normalTheme(full({ motion: "spin" })).motion === D.motion && BT.normalTheme(full({ photo_blur: 99 })).photo_blur === 20 && BT.normalTheme(full({ glow_a_alpha: 7 })).glow_a_alpha === 1);

/* ── O. corner opacity and size ───────────────────────────────────────── */
console.log("\n══ O. corner opacity 0–100% and size ══");
/* The colour at a glow's centre over the noir middle, from the rule's own layer and the tokens. */
function centreOf(tok, which) {
  const layer = new RegExp("rgba\\(var\\(--bf-glow-" + which + "-rgb\\), var\\(--bf-glow-" + which + "-alpha\\)\\), transparent var\\(--bf-glow-" + which + "-reach\\)").test(BT.RULE);
  if (!layer) return null;
  const ch = (tok["--bf-glow-" + which + "-rgb"] || ruleRoot["--bf-glow-" + which + "-rgb"]).split(",").map(Number), al = Number(tok["--bf-glow-" + which + "-alpha"]);
  return ch.map(c => Math.round(al * c));
}
const zero = BT.tokensFor(full({ glow_a: "#ff7a18", glow_a_alpha: 0 }), null, ENG.win), one = BT.tokensFor(full({ glow_a: "#ff7a18", glow_a_alpha: 1 }), null, ENG.win);
check("O1. opacity 0 draws nothing: the glow's centre is the noir middle itself", sameJson(centreOf(zero, "a"), [0, 0, 0]), JSON.stringify(centreOf(zero, "a")));
check("O1. opacity 100 is solid: the glow's centre is the colour itself (#ff7a18)", sameJson(centreOf(one, "a"), [255, 122, 24]), JSON.stringify(centreOf(one, "a")));
const half = BT.tokensFor(full({ glow_b: "#6366f1", glow_b_alpha: 0.5 }), null, ENG.win);
check("O1. ... and the other corner the same: 50% is half the colour", sameJson(centreOf(half, "b"), [Math.round(0.5 * 99), Math.round(0.5 * 102), Math.round(0.5 * 241)]));
const sz = BT.tokensFor(full({ glow_a_size: 70, glow_b_size: 15 }), null, ENG.win);
check("O2. a corner's size is where its glow fades out (--bf-glow-a-reach 70%, -b 15%); at today's size no token is set",
  sz["--bf-glow-a-reach"] === "70%" && sz["--bf-glow-b-reach"] === "15%" && !("--bf-glow-a-reach" in defTok));
const studioRange = id => { const m = new RegExp("<input[^>]*id=\"" + id + "\"[^>]*>").exec(FILES[SETTINGS]); return m ? m[0] : ""; };
check("O3. the studio's Opacity sliders run 0–100% and its Size sliders 10–100%, for both corners and the centre glow",
  ["tsGlowAAlpha", "tsGlowBAlpha", "tsGlowMidAlpha"].every(id => /min="0" max="100"/.test(studioRange(id))) &&
  ["tsGlowASize", "tsGlowBSize", "tsGlowMidSize"].every(id => /min="10" max="100"/.test(studioRange(id))));
const bright = BT.readability(full({ glow_a: "#ffff00", glow_a_alpha: 1, glow_b: "#ffffff", glow_b_alpha: 1 }));
check("O4. full opacity is still protected: body text 7:1 and muted 4.5:1 at the brightest point (scrim " + bright.scrim + ")", bright.ratios.text >= 7 && bright.ratios.muted >= 4.5 && bright.scrim > 0);

/* ── F. the photo editor ──────────────────────────────────────────────── */
console.log("\n══ F. the photo editor: zoom, focal point, fit, blur, feathered edges, as CSS ══");
const URL_OK = "https://x.supabase.co/storage/v1/object/public/bf-public/theme-photos/" + UID + "/1700000000000.jpg";
const ph = x => BT.tokensFor(full(Object.assign({ middle: "photo", photo: "theme-photos/" + UID + "/1700000000000.jpg", photo_luma: 0.3 }, x)), URL_OK, ENG.win);
const fill = ph({}), fit = ph({ photo_fit: "fit" }), custom = ph({ photo_fit: "custom", photo_zoom: 180, photo_x: 20, photo_y: 75 });
check("F1. Fill sets no size or position (the rule's cover, centred); Fit whole is contain; Custom is the zoom as the photo's width",
  !("--bf-bg-size" in fill) && !("--bf-bg-pos" in fill) && fit["--bf-bg-size"] === "contain" && custom["--bf-bg-size"] === "180% auto");
check("F2. the focal point is the background position (20% 75%), and the rule places the photo by it",
  custom["--bf-bg-pos"] === "20% 75%" && /var\(--bf-bg-image\) var\(--bf-bg-pos, center\) \/ var\(--bf-bg-size, cover\) no-repeat/.test(BT.RULE));
const blur = ph({ photo_blur: 8 });
check("F3. blur 8 px is filter: blur(8px) on the photo layer, the layer grown 16 px past each edge so no soft rim shows",
  blur["--bf-bg-blur"] === "blur(8px)" && blur["--bf-bg-inset"] === "-16px" && /html::before \{\n[^}]*inset: var\(--bf-bg-inset, 0\);[^}]*filter: var\(--bf-bg-blur, none\);/.test(BT.RULE));
const fe = ph({ photo_feather: 30 });
const htmlLayers = (/html::before \{[\s\S]*?background:\n([\s\S]*?);\n/.exec(BT.RULE) || [])[1] || "";
check("F4. feathered edges 30% are four gradients from the backdrop colour to clear, one from each side, drawn over the photo and under the dim",
  fe["--bf-bg-feather"] === ["to right", "to left", "to bottom", "to top"].map(d0 => "linear-gradient(" + d0 + ", var(--bf-bg) 0%, transparent 30%)").join(", ") &&
  /^\s*linear-gradient\(rgba\(0, 0, 0, var\(--bf-bg-dim\)\)[^\n]*\n\s*var\(--bf-bg-feather, linear-gradient\(transparent, transparent\)\),\n\s*var\(--bf-bg-image\)/.test(htmlLayers), htmlLayers.slice(0, 200));
check("F5. the photo controls draw only with a photo: a colour middle sets none of them",
  ["--bf-bg-size", "--bf-bg-pos", "--bf-bg-blur", "--bf-bg-feather"].every(k => !(k in BT.tokensFor(full({ photo_fit: "custom", photo_zoom: 200, photo_x: 0, photo_blur: 5, photo_feather: 20 }), null, ENG.win))));
const clampP = v({ middle: "photo", photo: "theme-photos/" + UID + "/1700000000000.jpg", photo_zoom: 9999, photo_x: -40, photo_y: 140, photo_blur: 99, photo_feather: 80 });
const vu = LIBX.validateTheme(Object.assign(full({}), { middle: "photo", photo: "theme-photos/" + UID + "/1700000000000.jpg", photo_zoom: 9999, photo_x: -40, photo_y: 140, photo_blur: 99, photo_feather: 80 }), UID).theme;
check("F6. every photo number is clamped on the server (zoom 300, focal point 0 and 100, blur 20, feather 50) and the CSS follows",
  !!vu && vu.photo_zoom === 300 && vu.photo_x === 0 && vu.photo_y === 100 && vu.photo_blur === 20 && vu.photo_feather === 50 &&
  ph({ photo_fit: "custom", photo_zoom: 9999, photo_blur: 99 })["--bf-bg-size"] === "300% auto" && ph({ photo_blur: 99 })["--bf-bg-blur"] === "blur(20px)", JSON.stringify(clampP.error || ""));
const rPlain = BT.readability(full({ middle: "photo", photo: "x", photo_luma: 0.9, dim: 0.2 })), rSoft = BT.readability(full({ middle: "photo", photo: "x", photo_luma: 0.9, dim: 0.2, photo_blur: 20, photo_feather: 50 }));
check("F7. readability counts the dim and holds with blur and feathering (they only average the photo with itself and the darker backdrop): a bright photo is still protected to 7:1 / 4.5:1",
  rSoft.ratios.text >= 7 && rSoft.ratios.muted >= 4.5 && rSoft.dim >= rPlain.dim && rPlain.dim > 0.2);
const ST = FILES[STUDIO];
check("F8. the studio's focal point moves by arrow keys (2%, 10% with Shift) and +/- zooms by 10%, live; dragging sets it by pointer",
  /var step = e\.shiftKey \? 10 : 2;/.test(ST) && /e\.key === "ArrowLeft"\) editing\.photo_x = clampTo\("photo_x", editing\.photo_x - step\)/.test(ST) &&
  /e\.key === "ArrowDown"\) editing\.photo_y = clampTo\("photo_y", editing\.photo_y \+ step\)/.test(ST) &&
  /e\.key === "\+" \|\| e\.key === "="\) return \(e\.preventDefault\(\), zoomBy\(10\)\)/.test(ST) && /e\.key === "-" \|\| e\.key === "_"\) return \(e\.preventDefault\(\), zoomBy\(-10\)\)/.test(ST) &&
  /editing\.photo_fit = "custom";\n\s*editing\.photo_zoom = clampTo\("photo_zoom", editing\.photo_zoom \+ step\);\n\s*render\(\);/.test(ST) &&
  /pad\.addEventListener\("pointerdown"/.test(ST) && /pad\.addEventListener\("pointermove", function \(e\) \{ if \(dragging\) focusAt\(e\); \}\)/.test(ST) &&
  /id="tsFocus"[^>]*tabindex="0"/.test(FILES[SETTINGS]) && ["tsZoom", "tsBlur", "tsFeather", "tsDim"].every(id => studioRange(id)));

/* ── A. motion ────────────────────────────────────────────────────────── */
console.log("\n══ A. Alive corners: four styles, transform and opacity only, paused when hidden, off under reduced motion ══");
const KEYFRAMES = {};
BT.RULE.replace(/@keyframes ([\w-]+) \{\n([\s\S]*?)\n\}/g, (x, name, body) => { KEYFRAMES[name] = body; });
const STYLE_KF = { breathe: "bf-glow-drift", drift: "bf-glow-orbit", aurora: "bf-glow-aurora", nebula: "bf-glow-nebula" };
check("A1. the four styles, Breathe, Drift, Aurora and Nebula, each with its own keyframes", sameJson(BT.MOTIONS.slice().sort(), Object.keys(STYLE_KF).sort()) &&
  Object.keys(STYLE_KF).every(k => KEYFRAMES[STYLE_KF[k]]));
const propsWrong = [];
Object.keys(KEYFRAMES).forEach(name => KEYFRAMES[name].replace(/\{([^}]*)\}/g, (x, body) => {
  body.split(";").map(d0 => d0.trim()).filter(Boolean).forEach(d0 => { const p0 = d0.split(":")[0].trim(); if (p0 !== "transform" && p0 !== "opacity") propsWrong.push(name + ": " + p0); });
}));
check("A2. every keyframe of every style animates transform and opacity only (nothing that lays out or repaints the page)", propsWrong.length === 0 && Object.keys(KEYFRAMES).length >= 4, propsWrong.join(", "));
const aliveAll = []; BT.RULE.replace(/(:root\[data-bf-alive="1"\][^{]*body::before) \{([^}]*)\}/g, (x, sel, body) => { aliveAll.push({ sel, body }); });
/* The rules that set an animation (not the ones that stop it). */
const aliveRules = aliveAll.filter(r => /animation: bf-glow-/.test(r.body));
const outsideMedia = BT.RULE.split("@media (prefers-reduced-motion: reduce)")[0];
const animTargets = []; outsideMedia.replace(/([^{}\n]+)\{[^}]*animation(?:-name)?:\s*([\w-]+)/g, (x, sel, name) => { animTargets.push(sel.trim()); });
check("A2. ... and only the glow layer (body::before) moves; the page, its text and the photo stay put",
  animTargets.length >= 4 && animTargets.every(t => /body::before$/.test(t)), animTargets.join(" | "));
/* The largest movement at the default (k = 1): translate in %, rotate in deg, opacity dip. */
function amplitude(body) {
  let move = 0, turn = 0, dip = 0;
  body.replace(/calc\((-?[\d.]+)% \* var\(--bf-motion-k/g, (x, n) => { move = Math.max(move, Math.abs(Number(n))); });
  body.replace(/calc\((-?[\d.]+)deg \* var\(--bf-motion-k/g, (x, n) => { turn = Math.max(turn, Math.abs(Number(n))); });
  body.replace(/opacity: calc\(1 - ([\d.]+) \* var\(--bf-motion-k/g, (x, n) => { dip = Math.max(dip, Number(n)); });
  return { move, turn, dip };
}
const dur = {}; aliveRules.forEach(r => { const m = /animation: (bf-glow-[\w-]+) (\d+)s/.exec(r.body); if (m) dur[m[1]] = Number(m[2]); });
const weak = Object.keys(STYLE_KF).filter(k => { const a = amplitude(KEYFRAMES[STYLE_KF[k]]); return !(a.move >= 2.5 || a.turn >= 4) || a.dip < 0.12 || !(dur[STYLE_KF[k]] >= 15 && dur[STYLE_KF[k]] <= 45); })
  .map(k => k + " " + JSON.stringify(amplitude(KEYFRAMES[STYLE_KF[k]])) + " " + dur[STYLE_KF[k]] + "s");
check("A3. clearly visible at the default: each style moves the glows 2.5% or turns them 4°, dims them by 12% or more, on a 15–45 s cycle", weak.length === 0, weak.join("; "));
const tSpeed = BT.tokensFor(full({ alive: true, motion: "aurora", motion_speed: 2, motion_intensity: 0.3 }), null, ENG.win);
check("A4. Speed divides the cycle (calc(Ns / var(--bf-motion-speed, 1))) and Intensity scales every amplitude (--bf-motion-k, intensity over the default 0.6)",
  tSpeed["--bf-motion"] === "aurora" && tSpeed["--bf-motion-speed"] === "2" && tSpeed["--bf-motion-k"] === "0.5" &&
  aliveRules.length >= 4 && aliveRules.every(r => /animation-duration: calc\(\d+s \/ var\(--bf-motion-speed, 1\)\)/.test(r.body)));
check("A4. Breathe (the old drift) at the default speed and intensity sets no motion token: the old look, unchanged",
  ["--bf-motion", "--bf-motion-speed", "--bf-motion-k"].every(k => !(k in BT.tokensFor(full({ alive: true }), null, ENG.win))));
const hid = loadEngine(FILES[THEME], { hidden: true });
hid.BT.applyState({ default_theme_id: "t", page_themes: {}, themes: [{ id: "t", theme: full({ alive: true, motion: "drift" }) }] });
const pausedAtStart = hid.attrs["data-bf-motion-paused"] === "1" && hid.attrs["data-bf-motion"] === "drift";
hid.doc.hidden = false; (hid.listeners.visibilitychange || []).forEach(f0 => f0());
const resumed = !("data-bf-motion-paused" in hid.attrs);
hid.doc.hidden = true; (hid.listeners.visibilitychange || []).forEach(f0 => f0());
check("A5. paused while the tab is hidden: the page is marked paused, unmarked when it shows, marked again when hidden, and the CSS stops the animation there",
  pausedAtStart && resumed && hid.attrs["data-bf-motion-paused"] === "1" &&
  /:root\[data-bf-alive="1"\]\[data-bf-motion\]\[data-bf-motion-paused="1"\] body::before \{\n\s*animation-play-state: paused;/.test(BT.RULE),
  JSON.stringify(hid.attrs));
const media = (/@media \(prefers-reduced-motion: reduce\) \{\n([\s\S]*?)\n\}/.exec(BT.RULE) || [])[1] || "";
const stopped = media.split("\n").filter(l => /animation: none/.test(l)).map(l => l.trim().split(" {")[0]);
const moving = aliveRules.map(r => r.sel);
check("A6. off under reduced motion, in the CSS: every selector that animates is matched by a rule there that sets animation: none",
  moving.length >= 4 && moving.every(sel => stopped.some(st => st === sel || (/\[data-bf-motion\] body::before$/.test(st) && /\[data-bf-motion="[a-z]+"\] body::before$/.test(sel)) ||
    (st === ':root[data-bf-alive="1"] body::before' && sel === st))) && stopped.indexOf(':root[data-bf-alive="1"][data-bf-motion] body::before') !== -1 &&
    stopped.indexOf(':root[data-bf-alive="1"] body::before') !== -1, stopped.join(" | "));
const rmE = loadEngine(FILES[THEME], { reduce: true });
const rmTok = rmE.BT.tokensFor(full({ alive: true, motion: "nebula", motion_speed: 3 }), null, rmE.win);
rmE.BT.applyState({ default_theme_id: "t", page_themes: {}, themes: [{ id: "t", theme: full({ alive: true, motion: "nebula" }) }] });
check("A6. ... and in the tokens: --bf-alive 0, no style, no attribute", rmTok["--bf-alive"] === "0" && !("--bf-motion" in rmTok) && !("data-bf-motion" in rmE.attrs) && rmE.attrs["data-bf-alive"] !== "1" &&
  rmE.props["--bf-alive"] === "0", JSON.stringify(rmE.attrs));

/* ── E. live energy ───────────────────────────────────────────────────── */
console.log("\n══ E. BFTheme.setLiveEnergy(0..1) ══");
const le = loadEngine(FILES[THEME]);
const seen = [le.BT.setLiveEnergy(0.5), le.props["--bf-live-energy"], le.BT.setLiveEnergy(7), le.props["--bf-live-energy"], le.BT.setLiveEnergy(-3), le.props["--bf-live-energy"],
  le.BT.setLiveEnergy("0.4"), le.BT.setLiveEnergy(NaN), le.BT.setLiveEnergy(Infinity), le.BT.liveEnergy()];
check("E1. setLiveEnergy exists, clamps to 0..1 (7 is 1, -3 is 0), refuses what is not a number (0), and sets --bf-live-energy only above 0",
  typeof le.BT.setLiveEnergy === "function" && sameJson(seen, [0.5, "0.5", 1, "1", 0, undefined, 0, 0, 0, 0]), JSON.stringify(seen));
check("E2. the energy raises every style's amplitude: each keyframe scales by (1 + var(--bf-live-energy, 0))",
  Object.keys(STYLE_KF).every(k => { const b = KEYFRAMES[STYLE_KF[k]]; return (b.match(/var\(--bf-motion-k, 1\)/g) || []).length > 0 &&
    (b.match(/var\(--bf-motion-k, 1\)/g) || []).length === (b.match(/var\(--bf-motion-k, 1\) \* \(1 \+ var\(--bf-live-energy, 0\)\)/g) || []).length; }));

/* ── L. old themes load identically ───────────────────────────────────── */
console.log("\n══ L. a theme saved before Block 4d draws what it drew ══");
const oldD = OLD ? JSON.parse(JSON.stringify(OLD.BT.DEFAULT_THEME)) : {};
const LEGACY = [
  {}, { glow_a: "#ff7a18", glow_b: "#ff2e63", glow_a_alpha: 0.18, glow_b_alpha: 0.16 },
  { glow_a: "#6366f1", glow_b: "#f5c542", middle: "colour", bg: "#0a0a24", alive: true },
  { btn_a: "#ff7a18", btn_b: "#ff2e63", mist_core: "#22c55e", chat_glow_a: "#f97316", chat_glow_b: "#db2777", guide_a: "#fb923c", guide_b: "#f472b6", mark_a: "#fb923c", mark_b: "#f43f5e" },
  { match_all: true, glow_a: "#ff0000", glow_b: "#0000ff" },
  { glow_a: "#ffff00", glow_b: "#ffff00", glow_a_alpha: 0.5, glow_b_alpha: 0.5, btn_a: "#ffff00", btn_b: "#eeee00", guide_a: "#000010", mark_b: "#010101" },
  { middle: "photo", photo: "theme-photos/" + UID + "/1700000000000.jpg", photo_luma: 0.9, dim: 0.2, alive: true },
  { match_all: true, glow_a: "#34d399", glow_b: "#a855f7", alive: true, middle: "colour", bg: "#101820" }
];
const legacyWrong = [];
LEGACY.forEach((c, i) => {
  if (!OLD) return;
  const t = Object.assign({}, oldD, c);
  const was = JSON.stringify(OLD.BT.tokensFor(t, URL_OK, OLD.win)), now = JSON.stringify(BT.tokensFor(t, URL_OK, ENG.win));
  if (was !== now) legacyWrong.push(i + " as saved: " + now.slice(0, 160) + " vs " + was.slice(0, 160));
  const val = LIBX.validateTheme(t, UID);
  if (!val.theme) { legacyWrong.push(i + " refused: " + val.error); return; }
  if (LIBX.KEYS_4D.some(k => k in val.theme)) legacyWrong.push(i + " gained Block 4d keys when stored");
  if (JSON.stringify(BT.tokensFor(val.theme, URL_OK, ENG.win)) !== was) legacyWrong.push(i + " after the validator differs");
  if (!within(OLD.BT.readability(t), BT.readability(t))) legacyWrong.push(i + " readability differs");
});
check("L1. " + LEGACY.length + " themes saved before Block 4d: the new engine's tokens and readability are the old engine's (" + BEFORE + "), as saved and after the server's validator, which keeps them legacy",
  !!OLD && legacyWrong.length === 0, legacyWrong.slice(0, 3).join(" || "));
const leg = BT.normalTheme(Object.assign({}, oldD, { glow_a: "#ff7a18", glow_b: "#ff2e63", match_all: true }));
check("L2. a legacy theme's middles are its ends' midpoints and its accents the original, even under Match everything",
  leg.mid_auto === false && leg.glow_mid === BT.mixHex("#ff7a18", "#ff2e63", 0.5) && leg.btn_mid === BT.mixHex(leg.btn_a, leg.btn_b, 0.5) &&
  leg.accent_a === D.accent_a && leg.accent_b === D.accent_b);

console.log("\n" + (failures ? "CHECKS FAILED: " + failures + " of " + (passes + failures) : "ALL " + passes + " CHECKS PASSED") + (MUTATE ? "  (MUTATE=" + MUTATE + ")" : ""));
process.exit(failures ? 1 : 0);
