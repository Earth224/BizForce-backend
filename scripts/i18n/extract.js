"use strict";
/* LANG 2026-12-26: EVERY ENGLISH STRING A MEMBER CAN SEE. BEFORE: no such script.

     node scripts/i18n/extract.js <out.json>          (no network, no cost)

   Reads the frontend (every page but lessons, privacy and terms, and every script) and the backend's messages, and writes
     { strings: [{ en, files: [..], slots: n }], pages: { "home.html": ["scripts/x.js", ..] } }
   A sentence built from pieces ("Delete " + n + " posts?", or a template literal) is ONE string with numbered slots, so it is
   translated whole and its words can move. English inside markup is taken out of the markup. Code is left out: selectors,
   class names, addresses, CSS, ids, keys, event names, storage keys.

   The parsers: parse5 (already a dependency's dependency here) and Node's own acorn, reached with --expose-internals, which
   this file adds by starting itself again. The app itself never loads any of this. */
const fs = require("fs"), path = require("path"), cp = require("child_process");
if (require.main === module && !process.execArgv.includes("--expose-internals")) {
  const r = cp.spawnSync(process.execPath, ["--expose-internals", "--no-warnings", __filename].concat(process.argv.slice(2)), { stdio: "inherit" });
  process.exit(r.status === null ? 1 : r.status);
}
const REPO = path.resolve(__dirname, "../.."), FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(REPO, "../BizForce-fronyend");
const NOT_PAGES = ["lessons.html", "privacy.html", "terms.html"];
const NOT_SCRIPTS = /^(sw\.js|scripts\/i18n\.js)$|(^|\/)(node_modules|netlify|i18n|backup|\.git|\.netlify)(\/|$)|\.min\.js$/;
const O = "\uE000", C = "\uE001", CUT = "\uE002", SLOT = /\uE000(\d+)\uE001/g;   // a hole, and "markup stands here"

/* ── what is prose ── */
const CODE_WORDS = new Set(("GET POST PUT PATCH DELETE HEAD OPTIONS INPUT TEXTAREA SELECT BUTTON OPTION FORM SCRIPT STYLE IMG VIDEO AUDIO CANVAS SVG BODY HTML LINK SPAN DIV TABLE LABEL IFRAME " +
  "Bearer Content Authorization Accept Enter Escape Tab Backspace Spacebar Home End Delete Inter Arial Helvetica Georgia Roboto Verdana Menlo Consolas Function Object Array String Number Boolean Promise Error TypeError " +
  "Mozilla Safari Chrome Firefox Edge UTF AbortError NotAllowedError NotFoundError QuotaExceededError Infinity NaN GMT UTC").split(" "));
const STOP = /\b(toward|full|into|over|under|until|still|here|what|who|how|did|does|were|been|being|their|them|every|each|own|one|two|none|once|again|after|before|since|while|just|get|got|made|other|the|a|an|to|of|and|or|in|on|for|with|is|are|was|be|your|you|this|that|it|its|not|no|from|by|at|as|will|can|has|have|had|yet|per|more|my|our|we|me|all|any|if|when|than|only|now|up|out|off|new|day|days|ago|left)\b/i;
const letters = s => (s.replace(/\{\d+\}/g, "").match(/[A-Za-z]/g) || []).length;
function codeLike(s, sure) {
  const t = s.replace(/\{\d+\}/g, "").trim();
  if (sure && /^https?:\S+ \([a-z]+( [a-z]+)+\)$/.test(t)) return false;     // LANGF 2026-12-27: an address with words after it, in a box's hint, is words. BEFORE: taken for an address
  if (/^(https?:|data:|blob:|mailto:|tel:|javascript:|wss?:|\/\/|\.{0,2}\/[\w@{-]|[#.][\w-]+([\s.#:[>,]|$)|\[[\w-]+)/i.test(t) || /^[\w.+-]+@[\w-]+\.[\w.]+$/.test(t)) return true;
  if (/[{};]\s*[-\w]+\s*:|:\s*[^\s;]+;\s*[-\w]*(:|$)|!important|\bvar\(--|rgba?\(|=>|\bfunction\s*\(|\breturn\b.*[;(]|===|&&|\|\||\(max-width|\(min-width|prefers-|@media|@keyframes|translate[XYZ3]?\(|cubic-bezier|calc\(/.test(t)) return true;
  if (/^[<>]?[a-z][\w-]*="/.test(t) || /^[<>/"']+$/.test(t) || /\bease(-in)?(-out)?$/.test(t) || /^BEGIN:|^END:/.test(t)) return true;
  if (/^[-\d.,\s%MLHVCSQTAZmlhvcsqtaz]+$/.test(t) || /^[\d.]+(px|em|rem|vh|vw|s|ms|%|deg)\b/.test(t) || /^\d*\s*(solid|dashed|auto|none|flex|grid|block)\b/.test(t) || /^use strict$/.test(t)) return true;
  if (/^[\w-]+\/[\w.+*-]+(;|,|$)/.test(t) && !/\s/.test(t.split(/[;,]/)[0]) && !/^[A-Z][a-z]+\/[A-Z][a-z]+$/.test(t)) return true;
  if (/^[a-z]+([-_][a-z0-9]+)+$/i.test(t) && !/^[A-Z][a-z]+(-[a-z]+)+$/.test(t) && !(sure && /^[A-Z][a-z]*(-[A-Z][A-Za-z]*)+$/.test(t))) return true;                       // kebab, snake
  if (/^[a-z]+[A-Z]\w*$/.test(t) || /\w\.\w+\(|\w\(\)/.test(t) || /^--?[\w-]+$/.test(t) || /^[A-Z0-9]+_[A-Z0-9_]+$/.test(t)) return true;
  return false;
}
/* sure: the text goes straight to the screen (a text node, a label); then a lone lower-case word counts too. */
function prose(s, sure) {
  if (letters(s) < 2 || s.length > 1200) return false;
  if (/^(\{\d+\}|[\s\d.,:;!?%$+()\/·•|–—-])*$/.test(s)) return false;
  if (codeLike(s, sure)) return false;
  if (/Supabase SQL editor/.test(s)) return false;     // to the owner, about a migration: no member sees it, and no file of the app names the database (checkRlsEveryTable R4)
  const words = s.replace(/\{\d+\}/g, " ").split(/\s+/).filter(w => /[A-Za-z]/.test(w));
  if (!words.length) return false;
  if (sure) return !(words.length === 1 && /^(px|rem|ms|svg|png|jpe?g|mp[34]|webp)$/i.test(words[0]));
  if (/^\([a-z]{3,}\)$/.test(s.trim())) return true;     // "(open)"
  if (words.length === 1) { const w = words[0].replace(/[^A-Za-z]/g, ""); return s.trim() === words[0] || /\{\d+\}/.test(s) ? /^[A-Z][a-z]{2,}$/.test(w) && !CODE_WORDS.has(w) && /^[A-Z][a-z'’-]+[.!?…:,]?$/.test(words[0]) || /^[A-Z]{4,}$/.test(w) && !CODE_WORDS.has(w) && !/[_\d]/.test(s) || (/\{\d+\}/.test(s) && /^[a-z]{3,}[.!?]?$/i.test(words[0]) && /\s/.test(s)) : false; }
  if (words.every(w => /^[a-z][a-z0-9]*([-_][a-z0-9]+)+$/.test(w)) || (words.some(w => /^[.#][a-z-]+/.test(w)) && !(/^[A-Z]/.test(s.trim()) && STOP.test(s)))) return false;     // class lists, selectors (a sentence that names .docx or .txt is neither)
  if (words.filter(w => /[-_][a-z0-9]/.test(w) && /^[a-z]/.test(w)).length > words.length / 2) return false;
  if (/^[A-Z"“'‘(¿]|^\{\d+\}|^\d/.test(s.trim())) return true;
  return STOP.test(s) || /[.!?…]$/.test(s.trim());
}
const norm = s => s.replace(/\s+/g, " ").trim();

/* ── collecting ── */
const found = new Map();   // en -> Set of files
function add(raw, file, sure) {
  let n = 0; const seen = {};
  // only whole slots, numbered in order; blank ends, and slots standing at an end with no words between, are kept: they are part of the sentence
  if (/&(#\d+|#x[\da-f]+|[a-z]+\d*);/i.test(raw)) { p5 = p5 || require("parse5"); const t = p5.parseFragment(raw.replace(/</g, "&lt;")); raw = (t.childNodes || []).map(c => c.value || "").join(""); }
  let s = norm(raw.split(O).join("\uE003").split(C).join("\uE004"));
  s = s.replace(/\uE003(\d+)\uE004/g, (m, k) => "{" + (k in seen ? seen[k] : (seen[k] = n++)) + "}");
  if (/[\uE000-\uE004]/.test(s) || !prose(s, sure)) return;
  if (!found.has(s)) found.set(s, new Set());
  found.get(s).add(file);
}
const ATTRS = ["placeholder", "title", "aria-label", "alt"];
let p5 = null;
function markup(html, file, isPage, onScript, emit) {
  p5 = p5 || require("parse5");
  const root = isPage ? p5.parse(html) : p5.parseFragment(html);
  (function go(n) {
    if (n.nodeName === "script") { if (onScript) { const a = Object.fromEntries((n.attrs || []).map(x => [x.name, x.value])); onScript(a, (n.childNodes || []).map(c => c.value || "").join("")); } return; }
    if (n.nodeName === "style" || n.nodeName === "noscript") return;
    if (n.nodeName === "#text") { emit(n.value, true); return; }
    const at = {}; (n.attrs || []).forEach(a => { at[a.name] = a.value; });
    ATTRS.forEach(a => { if (at[a]) emit(at[a], true); });
    if (n.nodeName === "input" && /^(button|submit|reset)$/.test(at.type || "") && at.value) emit(at.value, true);
    if (n.nodeName === "meta") return;
    (n.childNodes || []).forEach(go); if (n.content) go(n.content);
  })(root);
}

/* ── JavaScript ── */
const SURE_PROPS = new Set(["textContent", "innerText", "placeholder", "title", "alt", "ariaLabel", "label", "text", "sub", "subtitle", "heading", "hint", "note", "desc", "description", "message", "msg", "body", "detail", "cta", "caption", "empty", "tip", "question", "answer", "q", "a", "why", "what", "line", "lead", "help", "unit"]);
const HTML_PROPS = new Set(["innerHTML", "outerHTML", "insertAdjacentHTML", "srcdoc"]);
const NOT_PROPS = new Set(["className", "id", "type", "href", "src", "key", "cssText", "name", "htmlFor", "method", "mode", "cache", "credentials", "action", "icon", "color", "colour", "bg", "background", "fill", "stroke", "path", "d", "url", "route", "tag", "cls", "kind", "event", "locale", "timeZone", "font", "fontFamily", "accept", "rel", "target", "role", "slug", "code", "status", "family", "sel", "selector", "attr", "prop", "accent", "headers", "viewBox", "agent_type", "agentType"]);
const NOT_CALLS = /^(querySelector|querySelectorAll|closest|matches|getElementById|getElementsByClassName|getElementsByTagName|createElement|createElementNS|addEventListener|removeEventListener|dispatchEvent|getItem|setItem|removeItem|add|remove|toggle|contains|getAttribute|removeAttribute|hasAttribute|getPropertyValue|setProperty|removeProperty|indexOf|lastIndexOf|includes|startsWith|endsWith|split|replace|replaceAll|match|test|require|fetch|importScripts|matchMedia|getContext|log|warn|error|info|debug|CustomEvent|Event|RegExp|Set|getComputedStyle|hasOwnProperty|call|charAt|localeCompare|define|animate|toLocaleString|toLocaleDateString|toLocaleTimeString|DateTimeFormat|NumberFormat|get|has|delete|postMessage|open)$/;
/* ["one ", "two"].join("") is one text; plural(n, "visit", "visits") is "{n} visit" or "{n} visits" */
const joined = n => n.type === "CallExpression" && n.callee.type === "MemberExpression" && n.callee.property.name === "join" && n.callee.object.type === "ArrayExpression" && n.arguments.length === 1 && n.arguments[0].type === "Literal" && typeof n.arguments[0].value === "string" && n.callee.object.elements.every(e => e && e.type !== "SpreadElement") && n.callee.object.elements.some(e => stringy(e));
const plural = n => n.type === "CallExpression" && /^(plural|pluralise|pluralize|countOf|many)$/i.test(n.callee.name || (n.callee.property && n.callee.property.name) || "") && n.arguments.length >= 2 && n.arguments.slice(1, 3).every(a => a.type === "Literal" && typeof a.value === "string" && /^[a-z]/i.test(a.value));
const stringy = n => n && (n.type === "Pieces" || joined(n) || plural(n) || (n.type === "Literal" && typeof n.value === "string") || n.type === "TemplateLiteral" || (n.type === "BinaryExpression" && n.operator === "+" && (stringy(n.left) || stringy(n.right))) ||
  (n.type === "ConditionalExpression" && (stringy(n.consequent) || stringy(n.alternate))) || (n.type === "LogicalExpression" && stringy(n.right)));
let acorn = null;
function script(src, file, backend) {
  acorn = acorn || require("internal/deps/acorn/acorn/dist/acorn");
  let ast; const opt = t => ({ ecmaVersion: "latest", sourceType: t, allowReturnOutsideFunction: true, allowHashBang: true, allowAwaitOutsideFunction: t === "script" });
  try { ast = acorn.parse(src, opt("script")); } catch (e) { try { ast = acorn.parse(src, opt("module")); } catch (e2) { problems.push(file + ": " + e.message); return; } }
  const done = new Set();

  /* one text expression: static words and holes, then its choices (a ? "x" : "y") spelled out where they stand */
  function text(node, sure, html) {
    const holes = []; let k = 0;
    const flat = n => {
      done.add(n);
      if (n.type === "Literal") return typeof n.value === "string" ? n.value : typeof n.value === "number" ? String(n.value) : hole(n);
      if (n.type === "TemplateLiteral") { let s = ""; n.quasis.forEach((q, i) => { s += q.value.cooked === null ? "" : q.value.cooked; if (n.expressions[i]) s += flat(n.expressions[i]); }); return s; }
      if (n.type === "BinaryExpression" && n.operator === "+" && (stringy(n.left) || stringy(n.right) || n.left.type === "BinaryExpression")) return flat(n.left) + flat(n.right);
      if (n.type === "Pieces") return n.parts.map(p => (typeof p === "string" ? p : hole(p))).join("");
      if (joined(n)) return n.callee.object.elements.map(e => (stringy(e) || e.type === "BinaryExpression" ? flat(e) : hole(e))).join(n.arguments[0].value);
      if (plural(n)) { const w = n.arguments.slice(1, 3).map(a => { done.add(a); return a.value; }); if (w.length === 1) w.push(w[0] + "s"); return hole(n, w.map(x => ({ type: "Pieces", parts: [n.arguments[0], " " + x] }))); }
      if (n.type === "ConditionalExpression" && stringy(n)) return hole(n, [n.consequent, n.alternate]);
      if (n.type === "LogicalExpression" && stringy(n.right)) return hole(n, [n.left, n.right]);
      return hole(n);
    };
    const hole = (n, alts) => { const id = k++; holes[id] = { n, alts: alts || null }; return O + id + C; };
    const whole = flat(node), isHtml = html || /<\/?[a-z][^>]*>?/i.test(whole) && /[<>]/.test(whole);
    const spell = (s, sureHere, depth) => {
      // a choice with markup in it cannot be spelled out inside a text: the text is cut there and the choice is read on its own
      const m = [...s.matchAll(SLOT)].map(x => Number(x[1])).filter(i => holes[i].alts && !holes[i].fixed);
      if (!m.length || depth > 4) return add(s, file, sureHere);
      const i = m[0], h = holes[i], at = O + i + C;
      h.alts.forEach(a => { if (a.type === "Literal" && a.value === null) return; const t = flat(a); if (/<[a-z!/]/i.test(t)) { s.split(at).forEach(p => spell(p, sureHere, depth + 1)); sub.push(a); } else if (t === at) add(s, file, sureHere); else spell(s.split(at).join(t), sureHere, depth + 1); });
      h.used = true;
    };
    const sub = [];
    if (isHtml) {
      // the markup may begin inside a tag (a piece of a longer build): cut to the first ">" when that comes before any "<"
      const lt = whole.indexOf("<"), gt = whole.indexOf(">"); const cut = gt !== -1 && (lt === -1 || gt < lt) && /^[^<>]*["']?\s*[^<>]*>/.test(whole) && /["'=]/.test(whole.slice(0, gt)) ? whole.slice(gt + 1) : whole;
      const w = cut.replace(/<(\/?)\uE000\d+\uE001/g, "<$1x-tag");   // a tag whose name is a hole
      markup(w, file, false, null, (t, s) => { if (/[a-z-]+="[^"]*$/i.test(t) && !/\s/.test(t.trim())) return; spell(t, s, 0); });
    } else spell(whole, sure, 0);
    holes.forEach(h => { if (h.alts) h.alts.forEach(a => { if (!h.used && stringy(a)) sub.push(a); else if (!stringy(a)) walk(a, null, null); }); const rest = h.n; if (rest.type === "ConditionalExpression") walk(rest.test, null, null); else if (!h.alts) walk(rest, null, null); });
    [...new Set(sub)].forEach(a => text(a, sure || isHtml, false));
  }

  function context(node, parent, key) {     // null: leave it; true: goes to the screen; false: perhaps
    if (!parent) return false;
    const p = parent, prop = m => m && m.type === "MemberExpression" ? (m.computed ? (m.property.type === "Literal" ? m.property.value : null) : m.property.name) : null;
    if (p.type === "BinaryExpression" && /^([!=]==?|in|instanceof|[<>]=?)$/.test(p.operator)) return null;
    if (p.type === "SwitchCase" && p.test === node) return null;
    if (p.type === "MemberExpression" && p.property === node) return null;
    if (p.type === "ImportDeclaration" || p.type === "ExportNamedDeclaration" || p.type === "ExpressionStatement") return null;
    if (p.type === "Property") { if (p.key === node && !p.computed) return null; const k2 = p.key.name || p.key.value; if (backend) return BACK_KEYS.has(k2) ? true : null; return NOT_PROPS.has(k2) ? (k2 === "name" || k2 === "status" || k2 === "role" || (node.type === "Literal" && /^[A-Z][A-Za-z'’-]* [\w'’ -]+$/.test(node.value) && !/font/i.test(k2)) ? false : null) : SURE_PROPS.has(k2) ? true : false; }
    if (p.type === "AssignmentExpression") { const k2 = prop(p.left); if (backend) return null; if (k2 && (NOT_PROPS.has(k2) || (p.left.object.type === "MemberExpression" && /^(style|dataset)$/.test(prop(p.left.object) || "")))) return null; return k2 && SURE_PROPS.has(k2) && k2.length > 2 ? true : false; }
    if (p.type === "CallExpression" || p.type === "NewExpression") {
      const c = p.callee, nm = prop(c) || c.name || "", i = p.arguments.indexOf(node);
      if (backend) return null;
      if (nm === "setAttribute") return i === 1 && p.arguments[0].type === "Literal" ? (ATTRS.includes(p.arguments[0].value) ? true : null) : null;
      if (/^(createTextNode|alert|confirm|prompt|toast|say|notify|showToast|setStatus|status|flash|announce|fillText)$/i.test(nm)) return true;
      if (/^(escapeHtml|esc)$/.test(nm) && node.type === "LogicalExpression" && node.operator === "||" && node.right.type === "Literal") return true;     // LANGF 2026-12-27: escapeHtml(item.unit || "unit"): what stands in for a missing value goes to the screen. BEFORE: a lone lower-case word there was missed
      if (nm === "Error") return false;
      if (NOT_CALLS.test(nm) && !(nm === "replace" && i === 1) && !(nm === "call" && i > 0) && !(nm === "add" && !/classList/.test(src.slice(c.start, c.end)))) return null;
      return false;
    }
    if (backend) return null;
    return false;
  }

  /* the backend: only the words of an answer (res.json, and what a lib function returns to be answered), never a prompt or a log */
  const BACK_KEYS = new Set(["error", "message", "title", "label", "detail", "note", "hint", "heading", "sub", "why", "cta", "button"]);
  function walk(node, parent, key) {
    if (!node || typeof node.type !== "string") return;
    if (stringy(node) && !done.has(node)) {
      const ctx = context(node, parent, key);
      if (ctx === null) { done.add(node); if (node.type !== "Literal") kids(node); return; }
      text(node, ctx, parent && parent.type === "AssignmentExpression" && parent.left.type === "MemberExpression" && HTML_PROPS.has(parent.left.property.name));
      return;
    }
    kids(node);
  }
  function kids(node) { for (const k in node) { if (k === "type" || k === "start" || k === "end") continue; const v = node[k]; if (Array.isArray(v)) v.forEach(x => { if (x && x.type) walk(x, node, k); }); else if (v && typeof v.type === "string") walk(v, node, k); } }
  walk(ast, null, null);
}

/* words the code puts together from data: the days and months of a date, and the states and kinds a record can be in */
const EXTRA = ("January February March April May June July August September October November December Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec Sunday Monday Tuesday Wednesday Thursday Friday Saturday Sun Mon Tue Wed Thu Fri Sat " +
  "All Last Call MID Lvl pending approved rejected executed failed draft scheduled sent posted published paused active inactive completed cancelled expired queued running open closed paid unpaid refunded shipped delivered private public unlisted meeting reminder appointment today yesterday tomorrow " +
  "sales executive store oracle publicist operations ads reputation social broker community analytics influencer content mailbox").split(" ")     // LANGF 2026-12-27: the last line, the agents' names as the server writes them on a card. BEFORE: English
  .concat(["on, on, on", "on, on, off", "on, off, on", "on, off, off", "off, on, on", "off, on, off", "off, off, on", "off, off, off", "Reply to",     // LANGF 2026-12-27: a TikTok post's three settings, put together from "on" and "off". BEFORE: English
    "Welcome back, {0}", "Welcome, {0}", "just now", "{0} customers", "{0} customer", "{0} campaigns", "{0} campaign", "{0} purchases", "{0} purchase", "{0} minutes ago", "{0} minute ago", "{0} hours ago", "{0} hour ago", "{0} days ago", "{0} day ago", "3x/week", "$199 / month", "App language above sets the interface.",
    "Sets the language Termaximus and your agents write in. App language above sets the interface. Left on the default, Termaximus answers in whatever language you write to him in — but the daily invocation and the page insights never see anything you wrote, so choosing a language here is what makes those two speak it as well."]);

/* LANGF 2026-12-27: a store change as its card says it (proposals.html storeChangeText), whole for each store and for a price or a stock,
   so nothing of the sentence is left inside a slot. BEFORE: "Change {0} {1} in your {2}store": "price" stayed English and the store's name stood in the wrong place. */
["price", "stock"].forEach(w => ["", "Shopify ", "WooCommerce ", "Etsy ", "Amazon "].forEach(p => EXTRA.push("Change {0} " + w + " in your " + p + "store from {1} to {2}"))); EXTRA.push("Change {0} stock in your Shopify store from {1} to {2} at {3}");

/* GIFT 2026-12-28: a gift's chat line comes from the server whole (lib/liveGiftClaims.js), with its name inside. BEFORE: neither was known */
EXTRA.push("sent {0} ({1})", "sent {0} x{1} ({2})");
/* BAGF 2026-12-28: the bag's refusal is kept in a table (lib/liveRoom.js MESSAGES), which this reads no words from. BEFORE: not known */
/* FT 2026-12-30: and every other line of that table (comments, tips, pinned products, the bag): this is where the Live's answers are kept. BEFORE: bagUsdOnly
   alone, so 22 of them were English in every language */
Object.values(require(path.join(REPO, "lib/liveRoom.js")).MESSAGES).forEach(m => { if (typeof m === "string" && !EXTRA.includes(m)) EXTRA.push(m); });
/* MUSIC 2026-12-31: a sound's answers (lib/sounds.js keeps them in a table too) and its credit, one whole sentence with the names in it. BEFORE: no sounds */
Object.entries(require(path.join(REPO, "lib/sounds.js")).MESSAGES).forEach(([, m]) => { if (!EXTRA.includes(m)) EXTRA.push(m); });
EXTRA.push("Credit: \"{0}\" by {1}, licensed {2}.", "Credit: \"{0}\" by {1}, CC0, free for any use.", "Original sound by {0}. Only they can use it.", "{0} posts", "1 post", "playing", "to", "of");
/* GIFT 2026-12-28: the eight gifts' names are names: never translated, so never sent. BEFORE: there were none */
const GIFTS = ["Spark", "Black Opal", "Orbit", "Gold Crown", "Pyramid", "Black Sun", "BLACK SUN", "Phoenix", "Cash Blaster"], GIFTS_IN = "scripts/bf-live-gifts.js";

/* ── the files ── */
const problems = [];
function listed(dir, exts) { return cp.execFileSync("git", ["-C", dir, "ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8", maxBuffer: 64 << 20 }).split("\n").filter(f => exts.test(f) && fs.existsSync(path.join(dir, f))); }
function run() {
  found.clear(); problems.length = 0;
  const all = listed(FE, /\.(html|js)$/), pages = {}, uses = {}, names = {};
  const scripts = all.filter(f => /\.js$/.test(f) && !NOT_SCRIPTS.test(f)); scripts.forEach(f => { names[path.posix.basename(f)] = f; });
  const refs = src => { const s = new Set(); for (const m of src.matchAll(/([\w.-]+\.js)\b/g)) if (names[m[1]]) s.add(names[m[1]]); return s; };
  all.filter(f => /\.html$/.test(f) && !NOT_SCRIPTS.test(f) && !NOT_PAGES.includes(f)).forEach(f => {
    const html = fs.readFileSync(path.join(FE, f), "utf8"); uses[f] = refs(html);
    markup(html, f, true, (attrs, code) => { if (code.trim() && !/json|importmap|template/.test(attrs.type || "")) script(code, f, false); }, (t, sure) => add(t, f, sure));
  });
  scripts.forEach(f => { const src = fs.readFileSync(path.join(FE, f), "utf8"); uses[f] = refs(src); uses[f].delete(f); script(src, f, false); });
  Object.keys(uses).filter(f => /\.html$/.test(f)).forEach(f => { const seen = new Set(), todo = [...uses[f]]; while (todo.length) { const s = todo.pop(); if (seen.has(s)) continue; seen.add(s); (uses[s] || []).forEach(x => todo.push(x)); } pages[f] = [...seen].sort(); });
  ["server.js"].concat(fs.readdirSync(path.join(REPO, "lib")).filter(f => /\.js$/.test(f)).map(f => "lib/" + f)).forEach(f => script(fs.readFileSync(path.join(REPO, f), "utf8"), "backend/" + f, true));
  require(path.join(REPO, "lib/appLanguages.js")).RESET_SENTENCES.forEach(s => { if (!found.has(s)) found.set(s, new Set()); found.get(s).add("backend/lib/appLanguages.js"); });
  EXTRA.forEach(s => { if (!found.has(s)) found.set(s, new Set(["scripts/bf-hq.js"])); });
  GIFTS.forEach(n => { const f = found.get(n); if (f && f.delete(GIFTS_IN) && !f.size) found.delete(n); });     // GIFT 2026-12-28: kept only where another file says the word
  const strings = [...found].map(([en, f]) => ({ en, files: [...f].sort(), slots: (en.match(/\{\d+\}/g) || []).length })).sort((a, b) => (a.en < b.en ? -1 : 1));
  return { strings, pages, problems: problems.slice() };
}
module.exports = { run, prose, NOT_PAGES };
if (require.main === module) {
  const r = run(), out = process.argv[2]; if (out) fs.writeFileSync(out, JSON.stringify(r));
  const only = r.strings.filter(s => s.files.every(f => /^backend/.test(f)));
  console.log(r.strings.length + " strings (" + r.strings.filter(s => s.slots).length + " with slots), " + only.length + " of them only the backend's; " + r.strings.reduce((n, s) => n + s.en.length, 0) + " characters; " + Object.keys(r.pages).length + " pages; files that could not be read: " + (r.problems.join(" | ") || "none"));
}
