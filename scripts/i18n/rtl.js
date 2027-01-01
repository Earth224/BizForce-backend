"use strict";
/* LANG 2026-12-26: THE ARABIC LAYOUT, css/bf-rtl.css, MADE FROM THE APP'S OWN CSS (spec-24). BEFORE: no such script.

     node scripts/i18n/rtl.js            writes the frontend's css/bf-rtl.css       (no network, no cost)
     node scripts/i18n/rtl.js --check    writes nothing; exit 1 if it would change

   Reads css/*.css, every page's <style> and the CSS inside every script, takes the rules that name a side (left, right, a
   four-value margin, padding, radius, text-align, a sideways slide) and writes each one's mirror under html[dir="rtl"], in the
   same order and inside the same @media. A page's own rules are held to that page ([data-i18n-page], set by scripts/i18n.js), at
   no extra weight (:where), so the order between rules stays what it is in English. English never loads this file.
   THE SAME WEIGHT FOR BOTH SIDES OF A QUARREL: html[dir="rtl"] makes a mirrored rule heavier than the plain rules around it, so a
   rule that names no side but sets the same thing on the same element (open against closed, centred, none) is written again as it
   is, in its own place in the order (again() below). Without that, a panel mirrored shut could never be opened.
   LEFT AS THEY ARE: things drawn or placed by hand, where a side is a place and not a reading direction (charts, the orbit, a
   card's face, the book and document editors, the crop box, the boombox): KEEP below. The parts written by hand are at the end. */
const fs = require("fs"), path = require("path"), cp = require("child_process");
if (require.main === module && !process.execArgv.includes("--expose-internals")) {
  const r = cp.spawnSync(process.execPath, ["--expose-internals", "--no-warnings", __filename].concat(process.argv.slice(2)), { stdio: "inherit" });
  process.exit(r.status === null ? 1 : r.status);
}
const FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(__dirname, "../../../BizForce-fronyend"), OUT = path.join(FE, "css/bf-rtl.css");
const NOT = /^(lessons|privacy|terms|google\w+)\.html$|^scripts\/i18n\.js$|^css\/bf-rtl\.css$/, HOLE = "\uE000";
// GIFT 2026-12-28: + .bfgx, the gifts' effects: placed by hand, their one Arabic rule is their own (.is-rtl). BEFORE: not there
/* MUSIC 2026-12-31: + .sn-box, Upload Track's two boxes: a tick is drawn the same way in every language. BEFORE: not there */
const KEEP = /\.sn-box|\.bfgx[ .{]|\.bfgx$|\.bfm-(gn|note|icon)|\.bbx|#bbx|\.cover-|#cover|\.wrap-(thumb|tile-art)|\.editor|#editor|crop|\.orbit|#orbit|\.cel-|#cel|sigil|natal|zodiac|constell|\.star\b|-star\b|shoot|comet|\.mist|#tmx-(root|mist|star|orb)|\.trim|\.spine|\.safe|\.bfst-(el|stage|media)|\.bfid-|\.card-(preview|face|front|back|video|photo|qr|texture|gradient|contact|name|job|tagline|company|glass)|\.bizcard|body::(before|after)|#p[A-Z]|gridstack|canvas|scrollbar|marquee|ticker/i;
const BRAND = /brand|logo|wordmark|title-name/i;

/* ── reading css ── */
function parse(css) {
  const out = []; css = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/<\/?style[^>]*>/g, ""); let i = 0;
  (function block(at, end) {
    while (i < css.length) {
      const o = css.indexOf("{", i), c = css.indexOf("}", i), s = css.indexOf(";", i);
      if (c !== -1 && (o === -1 || c < o) && (s === -1 || c < s || end)) { i = c + 1; if (end) return; continue; }
      if (s !== -1 && s < o) { i = s + 1; continue; }   // @import, @charset
      if (o === -1) { i = css.length; return; }
      const head = css.slice(i, o).trim(); i = o + 1;
      if (/^@(media|supports|layer|container)/i.test(head)) { block(at.concat(head.replace(/\s+/g, " ")), true); continue; }
      if (/^@/.test(head)) { let d = 1; while (i < css.length && d) { if (css[i] === "{") d++; else if (css[i] === "}") d--; i++; } continue; }   // keyframes, font-face
      const e = css.indexOf("}", i); if (e === -1) return; out.push({ at, sel: head.replace(/\s+/g, " "), body: css.slice(i, e) }); i = e + 1;
    }
  })([], false);
  return out;
}
function split(s, ch) { const out = []; let d = 0, q = "", cur = ""; for (const x of s) { if (q) { if (x === q) q = ""; } else if (x === '"' || x === "'") q = x; else if (x === "(") d++; else if (x === ")") d--; if (!q && !d && (ch === " " ? /\s/.test(x) : x === ch)) { if (cur.trim()) out.push(cur.trim()); cur = ""; } else cur += x; } if (cur.trim()) out.push(cur.trim()); return out; }

/* ── the mirror of one rule's declarations ── */
const swap = v => v.replace(/\b(left|right)\b/g, x => (x === "left" ? "right" : "left"));
function mirror(sel, body, before) {   // before(margin|padding, side): what the app's other rules give that side of the same thing, or null
  const list = split(body, ";").map(d => { const c = d.indexOf(":"); let p = d.slice(0, c).trim().toLowerCase(), v = d.slice(c + 1).trim(); const imp = /\s*!important$/i.test(v); return { p, v: v.replace(/\s*!important$/i, ""), i: imp ? " !important" : "" }; }).filter(d => d.p && d.v && /^[-a-z]+$/.test(d.p));
  const last = {}, out = [], put = (p, v, i) => out.push(p + ":" + v + (i || "")); list.forEach(d => { last[d.p] = d; });
  const known = d => d && !d.v.includes(HOLE);
  // where it stands
  const L = last.left, R = last.right;
  if ((L || R) && (!L || known(L)) && (!R || known(R)) && !(L && R && L.v === R.v) && !/^50(%|vw)$/.test((L || R).v) && !/^calc\(50%/.test((L || R).v)) { put("left", R ? R.v : "auto", (R || L).i); put("right", L ? L.v : "auto", (L || R).i); }
  // margins, paddings, borders
  [["margin", ""], ["padding", ""], ["border", ""], ["border", "-width"], ["border", "-color"], ["border", "-style"], ["scroll-margin", ""], ["scroll-padding", ""]].forEach(([a, z]) => {
    const l = last[a + "-left" + z], r = last[a + "-right" + z]; if (!l && !r) return; if ((l && !known(l)) || (r && !known(r)) || (l && r && l.v === r.v)) return;
    let base = null; const sh = last[a]; if (sh && known(sh) && (a === "margin" || a === "padding")) { const v = split(sh.v, " "); base = v[3] !== undefined ? null : v[1] || v[0]; }
    if (!sh && before && (a === "margin" || a === "padding") && !(l && r)) { base = before(a, l ? "right" : "left"); if (base === null && a === "padding" && !/input|select|textarea|button|btn|field/i.test(compounds(split(sel, ",")[0]).pop().filter(x => x[0] !== ":").join(""))) base = "0"; }
    const whole = a === "border" && !z && known(last.border) ? last.border.v : null, bare = d => d && /^(0(px)?|none)$/.test(d.v);
    const none = a === "padding" ? base || (/(^|[\s-])(ul|ol|li|list)\b/.test(sel) ? "0" : null) : a === "border" ? (z ? null : whole || (bare(l || r) ? null : "0")) : base || "0";
    if (r) put(a + "-left" + z, r.v, r.i); else if (none !== null) put(a + "-left" + z, none, l.i);
    if (l) put(a + "-right" + z, l.v, l.i); else if (none !== null) put(a + "-right" + z, none, r.i);
  });
  ["margin", "padding", "inset", "border-width", "border-color", "border-style"].forEach(p => { const d = last[p]; if (!known(d)) return; const v = split(d.v, " "); if (v.length === 4 && v[1] !== v[3]) out.unshift(p + ":" + [v[0], v[3], v[2], v[1]].join(" ") + d.i); });
  const rad = last["border-radius"]; if (known(rad) && rad.v.indexOf("/") === -1) { const v = split(rad.v, " "); if (v.length > 1) { const [a, b, c, d] = [v[0], v[1], v[2] || v[0], v[3] || v[1]]; if (a !== b || c !== d) put("border-radius", [b, a, d, c].join(" "), rad.i); } }
  [["border-top-left-radius", "border-top-right-radius"], ["border-bottom-left-radius", "border-bottom-right-radius"]].forEach(([a, b]) => { const l = last[a], r = last[b]; if ((!l && !r) || (l && r && l.v === r.v) || (l && !known(l)) || (r && !known(r))) return; if (r) put(a, r.v, r.i); if (l) put(b, l.v, l.i); if (!r && l && last["border-radius"]) put(a, split(last["border-radius"].v, " ")[0], l.i); if (!l && r && last["border-radius"]) put(b, split(last["border-radius"].v, " ")[0], r.i); });
  ["text-align", "float", "clear", "transform-origin", "justify-content", "background-position"].forEach(p => { const d = last[p]; if (known(d) && /\b(left|right)\b/.test(d.v)) put(p, swap(d.v), d.i); });
  if (known(last.background) && /(^|[\s,])(left|right) [\d.]+(px|em|rem)/.test(last.background.v)) { const m = /(left|right) [\d.]+(px|em|rem)( [\w.%]+)?/.exec(last.background.v); put("background-position", swap(m[0]), last.background.i); }
  // a sideways slide, and a ring that fills the other way
  const t = last.transform, mid = (L && /50%/.test(L.v)) || (R && /50%/.test(R.v)); if (known(t)) {
    const two = /^translate(3d)?\(\s*(calc\(-1 \* |-)?/.exec(t.v), arg = two && split(t.v.slice(t.v.indexOf("(") + 1, t.v.lastIndexOf(")")), ",");   // translate(x, y): a panel that waits outside its edge
    if (two && !mid && arg.length > 1 && !/^(0(px|%)?|-?50%)$/.test(arg[0]) && t.v.trim().endsWith(")") && !/\)\s+\w+\(/.test(t.v)) { const x = arg[0]; put("transform", "translate" + (two[1] || "") + "(" + [/^calc\(-1 \* /.test(x) ? x.replace("calc(-1 * ", "calc(1 * ") : /^-/.test(x) ? x.slice(1) : /^[\d.]/.test(x) ? "-" + x : "calc(-1 * " + x + ")"].concat(arg.slice(1)).join(", ") + ")", t.i); }
    else if (!mid && /\btranslateX\(\s*-?[\d.]+/.test(t.v) && !/translateX\(\s*-?50%/.test(t.v)) put("transform", t.v.replace(/translateX\(\s*(-?)([\d.]+)/g, (m, s, n) => "translateX(" + (s || Number(n) === 0 ? "" : "-") + n), t.i);
    else if (/^rotate\(-90deg\)$/.test(t.v) && /svg|ring|circle|gauge|progress|donut/i.test(sel)) put("transform", "rotate(-90deg) scaleY(-1)", t.i);
  }
  const ls = last["letter-spacing"]; if (known(ls) && !BRAND.test(sel) && !/^(-|0(?!\.)|normal|inherit|\.0[012]|0\.0[012])/.test(ls.v)) put("letter-spacing", ".02em", ls.i);   // wide letters pull Arabic apart
  return out;
}

/* the app's shorthands, to know what the other side had: a rule answers for another when each of its parts is in the other's selector */
const compounds = s => split(s.replace(/\s*[>+~]\s*/g, " "), " ").map(c => c.match(/^[a-z][\w-]*|[#.][\w-]+|\[[^\]]*\]|::?[\w-]+(\((?:[^()]|\([^()]*\))*\))?/gi) || []);
function sides(shorts, page) { return sel => (prop, side) => { const me = compounds(split(sel, ",")[0]), end = me[me.length - 1] || []; let best = null, n = -1;
  shorts.forEach(x => { if (x.prop !== prop || (x.page && page && x.page !== page)) return; const c = x.c, e = c[c.length - 1] || []; if (!e.length || !e.every(p => end.includes(p)) || !c.slice(0, -1).every(o => me.slice(0, -1).some(m => o.every(p => m.includes(p))))) return;
    const w = c.flat().length; if (w >= n) { n = w; best = x.v; } });
  if (!best) return null; const v = side === "left" ? (best[3] !== undefined ? best[3] : best[1] || best[0]) : best[1] || best[0]; return v.includes(HOLE) ? null : v; }; }

/* which quarrel a declaration belongs to: a mirrored margin-left is answered by a later margin, and so on */
const kin = p => (/^(left|right|top|bottom|inset)$/.test(p) ? "inset" : /^margin(-left|-right|-top|-bottom)?$/.test(p) ? "margin" : /^padding(-left|-right|-top|-bottom)?$/.test(p) ? "padding" : /^border-.*radius$/.test(p) ? "radius" : /^border(-(left|right|top|bottom))?(-(width|color|style))?$/.test(p) ? "border" : p === "background" || p === "background-position" ? "background" :
  /^(text-align|float|clear|transform|transform-origin|justify-content|letter-spacing)$/.test(p) ? p : null);
/* the last part of a selector: its ids and classes, else its tag */
function ends(sel) { const l = split(sel.replace(/\s*[>+~]\s*/g, " "), " ").pop() || "", bare = l.replace(/:(not|is|where|has)\([^)]*\)/g, ""), t = bare.match(/[#.][\w-]+/g) || [], tag = (/^[a-z][\w-]*/i.exec(bare) || [""])[0].toLowerCase(); return { t, tag, pseudo: (/::?(before|after|placeholder|marker)/.exec(l) || [""])[0].replace("::", ":") }; }
/* is this family already in a quarrel on something these selectors can also name? a bare tag's rule reaches anything of that tag */
const meets = (had, k, sels) => sels.some(s => { const e = ends(s); return e.t.some(x => had.has(k + " " + x + e.pseudo)) || (e.tag ? had.has(k + " <" + e.tag + ">" + e.pseudo) : [...had].some(h => h.startsWith(k + " <") && h.endsWith(">" + e.pseudo))); });
const upright = p => /^(top|bottom|(margin|padding|border)-(top|bottom)(-(width|color|style))?)$/.test(p), whole = p => /^(inset|margin|padding|border(-(width|color|style))?)$/.test(p);
/* a rule's own words for what a mirrored rule on the same element also sets */
function again(sels, body, done, had) {
  const list = split(body, ";").map(d => { const c = d.indexOf(":"); return { p: d.slice(0, c).trim().toLowerCase(), v: d.slice(c + 1).trim() }; }).filter(d => d.p && d.v && kin(d.p) && !d.v.includes(HOLE)), mine = new Set(done.map(d => kin(d.slice(0, d.indexOf(":"))))), out = [];
  const met = k => meets(had, k, sels);
  const want = {}, tail = [], said = p => done.some(x => x.slice(0, x.indexOf(":")) === p);
  list.forEach((d, i) => { const k = kin(d.p);
    if (mine.has(k)) {   // half of it is mirrored: the shorthand goes before the mirrored sides, its top and bottom after them
      if (!whole(d.p) && !upright(d.p)) return; if (want["+" + k] === undefined) want["+" + k] = met(k); if (!want["+" + k]) return;
      if (whole(d.p)) { if (!said(d.p)) out.push(d.p + ":" + d.v); } else if (!list.slice(i + 1).some(x => whole(x.p) && kin(x.p) === k)) tail.push(d.p + ":" + d.v); return; }
    if (want[k] === undefined) want[k] = met(k); if (want[k]) out.push(d.p + ":" + d.v); });
  if (want.inset) { const has = p => list.some(d => d.p === p); if (!has("inset") && has("left") !== has("right")) out.push((has("left") ? "right" : "left") + ":auto"); }   // 50% from one side: the mirrored rule's own side lets go
  out.tail = tail; return out;
}

/* ── css inside a script: strings folded together, what is only known while it runs becomes a hole ── */
let acorn = null, missed = 0, fixed = new Map();   // fixed: a file's own names that hold one text and never another (a screen size, a colour)
function fold(n) {
  if (!n) return HOLE;
  if (n.type === "Literal") return typeof n.value === "string" ? n.value : typeof n.value === "number" ? String(n.value) : HOLE;
  if (n.type === "Identifier") return fixed.has(n.name) ? fixed.get(n.name) : HOLE;
  if (n.type === "TemplateLiteral") return n.quasis.map((q, i) => q.value.cooked + (n.expressions[i] ? fold(n.expressions[i]) : "")).join("");
  if (n.type === "BinaryExpression" && n.operator === "+") return fold(n.left) + fold(n.right);
  if (n.type === "ArrayExpression") return n.elements.map(fold).join("\n");
  if (n.type === "CallExpression" && n.callee.type === "MemberExpression" && n.callee.property.name === "join") return fold(n.callee.object);
  return HOLE;
}
const cssy = s => /[.#\w\]):*-]\s*\{[^{}]*[a-z-]+\s*:[^{}]+\}/.test(s) && !/\bfunction\b|=>/.test(s.slice(0, 200));
function fromScript(src, name) {
  acorn = acorn || require("internal/deps/acorn/acorn/dist/acorn"); let ast; const o = { ecmaVersion: "latest", allowReturnOutsideFunction: true, allowHashBang: true };
  try { ast = acorn.parse(src, o); } catch (e) { missed++; console.log("could not read " + name); return ""; }
  fixed = new Map(); const twice = new Set(), named = [];
  (function names(n) { if (!n || typeof n !== "object") return; if (Array.isArray(n)) { n.forEach(names); return; }
    if (n.type === "VariableDeclarator" && n.id.type === "Identifier") { if (named.some(x => x[0] === n.id.name) || !n.init) twice.add(n.id.name); named.push([n.id.name, n.init]); }
    if (n.type === "AssignmentExpression" && n.left.type === "Identifier") twice.add(n.left.name); if (n.type === "UpdateExpression" && n.argument.type === "Identifier") twice.add(n.argument.name); if (/Function/.test(n.type)) n.params.forEach(p => { if (p.type === "Identifier") twice.add(p.name); });
    for (const k in n) if (k !== "type" && k !== "start" && k !== "end") names(n[k]); })(ast);
  named.forEach(([k, v]) => { if (twice.has(k) || !v || !/^(Literal|BinaryExpression|TemplateLiteral)$/.test(v.type)) return; const s = fold(v); if (!s.includes(HOLE) && s.length < 400) fixed.set(k, s); });
  const out = [];
  (function walk(n) {
    if (!n || typeof n !== "object") return; if (Array.isArray(n)) { n.forEach(walk); return; }
    if (["BinaryExpression", "TemplateLiteral", "ArrayExpression", "Literal"].includes(n.type) || (n.type === "CallExpression" && n.callee.type === "MemberExpression" && n.callee.property.name === "join")) { const s = fold(n); if (cssy(s) && !/^\s*</.test(s.replace(/^\s*<style[^>]*>/, ""))) { out.push(s); return; } }
    for (const k in n) if (k !== "type" && k !== "start" && k !== "end") walk(n[k]);
  })(ast);
  return out.join("\n");
}

/* ── writing it ── */
const HAND = `
/* ── written by hand ── */
/* a drawing keeps its own directions; Arabic inside it still reads right to left */
html[dir="rtl"] svg,html[dir="rtl"] canvas,html[dir="rtl"] .bbx-root,html[dir="rtl"] #bbxRoot,html[dir="rtl"] .editor-body,html[dir="rtl"] #editorCanvas,html[dir="rtl"] .card-preview,html[dir="rtl"] .bfcrop{direction:ltr}
/* placed by a script while the page runs: the side it names wins, and the other side lets go */
html[dir="rtl"] [style^="left:"]:not([style*="right:"]),html[dir="rtl"] [style*="; left:"]:not([style*="right:"]){right:auto!important}
html[dir="rtl"] [style^="right:"]:not([style*=" left:"]),html[dir="rtl"] [style*="; right:"]:not([style*=" left:"]):not([style^="left:"]){left:auto!important}
/* what a member wrote reads in its own direction; an address, a number and a code read left to right */
html[dir="rtl"] [translate="no"]{unicode-bidi:plaintext}
html[dir="rtl"] input[type=email],html[dir="rtl"] input[type=url],html[dir="rtl"] input[type=tel],html[dir="rtl"] input[type=password],html[dir="rtl"] code,html[dir="rtl"] pre{direction:ltr;text-align:right}
/* the Threads deletion page: the footer goes under its box, so nothing runs off the side */
html[dir="rtl"]:where([data-i18n-page="threads-deletion"]) body{flex-direction:column}
/* chevrons and arrows point the other way */
html[dir="rtl"] svg:has(> polyline[points="15 18 9 12 15 6"]),html[dir="rtl"] svg:has(> polyline[points="9 18 15 12 9 6"]),html[dir="rtl"] svg:has(> polyline[points="12 19 5 12 12 5"]),html[dir="rtl"] svg:has(> polyline[points="12 5 19 12 12 19"]),
html[dir="rtl"] svg:has(> path:only-child[d^="M15 5l-7 7 7 7"]),html[dir="rtl"] svg:has(> path:only-child[d^="M9 5l7 7-7 7"]),html[dir="rtl"] svg:has(> path:only-child[d^="M9 6l6 6-6 6"]),html[dir="rtl"] svg:has(> path:only-child[d^="M15 18l-6-6"]),html[dir="rtl"] svg:has(> path:only-child[d^="M15 6l-6 6 6 6"]),html[dir="rtl"] svg:has(> path:only-child[d^="M9 18l6-6"]),html[dir="rtl"] svg:has(> path[d^="M9 14L4 9l5-5"]),html[dir="rtl"] svg:has(> path[d^="M9 14l-5-5 5-5"]){transform:scaleX(-1)}
/* a progress ring fills the other way; the number in it stays upright */
html[dir="rtl"] circle[transform^="rotate(-90"]{transform:rotate(-90deg) scaleY(-1);transform-box:fill-box;transform-origin:center}
/* the Termaximus Guide's tab stands on the right edge (its place, border and corners are mirrored above); its words turn round */
html[dir="rtl"] #tmx-guide-tab-text{transform:none}
`;
function build() {
  const files = cp.execFileSync("git", ["-C", FE, "ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8", maxBuffer: 64 << 20 }).split("\n").filter(f => /^(css\/[^/]+\.css|scripts\/[^/]+\.js|(agents\/)?[\w-]+\.html)$/.test(f) && !NOT.test(f));
  // in the order a page meets them: the stylesheets linked before its own <style>, its <style>, the stylesheets linked after it (the phone layout), then what the scripts add
  const before = {}, after = {}; files.filter(f => f.endsWith(".html")).forEach(f => { const t = fs.readFileSync(path.join(FE, f), "utf8"), s = t.search(/<style\b/i); for (const m of t.matchAll(/<link\b[^>]*href="\/?(css\/[\w-]+\.css)[^"]*"/g)) { const o = s === -1 || m.index < s ? before : after; o[m[1]] = (o[m[1]] || 0) + 1; } });
  const rank = f => (f.endsWith(".js") ? (/\bhead\.insertBefore\(\w+, head\.firstChild\)/.test(fs.readFileSync(path.join(FE, f), "utf8")) ? -1 : 3) /* -1: a script that puts its styles ahead of the page's own */ : f.endsWith(".html") ? 1 : (after[f] || 0) > (before[f] || 0) ? 2 : 0); files.sort((a, b) => rank(a) - rank(b) || (a < b ? -1 : 1));
  // a stylesheet no page and no script asks for says nothing here; one that only some pages link is held to those pages (i18n.js names a page's stylesheets on <html>)
  const tagged = files.filter(x => x.endsWith(".html") && /<script src="\/scripts\/i18n\.js"/.test(fs.readFileSync(path.join(FE, x), "utf8"))), text = {}; files.forEach(x => { text[x] = fs.readFileSync(path.join(FE, x), "utf8"); });
  const linked = x => tagged.filter(p => text[p].includes(x)).length, called = x => files.some(y => y.endsWith(".js") && new RegExp("href[^;]{0,40}" + x.replace(/[.]/g, "\\.")).test(text[y])), unused = x => x.endsWith(".css") && !linked(x) && !called(x), some = x => x.endsWith(".css") && linked(x) > 0 && linked(x) < tagged.length;
  for (let i = files.length - 1; i >= 0; i--) if (unused(files[i])) files.splice(i, 1);
  let rules = 0, told = 0; const every = new Set(), pages = {}, all = [], shorts = [], parsed = []; let out = "/* LANG 2026-12-26: the Arabic layout (spec-24). BEFORE: no such file. GENERATED by the backend's scripts/i18n/rtl.js from the app's own CSS; do not edit. Every rule is under html[dir=\"rtl\"]; only Arabic loads it. */\n";
  files.forEach(f => {
    const text = fs.readFileSync(path.join(FE, f), "utf8"); let css = "", page = null;
    if (f.endsWith(".css")) css = text; else if (f.endsWith(".js")) css = fromScript(text, f);
    else { page = f.replace(/\.html$/, "").replace(/\//g, "-"); css = [...text.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)].filter(m => !/id="bf-scrollbars"/.test(m[0].slice(0, 80))).map(m => m[1]).join("\n") + "\n" + [...text.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*json)[^>]*>([\s\S]*?)<\/script>/gi)].map(m => (cssy(m[1]) ? fromScript(m[1], f) : "")).join("\n"); }
    const read = parse(css); read.forEach(r => { if (r.sel.includes(HOLE)) return; split(r.body, ";").forEach(d => { const m = /^\s*(margin|padding)\s*:\s*(.+?)\s*(!important)?$/i.exec(d); if (m) split(r.sel, ",").forEach(s => shorts.push({ prop: m[1].toLowerCase(), page, c: compounds(s), v: split(m[2], " ") })); }); });
    parsed.push({ f, page, read });
  });
  parsed.forEach(({ f, page, read }) => {
    const own = page ? (pages[page] = new Set()) : every, list = [], before = sides(shorts, page);
    read.forEach(r => {
      if (r.sel.includes(HOLE) || /^(\d|from|to\b)/.test(r.sel) || r.at.some(a => a.includes(HOLE) || /print/.test(a))) return;
      const sels = split(r.sel, ",").filter(s => !KEEP.test(s.replace(/#orbitTop\b/g, "")) && !/^(html|:root)[^\s]*(\s*[>+~].*)?$/.test(s) && !/\[dir=/.test(s)); if (!sels.length) return;
      const d = mirror(r.sel, r.body, before(r.sel)); list.push({ r, sels, d, fam: [...new Set(split(r.body, ";").map(x => kin(x.slice(0, x.indexOf(":")).trim().toLowerCase())).filter(Boolean))] });
      d.forEach(x => { const k = kin(x.slice(0, x.indexOf(":"))); if (k) sels.forEach(s => { const e = ends(s); (e.t.length ? e.t.map(t => t + e.pseudo) : e.tag ? ["<" + e.tag + ">" + e.pseudo] : []).forEach(t => own.add(k + " " + t)); }); });
    });
    all.push({ f, page, list });
  });
  let anyPage; const gather = () => { anyPage = new Set(every); Object.keys(pages).forEach(p => pages[p].forEach(x => anyPage.add(x))); }; gather();
  // a rule said again weighs more than before, so whatever quarrels with it must be said again too: followed until nothing more is met
  for (let more = true, n = 0; more && n < 12; n++) { more = false; all.forEach(({ f, page, list }) => { const own = page ? pages[page] : every, had = page ? new Set([...every, ...own]) : anyPage;
    list.forEach(({ sels, fam }) => fam.forEach(k => { const keys = [], met = meets(had, k, sels); if (!met) return; sels.forEach(s => { const e = ends(s); (e.t.length ? e.t.map(t => t + e.pseudo) : e.tag && e.tag !== "body" && !f.endsWith(".js") ? ["<" + e.tag + ">" + e.pseudo] : []).forEach(t => keys.push(k + " " + t)); }); keys.forEach(x => { if (!own.has(x)) { own.add(x); more = true; } }); })); }); gather(); }
  all.forEach(({ f, page, list }) => {
    const had = page ? new Set([...every, ...pages[page]]) : anyPage;
    const root = page ? 'html[dir="rtl"]:where([data-i18n-page="' + page + '"])' : some(f) ? 'html[dir="rtl"]:where([data-i18n-sheets~="' + path.basename(f, ".css") + '"])' : 'html[dir="rtl"]', seen = new Set(), full = s => { const h = /^(?:html|:root)([^\s]*)\s+(.+)$/.exec(s); return h ? root.replace('[dir="rtl"]', () => '[dir="rtl"]' + h[1]) + " " + h[2] : root + " " + s; }; let at = "", body = "";
    list.forEach(({ r, sels, d: m }) => {
      // body, and a bare tag inside a script (often the styles of a document it prints), are never restated: they are not this page's
      const own = sels.filter(s => { const e = ends(s); return e.t.length || (e.tag && e.tag !== "body" && !f.endsWith(".js")); }), same = own.length === sels.length ? again(sels, r.body, m, had) : [], d = same.concat(m, same.tail || []); if (!d.length) return; if (!m.length) told++; const a = r.at.join("{");
      const line = sels.map(full).join(",") + "{" + d.join(";") + "}"; if (seen.has(a + line)) return; seen.add(a + line); rules++;
      if (a !== at) { body += at ? "}".repeat(at.split("{").length) + "\n" : ""; body += a ? a + "{\n" : ""; at = a; } body += line + "\n";
    });
    if (at) body += "}".repeat(at.split("{").length) + "\n"; if (body) out += "/* " + f + " */\n" + body;
  });
  return { text: out + HAND, rules, told, files: files.length, last: files.filter(f => rank(f) === 2) };
}
module.exports = { build, mirror, parse };
if (require.main === module) {
  const b = build(), now = fs.existsSync(OUT) ? fs.readFileSync(OUT, "utf8").replace(/\r\n/g, "\n") : "";
  console.log(b.rules + " rules (" + b.told + " of them the app's own words again) from " + b.files + " files, " + Buffer.byteLength(b.text) + " bytes; scripts not read: " + missed + "; linked after a page's own: " + b.last.join(", "));
  if (process.argv.includes("--check")) { console.log(now === b.text ? "unchanged" : "DIFFERS: run node scripts/i18n/rtl.js"); process.exit(now === b.text ? 0 : 1); }
  if (now !== b.text) fs.writeFileSync(OUT, b.text); console.log(now === b.text ? "unchanged" : "wrote css/bf-rtl.css");
}
