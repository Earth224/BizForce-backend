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
   checkPostButtons.js — PB (Dec 10 2026): the approved post buttons, exactly
   as the owner's board (Downloads\design\pb\project: post-buttons.html, the
   reference; its signature in scripts/checkPostButtons.ref.json, taken from
   that file itself: its paths, its defs, its CSS and every element.animate
   call of its animLike, animSave and animShare, recorded in jsdom).

   NAMED (Dec 10 2026, PB). BEFORE: none (a new check).

     S. the files: the reference's four filled shapes (and the bubble's three
        dots), the maroon gradient and the cosmic pattern, the 42 px icon box
        with the reference's tight shadow, the pressed rules with their 0.7
        dark edges, the sparks, ring and "+1", the 40 px coin (coin-40, 80,
        120: Lanczos from coin-master.png), SHELL_REV "pb" and the coin
        precached
     A. the page in jsdom (scripts/bf-feed.js, element.animate recorded):
        every button draws the reference's shape; liking plays the Sunburst
        (the reference's keyframes and timings, call for call); unliking
        plays nothing; Save's dip and spring and Share's swoosh as the
        reference's; reduced motion: the colour only; a refused request:
        nothing; the liked and saved state from the server on every render
        (after a reload); your own post's tip count under the coin
     B. the page in a real browser (headless Chromium, Playwright's own; the
        check's files served, so mutations reach it): the icons 42 px, the
        coin 40 px with no effect, every tap area at least 44 px, the words
        13 px 700 with the shadow; liked maroon and saved cosmic with their
        dark edges, Share always white; the rail on the right in its order,
        never over the caption, the avatar, the top row or the bottom bar, at
        360 (640 tall), 390 and 430; the desktop card's row at 1440; the
        own-post count under the coin; no movement with reduced motion

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   Never the real database, never R2, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");

const FEED = "scripts/bf-feed.js", SW = "sw.js";
const REFUSED = "Confirm your email to like posts.";   // NAMED (Dec 17 2026, LTB): the refusal's reason A7a expects shown. BEFORE none
const MUTATIONS = {
  // the shapes and sizes
  "old-small-icon": [[FEED, "act(\"like\", p.like_count, \"Like\", \"Like, \" + n(p.like_count), !!p.liked, pbIcon(\"like\"))", "act(\"like\", p.like_count, \"Like\", \"Like, \" + n(p.like_count), !!p.liked, svg(ICON.like, 22))"]],
  "button-under-42": [[FEED, "\".bfpb-ic{position:relative;flex:none;display:block;width:42px;height:42px;", "\".bfpb-ic{position:relative;flex:none;display:block;width:36px;height:36px;"]],
  "button-over-42": [[FEED, "\".bfpb-ic{position:relative;flex:none;display:block;width:42px;height:42px;", "\".bfpb-ic{position:relative;flex:none;display:block;width:48px;height:48px;"]],
  "tap-under-44": [[FEED, "\".bfp-act{display:inline-flex;align-items:center;gap:6px;min-height:44px;min-width:44px;", "\".bfp-act{display:inline-flex;align-items:center;gap:6px;min-height:30px;min-width:30px;"]],
  // the pressed colours
  // NAMED (Dec 11 2026, GL, glass.html NEW): the pressed heart's and bookmark's glass layers, one mutation per layer. BEFORE like-not-maroon,
  // like-no-edge, save-not-cosmic and save-no-edge on the two old pressed rules, and cosmic-no-stars (the pattern's first star dot)
  "like-not-maroon": [[FEED, ".bfp-act[aria-pressed=true][data-act=like] .bfpb-ic .bfpb-base{fill:url(#bfpb-maroon)}", ".bfp-act[aria-pressed=true][data-act=like] .bfpb-ic .bfpb-base{fill:#fb7185}"]],
  "save-not-nebula": [[FEED, ".bfp-act[aria-pressed=true][data-act=save] .bfpb-ic .bfpb-base{fill:url(#bfpb-neb)}", ".bfp-act[aria-pressed=true][data-act=save] .bfpb-ic .bfpb-base{fill:#f5c46b}"]],
  "like-no-edge": [[FEED, "\".bfpb-ic path.bfpb-edge-like{stroke:#1E0207}\"", "\".bfpb-ic path.bfpb-edge-like{stroke:none}\""]],
  "save-no-edge": [[FEED, "\".bfpb-ic path.bfpb-edge-save{stroke:#05040A}\"", "\".bfpb-ic path.bfpb-edge-save{stroke:none}\""]],
  "edge-not-last": [[FEED, "(glass ? '<use class=\"bfpb-gl\" href=\"#bfpb-gl-' + kind + '\"/><path class=\"bfpb-edge bfpb-edge-' + kind + '\" d=\"' + PB_PATH[kind] + '\"/>' : '')", "(glass ? '<path class=\"bfpb-edge bfpb-edge-' + kind + '\" d=\"' + PB_PATH[kind] + '\"/><use class=\"bfpb-gl\" href=\"#bfpb-gl-' + kind + '\"/>' : '')"]],
  "glass-always": [[FEED, "\".bfpb-ic .bfpb-gl,.bfpb-ic .bfpb-edge{display:none}\"", "\".bfpb-ic .bfpb-edge{display:none}\""]],
  "glass-never": [[FEED, "    \".bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-gl,.bfp-act[aria-pressed=true][data-act=like] .bfpb-ic .bfpb-gl,.bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-edge,.bfp-act[aria-pressed=true][data-act=like] .bfpb-ic .bfpb-edge,.bfm-act[aria-pressed=true][data-mact=save] .bfpb-ic .bfpb-gl,.bfp-act[aria-pressed=true][data-act=save] .bfpb-ic .bfpb-gl,.bfm-act[aria-pressed=true][data-mact=save] .bfpb-ic .bfpb-edge,.bfp-act[aria-pressed=true][data-act=save] .bfpb-ic .bfpb-edge{display:inline}\",\n", ""]],
  "market-no-glass": [[FEED, "\".bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-gl,", "\""]],
  "no-precision": [[FEED, "(glass ? ' shape-rendering=\"geometricPrecision\"' : '')", "''"]],
  "id-collision": [[FEED, "id=\"bfpb-gloss\"", "id=\"gloss\""]],
  "gl-like-no-shade": [[FEED, "<rect width=\"24\" height=\"24\" fill=\"url(#bfpb-shade)\"/>", ""]],
  "gl-like-no-gloss-left": [[FEED, "<ellipse cx=\"8.2\" cy=\"6.9\" rx=\"4.6\" ry=\"2.9\" transform=\"rotate(-24 8.2 6.9)\" fill=\"url(#bfpb-gloss)\"/>", ""]],
  "gl-like-no-gloss-right": [[FEED, "<ellipse cx=\"16.6\" cy=\"6.6\" rx=\"3.1\" ry=\"1.7\" transform=\"rotate(18 16.6 6.6)\" fill=\"url(#bfpb-gloss)\" opacity=\".55\"/>", ""]],
  "gl-like-no-rim": [[FEED, "stroke-opacity=\".28\"", "stroke-opacity=\"0\""]],
  "gl-like-no-point": [[FEED, "<circle cx=\"6.5\" cy=\"6.3\" r=\".36\" fill=\"#fff\" opacity=\".8\"/>", ""]],
  "gl-save-star-gone": [[FEED, "<circle cx=\"13.72\" cy=\"15.34\" r=\"0.17\" fill=\"#DCEBFF\" opacity=\"0.97\"/>", ""]],
  "gl-save-old-stars": [[FEED, "<circle cx=\"13.72\" cy=\"15.34\" r=\"0.17\" fill=\"#DCEBFF\" opacity=\"0.97\"/>", "<circle cx=\"8.2\" cy=\"6.1\" r=\".38\" fill=\"#fff\" opacity=\".9\"/>"]],
  "gl-save-no-glint": [[FEED, "<g opacity=\"0.9\"><circle cx=\"14.6\" cy=\"13.9\" r=\".55\" fill=\"#fff\" opacity=\".14\"/><path d=\"M13.75 13.9h1.7 M14.6 13.05v1.7\" stroke=\"#fff\" stroke-width=\".07\" stroke-linecap=\"round\" opacity=\".8\"/><circle cx=\"14.6\" cy=\"13.9\" r=\".2\" fill=\"#fff\"/></g>", ""]],
  "gl-save-no-shade": [[FEED, "<rect width=\"24\" height=\"24\" fill=\"url(#bfpb-shade)\" opacity=\".7\"/>", ""]],
  "gl-save-no-band": [[FEED, "<path d=\"M4.4 2.6h15.2v5.4C15 6.6 9 6.9 4.4 8.8z\" fill=\"url(#bfpb-gloss)\" opacity=\".5\"/>", ""]],
  "gl-save-no-rim": [[FEED, "stroke-opacity=\".26\"", "stroke-opacity=\"0\""]],
  "share-coloured": [[FEED, "else if (kind === \"share\") { pbPlay(act, \"share\");", "else if (kind === \"share\") { pbPlay(act, \"share\"); act.setAttribute(\"aria-pressed\", \"true\");"],
    [FEED, "    \".bfpb-ic path{fill:#fff;stroke:none}\",\n", "    \".bfpb-ic path{fill:#fff;stroke:none}\",\n    \".bfp-act[aria-pressed=true][data-act=share] .bfpb-ic path{fill:url(#bfpb-maroon)}\",\n"]],
  "like-lost-after-reload": [[FEED, "!!p.liked, pbIcon(\"like\")", "false, pbIcon(\"like\")"]],
  // NAMED (Dec 11 2026, SCM-2): the Save button's label is now "Save, <count>". BEFORE the anchor ended aria-label=\"Save\">' + pbIcon(\"save\")
  "save-lost-after-reload": [[FEED, "data-act=\"save\" aria-pressed=\"' + !!p.saved + '\"", "data-act=\"save\" aria-pressed=\"false\""]],
  // the animations
  "sunburst-missing": [[FEED, "if (kind === \"like\") pbLike(btn); else if", "if (kind === \"like\") {} else if"]],
  "sunburst-keyframes": [[FEED, "{ transform: \"scale(1.38) rotate(8deg)\", offset: .45 }", "{ transform: \"scale(1.2) rotate(8deg)\", offset: .45 }"]],
  "sunburst-timing": [[FEED, "{ transform: \"scale(1)\" }], { duration: 620, easing: \"ease-out\" });", "{ transform: \"scale(1)\" }], { duration: 700, easing: \"ease-out\" });"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle (the Sunburst is now bf-feed.js's fallback, played on the tap when scripts/bf-pop.js is absent).
  // BEFORE [[FEED, "      if (on) pbPlay(btn, kind);", "      pbPlay(btn, kind);"]]
  "burst-on-unlike": [[FEED, "    else if (on) pbPlay(btn, kind);", "    else pbPlay(btn, kind);"]],
  // NAMED (Dec 17 2026, LTB): A7a and A7b. BEFORE none
  "refusal-reason-hidden": [[FEED, "if (!r.ok) { set(!on, was); if (refusal(r)) note(el, r.body.error); return; }", "if (!r.ok) { set(!on, was); return; }"]],
  "network-shows-note": [[FEED, "    }).catch(function () { btn._ltBusy = false; set(!on, was); });", "    }).catch(function () { btn._ltBusy = false; set(!on, was); note(el, \"That did not work. Check your connection.\"); });"]],
  "save-anim-missing": [[FEED, "else if (kind === \"save\") pbSave(btn); else if", "else if"]],
  "share-anim-missing": [[FEED, "else if (kind === \"share\") { pbPlay(act, \"share\"); if", "else if (kind === \"share\") { if"]],
  "reduced-still-moving": [[FEED, "function pbStill() { return !!(window.matchMedia && window.matchMedia(\"(prefers-reduced-motion: reduce)\").matches); }", "function pbStill() { return false; }"]],
  // the rail
  "rail-over-caption": [[FEED, "\".bfp-feed.is-full .bfp-meta{position:absolute;left:14px;right:80px;", "\".bfp-feed.is-full .bfp-meta{position:absolute;left:14px;right:20px;"]],
  "rail-over-bar": [[FEED, "\".bfp-feed.is-full .bfp-actions{position:absolute;right:10px;bottom:16px;", "\".bfp-feed.is-full .bfp-actions{position:absolute;right:10px;bottom:-40px;"]],
  "rail-over-top": [[FEED, "flex-wrap:nowrap;align-items:center;gap:15px}\",", "flex-wrap:nowrap;align-items:center;gap:40px}\","]],
  "rail-over-avatar": [[FEED, "\".bfp-feed.is-full .bfp-rail-av{display:block;position:relative;flex:none;width:52px;height:52px}\",", "\".bfp-feed.is-full .bfp-rail-av{display:block;position:relative;flex:none;width:52px;height:52px;margin-bottom:-40px}\","]],
  // the coin and your own post's count
  // NAMED (Dec 11 2026, TP, board TPOwn): the count is the slot's label. BEFORE own-count-gone took out the count under the words, and
  // own-count-over-coin moved it from top 61px to 20px
  "own-count-gone": [[FEED, "(has ? '<span class=\"bfp-tip-n\">' + esc(n(own.count)) + '</span>' : '<span>Tip BFC</span>')", "'<span>Tip BFC</span>'"]],
  "own-count-out-of-slot": [[FEED, "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{color:#F2DC9A}\"", "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{position:absolute;left:0;right:0;top:64px;color:#F2DC9A}\""]],
  "own-count-white": [[FEED, "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{color:#F2DC9A}\"", "\".bfp-feed.is-full .bfp-tip .bfp-tip-n{color:#fff}\""]],
  "coin-with-effect": [[FEED, "'<span class=\"bfpb-coin\" aria-hidden=\"true\">'", "'<span class=\"bfpb-coin bfpb-ic\" aria-hidden=\"true\">'"]],
  "coin-shadow": [[FEED, "\".bfpb-coin .bf-coin{flex:none;width:40px;height:40px;object-fit:contain}\",", "\".bfpb-coin .bf-coin{flex:none;width:40px;height:40px;object-fit:contain;filter:drop-shadow(0 1px 1.2px rgba(0,0,0,.55))}\","]]
};
const T = H.setup(__filename, MUTATIONS, [FEED, SW]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const REF = JSON.parse(fs.readFileSync(path.join(__dirname, "checkPostButtons.ref.json"), "utf8"));
const { JSDOM, VirtualConsole } = require("jsdom");
const vm = require("vm");
const settle = async n => { for (let i = 0; i < (n || 12); i++) await new Promise(r => setImmediate(r)); };
const decls = rule => { const o = {}; const b = String(rule || "").replace(/^[^{]*\{/, "").replace(/\}\s*$/, ""); b.split(";").forEach(d => { const k = d.indexOf(":"); if (k > 0) o[d.slice(0, k).trim()] = d.slice(k + 1).trim(); }); return o; };
// NAMED (Dec 11 2026, SCM-2): a selector may also be the last of a shared rule (".bfm-act[...] path,.bfp-act[...] path{"). BEFORE only "\"<selector>{"
const ruleIn = (text, selector) => { let at = text.indexOf("\"" + selector + "{"); if (at < 0) { const c = text.indexOf("," + selector + "{"); if (c > -1) at = text.lastIndexOf("\"", c); } return at < 0 ? null : text.slice(text.indexOf("{", at) - selector.length, text.indexOf("}", at) + 1); };
const holds = (ours, ref, extra) => Object.keys(ref).every(k => ours[k] === ref[k]) && Object.keys(extra || {}).every(k => ours[k] === extra[k]);

/* ══ G. the glass finish (NAMED (Dec 11 2026, GL), the owner's board glass.html, its NEW panel) ══
   The pressed heart and bookmark carry the board's glass layers exactly: checkPostButtons.gl.json holds the board's NEW layers (read from
   glass.html; when the board is on this machine its sha256 is checked, so the reference is the board's). BEFORE: none (PB's cosmic pattern). */
const GLR = JSON.parse(fs.readFileSync(path.join(__dirname, "checkPostButtons.gl.json"), "utf8"));
const GL_BOARD = path.join(require("os").homedir(), "Downloads", "gl-boards", "project", "glass.html");
const glPre = s => String(s).replace(/url\(#(ch|cs|gloss|shade|neb2)\)/g, "url(#bfpb-$1)").replace(/id="(gloss|shade|ch|cs)"/g, 'id="bfpb-$1"');
function glassStatics(F, dd, defsStr) {
  const { JSDOM } = require("jsdom");
  const inSvg = html => { const d = new JSDOM("<!doctype html><body><svg>" + html + "</svg></body>").window.document; return d.querySelector("svg").innerHTML; };
  const one = id => { const e = dd.getElementById(id); return e ? e.outerHTML : null; };
  const board = fs.existsSync(GL_BOARD) ? require("crypto").createHash("sha256").update(fs.readFileSync(GL_BOARD)).digest("hex") : null;
  const pairs = [["bfpb-gl-like", inSvg(glPre(GLR.like)), (dd.getElementById("bfpb-gl-like") || {}).innerHTML], ["bfpb-gl-save", inSvg(glPre(GLR.save)), (dd.getElementById("bfpb-gl-save") || {}).innerHTML],
    ["bfpb-gloss", inSvg(glPre(GLR.gloss)), one("bfpb-gloss")], ["bfpb-shade", inSvg(glPre(GLR.shade)), one("bfpb-shade")], ["bfpb-ch", inSvg(glPre(GLR.ch)), one("bfpb-ch")], ["bfpb-cs", inSvg(glPre(GLR.cs)), one("bfpb-cs")]];
  check("G1. the glass layers are the board's NEW panel exactly (the heart's and the bookmark's layers, the gloss and shade gradients, the two clips; ids prefixed bfpb-)" + (board ? " and the reference is the board's (glass.html sha256)" : " (the board is not on this machine: its stored reference)"),
    pairs.every(p => p[1] && p[1] === p[2]) && (!board || board === GLR.sha256), J(pairs.filter(p => p[1] !== p[2]).map(p => p[0]).concat(board && board !== GLR.sha256 ? ["board changed " + board] : [])));
  const L = dd.getElementById("bfpb-gl-like"), S = dd.getElementById("bfpb-gl-save");
  const lc = L ? L.querySelector("g[clip-path]") : null, sc = S ? S.querySelector("g[clip-path]") : null;
  const stars = sc ? [].filter.call(sc.children, e => e.tagName === "circle") : [], glints = sc ? [].filter.call(sc.children, e => e.tagName === "g" && e.querySelector("path[d*='h'][d*='v']")) : [];
  const inv = {
    likeClip: lc && lc.getAttribute("clip-path"), likeShade: !!(lc && lc.querySelector("rect[fill='url(#bfpb-shade)']:not([opacity])")),
    gloss: lc ? [].map.call(lc.querySelectorAll("ellipse[fill='url(#bfpb-gloss)']"), e => e.getAttribute("opacity")) : [], likeRim: lc && (lc.querySelector("path[stroke-opacity]") || {}).getAttribute && lc.querySelector("path[stroke-opacity]").getAttribute("stroke-opacity"),
    point: L ? [].filter.call(L.children, e => e.tagName === "circle" && e.getAttribute("r") === ".36").length : 0, likeLast: L && L.lastElementChild && L.lastElementChild.tagName,
    saveClip: sc && sc.getAttribute("clip-path"), stars: stars.length, sizes: new Set(stars.map(e => e.getAttribute("r"))).size, tints: new Set(stars.map(e => e.getAttribute("fill"))).size, glints: glints.length,
    saveShade: !!(sc && sc.querySelector("rect[fill='url(#bfpb-shade)'][opacity='.7']")), band: sc && (sc.querySelector("path[fill='url(#bfpb-gloss)']") || { getAttribute: () => null }).getAttribute("opacity"),
    saveRim: sc && (sc.querySelector("path[stroke-opacity]") || { getAttribute: () => null }).getAttribute("stroke-opacity"),
    oldDots: /cx="8\.2" cy="6\.1"|cx="15\.4" cy="8\.7"|cx="9\.6" cy="9\.4"/.test(S ? S.innerHTML : "") || /bfpb-cosmic/.test(F.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, ""))
  };
  check("G2. the heart: the shade, the two gloss ellipses (left strong, right .55), the inner white rim (stroke-opacity .28), clipped to the heart, and the bright point (r .36); the bookmark: the 30 crisp stars (varied size, brightness and tint) and the two four-point glints, the shade (.7), the top band (.5) and the inner rim (.26), clipped to the bookmark; the 8 old dots gone",
    inv.likeClip === "url(#bfpb-ch)" && inv.likeShade && J(inv.gloss) === J([null, ".55"]) && inv.likeRim === ".28" && inv.point === 1 && inv.likeLast === "circle" &&
    inv.saveClip === "url(#bfpb-cs)" && inv.stars === 30 && inv.sizes >= 4 && inv.tints === 3 && inv.glints === 2 && inv.saveShade && inv.band === ".5" && inv.saveRim === ".26" && !inv.oldDots, J(inv));
  const fn = (/\n  function pbIcon\(kind\) \{[\s\S]*?\n  \}\n/.exec(F) || [""])[0], PB = (() => { const m = /var PB_PATH = (\{[\s\S]*?\n  \});/.exec(F); try { return m ? vm.runInNewContext("(" + m[1] + ")") : {}; } catch (e) { return {}; } })();
  const dots = (/var PB_DOTS = '([^']*)';/.exec(F) || [])[1];
  let icons = {}; try { const ctx = { PB_PATH: PB, PB_DOTS: dots }; vm.runInNewContext(fn + ";out = { like: pbIcon('like'), talk: pbIcon('talk'), save: pbIcon('save'), share: pbIcon('share') };", ctx); icons = ctx.out || {}; } catch (e) { icons = { err: String(e.message) }; }
  const shape = k => { const d = new JSDOM("<!doctype html><body>" + (icons[k] || "") + "</body>").window.document, sv = d.querySelector("svg"); if (!sv) return null;
    return { sr: sv.getAttribute("shape-rendering"), kids: [].map.call(sv.children, e => e.tagName + (e.getAttribute("class") ? "." + e.getAttribute("class").replace(/ /g, ".") : "") + (e.getAttribute("href") ? e.getAttribute("href") : "")).join(" "),
      sameD: [].filter.call(sv.querySelectorAll("path"), p => p.getAttribute("d") === PB[k]).length }; };
  const sh = { like: shape("like"), save: shape("save"), talk: shape("talk"), share: shape("share") };
  check("G3. pbIcon: the heart and the bookmark draw their shape, then the glass layers (one <use> of the shared copy), then the dark edge LAST, with shape-rendering geometricPrecision; Talk and Share unchanged",
    !!sh.like && sh.like.sr === "geometricPrecision" && sh.like.kids === "path.bfpb-base use.bfpb-gl#bfpb-gl-like path.bfpb-edge.bfpb-edge-like" && sh.like.sameD === 2 &&
    !!sh.save && sh.save.sr === "geometricPrecision" && sh.save.kids === "path.bfpb-base use.bfpb-gl#bfpb-gl-save path.bfpb-edge.bfpb-edge-save" && sh.save.sameD === 2 &&
    !!sh.talk && sh.talk.sr === null && sh.talk.kids === "path.bfpb-base circle circle circle" && !!sh.share && sh.share.sr === null && sh.share.kids === "path.bfpb-base", J(sh));
  const feFiles = [];
  (function walk(d) { for (const n of fs.readdirSync(d)) { if (/^(node_modules|\.git|\.claude)$/.test(n)) continue; const p = path.join(d, n), st = fs.statSync(p); if (st.isDirectory()) walk(p); else if (/\.(js|html|css)$/.test(n)) feFiles.push(p); } })(FE);
  const texts = feFiles.map(p => [path.relative(FE, p).replace(/\\/g, "/"), p.endsWith(path.join("scripts", "bf-feed.js")) ? F : fs.readFileSync(p, "utf8")]);
  const ids = [...new Set([...defsStr.matchAll(/ id="([^"]+)"/g)].map(m => m[1]))];
  const idUse = ids.map(id => [id, texts.reduce((s, [, t]) => s + (t.split('id="' + id + '"').length - 1) + (t.split("id=\\\"" + id + "\\\"").length - 1), 0)]);
  const layerCopies = texts.filter(([, t]) => t.includes('cx="13.72" cy="15.34"') || t.includes('rotate(-24 8.2 6.9)')).map(([n, t]) => [n, t.split('cx="13.72" cy="15.34"').length - 1, t.split('rotate(-24 8.2 6.9)').length - 1]);
  check("G4. one shared copy: the layers live once, in PB's defs in bf-feed.js (both rails use them through BFFeed.pb); every id there is bfpb- and defined once in the whole frontend (" + feFiles.length + " files)",
    ids.length >= 9 && ids.every(id => /^bfpb-/.test(id)) && idUse.every(u => u[1] === 1) && J(layerCopies) === J([["scripts/bf-feed.js", 1, 1]]), J({ ids: idUse.filter(u => u[1] !== 1 || !/^bfpb-/.test(u[0])), layerCopies }));
  const P = k => ".bfm-act[aria-pressed=true][data-mact=" + k + "] .bfpb-ic ", Q = k => ".bfp-act[aria-pressed=true][data-act=" + k + "] .bfpb-ic ";
  const show = ["like", "save"].flatMap(k => [P(k) + ".bfpb-gl", Q(k) + ".bfpb-gl", P(k) + ".bfpb-edge", Q(k) + ".bfpb-edge"]);
  const showRule = (/"([^"{]*)\{display:inline\}"/.exec(F.slice(F.indexOf(".bfpb-ic .bfpb-gl,.bfpb-ic .bfpb-edge{display:none}"))) || [])[1] || "";
  check("G5. the glass layers and the edge are hidden unless pressed, and shown when pressed on BOTH rails (the post rail .bfp-act and the Market rail .bfm-act); the shapes' fills for both rails",
    has(F, "\".bfpb-ic .bfpb-gl,.bfpb-ic .bfpb-edge{display:none}\"") && J(showRule.split(",").sort()) === J(show.slice().sort()) &&
    has(F, "\"" + P("like") + ".bfpb-base," + Q("like") + ".bfpb-base{fill:url(#bfpb-maroon)}\"") && has(F, "\"" + P("save") + ".bfpb-base," + Q("save") + ".bfpb-base{fill:url(#bfpb-neb)}\""), J(showRule.split(",")));
}
/* ══ S. the files ══ */
function pngSize(file) { const b = fs.readFileSync(file); return [b.readUInt32BE(16), b.readUInt32BE(20)]; }
function statics() {
  console.log("\n══ S. the files ══");
  const F = FILES[FEED] || "";
  const PB = (() => { const m = /var PB_PATH = (\{[\s\S]*?\n  \});/.exec(F); try { return m ? vm.runInNewContext("(" + m[1] + ")") : {}; } catch (e) { return {}; } })();
  const dots = (/var PB_DOTS = '([^']*)';/.exec(F) || [])[1];
  check("S1. the four filled shapes are the reference's (its H, C, S and R paths, viewBox 24) and the bubble carries its three dots",
    ["like", "talk", "save", "share"].every(k => PB[k] === REF.paths[k]) && dots === REF.dots && has(F, "(kind === \"talk\" ? PB_DOTS : \"\")"), J({ ours: PB, dots }));
  const defsStr = (() => { const m = /var PB_DEFS = ('[\s\S]*?');\n/.exec(F); try { return m ? vm.runInNewContext(m[1]) : ""; } catch (e) { return ""; } })();
  const dd = new JSDOM("<!doctype html><body>" + defsStr + "</body>").window.document;
  const norm = s => String(s || "").replace(/bfpb-/g, "").replace(/>\s+</g, "><");   // the board has a line break between two tags in its pattern: whitespace only
  // NAMED (Dec 11 2026, GL): the cosmic pattern (bfpb-cosmic, 8 star dots) is replaced by the board's glass layers (G1 to G5 below). BEFORE the
  // list was maroon, neb, neb2 and cosmic, each equal to the reference's
  const got = Object.fromEntries(["maroon", "neb", "neb2"].map(id => [id, norm((dd.getElementById("bfpb-" + id) || {}).outerHTML)]));
  check("S2. the maroon gradient (#3A0410, #5E0A1D, #76122A, #8E1C33) and the nebula (neb, neb2) are the reference's, defined once in the page; the old cosmic pattern is gone",
    ["maroon", "neb", "neb2"].every(id => got[id] === norm(REF.defs[id])) && !dd.getElementById("bfpb-cosmic") && has(F, "function pbDefs() {") && has(F, "  function actionsHtml(p) {\n    pbDefs();"), J(Object.keys(got).filter(id => got[id] !== norm(REF.defs[id]))));
  const ic = decls(ruleIn(F, ".bfpb-ic")), icRef = decls(REF.css.ic);
  check("S3. each icon in a 42 px box with the reference's tight shadow, its svg filling it", holds(ic, icRef, { flex: "none" }) && holds(decls(ruleIn(F, ".bfpb-ic svg")), decls(REF.css.icSvg)), J({ ic, icRef }));
  // NAMED (Dec 11 2026, GL): the shape keeps its fill (maroon / the nebula) and the 0.7 dark edge is its own path drawn last (.bfpb-edge).
  // BEFORE one rule each on the shape: {fill:url(#bfpb-maroon)|url(#bfpb-cosmic);stroke:#1E0207|#05040A;stroke-width:.7px;stroke-linejoin:round;shape-rendering:geometricPrecision}
  const like = decls(ruleIn(F, ".bfp-act[aria-pressed=true][data-act=like] .bfpb-ic .bfpb-base")), save = decls(ruleIn(F, ".bfp-act[aria-pressed=true][data-act=save] .bfpb-ic .bfpb-base"));
  const edge = decls(ruleIn(F, ".bfpb-ic path.bfpb-edge")), eLike = decls(ruleIn(F, ".bfpb-ic path.bfpb-edge-like")), eSave = decls(ruleIn(F, ".bfpb-ic path.bfpb-edge-save"));
  check("S4. liked: the maroon gradient; saved: the nebula (neb); each with its 0.7 dark edge (#1E0207, #05040A) drawn as its own path; the shapes white otherwise (Share always)",
    J(like) === J({ fill: "url(#bfpb-maroon)" }) && J(save) === J({ fill: "url(#bfpb-neb)" }) &&
    J(edge) === J({ fill: "none", "stroke-width": ".7px", "stroke-linejoin": "round" }) && J(eLike) === J({ stroke: "#1E0207" }) && J(eSave) === J({ stroke: "#05040A" }) &&
    J(decls(ruleIn(F, ".bfpb-ic path"))) === J({ fill: "#fff", stroke: "none" }) && REF.edges === "{like:['url(#maroon)','#1E0207'],save:['url(#cosmic)','#05040A']}" &&
    !/\[data-act=share\][^"]*\{[^"}]*fill:/.test(F), J({ like, save, edge, eLike, eSave }));
  glassStatics(F, dd, defsStr);
  const sp = decls(ruleIn(F, ".bfpb-spark")), ri = decls(ruleIn(F, ".bfpb-ring")), pl = decls(ruleIn(F, ".bfpb-plus1"));
  const evalObj = s => { try { return s ? vm.runInNewContext("(" + s + ")") : null; } catch (e) { return null; } };
  const bc = evalObj((/var PB_BC = (\{[^;]+\});/.exec(F) || [])[1]), bcRef = evalObj(REF.burst);
  check("S5. the sparks, the ring and \"+1\" are the reference's (its .spark, .ring and .plus1), the burst colours too",
    holds(sp, decls(REF.css.spark)) && holds(ri, decls(REF.css.ring)) && holds(pl, decls(REF.css.plus1)) && J(bc) === J(bcRef), J({ sp, ri, pl, bc, bcRef }));
  const sizes = [40, 80, 120].map(n => { const f = path.join(FE, "images", "bizcash", "coin-" + n + ".png"); return [n, fs.existsSync(f) ? pngSize(f) : null]; });
  check("S6. the coin at 40 px, the approved coin files at 1x, 2x and 3x (coin-40, 80, 120), and nothing on it: no shadow, filter or effect in its slot",
    sizes.every(([n, s]) => s && s[0] === n && s[1] === n) && has(F, "function pbCoin() { return '<span class=\"bfpb-coin\" aria-hidden=\"true\">' + coinImg(40) + '</span>'; }") &&
    J(decls(ruleIn(F, ".bfpb-coin"))) === J({ flex: "none", display: "flex", "align-items": "center", "justify-content": "center", width: "42px", height: "42px" }) &&
    J(decls(ruleIn(F, ".bfpb-coin .bf-coin"))) === J({ flex: "none", width: "40px", height: "40px", "object-fit": "contain" }), J(sizes));
  const sw = FILES[SW] || "";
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
  check("S7. sw.js SHELL_REV \"snd1\" and the rail's coin precached (coin-40, 80, 120)", /\nvar SHELL_REV = "snd1";/.test(sw) && ["40", "80", "120"].every(n => has(sw, "\"/images/bizcash/coin-" + n + ".png\"")));
  check("S8. the words and counts 13 px, 700, with the reference's text shadow (both layouts); the phone rail's items 61 px (42, 3, 16) and 15 px apart",
    has(F, "\".bfp-act{position:relative;font-size:13px;text-shadow:0 1px 3px rgba(0,0,0,.7);font-variant-numeric:tabular-nums}\",") &&
    has(F, "gap:3px;width:60px;min-width:60px;min-height:61px;height:61px;padding:0;border-radius:0;color:#fff;font:700 13px/16px") && has(F, "align-items:center;gap:15px}\","));
}

/* ══ A. the page in jsdom ══ */
const AUTH = "22222222-2222-4222-8222-222222222222", ME = "11111111-1111-4111-8111-111111111111";
const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
function page(opts) {
  opts = opts || {};
  const calls = [], posts = [], errors = [];
  const vc = new VirtualConsole(); vc.on("jsdomError", e => { if (!/Not implemented/.test(e.message)) errors.push(e.message); });
  const d = new JSDOM("<!doctype html><html><head></head><body><div id=\"f\"></div></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
  const w = d.window;
  w.matchMedia = q => ({ matches: /prefers-reduced-motion/.test(q) ? !!opts.reduced : !!opts.phone, media: q, addEventListener() {}, removeEventListener() {} });
  w.Element.prototype.animate = function (kf, opt) {
    const role = this.tagName.toLowerCase() === "path" ? "path" : String(this.getAttribute("class") || "").split(" ")[0].replace(/^bfpb-/, "");
    calls.push({ role, keyframes: JSON.parse(JSON.stringify(kf)), options: JSON.parse(JSON.stringify(opt)), style: { borderColor: this.style.borderColor || "", background: this.style.background || "" } });
    return { set onfinish(f) {}, pause() {}, cancel() {}, finish() {} };
  };
  w.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  // NAMED (Dec 17 2026, LTB): opts.fail "refuse" answers a 403 with a reason (REFUSED); "network" gets no answer (the fetch rejects).
  // BEFORE w.fetch = ... Promise.resolve({ ok: !opts.fail, status: opts.fail ? 500 : 200, json: () => Promise.resolve(opts.fail ? { error: "No." } : {}) })
  w.fetch = (url, init) => { posts.push([init && init.method, String(url)]); if (opts.fail === "network") return Promise.reject(new TypeError("Failed to fetch"));
    return Promise.resolve({ ok: !opts.fail, status: opts.fail ? 403 : 200, json: () => Promise.resolve(opts.fail ? { error: REFUSED } : {}) }); };
  w.eval(FILES[FEED]);
  const f = w.document.getElementById("f"); f.classList.add("bfp-feed", "is-full");
  w.BFFeed.addStyle(); w.BFFeed.setMember(true);
  const add = p => { const x = w.BFFeed.postEl(Object.assign({ kind: "text", body: "Hello", audience: "public", status: "published", intent: "share", author: { id: AUTH, name: "Tom" },
    like_count: 9639, comment_count: 178, save_count: 0, share_count: 263, photos: [], mine: false, can_tip: true, liked: false, saved: false }, p)); f.appendChild(x); return x; };
  return { w, f, add, calls, posts, errors };
}
const btn = (x, k) => x.querySelector(".bfp-act[data-act=" + k + "]");
const same = (a, b) => J(a) === J(b);
async function inPage() {
  console.log("\n══ A. the page in jsdom ══");
  const P = page({ phone: true });
  const a = P.add({ id: pid(1) }), own = P.add({ id: pid(2), mine: true, author: { id: ME, name: "Rose" }, can_tip: false, own_tips: { count: 12, total: 340 } });
  const shape = k => { const b = btn(a, k), p = b && b.querySelector(".bfpb-ic svg path"); return { d: p && p.getAttribute("d"), svgs: b ? b.querySelectorAll("svg").length : 0, circles: b ? [].map.call(b.querySelectorAll(".bfpb-ic circle"), c => c.outerHTML).join("") : "" }; };
  const refDots = new JSDOM("<!doctype html><body><svg>" + REF.dots + "</svg></body>").window.document.querySelector("svg").innerHTML;
  const sh = Object.fromEntries(["like", "talk", "save", "share"].map(k => [k, shape(k)]));
  const coin = a.querySelector(".bfp-tip .bfpb-coin img.bf-coin");
  check("A1. every button draws the reference's filled shape in its 42 px box (no old icon), the bubble its three dots; Tip BFC the approved coin at 40 px (coin-40 1x, 80 2x, 120 3x)",
    ["like", "talk", "save", "share"].every(k => sh[k].d === REF.paths[k] && sh[k].svgs === 1) && sh.talk.circles === refDots && sh.like.circles === "" &&
    !!coin && coin.getAttribute("width") === "40" && coin.getAttribute("srcset") === "/images/bizcash/coin-40.png 1x, /images/bizcash/coin-80.png 2x, /images/bizcash/coin-120.png 3x", J({ sh, coin: coin && coin.outerHTML.slice(0, 200) }));
  P.calls.length = 0; btn(a, "like").click(); await settle();
  const likeCalls = P.calls.splice(0);
  check("A2. liking plays the Sunburst: the reference's animLike, call for call (the squeeze, the pop with a twist, the white flash into maroon, the rays and ring, \"+1\", the settle: " + REF.counts.like + " animations, the same keyframes and timings)",
    btn(a, "like").getAttribute("aria-pressed") === "true" && same(likeCalls, REF.anims.like), J({ n: likeCalls.length, roles: likeCalls.map(c => c.role).join(","), first: likeCalls.find((c, i) => !same(c, REF.anims.like[i])) }));
  btn(a, "like").click(); await settle();
  const unlike = P.calls.splice(0);
  check("A3. unliking plays nothing (no burst)", btn(a, "like").getAttribute("aria-pressed") === "false" && unlike.length === 0, J(unlike.map(c => c.role)));
  btn(a, "save").click(); await settle();
  const saveCalls = P.calls.splice(0);
  const D = page({ phone: false }), da = D.add({ id: pid(3) });
  btn(da, "share").click(); await settle();
  const shareCalls = D.calls.splice(0);
  check("A4. saving: the reference's dip and spring with its starlight and violet sparks; Share: its forward swoosh with white and silver sparks (call for call); Share never pressed",
    btn(a, "save").getAttribute("aria-pressed") === "true" && same(saveCalls, REF.anims.save) && same(shareCalls, REF.anims.share) && !btn(da, "share").hasAttribute("aria-pressed"),
    J({ save: saveCalls.length, share: shareCalls.length, shareAria: btn(da, "share").getAttribute("aria-pressed") }));
  btn(a, "save").click(); await settle();
  check("A5. unsaving plays nothing", btn(a, "save").getAttribute("aria-pressed") === "false" && P.calls.splice(0).length === 0);
  const R = page({ phone: true, reduced: true }), ra = R.add({ id: pid(4) });
  btn(ra, "like").click(); await settle(); btn(ra, "save").click(); await settle(); btn(ra, "share").click(); await settle();
  check("A6. prefers-reduced-motion: the colour changes (liked, saved), with no movement or sparks at all", btn(ra, "like").getAttribute("aria-pressed") === "true" && btn(ra, "save").getAttribute("aria-pressed") === "true" && R.calls.length === 0, J(R.calls.map(c => c.role)));
  // NAMED (Dec 17 2026, LTB): A7 split. A refusal with a reason (403) puts the like back and shows the reason in the post's note; a network failure
  // puts it back quietly. BEFORE (LT) check("A7. a refused like: turned at once on the tap, then quietly back (not liked, no note)", ...) over a 500
  // "No."; BEFORE LT check("A7. a refused like: not liked, nothing plays", ... === "false" && X.calls.length === 0)
  const X = page({ phone: true, fail: "refuse" }), xa = X.add({ id: pid(5) });
  btn(xa, "like").click(); await settle();
  const noteOf = el => (el.querySelector(".bfp-note") || {}).textContent || "";
  check("A7a. a refused like (403 with a reason): turned at once, then back (not liked), and the reason in the post's note", btn(xa, "like").getAttribute("aria-pressed") === "false" &&
    noteOf(xa) === REFUSED, J({ pressed: btn(xa, "like").getAttribute("aria-pressed"), note: noteOf(xa) }));
  const XN = page({ phone: true, fail: "network" }), xn = XN.add({ id: pid(8) });
  btn(xn, "like").click(); await settle();
  check("A7b. a like with no answer (network failure): turned at once, then quietly back (not liked, no note)", btn(xn, "like").getAttribute("aria-pressed") === "false" &&
    noteOf(xn) === "", J({ pressed: btn(xn, "like").getAttribute("aria-pressed"), note: noteOf(xn) }));
  const L = page({ phone: true }), l1 = L.add({ id: pid(6), liked: true, saved: true }), l2 = L.add({ id: pid(7), liked: false, saved: false });
  check("A8. after a reload (the server's liked and saved): liked and saved are pressed from the first draw, the rest not; nothing plays",
    btn(l1, "like").getAttribute("aria-pressed") === "true" && btn(l1, "save").getAttribute("aria-pressed") === "true" && btn(l2, "like").getAttribute("aria-pressed") === "false" &&
    btn(l2, "save").getAttribute("aria-pressed") === "false" && L.calls.length === 0, J([btn(l1, "like").getAttribute("aria-pressed"), btn(l1, "save").getAttribute("aria-pressed")]));
  const ot = own.querySelector(".bfp-tip");
  // NAMED (Dec 11 2026, TP, board TPOwn): the label is the count, the number only. BEFORE "A9. ...the coin at 40 px, \"Tip BFC\", and the count under it (\"12 tips\")"
  check("A9. your own post: the coin at 40 px and, as its label, the count only (\"12\")", ot && ot.classList.contains("is-own") && !!ot.querySelector(".bfpb-coin img.bf-coin") && (ot.querySelector(".bfp-tip-n") || {}).textContent === "12" && !/Tip BFC/.test(ot.textContent), ot && ot.outerHTML.slice(0, 300));
  check("A10. no page errors", P.errors.concat(D.errors, R.errors, X.errors, L.errors).length === 0, J(P.errors.concat(D.errors, R.errors, X.errors, L.errors)));
}

/* ══ B. the page in a real browser ══ */
const NOW = Date.parse("2026-12-10T15:00:00Z"), ME_USER = { id: ME, name: "Rose", username: "rose", email: "rose@example.test" };
const TOKEN = "x." + Buffer.from(J({ id: ME })).toString("base64").replace(/=+$/, "") + ".y";
const LEE = { id: AUTH, name: "Lee Ceramics", handle: "lee" };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon" };
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
const postOf = (id, o) => Object.assign({ id, author: LEE, body: "A new glaze, fresh from the kiln. Seconds sale on Saturday.", photos: [], like_count: 9639, comment_count: 178, share_count: 263,
  liked: false, saved: false, can_tip: true, audience: "public", intent: "share", kind: "post", mine: false, following: true, created_at: new Date(NOW - 3600e3).toISOString(), published_at: new Date(NOW - 3600e3).toISOString() }, o || {});
const B1 = pid(21), B2 = pid(22), B3 = pid(23);
function apiAnswer(u) {
  const p = u.pathname, json = b => ({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
  if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
  if (p === "/api/feed/following") return json({ posts: [postOf(B1), postOf(B2, { liked: true, saved: true }), postOf(B3, { mine: true, author: { id: ME, name: "Rose" }, can_tip: false, own_tips: { count: 12, total: 340 } })], next_cursor: null });
  if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
  return json({});
}
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const sysChrome = ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    path.join(process.env.LOCALAPPDATA || "", "Google\\Chrome\\Application\\chrome.exe"), "/usr/bin/google-chrome", "/usr/bin/chromium"].find(p => { try { return fs.statSync(p).isFile(); } catch (e) { return false; } });
  const tries = [process.env.PW_CHROMIUM_EXE, undefined, sysChrome].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) {
    try { const b = await pw.chromium.launch({ headless: true, executablePath: exe }); return { browser: b, exe: exe || "playwright default" }; }
    catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
async function openFeed(browser, w, h, o) {
  o = o || {};
  const phone = w < 761;
  const ctx = await browser.newContext(Object.assign({ viewport: { width: w, height: h }, deviceScaleFactor: 2, isMobile: phone, hasTouch: phone, serviceWorkers: "block",
    userAgent: phone ? "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1" : undefined }, o.reduced ? { reducedMotion: "reduce" } : {}));
  const errors = [];
  await ctx.addInitScript("try{localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");}catch(e){}");
  await ctx.route("**/*", route => {
    let u; try { u = new URL(route.request().url()); } catch (e) { return route.abort(); }
    if (u.pathname.startsWith("/api/")) return route.fulfill(apiAnswer(u));
    if (u.hostname === "bizforceai.net") {
      const rel = decodeURIComponent(u.pathname).replace(/^\/+/, "") || "index.html", body = serveText(rel);
      return body == null ? route.fulfill({ status: 404, body: "" }) : route.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return route.abort();
  });
  const page = await ctx.newPage();
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/home.html", { waitUntil: "load", timeout: 30000 });
  await page.waitForFunction("document.querySelectorAll('.bfp-feed .bfp-post').length>=3", null, { timeout: 20000 });
  await page.waitForFunction("[].every.call(document.querySelectorAll('.bfp-feed img.bf-coin'),function(i){return i.complete;})", null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(400);
  return { ctx, page, errors };
}
const FIND = "function(id){return [].find.call(document.querySelectorAll('.bfp-post'),function(p){return (p.getAttribute('data-post')||p.getAttribute('data-id'))===id;});}";
const MEAS = `(function(id){var el=(${FIND})(id);if(!el)return null;el.scrollIntoView({block:'start'});
 var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return [Math.round(r.left*10)/10,Math.round(r.top*10)/10,Math.round(r.width*10)/10,Math.round(r.height*10)/10];};
 var acts=[].map.call(el.querySelectorAll('.bfp-act'),function(b){var ic=b.querySelector('.bfpb-ic,.bfpb-coin'),img=b.querySelector('img.bf-coin'),p=b.querySelector('.bfpb-ic path'),pc=p&&getComputedStyle(p),gl=b.querySelector('.bfpb-ic .bfpb-gl'),ed=b.querySelector('.bfpb-ic .bfpb-edge'),ec=ed&&getComputedStyle(ed),sv=b.querySelector('.bfpb-ic svg');
   var lab=[].find.call(b.querySelectorAll('span'),function(s){return !/bfpb-/.test(s.className)&&getComputedStyle(s).display!=='none'&&s.textContent.trim();}),cs=lab&&getComputedStyle(lab);
   var anc=[];if(img){var e=img;while(e&&e!==b.parentElement){var c=getComputedStyle(e);if(c.filter!=='none'||c.opacity!=='1'||c.mixBlendMode!=='normal'||c.boxShadow!=='none')anc.push(e.className+' '+c.filter+' '+c.opacity+' '+c.boxShadow);e=e.parentElement;}}
   return {k:b.getAttribute('data-act'),box:R(b),ic:R(ic),img:R(img),vis:getComputedStyle(b).visibility,disp:getComputedStyle(b).display,lf:cs&&cs.fontSize,lw:cs&&cs.fontWeight,ts:cs&&cs.textShadow,
     fill:pc&&pc.fill,stroke:pc&&pc.stroke,sw:pc&&pc.strokeWidth,gl:gl?getComputedStyle(gl).display+'|'+gl.getAttribute('href'):null,edge:ec?[ec.display,ec.stroke,ec.strokeWidth,ec.fill,ec.strokeLinejoin].join('|'):null,last:!!(ed&&sv&&sv.lastElementChild===ed),sr:sv?String(getComputedStyle(sv).shapeRendering).toLowerCase():null,svgs:b.querySelectorAll('svg').length,pressed:b.getAttribute('aria-pressed'),coinFx:anc};});
 var tn=el.querySelector('.bfp-tip-n'),feed=el.closest('.bfp-feed');
 var top=[].filter.call(document.querySelectorAll('[class*="feed-"],[id*="feed"]'),function(e){if(e.closest('.bfp-feed'))return false;var r=e.getBoundingClientRect();return r.height>0&&r.top<200&&r.width<innerWidth;}).map(function(e){return e.getBoundingClientRect().bottom;});
 return {vw:innerWidth,rail:R(el.querySelector('.bfp-actions')),av:R(el.querySelector('.bfp-rail-av')),meta:R(el.querySelector('.bfp-meta')),text:R(el.querySelector('.bfp-text,.bfp-textcard,.bfp-body')),head:R(el.querySelector('.bfp-head')),
   post:R(el),feed:R(feed),acts:acts,tipN:tn?{box:R(tn),text:tn.textContent,color:getComputedStyle(tn).color}:null,topBottom:top.length?Math.max.apply(null,top):0};})`;
const inter = (a, b) => !a || !b ? 0 : Math.max(0, Math.min(a[0] + a[2], b[0] + b[2]) - Math.max(a[0], b[0])) * Math.max(0, Math.min(a[1] + a[3], b[1] + b[3]) - Math.max(a[1], b[1]));
const WHITE = "rgb(255, 255, 255)", SHADOW = "rgba(0, 0, 0, 0.7) 0px 1px 3px";
/* NAMED (Dec 11 2026, GL): the board's NEW 42 px heart and bookmark (its own defs and svgs, from checkPostButtons.gl.json) beside the app's pressed
   icons (cloned from the liked and saved post, inside a pressed button so the page's CSS applies), each on black, screenshotted and compared */
function decodePng(buf) {
  const zlib = require("zlib"); let p = 8, w, h, ct; const idat = [];
  while (p < buf.length) { const len = buf.readUInt32BE(p), type = buf.toString("ascii", p + 4, p + 8), d = buf.slice(p + 8, p + 8 + len); if (type === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); ct = d[9]; } else if (type === "IDAT") idat.push(d); else if (type === "IEND") break; p += 12 + len; }
  const bpp = ct === 6 ? 4 : 3, raw = zlib.inflateSync(Buffer.concat(idat)), stride = w * bpp, out = Buffer.alloc(w * h * 4); let prev = Buffer.alloc(stride);
  for (let y = 0; y < h; y++) { const f = raw[y * (stride + 1)], line = Buffer.from(raw.slice(y * (stride + 1) + 1, (y + 1) * (stride + 1)));
    for (let x = 0; x < stride; x++) { const a = x >= bpp ? line[x - bpp] : 0, up = prev[x], c = x >= bpp ? prev[x - bpp] : 0; let v = line[x];
      if (f === 1) v += a; else if (f === 2) v += up; else if (f === 3) v += (a + up) >> 1; else if (f === 4) { const q = a + up - c, pa = Math.abs(q - a), pb = Math.abs(q - up), pc = Math.abs(q - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? up : c; } line[x] = v & 255; }
    for (let x = 0; x < w; x++) for (let k = 0; k < 4; k++) out[(y * w + x) * 4 + k] = k < bpp ? line[x * bpp + k] : 255; prev = line; }
  return { w, h, data: out };
}
function pxDiff(a, b) {
  if (!a || !b || a.w !== b.w || a.h !== b.h) return null; let sum = 0, far = 0, lit = 0; const n = a.w * a.h;
  for (let i = 0; i < n; i++) { let m = 0; for (let k = 0; k < 3; k++) { const d = Math.abs(a.data[i * 4 + k] - b.data[i * 4 + k]); sum += d; if (d > m) m = d; } if (m > 32) far++; if (a.data[i * 4] + a.data[i * 4 + 1] + a.data[i * 4 + 2] > 30) lit++; }
  return { n, lit, mean: Math.round(sum / (n * 3) * 1000) / 1000, far: Math.round(far / n * 10000) / 10000 };
}
async function glassPixels(page) {
  await page.evaluate(([defs, sl, ss, id]) => {
    const post = [].find.call(document.querySelectorAll(".bfp-post"), p => (p.getAttribute("data-post") || p.getAttribute("data-id")) === id);
    const ours = k => '<span class="bfp-act" aria-pressed="true" data-act="' + k + '" style="all:unset;display:block;width:42px;height:42px">' + post.querySelector('.bfp-act[data-act="' + k + '"] .bfpb-ic').outerHTML + "</span>";
    const cell = (x, html) => '<div style="position:absolute;left:' + x + 'px;top:9px;width:42px;height:42px">' + html + "</div>";
    const box = document.createElement("div"); box.id = "bfpb-glcmp"; box.style.cssText = "position:fixed;left:0;top:0;z-index:2147483647;width:240px;height:60px;background:#000;pointer-events:none";
    box.innerHTML = defs + cell(9, sl) + cell(69, ss) + cell(129, ours("like")) + cell(189, ours("save")); document.body.appendChild(box);
  }, [GLR.boardDefs, GLR.small.like, GLR.small.save, B2]);
  await page.waitForTimeout(250);
  const shot = async x => decodePng(await page.screenshot({ clip: { x, y: 0, width: 60, height: 60 } }));
  const bl = await shot(0), bs = await shot(60), ol = await shot(120), os = await shot(180);
  await page.evaluate(() => { const b = document.getElementById("bfpb-glcmp"); if (b) b.remove(); });
  return { like: pxDiff(bl, ol), save: pxDiff(bs, os) };
}
async function inBrowser() {
  console.log("\n══ B. the page in a real browser ══");
  const L = await browserLaunch();
  if (!L.browser) { check("B0. a headless Chromium starts (PW_CHROMIUM_EXE, Playwright's default, or the system Chrome)", false, L.err); return; }
  console.log("    browser: " + L.exe + " (" + L.browser.version() + ")");
  const M = {}, errors = [];
  try {
    for (const [w, h] of [[360, 640], [390, 844], [430, 932], [1440, 900]]) {
      const o = await openFeed(L.browser, w, h); errors.push(...o.errors);
      for (const id of [B1, B2, B3]) { M[w + ":" + id] = await o.page.evaluate(MEAS + "(" + J(id) + ")"); await o.page.waitForTimeout(150); }
      if (w === 390) {
        M.px = await glassPixels(o.page).catch(e => ({ err: String(e.message || e).split("\n")[0] }));   // NAMED (Dec 11 2026, GL)
        // tap Share: it stays white; tap Like: the Sunburst's animations in the real page
        const at = async k => { const c = await o.page.evaluate(([id, k]) => { const el = [].find.call(document.querySelectorAll(".bfp-post"), p => (p.getAttribute("data-post") || p.getAttribute("data-id")) === id); el.scrollIntoView({ block: "start" }); const r = el.querySelector('.bfp-act[data-act="' + k + '"]').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; }, [B1, k]); await o.page.touchscreen.tap(c[0], c[1]); };
        await at("share"); await o.page.waitForTimeout(200);
        M.shareTap = await o.page.evaluate(MEAS + "(" + J(B1) + ")");
        await o.page.keyboard.press("Escape"); await o.page.waitForTimeout(300);
        await at("like"); await o.page.waitForFunction("(function(){var el=(" + FIND + ")(" + J(B1) + ");return el.querySelector('.bfp-act[data-act=like]').getAttribute('aria-pressed')==='true';})()", null, { timeout: 5000 }).catch(() => {});
        M.likeAnims = await o.page.evaluate(() => document.getAnimations().filter(a => a.effect && a.effect.target && a.effect.target.closest && a.effect.target.closest(".bfp-act[data-act=like]")).map(a => a.effect.getTiming().duration).sort((x, y) => x - y));
      }
      await o.ctx.close();
    }
    { const o = await openFeed(L.browser, 390, 844, { reduced: true }); errors.push(...o.errors);
      const c = await o.page.evaluate(id => { const el = [].find.call(document.querySelectorAll(".bfp-post"), p => (p.getAttribute("data-post") || p.getAttribute("data-id")) === id); el.scrollIntoView({ block: "start" }); const r = el.querySelector('.bfp-act[data-act="like"]').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; }, B1);
      await o.page.touchscreen.tap(c[0], c[1]);
      await o.page.waitForFunction("(function(){var el=(" + FIND + ")(" + J(B1) + ");return el.querySelector('.bfp-act[data-act=like]').getAttribute('aria-pressed')==='true';})()", null, { timeout: 5000 }).catch(() => {});
      M.reduced = { anims: await o.page.evaluate("document.getAnimations().length"), m: await o.page.evaluate(MEAS + "(" + J(B1) + ")") };
      await o.ctx.close(); }
  } catch (e) { errors.push("run: " + String(e.message || e).split("\n")[0]); }
  finally { await L.browser.close().catch(() => {}); }
  const phones = [360, 390, 430], ok = x => !!x && !!x.acts;
  const K = ["like", "talk", "save", "share"];
  const all = phones.flatMap(w => [B1, B2, B3].map(id => [w, id, M[w + ":" + id]]));
  const icon = (a) => a.ic && a.ic[2] === 42 && a.ic[3] === 42 && a.svgs === 1;
  check("B1. every shape 42 x 42 px (360, 390, 430 and the desktop row at 1440), the only drawing in its button; the coin 40 px in its 42 px slot",
    all.every(([, , m]) => ok(m) && m.acts.filter(a => K.indexOf(a.k) !== -1).every(icon) && m.acts.filter(a => a.k === "tip").every(a => a.img && a.img[2] === 40 && a.img[3] === 40 && a.ic[2] === 42)) &&
    ok(M["1440:" + B1]) && M["1440:" + B1].acts.filter(a => a.disp !== "none").every(icon),
    J(all.map(([w, id, m]) => [w, id.slice(-2), m && m.acts.map(a => [a.k, a.ic && a.ic.slice(2), a.img && a.img.slice(2), a.svgs])]).slice(0, 3)));
  const tapOk = m => ok(m) && m.acts.filter(a => a.disp !== "none" && a.vis !== "hidden").every(a => a.box[2] >= 44 && a.box[3] >= 44);
  check("B2. every tap area at least 44 x 44 px (phones and the desktop row)", all.every(([, , m]) => tapOk(m)) && tapOk(M["1440:" + B1]),
    J([M["390:" + B1] && M["390:" + B1].acts.map(a => [a.k, a.box.slice(2)]), M["1440:" + B1] && M["1440:" + B1].acts.map(a => [a.k, a.box.slice(2)])]));
  const labOk = m => ok(m) && m.acts.filter(a => a.disp !== "none" && a.vis !== "hidden" && a.lf).every(a => a.lf === "13px" && a.lw === "700" && a.ts === SHADOW);
  check("B3. the counts and words 13 px, 700, with the reference's text shadow", all.every(([, , m]) => labOk(m)) && labOk(M["1440:" + B1]), J(M["390:" + B1] && M["390:" + B1].acts.map(a => [a.k, a.lf, a.lw, a.ts])));
  const g = (m, k) => (ok(m) && m.acts.find(a => a.k === k)) || {};
  // NAMED (Dec 11 2026, GL): pressed = the fill, the board's glass layers shown, the dark edge its own path drawn last, geometricPrecision. BEFORE
  // maroon = fill url(#bfpb-maroon), stroke rgb(30, 2, 7), 0.7px on the shape; cosmic = fill url(#bfpb-cosmic), stroke rgb(5, 4, 10), 0.7px
  const glassOn = (a, k, fill, edge) => a.fill === fill && a.stroke === "none" && a.gl === "inline|#bfpb-gl-" + k && a.edge === "inline|" + edge + "|0.7px|none|round" && a.last === true && a.sr === "geometricprecision";
  const maroon = a => glassOn(a, "like", "url(\"#bfpb-maroon\")", "rgb(30, 2, 7)"), cosmic = a => glassOn(a, "save", "url(\"#bfpb-neb\")", "rgb(5, 4, 10)");
  const plain = a => a.fill === WHITE && (a.gl == null || /^none\|/.test(a.gl)) && (a.edge == null || /^none\|/.test(a.edge));
  check("B4. a liked post (the server's liked, as after a reload) is maroon with the board's glass layers and its dark edge drawn last; a saved one the nebula with the board's stars, glass and edge; Talk and Share white (every width)",
    phones.concat([1440]).every(w => maroon(g(M[w + ":" + B2], "like")) && cosmic(g(M[w + ":" + B2], "save")) && g(M[w + ":" + B2], "share").fill === WHITE && g(M[w + ":" + B2], "talk").fill === WHITE),
    J(phones.concat([1440]).map(w => [w, g(M[w + ":" + B2], "like").fill, g(M[w + ":" + B2], "like").gl, g(M[w + ":" + B2], "like").edge, g(M[w + ":" + B2], "like").last, g(M[w + ":" + B2], "like").sr, g(M[w + ":" + B2], "save").fill, g(M[w + ":" + B2], "save").gl, g(M[w + ":" + B2], "save").edge])));
  // NAMED (Dec 11 2026, GL): + no glass layer or edge shows when not pressed. BEFORE only the fill white
  check("B5. not liked or saved: every shape white, with no glass layer or edge showing", phones.every(w => K.every(k => plain(g(M[w + ":" + B1], k)))), J(phones.map(w => K.map(k => [g(M[w + ":" + B1], k).fill, g(M[w + ":" + B1], k).gl, g(M[w + ":" + B1], k).edge]))));
  check("B6. Share stays white when tapped (never pressed)", ok(M.shareTap) && g(M.shareTap, "share").fill === WHITE && g(M.shareTap, "share").pressed === null, J(g(M.shareTap, "share")));
  const rail = phones.map(w => { const m = M[w + ":" + B1]; if (!ok(m)) return [w, false, "no rail"];
    const boxes = [m.av].concat(m.acts.map(a => a.box)), caption = boxes.reduce((s, bx) => s + inter(bx, m.meta), 0);
    const avatar = m.acts.reduce((s, a) => s + inter(a.box, m.av), 0), apart = m.acts.every((a, i) => i === 0 || a.box[1] >= m.acts[i - 1].box[1] + m.acts[i - 1].box[3] - 0.5);
    const bar = m.rail[1] + m.rail[3] <= m.feed[1] + m.feed[3] + 0.5, top = m.av[1] >= m.topBottom, right = Math.abs(m.vw - (m.rail[0] + m.rail[2]) - 10) < 0.6;
    const order = m.acts.map(a => a.k).join(",") === "like,talk,tip,save,share";
    return [w, caption === 0 && avatar === 0 && apart && bar && top && right && order, { caption, avatar, apart, bar: [m.rail[1] + m.rail[3], m.feed[1] + m.feed[3]], top: [m.av[1], m.topBottom], right, order }]; });
  check("B7. the rail keeps its place on the right and its order, and never overlaps the caption, the avatar, the top row or the bottom bar (360 x 640, 390, 430)", rail.every(r => r[1]), J(rail));
  const rel = m => ok(m) ? J(m.acts.map(a => [a.k, a.box[0] - m.post[0], a.box[1] - m.post[1], a.box[2], a.box[3]])) : "none";
  check("B8. the rail stands still: the same boxes on a plain post, a liked and saved one, and your own", phones.every(w => rel(M[w + ":" + B1]) === rel(M[w + ":" + B2]) && rel(M[w + ":" + B1]) === rel(M[w + ":" + B3])), rel(M["390:" + B1]));
  const own = phones.map(w => { const m = M[w + ":" + B3]; if (!ok(m) || !m.tipN) return [w, false]; const t = g(m, "tip"), s = g(m, "save");
    // NAMED (Dec 11 2026, TP): the count is the label, inside the slot under the coin, gold #F2DC9A. BEFORE "12 tips" in the gap under the slot
    return [w, m.tipN.text === "12" && m.tipN.color === "rgb(242, 220, 154)" && m.tipN.box[1] >= t.box[1] - 0.5 && m.tipN.box[1] + m.tipN.box[3] <= t.box[1] + t.box[3] + 0.5 && t.box[1] + t.box[3] <= s.box[1] + 0.5, [m.tipN.box, m.tipN.color, t.box, s.box]]; });
  check("B9. your own post's tip count is the slot's label, under the coin, in gold (\"12\")", own.every(o => o[1]), J(own));
  const fx = all.flatMap(([w, id, m]) => ok(m) ? m.acts.filter(a => a.k === "tip").map(a => [w, id.slice(-2), a.coinFx]) : [[w, id.slice(-2), "none"]]);
  check("B10. the coin has no effect: no filter, shadow, opacity or blend on it or its slot", fx.every(f => Array.isArray(f[2]) && f[2].length === 0), J(fx.filter(f => !Array.isArray(f[2]) || f[2].length)));
  const want = REF.anims.like.map(c => c.options.duration).sort((x, y) => x - y);
  // NAMED (Dec 17 2026, LT): the real page loads scripts/bf-pop.js, whose pop (280 ms, and the Light Thread on a canvas) replaces the Sunburst on
  // Like and Save (the Sunburst stays bf-feed.js's fallback, A2). BEFORE check("B11. in the real page a like plays the Sunburst's " + REF.counts.like +
  // " animations (their durations the reference's)", J(M.likeAnims) === J(want), ...)
  check("B11. in the real page a like plays LT's pop (one 280 ms animation, scripts/bf-pop.js), not the Sunburst's " + REF.counts.like, J(M.likeAnims) === J([280]), J({ ours: M.likeAnims, sunburst: want }));
  check("B12. reduced motion in the real page: the like turns maroon with no animation", !!M.reduced && M.reduced.anims === 0 && maroon(g(M.reduced.m, "like")), J(M.reduced && { anims: M.reduced.anims, fill: g(M.reduced.m, "like").fill }));
  const d = M["1440:" + B1], dv = ok(d) ? d.acts.filter(a => a.disp !== "none") : [];
  check("B13. the desktop card at 1440: Like, Talk, Save, Share in a row (Tip only on a phone), never over the text or the author's line",
    dv.map(a => a.k).join(",") === "like,talk,save,share" && dv.reduce((s, a) => s + inter(a.box, d.text) + inter(a.box, d.head), 0) === 0, J(dv.map(a => [a.k, a.box])));
  // NAMED (Dec 11 2026, GL): the pressed heart and bookmark drawn in the real page against the board's own NEW 42 px drawings (its defs and svgs)
  const px = M.px || {}, pxOk = d => !!d && d.n > 2000 && d.mean < 0.5 && d.far < 0.002;
  check("B15. pixels: the app's pressed heart and bookmark match the board's NEW drawings at rail size (390, device scale 2; mean channel difference under 0.5, under 0.2% of pixels off by more than 32): heart " + J(px.like) + ", bookmark " + J(px.save),
    pxOk(px.like) && pxOk(px.save), J(px));
  check("B14. no page errors", errors.length === 0, J(errors));
}

(async () => {
  statics();
  await inPage();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
