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
   checkSaveCounts.js — SCM-2 (Dec 11 2026): save counts on posts and Market
   listings, and the Market listing rail as PB's buttons (the owner's board
   Downloads\design\scm\project\market-mock.png).

   NAMED (Dec 11 2026, SCM-2). BEFORE: none (a new check). The backend half
   (listing counts read with the listings, the routes' fresh counts) is in
   checkHomeTabs F8-F11.

     S. the files: one copy of PB's pieces (bf-feed.js BFFeed.pb, used by
        bf-home-tabs.js, which draws no shape of its own); the pressed
        colours one rule each for both rails; Save a number on posts and
        listings (never the words Save or Saved), with Like's formatter; Ask
        unchanged; both rails 15 px apart on a phone; SHELL_REV "scm"
     A. a post in jsdom (scripts/bf-feed.js): Save shows save_count as Like
        shows its count (1,234); a tap moves it by one at once; the server's
        number wins; a refused or failed save puts it back (NAMED Dec 17 2026, LTB: a refusal's reason is shown)
     B. the page in a real browser (headless Chromium; the check's files
        served, so mutations reach it): Market's rail at 360 (640 tall), 390
        and 430: the seller's picture with its +, Like with its count, Ask
        with the white bubble, Save with its count, Share; 15 px apart (the
        post rail too); 42 px shapes, 44 px taps, 700 13 px words with the
        shadow; never over the line, title, description, price or Buy; the
        same boxes liked, saved, pressed and not; liked maroon with the
        Sunburst, saved cosmic, Share and Ask white; Save +1 at once, the
        server's numbers win; Ask opens the seller's sheet; reduced motion:
        the colour only; the desktop row at 1440. SCM_SHOTS=<folder> also
        saves the feed and Market at 390 (and 360, 430) before and after
        tapping Like and Save.

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   Never the real database, never R2, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");

const FEED = "scripts/bf-feed.js", HTAB = "scripts/bf-home-tabs.js", SW = "sw.js";
const MUTATIONS = {
  // the words
  "save-word-shown": [[FEED, "'<span data-count=\"save\">' + n(p.save_count) + '</span>", "'<span data-count=\"save\">' + (p.saved ? \"Saved\" : \"Save\") + '</span>"]],
  "listing-save-word-shown": [[HTAB, "'<span data-mcount=\"save\">' + PB.count(l.save_count) + '</span>", "'<span data-mcount=\"save\">' + (l.saved ? \"Saved\" : \"Save\") + '</span>"]],
  // the counts
  "save-count-not-server": [[FEED, "if (typeof b.save_count === \"number\") pbSaveCount(el, b.save_count);", ""]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[FEED, "if (kind === \"save\") pbSaveCount(el, Math.max(0, was + (on ? 1 : -1)));", ""]]
  "save-count-not-moving": [[FEED, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    btn.setAttribute(\"aria-pressed\", String(on)); if (posts[id]) posts[id][key] = on;\n"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[FEED, "pbSaveCount(el, Math.max(0, was + (on ? 1 : -1)))", "pbSaveCount(el, Math.max(0, was + (on ? 2 : -2)))"]]
  "save-count-wrong-step": [[FEED, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    set(on, Math.max(0, was + (on ? 2 : -2)));\n"]],
  "save-format-differs": [[FEED, "'<span data-count=\"save\">' + n(p.save_count)", "'<span data-count=\"save\">' + String(p.save_count)"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[FEED, "if (!r.ok) { if (kind === \"save\") pbSaveCount(el, was); note(", "if (!r.ok) { note("]]
  // NAMED (Dec 17 2026, LTB): the anchor follows toggle's refusal line (the reason shown). BEFORE [[FEED, "      if (!r.ok) { set(!on, was); return; }", ...]]
  "save-not-put-back": [[FEED, "      if (!r.ok) { set(!on, was); if (refusal(r)) note(el, r.body.error); return; }", "      if (!r.ok) { btn.setAttribute(\"aria-pressed\", String(!on)); if (posts[id]) posts[id][key] = !on; if (refusal(r)) note(el, r.body.error); return; }"]],
  // NAMED (Dec 17 2026, LTB): A4's reason. BEFORE none
  "save-refusal-reason-hidden": [[FEED, "      if (!r.ok) { set(!on, was); if (refusal(r)) note(el, r.body.error); return; }", "      if (!r.ok) { set(!on, was); return; }"]],
  // NAMED (Dec 17 2026, LT): the anchor takes the line above it too (react's BEFORE comment now quotes the old line). BEFORE [[HTAB, "      listingCounts(card, l, r.body);\n", ""]]
  // NAMED (Dec 17 2026, LTB): the anchor follows react's refusal line. BEFORE [[HTAB, "      if (!r.ok) { set(!on, was); return; }\n      listingCounts(card, l, r.body);\n", "      if (!r.ok) { set(!on, was); return; }\n"]]
  "listing-count-not-server": [[HTAB, " cardNote(card, r.body.error); return; }\n      listingCounts(card, l, r.body);\n", " cardNote(card, r.body.error); return; }\n"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[HTAB, "if (kind === \"save\") listingCounts(card, l, { save_count: Math.max(0, was + (on ? 1 : -1)) });", ""]]
  "listing-count-not-moving": [[HTAB, "    set(on, Math.max(0, was + (on ? 1 : -1)));\n", "    btn.setAttribute(\"aria-pressed\", String(on)); l[key] = on;\n"]],
  "listing-format-differs": [[HTAB, "'<span data-mcount=\"like\">' + PB.count(l.like_count)", "'<span data-mcount=\"like\">' + String(l.like_count)"]],
  "listing-count-wrong": [[HTAB, "'<span data-mcount=\"save\">' + PB.count(l.save_count)", "'<span data-mcount=\"save\">' + PB.count(l.like_count)"]],
  // the shapes and colours
  "listing-old-icons": [[HTAB, "PB.icon(\"like\") + '<span data-mcount=\"like\">'", "svg(ICON.like, 22, true) + '<span data-mcount=\"like\">'"]],
  "listing-pb-copied": [[HTAB, "    var PB = window.BFFeed.pb;\n", "    var PB = { icon: function (k) { return '<span class=\"bfpb-ic\" aria-hidden=\"true\"><svg viewBox=\"0 0 24 24\"><path d=\"M12 2l3 7h7l-6 4 2 7-6-4-6 4 2-7-6-4h7z\"/></svg></span>'; }, count: window.BFFeed.pb.count, defs: window.BFFeed.pb.defs, play: window.BFFeed.pb.play };\n"]],
  // NAMED (Dec 11 2026, GL, glass.html NEW): the Market rail's pressed Like and Save get the glass finish from PB's one shared copy. BEFORE
  // listing-like-not-maroon and listing-save-not-cosmic anchored on the old shared rules (".bfm-act[...] .bfpb-ic path,.bfp-act")
  "listing-like-not-maroon": [[FEED, "\".bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-base,.bfp-act", "\".bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-base{fill:#fb7185}\",\".bfp-act"]],
  "listing-save-not-nebula": [[FEED, "\".bfm-act[aria-pressed=true][data-mact=save] .bfpb-ic .bfpb-base,.bfp-act", "\".bfm-act[aria-pressed=true][data-mact=save] .bfpb-ic .bfpb-base{fill:#f5c46b}\",\".bfp-act"]],
  "listing-save-no-glass": [[FEED, ".bfm-act[aria-pressed=true][data-mact=save] .bfpb-ic .bfpb-gl,", ""]],
  "listing-like-no-edge": [[FEED, ".bfm-act[aria-pressed=true][data-mact=like] .bfpb-ic .bfpb-edge,", ""]],
  "listing-own-glass-copy": [[HTAB, "    var PB = window.BFFeed.pb;\n", "    var PB = window.BFFeed.pb;\n    var GL_COPY = '<g id=\"bfpb-gl-save\"><circle cx=\"13.72\" cy=\"15.34\" r=\"0.17\"/></g>';\n"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[HTAB, "      if (on) window.BFFeed.pb.play(btn, kind);\n", ""]]
  "listing-no-sunburst": [[HTAB, "    if (window.BFPop) window.BFPop.play(btn, on, kind);\n    else if (on) window.BFFeed.pb.play(btn, kind);\n", ""]],
  "listing-share-coloured": [[HTAB, "      \".bfm-word{display:none}\",\n", "      \".bfm-word{display:none}\",\n      \".bfm-act[data-mact=share] .bfpb-ic path{fill:#22d3ee}\",\n"]],
  // NAMED (Dec 17 2026, LT): the anchor follows toggle and react (the state, the number and the effect on the tap; a refusal puts both back). BEFORE [[HTAB, "      if (on) window.BFFeed.pb.play(btn, kind);\n", "      if (on) { window.BFFeed.pb.play(btn, kind); btn.animate(...) }\n"]]
  "listing-reduced-moving": [[HTAB, "    if (window.BFPop) window.BFPop.play(btn, on, kind);\n", "    if (window.BFPop) window.BFPop.play(btn, on, kind);\n    btn.animate([{ opacity: .5 }, { opacity: 1 }], { duration: 300 });\n"]],
  // Ask
  "ask-label-changed": [[HTAB, "PB.icon(\"talk\") + '<span>Ask</span>", "PB.icon(\"talk\") + '<span>Message</span>"]],
  "ask-action-changed": [[HTAB, "  function askSeller(card, l, from) { askSheet(card, l, from); }", "  function askSeller(card, l, from) { shareListing(card, l); }"]],
  // the rail
  "rail-gap-not-15": [[HTAB, "flex-direction:column;align-items:center;gap:15px;padding:0}\",", "flex-direction:column;align-items:center;gap:18px;padding:0}\","]],
  "rail-gap-uneven": [[HTAB, "      \".bfm-word{display:none}\",\n", "      \".bfm-word{display:none}\",\n      \".bfm-list.is-full .bfm-act[data-mact=save]{margin-top:8px}\",\n"]],
  "post-gap-not-15": [[FEED, "flex-wrap:nowrap;align-items:center;gap:15px}\",", "flex-wrap:nowrap;align-items:center;gap:12px}\","]],
  "listing-rail-overlap": [[HTAB, "\".bfm-list.is-full .bfm-meta{position:absolute;left:14px;right:80px;", "\".bfm-list.is-full .bfm-meta{position:absolute;left:14px;right:20px;"]],
  "listing-rail-moves": [[HTAB, "      \".bfm-word{display:none}\",\n", "      \".bfm-word{display:none}\",\n      \".bfm-list.is-full .bfm-act[aria-pressed=true]{margin-top:6px}\",\n"]],
  "listing-tap-under-44": [[HTAB, "width:60px;min-width:60px;min-height:61px;height:61px;", "width:40px;min-width:40px;min-height:40px;height:40px;overflow:hidden;"]],
  "listing-words-thin": [[HTAB, "color:#fff;font:700 13px/16px \" + F + \";text-shadow:0 1px 3px rgba(0,0,0,.7)}\",", "color:#fff;font:600 12px/16px \" + F + \";text-shadow:0 1px 3px rgba(0,0,0,.85)}\","]],
  // NAMED (Dec 11 2026, TP): BEFORE "scm"; AFTER "tp" (the own-post wallet sheet, the Tip sheet, the shared cosmic sheet)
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
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"pb\";"]]
};
const T = H.setup(__filename, MUTATIONS, [FEED, HTAB, SW]);
const { FILES, check, finish, J, has } = T;
const FE = H.FRONTEND;
const REF = JSON.parse(fs.readFileSync(path.join(__dirname, "checkPostButtons.ref.json"), "utf8"));
const { JSDOM, VirtualConsole } = require("jsdom");
const settle = async n => { for (let i = 0; i < (n || 12); i++) await new Promise(r => setImmediate(r)); };
const code = t => String(t || "").replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter(l => !/^\s*\/\//.test(l)).map(l => l.replace(/\s\/\/ .*$/, "")).join("\n");

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const F = FILES[FEED] || "", HT = FILES[HTAB] || "", Fc = code(F), HTc = code(HT);
  check("S1. one copy of PB's pieces: bf-feed.js shares them (BFFeed.pb: the shapes, the gradient and pattern, the animations, Like's number format); bf-home-tabs.js draws no shape of its own",
    has(F, "pb: { icon: pbIcon, defs: pbDefs, play: pbPlay, count: n },") && has(HTc, "var PB = window.BFFeed.pb;") && has(HTc, "window.BFFeed.addStyle(); PB.defs();") &&
    ["like", "talk", "save", "share"].every(k => !has(HT, REF.paths[k]) && has(HTc, "PB.icon(\"" + k + "\")")) && !/function pb[A-Z]|PB_PATH|bfpb-maroon|bfpb-cosmic|\.animate\(/.test(HTc) &&
    !/svg\(ICON\.(like|ask|save|share), 22, true\)/.test(HTc) && !/bfpb-gl|<use |cx="13\.72"/.test(HTc));   // NAMED (Dec 11 2026, GL): + no copy of the glass layers
  // NAMED (Dec 11 2026, GL): the fills, the glass layers and the edges are shared rules naming both rails. BEFORE one rule each on the shape:
  // "...like] .bfpb-ic path,...{fill:url(#bfpb-maroon);stroke:#1E0207;stroke-width:.7px;..." and "...save] ...{fill:url(#bfpb-cosmic);stroke:#05040A;..."
  const P = k => ".bfm-act[aria-pressed=true][data-mact=" + k + "] .bfpb-ic ", Q = k => ".bfp-act[aria-pressed=true][data-act=" + k + "] .bfpb-ic ";
  const showAt = F.indexOf("{display:inline}\"", F.indexOf(".bfpb-ic .bfpb-gl,.bfpb-ic .bfpb-edge{display:none}")), show = showAt < 0 ? "" : F.slice(F.lastIndexOf("\"", showAt - 1) + 1, showAt);
  check("S2. the pressed looks are shared rules for both rails: liked maroon and saved the nebula, the board's glass layers and the 0.7 dark edges shown on the Market rail as on the post rail",
    has(F, "\"" + P("like") + ".bfpb-base," + Q("like") + ".bfpb-base{fill:url(#bfpb-maroon)}\"") && has(F, "\"" + P("save") + ".bfpb-base," + Q("save") + ".bfpb-base{fill:url(#bfpb-neb)}\"") &&
    ["like", "save"].every(k => [".bfpb-gl", ".bfpb-edge"].every(x => show.split(",").indexOf(P(k) + x) !== -1 && show.split(",").indexOf(Q(k) + x) !== -1)) &&
    has(F, "\".bfpb-ic path.bfpb-edge-like{stroke:#1E0207}\"") && has(F, "\".bfpb-ic path.bfpb-edge-save{stroke:#05040A}\"") &&
    !/\.bfm-act\[aria-pressed=true\]\{color/.test(HTc) && !/\.bfm-act\[data-mact=share\][^"]*\{fill/.test(HTc));
  check("S3. a post's Save shows its save_count with Like's formatter (n), never Save or Saved",
    has(Fc, "'<span data-count=\"save\">' + n(p.save_count) + '</span>") && has(Fc, "aria-label=\"Save, ' + n(p.save_count) + '\"") && !/"Saved"|bfp-save-w/.test(Fc));
  check("S4. a listing's Like and Save show its like_count and save_count with the same formatter, never Save or Saved; Ask keeps its word and its sheet; Share its word",
    has(HTc, "'<span data-mcount=\"like\">' + PB.count(l.like_count) + '</span>") && has(HTc, "'<span data-mcount=\"save\">' + PB.count(l.save_count) + '</span>") &&
    !/"Saved"/.test(HTc) && has(HTc, "PB.icon(\"talk\") + '<span>Ask</span>") && has(HTc, "aria-label=\"Ask the seller\"") && has(HTc, "  function askSeller(card, l, from) { askSheet(card, l, from); }") &&
    has(HTc, "else if (k === \"ask\") askSeller(card, l, mact);") && has(HTc, "PB.icon(\"share\") + '<span>Share</span>"));
  check("S5. on a phone both rails stand 15 px apart (the post rail and the Market rail)",
    /\.bfm-list\.is-full \.bfm-rail\{[^}]*flex-direction:column;align-items:center;gap:15px;/.test(HT) && /\.bfp-feed\.is-full \.bfp-actions\{[^}]*gap:15px\}/.test(F));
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
  check("S6. sw.js SHELL_REV \"snd1\"", /\nvar SHELL_REV = "snd1";/.test(FILES[SW] || ""));
}

/* ══ A. a post in jsdom ══ */
const AUTH = "22222222-2222-4222-8222-222222222222", ME = "11111111-1111-4111-8111-111111111111";
const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
function page(answer) {
  const errors = [], gate = { list: [] };
  const vc = new VirtualConsole(); vc.on("jsdomError", e => { if (!/Not implemented/.test(e.message)) errors.push(e.message); });
  const d = new JSDOM("<!doctype html><html><head></head><body><div id=\"f\"></div></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
  const w = d.window;
  w.matchMedia = q => ({ matches: /prefers-reduced-motion/.test(q) ? false : true, media: q, addEventListener() {}, removeEventListener() {} });
  w.Element.prototype.animate = function () { return { set onfinish(f) {}, pause() {}, cancel() {}, finish() {} }; };
  w.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  // each request waits until the check lets it answer (gate.open), so the number on the screen can be read before the server's
  w.fetch = (url, init) => new Promise(res => gate.list.push(() => { const a = answer(init && init.method, String(url)); res({ ok: a.status === 200, status: a.status, json: () => Promise.resolve(a.body) }); }));
  gate.open = async () => { while (gate.list.length) gate.list.shift()(); await settle(); };
  w.eval(FILES[FEED]);
  const f = w.document.getElementById("f"); f.classList.add("bfp-feed", "is-full");
  w.BFFeed.addStyle(); w.BFFeed.setMember(true);
  const add = p => { const x = w.BFFeed.postEl(Object.assign({ kind: "text", body: "Hello", audience: "public", status: "published", intent: "share", author: { id: AUTH, name: "Tom" },
    like_count: 1234, comment_count: 178, save_count: 1234, share_count: 263, photos: [], mine: false, can_tip: true, liked: false, saved: false }, p)); f.appendChild(x); return x; };
  return { w, f, add, gate, errors };
}
const btn = (x, k) => x.querySelector(".bfp-act[data-act=" + k + "]");
const shown = b => b ? [].filter.call(b.querySelectorAll("span"), s => !/bfpb-|bfp-word/.test(s.className)).map(s => s.textContent).join("|") : null;
async function inPage() {
  console.log("\n══ A. a post in jsdom ══");
  let answer = (m, u) => ({ status: 200, body: { saved: m === "POST", like_count: 1234, comment_count: 178, save_count: m === "POST" ? 1240 : 1239, share_count: 263 } });
  const P = page((m, u) => answer(m, u));
  const a = P.add({ id: pid(1) }), z = P.add({ id: pid(2), save_count: 0, like_count: 0 });
  check("A1. Save shows the post's save_count exactly as Like shows its count (1,234 and 1,234); 0 as 0; never Save or Saved",
    shown(btn(a, "save")) === "1,234" && shown(btn(a, "like")).split("|")[0] === "1,234" && shown(btn(z, "save")) === "0" && !/Save/.test(btn(a, "save").textContent) &&
    btn(a, "save").getAttribute("aria-label") === "Save, 1,234", J([shown(btn(a, "save")), shown(btn(a, "like")), shown(btn(z, "save")), btn(a, "save").getAttribute("aria-label")]));
  btn(a, "save").click(); await settle();
  const at = shown(btn(a, "save"));
  await P.gate.open();
  const after = shown(btn(a, "save"));
  check("A2. saving: 1,235 at once (before the server answers), then the server's 1,240; pressed", at === "1,235" && after === "1,240" && btn(a, "save").getAttribute("aria-pressed") === "true" &&
    btn(a, "save").getAttribute("aria-label") === "Save, 1,240", J([at, after]));
  btn(a, "save").click(); await settle();
  const at2 = shown(btn(a, "save"));
  await P.gate.open();
  check("A3. unsaving: 1,239 at once, then the server's 1,239; not pressed", at2 === "1,239" && shown(btn(a, "save")) === "1,239" && btn(a, "save").getAttribute("aria-pressed") === "false", J([at2, shown(btn(a, "save"))]));
  // NAMED (Dec 17 2026, LTB): a refusal with its reason (403). BEFORE answer = () => ({ status: 500, body: { error: "No." } });
  answer = () => ({ status: 403, body: { error: "Confirm your email to save posts." } });
  btn(a, "save").click(); await settle();
  const at3 = shown(btn(a, "save"));
  await P.gate.open();
  // NAMED (Dec 17 2026, LTB): + the reason in the post's note. BEFORE check("A4. a refused save: 1,240 at once, then back to 1,239, not pressed", ...)
  const note4 = (a.querySelector(".bfp-note") || {}).textContent || "";
  check("A4. a refused save (403 with a reason): 1,240 at once, then back to 1,239, not pressed, and the reason in the post's note", at3 === "1,240" && shown(btn(a, "save")) === "1,239" &&
    btn(a, "save").getAttribute("aria-pressed") === "false" && note4 === "Confirm your email to save posts.", J([at3, shown(btn(a, "save")), note4]));
  check("A5. no page errors", P.errors.length === 0, J(P.errors));
}

/* ══ B. the page in a real browser ══ */
const NOW = Date.parse("2026-12-11T15:00:00Z"), ME_USER = { id: ME, name: "Rose", username: "rose", email: "rose@example.test" };
const TOKEN = "x." + Buffer.from(J({ id: ME })).toString("base64").replace(/=+$/, "") + ".y";
const LEE = { id: AUTH, name: "Lee Ceramics", username: "lee", avatar_url: null, link: "/profile.html?id=" + AUTH, verified: null };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon" };
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
const postOf = (id, o) => Object.assign({ id, author: { id: AUTH, name: "Lee Ceramics", handle: "lee" }, body: "A new glaze, fresh from the kiln. Seconds sale on Saturday.", photos: [], like_count: 9639, comment_count: 178,
  save_count: 1234, share_count: 263, liked: false, saved: false, can_tip: true, audience: "public", intent: "share", kind: "post", mine: false, following: true,
  created_at: new Date(NOW - 3600e3).toISOString(), published_at: new Date(NOW - 3600e3).toISOString() }, o || {});
const lid = n => "bbbbbbbb-0000-4000-8000-" + String(n).padStart(12, "0");
const listingOf = (id, o) => Object.assign({ id, title: "Hand-thrown stoneware mug", description: "Glazed in ocean blue, dishwasher safe, made to order in our North Park studio.", price_bfc: 45,
  kind: "physical", photo: null, link: "/listing/" + id, category: { slug: "art", name: "Art & Crafts" }, seller: LEE, following: false, liked: false, saved: false,
  like_count: 1283, save_count: 411, place: "North Park", distance_label: "0.7 mi" }, o || {});
const P1 = pid(21), P2 = pid(22), L1 = lid(1), L2 = lid(2), L3 = lid(3);
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) {
    try { const b = await pw.chromium.launch({ headless: true, executablePath: exe }); return { browser: b, exe: exe || "playwright default" }; }
    catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
async function open(browser, w, h, o) {
  o = o || {};
  const phone = w < 761, G = { hold: null, calls: [], L: { like: 1283, save: 411 }, P: { like: 9639, save: 1234 } };
  const ctx = await browser.newContext(Object.assign({ viewport: { width: w, height: h }, deviceScaleFactor: 2, isMobile: phone, hasTouch: phone, serviceWorkers: "block",
    userAgent: phone ? "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1" : undefined }, o.reduced ? { reducedMotion: "reduce" } : {}));
  const errors = [];
  await ctx.addInitScript("try{localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");}catch(e){}");
  await ctx.route("**/*", async route => {
    let u; try { u = new URL(route.request().url()); } catch (e) { return route.abort(); }
    const p = u.pathname, m = route.request().method(), json = b => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
    if (p.startsWith("/api/")) {
      G.calls.push(m + " " + p);
      if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
      if (p === "/api/feed/following") return json({ posts: [postOf(P1), postOf(P2, { liked: true, saved: true, save_count: 0 })], next_cursor: null });
      if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
      if (p === "/api/home/tabs") return json({ market_new: false, reach: "25", place: null });
      if (p === "/api/home/market") return json({ listings: [listingOf(L1), listingOf(L2, { liked: true, saved: true, like_count: 1284, save_count: 412 }), listingOf(L3, { like_count: 0, save_count: 0, title: "Glaze class" })], next_cursor: null });
      if (p === "/api/categories") return json({ categories: [] });
      const lm = /^\/api\/listings\/([^/]+)\/(like|save)$/.exec(p), pm = /^\/api\/posts\/([^/]+)\/(like|save)$/.exec(p);
      if (lm || pm) {
        if (G.hold) await G.hold;
        const on = m === "POST", k = (lm || pm)[2];
        // the server's numbers: others have saved meanwhile (+4), so the page must show the server's, not its own guess
        const st = lm ? G.L : G.P;
        if (k === "like") st.like += on ? 1 : -1; else st.save += on ? 4 : -1;   // a save: others saved meanwhile, so the server's number is 3 more than the page's guess
        if (lm) return json(Object.assign(k === "like" ? { liked: on } : { saved: on }, { like_count: st.like, save_count: st.save }));
        return json(Object.assign(k === "like" ? { liked: on } : { saved: on }, { like_count: st.like, comment_count: 178, share_count: 263, save_count: st.save }));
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
  await page.waitForFunction("document.querySelectorAll('.bfp-feed .bfp-post').length>=2", null, { timeout: 20000 });
  await page.waitForTimeout(300);
  return { ctx, page, errors, G };
}
async function toMarket(o) {
  await o.page.evaluate(() => document.getElementById("tabMarket").click());
  await o.page.waitForFunction("document.querySelectorAll('#homeMarketList .bfm-card').length>=3", null, { timeout: 20000 });
  await o.page.waitForTimeout(500);
}
const R = "function(e){if(!e)return null;var r=e.getBoundingClientRect();return [Math.round(r.left*10)/10,Math.round(r.top*10)/10,Math.round(r.width*10)/10,Math.round(r.height*10)/10];}";
const MCARD = `(function(id){var R=${R};var c=document.querySelector('.bfm-card[data-listing="'+id+'"]');if(!c)return null;c.scrollIntoView({block:'start'});
 var acts=[].map.call(c.querySelectorAll('.bfm-rail .bfm-act'),function(b){var p=b.querySelector('.bfpb-ic path'),pc=p&&getComputedStyle(p),gl=b.querySelector('.bfpb-ic .bfpb-gl'),ed=b.querySelector('.bfpb-ic .bfpb-edge'),ec=ed&&getComputedStyle(ed),sv=b.querySelector('.bfpb-ic svg');
   var lab=[].find.call(b.querySelectorAll('span'),function(s){return !/bfpb-/.test(s.className)&&getComputedStyle(s).display!=='none'&&s.textContent.trim();}),cs=lab&&getComputedStyle(lab);
   return {k:b.getAttribute('data-mact'),box:R(b),ic:R(b.querySelector('.bfpb-ic')),svgs:b.querySelectorAll('svg').length,dots:b.querySelectorAll('.bfpb-ic circle').length,text:lab?lab.textContent.trim():'',
     lf:cs&&cs.fontSize,lw:cs&&cs.fontWeight,ts:cs&&cs.textShadow,fill:pc&&pc.fill,stroke:pc&&pc.stroke,sw:pc&&pc.strokeWidth,gl:gl?getComputedStyle(gl).display+'|'+gl.getAttribute('href'):null,edge:ec?[ec.display,ec.stroke,ec.strokeWidth,ec.fill,ec.strokeLinejoin].join('|'):null,last:!!(ed&&sv&&sv.lastElementChild===ed),sr:sv?String(getComputedStyle(sv).shapeRendering).toLowerCase():null,pressed:b.getAttribute('aria-pressed'),label:b.getAttribute('aria-label')};});
 var bar=[].map.call(document.querySelectorAll('nav,[class*="bottom"],[class*="tabbar"]'),function(e){var r=e.getBoundingClientRect();return r.height>0&&r.top>innerHeight/2&&r.width>=innerWidth*.9?r.top:innerHeight;});
 return {vw:innerWidth,vh:innerHeight,card:R(c),rail:R(c.querySelector('.bfm-rail')),av:R(c.querySelector('.bfm-av')),pic:R(c.querySelector('.bfm-pic')),plus:R(c.querySelector('.bfm-badge span')),
   meta:['.bfm-line','.bfm-title','.bfm-sub','.bfm-price','.bfm-buy'].map(function(s){return [s,R(c.querySelector(s))];}),acts:acts,barTop:bar.length?Math.min.apply(null,bar):innerHeight};})`;
const PRAIL = `(function(id){var R=${R};var el=[].find.call(document.querySelectorAll('.bfp-post'),function(p){return (p.getAttribute('data-post')||p.getAttribute('data-id'))===id;});if(!el)return null;el.scrollIntoView({block:'start'});
 return {av:R(el.querySelector('.bfp-rail-av')),acts:[].map.call(el.querySelectorAll('.bfp-actions .bfp-act'),function(b){return {k:b.getAttribute('data-act'),box:R(b),
   text:[].filter.call(b.querySelectorAll('span'),function(s){return !/bfpb-|bfp-tip/.test(s.className)&&getComputedStyle(s).display!=='none';}).map(function(s){return s.textContent.trim();}).join('|')};}).filter(function(a){return a.box[2]>0;})};})`;
const inter = (a, b) => !a || !b ? 0 : Math.max(0, Math.min(a[0] + a[2], b[0] + b[2]) - Math.max(a[0], b[0])) * Math.max(0, Math.min(a[1] + a[3], b[1] + b[3]) - Math.max(a[1], b[1]));
const gaps = boxes => boxes.slice(1).map((b, i) => Math.round((b[1] - (boxes[i][1] + boxes[i][3])) * 10) / 10);
const WHITE = "rgb(255, 255, 255)", SHADOW = "rgba(0, 0, 0, 0.7) 0px 1px 3px";
// NAMED (Dec 11 2026, GL): pressed = the fill, the board's glass layers shown, the dark edge its own path drawn last, geometricPrecision. BEFORE
// maroon = fill url(#bfpb-maroon), stroke rgb(30, 2, 7), 0.7px on the shape; cosmic = fill url(#bfpb-cosmic), stroke rgb(5, 4, 10), 0.7px
const glassOn = (a, k, fill, edge) => !!a && a.fill === fill && a.stroke === "none" && a.gl === "inline|#bfpb-gl-" + k && a.edge === "inline|" + edge + "|0.7px|none|round" && a.last === true && a.sr === "geometricprecision";
const maroon = a => glassOn(a, "like", "url(\"#bfpb-maroon\")", "rgb(30, 2, 7)");
const cosmic = a => glassOn(a, "save", "url(\"#bfpb-neb\")", "rgb(5, 4, 10)");
const plain = a => !!a && a.fill === WHITE && (a.gl == null || /^none\|/.test(a.gl)) && (a.edge == null || /^none\|/.test(a.edge));
async function tapIn(o, sel) {
  const c = await o.page.evaluate(s => { const b = document.querySelector(s); const r = b.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; }, sel);
  if (o.phone) await o.page.touchscreen.tap(c[0], c[1]); else await o.page.mouse.click(c[0], c[1]);
}
async function inBrowser() {
  console.log("\n══ B. the page in a real browser ══");
  const L = await browserLaunch();
  if (!L.browser) { check("B0. a headless Chromium starts (PW_CHROMIUM_EXE or Playwright's default)", false, L.err); return; }
  console.log("    browser: " + L.exe + " (" + L.browser.version() + ")");
  const SHOTS = process.env.SCM_SHOTS || "", shot = async (o, name) => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await o.page.screenshot({ path: path.join(SHOTS, name + ".png") }); } };
  const M = {}, errors = [];
  const ml = (w, id) => w + ":" + id;
  try {
    for (const [w, h] of [[360, 640], [390, 844], [430, 932], [1440, 900]]) {
      const o = await open(L.browser, w, h); o.phone = w < 761; errors.push(...o.errors);
      if (o.phone) {
        M["post:" + w] = await o.page.evaluate(PRAIL + "(" + J(P1) + ")");
        await o.page.evaluate("scrollTo(0,0)"); await o.page.waitForTimeout(200);
        await shot(o, "feed-" + w + "-before");
      }
      if (w === 390) {
        // the feed: Like, then Save, on the first post (Save held, so the number is read before the server answers)
        await o.page.evaluate(PRAIL + "(" + J(P1) + ")");
        await tapIn(o, ".bfp-post[data-post=\"" + P1 + "\"] .bfp-act[data-act=like]"); await o.page.waitForTimeout(1400);
        let rel; o.G.hold = new Promise(r => { rel = r; });
        await tapIn(o, ".bfp-post[data-post=\"" + P1 + "\"] .bfp-act[data-act=save]"); await o.page.waitForTimeout(250);
        M.postSaveAt = await o.page.evaluate(id => document.querySelector(".bfp-post[data-post=\"" + id + "\"] [data-count=save]").textContent, P1);
        rel(); o.G.hold = null; await o.page.waitForTimeout(1400);
        M.postSaveAfter = await o.page.evaluate(id => document.querySelector(".bfp-post[data-post=\"" + id + "\"] [data-count=save]").textContent, P1);
        M.postAfter = await o.page.evaluate(PRAIL + "(" + J(P1) + ")");
        await o.page.evaluate("scrollTo(0,0)"); await o.page.waitForTimeout(200);
        await shot(o, "feed-390-after-like-save");
      }
      await toMarket(o);
      for (const id of [L1, L2, L3]) { M[ml(w, id)] = await o.page.evaluate(MCARD + "(" + J(id) + ")"); await o.page.waitForTimeout(120); }
      await o.page.evaluate(MCARD + "(" + J(L1) + ")"); await o.page.waitForTimeout(250);
      await shot(o, "market-" + w + "-before");
      if (w === 390) {
        const S = "[data-listing=\"" + L1 + "\"] .bfm-act";
        await tapIn(o, S + "[data-mact=like]");
        await o.page.waitForFunction("document.querySelector('" + S + "[data-mact=like]').getAttribute('aria-pressed')==='true'", null, { timeout: 5000 }).catch(() => {});
        M.likeAnims = await o.page.evaluate(sel => document.getAnimations().filter(a => a.effect && a.effect.target && a.effect.target.closest && a.effect.target.closest(sel)).map(a => a.effect.getTiming().duration).sort((x, y) => x - y), S + "[data-mact=like]");
        await o.page.waitForTimeout(1400);
        let rel; o.G.hold = new Promise(r => { rel = r; });
        await tapIn(o, S + "[data-mact=save]"); await o.page.waitForTimeout(250);
        M.saveAt = await o.page.evaluate(MCARD + "(" + J(L1) + ")");
        rel(); o.G.hold = null; await o.page.waitForTimeout(1400);
        M.after = await o.page.evaluate(MCARD + "(" + J(L1) + ")");
        await shot(o, "market-390-after-like-save");
        // Ask: the seller's sheet, as before
        await tapIn(o, S + "[data-mact=ask]"); await o.page.waitForTimeout(500);
        M.ask = await o.page.evaluate(() => { const h = [].find.call(document.querySelectorAll("h2"), x => /^Ask /.test(x.textContent) && x.getBoundingClientRect().height > 0); return { h: h ? h.textContent : null, field: !!document.getElementById("homeAskText"), send: !!document.getElementById("homeAskSend") }; });
        M.calls = o.G.calls.slice();
      }
      await o.ctx.close();
    }
    { const o = await open(L.browser, 390, 844, { reduced: true }); o.phone = true; errors.push(...o.errors);
      await toMarket(o);
      await o.page.evaluate(MCARD + "(" + J(L1) + ")"); await o.page.waitForTimeout(200);
      const S = "[data-listing=\"" + L1 + "\"] .bfm-act";
      await tapIn(o, S + "[data-mact=like]");
      await o.page.waitForFunction("document.querySelector('" + S + "[data-mact=like]').getAttribute('aria-pressed')==='true'", null, { timeout: 5000 }).catch(() => {});
      await tapIn(o, S + "[data-mact=save]"); await o.page.waitForTimeout(300);
      M.reduced = { anims: await o.page.evaluate("document.getAnimations().length"), m: await o.page.evaluate(MCARD + "(" + J(L1) + ")") };
      await o.ctx.close(); }
  } catch (e) { errors.push("run: " + String(e.message || e).split("\n")[0]); }
  finally { await L.browser.close().catch(() => {}); }

  const phones = [360, 390, 430], ok = m => !!m && !!m.acts && m.acts.length === 4, g = (m, k) => (ok(m) && m.acts.find(a => a.k === k)) || {};
  const order = m => ok(m) && m.acts.map(a => a.k).join(",") === "like,ask,save,share";
  check("B1. Market's rail on a phone: the seller's 52 px picture with its 22 px +, then Like, Ask, Save, Share (360, 390, 430)",
    phones.every(w => [L1, L2, L3].every(id => { const m = M[ml(w, id)]; return order(m) && m.pic && m.pic[2] === 52 && (id === L2 || id === L3 || id === L1 ? !!m.plus && m.plus[2] === 22 : true); })),
    J(phones.map(w => { const m = M[ml(w, L1)]; return m && [w, m.acts && m.acts.map(a => a.k), m.pic, m.plus]; })));
  const words = phones.map(w => { const a = M[ml(w, L1)], z = M[ml(w, L3)];
    return [w, g(a, "like").text === "1,283" && g(a, "ask").text === "Ask" && g(a, "save").text === "411" && g(a, "share").text === "Share" && g(z, "like").text === "Like" && g(z, "save").text === "0" &&
      g(a, "like").label === "Like, 1,283" && g(a, "save").label === "Save, 411", [a && a.acts.map(x => x.text), z && z.acts.map(x => x.text)]]; });
  check("B2. the words: Like's count (1,283; the word Like while nobody has liked, as a post's), Ask, Save's count (411; 0 shows 0, never Save or Saved), Share", words.every(x => x[1]), J(words));
  const icon = a => a.ic && a.ic[2] === 42 && a.ic[3] === 42 && a.svgs === 1;
  check("B3. PB's shapes: every one 42 x 42 px, the only drawing in its button, Ask's bubble with its three dots (phones and the desktop row)",
    phones.concat([1440]).every(w => ok(M[ml(w, L1)]) && M[ml(w, L1)].acts.every(icon) && g(M[ml(w, L1)], "ask").dots === 3), J(phones.concat([1440]).map(w => M[ml(w, L1)] && M[ml(w, L1)].acts.map(a => [a.k, a.ic, a.svgs, a.dots]))));
  check("B4. every tap area at least 44 x 44 px; the words and counts 13 px, 700, with the reference's shadow",
    phones.concat([1440]).every(w => ok(M[ml(w, L1)]) && M[ml(w, L1)].acts.every(a => a.box[2] >= 44 && a.box[3] >= 44 && a.lf === "13px" && a.lw === "700" && a.ts === SHADOW)),
    J(phones.concat([1440]).map(w => M[ml(w, L1)] && M[ml(w, L1)].acts.map(a => [a.k, a.box.slice(2), a.lf, a.lw, a.ts]))));
  const even = phones.map(w => { const m = M[ml(w, L1)], p = M["post:" + w]; if (!ok(m) || !p) return [w, false];
    const mg = gaps([m.av].concat(m.acts.map(a => a.box))), pg = gaps([p.av].concat(p.acts.map(a => a.box)));
    return [w, mg.length === 4 && mg.every(x => Math.abs(x - 15) < 0.6) && pg.length >= 4 && pg.every(x => Math.abs(x - 15) < 0.6), { market: mg, post: pg }]; });
  check("B5. 15 px apart, evenly: the Market rail (the picture and the four buttons) and the post rail (360, 390, 430)", even.every(x => x[1]), J(even));
  const clear = phones.concat([1440]).map(w => { const m = M[ml(w, L1)]; if (!ok(m)) return [w, false, "no rail"];
    const boxes = (w < 761 ? [m.av] : []).concat(m.acts.map(a => a.box)), hits = m.meta.map(([s, b]) => [s, boxes.reduce((t, x) => t + inter(x, b), 0)]).filter(x => x[1] > 0);
    const right = w > 760 || Math.abs(m.vw - (m.rail[0] + m.rail[2]) - 10) < 0.6, inCard = m.rail[1] + m.rail[3] <= m.card[1] + m.card[3] + 0.5;
    return [w, hits.length === 0 && right && inCard && m.meta.every(x => !!x[1]), { hits, right, inCard }]; });
  check("B6. the rail never overlaps the category line, the title, the description, the price or Buy, keeps 10 px from the right and stays in the card (360, 390, 430, 1440)", clear.every(x => x[1]), J(clear));
  const rel = m => ok(m) ? J([m.av ? [m.av[0] - m.card[0], m.av[1] - m.card[1]] : null].concat(m.acts.map(a => [a.k, a.box[0] - m.card[0], a.box[1] - m.card[1], a.box[2], a.box[3]]))) : "none";
  check("B7. the rail never moves: the same boxes on a plain listing, a liked and saved one, one nobody has touched, and after tapping Like and Save",
    phones.every(w => rel(M[ml(w, L1)]) === rel(M[ml(w, L2)]) && rel(M[ml(w, L1)]) === rel(M[ml(w, L3)])) && rel(M.after) === rel(M[ml(390, L1)]), J([rel(M[ml(390, L1)]), rel(M.after)]));
  check("B8. a liked listing (the server's, as after a reload) is maroon with its dark edge, a saved one cosmic with its; Ask and Share white; nothing pressed is white (every width)",
    phones.concat([1440]).every(w => maroon(g(M[ml(w, L2)], "like")) && cosmic(g(M[ml(w, L2)], "save")) && g(M[ml(w, L2)], "ask").fill === WHITE && g(M[ml(w, L2)], "share").fill === WHITE &&
      ["like", "ask", "save", "share"].every(k => plain(g(M[ml(w, L1)], k)))),   // NAMED (Dec 11 2026, GL): + no glass layer or edge unpressed. BEFORE .fill === WHITE
    J(phones.concat([1440]).map(w => [w, ["like", "ask", "save", "share"].map(k => g(M[ml(w, L2)], k).fill)])));
  const want = REF.anims.like.map(c => c.options.duration).sort((x, y) => x - y);
  // NAMED (Dec 17 2026, LT): the real page loads scripts/bf-pop.js, whose pop and Light Thread replace the Sunburst on Like and Save. BEFORE "liking a
  // listing plays PB's Sunburst (its " + REF.counts.like + " animations, the reference's durations) ...", J(M.likeAnims) === J(want)
  check("B9. liking a listing plays LT's pop (one 280 ms animation, scripts/bf-pop.js; not the Sunburst's " + REF.counts.like + ") and turns it maroon; Share stays white",
    J(M.likeAnims) === J([280]) && maroon(g(M.after, "like")) && g(M.after, "share").fill === WHITE && g(M.after, "share").pressed === null, J({ ours: M.likeAnims, want }));
  check("B10. Like: the server's count (1,284); Save: 412 at once on the tap, then the server's 415; saved cosmic",
    g(M.after, "like").text === "1,284" && g(M.saveAt, "save").text === "412" && g(M.after, "save").text === "415" && cosmic(g(M.after, "save")) && g(M.after, "save").label === "Save, 415",
    J([g(M.after, "like").text, g(M.saveAt, "save").text, g(M.after, "save").text]));
  check("B11. a post's Save on the page: 1,235 at once, then the server's 1,238; the post rail did not move",
    M.postSaveAt === "1,235" && M.postSaveAfter === "1,238" && !!M.postAfter && J(M.postAfter.acts.map(a => a.box)) === J(M["post:390"].acts.map(a => a.box)), J([M.postSaveAt, M.postSaveAfter]));
  check("B12. Ask still opens the seller's sheet (\"Ask Lee Ceramics\", the question, Send), and Like and Save went to the listing routes",
    !!M.ask && M.ask.h === "Ask Lee Ceramics" && M.ask.field && M.ask.send && (M.calls || []).indexOf("POST /api/listings/" + L1 + "/like") !== -1 && (M.calls || []).indexOf("POST /api/listings/" + L1 + "/save") !== -1,
    J([M.ask, (M.calls || []).filter(c => /listings/.test(c))]));
  check("B13. reduced motion: Like turns maroon and Save cosmic with no animation at all", !!M.reduced && M.reduced.anims === 0 && maroon(g(M.reduced.m, "like")) && cosmic(g(M.reduced.m, "save")),
    J(M.reduced && { anims: M.reduced.anims, like: g(M.reduced.m, "like").fill, save: g(M.reduced.m, "save").fill }));
  check("B14. no page errors", errors.length === 0, J(errors));
}

(async () => {
  statics();
  await inPage();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
