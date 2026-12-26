"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkProfileEditor.js — PID 2026-12-20: THE PROFILE EDITOR, THE CROPPER AND LIVE'S SHARE BUTTON. BEFORE: none.
   Proves, with no database and no network (jsdom pages with a fake API; MUTATE=<name> or all changes the text in memory):
     A  the Edit profile sheet (scripts/bf-profile-sheet.js): the top bar (Cancel, "Edit profile", Save disabled until
        something changes), the live preview, the sections in order with their headings, Centered and Side and the five
        "More layouts", the current layout selected on opening, Show banner / Blank, Standard size / Large, Circle /
        Rounded square, the Bio counter "n / 160", the handle rule, the theme presets as ACCENT COLOUR, the SECTIONS
        switches, BIZFORCE ID for members only, "Edit products, portfolio, videos and music"
     B  Cancel with changes asks "Discard your changes?" (Keep editing keeps every change; Discard closes); Escape acts as
        Cancel; Save sends only what changed (PUT /api/bfp/profile/me) and the layout (PUT /api/bfp/profile/design); a failed
        save shows the error, keeps the sheet and keeps Cancel working
     C  the cropper (scripts/bf-crop.js): JPEG 0.85, longest side at most 1600 px, zoom 1x to 3x; after any drag, zoom,
        rotate or reset the picture still covers the whole frame (never empty space)
     D  profile.html and its phone header: Edit opens the sheet, the BIZFORCE ID chip under the name in both layouts, the
        inline mode's Cancel and Done bar, the Customise button and its accent dots gone from edit mode, Side and Blank in
        the renderer, and Live's Share above Tools on a phone only
   ═══════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");

const SHEET = "scripts/bf-profile-sheet.js", THEME = "scripts/bf-theme.js", CROP = "scripts/bf-crop.js", PROFILE = "profile.html",
  SHELL = "scripts/bf-profile-shell.js", PD = "scripts/bf-profile-design.js", ED = "scripts/bf-profile-editor.js", LIVE = "scripts/bf-live.js",
  SCHEMA = "@lib/profileDesign.js", IDJS = "scripts/bf-bizforce-id.js";
const MUTATIONS = {
  "save-always-on": [[SHEET, "$(\"#pfshSave\").disabled = busy || uploads > 0 || !dirty() || bad.length > 0;", "$(\"#pfshSave\").disabled = busy;"]],
  "cancel-no-confirm": [[SHEET, "    if (dirty()) { confirmDiscard(function () { close(); }); return; }\n    close();\n  }", "    close();\n  }"]],
  "escape-ignored": [[SHEET, "root.addEventListener(\"keydown\", function (e) { if (e.key === \"Escape\") { e.preventDefault(); cancel(); } });", "void 0;"]],
  "bio-180": [[SHEET, "var BIO_MAX = 160;", "var BIO_MAX = 180;"]],
  "handle-dots": [[SHEET, "var HANDLE_RE = /^[a-z0-9_][a-z0-9_-]{2,29}$/;", "var HANDLE_RE = /^[a-z0-9_.][a-z0-9_.-]{2,29}$/;"]],
  "sends-everything": [[SHEET, "if (draft[k].trim() !== start[k].trim()) out[k] = draft[k].trim();", "out[k] = draft[k].trim();"]],
  "id-row-for-all": [[SHEET, "(ctx && ctx.isMember ? '<h3 class=\"pfsh-h\">BizForce ID</h3>", "(true ? '<h3 class=\"pfsh-h\">BizForce ID</h3>"]],
  "failed-save-closes": [[SHEET, "}, function (e) { busy = false; msg(e.message || \"Your profile could not be saved. Try again.\", true); paint(); });", "}, function (e) { busy = false; close(); });"]],
  "crop-no-clamp": [[CROP, "    st.x = Math.min(0, Math.max(st.fw - w, st.x));\n    st.y = Math.min(0, Math.max(st.fh - h, st.y));\n", ""]],
  "crop-zoom-5": [[CROP, "ZOOM_MIN = 1, ZOOM_MAX = 3;", "ZOOM_MIN = 1, ZOOM_MAX = 5;"]],
  "crop-quality": [[CROP, "var QUALITY = 0.85, MAX_SIDE = 1600,", "var QUALITY = 0.92, MAX_SIDE = 2400,"]],
  "edit-old-mode": [[PROFILE, "id=\"editBtn\" onclick=\"openProfileEditor()\"", "id=\"editBtn\" onclick=\"toggleEditMode()\""]],
  "customise-shown": [[ED, "if (b) { b.hidden = true; b.onclick = openPanel; }", "if (b) { b.hidden = false; b.onclick = openPanel; }"]],
  "live-share-desktop": [[LIVE, "\"@media (max-width: 760px){#bflv:not(.bflv-dk) .bflv-xsw{right:14px;width:50px;bottom:calc(106px + env(safe-area-inset-bottom, 0px))}}\",", "\"#bflv .bflv-xsw{right:14px;width:50px;bottom:calc(106px + env(safe-area-inset-bottom, 0px))}\","]],
  "no-side": [[PD, "var LAYOUTS = [\"standard\", \"classic\", \"split\", \"magazine\", \"minimal\", \"side\"];", "var LAYOUTS = [\"standard\", \"classic\", \"split\", \"magazine\", \"minimal\"];"]]
};
const T = H.setup(__filename, MUTATIONS, [SHEET, THEME, CROP, PROFILE, SHELL, PD, ED, LIVE, SCHEMA, IDJS]);
const { FILES, check, finish, J, has, libRequire } = T;
let JSDOM;
try { ({ JSDOM } = require("jsdom")); } catch (e) { console.log("    FAIL  jsdom could not be loaded: " + e.message); process.exit(1); }

const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const UID = "11111111-2222-4333-8444-555555555555";
const tick = (ms) => new Promise(r => setTimeout(r, ms || 0));

function blank(scripts, opts) {
  opts = opts || {};
  const dom = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"opener\">Edit</button></body></html>", { url: "https://bizforceai.net/profile.html", runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window;
  w.matchMedia = q => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
  w.localStorage.setItem("bf_token", "tok");
  w.console.error = () => {}; w.console.warn = () => {};
  w.__calls = [];
  w.fetch = (u, o) => {
    const method = (o && o.method) || "GET", body = o && o.body ? JSON.parse(o.body) : null;
    w.__calls.push({ method, path: String(u).replace(API, ""), body, auth: o && o.headers && o.headers.Authorization });
    const ans = (opts.answer || (() => ({ status: 200, body: {} })))(method, String(u).replace(API, ""), body);
    return Promise.resolve({ ok: ans.status < 300, status: ans.status, json: () => Promise.resolve(ans.body) });
  };
  scripts.forEach(k => w.eval(FILES[k]));
  return w;
}
const PROFILE_ROW = { display_name: "Ada Stone", username: "ada_stone", bio: "Builder of quiet things.", website: "https://ada.example", industry: "Design", skills: ["Brand"],
  avatar_url: "https://cdn.example/a.jpg", banner_url: "https://cdn.example/b.jpg", show_products: true };
function openSheet(w, extra) {
  const saved = [], inline = [];
  w.document.getElementById("opener").focus();
  w.BFProfileSheet.open(Object.assign({ profile: PROFILE_ROW, design: null, sections: { products: true, portfolio: true, videos: true, music: true, card: true }, isMember: false, userId: UID,
    onSaved: (res, d) => saved.push({ res, d }), onInline: () => inline.push(1) }, extra || {}));
  return { saved, inline, doc: w.document, $: s => w.document.querySelector(s) };
}
function typeIn(w, el, v) { el.value = v; el.dispatchEvent(new w.Event("input", { bubbles: true })); }
function key(w, el, k) { el.dispatchEvent(new w.KeyboardEvent("keydown", { key: k, bubbles: true })); }

(async function main() {
  /* ── A ── */
  console.log("\n══ A. the Edit profile sheet ══");
  let w = blank([THEME, SHEET]);
  let S = openSheet(w);
  const root = S.$("#pfsh");
  check("A1. it opens as a dialog: Cancel, \"Edit profile\", Save", !!root && root.hidden === false && root.getAttribute("role") === "dialog" &&
    S.$("#pfshCancel").textContent === "Cancel" && S.$("#pfshTitle").textContent === "Edit profile" && S.$("#pfshSave").textContent === "Save");
  check("A1. Save is disabled until something changes", S.$("#pfshSave").disabled === true);
  check("A1. on a desktop a centred panel about 480 px wide, on a phone the whole screen (the stylesheet)",
    /@media \(min-width:761px\)\{#pfsh\{align-items:center;padding:24px\}#pfsh \.pfsh-panel\{width:480px;/.test(FILES[SHEET]) && /#pfsh\{position:fixed;inset:0;/.test(FILES[SHEET]));
  check("A1. Save is the brief's gradient with dark text", /\.pfsh-save\{[^}]*background:linear-gradient\(90deg,#22D3EE,#4F7BFF,#7C5CFF\);color:#05070f/.test(FILES[SHEET]));
  const heads = Array.prototype.map.call(S.doc.querySelectorAll(".pfsh-h"), h => h.textContent);
  check("A2. the sections in order: Layout, Top (POL 2026-12-25; BEFORE Banner), Profile photo, About you, Accent colour, Sections (no BizForce ID for a free account)",
    J(heads) === J(["Layout", "Top", "Profile photo", "About you", "Accent colour", "Sections"]), J(heads));
  check("A2. the headings are cyan uppercase", /\.pfsh-h\{[^}]*text-transform:uppercase;color:#22D3EE\}/.test(FILES[SHEET]));
  check("A2. the live preview is at the top, with the name, the @handle and the bio",
    S.$(".pfsh-scroll").firstElementChild === S.$("#pfshPrev") && S.$(".pv-name").textContent === "Ada Stone" && S.$(".pv-handle").textContent === "@ada_stone" && S.$(".pv-bio").textContent === "Builder of quiet things.");
  const cards = Array.prototype.map.call(S.doc.querySelectorAll(".pfsh-cards:not(.pfsh-more) .pfsh-lc"), b => b.querySelector("b").textContent + ": " + b.querySelector("span").textContent);
  check("A3. two picture cards: \"Centered: Photo in the middle\" and \"Side: Larger photo on the right\"", J(cards) === J(["Centered: Photo in the middle", "Side: Larger photo on the right"]), J(cards));
  const more = Array.prototype.map.call(S.doc.querySelectorAll("#pfshMore .pfsh-lc"), b => b.getAttribute("data-layout"));
  check("A3. \"More layouts\" holds the five designer layouts, closed while the layout is Centered", J(more) === J(["standard", "classic", "split", "magazine", "minimal"]) && S.$("#pfshMore").hidden === true &&
    S.$("#pfshMoreBtn").textContent === "More layouts", J(more));
  check("A3. the current layout (no design: Centered, today's look) shows selected", S.$(".pfsh-lc[data-layout=standard]").getAttribute("aria-pressed") === "true" &&
    S.$(".pfsh-lc[data-layout=side]").getAttribute("aria-pressed") === "false");
  S.$(".pfsh-lc[data-layout=side]").click();
  check("A3. choosing Side selects it, turns the preview to Side and enables Save", S.$(".pfsh-lc[data-layout=side]").getAttribute("aria-pressed") === "true" &&
    S.$("#pfshPrev").classList.contains("is-side") && S.$("#pfshSave").disabled === false);
  S.$(".pfsh-lc[data-layout=standard]").click();
  check("A3. back to Centered, nothing is changed: Save is disabled again", S.$("#pfshSave").disabled === true);
  const pills = Array.prototype.map.call(S.doc.querySelectorAll(".pfsh-pill"), b => b.textContent);
  check("A4. the pills: Banner, Blank (POL 2026-12-25; BEFORE Show banner, Blank); Standard size, Large; Circle, Rounded square", J(pills) === J(["Banner", "Blank", "Standard size", "Large", "Circle", "Rounded square"]), J(pills));
  check("A4. Banner and Profile photo each have Adjust and Change", S.doc.querySelectorAll("[data-adjust=banner]").length === 1 && S.doc.querySelectorAll("[data-change=banner]").length === 1 &&
    S.doc.querySelectorAll("[data-adjust=avatar]").length === 1 && S.doc.querySelectorAll("[data-change=avatar]").length === 1);
  S.$(".pfsh-pill[data-pill=banner][data-v=true]").click(); S.$(".pfsh-pill[data-pill=shape][data-v=rounded]").click();
  check("A4. Blank and Rounded square reach the preview", S.$("#pfshPrev").classList.contains("is-blank") && S.$("#pfshPrev").classList.contains("is-rounded"));
  S.$(".pfsh-pill[data-pill=banner][data-v=false]").click(); S.$(".pfsh-pill[data-pill=shape][data-v=circle]").click();
  check("A5. the Bio counter reads n / 160", S.$("#pfshBioCount").textContent === "24 / 160", S.$("#pfshBioCount").textContent);
  typeIn(w, S.$("#pfshBio"), "x".repeat(161));
  check("A5. over 160 the counter turns red and Save stays off", S.$("#pfshBioCount").textContent === "161 / 160" && S.$("#pfshBioCount").className === "bad" && S.$("#pfshSave").disabled === true);
  typeIn(w, S.$("#pfshBio"), "Builder of quiet things.");
  typeIn(w, S.$("#pfshHandle"), "Ada.Stone");
  check("A6. the handle is the server's rule (lowercase, no dots): \"ada.stone\" keeps Save off", S.$("#pfshHandle").value === "ada.stone" && S.$("#pfshSave").disabled === true &&
    S.$("#pfshHandleHint").className === "pfsh-hint bad");
  typeIn(w, S.$("#pfshHandle"), "ada_stone");
  const presets = w.BFTheme.PRESETS.filter(p => p.id !== "original").length;
  check("A7. ACCENT COLOUR is the theme presets (Original and " + presets + " more)", S.doc.querySelectorAll("[data-theme-i]").length === presets + 1 && presets >= 10 &&
    S.$("[data-theme-i=\"-1\"]").getAttribute("aria-pressed") === "true");
  const secs = Array.prototype.map.call(S.doc.querySelectorAll("[data-sec]"), b => b.getAttribute("data-sec") + ":" + b.getAttribute("aria-checked"));
  check("A8. SECTIONS: a switch each for products, portfolio, videos, music and card, as saved", J(secs) === J(["products:true", "portfolio:true", "videos:true", "music:true", "card:true"]), J(secs));
  check("A9. no BIZFORCE ID row for a free account; the inline row is there", !S.$("#pfshIdRow") && S.$("#pfshInline").textContent === "Edit products, portfolio, videos and music");
  S.$("#pfshInline").click();
  check("A9. \"Edit products, portfolio, videos and music\" closes the sheet and turns on the inline mode", root.hidden === true && S.inline.length === 1);
  S = openSheet(w, { isMember: true, design: { v: 1, layout: "magazine", banner: { blank: true }, photo: { size: "l", shape: "rounded" } } });
  check("A10. a member sees the BIZFORCE ID row, which opens My BizForce ID", !!S.$("#pfshIdRow") && /^\/bizforce-id\.html\?back=/.test(S.$("#pfshIdRow").getAttribute("href")) &&
    Array.prototype.map.call(S.doc.querySelectorAll(".pfsh-h"), h => h.textContent).indexOf("BizForce ID") === 6);
  check("A10. a saved design opens as saved: Magazine selected (More layouts open), Blank, Large, Rounded square",
    S.$("#pfshMore").hidden === false && S.$("#pfshMore .pfsh-lc[data-layout=magazine]").getAttribute("aria-pressed") === "true" &&
    S.$(".pfsh-pill[data-pill=banner][data-v=true]").getAttribute("aria-pressed") === "true" && S.$(".pfsh-pill[data-pill=size][data-v=l]").getAttribute("aria-pressed") === "true" &&
    S.$(".pfsh-pill[data-pill=shape][data-v=rounded]").getAttribute("aria-pressed") === "true" && S.$("#pfshSave").disabled === true);
  w.BFProfileSheet.close();

  /* ── B ── */
  console.log("\n══ B. Cancel, Discard, Escape and Save ══");
  S = openSheet(w);
  typeIn(w, S.$("#pfshName"), "Ada S.");
  S.$("#pfshCancel").click();
  let dsh = w.document.getElementById("pfsh-discard");
  check("B1. Cancel with a change asks \"Discard your changes?\" with Keep editing and Discard", !!dsh && dsh.hidden === false && dsh.querySelector("h3").textContent === "Discard your changes?" &&
    dsh.querySelector(".pfd-keep").textContent === "Keep editing" && dsh.querySelector(".pfd-drop").textContent === "Discard" && S.$("#pfsh").hidden === false);
  check("B1. Discard is a soft red outline", /#pfsh-discard \.pfd-drop\{border:1\.5px solid rgba\(255,92,122,\.6\);background:transparent;color:#FF8FA3\}/.test(FILES[SHEET]));
  dsh.querySelector(".pfd-keep").click();
  check("B2. Keep editing keeps the sheet and the change", dsh.hidden === true && S.$("#pfsh").hidden === false && S.$("#pfshName").value === "Ada S." && S.$("#pfshSave").disabled === false);
  key(w, S.$("#pfshName"), "Escape");
  check("B3. Escape acts as Cancel (it asks too)", dsh.hidden === false);
  dsh.querySelector(".pfd-drop").click();
  check("B3. Discard closes the sheet and nothing is sent", S.$("#pfsh").hidden === true && w.__calls.filter(c => c.method !== "GET").length === 0, J(w.__calls));
  S = openSheet(w);
  S.$("#pfshCancel").click();
  check("B4. Cancel with nothing changed closes at once", S.$("#pfsh").hidden === true && w.document.getElementById("pfsh-discard").hidden === true);

  w = blank([THEME, SHEET], { answer: (m, p, b) => p === "/api/bfp/profile/me" ? { status: 200, body: { profile: Object.assign({}, PROFILE_ROW, b) } }
    : p === "/api/bfp/profile/design" ? { status: 200, body: { profile_design: b.design, design_photo_url: null } } : { status: 404, body: {} } });
  S = openSheet(w);
  typeIn(w, S.$("#pfshName"), "Ada S.");
  S.$(".pfsh-lc[data-layout=side]").click();
  S.$("[data-sec=music]").click();
  S.$("#pfshSave").click();
  await tick(20);
  const puts = w.__calls.filter(c => c.method === "PUT");
  check("B5. Save sends only what changed to PUT /api/bfp/profile/me, signed in", puts[0] && puts[0].path === "/api/bfp/profile/me" && J(puts[0].body) === J({ display_name: "Ada S.", show_music: false }) &&
    puts[0].auth === "Bearer tok", J(puts));
  check("B5. ... then the layout to PUT /api/bfp/profile/design (Side, the rest of the design unchanged)", puts[1] && puts[1].path === "/api/bfp/profile/design" && puts[1].body.design.layout === "side" &&
    puts[1].body.design.photo.size === "m" && puts[1].body.design.banner.blank === undefined, J(puts[1]));
  check("B5. after saving the sheet closes and the page is told", S.$("#pfsh").hidden === true && S.saved.length === 1 && S.saved[0].res.profile.display_name === "Ada S." && S.saved[0].res.design.layout === "side");

  w = blank([THEME, SHEET], { answer: () => ({ status: 409, body: { error: "That handle is taken." } }) });
  S = openSheet(w);
  typeIn(w, S.$("#pfshHandle"), "taken_one");
  S.$("#pfshSave").click();
  await tick(20);
  check("B6. a failed save shows the server's error and keeps the sheet open, with Save ready again", S.$("#pfsh").hidden === false && S.$("#pfshMsg").textContent === "That handle is taken." &&
    S.$("#pfshMsg").className === "pfsh-msg err" && S.$("#pfshSave").disabled === false && S.saved.length === 0);
  S.$("#pfshCancel").click();
  w.document.querySelector("#pfsh-discard .pfd-drop").click();
  check("B6. ... and Cancel still works", S.$("#pfsh").hidden === true);

  /* ── C ── */
  console.log("\n══ C. the cropper ══");
  w = blank([CROP]);
  class FakeImage { constructor() { this.naturalWidth = 1200; this.naturalHeight = 800; } set src(v) { this._s = v; setTimeout(() => this.onload && this.onload(), 0); } get src() { return this._s; } }
  w.Image = FakeImage;
  const C = w.BFCrop;
  check("C1. JPEG 0.85, longest side at most 1600 px, zoom 1x to 3x", C.QUALITY === 0.85 && C.MAX_SIDE === 1600 && C.ZOOM_MIN === 1 && C.ZOOM_MAX === 3 &&
    /c\.toBlob\(function \(b\) \{ if \(b\) resolve\(\{ blob: b, width: cw, height: ch \}\);[^\n]*"image\/jpeg", QUALITY\);/.test(FILES[CROP]) &&
    /var k = Math\.min\(1, MAX_SIDE \/ Math\.max\(outW, outH\)\);/.test(FILES[CROP]));
  let used = null;
  C.open({ src: "blob:x", shape: "circle", aspect: 1, title: "Profile photo", onUse: o => { used = o; } });
  await tick(10);
  const covers = st => !!st && st.x <= 0.001 && st.y <= 0.001 && st.x + st.w * st.scale >= st.fw - 0.001 && st.y + st.h * st.scale >= st.fh - 0.001;
  const cr = w.document.getElementById("bfcrop");
  check("C2. it opens straight away on the picture: Cancel, the title, Use; Rotate 90, the zoom and Reset", !!cr && cr.hidden === false && w.document.getElementById("bfcrop-title").textContent === "Profile photo" &&
    !!cr.querySelector("[data-bfc=cancel]") && !!cr.querySelector("[data-bfc=use]") && !!cr.querySelector("[data-bfc=rotate]") && !!cr.querySelector("[data-bfc=reset]") && !!cr.querySelector(".bfc-zoom"));
  check("C2. the circle cut-out for the profile photo", cr.querySelector(".bfc-frame").className === "bfc-frame is-circle");
  const stage = cr.querySelector(".bfc-stage");
  const ptr = (type, id, x, y) => { const e = new w.Event(type, { bubbles: true }); e.pointerId = id; e.clientX = x; e.clientY = y; stage.dispatchEvent(e); };
  stage.setPointerCapture = () => {};
  const results = [];
  results.push(["open", covers(C._state())]);
  ptr("pointerdown", 1, 100, 100); ptr("pointermove", 1, 5000, 5000); ptr("pointerup", 1, 5000, 5000);
  results.push(["drag far right and down", covers(C._state())]);
  ptr("pointerdown", 1, 100, 100); ptr("pointermove", 1, -5000, -5000); ptr("pointerup", 1, -5000, -5000);
  results.push(["drag far left and up", covers(C._state())]);
  const z = cr.querySelector(".bfc-zoom"); z.value = "3"; z.dispatchEvent(new w.Event("input", { bubbles: true }));
  results.push(["zoom 3x", covers(C._state()) && C._state().zoom === 3]);
  z.value = "9"; z.dispatchEvent(new w.Event("input", { bubbles: true }));
  results.push(["zoom past 3x stops at 3x", C._state().zoom === 3]);
  cr.querySelector("[data-bfc=rotate]").click();
  results.push(["rotate 90", covers(C._state()) && C._state().rot === 90 && C._state().w === 800]);
  ptr("pointerdown", 1, 100, 100); ptr("pointermove", 1, 4000, -4000); ptr("pointerup", 1, 4000, -4000);
  results.push(["rotated, dragged", covers(C._state())]);
  cr.querySelector("[data-bfc=reset]").click();
  results.push(["reset", covers(C._state()) && C._state().rot === 0 && C._state().zoom === 1]);
  check("C3. after every drag, zoom, rotate and reset the picture covers the whole frame (never empty space)", results.every(r => r[1]), J(results));
  key(w, w.document.body, "Escape");
  check("C4. Escape cancels: the cropper closes and nothing is used", cr.hidden === true && used === null);
  check("C5. Adjust re-opens the ORIGINAL (the sheet keeps avatar_original_url and banner_original_url, and the cropper opens on it)",
    /src = draft\[what \+ "_original_url"\] \|\| draft\[what \+ "_url"\]/.test(FILES[SHEET]) && /draft\[what \+ "_url"\] = url; draft\[what \+ "_original_url"\] = orig \|\| null;/.test(FILES[SHEET]) &&
    /window\.BFCrop\.compress\(file\)\.then\(function \(b\) \{ return window\.BFCrop\.upload\(b, folder, what \+ "-original"\); \}\)/.test(FILES[SHEET]));
  check("C5. the banner is cropped to its real shape (the page's banner box), the photo square, the ID photo 3:4",
    /aspect: what === "avatar" \? 1 : bannerAspect\(\)/.test(FILES[SHEET]) && /var el = doc\.getElementById\("bannerEl"\);/.test(FILES[SHEET]) &&
    /aspect: 3 \/ 4, title: "ID photo"/.test(FILES["bizforce-id.html"] || require("fs").readFileSync(require("path").join(H.FRONTEND, "bizforce-id.html"), "utf8")));

  /* ── D ── */
  console.log("\n══ D. the profile page, its phone header and Live ══");
  const P = FILES[PROFILE];
  check("D1. Edit Profile opens the sheet; without the sheet the old inline mode is kept", has(P, "id=\"editBtn\" onclick=\"openProfileEditor()\"") &&
    /if \(!isOwner \|\| !window\.BFProfileSheet \|\| bfProfileLoadState !== "ready"\) \{ toggleEditMode\(\); return; \}/.test(P));
  check("D1. the phone header's Edit profile opens the sheet too", /if \(typeof window\.openProfileEditor === "function" && window\.BFProfileSheet\) \{ window\.openProfileEditor\(\); return; \}/.test(FILES[SHELL]));
  check("D2. the BIZFORCE ID chip sits under the name (desktop) and under the handle and in the Side block (phone)",
    has(P, "        <span class=\"pf-title-badge\" id=\"titleBadge\" style=\"display:none\"></span>\n      </div>\n      <div id=\"pfIdChip\" hidden></div>") &&
    has(FILES[SHELL], "'<div class=\"pfs-idchip\" id=\"pfsIdChip\" hidden></div>' +") && has(FILES[SHELL], "<div class=\"pfs-idchip\" id=\"pfsIdChipSide\" hidden></div>") &&
    /window\.BFId\.mountChip\(document\.getElementById\("pfIdChip"\), uid\);/.test(P));
  check("D2. the chip asks once per member per page (the phone header re-draws)", /if \(!chipCache\[key\]\) chipCache\[key\] = api\("\/api\/id\/of\/"/.test(FILES[IDJS]));
  check("D3. the inline mode: a small fixed bar with Cancel and Done, Escape and Back close it",
    /<div class="pf-inline-bar" id="pfInlineBar" hidden role="toolbar"[^>]*>\n  <button type="button" class="pf-ib-cancel" id="pfInlineCancel" onclick="exitInlineItems\(\)">Cancel<\/button>/.test(P) &&
    has(P, "id=\"pfInlineDone\" onclick=\"exitInlineItems()\">Done</button>") && /window\.addEventListener\("popstate", function \(\) \{ if \(document\.body\.classList\.contains\("pf-inline"\)\) exitInlineItems\(true\); \}\);/.test(P) &&
    /e\.key === "Escape" && document\.body\.classList\.contains\("pf-inline"\)/.test(P));
  check("D3. the Customise button and its accent dots no longer show in edit mode", !/body\.edit-mode \.pf-custom-fab \{ display: flex; \}/.test(P) &&
    /if \(b\) \{ b\.hidden = true; b\.onclick = openPanel; \}/.test(FILES[ED]));
  check("D3. the inline mode edits the items only: the banner and photo uploads stay closed, the About form's save hidden",
    has(P, "body.edit-mode:not(.pf-inline) .pf-banner-upload-zone.can-edit { pointer-events: all; }") && has(P, "body.pf-inline #saveAboutBtn { display: none !important; }"));
  check("D3. on a phone the inline mode keeps the phone header", has(FILES[SHELL], "\"body.pf-inline .pf-nav,body.pf-inline .pf-banner,body.pf-inline .pf-header-wrap{display:none}\","));
  const L = libRequire("./lib/profileDesign");
  check("D4. Side is a layout on the server and in the renderer, in the same order", J(L.LAYOUTS) === J(["standard", "classic", "split", "magazine", "minimal", "side"]) &&
    /var LAYOUTS = \["standard", "classic", "split", "magazine", "minimal", "side"\];/.test(FILES[PD]), J(L.LAYOUTS));
  check("D4. Side puts the photo on the right, larger, and the name on the left (desktop and phone)",
    has(FILES[PD], "\"html[data-pd-layout=side] .pf-header{flex-direction:row-reverse;justify-content:space-between;align-items:flex-end;flex-wrap:nowrap}\",") &&
    has(FILES[SHELL], "\"html[data-pd-layout=side] .pfs-av{flex:none;align-self:flex-start;margin-bottom:26px;width:128px;height:128px}\",") /* POL 2026-12-25, spec-22. BEFORE 116px */ && has(FILES[SHELL], "\"html[data-pd-layout=side] .pfs-sideid{display:block;"));
  const D = L.validateDesign ? L.validateDesign({ v: 1, layout: "side", banner: { blank: true } }) : null;
  check("D4. Blank is kept only when true, and hides the banner picture", has(FILES[PD], "if (part === \"banner\" && src.blank === true) d.banner.blank = true;") &&
    has(FILES[PD], "if (b.blank === true) root.setAttribute(\"data-pd-banner-blank\", \"on\");") && has(FILES[SHELL], "\"html[data-pd-banner-blank=on] .pfs-banner{display:none!important}\","));
  void D;
  const live = FILES[LIVE];
  check("F1. on a phone Share your Live sits directly above Tools on the right (right 14, centred on its 50 px, 106 px up)",
    has(live, "\"@media (max-width: 760px){#bflv:not(.bflv-dk) .bflv-xsw{right:14px;width:50px;bottom:calc(106px + env(safe-area-inset-bottom, 0px))}}\","));
  check("F1. a desktop keeps its place (the old rule is unchanged, and the phone rule never reaches desktop Live)",
    has(live, "\".bflv-xsw{position:absolute;right:76px;bottom:calc(30px + env(safe-area-inset-bottom, 0px));display:flex;flex-direction:column;align-items:center;gap:3px;z-index:22}\",") &&
    has(live, "\".bflv-tbtn{position:absolute;right:14px;bottom:calc(30px + env(safe-area-inset-bottom, 0px));"));
  check("F1. the guests' corner keeps above Share too", /var xs = root && root\.querySelector\("\.bflv-xsw"\);\n\s*if \(xs && toolsTop !== -1\) \{ var xr = xs\.getBoundingClientRect\(\); if \(xr\.height > 0 && xr\.top - top0 < toolsTop\) toolsTop = xr\.top - top0; \}/.test(live));
  finish();
})().catch(e => { check("the run completes", false, e && e.stack); finish(); });
