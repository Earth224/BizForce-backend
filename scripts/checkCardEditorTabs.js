"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkCardEditorTabs — the Digital Card maker's optional QR code and its
   editing options in compact tabs (Nov 11 2026, card QR optional, editor tabs).

   Frontend "Card maker: QR switch, corner and generator; editing options in
   compact tabs" made the card's own QR code optional and off by default
   (media_layout.show_qr, qr_corner), added a QR Code tab with a generator, and
   moved the editing options under the theme into five scripts/bf-tabs.js tabs
   (Text, Frame, Background, Motion, QR Code). The left Card Details panel, the
   preview, the theme swatches and everything from Save Card down stay outside.

   THE PAGES RUN IN JSDOM with their own scripts (bf-card.js, bf-tabs.js, the
   page's own), QRCode / html2canvas / jsPDF stubbed and recorded, every
   request answered 500 (the public card's own fetch answered with a stubbed
   card). No network. lib/cardPage.js is required as the server runs it.

     S1  storage: show_qr is a boolean and qr_corner one of the four corners,
         server-side (sanitizeMediaLayout); anything else is dropped; a new
         card (POST) starts with media_layout {}, so no show_qr: off;
     S2  the editor: off by default (the preview, getFields, the switch);
         a missing show_qr, or anything but true, is off; true is on;
     S3  off means no QR anywhere: none drawn, the QR block, its "Scan to
         connect" label and the video QR not displayed, and the PNG, print
         file and shared image (html2canvas snapshots of the preview) taken
         with none; the public card the same, and its og:image is never a QR;
     S4  on: drawn in the chosen corner, in the editor and on the public card;
     S5  the generator: the card's own link when empty, an http or https link
         typed, nothing else (javascript:, data:, ftp:, spaces); PNG and SVG
         downloads made in the browser with no request;
     T1  every editing control in exactly one tab, the briefed one, with its
         markup (id, handler, value) as it was at PRE (output for output);
     T2  the left panel, preview, swatches, action row, bleed guides, status,
         support link, Visits and Leads outside the tabs and never hidden;
     T3  ARIA tablist / tab / tabpanel, arrows, Home and End; #ed-<tab>;
         sessionStorage bf_card_ed_tab (no localStorage); default Text;
         hidden truly hides; the row scrolls sideways; the pills are smaller;
     T4  the preview keeps updating whichever tab is open.

   NAMED (Nov 11 2026, card exports and phone layout): frontend "Card exports match
   the preview (border without CSS mask); public card centred on phones; card
   maker fits on phones; QR wording" added:
     X1  all three exports render with cardExportOptions(): scale 3, useCORS, no
         taint, and onclone = unmaskBrandBorder;
     X2  that onclone, on html2canvas's copy only: the masked layer loses its mask
         and paint, a canvas.card-brand-ring is put in front of it, and the live
         preview keeps its mask; gradient text gets a solid fill in the copy;
     X3  each border style (Glow, None, Neon Pulse, Gold, Holo Rainbow) reaches the
         ring with its own computed gradient, which parseCssGradient reads;
     X4  the public card is a column (card, then footer), centred across;
     X5  the card maker's upload rows wrap;
     X6  the wording word for word: the short-link note, the privacy note, the
         card-view guide tip, and card-view's descriptions (no "scan the QR code").
   The pixels themselves are compared in a real browser by
   scripts/browserCheckCardMaker.js.

   NAMED (Nov 13 2026, horizontal default): frontend "Card maker: horizontal by
   default; saved orientation respected". A card is horizontal unless its owner
   saved media_layout.orientation "vertical" (storage unchanged, no migration):
     O1  a new card is horizontal (no orient-vertical, the Horizontal toggle
         alone selected, a 1.75 preview, a save sends horizontal);
     O2  a saved card with no orientation, or any value but "vertical", opens
         horizontal, even after a vertical card; read only by cardOrientationOf;
     O3  a card saved vertical reopens vertical, and a save keeps it;
     O4  the PNG, the print file (its page 3.5 x 2 in landscape, or 2 x 3.5 in
         portrait) and the shared image follow the card's orientation;
     O5  the public card (and the server's /c/<slug> shell) is horizontal with
         no orientation or saved horizontal, upright when saved vertical; the
         audio bar sits under a horizontal card;
     O6  no first-paint flash: both pages' markup, with no script run, is
         already horizontal, and renderCard sets the orientation before it
         shows the card.
   The Google Wallet pass has no orientation (a generic pass), so none applies.

   MUTATE=<name> edits the files IN MEMORY. MUTATE=all runs each in its own
   process and passes only if every one fails at least one check.
   BIZFORCE_FRONTEND_DIR overrides the frontend location.
   ══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const s = require("./_shared");

const REPO = path.join(__dirname, "..");
const FRONTEND = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const MUTATE = process.env.MUTATE || "";
// The frontend commit before this change (the even orbit sky).
const PRE = "080740d";

const DC = "digital-cards.html", CV = "card-view.html", TABS_JS = "scripts/bf-tabs.js", BFCARD = "scripts/bf-card.js";
const GUIDE = "scripts/termaximus-guide.js"; // NAMED (Nov 11 2026, card exports and phone layout): the card-view tip's wording
const CPL_PATH = path.join(REPO, "lib", "cardPage.js");

const MUTATIONS = {
  // the card's QR on by default (S2)
  "qr-default-on": [[DC, "var showQr = false;\n", "var showQr = true;\n"]],
  // a saved card without show_qr read as on (S2)
  "missing-means-on": [[DC, "  showQr = qml.show_qr === true;\n", "  showQr = qml.show_qr !== false;\n"]],
  // the public card draws its QR whatever the owner chose (S3)
  "qr-on-public-when-off": [[CV, "  var on = ml.show_qr === true;\n", "  var on = true;\n"]],
  // the PNG taken with the QR shown though it is off (S3)
  // NAMED (Nov 11 2026, card exports and phone layout): re-anchored on the call's new options, cardExportOptions().
  "qr-in-png-when-off": [[DC, "    var canvas = await html2canvas(el, cardExportOptions());\n    var link = document.createElement(\"a\");\n",
    "    el.classList.remove(\"qr-off\");\n    var canvas = await html2canvas(el, cardExportOptions());\n    var link = document.createElement(\"a\");\n"]],
  // the print file taken with the QR shown though it is off (S3)
  "qr-in-print-when-off": [[DC, "    /* Render at 3x (", "    el.classList.remove(\"qr-off\");\n    /* Render at 3x ("]],
  // the "Scan to connect" label left on the card when the QR is off (S3)
  "scan-label-left": [[DC, "              <canvas id=\"qrCanvas\" width=\"90\" height=\"90\"></canvas>\n            </div>\n            <div class=\"card-qr-label\">Scan to connect</div>\n          </div>\n",
    "              <canvas id=\"qrCanvas\" width=\"90\" height=\"90\"></canvas>\n            </div>\n          </div>\n          <div class=\"card-qr-label\">Scan to connect</div>\n"]],
  // the corner choice ignored (S4)
  "corner-ignored": [[DC, "  qrCorner = QR_CORNERS.indexOf(c) !== -1 ? c : \"bottom-right\";\n", "  qrCorner = \"bottom-right\";\n"]],
  // the generator takes any scheme (S5)
  "generator-accepts-javascript-url": [[DC, "  return (u.protocol === \"http:\" || u.protocol === \"https:\") && !!u.hostname;\n", "  return !!u.protocol;\n"]],
  // the generator asks a web service for the image (S5)
  "generator-calls-network": [[DC, "  var t = drawQrGenerator();\n  if (!t.url) return;\n",
    "  var t = drawQrGenerator();\n  if (!t.url) return;\n  fetch(\"https://api.qrserver.com/v1/create-qr-code/?data=\" + encodeURIComponent(t.url));\n"]],
  // a control left out of the tabs (T1)
  "control-lost": [[DC, "            <div class=\"cust-lbl\">Background Overlay <span class=\"cust-val-badge\" id=\"bgOverlayVal\">0%</span></div>\n            <input type=\"range\" class=\"media-ctrl-sl\" style=\"width:100%;margin-top:2px\" id=\"bgOverlaySlider\" min=\"0\" max=\"100\" value=\"0\" oninput=\"applyBgOverlay(+this.value)\">\n", ""]],
  // a control's id changed in the move (T1)
  "control-id-changed": [[DC, "id=\"cardAccentColorInp\"", "id=\"cardAccentColorInput\""]],
  // the action row moved into a tab (T2)
  "action-row-in-tab": [[DC, "\n        </div>\n      </div>\n      <hr class=\"cust-divider\">\n\n      <div class=\"action-row\">", "\n      <div class=\"action-row\">"],
    [DC, "      </div>\n      <div id=\"supportOwnLink\"", "      </div>\n        </div>\n      </div>\n      <hr class=\"cust-divider\">\n      <div id=\"supportOwnLink\""]],
  // a page rule that shows every panel whatever hidden says (T3)
  "hidden-overridden": [[DC, "    #cardEdTabs .ed-panel[hidden]{display:none!important}\n", "    #cardEdTabs .ed-panel{display:flex!important}\n"]],
  // the tab not remembered (T3)
  "tab-not-remembered": [[DC, "    storage: { kind: \"session\", key: \"bf_card_ed_tab\" },\n", "    storage: { kind: \"session\", key: \"bf_card_ed_tab_\" + Math.random() },\n"]],
  // NAMED (Nov 11 2026, card exports and phone layout):
  // the export's copy keeps the CSS mask html2canvas cannot draw (X2)
  "mask-back-in-export": [[DC, "  copy.style.setProperty(\"-webkit-mask\", \"none\", \"important\");\n  copy.style.setProperty(\"mask\", \"none\", \"important\");\n  copy.style.setProperty(\"background\", \"none\", \"important\");\n", ""]],
  // the export drops the border altogether: no ring drawn (X2, X3)
  "border-dropped-from-export": [[DC, "  copy.parentNode.insertBefore(brandRingCanvas(live, doc, CARD_EXPORT_SCALE), copy);\n", ""]],
  // NAMED (Nov 11 2026, polish): the export's gradient name drawn in a flat colour, and left out of the export (X2)
  "gradient-name-flat": [[DC, "    ctx.fillStyle = paint || c.color;\n", "    ctx.fillStyle = c.color;\n"]],
  "gradient-name-dropped": [[DC, "      copyEl.appendChild(words);\n", ""]],
  // the public card back in a row, the footer beside it (X4)
  // NAMED (Nov 13 2026, Q5b): re-anchored; body's rule now also holds the screen's height (min-height 100svh)
  "footer-beside-card": [[CV, "    body{display:flex;flex-direction:column;align-items:center;justify-content:flex-start;min-height:100vh;min-height:100svh}\n", "    body{display:flex;align-items:center;justify-content:center;min-height:100vh;min-height:100svh}\n"]],
  // the upload rows kept on one line (X5)
  "upload-row-nowrap": [[DC, "    .vid-upload-row{flex-wrap:wrap}\n", "    .vid-upload-row{flex-wrap:nowrap}\n"]],
  // the short-link note says the QR is always there (X6)
  "qr-always-wording": [[DC, "This is your card's link; if you show a QR code, it opens this link once the card is saved.", "Your QR code opens this link once the card is saved."]],
  // card-view's description tells people to scan a QR code that may not be shown (X6)
  "scan-qr-description": [[CV, "<meta name=\"description\" content=\"A digital business card made with BizForce AI. Open the card to see contact details and save the contact.\"/>",
    "<meta name=\"description\" content=\"A digital business card made with BizForce AI. Tap to call or email, scan the QR code to open the card, and save the contact to your phone in one tap.\"/>"]],
  // NAMED (Nov 13 2026, horizontal default):
  // the maker back to vertical for a new card or one with no orientation saved (O1, O2)
  "default-vertical-back": [[DC, "  return ml && ml.orientation === \"vertical\" ? \"vertical\" : \"horizontal\";\n", "  return ml && ml.orientation === \"horizontal\" ? \"horizontal\" : \"vertical\";\n"],
    [DC, "var cardOrientation = \"horizontal\";\n", "var cardOrientation = \"vertical\";\n"]],
  // a card saved vertical reopened horizontal (O3)
  "saved-vertical-ignored": [[DC, "  applyCardOrientation(cardOrientationOf(card.media_layout));\n", "  applyCardOrientation(\"horizontal\");\n"]],
  // the public card drawn horizontal whatever was saved (O5)
  "public-ignores-orientation": [[CV, "  var vertical = cvOrientationOf(c.media_layout) === \"vertical\";\n", "  var vertical = false;\n"]],
  // NAMED (Nov 13 2026, Q6): the maker puts the new default over a loaded card's saved orientation, so the next save writes horizontal (Q6-1, Q6-3)
  // NAMED (Nov 13 2026, S3): re-anchored; loadCard fills the card it opens (`card`), no longer data.cards[0] by name.
  "maker-forces-horizontal": [[DC, "      fillForm(card);\n", "      fillForm(card);\n      applyCardOrientation(\"horizontal\");\n"]],
  // NAMED (Nov 13 2026, Q6): Save Card leaves the orientation out of media_layout (Q6-1, Q6-2, Q6-3)
  "save-drops-orientation": [[DC, "      border_weight: borderWeight, audio_track_name: audioTrackName, orientation: cardOrientation,\n", "      border_weight: borderWeight, audio_track_name: audioTrackName,\n"]],
  // NAMED (Nov 13 2026, Q6): the public card reads a saved "vertical" as horizontal (Q6-5, O5)
  "public-ignores-saved-vertical": [[CV, "function cvOrientationOf(ml) {\n  return ml && ml.orientation === \"vertical\" ? \"vertical\" : \"horizontal\";\n", "function cvOrientationOf(ml) {\n  return \"horizontal\";\n"]],
  // the print file's page horizontal whatever the card (O4)
  "export-ignores-orientation": [[DC, "  var isVertical = cardOrientation === \"vertical\";\n", "  var isVertical = false;\n"]],
  // the public card upright when nothing was saved (O5)
  "public-default-vertical": [[CV, "  return ml && ml.orientation === \"vertical\" ? \"vertical\" : \"horizontal\";\n", "  return ml && ml.orientation === \"horizontal\" ? \"horizontal\" : \"vertical\";\n"]],
  // the maker's markup painted upright before any script runs (O6)
  "first-paint-vertical": [[DC, "<div class=\"card-preview border-glow qr-off qr-bottom-right\" id=\"cardPreview\"", "<div class=\"card-preview border-glow qr-off qr-bottom-right orient-vertical\" id=\"cardPreview\""]],
  // the public page's horizontal layout made to wait for a class a script adds (O6)
  "public-horizontal-needs-script": [[CV, "    #cardViewport:not(.cv-vertical) #cardPreview{", "    #cardViewport.cv-horizontal #cardPreview{"]],
  // NAMED (Nov 13 2026, S3 polish, card picker; checks PK-n):
  // the picker shown to a member with one card (PK-1)
  "picker-with-one-card": [[DC, "  if (memberCards.length < 2) { wrap.hidden = true; return; }\n", "  if (memberCards.length < 1) { wrap.hidden = true; return; }\n"]],
  // the maker opens the newest card whatever was picked (PK-3b, PK-4)
  "switch-loads-wrong-card": [[DC, "  return hit || cards[0];\n", "  return cards[0];\n"]],
  // Save writes to the newest card, not the one open (PK-5)
  "save-to-wrong-card": [[DC, "      url = API_URL + \"/api/digital-cards/\" + activeCardId;\n", "      url = API_URL + \"/api/digital-cards/\" + memberCards[0].id;\n"]],
  // switching with unsaved changes asks nothing (PK-6)
  "unsaved-switch-silent": [[DC, "  if (!cardHasUnsavedChanges()) { go(); return; }\n", "  go(); return;\n"]],
  // NAMED (Nov 15 2026, S4): the whole label, clamped to two lines, and as a title (PK-2b)
  "picker-option-no-title": [[DC, "    o.title = o.textContent;\n", ""]],
  "picker-shown-no-title": [[DC, "textContent = openLabel; shown.title = openLabel; }", "textContent = openLabel; }"]],
  "picker-select-no-title": [[DC, "  sel.title = openLabel;\n", ""]],
  "picker-shown-empty": [[DC, "(document.getElementById(\"cardPickerText\") || shown).textContent = openLabel;", "void 0;"]],
  "picker-not-clamped": [[DC, "-webkit-line-clamp:2;line-clamp:2;overflow:hidden;overflow-wrap:anywhere}", "overflow-wrap:anywhere}"]],
  "picker-select-shown": [[DC, ".card-pick-box .cust-select{position:absolute;inset:0;width:100%;height:100%;opacity:0;margin:0}", ".card-pick-box .cust-select{margin:0}"]],
  // the pick is not remembered for the session (PK-3, PK-7)
  "pick-not-remembered": [[DC, "function rememberCardPick(id) { try { sessionStorage.setItem(CARD_PICK_KEY, String(id)); }", "function rememberCardPick(id) { try { void id; }"]],
  // the question's Escape does nothing (PK-6b)
  "switch-dialog-no-escape": [[DC, "      if (e.key === \"Escape\") { e.preventDefault(); done(false); return; }\n      if (e.key !== \"Tab\") return;\n      e.preventDefault();\n      var at = trap.indexOf(document.activeElement);\n      var next = e.shiftKey ? (at <= 0 ? trap.length - 1 : at - 1) : (at === -1 || at === trap.length - 1 ? 0 : at + 1);\n      trap[next].focus();\n    }\n    document.addEventListener(\"keydown\", onKey, true);\n    yes.addEventListener(\"click\", function () { done(true); });\n    no.addEventListener(\"click\", function () { done(false); });\n    back.addEventListener(\"click\", function (e) { if (e.target === back) done(false); });\n    no.focus();\n  });\n}\n\nasync function loadCard",
    "      if (e.key !== \"Tab\") return;\n      e.preventDefault();\n      var at = trap.indexOf(document.activeElement);\n      var next = e.shiftKey ? (at <= 0 ? trap.length - 1 : at - 1) : (at === -1 || at === trap.length - 1 ? 0 : at + 1);\n      trap[next].focus();\n    }\n    document.addEventListener(\"keydown\", onKey, true);\n    yes.addEventListener(\"click\", function () { done(true); });\n    no.addEventListener(\"click\", function () { done(false); });\n    back.addEventListener(\"click\", function (e) { if (e.target === back) done(false); });\n    no.focus();\n  });\n}\n\nasync function loadCard"]]
};

if (MUTATE === "all") s.runAllMutations(__filename, Object.keys(MUTATIONS));
if (MUTATE && !MUTATIONS[MUTATE]) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }

const lf = t => t.replace(/\r\n/g, "\n");
const FILES = {};
function file(f) {
  if (FILES[f] === undefined) {
    const p = path.join(FRONTEND, f);
    if (!fs.existsSync(p)) { console.error("Frontend file not found: " + p + " (set BIZFORCE_FRONTEND_DIR)."); process.exit(2); }
    FILES[f] = lf(fs.readFileSync(p, "utf8"));
  }
  return FILES[f];
}
[DC, CV, TABS_JS, BFCARD, GUIDE].forEach(file);
if (MUTATE) {
  for (const [f, from, to] of MUTATIONS[MUTATE]) FILES[f] = s.replaceOnce(file(f), from, to, MUTATE + " in " + f);
  console.log("\n!! MUTATION: " + MUTATE + " (in memory)");
}
const gitShow = f => lf(execFileSync("git", ["show", PRE + ":" + f], { cwd: FRONTEND, maxBuffer: 1 << 27 }).toString("utf8"));
const CPL = require(CPL_PATH);
const SERVER = lf(fs.readFileSync(path.join(REPO, "server.js"), "utf8"));

let JSDOM;
try { ({ JSDOM } = require("jsdom")); } catch (e) { console.log("    FAIL  jsdom could not be loaded: " + e.message); process.exit(1); }

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined && detail !== "" ? "  [" + String(detail).slice(0, 500) + "]" : "")); }
}
process.on("unhandledRejection", e => check("no page request is left unhandled", false, (e && e.message) || e));
const J = JSON.stringify;

const SKIP = /bf-theme|bf-session|bf-offline|termaximus|bf-legal-footer|bf-paywall|media-picker|^https?:/;
function scripts(raw) {
  const out = [], re = /<script(?:\s+src="([^"]+)")?[^>]*>([\s\S]*?)<\/script>/g; let m;
  while ((m = re.exec(raw))) {
    if (m[1]) { if (SKIP.test(m[1])) continue; out.push({ src: m[1].charAt(0) === "/" ? m[1].slice(1) : m[1] }); }
    else out.push({ code: m[2] });
  }
  return out;
}
const settle = ms => new Promise(r => setTimeout(r, ms || 40));

/* A page, mounted with its own scripts and recorded stubs.
   o.hash, o.session, o.card (the public card's answer), o.path (the address), o.files */
async function mount(page, o) {
  o = o || {};
  const files = Object.assign({}, FILES, o.files || {});
  const raw = files[page];
  const url = "https://bizforceai.net/" + (o.path || page) + (o.hash || "");
  const dom = new JSDOM(raw.replace(/<script[\s\S]*?<\/script>/g, ""), { url, runScripts: "dangerously", pretendToBeVisual: true }); // inline onclick / oninput run; the page's script tags are stripped and run below
  const w = dom.window;
  const log = { qr: [], dataUrls: [], svgs: [], snaps: [], fetches: [], xhr: [], downloads: [], images: [] };
  try { w.localStorage.setItem("bf_token", "check-token"); } catch (e) { /* none */ }
  try { Object.keys(o.session || {}).forEach(k => w.sessionStorage.setItem(k, o.session[k])); } catch (e) { /* none */ }
  w.fetch = (u, init) => {
    log.fetches.push(String(u));
    let r = null;
    if (o.card && /\/api\/cards\/(slug|share)\//.test(String(u))) r = { ok: true, status: 200, json: () => Promise.resolve({ card: o.card, support_links: [] }) };
    // NAMED (Nov 13 2026, Q6): o.api is a member's own card store. GET /api/digital-cards lists o.api.cards; a POST or PUT
    // is recorded in o.api.saves and becomes the stored card (as the server keeps it); an upload is answered as stored.
    if (o.api) {
      const us = String(u), m = (init && init.method) || "GET";
      if (/\/api\/digital-cards$/.test(us) && m === "GET") r = { ok: true, status: 200, json: () => Promise.resolve({ cards: JSON.parse(JSON.stringify(o.api.cards)) }) };
      if (/\/api\/digital-cards(\/[^/]+)?$/.test(us) && (m === "PUT" || m === "POST")) {
        const body = JSON.parse(init.body);
        // NAMED (Nov 13 2026, S3): a PUT names its card; with several stored cards only that one changes.
        const idm = /\/api\/digital-cards\/([^/]+)$/.exec(us);
        const at = idm && m === "PUT" ? o.api.cards.findIndex(c => c.id === decodeURIComponent(idm[1])) : -1;
        o.api.saves.push({ method: m, body, id: idm ? decodeURIComponent(idm[1]) : null });
        let row;
        if (o.api.cards.length > 1 && at !== -1) { row = Object.assign({}, o.api.cards[at], body); o.api.cards[at] = row; }
        else { row = Object.assign({ id: "c0000000-0000-4000-8000-0000000000aa" }, o.api.cards[0] || {}, body); o.api.cards = [row]; }
        r = { ok: true, status: 200, json: () => Promise.resolve({ card: JSON.parse(JSON.stringify(row)) }) };
      }
      if (/\/api\/bfp\/upload-url$/.test(us)) r = { ok: true, status: 200, json: () => Promise.resolve({ signedUrl: "https://storage.example.com/put/bg.png", publicUrl: "https://cdn.example.com/card/bg.png" }) };
      if (/^https:\/\/storage\.example\.com\//.test(us)) r = { ok: true, status: 200, json: () => Promise.resolve({}) };
      // NAMED (Nov 20 2026, P2-2): after the PUT the page asks the server to check the stored file (POST
      // /api/bfp/upload-check, lib/uploadCheck.js); BEFORE there was no such call. A good file answers { ok, type }.
      if (/\/api\/bfp\/upload-check$/.test(us)) r = { ok: true, status: 200, json: () => Promise.resolve({ ok: true, type: "image" }) };
    }
    const p = Promise.resolve(r || { ok: false, status: 500, json: () => Promise.resolve({ error: "check" }), blob: () => Promise.resolve({ type: "", size: 0 }) });
    p.catch(() => {});
    return p;
  };
  const XO = w.XMLHttpRequest.prototype.open;
  w.XMLHttpRequest.prototype.open = function (m, u) { log.xhr.push(String(u)); return XO.apply(this, arguments); };
  w.XMLHttpRequest.prototype.send = function () { /* nothing leaves */ };
  const img = Object.getOwnPropertyDescriptor(w.HTMLImageElement.prototype, "src");
  Object.defineProperty(w.HTMLImageElement.prototype, "src", { configurable: true, get() { return img.get.call(this); }, set(v) { log.images.push(String(v)); img.set.call(this, v); } });
  w.QRCode = {
    toCanvas(canvas, text, opts, cb) { log.qr.push({ id: canvas && canvas.id, text: String(text), width: opts && opts.width }); if (canvas) canvas.setAttribute("data-drawn", String(text)); if (cb) cb(null); },
    toDataURL(text, opts, cb) { log.dataUrls.push({ text: String(text), width: opts && opts.width }); cb(null, "data:image/png;base64,QUJD"); },
    toString(text, opts, cb) { log.svgs.push({ text: String(text), type: opts && opts.type }); cb(null, "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"); }
  };
  w.html2canvas = async (el, opts) => {
    const d = w.document;
    log.snaps.push({ opts, el: el && el.id, qrShown: visible(w, d.getElementById("cardQrBlock")), labelShown: visible(w, d.querySelector("#cardPreview .card-qr-label")),
      videoQrShown: visible(w, d.getElementById("cardVideoQR")), qrDrawn: !!(d.getElementById("qrCanvas") || { getAttribute() { return null; } }).getAttribute("data-drawn") });
    throw new Error("check: snapshot recorded");
  };
  w.jspdf = { jsPDF: function () { throw new Error("check"); } };
  // jsdom has no canvas: a 2D context whose drawing calls do nothing.
  const ctx2d = new Proxy({}, { get: (t, k) => (k in t ? t[k] : () => {}), set: (t, k, v) => { t[k] = v; return true; } });
  w.HTMLCanvasElement.prototype.getContext = function () { return ctx2d; };
  w.URL.createObjectURL = b => { log.blob = b; return "blob:check"; };
  w.URL.revokeObjectURL = () => {};
  w.HTMLAnchorElement.prototype.click = function () { if (this.download) log.downloads.push({ name: this.download, href: this.href }); };
  w.HTMLElement.prototype.scrollIntoView = function () {};
  w.console.error = () => {}; w.console.warn = () => {};
  w.alert = () => {};
  const errors = [];
  for (const sc of scripts(raw)) {
    try {
      if (sc.code !== undefined) { w.eval(sc.code); continue; }
      const code = files[sc.src] !== undefined ? files[sc.src] : (fs.existsSync(path.join(FRONTEND, sc.src)) ? lf(fs.readFileSync(path.join(FRONTEND, sc.src), "utf8")) : null);
      if (code !== null) w.eval(code);
    } catch (e) { errors.push((sc.src || "inline") + ": " + e.message); }
  }
  if (w.document.readyState === "loading") await new Promise(r => w.document.addEventListener("DOMContentLoaded", r));
  await settle(o.wait || 60);
  return { w, d: w.document, errors, log };
}
// Shown: no hidden ancestor and no ancestor with a computed display of none.
function visible(w, el) {
  if (!el) return false;
  for (let n = el; n && n.nodeType === 1; n = n.parentNode) {
    if (n.hidden) return false;
    if (w.getComputedStyle(n).display === "none") return false;
  }
  return true;
}
const inside = (node, anc) => { for (let n = node; n; n = n.parentNode) if (n === anc) return true; return false; };
const panelOf = (d, node) => { for (let n = node; n && n !== d; n = n.parentNode) if (n.getAttribute && n.getAttribute("role") === "tabpanel") return n.id.replace("edPanel-", ""); return null; };
const selected = d => { const t = d.querySelector("#cardEdTablist [role='tab'][aria-selected='true']"); return t ? t.getAttribute("data-ed-tab") : null; };
const shown = d => Array.prototype.filter.call(d.querySelectorAll("#cardEdTabs [role='tabpanel']"), p => !p.hidden).map(p => p.id.replace("edPanel-", ""));
const norm = html => html.replace(/\s+/g, " ").replace(/> </g, "><").trim();
const CORNERS = ["bottom-right", "bottom-left", "top-right", "top-left"];

// The controls and the tab each belongs in, as briefed.
const IDS = {
  text: ["cardFontSel", "customFontPicker", "fontPickerSelected", "fontPickerLabel", "fontPickerDropdown", "textEffectSel", "cardTextColorInp", "cardTextColorVal",
    "cardAccentColorInp", "cardAccentColorVal", "dividerSel"],
  frame: ["cornerSel", "borderSel_none", "textureSel"],
  background: ["bgOverlayVal", "bgOverlaySlider", "fi-still-img", "stillImgLibraryBtn", "stillImgName", "stillImgRemoveBtn", "stillImgCropControls", "stillImgZoomVal",
    "stillImgZoomSlider", "stillBgColorInp", "stillBgColorVal", "stillOverlayVal", "stillOverlaySlider", "stillTextToggle"],
  motion: ["transitionDurVal", "transitionDurSlider"],
  qr: ["qrShowToggle", "qrGenUrl", "qrGenUseCard", "qrGenNote", "qrGenCanvas", "qrGenPngBtn", "qrGenSvgBtn"]
};
IDS.frame = ["cornerSel", "textureSel"];
const ATTRS = { text: [["data-layout", 3]], frame: [["data-border", 5], ["data-bweight", 4]], background: [["data-still-mode", 3]], motion: [["data-vtrans", 10]], qr: [["data-qr-corner", 4]] };
const RESETS = { text: ["applyTextColor('')", "applyAccentColor('')"], background: ["applyStillBgColor('#000000')"] };
const OUTSIDE = ["fName", "fTitle", "fCompany", "fEmail", "fPhone", "fWebsite", "cardPreview", "cardBgColorInp", "cardBgColorVal", "saveBtn", "printExportBtn", "shareImageBtn",
  "bleedCheck", "saveStatus", "supportOwnLink", "cardStats", "cardLeads", "fDiscoverable", "fLeadForm"];

(async () => {
  /* ── S1. storage ── */
  console.log("\n══ S1. storage: show_qr a boolean, qr_corner a corner, server-side ══");
  const SAN = v => CPL.sanitizeMediaLayout(v).value;
  check("S1 lib/cardPage.js allows show_qr as a boolean and qr_corner as one of the four corners",
    J(CPL.MEDIA_LAYOUT_ALLOWLIST.show_qr) === J({ type: "boolean" }) && J(CPL.MEDIA_LAYOUT_ALLOWLIST.qr_corner) === J({ type: "enum", values: CORNERS }) && J(CPL.QR_CORNERS) === J(CORNERS));
  const bad = [{ show_qr: "true" }, { show_qr: 1 }, { show_qr: "yes" }, { show_qr: null }, { qr_corner: "center" }, { qr_corner: "BOTTOM-RIGHT" }, { qr_corner: 1 }, { qr_corner: "<script>" }];
  check("S1 a show_qr that is not a boolean, or a qr_corner that is not one of the four, is dropped", bad.every(b => J(SAN(b)) === "{}"), J(bad.map(SAN)));
  check("S1 true, false and each corner are kept as sent", J(SAN({ show_qr: true, qr_corner: "top-left" })) === J({ show_qr: true, qr_corner: "top-left" }) &&
    J(SAN({ show_qr: false })) === J({ show_qr: false }) && CORNERS.every(c => SAN({ qr_corner: c }).qr_corner === c));
  check("S1 the server sends media_layout through sanitizeMediaLayout, a new card starts with media_layout {} (no show_qr: off), and the public card gets what was saved",
    /var layout = cardPage\.sanitizeMediaLayout\(body\.media_layout\);/.test(SERVER) && /\n        media_layout: \{\},\n/.test(SERVER) && /media_layout: row\.media_layout \|\| \{\}/.test(SERVER));
  const head = q => CPL.renderCardHead(Object.assign({ full_name: "Jane Doe", job_title: "CEO", company: "Acme", slug: "jane-doe", media_layout: { show_qr: q } }, {})).join("\n");
  const ogOf = h => (/property="og:image" content="([^"]*)"/.exec(h) || [])[1] || "";
  check("S3 the public card's og:image is never a QR code, with the QR on or off", ogOf(head(false)) === ogOf(head(true)) && !/qr/i.test(ogOf(head(true))) && ogOf(head(true)) === CPL.DEFAULT_IMAGE, ogOf(head(true)));

  /* ── S2/S3. the editor, off by default ── */
  console.log("\n══ S2-S3. the editor: off by default, no QR anywhere when off ══");
  const E = await mount(DC);
  const d = E.d, w = E.w;
  check("the card maker's scripts run without an error", E.errors.length === 0, E.errors.join(" | "));
  const cp = d.getElementById("cardPreview");
  check("S2 off by default: the preview has qr-off and qr-bottom-right, the switch is unticked, getFields sends show_qr false and qr_corner bottom-right",
    cp.classList.contains("qr-off") && cp.classList.contains("qr-bottom-right") && d.getElementById("qrShowToggle").checked === false &&
    w.getFields().media_layout.show_qr === false && w.getFields().media_layout.qr_corner === "bottom-right", cp.className);
  w.activeSlug = "jane-doe";
  w.updatePreview();
  await w.generateQR();
  await settle(450);
  const cardQr = () => E.log.qr.filter(x => x.id === "qrCanvas" || x.id === "qrVideoCanvas");
  check("S3 off: no QR is drawn on the card, even once it has a link", cardQr().length === 0, J(cardQr()));
  check("S3 off: the QR block, its \"Scan to connect\" label and the video QR are not displayed",
    !visible(w, d.getElementById("cardQrBlock")) && !visible(w, d.querySelector("#cardPreview .card-qr-label")) && (cp.classList.add("video-mode"), !visible(w, d.getElementById("cardVideoQR"))) &&
    (cp.classList.remove("video-mode"), true) && d.querySelectorAll("#cardPreview .card-qr-label").length === 1);
  check("S3 off: the text column takes the card's width (no room kept for a QR)", w.getComputedStyle(d.querySelector("#cardPreview .card-left")).paddingRight === "0px");
  await w.downloadCard(); await w.exportPrintFile(); await w.shareCardImage();
  check("S3 off: the PNG, the print file and the shared image are taken of the preview with no QR and no label",
    E.log.snaps.length === 3 && E.log.snaps.every(x => x.el === "cardPreview" && !x.qrShown && !x.labelShown && !x.qrDrawn), J(E.log.snaps));
  // a saved card: missing, null, a string, false all mean off; true is on
  const fill = ml => { w.fillForm({ full_name: "Jane", theme: "dark", media_layout: ml }); return [w.getFields().media_layout.show_qr, cp.classList.contains("qr-off"), d.getElementById("qrShowToggle").checked]; };
  const offs = [undefined, null, {}, { show_qr: "true" }, { show_qr: 1 }, { show_qr: false }].map(fill);
  check("S2 a saved card with no show_qr, or anything but true, opens with the QR off", offs.every(x => J(x) === J([false, true, false])), J(offs));
  const onFill = fill({ show_qr: true, qr_corner: "top-left" });
  check("S2 a saved card with show_qr true opens with it on, in its corner", J(onFill) === J([true, false, true]) && cp.classList.contains("qr-top-left") && w.getFields().media_layout.qr_corner === "top-left", J(onFill));
  fill({ show_qr: true, qr_corner: "middle" });
  check("S2 an unknown corner is bottom-right", cp.classList.contains("qr-bottom-right") && w.getFields().media_layout.qr_corner === "bottom-right");
  fill({});

  /* ── S4. on, in the corner ── */
  console.log("\n══ S4. on: drawn, in the chosen corner ══");
  E.log.qr.length = 0; E.log.snaps.length = 0;
  d.getElementById("qrShowToggle").checked = true;
  d.getElementById("qrShowToggle").dispatchEvent(new w.Event("change", { bubbles: true }));
  await settle(20);
  check("S4 the switch on: the QR is drawn (the public link with via=qr) and shown with its label, and getFields sends show_qr true",
    cardQr().some(x => x.id === "qrCanvas" && x.text === "https://bizforceai.net/c/jane-doe?via=qr") && visible(w, d.getElementById("cardQrBlock")) &&
    visible(w, d.querySelector("#cardPreview .card-qr-label")) && w.getFields().media_layout.show_qr === true, J(cardQr()));
  const cornerSeen = CORNERS.map(c => {
    d.querySelector("[data-qr-corner='" + c + "']").click();
    const on = CORNERS.filter(k => cp.classList.contains("qr-" + k));
    return [c, J(on) === J([c]) && w.getFields().media_layout.qr_corner === c && d.querySelector("[data-qr-corner='" + c + "']").getAttribute("aria-pressed") === "true"];
  });
  check("S4 each corner button puts the card in that corner alone, and it is saved", cornerSeen.every(x => x[1]), J(cornerSeen));
  const css = (/<style>([\s\S]*?)<\/style>/.exec(FILES[DC]) || [])[1] || "";
  check("S4 the corners are drawn by CSS on the preview: top corners at the top, left corners on the left, upright cards included, and the video QR follows",
    css.indexOf(".card-preview.qr-off .card-right,.card-preview.qr-off .card-video-qr-ov{display:none!important}") !== -1 &&
    css.indexOf(".card-preview.qr-top-right:not(.orient-vertical) .card-right,.card-preview.qr-top-left:not(.orient-vertical) .card-right{justify-content:flex-start}") !== -1 &&
    css.indexOf(".card-preview.qr-bottom-left:not(.orient-vertical) .card-inner,.card-preview.qr-top-left:not(.orient-vertical) .card-inner{flex-direction:row-reverse}") !== -1 &&
    css.indexOf(".card-preview.orient-vertical.qr-top-right .card-inner,.card-preview.orient-vertical.qr-top-left .card-inner{flex-direction:column-reverse}") !== -1 &&
    css.indexOf(".card-preview.orient-vertical.qr-top-right .card-right,.card-preview.orient-vertical.qr-bottom-right .card-right{flex-direction:row-reverse}") !== -1 &&
    css.indexOf(".card-preview.qr-top-right .card-video-qr-ov,.card-preview.qr-top-left .card-video-qr-ov{bottom:auto;top:10px}") !== -1 &&
    css.indexOf(".card-preview.qr-bottom-left .card-video-qr-ov,.card-preview.qr-top-left .card-video-qr-ov{right:auto;left:10px}") !== -1);
  d.querySelector("[data-qr-corner='bottom-right']").click();
  await w.downloadCard();
  check("S4 on: the PNG is taken with the QR shown", E.log.snaps.length === 1 && E.log.snaps[0].qrShown && E.log.snaps[0].labelShown, J(E.log.snaps));
  d.getElementById("qrShowToggle").checked = false;
  d.getElementById("qrShowToggle").dispatchEvent(new w.Event("change", { bubbles: true }));
  check("S2 turning it off again is saved as show_qr false (sent on every save)", w.getFields().media_layout.show_qr === false && cp.classList.contains("qr-off"));

  /* ── S5. the generator ── */
  console.log("\n══ S5. the QR Code tab's generator ══");
  d.getElementById("edTab-qr").click();
  const gen = d.getElementById("qrGenUrl"), note = d.getElementById("qrGenNote");
  const genDraw = v => { E.log.qr.length = 0; gen.value = v; gen.dispatchEvent(new w.Event("input", { bubbles: true })); const g = E.log.qr.filter(x => x.id === "qrGenCanvas"); return { text: g.length ? g[g.length - 1].text : null, png: d.getElementById("qrGenPngBtn").disabled, note: note.textContent }; };
  const own = genDraw("");
  check("S5 empty: the card's own public link (with via=qr), drawn large, whether or not the QR is on the card",
    own.text === "https://bizforceai.net/c/jane-doe?via=qr" && own.png === false && cp.classList.contains("qr-off") && E.log.qr.some(x => x.id === "qrGenCanvas" && x.width >= 200), J(own));
  const okLinks = ["https://example.com/menu", "http://example.com/a?b=1"].map(v => [v, genDraw(v).text === v]);
  check("S5 a typed http or https link is drawn as typed", okLinks.every(x => x[1]), J(okLinks));
  const badLinks = ["javascript:alert(1)", "JAVASCRIPT:alert(1)", "data:text/html,<b>x</b>", "ftp://example.com/f", "mailto:a@example.com", "https://exa mple.com", "example.com", "https://"]
    .map(v => [v, genDraw(v)]);
  check("S5 anything else is refused: nothing drawn, the downloads off, and a note says what to type", badLinks.every(x => x[1].text === null && x[1].png === true && /http:\/\/ or https:\/\//.test(x[1].note)), J(badLinks));
  const before = E.log.fetches.length + E.log.xhr.length + E.log.images.length;
  genDraw("https://example.com/menu");
  E.log.downloads.length = 0;
  w.downloadQrGenerator("png"); w.downloadQrGenerator("svg");
  await settle(20);
  check("S5 Download QR (PNG) and (SVG): made in the browser by the QR library, saved as qr-code.png and qr-code.svg",
    J(E.log.downloads.map(x => x.name)) === J(["qr-code.png", "qr-code.svg"]) && E.log.downloads[0].href.indexOf("data:image/png") === 0 && E.log.downloads[1].href === "blob:check" &&
    E.log.dataUrls.some(x => x.text === "https://example.com/menu" && x.width >= 1000) && E.log.svgs.some(x => x.text === "https://example.com/menu" && x.type === "svg") &&
    E.log.blob && E.log.blob.type === "image/svg+xml", J([E.log.downloads, E.log.dataUrls, E.log.svgs]));
  check("S5 no request is made to draw or download a QR (no fetch, XHR or image load)", E.log.fetches.length + E.log.xhr.length + E.log.images.length === before,
    J([E.log.fetches.slice(-3), E.log.xhr, E.log.images]));
  E.log.downloads.length = 0;
  genDraw("javascript:alert(1)");
  w.downloadQrGenerator("png"); w.downloadQrGenerator("svg");
  await settle(20);
  check("S5 a refused link downloads nothing", E.log.downloads.length === 0, J(E.log.downloads));
  w.close();

  /* ── S3/S4 on the public card ── */
  console.log("\n══ S3-S4. the public card ══");
  const CARD = { id: "c1", slug: "jane-doe", full_name: "Jane Doe", job_title: "CEO", company: "Acme", email: "jane@example.com", phone: "+1 555 0100", website: "https://example.com", theme: "dark" };
  async function pub(ml) {
    const P = await mount(CV, { path: "c/jane-doe", card: Object.assign({}, CARD, ml === undefined ? {} : { media_layout: ml }), wait: 120 });
    const pd = P.d, pc = pd.getElementById("cardPreview"), block = pd.getElementById("cvQrBlock");
    const row = block && block.parentNode;
    const r = { errors: P.errors, drawn: P.log.qr.map(x => x.id + "=" + x.text), shown: visible(P.w, block), label: visible(P.w, pd.querySelector("#cvQrBlock .card-qr-label")),
      labels: pd.querySelectorAll(".card-qr-label").length, row: row ? (row.classList.contains("card-top-row") ? "top" : row.id === "cvBottomRow" ? "bottom" : "other") : null,
      left: !!(row && row.classList.contains("qr-left")), cls: CORNERS.filter(k => pc.classList.contains("qr-" + k)), off: pc.classList.contains("qr-off") };
    pd.getElementById("vidBox").style.display = "block";
    r.videoQr = visible(P.w, pd.querySelector("#vidBox .card-video-qr-ov"));
    P.w.close();
    return r;
  }
  const offCases = [undefined, null, {}, { show_qr: "true" }, { show_qr: false, qr_corner: "top-left" }];
  const offPub = [];
  for (const ml of offCases) offPub.push(await pub(ml));
  check("S3 public card, QR off (no media_layout, null, {}, \"true\", false): no QR drawn, the block, label and video QR not displayed",
    offPub.every(r => r.errors.length === 0 && r.drawn.length === 0 && !r.shown && !r.label && !r.videoQr && r.off && r.labels === 1), J(offPub));
  const onPub = {};
  for (const c of CORNERS) onPub[c] = await pub({ show_qr: true, qr_corner: c });
  const want = { "bottom-right": ["bottom", false], "bottom-left": ["bottom", true], "top-right": ["top", false], "top-left": ["top", true] };
  check("S4 public card, QR on: both codes drawn with the public link and via=qr, the block shown in the chosen corner's row and side, the video QR shown",
    CORNERS.every(c => { const r = onPub[c]; return r.errors.length === 0 && J(r.drawn) === J(["qrCanvas=https://bizforceai.net/c/jane-doe?via=qr", "qrVideoCanvas=https://bizforceai.net/c/jane-doe?via=qr"]) &&
      r.shown && r.label && r.videoQr && !r.off && r.row === want[c][0] && r.left === want[c][1] && J(r.cls) === J([c]); }), J(onPub));
  const noCorner = await pub({ show_qr: true });
  check("S4 public card, QR on with no corner saved: bottom-right", noCorner.row === "bottom" && noCorner.left === false && J(noCorner.cls) === J(["bottom-right"]), J(noCorner));
  check("S4 public card: the video QR follows the corner, and a hidden block keeps no room", FILES[CV].indexOf("#cardPreview.qr-off .card-video-qr-ov,#cardPreview.qr-off #vidBox .card-video-qr-ov{display:none!important}") !== -1 &&
    FILES[CV].indexOf("#cardPreview.qr-bottom-left .card-video-qr-ov,#cardPreview.qr-top-left .card-video-qr-ov{right:auto;left:16px}") !== -1 && /<div class="cv-qr-block" id="cvQrBlock" hidden>/.test(FILES[CV]));
  const shellOk = (() => { try { return fs.readFileSync(path.join(REPO, "lib", "cardShell.generated.js"), "utf8").indexOf("cvQrBlock") !== -1; } catch (e) { return false; } })();
  check("S3 the server's card shell (lib/cardShell.generated.js) is built from this card-view.html", shellOk);

  /* ── X1-X6. card exports and phone layout (NAMED Nov 11 2026, card exports and phone layout) ── */
  console.log("\n══ X1-X3. the exports: no CSS mask in html2canvas's copy, the border drawn as a ring ══");
  const X = await mount(DC);
  const xd = X.d, xw = X.w;
  check("X the card maker's scripts run without an error", X.errors.length === 0, X.errors.join(" | "));
  await xw.downloadCard(); await xw.exportPrintFile(); await xw.shareCardImage();
  const optsOk = X.log.snaps.map(x => !!x.opts && x.opts.scale === 3 && x.opts.useCORS === true && x.opts.allowTaint === false && x.opts.onclone === xw.unmaskBrandBorder);
  check("X1 Download PNG, Export Print File and Share as Image all render with cardExportOptions(): scale 3, useCORS, no taint, onclone unmaskBrandBorder",
    X.log.snaps.length === 3 && optsOk.every(Boolean) && (FILES[DC].match(/html2canvas\(el, cardExportOptions\(\)\)/g) || []).length === 3 &&
    (FILES[DC].match(/html2canvas\(/g) || []).length === 3, J(optsOk));
  // html2canvas's copy of the page: the same markup and styles, no scripts; its canvases record what is drawn.
  function exportCopy() {
    const C = new JSDOM(xd.documentElement.outerHTML);
    // NAMED (Nov 11 2026, polish): each canvas gets its own context and its own record (the ring's calls, then the
    // gradient name's), the stub also answers measureText (the gradient text's baseline), and fillText records the
    // fillStyle it was given, so the gradient name's canvas is seen as drawn.
    const byCanvas = new Map();
    const makeCtx = calls => {
      const grad = () => ({ addColorStop: (at, c) => calls.push(["addColorStop", at, c]) });
      return new Proxy({}, { get: (t, k) => (k in t ? t[k] : (k === "createLinearGradient" || k === "createRadialGradient" ? (...a) => { calls.push([k].concat(a)); const g = grad(); g.isGradient = true; return g; } :
        k === "measureText" ? (txt) => ({ width: String(txt).length * 8, fontBoundingBoxAscent: 16, fontBoundingBoxDescent: 4 }) :
        k === "fillText" ? (...a) => { calls.push([k].concat(a, [t.fillStyle && t.fillStyle.isGradient ? "gradient" : String(t.fillStyle)])); } :
        (...a) => { calls.push([k].concat(a)); })), set: (t, k, v) => { t[k] = v; return true; } });
    };
    C.window.HTMLCanvasElement.prototype.getContext = function () { if (!byCanvas.has(this)) byCanvas.set(this, { calls: [], ctx: null }); const e = byCanvas.get(this); if (!e.ctx) e.ctx = makeCtx(e.calls); return e.ctx; };
    xw.unmaskBrandBorder(C.window.document);
    const copy = C.window.document.querySelector("#cardPreview .card-brand-border");
    const ring = copy && copy.previousElementSibling;
    const isRing = !!(ring && ring.tagName === "CANVAS" && ring.classList.contains("card-brand-ring"));
    const calls = isRing && byCanvas.has(ring) ? byCanvas.get(ring).calls : [];
    const nameCanvas = C.window.document.querySelector("#pName canvas.card-gradient-text");
    const nameCalls = nameCanvas && byCanvas.has(nameCanvas) ? byCanvas.get(nameCanvas).calls : [];
    return { C, copy, ring: isRing ? ring : null, data: isRing ? JSON.parse(ring.getAttribute("data-ring") || "{}") : null, calls, nameCalls, style: copy ? copy.getAttribute("style") || "" : "" };
  }
  const liveLayer = xd.querySelector("#cardPreview .card-brand-border");
  // jsdom lays nothing out: the layer is given a card's size. And its style cascade lets a 'background' shorthand
  // undo a later background-clip:text, so the name's gradient text is set inline here, as a browser computes it.
  Object.defineProperty(liveLayer, "offsetWidth", { configurable: true, value: 340 });
  Object.defineProperty(liveLayer, "offsetHeight", { configurable: true, value: 200 });
  const NAME_FX = "background-image: linear-gradient(135deg, rgb(34, 211, 238), rgb(168, 85, 247)); -webkit-background-clip: text; background-clip: text; color: transparent;";
  xd.getElementById("pName").setAttribute("style", NAME_FX);
  // NAMED (Nov 11 2026, polish): the name is given a size, and each word range a box, as a browser lays them out, so the
  // export's gradient-text pass (gradientTextCanvas) has something to draw.
  const nameLive = xd.getElementById("pName");
  Object.defineProperty(nameLive, "offsetWidth", { configurable: true, value: 240 });
  Object.defineProperty(nameLive, "offsetHeight", { configurable: true, value: 30 });
  nameLive.getBoundingClientRect = () => ({ left: 20, top: 40, right: 260, bottom: 70, width: 240, height: 30 });
  const wordBox = { left: 24, top: 44, right: 84, bottom: 66, width: 60, height: 22 };
  xw.Range.prototype.getClientRects = function () { return [wordBox]; };
  xw.Range.prototype.getBoundingClientRect = function () { return wordBox; };
  const ex = exportCopy();
  const prop = (st, p) => [st.getPropertyValue(p), st.getPropertyPriority(p)];
  check("X2 in the copy, the masked layer loses its mask and its paint (mask, -webkit-mask and background none, !important), keeping its stamps",
    !!ex.copy && J(prop(ex.copy.style, "mask")) === J(["none", "important"]) && /-webkit-mask:\s*none\s*!important/.test(ex.style) &&
    J(prop(ex.copy.style, "background")) === J(["none", "important"]) && J(prop(ex.copy.style, "animation")) === J(["none", "important"]) && ex.copy.className === "card-brand-border", ex.style);
  check("X2 in the copy, a canvas.card-brand-ring is put in front of the layer, over the card (z-index 30), clipped to the ring (evenodd) and painted",
    !!ex.ring && /z-index:\s*30/.test(ex.ring.getAttribute("style")) && ex.calls.some(c => c[0] === "clip" && c[1] === "evenodd") &&
    ex.calls.filter(c => c[0] === "fillRect").length >= 3, J(ex.calls.slice(0, 8)));
  check("X2 the live preview is not touched: its layer keeps no inline style and no ring is added to the page",
    !!liveLayer && liveLayer.getAttribute("style") === null && xd.querySelectorAll(".card-brand-ring").length === 0 && /mask:linear-gradient\(#fff 0 0\) content-box,linear-gradient\(#fff 0 0\);mask-composite:exclude/.test(FILES[DC]));
  const textLive = Array.prototype.filter.call(xd.querySelectorAll("#cardPreview *"), n => { const c = xw.getComputedStyle(n); return (c.webkitBackgroundClip || c.backgroundClip) === "text"; });
  const pName = ex.C.window.document.getElementById("pName");
  /* NAMED (Nov 11 2026, polish): BEFORE the copy filled the gradient name with its gradient's first colour. AFTER its own
     text is transparent (no bar, no flat fill) and a canvas.card-gradient-text inside it draws every word of the name with
     the name's own gradient (both stops, filled as a gradient, never a flat colour); the page keeps its gradient text. */
  const nameCv = pName && pName.querySelector("canvas.card-gradient-text");
  const nameWords = xd.getElementById("pName").textContent.trim().split(/\s+/).filter(Boolean);
  const drawn = ex.nameCalls.filter(c => c[0] === "fillText");
  check("X2 gradient text (the name): in the copy its own text is transparent and a canvas.card-gradient-text draws each word with the name's gradient; the page keeps its gradient",
    textLive.some(n => n.id === "pName") && !!pName && J(prop(pName.style, "background")) === J(["none", "important"]) && J(prop(pName.style, "color")) === J(["transparent", "important"]) &&
    J(prop(pName.style, "-webkit-text-fill-color")) === J(["transparent", "important"]) && !!nameCv && nameWords.length > 0 &&
    J(JSON.parse(nameCv.getAttribute("data-words") || "[]").map(w => w.toLowerCase())) === J(nameWords.map(w => w.toLowerCase())) &&
    drawn.length === nameWords.length && drawn.every(c => c[c.length - 1] === "gradient") &&
    J(ex.nameCalls.filter(c => c[0] === "addColorStop").map(c => c[2])) === J(["rgb(34, 211, 238)", "rgb(168, 85, 247)"]) &&
    xd.getElementById("pName").getAttribute("style") === NAME_FX && /linear-gradient/.test(xw.getComputedStyle(xd.getElementById("pName")).backgroundImage) &&
    /\.card-preview\[data-theme="dark"\] \.card-name\{background:linear-gradient\(135deg,#22d3ee,#a855f7\);-webkit-background-clip:text;background-clip:text;color:transparent\}/.test(css),
    J([textLive.map(n => n.id || n.className), pName && pName.getAttribute("style"), nameCv && nameCv.getAttribute("data-words"), nameWords, drawn.slice(0, 4)]));
  const BASE = 5, STOPS = { glow: BASE, none: BASE, "neon-pulse": BASE, gold: 4, "holo-rainbow": 7 };
  const FIRST = { glow: "rgb(26, 58, 92)", none: "rgb(26, 58, 92)", "neon-pulse": "rgb(26, 58, 92)", gold: "rgb(255, 215, 0)", "holo-rainbow": "rgb(255, 0, 128)" };
  const styleSeen = Object.keys(STOPS).map(st => {
    xd.querySelector("[data-border='" + st + "']").click();
    const e = exportCopy(), live = xw.getComputedStyle(xd.querySelector("#cardPreview .card-brand-border")).backgroundImage;
    const g = e.data && xw.parseCssGradient(e.data.image);
    const stops = e.calls.filter(c => c[0] === "addColorStop").map(c => c[2]);
    // the ring's own stops, then 4 for its two inset shades
    return [st, !!e.ring && e.data.image === live && !!g && g.stops.length === STOPS[st] && g.stops[0].color === FIRST[st] && stops.length === STOPS[st] + 4 && stops[0] === FIRST[st] &&
      xd.getElementById("cardPreview").classList.contains("border-" + st), g ? g.stops.length : null, stops.length];
  });
  check("X3 each border style (Glow, None, Neon Pulse, Gold, Holo Rainbow) reaches the export's ring with its own gradient, read by parseCssGradient and drawn stop for stop",
    styleSeen.every(x => x[1]), J(styleSeen));
  const parsed = [xw.parseCssGradient("linear-gradient(135deg, rgb(255, 215, 0), rgb(255, 140, 0) 40%, rgba(0, 0, 0, 0.5))"), xw.parseCssGradient("linear-gradient(to right, red, blue)"), xw.parseCssGradient("none")];
  check("X3 parseCssGradient reads angles, 'to' directions, rgb()/rgba() colours and stop positions, and nothing from 'none'",
    J(parsed[0]) === J({ angle: 135, stops: [{ color: "rgb(255, 215, 0)", at: 0 }, { color: "rgb(255, 140, 0)", at: 0.4 }, { color: "rgba(0, 0, 0, 0.5)", at: 1 }] }) &&
    J(parsed[1]) === J({ angle: 90, stops: [{ color: "red", at: 0 }, { color: "blue", at: 1 }] }) && parsed[2] === null, J(parsed));
  check("X3 the print file's page takes the card's orientation (landscape for a horizontal card)",
    FILES[DC].indexOf("var doc = new JsPDF({ unit: \"in\", format: [W, H], orientation: W > H ? \"landscape\" : \"portrait\" });") !== -1);

  console.log("\n══ X4-X5. phones: the public card in a column, the maker's upload rows wrap ══");
  const rows = Array.prototype.slice.call(xd.querySelectorAll(".vid-upload-row"));
  check("X5 the card maker's upload rows (" + rows.length + ") wrap rather than widen the column, the file name taking what is left",
    rows.length === 4 && rows.every(r => xw.getComputedStyle(r).flexWrap === "wrap") && css.indexOf(".vid-upload-row .vid-upload-name{flex:1 1 120px}") !== -1, J(rows.map(r => xw.getComputedStyle(r).flexWrap)));
  xw.close();
  const V = await mount(CV, { path: "c/jane-doe", card: CARD, wait: 120 });
  const vb = V.w.getComputedStyle(V.d.body), vh = V.w.getComputedStyle(V.d.documentElement);
  check("X4 the public card's page is a column (the card, then the footer below it), centred across, scrolling down and never sideways",
    V.errors.length === 0 && vb.display === "flex" && vb.flexDirection === "column" && vb.alignItems === "center" && vb.overflowX === "hidden" && vh.overflowX === "hidden" &&
    vb.overflow !== "hidden" && !/html,body\{[^}]*overflow:hidden/.test(FILES[CV]) && !/html,body\{[^}]*height:100%/.test(FILES[CV].replace(/min-height:100%/g, "")),
    J([vb.display, vb.flexDirection, vb.alignItems, vb.overflowX, vh.overflowX]));
  V.w.close();

  console.log("\n══ X6. the wording: a QR code only when shown ══");
  check("X6 the short-link note, word for word",
    FILES[DC].indexOf(">3 to 40 lowercase letters, numbers and hyphens. This is your card's link; if you show a QR code, it opens this link once the card is saved.</p>") !== -1 &&
    FILES[DC].indexOf("Your QR code opens this link") === -1);
  check("X6 the privacy note, word for word",
    FILES[DC].indexOf(">A field you untick is not sent to anyone who opens your card, scans its QR code (when shown) or saves the contact.</p>") !== -1);
  const cvDesc = "A digital business card made with BizForce AI. Open the card to see contact details and save the contact.";
  check("X6 card-view's description and og:description, word for word, and no \"scan the QR code\" anywhere in card-view.html",
    FILES[CV].indexOf("<meta name=\"description\" content=\"" + cvDesc + "\"/>") !== -1 && FILES[CV].indexOf("<meta property=\"og:description\" content=\"" + cvDesc + "\"/>") !== -1 &&
    !/scan the qr code/i.test(FILES[CV]));
  const shell = (() => { try { return fs.readFileSync(path.join(REPO, "lib", "cardShell.generated.js"), "utf8"); } catch (e) { return ""; } })();
  check("X6 the server's card shell carries the same description and no \"scan the QR code\"", shell.indexOf(cvDesc) !== -1 && !/scan the qr code/i.test(shell));
  const tip = "The card's short link, and its QR code when the owner shows one, open this same page, so anyone you share it with sees what you see.";
  check("X6 the card-view guide tip, word for word, at most 160 characters", FILES[GUIDE].indexOf("\"" + tip + "\"") !== -1 && tip.length <= 160 &&
    FILES[GUIDE].indexOf("its QR codes open this same page") === -1);

  /* ── T1-T4. the tabs ── */
  console.log("\n══ T1-T2. every control in exactly one tab; the rest outside ══");
  const T = await mount(DC);
  const td = T.d, tw = T.w;
  const wrap = td.getElementById("cardEdTabs");
  const tabs = Array.prototype.slice.call(td.querySelectorAll("#cardEdTablist [role='tab']"));
  check("T1 the tabs are Text, Frame, Background, Motion, QR Code", J(tabs.map(t => t.textContent)) === J(["Text", "Frame", "Background", "Motion", "QR Code"]), J(tabs.map(t => t.textContent)));
  const wrongId = [];
  Object.keys(IDS).forEach(tab => IDS[tab].forEach(id => {
    const n = td.querySelectorAll("[id='" + id + "']");
    if (n.length !== 1 || panelOf(td, n[0]) !== tab) wrongId.push(id + "@" + (n.length === 1 ? panelOf(td, n[0]) : n.length + "x"));
  }));
  Object.keys(ATTRS).forEach(tab => ATTRS[tab].forEach(([a, count]) => {
    const n = Array.prototype.slice.call(td.querySelectorAll("[" + a + "]"));
    if (n.length !== count || !n.every(x => panelOf(td, x) === tab)) wrongId.push(a + "@" + n.map(x => panelOf(td, x)).join("/"));
  }));
  Object.keys(RESETS).forEach(tab => RESETS[tab].forEach(on => {
    const n = Array.prototype.filter.call(td.querySelectorAll("button"), b => b.getAttribute("onclick") === on);
    if (n.length !== 1 || panelOf(td, n[0]) !== tab) wrongId.push(on + "@" + n.map(x => panelOf(td, x)).join("/"));
  }));
  const drag = Array.prototype.filter.call(td.querySelectorAll("#cardEdTabs div"), x => x.textContent === "drag preview to reposition");
  if (drag.length !== 1 || panelOf(td, drag[0]) !== "background") wrongId.push("drag-note");
  check("T1 every control is in exactly one tab, the briefed one, and every id is on exactly one element", wrongId.length === 0, wrongId.join(", "));
  // output for output: each control of PRE's options block is here, unchanged
  const OLD = new JSDOM(gitShow(DC).replace(/<script[\s\S]*?<\/script>/g, "")).window.document;
  const oldWrap = OLD.querySelector(".cust-wrap");
  const ctl = root => Array.prototype.filter.call(root.querySelectorAll("[id],[data-layout],[data-border],[data-bweight],[data-still-mode],[data-vtrans],button,input,select"), () => true);
  const oldCtl = ctl(oldWrap).map(x => norm(x.outerHTML));
  const NEW = new JSDOM(FILES[DC].replace(/<script[\s\S]*?<\/script>/g, "")).window.document;
  const newWrap = NEW.getElementById("cardEdTabs");
  const newCtl = ctl(newWrap).filter(x => x.getAttribute("role") !== "tabpanel" && !inside(x, NEW.getElementById("edPanel-qr")) && !inside(x, NEW.getElementById("cardEdTablist"))).map(x => norm(x.outerHTML));
  const lost = oldCtl.filter(h => newCtl.indexOf(h) === -1), added = newCtl.filter(h => oldCtl.indexOf(h) === -1);
  check("T1 every control of the old options block (" + oldCtl.length + ") is in the tabs exactly as it was (id, handler, value), and the first four tabs add none",
    oldCtl.length === 58 && lost.length === 0 && added.length === 0 && newCtl.length === oldCtl.length, J({ lost: lost.slice(0, 3), added: added.slice(0, 3), old: oldCtl.length, now: newCtl.length }));
  const notIn = OUTSIDE.filter(id => { const n = td.getElementById(id); return !n || inside(n, wrap); });
  const actions = td.querySelector(".action-row"), themes = td.querySelector(".theme-selector");
  const order = (a, b) => !!(a && b && (a.compareDocumentPosition(b) & tw.Node.DOCUMENT_POSITION_FOLLOWING));
  check("T2 the left panel, preview, theme swatches with their colour and Reset, action row, bleed guides, status, support link, Visits and Leads are outside the tabs",
    notIn.length === 0 && actions && !inside(actions, wrap) && actions.querySelectorAll("button").length === 6 && themes && !inside(themes, wrap) &&
    order(themes, wrap) && order(td.getElementById("cardPreview"), wrap) && order(wrap, actions) && order(actions, td.getElementById("cardStats")), notIn.join(","));
  const always = () => OUTSIDE.concat([]).every(id => visible(tw, td.getElementById(id)) || id === "supportOwnLink") && visible(tw, actions) && visible(tw, themes);
  const alwaysSeen = ["text", "frame", "background", "motion", "qr"].map(t => { td.getElementById("edTab-" + t).click(); return [t, always()]; });
  check("T2 whichever tab is open, all of them stay shown", alwaysSeen.every(x => x[1]), J(alwaysSeen));

  console.log("\n══ T3. ARIA, keys, hashes, remembering, hidden ══");
  T.w.close();
  const A = await mount(DC);
  const ad = A.d, aw = A.w;
  const list = ad.getElementById("cardEdTablist");
  const atabs = Array.prototype.slice.call(ad.querySelectorAll("#cardEdTablist [role='tab']"));
  check("T3 one tablist in the options; each tab a button with aria-controls its tabpanel, which is aria-labelledby it",
    !!list && list.getAttribute("role") === "tablist" && ad.querySelectorAll("#cardEdTabs [role='tablist']").length === 1 && atabs.length === 5 && atabs.every(t => t.tagName === "BUTTON" && t.parentNode === list &&
      ad.getElementById(t.getAttribute("aria-controls")) && ad.getElementById(t.getAttribute("aria-controls")).getAttribute("role") === "tabpanel" &&
      ad.getElementById(t.getAttribute("aria-controls")).getAttribute("aria-labelledby") === t.id));
  check("T3 the default is Text: selected, the only panel shown, the only tab in the tab order", selected(ad) === "text" && J(shown(ad)) === J(["text"]) &&
    atabs.filter(t => t.getAttribute("tabindex") === "0").length === 1 && atabs[0].getAttribute("tabindex") === "0");
  const key = (k, from) => { const t = ad.getElementById("edTab-" + from); t.focus(); t.dispatchEvent(new aw.KeyboardEvent("keydown", { key: k, bubbles: true })); return selected(ad); };
  check("T3 Right from Text is Frame, Left from Text wraps to QR Code, End is QR Code, Home is Text, and focus follows",
    key("ArrowRight", "text") === "frame" && key("ArrowLeft", "text") === "qr" && key("End", "frame") === "qr" && key("Home", "qr") === "text" && ad.activeElement === ad.getElementById("edTab-text"), selected(ad));
  ad.getElementById("edTab-background").click();
  check("T3 pressing a tab shows its panel alone and writes #ed-background", selected(ad) === "background" && J(shown(ad)) === J(["background"]) && aw.location.hash === "#ed-background", aw.location.hash);
  check("T3 the tab is remembered in sessionStorage bf_card_ed_tab, and nothing is kept in localStorage", aw.sessionStorage.getItem("bf_card_ed_tab") === "background" &&
    Object.keys(aw.localStorage).every(k => !/bf_card_ed_tab/.test(k)), Object.keys(aw.localStorage).join(","));
  const hiddenOk = Array.prototype.every.call(ad.querySelectorAll("#cardEdTabs [role='tabpanel']"), p => (aw.getComputedStyle(p).display === "none") === (p.id !== "edPanel-background"));
  check("T3 hidden truly hides: '#cardEdTabs .ed-panel[hidden]' is display:none !important, no page rule forces a panel's display, and only the open panel is displayed",
    css.indexOf("#cardEdTabs .ed-panel[hidden]{display:none!important}") !== -1 && !/\.(ed|deck)-panel(?!\[hidden\])[^{,]*\{[^}]*display:[^;}]*!important/.test(css) &&
    FILES[TABS_JS].indexOf(".deck-panel[hidden] { display: none !important; }") !== -1 && hiddenOk);
  check("T3 the tab row scrolls sideways on a narrow screen, and its pills are smaller than the agent pages'",
    list.classList.contains("deck-tabs-scroll") && /\.ed-tabs \.deck-tab\{font-size:\.66rem;[^}]*padding:5px 10px/.test(css) && FILES[TABS_JS].indexOf("font-size: .82rem") !== -1);
  check("T3 digital-cards.html loads bf-tabs.js (no new library) and starts the tabs with BFTabs.create, #ed- hashes and the session key",
    /<script src="\/scripts\/bf-tabs\.js"><\/script>/.test(FILES[DC]) && /hash: function \(n\) \{ return "#ed-" \+ n; \},/.test(FILES[DC]) && /storage: \{ kind: "session", key: "bf_card_ed_tab" \},/.test(FILES[DC]) &&
    /fallback: "text",/.test(FILES[DC]));
  A.w.close();
  const hashes = {};
  for (const t of ["text", "frame", "background", "motion", "qr"]) { const H = await mount(DC, { hash: "#ed-" + t }); hashes[t] = selected(H.d) === t && J(shown(H.d)) === J([t]); H.w.close(); }
  check("T3 each address #ed-text, #ed-frame, #ed-background, #ed-motion, #ed-qr opens its tab", Object.values(hashes).every(Boolean), J(hashes));
  const R = await mount(DC, { session: { bf_card_ed_tab: "motion" } });
  check("T3 with no address, the remembered tab opens (Motion)", selected(R.d) === "motion" && J(shown(R.d)) === J(["motion"]), selected(R.d));
  R.w.close();
  const R2 = await mount(DC, { session: { bf_card_ed_tab: "motion" }, hash: "#ed-qr" });
  check("T3 an address beats the remembered tab", selected(R2.d) === "qr", selected(R2.d));
  R2.w.close();
  const R3 = await mount(DC, { session: { bf_card_ed_tab: "nonsense" }, hash: "#something-else" });
  check("T3 an unknown tab or address falls back to Text", selected(R3.d) === "text", selected(R3.d));
  R3.w.close();

  console.log("\n══ T4. the preview keeps updating from every tab ══");
  const U = await mount(DC);
  const ud = U.d, uw = U.w;
  const results = [];
  const fire = (el, type) => el.dispatchEvent(new uw.Event(type, { bubbles: true }));
  const nameEl = ud.getElementById("fName");
  const tabActions = {
    text: () => { ud.getElementById("textEffectSel").value = "glow"; fire(ud.getElementById("textEffectSel"), "change"); return uw.getFields().media_layout.text_effect === "glow"; },
    frame: () => { ud.querySelector("[data-border='gold']").click(); return ud.getElementById("cardPreview").classList.contains("border-gold"); },
    background: () => { const sl = ud.getElementById("bgOverlaySlider"); sl.value = "40"; fire(sl, "input"); return uw.getFields().media_layout.bg_overlay === 40 && ud.getElementById("bgOverlayVal").textContent === "40%"; },
    motion: () => { ud.querySelector("[data-vtrans='iris']").click(); return uw.getFields().media_layout.vid_transition === "iris" && ud.querySelector("[data-vtrans='iris']").classList.contains("active"); },
    /* FIX2 2026-12-29: a card with no link yet shows no box but the note; once it has a link the box is there and the note is gone. BEFORE: the box at once, empty */
    qr: () => { const off = () => ud.getElementById("cardPreview").classList.contains("qr-off"), note = () => !ud.getElementById("qrSaveNote").hidden; ud.getElementById("qrShowToggle").click(); const unsaved = off() && note(), was = uw.activeShareToken; uw.activeShareToken = "stand-in-0001"; uw.generateQR(); const saved = !off() && !note(); uw.activeShareToken = was; uw.generateQR(); return !was && unsaved && saved && off(); }
  };
  for (const t of Object.keys(tabActions)) {
    ud.getElementById("edTab-" + t).click();
    nameEl.value = "Name in " + t; fire(nameEl, "input");
    results.push([t, ud.getElementById("pName").textContent === "Name in " + t, tabActions[t]()]);
  }
  check("T4 with each tab open, typing a name updates the preview, and that tab's controls still work", results.every(r => r[1] && r[2]), J(results));
  U.w.close();

  /* ── O1-O6. NAMED (Nov 13 2026, horizontal default) ── */
  console.log("\n══ O1-O6. horizontal by default; a saved orientation kept ══");
  const O = await mount(DC);
  const od = O.d, ow = O.w, ocp = od.getElementById("cardPreview");
  const orientNow = () => ({ vertical: ocp.classList.contains("orient-vertical"), toggle: Array.prototype.filter.call(od.querySelectorAll("[data-orient]"), b => b.classList.contains("active")).map(b => b.getAttribute("data-orient")).join(),
    saved: ow.getFields().media_layout.orientation, aspect: ow.getComputedStyle(ocp).aspectRatio });
  // jsdom gives the computed aspect-ratio as written: "1.75 / 1" for the card, "1/1.75" for the upright one.
  // NAMED (Nov 13 2026, Q5b): the upright preview was 9 / 16; it is 1 : 1.75 now, the public card's and the print page's shape.
  const H_STATE = J({ vertical: false, toggle: "horizontal", saved: "horizontal", aspect: "1.75 / 1" });
  const V_STATE = J({ vertical: true, toggle: "vertical", saved: "vertical", aspect: "1/1.75" });
  check("the card maker's scripts run without an error", O.errors.length === 0, O.errors.join(" | "));
  check("O1 a new card (nothing loaded) is horizontal: no orient-vertical, the Horizontal toggle alone selected, a 1.75 preview, and a save sends horizontal",
    J(orientNow()) === H_STATE, J(orientNow()));
  // Each case after a vertical card, so a value carried over from the card before cannot pass for the default.
  const unsaved = [undefined, null, {}, { orientation: null }, { orientation: "" }, { orientation: "sideways" }, { orientation: "Vertical" }, { orientation: "horizontal" }].map(ml => {
    ow.fillForm({ full_name: "Jane", theme: "dark", media_layout: { orientation: "vertical" } });
    ow.fillForm({ full_name: "Jane", theme: "dark", media_layout: ml });
    return [ml === undefined ? "no media_layout" : J(ml), J(orientNow()) === H_STATE];
  });
  check("O2 a saved card with no orientation (no media_layout, null, {}, null, \"\", an unknown value) opens horizontal, and saved horizontal stays horizontal",
    unsaved.every(x => x[1]), J(unsaved.filter(x => !x[1])));
  ow.fillForm({ full_name: "Jane", theme: "dark", media_layout: { orientation: "vertical" } });
  check("O3 a card saved vertical reopens vertical: orient-vertical, the Vertical toggle alone selected, a 1 : 1.75 preview, and a save keeps vertical",
    J(orientNow()) === V_STATE, J(orientNow()));
  check("O2 the orientation is read only through cardOrientationOf, which gives vertical for \"vertical\" alone",
    ow.cardOrientationOf({ orientation: "vertical" }) === "vertical" && [undefined, null, {}, { orientation: "x" }, { orientation: "horizontal" }].every(m => ow.cardOrientationOf(m) === "horizontal") &&
    (FILES[DC].match(/applyCardOrientation\(/g) || []).length === 4 && (FILES[DC].match(/ml\.orientation/g) || []).length === 1 &&
    FILES[DC].indexOf("  return ml && ml.orientation === \"vertical\" ? \"vertical\" : \"horizontal\";\n") !== -1);
  // The exports: html2canvas records the element it is given and hands back a canvas; jsPDF records its page.
  const shots = [], pages = [];
  ow.html2canvas = async el => { shots.push(el && el.id + (el.classList.contains("orient-vertical") ? " vertical" : " horizontal")); return { width: 1050, height: 600, toDataURL: () => "data:image/png;base64,QUJD", getContext: () => null }; };
  ow.jspdf = { jsPDF: function (o) { pages.push(o); this.addImage = () => {}; this.save = () => {}; this.setDrawColor = () => {}; this.setLineWidth = () => {}; this.rect = () => {}; } };
  od.getElementById("bleedCheck").checked = false;
  const exportsOf = async orient => {
    ow.fillForm({ full_name: "Jane", theme: "dark", media_layout: orient ? { orientation: orient } : {} });
    shots.length = 0; pages.length = 0;
    await ow.downloadCard(); await ow.exportPrintFile();
    return { shots: shots.slice(), page: pages.length === 1 ? J(pages[0]) : pages.length + " pages" };
  };
  const exH = await exportsOf(null), exV = await exportsOf("vertical"), exH2 = await exportsOf("horizontal");
  const PAGE_H = J({ unit: "in", format: [3.5, 2], orientation: "landscape" }), PAGE_V = J({ unit: "in", format: [2, 3.5], orientation: "portrait" });
  check("O4 the exports follow the card: with no orientation saved the PNG and print file are taken of the horizontal preview, on a 3.5 x 2 in landscape page",
    J(exH.shots) === J(["cardPreview horizontal", "cardPreview horizontal"]) && exH.page === PAGE_H, J(exH));
  check("O4 saved vertical: taken of the upright preview, on a 2 x 3.5 in portrait page; saved horizontal: as with none",
    J(exV.shots) === J(["cardPreview vertical", "cardPreview vertical"]) && exV.page === PAGE_V && J(exH2) === J(exH), J([exV, exH2]));
  ow.html2canvas = async el => { shots.push(el && el.id + (el.classList.contains("orient-vertical") ? " vertical" : " horizontal")); throw new Error("check: snapshot recorded"); };
  const shareOf = async orient => { ow.fillForm({ full_name: "Jane", theme: "dark", media_layout: orient ? { orientation: orient } : {} }); shots.length = 0; await ow.shareCardImage(); return shots.slice(); };
  const shH = await shareOf(null), shV = await shareOf("vertical");
  check("O4 Share as Image is taken of the preview as the card stands: horizontal with none saved, upright when saved vertical",
    J(shH) === J(["cardPreview horizontal"]) && J(shV) === J(["cardPreview vertical"]), J([shH, shV]));
  O.w.close();
  // The public card.
  async function pubOrient(ml, extra) {
    const P = await mount(CV, { path: "c/jane-doe", card: Object.assign({}, CARD, ml === undefined ? {} : { media_layout: ml }, extra || {}), wait: 120 });
    const pd = P.d, pv = pd.getElementById("cardViewport"), pc = pd.getElementById("cardPreview"), bar = pd.getElementById("cvAudioBar");
    const r = { errors: P.errors.length, viewport: pv.classList.contains("cv-vertical"), card: pc.classList.contains("orient-vertical"), position: P.w.getComputedStyle(pc).position,
      aspect: P.w.getComputedStyle(pc).aspectRatio, actions: P.w.getComputedStyle(pd.getElementById("cardActions")).position, shown: P.w.getComputedStyle(pc).display !== "none",
      bar: bar ? (bar.parentNode === pc ? "in the card" : bar.parentNode === pv ? "under the card" : "elsewhere") : null };
    P.w.close();
    return r;
  }
  const PUB_H = { errors: 0, viewport: false, card: false, position: "relative", aspect: "1.75 / 1", actions: "relative", shown: true };
  // NAMED (Nov 13 2026, Q5b): BEFORE, the full-height upright card (absolute, no ratio, the buttons over its foot). AFTER: a
  // business card standing up, 1 : 1.75, in the flow, the buttons under it (scripts/checkCardSizing.js holds the sizes).
  const PUB_V = { errors: 0, viewport: true, card: true, position: "relative", aspect: "1 / 1.75", actions: "relative", shown: true };
  const pubCases = [[undefined, "none"], [null, "null"], [{}, "{}"], [{ orientation: "sideways" }, "unknown"], [{ orientation: "horizontal" }, "horizontal"]];
  const pubH = [];
  for (const [ml, label] of pubCases) { const r = await pubOrient(ml); const { bar, ...rest } = r; pubH.push([label, J(rest) === J(PUB_H), r]); }
  check("O5 the public card with no orientation (no media_layout, null, {}, an unknown value) or saved horizontal is horizontal: a 1.75 : 1 card in the flow, the buttons under it",
    pubH.every(x => x[1]), J(pubH.filter(x => !x[1])));
  const pv1 = await pubOrient({ orientation: "vertical" });
  const { bar: pvBar, ...pvRest } = pv1;
  check("O5 the public card saved vertical: cv-vertical and orient-vertical, an upright 1 : 1.75 business card in the flow with the buttons under it (Q5b)",
    J(pvRest) === J(PUB_V) && pvBar === "under the card", J(pv1));
  const audioH = await pubOrient({}, { audio_url: "https://example.com/a.mp3" }), audioV = await pubOrient({ orientation: "vertical" }, { audio_url: "https://example.com/a.mp3" });
  check("O5 the audio bar: under the card (above the buttons), horizontal and, since Q5b, upright too",
    audioH.bar === "under the card" && audioV.bar === "under the card" && audioH.errors === 0 && audioV.errors === 0, J([audioH.bar, audioV.bar]));
  // O6 first paint: the markup alone, before any script, is horizontal.
  const bareDoc = html => new JSDOM(html.replace(/<script[\s\S]*?<\/script>/g, ""), { pretendToBeVisual: true }).window;
  const BM = bareDoc(FILES[DC]), bmp = BM.document.getElementById("cardPreview");
  const bmToggle = Array.prototype.filter.call(BM.document.querySelectorAll("[data-orient]"), b => b.classList.contains("active")).map(b => b.getAttribute("data-orient")).join();
  check("O6 the maker's markup, before any script runs, paints horizontal: the preview without orient-vertical at 1.75, the Horizontal toggle alone selected",
    !bmp.classList.contains("orient-vertical") && BM.getComputedStyle(bmp).aspectRatio === "1.75 / 1" && bmToggle === "horizontal", J([bmp.className, BM.getComputedStyle(bmp).aspectRatio, bmToggle]));
  BM.close();
  const BC = bareDoc(FILES[CV]), bcp = BC.document.getElementById("cardPreview"), bcv = BC.document.getElementById("cardViewport");
  check("O6 the public page's markup, before any script runs, is laid out horizontal (no class needed): the card relative at 1.75 : 1, the buttons in the flow, no cv-vertical",
    !bcv.classList.contains("cv-vertical") && BC.getComputedStyle(bcp).position === "relative" && BC.getComputedStyle(bcp).aspectRatio === "1.75 / 1" &&
    BC.getComputedStyle(BC.document.getElementById("cardActions")).position === "relative" && /<div id="cardViewport">/.test(FILES[CV]),
    J([bcv.className, BC.getComputedStyle(bcp).position, BC.getComputedStyle(bcp).aspectRatio]));
  BC.close();
  check("O6 renderCard sets the orientation before it shows the card (cv-vertical toggled before card.style.display = \"block\")",
    (() => { const rc = FILES[CV].slice(FILES[CV].indexOf("function renderCard(c) {")); const a = rc.indexOf("classList.toggle(\"cv-vertical\", vertical)"), b = rc.indexOf("card.style.display = \"block\";"); return a !== -1 && b !== -1 && a < b; })());
  const shellNow = (() => { try { return fs.readFileSync(path.join(REPO, "lib", "cardShell.generated.js"), "utf8"); } catch (e) { return ""; } })();
  check("O5 the server's card shell (/c/<slug>) carries the same horizontal default", shellNow.indexOf("#cardViewport:not(.cv-vertical) #cardPreview{position:relative;") !== -1 && shellNow.indexOf("function cvOrientationOf(ml)") !== -1);
  check("O1 storage is unchanged: orientation is one of horizontal or vertical in media_layout (lib/cardPage.js), anything else dropped, and a new card starts with media_layout {}",
    J(CPL.MEDIA_LAYOUT_ALLOWLIST.orientation) === J({ type: "enum", values: ["horizontal", "vertical"] }) && J(CPL.sanitizeMediaLayout({ orientation: "sideways" }).value) === "{}" &&
    J(CPL.sanitizeMediaLayout({ orientation: "vertical" }).value) === J({ orientation: "vertical" }) && /\n        media_layout: \{\},\n/.test(SERVER));

  /* ── NAMED (Nov 13 2026, Q6): the saved orientation is how the card is shared ── */
  console.log("\n══ Q6. the saved orientation: the maker opens it, every save carries it, the shared card shows it ══");
  // The maker opened on a member's stored card, through its own loadCard (GET /api/digital-cards), as a member opens it.
  async function makerOn(stored) {
    const api = { cards: stored ? [Object.assign({ id: "c0000000-0000-4000-8000-0000000000aa", full_name: "Jane", theme: "dark", share_token: "a".repeat(32) }, stored)] : [], saves: [] };
    const M = await mount(DC, { api, wait: 150 });
    const mcp = M.d.getElementById("cardPreview");
    const state = () => J({ vertical: mcp.classList.contains("orient-vertical"), toggle: Array.prototype.filter.call(M.d.querySelectorAll("[data-orient]"), b => b.classList.contains("active")).map(b => b.getAttribute("data-orient")).join(),
      saved: M.w.getFields().media_layout.orientation, aspect: M.w.getComputedStyle(mcp).aspectRatio });
    const save = async () => { await M.w.saveCard(); await settle(40); const last = api.saves[api.saves.length - 1]; return last ? last.body.media_layout.orientation : "no save"; };
    return { M, api, state, save, loaded: () => M.w.cardLoadState };
  }
  const mv = await makerOn({ media_layout: { orientation: "vertical", show_qr: false } });
  const mvOpen = mv.state(), mvSave1 = await mv.save();
  check("Q6-1 a card saved vertical opens vertical in the maker from GET /api/digital-cards (the preview upright, the Vertical toggle alone selected), and Save Card sends vertical",
    mv.loaded() === "ready" && mvOpen === V_STATE && mvSave1 === "vertical", J([mv.loaded(), mvOpen, mvSave1]));
  // After choosing nothing new: a theme change, the QR switch, a background upload, the holographic switch; each then saved.
  const after = [];
  mv.M.w.setTheme("midnight"); after.push(["a theme change", mv.state() === V_STATE, await mv.save()]);
  mv.M.w.setShowQr(true); mv.M.w.setQrCorner && mv.M.w.setQrCorner("top-left"); after.push(["the QR switch and corner", mv.state() === V_STATE, await mv.save()]);
  await mv.M.w.uploadBgImage({ name: "bg.png", type: "image/png" }); await settle(40);
  after.push(["a background upload (" + (mv.M.w.bgImageUrl || "none") + ")", mv.state() === V_STATE && mv.M.w.bgImageUrl === "https://cdn.example.com/card/bg.png", await mv.save()]);
  mv.M.w.setHoloStyle(true); after.push(["the holographic switch", mv.state() === V_STATE, await mv.save()]);
  check("Q6-2 after a theme change, the QR switch, a background upload and the holographic switch the maker is still vertical, and every save sends vertical",
    after.every(x => x[1] && x[2] === "vertical"), J(after));
  // The member's own choice is what changes it, and what is reloaded.
  mv.M.d.querySelector("[data-orient='horizontal']").click();
  const toH = await mv.save();
  const reH = await makerOn(mv.api.cards[0]);
  const reHState = reH.state();
  reH.M.d.querySelector("[data-orient='vertical']").click();
  const toV = await reH.save();
  const reV = await makerOn(reH.api.cards[0]);
  const reVState = reV.state();
  check("Q6-3 the toggle is the only thing that changes it: Horizontal and Save sends horizontal and reopens horizontal; Vertical and Save sends vertical and reopens vertical",
    toH === "horizontal" && reHState === H_STATE && toV === "vertical" && reVState === V_STATE, J([toH, reHState, toV, reVState]));
  mv.M.w.close(); reH.M.w.close(); reV.M.w.close();
  const mh = await makerOn({ media_layout: { orientation: "horizontal" } }), mhState = mh.state(), mhSave = await mh.save();
  const mn = await makerOn({ media_layout: {} }), mnState = mn.state(), mnSave = await mn.save();
  const m0 = await makerOn(null), m0State = m0.state();
  check("Q6-4 saved horizontal opens and saves horizontal; none saved (an old card) and a new card start horizontal, the maker's default only",
    mhState === H_STATE && mhSave === "horizontal" && mnState === H_STATE && mnSave === "horizontal" && m0State === H_STATE, J([mhState, mhSave, mnState, mnSave, m0State]));
  mh.M.w.close(); mn.M.w.close(); m0.M.w.close();
  // The public card by its share link (/card/<token>), as by its short link (O5): what was saved, exactly.
  async function shareOrient(ml) {
    const P = await mount(CV, { path: "card/" + "a".repeat(32), card: Object.assign({}, CARD, ml === undefined ? {} : { media_layout: ml }), wait: 120 });
    const r = { asked: P.log.fetches.some(f => /\/api\/cards\/share\/a{32}$/.test(f)), viewport: P.d.getElementById("cardViewport").classList.contains("cv-vertical"),
      card: P.d.getElementById("cardPreview").classList.contains("orient-vertical"), aspect: P.w.getComputedStyle(P.d.getElementById("cardPreview")).aspectRatio, errors: P.errors.length };
    P.w.close();
    return r;
  }
  const q6V = await shareOrient({ orientation: "vertical" }), q6H = await shareOrient({ orientation: "horizontal" }), q6N = await shareOrient(undefined);
  check("Q6-5 the share link (/card/<token>, its own API answer): saved vertical is an upright 1 : 1.75 card, saved horizontal and none a 1.75 : 1 card",
    q6V.asked && q6V.viewport && q6V.card && q6V.aspect === "1 / 1.75" && q6V.errors === 0 && [q6H, q6N].every(x => x.asked && !x.viewport && !x.card && x.aspect === "1.75 / 1" && x.errors === 0), J([q6V, q6H, q6N]));

  /* ── NAMED (Nov 13 2026, S3): the card picker ── */
  // The check labels are PK-n (this file's S3 is the earlier public-card QR section).
  console.log("\n══ PK. the card picker (S3 polish): two or more cards, switching, unsaved changes, saving, the session ══");
  const PA = { id: "c0000000-0000-4000-8000-00000000000a", full_name: "Jane Smith", slug: "jane", theme: "dark", share_token: "a".repeat(32),
    video_url: "https://cdn.example.com/card/a.mp4", media_layout: { orientation: "horizontal", show_qr: false } };
  const PB = { id: "c0000000-0000-4000-8000-00000000000b", full_name: "Earth Rose", slug: "earthrose", theme: "midnight", share_token: "b".repeat(32),
    bg_image_url: "https://cdn.example.com/card/b.png", media_layout: { orientation: "vertical", show_qr: true, qr_corner: "top-left" } };
  const PC = { id: "c0000000-0000-4000-8000-00000000000c", full_name: "", slug: null, theme: "dark", share_token: "c".repeat(32), media_layout: {} };
  async function picker(cards, session) {
    const api = { cards: JSON.parse(JSON.stringify(cards)), saves: [] };
    const M = await mount(DC, { api, wait: 150, session: session || {} });
    const reloads = [];
    M.w.reloadMaker = function () { reloads.push(M.w.sessionStorage.getItem("bf_card_pick")); };
    const wrap = M.d.getElementById("cardPickerWrap"), sel = M.d.getElementById("cardPicker");
    const pick = async id => { sel.value = id; sel.dispatchEvent(new M.w.Event("change", { bubbles: true })); await settle(20); };
    const dialog = () => M.d.querySelector(".card-switch-back [role='dialog']");
    const key = async (k, shift) => { M.d.dispatchEvent(new M.w.KeyboardEvent("keydown", { key: k, shiftKey: !!shift, bubbles: true, cancelable: true })); await settle(5); };
    const vstate = () => J({ vertical: M.d.getElementById("cardPreview").classList.contains("orient-vertical"),
      toggle: Array.prototype.filter.call(M.d.querySelectorAll("[data-orient]"), b => b.classList.contains("active")).map(b => b.getAttribute("data-orient")).join(),
      saved: M.w.getFields().media_layout.orientation, aspect: M.w.getComputedStyle(M.d.getElementById("cardPreview")).aspectRatio });
    return { M, api, wrap, sel, pick, dialog, key, reloads, vstate };
  }
  const p1 = await picker([PB]), p0 = await picker([]);
  check("PK-1 one card: no picker (hidden), the card loaded as before; no card: no picker, a new card",
    !!p1.wrap && p1.wrap.hidden === true && !visible(p1.M.w, p1.wrap) && p1.sel.options.length === 0 && p1.M.w.activeCardId === PB.id && p1.M.w.cardLoadState === "ready" &&
    p0.wrap.hidden === true && p0.M.w.activeCardId === null && p0.M.w.cardLoadState === "ready", J([p1.wrap.hidden, p1.sel.options.length, p0.wrap.hidden, p0.M.w.activeCardId]));
  p1.M.w.close(); p0.M.w.close();
  const p3 = await picker([PA, PB, PC]);
  const title = p3.M.d.querySelector(".form-panel .form-panel-title");
  const optsOf = s => Array.prototype.map.call(s.options, o => [o.value, o.textContent, o.selected]);
  check("PK-2 three cards: the picker shows at the top of Card Details (right under its title), labelled, one option per card: its name, its short link or \"no short link\", its shape; the newest selected",
    visible(p3.M.w, p3.wrap) && !!title && title.nextElementSibling === p3.wrap && p3.M.d.querySelector("label[for='cardPicker']").textContent === "Your cards" &&
    J(optsOf(p3.sel)) === J([[PA.id, "Jane Smith · bizforceai.net/c/jane · Horizontal", true], [PB.id, "Earth Rose · bizforceai.net/c/earthrose · Vertical", false],
      [PC.id, "Untitled card · no short link · Horizontal", false]]) && p3.sel.className === "cust-select" && p3.M.w.activeCardId === PA.id, J(optsOf(p3.sel)));
  // NAMED (Nov 15 2026, S4): the open card's whole label shown on up to two lines (the real select lies over it, invisible), and as a title.
  const pkText = p3.M.d.getElementById("cardPickerText"), pkShown = p3.M.d.getElementById("cardPickerShown");
  const pkCss = Array.prototype.map.call(p3.M.d.querySelectorAll("style"), n => n.textContent).join("\n");
  const pkRule = sel => { const i = pkCss.indexOf(sel + "{"); return i < 0 ? "" : pkCss.slice(i + sel.length + 1, pkCss.indexOf("}", i)); };
  const pk2b = { text: pkText && pkText.textContent, shownTitle: pkShown && pkShown.title, selTitle: p3.sel.title, optTitles: Array.prototype.map.call(p3.sel.options, o => o.title === o.textContent),
    inBox: !!pkShown && pkShown.parentNode === p3.sel.parentNode && pkShown.getAttribute("aria-hidden") === "true",
    clamp: /-webkit-line-clamp:2/.test(pkRule(".card-pick-text")) && /overflow:hidden/.test(pkRule(".card-pick-text")) && /-webkit-box/.test(pkRule(".card-pick-text")),
    over: /position:absolute/.test(pkRule(".card-pick-box .cust-select")) && /inset:0/.test(pkRule(".card-pick-box .cust-select")) && /opacity:0/.test(pkRule(".card-pick-box .cust-select")) };
  check("PK-2b the open card's whole label is shown (clamped to two lines, an ellipsis after) and is the title of the label, the select and every option; the select lies invisible over it, the label hidden from screen readers",
    pk2b.text === "Jane Smith · bizforceai.net/c/jane · Horizontal" && pk2b.shownTitle === pk2b.text && pk2b.selTitle === pk2b.text && pk2b.optTitles.length === 3 && pk2b.optTitles.every(Boolean) &&
    pk2b.inBox && pk2b.clamp && pk2b.over, J(pk2b));
  // switching with nothing changed: remembered, the maker opened again; no question
  await p3.pick(PB.id);
  check("PK-3a choosing another card with nothing unsaved asks nothing, remembers its id for the session (bf_card_pick) and opens the maker again",
    !p3.dialog() && J(p3.reloads) === J([PB.id]) && p3.M.w.sessionStorage.getItem("bf_card_pick") === PB.id, J([p3.reloads, !!p3.dialog()]));
  const pb = await picker([PA, PB, PC], { bf_card_pick: PB.id });
  check("PK-3b ...and the maker opens that card exactly as loadCard opens the newest: its fields, its media, its QR settings, its orientation (vertical), nothing left from the last card",
    pb.M.w.activeCardId === PB.id && pb.M.d.getElementById("fName").value === "Earth Rose" && pb.M.w.activeTheme === "midnight" && pb.M.w.bgImageUrl === PB.bg_image_url &&
    !pb.M.w.videoUrl && pb.M.w.showQr === true && pb.M.w.qrCorner === "top-left" && pb.vstate() === V_STATE && pb.sel.value === PB.id && optsOf(pb.sel)[1][2] === true,
    J([pb.M.w.activeCardId, pb.M.d.getElementById("fName").value, pb.M.w.activeTheme, pb.M.w.videoUrl, pb.M.w.showQr, pb.M.w.qrCorner, pb.vstate()]));
  const pz = await picker([PA, PB, PC], { bf_card_pick: "c0000000-0000-4000-8000-0000000000ff" });
  check("PK-4 a remembered card that is no longer there: the newest opens", pz.M.w.activeCardId === PA.id && pz.sel.value === PA.id);
  pz.M.w.close();
  // saving writes to the open card only
  pb.M.d.getElementById("fName").value = "Earth Rose Studio";
  await pb.M.w.saveCard(); await settle(40);
  const lastSave = pb.api.saves[pb.api.saves.length - 1] || {};
  const storedOf = id => pb.api.cards.filter(c => c.id === id)[0] || {};
  check("PK-5 Save Card writes to the open card only: PUT /api/digital-cards/<its id>, the others untouched; still vertical (Q6); the picker shows the saved name",
    pb.api.saves.length === 1 && lastSave.method === "PUT" && lastSave.id === PB.id && storedOf(PB.id).full_name === "Earth Rose Studio" &&
    storedOf(PA.id).full_name === "Jane Smith" && storedOf(PC.id).full_name === "" && lastSave.body.media_layout.orientation === "vertical" &&
    optsOf(pb.sel)[1][1] === "Earth Rose Studio · bizforceai.net/c/earthrose · Vertical", J([pb.api.saves.map(x => x.method + " " + x.id), optsOf(pb.sel)[1]]));
  // saved: switching asks nothing
  await pb.pick(PC.id);
  const savedQuiet = !pb.dialog() && J(pb.reloads) === J([PC.id]);
  pb.M.w.sessionStorage.setItem("bf_card_pick", PB.id);
  pb.reloads.length = 0;
  // an unsaved change: the question first
  pb.M.d.getElementById("fTitle").value = "Founder";
  await pb.pick(PA.id);
  const dlg = pb.dialog();
  const labelledBy = dlg ? pb.M.d.getElementById(dlg.getAttribute("aria-labelledby")) : null;
  const btnNames = dlg ? Array.prototype.map.call(dlg.querySelectorAll("button"), b => b.textContent) : [];
  check("PK-6a with an unsaved change, switching asks first in a styled dialog: role dialog, aria-modal, labelled \"You have unsaved changes. Switch cards anyway?\", Switch cards and Cancel, focus on Cancel; nothing switched yet",
    savedQuiet && !!dlg && dlg.getAttribute("aria-modal") === "true" && !!labelledBy && labelledBy.textContent === "You have unsaved changes. Switch cards anyway?" &&
    J(btnNames) === J(["Switch cards", "Cancel"]) && pb.M.d.activeElement && pb.M.d.activeElement.textContent === "Cancel" && pb.reloads.length === 0 &&
    pb.M.w.sessionStorage.getItem("bf_card_pick") === PB.id, J([savedQuiet, !!dlg, btnNames, pb.reloads]));
  const focusTrail = [];
  await pb.key("Tab"); focusTrail.push(pb.M.d.activeElement.textContent);
  await pb.key("Tab"); focusTrail.push(pb.M.d.activeElement.textContent);
  await pb.key("Tab", true); focusTrail.push(pb.M.d.activeElement.textContent);
  await pb.key("Escape");
  check("PK-6b Tab stays on its two buttons; Escape cancels: the dialog closes, nothing switched, the picker back on the open card and focused",
    J(focusTrail) === J(["Switch cards", "Cancel", "Switch cards"]) && !pb.dialog() && pb.reloads.length === 0 && pb.sel.value === PB.id && pb.M.d.activeElement === pb.sel,
    J([focusTrail, !!pb.dialog(), pb.reloads, pb.sel.value]));
  await pb.pick(PA.id);
  const d2 = pb.dialog();
  Array.prototype.filter.call(d2 ? d2.querySelectorAll("button") : [], b => b.textContent === "Cancel").forEach(b => b.click());
  await settle(10);
  const afterCancel = [!pb.dialog(), pb.reloads.length, pb.sel.value];
  await pb.pick(PA.id);
  const d3 = pb.dialog();
  Array.prototype.filter.call(d3 ? d3.querySelectorAll("button") : [], b => b.textContent === "Switch cards").forEach(b => b.click());
  await settle(10);
  check("PK-6c Cancel keeps the card; \"Switch cards\" switches: remembered and the maker opened on it",
    J(afterCancel) === J([true, 0, PB.id]) && !pb.dialog() && J(pb.reloads) === J([PA.id]) && pb.M.w.sessionStorage.getItem("bf_card_pick") === PA.id, J([afterCancel, pb.reloads]));
  pb.M.w.close(); p3.M.w.close();
  const fresh = await picker([PA, PB, PC]);
  check("PK-7 the choice lives in this session only: a new session (no bf_card_pick) opens the newest", fresh.M.w.activeCardId === PA.id && fresh.sel.value === PA.id &&
    /sessionStorage\.setItem\(CARD_PICK_KEY, String\(id\)\)/.test(FILES[DC]) && !/localStorage\.setItem\(CARD_PICK_KEY/.test(FILES[DC]));
  fresh.M.w.close();

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures + " of " + (passes + failures)); process.exit(1); }
  console.log("ALL " + passes + " CHECKS PASSED");
  process.exit(0);
})().catch(e => { console.log("    FAIL  the harness stopped: " + ((e && e.stack) || e)); process.exit(1); });
