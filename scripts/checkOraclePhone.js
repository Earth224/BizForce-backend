"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkOraclePhone.js — OB (Dec 17 2026): the Oracle (oracle.html) on a phone:
   the star beside the moon opens Your Oracle Profile as a bottom sheet, the
   moon opens the Celestial sheet, the page opens at the top; on a desktop the
   profile panel is solid and nothing else changes. In headless Chromium
   (Playwright's) over the check's own copy of the page (so mutations reach
   it), the API answered here from a test seeker's fixtures, never the network.

   NAMED (Dec 17 2026, OB). BEFORE: none (a new check).
   NAMED (Dec 18 2026, OM): T added, and the photo's stand-in drawn with craters (BEFORE one flat #ccc disc) so T can tell a
   photo from a flat shape. BEFORE: no T.

     P. 360, 390, 430: the star visible and tappable (it is the element at its
        centre), its top on the moon's top, in the space right of the moon
        (at least 8 px clear of the moon, of the screen's edge, and below the
        header row, at its largest breathing scale), about 64 px at 390; a tap
        opens the profile and its close button closes it; the page at scroll 0 and
        the chat field not focused; 700: the star beside the desktop moon,
        clear of BizForce AI, and both sheets solid
     S. the profile sheet at 390: on the bottom edge, full width, at most 80%
        high, solid, scrolls inside, focus on its 44 px close button; closes
        by the button, a tap outside and Escape, each time focus back on the
        star; a tap outside does nothing else (a link under it is not
        followed); Save sends the same fields; a drag on the phone does not
        move or save the star
     M. the moon at 390: a tap on its disc opens the Celestial sheet (the same
        sheet rules, Escape closes the calendar list first); a tap on its box
        off the disc, a tap on text over it and a tap on a message over it do
        not; a tap on it while the profile is open only closes the profile
     D. 1440: the chat field focused, the star where it was, aria-hidden as
        before; its click opens the profile, Escape and a click outside do
        not close it (as before); a drag moves and saves it; the moon's own
        click opens the Celestial panel, a click on its place does not (as
        before); the profile panel solid (before: transparent)
     B. every other element of the page keeps its box (animations off, page
        coordinates): this page against f8854e1's at 360, 390, 430 and 1440,
        less the star and the two panels; no page errors
     T. OM (Dec 18 2026): the Celestial panel's moon-phase tracker at 360, 390,
        430 and 1440 draws the abyss moon's realistic moon: the same photo
        (MOON_IMG_URL, an <image> in the tracker, its ids its own), the photo's
        texture there (the lit pixels vary as a photo's do; the flat disc of
        cbd3ba0 did not), the same phase (the tracker's terminator is the
        abyss moon's, its lit part on the side and about the amount /api/moon
        gives), and with the panel open every element of the page and the
        panel keeps its box against cbd3ba0 (the clock fixed), less the
        tracker's own drawing

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   No model call, no sign-in, never the network.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const http = require("http");
const { execFileSync } = require("child_process");
const H = require("./_p21Harness");

const OR = "oracle.html", PH = "css/bf-phone.css";
const BEFORE_REV = "f8854e1";   // the frontend before OB
const MUTATIONS = {
  // P: the star on a phone
  "star-no-taps": [[OR, "        z-index: 5 !important; pointer-events: auto !important; cursor: pointer;", "        z-index: 5 !important; cursor: pointer;"]],
  "star-under-page": [[OR, "        z-index: 5 !important; pointer-events: auto !important; cursor: pointer;", "        z-index: -1 !important; pointer-events: auto !important; cursor: pointer;"]],
  "star-not-placed": [[OR, "        right: calc((23vw - var(--ob-star)) / 2) !important;\n        top: calc(127px + env(safe-area-inset-top, 0px)) !important;\n", ""]],
  "star-touches-moon": [[OR, "        --ob-star: clamp(48px, calc(23vw - 26px), 72px);", "        --ob-star: clamp(48px, calc(23vw + 4px), 96px);"]],
  "star-top-off-moon": [[OR, "        top: calc(127px + env(safe-area-inset-top, 0px)) !important;\n      }\n      .oracle-profile-panel, .celestial-panel {", "        top: calc(100px + env(safe-area-inset-top, 0px)) !important;\n      }\n      .oracle-profile-panel, .celestial-panel {"]],
  "star-700-on-label": [[OR, "        top: 8% !important;\n", "        top: 40px !important;\n"]],
  "star-drags-on-phone": [[OR, "      if (obPhone.matches) { dragging = false; dragMoved = false; return; }\n", ""]],
  "phone-focuses-chat": [[OR, "if (instant && window.matchMedia && window.matchMedia(\"(max-width: 760px)\").matches) return; ", ""]],
  // T (Dec 18 2026, OM): the Celestial tracker
  "tracker-flat-disc": [[OR, "        smallMoonEl.innerHTML = realisticMoonSvg(smSize, smR, smSize / 2, smSize / 2, smImgR, buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, waxing), \"Cel\");", "        drawSmallMoonSVG(smallMoonEl, phaseAngleDeg, illumPercent / 100, waxing);"]],
  "tracker-phase-off": [[OR, "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, waxing), \"Cel\");", "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg + 60, waxing), \"Cel\");"]],
  "tracker-wrong-side": [[OR, "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, waxing), \"Cel\");", "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, !waxing), \"Cel\");"]],
  "tracker-ids-shared": [[OR, "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, waxing), \"Cel\");", "buildMoonTerminatorPath(smSize / 2, smSize / 2, smR, phaseAngleDeg, waxing), \"\");"]],
  "tracker-ignores-api": [[OR, "        phaseAngleDeg = cachedRealMoonPhase.phaseAngle;\n        illumPercent = Math.round(", "        phaseAngleDeg = moon.phaseFraction * 360;\n        illumPercent = Math.round("]],
  "tracker-other-scale": [[OR, "        var smSize = 200, smR = smSize / 2 - 10, smImgR = smR * 1.18;", "        var smSize = 200, smR = smSize / 2 - 30, smImgR = smR * 1.18;"]],
  "tracker-box-grows": [[OR, "    .cel-moon-svg {\n      width: 72px;\n      height: 72px;", "    .cel-moon-svg {\n      width: 80px;\n      height: 80px;"]],
  // S: the profile sheet
  "sheet-floats": [[OR, "        left: 0; right: 0; top: auto; bottom: 0; width: auto; box-sizing: border-box;\n", ""]],
  "sheet-too-tall": [[OR, "max-height: 80vh; max-height: 80dvh;", "max-height: 96vh; max-height: 96dvh;"]],
  "sheets-clear-600-760": [[OR, "      .oracle-profile-panel.bf-glass, .celestial-panel { background: rgba(6,3,16,0.96); }\n    }\n    @media (min-width: 600px) and (max-width: 760px) {", "    }\n    @media (min-width: 600px) and (max-width: 760px) {"]],
  "profile-outside-ignored": [[OR, "      e.obSheetClosed = true; e.stopPropagation(); e.preventDefault();\n      closeProfile(true);", "      e.obSheetClosed = true; e.stopPropagation(); e.preventDefault();"]],
  "profile-outside-passes": [[OR, "      e.obSheetClosed = true; e.stopPropagation(); e.preventDefault();\n      closeProfile(true);", "      e.obSheetClosed = true;\n      closeProfile(true);"]],
  "profile-escape-ignored": [[OR, "      if (e.key === \"Escape\" && isOpen && obPhone.matches) { closeProfile(true); }", "      if (false) { closeProfile(true); }"]],
  "profile-focus-stays": [[OR, "        if (returnFocus) { try { star.focus({ preventScroll: true }); } catch (err) { star.focus(); } }\n", ""]],
  "profile-focus-not-moved": [[OR, "        if (closeBtn) { try { closeBtn.focus({ preventScroll: true }); } catch (err) { closeBtn.focus(); } }\n      }\n      prefillProfile();", "      }\n      prefillProfile();"]],
  // M: the moon
  "moon-tap-dead": [[OR, "      if (!obOnMoonDisc(e.clientX, e.clientY) || obOnText(e.clientX, e.clientY)) return;\n      obOpenSheet();", "      if (!obOnMoonDisc(e.clientX, e.clientY) || obOnText(e.clientX, e.clientY)) return;"]],
  "moon-tap-off-disc": [[OR, "      if (!obOnMoonDisc(e.clientX, e.clientY) || obOnText(e.clientX, e.clientY)) return;", "      if (obOnText(e.clientX, e.clientY)) return;"]],
  "moon-tap-on-text": [[OR, "      if (!obOnMoonDisc(e.clientX, e.clientY) || obOnText(e.clientX, e.clientY)) return;", "      if (!obOnMoonDisc(e.clientX, e.clientY)) return;"]],
  "moon-tap-on-message": [[OR, "[contenteditable], .oracle-msg, #oracleCornerStar", "[contenteditable], #oracleCornerStar"]],
  "cel-outside-ignored": [[OR, "      e.obSheetClosed = true; e.stopPropagation(); e.preventDefault();\n      closePanel(); obReturnFocus();", "      e.obSheetClosed = true; e.stopPropagation(); e.preventDefault();"]],
  "cel-escape-ignored": [[OR, "      if (e.key !== \"Escape\" || !isOpen || !obPhone.matches) return;", "      if (true) return;"]],
  "cel-escape-skips-list": [[OR, "      if (celCalendarList && !celCalendarList.hidden) return;   // the calendar list's own Escape closes the list first\n", ""]],
  "cel-focus-not-moved": [[OR, "      openPanel();\n      if (closeBtn) { try { closeBtn.focus({ preventScroll: true }); } catch (err) { closeBtn.focus(); } }\n", "      openPanel();\n"]],
  // D: the desktop
  "desktop-no-focus": [[OR, "if (instant && window.matchMedia && window.matchMedia(\"(max-width: 760px)\").matches) return; ", "return; "]],
  "desktop-no-drag": [[OR, "      if (obPhone.matches) { dragging = false; dragMoved = false; return; }\n", "      if (true) { dragging = false; dragMoved = false; return; }\n"]],
  "desktop-escape-closes": [[OR, "      if (e.key === \"Escape\" && isOpen && obPhone.matches) { closeProfile(true); }", "      if (e.key === \"Escape\" && isOpen) { closeProfile(true); }"]],
  "desktop-outside-closes": [[OR, "      if (!isOpen || !obPhone.matches || !panel) return;\n      if (panel.contains(e.target) || star.contains(e.target)) return;", "      if (!isOpen || !panel) return;\n      if (panel.contains(e.target) || star.contains(e.target)) return;"]],
  "desktop-moon-place-opens": [[OR, "      if (!obPhone.matches || e.obSheetClosed || isOpen) return;", "      if (e.obSheetClosed || isOpen) return;"]],
  "desktop-star-not-hidden": [[OR, "      if (obPhone.matches) {\n        star.removeAttribute(\"aria-hidden\");", "      if (true) {\n        star.removeAttribute(\"aria-hidden\");"]],
  "desktop-profile-clear": [[OR, "    .oracle-profile-panel.bf-glass {\n      background: rgba(6,3,16,0.96);", "    .oracle-profile-panel.bf-glass {\n      background: transparent;"]],
  // B: nothing else moves
  "phone-header-moves": [[OR, "      .agent-header { margin-left: 16px; flex-wrap: nowrap; margin-bottom: 24px; }", "      .agent-header { margin-left: 18px; flex-wrap: nowrap; margin-bottom: 24px; }"]],
  "desktop-moon-moves": [[OR, "    .abyss-moon {\n      position: absolute;\n      top: 8%;", "    .abyss-moon {\n      position: absolute;\n      top: 9%;"]],
  "page-error": [[OR, "    function obOpenSheet() {\n      obFocusBack = document.activeElement;", "    function obOpenSheet() {\n      window.__obMissing.x = 1;\n      obFocusBack = document.activeElement;"]]
};
const T = H.setup(__filename, MUTATIONS, [OR, PH]);
const { FILES, check, finish, J } = T;
const FE = H.FRONTEND;

let BEFORE = null, BEFORE_OM = null;
// NAMED (Dec 18 2026, OM): the page before OM, for T's box comparison with the Celestial panel open. BEFORE: none.
const OM_REV = "cbd3ba0";
try { BEFORE_OM = execFileSync("git", ["-C", FE, "show", OM_REV + ":" + OR], { encoding: "utf8", maxBuffer: 1 << 26, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r\n/g, "\n"); } catch (e) { BEFORE_OM = null; }
try { BEFORE = execFileSync("git", ["-C", FE, "show", BEFORE_REV + ":" + OR], { encoding: "utf8", maxBuffer: 1 << 26, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r\n/g, "\n"); } catch (e) { BEFORE = null; }

/* ══ the world: the test seeker (ORX's fixtures: the lifted routes' own output for her) ══ */
const API = "https://dynamic-prosperity-production-5382.up.railway.app", MOONIMG = "https://upload.wikimedia.org/wikipedia/commons/e/e1/FullMoon2010.jpg";
const ME = { id: "aaaaaaaa-0000-4000-8000-000000000001", email: "ada@example.test", full_name: "Ada Wynn Lunt", username: "ada", role: "user", created_at: "2026-01-01T00:00:00.000Z" };
const TOKEN = "x." + Buffer.from(JSON.stringify({ id: ME.id, exp: 4102444800 })).toString("base64").replace(/=+$/, "") + ".y";
const FIX = {"/api/oracle/sync":{"synced":true,"data":{"user_id":"aaaaaaaa-0000-4000-8000-000000000001","birth_name":"Ada Wynn Lunt","birth_date":"1940-11-12","birth_time":"14:30","birth_place":"Paris, France","current_location":"Leeds","path_focus":"Build","life_details":null}},"/api/oracle/numerology":{"birth_date":"1940-11-12","birth_name":"Ada Wynn Lunt","birth_name_arabic":null,"birth_name_greek":null,"birth_name_hebrew":null,"life_path":1,"expression":5,"soul_urge":5,"birthday":12,"systems":{"pythagorean":{"lifePath":1,"expression":5,"soulUrge":3,"personality":11,"birthday":12},"chaldean":{"lifePath":1,"expression":5,"soulUrge":9,"personality":5},"divineTriangle":{"base":[11,3,5],"secondRow":[5,8],"apex":4,"inclusionTable":{"1":2,"2":1,"3":2,"4":1,"5":4,"6":0,"7":1,"8":0,"9":0},"karmicLessons":[6,8,9]},"divineTriangleBlueprint":{"lines":[{"id":"AB","ageRange":"0-9","letter":"a","ordinal":0,"reduced":0},{"id":"BC","ageRange":"9-18","letter":"d","ordinal":0,"reduced":0},{"id":"CD","ageRange":"18-27","letter":"a","ordinal":0,"reduced":0},{"id":"DE","ageRange":"27-36","letter":"w","ordinal":0,"reduced":0},{"id":"EF","ageRange":"36-45","letter":"y","ordinal":0,"reduced":0},{"id":"FG","ageRange":"45-54","letter":"n","ordinal":0,"reduced":0},{"id":"GH","ageRange":"54-63","letter":"n","ordinal":0,"reduced":0},{"id":"HI","ageRange":"63-72","letter":"a","ordinal":0,"reduced":0},{"id":"IA","ageRange":"72-81","letter":"d","ordinal":0,"reduced":0}],"xMarkers":{"firstNameEnd":"D","middleNameEnd":"H"},"interior":{"AD":{"label":"Month","unreduced":11,"reduced":2},"DG":{"label":"Day","unreduced":12,"reduced":3},"AG":{"label":"Year","unreduced":14,"reduced":5}},"centers":{"youth":{"sides":[0,0,0,11],"unreduced":11,"reduced":11},"power":{"sides":[0,0,0,12],"unreduced":12,"reduced":3},"wisdom":{"sides":[0,0,0,14],"unreduced":14,"reduced":5},"triangle":{"sides":[11,12,14],"unreduced":37,"reduced":1}},"processes":{"major":[{"lineId":"AB","ageRange":"0-9","square":"youth","results":[{"age":2,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":7,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":2,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":7,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":1,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":8,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"BC","ageRange":"9-18","square":"youth","results":[{"age":11,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":16,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":11,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":16,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":10,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":17,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"CD","ageRange":"18-27","square":"youth","results":[{"age":20,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":25,"type":{"unreduced":11,"reduced":11},"step":"squareCenter"},{"age":20,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":25,"type":{"unreduced":11,"reduced":2},"step":"triangleSide"},{"age":19,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":26,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"DE","ageRange":"27-36","square":"power","results":[{"age":30,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":33,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":30,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":33,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":28,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":35,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"EF","ageRange":"36-45","square":"power","results":[{"age":39,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":42,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":39,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":42,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":37,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":44,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"FG","ageRange":"45-54","square":"power","results":[{"age":48,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":51,"type":{"unreduced":12,"reduced":3},"step":"squareCenter"},{"age":48,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":51,"type":{"unreduced":12,"reduced":3},"step":"triangleSide"},{"age":46,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":53,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"GH","ageRange":"54-63","square":"wisdom","results":[{"age":59,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":58,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":59,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":58,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":55,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":62,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"HI","ageRange":"63-72","square":"wisdom","results":[{"age":68,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":67,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":68,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":67,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":64,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":71,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]},{"lineId":"IA","ageRange":"72-81","square":"wisdom","results":[{"age":77,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":76,"type":{"unreduced":14,"reduced":5},"step":"squareCenter"},{"age":77,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":76,"type":{"unreduced":14,"reduced":5},"step":"triangleSide"},{"age":73,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"},{"age":80,"type":{"unreduced":37,"reduced":1},"step":"lifeLesson"}]}],"minor":[{"lineId":"AB","results":[{"age":0,"type":{"unreduced":11,"reduced":11},"position":"younger"},{"age":9,"type":{"unreduced":11,"reduced":11},"position":"older"}]},{"lineId":"BC","results":[{"age":9,"type":{"unreduced":11,"reduced":11},"position":"younger"},{"age":18,"type":{"unreduced":11,"reduced":11},"position":"older"}]},{"lineId":"CD","results":[{"age":18,"type":{"unreduced":11,"reduced":11},"position":"younger"},{"age":27,"type":{"unreduced":11,"reduced":11},"position":"older"}]},{"lineId":"DE","results":[{"age":27,"type":{"unreduced":12,"reduced":3},"position":"younger"},{"age":36,"type":{"unreduced":12,"reduced":3},"position":"older"}]},{"lineId":"EF","results":[{"age":36,"type":{"unreduced":12,"reduced":3},"position":"younger"},{"age":45,"type":{"unreduced":12,"reduced":3},"position":"older"}]},{"lineId":"FG","results":[{"age":45,"type":{"unreduced":12,"reduced":3},"position":"younger"},{"age":54,"type":{"unreduced":12,"reduced":3},"position":"older"}]},{"lineId":"GH","results":[{"age":54,"type":{"unreduced":14,"reduced":5},"position":"younger"},{"age":63,"type":{"unreduced":14,"reduced":5},"position":"older"}]},{"lineId":"HI","results":[{"age":63,"type":{"unreduced":14,"reduced":5},"position":"younger"},{"age":72,"type":{"unreduced":14,"reduced":5},"position":"older"}]},{"lineId":"IA","results":[{"age":72,"type":{"unreduced":14,"reduced":5},"position":"younger"},{"age":81,"type":{"unreduced":14,"reduced":5},"position":"older"}]}]}},"kabbalah":{"gematriaTotal":608,"reduced":5,"heart":9,"foundation":5},"hebrewGematria":{"total":null,"reduced":null,"available":false,"source":"no_hebrew_name"},"misparGadol":{"total":null,"reduced":null,"available":false,"source":"no_hebrew_name"},"abjad":{"total":null,"reduced":null,"available":false,"source":"no_arabic_name"},"isopsephy":{"total":null,"reduced":null,"available":false,"source":"no_greek_name"},"vedic":{"psychicNumber":3,"destinyNumber":1,"nameNumber":5,"planetaryRuler":"Jupiter"},"chinese":{"grid":{"1":4,"2":1,"3":0,"4":1,"5":0,"6":0,"7":0,"8":0,"9":1},"presentNumbers":[1,2,4,9],"missingNumbers":[3,5,6,7,8],"arrowsOfStrength":["Arrow (4-9-2)"],"arrowsOfWeakness":["Arrow of Compassion (3-5-7)"]}},"quantum":{"convergences":[{"number":5,"count":3,"systems":["pythagorean","chaldean","kabbalah"]},{"number":1,"count":2,"systems":["pythagorean","vedic"]},{"number":3,"count":2,"systems":["pythagorean","vedic"]}],"masterNumbers":[{"number":11,"system":"pythagorean","field":"personality"},{"number":11,"system":"divineTriangle","field":"base[month]"}],"karmicDebt":{"found":[{"number":14,"source":"kabbalah gematria total (raw, pre-reduction)"}],"karmicLessons":[6,8,9],"note":"Best-effort: karmic debt (13/14/16/19) can only be reliably detected from a pre-reduction raw total. Of the systems here, only the transliterated Kabbalah system's gematriaTotal retains that raw value, so only it is walked for a karmic debt in transit."},"soulThread":"Core Soul Frequency: 5 (converges across pythagorean, chaldean, kabbalah). Life-Purpose Apex: 4"}},"/api/moon":{"phaseAngle":98.69747680032634,"illuminatedFraction":0.5767498904857792,"waxing":true,"phaseName":"Waxing Gibbous","date":"2026-12-17T23:22:44.460Z"}};
// NAMED (Dec 18 2026, OM): the photo's stand-in has craters (a grey disc with 24 darker and lighter circles), so a test can tell
// the photo from a flat shape. BEFORE one flat #ccc disc.
const STANDIN = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"512\" height=\"512\"><circle cx=\"256\" cy=\"256\" r=\"256\" fill=\"#c8c8c8\"/>" +
  Array.from({ length: 24 }, (_, i) => { const a = i * 2.399, d = 40 + (i * 37) % 190; return "<circle cx=\"" + Math.round(256 + d * Math.cos(a)) + "\" cy=\"" + Math.round(256 + d * Math.sin(a)) + "\" r=\"" + (12 + (i * 13) % 40) + "\" fill=\"" + ["#8a8a8a", "#e8e8e8", "#6f6f6f", "#b0b0b0"][i % 4] + "\"/>"; }).join("") + "</svg>";
function answer(W, method, p, body) {
  if (FIX[p] && method === "GET") return [200, FIX[p]];
  if (p === "/api/oracle" && method === "GET") return [200, { messages: [] }];
  if (p === "/api/oracle/invocation") return [404, { error: "not in this harness" }];
  if (p === "/api/calendar/events") return [200, { events: [] }];
  if (method !== "GET") { W.writes.push({ method, p, body }); if (p === "/api/oracle") W.modelCalls++; return [200, p === "/api/oracle/sync" ? { ok: true } : {}]; }
  return [200, {}];
}
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webp": "image/webp", ".json": "application/json", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".jpg": "image/jpeg" };
// before: a second server whose /oracle.html is f8854e1's (the same path: the page's scripts read it)
function serve(before) {
  const root = path.resolve(FE);
  const s = http.createServer((req, res) => {
    let p; try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (before && p === "/" + OR) { res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" }); res.end((typeof before === "string" ? before : BEFORE) || ""); return; }   // NAMED (Dec 18 2026, OM): a string is served as the page (BEFORE: only f8854e1's)
    if (p.endsWith("/")) p += "index.html";
    const rel = p.replace(/^\/+/, "");
    if (typeof FILES[rel] === "string") { res.writeHead(200, { "Content-Type": TYPES[path.extname(rel)] || "text/plain", "Cache-Control": "no-store" }); res.end(FILES[rel]); return; }
    let f = path.resolve(root, "." + p);
    if (!fs.existsSync(f) && fs.existsSync(f + ".html")) f += ".html";
    if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(f).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(f).pipe(res);
  });
  return new Promise(ok => s.listen(0, "127.0.0.1", () => ok(s)));
}
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) {
    try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
let srvB = null, srvC = null, STEP = "";   // NAMED (Dec 18 2026, OM): srvC serves cbd3ba0's page (BEFORE: srvB only)
//   // the BEFORE server; the last step taken (for a failure's detail)

// the page, signed in as the test seeker with her name and date saved (so it opens on the chat, openChat(true))
async function open(browser, W, srv, w, h, o) {
  o = o || {};
  const phone = w <= 760;
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1, isMobile: phone, hasTouch: phone, serviceWorkers: "block" });
  await ctx.route("**/*", async route => {
    const rq = route.request(), u = rq.url();
    if (u.startsWith("http://127.0.0.1:")) return route.continue();
    if (u.startsWith(API)) {
      if (rq.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
      let body = null; try { body = rq.postDataJSON(); } catch (e) { body = rq.postData(); }
      const [code, b] = answer(W, rq.method(), new URL(u).pathname, body);
      return route.fulfill({ status: code, contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify(b) }).catch(() => { /* page gone */ });
    }
    if (u === MOONIMG) return route.fulfill({ status: 200, contentType: "image/svg+xml", headers: { "access-control-allow-origin": "*" }, body: STANDIN });
    return route.abort().catch(() => { /* page gone */ });
  });
  await ctx.addInitScript(([me, t]) => { try { localStorage.setItem("bf_token", t); localStorage.setItem("bf_user", JSON.stringify(me)); localStorage.setItem("bf_oracle_name", "Ada Wynn Lunt"); localStorage.setItem("bf_oracle_date", "1940-11-12"); } catch (e) { /* none */ }
    let x = 7; Math.random = function () { x = (x * 16807) % 2147483647; return (x - 1) / 2147483646; }; }, [ME, TOKEN]);
  const page = await ctx.newPage(), errors = [];
  if (o.clock) await page.clock.setFixedTime(new Date("2026-12-18T10:00:00Z"));   // NAMED (Dec 18 2026, OM): T fixes the panel's clock. BEFORE: none
  page.on("pageerror", e => errors.push(w + (o.before ? " before" : "") + ": " + String(e.message).slice(0, 200)));
  await page.goto("http://127.0.0.1:" + (o.om ? srvC : o.before ? srvB : srv).address().port + "/oracle.html", { waitUntil: "load", timeout: 90000 });   // NAMED (Dec 18 2026, OM): o.om opens cbd3ba0's page
  await page.waitForFunction(() => { const c = document.getElementById("chatScreen"); return c && !c.classList.contains("hidden") && document.querySelector("#abyssMoon svg"); }, null, { timeout: 15000 }).catch(() => {});
  await sleep(1400);   // the chat field's focus comes 900 ms after the chat shows
  return { ctx, page, errors };
}
const st = page => page.evaluate(() => { const a = document.activeElement;
  return { prof: document.getElementById("oracleProfilePanel").classList.contains("is-open"), cel: document.getElementById("celestialPanel").classList.contains("is-open"),
    act: a ? (a.id || a.tagName) : null, sy: Math.round(scrollY), path: location.pathname }; });
const rect = (page, sel) => page.evaluate(s => { const e = document.querySelector(s); if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left, y: b.top, w: b.width, h: b.height }; }, sel);
async function tapSel(page, sel) { STEP = "tap " + sel; const b = await rect(page, sel); await page.touchscreen.tap(b.x + b.w / 2, b.y + b.h / 2); await sleep(650); }
async function tapAt(page, x, y) { STEP = "tap " + Math.round(x) + "," + Math.round(y); await page.touchscreen.tap(x, y); await sleep(650); }
// the star's and moon's layout boxes (no transforms), the header row, and what is at the star's centre
const GEO = () => {
  const star = document.getElementById("oracleCornerStar"), moon = document.getElementById("abyssMoon");
  const L = e => ({ x: e.offsetLeft, y: e.offsetTop, w: e.offsetWidth, h: e.offsetHeight });
  const s = L(star), m = L(moon), cs = getComputedStyle(star);
  const hit = document.elementFromPoint(s.x + s.w / 2, s.y + s.h / 2);
  const nav = [...document.querySelectorAll(".top-nav-left > *, .brand-badge")].map(e => e.getBoundingClientRect()).filter(b => b.width > 0).map(b => ({ x: b.left, y: b.top, r: b.right, b: b.bottom }));
  return { vw: innerWidth, s, m, nav, hit: !!hit && star.contains(hit), pe: cs.pointerEvents, vis: cs.visibility, disp: cs.display, op: Number(cs.opacity), z: cs.zIndex };
};
// every element's box in page coordinates, animations and transitions off, less the star and the two panels
const BOXES = () => {
  // SE 2026-12-24: SE's mic and its waveform (.se-mic, .se-wave, left of Send) are set aside with display:none, and left out of the list, so the input bar
  // measures as before; scripts/checkStageEPage.js holds their place and size. BEFORE: animations and transitions only
  const st = document.createElement("style"); st.textContent = "*,*::before,*::after{animation:none!important;transition:none!important}.se-mic,.se-wave{display:none!important}"; document.head.appendChild(st);
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  window.scrollTo(0, 0);
  // SA 2026-12-21: Stage A's toast (#saToast, hidden until a Forget or a Start) is set aside like the star and the panels. BEFORE: those three.
  // SB 2026-12-21: the closed Sources sheet and its scrim (#sbSources, #sbScrim; hidden until READ: THE WEB is tapped) are set aside too. BEFORE: the four above.
  const skip = ["oracleCornerStar", "oracleProfilePanel", "celestialPanel", "saToast", "sbSources", "sbScrim"].map(id => document.getElementById(id)).filter(Boolean);
  const out = [];
  for (const e of document.querySelectorAll("body *")) {
    if (skip.some(k => k.contains(e))) continue;
    if (e.tagName === "STYLE" || e.tagName === "SCRIPT" || e.closest(".shoot-star")) continue;   // the shooting star: placed at random by its script
    if (e.closest(".se-mic, .se-wave")) continue;   // SE 2026-12-24: the mic and its waveform, set aside (above). BEFORE: listed
    const b = e.getBoundingClientRect(), cls = typeof e.className === "string" ? e.className : (e.className && e.className.baseVal) || "";
    out.push(e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + (cls ? "." + cls.split(/\s+/)[0] : "") + " " + [b.left, b.top + scrollY, b.width, b.height].map(v => Math.round(v * 10) / 10).join(","));
  }
  st.remove();
  return out.sort();   // by name and box: scripts add the music player and the tab bar in either order
};
// wait until no element is added for a second (the music player, the tab bar and the Guide arrive after load)
async function settled(page) {
  let last = -1;
  for (let i = 0; i < 16; i++) { const n = await page.evaluate(() => document.querySelectorAll("body *").length); if (n === last) return n; last = n; await sleep(700); }
  return last;
}
function boxDiff(a, b) {
  if (!a || !b) return ["missing"];
  const d = [];
  if (a.length !== b.length) d.push("count " + a.length + " vs " + b.length);
  for (let i = 0; i < Math.min(a.length, b.length) && d.length < 6; i++) if (a[i] !== b[i]) d.push(a[i] + "  ->  " + b[i]);
  return d;
}

/* NAMED (Dec 18 2026, OM): T. The Celestial panel opened by the moon's own click handler (as its tap does), then: what the
   tracker draws (its image and ids against the abyss moon's), its pixels (a screenshot of its box read back through a canvas:
   the disc's lit part, its side and how much its brightness varies), and every box of the page and the panel. */
const TRACK = () => {
  const t = document.getElementById("celMoonSvg"), a = document.getElementById("abyssMoon");
  const ti = t.querySelector("image"), ai = a.querySelector("image");
  const tp = t.querySelector("svg mask path"), ap = a.querySelector("svg mask path");
  const tIds = [...t.querySelectorAll("[id]")].map(e => e.id), others = [...document.querySelectorAll("[id]")].filter(e => !t.contains(e)).map(e => e.id);
  const b = t.getBoundingClientRect();
  return { open: document.getElementById("celestialPanel").classList.contains("is-open"), src: ti ? ti.getAttribute("href") : null, abyssSrc: ai ? ai.getAttribute("href") : null,
    d: tp ? tp.getAttribute("d") : null, abyssD: ap ? ap.getAttribute("d") : null, shared: tIds.filter(id => others.indexOf(id) >= 0), nIds: tIds.length,
    box: { x: b.left, y: b.top, w: b.width, h: b.height } };
};
const PIXELS = async (b64) => {
  const img = new Image(); img.src = "data:image/png;base64," + b64; await img.decode();
  const c = document.createElement("canvas"); c.width = img.width; c.height = img.height; const g = c.getContext("2d"); g.drawImage(img, 0, 0);
  const d = g.getImageData(0, 0, c.width, c.height).data, cx = c.width / 2, cy = c.height / 2, rad = c.width / 2 * 0.9 * 0.97;
  let n = 0, lit = 0, sx = 0, s = 0, s2 = 0;
  for (let y = 0; y < c.height; y++) for (let x = 0; x < c.width; x++) {
    const dx = x + 0.5 - cx, dy = y + 0.5 - cy; if (dx * dx + dy * dy > rad * rad) continue;
    const i = (y * c.width + x) * 4, L = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]; n++;
    if (L > 70) { lit++; sx += dx; s += L; s2 += L * L; }
  }
  const mean = lit ? s / lit : 0;
  // texture: in the lit inside of the disc (a pixel whose 5 x 5 square is all bright), how far each pixel is from the mean of
  // its 3 x 3 square; smooth shading and the blurred edge and terminator give about 0, a photo's craters do not
  const Lum = (x, y) => { const i = (y * c.width + x) * 4; return 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]; };
  let tn = 0, ts = 0;
  for (let y = 2; y < c.height - 2; y++) for (let x = 2; x < c.width - 2; x++) {
    const dx = x + 0.5 - cx, dy = y + 0.5 - cy; if (dx * dx + dy * dy > rad * rad * 0.8) continue;
    let ok = true; for (let v = -2; v <= 2 && ok; v++) for (let u = -2; u <= 2; u++) if (Lum(x + u, y + v) <= 110) { ok = false; break; }
    if (!ok) continue;
    let m = 0; for (let v = -1; v <= 1; v++) for (let u = -1; u <= 1; u++) m += Lum(x + u, y + v);
    ts += Math.abs(Lum(x, y) - m / 9); tn++;
  }
  return { n, litFrac: n ? lit / n : 0, side: lit ? sx / lit / rad : 0, sd: lit ? Math.sqrt(Math.max(0, s2 / lit - mean * mean)) : 0, mean, tex: tn ? ts / tn : 0, texN: tn };
};
const PANEL_BOXES = () => {
  // SE 2026-12-24: SE's mic and waveform set aside as in BOXES. BEFORE: animations and transitions only
  const st = document.createElement("style"); st.textContent = "*,*::before,*::after{animation:none!important;transition:none!important}.se-mic,.se-wave{display:none!important}"; document.head.appendChild(st);
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  const tsvg = document.querySelector("#celMoonSvg svg"), star = document.getElementById("oracleCornerStar"), out = [];
  for (const e of document.querySelectorAll("body *")) {
    if (tsvg && tsvg.contains(e) && e !== tsvg) continue;   // the tracker's own drawing (its svg's box is kept)
    if (star.contains(e) || e.tagName === "STYLE" || e.tagName === "SCRIPT" || e.closest(".shoot-star")) continue;
    // SA 2026-12-21: the closed profile sheet (Stage A gave it the Profile / What I know tabs, so its own contents sit lower, by design;
    // B1 and B2 set the whole sheet aside the same way) and Stage A's hidden toast. BEFORE: both were compared.
    // SB 2026-12-21: and the closed Sources sheet and its scrim (#sbSources, #sbScrim). BEFORE: the profile sheet and the toast only.
    if (e.closest("#oracleProfilePanel, #saToast, #sbSources, #sbScrim")) continue;
    if (e.closest(".se-mic, .se-wave")) continue;   // SE 2026-12-24: as in BOXES. BEFORE: listed
    const b = e.getBoundingClientRect(), cls = typeof e.className === "string" ? e.className : (e.className && e.className.baseVal) || "";
    out.push(e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + (cls ? "." + cls.split(/\s+/)[0] : "") + " " + [b.left, b.top + scrollY, b.width, b.height].map(v => Math.round(v * 10) / 10).join(","));
  }
  st.remove();
  return out.sort();
};
async function trackerAt(browser, W, srv, w, h, om) {
  STEP = "tracker " + w + (om ? " cbd3ba0" : "");
  const A = await open(browser, W, srv, w, h, { clock: true, om });
  await settled(A.page);
  await A.page.waitForFunction(() => { const m = document.querySelector("#abyssMoon svg mask path"); return m && /^M /.test(m.getAttribute("d") || ""); }, null, { timeout: 10000 }).catch(() => {});
  await A.page.evaluate(() => { document.getElementById("abyssMoon").click(); });
  await A.page.waitForFunction(() => document.querySelector("#celMoonSvg svg"), null, { timeout: 10000 }).catch(() => {});
  await sleep(1500);   // the photo decodes
  await A.page.evaluate(() => document.getElementById("celMoon").scrollIntoView({ block: "center" }));
  await sleep(400);
  const r = { errors: A.errors, t: await A.page.evaluate(TRACK) };
  const shot = await A.page.screenshot({ clip: { x: r.t.box.x, y: r.t.box.y, width: r.t.box.w, height: r.t.box.h } });
  r.px = await A.page.evaluate(PIXELS, shot.toString("base64"));
  await A.page.evaluate(() => { document.getElementById("celestialPanel").scrollTop = 0; window.scrollTo(0, 0); });
  r.boxes = await A.page.evaluate(PANEL_BOXES);
  await A.ctx.close();
  return r;
}

async function phoneWidth(browser, W, srv, w, h, R) {
  const A = await open(browser, W, srv, w, h);
  const r = { errors: A.errors };
  r.load = await st(A.page);
  r.geo = await A.page.evaluate(GEO);
  if (w !== 700) {
    await settled(A.page); r.boxes = await A.page.evaluate(BOXES);
    if (BEFORE) { const B = await open(browser, W, srv, w, h, { before: true }); await settled(B.page); r.beforeBoxes = await B.page.evaluate(BOXES); r.errors = r.errors.concat(B.errors); await B.ctx.close(); }
  }
  await tapSel(A.page, "#oracleCornerStar"); r.open1 = await st(A.page);
  await tapSel(A.page, "#oracleProfileClose"); r.close1 = await st(A.page);   // the open sheet can reach over the star's lower half (360 x 740)
  if (w === 700) {
    await tapSel(A.page, "#oracleCornerStar");
    r.bg = await A.page.evaluate(() => getComputedStyle(document.getElementById("oracleProfilePanel")).backgroundColor);
    await tapSel(A.page, "#oracleProfileClose");
    await A.page.evaluate(() => document.getElementById("abyssMoon").click()); await sleep(500);
    r.celBg = await A.page.evaluate(() => getComputedStyle(document.getElementById("celestialPanel")).backgroundColor);
  }
  await A.ctx.close();
  R["w" + w] = r;
}

async function sheets390(browser, W, srv, R) {
  const A = await open(browser, W, srv, 390, 844), p = A.page, r = { errors: A.errors };
  const sheet = sel => p.evaluate(s => { const e = document.querySelector(s), b = e.getBoundingClientRect(), cs = getComputedStyle(e);
    const before = e.scrollTop; e.scrollTop = 120; const moved = e.scrollTop; e.scrollTop = before;
    const x = e.querySelector(".oracle-profile-close, .cel-close").getBoundingClientRect();
    return { l: b.left, r: b.right, t: b.top, b: b.bottom, vh: innerHeight, vw: innerWidth, bg: cs.backgroundColor, oy: cs.overflowY, sh: e.scrollHeight, ch: e.clientHeight, moved, xw: x.width, xh: x.height }; }, sel);
  // the profile
  await tapSel(p, "#oracleCornerStar"); r.pOpen = await st(p); r.pSheet = await sheet("#oracleProfilePanel");
  r.pA11y = await p.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return [s.getAttribute("role"), s.getAttribute("tabindex"), s.getAttribute("aria-label"), s.getAttribute("aria-expanded"), s.getAttribute("aria-hidden")]; });
  r.outsideFree = await p.evaluate(() => { const e = document.elementFromPoint(300, 112); return e ? (e.id || e.className || e.tagName) : null; });
  await tapAt(p, 300, 112); r.pOutside = await st(p);
  await tapSel(p, "#oracleCornerStar"); await p.keyboard.press("Escape"); await sleep(500); r.pEsc = await st(p);
  await tapSel(p, "#oracleCornerStar"); await tapSel(p, "#oracleProfileClose"); r.pX = await st(p);
  // Save: the same ten fields
  await tapSel(p, "#oracleCornerStar");
  await p.waitForFunction(() => document.getElementById("birthNameInput").value !== "", null, { timeout: 5000 }).catch(() => {});
  await p.evaluate(() => { const i = document.getElementById("currentLocationInput"); i.value = "York"; i.dispatchEvent(new Event("input", { bubbles: true })); document.getElementById("oracleProfileSave").scrollIntoView({ block: "center" }); });
  await sleep(300); W.writes.length = 0;
  await tapSel(p, "#oracleProfileSave"); await sleep(700);
  r.save = W.writes.filter(x => x.p === "/api/oracle/sync").map(x => x.body);
  await tapSel(p, "#oracleProfileClose");
  // the moon
  const disc = await p.evaluate(() => { const m = document.getElementById("abyssMoon"), b = m.getBoundingClientRect(), vb = m.querySelector("svg").viewBox.baseVal.width;
    return { cx: b.left + b.width / 2, cy: b.top + b.height / 2, r: (b.width / 2) * ((vb / 2 - 10) / (vb / 2)), box: [b.left, b.top, b.width, b.height] }; });
  r.disc = disc;
  r.centreIs = await p.evaluate(([x, y]) => { const e = document.elementFromPoint(x, y); return e ? (e.id || e.className || e.tagName) : null; }, [disc.cx, disc.cy]);
  await tapAt(p, disc.cx, disc.cy); r.mOpen = await st(p); r.mSheet = await sheet("#celestialPanel");
  await tapAt(p, 300, 112); r.mOutside = await st(p);
  await tapAt(p, disc.cx, disc.cy); await p.keyboard.press("Escape"); await sleep(500); r.mEsc = await st(p);
  await tapAt(p, disc.cx, disc.cy);
  await p.evaluate(() => document.getElementById("celCalendarTrigger").scrollIntoView({ block: "center" })); await sleep(200);
  await tapSel(p, "#celCalendarTrigger"); r.listOpen = await p.evaluate(() => !document.getElementById("celCalendarList").hidden);
  await p.keyboard.press("Escape"); await sleep(400);
  r.listEsc = await p.evaluate(() => ({ list: !document.getElementById("celCalendarList").hidden, cel: document.getElementById("celestialPanel").classList.contains("is-open") }));
  await p.keyboard.press("Escape"); await sleep(500); r.listEsc2 = await st(p);
  await tapAt(p, disc.cx, disc.cy); await tapSel(p, "#celestialClose"); r.mX = await st(p);
  // off the disc: a corner of the moon's box (outside the circle)
  const corner = [disc.box[0] + 6, disc.box[1] + disc.box[3] - 6];
  r.cornerOff = Math.hypot(corner[0] - disc.cx, corner[1] - disc.cy) > disc.r;
  await tapAt(p, corner[0], corner[1]); r.mCorner = await st(p);
  // the profile open: a tap on the moon (on its disc above the sheet) only closes it
  await tapSel(p, "#oracleCornerStar");
  const top = (await rect(p, "#oracleProfilePanel")).y, upY = Math.min(disc.cy, top - 12);
  r.upOnDisc = (upY - disc.cy) ** 2 < disc.r * disc.r;
  await tapAt(p, disc.cx, upY); r.pThenMoon = await st(p);
  // text over the moon: scroll until a text line lies over the disc, tap on the text
  const textPt = await p.evaluate(async () => {
    const m = document.getElementById("abyssMoon"), vb = m.querySelector("svg").viewBox.baseVal.width;
    for (let y = 40; y <= 700; y += 20) {
      window.scrollTo(0, y); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
      const b = m.getBoundingClientRect(), cx = b.left + b.width / 2, cy = b.top + b.height / 2, R = (b.width / 2) * ((vb / 2 - 10) / (vb / 2)) * 0.85;
      const walker = document.createTreeWalker(document.getElementById("chatScreen"), NodeFilter.SHOW_TEXT);
      for (let n = walker.nextNode(); n; n = walker.nextNode()) {
        if (!/\S{3}/.test(n.nodeValue) || n.parentElement.closest(".oracle-msg, a, button, input, textarea, label")) continue;
        const rg = document.createRange(); rg.selectNodeContents(n);
        for (const q of rg.getClientRects()) { const x = q.left + q.width / 2, yy = q.top + q.height / 2;
          const hit = document.elementFromPoint(x, yy);
          if (q.width > 8 && (x - cx) ** 2 + (yy - cy) ** 2 < R * R && hit && (hit === n.parentElement || n.parentElement.contains(hit))) return { x, y: yy, scroll: y, text: n.nodeValue.trim().slice(0, 40) }; }
      }
    }
    return null; });
  r.textPt = textPt;
  if (textPt) { await tapAt(p, textPt.x, textPt.y); r.mText = await st(p); }
  // a message over the moon: a point in the message's box, on no text
  const msgPt = await p.evaluate(async () => {
    const m = document.getElementById("abyssMoon"), vb = m.querySelector("svg").viewBox.baseVal.width;
    const msg = document.querySelector("#chatScreen .oracle-msg");
    if (!msg) return null;
    for (let y = 0; y <= 1600; y += 20) {
      window.scrollTo(0, y); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
      const b = m.getBoundingClientRect(), cx = b.left + b.width / 2, cy = b.top + b.height / 2, R = (b.width / 2) * ((vb / 2 - 10) / (vb / 2)) * 0.9;
      const mb = msg.getBoundingClientRect();
      for (let yy = mb.top + 2; yy < mb.bottom - 2; yy += 3) for (let x = mb.left + 2; x < mb.right - 2; x += 3) {
        if ((x - cx) ** 2 + (yy - cy) ** 2 >= R * R) continue;
        const e = document.elementFromPoint(x, yy); if (!e || !msg.contains(e)) continue;
        const cr = document.caretRangeFromPoint(x, yy); let onText = false;
        if (cr && cr.startContainer.nodeType === 3) { const rg = document.createRange(); rg.selectNodeContents(cr.startContainer); for (const q of rg.getClientRects()) if (x >= q.left && x <= q.right && yy >= q.top && yy <= q.bottom) onText = true; }
        if (!onText) return { x, y: yy, scroll: y };
      }
    }
    return null; });
  r.msgPt = msgPt;
  if (msgPt) { await tapAt(p, msgPt.x, msgPt.y); r.mMsg = await st(p); }
  // a drag on the phone: no move, nothing saved
  await p.evaluate(() => window.scrollTo(0, 0)); await sleep(300);
  const s0 = await p.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return [s.offsetLeft, s.offsetTop]; });
  STEP = "touch drag on the star";
  const cdp = await p.context().newCDPSession(p), pt = (x, y) => [{ x, y, id: 1, radiusX: 2, radiusY: 2, force: 1 }];
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: pt(s0[0] + 30, s0[1] + 30) });
  for (let i = 1; i <= 8; i++) await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: pt(s0[0] + 30 - 15 * i, s0[1] + 30 + 20 * i) });
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] }); await sleep(500);
  r.drag = await p.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return { at: [s.offsetLeft, s.offsetTop], saved: localStorage.getItem("oracle_corner_star_pos") }; });
  r.drag0 = s0; r.afterDrag = await st(p);
  if (r.afterDrag.prof) await tapSel(p, "#oracleProfileClose");
  // a tap outside the open profile on a link: the sheet closes, the link is not followed
  await tapSel(p, "#oracleCornerStar");
  await tapSel(p, ".top-nav-left > a.back-link"); await sleep(600); r.pLink = await st(p);
  r.errors = A.errors; r.writes = W.writes.slice(); await A.ctx.close();
  R.s390 = r;
}

async function desktop(browser, W, srv, R) {
  const r = {};
  const A = await open(browser, W, srv, 1440, 900), p = A.page;
  r.load = await st(p);
  r.star = await p.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return { box: [s.offsetLeft, s.offsetTop, s.offsetWidth, s.offsetHeight], hidden: s.getAttribute("aria-hidden"), role: s.getAttribute("role") }; });
  r.bg = await p.evaluate(() => getComputedStyle(document.getElementById("oracleProfilePanel")).backgroundColor);
  await settled(p); r.boxes = await p.evaluate(BOXES);
  const sc = await p.evaluate(() => { const b = document.getElementById("oracleCornerStar").getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; });
  await p.mouse.click(sc[0], sc[1]); await sleep(500); r.open = await st(p);
  await p.keyboard.press("Escape"); await sleep(400); r.esc = await st(p);
  await p.mouse.click(700, 450); await sleep(400); r.outside = await st(p);
  if (r.outside.prof) { await p.click("#oracleProfileClose"); await sleep(400); }
  r.closed = await st(p);
  const mc = await p.evaluate(() => { const b = document.getElementById("abyssMoon").getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; });
  await p.mouse.click(mc[0], mc[1]); await sleep(500); r.moonPlace = await st(p);
  if (r.moonPlace.cel) { await p.click("#celestialClose"); await sleep(400); }
  await p.evaluate(() => document.getElementById("abyssMoon").click()); await sleep(500); r.moonOwn = await st(p);
  if (r.moonOwn.cel) { await p.click("#celestialClose"); await sleep(400); }
  await p.mouse.move(sc[0], sc[1]); await p.mouse.down(); await p.mouse.move(sc[0] + 200, sc[1] + 120, { steps: 8 }); await p.mouse.up(); await sleep(400);
  r.drag = await p.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return { at: [s.offsetLeft, s.offsetTop], saved: localStorage.getItem("oracle_corner_star_pos"), prof: document.getElementById("oracleProfilePanel").classList.contains("is-open") }; });
  r.errors = A.errors; await A.ctx.close();
  if (BEFORE) {
    const B = await open(browser, W, srv, 1440, 900, { before: true }), q = B.page;
    r.bLoad = await st(q);
    r.bStar = await q.evaluate(() => { const s = document.getElementById("oracleCornerStar"); return { box: [s.offsetLeft, s.offsetTop, s.offsetWidth, s.offsetHeight], hidden: s.getAttribute("aria-hidden"), role: s.getAttribute("role") }; });
    r.bBg = await q.evaluate(() => getComputedStyle(document.getElementById("oracleProfilePanel")).backgroundColor);
    await settled(q); r.bBoxes = await q.evaluate(BOXES);
    await q.mouse.click(sc[0], sc[1]); await sleep(500); await q.keyboard.press("Escape"); await sleep(400); r.bEsc = await st(q);
    await q.mouse.click(700, 450); await sleep(400); r.bOutside = await st(q);
    if (r.bOutside.prof) { await q.click("#oracleProfileClose"); await sleep(400); }
    await q.mouse.click(mc[0], mc[1]); await sleep(500); r.bMoonPlace = await st(q);
    r.errors = r.errors.concat(B.errors); await B.ctx.close();
  }
  R.d = r;
}

async function inBrowser() {
  console.log("\n══ the page in headless Chromium (the check's copy; the API answered here) ══");
  check("B0. the page before OB (" + BEFORE_REV + ":oracle.html) can be read for the box comparison", !!BEFORE);
  const L = await browserLaunch();
  if (L.err) { check("a headless browser starts", false, L.err); return; }
  const srv = await serve(false), W = { writes: [], modelCalls: 0 }, R = {};
  srvB = await serve(true);
  srvC = await serve(BEFORE_OM || "");   // NAMED (Dec 18 2026, OM)
  try {
    for (const [w, h] of [[360, 740], [390, 844], [430, 932], [700, 900]]) await phoneWidth(L.browser, W, srv, w, h, R);
    await sheets390(L.browser, W, srv, R);
    await desktop(L.browser, W, srv, R);
    // NAMED (Dec 18 2026, OM): T, this page and cbd3ba0's, at each width. BEFORE: none
    for (const [w, h] of [[360, 740], [390, 844], [430, 932], [1440, 900]]) { R["t" + w] = await trackerAt(L.browser, W, srv, w, h, false); if (BEFORE_OM) R["c" + w] = await trackerAt(L.browser, W, srv, w, h, true); }
  } catch (e) { check("B. the page runs to the end", false, "after " + STEP + ": " + (e && e.stack)); }
  await L.browser.close().catch(() => {}); srv.close(); srvB.close(); srvC.close();

  console.log("\n══ P. the star on a phone ══");
  const SC = 1.06;   // the breathing's largest scale
  const placed = (g, w) => {
    if (!g) return false;
    const grow = g.s.w * (SC - 1) / 2, sl = g.s.x - grow, sr = g.s.x + g.s.w + grow, stp = g.s.y - grow;
    const navBottom = Math.max.apply(null, g.nav.filter(n => n.r > g.s.x - 20).map(n => n.b).concat([0]));
    const besideMoon = w < 600 ? Math.abs(g.s.y - g.m.y) <= 1 : Math.abs(g.s.y - g.m.y) <= 1;
    return besideMoon && sl >= g.m.x + g.m.w + 8 && sr <= g.vw - 8 && stp >= navBottom + 6 && g.s.w === g.s.h && g.s.w >= 48 && g.s.w <= 72;
  };
  for (const w of [360, 390, 430]) {
    const r = R["w" + w], g = r && r.geo;
    check("P1." + w + " the star is visible and takes taps: z-index 5, pointer-events auto, the element at its centre", !!g && g.hit && g.pe === "auto" && g.z === "5" && g.vis === "visible" && g.disp !== "none" && g.op > 0.3, J(g));
    check("P2." + w + " the star's top is the moon's top, in the space right of the moon: 8 px clear of the moon, the screen's edge and the header row at its largest breathing", placed(g, w), J(g && { s: g.s, m: g.m, vw: g.vw, nav: g.nav }));
    check("P3." + w + " a tap on the star opens Your Oracle Profile and its close button closes it", !!r && r.open1 && r.open1.prof && !r.open1.cel && r.close1 && !r.close1.prof, J(r && [r.open1, r.close1]));
    check("P4." + w + " the page opens at the top (scroll 0) and the chat field is not focused", !!r && r.load && r.load.sy === 0 && r.load.act !== "chatInput", J(r && r.load));
  }
  const g390 = R.w390 && R.w390.geo;
  check("P5. at 390 the star is about 64 px (62 to 66)", !!g390 && g390.s.w >= 62 && g390.s.w <= 66, J(g390 && g390.s));
  const r7 = R.w700, g7 = r7 && r7.geo;
  check("P6. at 700 the star sits beside the desktop moon (top on its top, 8 px clear, clear of BizForce AI) and opens the profile", placed(g7, 700) && !!r7.open1 && r7.open1.prof && !r7.close1.prof, J(g7 && { s: g7.s, m: g7.m, nav: g7.nav }));
  check("P7. at 700 both sheets are solid (rgba(6, 3, 16, 0.96))", !!r7 && r7.bg === "rgba(6, 3, 16, 0.96)" && r7.celBg === "rgba(6, 3, 16, 0.96)", J(r7 && [r7.bg, r7.celBg]));

  console.log("\n══ S. the profile sheet at 390 ══");
  const s = R.s390 || {};
  // the close buttons' 44 px come from css/bf-phone.css (PH1's :where(button) minimums)
  const sheetOk = q => !!q && Math.abs(q.l) <= 0.5 && Math.abs(q.r - q.vw) <= 0.5 && Math.abs(q.b - q.vh) <= 1 && (q.b - q.t) <= q.vh * 0.8 + 1 && q.bg === "rgba(6, 3, 16, 0.96)" && q.oy === "auto" && q.sh > q.ch && q.moved > 0 && q.xw >= 44 && q.xh >= 44;
  check("S1. the star's tap opens the profile as a bottom sheet: on the bottom edge, the full width, at most 80% high, solid, scrolling inside, a 44 px close button", !!s.pOpen && s.pOpen.prof && sheetOk(s.pSheet), J(s.pSheet));
  check("S2. opening moves focus to the close button; the star is a button to assistive tech (role, tab stop, name, expanded)", !!s.pOpen && s.pOpen.act === "oracleProfileClose" && J(s.pA11y) === J(["button", "0", "Your Oracle Profile", "true", null]), J([s.pOpen, s.pA11y]));
  check("S3. a tap outside closes it, focus back on the star", s.outsideFree !== null && !!s.pOutside && !s.pOutside.prof && s.pOutside.act === "oracleCornerStar", J([s.outsideFree, s.pOutside]));
  check("S4. Escape closes it, focus back on the star", !!s.pEsc && !s.pEsc.prof && s.pEsc.act === "oracleCornerStar", J(s.pEsc));
  check("S5. the close button closes it, focus back on the star", !!s.pX && !s.pX.prof && s.pX.act === "oracleCornerStar", J(s.pX));
  const sv = (s.save || [])[0];
  check("S6. Save sends the same ten fields to POST /api/oracle/sync (the changed one included)", (s.save || []).length === 1 && !!sv && sv.birth_name === "Ada Wynn Lunt" && sv.birth_date === "1940-11-12" && sv.current_location === "York" &&
    ["birth_name", "birth_name_arabic", "birth_name_greek", "birth_name_hebrew", "birth_date", "birth_time", "birth_place", "current_location", "path_focus", "life_details"].every(k => k in sv), J(s.save));
  check("S7. a drag on the phone does not move the star or save a place", !!s.drag && J(s.drag.at) === J(s.drag0) && s.drag.saved === null, J([s.drag0, s.drag]));
  check("S8. a tap outside the open sheet does nothing else: a link under it is not followed", !!s.pLink && !s.pLink.prof && s.pLink.path === "/oracle.html", J(s.pLink));

  console.log("\n══ M. the moon at 390 ══");
  check("M1. a tap on the moon's disc (the page's screen lies over it) opens the Celestial sheet: the same sheet rules, focus on its close button", !!s.mOpen && s.mOpen.cel && !s.mOpen.prof && sheetOk(s.mSheet) && s.mOpen.act === "celestialClose", J([s.centreIs, s.mOpen, s.mSheet]));
  check("M2. a tap outside, Escape and the close button each close it", !!s.mOutside && !s.mOutside.cel && !!s.mEsc && !s.mEsc.cel && !!s.mX && !s.mX.cel, J([s.mOutside, s.mEsc, s.mX]));
  check("M3. Escape with the calendar list open closes the list first, then the sheet", s.listOpen === true && !!s.listEsc && !s.listEsc.list && s.listEsc.cel && !!s.listEsc2 && !s.listEsc2.cel, J([s.listOpen, s.listEsc, s.listEsc2]));
  check("M4. a tap on the moon's box off its disc does not open it", s.cornerOff === true && !!s.mCorner && !s.mCorner.cel, J([s.cornerOff, s.mCorner]));
  check("M5. a tap on text over the moon does not open it", !!s.textPt && !!s.mText && !s.mText.cel, J([s.textPt, s.mText]));
  check("M6. a tap on a message over the moon (off its words) does not open it", !!s.msgPt && !!s.mMsg && !s.mMsg.cel, J([s.msgPt, s.mMsg]));
  check("M7. with the profile open, a tap on the moon (its disc above the sheet) only closes the profile", s.upOnDisc === true && !!s.pThenMoon && !s.pThenMoon.prof && !s.pThenMoon.cel, J([s.upOnDisc, s.pThenMoon]));

  console.log("\n══ D. the desktop (1440) ══");
  const d = R.d || {};
  check("D1. the chat field is focused on load, as before", !!d.load && d.load.act === "chatInput" && !!d.bLoad && d.bLoad.act === "chatInput", J([d.load, d.bLoad]));
  check("D2. the star where it was, aria-hidden and no role, as before", !!d.star && !!d.bStar && J(d.star) === J(d.bStar) && d.star.hidden === "true" && d.star.role === null, J([d.star, d.bStar]));
  check("D3. the star's click opens the profile; Escape and a click outside do not close it, as before", !!d.open && d.open.prof && d.esc.prof && d.outside.prof && !!d.bEsc && d.bEsc.prof === d.esc.prof && d.bOutside.prof === d.outside.prof, J([d.open, d.esc, d.outside, d.bEsc, d.bOutside]));
  check("D4. a drag moves the star and saves its place, and opens nothing", !!d.drag && d.drag.saved !== null && d.drag.at[0] !== d.star.box[0] && !d.drag.prof, J(d.drag));
  check("D5. the moon's own click opens the Celestial panel; a click on its place does not, as before", !!d.moonOwn && d.moonOwn.cel && !!d.moonPlace && !d.moonPlace.cel && !!d.bMoonPlace && !d.bMoonPlace.cel, J([d.moonOwn, d.moonPlace, d.bMoonPlace]));
  check("D6. the profile panel is solid, rgba(6, 3, 16, 0.96) (before: transparent)", d.bg === "rgba(6, 3, 16, 0.96)" && d.bBg === "rgba(0, 0, 0, 0)", J([d.bg, d.bBg]));

  console.log("\n══ B. nothing else moves ══");
  for (const w of [360, 390, 430]) {
    const r = R["w" + w], df = r ? boxDiff(r.beforeBoxes, r.boxes) : ["no run"];
    check("B1." + w + " every other element keeps its box (" + (r && r.boxes ? r.boxes.length : 0) + " elements, against " + BEFORE_REV + ")", df.length === 0, J(df));
  }
  const dd = boxDiff(d.bBoxes, d.boxes);
  check("B2.1440 every other element keeps its box (" + (d.boxes ? d.boxes.length : 0) + " elements, against " + BEFORE_REV + ")", dd.length === 0, J(dd));
  /* NAMED (Dec 18 2026, OM): T. BEFORE: none */
  console.log("\n══ T. the Celestial tracker draws the realistic moon (360, 390, 430, 1440) ══");
  check("T0. the page before OM (" + OM_REV + ":oracle.html) can be read for the comparison", !!BEFORE_OM);
  const MOONFIX = FIX["/api/moon"], TEX_MIN = 1;
  for (const w of [360, 390, 430, 1440]) {
    const r = R["t" + w], c = R["c" + w] || {};
    if (!r) { check("T." + w + " the tracker was measured", false, "no run"); continue; }
    const t = r.t, px = r.px, cpx = c.px || {};
    check("T1." + w + " the open panel's tracker draws the abyss moon's photo: an <image> of " + MOONIMG.split("/").pop() + ", the abyss moon's own source, with its own ids (" + t.nIds + ", none shared)",
      t.open && t.src === MOONIMG && t.abyssSrc === MOONIMG && t.nIds > 0 && t.shared.length === 0, J({ open: t.open, src: t.src, abyss: t.abyssSrc, shared: t.shared }));
    check("T2." + w + " the photo is there: inside the lit disc each pixel differs from its neighbours (texture " + (px.tex || 0).toFixed(2) + ", at least " + TEX_MIN + ") as a photo's craters do, where cbd3ba0's flat disc did not (" + (cpx.tex === undefined ? "?" : cpx.tex.toFixed(2)) + ")",
      px.litFrac > 0.2 && px.texN >= 100 && px.tex >= TEX_MIN && cpx.tex !== undefined && cpx.tex < TEX_MIN, J({ px, before: cpx }));
    check("T3." + w + " the same phase as the abyss moon and /api/moon (" + MOONFIX.phaseName + ", " + Math.round(MOONFIX.illuminatedFraction * 100) + "% lit, waxing): the same terminator, the lit part on the right, " + Math.round(px.litFrac * 100) + "% of the disc lit",
      !!t.d && t.d === t.abyssD && (MOONFIX.waxing ? px.side > 0.15 : px.side < -0.15) && Math.abs(px.litFrac - MOONFIX.illuminatedFraction) <= 0.12, J({ d: t.d, abyssD: t.abyssD, side: px.side, litFrac: px.litFrac }));
    const df = boxDiff(c.boxes, r.boxes);
    check("T4." + w + " with the panel open every element of the page and the panel keeps its box (" + (r.boxes || []).length + " elements, against " + OM_REV + ", the tracker's own drawing aside)", !!c.boxes && df.length === 0, J(df));
  }
  const errs = [].concat(...[360, 390, 430, 700].map(w => (R["w" + w] || {}).errors || []), s.errors || [], d.errors || [], ...[360, 390, 430, 1440].map(w => ((R["t" + w] || {}).errors || []).concat((R["c" + w] || {}).errors || [])));   // NAMED (Dec 18 2026, OM): T's pages too
  check("B3. no page errors", errs.length === 0, J(errs));
  check("B4. no question is sent (POST /api/oracle never called)", W.modelCalls === 0, W.modelCalls);
}

(async () => {
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
