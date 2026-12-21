/* scripts/checkIdCardFinal.js — PIFX 2026-12-21 (Parts A and B): the BizForce ID as the owner finished it (spec-01).
     A  a card issued before PIFX is filled once from the member's saved record (the digital card's title and company) and
        nothing is guessed: a detail the member never saved stays empty
     B1 five details, each with its own switch; the owner sees "Add your ..." where one is empty
     B2 no default photo: the owner gets ADD PHOTO
     B3 Size 80 to 115 %, Angle -8 to 6; at Size 115 every one of the signature fonts sits inside the card, unclipped
     B4 two tabs, "Signature fonts" and "Upload a mark"; no Draw yours, no public switch; the server refuses a drawn signature
     B5 scan to connect: five places the code can open, the contact switch on by default, "See what they see" opens and closes
        by X, Escape, a tap outside and Back; a website opens through an "Opening <domain>" step; https only, never an IP host
     B6 the full-screen viewer opens sideways, turns Upright, shows the code, and closes by X and Escape
     B7 "Astrology unknown"
   Run: node scripts/checkIdCardFinal.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const PAGE = "bizforce-id.html", IDJS = "scripts/bf-bizforce-id.js", SCANJS = "scripts/bf-id-scan.js";
const MUTATIONS = {
  "size-max-140": [[PAGE, 'id="idcSize" min="80" max="115"', 'id="idcSize" min="80" max="140"']],
  "upload-tab-old-name": [[PAGE, 'id="idcTabUpload" aria-controls="idcPaneUpload">Upload a mark<', 'id="idcTabUpload" aria-controls="idcPaneUpload">Upload yours<']],
  "viewer-upright-first": [[IDJS, "  var viewSide = true;", "  var viewSide = false;"]],
  "sun-sign-label": [[IDJS, ': "Astrology unknown")', ': "Sun sign unknown")']],
  "website-http-allowed": [["@lib/idScan.js", '  if (!/^https:\\/\\//i.test(s)) return { error:', '  if (!/^https?:\\/\\//i.test(s)) return { error:'],
    ["@lib/idScan.js", '  if (u.protocol !== "https:") return { error:', '  if (!/^https?:$/.test(u.protocol)) return { error:']],
  "draw-taken-again": [["@lib/signatures.js", 'if (b.mode === "draw") return res.status(400)', 'if (b.mode === "never") return res.status(400)']]
};
const T = H.setup(__filename, MUTATIONS, [PAGE, IDJS, SCANJS, "@lib/idScan.js", "@lib/signatures.js"]);
const { FILES, check, finish, J, libRequire } = T;
const P = require("./_pifxWorld")(T);
const { memDb } = require("./_p23Db");

(async function () {
  /* ── server rules, from the real libraries ── */
  const S = libRequire("./lib/idScan");
  const ok = ["https://example.com", "https://shop.example.co.uk/path?x=1"].every(x => !!S.checkWebsite(x).url);
  const bad = ["http://example.com", "https://127.0.0.1", "https://localhost", "https://user:pw@example.com", "ftp://example.com", "https://[::1]", "https://nodot"].every(x => !S.checkWebsite(x).url);
  check("B5a. a website must be https, a real host name (never an IP address or localhost) and carry no sign-in", ok && bad);
  check("B5b. the five places the code can open", J(S.DESTS.map(d => Array.isArray(d) ? d[0] : d)) === J(["profile", "card", "creds", "site", "item"]), J(S.DESTS));
  check("B4a. the server refuses a drawn signature (draw_retired)", /if \(b\.mode === "draw"\) return res\.status\(400\)[^\n]*draw_retired/.test(FILES["@lib/signatures.js"]));

  /* A: carried from the saved record once, never guessed */
  const M = libRequire("./lib/memberIds"), UID = P.u(1);
  const sb = memDb({ profiles: [{ user_id: UID, business_name: "Rose", location: null }], bf_profiles: [{ user_id: UID, display_name: "Earth Rose", title: null }],
    digital_cards: [{ user_id: UID, job_title: "CEO", company: "BizForce AI", updated_at: "2026-11-01T00:00:00Z" }], member_ids: [] }).client;
  let carried = null;
  try {
    const app = { get() {}, put() {}, post() {}, delete() {}, patch() {}, use() {} };
    const api = M.mountMemberIdRoutes(app, { sb, requireAuth: (q, s, n) => n(), getUserPlan: async () => "member" });
    carried = await api.carryOver(UID);
  } catch (e) { carried = { error: String(e && e.message || e) }; }
  check("A1. a card's details come from the saved record: the title from the digital card (CEO), the business saved (Rose)", carried && carried.title === "CEO" && carried.business === "Rose", J(carried));
  check("A2. nothing is guessed: no city was ever saved, so the card's city stays empty", carried && !carried.city, J(carried && carried.city));

  /* ── the page ── */
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const sleep = P.sleep;
  W.W.extra = [
    ["GET", /^\/api\/id\/me\/scan$/, () => ({ status: 200, body: { settings: { dest: "profile", swap: true, credentials: [] }, listings: [{ id: P.u(800), title: "Hand-thrown mug" }], business_card: "/card/rose" } })],
    ["PUT", /^\/api\/id\/me\/scan$/, (who, m, b) => ({ status: 200, body: { settings: b } })],
    ["POST", /^\/api\/id\/swap\/([A-Z0-9-]+)$/, () => ({ status: 200, body: { ok: true } })]
  ];
  try {
    const p = await W.open(P.ME, PAGE + "?as=" + P.ME);
    await p.waitForSelector("#idcEditor:not([hidden])", { timeout: 25000 }).catch(async e => {
      console.log("DEBUG", J(W.errs.slice(0, 5)), (await p.evaluate(() => document.body.innerText.replace(/\s+/g, " ").slice(0, 300))), J((W.W.calls || []).map(c => c.m + " " + c.p).slice(0, 30)));
      throw e; });
    await sleep(800);
    const r = await p.evaluate(() => {
      const q = s => document.querySelector(s), sw = [...document.querySelectorAll("#idcShow [role=switch]")].map(b => (document.getElementById(b.getAttribute("aria-labelledby")) || b).textContent.trim());
      return { sw, size: [q("#idcSize").min, q("#idcSize").max], angle: [q("#idcAngle").min, q("#idcAngle").max], tabs: [...document.querySelectorAll("#idcSigSeg [role=tab], [role=tab][id^=idcTab]")].map(t => t.id + ":" + t.textContent.trim()),
        draw: !!q("#idcTabDraw") || !!q("#idcPaneDraw"), pub: !!q("#idcSigPublic"), reset: (q("#idcResetPos") || {}).textContent, add: !!q("#idcCard [data-bfid=addphoto]"),
        dests: [...document.querySelectorAll("#idcScanOpts [data-dest]")].map(b => b.getAttribute("data-dest")), swap: q("#idcSwap").getAttribute("aria-checked") };
    });
    check("B1a. five details with their own switches (Business, Title, City, Member since, Astrology)", ["Business", "Title", "City", "Member since", "Astrology"].every(w => r.sw.some(s => s.indexOf(w) === 0)), J(r.sw));
    await p.fill("#idcTitle", ""); await p.dispatchEvent("#idcTitle", "input"); await sleep(300);
    check("B1b. an empty title shows the owner \"Add your title\" on the card", /Add your title/i.test(await p.textContent("#idcCard")));
    check("B2. no default photo: the owner's card offers ADD PHOTO", r.add);
    check("B3a. Size 80 to 115 and Angle -8 to 6; Reset puts size and angle back (nothing to drag)", J(r.size) === '["80","115"]' && J(r.angle) === '["-8","6"]' && /size and angle/i.test(r.reset || ""), J([r.size, r.angle, r.reset]));
    check("B4b. two tabs: Signature fonts and Upload a mark; no Draw yours, no public switch", r.tabs.some(t => /^idcTabType:/.test(t)) && r.tabs.some(t => t === "idcTabUpload:Upload a mark") && !r.draw && !r.pub, J(r.tabs));
    check("B5c. the owner chooses among the five places; the contact switch is on by default", J(r.dests) === J(["profile", "card", "creds", "site", "item"]) && r.swap === "true", J([r.dests, r.swap]));

    /* B3: every signature font at Size 115 stays inside the card */
    await p.click("#idcTabType"); await sleep(300);
    await p.evaluate(() => { const s = document.querySelector("#idcSize"); s.value = "115"; s.dispatchEvent(new Event("input", { bubbles: true })); s.dispatchEvent(new Event("change", { bubbles: true })); });
    const fonts = await p.evaluate(() => [...document.querySelectorAll("#idcFontPick button")].length);
    const clipped = [];
    for (const ang of ["-8", "6"]) {
    await p.evaluate(a => { const s = document.querySelector("#idcAngle"); s.value = a; s.dispatchEvent(new Event("input", { bubbles: true })); s.dispatchEvent(new Event("change", { bubbles: true })); }, ang);
    for (let i = 0; i < fonts; i++) {
      await p.evaluate(i => document.querySelectorAll("#idcFontPick button")[i].click(), i);
      await p.evaluate(() => document.fonts && document.fonts.ready); await sleep(150);
      const c = await p.evaluate(() => {
        /* in the card's own 600 x 378 frame: the text (its box less the .4em padding kept for swashes), each corner turned by the
           signature's real transform about its real origin, must lie on the card */
        const s = document.querySelector("#idcCard [data-bfid=sig]"), t = s && s.querySelector(".bfid-sigt");
        if (!s || !t) return "no signature";
        const draw = s.closest(".bfid-draw"); if (!draw) return "no card";
        let x0 = 0, y0 = 0; for (let e = s; e && e !== draw; e = e.offsetParent) { x0 += e.offsetLeft; y0 += e.offsetTop; if (e.offsetParent && !draw.contains(e.offsetParent)) return "offset parent outside the card"; }
        const pad = parseFloat(getComputedStyle(t).paddingLeft) || 0;
        const box = [t.offsetLeft + pad, t.offsetTop + pad, t.offsetLeft + t.offsetWidth - pad, t.offsetTop + t.offsetHeight - pad];
        const cs = getComputedStyle(s), m = new DOMMatrix(cs.transform === "none" ? undefined : cs.transform), o = cs.transformOrigin.split(" ").map(parseFloat);
        const pts = [[box[0], box[1]], [box[2], box[1]], [box[0], box[3]], [box[2], box[3]]].map(([x, y]) => { const q = m.transformPoint(new DOMPoint(x - o[0], y - o[1])); return [x0 + o[0] + q.x, y0 + o[1] + q.y]; });
        const W = draw.offsetWidth, Hh = draw.offsetHeight, bad = pts.filter(([x, y]) => x < -0.5 || y < -0.5 || x > W + 0.5 || y > Hh + 0.5);
        return bad.length ? "off the card " + JSON.stringify(pts.map(p => p.map(Math.round))) : "";
      });
      if (c) clipped.push("angle " + ang + " font " + i + ": " + c);
    }
    }
    check("B3b. at Size 115 and at both Angle ends (-8 and 6), every signature font sits on the card (" + fonts + " fonts)", fonts >= 24 && clipped.length === 0, J(clipped.slice(0, 6)));

    /* B5: the preview opens and closes every way */
    const prevOpen = async () => { await p.click("#idcScanPreview"); await sleep(400); return p.evaluate(() => { const o = document.querySelector("#bfidsPreview"); return !!o && !o.hidden && getComputedStyle(o).display !== "none"; }); };
    const prevShut = () => p.evaluate(() => { const o = document.querySelector("#bfidsPreview"); return !o || o.hidden || getComputedStyle(o).display === "none"; });
    const ways = {};
    if (await prevOpen()) { await p.click("#bfidsPreviewX"); await sleep(300); ways.x = await prevShut(); }
    if (await prevOpen()) { await p.keyboard.press("Escape"); await sleep(300); ways.esc = await prevShut(); }
    if (await prevOpen()) { await p.mouse.click(3, 3); await sleep(300); ways.outside = await prevShut(); }
    if (await prevOpen()) { await p.goBack().catch(() => null); await sleep(500); ways.back = await prevShut(); }
    check("B5d. \"See what they see\" opens, and closes by X, Escape, a tap outside and Back", ways.x && ways.esc && ways.outside && ways.back, J(ways));

    /* B6: the viewer */
    const v = await p.evaluate(async () => {
      const sl = ms => new Promise(r => setTimeout(r, ms)), out = {};
      document.querySelector("#idcFull").click(); await sl(500);
      const card = document.querySelector("#bfidVCard"); out.side = !!card && card.classList.contains("is-side");
      document.querySelector("#bfidVTurn").click(); await sl(300); out.upright = !card.classList.contains("is-side");
      const qr = document.querySelector("#bfidVQR"); out.qr0 = qr.textContent.trim(); qr.click(); await sl(400); out.qr1 = qr.textContent.trim();
      return out;
    });
    await p.keyboard.press("Escape"); await sleep(400);
    v.escClosed = await p.evaluate(() => !document.querySelector("#bfidVCard") || !document.querySelector("#bfidVCard").isConnected || !!document.querySelector("#bfidVCard").closest("[hidden]"));
    Object.assign(v, await p.evaluate(async () => {
      const sl = ms => new Promise(r => setTimeout(r, ms)), out = {};
      document.querySelector("#idcFull").click(); await sl(500);
      const x = [...document.querySelectorAll(".bfid-ov button,[id^=bfidV] button")].find(b => /close/i.test(b.getAttribute("aria-label") || b.textContent));
      if (x) x.click(); await sl(400);
      out.xClosed = !document.querySelector("#bfidVCard") || !document.querySelector("#bfidVCard").isConnected || !!document.querySelector("#bfidVCard").closest("[hidden]");
      return out;
    }));
    check("B6. the viewer opens sideways, turns Upright, shows the code, and closes by Escape and X", v.side && v.upright && /show my code/i.test(v.qr0) && /show the front/i.test(v.qr1) && v.escClosed && v.xClosed, J(v));

    /* B5: what a scanner sees: a website through "Opening <domain>", the contact swap sent */
    const s2 = await W.open(P.OTHER, "index.html");
    const seen = await s2.evaluate(async () => {
      await new Promise((ok, no) => { const s = document.createElement("script"); s.src = "/scripts/bf-id-scan.js"; s.onload = ok; s.onerror = no; document.head.appendChild(s); });
      const host = document.createElement("div"); document.body.appendChild(host);
      window.BFIdScan.render(host, { number: "BF-V584-C068", holder: { name: "Earth Rose" }, swap: true, open: { kind: "site", url: "https://example.com/", domain: "example.com" } }, {});
      const t = host.textContent; const stay = host.querySelector("#bfsStay"); if (stay) stay.click();
      return { opening: /Opening example\.com/.test(t), stay: !!stay, go: !!host.querySelector("#bfsGoNow"), href: location.href };
    });
    await sleep(1900);
    check("B5e. a website opens through \"Opening example.com\" with Go now and Stay; Stay keeps the visitor here", seen.opening && seen.go && seen.stay && s2.url() === seen.href, J([seen, s2.url()]));
    const swap = await s2.evaluate(async () => {
      const sl = ms => new Promise(r => setTimeout(r, ms)), host = document.createElement("div"); document.body.appendChild(host);
      window.BFIdScan.render(host, { number: "BF-V584-C068", holder: { name: "Earth Rose" }, swap: true, open: { kind: "profile", url: "/@rose" } }, {});
      host.querySelector("#bfsSwapOpen").click(); await sl(200);
      host.querySelector("#bfsName").value = "Lee Ceramics"; host.querySelector("#bfsContact").value = "lee@example.com";
      const f = host.querySelector("#bfsSwapForm"); f.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true })); await sl(800);
      return host.textContent;
    });
    const sent = (W.W.calls || []).filter(c => c.m === "POST" && /^\/api\/id\/swap\//.test(c.p));
    check("B5f. \"Send my contact\" sends the visitor's name and contact to the swap route, and says so", sent.length === 1 && sent[0].body && sent[0].body.name === "Lee Ceramics" && /lee@example\.com/.test(J(sent[0].body)), J([sent.map(c => c.body), swap.slice(0, 120)]));
    check("B7. the card says \"Astrology unknown\", never \"Sun sign unknown\"", /"Astrology unknown"/.test(FILES[IDJS]) && !/Sun sign unknown/.test(FILES[IDJS]));
    check("the pages raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the ID page ran", false, String(e && e.stack || e).slice(0, 400)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
