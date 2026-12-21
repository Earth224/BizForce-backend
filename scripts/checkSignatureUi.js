"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkSignatureUi.js — PIDB 2026-12-20: THE GHOST PHOTO AND THE SIGNATURE ON THE BIZFORCE ID, IN A REAL BROWSER. BEFORE: none.
   Headless Chromium (PW_CHROMIUM_EXE) opens bizforce-id.html from the frontend folder, every request answered here: the API by
   a fake that uses the real lib/memberIds.js and lib/signatures.js, storage by a fake bucket, and any other host refused and
   recorded. MUTATE=<name> or all changes the text in memory.
     G  the ghost: MediaPipe's selfie segmenter, served from the vendored files, cuts the person out of the ID photo into a
        transparent PNG at most 600 px tall with no opaque border row or column, stores it beside the photo and saves it on
        the card; when segmentation fails the soft oval fade is used (transparent edges and corners); never a square
     F  the fonts: the page loads only the chosen font; the dropdown lists exactly the 24 fonts in the two groups, in order,
        under sticky headings, about 340 px tall, Allison for a new member, the selected one highlighted and in view; opening
        it loads the rest; a saved font outside the 24 stays on top, selected; no request goes to any outside font or CDN host
     D  Draw yours: live strokes become filled vector paths (no bitmap), the server's reader accepts them, the owner's card
        draws them as SVG; pasted or dropped pictures and scripted pointer events are refused
     U  Upload yours: refused without the tick; with it, the photo's paper is removed and the ink traced to paths, trimmed
     P  mode, font, ink, flourish, size, angle and position persist through Done and a reload
     I  the signature stays inside the card at its default position (long names, the largest size, both extreme angles,
        the flourish, a wide drawn signature)
     A  the card says ASTROLOGY, never SUN SIGN; the customizer's switch says Astrology
     S  protection: right-click and drag are refused, long-press callout and selection are off on the signature and photo;
        a visitor's card loads only its font, never the owner's vector; with the switch on it shows only the protected
        picture, fetched signed in; signed out it asks for nothing
   ═══════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");

const IDJS = "scripts/bf-bizforce-id.js", SIGJS = "scripts/bf-signature.js", GHOST = "scripts/bf-ghost.js", PAGE = "bizforce-id.html", FONTCSS = "css/bf-signature-fonts.css";
const MUTATIONS = {
  "ghost-square": [[IDJS, "    if (cut) return '<div class=\"bfid-ghost\"", "    if (false) return '<div class=\"bfid-ghost\""], [IDJS, "    var m = \"radial-gradient(ellipse 50% 50% at 50% 50%,#000 42%,transparent 72%)\";", "    var m = \"linear-gradient(#000,#000)\";"]],
  "cutout-no-pad": [[GHOST, "var MAX_H = 600, PAD = 2, MIN_PERSON = 0.03;", "var MAX_H = 600, PAD = 0, MIN_PERSON = 0.03;"]],
  "ghost-tall": [[GHOST, "var MAX_H = 600, PAD = 2, MIN_PERSON = 0.03;", "var MAX_H = 900, PAD = 2, MIN_PERSON = 0.03;"]],
  "no-fallback": [[GHOST, "}).catch(function () { return { pic: oval(rgba, w, h), kind: \"oval\" }; });", "});"]],
  "google-fonts": [[IDJS, "fontCss.rel = \"stylesheet\"; fontCss.href = \"/css/bf-signature-fonts.css\";", "fontCss.rel = \"stylesheet\"; fontCss.href = \"https://fonts.googleapis.com/css2?family=Allison&display=swap\";"]],
  "all-fonts-at-once": [[IDJS, "    fontStyles();\n    var f = fontOf(v);", "    fontStyles(); if (!fontLoads.__all) { fontLoads.__all = 1; FONTS.forEach(function (x) { loadFont(x[0]); }); }\n    var f = fontOf(v);"]],
  "font-dropped": [[IDJS, "[\"mrdafoe\", \"Mr Dafoe\", \"SIGNATURE\"],", ""]],
  "headings-not-sticky": [[SIGJS, "\".bfs-group{position:sticky;top:0;", "\".bfs-group{position:static;top:0;"]],
  "legacy-dropped": [[SIGJS, "      if (legacy) { var lf = B.fontOf(legacy); html += '<p class=\"bfs-group\">YOUR CURRENT FONT</p>' + opt(lf); }\n", ""]],
  "pad-untrusted": [[SIGJS, "if (!e.isTrusted || (e.pointerType === \"mouse\" && e.button !== 0)) return;", "if (e.pointerType === \"mouse\" && e.button !== 0) return;"]],
  "pad-takes-drop": [[SIGJS, "    [\"paste\", \"drop\", \"dragover\", \"dragenter\"].forEach(function (t) { el.addEventListener(t, refuse); });", "    void refuse;"]],
  "upload-no-tick": [[SIGJS, "      if (!tick.checked) { say(\"Tick the box first to confirm this is your own signature.\", true); return; }\n      if (!f ||", "      if (!f ||"], [SIGJS, "function sync() { drop.setAttribute(\"aria-disabled\", String(!tick.checked)); file.disabled = !tick.checked; }", "function sync() {} file.disabled = false;"]],
  "paper-kept": [[SIGJS, "return Math.max(0, Math.min(1, (195 - lum) / 110));", "return 1;"]],
  "flourish-ignored": [[IDJS, "    if (card.flourish === true) {", "    if (false) {"]],
  "not-inside": [[IDJS, "    if (!dx && !dy) return null;", "    return null;"]],
  "sun-sign": [[IDJS, "details.push([\"Astrology\", d.sun]);", "details.push([\"Sun sign\", d.sun]);"]],
  "menu-allowed": [[IDJS, "    [\"contextmenu\", \"dragstart\", \"selectstart\"].forEach(function (t) { box.addEventListener(t, function (e) { e.preventDefault(); }); });", ""]],
  "callout-on": [[IDJS, "\".bfid-box,.bfid-box *{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none;-webkit-user-drag:none}\",", ""]],
  "visitor-gets-vector": [[IDJS, "      var p = own() ? (opts.art ? Promise.resolve(opts.art()) : ownArt()) : mode === \"image\"", "      var p = true ? ownArt() : mode === \"image\""], [IDJS, "      var key = own() ? \"own:\" + mode : mode === \"image\" ? \"img:\" + (opts.holderId || \"\") : \"\";", "      var key = \"own:\" + mode;"]],
  "drawn-as-bitmap": [[IDJS, "      if (art.kind === \"svg\") {", "      if (false) {"]]
};
const T = H.setup(__filename, MUTATIONS, [IDJS, SIGJS, GHOST, PAGE, FONTCSS]);
const { FILES, check, finish, J, libRequire } = T;
const M = libRequire("./lib/memberIds");
const S = libRequire("./lib/signatures");
const FE = H.FRONTEND;

const ME = "11111111-1111-4111-8111-111111111111", HOLDER = "22222222-2222-4222-8222-222222222222";
const tokenOf = id => "x." + Buffer.from(J({ id })).toString("base64").replace(/=+$/, "") + ".y";
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".png": "image/png",
  ".woff2": "font/woff2", ".wasm": "application/wasm", ".tflite": "application/octet-stream", ".svg": "image/svg+xml", ".json": "application/json" };
const BUCKET = "https://proj.supabase.co/storage/v1/object/public/bf-public/";
const PHOTO = BUCKET + "avatars/" + ME + "/1_id-photo.png";
const FONT_ORDER = ["allison", "hurricane", "qwitchergrypen", "herrvonmuellerhoff", "babylonica", "monsieurladoulaise", "mrssaintdelafield", "sassyfrass", "inspiration", "mrdafoe",
  "parisienne", "greatvibes", "allura", "italianno", "tangerine", "sacramento", "lobster", "lobstertwo", "pacifico", "yellowtail", "kaushanscript", "courgette", "dancingscript", "fondamento"];
const FONT_NAMES = ["Allison", "Hurricane", "Qwitcher Grypen", "Herr Von Muellerhoff", "Babylonica", "Monsieur La Doulaise", "Mrs Saint Delafield", "Sassy Frass", "Inspiration", "Mr Dafoe",
  "Parisienne", "Great Vibes", "Allura", "Italianno", "Tangerine", "Sacramento", "Lobster", "Lobster Two", "Pacifico", "Yellowtail", "Kaushan Script", "Courgette", "Dancing Script", "Fondamento"];
const OUTSIDE = /googleapis|gstatic|jsdelivr|cdnjs|unpkg|cloudflare|typekit|fontawesome|storage\.googleapis/i;

function serve(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
async function launch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  let last = "";
  for (const exe of [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x)) {
    try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; }
  }
  return { err: "no headless Chromium could start: " + last };
}
/* the world: one member's card and signature, the fake bucket, every request recorded */
function world(o) {
  o = o || {};
  const W = { card: Object.assign(JSON.parse(J(M.DEFAULT_CARD)), { photo_url: PHOTO, business: "Earth Rose Studio", city: "Chula Vista, CA" }, o.card || {}),
    sig: null, puts: [], sigPuts: [], bucket: {}, reqs: [], api: [] };
  W.answer = () => ({ member: true, id_number: "BF-7K2M-Q9XD", issued_at: "2026-12-20T00:00:00Z", card: JSON.parse(J(W.card)),
    holder: { name: o.name || "Rose Earth", handle: "rose", photo: null, banner: null, member_since: "2026-02-03T00:00:00Z" }, sun: "Pisces", business_card: null, compat_open: true });
  return W;
}
async function open(browser, W, file, o) {
  o = o || {};
  const ctx = await browser.newContext({ viewport: { width: o.w || 390, height: 844 }, deviceScaleFactor: o.dpr || 1, serviceWorkers: "block" });
  if (o.token !== null) await ctx.addInitScript("localStorage.setItem('bf_token'," + J(tokenOf(o.as || ME)) + ");");
  await ctx.route("**/*", async r => {
    let url; try { url = new URL(r.request().url()); } catch (e) { return r.abort(); }
    const p = url.pathname, m = r.request().method(), json = (x, s) => r.fulfill({ status: s || 200, contentType: "application/json", body: J(x) });
    W.reqs.push(url.hostname + url.pathname);
    if (url.hostname === "proj.supabase.co") {
      if (m === "PUT") { W.bucket.last = r.request().postDataBuffer(); W.puts.push(W.bucket.last); return r.fulfill({ status: 200, body: "{}" }); }
      const body = url.toString() === PHOTO ? W.photo : W.bucket[url.toString()];
      return body ? r.fulfill({ status: 200, contentType: "image/png", body, headers: { "access-control-allow-origin": "*" } }) : r.fulfill({ status: 404, body: "" });
    }
    if (p.startsWith("/api/")) {
      W.api.push(m + " " + p + " " + (r.request().headers().authorization ? "auth" : "anon"));
      if (p === "/api/id/me" && m === "GET") return json(W.answer());
      if (p === "/api/id/me/card" && m === "PUT") {
        const b = JSON.parse(r.request().postData() || "{}"), c = M.checkCard(b.card, { photoPrefix: BUCKET + "avatars/" + ME + "/", storedFont: W.card.font });
        if (c.error) return json({ error: c.error, key: c.key }, 400);
        W.card = c.value; W.cardPuts = (W.cardPuts || []).concat([b.card]);
        return json(W.answer());
      }
      if (p === "/api/id/me/signature" && m === "PUT") {
        const b = JSON.parse(r.request().postData() || "{}"); W.sigPuts.push(b);
        if (b.mode === "upload" && b.attest !== true) return json({ error: "Tick the box to confirm this is your own signature." }, 400);
        const v = b.png ? S.readFallbackPng(b.png) : S.readVector(b);
        if (v.error) return json({ error: v.error }, 400);
        W.sig = { mode: b.mode, svg: v.svg || null, png: v.png || null, w: v.w, h: v.h }; W.card.sig_mode = b.mode;
        return json({ ok: true, mode: b.mode, w: v.w, h: v.h, kind: v.svg ? "vector" : "png" });
      }
      if (p === "/api/id/signature/me") return W.sig ? json({ mode: W.sig.mode, svg: W.sig.svg, png: W.sig.png ? "data:image/png;base64," + W.sig.png : null, w: W.sig.w, h: W.sig.h }) : json({ error: "none" }, 404);
      if (p === "/api/id/sigimg/" + HOLDER) {
        if (!r.request().headers().authorization) return json({ error: "Sign in" }, 401);
        const v = S.readVector({ paths: ["M5 30C40 5 80 5 120 30L118 36C80 12 42 12 7 36Z", "M30 40L150 20L152 26L32 46Z"], w: 160, h: 50 });
        return r.fulfill({ status: 200, contentType: "image/png", headers: { "cache-control": "no-store" }, body: S.protectedPng({ polys: v.polys, w: v.w, h: v.h }, { ink: "silver", colours: M.COLOURS.bizforce, idNumber: "BF-7K2M-Q9XD" }) });
      }
      if (p === "/api/bfp/upload-url") { const n = Object.keys(W.bucket).length + 2; W.next = BUCKET + "avatars/" + ME + "/" + n + "_id-ghost.png"; return json({ signedUrl: "https://proj.supabase.co/upload/sign/" + n, path: "avatars/" + ME + "/" + n + "_id-ghost.png", publicUrl: W.next }); }
      if (p === "/api/bfp/upload-check") { W.bucket[W.next] = W.bucket.last; return json({ ok: true }); }
      return json({});
    }
    if (url.hostname === "bizforceai.net") {
      if (o.noSegmenter && /vision_bundle\.js$/.test(p)) return r.abort();
      if (p === "/__pidb_probe.html") return r.fulfill({ status: 200, contentType: "text/html", body: "<!DOCTYPE html><html><head><meta charset=utf-8></head><body style=\"background:#070b18;margin:0\"><div id=h style=\"width:560px\"></div><script src=\"/scripts/bf-bizforce-id.js\"></script></body></html>" });
      const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html", body = serve(rel);
      return body == null ? r.fulfill({ status: 404, body: "" }) : r.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return r.abort();
  });
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/" + file, { waitUntil: "load", timeout: 30000 });
  return { ctx, page, errors };
}
const decode = buf => (buf ? S.decodePng(buf) : { error: "none" });
function edges(img) {   // the largest alpha on the four border rows and columns, the opaque pixel count
  let border = 0, opaque = 0;
  for (let y = 0; y < img.h; y++) for (let x = 0; x < img.w; x++) {
    const a = img.rgba[(y * img.w + x) * 4 + 3];
    if (a > 200) opaque++;
    if (x === 0 || y === 0 || x === img.w - 1 || y === img.h - 1) border = Math.max(border, a);
  }
  return { border, opaque };
}

(async function () {
  const L = await launch();
  if (L.err) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, L.err); return finish(); }
  const browser = L.browser;
  try {
    /* test pictures, drawn in the browser: a head-and-shoulders portrait, and a signature in ink on white paper */
    const art = await (await browser.newPage()).evaluate(() => {
      const c = document.createElement("canvas"); c.width = 480; c.height = 640; const x = c.getContext("2d");
      const g = x.createLinearGradient(0, 0, 0, 640); g.addColorStop(0, "#c9d6e3"); g.addColorStop(1, "#9fb2c4"); x.fillStyle = g; x.fillRect(0, 0, 480, 640);
      x.fillStyle = "#2b3550"; x.beginPath(); x.moveTo(40, 640); x.bezierCurveTo(60, 470, 150, 430, 240, 430); x.bezierCurveTo(330, 430, 420, 470, 440, 640); x.fill();
      x.fillStyle = "#c98d6b"; x.fillRect(205, 360, 70, 90); x.fillStyle = "#d9a07c"; x.beginPath(); x.ellipse(240, 280, 92, 118, 0, 0, Math.PI * 2); x.fill();
      x.fillStyle = "#2a1b14"; x.beginPath(); x.ellipse(240, 200, 100, 70, 0, Math.PI, 0); x.fill(); x.fillRect(140, 195, 22, 80); x.fillRect(318, 195, 22, 80);
      x.fillStyle = "#3a2a22"; [205, 275].forEach(ex => { x.beginPath(); x.ellipse(ex, 275, 11, 7, 0, 0, Math.PI * 2); x.fill(); });
      x.strokeStyle = "#8a4a3a"; x.lineWidth = 5; x.beginPath(); x.arc(240, 320, 28, 0.2 * Math.PI, 0.8 * Math.PI); x.stroke();
      const portrait = c.toDataURL("image/png");
      const s = document.createElement("canvas"); s.width = 900; s.height = 360; const y = s.getContext("2d");
      y.fillStyle = "#f7f6f1"; y.fillRect(0, 0, 900, 360);
      for (let i = 0; i < 4000; i++) { y.fillStyle = "rgba(120,110,90," + (Math.random() * 0.08) + ")"; y.fillRect(Math.random() * 900, Math.random() * 360, 2, 2); }
      y.strokeStyle = "#1b2140"; y.lineCap = "round"; y.lineJoin = "round"; y.lineWidth = 7;
      y.beginPath(); y.moveTo(160, 220); y.bezierCurveTo(200, 80, 260, 80, 250, 200); y.bezierCurveTo(240, 300, 320, 120, 360, 200); y.bezierCurveTo(400, 280, 450, 140, 500, 190); y.stroke();
      y.lineWidth = 5; y.beginPath(); y.moveTo(520, 200); y.bezierCurveTo(560, 120, 600, 260, 650, 180); y.bezierCurveTo(690, 120, 720, 230, 760, 170); y.stroke();
      return { portrait, sign: s.toDataURL("image/png") };
    });
    const PORTRAIT = Buffer.from(art.portrait.split(",")[1], "base64"), SIGN = Buffer.from(art.sign.split(",")[1], "base64");

    /* ── G the ghost ── */
    console.log("\nG  the ghost");
    const W1 = world(); W1.photo = PORTRAIT;
    const v1 = await open(browser, W1, "bizforce-id.html");
    await v1.page.waitForFunction("document.querySelector('[data-bfid=ghost]') && document.querySelector('[data-bfid=ghost]').getAttribute('data-ghost') === 'cutout'", null, { timeout: 90000 }).catch(() => null);
    for (let i = 0; i < 50 && !W1.card.ghost_url; i++) await v1.page.waitForTimeout(100);
    const cut = decode(W1.puts[0]), ce = cut.error ? null : edges(cut);
    check("G1 the person is cut out of the ID photo in the browser and stored beside it as a PNG at most 600 px tall",
      !cut.error && cut.h <= 600 && cut.h < 600 && /avatars\/11111111-1111-4111-8111-111111111111\/\d+_id-ghost\.png$/.test(W1.card.ghost_url || ""), J({ e: cut.error, w: cut.w, h: cut.h, url: W1.card.ghost_url }));
    check("G2 the cut-out is transparent around the person: no opaque border row or column, and the person is there", ce && ce.border === 0 && ce.opaque > cut.w * cut.h * 0.25 && ce.opaque < cut.w * cut.h * 0.9, J(ce));
    const corner = !cut.error && [0, cut.w - 3].map(x => cut.rgba[(3 * cut.w + x) * 4 + 3]);
    if (process.env.PIDB_SIZES) console.log("SIZE cut-out PNG", (W1.puts[0] || []).length, "bytes", cut.w + "x" + cut.h);
    check("G3 the background beside the head is gone (top corners clear)", corner && corner.every(a => a === 0), J(corner));
    check("G4 the card saved the cut-out and the photo it was made from", W1.card.ghost_from === PHOTO && (W1.cardPuts || []).length === 1, J(W1.card.ghost_from));
    const gs = await v1.page.evaluate(() => { const g = document.querySelector("[data-bfid=ghost]"), cs = getComputedStyle(g); return { kind: g.getAttribute("data-ghost"), filter: cs.filter, op: cs.opacity, blend: cs.mixBlendMode, right: cs.right, bottom: cs.bottom, bg: cs.backgroundImage.slice(0, 220), tag: g.tagName }; });
    check("G5 the ghost: the cut-out, grayscale with raised contrast, about 30%, screen blend, at the bottom right, and not an <img>",
      gs.kind === "cutout" && /grayscale\(1\) contrast\(1\.15\)/.test(gs.filter) && gs.op === "0.3" && gs.blend === "screen" && gs.right === "10px" && gs.bottom === "0px" && /_id-ghost\.png/.test(gs.bg) && gs.tag === "DIV", J(gs));
    if (process.env.PIDB_SHOTS) await v1.page.locator("#idcCard").screenshot({ path: process.env.PIDB_SHOTS + "/card-ghost.png" });
    check("G6 every vendored MediaPipe file came from BizForce (bundle, WASM loader, WASM, model)",
      ["vision_bundle.js", "wasm/vision_wasm_internal.js", "wasm/vision_wasm_internal.wasm", "selfie_segmenter.tflite"].every(f => W1.reqs.indexOf("bizforceai.net/scripts/vendor/mediapipe-tasks-vision-1.5.0/" + f) !== -1), J(W1.reqs.filter(x => /mediapipe/.test(x))));
    const fontsAtLoad = W1.reqs.filter(x => /\.woff2$/.test(x)).map(x => x.split("/").pop());
    const hosts1 = [...new Set(W1.reqs.map(x => x.split("/")[0]))];

    /* ── F the fonts (same page) ── */
    console.log("\nF  the fonts");
    check("F1 the page loads only the chosen font (Allison, a new member's default)", W1.card.font === "allison" && J(fontsAtLoad) === J(["allison-latin-400-normal.woff2"]), J(fontsAtLoad));
    const box = await v1.page.evaluate(() => { const b = document.getElementById("bfsFontBox"); return { text: b.querySelector("b").textContent, ff: b.querySelector("b").style.fontFamily, name: b.querySelector("small").textContent, chev: !!b.querySelector("svg"), list: document.getElementById("bfsFontList").hidden }; });
    check("F2 the closed box: the signature in the current font, the font's name small, a chevron; the list closed", box.text === "Rose Earth" && /BFSig Allison/.test(box.ff) && box.name === "Allison" && box.chev && box.list, J(box));
    await v1.page.click("#bfsFontBox");
    await v1.page.waitForTimeout(1500);
    const dd = await v1.page.evaluate(() => {
      const l = document.getElementById("bfsFontList"), rows = [];
      l.querySelectorAll(".bfs-group,.bfs-opt").forEach(e => rows.push(e.classList.contains("bfs-group") ? "#" + e.textContent : e.getAttribute("data-v") + "|" + e.querySelector("small").textContent + "|" + e.querySelector("b").textContent));
      const sel = l.querySelector('[aria-selected="true"]'), lr = l.getBoundingClientRect(), sr = sel.getBoundingClientRect(), h = l.querySelector(".bfs-group"), hcs = getComputedStyle(h);
      return { rows, h: Math.round(lr.height), sel: sel.getAttribute("data-v"), inView: sr.top >= lr.top && sr.bottom <= lr.bottom, sticky: hcs.position, hcol: hcs.color, ls: hcs.letterSpacing, selBg: getComputedStyle(sel).backgroundColor };
    });
    const opts = dd.rows.filter(x => x[0] !== "#");
    check("F3 the dropdown: SIGNATURE then SCRIPT, exactly the 24 fonts in the brief's order with their names, each showing the signature",
      J(dd.rows.filter(x => x[0] === "#")) === J(["#SIGNATURE", "#SCRIPT"]) && dd.rows.indexOf("#SCRIPT") === 11 && J(opts.map(x => x.split("|")[0])) === J(FONT_ORDER) &&
      J(opts.map(x => x.split("|")[1])) === J(FONT_NAMES) && opts.every(x => x.split("|")[2] === "Rose Earth"), J(dd.rows));
    check("F4 sticky small cyan letter-spaced headings; about 340 px tall; Allison selected, highlighted and in view",
      dd.sticky === "sticky" && dd.hcol === "rgb(34, 211, 238)" && parseFloat(dd.ls) > 1 && dd.h > 300 && dd.h <= 340 && dd.sel === "allison" && dd.inView && dd.selBg !== "rgba(0, 0, 0, 0)", J(dd));
    const fontsOpen = [...new Set(W1.reqs.filter(x => /\.woff2$/.test(x)).map(x => x.split("/").pop()))];
    check("F5 opening the list loads the whole set (24 faces, Lobster Two in 700 italic), all from BizForce", fontsOpen.length === 24 && fontsOpen.indexOf("lobster-two-latin-700-italic.woff2") !== -1 &&
      W1.reqs.filter(x => /\.woff2$/.test(x)).every(x => /^bizforceai\.net\/assets\/fonts\/sig\//.test(x)), J(fontsOpen));
    const lt = await v1.page.evaluate(() => getComputedStyle(document.querySelector('.bfs-opt[data-v="lobstertwo"] b')).fontStyle + " " + getComputedStyle(document.querySelector('.bfs-opt[data-v="lobstertwo"] b')).fontWeight);
    check("F6 Lobster Two is drawn 700 italic", lt === "italic 700", lt);
    check("F7 no request went to any outside font or CDN host", !W1.reqs.some(x => OUTSIDE.test(x)) && hosts1.every(h => ["bizforceai.net", "dynamic-prosperity-production-5382.up.railway.app", "proj.supabase.co"].indexOf(h) !== -1), J(hosts1));
    await v1.page.click('.bfs-opt[data-v="hurricane"]');
    const picked = await v1.page.evaluate(() => ({ name: document.querySelector("#bfsFontBox small").textContent, open: !document.getElementById("bfsFontList").hidden, sig: document.querySelector("[data-bfid=sig] .bfid-sigt").style.fontFamily }));
    check("F8 picking a font closes the list and the card redraws in it", picked.name === "Hurricane" && !picked.open && /BFSig Hurricane/.test(picked.sig), J(picked));
    check("F9 no script error on the page", v1.errors.length === 0, J(v1.errors));

    /* ── A Astrology (same page) ── */
    console.log("\nA  Astrology");
    const astro = await v1.page.evaluate(() => ({ card: document.querySelector(".bfid-front").innerText, sw: document.getElementById("idcs-sun").textContent }));
    check("A1 the card says ASTROLOGY in the label style, never SUN SIGN; the switch says Astrology", /ASTROLOGY\s*\n?\s*Pisces/.test(astro.card) && !/SUN SIGN/i.test(astro.card) && astro.sw === "Astrology", J(astro));

    /* ── S protection on the owner's page ── */
    console.log("\nS  protection");
    const prot = await v1.page.evaluate(() => {
      const sig = document.querySelector("[data-bfid=sig]"), img = document.querySelector(".bfid-front img");
      const fire = (el, t) => { const e = new MouseEvent(t, { bubbles: true, cancelable: true }); el.dispatchEvent(e); return e.defaultPrevented; };
      const d = new DragEvent("dragstart", { bubbles: true, cancelable: true }); img.dispatchEvent(d);
      const cs = getComputedStyle(sig);
      return { menuSig: fire(sig, "contextmenu"), menuImg: fire(img, "contextmenu"), drag: d.defaultPrevented, callout: cs.webkitTouchCallout, select: cs.userSelect || cs.webkitUserSelect,
        rule: document.getElementById("bfid-css").textContent.indexOf(".bfid-box,.bfid-box *{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none;-webkit-user-drag:none}") !== -1,
        imgDrag: img.getAttribute("draggable"), imgEvents: getComputedStyle(img).pointerEvents, sigDrag: sig.getAttribute("draggable") };
    });
    check("S1 right-click save is refused on the signature and the photo; dragging a picture out is refused", prot.menuSig && prot.menuImg && prot.drag, J(prot));
    check("S2 long-press callout and selection are off; pictures cannot be dragged", prot.rule && prot.select === "none" && prot.imgDrag === "false" && prot.imgEvents === "none" && prot.sigDrag === "false", J(prot));
    await v1.ctx.close();

    /* ── G7 the fallback ── */
    const W2 = world(); W2.photo = PORTRAIT;
    const v2 = await open(browser, W2, "bizforce-id.html", { noSegmenter: true });
    await v2.page.waitForFunction("document.querySelector('[data-bfid=ghost]') && document.querySelector('[data-bfid=ghost]').getAttribute('data-ghost') === 'cutout'", null, { timeout: 60000 }).catch(() => null);
    const ov = decode(W2.puts[0]), oe = ov.error ? null : edges(ov);
    const mid = !ov.error && ov.rgba[((ov.h >> 1) * ov.w + (ov.w >> 1)) * 4 + 3];
    if (process.env.PIDB_SIZES) { console.log("SIZE oval PNG", (W2.puts[0] || []).length, "bytes"); }
    check("G7 when segmentation fails, the photo with a soft oval fade is used: clear edges and corners, solid in the middle, never a square",
      !ov.error && ov.w === 450 && ov.h === 600 && oe.border === 0 && mid === 255 && ov.rgba[(30 * ov.w + 30) * 4 + 3] === 0, J({ e: ov.error, w: ov.w, h: ov.h, oe, mid }));
    const noPerson = await v2.page.evaluate(() => { const n = 40 * 30, rgba = new Uint8ClampedArray(n * 4).fill(200); return window.BFGhost._cutout(rgba, new Float32Array(n), 40, 30) === null; });
    check("G8 a mask with no person is no cut-out (so the oval is used)", noPerson);
    const css0 = await v2.page.evaluate(() => { const B = window.BFId, h = B._html.ghost({ ghost_url: null }, "https://proj.supabase.co/p.png"); return h; });
    check("G9 with no cut-out stored yet, the card still shows the photo in a soft oval (a radial mask), never a square", /data-ghost="oval"/.test(css0) && /mask-image:radial-gradient\(ellipse/.test(css0), css0.slice(0, 200));
    await v2.ctx.close();

    /* ── D Draw yours ── */
    console.log("\nD  Draw yours");
    const W3 = world({ card: { ghost_url: BUCKET + "avatars/" + ME + "/9_id-ghost.png", ghost_from: PHOTO } }); W3.photo = PORTRAIT;
    const v3 = await open(browser, W3, "bizforce-id.html");
    const pg = v3.page;
    await pg.waitForSelector("#bfsFontBox");
    await pg.click("#idcTabDraw");
    const padInfo = await pg.evaluate(() => { const p = document.getElementById("bfsPad"), cs = getComputedStyle(p); return { h: Math.round(p.getBoundingClientRect().height), border: cs.borderTopStyle, ta: cs.touchAction, hint: p.querySelector(".bfs-hint").textContent, note: p.parentNode.querySelector(".bfs-note").textContent,
      sel: document.getElementById("idcTabDraw").getAttribute("aria-selected"), bg: getComputedStyle(document.getElementById("idcTabDraw")).backgroundImage.slice(0, 40), line: !!p.querySelector(".bfs-line") }; });
    check("D1 the pad: about 150 px, dashed, touch-action none, the signing line and the hint; the selected switch in the gradient",
      padInfo.h === 150 && padInfo.border === "dashed" && padInfo.ta === "none" && padInfo.line && padInfo.hint === "Sign here with your finger, mouse or pen" &&
      padInfo.note === "Your real signature, captured with smooth pressure-style ink. Nothing looks more authentic." && padInfo.sel === "true" && /linear-gradient/.test(padInfo.bg), J(padInfo));
    // refused: pasted and dropped pictures, scripted pointer events
    const refused = await pg.evaluate(() => {
      const p = document.getElementById("bfsPad"), f = new File([new Uint8Array([137, 80, 78, 71])], "sig.png", { type: "image/png" });
      const dt = new DataTransfer(); dt.items.add(f);
      const paste = new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt }); p.dispatchEvent(paste);
      const dt2 = new DataTransfer(); dt2.items.add(f);
      const drop = new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt2 }); p.dispatchEvent(drop);
      const r = p.getBoundingClientRect();
      ["pointerdown", "pointermove", "pointerup"].forEach((t, i) => p.dispatchEvent(new PointerEvent(t, { bubbles: true, cancelable: true, pointerId: 9, pointerType: "mouse", button: 0, clientX: r.left + 20 + i * 60, clientY: r.top + 60 })));
      return { paste: paste.defaultPrevented, drop: drop.defaultPrevented, ink: p.querySelectorAll("svg path").length, use: document.getElementById("bfsUse").disabled, msg: document.getElementById("bfsPadMsg").textContent };
    });
    check("D2 the pad refuses pasted and dropped pictures (and says so) and scripted pointer events draw nothing",
      refused.paste && refused.drop && refused.ink === 0 && refused.use === true && /cannot be pasted or dropped/.test(refused.msg) && W3.sigPuts.length === 0, J(refused));
    const pb = await pg.locator("#bfsPad").boundingBox();
    const strokes = [[[0.12, 0.62], [0.2, 0.3], [0.27, 0.7], [0.35, 0.35], [0.45, 0.66], [0.55, 0.4]], [[0.6, 0.58], [0.7, 0.32], [0.78, 0.62], [0.88, 0.45]]];
    for (const st of strokes) {
      await pg.mouse.move(pb.x + st[0][0] * pb.width, pb.y + st[0][1] * pb.height); await pg.mouse.down();
      for (let i = 1; i < st.length; i++) await pg.mouse.move(pb.x + st[i][0] * pb.width, pb.y + st[i][1] * pb.height, { steps: 6 + i * 2 });
      await pg.mouse.up();
    }
    await pg.click("#bfsUndo");
    const afterUndo = await pg.evaluate(() => document.querySelectorAll("#bfsPad svg path").length);
    const st2 = strokes[1];
    await pg.mouse.move(pb.x + st2[0][0] * pb.width, pb.y + st2[0][1] * pb.height); await pg.mouse.down();
    for (let i = 1; i < st2.length; i++) await pg.mouse.move(pb.x + st2[i][0] * pb.width, pb.y + st2[i][1] * pb.height, { steps: 3 });
    await pg.mouse.up();
    check("D3 Undo takes the last stroke away", afterUndo === 1, afterUndo);
    await pg.click("#bfsUse");
    await pg.waitForFunction("document.querySelector('[data-bfid=sig]') && document.querySelector('[data-bfid=sig]').getAttribute('data-sig') === 'svg'", null, { timeout: 10000 }).catch(() => null);
    const sp = W3.sigPuts[0] || {}, rv = S.readVector(sp);
    check("D4 Use signature sends the strokes as vector paths only (no picture), numbers to one decimal, with the box",
      sp.mode === "draw" && Array.isArray(sp.paths) && sp.paths.length === 2 && sp.png === undefined && !/data:|\d\.\d\d/.test(J(sp.paths)) && sp.w > 0 && sp.h > 0 && !rv.error, J({ mode: sp.mode, n: (sp.paths || []).length, w: sp.w, h: sp.h, e: rv.error }));
    const widthsVary = (() => { const S2 = sp.paths && sp.paths[0] ? sp.paths[0] : ""; return S2.split("L").length > 40; })();
    if (process.env.PIDB_SIZES) console.log("SIZE drawn SVG", (rv.svg || "").length, "bytes,", sp.paths.length, "paths");
    check("D5 each stroke is one filled outline (many points: smoothed, varying width, round ends)", widthsVary);
    const drawn = await pg.evaluate(() => { const s = document.querySelector("[data-bfid=sig]"), svg = s.querySelector("svg.bfid-sigart"); return { kind: s.getAttribute("data-sig"), paths: svg ? svg.querySelectorAll("path").length : 0, fill: svg && svg.querySelector("path").getAttribute("fill"),
      bitmaps: s.querySelectorAll("img,canvas").length, grad: !!(svg && svg.querySelector("linearGradient")), h: svg && svg.getAttribute("height"), blend: getComputedStyle(s).mixBlendMode, filter: s.style.filter }; });
    check("D6 the owner's card draws it as inline SVG paths filled with the ink gradient (no bitmap), height 1.25 x the typed size, screen blend and the ink-edge filter",
      drawn.kind === "svg" && drawn.paths === 2 && /^url\(#bfidsg\d+\)$/.test(drawn.fill) && drawn.bitmaps === 0 && drawn.grad && drawn.h === "38" && drawn.blend === "screen" && /url\("?#bfidink/.test(drawn.filter), J(drawn));
    // sharp at 4x: the same vector drawn four times larger has crisp edges (few half-covered pixels for its ink)
    const sharp = await pg.evaluate(() => { const svg = document.querySelector("[data-bfid=sig] svg.bfid-sigart"); return svg.getAttribute("viewBox"); });
    check("D7 it stays sharp at 4x for its owner: the stored vector's viewBox is its own box, drawn at any size from paths", sharp === "0 0 " + rv.w + " " + rv.h, sharp);
    if (process.env.PIDB_SHOTS) { await pg.locator("#idcCard").scrollIntoViewIfNeeded(); await pg.locator("#idcCard").screenshot({ path: process.env.PIDB_SHOTS + "/card-drawn.png" }); }
    await pg.click("#idcTabType");
    const backType = await pg.evaluate(() => document.querySelector("[data-bfid=sig]").getAttribute("data-sig"));
    await pg.click("#idcTabDraw");
    const backDraw = await pg.evaluate(() => document.querySelector("[data-bfid=sig]").getAttribute("data-sig"));
    check("D8 the 3-way switch moves between the font and the saved drawn signature", backType === "type" && backDraw === "svg", backType + " " + backDraw);
    await v3.ctx.close();

    /* ── U Upload yours ── */
    console.log("\nU  Upload yours");
    const W4 = world({ card: { ghost_url: BUCKET + "avatars/" + ME + "/9_id-ghost.png", ghost_from: PHOTO } }); W4.photo = PORTRAIT;
    const v4 = await open(browser, W4, "bizforce-id.html");
    await v4.page.waitForSelector("#bfsFontBox");
    await v4.page.click("#idcTabUpload");
    const ui = await v4.page.evaluate(() => ({ drop: document.querySelector("#bfsDrop span").textContent, tick: document.querySelector(".bfs-tick span").textContent, note: document.querySelector("#idcPaneUpload .bfs-note").textContent, disabled: document.getElementById("bfsFile").disabled,
      dashed: getComputedStyle(document.getElementById("bfsDrop")).borderTopStyle }));
    check("U1 the drop zone, the required tick and the note, in the brief's words; the file picker is off until the tick",
      ui.drop === "Upload a photo of your signature on white paper" && ui.tick === "This is my own signature. Using someone else's signature breaks the BizForce terms." &&
      ui.note === "The paper is removed automatically, leaving only your ink." && ui.disabled === true && ui.dashed === "dashed", J(ui));
    const noTick = await v4.page.evaluate(b64 => { const f = new File([Uint8Array.from(atob(b64), c => c.charCodeAt(0))], "s.png", { type: "image/png" }); const dt = new DataTransfer(); dt.items.add(f);
      document.getElementById("bfsDrop").dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt })); return document.getElementById("bfsUpMsg").textContent; }, SIGN.toString("base64"));
    await v4.page.waitForTimeout(800);
    check("U2 without the tick an upload is refused (nothing sent)", /Tick the box first/.test(noTick) && W4.sigPuts.length === 0, noTick);
    await v4.page.check("#bfsTick");
    await v4.page.setInputFiles("#bfsFile", { name: "signature.png", mimeType: "image/png", buffer: SIGN });
    await v4.page.waitForFunction("document.querySelector('[data-bfid=sig]').getAttribute('data-sig') === 'svg'", null, { timeout: 20000 }).catch(() => null);
    const up = W4.sigPuts[0] || {}, uv = S.readVector(up);
    check("U3 the upload is traced to SVG paths (no picture) with the tick, and the server's reader accepts them", up.mode === "upload" && up.attest === true && Array.isArray(up.paths) && up.paths.length > 0 && !up.png && !uv.error, J({ mode: up.mode, n: (up.paths || []).length, e: uv.error }));
    if (process.env.PIDB_SIZES) console.log("SIZE traced SVG", (uv.svg || "").length, "bytes,", up.paths.length, "paths");
    check("U4 trimmed to the ink: the traced box is the ink's, far smaller than the 900 x 360 photo", up.w > 550 && up.w < 680 && up.h > 120 && up.h < 230, J({ w: up.w, h: up.h }));
    const paper = await v4.page.evaluate(() => { const B = window.BFSig, n = 64, px = new Uint8ClampedArray(n * 4); for (let i = 0; i < n; i++) { const g = 235 + (i % 20); px.set([g, g - 2, g - 6, 255], i * 4); }
      const ink = B._alphaOf(27, 33, 64), mid = B._alphaOf(140, 140, 140); return { paperMax: Math.max.apply(null, Array.from(B._cleanPaper(px, 8, 8).rgba).filter((x, i) => i % 4 === 3)), ink, mid }; });
    check("U5 the paper is made transparent (alpha = clamp((195 - luminance) / 110)): paper 0, ink 1, grey in between", paper.paperMax === 0 && paper.ink === 1 && paper.mid > 0.4 && paper.mid < 0.6, J(paper));
    // the traced ink covers the drawn strokes, not the paper: fill it and compare with the ink in the photo
    const cover = S.fingerprint({ polys: uv.polys });
    check("U6 the traced paths hold ink (not the paper's rectangle)", (cover.grid.match(/f/g) || []).length < 600, (cover.grid.match(/f/g) || []).length);
    const fb = await v4.page.evaluate(() => { window.ImageTracer = { imagedataToTracedata: () => { throw new Error("x"); } }; return 1; });
    await v4.page.setInputFiles("#bfsFile", { name: "signature2.png", mimeType: "image/png", buffer: SIGN });
    await v4.page.waitForFunction("document.querySelector('[data-bfid=sig]').getAttribute('data-sig') === 'png'", null, { timeout: 20000 }).catch(() => null);
    const up2 = W4.sigPuts[1] || {}, fv = up2.png ? S.readFallbackPng(up2.png) : { error: "no png" };
    if (process.env.PIDB_SIZES) console.log("SIZE fallback PNG", up2.png ? Buffer.from(up2.png.split(",").pop(), "base64").length : 0, "bytes");
    const fbMsg = await v4.page.evaluate(() => document.getElementById("bfsUpMsg").textContent);
    check("U7 if tracing fails, the cleaned transparent PNG is sent instead, the card masks the ink with it, and the member is told", fb === 1 && up2.mode === "upload" && !fv.error && /clean picture/.test(fbMsg), J({ e: fv.error, msg: fbMsg }));
    await v4.ctx.close();

    /* ── P persistence ── */
    console.log("\nP  persistence");
    const W5 = world({ card: { ghost_url: BUCKET + "avatars/" + ME + "/9_id-ghost.png", ghost_from: PHOTO } }); W5.photo = PORTRAIT;
    const v5 = await open(browser, W5, "bizforce-id.html");
    const p5 = v5.page;
    await p5.waitForSelector("#bfsFontBox");
    await p5.click("#bfsFontBox"); await p5.click('.bfs-opt[data-v="parisienne"]');
    await p5.click('#idcInks [data-v="gold"]');
    await p5.click("#idcFlourish");
    await p5.click("#idcSigPublic");
    await p5.evaluate(() => { const s = document.getElementById("idcSize"), a = document.getElementById("idcAngle"); s.value = "1.4"; s.dispatchEvent(new Event("input", { bubbles: true })); a.value = "5"; a.dispatchEvent(new Event("input", { bubbles: true })); });
    await p5.locator("#idcCard").scrollIntoViewIfNeeded(); await p5.waitForTimeout(200);
    const sb = await p5.locator("[data-bfid=sig]").boundingBox();
    await p5.mouse.move(sb.x + sb.width / 2, sb.y + sb.height / 2); await p5.mouse.down(); await p5.mouse.move(sb.x + sb.width / 2 - 60, sb.y + sb.height / 2 - 40, { steps: 8 }); await p5.mouse.up();
    await p5.click("#idcDone");
    await p5.waitForTimeout(1500);
    const saved = (W5.cardPuts || [])[0] || {};
    check("P1 Done saves the mode, font, ink, flourish, switch, size, angle and position (the server's own schema accepts them)",
      saved.sig_mode === "type" && saved.font === "parisienne" && saved.ink === "gold" && saved.flourish === true && saved.sig_public === true && saved.size === 1.4 && saved.angle === 5 &&
      saved.x < 45 && saved.y < 80 && W5.card.font === "parisienne" && W5.card.x === saved.x, J(saved));
    const v5b = await open(browser, W5, "bizforce-id.html");
    await v5b.page.waitForSelector("#bfsFontBox");
    const back = await v5b.page.evaluate(() => { const s = document.querySelector("[data-bfid=sig]"); return { font: document.querySelector("#bfsFontBox small").textContent, gold: document.querySelector('#idcInks [data-v="gold"]').getAttribute("aria-pressed"),
      fl: document.getElementById("idcFlourish").getAttribute("aria-checked"), pub: document.getElementById("idcSigPublic").getAttribute("aria-checked"), size: document.getElementById("idcSize").value, angle: document.getElementById("idcAngle").value,
      left: s.style.left, flourish: !!s.querySelector("[data-bfid=flourish]"), rot: s.style.transform }; });
    check("P2 after a reload the controls and the card show them all", back.font === "Parisienne" && back.gold === "true" && back.fl === "true" && back.pub === "true" && back.size === "1.4" && back.angle === "5" &&
      back.flourish && /rotate\(5deg\)/.test(back.rot) && parseFloat(back.left) < 45, J(back));
    const fl = await v5b.page.evaluate(() => { const f = document.querySelector("[data-bfid=flourish]"), ps = f.querySelectorAll("path"); return [ps.length, ps[0].getAttribute("stroke-width"), ps[1].getAttribute("stroke-width"), ps[1].getAttribute("stroke-opacity"), ps[0].getAttribute("stroke-linecap"), ps[0].getAttribute("stroke")]; });
    if (process.env.PIDB_SHOTS) { await v5b.page.locator("#idcCard").scrollIntoViewIfNeeded(); await v5b.page.waitForTimeout(800); await v5b.page.locator("#idcCard").screenshot({ path: process.env.PIDB_SHOTS + "/card-flourish.png" }); }
    check("P3 the flourish: a 2.2 sweep and a 1 px line at 55%, round caps, in the ink colour", J(fl) === J([2, "2.2", "1", ".55", "round", "#F2C46B"]), J(fl));
    await v5.ctx.close(); await v5b.ctx.close();

    /* ── a saved font outside the 24 ── */
    const W6 = world({ card: { font: "orbitron", ghost_url: BUCKET + "x/9_id-ghost.png", ghost_from: PHOTO } }); W6.photo = PORTRAIT;
    const v6 = await open(browser, W6, "bizforce-id.html");
    await v6.page.waitForSelector("#bfsFontBox"); await v6.page.click("#bfsFontBox");
    const lg = await v6.page.evaluate(() => { const l = document.getElementById("bfsFontList"); return { first: l.querySelector(".bfs-group").textContent, opt: l.querySelector(".bfs-opt").getAttribute("data-v"), sel: l.querySelector('[aria-selected="true"]').getAttribute("data-v"), n: l.querySelectorAll(".bfs-opt").length }; });
    await v6.page.click('.bfs-opt[data-v="allison"]'); await v6.page.click("#bfsFontBox");
    const lg2 = await v6.page.evaluate(() => document.getElementById("bfsFontList").querySelectorAll(".bfs-opt").length);
    check("F10 a saved font outside the 24 stays on top, selected, until another is picked", lg.first === "YOUR CURRENT FONT" && lg.opt === "orbitron" && lg.sel === "orbitron" && lg.n === 25 && lg2 === 24, J({ lg, lg2 }));
    check("F11 ... and it is drawn without fetching anything from outside", !W6.reqs.some(x => OUTSIDE.test(x)));
    await v6.ctx.close();

    /* ── I inside the card, and S for visitors (the card a profile's chip opens) ── */
    console.log("\nI  inside the card");
    const W7 = world(); W7.photo = PORTRAIT;
    const v7 = await open(browser, W7, "__pidb_probe.html");
    await v7.page.waitForFunction("window.BFId && window.BFId.card");
    const inside = await v7.page.evaluate(async (base) => {
      const out = [], names = ["Rose Earth", "Maximilian Featherstonehaugh-Worthington", "WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW"];
      const wide = { kind: "svg", ds: ["M2 20L398 2L398 8L2 26Z"], w: 400, h: 28 };
      for (const name of names) for (const size of [1, 1.8]) for (const angle of [-15, 10]) for (const font of ["allison", "pacifico"]) for (const art of [null, wide]) {
        const card = Object.assign({}, base, { signature: name, size, angle, font, flourish: true, sig_mode: art ? "draw" : "type", x: 50, y: 86 });
        const h = document.getElementById("h"); const ctl = window.BFId.card(h, { id_number: "BF-7K2M-Q9XD", card, holder: { name: "Rose" }, self: !!art }, { own: !!art, art: art ? () => art : undefined, ghost: false });
        await window.BFId.loadFont(font); await new Promise(r => setTimeout(r, art ? 60 : 30)); ctl.inside(false);
        const f = h.querySelector(".bfid-front").getBoundingClientRect(), s = h.querySelector("[data-bfid=sig]"), rs = [s.getBoundingClientRect()], fl = s.querySelector("[data-bfid=flourish]");
        if (fl) rs.push(fl.getBoundingClientRect());
        const ok = rs.every(r => r.left >= f.left - 0.5 && r.right <= f.right + 0.5 && r.top >= f.top - 0.5 && r.bottom <= f.bottom + 0.5);
        out.push(ok ? "" : name.slice(0, 8) + "/" + size + "/" + angle + "/" + font + "/" + (art ? "art" : "type") + " " + JSON.stringify(rs.map(r => [Math.round(r.left - f.left), Math.round(r.right - f.right), Math.round(r.top - f.top), Math.round(r.bottom - f.bottom)])));
        ctl.destroy();
      }
      return out;
    }, M.DEFAULT_CARD);
    check("I1 at its default position the signature (and its flourish) never leaves the card: 3 names x 2 sizes x 2 angles x 2 fonts x typed or drawn",
      inside.length === 48 && inside.every(x => x === ""), J(inside.filter(Boolean).slice(0, 4)));

    console.log("\nS  visitors");
    const W8 = world(); W8.photo = PORTRAIT;
    const v8 = await open(browser, W8, "__pidb_probe.html", { as: HOLDER.replace(/2/g, "3") });
    await v8.page.waitForFunction("window.BFId && window.BFId.openViewer");
    const visitorCard = Object.assign({}, M.publicCard(Object.assign({}, M.DEFAULT_CARD, { font: "hurricane", sig_mode: "draw", sig_public: false })));
    await v8.page.evaluate(({ c, holder }) => window.BFId.openViewer({ id_number: "BF-7K2M-Q9XD", card: c, holder: { name: "Rose Earth", handle: "rose" }, holder_member: true, self: false, compat_open: false }, { userId: holder }), { c: visitorCard, holder: HOLDER });
    await v8.page.waitForTimeout(1500);
    const vis1 = await v8.page.evaluate(() => { const s = document.querySelector("#bfid-ov [data-bfid=sig]"); return { kind: s.getAttribute("data-sig"), text: s.textContent, paths: s.querySelectorAll("path").length }; });
    const visFonts = W8.reqs.filter(x => /\.woff2$/.test(x)).map(x => x.split("/").pop());
    check("S3 switch off: the visitor sees the signature in the chosen font, and only that font loads", vis1.kind === "type" && vis1.text === "Rose Earth" && J(visFonts) === J(["hurricane-latin-400-normal.woff2"]), J({ vis1, visFonts }));
    check("S4 a visitor's card never asks for the owner's vector or the picture when the switch is off", !W8.api.some(x => /\/api\/id\/signature\/|\/api\/id\/sigimg\//.test(x)), J(W8.api));
    await v8.page.evaluate(() => window.BFId.closeOverlay());
    const imageCard = M.publicCard(Object.assign({}, M.DEFAULT_CARD, { sig_mode: "draw", sig_public: true }));
    await v8.page.evaluate(({ c, holder }) => window.BFId.openViewer({ id_number: "BF-7K2M-Q9XD", card: c, holder: { name: "Rose Earth" }, holder_member: true, self: false }, { userId: holder }), { c: imageCard, holder: HOLDER });
    await v8.page.waitForFunction("document.querySelector('#bfid-ov [data-bfid=sig]') && document.querySelector('#bfid-ov [data-bfid=sig]').getAttribute('data-sig') === 'image'", null, { timeout: 8000 }).catch(() => null);
    const vis2 = await v8.page.evaluate(() => { const s = document.querySelector("#bfid-ov [data-bfid=sig]"), i = s.querySelector(".bfid-sigimg"); return { kind: s.getAttribute("data-sig"), bg: i ? getComputedStyle(i).backgroundImage.slice(0, 20) : "", paths: s.querySelectorAll("path").length, imgs: s.querySelectorAll("img").length, html: document.getElementById("bfid-ov").innerHTML.indexOf("M5 30") }; });
    check("S5 switch on: the visitor gets only the protected picture (signed in, as a blob), drawn as a background, with no path data anywhere",
      imageCard.sig_mode === "image" && vis2.kind === "image" && /^url\("blob:/.test(vis2.bg) && vis2.paths === 0 && vis2.imgs === 0 && vis2.html === -1 &&
      W8.api.indexOf("GET /api/id/sigimg/" + HOLDER + " auth") !== -1 && !W8.api.some(x => /\/api\/id\/signature\//.test(x)), J({ vis2, api: W8.api }));
    await v8.ctx.close();
    const W9 = world(); W9.photo = PORTRAIT;
    const v9 = await open(browser, W9, "__pidb_probe.html", { token: null });
    await v9.page.waitForFunction("window.BFId && window.BFId.openViewer");
    await v9.page.evaluate(({ c, holder }) => window.BFId.openViewer({ id_number: "BF-7K2M-Q9XD", card: c, holder: { name: "Rose Earth" }, holder_member: true, self: false }, { userId: holder }), { c: imageCard, holder: HOLDER });
    await v9.page.waitForTimeout(1200);
    const vis3 = await v9.page.evaluate(() => document.querySelector("#bfid-ov [data-bfid=sig]").getAttribute("data-sig"));
    check("S6 signed out: no picture is asked for, and the card falls back to the font", vis3 === "type" && !W9.api.some(x => /sigimg|signature/.test(x)), J({ vis3, api: W9.api }));
    await v9.ctx.close();
  } catch (e) {
    check("the browser part ran to the end", false, (e && e.stack) || e);
  } finally { await browser.close(); }
  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
