"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   scripts/browserCheckVideoIos.js — NAMED (Dec 1 2026, CB7, the owner's
   decision 5): the video composer in Playwright's WebKit (Safari's engine) and
   Chromium, against the real compose.html?video=1, the real
   scripts/bf-composer.js and the real scripts/bf-video-shrink.js, served from
   the frontend checkout. Every API call and every upload is answered here
   (nothing reaches the live API or storage; outside requests are blocked).

   WHY: CB6-IOS-READ2 found the iPhone stall ("Making it smaller 0%"): the work
   video was never attached and waited for loadeddata before play(). WebKit on
   Windows decodes no video at all, so the WebKit job drives the composer with
   the shrinker's media steps stubbed (its watchdog, ways, Start tap, cancel and
   step log are the real code), and the Chromium jobs run real clips through
   the real pipeline. Real iPhone proof is the owner's phone with &vlog=1.

   node scripts/browserCheckVideoIos.js <job>
     make     the test clips, made in Chromium with WebCodecs (no ffmpeg, nothing
              downloaded), packaged by the app's own BFVideoShrink.mp4():
              20 s 1080p 30 fps H.264 and HEVC, each as .mp4 and as a QuickTime
              .mov (brand "qt  "), and a calmer 20 s H.264 .mov and HEVC .mov of
              about 10 MB (the as-is test). Written to VIDEO_IOS_DIR.
     webkit   WebKit at 390 x 844 with an iOS 27 user agent: a held clip then a
              link then Post; the set-aside screen; the watchdog on Playwright's
              clock (12 s first frame, 15 s without progress, 60 s of steady
              progress not stopped), the Start tap; the step log on and off.
     clips    Chromium, the clips from make through the whole composer: each ends
              ready (sizes, times, the way taken), the 10 MB H.264 .mov goes as is
              as video/mp4, the 10 MB HEVC .mov is prepared, the work video is
              attached before play() and gone after; the uploaded bytes go through
              the server's own lib/postVideos.js checkClip.
     busy     Chromium, a busy 60 s 1080p clip recorded in the page (480 moving
              shapes, CB6B's): the first pass over 15 MB, the second pass at
              24 fps lands at or under 15 MB.
     NAMED (Dec 2 2026, CB8, the owner's rule "keep the sound, no silent
     version"; CB7-SOUND-READ found three iPhone clips posted with no sound):
     soundmake  the sound clips, made in Chromium with WebCodecs (a 440 Hz tone at
              0.5, AAC 48 kHz stereo) and packaged as iPhone camera clips by
              scripts/_movFixture.js (QuickTime v1 sound entry with its esds in a
              wave box, interleaved chunks, moov last): 20 s 1080p HEVC .mov with
              a timed-metadata trak, 20 s 1080p H.264 .mov, a calmer 20 s H.264
              .mov under 15 MB (as is), and a 20 s H.264 .mov with no sound trak.
     sound    Chromium, each through the whole composer to ready, then the
              uploaded file read: its sound trak (codec, samples), decoded
              (decodeAudioData: peak and RMS) and played unmuted through an
              AnalyserNode for 3 s; every clip that had sound keeps it (peak over
              0.3, RMS over 0.2), the clip without stays video only; sizes, passes
              and times. One HEVC run with the page's decodeAudioData made to
              refuse (the copy keeps the sound without it). CLIPS=busy runs CB6B's
              busy 60 s clip with its tone instead. Real iPhone proof is the
              owner's phone with &vlog=1.
   Env: VIDEO_IOS_DIR (default ~/Downloads/cb7-ios), BIZFORCE_FRONTEND_DIR,
        PLAYWRIGHT_BROWSERS_PATH (Playwright's own), PW_CHROMIUM_EXE (a full
        Chromium to launch instead of Playwright's headless shell).
   Prints PASS / FAIL lines and writes video-ios-<job>.json; exits 1 on a FAIL.
   ══════════════════════════════════════════════════════════════════════════ */
const fs = require("fs"), path = require("path"), http = require("http"), os = require("os"), { Readable } = require("stream");
const pw = require("playwright");
const REPO = path.join(__dirname, "..");
const FE = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const OUT = process.env.VIDEO_IOS_DIR || path.join(os.homedir(), "Downloads", "cb7-ios");
const PV = require(path.join(REPO, "lib", "postVideos")), MV = require(path.join(REPO, "lib", "memberVideos"));
const JOB = process.argv[2] || "";
const LIVE = "https://dynamic-prosperity-production-5382.up.railway.app";
const IOS27_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1";
const USER = "00000000-0000-4000-8000-0000000000c7", NAME32 = "0123456789abcdef0123456789abcdef";
const TYPES = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png",
  ".webp": "image/webp", ".jpg": "image/jpeg", ".ico": "image/x-icon", ".txt": "text/plain", ".woff2": "font/woff2" };
const MB = 1048576;

let fails = 0;
const results = { job: JOB, started: new Date().toISOString(), checks: [] };
function check(label, ok, detail) {
  if (!ok) fails++;
  results.checks.push({ label, ok: !!ok, detail: ok ? undefined : detail });
  console.log((ok ? "PASS " : "FAIL ") + label + (ok ? "" : "  [" + String(detail).slice(0, 1500) + "]"));
}

/* NAMED (Dec 7 2026, MG-BB): the busy job's mutations (run with MUTATE=<name> busy; each must make the busy job fail).
   busy-second-30: the second pass back to 30 fps. busy-keeps-30: the second pass still says 24 but keeps 30 frames a second
   (only the output file's timestamps can tell). */
const BUSY_MUTATIONS = {
  "busy-second-30": ["/scripts/bf-video-shrink.js", "  var SECOND_FPS = 24;", "  var SECOND_FPS = 30;"],
  "busy-keeps-30": ["/scripts/bf-video-shrink.js", "var fps = L.fps || FPS_CAP, keep = keeper(fps);", "var fps = L.fps || FPS_CAP, keep = keeper(30);"]
};
/* ── the frontend, served from disk (sw.js answered with one that unregisters itself) ── */
function serve() {
  const root = path.resolve(FE);
  const srv = http.createServer((req, res) => {
    let p = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
    if (p === "/") p = "/index.html";
    if (p === "/sw.js") { res.writeHead(200, { "Content-Type": "application/javascript" }); res.end("self.registration && self.registration.unregister();"); return; }
    const f = path.join(root, p);
    if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(f)] || "application/octet-stream", "Cache-Control": "no-store" });
    // NAMED (Dec 7 2026, MG-BB): MUTATE=<name> serves a changed copy (in memory, never on disk) of one frontend file, for the busy job's mutations
    const mu = BUSY_MUTATIONS[process.env.MUTATE || ""];
    if (mu && p === mu[0]) { const s = fs.readFileSync(f, "utf8"); if (s.split(mu[1]).length !== 2) { console.error("MUTATE anchor not found once: " + mu[1]); process.exit(3); } res.end(s.split(mu[1]).join(mu[2])); return; }
    fs.createReadStream(f).pipe(res);
  });
  return new Promise(ok => srv.listen(0, "127.0.0.1", () => ok(srv)));
}

const LIMITS = PV.composerLimits();
const LINK_VIDEO = { kind: "link", provider: "youtube", id: "S4eIAojz7ng", title: "A test video", channel: "A channel", thumb_url: null,
  embed_url: "https://www.youtube-nocookie.com/embed/S4eIAojz7ng" };
/* Every request: the local server's files pass; its /api and the live API are stubbed; the two upload addresses are recorded
   (the clip's bytes kept); everything else is blocked. */
async function stub(ctx, port, sent) {
  await ctx.route("**/*", async route => {
    const req = route.request(), url = req.url();
    const local = url.startsWith("http://127.0.0.1:" + port);
    if (local && !/\/api\//.test(url)) return route.continue();
    if (url.startsWith("data:") || url.startsWith("blob:")) return route.continue();
    if (/^https:\/\/up\.stub\/(clip|poster)/.test(url)) {
      const buf = req.postDataBuffer() || Buffer.alloc(0);
      sent.push({ m: req.method(), p: url.replace("https://up.stub", ""), bytes: buf.length, type: req.headers()["content-type"], body: /clip/.test(url) ? buf : null });
      return route.fulfill({ status: 200, body: "" });
    }
    if (!local && !url.startsWith(LIVE)) { sent.push({ m: req.method(), p: url, blocked: true }); return route.fulfill({ status: 204, body: "" }); }
    const p = url.replace(/^https?:\/\/[^/]+/, "").split("?")[0], m = req.method();
    let body = null; try { body = JSON.parse(req.postData() || "null"); } catch (e) { body = null; }
    if (m !== "OPTIONS") sent.push({ m, p, body });
    const j = d => route.fulfill({ status: 200, contentType: "application/json",
      headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*", "Access-Control-Allow-Methods": "*" }, body: JSON.stringify(d) });
    if (m === "OPTIONS") return j({});
    if (p === "/api/categories") return j({ categories: [{ slug: "music", name: "Music" }, { slug: "food", name: "Food" }] });
    if (p === "/api/posts/composer") return j({ place: null, offers: [], market: { dollars: false }, video: LIMITS });
    if (p === "/api/posts/video/link") return j({ video: LINK_VIDEO });
    if (p === "/api/posts/video/upload-url") {
      const ext = body && body.mime === "video/webm" ? "webm" : "mp4", pext = body && body.poster_mime === "image/jpeg" ? "jpg" : "webp";
      return j({ clip: { upload_url: "https://up.stub/clip", path: "post-video/" + USER + "/" + NAME32 + "." + ext, mime: body && body.mime },
        poster: { upload_url: "https://up.stub/poster", path: "post-video/" + USER + "/" + NAME32 + "." + pext, mime: body && body.poster_mime } });
    }
    if (p === "/api/posts" && m === "POST") return j({ post: { id: "00000000-0000-4000-8000-000000000080" }, message: "Your post is up." });
    return j({});
  });
}
const SIGNED_IN = "try{localStorage.setItem('bf_token','x.eyJpZCI6IjEifQ.y');localStorage.setItem('bf_user',JSON.stringify({id:'" + USER + "',username:'tester'}));}catch(e){}";

async function launch(kind) {
  if (kind === "webkit") return pw.webkit.launch({ headless: true });
  return pw.chromium.launch(Object.assign({ headless: true, args: ["--autoplay-policy=no-user-gesture-required"] }, process.env.PW_CHROMIUM_EXE ? { executablePath: process.env.PW_CHROMIUM_EXE } : {}));
}
async function phone(b, kind) {
  const o = { viewport: { width: 390, height: 844 }, deviceScaleFactor: kind === "webkit" ? 3 : 1, hasTouch: true, userAgent: IOS27_UA };
  if (kind === "webkit") o.isMobile = true;
  return b.newContext(o);
}
async function openComposer(page, port, query) {
  await page.goto("http://127.0.0.1:" + port + "/compose.html?video=1" + (query || ""), { waitUntil: "load" });
  await page.evaluate(() => document.dispatchEvent(new CustomEvent("bf-access", { detail: { tier: "member" } })));
  await page.waitForSelector("#bfcVBox .bfc-vpick", { timeout: 15000 });
}
function pick(page, name, value) {
  return page.evaluate(([n, v]) => { const r = document.querySelector('input[name="' + n + '"][value="' + v + '"]'); r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); return true; }, [name, value]);
}
const state = page => page.evaluate(() => ({
  box: ((document.querySelector("#bfcVBox") || {}).innerText || "").replace(/\s+/g, " ").trim(),
  html: (document.querySelector("#bfcVBox") || {}).innerHTML || "",
  note: (document.querySelector("#bfcVNote") || {}).textContent || "",
  err: (document.querySelector("#bfcVErr") || {}).textContent || "",
  post: document.querySelector("#bfcPost").disabled,
  work: document.querySelectorAll(".bfvs-work").length
}));

/* ── WEBKIT: the composer and the shrinker's real watchdog with the media steps stubbed ── */
const WK_INIT = `(() => {
  const sc = window.__SCEN = JSON.parse(sessionStorage.getItem("__scen") || "{}");
  const T = window.__T = { cancels: 0, shrinks: 0, wc: 0, rec: 0, inTap: null, redrawsAfterCancel: 0 };
  const out = (size, way) => ({ blob: new Blob([new Uint8Array(400000)], { type: "video/mp4" }), type: "video/mp4", width: size.w, height: size.h, duration_ms: sc.info.duration_ms, path: way });
  let real;
  Object.defineProperty(window, "BFVideoShrink", { configurable: true, get() { return real; }, set(S) {
    real = S; if (!S || S.__w) return; S.__w = 1;
    S.probe = () => Promise.resolve(Object.assign({}, sc.info));
    S.codecOf = () => Promise.resolve(Object.assign({}, sc.codec));
    S.poster = () => Promise.resolve({ blob: new Blob([new Uint8Array(3000)], { type: "image/webp" }), type: "image/webp" });
    if (sc.hold) {
      S.shrink = function (f, info, L, onp, opts) {
        T.shrinks++; T.onp = onp;
        if (opts && opts.signal) opts.signal.addEventListener("abort", () => { T.cancels++; });
        if (onp) onp(0.3);
        return new Promise(() => {});
      };
      return;
    }
    S.caps = () => Promise.resolve(sc.caps);
    S.decodeSound = () => Promise.resolve(null);
    S.methods.webcodecs = function (file, info, L, size, sound, ctx) {
      T.wc++;
      return new Promise(ok => {
        if (sc.wc === "silent") return;
        if (sc.wc === "oneTick") { setTimeout(() => ctx.progress(0.1), 1000); return; }
        if (sc.wc === "moving") { let n = 0; const iv = setInterval(() => { n++; ctx.progress(Math.min(0.99, n / 61)); if (n >= 60) { clearInterval(iv); ok(out(size, "webcodecs")); } }, 1000); }
      });
    };
    S.methods.recorder = function (file, info, L, size, ctx) {
      T.rec++;
      return new Promise(ok => {
        ctx.tap(function () {
          T.inTap = { activation: navigator.userActivation ? navigator.userActivation.isActive : null, event: !!window.event && window.event.type };
          ctx.progress(0.05);
          setTimeout(() => { ctx.progress(0.6); setTimeout(() => ok(out(size, "mediarecorder")), 1000); }, 1000);
        });
      });
    };
  } });
})();`;
const HEVC_MOV = { duration_ms: 30000, width: 1920, height: 1080, type: "video/quicktime", bytes: 48 * MB, has_audio: false };
async function wkPage(b, port, scen, query, clock) {
  const ctx = await phone(b, "webkit"), sent = [];
  await stub(ctx, port, sent);
  await ctx.addInitScript("sessionStorage.setItem('__scen', " + JSON.stringify(JSON.stringify(scen)) + ");");
  await ctx.addInitScript(SIGNED_IN);
  await ctx.addInitScript(WK_INIT);
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  if (clock) await page.clock.install({ time: new Date("2026-12-01T12:00:00Z") });
  await openComposer(page, port, query);
  return { ctx, page, sent, errors };
}
async function choose(page) { await page.setInputFiles("#bfcVFile", { name: "IMG_0001.MOV", mimeType: "video/quicktime", buffer: Buffer.alloc(4096) }); }

async function jobWebkit() {
  const srv = await serve(), port = srv.address().port, b = await launch("webkit");
  results.browser = "webkit " + b.version();
  console.log("WebKit " + b.version() + ", user agent iOS 27.2.1, 390 x 844");
  // 1. a held clip, then the link, then Post
  {
    const { ctx, page, sent, errors } = await wkPage(b, port, { hold: true, info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" } }, "");
    await choose(page);
    await page.waitForFunction(() => window.__T.shrinks === 1, null, { timeout: 10000 });
    const held = await state(page);
    await pick(page, "bfcVSrc", "link");
    const after = await state(page);
    const T = await page.evaluate(() => ({ cancels: window.__T.cancels, shrinks: window.__T.shrinks }));   // before Post, which leaves the page
    await page.evaluate(() => window.__T.onp && window.__T.onp(0.8));   // the held job reports progress after the cancel
    const redraw = await state(page);
    await page.fill("#bfcVUrl", "https://youtu.be/S4eIAojz7ng?si=abc");
    await page.waitForSelector("#bfcVCard:not([hidden])", { timeout: 10000 });
    await pick(page, "bfcCat", "music");
    await page.fill("#bfcText", "A caption");
    const before = await page.evaluate(() => document.querySelector("#bfcPost").disabled);
    await page.click("#bfcPost");
    await page.waitForTimeout(1500);
    const posts = sent.filter(x => x.p === "/api/posts" && x.m === "POST").map(x => x.body);
    const ups = sent.filter(x => x.p === "/api/posts/video/upload-url" || /^\/(clip|poster)/.test(x.p));
    check("WebKit: a clip held at \"" + held.box + "\" keeps Post disabled while the clip pane shows", held.post === true && /Preparing your video/.test(held.box), JSON.stringify(held));
    check("WebKit: switching to the link sets Post free at once and cancels the clip's work once", after.post === false && T !== null && T.cancels === 1, JSON.stringify([after, T]));
    check("WebKit: the cancelled job's later progress draws nothing", redraw.html === after.html, JSON.stringify([after.box, redraw.box]));
    check("WebKit: Post enabled with the link card shown, and Post sends the link only (video_link, no clip)",
      before === false && posts.length === 1 && posts[0].kind === "video" && posts[0].video_link && posts[0].video_link.indexOf("S4eIAojz7ng") !== -1 && !posts[0].video,
      JSON.stringify([before, posts]));
    check("WebKit: nothing asked for the set-aside clip (no upload-url, no PUT)", ups.length === 0, JSON.stringify(ups.map(x => x.m + " " + x.p)));
    check("WebKit: no page error in the held-clip run", errors.length === 0, errors.join(" | "));
    results.held = { held, after, posts };
    await ctx.close();
  }
  // 2. the set-aside screen
  {
    const { ctx, page, sent } = await wkPage(b, port, { hold: true, info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" } }, "");
    await choose(page);
    await page.waitForFunction(() => window.__T.shrinks === 1, null, { timeout: 10000 });
    await pick(page, "bfcVSrc", "link");
    await pick(page, "bfcVSrc", "clip");
    const s = await state(page);
    const btn = await page.evaluate(() => { const e = document.querySelector("#bfcVBox .bfc-vstart"); if (!e) return null; const cs = getComputedStyle(e), r = e.getBoundingClientRect();
      return { text: e.textContent, h: r.height, bg: cs.backgroundColor, color: cs.color, radius: cs.borderTopLeftRadius, font: cs.fontWeight + " " + cs.fontSize, forFile: e.getAttribute("for") }; });
    check("WebKit: back on Upload a clip, the set-aside screen: \"Choose a video\" and the board's line, \"Up to 60 seconds.\" under it, Post free",
      s.box === "Choose a video The clip was set aside when you chose a link. Choose it again to post it." && s.note === "Up to 60 seconds." && s.post === false,
      JSON.stringify(s));
    check("WebKit: its Choose a video is the board's cyan button (44 px, radius 22, 800 14px) and opens the file picker",
      !!btn && btn.h === 44 && btn.bg === "rgb(34, 211, 238)" && btn.color === "rgb(7, 11, 24)" && btn.radius === "22px" && btn.font === "800 14px" && btn.forFile === "bfcVFile", JSON.stringify(btn));
    check("WebKit: nothing uploaded for the set-aside clip", !sent.some(x => x.p === "/api/posts/video/upload-url" || /^\/(clip|poster)/.test(x.p)), "");
    results.setAside = s;
    await ctx.close();
  }
  // 3. the watchdog: no first frame in 12 s, the Stalled line, then the recorder's Start tap
  {
    const { ctx, page, sent, errors } = await wkPage(b, port, { info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" }, caps: { webcodecs: true, recorder: true }, wc: "silent" }, "", true);
    await page.clock.runFor(500);
    await choose(page);
    await page.clock.runFor(100);
    await page.waitForFunction(() => window.__T.wc === 1, null, { timeout: 10000 });
    await page.clock.runFor(11800);
    const at11 = await state(page);
    await page.clock.runFor(300);
    const at12 = await state(page);
    await page.clock.runFor(2600);
    const tap = await state(page);
    const tapBtn = await page.evaluate(() => { const e = document.querySelector("#bfcVStart"); if (!e) return null; const cs = getComputedStyle(e), r = e.getBoundingClientRect(), l = document.querySelector(".bfc-vtap");
      return { text: e.textContent, h: r.height, bg: cs.backgroundColor, radius: cs.borderTopLeftRadius, pad: cs.paddingLeft, font: cs.fontWeight + " " + cs.fontSize, lineMax: l && getComputedStyle(l).maxWidth }; });
    // a tap screen waits without a limit: two minutes later it is still there
    await page.clock.runFor(120000);
    const stillTap = await state(page);
    await page.click("#bfcVStart");
    const T1 = await page.evaluate(() => window.__T);
    await page.clock.runFor(1200);
    const moving = await state(page);
    await page.clock.runFor(3000);
    await page.waitForFunction(() => /Change video/.test(document.querySelector("#bfcVBox").innerText), null, { timeout: 10000 }).catch(() => null);
    const done = await state(page);
    check("WebKit: no first frame yet at 11.9 s: still \"Preparing your video\" at 0%", at11.box === "Preparing your video 0%", JSON.stringify(at11));
    check("WebKit: at 12 s the way is cancelled and the Stalled board's line shows (\"Preparing your video\", \"Still at 0%. Trying another way.\")",
      at12.box === "Preparing your video Still at 0%. Trying another way.", JSON.stringify(at12));
    check("WebKit: then the next way needs a tap: \"Your phone needs a tap to start. Keep this screen open.\" and a cyan Start (44 px, radius 22, padded 20, 800 14px, line 260 px)",
      tap.box === "Preparing your video Your phone needs a tap to start. Keep this screen open. Start" && !!tapBtn && tapBtn.h === 44 && tapBtn.bg === "rgb(34, 211, 238)" &&
      tapBtn.radius === "22px" && tapBtn.pad === "20px" && tapBtn.font === "800 14px" && tapBtn.lineMax === "260px", JSON.stringify([tap, tapBtn]));
    check("WebKit: the wait for the tap has no limit (still there 2 minutes later, no refusal)", stillTap.box === tap.box && !stillTap.err, JSON.stringify(stillTap));
    check("WebKit: the recorder starts inside the Start tap (" + JSON.stringify(T1.inTap) + ")", T1.rec === 1 && !!T1.inTap && T1.inTap.activation !== false && T1.inTap.event === "click", JSON.stringify(T1));
    check("WebKit: after Start, \"Preparing your video\" with the percent alone", moving.box === "Preparing your video 60%", JSON.stringify(moving));
    const up = sent.find(x => x.p === "/api/posts/video/upload-url");
    check("WebKit: the recorder's clip ends ready: uploaded, Post free, \"Up to 60 seconds.\"", /Change video/.test(done.box) && done.post === false && done.note === "Up to 60 seconds." && !!up,
      JSON.stringify(done));
    check("WebKit: no page error in the watchdog run", errors.length === 0, errors.join(" | "));
    results.watchdog = { at11, at12, tap, tapBtn, moving, done };
    await ctx.close();
  }
  // 4. progress once, then stuck: stopped 15 s after the last change
  {
    const { ctx, page } = await wkPage(b, port, { info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" }, caps: { webcodecs: true, recorder: true }, wc: "oneTick" }, "", true);
    await page.clock.runFor(500);
    await choose(page);
    await page.clock.runFor(100);
    await page.waitForFunction(() => window.__T.wc === 1, null, { timeout: 10000 });
    await page.clock.runFor(1000 + 14800);
    const at15 = await state(page);
    await page.clock.runFor(400);
    const after = await state(page);
    check("WebKit: progress at 1 s then none: still working 14.8 s after it", at15.box === "Preparing your video 10%", JSON.stringify(at15));
    check("WebKit: 15 s after the last change the way is cancelled with the Stalled line", after.box === "Preparing your video Still at 0%. Trying another way.", JSON.stringify(after));
    await ctx.close();
  }
  // 5. steady progress for 60 s: never stopped
  {
    const scen = { info: Object.assign({}, HEVC_MOV, { duration_ms: 60000 }), codec: { brand: "qt  ", codec: "hvc1" }, caps: { webcodecs: true, recorder: true }, wc: "moving" };
    const { ctx, page, errors } = await wkPage(b, port, scen, "", true);
    await page.clock.runFor(500);
    await choose(page);
    await page.clock.runFor(100);
    await page.waitForFunction(() => window.__T.wc === 1, null, { timeout: 10000 });
    const seen = new Set();
    for (let s = 0; s < 62; s++) { await page.clock.runFor(1000); const st = await state(page); seen.add(st.box.replace(/\d+%/, "N%")); }
    await page.waitForFunction(() => /Change video/.test(document.querySelector("#bfcVBox").innerText), null, { timeout: 10000 }).catch(() => null);
    const done = await state(page), T = await page.evaluate(() => window.__T);
    check("WebKit: a way that moves for 60 s is never stopped (no Stalled line, no second way) and ends ready",
      !Array.from(seen).some(x => /Still at 0%/.test(x)) && T.rec === 0 && /Change video/.test(done.box) && errors.length === 0, JSON.stringify([Array.from(seen), T, done, errors]));
    await ctx.close();
  }
  // 6. the step log: off draws and moves nothing; on lists each step with its ms
  {
    const rects = p => p.evaluate(() => Array.from(document.querySelectorAll(".bfc-form > *")).filter(e => e.offsetParent !== null || e.getClientRects().length)
      .map(e => { const r = e.getBoundingClientRect(); return (e.id || e.className) + ":" + [r.x, r.y, r.width, r.height].map(n => Math.round(n * 100) / 100).join(","); }));
    const off = await wkPage(b, port, { hold: true, info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" } }, "");
    await off.page.evaluate(() => { window.__added = []; new MutationObserver(l => l.forEach(m => m.addedNodes.forEach(n => window.__added.push(n.nodeName + "#" + (n.id || ""))))).observe(document.querySelector("#bfcVideo"), { childList: true }); });
    const r0 = await rects(off.page);
    await choose(off.page);
    await off.page.waitForFunction(() => window.__T.shrinks === 1, null, { timeout: 10000 });
    const r1 = await rects(off.page), offLog = await off.page.evaluate(() => ({ log: !!document.querySelector("#bfcVLog, .bfc-vlog"), added: window.__added }));
    check("WebKit: without vlog=1 no step log is drawn and nothing is added beside the video", !offLog.log && offLog.added.length === 0, JSON.stringify(offLog));
    check("WebKit: without vlog=1 nothing moves: every part of the form has the same box before and after choosing a clip", JSON.stringify(r0) === JSON.stringify(r1), JSON.stringify([r0, r1]));
    await off.ctx.close();
    const on = await wkPage(b, port, { hold: true, info: HEVC_MOV, codec: { brand: "qt  ", codec: "hvc1" } }, "&vlog=1");
    await choose(on.page);
    await on.page.waitForFunction(() => window.__T.shrinks === 1, null, { timeout: 10000 });
    await pick(on.page, "bfcVSrc", "link");
    const lines = await on.page.evaluate(() => Array.from(document.querySelectorAll("#bfcVLog li")).map(l => l.textContent));
    const want = ["chosen", "shrinker", "probe", "boxes", "plan", "set aside"];
    check("WebKit: with vlog=1 the log lists each step with its ms and result (" + lines.length + " lines)",
      want.every(w => lines.some(l => l.indexOf(w + " · ") === 0 && / · \d+ ms · /.test(l))) && lines.some(l => /^plan · \d+ ms · shrink$/.test(l)) && lines.some(l => /boxes · \d+ ms · brand qt {2}, codec hvc1/.test(l)),
      JSON.stringify(lines));
    results.vlog = lines;
    await on.ctx.close();
  }
  await b.close(); srv.close();
}

/* ── CHROMIUM: real clips through the whole composer ── */
const CR_INIT = `(() => {
  window.__R = { runs: [], plans: [], plays: [], workLeft: null };
  const play = HTMLMediaElement.prototype.play;
  HTMLMediaElement.prototype.play = function () {
    if (this.classList && this.classList.contains("bfvs-work")) { const cs = getComputedStyle(this);
      window.__R.plays.push({ inDoc: this.isConnected, display: cs.display, opacity: cs.opacity, w: this.offsetWidth, h: this.offsetHeight, pos: cs.position, pe: cs.pointerEvents, muted: this.muted, inline: this.playsInline, rs: this.readyState }); }
    return play.apply(this, arguments);
  };
  let real;
  Object.defineProperty(window, "BFVideoShrink", { configurable: true, get() { return real; }, set(S) {
    real = S; if (!S || S.__w) return; S.__w = 1;
    const pl = S.plan; S.plan = function (i) { const r = pl.apply(this, arguments); window.__R.plans.push({ action: r.action, type: i.type, brand: i.brand, codec: i.codec, bytes: i.bytes }); return r; };
    const sh = S.shrink; S.shrink = function (file, info, L, onp, opts) {
      const run = { t0: performance.now(), L: { bitrate: L.bitrate, short_edge: L.short_edge, fps: L.fps || 30 }, log: [] }; window.__R.runs.push(run);
      const o = Object.assign({}, opts, { log: function (s, r) { run.log.push(s + ": " + r); if (opts && opts.log) opts.log(s, r); } });
      // NAMED (Dec 7 2026, MG-BB): each pass's output file is kept (run.blob), so the busy job reads its frame timestamps. BEFORE only its numbers were kept.
      return sh.call(this, file, info, L, onp, o).then(r => { run.ms = Math.round(performance.now() - run.t0); run.out = { bytes: r.blob.size, type: r.type, w: r.width, h: r.height, ms: r.duration_ms, path: r.path, frames: r.frames, fps: r.fps }; run.blob = r.blob; return r; },
        e => { run.ms = Math.round(performance.now() - run.t0); run.error = String(e && e.message || e); throw e; });
    };
  } });
})();`;
/* The server's own reading of what the phone uploaded (lib/postVideos.js checkClip over a stubbed bf-public) */
async function serverCheck(buf, durationMs, w, h) {
  const cp = "post-video/" + USER + "/" + NAME32 + ".mp4", pp = "post-video/" + USER + "/" + NAME32 + ".webp";
  const files = { [cp]: buf, [pp]: Buffer.concat([Buffer.from("RIFF"), Buffer.from([0x40, 0, 0, 0]), Buffer.from("WEBPVP8 "), Buffer.alloc(52)]) };
  const storage = { from: () => ({ download: p => ({ then: (a, c) => Promise.resolve({ data: { arrayBuffer: async () => files[p].buffer.slice(files[p].byteOffset, files[p].byteOffset + files[p].length) }, error: null }).then(a, c),
    asStream: async () => ({ data: Readable.from([files[p]]), error: null }) }), remove: async l => ({ data: l, error: null }) }) };
  const r = await PV.checkClip({ storage, release: async () => null }, USER, { path: cp, poster_path: pp, duration_ms: durationMs, width: w, height: h });
  return r.fields ? { ok: true, bytes: r.fields.video_bytes, s: r.fields.video_duration_s } : { ok: false, reason: r.refusal.body.reason };
}
async function runClip(b, port, file, mime) {
  const ctx = await phone(b, "chromium"), sent = [];
  await stub(ctx, port, sent);
  await ctx.addInitScript(SIGNED_IN);
  await ctx.addInitScript(CR_INIT);
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  await openComposer(page, port, "&vlog=1");
  const t0 = Date.now(), seen = [];
  await page.setInputFiles("#bfcVFile", { name: path.basename(file), mimeType: mime, buffer: fs.readFileSync(file) });
  let st = null;
  while (Date.now() - t0 < 240000) {
    await page.waitForTimeout(250);
    st = await state(page);
    const key = st.box.replace(/\d+%/, "N%");
    if (seen[seen.length - 1] !== key) seen.push(key);
    if (/Change video/.test(st.box) || st.err) break;
  }
  const R = await page.evaluate(() => window.__R);
  R.workLeft = st.work;
  R.log = await page.evaluate(() => Array.from(document.querySelectorAll("#bfcVLog li")).map(l => l.textContent));
  await ctx.close();
  return { ms: Date.now() - t0, end: st, seen, R, errors, asked: sent.filter(x => x.p === "/api/posts/video/upload-url").map(x => x.body), put: sent.find(x => x.p === "/clip") };
}
async function jobClips() {
  const want = [
    { f: "h264-1080p-20s.mp4", mime: "video/mp4", way: "webcodecs" }, { f: "h264-1080p-20s.mov", mime: "video/quicktime", way: "webcodecs" },
    { f: "hevc-1080p-20s.mp4", mime: "video/mp4", way: "webcodecs" }, { f: "hevc-1080p-20s.mov", mime: "video/quicktime", way: "webcodecs" },
    { f: "h264-10mb-20s.mov", mime: "video/quicktime", way: "as_is" }, { f: "hevc-10mb-20s.mov", mime: "video/quicktime", way: "webcodecs" }
  ].filter(c => !process.env.CLIPS || process.env.CLIPS.split(",").indexOf(c.f) !== -1);
  const srv = await serve(), port = srv.address().port, b = await launch("chromium");
  results.browser = "chromium " + b.version(); results.clips = [];
  console.log("Chromium " + b.version() + ", 390 x 844, clips from " + OUT);
  for (const c of want) {
    const file = path.join(OUT, c.f);
    if (!fs.existsSync(file)) { check(c.f + ": the clip exists (run the make job first)", false, file); continue; }
    const inBytes = fs.statSync(file).size;
    const r = await runClip(b, port, file, c.mime);
    const run = r.R.runs[r.R.runs.length - 1], plan = r.R.plans[0] || {}, asked = r.asked[r.asked.length - 1] || {};
    const way = run ? run.out && run.out.path : plan.action;
    const out = run && run.out ? run.out : { bytes: inBytes, type: asked.mime, w: asked.width, h: asked.height, ms: asked.duration_ms, path: "as_is" };
    const srvr = r.put && r.put.body ? await serverCheck(r.put.body, out.ms, out.w, out.h) : null;
    const row = { clip: c.f, in_mb: +(inBytes / MB).toFixed(2), codec: plan.codec, brand: plan.brand, plan: plan.action, way, passes: r.R.runs.map(x => ({ L: x.L, ms: x.ms, out: x.out, error: x.error })),
      upload: { mime: asked.mime, mb: asked.bytes && +(asked.bytes / MB).toFixed(2), w: asked.width, h: asked.height, put_type: r.put && r.put.type },
      total_s: +(r.ms / 1000).toFixed(1), screens: r.seen, server: srvr, plays: r.R.plays, work_left: r.R.workLeft, errors: r.errors, vlog: r.R.log };
    results.clips.push(row);
    console.log("  " + c.f + ": " + row.in_mb + " MB " + plan.codec + " -> " + way + ", " + (row.upload.mb || "?") + " MB " + row.upload.w + "x" + row.upload.h + " as " + row.upload.mime + ", " + row.total_s + " s");
    const ready = /Change video/.test(r.end.box) && !r.end.err && r.end.post === false;
    check(c.f + " (" + row.in_mb + " MB, " + plan.codec + "): ends ready by " + c.way + " in " + row.total_s + " s", ready && way === c.way, JSON.stringify([r.end, row.passes, row.screens]));
    if (c.way === "as_is") {
      check(c.f + ": sent as is, as video/mp4, the file's own bytes, no preparing", plan.action === "as_is" && r.R.runs.length === 0 && asked.mime === "video/mp4" && asked.bytes === inBytes && r.put && r.put.type === "video/mp4" && r.put.bytes === inBytes,
        JSON.stringify(row.upload));
    } else {
      check(c.f + ": prepared to at most 720p, at most 15 MB, uploaded as video/mp4", !!run && !!run.out && Math.min(run.out.w, run.out.h) <= 720 && run.out.bytes <= LIMITS.max_bytes && asked.mime === "video/mp4",
        JSON.stringify(row.passes));
      check(c.f + ": the work video was attached (2 x 2, fixed, opacity 0.01, no pointer events, muted, inline) before every play(), and removed after",
        r.R.plays.length > 0 && r.R.plays.every(p => p.inDoc && p.display !== "none" && p.w === 2 && p.h === 2 && p.pos === "fixed" && p.opacity === "0.01" && p.pe === "none" && p.muted && p.inline) && r.R.workLeft === 0,
        JSON.stringify([r.R.plays, r.R.workLeft]));
    }
    check(c.f + ": the server reads the uploaded bytes and accepts them (checkClip)", !!srvr && srvr.ok === true, JSON.stringify(srvr));
    if (/hevc/.test(c.f)) {
      const direct = await serverCheck(fs.readFileSync(file).subarray(0, Math.min(inBytes, LIMITS.max_bytes)), 20000, 1920, 1080);
      check(c.f + ": the HEVC original itself, uploaded as is, is refused by the server", inBytes > LIMITS.max_bytes ? true : direct.ok === false && direct.reason === "not_video", JSON.stringify(direct));
    }
    check(c.f + ": no page error", r.errors.length === 0, r.errors.join(" | "));
  }
  await b.close(); srv.close();
}

/* ── CHROMIUM: CB6B's busy 60 s clip, the second pass at 24 fps ── */
const MAKE_BUSY = `window.__mkBusy = function (seconds, shapes) {
  return new Promise(function (ok, bad) {
    var c = document.createElement("canvas"); c.width = 1920; c.height = 1080;
    var g = c.getContext("2d"), t0 = performance.now(), n = 0, stop = false;
    function draw() {
      if (stop) return;
      var t = (performance.now() - t0) / 1000;
      var gr = g.createLinearGradient(0, 0, 1920, 1080); gr.addColorStop(0, "hsl(" + ((t * 40) % 360) + ",60%,35%)"); gr.addColorStop(1, "hsl(" + ((t * 40 + 180) % 360) + ",60%,20%)");
      g.fillStyle = gr; g.fillRect(0, 0, 1920, 1080);
      for (var i = 0; i < shapes; i++) { g.fillStyle = "hsla(" + ((i * 37 + n * 11) % 360) + ",70%," + (30 + (i * 13 + n) % 50) + "%,.85)";
        g.fillRect((i * 97 + n * 23) % 1920, (i * 53 + n * 17) % 1080, 20 + (i * 7) % 90, 20 + (i * 11) % 70); }
      g.fillStyle = "#fff"; g.font = "bold 120px sans-serif"; g.fillText(t.toFixed(1) + " s", 80, 200);
      n++; requestAnimationFrame(draw);
    }
    draw();
    var vs = c.captureStream(30), ac = new AudioContext(), osc = ac.createOscillator(), dest = ac.createMediaStreamDestination();
    osc.frequency.value = 440; osc.connect(dest); osc.start();
    var stream = new MediaStream(vs.getVideoTracks().concat(dest.stream.getAudioTracks()));
    var types = ["video/mp4;codecs=avc1.640028,mp4a.40.2", "video/mp4", "video/webm;codecs=vp9,opus", "video/webm"];
    var type = types.find(function (x) { return MediaRecorder.isTypeSupported(x); });
    var rec = new MediaRecorder(stream, { mimeType: type, videoBitsPerSecond: 16000000, audioBitsPerSecond: 128000 }), parts = [];
    rec.ondataavailable = function (e) { if (e.data && e.data.size) parts.push(e.data); };
    rec.onstop = function () { stop = true; osc.stop(); ac.close(); var base = type.split(";")[0];
      ok(new File(parts, "busy-60s." + (base === "video/mp4" ? "mp4" : "webm"), { type: base })); };
    rec.onerror = function (e) { bad(e.error || new Error("recorder")); };
    rec.start(1000);
    setTimeout(function () { rec.stop(); }, seconds * 1000);
  });
};`;
/* NAMED (Dec 7 2026, MG-BB): an MP4's video track timestamps (moov > trak with a "vide" handler > mdhd timescale and stts), and the
   frame rate they give. Nothing of the page's own code is used to read them. */
function fileFps(buf) {
  if (!buf || buf.length < 16) return null;
  const u32 = o => buf.readUInt32BE(o);
  const kids = (s, e) => { const out = []; let o = s; while (o + 8 <= e) { let sz = u32(o), h = 8; const ty = buf.toString("latin1", o + 4, o + 8);
    if (sz === 1) { sz = Number(buf.readBigUInt64BE(o + 8)); h = 16; } else if (sz === 0) sz = e - o; if (sz < h || o + sz > e) break; out.push({ ty, s: o + h, e: o + sz }); o += sz; } return out; };
  const one = (l, ty) => l.find(b => b.ty === ty);
  const moov = one(kids(0, buf.length), "moov"); if (!moov) return null;
  for (const trak of kids(moov.s, moov.e).filter(b => b.ty === "trak")) {
    const mdia = one(kids(trak.s, trak.e), "mdia"); if (!mdia) continue;
    const mk = kids(mdia.s, mdia.e), hdlr = one(mk, "hdlr"), mdhd = one(mk, "mdhd"), minf = one(mk, "minf");
    if (!hdlr || buf.toString("latin1", hdlr.s + 8, hdlr.s + 12) !== "vide" || !mdhd || !minf) continue;
    const scale = buf[mdhd.s] === 1 ? u32(mdhd.s + 20) : u32(mdhd.s + 12);
    const stbl = one(kids(minf.s, minf.e), "stbl"), stts = stbl && one(kids(stbl.s, stbl.e), "stts"); if (!stts) return null;
    const deltas = []; for (let i = 0, n = u32(stts.s + 4); i < n; i++) { const c = u32(stts.s + 8 + i * 8), d = u32(stts.s + 12 + i * 8); for (let k = 0; k < c; k++) deltas.push(d); }
    const t = [0]; for (let i = 0; i + 1 < deltas.length; i++) t.push(t[i] + deltas[i]);
    const n = t.length, span = (t[n - 1] - t[0]) / scale, secs = Math.floor(span);
    const per = new Array(secs).fill(0); t.forEach(x => { const k = Math.floor(x / scale); if (k < secs) per[k]++; });
    const sorted = per.slice().sort((a, b) => a - b), q = p => sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] : 0;
    // the rate: the frames whose timestamps fall in each whole second of the file, averaged over the middle half of those seconds (a
    // second the machine stalled in, or one with a frame more, does not move it; a pass asked for 30 reads 30)
    const mid = sorted.slice(Math.floor(sorted.length / 4), Math.ceil(sorted.length * 3 / 4));
    const iqm = mid.length ? mid.reduce((a, b) => a + b, 0) / mid.length : 0;
    return { frames: n, seconds: +span.toFixed(3), mean_fps: +((n - 1) / span).toFixed(3), per_second: { min: sorted[0], median: q(0.5), p90: q(0.9), max: sorted[sorted.length - 1] }, fps: +iqm.toFixed(3) };
  }
  return null;
}
async function jobBusy() {
  const srv = await serve(), port = srv.address().port, b = await launch("chromium");
  results.browser = "chromium " + b.version();
  const ctx = await phone(b, "chromium"), sent = [];
  await stub(ctx, port, sent);
  await ctx.addInitScript(SIGNED_IN);
  await ctx.addInitScript(CR_INIT);
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  await openComposer(page, port, "");
  await page.evaluate(MAKE_BUSY);
  let t = Date.now();
  const made = await page.evaluate(() => window.__mkBusy(59.8, +(window.__shapes || 480)).then(f => { window.__busy = f; return { bytes: f.size, type: f.type }; }));
  const makeS = (Date.now() - t) / 1000;
  console.log("made the busy clip: " + (made.bytes / MB).toFixed(1) + " MB " + made.type + " in " + makeS.toFixed(1) + " s");
  t = Date.now();
  await page.evaluate(() => { const inp = document.getElementById("bfcVFile"), dt = new DataTransfer(); dt.items.add(window.__busy); inp.files = dt.files; inp.dispatchEvent(new Event("change", { bubbles: true })); });
  let st = null; const seen = [];
  while (Date.now() - t < 480000) {
    await page.waitForTimeout(500);
    st = await state(page);
    const key = st.box.replace(/\d+%/, "N%");
    if (seen[seen.length - 1] !== key) seen.push(key);
    if (/Change video/.test(st.box) || st.err) break;
  }
  const totalS = (Date.now() - t) / 1000, R = await page.evaluate(() => window.__R);
  const info = R.plans[0] || {}, p1 = R.runs[0], p2 = R.runs[1];
  results.busy = { input: { mb: +(made.bytes / MB).toFixed(2), type: made.type, codec: info.codec, make_s: makeS }, passes: R.runs.map(x => ({ L: x.L, s: x.ms / 1000, out: x.out, error: x.error })), total_s: totalS, screens: seen, end: st };
  console.log(JSON.stringify(results.busy, null, 1));
  check("busy 60 s 1080p clip (" + (made.bytes / MB).toFixed(1) + " MB): the first pass comes out over 15 MB, so a second pass runs (\"Preparing your video, almost there\")",
    !!p1 && !!p1.out && p1.out.bytes > LIMITS.max_bytes && !!p2 && seen.some(x => /^Preparing your video, almost there N%$/.test(x)), JSON.stringify([results.busy.passes, seen]));
  /* NAMED (Dec 7 2026, MG-BB): the frame rate is read from each pass's own output file (its video track's timestamps), not from
     comparing the two passes' frame counts, which move with machine load (0.790 to 0.828 across CB8, FL1 and MG-B, untouched code too).
     BEFORE: kept = p2.out.frames / p1.out.frames, and the check asked Math.abs(kept - 0.8) <= 0.01 and frames / seconds <= 24.05. */
  const put2 = sent.find(x => x.p === "/clip");
  const file1 = await page.evaluate(async () => { const b = window.__R.runs[0] && window.__R.runs[0].blob; if (!b) return null; const a = new Uint8Array(await b.arrayBuffer()); let s = ""; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); });
  const fps1 = fileFps(file1 ? Buffer.from(file1, "base64") : null), fps2 = fileFps(put2 && put2.body);
  results.busy.fps = { first: fps1, second: fps2 };
  console.log("frame rates from the files: " + JSON.stringify(results.busy.fps));
  check("...the second pass is asked for 24 fps, and its output file's timestamps give " + (fps2 ? fps2.fps : "?") + " fps (23.5 to 24.5; never over 25 in any second: " + (fps2 ? fps2.per_second.max : "?") +
    "); the first pass's give " + (fps1 ? fps1.fps : "?") + " (29.5 to 30.5)",
    !!p2 && p2.L.fps === 24 && !!p2.out && p2.out.fps === 24 && !!fps2 && fps2.fps >= 23.5 && fps2.fps <= 24.5 && fps2.per_second.max <= 25 && !!fps1 && fps1.fps >= 29.5 && fps1.fps <= 30.5,
    JSON.stringify([fps1, fps2, p1 && p1.out, p2 && p2.out]));
  check("...the second pass lands at or under 15 MB and at most 720p, then ready with Post free (" + (p2 && p2.out ? (p2.out.bytes / MB).toFixed(2) + " MB, " + p2.out.w + "x" + p2.out.h : "?") + ")",
    !!p2 && !!p2.out && p2.out.bytes <= LIMITS.max_bytes && Math.min(p2.out.w, p2.out.h) <= 720 && /Change video/.test(st.box) && st.post === false, JSON.stringify([p2, st]));
  const put = sent.find(x => x.p === "/clip");
  const srvr = put && put.body && p2 && p2.out ? await serverCheck(put.body, p2.out.ms, p2.out.w, p2.out.h) : null;
  check("...the server accepts the uploaded second pass (checkClip)", !!srvr && srvr.ok, JSON.stringify(srvr));
  check("...no page error", errors.length === 0, errors.join(" | "));
  await ctx.close(); await b.close(); srv.close();
}

/* ── MAKE: the test clips ── */
async function jobMake() {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve(), port = srv.address().port, b = await launch("chromium"), sent = [];
  const ctx = await b.newContext();
  await stub(ctx, port, sent);
  const page = await ctx.newPage();
  await page.goto("http://127.0.0.1:" + port + "/robots.txt");
  await page.addScriptTag({ url: "/scripts/bf-video-shrink.js" });
  const specs = [
    { name: "h264-1080p-20s", codec: "avc1.640028", entry: "avc1", bitrate: 10e6, shapes: 300, both: true },
    { name: "hevc-1080p-20s", codec: "hvc1.1.6.L120.90", entry: "hvc1", bitrate: 10e6, shapes: 300, both: true },
    { name: "h264-10mb-20s", codec: "avc1.640028", entry: "avc1", bitrate: 4.15e6, shapes: 24, both: false },
    { name: "hevc-10mb-20s", codec: "hvc1.1.6.L120.90", entry: "hvc1", bitrate: 4.8e6, shapes: 24, both: false }
  ];
  results.made = [];
  for (const spec of specs) {
    const t0 = Date.now();
    const r = await page.evaluate(async (spec) => {
      const W = 1920, H = 1080, FPS = 30, N = 20 * FPS, hevc = spec.entry === "hvc1";
      const cfg = Object.assign({ codec: spec.codec, width: W, height: H, bitrate: spec.bitrate, framerate: FPS }, hevc ? { hevc: { format: "hevc" } } : { avc: { format: "avc" } });
      const sup = await VideoEncoder.isConfigSupported(cfg).catch(e => ({ supported: false, err: String(e) }));
      if (!sup.supported) return { unsupported: true };
      const c = new OffscreenCanvas(W, H), g = c.getContext("2d");
      const vt = { kind: "video", timescale: 1000000, deltas: [], sizes: [], sync: [], data: [], width: W, height: H, avcC: null };
      let err = null;
      const enc = new VideoEncoder({ output(ch, meta) { if (meta && meta.decoderConfig && meta.decoderConfig.description && !vt.avcC) vt.avcC = new Uint8Array(meta.decoderConfig.description);
        const u = new Uint8Array(ch.byteLength); ch.copyTo(u); vt.data.push(u); vt.sizes.push(u.length); vt.deltas.push(Math.round(1e6 / FPS)); if (ch.type === "key") vt.sync.push(vt.sizes.length); }, error(e) { err = String(e); } });
      enc.configure(cfg);
      let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
      const shapes = Array.from({ length: spec.shapes }, () => ({ x: rnd() * W, y: rnd() * H, r: 10 + rnd() * 60, dx: (rnd() - .5) * 30, dy: (rnd() - .5) * 30, h: rnd() * 360 }));
      for (let i = 0; i < N; i++) {
        g.fillStyle = "hsl(" + (i % 360) + ",40%,20%)"; g.fillRect(0, 0, W, H);
        for (const s of shapes) { s.x = (s.x + s.dx + W) % W; s.y = (s.y + s.dy + H) % H; g.fillStyle = "hsl(" + ((s.h + i * 3) % 360) + ",80%,55%)"; g.beginPath(); g.arc(s.x, s.y, s.r, 0, 6.283); g.fill(); }
        g.fillStyle = "#fff"; g.font = "bold 90px sans-serif"; g.fillText("frame " + i, 60, 140);
        const f = new VideoFrame(c, { timestamp: Math.round(i * 1e6 / FPS) });
        enc.encode(f, { keyFrame: i % 60 === 0 }); f.close();
        while (enc.encodeQueueSize > 8) await new Promise(r => setTimeout(r, 2));
      }
      await enc.flush(); enc.close();
      if (err) return { err };
      const rate = 48000, ch = 2, at = { kind: "audio", timescale: rate, deltas: [], sizes: [], data: [], sampleRate: rate, channels: ch, asc: null };
      const aenc = new AudioEncoder({ output(c2, meta) { if (meta && meta.decoderConfig && meta.decoderConfig.description && !at.asc) at.asc = new Uint8Array(meta.decoderConfig.description);
        const u = new Uint8Array(c2.byteLength); c2.copyTo(u); at.data.push(u); at.sizes.push(u.length); at.deltas.push(1024); }, error(e) { err = String(e); } });
      aenc.configure({ codec: "mp4a.40.2", sampleRate: rate, numberOfChannels: ch, bitrate: 128000 });
      const total = rate * 20, step = 4096;
      for (let i = 0; i < total; i += step) { const n = Math.min(step, total - i), pl = new Float32Array(n * ch);
        for (let k = 0; k < n; k++) { const v = 0.2 * Math.sin(2 * Math.PI * 440 * (i + k) / rate); pl[k] = v; pl[n + k] = v; }
        const d = new AudioData({ format: "f32-planar", sampleRate: rate, numberOfFrames: n, numberOfChannels: ch, timestamp: Math.round(i * 1e6 / rate), data: pl }); aenc.encode(d); d.close(); }
      await aenc.flush(); aenc.close();
      if (!at.asc) at.asc = new Uint8Array([0x11, 0x90]);
      const bytes = BFVideoShrink.mp4([vt, at], 20000);
      const find = (s, from) => { const a = [...s].map(x => x.charCodeAt(0)); outer: for (let i = from || 0; i < bytes.length - 4; i++) { for (let j = 0; j < 4; j++) if (bytes[i + j] !== a[j]) continue outer; return i; } return -1; };
      if (hevc) { const a = find("avc1", 40), b2 = find("avcC", a); bytes.set([0x68, 0x76, 0x63, 0x31], a); bytes.set([0x68, 0x76, 0x63, 0x43], b2); }   // the HEVC sample entry and its record
      const mov = bytes.slice(); mov.set([0x71, 0x74, 0x20, 0x20], 8); mov.set([0x71, 0x74, 0x20, 0x20], 16);   // ftyp "qt  ": a QuickTime .mov
      const b64 = u => { let s = ""; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
      return { mp4: b64(bytes), mov: b64(mov), frames: vt.sizes.length };
    }, spec);
    if (r.unsupported || r.err) { check(spec.name + ": made", false, r.err || "this Chromium cannot encode " + spec.codec); continue; }
    const mov = Buffer.from(r.mov, "base64");
    fs.writeFileSync(path.join(OUT, spec.name + ".mov"), mov);
    if (spec.both) fs.writeFileSync(path.join(OUT, spec.name + ".mp4"), Buffer.from(r.mp4, "base64"));
    let codec = null; const rd = MV.durationReader({ onMoov: x => { codec = PV.videoCodec(x); } }); rd.push(mov);
    const row = { name: spec.name, mb: +(mov.length / MB).toFixed(2), frames: r.frames, codec, ms: rd.result(), sniff: MV.sniffVideo(mov.subarray(0, 64)), make_s: (Date.now() - t0) / 1000 };
    results.made.push(row);
    console.log("  " + JSON.stringify(row));
    check(spec.name + ": made, 20 s, " + spec.entry + (spec.both ? "" : ", 15 MB or less (the as-is test)"), codec === spec.entry && row.ms === 20000 && row.sniff === "mov" && (spec.both || mov.length <= LIMITS.max_bytes), JSON.stringify(row));
  }
  check("make: nothing left the machine", !sent.some(x => x.blocked), JSON.stringify(sent.filter(x => x.blocked)));
  await b.close(); srv.close();
}

/* ── NAMED (Dec 2 2026, CB8): THE SOUND JOB ── */
const MF = require("./_movFixture");
const SOUND_CLIPS = [
  { f: "snd-hevc-1080p-20s.mov", codec: "hvc1.1.6.L120.90", entry: "hvc1", bitrate: 10e6, shapes: 300, sound: true, meta: true, way: "webcodecs" },
  { f: "snd-h264-1080p-20s.mov", codec: "avc1.640028", entry: "avc1", bitrate: 10e6, shapes: 300, sound: true, way: "webcodecs" },
  { f: "snd-h264-10mb-20s.mov", codec: "avc1.640028", entry: "avc1", bitrate: 3.9e6, shapes: 24, sound: true, way: "as_is" },
  { f: "snd-h264-nosound-20s.mov", codec: "avc1.640028", entry: "avc1", bitrate: 10e6, shapes: 300, sound: false, way: "webcodecs" }
];
async function jobSoundMake() {
  fs.mkdirSync(OUT, { recursive: true });
  const srv = await serve(), port = srv.address().port, b = await launch("chromium"), sent = [];
  const ctx = await b.newContext();
  await stub(ctx, port, sent);
  const page = await ctx.newPage();
  await page.goto("http://127.0.0.1:" + port + "/robots.txt");
  results.browser = "chromium " + b.version(); results.made = [];
  for (const spec of SOUND_CLIPS.filter(c => !process.env.CLIPS || process.env.CLIPS.split(",").indexOf(c.f) !== -1)) {
    const t0 = Date.now();
    const r = await page.evaluate(async (spec) => {
      const W = 1920, H = 1080, FPS = 30, N = 20 * FPS, hevc = spec.entry === "hvc1";
      const cfg = Object.assign({ codec: spec.codec, width: W, height: H, bitrate: spec.bitrate, framerate: FPS }, hevc ? { hevc: { format: "hevc" } } : { avc: { format: "avc" } });
      const sup = await VideoEncoder.isConfigSupported(cfg).catch(e => ({ supported: false }));
      if (!sup.supported) return { unsupported: true };
      const c = new OffscreenCanvas(W, H), g = c.getContext("2d"), vparts = [], vsizes = [], keys = [];
      let desc = null, err = null;
      const enc = new VideoEncoder({ output(ch, meta) { if (meta && meta.decoderConfig && meta.decoderConfig.description && !desc) desc = new Uint8Array(meta.decoderConfig.description);
        const u = new Uint8Array(ch.byteLength); ch.copyTo(u); vparts.push(u); vsizes.push(u.length); if (ch.type === "key") keys.push(vsizes.length); }, error(e) { err = String(e); } });
      enc.configure(cfg);
      let seed = 11; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
      const shapes = Array.from({ length: spec.shapes }, () => ({ x: rnd() * W, y: rnd() * H, r: 10 + rnd() * 60, dx: (rnd() - .5) * 30, dy: (rnd() - .5) * 30, h: rnd() * 360 }));
      for (let i = 0; i < N; i++) {
        g.fillStyle = "hsl(" + (i % 360) + ",40%,20%)"; g.fillRect(0, 0, W, H);
        for (const s of shapes) { s.x = (s.x + s.dx + W) % W; s.y = (s.y + s.dy + H) % H; g.fillStyle = "hsl(" + ((s.h + i * 3) % 360) + ",80%,55%)"; g.beginPath(); g.arc(s.x, s.y, s.r, 0, 6.283); g.fill(); }
        g.fillStyle = "#fff"; g.font = "bold 90px sans-serif"; g.fillText("frame " + i, 60, 140);
        const f = new VideoFrame(c, { timestamp: Math.round(i * 1e6 / FPS) });
        enc.encode(f, { keyFrame: i % 60 === 0 }); f.close();
        while (enc.encodeQueueSize > 8) await new Promise(r => setTimeout(r, 2));
      }
      await enc.flush(); enc.close();
      const aparts = [], asizes = []; let asc = null;
      if (spec.sound) {
        const rate = 48000, ch = 2;
        const aenc = new AudioEncoder({ output(c2, meta) { if (meta && meta.decoderConfig && meta.decoderConfig.description && !asc) asc = new Uint8Array(meta.decoderConfig.description);
          const u = new Uint8Array(c2.byteLength); c2.copyTo(u); aparts.push(u); asizes.push(u.length); }, error(e) { err = String(e); } });
        aenc.configure({ codec: "mp4a.40.2", sampleRate: rate, numberOfChannels: ch, bitrate: 128000 });
        const total = rate * 20, step = 4096;
        for (let i = 0; i < total; i += step) { const n = Math.min(step, total - i), pl = new Float32Array(n * ch);
          for (let k = 0; k < n; k++) { const v = 0.5 * Math.sin(2 * Math.PI * 440 * (i + k) / rate); pl[k] = v; pl[n + k] = v; }
          const d = new AudioData({ format: "f32-planar", sampleRate: rate, numberOfFrames: n, numberOfChannels: ch, timestamp: Math.round(i * 1e6 / rate), data: pl }); aenc.encode(d); d.close(); }
        await aenc.flush(); aenc.close();
      }
      if (err) return { err };
      const b64 = parts => { let n = 0; parts.forEach(p => { n += p.length; }); const all = new Uint8Array(n); let at = 0; parts.forEach(p => { all.set(p, at); at += p.length; });
        let s = ""; for (let i = 0; i < all.length; i += 0x8000) s += String.fromCharCode.apply(null, all.subarray(i, i + 0x8000)); return btoa(s); };
      return { v: b64(vparts), vsizes, keys, desc: b64([desc]), a: b64(aparts), asizes, asc: asc ? b64([asc]) : null };
    }, spec);
    if (r.unsupported || r.err) { check(spec.f + ": made", false, r.err || "this Chromium cannot encode " + spec.codec); continue; }
    const split = (b64, sizes) => { const all = Buffer.from(b64, "base64"), out = []; let at = 0; sizes.forEach(n => { out.push(all.subarray(at, at + n)); at += n; }); return out; };
    const tracks = [{ handler: "vide", entry: MF.videoEntry(spec.entry, 1920, 1080, spec.entry === "hvc1" ? "hvcC" : "avcC", Buffer.from(r.desc, "base64")), timescale: 600,
      deltas: r.vsizes.map(() => 20), sizes: r.vsizes, data: split(r.v, r.vsizes), sync: r.keys, width: 1920, height: 1080 }];
    if (spec.sound) tracks.push({ handler: "soun", entry: MF.mp4aEntry({ version: 1, channels: 2, rate: 48000, asc: r.asc ? Buffer.from(r.asc, "base64") : MF.ascFor(48000, 2) }), timescale: 48000,
      deltas: r.asizes.map(() => 1024), sizes: r.asizes, data: split(r.a, r.asizes) });
    if (spec.meta) tracks.push({ handler: "meta", entry: MF.mebxEntry(), timescale: 600, deltas: [12000], sizes: [12], data: [Buffer.alloc(12, 1)] });
    const mov = MF.buildMov({ tracks });
    fs.writeFileSync(path.join(OUT, spec.f), mov);
    const back = MF.readTracks(mov), sn = back.find(t => t.handler === "soun");
    const row = { name: spec.f, mb: +(mov.length / MB).toFixed(2), video: back[0].entry, frames: back[0].sizes.length, sound: sn ? sn.entry + ", " + sn.sizes.length + " samples" : "none",
      traks: back.map(t => t.handler).join(","), make_s: (Date.now() - t0) / 1000 };
    results.made.push(row);
    console.log("  " + JSON.stringify(row));
    check(spec.f + ": made (" + row.mb + " MB, " + row.traks + ", " + row.sound + ")", back[0].entry === spec.entry && !!sn === spec.sound && (spec.way !== "as_is" || mov.length <= LIMITS.max_bytes), JSON.stringify(row));
  }
  check("soundmake: nothing left the machine", !sent.some(x => x.blocked), JSON.stringify(sent.filter(x => x.blocked)));
  await ctx.close(); await b.close(); srv.close();
}
/* the uploaded file, read in a page of its own: decoded (peak, RMS) and played unmuted through an analyser for 3 s */
async function hear(b, port, buf) {
  const ctx = await b.newContext(), page = await ctx.newPage();
  await page.goto("http://127.0.0.1:" + port + "/robots.txt");
  const r = await page.evaluate(async (b64) => {
    const bin = atob(b64), bytes = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const out = {};
    try {
      const ab = await new OfflineAudioContext(2, 48000, 48000).decodeAudioData(bytes.buffer.slice(0));
      let peak = 0, sum = 0, n = 0; const from = Math.floor(ab.sampleRate * 0.2), to = ab.length - Math.floor(ab.sampleRate * 0.2);
      for (let c = 0; c < ab.numberOfChannels; c++) { const d = ab.getChannelData(c); for (let i = from; i < to; i++) { const x = Math.abs(d[i]); if (x > peak) peak = x; sum += d[i] * d[i]; n++; } }
      Object.assign(out, { decoded: true, channels: ab.numberOfChannels, seconds: +ab.duration.toFixed(3), peak: +peak.toFixed(4), rms: +Math.sqrt(sum / Math.max(1, n)).toFixed(4) });
    } catch (e) { Object.assign(out, { decoded: false, error: String(e && e.name) }); }
    const v = document.createElement("video"); v.src = URL.createObjectURL(new Blob([bytes], { type: "video/mp4" })); v.playsInline = true; v.muted = false; v.volume = 1; document.body.appendChild(v);
    const ac = new AudioContext(); await ac.resume();
    const src = ac.createMediaElementSource(v), an = ac.createAnalyser(); an.fftSize = 2048; src.connect(an); an.connect(ac.destination);
    let playErr = null; try { await v.play(); } catch (e) { playErr = String(e); }
    await new Promise(r => setTimeout(r, 300));
    const d = new Float32Array(an.fftSize); let peak = 0, sum = 0, n = 0; const t0 = performance.now();
    while (performance.now() - t0 < 3000) { await new Promise(r => setTimeout(r, 50)); an.getFloatTimeDomainData(d); for (const x of d) { if (Math.abs(x) > peak) peak = Math.abs(x); sum += x * x; n++; } }
    out.played = { playErr, t: +v.currentTime.toFixed(2), muted: v.muted, peak: +peak.toFixed(4), rms: +Math.sqrt(sum / Math.max(1, n)).toFixed(4), audioBytes: v.webkitAudioDecodedByteCount };
    v.pause(); ac.close();
    return out;
  }, Buffer.from(buf).toString("base64"));
  await ctx.close();
  return r;
}
const REFUSE_DECODE = `(() => { window.__decodes = 0; const D = BaseAudioContext.prototype.decodeAudioData;
  BaseAudioContext.prototype.decodeAudioData = function (buf, ok, bad) { window.__decodes++;
    if (window.__refuseDecode) { const e = new DOMException("refused for the check", "EncodingError"); if (bad) setTimeout(() => bad(e), 0); return Promise.reject(e); }
    return D.apply(this, arguments); }; })();`;
async function soundRun(b, port, file, mime, refuse) {
  const ctx = await phone(b, "chromium"), sent = [];
  await stub(ctx, port, sent);
  await ctx.addInitScript(SIGNED_IN);
  await ctx.addInitScript(CR_INIT);
  await ctx.addInitScript(REFUSE_DECODE);
  if (refuse) await ctx.addInitScript("window.__refuseDecode = true;");
  const page = await ctx.newPage(), errors = [];
  page.on("pageerror", e => errors.push(String(e)));
  await openComposer(page, port, "&vlog=1");
  const t0 = Date.now(), seen = [];
  if (file) await page.setInputFiles("#bfcVFile", { name: path.basename(file), mimeType: mime, buffer: fs.readFileSync(file) });
  else {
    await page.evaluate(MAKE_BUSY);
    await page.evaluate(() => window.__mkBusy(59.8, 480).then(f => { window.__busy = f; }));
    await page.evaluate(() => { const inp = document.getElementById("bfcVFile"), dt = new DataTransfer(); dt.items.add(window.__busy); inp.files = dt.files; inp.dispatchEvent(new Event("change", { bubbles: true })); });
  }
  let st = null;
  while (Date.now() - t0 < (file ? 240000 : 500000)) {
    await page.waitForTimeout(250);
    st = await state(page);
    const key = st.box.replace(/\d+%/, "N%");
    if (seen[seen.length - 1] !== key) seen.push(key);
    if (/Change video/.test(st.box) || st.err) break;
  }
  const R = await page.evaluate(() => window.__R), decodes = await page.evaluate(() => window.__decodes);
  const log = await page.evaluate(() => Array.from(document.querySelectorAll("#bfcVLog li")).map(l => l.textContent));
  await ctx.close();
  return { ms: Date.now() - t0, end: st, seen, R, log, decodes, errors, asked: sent.filter(x => x.p === "/api/posts/video/upload-url").map(x => x.body), put: sent.find(x => x.p === "/clip") };
}
async function jobSound() {
  const busy = (process.env.CLIPS || "") === "busy";
  const runs = busy ? [{ f: null, label: "busy 60 s 1080p (recorded in the page, 440 Hz tone)", sound: true, way: "webcodecs" }]
    : SOUND_CLIPS.map(c => ({ f: c.f, label: c.f, sound: c.sound, way: c.way }))
      .concat([{ f: SOUND_CLIPS[0].f, label: SOUND_CLIPS[0].f + " with decodeAudioData refused", sound: true, way: "webcodecs", refuse: true }])
      .filter(c => !process.env.CLIPS || process.env.CLIPS.split(",").some(x => x === c.f || x === c.label));
  const srv = await serve(), port = srv.address().port, b = await launch("chromium");
  results.browser = "chromium " + b.version(); results.sound = [];
  console.log("Chromium " + b.version() + ", 390 x 844, sound clips from " + OUT);
  for (const c of runs) {
    const file = c.f ? path.join(OUT, c.f) : null;
    if (file && !fs.existsSync(file)) { check(c.label + ": the clip exists (run the soundmake job first)", false, file); continue; }
    const inBuf = file ? fs.readFileSync(file) : null;
    const r = await soundRun(b, port, file, "video/quicktime", !!c.refuse);
    const run = r.R.runs[r.R.runs.length - 1], plan = r.R.plans[0] || {}, asked = r.asked[r.asked.length - 1] || {};
    const way = run ? run.out && run.out.path : plan.action;
    const up = r.put && r.put.body ? r.put.body : null;
    const tr = up ? (MF.readTracks(up) || []) : [], sn = tr.filter(t => t.handler === "soun");
    const heard = up ? await hear(b, port, up) : null;
    const src = inBuf ? (MF.readTracks(inBuf) || []).find(t => t.handler === "soun") : null;
    const row = { clip: c.label, in_mb: inBuf ? +(inBuf.length / MB).toFixed(2) : null, plan: plan.action, way, passes: r.R.runs.map(x => ({ L: x.L, s: x.ms / 1000, out: x.out, error: x.error })),
      upload_mb: up ? +(up.length / MB).toFixed(2) : null, traks: tr.map(t => t.handler + ":" + t.entry).join(","), sound_samples: sn[0] ? sn[0].sizes.length : 0, source_samples: src ? src.sizes.length : null,
      decoded: heard, total_s: +(r.ms / 1000).toFixed(1), decodeAudioData_calls: r.decodes, vlog: r.log.filter(l => /^(boxes|sound|webcodecs|recorder|plan|upload|ready) /.test(l)) };
    results.sound.push(row);
    console.log("  " + c.label + ": " + JSON.stringify({ way, upload_mb: row.upload_mb, traks: row.traks, samples: row.sound_samples, decoded: heard && { peak: heard.peak, rms: heard.rms, s: heard.seconds }, played: heard && heard.played && { peak: heard.played.peak, rms: heard.played.rms }, s: row.total_s }));
    const ready = /Change video/.test(r.end.box) && !r.end.err && r.end.post === false;
    check(c.label + ": ends ready by " + c.way + " in " + row.total_s + " s", ready && way === c.way, JSON.stringify([r.end, row.passes, r.seen]));
    if (c.sound) {
      check(c.label + ": the uploaded file keeps its sound: an mp4a trak (" + row.sound_samples + " samples), decoded peak " + (heard && heard.peak) + " and RMS " + (heard && heard.rms) + " (over 0.3 and 0.2)",
        sn.length === 1 && sn[0].entry === "mp4a" && !!heard && heard.decoded && heard.peak > 0.3 && heard.rms > 0.2, JSON.stringify([row.traks, heard]));
      check(c.label + ": played unmuted through an analyser for 3 s: peak " + (heard && heard.played.peak) + ", RMS " + (heard && heard.played.rms),
        !!heard && heard.played.peak > 0.3 && heard.played.rms > 0.2 && heard.played.muted === false, JSON.stringify(heard && heard.played));
      if (c.way === "webcodecs" && src) check(c.label + ": the camera's AAC copied as it is (\"sound copied, mp4a, " + src.sizes.length + " samples\"), no decodeAudioData (" + r.decodes + " calls)",
        r.log.some(l => /^sound · \d+ ms · copied, mp4a, \d+ samples$/.test(l)) && r.decodes === 0 && sn[0].samples.every((x, i) => x.equals(src.samples[i])), JSON.stringify(r.log));
      if (c.way === "as_is") check(c.label + ": sent as it is: the original's own bytes, its sound trak with it", !!up && up.equals(inBuf), "");
    } else {
      check(c.label + ": a clip with no sound stays video only (one vide trak), and posts", tr.length === 1 && tr[0].handler === "vide" && ready, row.traks);
    }
    if (!busy && !c.sound) check(c.label + ": the step log says the boxes have no sound (\"sound false\")", r.log.some(l => /^boxes · \d+ ms · .*, sound false$/.test(l)), JSON.stringify(r.log));
    if (c.sound && c.f) check(c.label + ": the step log says the boxes have sound (\"sound true mp4a\")", r.log.some(l => /^boxes · \d+ ms · .*, sound true mp4a$/.test(l)), JSON.stringify(r.log));
    /* the clip with no sound track: Chromium's callback-form decodeAudioData also returns a promise, which rejects unhandled
       ("EncodingError: Unable to decode audio data", shown in a bare page with no BizForce code); decodeSound's line is c31c075's
       unchanged, so that one error is named here, not hidden, and nothing else is let through */
    const known = c.sound ? [] : ["EncodingError: Unable to decode audio data"];
    const other = r.errors.filter(e => known.indexOf(e) === -1);
    check(c.label + ": no page error" + (known.length ? " (beyond Chromium's own unhandled decodeAudioData rejection for a file with no sound: " + r.errors.length + ")" : ""), other.length === 0, r.errors.join(" | "));
  }
  await b.close(); srv.close();
}

(async () => {
  // NAMED (Dec 2 2026, CB8): soundmake and sound added
  const jobs = { make: jobMake, webkit: jobWebkit, clips: jobClips, busy: jobBusy, soundmake: jobSoundMake, sound: jobSound };
  if (!jobs[JOB]) { console.error("usage: node scripts/browserCheckVideoIos.js make|webkit|clips|busy|soundmake|sound"); process.exit(2); }
  if (!fs.existsSync(path.join(FE, "compose.html"))) { console.error("no frontend at " + FE + " (BIZFORCE_FRONTEND_DIR)"); process.exit(2); }
  fs.mkdirSync(OUT, { recursive: true });
  await jobs[JOB]();
  results.fails = fails;
  fs.writeFileSync(path.join(OUT, "video-ios-" + JOB + ".json"), JSON.stringify(results, (k, v) => (k === "body" && Buffer.isBuffer(v) ? undefined : v), 1));
  console.log(fails ? fails + " FAILED" : "ALL PASSED (" + results.checks.length + ")");
  process.exit(fails ? 1 : 0);
})().catch(e => { console.error("ERR", e && e.stack || e); process.exit(1); });
