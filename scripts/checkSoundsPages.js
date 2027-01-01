"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkSoundsPages.js - MUSIC 2026-12-31: music and sounds as a member sees and hears them (scripts/bf-sounds.js, sound.html and the
   feed, New video, the Live, Upload Track), in a headless browser over the in-memory world (scripts/_pifxWorld.js) and the real
   lib/sounds.js, lib/posts.js and lib/liveRoom.js. The server's rules are checkSounds.js. BEFORE: none.

      O  the switch off: nothing new on a post, in New video or on a Live; the sound page says so; Upload Track's boxes are there
      P  a post: the line, its place, its words; nothing in the right column moves; the line opens the page; reduced motion
      Y  hearing it: the clip and the sound within 80 ms over 3 loops, each at its saved volume, silent until the button
      A  New video: Add sound, its two sheets (X, a tap outside, Back, Escape), My sounds, search, the trim, the chosen one, ?sound=
      S  the sound's page: the credit, the cover, the grid, Use this sound, the report; removed
      L  a Live: Music in Tools, the sheet, what the encoder hears, the credit for host and viewers, Stop, the end; the guests' mix
      U  Upload Track: Save off until the rights are ticked; an older track asks when it is edited
      G  Spanish, Arabic and Chinese: every word of it, names as they are; Arabic from the right, nothing off the screen
      F  the files: kept offline, Back knows the sheets
   No network: the files come from a stand-in host in this process. SHOTS=<folder> keeps pictures; ENGINE=webkit runs Safari's engine.
   PART=O,P,... runs only those; MUTATE=<name> applies one mutation (its first letter is its part).
   ═══════════════════════════════════════════════════════════════════════════ */
const path = require("path"), H = require("./_p21Harness");
if (process.env.ENGINE === "webkit") { const pw = require("playwright"), wk = pw.webkit; pw.chromium.launch = async () => { const b = await wk.launch({ headless: true }), make = b.newContext.bind(b); b.newContext = async o => { const c = await make(o); await c.addInitScript(() => { if (!navigator.mediaDevices) Object.defineProperty(navigator, "mediaDevices", { value: {}, configurable: true }); }); return c; }; return b; }; }   // this engine has no camera here, and the world's stand-in needs the object
const BS = "scripts/bf-sounds.js", FD = "scripts/bf-feed.js", CO = "scripts/bf-composer.js", LV = "scripts/bf-live.js", BK = "scripts/bf-back.js", SP = "sound.html", PR = "profile.html", CP = "compose.html", SW = "sw.js";
const MUTATIONS = {
  "o-row-always": [[CO, `if (info.sounds === true && isVideo) soundRow();`, `if (isVideo) soundRow();`]],
  "o-live-always": [[LV, `if (type === "hello" && d && d.sounds === true) musicHello(C, d);`, `if (type === "hello" && d) musicHello(C, d);`]],
  "p-no-line": [[FD, `if (p.sound) soundLine(el, p);`, ``]],
  "p-no-license": [[BS, `esc(s.artist) + " &middot; " + esc(s.license_label) + "</span>"; }`, `esc(s.artist) + "</span>"; }`]],
  "p-line-dead": [[BS, `<a class="sn-line" href="' + esc(pageOf(s)) + '"`, `<a class="sn-line"`]],
  "p-always-moving": [[BS, `.sn-disc,.sn-run{animation:none!important}`, ``]],
  "y-no-step": [[BS, `if (!this.src || Math.abs(off) > DRIFT) this.place();`, `if (!this.src) this.place();`], [BS, `off = (this.vid.currentTime + 0.01) % this.buf.duration`, `off = (this.vid.currentTime + 0.21) % this.buf.duration`]],
  "y-from-the-top": [[BS, `at = Math.round(startMs / 1000 * full.sampleRate), part`, `at = 0, part`]],
  "y-clip-loud": [[BS, `this.failed ? 1 : clip / 100`, `1`]],
  "y-music-loud": [[BS, `if (this.gain) this.gain.gain.value = music / 100;`, `if (this.gain) this.gain.gain.value = 1;`]],
  "y-plays-by-itself": [[FD, `if (!video.sound || !s || !B || !vid || video.active !== box) return;`, `if (!s || !B || !vid || video.active !== box) return;`]],
  "a-x-dead": [[BS, `if (k === "close") s._close();`, `if (k === "close") return;`]],
  "a-outside-dead": [[BS, `d.addEventListener("click", s._close);`, ``]],
  "a-escape-dead": [[BS, `if (e.key === "Escape") { e.stopPropagation(); s._close(); }`, ``]],
  "a-back-leaves": [[BK, `["#snSheet", "[data-sn=close],[data-sn=back]"],`, ``]],
  "a-not-sent": [[CO, `sound: (sounds && sounds.value()) || undefined`, `sound: undefined`]],
  "a-start-lost": [[BS, `start_ms: chosen.start_ms, clip_volume: chosen.clip_volume`, `start_ms: 0, clip_volume: chosen.clip_volume`]],
  "a-window-wrong": [[BS, `w = Math.min(W, W * lenMs / total)`, `w = Math.min(W, W * 30000 / total)`]],
  "a-link-ignored": [[CO, `if (opts.sound) sounds.use(opts.sound);`, ``]],
  "s-no-credit": [[SP, ` + B.esc(c.line) + `, ` + "" + `]],
  "s-two-songs": [[BS, `stop(); hush();`, `stop();`]],
  "s-report-blank": [[SP, `"/copyright.html?where=" + encodeURIComponent("https://bizforceai.net/sound.html?id=" + s.id)`, `"/copyright.html"`]],
  "s-use-anyones": [[SP, `if (!r.body.can_use) $("snUse").style.display = "none";`, ``], [SP, `$("snUse").hidden = !r.body.can_use;`, ``]],
  "s-name-as-code": [[SP, `$("snTitle2").textContent = s.title;`, `$("snTitle2").innerHTML = s.title;`]],
  "l-not-heard": [[BS, `this.gain.connect(h.proc);`, ``]],
  "l-no-volume": [[BS, `LiveMusic.prototype.volume = function (v) { this.vol = v; if (this.gain) this.gain.gain.value = v / 100; };`, `LiveMusic.prototype.volume = function (v) { this.vol = v; };`]],
  "l-no-credit": [[BS, `me.draw(); nowLine(s);`, `me.draw();`], [LV, `else B.nowLine(m || null, null);`, ``]],
  "l-plays-after": [[LV, `if (S.host && S.host.music) { S.host.music.stop(true); S.host.music = null; }`, ``]],
  "l-stop-dead": [[BS, `if (k === "stop") me.stop();`, ``]],
  "u-save-open": [[PR, `b.disabled=!ok;`, ``]],
  "u-old-not-asked": [[PR, `document.getElementById("snOwn").checked=!!(had&&had.rights_confirmed_at);`, `document.getElementById("snOwn").checked=!!had;`]],
  "g-sentence-cut": [[BS, `Drag to pick the " + secs + " seconds that play with your clip.`, `Drag to pick the </span>" + secs + "<span> seconds that play with your clip.`]],
  "g-at-loose": [[PR, `.appendChild(document.createElement("bdi")).textContent="@"+handle;`, `.appendChild(document.createTextNode("@"+handle));`]],
  "g-wave-mirrored": [[BS, `cursor:grab;direction:ltr}`, `cursor:grab}.sn-wave{transform:none}[dir=rtl] .sn-win{left:auto!important;right:0}`]],
  "f-not-kept": [[SW, `"/scripts/bf-sounds.js",`, ``]]
};
const T = H.setup(__filename, MUTATIONS, [BS, FD, CO, LV, BK, SP, PR, CP, SW]);
const { finish, J, MUTATE, FILES } = T;
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T), { ME, OTHER, V4, S1, u, sleep } = P;
const SO = T.libRequire("./lib/sounds"), PO = T.libRequire("./lib/posts"), PV = T.libRequire("./lib/postVideos");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["F", "O", "P", "Y", "A", "S", "L", "U", "G"];
const WK = process.env.ENGINE === "webkit";
const until = async (fn, ms) => { for (let i = 0; i < (ms || 8000) / 80; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(80); } return false; };

/* ── the files: a clip of 4 s with four clicks; a song with the same four clicks at 0:42; a song that is one steady note ── */
const RATE = 8000, CLICKS = [0.5, 1.3, 2.6, 3.1], MEDIA = "https://media.example.test", R2 = "https://acct.r2.cloudflarestorage.com";
function wav(secs, at) { const n = Math.round(secs * RATE), b = Buffer.alloc(44 + n * 2); b.write("RIFF", 0); b.writeUInt32LE(36 + n * 2, 4); b.write("WAVEfmt ", 8); b.writeUInt32LE(16, 16); b.writeUInt16LE(1, 20); b.writeUInt16LE(1, 22); b.writeUInt32LE(RATE, 24); b.writeUInt32LE(RATE * 2, 28); b.writeUInt16LE(2, 32); b.writeUInt16LE(16, 34); b.write("data", 36); b.writeUInt32LE(n * 2, 40); for (let i = 0; i < n; i++) b.writeInt16LE(Math.round(26000 * at(i / RATE)), 44 + i * 2); return b; }
const clicks = from => t => CLICKS.some(c => t >= from + c && t < from + c + 0.06) ? Math.sin(2 * Math.PI * 700 * t) : 0, note = t => Math.sin(2 * Math.PI * 1000 * t);
const CLIP = wav(4, clicks(0)), NIGHT = wav(154, clicks(42)), TONE = wav(20, note);
const PIC = (a, b) => '<svg xmlns="http://www.w3.org/2000/svg" width="360" height="640"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="' + a + '"/><stop offset="1" stop-color="' + b + '"/></linearGradient></defs><rect width="360" height="640" fill="url(#g)"/></svg>';
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mOsmDz7PwAGIQLlvK+YHwAAAABJRU5ErkJggg==", "base64");
const pieces = {};   // what the host sent, by name

(async function () {
  try { if (PARTS.includes("F")) partF(); } catch (e) { return finish(); }
  if (PARTS.length === 1 && PARTS[0] === "F") return finish();
  const W = await P.start();
  if (!W) { check("a headless browser starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.quick = true; W.W.jwt = true;
  const D = W.W.deps, HUB = W.W.hub, db = W.W.db, iso = () => new Date().toISOString();
  Object.assign(D, { now: iso, claims: () => null, storage: {} });
  Object.assign(D.env, { ENABLE_SOUNDS: "true", SUPABASE_URL: MEDIA, R2_ACCOUNT_ID: "acct", R2_SOUNDS_BUCKET: "sounds" });
  const NIGHT_ID = u(701), TEA_ID = u(702), MINE_ID = u(711);
  const song = (n, title, artist, license, secs, colours, uses) => ({ id: u(n), kind: "library", title, artist, creator: artist, duration_ms: secs * 1000, r2_key: "sounds/" + n + ".wav", status: "active", removed_reason: null, use_count: uses, license, license_version: license === "by" ? "4.0" : "1.0", license_url: "https://creativecommons.org/licenses/by/4.0/", source: "jamendo", source_id: String(n), source_url: "https://www.jamendo.com/track/" + n, attribution: "as given", cover_a: colours[0], cover_b: colours[1], owner_id: null, track_id: null, created_at: new Date(Date.now() - n * 1000).toISOString() });
  db.t.sounds = [song(701, "Night Drive", "Kale Ortiz", "by", 154, ["#22D3EE", "#8B5CF6"], 1204), song(702, "Morning Tea", "Juniper Hale", "cc0", 128, ["#F2C46B", "#EC4899"], 864), song(703, "Gold Hour", "Rio Vance", "by", 141, ["#FBBF24", "#34D399"], 2400), song(704, "Deep Field", "Sola Marin", "cc0", 186, ["#60A5FA", "#1E3A8A"], 312), song(705, "Hustle Mode", "Dre Calloway", "by", 132, ["#F87171", "#7C3AED"], 3100),
    Object.assign(song(711, "Studio Loop 3", "Earth Rose", null, 96, ["#F2C46B", "#22D3EE"], 2), { kind: "original", license: null, license_version: null, license_url: null, creator: null, r2_key: null, source: null, source_url: null, attribution: null, owner_id: ME, track_id: u(811) })];
  db.t.bf_music_tracks = [{ id: u(811), user_id: ME, title: "Studio Loop 3", artist: "Earth Rose", audio_url: MEDIA + "/storage/v1/object/public/bf-public/loop.wav", duration_secs: 96, rights_confirmed_at: iso(), use_as_sound: true, sort_order: 0 }, { id: u(812), user_id: ME, title: "First Demo", artist: "Earth Rose", audio_url: MEDIA + "/storage/v1/object/public/bf-public/demo.wav", duration_secs: 80, rights_confirmed_at: null, use_as_sound: null, sort_order: 1 }];
  db.t.post_sounds = []; db.t.posts = []; db.t.categories = [{ id: 1, slug: "music", name: "Music", active: true, sort_order: 1 }]; db.t.marketplace_listings = [];
  PV.checkClip = async () => ({ fields: { video_path: ME + "/new.mp4", video_poster_path: ME + "/new.jpg", video_duration_s: 4 } }); PV.startMeter = () => null;
  const post = (n, who, secs) => ({ id: u(n), author_id: who, kind: "video", intent: "share", category: "music", body: "New drop from the studio. Made this one before sunrise.", audience: "public", status: "published", video_path: who + "/" + n + ".mp4", video_poster_path: who + "/" + n + ".jpg", video_duration_s: secs || 4, video_width: 720, video_height: 1280, like_count: 128, comment_count: 14, save_count: 9, share_count: 3, created_at: new Date(Date.now() - (n - 900) * 3600e3).toISOString() });
  for (let n = 901; n < 907; n++) { db.t.posts.push(post(n, n % 2 ? ME : OTHER)); db.t.post_sounds.push({ post_id: u(n), sound_id: NIGHT_ID, start_ms: 42000, clip_volume: 50, music_volume: 80, created_at: new Date(Date.now() - (n - 900) * 3600e3).toISOString() }); }
  db.t.posts.push(post(920, ME), post(921, ME)); db.t.post_sounds.push({ post_id: u(921), sound_id: MINE_ID, start_ms: 0, clip_volume: 50, music_volume: 80, created_at: iso() });
  await D.sb.from("live_streams").update({ host_id: ME }).eq("id", S1);
  SO.onGone(x => P.R.musicGone(HUB, x));
  const q = url => Object.fromEntries(new URL(url, "http://x").searchParams), links = from => { const o = {}; for (let i = from; i < from + 400; i++) o[i] = MEDIA + "/piece/" + i; return o; };
  const text = (v, n) => typeof v === "string" && v.trim() ? v.trim().slice(0, n) : null;
  /* Safari's engine plays nothing a test answers itself: there the sounds come from a small server of this process */
  const FILESRV = WK ? await new Promise(k => { const s = require("http").createServer((q2, r) => { const g = /bytes=(\d+)-(\d*)/.exec(q2.headers.range || ""), b = TONE, f = g ? Number(g[1]) : 0, e = g && g[2] ? Math.min(Number(g[2]), b.length - 1) : b.length - 1, h = { "content-type": "audio/wav", "accept-ranges": "bytes", "access-control-allow-origin": "*", "content-length": e - f + 1 }; if (g) h["content-range"] = "bytes " + f + "-" + e + "/" + b.length; r.writeHead(g ? 206 : 200, h); r.end(b.subarray(f, e + 1)); }); s.listen(0, "127.0.0.1", () => { s.unref(); k("http://127.0.0.1:" + s.address().port + "/t.wav"); }); }) : null;
  W.W.extra = [
    ["GET", /^\/api\/sounds$/, (who, m, b, url) => SO.library(D, who, q(url))], ["GET", /^\/api\/sounds\/mine$/, (who, m, b, url) => SO.mine(D, who, q(url))],
    ["GET", /^\/api\/sounds\/([^/]+)\/play$/, async (who, m) => { const r = await SO.play(D, m[1]); if (WK && r.status === 200) r.body.url = FILESRV; return r; }], ["GET", /^\/api\/sounds\/([^/]+)\/posts$/, (who, m, b, url) => SO.posts(D, who || null, m[1], q(url).cursor)], ["GET", /^\/api\/sounds\/([^/]+)$/, (who, m) => SO.page(D, who || null, m[1])],
    ["POST", /^\/api\/live\/([^/]+)\/music$/, (who, m, b) => P.R.music(D, HUB, who, m[1], b)], ["POST", /^\/api\/live\/start$/, () => ({ status: 200, body: { id: S1, title: "Tonight", urls: Object.assign({ init: MEDIA + "/piece/init" }, links(0)), next_from: 400 } })],
    ["GET", /^\/api\/categories$/, () => ({ status: 200, body: { categories: db.t.categories } })], ["GET", /^\/api\/posts\/composer$/, who => PO.composerInfo(D, who)], ["POST", /^\/api\/posts$/, (who, m, b) => PO.createPost(D, who, b)], ["POST", /^\/api\/posts\/video\/upload-url$/, () => ({ status: 200, body: { clip: { upload_url: MEDIA + "/up/clip", path: ME + "/new.mp4" }, poster: { upload_url: MEDIA + "/up/poster", path: ME + "/new.jpg" } } })],
    ["GET", /^\/api\/bfp\/music$/, () => ({ status: 200, body: { tracks: db.t.bf_music_tracks } })], ["POST", /^\/api\/bfp\/music$/, (who, m, b) => SO.saveTrack(D, who, b, text)], ["PUT", /^\/api\/bfp\/music\/([^/]+)$/, (who, m, b) => SO.editTrack(D, who, m[1], b)], ["GET", /^\/api\/auth\/me$/, who => ({ status: 200, body: { user: { id: who, name: P.NAMES[who] }, access: { active: true, tier: "member", reason: "subscription", email_verified: true } } })]
  ];
  FILES["__blank.html"] = "<!DOCTYPE html><html><body></body></html>";
  FILES["__feed.html"] = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><link rel="stylesheet" href="/css/bizforce-ui.css"><link rel="stylesheet" href="/css/bf-phone.css"><style>html,body{margin:0;min-height:100%;font-family:system-ui,sans-serif;background:#070b18;color:#e8e8ff}#w{max-width:640px;margin:0 auto}</style></head><body><div id="w"><div class="bfp-feed" id="feed"></div></div>' +
    '<script>window.API_URL=location.origin;</script><script src="/scripts/bf-safety.js"></script><script src="/scripts/bf-feed.js"></script><script src="/scripts/bf-back.js"></script></body></html>';
  const CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET,PUT,OPTIONS", "access-control-allow-headers": "*", "access-control-expose-headers": "*", "accept-ranges": "bytes" };
  async function media(r) {
    const req = r.request(), url = req.url(), p = new URL(url).pathname;
    if (req.method() === "OPTIONS") return r.fulfill({ status: 204, headers: CORS });
    if (req.method() === "PUT") { if (/^\/piece\//.test(p)) pieces[p.slice(7)] = req.postDataBuffer(); return r.fulfill({ status: 200, headers: CORS, body: "" }); }
    if (/^\/piece\//.test(p)) { const b = pieces[p.slice(7)]; return r.fulfill(b ? { status: 200, headers: CORS, contentType: "video/mp4", body: b } : { status: 404, headers: CORS }); }
    if (/\.jpg$/.test(p)) { const n = Number((/(\d+)\.jpg$/.exec(p) || [0, 0])[1]), c = [["#3a2a6b", "#0c3550"], ["#5b2340", "#1b1033"], ["#0c4a4a", "#101a3a"]][n % 3]; return r.fulfill({ status: 200, headers: CORS, contentType: "image/svg+xml", body: PIC(c[0], c[1]) }); }
    const b = /\.mp4$/.test(p) ? CLIP : /701\.wav$/.test(p) ? NIGHT : TONE, rg = /bytes=(\d+)-(\d*)/.exec(req.headers().range || "");
    if (!rg) return r.fulfill({ status: 200, headers: CORS, contentType: "audio/wav", body: b });
    const from = Number(rg[1]), to = rg[2] ? Math.min(Number(rg[2]), b.length - 1) : b.length - 1;
    return r.fulfill({ status: 206, headers: Object.assign({ "content-range": "bytes " + from + "-" + to + "/" + b.length }, CORS), contentType: "audio/wav", body: b.subarray(from, to + 1) });
  }
  const pages = [], open = async (who, file, vp, phone, init) => {
    while (pages.length > 1) await pages.shift().context().close().catch(() => null);
    const p = await W.open(who, "__blank.html", vp, phone); pages.push(p);
    for (const h of [MEDIA, R2]) await p.context().route(h + "/**", media); if (FILESRV) await p.context().route(FILESRV, r => r.continue());
    if (init) await p.context().addInitScript(init);
    for (let i = 0; i < 3; i++) if (await p.goto(W.base + "/" + file, { waitUntil: "load", timeout: 20000 }).then(() => true, () => false)) break;
    await p.waitForFunction(() => !document.getElementById("bfOpening"), null, { timeout: 8000, polling: 100 }).catch(() => null);
    return p;
  };
  const VP = { width: 390, height: 844 }, DESK = { width: 1440, height: 900 };
  const shot = async (p, n) => { if (process.env.SHOTS) await p.screenshot({ path: path.join(process.env.SHOTS, n + (WK ? "-webkit" : "") + ".png") }).catch(() => null); };
  const wordsOf = (p, s) => p.evaluate(s => { const e = document.querySelector(s); return e ? e.textContent.replace(/\s+/g, " ").trim() : null; }, s), there = (p, s) => p.evaluate(s => { const e = document.querySelector(s); return !!(e && e.getBoundingClientRect().height); }, s);
  const real = () => W.errs.filter(e => !/getUserMedia/.test(e));
  const feed = async (ids, size, desk, phoneInit) => { const list = []; for (const i of ids) list.push((await PO.getPost(D, V4, u(i))).body.post); const p = await open(V4, "__feed.html", size || VP, desk ? false : undefined, phoneInit); await p.evaluate(a => { const f = document.getElementById("feed"); window.BFFeed.addStyle(); if (a.full) { document.body.appendChild(f); f.classList.add("is-full"); } a.list.forEach(x => f.appendChild(window.BFFeed.postEl(x))); }, { list, full: !desk }); await sleep(600); return p; };
  /* the clip's work is not this check's: the chosen file goes as it is */
  const SHRINK = () => { window.BFVideoShrink = { probe: async () => ({ duration_ms: 4000, width: 720, height: 1280, type: "video/mp4", has_audio: true }), codecOf: async () => ({ brand: "isom", codec: "avc1", sound: true, sound_codec: "mp4a" }), plan: () => ({ action: "as_is" }), uploadType: () => "video/mp4", poster: async () => { const c = document.createElement("canvas"); c.width = 360; c.height = 640; const g = c.getContext("2d"), l = g.createLinearGradient(0, 0, 360, 640); l.addColorStop(0, "#3a2a6b"); l.addColorStop(1, "#0c3550"); g.fillStyle = l; g.fillRect(0, 0, 360, 640); return { type: "image/png", blob: await new Promise(k => c.toBlob(k, "image/png")) }; } }; };
  const composer = async (qs, size, desk) => { const p = await open(ME, "compose.html?video=1" + (qs || ""), size || VP, desk ? false : undefined, SHRINK); if (!(await until(() => there(p, "#bfcVideo"), 20000))) console.log("    note  New video did not draw: " + J([p.url(), await p.evaluate(() => [document.readyState, document.body.innerText.slice(0, 200), typeof window.BFComposer, [...document.scripts].map(s => s.src.split("/").pop()).join()]), W.errs.slice(-4), W.W.errors])); return p; };
  const clipIn = async p => { await p.setInputFiles("#bfcVFile", { name: "clip.mp4", mimeType: "video/mp4", buffer: CLIP }); return until(() => there(p, ".bfc-vchange"), 12000); };
  try {
    if (PARTS.includes("O")) await partO();
    if (PARTS.includes("P")) await partP();
    if (PARTS.includes("Y")) await partY();
    if (PARTS.includes("A")) await partA();
    if (PARTS.includes("S")) await partS();
    if (PARTS.includes("L")) await partL();
    if (PARTS.includes("U")) await partU();
    if (PARTS.includes("G")) await partG();
    check("N1. the pages raised no script error", real().length === 0 && W.W.errors.length === 0, J([real().slice(0, 4), W.W.errors.slice(0, 2)]));
    check("N2. nothing asked another host", P.outside.filter(h => !/^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)).length === 0, J([...new Set(P.outside)].slice(0, 5)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();

  /* ── O: the switch off ── */
  async function partO() {
    delete D.env.ENABLE_SOUNDS;
    let p = await feed([901]); const a = await p.evaluate(() => ({ line: !!document.querySelector(".sn-line"), js: !!window.BFSounds, cross: document.querySelector(".bfp-video video").hasAttribute("crossorigin") }));
    check("O1. a post with a sound shows no line, loads nothing of it, and its clip is as it was", !a.line && !a.js && !a.cross, J(a));
    p = await composer("&sound=" + NIGHT_ID); await sleep(1500); check("O2. New video has no Add sound", await p.evaluate(() => !document.querySelector(".sn-add") && !window.BFSounds));
    p = await open(V4, "sound.html?id=" + NIGHT_ID, VP); await until(async () => /not on/.test(await wordsOf(p, "#snNone"))); check("O3. a sound's page says sounds are not on yet", (await wordsOf(p, "#snNone")) === "Sounds are not on yet." && !(await there(p, "#snPage")), await wordsOf(p, "#snNone"));
    const h = await host(); const t = await h.evaluate(() => ({ row: !!document.querySelector('[data-lv="music"]'), js: !!window.BFSounds, rows: document.querySelectorAll("#bflvTpop button").length })); check("O4. a Live has no Music in Tools, and loads nothing of it", !t.row && !t.js && t.rows > 2, J(t));
    p = await track(); check("O5. Upload Track asks for the rights all the same", await there(p, "#snRights") && await p.evaluate(() => document.getElementById("musSaveBtn").disabled));
    D.env.ENABLE_SOUNDS = "true";
  }

  /* ── P: on a post ── */
  async function partP() {
    for (const [size, desk] of [[{ width: 360, height: 740 }], [VP], [{ width: 430, height: 932 }], [DESK, true]]) {
      const at = " (" + size.width + ")", plainP = await feed([920], size, desk), rail = p => p.evaluate(() => [...document.querySelectorAll(".bfp-act,.bfp-rail-av,.bfp-mute")].map(e => { const r = e.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.width)].join(); })), r0 = await rail(plainP);
      const p = await feed([901], size, desk); const came = await until(() => there(p, ".sn-line"), 8000), r1 = await rail(p); await shot(p, "1-post-" + size.width); if (!came) { check("P1. the sound is the last line of the post's words" + at, false, "no line"); continue; }
      const s = await p.evaluate(() => { const l = document.querySelector(".sn-line"), i = document.querySelector(".bfp-info"), r = l.getBoundingClientRect(); return { last: i.lastElementChild === l, text: l.querySelector(".sn-run").firstElementChild.textContent, label: l.getAttribute("aria-label"), href: l.getAttribute("href"), h: r.height, inside: r.left >= 0 && r.right <= innerWidth, hit: document.elementFromPoint(r.left + 40, r.top + r.height / 2).closest(".sn-line") === l, w: document.documentElement.scrollWidth <= innerWidth }; });
      check("P1. the sound is the last line of the post's words: the title, the artist and the license" + at, came && s.last && s.text === "Night Drive \u00b7 Kale Ortiz \u00b7 CC BY 4.0" && s.label === "Sound: Night Drive by Kale Ortiz. Open the sound." && s.h === (desk ? 26 : 44) /* a phone's touch rule (css/bf-phone.css), as in the approved picture */ && s.inside && s.hit && s.w, J(s));
      /* a desktop's buttons stand under the words: one line lower, and nowhere else */ const flat = l => desk ? l.map(x => x.split(",").filter((y, i) => i !== 1).join()) : l; check("P2. nothing in the right column moves" + at, r0.length > 2 && J(flat(r0)) === J(flat(r1)), J([r0, r1]));
    }
    let p = await feed([921]); await until(() => there(p, ".sn-line")); check("P3. an original says Original sound and whose", (await p.evaluate(() => document.querySelector(".sn-run").textContent)).indexOf("Original sound \u00b7 @rose") === 0);
    p = await feed([901]); await until(() => there(p, ".sn-line")); const moving = await p.evaluate(() => getComputedStyle(document.querySelector(".sn-run")).animationName + "," + getComputedStyle(document.querySelector(".sn-disc")).animationName);
    await p.evaluate(() => document.querySelector(".sn-line").click()); check("P4. a tap on it opens the sound's page", await until(() => /\/sound\.html\?id=/.test(p.url()), 8000), p.url());
    W.W.still = true; p = await feed([901]); await until(() => there(p, ".sn-line")); const quiet = await p.evaluate(() => getComputedStyle(document.querySelector(".sn-run")).animationName + "," + getComputedStyle(document.querySelector(".sn-disc")).animationName); W.W.still = false;
    check("P5. the words scroll and the record turns; neither with reduced motion", moving === "snmq,snspin" && quiet === "none,none", J([moving, quiet]));
  }

  /* ── Y: heard together ── */
  async function partY() {
    if (WK) { console.log("    note  Y not run: Playwright's WebKit on Windows has no Web Audio"); return; }
    const p = await feed([901]); await until(() => there(p, ".sn-line")); await sleep(1200);
    check("Y1. nothing is heard before the sound button is pressed", await p.evaluate(() => { const b = document.querySelector(".bfp-video"); return !b._mix && b.querySelector("video").muted; }));
    await p.click(".bfp-mute"); const on = await until(() => p.evaluate(() => { const m = document.querySelector(".bfp-video")._mix; return !!(m && m.src); }), 25000);
    check("Y2. the button plays the clip and the sound", on, J(await p.evaluate(() => { const b = document.querySelector(".bfp-video"), v = b.querySelector("video"), m = b._mix; return [v.readyState, v.paused, v.duration, v.error && v.error.code, m && m.asked, !!(m && m.buf), m && m.failed, window.BFSounds.ctx().state]; }))); if (!on) return;
    /* both, after their own volumes, side by side on one recorder */
    const rec = await p.evaluate(async () => {
      const b = document.querySelector(".bfp-video"), m = b._mix, v = b.querySelector("video"), a = window.BFSounds.ctx(), two = a.createChannelMerger(2), r = a.createScriptProcessor(4096, 2, 2), A = [], B = [], placed = m.placed;
      v._snGain.connect(two, 0, 0); m.gain.connect(two, 0, 1); two.connect(r); r.connect(a.destination);
      r.onaudioprocess = e => { A.push(new Float32Array(e.inputBuffer.getChannelData(0))); B.push(new Float32Array(e.inputBuffer.getChannelData(1))); };
      await new Promise(k => setTimeout(k, 14000)); r.onaudioprocess = null; r.disconnect();
      const hits = L => { const out = [], n = L.reduce((s, x) => s + x.length, 0), all = new Float32Array(n); let o = 0, top = 0, last = -1; L.forEach(x => { all.set(x, o); o += x.length; }); for (let i = 0; i < n; i++) top = Math.max(top, Math.abs(all[i])); for (let i = 0; i < n; i++) if (Math.abs(all[i]) > top * 0.3) { if (last < 0 || i - last > a.sampleRate * 0.15) out.push(i / a.sampleRate); last = i; } return { out, top }; };
      const c = hits(A), s = hits(B); return { clip: c.out, sound: s.out, clipTop: c.top, soundTop: s.top, again: m.placed - placed, rate: a.sampleRate };
    });
    const gaps = rec.clip.map(t => Math.min(...rec.sound.map(s => Math.abs(s - t)))), worst = Math.max(...gaps) * 1000, out = [Math.round(worst * 10) / 10 + " ms at most", rec.clip.length + " and " + rec.sound.length + " clicks", "levels " + rec.clipTop.toFixed(2) + " and " + rec.soundTop.toFixed(2), "put back in step " + rec.again + " times"];
    console.log("    note  " + out.join("; "));
    check("Y3. over 3 loops the clip and the sound stay within 80 ms of each other, and the part is the chosen one", rec.clip.length >= 12 && rec.sound.length >= 12 && worst < 80, J(rec));
    check("Y4. each at its saved volume (50 and 80)", Math.abs(rec.clipTop / (26000 / 32768) - 0.5) < 0.06 && Math.abs(rec.soundTop / (26000 / 32768) - 0.8) < 0.08, J([rec.clipTop, rec.soundTop]));
    await p.click(".bfp-mute"); await sleep(300); check("Y5. pressed again, both are silent", await p.evaluate(() => { const b = document.querySelector(".bfp-video"); return !b._mix.src && !b._mix.on && b.querySelector("video").muted; }));
  }

  /* ── A: New video ── */
  async function partA() {
    let p = await composer(); const row = await until(() => there(p, "#snAddB")); await shot(p, "2-new-video");
    const place = await p.evaluate(() => { const n = document.getElementById("bfcVNote").getBoundingClientRect(), b = document.getElementById("snAddB").getBoundingClientRect(); return { under: b.top >= n.bottom - 2 && b.top - n.bottom < 24, text: document.getElementById("snAddB").textContent, h: b.height, note: document.getElementById("bfcVNote").textContent }; });
    check("A1. Add sound is under \"Up to 60 seconds.\"", row && place.under && place.text === "Add sound" && place.h === 44 && /Up to 60 seconds/.test(place.note), J(place));
    const sheet = () => there(p, "#snSheet"), openIt = async () => { await p.click("#snAddB"); await until(sheet); return until(() => p.evaluate(() => document.querySelectorAll("#snSheet .sn-row").length >= 1)); }, gone = async () => { await sleep(420); return !(await p.evaluate(() => !!document.querySelector("#snSheet,#snDim"))) && /compose/.test(p.url()); };
    const first = await openIt(); if (!first) console.log("    note  A2 first answer: " + J([await wordsOf(p, "#snList"), (W.W.calls || []).filter(c => /sounds/.test(c.p)).map(c => c.p + c.q)])); await sleep(300); await shot(p, "3-add-sound");
    const s1 = await p.evaluate(() => { const s = document.getElementById("snSheet"), r = s.getBoundingClientRect(); return { h: document.getElementById("snTitle").textContent, tabs: [...s.querySelectorAll(".sn-chip")].map(x => x.textContent + x.getAttribute("aria-selected")).join(), rows: [...s.querySelectorAll(".sn-row")].map(x => x.querySelector(".sn-rt").textContent.replace(/\s+/g, " ")).slice(0, 2), use: s.querySelectorAll("[data-sn=use]").length, foot: s.querySelector(".is-foot").textContent, bottom: Math.round(innerHeight - r.bottom), w: r.width, ph: document.getElementById("snFind").placeholder }; });
    check("A2. the sheet: BizForce Sounds and My sounds, search, each with its artist, length, license and Use", s1.h === "Add sound" && s1.tabs === "BizForce Soundstrue,My soundsfalse" && s1.rows.every(x => /\u00b7 \d:\d\d \u00b7 CC/.test(x)) && s1.use === 5 && s1.ph === "Search sounds" && /credits them for you\.$/.test(s1.foot) && s1.bottom === 0 && s1.w === 390, J(s1));
    const ways = {}, acts = { x: () => p.click("#snSheet [data-sn=close]"), outside: () => p.mouse.click(195, 30), escape: () => p.keyboard.press("Escape"), back: async () => { await sleep(350); await p.goBack({ timeout: 4000 }).catch(() => null); } };
    for (const k of Object.keys(acts)) { if (k !== "x") await openIt(); await acts[k](); ways[k] = await gone(); if (!ways[k]) break; }
    check("A3. it closes with its X, a tap outside, Escape and Back, and the page stays", ways.x && ways.outside && ways.escape && ways.back, J(ways));
    await openIt(); await p.fill("#snFind", "tea"); const one = await until(() => p.evaluate(() => { const r = document.querySelectorAll("#snSheet .sn-row"); return r.length === 1 && /Morning Tea/.test(r[0].textContent); })); await p.fill("#snFind", "zzz"); const none = await until(async () => /No sounds match "zzz"\./.test(await wordsOf(p, "#snList")));
    check("A4. search finds by name, and says when nothing matches", one && none, J([one, none, await wordsOf(p, "#snList")]));
    await p.click('[data-sn=tab][data-t=own]'); await until(async () => /Studio Loop 3/.test(await wordsOf(p, "#snList"))); await sleep(200); await shot(p, "6-my-sounds"); const own = await wordsOf(p, "#snSheet"); check("A5. My sounds: the member's own, marked YOURS, and where they come from", /Studio Loop 3YOURS/.test(own) && /Original sound/.test(own) && /Only you can use them, as Original sound\.$/.test(own), own);
    await p.click('[data-sn=tab][data-t=lib]'); await until(() => p.evaluate(() => document.querySelectorAll("#snSheet .sn-row").length === 5)); await p.evaluate(() => document.querySelector("#snSheet [data-sn=prev]").click()); const playing = await until(() => p.evaluate(() => window.BFSounds.playing() && document.querySelector("#snSheet .sn-art").classList.contains("is-on")), 3000);
    check("A6. a tap on its picture plays it, and shows it", playing);
    await p.click("#snSheet [data-sn=close]"); await sleep(400); check("A7. closing the sheet stops it", await p.evaluate(() => window.BFSounds.playing() === null));
    const clip = await clipIn(p); check("A8. a clip is chosen", clip, await wordsOf(p, "#bfcVErr")); await openIt(); await until(() => p.evaluate(x => !!document.querySelector('#snSheet [data-id="' + x + '"]'), NIGHT_ID)); await p.evaluate(x => document.querySelector('#snSheet [data-id="' + x + '"] [data-sn=use]').click(), NIGHT_ID); await until(() => there(p, "#snWave")); await sleep(400); await shot(p, "4-trim");
    const t = await p.evaluate(() => { const w = document.getElementById("snWave").clientWidth - 12, n = document.getElementById("snWin").getBoundingClientRect(); return { sub: document.querySelector(".sn-tsub").textContent, share: n.width / w, from: document.getElementById("snFrom").textContent, to: document.getElementById("snTo").textContent, clip: document.getElementById("snClipO").textContent, mus: document.getElementById("snMusO").textContent, btn: document.getElementById("snTPlay").textContent, done: document.querySelector("[data-sn=done]").textContent }; });
    check("A9. Trim and mix: the window is as long as the clip; Your clip 60, Music 80; Preview with clip; Done", t.sub === "Kale Ortiz \u00b7 CC BY 4.0. Drag to pick the 4 seconds that play with your clip." && Math.abs(t.share - 4 / 154) < 0.004 && t.from === "0:42" && t.to === "0:46" && t.clip === "60%" && t.mus === "80%" && t.btn === "Preview with clip" && t.done === "Done", J(t));
    await p.goBack({ timeout: 4000 }).catch(() => null); await sleep(500); const back1 = await wordsOf(p, "#snTitle"); check("A10. Back from it leads to the sounds", back1 === "Add sound" && /compose/.test(p.url()), back1);
    await until(() => p.evaluate(() => document.querySelectorAll("#snSheet .sn-row").length === 5)); await until(() => p.evaluate(x => !!document.querySelector('#snSheet [data-id="' + x + '"]'), NIGHT_ID)); await p.evaluate(x => document.querySelector('#snSheet [data-id="' + x + '"] [data-sn=use]').click(), NIGHT_ID); await until(() => there(p, "#snWave"));
    await sleep(450); const box = await p.evaluate(() => { const r = document.getElementById("snWave").getBoundingClientRect(); return [r.left + r.width / 2, r.top + 30, r.width - 12]; }); await p.mouse.move(box[0], box[1]); await p.mouse.down(); await p.mouse.move(box[0] + 50, box[1], { steps: 4 }); await p.mouse.up();
    await p.evaluate(() => { for (const [i, v] of [["snClipV", 35], ["snMusV", 90]]) { const r = document.getElementById(i); r.value = v; r.dispatchEvent(new Event("input", { bubbles: true })); } }); await p.click("[data-sn=done]"); await sleep(400); await shot(p, "5-chosen");
    const want = Math.round(42000 + 50 / box[2] * 154000), chosen = await wordsOf(p, "#snAddB"); check("A11. Done: the button names it and where it starts, with an X", chosen === "Night Drive \u00b7 Kale Ortiz \u00b7 1:0" + (Math.round(want / 1000) - 60) && await there(p, "#snRm"), J([chosen, want]));
    await p.fill("#bfcText", "New drop from the studio."); await until(() => p.evaluate(() => { const c = [...document.querySelectorAll(".bfc-chip")].find(x => x.textContent.trim() === "Music"); if (!c) return false; (c.querySelector("input,button") || c).click(); return true; }), 6000);
    const before = (W.W.calls || []).length; await p.evaluate(() => { const b = [...document.querySelectorAll("button")].find(x => x.textContent.trim() === "Post"); b.click(); }); await until(() => (W.W.calls || []).slice(before).some(c => c.m === "POST" && c.p === "/api/posts"), 6000);
    const sent = ((W.W.calls || []).slice(before).find(c => c.m === "POST" && c.p === "/api/posts") || { body: {} }).body; check("A12. Post sends the sound, its start and both volumes, and the server keeps them", sent.sound && sent.sound.id === NIGHT_ID && Math.abs(sent.sound.start_ms - want) < 600 && sent.sound.clip_volume === 35 && sent.sound.music_volume === 90 && await until(() => db.t.post_sounds.some(x => x.clip_volume === 35 && x.music_volume === 90), 3000), J([sent, await wordsOf(p, "#bfcErr").catch(() => null)]));
    p = await composer("&sound=" + NIGHT_ID); check("A13. \"Use this sound\" opens New video with it chosen", await until(async () => /^Night Drive \u00b7 Kale Ortiz \u00b7 0:42$/.test(await wordsOf(p, "#snAddB"))), await wordsOf(p, "#snAddB"));
    await p.click("#snRm"); check("A14. its X takes it away", (await wordsOf(p, "#snAddB")) === "Add sound" && !(await there(p, "#snRm")));
    p = await composer("", DESK, true); await until(() => there(p, "#snAddB")); await p.click("#snAddB"); await until(() => p.evaluate(() => document.querySelectorAll("#snSheet .sn-row").length === 5)); await sleep(300); await shot(p, "3-add-sound-1440");
    const d = await p.evaluate(() => { const r = document.getElementById("snSheet").getBoundingClientRect(); return { mid: Math.abs(r.left + r.width / 2 - innerWidth / 2) < 2 && Math.abs(r.top + r.height / 2 - innerHeight / 2) < 2, w: r.width, in: r.top >= 0 && r.bottom <= innerHeight }; }); check("A15. on a computer the sheet is a card in the middle", d.mid && d.w === 440 && d.in, J(d));
  }

  /* ── S: the sound's page ── */
  async function partS() {
    db.t.sounds[0].use_count = 1204; let p = await open(V4, "sound.html?id=" + NIGHT_ID, VP); const up = await until(() => there(p, "#snPage")); await sleep(500); await shot(p, "7-sound");
    const s = await p.evaluate(() => ({ t: document.getElementById("snTitle2").textContent, by: document.getElementById("snBy").textContent, stat: document.querySelector(".sn-stat").textContent.trim(), credit: document.getElementById("snCredit").textContent, src: (document.querySelector("#snCredit .sn-src") || {}).href, lic: (document.querySelector("#snCredit a:not(.sn-src)") || {}).href, use: document.getElementById("snUse").getAttribute("href"), cells: document.querySelectorAll(".sn-cell").length, first: document.querySelector(".sn-cell b") && document.querySelector(".sn-cell").contains(document.querySelector(".sn-cell b")), w: document.documentElement.scrollWidth <= innerWidth, h: document.querySelector(".compose-top").getBoundingClientRect().height, report: document.getElementById("snReport").getAttribute("href") }));
    check("S1. the title, the artist, the license, how many posts", up && s.t === "Night Drive" && s.by === "Kale Ortiz" && /^CC BY 4\.0 1\.2K posts$/.test(s.stat) && s.w && s.h === 64, J(s));
    check("S2. the credit, which leads to its source, and the license's link", s.src === "https://www.jamendo.com/track/701" && /^Credit: "Night Drive" by Kale Ortiz, licensed CC BY 4\.0\./.test(s.credit) && /Every post that uses it shows this credit\./.test(s.credit) && s.lic === "https://creativecommons.org/licenses/by/4.0/", J(s));
    check("S3. the grid of its public posts, the first one marked FIRST", s.cells === db.t.post_sounds.filter(x => x.sound_id === NIGHT_ID).length && s.first === true, s.cells);
    check("S4. Use this sound leads to New video with it; the report to the copyright page with its link", s.use === "/compose.html?video=1&sound=" + NIGHT_ID && s.report === "/copyright.html?where=" + encodeURIComponent("https://bizforceai.net/sound.html?id=" + NIGHT_ID), J([s.use, s.report]));
    await p.evaluate(() => { window.__hushed = 0; window.BFMusic = Object.assign({}, window.BFMusic, { playing: () => true, pause: () => { window.__hushed++; } }); });
    await p.click("#snPlay"); const on = await until(() => p.evaluate(() => document.getElementById("snCover").classList.contains("is-on"))); await sleep(500); const spin = await p.evaluate(() => { const v = getComputedStyle(document.getElementById("snVinyl")); return [v.animationName, v.left]; }); await p.click("#snPlay"); const off = await until(() => p.evaluate(() => !document.getElementById("snCover").classList.contains("is-on")));
    check("S5. Play slides the record out and turns it; a second tap stops it", on && off && spin[0] === "snspin" && spin[1] === "52px", J([on, off, spin]));
    check("S11. the member's own music is paused when a sound plays, never both at once", (await p.evaluate(() => window.__hushed)) === 1);
    await p.evaluate(() => document.getElementById("snReport").click()); await until(() => /copyright\.html/.test(p.url())); check("S6. the copyright page opens with the sound filled in", await until(() => p.evaluate(x => document.getElementById("nWhere").value === "https://bizforceai.net/sound.html?id=" + x, NIGHT_ID)));
    db.t.sounds[0].title = "<b id=bad>Night</b>"; p = await open(V4, "sound.html?id=" + NIGHT_ID, VP); await until(() => there(p, "#snPage")); check("S7. a title is words, never code", !(await p.evaluate(() => !!document.getElementById("bad")))); db.t.sounds[0].title = "Night Drive";
    p = await open(V4, "sound.html?id=" + MINE_ID, VP); await until(() => there(p, "#snPage")); check("S8. somebody else's original offers no Use this sound", !(await there(p, "#snUse")) && (await wordsOf(p, "#snBy")) === "@rose", await wordsOf(p, "#snBy"));
    db.t.sounds[0].status = "removed"; db.t.sounds[0].removed_reason = "copyright"; p = await open(V4, "sound.html?id=" + NIGHT_ID, VP); const rm = await until(async () => (await wordsOf(p, "#snNone")) === "This sound was removed."); db.t.sounds[0].status = "active"; db.t.sounds[0].removed_reason = null; check("S9. a removed sound's page says so, and shows nothing else", rm && !(await there(p, "#snPage")), await wordsOf(p, "#snNone"));
    p = await open(V4, "sound.html?id=" + NIGHT_ID, DESK, false); await until(() => there(p, "#snPage")); await sleep(400); await shot(p, "7-sound-1440"); check("S10. on a computer it is one column in the middle", await p.evaluate(() => { const r = document.querySelector(".page").getBoundingClientRect(); return r.width === 640 && Math.abs(r.left + r.width / 2 - document.documentElement.clientWidth / 2) < 2 && document.documentElement.scrollWidth <= innerWidth; }));
  }

  /* ── L: a Live ── what the encoder is given is kept as it is given; where this browser can encode AAC, what was sent is read back too */
  async function host(size, desk) {
    const h = await open(ME, "__stage_live.html?as=" + ME, size || VP, desk ? false : undefined, () => {
      window.__pcm = []; window.__aac = null; const Real = window.AudioEncoder, ask = Real && Real.isConfigSupported.bind(Real); window.__wires = [];
      const con = AudioNode.prototype.connect; AudioNode.prototype.connect = function (to) { window.__wires.push([this, to]); return con.apply(this, arguments); };
      class Enc { constructor(o) { this.o = o; this.state = "unconfigured"; } configure(c) { this.state = "configured"; if (window.__aac) { this.r = new Real(this.o); this.r.configure(c); } } get encodeQueueSize() { return this.r ? this.r.encodeQueueSize : 0; } encode(d) { const f = new Float32Array(d.numberOfFrames); d.copyTo(f, { planeIndex: 0, format: "f32-planar" }); window.__pcm.push(f); if (window.__pcm.length > 40) window.__pcm.shift(); if (this.r) this.r.encode(d); else this.o.output({ byteLength: 4, timestamp: d.timestamp, type: "key", copyTo(b) { b.fill(1); } }, {}); } flush() { return this.r ? this.r.flush() : Promise.resolve(); } close() { this.state = "closed"; if (this.r) this.r.close(); } }
      Enc.isConfigSupported = async c => { const r = ask ? await ask(c).catch(() => null) : null; window.__aac = !!(r && r.supported); return { supported: true, config: c }; }; window.AudioEncoder = Enc;
    });
    await h.evaluate(() => window.BFLive.goLive()); await h.waitForFunction(() => { const x = document.getElementById("bflvPrev"); return x && x.readyState >= 2; }, null, { timeout: 40000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click()); await h.waitForSelector("#bflvStage", { timeout: 40000 }); await sleep(1800); return h;
  }
  function level(h) { return h.evaluate(async () => { window.__pcm.length = 0; await new Promise(k => setTimeout(k, 900)); let top = 0, x = 0, n = 0; const L = window.__pcm.slice(); L.forEach(f => { for (let i = 0; i < f.length; i++) { top = Math.max(top, Math.abs(f[i])); if (i && f[i - 1] < 0 && f[i] >= 0) x++; n++; } }); return { top: Math.round(top * 1000) / 1000, hz: n ? Math.round(x / n * window.BFLive.state().host.ac.sampleRate) : 0, n }; }); }
  async function partL() {
    for (const k of Object.keys(pieces)) delete pieces[k];
    const h = await host(), v = await open(V4, "__stage_live.html?as=" + V4, VP); await v.evaluate(id => window.BFLive.watch(id), S1); await v.waitForSelector(".bflv-gift", { timeout: 20000 });
    const row = await until(() => h.evaluate(() => !!document.querySelector('#bflvTpop [data-lv="music"]')), 15000), order = await h.evaluate(() => [...document.querySelectorAll("#bflvTpop [data-lv]")].map(x => x.getAttribute("data-lv")).join()); await h.evaluate(() => document.getElementById("bflvTools").click()); await sleep(400); await shot(h, "8-live-tools");
    check("L1. Music is in Tools, right under Product, for the host alone", row && /product,music/.test(order) && await there(h, '#bflvTpop [data-lv="music"]') && !(await v.evaluate(() => !!document.querySelector('[data-lv="music"]'))), order);
    const q0 = await level(h); await h.evaluate(() => document.querySelector('#bflvTpop [data-lv="music"]').click()); await until(() => h.evaluate(() => document.querySelectorAll("#snLiveList [data-id]").length === 5)); await sleep(300);
    const words = await wordsOf(h, "#snLiveSheet"); check("L2. the sheet: what it does, the volume, and the library only", /^MusicPlays behind your Live for everyone watching\. Only sounds cleared for BizForce, credited on screen\./.test(words) && /Music volume70%/.test(words) && /Night Drive/.test(words) && !/Studio Loop/.test(words), words);
    await h.evaluate(x => document.querySelector('#snLiveList [data-id="' + x + '"] [data-sn=play]').click(), TEA_ID); const went = await until(() => h.evaluate(() => !!(window.BFLive.state().host.music && window.BFLive.state().host.music.now)), 15000); await sleep(1200); await shot(h, "9-live-sheet");
    const q1 = await level(h); check("L3. what the encoder hears: silence, then the music at 70%", went && q0.n > 0 && q0.top < 0.01 && Math.abs(q1.top - 0.794 * 0.7) < 0.06 && Math.abs(q1.hz - 1000) < 30, J([q0, q1]));
    await h.evaluate(() => { const r = document.getElementById("snLV"); r.value = 20; r.dispatchEvent(new Event("input", { bubbles: true })); }); await sleep(300); const q2 = await level(h); check("L4. its volume is the host's to set", Math.abs(q2.top - 0.794 * 0.2) < 0.04, J(q2));
    const wires = await h.evaluate(() => { const m = window.BFLive.state().host.music, o = window.BFLive.state().host; return window.__wires.filter(w => w[0] === m.gain).map(w => w[1] === o.proc ? "encoder" : w[1] === m.an ? "meter" : w[1] === o.ac.destination ? "speaker" : "other").sort().join(); }); check("L5. it goes to the encoder and the host's speaker, and never into what goes back to a guest", wires === "encoder,meter,speaker", wires);
    const line = p => p.evaluate(() => { const e = document.getElementById("snNow"); if (!e) return null; const r = e.getBoundingClientRect(); return { t: e.textContent, in: r.left >= 0 && r.right <= innerWidth && r.top > 0, top: Math.round(r.top) }; }); await h.evaluate(() => { const r = document.getElementById("snLV"); r.value = 70; r.dispatchEvent(new Event("input", { bubbles: true })); }); await until(() => line(v), 8000); const l1 = await line(h), l2 = await line(v);
    check("L6. the credit is on the host's screen and the viewer's", l1 && l2 && l1.t === "Morning Tea \u00b7 Juniper Hale" && l2.t === l1.t && l1.in && l2.in, J([l1, l2]));
    await h.evaluate(() => { const s = document.getElementById("snLiveSheet"), d = document.querySelector(".bflv-sdim,.bflv-dim"); if (d) d.click(); else if (s) s.remove(); }); await h.mouse.click(195, 160); await sleep(500); await shot(h, "10-live-credit"); await shot(v, "10-live-credit-viewer"); check("L7. a tap outside closes the sheet, and the music plays on", !(await there(h, "#snLiveSheet")) && (await level(h)).top > 0.4);
    if (await h.evaluate(() => window.__aac)) {
      await sleep(4500); const names = Object.keys(pieces).filter(k => /^\d+$/.test(k)).map(Number).sort((a, b) => a - b), heard = await v.evaluate(async a => { const get = async k => new Uint8Array(await (await fetch(a.m + "/piece/" + k)).arrayBuffer()), parts = [await get("init")]; for (const k of a.k) parts.push(await get(k)); const b = await new Blob(parts).arrayBuffer(), oc = new OfflineAudioContext(1, 1, 48000), d = await oc.decodeAudioData(b), c = d.getChannelData(0); let top = 0, x = 0; for (let i = 4800; i < c.length - 4800; i++) { top = Math.max(top, Math.abs(c[i])); if (c[i - 1] < 0 && c[i] >= 0) x++; } return { top: Math.round(top * 1000) / 1000, hz: Math.round(x / (c.length - 9600) * 48000), secs: Math.round(d.duration * 10) / 10 }; }, { m: MEDIA, k: names.slice(-3) });
      console.log("    note  a viewer's own copy, decoded: " + J(heard)); check("L8. what a viewer downloads, decoded, has the music in it", heard.top > 0.4 && Math.abs(heard.hz - 1000) < 40, J(heard));
    } else console.log("    note  L8 not run: this browser cannot encode AAC (PW_CHROMIUM_EXE=<Chrome> runs it)");
    await h.evaluate(() => { document.getElementById("bflvTools").click(); document.querySelector('#bflvTpop [data-lv="music"]').click(); }); await until(() => there(h, "#snLiveSheet [data-sn=stop]")); await h.evaluate(() => document.querySelector("#snLiveSheet [data-sn=stop]").click()); const cleared = await until(async () => !(await line(h)) && !(await line(v)), 8000), q3 = await level(h);
    check("L9. Stop: silent, and the credit leaves both screens", cleared && q3.top < 0.01, J([cleared, q3]));
    await h.evaluate(x => document.querySelector('#snLiveList [data-id="' + x + '"] [data-sn=play]').click(), TEA_ID); await until(() => line(v), 10000); await sleep(600); await h.evaluate(() => { const m = window.BFLive.state().host.music; window.__m = m; window.BFLive.endHost(); }); const ended = await until(() => h.evaluate(() => !document.getElementById("snNow") && !window.__m.now && (!window.__m.el || window.__m.el.paused)), 12000);
    check("L10. ending the Live ends the music", ended);
    const k = await host(DESK, true); const kr = await until(() => k.evaluate(() => !!document.querySelector('.bfdk-hbar [data-lv="music"]')), 15000); await shot(k, "8-live-desktop"); check("L11. on a computer Music is beside Pin product", kr && await k.evaluate(() => { const a = document.querySelector('.bfdk-hbar [data-lv="product"]').getBoundingClientRect(), b = document.querySelector('.bfdk-hbar [data-lv="music"]').getBoundingClientRect(); return b.height > 0 && Math.abs(a.top - b.top) < 2 && b.left >= a.right && b.right <= innerWidth; }));
  }

  /* ── G: the other languages ── */
  async function partG() {
    const names = /BizForce|BizCash|Night Drive|Kale Ortiz|Morning Tea|Juniper Hale|Gold Hour|Rio Vance|Deep Field|Sola Marin|Hustle Mode|Dre Calloway|Studio Loop 3|Earth Rose|CC BY 4\.0|CC0|@rose|MP3|WAV|YouTube|TikTok/g;
    const look = (p, root) => p.evaluate(root => { const r = document.querySelector(root), out = []; if (!r) return null; const w = document.createTreeWalker(r, NodeFilter.SHOW_TEXT); while (w.nextNode()) { const e = w.currentNode.parentElement, b = e.getBoundingClientRect(), s = w.currentNode.data.trim(); if (s && b.width && !/^(STYLE|SCRIPT)$/.test(e.tagName)) out.push(s); } r.querySelectorAll("[aria-label],[placeholder]").forEach(e => { ["aria-label", "placeholder"].forEach(a => { if (e.getAttribute(a)) out.push(e.getAttribute(a)); }); });
      const off = [...r.querySelectorAll("button,a,input,output,b,h1,h2,p")].filter(e => { const b = e.getBoundingClientRect(); return b.width > 2 && b.height > 2 && !e.closest(".sn-mq") && getComputedStyle(e).opacity !== "0" && (b.left < -1 || b.right > innerWidth + 1); }).map(e => e.className || e.id || e.tagName); return { words: out, off, dir: document.documentElement.dir, wide: document.documentElement.scrollWidth <= innerWidth }; }, root);
    for (const lang of ["es", "ar", "zh"]) {
      const dict = {}, dirOf = path.join(H.FRONTEND, "i18n", lang); require("fs").readdirSync(dirOf).forEach(n => Object.assign(dict, JSON.parse(require("fs").readFileSync(path.join(dirOf, n), "utf8"))));
      const prefs = ["GET", /^\/api\/user\/preferences$/, () => ({ status: 200, body: { ok: true, preferences: { app_languages_enabled: true, app_language: lang }, app_languages_enabled: true, app_language: lang } })]; W.W.extra.unshift(prefs);
      // a stalled answer leaves the app in English for the session, by design: then the page is opened again, three times at most
      const inLang = async make => { let x; for (let i = 0; i < 3; i++) { x = await make(); if (await until(() => x.evaluate(l => document.documentElement.lang.slice(0, 2) === l, lang), 12000)) break; } return x; };
      const judge = (name, s) => { const left = !s ? ["nothing there"] : s.words.filter(x => lang === "es" ? dict[x] && dict[x] !== x : /[A-Za-z]{3,}/.test(x.replace(names, ""))); check("G " + lang + ": " + name + ": no English left, from the " + (lang === "ar" ? "right" : "left") + ", nothing off the screen", !left.length && s.off.length === 0 && s.wide && (s.dir === "rtl") === (lang === "ar"), J([left, s && s.off, s && s.dir])); };
      let p = await inLang(composer); await until(() => there(p, "#snAddB")); await p.click("#snAddB"); await until(() => p.evaluate(() => document.querySelectorAll("#snSheet .sn-row").length === 5)); await sleep(600); await shot(p, "g-" + lang + "-sheet"); judge("Add sound", await look(p, "#snSheet"));
      await p.click('[data-sn=tab][data-t=own]'); await until(async () => /Studio Loop 3/.test(await wordsOf(p, "#snList"))); await sleep(500); judge("My sounds", await look(p, "#snSheet")); await p.click('[data-sn=tab][data-t=lib]'); await until(() => p.evaluate(x => !!document.querySelector('#snSheet [data-id="' + x + '"]'), NIGHT_ID));
      await p.evaluate(x => document.querySelector('#snSheet [data-id="' + x + '"] [data-sn=use]').click(), NIGHT_ID); await until(() => there(p, "#snWave")); await sleep(700); await shot(p, "g-" + lang + "-trim"); const tr = await look(p, "#snSheet"); judge("Trim and mix", tr);
      const at = await p.evaluate(() => { const w = document.getElementById("snWave").getBoundingClientRect(), n = document.getElementById("snWin").getBoundingClientRect(); return (n.left - w.left - 7) / (w.width - 14); }); check("G " + lang + ": the wave runs from the left, as time does", Math.abs(at - 42 / 154) < 0.02, at);
      await p.click("[data-sn=done]"); await sleep(600); judge("the chosen sound", await look(p, ".sn-add"));
      p = await inLang(() => open(V4, "sound.html?id=" + NIGHT_ID, VP)); await until(() => there(p, "#snPage")); await sleep(900); await shot(p, "g-" + lang + "-page"); judge("the sound's page", await look(p, ".page"));
      p = await inLang(track); await sleep(700); await shot(p, "g-" + lang + "-upload"); judge("Upload Track's boxes", await look(p, "#snRights"));
      const tick = await p.evaluate(() => { const c = getComputedStyle(document.querySelector("#snUseAs + .sn-box"), "::after"), t = document.getElementById("snHandle").querySelector("bdi"), at = i => { const r = document.createRange(); r.setStart(t.firstChild, i); r.setEnd(t.firstChild, i + 1); return r.getBoundingClientRect().left; }; return { right: parseFloat(c.borderRightWidth), left: parseFloat(c.borderLeftWidth), order: !!t && at(0) < at(1) }; }).catch(e => String(e).slice(0, 90)); check("G " + lang + ": the tick is a tick, and the @ stands before the name", tick.right > 0 && tick.left === 0 && tick.order === true, J(tick));
      if (process.env.ENGINE === "webkit") { W.W.extra.splice(W.W.extra.indexOf(prefs), 1); continue; }   // no camera in this engine here, so no Live
      const h = await inLang(async () => { const x = await host(); await x.evaluate(() => { if (!window.BFI18n) { const e = document.createElement("script"); e.src = "/scripts/i18n.js"; e.setAttribute("data-page", "home"); document.head.appendChild(e); } }); return x; });   // the stand-in Live page has no i18n.js of its own
      await until(() => h.evaluate(() => !!document.querySelector('#bflvTpop [data-lv="music"]')), 15000); await h.evaluate(() => { document.getElementById("bflvTools").click(); document.querySelector('#bflvTpop [data-lv="music"]').click(); }); await until(() => h.evaluate(() => document.querySelectorAll("#snLiveList [data-id]").length === 5)); await h.evaluate(x => document.querySelector('#snLiveList [data-id="' + x + '"] [data-sn=play]').click(), TEA_ID); await until(() => there(h, "#snLiveSheet [data-sn=stop]"), 12000); await sleep(700); await shot(h, "g-" + lang + "-live"); judge("the Live's Music", await look(h, "#snLiveSheet")); W.W.extra.splice(W.W.extra.indexOf(prefs), 1);
    }
  }

  /* ── U: Upload Track ── */
  async function track(idOf, size, desk) { const p = await open(ME, "profile.html", size || VP, desk ? false : undefined); await until(() => p.evaluate(() => typeof tracks !== "undefined" && tracks.length === 2), 12000); await p.evaluate(i => openMusicModal(i || undefined), idOf || null); await until(() => there(p, "#snRights")); await sleep(300); return p; }
  async function partU() {
    let p = await track(); await shot(p, "11-upload");
    const s = () => p.evaluate(() => ({ off: document.getElementById("musSaveBtn").disabled, own: document.getElementById("snOwn").checked, use: document.getElementById("snUseAs").checked, text: document.getElementById("snRights").textContent.replace(/\s+/g, " ").trim() })), a = await s(); await p.evaluate(() => document.querySelector("#snRights label").click()); const b = await s();
    check("U1. Save is off until the rights are ticked; the second box is ticked, as approved", a.off && !a.own && a.use && !b.off && b.own, J([a.off, a.own, a.use, b.off]));
    check("U2. the approved words", a.text === "I made this track, or I have the rights to share it.Required. Tracks that use someone else's music without permission are removed, and an account with three upheld notices is closed (Terms, section 7). Let me use it as a sound on my postsIt shows on your posts as Original sound \u00b7 @rose. Only you can use it.", a.text);
    p = await track(u(812)); const o = await s(); check("U3. an older track asks when it is edited", o.off && !o.own, J(o)); p = await track(u(811)); const c = await s(); check("U4. a confirmed one does not ask again", !c.off && c.own && c.use, J(c));
    p = await track(null, DESK, true); await shot(p, "11-upload-1440"); check("U5. on a computer the window holds them", await p.evaluate(() => { const r = document.getElementById("snRights").getBoundingClientRect(), m = document.getElementById("musSaveBtn").getBoundingClientRect(); return r.height > 60 && r.left > 0 && r.right < innerWidth && m.height > 0; }));
  }

})();
function partF() {
  const has = (f, x) => (FILES[f] || "").indexOf(x) !== -1;
  check("F1. the page and the script are kept for offline", has(SW, `"/scripts/bf-sounds.js",`) && /\n  "sound\.html",/.test(FILES[SW] || "") && has(SW, `var SHELL_REV = "snd1";`));
  check("F2. Back knows both sheets", has(BK, `["#snSheet", "[data-sn=close],[data-sn=back]"],`));
  check("F3. every post with a sound says whose it is: the one line is made in one place", has(BS, `function words(s)`) && has(BS, `esc(s.license_label)`) && !/innerHTML = s\.title/.test(FILES[BS] || ""));
  check("F4. nothing of it is loaded unless there is a sound to show", ["dashboard.html", "home.html", CP, PR].every(f => !/<script src="\/scripts\/bf-sounds\.js"/.test(FILES[f] || require("fs").readFileSync(path.join(H.FRONTEND, f), "utf8"))));
}
