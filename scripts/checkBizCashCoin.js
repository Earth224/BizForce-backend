"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkBizCashCoin.js — BZC (Dec 10 2026): the BizCash coin is the owner's
   approved coin image everywhere, shown exactly as approved (no shine, light,
   glow, shadow, filter, opacity, blend, overlay or animation on or over it),
   sharp at 1x, 2x and 3x, never stretched, in the drawn coin's own box; and
   the checks that make temporary Chrome profiles or folders delete them.

   The coins: Home's phone feed (Tip BFC on the rail, 30 px; scripts/bf-feed.js),
   the Live viewer's Tip (22 px; scripts/bf-live.js) and Lead Radar's "tip"
   activity (20 px; agents/lead-radar.html); the files in images/bizcash/.

     S. static: no drawn $ coin left in any page, script or stylesheet; every
        coin an <img> with srcset 1x, 2x, 3x (coin-D, coin-2D, coin-3D),
        square, alt="" and aria-hidden; the shipped files exactly the used ones
     B. a real browser (Playwright's own headless Chromium: PW_CHROMIUM_EXE,
        else its default, else the system Chrome; always its own temporary
        profile), the real pages served from the frontend with the API
        answered from fixtures (never the network, never the database): at 360,
        390, 430 and 1440 each coin's box and its button's box equal the drawn
        coin's (scripts/bizCashCoinBefore.json, recorded from ef4e01e with
        COIN_RECORD=1); at DPR 1, 2 and 3 the file chosen is at least the CSS
        size times the DPR; not stretched, object-fit contain; no effect on the
        coin or any element it sits in; nothing over it
     H. no halo: at 3x, the page with the coin and without it, compared on the
        transparent pixels 2 to 5 device px outside the coin's own edge: none
        lighter than the page by more than 8 levels
     T. the temporary folders: the checks that make them track and delete them
        (scripts/_tempClean.js); its handlers run in child processes (a normal
        end, an uncaught error, SIGINT, SIGTERM, the stale sweep); no check's
        folder older than 30 minutes is left in Temp

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs"), os = require("os"), path = require("path"), zlib = require("zlib"), { spawnSync, execFileSync } = require("child_process");
const H = require("./_p21Harness");

const FEED = "scripts/bf-feed.js", LIVE = "scripts/bf-live.js", LRP = "agents/lead-radar.html", SW = "sw.js", HOME = "home.html";
const TCLEAN = "@scripts/_tempClean.js", PHONE = "@scripts/browserCheckPhone.js", CRON = "@scripts/checkCronJobs.js";
const OLD_COIN = ["M12 7v10M9 9.5c", "M14.5 9.2c"];   // the drawn $ coin's two paths (Live; the feed and Lead Radar)
const MUTATIONS = {
  // S
  "old-coin-back": [[LIVE, "hidden>' + coinImg(22) + '</button>'", "hidden>' + '<svg width=\"22\" height=\"22\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 7v10M9 9.5c0-1.2 1.3-2 3-2s3 .8 3 2-1.3 1.8-3 2.2-3 1-3 2.3 1.3 2 3 2 3-.8 3-2\"/></svg>' + '</button>'"]],
  "srcset-no-3x": [[FEED, "+ \" 2x, \" + f(3 * d) + ' 3x\"", "+ ' 2x\""]],
  "file-unused": [[FEED, "coinImg(30) + '<span>Tip BFC</span></button>'\n      : ", "coinImg(22) + '<span>Tip BFC</span></button>'\n      : "], [FEED, "' disabled tabindex=\"-1\" aria-hidden=\"true\">' + coinImg(30)", "' disabled tabindex=\"-1\" aria-hidden=\"true\">' + coinImg(22)"]],
  // B
  "blurry-3x": [[LRP, "/images/bizcash/coin-60.png 3x", "/images/bizcash/coin-40.png 3x"]],
  "stretched-fill": [[FEED, ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:30px;height:30px;object-fit:contain}", ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:30px;height:30px;object-fit:fill}"]],
  "stretched-squashed": [[LIVE, "\".bflv-round .bf-coin{flex:none;width:22px;height:22px;object-fit:contain}\"", "\".bflv-round .bf-coin{flex:none;width:22px;height:18px;object-fit:fill}\""]],
  "box-moved": [[LRP, ".lr-ico .bf-coin { flex: none; width: 20px; height: 20px; object-fit: contain; }", ".lr-ico .bf-coin { flex: none; width: 20px; height: 20px; object-fit: contain; margin-left: 3px; }"]],
  "shadow-back": [[FEED, "height:30px;object-fit:contain}", "height:30px;object-fit:contain;filter:drop-shadow(0 1px 2px rgba(0,0,0,.7))}"]],
  "faded": [[LIVE, "height:22px;object-fit:contain}\"", "height:22px;object-fit:contain;opacity:.92}\""]],
  "shine-overlay": [[LIVE, "    \".bflv-round.is-tip{color:#F2DC9A}\",", "    \".bflv-round.is-tip{color:#F2DC9A;position:relative}\", \".bflv-round.is-tip::after{content:\\\"\\\";position:absolute;inset:0;border-radius:21px;background:linear-gradient(120deg,transparent 30%,rgba(255,255,255,.45) 50%,transparent 70%)}\","]],
  "halo": [[FEED, "height:30px;object-fit:contain}", "height:30px;object-fit:contain;border-radius:50%;background:radial-gradient(circle,#fff 0 66%,transparent 72%)}"]],
  // T
  "temp-no-exit-handler": [[TCLEAN, "  process.on(\"exit\", removeAll);\n", ""]],
  "temp-phone-kept": [[PHONE, "    require(\"./_tempClean\").remove(chrome.profile, chrome.proc);", "    void 0;"]],
  "temp-cron-untracked": [[CRON, "const TMP = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), \"bf-cronjobs-\")));", "const TMP = fs.mkdtempSync(path.join(os.tmpdir(), \"bf-cronjobs-\"));"]]
};
const T = H.setup(__filename, MUTATIONS, [FEED, LIVE, LRP, SW, HOME, TCLEAN, PHONE, CRON]);
const { check, finish } = T;
const J = JSON.stringify;
const FE = H.FRONTEND, BE = H.REPO;
const BEFORE_FILE = path.join(__dirname, "bizCashCoinBefore.json"), BEFORE_SHA = "ef4e01e";
const RECORD = process.env.COIN_RECORD === "1";
const WIDTHS = [[360, 780], [390, 844], [430, 932], [1440, 900]];

/* ── a PNG decoder (8-bit RGB or RGBA, not interlaced: the coin files and Chrome's screenshots) ── */
function png(buf) {
  if (buf.readUInt32BE(0) !== 0x89504e47) throw new Error("not a PNG");
  let p = 8, w, h, ct, depth, inter; const idat = [];
  while (p < buf.length) { const len = buf.readUInt32BE(p), type = buf.toString("ascii", p + 4, p + 8), d = buf.subarray(p + 8, p + 8 + len);
    if (type === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); depth = d[8]; ct = d[9]; inter = d[12]; } else if (type === "IDAT") idat.push(d); else if (type === "IEND") break; p += 12 + len; }
  if (depth !== 8 || (ct !== 6 && ct !== 2) || inter) throw new Error("PNG kind " + depth + "/" + ct + "/" + inter);
  const bpp = ct === 6 ? 4 : 3, raw = zlib.inflateSync(Buffer.concat(idat)), stride = w * bpp, out = new Uint8Array(w * h * 4);
  let prev = new Uint8Array(stride), cur = new Uint8Array(stride);
  for (let y = 0; y < h; y++) { const f = raw[y * (stride + 1)], src = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let i = 0; i < stride; i++) { const a = i >= bpp ? cur[i - bpp] : 0, u = prev[i], c = i >= bpp ? prev[i - bpp] : 0; let v = src[i];
      if (f === 1) v += a; else if (f === 2) v += u; else if (f === 3) v += (a + u) >> 1; else if (f === 4) { const q = a + u - c, pa = Math.abs(q - a), pb = Math.abs(q - u), pc = Math.abs(q - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? u : c; }
      cur[i] = v & 255; }
    for (let x = 0; x < w; x++) { const o = (y * w + x) * 4; out[o] = cur[x * bpp]; out[o + 1] = cur[x * bpp + 1]; out[o + 2] = cur[x * bpp + 2]; out[o + 3] = bpp === 4 ? cur[x * bpp + 3] : 255; }
    const t = prev; prev = cur; cur = t; }
  return { w, h, data: out };
}

/* ── the frontend as the browser gets it: the check's files (mutations applied) or the disk; COIN_RECORD=1: the commit before BZC ── */
const gitCache = {};
function serveText(rel) {
  if (RECORD) { if (!(rel in gitCache)) { try { gitCache[rel] = execFileSync("git", ["-C", FE, "show", BEFORE_SHA + ":" + rel], { maxBuffer: 64 << 20 }); } catch (e) { gitCache[rel] = null; } } return gitCache[rel]; }
  if (T.FILES[rel] != null) return Buffer.from(T.FILES[rel], "utf8");
  try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; }
}
/* the file the browser chose, in device pixels (an <img> with srcset reports naturalWidth divided by the density) */
function natPx(url) { try { return png(serveText(String(url).replace(/^\/+/, ""))).w; } catch (e) { return 0; } }
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon" };

/* ── the API's answers (fixtures): a paid member, Lee's post that can be tipped, a live that can be tipped, a tip on Lead Radar ── */
const NOW = Date.parse("2026-12-10T15:00:00Z"), ME = { id: "00000000-0000-4000-8000-00000000c0a1", name: "Maya Clay", handle: "maya", email: "maya@example.test" };
const LEE = { id: "00000000-0000-4000-8000-00000000c0a2", name: "Lee Ceramics", handle: "lee" };
function apiAnswer(u, counts) {
  const p = u.pathname, json = b => ({ status: 200, contentType: "application/json", body: JSON.stringify(b) });
  if (p === "/api/auth/me") return json({ user: ME, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
  if (p === "/api/feed/following") return json({ posts: [{ id: "00000000-0000-4000-8000-00000000c0b1", author: LEE, body: "A new glaze, fresh from the kiln.", photos: [], like_count: 3, comment_count: 1, share_count: 0,
    liked: false, saved: false, can_tip: true, audience: "public", intent: "share", kind: "post", mine: false, following: true, created_at: new Date(NOW - 3600e3).toISOString(), published_at: new Date(NOW - 3600e3).toISOString() }], next_cursor: null });
  if (p === "/api/live/s1") return json({ id: "s1", title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null, watching: 3, server_now: Date.now(), host: LEE, following: true, mine: false });
  if (p === "/api/live/s1/events") {
    counts.events = (counts.events || 0) + 1;
    if (counts.events > 1) return { status: 404, contentType: "application/json", body: "{}" };
    const hello = { live: { id: "s1", title: "Reading chapter 3", state: "live" }, you: ME.id, resumed: false, host_id: LEE.id, mine: false, can_comment: true, can_tip: true, muted: false, comments: [], product: null };
    return { status: 200, contentType: "text/event-stream", body: "id: 1\nevent: hello\ndata: " + JSON.stringify(hello) + "\n\n" };
  }
  if (/^\/api\/live\/s1\/links/.test(p)) return json({ urls: {}, from: 0, count: 60 });
  if (p === "/api/leads") return json({ leads: [], stats: null, sources_on: null, weaker_hidden: 0 });
  if (p === "/api/inbound") return json({ items: [{ id: "00000000-0000-4000-8000-00000000c0c1", kind: "tip", kind_label: "Tip", status: "new", status_label: "New", who: LEE.name,
    created_at: new Date(NOW - 7200e3).toISOString(), summary: "Tipped you 25 BFC on your post", open: { href: "/home.html" } }], counts: { new: 1, talking: 0, won: 0, lost: 0 } });
  return json({});
}

/* the pages: each coin's container (its box must not move either) and the coin in it: the image now, the drawn coin before */
const PAGES = [
  { key: "feed", url: "https://bizforceai.net/home.html", wrap: "#feed .bfp-tip.is-member", ready: "!!document.querySelector('#feed .bfp-tip.is-member')" },
  { key: "live", url: "https://bizforceai.net/home.html", wrap: ".bflv-round.is-tip", ready: "!!document.querySelector('.bflv-round.is-tip') && !document.querySelector('.bflv-round.is-tip').hidden", go: "window.BFLive && window.BFLive.watch('s1')" },
  { key: "leadradar", url: "https://bizforceai.net/agents/lead-radar.html#inbound", wrap: ".lr-ico-tip", ready: "!!document.querySelector('.lr-ico-tip')" }
];
const SEED = "try{localStorage.setItem('bf_token','coin-check-token');localStorage.setItem('bf_user'," + J(J(ME)) + ");}catch(e){}" +
  "(function(){var s=20261210;Math.random=function(){s=(s*1664525+1013904223)>>>0;return s/4294967296;};})();";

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

async function openPage(browser, P, w, h, dpr) {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: dpr, isMobile: w < 760, hasTouch: w < 760, serviceWorkers: "block",
    userAgent: w < 760 ? "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1" : undefined });
  const counts = {}, errors = [];
  await ctx.addInitScript(SEED);
  await ctx.route("**/*", route => {
    let u; try { u = new URL(route.request().url()); } catch (e) { return route.abort(); }
    if (u.pathname.startsWith("/api/")) return route.fulfill(apiAnswer(u, counts));
    if (u.hostname === "bizforceai.net") {
      const rel = decodeURIComponent(u.pathname).replace(/^\/+/, "") || "index.html";
      const body = serveText(rel);
      return body == null ? route.fulfill({ status: 404, body: "" }) : route.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return route.abort();
  });
  const page = await ctx.newPage();
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto(P.url, { waitUntil: "load", timeout: 30000 });
  if (P.go) { await page.waitForFunction("!!window.BFLive", null, { timeout: 15000 }); await page.evaluate(P.go); }
  await page.waitForFunction(P.ready, null, { timeout: 20000 });
  await page.waitForFunction("[].every.call(document.querySelectorAll('img.bf-coin'),function(i){return i.complete;})", null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(400);
  return { ctx, page, errors };
}

/* everything about a page's coin, read in the page */
const READ = `(function(sel){
  var wrap=document.querySelector(sel); if(!wrap) return {wrap:null};
  var el=wrap.querySelector('img.bf-coin')||wrap.querySelector('svg'), box=function(e){var r=e.getBoundingClientRect();return r.width||r.height?[r.x,r.y,r.width,r.height].map(function(v){return Math.round(v*100)/100;}):null;};
  var out={wrap:box(wrap),coin:el?box(el):null,tag:el?el.tagName.toLowerCase():null};
  if(!el||el.tagName!=='IMG') return out;
  var cs=getComputedStyle(el);
  out.img={src:el.getAttribute('src'),srcset:el.getAttribute('srcset'),current:el.currentSrc.replace(location.origin,''),nw:el.naturalWidth,nh:el.naturalHeight,
    w:+el.getAttribute('width'),h:+el.getAttribute('height'),alt:el.getAttribute('alt'),aria:el.getAttribute('aria-hidden'),fit:cs.objectFit,complete:el.complete};
  out.fx={filter:cs.filter,opacity:cs.opacity,blend:cs.mixBlendMode,anim:cs.animationName,shadow:cs.boxShadow,bgImage:cs.backgroundImage,bgColor:cs.backgroundColor,
    outline:cs.outlineStyle==='none'||cs.outlineWidth==='0px'?'none':cs.outlineStyle+' '+cs.outlineWidth,transform:cs.transform,clip:cs.clipPath,mask:cs.webkitMaskImage||cs.maskImage||'none',
    isolation:cs.isolation};
  var anc=[],e=el.parentElement;
  while(e&&e!==document.documentElement){var c=getComputedStyle(e);
    if(c.opacity!=='1'||c.filter!=='none'||c.mixBlendMode!=='normal'||(c.backdropFilter&&c.backdropFilter!=='none'))anc.push([e.tagName+(e.id?'#'+e.id:'')+'.'+String(e.className).split(' ').join('.'),c.opacity,c.filter,c.mixBlendMode,c.backdropFilter]);
    e=e.parentElement;}
  out.ancestors=anc;
  var pseudo=[];[el.parentElement,wrap].forEach(function(p){if(!p)return;['::before','::after'].forEach(function(ps){var c=getComputedStyle(p,ps).content;if(c&&c!=='none'&&c!=='normal')pseudo.push([p.className,ps,c]);});});
  out.pseudo=pseudo;
  var r=el.getBoundingClientRect(),pts=[[.5,.5],[.3,.3],[.7,.3],[.3,.7],[.7,.7]],over=[];
  pts.forEach(function(q){var x=r.x+r.width*q[0],y=r.y+r.height*q[1],h=document.elementFromPoint(x,y);if(h!==el)over.push([q,h?h.tagName+'.'+String(h.className):null]);});
  out.over=over; out.dpr=devicePixelRatio; out.bg=getComputedStyle(document.body).backgroundColor;
  return out;})`;

/* the halo: the page with the coin and without it, at 3x, on the transparent ring 2 to 5 device px outside the coin's edge */
async function halo(page, sel, coinBox, file) {
  const src = png(fs.readFileSync(file)), S = 3;
  const x0 = Math.floor(coinBox[0]) - 3, y0 = Math.floor(coinBox[1]) - 3, cw = Math.ceil(coinBox[2]) + 7, ch = Math.ceil(coinBox[3]) + 7;
  const clip = { x: x0, y: y0, width: cw, height: ch };
  const a = png(await page.screenshot({ clip, animations: "disabled" }));
  await page.evaluate(s => { document.querySelector(s).querySelector("img.bf-coin").style.visibility = "hidden"; }, sel);
  const b = png(await page.screenshot({ clip, animations: "disabled" }));
  await page.evaluate(s => { document.querySelector(s).querySelector("img.bf-coin").style.visibility = ""; }, sel);
  // the coin's own alpha at device pixels (the file is 3 x the CSS size, drawn 1 : 1 at 3x), padded so the ring may leave the square
  const ox = (coinBox[0] - x0) * S, oy = (coinBox[1] - y0) * S, scale = src.w / (coinBox[2] * S);
  const alphaAt = (X, Y) => { const sx = Math.floor((X - ox) * scale), sy = Math.floor((Y - oy) * scale); return sx < 0 || sy < 0 || sx >= src.w || sy >= src.h ? 0 : src.data[(sy * src.w + sx) * 4 + 3]; };
  const W = a.w, Hh = a.h, solid = new Uint8Array(W * Hh);
  for (let Y = 0; Y < Hh; Y++) for (let X = 0; X < W; X++) solid[Y * W + X] = alphaAt(X, Y) > 0 ? 1 : 0;
  const lum = (img, i) => 0.2126 * img.data[i * 4] + 0.7152 * img.data[i * 4 + 1] + 0.0722 * img.data[i * 4 + 2];
  let ring = 0, lighter = 0, maxLift = -255, worst = null;
  for (let Y = 0; Y < Hh; Y++) for (let X = 0; X < W; X++) {
    if (solid[Y * W + X]) continue;
    let d = 99; for (let dy = -5; dy <= 5 && d > 1; dy++) for (let dx = -5; dx <= 5; dx++) { const xx = X + dx, yy = Y + dy; if (xx >= 0 && yy >= 0 && xx < W && yy < Hh && solid[yy * W + xx]) d = Math.min(d, Math.max(Math.abs(dx), Math.abs(dy))); }
    if (d < 2 || d > 5) continue;
    ring++; const lift = lum(a, Y * W + X) - lum(b, Y * W + X);
    if (lift > maxLift) { maxLift = lift; worst = [X, Y]; }
    if (lift > 8) lighter++;
  }
  return { ring, lighter, maxLift: Math.round(maxLift * 10) / 10, worst, size: [W, Hh] };
}

(async function main() {
  /* ── S ── */
  console.log("\n══ S. the coin in the code ══");
  const walk = (dir, out) => { for (const n of fs.readdirSync(dir)) { if (n === ".git" || n === "node_modules") continue; const p = path.join(dir, n), st = fs.statSync(p);
    if (st.isDirectory()) walk(p, out); else if (/\.(html|js|css|svg)$/.test(n)) out.push(path.relative(FE, p).split(path.sep).join("/")); } return out; };
  const feFiles = walk(FE, []);
  const textOf = rel => T.FILES[rel] != null ? T.FILES[rel] : fs.readFileSync(path.join(FE, rel), "utf8");
  const oldHits = feFiles.filter(rel => { const t = textOf(rel); return OLD_COIN.some(s => t.indexOf(s) !== -1); });
  check("S1. no drawn $ coin left in any page, script or stylesheet of the frontend (" + feFiles.length + " files)", oldHits.length === 0, J(oldHits));
  // every coin's markup: coinImg(D) in the feed and Live (its srcset built by f(d), f(2 * d), f(3 * d)), the literal one on Lead Radar
  const coinFn = t => { const i = t.indexOf("function coinImg(d) {"); return i === -1 ? "" : t.slice(i, t.indexOf("\n  }", i) + 4); };
  const vm = require("vm"), markups = [];
  for (const f of [FEED, LIVE]) {
    const fn = coinFn(T.FILES[f]); let make = null; try { make = vm.runInNewContext("(" + fn.replace(/^function coinImg/, "function") + ")"); } catch (e) { /* none */ }
    const sizes = [...T.FILES[f].matchAll(/coinImg\((\d+)\)/g)].map(m => +m[1]);
    for (const d of sizes) markups.push({ file: f, d, html: make ? make(d) : "" });
  }
  for (const m of T.FILES[LRP].matchAll(/<img class="bf-coin"[^>]*>/g)) markups.push({ file: LRP, d: +(/width="(\d+)"/.exec(m[0]) || [])[1], html: m[0] });
  const markupOk = m => { const a = k => (new RegExp(" " + k + "=\"([^\"]*)\"").exec(m.html) || [])[1], d = m.d, f = n => "/images/bizcash/coin-" + n + ".png";
    return /^<img class="bf-coin" /.test(m.html) && a("src") === f(d) && a("srcset") === f(d) + " 1x, " + f(2 * d) + " 2x, " + f(3 * d) + " 3x" && +a("width") === d && +a("height") === d && a("alt") === "" && a("aria-hidden") === "true"; };
  check("S2. every coin is an <img class=\"bf-coin\"> with srcset 1x, 2x and 3x (coin-D, coin-2D, coin-3D), width = height = D, alt=\"\" and aria-hidden (the button keeps its label): " + markups.map(m => m.file.split("/").pop() + " " + m.d).join(", "),
    markups.length >= 4 && markups.every(markupOk) && new Set(markups.map(m => m.file)).size === 3, J(markups.filter(m => !markupOk(m)).map(m => [m.file, m.d, m.html.slice(0, 220)])));
  const used = new Set(markups.flatMap(m => [m.d, 2 * m.d, 3 * m.d]).map(n => "coin-" + n + ".png"));
  const shipped = fs.readdirSync(path.join(FE, "images", "bizcash")).sort();
  const dims = shipped.map(f => { try { const p = png(fs.readFileSync(path.join(FE, "images", "bizcash", f))); const n = +(/^coin-(\d+)\.png$/.exec(f) || [])[1];
    return [f, p.w, p.h, p.w === n && p.h === n && p.data[3] === 0 && p.data[p.data.length - 1] === 0]; } catch (e) { return [f, 0, 0, false]; } });
  check("S3. images/bizcash/ ships exactly the files the coins use (" + [...used].sort().join(", ") + "), each N x N as its name says, transparent around the coin",
    J([...used].sort()) === J(shipped) && dims.every(d => d[3]), J({ used: [...used].sort(), shipped, dims }));
  const swList = (T.FILES[SW].match(/"\/images\/bizcash\/coin-\d+\.png"/g) || []).map(s => s.slice(17, -1)).sort();
  check("S4. sw.js SHELL_REV \"bzc\" and the shell precaches every coin file (the drawn coin was inside its precached scripts)",
    /\nvar SHELL_REV = "bzc";/.test(T.FILES[SW]) && J(swList) === J(shipped), J(swList));

  /* ── T ── */
  console.log("\n══ T. the temporary folders ══");
  const MAKERS = [["browserCheckAgents.js", "bf-agent-tabs-"], ["browserCheckCardMaker.js", "bf-card-maker-"], ["browserCheckDashboard.js", "bf-cc-tabs-"], ["browserCheckPhone.js", "bf-phone-"],
    ["browserCheckSignIn.js", "bf-signin-"], ["browserCheckSocial.js", "bf-social-clean-"], ["buildBrandAssets.js", "bf-brand-"], ["checkCronJobs.js", "bf-cronjobs-"], ["checkRunChecks.js", "bf-runchecks-"], ["checkScratchSchema.js", "scratchschema-"]];
  const beText = f => T.FILES["@scripts/" + f] != null ? T.FILES["@scripts/" + f] : fs.readFileSync(path.join(__dirname, f), "utf8");
  const allMk = fs.readdirSync(__dirname).filter(f => /\.js$/.test(f) && f !== "checkBizCashCoin.js" && /mkdtempSync\(/.test(beText(f)));
  const wired = MAKERS.map(([f, p]) => { const t = beText(f);
    return [f, new RegExp("TC\\.track\\(fs\\.mkdtempSync\\(path\\.join\\(os\\.tmpdir\\(\\), \"" + p + "\"\\)\\)\\)").test(t), /TC\.sweepStale\("/.test(t),
      /^\s*(?:\} finally \{ )?(?:require\("\.\/_tempClean"\)|TC)\.remove\((?:chrome\.profile, chrome\.proc|TMP|tmp)\);/m.test(t), (t.match(/TC\.track\(profile, proc\)/g) || []).length === (/spawn\(CHROME/.test(t) ? 1 : 0)]; });
  check("T1. every script that makes a temporary folder (" + allMk.length + " found by mkdtempSync) tracks it the moment it is made, sweeps its own old leftovers, and deletes it in its finally (Chrome closed first)",
    J(allMk.sort()) === J(MAKERS.map(m => m[0]).sort()) && wired.every(w => w[1] && w[2] && w[3] && w[4]), J({ allMk, bad: wired.filter(w => !(w[1] && w[2] && w[3] && w[4])) }));
  // _tempClean in child processes, from the check's copy (mutations reach it)
  const tc = require("./_tempClean");
  const lab = tc.track(fs.mkdtempSync(path.join(os.tmpdir(), "bf-coincheck-")));
  fs.writeFileSync(path.join(lab, "_tempClean.js"), T.FILES[TCLEAN]);
  const child = (name, body) => { const dir = path.join(os.tmpdir(), "bf-coincheck-" + name + "-" + process.pid); fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(path.join(dir, "f.txt"), "x");
    const r = spawnSync(process.execPath, ["-e", "const TC=require(" + J(path.join(lab, "_tempClean.js")) + ");TC.track(" + J(dir) + ");" + body], { encoding: "utf8", timeout: 30000 });
    const left = fs.existsSync(dir); if (left) tc.remove(dir); return [name, r.status, left]; };
  const runs = [child("end", "setTimeout(()=>{},50);"), child("exit1", "process.exit(1);"), child("throw", "setTimeout(()=>{throw new Error('boom');},20);"),
    child("sigint", "setTimeout(()=>process.emit('SIGINT'),20);setTimeout(()=>{},5000);"), child("sigterm", "setTimeout(()=>process.emit('SIGTERM'),20);setTimeout(()=>{},5000);")];
  check("T2. the folder goes after a normal end, process.exit(1), an uncaught error, Ctrl+C (SIGINT, exit 130) and SIGTERM (exit 143)",
    runs.every(r => r[2] === false) && runs[3][1] === 130 && runs[4][1] === 143, J(runs));
  // the stale sweep: a hard-killed run's Chrome profile (no Chrome holds it, 5 minutes old) and scratch folder (4 hours old) go; a fresh one stays
  const mk = (n, f, ageMs) => { const d = path.join(os.tmpdir(), "bf-coinsweep-" + process.pid + "-" + n); /* its own prefix: mutation runs in parallel never sweep each other's */ fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, f), "x"); const t = new Date(Date.now() - ageMs); fs.utimesSync(d, t, t); return d; };
  const sw1 = mk("prof", "Local State", 5 * 60e3), sw2 = mk("scr", "data.txt", 4 * 3600e3), sw3 = mk("fresh", "data.txt", 60e3);
  const sweptBy = spawnSync(process.execPath, ["-e", "process.stdout.write(String(require(" + J(path.join(lab, "_tempClean.js")) + ").sweepStale('bf-coinsweep-" + process.pid + "-')))"], { encoding: "utf8", timeout: 30000 });
  const sweep = [fs.existsSync(sw1), fs.existsSync(sw2), fs.existsSync(sw3), sweptBy.stdout];
  [sw1, sw2, sw3].forEach(d => { if (fs.existsSync(d)) tc.remove(d); });
  check("T3. the stale sweep removes a hard-killed run's Chrome profile (no Chrome holds it) and an old scratch folder, and keeps a fresh one", J(sweep) === J([false, false, true, "2"]), J(sweep));
  // the sweep test's own folders are left out: they are backdated on purpose, and a parallel mutation run may see one in the moment before its own run sweeps it
  const stale = fs.readdirSync(os.tmpdir()).filter(n => MAKERS.some(m => n.startsWith(m[1])) || n.startsWith("bf-coincheck-"))
    .filter(n => { try { return Date.now() - fs.statSync(path.join(os.tmpdir(), n)).mtimeMs > 30 * 60e3; } catch (e) { return false; } });
  check("T4. no check's temporary folder older than 30 minutes is left in Temp", stale.length === 0, J(stale));

  /* ── B and H ── */
  console.log("\n══ B. the coin in a real browser ══");
  const L = await browserLaunch();
  if (!L.browser) { check("B0. a headless Chromium starts (PW_CHROMIUM_EXE, Playwright's default, or the system Chrome)", false, L.err); tc.remove(lab); finish(); return; }
  console.log("    browser: " + L.exe + " (" + L.browser.version() + ")");
  const before = RECORD ? {} : (() => { try { return JSON.parse(fs.readFileSync(BEFORE_FILE, "utf8")); } catch (e) { return null; } })();
  const now = {}, sharp = [], halos = [], errs = [];
  try {
    for (const P of PAGES) for (const [w, h] of WIDTHS) {
      const dpr = RECORD ? 1 : 3;
      let o; try { o = await openPage(L.browser, P, w, h, dpr); } catch (e) { now[P.key + "@" + w] = { err: String(e.message || e).split("\n")[0] }; continue; }
      const m = await o.page.evaluate(READ + "(" + J(P.wrap) + ")");
      now[P.key + "@" + w] = m; errs.push(...o.errors.map(x => P.key + "@" + w + ": " + x));
      if (!RECORD && m.img && m.coin) {
        sharp.push([P.key, w, 3, m.img.current, natPx(m.img.current), m.coin[2]]);
        halos.push([P.key, w, await halo(o.page, P.wrap, m.coin, path.join(FE, "images", "bizcash", "coin-" + Math.round(m.coin[2] * 3) + ".png")).catch(e => ({ err: String(e.message || e).slice(0, 160) }))]);
      }
      await o.ctx.close();
    }
    if (RECORD) {
      fs.writeFileSync(BEFORE_FILE, JSON.stringify({ note: "BZC (Dec 10 2026): the drawn coin's boxes at " + BEFORE_SHA + " (checkBizCashCoin.js, COIN_RECORD=1)", sha: BEFORE_SHA, boxes: now }, null, 1) + "\n");
      console.log("    recorded " + Object.keys(now).length + " boxes to " + BEFORE_FILE + ": " + J(now).slice(0, 600));
    } else {
      // DPR 1 and 2 at 390: the file the browser picks for each
      for (const P of PAGES) for (const dpr of [1, 2]) {
        try { const o = await openPage(L.browser, P, 390, 844, dpr); const m = await o.page.evaluate(READ + "(" + J(P.wrap) + ")"); if (m.img) sharp.push([P.key, 390, dpr, m.img.current, natPx(m.img.current), m.coin[2]]); await o.ctx.close(); }
        catch (e) { sharp.push([P.key, 390, dpr, "error " + String(e.message || e).split("\n")[0], 0, 0]); }
      }
      const shown = Object.entries(now).filter(([, m]) => m && m.img && m.coin);
      const phone = k => !/@1440$/.test(k);
      check("B1. the coin shows as the image on each page on a phone (the feed's Tip BFC, Live's Tip, Lead Radar's tip) at 360, 390 and 430",
        PAGES.every(P => WIDTHS.filter(x => x[0] < 760).every(([w]) => { const m = now[P.key + "@" + w]; return m && m.tag === "img" && m.img && m.img.complete && m.img.nw > 0; })), J(Object.fromEntries(Object.entries(now).map(([k, m]) => [k, m && (m.err || m.tag)]))));
      const boxDiff = !before ? ["no " + BEFORE_FILE] : Object.keys(before.boxes).filter(k => { const a = before.boxes[k] || {}, b = now[k] || {}; return J(a.wrap) !== J(b.wrap) || J(a.coin) !== J(b.coin); })
        .map(k => [k, (before.boxes[k] || {}).wrap, (now[k] || {}).wrap, (before.boxes[k] || {}).coin, (now[k] || {}).coin]);
      check("B2. no box moves: each coin's box and its button's (or tile's) box are exactly the drawn coin's at " + BEFORE_SHA + ", at 360, 390, 430 and 1440", boxDiff.length === 0, J(boxDiff));
      const blurry = sharp.filter(s => !(s[4] >= Math.round(s[5] * s[2]) - 0.01) || !new RegExp("coin-" + Math.round(s[5] * s[2]) + "\\.png$").test(s[3]));
      check("B3. sharp: at DPR 1, 2 and 3 the browser takes the file of exactly CSS size x DPR (natural size never under it): " + sharp.map(s => s[0] + "@" + s[1] + "x" + s[2] + " " + String(s[3]).split("/").pop() + " " + s[4] + "px").join(", "),
        PAGES.every(P => [1, 2, 3].every(d => sharp.some(x => x[0] === P.key && x[2] === d))) && blurry.length === 0, J(blurry));
      const stretched = shown.filter(([, m]) => m.img.fit !== "contain" || Math.abs(m.coin[2] / m.coin[3] - m.img.nw / m.img.nh) > 0.001 || m.img.w !== m.img.h);
      check("B4. never stretched: rendered width : height equals the image's (1 : 1), object-fit contain", shown.length >= 9 && stretched.length === 0, J(stretched.map(([k, m]) => [k, m.coin, m.img.fit])));
      const FX_OK = { filter: "none", opacity: "1", blend: "normal", anim: "none", shadow: "none", bgImage: "none", bgColor: "rgba(0, 0, 0, 0)", outline: "none", transform: "none", clip: "none", mask: "none" };
      const fx = shown.map(([k, m]) => [k, Object.keys(FX_OK).filter(p => m.fx[p] !== FX_OK[p]).map(p => p + "=" + m.fx[p]), m.ancestors, m.pseudo]).filter(x => x[1].length || x[2].length || x[3].length);
      check("B5. nothing on the coin: no filter or shadow, opacity 1, no blend, animation, background, outline, transform, clip or mask; no element it sits in fades, filters or blends it; no ::before or ::after on its button",
        shown.length >= 9 && fx.length === 0, J(fx));
      const over = shown.filter(([, m]) => m.over.length);
      check("B6. nothing over the coin: at its centre and four inner points the topmost element is the coin itself", shown.length >= 9 && over.length === 0, J(over.map(([k, m]) => [k, m.over])));
      check("B7. no page error on any coin page", errs.length === 0, J(errs.slice(0, 6)));
      console.log("\n══ H. no light halo around the coin ══");
      const bad = halos.filter(([, , r]) => !r || r.err || r.ring < 20 || r.lighter > 0);
      check("H1. at 3x, no pixel just outside the coin's edge (its transparent ring, 2 to 5 device px out) is lighter than the page by more than 8 levels: " +
        halos.map(([k, w, r]) => k + "@" + w + " max " + (r && r.maxLift)).join(", "), halos.length >= 9 && bad.length === 0, J(bad));
    }
  } finally {
    await L.browser.close().catch(() => {});
    tc.remove(lab);
  }
  finish();
})().catch(e => { check("the check ran to its end", false, (e && e.stack) || e); finish(); });
