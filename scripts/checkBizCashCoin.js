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
   checkBizCashCoin.js — BZC (Dec 10 2026): the BizCash coin is the owner's
   approved coin image everywhere, shown exactly as approved (no shine, light,
   glow, shadow, filter, opacity, blend, overlay or animation on or over it),
   sharp at 1x, 2x and 3x, never stretched, in the drawn coin's own box; and
   the checks that make temporary Chrome profiles or folders delete them.
   NAMED (Dec 10 2026, BZC2): AND every other BFC icon: the profile's gold
   Wallet button (32 px coin, board profile-coin.png), the dashboard's BFC
   Wallet card (its tile in the HQ orbit boxes and the HQ view rows: an
   image-set background, 28 / 22 / 20 px) and the wallet's balance card (the
   coin big between Available Balance and the amount, board wallet-A.png).

   The coins: Home's phone feed (Tip BFC on the rail, 30 px; scripts/bf-feed.js),
   the Live viewer's Tip (22 px; scripts/bf-live.js), Lead Radar's "tip"
   activity (20 px; agents/lead-radar.html), the profile's Wallet button (32 px;
   scripts/bf-profile-shell.js), the BFC Wallet card (dashboard.html) and the
   wallet (90 / 100 / 112 / 128 px; wallet.html); the files in images/bizcash/.

     S. static: no drawn coin left (the old $ paths, any drawing in a BFC place);
        every coin an <img> (or <picture> source) with srcset 1x, 2x, 3x, or an
        image-set background, of exactly D, 2D and 3D px; the shipped files
        exactly the used ones; the shell's SHELL_REV and precache
     B. a real browser (Playwright's own headless Chromium: PW_CHROMIUM_EXE,
        else its default, else the system Chrome; always its own temporary
        profile), the real pages served from the frontend with the API
        answered from fixtures (never the network, never the database): at 360,
        390, 430 and 1440 each coin's box and its button's (tile's) box equal
        the drawn coin's (scripts/bizCashCoinBefore.json: feed, Live and Lead
        Radar from ef4e01e, the BZC2 places from 41e5041; COIN_RECORD=1); at DPR
        1, 2 and 3 the file drawn is CSS size x DPR exactly; not stretched; no
        effect on the coin or any element it sits in; nothing over it
     H. no halo: at 3x, the page with the coin and without it, compared on the
        transparent pixels 2 to 5 device px outside the coin's own edge: none
        lighter than the page by more than 8 levels
     W. the wallet: the coin between Available Balance and the amount, centred,
        100 px at 390 (at least 90), scaling with the card, sharp at DPR 1, 2
        and 3, above the card's top glow; the page above unchanged, the rest
        moved down only by the card's growth
     P. the profile's Wallet button: its box, background, link, label and
        neighbours unchanged, the coin 32 px centred in it; a tap opens the wallet
     T. the temporary folders: the checks that make them track and delete them
        (scripts/_tempClean.js); its handlers run in child processes (a normal
        end, an uncaught error, SIGINT, SIGTERM, the stale sweep); no check's
        folder older than 30 minutes is left in Temp

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs"), os = require("os"), path = require("path"), zlib = require("zlib"), { spawnSync, execFileSync } = require("child_process");
const H = require("./_p21Harness");

const FEED = "scripts/bf-feed.js", LIVE = "scripts/bf-live.js", LRP = "agents/lead-radar.html", SW = "sw.js", HOME = "home.html";
const PROF = "scripts/bf-profile-shell.js", DASH = "dashboard.html", WAL = "wallet.html";   // NAMED (Dec 10 2026, BZC2)
const TCLEAN = "@scripts/_tempClean.js", PHONE = "@scripts/browserCheckPhone.js", CRON = "@scripts/checkCronJobs.js";
// the drawn coins: Live's and the feed's and Lead Radar's $ paths (BZC); NAMED (Dec 10 2026, BZC2): + the profile Wallet button's $ path
const OLD_COIN = ["M12 7v10M9 9.5c", "M14.5 9.2c", "M9.5 9.5h4a1.5 1.5 0 0 1 0 3h-3"];
const OLD_PROFILE = "svg('<circle cx=\"12\" cy=\"12\" r=\"8\"/><path d=\"M9.5 9.5h4a1.5 1.5 0 0 1 0 3h-3a1.5 1.5 0 0 0 0 3h4M12 7.5v9\"/>', 20)";
const PROF_COIN = "<img class=\"bf-coin\" src=\"/images/bizcash/coin-32.png\" srcset=\"/images/bizcash/coin-32.png 1x, /images/bizcash/coin-64.png 2x, /images/bizcash/coin-96.png 3x\" width=\"32\" height=\"32\" alt=\"\" aria-hidden=\"true\" decoding=\"async\" draggable=\"false\">";
const WAL_COIN_DIV = WAL_DIV();
function WAL_DIV() { return "    <div class=\"balance-coin\" aria-hidden=\"true\"><picture>"; }
const MUTATIONS = {
  // S
  // NAMED (Dec 16 2026, LDV): tied to the phone's own tip-coin line (its "// NAMED (Dec 10 2026, BZC): BEFORE ICON.coin" comment), as desktop Live's chat bar
  // repeats the same button. BEFORE the anchor "hidden>' + coinImg(22) + '</button>'" alone (now found twice)
  "old-coin-back": [[LIVE, "hidden>' + coinImg(22) + '</button>' +   // NAMED (Dec 10 2026, BZC): BEFORE ICON.coin", "hidden>' + '<svg width=\"22\" height=\"22\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M12 7v10M9 9.5c0-1.2 1.3-2 3-2s3 .8 3 2-1.3 1.8-3 2.2-3 1-3 2.3 1.3 2 3 2 3-.8 3-2\"/></svg>' + '</button>' +   // NAMED (Dec 10 2026, BZC): BEFORE ICON.coin"]],
  "srcset-no-3x": [[FEED, "+ \" 2x, \" + f(3 * d) + ' 3x\"", "+ ' 2x\""]],
  // NAMED (Dec 10 2026, PB): the rail's coin is pbCoin()'s coinImg(40). BEFORE [[FEED, "coinImg(30) + '<span>Tip BFC</span></button>'\n      : ", ...coinImg(22)], and the disabled one's coinImg(30) -> coinImg(22)
  "file-unused": [[FEED, "'<span class=\"bfpb-coin\" aria-hidden=\"true\">' + coinImg(40)", "'<span class=\"bfpb-coin\" aria-hidden=\"true\">' + coinImg(22)"]],
  // B
  "blurry-3x": [[LRP, "/images/bizcash/coin-60.png 3x", "/images/bizcash/coin-40.png 3x"]],
  // NAMED (Dec 10 2026, PB): the rail coin is 40 px (post-buttons.html), so stretched-fill, shadow-back and halo anchor on the 40 px phone rule. BEFORE the 30 px rule ("width:30px;height:30px;object-fit:contain}")
  "stretched-fill": [[FEED, ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:contain}", ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:fill}"]],
  "stretched-squashed": [[LIVE, "\".bflv-round .bf-coin{flex:none;width:22px;height:22px;object-fit:contain}\"", "\".bflv-round .bf-coin{flex:none;width:22px;height:18px;object-fit:fill}\""]],
  "box-moved": [[LRP, ".lr-ico .bf-coin { flex: none; width: 20px; height: 20px; object-fit: contain; }", ".lr-ico .bf-coin { flex: none; width: 20px; height: 20px; object-fit: contain; margin-left: 3px; }"]],
  "shadow-back": [[FEED, ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:contain}", ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:contain;filter:drop-shadow(0 1px 2px rgba(0,0,0,.7))}"]],
  "faded": [[LIVE, "height:22px;object-fit:contain}\"", "height:22px;object-fit:contain;opacity:.92}\""]],
  "shine-overlay": [[LIVE, "    \".bflv-round.is-tip{color:#F2DC9A}\",", "    \".bflv-round.is-tip{color:#F2DC9A;position:relative}\", \".bflv-round.is-tip::after{content:\\\"\\\";position:absolute;inset:0;border-radius:21px;background:linear-gradient(120deg,transparent 30%,rgba(255,255,255,.45) 50%,transparent 70%)}\","]],
  "halo": [[FEED, ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:contain}", ".bfp-feed.is-full .bfp-tip .bf-coin{flex:none;width:40px;height:40px;object-fit:contain;border-radius:50%;background:radial-gradient(circle,#fff 0 66%,transparent 72%)}"]],
  // NAMED (Dec 10 2026, BZC2): the new places
  "profile-old-icon-back": [[PROF, PROF_COIN, "' + " + OLD_PROFILE + " + '"]],
  "profile-button-moved": [[PROF, "    \".pfs-actions .pfs-btn.is-wallet{flex:0 0 44px;width:44px;padding:0;background:#2a2410;color:#f5c46b}\",", "    \".pfs-actions .pfs-btn.is-wallet{flex:0 0 48px;width:48px;padding:0;background:#2a2410;color:#f5c46b}\","]],
  "hq-card-old-icon-back": [[DASH, "<span class=\"bf-coin bf-coin-hq\" aria-hidden=\"true\"></span></div>\n  <h3>BFC Wallet</h3>", "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"1\" y=\"4\" width=\"22\" height=\"16\" rx=\"2\" ry=\"2\"/><line x1=\"1\" y1=\"10\" x2=\"23\" y2=\"10\"/></svg></div>\n  <h3>BFC Wallet</h3>"]],
  "hq-row-blurry": [[DASH, ".hq-icon > .bf-neon-icon .bf-coin-hq{width:20px;height:20px;background-image:-webkit-image-set(url(\"/images/bizcash/coin-20.png\") 1x, url(\"/images/bizcash/coin-40.png\") 2x, url(\"/images/bizcash/coin-60.png\") 3x);background-image:image-set(url(\"/images/bizcash/coin-20.png\") 1x, url(\"/images/bizcash/coin-40.png\") 2x, url(\"/images/bizcash/coin-60.png\") 3x)}",
    ".hq-icon > .bf-neon-icon .bf-coin-hq{width:20px;height:20px;background-image:-webkit-image-set(url(\"/images/bizcash/coin-20.png\") 1x, url(\"/images/bizcash/coin-40.png\") 2x, url(\"/images/bizcash/coin-40.png\") 3x);background-image:image-set(url(\"/images/bizcash/coin-20.png\") 1x, url(\"/images/bizcash/coin-40.png\") 2x, url(\"/images/bizcash/coin-40.png\") 3x)}"]],
  "wallet-coin-missing": [[WAL, WAL_COIN_DIV, "    <div class=\"balance-coin-gone\" hidden aria-hidden=\"true\"><picture>"]],
  "wallet-coin-under-amount": [[WAL, "    <div class=\"balance-amount\" id=\"balanceAmount\">—</div>\n", ""], [WAL, "    <div class=\"balance-label\">Available Balance</div>\n", "    <div class=\"balance-label\">Available Balance</div>\n    <div class=\"balance-amount\" id=\"balanceAmount\">—</div>\n"]],
  "wallet-coin-stretched": [[WAL, "    @media(min-width:375px){.balance-coin{width:100px;height:100px}}\n", "    @media(min-width:375px){.balance-coin{width:100px;height:84px}}\n"], [WAL, "    .balance-coin .bf-coin{object-fit:contain}\n", "    .balance-coin .bf-coin{object-fit:fill}\n"]],
  "wallet-coin-blurry": [[WAL, "/images/bizcash/coin-200.png 2x, /images/bizcash/coin-300.png 3x\">", "/images/bizcash/coin-200.png 2x, /images/bizcash/coin-200.png 3x\">"]],
  "wallet-coin-shine": [[WAL, "    .balance-coin .bf-coin{object-fit:contain}\n", "    .balance-coin .bf-coin{object-fit:contain}\n    .balance-coin::after{content:\"\";position:absolute;inset:0;border-radius:50%;background:linear-gradient(115deg,transparent 30%,rgba(255,246,213,.55) 45%,transparent 62%)}\n"]],
  "wallet-coin-under-glow": [[WAL, "    .balance-coin{position:relative;z-index:1;display:block;", "    .balance-coin{display:block;"]],
  // T
  "temp-no-exit-handler": [[TCLEAN, "  process.on(\"exit\", removeAll);\n", ""]],
  "temp-phone-kept": [[PHONE, "    require(\"./_tempClean\").remove(chrome.profile, chrome.proc);", "    void 0;"]],
  "temp-cron-untracked": [[CRON, "const TMP = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), \"bf-cronjobs-\")));", "const TMP = fs.mkdtempSync(path.join(os.tmpdir(), \"bf-cronjobs-\"));"]]
};
const T = H.setup(__filename, MUTATIONS, [FEED, LIVE, LRP, SW, HOME, PROF, DASH, WAL, TCLEAN, PHONE, CRON]);
const { check, finish } = T;
const J = JSON.stringify;
const FE = H.FRONTEND, BE = H.REPO;
const BEFORE_FILE = path.join(__dirname, "bizCashCoinBefore.json");
// COIN_RECORD=1 records the drawn coins' boxes from COIN_RECORD_SHA (default ef4e01e) for COIN_RECORD_PAGES (default every page), merged into the file
const RECORD = process.env.COIN_RECORD === "1", RECORD_SHA = process.env.COIN_RECORD_SHA || "ef4e01e";
const RECORD_PAGES = (process.env.COIN_RECORD_PAGES || "").split(",").filter(Boolean);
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

/* ── the frontend as the browser gets it: the check's files (mutations applied) or the disk; COIN_RECORD=1: the commit RECORD_SHA ── */
const gitCache = {};
function serveText(rel) {
  if (RECORD) { if (!(rel in gitCache)) { try { gitCache[rel] = execFileSync("git", ["-C", FE, "show", RECORD_SHA + ":" + rel], { maxBuffer: 64 << 20 }); } catch (e) { gitCache[rel] = null; } } return gitCache[rel]; }
  if (T.FILES[rel] != null) return Buffer.from(T.FILES[rel], "utf8");
  try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; }
}
/* the file the browser chose, in device pixels (an <img> with srcset reports naturalWidth divided by the density) */
function natPx(url) { try { return png(serveText(String(url).replace(/^\/+/, ""))).w; } catch (e) { return 0; } }
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".ico": "image/x-icon" };

/* ── the API's answers (fixtures): a paid member, Lee's post that can be tipped, a live that can be tipped, a tip on Lead Radar;
   NAMED (Dec 10 2026, BZC2): + the member's profile, stats and wallet (the token carries the member's id, as the profile shell reads it) ── */
const NOW = Date.parse("2026-12-10T15:00:00Z"), ME = { id: "00000000-0000-4000-8000-00000000c0a1", name: "Maya Clay", handle: "maya", username: "maya", email: "maya@example.test" };
const TOKEN = "x." + Buffer.from(J({ id: ME.id })).toString("base64").replace(/=+$/, "") + ".y";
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
  if (p === "/api/wallet") return json({ balance: 1000, transactions: [] });
  if (p === "/api/bfp/profile/me") return json({ profile: { id: ME.id, username: "maya", display_name: "Maya Clay", bio: "" }, member: true, verified: null });
  if (p === "/api/bfp/profile/me/stats") return json({ bizcash: 1000, sales: 1 });
  if (/^\/api\/follows\/[^/]+\/counts$/.test(p)) return json({ followers: 0, following: 0 });
  if (/^\/api\/posts\/(by|saved)/.test(p)) return json({ posts: [] });
  if (p === "/api/marketplace/my-listings") return json({ listings: [] });
  return json({});
}

/* the pages: each coin's container (its box must not move either) and the coin in it: the image (or the image-set span) now, the drawing before.
   phones: only at 360, 390 and 430 (the HQ view rows are not drawn on a desktop). extra: boxes recorded and compared by W and P. */
const DASH_GO = v => "(function(){window.BFHqViews.choose('view','" + v + "');window.BFOrbit.open('sell');return true;})()";
const PAGES = [
  { key: "feed", url: "https://bizforceai.net/home.html", wrap: "#feed .bfp-tip.is-member", ready: "!!document.querySelector('#feed .bfp-tip.is-member')" },
  { key: "live", url: "https://bizforceai.net/home.html", wrap: ".bflv-round.is-tip", ready: "!!document.querySelector('.bflv-round.is-tip') && !document.querySelector('.bflv-round.is-tip').hidden", go: "window.BFLive && window.BFLive.watch('s1')", need: "!!window.BFLive" },
  { key: "leadradar", url: "https://bizforceai.net/agents/lead-radar.html#inbound", wrap: ".lr-ico-tip", ready: "!!document.querySelector('.lr-ico-tip')" },
  // NAMED (Dec 10 2026, BZC2)
  { key: "profile", url: "https://bizforceai.net/profile.html", wrap: ".pfs-btn.is-wallet", ready: "!!document.querySelector('.pfs-btn.is-wallet')",
    extra: ["#pfsShare", "#pfsEdit", ".pfs-actions"], props: ".pfs-btn.is-wallet", coinGrows: 32 },
  { key: "hqgrid", url: "https://bizforceai.net/dashboard.html", wrap: ".orbit-box[data-card=\"bfc-wallet\"] .bf-neon-icon", need: "!!window.BFOrbit && !!window.BFHqViews", go: DASH_GO("large"),
    ready: "!!document.querySelector('.orbit-box[data-card=\"bfc-wallet\"] .bf-neon-icon') && document.querySelector('.orbit-box[data-card=\"bfc-wallet\"] .bf-neon-icon').offsetWidth > 0" },
  { key: "hqrow", url: "https://bizforceai.net/dashboard.html", wrap: ".hq-item[data-card=\"bfc-wallet\"] .bf-neon-icon", need: "!!window.BFOrbit && !!window.BFHqViews", go: DASH_GO("compact"), phones: true,
    ready: "!!document.querySelector('.hq-item[data-card=\"bfc-wallet\"] .bf-neon-icon') && document.querySelector('.hq-item[data-card=\"bfc-wallet\"] .bf-neon-icon').offsetWidth > 0" },
  { key: "wallet", url: "https://bizforceai.net/wallet.html", wrap: ".balance-card", ready: "!!document.getElementById('balanceAmount') && /\\d/.test(document.getElementById('balanceAmount').textContent)",
    extra: [".hero-title", ".balance-label", ".balance-amount", ".balance-currency", ".balance-card + *"], coinSel: ".balance-coin .bf-coin", moves: true }
].filter(P => !RECORD || !RECORD_PAGES.length || RECORD_PAGES.indexOf(P.key) !== -1);
const SEED = "try{localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME)) + ");}catch(e){}" +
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
  if (P.need) await page.waitForFunction(P.need, null, { timeout: 20000 });
  if (P.go) { await page.evaluate(P.go); await page.waitForTimeout(600); }
  await page.waitForFunction(P.ready, null, { timeout: 20000 });
  await page.waitForFunction("[].every.call(document.querySelectorAll('img.bf-coin'),function(i){return i.complete;})", null, { timeout: 15000 }).catch(() => {});
  await page.waitForTimeout(500);
  return { ctx, page, errors };
}

/* everything about a page's coin, read in the page: an <img class="bf-coin">, or (BZC2) a span.bf-coin-hq drawn by an image-set background */
const READ = `(function(sel,coinSel,extra,props){
  var wrap=document.querySelector(sel); if(!wrap) return {wrap:null};
  var el=coinSel?document.querySelector(coinSel):(wrap.querySelector('img.bf-coin, .bf-coin-hq')||wrap.querySelector('svg')),bx=function(e){if(!e)return null;var r=e.getBoundingClientRect();return r.width||r.height?[r.x,r.y,r.width,r.height].map(function(v){return Math.round(v*100)/100;}):null;};
  var out={wrap:bx(wrap),coin:el?bx(el):null,tag:el?el.tagName.toLowerCase()+(el.classList&&el.classList.contains('bf-coin-hq')?'.bg':''):null,svgIn:!!wrap.querySelector('svg'),extra:{},props:null};
  (extra||[]).forEach(function(s){out.extra[s]=bx(document.querySelector(s));});
  if(props){var pe=document.querySelector(props),pc=getComputedStyle(pe);out.props={bg:pc.backgroundColor,radius:pc.borderRadius,href:pe.getAttribute('href'),label:pe.getAttribute('aria-label'),tag:pe.tagName};}
  out.loaded=performance.getEntriesByType('resource').map(function(e){return e.name.replace(/^https?:\\/\\/[^/]+/,'');}).filter(function(n){return /^\\/images\\/bizcash\\//.test(n);});
  if(!el||(el.tagName!=='IMG'&&!el.classList.contains('bf-coin-hq'))) return out;
  var cs=getComputedStyle(el),isBg=el.tagName!=='IMG';
  out.img=isBg?{bg:true,set:cs.backgroundImage,size:cs.backgroundSize,repeat:cs.backgroundRepeat,pos:cs.backgroundPosition,aria:el.getAttribute('aria-hidden'),complete:true}
    :{src:el.getAttribute('src'),srcset:el.getAttribute('srcset'),current:el.currentSrc.replace(location.origin,''),nw:el.naturalWidth,nh:el.naturalHeight,
    w:+el.getAttribute('width'),h:+el.getAttribute('height'),alt:el.getAttribute('alt'),aria:el.getAttribute('aria-hidden'),fit:cs.objectFit,complete:el.complete};
  out.fx={filter:cs.filter,opacity:cs.opacity,blend:cs.mixBlendMode,anim:cs.animationName,shadow:cs.boxShadow,bgImage:isBg?'(the coin)':cs.backgroundImage,bgColor:cs.backgroundColor,
    outline:cs.outlineStyle==='none'||cs.outlineWidth==='0px'?'none':cs.outlineStyle+' '+cs.outlineWidth,transform:cs.transform,clip:cs.clipPath,mask:cs.webkitMaskImage||cs.maskImage||'none'};
  var anc=[],e=el.parentElement;
  while(e&&e!==document.documentElement){var c=getComputedStyle(e);
    if(c.opacity!=='1'||c.filter!=='none'||c.mixBlendMode!=='normal')anc.push([e.tagName+(e.id?'#'+e.id:'')+'.'+String(e.className).split(' ').join('.'),c.opacity,c.filter,c.mixBlendMode,c.backdropFilter]);
    e=e.parentElement;}
  out.ancestors=anc;
  // a ::before or ::after on the coin or on any element between it and its container (the container included); the wallet card's own
  // top glow (.balance-card::before) is allowed only while the coin sits above it (W1)
  var pseudo=[],p=el;
  while(p){['::before','::after'].forEach(function(ps){var c=getComputedStyle(p,ps).content;if(c&&c!=='none'&&c!=='normal'&&!(p.classList.contains('balance-card')&&ps==='::before'))pseudo.push([String(p.className),ps,c]);});
    if(p===wrap)break;p=p.parentElement;}
  out.pseudo=pseudo;
  var r=el.getBoundingClientRect(),pts=[[.5,.5],[.3,.3],[.7,.3],[.3,.7],[.7,.7]],over=[];
  pts.forEach(function(q){var x=r.x+r.width*q[0],y=r.y+r.height*q[1],h=document.elementFromPoint(x,y);if(h!==el&&!(h&&h.tagName==='PICTURE'&&h.contains(el)))over.push([q,h?h.tagName+'.'+String(h.className):null]);});
  out.over=over; out.dpr=devicePixelRatio;
  var bc=el.closest('.balance-coin');if(bc){var bs=getComputedStyle(bc);out.stack={position:bs.position,z:bs.zIndex};}
  return out;})`;
const readArgs = P => "(" + J(P.wrap) + "," + J(P.coinSel || null) + "," + J(P.extra || []) + "," + J(P.props || null) + ")";

/* the file drawn for a coin: an <img>'s currentSrc; an image-set background's, the file of the set the page loaded for that density */
function drawn(m, D, dpr) {
  if (!m.img) return "";
  if (!m.img.bg) return m.img.current;
  const want = "/images/bizcash/coin-" + Math.round(D * dpr) + ".png";
  return m.loaded.indexOf(want) !== -1 ? want : (m.loaded.join(" ") || "nothing loaded");
}

/* the halo: the page with the coin and without it, at 3x, on the transparent ring 2 to 5 device px outside the coin's edge */
async function halo(page, coinSelector, coinBox, file) {
  const src = png(fs.readFileSync(file)), S = 3;
  const x0 = Math.floor(coinBox[0]) - 3, y0 = Math.floor(coinBox[1]) - 3, cw = Math.ceil(coinBox[2]) + 7, ch = Math.ceil(coinBox[3]) + 7;
  const clip = { x: x0, y: y0, width: cw, height: ch };
  const a = png(await page.screenshot({ clip, animations: "disabled" }));
  await page.evaluate(s => { document.querySelector(s).style.visibility = "hidden"; }, coinSelector);
  const b = png(await page.screenshot({ clip, animations: "disabled" }));
  await page.evaluate(s => { document.querySelector(s).style.visibility = ""; }, coinSelector);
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
const coinSelOf = P => P.coinSel || (P.wrap + " .bf-coin");

(async function main() {
  /* ── S ── */
  console.log("\n══ S. the coin in the code ══");
  const walk = (dir, out) => { for (const n of fs.readdirSync(dir)) { if (n === ".git" || n === "node_modules") continue; const p = path.join(dir, n), st = fs.statSync(p);
    if (st.isDirectory()) walk(p, out); else if (/\.(html|js|css|svg)$/.test(n)) out.push(path.relative(FE, p).split(path.sep).join("/")); } return out; };
  const feFiles = walk(FE, []);
  const textOf = rel => T.FILES[rel] != null ? T.FILES[rel] : fs.readFileSync(path.join(FE, rel), "utf8");
  const oldHits = feFiles.filter(rel => { const t = textOf(rel); return OLD_COIN.some(s => t.indexOf(s) !== -1); });
  check("S1. no drawn $ coin left in any page, script or stylesheet of the frontend (" + feFiles.length + " files; the feed's, Live's, Lead Radar's and the profile Wallet button's $ paths)", oldHits.length === 0, J(oldHits));
  // NAMED (Dec 10 2026, BZC2): every BFC place holds the coin and no drawing
  const placeOk = {
    "profile Wallet button": (/'<a class="pfs-btn is-wallet" href="wallet\.html" aria-label="Wallet">([^']*)<\/a>'/.exec(T.FILES[PROF]) || [])[1] === PROF_COIN,
    "BFC Wallet card": /data-card="bfc-wallet"[^>]*>\n  <div class="bf-neon-icon[^"]*"[^>]*><span class="bf-coin bf-coin-hq" aria-hidden="true"><\/span><\/div>\n  <h3>BFC Wallet<\/h3>/.test(T.FILES[DASH]),
    "wallet balance card": /<div class="balance-label">Available Balance<\/div>\n(?:    <!--[^\n]*-->\n)?    <div class="balance-coin" aria-hidden="true"><picture>(?:<source [^>]+>){3}<img class="bf-coin" [^>]+><\/picture><\/div>\n    <div class="balance-amount" id="balanceAmount">/.test(T.FILES[WAL])
  };
  check("S1b. each BFC place holds the coin and no drawing: " + Object.keys(placeOk).join(", "), Object.values(placeOk).every(Boolean), J(placeOk));
  // every coin's markup: coinImg(D) in the feed and Live (its srcset built by f(d), f(2 * d), f(3 * d)), the literal <img>s (Lead Radar, the profile,
  // the wallet), the wallet's <picture> sources, the dashboard's image-set rules
  const coinFn = t => { const i = t.indexOf("function coinImg(d) {"); return i === -1 ? "" : t.slice(i, t.indexOf("\n  }", i) + 4); };
  const vm = require("vm"), markups = [];
  for (const f of [FEED, LIVE]) {
    const fn = coinFn(T.FILES[f]); let make = null; try { make = vm.runInNewContext("(" + fn.replace(/^function coinImg/, "function") + ")"); } catch (e) { /* none */ }
    const sizes = [...T.FILES[f].matchAll(/coinImg\((\d+)\)/g)].map(m => +m[1]);
    for (const d of sizes) markups.push({ file: f, d, kind: "img", html: make ? make(d) : "" });
  }
  /* NAMED (Dec 10 2026, CT): the coin tip effect on Live (bf-live.js fxCoin(D): its coin 150 and burst coins 34) is the approved coin too, D, 2D
     and 3D px; it carries the approved effect (the motion, sparks, rings and ghosts of coin-tip-effect.html), so it is its own kind ("fx"):
     decorative inside a layer that is aria-hidden as a whole, no class bf-coin (the static coin rules are not it). BEFORE: none. */
  { const t = T.FILES[LIVE], i = t.indexOf("function fxCoin(n) {"), fn = i === -1 ? "" : t.slice(i, t.indexOf("\n  }", i) + 4); let make = null;
    try { make = vm.runInNewContext("(" + fn.replace(/^function fxCoin/, "function") + ")"); } catch (e) { /* none */ }
    for (const m of t.matchAll(/fxCoin\((\d+)\)/g)) markups.push({ file: LIVE, d: +m[1], kind: "fx", html: make ? make(+m[1]) : "" }); }
  /* NAMED (Dec 11 2026, TPB, Fix A): the TP sheets' coins are coinImg(D) like every other feed coin (72, 24 and 18 have their exact files now),
     so the coinImg(D) scan above counts them. BEFORE (TP): a coinAt(D) scan here, a "set" kind for 72, 24 and 18 (existing larger files as
     width descriptors) */
  for (const f of [LRP, PROF, WAL]) for (const m of T.FILES[f].matchAll(/<img class="bf-coin"[^>]*>/g)) markups.push({ file: f, d: +(/width="(\d+)"/.exec(m[0]) || [])[1], kind: "img", html: m[0] });
  for (const m of T.FILES[WAL].matchAll(/<source media="\(min-width: (\d+)px\)" srcset="([^"]*)">/g)) {
    const d = +(/coin-(\d+)\.png 1x/.exec(m[2]) || [])[1];
    const rule = new RegExp("@media\\(min-width:" + m[1] + "px\\)\\{\\.balance-coin\\{width:(\\d+)px;height:(\\d+)px\\}\\}").exec(T.FILES[WAL]);
    markups.push({ file: WAL, d, kind: "source", srcset: m[2], css: rule ? [+rule[1], +rule[2]] : null, html: m[0] });
  }
  for (const m of T.FILES[DASH].matchAll(/\.bf-coin-hq\{[^}]*?width:(\d+)px;height:(\d+)px;background-image:-webkit-image-set\(([^)]*\)[^)]*\)[^)]*\)[^)]*)\);background-image:image-set\(([^)]*\)[^)]*\)[^)]*\)[^)]*)\)/g))
    markups.push({ file: DASH, d: +m[1], kind: "image-set", css: [+m[1], +m[2]], sets: [m[3], m[4]], html: m[0].slice(0, 160) });
  const f = n => "/images/bizcash/coin-" + n + ".png";
  const markupOk = m => {
    const d = m.d, want = f(d) + " 1x, " + f(2 * d) + " 2x, " + f(3 * d) + " 3x";
    if (m.kind === "fx") { const b = k => (new RegExp(" " + k + "=\"([^\"]*)\"").exec(m.html) || [])[1];   // NAMED (Dec 10 2026, CT)
      return /^<img src=/.test(m.html) && b("src") === f(d) && b("srcset") === want && +b("width") === d && +b("height") === d && b("alt") === "" &&
        /layer\.className = "bflv-fx"; layer\.setAttribute\("aria-hidden", "true"\)/.test(T.FILES[LIVE]); }
    if (m.kind === "source") return m.srcset === want && !!m.css && m.css[0] === d && m.css[1] === d;
    if (m.kind === "image-set") { const iset = "url(\"" + f(d) + "\") 1x, url(\"" + f(2 * d) + "\") 2x, url(\"" + f(3 * d) + "\") 3x"; return m.css[0] === d && m.css[1] === d && m.sets.every(s => s === iset); }
    const a = k => (new RegExp(" " + k + "=\"([^\"]*)\"").exec(m.html) || [])[1];
    return /^<img class="bf-coin" /.test(m.html) && a("src") === f(d) && a("srcset") === want && +a("width") === d && +a("height") === d && a("alt") === "" && a("aria-hidden") === "true";
  };
  // NAMED (Dec 10 2026, CT): BEFORE [FEED]: 2, [LIVE]: 2. AFTER the feed 4 (+ the own post's Tip BFC 30 and its note's 20), Live 8 (+ the coin tip effect: 150 five times, 34 once)
  // NAMED (Dec 10 2026, PB): BEFORE [FEED]: 4 (the three Tip BFC buttons' coinImg(30) and the own note's 20). AFTER 2: the rail's coin is pbCoin()'s one coinImg(40)
  // (40 px, the approved coin in a 42 px slot, no effect) and the own note's coinImg(20).
  // NAMED (Dec 11 2026, TP; TPB: coinImg, each exact): BEFORE [FEED]: 2 (pbCoin's 40 and the own note's 20; the note is gone). AFTER 7: pbCoin's 40 and the TP sheets'
  // 72 (the wallet sheet), 18 (each tip row), 20 twice (the amounts and Other), 24 (Send) and 28 (the Sent note)
  // NAMED (Dec 16 2026, LDV): BEFORE [LIVE]: 8. AFTER 9: the desktop chat panel's Tip BFC (dkChat's coinImg(22), the phone's own button; board live-desktop.png 1)
  const want = { [FEED]: 7, [LIVE]: 9, [LRP]: 1, [PROF]: 1, [WAL]: 4, [DASH]: 4 };
  const per = Object.fromEntries(Object.keys(want).map(k => [k, markups.filter(m => m.file === k).length]));
  check("S2. every coin is an <img class=\"bf-coin\"> (or a <picture> source, or an image-set background) of exactly D, 2D and 3D px (coin-D 1x, coin-2D 2x, coin-3D 3x), square, decorative: " +
    markups.map(m => m.file.split("/").pop() + " " + m.d + (m.kind === "img" ? "" : " (" + m.kind + ")")).join(", "),
    markups.every(markupOk) && Object.keys(want).every(k => per[k] === want[k]), J({ per, bad: markups.filter(m => !markupOk(m)).map(m => [m.file, m.d, m.kind, m.html.slice(0, 220)]) }));
  // NAMED (Dec 11 2026, TPB): every coin uses exactly its D, 2D and 3D again. BEFORE (TP) a "set" coin used the files its srcset named
  const used = new Set(markups.flatMap(m => [m.d, 2 * m.d, 3 * m.d]).map(n => "coin-" + n + ".png"));
  // NAMED (Dec 10 2026, PB): the rail's coin went from 30 to 40 px (coin-40, 80, 120). coin-30 and coin-90 (the old rail coin's 1x and 3x; coin-60 is still Lead
  // Radar's 3x) are kept, shipped and precached, so a phone still on the "ct" shell never misses its rail coin before it updates; only these two, named.
  // BEFORE the set was exactly the coins' D, 2D and 3D.
  ["coin-30.png", "coin-90.png"].forEach(f => used.add(f));
  const shipped = fs.readdirSync(path.join(FE, "images", "bizcash")).sort();
  const dims = shipped.map(fl => { try { const p = png(fs.readFileSync(path.join(FE, "images", "bizcash", fl))); const n = +(/^coin-(\d+)\.png$/.exec(fl) || [])[1];
    return [fl, p.w, p.h, p.w === n && p.h === n && p.data[3] === 0 && p.data[p.data.length - 1] === 0]; } catch (e) { return [fl, 0, 0, false]; } });
  check("S3. images/bizcash/ ships exactly the files the coins use (" + used.size + "), each N x N as its name says, transparent around the coin",
    J([...used].sort()) === J(shipped) && dims.every(d => d[3]), J({ used: [...used].sort(), shipped, bad: dims.filter(d => !d[3]) }));
  const swList = (T.FILES[SW].match(/"\/images\/bizcash\/coin-\d+\.png"/g) || []).map(s => s.slice(17, -1)).sort();
  // NAMED (Dec 10 2026, CT): BEFORE "bzc2"; AFTER "ct" (CT: the coin tip effect on Live with its sounds, the BFC-received sparkle, Tip BFC with its count on your own posts).
  // NAMED (Dec 10 2026, BZC2): BEFORE "bzc"; AFTER "bzc2"
  // NAMED (Dec 10 2026, PB): BEFORE "ct"; AFTER "pb" (PB: the fuller post buttons: maroon Like with the Sunburst, cosmic Save, white Share with its swoosh, the 40 px coin).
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
  check("S4. sw.js SHELL_REV \"snd1\" and the shell precaches every coin file", /\nvar SHELL_REV = "snd1";/.test(T.FILES[SW]) && J(swList) === J(shipped), J(swList));

  /* ── T ── */
  console.log("\n══ T. the temporary folders ══");
  const MAKERS = [["browserCheckAgents.js", "bf-agent-tabs-"], ["browserCheckCardMaker.js", "bf-card-maker-"], ["browserCheckDashboard.js", "bf-cc-tabs-"], ["browserCheckPhone.js", "bf-phone-"],
    ["browserCheckSignIn.js", "bf-signin-"], ["browserCheckSocial.js", "bf-social-clean-"], ["buildBrandAssets.js", "bf-brand-"], ["checkCronJobs.js", "bf-cronjobs-"], ["checkRunChecks.js", "bf-runchecks-"], ["checkScratchSchema.js", "scratchschema-"],
    ["checkTimedJobsGate.js", "bf-timedjobs-"], ["checkI18n.js", "bf-check-i18n-"]];   // LANG 2026-12-26: + the languages' check. BEFORE the list ended at checkTimedJobsGate.js
       // NAMED (Dec 13 2026, FX): RVB's check, its folder now deleted in its finally. BEFORE the list ended at checkScratchSchema.js
  const beText = fl => T.FILES["@scripts/" + fl] != null ? T.FILES["@scripts/" + fl] : fs.readFileSync(path.join(__dirname, fl), "utf8");
  const allMk = fs.readdirSync(__dirname).filter(fl => /\.js$/.test(fl) && fl !== "checkBizCashCoin.js" && /mkdtempSync\(/.test(beText(fl)));
  const wired = MAKERS.map(([fl, p]) => { const t = beText(fl);
    return [fl, new RegExp("TC\\.track\\(fs\\.mkdtempSync\\(path\\.join\\(os\\.tmpdir\\(\\), \"" + p + "\"\\)\\)\\)").test(t), /TC\.sweepStale\("/.test(t),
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
  const mk = (n, fl, ageMs) => { const d = path.join(os.tmpdir(), "bf-coinsweep-" + process.pid + "-" + n); /* its own prefix: mutation runs in parallel never sweep each other's */ fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, fl), "x"); const t = new Date(Date.now() - ageMs); fs.utimesSync(d, t, t); return d; };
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
  const before = RECORD ? null : (() => { try { return JSON.parse(fs.readFileSync(BEFORE_FILE, "utf8")); } catch (e) { return null; } })();
  const now = {}, sharp = [], halos = [], errs = [];
  const widthsOf = P => WIDTHS.filter(([w]) => !P.phones || w < 760);
  try {
    for (const P of PAGES) for (const [w, h] of widthsOf(P)) {
      const dpr = RECORD ? 1 : 3;
      let o; try { o = await openPage(L.browser, P, w, h, dpr); } catch (e) { now[P.key + "@" + w] = { err: String(e.message || e).split("\n")[0] }; continue; }
      const m = await o.page.evaluate(READ + readArgs(P));
      now[P.key + "@" + w] = m; errs.push(...o.errors.map(x => P.key + "@" + w + ": " + x));
      if (!RECORD && m.img && m.coin && (m.coin[1] < 0 || m.coin[1] + m.coin[3] > h)) {
        // below the fold (the dashboard's HQ boxes): B6 and H1 read it scrolled into view; B2's boxes stay the unscrolled ones
        await o.page.evaluate(s => document.querySelector(s).scrollIntoView({ block: "center" }), P.wrap); await o.page.waitForTimeout(300);
        const mv = await o.page.evaluate(READ + readArgs(P)); m.over = mv.over; m.view = mv.coin;
      }
      if (!RECORD && m.img && m.coin) {
        const D = m.coin[2], file = drawn(m, D, 3);
        sharp.push([P.key, w, 3, file, natPx(file), D]);
        halos.push([P.key, w, await halo(o.page, coinSelOf(P), m.view || m.coin, path.join(FE, "images", "bizcash", "coin-" + Math.round(D * 3) + ".png")).catch(e => ({ err: String(e.message || e).slice(0, 160) }))]);
      }
      if (!RECORD && P.key === "profile" && w === 390) {
        // P1's tap: the button still opens the wallet
        await Promise.all([o.page.waitForURL(/\/wallet\.html$/, { timeout: 15000 }).catch(() => {}), o.page.click(P.wrap)]);
        m.tapped = o.page.url().replace(/^https?:\/\/[^/]+/, "");
      }
      await o.ctx.close();
    }
    if (RECORD) {
      let file = { boxes: {}, sha: {} }; try { file = JSON.parse(fs.readFileSync(BEFORE_FILE, "utf8")); } catch (e) { /* new */ }
      file.sha = file.sha && typeof file.sha === "object" ? file.sha : { feed: "ef4e01e", live: "ef4e01e", leadradar: "ef4e01e" };
      for (const k of Object.keys(now)) { file.boxes[k] = now[k]; file.sha[k.split("@")[0]] = RECORD_SHA; }
      file.note = "BZC (Dec 10 2026): the drawn coins' boxes before the coin image (checkBizCashCoin.js, COIN_RECORD=1): feed, Live and Lead Radar at ef4e01e; " +
        "NAMED (Dec 10 2026, BZC2): the profile's Wallet button, the BFC Wallet card (hqgrid, hqrow) and the wallet at 41e5041";
      fs.writeFileSync(BEFORE_FILE, JSON.stringify(file, null, 1) + "\n");
      console.log("    recorded " + Object.keys(now).length + " boxes from " + RECORD_SHA + " to " + BEFORE_FILE + ": " + J(now).slice(0, 900));
    } else {
      // DPR 1 and 2 at 390: the file the browser draws for each
      for (const P of PAGES) for (const dpr of [1, 2]) {
        try { const o = await openPage(L.browser, P, 390, 844, dpr); const m = await o.page.evaluate(READ + readArgs(P)); if (m.img) { const file = drawn(m, m.coin[2], dpr); sharp.push([P.key, 390, dpr, file, natPx(file), m.coin[2]]); } await o.ctx.close(); }
        catch (e) { sharp.push([P.key, 390, dpr, "error " + String(e.message || e).split("\n")[0], 0, 0]); }
      }
      const shown = Object.entries(now).filter(([, m]) => m && m.img && m.coin);
      const phoneW = WIDTHS.filter(x => x[0] < 760);
      check("B1. the coin shows (the image, or the image-set background) on each page on a phone at 360, 390 and 430: " + PAGES.map(P => P.key).join(", "),
        PAGES.every(P => phoneW.every(([w]) => { const m = now[P.key + "@" + w]; return m && (m.tag === "img" || m.tag === "span.bg") && m.img && m.img.complete && !m.svgIn; })), J(Object.fromEntries(Object.entries(now).map(([k, m]) => [k, m && (m.err || m.tag + (m.svgIn ? " +svg" : ""))]))));
      // a page that grows on purpose (the wallet) is compared by W1; every other page's coin and container boxes exactly as drawn before
      const fixedKeys = before ? Object.keys(before.boxes).filter(k => { const P = PAGES.find(x => x.key === k.split("@")[0]); return P && !P.moves; }) : [];
      // NAMED (Dec 10 2026, PB, the owner's board post-buttons.html): the feed's Tip BFC slot changes on purpose on a phone (feed@360, 390, 430): the rail's
      // items are 61 px (a 42 px icon, 3 px, the 16 px word), 15 px apart, and the rail keeps its bottom, so the slot is 27 px higher (Save and Share under it
      // +11 each, their two gaps -3 each, the slot itself +11) and 61 px tall; the coin 40 px, 10 px in and 1 px down in it (centred in its 42 px box).
      // Every other page-width, and the feed at 1440, exactly as before. BEFORE `const a = before.boxes[k] || {}` for every key.
      const pbFeed = (k, a) => { if (!/^feed@(360|390|430)$/.test(k) || !a || !a.wrap) return a; const w = [a.wrap[0], a.wrap[1] - 27, a.wrap[2], 61]; return Object.assign({}, a, { wrap: w, coin: [w[0] + 10, w[1] + 1, 40, 40] }); };
      // NAMED (Dec 16 2026, LDV, the owner's board live-desktop.png 1): Live at 1440 is desktop Live (1024 px wide and up); its Tip BFC is the chat panel's
      // 36 px round button (right of Gifts, under the comments), the 22 px coin centred in it (7 px in each way). BEFORE live@1440 exactly as at ef4e01e.
      const ldvLive = (k, b) => k === "live@1440" && !!b.wrap && !!b.coin && b.wrap[2] === 36 && b.wrap[3] === 36 && J(b.coin) === J([b.wrap[0] + 7, b.wrap[1] + 7, 22, 22]) && b.wrap[0] > 1080 && b.wrap[0] + 36 <= 1420;
      const boxDiff = !before ? ["no " + BEFORE_FILE] : fixedKeys.filter(k => { const a = pbFeed(k, before.boxes[k] || {}), b = now[k] || {}; const P = PAGES.find(x => x.key === k.split("@")[0]); if (k === "live@1440") return !ldvLive(k, b); return J(a.wrap) !== J(b.wrap) || (!P.coinGrows && J(a.coin) !== J(b.coin)); })
        .map(k => [k, (before.boxes[k] || {}).wrap, (now[k] || {}).wrap, (before.boxes[k] || {}).coin, (now[k] || {}).coin]);
      check("B2. no box moves: each coin's box and its button's (or tile's) box are exactly the drawn coin's (" + fixedKeys.length + " page-widths: feed, Live, Lead Radar at ef4e01e; the BFC Wallet card at 41e5041; the profile's button box at 41e5041, its coin 32 px by the board, P1) at 360, 390, 430 and 1440",
        fixedKeys.length >= 20 && boxDiff.length === 0, J(boxDiff));
      const profPlace = ["360", "390", "430", "1440"].map(w => [w, (before && before.boxes["profile@" + w] || {}).wrap, (now["profile@" + w] || {}).wrap]);
      const blurry = sharp.filter(s => !(s[4] === Math.round(s[5] * s[2])) || !new RegExp("coin-" + Math.round(s[5] * s[2]) + "\\.png$").test(s[3]));
      check("B3. sharp: at DPR 1, 2 and 3 the browser draws exactly the file of CSS size x DPR: " + sharp.map(s => s[0] + "@" + s[1] + "x" + s[2] + " " + String(s[3]).split("/").pop()).join(", "),
        PAGES.every(P => [1, 2, 3].every(d => sharp.some(x => x[0] === P.key && x[2] === d))) && blurry.length === 0, J(blurry));
      const stretched = shown.filter(([, m]) => (m.img.bg ? (m.img.size !== "contain" || m.img.repeat !== "no-repeat") : (m.img.fit !== "contain" || m.img.w !== m.img.h || Math.abs(m.coin[2] / m.coin[3] - m.img.nw / m.img.nh) > 0.001)) || Math.abs(m.coin[2] - m.coin[3]) > 0.01);
      check("B4. never stretched: each coin square, as its square file (object-fit contain; a background: contain, no-repeat)", shown.length >= 20 && stretched.length === 0, J(stretched.map(([k, m]) => [k, m.coin, m.img.fit || m.img.size])));
      const FX_OK = { filter: "none", opacity: "1", blend: "normal", anim: "none", shadow: "none", bgColor: "rgba(0, 0, 0, 0)", outline: "none", transform: "none", clip: "none", mask: "none" };
      const fx = shown.map(([k, m]) => [k, Object.keys(FX_OK).filter(p => m.fx[p] !== FX_OK[p]).map(p => p + "=" + m.fx[p]).concat(m.img.bg ? [] : (m.fx.bgImage !== "none" ? ["bgImage=" + m.fx.bgImage] : [])), m.ancestors, m.pseudo]).filter(x => x[1].length || x[2].length || x[3].length);
      check("B5. nothing on the coin: no filter or shadow, opacity 1, no blend, animation, background colour, outline, transform, clip or mask; no element it sits in fades, filters or blends it (a card's backdrop-filter blurs only what is behind the card, not the coin, so it is not counted); no ::before or ::after on it or between it and its container",
        shown.length >= 20 && fx.length === 0, J(fx));
      const over = shown.filter(([, m]) => m.over.length);
      check("B6. nothing over the coin: at its centre and four inner points the topmost element is the coin itself", shown.length >= 20 && over.length === 0, J(over.map(([k, m]) => [k, m.over])));
      check("B7. no page error on any coin page", errs.length === 0, J(errs.slice(0, 6)));
      console.log("\n══ H. no light halo around the coin ══");
      const bad = halos.filter(([, , r]) => !r || r.err || r.ring < 20 || r.lighter > 0);
      check("H1. at 3x, no pixel just outside the coin's edge (its transparent ring, 2 to 5 device px out) is lighter than the page by more than 8 levels: " +
        halos.map(([k, w, r]) => k + "@" + w + " " + (r && r.maxLift)).join(", "), halos.length >= 20 && bad.length === 0, J(bad));

      /* ── W: the wallet (NAMED (Dec 10 2026, BZC2)) ── */
      console.log("\n══ W. the wallet's coin ══");
      const WANT = { 360: 90, 390: 100, 430: 112, 1440: 128 }, wrows = [];
      for (const [w] of WIDTHS) {
        const m = now["wallet@" + w] || {}, b = (before && before.boxes["wallet@" + w]) || {}, x = m.extra || {}, bx = b.extra || {}, c = m.coin;
        const lab = x[".balance-label"], amt = x[".balance-amount"], card = m.wrap;
        const r = { w, coin: c, want: WANT[w] };
        r.between = !!(c && lab && amt) && c[1] >= lab[1] + lab[3] && c[1] + c[3] <= amt[1];
        r.centred = !!(c && card) && Math.abs((c[0] + c[2] / 2) - (card[0] + card[2] / 2)) <= 0.5;
        r.size = !!c && c[2] === WANT[w] && c[3] === WANT[w];
        r.gaps = !!(c && lab && amt) && [+(c[1] - lab[1] - lab[3]).toFixed(2), +(amt[1] - c[1] - c[3]).toFixed(2)];
        r.gapsOk = Array.isArray(r.gaps) && r.gaps[0] === 10 && r.gaps[1] === 12;
        r.stack = m.stack; r.stackOk = !!m.stack && m.stack.position === "relative" && +m.stack.z >= 1;
        // above the card unchanged; the card's top, side and width unchanged; the label unchanged; the amount, the currency line and the next
        // section moved down by exactly the card's growth
        const grow = card && b.wrap ? +(card[3] - b.wrap[3]).toFixed(2) : null;
        r.grow = grow;
        r.aboveOk = J(x[".hero-title"]) === J(bx[".hero-title"]) && J(lab) === J(bx[".balance-label"]) && !!card && !!b.wrap && J(card.slice(0, 3)) === J(b.wrap.slice(0, 3));
        const down = s => x[s] && bx[s] ? [+(x[s][1] - bx[s][1]).toFixed(2), J([x[s][0], x[s][2], x[s][3]]) === J([bx[s][0], bx[s][2], bx[s][3]])] : null;
        r.down = [".balance-amount", ".balance-currency", ".balance-card + *"].map(down);
        // the card grows by the coin (D) plus its margins (-4 px over, 12 px under): D + 8
        r.belowOk = grow !== null && grow === WANT[w] + 8 && r.down.every(d => d && d[0] === grow && d[1]);
        wrows.push(r);
      }
      const wsharp = sharp.filter(s => s[0] === "wallet" && s[1] === 390);
      check("W1. the wallet: the coin between Available Balance and the amount, centred in the card, " + wrows.map(r => r.w + ": " + (r.coin ? r.coin[2] : "none") + " px").join(", ") +
        " (100 at 390, never under 90), 10 px under the label and 12 px over the amount, above the card's top glow",
        wrows.every(r => r.between && r.centred && r.size && r.gapsOk && r.stackOk), J(wrows.filter(r => !(r.between && r.centred && r.size && r.gapsOk && r.stackOk))));
      check("W1. ... sharp at DPR 1, 2 and 3 at 390 (coin-100, coin-200, coin-300): " + wsharp.map(s => "x" + s[2] + " " + String(s[3]).split("/").pop()).join(", "),
        [1, 2, 3].every(d => wsharp.some(s => s[2] === d && s[3] === f(100 * d) && s[4] === 100 * d)), J(wsharp));
      check("W1. ... the title, the text above and the label unchanged; the card grows by the coin and its gaps (" + wrows.map(r => r.w + ": +" + r.grow).join(", ") + "); the amount, BFC - BizForce Credits and the section below move down by exactly that",
        wrows.every(r => r.aboveOk && r.belowOk), J(wrows.filter(r => !(r.aboveOk && r.belowOk)).map(r => ({ w: r.w, grow: r.grow, aboveOk: r.aboveOk, down: r.down }))));

      /* ── P: the profile's Wallet button (NAMED (Dec 10 2026, BZC2)) ── */
      console.log("\n══ P. the profile's Wallet button ══");
      const prows = WIDTHS.map(([w]) => { const m = now["profile@" + w] || {}, b = (before && before.boxes["profile@" + w]) || {}, c = m.coin, bt = m.wrap;
        return { w, same: J(bt) === J(b.wrap), neighbours: ["#pfsShare", "#pfsEdit", ".pfs-actions"].every(s => J((m.extra || {})[s]) === J((b.extra || {})[s])),
          props: J(m.props) === J(b.props), propsNow: m.props, coin: c, centred: !!(c && bt) && Math.abs(c[0] + c[2] / 2 - bt[0] - bt[2] / 2) <= 0.5 && Math.abs(c[1] + c[3] / 2 - bt[1] - bt[3] / 2) <= 0.5 && c[2] === 32 && c[3] === 32 }; });
      const tapped = (now["profile@390"] || {}).tapped;
      check("P1. the profile's Wallet button: its box, its neighbours (Share profile, Edit profile, the row), its background, radius, link (wallet.html) and label (Wallet) exactly as at 41e5041, at 360, 390, 430 and 1440; the coin 32 px centred in it; a tap opens the wallet (" + tapped + ")",
        prows.every(r => r.same && r.neighbours && r.props && r.centred) && tapped === "/wallet.html", J({ bad: prows.filter(r => !(r.same && r.neighbours && r.props && r.centred)), tapped }));
    }
  } finally {
    await L.browser.close().catch(() => {});
    tc.remove(lab);
  }
  finish();
})().catch(e => { check("the check ran to its end", false, (e && e.stack) || e); finish(); });
