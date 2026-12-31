/* scripts/checkRings.js — PIFX 2026-12-21 (Part I, spec-07 and spec-08): the rings on member photos.
     R1 the server (lib/avatars.js): a public Live gives the Live; a public published post under 24 hours gives the post (its
        id and time); a private Live, a private or hidden post, or one older than 24 hours gives nothing
     R2 on the page: Fire Opal for Live, with LIVE under a photo of 30 px or more (none on a smaller one); Black Opal for a new
        post; Live wins when there are both; a photo marked ring-off gets none; the ring is cut to the photo's shape
     R3 a tap on a new-post ring opens that post and marks it seen: the ring turns grey and thin, and stays so
     R4 a tap on a Live ring opens the Live
     R5 Reduce Motion: the rings hold still
     R6 the voice: the Live ring's glow follows a sound, and stops with it
     FT 2026-12-30 (BEFORE: none of the three; R5 read ::after alone):
     R7 the approved speeds of every layer (spec-07, spec-08), and nothing else moves: no dot goes round
     R8 a page that changes does not begin a turn afresh; R9 the glow keeps turning while it follows the voice
   Run: node scripts/checkRings.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const AV = "scripts/bf-avatar.js";
const MUTATIONS = {
  "post-wins": [[AV, '    if (p.live) return "live";\n    if (p.post', '    if (p.post && p.post.id) return "new";\n    if (p.live) return "live";\n    if (p.post']],
  "old-posts-ring": [["@lib/avatars.js", '.gte("published_at", since)', '.gte("published_at", "1970-01-01T00:00:00.000Z")']],
  "private-live-rings": [["@lib/avatars.js", '.eq("state", "live").eq("audience", "public");', '.eq("state", "live");']],
  "seen-forgotten": [[AV, 'return seenMap()[p.post.id] ? "seen" : "new";', 'return "new";']],
  "ring-round-always": [[AV, 'r.style.setProperty("--m", mask || "radial-gradient(circle closest-side,#000 99%,transparent 100%)");', 'r.style.setProperty("--m", "radial-gradient(circle closest-side,#000 99%,transparent 100%)");']],
  "rings-move-anyway": [[AV, '"@media (prefers-reduced-motion: reduce){.bfav-ring::after,.bfav-ring i.bfav-l{animation:none!important}}",', '']],
  "stones-move-anyway": [[AV, ".bfav-ring::after,.bfav-ring i.bfav-l{animation:none!important}", ".bfav-ring::after{animation:none!important}"]],
  "stone-1-fast": [[AV, "center/100%;animation:bfav-rot 60s linear infinite}\",\n      \".bfav-ring i.bfav-2", "center/100%;animation:bfav-rot 6s linear infinite}\",\n      \".bfav-ring i.bfav-2"]],
  "stone-2-forward": [[AV, "bfav-rot 41s linear infinite reverse", "bfav-rot 41s linear infinite"]],
  "live-beat-old": [[AV, "bfav-beat 1.6s", "bfav-beat 1.2s"]],
  "begun-afresh": [[AV, "if (r.__bfavMade !== made) {", "{"]],
  "voice-stops-the-turn": [[AV, "is-voice::after{animation:bfav-turn 60s linear infinite;", "is-voice::after{animation:none;"]],
  "voice-dropped-on-repaint": [[AV, 'r.className = "bfav-ring " + ring + (ring === "live" && r.classList.contains("is-voice") ? " is-voice" : "")', 'r.className = "bfav-ring " + ring']],
  "tag-on-tiny": [[AV, 'if (ring === "live" && w >= 30) {', 'if (ring === "live") {']]
};
const T = H.setup(__filename, MUTATIONS, [AV, "@lib/avatars.js"]);
const { FILES, check, finish, J, libRequire } = T;
const P = require("./_pifxWorld")(T);
const { memDb } = require("./_p23Db");
const sleep = P.sleep;
const HOUR = 3600 * 1000;

(async function () {
  /* R1 */
  const A = libRequire("./lib/avatars");
  const LIVE = P.u(41), NEWP = P.u(42), OLDP = P.u(43), PRIVL = P.u(44), PRIVP = P.u(45), HID = P.u(46), BOTH = P.u(47);
  const ago = h => new Date(Date.now() - h * HOUR).toISOString();
  const post = (id, author, h, extra) => Object.assign({ id, author_id: author, status: "published", audience: "public", published_at: ago(h), created_at: ago(h) }, extra || {});
  const db = memDb({ bf_profiles: [],
    live_streams: [{ id: P.u(801), host_id: LIVE, state: "live", audience: "public" }, { id: P.u(802), host_id: PRIVL, state: "live", audience: "followers" }, { id: P.u(803), host_id: BOTH, state: "live", audience: "public" }],
    posts: [post(P.u(901), NEWP, 2), post(P.u(902), NEWP, 5), post(P.u(903), OLDP, 30), post(P.u(904), PRIVP, 1, { audience: "followers" }), post(P.u(905), HID, 1), post(P.u(906), BOTH, 1)] });
  const M = P.mini();
  A.mountAvatarRoutes(M.app, { sb: db.client, limiter: null, requireAuth: null, now: () => Date.now(), hiddenAmong: async (k, ids) => new Set(ids.filter(i => i === P.u(905))) });
  const ppl = ((await M.call("GET", "/api/avatars?ids=" + [LIVE, NEWP, OLDP, PRIVL, PRIVP, HID, BOTH].join(","))).body || {}).people || {};
  const sum = id => (ppl[id].live ? "live" : "") + (ppl[id].post ? "post:" + ppl[id].post.id.slice(-3) : "");
  check("R1. a public Live; the newest public post under 24 h (its id); nothing for a private Live, a private, hidden or 30-hour-old post",
    sum(LIVE) === "live" && sum(NEWP) === "post:901" && sum(OLDP) === "" && sum(PRIVL) === "" && sum(PRIVP) === "" && sum(HID) === "" && sum(BOTH) === "livepost:906",
    J([LIVE, NEWP, OLDP, PRIVL, PRIVP, HID, BOTH].map(sum)));

  /* the page: photos of several sizes and shapes, each tagged as the app tags them */
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const shapeOf = { [NEWP]: "hex" };
  W.W.extra = [["GET", /^\/api\/avatars$/, (who, m, b, url) => {
    const q = new URLSearchParams(String(url).split("?")[1] || ""), people = {};
    String(q.get("ids") || "").split(",").filter(Boolean).forEach(id => { people[id] = { shape: shapeOf[id] || "circle", live: ppl[id] ? ppl[id].live : null, post: ppl[id] ? ppl[id].post : null }; });
    return { status: 200, body: { people } };
  }]];
  const pic = (id, size, extra) => '<div style="display:inline-block;margin:14px"><img alt="" src="data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==" style="width:' + size + "px;height:" + size + 'px;border-radius:50%;display:block" data-bf-av="' + id + '"' + (extra || "") + "></div>";
  FILES["__rings.html"] = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body style="background:#0b0f1e">' +
    '<div id="big">' + pic(LIVE, 60) + pic(NEWP, 60) + pic(BOTH, 60) + pic(OLDP, 60) + '</div><div id="small">' + pic(LIVE, 24) + pic(LIVE, 60, ' data-bf-av-ring="off"') + "</div>" +
    '<script src="/scripts/bf-avatar.js"></script></body></html>';
  const ringIn = (p, sel) => p.evaluate(s => [...document.querySelectorAll(s)].map(el => { const r = el.__bfavRing; return r && r.isConnected ? { c: r.className.replace("bfav-ring ", "").replace(" round", "") /* FT 2026-12-30: + round, a circle's glow. BEFORE: the class as it is */, tag: !!r.querySelector(".bfav-tag"), m: r.style.getPropertyValue("--m").slice(0, 40), w: r.style.getPropertyValue("--w") } : null; }), sel);
  try {
    const p = await W.open(P.V4, "__rings.html");
    await p.waitForFunction(() => document.querySelectorAll(".bfav-ring").length >= 4, null, { timeout: 15000 }).catch(() => null); await sleep(300);
    const big = await ringIn(p, "#big [data-bf-av]"), small = await ringIn(p, "#small [data-bf-av]");
    const masks = await p.evaluate(() => fetch("/assets/bf/bf-shapes.json").then(r => r.json()).then(j => ({ hex: j.hex[1], circle: j.circle[1] })));
    const fullM = await p.evaluate(() => [...document.querySelectorAll("#big [data-bf-av]")].map(el => el.__bfavRing ? el.__bfavRing.style.getPropertyValue("--m") : null));
    check("R2a. Fire Opal for the member on Live, with LIVE under the 60 px photo", big[0] && big[0].c === "live" && big[0].tag, J(big[0]));
    check("R2b. Black Opal for the member with a new post", big[1] && big[1].c === "new" && !big[1].tag, J(big[1]));
    check("R2c. Live wins over a new post; no ring for a post older than 24 hours", big[2] && big[2].c === "live" && big[3] === null, J([big[2], big[3]]));
    check("R2d. no LIVE under a 24 px photo (the ring only); a photo marked ring-off gets no ring", small[0] && small[0].c === "live" && !small[0].tag && small[1] === null, J(small));
    check("R2e. the ring is cut to the photo's shape (hex), a round one to a circle", fullM[1] === masks.hex && fullM[0] === masks.circle && masks.hex !== masks.circle, J([fullM.map(m => m && m.length), masks.hex.length, masks.circle.length]));

    /* R3: the new post's ring */
    await p.click("#big [data-bf-av=\"" + NEWP + "\"]");
    await p.waitForURL(/profile\.html/, { timeout: 8000 }).catch(() => null);
    const went = p.url();
    await p.goto(W.base + "/__rings.html", { timeout: 45000, waitUntil: "commit" }).catch(() => null); await p.waitForFunction(() => document.querySelectorAll(".bfav-ring").length >= 4, null, { timeout: 15000 }).catch(() => null); await sleep(300);
    const after = (await ringIn(p, "#big [data-bf-av]"))[1];
    check("R3. a tap opens that post (profile.html?id=...&post=...); the ring then turns grey and thin, and stays so",
      went.indexOf("/profile.html?id=" + NEWP + "&post=" + P.u(901)) !== -1 && after && after.c === "seen", J([went, after]));
    /* R4 */
    await p.click("#big [data-bf-av=\"" + LIVE + "\"]");
    await p.waitForURL(/home\.html/, { timeout: 8000 }).catch(() => null);
    check("R4. a tap on a Live ring opens the Live", p.url().indexOf("/home.html?live=" + P.u(801)) !== -1, p.url());

    /* R5 */
    const q = await W.open(P.V4, "__rings.html");
    await q.emulateMedia({ reducedMotion: "reduce" });
    await q.waitForFunction(() => document.querySelectorAll(".bfav-ring").length >= 4, null, { timeout: 15000 }).catch(() => null); await sleep(300);
    const still = await q.evaluate(() => [...document.querySelectorAll(".bfav-ring.live, .bfav-ring.new")].map(r => r.getAnimations({ subtree: true }).map(a => a.animationName).join() || "none"));
    await q.emulateMedia({ reducedMotion: "no-preference" }); await sleep(100);
    const moving = await q.evaluate(() => [...document.querySelectorAll(".bfav-ring.live, .bfav-ring.new")].map(r => r.getAnimations({ subtree: true }).map(a => a.animationName).join() || "none"));
    check("R5. Reduce Motion holds the rings still (they move otherwise)", still.length >= 2 && still.every(a => a === "none") && moving.every(a => a !== "none"), J([still, moving]));

    /* R7 */
    const turns = k => q.evaluate(c => [...document.querySelector("#big .bfav-ring." + c).getAnimations({ subtree: true })].map(a => { const t = a.effect.getTiming(); return (a.effect.pseudoElement || "." + a.effect.target.className.split(" ").pop()) + " " + a.animationName.replace("bfav-", "") + " " + t.duration / 1000 + (t.direction === "reverse" ? " reverse" : "") + (t.iterations === Infinity && !t.delay ? "" : " ends"); }).sort(), k);
    const tn = await turns("new"), tl = await turns("live");
    check("R7a. a new post: stone 1 once in 60 s, stone 2 once in 41 s the other way with a flash every 6 s, the glow once in 60 s breathing every 5 s, the light once in 8 s",
      J(tn) === J([".bfav-1 rot 60", ".bfav-2 flash 6", ".bfav-2 rot 41 reverse", ".bfav-g breathe 5", ".bfav-g3 rot 60", ".bfav-s rot 8"]), J(tn));
    check("R7b. Live: the same stones, the glow once in 60 s with a heartbeat every 1.6 s, and no other layer (no dot goes round)", J(tl) === J([".bfav-1 rot 60", ".bfav-2 flash 6", ".bfav-2 rot 41 reverse", "::after beat 1.6", "::after turn 60"]), J(tl));
    const kept = await q.evaluate(async () => { const all = () => [...document.querySelectorAll("#big .bfav-ring")].flatMap(r => r.getAnimations({ subtree: true })), was = all(); for (let i = 0; i < 4; i++) { document.body.appendChild(document.createElement("div")); await new Promise(r => setTimeout(r, 80)); } const now = all(); return { was: was.length, same: now.length === was.length && now.every(a => was.includes(a)) }; });
    check("R8. a page that changes does not begin a turn afresh", kept.was > 10 && kept.same, J(kept));

    /* R6: a sound drives the Live glow */
    const vo = await q.evaluate(async id => {
      const el = document.querySelector('#big [data-bf-av="' + id + '"]'), ac = new AudioContext(), o = ac.createOscillator(), g = ac.createGain(), an = ac.createAnalyser();
      g.gain.value = 0.9; o.connect(g); g.connect(an); o.start(); await ac.resume().catch(() => null);
      const stop = window.BFAvatar.voice(el, an); await new Promise(r => setTimeout(r, 200));
      document.body.appendChild(document.createElement("div")); await new Promise(r => setTimeout(r, 300));   // the page changes (as a Live does), and the helper repaints
      const r = el.__bfavRing, on = r.classList.contains("is-voice"), v = parseFloat(r.style.getPropertyValue("--v")) || 0, turn = getComputedStyle(r, "::after").animationName + " " + getComputedStyle(r, "::after").animationDuration;
      stop(); await new Promise(r2 => setTimeout(r2, 100)); o.stop(); ac.close();
      return { on, v, turn, off: !r.classList.contains("is-voice"), state: ac.state };
    }, LIVE);
    check("R6. the Live ring's glow follows a sound (is-voice, scaled past 1), and stops with it", vo.on && vo.v > 1 && vo.off, J(vo));
    check("R9. and it keeps turning once in 60 s while it does, with no heartbeat", vo.turn === "bfav-turn 60s", vo.turn);
    check("the page raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the ring page ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
