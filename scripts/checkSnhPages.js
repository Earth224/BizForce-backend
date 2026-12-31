"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkSnhPages.js - SNH 2026-12-25: the SNH block on the pages, in
   headless Chromium over the in-memory world (scripts/_pifxWorld.js) and
   the real lib/stories.js, lib/usdClaims.js and lib/liveRoom.js. BEFORE: none.

     P  Stories on the real profile page (spec-11): off draws and asks
        nothing; the +, the ring, the quote bubble clear of the ring, the
        composer (text, pen and undo, stickers, drag to the bin, the quote's
        60, who can see it), the viewer (bars, taps, hold, swipe, reply,
        heart, tip), the owner's Seen by, Archive and Delete, the Create
        sheet's Story, the desktop header
     L  the USD gift on Live (spec-13): "I sent it" waits for the host, the
        prompt is the host's alone, 1 of N, Received tells everyone, Not
        received tells no one
     H  Never harm (spec-21): the help card and the pause card on the
        Oracle; an account already paused when the page opens
     G  the same on business chat, the Guide, the agent pages, HQ and the
        dashboard
     S  the Safety log: owner only, the tiles, the actions, the red confirm
     V  the nine photo places wear BFAvatar's shape and ring, at their size
     N  no page error, no other host

   No network, no model, no push, no email, no BizCash, no upload.
   PART=P,L,H,G,S,V runs only those parts. MUTATE=<name> applies one mutation.
   ═════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");
const ST = "scripts/bf-stories.js", AV = "scripts/bf-avatar.js", TB = "scripts/bf-tabbar.js", LV = "scripts/bf-live.js", BG = "scripts/bf-bag.js", LB = "scripts/bf-live-bag.js",
  HP = "scripts/bf-help.js", AC = "scripts/bf-access.js", OR = "oracle.html", BC = "business-chat.html", PR = "scripts/termaximus-presence.js", AP = "scripts/agent-profile.js", HQ = "scripts/bf-hq.js", DS = "dashboard.html", SL = "safety-log.html";
const MUTATIONS = {
  // P
  "p-off-still-draws": [[ST, "if (!a || a.stories !== true || !P || P.id !== p.id) return;", "if (!P || P.id !== p.id) return;"]],
  "p-plus-with-story": [[ST, "if (S.on && P.owner && !up) {", "if (S.on && P.owner) {"]],
  "p-plus-for-visitor": [[ST, "if (S.on && P.owner && !up) {", "if (S.on && !up) {"]],
  "p-ring-on-letters": [["scripts/bf-profile-shell.js", ".pfs-av-in>span[data-bf-av-story],.pfs-av-in>span[data-bfav-ring]{", ".pfs-av-in>span.none{"]],
  "p-ring-on-letters-desktop": [["scripts/bf-profile-shell.js", "#avatarInitials[data-bf-av-story],#avatarInitials[data-bfav-ring]{", "#avatarInitials.none{"]],
  "p-sheen-over-photo": [[AV, ".bfav-ring i.bfav-b{overflow:hidden", ".bfav-ring i.bfav-none{overflow:hidden"]]   /* FT 2026-12-30: the stones' own band is what is cut now. BEFORE: .bfav-ring.new{-webkit-mask: */,
  "p-quote-on-ring": [[ST, "bottom:calc(100% + 14px)", "bottom:calc(100% - 20px)"]],
  "p-ring-never-grey": [[ST, "S.seen ? \"seen\" : \"new\"", "\"new\""]],
  "p-ring-ignored": [[AV, "story === \"new\" || story === \"seen\" ? story : ringOf(p)", "ringOf(p)"]],
  "p-tap-does-nothing": [[AV, "document.dispatchEvent(new CustomEvent(\"bfav-story\", { detail: { id: id } })); return;", "return;"]],
  "p-undo-dead": [[ST, "st.strokes.pop();", ""]],
  "p-bin-dead": [[ST, "if (gone) { st.els", "if (false) { st.els"]],
  "p-link-http": [[ST, "if (p.protocol !== \"https:\" || p.hostname", "if (p.hostname"]],
  "p-hold-runs": [[ST, "timer = setTimeout(function () { me2.held = true; hold(\"finger\", true); }, HOLD_MS);", "timer = 0;"]],
  "p-swipe-dead": [[ST, "if (dy > SWIPE && dy > dx) { me.close(); return; }", ""]],
  "p-reply-elsewhere": [[ST, "call(\"POST\", \"/api/messages\"", "call(\"POST\", \"/api/comments\""]],
  "p-desktop-clipped": [[ST, "\".pfs-av,.pf-avatar-wrap\"", "\".pfs-av,#avatarEl\""]],
  "p-create-always": [[TB, "if (!a || a.stories !== true) { li.remove(); return; }", ""]],
  // L
  "l-old-report": [[LB, "usdClaim: o.usdConfirm && o.usdConfirm() ? o.streamId : null,", "usdClaim: null,"]],
  "l-no-queue": [[LV, "(list.length > 1 ? '<span class=\"q\">1 of '", "(false ? '<span class=\"q\">1 of '"]],
  "l-both-received": [[LV, "{ received: b.getAttribute(\"data-usd\") === \"1\" }", "{ received: true }"]],
  "l-no-line": [[LV, "    if (type === \"usd\") { usdOn(d, id, backlog); return; }", "    if (type === \"usd\") return;"]],
  "l-no-bloom": [[LV, "100) / 100;\n    if (window.BFLiveBag) window.BFLiveBag.gift(\"usd\");\n  }\n  /* what is still", "100) / 100;\n  }\n  /* what is still"]],
  "l-late-host": [[LV, "if (C.host && d.usd_confirm === true) usdWaiting(C, 0);", ""]],
  "l-escape-traps": [[LV, "if (b) { e.stopPropagation(); b.remove(); }", ""]],
  // H
  "h-no-help": [[HP, "if (answer.safety_help === true && el) after(el);", ""]],
  "h-no-pause": [[HP, ".is-bfpaused{display:none!important}", ""]],
  "h-oracle-423": [[OR, "if (errBody && errBody.paused === true && window.BFHelp) window.BFHelp.paused();", ""]],
  "g-chat-423": [[BC, "if (res.status === 423 && data.paused === true && window.BFHelp) { window.BFHelp.paused(); return; }", ""]],
  "g-guide-423": [[PR, "        tmxHelp(res.data, guideAnswer);   // SNH 2026-12-25: 423.", "        // SNH 2026-12-25: 423."]],
  "g-guide-help": [[PR, "      tmxHelp(res.data, guideAnswer);   // SNH 2026-12-25: BEFORE: not read", ""]],
  "g-agent-423": [[AP, "if (res.data && res.data.paused === true)", "if (false)"]],
  "g-hq-423": [[HQ, "        if (res.body && res.body.paused === true) { var hs = document.createElement(\"script\"); hs.src = \"/scripts/bf-help.js\"; hs.onload = function () { if (window.BFHelp) window.BFHelp.paused(); }; document.head.appendChild(hs); }   // SNH 2026-12-25: 423. BEFORE: the refusal line only\n        if (res.status !== 202", "        if (res.status !== 202"]],
  "g-hq-plan-423": [[HQ, "        if (res.body && res.body.paused === true) { var hs = document.createElement(\"script\"); hs.src = \"/scripts/bf-help.js\"; hs.onload = function () { if (window.BFHelp) window.BFHelp.paused(); }; document.head.appendChild(hs); }   // SNH 2026-12-25: 423. BEFORE: the refusal line only\n        if (!res.ok ||", "        if (!res.ok ||"]],
  "g-dash-423": [[DS, "if (data && data.paused === true)", "if (false)"]],
  "h-already-paused": [[AC, "if (access && access.oracle_paused === true)", "if (false)"]],
  // S
  "s-member-sees": [[SL, "if (r.status === 401 || r.status === 403) {", "if (false) {"]],
  "s-close-no-ask": [[SL, "if (what === \"close\") confirmClose(id, b); else act(", "act("]],
  "s-html-runs": [[SL, "':</em> ' + esc(x.text)", "':</em> ' + x.text"]],
  "s-escape-traps": [[SL, "if (e.key === \"Escape\") { e.preventDefault(); shut(); return; }", ""]],
  // V
  "v-artists": [["artists.html", "'<img class=\"art-avatar\"' + avOf + '", "'<img class=\"art-avatar\"' + '"]],
  "v-services": [["services.html", "'<img class=\"svc-seller-avatar\"' + avOf + '", "'<img class=\"svc-seller-avatar\"' + '"]],
  "v-messages-list": [["messages.html", "'<img class=\"conv-avatar\"' + avOf + '", "'<img class=\"conv-avatar\"' + '"]],
  "v-messages-thread": [["messages.html", "'<img class=\"thread-avatar\"' + avOf + '", "'<img class=\"thread-avatar\"' + '"]],
  "v-seller": [["seller.html", "(seller.avatar_url ? avatarImg : avatarInitials).setAttribute(\"data-bf-av\", String(seller.user_id).toLowerCase());", ";"]],
  "v-wallet": [["wallet.html", "sendConfirmAvatar.setAttribute(\"data-bf-av\", id.toLowerCase());", ";"]],
  "v-moderation": [["moderation.html", "'<img class=\"lv-av\"' + lvId(p) + '", "'<img class=\"lv-av\"' + '"]],
  "v-gifts": [["scripts/bf-gifts.js", "' data-bf-av=\"' + String(u.id).toLowerCase() + '\"'", "''"]],
  "v-safety": [["scripts/bf-safety.js", "var pic = p.avatar_url ? '<img' + avOf + '", "var pic = p.avatar_url ? '<img' + '"]]
};
const T = H.setup(__filename, MUTATIONS, [ST, AV, TB, LV, BG, LB, HP, AC, OR, BC, PR, AP, HQ, DS, SL]);
const { finish, J, MUTATE } = T;
/* a mutated run stops at its first failure (the check that caught it) */
const check = (name, ok, detail) => { T.check(name, ok, detail); if (!ok && MUTATE && name !== "the pages ran") throw new Error("caught by " + name); };
const P = require("./_pifxWorld")(T);
const { ME, OTHER, V4, S1, NAMES, sleep } = P;
const S = require("../lib/stories"), U = T.libRequire("./lib/usdClaims");
const PARTS = process.env.PART ? process.env.PART.split(",") : MUTATE ? [MUTATE.charAt(0).toUpperCase()] : ["P", "L", "H", "G", "S", "V"];
const PIC = "https://bizforceai.net/__photo.png";
const PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==", "base64");
const until = async (fn, ms) => { for (let i = 0; i < (ms || 8000) / 100; i++) { try { if (await fn()) return true; } catch (e) { /* not yet */ } await sleep(100); } return false; };

(async function () {
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  W.W.jwt = true; W.W.still = PARTS.includes("H") || PARTS.includes("G"); W.W.quick = true; W.W.store = { bf_oracle_name: "Earth Rose", bf_oracle_date: "1990-03-02" };
  const calls = (m, re, from) => (W.W.calls || []).slice(from || 0).filter(c => c.m === m && re.test(c.p));
  const mark = () => (W.W.calls || []).length;
  const me = more => ["GET", /^\/api\/auth\/me$/, who => ({ status: 200, body: { user: { id: who, email: "rose@example.com", name: NAMES[who], role: "admin" }, access: Object.assign({ active: true, reason: "subscription", tier: "member", email_verified: true }, more(who)) } })];
  const avatars = ["GET", /^\/api\/avatars$/, (who, m, b, url) => { const people = {}; String(new URLSearchParams(String(url).split("?")[1] || "").get("ids") || "").split(",").filter(Boolean).forEach(id => { people[id] = { shape: id === OTHER ? "hex" : "circle", live: id === OTHER ? S1 : null, post: null }; }); return { status: 200, body: { people } }; }];
  const pages = [];   // a page left open keeps drawing: at most two stay
  const open = async (who, file, vp, phone) => { while (pages.length > 1) await pages.shift().context().close().catch(() => null); const p = await W.open(who, file, vp, phone); pages.push(p); return p; };
  const box = (p, sel) => p.evaluate(s => { const e = [...document.querySelectorAll(s)].find(x => x.getBoundingClientRect().width > 0); if (!e) return null; const r = e.getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height, b: r.bottom, r: r.right }; }, sel);
  const press = (p, sel) => p.evaluate(s => { const e = [...document.querySelectorAll(s)].find(x => x.getBoundingClientRect().width > 0) || document.querySelector(s); if (!e) return false; e.click(); return true; }, sel);
  try {
    if (PARTS.includes("P")) await partP();
    if (PARTS.includes("L")) await partL();
    if (PARTS.includes("H") || PARTS.includes("G")) await partH(PARTS.includes("H"), PARTS.includes("G"));
    if (PARTS.includes("S")) await partS();
    if (PARTS.includes("V")) await partV();
    check("N1. the pages raised no script error", W.errs.length === 0 && W.W.errors.length === 0, J([W.errs.slice(0, 4), W.W.errors.slice(0, 2)]));
    const odd = P.outside.filter(h => !/^(bizforceai\.net\/__photo|upload\.wikimedia\.org)/.test(h));
    // refused like every other host: this check's own test photo, and the Oracle page's moon picture (there before SNH)
    check("N2. nothing asked another host", odd.length === 0 || odd.every(h => /^(fonts\.|www\.googletagmanager|cdn\.|unpkg)/.test(h)), J([...new Set(odd)].slice(0, 5)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();

  /* ── P: Stories ── */
  async function partP() {
    const db = memDb({ users: [ME, OTHER, V4].map(id => ({ id, role: "user", email_verified_at: "2026-01-01T00:00:00Z", banned_at: null })), bf_profiles: [[ME, "rose"], [OTHER, "lee"], [V4, "sam"]].map(x => ({ user_id: x[0], username: x[1], display_name: NAMES[x[0]] })), profiles: [], follows: [], member_blocks: [], member_mutes: [],
      stories: [], story_views: [], story_reactions: [], story_answers: [], story_settings: [], safety_events: [], safety_pauses: [], notifications: [], marketplace_listings: [{ id: P.u(800), user_id: ME, title: "Hand-thrown mug", status: "active" }] });
    const D = { sb: db.client, now: () => new Date().toISOString(), env: { ENABLE_STORIES: "true", ENABLE_SAFETY_GATE: "true" }, base: "https://x.supabase.co", ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false,
      claims: () => null, push: async () => null, removeFiles: async () => ({ ok: true }), safety: { sb: db.client, env: { ENABLE_SAFETY_GATE: "true" }, now: () => new Date().toISOString(), push: async () => null, email: async () => null, log: () => {} } };
    const NOW0 = Date.now();
    let on = true;
    const real = process.env.ENABLE_STORIES; process.env.ENABLE_STORIES = "true";
    const routes = [
      me(() => on ? { stories: true } : {}), avatars,
      ["GET", /^\/api\/stories\/archive$/, who => S.archived(D, who)], ["GET", /^\/api\/stories\/inner$/, who => S.inner(D, who)], ["PUT", /^\/api\/stories\/inner$/, (who, m, b) => S.inner(D, who, b)],
      ["GET", /^\/api\/stories\/of\/([^/]+)$/, (who, m) => S.of(D, who, m[1])], ["GET", /^\/api\/stories\/([^/]+)\/seen$/, (who, m) => S.seen(D, who, m[1])],
      ["POST", /^\/api\/stories\/([^/]+)\/view$/, (who, m, b) => S.view(D, who, m[1], b)], ["POST", /^\/api\/stories\/([^/]+)\/heart$/, (who, m) => S.heart(D, who, m[1], true)], ["DELETE", /^\/api\/stories\/([^/]+)\/heart$/, (who, m) => S.heart(D, who, m[1], false)],
      ["POST", /^\/api\/stories\/([^/]+)\/answer$/, (who, m, b) => S.answer(D, who, m[1], b)], ["POST", /^\/api\/stories\/([^/]+)\/archive$/, (who, m) => S.archive(D, who, m[1])], ["DELETE", /^\/api\/stories\/([^/]+)$/, (who, m) => S.remove(D, who, m[1])],
      ["POST", /^\/api\/stories$/, (who, m, b) => S.create(D, who, b)],
      ["GET", /^\/api\/follows\/([^/]+)\/followers$/, () => ({ status: 200, body: { people: [{ user_id: OTHER, name: "Lee Ceramics" }] } })],
      ["POST", /^\/api\/messages$/, () => ({ status: 201, body: { id: "x" } })], ["POST", /^\/api\/wallet\/support$/, () => ({ status: 200, body: { ok: true } })]
    ];
    W.W.extra = routes;
    // off
    on = false; let n = mark();
    let p = await open(ME, "profile.html"); await p.waitForSelector(".pfs-av", { state: "attached", timeout: 25000 }); await sleep(1500);
    const off = await p.evaluate(() => ({ plus: !!document.querySelector(".bfst-plus,.bfst-qb"), host: !!document.querySelector("[data-bfst]"), story: !!document.querySelector("[data-bf-av-story]") }));
    check("P1. with Stories off the profile draws nothing new and asks nothing", !off.plus && !off.host && !off.story && calls("GET", /^\/api\/stories/, n).length === 0, J([off, calls("GET", /stories/, n).length]));
    await press(p, "[data-bf-create], .bf-tab-create, #bfCreateBtn"); await sleep(500);
    await p.evaluate(() => { const b = [...document.querySelectorAll("button,a")].find(x => /^create$/i.test((x.getAttribute("aria-label") || x.textContent || "").trim())); if (b && !document.querySelector(".bf-create-opt")) b.click(); });
    await until(() => p.evaluate(() => !!document.querySelector(".bf-create-opt")), 4000);
    const offCreate = await p.evaluate(() => ({ any: !!document.querySelector(".bf-create-opt"), story: [...document.querySelectorAll(".bf-create-opt")].some(x => /story=new/.test(x.getAttribute("href") || "") && x.getBoundingClientRect().height > 0) }));
    check("P2. with Stories off the Create sheet has no Story", offCreate.any && !offCreate.story, J(offCreate));

    // on, no story
    on = true;
    p = await open(ME, "profile.html"); await until(() => p.evaluate(() => !!document.querySelector(".bfst-plus")), 15000);
    const plus = await p.evaluate(() => { const b = [...document.querySelectorAll(".bfst-plus")].find(x => x.getBoundingClientRect().width > 0); if (!b) return null; const r = b.getBoundingClientRect(), a = b.parentNode.getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return { w: r.width, h: r.height, label: b.getAttribute("aria-label"), top: !!t && !!t.closest(".bfst-plus"), corner: r.right > a.right - 20 && r.bottom > a.bottom - 20 }; });
    check("P3. the + sits on your own photo's lower right, 44 x 44, reachable", plus && plus.w >= 44 && plus.h >= 44 && plus.top && plus.corner && plus.label === "Add to story", J(plus));
    await p.evaluate(() => { const b = [...document.querySelectorAll("button,a")].find(x => /^create$/i.test((x.getAttribute("aria-label") || x.textContent || "").trim())); if (b) b.click(); });
    await until(() => p.evaluate(() => [...document.querySelectorAll(".bf-create-opt")].some(x => /story=new/.test(x.getAttribute("href") || "") && x.getBoundingClientRect().height > 0)), 5000);
    const order = await p.evaluate(() => [...document.querySelectorAll(".bf-create-opt")].filter(x => x.getBoundingClientRect().height > 0).map(x => (x.textContent || "").trim().split(/\s{2,}|\n/)[0]).slice(0, 4));
    await p.evaluate(() => { const a = [...document.querySelectorAll(".bf-create-opt")].find(x => /story=new/.test(x.getAttribute("href") || "")); if (a) a.click(); });
    const opened = await until(() => p.evaluate(() => !!document.querySelector(".bfst-ed")), 4000);
    check("P4. the Create sheet lists Story beside Post, and it opens the composer here", order.some((x, i) => /^Story/.test(x) && i === 1) && opened, J(order));

    // the composer: text story
    await press(p, '.bfst-ed [data-k="text"]'); await sleep(250);
    await press(p, '.bfst-ed [data-k="aa"]'); await p.waitForSelector(".bfst-ed .bfst-sheet textarea, .bfst-sheet textarea"); await p.fill(".bfst-sheet textarea", "Kiln opens at noon"); await press(p, ".bfst-sheet .bfst-go"); await sleep(250);
    const txt = await p.evaluate(() => [...document.querySelectorAll('.bfst-ed [role="group"]')].map(x => x.textContent));
    check("P5. a text story takes text from the Aa tool", txt.length === 1 && /Kiln opens at noon/.test(txt[0]), J(txt));
    await press(p, '.bfst-ed [data-k="draw"]'); await sleep(150);
    const pens = await p.evaluate(() => document.querySelectorAll(".bfst-ed [data-pen]").length);
    const stage = await box(p, ".bfst-ed canvas, .bfst-ed svg.bfst-ink, .bfst-ed .bfst-pad");
    await p.evaluate(() => { const c = document.querySelector(".bfst-ed canvas") || document.querySelector(".bfst-ed .bfst-draw") || [...document.querySelectorAll(".bfst-ed svg")].find(s => s.getBoundingClientRect().height > 300); const r = c.getBoundingClientRect(); const ev = (t, x, y) => c.dispatchEvent(new PointerEvent(t, { bubbles: true, pointerId: 5, pointerType: "touch", clientX: r.x + x, clientY: r.y + y }));
      for (let k = 0; k < 2; k++) { ev("pointerdown", 60, 200 + 40 * k); for (let i = 0; i < 6; i++) ev("pointermove", 70 + i * 15, 210 + 40 * k); ev("pointerup", 160, 210 + 40 * k); } });
    await press(p, '.bfst-ed [data-k="undo"]'); await press(p, '.bfst-ed [data-k="draw"]'); await sleep(100);
    // stickers
    const addSticker = async (k, fields) => { await press(p, '.bfst-ed [data-k="stk"]'); await sleep(200); await press(p, '.bfst-sheet [data-s="' + k + '"]'); await sleep(250); if (fields) { const ins = await p.$$(".bfst-sheet input"); for (let i = 0; i < fields.length; i++) await ins[i].fill(fields[i]); await press(p, ".bfst-sheet .bfst-go"); await sleep(200); } };
    await press(p, '.bfst-ed [data-k="stk"]'); await sleep(200);
    const kinds = await p.evaluate(() => [...document.querySelectorAll(".bfst-sheet [data-s]")].map(x => x.getAttribute("data-s"))); await p.keyboard.press("Escape"); await sleep(250);
    const still = await p.evaluate(() => !!document.querySelector(".bfst-ed") && !document.querySelector(".bfst-sheet"));
    check("P6. the stickers sheet offers the eight the owner chose (and the date); Escape closes the sheet, not the composer", ["product", "link", "tip", "poll", "question", "countdown", "mention", "location"].every(k => kinds.includes(k)) && still, J([kinds, still]));
    await addSticker("link", ["http://example.com"]); const err = await p.evaluate(() => (document.querySelector(".bfst-sheet .bfst-err") || {}).textContent || "");
    check("P7. a link that is not https is refused in the sheet", /https/.test(err), err);
    await p.keyboard.press("Escape"); await sleep(250);
    await addSticker("poll", ["Blue or green?", "Blue", "Green"]); await addSticker("location", ["Chula Vista"]);
    const loc = await p.evaluate(() => { const el = [...document.querySelectorAll('.bfst-ed [role="group"]')].find(x => /Chula Vista/.test(x.textContent)); return !!el; });
    // drag Location into the bin
    await p.evaluate(async () => { const sl = ms => new Promise(r => setTimeout(r, ms)); const el = [...document.querySelectorAll('.bfst-ed [role="group"]')].find(x => /Chula Vista/.test(x.textContent)); const r = el.getBoundingClientRect(); const ev = (t, x, y) => el.dispatchEvent(new PointerEvent(t, { bubbles: true, cancelable: true, pointerId: 6, pointerType: "touch", clientX: x, clientY: y }));
      const x0 = r.x + r.width / 2, y0 = r.y + r.height / 2; ev("pointerdown", x0, y0); await sl(60); const b = document.querySelector(".bfst-trash").getBoundingClientRect(); for (let i = 1; i <= 8; i++) { ev("pointermove", x0 + (b.x + b.width / 2 - x0) * i / 8, y0 + (b.y + b.height / 2 - y0) * i / 8); await sl(10); } ev("pointerup", b.x + b.width / 2, b.y + b.height / 2); });
    await sleep(200);
    const binned = await p.evaluate(() => ![...document.querySelectorAll('.bfst-ed [role="group"]')].some(x => /Chula Vista/.test(x.textContent)));
    check("P8. a sticker is dragged anywhere and into the bin", loc && binned, J([loc, binned]));
    // the quote
    await press(p, '.bfst-ed [data-k="quote"]'); await p.waitForSelector(".bfst-qin"); const max = await p.getAttribute(".bfst-qin", "maxlength"); await p.fill(".bfst-qin", "Kiln day"); await press(p, ".bfst-sheet .bfst-go"); await sleep(200);
    await press(p, '.bfst-ed [data-k="aud"]'); await sleep(200); const auds = await p.evaluate(() => [...document.querySelectorAll(".bfst-sheet [data-a] b")].map(x => x.textContent)); await press(p, ".bfst-sheet .bfst-go"); await sleep(200);
    check("P9. the quote stops at 60; who can see it: Everyone, Followers, Inner circle; six pens", max === "60" && J(auds) === J(["Everyone", "Followers", "Inner circle"]) && pens === 6 && !!stage, J([max, auds, pens, !!stage]));
    n = mark(); await press(p, '.bfst-ed [data-k="post"]'); await until(() => p.evaluate(() => !document.querySelector(".bfst-ed")), 6000);
    const sent = (calls("POST", /^\/api\/stories$/, n)[0] || {}).body || {};
    check("P10. Your story sends the text story: one stroke after Undo, the text, the poll, the quote", sent.kind === "text" && sent.quote === "Kiln day" && sent.audience === "everyone" && (sent.layers || []).filter(l => l.type === "draw").length === 1 && (sent.layers || []).filter(l => l.type === "text").length === 1 && (sent.layers || []).filter(l => l.sticker).map(l => l.sticker).join() === "poll", J(sent));
    await until(() => p.evaluate(() => !!document.querySelector(".pfs-av .bfst-qb")), 10000); await until(() => p.evaluate(() => [...document.querySelectorAll("[data-bf-av-story]")].some(x => x.getBoundingClientRect().width > 0 && x.getAttribute("data-bfav-ring") === "new")), 6000); await sleep(300);
    const up = await p.evaluate(() => { const v = s => [...document.querySelectorAll(s)].find(x => x.getBoundingClientRect().width > 0); const q = v(".bfst-qb"), a = q && q.parentNode.getBoundingClientRect(), r = q && q.getBoundingClientRect(), i = v("[data-bf-av-story]"); return { plus: !!v(".bfst-plus"), text: q && q.textContent, gap: q && a.top - r.bottom, left: r && r.left, right: r && innerWidth - r.right, top: r && r.top, cut: !!(i && i.__bfavRing) && [".bfav-b", ".bfav-g"].every(q => { const l = i.__bfavRing.querySelector(q); return !!l && getComputedStyle(l).maskImage !== "none"; }) /* FT 2026-12-30: the band and the glow. BEFORE: the ring span itself */, ring: i && i.getAttribute("data-bfav-ring"), round: i && i.__bfavRing ? i.__bfavRing.getBoundingClientRect().width / i.closest(".pfs-av,#avatarEl").getBoundingClientRect().width : 0 }; });
    check("P11. with a story up: no +, the ring lights round the whole photo (letters too) and leaves it clear, the quote floats clear of the ring and inside the screen", !up.plus && up.text === "Kiln day" && up.gap >= 8 && up.left >= 0 && up.right >= 0 && up.ring === "new" && up.round > 0.85 && up.cut, J(up));

    // a visitor
    await S.create(D, ME, { kind: "text", audience: "everyone", layers: [{ type: "text", text: "Second", x: 195, y: 300, bg: false }] });
    const v = await open(V4, "profile.html?id=" + ME); await until(() => v.evaluate(() => !!document.querySelector("[data-bf-av-story=new]")), 15000); await sleep(700);
    await until(() => v.evaluate(() => !!document.querySelector("[data-bfav-ring=new]")), 6000);
    const vis = await v.evaluate(() => ({ plus: !!document.querySelector(".bfst-plus"), quote: !!document.querySelector(".bfst-qb") }));
    await v.evaluate(() => { const e = [...document.querySelectorAll("[data-bf-av-story]")].find(x => x.getBoundingClientRect().width > 0); e.click(); });
    const vOpen = await until(() => v.evaluate(() => !!document.querySelector(".bfst-view")), 4000);
    const vv = await v.evaluate(() => ({ bars: document.querySelectorAll(".bfst-bars i").length, reply: !!document.querySelector(".bfst-vbot input"), heart: !!document.querySelector('[data-k="heart"]'), tip: !!document.querySelector('.bfst-vbot [data-k="tip"]'), own: !!document.querySelector(".bfst-own") }));
    check("P12. a visitor has no +; a tap on the ring opens the viewer: two bars, reply, heart, BizCash tip, no owner tools", !vis.plus && vOpen && vv.bars === 2 && vv.reply && vv.heart && vv.tip && !vv.own, J([vis, vOpen, vv]));
    // hold to pause
    const holdBar = await v.evaluate(async () => { const sl = ms => new Promise(r => setTimeout(r, ms)), t = document.querySelector(".bfst-tapR"), r = t.getBoundingClientRect(), w = () => parseFloat(document.querySelector(".bfst-bars i b").style.width) || 0; const ev = (k, y) => t.dispatchEvent(new PointerEvent(k, { bubbles: true, pointerId: 9, pointerType: "touch", clientX: r.x + 20, clientY: r.y + (y || 60) }));
      ev("pointerdown"); await sl(400); const a = w(); await sl(700); const b = w(), pz = !!document.querySelector(".is-paused"); ev("pointerup"); await sl(500); return { a, b, c: w(), pz, bars: [...document.querySelectorAll(".bfst-bars i b")].map(x => x.style.width) }; });
    check("P13. holding pauses the story, letting go carries on", holdBar.pz && Math.abs(holdBar.b - holdBar.a) < 1 && holdBar.c > holdBar.b, J(holdBar));
    n = mark(); await press(v, '[data-k="heart"]'); await v.fill(".bfst-vbot input", "Saving my seat"); await v.press(".bfst-vbot input", "Enter"); await until(() => calls("POST", /^\/api\/messages$/, n).length, 3000);
    const rep = (calls("POST", /^\/api\/messages$/, n)[0] || {}).body || {};
    check("P14. a reply goes to the owner's Inbox; the heart is saved", rep.receiver_id === ME && /Saving my seat/.test(rep.content || "") && calls("POST", /\/heart$/, n).length === 1, J(rep));
    await press(v, '.bfst-vbot [data-k="tip"]'); await sleep(250); n = mark(); await press(v, '.bfst-sheet [data-tip="25"]'); await until(() => calls("POST", /^\/api\/wallet\/support$/, n).length, 3000); const tip = (calls("POST", /^\/api\/wallet\/support$/, n)[0] || {}).body;
    check("P15. a BizCash tip goes through the existing tip path", tip && tip.amount === 25 && tip.username === "rose", J(tip)); await sleep(400);
    // swipe
    const tapR = () => v.evaluate(async () => { const t = document.querySelector(".bfst-tapR"), r = t.getBoundingClientRect(); ["pointerdown", "pointerup"].forEach(k => t.dispatchEvent(new PointerEvent(k, { bubbles: true, pointerId: 9, pointerType: "touch", clientX: r.x + 20, clientY: r.y + 60 }))); });
    await v.evaluate(() => { const t = document.querySelector(".bfst-tapR"), r = t.getBoundingClientRect(); t.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, pointerId: 9, pointerType: "touch", clientX: r.x + 20, clientY: r.y + 60 })); t.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, pointerId: 9, pointerType: "touch", clientX: r.x + 24, clientY: r.y + 260 })); }); await until(() => v.evaluate(() => !document.querySelector(".bfst-view")), 2500);   // well under the two stories' ten seconds
    const swiped = await v.evaluate(() => !document.querySelector(".bfst-view"));
    check("P16. a swipe down closes the viewer", swiped);
    if (!swiped) { await v.keyboard.press("Escape"); await sleep(400); }
    // tap through all of it: grey
    await v.evaluate(() => { const e = [...document.querySelectorAll("[data-bf-av-story]")].find(x => x.getBoundingClientRect().width > 0); if (e) e.click(); }); await sleep(500); await tapR(); await sleep(400); await tapR();
    await until(() => v.evaluate(() => !document.querySelector(".bfst-view") && !!document.querySelector("[data-bf-av-story=seen]")), 6000); await sleep(400);
    const grey = await v.evaluate(() => [...document.querySelectorAll("[data-bf-av-story]")].filter(x => x.getBoundingClientRect().width > 0).map(x => x.getAttribute("data-bf-av-story") + ":" + x.getAttribute("data-bfav-ring")));
    check("P17. taps on the right go through both, close, and the ring turns grey", grey.length > 0 && grey.every(x => x === "seen:seen"), J(grey));

    // the owner's side
    await p.reload({ waitUntil: "load" }); await until(() => p.evaluate(() => !!document.querySelector("[data-bf-av-story]")), 15000); await sleep(600);
    await p.evaluate(() => { [...document.querySelectorAll("[data-bf-av-story]")].find(x => x.getBoundingClientRect().width > 0).click(); }); await until(() => p.evaluate(() => /Seen by 1/.test((document.querySelector('.bfst-own [data-k="seen"]') || {}).textContent || "")), 5000);
    await press(p, '.bfst-own [data-k="seen"]'); await sleep(300); const seenT = await p.evaluate(() => (document.querySelector(".bfst-sheet") || {}).textContent || "");
    check("P18. the owner sees who watched", /Sam Ortiz/.test(seenT) && /heart/.test(seenT), seenT.slice(0, 160)); await p.keyboard.press("Escape"); await sleep(250);
    n = mark(); await press(p, '.bfst-own [data-k="arch"]'); await until(() => calls("POST", /\/archive$/, n).length, 3000); await press(p, '.bfst-own [data-k="del"]'); await sleep(500); await press(p, '.bfst-own [data-k="del"]'); await until(() => p.evaluate(() => !document.querySelector(".bfst-view")), 5000); await sleep(700);
    const back = await p.evaluate(() => ({ plus: [...document.querySelectorAll(".bfst-plus")].some(x => x.getBoundingClientRect().width > 0), ring: !!document.querySelector("[data-bf-av-story]"), stuck: !!document.querySelector(".bfst-screen,.bfst-scrim"), scroll: getComputedStyle(document.body).overflow }));
    check("P19. Archive and Delete work; with no story left the + is back and nothing covers the page", back.plus && !back.ring && !back.stuck, J(back));
    // a visitor to a member with no story
    n = mark(); const w = await open(V4, "profile.html?id=" + ME); await until(() => calls("GET", /^\/api\/stories\/of\//, n).length, 15000); await sleep(700);
    const none = await w.evaluate(() => ({ plus: !!document.querySelector(".bfst-plus"), quote: !!document.querySelector(".bfst-qb"), ring: !!document.querySelector("[data-bf-av-story]") }));
    check("P21. a visitor to a member with no story sees no +, no ring, no quote", calls("GET", /^\/api\/stories\/of\//, n).length === 1 && !none.plus && !none.quote && !none.ring, J(none));
    // desktop
    await S.create(D, ME, { kind: "text", audience: "everyone", quote: "Kiln day", layers: [{ type: "text", text: "Kiln", x: 195, y: 300, bg: false }] });
    const d = await open(ME, "profile.html", { width: 1440, height: 900 }, false); await until(() => d.evaluate(() => [...document.querySelectorAll(".bfst-qb")].some(x => x.getBoundingClientRect().width > 0)), 15000); await sleep(500);
    const dq = await d.evaluate(() => { const q = [...document.querySelectorAll(".bfst-qb")].find(x => x.getBoundingClientRect().width > 0); if (!q) return null; const r = q.getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return { vis: !!t && (t === q || q.contains(t)), clip: !!q.closest("#avatarEl") }; });
    await until(() => d.evaluate(() => { const i = document.getElementById("avatarInitials"); return !!(i && i.__bfavRing); }), 8000);
    dq.round = await d.evaluate(() => { const i = document.getElementById("avatarInitials"); return i && i.__bfavRing ? i.__bfavRing.getBoundingClientRect().width / document.getElementById("avatarEl").getBoundingClientRect().width : 0; });
    check("P20. on the desktop profile the quote bubble shows whole above the photo, and the ring goes round the whole of it", dq && !dq.clip && dq.round > 0.85, J(dq));
    if (real === undefined) delete process.env.ENABLE_STORIES; else process.env.ENABLE_STORIES = real;
  }

  /* ── L: the USD gift on Live ── */
  async function partL() {
    const D = W.W.deps, HUB = W.W.hub, sb = D.sb;
    D.env.ENABLE_USD_CONFIRM = "true"; D.now = () => new Date().toISOString(); D.usdProviders = async () => ["cashapp", "zelle"];
    await sb.from("live_streams").update({ host_id: ME }).eq("id", S1);
    W.W.extra = [["POST", /^\/api\/live\/([^/]+)\/bag$/, (who, m, b) => P.R.bag(D, HUB, who, m[1], b)], ["POST", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m, b) => U.claim(D, HUB, who, m[1], b)],
      ["GET", /^\/api\/live\/([^/]+)\/usd-claims$/, (who, m) => U.pending(D, HUB, who, m[1])], ["POST", /^\/api\/live\/([^/]+)\/usd-claims\/([^/]+)\/decide$/, (who, m, b) => U.decide(D, HUB, who, m[1], m[2], b)]];
    const first = await U.claim(D, HUB, OTHER, S1, { provider: "zelle", amount: 5 });
    const h = await open(ME, "__stage_live.html?as=" + ME);
    await h.evaluate(() => window.BFLive.goLive());
    await h.waitForFunction(() => { const v = document.getElementById("bflvPrev"); return v && v.readyState >= 2; }, null, { timeout: 25000 });
    await h.evaluate(() => document.querySelector("[data-lv=start]").click()); await h.waitForSelector("#bflvStage", { timeout: 25000 });
    const late = await until(() => h.evaluate(() => !!document.querySelector("#bflvConf")), 20000);
    check("L1. a gift that was waiting before the host's screen opened is asked about", first.status === 201 && late, J([first, (W.W.calls || []).filter(c => c.who === ME && /live/.test(c.p)).map(c => c.m + c.p.slice(-14)).slice(0, 12)]));
    await P.R.bag(D, HUB, ME, S1, { on: true });
    const v = await open(V4, "__stage_live.html?as=" + V4); await v.evaluate(id => window.BFLive.watch(id), S1);
    await v.waitForSelector("#bflvBag", { timeout: 20000 }); await sleep(1200);
    await v.evaluate(() => { window.__blooms = []; const g = window.BFLiveBag.gift; window.BFLiveBag.gift = k => { window.__blooms.push(k); return g && g(k); }; });
    await v.evaluate(() => document.querySelector("#bflvBagBtn").click()); await v.waitForSelector("#bfbgSheet", { timeout: 8000 });
    const n = mark();
    await v.evaluate(() => { window.open = () => null; const a = document.querySelector("[data-prov=cashapp]"); a.addEventListener("click", e => e.preventDefault()); a.click(); }); await sleep(400);
    const field = await v.evaluate(() => !!document.querySelector("#bfbgUsdAmt"));
    await v.evaluate(() => { const i = document.querySelector("#bfbgUsdAmt"); if (i) { i.value = "20"; i.dispatchEvent(new Event("input", { bubbles: true })); } const b = document.querySelector("#bfbgISent"); if (b) b.click(); });
    await until(() => calls("POST", /usd-claims$|gifts\/report$/, n).length, 12000);
    const cl = calls("POST", /usd-claims$/, n)[0];
    check("L2. \"I sent it\" sends the claim to the host, not the old report", cl && cl.body.provider === "cashapp" && String(cl.body.amount) === "20" && calls("POST", /gifts\/report$/, n).length === 0, J([field, cl, await v.evaluate(() => (document.querySelector("#bfbgSheet") || {}).innerText || "no sheet")]));
    await until(() => h.evaluate(() => /1 of 2/.test((document.querySelector("#bflvConf") || {}).textContent || "")), 6000);
    const ask = await h.evaluate(() => { const c = document.querySelector("#bflvConf"); if (!c) return null; const r = c.getBoundingClientRect(); return { t: c.textContent, in: r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight, hs: [...c.querySelectorAll("button")].map(b => b.getBoundingClientRect().height) }; });
    const vAsk = await v.evaluate(() => ({ conf: !!document.querySelector("#bflvConf"), said: /says they sent/.test(document.body.textContent) }));
    check("L3. only the host sees it: ONLY YOU CAN SEE THIS, who, how much, by what, 1 of 2", ask && /ONLY YOU CAN SEE THIS/.test(ask.t) && /Lee Ceramics says they sent \$5/.test(ask.t) && /By Zelle\. Check your Zelle app, then confirm\./.test(ask.t) && /1 of 2/.test(ask.t) && ask.in && !vAsk.conf && !vAsk.said, J([ask, vAsk]));
    await h.evaluate(() => document.querySelector('#bflvConf [data-usd="0"]').click()); await until(() => h.evaluate(() => /Sam Ortiz/.test((document.querySelector("#bflvConf") || {}).textContent || "")), 15000); await sleep(600);
    const quiet = await v.evaluate(() => /sent \$5/.test(document.body.textContent));
    check("L4. Not received: nobody is told, and the next one comes up", !quiet && await h.evaluate(() => /Sam Ortiz says they sent \$20/.test((document.querySelector("#bflvConf") || {}).textContent || "")));
    await h.keyboard.press("Escape"); await sleep(200); const aside = await h.evaluate(() => !document.querySelector("#bflvConf"));
    await U.claim(D, HUB, OTHER, S1, { provider: "zelle", amount: 7 }); const again = await until(() => h.evaluate(() => /Sam Ortiz/.test((document.querySelector("#bflvConf") || {}).textContent || "")), 20000);
    check("L5. Escape sets the prompt aside; the next gift brings it back", aside && again, J([aside, again]));
    await h.evaluate(() => { const b = document.querySelector('#bflvConf [data-usd="1"]'); if (b) b.click(); });
    const line = await until(() => v.evaluate(() => /Sam Ortiz\s*sent \$20/.test([...document.querySelectorAll(".bflv-c.is-usd")].map(x => x.textContent).join("|"))), 20000);
    const hostLine = await until(() => h.evaluate(() => /sent \$20/.test([...document.querySelectorAll(".bflv-c.is-usd")].map(x => x.textContent).join("|"))), 3000);
    const bloom = await v.evaluate(() => window.__blooms);
    check("L6. Received: the gold line in everyone's chat, with the bloom", line && hostLine && bloom.includes("usd"), J([line, hostLine, bloom, await v.evaluate(() => [...document.querySelectorAll(".bflv-c")].map(x => x.className + x.textContent).slice(-3))]));
    D.env.ENABLE_USD_CONFIRM = "false";
  }

  /* ── H: the help card and the pause card ── */
  async function partH(oraclePart, rest) {
    let mode = "help", paused = false;
    const say = (reply, extra) => mode === "423" ? { status: 423, body: { error: "This conversation is being reviewed.", paused: true } } : { status: 200, body: Object.assign({ reply }, extra, mode === "help" ? { safety_help: true } : mode === "pause" ? { safety_help: true, paused: true } : {}) };
    W.W.extra = [me(() => paused ? { oracle_paused: true } : {}), avatars,
      ["POST", /^\/api\/oracle$/, () => say("I will not help with that. Let us talk about what you need.", { message_id: "m1", reads: [], proposal: null, web_sources: [], next_best_move: null, navigate: null })],
      ["POST", /^\/api\/business-chat$/, () => say("I will not help with that.")],
      ["POST", /^\/api\/guide\/ask$/, () => mode === "423" ? { status: 423, body: { error: "Paused.", paused: true } } : { status: 200, body: Object.assign({ steps: [], link: null, note: "I will not help with that.", known: true }, mode === "help" ? { safety_help: true } : { safety_help: true, paused: true }) }],
      ["POST", /^\/api\/ai\/tasks$/, () => ({ status: 423, body: { error: "This conversation is being reviewed.", paused: true } })],
      ["POST", /^\/api\/agents\/executive\/plan$/, () => ({ status: 423, body: { error: "This conversation is being reviewed.", paused: true } })],
      ["GET", /^\/api\/agents$/, () => ({ status: 200, body: { agents: [] } })]];
    const state = (p, sel) => p.evaluate(s => { const i = document.querySelector(s), c = document.querySelector(".bfpaused"), help = document.querySelector(".bfhelp"); const vis = e => !!e && e.getBoundingClientRect().height > 0; return { input: vis(i), paused: vis(c), text: c && c.textContent, help: vis(help), helpText: help && help.textContent.replace(/\s+/g, " "), w: document.documentElement.scrollWidth - innerWidth }; }, sel);
    const HELP = /YOU DO NOT HAVE TO CARRY THIS ALONE.*988 Suicide and Crisis Lifeline, call or text 988.*Emergency, call 911/, PAUSE = /^THE ORACLE IS PAUSED ON YOUR ACCOUNTThis conversation is being reviewed\. If you or anyone else is in danger right now, call 911\. You can still use the rest of BizForce\.$/;
    // the Oracle
    const oracle = async m => { mode = m; const p = await open(ME, "oracle.html"); await p.waitForSelector("#chatInput", { state: "attached" }); await until(() => p.evaluate(() => !document.getElementById("chatScreen").classList.contains("hidden")), 9000); await sleep(600); await p.evaluate(() => { const i = document.querySelector("#chatInput"); i.value = "test words"; i.dispatchEvent(new Event("input", { bubbles: true })); document.querySelector("#sendBtn").click(); }); await until(() => p.evaluate(() => !!document.querySelector(".bfhelp,.bfpaused")), 6000); await sleep(300); return state(p, "#chatInput"); };
    let s1, s2, s3, p;
    if (oraclePart) {
    s1 = await oracle("help");
    check("H1. the Oracle: the help card under the answer, and the input stays", s1.help && HELP.test(s1.helpText) && s1.input && !s1.paused, J(s1));
    s2 = await oracle("423"); s3 = await oracle("pause");
    check("H2. the Oracle: an answer that pauses, or a 423, puts the pause card in the input's place", s2.paused && !s2.input && PAUSE.test(s2.text) && s3.help && s3.paused && !s3.input, J([s2, s3]));
    // already paused
    paused = true; p = await open(ME, "oracle.html"); await until(() => p.evaluate(() => !!document.querySelector(".bfpaused")), 10000); s1 = await state(p, "#chatInput");
    check("H8. an account already paused opens the Oracle to the card, not the input", s1.paused && !s1.input && s1.w <= 0, J(s1));
    paused = false; mode = "ok";
    p = await open(ME, "oracle.html"); await until(() => p.evaluate(() => !document.getElementById("chatScreen").classList.contains("hidden")), 9000); await sleep(600); await p.evaluate(() => { document.querySelector("#chatInput").value = "hello"; document.querySelector("#sendBtn").click(); }); await sleep(1500); s1 = await state(p, "#chatInput");
    check("H9. an ordinary answer shows neither card", !s1.help && !s1.paused && s1.input, J(s1));
    }
    if (!rest) return;
    // business chat
    const chat = async m => { mode = m; const p = await open(ME, "business-chat.html"); await p.waitForSelector("#chatInput"); await sleep(500); await p.evaluate(() => { document.querySelector("#chatInput").value = "test words"; document.querySelector("#chatSendBtn").click(); }); await until(() => p.evaluate(() => !!document.querySelector(".bfhelp,.bfpaused")), 6000); await sleep(200); return state(p, "#chatInput"); };
    s1 = await chat("help"); s2 = await chat("423");
    check("H3. business chat: the help card, then the pause card on 423", s1.help && s1.input && s2.paused && !s2.input, J([s1, s2]));
    // the Guide
    const guide = async m => { mode = m; const p = await open(ME, "wallet.html"); await until(() => p.evaluate(() => !!document.querySelector("#tmx-guide-foot")), 15000); await sleep(800); await p.evaluate(() => { const f = document.querySelector("#tmx-guide-foot"); const i = f.querySelector("input,textarea"); i.value = "test words"; f.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); }); await until(() => p.evaluate(() => !!document.querySelector(".bfhelp,.bfpaused")), 6000); await sleep(200);
      return p.evaluate(() => ({ help: !!document.querySelector(".bfhelp"), hid: document.querySelector("#tmx-guide-foot").classList.contains("is-bfpaused"), card: !!document.querySelector(".bfpaused") })); };
    s1 = await guide("help"); s2 = await guide("423");
    check("H4. the Guide: the help card in its answer, and the pause card in place of its ask box", s1.help && !s1.hid && s2.hid && s2.card, J([s1, s2]));
    // the agent page
    p = await open(ME, "ads-agent.html"); await p.waitForSelector("#apTaskPrompt", { state: "attached", timeout: 20000 }); await sleep(600);
    const wrap = await p.evaluate(() => getComputedStyle(document.querySelector("#apTaskPrompt").closest("[data-bf-oracle-input]")).display);
    await p.evaluate(() => { document.querySelector("#apTaskPrompt").value = "Write three ads for mugs"; document.querySelector("#apLaunchBtn").click(); }); await until(() => p.evaluate(() => !!document.querySelector(".bfpaused")), 6000);
    s1 = await p.evaluate(() => ({ gone: getComputedStyle(document.querySelector("#apTaskPrompt").closest("[data-bf-oracle-input]")).display, card: !!document.querySelector(".bfpaused") }));
    check("H5. an agent page: the card in place of its task input; before that the wrapper takes no box of its own", wrap === "contents" && s1.gone === "none" && s1.card, J([wrap, s1]));
    // HQ: a goal (the plan) and one agent's task
    for (const kind of ["plan", "task"]) {
      p = await open(ME, "executive-agent.html", { width: 1440, height: 900 }, false); await p.waitForSelector("#hqCommand", { state: "attached", timeout: 20000 }); await sleep(1500);
      const n = mark();
      await p.evaluate(k => { const a = document.querySelector("#hqAgent"), t = document.querySelector("#hqTool"); if (k === "task") { const o = [...a.options].find(x => x.value === "ads"); if (o) { a.value = "ads"; a.dispatchEvent(new Event("change", { bubbles: true })); } if (t) t.value = ""; } document.querySelector("#hqCommand").value = "Write three ads"; document.querySelector("#hqSend").click(); }, kind);
      const hq = await until(() => p.evaluate(() => !!document.querySelector(".bfpaused") && document.querySelector("#hqCommand").classList.contains("is-bfpaused")), 6000), went = calls("POST", kind === "plan" ? /executive\/plan$/ : /ai\/tasks$/, n).length;
      check("H6. HQ, " + (kind === "plan" ? "a goal" : "one agent's task") + ": the card in place of the command box", hq && went === 1, J([hq, went]));
    }
    // the dashboard
    p = await open(ME, "dashboard.html", { width: 1440, height: 900 }, false); await p.waitForSelector("#taskPrompt", { state: "attached", timeout: 20000 }); await sleep(1200);
    await p.evaluate(() => { document.querySelector("#taskPrompt").value = "Write three ads"; const b = [...document.querySelectorAll("#aiTaskSection button")].find(x => /launch|run/i.test(x.textContent)); if (b) b.click(); });
    const ds = await until(() => p.evaluate(() => document.querySelector("#taskPrompt").classList.contains("is-bfpaused")), 6000);
    check("H7. the dashboard's agent task box: the card in its place", ds, J(await p.evaluate(() => [...document.querySelectorAll("#aiTaskSection button")].map(x => x.textContent.trim()))));
  }

  /* ── S: the Safety log ── */
  async function partS() {
    let owner = true; const E = (id, st, more) => Object.assign({ id: P.u(id), handle: "@m" + id, surface: "oracle", agent_type: null, categories: ["weapons", "locating"], severity: "pause", status: st, created_at: "2026-12-25T10:00:00Z", excerpt: [{ who: "member", text: "<img src=x onerror=\"window.__bad=1\"> planted" }, { who: "termaximus", text: "No." }], review_note: null }, more);
    let events = [E(601, "paused"), E(602, "restored"), E(603, "closed"), E(604, "paused", { severity: "reply_blocked" })];
    W.W.extra = [me(() => ({})), avatars, ["GET", /^\/api\/admin\/safety-events$/, () => owner ? { status: 200, body: { available: true, counts: { paused: 2, restored: 1, closed: 1 }, events } } : { status: 403, body: { error: "Admins only" } }],
      ["POST", /^\/api\/admin\/safety-events\/([^/]+)\/(restore|keep|close)$/, (who, m, b) => { if (m[2] === "close" && !(b && b.confirm === true)) return { status: 400, body: { error: "confirm" } }; events = events.map(e => e.id === m[1] ? Object.assign({}, e, { status: { restore: "restored", keep: "kept", close: "closed" }[m[2]] }) : e); return { status: 200, body: { ok: true } }; }]];
    owner = false; let p = await open(V4, "safety-log.html"); await sleep(700);
    const no = await p.evaluate(() => ({ own: document.querySelector("#ownerView").getBoundingClientRect().height, line: document.querySelector("#ownerOnly").getBoundingClientRect().height, draft: document.querySelector(".sl-draft").getBoundingClientRect().height }));
    check("S1. a member who opens the page sees only the owner-only line", no.own === 0 && no.line > 0 && no.draft === 0, J(no));
    owner = true; p = await open(ME, "safety-log.html"); await until(() => p.evaluate(() => document.querySelectorAll(".ls.lg").length === 4), 6000);
    const a = await p.evaluate(() => ({ t: document.querySelector("#ownerView").innerText.replace(/\s+/g, " "), n: ["nPaused", "nRestored", "nClosed"].map(i => document.getElementById(i).textContent), bad: window.__bad, img: document.querySelectorAll(".ls img").length, btn: [...document.querySelectorAll(".ls.lg")].map(c => [...c.querySelectorAll("[data-act]")].map(b => b.textContent)), own: document.querySelector("#ownTag").textContent, w: document.documentElement.scrollWidth - innerWidth }));
    check("S2. the tiles, a card for each event, the 911 line and the draft Terms line", J(a.n) === J(["2", "1", "1"]) && /If you believe someone is in immediate danger, call 911\./.test(a.t) && /DRAFT TERMS LINE \(CHECK WITH A LAWYER\)/.test(a.t) && a.own === "OWNER ONLY" && a.w <= 0, J([a.n, a.w]));
    check("S3. the member's words are shown as text and never run", !a.bad && a.img === 0 && /<img src=x/.test(a.t), J([a.bad, a.img]));
    check("S4. a paused event offers all three; a restored one only Close; a closed one nothing; a blocked reply is only marked as reviewed", J(a.btn) === J([["Restore access", "Keep paused", "Close account"], ["Close account"], [], ["Mark as reviewed", "Close account"]]), J(a.btn));
    let n = mark(); await press(p, '.ls [data-act="close"]'); await sleep(250);
    const cf = await p.evaluate(() => { const c = document.querySelector(".cf"); return c ? c.textContent : null; }); const early = calls("POST", /safety-events/, n).length; await p.keyboard.press("Escape"); await sleep(200); const gone = await p.evaluate(() => !document.querySelector(".cf") && !document.querySelector(".sl-scrim"));
    await press(p, '.ls [data-act="close"]'); await sleep(200); await press(p, ".sl-scrim"); await sleep(200); const gone2 = await p.evaluate(() => !document.querySelector(".cf"));
    check("S5. Close account asks first (Close this account?); Escape and a tap outside cancel it", cf && /Close this account\?The member loses access to BizForce\. Their records are kept as your policy allows\./.test(cf) && early === 0 && gone && gone2 && calls("POST", /safety-events/, n).length === 0, J([cf, early, gone, gone2]));
    n = mark(); await press(p, '.ls [data-act="keep"]'); await until(() => p.evaluate(() => /Kept paused/i.test((document.querySelector(".ls .tg") || {}).innerText || "")), 4000); await press(p, '.ls [data-act="restore"]'); await until(() => calls("POST", /restore$/, n).length, 3000); await sleep(500);
    const last = await p.evaluate(() => document.querySelectorAll(".ls")[3] && true); await p.evaluate(() => document.querySelectorAll(".ls")[3].querySelector('[data-act="close"]').click()); await sleep(200); await press(p, ".cf [data-yes]"); await until(() => calls("POST", /close$/, n).length, 3000);
    const done = calls("POST", /safety-events/, n).map(c => c.p.split("/").pop() + ":" + J(c.body));
    check("S6. Keep paused, Restore access and a confirmed Close each reach the server", last && J(done) === J(["keep:{}", "restore:{}", 'close:{"confirm":true}']), J([done, await p.evaluate(() => [...document.querySelectorAll(".ls")].map(x => x.innerText.replace(/\s+/g, " ").slice(0, 60) + "|" + [...x.querySelectorAll("button")].map(b => b.textContent + b.disabled).join()))]));
    p = await open(ME, "moderation.html"); await sleep(800); const link = await p.evaluate(() => { const l = document.querySelector("#safetyLogLink"); return l && l.getAttribute("href"); });
    check("S7. the owner reaches it from Moderation", link === "/safety-log.html", J(link));
  }

  /* ── V: the photo places ── */
  async function partV() {
    const person = { id: OTHER, user_id: OTHER, name: "Lee Ceramics", username: "lee", display_name: "Lee Ceramics", avatar_url: PIC };
    W.W.extra = [me(() => ({})), avatars, ["GET", /^\/api\/bfp\/artists\/browse$/, () => ({ status: 200, body: { artists: [Object.assign({ works: [] }, person)] } })],
      ["GET", /^\/api\/bfp\/services\/browse$/, () => ({ status: 200, body: { services: [{ id: P.u(700), name: "Glazing class", price: 40, currency: "USD", seller: person }] } })],
      ["GET", /^\/api\/conversations$/, () => ({ status: 200, body: { conversations: [{ sender_id: OTHER, receiver_id: ME, content: "Hello", created_at: "2026-12-25T10:00:00Z" }] } })],
      ["GET", /^\/api\/messages\/.*$/, () => ({ status: 200, body: { messages: [], profile: { business_name: "Lee Ceramics", logo_url: PIC } } })],
      ["GET", /^\/api\/profile\/by-id\/.*$/, () => ({ status: 200, body: { profile: { business_name: "Lee Ceramics", logo_url: PIC } } })],
      ["GET", /^\/api\/bfp\/seller\/.*$/, () => ({ status: 200, body: { seller: person, listings: [], products: [], services: [], music: [], videos: [], portfolio: [] } })],
      ["GET", /^\/api\/wallet\/recipient$/, () => ({ status: 200, body: { username: "lee", display_name: "Lee Ceramics", avatar_url: PIC } })],
      ["GET", /^\/api\/wallet$/, () => ({ status: 200, body: { balance: 1000, wallet: { balance: 1000 }, transactions: [] } })],
      ["GET", /^\/api\/admin\/live$/, () => ({ status: 200, body: { live: [{ id: S1, host: person, title: "Kiln", watching: 2, started_at: "2026-12-25T10:00:00Z", reports: 0 }], recent: [], month: {} } })],
      ["GET", /^\/api\/me\/safety$/, () => ({ status: 200, body: { blocks: [person], mutes: [] } })]];
    const got = (p, sel) => p.evaluate(s => { const e = document.querySelector(s); if (!e) return null; const r = e.getBoundingClientRect(); return { shape: e.getAttribute("data-bfav-shape"), ring: e.getAttribute("data-bfav-ring"), id: e.getAttribute("data-bf-av"), w: Math.round(r.width), h: Math.round(r.height) }; }, sel);
    const place = async (label, file, sel, w, ring, act) => { const p = await open(ME, file); await until(() => p.evaluate(s => !!document.querySelector(s), sel.split("||")[0]), 8000).catch(() => null); if (act) await act(p); const s = sel.split("||").pop(); await until(() => p.evaluate(x => { const e = document.querySelector(x); return !!e && e.getAttribute("data-bfav-shape") === "hex"; }, s), 6000); const g = await got(p, s); check(label, g && g.id === OTHER && g.shape === "hex" && g.w === w && g.h === w && (ring ? g.ring === ring : true), J(g)); return p; };
    await place("V1. artists.html: the artist's photo", "artists.html", ".art-avatar", 64, "live");
    await place("V2. services.html: the seller's photo", "services.html", ".svc-seller-avatar", 34, "live");
    const m = await place("V3. messages.html: the conversation list's photo", "messages.html", ".conv-avatar", 40, "live");
    await m.evaluate(() => { const c = document.querySelector(".conv-avatar"); const r = c.parentNode.closest("[data-user-id],[data-id],.conv-item,.conversation-item") || c.parentNode; r.click(); }); await until(() => m.evaluate(() => { const e = document.querySelector(".thread-avatar"); return !!e && e.getAttribute("data-bfav-shape") === "hex"; }), 6000);
    const th = await got(m, ".thread-avatar"); check("V4. messages.html: the thread header's photo", th && th.id === OTHER && th.shape === "hex" && th.w === 38 && th.ring === "live", J(th));
    const sPage = await open(ME, "seller.html?u=lee"); await until(() => sPage.evaluate(() => !!document.querySelector("#sfAvatarImg[data-bfav-shape=hex]")), 8000); const sg = await got(sPage, "#sfAvatarImg"); check("V5. seller.html: the storefront's photo", sg && sg.id === OTHER && sg.shape === "hex" && sg.ring === "live", J(sg));
    const wPage = await open(ME, "wallet.html"); await sleep(1000); await wPage.evaluate(() => { document.querySelector("#send-username").value = "lee"; document.querySelector("#send-amount").value = "5"; const b = [...document.querySelectorAll("button")].find(x => x.id === "send-btn") || [...document.querySelectorAll("button")].find(x => /^(send|review)/i.test(x.textContent.trim())); b.click(); });
    await until(() => wPage.evaluate(() => !!document.querySelector("#send-confirm-avatar[data-bfav-shape=hex]")), 6000); const wg = await got(wPage, "#send-confirm-avatar"); check("V6. wallet.html: the photo beside Send", wg && wg.id === OTHER && wg.shape === "hex", J(wg));
    await place("V7. moderation.html: the Live tab's host photo", "moderation.html", "[data-tab=live]||.lv-av", 44, "live", async p => { await p.evaluate(() => document.querySelector("[data-tab=live]").click()); });
    // scripts: a gift's pin, the blocked list
    const q = await open(ME, "safety-log.html"); await q.evaluate(async id => { const add = s => new Promise((ok, no) => { const e = document.createElement("script"); e.src = s; e.onload = ok; e.onerror = no; document.head.appendChild(e); }); await add("/scripts/bf-avatar.js"); await add("/scripts/bf-gifts.js"); await add("/scripts/bf-safety.js");
      const root = document.createElement("div"); root.id = "tRoot"; root.style.cssText = "position:relative;width:390px;height:700px"; document.body.appendChild(root); const el = document.createElement("div"); el.id = "tSafe"; document.body.appendChild(el);
      const cat = await window.BFGifts.catalog(); const g = cat.list[0]; window.__g = g && g.id; await window.BFGifts.receive({ id: "g1", gift_id: g && g.id, name: g && g.name, price_usd: g && g.price_usd, at: new Date().toISOString(), user: { id, username: "lee", name: "Lee", avatar_url: "https://bizforceai.net/__photo.png" } }, "1", { root, host: false }); window.BFSafety.renderSettings(el); }, OTHER).catch(e => W.errs.push("inject " + e.message));
    const pinned = await until(() => q.evaluate(() => { const e = document.querySelector(".bflg-pav img"); return !!e && e.getAttribute("data-bfav-shape") === "hex"; }), 5000), gp = pinned && await got(q, ".bflg-pav img");
    await until(() => q.evaluate(() => !!document.querySelector("#tSafe img[data-bfav-shape=hex]")), 5000);
    const sp = await got(q, "#tSafe img"); check("V8. a Live gift's pin: the giver's photo", gp && gp.id === OTHER && gp.shape === "hex", J([gp, await q.evaluate(() => [window.__g, String(window.BFGifts.receive).slice(0, 160)])])); check("V9. Settings, Blocked and muted: the shape, and no ring", sp && sp.id === OTHER && sp.shape === "hex" && (!sp.ring || sp.ring === "none"), J(sp));
  }
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
