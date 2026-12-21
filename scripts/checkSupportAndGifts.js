/* scripts/checkSupportAndGifts.js — PIFX 2026-12-21 (Part C): the support box and the donation bag (spec-02, spec-04).
     S  the server, from the real libraries: what a visitor's bag reads (only an "on" page, Zelle with its name and no link),
        "Did you send it?" stored as an unconfirmed report and told to the member in their own words, the refusals
        (yourself, a bad amount, a wallet they do not take, a block), the newest gifts for the toast
     O  the owner's settings: the page switch, + Add a payment link (Zelle asks for the name), Accept BizCash and Gift sounds
        switches, one Save that sends all of it
     V  the visitor's bag: Support <name>, the sheet's BizCash through the existing route, the USD wallets, Zelle's copy box,
        "Did you send it?", the thank-you; the sheet closes by X, a tap outside, Escape and Back
     E  a gift celebrates the bag; Gift sounds off is kept; a gift received shows a toast
     C4 the Shareable Card box is gone from the profile
   Run: node scripts/checkSupportAndGifts.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const PROFILE = "profile.html", SUPJS = "scripts/bf-support.js", BAGJS = "scripts/bf-bag.js";
const MUTATIONS = {
  "report-to-self": [["@lib/gifts.js", 'if (to === String(me).toLowerCase()) return res.status(400)', 'if (false) return res.status(400)']],
  "off-page-shows-links": [["@lib/gifts.js", "links: on ? SL.publicLinks(got.row.links) : []", "links: SL.publicLinks(got.row.links)"]],
  "zelle-without-name": [["@lib/supportLinks.js", 'if (!ZELLE_NAME.test(zn)) return refusal("invalid_name"', 'if (false) return refusal("invalid_name"']],
  "escape-kept-open": [[BAGJS, 'if (e.key === "Escape" && sheet) {', 'if (e.key === "Esc" && sheet) {']],
  "bizcash-new-route": [[SUPJS, 'return fetch(API + "/api/wallet/support", { method: "POST", headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token() },\n                body: JSON.stringify({ username: d.username, amount: amount }) })',
    'return fetch(API + "/api/gifts/bizcash", { method: "POST", headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token() },\n                body: JSON.stringify({ username: d.username, amount: amount }) })']],
  "sounds-not-saved": [[SUPJS, "body.gift_sounds = isOn(sounds);", "body.gift_sounds = true;"]],
  "card-box-back": [[PROFILE, '<div class="pf-section" id="sec-support">', '<div class="pf-section" id="sec-card"><h2>Shareable Card</h2></div><div class="pf-section" id="sec-support">']]
};
const T = H.setup(__filename, MUTATIONS, [PROFILE, SUPJS, BAGJS, "@lib/gifts.js", "@lib/supportLinks.js"]);
const { FILES, check, finish, J, libRequire } = T;
const P = require("./_pifxWorld")(T);
const { memDb } = require("./_p23Db");
const sleep = P.sleep;

/* a tiny app: the routes the library mounts, called as Express would */
function mini() {
  const routes = [];
  const app = {}; ["get", "post", "put", "delete"].forEach(m => { app[m] = (path, ...fns) => routes.push({ m: m.toUpperCase(), path, fn: fns[fns.length - 1] }); });
  async function call(m, url, who, body) {
    const [pathPart, qs] = url.split("?");
    for (const r of routes) {
      if (r.m !== m) continue;
      const keys = [], re = new RegExp("^" + r.path.replace(/:([a-zA-Z_]+)/g, (x, k) => { keys.push(k); return "([^/]+)"; }) + "$"), mm = re.exec(pathPart);
      if (!mm) continue;
      const params = {}; keys.forEach((k, i) => { params[k] = decodeURIComponent(mm[i + 1]); });
      const query = {}; new URLSearchParams(qs || "").forEach((v, k) => { query[k] = v; });
      let status = 200, out = null;
      const res = { status(s) { status = s; return res; }, json(b) { out = b; return res; } };
      await r.fn({ params, query, body: body || {}, user: who ? { id: who } : null }, res);
      return { status, body: out };
    }
    return { status: 404, body: null };
  }
  return { app, call };
}

(async function () {
  /* ── S: the server ── */
  const SL = libRequire("./lib/supportLinks"), GF = libRequire("./lib/gifts");
  const LEE = P.u(2), ROSE = P.u(1), SAM = P.u(14), PRIV = P.u(30);
  const stored = [SL.normalizeLink({ provider: "cashapp", value: "$leeceramics" }).link, SL.normalizeLink({ provider: "zelle", value: "lee@example.com", name: "Lee Ceramics" }).link];
  const zNoName = SL.normalizeLink({ provider: "zelle", value: "lee@example.com", name: "" });
  check("S0. Zelle needs the name on the account; with it, it is stored as the handle and the name only", !!stored[1] && stored[1].name === "Lee Ceramics" && !stored[1].url && !!zNoName.error, J([stored[1], zNoName]));
  const db = memDb({ member_support: [{ user_id: LEE, links: stored, headline: "Help me fire the next kiln", page_on: true }, { user_id: SAM, links: stored, headline: "x", page_on: false }],
    bf_profiles: [{ user_id: LEE, display_name: "Lee Ceramics", username: "lee" }, { user_id: ROSE, display_name: "Earth Rose", username: "rose" }, { user_id: SAM, display_name: "Sam", username: "sam" }],
    gift_reports: [], notifications: [] });
  const sb = db.client, A = mini(), blocks = new Set([ROSE + ">" + SAM]);
  GF.mountGiftRoutes(A.app, { sb, supportLinks: SL, limiter: null, requireAuth: null, now: () => Date.parse("2026-12-21T12:00:00Z"),
    pagePublic: async id => id !== PRIV, blockedEitherWay: async (a, b) => blocks.has(a + ">" + b) || blocks.has(b + ">" + a),
    readMemberSupport: async id => { const r = await sb.from("member_support").select("*").eq("user_id", id).maybeSingle(); return { row: r.data || null }; },
    readSupportExtras: async () => ({ accept_bizcash: true, gift_sounds: false }) });
  const of = await A.call("GET", "/api/support/of/" + LEE), off = await A.call("GET", "/api/support/of/" + SAM), priv = await A.call("GET", "/api/support/of/" + PRIV);
  const z = (of.body.links || []).find(l => l.provider === "zelle");
  check("S1. the bag reads an \"on\" page: the headline, Cash App with its link, Zelle with its name and no link, BizCash accepted",
    of.body.on === true && of.body.headline === "Help me fire the next kiln" && (of.body.links || []).some(l => l.provider === "cashapp" && /^https:\/\/cash\.app\//.test(l.url)) && z && z.url === null && z.name === "Lee Ceramics" && of.body.accept_bizcash === true, J(of.body));
  check("S2. a page turned off, or a private member, shows no wallet at all", off.body.on === false && J(off.body.links || []) === "[]" && J(priv.body) === '{"on":false}', J([off.body, priv.body]));
  const rep = await A.call("POST", "/api/gifts/report", ROSE, { to: LEE, provider: "zelle", amount: "12.50", context: "post", ref_id: P.u(900) });
  await sb.from("notifications").update({ created_at: "2026-12-21T11:58:00Z" }).eq("user_id", LEE);   // the table's own default, which this memory database has not
  const row = (await sb.from("gift_reports").select("*")).data[0] || {}, note = (await sb.from("notifications").select("*").eq("user_id", LEE)).data[0] || {};
  check("S3. \"Did you send it?\" stores an unconfirmed report and tells the member: \"Earth Rose says they sent you $12.50. Check Zelle to confirm.\"",
    rep.status === 200 && row.amount_cents === 1250 && row.provider === "zelle" && row.context === "post" && row.sender_id === ROSE && note.message === "Earth Rose says they sent you $12.50. Check Zelle to confirm." && note.type === "gift_report",
    J([rep, row, note]));
  const refused = await Promise.all([
    A.call("POST", "/api/gifts/report", LEE, { to: LEE, provider: "zelle", amount: "5" }),
    A.call("POST", "/api/gifts/report", ROSE, { to: LEE, provider: "zelle", amount: "0" }),
    A.call("POST", "/api/gifts/report", ROSE, { to: LEE, provider: "zelle", amount: "10000.01" }),
    A.call("POST", "/api/gifts/report", ROSE, { to: LEE, provider: "zelle", amount: "five" }),
    A.call("POST", "/api/gifts/report", ROSE, { to: LEE, provider: "venmo", amount: "5" }),
    A.call("POST", "/api/gifts/report", SAM, { to: ROSE, provider: "zelle", amount: "5" })]);
  check("S4. refused: a report to yourself, 0, over $10,000, words, a wallet they do not take; a block answers \"not found\"",
    J(refused.map(r => r.status)) === "[400,400,400,400,400,404]", J(refused.map(r => [r.status, r.body && r.body.error])));
  await sb.from("notifications").insert({ id: "n1", user_id: LEE, type: "support", title: "Earth Rose sent you 25 BFC", message: "", actor_id: ROSE, created_at: "2026-12-21T11:59:00Z" });
  const rec = await A.call("GET", "/api/gifts/recent?since=2026-12-21T11:00:00Z", LEE);
  const kinds = (rec.body.gifts || []).map(g => g.kind + ":" + (g.amount || "") + ":" + g.name).sort();
  check("S5. the newest gifts for the toast: BizCash with its amount, USD reported, with the giver's name; the Gift sounds setting",
    J(kinds) === J(["bizcash:25:Earth Rose", "usd::Earth Rose"].sort()) && rec.body.sounds === false, J(rec.body));

  /* ── the pages ── */
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  const recent = [];
  W.W.extra = [
    ["POST", /^\/api\/wallet\/support$/, () => ({ status: 200, body: { ok: true } })],
    ["POST", /^\/api\/gifts\/report$/, () => ({ status: 200, body: { ok: true, amount: "$12.50", provider: "Zelle" } })],
    ["GET", /^\/api\/gifts\/recent$/, () => ({ status: 200, body: { gifts: recent.splice(0), sounds: true, now: new Date().toISOString() } })],
    ["PUT", /^\/api\/support\/me$/, (who, m, b) => ({ status: 200, body: Object.assign({ ok: true }, b) })],
    /* the owner's settings as server.js answers them: the wallets listed from the real library (Zelle among them) */
    ["GET", /^\/api\/support\/me$/, () => ({ status: 200, body: { links: [{ provider: "cashapp", url: "https://cash.app/$earthrose" }], headline: "Help me build the studio", page_on: true, page_live: true,
      discoverable: false, accept_bizcash: true, gift_sounds: true, support_url: "https://bizforceai.net/support/rose",
      providers: SL.PROVIDER_KEYS.map(k => ({ provider: k, label: SL.PROVIDERS[k].label, example: SL.PROVIDERS[k].example })) } })]
  ];
  const shut = p => p.evaluate(() => !document.querySelector("#bfbgSheet"));
  try {
    /* O: the owner */
    const o = await W.open(P.ME, PROFILE);
    await o.waitForSelector("#supSettingsBox", { timeout: 25000 });
    const own = await o.evaluate(() => ({ card: !!document.querySelector("#sec-card"), sw: ["supPageOn", "supAcceptBizcash", "supGiftSounds", "supDiscover"].map(id => { const e = document.getElementById(id); return e ? e.getAttribute("role") + ":" + e.getAttribute("aria-checked") : null; }),
      add: (document.querySelector("#supAddLinkBtn") || {}).textContent, head: !!document.querySelector("#supHeadline") }));
    check("C4. the Shareable Card box is gone from the owner's profile", !own.card);
    check("O1. the page switch, Accept BizCash, Gift sounds and search listing are switches; the headline and + Add a payment link are there",
      own.sw.every(s => /^switch:(true|false)$/.test(s || "")) && own.head && /\+ Add a payment link/.test(own.add || ""), J(own));
    await o.click("#supAddLinkBtn"); await sleep(250);
    await o.selectOption("#supAddProvider", "zelle"); await sleep(150);
    const zn = await o.evaluate(() => { const n = document.querySelector("#supAddName"); return !!n && !n.closest("[hidden]") && n.offsetParent !== null; });
    await o.fill("#supAddValue", "rose@example.com"); await o.fill("#supAddName", "Earth Rose"); await o.click("#supAddOk"); await sleep(250);
    await o.click("#supGiftSounds"); await sleep(100);
    const before = (W.W.calls || []).length;
    await o.click("#supSaveBtn");
    for (let i = 0; i < 50 && !(W.W.calls || []).slice(before).some(c => c.m === "PUT" && c.p === "/api/support/me"); i++) await sleep(100);   // waits for the save, not a fixed time
    await sleep(200);
    const put = (W.W.calls || []).slice(before).find(c => c.m === "PUT" && c.p === "/api/support/me");
    const zl = put && (put.body.links || []).find(l => l.provider === "zelle");
    check("O2. Zelle asks for the name on the account; Save sends the links (Zelle with its name), the switches and Gift sounds off",
      zn && !!zl && zl.value === "rose@example.com" && zl.name === "Earth Rose" && put.body.gift_sounds === false && put.body.accept_bizcash === true && put.body.page_on === true,
      J([zn, put && put.body, await o.evaluate(() => (document.querySelector("#supSettingsBox") || {}).innerText.replace(/\s+/g, " ").slice(0, 500)), (W.W.calls || []).slice(before).map(c => c.m + " " + c.p)]));
    check("O3. Gift sounds off is kept on this device too", await o.evaluate(() => localStorage.getItem("bf_gift_sounds")) === "0");

    /* V: the visitor */
    const v = await W.open(P.ME, PROFILE + "?id=" + P.OTHER);
    await v.waitForSelector("#supBagBtn", { timeout: 25000 });
    const card = await v.evaluate(() => { const c = document.querySelector("#supBagCard"); return { t: c.textContent, card: !!document.querySelector("#sec-card") }; });
    check("V1. the visitor sees the bag: Support Lee Ceramics, the headline, Tap the bag to give; no Shareable Card", /Support Lee Ceramics/.test(card.t) && /Help me fire the next kiln/.test(card.t) && /Tap the bag to give/.test(card.t) && !card.card, J(card));
    const ways = {};
    for (const [k, act] of [["x", () => v.click("#bfbgX")], ["outside", () => v.mouse.click(5, 5)], ["esc", () => v.keyboard.press("Escape")], ["back", () => v.goBack().catch(() => null)]]) {
      await v.click("#supBagBtn"); await v.waitForSelector("#bfbgSheet", { timeout: 5000 }).catch(() => null);
      const opened = !(await shut(v)); await act(); await sleep(450);
      ways[k] = opened && await shut(v) && v.url().indexOf("profile.html") !== -1;
      if (!(await shut(v))) await v.evaluate(() => window.BFBag.closeSheet());   // a sheet that stayed open is closed here so the next way is tried
    }
    check("V2. the bag's sheet opens, and closes by X, a tap outside, Escape and Back (and Back stays on the profile)", ways.x && ways.outside && ways.esc && ways.back, J(ways));
    await v.click("#supBagBtn"); await v.waitForSelector("#bfbgSendBC");
    await v.click("[data-amt=\"25\"]"); const lab = await v.textContent("#bfbgSendBC");
    const n0 = (W.W.calls || []).length; await v.click("#bfbgSendBC"); await sleep(800);
    const sent = (W.W.calls || []).slice(n0).find(c => c.m === "POST");
    const thx = await v.evaluate(() => { const t = document.querySelector("#bfbgThx"); return t && !t.hidden ? t.textContent : null; });
    const fx = await v.evaluate(() => !!document.querySelector(".bfbg-burst, .bfbg-fx, [class*=bfbg-cel]") || (document.querySelector("#supBagBtn").className || "").indexOf("bfbg-") !== -1);
    check("V3. BizCash: 25 says \"Send 25 BizCash\" and goes through the existing support route with Lee's username; then the thank-you",
      /Send 25 BizCash/.test(lab) && sent && sent.p === "/api/wallet/support" && sent.body.username === "lee" && sent.body.amount === 25 && /Thank you/i.test(thx || ""), J([lab, sent, thx]));
    check("E1. a gift celebrates the bag", fx);
    await v.click("#bfbgThxDone"); await sleep(300);
    await v.click("#supBagBtn"); await v.waitForSelector("#bfbgTabUSD"); await v.click("#bfbgTabUSD"); await sleep(150);
    const usd = await v.evaluate(() => ({ cash: (document.querySelector("#bfbgUSD a[data-prov=cashapp]") || {}).href || null, ask0: document.querySelector("#bfbgAsk").hidden }));
    await v.click("#bfbgZelle"); await sleep(200);
    const zb = await v.evaluate(() => ({ open: !document.querySelector("#bfbgZBox").hidden, h: document.querySelector("#bfbgZHandle").textContent, n: document.querySelector("#bfbgZName").textContent, ask: !document.querySelector("#bfbgAsk").hidden }));
    check("V4. USD: Cash App opens its own link; Zelle opens a box with the handle and the name, and \"Did you send it?\" appears",
      /^https:\/\/cash\.app\//.test(usd.cash || "") && usd.ask0 && zb.open && zb.h === "lee@example.com" && zb.n === "Lee Ceramics" && zb.ask, J([usd, zb]));
    await v.fill("#bfbgUsdAmt", "12.50"); const n1 = (W.W.calls || []).length; await v.click("#bfbgISent"); await sleep(700);
    const rp = (W.W.calls || []).slice(n1).find(c => c.p === "/api/gifts/report");
    check("V5. \"I sent it\" reports to Lee: Zelle, 12.50, from the profile", rp && rp.body.to === P.OTHER && rp.body.provider === "zelle" && rp.body.amount === "12.50" && rp.body.context === "profile", J(rp));
    await v.keyboard.press("Escape"); await sleep(300);

    /* E: a gift received */
    recent.push({ id: "g1", kind: "bizcash", at: new Date().toISOString(), name: "Sam Ortiz", amount: 40, text: "Sam Ortiz sent you 40 BFC" });
    /* the owner page loads the bag's script when a gift comes in (scripts/bf-coin-sound.js); here it is loaded the same way */
    const toast = await o.evaluate(async () => {
      if (!window.BFBag) await new Promise((ok, no) => { const s = document.createElement("script"); s.src = "/scripts/bf-bag.js"; s.onload = ok; s.onerror = no; document.head.appendChild(s); });
      const r = window.BFBag && window.BFBag.received ? await window.BFBag.received(new Date(Date.now() - 60000).toISOString()) : null; await new Promise(x => setTimeout(x, 300)); const t = document.querySelector("#bfbgToast"); return t ? t.textContent : null; });
    check("E2. a gift received shows a toast with the giver and the amount", /Sam Ortiz/.test(toast || "") && /40/.test(toast || ""), J(toast));
    check("the pages raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the support pages ran", false, String(e && e.stack || e).slice(0, 500)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
