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
/* ═════════════════════════════════════════════════════════════════════
   checkStageE.js - SE 2026-12-24: Stage E, talk, voice, trust, speed, and
   the two Stage D fixes, on the server side and in the files the pages
   share.

   SE 2026-12-24: a new check. BEFORE: none.

   Nothing here touches the network, a model, the database or BizCash: the
   Guide's model is a stub that counts calls (there must be none for a
   navigation), the database is a recording fake, and speech is the
   browser's (scripts/checkStageEPage.js stubs it there).

     N  the destinations: curated member pages only (each is a page of
        lib/appMap.json), the frontend's copy equal, the rule (whole message,
        one verb, one name), free accounts limited (bf-access.js's member
        pages and HQ marked members)
     T  the Oracle's navigate tool: listed with the curated keys, anything
        else refused, once per answer, a free caller refused member pages,
        navigate in the answer; the Oracle route answers the rule with no
        model call and no file; the prompt order unchanged
     G  the Guide: the rule answered before the daily count and the model,
        a free account told the page is for members
     S  POST /api/market-searches: 3 or more characters logged through
        logSearch (a member with their id, signed out with none), always 204
        (short, failing, limited)
     P  the trust page: every line traced to its source, the lines the code
        does not prove left out, the Trust link beside Privacy, sw.js
     R  the referral line on the wallet and in the Guide only when GET
        /api/referrals answers available

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════ */
const path = require("path");
const vm = require("vm");
const { execFileSync } = require("child_process");
const H = require("./_p21Harness");

const NV = "@lib/navigate.js", TT = "@lib/termaximusTools.js", GA = "@lib/guideAsk.js", IB = "@lib/insideBuyers.js", SRV = "@server.js";
const FN = "scripts/bf-navigate.js", AC = "scripts/bf-access.js", TR = "trust.html", LF = "scripts/bf-legal-footer.js", SW = "sw.js";
const WL = "wallet.html", TG = "scripts/termaximus-guide.js", MK = "marketplace.html", YD = "@lib/yourData.js", CORE = "@lib/termaximusCore.js";
const MUTATIONS = {
  /* the destinations and the rule */
  "nav-free-member": [[NV, "function mayOpen(d, member) { return !!d && (member === true || d.members !== true); }", "function mayOpen(d, member) { return !!d; }"]],
  "nav-substring": [[NV, "  return DESTINATIONS.filter(function (d) { return d.names.indexOf(rest) !== -1; })[0] || null;\n}", "  return DESTINATIONS.filter(function (d) { return d.names.some(function (n) { return rest.indexOf(n) !== -1; }); })[0] || null;\n}"]],
  "nav-no-verb": [[NV, "  if (!verb) return null;\n  var rest = t.slice(verb.length + 1)", "  if (!verb) verb = \"\";\n  var rest = t.slice(verb.length ? verb.length + 1 : 0)"]],
  "nav-off-list": [[NV, "  { key: \"trust\", label: \"Trust\", href: \"/trust.html\", members: false, names: [\"trust\", \"trust page\"] }\n];", "  { key: \"trust\", label: \"Trust\", href: \"/trust.html\", members: false, names: [\"trust\", \"trust page\"] },\n  { key: \"admin\", label: \"Admin\", href: \"/admin.html\", members: false, names: [\"admin\"] }\n];"]],
  "nav-lessons-free": [[NV, "{ key: \"lessons\", label: \"Lessons\", href: \"/lessons.html\", members: true,", "{ key: \"lessons\", label: \"Lessons\", href: \"/lessons.html\", members: false,"]],
  "nav-front-drift": [[FN, "{ key: \"freedom\", label: \"Freedom\", href: \"/lessons.html?view=freedom\", members: true,", "{ key: \"freedom\", label: \"Freedom\", href: \"/lessons.html\", members: true,"]],
  "nav-front-rule": [[FN, "    var rest = t.slice(verb.length + 1).trim().replace(/ page$/, \"\").replace(/^(the|my) /, \"\").trim();", "    var rest = t.slice(verb.length + 1).trim();"]],
  /* the tool */
  "tool-any-key": [[NV, "  var d = DESTINATION_KEYS.indexOf(key) === -1 ? null : byKey(key);", "  var d = byKey(key) || (key ? { key: key, label: key, href: \"/\" + key } : null);"]],
  "tool-free": [[NV, "  if (!mayOpen(d, member)) return { error: \"That page is for members; do not open it.\" };\n", ""]],
  "tool-not-listed": [[TT, "  NAVIGATE.TOOL_DEF   // SE 2026-12-24", "  // NAVIGATE.TOOL_DEF   // SE 2026-12-24"]],
  "tool-twice": [[TT, "    if (turn.navigateTried) return { error: \"Only one page per answer.\" };\n", ""]],
  "tool-not-answered": [[TT, "    navigate: turn.navigate || null   // SE", "    navigate: null   // SE"]],
  "tool-enum-open": [[NV, "properties: { key: { type: \"string\", enum: DESTINATION_KEYS.slice() } }", "properties: { key: { type: \"string\" } }"]],
  "oracle-rule-gone": [[SRV, "    if (oracleNavigated && oracleNavigated.navigate) {\n      return res.json(", "    if (false && oracleNavigated && oracleNavigated.navigate) {\n      return res.json("]],
  "oracle-rule-files": [[SRV, "var oracleNavigated = uploadedFiles.length ? null : NAVIGATE.resolve(", "var oracleNavigated = NAVIGATE.resolve("]],
  "oracle-rule-late": [[SRV, "    var oracleNavigated = uploadedFiles.length ? null : NAVIGATE.resolve(req.body && req.body.message, true);\n    if (oracleNavigated && oracleNavigated.navigate) {\n      return res.json({ reply: oracleNavigated.note, message_id: null, reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: oracleNavigated.navigate });\n    }\n", ""],
    [SRV, "    await enforceDailyModelCallLimit(req.user.id, \"POST /api/oracle\");\n\n    const oracleAnthropicClient", "    await enforceDailyModelCallLimit(req.user.id, \"POST /api/oracle\");\n    var oracleNavigated = uploadedFiles.length ? null : NAVIGATE.resolve(req.body && req.body.message, true);\n    if (oracleNavigated && oracleNavigated.navigate) {\n      return res.json({ reply: oracleNavigated.note, message_id: null, reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: oracleNavigated.navigate });\n    }\n\n    const oracleAnthropicClient"]],
  /* the Guide */
  "guide-rule-off": [[GA, "      var navigated = typeof deps.navigate === \"function\" ? deps.navigate(input.question, subscribed) : null;", "      var navigated = null;"]],
  "guide-rule-member": [[GA, "deps.navigate(input.question, subscribed) : null;", "deps.navigate(input.question, true) : null;"]],
  "guide-dep-missing": [[SRV, "  navigate: function (question, member) { return NAVIGATE.resolve(question, member); },\n", ""]],
  /* the Market box's searches */
  "ms-any-length": [[SRV, "    if (searched.length >= 3) {\n      var searcherKey", "    if (searched.length >= 1) {\n      var searcherKey"]],
  "ms-error-shown": [[SRV, "  } catch (e) { /* never an error to the page */ }\n  return res.status(204).end();", "  } catch (e) { return res.status(500).json({ error: \"search not logged\" }); }\n  return res.status(204).end();"]],
  "ms-limit-429": [[SRV, "  handler: function (req, res) { return res.status(204).end(); },\n  standardHeaders: false,", "  standardHeaders: false,"]],
  "ms-signed-out-dropped": [[IB, "    var signedOut = !userId && !!(opts && opts.signedOut === true);", "    var signedOut = false;"]],
  "ms-member-anonymous": [[SRV, "      var searcherId = searcherKey.indexOf(\"member:\") === 0 ? searcherKey.slice(7) : null;", "      var searcherId = null;"]],
  "ms-front-each-key": [[MK, "  box.addEventListener(\"input\", function () { clearTimeout(settle); settle = setTimeout(settled, 1500); });", "  box.addEventListener(\"input\", function () { settled(); });"]],
  /* the trust page and the lists */
  "tp-at-rest": [[TR, "Every connection uses HTTPS. Any key you connect is encrypted before it is saved.", "Every connection uses HTTPS. Your database is encrypted at rest by our host. Any key you connect is encrypted before it is saved."]],
  "tp-approve-card": [[TR, "  <div class=\"card tc\" id=\"trustNeverSold\">", "  <div class=\"card tc\" id=\"trustApprove\"><div class=\"t\">YOU APPROVE EVERY ACTION</div><div class=\"sub\">Your agents draft. <b>Nothing goes out without you.</b></div></div>\n  <div class=\"card tc\" id=\"trustNeverSold\">"]],
  "tp-numbers": [[TR, "<div class=\"sub\">We never sell your data.</div>", "<div class=\"sub\">We never sell your data, and no other member ever sees your numbers.</div>"]],
  "tp-email": [[TR, "<a href=\"mailto:support@bizforceai.net\" style=\"color:inherit\">support@bizforceai.net</a>", "<a href=\"mailto:help@bizforceai.net\" style=\"color:inherit\">help@bizforceai.net</a>"]],
  "tp-privacy-link": [[TR, "<a class=\"outl\" href=\"/privacy.html\">", "<a class=\"outl\" href=\"/terms\">"]],
  "tp-calls-api": [[TR, "<script src=\"/scripts/bf-legal-footer.js\"></script>", "<script src=\"/scripts/bf-legal-footer.js\"></script>\n<script>fetch(\"https://dynamic-prosperity-production-5382.up.railway.app/api/auth/me\");</script>"]],
  "lf-no-trust": [[LF, "    [\"Trust\", \"/trust.html\"],   // SE", "    // [\"Trust\", \"/trust.html\"],   // SE"]],
  "lf-trust-last": [[LF, "    [\"Trust\", \"/trust.html\"],   // SE 2026-12-24: the trust page, beside Privacy. BEFORE: Terms, Privacy, Refunds, Contact, Your data\n    [\"Refunds\", \"/refund\"],", "    [\"Refunds\", \"/refund\"],\n    [\"Trust\", \"/trust.html\"],"]],
  "sw-rev": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"sd1\";"]],
  "sw-no-trust": [[SW, "  \"trust.html\"   // SE 2026-12-24: the trust page.", "  // \"trust.html\"   // SE 2026-12-24: the trust page."]],
  /* the referral line */
  "rf-card-shown": [[WL, "<div class=\"earn-grid\" id=\"seReferralEarn\" style=\"display:none\">", "<div class=\"earn-grid\" id=\"seReferralEarn\">"]],
  "rf-card-squeezes": [[WL, "      </div>\n    </div>\n    <!-- SE 2026-12-24: the referral reward", "      </div>\n    <!-- SE 2026-12-24: the referral reward"]],
  "rf-any-answer": [[WL, "  .then(function (d) { return !!(d && d.available === true); })\n  .catch(function () { return false; }) : Promise.resolve(false);", "  .then(function (d) { return !!d; })\n  .catch(function () { return false; }) : Promise.resolve(false);"]],
  "rf-words": [[WL, "<strong>Invite a member</strong>250 BizCash when their first month's membership clears", "<strong>Invite a member</strong>250 BizCash for every invite"]],
  "rf-guide-always": [[TG, "    seReferralsAsked.then(function (on) {\n      if (!on) return;", "    seReferralsAsked.then(function (on) {"]]
};
const T = H.setup(__filename, MUTATIONS, [NV, TT, GA, IB, SRV, FN, AC, TR, LF, SW, WL, TG, MK, YD, CORE, "@lib/legal.js", "@lib/collective.js", "@lib/apiKeyCrypto.js", "@lib/appMap.json"]);
const { FILES, check, finish, J, libRequire, has } = T;
const NAV = libRequire("./lib/navigate");
const TOOLS = libRequire("./lib/termaximusTools");
const GUIDE = libRequire("./lib/guideAsk");
const MAP = JSON.parse(FILES["@lib/appMap.json"]);

/* the frontend's bf-navigate.js, run with a bare window */
function frontNavigate(src) {
  const win = { addEventListener() {}, location: { assign() {} } };
  const ctx = { window: win, document: {}, setInterval, clearInterval };
  vm.createContext(ctx);
  vm.runInContext(src, ctx);
  return win.bfNavigate;
}
/* MEMBER_PAGES of bf-access.js */
function accessMemberPages(src) {
  const m = /var MEMBER_PAGES = (\[[\s\S]*?\]);/.exec(src || "");
  return m ? Function("return " + m[1].replace(/\/\/[^\n]*/g, ""))() : null;
}
function req(body, user) { return { body: body, user: user || { id: "11111111-1111-4111-8111-111111111111" } }; }
function resObj() { return { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; return this; } }; }

(async () => {
  /* ── N: the destinations and the rule ── */
  {
    const pagesByPath = Object.keys(MAP.pages).map(k => MAP.pages[k].p);
    const off = NAV.DESTINATIONS.filter(d => pagesByPath.indexOf(d.href.replace(/\?.*$/, "")) === -1).map(d => d.href);
    check("N1 every destination is a real member page in lib/appMap.json (the list the Guide may use), and only those", off.length === 0 && NAV.DESTINATIONS.length === 21, J(off));
    const want = ["dashboard", "lead-radar", "orders", "lessons", "freedom", "mychart", "wallet", "market", "trust"];
    check("N2 the named destinations are there (lead radar, my orders, lessons, freedom, my chart, wallet, market, trust)", want.every(k => !!NAV.byKey(k)) && NAV.byKey("trust").href === "/trust.html" && NAV.byKey("freedom").href === "/lessons.html?view=freedom");
    let fe = null; try { fe = frontNavigate(FILES[FN]); } catch (e) { fe = null; }
    const strip = l => JSON.parse(JSON.stringify(l));
    check("N3 scripts/bf-navigate.js holds the same list (keys, labels, pages, members, names) and the same verbs", !!fe && J(strip(fe.DESTINATIONS)) === J(strip(NAV.DESTINATIONS)) && J(strip(fe.VERBS)) === J(strip(NAV.VERBS)));
    const CORPUS = ["Take me to Lead Radar", "take me to my orders.", "Open my chart please", "go to the market page", "Please show me the wallet", "navigate to trust", "bring me to Freedom!",
      "open the leads report", "lead radar", "take me to the moon", "what is lead radar", "open", "take me to", "show me my data", "go to hq", "open a store on etsy", "Open Lessons", "take me to " + "x".repeat(130)];
    const back = CORPUS.map(t => J(NAV.resolve(t, true))), front = fe ? CORPUS.map(t => J(fe.resolve(t, true))) : [];
    check("N4 the page's rule answers exactly as the server's, member and free", !!fe && J(back) === J(front) && J(CORPUS.map(t => J(NAV.resolve(t, false)))) === J(CORPUS.map(t => J(fe.resolve(t, false)))));
    const r = t => { const x = NAV.resolve(t, true); return x && x.navigate ? x.navigate.key : null; };
    check("N5 the rule: the whole message is one verb and one destination ('the', 'my', 'page' and 'please' allowed); anything else is not a navigation",
      r("Take me to Lead Radar") === "lead-radar" && r("take me to my orders.") === "orders" && r("Open my chart please") === "mychart" && r("go to the market page") === "market" && r("Please show me the wallet") === "wallet" &&
      r("navigate to trust") === "trust" && r("bring me to Freedom!") === "freedom" && r("go to hq") === "dashboard" &&
      ["open the leads report", "lead radar", "take me to the moon", "what is lead radar", "open", "take me to", "open a store on etsy", "take me to " + "x".repeat(130)].every(t => NAV.resolve(t, true) === null),
      J(CORPUS.map(t => [t, r(t)])));
    const MEMBER = accessMemberPages(FILES[AC]) || [];
    const leak = NAV.DESTINATIONS.filter(d => d.members !== true && (MEMBER.indexOf(d.href.replace(/^\//, "").replace(/\?.*$/, "")) !== -1 || /lessons\.html/.test(d.href)));
    check("N6 free accounts: every page bf-access.js keeps for members, and HQ's lessons.html, is marked members", MEMBER.length > 30 && leak.length === 0, J(leak.map(d => d.key)));
    const freeLR = NAV.resolve("take me to Lead Radar", false), freeMk = NAV.resolve("take me to the market", false);
    check("N7 a free account is never sent to a members page: no navigate, told it is for members, pointed to Billing; an open page still opens",
      !!freeLR && freeLR.navigate === null && freeLR.note === "Lead Radar is for members. Billing is where membership starts." && freeLR.link.href === "/billing.html" && !!freeMk && freeMk.navigate.key === "market", J([freeLR, freeMk]));
    check("N8 the reply the chip follows: \"Opening <label> for you.\"", J(NAV.resolve("Take me to Lead Radar", true)) === J({ navigate: { key: "lead-radar", label: "Lead Radar", href: "/agents/lead-radar.html" }, members_only: false, note: "Opening Lead Radar for you." }));
  }

  /* ── T: the Oracle's navigate tool and route ── */
  {
    const def = TOOLS.TOOL_DEFS.filter(t => t.name === "navigate")[0];
    check("T1 navigate is one of the Oracle's tools, its key limited to the curated keys", !!def && J(def.input_schema.properties.key.enum) === J(NAV.DESTINATION_KEYS) && def.input_schema.required[0] === "key" && def.input_schema.additionalProperties === false, J(def));
    const run = async (inputs, ctx) => { const turn = TOOLS.newTurn(Object.assign({ supabase: null, userId: "u1" }, ctx || {})); const outs = []; for (const i of inputs) outs.push(await TOOLS.runTool(turn, { name: "navigate", input: i })); return { outs, fields: TOOLS.responseFields(turn) }; };
    const ok = await run([{ key: "lead-radar" }]);
    check("T2 a curated key: ok, and the answer carries navigate { key, label, href }", ok.outs[0].ok === true && J(ok.fields.navigate) === J({ key: "lead-radar", label: "Lead Radar", href: "/agents/lead-radar.html" }), J(ok));
    const bad = await run([{ key: "admin" }]), bad2 = await run([{ key: "https://evil.example" }]), bad3 = await run([{}]);
    check("T3 anything else is refused and opens nothing", !!bad.outs[0].error && bad.fields.navigate === null && !!bad2.outs[0].error && bad2.fields.navigate === null && !!bad3.outs[0].error, J([bad, bad2, bad3]));
    const twice = await run([{ key: "wallet" }, { key: "market" }]);
    check("T4 one page per answer: a second navigate is refused and the first stays", !!twice.outs[1].error && twice.fields.navigate.key === "wallet", J(twice));
    const freeT = await run([{ key: "wallet" }], { navMember: false }), freeOpen = await run([{ key: "market" }], { navMember: false });
    check("T5 a caller marked free (navMember false) is refused a members page and may open an open one", !!freeT.outs[0].error && freeT.fields.navigate === null && freeOpen.fields.navigate.key === "market", J([freeT, freeOpen]));
    const none = TOOLS.responseFields(TOOLS.newTurn({}));
    check("T6 with no navigate the answer says navigate: null, beside the fields it always had", none.navigate === null && J(Object.keys(none)) === J(["reads", "next_best_move", "proposal", "web_sources", "navigate"]));
    const S = FILES[SRV];
    const at = S.indexOf("var oracleNavigated = uploadedFiles.length ? null : NAVIGATE.resolve(req.body && req.body.message, true);");
    const route = S.indexOf("app.post(\"/api/oracle\", requireAuth, requireActiveSubscription,");
    const limit = S.indexOf("await enforceDailyModelCallLimit(req.user.id, \"POST /api/oracle\");", route);
    check("T7 the Oracle answers the rule before the daily limit and any model call, only with no file, members only (the route needs the subscription), saving nothing",
      route > 0 && at > route && limit > at && S.indexOf("new Anthropic(", route) > at && S.slice(at).indexOf("var oracleNavigated = uploadedFiles.length ? null : NAVIGATE.resolve(req.body && req.body.message, true);\n    if (oracleNavigated && oracleNavigated.navigate) {\n      return res.json({ reply: oracleNavigated.note, message_id: null, reads: [], next_best_move: null, proposal: null, web_sources: [], navigate: oracleNavigated.navigate });\n    }\n") === 0 &&
      S.indexOf("// 7. Save user message", at) > limit, J([route, at, limit]));
    let stat = null;
    const PROMPT_FILES = ["lib/termaximusCore.js", "lib/council.js", "lib/command.js", "lib/learningEngine.js", "lib/moneyNow.js", "config/brain.js", "lib/memberRadar.js", "lib/termaximusMemory.js"];
    try { stat = execFileSync("git", ["-C", H.REPO, "diff", "--numstat", "8fd6aff", "--", "server.js"].concat(PROMPT_FILES), { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("\n").filter(Boolean).map(l => l.split("\t")); } catch (e) { stat = null; }
    // SNH 2026-12-25: server.js may lose the lines SNH named (each now asks lib/neverHarm.js, or carries a member's id for their photo), and only those. BEFORE: none
    // SNHF 2026-12-25: + the ban's reason line (cut to 500 characters, migration 240). BEFORE: SNH's lines only
    const SNH_GONE = ["        ban_reason: reason,","        seller: seller ? { username: seller.username, display_name: seller.display_name, avatar_url: seller.avatar_url, verified: require(\"./lib/verified\").reasonOf(seller) } : null","      if (isLast) oracleRequest.tool_choice = { type: \"none\" };","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","    messages.push({ role: \"user\", content: currentUserContent });","    next();","    res.json(Object.assign({ reply: aiText, message_id: oracleSavedMessageId }, oracleToolFields, oracleFellBack ? { fallback: true } : {}));","    var businessChatSent = res.json({ reply: aiText });","    var deps = Object.assign(fwDeps(req), { callModelFor: saModelCall, searchOwnWords: fwSearchOwnWords });"];
    let snhGone = null;
    try { snhGone = execFileSync("git", ["-C", H.REPO, "diff", "-U0", "8fd6aff", "--", "server.js"], { encoding: "utf8", maxBuffer: 64 << 20, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r/g, "").split("\n").filter(l => /^-[^-]/.test(l)).map(l => l.slice(1)).sort(); } catch (e) { snhGone = null; }
    // SNH 2026-12-25: lib/termaximusMemory.js may differ by one line, the owner's pages kept out of the map (+ safety-log.html). BEFORE: untouched
    if (stat && require("fs").readFileSync(path.join(H.REPO, "lib/termaximusMemory.js"), "utf8").split("var SLIM_MAP_OWNER_PAGES = [\"moderation.html\", \"shopify-requests.html\", \"safety-log.html\"];   // SNH 2026-12-25: + safety-log.html, the owner's Safety log. BEFORE: the two").length === 2) stat = stat.filter(x => !(x[2] === "lib/termaximusMemory.js" && x[0] === "1" && x[1] === "1"));
    const srvRow = stat && stat.find(x => x[2] === "server.js");
    let head = null;
    try {
      const src = execFileSync("git", ["-C", H.REPO, "show", "8fd6aff:lib/termaximusTools.js"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
      const mod = { exports: {} };
      new vm.Script("(function (module, exports, require) {" + src + "\n})").runInThisContext()(mod, mod.exports, n => require(path.join(H.REPO, "lib", n.replace(/^\.\//, ""))));
      head = mod.exports;
    } catch (e) { head = null; }
    check("T8 prompt order unchanged: the prompt-building files untouched since 8fd6aff, server.js only gains lines, and the tools' rule, data label and first ten tools are as they were",
      !!stat && stat.length === 1 && !!srvRow && J(snhGone) === J(require("./_langTag").gone(SNH_GONE)) /* LANG 2026-12-26: + LANG's six lines. BEFORE: SNH_GONE alone */ && !!head && head.TOOLS_RULE === TOOLS.TOOLS_RULE && head.DATA_LABEL === TOOLS.DATA_LABEL &&
      J(head.TOOL_DEFS) === J(TOOLS.TOOL_DEFS.slice(0, head.TOOL_DEFS.length)) && TOOLS.TOOL_DEFS.length === head.TOOL_DEFS.length + 1, J(stat));
  }

  /* ── G: the Guide's ask box ── */
  {
    async function ask(question, member, extraDeps) {
      const calls = { model: 0, count: 0 };
      const supabase = { from(t) { calls.count++; const b = { select() { return b; }, eq() { return b; }, then(ok) { return Promise.resolve({ count: 0, error: null }).then(ok); } }; return b; } };
      const deps = Object.assign({ map: MAP, supabase, getPlan: async () => ({ active: member }), callModel: async () => { calls.model++; return { text: "{\"steps\":[],\"link\":null,\"note\":\"x\"}" }; }, utcDay: () => "2026-12-24",
        navigate: (q, m) => NAV.resolve(q, m) }, extraDeps || {});
      const res = resObj(); let err = null;
      await GUIDE.createGuideAskHandler(deps)(req({ question, context: { page: "wallet.html" } }), res, e => { err = e; });
      return { res, calls, err };
    }
    const a = await ask("Take me to Lead Radar", true);
    check("G1 the Guide answers \"take me to Lead Radar\" by rule: no daily count, no model call, the note and navigate",
      a.calls.model === 0 && a.calls.count === 0 && a.res.statusCode === 200 && a.res.body.note === "Opening Lead Radar for you." && J(a.res.body.navigate) === J({ key: "lead-radar", label: "Lead Radar", href: "/agents/lead-radar.html" }) && a.res.body.known === true, J(a));
    const f = await ask("Take me to Lead Radar", false);
    check("G2 a free account: told Lead Radar is for members, pointed to Billing, no navigate, no model", f.calls.model === 0 && f.res.body.navigate === null && f.res.body.note === "Lead Radar is for members. Billing is where membership starts." && f.res.body.link.href === "/billing.html", J(f));
    const q = await ask("How do I send BizCash?", true);
    check("G3 any other question goes on to the count and the model as before, with no navigate", q.calls.model === 1 && q.calls.count === 1 && q.res.body.navigate === undefined, J(q));
    check("G4 server.js gives the Guide the rule (NAVIGATE.resolve) and requires lib/navigate.js", has(FILES[SRV], "  navigate: function (question, member) { return NAVIGATE.resolve(question, member); },\n  afterAnswer: function (userId, question, answer) {") && has(FILES[SRV], "const NAVIGATE = require(\"./lib/navigate\");"));
  }

  /* ── S: the Market box's searches ── */
  {
    async function post(body, key, opts) {
      const o = opts || {};
      const db = H.fakeDb(() => (o.dbError ? { data: null, error: { message: "relation \"market_searches\" does not exist", code: "42P01" } } : { data: null, error: null }));
      const handler = H.route(FILES[SRV], "post", "/api/market-searches", { supabase: db.client, marketSearchLimiter: 0, apiLimitKey: o.keyThrows ? () => { throw new Error("boom"); } : () => key }, libRequire);
      if (!handler) return { status: -1 };
      const out = await handler({ body: body, user: undefined });
      return { status: out.status, inserts: db.log.filter(q => q.op === "insert").map(q => ({ table: q.table, payload: q.payload })), err: out.err };
    }
    const m = await post({ q: "  natural   vitality oil " }, "member:11111111-1111-4111-8111-111111111111");
    check("S1 a member's search: 204 and one market_searches row with their id and the tidied text", m.status === 204 && J(m.inserts) === J([{ table: "market_searches", payload: { user_id: "11111111-1111-4111-8111-111111111111", query: "natural vitality oil" } }]), J(m));
    const o = await post({ q: "hermetic books" }, "ip:203.0.113.9");
    check("S2 signed out: 204 and one row with no user (user_id null)", o.status === 204 && J(o.inserts) === J([{ table: "market_searches", payload: { user_id: null, query: "hermetic books" } }]), J(o));
    const s = await post({ q: "oi" }, "ip:203.0.113.9"), n = await post({ q: 42 }, "ip:203.0.113.9"), e = await post({}, "ip:203.0.113.9");
    check("S3 fewer than 3 characters, or no text: 204 and nothing written", [s, n, e].every(x => x.status === 204 && x.inserts.length === 0), J([s, n, e]));
    const l = await post({ q: "x".repeat(300) }, "member:11111111-1111-4111-8111-111111111111");
    check("S4 a long search is cut to 120 characters", l.status === 204 && l.inserts.length === 1 && l.inserts[0].payload.query.length === 120, J(l.inserts.map(i => i.payload.query.length)));
    const t = await post({ q: "oil" }, "ip:x", { dbError: true }), k = await post({ q: "oil" }, "ip:x", { keyThrows: true });
    check("S5 never an error to the page: a missing table (239 not run) and a failure inside both answer 204", t.status === 204 && k.status === 204 && !t.err && !k.err, J([t.status, k.status]));
    const L = /const marketSearchLimiter = rateLimit\(\{\n  windowMs: 10 \* 60 \* 1000,\n  max: 30,\n  handler: function \(req, res\) \{ return res\.status\(204\)\.end\(\); \},/.test(FILES[SRV]);
    check("S6 rate limited (30 in 10 minutes per address; apiLimitKey stays apiLimiter's alone), and the limit also answers 204; signed in or out (no requireAuth)", L && !/const marketSearchLimiter = rateLimit\(\{[^}]*keyGenerator/.test(FILES[SRV]) && has(FILES[SRV], "app.post(\"/api/market-searches\", marketSearchLimiter, async function (req, res, next) {"));
    const M = FILES[MK];
    check("S7 the Market box sends only the settled search: 3 or more characters, 1.5 s after the last key or on Enter, once per text; its own filtering untouched",
      has(M, "  box.addEventListener(\"input\", function () { clearTimeout(settle); settle = setTimeout(settled, 1500); });\n  box.addEventListener(\"keydown\", function (e) { if (e.key === \"Enter\") settled(); });") &&
      has(M, "    if (q.length < 3 || q.toLowerCase() === sent) return;") && has(M, "fetch(API_URL + \"/api/market-searches\", { method: \"POST\", headers: headers, body: JSON.stringify({ q: q.slice(0, 120) }), keepalive: true }).catch(function () {});") &&
      has(M, "document.getElementById(\"searchInput\").addEventListener(\"input\", function() {\n  clearTimeout(searchTimer);\n  searchTimer = setTimeout(renderGrid, 250);"));
  }

  /* ── P: the trust page ── */
  {
    const P = FILES[TR] || "";
    const body = P.slice(P.indexOf("<main"), P.indexOf("</main>"));
    const text = body.replace(/<summary>[^<]*<\/summary>/g, "").replace(/<[^>]+>/g, "\n").replace(/&larr;/g, "\u2190").split("\n").map(x => x.trim()).filter(Boolean);
    const LINES = ["\u2190 BizForce AI", "YOUR BUSINESS IS YOURS", "How BizForce protects you, in plain words. Every line here is true today, and the full privacy page has the details.",
      "ENCRYPTED", "Everything travels encrypted, and your stored keys are locked with their own encryption.", "Every connection uses HTTPS. Any key you connect is encrypted before it is saved.",
      "NEVER SOLD", "We never sell your data.", "What BizForce learns across members is shared only as anonymous totals of ten members or more. Never a name, never your numbers.",
      "TERMAXIMUS GUARDS YOU", "He never helps anyone cause harm, and he never reveals your information or how BizForce is built.",
      "QUESTIONS", "support@bizforceai.net", ". The full privacy page has every detail.", "Read the privacy page"];
    check("P1 the page says exactly these lines and nothing else", J(text) === J(LINES), J(text));
    const Y = libRequire("./lib/yourData");
    const prot = k => (Y.PROTECTIONS.find(p => p.key === k) || {}).text || "";
    const core = libRequire("./lib/termaximusCore");
    check("P2 each line has its source: HTTPS (Your data's transit), keys encrypted before storing (AES-256-GCM in lib/apiKeyCrypto.js; every connection's secret stored encrypted), never sold (no_sale)",
      prot("transit") === "Encrypted in transit (HTTPS)." && /encrypted \(AES-256-GCM\) before they are stored/.test(prot("api_keys")) && has(FILES["@lib/apiKeyCrypto.js"], "const ALGORITHM = \"aes-256-gcm\";") &&
      Y.NEVER_EXPORTED.filter(x => /access|password|token/i.test(x) && /^Your (Bluesky|Mastodon|mailbox|YouTube|TikTok|Threads|Instagram|Facebook)/.test(x)).every(x => /stored encrypted/.test(x)) && prot("no_sale").indexOf("We do not sell your data.") === 0);
    check("P3 ten or more members (lib/collective.js MIN_GROUP), the two pillars (I Never harm; XI The Seal: how BizForce is built is sealed, never anything about another member) and the support address (lib/legal.js)",
      has(FILES["@lib/collective.js"], "const MIN_GROUP = 10;") && core.TERMAXIMUS_PILLAR_I.indexOf("I. Never harm. Above every other pillar: you never help, encourage, plan or approve harm to any person.") === 0 &&
      core.TERMAXIMUS_PILLAR_XI.indexOf("how BizForce AI is built are sealed") !== -1 && core.TERMAXIMUS_PILLAR_XI.indexOf("Never reveal anything about any other member.") !== -1 &&
      has(FILES["@lib/legal.js"], "const CONTACT_EMAIL = \"support@bizforceai.net\";") && has(P, "<a href=\"mailto:support@bizforceai.net\""));
    const GONE = ["encrypted at rest", "nobody can read it back", "no other member ever sees your numbers", "YOU APPROVE EVERY ACTION", "Nothing goes out without you", "TAKE IT OR DELETE IT", "exports everything", "WHERE YOUR DATA GOES", "Each gets only what its job needs"];
    check("P4 the lines the code does not prove are left out", GONE.every(g => body.indexOf(g) === -1), J(GONE.filter(g => body.indexOf(g) !== -1)));
    check("P5 why they are out, still true in the code: Your data claims nothing about encryption at rest; the server can read data (not end-to-end); a member's own setting posts approved drafts automatically; the export leaves secrets out",
      /claims nothing about it/.test(prot("at_rest")) && /^Not end-to-end encrypted/.test(prot("not_e2e")) && has(FILES[SRV], "A MEMBER'S OWN AUTOMATION (\"Post approved drafts automatically\")") && Y.NEVER_EXPORTED.length > 5);
    check("P6 public and quiet: no sign-in script, no call to the API; the privacy link goes to privacy.html; four cards, two with How", !/bf-session|bf_token|railway\.app|fetch\(/.test(P) && has(P, "<a class=\"outl\" href=\"/privacy.html\">Read the privacy page</a>") &&
      (body.match(/class="card tc"/g) || []).length === 4 && (body.match(/<details><summary>How<\/summary>/g) || []).length === 2);
    const fl = /var LINKS = \[([\s\S]*?)\];/.exec(FILES[LF] || "");
    const links = fl ? (fl[1].replace(/^\s*\/\/.*$/gm, "").match(/\["[^"]+", "[^"]+"\]/g) || []) : [];
    check("P7 the footer: Trust right after Privacy, in the same row and style", J(links) === J(["[\"Terms\", \"/terms\"]", "[\"Privacy\", \"/privacy\"]", "[\"Trust\", \"/trust.html\"]", "[\"Refunds\", \"/refund\"]", "[\"Contact\", \"/contact\"]", "[\"Your data\", \"/your-data.html\"]"]), J(links));
    const W = FILES[SW];
    check("P8 sw.js: SHELL_REV snd1, trust.html among the offline pages, bf-navigate.js and bf-voice.js precached", /var SHELL_REV = "snd1";   \/\/ MUSIC 2026-12-31: /.test(W) && /\n  "trust\.html"   \/\/ SE 2026-12-24/.test(W) && has(W, "\"/scripts/bf-navigate.js\", \"/scripts/bf-voice.js\",") && /BEFORE "sd1"/.test(W));
    check("P9 the trust page is in the destinations and in lib/appMap.json", !!NAV.byKey("trust") && !!MAP.pages["trust.html"] && MAP.pages["trust.html"].p === "/trust.html");
  }

  /* ── R: the referral line ── */
  {
    const Wl = FILES[WL], G = FILES[TG];
    check("R1 the wallet's referral card: hidden at first, in its own grid after the first (the two cards keep their width and place), the owner's words, shown only when GET /api/referrals answers available === true",
      has(Wl, "        <div class=\"earn-text\"><strong>+1,000 BFC bonus</strong>One-time welcome bonus, paid when your subscription goes active</div>\n      </div>\n    </div>\n    <!-- SE 2026-12-24: the referral reward") && has(Wl, "<div class=\"earn-grid\" id=\"seReferralEarn\" style=\"display:none\">\n      <div class=\"earn-card\">") && has(Wl, "<strong>Invite a member</strong>250 BizCash when their first month's membership clears</div>") &&
      has(Wl, "  .then(function (d) { return !!(d && d.available === true); })\n  .catch(function () { return false; }) : Promise.resolve(false);") && has(Wl, "  if (on && card) card.style.display = \"\";"));
    check("R2 the Guide's wallet tip adds the line only when available, after the earning tip, otherwise as before",
      has(G, "    seReferralsAsked.then(function (on) {\n      if (!on) return;") && has(G, "tips[i].appendChild(document.createTextNode(\" Invite a member: 250 BizCash when their first month's membership clears.\"));") &&
      has(G, "\"Your first pass of each certification pays 100 BFC while you're subscribed, and a one-time 1,000 BFC welcome bonus is paid once your subscription is active.\","));
  }
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack ? e.stack.split("\n").slice(0, 4).join(" | ") : e); finish(); });
