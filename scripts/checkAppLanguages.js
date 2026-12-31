"use strict";
/* LANG 2026-12-26: THE APP'S LANGUAGE (migration 243, ENABLE_APP_LANGUAGES). BEFORE: no such check.
   No network, no database, no email, no model: every one of them is a stand-in that writes down what it was asked.

   M  migration 243 by its text
   B  GET and PUT /api/user/preferences: the three cases, the refusals, both answers, and the switch off (the column is never named)
   L  resolvePreferredLanguage: the agents follow the app's language unless they have their own; no way of not knowing throws
   A  a whole model route (GET /api/oracle/invocation) with the model stubbed: the prompt carries the right language
   E  the password reset email in the member's language, and in English otherwise
   F  scripts/i18n.js in jsdom: off, English, the three languages, member words left alone, dates, the account's answer wins
   Q  the first-open question: once, its two answers, outside, Escape and Back */
const fs = require("fs"), path = require("path"), vm = require("vm"), s = require("./_shared"), { JSDOM, VirtualConsole } = require("jsdom");
const REPO = path.resolve(__dirname, ".."), FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(REPO, "../BizForce-fronyend"), J = JSON.stringify;
const A = require("../lib/appLanguages.js"), SRC = fs.readFileSync(path.join(REPO, "server.js"), "utf8").replace(/\r\n/g, "\n"), I18N = fs.readFileSync(path.join(FE, "scripts/i18n.js"), "utf8");
let ran = 0, failed = 0;
function check(name, ok, detail) { ran++; if (!ok) failed++; console.log("    " + (ok ? "pass  " : "FAIL  ") + name + (ok ? "" : "  [" + String(detail === undefined ? "" : detail).slice(0, 700) + "]")); }
const sleep = ms => new Promise(r => setTimeout(r, ms)), quiet = { log() {}, error() {}, warn() {} };
const on = v => { if (v) process.env.ENABLE_APP_LANGUAGES = v; else delete process.env.ENABLE_APP_LANGUAGES; };
function fnAt(sig) { const at = SRC.indexOf(sig); if (at < 0) throw new Error("not in server.js: " + sig); return SRC.slice(at + sig.indexOf("async function"), s.braceMatch(SRC, at + sig.length - 1)); }
const named = name => { const at = SRC.indexOf("function " + name + "("); const from = SRC.slice(at - 6, at) === "async " ? at - 6 : at; return SRC.slice(from, s.braceMatch(SRC, SRC.indexOf("{", at))); };
const listOf = name => { const m = new RegExp("(?:var|const) " + name + " = (\\[[^\\]]*\\]);").exec(SRC); return m ? JSON.parse(m[1]) : null; };
const NAMES = vm.runInNewContext("(" + /(?:var|const) LANGUAGE_NAMES = (\{[^}]*\});/.exec(SRC)[1] + ")");
const need = m => require(m.indexOf("./") === 0 ? path.join(REPO, m) : m);

/* a database of one settings row */
function db(row, how) {
  const st = { row: row ? Object.assign({}, row) : null, selects: [], upserts: [] };
  st.client = { from(t) { const q = { t, select(c) { if (t === "user_preferences") st.selects.push(String(c)); return q; }, eq() { return q; }, order() { return q; }, limit() { return q; }, update() { return q; }, upsert(u) { st.upserts.push(Object.assign({}, u)); return Promise.resolve({ error: null }); },
    maybeSingle: async () => { if (how === "throws") throw new Error("the connection dropped"); if (how === "error") return { data: null, error: { message: "column does not exist" } };
      if (t === "users") return { data: { id: "u1", email: "member@bizforce.example", full_name: "Member" }, error: null };
      if (t === "oracle_sync") return { data: { birth_name: "Ada", birth_date: "1990-01-02" }, error: null };
      if (t !== "user_preferences" || !st.row) return { data: null, error: null };
      const c = st.selects[st.selects.length - 1], o = {}; c.split(",").map(x => x.trim()).forEach(x => { o[x] = st.row[x] === undefined ? null : st.row[x]; }); return { data: o, error: null }; },
    then(ok, no) { return Promise.resolve({ data: [], error: null }).then(ok, no); } }; q.single = q.maybeSingle; return q; } };
  return st;
}
async function route(sig, ctx, req) {
  const res = { statusCode: 200, body: undefined, status(c) { this.statusCode = c; return this; }, json(b) { this.body = JSON.parse(J(b)); return this; }, set() { return this; } }; let err = null;
  await vm.runInContext("(" + fnAt(sig) + ")", vm.createContext(ctx))(Object.assign({ user: { id: "u1" }, body: {}, query: {}, headers: {} }, req), res, e => { err = e || new Error("next"); });
  return { status: res.statusCode, body: res.body, err };
}
async function prefs(method, row, body) {
  const st = db(row), ctx = { supabase: st.client, console: quiet, nowIso: () => "2026-12-26T12:00:00.000Z", LANGUAGE_NAMES: NAMES, dashboardTopCache: new Map(), require: need };
  ["MIST_POSITIONS", "AGENT_CARD_ORDERS", "HQ_CARD_VIEWS", "HQ_ORBIT_CHOICES", "AGENTS_CARD_VIEWS"].forEach(n => { ctx[n] = listOf(n) || ["importance"]; });
  return Object.assign(await route("app." + method + "(\"/api/user/preferences\", requireAuth, async function (req, res, next) {", ctx, { body: body || {} }), { st });
}

(async () => {
  console.log("\n== M. migration 243 ==");
  const all = fs.readdirSync(path.join(REPO, "supabase/migrations")).filter(f => /^243_/.test(f)), mig = fs.readFileSync(path.join(REPO, "supabase/migrations", all[0]), "utf8").replace(/\r\n/g, "\n"), code = mig.replace(/--[^\n]*/g, "");
  check("M1 one 243: the column added only if it is missing, text and nullable", all.length === 1 && /ALTER TABLE (public\.)?user_preferences\s+ADD COLUMN IF NOT EXISTS app_language text( NULL)?;/.test(code), all.join());
  check("M2 the CHECK user_preferences_app_language_chk: null or en, es, ar, zh, dropped first if it is there", /DROP CONSTRAINT IF EXISTS user_preferences_app_language_chk;/.test(code) && /ADD CONSTRAINT user_preferences_app_language_chk\s+CHECK \(app_language IS NULL OR app_language IN \('en', ?'es', ?'ar', ?'zh'\)\);/i.test(code));
  check("M3 row level security stays on, every grant revoked from anon and authenticated, no policy", /ENABLE ROW LEVEL SECURITY/i.test(code) && /REVOKE ALL[^;]*FROM[^;]*anon[^;]*authenticated/i.test(code) && !/CREATE POLICY/i.test(code));
  check("M4 paste-safe: no <= or >=, no DO block, no BEGIN or COMMIT, nothing deleted", !/<=|>=|\bDO\s+\$|\bBEGIN\b|\bCOMMIT\b|\bDELETE\b|DROP (TABLE|COLUMN)/i.test(code) && !/<=|>=/.test(mig));
  check("M5 it ends with a read-only (check_name, ok) list", /SELECT [\s\S]*check_name[\s\S]*UNION ALL[\s\S]*;\s*$/i.test(code) && !/\b(INSERT|UPDATE|ALTER)\b/i.test(code.slice(code.search(/\bSELECT\b/i))));

  console.log("\n== B. the preferences routes ==");
  on("true");
  let r = await prefs("get", null);
  check("B1 GET with no settings row: app_language null, app_languages_enabled true", !r.err && r.body.app_language === null && r.body.app_languages_enabled === true, J([r.body, String(r.err)]));
  r = await prefs("get", { app_language: "ar" });
  check("B2 GET reads the column and answers the stored choice", !r.err && r.body.app_language === "ar" && r.body.app_languages_enabled === true && /\bapp_language\b/.test(r.st.selects[0]), J([r.body, r.st.selects]));
  r = await prefs("get", { app_language: "fr" }); check("B3 GET answers null for a stored value that is not one of the four", !r.err && r.body.app_language === null);
  r = await prefs("put", { app_language: "es" }, { notifications_enabled: true });
  check("B4 PUT without the key leaves it alone", !r.err && r.status === 200 && r.st.upserts.length === 1 && !("app_language" in r.st.upserts[0]), J([r.status, r.st.upserts, String(r.err)]));
  r = await prefs("put", { app_language: "es" }, { app_language: null }); check("B5 PUT null unsets it", !r.err && r.status === 200 && r.st.upserts[0].app_language === null, J(r.st.upserts));
  const kept = []; for (const l of ["en", "es", "ar", "zh"]) { r = await prefs("put", null, { app_language: l }); if (r.status === 200 && r.st.upserts[0].app_language === l) kept.push(l); }
  check("B6 PUT each of en, es, ar and zh stores it", kept.length === 4, kept.join());
  const let1 = []; for (const v of ["constructor", "__proto__", "toString", "hasOwnProperty", "en-US", "", "ES", " es", "fr", 5, true, [], ["es"], {}]) { r = await prefs("put", null, { app_language: v }); if (r.status !== 400 || r.st.upserts.length) let1.push(J(v) + " " + r.status); }
  check("B7 PUT anything else is a 400 and writes nothing: constructor, __proto__, toString, hasOwnProperty, en-US, empty, ES, a space, fr, a number, true, lists, an object", let1.length === 0, let1.join(" | "));
  for (const v of ["", "false", "TRUE", "1"]) { on(v); const g = await prefs("get", { app_language: "es" }), n = await prefs("get", null), p = await prefs("put", null, { app_language: "es", notifications_enabled: true });
    check("B8 the switch " + (v ? J(v) : "absent") + " is off: the column is never named, GET answers null and false, PUT ignores the key", !g.err && !/app_language/.test(g.st.selects.join() + n.st.selects.join() + J(p.st.upserts)) && g.body.app_language === null && g.body.app_languages_enabled === false && n.body.app_languages_enabled === false && p.status === 200, J([g.st.selects, p.st.upserts, p.status])); }
  const offNew = await prefs("get", null); check("B9 off, everything else in the answer is as it is on", (on("true"), J(Object.keys((await prefs("get", null)).body)) === J(Object.keys(offNew.body))));

  console.log("\n== L. what the agents write in ==");
  const lang = async (row, how, user) => { const st = db(row, how), f = vm.runInContext("(" + named("resolvePreferredLanguage") + ")", vm.createContext({ supabase: st.client, require: need, console: quiet })); return { v: await f(user === undefined ? "u1" : user), st }; };
  const table = [["es", null, "es"], ["ar", null, "ar"], ["zh", null, "zh"], ["en", null, null], [null, null, null], ["fr", null, null], ["constructor", null, null], ["es", "fr", "fr"], ["ar", "en", "en"], ["en", "ja", "ja"], [null, "pt", "pt"]], off1 = [];
  for (const [app, own, want] of table) { const x = await lang({ app_language: app, preferred_language: own }); if (x.v !== want) off1.push(J([app, own, x.v])); }
  check("L1 no language of their own: es, ar and zh follow the app; English, nothing and anything unknown stay as before (mirroring); their own language always wins", off1.length === 0, off1.join());
  const nots = [await lang(null), await lang({ app_language: null }), await lang({ app_language: "es" }, "error"), await lang({ app_language: "es" }, "throws"), await lang({ app_language: "es" }, null, "")];
  check("L2 no row, nothing set, a failed read, a read that throws and no member all give null", nots.every(x => x.v === null), J(nots.map(x => x.v)));
  check("L3 the three tags are LANGUAGE_NAMES's own: Spanish, Arabic, Chinese (Simplified)", NAMES.es === "Spanish" && NAMES.ar === "Arabic" && /^Chinese \(Simplified\)$/.test(NAMES.zh) && Object.keys(A.AGENT_TAGS).every(k => has(NAMES, A.AGENT_TAGS[k])));
  on(""); const o1 = await lang({ app_language: "es", preferred_language: null }), o2 = await lang({ app_language: "es", preferred_language: "fr" });
  check("L4 the switch off: preferred_language alone is read, and answered as before", o1.v === null && o2.v === "fr" && o1.st.selects.join() === "preferred_language", J([o1.v, o2.v, o1.st.selects])); on("true");

  console.log("\n== A. a model route with the model stubbed ==");
  const greet = async row => { const st = db(row), prompts = [], ctx = { supabase: st.client, require: need, console: quiet, LANGUAGE_NAMES: NAMES, calculatePersonalDay: () => 4, callAnthropicText: async p => { prompts.push(p); return { text: "stub" }; },
    TERMAXIMUS_MEMORY: { whoBlock: async () => "" }, TERMAXIMUS_CORE: { TERMAXIMUS_IDENTITY_CORE: "I", TERMAXIMUS_CONFIDENTIALITY: "C" }, getUserPlan: async () => ({ active: true, plan: "pro" }) };
    vm.createContext(ctx); vm.runInContext(named("buildLanguageInstruction") + "\n" + named("resolvePreferredLanguage"), ctx);
    const at = SRC.indexOf("app.get(\"/api/oracle/invocation\""), sig = SRC.slice(at, SRC.indexOf("{", at) + 1), x = await route(sig, ctx, {}); return { p: prompts[0] || "", n: prompts.length, err: x.err, body: x.body }; };
  const g1 = await greet({ app_language: "es", preferred_language: null }), g2 = await greet({ app_language: "es", preferred_language: "fr" }), g3 = await greet({ app_language: "en", preferred_language: null }), g4 = await greet({ app_language: "zh", preferred_language: null });
  check("A1 app Spanish, nothing set for the agents: the one model call is told to write in Spanish", g1.n === 1 && g1.p.indexOf("Write everything you say in Spanish.") !== -1, J([g1.n, String(g1.err), g1.body, g1.p.slice(-200)]));
  check("A2 both set: their own language (French), and no Spanish", g2.n === 1 && g2.p.indexOf("Write everything you say in French.") !== -1 && !/Spanish/.test(g2.p));
  check("A3 app Chinese: Chinese (Simplified); app English: no language line, as before", /Write everything you say in Chinese \(Simplified\)\./.test(g4.p) && g3.n === 1 && !/THIS GOVERNS THE ENTIRE RESPONSE/.test(g3.p));

  console.log("\n== E. the password reset email ==");
  const words = {}; ["es", "ar", "zh"].forEach(l => { words[l] = {}; A.RESET_SENTENCES.forEach((x, i) => { words[l][x] = "<" + l + i + " & co>"; }); });
  const reset = async (row, dict) => { const st = db(row), mails = [], lib = Object.assign({}, A, { resetMail: (l, m) => A.resetMail(l, m, dict || words) }), id = x => x;
    const at = SRC.indexOf("app.post(\"/api/auth/password-reset\", authLimiter"), sig = SRC.slice(at, SRC.indexOf("{", at) + 1);
    const ctx = { supabase: st.client, console: quiet, crypto: require("crypto"), Buffer, FRONTEND_URL: "https://bizforce.example", nowIso: () => "2026-12-26T12:00:00.000Z", encodeURIComponent, findOrCreateUserContact: async () => "c1", sendEmail: async m => { mails.push(m); return { sent: true }; },
      require: m => (m === "./lib/appLanguages" ? lib : need(m)), normalizeEmail: id, safeText: id, isValidEmail: () => true };
    const x = await route(sig, ctx, { body: { email: "member@bizforce.example" } }); const m = mails[0]; if (m) ["html", "text"].forEach(k => { m[k] = m[k].replace(/token=[0-9a-f]+/g, "token=T"); }); return { m, n: mails.length, st, err: x.err, body: x.body }; };
  const en = await reset({ app_language: "en" }), es = await reset({ app_language: "es" }), ar = await reset({ app_language: "ar" }), none = await reset(null);
  check("E1 English or nothing chosen: the English email", en.n === 1 && en.m.subject === "Reset your BizForce AI password" && J(en.m) === J(none.m) && /Choose a new password/.test(en.m.html), J([String(en.err), en.body, en.m]));
  check("E2 Spanish: subject, html and text all translated, no English sentence left, the link kept", es.n === 1 && es.m.subject === "<es0 & co>" && !A.RESET_SENTENCES.some(x => es.m.html.includes(x) || es.m.text.includes(x)) && /reset-password\?token=T/.test(es.m.html) && /reset-password\?token=T/.test(es.m.text), J(es.m));
  check("E3 a translation is escaped in the html, and as it is in the text", es.m && es.m.html.includes("&lt;es1 &amp; co&gt;") && !es.m.html.includes("<es1") && es.m.text.includes("<es2 & co>"));
  check("E4 Arabic: the email is right to left", ar.m && /^<div lang="ar" dir="rtl" /.test(ar.m.html));
  const part = JSON.parse(J(words)); delete part.es[A.RESET_SENTENCES[3]]; const half = await reset({ app_language: "es" }, part); check("E5 one sentence with no translation: the whole email in English, never half", J(half.m) === J(en.m));
  on(""); const eo = await reset({ app_language: "es" }); check("E6 the switch off: English, and the settings are not read", J(eo.m) === J(en.m) && eo.st.selects.length === 0, J(eo.st.selects)); on("");

  /* ── the page ── */
  const DICT = { es: { unit: "unidad", box: "caja", "not recorded": "no registrado", Save: "Guardar", "Your name": "Tu nombre", "Hello {0}, you have {1} orders": "{1} pedidos te esperan, {0}", Close: "Cerrar" }, ar: { Save: "حفظ", "Your name": "اسمك", Close: "إغلاق" }, zh: { Save: "保存", "Your name": "您的姓名", Close: "关闭" } };
  const BODY = '<button id="b">\n  Save\n</button><input id="i" placeholder="Your name" value="Save"><textarea id="ta">Save</textarea><p id="p">Hello Ada Save, you have 3 orders</p><p id="miss">No such words here</p>' +
    '<div class="bfp-text" id="m1">Save</div><span translate="no" id="m2">Save</span><span data-i18n-skip id="m3"><b>Save</b></span><div class="tmx-msg" id="m4">Save</div><h3 class="bfm-item-title" id="m5">Save</h3><button id="c" aria-label="Close" title="Close">x</button>';
  const doms = [];
  function open(o) {
    const calls = [], errs = [], vc = new VirtualConsole(); vc.on("jsdomError", e => errs.push(String(e.message)));
    const dom = new JSDOM('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><script data-page="' + (o.page || "home") + '">' + I18N.replace(/<\/script>/g, "<\\/script>") + "</script></head><body>" + (o.body || BODY) + "</body></html>", { url: "https://bizforce.example/home.html", runScripts: "dangerously", pretendToBeVisual: true, virtualConsole: vc, beforeParse(w) {
      Object.keys(o.local || {}).forEach(k => w.localStorage.setItem(k, o.local[k])); Object.keys(o.session || {}).forEach(k => w.sessionStorage.setItem(k, o.session[k]));
      Object.defineProperty(w.navigator, "language", { value: o.device || "en-US", configurable: true }); if (o.offline) Object.defineProperty(w.navigator, "onLine", { value: false, configurable: true }); w.__dts = w.Date.prototype.toLocaleDateString;
      w.fetch = (u, q) => { u = String(u); calls.push({ u, m: (q && q.method) || "GET", b: q && q.body ? JSON.parse(q.body) : null }); const ok = b => Promise.resolve({ ok: true, status: 200, json: async () => b });
        const d = /^\/i18n\/(es|ar|zh)\/([\w-]+)\.json$/.exec(u); if (d && o.drops && d[2] === "shared" && o.drops-- > 0) return Promise.reject(new Error("dropped")); if (d) return ok(d[2] === "shared" ? DICT[d[1]] : {});
        if (/\/api\/app-languages$/.test(u)) return ok({ app_languages_enabled: o.on !== false });
        if (/\/api\/user\/preferences$/.test(u)) return o.fails ? Promise.reject(new Error("offline")) : ok(q && q.method === "PUT" ? { saved: true } : { app_languages_enabled: o.on !== false, app_language: o.account === undefined ? null : o.account });
        return Promise.reject(new Error("refused: " + u)); }; } });
    const w = dom.window; doms.push(dom); return { w, d: w.document, calls, errs, api: () => calls.filter(c => /^https?:/.test(c.u)), $: id => w.document.getElementById(id), store: () => Object.fromEntries(Object.keys(w.localStorage).map(k => [k, w.localStorage.getItem(k)])), sess: () => Object.fromEntries(Object.keys(w.sessionStorage).map(k => [k, w.sessionStorage.getItem(k)])) };
  }
  const member = { bf_token: "t", bf_user: '{"id":"u1"}' }, plain = new JSDOM('<!DOCTYPE html><html lang="en"><head></head><body>' + BODY + "</body></html>").window.document.body.innerHTML;
  const same = P => P.d.body.innerHTML === plain && P.d.documentElement.getAttribute("lang") === "en" && !P.d.documentElement.hasAttribute("dir") && !P.d.getElementById("bfrtl-css") && P.w.Date.prototype.toLocaleDateString === P.w.__dts && !P.calls.some(c => /i18n/.test(c.u));

  console.log("\n== F. the page ==");
  const [f1, f2, f3, f4, f5, f6, f7, f8, f9, f10] = [open({ on: false, account: "es", local: member, device: "es-MX" }), open({}), open({ account: "en", local: member, device: "es-MX" }), open({ account: "es", local: member }), open({ account: "ar", local: Object.assign({ bf_app_lang: "es" }, member) }),
    open({ account: "zh", local: member }), open({ local: { bf_app_lang: "es" } }), open({ local: { bf_app_lang: "constructor" } }), open({ account: "es", on: false, local: Object.assign({ bf_app_lang: "es" }, member) }), open({ fails: true, local: Object.assign({ bf_app_lang: "es" }, member) })];
  await sleep(350);
  check("F1 the switch off: the page is what it was, no dictionary, no dir, no stylesheet, dates' own functions, no question; one read of the settings", same(f1) && f1.api().length === 1, J([f1.calls, f1.d.body.innerHTML.slice(0, 200)]));
  check("F2 a visitor on an English device: nothing asked, nothing touched", same(f2) && f2.calls.length === 0, J(f2.calls));
  check("F3 the switch on, English chosen: the page is what it was", same(f3), J(f3.calls));
  check("F4 Spanish: <html lang=\"es\">, the button's words with its spaces kept, a placeholder, aria-label and title, a sentence with its values in the Spanish order", f4.d.documentElement.lang === "es" && f4.$("b").textContent === "\n  Guardar\n" && f4.$("i").placeholder === "Tu nombre" && f4.$("c").title === "Cerrar" && f4.$("c").getAttribute("aria-label") === "Cerrar" && f4.$("p").textContent === "3 pedidos te esperan, Ada Save", f4.d.body.innerHTML);
  check("F5 what has no translation stays in English", f4.$("miss").textContent === "No such words here");
  const left = P => ["m1", "m2", "m3", "m4", "m5"].every(id => P.$(id).textContent === "Save") && P.$("i").value === "Save" && P.$("ta").value === "Save";
  check("F6 a member's or a model's words that match the dictionary exactly stay as written, in all three languages; so does what is typed in a box", left(f4) && left(f5) && left(f6) && f6.$("b").textContent.trim() === "保存" && f5.$("b").textContent.trim() === "حفظ");
  check("F7 those places are marked translate=\"no\" for the browser's own translator too", ["m1", "m4", "m5"].every(id => f4.$(id).getAttribute("translate") === "no"));
  // LANGF 2026-12-27: the app's word that stands in for a missing one. BEFORE: English
  const n1 = open({ account: "es", local: member, page: "inventory", body: '<span class="iv-unit" id="u1">unit</span><span class="iv-unit" id="u2">box</span><button id="b">Save</button>' }), n2 = open({ account: "es", local: member, page: "proposals", body: '<span class="pf-value" id="v1" data-i18n-yes>not recorded</span><span class="pf-value" id="v2">not recorded</span><pre class="exec-block" id="v3" data-i18n-yes>not recorded</pre><button id="b">Save</button>' }); await sleep(400);
  check("N1 an item with no unit says it in Spanish; a unit the member typed stays theirs", n1.$("u1").textContent === "unidad" && n1.$("u2").textContent === "box", n1.d.body.innerHTML);
  const v3 = n2.$("v3"); v3.removeAttribute("data-i18n-yes"); v3.textContent = "Save"; await sleep(100);
  check("N2 a proposal card's own value is translated, a member's is not; the reply that takes the place of the app's line stays as drafted", n2.$("v1").textContent === "no registrado" && n2.$("v2").textContent === "not recorded" && v3.textContent === "Save", n2.d.body.innerHTML);
  const PR = fs.readFileSync(path.join(FE, "proposals.html"), "utf8"), bare = PR.split(/\r?\n/).filter(l => /class="pf-value[^"]*">' \+ escapeHtml\((graphemeCountText|lengthText|youtubeSize|storeChangeText|when\b)/.test(l)); check("N3 no length, size, time or store change on a card is left unmarked", bare.length === 0, bare.join(" | "));
  check("F8 Arabic: dir=\"rtl\" and its stylesheet, once; the account's language wins over this device's (es)", f5.d.documentElement.dir === "rtl" && f5.d.documentElement.lang === "ar" && f5.d.querySelectorAll("#bfrtl-css").length === 1 && f5.store().bf_app_lang === "ar");
  check("F9 Chinese: zh-Hans, and not right to left", f6.d.documentElement.lang === "zh-Hans" && !f6.d.documentElement.dir && !f6.$("bfrtl-css"));
  check("F10 signed out, this device's own choice (es) is used", f7.d.documentElement.lang === "es" && f7.$("b").textContent.trim() === "Guardar" && !f7.api().some(c => c.m === "PUT"));
  check("F11 a saved value that is not a language (constructor) is no choice", same(f8), J(f8.calls));
  check("F12 the switch turned off later: the page goes back to English and the saved choice is dropped", f9.$("b").textContent.trim() === "Save" && f9.d.documentElement.lang === "en" && !("bf_app_lang" in f9.store()) && f9.w.Date.prototype.toLocaleDateString === f9.w.__dts, J(f9.store()));
  check("F13 a request that fails means off: English, asked once, the saved choice kept for the next session", f10.$("b").textContent.trim() === "Save" && f10.d.documentElement.lang === "en" && f10.w.BFI18n.enabled === false && f10.api().length === 1 && f10.store().bf_app_lang === "es", J([f10.calls, f10.store()]));
    const f11 = open({ offline: true, local: Object.assign({ bf_app_lang: "es" }, member) }), f12 = open({ local: Object.assign({ bf_app_lang: "es" }, member), session: f10.sess() }); await sleep(250);
    const f13 = open({ account: "es", local: member, drops: 1 }); await sleep(1300); check("F13d a dictionary whose download fails once is asked for once more, and the page is translated", f13.$("b").textContent.trim() === "Guardar" && f13.calls.filter(c => /es\/shared/.test(c.u)).length === 2, J(f13.calls));
    check("F13b no connection at all: nothing is sent, the last choice stands", f11.$("b").textContent.trim() === "Guardar" && f11.api().length === 0, J(f11.calls));
    check("F13c the next page after a failure: English still, nothing asked, the saved choice still there", f12.$("b").textContent.trim() === "Save" && f12.api().length === 0 && f12.store().bf_app_lang === "es", J([f12.calls, f12.store()]));
  const n = f4.d.createElement("div"); n.innerHTML = '<button>Save</button><div class="bfp-c-body">Save</div>'; f4.d.body.appendChild(n); f4.$("b").textContent = "Close"; f4.$("i").setAttribute("placeholder", "Your name"); await sleep(30);
  check("F14 what the page adds or changes later is translated as well, and a comment in it is not", n.firstChild.textContent === "Guardar" && n.lastChild.textContent === "Save" && f4.$("b").textContent === "Cerrar" && f4.$("i").placeholder === "Tu nombre", n.innerHTML);
  const day = 'new Date(Date.UTC(2026,11,26,12)).toLocaleDateString("en-US",{month:"long",day:"numeric",year:"numeric",timeZone:"UTC"})+"|"+(1234567.5).toLocaleString()+"|"+new Date(Date.UTC(2026,11,26,12)).toLocaleDateString("en-GB",{timeZone:"UTC"})', d4 = f4.w.eval(day), d5 = f5.w.eval(day), d3 = f3.w.eval(day);
  check("F15 dates and numbers: the app's language with Western digits; English and a named locale as today", /diciembre/.test(d4) && /ديسمبر/.test(d5) && !/[\u0660-\u0669]/.test(d5) && /26/.test(d5) && d3 === "December 26, 2026|1,234,567.5|26/12/2026" && d4.split("|")[2] === "26/12/2026", J([d3, d4, d5]));
  await f5.w.BFI18n.set("zh", true); const z = f5.d.documentElement.lang === "zh-Hans" && !f5.d.documentElement.dir && !f5.$("bfrtl-css") && f5.$("b").textContent.trim() === "保存"; await f5.w.BFI18n.set("en", true);
  check("F16 changed on the page: Arabic to Chinese, then to English, with every word, lang and dir back as they were and nothing sent by the script itself", z && f5.$("b").textContent === "\n  Save\n" && f5.$("i").placeholder === "Your name" && f5.d.documentElement.lang === "en" && !f5.d.documentElement.hasAttribute("dir") && !f5.calls.some(c => c.m === "PUT"));
  check("F17 no page threw", [f1, f2, f3, f4, f5, f6, f7, f8, f9, f10].every(P => P.errs.length === 0), J([f1, f2, f3, f4, f5, f6, f7, f8, f9, f10].map(P => P.errs).filter(e => e.length)));

  console.log("\n== Q. the first-open question ==");
  const TITLE = { es: "¿Usar BizForce en Español?", ar: "هل تريد استخدام BizForce بالعربية؟", zh: "使用中文版 BizForce？" }, DEV = { es: "es-MX", ar: "ar", zh: "zh-CN" };
  const yes = P => P.d.querySelector("#bfLangAsk .yes"), keep = P => P.d.querySelector("#bfLangAsk .keep"), puts = P => P.calls.filter(c => c.m === "PUT").map(c => c.b);
  const asked = ["es", "ar", "zh"].map(l => open({ device: DEV[l], local: member })), guest = open({ device: "es" }), ways = ["keep", "outside", "escape", "back"].map(() => open({ device: "es-ES", local: member }));
  const not = { "an English device": open({ local: member }), "a French device": open({ device: "fr-FR", local: member }), "the switch off": open({ on: false, device: "es", local: member }), "English chosen in the account": open({ account: "en", device: "es", local: member }), "Arabic chosen in the account": open({ account: "ar", device: "es", local: member }), "English chosen on this device": open({ device: "es", local: Object.assign({ bf_app_lang: "en" }, member) }), "a guest, the switch off": open({ on: false, device: "zh-TW" }) };
  await sleep(450);
  check("Q1 asked in the device's own language, with Yes in it and Keep English", asked.every((P, i) => { const l = ["es", "ar", "zh"][i], t = P.$("bfLangAskT"); return t && t.textContent === TITLE[l] && keep(P).textContent === "Keep English" && yes(P).textContent.length > 0 && P.$("bfLangAsk").getAttribute("translate") === "no"; }) && !!guest.$("bfLangAsk"), J(asked.map(P => P.d.body.innerHTML.slice(-300))));
  check("Q2 the page behind it is still in English until it is answered", asked.every(P => P.$("b").textContent.trim() === "Save"));
  const no = Object.keys(not).filter(k => not[k].$("bfLangAsk")); check("Q3 not asked: " + Object.keys(not).join("; "), no.length === 0, no.join());
  asked.forEach(P => yes(P).click()); yes(guest).click(); keep(ways[0]).click(); ways[1].$("bfLangAsk").click(); ways[2].d.dispatchEvent(new ways[2].w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })); ways[3].w.history.back(); await sleep(250);
  check("Q4 Yes saves that language to the account and on this device, closes, and the page changes", asked.every((P, i) => { const l = ["es", "ar", "zh"][i]; return !P.$("bfLangAsk") && P.store().bf_app_lang === l && J(puts(P)) === J([{ app_language: l }]) && P.$("b").textContent.trim() === DICT[l].Save; }), J(asked.map(P => [P.store(), puts(P)])));
  check("Q5 a visitor's Yes stays on the device: nothing is sent", !guest.$("bfLangAsk") && guest.store().bf_app_lang === "es" && puts(guest).length === 0 && guest.$("b").textContent.trim() === "Guardar");
  check("Q6 Keep English, a tap outside, Escape and Back each close it and save English", ways.every(P => !P.$("bfLangAsk") && P.store().bf_app_lang === "en" && J(puts(P)) === J([{ app_language: "en" }]) && P.$("b").textContent.trim() === "Save"), J(ways.map(P => [!!P.$("bfLangAsk"), P.store(), puts(P)])));
  const again = ways.concat(guest).map(P => open({ device: "es-ES", local: P.store(), session: {} })), reload = ways.map(P => open({ device: "es-ES", local: P.store(), session: P.sess() })); await sleep(450);
  check("Q7 never asked again: a later visit and a reload, whatever the answer was", again.concat(reload).every(P => !P.$("bfLangAsk")));
  check("Q8 a tap inside the question, beside its buttons, does not close it", await (async () => { const P = open({ device: "es", local: member }); await sleep(350); P.d.querySelector("#bfLangAsk .bx").click(); return !!P.$("bfLangAsk"); })());
  check("Q9 lessons, privacy and terms do not load the script, so it is never asked there", ["lessons.html", "privacy.html", "terms.html"].every(p => !/scripts\/i18n\.js/.test(fs.readFileSync(path.join(FE, p), "utf8"))));

  doms.forEach(x => x.window.close());
  console.log("\n== T. words put right (FT 2026-12-30; BEFORE: not held) ==");
  {
  const dict = l => { const o = []; fs.readdirSync(path.join(FE, "i18n", l)).forEach(f => { const d = JSON.parse(fs.readFileSync(path.join(FE, "i18n", l, f), "utf8")); Object.keys(d).forEach(en => o.push([en, d[en], f])); }); return o; };
  const DS = { es: dict("es"), ar: dict("ar"), zh: dict("zh") }, MSG = Object.values(require("../lib/liveRoom.js").MESSAGES).filter(m => typeof m === "string"), none = [];
  Object.keys(DS).forEach(l => { const sh = new Map(DS[l].filter(x => x[2] === "shared.json")); MSG.forEach(m => { if (!sh.get(m) || sh.get(m) === m) none.push(l + " " + m); }); });
  check("T1 every answer of the Live (lib/liveRoom.js MESSAGES, " + MSG.length + ") has its words in Spanish, Arabic and Chinese, on every page", MSG.length >= 28 && none.length === 0, none.slice(0, 5).join(" | "));
  const ch = DS.ar.filter(x => /Chiron/.test(x[0])), odd = DS.ar.filter(x => /\u0643\u0627\u064a\u0631\u0648\u0646|\u0643\u064a\u0631\u0648\u0646/.test(x[1])).concat(ch.filter(x => !/\u062e\u064a\u0631\u0648\u0646/.test(x[1])));
  check("T2 Arabic writes Chiron one way, in all " + ch.length + " lines", ch.length > 40 && odd.length === 0, J(odd.slice(0, 3)));
  const camp = DS.es.filter(x => x[0] === "Raise BizCash support"); check("T4 Spanish: raising BizCash support is raising money (FT2 2026-12-31; BEFORE: Contactar soporte de BizCash)", camp.length > 0 && camp.every(x => x[1] === "Recaudar apoyo en BizCash"), J(camp));
  const TECH = ["Life Support Preferences", "pricing model, support, onboarding"], so = DS.es.filter(x => /soporte/i.test(x[1]) && !TECH.includes(x[0])), usd = DS.es.find(x => x[0] === "{0} hasn't set up USD support yet");
  check("T3 Spanish: support that is money given is apoyo, never soporte", so.length === 0 && !!usd && usd[1] === "{0} a\u00fan no ha configurado el apoyo en USD", J([so.slice(0, 3), usd]));
  }
  console.log(failed ? "\nCHECKS FAILED: " + failed + " of " + ran : "\nALL CHECKS PASSED (" + ran + ")"); process.exit(failed ? 1 : 0);
})().catch(e => { console.log("    FAIL  the check itself threw: " + (e.stack || e)); process.exit(1); });
function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
