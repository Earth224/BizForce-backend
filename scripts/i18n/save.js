"use strict";
/* LANG 2026-12-26: THE TRANSLATIONS INTO THE APP. BEFORE: no such script.        (no network, no cost)

     node scripts/i18n/save.js <strings.json> <progress.json> [--csv <file.csv>] [--out <folder>] [--stand-in]

   Writes the frontend's i18n/<lang>/shared.json (what ten pages or more use), i18n/<lang>/<page>.json (the rest of what that page
   and its scripts use) and i18n/<lang>/server.json (the server's own messages, read once the page is up), and, with no --out,
   lib/appLanguageMail.json (the password-reset email). A string with no accepted translation is left out: the app shows it in
   English. Arabic is written as it is; only an arrow is turned round, because the page is.
   --stand-in: for tests, no translation: a letter of the language, then the English. Needs --out, so it can never
   reach the app. */
const fs = require("fs"), path = require("path"), T = require("./translate.js");
const REPO = path.resolve(__dirname, "../.."), FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(REPO, "../BizForce-fronyend"), MANY = 10;
const arg = n => { const i = process.argv.indexOf(n); return i === -1 ? null : process.argv[i + 1]; };
const key = p => p.replace(/\.html$/, "").replace(/\//g, "-"), sort = o => Object.fromEntries(Object.keys(o).sort().map(k => [k, o[k]]));
/* a status word on its own ("active", "past due") comes from the server on any page, so it is in the shared file; and a line a page builds round a link, which only another page has whole */
const STATUS = s => /^[a-z]+( [a-z]+)?$/.test(s), ALSO = { "By posting, you agree to TikTok's": ["proposals.html"] };
/* put right by hand: a label with 30 px of room; and a tip that is advice, on the page where it is one ("Tip" elsewhere is money) */
/* LANGF 2026-12-27: and three that must match the app's own terms: the Broker Agent's name (it came back as a stockbroker), a sigil, Chiron. BEFORE: Vol alone */
/* MUSIC 2026-12-31: + "from 0:42" is where the sound starts, not who made it, in all three. BEFORE: no sounds */
/* MUSIC 2026-12-31: + the same line in Chinese, as the owner wrote it. BEFORE: "提交BizCash支持请求", send a request for support; nothing in Chinese was put right by hand here */
/* FT2 2026-12-31: + Raise BizCash support (the Create sheet's Campaign: money raised). BEFORE: "Contactar soporte de BizCash", contact technical help */
const HAND = { es: { broker: "intermediario", "Sound: {0}, from {1}. Change it.": "Sonido: {0}, desde {1}. Cambiarlo.", "Raise BizCash support": "Recaudar apoyo en BizCash" }, ar: { "Sound: {0}, from {1}. Change it.": "الصوت: {0}، ابتداءً من {1}. تغييره.", Vol: "الصوت", "✦ Ask Termaximus to read my sigil": "✦ اطلب من Termaximus قراءة ختمي", "✦ Ask Termaximus about my Chiron": "✦ اسأل Termaximus عن خيرون لديّ" }, zh: { "Sound: {0}, from {1}. Change it.": "声音：{0}，从{1}开始。点击更换。", "Raise BizCash support": "筹集BizCash支持" } }, ON_PAGE = { settings: { Tip: { es: "Consejo", ar: "نصيحة", zh: "提示" } } };
/* FT 2026-12-30: support here is money given (the support bag, its page and its settings), so it is "apoyo", as in "bolsa de apoyo". BEFORE: these said
   "soporte", which is technical help */
const APOYO = new Set([
  "BizCash support is unavailable until a database update (migration 150) is applied. Nothing was sent.",
  "Open a member's support link, bizforceai.net/support/<username>, to see their page.",
  "QR code of this support page",
  "Set a username on your profile first, so the member can see who the support is from. Nothing was sent.",
  "Support",
  "Support follows the BizCash rules and limits.",
  "Support links are unavailable until a database update (migration 150) is applied.",
  "Support settings do not take {0}.",
  "Wallet option {0}: Your support settings could not be saved.",
  "Your support link",
  "Your support page is off. Add a support link or turn it on in your profile's Support links.",
  "Your support settings could not be saved.",
  "{0} hasn't set up USD support yet",
  "{0} opened ({1} by QR code), {2} calls, {3} emails, {4} contacts saved, {5} support opened, {6} added to Google Wallet"
]);
/* FT 2026-12-30: one Arabic spelling of Chiron, the commonest of the three there were. BEFORE: \u0643\u0627\u064a\u0631\u0648\u0646 and \u0643\u064a\u0631\u0648\u0646 as well */
const byRule = (l, en, tr) => (l === "es" && APOYO.has(en) ? tr.replace(/\bsoporte\b/g, "apoyo").replace(/\bSoporte\b/g, "Apoyo") : l === "ar" && /Chiron/.test(en) ? tr.replace(/\u0643\u0627\u064a\u0631\u0648\u0646|\u0643\u064a\u0631\u0648\u0646/g, "\u062e\u064a\u0631\u0648\u0646") : tr);
const turn = (en, ar) => (/[→←‹›»«▸◂]/.test(en) ? ar.replace(/[→←▸◂]/g, x => ({ "→": "←", "←": "→", "▸": "◂", "◂": "▸" })[x]) : ar);

function build(data, words) {
  const pagesOf = new Map(), scripts = {}; Object.keys(data.pages).forEach(p => data.pages[p].forEach(s => { (scripts[s] = scripts[s] || new Set()).add(p); }));
  const files = {}, put = (l, f, en, tr) => { const k = l + "/" + f; (files[k] = files[k] || {})[en] = tr; }, left = { es: [], ar: [], zh: [] };
  Object.keys(data.pages).forEach(p => T.LANGS.forEach(l => { files[l + "/" + key(p)] = {}; })); T.LANGS.forEach(l => { files[l + "/shared"] = {}; files[l + "/server"] = {}; });
  data.strings.forEach(s => {
    const on = new Set(); let server = false, loose = false;
    s.files.forEach(f => { if (/^backend\//.test(f)) server = true; else if (data.pages[f]) on.add(f); else if (scripts[f]) scripts[f].forEach(p => on.add(p)); else loose = true; });   // loose: a script another script loads
    (ALSO[s.en] || []).forEach(p => on.add(p)); if (STATUS(s.en) && on.size) loose = true;
    pagesOf.set(s.en, on);
    T.LANGS.forEach(l => {
      if (T.sameEverywhere(s.en)) return; const tr0 = words(l, s.en); if (typeof tr0 !== "string") { left[l].push(s.en); return; } const tr = byRule(l, s.en, HAND[l] && HAND[l][s.en] ? HAND[l][s.en] : l === "ar" ? turn(s.en, tr0) : tr0);
      if (loose || on.size >= MANY) put(l, "shared", s.en, tr); else on.forEach(p => put(l, key(p), s.en, tr)); if (server && !loose && on.size < MANY) put(l, "server", s.en, tr);
    });
  });
  Object.keys(ON_PAGE).forEach(p => Object.keys(ON_PAGE[p]).forEach(en => T.LANGS.forEach(l => { if (words(l, en)) put(l, p, en, ON_PAGE[p][en][l]); })));
  return { files, left };
}
function csv(file, data, words) {
  const q = v => { v = String(v == null ? "" : v); if (/^[=+\-@]/.test(v)) v = " " + v; return '"' + v.replace(/"/g, '""') + '"'; };
  const rows = [["English", "Spanish", "Arabic", "Chinese", "File"]].concat(data.strings.filter(s => !T.sameEverywhere(s.en)).map(s => [s.en, words("es", s.en), words("ar", s.en), words("zh", s.en), s.files.slice(0, 3).join(" ") + (s.files.length > 3 ? " and " + (s.files.length - 3) + " more" : "")]));
  fs.writeFileSync(file, "\uFEFF" + rows.map(r => r.map(q).join(",")).join("\r\n") + "\r\n", "utf8"); return rows.length - 1;
}
module.exports = { build, csv, turn, ON_PAGE, byRule };
if (require.main === module) {
  const data = JSON.parse(fs.readFileSync(process.argv[2], "utf8")), standIn = process.argv.includes("--stand-in"), out = arg("--out"); if (standIn && !out) { console.log("--stand-in needs --out"); process.exit(1); }
  const known = standIn ? null : JSON.parse(fs.readFileSync(process.argv[3], "utf8")), mark = { es: "ñ ", ar: "ع ", zh: "中 " };
  const words = standIn ? (l, en) => mark[l] + en : (l, en) => (Object.prototype.hasOwnProperty.call(known.done[l], en) ? known.done[l][en] : null);
  const b = build(data, words), dir = out || path.join(FE, "i18n"); let bytes = 0;
  Object.keys(b.files).forEach(f => { const p = path.join(dir, f + ".json"), t = JSON.stringify(sort(b.files[f])); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, t); bytes += Buffer.byteLength(t); });
  const size = f => Math.round(Buffer.byteLength(JSON.stringify(b.files[f])) / 1024) + " KB (" + Object.keys(b.files[f]).length + ")", big = Object.keys(b.files).filter(f => f.startsWith("ar/") && !/shared|server/.test(f)).sort((x, y) => Object.keys(b.files[y]).length - Object.keys(b.files[x]).length);
  console.log(Object.keys(b.files).length + " dictionaries, " + Math.round(bytes / 1024) + " KB; Arabic: shared " + size("ar/shared") + ", server " + size("ar/server") + ", the largest page " + big[0] + " " + size(big[0]) + ", the middle page " + size(big[Math.floor(big.length / 2)]));
  T.LANGS.forEach(l => console.log("  " + l + ": left in English " + b.left[l].length));
  if (!out) {
    const R = require(path.join(REPO, "lib/appLanguages.js")).RESET_SENTENCES, mail = {}; T.LANGS.forEach(l => { mail[l] = {}; R.forEach(s => { const tr = words(l, s); if (tr) mail[l][s] = tr; }); });
    fs.writeFileSync(path.join(REPO, "lib/appLanguageMail.json"), JSON.stringify(mail, null, 1) + "\n"); console.log("  the reset email: " + T.LANGS.map(l => l + " " + Object.keys(mail[l]).length + " of " + R.length).join(", "));
  }
  if (arg("--csv")) console.log("  " + csv(arg("--csv"), data, words) + " rows in " + arg("--csv"));
}
