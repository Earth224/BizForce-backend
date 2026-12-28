"use strict";
/* LANG 2026-12-26: THE APP'S DICTIONARIES. BEFORE: no such check.                     (no network, no cost, writes nothing in a repo)

   A WARNING, never a failure: how many strings a member can see have no translation (node scripts/i18n/update.js counts the cost).
   P  every page but lessons, privacy and terms carries the language script's line once, with its own page name; those three do not
   D  the dictionaries: every value has the English's slots and names, nothing is empty, digits are Western, the four files a page
      asks for exist, and the reset email is whole
   R  css/bf-rtl.css is what scripts/i18n/rtl.js writes from today's styles, and every rule in it is under html[dir="rtl"]
   S  sw.js keeps the script and the stylesheet, and the dictionaries once they are used */
const fs = require("fs"), os = require("os"), path = require("path"), cp = require("child_process");
const REPO = path.resolve(__dirname, ".."), FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(REPO, "../BizForce-fronyend"), DICT = process.env.BIZFORCE_I18N_DIR || path.join(FE, "i18n");
const T = require("./i18n/translate.js"), U = require("./i18n/update.js"), TAG = require("./_langTag.js"), { RESET_SENTENCES } = require("../lib/appLanguages.js");
let ran = 0, failed = 0;
function check(name, ok, detail) { ran++; if (!ok) failed++; console.log("    " + (ok ? "pass  " : "FAIL  ") + name + (ok ? "" : "  [" + String(detail === undefined ? "" : detail).slice(0, 700) + "]")); }
const read = f => fs.readFileSync(path.join(FE, f), "utf8").replace(/\r\n/g, "\n");
const TC = require("./_tempClean"); TC.sweepStale("bf-check-i18n-");
const TMP = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), "bf-check-i18n-"))), work = TMP;
try {
  const x = cp.spawnSync(process.execPath, [path.join(__dirname, "i18n/extract.js"), path.join(work, "strings.json")], { encoding: "utf8" });
  const data = JSON.parse(fs.readFileSync(path.join(work, "strings.json"), "utf8")), pages = Object.keys(data.pages), known = U.have(DICT), miss = U.missing(data.strings, known);

  console.log("\n== the strings ==");
  check("X1 extract.js reads the app: " + data.strings.length + " strings on " + pages.length + " pages", x.status === 0 && data.strings.length > 10000 && pages.length > 80, x.stdout + x.stderr);
  T.LANGS.forEach(l => console.log("    " + (miss[l].length ? "WARNING" : "none") + "  " + l + ": " + miss[l].length + " strings with no translation (shown in English)" + (miss[l].length ? ": " + miss[l].slice(0, 3).map(s => JSON.stringify(s.en.slice(0, 50))).join(", ") : "")));

  // LANGF 2026-12-27: what stands in for a missing value, a hint that begins with an address, and a list put together from "on" and "off". BEFORE: not looked for, and missed
  const got = new Set(data.strings.map(s => s.en)), want = ["unit", "https://… (checkout or sales page)", "on, off, off", "social", "{0} of 300 graphemes", "not recorded", "Document", "Change {0} price in your Shopify store from {1} to {2}"]; check("X2 the words LANG's crawl found in English are among them", want.every(s => got.has(s)), want.filter(s => !got.has(s)).join(" | "));

  console.log("\n== P. the pages ==");
  // support, refund and contact are written by the backend's templates, whose comment beside the line is their own; Google's
  // verification file is not a page anyone opens
  const line = p => TAG.tag(p).split("<!--")[0], wrongTag = pages.filter(p => !/^google[0-9a-f]+\.html$/.test(p) && (read(p).split(line(p)).length !== 2 || read(p).split("/scripts/i18n.js").length !== 2));
  check("P1 every page carries its line exactly once, with its own name", wrongTag.length === 0, wrongTag.join(", "));
  const legal = ["lessons.html", "privacy.html", "terms.html"].filter(p => /i18n\.js|bf-rtl/.test(read(p)));
  check("P2 lessons, privacy and terms do not load it", legal.length === 0, legal.join(", "));

  console.log("\n== D. the dictionaries ==");
  const there = fs.existsSync(DICT);
  if (!there) console.log("    WARNING  there is no i18n folder yet: every page stays in English in every language");
  const bad = [], digits = [];
  T.LANGS.forEach(l => Object.keys(known[l]).forEach(en => { const w = T.wrong(en, known[l][en]); if (w) bad.push(l + " " + w + ": " + en.slice(0, 60)); if (/[\u0660-\u0669\u06F0-\u06F9]/.test(known[l][en])) digits.push(l + ": " + en.slice(0, 60)); }));
  check("D1 every translation has the English's slots and names, and none is empty", bad.length === 0, bad.length + ": " + bad.slice(0, 5).join(" | "));
  // LANGF 2026-12-27: BEFORE: a name used twice was looked for once
  const says = (en, tr) => T.wrong(en, tr); check("D5 a brand spelled in Arabic letters is refused, alone or beside its own Latin letters; the word meta in a page's description is no brand", says("Connect Facebook", "ربط فيسبوك") && says("Your Facebook, by Facebook", "حساب Facebook من فيسبوك") && says("Meta ad", "إعلان ميتا") && !says("Connect Facebook", "ربط Facebook") && !says("Meta description", "وصف الصفحة"), "");
  check("D2 digits are Western in all three", digits.length === 0, digits.slice(0, 5).join(" | "));
  const lost = there ? T.LANGS.flatMap(l => ["shared", "server"].concat(pages.map(p => p.replace(/\.html$/, "").replace(/\//g, "-"))).filter(n => !fs.existsSync(path.join(DICT, l, n + ".json"))).map(n => l + "/" + n)) : [];
  check("D3 every page's dictionary is there in every language, with the shared one and the server's", lost.length === 0, lost.join(", "));
  let mail = null; try { mail = JSON.parse(fs.readFileSync(path.join(REPO, "lib/appLanguageMail.json"), "utf8")); } catch (e) { mail = null; }
  check("D4 the password reset email is whole in every language that has it (else it goes out in English)", !mail || T.LANGS.every(l => { const n = RESET_SENTENCES.filter(s => mail[l] && mail[l][s]).length; if (n !== RESET_SENTENCES.length) console.log("    WARNING  " + l + ": " + n + " of " + RESET_SENTENCES.length + " sentences"); return !!mail[l]; }), "a language is missing");

  console.log("\n== R. right to left ==");
  const r = cp.spawnSync(process.execPath, [path.join(__dirname, "i18n/rtl.js"), "--check"], { encoding: "utf8" });
  check("R1 css/bf-rtl.css is what scripts/i18n/rtl.js writes from today's styles", r.status === 0, r.stdout + r.stderr);
  const sel = read("css/bf-rtl.css").replace(/\/\*[\s\S]*?\*\//g, "").split(/[{}]/).filter((t, i, a) => t.trim() && !/^\s*@/.test(t) && a[i + 1] !== undefined && !/:[^:]*;|^[\w-]+\s*:/.test(t.trim())).filter(t => t.split(/,(?![^(]*\))/).some(s => s.trim() && !/^html\[dir="rtl"\]/.test(s.trim())));
  check("R2 every rule in it is under html[dir=\"rtl\"], so English cannot change", sel.length === 0, sel.slice(0, 3).join(" | "));

  console.log("\n== S. offline ==");
  const sw = read("sw.js");
  check("S1 sw.js keeps /scripts/i18n.js and /css/bf-rtl.css from the start, and each dictionary once it is used", sw.indexOf("\"/scripts/i18n.js\"") !== -1 && sw.indexOf("\"/css/bf-rtl.css\"") !== -1 && /i18n\\\/\(\?:es\|ar\|zh\)|i18n\\\/\(es\|ar\|zh\)/.test(sw));
} finally {
  TC.remove(TMP);
}
console.log(failed ? "\nCHECKS FAILED: " + failed + " of " + ran : "\nALL CHECKS PASSED (" + ran + ")");
process.exitCode = failed ? 1 : 0;
