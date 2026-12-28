"use strict";
/* LANG 2026-12-26: TEXT ADDED LATER. BEFORE: no such script. Nothing runs this by itself.

     node scripts/i18n/update.js             no call: how many strings have no translation, and what they would cost
     node scripts/i18n/update.js run         PAID: translates only those, then writes them into the app. It stops by itself
                                             after about seven minutes; run it again until it says DONE.
     [--cap <dollars>]   2.00 when not given     [--work <folder>]   where it keeps its place (the system's temp folder)

   It reads the app again (extract.js), takes every translation the app already has as done, and hands the rest to translate.js,
   whose cap holds here too: nothing is sent that could pass it. save.js then writes the dictionaries. Needs ANTHROPIC_API_KEY in
   .env for "run" alone, and never prints it. */
const fs = require("fs"), path = require("path"), os = require("os"), cp = require("child_process");
const T = require("./translate.js"), S = require("./save.js");
const REPO = path.resolve(__dirname, "../.."), FE = process.env.BIZFORCE_FRONTEND_DIR || path.resolve(REPO, "../BizForce-fronyend"), DICT = process.env.BIZFORCE_I18N_DIR || path.join(FE, "i18n");

/* { es: { "<English>": "<translation>" }, ar, zh } of everything the app has, as the translator wrote it (Arabic's arrows turned back) */
function have(dir) {
  const out = {};
  T.LANGS.forEach(l => {
    out[l] = {}; let names = []; try { names = fs.readdirSync(path.join(dir || DICT, l)).filter(n => /\.json$/.test(n)); } catch (e) { /* no dictionary yet: nothing is translated */ }
    names.forEach(n => { const d = JSON.parse(fs.readFileSync(path.join(dir || DICT, l, n), "utf8")); Object.keys(d).forEach(en => { if (((S.ON_PAGE[n.replace(/\.json$/, "")] || {})[en] || {})[l] === d[en]) return;     // LANGF 2026-12-27: a word put right by hand for one page is not the word everywhere. BEFORE: it could be read back as if it were
      if (T.wrong(en, d[en])) return;     // LANGF 2026-12-27: what today's rule refuses is asked again. BEFORE: once accepted, always kept
      out[l][en] = l === "ar" ? S.turn(en, d[en]) : d[en]; }); });
  });
  return out;
}
/* the strings each language has no translation for */
function missing(strings, known) { const o = {}; T.LANGS.forEach(l => { o[l] = strings.filter(s => !T.sameEverywhere(s.en) && !Object.prototype.hasOwnProperty.call(known[l], s.en)); }); return o; }

function main() {
  const arg = (n, d) => { const i = process.argv.indexOf(n); return i === -1 ? d : process.argv[i + 1]; };
  const run = process.argv[2] === "run", cap = Number(arg("--cap", "2")), work = arg("--work", path.join(os.tmpdir(), "bizforce-i18n-update"));
  if (!(cap > 0)) { console.log("--cap needs a number of dollars"); process.exit(1); }
  const strings = path.join(work, "strings.json"), progress = path.join(work, "progress.json"), node = (f, a) => cp.spawnSync(process.execPath, [path.join(__dirname, f)].concat(a), { stdio: "inherit" }).status;
  fs.mkdirSync(work, { recursive: true });
  if (node("extract.js", [strings]) !== 0) process.exit(1);
  const known = have(), all = JSON.parse(fs.readFileSync(strings, "utf8")).strings, m = missing(all, known);
  console.log("no translation yet: " + T.LANGS.map(l => l + " " + m[l].length).join(", "));
  let p = null; try { p = JSON.parse(fs.readFileSync(progress, "utf8")); } catch (e) { p = null; }
  if (p && !p.batches.some(b => !b.read) && p.saved) p = null;   // an earlier update that was finished: this is a new one, with its own cap
  if (!p) p = { spent: 0, usage: { input: 0, output: 0, cached: 0 }, batches: [], done: { es: {}, ar: {}, zh: {} }, failed: { es: {}, ar: {}, zh: {} } };
  T.LANGS.forEach(l => { p.done[l] = Object.assign({}, known[l], p.done[l]); });
  fs.writeFileSync(progress, JSON.stringify(p));
  const code = node("translate.js", [run ? "run" : "estimate", strings, progress, String(cap)]);
  if (!run || code !== 0) process.exit(code || 0);
  p = JSON.parse(fs.readFileSync(progress, "utf8"));
  if (p.batches.some(b => !b.read)) return;   // translate.js has said to run it again
  if (node("save.js", [strings, progress]) !== 0) process.exit(1);
  p.saved = true; fs.writeFileSync(progress, JSON.stringify(p));
}
module.exports = { have, missing };
if (require.main === module) main();
