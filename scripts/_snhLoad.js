"use strict";
/* SNH 2026-12-25: loads the SNH libraries with one mutation applied in memory (scripts/checkSafety.js, checkStories.js).
   Nothing on disk changes. BEFORE: none. */
const fs = require("fs"), path = require("path"), Module = require("module");
const REPO = path.join(__dirname, "..");
function read(rel) { return fs.readFileSync(path.join(REPO, rel), "utf8").replace(/\r\n/g, "\n"); }
function world(edits) {
  const src = {}, cache = {};
  (edits || []).forEach(([rel, a, b]) => {
    const s = src[rel] || read(rel);
    if (s.split(a).length !== 2) throw new Error("mutation anchor matches " + (s.split(a).length - 1) + " times in " + rel + ": " + a.slice(0, 80));
    src[rel] = s.split(a).join(b);
  });
  function load(rel) {
    if (cache[rel]) return cache[rel].exports;
    const file = path.join(REPO, rel), m = new Module(file, module);
    m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file)); cache[rel] = m;
    const real = m.require.bind(m);
    m.require = function (name) {
      const to = name.charAt(0) === "." ? path.relative(REPO, path.resolve(path.dirname(file), name)).replace(/\\/g, "/") : null;
      const js = to && (/\.js$/.test(to) ? to : to + ".js");
      return js && /^lib\//.test(js) && fs.existsSync(path.join(REPO, js)) ? load(js) : real(name);
    };
    m._compile(src[rel] || read(rel), file);
    return m.exports;
  }
  return { load, text: rel => src[rel] || read(rel) };
}
/* Runs suite(world, check) once, then once per mutation; a mutation is caught when any check fails or the suite throws. */
async function main(name, MUTATIONS, suite) {
  const real = console.error, warn = console.warn;
  async function once(edits, quiet) {
    let bad = 0, n = 0;
    const check = (label, ok, more) => { n++; if (!ok) bad++; if (!quiet) console.log((ok ? "  ok    " : "  FAIL  ") + label + (!ok && more !== undefined ? "  -> " + String(more).slice(0, 400) : "")); };
    console.error = console.warn = () => {};
    try { await suite(world(edits), check); } finally { console.error = real; console.warn = warn; }
    return { bad, n };
  }
  const want = process.env.MUTATE;
  if (!want) { const r = await once([], false); console.log(r.bad ? r.bad + " of " + r.n + " FAILED" : "All " + r.n + " checks passed (" + name + ")"); process.exitCode = r.bad ? 1 : 0; return; }
  // a mutation only counts when the unmutated suite runs to its end and passes
  const base = await once([], true);
  if (base.bad) { console.log("NOT RUN: the unmutated suite fails " + base.bad + " of " + base.n); process.exitCode = 1; return; }
  const names = want === "all" ? Object.keys(MUTATIONS) : [want]; let caught = 0, survived = 0, errors = 0;
  for (const k of names) {
    if (!MUTATIONS[k]) { console.log("unknown mutation " + k); errors++; continue; }
    try { const r = await once(MUTATIONS[k], true); if (r.bad) caught++; else { survived++; console.log("SURVIVED " + k); } }
    catch (e) { if (/mutation anchor/.test(e.message)) { errors++; console.log("ERROR " + k + ": " + e.message); } else caught++; }
  }
  console.log("MUTATION SUMMARY: " + names.length + " mutations, " + caught + " caught, " + survived + " survived, " + errors + " errors");
  process.exitCode = survived || errors ? 1 : 0;
}
module.exports = { world, main, read };
