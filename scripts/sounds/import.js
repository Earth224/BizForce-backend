"use strict";
/* MUSIC 2026-12-31: FILLS THE BIZFORCE SOUNDS LIBRARY. BEFORE: no such script. Nothing runs this by itself; the owner does, once
   migration 245 is applied and the R2 bucket is there.

     node scripts/sounds/import.js --dry-run      asks Openverse, says what it would take and refuse; copies and writes nothing
     node scripts/sounds/import.js                fills the library up to 150 sounds, one at a time. Stopped or cut off, run it again
     node scripts/sounds/import.js --tidy [--dry-run]   takes out of the library what the rules below no longer allow
     [--limit <n>]    how many sounds the library should hold in all, 150 when not given
     [--after-tidy]   with --dry-run: counts the library as the last --tidy --dry-run would leave it
     [--state <file>] where it keeps its place, its report and Openverse's answers (the system's temp folder)
   Each run stops by itself after 6 minutes; run it again and it carries on.

   WHAT GETS IN. Music from Openverse licensed CC0 or CC BY, and nothing else: it asks for those two only, and then reads each
   answer's license again itself (lib/sounds.js licenseOk), because a wrong license here would be BizForce's fault. Migration 245
   refuses anything else a third time. 30 seconds to 6 minutes, at most 8 MB, an MP3 (every phone plays it). Each file is COPIED
   into the owner's bucket, never linked; every license field is saved exactly as Openverse gives it, and a track with no creator
   or no attribution is refused, because it could not be credited.

   SOUNDS-TIDY 2027-01-01: three more rules, and --tidy, which holds the library to the first two. BEFORE: the first 150 tracks that
   qualified came in, a third of them by one artist and one of them twice; --limit counted what the script itself had taken.
     at most 5 songs per artist (PER_ARTIST): "Name" and "Name (Instrumental Versions)" are one artist, and so are two names with one page;
     no doubles (Shelf.why): the same title by the same artist, whatever its version, the same Openverse id, or the same file;
     instrumentals first (TIERS): every source is asked for instrumental music, and other music only fills what is left.
   Openverse allows only a few searches a day without an account, so its answers are kept for a week: a trial and the real run
   ask once between them.

   Needs in .env (or the shell): SUPABASE_URL, SUPABASE_SERVICE_KEY, R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY and
   R2_SOUNDS_BUCKET. It prints their names when one is missing, never a value. No key is needed for Openverse. */
const fs = require("fs"), path = require("path"), os = require("os"), crypto = require("crypto");
const S = require("../../lib/sounds");

const API = "https://api.openverse.org/v1/audio/";
const MIN_MS = 30 * 1000, MAX_MS = 6 * 60 * 1000, MAX_BYTES = 8 * 1024 * 1024, PAGE_SIZE = 20, LIMIT = 150, PAUSE_MS = 1200;
/* SOUNDS-TIDY 2027-01-01: the artist's limit, how long a run and a kept answer last, and the pages one question may take.
   BEFORE: no artist's limit, no end to a run, nothing kept, and 400 pages of one question. */
const PER_ARTIST = 5, RUN_MS = 6 * 60 * 1000, KEEP_MS = 7 * 24 * 3600 * 1000, PAGES_MAX = 12;
const SOURCES = ["jamendo", "freesound", "wikimedia_audio"];
const TIERS = ["instrumental", "instrumental piano", "instrumental guitar", "instrumental ambient", "instrumental electronic", "instrumental jazz"];

/* why this one may not come in, or null */
function refuse(x) {
  if (!x || typeof x !== "object" || !x.id) return "not a track";
  if (!S.licenseOk(x.license)) return "license " + String(x.license || "missing");
  if (x.category && x.category !== "music") return "not music";
  if (x.mature === true) return "marked sensitive";
  if (!text(x.title) || !text(x.creator)) return "no title or no creator";
  if (!text(x.attribution)) return "no attribution";
  if (!https(x.foreign_landing_url) || !https(x.url)) return "no source page or no file";
  const ms = Number(x.duration);
  if (!(ms > 0)) return "length not known";
  if (ms < MIN_MS) return "shorter than 30 seconds";
  if (ms > MAX_MS) return "longer than 6 minutes";
  if (Number(x.filesize) > MAX_BYTES) return "larger than 8 MB";
  /* SOUNDS-TIDY 2027-01-01: an address that names another kind of file is refused before it is copied. BEFORE: only after. */
  if (/\.(ogg|oga|opus|flac|wav|aiff?|webm|midi?)$/i.test(x.url.split(/[?#]/)[0])) return "not an MP3";
  return null;
}
function text(v) { return typeof v === "string" && v.trim() !== ""; }
function https(v) { return typeof v === "string" && /^https?:\/\/[^\s"'<>]+$/.test(v); }
/* an MP3: its ID3 tag, or an MPEG layer III frame */
function isMp3(b) { return b.length > 1000 && ((b[0] === 0x49 && b[1] === 0x44 && b[2] === 0x33) || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0 && (b[1] & 0x06) === 0x02)); }
function keyFor(x) { return "sounds/" + String(x.id).toLowerCase().replace(/[^a-z0-9-]/g, "") + ".mp3"; }
function rowFor(x, key, at) {
  const c = S.coverFor(x.id);
  return { kind: "library", title: x.title, artist: x.creator, duration_ms: Math.round(Number(x.duration)), r2_key: key, cover_a: c[0], cover_b: c[1], status: "active", created_at: at,
    license: x.license, license_version: x.license_version || null, license_url: x.license_url || null, creator: x.creator, creator_url: x.creator_url || null,
    source: x.source || x.provider || "openverse", source_id: String(x.id), source_url: x.foreign_landing_url, attribution: x.attribution };
}

/* ══ SOUNDS-TIDY 2027-01-01: who is the same artist, what is the same song, and what is instrumental. BEFORE: nothing compared two songs. ══ */
/* letters and digits only, whatever the alphabet; a name of signs alone stays as it is */
function plain(v) { const s = String(v || "").normalize("NFKD").toLowerCase(); return s.replace(/[^\p{L}\p{N}]+/gu, "") || s.trim(); }
const ENDING = /[\s\-\u2013\u2014_:,.|/([]*(?<![\p{L}\p{N}])(instrumentals?|karaoke)(\s+(versions?|mix(es)?|edits?|tracks?|music|songs?|only))?[)\]\s.]*$/iu;
function artistKey(name) { let s = String(name || ""); for (;;) { const t = s.replace(ENDING, ""); if (t === s || !plain(t)) return plain(s); s = t; } }
function pageKey(url) { return https(url) ? url.toLowerCase().replace(/^https?:\/\/(www\.)?/, "").split(/[?#]/)[0].replace(/\/+$/, "") : null; }
const VERSION = "instrumentals?|versions?|remix(?:ed)?|mix|edit(?:ed)?|radio|extended|remaster(?:ed)?|karaoke";
const VERSION_IN_BRACKETS = new RegExp("[(\\[][^()\\[\\]]*(?<![\\p{L}\\p{N}])(?:" + VERSION + ")(?![\\p{L}\\p{N}])[^()\\[\\]]*[)\\]]", "giu");
const VERSION_WORD = new RegExp("(?<![\\p{L}\\p{N}])(?:" + VERSION + ")(?![\\p{L}\\p{N}])", "giu");
/* "Stay", "STAY!", "Stay (Radio Edit)" and "Stay - Instrumental" are one song; a title that is only version words stays as it is */
function titleKey(title) { const t = String(title || ""), s = t.replace(VERSION_IN_BRACKETS, " ").replace(VERSION_WORD, " "); return /[\p{L}\p{N}]/u.test(s) ? plain(s) : plain(t); }
/* 2: its name or its tags say instrumental; 0: they say it is sung; 1: they do not say */
function instrumental(x) {
  const names = String(x.title || "") + " | " + String(x.creator || x.artist || ""), tags = (x.tags || []).map(t => String((t && t.name) || t || "")).concat(x.genres || []);
  const sung = /\b(vocals?|singing|singer|sung|lyrics|rap|a ?cappella)\b/i, says = /\binstrumentals?\b/i;
  if (/\bvocals?\b/i.test(names)) return 0;
  if (says.test(names)) return 2;
  if (tags.some(t => sung.test(t))) return 0;
  return tags.some(t => says.test(t)) ? 2 : 1;
}
/* The songs that are in, each { id, title, creator, creator_url, md5 }, and why another may not join them. */
class Shelf {
  constructor() { this.songs = []; }
  add(x) { this.songs.push({ id: String(x.id), name: artistKey(x.creator), page: pageKey(x.creator_url), title: titleKey(x.title), md5: x.md5 || null }); }
  /* everyone who is this artist: by name or by page, and by the names and pages of those found */
  by(x) {
    const names = new Set([artistKey(x.creator)]), pages = new Set([pageKey(x.creator_url)].filter(Boolean)); let found = [], n = -1;
    while (found.length !== n) { n = found.length; found = this.songs.filter(s => names.has(s.name) || (s.page && pages.has(s.page))); found.forEach(s => { names.add(s.name); if (s.page) pages.add(s.page); }); }
    return found;
  }
  sameFile(md5) { return !!md5 && this.songs.some(s => s.md5 === md5); }
  why(x) {
    if (this.songs.some(s => s.id === String(x.id))) return "already in the library";
    if (this.sameFile(x.md5)) return "the same file is in the library";
    const his = this.by(x), t = titleKey(x.title);
    if (his.some(s => s.title === t)) return "a double: this artist's song is in the library";
    if (his.length >= PER_ARTIST) return "the artist has " + PER_ARTIST + " songs already";
    return null;
  }
}
async function libraryRows(sb) {
  const r = await sb.from("sounds").select("id, title, artist, creator, creator_url, source, source_id, r2_key, status, use_count").eq("kind", "library").order("id", { ascending: true }).limit(1000);
  if (r.error) throw r.error;
  return r.data || [];
}
/* the file's MD5, as R2 keeps it (its ETag); asked once for each file */
async function md5Of(o, key) {
  const m = o.memory.md5 || (o.memory.md5 = {});
  if (!m[key]) { const r = await o.fetch(S.linkFor({ env: o.env, endpoint: o.endpoint }, "HEAD", key), { method: "HEAD" }); const e = r.ok && r.headers && r.headers.get("etag"); if (e) m[key] = e.replace(/[^0-9a-f]/gi, "").toLowerCase(); }
  return m[key] || null;
}
function facts(x) { return { tags: (x.tags || []).map(t => String((t && t.name) || t || "")), genres: x.genres || [] }; }
function throttled(r, body) { const s = Number((/available in (\d+) seconds/.exec(body) || [])[1]); return "Openverse allows no more questions for now" + (s > 0 ? "; ask again in about " + (s > 5400 ? Math.ceil(s / 3600) + " hours" : Math.ceil(s / 60) + " minutes") : "") + ". Run it again then; it carries on from here."; }

/* o = { sb, env, fetch, limit, dryRun, memory, save(), log(line), now(), wait(ms), deadline?, without? }. memory = { pages, sources, facts, md5 },
   what Openverse and R2 answered. Gives { done, why, state: { taken, refused, total } }.
   SOUNDS-TIDY 2027-01-01: it asks each source in turn, instrumental music first. BEFORE: one question for all music, page after page. */
async function run(o) {
  const log = o.log || (() => {}), st = o.state || { taken: [], refused: [] }, M = o.memory, seen = new Set(st.refused.map(t => t.id)), shelf = new Shelf(), gone = new Set(o.without || []);
  M.pages = M.pages || {}; M.facts = M.facts || {};
  const all = (await libraryRows(o.sb)).filter(r => !gone.has(r.id)), known = new Set(all.map(r => String(r.source_id)));
  for (const r of all) shelf.add({ id: r.source_id, title: r.title, creator: r.creator || r.artist, creator_url: r.creator_url, md5: o.dryRun ? null : await md5Of(o, r.r2_key) });
  let total = all.filter(r => r.status === "active").length;
  if (total >= o.limit) return end(null);
  if (!M.sources) {
    const r = await o.fetch(API + "stats/", { headers: { Accept: "application/json" } }), d = r.ok ? await r.json() : null, names = Array.isArray(d) ? d.map(x => x && x.source_name).filter(text) : [];
    M.sources = SOURCES.filter(s => !names.length || names.includes(s)).concat(names.filter(s => !SOURCES.includes(s)).sort()); o.save();
  }
  for (const [q, sure] of TIERS.map(q => [q, true]).concat(TIERS.map(q => [q, false]), [[null, false]])) {
    const open = new Set(M.sources);
    for (let page = 1; page <= PAGES_MAX && open.size; page++) for (const source of M.sources) {
      if (!open.has(source)) continue;
      const got = await ask(q, source, page);
      if (got.stop) return end(got.stop);
      if (!got.list.length) { open.delete(source); continue; }
      for (const x of got.list) {
        if (!x || seen.has(String(x.id)) || known.has(String(x.id))) continue;
        if (sure && instrumental(x) !== 2) continue;   // kept for later, should there be too few instrumentals
        const why = await one(x);
        seen.add(String(x.id));
        if (why === null) { total++; M.facts[x.id] = facts(x); st.taken.push({ id: String(x.id), title: x.title, creator: x.creator, license: x.license, version: x.license_version || null, source: x.source || x.provider, instrumental: instrumental(x) === 2 }); log("took     " + x.license + "  " + (instrumental(x) === 2 ? "instrumental  " : "other  ") + x.title + " by " + x.creator); }
        else { st.refused.push({ id: String(x.id), title: x.title || "", license: x.license || null, why }); log("refused  " + why + "  " + (x.title || "")); }
        o.save();
        if (total >= o.limit) return end(null);
        if (o.deadline && o.now() > o.deadline) return end("Time for a pause. Run it again; it carries on from here.");
      }
    }
  }
  return end("Openverse has no more music to give.");
  function end(why) { st.total = total; o.save(); if (why) log(why); return { done: total >= o.limit, why, state: st }; }

  /* one page of one question, from what was kept or from Openverse */
  async function ask(q, source, page) {
    const k = [q || "any music", source, page].join(" | "), had = M.pages[k];
    if (had && o.now() - had.at < KEEP_MS) return { list: had.list };
    const u = new URL(API), put = (a, b) => u.searchParams.set(a, b);
    put("category", "music"); put("license", S.LICENSES.join(",")); put("source", source); put("length", "short,medium"); if (q) put("q", q); put("page_size", String(PAGE_SIZE)); put("page", String(page));
    const r = await o.fetch(u.toString(), { headers: { Accept: "application/json" } });
    if (r.status === 429) return { stop: throttled(r, r.text ? await r.text() : "") };
    let list = [];
    if (r.ok) { const d = await r.json(); list = Array.isArray(d.results) ? d.results.map(trim) : []; }
    else if (![400, 401, 404].includes(r.status)) return { stop: "Openverse did not answer (" + r.status + "). Run it again." };   // those three: no such page
    M.pages[k] = { at: o.now(), list }; o.save(); await o.wait(PAUSE_MS);
    return { list };
  }
  async function one(x) {
    const no = refuse(x) || shelf.why(x);
    if (no) return no;
    if (o.dryRun) { shelf.add(x); return null; }
    let buf;
    try { buf = await download(o, x.url); } catch (e) { return "the file could not be read (" + e.message + ")"; }
    if (buf === null) return "larger than 8 MB";
    if (!isMp3(buf)) return "not an MP3";
    const md5 = crypto.createHash("md5").update(buf).digest("hex");
    if (shelf.sameFile(md5)) return "the same file is in the library";
    const scan = await S.soundScan({ bytes: buf, title: x.title, artist: x.creator });
    if (scan.scanned && scan.result !== "clear") return "scan: " + scan.result;
    const key = keyFor(x), type = "audio/mpeg";
    const put = await o.fetch(S.linkFor({ env: o.env, endpoint: o.endpoint }, "PUT", key, { "content-type": type }), { method: "PUT", headers: { "content-type": type }, body: buf });
    if (!put.ok) throw new Error("R2 refused the file (" + put.status + "). Check the bucket's name and the key's rights.");
    const ins = await o.sb.from("sounds").insert(rowFor(x, key, new Date(o.now()).toISOString()));
    if (ins.error) throw ins.error;
    shelf.add(Object.assign({}, x, { md5 })); (M.md5 || (M.md5 = {}))[key] = md5;
    return null;
  }
}
function trim(x) { const y = {}; for (const k of ["id", "title", "creator", "creator_url", "license", "license_version", "license_url", "source", "provider", "foreign_landing_url", "url", "attribution", "duration", "category", "filesize", "mature", "genres"]) y[k] = x && x[k]; y.tags = facts(x || {}).tags; return y; }
/* the whole file, or null when it is over the limit (read in pieces, so a huge one is never held) */
async function download(o, url) {
  const r = await o.fetch(url, { redirect: "follow" });
  if (!r.ok) throw new Error(String(r.status));
  if (Number(r.headers && r.headers.get && r.headers.get("content-length")) > MAX_BYTES) return null;
  const parts = []; let n = 0;
  for await (const p of r.body) { n += p.length; if (n > MAX_BYTES) return null; parts.push(Buffer.from(p)); }
  return Buffer.concat(parts);
}

/* SOUNDS-TIDY 2027-01-01: --tidy. The library's own songs, most instrumental first, go back on an empty shelf; one the shelf would
   refuse is taken out: its file from the bucket, then its row. BEFORE: no such thing. Nothing is taken out while any post uses a
   sound, or before every song has been looked up. Members' own sounds and songs already taken down are never touched.
   Gives { done, why, kept, dropped }, each song with its instrumental mark (2, 1 or 0). */
async function tidy(o) {
  const log = o.log || (() => {}), M = o.memory, stop = why => { log(why); return { done: false, why, kept: [], dropped: [] }; };
  M.facts = M.facts || {};
  const used = await o.sb.from("post_sounds").select("post_id").limit(1);
  if (used.error) throw used.error;
  if ((used.data || []).length) return stop("A post uses a sound. Nothing was taken out.");
  const rows = (await libraryRows(o.sb)).filter(r => r.status === "active");
  for (const r of rows) {
    if (!M.facts[r.source_id]) {
      const a = await o.fetch(API + encodeURIComponent(r.source_id) + "/", { headers: { Accept: "application/json" } });
      if (a.status === 429) return stop(throttled(a, a.text ? await a.text() : "") + " Nothing was taken out.");
      if (!a.ok && a.status !== 404) return stop("Openverse did not answer (" + a.status + "). Nothing was taken out; run it again.");
      M.facts[r.source_id] = facts(a.ok ? await a.json() : {}); o.save(); await o.wait(PAUSE_MS);
    }
    r.looks = instrumental(Object.assign({ title: r.title, creator: r.creator || r.artist }, M.facts[r.source_id])); r.md5 = await md5Of(o, r.r2_key);
    if (o.deadline && o.now() > o.deadline) { o.save(); return stop("Time for a pause. Nothing was taken out yet; run it again."); }
  }
  o.save();
  const shelf = new Shelf(), kept = [], out = [], dropped = [];
  rows.sort((a, b) => b.looks - a.looks || (Number(b.use_count) || 0) - (Number(a.use_count) || 0) || (String(a.source_id) < String(b.source_id) ? -1 : 1));
  for (const r of rows) {
    const x = { id: r.source_id, title: r.title, creator: r.creator || r.artist, creator_url: r.creator_url, md5: r.md5 }, why = shelf.why(x);
    if (why === null) { shelf.add(x); kept.push(r); } else out.push(Object.assign(r, { why }));
  }
  const keys = new Set(kept.map(r => r.r2_key));
  for (const r of out) {
    if (!o.dryRun) {
      if (!/^sounds\/[a-z0-9-]+\.mp3$/.test(r.r2_key) || keys.has(r.r2_key)) throw new Error("a file that is not this song's own; nothing more was taken out");
      const d = await o.fetch(S.linkFor({ env: o.env, endpoint: o.endpoint }, "DELETE", r.r2_key), { method: "DELETE" });
      if (!d.ok && d.status !== 404) throw new Error("R2 did not delete the file (" + d.status + ").");
      const w = await o.sb.from("sounds").delete().eq("id", r.id).eq("kind", "library").select("id");
      if (w.error) throw w.error;
      if (M.md5) delete M.md5[r.r2_key];
    }
    dropped.push(r); log((o.dryRun ? "would go  " : "gone      ") + r.why + "  " + r.title + " by " + (r.creator || r.artist)); o.save();
    if (!o.dryRun && o.deadline && o.now() > o.deadline) return { done: false, why: "Time for a pause. Run it again; it carries on from here.", kept, dropped };
  }
  return { done: true, why: null, kept, dropped };
}

async function main() {
  const has = n => process.argv.includes(n), arg = (n, d) => { const i = process.argv.indexOf(n); return i === -1 ? d : process.argv[i + 1]; };
  const dryRun = has("--dry-run"), limit = Number(arg("--limit", String(LIMIT)));
  if (!Number.isInteger(limit) || limit < 1) { console.log("--limit needs a whole number"); process.exit(1); }
  if (has("--after-tidy") && !dryRun) { console.log("--after-tidy is only for --dry-run"); process.exit(1); }
  const file = path.resolve(arg("--state", path.join(os.tmpdir(), "bizforce-sounds.json")));
  try { require("dotenv").config({ path: path.resolve(__dirname, "../../.env") }); } catch (e) { /* the shell's own */ }
  const need = ["SUPABASE_URL", "SUPABASE_SERVICE_KEY"].concat(dryRun && !has("--tidy") ? [] : S.R2_KEYS).filter(k => !process.env[k]);
  if (need.length) { console.log("Missing: " + need.join(", ")); process.exit(1); }
  let memory = {}; try { memory = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { memory = {}; }
  const sb = require("@supabase/supabase-js").createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const save = () => { fs.writeFileSync(file + ".new", JSON.stringify(memory)); fs.renameSync(file + ".new", file); };   // a run cut off while it writes loses nothing
  const o = { sb, env: process.env, fetch: globalThis.fetch, limit, dryRun, memory, save, log: l => console.log(l), now: () => Date.now(), wait: ms => new Promise(f => setTimeout(f, ms)), deadline: Date.now() + RUN_MS };
  if (has("--tidy")) {
    const t = await tidy(o), brief = r => ({ row: r.id, id: r.source_id, title: r.title, creator: r.creator || r.artist, source: r.source, instrumental: r.looks === 2, why: r.why });
    if (t.why && !t.dropped.length) { process.exitCode = 2; return; }
    memory[dryRun ? "tidyTrial" : "tidied"] = { kept: t.kept.map(brief), dropped: (dryRun ? [] : (memory.tidied && memory.tidied.dropped) || []).concat(t.dropped.map(brief)) }; save();
    console.log((dryRun ? "DRY RUN, nothing was taken out. Would keep " : "Kept ") + t.kept.length + ", " + (dryRun ? "would take out " : "took out ") + t.dropped.length + ". The full list: " + file);
    if (!t.done) { console.log(t.why); process.exitCode = 2; }
    return;
  }
  const part = dryRun ? "trial" : "import"; if (dryRun || !memory[part]) memory[part] = { taken: [], refused: [] };
  o.state = memory[part];
  if (has("--after-tidy")) { if (!memory.tidyTrial) { console.log("Run --tidy --dry-run first."); process.exit(1); } o.without = memory.tidyTrial.dropped.map(r => r.row); }
  const r = await run(o);
  console.log((dryRun ? "DRY RUN, nothing was copied or written. Would take " : "Taken ") + r.state.taken.length + ", refused " + r.state.refused.length + ". The library " + (dryRun ? "would hold " : "holds ") + r.state.total + " of " + limit + ". The full list: " + file);
  if (!r.done) process.exitCode = 2;
}
module.exports = { run, tidy, refuse, isMp3, rowFor, keyFor, artistKey, titleKey, instrumental, Shelf, MIN_MS, MAX_MS, MAX_BYTES, LIMIT, PER_ARTIST };
if (require.main === module) main().catch(e => { console.error("Stopped: " + ((e && e.message) || "error") + ". Run it again; it carries on from here."); process.exit(1); });
