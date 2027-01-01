"use strict";
/* MUSIC 2026-12-31: FILLS THE BIZFORCE SOUNDS LIBRARY. BEFORE: no such script. Nothing runs this by itself; the owner does, once
   migration 245 is applied and the R2 bucket is there.

     node scripts/sounds/import.js --dry-run      asks Openverse, says what it would take and refuse; copies and writes nothing
     node scripts/sounds/import.js                takes up to 150 sounds, one at a time. Stopped or cut off, run it again: it carries on
     [--limit <n>]    how many sounds to take in all, 150 when not given
     [--state <file>] where it keeps its place and its report (the system's temp folder)

   WHAT GETS IN. Music from Openverse licensed CC0 or CC BY, and nothing else: it asks for those two only, and then reads each
   answer's license again itself (lib/sounds.js licenseOk), because a wrong license here would be BizForce's fault. Migration 245
   refuses anything else a third time. 30 seconds to 6 minutes, at most 8 MB, an MP3 (every phone plays it). Each file is COPIED
   into the owner's bucket, never linked; every license field is saved exactly as Openverse gives it, and a track with no creator
   or no attribution is refused, because it could not be credited.

   Needs in .env (or the shell): SUPABASE_URL, SUPABASE_SERVICE_KEY, R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY and
   R2_SOUNDS_BUCKET. It prints their names when one is missing, never a value. No key is needed for Openverse. */
const fs = require("fs"), path = require("path"), os = require("os");
const S = require("../../lib/sounds");

const API = "https://api.openverse.org/v1/audio/";
const MIN_MS = 30 * 1000, MAX_MS = 6 * 60 * 1000, MAX_BYTES = 8 * 1024 * 1024, PAGE_SIZE = 20, LIMIT = 150, PAGES_MAX = 400, PAUSE_MS = 1200;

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

/* o = { sb, env, fetch, limit, dryRun, state, save(state), log(line), now(), wait(ms), deadline? }. state = { page, taken: [], refused: [] } */
async function run(o) {
  const st = o.state, seen = new Set(st.taken.concat(st.refused).map(t => t.id)), log = o.log || (() => {});
  while (st.taken.length < o.limit && st.page <= PAGES_MAX) {
    const u = new URL(API);
    u.searchParams.set("category", "music"); u.searchParams.set("license", S.LICENSES.join(",")); u.searchParams.set("page_size", String(PAGE_SIZE)); u.searchParams.set("page", String(st.page));
    const r = await o.fetch(u.toString(), { headers: { Accept: "application/json" } });
    if (r.status === 429) { o.save(st); return stop("Openverse asked for a pause. Run it again later; it carries on from here."); }
    if (r.status === 404 || r.status === 400 || r.status === 401) { o.save(st); return stop("Openverse has no more pages to give (" + r.status + ")."); }
    if (!r.ok) { o.save(st); return stop("Openverse did not answer (" + r.status + "). Run it again."); }
    const d = await r.json(), list = Array.isArray(d.results) ? d.results : [];
    if (!list.length) { o.save(st); return stop("Openverse has no more music to give."); }
    for (const x of list) {
      if (st.taken.length >= o.limit) break;
      if (!x || seen.has(String(x.id))) continue;
      const why = await one(x);
      seen.add(String(x.id));
      if (why === null) { st.taken.push({ id: String(x.id), title: x.title, creator: x.creator, license: x.license, version: x.license_version || null }); log("took     " + x.license + "  " + x.title + " by " + x.creator); }
      else { st.refused.push({ id: String(x.id), title: x.title || "", license: x.license || null, why }); log("refused  " + why + "  " + (x.title || "")); }
      o.save(st);
      if (o.deadline && o.now() > o.deadline) return stop("Time for a pause. Run it again; it carries on from here.");
    }
    if (st.taken.length < o.limit) { st.page++; o.save(st); await o.wait(PAUSE_MS); }
  }
  return { done: st.taken.length >= o.limit, why: null, state: st };
  function stop(why) { log(why); return { done: false, why, state: st }; }

  async function one(x) {
    const no = refuse(x);
    if (no) return no;
    const src = x.source || x.provider || "openverse";
    const had = await o.sb.from("sounds").select("id").eq("source", src).eq("source_id", String(x.id)).maybeSingle();
    if (had.error) throw had.error;
    if (had.data) return "already in the library";
    if (o.dryRun) return null;
    let buf;
    try { buf = await download(o, x.url); } catch (e) { return "the file could not be read (" + e.message + ")"; }
    if (buf === null) return "larger than 8 MB";
    if (!isMp3(buf)) return "not an MP3";
    const scan = await S.soundScan({ bytes: buf, title: x.title, artist: x.creator });
    if (scan.scanned && scan.result !== "clear") return "scan: " + scan.result;
    const key = keyFor(x), type = "audio/mpeg";
    const put = await o.fetch(S.linkFor({ env: o.env, endpoint: o.endpoint }, "PUT", key, { "content-type": type }), { method: "PUT", headers: { "content-type": type }, body: buf });
    if (!put.ok) throw new Error("R2 refused the file (" + put.status + "). Check the bucket's name and the key's rights.");
    const ins = await o.sb.from("sounds").insert(rowFor(x, key, new Date(o.now()).toISOString()));
    if (ins.error) throw ins.error;
    return null;
  }
}
/* the whole file, or null when it is over the limit (read in pieces, so a huge one is never held) */
async function download(o, url) {
  const r = await o.fetch(url, { redirect: "follow" });
  if (!r.ok) throw new Error(String(r.status));
  if (Number(r.headers && r.headers.get && r.headers.get("content-length")) > MAX_BYTES) return null;
  const parts = []; let n = 0;
  for await (const p of r.body) { n += p.length; if (n > MAX_BYTES) return null; parts.push(Buffer.from(p)); }
  return Buffer.concat(parts);
}

async function main() {
  const arg = (n, d) => { const i = process.argv.indexOf(n); return i === -1 ? d : process.argv[i + 1]; };
  const dryRun = process.argv.includes("--dry-run"), limit = Number(arg("--limit", String(LIMIT)));
  if (!Number.isInteger(limit) || limit < 1) { console.log("--limit needs a whole number"); process.exit(1); }
  const file = path.resolve(arg("--state", path.join(os.tmpdir(), dryRun ? "bizforce-sounds-dry-run.json" : "bizforce-sounds-import.json")));
  try { require("dotenv").config({ path: path.resolve(__dirname, "../../.env") }); } catch (e) { /* the shell's own */ }
  const need = ["SUPABASE_URL", "SUPABASE_SERVICE_KEY"].concat(dryRun ? [] : S.R2_KEYS).filter(k => !process.env[k]);
  if (need.length) { console.log("Missing: " + need.join(", ")); process.exit(1); }
  let state = null; if (!dryRun) try { state = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { state = null; }
  const sb = require("@supabase/supabase-js").createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const r = await run({ sb, env: process.env, fetch: globalThis.fetch, limit, dryRun, state: state || { page: 1, taken: [], refused: [] },
    save: s => fs.writeFileSync(file, JSON.stringify(s, null, 1)), log: l => console.log(l), now: () => Date.now(), wait: ms => new Promise(f => setTimeout(f, ms)) });
  console.log((dryRun ? "DRY RUN, nothing was copied or written. Would take " : "Taken ") + r.state.taken.length + " of " + limit + ", refused " + r.state.refused.length + ". The full list: " + file);
  if (!r.done) process.exitCode = 2;
}
module.exports = { run, refuse, isMp3, rowFor, keyFor, MIN_MS, MAX_MS, MAX_BYTES, LIMIT };
if (require.main === module) main().catch(e => { console.error("Stopped: " + ((e && e.message) || "error") + ". Run it again; it carries on from here."); process.exit(1); });
