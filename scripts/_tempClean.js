"use strict";
/* ════════════════════════════════════════════════════════════════════════
   _tempClean.js — NAMED (Dec 10 2026, BZC): the temporary folders the checks
   make (headless Chrome profiles, scratch folders) are deleted when the check
   finishes. Before this, a profile a check could not delete at once (Chrome
   still held a file) or never deleted (browserCheckPhone) stayed in Temp:
   PC-CHECK found 2,189 bf-phone-* folders, about 134 GB.

     track(dir, proc)   remember a folder (and the Chrome process using it)
     remove(dir, proc)  close that Chrome if it is still open, then delete the
                        folder, with short retries while Windows still holds a
                        file (EBUSY, EPERM, ENOTEMPTY, EACCES); if it still
                        cannot go: one warning line with its path, and the
                        check carries on (a check never fails for this)
     sweepStale(prefix) at the start of a check, its own folders left by a hard
                        kill: a Chrome profile no Chrome holds (its lockfile can
                        be deleted; Chrome keeps it locked while it runs) once
                        it is 2 minutes old; a scratch folder once it is 3 hours
                        old (no run lasts that long)

   Every folder still tracked is removed when the process ends: after a pass,
   a failure, process.exit, an uncaught error, Ctrl+C (SIGINT) or SIGTERM
   (handled here: the folders removed, then exit 130 or 143). A hard kill
   (Windows TerminateProcess, as a runner's timeout does) runs no handler;
   sweepStale clears that on the check's next run.
   ════════════════════════════════════════════════════════════════════════ */
const fs = require("fs"), os = require("os"), path = require("path");

const TRACKED = new Map();
const RETRY = /^(EBUSY|EPERM|ENOTEMPTY|EACCES)$/;
const STALE_HOURS = 3;

function pause(ms) {   // synchronous, so it also works inside the "exit" handler
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch (e) { const t = Date.now() + ms; while (Date.now() < t) { /* wait */ } }
}

function track(dir, proc) { if (dir) TRACKED.set(dir, proc || null); return dir; }

function remove(dir, proc) {
  if (!dir) return true;
  const p = proc || TRACKED.get(dir);
  TRACKED.delete(dir);
  if (p && p.exitCode === null && p.signalCode === null) { try { p.kill(); } catch (e) { /* gone */ } }
  let last = null;
  for (let i = 0; i < 12; i++) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      if (!fs.existsSync(dir)) return true;
    } catch (e) { last = e; if (!RETRY.test(e.code || "")) break; }
    pause(i < 4 ? 150 : 400);
  }
  console.log("WARNING  could not delete the temporary folder " + dir + (last ? " (" + (last.code || last.message) + ")" : "") + "; the check carries on");
  return false;
}

function removeAll() { for (const [d, p] of Array.from(TRACKED)) remove(d, p); }

function sweepStale(prefix, hours) {
  if (!prefix) return 0;
  const tmp = os.tmpdir(), cut = Date.now() - (hours || STALE_HOURS) * 3600e3;
  let names = [], n = 0;
  try { names = fs.readdirSync(tmp); } catch (e) { return 0; }
  for (const name of names) {
    if (!name.startsWith(prefix)) continue;
    const dir = path.join(tmp, name);
    let st; try { st = fs.statSync(dir); } catch (e) { continue; }
    if (!st.isDirectory() || TRACKED.has(dir)) continue;
    // a Chrome profile: Chrome keeps its "lockfile" open while it runs (Windows refuses to delete it), so a lockfile that can be
    // deleted means no Chrome uses the profile; it goes once it is 2 minutes old (a run that was hard-killed, as a timeout does)
    const lock = path.join(dir, "lockfile"), chromeProfile = ["lockfile", "DevToolsActivePort", "Local State", "Default"].some(f => fs.existsSync(path.join(dir, f)));
    if (chromeProfile) {
      if (Date.now() - st.mtimeMs < 120e3) continue;
      try { fs.rmSync(lock, { force: true }); } catch (e) { continue; }   // still held: a Chrome uses it
    } else if (st.mtimeMs > cut) continue;
    if (remove(dir, null)) n++;
  }
  return n;
}

if (!process.__bfTempClean) {
  process.__bfTempClean = true;
  process.on("exit", removeAll);
  for (const [sig, code] of [["SIGINT", 130], ["SIGTERM", 143]]) process.on(sig, () => { removeAll(); process.exit(code); });
}

module.exports = { track, remove, removeAll, sweepStale, TRACKED, STALE_HOURS };
