"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   POST RETENTION (P2-3, Nov 20 2026), a step of the 04:45 UTC chain, claimed
   through job_runs post_retention. Never throws.

   1. BODIES of removed posts (by their author or by moderation) are emptied
      BODY_PURGE_DAYS (90) after removed_at; bodies of comments moderation
      removed become "[removed]" 90 days after the decision (moderation_queue
      decided_at). Not while an OPEN report (content_reports status open) or a
      live copyright notice (received, removed or countered) holds the item.
   2. PHOTOS of a removed post are released PHOTO_RELEASE_DAYS (30) after
      removed_at: its post_media rows are deleted, so the files follow the media
      library's own rules again (the member may delete them there). Not while a
      report or notice holds the post.
   3. post_share_days rows older than SHARE_DAYS_KEEP (30) are deleted. Their
      share stays counted on the post: migration 194's trigger takes one off
      for each deleted row, so the step adds them back.
   4. NAMED (Nov 30 2026, CB6, migration 214): CLIPS of a removed video post. Its clip and poster files are deleted
      (lib/postVideos.js deleteClipFiles, which records video_files_deleted_at): a post its author deleted, as soon as no
      report or notice holds it (the delete itself removes them when nothing does); a post moderation removed,
      PHOTO_RELEASE_DAYS after removed_at, as its photos are released. Only when the server passes Storage (deps.storage).
   ══════════════════════════════════════════════════════════════════════════ */
const JOB_NAME = "post_retention";
const BODY_PURGE_DAYS = 90;
const PHOTO_RELEASE_DAYS = 30;
const SHARE_DAYS_KEEP = 30;
const BATCH = 500;
const REMOVED_COMMENT_BODY = "[removed]";
const HOLDING_NOTICES = ["received", "removed", "countered"];
const DAY = 86400000;

function daysAgo(nowIso, days) { return new Date(Date.parse(nowIso) - days * DAY).toISOString(); }

/* Of these ids of one type, those an open report or a live copyright notice holds. */
async function heldAmong(sb, type, ids) {
  var held = new Set();
  if (!ids.length) return held;
  var r = await Promise.all([
    sb.from("content_reports").select("object_id").eq("object_type", type).in("object_id", ids).eq("status", "open"),
    sb.from("copyright_notices").select("object_id").eq("object_type", type).in("object_id", ids).in("status", HOLDING_NOTICES)
  ]);
  if (r[0].error) throw r[0].error;
  if (r[1].error) throw r[1].error;
  (r[0].data || []).concat(r[1].data || []).forEach(function (x) { if (x && ids.indexOf(x.object_id) !== -1) held.add(x.object_id); });
  return held;
}

async function purgePostBodies(sb, nowIso) {
  var r = await sb.from("posts").select("id").eq("status", "removed").lt("removed_at", daysAgo(nowIso, BODY_PURGE_DAYS)).neq("body", "").limit(BATCH);
  if (r.error) throw r.error;
  var ids = (r.data || []).map(function (x) { return x.id; });
  var held = await heldAmong(sb, "post", ids);
  var due = ids.filter(function (id) { return !held.has(id); });
  if (!due.length) return { purged: 0, held: held.size };
  var u = await sb.from("posts").update({ body: "" }).in("id", due).eq("status", "removed").select("id");
  if (u.error) throw u.error;
  return { purged: (u.data || []).length, held: held.size };
}

async function purgeCommentBodies(sb, nowIso) {
  var q = await sb.from("moderation_queue").select("object_id").eq("object_type", "comment").eq("state", "removed")
    .lt("decided_at", daysAgo(nowIso, BODY_PURGE_DAYS)).limit(BATCH);
  if (q.error) throw q.error;
  var ids = (q.data || []).map(function (x) { return x.object_id; });
  if (!ids.length) return { purged: 0, held: 0 };
  var c = await sb.from("post_comments").select("id").in("id", ids).eq("status", "removed").neq("body", REMOVED_COMMENT_BODY);
  if (c.error) throw c.error;
  var found = (c.data || []).map(function (x) { return x.id; });
  var held = await heldAmong(sb, "comment", found);
  var due = found.filter(function (id) { return !held.has(id); });
  if (!due.length) return { purged: 0, held: held.size };
  var u = await sb.from("post_comments").update({ body: REMOVED_COMMENT_BODY }).in("id", due).eq("status", "removed").select("id");
  if (u.error) throw u.error;
  return { purged: (u.data || []).length, held: held.size };
}

async function releasePhotos(sb, nowIso) {
  var r = await sb.from("posts").select("id").eq("status", "removed").lt("removed_at", daysAgo(nowIso, PHOTO_RELEASE_DAYS)).limit(BATCH);
  if (r.error) throw r.error;
  var ids = (r.data || []).map(function (x) { return x.id; });
  if (!ids.length) return { released: 0, held: 0 };
  var held = await heldAmong(sb, "post", ids);
  var due = ids.filter(function (id) { return !held.has(id); });
  if (!due.length) return { released: 0, held: held.size };
  var d = await sb.from("post_media").delete().in("post_id", due).select("post_id");
  if (d.error) throw d.error;
  return { released: (d.data || []).length, held: held.size };
}

/* The old daily share rows go; the trigger took one share off each post per row, so they are added back. */
async function dropOldShareDays(sb, nowIso) {
  var cutoff = daysAgo(nowIso, SHARE_DAYS_KEEP).slice(0, 10);
  var d = await sb.from("post_share_days").delete().lt("day", cutoff).select("post_id");
  if (d.error) throw d.error;
  var per = {};
  (d.data || []).forEach(function (x) { per[x.post_id] = (per[x.post_id] || 0) + 1; });
  var restored = 0;
  for (var id of Object.keys(per)) {
    var p = await sb.from("posts").select("share_count").eq("id", id).maybeSingle();
    if (p.error) throw p.error;
    if (!p.data) continue;
    var u = await sb.from("posts").update({ share_count: (Number(p.data.share_count) || 0) + per[id] }).eq("id", id);
    if (u.error) throw u.error;
    restored += per[id];
  }
  return { deleted: (d.data || []).length, restored: restored };
}

/* NAMED (Nov 30 2026, CB6): step 4. deps = { supabase, storage, release, queueDeletion }. */
async function deleteRemovedClips(deps, nowIso) {
  var sb = deps.supabase;
  var r = await sb.from("posts").select("id, status, removed_at, removed_reason, video_path, video_poster_path, video_files_deleted_at").eq("status", "removed")
    .not("video_path", "is", null).is("video_files_deleted_at", null).limit(BATCH);
  if (r.error) throw r.error;
  var cutoff = daysAgo(nowIso, PHOTO_RELEASE_DAYS);
  var rows = (r.data || []).filter(function (p) { return p.removed_reason === "author" || (p.removed_at && p.removed_at < cutoff); });
  if (!rows.length) return { deleted: 0, held: 0 };
  var held = await heldAmong(sb, "post", rows.map(function (p) { return p.id; }));
  var PV = require("./postVideos"), deleted = 0;
  var vd = { sb: sb, storage: deps.storage, now: function () { return nowIso; }, release: deps.release || function () { return null; }, queueDeletion: deps.queueDeletion || null };
  for (var i = 0; i < rows.length; i++) {
    if (held.has(rows[i].id)) continue;
    if ((await PV.deleteClipFiles(vd, rows[i])).deleted) deleted++;
  }
  return { deleted: deleted, held: held.size };
}

/* NAMED (Nov 30 2026, CB6): 5. CLIPS NEVER POSTED. The composer uploads a clip and its preview picture before Post (the board
   CB6Shrinking), so a member who leaves, or chooses another clip, leaves files no post names. Each day, files under
   bf-public/post-video/ older than UNPOSTED_HOURS that no post names (video_path or video_poster_path, whatever the post's
   status) are deleted and the account's storage released; at most SWEEP_MAX a day. A file Storage refuses to delete goes to
   the deletion queue. */
var UNPOSTED_HOURS = 24, SWEEP_MAX = 500, SWEEP_FOLDERS = 500;
async function sweepUnpostedClips(deps, nowIso) {
  var sb = deps.supabase, PV = require("./postVideos"), bucket = deps.storage.from(PV.BUCKET);
  var cutoff = Date.parse(nowIso) - UNPOSTED_HOURS * 3600 * 1000;
  var top = await bucket.list(PV.FOLDER, { limit: SWEEP_FOLDERS });
  if (top.error) throw top.error;
  var old = [];
  var folders = (top.data || []).filter(function (f) { return f && !f.id && /^[0-9a-f-]{36}$/.test(f.name); });
  for (var i = 0; i < folders.length && old.length < SWEEP_MAX; i++) {
    var inner = await bucket.list(PV.FOLDER + "/" + folders[i].name, { limit: 1000 });
    if (inner.error) throw inner.error;
    (inner.data || []).forEach(function (f) {
      var at = Date.parse(f && (f.created_at || f.updated_at) || "");
      if (f && f.id && isFinite(at) && at < cutoff && old.length < SWEEP_MAX) old.push(PV.FOLDER + "/" + folders[i].name + "/" + f.name);
    });
  }
  if (!old.length) return { swept: 0 };
  var named = new Set();
  for (var k = 0; k < old.length; k += 100) {
    var part = old.slice(k, k + 100);
    var a = await sb.from("posts").select("video_path").in("video_path", part);
    if (a.error) throw a.error;
    var b = await sb.from("posts").select("video_poster_path").in("video_poster_path", part);
    if (b.error) throw b.error;
    (a.data || []).forEach(function (r) { named.add(r.video_path); });
    (b.data || []).forEach(function (r) { named.add(r.video_poster_path); });
  }
  var gone = old.filter(function (p) { return !named.has(p); });
  if (!gone.length) return { swept: 0 };
  var rm = await bucket.remove(gone);
  if (rm && rm.error) {
    if (typeof deps.queueDeletion === "function") await deps.queueDeletion(gone.map(function (p) { return { bucket: PV.BUCKET, path: p }; }), rm.error);
    return { swept: 0, queued: gone.length };
  }
  for (var j = 0; j < gone.length; j++) { if (typeof deps.release === "function") { try { await deps.release(PV.BUCKET, gone[j]); } catch (e) { /* counted again by the nightly storage count */ } } }
  return { swept: gone.length };
}

async function tick(deps) {
  var sb = deps.supabase, nowIso = (deps.now ? deps.now() : new Date()).toISOString();
  try {
    var claimed = await deps.claimDailyJob(sb, JOB_NAME, nowIso.slice(0, 10), nowIso);
    if (!claimed) return { claimed: false };
    var out = { claimed: true };
    var err = null;
    var steps = [["posts", purgePostBodies], ["comments", purgeCommentBodies], ["photos", releasePhotos], ["shares", dropOldShareDays]];
    if (deps.storage) steps.push(["clips", function (x, at) { return deleteRemovedClips(deps, at); }]);   // NAMED (Nov 30 2026, CB6)
    if (deps.storage) steps.push(["unposted", function (x, at) { return sweepUnpostedClips(deps, at); }]);   // NAMED (Nov 30 2026, CB6)
    for (var i = 0; i < steps.length; i++) {
      try { out[steps[i][0]] = await steps[i][1](sb, nowIso); } catch (e) { err = err || e; out[steps[i][0]] = null; }
    }
    await sb.from("job_runs").update({ finished_at: new Date().toISOString(), last_error: err ? String(err.code || err.message || "error").slice(0, 200) : null }).eq("job_name", JOB_NAME);
    console.log("[PostRetention] " + JSON.stringify(out) + (err ? " (with an error: " + (err.code || "error") + ")" : ""));
    return out;
  } catch (e) {
    console.error("[PostRetention] run error: " + ((e && e.code) || "error"));
    return null;
  }
}

module.exports = { JOB_NAME, BODY_PURGE_DAYS, PHOTO_RELEASE_DAYS, SHARE_DAYS_KEEP, BATCH, REMOVED_COMMENT_BODY, HOLDING_NOTICES,
  heldAmong, purgePostBodies, purgeCommentBodies, releasePhotos, dropOldShareDays, tick,
  deleteRemovedClips, sweepUnpostedClips, UNPOSTED_HOURS, SWEEP_MAX };   // NAMED (Nov 30 2026, CB6)
