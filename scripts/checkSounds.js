"use strict";
/* checkSounds.js - MUSIC 2026-12-31: music and sounds (lib/sounds.js, scripts/sounds/import.js, migration 245), on the server. BEFORE: none.
   An in-memory database, a stand-in Openverse and a stand-in R2; no network, no model, no live rows. What a member sees and hears is
   checkSoundsPages.js. MUTATE=<name> or MUTATE=all applies mutations in memory. */
const L = require("./_snhLoad"), { memDb } = require("./_p23Db");
const SO = "lib/sounds.js", PO = "lib/posts.js", LR = "lib/liveRoom.js", SF = "lib/safety.js", MO = "lib/moderation.js", SC = "lib/schemaCheck.js", IM = "scripts/sounds/import.js", SRV = "server.js", MIG = "supabase/migrations/245_sounds.sql";
const id = n => "0000000" + n + "-0000-4000-8000-00000000000" + n, sid = n => "a000000" + n + "-0000-4000-8000-00000000000" + n, pid = n => "b000000" + n + "-0000-4000-8000-00000000000" + n;
const ME = id(1), FAN = id(2), THIEF = id(3), FREE = id(4), OWNER = id(5), LIVE = id(7), T1 = id(8), T2 = id(9), BASE = "https://db.example.test", FILE = BASE + "/storage/v1/object/public/bf-public/music/" + ME + "/loop.mp3";
const MUTATIONS = {
  "switch-loose": [[SO, `env.ENABLE_SOUNDS === "true"`, `env.ENABLE_SOUNDS !== "false"`]],
  "posts-when-off": [[SO, `  if (!enabled(deps.env)) return null;\n  var ids`, `  var ids`]],
  "composer-always": [[PO, `sounds: require("./sounds").enabled(deps.env) || undefined`, `sounds: true`]],
  "live-flag-always": [[LR, `if (require("./sounds").enabled(deps.env)) { flags.sounds`, `{ flags.sounds`]],
  "license-by-sa": [[SO, `const LICENSES = ["cc0", "by"];`, `const LICENSES = ["cc0", "by", "by-sa"];`]],
  "license-loose": [[SO, `return LICENSES.indexOf(code) !== -1; }`, `return LICENSES.some(function (l) { return String(code).toLowerCase().indexOf(l) === 0; }); }`]],
  "import-trusts": [[IM, `  if (!S.licenseOk(x.license)) return "license " + String(x.license || "missing");\n`, ``]],
  "import-too-big": [[IM, `if (n > MAX_BYTES) return null;`, ``], [IM, `  if (Number(r.headers && r.headers.get && r.headers.get("content-length")) > MAX_BYTES) return null;\n`, ``]],
  "import-too-long": [[IM, `  if (ms > MAX_MS) return "longer than 6 minutes";\n`, ``]],
  "import-too-short": [[IM, `  if (ms < MIN_MS) return "shorter than 30 seconds";\n`, ``]],
  "import-no-credit": [[IM, `  if (!text(x.attribution)) return "no attribution";\n`, ``]],
  "import-any-file": [[IM, `if (!isMp3(buf)) return "not an MP3";`, ``]],
  "import-again": [[IM, `if (had.data) return "already in the library";`, ``]],
  "import-dry-writes": [[IM, `    if (o.dryRun) return null;\n`, ``]],
  "import-links-source": [[IM, `r2_key: key,`, `r2_key: x.url,`]],
  "list-shows-nd": [[SO, `(r.kind === "library" && licenseOk(r.license))`, `r.kind === "library"`], [SO, `.eq("status", "active").in("license", LICENSES);`, `.eq("status", "active");`]],
  "mine-anyones": [[SO, `.eq("kind", "original").eq("owner_id", userId)`, `.eq("kind", "original")`], [SO, `(r.data || []).filter(function (x) { return x.owner_id === userId; })`, `r.data`]],
  "use-anyones": [[SO, `    if (got.row.kind === "original" && got.row.owner_id !== userId) return fail(403, MESSAGES.notYours, "not_yours", { field: "sound" });\n`, ``]],
  "start-past": [[SO, `if (!isInt(w.start_ms, 0, Math.max(0, Number(got.row.duration_ms) - 1)))`, `if (!(w.start_ms > -1))`]],
  "volume-any": [[SO, `if (!isInt(w.clip_volume, 0, 100) || !isInt(w.music_volume, 0, 100))`, `if (false)`]],
  "on-a-photo": [[SO, `if (!body.video || body.kind !== "video") return`, `if (false) return`]],
  "removed-stays": [[SO, `return r && r.status === "active" &&`, `return r &&`]],
  "hidden-stays": [[SO, `return list.filter(function (r) { return !hidden.has(r.id); });`, `return list;`]],
  "notice-nothing": [[MO, `  if (row.object_type === "sound") applied = await require("./sounds").applyDecision(sb, row, state);\n`, ``]],
  "restore-nothing": [[SF, `      if (n.object_type === "sound") await require("./sounds").restored(sb, n.object_id);`, `      `]],
  "live-plays-on": [[SO, `  if (state !== "kept") gone(s.id);\n`, ``]],
  "profile-plays-on": [[SO, `return list.filter(function (t) { return !bad.has(t.id); });`, `return list;`]],
  "edit-revives": [[SO, `if (had.data.status === "removed" && had.data.removed_reason !== "owner") return;`, ``]],
  "no-credit": [[SO, `license_label: licenseLabel(row),`, `license_label: "",`]],
  "no-artist": [[SO, `artist: row.artist || row.creator || "",`, `artist: "",`]],
  "not-reportable": [[SF, `"live", "review", "sound"];   // MUSIC`, `"live", "review"];   // MUSIC`]],
  "link-not-read": [[SF, `  if (m) return { object_type: "sound", key: m[1].toLowerCase() };\n`, ``]],
  "rights-skipped": [[SO, `  if (body.rights_confirmed !== true) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });\n  await soundScan`, `  await soundScan`]],
  "rights-truthy": [[SO, `  if (body.rights_confirmed !== true) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });\n  await soundScan`, `  if (!body.rights_confirmed) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });\n  await soundScan`]],
  "edit-rights-skipped": [[SO, `    if (body.rights_confirmed !== true) return fail(400, MESSAGES.rights, "rights", { field: "rights_confirmed" });\n    patch`, `    patch`]],
  "sound-without-box": [[SO, `if (!(t.use_as_sound === true && t.rights_confirmed_at))`, `if (false)`]],
  "foreign-file": [[SO, `if (!(ms > 0) || !ownFile(deps.env, t.audio_url)) return;`, `if (!(ms > 0)) return;`], [SO, `ownFile(deps.env, t.data.audio_url)`, `httpsUrl(t.data.audio_url)`]],
  "before-245-fails": [[SO, `  if (r.error && missingSchema(r.error)) r = await deps.sb.from("bf_music_tracks").insert(dropNew(row)).select("*").single();\n`, ``]],
  "live-original": [[SO, `    if (got.row.kind !== "library") return fail(403, MESSAGES.liveLibrary, "library_only");\n`, ``]],
  "live-anyone": [[LR, `    if (s.host_id !== userId) return fail(403, S.MESSAGES.liveHost, "not_host");\n`, ``]],
  "live-free": [[LR, `    if ((await tierOf(deps, userId)) !== "member") return fail(403, S.MESSAGES.liveMembers, "members_only");\n`, ``]],
  "live-silent": [[LR, `if ((was && was.id) !== (now && now.id)) publish(`, `if (false) publish(`]],
  "asked-when-off": [[SC, `((table === "sounds" || table === "post_sounds") && !require("./sounds").enabled(env))`, `false`]],
  "scan-pretends": [[SO, `return { scanned: false, result: "not scanned" };`, `return { scanned: true, result: "clear" };`]],
  "count-stuck": [[SO, `.update({ use_count: c.count })`, `.update({ use_count: 0 })`]],
  "grid-private": [[PO, `p.kind === "video" && p.video_path && p.audience === "public"`, `p.kind === "video" && p.video_path`]],
  "route-open": [[SRV, `app.get("/api/sounds/mine", requireAuth, `, `app.get("/api/sounds/mine", `]],
  "sql-license": [[MIG, `license IN ('cc0', 'by')`, `license IN ('cc0', 'by', 'by-nc')`]],
  "sql-null-hole": [[MIG, `(license IS NOT NULL AND r2_key IS NOT NULL`, `(r2_key IS NOT NULL`]],
  "sql-no-rls": [[MIG, `ALTER TABLE public.post_sounds ENABLE ROW LEVEL SECURITY;`, ``]],
  "sql-loses-live": [[MIG, `'review','live','sound'`, `'review','sound'`]]
};
const mp3 = n => { const b = Buffer.alloc(n || 5000); b.write("ID3"); return b; };
const body = (...parts) => ({ [Symbol.asyncIterator]: async function* () { for (const p of parts) yield p; } });
/* the script, with its lib from the same mutated world */
function script(W) { const Module = require("module"), path = require("path"), file = path.join(__dirname, "sounds/import.js"), m = new Module(file, module); m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file)); const real = m.require.bind(m); m.require = n => n === "../../lib/sounds" ? W.load(SO) : real(n); m._compile(W.text(IM), file); return m.exports; }

async function suite(W, check) {
  const S = W.load(SO), P = W.load(PO), R = W.load(LR), M = W.load(MO), F = W.load(SF), srv = W.text(SRV), mig = W.text(MIG), bare = mig.replace(/--.*$/gm, ""), I = script(W);
  let clock = Date.parse("2026-12-31T18:00:00.000Z"); const iso = () => new Date(clock).toISOString(), people = [ME, FAN, THIEF, FREE, OWNER];
  const lib = (n, title, creator, license, more) => Object.assign({ id: sid(n), kind: "library", title, artist: creator, duration_ms: 154000, r2_key: "sounds/" + n + ".mp3", status: "active", removed_reason: null, use_count: 0, license, license_version: license === "by" ? "4.0" : "1.0", license_url: "https://creativecommons.org/licenses/by/4.0/", creator, source: "jamendo", source_id: "ov" + n, source_url: "https://www.jamendo.com/track/" + n, attribution: '"' + title + '" by ' + creator + " is licensed under CC.", owner_id: null, track_id: null, created_at: iso() }, more);
  const post = (n, who, more) => Object.assign({ id: pid(n), author_id: who, kind: "video", body: "x", audience: "public", status: "published", video_path: who + "/c" + n + ".mp4", video_poster_path: who + "/c" + n + ".jpg", video_duration_s: 12, intent: "share", category: "music", created_at: new Date(clock - n * 60000).toISOString() }, more);
  const db = memDb({ users: people.map(u => ({ id: u, role: u === OWNER ? "admin" : "user", email_verified: true, email_verified_at: iso(), banned_at: null })), bf_profiles: people.map((u, i) => ({ user_id: u, username: "m" + (i + 1), display_name: "Member " + (i + 1) })), profiles: [], categories: [{ id: 1, slug: "music", name: "Music", active: true, sort_order: 1 }],
    sounds: [lib(1, "Night Drive", "Kale Ortiz", "by"), lib(2, "Morning Tea", "Juniper Hale", "cc0"), lib(3, "Share Alike", "Somebody", "by-sa"), lib(4, "Not For Money", "Somebody", "by-nc")], post_sounds: [], posts: [], bf_music_tracks: [{ id: T2, user_id: ME, title: "Old", audio_url: FILE, sort_order: 0 }], follows: [], member_blocks: [], member_mutes: [], post_media: [], post_likes: [], post_saves: [], moderation_queue: [], content_reports: [], copyright_notices: [], notifications: [], moderation_logs: [], job_runs: [],
    live_streams: [{ id: LIVE, host_id: ME, title: "Tonight", state: "live", audience: "public", ended_by: null, started_at: iso() }], live_comments: [], live_comment_mutes: [], marketplace_listings: [] }, { now: iso });
  const rows = t => db.t[t] || [], sb = db.client, keys = { R2_ACCOUNT_ID: "acct", R2_ACCESS_KEY_ID: "stub", R2_SECRET_ACCESS_KEY: "stub", R2_SOUNDS_BUCKET: "sounds-bucket", R2_LIVE_BUCKET: "stub" };
  const PV = W.load("lib/postVideos.js"); let clips = 0; PV.checkClip = async () => { clips++; return { fields: { video_path: ME + "/new" + clips + ".mp4", video_poster_path: ME + "/new" + clips + ".jpg", video_duration_s: 12 } }; }; PV.startMeter = () => null; PV.deleteClipFiles = async () => {};
  const env = Object.assign({ ENABLE_SOUNDS: "true", LIVE_ENABLED: "true", SUPABASE_URL: BASE }, keys), D = { sb, env, now: iso, ownerPublic: async () => true, tierOf: async u => u === FREE ? "free" : "member", isTest: async () => false, claims: () => null, storage: {} }, OFF = Object.assign({}, D, { env: Object.assign({}, env, { ENABLE_SOUNDS: undefined }) });
  const text = (v, n) => typeof v === "string" && v.trim() ? v.trim().slice(0, n) : null, hub = R.newHub();
  const say = (who, sound, more, deps) => P.createPost(deps || D, who, Object.assign({ kind: "video", intent: "share", category: "music", body: "New drop", video: { path: "p", poster_path: "q" }, sound }, more)), good = { id: sid(1), start_ms: 42000, clip_volume: 60, music_volume: 80 };
  const safe = async f => { try { return await f(); } catch (e) { return { status: 500, body: { error: e.message } }; } };

  // ── the switch off
  const asked = () => db.log.filter(q => q.table === "sounds" || q.table === "post_sounds").length;
  const offs = [await S.library(OFF, ME, {}), await S.mine(OFF, ME, {}), await S.page(OFF, null, sid(1)), await S.posts(OFF, null, sid(1)), await S.play(OFF, sid(1)), await R.music(OFF, hub, ME, LIVE, { sound_id: sid(1) })];
  check("A1 off: every route answers 404 \"Sounds are not on yet.\"", offs.every(r => r.status === 404 && r.body.error === "Sounds are not on yet."), JSON.stringify(offs.map(r => r.status)));
  db.t.posts.push(post(1, ME)); db.t.post_sounds.push({ post_id: pid(1), sound_id: sid(1), start_ms: 0, clip_volume: 60, music_volume: 80, created_at: new Date(clock - 60000).toISOString() }); db.clearLog();
  let off = await P.getPost(OFF, FAN, pid(1)), ci = await P.composerInfo(OFF, ME), fl = (await R.poll(OFF, hub, FAN, LIVE, 0)).body.flags;
  check("A2 off: no post, no composer and no Live says a word of sounds, and no sound table is read", !("sound" in JSON.parse(JSON.stringify(off.body.post))) && !("sounds" in JSON.parse(JSON.stringify(ci.body))) && !("sounds" in fl) && !("music" in fl) && asked() === 0, JSON.stringify([off.body.post && off.body.post.sound, ci.body.sounds, fl, asked()]));
  check("A3 off: a post sent with a sound is refused, and a plain one is saved as ever", (await say(ME, good, {}, OFF)).status === 404 && (await say(ME, undefined, {}, OFF)).status === 201);
  const sw = W.load(SC).switchedOff; check("A4 off: the daily table check and the backup skip the two tables", sw("sounds", OFF.env) && sw("post_sounds", OFF.env) && !sw("sounds", env) && !sw("posts", OFF.env));
  ci = await P.composerInfo(D, ME); fl = (await R.poll(D, hub, FAN, LIVE, 0)).body.flags; check("A5 on: the composer and the Live are told", ci.body.sounds === true && fl.sounds === true && fl.music === null, JSON.stringify(fl));
  for (const v of ["TRUE", "1", "yes", "false", ""]) check("A6 only \"true\" turns it on, not \"" + v + "\"", S.enabled({ ENABLE_SOUNDS: v }) === false);

  // ── licenses
  check("B1 cc0 and by, and nothing else", ["cc0", "by"].every(S.licenseOk) && ["by-sa", "by-nc", "by-nd", "by-nc-sa", "by-nc-nd", "sampling+", "nc-sampling+", "pdm", "CC0", "BY", "by ", "", null, undefined].every(c => S.licenseOk(c) === false));
  let l = await S.library(D, ME, {}); check("B2 the library shows only those, even when a row got past the import", l.status === 200 && l.body.sounds.map(x => x.title).sort().join() === "Morning Tea,Night Drive", JSON.stringify(l.body));
  check("B3 each carries its artist and license", l.body.sounds.every(x => x.artist && x.license_label) && l.body.sounds.find(x => x.id === sid(1)).license_label === "CC BY 4.0" && l.body.sounds.find(x => x.id === sid(2)).license_label === "CC0");
  check("B4 search reads the title and the artist, and a stray % or comma is only text", (await S.library(D, ME, { q: "kale" })).body.sounds.length === 1 && (await S.library(D, ME, { q: "tea" })).body.sounds.length === 1 && (await S.library(D, ME, { q: "%,(" })).status === 200 && (await S.library(D, ME, { q: "zzz" })).body.sounds.length === 0);

  // ── the import, with a stand-in Openverse and R2
  const ov = (n, more) => Object.assign({ id: "0e" + n, title: "Song " + n, creator: "Maker " + n, license: "by", license_version: "3.0", license_url: "https://creativecommons.org/licenses/by/3.0/", creator_url: "https://x.test/m" + n, source: "jamendo", provider: "jamendo", foreign_landing_url: "https://x.test/t" + n, url: "https://files.test/" + n + ".mp3", attribution: '"Song ' + n + '" by Maker ' + n + " is licensed under CC BY 3.0.", duration: 120000, category: "music", filesize: 4000000 }, more);
  const list = [ov(1), ov(2, { license: "cc0", license_version: "1.0" }), ov(3, { license: "by-sa" }), ov(4, { license: "by-nc" }), ov(5, { license: "by-nd" }), ov(6, { license: "by-nc-sa" }), ov(7, { license: "by-nc-nd" }), ov(8, { license: "sampling+" }), ov(9, { license: "pdm" }), ov(10, { duration: 29999 }), ov(11, { duration: 360001 }), ov(12, { filesize: 8 * 1024 * 1024 + 1 }), ov(13, { attribution: "" }), ov(14, { creator: null }), ov(15, { category: "podcast" }), ov(16, { filesize: null, url: "https://files.test/huge.mp3" }), ov(17, { url: "https://files.test/ogg.mp3" }), ov(18, { duration: 30000 }), ov(19, { duration: 360000 })];
  const seen = []; let huge = 0;
  const net = async (u, o) => { seen.push({ u, method: (o && o.method) || "GET", body: o && o.body }); const h = new URL(u); if (h.host === "api.openverse.org") { const pg = Number(h.searchParams.get("page")); return { ok: true, status: 200, json: async () => ({ results: pg === 1 ? list : [] }) }; }
    if (h.host === "files.test") return { ok: true, status: 200, headers: { get: () => null }, body: /huge/.test(u) ? body(...Array.from({ length: 10 }, () => { huge++; return mp3(1024 * 1024); })) : /ogg/.test(u) ? body(Buffer.concat([Buffer.from("OggS"), Buffer.alloc(3000)])) : body(mp3(2000), mp3(2000)) };
    if (h.host === "acct.r2.cloudflarestorage.com") return { ok: true, status: 200 }; throw new Error("a host nobody asked for: " + h.host); };
  const go = (more) => I.run(Object.assign({ sb, env, fetch: net, limit: 150, state: { page: 1, taken: [], refused: [] }, save: () => {}, log: () => {}, now: () => clock, wait: async () => {} }, more));
  const before = rows("sounds").length; let g = await go({ dryRun: true }); const dryQuiet = rows("sounds").length === before && !seen.some(x => x.method === "PUT" || /files\.test/.test(x.u));
  check("C1 --dry-run copies and writes nothing, and says what it would take", dryQuiet && g.state.taken.length === 6, JSON.stringify(g.state.taken.map(x => x.id)));
  seen.length = 0; let saves = 0; g = await go({ save: () => { saves++; } }); const got = rows("sounds").slice(before), ids = got.map(x => x.source_id).sort().join();
  check("C2 it asks Openverse for music, cc0 and by only", /category=music/.test(seen[0].u) && /license=cc0%2Cby(&|$)/.test(seen[0].u), seen[0].u);
  check("C3 only cc0 and by get in, whatever Openverse sends; too short, too long, too big, uncredited, not music and not an MP3 stay out", ids === "0e1,0e18,0e19,0e2", ids);
  check("C4 every refusal says why", g.state.refused.length === 15 && g.state.refused.every(x => x.why) && g.state.refused.find(x => x.id === "0e3").why === "license by-sa", JSON.stringify(g.state.refused.map(x => x.why)));
  check("C5 each file is copied into the bucket, never linked", got.every(x => /^sounds\/0e\d+\.mp3$/.test(x.r2_key)) && seen.filter(x => x.method === "PUT").length === 4 && seen.filter(x => x.method === "PUT").every(x => /\/sounds-bucket\/sounds\//.test(x.u) && x.body.length === 4000));
  const one = got.find(x => x.source_id === "0e1"), src = list[0]; check("C6 every license field is saved exactly as Openverse gave it", one && one.license === src.license && one.license_version === src.license_version && one.license_url === src.license_url && one.creator === src.creator && one.creator_url === src.creator_url && one.source === src.source && one.source_url === src.foreign_landing_url && one.attribution === src.attribution && one.title === src.title, JSON.stringify(one));
  check("C7 a huge file is dropped as soon as it passes 8 MB", huge < 11 && !ids.includes("0e16"));
  check("C8 its place is kept after each one", saves > 18);
  g = await go({}); check("C9 run again it takes nothing twice", rows("sounds").length === before + 4 && g.state.taken.length === 0, rows("sounds").length);
  db.t.sounds = db.t.sounds.slice(0, before); g = await go({ limit: 1 }); check("C10 --limit holds", g.done && rows("sounds").length === before + 1); db.t.sounds = db.t.sounds.slice(0, before);
  check("C11 nothing but Openverse, its files and the bucket was asked", seen.every(x => /^https:\/\/(api\.openverse\.org|files\.test|acct\.r2\.cloudflarestorage\.com)\//.test(x.u)));

  // ── a post's sound
  let r = await say(ME, good); const p1 = r.body.post || {}, x1 = p1.sound || {}, count = () => rows("sounds").find(s => s.id === sid(1)).use_count;
  check("D1 a clip is posted with its sound, where it starts and both volumes", r.status === 201 && x1.id === sid(1) && x1.start_ms === 42000 && x1.clip_volume === 60 && x1.music_volume === 80, JSON.stringify(r.body));
  check("D2 the credit is on the post: the title, the artist and the license", x1.title === "Night Drive" && x1.artist === "Kale Ortiz" && x1.license_label === "CC BY 4.0");
  check("D3 the sound's count follows its posts", count() === 2, count());
  const n0 = rows("posts").length, c0 = clips, bads = [[{ start_ms: 154000 }, "bad_start"], [{ start_ms: -1 }, "bad_start"], [{ start_ms: 1.5 }, "bad_start"], [{ start_ms: "0" }, "bad_start"], [{ clip_volume: 101 }, "bad_volume"], [{ music_volume: -1 }, "bad_volume"], [{ music_volume: undefined }, "bad_volume"], [{ clip_volume: "60" }, "bad_volume"], [{ id: "nope" }, "bad_sound"], [{ id: sid(9) }, "not_found"], [{ id: sid(3) }, "removed"]];
  const outs = []; for (const [b, why] of bads) { const o = await safe(() => say(ME, Object.assign({}, good, b))); outs.push([why, o.status, o.body.reason]); }
  check("D4 a start outside the sound, a volume outside 0 to 100, an unknown sound and a sound-alike license are refused", outs.every(o => o[1] >= 400 && o[1] < 500 && o[0] === o[2]), JSON.stringify(outs));
  check("D5 refused before the clip is read, with nothing saved", rows("posts").length === n0 && clips === c0);
  check("D6 both volumes at 0 and at 100 are fine, and the sound's very first moment", (await say(ME, { id: sid(2), start_ms: 0, clip_volume: 0, music_volume: 100 })).status === 201);
  r = await safe(() => say(ME, good, { kind: "text", video: undefined })); check("D7 a sound goes only with an uploaded clip", r.status === 400 && r.body.reason === "clip_only", JSON.stringify(r.body));
  check("D8 a free account's clip may have one", (await say(FREE, good)).status === 201);
  db.failOn("post_sounds", "insert"); const n1 = rows("posts").length; r = await safe(() => say(ME, good)); check("D9 when the sound cannot be saved the post is not left without it", r.status === 500 && rows("posts").length === n1);
  db.failOn("post_sounds", "select"); r = await P.getPost(D, FAN, p1.id); check("D10 a failed read shows the post without its sound", r.status === 200 && !r.body.post.sound);

  // ── the profile's tracks: always on
  const up = b => S.saveTrack(OFF, ME, Object.assign({ title: "Studio Loop 3", artist: "Earth Rose", audio_url: FILE, duration_secs: 96.4, use_as_sound: true, rights_confirmed: true }, b), text), t0 = rows("bf_music_tracks").length;
  const nos = []; for (const v of [undefined, false, "true", 1, null]) nos.push(await up({ rights_confirmed: v }));
  check("E1 no track is saved without the rights confirmed, switch off or on", nos.every(x => x.status === 400 && x.body.reason === "rights") && rows("bf_music_tracks").length === t0, JSON.stringify(nos.map(x => x.status)));
  r = await up({}); const tr = r.body.track || {}, os = rows("sounds").find(s => s.track_id === tr.id) || {};
  check("E2 confirmed, it is saved with the time, and is the member's own sound", r.status === 201 && tr.rights_confirmed_at === iso() && tr.use_as_sound === true && os.kind === "original" && os.owner_id === ME && os.duration_ms === 96400 && os.license == null, JSON.stringify([r.body, os]));
  check("E3 without the second box it is a track and no sound", (r = await up({ use_as_sound: false })).status === 201 && !rows("sounds").some(s => s.track_id === r.body.track.id));
  check("E4 a file from somewhere else is never a sound", (r = await up({ audio_url: "https://elsewhere.test/hit.mp3" })).status === 201 && !rows("sounds").some(s => s.track_id === r.body.track.id));
  r = await S.editTrack(OFF, ME, T2, { title: "Old, renamed" }); check("E5 an older track asks for the rights when it is edited, and moving it does not", r.status === 400 && r.body.reason === "rights" && (await S.editTrack(OFF, ME, T2, { sort_order: 4 })).status === 200 && rows("bf_music_tracks").find(t => t.id === T2).title === "Old");
  r = await S.editTrack(OFF, ME, T2, { title: "Old", rights_confirmed: true, use_as_sound: true, duration_secs: 60 }); check("E6 confirmed, it can be a sound", r.status === 200 && rows("sounds").some(s => s.track_id === T2 && s.status === "active"));
  await S.editTrack(OFF, ME, T2, { rights_confirmed: true, use_as_sound: false }); check("E7 the second box off takes the sound away; on brings it back", rows("sounds").find(s => s.track_id === T2).status === "removed" && (await S.editTrack(OFF, ME, T2, { rights_confirmed: true, use_as_sound: true })).status === 200 && rows("sounds").find(s => s.track_id === T2).status === "active");
  const old = { from: t => { const q = sb.from(t); if (t !== "bf_music_tracks") return q; const ins = q.insert; q.insert = p => { if ("rights_confirmed_at" in p) { const e = { select: () => e, single: async () => ({ data: null, error: { code: "PGRST204", message: "Could not find the 'rights_confirmed_at' column of 'bf_music_tracks' in the schema cache" } }) }; return e; } return ins(p); }; return q; } };
  r = await safe(() => S.saveTrack(Object.assign({}, OFF, { sb: old }), ME, { title: "Early", audio_url: FILE, rights_confirmed: true }, text)); check("E8 before the migration is run a confirmed track is still saved", r.status === 201, JSON.stringify(r.body));
  check("E9 the scanning hook says it has not scanned", JSON.stringify(await S.soundScan({ url: FILE })) === '{"scanned":false,"result":"not scanned"}');

  // ── an original is its owner's
  check("F1 My sounds are the member's own", (await S.mine(D, ME, {})).body.sounds.length === 2 && (await S.mine(D, THIEF, {})).body.sounds.length === 0);
  const mine = { id: os.id, start_ms: 0, clip_volume: 50, music_volume: 50 }; r = await say(THIEF, mine); check("F2 nobody else can use it", r.status === 403 && r.body.reason === "not_yours", JSON.stringify(r.body));
  r = await say(ME, mine); check("F3 its owner can, and it shows as Original sound with their name", r.status === 201 && r.body.post.sound.license_label === "Original sound" && r.body.post.sound.handle === "m1", JSON.stringify(r.body));
  check("F4 it is never in the library", !(await S.library(D, ME, {})).body.sounds.some(s => s.kind === "original"));

  // ── a sound's page and its link
  db.t.posts.push(post(2, FAN, { audience: "followers" }), post(3, THIEF, { status: "pending" })); [2, 3].forEach(n => db.t.post_sounds.push({ post_id: pid(n), sound_id: sid(1), start_ms: 0, clip_volume: 60, music_volume: 80, created_at: iso() }));
  r = await S.page(D, null, sid(1)); const pb = r.body;
  check("G1 anyone may open it: the sound, the credit and the license link", r.status === 200 && pb.sound.title === "Night Drive" && /"Night Drive" by Kale Ortiz, licensed CC BY 4\.0/.test(pb.credit.line) && pb.credit.attribution && /^https:/.test(pb.credit.license_url) && pb.can_use === true, JSON.stringify(pb.credit));
  check("G2 its grid has the public posts only, the first one marked and first", pb.posts.length === 3 && pb.posts[0].id === pid(1) && pb.posts[0].first === true && pb.posts.slice(1).every(p => !p.first) && !pb.posts.some(p => p.id === pid(2) || p.id === pid(3)) && !(await S.page(D, FAN, sid(1))).body.posts.some(p => p.id === pid(2)), JSON.stringify(pb.posts));
  check("G3 an original's page offers it to its owner only", (await S.page(D, THIEF, os.id)).body.can_use === false && (await S.page(D, ME, os.id)).body.can_use === true);
  r = await S.play(D, sid(1)); const u = new URL(r.body.url); check("G4 the link to hear it is signed, short-lived and to the bucket", u.host === "acct.r2.cloudflarestorage.com" && u.pathname === "/sounds-bucket/sounds/1.mp3" && u.searchParams.get("X-Amz-Expires") === "600" && !!u.searchParams.get("X-Amz-Signature") && !r.body.url.includes("SECRET"), r.body.url);
  check("G5 an original plays from its member's own file", (await S.play(D, os.id)).body.url === FILE);
  check("G6 without the bucket's settings it says not ready", (await S.play(Object.assign({}, D, { env: { ENABLE_SOUNDS: "true" } }), sid(1))).status === 503);

  // ── the Live
  const room = await R.room(D, hub, rows("live_streams")[0]), heard = []; room.clients.add({ user: FAN, host: false, blocked: new Set(), hidden: new Set(), now: { push: e => heard.push(e) }, later: { push: e => heard.push(e), length: 0 } });
  const play = (who, s, d) => safe(() => R.music(d || D, hub, who, LIVE, { sound_id: s }));
  check("H1 only the host, only a BizForce Sound, and only a member", (await play(FAN, sid(1))).status === 403 && (await play(ME, os.id)).body.reason === "library_only" && (await play(ME, sid(4))).status === 410 && (await play(ME, "x")).status === 404 && (await play(ME, sid(1), Object.assign({}, D, { tierOf: async () => "free" }))).status === 403 && !heard.length);
  r = await play(ME, sid(1)); const ev = heard.filter(e => e.type === "music"); check("H2 every viewer is told which, with the credit", r.status === 200 && ev.length === 1 && ev[0].data.music.title === "Night Drive" && ev[0].data.music.artist === "Kale Ortiz" && ev[0].data.music.license_label === "CC BY 4.0", JSON.stringify(ev));
  check("H3 one who joins later is told too", (await R.poll(D, hub, FAN, LIVE, 0)).body.flags.music.id === sid(1));
  await play(ME, sid(1)); check("H4 the same sound twice is one event", heard.filter(e => e.type === "music").length === 1);
  await play(ME, null); check("H5 Stop is an event too", heard.filter(e => e.type === "music").length === 2 && heard[heard.length - 1].data.music === null);

  // ── copyright: reported, removed everywhere, restored
  await play(ME, sid(1)); heard.length = 0; S.onGone(i => R.musicGone(hub, i));
  r = await F.fileReport(sb, FAN, { object_type: "sound", object_id: sid(1), reason: "copyright" }, iso()); check("I1 a sound can be reported; one report hides nothing", r.status === 201 && (await P.getPost(D, FAN, p1.id)).body.post.sound, JSON.stringify(r.body));
  check("I2 nobody reports their own", (await F.fileReport(sb, ME, { object_type: "sound", object_id: os.id, reason: "copyright" }, iso())).status === 400);
  const note = (where) => M.submitNotice(sb, { name: "Ann Label", email: "ann@label.test", work: "My song", location: where, good_faith: true, accuracy: true, signature: "Ann Label" }, iso());
  r = await safe(() => note("https://bizforceai.net/sound.html?id=" + sid(1))); const q = rows("moderation_queue").find(x => x.object_type === "sound" && x.object_id === sid(1)); check("I3 a notice reads the sound's link (Report this sound for copyright)", r.status < 300 && !!q && rows("copyright_notices")[0].object_type === "sound", JSON.stringify(r.body));
  if (q) q.state = "hidden"; check("I4 hidden while it is looked at, it is nowhere", !(await P.getPost(D, FAN, p1.id)).body.post.sound && (await S.page(D, null, sid(1))).status === 410); if (q) q.state = "waiting";
  const decide = (row, action) => safe(() => M.decide(sb, { id: row && row.id, action, adminId: OWNER, nowIso: iso() }));
  r = await decide(q, "remove"); const after = await P.getPost(D, FAN, p1.id), pg = await S.page(D, null, sid(1));
  check("I5 upheld: the posts keep their clip and lose the sound", r.status === 200 && after.body.post.video && !after.body.post.sound, JSON.stringify([r.body, after.body.post && after.body.post.sound]));
  check("I6 its page says it was removed; it cannot be played, chosen or found", pg.status === 410 && pg.body.error === "This sound was removed." && (await S.play(D, sid(1))).status === 410 && (await say(ME, good)).status === 410 && !(await S.library(D, ME, {})).body.sounds.some(s => s.id === sid(1)));
  check("I7 a Live that played it stops", heard.some(e => e.type === "music" && e.data.music === null) && room.music === null);
  db.t.moderation_queue = db.t.moderation_queue.filter(x => x !== q); check("I8 it stays removed after the queue's row is cleared away", !(await P.getPost(D, FAN, p1.id)).body.post.sound); if (q) db.t.moderation_queue.push(q);
  const nt = rows("copyright_notices")[0]; if (nt) Object.assign(nt, { status: "countered", counter_notice: { received_at: iso(), name: "x" } }); clock += 30 * 86400000;
  await F.restoreTick({ supabase: sb, now: () => new Date(clock), claimDailyJob: async () => true }); check("I9 a counter-notice that stands brings it back everywhere", !!(await P.getPost(D, FAN, p1.id)).body.post.sound && (await S.page(D, null, sid(1))).status === 200, JSON.stringify(nt));
  // an original: the same recording leaves the profile too, and no edit brings it back
  r = await safe(() => note("bizforceai.net/sound.html?id=" + os.id)); const q2 = rows("moderation_queue").find(x => x.object_id === os.id); await decide(q2, "remove");
  const pub = await S.withoutRemoved(D, rows("bf_music_tracks").filter(t => t.user_id === ME)); check("I10 an original removed for a notice leaves the member's public profile too, and only it", !pub.some(t => t.id === tr.id) && pub.some(t => t.id === T2), pub.length);
  await S.editTrack(D, ME, tr.id, { title: "Studio Loop 3", rights_confirmed: true, use_as_sound: true, duration_secs: 96 }); check("I11 editing the track does not bring it back", rows("sounds").find(s => s.id === os.id).status === "removed");
  await decide(q2, "keep"); check("I12 the owner can bring it back", rows("sounds").find(s => s.id === os.id).status === "active");
  await S.deleteTrack(D, ME, T2); check("I13 a deleted track's sound goes with it, and only the member's own track can be deleted", rows("sounds").find(s => s.track_id === T2).status === "removed" && (await S.deleteTrack(D, THIEF, tr.id)).status === 200 && rows("bf_music_tracks").some(t => t.id === tr.id) && rows("sounds").find(s => s.id === os.id).status === "active");
  const had = rows("post_sounds").filter(x => x.sound_id === sid(1)).length; await P.deletePost(D, ME, p1.id); check("I14 a deleted post lets its sound go", count() === had - 1 && !rows("post_sounds").some(x => x.post_id === p1.id), [had, count()].join());

  // ── before the migration
  const none = { from: t => { if (t !== "sounds" && t !== "post_sounds") return sb.from(t); const e = {}; ["select", "eq", "in", "or", "order", "limit", "range", "neq", "insert", "update", "delete"].forEach(k => { e[k] = () => e; }); e.maybeSingle = e.single = async () => ({ data: null, error: { code: "PGRST205" } }); e.then = (f, g2) => Promise.resolve({ data: null, error: { code: "PGRST205", message: "Could not find the table 'public." + t + "'" } }).then(f, g2); return e; } }, N = Object.assign({}, D, { sb: none });
  check("J1 switched on before the migration: the routes say not ready, and the posts are still shown", (await safe(() => S.library(N, ME, {}))).status === 503 && (await safe(() => S.page(N, null, sid(1)))).status === 503 && (await P.getPost(N, FAN, pid(1))).status === 200);

  // ── the migration
  check("K1 paste-safe: no <= or >=, no DO, no BEGIN or COMMIT, no policy", !/<=|>=|\bDO\b|\bBEGIN\b|\bCOMMIT\b|CREATE POLICY/.test(bare));
  check("K2 each CHECK is dropped if there, then added by name", (bare.match(/ADD CONSTRAINT (\w+) /g) || []).length === 9 && (bare.match(/ADD CONSTRAINT (\w+) /g) || []).every(m => { const n = m.split(" ")[2], d = bare.indexOf("DROP CONSTRAINT IF EXISTS " + n); return d !== -1 && d < bare.indexOf(m); }));
  check("K3 row security on and nothing granted, both tables", ["sounds", "post_sounds"].every(t => bare.includes("ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY;") && bare.includes("REVOKE ALL ON TABLE public." + t + " FROM PUBLIC, anon, authenticated;")));
  check("K4 only cc0 and by, and a library sound cannot be saved with no license at all", /CHECK \(license IS NULL OR license IN \('cc0', 'by'\)\)/.test(bare) && /kind <> 'library' OR \(license IS NOT NULL AND r2_key IS NOT NULL/.test(bare));
  check("K5 a sound can be reported and the eight before it still can", /object_type IN \('post','comment','profile','listing','campaign','message','review','live','sound'\)/.test(bare));
  const v = bare.slice(bare.indexOf("SELECT 'sounds exists")); check("K6 it ends with one read-only list of (check_name, ok)", /^SELECT 'sounds exists[^\n]* AS check_name, [^\n]* AS ok\n/.test(v) && !/\b(INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b/.test(v) && (v.match(/UNION ALL SELECT/g) || []).length === 15 && v.trim().split(";").length === 2, (v.match(/UNION ALL SELECT/g) || []).length);
  check("K7 everything is made only if it is not there", (bare.match(/CREATE (UNIQUE )?(TABLE|INDEX)/g) || []).length === (bare.match(/CREATE (UNIQUE )?(TABLE|INDEX) IF NOT EXISTS/g) || []).length && !/ADD COLUMN (?!IF NOT EXISTS)/.test(bare));

  // ── server.js
  const rt = srv.match(/^app\.\w+\("\/api\/(sounds[^"]*|live\/:id\/music|bfp\/music[^"]*)"[^\n]*/gm) || [], open = rt.filter(x => !/ requireAuth, /.test(x)).map(x => /"([^"]+)"/.exec(x)[1]).sort().join();
  check("L1 only a sound's page, its posts and its link are open without signing in", rt.length === 11 && open === "/api/bfp/music/public/:userId,/api/sounds/:id,/api/sounds/:id/play,/api/sounds/:id/posts", open + " of " + rt.length);
  check("L2 \"mine\" is read before \":id\", and the tracks go through lib/sounds.js", srv.indexOf('app.get("/api/sounds/mine"') < srv.indexOf('app.get("/api/sounds/:id"') && ["saveTrack", "editTrack", "deleteTrack", "withoutRemoved"].every(k => srv.includes('require("./lib/sounds").' + k + "(")));
  check("L3 a removal reaches the Lives", srv.includes('require("./lib/sounds").onGone(function (soundId) { require("./lib/liveRoom").musicGone(liveHub, soundId); });'));
}
L.main("checkSounds", MUTATIONS, suite).catch(e => { console.error(e); process.exitCode = 1; });
