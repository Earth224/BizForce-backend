"use strict";
/* checkHeaderPhoto.js - POL 2026-12-25: the account button's photo choice: lib/headerPhoto.js, GET and PUT /api/bfp/profile/me
   (server.js, their own code run here) and migration 241. BEFORE: none. Offline: the database is a fake that knows which columns
   bf_profiles has and keeps 241's three rules; nothing leaves this process. MUTATE=<name> or MUTATE=all applies mutations in memory. */
const L = require("./_snhLoad"), HP = "lib/headerPhoto.js", SRV = "server.js", MIG = "supabase/migrations/241_header_photo.sql";
const A = "11111111-1111-4111-8111-111111111111", B = "22222222-2222-4222-8222-222222222222", PUB = "https://x.supabase.test/storage/v1/object/public/bf-public/";
const MINE = "avatars/" + A + "/1766700000000_me.jpg", OLD = "avatars/" + A + "/1766600000000_old.webp";
const MUTATIONS = {
  "any-mode": [[HP, `if (MODES.indexOf(mode) === -1) return`, `if (false) return`]],
  "any-path": [[HP, `    if (!ownPhoto(body.header_photo_path, userId)) return`, `    if (false) return`]],
  "any-folder": [[HP, `UC.ownPath(path, userId) === "avatars"`, `UC.ownPath(path, userId)`]],
  "video-allowed": [[HP, ` && !/\\.(?:mp4|mov|webm|m4v)$/i.test(path)`, ``]],
  "custom-without-photo": [[HP, `  if (!row || !ownPhoto(row.header_photo_path, userId)) return`, `  if (false) return`]],
  "photo-forgotten": [[HP, `return { updates: { header_photo_mode: mode, header_photo_path: body.header_photo_path } };`, `return { updates: { header_photo_mode: mode } };`]],
  "missing-is-500": [[SRV, `    if (headerPhoto.missing(error)) return res.status(503)`, `    if (false) return res.status(503)`]],
  "rule-is-missing": [[HP, ` && !/_check/.test(String(error.message || ""))`, ``]],
  "choice-not-saved": [[SRV, `      Object.assign(updates, chosen.updates);\n`, ``]],
  "refusal-ignored": [[SRV, `      if (!chosen.updates) return res.status(chosen.status).json(chosen.body);\n`, ``]],
  "address-not-sent": [[SRV, `    if (data) data.header_photo_url = require("./lib/headerPhoto").urlOf(`, `    if (false) data.header_photo_url = require("./lib/headerPhoto").urlOf(`]],
  "others-address": [[HP, `return row && ownPhoto(row.header_photo_path, userId) ? publicUrl`, `return row && row.header_photo_path ? publicUrl`]],
  "public-mode": [[SRV, `"location", "website", "social_links", "skills", "industry", "profile_design"\n];`, `"location", "website", "social_links", "skills", "industry", "profile_design", "header_photo_mode"\n];`]],
  "mig-mode-loose": [[MIG, `header_photo_mode IN ('profile', 'custom', 'initial'));`, `header_photo_mode IN ('profile', 'custom', 'initial', 'other'));`]],
  "mig-no-pair": [[MIG, `ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_header_photo_pair_check`, `-- `]],
  "mig-not-null": [[MIG, `ADD COLUMN IF NOT EXISTS header_photo_mode text NULL;`, `ADD COLUMN IF NOT EXISTS header_photo_mode text NOT NULL;`]]
};
function cut(s, a, b) { const i = s.indexOf(a), j = s.indexOf(b, i + a.length); if (i === -1 || j === -1) throw new Error("not found in server.js: " + a); return s.slice(i, j); }
function database(hasColumns, code) {
  const rows = [{ user_id: A, username: "ana", avatar_url: PUB + "avatars/" + A + "/1_p.jpg" }];
  if (hasColumns) Object.assign(rows[0], { header_photo_mode: null, header_photo_path: null });
  const writes = [];
  const from = () => { let id = null, patch = null; const q = { select: () => q, eq: (c, v) => { id = v; return q; }, upsert: p => { patch = p; id = p.user_id; return q; },
    maybeSingle: async () => ({ data: Object.assign({}, rows.find(r => r.user_id === id)), error: null }),
    single: async () => {
      const odd = hasColumns ? null : Object.keys(patch).find(k => /^header_photo/.test(k));
      if (odd) return { data: null, error: code === "42703" ? { code, message: "column \"" + odd + "\" of relation \"bf_profiles\" does not exist" } : { code: "PGRST204", message: "Could not find the '" + odd + "' column of 'bf_profiles' in the schema cache" } };
      let row = rows.find(r => r.user_id === id); const next = Object.assign({}, row, patch);
      if (from.broken) return { data: null, error: { code: "XX000", message: "down" } };
      if (from.rule || (next.header_photo_mode === "custom" && !next.header_photo_path)) return { data: null, error: { code: "23514", message: "violates check constraint \"bf_profiles_header_photo_mode_check\"" } };
      if (!row) { row = {}; rows.push(row); }
      Object.assign(row, patch); writes.push(patch); return { data: Object.assign({}, row), error: null };
    } }; return q; };
  return { rows, writes, from };
}
async function suite(W, check) {
  const srv = W.text(SRV), routes = {}, auth = () => {}, J = JSON.stringify;
  const SRC = cut(srv, 'app.get("/api/bfp/profile/me", requireAuth', "/* THE PUBLIC PROFILE IS AN ALLOW-LIST") + cut(srv, 'app.put("/api/bfp/profile/me", requireAuth', "/* ── P2-1 (Nov 19 2026): the member's place");
  let db;
  const stubs = { "./lib/headerPhoto": () => W.load(HP), "./lib/verified": () => ({ reasonOf: () => null }), "./lib/handles": () => ({ isUniqueViolation: () => false }) };
  new Function("app", "requireAuth", "supabase", "nowIso", "profileDesignReply", "policyScreen", "policyQueue", "policyRefused", "BFP_FONTS", "require", SRC)(
    { get: (p, ...h) => { routes["GET " + p] = h; }, put: (p, ...h) => { routes["PUT " + p] = h; } }, auth, { from: () => db.from(), storage: { from: () => ({ getPublicUrl: p => ({ data: { publicUrl: PUB + p } }) }) } },
    () => "2026-12-25T20:00:00.000Z", () => ({ design: null, photo_url: null }), () => ({ ok: true }), async () => {}, () => {}, ["modern"], n => { if (!stubs[n]) throw new Error("not in this harness: " + n); return stubs[n](); });
  async function call(m, body, id) {
    const h = routes[m + " /api/bfp/profile/me"], r = { statusCode: 200, status(c) { r.statusCode = c; return r; }, json(b) { r.body = b; return r; } };
    await h[h.length - 1]({ body: body || {}, user: { id: id || A } }, r, e => { r.statusCode = 500; r.body = { error: String(e.message || e) }; }); return r;
  }
  check("H1 both routes are signed in only", routes["GET /api/bfp/profile/me"][0] === auth && routes["PUT /api/bfp/profile/me"][0] === auth);
  db = database(true); let r = await call("GET");
  check("H2 nothing chosen: no mode and no photo, so the page keeps the initial", r.body.profile.header_photo_mode === null && r.body.profile.header_photo_url === null, J(r.body));
  r = await call("PUT", { header_photo_mode: "profile" });
  check("H3 my profile photo: saved", r.statusCode === 200 && db.rows[0].header_photo_mode === "profile", J(r));
  r = await call("PUT", { header_photo_mode: "custom" });
  check("H4 a photo with none chosen yet is refused and nothing changes", r.statusCode === 400 && r.body.error === "Choose a photo first." && db.rows[0].header_photo_mode === "profile", J(r));
  r = await call("PUT", { header_photo_mode: "custom", header_photo_path: MINE });
  check("H5 a photo: saved, and its address comes back", r.statusCode === 200 && db.rows[0].header_photo_mode === "custom" && db.rows[0].header_photo_path === MINE && r.body.profile.header_photo_url === PUB + MINE, J(r));
  r = await call("GET"); check("H6 and the next open reads it", r.body.profile.header_photo_mode === "custom" && r.body.profile.header_photo_url === PUB + MINE, J(r.body));
  r = await call("PUT", { header_photo_mode: "initial" });
  check("H7 my initial: saved, and the chosen photo is kept for later", r.statusCode === 200 && db.rows[0].header_photo_mode === "initial" && db.rows[0].header_photo_path === MINE);
  r = await call("PUT", { header_photo_mode: "custom" }); check("H8 back to the photo without uploading it again", r.statusCode === 200 && db.rows[0].header_photo_mode === "custom" && db.rows[0].header_photo_path === MINE, J(r));
  const n = db.writes.length, UP = ".".repeat(2);
  for (const [why, body] of [["an unknown choice", { header_photo_mode: "other" }], ["no choice", { header_photo_mode: null }], ["another member's photo", { header_photo_mode: "custom", header_photo_path: MINE.replace(A, B) }],
    ["a web address", { header_photo_mode: "custom", header_photo_path: "https://evil.example/a.jpg" }], ["another folder", { header_photo_mode: "custom", header_photo_path: MINE.replace("avatars", "banners") }],
    ["a climb out", { header_photo_mode: "custom", header_photo_path: ["avatars", A, UP, B, "1_a.jpg"].join("/") }], ["a video", { header_photo_mode: "custom", header_photo_path: "avatars/" + A + "/1_a.mp4" }], ["not text", { header_photo_mode: "custom", header_photo_path: { a: 1 } }]]) {
    r = await call("PUT", body); check("H9 refused, nothing written: " + why, r.statusCode === 400 && db.writes.length === n, J(r));
  }
  r = await call("PUT", { header_photo_path: OLD }); check("H10 a path with no choice is not written", !db.writes.slice(n).some(w => "header_photo_path" in w), J(db.writes.slice(n)));
  r = await call("PUT", { bio: "Hello" }); check("H11 any other profile save is as before", r.statusCode === 200 && J(Object.keys(db.writes[db.writes.length - 1]).sort()) === J(["bio", "updated_at", "user_id"]), J(db.writes));
  db.rows[0].header_photo_path = MINE.replace(A, B); r = await call("GET"); check("H12 a stored path that is not the member's own is never turned into an address", r.body.profile.header_photo_url === null, J(r.body));
  r = await call("PUT", { header_photo_mode: "initial" }, B); check("H13 a member with no profile row yet can choose", r.statusCode === 200 && db.rows.some(x => x.user_id === B && x.header_photo_mode === "initial"), J(r));
  for (const code of ["PGRST204", "42703"]) {
    db = database(false, code); r = await call("PUT", { header_photo_mode: "profile" });
    check("H14 before 241 (" + code + "): 503 that says so, nothing written", r.statusCode === 503 && r.body.reason === "header_photo_unavailable" && !db.writes.length, J(r));
    r = await call("PUT", { bio: "Hello" }); check("H15 before 241 every other save still works (" + code + ")", r.statusCode === 200, J(r));
    r = await call("GET"); check("H16 before 241 the profile still opens (" + code + ")", r.statusCode === 200 && r.body.profile.header_photo_mode === undefined && r.body.profile.header_photo_url === null, J(r));
  }
  db = database(true); db.from.broken = true; r = await call("PUT", { header_photo_mode: "profile" }); check("H17 any other failure is not blamed on 241", r.statusCode === 500, J(r));
  db = database(true); db.from.rule = true; r = await call("PUT", { header_photo_mode: "profile" }); check("H18 nor is a rule that refuses the row", r.statusCode === 500, J(r));
  const pub = cut(srv, "const BF_PUBLIC_PROFILE_COLUMNS = [", "];"); check("H19 the public profile names neither column", !/header_photo/.test(pub));
  // the migration
  const sql = W.text(MIG).replace(/^--.*$/gm, "");
  check("M1 both columns, text, may be null, only if absent", sql.includes("ADD COLUMN IF NOT EXISTS header_photo_mode text NULL;") && sql.includes("ADD COLUMN IF NOT EXISTS header_photo_path text NULL;"));
  check("M2 the three choices and nothing else", sql.includes("CHECK (header_photo_mode IS NULL OR header_photo_mode IN ('profile', 'custom', 'initial'));") && W.load(HP).MODES.join() === "profile,custom,initial");
  check("M3 a photo choice always has its photo", sql.includes("ADD CONSTRAINT bf_profiles_header_photo_pair_check CHECK (header_photo_mode IS NULL OR header_photo_mode <> 'custom' OR header_photo_path IS NOT NULL);"));
  check("M4 paste-safe: no <=, >=, DO block, BEGIN, COMMIT, grant or row change", !/<=|>=|\bDO\b|\bBEGIN\b|\bCOMMIT\b|\bGRANT\b|\bUPDATE\b|\bDELETE\b|\bINSERT\b/.test(sql));
  const names = re => (sql.match(re) || []).map(x => x.split(" ").pop()).join();
  check("M5 every constraint is dropped if there before it is added", names(/DROP CONSTRAINT IF EXISTS (\w+)/g) === names(/ADD CONSTRAINT (\w+)/g) && names(/ADD CONSTRAINT (\w+)/g).split(",").length === 3);
  check("M6 one verify query, four rows", (sql.match(/UNION ALL SELECT /g) || []).length === 3 && (sql.match(/ AS ok/g) || []).length === 1);
  check("M7 the schema check asks for both", W.load("lib/schemaCheck.js").SCHEMA_COLUMNS.some(e => e[0] === "bf_profiles" && e[1].join() === "header_photo_mode,header_photo_path" && e[2] === "241_header_photo.sql"));
}
L.main("checkHeaderPhoto", MUTATIONS, suite).catch(e => { console.error(e); process.exitCode = 1; });
