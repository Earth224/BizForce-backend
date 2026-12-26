"use strict";
/* checkBanReason.js - SNHF 2026-12-25: Moderation's ban and unban (server.js), users.ban_reason (migration 240) and its entry in
   lib/schemaCheck.js. The two routes and the error handler are the server's own text, run against a stubbed database that knows
   which columns users has and keeps 240's length check. BEFORE: none. Offline: nothing leaves this process.
   MUTATE=<name> or MUTATE=all applies mutations in memory. */
const L = require("./_snhLoad");
const SRV = "server.js", MIG = "supabase/migrations/240_ban_reason.sql", SC = "lib/schemaCheck.js";
const ADMIN = "33333333-3333-4333-8333-333333333333", M = "66666666-6666-4666-8666-666666666666", NOW = "2026-12-25T18:00:00.000Z";
const MUTATIONS = {
  "missing-as-500": [[SRV, `(error.code !== "PGRST204" && error.code !== "42703")`, `(error.code !== "42703")`]],
  "missing-42703-as-500": [[SRV, `(error.code !== "PGRST204" && error.code !== "42703")`, `(error.code !== "PGRST204")`]],
  "missing-silent": [[SRV, `  res.status(503).json({ error: "Bans need migration 240 first. Nothing was changed.", reason: "not_ready" });`, `  res.json({ user: null });`]],
  "missing-not-logged": [[SRV, `  console.error("[admin] users.ban_reason is missing: run supabase/migrations/240_ban_reason.sql. Nothing was changed.");\n`, ``]],
  "any-column-is-240": [[SRV, `|| String(error.message || "").indexOf("ban_reason") === -1) return false;`, `) return false;`]],
  "ban-too-long": [[SRV, `ban_reason: reason && Array.from(reason).slice(0, 500).join("")`, `ban_reason: reason`]],
  "ban-splits-letters": [[SRV, `Array.from(reason).slice(0, 500).join("")`, `reason.slice(0, 500)`]],
  "log-cut-too": [[SRV, `      action: "ban",\n      reason,\n`, `      action: "ban",\n      reason: reason && reason.slice(0, 500),\n`]],
  "unban-keeps-reason": [[SRV, `        banned_at: null,\n        ban_reason: null,\n`, `        banned_at: null,\n`]],
  "ban-open": [[SRV, `app.post("/api/admin/ban/:userId", requireAuth, requireAdmin,`, `app.post("/api/admin/ban/:userId", requireAuth,`]],
  "unban-open": [[SRV, `app.post("/api/admin/unban/:userId", requireAuth, requireAdmin,`, `app.post("/api/admin/unban/:userId", requireAuth,`]],
  "schema-unlisted": [[SC, `  ["users", ["ban_reason"], "240_ban_reason.sql"],\n`, ``]],
  "mig-no-check": [[MIG, `ALTER TABLE public.users ADD CONSTRAINT users_ban_reason_len_chk CHECK (ban_reason IS NULL OR char_length(ban_reason) < 501);\n`, ``]],
  "mig-no-drop": [[MIG, `ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_ban_reason_len_chk;\n`, ``]],
  "mig-not-null": [[MIG, `ban_reason text NULL;`, `ban_reason text NOT NULL;`]],
  "mig-once": [[MIG, `ADD COLUMN IF NOT EXISTS ban_reason`, `ADD COLUMN ban_reason`]],
  "mig-no-verify-row": [[MIG, `UNION ALL SELECT 'users has its ban reason length check'`, `UNION SELECT 'users has its ban reason length check'`]]
};
/* A users table that refuses a column it does not have, as PostgREST (PGRST204) or Postgres (42703) does, and 240's check. */
function database(hasColumn, missingCode) {
  const t = { users: [{ id: M, email: "m@example.invalid", banned_at: null, updated_at: null }], moderation_logs: [] };
  if (hasColumn) t.users[0].ban_reason = null;
  const from = name => ({
    insert: async row => { t[name].push(row); return { error: null }; },
    update: patch => { let id = null; const q = { eq: (c, v) => { id = v; return q; }, select: () => q, single: async () => {
      const row = t[name].find(r => r.id === id), odd = Object.keys(patch).find(k => !(k in t[name][0]));
      if (odd) return { data: null, error: missingCode === "42703" ? { code: "42703", message: "column \"" + odd + "\" of relation \"users\" does not exist" } : { code: "PGRST204", message: "Could not find the '" + odd + "' column of 'users' in the schema cache" } };
      if (patch.ban_reason != null && Array.from(patch.ban_reason).length > 500) return { data: null, error: { code: "23514", message: "violates check constraint \"users_ban_reason_len_chk\"" } };
      if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/.test(String(patch.ban_reason || ""))) return { data: null, error: { code: "22P02", message: "invalid input syntax for type json" } };
      if (!row) return { data: null, error: { code: "PGRST116", message: "no rows" } };
      Object.assign(row, patch); return { data: { id: row.id, email: row.email, banned_at: row.banned_at }, error: null };
    } }; return q; }
  });
  return { t, client: { from } };
}
function cut(s, a, b) { const i = s.indexOf(a), j = s.indexOf(b, i + a.length); if (i === -1 || j === -1) throw new Error("not found in server.js: " + a); return s.slice(i, j); }
async function suite(W, check) {
  const srv = W.text(SRV), logged = [];
  const SRC = cut(srv, "function safeText(", "\n}\n") + "\n}\n" + cut(srv, "function banColumnMissing(", 'app.post("/api/admin/verify/:userId"') + cut(srv, "app.use(function (error, req, res, next) {", "\nvar dripSchedulerRunning");
  function app(db) {
    const routes = {}; let onError = null; const requireAuth = () => {}, requireAdmin = () => {};
    new Function("app", "requireAuth", "requireAdmin", "supabase", "nowIso", "verifiedDeps", "require", "crypto", "console", SRC)(
      { post: (p, ...h) => { routes[p] = h; }, use: h => { onError = h; } }, requireAuth, requireAdmin, db.client, () => NOW, () => ({}),
      () => ({ clearFor: async () => ({ cleared: false }), syncOne: async () => {} }), require("crypto"), { error: (...a) => logged.push(a.map(x => typeof x === "string" ? x : JSON.stringify(x)).join(" ")), log() {} });
    return { guarded: p => routes[p][0] === requireAuth && routes[p][1] === requireAdmin, call: async (p, body) => {
      const r = { statusCode: 200, body: undefined, status(c) { r.statusCode = c; return r; }, json(b) { r.body = b; return r; } }, req = { method: "POST", path: p, params: { userId: M }, body, user: { id: ADMIN } };
      await routes[p][routes[p].length - 1](req, r, e => onError(e, req, r, () => {})); return r;
    } };
  }
  const BAN = "/api/admin/ban/:userId", UNBAN = "/api/admin/unban/:userId";
  // with the column
  let db = database(true), A = app(db), r = await A.call(BAN, { reason: "Removed in moderation: spam" }), u = db.t.users[0];
  check("B1 with the column: banned, the reason kept, one log row", r.statusCode === 200 && r.body.user.banned_at === NOW && u.ban_reason === "Removed in moderation: spam" && db.t.moderation_logs.length === 1 && db.t.moderation_logs[0].action === "ban" && db.t.moderation_logs[0].admin_id === ADMIN, JSON.stringify([r.body, u]));
  r = await A.call(UNBAN, { reason: "A mistake." });
  check("B2 with the column: unbanned, the reason cleared, logged", r.statusCode === 200 && r.body.user.banned_at === null && u.banned_at === null && u.ban_reason === null && db.t.moderation_logs[1].action === "unban", JSON.stringify([r.body, u]));
  r = await A.call(BAN, {}); check("B3 a ban with no reason works", r.statusCode === 200 && u.banned_at === NOW && u.ban_reason === null);
  const long = "x".repeat(499) + "\u{10400}" + "y".repeat(400); r = await A.call(BAN, { reason: long });
  check("B4 a long reason still bans: 500 characters on the member, whole in the log", r.statusCode === 200 && u.ban_reason === "x".repeat(499) + "\u{10400}" && db.t.moderation_logs[3].reason === long, r.statusCode + " " + String(u.ban_reason).length);
  // without it
  for (const code of ["PGRST204", "42703"]) for (const p of [BAN, UNBAN]) {
    db = database(false, code); A = app(db); logged.length = 0; r = await A.call(p, { reason: "spam" });
    check("N1 without the column (" + code + "), " + p.split("/")[3] + ": 503 that says why, nothing changed, nothing in the log of bans", r.statusCode === 503 && r.body.error === "Bans need migration 240 first. Nothing was changed." && r.body.reason === "not_ready" && db.t.users[0].banned_at === null && !db.t.moderation_logs.length, JSON.stringify([r.statusCode, r.body]));
    check("N2 and the server's log names the migration", logged.length === 1 && logged[0].includes("240_ban_reason.sql"), logged.join("|"));
  }
  db = database(true); delete db.t.users[0].updated_at; A = app(db); r = await A.call(BAN, { reason: "spam" });
  check("N3 any other failure is not blamed on 240", r.statusCode === 500 && r.body.error === "Internal server error", JSON.stringify(r.body));
  check("N4 both routes are the owner's only", A.guarded(BAN) && A.guarded(UNBAN));
  // the migration
  const mig = W.text(MIG), sql = mig.replace(/^--.*$/gm, ""), st = sql.split(";").map(s => s.trim()).filter(Boolean);
  check("M1 240 adds users.ban_reason, text and nullable, only if it is not there", st[0] === "ALTER TABLE public.users ADD COLUMN IF NOT EXISTS ban_reason text NULL");
  check("M2 its length check is dropped if there, then added by name", st[1] === "ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_ban_reason_len_chk" && st[2] === "ALTER TABLE public.users ADD CONSTRAINT users_ban_reason_len_chk CHECK (ban_reason IS NULL OR char_length(ban_reason) < 501)");
  check("M3 paste-safe: no less-or-equal or greater-or-equal, no DO block, no BEGIN or COMMIT, no other table", !/<=|>=|\bDO\s+\$|\bBEGIN\b|\bCOMMIT\b/i.test(sql) && st.length === 5 && !/\b(?:DELETE|INSERT|UPDATE|GRANT|DROP TABLE)\b/i.test(sql));
  const last = st[st.length - 1];
  check("M4 the last part only reads: four (check_name, ok) rows", /^SELECT '[^']+' AS check_name, .* AS ok/.test(last) && last.split("\nUNION ALL SELECT '").length === 4 && !/UNION SELECT/.test(last), last.slice(0, 120));
  const S = W.load(SC);
  check("M5 the schema check asks for it", S.SCHEMA_COLUMNS.some(e => e[0] === "users" && e[1].join() === "ban_reason" && e[2] === "240_ban_reason.sql"));
}
L.main("checkBanReason", MUTATIONS, suite).catch(e => { console.error(e); process.exitCode = 1; });
