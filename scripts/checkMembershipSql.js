#!/usr/bin/env node
/* ══════════════════════════════════════════════════════════════════════════
   scripts/checkMembershipSql.js — migration 209's two membership questions in
   SQL give the app's answers (CB1, Nov 28 2026).

   THE RULE. The database's money functions now check membership and test
   accounts themselves (the owner's decision of Nov 28 2026), through
   bf_is_member (209b) and bf_is_test_account (209a). Each must answer exactly
   what the app answers: server.js getUserPlan(...).active and
   lib/testAccounts.js isTestAccount.

   HOW, WITHOUT A DATABASE. The two function bodies are read out of
   supabase/migrations/209_money_safety.sql and EVALUATED AS WRITTEN: a small
   parser turns 209b's CASE expression (when/then/else, and/or/not, is null,
   in (...), <, >, =, + interval 'N days', now()) into a JavaScript function,
   and reads the owner id, the admin role, the subscription status filter, the
   sort order and the limit from the SQL text; 209a's id, trim and two ~*
   patterns are read the same way. Nothing in the port is typed here, so a
   change to the SQL changes the port's answers. The app's side is the REAL
   code: getUserPlan, getActiveSubscription, getUserById,
   subscriptionEntitlement, subscriptionExpiryState, pastDueGraceState,
   pastDueTimeOf, isOwnerAccount, isExemptRole and the two grace-day constants
   are lifted out of server.js into a vm over an in-memory users and
   subscriptions table, with process.env empty (the defaults, 3 and 14) and
   the clock fixed; isTestAccount is lib/testAccounts.js itself.

     A. 209a and 209b are STABLE SECURITY DEFINER sql functions with a fixed
        search_path, EXECUTE revoked from PUBLIC, anon and authenticated and
        granted to service_role only.
     B. the grace numbers in 209b are the server's defaults (an env var set on
        the server would need 209b changed: said here and in the report).
     C. every fixture: bf_is_member (the port) === getUserPlan(...).active.
        The fixtures cover every rule: the owner, role admin (any case),
        active and trialing within and past the 3-day grace and with no period
        end, past_due within and past 14 days counted from the period end and
        from the period start, past_due with nothing to count from, canceled
        and other statuses, the newest row deciding, the exact edges, the check
        account, a .invalid and a +bftest account with subscriptions, an
        ordinary free account, an unknown id and no id.
     D. every fixture: bf_is_test_account (the port) === isTestAccount: the id,
        +bftest (any case, any suffix), @bizforceai.invalid (trimmed, any
        case), near misses, no email, no users row, no id.
     E. (CB1B, Nov 28 2026) the boot guard: lib/membership.js graceDriftAlert
        holds 209b's numbers, and server.js's boot block, run in a vm with
        the env vars set and unset, raises the ops alert membership_grace_drift
        ("migration 209b must be re-run with the new numbers") only when
        they differ, and never stops the app.

   MUTATE=<name> changes the SQL text (or a grant) before the port is built,
   or (the guard-* and drift-* names) server.js or lib/membership.js in memory;
   every one must turn the run red. MUTATE=all runs them all.
   Nothing is written to any database. No network.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";
const fs = require("fs");
const vm = require("vm");
const path = require("path");
const MUT = require("./_shared");
const REPO = path.join(__dirname, "..");

const MUTATIONS = {
  "grace-4-days":         ["interval '3 days'", "interval '4 days'"],
  "past-due-15-days":     ["then now() < s.current_period_end + interval '14 days'", "then now() < s.current_period_end + interval '15 days'"],
  "no-trialing":          ["when s.status in ('active', 'trialing') then", "when s.status in ('active') then"],
  "oldest-row-decides":   ["order by s.created_at desc", "order by s.created_at asc"],
  "no-admin":             ["  when exists (select 1 from users u where u.id = p_user_id and lower(coalesce(u.role, '')) = 'admin') then true\n", ""],
  "admin-case-sensitive": ["lower(coalesce(u.role, '')) = 'admin'", "coalesce(u.role, '') = 'admin'"],
  "no-owner":             ["  when p_user_id = 'ea887c6e-e278-4a15-b7e9-cd78a9949b78'::uuid then true\n", ""],
  "null-end-revokes":     ["s.current_period_end is null or not (now() > s.current_period_end + interval '3 days')", "not (now() > s.current_period_end + interval '3 days')"],
  "grace-edge-strict":    ["not (now() > s.current_period_end + interval '3 days')", "now() < s.current_period_end + interval '3 days'"],
  "past-due-future-start": ["when s.current_period_start is not null and not (s.current_period_start > now())", "when s.current_period_start is not null"],
  "canceled-read":        ["      and s.status in ('active', 'trialing', 'past_due')\n", "      and s.status in ('active', 'trialing', 'past_due', 'canceled')\n"],
  "bftest-case":          ["~* '\\+bftest[^@]*@'", "~ '\\+bftest[^@]*@'"],
  "invalid-untrimmed":    ["or regexp_replace(coalesce(u.email, ''), '^\\s+|\\s+$', '', 'g') ~* '@bizforceai\\.invalid$'", "or coalesce(u.email, '') ~* '@bizforceai\\.invalid$'"],
  "wrong-test-id":        ["  p_user_id = '53e6b330-d31c-4958-a10b-516397e7b9c9'::uuid\n", "  p_user_id = '53e6b330-d31c-4958-a10b-516397e7b9ca'::uuid\n"],
  "member-to-authenticated": ["GRANT EXECUTE ON FUNCTION public.bf_is_member(uuid) TO service_role;", "GRANT EXECUTE ON FUNCTION public.bf_is_member(uuid) TO service_role, authenticated;"],
  "test-not-definer":     ["CREATE OR REPLACE FUNCTION public.bf_is_test_account(p_user_id uuid)\n RETURNS boolean\n LANGUAGE sql\n STABLE\n SECURITY DEFINER\n", "CREATE OR REPLACE FUNCTION public.bf_is_test_account(p_user_id uuid)\n RETURNS boolean\n LANGUAGE sql\n STABLE\n"]
};
// NAMED (Nov 28 2026, CB1B): the boot guard's mutations, [file, from, to] on server.js or lib/membership.js in memory
const GUARD_MUTATIONS = {
  "guard-no-raise":         ["server", "  opsAlerts.raise(\"membership_grace_drift\", GRACE_DRIFT);\n", ""],
  "guard-wrong-key":        ["server", "opsAlerts.raise(\"membership_grace_drift\", GRACE_DRIFT);", "opsAlerts.raise(\"grace_drift\", GRACE_DRIFT);"],
  "guard-stops-app":        ["server", "  opsAlerts.raise(\"membership_grace_drift\", GRACE_DRIFT);\n", "  opsAlerts.raise(\"membership_grace_drift\", GRACE_DRIFT);\n  process.exit(1);\n"],
  "drift-past-due-ignored": ["membership", "if (graceDays === SQL_GRACE_DAYS && pastDueDays === SQL_PAST_DUE_GRACE_DAYS) return null;", "if (graceDays === SQL_GRACE_DAYS) return null;"],
  "drift-wrong-number":     ["membership", "const SQL_GRACE_DAYS = 3, SQL_PAST_DUE_GRACE_DAYS = 14;", "const SQL_GRACE_DAYS = 3, SQL_PAST_DUE_GRACE_DAYS = 15;"],
  "drift-no-rerun-words":   ["membership", "migration 209b must be re-run with the new numbers\",", "check the grace days\","]
};
const MUTATE = process.env.MUTATE || "";
if (MUTATE === "all") MUT.runAllMutations(__filename, Object.keys(MUTATIONS).concat(Object.keys(GUARD_MUTATIONS)));
if (MUTATE && !MUTATIONS[MUTATE] && !GUARD_MUTATIONS[MUTATE]) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).concat(Object.keys(GUARD_MUTATIONS)).join(", ")); process.exit(2); }

let failures = 0, passes = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + detail + "]" : "")); }
}
const J = JSON.stringify;

/* ── the SQL, as the owner will paste it ─────────────────────────────────── */
let SQL = fs.readFileSync(path.join(REPO, "supabase", "migrations", "209_money_safety.sql"), "utf8").replace(/\r\n/g, "\n");
if (MUTATIONS[MUTATE]) SQL = MUT.replaceOnce(SQL, MUTATIONS[MUTATE][0], MUTATIONS[MUTATE][1], MUTATE);

function fnBlock(name) {
  const head = "CREATE OR REPLACE FUNCTION public." + name + "(";
  const at = SQL.indexOf(head);
  if (at < 0 || SQL.indexOf(head, at + 1) >= 0) throw new Error(name + " is not defined exactly once in 209");
  const open = SQL.indexOf("AS $function$\n", at), close = SQL.indexOf("\n$function$;", open);
  if (open < 0 || close < 0) throw new Error(name + ": no $function$ body");
  return { header: SQL.slice(at, open), body: SQL.slice(open + "AS $function$\n".length, close) };
}
const TEST_FN = fnBlock("bf_is_test_account"), MEMBER_FN = fnBlock("bf_is_member");

/* ── a parser for 209b's expression grammar ─────────────────────────────── */
const DAY = 86400000;
function tokenize(src) {
  const out = []; let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "'") { const j = src.indexOf("'", i + 1); out.push({ t: "str", v: src.slice(i + 1, j) }); i = j + 1; continue; }
    if (c === "(" || c === ")" || c === ",") { out.push({ t: c }); i++; continue; }
    if (c === "<" || c === ">" || c === "=" || c === "+") { out.push({ t: "op", v: c }); i++; continue; }
    const m = /^[A-Za-z_][A-Za-z_0-9.]*/.exec(src.slice(i));
    if (!m) throw new Error("parser: unexpected " + JSON.stringify(src.slice(i, i + 20)));
    out.push({ t: "word", v: m[0].toLowerCase() }); i += m[0].length;
  }
  return out;
}
function parseExpr(src) {
  const T = tokenize(src); let p = 0;
  const peek = () => T[p], isWord = w => T[p] && T[p].t === "word" && T[p].v === w;
  const eat = (t, v) => { const k = T[p]; if (!k || k.t !== t || (v !== undefined && k.v !== v)) throw new Error("parser: expected " + (v || t) + " at " + J(T.slice(p, p + 4))); p++; return k; };
  function orExpr() { let l = andExpr(); while (isWord("or")) { p++; const a = l, b = andExpr(); l = r => a(r) === true || b(r) === true ? true : (a(r) === null || b(r) === null ? null : false); } return l; }
  function andExpr() { let l = notExpr(); while (isWord("and")) { p++; const a = l, b = notExpr(); l = r => a(r) === false || b(r) === false ? false : (a(r) === null || b(r) === null ? null : true); } return l; }
  function notExpr() { if (isWord("not")) { p++; const a = notExpr(); return r => (a(r) === null ? null : !a(r)); } return cmpExpr(); }
  function cmpExpr() {
    const a = addExpr();
    if (isWord("is")) { p++; const neg = isWord("not"); if (neg) p++; eat("word", "null"); return r => (neg ? a(r) !== null : a(r) === null); }
    if (isWord("in")) { p++; eat("("); const set = []; for (;;) { set.push(eat("str").v); if (peek().t === ",") { p++; continue; } break; } eat(")");
      return r => (a(r) === null ? null : set.indexOf(a(r)) !== -1); }
    if (peek() && peek().t === "op" && /[<>=]/.test(peek().v)) { const op = eat("op").v, b = addExpr();
      return r => { const x = a(r), y = b(r); if (x === null || y === null) return null; return op === "<" ? x < y : op === ">" ? x > y : x === y; }; }
    return a;
  }
  function addExpr() {
    let a = primary();
    while (peek() && peek().t === "op" && peek().v === "+") { p++; eat("word", "interval"); const iv = eat("str").v; const m = /^(\d+) days$/.exec(iv);
      if (!m) throw new Error("parser: interval " + iv); const ms = Number(m[1]) * DAY, base = a; a = r => (base(r) === null ? null : base(r) + ms); }
    return a;
  }
  function primary() {
    const k = peek();
    if (k.t === "(") { p++; const e = orExpr(); eat(")"); return e; }
    if (k.t === "str") { p++; return () => k.v; }
    if (k.t === "word" && k.v === "case") return caseExpr();
    if (k.t === "word" && k.v === "true") { p++; return () => true; }
    if (k.t === "word" && k.v === "false") { p++; return () => false; }
    if (k.t === "word" && k.v === "now") { p++; eat("("); eat(")"); return r => r.__now; }
    if (k.t === "word" && /^s\.[a-z_]+$/.test(k.v)) { p++; const col = k.v.slice(2); return r => (r[col] == null ? null : (/^current_period_|created_at$/.test(col) ? new Date(r[col]).getTime() : r[col])); }
    throw new Error("parser: unexpected " + J(k));
  }
  function caseExpr() {
    eat("word", "case"); const arms = []; let otherwise = () => null;
    while (isWord("when")) { p++; const c = orExpr(); eat("word", "then"); arms.push([c, orExpr()]); }
    if (isWord("else")) { p++; otherwise = orExpr(); }
    eat("word", "end");
    return r => { for (const [c, v] of arms) if (c(r) === true) return v(r); return otherwise(r); };
  }
  const e = orExpr();
  if (p !== T.length) throw new Error("parser: left over " + J(T.slice(p, p + 6)));
  return e;
}

/* ── 209b, read and built ───────────────────────────────────────────────── */
function buildMemberPort() {
  const b = MEMBER_FN.body;
  const lines = b.split("\n");
  if (lines[0] !== "select case" || lines[1] !== "  when p_user_id is null then false") throw new Error("209b does not open as read");
  let i = 2;
  const owner = /^  when p_user_id = '([0-9a-f-]{36})'::uuid then true$/.exec(lines[i]); if (owner) i++;
  const admin = /^  when exists \(select 1 from users u where u\.id = p_user_id and (lower\()?coalesce\(u\.role, ''\)\)? = '([a-z]+)'\) then true$/.exec(lines[i]); if (admin) i++;
  if (lines[i] !== "  else coalesce((" || lines[i + 1] !== "    select case") throw new Error("209b: the subscription arm is not where expected: " + J(lines[i]));
  const fromAt = lines.indexOf("    from subscriptions s");
  const caseSrc = lines.slice(i + 1, fromAt).join("\n").replace(/^\s*select /, "");
  const tail = lines.slice(fromAt).join("\n");
  const m = /^    from subscriptions s\n    where s\.user_id = p_user_id\n      and s\.status in \(([^)]*)\)\n    order by s\.created_at (desc|asc)\n    limit (\d+)\n  \), false\)\nend$/.exec(tail);
  if (!m) throw new Error("209b: the subscription read is not as expected: " + J(tail));
  const statusSet = m[1].split(",").map(x => x.trim().replace(/^'|'$/g, "")), desc = m[2] === "desc", limit = Number(m[3]);
  const expr = parseExpr(caseSrc);
  return {
    read: { owner: owner && owner[1], adminRole: admin && admin[2], adminLower: !!(admin && admin[1]), statusSet, desc, limit, caseSrc },
    ask(db, id, nowMs) {
      if (id == null) return false;
      if (owner && id.toLowerCase() === owner[1]) return true;
      if (admin) { const u = db.users.find(x => x.id === id); const role = u && u.role != null ? String(u.role) : "";
        if (u && (admin[1] ? role.toLowerCase() : role) === admin[2]) return true; }
      const rows = db.subscriptions.filter(s => s.user_id === id && statusSet.indexOf(s.status) !== -1)
        .sort((x, y) => (desc ? -1 : 1) * (new Date(x.created_at) - new Date(y.created_at))).slice(0, limit);
      if (!rows.length) return false;
      const v = expr(Object.assign({ __now: nowMs }, rows[0]));
      return v === null ? false : v;   // coalesce(..., false)
    }
  };
}

/* ── 209a, read and built ───────────────────────────────────────────────── */
function buildTestPort() {
  const b = TEST_FN.body;
  const m = /^select p_user_id is not null and \(\n  p_user_id = '([0-9a-f-]{36})'::uuid\n  or exists \(\n    select 1 from users u\n    where u\.id = p_user_id\n      and \(([^\n]+)\n        or ([^\n]+)\)\n  \)\n\)$/.exec(b);
  if (!m) throw new Error("209a is not shaped as read: " + J(b));
  function pattern(clause) {
    const trimmed = /^regexp_replace\(coalesce\(u\.email, ''\), '\^\\s\+\|\\s\+\$', '', 'g'\) (~\*?) '([^']+)'$/.exec(clause);
    const plain = /^coalesce\(u\.email, ''\) (~\*?) '([^']+)'$/.exec(clause);
    const k = trimmed || plain; if (!k) throw new Error("209a: a pattern clause is not as read: " + clause);
    const re = new RegExp(k[2], k[1] === "~*" ? "i" : "");
    return email => re.test(trimmed ? email.replace(/^\s+|\s+$/g, "") : email);
  }
  const p1 = pattern(m[2]), p2 = pattern(m[3]);
  return {
    read: { id: m[1], clauses: [m[2], m[3]] },
    ask(db, id) {
      if (id == null) return false;
      if (id.toLowerCase() === m[1]) return true;
      const u = db.users.find(x => x.id === id); if (!u) return false;
      const email = u.email == null ? "" : String(u.email);
      return p1(email) || p2(email);
    }
  };
}

/* ── the app, lifted ────────────────────────────────────────────────────── */
let SERVER = fs.readFileSync(path.join(REPO, "server.js"), "utf8").replace(/\r\n/g, "\n");
if (GUARD_MUTATIONS[MUTATE] && GUARD_MUTATIONS[MUTATE][0] === "server") SERVER = MUT.replaceOnce(SERVER, GUARD_MUTATIONS[MUTATE][1], GUARD_MUTATIONS[MUTATE][2], MUTATE);
/* NAMED (Nov 28 2026, CB1B): lib/membership.js, compiled from its text (so a drift-* mutation is in memory only) */
function membershipLib() {
  const file = path.join(REPO, "lib", "membership.js"), Module = require("module");
  let src = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
  if (GUARD_MUTATIONS[MUTATE] && GUARD_MUTATIONS[MUTATE][0] === "membership") src = MUT.replaceOnce(src, GUARD_MUTATIONS[MUTATE][1], GUARD_MUTATIONS[MUTATE][2], MUTATE);
  const m = new Module(file, module); m.filename = file; m.paths = Module._nodeModulePaths(path.dirname(file)); m._compile(src, file); return m.exports;
}
/* the boot block: the two grace constants and the guard, as server.js has them, in a vm with the env given */
function bootWith(env) {
  const head = "const GRACE_DRIFT = ", at = SERVER.indexOf(head);
  if (at < 0 || SERVER.indexOf(head, at + 1) >= 0) throw new Error("server.js: the boot guard is not there once");
  const ifAt = SERVER.indexOf("if (GRACE_DRIFT) {", at); if (ifAt < 0) throw new Error("server.js: no if (GRACE_DRIFT)");
  const block = SERVER.slice(at, MUT.braceMatch(SERVER, SERVER.indexOf("{", ifAt)) + 1);
  const src = [liftIife("const SUBSCRIPTION_GRACE_DAYS = (function () {"), liftConst("const PAST_DUE_GRACE_DEFAULT_DAYS = "), liftConst("const PAST_DUE_GRACE_MAX_DAYS = "),
    liftFn("parsePastDueGraceDays"), liftConst("const SUBSCRIPTION_PAST_DUE_GRACE_DAYS = "), block].join("\n");
  const raised = [], errors = [], exits = [], lib = membershipLib();
  const ctx = { process: { env: env, exit: c => exits.push(c) }, console: { error: m => errors.push(String(m)), log() {}, warn() {} },
    opsAlerts: { raise: (k, i) => { raised.push([k, i]); return Promise.resolve({ sent: false, reason: "disabled" }); } },
    require: p => { if (p !== "./lib/membership") throw new Error("unexpected require " + p); return lib; }, Number, Math, String, isFinite };
  let threw = null; try { vm.runInNewContext(src, ctx); } catch (e) { threw = e.message; }
  return { raised, errors, exits, threw, block };
}
function liftFn(name) {
  const m = new RegExp("^(?:async )?function " + name + "\\(", "m").exec(SERVER);
  if (!m) throw new Error("server.js: function " + name + " not found");
  return SERVER.slice(m.index, MUT.braceMatch(SERVER, SERVER.indexOf(") {", m.index) + 2));
}
function liftConst(head) {
  const at = SERVER.indexOf(head); if (at < 0 || SERVER.indexOf(head, at + 1) >= 0) throw new Error("server.js: " + head + " not found once");
  const end = SERVER.indexOf(";\n", at); return SERVER.slice(at, end + 1);
}
function liftIife(head) {
  const at = SERVER.indexOf(head); if (at < 0) throw new Error("server.js: " + head + " not found");
  const close = MUT.braceMatch(SERVER, SERVER.indexOf("{", at));
  if (SERVER.slice(close, close + 4) !== ")();") throw new Error(head + " does not end as an IIFE");
  return SERVER.slice(at, close + 4);
}
const APP_SRC = [
  liftIife("const SUBSCRIPTION_GRACE_DAYS = (function () {"), liftConst("const PAST_DUE_GRACE_DEFAULT_DAYS = "), liftConst("const PAST_DUE_GRACE_MAX_DAYS = "), liftFn("parsePastDueGraceDays"),
  liftConst("const SUBSCRIPTION_PAST_DUE_GRACE_DAYS = "), liftConst("var ADMIN_EXEMPT_PLAN = "), liftConst("var OWNER_PASS_PLAN = "),
  ["getUserPlan", "getActiveSubscription", "getUserById", "subscriptionEntitlement", "subscriptionExpiryState", "pastDueGraceState",
   "pastDueTimeOf", "isOwnerAccount", "isExemptRole"].map(liftFn).join("\n\n"),
  "this.__getUserPlan = getUserPlan; this.__grace = [SUBSCRIPTION_GRACE_DAYS, SUBSCRIPTION_PAST_DUE_GRACE_DAYS];"
].join("\n\n");

function fakeSupabase(db) {
  return { from(table) {
    const q = { f: [], order: null, limit: null };
    const api = {
      select() { return api; }, eq(c, v) { q.f.push(r => r[c] === v); return api; }, in(c, vs) { q.f.push(r => vs.indexOf(r[c]) !== -1); return api; },
      order(c, o) { q.order = [c, o && o.ascending === false]; return api; }, limit(n) { q.limit = n; return api; },
      maybeSingle() {
        let rows = db[table].filter(r => q.f.every(f => f(r)));
        if (q.order) rows = rows.slice().sort((x, y) => (q.order[1] ? -1 : 1) * (new Date(x[q.order[0]]) - new Date(y[q.order[0]])));
        if (q.limit != null) rows = rows.slice(0, q.limit);
        return Promise.resolve(rows.length > 1 ? { data: null, error: { message: "more than one row" } } : { data: rows[0] ? JSON.parse(JSON.stringify(rows[0])) : null, error: null });
      }
    };
    return api;
  } };
}
function appFor(db, nowMs) {
  class FixedDate extends Date { constructor(...a) { if (a.length) super(...a); else super(nowMs); } static now() { return nowMs; } }
  const ctx = { supabase: fakeSupabase(db), process: { env: {} }, Date: FixedDate, Number, String, Math, JSON, Promise,
    console: { log() {}, warn() {}, error() {} }, OWNER_ACCOUNT_ID: require("../lib/ownerAccount").OWNER_ACCOUNT_ID,
    getPlanConfig: () => null, ADMIN_EXEMPT_CONFIG: null };
  vm.createContext(ctx); vm.runInContext(APP_SRC, ctx);
  return ctx;
}

/* ── fixtures ───────────────────────────────────────────────────────────── */
const NOW = Date.parse("2026-11-28T12:00:00.000Z");
const at = d => new Date(NOW + d * DAY).toISOString();
const OWNER = require("../lib/ownerAccount").OWNER_ACCOUNT_ID;
const CHECK_ACCOUNT = "53e6b330-d31c-4958-a10b-516397e7b9c9";
let n = 0; const uid = () => "c0ffee00-0000-4000-8000-" + String(++n).padStart(12, "0");
const users = [], subscriptions = [];
let rowSeq = 0;
function person(label, user, subs) {
  const id = user && user.id !== undefined ? user.id : uid();
  if (user !== null) users.push(Object.assign({ id, email: "member" + n + "@example.com", role: "user" }, user || {}, { id }));
  (subs || []).forEach((s, k) => subscriptions.push(Object.assign({ id: "sub-" + (++rowSeq), user_id: id, plan: "all_access", created_at: at(-100 + k) }, s)));
  return { label, id };
}
const M = [
  person("the owner, no subscription", { id: OWNER, email: "owner@example.com" }),
  person("role admin, no subscription", { role: "admin" }),
  person("role Admin (capitals), no subscription", { role: "Admin" }),
  person("role admin, canceled row", { role: "ADMIN" }, [{ status: "canceled", current_period_end: at(-60) }]),
  person("active, period ends in 10 days", {}, [{ status: "active", current_period_end: at(10) }]),
  person("active, no period end", {}, [{ status: "active", current_period_end: null }]),
  person("active, ended 2 days ago (within 3)", {}, [{ status: "active", current_period_end: at(-2) }]),
  person("active, ended exactly 3 days ago (the edge)", {}, [{ status: "active", current_period_end: at(-3) }]),
  person("active, ended 3 days and 1 ms ago", {}, [{ status: "active", current_period_end: new Date(NOW - 3 * DAY - 1).toISOString() }]),
  person("active, ended 4 days ago (expired past grace)", {}, [{ status: "active", current_period_end: at(-4) }]),
  person("trialing, ends in 5 days", {}, [{ status: "trialing", current_period_end: at(5) }]),
  person("trialing, ended 10 days ago", {}, [{ status: "trialing", current_period_end: at(-10) }]),
  person("past_due, fell due 10 days ago (end)", {}, [{ status: "past_due", current_period_end: at(-10), current_period_start: at(-40) }]),
  person("past_due, fell due 15 days ago (end)", {}, [{ status: "past_due", current_period_end: at(-15), current_period_start: at(-45) }]),
  person("past_due, fell due exactly 14 days ago (the edge)", {}, [{ status: "past_due", current_period_end: at(-14), current_period_start: at(-44) }]),
  person("past_due, falls due now", {}, [{ status: "past_due", current_period_end: at(0), current_period_start: at(-30) }]),
  person("past_due, end ahead, start 5 days ago", {}, [{ status: "past_due", current_period_end: at(25), current_period_start: at(-5) }]),
  person("past_due, end ahead, start 20 days ago", {}, [{ status: "past_due", current_period_end: at(10), current_period_start: at(-20) }]),
  person("past_due, no end, start 3 days ago", {}, [{ status: "past_due", current_period_end: null, current_period_start: at(-3) }]),
  person("past_due, end and start both ahead", {}, [{ status: "past_due", current_period_end: at(30), current_period_start: at(2) }]),
  person("past_due, nothing to count from", {}, [{ status: "past_due", current_period_end: null, current_period_start: null }]),
  person("canceled only", {}, [{ status: "canceled", current_period_end: at(20) }]),
  person("unpaid only", {}, [{ status: "unpaid", current_period_end: at(20) }]),
  person("incomplete only", {}, [{ status: "incomplete", current_period_end: at(20) }]),
  person("newest row decides: old active, new past_due past grace", {}, [{ status: "active", current_period_end: at(20) }, { status: "past_due", current_period_end: at(-30) }]),
  person("newest row decides: old past_due past grace, new active", {}, [{ status: "past_due", current_period_end: at(-30) }, { status: "active", current_period_end: at(20) }]),
  person("a newer canceled row is not read: old active stands", {}, [{ status: "active", current_period_end: at(20) }, { status: "canceled", current_period_end: at(-1) }]),
  person("newest row decides: old trialing, new expired active", {}, [{ status: "trialing", current_period_end: at(20) }, { status: "active", current_period_end: at(-9) }]),
  person("the check account, entitled row", { id: CHECK_ACCOUNT, email: "subject@example.com" }, [{ status: "active", current_period_end: at(20) }]),
  person("an entitled .invalid account", { email: "entitled@bizforceai.invalid" }, [{ status: "active", current_period_end: null }]),
  person("a +bftest account, trialing", { email: "owner+bftest2@example.com" }, [{ status: "trialing", current_period_end: at(3) }]),
  person("an ordinary free account", {}),
  person("an expired member (lapsed, balance frozen)", {}, [{ status: "canceled", current_period_end: at(-90) }, { status: "active", current_period_end: at(-60) }]),
  person("no users row, active subscription", null, [{ status: "active", current_period_end: at(20) }])
];
const T = [
  { label: "the check account by id (in capitals), its users row aside", id: CHECK_ACCOUNT.toUpperCase() },
  person("+bftest", { email: "hiram+bftest@example.com" }),
  person("+bftest with a suffix", { email: "hiram+bftest3@example.com" }),
  person("+BFTEST in capitals", { email: "Hiram+BFTEST9@Example.com" }),
  person("@bizforceai.invalid", { email: "clean-run-1@bizforceai.invalid" }),
  person("@BIZFORCEAI.INVALID in capitals, padded", { email: "  Check@BizForceAI.Invalid \t" }),
  person("padded +bftest", { email: "  a+bftest@x.com  " }),
  person("near miss: bftest with no plus", { email: "bftest@example.com" }),
  person("near miss: .invalid then more", { email: "a@bizforceai.invalid.com" }),
  person("near miss: +bftest after the @", { email: "a@b+bftest.com" }),
  person("near miss: other .invalid domain", { email: "a@example.invalid" }),
  person("no email", { email: null }),
  person("empty email", { email: "" }),
  person("an ordinary account", { email: "someone@example.com" }),
  person("no users row", null)
];
T.push({ label: "no id", id: null }); M.push({ label: "no id", id: null });
const DB = { users, subscriptions };

(async function main() {
  let memberPort, testPort, buildErr = null;
  try { memberPort = buildMemberPort(); testPort = buildTestPort(); } catch (e) { buildErr = e; }

  console.log("\n══ A. the two functions as declared (209a, 209b)" + (MUTATE ? " — MUTATED (" + MUTATE + ")" : "") + " ══");
  check("A0. 209a and 209b were read and parsed", !buildErr, buildErr && buildErr.message);
  if (buildErr) { console.log("\nCHECKS FAILED: " + failures); process.exit(1); }
  for (const [name, fn] of [["bf_is_test_account", TEST_FN], ["bf_is_member", MEMBER_FN]]) {
    check("A1. " + name + " is RETURNS boolean, LANGUAGE sql, STABLE, SECURITY DEFINER, SET search_path TO 'public'",
      fn.header === "CREATE OR REPLACE FUNCTION public." + name + "(p_user_id uuid)\n RETURNS boolean\n LANGUAGE sql\n STABLE\n SECURITY DEFINER\n SET search_path TO 'public'\n", J(fn.header));
    const grants = SQL.split("\n").filter(l => /^(GRANT|REVOKE) /.test(l) && l.indexOf("public." + name + "(uuid)") !== -1);
    check("A2. " + name + ": EXECUTE revoked from PUBLIC, anon and authenticated, granted to service_role only",
      J(grants) === J(["REVOKE EXECUTE ON FUNCTION public." + name + "(uuid) FROM PUBLIC, anon, authenticated;", "GRANT EXECUTE ON FUNCTION public." + name + "(uuid) TO service_role;"]), J(grants));
  }
  console.log("    read from 209b: " + J(Object.assign({}, memberPort.read, { caseSrc: memberPort.read.caseSrc.length + " characters" })));
  console.log("    read from 209a: " + J(testPort.read));
  check("A3. the SQL names the app's owner account and check account", memberPort.read.owner === OWNER && testPort.read.id === require("../lib/testAccounts").TEST_ACCOUNTS.ids[0],
    J([memberPort.read.owner, testPort.read.id]));
  check("A4. the SQL's two patterns are lib/testAccounts.js's two, character for character",
    J(testPort.read.clauses.map(c => (/'([^']+)'$/.exec(c) || [])[1])) === J(require("../lib/testAccounts").TEST_ACCOUNTS.emailPatterns.map(r => r.source)), J(testPort.read.clauses));

  console.log("\n══ B. the grace numbers ══");
  const app0 = appFor(DB, NOW);
  const caseDays = (memberPort.read.caseSrc.match(/interval '(\d+) days'/g) || []).map(x => Number(/\d+/.exec(x)[0]));
  check("B1. with no env vars set the server's grace is 3 days (active/trialing) and 14 days (past_due)", J(app0.__grace) === J([3, 14]), J(app0.__grace));
  check("B2. 209b's intervals are those defaults: 3 once, then 14 twice (if SUBSCRIPTION_GRACE_DAYS or SUBSCRIPTION_PAST_DUE_GRACE_DAYS is ever set on the server, 209b must change)",
    J(caseDays) === J([app0.__grace[0], app0.__grace[1], app0.__grace[1]]), J(caseDays));

  console.log("\n══ C. bf_is_member === getUserPlan(...).active, " + M.length + " fixtures ══");
  for (const f of M) {
    const app = appFor(DB, NOW);
    const want = (await app.__getUserPlan(f.id)).active === true;
    const got = memberPort.ask(DB, f.id, NOW);
    check("C. " + f.label + ": " + (want ? "member" : "not a member"), got === want, "SQL " + got + ", app " + want);
  }
  const shapes = { member: M.filter(f => memberPort.ask(DB, f.id, NOW)).length };
  check("C. the fixtures reach both answers (members and not)", shapes.member > 5 && shapes.member < M.length - 5, J(shapes));

  console.log("\n══ D. bf_is_test_account === isTestAccount, " + T.length + " fixtures ══");
  const { isTestAccount } = require("../lib/testAccounts");
  for (const f of T) {
    const row = f.id == null ? null : users.find(u => u.id === f.id);
    const want = f.id == null ? isTestAccount(null) : isTestAccount(row || { id: f.id });
    const got = testPort.ask(DB, f.id);
    check("D. " + f.label + ": " + (want ? "a test account" : "not a test account"), got === want, "SQL " + got + ", app " + want);
  }
  for (const f of M) {
    const row = users.find(u => u.id === f.id);
    const want = f.id == null ? false : isTestAccount(row || { id: f.id });
    if (testPort.ask(DB, f.id) !== want) check("D. (member fixture) " + f.label, false, "SQL " + testPort.ask(DB, f.id) + ", app " + want);
  }
  check("D. the member fixtures agree on the test question too (the check account, .invalid and +bftest are tests; the rest are not)",
    M.filter(f => testPort.ask(DB, f.id)).length === 3, M.filter(f => testPort.ask(DB, f.id)).map(f => f.label).join(", "));

  /* NAMED (Nov 28 2026, CB1B): the boot guard (if SUBSCRIPTION_GRACE_DAYS or SUBSCRIPTION_PAST_DUE_GRACE_DAYS moves the numbers, 209b must be re-run) */
  console.log("\n══ E. the grace-drift boot guard ══");
  const ML = membershipLib();
  check("E1. lib/membership.js holds 209b's numbers: its SQL grace days are 209b's intervals (3 once, then 14 twice)",
    J(caseDays) === J([ML.SQL_GRACE_DAYS, ML.SQL_PAST_DUE_GRACE_DAYS, ML.SQL_PAST_DUE_GRACE_DAYS]), J([ML.SQL_GRACE_DAYS, ML.SQL_PAST_DUE_GRACE_DAYS]) + " vs " + J(caseDays));
  const drifts = [[4, 14], [3, 15], [0, 14], [3, 0], [90, 30]].map(p => ML.graceDriftAlert(p[0], p[1]));
  check("E2. graceDriftAlert: null at 3 and 14; an alert for 4/14, 3/15, 0/14, 3/0 and 90/30 that says 209b must be re-run with the new numbers and names both",
    ML.graceDriftAlert(3, 14) === null && drifts.every((d, i) => d && /migration 209b must be re-run with the new numbers/.test(d.what) &&
      d.error.indexOf("SUBSCRIPTION_GRACE_DAYS " + [4, 3, 0, 3, 90][i] + ", SUBSCRIPTION_PAST_DUE_GRACE_DAYS " + [14, 15, 14, 0, 30][i]) === 0 && /209_money_safety\.sql part b/.test(d.where)), J(drifts.slice(0, 2)));
  const quiet = [{}, { SUBSCRIPTION_GRACE_DAYS: "", SUBSCRIPTION_PAST_DUE_GRACE_DAYS: " " }, { SUBSCRIPTION_GRACE_DAYS: "3", SUBSCRIPTION_PAST_DUE_GRACE_DAYS: "14" }].map(bootWith);
  check("E3. boot with the env vars unset, blank, or 3 and 14: no alert, nothing logged, the app runs on",
    quiet.every(b => !b.threw && !b.raised.length && !b.errors.length && !b.exits.length), J(quiet.map(b => [b.threw, b.raised.length, b.errors.length, b.exits.length])));
  const loud = [{ SUBSCRIPTION_GRACE_DAYS: "5" }, { SUBSCRIPTION_PAST_DUE_GRACE_DAYS: "10" }, { SUBSCRIPTION_GRACE_DAYS: "0", SUBSCRIPTION_PAST_DUE_GRACE_DAYS: "0" }].map(bootWith);
  check("E4. boot with SUBSCRIPTION_GRACE_DAYS 5, SUBSCRIPTION_PAST_DUE_GRACE_DAYS 10, or both 0: one ops alert membership_grace_drift saying 209b must be re-run, with the numbers",
    loud.every(b => b.raised.length === 1 && b.raised[0][0] === "membership_grace_drift" && /migration 209b must be re-run with the new numbers/.test(b.raised[0][1].what)) &&
    loud[0].raised[0][1].error.indexOf("SUBSCRIPTION_GRACE_DAYS 5, SUBSCRIPTION_PAST_DUE_GRACE_DAYS 14") === 0 && loud[1].raised[0][1].error.indexOf("SUBSCRIPTION_GRACE_DAYS 3, SUBSCRIPTION_PAST_DUE_GRACE_DAYS 10") === 0,
    J(loud.map(b => b.raised.map(r => [r[0], r[1].error]))));
  check("E5. ...and the app keeps running: nothing thrown, no exit, the drift logged once under [membership] GRACE DRIFT",
    loud.every(b => !b.threw && !b.exits.length && b.errors.length === 1 && b.errors[0].indexOf("[membership] GRACE DRIFT ") === 0), J(loud.map(b => [b.threw, b.exits, b.errors])));
  check("E6. the guard runs at boot, right after SUBSCRIPTION_PAST_DUE_GRACE_DAYS is set (top level, not inside a route or a job)",
    SERVER.indexOf("const SUBSCRIPTION_PAST_DUE_GRACE_DAYS = parsePastDueGraceDays(process.env.SUBSCRIPTION_PAST_DUE_GRACE_DAYS);\n\n/* NAMED (Nov 28 2026, CB1B): the boot guard.") !== -1 &&
    SERVER.indexOf("\nconst GRACE_DRIFT = require(\"./lib/membership\").graceDriftAlert(SUBSCRIPTION_GRACE_DAYS, SUBSCRIPTION_PAST_DUE_GRACE_DAYS);\nif (GRACE_DRIFT) {\n") !== -1);

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures + " of " + (failures + passes)); process.exit(1); }
  console.log("ALL " + passes + " CHECKS PASSED");
  process.exit(0);
})().catch(e => { console.error("The check threw: " + (e && e.stack || e)); process.exit(1); });
