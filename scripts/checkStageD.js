"use strict";
/* ═════════════════════════════════════════════════════════════════════
   checkStageD.js - SD 2026-12-24: Stage D, the moat: Across BizForce
   (lib/collective.js), Buyers inside BizForce (lib/insideBuyers.js),
   Invite and earn (lib/referrals.js), their routes and jobs in server.js,
   migration 239 and the lists that name its tables.

   SD 2026-12-24: a new check. BEFORE: none.

   Everything runs on an in-memory database. No network, no model (a stub
   counts any call: there must be none), no web search, no lead search, no
   push, no sign-in, and NO BizCash moves: the wallet credit is a stub that
   records its calls.

     C  collective: 10 or more members in every compared group; test and
        owner accounts never counted; totals only, never an id or one
        member's numbers; nothing when the difference is not real; by
        category and across all; Apply makes one applied lesson (Undo is
        the lessons' own); Not for me; another member's choice untouched
     I  inside buyers: only PUBLIC posts asking for something become
        leads, never the member's own, a blocked account's or a Not for me
        word; Lead Radar's daily cap; searches and saves are counts only
     R  referrals: the code; the join carry; own, invalid, unknown and old
        accounts ignored; paid only on a real paid subscription; rewarded
        once after 30 days; void on a refund or cancellation; the referrer
        must be paid; the monthly cap; type "reward" with the
        "referral_reward:<id>" memo; the invitee never credited
     S  server.js: the routes and their guards, the search log, the sign-up
        carry, the three jobs and the prompt order
     M  migration 239 (paste-safe, RLS on, no policies, its verify query),
        backup, the schema check, Your Data (pending-safe) and the README

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════ */
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const H = require("./_p21Harness");

const CO = "@lib/collective.js", IB = "@lib/insideBuyers.js", RF = "@lib/referrals.js", SRV = "@server.js", MIG = "@supabase/migrations/239_stage_d_moat.sql";
const BK = "@lib/backup.js", SCH = "@lib/schemaCheck.js", YD = "@lib/yourData.js", RM = "@README.md", JS = "@lib/jobSchedules.js";
const MUTATIONS = {
  /* collective */
  "co-groups-under-k": [[CO, "  if (as.length < MIN_GROUP || bs.length < MIN_GROUP) return null;", "  if (as.length < 1 || bs.length < 1) return null;"]],
  "co-ratio-under-k": [[CO, "    if (ratios.length < MIN_GROUP) return null;", "    if (ratios.length < 2) return null;"]],
  "co-lift-any": [[CO, "  if (!(up >= MIN_LIFT)) return null;\n", ""]],
  "co-ratio-lift-any": [[CO, "    if (!(lift >= MIN_LIFT)) return null;\n", ""]],
  "co-zero-group": [[CO, "  if (!(meanA > 0) || !(meanB > 0)) return null;\n", ""]],
  "co-tests-counted": [[CO, "if (u && u.id && !isUncountedAccount(u)) keep.add(u.id);", "if (u && u.id) keep.add(u.id);"]],
  "co-no-all-category": [[CO, "  var groups = [{ category: null, ids: ids }];", "  var groups = [];"]],
  "co-body-unfilled": [[CO, "body: fill(text.body, result.pct).slice(0, 300)", "body: text.body.slice(0, 300)"]],
  "co-wrong-side": [[CO, "return { side: meanA >= meanB ? \"a\" : \"b\",", "return { side: \"a\","]],
  "co-tick-ungated": [[CO, "  if (env.ENABLE_COLLECTIVE !== \"true\") return { skipped: \"disabled\" };\n", ""]],
  "co-tick-wrong-job": [[CO, "const JOB_NAME = \"weekly_collective\";", "const JOB_NAME = \"weekly_learning\";"]],
  "co-list-other-category": [[CO, "row && Number(row.member_count) > MIN_GROUP - 1 && (row.category === null || (cat !== null && row.category === cat))", "row && Number(row.member_count) > MIN_GROUP - 1"]],
  "co-list-small-k": [[CO, "return row && Number(row.member_count) > MIN_GROUP - 1 && (", "return row && ("]],
  "co-hidden-shown": [[CO, "var ch = choices.get(row.id); return !ch || ch.choice !== \"hidden\";", "return true;"]],
  "co-read-swallowed": [[CO, "  if (r.error) throw r.error;\n  return (r.data || []).filter(function (row) {", "  return (r.data || []).filter(function (row) {"]],
  "co-apply-suggested": [[CO, "sample_size: Number(row.member_count), status: \"applied\",", "sample_size: Number(row.member_count), status: \"suggested\","]],
  "co-apply-agent": [[CO, "user_id: userId, agent_type: row.agent_type, title: row.title", "user_id: userId, agent_type: \"oracle\", title: row.title"]],
  "co-apply-no-source": [[CO, "{ source: \"collective\", insight_id: row.id,", "{ insight_id: row.id,"]],
  "co-apply-twice": [[CO, "  if (c.data && c.data.choice === \"applied\" && c.data.lesson_id) return { status: 200, lesson_id: c.data.lesson_id, already: true };\n", ""]],
  "co-apply-after-hide": [[CO, "  if (c.data && c.data.choice === \"hidden\") return { status: 409 };\n", ""]],
  "co-apply-no-choice": [[CO, "  var w = await supabase.from(CHOICES_TABLE).upsert({ user_id: userId, insight_id: id, choice: \"applied\", lesson_id: l.data.id, created_at: stamp }, { onConflict: \"user_id,insight_id\" });\n  if (w.error) throw w.error;\n", ""]],
  "co-hide-other-member": [[CO, "choice: \"hidden\", created_at: new Date(nowMs).toISOString() }, { onConflict: \"user_id,insight_id\" });", "choice: \"hidden\", created_at: new Date(nowMs).toISOString() }, { onConflict: \"insight_id\" });"]],
  /* inside buyers */
  "ib-own-post": [[IB, "      if (!p.author_id || p.author_id === m.user_id) continue;", "      if (!p.author_id) continue;"]],
  "ib-blocked": [[IB, "      if (blocked.has(m.user_id + \">\" + p.author_id) || blocked.has(p.author_id + \">\" + m.user_id)) continue;\n", ""]],
  "ib-not-for-me": [[IB, "      if (RADAR.hitsNotForMe(p.body, m.fp.not_for_me)) continue;\n", ""]],
  "ib-any-post": [[IB, "  var posts = (r.data || []).filter(asksForSomething);", "  var posts = (r.data || []);"]],
  "ib-followers-posts": [[IB, ".eq(\"status\", \"published\").eq(\"audience\", \"public\").gt(\"published_at\", since)", ".eq(\"status\", \"published\").gt(\"published_at\", since)"]],
  "ib-source-off": [[IB, "m.fp.sources.bizforce && m.fp.keywords.length", "m.fp.keywords.length"]],
  "ib-no-cap": [[IB, "    if (room < 1) continue;\n", ""], [IB, "for (var j = 0; j < posts.length && rows.length < room; j++)", "for (var j = 0; j < posts.length; j++)"]],
  "ib-cap-ignores-today": [[IB, "    var room = cap - (today.data || []).length;", "    var room = cap;"]],
  "ib-author-named": [[IB, "author_handle: \"A member\",", "author_handle: String(p.author_id),"]],
  "ib-lead-scored": [[IB, "score: null, scored_at", "score: 80, scored_at"]],
  "ib-search-own": [[IB, "if (!s || !s.user_id || s.user_id === userId) return;", "if (!s || !s.user_id) return;"]],
  "ib-search-any-text": [[IB, "    var w = RADAR.matchKeyword(s.query, keywords);\n    if (!w) return;", "    var w = RADAR.matchKeyword(s.query, keywords) || \"any\";"]],
  "ib-search-not-distinct": [[IB, "    searchers.add(s.user_id);\n", "    searchers.add(s.user_id + \":\" + Math.random());\n"]],
  "ib-saves-bought": [[IB, "    if (bought.has(x.listing_id + \">\" + x.user_id)) return;\n", ""]],
  "ib-saves-own": [[IB, "return x && x.user_id && x.user_id !== userId; })", "return x && x.user_id; })"]],
  "ib-saves-old": [[IB, ".in(\"listing_id\", ids).gt(\"created_at\", since).limit(SCAN * 5);", ".in(\"listing_id\", ids).limit(SCAN * 5);"]],
  "ib-posts-leak-author": [[IB, "select(\"id, text, posted_at, status\")", "select(\"id, text, posted_at, status, author_handle\")"], [IB, "time: x.posted_at, lead_id: x.id };", "time: x.posted_at, lead_id: x.id, who: x.author_handle };"]],
  "ib-posts-more": [[IB, ".limit(SHOWN_POSTS);", ".limit(10);"]],
  "ib-get-ungated": [[IB, "  if (!env || env.ENABLE_INSIDE_BUYERS !== \"true\") return { available: false };\n", ""]],
  "ib-log-throws": [[IB, ".then(function (r) { return !(r && r.error); }, function () { return false; });", ".then(function (r) { if (r && r.error) throw r.error; return true; });"]],
  "ib-log-cursor": [[IB, "  if (q.length < 2 || (query && query.cursor)) return false;", "  if (q.length < 2) return false;"]],
  "ib-log-people": [[IB, "return route === \"search\" && (scope === \"all\" || scope === \"listings\");", "return route === \"search\";"]],
  "ib-tick-ungated": [[IB, "  if (env.ENABLE_INSIDE_BUYERS !== \"true\") return { skipped: \"disabled\" };\n", ""]],
  /* referrals */
  "rf-code-case": [[RF, ".toLowerCase().replace(/^@/, \"\")", ".replace(/^@/, \"\")"]],
  "rf-code-clash": [[RF, "    if (w.error.code !== \"23505\") throw w.error;", "    throw w.error;"]],
  "rf-visit-off": [[RF, "    if (!env || env.ENABLE_REFERRALS !== \"true\" || !validCode(code)) return false;", "    if (!validCode(code)) return false;"]],
  "rf-attach-own": [[RF, "if (r.error || !r.data || r.data.user_id === inviteeId) return false;", "if (r.error || !r.data) return false;"]],
  "rf-attach-old": [[RF, "    if (Number.isFinite(created) && Number.isFinite(visited) && created < visited - 5 * 60000) return false;\n", ""]],
  "rf-attach-off": [[RF, "    if (!env || env.ENABLE_REFERRALS !== \"true\" || !inviteeId) return false;", "    if (!inviteeId) return false;"]],
  "rf-attach-throws": [[RF, "    return !w.error;\n  } catch (e) {\n    return false;\n  }", "    return !w.error;\n  } catch (e) {\n    throw e;\n  }"]],
  "rf-paid-exempt": [[RF, "if (!plan || plan.active !== true || plan.exempt === true)", "if (!plan || plan.active !== true)"]],
  "rf-paid-test": [[RF, "if (!user || isUncountedAccount(user))", "if (!user)"]],
  "rf-paid-no-stripe": [[RF, "  if (!sub || !sub.stripe_subscription_id) return { paid: false, reason: \"no_stripe_subscription\" };\n", ""]],
  "rf-paid-free-code": [[RF, "  if (first === null) return { paid: false, reason: \"no_payment\", refund: refund };\n", ""]],
  "rf-hold-short": [[RF, "HOLD_DAYS * DAY > nowMs) return \"wait:holding\";", "0 * DAY > nowMs) return \"wait:holding\";"]],
  "rf-refund-ignored": [[RF, "  if (inv.refund) return (await setStatus(deps.sb, row, \"paid\", { status: \"void\", void_reason: \"refund\", updated_at: stamp })) ? \"void\" : \"wait:moved\";\n", ""]],
  "rf-cancel-ignored": [[RF, "  if (!inv.paid || inv.cancelling) return", "  if (!inv.paid) return"]],
  "rf-referrer-unpaid": [[RF, "  if (!ref.paid) return \"wait:referrer_not_paid\";\n", ""]],
  "rf-no-monthly-cap": [[RF, "  if ((await rewardsThisMonth(deps.sb, row.referrer_id, nowMs)) > MONTHLY_CAP - 1) return \"wait:monthly_cap\";\n", ""]],
  "rf-cap-51": [[RF, "const MONTHLY_CAP = 50;", "const MONTHLY_CAP = 51;"]],
  "rf-credit-invitee": [[RF, "  var c = await deps.credit(row.referrer_id, amount, LEDGER_TYPE, memo);", "  var c = await deps.credit(row.invitee_id, amount, LEDGER_TYPE, memo);"]],
  "rf-duplicate-throws": [[RF, "if (c && c.error && c.error.code !== \"23505\") throw", "if (c && c.error) throw"]],
  "rf-status-unguarded": [[RF, "var u = await sb.from(REFERRALS_TABLE).update(patch).eq(\"id\", row.id).eq(\"status\", from).select(\"id\");", "var u = await sb.from(REFERRALS_TABLE).update(patch).eq(\"id\", row.id).select(\"id\");"]],
  "rf-type-credit": [[RF, "const LEDGER_TYPE = \"reward\";", "const LEDGER_TYPE = \"credit\";"]],
  "rf-memo": [[RF, "const LEDGER_PREFIX = \"referral_reward:\";", "const LEDGER_PREFIX = \"referral:\";"]],
  "rf-amount": [[RF, "const REWARD_BIZCASH = 250;", "const REWARD_BIZCASH = 300;"]],
  "rf-tick-ungated": [[RF, "  if (env.ENABLE_REFERRALS !== \"true\") return { skipped: \"disabled\" };\n", ""]],
  "rf-get-ungated": [[RF, "  if (!env || env.ENABLE_REFERRALS !== \"true\") return { available: false };\n  var code;", "  var code;"]],
  /* server.js */
  "srv-collective-open": [[SRV, "app.get(\"/api/collective\", requireAuth, async", "app.get(\"/api/collective\", async"]],
  "srv-apply-open": [[SRV, "app.post(\"/api/collective/:id/apply\", requireAuth, sdCollectiveRoute", "app.post(\"/api/collective/:id/apply\", sdCollectiveRoute"]],
  "srv-buyers-open": [[SRV, "app.get(\"/api/inside-buyers\", requireAuth, async", "app.get(\"/api/inside-buyers\", async"]],
  "srv-referrals-open": [[SRV, "app.get(\"/api/referrals\", requireAuth, async", "app.get(\"/api/referrals\", async"]],
  "srv-no-search-log": [[SRV, "  if (INSIDE_BUYERS.shouldLogSearch(\"search\", req.query)) INSIDE_BUYERS.logSearch(supabase, req.user.id, req.query.q);\n", ""]],
  "srv-no-market-log": [[SRV, "    if (INSIDE_BUYERS.shouldLogSearch(\"listings\", req.query)) INSIDE_BUYERS.logSearch(supabase, req.user.id, q);\n", ""]],
  "srv-no-signup-carry": [[SRV, "    await REFERRALS.attachOnSignup({ sb: supabase, env: process.env, inviteeId: user.id, inviteeCreatedAt: user.created_at, ref: req.body.ref, refAt: req.body.ref_at });\n", ""]],
  "srv-cron-time": [[SRV, "    cron.schedule(\"45 7 * * 1\", function () {\n      collectiveTick()", "    cron.schedule(\"30 7 * * 1\", function () {\n      collectiveTick()"]],
  "srv-credit-type": [[SRV, "p_amount: amount, p_type: type, p_description: description", "p_amount: amount, p_type: \"credit\", p_description: description"]],
  /* migration and the lists */
  "mig-k": [[MIG, "CHECK (member_count > 9)", "CHECK (member_count > 0)"]],
  "mig-no-rls": [[MIG, "ALTER TABLE public.referrals ENABLE ROW LEVEL SECURITY;\n", ""]],
  "mig-no-revoke": [[MIG, "REVOKE ALL ON TABLE public.market_searches FROM PUBLIC, anon, authenticated;\n", ""]],
  "mig-unsafe-op": [[MIG, "CHECK (NOT (visits < 0))", "CHECK (visits >= 0)"]],
  "mig-no-ledger-guard": [[MIG, "CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_referral_reward_once", "CREATE INDEX IF NOT EXISTS wallet_transactions_referral_reward_once"]],
  "mig-self-ok": [[MIG, "ALTER TABLE public.referrals ADD CONSTRAINT referrals_self_chk CHECK (referrer_id <> invitee_id);\n", ""]],
  "yd-not-pending": [[YD, " || PENDING_239.indexOf(table) !== -1 /* SD 2026-12-24: 239. BEFORE: 230 to 238 */", ""]],
  "yd-referral-ids": [[YD, "select: \"status, void_reason, reward_bizcash, rewarded_at, created_at\"", "select: \"referrer_id, invitee_id, status, void_reason, reward_bizcash, rewarded_at, created_at\""]],
  "bk-missing": [[BK, "  \"referrals\",                   // who invited whom", "  // who invited whom"]]
};
const T = H.setup(__filename, MUTATIONS, [CO, IB, RF, SRV, MIG, BK, SCH, YD, RM, JS]);
const { FILES, check, finish, J, libRequire } = T;
const COLLECTIVE = libRequire("./lib/collective");
const INSIDE = libRequire("./lib/insideBuyers");
const REFERRALS = libRequire("./lib/referrals");
const LEARNING = require(path.join(H.REPO, "lib", "learningEngine"));
const FP = require(path.join(H.REPO, "lib", "leadFingerprint"));
const { OWNER_ACCOUNT_ID } = require(path.join(H.REPO, "lib", "ownerAccount"));

/* ══ the in-memory database (checkFirstWin's, with not(), unique keys and injected failures) ══ */
const NOW0 = Date.parse("2026-12-24T18:00:00.000Z");
const DAY = 86400000;
const iso = ms => new Date(ms).toISOString();
function fakeDb(seed, opts) {
  const o = opts || {};
  const tables = {};
  Object.keys(seed || {}).forEach(t => { tables[t] = seed[t].map(r => JSON.parse(JSON.stringify(r))); });
  const log = [];
  const copy = r => JSON.parse(JSON.stringify(r));
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const test = (op, v, val) => {
    if (op === "eq") return v === val;
    if (op === "neq") return v !== val;
    if (op === "is") return val === null ? v === null || v === undefined : v === val;
    if (op === "in") return val.indexOf(v) !== -1;
    if (op === "gt") return v != null && cmp(typeof val === "number" ? Number(v) : String(v), typeof val === "number" ? val : String(val)) > 0;
    if (op === "lt") return v != null && cmp(String(v), String(val)) < 0;
    return true;
  };
  const keep = (q, row) => q.filters.every(([op, col, val]) => op === "not" ? !test(val[0], row[col], val[1]) : test(op, row[col], val));
  function answer(q) {
    log.push(q);
    const injected = o.fail && o.fail(q);
    if (injected) return Promise.resolve({ data: null, error: injected });
    const rows = tables[q.table] || (tables[q.table] = []);
    if (q.op === "upsert" || q.op === "insert") {
      const conflict = q.writeOpts && q.writeOpts.onConflict ? q.writeOpts.onConflict.split(",").map(x => x.trim()) : null;
      const out = [];
      for (const p of [].concat(q.payload)) {
        const same = conflict ? rows.find(r => conflict.every(k => r[k] === p[k])) : null;
        if (same) { if (!(q.writeOpts && q.writeOpts.ignoreDuplicates)) { Object.assign(same, copy(p)); out.push(copy(same)); } continue; }
        const uniq = (o.unique && o.unique[q.table]) || [];
        if (uniq.some(keys => rows.some(r => keys.every(k => r[k] === p[k])))) return Promise.resolve({ data: null, error: { code: "23505", message: "duplicate key value violates unique constraint" } });
        const fresh = Object.assign({ id: crypto.randomUUID(), created_at: iso(NOW0) }, (o.defaults && o.defaults[q.table]) || {}, copy(p));
        rows.push(fresh); out.push(copy(fresh));
      }
      return Promise.resolve({ data: q.single ? out[0] || null : out, error: null });
    }
    if (q.op === "update") {
      const hit = rows.filter(r => keep(q, r));
      hit.forEach(r => Object.assign(r, copy(q.payload)));
      return Promise.resolve({ data: q.single ? (hit[0] ? copy(hit[0]) : null) : hit.map(copy), error: null });
    }
    let hits = rows.filter(r => keep(q, r));
    const order = q.mods.find(m => m[0] === "order");
    if (order) hits = hits.slice().sort((a, b) => cmp(a[order[1]], b[order[1]]) * (order[2] && order[2].ascending === false ? -1 : 1));
    const limit = q.mods.find(m => m[0] === "limit"); if (limit) hits = hits.slice(0, limit[1]);
    const copies = hits.map(copy);
    if (q.single) {
      if (copies.length > 1) return Promise.resolve({ data: null, error: { message: "multiple rows" } });
      if (!copies.length && q.single === "single") return Promise.resolve({ data: null, error: { code: "PGRST116", message: "no rows" } });
      return Promise.resolve({ data: copies[0] || null, error: null });
    }
    return Promise.resolve({ data: copies, error: null });
  }
  function from(table) {
    const q = { table, op: "select", payload: null, writeOpts: null, filters: [], mods: [], single: false };
    const b = {
      select() { return b; },
      insert(p, w) { q.op = "insert"; q.payload = p; q.writeOpts = w || null; return b; },
      upsert(p, w) { q.op = "upsert"; q.payload = p; q.writeOpts = w || null; return b; },
      update(p) { q.op = "update"; q.payload = JSON.parse(JSON.stringify(p)); return b; },
      single() { q.single = "single"; return answer(q); }, maybeSingle() { q.single = "maybe"; return answer(q); },
      then(res, rej) { return answer(q).then(res, rej); }
    };
    ["eq", "neq", "is", "in", "gt", "lt"].forEach(op => { b[op] = function (col, val) { q.filters.push([op, col, val]); return b; }; });
    b.not = function (col, op, val) { q.filters.push(["not", col, [op, val]]); return b; };
    ["order", "limit", "range"].forEach(op => { b[op] = function () { q.mods.push([op].concat([].slice.call(arguments))); return b; }; });
    return b;
  }
  return { tables, log, client: { from } };
}
const MISSING = { code: "PGRST205", message: "Could not find the table 'public.market_searches' in the schema cache" };
const quiet = { log() {}, error() {} };

/* ══ the world ══ */
const id = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const UID = "aaaaaaaa-0000-4000-8000-0000000000d1", OTHER = "bbbbbbbb-0000-4000-8000-0000000000d2";
const userRow = (n, email) => ({ id: id(n), email: email || ("member" + n + "@example.com") });
const WEEK = "2026-12-21";

(async () => {
  /* ── C: Across BizForce ── */
  {
    check("C1 the rule in code: 10 or more members in every group, a real difference of 10 percent, four fixed patterns, and the two that cannot be measured named",
      COLLECTIVE.MIN_GROUP === 10 && COLLECTIVE.MIN_LIFT === 0.1 && J(COLLECTIVE.PATTERNS.map(p => p.key)) === J(["bundle_order_value", "short_video_saves", "detailed_listing_conversations", "fast_reply_response"]) &&
      COLLECTIVE.NOT_MEASURABLE.length === 2 && /engine_visits/.test(COLLECTIVE.NOT_MEASURABLE[0]) && /nothing joins a lead to an order/.test(COLLECTIVE.NOT_MEASURABLE[1]));

    // videos: group a (short) and group b (longer), each member's mean saves
    function videoWorld(aMembers, bMembers, aSaves, bSaves, extra) {
      const users = [], posts = [], profiles = [];
      aMembers.forEach(m => { users.push(m.user || userRow(m.n)); posts.push({ author_id: (m.user || userRow(m.n)).id, video_duration_s: 20, save_count: aSaves, status: "published", audience: "public", published_at: iso(NOW0 - 3 * DAY) }); profiles.push({ user_id: (m.user || userRow(m.n)).id, industry: m.cat || "Health and  Wellness " }); });
      bMembers.forEach(m => { users.push(m.user || userRow(m.n)); posts.push({ author_id: (m.user || userRow(m.n)).id, video_duration_s: 45, save_count: bSaves, status: "published", audience: "public", published_at: iso(NOW0 - 3 * DAY) }); profiles.push({ user_id: (m.user || userRow(m.n)).id, industry: m.cat || "Health and  Wellness " }); });
      return Object.assign({ users, posts, business_profiles: profiles, job_runs: [] }, extra || {});
    }
    const range = (from, n) => Array.from({ length: n }, (_, i) => ({ n: from + i }));
    const run = async (seed, env) => { const db = fakeDb(seed); const out = await COLLECTIVE.runCollectivePass({ supabase: db.client, env: env || {}, now: new Date(NOW0), nowIso: () => iso(NOW0), log: quiet }); return { db, out, rows: db.tables.collective_insights || [] }; };

    const ten = await run(videoWorld(range(1, 10), range(101, 10), 10, 5));
    const vid = ten.rows.filter(r => r.pattern_key === "short_video_saves");
    const allRow = vid.find(r => r.category === null), catRow = vid.find(r => r.category === "health and wellness");
    check("C2 10 short-video members against 10 longer: written, across all and in the category, 20 members, the template filled with the measured 100%",
      vid.length === 2 && !!allRow && !!catRow && allRow.member_count === 20 && allRow.title === "Short videos get saved more" && /earned 100% more saves/.test(allRow.body) && allRow.agent_type === "content" && allRow.week_start === WEEK, J(ten.rows));
    const nine = await run(videoWorld(range(1, 9), range(101, 10), 10, 5));
    check("C3 9 members in one group: nothing written", (nine.rows || []).length === 0, J(nine.rows));
    {
      const since = iso(NOW0 - 28 * DAY);
      const vp = COLLECTIVE.PATTERNS.find(p => p.key === "short_video_saves"), bp = COLLECTIVE.PATTERNS.find(p => p.key === "bundle_order_value");
      const w9 = fakeDb(videoWorld(range(1, 9), range(101, 10), 10, 5)), w10 = fakeDb(videoWorld(range(1, 10), range(101, 10), 10, 5));
      const d9 = await COLLECTIVE.readVideos(w9.client, since), d10 = await COLLECTIVE.readVideos(w10.client, since);
      const m9 = COLLECTIVE.measure(vp, d9, Array.from(d9.keys())), m10 = COLLECTIVE.measure(vp, d10, Array.from(d10.keys()));
      const bw = n => fakeDb({ store_order_summaries: Array.from({ length: n }, (_, i) => [{ user_id: id(700 + i), total: 130, line_items: [{}, {}], status: "paid", ordered_at: iso(NOW0 - DAY) }, { user_id: id(700 + i), total: 100, line_items: [{}], status: "paid", ordered_at: iso(NOW0 - DAY) }]).flat() });
      const b9 = await COLLECTIVE.readBundles(bw(9).client, since), b10 = await COLLECTIVE.readBundles(bw(10).client, since);
      const mb9 = COLLECTIVE.measure(bp, b9, Array.from(b9.keys())), mb10 = COLLECTIVE.measure(bp, b10, Array.from(b10.keys()));
      check("C3b the measure itself: 9 in a group (or 9 members with both kinds of order) measures nothing; 10 measures", m9 === null && mb9 === null && !!m10 && m10.groups.a === 10 && !!mb10 && mb10.members === 10 && mb10.pct === 30, J([m9, m10, mb9, mb10]));
    }
    const withTest = await run(videoWorld(range(1, 9).concat([{ user: { id: id(50), email: "probe@bizforceai.invalid" } }]), range(101, 10), 10, 5));
    const withOwner = await run(videoWorld(range(1, 9).concat([{ user: { id: OWNER_ACCOUNT_ID, email: "owner@example.com" } }]), range(101, 10), 10, 5));
    const withCheck = await run(videoWorld(range(1, 9).concat([{ user: { id: "53e6b330-d31c-4958-a10b-516397e7b9c9", email: "subject@example.com" } }]), range(101, 10), 10, 5));
    check("C4 a test account, the check account or the owner as the tenth member is never counted: nothing written", withTest.rows.length === 0 && withOwner.rows.length === 0 && withCheck.rows.length === 0, J([withTest.rows.length, withOwner.rows.length, withCheck.rows.length]));
    const small = await run(videoWorld(range(1, 10), range(101, 10), 10.5, 10));
    const zero = await run(videoWorld(range(1, 10), range(101, 10), 10, 0));
    check("C5 a difference under 10 percent, or a group whose average is zero: nothing written", small.rows.length === 0 && zero.rows.length === 0, J([small.rows, zero.rows]));
    const longer = await run(videoWorld(range(1, 10), range(101, 10), 4, 8));
    const lr = longer.rows.find(r => r.category === null);
    check("C6 when the longer videos do better, the insight says so (the other template)", !!lr && lr.title === "Longer videos get saved more" && /earned 100% more saves on average than shorter ones/.test(lr.body), J(longer.rows));
    const allText = J(ten.rows);
    const ids = range(1, 10).concat(range(101, 10)).map(m => id(m.n));
    check("C7 totals only: no member id, no email and no single member's number in any row; the evidence is the percent, the side, the two group sizes and the dates",
      ids.every(x => allText.indexOf(x) === -1) && allText.indexOf("@example.com") === -1 &&
      ten.rows.every(r => J(Object.keys(r.evidence).sort()) === J(["from", "groups", "pct", "side", "to", "window_days"]) && J(Object.keys(r.evidence.groups)) === J(["a", "b"])), J(ten.rows.map(r => r.evidence)));
    const mixed = videoWorld(range(1, 10), range(101, 10), 10, 5);
    range(201, 3).forEach(m => { mixed.users.push(userRow(m.n)); mixed.posts.push({ author_id: id(m.n), video_duration_s: 10, save_count: 50, status: "published", audience: "public", published_at: iso(NOW0 - DAY) }); mixed.business_profiles.push({ user_id: id(m.n), industry: "Books" }); });
    const mx = await run(mixed);
    check("C8 a category with fewer than 10 members gets no row of its own", mx.rows.every(r => r.category !== "books") && mx.rows.some(r => r.category === "health and wellness"), J(mx.rows.map(r => [r.pattern_key, r.category])));
    // bundles: each member's 2+ item orders over their single-item orders
    function bundleWorld(n, multi, single) {
      const users = [], orders = [];
      range(300, n).forEach(m => {
        users.push(userRow(m.n));
        orders.push({ user_id: id(m.n), total: multi, line_items: [{ quantity: 1 }, { quantity: 1 }], status: "paid", ordered_at: iso(NOW0 - 5 * DAY) });
        orders.push({ user_id: id(m.n), total: single, line_items: [{ quantity: 1 }], status: "paid", ordered_at: iso(NOW0 - 6 * DAY) });
        orders.push({ user_id: id(m.n), total: 9999, line_items: [{ quantity: 3 }], status: "refunded", ordered_at: iso(NOW0 - 6 * DAY) });
      });
      return { users, store_order_summaries: orders, business_profiles: [], job_runs: [] };
    }
    const bun = await run(bundleWorld(10, 130, 100));
    const b1 = bun.rows.find(r => r.pattern_key === "bundle_order_value");
    const bun9 = await run(bundleWorld(9, 130, 100));
    const bunFlat = await run(bundleWorld(10, 105, 100));
    check("C9 bundles: 10 members each with both kinds of order: 30% written (a refunded order never counts); 9 members or a 5% lift: nothing",
      !!b1 && b1.title === "Bundles lift order value" && /average 30% more/.test(b1.body) && b1.member_count === 10 && b1.agent_type === "sales" &&
      !bun9.rows.some(r => r.pattern_key === "bundle_order_value") && !bunFlat.rows.some(r => r.pattern_key === "bundle_order_value"), J([bun.rows, bun9.rows, bunFlat.rows]));
    // the tick
    const offDb = fakeDb({});
    const off = await COLLECTIVE.collectiveTick({ supabase: offDb.client, env: {}, now: new Date(NOW0), nowIso: () => iso(NOW0), log: quiet });
    const onDb = fakeDb(videoWorld(range(1, 10), range(101, 10), 10, 5));
    const on = await COLLECTIVE.collectiveTick({ supabase: onDb.client, env: { ENABLE_COLLECTIVE: "true" }, now: new Date(NOW0), nowIso: () => iso(NOW0), log: quiet });
    check("C10 the weekly tick: off without ENABLE_COLLECTIVE exactly \"true\" (no read at all); on, it claims weekly_collective in job_runs and writes",
      off.skipped === "disabled" && offDb.log.length === 0 && (onDb.tables.job_runs || []).some(r => r.job_name === "weekly_collective") && on.insights === 2, J([off, on, onDb.tables.job_runs]));

    // the member's side
    const INS = { id: "11111111-0000-4000-8000-000000000001", week_start: WEEK, pattern_key: "short_video_saves", category: null, agent_type: "content", title: "Short videos get saved more", body: "Videos under 30 seconds earned 40% more saves on average than longer ones, over 4 weeks.", member_count: 48, evidence: { pct: 40, side: "a", groups: { a: 20, b: 30 }, from: "2026-11-26", to: "2026-12-24", window_days: 28 }, created_at: iso(NOW0 - DAY) };
    const CAT = Object.assign({}, INS, { id: "11111111-0000-4000-8000-000000000002", pattern_key: "bundle_order_value", category: "health and wellness", agent_type: "sales", title: "Bundles lift order value", member_count: 12 });
    const ELSE = Object.assign({}, INS, { id: "11111111-0000-4000-8000-000000000003", category: "books" });
    const OLD = Object.assign({}, INS, { id: "11111111-0000-4000-8000-000000000004", week_start: "2026-12-14" });
    const SMALL = Object.assign({}, INS, { id: "11111111-0000-4000-8000-000000000005", pattern_key: "fast_reply_response", member_count: 9 });
    const memberWorld = () => fakeDb({ collective_insights: [INS, CAT, ELSE, OLD, SMALL], collective_choices: [{ user_id: OTHER, insight_id: INS.id, choice: "applied", lesson_id: "other-lesson" }],
      business_profiles: [{ user_id: UID, industry: "Health and Wellness" }], agent_lessons: [{ id: "other-lesson", user_id: OTHER, status: "applied", agent_type: "content" }] });
    const db = memberWorld();
    const list = await COLLECTIVE.listForMember({ supabase: db.client, userId: UID, now: NOW0 });
    check("C11 GET: this week's all-category and own-category insights only (never another category, last week, or under 10 members), with the member-count tag and the evidence line",
      list.available === true && J(list.insights.map(x => x.id)) === J([INS.id, CAT.id]) && list.insights[0].member_count === 48 &&
      list.insights[0].evidence_line === "From 48 members across BizForce, Nov 26 to Dec 24" && list.insights[1].evidence_line === "From 12 members in health and wellness, Nov 26 to Dec 24" &&
      list.insights.every(x => x.applied === false), J(list));
    let thrown = null;
    try { await COLLECTIVE.listForMember({ supabase: fakeDb({ business_profiles: [] }, { fail: q => q.table === "collective_insights" ? { code: "XX000", message: "read failed" } : null }).client, userId: UID, now: NOW0 }); } catch (e) { thrown = e; }
    check("C12 GET throws on a failed read (never an empty list that looks like no insights)", !!thrown);
    const a1 = await COLLECTIVE.applyInsight({ supabase: db.client, userId: UID, id: INS.id, now: NOW0 });
    const mine = (db.tables.agent_lessons || []).filter(l => l.user_id === UID);
    const ch = (db.tables.collective_choices || []).find(c => c.user_id === UID && c.insight_id === INS.id);
    check("C13 Apply to my council: ONE lesson, status applied, the insight's agent, its title and body, evidence copied with source collective; the choice records the lesson",
      a1.status === 200 && mine.length === 1 && mine[0].status === "applied" && mine[0].agent_type === "content" && mine[0].title === INS.title && mine[0].body === INS.body &&
      mine[0].evidence.source === "collective" && mine[0].evidence.insight_id === INS.id && mine[0].evidence.pct === 40 && !!ch && ch.choice === "applied" && ch.lesson_id === mine[0].id && a1.lesson_id === mine[0].id, J([a1, mine, ch]));
    const a2 = await COLLECTIVE.applyInsight({ supabase: db.client, userId: UID, id: INS.id, now: NOW0 });
    check("C14 a second Apply makes no second lesson", a2.status === 200 && a2.lesson_id === a1.lesson_id && (db.tables.agent_lessons || []).filter(l => l.user_id === UID).length === 1, J(a2));
    const undo = await LEARNING.moveLesson({ supabase: db.client, userId: UID, id: a1.lesson_id, to: "undone" });
    check("C15 Undo is every lesson's Undo (POST /api/lessons/:id/undo): the lesson moves to undone", undo.status === 200 && db.tables.agent_lessons.find(l => l.id === a1.lesson_id).status === "undone", J(undo));
    const listAfter = await COLLECTIVE.listForMember({ supabase: db.client, userId: UID, now: NOW0 });
    check("C16 the applied insight still lists, marked applied", listAfter.insights.find(x => x.id === INS.id).applied === true);
    const h = await COLLECTIVE.hideInsight({ supabase: db.client, userId: UID, id: CAT.id, now: NOW0 });
    const listHidden = await COLLECTIVE.listForMember({ supabase: db.client, userId: UID, now: NOW0 });
    const applyHidden = await COLLECTIVE.applyInsight({ supabase: db.client, userId: UID, id: CAT.id, now: NOW0 });
    check("C17 Not for me: hidden from the list from then on, and Apply on it answers 409 (no lesson)", h.status === 200 && listHidden.insights.every(x => x.id !== CAT.id) && applyHidden.status === 409 &&
      (db.tables.agent_lessons || []).filter(l => l.user_id === UID).length === 1, J([h, listHidden, applyHidden]));
    const db2 = memberWorld();
    await COLLECTIVE.hideInsight({ supabase: db2.client, userId: UID, id: INS.id, now: NOW0 });
    const others = db2.tables.collective_choices.filter(c => c.user_id === OTHER);
    check("C18 another member's choice and lesson are untouched", others.length === 1 && others[0].choice === "applied" && others[0].lesson_id === "other-lesson" &&
      db2.tables.collective_choices.some(c => c.user_id === UID && c.choice === "hidden") && db2.tables.agent_lessons.find(l => l.id === "other-lesson").status === "applied", J(db2.tables.collective_choices));
    const nf1 = await COLLECTIVE.applyInsight({ supabase: memberWorld().client, userId: UID, id: ELSE.id, now: NOW0 });
    const nf2 = await COLLECTIVE.hideInsight({ supabase: memberWorld().client, userId: UID, id: "not-a-uuid", now: NOW0 });
    check("C19 an insight the member cannot see (another category) or a bad id: 404, nothing written", nf1.status === 404 && nf2.status === 404, J([nf1, nf2]));
  }

  /* ── I: Buyers inside BizForce ── */
  {
    const fpRow = (uid, over) => ({ user_id: uid, fp: FP.shape(Object.assign({ keywords: ["hermetic", "vitality oil"], categories: [], sources: { bizforce: true }, not_for_me: ["free"] }, over || {})) });
    const post = (n, over) => Object.assign({ id: "p" + n, author_id: id(n), body: "Looking for books on hermetic principles", intent: "share", category: null, status: "published", audience: "public", published_at: iso(NOW0 - DAY - n * 1000) }, over || {});
    const world = (posts, extra) => fakeDb(Object.assign({ posts, member_blocks: [], member_leads: [] }, extra || {}));
    let modelCalls = 0;
    const deps = (db, env) => ({ sb: db.client, env: env || {}, callModel: async () => { modelCalls++; return { text: "" }; } });
    const db1 = world([post(1), post(2, { audience: "followers" }), post(3, { body: "My hermetic library tour", intent: "share" }), post(4, { body: "Need a hermetic tutor", intent: "need" }),
      post(5, { author_id: UID }), post(6, { author_id: id(66) }), post(7, { body: "Looking for free hermetic books" }), post(8, { status: "draft" })], { member_blocks: [{ blocker_id: UID, blocked_id: id(66) }] });
    const got = await INSIDE.capturePosts(deps(db1), [fpRow(UID)], NOW0);
    const leads = db1.tables.member_leads;
    check("I1 only PUBLIC published posts that ask for something and hold one of the member's words become leads (p1 by need words, p4 marked need)",
      J(leads.map(l => l.external_id).sort()) === J(["p1", "p4"]) && got.captured === 2, J(leads.map(l => l.external_id)));
    check("I2 never the member's own post, a blocked account's post, or one holding a Not for me word", !leads.some(l => ["p5", "p6", "p7"].indexOf(l.external_id) !== -1));
    const l1 = leads.find(l => l.external_id === "p1") || {};
    check("I3 the lead is Lead Radar's BizForce lead: source bizforce, the public post's link, \"A member\" (no name), no model score, status new, the matched word",
      l1.source === "bizforce" && l1.url === "/home.html?post=p1" && l1.author_handle === "A member" && l1.score === null && l1.status === "new" && l1.matched_keyword === "hermetic" &&
      l1.match_reason === "Asked on the BizForce feed: hermetic" && l1.user_id === UID, J(l1));
    check("I4 no model call", modelCalls === 0);
    const db2 = world([post(1), post(4, { body: "Need a hermetic tutor", intent: "need" })]);
    await INSIDE.capturePosts(deps(db2), [fpRow(UID, { sources: { bizforce: false } })], NOW0);
    check("I5 a member who turned BizForce off in their Fingerprint gets none", db2.tables.member_leads.length === 0);
    const many = [1, 2, 3, 4].map(n => post(n));
    const db3 = world(many);
    await INSIDE.capturePosts(deps(db3, { LEAD_RADAR_DAILY_SCORE_CAP: "2" }), [fpRow(UID)], NOW0);
    const db4 = world(many, { member_leads: [{ id: "x", user_id: UID, source: "bizforce", external_id: "old", created_at: iso(NOW0 - 3600000) }] });
    await INSIDE.capturePosts(deps(db4, { LEAD_RADAR_DAILY_SCORE_CAP: "2" }), [fpRow(UID)], NOW0);
    check("I6 Lead Radar's daily cap (LEAD_RADAR_DAILY_SCORE_CAP), counted over the member's BizForce leads of the day: 2 with none today, 1 with one already today",
      db3.tables.member_leads.length === 2 && db4.tables.member_leads.length === 2, J([db3.tables.member_leads.length, db4.tables.member_leads.length]));
    // GET
    const S = (uid, q, ago) => ({ user_id: uid, query: q, created_at: iso(NOW0 - (ago || DAY)) });
    const getWorld = (extra) => fakeDb(Object.assign({
      lead_fingerprints: [{ user_id: UID, keywords: ["vitality oil", "hermetic"], sources: { bizforce: true } }],
      market_searches: [S(id(1), "natural vitality oil"), S(id(1), "vitality oil for men"), S(id(2), "Vitality Oil"), S(id(3), "hermetic books"), S(UID, "vitality oil"), S(id(4), "running shoes"), S(id(5), "vitality oil", 9 * DAY)],
      marketplace_listings: [{ id: "L1", seller_id: UID, title: "War Horse Xtreme" }, { id: "L2", seller_id: UID, title: "Be And It Is" }, { id: "L3", seller_id: OTHER, title: "Not mine" }],
      listing_saves: [{ listing_id: "L1", user_id: id(1), created_at: iso(NOW0 - DAY) }, { listing_id: "L1", user_id: id(2), created_at: iso(NOW0 - DAY) }, { listing_id: "L1", user_id: id(3), created_at: iso(NOW0 - DAY) },
        { listing_id: "L2", user_id: id(4), created_at: iso(NOW0 - DAY) }, { listing_id: "L1", user_id: UID, created_at: iso(NOW0 - DAY) }, { listing_id: "L1", user_id: id(9), created_at: iso(NOW0 - 40 * DAY) }, { listing_id: "L3", user_id: id(8), created_at: iso(NOW0 - DAY) }],
      marketplace_orders: [{ listing_id: "L1", buyer_id: id(3), status: "completed" }, { listing_id: "L2", buyer_id: id(4), status: "cancelled" }],
      member_leads: [1, 2, 3, 4].map(n => ({ id: "lead" + n, user_id: UID, source: "bizforce", text: "Looking for hermetic book " + n, author_handle: "Jane Doe", posted_at: iso(NOW0 - n * 3600000), status: "new" }))
        .concat([{ id: "leadX", user_id: UID, source: "bizforce", text: "dismissed", author_handle: "Jane Doe", posted_at: iso(NOW0), status: "dismissed" }, { id: "leadB", user_id: UID, source: "bluesky", text: "bsky", posted_at: iso(NOW0), status: "new" }])
    }, extra || {}));
    const gw = getWorld();
    const offGet = await INSIDE.forMember({ sb: gw.client, userId: UID, env: {}, now: NOW0 });
    check("I7 switched off: available false, nothing read", offGet.available === false && gw.log.length === 0, J(offGet));
    const g = await INSIDE.forMember({ sb: gw.client, userId: UID, env: { ENABLE_INSIDE_BUYERS: "true" }, now: NOW0 });
    check("I8 searches: a COUNT of other members whose Market search in 7 days holds one of the member's words (3: one searched twice; the member's own, an unmatched and an old search never count), and the member's own word",
      g.searches_count === 3 && g.searches_word === "vitality oil", J(g));
    check("I9 saves: a COUNT of other members who saved the member's listing in 30 days and did not buy (2 on War Horse Xtreme, 1 on Be And It Is whose order was cancelled): 3, never the member's own save, an old save or another seller's listing",
      g.saves_not_bought === 3 && g.saves_listing === "War Horse Xtreme" && g.saves_listing_count === 2, J(g));
    check("I10 posts: at most 3, the newest BizForce leads (never dismissed or another source), each the text, \"BizForce feed\", the time and the lead id",
      J(g.posts.map(p => p.lead_id)) === J(["lead1", "lead2", "lead3"]) && g.posts.every(p => p.source === "BizForce feed" && typeof p.time === "string" && /hermetic book/.test(p.text)), J(g.posts));
    const gText = J(g);
    check("I11 never who: no other member's id, name or search text in the answer", [1, 2, 3, 4, 5, 8, 9].every(n => gText.indexOf(id(n)) === -1) && gText.indexOf("Jane") === -1 &&
      gText.indexOf("natural vitality") === -1 && gText.indexOf("for men") === -1 && gText.indexOf("hermetic books") === -1);
    const gm = await INSIDE.forMember({ sb: getWorld().client && fakeDb({ lead_fingerprints: [{ user_id: UID, keywords: ["hermetic"], sources: { bizforce: true } }] }, { fail: q => q.table === "market_searches" ? MISSING : null }).client, userId: UID, env: { ENABLE_INSIDE_BUYERS: "true" }, now: NOW0 });
    check("I12 before migration 239: available false, no error", gm.available === false, J(gm));
    // the search log
    const ldb = fakeDb({});
    const ok1 = await INSIDE.logSearch(ldb.client, UID, "  natural   vitality oil  " + "x".repeat(200));
    const ok2 = await INSIDE.logSearch(fakeDb({}, { fail: () => MISSING }).client, UID, "vitality");
    let threw = null; let ok3;
    try { ok3 = await INSIDE.logSearch({ from() { throw new Error("boom"); } }, UID, "vitality"); } catch (e) { threw = e; }
    const row = (ldb.tables.market_searches || [])[0] || {};
    check("I13 logSearch writes the searcher and the text (spaces folded, at most 120 characters); a missing table or any error writes nothing and never throws",
      ok1 === true && row.user_id === UID && row.query.length === 120 && row.query.indexOf("natural vitality oil x") === 0 && ok2 === false && ok3 === false && !threw, J([ok1, ok2, ok3, row]));
    check("I14 logged: a search text on the first page of All or Listings, and the Market listings' q; never People, Posts, Needs, a later page or one letter",
      INSIDE.shouldLogSearch("search", { q: "oil" }) && INSIDE.shouldLogSearch("search", { q: "oil", scope: "listings" }) && INSIDE.shouldLogSearch("listings", { q: "oil" }) &&
      !INSIDE.shouldLogSearch("search", { q: "oil", scope: "people" }) && !INSIDE.shouldLogSearch("search", { q: "oil", scope: "needs" }) && !INSIDE.shouldLogSearch("search", { q: "oil", cursor: "2" }) && !INSIDE.shouldLogSearch("search", { q: "o" }));
    const tOffDb = fakeDb({});
    const tOff = await INSIDE.insideBuyersTick({ sb: tOffDb.client, env: {}, log: quiet });
    const tOnDb = fakeDb({ lead_fingerprints: [], job_runs: [] });
    const tOn = await INSIDE.insideBuyersTick({ sb: tOnDb.client, env: { ENABLE_INSIDE_BUYERS: "true" }, now: NOW0, nowIso: () => iso(NOW0), tierOf: async () => "member", log: quiet });
    check("I15 the daily tick: off without ENABLE_INSIDE_BUYERS exactly \"true\" (no read); on, it claims daily_inside_buyers", tOff.skipped === "disabled" && tOffDb.log.length === 0 &&
      (tOnDb.tables.job_runs || []).some(r => r.job_name === "daily_inside_buyers") && !tOn.error, J([tOff, tOn]));
  }

  /* ── R: Invite and earn ── */
  {
    const ON = { ENABLE_REFERRALS: "true" };
    const UNIQ = { referral_codes: [["code"], ["user_id"]], referrals: [["invitee_id"]] };
    const cdb = fakeDb({ bf_profiles: [{ user_id: UID, username: "Earth_Rose" }, { user_id: OTHER, username: "earth-rose" }], profiles: [], referral_codes: [] }, { unique: UNIQ, defaults: { referral_codes: { visits: 0 } } });
    const c1 = await REFERRALS.ensureCode(cdb.client, UID);
    const c2 = await REFERRALS.ensureCode(cdb.client, OTHER);
    const c1again = await REFERRALS.ensureCode(cdb.client, UID);
    check("R1 one code per member from the handle, lower case [a-z0-9-] (Earth_Rose is earth-rose); a clash takes -2; asked again, the same code",
      c1.code === "earth-rose" && c2.code === "earth-rose-2" && c1again.code === "earth-rose" && cdb.tables.referral_codes.length === 2 && REFERRALS.validCode("earth-rose-2") && !REFERRALS.validCode("Ab") && REFERRALS.codeBase("") === "member", J([c1, c2]));
    const offR = await REFERRALS.forMember({ sb: cdb.client, env: {}, userId: UID });
    check("R2 switched off: GET answers available false", offR.available === false);
    const v1 = await REFERRALS.recordVisit({ sb: cdb.client, env: ON, code: "earth-rose" });
    const v2 = await REFERRALS.recordVisit({ sb: cdb.client, env: ON, code: "earth-rose" });
    const v3 = await REFERRALS.recordVisit({ sb: cdb.client, env: ON, code: "nobody-here" });
    const v4 = await REFERRALS.recordVisit({ sb: cdb.client, env: {}, code: "earth-rose" });
    check("R3 a join visit that reached sign-up counts on the code as a number (2); an unknown code or the switch off counts nothing",
      v1 && v2 && !v3 && !v4 && cdb.tables.referral_codes.find(r => r.user_id === UID).visits === 2, J(cdb.tables.referral_codes));
    const at = (inv, ref, extra) => REFERRALS.attachOnSignup(Object.assign({ sb: cdb.client, env: ON, inviteeId: inv, inviteeCreatedAt: iso(NOW0), ref: ref, refAt: iso(NOW0 - DAY) }, extra || {}));
    const j1 = await at(id(1), "EARTH-ROSE");
    const j2 = await at(UID, "earth-rose");
    const j3 = await at(id(2), "no such code!");
    const j4 = await at(id(3), "unknown-code");
    const j5 = await at(id(4), "earth-rose", { inviteeCreatedAt: iso(NOW0 - 3 * DAY) });
    const j6 = await at(id(5), "earth-rose", { env: {} });
    const j7 = await at(id(1), "earth-rose-2");
    let j8, j8err = null;
    try { j8 = await REFERRALS.attachOnSignup({ sb: { from() { throw new Error("database down"); } }, env: ON, inviteeId: id(6), inviteeCreatedAt: iso(NOW0), ref: "earth-rose" }); } catch (e) { j8err = e; }
    const refs = cdb.tables.referrals || [];
    check("R4 the join carries the code through sign-up: a new account's referral is written once, status joined", j1 === true && refs.length === 1 && refs[0].referrer_id === UID && refs[0].invitee_id === id(1) && refs[0].status === "joined", J(refs));
    check("R5 ignored silently: the account's own code, an invalid code, an unknown code, an account older than the visit, the switch off, a second referral for the same account, and a failing database (never throws)",
      j2 === false && j3 === false && j4 === false && j5 === false && j6 === false && j7 === false && j8 === false && !j8err && refs.length === 1, J([j2, j3, j4, j5, j6, j7, j8, j8err && j8err.message]));
    cdb.tables.referrals.push({ id: "r-paid", referrer_id: UID, invitee_id: id(7), status: "paid", reward_bizcash: 250 }, { id: "r-rew", referrer_id: UID, invitee_id: id(8), status: "rewarded", reward_bizcash: 250 }, { id: "r-void", referrer_id: UID, invitee_id: id(9), status: "void", reward_bizcash: 250 });
    const onR = await REFERRALS.forMember({ sb: cdb.client, env: ON, userId: UID });
    check("R6 GET: the code, the link, invited (the visit count), joined (not void), the BizCash earned and the waiting count",
      onR.available === true && onR.code === "earth-rose" && onR.link === "https://bizforceai.net/join/earth-rose" && onR.invited === 2 && onR.joined === 3 && onR.rewarded_total === 250 && onR.waiting === 2, J(onR));

    // the pass
    const REF = id(400), INV = id(401);
    const realPlan = { active: true, exempt: false, subscription: { stripe_subscription_id: "sub_x", status: "active", cancel_at_period_end: false } };
    function payWorld(o) {
      const opt = o || {};
      const users = [{ id: REF, email: "ref@example.com" }, { id: INV, email: opt.invEmail || "inv@example.com" }];
      const rev = [{ user_id: INV, amount: opt.invAmount === undefined ? 29 : opt.invAmount, event_type: "checkout.session.completed", created_at: iso(NOW0 - (opt.paidAgo === undefined ? 31 : opt.paidAgo) * DAY) },
        { user_id: REF, amount: 29, event_type: "checkout.session.completed", created_at: iso(NOW0 - 90 * DAY) }].concat(opt.rev || []);
      const refs = [{ id: "r1", referrer_id: REF, invitee_id: INV, status: opt.status || "paid", reward_bizcash: opt.reward, created_at: iso(NOW0 - 40 * DAY) }].concat(opt.refs || []);
      const db = fakeDb({ users, revenue_events: rev, referrals: refs, wallet_transactions: [], job_runs: [] });
      const credits = [];
      const plans = Object.assign({}, { [REF]: realPlan, [INV]: realPlan }, opt.plans || {});
      const d = { sb: db.client, env: ON, now: NOW0, nowIso: () => iso(NOW0), log: quiet,
        userRow: async uid => users.find(u => u.id === uid) || null,
        planOf: async uid => plans[uid] || { active: false },
        credit: async (uid, amount, type, description) => {
          credits.push({ uid, amount, type, description });
          if (db.tables.wallet_transactions.some(t => t.type === "reward" && t.description === description)) return { data: null, error: { code: "23505", message: "duplicate key value violates unique constraint \"wallet_transactions_referral_reward_once\"" } };
          db.tables.wallet_transactions.push({ id: 900 + credits.length, user_id: uid, type, amount, description });
          return { data: amount, error: null };
        } };
      return { db, d, credits };
    }
    const joinedReal = payWorld({ status: "joined" });
    const pj = await REFERRALS.stepReferral(joinedReal.d, joinedReal.db.tables.referrals[0], NOW0);
    const stays = async (o) => { const w = payWorld(Object.assign({ status: "joined" }, o)); return REFERRALS.stepReferral(w.d, w.db.tables.referrals[0], NOW0); };
    const sOwner = await stays({ plans: { [INV]: { active: true, exempt: true, access_reason: "admin", subscription: { stripe_subscription_id: "sub_admin", status: "active" } } } });
    const sTest = await stays({ invEmail: "x+bftest9@example.com" });
    const sNoStripe = await stays({ plans: { [INV]: { active: true, exempt: false, subscription: { stripe_subscription_id: null } } } });
    const sFree = await stays({ invAmount: 0 });
    const sNone = await stays({ plans: { [INV]: { active: false } } });
    check("R7 paid only on a real paid subscription: joined becomes paid for a real Stripe payment; an exempt pass (owner or admin), a test account, no Stripe subscription, a 100%-off payment or no entitlement stays joined",
      pj === "paid" && joinedReal.db.tables.referrals[0].status === "paid" && [sOwner, sTest, sNoStripe, sFree, sNone].every(x => /^wait:/.test(x)), J([pj, sOwner, sTest, sNoStripe, sFree, sNone]));
    const early = payWorld({ paidAgo: 29 });
    const e1 = await REFERRALS.stepReferral(early.d, early.db.tables.referrals[0], NOW0);
    const due = payWorld({ paidAgo: 31 });
    const stale = JSON.parse(JSON.stringify(due.db.tables.referrals[0]));
    const d1 = await REFERRALS.stepReferral(due.d, due.db.tables.referrals[0], NOW0);
    const r1 = due.db.tables.referrals[0];
    check("R8 rewarded after 30 days, not before: 250 BizCash to the referrer through the wallet credit, type \"reward\", memo \"referral_reward:r1\"; rewarded_at and the ledger row's id stored",
      e1 === "wait:holding" && early.credits.length === 0 && d1 === "rewarded" && due.credits.length === 1 && J(due.credits[0]) === J({ uid: REF, amount: 250, type: "reward", description: "referral_reward:r1" }) &&
      r1.status === "rewarded" && r1.rewarded_at === iso(NOW0) && r1.wallet_tx_id === "901", J([e1, d1, due.credits, r1]));
    const d2 = await REFERRALS.stepReferral(due.d, stale, NOW0 + DAY);
    const pass2 = await REFERRALS.runReferralPass(due.d);
    check("R9 exactly once: a second step on a stale copy pays nothing more (the ledger's unique memo answers 23505) and changes nothing; the next pass does not read it again",
      d2 === "wait:moved" && due.db.tables.wallet_transactions.length === 1 && r1.rewarded_at === iso(NOW0) && pass2.seen === 0, J([d2, due.db.tables.wallet_transactions, r1, pass2]));
    check("R10 the invitee is never credited", due.credits.every(c => c.uid === REF));
    const refund = payWorld({ rev: [{ user_id: INV, amount: -29, event_type: "charge.refunded", created_at: iso(NOW0 - 2 * DAY) }] });
    const v = await REFERRALS.stepReferral(refund.d, refund.db.tables.referrals[0], NOW0);
    const cancel = payWorld({ plans: { [INV]: { active: true, exempt: false, subscription: { stripe_subscription_id: "sub_x", cancel_at_period_end: true } } } });
    const vc = await REFERRALS.stepReferral(cancel.d, cancel.db.tables.referrals[0], NOW0);
    const lost = payWorld({ paidAgo: 10, plans: { [INV]: { active: false } } });
    const vl = await REFERRALS.stepReferral(lost.d, lost.db.tables.referrals[0], NOW0);
    check("R11 void before the reward: a refund (void_reason refund), a subscription set to cancel or lost (cancelled); no credit",
      v === "void" && refund.db.tables.referrals[0].void_reason === "refund" && vc === "void" && cancel.db.tables.referrals[0].void_reason === "cancelled" && vl === "void" &&
      refund.credits.length + cancel.credits.length + lost.credits.length === 0, J([v, vc, vl]));
    const unpaidRef = payWorld({ plans: { [REF]: { active: false } } });
    const w1 = await REFERRALS.stepReferral(unpaidRef.d, unpaidRef.db.tables.referrals[0], NOW0);
    const exemptRef = payWorld({ plans: { [REF]: { active: true, exempt: true, subscription: null } } });
    const w2 = await REFERRALS.stepReferral(exemptRef.d, exemptRef.db.tables.referrals[0], NOW0);
    check("R12 the referrer must be a real paid member at reward time, else the referral waits (still paid, no credit)", w1 === "wait:referrer_not_paid" && w2 === "wait:referrer_not_paid" &&
      unpaidRef.db.tables.referrals[0].status === "paid" && unpaidRef.credits.length + exemptRef.credits.length === 0, J([w1, w2]));
    const capped = payWorld({ refs: Array.from({ length: 50 }, (_, i) => ({ id: "c" + i, referrer_id: REF, invitee_id: id(500 + i), status: "rewarded", rewarded_at: iso(NOW0 - DAY) })) });
    const wc = await REFERRALS.stepReferral(capped.d, capped.db.tables.referrals[0], NOW0);
    const lastMonth = payWorld({ refs: Array.from({ length: 50 }, (_, i) => ({ id: "c" + i, referrer_id: REF, invitee_id: id(500 + i), status: "rewarded", rewarded_at: "2026-11-20T12:00:00.000Z" })) });
    const wl = await REFERRALS.stepReferral(lastMonth.d, lastMonth.db.tables.referrals[0], NOW0);
    check("R13 at most 50 rewards per referrer per calendar month: the 51st waits; last month's do not count", REFERRALS.MONTHLY_CAP === 50 && wc === "wait:monthly_cap" && capped.credits.length === 0 && wl === "rewarded", J([wc, wl]));
    const tOffDb = fakeDb({});
    const tOff = await REFERRALS.referralTick({ sb: tOffDb.client, env: {}, log: quiet });
    const tw = payWorld();
    const tOn = await REFERRALS.referralTick(tw.d);
    check("R14 the daily tick: off without ENABLE_REFERRALS exactly \"true\" (no read); on, it claims daily_referrals and steps each joined or paid referral",
      tOff.skipped === "disabled" && tOffDb.log.length === 0 && tw.db.tables.job_runs.some(r => r.job_name === "daily_referrals") && tOn.rewarded === 1 && tOn.failed === 0, J([tOff, tOn]));
  }

  /* ── S: server.js ── */
  {
    const S = FILES[SRV] || "";
    const has = x => S.indexOf(x) !== -1;
    check("S1 the routes and their guards: GET /api/collective, POST apply and hide, GET /api/inside-buyers and GET /api/referrals behind requireAuth; POST /api/referrals/visit public and always 204",
      has("app.get(\"/api/collective\", requireAuth, async function (req, res, next) {") && has("app.post(\"/api/collective/:id/apply\", requireAuth, sdCollectiveRoute(COLLECTIVE.applyInsight));") &&
      has("app.post(\"/api/collective/:id/hide\", requireAuth, sdCollectiveRoute(COLLECTIVE.hideInsight));") && has("app.get(\"/api/inside-buyers\", requireAuth, async function (req, res, next) {") &&
      has("app.get(\"/api/referrals\", requireAuth, async function (req, res, next) {") && /app\.post\("\/api\/referrals\/visit", async function \(req, res\) \{\n  await REFERRALS\.recordVisit\([^\n]*\);\n  return res\.status\(204\)\.end\(\);\n\}\);/.test(S));
    check("S2 each answer is the caller's own (req.user.id), and a missing table answers available false or 503", (S.match(/userId: req\.user\.id/g) || []).length > 2 &&
      has("COLLECTIVE.listForMember({ supabase: supabase, userId: req.user.id, now: Date.now() })") && has("INSIDE_BUYERS.forMember({ sb: supabase, userId: req.user.id, env: process.env, now: Date.now() })") &&
      has("REFERRALS.forMember({ sb: supabase, env: process.env, userId: req.user.id })") && has("if (sbMissing(error)) return sbUnavailable(res, \"Across BizForce\");"));
    check("S3 the search log: /api/search (All and Listings) and the Market listings' q, fire and forget", has("  if (INSIDE_BUYERS.shouldLogSearch(\"search\", req.query)) INSIDE_BUYERS.logSearch(supabase, req.user.id, req.query.q);\n  return require(\"./lib/search\")") &&
      has("    if (INSIDE_BUYERS.shouldLogSearch(\"listings\", req.query)) INSIDE_BUYERS.logSearch(supabase, req.user.id, q);\n    const { data, error } = await query;"));
    check("S4 sign-up carries ref and ref_at for the new account, before the session", has("    await REFERRALS.attachOnSignup({ sb: supabase, env: process.env, inviteeId: user.id, inviteeCreatedAt: user.created_at, ref: req.body.ref, refAt: req.body.ref_at });\n    const registrationSession = await createSession(user, req);"));
    const cronOk = (sw, cronExpr, tick) => new RegExp("if \\(process\\.env\\." + sw + " === \"true\"\\) \\{\\n    cron\\.schedule\\(\"" + cronExpr.replace(/\*/g, "\\*") + "\", function \\(\\) \\{\\n      " + tick + "\\(\\)[^\\n]*\\n    \\}, \\{ timezone: \"America/Los_Angeles\" \\}\\);").test(S);
    check("S5 the three jobs: Mondays 07:45, daily 06:15 and daily 06:45 America/Los_Angeles, each only with its switch; listed in lib/jobSchedules.js",
      cronOk("ENABLE_COLLECTIVE", "45 7 * * 1", "collectiveTick") && cronOk("ENABLE_INSIDE_BUYERS", "15 6 * * *", "insideBuyersTick") && cronOk("ENABLE_REFERRALS", "45 6 * * *", "referralTick") &&
      FILES[JS].indexOf("{ tick: \"collectiveTick(\", cron: \"45 7 * * 1\", jobs: [\"weekly_collective\"] }") !== -1 && FILES[JS].indexOf("{ tick: \"insideBuyersTick(\", cron: \"15 6 * * *\", jobs: [\"daily_inside_buyers\"] }") !== -1 &&
      FILES[JS].indexOf("{ tick: \"referralTick(\", cron: \"45 6 * * *\", jobs: [\"daily_referrals\"] }") !== -1);
    check("S6 the referral credit is the existing wallet credit (bfc_credit) with the lib's type, and paid means getUserPlan", has("credit: function (userId, amount, type, description) { return supabase.rpc(\"bfc_credit\", { p_user_id: userId, p_amount: amount, p_type: type, p_description: description }); }") &&
      has("planOf: function (id) { return getUserPlan(id); },") && !/model|callAnthropic|saModelCall/.test(S.slice(S.indexOf("function collectiveTick()"), S.indexOf("function collectiveTick()") + 1400)));
    const PROMPT_FILES = ["lib/termaximusCore.js", "lib/council.js", "lib/command.js", "lib/learningEngine.js", "lib/moneyNow.js", "lib/termaximusTools.js", "config/brain.js", "lib/memberRadar.js"];
    let stat = null;
    try { stat = execFileSync("git", ["-C", H.REPO, "diff", "--numstat", "27e7843", "--", "server.js"].concat(PROMPT_FILES), { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split("\n").filter(Boolean).map(l => l.split("\t")); } catch (e) { stat = null; }
    // SE 2026-12-24: lib/termaximusTools.js may differ by SE's navigate tool alone, exactly 20 lines added and 4 changed (the list
    // and the answer's fields); checkStageE T8 proves its rule, data label and first ten tools as they were. BEFORE: it had to be untouched
    if (stat) stat = stat.filter(r => !(r[2] === "lib/termaximusTools.js" && r[0] === "20" && r[1] === "4"));
    // SNH 2026-12-25: server.js may lose the lines SNH named (each now asks lib/neverHarm.js, or carries a member's id for their photo), and only those. BEFORE: none
    // SNHF 2026-12-25: + the ban's reason line (cut to 500 characters, migration 240). BEFORE: SNH's lines only
    const SNH_GONE = ["        ban_reason: reason,","        seller: seller ? { username: seller.username, display_name: seller.display_name, avatar_url: seller.avatar_url, verified: require(\"./lib/verified\").reasonOf(seller) } : null","      if (isLast) oracleRequest.tool_choice = { type: \"none\" };","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","      return res.status(403).json({ error: \"Account banned\" });","    messages.push({ role: \"user\", content: currentUserContent });","    next();","    res.json(Object.assign({ reply: aiText, message_id: oracleSavedMessageId }, oracleToolFields, oracleFellBack ? { fallback: true } : {}));","    var businessChatSent = res.json({ reply: aiText });","    var deps = Object.assign(fwDeps(req), { callModelFor: saModelCall, searchOwnWords: fwSearchOwnWords });"];
    let snhGone = null;
    try { snhGone = execFileSync("git", ["-C", H.REPO, "diff", "-U0", "27e7843", "--", "server.js"], { encoding: "utf8", maxBuffer: 64 << 20, stdio: ["ignore", "pipe", "ignore"] }).replace(/\r/g, "").split("\n").filter(l => /^-[^-]/.test(l)).map(l => l.slice(1)).sort(); } catch (e) { snhGone = null; }
    const srvRow = stat && stat.find(r => r[2] === "server.js");
    check("S7 prompt order unchanged: the prompt-building files and Lead Radar are untouched since 27e7843, and server.js only gains lines", !!stat && stat.length === 1 && !!srvRow && J(snhGone) === J(require("./_langTag").gone(SNH_GONE)) /* LANG 2026-12-26: + LANG's six lines. BEFORE: SNH_GONE alone */ && Number(srvRow[0]) > 0, J(stat));
  }

  /* ── M: migration 239 and the lists ── */
  {
    const m = FILES[MIG] || "";
    check("M1 the five tables with their named checks: k (member_count > 9), the title and body lengths, the unique week/pattern/category (nulls not distinct), the choice, the query length, the code shape, the visits, the status and no self-referral",
      /member_count  integer     NOT NULL,/.test(m) && m.indexOf("ADD CONSTRAINT collective_insights_k_chk CHECK (member_count > 9);") !== -1 &&
      m.indexOf("ADD CONSTRAINT collective_insights_week_pattern_category_key UNIQUE NULLS NOT DISTINCT (week_start, pattern_key, category);") !== -1 &&
      m.indexOf("ADD CONSTRAINT collective_choices_choice_chk CHECK (choice IN ('applied', 'hidden'));") !== -1 && m.indexOf("PRIMARY KEY (user_id, insight_id)") !== -1 &&
      m.indexOf("user_id     uuid        NULL REFERENCES public.users(id) ON DELETE SET NULL,") !== -1 && m.indexOf("CHECK (code ~ '^[a-z0-9-]{3,32}$')") !== -1 &&
      m.indexOf("CHECK (status IN ('joined', 'paid', 'rewarded', 'void'))") !== -1 && m.indexOf("ADD CONSTRAINT referrals_self_chk CHECK (referrer_id <> invitee_id);") !== -1 &&
      m.indexOf("invitee_id      uuid        NOT NULL UNIQUE REFERENCES public.users(id) ON DELETE CASCADE,") !== -1 && m.indexOf("reward_bizcash  integer     NOT NULL DEFAULT 250,") !== -1);
    check("M2 one ledger row per referral reward: a UNIQUE index on the reward memo", /CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_referral_reward_once\n  ON public\.wallet_transactions \(description\)\n  WHERE type = 'reward' AND description LIKE 'referral\\_reward:%';/.test(m));
    const five = ["collective_insights", "collective_choices", "market_searches", "referral_codes", "referrals"];
    check("M3 RLS on and every grant revoked on all five, no policy", five.every(t => m.indexOf("ALTER TABLE public." + t + " ENABLE ROW LEVEL SECURITY;") !== -1 && m.indexOf("REVOKE ALL ON TABLE public." + t + " FROM PUBLIC, anon, authenticated;") !== -1) && !/CREATE POLICY/i.test(m));
    const code = m.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
    check("M4 paste-safe: no less-or-equal or greater-or-equal operator, no DO block, no BEGIN or COMMIT, every check dropped IF EXISTS before it is added", !/<=|>=/.test(code) && !/\bDO\s*\$/i.test(code) && !/\bBEGIN\b|\bCOMMIT\b/i.test(code) &&
      (m.match(/ADD CONSTRAINT (\w+)/g) || []).every(a => m.indexOf("DROP CONSTRAINT IF EXISTS " + a.split(" ")[2] + ";") !== -1));
    check("M5 the verify query: 21 read-only rows", (m.match(/^(SELECT|UNION ALL SELECT) '/gm) || []).length === 21 && !/\b(INSERT|UPDATE|DELETE)\b/.test(m.slice(m.indexOf("-- ── 239g"))));
    check("M6 backup and the schema check name all five; the README names the three switches off", five.every(t => FILES[BK].indexOf("\n  \"" + t + "\",") !== -1 && FILES[SCH].indexOf("[\"" + t + "\", \"239_stage_d_moat.sql\"]") !== -1) &&
      ["ENABLE_COLLECTIVE", "ENABLE_INSIDE_BUYERS", "ENABLE_REFERRALS"].every(sw => new RegExp("\\| `" + sw + "` \\| off \\|").test(FILES[RM])));
    const Y = FILES[YD];
    check("M7 Your Data: the four member tables export and delete (pending-safe until 239), collective_insights is not member data, and a referral never names the other member",
      ["collective_choices", "market_searches", "referral_codes", "referrals"].every(t => Y.indexOf("{ table: \"" + t + "\", group: ") !== -1) && Y.indexOf("{ table: \"collective_insights\"") === -1 &&
      Y.indexOf("var PENDING_239 = [\"collective_choices\", \"market_searches\", \"referral_codes\", \"referrals\"];") !== -1 && Y.indexOf(" || PENDING_239.indexOf(table) !== -1 /* SD 2026-12-24: 239. BEFORE: 230 to 238 */") !== -1 &&
      /const DELETE_ORDER = \[\n(?:  "story_views",[^\n]*\n)?  "collective_choices", "market_searches", "referral_codes", "referrals",/.test(Y) && /\{ table: "referrals"[^\n]*select: "status, void_reason, reward_bizcash, rewarded_at, created_at"/.test(Y));
  }
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack ? e.stack.split("\n").slice(0, 4).join(" | ") : e); finish(); });
