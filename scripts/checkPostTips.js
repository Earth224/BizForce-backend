"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkPostTips.js — CF1 (Dec 3 2026): Tip BizCash on a post (lib/postTips.js,
   POST /api/posts/:id/tip, migration 215).

     R  the owner's rules 1 to 6, one by one, over the real lib/postTips.js and
        lib/posts.js on an in-memory database: each refusal with its exact words
        and nothing moved; the whole amount moves (no fee); the author's notice
        "<name> tipped you <n> BFC."; no route or code undoes a tip
     B  which posts show a working Tip button (can_tip): never to a free or test
        viewer, never on a free or test author's post, never on one's own
     L  the route: signed in, then a per-sender limit of 20 tips in 10 minutes,
        with words; refused cleanly (503, an ops alert, nothing moved, no crash)
        while bfc_tip_post does not exist (215 not applied)
     M  migration 215 as written: parts a, b, c; paste-safe; RLS on and no grants;
        SECURITY DEFINER with EXECUTE for service_role only; the move through
        bfc_transfer (and so bf_bfc_parties_check) in the same function as the
        post_tips row; described 'Transfer' so it counts in the one 24-hour total;
        215 the highest migration

   Run: node scripts/checkPostTips.js      MUTATE=<name> | all
   Nothing here touches the live database or the network.
   ══════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const TIPS = "@lib/postTips.js", POSTS = "@lib/posts.js", SERVER = "@server.js", SQL = "@supabase/migrations/215_post_tips.sql";

const MUTATIONS = {
  // NAMED (Dec 3 2026, CF1 STEP 9): "Sent 25 BFC to Marcus R.." had a second period; endStop ends it
  "message-double-stop": [[TIPS, "function endStop(name) { return /[.!?]$/.test(name) ? name : name + \".\"; }", "function endStop(name) { return name + \".\"; }"]],
  "amount-zero": [[TIPS, "Number.isInteger(n) && n >= TIP_MIN && n <= TIP_MAX", "Number.isInteger(n) && n >= 0 && n <= TIP_MAX"]],
  "amount-fraction": [[TIPS, "return Number.isInteger(n) && n >= TIP_MIN", "return Number.isFinite(n) && n >= TIP_MIN"]],
  "amount-over-1000": [[TIPS, "const TIP_MAX = 1000;", "const TIP_MAX = 5000;"]],
  "amount-words": [[TIPS, "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent.", "Invalid amount."]],
  "free-sender": [[TIPS, "  if ((await tierOf(deps, senderId)) !== \"member\") {", "  if (false) {"]],
  "test-sender": [[TIPS, "  if (await isTest(deps, senderId)) return fail(403", "  if (false) return fail(403"]],
  "self-tip": [[TIPS, "  if (post.mine || author.id === senderId) return", "  if (false) return"]],
  "hidden-post": [[TIPS, "  if (seen.status !== 200) return fail(404", "  if (false) return fail(404"]],
  "test-author": [[TIPS, "  if (await isTest(deps, author.id)) return", "  if (false) return"]],
  "free-author": [[TIPS, "  if ((await tierOf(deps, author.id)) !== \"member\") return", "  if (false) return"]],
  "unverified-author": [[TIPS, "  if (!(await EV.verifiedById(deps.sb, author.id))) return", "  if (false) return"]],
  "fee": [[TIPS, "p_post: post.id, p_amount: amount,", "p_post: post.id, p_amount: Math.ceil(amount * 0.95),"]],
  "balance-words": [[TIPS, "You do not have that much BizCash. Nothing was sent.", "Not enough BFC."]],
  "notice-words": [[TIPS, "return name + \" tipped you \"", "return name + \" sent you \""]],
  "no-notice": [[TIPS, "var ins = await deps.sb.from(\"notifications\").insert(row);", "var ins = { error: null };"]],
  "notice-undoes": [[TIPS, "if (ins && ins.error) console.warn(", "if (ins && ins.error) return fail(500, MESSAGES.refused, \"notice\"); if (false) console.warn("]],
  "missing-crash": [[TIPS, "    if (rpcMissing(rpc.error)) {", "    if (false) {"]],
  "missing-no-alert": [[TIPS, "          await deps.alerts.raise(ALERT_KEY, {", "          await (async function () {})(ALERT_KEY, {"]],
  "cantip-free-viewer": [[TIPS, "if ((await tierOf(deps, viewerId)) !== \"member\" || (await isTest(deps, viewerId))) return", "if (false) return"]],
  "cantip-test-author": [[TIPS, "ok[id] = (await tierOf(deps, id)) === \"member\" && !(await isTest(deps, id));", "ok[id] = (await tierOf(deps, id)) === \"member\";"]],
  "cantip-free-author": [[TIPS, "ok[id] = (await tierOf(deps, id)) === \"member\" && !(await isTest(deps, id));", "ok[id] = !(await isTest(deps, id));"]],
  "cantip-own": [[TIPS, "return function (p, mine) { return !mine && p.status", "return function (p, mine) { return p.status"],
    [TIPS, "return p && p.author_id && p.author_id !== viewerId; });", "return p && p.author_id; });"]],
  "decorate-always": [[POSTS, "can_tip: tipOk(p, mine)", "can_tip: true"]],
  "route-no-limiter": [[SERVER, "app.post(\"/api/posts/:id/tip\", requireAuth, postTipLimiter, postRoute(", "app.post(\"/api/posts/:id/tip\", requireAuth, postRoute("]],
  "route-public": [[SERVER, "app.post(\"/api/posts/:id/tip\", requireAuth, postTipLimiter,", "app.post(\"/api/posts/:id/tip\", postTipLimiter,"]],
  "limiter-loose": [[SERVER, "  windowMs: 10 * 60 * 1000,\n  max: 20,\n  keyGenerator: function (req) { return \"post-tip:\"", "  windowMs: 10 * 60 * 1000,\n  max: 2000,\n  keyGenerator: function (req) { return \"post-tip:\""]],
  "limiter-by-ip": [[SERVER, "  keyGenerator: function (req) { return \"post-tip:\" + (req.user && req.user.id); },\n", ""]],
  "sql-fee": [[SQL, "v_balance := bfc_transfer(p_from, v_author, p_amount, 'Transfer');", "v_balance := bfc_transfer(p_from, v_author, p_amount - 1, 'Transfer');"]],
  "sql-own-move": [[SQL, "v_balance := bfc_transfer(p_from, v_author, p_amount, 'Transfer');", "update user_wallets set balance = balance - p_amount where user_id = p_from returning balance into v_balance;"]],
  "sql-description": [[SQL, "v_balance := bfc_transfer(p_from, v_author, p_amount, 'Transfer');", "v_balance := bfc_transfer(p_from, v_author, p_amount, 'Tip');"]],
  "sql-no-row": [[SQL, "insert into post_tips (post_id, sender_id, receiver_id, amount_bfc)\nvalues (p_post, p_from, v_author, p_amount);\n", ""]],
  "sql-self": [[SQL, "if v_author = p_from then\nraise exception 'self_tip: you cannot tip your own post';\nend if;\n", ""]],
  "sql-max": [[SQL, "or p_max_per_tip > 1000", "or p_max_per_tip > 100000"]],
  "sql-check-max": [[SQL, "CHECK (amount_bfc BETWEEN 1 AND 1000)", "CHECK (amount_bfc > 0)"]],
  "sql-grant-authenticated": [[SQL, "GRANT EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) TO service_role;", "GRANT EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) TO authenticated;"]],
  "sql-no-rls": [[SQL, "ALTER TABLE public.post_tips ENABLE ROW LEVEL SECURITY;\n", ""]],
  "sql-invoker": [[SQL, " SECURITY DEFINER\n SET search_path TO 'public'\nAS $function$\ndeclare\nv_author", " SECURITY INVOKER\n SET search_path TO 'public'\nAS $function$\ndeclare\nv_author"]],
  "sql-lte": [[SQL, "if p_amount is null or p_amount < 1 then", "if p_amount is null or p_amount <= 0 then"]],
  "sql-no-lock": [[SQL, "perform 1 from user_wallets where user_id = p_from for update;\n", ""]],
  "sql-no-verify-union": [[SQL, "SELECT 'post_tips RLS on', (SELECT", "SELECT 'post_tips RLS on' AS item, (SELECT"]]
};

const T = H.setup(__filename, MUTATIONS, [TIPS, POSTS, SERVER, SQL]);
const { FILES, check, J, has, count } = T;
const TIP = T.libRequire("./lib/postTips");
const CATEGORY_ROWS = require("./_categories").rows();

const ME = "11111111-1111-4111-8111-111111111111", AUTH = "22222222-2222-4222-8222-222222222222", FREE = "33333333-3333-4333-8333-333333333333";
const TEST = "44444444-4444-4444-8444-444444444444", FREE_AUTH = "55555555-5555-4555-8555-555555555555", TEST_AUTH = "66666666-6666-4666-8666-666666666666";
const UNVER = "77777777-7777-4777-8777-777777777777";
const OLD = "2026-01-01T00:00:00.000Z", NOW0 = "2026-12-03T12:00:00.000Z";
const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
const quiet = async fn => { const w = console.warn, e = console.error; console.warn = () => {}; console.error = () => {}; try { return await fn(); } finally { console.warn = w; console.error = e; } };

function world(opts) {
  opts = opts || {};
  const ids = [ME, AUTH, FREE, TEST, FREE_AUTH, TEST_AUTH, UNVER];
  const names = { [ME]: "rose", [AUTH]: "tom", [FREE]: "fay", [TEST]: "tess", [FREE_AUTH]: "fred", [TEST_AUTH]: "tara", [UNVER]: "uma" };
  const post = (id, author, extra) => Object.assign({ id, author_id: author, kind: "text", body: "Hello", audience: "public", status: "published",
    like_count: 0, comment_count: 0, save_count: 0, share_count: 0, created_at: "2026-12-02T10:00:00.000Z", published_at: "2026-12-02T10:00:00.000Z", removed_at: null }, extra || {});
  const db = memDb({
    categories: CATEGORY_ROWS, notifications: [], moderation_queue: [], post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [],
    follows: [], member_blocks: [], member_mutes: [], member_media: [], profiles: [], post_tips: [],
    users: ids.map(id => ({ id, created_at: OLD, email_verified_at: id === UNVER ? null : OLD, email: id === TEST || id === TEST_AUTH ? "x@test.invalid" : "m@example.com" })),
    bf_profiles: ids.map((id, i) => ({ user_id: id, username: names[id], display_name: id === AUTH && opts.authName ? opts.authName : names[id].toUpperCase(), avatar_url: null, updated_at: new Date(Date.UTC(2026, 10, 1 + i)).toISOString() })),
    posts: [post(pid(1), AUTH), post(pid(2), ME), post(pid(3), FREE_AUTH), post(pid(4), TEST_AUTH), post(pid(5), UNVER), post(pid(6), AUTH, { status: "removed", removed_at: OLD }),
      post(pid(7), AUTH, { audience: "followers" })],
    user_wallets: ids.map(id => ({ user_id: id, balance: id === ME ? (opts.meBalance || 300) : 50 }))
  });
  const calls = [], alerts = [], pushes = [];
  db.client.rpc = async function (name, args) {
    calls.push([name, args]);
    if (opts.missing) return { data: null, error: { code: "PGRST202", message: "Could not find the function public.bfc_tip_post(p_amount, p_daily_cap, p_from, p_hold_days, p_max_per_tip, p_post) in the schema cache" } };
    if (opts.raise) return { data: null, error: { message: opts.raise } };
    const from = db.t.user_wallets.find(w => w.user_id === args.p_from), p = db.t.posts.find(x => x.id === args.p_post);
    const to = db.t.user_wallets.find(w => w.user_id === p.author_id);
    if (from.balance < args.p_amount) return { data: null, error: { message: "insufficient balance" } };
    from.balance -= args.p_amount; to.balance += args.p_amount;
    db.t.post_tips.push({ post_id: p.id, sender_id: args.p_from, receiver_id: p.author_id, amount_bfc: args.p_amount });
    return { data: from.balance, error: null };
  };
  if (opts.noticeFails) db.failOn("notifications", "insert");
  const FREE_IDS = new Set([FREE, FREE_AUTH]), TEST_IDS = new Set([TEST, TEST_AUTH]);
  const deps = { sb: db.client, now: () => NOW0, claims: () => null, ownerPublic: async () => true, env: {},
    push: async (u, p) => { pushes.push([u, p]); },
    tierOf: async id => (FREE_IDS.has(id) ? "free" : "member"), isTest: async id => TEST_IDS.has(id),
    membersPanel: () => ({ title: "Members panel" }),
    alerts: { raise: async (key, info) => { alerts.push([key, info]); } } };
  return { db, deps, calls, alerts, pushes, bal: id => db.t.user_wallets.find(w => w.user_id === id).balance };
}

(async function main() {
  /* ── R ── */
  console.log("\n══ R. the owner's rules, one by one ══");
  const tip = async (w, from, post, amount) => quiet(() => TIP.tipPost(w.deps, from, post, { amount: amount }));
  const nothingMoved = w => w.calls.length === 0 && w.db.t.post_tips.length === 0 && w.bal(ME) === 300 && w.bal(AUTH) === 50 && w.db.t.notifications.length === 0;

  // rule 3: the amount
  for (const bad of [0, -5, 1001, 2.5, "12abc", "", null, "1e3"]) {
    const w = world(), r = await tip(w, ME, pid(1), bad);
    check("R1. rule 3: " + J(bad) + " is refused, 400, with the words, nothing moved", r.status === 400 && r.body.error === "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent." && r.body.reason === "invalid_amount" && nothingMoved(w), J([r.status, r.body, w.calls.length]));
  }
  for (const good of [1, 1000, "25"]) {
    const w = world({ meBalance: 1000 }), r = await tip(w, ME, pid(1), good);
    check("R2. rule 3: " + J(good) + " is a tip", r.status === 200 && r.body.sent === Number(good), J([r.status, r.body]));
  }
  // rule 1: only paid members send
  { const w = world(), r = await tip(w, FREE, pid(1), 10);
    check("R3. rule 1: a free account is refused, 403, with the members panel, nothing moved", r.status === 403 && r.body.error === "Sending BizCash is for members. Nothing was sent." && r.body.reason === "members_only" && r.body.members_panel && nothingMoved(w), J(r)); }
  { const w = world(), r = await tip(w, TEST, pid(1), 10);
    check("R4. rule 1: a test account is refused, 403, nothing moved", r.status === 403 && r.body.error === "Test accounts cannot send tips. Nothing was sent." && r.body.reason === "sender_test_account" && nothingMoved(w), J(r)); }
  // rule 3: not yourself
  { const w = world(), r = await tip(w, ME, pid(2), 10);
    check("R5. rule 3: your own post is refused, 400, nothing moved", r.status === 400 && r.body.error === "You cannot tip your own post. Nothing was sent." && r.body.reason === "self_tip" && nothingMoved(w), J(r)); }
  // a post the sender may not see
  for (const [n, what] of [[6, "a removed post"], [7, "a followers-only post of someone not followed"], [999, "no such post"]]) {
    const w = world(), r = await tip(w, ME, pid(n), 10);
    check("R6. " + what + " is not available, 404, nothing moved", r.status === 404 && r.body.error === "This post is not available. Nothing was sent." && nothingMoved(w), J(r));
  }
  // rule 2: only members receive
  { const w = world(), r = await tip(w, ME, pid(3), 10);
    check("R7. rule 2: a free author's post is refused, 409, with the support words, nothing moved", r.status === 409 && r.body.reason === "recipient_free" && /tips in BizCash/.test(r.body.error) && nothingMoved(w), J(r)); }
  { const w = world(), r = await tip(w, ME, pid(4), 10);
    check("R8. rule 2: a test author's post is refused, 409, nothing moved", r.status === 409 && r.body.reason === "recipient_test_account" && nothingMoved(w), J(r)); }
  { const w = world(), r = await tip(w, ME, pid(5), 10);
    check("R9. an author with no confirmed email receives no BizCash (as support), 409, nothing moved", r.status === 409 && nothingMoved(w), J(r)); }
  // rule 3: never more than the sender has
  { const w = world(), r = await tip(w, ME, pid(1), 301);
    check("R10. rule 3: more than the balance is refused, 400, with the words, nothing moved", r.status === 400 && r.body.error === "You do not have that much BizCash. Nothing was sent." && r.body.reason === "insufficient_balance" && w.bal(ME) === 300 && w.bal(AUTH) === 50 && w.db.t.post_tips.length === 0 && w.db.t.notifications.length === 0, J([r, w.bal(ME)])); }
  // the database's reasons come back in words
  for (const [msg, status, reason] of [["over_daily_cap: 1900 BFC sent in the last 24 hours, transfers, donations and tips together, and 200 more would pass the 2000 BFC cap", 400, "over_daily_cap"],
    ["new_account_hold: an account can send BFC 7 days after it was opened; this one can from 2026-12-08", 403, "new_account_hold"], ["recipient_not_member: the receiver is not a member", 409, "recipient_not_member"]]) {
    const w = world({ raise: msg }), r = await tip(w, ME, pid(1), 200);
    check("R11. the database's " + reason + " answers " + status + " in a sentence ending \"Nothing was sent.\"", r.status === status && r.body.reason === reason && /\S\. Nothing was sent\.$/.test(r.body.error) && r.body.error.indexOf(reason) === -1 && w.db.t.notifications.length === 0, J(r));
  }
  // rule 4 and 5: the whole amount, and the notice
  { const w = world(), r = await tip(w, ME, pid(1), 25);
    const a = w.calls[0] && w.calls[0][1];
    check("R12. a tip asks bfc_tip_post once, for the post, the sender and the whole amount, at most 1,000 a tip and the server's daily cap and hold",
      w.calls.length === 1 && w.calls[0][0] === "bfc_tip_post" && a.p_from === ME && a.p_post === pid(1) && a.p_amount === 25 && a.p_max_per_tip === 1000 && a.p_daily_cap === 2000 && a.p_hold_days === 7, J(w.calls));
    check("R13. rule 4: no fee: the sender has 25 less and the author 25 more", w.bal(ME) === 275 && w.bal(AUTH) === 75, J([w.bal(ME), w.bal(AUTH)]));
    check("R14. it answers 200 with \"Sent 25 BFC to TOM.\" and the sender's balance", r.status === 200 && r.body.message === "Sent 25 BFC to TOM." && r.body.balance === 275 && r.body.sent === 25 && r.body.to === "TOM", J(r));
    const n = w.db.t.notifications;
    check("R15. rule 5: the author gets one in-app notice: \"ROSE tipped you 25 BFC.\" linking to the post",
      n.length === 1 && n[0].user_id === AUTH && n[0].message === "ROSE tipped you 25 BFC." && n[0].type === "post_tip" && n[0].link === "/home.html?post=" + pid(1) && n[0].actor_id === ME, J(n));
    check("R16. ...and a push with the same words", w.pushes.length === 1 && w.pushes[0][0] === AUTH && w.pushes[0][1].body === "ROSE tipped you 25 BFC.", J(w.pushes));
    check("R17. notice(\"Ana\", 1000) reads \"Ana tipped you 1,000 BFC.\"", TIP.notice("Ana", 1000) === "Ana tipped you 1,000 BFC.");
  }
  // NAMED (Dec 3 2026, CF1 STEP 9): an author named "Marcus R." gets one period, not two
  { const w = world({ authName: "Marcus R." }), r = await tip(w, ME, pid(1), 25);
    check("R14b. an author named \"Marcus R.\": \"Sent 25 BFC to Marcus R.\" (no second period), and the notice still reads \"ROSE tipped you 25 BFC.\"",
      r.status === 200 && r.body.message === "Sent 25 BFC to Marcus R." && r.body.to === "Marcus R." && w.db.t.notifications.length === 1 && w.db.t.notifications[0].message === "ROSE tipped you 25 BFC.", J([r.body, w.db.t.notifications.map(x => x.message)]));
  }
  // rule 6: final
  { const w = world({ noticeFails: true }), r = await tip(w, ME, pid(1), 25);
    check("R18. rule 6: a notice that cannot be written never undoes the tip", r.status === 200 && w.bal(ME) === 275 && w.bal(AUTH) === 75, J([r.status, w.bal(ME)])); }
  const tipRoutes = H.routesWith(FILES[SERVER], "postTips");
  // NAMED (Dec 11 2026, TP): + GET /api/tips/received, the wallet sheet's read (read only: tipsReceived writes nothing; checkTipSheet S9 and D7).
  // BEFORE "R19. rule 6: one route reaches lib/postTips.js, POST /api/posts/:id/tip; ..." with J(tipRoutes) === J(["POST /api/posts/:id/tip"])
  check("R19. rule 6: the one route that moves BizCash is POST /api/posts/:id/tip (the other, GET /api/tips/received, only reads); nothing refunds or deletes a tip", J(tipRoutes) === J(["POST /api/posts/:id/tip", "GET /api/tips/received"]) && !/post_tips/.test(FILES[SERVER]) && !/refund|delete|update\(/i.test(FILES[TIPS].replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "")), J(tipRoutes));

  /* ── B ── */
  console.log("\n══ B. who sees a working Tip button (can_tip) ══");
  const P = T.libRequire("./lib/posts");
  const flags = async (viewer) => { const w = world(), out = {}; for (const n of [1, 2, 3, 4]) { const r = await quiet(() => P.getPost(w.deps, viewer, pid(n))); out[n] = r.body && r.body.post ? r.body.post.can_tip : "x"; } return out; };
  const mine = await flags(ME);
  check("B1. a member sees can_tip on a member's post, not on their own, a free author's or a test author's", mine[1] === true && mine[2] === false && mine[3] === false && mine[4] === false, J(mine));
  const free = await flags(FREE), test = await flags(TEST);
  check("B2. a free viewer and a test viewer never see can_tip", [1, 2, 3, 4].every(n => free[n] === false && test[n] === false), J([free, test]));
  const anon = await flags(null);
  check("B3. signed out, can_tip is false", anon[1] === false, J(anon));

  /* ── L ── */
  console.log("\n══ L. the route, the limit, and before 215 ══");
  const st = H.routeStatement(FILES[SERVER], "post", "/api/posts/:id/tip") || "";
  check("L1. POST /api/posts/:id/tip: requireAuth, then postTipLimiter, then lib/postTips.js tipPost", /requireAuth, postTipLimiter, postRoute\(function \(req\) \{ return require\("\.\/lib\/postTips"\)\.tipPost\(postDeps\(\), req\.user\.id, req\.params\.id, req\.body\)/.test(st), st.slice(0, 200));
  const lim = (FILES[SERVER].match(/const postTipLimiter = rateLimit\(\{[\s\S]*?\n\}\);/) || [""])[0];
  check("L2. the limit is per sender: 20 tips in 10 minutes, keyed post-tip:<member id>", /windowMs: 10 \* 60 \* 1000,/.test(lim) && /\n  max: 20,/.test(lim) && /return "post-tip:" \+ \(req\.user && req\.user\.id\)/.test(lim), lim.slice(0, 300));
  check("L3. ...refused with words and reason rate_limited", has(lim, "message: { error: \"Too many tips in a short time. Try again in a few minutes. Nothing was sent.\", reason: \"rate_limited\" }"));
  check("L4. postDeps gives isTest (bfcReceiverIsTest: lib/testAccounts.js over the users row)", has(FILES[SERVER], "isTest: function (userId) { return bfcReceiverIsTest(userId); },"));
  { const w = world({ missing: true }); let r, threw = null;
    try { r = await tip(w, ME, pid(1), 25); } catch (e) { threw = e; }
    check("L5. before 215: 503 with words a member can read, reason migration_215_not_applied, no crash", !threw && r.status === 503 && r.body.error === "Tips are unavailable until a database update (migration 215) is applied. Nothing was sent." && r.body.reason === "migration_215_not_applied", J([threw && threw.message, r]));
    check("L6. ...one ops alert, schema:215_post_tips", w.alerts.length === 1 && w.alerts[0][0] === "schema:215_post_tips" && /215/.test(w.alerts[0][1].what), J(w.alerts));
    check("L7. ...and nothing moved, no tip row, no notice", w.bal(ME) === 300 && w.bal(AUTH) === 50 && w.db.t.post_tips.length === 0 && w.db.t.notifications.length === 0); }
  check("L8. a missing function is told apart by its code or words (PGRST202, 42883)", TIP.rpcMissing({ code: "PGRST202" }) && TIP.rpcMissing({ code: "42883" }) && !TIP.rpcMissing({ code: "P0001", message: "self_tip: x" }));

  /* ── M ── */
  console.log("\n══ M. migration 215 as written ══");
  const sql = FILES[SQL] || "";
  const parts = sql.split(/\n-- ── (215[a-z]) ── /).slice(1);
  const part = {}; for (let i = 0; i < parts.length; i += 2) part[parts[i]] = parts[i + 1];
  check("M1. three parts, 215a, 215b and 215c", J(Object.keys(part)) === J(["215a", "215b", "215c"]), J(Object.keys(part)));
  const code = sql.replace(/--.*$/gm, "");
  check("M2. paste-safe: no less-or-equal or greater-or-equal operator, no DO block, no BEGIN or COMMIT statement",
    code.indexOf("<=") === -1 && code.indexOf(">=") === -1 && !/\bDO\s*\$/i.test(code) && !/^\s*(BEGIN|COMMIT)\s*;/im.test(code));
  const a = part["215a"] || "";
  check("M3. 215a: CREATE TABLE IF NOT EXISTS post_tips, indexes IF NOT EXISTS", has(a, "CREATE TABLE IF NOT EXISTS public.post_tips (") && count(a, "CREATE INDEX IF NOT EXISTS") === 3);
  check("M4. 215a: each CHECK dropped IF EXISTS before it is added, in one ALTER; amounts 1 to 1,000; never sender = receiver",
    has(a, "DROP CONSTRAINT IF EXISTS post_tips_amount_check,\n  ADD CONSTRAINT post_tips_amount_check CHECK (amount_bfc BETWEEN 1 AND 1000);") &&
    has(a, "DROP CONSTRAINT IF EXISTS post_tips_not_self_check,\n  ADD CONSTRAINT post_tips_not_self_check CHECK (sender_id IS NULL OR receiver_id IS NULL OR sender_id <> receiver_id);"));
  check("M5. 215a: RLS on, no policy, no grant, everything revoked from public, anon and authenticated",
    has(a, "ALTER TABLE public.post_tips ENABLE ROW LEVEL SECURITY;") && has(a, "REVOKE ALL ON TABLE public.post_tips FROM PUBLIC, anon, authenticated;") && !/CREATE POLICY|\bGRANT\b/i.test(a.replace(/--.*$/gm, "")));
  const b = part["215b"] || "";
  check("M6. 215b: CREATE OR REPLACE, SECURITY DEFINER, search_path public", has(b, "CREATE OR REPLACE FUNCTION public.bfc_tip_post(") && /\n SECURITY DEFINER\n SET search_path TO 'public'\n/.test(b));
  check("M7. 215b: EXECUTE revoked from public, anon and authenticated and granted to service_role only",
    has(b, "REVOKE EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) FROM PUBLIC, anon, authenticated;") &&
    has(b, "GRANT EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) TO service_role;") && count(b, "GRANT EXECUTE") === 1);
  const body = (b.match(/AS \$function\$([\s\S]*?)\$function\$/) || ["", ""])[1];
  check("M8. 215b: the money moves only through bfc_transfer, the whole amount, described 'Transfer' (the one 24-hour total)",
    count(body, "bfc_transfer(") === 1 && has(body, "v_balance := bfc_transfer(p_from, v_author, p_amount, 'Transfer');") && !/update\s+user_wallets|insert\s+into\s+wallet_transactions/i.test(body));
  check("M9. 215b: ...and the post_tips row in the same function, after the move (one transaction)", body.indexOf("insert into post_tips (post_id, sender_id, receiver_id, amount_bfc)\nvalues (p_post, p_from, v_author, p_amount);") > body.indexOf("bfc_transfer("));
  check("M10. 215b: refuses bad limits (most per tip above 1,000), under 1, over the most, a test sender, an unpublished post, one's own post, the new-account hold, the daily cap",
    has(body, "or p_max_per_tip > 1000\n") &&has(body, "if p_amount is null or p_amount < 1 then") && has(body, "if p_amount > p_max_per_tip then") && has(body, "if bf_is_test_account(p_from) then") &&
    has(body, "if v_author is null or v_status <> 'published' then") && has(body, "if v_author = p_from then\nraise exception 'self_tip:") && has(body, "raise exception 'new_account_hold:") && has(body, "if v_sent + p_amount > p_daily_cap then"));
  check("M11. 215b: the daily total is read under the sender's wallet lock, over Transfer and Donation debits", body.indexOf("perform 1 from user_wallets where user_id = p_from for update;") !== -1 &&
    body.indexOf("perform 1 from user_wallets where user_id = p_from for update;") < body.indexOf("select coalesce(sum(amount), 0) into v_sent") && has(body, "and (description = 'Transfer' or description like 'Donation: %')"));
  const m209 = fs.readFileSync(path.join(H.REPO, "supabase/migrations/209_money_safety.sql"), "utf8");
  const xfer = (m209.match(/CREATE OR REPLACE FUNCTION public\.bfc_transfer\([\s\S]*?\$function\$;/) || [""])[0];
  check("M12. bfc_transfer (209d) asks bf_bfc_parties_check and refuses more than the balance, so the tip does too", has(xfer, "bf_bfc_parties_check(") && /insufficient balance/i.test(xfer), xfer.slice(0, 120));
  const c = part["215c"] || "";
  const sel = c.slice(c.indexOf("\n") + 1).replace(/--.*$/gm, "").trim();   // after the part's title line
  check("M13. 215c: read-only, one result: SELECTs joined by UNION ALL and nothing else", /^SELECT/.test(sel) && count(sel, "UNION ALL") === 13 && !/\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP|GRANT|REVOKE)\b/.test(sel.replace(/'[^']*'/g, "''")) && count(sel, " AS item") === 1);
  const migs = fs.readdirSync(path.join(H.REPO, "supabase/migrations")).filter(f => /^\d+_.*\.sql$/.test(f)).map(f => parseInt(f, 10));
  // NAMED (Dec 11 2026, SCM-2, migration 218): 218_scm_listing_counts.sql (Market listings' like_count and save_count, kept by triggers) is allowed too and is the highest. BEFORE 217 was the highest.
  // NAMED (Dec 11 2026, AU, migration 219): 219_au_audience.sql (member_leads for BizForce members, audience_drafts, user_preferences au_hint_seen_at and accept_messages, messages indexes, au_audience) is allowed too and is the highest. BEFORE 218 was the highest.
  // NAMED (Dec 14 2026, MGC, migrations 223 and 224): 223_mgc_live_guests.sql (live_guests, guest_layout, live_guest_seat) and 224_mgc_live_guest_failures.sql (live_guest_failures) are allowed too; 224 is the highest. BEFORE 222 was the highest.
  // NAMED (Dec 16 2026, LDV, migration 225): 225_ldv_live_layouts.sql (live_streams.guest_layout's rule widened to the 8 guest layouts) is allowed too; 225 is the highest. BEFORE 224 was the highest.
  check("M14. 217 is the highest migration (MG-A)", Math.max.apply(null, migs) === 245 /* MUSIC 2026-12-31: migration 245. BEFORE: 244 */ /* GIFT 2026-12-28: migration 244. BEFORE: 243 */ /* LANG 2026-12-26: migration 243. BEFORE: 242 */ /* SL 2026-12-26: migration 242. BEFORE: 241 */ /* POL 2026-12-25: migration 241. BEFORE: 240 */ /* SNHF 2026-12-25: migration 240. BEFORE: 239 */ /* SD 2026-12-24: migration 239 (233 stays reserved for SNH). BEFORE: 238 */ /* FW 2026-12-23: migration 238 (233 stays reserved for SNH). BEFORE: 237 */ /* SC 2026-12-23: migration 237 (233 stays reserved for SNH). BEFORE: 236 */ /* CMD 2026-12-22: migration 236 (233 stays reserved for SNH). BEFORE: 235 */ /* SB 2026-12-21: migration 235 (233 stays reserved for SNH). BEFORE: 234 */ /* SA 2026-12-21: migration 234 (233 is reserved for SNH). BEFORE: 232 */ /* PIFX 2026-12-21: migration 232. BEFORE: 231 */ /* PIDB 2026-12-20: migration 231. BEFORE: 230 */ /* PID 2026-12-20: migration 230. BEFORE: 229 */ /* TM 2026-12-20: migration 229. BEFORE: 228 */ /* TF 2026-12-20: migration 228. BEFORE: 227 */ /* NAMED (Dec 19 2026, LX, migration 227): BEFORE 225 */ /* NAMED (Dec 16 2026, LDV): BEFORE 224 */ /* NAMED (Dec 14 2026, MGC): BEFORE 222 */ /* NAMED (Dec 13 2026, RV, migration 222): BEFORE 221 */ /* NAMED (Dec 12 2026, MS, migration 221): BEFORE 220 */ /* NAMED (Dec 12 2026, LG, migration 220): BEFORE 219 */ /* NAMED (Dec 11 2026, AU): BEFORE 218 */ /* NAMED (Dec 11 2026, SCM-2): BEFORE 217 */ /* NAMED (Dec 6 2026, MG-A): BEFORE 216; NAMED (Dec 4 2026, FL1): BEFORE 215 */, Math.max.apply(null, migs));

  T.finish();
})().catch(e => { console.log("    FAIL  the check ran to its end  [" + (e && e.stack || e).toString().slice(0, 400) + "]"); process.exit(1); });
