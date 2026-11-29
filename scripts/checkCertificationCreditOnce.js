/* ══════════════════════════════════════════════════════════════════════════
   checkCertificationCreditOnce.js — a certification pays once, not per pass.

   THE DEFECT. POST /api/certifications/award upserted the record and then
   credited 100 BFC whenever the submission passed. Re-passing a quiz already
   earned paid again, every time, into a currency that transfer, donation and
   marketplace purchase can spend.

   WHAT THIS PROVES
     1. A first-time pass credits exactly 100 and writes one wallet transaction.
     2. A repeat pass of the same certification credits nothing and writes no
        transaction.
     3. A different certification for the same user credits again.
     4. The repeat pass still answers success, the record stays earned, and the
        response says already_earned: true, credited: false.
     5. A fail after earning does not un-earn it, so pass, fail, pass does not
        pay twice.
     6. A pass after an earlier fail is still a first pass and credits once.
     7. Two passing submissions arriving together are paid once, not twice.
     8. THE FIRST-TIME PATH IS UNCHANGED. The pre-fix route (8b5afc7) and this
        one are both run on a fresh certification and must move the wallet the
        same way: HTTP 201, success true, +100, one "reward" transaction with the
        same description.
     9. TWO CREDITS AT THE SAME MOMENT BOTH LAND. creditWallet used to read the
        balance and write back what it read plus 100, so two credits that read
        before either wrote left the wallet +100 with two transaction rows. It
        now calls bfc_credit, one atomic upsert. Two creditWallet calls for two
        different certifications must move the balance by 200 and write two
        rows. The wallet READ is held behind a barrier until both calls have
        made it — without that the race is left to network timing and the old
        code would lose a credit only sometimes. The atomic version makes no
        read, so the barrier never engages.
    10. A SINGLE CREDIT IS UNCHANGED. creditWallet as it was at eaadbfe and as
        it is now each credit once: the same +100, one row, same user, type,
        amount and description, with a created_at.
    11. WITHOUT A SUBSCRIPTION, THE CERTIFICATE BUT NOT THE BFC. Since
        "Publishing needs a subscription; preparing does not", the credit is
        paid only to an entitled account. With getUserPlan answering
        unentitled, and with it throwing, a first pass is recorded and earned,
        moves no BFC, writes no transaction, and says credited: false,
        credit_withheld: "subscription_required", with a message and
        billing_url. Sections 1 – 10 run with getUserPlan answering entitled,
        because the subject account is not, and the rule they test is who is
        paid ONCE, not who may be paid.

   THE ROUTE RUNS AS ITSELF, OUT OF THE SOURCE. The handler, creditWallet,
   safeText and nowIso are lifted out of server.js and run in a vm against the
   real database, the way scripts/_shared.js runs the tool routes. server.js is
   not required, so no listener, cron or radar starts. The mutations are
   applied to that lifted source, never to the file.

   SINCE THE SERVER GRADES (lib/certificationCatalog.js, checkBfcIntegrity),
   each submission sends answers, and the handler is given a fixture
   catalogue of "check-cert-…" ids — see fixtureCertification below. The pays-
   once rules tested here are unchanged; only how a pass is arrived at is.

   MUTATE=credit-every-pass puts back `if (passed)` as the credit guard, which
   is the defect with the new write logic left around it.
   MUTATE=old-handler runs the whole pre-fix route from 8b5afc7.
   Both must turn 2, 4c, 5b and 7 red. old-handler also turns 5a red, because
   its upsert lets a fail reset an earned record to passed = false.
   MUTATE=read-then-write swaps in creditWallet from eaadbfe, the read-then-
   write version, everywhere this script uses it. 9 must go red.
   MUTATE=credit-unentitled pays the credit whatever the plan says. 11 must go
   red.

   NAMED (Nov 28 2026, CB1, the owner's decision: test accounts never receive
   BizCash). BEFORE every section ran on the live database under the subject
   check account (53e6b330, a test account), paying it 100 BFC at a time and
   putting its wallet back afterwards. AFTER the sections run against an
   in-memory database (fakeDb below: the four tables, their unique rules and
   bfc_credit's one-statement credit) whose member is an ordinary fixture
   account, so the pays-once rules are proved without paying anyone real. The
   route now refuses a test-account receiver before it credits (server.js
   bfcReceiverIsTest), and section 12 proves it: the check account by id, a
   .invalid email and a lookup that fails all keep the certificate, are
   credited nothing, write no ledger row and never reach bfc_credit.
   MUTATE=credit-test-account removes the refusal; 12 must go red.
   Nothing is written to any database.
   ══════════════════════════════════════════════════════════════════════════ */

/* NAMED (Nov 28 2026, CB1): BEFORE the live client and a residue guard under the subject check account. AFTER fakeDb. */
const SUBJECT_USER_ID = "c0ffee00-0000-4000-8000-000000000001";        // an ordinary member: not a test account
const TEST_BY_ID = "53e6b330-d31c-4958-a10b-516397e7b9c9";             // lib/testAccounts.js ids
const TEST_BY_EMAIL = "c0ffee00-0000-4000-8000-0000000000ee";          // a .invalid email
const LOOKUP_FAILS = "c0ffee00-0000-4000-8000-0000000000ff";           // its users read errors

const fs = require("fs");
const vm = require("vm");
const path = require("path");
const { execSync } = require("child_process");
const { braceMatch } = require("./_shared");
const REPO = path.join(__dirname, "..");

/* THE IN-MEMORY DATABASE. What the route, creditWallet (now and at eaadbfe) and this script ask of supabase-js, and no
   more: select/eq/maybeSingle/single and awaiting a list; insert, update and upsert, each optionally followed by
   select().single()/maybeSingle(); the unique rules user_certifications (user_id, cert_id) and user_wallets (user_id),
   which answer 23505 as Postgres does; and rpc("bfc_credit") as one step (no await inside it, so two calls cannot
   interleave), the way the SQL's INSERT ... ON CONFLICT DO UPDATE is one statement. Every other call is a refusal the
   run would show. Each answer comes a tick later (setImmediate), so concurrent calls really do interleave. */
function fakeDb() {
  let seq = 0;
  const T = {
    users: [
      { id: SUBJECT_USER_ID, email: "member@example.com" },
      { id: TEST_BY_ID, email: "check-subject@example.com" },
      { id: TEST_BY_EMAIL, email: "clean-run-9@bizforceai.invalid" },
      { id: LOOKUP_FAILS, email: "member2@example.com" }
    ],
    user_certifications: [], user_wallets: [], wallet_transactions: []
  };
  const UNIQUE = { user_certifications: ["user_id", "cert_id"], user_wallets: ["user_id"] };
  const rpcCalls = [];
  const later = v => new Promise(r => setImmediate(() => r(v)));
  const copy = o => JSON.parse(JSON.stringify(o));
  function clash(table, row, except) {
    const keys = UNIQUE[table]; if (!keys) return false;
    return T[table].some(r => r !== except && keys.every(k => r[k] === row[k]));
  }
  function from(table) {
    if (!T[table]) throw new Error("fakeDb: no table " + table);
    const q = { filters: [], op: "select", row: null, patch: null, returning: false };
    const api = {
      select() { if (q.op !== "select") q.returning = true; return api; },
      eq(c, v) { q.filters.push(r => r[c] === v); return api; },
      insert(row) { q.op = "insert"; q.row = row; return api; },
      update(patch) { q.op = "update"; q.patch = patch; return api; },
      upsert(row) { q.op = "upsert"; q.row = row; return api; },
      maybeSingle() { return run("maybe"); },
      single() { return run("single"); },
      then(res, rej) { return run("list").then(res, rej); }
    };
    function match() { return T[table].filter(r => q.filters.every(f => f(r))); }
    function shape(rows, mode) {
      if (mode === "list") return { data: copy(rows), error: null };
      if (rows.length > 1) return { data: null, error: { code: "PGRST116", message: "more than one row" } };
      if (!rows.length) return mode === "single" ? { data: null, error: { code: "PGRST116", message: "no rows" } } : { data: null, error: null };
      return { data: copy(rows[0]), error: null };
    }
    function run(mode) {
      if (table === "users" && q.filters.some(f => f({ id: LOOKUP_FAILS }))) return later({ data: null, error: { message: "fakeDb: users read failed" } });
      if (q.op === "select") return later(shape(match(), mode));
      if (q.op === "insert") {
        const row = Object.assign({ id: "row-" + (++seq) }, q.row);
        if (clash(table, row)) return later({ data: null, error: { code: "23505", message: "duplicate key value violates unique constraint" } });
        if (table === "wallet_transactions" && !row.created_at) row.created_at = new Date().toISOString();
        T[table].push(row);
        return later(q.returning ? shape([row], mode) : { data: null, error: null });
      }
      if (q.op === "update") {
        const rows = match(); rows.forEach(r => Object.assign(r, q.patch));
        return later(q.returning ? shape(rows, mode) : { data: null, error: null });
      }
      if (q.op === "upsert") {
        const keys = ["user_id", "cert_id"];
        let r = T[table].find(x => keys.every(k => x[k] === q.row[k]));
        if (r) Object.assign(r, q.row); else { r = Object.assign({ id: "row-" + (++seq) }, q.row); T[table].push(r); }
        return later(q.returning ? shape([r], mode) : { data: null, error: null });
      }
      throw new Error("fakeDb: " + q.op);
    }
    return api;
  }
  function rpc(name, a) {
    rpcCalls.push({ name: name, user: a && a.p_user_id });
    if (name !== "bfc_credit") return later({ data: null, error: { message: "fakeDb: no function " + name } });
    if (!(a.p_amount > 0)) return later({ data: null, error: { message: "amount must be positive" } });
    let w = T.user_wallets.find(x => x.user_id === a.p_user_id);
    if (!w) { w = { id: "row-" + (++seq), user_id: a.p_user_id, balance: 0, currency: "BFC" }; T.user_wallets.push(w); }
    w.balance += a.p_amount;
    T.wallet_transactions.push({ id: "row-" + (++seq), user_id: a.p_user_id, type: a.p_type, amount: a.p_amount, description: a.p_description || "", created_at: new Date().toISOString() });
    return later({ data: w.balance, error: null });
  }
  return { from: from, rpc: rpc, rpcCalls: rpcCalls, tables: T };
}
const supabase = fakeDb();

const MUTATIONS = ["credit-every-pass", "old-handler", "read-then-write", "credit-unentitled", "credit-test-account"];   // NAMED (Nov 28 2026, CB1): + credit-test-account
const MUTATE = process.env.MUTATE || "";
const MUT = require("./_shared");
// One rule for every mutation runner (scripts/_shared.js): an unmatched search text is an ERROR, never a catch.
if (MUTATE === "all") MUT.runAllMutations(__filename, MUTATIONS);
if (MUTATE && MUTATIONS.indexOf(MUTATE) === -1) {
  console.error("Unknown MUTATE=" + MUTATE + ". Known: " + MUTATIONS.join(", "));
  process.exit(2);
}

let failures = 0;
function check(label, ok, detail) {
  if (ok) console.log("    pass  " + label);
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + detail + "]" : "")); }
}

/* ── the route, lifted out of the source ─────────────────────────────────── */
const BEFORE_FIX = "8b5afc7";
const SRC_NOW = fs.readFileSync(path.join(REPO, "server.js"), "utf8");
const SRC_OLD = execSync("git show " + BEFORE_FIX + ":server.js", { cwd: REPO, maxBuffer: 64 * 1024 * 1024 }).toString("utf8");

function routeSource(src) {
  const sig = 'app.post("/api/certifications/award"';
  const start = src.indexOf(sig);
  if (start < 0) throw new Error("the certification route was not found");
  const end = braceMatch(src, src.indexOf("{", start + sig.length));
  if (src.slice(end, end + 2) !== ");") throw new Error("the route did not end where expected");
  return src.slice(start, end + 2);
}

function functionSource(src, name) {
  const m = new RegExp("^(?:async )?function " + name + "\\(", "m").exec(src);
  if (!m) throw new Error("function " + name + " was not found");
  const body = src.indexOf(") {", m.index) + 2;
  return src.slice(m.index, braceMatch(src, body));
}

/* creditWallet before it became atomic. Used by 10 as the "before", and by
   MUTATE=read-then-write in place of the current one everywhere. */
const BEFORE_ATOMIC = "eaadbfe";
const SRC_RTW = execSync("git show " + BEFORE_ATOMIC + ":server.js", { cwd: REPO, maxBuffer: 64 * 1024 * 1024 }).toString("utf8");
const CREDIT_SRC = MUTATE === "read-then-write" ? SRC_RTW : SRC_NOW;

/* The same helpers for both handlers, taken from the current file (or, under
   read-then-write, with the pre-atomic creditWallet). */
// NAMED (Nov 28 2026, CB1): + bfcReceiverIsTest, which the route asks before it credits
const HELPERS = [functionSource(SRC_NOW, "nowIso"), functionSource(SRC_NOW, "safeText"), functionSource(CREDIT_SRC, "creditWallet"), functionSource(SRC_NOW, "bfcReceiverIsTest")].join("\n\n");

/* creditWallet on its own, against a given client. */
function buildCreditWallet(src, client) {
  const ctx = { supabase: client, console: { log: function () {}, warn: function () {}, error: function () {} } };
  vm.createContext(ctx);
  vm.runInContext(functionSource(SRC_NOW, "nowIso") + "\n\n" + functionSource(src, "creditWallet"), ctx);
  if (typeof ctx.creditWallet !== "function") throw new Error("creditWallet was not captured");
  return ctx.creditWallet;
}

/* THE BARRIER. A client whose user_wallets read does not return until `n`
   such reads have been made (or 3s have passed, so a code path that reads
   only once cannot hang the run). Everything else passes straight through to
   the real client. This is what makes "both read before either writes"
   certain rather than likely. */
function barrierClient(n) {
  let arrived = 0, release;
  const gate = new Promise(function (r) { release = r; });
  const stats = { reads: 0 };
  return {
    stats: stats,
    rpc: function () { return supabase.rpc.apply(supabase, arguments); },
    from: function (table) {
      const q = supabase.from(table);
      if (table !== "user_wallets") return q;
      const select = q.select.bind(q);
      q.select = function () {
        const b = select.apply(null, arguments);
        const maybeSingle = b.maybeSingle.bind(b);
        b.maybeSingle = function () {
          return maybeSingle().then(async function (res) {
            stats.reads++;
            arrived++;
            if (arrived >= n) release(); else setTimeout(release, 3000);
            await gate;
            return res;
          });
        };
        return b;
      };
      return q;
    }
  };
}

/* WHO IS ENTITLED TO THE CREDIT. Since "Publishing needs a subscription;
   preparing does not", the certificate is free and the 100 BFC is paid only to
   an entitled account. The subject account is unentitled, so sections 1 – 10,
   which test the pays-ONCE rule, run the handler with getUserPlan answering
   entitled; section 11 runs it answering unentitled, and throwing. The rule
   under test in 1 – 10 is unchanged; only who may be paid is. */
const PLAN_ANSWERS = {
  entitled:   async function () { return { active: true, plan: "all_access", inactive_reason: null }; },
  unentitled: async function () { return { active: false, plan: null, inactive_reason: "no_subscription" }; },
  throws:     async function () { throw new Error("check: plan lookup down"); }
};

/* THE CATALOGUE THE HANDLER SEES. Since the server grades (lib/
   certificationCatalog.js), the route accepts only a cert_id in the catalogue
   and decides passed and score from the answers. This check needs fresh
   certifications on every run — the subject account must never already hold
   the one being tested — so the handler is given a fixture catalogue: any
   "check-cert-…" id is a ten-question certification whose correct option is
   always 2, category "CHECK". Grading is the real gradeCertification, and the
   real catalogue is never consulted, so no real certification is earned by
   the subject account. */
const CATALOG = require("../lib/certificationCatalog");
const FIXTURE_QUESTIONS = 10, FIXTURE_ANSWER = 2;
function fixtureCertification(certId) {
  if (typeof certId !== "string" || certId.indexOf("check-cert-") !== 0) return null;
  const questions = [];
  for (let i = 0; i < FIXTURE_QUESTIONS; i++) questions.push({ q: "Fixture question " + (i + 1), opts: ["A", "B", "C", "D"], ans: FIXTURE_ANSWER });
  return { id: certId, category: "CHECK", name: "Fixture " + certId, desc: "", difficulty: "Beginner", questions: questions };
}

/* Answers that score `score` — as near as ten questions allow — and the
   passed that score gives. Each submission sends these answers to the current
   route, and the same honest passed and score to the pre-fix route, which
   still reads them; a requested pass that the answers would not earn is an
   error in this script, not a result. */
function answersFor(score, passed) {
  const correct = Math.round(score / 100 * FIXTURE_QUESTIONS);
  const answers = [];
  for (let i = 0; i < FIXTURE_QUESTIONS; i++) answers.push(i < correct ? FIXTURE_ANSWER : 0);
  const graded = CATALOG.gradeCertification(fixtureCertification("check-cert-x"), answers);
  if (graded.passed !== passed) throw new Error("answersFor: score " + score + " grades as passed=" + graded.passed + ", not " + passed);
  return { answers: answers, score: graded.score };
}

function buildHandler(which, plan) {
  let route = which === "old" ? routeSource(SRC_OLD) : routeSource(SRC_NOW);

  if (which === "new" && MUTATE === "credit-unentitled") {
    const gate = "if (creditPlan && creditPlan.active === true) {";
    route = MUT.replaceOnce(route, gate, "if (true) {", MUTATE);
  }
  if (which === "new" && MUTATE === "credit-every-pass") {
    const guard = "if (becameEarned) {";
    route = MUT.replaceOnce(route, guard, "if (passed) {", MUTATE);
  }
  if (which === "new" && MUTATE === "old-handler") route = routeSource(SRC_OLD);
  if (which === "new" && MUTATE === "credit-test-account") route = MUT.replaceOnce(route, "      if (creditTest) {\n", "      if (false) {\n", MUTATE);

  let handler = null;
  const ctx = {
    supabase: supabase,
    console: { log: function () {}, warn: function () {}, error: function () {} },
    requireAuth: 0,
    getUserPlan: PLAN_ANSWERS[plan || "entitled"],
    isTestAccount: require("../lib/testAccounts").isTestAccount,   // NAMED (Nov 28 2026, CB1): bfcReceiverIsTest asks it
    BILLING_URL: "/billing.html",
    CERTIFICATION_PASS_MARK: CATALOG.CERTIFICATION_PASS_MARK,
    findCertification: fixtureCertification,
    gradeCertification: CATALOG.gradeCertification,
    app: { post: function () { handler = arguments[arguments.length - 1]; } }
  };
  vm.createContext(ctx);
  vm.runInContext(HELPERS + "\n\n" + route, ctx);
  if (!handler) throw new Error("the handler was not captured");
  return handler;
}

async function submit(handler, certId, passed, score, userId) {
  const who = userId || SUBJECT_USER_ID;
  const res = {
    statusCode: 200, body: undefined,
    status: function (c) { this.statusCode = c; return this; },
    json: function (b) { this.body = JSON.parse(JSON.stringify(b)); return this; }
  };
  let nextErr = null;
  const sent = answersFor(score, passed);
  await handler(
    { user: { id: who }, body: { cert_id: certId, answers: sent.answers, category: "CHECK", score: sent.score, passed: passed } },
    res,
    function (e) { nextErr = e || new Error("next() called"); }
  );
  const row = await certRow(certId, who);
  return { status: res.statusCode, body: res.body, nextErr: nextErr, row: row };
}

/* ── reads (NAMED (Nov 28 2026, CB1): BEFORE each recorded what it found for the residue guard; AFTER the in-memory database) ── */
async function certRow(certId, userId) {
  const r = await supabase.from("user_certifications").select("id, user_id, passed, score")
    .eq("user_id", userId || SUBJECT_USER_ID).eq("cert_id", certId).maybeSingle();
  if (r.error) throw new Error("could not read the certification: " + r.error.message);
  return r.data;
}

async function certTxns(certId, userId) {
  const r = await supabase.from("wallet_transactions").select("id, user_id, type, amount, description")
    .eq("user_id", userId || SUBJECT_USER_ID).eq("description", "Certification earned: " + certId);
  if (r.error) throw new Error("could not read the transactions: " + r.error.message);
  return r.data || [];
}

async function balance(userId) {
  const r = await supabase.from("user_wallets").select("id, balance").eq("user_id", userId || SUBJECT_USER_ID).maybeSingle();
  if (r.error) throw new Error("could not read the wallet: " + r.error.message);
  return r.data ? r.data.balance : 0;
}

const stamp = Date.now();
const cert = function (tag) { return "check-cert-" + tag + "-" + stamp; };

(async function main() {
  console.log("\n══ subject: an ordinary fixture member in the in-memory database (NAMED (Nov 28 2026, CB1): BEFORE the live check account) ══");
  console.log("══ handler under test: " + (MUTATE ? "MUTATED (" + MUTATE + ")" : "server.js as it stands") + " ══");

  const H = buildHandler("new");

  try {
    /* ── 1. first-time pass ──────────────────────────────────────────────── */
    console.log("\n══ 1. a first-time pass ══");
    const A = cert("a");
    let b0 = await balance();
    const first = await submit(H, A, true, 90);
    let b1 = await balance();
    let txA = await certTxns(A);
    console.log("    HTTP " + first.status + " " + JSON.stringify(Object.assign({}, first.body, { certification: "…" })));
    check("1. credits exactly 100", b1 - b0 === 100, "delta " + (b1 - b0));
    check("1. and writes one wallet transaction", txA.length === 1, txA.length + " transaction(s)");
    check("1. a reward of 100", txA.length === 1 && txA[0].type === "reward" && txA[0].amount === 100, JSON.stringify(txA[0]));

    /* ── 2 and 4. repeat pass ────────────────────────────────────────────── */
    console.log("\n══ 2. the same certification passed again ══");
    const repeat = await submit(H, A, true, 95);
    const b2 = await balance();
    txA = await certTxns(A);
    console.log("    HTTP " + repeat.status + " " + JSON.stringify(Object.assign({}, repeat.body, { certification: "…" })));
    check("2. credits nothing", b2 - b1 === 0, "delta " + (b2 - b1));
    check("2. and writes no transaction", txA.length === 1, txA.length + " transaction(s) for this certification");

    console.log("\n══ 4. the repeat is still a success ══");
    check("4a. it answers success, not an error", !repeat.nextErr && repeat.status < 300 && repeat.body && repeat.body.success === true,
      repeat.nextErr ? String(repeat.nextErr.message || repeat.nextErr) : repeat.status + " " + JSON.stringify(repeat.body && repeat.body.success));
    check("4b. the record stays earned", repeat.row && repeat.row.passed === true, JSON.stringify(repeat.row));
    check("4c. the response says already_earned: true, credited: false",
      repeat.body && repeat.body.already_earned === true && repeat.body.credited === false,
      JSON.stringify({ already_earned: repeat.body && repeat.body.already_earned, credited: repeat.body && repeat.body.credited }));

    /* ── 3. a different certification ────────────────────────────────────── */
    console.log("\n══ 3. a different certification for the same user ══");
    const B = cert("b");
    const b3 = await balance();
    await submit(H, B, true, 85);
    const b4 = await balance();
    const txB = await certTxns(B);
    check("3. credits 100 again", b4 - b3 === 100, "delta " + (b4 - b3));
    check("3. with its own transaction", txB.length === 1, txB.length + " transaction(s)");

    /* ── 5. pass, fail, pass ─────────────────────────────────────────────── */
    console.log("\n══ 5. a fail after earning, then a pass ══");
    const failAfter = await submit(H, A, false, 10);
    check("5a. the fail does not un-earn the certification", failAfter.row && failAfter.row.passed === true, JSON.stringify(failAfter.row));
    const b5 = await balance();
    await submit(H, A, true, 90);
    const b6 = await balance();
    txA = await certTxns(A);
    check("5b. and the pass after it pays nothing", b6 - b5 === 0 && txA.length === 1,
      "delta " + (b6 - b5) + ", " + txA.length + " transaction(s)");

    /* ── 6. fail first, then pass ────────────────────────────────────────── */
    console.log("\n══ 6. a first attempt that fails, then a pass ══");
    const C = cert("c");
    const b7 = await balance();
    const failFirst = await submit(H, C, false, 40);
    const b8 = await balance();
    check("6a. the failed attempt is recorded, not earned, and pays nothing",
      failFirst.row && failFirst.row.passed === false && b8 - b7 === 0, JSON.stringify(failFirst.row) + " delta " + (b8 - b7));
    const passLater = await submit(H, C, true, 90);
    const b9 = await balance();
    const txC = await certTxns(C);
    check("6b. the later pass is a first pass: earned, +100, one transaction",
      passLater.row && passLater.row.passed === true && b9 - b8 === 100 && txC.length === 1,
      JSON.stringify(passLater.row) + " delta " + (b9 - b8) + ", " + txC.length + " transaction(s)");

    /* ── 7. two passes at once ───────────────────────────────────────────── */
    console.log("\n══ 7. two passing submissions arriving together ══");
    const D = cert("d");
    const b10 = await balance();
    const both = await Promise.all([submit(H, D, true, 90), submit(H, D, true, 91)]);
    const b11 = await balance();
    const txD = await certTxns(D);
    console.log("    statuses: " + both.map(function (r) { return r.status; }).join(", "));
    check("7. paid once, not twice", b11 - b10 === 100 && txD.length === 1,
      "delta " + (b11 - b10) + ", " + txD.length + " transaction(s)");
    check("7. and both answered success", both.every(function (r) { return !r.nextErr && r.body && r.body.success === true; }),
      JSON.stringify(both.map(function (r) { return r.nextErr ? String(r.nextErr.message) : r.status; })));

    /* ── 8. the first-time path, before and after ────────────────────────── */
    console.log("\n══ 8. the first-time path against the pre-fix route (" + BEFORE_FIX + ") ══");
    const OLD = buildHandler("old");
    const E = cert("e-old"), F = cert("f-new");

    const e0 = await balance();
    const oldRun = await submit(OLD, E, true, 88);
    const e1 = await balance();
    const txE = await certTxns(E);

    const f0 = await balance();
    const newRun = await submit(H, F, true, 88);
    const f1 = await balance();
    const txF = await certTxns(F);

    const shape = function (run, delta, tx) {
      return {
        status: run.status, success: run.body && run.body.success,
        has_certification: !!(run.body && run.body.certification && run.body.certification.passed === true),
        delta: delta, transactions: tx.length,
        tx: tx[0] ? { type: tx[0].type, amount: tx[0].amount, description: tx[0].description.replace(/-(e-old|f-new)-\d+$/, "-X") } : null
      };
    };
    const oldShape = shape(oldRun, e1 - e0, txE);
    const newShape = shape(newRun, f1 - f0, txF);
    console.log("    pre-fix:  " + JSON.stringify(oldShape));
    console.log("    now:      " + JSON.stringify(newShape));
    console.log("    fields the response now adds: " + JSON.stringify({ already_earned: newRun.body && newRun.body.already_earned, credited: newRun.body && newRun.body.credited }));
    check("8. a first-time pass moves the wallet exactly as it did before the fix",
      JSON.stringify(oldShape) === JSON.stringify(newShape), "they differ");
    check("8. and the pre-fix route really was the one that paid, so this compared something", oldShape.delta === 100, "delta " + oldShape.delta);

    /* ── 9. two credits at the same moment ───────────────────────────────── */
    console.log("\n══ 9. two credits landing at the same moment (creditWallet " + (MUTATE === "read-then-write" ? "from " + BEFORE_ATOMIC + ", read-then-write" : "as it stands") + ") ══");
    const G1 = cert("g1"), G2 = cert("g2");
    const racer = barrierClient(2);
    const racingCredit = buildCreditWallet(CREDIT_SRC, racer);
    const g0 = await balance();
    const raced = await Promise.allSettled([
      racingCredit(SUBJECT_USER_ID, 100, "Certification earned: " + G1),
      racingCredit(SUBJECT_USER_ID, 100, "Certification earned: " + G2)
    ]);
    const g1 = await balance();
    const txG = (await certTxns(G1)).concat(await certTxns(G2));
    console.log("    both calls: " + raced.map(function (r) { return r.status; }).join(", ") +
      " | wallet reads held at the barrier: " + racer.stats.reads + " | delta " + (g1 - g0) + " | transaction rows " + txG.length);
    check("9. both calls completed without error", raced.every(function (r) { return r.status === "fulfilled"; }),
      JSON.stringify(raced.map(function (r) { return r.status === "rejected" ? String(r.reason && r.reason.message) : "ok"; })));
    check("9. the balance moved by the sum of both credits (+200)", g1 - g0 === 200, "delta " + (g1 - g0));
    check("9. and two transaction rows exist", txG.length === 2, txG.length + " row(s)");

    /* ── 10. a single credit, before and after ───────────────────────────── */
    console.log("\n══ 10. a single credit, creditWallet at " + BEFORE_ATOMIC + " vs now ══");
    const H1 = cert("h-old"), H2 = cert("h-new");
    const oneCredit = async function (fn, certId) {
      const before = await balance();
      await fn(SUBJECT_USER_ID, 100, "Certification earned: " + certId);
      const after = await balance();
      const r = await supabase.from("wallet_transactions").select("id, user_id, type, amount, description, created_at")
        .eq("user_id", SUBJECT_USER_ID).eq("description", "Certification earned: " + certId);
      if (r.error) throw new Error("could not read the transactions: " + r.error.message);
      const t = (r.data || [])[0];
      return {
        delta: after - before, rows: (r.data || []).length,
        row: t ? { user_is_subject: t.user_id === SUBJECT_USER_ID, type: t.type, amount: t.amount,
                   description: t.description.replace(/-(h-old|h-new)-\d+$/, "-X"), has_created_at: !!t.created_at } : null
      };
    };
    const beforeShape = await oneCredit(buildCreditWallet(SRC_RTW, supabase), H1);
    const nowShape    = await oneCredit(buildCreditWallet(CREDIT_SRC, supabase), H2);
    console.log("    " + BEFORE_ATOMIC + ": " + JSON.stringify(beforeShape));
    console.log("    now:     " + JSON.stringify(nowShape));
    check("10. a single credit moves the balance and writes the row exactly as before",
      JSON.stringify(beforeShape) === JSON.stringify(nowShape), "they differ");
    check("10. and that is +100 with one reward row", nowShape.delta === 100 && nowShape.rows === 1 && nowShape.row && nowShape.row.type === "reward" && nowShape.row.amount === 100,
      JSON.stringify(nowShape));

    /* ── 11. an unentitled account earns the certificate, not the BFC ───── */
    console.log("\n══ 11. without a subscription: the certificate is kept, the credit is withheld ══");
    for (const which of ["unentitled", "throws"]) {
      const U = cert("unentitled-" + which);
      const u0 = await balance();
      const r = await submit(buildHandler("new", which), U, true, 90);
      const u1 = await balance();
      const tx = await certTxns(U);
      console.log("    plan " + which + ": HTTP " + r.status + " " + JSON.stringify(Object.assign({}, r.body, { certification: "…" })));
      check("11. (" + which + ") the certification is recorded and earned", r.status === 201 && r.row && r.row.passed === true, JSON.stringify(r.row));
      check("11. (" + which + ") no BFC moves and no transaction is written", u1 - u0 === 0 && tx.length === 0, "delta " + (u1 - u0) + ", " + tx.length + " row(s)");
      check("11. (" + which + ") the response says credited: false, credit_withheld, and why",
        r.body && r.body.credited === false && r.body.credit_withheld === "subscription_required" &&
        /saved/.test(r.body.message || "") && r.body.billing_url === "/billing.html", JSON.stringify(r.body));
    }

    /* ── 12. a test account is never credited (NAMED (Nov 28 2026, CB1)) ── */
    console.log("\n══ 12. a test account earns the certificate, never the BFC ══");
    for (const [who, what] of [[TEST_BY_ID, "the check account, by id"], [TEST_BY_EMAIL, "a .invalid email"], [LOOKUP_FAILS, "an account whose lookup fails (refused, never paid on a guess)"]]) {
      const X = cert("test-" + who.slice(-2));
      const calls0 = supabase.rpcCalls.length;
      const x0 = await balance(who);
      const r = await submit(H, X, true, 90, who);
      const x1 = await balance(who);
      const tx = await certTxns(X, who);
      console.log("    " + what + ": HTTP " + r.status + " " + JSON.stringify(Object.assign({}, r.body, { certification: "…" })));
      check("12. (" + what + ") the certification is recorded and earned", r.status === 201 && r.row && r.row.passed === true, JSON.stringify(r.row));
      check("12. (" + what + ") no BFC moves, no ledger row, and bfc_credit is never called",
        x1 - x0 === 0 && tx.length === 0 && supabase.rpcCalls.length === calls0, "delta " + (x1 - x0) + ", " + tx.length + " row(s), " + (supabase.rpcCalls.length - calls0) + " rpc call(s)");
      check("12. (" + what + ") the response says credited: false, credit_withheld \"test_account\", with its own sentence and no billing link",
        r.body && r.body.credited === false && r.body.credit_withheld === "test_account" && /Test accounts never receive BizCash/.test(r.body.message || "") && r.body.billing_url === undefined, JSON.stringify(r.body));
    }
  } finally {
    console.log("\n══ the in-memory database: " + supabase.tables.wallet_transactions.length + " ledger row(s), " + supabase.tables.user_wallets.length + " wallet(s); nothing was written to a real database ══");
  }

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures); process.exit(1); }
  console.log("ALL CHECKS PASSED");
  process.exit(0);
})().catch(function (err) {
  console.error("\nThe check threw: " + ((err && err.stack) || err));
  process.exit(1);
});
