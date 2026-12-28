"use strict";
/* checkLiveGiftClaims.js - GIFT 2026-12-28: animated gifts on a Live in real USD (lib/liveGiftClaims.js, migration 244), the host's one
   confirm queue and the Gifts page. BEFORE: none. An in-memory database that keeps the migration's own CHECKs; no network, no model,
   no BizCash, no payment, no live rows. MUTATE=<name> or MUTATE=all applies mutations in memory. */
const L = require("./_snhLoad"), { memDb } = require("./_p23Db");
const GF = "lib/liveGiftClaims.js", US = "lib/usdClaims.js", LR = "lib/liveRoom.js", SRV = "server.js", SC = "lib/schemaCheck.js", MIG = "supabase/migrations/244_live_gift_claims.sql";
const id = n => "0000000" + n + "-0000-4000-8000-00000000000" + n, ME = id(1), FAN = id(2), STR = id(3), FREE = id(4), LIVE = id(7), OLDLIVE = id(8), THEIRS = id(9);
const T0 = Date.parse("2026-12-30T18:00:00.000Z"), HOUR = 3600000, DAY = 24 * HOUR;   // a Wednesday, 10:00 in Los Angeles
const MUTATIONS = {
  "switch-loose": [[GF, `.ENABLE_LIVE_GIFTS || "") === "true"`, `.ENABLE_LIVE_GIFTS || "") !== "false"`]],
  "price-from-browser": [[GF, `unit_usd_cents: g.cents, total_usd_cents: g.cents * b.qty,`, `unit_usd_cents: b.cents || g.cents, total_usd_cents: (b.cents || g.cents) * b.qty,`]],
  "price-wrong": [[GF, `name: "Orbit", cents: 800`, `name: "Orbit", cents: 900`]],
  "qty-any": [[GF, `if (QTYS.indexOf(b.qty) === -1)`, `if (!(b.qty > 0))`]],
  "gift-any": [[GF, `  if (!g) return fail(400, MESSAGES.gift, "gift");\n`, `  if (!g) g = CATALOGUE[0];\n`]],
  "wallet-any": [[GF, `  if (!(await walletsOf(deps, s.host_id)).some(function (l) { return l.provider === b.provider; }))`, `  if (false)`]],
  "wallet-stripe": [[GF, `.filter(function (l) { return Object.prototype.hasOwnProperty.call(UC.PROVIDERS, l.provider); })`, ``]],
  "self": [[GF, `  if (s.host_id === senderId) return fail(400, MESSAGES.self, "self");\n`, ``]],
  "ended-live": [[GF, `  if (s.state !== "live") return fail(410, MESSAGES.ended, "ended");\n`, ``]],
  "no-cap": [[GF, `if (mine.length >= MAX_PENDING)`, `if (false)`]],
  "cap-eleven": [[GF, `MAX_PENDING = 10`, `MAX_PENDING = 11`]],
  "cap-race": [[GF, `  return inTurn(s.id + "|" + senderId, async function () {`, `  return inTurn(Math.random(), async function () {`]],
  "claim-public": [[GF, `type: "usd_claim", hostOnly: true, data: { pending: await queue`, `type: "usd_claim", data: { pending: await queue`]],
  "left-public": [[GF, `type: "usd_claim", hostOnly: true, data: { pending: left }`, `type: "usd_claim", data: { pending: left }`]],
  "any-reads": [[GF, `  if (!s || s.host_id !== userId) return fail(404`, `  if (!s) return fail(404`]],
  "any-decides": [[GF, `  if (!s || s.host_id !== userId || !SF.isUuid(claimId))`, `  if (!s || !SF.isUuid(claimId))`], [GF, `.eq("live_id", s.id).eq("host_id", userId).eq("status", "pending")`, `.eq("live_id", s.id).eq("status", "pending")`]],
  "twice": [[GF, `.eq("host_id", userId).eq("status", "pending")\n`, `.eq("host_id", userId)\n`]],
  "refused-plays": [[GF, `    if (body.received) LR.publish(`, `    LR.publish(`]],
  "event-says-wallet": [[GF, `qty: c.qty, amount: total,\n`, `qty: c.qty, amount: total, provider: "PayPal",\n`]],
  "blocked-sees": [[LR, `|| ev.type === "usd_gift" /*`, `/*`]],
  "flag-always": [[LR, `if (require("./liveGiftClaims").enabled(deps.env)) flags`, `flags`]],
  "queue-bag-lost": [[GF, `return usd.concat(gifts)`, `return gifts`]],
  "queue-needs-table": [[GF, `catch (e) { if (!missing(e)) throw e; }\n  return usd`, `catch (e) { throw e; }\n  return usd`]],
  "queue-when-off": [[US, `return GC.enabled(deps.env) ? GC.queue`, `return true ? GC.queue`]],
  "page-anyones": [[GF, `.eq("host_id", userId).eq("status", "received"); });`, `.eq("status", "received"); });`]],
  "page-pending-counted": [[GF, `.eq("host_id", userId).eq("status", "received"); });`, `.eq("host_id", userId); });`]],
  "page-no-bag": [[GF, `.concat(bag.map(`, `.concat([].map(`]],
  "page-no-post-tips": [[GF, `.concat(postTips.map(`, `.concat([].map(`]],
  "page-utc": [[GF, `day0 = now.startOf("day")`, `day0 = now.toUTC().startOf("day")`]],
  "page-week-sunday": [[GF, `week0 = now.startOf("week").toMillis()`, `week0 = now.startOf("week").toMillis() - 864e5`]],
  "page-one-read": [[GF, `if (rows.length < PAGE) break;`, `break;`]],
  "old-never": [[GF, `OLD_MS = 48 * 3600000`, `OLD_MS = 480 * 3600000`]],
  "sheet-page-off": [[SRV, `supportLinks.pageIsOn(got.row) ? supportLinks.publicLinks(got.row && got.row.links) : [];`, `supportLinks.publicLinks(got.row && got.row.links);`]],
  "route-open": [[SRV, `app.get("/api/live-gifts/page", requireAuth, postRoute(`, `app.get("/api/live-gifts/page", postRoute(`]],
  "asked-when-off": [[SC, `return table === "live_gift_claims" &&`, `return false &&`]],
  "sql-no-rls": [[MIG, `ALTER TABLE public.live_gift_claims ENABLE ROW LEVEL SECURITY;`, ``]],
  "sql-qty": [[MIG, `CHECK (qty IN (1, 5, 10))`, `CHECK (qty IN (1, 5, 10, 50))`]],
  "sql-total": [[MIG, `CHECK (total_usd_cents = unit_usd_cents * qty)`, `CHECK (total_usd_cents = total_usd_cents)`]]
};
/* The migration's named CHECKs as functions of a row: "col IN (...)" and the one product. */
function rules(sql) {
  const out = {};
  for (const m of sql.matchAll(/ADD CONSTRAINT (\w+) CHECK \((.*)\);/g)) {
    const inList = /^(\w+) IN \((.*)\)$/.exec(m[2]), product = /^(\w+) = (\w+)(?: \* (\w+))?$/.exec(m[2]);
    if (inList) { const set = inList[2].split(",").map(x => x.trim().replace(/^'|'$/g, "")); out[m[1]] = r => set.indexOf(String(r[inList[1]])) !== -1; }
    else if (product) out[m[1]] = r => r[product[1]] === r[product[2]] * (product[3] ? r[product[3]] : 1);
    else throw new Error("a CHECK this file cannot read: " + m[0]);
  }
  return out;
}
async function suite(W, check) {
  const GC = W.load(GF), U = W.load(US), R = W.load(LR), srv = W.text(SRV), mig = W.text(MIG), bare = mig.replace(/--.*$/gm, ""), RULES = rules(mig), T = "live_gift_claims";
  let clock = T0; const iso = ms => new Date(ms).toISOString(), people = [ME, FAN, STR, FREE];
  const stream = (i, host, state, at, title) => ({ id: i, host_id: host, title, state, audience: "public", ended_by: null, started_at: iso(at), ended_at: state === "live" ? null : iso(at + HOUR) });
  const db = memDb({ users: people.map(u => ({ id: u, role: "user", email_verified: true, email_verified_at: iso(T0 - HOUR), banned_at: null })), bf_profiles: people.map((u, i) => ({ user_id: u, username: "m" + (i + 1), display_name: "Member " + (i + 1) })),
    profiles: [], follows: [], member_blocks: [], member_mutes: [], live_comments: [], live_comment_mutes: [], live_usd_claims: [], live_tips: [], post_tips: [], live_gift_claims: [],
    live_streams: [stream(LIVE, ME, "live", T0 - HOUR, "Tonight"), stream(OLDLIVE, ME, "ended", T0 - 9 * DAY, "Last week"), stream(THEIRS, STR, "live", T0 - HOUR, "Another host")] }, { now: () => iso(clock) });
  const rows = t => db.t[t] || [];
  // the database refuses what the migration's CHECKs refuse
  const from = db.client.from; db.client.from = t => { const q = from.call(db.client, t); if (t !== T) return q; const ins = q.insert; q.insert = p => { Object.keys(RULES).forEach(k => { if (!RULES[k](p)) throw Object.assign(new Error("violates " + k), { code: "23514" }); }); return ins(p); }; return q; };
  const keys = {}; (/R2_KEYS = [^\]]*\]/.exec(W.text("lib/live.js"))[0].match(/"[A-Z0-9_]+"/g) || []).forEach(k => { keys[JSON.parse(k)] = "stub"; });   // names only, dummy values
  const env = Object.assign({ LIVE_ENABLED: "true", ENABLE_LIVE_GIFTS: "true", ENABLE_USD_CONFIRM: "true" }, keys), offEnv = Object.assign({ LIVE_ENABLED: "true", ENABLE_USD_CONFIRM: "true" }, keys);
  let wallets = [{ provider: "cashapp", label: "Cash App", url: "https://cash.app/$rose", handle: "rose" }, { provider: "zelle", label: "Zelle", url: null, handle: "rose@example.test", name: "Rose" }, { provider: "stripe", label: "Stripe", url: "https://buy.stripe.test/x" }];
  const base = { sb: db.client, env, now: () => iso(clock), ownerPublic: async () => true, tierOf: async u => u === FREE ? "free" : "member", isTest: async () => false, usdLinks: async () => wallets, usdProviders: async () => wallets.map(w => w.provider) };
  const off = Object.assign({}, base, { env: offEnv }), touched = () => db.log.filter(q => q.table === T).length;
  const hub = R.newHub(), room = await R.room(base, hub, rows("live_streams")[0]), box = {};
  const watch = (u, host) => { box[u] = []; const c = { user: u, host, blocked: new Set(), hidden: new Set(), now: { push: e => box[u].push(e) }, later: { push: e => box[u].push(e), length: 0 } }; room.clients.add(c); return c; };
  watch(ME, true); watch(FAN, false); watch(STR, false).blocked.add(FAN); watch(FREE, false);
  const say = (b, u, live) => GC.claim(base, hub, u || FAN, live || LIVE, Object.assign({ gift: "spark", qty: 1, provider: "cashapp" }, b)), of = (u, t) => box[u].filter(e => e.type === t);
  // ── the switch
  const all = [await GC.sheet(off, FAN, LIVE), await GC.claim(off, hub, FAN, LIVE, { gift: "spark", qty: 1, provider: "cashapp" }), await GC.pending(off, hub, ME, LIVE), await GC.decide(off, hub, ME, LIVE, id(5), { received: true }), await GC.page(off, ME, "UTC")];
  await U.claim(off, hub, FAN, LIVE, { provider: "cashapp", amount: "20" }); await U.pending(off, hub, ME, LIVE);
  const quietDb = { from: t => { db.log.push({ table: t }); const q = { select: () => q, limit: () => q, then: f => Promise.resolve({ data: [], error: null, count: 0 }).then(f) }; return q; } }, was = process.env.ENABLE_LIVE_GIFTS, logs = console.log; delete process.env.ENABLE_LIVE_GIFTS; console.log = () => {};
  const pass = await W.load(SC).runSchemaCheckPass(quietDb, T0), backupSkips = /schemaCheck\.switchedOff\(name, env\)\) continue;/.test(W.text("lib/backup.js")), hidden = !JSON.stringify(W.load("lib/yourData.js").describe()).includes(T);
  const quiet = touched(); process.env.ENABLE_LIVE_GIFTS = "true"; const passOn = await W.load(SC).runSchemaCheckPass(quietDb, T0), named = JSON.stringify(W.load("lib/yourData.js").describe()).includes(T); if (was === undefined) delete process.env.ENABLE_LIVE_GIFTS; else process.env.ENABLE_LIVE_GIFTS = was; console.log = logs;
  check("A1 off: every route answers 404", all.every(r => r.status === 404 && r.body.on === false), JSON.stringify(all.map(r => r.status)));
  check("A2 off: nothing touches the table, the daily table check and the backup included", quiet === 0 && backupSkips && hidden && passOn.checked === pass.checked + 1 && named, JSON.stringify([quiet, backupSkips, hidden, pass.checked, passOn.checked, named]));
  const fl = async e => (await R.poll(Object.assign({}, base, { env: e }), hub, FAN, LIVE, 0)).body.flags, f0 = await fl(offEnv), f1 = await fl(env); check("A3 the page is told only while the switch is on", f0 && f0.usd_gifts === undefined && f1.usd_gifts === true, JSON.stringify([f0, f1]));
  // ── the sheet
  let r = await GC.sheet(base, FAN, LIVE); const priced = r.body.gifts.map(g => g.key + " " + g.cents).join();
  check("B1 eight gifts, cheapest first, at the owner's prices", priced === "spark 100,opal 500,orbit 800,crown 1200,pyramid 1500,blacksun 2000,blaster 2500,phoenix 2500", priced);
  check("B2 the host's own wallets only, Stripe left out", r.body.providers.map(p => p.provider).join() === "cashapp,zelle" && r.body.host === "Member 1" && r.body.quantities.join() === "1,5,10", JSON.stringify(r.body));
  // ── a claim
  box[ME].length = 0;
  r = await say({ gift: "orbit", qty: 5, cents: 1, price: 0.01, unit_usd_cents: 1, total_usd_cents: 5 }); const c1 = r.body.id, row = rows(T)[0];
  check("C1 the server sets the price; one sent by the browser is ignored", r.status === 201 && row && row.unit_usd_cents === 800 && row.total_usd_cents === 4000 && row.status === "pending" && row.host_id === ME && row.sender_id === FAN, JSON.stringify([r.body, row]));
  const p1 = (of(ME, "usd_claim")[0] || { data: { pending: [] } }).data.pending, g1 = p1.filter(p => p.kind === "gift")[0] || {};
  check("C2 only the host hears it: who, which gift, how many, how much, by what", of(ME, "usd_claim").length === 1 && [g1.name, g1.gift, g1.gift_name, g1.qty, g1.amount, g1.provider].join() === "Member 2,orbit,Orbit,5,$40,Cash App" && !box[FAN].length && !box[STR].length && !box[FREE].length, JSON.stringify(p1));
  check("C3 it joins the bag's own queue, oldest first", p1.length === 2 && p1[0].amount === "$20" && p1[1].id === c1, JSON.stringify(p1));
  const bad = [await say({ qty: 2 }), await say({ qty: "5" }), await say({ qty: 0 }), await say({ gift: "comet" }), await say({ gift: "__proto__" }), await say({ provider: "paypal" }), await say({ provider: "stripe" })];
  check("C4 only 1, 5 or 10; only the eight gifts; only a wallet the host has", bad.every(x => x.status === 400) && rows(T).length === 1, JSON.stringify(bad.map(x => [x.status, x.body.reason])));
  check("C5 nobody gifts their own Live, and an ended Live takes none", (await say({}, ME)).body.reason === "self" && (await say({}, FAN, OLDLIVE)).status === 410 && rows(T).length === 1);
  check("C6 a free account can send one", (await say({ gift: "spark" }, FREE)).status === 201);
  const many = await Promise.all(Array.from({ length: 12 }, () => say({ gift: "opal" }))); const waiting = rows(T).filter(x => x.sender_id === FAN && x.status === "pending").length;
  check("C7 ten waiting at most for each sender on a Live, even when sent together", waiting === 10 && many.filter(x => x.status === 429).length === 3, waiting);
  check("C8 another Live has its own ten", (await say({}, FAN, THEIRS)).status === 201);
  // ── the migration's rules, one by one
  const good = { gift_key: "spark", qty: 1, unit_usd_cents: 100, total_usd_cents: 100, provider: "zelle", status: "pending" }, breaks = { live_gift_claims_gift_chk: { gift_key: "comet" }, live_gift_claims_qty_chk: { qty: 50, total_usd_cents: 5000 }, live_gift_claims_status_chk: { status: "maybe" }, live_gift_claims_provider_chk: { provider: "stripe" }, live_gift_claims_total_chk: { total_usd_cents: 99 } };
  check("D1 every CHECK takes a good row and refuses its own bad one", Object.keys(RULES).sort().join() === Object.keys(breaks).sort().join() && Object.keys(breaks).every(k => { const b = Object.assign({}, good, breaks[k]); return RULES[k](good) && !RULES[k](b) && Object.keys(RULES).every(o => o === k || RULES[o](b)); }));
  check("D2 paste-safe, row security on, nothing granted, no policy, each CHECK dropped before it is added", !/<=|>=|\bDO\b|\bBEGIN\b|\bCOMMIT\b|CREATE POLICY/.test(bare) && /ALTER TABLE public\.live_gift_claims ENABLE ROW LEVEL SECURITY;/.test(bare) && /REVOKE ALL ON TABLE public\.live_gift_claims FROM PUBLIC, anon, authenticated;/.test(bare) && Object.keys(RULES).every(k => bare.indexOf("DROP CONSTRAINT IF EXISTS " + k) > 0 && bare.indexOf("DROP CONSTRAINT IF EXISTS " + k) < bare.indexOf("ADD CONSTRAINT " + k)) && (bare.match(/CREATE INDEX IF NOT EXISTS/g) || []).length === 2);
  const verify = bare.slice(bare.indexOf("SELECT 'live_gift_claims exists")); check("D3 the last statement only reads, and has a row for every rule and both indexes", /^SELECT/.test(verify) && !/\b(INSERT|UPDATE|DELETE|ALTER|DROP|CREATE)\b/.test(verify) && Object.keys(RULES).concat(["live_gift_claims_host_idx", "live_gift_claims_live_idx", "relrowsecurity", "pg_policies", "role_table_grants"]).every(k => verify.includes(k)) && (verify.match(/UNION ALL SELECT/g) || []).length === 11);
  // ── the answer
  box[ME].length = 0; const dec = (u, c, y) => GC.decide(base, hub, u, LIVE, c, { received: y });
  check("E1 only the host of that Live reads or answers", (await dec(FAN, c1, true)).status === 404 && (await dec(STR, c1, true)).status === 404 && (await GC.pending(base, hub, FAN, LIVE)).status === 404 && rows(T)[0].status === "pending" && !box[FAN].length);
  const n0 = rows(T).length; r = await dec(ME, c1, true); const ev = of(FAN, "usd_gift");
  check("E2 Received: one event to each viewer and the host, with the name, the gift and how many", r.status === 200 && r.body.played === true && ev.length === 1 && of(FREE, "usd_gift").length === 1 && of(ME, "usd_gift").length === 1 && [ev[0].data.name, ev[0].data.gift, ev[0].data.qty, ev[0].data.text].join("|") === "Member 2|orbit|5|sent Orbit x5 ($40)", JSON.stringify(ev));
  check("E3 the event names no wallet, and a member who blocked the sender does not get it", Object.keys((ev[0] || { data: {} }).data).sort().join() === "amount,gift,gift_name,name,qty,text" && !of(STR, "usd_gift").length && !of(FAN, "usd_claim").length && !of(FREE, "usd_claim").length);
  check("E4 the row is received, with the time", rows(T)[0].status === "received" && rows(T)[0].decided_at === iso(clock) && rows(T).length === n0);
  check("E5 a second answer is refused and plays nothing", (await dec(ME, c1, true)).status === 409 && (await dec(ME, c1, false)).status === 409 && of(FAN, "usd_gift").length === 1);
  const c2 = rows(T).filter(x => x.status === "pending" && x.live_id === LIVE)[0].id; r = await dec(ME, c2, false);
  check("E6 Not received: nothing is shown on the Live", r.status === 200 && r.body.played === false && of(FAN, "usd_gift").length === 1 && rows(T).find(x => x.id === c2).status === "not_received");
  check("E7 the bag's own answer keeps the gifts in the queue", (await U.decide(base, hub, ME, LIVE, rows("live_usd_claims")[0].id, { received: true })).body.pending.every(p => p.kind === "gift"));
  const gone = Object.assign({}, base, { sb: { from: t => { if (t !== T) return db.client.from(t); const q = {}; ["select", "eq", "order", "limit", "range", "insert", "update", "single"].forEach(k => { q[k] = () => q; }); q.then = f => Promise.resolve({ data: null, error: { code: "PGRST205" } }).then(f); return q; } } });
  await U.claim(base, hub, FAN, LIVE, { provider: "zelle", amount: "5" }); const g244 = [await GC.claim(gone, hub, FREE, LIVE, { gift: "spark", qty: 1, provider: "cashapp" }), await U.pending(gone, hub, ME, LIVE), await GC.page(gone, ME, "UTC")];
  check("E8 before the migration a gift says so, and the bag's queue still works", g244[0].status === 503 && g244[1].status === 200 && g244[1].body.pending.length === 1 && g244[2].status === 503, JSON.stringify(g244.map(x => x.status)));
  // ── the Gifts page: Los Angeles; now is Wednesday Dec 30, 10:00
  db.t.live_gift_claims = []; db.t.live_usd_claims = []; let n = 0; const uid = () => "10000000-0000-4000-8000-" + String(++n).padStart(12, "0");
  const gift = (at, who, key, cents, qty, more) => db.t[T].push(Object.assign({ id: uid(), live_id: LIVE, host_id: ME, sender_id: who, gift_key: key, qty, unit_usd_cents: cents, total_usd_cents: cents * qty, provider: "cashapp", status: "received", created_at: iso(at), decided_at: iso(at) }, more));
  gift(T0, FAN, "orbit", 800, 5); gift(T0 - 9 * HOUR, STR, "spark", 100, 1); gift(Date.parse("2026-12-28T08:30:00Z"), FAN, "crown", 1200, 1); gift(Date.parse("2026-12-28T07:30:00Z"), FAN, "pyramid", 1500, 1);   // today; 01:00 today; Monday 00:30; Sunday 23:30
  gift(T0 - 8 * DAY, STR, "phoenix", 2500, 10, { live_id: OLDLIVE }); gift(T0, FAN, "spark", 100, 1, { status: "pending", decided_at: null }); gift(T0 - 49 * HOUR, FAN, "opal", 500, 1, { status: "pending", decided_at: null, live_id: OLDLIVE }); gift(T0, FAN, "spark", 100, 5, { status: "not_received" }); gift(T0, FAN, "blaster", 2500, 10, { host_id: STR, live_id: THEIRS });
  const bag = (at, who, cents, status, live) => db.t.live_usd_claims.push({ id: uid(), live_id: live || LIVE, viewer_id: who, provider: "zelle", amount_cents: cents, status, created_at: iso(at), decided_at: status === "pending" ? null : iso(at) });
  bag(T0, FREE, 2550, "received"); bag(T0, FREE, 9900, "not_received"); bag(T0 - 2 * HOUR, FREE, 700, "pending"); bag(T0, FAN, 99900, "received", THEIRS);
  db.t.live_tips.push({ id: uid(), stream_id: LIVE, sender_id: FAN, receiver_id: ME, amount: 250, created_at: iso(T0) }, { id: uid(), stream_id: LIVE, sender_id: FAN, receiver_id: ME, amount: 40, created_at: "2026-12-30T01:00:00.000Z" }, { id: uid(), stream_id: THEIRS, sender_id: ME, receiver_id: STR, amount: 999, created_at: iso(T0) }); db.t.post_tips.push({ id: uid(), sender_id: STR, receiver_id: ME, amount_bfc: 1000, created_at: iso(T0 - 8 * DAY) });
  const before = JSON.stringify([db.t.live_tips, db.t.post_tips]), w0 = db.log.length, pg = (await GC.page(base, ME, "America/Los_Angeles")).body;
  check("F1 USD: today, this week and all time, the bag's confirmed gifts included, in the member's own time", JSON.stringify(pg.tiles.usd) === JSON.stringify({ today: "$66.50", week: "$78.50", all: "$343.50" }), JSON.stringify(pg.tiles));
  /* BAG 2026-12-28: BizCash given earlier through the bag on a Live is a live_tips row like any tip on it, so it is counted here. BEFORE: not said */ check("F2 BizCash tips: from a Live (earlier bag gifts are among them) and from posts, and only read", JSON.stringify(pg.tiles.bizcash) === JSON.stringify({ today: 250, week: 290, all: 1290 }) && JSON.stringify([db.t.live_tips, db.t.post_tips]) === before && db.log.slice(w0).every(q => q.op === "select"), JSON.stringify(pg.tiles));
  const cents = s => Math.round(Number(s.replace(/[$,]/g, "")) * 100), sum = l => l.reduce((a, x) => a + cents(x.usd), 0), tips = l => l.reduce((a, x) => a + x.bizcash, 0);
  check("F3 the days and the senders each add up to the tiles; the streams to what came on a Live", sum(pg.days) === 34350 && sum(pg.senders) === 34350 && sum(pg.streams) === 34350 && tips(pg.days) === 1290 && tips(pg.senders) === 1290 && tips(pg.streams) === 290, JSON.stringify([sum(pg.days), sum(pg.senders), sum(pg.streams)]));
  check("F4 by day, newest first, a late evening on its own day", pg.days.map(d => d.day).join() === "2026-12-30,2026-12-29,2026-12-28,2026-12-27,2026-12-22" && pg.days[0].supporters === 3 && pg.days[0].items.length === 4 && pg.today === "2026-12-30", JSON.stringify(pg.days.map(d => [d.day, d.supporters, d.items.length])));
  check("F5 by stream with its title and length, by sender with the most first", pg.streams.map(s => s.title).join() === "Tonight,Last week" && !!pg.streams[1].ended_at && pg.senders.map(s => s.name + " " + s.usd).join() === "Member 3 $251,Member 2 $67,Member 4 $25.50" && pg.senders[2].bag === "$25.50" && pg.senders[2].gifts === "$0" && pg.senders[0].username === "m3", JSON.stringify(pg.senders));
  check("F6 waiting: the gifts and the bag's, oldest first; more than two days is marked", pg.waiting.map(x => [x.kind, x.amount, !!x.old].join()).join("|") === "gift,$5,true|bag,$7,false|gift,$1,false" && pg.waiting[0].live_id === OLDLIVE, JSON.stringify(pg.waiting));
  check("F7 an old one can still be answered after the Live ended; nothing plays", (await GC.decide(base, hub, ME, OLDLIVE, pg.waiting[0].id, { received: true })).body.played === false);
  const other = (await GC.page(base, FAN, "UTC")).body, strs = (await GC.page(base, STR, "UTC")).body; check("F8 another member's page shows only their own", other.tiles.usd.all === "$0" && !other.days.length && !other.waiting.length && strs.tiles.usd.all === "$1,249" && !JSON.stringify(strs).includes("Tonight"), JSON.stringify([other.tiles, strs.tiles]));
  for (let i = 0; i < 1100; i++) gift(T0 - 20 * DAY - i * 1000, FAN, "spark", 100, 1); check("F9 every row is read, past the database's thousand", (await GC.page(base, ME, "America/Los_Angeles")).body.tiles.usd.all === "$1,448.50");
  // ── server.js
  const routes = srv.match(/^app\.\w+\("\/api\/(live-gifts\/page|live\/:id\/gift-[^"]*)"[^\n]*/gm) || []; check("G1 five routes, each signed in, a claim behind the tips' limit", routes.length === 5 && routes.every(x => / requireAuth, /.test(x)) && /gift-claims", requireAuth, postTipLimiter, /.test(srv), routes.length);
  check("G2 a host whose support page is off shows no wallet", /return supportLinks\.pageIsOn\(got\.row\) \? supportLinks\.publicLinks\(got\.row && got\.row\.links\) : \[\];/.test(srv));
  check("G3 the profile and the notice are told of the page only while the switch is on", (srv.match(/require\("\.\/lib\/liveGiftClaims"\)\.enabled\(\) \? \{ gifts_page: true \} : \{\}/g) || []).length === 2 && /require\("\.\/liveGiftClaims"\)\.enabled\(\) \? \{ page: true \} : \{\}/.test(W.text("lib/gifts.js")));
  check("G4 no BizCash moves here, and the older gifts are not touched", !/bfc_|live_gift_sends|\.rpc\(/.test(W.text(GF).replace(/\/\*[\s\S]*?\*\//g, "")));
}
L.main("checkLiveGiftClaims", MUTATIONS, suite).catch(e => { console.error(e); process.exitCode = 1; });
