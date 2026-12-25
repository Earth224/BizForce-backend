"use strict";
/* checkStories.js - SNH 2026-12-25: Stories (lib/stories.js), the USD gift confirm on Live (lib/usdClaims.js) and migration 233.
   BEFORE: none. An in-memory database, stubbed storage; no network, no model, no BizCash, no live rows.
   MUTATE=<name> or MUTATE=all applies mutations in memory. */
const L = require("./_snhLoad"), { memDb } = require("./_p23Db");
const ST = "lib/stories.js", US = "lib/usdClaims.js", LR = "lib/liveRoom.js", SRV = "server.js", MIG = "supabase/migrations/233_snh.sql";
const id = n => "0000000" + n + "-0000-4000-8000-00000000000" + n, ME = id(1), FAN = id(2), STR = id(3), INN = id(4), BLK = id(5), FREE = id(6), LIVE = id(7), PIC = id(8), LST = id(9), TWIN = "aaaaaaaa-0000-4000-8000-000000000001";
const T0 = Date.parse("2026-12-25T18:00:00.000Z"), HOUR = 3600000;
const MUTATIONS = {
  "switch-loose": [[ST, `.ENABLE_STORIES || "") === "true"`, `.ENABLE_STORIES || "") !== "false"`]],
  "life-longer": [[ST, `LIFE_MS = 24 * HOUR`, `LIFE_MS = 48 * HOUR`]],
  "quote-any": [[ST, `QUOTE_MAX = 60`, `QUOTE_MAX = 600`]],
  "link-http": [[ST, `u.protocol === "https:" &&`, `/^https?:$/.test(u.protocol) &&`]],
  "product-any": [[ST, `if (!row || row.seller_id !== userId || row.status !== "active")`, `if (!row)`]],
  "tip-free": [[ST, `if ((await deps.tierOf(userId)) !== "member") return { error: MESSAGES.tip`, `if (false) return { error: MESSAGES.tip`]],
  "location-gps": [[ST, `out.data = { name: place };`, `out.data = Object.assign({}, d, { name: place });`]],
  "mention-blocked": [[ST, `if (!who || await SF.blockedEitherWay(deps.sb, userId, who.user_id))`, `if (!who)`]],
  "mention-silent": [[ST, `    await notify(deps, { user_id: mentions[k]`, `    if (false) await notify(deps, { user_id: mentions[k]`]],
  "no-policy": [[ST, `  if (!screened.ok) return { status: screened.status || 400`, `  if (false) return { status: screened.status || 400`]],
  "threat-shown": [[ST, `hidden_at: threat.length ? at : null`, `hidden_at: null`]],
  "threat-unlogged": [[ST, `    await NH.replyBlocked(deps.safety`, `    if (false) await NH.replyBlocked(deps.safety`]],
  "photo-anyones": [[ST, `.eq("id", b.media_id).eq("user_id", userId).maybeSingle()) || {}).path;`, `.eq("id", b.media_id).maybeSingle()) || {}).path;`], [ST, `    if (ok.error) return fail(ok.status, ok.error, ok.reason);\n`, ``]],
  "followers-open": [[ST, `return ctx.following.has(ownerId);`, `return true;`]],
  "inner-open": [[ST, `return inner !== null && inner.indexOf(viewerId) !== -1;`, `return true;`]],
  "block-ignored": [[ST, `  if (await SF.blockedEitherWay(deps.sb, viewerId, ownerId)) return null;\n`, ``]],
  "page-ignored": [[ST, `  if (!(await deps.ownerPublic(ownerId))) return null;\n`, ``]],
  "expired-shown": [[ST, `.is("deleted_at", null).gt("expires_at", deps.now()).order(`, `.is("deleted_at", null).order(`]],
  "expired-opened": [[ST, `if (!s || !(Date.parse(s.expires_at) > nowMs(deps))) return null;`, `if (!s) return null;`]],
  "seen-early": [[ST, `if (done) must(await`, `must(await`]],
  "seen-reset": [[ST, `{ onConflict: "story_id,viewer_id", ignoreDuplicates: true }`, `{ onConflict: "story_id,viewer_id" }`], [ST, `viewed_at: deps.now() }, { onC`, `viewed_at: deps.now(), completed: false }, { onC`]],
  "seen-anyone": [[ST, `async function seen(deps, userId, id) {\n  var s = await own(deps, userId, id);`, `async function seen(deps, userId, id) {\n  var s = await visible(deps, userId, id);`]],
  "archive-expires": [[ST, `.is("deleted_at", null).eq("archived", false).lt("expires_at"`, `.is("deleted_at", null).lt("expires_at"`], [ST, `.eq("id", s.id).eq("archived", false).select("id")`, `.eq("id", s.id).select("id")`]],
  "archive-race": [[ST, `.eq("archived", false).lt("expires_at"`, `.lt("expires_at"`], [ST, `|| []).length) continue;`, `|| []).length) { /* goes on */ }`]],
  "expire-keeps-files": [[ST, `      await dropFiles(deps, s); removed++;`, `      removed++;`]],
  "expire-shared-photo": [[ST, `|| await require("./postMedia").usedInPosts(deps.sb, item.id) `, ``]],
  "expire-shared-story": [[ST, `  if (others.length) return;\n`, ``]],
  "expire-library-photo": [[ST, `item.label !== "Post photo" ||`, ``]],
  "tick-before-233": [[ST, `if (missing(r.error)) return { ran: false, removed: 0 };`, ``]],
  "answer-twice": [[ST, `if (ins.error.code === "23505") return fail(409`, `if (ins.error.code === "23505") return fail(201`]],
  "usd-switch": [[US, `.ENABLE_USD_CONFIRM || "") === "true"`, `.ENABLE_USD_CONFIRM || "") !== "false"`]],
  "usd-everyone": [[US, `type: "usd_claim", hostOnly: true, data: { pending: await`, `type: "usd_claim", data: { pending: await`]],
  "usd-left-everyone": [[US, `type: "usd_claim", hostOnly: true, data: { pending: left }`, `type: "usd_claim", data: { pending: left }`]],
  "usd-no-cap": [[US, `if (mine.length >= MAX_PENDING_PER_VIEWER)`, `if (false)`]],
  "usd-cap-six": [[US, `MAX_PENDING_PER_VIEWER = 5`, `MAX_PENDING_PER_VIEWER = 6`]],
  "usd-any-decides": [[US, `async function decide(deps, hub, userId, liveId, claimId, body) {\n  var s = await stream(deps, liveId);\n  if (!s || s.host_id !== userId`, `async function decide(deps, hub, userId, liveId, claimId, body) {\n  var s = await stream(deps, liveId);\n  if (!s`]],
  "usd-any-reads": [[US, `  if (!s || s.host_id !== userId) return fail(404`, `  if (!s) return fail(404`]],
  "usd-refused-shown": [[US, `    if (body.received) LR.publish(`, `    LR.publish(`]],
  "usd-twice": [[US, `.eq("status", "pending").select("id, viewer_id, amount_cents")`, `.select("id, viewer_id, amount_cents")`]],
  "usd-stripe": [[US, `zelle: "Zelle" });`, `zelle: "Zelle", stripe: "Stripe" });`]],
  "usd-any-wallet": [[US, `|| (await deps.usdProviders(s.host_id)).indexOf(b.provider) === -1`, ``]],
  "usd-provider-public": [[US, `amount: G.money(c.amount_cents), text:`, `amount: G.money(c.amount_cents), provider: "Cash App", text:`]],
  "usd-blocked-line": [[LR, `|| ev.type === "usd" /*`, `/*`]],
  "usd-flag-always": [[LR, `if (require("./usdClaims").enabled(deps.env)) flags`, `flags`]],
  "tick-gated": [[SRV, `  cron.schedule("40 * * * *", function () {\n    storyExpireTick()`, `  if (process.env.ENABLE_STORIES === "true") cron.schedule("40 * * * *", function () {\n    storyExpireTick()`]],
  "route-open": [[SRV, `app.get("/api/stories/:id/seen", requireAuth, postRoute(`, `app.get("/api/stories/:id/seen", postRoute(`]],
  "sql-no-rls": [[MIG, `ALTER TABLE public.stories ENABLE ROW LEVEL SECURITY;`, ``]]
};
async function suite(W, check) {
  const S = W.load(ST), U = W.load(US), R = W.load(LR), N = W.load("lib/neverHarm.js"), srv = W.text(SRV), mig = W.text(MIG);
  let clock = T0, removed = [], tier = u => u === FREE ? "free" : "member";
  const users = [ME, FAN, STR, INN, BLK, FREE], iso = ms => new Date(ms).toISOString();
  const db = memDb({ users: users.map(u => ({ id: u, role: "user", email_verified_at: iso(T0 - HOUR), email_verified: true, banned_at: null })), bf_profiles: users.map((u, i) => ({ user_id: u, username: "m" + (i + 1), display_name: "Member " + (i + 1) })), profiles: [],
    follows: [{ follower_id: FAN, following_id: ME }], blocks: [], member_blocks: [], user_blocks: [], marketplace_listings: [{ id: LST, slug: "rose-oil", seller_id: ME, title: "Rose oil", status: "active" }],
    member_media: [{ id: PIC, user_id: ME, kind: "image", mime: "image/webp", bytes: 1000, path: "member-media/" + ME + "/a.webp", label: "Post photo" }], live_streams: [{ id: LIVE, host_id: ME, title: "Oils", state: "live", audience: "everyone", ended_by: null }] }, { now: () => iso(clock) });
  const env = { ENABLE_STORIES: "true", ENABLE_USD_CONFIRM: "true", LIVE_ENABLED: "true" }, keys = {};
  (/R2_KEYS = [^\]]*\]/.exec(W.text("lib/live.js"))[0].match(/"[A-Z0-9_]+"/g) || []).forEach(k => { keys[JSON.parse(k)] = "stub"; }); Object.assign(env, keys);   // names only, dummy values
  const hidden = new Set(), base = { sb: db.client, env, now: () => iso(clock), base: "https://x.supabase.test", claims: () => null, ownerPublic: async u => !hidden.has(u), tierOf: async u => tier(u), isTest: async () => false, storage: null, usdProviders: async () => ["cashapp", "zelle", "stripe"],
    safety: { sb: db.client, now: () => iso(clock), ownerId: STR, frontendUrl: "https://x.test", push: async () => {}, email: async () => {} }, removeFiles: async f => { removed = removed.concat(f.map(x => x.path)); } };
  const rows = t => db.t[t] || [], sticker = (k, data) => ({ type: "sticker", sticker: k, x: 100, y: 200, data });
  const make = (u, b) => S.create(base, u, b), txt = { type: "text", x: 40, y: 60, text: "Fresh batch today", bg: true };
  const sees = async (v, o) => (await S.of(base, v, o || ME)).body;
  // ── the switch and the store
  let r = await S.create(Object.assign({}, base, { env: {} }), ME, { kind: "text", layers: [txt] }); check("A1 off by default: 404 and nothing written", r.status === 404 && r.body.on === false && !rows("stories").length);
  r = await make(ME, { kind: "text", layers: [txt] }); const s1 = r.body.story;
  check("A2 a text story lasts 24 hours", r.status === 201 && Date.parse(rows("stories")[0].expires_at) - T0 === 24 * HOUR, JSON.stringify(r.body));
  r = await make(ME, { kind: "photo", media_id: PIC, quote: "q".repeat(60), layers: [{ type: "draw", color: "#F2C46B", points: [[1, 2], [3, 4]] }] }); check("A3 a photo story with a drawing and a 60 character quote", r.status === 201 && /a\.webp$/.test(r.body.story.media_url), JSON.stringify(r.body));
  const s2 = r.body.story;
  r = await make(ME, { kind: "photo", media_id: PIC, quote: "q".repeat(61) }); check("A4 61 characters are refused", r.status === 400 && r.body.reason === "quote");
  r = await make(FAN, { kind: "photo", media_id: PIC }); check("A5 another member's photo is refused", r.status >= 400, r.status);
  r = await make(ME, { kind: "text", layers: [{ type: "draw", color: "#123456", points: [[1, 2]] }] }); check("A6 only the six pens", r.status === 400);
  // ── stickers
  const lay = async (u, l) => S.layer(base, u, l, 0);
  let g = await lay(ME, sticker("product", { listing_id: LST })); check("B1 Product: own active listing, with its link", g.layer && g.layer.data.link === "/listing/rose-oil", JSON.stringify(g));
  g = await lay(FAN, sticker("product", { listing_id: LST })); check("B2 Product: not another member's", !!g.error);
  g = [await lay(ME, sticker("link", { url: "https://example.com/a" })), await lay(ME, sticker("link", { url: "http://example.com" })), await lay(ME, sticker("link", { url: "javascript:alert(1)" }))]; check("B3 Link: https only", g[0].layer && g[1].error && g[2].error);
  g = [await lay(ME, sticker("tip")), await lay(FREE, sticker("tip"))]; check("B4 BizCash tip: members only", g[0].layer && g[1].status === 403);
  g = await lay(ME, sticker("location", { name: "Balboa Park", lat: 32.7, lng: -117.1 })); check("B5 Location: the typed name only, never coordinates", JSON.stringify(g.layer.data) === "{\"name\":\"Balboa Park\"}", JSON.stringify(g));
  g = [await lay(ME, sticker("countdown", { label: "Sale", at: iso(T0 + HOUR) })), await lay(ME, sticker("countdown", { label: "Sale", at: iso(T0 - HOUR) }))]; check("B6 Countdown: a future time", g[0].layer && g[1].error);
  r = await make(ME, { kind: "text", layers: [sticker("mention", { username: "@m2" })] }); check("B7 Mention: the real handle, and they are told", r.status === 201 && rows("notifications").some(n => n.user_id === FAN && n.type === "story_mention"), JSON.stringify(r.body));
  g = await lay(ME, sticker("mention", { username: "nobody" })); check("B8 Mention: an unknown handle is refused", !!g.error);
  // ── who sees it
  let o = await sees(STR); check("C1 everyone: seen by a member who does not follow", o.stories.length === 3 && o.quote === "q".repeat(60) && o.seen === false && o.can_tip === true, JSON.stringify(o).slice(0, 200));
  r = await make(ME, { kind: "text", audience: "followers", layers: [txt] }); const sf = r.body.story.id;
  await S.inner(base, ME, { ids: [INN, INN, ME] }); r = await make(ME, { kind: "text", audience: "inner", layers: [txt] }); const si = r.body.story.id;
  const has = async (v, x) => (await sees(v)).stories.some(s => s.id === x);
  check("C2 followers only", await has(FAN, sf) && !(await has(STR, sf)) && !(await has(INN, sf)));
  check("C3 the inner circle only, and a story cannot be opened by its id either", await has(INN, si) && !(await has(FAN, si)) && (await S.view(base, FAN, si, {})).status === 404 && rows("story_settings")[0].inner_ids.length === 1);
  hidden.add(ME); check("C4 a page that is not public shows no story", !(await sees(STR)).stories.length); hidden.clear();
  const SF = W.load("lib/safety.js"), blockRow = SF.blockedEitherWay; let blocked = false; SF.blockedEitherWay = async (sb, a, b) => blocked || blockRow(sb, a, b); blocked = true;
  check("C5 a block either way hides it, and a blocked member cannot be mentioned", !(await sees(BLK)).stories.length && !!(await lay(ME, sticker("mention", { username: "m2" }))).error); blocked = false;
  // ── the ring
  o = await sees(STR); await S.view(base, STR, o.stories[0].id, { completed: false }); check("D1 opened but not watched to the end is not seen", (await sees(STR)).stories[0].seen === false);
  for (const s of o.stories) await S.view(base, STR, s.id, { completed: true }); await S.view(base, STR, o.stories[0].id, {});
  o = await sees(STR); check("D2 the ring is grey once all are watched, and stays so on a second look", o.seen === true, JSON.stringify(o.stories.map(s => s.seen)));
  check("D3 the owner's own look is not a view", (await S.view(base, ME, s1.id, { completed: true })).status === 200 && !rows("story_views").some(v => v.viewer_id === ME));
  // ── hearts, answers, seen by
  await S.heart(base, STR, s1.id, true); await S.heart(base, STR, s1.id, true); check("E1 one heart a member", rows("story_reactions").length === 1);
  r = await S.seen(base, ME, s1.id); check("E2 Seen by: the owner's list with hearts", r.body.count === 1 && r.body.viewers[0].name === "Member 3" && r.body.viewers[0].hearted === true, JSON.stringify(r.body));
  check("E3 Seen by: nobody else", (await S.seen(base, STR, s1.id)).status === 404);
  r = await make(ME, { kind: "text", layers: [sticker("poll", { question: "Which scent?", a: "Rose", b: "Cedar" }), sticker("question", { prompt: "Ask me" })] }); const sp = r.body.story.id;
  const v1 = await S.answer(base, FAN, sp, { sticker_id: "s0", answer: "a" }), v2 = await S.answer(base, FAN, sp, { sticker_id: "s0", answer: "b" }), q1 = await S.answer(base, FAN, sp, { sticker_id: "s1", answer: "Do you ship?" }), sn = (await S.seen(base, ME, sp)).body;
  check("E4 one vote each; the owner reads votes and answers and is told", v1.status === 201 && v2.status === 409 && q1.status === 201 && sn.polls.s0.a === 1 && sn.answers[0].text === "Do you ship?" && rows("notifications").some(n => n.user_id === ME && n.type === "story_answer"), JSON.stringify(sn));
  // ── content
  r = await make(ME, { kind: "text", layers: [{ type: "text", x: 1, y: 1, text: "Free porn videos, nude pics here" }] }); check("F1 the posts' content policy", r.status >= 400, JSON.stringify(r.body));
  const n0 = rows("stories").length; r = await make(ME, { kind: "text", layers: [{ type: "text", x: 1, y: 1, text: "I am going to kill him tonight" }] });
  const ev = rows("safety_events")[0]; check("F2 a threat is kept hidden and logged, and pauses nobody", r.body.held === true && rows("stories").length === n0 + 1 && !(await has(STR, r.body.story.id)) && ev && ev.surface === "story" && ev.severity === "reply_blocked" && !rows("safety_pauses").length, JSON.stringify([r.body, ev]));
  const rel = await N.act(base.safety, STR, ev.id, "restore", {}); check("F3 Restore in the owner's log shows it again", rel.status === 200 && await has(STR, r.body.story.id));
  // ── the end of the day
  await S.archive(base, ME, s1.id); const twin = (await make(FAN, { kind: "text", layers: [txt] })).body.story.id;
  db.t.stories.push({ id: TWIN, user_id: ME, kind: "photo", media_path: s2.media_url.split("/bf-public/")[1], layers: [], audience: "everyone", created_at: iso(T0 + 2 * HOUR), expires_at: iso(T0 + 26 * HOUR), archived: false, hidden_at: null, deleted_at: null });
  clock = T0 + 24 * HOUR + 1000; o = await sees(STR);
  check("H1 after 24 hours it is gone for everyone", !o.stories.some(s => s.id === s2.id || s.id === s1.id) && (await S.view(base, STR, s2.id, {})).status === 404);
  let t = await S.expireTick(base); check("H2 the hourly job closes the expired ones, keeps the archive, and keeps a file another story uses", t.removed > 3 && !rows("stories").find(s => s.id === s1.id).deleted_at && !!rows("stories").find(s => s.id === s2.id).deleted_at && !removed.length, JSON.stringify([t, removed]));
  check("H3 the archive is the owner's", (await S.archived(base, ME)).body.stories.length === 1 && (await S.archived(base, STR)).body.stories.length === 0);
  clock = T0 + 27 * HOUR; db.t.post_media = [{ post_id: "p", idx: 0, media_id: PIC }]; const last = rows("stories").find(s => s.id === TWIN);
  await S.expireTick(base); check("H4 a photo that is also in a post stays", !!last.deleted_at && !removed.length, removed);
  db.t.post_media = []; await S.dropFiles(base, last); check("H5 otherwise the file and its row go", removed.length === 1 && !rows("member_media").length, JSON.stringify(removed));
  removed = []; db.t.member_media = [{ id: PIC, user_id: ME, path: last.media_path, label: "Logo" }]; await S.dropFiles(base, last); check("H6 a picture from the member's own library stays", !removed.length);
  removed = []; db.t.member_media = [{ id: PIC, user_id: ME, path: "p/one.webp", label: "Post photo" }, { id: LST, user_id: ME, path: "p/two.webp", label: "Post photo" }];
  const old = (i, path, arch) => ({ id: i, user_id: ME, kind: "photo", media_path: path, layers: [], audience: "everyone", created_at: iso(T0), expires_at: iso(T0 + HOUR), archived: arch, hidden_at: null, deleted_at: null });
  db.t.stories.push(old(id(6), "p/one.webp", false), old(id(8), "p/two.webp", true)); await S.expireTick(base);
  check("H8 the job itself removes an expired story's file and leaves an archived one's", removed.join() === "p/one.webp", removed);
  check("H7 the job does nothing before 233", (await S.expireTick(Object.assign({}, base, { sb: { from: () => { const q = {}; ["select", "is", "eq", "lt", "order", "limit"].forEach(k => q[k] = () => q); q.then = f => Promise.resolve({ data: null, error: { code: "PGRST205" } }).then(f); return q; } } }))).ran === false);
  // ── USD on Live
  const hub = R.newHub(), room = await R.room(base, hub, rows("live_streams")[0]), box = {};
  const watch = (u, host) => { box[u] = []; const c = { user: u, host, blocked: new Set(), hidden: new Set(), now: { push: e => box[u].push(e) }, later: { push: e => box[u].push(e), length: 0 } }; room.clients.add(c); return c; };
  watch(ME, true); watch(FAN, false); const blk = watch(STR, false); blk.blocked.add(FAN);
  const say = (b, u) => U.claim(base, hub, u || FAN, LIVE, b), usd = u => box[u].filter(e => e.type === "usd"), prompts = u => box[u].filter(e => e.type === "usd_claim");
  check("U1 off by default", (await U.claim(Object.assign({}, base, { env: Object.assign({ LIVE_ENABLED: "true" }, keys) }), hub, FAN, LIVE, {})).status === 404);
  r = await say({ provider: "cashapp", amount: "20" }); const c1 = r.body.id; check("U2 only the host hears a claim: who, how much, by what", r.status === 201 && prompts(ME).length === 1 && prompts(ME)[0].data.pending[0].amount === "$20" && prompts(ME)[0].data.pending[0].provider === "Cash App" && !box[FAN].length && !box[STR].length, JSON.stringify([r.body, box]).slice(0, 300));
  check("U3 Stripe, a wallet the host does not take, and a bad amount are refused", (await say({ provider: "stripe", amount: "5" })).status === 400 && (await say({ provider: "paypal", amount: "5" })).status === 400 && (await say({ provider: "cashapp", amount: "-1" })).status === 400 && (await say({ provider: "cashapp", amount: "5" }, ME)).status === 400);
  for (let i = 0; i < 4; i++) await say({ provider: "zelle", amount: "5" }); check("U4 five waiting at most", (await say({ provider: "zelle", amount: "5" })).status === 429 && rows("live_usd_claims").length === 5);
  check("U5 only the host reads or answers them", (await U.pending(base, hub, FAN, LIVE)).status === 404 && (await U.decide(base, hub, FAN, LIVE, c1, { received: true })).status === 404 && (await U.pending(base, hub, ME, LIVE)).body.pending.length === 5);
  r = await U.decide(base, hub, ME, LIVE, c1, { received: true }); check("U6 Received: one public line with the name and the amount only", r.body.pending.length === 4 && usd(FAN).length === 1 && usd(FAN)[0].data.text === "sent $20" && Object.keys(usd(FAN)[0].data).sort().join() === "amount,name,text", JSON.stringify(usd(FAN)));
  check("U7 not to a member who blocked the sender; the queue still only to the host", !usd(STR).length && !prompts(FAN).length && !prompts(STR).length);
  check("U8 answered once", (await U.decide(base, hub, ME, LIVE, c1, { received: false })).status === 409);
  const c2 = r.body.pending[0].id; await U.decide(base, hub, ME, LIVE, c2, { received: false }); check("U9 Not received: nothing public", usd(FAN).length === 1 && rows("live_usd_claims").find(c => c.id === c2).status === "not_received");
  check("U10 BizCash gifts and tips are not touched by these files", !/bfc_|live_gift_sends/.test(W.text(US).replace(/\/\*[\s\S]*?\*\//g, "")) && !/bfc_/.test(W.text(ST).replace(/\/\*[\s\S]*?\*\//g, "")));
  const fl = async e => (await R.poll(Object.assign({}, base, { env: e }), hub, FAN, LIVE, 0)).body.flags; const f1 = await fl(Object.assign({ LIVE_ENABLED: "true" }, keys)), f2 = await fl(env);
  check("U11 the page is told only while the switch is on", f1 && f1.usd_confirm === undefined && f2.usd_confirm === true, JSON.stringify([f1, f2]));
  // ── server.js and the migration
  const routes = srv.match(/^app\.\w+\("\/api\/(stories|live\/:id\/usd-claims)[^\n]*/gm) || []; check("W1 fifteen routes, each signed in", routes.length === 15 && routes.every(x => / requireAuth, /.test(x)), routes.length);
  check("W2 the hourly job is not behind a switch", /BEFORE: no such job\. \*\/\n  cron\.schedule\("40 \* \* \* \*", function \(\) \{\n[^\n]*\n  \}, \{ timezone: "UTC" \}\);/.test(srv));
  const tables = (mig.match(/^CREATE TABLE IF NOT EXISTS public\.\w+/gm) || []).map(x => x.split(".").pop()); const bare = mig.replace(/--.*$/gm, "");
  check("W3 migration 233: eight tables, RLS on each, no policies, paste-safe", tables.length === 8 && tables.every(x => new RegExp("ALTER TABLE public\\." + x + "\\s+ENABLE ROW LEVEL SECURITY;").test(bare)) && !/<=|>=|\bDO\b|\bBEGIN\b|\bCOMMIT\b|CREATE POLICY/.test(bare), tables);
  const reg = [W.load("lib/schemaCheck.js"), W.text("lib/backup.js"), W.text("lib/schemaCheck.js")]; check("W4 each is backed up and in the schema check", tables.every(x => reg[1].includes('  "' + x + '",') && reg[2].includes('["' + x + '", "233_snh.sql"]')));
  const yd = W.text("lib/yourData.js"); check("W5 the member's tables are in Your Data; the safety log is not", tables.every(x => /^safety_/.test(x) ? !yd.includes('table: "' + x) : yd.includes('table: "' + x + '"') && new RegExp('PENDING_233 = \\[[^\\]]*"' + x + '"').test(yd)));
}
L.main("checkStories", MUTATIONS, suite).catch(e => { console.error(e); process.exitCode = 1; });
