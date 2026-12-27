"use strict";
/* SL 2026-12-26: SIGNAL LIFT (lib/signalLift.js, its wiring in server.js, lib/posts.js's takedown, migration 242). BEFORE: none.
   Offline: the database is scripts/_p23Db.js, IndexNow is the real queue over a fetch that records, and every platform is a stub.
   MUTATE=all runs each named mutation; every one must be caught. */
const vm = require("vm");
const { main } = require("./_snhLoad"), { memDb } = require("./_p23Db");
const LIB = "lib/signalLift.js", SRV = "server.js", MIG = "supabase/migrations/242_signal_lift.sql";
const NOW = "2026-12-26T12:00:00.000Z", DAY = 86400000;
const ago = d => new Date(Date.parse(NOW) - d * DAY).toISOString();
const uid = n => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const OWNER = uid(1), OTHER = uid(2), POST = uid(9001), POST2 = uid(9002), J = JSON.stringify;
const user = (id, o) => Object.assign({ id, email: "u" + id.slice(-4) + "@mail.test", role: "user", banned_at: null, created_at: ago(90), signup_ip: "10.1." + (parseInt(id.slice(-4), 10) >> 8) + "." + (parseInt(id.slice(-4), 10) & 255), last_login_ip: null }, o || {});
const post = o => Object.assign({ id: POST, author_id: OWNER, kind: "text", body: "Hello from the shop", status: "published", audience: "public", search_visible: true, seo_title: null, seo_description: null, published_at: ago(1), created_at: ago(1), like_count: 0, save_count: 0, share_count: 0, comment_count: 0 }, o || {});

/* A world of people: seed.like / save / share / comment are lists of user ids for POST. */
function make(W, o) {
  o = o || {};
  const L = W.load(LIB), acts = Object.assign({ like: [], save: [], share: [], comment: [] }, o.acts || {});
  const ids = Array.from(new Set([OWNER, OTHER].concat(acts.like, acts.save, acts.share.map(x => Array.isArray(x) ? x[0] : x), acts.comment)));
  const p = post(Object.assign({ like_count: acts.like.length, save_count: acts.save.length, share_count: acts.share.length, comment_count: acts.comment.length }, o.post || {}));
  const seed = {
    users: ids.map(id => user(id, (o.users || {})[id])), posts: [p].concat(o.posts || []), profiles: [{ user_id: OWNER, profile_visibility: o.visibility === undefined ? "public" : o.visibility }],
    post_likes: acts.like.map(id => ({ post_id: POST, user_id: id })), post_saves: acts.save.map(id => ({ post_id: POST, user_id: id })),
    post_share_days: acts.share.map(x => Array.isArray(x) ? { post_id: POST, user_id: x[0], day: x[1] } : { post_id: POST, user_id: x, day: "2026-12-25" }),
    post_comments: acts.comment.map((id, i) => ({ id: uid(5000 + i), post_id: POST, author_id: id, status: "published" })),
    signal_lift_settings: o.settings ? [Object.assign({ user_id: OWNER, master: true, web: true, shop: true, live: true, cross: false, cross_platforms: [] }, o.settings)] : [],
    post_lifts: o.lifts || [], indexnow_sent: o.sent || []
  };
  Object.assign(seed, o.seed || {});
  const db = memDb(seed, { now: () => w.now }), sent = [], filed = [];
  const w = { L, db, sent, filed, now: NOW, tier: o.tier || "member", resets: 0 };
  const file = platform => async x => { filed.push({ platform, x, text: x.compose ? x.compose(300, s => s.length) : x.text }); if (o.fileFails) throw new Error("down"); return platform === "bluesky" ? { state: "posted" } : { state: "waiting", reason: "Waiting for your approval." }; };
  w.env = Object.assign({ ENABLE_SIGNAL_LIFT: "true", ENABLE_INDEXNOW: "true", INDEXNOW_KEY: "test-key-0001" }, o.env || {});
  w.sb = { from: t => { if (o.pending && /^(signal_lift_settings|post_lifts)$/.test(t)) { const e = { data: null, error: { code: "PGRST205", message: "Could not find the table" } }; const b = new Proxy({}, { get: (x, k) => k === "then" ? (a, c) => Promise.resolve(e).then(a, c) : () => b }); return b; } return db.client.from(t); },
    rpc: async (n, a) => ({ data: [{ review_count: a.p_listing === uid(7001) ? 4 : 0, average_stars: a.p_listing === uid(7001) ? "4.75" : null }], error: null }) };
  w.deps = {
    sb: w.sb, env: w.env, now: () => w.now, tierOf: async id => { if (o.tierThrows) throw new Error("plans down"); return id === OWNER ? w.tier : "member"; }, isTest: async id => !!o.test && id === OWNER,
    ownerPublic: async id => { const u = db.t.users.find(x => x.id === id); return !!u && !u.banned_at && u.role !== "deleted"; }, indexability: async () => ({ indexable: o.indexable !== false }),
    connections: async () => ({ bluesky: true, instagram: false }), authorOf: async id => ({ id, name: "Ann Lee", username: "annlee", avatar_url: null }), membersPanel: () => ({ error: "members" }),
    indexNow: W.load("lib/indexNow.js").createQueue({ sb: w.sb, env: w.env, now: () => Date.parse(w.now), log: () => {}, fetch: async (u, b) => { sent.push(JSON.parse(b.body).urlList); return { status: o.bing || 200 }; }, setTimeout: () => ({ unref() {} }), clearTimeout: () => {} }),
    filers: { bluesky: file("bluesky"), mastodon: file("mastodon"), instagram: file("instagram"), facebook: file("facebook") }, payoutConnected: async () => o.payout !== false, resetSitemap: () => { w.resets++; }, log: { warn() {}, error() {}, log() {} }
  };
  w.lift = () => db.t.post_lifts.find(r => r.post_id === POST);
  w.notes = () => db.t.notifications || [];
  w.tick = at => { if (at) w.now = at; return L.signalLiftTick(w.deps); };
  return w;
}
const people = (from, n) => Array.from({ length: n }, (x, i) => uid(from + i));
const HUNDRED = { save: people(100, 25) };   // 25 saves x4 = 100
const minutes = n => new Date(Date.parse(NOW) + n * 60000).toISOString();

async function suite(W, check) {
  /* ── S: the score ── */
  let w = make(W, { acts: { like: [uid(100), uid(101)], save: [uid(100)], share: [uid(102)], comment: [uid(103), uid(103)] } });
  let s = await w.L.scoreOf(w.deps, w.db.t.posts[0]);
  check("S1 likes x1, saves x4, shares x5, comments x3", s.score === 2 + 4 + 5 + 3 && J(s.counts) === J({ likes: 2, saves: 1, shares: 1, comments: 1 }), J(s));
  check("S2 one of each action per person, and people counted once", s.people === 4, J(s));
  w = make(W, { acts: { share: [[uid(100), "2026-12-24"], [uid(100), "2026-12-25"]] } }); s = await w.L.scoreOf(w.deps, w.db.t.posts[0]);
  check("S3 two days of shares by one person are one share", s.score === 5 && s.counts.shares === 1, J(s));
  w = make(W, { acts: { like: [OWNER, uid(100)], save: [OWNER], comment: [OWNER], share: [OWNER] } }); s = await w.L.scoreOf(w.deps, w.db.t.posts[0]);
  check("S4 own taps never count, and are not called filtered", s.score === 1 && s.people === 1 && s.filtered.total === 0, J(s));
  const one = async (extra, users) => { const x = make(W, Object.assign({ acts: { like: [uid(100), uid(101)] }, users }, extra || {})); return x.L.scoreOf(x.deps, x.db.t.posts[0]); };
  const drops = async (label, extra, users) => { const r = await one(extra, users); check(label, r.score === 1 && r.filtered.likes === 1 && r.filtered.total === 1 && r.people === 1, J(r)); };
  const A = uid(100);
  await drops("S5 an account under 7 days old", null, { [A]: { created_at: ago(6.9) } });
  s = await one(null, { [A]: { created_at: ago(7) } }); check("S6 an account of 7 days counts", s.score === 2, J(s));
  await drops("S7 a banned account", null, { [A]: { banned_at: ago(1) } });
  await drops("S8 a deleted account", null, { [A]: { role: "deleted" } });
  await drops("S9 a paused account", { seed: { safety_pauses: [{ user_id: A, lifted_at: null }] } });
  s = await one({ seed: { safety_pauses: [{ user_id: A, lifted_at: ago(1) }] } }); check("S10 a pause that was lifted does not count against them", s.score === 2, J(s));
  await drops("S11 the same sign-up address as the owner", null, { [OWNER]: { signup_ip: "9.9.9.9" }, [A]: { signup_ip: "9.9.9.9" } });
  await drops("S12 an address the owner signed in from", { seed: { auth_sessions: [{ id: 1, user_id: OWNER, ip: "8.8.4.4" }, { id: 2, user_id: A, ip: "8.8.4.4" }] } });
  await drops("S13 the same browser (one push endpoint)", { seed: { push_subscriptions: [{ id: 1, user_id: OWNER, endpoint: "https://p/1" }, { id: 2, user_id: A, endpoint: "https://p/1" }] } });
  await drops("S14 someone the owner invited", { seed: { referrals: [{ referrer_id: OWNER, invitee_id: A }] } });
  await drops("S15 someone invited two steps down", { seed: { referrals: [{ referrer_id: OWNER, invitee_id: uid(77) }, { referrer_id: uid(77), invitee_id: A }] } });
  await drops("S16 the person who invited the owner", { seed: { referrals: [{ referrer_id: A, invitee_id: OWNER }] } });
  s = await one({ seed: { referrals: [{ referrer_id: uid(77), invitee_id: OWNER }, { referrer_id: uid(77), invitee_id: A }] } }); check("S17 another invitee of the same person is not linked", s.score === 2, J(s));
  await drops("S18 a test account", { acts: { like: ["53e6b330-d31c-4958-a10b-516397e7b9c9", uid(101)] } });   // the check account's own id, in the fake database only
  check("S19 no address is in the answer", !/signup_ip|endpoint|10\.1\./.test(J(s)));

  /* ── T: the tick ── */
  w = make(W, { acts: HUNDRED, env: { ENABLE_SIGNAL_LIFT: "TRUE" } }); let r = await w.tick();
  check("T1 off unless the switch is exactly true", r.skipped === "disabled" && !w.db.log.length, J(r));
  w = make(W, { acts: HUNDRED, pending: true }); r = await w.tick(); check("T2 does nothing before migration 242", r.skipped === "pending" && !w.db.writes().length, J(r));
  w = make(W, { acts: HUNDRED, settings: {} }); r = await w.tick(); const r2 = await w.tick();
  check("T3 one pass per quarter hour", !r.skipped && r2.skipped === "claimed", J([r, r2]));
  check("T4 100 crosses and is lifted once", w.db.t.post_lifts.length === 1 && w.lift().score === 100 && w.lift().lifted_at === NOW && !w.lift().unlifted_at, J(w.lift()));
  check("T5 Bing is told once, with the page's address", J(w.sent) === J([["https://bizforceai.net/p/" + POST]]) && !!w.lift().indexnow_at, J(w.sent));
  check("T6 one lifted notice that opens the page", w.notes().length === 1 && w.notes()[0].type === "signal_lift_lifted" && w.notes()[0].link === "/p/" + POST && w.notes()[0].user_id === OWNER && /Bing has been told, and it is in Google's sitemap\.$/.test(w.notes()[0].message), J(w.notes()));
  check("T7 the sitemap is rebuilt", w.resets > 0);
  await w.tick(minutes(15)); await w.tick(minutes(1500));
  check("T8 later passes lift, tell and notify nothing again", w.db.t.post_lifts.length === 1 && w.sent.length === 1 && w.notes().length === 1, J([w.sent, w.notes().length]));
  w = make(W, { acts: { save: people(100, 24), comment: [uid(200)] } }); await w.tick(); check("T9 99 does not cross", !w.db.t.post_lifts.length, J(w.db.t.post_lifts));
  w = make(W, { acts: HUNDRED, users: { [uid(100)]: { created_at: ago(1) } } }); await w.tick(); check("T10 the filtered score decides, not the counters", !w.db.t.post_lifts.length);
  w = make(W, { acts: HUNDRED }); await w.tick(); await w.tick(minutes(15));
  check("T11 master off: one qualifies notice, once, and no lift", w.notes().length === 1 && w.notes()[0].type === "signal_lift_qualifies" && w.notes()[0].link === "/settings.html#signal-lift" && !w.lift().lifted_at && !w.sent.length, J([w.notes(), w.lift()]));
  const never = async (label, o) => { const x = make(W, Object.assign({ acts: HUNDRED, settings: { cross: true, cross_platforms: ["bluesky"] } }, o)); await x.tick(); check(label, !x.db.t.post_lifts.length && !x.notes().length && !x.sent.length && !x.filed.length, J([x.db.t.post_lifts, x.notes()])); };
  await never("T12 never a followers-only post", { post: { audience: "followers" } });
  await never("T13 never a post that moderation hid", { post: { status: "hidden" } });
  await never("T14 never a post hidden in the moderation queue", { seed: { moderation_queue: [{ id: 1, object_type: "post", object_id: POST, state: "hidden" }] } });
  await never("T15 never a private account", { visibility: "private" });
  await never("T16 never a banned member", { users: { [OWNER]: { banned_at: ago(1) } } });
  await never("T17 never a paused member", { seed: { safety_pauses: [{ user_id: OWNER, lifted_at: null }] } });
  await never("T18 never a free member", { tier: "free" });
  await never("T19 never a test account", { test: true });
  await never("T20 never a post older than 7 days", { post: { published_at: ago(7.1) } });
  await never("T21 a plan that cannot be read lifts nothing", { tierThrows: true });
  w = make(W, { acts: HUNDRED, settings: {} }); w.db.failOn("moderation_queue", "select"); await w.tick(); check("T22 a moderation read that fails lifts nothing", !w.db.t.post_lifts.length);

  /* ── D: down and up ── */
  const lifted = o => [Object.assign({ post_id: POST, user_id: OWNER, score: 100, crossed_at: ago(3), lifted_at: ago(3), unlifted_at: null, indexnow_at: ago(3), crossposts: {} }, o || {})];
  const down = async (label, o) => { const x = make(W, Object.assign({ lifts: lifted(), settings: {} }, o)); await x.tick(); const set = await x.L.takenDownAmong(x.deps, [POST, POST2]); check(label, x.lift().unlifted_at === NOW && x.lift().lifted_at === ago(3) && set.has(POST) && !set.has(POST2) && x.sent.length === 1, J([x.lift(), x.sent])); return x; };
  w = await down("D1 master off takes the page down within a tick and tells Bing", { settings: { master: false } });
  await w.tick(minutes(15)); check("D2 Bing is told of it once", w.sent.length === 1);
  await down("D3 web off does the same", { settings: { web: false } });
  await down("D4 a post made private comes down", { post: { audience: "followers" } });
  await down("D5 a post whose Show in Google is off comes down", { post: { search_visible: false } });
  await down("D6 an account that lapsed comes down", { tier: "free" });
  w = make(W, { lifts: lifted(), settings: { shop: false, live: false, cross: false } }); await w.tick(); check("D7 turning off another setting leaves the page up", !w.lift().unlifted_at && !w.sent.length);
  w = make(W, { lifts: lifted({ unlifted_at: ago(1), indexnow_at: ago(1) }), settings: {} }); await w.tick(); check("D8 turned on again: up, told, no second notice", !w.lift().unlifted_at && w.sent.length === 1 && w.lift().indexnow_at === NOW && !w.notes().length, J(w.lift()));
  w = make(W, { lifts: lifted(), settings: { master: false }, bing: 500 }); await w.tick(); check("D9 a notice Bing refused is not recorded as told", w.lift().indexnow_at === ago(3));
  await w.tick(new Date(Date.parse(NOW) + DAY).toISOString()); check("D10 and is tried again the next day", w.sent.length === 2, w.sent.length);
  w = make(W, { acts: HUNDRED, settings: {}, sent: [{ url: "https://bizforceai.net/p/" + POST, sent_on: "2026-12-26" }] }); await w.tick(); check("D11 a page Bing heard of today counts as told on its first lift", !!w.lift().indexnow_at && !w.sent.length);
  w = make(W, { acts: HUNDRED, settings: {}, env: { ENABLE_INDEXNOW: "" } }); await w.tick(); check("D12 IndexNow off: lifted, not told, and the notice does not say Bing", !!w.lift().lifted_at && !w.lift().indexnow_at && !/Bing/.test(w.notes()[0].message), J(w.notes()));
  w = make(W, { lifts: lifted({ unlifted_at: ago(1) }), env: { ENABLE_SIGNAL_LIFT: "" } }); const none = await w.L.takenDownAmong(w.deps, [POST]); check("D13 the job off: nothing is read or taken down", none.size === 0 && !w.db.log.length);
  const P = W.load("lib/posts.js"), idx = taken => P.indexablePost({ tierOf: async () => "member", claims: null, takenDownAmong: taken === null ? undefined : async () => new Set(taken) }, post());
  check("D14 a page taken down is not indexable; any other is, as before", (await idx([POST])) === false && (await idx([])) === true && (await idx(null)) === true);

  /* ── X: cross-posting ── */
  const ALL = w.L.PLATFORMS;
  w = make(W, { acts: HUNDRED, settings: { cross: true, cross_platforms: ALL } }); await w.tick(); let c = w.lift().crossposts;
  check("X1 text goes to Bluesky, Mastodon and Facebook, with the link back", J(w.filed.map(f => f.platform).sort()) === J(["bluesky", "facebook", "mastodon"]) && w.filed.every(f => f.text === "Hello from the shop\n\nhttps://bizforceai.net/p/" + POST), J(w.filed));
  check("X2 the rest are skipped, each with its reason", ["instagram", "tiktok", "youtube"].every(k => c[k].state === "skipped" && c[k].reason.length > 20), J(c));
  check("X3 posted and waiting are told apart, and only posted ones are counted", c.bluesky.state === "posted" && c.facebook.state === "waiting" && / Cross-posted to 1 account\.$/.test(w.notes()[0].message), J([c, w.notes()]));
  await w.tick(minutes(15)); check("X4 nothing is posted twice", w.filed.length === 3);
  w = make(W, { acts: HUNDRED, settings: { cross: true, cross_platforms: ["mastodon"] } }); await w.tick(); check("X5 only the chosen platforms", J(w.filed.map(f => f.platform)) === J(["mastodon"]) && J(Object.keys(w.lift().crossposts)) === J(["mastodon"]));
  w = make(W, { acts: HUNDRED, settings: { cross: false, cross_platforms: ALL } }); await w.tick(); check("X6 cross off: none", !w.filed.length && J(w.lift().crossposts) === "{}");
  w = make(W, { lifts: lifted(), settings: { cross: true, cross_platforms: ALL } }); await w.tick(); check("X7 a post lifted over a day ago is not cross-posted", !w.filed.length);
  w = make(W, { acts: HUNDRED, settings: { cross: true, cross_platforms: ["instagram", "facebook"] }, post: { kind: "video" } }); await w.tick(); c = w.lift().crossposts; check("X8 a video post: Instagram and Facebook are skipped with the reason", !w.filed.length && c.instagram.state === "skipped" && c.facebook.state === "skipped", J(c));
  w = make(W, { acts: HUNDRED, settings: { cross: true, cross_platforms: ["instagram"] }, seed: { post_media: [{ post_id: POST, media_id: uid(31), idx: 1 }, { post_id: POST, media_id: uid(30), idx: 0 }] } }); await w.tick(); check("X9 a photo post goes to Instagram with its photos in order", w.filed.length === 1 && J(w.filed[0].x.photos) === J([uid(30), uid(31)]), J(w.filed));
  w = make(W, { acts: HUNDRED, fileFails: true, settings: { cross: true, cross_platforms: ["bluesky"] } }); await w.tick(); await w.tick(minutes(15)); check("X10 a failure is recorded and not retried", w.filed.length === 1 && w.lift().crossposts.bluesky.state === "failed");
  const long = w.L.composeText("word ".repeat(200), "https://bizforceai.net/p/" + POST, 300, t => t.length);
  check("X11 long words are cut to the limit and keep the link", long.length <= 300 && long.length > 280 && long.endsWith("...\n\nhttps://bizforceai.net/p/" + POST), long.length);
  const text = "Hello from the shop\n\nhttps://bizforceai.net/p/" + POST, len = t => t.length;
  const verify = async (o, who, t, id) => { const x = make(W, Object.assign({ lifts: lifted(), settings: {} }, o)); try { await x.L.verifySource(x.deps, who || OWNER, id || POST, t || text, 300, len); return "ok"; } catch (e) { return e.message; } };
  check("X12 the executors take a lift's own words", (await verify()) === "ok");
  const bad = [await verify({}, OTHER), await verify({}, OWNER, "Something else"), await verify({ post: { audience: "followers" } }), await verify({ lifts: [] }), await verify({}, OWNER, text, "nope"), await verify({ lifts: lifted({ lifted_at: null }) })];
  check("X13 and refuse another member's post, other words, a private post, and one never lifted", bad.every(m => m !== "ok"), J(bad));

  /* ── R: the reach route ── */
  w = make(W, { acts: { like: [A, uid(101)], save: [uid(101)] }, users: { [A]: { created_at: ago(1) } } });
  r = await w.L.reach(w.deps, OTHER, POST); check("R1 someone else gets nothing", r.status === 404 && r.body.score === undefined, J(r));
  r = await w.L.reach(w.deps, OWNER, "x"); check("R2 a bad id is a 404", r.status === 404);
  r = await w.L.reach(w.deps, OWNER, POST); check("R3 the owner gets the score, the counts, the people and the filtered", r.status === 200 && r.body.score === 5 && r.body.line === 100 && r.body.people === 1 && r.body.filtered.likes === 1 && r.body.lifted === false && !r.body.steps.page.done && !r.body.steps.bing.done && !r.body.steps.google.done && !r.body.steps.cross.on && r.body.preview.url === "bizforceai.net/p/" + POST, J(r.body));
  check("R4 there are no invented results", r.body.results === null);
  w = make(W, { lifts: lifted({ crossposts: { bluesky: { state: "posted" } } }), settings: { cross: true } }); r = await w.L.reach(w.deps, OWNER, POST);
  check("R5 a lifted post: where it went", r.body.lifted && r.body.steps.page.done && r.body.steps.page.url === "bizforceai.net/p/" + POST && r.body.steps.bing.done && r.body.steps.google.done && J(r.body.steps.cross) === J({ on: true, platforms: [{ platform: "bluesky", state: "posted", reason: null }] }) && !!r.body.preview.title, J(r.body));
  w = make(W, { lifts: lifted({ indexnow_at: null }), settings: {} }); r = await w.L.reach(w.deps, OWNER, POST); check("R6 Bing is not ticked until it was told", r.body.steps.bing.done === false && r.body.steps.page.done === true);
  w = make(W, { acts: { like: [uid(101)] }, pending: true }); r = await w.L.reach(w.deps, OWNER, POST); check("R7 before 242 the score still answers", r.status === 200 && r.body.score === 1 && r.body.ready === false);

  /* ── G: the settings routes ── */
  w = make(W, {}); r = await w.L.getSettings(w.deps, OWNER);
  check("G1 off by default, the four parts as migration 242 has them", r.body.master === false && r.body.web && r.body.shop && r.body.live && r.body.cross === false && r.body.ready && r.body.paid && r.body.connected.bluesky === true && r.body.connected.mastodon === false && r.body.connected.instagram === false, J(r.body));
  w = make(W, { tier: "free" }); r = await w.L.putSettings(w.deps, OWNER, { master: true }); check("G2 a free member cannot turn it on", r.status === 402 && !w.db.writes().length && (await w.L.getSettings(w.deps, OWNER)).body.paid === false, J(r));
  w = make(W, {}); for (const b of [{}, { master: "yes" }, { cross_platforms: ["myspace"] }, { cross_platforms: "tiktok" }, null]) { r = await w.L.putSettings(w.deps, OWNER, b); check("G3 refused: " + J(b), r.status === 400 && !w.db.writes().length, J(r)); }
  w = make(W, { pending: true }); r = await w.L.putSettings(w.deps, OWNER, { master: true }); check("G4 before 242: 503 that says so", r.status === 503 && /not ready/.test(r.body.error), J(r));
  w = make(W, { lifts: lifted({ lifted_at: null, indexnow_at: null }) }); r = await w.L.putSettings(w.deps, OWNER, { master: true });
  check("G5 turning it on lifts what already crossed, at once", r.status === 200 && r.body.master === true && r.body.lifted === 1 && r.body.told === 1 && !!w.lift().lifted_at && !w.filed.length, J(r.body));
  r = await w.L.putSettings(w.deps, OWNER, { web: false }); check("G6 one switch changes only itself, and web off is applied at once", r.body.master === true && r.body.web === false && r.body.shop === true && !!w.lift().unlifted_at, J(r.body));
  w = make(W, { lifts: lifted({ lifted_at: null }), env: { ENABLE_SIGNAL_LIFT: "" } }); r = await w.L.putSettings(w.deps, OWNER, { master: true }); check("G7 with the job off the choice is saved and nothing is lifted", r.status === 200 && r.body.available === false && !w.lift().lifted_at);
  w = make(W, {}); r = await w.L.putSettings(w.deps, OWNER, { cross: true, cross_platforms: ["mastodon", "bluesky", "bluesky"] }); check("G8 the platforms are kept once each", J(w.db.t.signal_lift_settings[0].cross_platforms) === J(["bluesky", "mastodon"]));

  /* ── V: Lives ── */
  const LIVE = uid(8001), live = o => ({ live_streams: [Object.assign({ id: LIVE, host_id: OWNER, title: "Launch </script> day", audience: "public", state: "live", started_at: ago(0.01), t0: ago(0.01), ended_at: null, cover_url: "https://media.test/c.jpg" }, o || {})] });
  const lv = async o => { const x = make(W, Object.assign({ lifts: lifted(), settings: {}, seed: live() }, o)); const v = await x.L.livePage(x.deps, LIVE); return { v, html: x.L.renderLivePage(v), urls: await x.L.liveUrls(x.deps) }; };
  let l = await lv(); const m = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(l.html), ld = m && JSON.parse(m[1]);
  check("V1 while live: the live broadcast data", !!ld && ld["@type"] === "VideoObject" && ld.publication["@type"] === "BroadcastEvent" && ld.publication.isLiveBroadcast === true && ld.publication.startDate === ago(0.01) && ld.thumbnailUrl[0] === "https://media.test/c.jpg", m && m[1]);
  check("V2 indexable, canonical, listed, and it links to the Live", /content="index, follow"/.test(l.html) && l.html.indexOf('<link rel="canonical" href="https://bizforceai.net/live/' + LIVE) !== -1 && l.urls.length === 1 && l.html.indexOf("/home.html?live=" + LIVE) !== -1);
  check("V3 the member's words cannot end the script", (l.html.match(/<\/script>/g) || []).length === 2);
  l = await lv({ seed: live({ state: "ended", ended_at: NOW }) }); check("V4 when the Live ends the data goes and the page is noindex", l.v.state === "ended" && !/ld\+json|index, follow/.test(l.html) && /content="noindex"/.test(l.html) && !l.urls.length);
  for (const [k, o] of [["live off", { settings: { live: false } }], ["master off", { settings: { master: false } }], ["nothing lifted", { lifts: [] }], ["a followers' Live", { seed: live({ audience: "followers" }) }], ["a free member", { tier: "free" }], ["a private account", { visibility: "private" }], ["the job off", { env: { ENABLE_SIGNAL_LIFT: "" } }], ["a hidden Live", { seed: Object.assign({ moderation_queue: [{ id: 1, object_type: "live", object_id: LIVE, state: "removed" }] }, live()) }]]) { l = await lv(o); check("V5 no page and no data: " + k, l.v === null && !/ld\+json/.test(l.html) && !l.urls.length, J(l.v)); }

  /* ── F: the shopping feed ── */
  const item = (n, o) => Object.assign({ id: uid(n), slug: "item-" + n, title: "Mug & bowl", description: "A <good> mug", media: [{ url: "https://media.test/m.jpg" }], price_usd: 1250, stock: 3, listing_kind: "product", status: "active", seller_id: OWNER, created_at: ago(5), paused_for_debt: false }, o || {});
  const feed = async (list, o) => { const x = make(W, Object.assign({ settings: {}, env: { MARKET_DOLLARS_ENABLED: "true" }, seed: { marketplace_listings: list } }, o)); return { items: await x.L.shopItems(x.deps), x }; };
  let f = await feed([item(7001), item(7002, { price_usd: null }), item(7003, { price_usd: 0 }), item(7004, { listing_kind: "service" }), item(7005, { media: [] }), item(7006, { status: "draft" }), item(7007, { paused_for_debt: true }), item(7008, { created_at: "2026-10-01T00:00:00.000Z" }), item(7009, { stock: 0 }), item(7010, { stock: null })]);
  check("F1 only listings with a dollar price and an image", J(f.items.map(i => i.id)) === J([uid(7001), uid(7009), uid(7010)]), J(f.items.map(i => i.id)));
  const xml = f.x.L.shopXml(f.items);
  check("F2 price in dollars, stock, image and star rating", xml.indexOf("<g:price>12.50 USD</g:price>") !== -1 && xml.indexOf("<g:quantity>3</g:quantity>") !== -1 && xml.indexOf("<g:image_link>https://media.test/m.jpg</g:image_link>") !== -1 && xml.indexOf("<bf:star_rating>4.8</bf:star_rating>") !== -1 && xml.indexOf("<bf:review_count>4</bf:review_count>") !== -1, xml);
  check("F3 out of stock is said, and no limit is in stock", (xml.match(/>out_of_stock</g) || []).length === 1 && (xml.match(/>in_stock</g) || []).length === 2);
  check("F4 the words are escaped", xml.indexOf("Mug &amp; bowl") !== -1 && xml.indexOf("<good>") === -1);
  for (const [k, o] of [["dollars off", { env: {} }], ["shop off", { settings: { shop: false } }], ["master off", { settings: { master: false } }], ["no payout account", { payout: false }], ["a free member", { tier: "free" }], ["not indexable", { indexable: false }], ["hidden", { seed: { marketplace_listings: [item(7001)], moderation_queue: [{ id: 1, object_type: "listing", object_id: uid(7001), state: "hidden" }] } }], ["the job off", { env: { MARKET_DOLLARS_ENABLED: "true", ENABLE_SIGNAL_LIFT: "" } }]]) { f = await feed([item(7001)], o); check("F5 nothing: " + k, f.items.length === 0, J(f.items)); }

  /* ── W: the wiring ── */
  const srv = W.text(SRV), filersSrc = srv.slice(srv.indexOf("function signalLiftFilers() {"), srv.indexOf("function signalLiftTick() {"));
  const run = async (automatic, claims, exec) => {
    const db = memDb({}, { now: () => NOW }), ran = [], gates = [];
    const ctx = { require: n => W.load(n.replace("./", "") + ".js"), supabase: db.client, nowIso: () => NOW, safeText: (v, n) => String(v || "").slice(0, n), recordGateDecision: (...a) => gates.push(a), GRAPHEME_SEGMENTER: {}, BLUESKY_UNCOUNTABLE: { error: "no" }, BLUESKY_MAX_GRAPHEMES: 300, countGraphemes: len,
      blueskyPostingAccount: async (id, role) => ({ kind: role ? "platform" : exec === "none" ? "none" : "member" }), blueskyPostsAs: () => ({ kind: "member", automatic }), blueskyClaimsRefusal: () => claims, executePublishSocialPost: "BSKY", autoExecuteFiledProposal: async (p, e) => { ran.push([p, e]); return { ok: exec !== "fails", error: "refused" }; } };
    vm.createContext(ctx); vm.runInContext(filersSrc + "\nthis.f = signalLiftFilers();", ctx);
    const out = await ctx.f.bluesky({ userId: OWNER, postId: POST, compose: () => text }); return { out, db, ran, gates };
  };
  let g = await run(true, null); const prop = (g.db.t.agent_proposals || [])[0] || {};
  check("W1 automatic on: filed through the proposals and posted by the same executor", g.out.state === "posted" && g.ran.length === 1 && g.ran[0][1] === "BSKY" && prop.payload.lift_post_id === POST && prop.payload.text === text && !("source_task_id" in prop.payload) && g.db.t.social_post_drafts[0].proposal_id === prop.id, J([g.out, prop]));
  g = await run(false, null); check("W2 automatic off: it waits for approval", g.out.state === "waiting" && !g.ran.length && g.db.t.agent_proposals.length === 1, J(g.out));
  g = await run(true, { error: "A claim we cannot post." }); check("W3 the claims screen stands", g.out.state === "skipped" && !(g.db.t.agent_proposals || []).length && !g.ran.length, J(g.out));
  g = await run(true, null, "none"); check("W4 not connected: skipped, nothing filed", g.out.state === "skipped" && !(g.db.t.agent_proposals || []).length, J(g.out));
  g = await run(true, null, "fails"); check("W5 a refused post is failed, not posted", g.out.state === "failed", J(g.out));
  const count = (t, x) => t.split(x).length - 1;
  check("W6 both executors hold a lift to its post, and only a lift skips the source run", count(srv, "if (payload.lift_post_id !== undefined) {") === 2 && count(srv, "require(\"./lib/signalLift\").verifySource(signalLiftPostDeps(), ownerId, payload.lift_post_id, text,") === 2);
  check("W7 the three member routes need sign-in", ['app.get("/api/signal-lift", requireAuth,', 'app.put("/api/signal-lift", requireAuth,', 'app.get("/api/posts/:id/reach", requireAuth,'].every(x => count(srv, x) === 1));
  check("W8 the cron is behind the switch, every 15 minutes", /if \(process\.env\.ENABLE_SIGNAL_LIFT === "true"\) \{\n    cron\.schedule\("\*\/15 \* \* \* \*", function \(\) \{\n      signalLiftTick\(\)/.test(srv));

  { const at = srv.indexOf("let postSitemapCache = { xml: null, at: 0 };"), end = srv.indexOf("\n});", at) + 4; let handler = null;
    const x = make(W, { lifts: [{ post_id: POST, user_id: OWNER, score: 100, crossed_at: ago(3), lifted_at: ago(3), unlifted_at: ago(1), indexnow_at: null, crossposts: {} }], settings: {}, posts: [post({ id: POST2 })], seed: live() });
    const ctx = { console, require: n => W.load(n.replace("./", "") + ".js"), postPageLimiter: null, supabase: x.sb, BLOG_SITEMAP_CACHE_MS: 0, supportLinks: W.load("lib/supportLinks.js"), publicOwnersAmong: async ids => new Set(ids), signalLiftDeps: () => x.deps,
      postDeps: () => ({ sb: x.sb, tierOf: async () => "member", ownerPublic: async () => true, takenDownAmong: ids => x.L.takenDownAmong(x.deps, ids) }), app: { get: (p, l2, h) => { if (p === "/api/sitemap/posts.xml") handler = h; } } };
    vm.createContext(ctx); vm.runInContext(srv.slice(at, end), ctx);
    let body = ""; const res = { status: () => res, set: () => res, type: () => res, send: t => { body = String(t); return res; } }; await handler({ params: {}, query: {}, headers: {} }, res);
    const locs = (body.match(/<loc>[^<]*/g) || []).map(t => t.slice(5));
    check("W9 the posts sitemap: a post that is up, not one taken down, and the Live that is on", J(locs) === J(["https://bizforceai.net/p/" + POST2, "https://bizforceai.net/live/" + LIVE]) && /<\/urlset>\n$/.test(body) && body.split("</urlset>").length === 2, body); }

  /* ── M: migration 242 and the lists ── */
  const sql = W.text(MIG), code = sql.replace(/--[^\n]*/g, "");
  check("M1 both tables, row level security on, every grant revoked, no policy", /signal_lift_settings/.test(code) && /post_lifts/.test(code) && (code.match(/ENABLE ROW LEVEL SECURITY/gi) || []).length === 2 && (code.match(/REVOKE ALL/gi) || []).length === 2 && !/CREATE POLICY/i.test(code));
  check("M2 the platforms and the defaults match the library", w.L.PLATFORMS.every(p => code.indexOf("'" + p + "'") !== -1) && /master\s+boolean\s+NOT NULL DEFAULT false/i.test(code) && ["web", "shop", "live"].every(k => new RegExp(k + "\\s+boolean\\s+NOT NULL DEFAULT true").test(code)) && /"cross"\s+boolean\s+NOT NULL DEFAULT false/.test(code));
  check("M3 its last part only reads", code.trim().split(";").filter(s => /UNION ALL/.test(s)).length === 1 && /^\s*SELECT /.test(code.trim().split(";").slice(-2)[0]) && !/\b(DROP (?!CONSTRAINT IF EXISTS)|DELETE FROM|TRUNCATE)/i.test(code));
  for (const t of ["signal_lift_settings", "post_lifts"]) check("M4 " + t + " is backed up, checked and in Your data", ["lib/backup.js", "lib/schemaCheck.js", "lib/yourData.js"].every(p => W.text(p).indexOf('"' + t + '"') !== -1));
}

const L_ = (a, b) => [[LIB, a, b]];
const MUTATIONS = {
  "weights": L_("saves: 4, shares: 5", "saves: 5, shares: 4"),
  "own-taps": L_("id && id !== post.author_id", "id"),
  "young": L_(': !(nowMs - Date.parse(u.created_at) >= YOUNG_MS) ? "young" : null', ": null"),
  "young-edge": L_(">= YOUNG_MS", "> YOUNG_MS"),
  "banned": L_('u.banned_at ? "banned" : ', ""),
  "paused": L_('paused.has(id) ? "paused" : ', ""),
  "test-account": L_('test ? "test"', 'false ? "test"'),
  "ip": L_("share(ips[ownerId], ips[id]) || ", ""),
  "sessions": L_("sessions.forEach(s => add(ips, s.user_id, s.ip));", ""),
  "device": L_(" || share(devices[ownerId], devices[id])", ""),
  "referral": L_("line.has(id) || ", ""),
  "referral-depth": L_("level.forEach(id => line.add(id));", "level.forEach(id => line.add(id)); level = [];"),
  "line": L_("if (s.score < LINE) continue;", ""),
  "switch": L_('env.ENABLE_SIGNAL_LIFT === "true"', "!!env.ENABLE_SIGNAL_LIFT"),
  "claim": L_('now: new Date(nowOf(deps)), log: say }))) return { skipped: "claimed" };', 'now: new Date(nowOf(deps)), log: say }))) {}'),
  "private-post": L_('if (post.audience !== "public") return "private_post";', "").concat([[LIB, '.eq("status", "published").eq("audience", "public").gte("published_at"', '.eq("status", "published").gte("published_at"']]),
  "hidden-post": L_('if ((await hiddenIds(deps, "post", [post.id])).has(post.id)) return "hidden";', ""),
  "private-account": L_('if (v && v !== "public") why = "private_account";', 'if (false) why = "x";'),
  "owner-banned": L_("if ((await deps.ownerPublic(userId)) !== true)", "if (false)"),
  "owner-paused": L_('if (ps.some(x => !x.lifted_at)) why = "paused";', 'if (false) why = "x";'),
  "free-member": L_('else if ((await deps.tierOf(userId)) !== "member") why = "not_paid";', ""),
  "test-owner": L_('if (await deps.isTest(userId)) why = "test_account";', 'if (false) why = "x";'),
  "window": L_('.gte("published_at", since)', ""),
  "notice-off": L_("if (!setting(post.author_id).master) {", "if (false) {"),
  "master-ignored": L_("const ok = s.master && ", "const ok = "),
  "web-ignored": L_("const show = ok && s.web && ", "const show = ok && "),
  "search-visible": L_(" && post.search_visible === true;", ";"),
  "down-not-told": L_("Date.parse(r.indexnow_at) < Date.parse(r.unlifted_at)", "false"),
  "told-when-refused": L_("if (r && (r.status === 200 || r.status === 202)) fresh.forEach", "fresh.forEach"),
  "told-today": L_("if (already.has(u) && upNow.has(u)) told.add(u);", ""),
  "takedown-list": L_(".filter(r => r.unlifted_at).map(r => r.post_id)", ".map(r => r.post_id).filter(() => false)"),
  "takedown-page": [["lib/posts.js", "return !(deps.takenDownAmong && (await deps.takenDownAmong([post.id])).has(post.id));", "return true;"]],
  "sitemap-kept": L_("if (deps.resetSitemap) deps.resetSitemap();", ""),
  "cross-off": L_("if (!s.cross || ", "if ("),
  "cross-window": L_(" || Date.parse(nowOf(deps)) - Date.parse(row.lifted_at) > CROSS_WINDOW_MS", ""),
  "cross-twice": L_("if (done[platform]) continue;", ""),
  "cross-video": L_('if (platform === "facebook" && video) return', "if (false) return"),
  "cross-count": L_('cross[k].state === "posted").length', "cross[k]).length"),
  "link-back": L_('return words + "\\n\\n" + url;\n  const chars', "return words;\n  const chars"),
  "verify-owner": L_("if (!post || post.author_id !== ownerId) throw", "if (!post) throw"),
  "verify-text": L_("if (composeText(post.body, PP.postUrl(post.id), max, count) !== text) throw", "if (false) throw"),
  "verify-eligible": L_("if (why) throw new Error(", "if (false) throw new Error("),
  "reach-owner": L_("if (!post || post.author_id !== userId || ", "if (!post || "),
  "bing-ticked": L_("bing: { done: !!(up && row.indexnow_at) }", "bing: { done: up }"),
  "paid-put": L_('if ((await deps.tierOf(userId)) !== "member") return { status: 402, body: deps.membersPanel() };', ""),
  "put-applies": L_("moved = await reconcile(deps, { userId });", "moved = null;"),
  "live-ended": L_('if (s.state !== "live" || !s.t0) return { state: "ended" };', ""),
  "live-setting": L_("!s.settings.master || !s.settings.live", "!s.settings.master"),
  "live-audience": L_('s.audience !== "public" || ', ""),
  "live-unlifted-host": L_("return !!(r.data || []).length && ", "return "),
  "feed-price": L_("l.price_usd > 0 && ", ""),
  "feed-legacy": L_('.gte("created_at", DOLLARS_SINCE)', ""),
  "feed-payout": L_(" || (await deps.payoutConnected(s.user_id)) !== true", ""),
  "feed-shop": L_('.eq("master", true).eq("shop", true)', '.eq("master", true)'),
  "feed-stock": L_('i.stock === 0 ? "out_of_stock" : "in_stock"', '"in_stock"'),
  "sitemap-takedown": [[SRV, "deps.takenDownAmong = async function () { return down; };", "deps.takenDownAmong = async function () { return new Set(); };"]],
  "sitemap-lives": [[SRV, "if (lives.length) postSitemapCache.xml =", "if (false) postSitemapCache.xml ="]],
  "filer-claims": [[SRV, "    if (claims) {\n      recordGateDecision(userId, \"social_post\", \"post:\" + postId", "    if (false) {\n      recordGateDecision(userId, \"social_post\", \"post:\" + postId"]],
  "filer-automatic": [[SRV, 'if (postsAs.automatic !== true) return { state: "waiting", reason: "Waiting for your approval." };', ""]]
};
main("Signal Lift", MUTATIONS, suite);
