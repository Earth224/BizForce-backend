"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkSellerMessage.js — CB1B (Nov 28 2026), the owner's choice A, verbatim:
   "Let free accounts start a conversation with a seller about a listing (only
   from a listing, rate-limited)."

   S  lib/sellerMessage.js: the rule, its numbers and its sentences.
   R  POST /api/messages, run from server.js text in a vm over a fake database
      (scripts/_p21Harness.js): a free account with a listing works; without a
      listing, to someone who is not the seller, to a pending, sold or hidden
      listing, a seller whose pages are not public, an unconfirmed email, a
      block, over either limit: each refused, nothing written; a reply inside
      the conversation works, a reply in any other conversation is refused; the
      first message is screened like any message; a member is unchanged.
   G  GET /api/messages/:userId says which listing it is about, to both people.
   F  the frontend: one helper (bf-access.js messageSellerUrl) used by the Buy
      sheet, the Market and garage sale cards, Home's Ask and the listing page;
      the Inbox sends the listing and shows it at the top.
   M  migration 210 and the lists a new table must be in.
   Nothing here touches the live database or the network.
   ══════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");

const SERVER = "@server.js", LIB = "@lib/sellerMessage.js", MIG = "@supabase/migrations/210_listing_conversations.sql";
const BACKUP = "@lib/backup.js", YOURDATA = "@lib/yourData.js", SCHEMA = "@lib/schemaCheck.js";
const ACCESS = "scripts/bf-access.js", HOME = "scripts/bf-home-tabs.js", INBOX = "inbox.html", MARKET = "marketplace.html", GARAGE = "garage-sale.html", LISTING = "listing.html";

const MUTATIONS = {
  "no-listing-start": [[LIB, "  if (!L.given) return { ok: false, status: 403, body: null, membersOnly: true };", "  if (!L.given) return { ok: true, record: null };"]],
  "not-seller-allowed": [[LIB, "  if (L.row.seller_id !== f.receiverId) return refuse(403, \"not_the_seller\", MESSAGES.not_the_seller);\n", ""]],
  "pending-allowed": [[LIB, "  if (L.bad || !L.row || L.isPublic !== true || L.row.status !== \"active\") return refuse(", "  if (L.bad || !L.row || L.isPublic !== true) return refuse("]],
  "unverified-allowed": [[LIB, "  if (!f.verified) return { ok: false, status: 403, body: null, unverified: true };", ""]],
  "daily-limit-off": [[LIB, "  if (!(f.newInDay < FREE_NEW_PER_DAY)) return refuse(", "  if (false) return refuse("]],
  "hourly-limit-off": [[LIB, "  if (!(f.sentInHour < FREE_PER_HOUR)) return refuse(", "  if (false) return refuse("]],
  "reply-anywhere": [[LIB, ".eq(\"buyer_id\", buyerId).eq(\"seller_id\", sellerId).maybeSingle();", ".eq(\"buyer_id\", buyerId).maybeSingle();"]],
  "member-limited": [[LIB, "  if (f.tier === \"member\") return { ok: true, record: listingFits ? \"name\" : null };\n", ""]],
  "member-names-any-listing": [[LIB, " && L.row.status === \"active\" && L.row.seller_id === f.receiverId);", " && L.row.status === \"active\");"]],
  "hidden-listing-allowed": [[SERVER, "        !(await require(\"./lib/safety\").hiddenAmong(supabase, \"listing\", [sellerFacts.listing.row.id])).has(sellerFacts.listing.row.id));", "        true);"]],
  "unpublic-seller-allowed": [[SERVER, "sellerFacts.listing.row && await ownerPagePublic(sellerFacts.listing.row.seller_id) &&", "sellerFacts.listing.row &&"]],
  "start-not-recorded": [[SERVER, "      try { await require(\"./lib/sellerMessage\").recordStart(supabase, req.user.id, receiverId, sellerAsk.id, nowIso()); }", "      try { }"]],
  "missing-table-start": [[SERVER, "    if (sellerRule.record === \"start\" && sellerTableMissing) {\n", "    if (false) {\n"]],
  "about-dropped": [[SERVER, "    if (!cursor.before) threadAnswer.about = await require(\"./lib/sellerMessage\").aboutFor(supabase, req.user.id, otherUserId);\n", ""]],
  "inbox-no-listing": [[INBOX, "  if (ask) body.listing_id = ask.listing_id;   // NAMED (Nov 28 2026, CB1B)\n", ""]],
  "inbox-free-blocked": [[INBOX, " && !askFor(otherId) && !state.about;", ";"]],
  "inbox-no-about": [[INBOX, "  html += aboutHtml();   // NAMED (Nov 28 2026, CB1B): the listing it is about, at the top\n", ""]],
  "buy-sheet-no-listing": [[ACCESS, "messageSellerUrl(seller, listingOf(btn))", "messageSellerUrl(seller, null)"]],
  "card-message-members-only": [[ACCESS, "  var MEMBER_ACTIONS = [\".create-btn\", \"a.bf-create-opt.is-members\", \"#pfsMessage\", \"#sfMessage\", \"[data-members-only]\"];", "  var MEMBER_ACTIONS = [\".create-btn\", \"a.bf-create-opt.is-members\", \"#pfsMessage\", \".btn-message\", \"#sfMessage\", \"[data-members-only]\"];"]],
  "home-ask-members-only": [[HOME, "data-mact=\"ask\" aria-label=\"Ask the seller\"", "data-mact=\"ask\" data-members-only aria-label=\"Ask the seller\""]],
  "home-ask-no-listing": [[HOME, "(safeUrl(l.link) || \"/listing/\" + l.id), listing_id: l.id }", "(safeUrl(l.link) || \"/listing/\" + l.id) }"]],
  "market-message-no-listing": [[MARKET, "window.bfAccess.messageSellerUrl(sellerId, id))", "window.bfAccess.messageSellerUrl(sellerId, null))"]],
  "garage-message-old": [[GARAGE, "window.location.href = (window.bfAccess && window.bfAccess.messageSellerUrl && window.bfAccess.messageSellerUrl(sellerId, id)) || ", "window.location.href = \"messages.html?to=\" + sellerId || "]],
  "listing-buy-no-id": [[LISTING, " + (listing.id ? ' data-listing-id=\"' + escapeHtml(listing.id) + '\"' : \"\")", ""]],
  "listing-no-access": [[LISTING, "<script src=\"/scripts/bf-access.js\" defer></script>\n", ""]],   // NAMED (Nov 28 2026, CB1B): the page's Buy sheet needs bf-access.js
  "helper-any-listing": [[ACCESS, "(typeof listing === \"string\" && UUID_RE.test(listing) ? ", "(listing ? "]],
  "rls-off": [[MIG, "ALTER TABLE public.listing_conversations ENABLE ROW LEVEL SECURITY;\n", ""]]
};

const T = H.setup(__filename, MUTATIONS, [SERVER, LIB, MIG, BACKUP, YOURDATA, SCHEMA, ACCESS, HOME, INBOX, MARKET, GARAGE, LISTING]);
const { FILES, check, has, J } = T;
const SRC = FILES[SERVER] || "";
const ME = "11111111-1111-4111-8111-111111111111", SELLER = "22222222-2222-4222-8222-222222222222", THIRD = "33333333-3333-4333-8333-333333333333";
const L1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", L3 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const FREE_PLAN = { active: false, plan: null, inactive_reason: "no_subscription" };
const MEMBER_PLAN = { active: true, plan: "all_access", inactive_reason: null };
const MISSING = { code: "42P01", message: "relation \"public.listing_conversations\" does not exist" };

/* A fake database for one request. o: listings (id -> row), hidden (listing ids), blocked, pairs ([{buyer_id, seller_id, listing_id}]),
   sentInHour, newInDay, theyWrote (ids that messaged ME first), missing (no listing_conversations table). */
function db(o) {
  o = Object.assign({ listings: {}, hidden: [], blocked: false, pairs: [], sentInHour: 0, newInDay: 0, theyWrote: [], missing: false }, o || {});
  const d = H.fakeDb((table, q) => {
    const eq = (c) => H.filterVal(q, "eq", c);
    if (table === "users") return { data: [SELLER, THIRD].indexOf(eq("id")) !== -1 ? { id: eq("id") } : null, error: null };
    if (table === "member_blocks") return { data: o.blocked ? [{ blocker_id: SELLER, blocked_id: ME }] : [], error: null };
    if (table === "moderation_queue") return { data: o.hidden.map(id => ({ object_type: "listing", object_id: id, state: "hidden" })), error: null };
    if (table === "marketplace_listings") return { data: o.listings[eq("id")] || null, error: null };
    if (table === "listing_conversations") {
      if (o.missing) return { data: null, error: MISSING, count: null };
      if (q.op !== "select") return { data: null, error: null };
      if (q.head) return { data: null, error: null, count: o.newInDay };
      if (H.filterVal(q, "or") !== undefined) {
        const or = String(H.filterVal(q, "or"));
        return { data: o.pairs.filter(p => or.indexOf("buyer_id.eq." + p.buyer_id + ",seller_id.eq." + p.seller_id) !== -1), error: null };
      }
      const row = o.pairs.find(p => p.buyer_id === eq("buyer_id") && (eq("seller_id") === undefined || p.seller_id === eq("seller_id")));
      return { data: row || null, error: null };
    }
    if (table === "messages") {
      if (q.op === "insert") return { data: Object.assign({ id: "m-1" }, q.payload), error: null };
      if (q.head) return { data: null, error: null, count: o.sentInHour };
      if (eq("receiver_id") === ME) return { data: o.theyWrote.indexOf(eq("sender_id")) !== -1 ? [{ id: "m-0" }] : [], error: null };
      return { data: [], error: null };
    }
    return { data: null, error: null };
  });
  d.writes = () => d.log.filter(q => q.op !== "select" && (q.table === "messages" || q.table === "listing_conversations" || q.table === "notifications"));
  d.reads = (t) => d.log.filter(q => q.table === t);
  return d;
}
function send(plan, d, body, user, sellerPublic) {
  const fn = H.route(SRC, "post", "/api/messages", { supabase: d.client, safeText: (v, n) => (v == null ? "" : String(v).slice(0, n)),
    getUserPlan: async () => plan, ownerPagePublic: async () => sellerPublic !== false }, T.libRequire);
  return fn ? fn({ body: body, user: user || { id: ME, email_verified_at: "2026-10-01T10:00:00.000Z" } }) : Promise.resolve({ status: "no route" });
}
function thread(d, me, other, query) {
  const fn = H.route(SRC, "get", "/api/messages/:userId", { supabase: d.client }, T.libRequire);
  return fn ? fn({ params: { userId: other }, query: query || {}, user: { id: me, email_verified_at: "2026-10-01T10:00:00.000Z" } }) : Promise.resolve({ status: "no route" });
}
const active = (id, seller, extra) => Object.assign({ id: id, title: "Blue lamp", status: "active", seller_id: seller }, extra || {});
const inserted = (d, t) => d.log.filter(q => q.table === t && q.op === "insert").map(q => q.payload);

(async () => {
  /* ══ S ══ */
  console.log("\n══ S. lib/sellerMessage.js ══");
  const SM = T.libRequire("./lib/sellerMessage");
  check("S1. the numbers: 5 new seller conversations in 24 hours, 20 messages an hour, the table listing_conversations",
    SM.FREE_NEW_PER_DAY === 5 && SM.FREE_PER_HOUR === 20 && SM.TABLE === "listing_conversations", J([SM.FREE_NEW_PER_DAY, SM.FREE_PER_HOUR, SM.TABLE]));
  check("S2. each refusal is one sentence that ends \"Nothing was sent.\" and names the numbers it applies",
    Object.keys(SM.MESSAGES).length === 5 && Object.keys(SM.MESSAGES).every(k => /Nothing was sent\.$/.test(SM.MESSAGES[k])) &&
    /\b5 conversations with sellers in 24 hours\b/.test(SM.MESSAGES.new_per_day) && /\b20 messages an hour\b/.test(SM.MESSAGES.per_hour), J(SM.MESSAGES));
  check("S3. listing_id: none is null, an id is lower-cased, anything else is bad",
    SM.listingIdOf({}) === null && SM.listingIdOf({ listing_id: "" }) === null && J(SM.listingIdOf({ listing_id: L1.toUpperCase() })) === J({ id: L1 }) &&
    J(SM.listingIdOf({ listing_id: "x" })) === J({ bad: true }) && J(SM.listingIdOf({ listing_id: 5 })) === J({ bad: true }));
  check("S4. a missing table is told apart from any other read error (42P01, PGRST205)",
    SM.tableMissing(MISSING) && SM.tableMissing({ code: "PGRST205", message: "Could not find the table" }) && !SM.tableMissing({ code: "57014", message: "timeout" }));

  /* ══ R ══ */
  console.log("\n══ R. POST /api/messages ══");
  const okDb = () => db({ listings: { [L1]: active(L1, SELLER), [L3]: active(L3, THIRD) } });
  let d = okDb(), r = await send(FREE_PLAN, d, { receiver_id: SELLER, content: "Is the lamp still for sale?", listing_id: L1 });
  const conv = inserted(d, "listing_conversations"), msg = inserted(d, "messages");
  const convAt = d.log.findIndex(q => q.table === "listing_conversations" && q.op === "insert"), msgAt = d.log.findIndex(q => q.table === "messages" && q.op === "insert");
  check("R1. a free account starts a conversation with the seller from their active listing: 201, the message is written",
    r.status === 201 && msg.length === 1 && msg[0].sender_id === ME && msg[0].receiver_id === SELLER && msg[0].content === "Is the lamp still for sale?", J([r.status, r.body, msg]));
  check("R2. ...the conversation names the listing (buyer, seller, listing), written BEFORE the message, so a failure sends nothing",
    conv.length === 1 && conv[0].buyer_id === ME && conv[0].seller_id === SELLER && conv[0].listing_id === L1 && convAt !== -1 && convAt < msgAt, J([conv, convAt, msgAt]));
  check("R3. ...and the seller is told as for any message (the notice)", inserted(d, "notifications").length === 1, J(inserted(d, "notifications")));

  const refusedCase = async (label, plan, o, body, expect, user, sellerPublic) => {
    const dd = db(o), rr = await send(plan, dd, body, user, sellerPublic);
    const ok = rr.status === expect.status && rr.body && rr.body.reason === expect.reason && dd.writes().length === 0;
    check(label, ok, J([rr.status, rr.body, dd.writes().map(q => q.table + ":" + q.op)]));
    return rr;
  };
  const base = { listings: { [L1]: active(L1, SELLER), [L3]: active(L3, THIRD) } };
  const r4 = await refusedCase("R4. without a listing: 403 members_only with the members panel (as before), nothing written", FREE_PLAN, base,
    { receiver_id: SELLER, content: "hello" }, { status: 403, reason: "members_only" });
  check("R4b. ...the owner's sentence, unchanged", r4.body && /Starting a conversation is for members\./.test(r4.body.error) && !!r4.body.members_panel, J(r4.body));
  await refusedCase("R5. to someone who is not the listing's seller: 403 not_the_seller, nothing written", FREE_PLAN, base,
    { receiver_id: SELLER, content: "hello", listing_id: L3 }, { status: 403, reason: "not_the_seller" });
  await refusedCase("R6. a pending listing: 404 listing_not_available, nothing written", FREE_PLAN, { listings: { [L1]: active(L1, SELLER, { status: "pending" }) } },
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "listing_not_available" });
  await refusedCase("R7. a listing moderation hides: 404 listing_not_available, nothing written", FREE_PLAN, Object.assign({}, base, { hidden: [L1] }),
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "listing_not_available" });
  await refusedCase("R8. a sold listing: 404 listing_not_available", FREE_PLAN, { listings: { [L1]: active(L1, SELLER, { status: "sold" }) } },
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "listing_not_available" });
  await refusedCase("R9. a listing whose seller's pages are not public (banned, hidden): 404 listing_not_available", FREE_PLAN, base,
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "listing_not_available" }, null, false);
  await refusedCase("R10. no such listing, or a listing_id that is not an id: 404 listing_not_available", FREE_PLAN, { listings: {} },
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "listing_not_available" });
  await refusedCase("R10b. ...not an id", FREE_PLAN, base, { receiver_id: SELLER, content: "hello", listing_id: "lamp" }, { status: 404, reason: "listing_not_available" });
  await refusedCase("R11. an unconfirmed email: 403 email_unverified, nothing written", FREE_PLAN, base,
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 403, reason: "email_unverified" }, { id: ME, email_verified_at: null });
  await refusedCase("R12. the seller blocked the sender: 404 not_available (the answer never says why), nothing written", FREE_PLAN, Object.assign({}, base, { blocked: true }),
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 404, reason: "not_available" });
  const r13 = await refusedCase("R13. the 6th new seller conversation in 24 hours: 429 free_daily_seller_limit, nothing written", FREE_PLAN, Object.assign({}, base, { newInDay: 5 }),
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 429, reason: "free_daily_seller_limit" });
  d = db(Object.assign({}, base, { newInDay: 4 })); r = await send(FREE_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  const dayQ = d.log.find(q => q.table === "listing_conversations" && q.head) || { filters: [] };
  check("R13b. ...the 5th goes through, counted on the sender's rows of the last 24 hours", r.status === 201 && r13.body.limit === 5 &&
    H.filterVal(dayQ, "eq", "buyer_id") === ME && Math.abs(Date.now() - 24 * 3600 * 1000 - Date.parse(H.filterVal(dayQ, "gte", "created_at"))) < 60000, J([r.status, dayQ.filters]));
  const r14 = await refusedCase("R14. the 21st message in an hour: 429 free_hourly_limit, nothing written", FREE_PLAN, Object.assign({}, base, { sentInHour: 20 }),
    { receiver_id: SELLER, content: "hello", listing_id: L1 }, { status: 429, reason: "free_hourly_limit" });
  d = db(Object.assign({}, base, { sentInHour: 19 })); r = await send(FREE_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  const hourQ = d.log.find(q => q.table === "messages" && q.head) || { filters: [] };
  check("R14b. ...the 20th goes through, counted on the sender's messages of the last hour", r.status === 201 && r14.body.limit === 20 &&
    H.filterVal(hourQ, "eq", "sender_id") === ME && Math.abs(Date.now() - 3600 * 1000 - Date.parse(H.filterVal(hourQ, "gte", "created_at"))) < 60000, J([r.status, hourQ.filters]));
  await refusedCase("R14c. ...the hourly limit holds for a reply too", FREE_PLAN, Object.assign({}, base, { sentInHour: 20, pairs: [{ buyer_id: ME, seller_id: SELLER, listing_id: L1 }] }),
    { receiver_id: SELLER, content: "thanks" }, { status: 429, reason: "free_hourly_limit" });
  await refusedCase("R15. the first message is screened by the content policy like any message: refused, nothing written", FREE_PLAN, base,
    { receiver_id: SELLER, content: "Is this one a replica?", listing_id: L1 }, { status: 400, reason: "content_policy" });

  d = db(Object.assign({}, base, { pairs: [{ buyer_id: ME, seller_id: SELLER, listing_id: L1 }] }));
  r = await send(FREE_PLAN, d, { receiver_id: SELLER, content: "Thanks, I'll take it." });
  check("R16. a reply inside that conversation, with no listing named: 201, and no second conversation row",
    r.status === 201 && inserted(d, "messages").length === 1 && inserted(d, "listing_conversations").length === 0 && !d.log.some(q => q.table === "listing_conversations" && q.op === "upsert"), J([r.status, r.body]));
  await refusedCase("R17. a reply in any other conversation (a free account that has the seller's, writing to a third person): 403 members_only",
    FREE_PLAN, Object.assign({}, base, { pairs: [{ buyer_id: ME, seller_id: SELLER, listing_id: L1 }] }), { receiver_id: THIRD, content: "hello" }, { status: 403, reason: "members_only" });
  d = db(Object.assign({}, base, { theyWrote: [THIRD] })); r = await send(FREE_PLAN, d, { receiver_id: THIRD, content: "yes please" });
  check("R18. P3-1B unchanged: a free account replies where a member wrote first (201), no conversation row", r.status === 201 && inserted(d, "listing_conversations").length === 0, J([r.status, r.body]));
  d = db(Object.assign({}, base, { missing: true })); r = await send(FREE_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  check("R19. before migration 210 is applied: a free account's start is 503 unavailable and nothing is sent",
    r.status === 503 && r.body.reason === "unavailable" && d.writes().length === 0, J([r.status, r.body, d.writes().length]));

  // a member
  d = okDb(); r = await send(MEMBER_PLAN, d, { receiver_id: SELLER, content: "hello" });
  check("R20. a member with no listing: 201, exactly as before (no listing, no count, no conversation row read or written)",
    r.status === 201 && d.reads("listing_conversations").length === 0 && d.reads("marketplace_listings").length === 0 && !d.log.some(q => q.head), J([r.status, d.log.map(q => q.table + ":" + q.op)]));
  d = db(Object.assign({}, base, { sentInHour: 500, newInDay: 50 })); r = await send(MEMBER_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  const up = d.log.filter(q => q.table === "listing_conversations" && q.op === "upsert").map(q => q.payload);
  check("R21. a member naming the seller's listing: 201, no limit applies, and the listing is named (one upsert of the pair)",
    r.status === 201 && up.length === 1 && up[0].buyer_id === ME && up[0].seller_id === SELLER && up[0].listing_id === L1 && !d.log.some(q => q.head), J([r.status, up]));
  d = okDb(); r = await send(MEMBER_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L3 });
  check("R22. a member naming someone else's listing: 201 as before, and nothing is named", r.status === 201 && !d.log.some(q => q.table === "listing_conversations" && q.op !== "select"), J([r.status, r.body]));
  d = db({ listings: { [L1]: active(L1, SELLER, { status: "pending" }) } }); r = await send(MEMBER_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  check("R23. a member naming a pending listing: 201 as before, and nothing is named", r.status === 201 && !d.log.some(q => q.table === "listing_conversations" && q.op !== "select"), J([r.status, r.body]));
  d = db(Object.assign({}, base, { missing: true })); r = await send(MEMBER_PLAN, d, { receiver_id: SELLER, content: "hello", listing_id: L1 });
  check("R24. a member before migration 210: 201, the message stands", r.status === 201 && inserted(d, "messages").length === 1, J([r.status, r.body]));
  check("R25. every other new-conversation path stays members only: the only writer of messages is this route",
    H.routesWith(SRC, ".from(\"messages\")\n      .insert(").join() === "POST /api/messages" && (SRC.split(".from(\"messages\").insert(").length - 1) === 0, J(H.routesWith(SRC, ".from(\"messages\")\n      .insert(")));

  /* ══ G ══ */
  console.log("\n══ G. GET /api/messages/:userId ══");
  const aboutDb = () => db({ listings: { [L1]: active(L1, SELLER) }, pairs: [{ buyer_id: ME, seller_id: SELLER, listing_id: L1, updated_at: "2026-11-28T10:00:00.000Z" }] });
  r = await thread(aboutDb(), SELLER, ME);
  check("G1. the seller sees which listing the conversation is about, at the top (about: listing_id, title, link)",
    r.status === 200 && r.body.about && r.body.about.listing_id === L1 && r.body.about.title === "Blue lamp" && r.body.about.link === "/listing/" + L1 && r.body.about.seller_id === SELLER, J([r.status, r.body && r.body.about]));
  r = await thread(aboutDb(), ME, SELLER);
  check("G2. ...and so does the buyer", r.status === 200 && r.body.about && r.body.about.listing_id === L1, J(r.body && r.body.about));
  r = await thread(okDb(), ME, THIRD);
  check("G3. no listing named: about is null", r.status === 200 && r.body.about === null, J(r.body));
  r = await thread(aboutDb(), ME, SELLER, { before: "2026-11-28T09:00:00.000Z" });
  check("G4. an earlier page does not ask again (no about)", r.status === 200 && !("about" in r.body), J(Object.keys(r.body || {})));
  r = await thread(db({ missing: true }), ME, SELLER);
  check("G5. before migration 210 the thread still reads, about null", r.status === 200 && r.body.about === null, J([r.status, r.body]));

  /* ══ F ══ */
  console.log("\n══ F. the frontend ══");
  const A = FILES[ACCESS] || "";
  const fnText = (src, name) => { const i = src.indexOf("  function " + name + "("); return i < 0 ? "" : src.slice(i, src.indexOf("\n  }\n", i) + 4); };
  let url = null;
  try { url = new Function("UUID_RE", fnText(A, "messageSellerUrl") + "\nreturn messageSellerUrl;")(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i); } catch (e) { url = null; }
  check("F1. ONE helper, bf-access.js messageSellerUrl: /inbox.html?with=<seller>&listing=<listing>; no listing or a bad one is left out; a bad seller is null",
    !!url && url(SELLER, L1) === "/inbox.html?with=" + SELLER + "&listing=" + L1 && url(SELLER, null) === "/inbox.html?with=" + SELLER &&
    url(SELLER, "x&y") === "/inbox.html?with=" + SELLER && url("x", L1) === null && has(A, "tier: function () { return state.tier; }, messageSellerUrl: messageSellerUrl };"), url ? url(SELLER, "x&y") : "no helper");
  check("F2. the free-account Buy sheet's \"Message the seller instead\" uses it with the tapped Buy's listing",
    has(A, "    other.href = seller ? messageSellerUrl(seller, listingOf(btn)) : \"#\";") && has(A, "  function listingOf(btn) {") && has(A, "var BUY_JOIN = \"Become a member\", BUY_MESSAGE = \"Message the seller instead\";"));
  check("F3. the Market and garage sale cards' Message is no longer a members-only tap (.btn-message left MEMBER_ACTIONS); profile and storefront Message still are",
    has(A, "  var MEMBER_ACTIONS = [\".create-btn\", \"a.bf-create-opt.is-members\", \"#pfsMessage\", \"#sfMessage\", \"[data-members-only]\"];"));
  const cardRule = [MARKET, GARAGE].every(f => has(FILES[f], "'<button type=\"button\" class=\"btn-sm btn-message\"' + idAttr + ' data-seller-id=\"' + escapeHtml(l.seller_id) + '\">Message</button>'") &&
    has(FILES[f], "    window.location.href = (window.bfAccess && window.bfAccess.messageSellerUrl && window.bfAccess.messageSellerUrl(sellerId, id)) || \"/inbox.html?with=\" + encodeURIComponent(sellerId || \"\");") &&
    !has(FILES[f].split("BEFORE messages.html?to=<seller>").join(""), "messages.html?to="));
  check("F4. ...each card's Message carries the listing id and opens the conversation through the helper (no messages.html?to=)", cardRule);
  const Hm = FILES[HOME] || "";
  check("F5. Home's Market Ask: open to a free account (no data-members-only), sends listing_id and opens the conversation through the helper; its Buy carries the listing id",
    has(Hm, "data-mact=\"ask\" aria-label=\"Ask the seller\"") && !has(Hm, "data-mact=\"ask\" data-members-only") && has(Hm, "  function askSeller(card, l, from) { askSheet(card, l, from); }") &&
    has(Hm, "(safeUrl(l.link) || \"/listing/\" + l.id), listing_id: l.id }") && has(Hm, "window.bfAccess.messageSellerUrl(s.id, l.id)") && has(Hm, "(l.id ? ' data-listing-id=\"' + esc(l.id) + '\"' : \"\")"));
  check("F6. the listing page's Buy carries its seller and listing, so its Buy sheet's message names the listing",
    // NAMED (Nov 28 2026, CB2): BEFORE an <a> carrying listing.seller_id, which the public read never sends (so the sheet offered "Not now"); AFTER a button carrying sellerId (F6c)
    has(FILES[LISTING], "(sellerId ? ' data-seller-id=\"' + escapeHtml(sellerId) + '\"' : \"\") + (listing.id ? ' data-listing-id=\"' + escapeHtml(listing.id) + '\"' : \"\") + '>Buy with BizCash</button></div>'"));
  // NAMED (Nov 28 2026, CB2): found while building CB2: GET /api/marketplace/listings/:id drops seller_id, so data-seller-id was never set on the live
  // page. AFTER the read gives a signed-in viewer seller_id (server.js; checkBuyFlow E9, E10) and the page takes it from there
  check("F6c. ...the seller's id comes from the read's seller_id (sent when signed in), so the sheet's Message names the seller",
    has(FILES[LISTING], "var sellerId = d && typeof d.seller_id === \"string\" && UUID_RE.test(d.seller_id) ? d.seller_id : (typeof listing.seller_id === \"string\" ? listing.seller_id : \"\");") &&
    has(FILES[LISTING], "var res = await fetch(API_URL + \"/api/marketplace/listings/\" + encodeURIComponent(listingId), tk ? { headers: { \"Authorization\": \"Bearer \" + tk } } : undefined);"));
  // NAMED (Nov 28 2026, CB1B): found by the 390 browser run: listing.html never loaded bf-access.js, so a free account's Buy there had no sheet
  check("F6b. ...and the listing page loads bf-access.js (after bf-safety.js), so a free account's Buy there opens the Buy with BizCash sheet",
    has(FILES[LISTING], "<script src=\"/scripts/bf-safety.js\"></script>\n<!-- NAMED (Nov 28 2026, CB1B): BEFORE this public page did not load bf-access.js,") &&
    has(FILES[LISTING], "<script src=\"/scripts/bf-access.js\" defer></script>\n<script src=\"/scripts/bf-checkout.js\" defer></script>") /* NAMED (Nov 28 2026, CB2): BEFORE the page's own script next; AFTER the Checkout sheet first */ && (FILES[LISTING].match(/bf-access\.js" defer><\/script>/g) || []).length === 1);
  const I = FILES[INBOX] || "";
  check("F7. the Inbox: ?listing= (a uuid) for the ?with= seller, sent as listing_id with each message to that seller",
    has(I, "    var listingId = params.get(\"listing\");\n    if (listingId && UUID_RE.test(listingId)) {\n      state.ask = { seller: withId, listing_id: listingId, title: null };") &&
    has(I, "  var ask = askFor(to), body = { receiver_id: to, content: text };\n  if (ask) body.listing_id = ask.listing_id;") && has(I, "function askFor(otherId) { return state.ask && state.ask.seller === otherId ? state.ask : null; }"));
  check("F8. ...a free account may write when a listing is named or the conversation has one; otherwise reply-only, as before",
    has(I, "  var blocked = accessTier() === \"free\" && !theirs && !askFor(otherId) && !state.about;"));
  check("F9. ...\"About: <title>\" at the top of the conversation, linking to the listing (the server's about, else the visit's listing; its seller must match)",
    has(I, "  html += aboutHtml();") && has(I, "'<a class=\"about-listing\" id=\"aboutListing\" href=\"/listing/' + encodeURIComponent(a.listing_id) + '\">About: ' + escapeHtml(a.title) + '</a>'") &&
    has(I, "        if (!l || l.seller_id !== withId || !state.ask) return;") && has(I, "    if (!earlier) state.about = r.data.about && r.data.about.listing_id ? r.data.about : null;"));

  /* ══ M ══ */
  console.log("\n══ M. migration 210 and the lists ══");
  const m = FILES[MIG] || "";
  const body = m.replace(/--[^\n]*/g, "");
  check("M1. 210a: listing_conversations, buyer and seller cascading with the account, the listing set null, one row per pair, never yourself",
    has(m, "CREATE TABLE IF NOT EXISTS public.listing_conversations (") && has(m, "  buyer_id   uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,") &&
    has(m, "  seller_id  uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,") && has(m, "  listing_id uuid REFERENCES public.marketplace_listings(id) ON DELETE SET NULL,") &&
    has(m, "  PRIMARY KEY (buyer_id, seller_id),") && has(m, "  CHECK (buyer_id <> seller_id)") && has(m, "listing_conversations (buyer_id, created_at DESC);"));
  check("M2. ...server only: RLS on, nothing granted to anon or authenticated; paste-safe (no DO, BEGIN or COMMIT); 210b is a comment",
    has(body, "ALTER TABLE public.listing_conversations ENABLE ROW LEVEL SECURITY;") && has(body, "REVOKE ALL ON public.listing_conversations FROM anon, authenticated;") &&
    !/\bDO\s|\bBEGIN\b|\bCOMMIT\b|\bGRANT\b/i.test(body) && !/SELECT c\.relname/.test(body) && has(m, "-- SELECT c.relname"));
  check("M3. the lists: lib/backup.js (after marketplace_listings), lib/yourData.js (export, both people, deleted with either account), lib/schemaCheck.js",
    has(FILES[BACKUP], "  \"listing_conversations\",") && FILES[BACKUP].indexOf("  \"listing_conversations\",") > FILES[BACKUP].indexOf("  \"marketplace_listings\",") &&
    has(FILES[YOURDATA], "{ table: \"listing_conversations\", group: \"messages\",") && has(FILES[YOURDATA], "owner: [\"buyer_id\", \"seller_id\"], members: [\"buyer_id\", \"seller_id\"],") &&
    has(FILES[YOURDATA], "  \"listing_conversations\",   // NAMED (Nov 28 2026, CB1B, migration 210)") && has(FILES[SCHEMA], "[\"listing_conversations\", \"210_listing_conversations.sql\"],"));

  T.finish();
})().catch(e => { console.log("    FAIL  the check itself threw: " + ((e && e.stack) || e)); process.exit(1); });
