"use strict";
// LANG 2026-12-26: sw.js SHELL_REV "la1" (the app's languages). BEFORE: "sl1"
// MUSIC 2026-12-31: sw.js SHELL_REV "snd1" (music and sounds). BEFORE: "ft2"
// FT2 2026-12-31: sw.js SHELL_REV "ft2" (one support bag, the lit guest layout, the Executive Agent footer). BEFORE: "ft1"
// FT 2026-12-30: sw.js SHELL_REV "ft1" (the finishing touches). BEFORE: "fix2"
// FIX2 2026-12-29: sw.js SHELL_REV "fix2" (the owner's eight items). BEFORE: "fix1"
// FIX1 2026-12-28: sw.js SHELL_REV "fix1" (Back and a tap outside close every sheet, and the fixes with them). BEFORE: "bg2"
// BAGF 2026-12-28: sw.js SHELL_REV "bg2" (the support bag on a Live reacts only to confirmed USD). BEFORE: "bg1"
// BAG 2026-12-28: sw.js SHELL_REV "bg1" (the support bag on a Live, real USD only). BEFORE: "gf1"
// GIFT 2026-12-28: sw.js SHELL_REV "gf1" (live gifts). BEFORE: "lf1"
// LANGF 2026-12-27: sw.js SHELL_REV "lf1" (the last of the app's own words). BEFORE: "la1"
// SL 2026-12-26: sw.js SHELL_REV "sl1" (Signal Lift on your own posts and in Settings). BEFORE: "pol1"
// POL 2026-12-25: sw.js SHELL_REV "pol1" (the loading screen, the header photo, the theme, the profile's Side look, the help card). BEFORE: "snh1"
/* ═══════════════════════════════════════════════════════════════════════════════
   checkReviews.js — RV (Dec 13 2026): reviews from buyers, on listings and seller profiles (migration 222, parts a to d).

   NAMED (Dec 13 2026, RV). BEFORE: none (a new check). Nothing reaches a server: the data half runs lib/reviews.js (with
   lib/safety.js and lib/posts.js) on the in-memory database (_p23Db.js), review_summary answered here as 222c computes it;
   the page half runs the real listing.html, seller.html, profile.html, order.html and my-purchases.html in headless
   Chromium with every request answered here.

     S. the files: 222 in the repo byte-identical to Downloads\rv-migration-222.sql, paste-safe; one review per order
        (order_id UNIQUE, cascade), the parties SET NULL, 1 to 5 stars, RLS on, no grants; review_summary from published
        reviews only, skipping the queue's hidden and removed, service_role only; the routes (writes signed in, the four
        reads public); "review" reportable (the item lookup, the noun, the decision writes the status); photos only on
        // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
        the posts' photo path (JPEG, PNG, WebP, 1600 px, 600 KB); backup, Your Data and the schema check; SHELL_REV "fx";
        the pages load bf-reviews.js; no font added, no emoji, no Helpful
     D. the data: members only; only the buyer; reviewable orders only (delivered, picked up, done; digital paid or
        completed; never refunded; an open dispute only once decided); once per order (409), a deleted one written again;
        stars, text and photos (at most 3, the buyer's own, JPEG, PNG or WebP); edit and delete own only; the seller's one
        reply, changed and deleted; reports through the safety system; lists newest first, paged, filtered, one batched
        read of names, blocked either way and hidden left out, mutes not; the summary (count 0 means no average); the
        hourly limits; an owner's decision sets the status
     B. the page: the listing's line and section at 360, 390 and 430 in the board's sizes and colours (reviews-1.png), the
        full list and its chips, Report, nothing overlapping or off screen; nothing at zero reviews; the Write a review
        sheet (40 px stars, the labels, the cyan box, N / 1000, 3 photos shrunk and sent on the posts' path, Post review);
        Edit your review; My Purchases; the seller's Reply; the storefront's pill and section; the profile's pill and
        Reviews tab on a phone and a desktop; no page errors
   ═══════════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const REV = "@lib/reviews.js", SAFETY = "@lib/safety.js", MOD = "@lib/moderation.js", SERVER = "@server.js", MIG = "@supabase/migrations/222_rv_reviews.sql";
const BACKUP = "@lib/backup.js", YOURDATA = "@lib/yourData.js", SCHEMA = "@lib/schemaCheck.js", THEMECHK = "@scripts/checkThemeSpectrums.js";
const RVJS = "scripts/bf-reviews.js", FEED = "scripts/bf-feed.js", BFSAFE = "scripts/bf-safety.js", SHELL = "scripts/bf-profile-shell.js", SW = "sw.js";
const LISTING = "listing.html", SELLER = "seller.html", PROFILE = "profile.html", ORDER = "order.html", PURCH = "my-purchases.html";

const MUTATIONS = {
  "write-free": [[REV, "  if (!(await isMember(deps, viewerId))) return membersOnly(deps);\n  var o = await loadOrder(deps.sb, orderId);\n", "  var o = await loadOrder(deps.sb, orderId);\n"]],
  "any-buyer": [[REV, "  if (o.buyer_id !== viewerId) return fail(403, MESSAGES.notYours, { reason: \"not_buyer\" });\n", ""]],
  "twice": [[REV, "  if (ex.data && ex.data.status !== \"deleted\") return fail(409,", "  if (false) return fail(409,"]],
  "not-done-ok": [[REV, "  var why = await notReviewable(deps.sb, o);\n", "  var why = null;\n"]],
  "refund-ok": [[REV, "  if (o.status === \"refunded\" || o.refunded_at) return MESSAGES.refunded;\n", ""]],
  "dispute-ok": [[REV, "  if (await openDispute(sb, o.id)) return MESSAGES.disputeOpen;\n", ""]],
  "digital-any": [[REV, "  var done = o.is_digital === true ? DIGITAL_DONE.indexOf(o.status) !== -1 : SHIPPED_DONE.indexOf(o.status) !== -1;\n  if (!done) return MESSAGES.notYet;\n", "  var done = o.is_digital === true || SHIPPED_DONE.indexOf(o.status) !== -1;\n  if (!done) return MESSAGES.notYet;\n"]],
  "blocked-write": [[REV, "  if (await blockedBetween(deps.sb, viewerId, o.seller_id)) return notAvailable();\n", ""]],
  "edit-any": [[REV, "  if (!r || r.buyer_id !== viewerId || r.status !== \"published\") return fail(404, MESSAGES.reviewGone, { reason: \"not_available\" });\n  if (await blockedBetween(deps.sb, viewerId, r.seller_id)) return notAvailable();\n  var parsed",
    "  if (!r || r.status !== \"published\") return fail(404, MESSAGES.reviewGone, { reason: \"not_available\" });\n  var parsed"],
    [REV, ".eq(\"id\", r.id).eq(\"buyer_id\", viewerId).eq(\"status\", \"published\").select(COLUMNS).maybeSingle();", ".eq(\"id\", r.id).eq(\"status\", \"published\").select(COLUMNS).maybeSingle();"]],
  "delete-any": [[REV, "  if (!r || r.buyer_id !== viewerId || r.status === \"deleted\")", "  if (!r || r.status === \"deleted\")"], [REV, ".eq(\"id\", r.id).eq(\"buyer_id\", viewerId).select(\"id\").maybeSingle();", ".eq(\"id\", r.id).select(\"id\").maybeSingle();"]],
  "delete-keeps-text": [[REV, "update({ status: \"deleted\", body: \"\", photos: [], seller_reply: null, seller_reply_at: null, updated_at: now(deps) })", "update({ status: \"deleted\", updated_at: now(deps) })"]],
  "reply-any": [[REV, "  if (r.seller_id !== viewerId) return fail(403, MESSAGES.sellerOnly, { reason: \"not_seller\" });\n  if (await blockedBetween(deps.sb, viewerId, r.buyer_id)) return notAvailable();\n", ""],
    [REV, ".eq(\"id\", r.id).eq(\"seller_id\", viewerId).eq(\"status\", \"published\").select(COLUMNS).maybeSingle();", ".eq(\"id\", r.id).eq(\"status\", \"published\").select(COLUMNS).maybeSingle();"]],
  "unreply-any": [[REV, "  if (!r || r.status !== \"published\" || !r.seller_reply) return fail(404, MESSAGES.reviewGone, { reason: \"not_available\" });\n  if (r.seller_id !== viewerId) return fail(403, MESSAGES.sellerOnly, { reason: \"not_seller\" });\n",
    "  if (!r || r.status !== \"published\" || !r.seller_reply) return fail(404, MESSAGES.reviewGone, { reason: \"not_available\" });\n"]],
  "report-as-comment": [[REV, "{ object_type: \"review\", object_id: reviewId, reason: b.reason, detail: b.detail }", "{ object_type: \"comment\", object_id: reviewId, reason: b.reason, detail: b.detail }"]],
  "not-reportable": [[SAFETY, "const REPORTABLE_NOW = [\"post\", \"comment\", \"profile\", \"listing\", \"campaign\", \"message\", \"live\", \"review\"];", "const REPORTABLE_NOW = [\"post\", \"comment\", \"profile\", \"listing\", \"campaign\", \"message\", \"live\"];"]],
  "no-item-lookup": [[SAFETY, "  if (type === \"review\") return require(\"./reviews\").itemFor(sb, id);", "  if (type === \"review\") return null;"]],
  "decision-ignored": [[MOD, "if (row.object_type === \"review\") applied = await require(\"./reviews\").applyDecision(sb, row, state);", "if (row.object_type === \"review\") applied = applied;"]],
  "decision-revives": [[REV, "  if (r.data.status === \"removed\" && state !== \"removed\") return { changed: false };\n", ""]],
  "blocked-shown": [[REV, "    if (x.buyer_id && blocked.has(x.buyer_id)) return false;\n", ""]],
  "hidden-shown": [[REV, "    if (hidden.has(x.id)) return false;\n", ""]],
  "any-status": [[REV, "var q = deps.sb.from(\"listing_reviews\").select(COLUMNS).eq(key, id).eq(\"status\", \"published\");", "var q = deps.sb.from(\"listing_reviews\").select(COLUMNS).eq(key, id);"]],
  "seller-blocked-ok": [[REV, "  if (key === \"seller_id\" && viewer && await blockedBetween(deps.sb, viewer, id)) return notAvailable();\n", ""]],
  "no-batch": [[REV, "async function peopleOf(deps, ids) { return require(\"./posts\").peopleById(deps.sb, ids); }",
    "async function peopleOf(deps, ids) { var out = {}; for (const i of ids) Object.assign(out, await require(\"./posts\").peopleById(deps.sb, [i])); return out; }"]],
  "oldest-first": [[REV, "  var r = await q.order(\"created_at\", { ascending: false }).order(\"id\", { ascending: false }).limit(PAGE + 1);", "  var r = await q.order(\"created_at\", { ascending: true }).order(\"id\", { ascending: true }).limit(PAGE + 1);"]],
  "no-paging": [[REV, "    next_before: rows.length > PAGE && last ? encodeCursor(last.created_at, last.id) : null } };", "    next_before: null } };"]],
  "filter-photos-ignored": [[REV, "  if (filter === \"photos\") q = q.neq(\"photos\", \"[]\");\n", "  if (filter === \"photos\") q = q;\n"]],
  "low-is-3": [[REV, "  else if (filter === \"low\") q = q.lt(\"stars\", 4);", "  else if (filter === \"low\") q = q.eq(\"stars\", 3);"]],
  "sql-any-status": [[MIG, "   WHERE r.status = 'published'\n", "   WHERE r.status <> 'deleted'\n"]],
  "sql-keeps-hidden": [[MIG, "                      WHERE q.object_type = 'review' AND q.object_id = r.id AND q.state IN ('hidden', 'removed'))", "                      WHERE q.object_type = 'review' AND q.object_id = r.id AND q.state IN ('removed'))"]],
  "sql-public": [[MIG, "GRANT EXECUTE ON FUNCTION public.review_summary(uuid, uuid) TO service_role;", "GRANT EXECUTE ON FUNCTION public.review_summary(uuid, uuid) TO anon, authenticated, service_role;"]],
  "zero-average": [[REV, "  var avg = count && s.average_stars !== null && s.average_stars !== undefined ? Math.round(Number(s.average_stars) * 10) / 10 : null;", "  var avg = Math.round(Number(s && s.average_stars || 0) * 10) / 10;"]],
  "photo-any-owner": [[REV, ".in(\"id\", ids).eq(\"user_id\", viewerId);", ".in(\"id\", ids);"], [REV, "if (m.user_id === viewerId) byId[m.id] = m;", "byId[m.id] = m;"]],
  "photos-4": [[REV, "const BODY_MAX = 1000, REPLY_MAX = 1000, PHOTOS_MAX = 3;", "const BODY_MAX = 1000, REPLY_MAX = 1000, PHOTOS_MAX = 4;"]],
  "photo-gif": [[REV, "const PHOTO_MIMES = [\"image/jpeg\", \"image/png\", \"image/webp\"];", "const PHOTO_MIMES = [\"image/jpeg\", \"image/png\", \"image/webp\", \"image/gif\"];"]],
  "no-review-rate": [[REV, "const REVIEWS_PER_HOUR = 10, REPLIES_PER_HOUR = 30;", "const REVIEWS_PER_HOUR = 100000, REPLIES_PER_HOUR = 30;"]],
  "no-reply-rate": [[REV, "const REVIEWS_PER_HOUR = 10, REPLIES_PER_HOUR = 30;", "const REVIEWS_PER_HOUR = 10, REPLIES_PER_HOUR = 100000;"]],
  "reviews-public-write": [[SERVER, "app.post(\"/api/orders/:orderId/review\", requireAuth,", "app.post(\"/api/orders/:orderId/review\","]],
  "upload-other-path": [[RVJS, "return F.photo.upload(a).then(", "return window.fetch(api() + \"/api/reviews/photos\", { method: \"POST\" }).then(function () { return { id: \"99999999-9999-4999-8999-999999999999\" }; }).then("]],
  "line-at-zero": [[RVJS, "    return summaryOf(\"listings\", listingId).then(function (s) {\n      if (!s || !s.count) return s;\n      addStyle();\n      el.innerHTML = '<a class=\"bfrv-line\"",
    "    return summaryOf(\"listings\", listingId).then(function (s) {\n      if (!s) return s;\n      addStyle();\n      el.innerHTML = '<a class=\"bfrv-line\""]],
  "pill-at-zero": [[RVJS, "      if (!s || !s.count || !document.body.contains(el)) return s;", "      if (!s || !document.body.contains(el)) return s;"]],
  "gold-off": [[RVJS, "\".bfrv-stars svg{display:block;fill:#F2DC9A}\",", "\".bfrv-stars svg{display:block;fill:#FFD700}\","]],
  "bars-cyan": [[RVJS, "\".bfrv-bar i{display:block;height:100%;border-radius:2px;background:#F2DC9A}\",", "\".bfrv-bar i{display:block;height:100%;border-radius:2px;background:#22D3EE}\","]],
  "chip-plain": [[RVJS, "\".bfrv-chip[aria-pressed=true]{border:1.5px solid #22D3EE;", "\".bfrv-chip[aria-pressed=true]{border:1px solid rgba(255,255,255,.16);"]],
  "avatar-40": [[RVJS, "width:34px;height:34px;border-radius:17px;", "width:40px;height:40px;border-radius:20px;"]],
  "photo-72": [[RVJS, "\".bfrv-ph{flex:none;width:64px;height:64px;", "\".bfrv-ph{flex:none;width:72px;height:72px;"]],
  "reply-no-line": [[RVJS, "border-left:2px solid #22D3EE;", "border-left:0;"]],
  "tag-grey": [[RVJS, "\".bfrv-tag{display:inline-flex;align-items:center;gap:3px;font-size:11.5px;font-weight:600;color:#22D3EE}\",", "\".bfrv-tag{display:inline-flex;align-items:center;gap:3px;font-size:11.5px;font-weight:600;color:#A9B3CC}\","]],
  "bars-overflow": [[RVJS, "\".bfrv-bar{flex:1;min-width:0;", "\".bfrv-bar{flex:none;width:420px;"]],
  "helpful": [[RVJS, "    var acts = [];\n", "    var acts = ['<button type=\"button\" class=\"bfrv-act\">Helpful</button>'];\n"]],
  "stars-32": [[RVJS, "\".bfrv-pick svg{width:40px;height:40px;", "\".bfrv-pick svg{width:32px;height:32px;"]],
  "post-gradient": [[RVJS, "border:0;border-radius:22px;background:#22D3EE;color:#070B18;", "border:0;border-radius:22px;background:linear-gradient(90deg,#22D3EE,#8B5CF6);color:#fff;"]],
  "no-counter": [[RVJS, "        function count() { left.textContent = Array.from(ta.value).length + \" / \" + BODY_MAX; }", "        function count() { left.textContent = \"\"; }"]],
  "write-always": [[RVJS, "    if (!info || info.locked || (!info.reviewable && !info.review)) {", "    if (!info) {"]],
  "edit-label": [[RVJS, "(info.review ? \"Edit your review\" : \"Write a review\")", "\"Write a review\""]],
  "no-report-row": [[RVJS, "    if (!r.mine && !r.can_reply) acts.push(", "    if (false) acts.push("]],
  "seller-no-section": [[SELLER, "window.BFReviews.sellerSection(", "void ("]],
  "profile-tab-phone-only": [[SHELL, "\".pfs-bar,.pfs-pic,.pfs-msg,.pfs-cell-label,.pfs-saved-head{display:none}\",", "\".pfs-bar,.pfs-pic,.pfs-msg,.pfs-tab.is-reviews,.pfs-cell-label,.pfs-saved-head{display:none}\","]],
  "profile-soon": [[SHELL, "    if (state.tab === \"reviews\") return '<div id=\"pfsReviews\"></div>';", "    if (state.tab === \"reviews\") return '<p>Coming soon</p>';"]],
  "noun-missing": [[BFSAFE, "live: \"live\", review: \"review\" };", "live: \"live\" };"]],
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): the mutation anchor follows sw.js. BEFORE "fx"; AFTER "mg"
  // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
  // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
  // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
  // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
  // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
  // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
  // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
  // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  "shell-not-bumped": [[SW, "var SHELL_REV = \"snd1\";", "var SHELL_REV = \"ms\";"]]
};

const T = H.setup(__filename, MUTATIONS, [REV, SAFETY, MOD, SERVER, MIG, BACKUP, YOURDATA, SCHEMA, THEMECHK, RVJS, FEED, BFSAFE, SHELL, SW, LISTING, SELLER, PROFILE, ORDER, PURCH]);
const { FILES, check, finish, J } = T;
const FE = H.FRONTEND;
const code = t => String(t || "").replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter(l => !/^\s*\/\//.test(l)).map(l => l.replace(/\s\/\/ .*$/, "")).join("\n");
const DL_MIG = "C:/Users/ALGORITHM/Downloads/rv-migration-222.sql";
const EMOJI = /[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}\u{1F000}-\u{1F2FF}]/u;
function block(src, from, to) { const a = src.indexOf(from); if (a < 0) return ""; const b = src.indexOf(to, a); return b < 0 ? "" : src.slice(a, b); }

/* ══ S. the files ══ */
function statics() {
  console.log("\n══ S. the files ══");
  const mig = FILES[MIG] || "", srv = FILES[SERVER] || "", rv = FILES[REV] || "", js = FILES[RVJS] || "", feed = FILES[FEED] || "";
  let dl = null; try { dl = fs.readFileSync(DL_MIG, "utf8").replace(/\r\n/g, "\n"); } catch (e) { /* not there */ }
  check("S1. migration 222 is in the repo (supabase/migrations/222_rv_reviews.sql), byte-identical to Downloads\\rv-migration-222.sql, parts 222a to 222d" + (dl === null ? " (the Downloads copy is not on this machine: the repo copy alone)" : ""),
    mig.length > 0 && (dl === null || dl === mig) && ["222a", "222b", "222c", "222d"].every(p => mig.indexOf(p) !== -1), J([mig.length, dl && dl.length]));
  check("S2. 222 is paste-safe: no \"<=\", \">=\", DO block, BEGIN or COMMIT, and no stray \"}\" line", !/<=|>=|\bDO\s|\bBEGIN\b|\bCOMMIT\b/.test(mig) && !/^\s*\}\s*$/m.test(mig));
  check("S3. ONE REVIEW PER ORDER: order_id NOT NULL UNIQUE REFERENCES marketplace_orders ON DELETE CASCADE; the listing, seller and buyer SET NULL; 1 to 5 stars; RLS on; PUBLIC, anon and authenticated revoked",
    /order_id\s+uuid NOT NULL UNIQUE REFERENCES public\.marketplace_orders\(id\) ON DELETE CASCADE/.test(mig) && /listing_id\s+uuid REFERENCES public\.marketplace_listings\(id\) ON DELETE SET NULL/.test(mig) &&
    /seller_id\s+uuid REFERENCES public\.users\(id\) ON DELETE SET NULL/.test(mig) && /buyer_id\s+uuid REFERENCES public\.users\(id\) ON DELETE SET NULL/.test(mig) &&
    /CHECK \(stars BETWEEN 1 AND 5\)/.test(mig) && /ALTER TABLE public\.listing_reviews ENABLE ROW LEVEL SECURITY;/.test(mig) && /REVOKE ALL ON TABLE public\.listing_reviews FROM PUBLIC, anon, authenticated;/.test(mig));
  const fn = block(mig, "CREATE OR REPLACE FUNCTION public.review_summary", "$$;");
  check("S4. THE SUMMARY FROM PUBLISHED REVIEWS ONLY: review_summary counts status 'published', skips the queue's hidden and removed reviews, and only service_role may run it",
    /WHERE r\.status = 'published'\n/.test(fn) && /q\.object_type = 'review' AND q\.object_id = r\.id AND q\.state IN \('hidden', 'removed'\)/.test(fn) && /STABLE SECURITY DEFINER SET search_path = public/.test(fn) &&
    /REVOKE ALL ON FUNCTION public\.review_summary\(uuid, uuid\) FROM PUBLIC;/.test(mig) && /REVOKE ALL ON FUNCTION public\.review_summary\(uuid, uuid\) FROM anon, authenticated;/.test(mig) &&
    /\nGRANT EXECUTE ON FUNCTION public\.review_summary\(uuid, uuid\) TO service_role;/.test(mig), fn.slice(0, 80));
  const writes = ["app.post(\"/api/orders/:orderId/review\", requireAuth,", "app.put(\"/api/reviews/:id\", requireAuth,", "app.delete(\"/api/reviews/:id\", requireAuth,", "app.post(\"/api/reviews/:id/reply\", requireAuth,",
    "app.delete(\"/api/reviews/:id/reply\", requireAuth,", "app.post(\"/api/reviews/:id/report\", requireAuth, reportLimiter,", "app.get(\"/api/me/reviewable\", requireAuth,"];
  const reads = ["app.get(\"/api/listings/:id/reviews/summary\",", "app.get(\"/api/sellers/:id/reviews/summary\",", "app.get(\"/api/listings/:id/reviews\",", "app.get(\"/api/sellers/:id/reviews\","];
  check("S5. the routes: every write and the buyer's own orders signed in (the report through reportLimiter); the four reads public (a listing's and a seller's, as the pages are)",
    writes.every(r => srv.indexOf(r) !== -1) && reads.every(r => srv.indexOf(r) !== -1) && reads.every(r => srv.indexOf(r + " requireAuth") === -1), J(writes.concat(reads).filter(r => srv.indexOf(r) === -1)));
  const sf = FILES[SAFETY] || "";
  check("S6. REPORTS: \"review\" is reportable now, the safety system finds a review (its buyer, text and photos) and says \"review\"; an owner's decision writes listing_reviews.status, like posts; the report sheet's noun",
    /const REPORTABLE_NOW = \[[^\]]*"review", "sound"\]/.test(sf) /* MUSIC 2026-12-31: + sound, here and in the noun. BEFORE: both end at review */ && sf.indexOf("if (type === \"review\") return require(\"./reviews\").itemFor(sb, id);") !== -1 && /review: "review"/.test(block(sf, "function nounFor", "}")) &&
    (FILES[MOD] || "").indexOf("if (row.object_type === \"review\") applied = await require(\"./reviews\").applyDecision(sb, row, state);") !== -1 && /review: "review", sound: "sound" \}/.test(FILES[BFSAFE] || ""));
  check("S7. PHOTOS ONLY ON THE POSTS' PATH: bf-reviews.js uploads through bf-feed.js's own photo steps (BFFeed.photo: 1600 px, under 600 KB, POST /api/posts/photos) and never a path of its own; it accepts JPEG, PNG and WebP",
    /photo: \{ load: loadImage, shrink: shrink, upload: uploadPhoto \}/.test(feed) && /var PHOTO_EDGE = 1600, PHOTO_MAX_BYTES = 600 \* 1024,/.test(feed) && (code(feed).match(/\/api\/posts\/photos/g) || []).length === 1 &&
    /F\.photo\.upload\(a\)/.test(js) && !/\/photos"/.test(code(js)) && js.indexOf("accept=\"image/jpeg,image/png,image/webp\"") !== -1 && /const PHOTO_MIMES = \["image\/jpeg", "image\/png", "image\/webp"\];/.test(rv));
  const yd = FILES[YOURDATA] || "";
  check("S8. data: backup has listing_reviews; Your Data lists it (the buyer's reviews deleted with the account, the seller's replies cleared) and runs it in the delete order; the schema check knows 222",
    /"listing_reviews"/.test(FILES[BACKUP] || "") && /table: "listing_reviews"/.test(yd) && /onDelete: "review"/.test(yd) && /"listing_reviews",/.test(block(yd, "DELETE_ORDER", "]")) &&
    /from\("listing_reviews"\)\.delete\(\)\.eq\("buyer_id", userId\)/.test(yd) && /update\(\{ seller_reply: null, seller_reply_at: null \}\)\.eq\("seller_id", userId\)/.test(yd) &&
    /\["listing_reviews", "222_rv_reviews\.sql"\]/.test(FILES[SCHEMA] || ""), "");
  // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
  // NAMED (Dec 14 2026, MGC): BEFORE "fx"; AFTER "mg" (Live guests in bf-live.js, Talk's photo tap beside GIF in bf-feed.js)
  // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
  // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
  // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
  // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
  // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
  // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
  // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
  // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
  // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
  // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card; HQ's Settings rows and Update progress). BEFORE: "sb1"
  // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
  // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
  // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
  // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
  // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
  check("S9. sw.js SHELL_REV is \"fx\" and the shell keeps bf-reviews.js", /var SHELL_REV = "snd1";/.test(FILES[SW] || "") && /"\/scripts\/bf-reviews\.js",/.test(FILES[SW] || ""));
  const tags = [LISTING, SELLER, PROFILE, ORDER, PURCH].filter(f => (FILES[f] || "").indexOf("<script src=\"/scripts/bf-reviews.js\"></script>") === -1);
  check("S10. the listing, the storefront, the profile, the order page and My Purchases load bf-reviews.js", tags.length === 0, J(tags));
  const css = block(js, "var RV_CSS = [", "].join(");
  const fonts = css.match(/font-family:[^;"}]*/g) || [];
  check("S11. NO FONT ADDED: the RV styles set font-family only to inherit and use no font shorthand", css.length > 3000 && fonts.length > 5 && fonts.every(f => f === "font-family:inherit") && !/[{;]font:/.test(css), J(fonts.filter(f => f !== "font-family:inherit")));
  const changed = [js, rv, FILES[LISTING], FILES[SELLER], FILES[ORDER], FILES[PURCH], FILES[SHELL]].map(t => String(t || "")).join("\n");
  check("S12. no emoji in the changed files, and no Helpful button anywhere in reviews", !EMOJI.test(changed) && !/Helpful/i.test(js), J((changed.match(EMOJI) || [])[0]));
  const tc = FILES[THEMECHK] || "";
  check("S13. the colours are the owner's approved RV values, exempted in checkThemeSpectrums as \"RV reviews: owner approved Dec 13 2026\", only in bf-reviews.js's RV_CSS block",
    tc.indexOf("return \"RV reviews: owner approved Dec 13 2026\";") !== -1 && /if \(f === "scripts\/bf-reviews\.js"\) \{ const a7 = t\.indexOf\("var RV_CSS = \["\);/.test(tc) &&
    ["fill:#F2DC9A", "background:#F2DC9A", "border-left:2px solid #22D3EE", "background:#22D3EE;color:#070B18", "border:1.5px solid #22D3EE"].every(x => css.indexOf(x) !== -1), "");
  check("S14. text screened as comments are: lib/reviews.js screens the review and the reply with contentPolicy.screenFields on the public surface, and queues findings as a \"review\"",
    rv.indexOf("CP.screenFields({ body: text }, { claims: deps.claims, surface: \"public\" })") !== -1 && (rv.match(/SF\.queueScreenFindings\(deps\.sb, \{ object_type: "review"/g) || []).length === 3);
}

/* ══ D. the data ══ */
const R = T.libRequire("./lib/reviews");
function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const ME = u(1), SELLER_ID = u(2), OTHER = u(3), FREE = u(4), BLOCKER = u(5), STRANGER = u(6), MUTED = u(7);
const L1 = u(101), L2 = u(102);
const O = { done: u(201), pick: u(202), service: u(203), paid: u(204), shipped: u(205), dig: u(206), digc: u(207), ref: u(208), refat: u(209), disp: u(210), dispd: u(211), other: u(212), free: u(213), blk: u(214), digShip: u(215) };
const PH = [u(301), u(302), u(303), u(304)], PH_THEIRS = u(305), PH_GIF = u(306);
const T0 = "2026-12-13T12:00:00.000Z";
const BASE = "https://proj.supabase.co";
function order(id, buyer, seller, status, extra) { return Object.assign({ id, listing_id: L1, buyer_id: buyer, seller_id: seller, status, is_digital: false, refunded_at: null, listing_title: "Hand-thrown mug", created_at: "2026-12-02T18:00:00.000Z", amount_bfc: 24 }, extra || {}); }
function world(opts) {
  opts = opts || {};
  const people = [ME, SELLER_ID, OTHER, FREE, BLOCKER, STRANGER, MUTED];
  const seed = {
    users: people.map(id => ({ id, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: "Member " + i, avatar_url: null })), profiles: [],
    marketplace_listings: [{ id: L1, seller_id: SELLER_ID, title: "Hand-thrown mug", media: [{ url: BASE + "/storage/v1/object/public/bf-public/media/x/a.webp", type: "image/webp" }] }, { id: L2, seller_id: SELLER_ID, title: "Bowl", media: [] }],
    marketplace_orders: [order(O.done, ME, SELLER_ID, "delivered"), order(O.pick, ME, SELLER_ID, "picked_up"), order(O.service, ME, SELLER_ID, "done"), order(O.paid, ME, SELLER_ID, "paid"),
      order(O.shipped, ME, SELLER_ID, "shipped"), order(O.dig, ME, SELLER_ID, "paid", { is_digital: true }), order(O.digc, ME, SELLER_ID, "completed", { is_digital: true }),
      order(O.ref, ME, SELLER_ID, "refunded"), order(O.refat, ME, SELLER_ID, "delivered", { refunded_at: "2026-12-06T00:00:00.000Z" }), order(O.disp, ME, SELLER_ID, "delivered"),
      order(O.dispd, ME, SELLER_ID, "delivered"), order(O.other, OTHER, SELLER_ID, "delivered"), order(O.free, FREE, SELLER_ID, "delivered"), order(O.blk, ME, BLOCKER, "delivered"),
      order(O.digShip, ME, SELLER_ID, "shipped", { is_digital: true })].concat(opts.orders || []),
    marketplace_disputes: [{ id: u(401), order_id: O.disp, status: "open" }, { id: u(402), order_id: O.dispd, status: "closed" }],
    member_media: PH.map((id, i) => ({ id, user_id: ME, path: "library/" + ME + "/p" + i + ".webp", kind: "image", mime: "image/webp" }))
      .concat([{ id: PH_THEIRS, user_id: OTHER, path: "library/" + OTHER + "/t.webp", kind: "image", mime: "image/webp" }, { id: PH_GIF, user_id: ME, path: "library/" + ME + "/g.gif", kind: "image", mime: "image/gif" }]),
    listing_reviews: (opts.reviews || []).map(r => Object.assign({ listing_id: L1, seller_id: SELLER_ID, body: "", photos: [], seller_reply: null, seller_reply_at: null, status: "published", created_at: T0, updated_at: T0 }, r)),
    member_blocks: [{ blocker_id: BLOCKER, blocked_id: ME }].concat(opts.blocks || []), member_mutes: opts.mutes || [], notifications: [], moderation_queue: opts.queue || [], content_reports: [], follows: []
  };
  const W = { clock: T0 };
  W.db = memDb(seed, { now: () => W.clock });
  W.rpcs = [];
  // review_summary as 222c computes it: published reviews only, skipping the queue's hidden and removed ones
  const rpc = async (name, args) => {
    W.rpcs.push([name, args]);
    if (name !== "review_summary") return { data: null, error: { message: "no such function" } };
    const hid = new Set(W.db.t.moderation_queue.filter(q => q.object_type === "review" && ["hidden", "removed"].indexOf(q.state) !== -1).map(q => q.object_id));
    const rows = (args.p_listing || args.p_seller) ? W.db.t.listing_reviews.filter(r => r.status === "published" && (!args.p_listing || r.listing_id === args.p_listing) && (!args.p_seller || r.seller_id === args.p_seller) && !hid.has(r.id)) : [];
    const n = k => rows.filter(r => r.stars === k).length;
    const avg = rows.length ? Math.round(rows.reduce((a, r) => a + r.stars, 0) / rows.length * 100) / 100 : null;
    return { data: [{ review_count: rows.length, average_stars: avg, stars_5: n(5), stars_4: n(4), stars_3: n(3), stars_2: n(2), stars_1: n(1) }], error: null };
  };
  W.deps = { sb: { from: W.db.client.from, rpc }, now: () => W.clock, claims: () => null, push: async () => {}, base: BASE,
    tierOf: async id => id === FREE ? "free" : "member", membersPanel: () => ({ panel: true }) };
  return W;
}
const rid = n => u(500 + n);
async function dataChecks() {
  console.log("\n══ D. the data ══");
  const W = world();
  const write = (who, o, b) => R.writeReview(W.deps, who, o, Object.assign({ stars: 5, body: "Lovely" }, b || {}));
  const free = await write(FREE, O.free), out = await write(null, O.done);
  check("D1. MEMBERS ONLY: a free account and a signed-out request answer 403 with the members panel; nothing stored",
    free.status === 403 && free.body.reason === "members_only" && free.body.members_panel && out.status === 403 && W.db.t.listing_reviews.length === 0, J([free, out.status]));
  const notMine = await write(OTHER, O.done);
  check("D2. ONLY THE BUYER: another member reviewing your order answers 403 not_buyer; nothing stored", notMine.status === 403 && notMine.body.reason === "not_buyer" && W.db.t.listing_reviews.length === 0, J(notMine));
  const yes = ["done", "pick", "service", "dig", "digc", "dispd"], no = ["paid", "shipped", "ref", "refat", "disp", "digShip"];
  const ry = [], rn = [];
  for (const k of yes) ry.push(await write(ME, O[k]));
  for (const k of no) rn.push(await write(ME, O[k]));
  check("D3. REVIEWABLE ORDERS ONLY: delivered, picked up and done, a digital order paid or completed, and one whose dispute was decided: 201; paid (shipping), shipped, refunded, refunded_at set, an open dispute and a digital order marked shipped: 409 not_reviewable",
    ry.every(r => r.status === 201) && rn.every(r => r.status === 409 && r.body.reason === "not_reviewable") && W.db.t.listing_reviews.length === 6, J([ry.map(r => r.status), rn.map(r => r.status + " " + r.body.error)]));
  const first = ry[0].body.review;
  check("D4. a review answers its stars, text, photos, no reply, verified true (every review is a buyer's), mine true and can_reply false for the buyer, and the author's name",
    first && first.stars === 5 && first.body === "Lovely" && J(first.photos) === "[]" && first.reply === null && first.verified === true && first.mine === true && first.can_reply === false && first.author && first.author.name === "Member 0", J(first));
  const again = await write(ME, O.done, { stars: 1 });
  check("D5. ONCE PER ORDER: a second review of the same order answers 409 already_reviewed with the review's id; the first stands",
    again.status === 409 && again.body.reason === "already_reviewed" && again.body.review_id === first.id && W.db.t.listing_reviews.filter(r => r.order_id === O.done).length === 1 && W.db.t.listing_reviews.find(r => r.order_id === O.done).stars === 5, J(again));
  const note = W.db.t.notifications.find(n => n.object_id === first.id);
  check("D6. the seller is told: a notice of type review, about the review, linking to the listing's reviews", !!note && note.user_id === SELLER_ID && note.type === "review" && note.object_type === "review" && note.link === "/listing.html?id=" + L1 + "#reviews", J(note));
  const blk = await write(ME, O.blk);
  check("D7. BLOCKED EITHER WAY: reviewing a seller who blocked you answers 404 (not available); nothing stored", blk.status === 404 && !W.db.t.listing_reviews.some(r => r.order_id === O.blk), J(blk));

  const V = world();
  const vw = (o, b) => R.writeReview(V.deps, ME, o, b);
  const bad = [await vw(O.done, { stars: 0 }), await vw(O.done, { stars: 6 }), await vw(O.done, { stars: "x" }), await vw(O.done, { stars: 4.5 }), await vw(O.done, { stars: 5, body: "a".repeat(1001) })];
  const ok1000 = await vw(O.done, { stars: 4, body: "a".repeat(1000) });
  check("D8. 1 to 5 whole stars and at most 1000 characters: 0, 6, a word, 4.5 and 1001 characters answer 400; 1000 characters is kept",
    bad.every(r => r.status === 400) && ok1000.status === 201 && ok1000.body.review.body.length === 1000, J(bad.map(r => r.status)));
  const ph = (id, w, h) => ({ media_id: id, w: w || 1600, h: h || 1200 });
  const p3 = await vw(O.pick, { stars: 5, photos: [ph(PH[0]), ph(PH[1]), ph(PH[2])] });
  const p4 = await vw(O.service, { stars: 5, photos: [ph(PH[0]), ph(PH[1]), ph(PH[2]), ph(PH[3])] });
  const pTheirs = await vw(O.service, { stars: 5, photos: [ph(PH_THEIRS)] });
  const pGif = await vw(O.service, { stars: 5, photos: [ph(PH_GIF)] });
  const pDup = await vw(O.service, { stars: 5, photos: [ph(PH[0]), ph(PH[0])] });
  const pUrl = await vw(O.service, { stars: 5, photos: [{ url: "https://evil.example.com/a.webp", w: 10, h: 10 }] });
  const stored = V.db.t.listing_reviews.find(r => r.order_id === O.pick);
  check("D9. PHOTOS: up to 3 of the buyer's own JPEG, PNG or WebP uploads, stored with their public URL on the posts' library path; 4 photos, another member's, a GIF, the same twice and a URL given straight answer 400",
    p3.status === 201 && stored.photos.length === 3 && stored.photos.every((p, i) => p.media_id === PH[i] && p.url === BASE + "/storage/v1/object/public/bf-public/library/" + ME + "/p" + i + ".webp" && p.w === 1600) &&
    p3.body.review.photos.length === 3 && p3.body.review.photos.every(p => !p.media_id) && [p4, pTheirs, pGif, pDup, pUrl].every(r => r.status === 400) && !V.db.t.listing_reviews.some(r => r.order_id === O.service),
    J([p3.status, stored && stored.photos, [p4, pTheirs, pGif, pDup, pUrl].map(r => r.status)]));
  V.db.clearLog();
  await vw(O.service, { stars: 5, photos: [ph(PH[0]), ph(PH[1]), ph(PH[2])] });
  check("D10. the photos are read in one query", V.db.log.filter(q => q.table === "member_media").length === 1, J(V.db.log.filter(q => q.table === "member_media").length));

  const E = world({ reviews: [{ id: rid(1), order_id: O.done, buyer_id: ME, stars: 3, body: "ok", seller_reply: "Thanks", seller_reply_at: T0 }, { id: rid(2), order_id: O.other, buyer_id: OTHER, stars: 2, body: "meh" }] });
  const e1 = await R.editReview(E.deps, ME, rid(1), { stars: 4, body: "Better than I said" });
  const e2 = await R.editReview(E.deps, ME, rid(2), { stars: 5, body: "hijack" });
  const e3 = await R.editReview(E.deps, SELLER_ID, rid(1), { stars: 1, body: "seller" });
  check("D11. EDIT YOUR OWN: the buyer changes stars and text (200, the reply kept); another member's review or the seller's edit answers 404 and changes nothing",
    e1.status === 200 && e1.body.review.stars === 4 && e1.body.review.reply && e2.status === 404 && e3.status === 404 && E.db.t.listing_reviews.find(r => r.id === rid(2)).body === "meh" && E.db.t.listing_reviews.find(r => r.id === rid(1)).stars === 4, J([e1.status, e2.status, e3.status]));
  const d1 = await R.deleteReview(E.deps, OTHER, rid(1)), d2 = await R.deleteReview(E.deps, ME, rid(1));
  const gone = E.db.t.listing_reviews.find(r => r.id === rid(1));
  check("D12. DELETE YOUR OWN: another member answers 404; the buyer's delete sets status deleted and clears the text, the photos and the reply",
    d1.status === 404 && d2.status === 200 && gone.status === "deleted" && gone.body === "" && J(gone.photos) === "[]" && gone.seller_reply === null && gone.seller_reply_at === null, J([d1.status, d2.status, gone]));
  const e4 = await R.editReview(E.deps, ME, rid(1), { stars: 5 });
  const re = await R.writeReview(E.deps, ME, O.done, { stars: 5, body: "Back again" });
  check("D13. a deleted review cannot be edited (404); the buyer may write the order's review again, on the same row (201)",
    e4.status === 404 && re.status === 201 && re.body.review.id === rid(1) && E.db.t.listing_reviews.filter(r => r.order_id === O.done).length === 1 && E.db.t.listing_reviews.find(r => r.id === rid(1)).status === "published", J([e4.status, re.status]));

  const P = world({ reviews: [{ id: rid(3), order_id: O.done, buyer_id: ME, stars: 5, body: "Great" }] });
  const rBuyer = await R.reply(P.deps, ME, rid(3), { body: "me" }), rOther = await R.reply(P.deps, OTHER, rid(3), { body: "x" });
  const r1 = await R.reply(P.deps, SELLER_ID, rid(3), { body: "Thank you" });
  const r2 = await R.reply(P.deps, SELLER_ID, rid(3), { body: "Thank you so much" });
  const rEmpty = await R.reply(P.deps, SELLER_ID, rid(3), { body: "  " }), rLong = await R.reply(P.deps, SELLER_ID, rid(3), { body: "a".repeat(1001) });
  const prow = P.db.t.listing_reviews.find(r => r.id === rid(3));
  const told = P.db.t.notifications.filter(n => n.user_id === ME && n.object_id === rid(3));
  check("D14. THE SELLER'S ONE REPLY: the buyer and another member answer 403 not_seller; the seller replies (200, can_reply true), changes it (one reply, the new words), an empty or 1001-character reply 400; the buyer is told once",
    rBuyer.status === 403 && rBuyer.body.reason === "not_seller" && rOther.status === 403 && r1.status === 200 && r1.body.review.can_reply === true && r2.status === 200 && prow.seller_reply === "Thank you so much" &&
    rEmpty.status === 400 && rLong.status === 400 && told.length === 1, J([rBuyer.status, rOther.status, r1.status, r2.status, rEmpty.status, rLong.status, told.length]));
  const u1 = await R.deleteReply(P.deps, ME, rid(3)), u2 = await R.deleteReply(P.deps, SELLER_ID, rid(3));
  check("D15. only the seller deletes the reply (the buyer 403); then the review has none", u1.status === 403 && u2.status === 200 && P.db.t.listing_reviews.find(r => r.id === rid(3)).seller_reply === null, J([u1.status, u2.status]));

  const S = world({ reviews: [{ id: rid(4), order_id: O.done, buyer_id: ME, stars: 1, body: "Rude seller" }] });
  const rep = await R.report(S.deps, OTHER, rid(4), { reason: "harassment" });
  const own = await R.report(S.deps, ME, rid(4), { reason: "spam" });
  const badR = await R.report(S.deps, OTHER, rid(4), { reason: "because" });
  const cr = S.db.t.content_reports[0];
  check("D16. REPORTS THROUGH THE SAFETY SYSTEM: a review is reported as object type review with its buyer as the owner (201); your own review 400; an unknown reason 400",
    rep.status === 201 && S.db.t.content_reports.length === 1 && cr.object_type === "review" && cr.object_id === rid(4) && cr.owner_id === ME && own.status === 400 && badR.status === 400, J([rep, own.status, badR.status]));
  const qrow = { object_type: "review", object_id: rid(4) };
  const h1 = await R.applyDecision(S.deps.sb, qrow, "hidden"), hs = S.db.t.listing_reviews[0].status;
  const k1 = await R.applyDecision(S.deps.sb, qrow, "kept"), ks = S.db.t.listing_reviews[0].status;
  await R.applyDecision(S.deps.sb, qrow, "removed"); const rs = S.db.t.listing_reviews[0].status;
  await R.applyDecision(S.deps.sb, qrow, "kept"); const rs2 = S.db.t.listing_reviews[0].status;
  check("D17. THE OWNER'S DECISION writes the status, as posts: hidden, kept (published again), removed, and a removed review never comes back", h1.changed && hs === "hidden" && k1.changed && ks === "published" && rs === "removed" && rs2 === "removed", J([hs, ks, rs, rs2]));

  const at = i => new Date(Date.parse(T0) - i * 60000).toISOString();
  const many = [];
  for (let i = 0; i < 12; i++) many.push({ id: rid(10 + i), order_id: u(600 + i), buyer_id: OTHER, stars: [5, 4, 3, 2, 1, 5][i % 6], body: "r" + i, photos: i % 4 === 0 ? [{ media_id: PH_THEIRS, url: BASE + "/storage/v1/object/public/bf-public/library/x.webp", w: 10, h: 10 }] : [], created_at: at(i) });
  many.push({ id: rid(30), order_id: u(630), buyer_id: STRANGER, stars: 5, body: "blocked author", created_at: at(1) });
  many.push({ id: rid(31), order_id: u(631), buyer_id: OTHER, stars: 5, body: "queue hidden", created_at: at(2) });
  many.push({ id: rid(32), order_id: u(632), buyer_id: OTHER, stars: 5, body: "status hidden", status: "hidden", created_at: at(3) });
  many.push({ id: rid(33), order_id: u(633), buyer_id: OTHER, stars: 5, body: "deleted", status: "deleted", created_at: at(4) });
  many.push({ id: rid(34), order_id: u(634), buyer_id: MUTED, stars: 4, body: "muted author", created_at: at(5) });
  const L = world({ reviews: many, blocks: [{ blocker_id: ME, blocked_id: STRANGER }], mutes: [{ muter_id: ME, muted_id: MUTED, member_id: ME, muted_member_id: MUTED }], queue: [{ id: u(700), object_type: "review", object_id: rid(31), state: "hidden" }] });
  L.db.clearLog();
  const pg1 = await R.list(L.deps, ME, { listing_id: L1 }, "all");
  const names = L.db.log.filter(q => q.table === "bf_profiles").length;
  const pg2 = await R.list(L.deps, ME, { listing_id: L1 }, "all", pg1.body.next_before);
  const ids1 = pg1.body.reviews.map(r => r.id), ids2 = pg2.body.reviews.map(r => r.id), all = ids1.concat(ids2);
  const times = pg1.body.reviews.concat(pg2.body.reviews).map(r => r.created_at);
  check("D18. THE LIST: newest first, 10 a page with a marker for the next, no review twice, the names read once a page",
    pg1.status === 200 && pg1.body.next_before && pg2.body.next_before === null && new Set(all).size === all.length && times.every((t, i) => !i || times[i - 1] >= t) && names === 1, J([ids1.length, ids2.length, names]));
  check("D19. LEFT OUT: a review by a member you blocked, one the queue hides, one hidden or deleted; KEPT: one by a member you muted (mutes do not hide reviews)",
    all.indexOf(rid(30)) === -1 && all.indexOf(rid(31)) === -1 && all.indexOf(rid(32)) === -1 && all.indexOf(rid(33)) === -1 && all.indexOf(rid(34)) !== -1 && all.length === 13, J(all.length));
  const signedOut = await R.list(L.deps, null, { listing_id: L1 }, "all");
  check("D20. signed out, the list still leaves out the queue's hidden and the hidden reviews, and no review is mine or answerable", signedOut.status === 200 && signedOut.body.reviews.every(r => r.mine === false && r.can_reply === false && [rid(31), rid(32), rid(33)].indexOf(r.id) === -1), "");
  const fl = async f => { let ids = [], b = null; do { const r = await R.list(L.deps, ME, { listing_id: L1 }, f, b); ids = ids.concat(r.body.reviews); b = r.body.next_before; } while (b); return ids; };
  const fPh = await fl("photos"), f5 = await fl("5"), f4 = await fl("4"), fLow = await fl("low"), fBad = await R.list(L.deps, ME, { listing_id: L1 }, "best");
  check("D21. FILTERS: With photos only those with photos, 5 stars and 4 stars exactly, 3 and below the 3, 2 and 1 stars; another filter 400",
    fPh.length === 3 && fPh.every(r => r.photos.length) && f5.length === 4 && f5.every(r => r.stars === 5) && f4.length === 3 && f4.every(r => r.stars === 4) && fLow.length === 6 && fLow.every(r => r.stars < 4) && fBad.status === 400,
    J([fPh.length, f5.length, f4.length, fLow.length, fBad.status]));
  const sel = await R.list(L.deps, ME, { seller_id: SELLER_ID }, "all");
  const blockedSeller = await R.list(world({ blocks: [{ blocker_id: SELLER_ID, blocked_id: ME }] }).deps, ME, { seller_id: SELLER_ID }, "all");
  check("D22. a seller's list is the same reviews (a page of 10 read, the blocked and hidden left out, the marker for the next); a seller blocked either way answers 404",
    sel.status === 200 && sel.body.reviews.length === 8 && sel.body.next_before && sel.body.reviews.every(r => r.id !== rid(30) && r.id !== rid(31)) && blockedSeller.status === 404, J([sel.status, sel.body.reviews.length, blockedSeller.status]));
  const sum = await R.summary(L.deps, { listing_id: L1 });
  const zero = await R.summary(world().deps, { listing_id: L2 });
  const zs = await R.summary(world().deps, { seller_id: SELLER_ID });
  check("D23. THE SUMMARY from published reviews only (the queue's hidden left out; mutes and blocks are not the summary's): the count, the average to one place, the 5 to 1 counts",
    sum.status === 200 && sum.body.count === 14 && sum.body.average === 3.5 && J(sum.body.stars) === J({ 1: 2, 2: 2, 3: 2, 4: 3, 5: 5 }), J(sum.body));
  check("D24. NOTHING AT ZERO: a listing or seller with no published reviews answers count 0 and no average (the pages draw nothing)",
    zero.body.count === 0 && zero.body.average === null && zs.body.count === 0 && zs.body.average === null && J(zero.body.stars) === J({ 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 }), J([zero.body, zs.body]));

  const hourly = [];
  for (let i = 0; i < 10; i++) hourly.push({ id: rid(40 + i), order_id: u(800 + i), buyer_id: ME, stars: 5, created_at: new Date(Date.parse(T0) - (i + 1) * 60000).toISOString() });
  const RL = world({ reviews: hourly });
  const lim = await R.writeReview(RL.deps, ME, O.done, { stars: 5 });
  RL.clock = new Date(Date.parse(T0) + 3600000).toISOString();
  const later = await R.writeReview(RL.deps, ME, O.done, { stars: 5 });
  check("D25. 10 REVIEWS AN HOUR: the 11th in an hour answers 429; an hour later it posts", lim.status === 429 && lim.body.reason === "rate_limited" && later.status === 201, J([lim.status, later.status]));
  const replied = [];
  for (let i = 0; i < 31; i++) replied.push({ id: rid(60 + i), order_id: u(900 + i), buyer_id: OTHER, stars: 5, seller_reply: i < 30 ? "thanks" : null, seller_reply_at: i < 30 ? new Date(Date.parse(T0) - (i + 1) * 60000).toISOString() : null });
  const RR = world({ reviews: replied });
  const rlim = await R.reply(RR.deps, SELLER_ID, rid(90), { body: "thanks" });
  const editLim = await R.editReview(RL.deps, ME, rid(40), { stars: 4 });
  check("D26. 30 REPLIES AN HOUR per seller: the 31st answers 429; an edit is never limited", rlim.status === 429 && editLim.status === 200, J([rlim.status, editLim.status]));

  const M = world({ reviews: [{ id: rid(95), order_id: O.done, buyer_id: ME, stars: 4, body: "Nice", photos: [{ media_id: PH[0], url: BASE + "/storage/v1/object/public/bf-public/library/" + ME + "/p0.webp", w: 1600, h: 1200 }] },
    { id: rid(96), order_id: O.pick, buyer_id: ME, stars: 1, body: "x", status: "removed" }] });
  const mine = await R.mine(M.deps, ME);
  const mo = mine.body.orders;
  check("D27. THE BUYER'S ORDERS (Write a review / Edit your review): reviewable as D3 says, the review with its photos' media ids to send back, a removed review locked, the item, the date and the seller",
    mine.status === 200 && mo[O.done].review && mo[O.done].review.photos[0].media_id === PH[0] && mo[O.pick].locked === true && mo[O.pick].review === null && mo[O.dig].reviewable === true && mo[O.paid].reviewable === false &&
    mo[O.disp].reviewable === false && mo[O.ref].reviewable === false && mo[O.done].title === "Hand-thrown mug" && /a\.webp$/.test(mo[O.done].photo) && mo[O.done].seller_name === "Member 1" && !mo[O.other], J(mo[O.done]));
  const it = await R.itemFor(M.deps.sb, rid(95)), itRemovedGone = await R.itemFor(world({ reviews: [{ id: rid(97), order_id: O.done, buyer_id: ME, stars: 2, status: "deleted" }] }).deps.sb, rid(97));
  check("D28. the moderation item for a review: its buyer, its stars and text, its photos and its listing; a deleted review is no item",
    J(it) === J({ owner_id: ME, title: "A 4-star review", text: "Nice", link: "/listing.html?id=" + L1, media: [{ url: BASE + "/storage/v1/object/public/bf-public/library/" + ME + "/p0.webp", type: "image" }] }) && itRemovedGone === null, J(it));
}

/* ══ B. the page ══ */
const PME = "11111111-1111-4111-8111-111111111111", LEE = "33333333-3333-4333-8333-333333333333";
const LST = "66666666-6666-4666-8666-666666666666", ORD = "77777777-7777-4777-8777-777777777777", ORD2 = "77777777-7777-4777-8777-777777777778";
const TOKEN = "x." + Buffer.from(J({ id: PME })).toString("base64").replace(/=+$/, "") + ".y", ME_USER = { id: PME, name: "Rose Earth", username: "rose", email: "rose@example.test" };
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml", ".webp": "image/webp", ".jpg": "image/jpeg", ".mp3": "audio/mpeg", ".woff2": "font/woff2" };
const PNG1 = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");
const IMG = n => "https://proj.supabase.co/storage/v1/object/public/bf-public/media/" + LEE + "/p" + n + ".webp";
const ago = ms => new Date(Date.now() - ms).toISOString();
const DAY = 86400000;
const person = name => ({ username: name.toLowerCase().replace(/ /g, ""), name, avatar_url: null });
const RV = (n, name, stars, body, age, photos, reply, extra) => Object.assign({ id: "8888888" + n + "-8888-4888-8888-88888888888" + n, stars, body, photos: photos || [], reply: reply || null, created_at: ago(age), updated_at: ago(age),
  verified: true, author: person(name), mine: false, can_reply: false }, extra || {});
function reviewsFor(o, filter) {
  const ex = o.canReply ? { can_reply: true } : {};
  const all = [RV(1, "Maya Clay", 5, "The glaze is even prettier in person. Packed really well, arrived in two days.", 3 * DAY, [1, 2, 3].map(n => ({ url: IMG(n), w: 1200, h: 1200 })), { body: "Thank you Maya, so glad it arrived safe.", at: ago(DAY) }, ex),
    RV(2, "Ava Reyes", 4, "Great mug, holds a lot. Took off one star for the handle being a bit small for my hand.", 7 * DAY, null, null, ex), RV(3, "Luna Sweets", 5, "Second order from this shop. Same quality every time.", 14 * DAY, null, null, ex)];
  if (filter === "photos") return all.slice(0, 1);
  if (filter === "5") return [all[0], all[2]];
  if (filter === "4") return [all[1]];
  if (filter === "low") return [];
  return all;
}
const SUM = { count: 126, average: 4.8, stars: { 5: 103, 4: 15, 3: 5, 2: 2, 1: 1 } };
const ZERO = { count: 0, average: null, stars: { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 } };
function serveText(rel) { if (FILES[rel] != null) return Buffer.from(FILES[rel], "utf8"); try { return fs.readFileSync(path.join(FE, rel)); } catch (e) { return null; } }
async function browserLaunch() {
  let pw; try { pw = require("playwright"); } catch (e) { return { err: "playwright is not installed: " + e.message }; }
  const tries = [process.env.PW_CHROMIUM_EXE, undefined].filter((x, i) => i === 1 || x);
  let last = "";
  for (const exe of tries) { try { return { browser: await pw.chromium.launch({ headless: true, executablePath: exe }) }; } catch (e) { last = String(e.message || e).split("\n")[0]; } }
  return { err: "no headless Chromium could start: " + last };
}
async function openPage(browser, w, file, o) {
  o = o || {};
  const R2 = { calls: [], uploads: [], posted: [], reviewed: false };
  const mobile = w < 700;
  const ctx = await browser.newContext({ viewport: { width: w, height: 844 }, deviceScaleFactor: 2, isMobile: mobile, hasTouch: mobile, serviceWorkers: "block" });
  await ctx.addInitScript("localStorage.setItem('bf_token'," + J(TOKEN) + ");localStorage.setItem('bf_user'," + J(J(ME_USER)) + ");");
  const orderRow = { id: ORD, listing_id: LST, buyer_id: PME, seller_id: LEE, amount_bfc: 24, listing_title: "Hand-thrown mug", status: "delivered", is_digital: false, order_number: 10042,
    created_at: "2026-12-02T18:00:00.000Z", shipped_at: "2026-12-03T18:00:00.000Z", delivered_at: "2026-12-05T18:00:00.000Z", ship_name: "Rose Earth", ship_line1: "1 Main St", ship_city: "Portland", ship_region: "OR", ship_postal: "97201", ship_country: "US" };
  let view = null; try { view = T.libRequire("./lib/buyFlow").orderView(orderRow, PME, { seller: { name: "Lee Ceramics" }, buyer: { name: "Rose Earth" }, other: { name: "Lee Ceramics" }, photo: IMG(0) }); } catch (e) { /* the page then shows its own error */ }
  await ctx.route("**/*", async r => {
    let url; try { url = new URL(r.request().url()); } catch (e) { return r.abort(); }
    const p = url.pathname, m = r.request().method(), json = (x, s) => r.fulfill({ status: s || 200, contentType: "application/json", body: J(x) });
    if (url.hostname === "proj.supabase.co") return r.fulfill({ status: 200, contentType: "image/png", body: PNG1 });
    if (p.startsWith("/api/")) {
      R2.calls.push(m + " " + p + url.search);
      if (p === "/api/auth/me") return json({ user: ME_USER, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access" } });
      if (p === "/api/marketplace/listings/" + LST) return json({ listing: { id: LST, slug: "hand-thrown-mug", title: "Hand-thrown mug", description: "Wheel-thrown stoneware.", status: "active", listing_kind: "product", price_bfc: 24, price_usd: null, category_slug: null, category: null, media: [{ url: IMG(0), type: "image/webp" }], seller_id: LEE, stock: 6, created_at: ago(20 * DAY) },
        seller_id: LEE, display_name: "Lee Ceramics", handle: "leeceramics", seller: { user_id: LEE, username: "leeceramics", display_name: "Lee Ceramics" } });
      if (/^\/api\/(listings|sellers)\/[^/]+\/reviews\/summary$/.test(p)) return json(o.zero ? ZERO : SUM);
      if (/^\/api\/(listings|sellers)\/[^/]+\/reviews$/.test(p)) { const f = url.searchParams.get("filter") || "all"; return json({ reviews: o.zero ? [] : reviewsFor(o, f), filter: f, next_before: null }); }
      if (p === "/api/me/reviewable") {
        const done = { reviewable: true, review: R2.reviewed || o.reviewed ? { id: "88888889-8888-4888-8888-888888888889", stars: 4, body: "Great mug", photos: [] } : null, locked: false, title: "Hand-thrown mug", photo: IMG(0), bought_at: "2026-12-02T18:00:00.000Z", seller_name: "Lee Ceramics" };
        return json({ orders: { [ORD]: done, [ORD2]: { reviewable: false, review: null, locked: false, title: "Bowl", photo: null, bought_at: "2026-12-12T18:00:00.000Z", seller_name: "Lee Ceramics" } } });
      }
      if (p === "/api/posts/photos" && m === "POST") { const buf = r.request().postDataBuffer(); R2.uploads.push({ bytes: buf ? buf.length : 0, head: buf ? buf.slice(0, 400).toString("latin1") : "" }); const n = R2.uploads.length; return json({ item: { id: "99999999-9999-4999-8999-99999999999" + n, url: IMG(n) } }); }
      if (p === "/api/orders/" + ORD + "/review" && m === "POST") { const b = JSON.parse(r.request().postData() || "{}"); R2.posted.push(b); R2.reviewed = true; return json({ review: RV(9, "Rose Earth", b.stars, b.body, 0, [], null, { mine: true }) }, 201); }
      if (/^\/api\/reviews\/[^/]+\/reply$/.test(p) && m === "POST") { const b = JSON.parse(r.request().postData() || "{}"); R2.posted.push({ reply: b }); return json({ review: Object.assign(reviewsFor(o, "all")[1], { reply: { body: b.body, at: new Date().toISOString() } }) }); }
      if (p === "/api/marketplace/orders/" + ORD) return json({ order: orderRow, view });
      if (p === "/api/purchases") return json({ purchases: [{ id: ORD, listing_id: LST, listing_title: "Hand-thrown mug", amount_bfc: 24, status: "delivered", is_digital: false, created_at: orderRow.created_at },
        { id: ORD2, listing_id: LST, listing_title: "Bowl", amount_bfc: 30, status: "paid", is_digital: false, created_at: "2026-12-12T18:00:00.000Z" }] });
      if (p === "/api/bfp/profile/" + LEE) return json({ profile: { user_id: LEE, username: "leeceramics", display_name: "Lee Ceramics", title: "Potter", tagline: "Lee Ceramics", bio: "", avatar_url: null }, member: false });
      if (p === "/api/bfp/profile/" + LEE + "/stats") return json({ stats: { sales: 3 } });
      if (p === "/api/bfp/seller/lee-ceramics" || p === "/api/bfp/seller/leeceramics") return json({ seller: { user_id: LEE, username: "lee-ceramics", display_name: "Lee Ceramics", tagline: "Hand-thrown mugs and bowls", avatar_url: null, location: "Portland, OR" },
        products: [{ id: LST, slug: "hand-thrown-mug", name: "Hand-thrown mug", description: "Wheel-thrown stoneware.", price: 24, image_url: IMG(0), is_purchasable: true }], services: [], portfolio: [], support_links: [] });
      if (p === "/api/follows/" + LEE + "/counts") return json({ followers: 210, following: 41, i_follow: false, self: false });
      if (p === "/api/posts/by/" + LEE) return json({ posts: [], next_cursor: null });
      if (p === "/api/inbox/counts") return json({ notifications: 0, messages: 0, approvals: 0, badge: 0, bfc_in: null });
      return json({});
    }
    if (url.hostname === "bizforceai.net") {
      const rel = decodeURIComponent(p).replace(/^\/+/, "") || "index.html", body = serveText(rel);
      return body == null ? r.fulfill({ status: 404, body: "" }) : r.fulfill({ status: 200, contentType: TYPES[path.extname(rel).toLowerCase()] || "application/octet-stream", body });
    }
    return r.abort();
  });
  const page = await ctx.newPage(); const errors = [];
  page.on("pageerror", e => errors.push(String(e.message || e).slice(0, 200)));
  await page.goto("https://bizforceai.net/" + file, { waitUntil: "load", timeout: 30000 });
  return { ctx, page, errors, R: R2 };
}
const GOLD = "rgb(242, 220, 154)", CYAN = "rgb(34, 211, 238)", INK = "rgb(7, 11, 24)";
const MEASURE = String.raw`(function(){
  var B=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  var S=function(e,p){return e?getComputedStyle(e)[p]:null;};
  var sec=document.getElementById('reviews'), title=document.querySelector('.listing-title'), line=document.querySelector('#rvLine .bfrv-line');
  var rows=Array.prototype.slice.call(sec.querySelectorAll('.bfrv-row')), chips=Array.prototype.slice.call(sec.querySelectorAll('.bfrv-chip'));
  var row0=rows[0], ph=row0&&row0.querySelector('.bfrv-ph'), rep=row0&&row0.querySelector('.bfrv-reply'), tag=row0&&row0.querySelector('.bfrv-tag');
  var inside=Array.prototype.slice.call(sec.querySelectorAll('*')).filter(function(e){var b=e.getBoundingClientRect();return b.width>0&&e.closest('.bfrv-chips')===null&&(b.left<-0.5||b.right>innerWidth+0.5);}).length;
  var overlap=rows.filter(function(r){var a=r.querySelector('.bfrv-av').getBoundingClientRect(),m=r.querySelector('.bfrv-main').getBoundingClientRect();return a.right>m.left+0.5;}).length;
  var bars=Array.prototype.slice.call(sec.querySelectorAll('.bfrv-bars li')).map(function(li){return B(li);});
  var barOverlap=bars.some(function(b,i){return i&&b.t<bars[i-1].b-0.5;});
  var sum=sec.querySelector('.bfrv-sum'), big=sec.querySelector('.bfrv-big').getBoundingClientRect(), barsBox=sec.querySelector('.bfrv-bars').getBoundingClientRect();
  return { vw:innerWidth, scrollW:document.documentElement.scrollWidth, title:B(title), line:B(line), lineText:line&&line.textContent, lineStar:S(line&&line.querySelector('svg:not(.is-off)'),'fill'),
    avg:S(sec.querySelector('.bfrv-avg'),'fontSize'), avgText:sec.querySelector('.bfrv-avg').textContent, barFill:S(sec.querySelector('.bfrv-bar i'),'backgroundColor'), bars:bars.length, barOverlap:barOverlap, sumOverlap:big.right>barsBox.left+0.5,
    chips:chips.map(function(c){return c.textContent;}), chipH:B(chips[0]).h, chipSel:S(sec.querySelector('.bfrv-chip[aria-pressed=true]'),'borderTopColor'), chipOff:S(chips[1],'borderTopColor'),
    rows:rows.length, av:B(row0.querySelector('.bfrv-av')), ph:B(ph), phR:S(ph,'borderTopLeftRadius'), repLine:S(rep,'borderLeftWidth')+' '+S(rep,'borderLeftColor'), repBg:S(rep,'backgroundColor'),
    tag:tag&&tag.textContent, tagC:S(tag,'color'), tagSvg:!!(tag&&tag.querySelector('svg')), report:sec.querySelectorAll('[data-rv-report]').length, helpful:/Helpful/i.test(sec.textContent),
    starFill:S(row0.querySelector('.bfrv-stars svg:not(.is-off)'),'fill'), inside:inside, overlap:overlap, all:B(sec.querySelector('[data-rv-all]')), allText:(sec.querySelector('[data-rv-all]')||{}).textContent,
    fonts:Array.prototype.slice.call(sec.querySelectorAll('*')).concat([sec]).filter(function(e){return getComputedStyle(e).fontFamily!==getComputedStyle(e.parentElement).fontFamily;}).length };
})()`;
async function inBrowser() {
  console.log("\n══ B. the page ══");
  const L = await browserLaunch();
  if (L.err) { check("B0. a headless Chromium starts", false, L.err); return; }
  const browser = L.browser, errs = [];
  try {
    for (const w of [360, 390, 430]) {
      const v = await openPage(browser, w, "listing.html?id=" + LST);
      await v.page.waitForSelector("#reviews .bfrv-row", { timeout: 20000 });
      await v.page.waitForTimeout(300);
      const m = await v.page.evaluate(MEASURE);
      check("B1. " + w + ": the rating line under the name: gold stars (#F2DC9A), 4.8 and (126)", m.line && m.title && m.line.t >= m.title.b - 0.5 && m.lineStar === GOLD && /4\.8\s*\(126\)/.test(m.lineText), J([m.line, m.title, m.lineStar, m.lineText]));
      check("B2. " + w + ": the summary: the big 4.8 (44 px), the five bars in #F2DC9A, beside each other without overlapping",
        m.avg === "44px" && m.avgText === "4.8" && m.barFill === GOLD && m.bars === 5 && !m.barOverlap && !m.sumOverlap, J([m.avg, m.barFill, m.bars, m.barOverlap, m.sumOverlap]));
      check("B3. " + w + ": the chips All, With photos, 5 stars, 4 stars, 3 and below, 32 px, All selected with the #22D3EE border",
        J(m.chips) === J(["All", "With photos", "5 stars", "4 stars", "3 and below"]) && m.chipH === 32 && m.chipSel === CYAN && m.chipOff !== CYAN, J([m.chips, m.chipH, m.chipSel, m.chipOff]));
      check("B4. " + w + ": the rows: 34 px avatars, gold stars, the cyan \"Verified purchase\" with its check, photos 64 x 64 radius 10, the reply's 2 px #22D3EE line on the faint cyan tint, Report, no Helpful",
        m.rows === 3 && m.av.w === 34 && m.av.h === 34 && m.starFill === GOLD && m.tag === "Verified purchase" && m.tagC === CYAN && m.tagSvg && m.ph.w === 64 && m.ph.h === 64 && m.phR === "10px" &&
        m.repLine === "2px " + CYAN && m.repBg === "rgba(34, 211, 238, 0.06)" && m.report === 3 && !m.helpful, J([m.rows, m.av, m.starFill, m.tag, m.tagC, m.ph, m.phR, m.repLine, m.repBg, m.report]));
      check("B5. " + w + ": NOTHING OVERLAPPING OR OFF SCREEN: no element past the screen's edges (the chip row scrolls), no avatar over its text, the page does not scroll sideways; the font is the page's own",
        m.inside === 0 && m.overlap === 0 && m.scrollW <= m.vw && m.fonts === 0, J([m.inside, m.overlap, m.scrollW, m.vw, m.fonts]));
      check("B6. " + w + ": the top 3 reviews and \"See all 126 reviews\"", m.allText === "See all 126 reviews" && m.all && m.all.h >= 44, J([m.allText, m.all]));
      if (w === 390) {
        await v.page.evaluate(() => { window.__rep = []; window.BFSafety = window.BFSafety || {}; window.BFSafety.openReport = function (x) { window.__rep.push(x); }; });
        await v.page.click("#reviews [data-rv-report]");
        const rep = await v.page.evaluate(() => window.__rep);
        check("B7. Report opens the safety system's report sheet for this review (BFSafety.openReport, type review)", rep.length === 1 && rep[0].type === "review" && rep[0].id === "88888881-8888-4888-8888-888888888881", J(rep));
        await v.page.click("#reviews [data-rv-all]");
        await v.page.waitForSelector("#bfrv-page .bfrv-row", { timeout: 10000 });
        const head = await v.page.evaluate(() => ({ t: document.querySelector("#bfrv-page .bfrv-title").textContent, c: document.querySelector("#bfrv-page .bfrv-count").textContent, rows: document.querySelectorAll("#bfrv-page .bfrv-row").length,
          sum: !!document.querySelector("#bfrv-page .bfrv-sum"), chips: document.querySelectorAll("#bfrv-page .bfrv-chip").length, fixed: getComputedStyle(document.getElementById("bfrv-page")).position }));
        await v.page.click('#bfrv-page [data-rv-filter="photos"]');
        await v.page.waitForFunction(() => document.querySelectorAll("#bfrv-page .bfrv-row").length === 1, null, { timeout: 10000 });
        const asked = v.R.calls.filter(c => /\/reviews\?filter=photos/.test(c)).length;
        await v.page.click('#bfrv-page [data-rv-filter="low"]');
        await v.page.waitForFunction(() => /No reviews match this\./.test(document.querySelector("#bfrv-page .bfrv-list").textContent), null, { timeout: 10000 });
        await v.page.click("#bfrv-page .bfrv-back");
        await v.page.waitForTimeout(300);
        const closed = await v.page.evaluate(() => !document.getElementById("bfrv-page"));
        check("B8. THE FULL LIST: \"Reviews\" with the count, the summary, the chips and the rows over the page; With photos asks for filter=photos and shows the one; 3 and below says none match; Back closes it",
          head.t === "Reviews" && head.c === "126" && head.rows === 3 && head.sum && head.chips === 5 && head.fixed === "fixed" && asked === 1 && closed, J([head, asked, closed]));
      }
      errs.push.apply(errs, v.errors); await v.ctx.close();
    }

    const z = await openPage(browser, 390, "listing.html?id=" + LST, { zero: true });
    await z.page.waitForSelector(".listing-title", { timeout: 20000 });
    await z.page.waitForFunction(() => window.BFReviews, null, { timeout: 10000 });
    await z.page.waitForTimeout(800);
    const zl = await z.page.evaluate(() => ({ line: document.getElementById("rvLine").hidden && !document.getElementById("rvLine").children.length, sec: document.getElementById("rvSection") ? document.getElementById("rvSection").hidden : document.getElementById("reviews").hidden, stars: document.querySelectorAll(".bfrv-stars").length }));
    check("B9. NOTHING AT ZERO REVIEWS on the listing: no line, no section, no stars", zl.line && zl.sec && zl.stars === 0, J(zl));
    errs.push.apply(errs, z.errors); await z.ctx.close();

    const o = await openPage(browser, 390, "order.html?id=" + ORD);
    await o.page.waitForSelector("[data-rv-order] .bfrv-write", { timeout: 20000 });
    const btn = await o.page.evaluate(() => { const b = document.querySelector("[data-rv-order] .bfrv-write"); return { t: b.textContent, h: b.getBoundingClientRect().height }; });
    await o.page.click("[data-rv-order] .bfrv-write");
    await o.page.waitForSelector(".bfrv-sheet .bfrv-pick", { timeout: 15000 });
    await o.page.click('.bfrv-sheet [data-rv-star="4"]');
    await o.page.fill(".bfrv-sheet textarea", "Great mug, holds a lot.");
    const big = await o.page.evaluate(() => { const c = document.createElement("canvas"); c.width = 3000; c.height = 2000; const g = c.getContext("2d");
      for (let i = 0; i < 400; i++) { g.fillStyle = "hsl(" + (i * 37 % 360) + ",70%," + (30 + i % 40) + "%)"; g.fillRect((i * 97) % 3000, (i * 53) % 2000, 140, 120); }
      return c.toDataURL("image/png").split(",")[1]; });
    for (let i = 0; i < 3; i++) {
      await o.page.setInputFiles(".bfrv-sheet input[type=file]", { name: "mug" + i + ".png", mimeType: "image/png", buffer: Buffer.from(big, "base64") });
      await o.page.waitForFunction(n => document.querySelectorAll(".bfrv-sheet .bfrv-thumb").length === n, i + 1, { timeout: 15000 });
    }
    const s = await o.page.evaluate(() => { const el = document.querySelector(".bfrv-sheet"), S = (e, p) => e ? getComputedStyle(e)[p] : null, B = e => { const r = e.getBoundingClientRect(); return { l: r.left, r: r.right, t: r.top, b: r.bottom, w: r.width, h: r.height }; };
      const stars = Array.prototype.map.call(el.querySelectorAll(".bfrv-pick svg"), x => B(x));
      return { h2: el.querySelector(".bfrv-w-t h2").textContent, sub: el.querySelector(".bfrv-w-t p").textContent, stars: stars.map(x => x.w + "x" + x.h), on: el.querySelectorAll(".bfrv-pick button.is-on").length,
        onFill: S(el.querySelector(".bfrv-pick button.is-on svg"), "fill"), word: el.querySelector(".bfrv-word").textContent, wordC: S(el.querySelector(".bfrv-word"), "color"),
        box: S(el.querySelector(".bfrv-box"), "borderTopColor"), left: el.querySelector(".bfrv-left").textContent, plus: el.querySelector(".bfrv-plus").hidden,
        post: el.querySelector(".bfrv-post").textContent, postBg: S(el.querySelector(".bfrv-post"), "backgroundColor"), postC: S(el.querySelector(".bfrv-post"), "color"), postH: B(el.querySelector(".bfrv-post")).h,
        note: el.querySelector(".bfrv-note").textContent, glass: !!el.closest(".bfcs") || el.classList.contains("bfcs") || !!document.querySelector(".bfcs .bfrv-w"),
        off: Array.prototype.slice.call(el.querySelectorAll(".bfrv-w *")).filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.left < -0.5 || r.right > innerWidth + 0.5); }).length };
    });
    check("B10. " + (btn.t === "Write a review" ? "" : "[" + btn.t + "] ") + "WRITE A REVIEW opens over the order: \"Rate your Hand-thrown mug\", \"You bought this on Dec 2 from Lee Ceramics\", five 40 px stars, four set and \"Really good\" in #F2DC9A",
      btn.t === "Write a review" && btn.h >= 40 && s.h2 === "Rate your Hand-thrown mug" && s.sub === "You bought this on Dec 2 from Lee Ceramics" && s.stars.length === 5 && s.stars.every(x => x === "40x40") && s.on === 4 && s.onFill === GOLD && s.word === "Really good" && s.wordC === GOLD,
      J([btn, s.h2, s.sub, s.stars, s.on, s.onFill, s.word, s.wordC]));
    check("B11. the text box with the cyan edge and \"23 / 1000\"; three photos and the add button gone; the solid #22D3EE \"Post review\" with #070B18 text; \"Shown with your name. Only buyers can review.\"; in the cosmic sheet's glass; nothing off screen",
      s.box === CYAN && s.left === "23 / 1000" && s.plus === true && s.post === "Post review" && s.postBg === CYAN && s.postC === INK && s.postH >= 44 && s.note === "Shown with your name. Only buyers can review." && s.glass && s.off === 0,
      J([s.box, s.left, s.plus, s.post, s.postBg, s.postC, s.note, s.glass, s.off]));
    await o.page.click(".bfrv-sheet .bfrv-post");
    await o.page.waitForFunction(() => { const b = document.querySelector("[data-rv-order] .bfrv-write"); return b && b.textContent === "Edit your review"; }, null, { timeout: 20000 });
    const up = o.R.uploads, posted = o.R.posted[0] || {};
    check("B12. PHOTOS ON THE POSTS' PATH: each photo shrunk (WebP or JPEG, under 600 KB) and sent to POST /api/posts/photos; the review posts 4 stars, the text and the 3 media ids",
      up.length === 3 && up.every(x => x.bytes > 0 && x.bytes < 600 * 1024 && /image\/(webp|jpeg)/.test(x.head)) && posted.stars === 4 && posted.body === "Great mug, holds a lot." && Array.isArray(posted.photos) && posted.photos.length === 3 &&
      // NAMED (Dec 13 2026, FX): the three media ids as a set. The uploads run at once and the fake answers ids in arrival order, so
      // photo 2 can carry id 3 (seen once in FX's suite run: 1, 3, 2), and the three photos are the same picture. BEFORE photo i had
      // to carry id i: p.media_id === "99999999-9999-4999-8999-99999999999" + (i + 1)
      posted.photos.map(p => p.media_id).sort().join() === ["1", "2", "3"].map(n => "99999999-9999-4999-8999-99999999999" + n).join() &&
      posted.photos.every(p => p.w > 0 && p.w <= 1600 && p.h <= 1600) && o.R.calls.every(c => !/\/api\/reviews\/photos/.test(c)),
      J([up.map(x => [x.bytes, (x.head.match(/image\/\w+/) || [])[0]]), posted]));
    check("B13. after posting, the order's button says \"Edit your review\"", true);
    errs.push.apply(errs, o.errors); await o.ctx.close();

    const mp = await openPage(browser, 390, "my-purchases.html");
    await mp.page.waitForSelector("[data-rv-order] .bfrv-write", { timeout: 20000 });
    const mpb = await mp.page.evaluate(id2 => ({ n: document.querySelectorAll(".bfrv-write").length, t: document.querySelector(".bfrv-write").textContent, other: document.querySelector('[data-rv-order="' + id2 + '"]').hidden }), ORD2);
    check("B14. MY PURCHASES: \"Write a review\" on the reviewable order only (the paid one shows nothing)", mpb.n === 1 && mpb.t === "Write a review" && mpb.other === true, J(mpb));
    errs.push.apply(errs, mp.errors); await mp.ctx.close();
    const mp2 = await openPage(browser, 390, "my-purchases.html", { reviewed: true });
    await mp2.page.waitForSelector("[data-rv-order] .bfrv-write", { timeout: 20000 });
    const ed = await mp2.page.evaluate(() => document.querySelector(".bfrv-write").textContent);
    check("B15. once written, \"Edit your review\"", ed === "Edit your review", ed);
    errs.push.apply(errs, mp2.errors); await mp2.ctx.close();

    const sr = await openPage(browser, 390, "listing.html?id=" + LST, { canReply: true });
    await sr.page.waitForSelector("#reviews [data-rv-reply]", { timeout: 20000 });
    const acts = await sr.page.evaluate(() => ({ reply: document.querySelectorAll("#reviews [data-rv-reply]").length, report: document.querySelectorAll("#reviews [data-rv-report]").length, first: document.querySelector("#reviews [data-rv-reply]").textContent }));
    await sr.page.click("#reviews [data-rv-reply]");
    await sr.page.waitForSelector(".bfrv-sheet textarea", { timeout: 15000 });
    const pre = await sr.page.evaluate(() => document.querySelector(".bfrv-sheet textarea").value);
    await sr.page.fill(".bfrv-sheet textarea", "Thank you so much");
    await sr.page.click(".bfrv-sheet .bfrv-post");
    await sr.page.waitForFunction(() => !document.querySelector(".bfrv-sheet textarea"), null, { timeout: 15000 }).catch(() => {});
    const sent = sr.R.posted.filter(x => x.reply).map(x => x.reply.body);
    check("B16. THE SELLER'S REPLY: on the seller's own reviews \"Reply\" (or \"Edit reply\" when there is one), no Report; a small black-glass box, the reply posted to the review",
      acts.reply === 3 && acts.report === 0 && acts.first === "Edit reply" && pre === "Thank you Maya, so glad it arrived safe." && J(sent) === J(["Thank you so much"]), J([acts, pre, sent]));
    errs.push.apply(errs, sr.errors); await sr.ctx.close();

    for (const zero of [false, true]) {
      const sp = await openPage(browser, 390, "seller.html?u=lee-ceramics", { zero });
      await sp.page.waitForSelector("#sfMetaRow", { timeout: 20000 });
      if (!zero) await sp.page.waitForSelector("#sec-reviews .bfrv-row", { timeout: 20000 }); else { await sp.page.waitForFunction(() => window.BFReviews, null, { timeout: 10000 }); await sp.page.waitForTimeout(800); }
      const st = await sp.page.evaluate(() => { const pill = document.querySelector("#sfMetaRow .bfrv-pill"), sec = document.getElementById("sec-reviews"), prod = document.getElementById("sec-products");
        return { pill: pill ? pill.textContent : null, edge: pill ? getComputedStyle(pill).borderTopColor : null, shown: !sec.hidden && getComputedStyle(sec).display !== "none", after: !!(prod && (prod.compareDocumentPosition(sec) & 4)),
          rows: sec.querySelectorAll(".bfrv-row").length, title: sec.querySelector(".sf-section-title").textContent, scrollW: document.documentElement.scrollWidth, vw: innerWidth }; });
      if (!zero) check("B17. THE STOREFRONT (/@handle): the gold-edged pill \"4.8 126 reviews\" in the meta row; \"Reviews\" after Products with the top three; nothing sideways",
        st.pill === "4.8126 reviews" && st.edge === GOLD && st.shown && st.after && st.rows === 3 && st.title === "Reviews" && st.scrollW <= st.vw, J(st));
      else check("B18. the storefront at zero reviews: no pill, no Reviews section", st.pill === null && !st.shown, J(st));
      errs.push.apply(errs, sp.errors); await sp.ctx.close();
    }

    for (const [w, zero] of [[390, false], [1440, false], [390, true]]) {
      const pp = await openPage(browser, w, "profile.html?id=" + LEE, { zero });
      await pp.page.waitForSelector("#pfs-tab-reviews", { timeout: 20000 });
      if (!zero) await pp.page.waitForSelector("#pfsRating .bfrv-pill", { timeout: 15000 }); else await pp.page.waitForTimeout(1200);
      const tabShown = await pp.page.evaluate(() => getComputedStyle(document.getElementById("pfs-tab-reviews")).display !== "none" && document.getElementById("pfs-tab-reviews").getBoundingClientRect().width > 0);
      await pp.page.click("#pfs-tab-reviews");
      await pp.page.waitForSelector(zero ? "#pfsReviews .bfrv-empty" : "#pfsReviews .bfrv-row", { timeout: 15000 });
      const pr = await pp.page.evaluate(() => { const pill = document.querySelector("#pfsRating .bfrv-pill"), handle = document.querySelector(".pfs-handle"), rv = document.getElementById("pfsReviews");
        return { pill: pill ? pill.textContent : null, under: pill && handle ? pill.getBoundingClientRect().bottom > handle.getBoundingClientRect().top && (innerWidth >= 700 || pill.getBoundingClientRect().top >= handle.getBoundingClientRect().bottom - 0.5) : null, rows: rv.querySelectorAll(".bfrv-row").length, empty: (rv.querySelector(".bfrv-empty") || {}).textContent || null,
          sum: !!rv.querySelector(".bfrv-sum"), rating: document.getElementById("pfsRating").hidden, scrollW: document.documentElement.scrollWidth, vw: innerWidth,
          off: Array.prototype.slice.call(rv.querySelectorAll("*")).filter(e => { const r = e.getBoundingClientRect(); return r.width && !e.closest(".bfrv-chips") && (r.left < -0.5 || r.right > innerWidth + 0.5); }).length }; });
      if (!zero) check("B19. " + w + ": THE PROFILE: the rating pill by the handle, and the Reviews tab (shown on " + (w < 700 ? "a phone" : "a desktop") + ") with the summary and the list, inside the screen",
        tabShown && pr.pill === "4.8126 reviews" && pr.under && pr.rows === 3 && pr.sum && pr.off === 0 && pr.scrollW <= pr.vw, J([tabShown, pr]));
      else check("B20. the profile at zero reviews: no pill (its place takes no room), the tab says \"No reviews yet.\" and draws no stars", pr.pill === null && pr.rating === true && pr.empty === "No reviews yet." && !pr.sum, J(pr));
      errs.push.apply(errs, pp.errors); await pp.ctx.close();
    }
    check("B21. no page errors (the listing at three widths and at zero, the order, My Purchases, the seller's reply, the storefront, the profile)", errs.length === 0, J(errs));
  } finally { await browser.close(); }
}

(async function () {
  statics();
  await dataChecks();
  await inBrowser();
  finish();
})().catch(e => { check("the check ran to the end", false, e && e.stack); finish(); });
