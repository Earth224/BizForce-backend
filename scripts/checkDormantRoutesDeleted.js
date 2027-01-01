/* ══════════════════════════════════════════════════════════════════════════
   checkDormantRoutesDeleted.js — twenty-one routes no page ever called are
   gone, everything else still registers, and nothing refers to what was
   removed with them.

   WHAT WAS REMOVED (routes only, in af4d434 — the six tables behind them,
   follows, favorites, posts, deals, websites and analytics_events, were then
   dropped by migration 123):
     social graph / directory  GET /api/search/businesses, POST and DELETE
                               /api/follow/:userId, GET /api/followers,
                               GET /api/following, POST and DELETE
                               /api/favorites/:businessId, GET /api/feed,
                               POST /api/posts, DELETE /api/posts/:id
                               (NAMED Nov 20 2026, P2-3: POST /api/posts and
                               DELETE /api/posts/:id are new routes again, over
                               migration 193's posts table, counted in ADDED and
                               no longer among the 404s; the old ones stay deleted)
     deals                     GET, POST /api/deals; PUT, DELETE /api/deals/:id
     websites                  GET, POST /api/websites; DELETE /api/websites/:id
     analytics                 GET /api/analytics, POST /api/analytics/event
     legacy profile images     POST /api/profile/upload-logo, upload-banner
   and the helpers only they used: enforceWebsiteLimit, validateDealInput,
   parseDealCloseDate, DEAL_STAGES, DEAL_AMOUNT_MAX.
   GET /api/analytics/summary is a DIFFERENT route, is called by
   analytics-dashboard.html, and stays.

   WHAT THIS PROVES, against the real server booted in this process:
     1. Each of the 21 is absent from the Express router and answers 404 over
        HTTP. (Unauthenticated: a route that still existed would answer 401
        from requireAuth, so 404 means the path is not mounted.)
     2. Every other route that server.js registered at f045991 still
        registers — computed from that commit's source minus the 21, not typed
        in — and the total is exactly that.
     3. No code in server.js names any of the removed helpers. Comments that
        mention them as history are ignored.

   MUTATE=revive  re-mounts GET /api/deals after boot, ahead of the 404
                  catch-all. Its 404 check and the route total must go red.
   MUTATE=revive-profile  re-mounts GET /api/profile/:username answering with
                  an email (launch hardening #1). Section 0 and the total must
                  go red.

   Starting server.js starts its intervals and crons as it always does; the
   run is over in seconds and nothing here writes to the database.
   ══════════════════════════════════════════════════════════════════════════ */

require("dotenv").config();

const fs = require("fs");
const http = require("http");
const path = require("path");
const { execSync } = require("child_process");
const REPO = path.join(__dirname, "..");
const SERVER_PATH = path.join(REPO, "server.js");
// NAMED (Dec 13 2026, FX): a free port of this run's own (the OS picks one for a moment, then it is let go), unless CHECK_PORT
// is set. BEFORE Number(process.env.CHECK_PORT || 4791): both mutations booted on 4791, so under the parallel mutation
// driver (mutPar 2) one run's requests reached the other's server and revive-profile "survived".
function freePort() {
  const r = require("child_process").spawnSync(process.execPath, ["-e",
    "const s=require('net').createServer();s.listen(0,'127.0.0.1',()=>{process.stdout.write(String(s.address().port));s.close();})"], { encoding: "utf8", timeout: 15000 });
  const p = Number(String(r.stdout || "").trim());
  if (!(p > 0)) throw new Error("could not find a free port: " + (r.error ? r.error.message : r.stderr));
  return p;
}
const PORT = Number(process.env.CHECK_PORT) || freePort();
const MUTATE = process.env.MUTATE || "";
const MUT = require("./_shared");
// One rule for every mutation runner (scripts/_shared.js): an unmatched search text is an ERROR, never a catch.
if (process.env.MUTATE === "all") MUT.runAllMutations(__filename, ["revive", "revive-profile"]);
if (MUTATE && MUTATE !== "revive" && MUTATE !== "revive-profile") { console.error("Unknown MUTATE=" + MUTATE + ". Known: revive, revive-profile"); process.exit(2); }

let failures = 0;
function check(label, ok, detail) {
  if (ok) console.log("    pass  " + label);
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + detail + "]" : "")); }
}

const DELETED = [
  ["get", "/api/search/businesses"], ["post", "/api/follow/:userId"], ["delete", "/api/follow/:userId"],
  ["get", "/api/followers"], ["get", "/api/following"], ["post", "/api/favorites/:businessId"],
  // NAMED (Nov 20 2026, P2-3): BEFORE ["post", "/api/posts"] and ["delete", "/api/posts/:id"] were here; AFTER they are P2-3's, in ADDED
  ["delete", "/api/favorites/:businessId"], ["get", "/api/feed"],
  ["get", "/api/deals"], ["post", "/api/deals"], ["put", "/api/deals/:id"], ["delete", "/api/deals/:id"],
  ["get", "/api/websites"], ["post", "/api/websites"], ["delete", "/api/websites/:id"],
  ["get", "/api/analytics"], ["post", "/api/analytics/event"],
  ["post", "/api/profile/upload-logo"], ["post", "/api/profile/upload-banner"]
];
const ORPHANS = ["enforceWebsiteLimit", "validateDealInput", "parseDealCloseDate", "DEAL_STAGES", "DEAL_AMOUNT_MAX"];
const BEFORE = "f045991";

/* ── what should still be there, from the source before the deletion ────── */
const ROUTE_RE = /^app\.(get|post|put|patch|delete)\(\s*["']([^"']+)["']/gm;
function routeList(src) { const out = []; let m; while ((m = ROUTE_RE.exec(src))) out.push(m[1] + " " + m[2]); ROUTE_RE.lastIndex = 0; return out; }
const OLD_SRC = execSync("git show " + BEFORE + ":server.js", { cwd: REPO, maxBuffer: 64 * 1024 * 1024 }).toString("utf8");
// NAMED (Nov 20 2026, P2-3): the old POST /api/posts and DELETE /api/posts/:id stay out of what f045991 contributes; P2-3 adds its own in ADDED.
const deletedKeys = new Set(DELETED.map(function (d) { return d[0] + " " + d[1]; }).concat(["post /api/posts", "delete /api/posts/:id"]));
/* Routes added since, each on purpose. The total stays exact: a route that is
   in neither list is still an extra. */
const ADDED = [
  ["post", "/api/engine-visits"],  // records an arrival from a Lead Radar reply (migration 128)
  ["post", "/api/agents/seo/audit"], // A real SEO audit, measured before it is explained
  ["post", "/api/confirm"],          // Ask before mailing: confirmed consent for marketing
  ["get", "/api/confirm"],           // Ask before mailing: confirmed consent for marketing
  ["post", "/api/agents/email/propose-sequence"], // File an email sequence for approval
  ["get", "/api/email/sequences"],                 // Let the owner see and stop every sequence
  ["get", "/api/email/sequences/:id"],             // Let the owner see and stop every sequence
  ["post", "/api/email/sequences/:id/status"],    // Let the owner see and stop every sequence
  ["post", "/api/agents/social/propose-post"],    // Publish approved posts to Bluesky
  ["post", "/api/agents/rd/demand-signals"],      // Read the radar as demand evidence
  ["get", "/api/command-center"],                 // Record every dispatch, and read the command center from facts (total 302 -> 303)
  ["post", "/api/agents/store/stock-margin"],     // The Store agent measures stock value, margin and reorder needs from your own inventory (total 303 -> 304)
  ["post", "/api/agents/vertical_marketing/claims-scan"], // Claims Scan runs both claim rulebooks over everything you publish (total 304 -> 305)
  ["post", "/api/agents/community/audience"],     // The Community agent counts each brand's audience from your own sign-ups (total 305 -> 306)
  ["post", "/api/agents/analytics/arrivals"],     // The Analytics agent counts arrivals per article from your own tracked links (total 306 -> 307)
  ["post", "/api/agents/seo/social-search"],      // The SEO agent measures copy for YouTube, TikTok and Instagram search (total 307 -> 308)
  ["get", "/api/leads/youtube-signals"],         // Every YouTube API unit is reserved against a daily cap before it is spent: YouTube finds shown apart (total 308 -> 309)
  ["get", "/api/sitemap/blog.xml"],             // Published blog posts are listed in a sitemap (total 309 -> 310)
  ["get", "/api/certifications/catalog"],       // BizCash is earned only by server-graded passes: the questions, without answers (total 310 -> 311)
  ["get", "/api/wallet/recipient"],             // BizCash is sent by username: who a username belongs to, for the confirm step (total 311 -> 312)
  ["get", "/api/your-data"],                    // Every member can see, download and delete their data: what is stored (total 312 -> 313)
  ["get", "/api/me/export"],                    // Every member can see, download and delete their data: the download (total 313 -> 314)
  ["post", "/api/me/delete"],                   // Every member can see, download and delete their data: deleting the account (total 314 -> 315)
  ["put", "/api/agent-schedules/:agent_type/pause"],  // Schedules can be paused without losing them (total 315 -> 316)
  ["put", "/api/agent-schedules/:agent_type/resume"],  // Schedules can be paused without losing them: resume (total 316 -> 317)
  ["get", "/api/me/trades"],                    // Every BizCash trade is recorded: the trade ledger (total 317 -> 318)
  ["get", "/api/me/trades.csv"],                // Every BizCash trade is recorded: the ledger as CSV (total 318 -> 319)
  ["get", "/api/me/trade-statement"],           // Every BizCash trade is recorded: the yearly statement (total 319 -> 320)
  ["get", "/api/me/terms"],                     // Terms with recorded acceptance: which version the member accepted (total 320 -> 321)
  ["post", "/api/me/terms/accept"],            // Terms with recorded acceptance: accepting the current version (total 321 -> 322)
  ["get", "/api/billing/consent"],              // Express consent to automatic renewal at checkout: the box's words, from PLAN_CONFIG (total 322 -> 323)
  // NAMED (Oct 27 2026, launch item #10): BEFORE 321 routes; AFTER 322, adding the business card's short link
  ["get", "/api/cards/slug/:slug"],             // bizforceai.net/c/<slug>: one card, the share route's allowlist and owner check (total 321 -> 322)
  // NAMED (Oct 28 2026, Termaximus Guide mode): BEFORE 322 routes; AFTER 323, adding Guide mode's one route
  ["post", "/api/guide/ask"],                   // Termaximus Guide mode: verified steps from lib/appMap.json, requireAuth + aiLimiter (total 322 -> 323)
  // NAMED (Oct 28 2026, member support): BEFORE 323 routes; AFTER 328, adding member support's five routes
  ["post", "/api/wallet/support"],             // Support with BizCash: the transfer's limits, kind support and a note (total 323 -> 324)
  ["get", "/api/support/me"],                  // the member's own support links, headline and page switches (total 324 -> 325)
  ["put", "/api/support/me"],                  // saves them: links normalized from the allow-list, at most five (total 325 -> 326)
  ["get", "/support/:username"],               // bizforceai.net/support/<username>: the support page, served with its own OG tags (total 326 -> 327)
  ["get", "/api/sitemap/support.xml"],         // the support pages members chose to list in search engines (total 327 -> 328)
  // NAMED (Oct 28 2026, the learning loop): BEFORE 328 routes; AFTER 336, adding its eight routes, each requireAuth
  ["get", "/api/agents/feedback/:taskId"],      // the member's rating of their own run, and its outcome (total 328 -> 329)
  ["put", "/api/agents/feedback/:taskId"],      // rate a run Helpful or Not helpful with a reason and comment; one per member per run (total 329 -> 330)
  ["post", "/api/agents/feedback/:taskId/pin"], // "Use this as an example": Helpful runs only, five per agent (total 330 -> 331)
  ["get", "/api/agents/:agentType/learning"],   // the score, outcomes, examples, preferences, suggestions and the exact guidance (total 331 -> 332)
  ["post", "/api/agents/:agentType/preferences"], // a preference typed or a suggestion accepted; eight at most (total 332 -> 333)
  ["put", "/api/agents/:agentType/preferences/:id"], // edit a preference (total 333 -> 334)
  ["delete", "/api/agents/:agentType/preferences/:id"], // remove a preference (total 334 -> 335)
  ["get", "/api/admin/agent-learning"],         // the owner's platform view: counts per agent, no member ids (total 335 -> 336)
  // NAMED (Oct 28 2026, members connect their own Bluesky): BEFORE 336 routes; AFTER 342, adding its six routes, each requireAuth
  ["post", "/api/social/bluesky/connect"],      // verify a handle and app password with Bluesky, store it encrypted; 5 an hour (total 336 -> 337)
  ["get", "/api/social/bluesky/status"],        // { connected, handle, status, since } only (total 337 -> 338)
  ["post", "/api/social/bluesky/disconnect"],   // deletes the member's connection row (total 338 -> 339)
  ["get", "/api/social/bluesky/automation"],    // "Post approved drafts automatically": the member's setting and its change log (total 339 -> 340)
  ["put", "/api/social/bluesky/automation"],    // turn it on or off; every change logged (total 340 -> 341)
  ["post", "/api/social/bluesky/propose-profile"], // file a display name / description update for approval, always (total 341 -> 342)
  // NAMED (Oct 29 2026, live activity for every agent): BEFORE 342 routes; AFTER 344, adding its two reads,
  // each requireAuth only, each answering only the caller's rows, neither calling the model (checkAgentLive)
  ["get", "/api/agents/live"],                  // all 18 agents' live activity, at most 24 KB (total 342 -> 343)
  ["get", "/api/agents/:type/live"],            // one agent's live activity, at most 3 KB (total 343 -> 344)
  // NAMED (Oct 29 2026, Executive Headquarters, Block 3a): BEFORE 344 routes; AFTER 345, adding the calendar's
  // read of the caller's own schedules, requireAuth only, writing nothing, calling no model (checkExecutiveHQ H6)
  ["get", "/api/agents/live/calendar"],         // each schedule's runs in a range of at most 62 days (total 344 -> 345)
  // NAMED (Oct 29 2026, the theme engine, Block 4a): BEFORE 345 routes; AFTER 352, adding its seven routes, each
  // requireAuth and limited per account, each answering only the caller's own themes and preferences (checkThemes E1–E8)
  ["get", "/api/themes"],                       // the member's saved themes, main theme, page themes and the themed page list (total 345 -> 346)
  ["post", "/api/themes"],                      // save a named theme, validated against the closed schema; 30 at most (total 346 -> 347)
  ["put", "/api/themes/apply"],                 // apply one to all pages, this page or selected pages (total 347 -> 348)
  ["put", "/api/themes/:id"],                   // rename it or change it (total 348 -> 349)
  ["delete", "/api/themes/:id"],                // delete it; pages that wore it go back to the main theme (total 349 -> 350)
  ["post", "/api/themes/reset"],                // a page, some pages, or everything back to the original (total 350 -> 351)
  ["post", "/api/themes/photo"],                // the backdrop photo: 5 MB, JPEG, PNG or WebP by its bytes, in the member's folder (total 351 -> 352)
  // NAMED (Oct 30 2026, members' music library, migration 155): BEFORE 352 routes; AFTER 360, adding its eight
  // routes, each requireAuth and rate-limited, each answering only the caller's own tracks and playlists (checkMusicPlayer A1–A12)
  ["get", "/api/music"],                        // the member's tracks, playlists, bytes used and the caps; never a storage path (total 352 -> 353)
  ["post", "/api/music/tracks"],                // upload: 25 MB, audio by its bytes, within 250 MB in all, in the private bucket (total 353 -> 354)
  ["put", "/api/music/tracks/:id"],             // rename it, or change its artist (total 354 -> 355)
  ["delete", "/api/music/tracks/:id"],          // delete it, its file, and its place in every playlist (total 355 -> 356)
  ["get", "/api/music/tracks/:id/url"],         // a signed URL for 10 minutes, never a public one (total 356 -> 357)
  ["post", "/api/music/playlists"],             // a playlist of the member's own tracks; 50 at most (total 357 -> 358)
  ["put", "/api/music/playlists/:id"],          // rename it, or its tracks in a new order (total 358 -> 359)
  ["delete", "/api/music/playlists/:id"],       // delete it; its tracks stay (total 359 -> 360)
  // NAMED (Oct 31 2026, profile designs, migration 156): BEFORE 360 routes; AFTER 362, adding its two routes,
  // each requireAuth and rate-limited, each writing only the caller's own profile (checkProfileDesign C0–C8)
  ["put", "/api/bfp/profile/design"],           // save the design, checked against the closed schema, or one of the member's own saved themes as its theme (total 360 -> 361)
  ["delete", "/api/bfp/profile/design"],        // "Reset profile design": back to the default look (total 361 -> 362)
  // NAMED (Oct 31 2026, the boombox-mixer, migration 157): BEFORE 362 routes; AFTER 364, adding the player's two
  // settings routes, each requireAuth and rate-limited, each the caller's own user_preferences row (checkMusicPlayer A12, H5)
  ["get", "/api/music/player"],                 // the member's finish and EQ, or the defaults (total 362 -> 363)
  ["put", "/api/music/player"],                 // save the finish and EQ, checked against a closed shape, ±12 dB (total 363 -> 364)
  // NAMED (Nov 1 2026, member gates and "Why?", migration 159): BEFORE 364 routes; AFTER 373, adding its nine routes,
  // each requireAuth and rate-limited, each reading or writing only the caller's own rows; the five member-gates
  // routes also requireActiveSubscription (checkGates N)
  ["get", "/api/member-gates/language"],         // the closed rule language the builder offers (total 364 -> 365)
  ["get", "/api/member-gates"],                  // the member's own gates (total 365 -> 366)
  ["post", "/api/member-gates"],                 // make one, the rule validated (total 366 -> 367)
  ["put", "/api/member-gates/:id"],              // change one, the rule validated again (total 367 -> 368)
  ["delete", "/api/member-gates/:id"],           // delete one (total 368 -> 369)
  ["post", "/api/member-gates/preview"],         // test a rule against the last 30 days of decisions; reads only (total 369 -> 370)
  ["get", "/api/gate-decisions"],                // the Decisions list, 20 a page, by agent and outcome (total 370 -> 371)
  ["get", "/api/gate-decisions/for"],            // the newest decision for one run, proposal or action (total 371 -> 372)
  ["get", "/api/gate-decisions/:id"],            // one decision, explained from its record (total 372 -> 373)
  // NAMED (Nov 1 2026, member triggers, migration 160): BEFORE 373 routes; AFTER 380, adding its seven routes, each
  // requireAuth and rate-limited, each reading or writing only the caller's own rows; the three writes and the
  // preview also requireActiveSubscription (checkTriggers G0, G)
  ["get", "/api/triggers/language"],             // the closed trigger language and the six templates (total 373 -> 374)
  ["get", "/api/triggers"],                      // the member's own triggers, with last value and last fired (total 374 -> 375)
  ["post", "/api/triggers"],                     // make one, against the closed schema, at most 10 (total 375 -> 376)
  ["put", "/api/triggers/:id"],                  // change one or switch it on or off (total 376 -> 377)
  ["delete", "/api/triggers/:id"],               // delete one and its firings (total 377 -> 378)
  ["get", "/api/triggers/firings"],              // the firings history, 20 a page, each with its decision id (total 378 -> 379)
  ["post", "/api/triggers/preview"],             // the last 30 days replayed; reads only (total 379 -> 380)
  // NAMED (Nov 1 2026, the agent network B6/B7, migration 161): BEFORE 380 routes; AFTER 383, adding its three routes,
  // each requireAuth and networkLimiter, each reading or writing only the caller's own rows; the switch also
  // requireActiveSubscription (checkAgentNetwork C, D, E)
  ["get", "/api/agents/network"],                // the 18 agents, the declared links and each link's recorded runs in a window (total 380 -> 381)
  ["get", "/api/agents/network/edge"],           // one link's runs, 20 a page, each with run.html and Why? (total 381 -> 382)
  ["put", "/api/agents/network/links"],          // switch a declared link off or on again; never add one (total 382 -> 383)
  // NAMED (Nov 1 2026, learning cycles B8/B9, migration 162): BEFORE 383 routes; AFTER 390, adding its seven routes,
  // each requireAuth, each reading or writing only the caller's own plan_cycles rows; the six writes also
  // requireActiveSubscription; the review is aiLimiter-limited and the rest cycleLimiter-limited (checkPlanCycles D, E, I)
  ["get", "/api/executive/cycles"],              // the member's cycles, each against the one before (total 383 -> 384)
  ["post", "/api/executive/cycles"],             // open the cycle for one finished plan of the member's (total 384 -> 385)
  ["post", "/api/executive/cycles/:id/review"],  // measure, one model call, verified numbers, a draft (total 385 -> 386)
  ["put", "/api/executive/cycles/:id"],          // the member edits the drafted review and next plan (total 386 -> 387)
  ["post", "/api/executive/cycles/:id/approve"], // approve; the next plan may then start through the plan route (total 387 -> 388)
  ["post", "/api/executive/cycles/:id/discard"], // discard the draft; the cycle is open again (total 388 -> 389)
  ["post", "/api/executive/cycles/:id/supersede"], // set a cycle aside (total 389 -> 390)
  // NAMED (Nov 1 2026, Termaximus answers from records B10): BEFORE 390 routes; AFTER 393, adding its three routes,
  // each requireAuth, each reading only the caller's own rows; the button answer and the suggestions are
  // recordsLimiter-limited and make no model call; the typed question is aiLimiter-limited and makes one Haiku
  // call inside Guide mode's daily allowance (checkTermaximusRecords B, C, D, E)
  ["get", "/api/guide/records/answer"],           // a button's question answered by template from the member's own record (total 390 -> 391)
  ["post", "/api/guide/records"],                 // a typed question: the model picks one offered record id; the answer is the template (total 391 -> 392)
  ["get", "/api/guide/suggestions"],              // ready-made triggers offered by rule from the member's own numbers; writes nothing (total 392 -> 393)
  // NAMED (Nov 3 2026, the schema check): BEFORE 393 routes; AFTER 394, adding /health's admin detail, requireAuth and
  // requireAdmin, which reads only the last schema check's result in this process (checkSchemaCheck H)
  ["get", "/api/admin/health"],                   // the schema line: any missing table and the migration to run; admins only (total 393 -> 394)
  // NAMED (Nov 3 2026, store connections): BEFORE 394 routes; AFTER 399, the five read-only store routes (checkStoreConnections C, W, S, Y, D)
  // NAMED (Nov 7 2026, Shopify on OAuth, migration 176): BEFORE this route's note said "Shopify verified by one GET and stored
  // encrypted; WooCommerce answers its Read-only authorize link". AFTER it connects WooCommerce only (its authorize link, read
  // or read_write as the member chose); a Shopify body answers 400 "Use Connect Shopify on the Store Agent page."
  ["post", "/api/store/connections"],             // connect WooCommerce: answers its authorize link; Shopify answers 400, use Connect Shopify (394 -> 395)
  ["post", "/api/store/woocommerce/callback"],    // the store hands over a Read key; any other permission is refused (395 -> 396)
  ["get", "/api/store/connections"],              // status, safe fields only (396 -> 397)
  ["delete", "/api/store/connections/:id"],       // disconnect: the connection, its synced rows and order summaries (397 -> 398)
  ["post", "/api/store/connections/:id/sync"],    // sync now, 6 a day (398 -> 399)
  // NAMED (Nov 3 2026, the Bluesky Mentions inbox): BEFORE 399 routes; AFTER 402, the inbox read on request and never
  // stored, a reply drafted by the model, and the draft filed for approval (checkBlueskyMentions R, D, F)
  ["get", "/api/social/bluesky/mentions"],                 // one listNotifications call, mentions, replies and quotes only; 12 an hour, 60 a day (399 -> 400)
  ["post", "/api/social/bluesky/mentions/draft-reply"],    // one reply drafted from the post's text only; 10 an hour, 30 a day (400 -> 401)
  ["post", "/api/social/bluesky/mentions/propose-reply"],  // the drafted reply filed for approval, never run automatically (401 -> 402)
  // NAMED (Nov 3 2026, Connect Mastodon, migration 165): BEFORE 402 routes; AFTER 408, a member's own Mastodon account
  // connected with a personal access token, every request through guardedFetch's JSON mode (checkMastodonConnect)
  ["post", "/api/social/mastodon/connect"],        // the server and token, verified by two reads; 5 an hour (402 -> 403)
  ["get", "/api/social/mastodon/status"],          // { connected, account, status, since, max_characters } (403 -> 404)
  ["post", "/api/social/mastodon/disconnect"],     // deletes the connection, always open (404 -> 405)
  ["get", "/api/social/mastodon/automation"],      // "Post approved drafts automatically" and its log (405 -> 406)
  ["put", "/api/social/mastodon/automation"],      // on needs a subscription and a connection; off never does (406 -> 407)
  ["post", "/api/social/mastodon/propose-post"],   // a drafted Mastodon post filed for approval (407 -> 408)
  // NAMED (Nov 4 2026, campaign sharing, migration 166): BEFORE 408 routes; AFTER 413, a crowdfunding campaign's public
  // page, off by default, its sitemap, the owner's two share routes and the member's by-share lookup (checkCampaignSharing)
  ["get", "/api/crowdfunding/campaigns/by-share/:shareId"],  // a shared, active campaign's list item for the donate flow; login only (408 -> 409)
  ["put", "/api/crowdfunding/campaigns/:id/share"],          // share_on and discoverable, owner only, with a subscription (409 -> 410)
  ["post", "/api/crowdfunding/campaigns/:id/share/new-link"], // a new share_id; the old link stops working (410 -> 411)
  ["get", "/campaign/:shareId"],                             // the public page, served while shared and the owner's plan is active (411 -> 412)
  ["get", "/api/sitemap/campaigns.xml"],                     // shared, discoverable, active campaigns whose owner's plan is active (412 -> 413)
  // NAMED (Nov 4 2026, the Media Library, migration 167): BEFORE 413 routes; AFTER 419, a member's own images and short
  // videos, byte-checked, location data removed, reusable, never deleted while in use (checkMediaLibrary)
  ["post", "/api/media"],                                    // upload one file: sniffed, stripped, hashed, deduped, within 250 MB; with a subscription (413 -> 414)
  ["get", "/api/media"],                                     // the member's own items, newest first, 60 a page (414 -> 415)
  ["get", "/api/media/usage"],                               // bytes used, the cap and the count (415 -> 416)
  ["patch", "/api/media/:id"],                               // the label and alt text, owner only (416 -> 417)
  ["get", "/api/media/:id/uses"],                            // where the file is used, from the member's own rows (417 -> 418)
  ["delete", "/api/media/:id"],                              // refused with 409 while in use; else the file, then the row (418 -> 419)
  // NAMED (Nov 5 2026, mailbox connection, migration 169): BEFORE 419 routes; AFTER 424, a member's own mailbox by app
  // password, read only, read on request and never stored (checkMailboxConnect)
  ["post", "/api/mailbox/connect"],                          // the IMAP login and the SMTP auth check, then the sealed row; with a subscription (419 -> 420)
  ["get", "/api/mailbox/status"],                            // connected, provider, address, status, since; never the secret (420 -> 421)
  ["post", "/api/mailbox/disconnect"],                       // deletes the row; always open (421 -> 422)
  ["get", "/api/mailbox/inbox"],                             // the newest 30 by UID, INBOX opened read-only, never stored (422 -> 423)
  ["get", "/api/mailbox/inbox/:uid"],                        // one message as plain text, at most 2 MB, attachments listed only (423 -> 424)
  // NAMED (Nov 5 2026, mailbox replies, migration 170): BEFORE 424 routes; AFTER 426, an AI-drafted reply to one message,
  // filed for approval and sent from the member's own address only to the sender (checkMailboxReply)
  ["post", "/api/mailbox/inbox/:uid/draft-reply"],           // reads the message read-only, drafts one plain-text reply; with a subscription (424 -> 425)
  ["post", "/api/mailbox/propose-reply"],                    // re-reads that message's headers only, files a send_mailbox_reply proposal; never sends (425 -> 426)
  // NAMED (Nov 6 2026, card upgrades C1, migration 171): BEFORE 426 routes; AFTER 431, the card page served with its own
  // preview tags, daily counts that store nothing about visitors, and the cards sitemap (checkCardUpgrades)
  ["get", "/c/:slug"],                                       // card-view.html with the card's head; counts a view; 404 unless the owner is public (426 -> 427)
  ["get", "/card/:token"],                                   // the same, by share token, for a card without a short link (427 -> 428)
  ["post", "/api/cards/tap"],                                // public: one added to a card's tel, email, save or support count; 204 (428 -> 429)
  ["get", "/api/digital-cards/:id/stats"],                   // the owner's own 30 days of counts; anyone else's card is a 404 (429 -> 430)
  ["get", "/api/sitemap/cards.xml"],                         // discoverable cards with a short link whose owner is public (430 -> 431)
  // NAMED (Nov 6 2026, card upgrades C2, migration 172): BEFORE 431 routes; AFTER 435, an opt-in lead form on a card, with
  // consent recorded, and the owner's Leads list (checkCardLeads)
  ["post", "/api/cards/lead"],                               // public: one lead for a card whose form is on; token, honeypot, caps, dedupe (431 -> 432)
  ["get", "/api/digital-cards/:id/leads"],                   // the owner's own leads for one card, 50 a page; anyone else's card is a 404 (432 -> 433)
  ["patch", "/api/card-leads/:id"],                          // the owner marks one of their own leads read or archived (433 -> 434)
  ["delete", "/api/card-leads/:id"],                         // the owner deletes one of their own leads (434 -> 435)
  // NAMED (Nov 6 2026, Outlook sign-in, migration 173): BEFORE 435 routes; AFTER 437, Sign in with Microsoft for Your
  // Inbox: a state and a PKCE verifier stored, then the code exchanged as the signed-in member (checkMailboxOutlook)
  ["post", "/api/mailbox/microsoft/start"],                  // subscribed: stores a single-use state, returns Microsoft's sign-in URL; 503 until configured (435 -> 436)
  ["post", "/api/mailbox/microsoft/finish"],                 // subscribed: consumes the state, exchanges the code, seals both tokens, verifies, stores (436 -> 437)
  // NAMED (Nov 6 2026, Google Wallet, migration 174): BEFORE 437 routes; AFTER 438, a public card's "Add to Google Wallet"
  // link: the card's public fields only, while its owner is entitled, signed offline; writes nothing (checkGoogleWallet)
  ["get", "/api/cards/google-wallet"],                       // public: 302 to Google's save link; 503 until configured; 404 for a missing or lapsed card (437 -> 438)
  // NAMED (Nov 6 2026, store changes, migration 175): BEFORE 438 routes; AFTER 441, a WooCommerce price or stock change
  // proposed for approval, the member's record of changes, and an undo filed the same way (checkStoreChanges)
  ["post", "/api/store/changes/propose"],                    // subscribed: one live read of the item, then a proposal; never executes (438 -> 439)
  ["get", "/api/store/changes"],                             // login-only: the member's own change log, newest first, 50 a page (439 -> 440)
  ["post", "/api/store/changes/:id/undo"],                   // subscribed: files the reverse change as a new proposal (440 -> 441)
  // NAMED (Nov 7 2026, Shopify on OAuth, migration 176): BEFORE 441 routes; AFTER 446, Connect Shopify (a single-use state, then
  // the HMAC-verified callback's code exchanged as the signed-in member), the location stock changes apply at, and Shopify's
  // HMAC-verified webhooks (checkShopifyConnect)
  ["post", "/api/store/shopify/start"],                      // subscribed: stores a single-use state, returns Shopify's authorize URL; 503 until configured (441 -> 442)
  ["post", "/api/store/shopify/finish"],                     // subscribed: HMAC, timestamp, shop, state; the code exchanged; both tokens sealed; stored (442 -> 443)
  ["get", "/api/store/connections/:id/locations"],           // login-only: the member's own Shopify shop's active locations, read live (443 -> 444)
  ["put", "/api/store/connections/:id/location"],            // login-only: the location stock changes apply at, one of the live list (444 -> 445)
  ["post", "/api/webhooks/shopify"],                         // public, raw body, HMAC-verified: app/uninstalled and the privacy topics, deduped (445 -> 446)
  // NAMED (Nov 7 2026, YouTube uploads, migration 177): BEFORE 446 routes; AFTER 458, Connect YouTube (Google OAuth with PKCE),
  // a member's private videos (a signed upload, then a streamed check), uploads and removals filed for approval, and a
  // status read (checkYoutubeUploads)
  ["post", "/api/youtube/start"],                            // subscribed: stores a single-use state and a sealed PKCE verifier, returns Google's authorize URL; 503 until configured (446 -> 447)
  ["post", "/api/youtube/finish"],                           // subscribed: state, code, verifier; both scopes required; tokens sealed; the channel stored (447 -> 448)
  ["get", "/api/youtube/status"],                            // login-only: the member's own connection, never a token; youtube_available (448 -> 449)
  ["post", "/api/youtube/disconnect"],                       // login-only: revoke as a best effort, the row and this purpose's states deleted (449 -> 450)
  ["post", "/api/videos/upload-url"],                        // subscribed: a signed upload URL into the private bf-video bucket; 503 until configured (450 -> 451)
  ["post", "/api/videos/finalize"],                          // subscribed: the object streamed, sniffed, counted and hashed; refused objects deleted (451 -> 452)
  ["get", "/api/videos"],                                    // login-only: the member's own videos, never a path, hash or session (452 -> 453)
  ["delete", "/api/videos/:id"],                             // login-only: a ready video the member owns, refused while a proposal names it (453 -> 454)
  ["post", "/api/youtube/propose-upload"],                   // subscribed: validated metadata frozen in a proposal; never executes (454 -> 455)
  ["post", "/api/youtube/draft-metadata"],                   // subscribed: an AI draft of the title, description and tags; nothing stored (455 -> 456)
  ["post", "/api/youtube/videos/:id/propose-delete"],        // subscribed: removal from YouTube filed as a proposal; never executes (456 -> 457)
  ["get", "/api/youtube/videos/:id/status"],                 // login-only: videos.list status and processing for the member's own uploaded video, 1 unit (457 -> 458)
  // NAMED (Nov 7 2026, TikTok posting, migration 178): BEFORE 458 routes; AFTER 466, Connect TikTok (Login Kit for Web, a
  // single-use state), TikTok's creator_info read live, a post filed for approval with TikTok's posting rules, an AI caption
  // draft, and a post's status read (checkTiktokPosting)
  ["post", "/api/tiktok/start"],                             // subscribed: stores a single-use state, returns TikTok's authorize URL; 503 until configured (458 -> 459)
  ["post", "/api/tiktok/finish"],                            // subscribed: state, code; both scopes required; tokens sealed before the user read; stored (459 -> 460)
  ["get", "/api/tiktok/status"],                             // login-only: the member's own connection, never a token; tiktok_available (460 -> 461)
  ["post", "/api/tiktok/disconnect"],                        // login-only: revoke as a best effort, the row and this purpose's states deleted (461 -> 462)
  ["get", "/api/tiktok/creator-info"],                       // login-only: creator_info read live for the member's own account (462 -> 463)
  ["post", "/api/tiktok/propose-post"],                      // subscribed: TikTok's rules checked against a fresh creator_info, frozen in a proposal; never executes (463 -> 464)
  ["post", "/api/tiktok/draft-caption"],                     // subscribed: an AI draft of the caption; nothing stored (464 -> 465)
  ["get", "/api/tiktok/videos/:id/status"],                  // login-only: the post's status fetched for the member's own video, recorded when it changed (465 -> 466)
  // NAMED (Nov 7 2026, Instagram posting, migration 179): BEFORE 466 routes; AFTER 474, Connect Instagram (Instagram Login, a
  // single-use state, the long-lived token sealed before /me), a post filed for approval (JPEG photos or a Reel), an AI caption
  // draft, the member's own posts listed, and a slow post finished on demand, published once (checkInstagramPosting)
  ["post", "/api/instagram/start"],                          // subscribed: stores a single-use state, returns Instagram's authorize URL; 503 until configured (466 -> 467)
  ["post", "/api/instagram/finish"],                         // subscribed: state, code; short token swapped at once; long-lived token sealed before /me; professional accounts only (467 -> 468)
  ["get", "/api/instagram/status"],                          // login-only: the member's own connection, never a token; instagram_available (468 -> 469)
  ["post", "/api/instagram/disconnect"],                     // login-only: the row and this purpose's states deleted (469 -> 470)
  ["post", "/api/instagram/propose-post"],                   // subscribed: every photo's bytes checked JPEG, or the Reel's type, frozen in a proposal; never executes (470 -> 471)
  ["post", "/api/instagram/draft-caption"],                  // subscribed: an AI draft of the caption; nothing stored (471 -> 472)
  ["get", "/api/instagram/posts"],                           // login-only: the member's own Instagram posts, newest first (472 -> 473)
  ["get", "/api/instagram/posts/:id/status"],                // login-only: the member's own post rechecked, published once under a compare-and-set claim (473 -> 474)
  // NAMED (Nov 7 2026, item 8 part 3b, Facebook Pages); migration 180: BEFORE 474 routes; AFTER 485, Connect Facebook (Facebook Login, a
  // single-use state, the user token sealed, then a Page chosen from those the member manages), a post filed for approval (text,
  // photos or a video), an AI caption draft, the member's own posts listed, a post's status, and a removal filed for approval
  // (checkFacebookPages)
  ["post", "/api/facebook/start"],                           // subscribed: stores a single-use state, returns Facebook's authorize URL; 503 until configured (474 -> 475)
  ["post", "/api/facebook/finish"],                          // subscribed: state, code; every scope granted; the long-lived user token sealed; Pages listed to choose from (475 -> 476)
  ["get", "/api/facebook/pages"],                            // login-only: the Pages to choose from, names only, never a token (476 -> 477)
  ["post", "/api/facebook/choose-page"],                     // subscribed: one listed Page chosen, its token sealed, the user token dropped (477 -> 478)
  ["get", "/api/facebook/status"],                           // login-only: the member's own connection, never a token; facebook_available (478 -> 479)
  ["post", "/api/facebook/disconnect"],                      // login-only: the row and this purpose's states deleted (479 -> 480)
  ["post", "/api/facebook/propose-post"],                    // subscribed: text, photos or a video checked and fingerprinted, frozen in a proposal; never executes (480 -> 481)
  ["post", "/api/facebook/draft-caption"],                   // subscribed: an AI draft of the post text; nothing stored (481 -> 482)
  ["get", "/api/facebook/posts"],                            // login-only: the member's own Facebook posts, newest first (482 -> 483)
  ["get", "/api/facebook/posts/:id/status"],                 // login-only: the member's own post rechecked; permalink and video state recorded (483 -> 484)
  ["post", "/api/facebook/posts/:id/propose-delete"],        // login-only: removal filed as a proposal, once per post; never executes; a removal stays free (484 -> 485)
  // NAMED (Nov 8 2026, Etsy store connection, migration 181): BEFORE 485 routes; AFTER 487, Connect Etsy (OAuth 2.0 with PKCE, a
  // single-use state with a sealed verifier, both tokens sealed before the shop is read) (checkEtsyConnect)
  ["post", "/api/store/etsy/start"],                         // subscribed: stores a single-use state and a sealed PKCE verifier, returns Etsy's authorize URL; 503 until configured (485 -> 486)
  ["post", "/api/store/etsy/finish"],                        // subscribed: state consumed once, the code exchanged with the verifier, both tokens sealed, the shop read, stored (486 -> 487)
  // NAMED (Nov 8 2026, Amazon store connection, migration 182): BEFORE 487 routes; AFTER 489, Connect Amazon (the SP-API website
  // authorization workflow: a marketplace chosen first, a single-use state, both LWA tokens sealed before the SP-API is read) (checkAmazonConnect)
  ["post", "/api/store/amazon/start"],                       // subscribed: the marketplace checked, a single-use state stored, returns Seller Central's consent URL; 503 until configured (487 -> 488)
  ["post", "/api/store/amazon/finish"],                      // subscribed: the seller id checked, state consumed once, the code exchanged, both tokens sealed, participation read, stored (488 -> 489)
  // NAMED (Nov 10 2026, orbit top half): BEFORE 489 routes; AFTER 490, the dashboard's live figures in one read-only answer (checkDashboardTop)
  ["get", "/api/dashboard/top"],                             // login-only, read-only: the caller's own figures, null with a reason when unreadable; 60 s per-member cache (489 -> 490)
  // NAMED (Nov 11 2026, orbit stage 2): BEFORE 490 routes; AFTER 491, the orbit's satellites and sparks between reads of /top (checkOrbitStage2)
  ["get", "/api/dashboard/pulse"],                           // login-only, read-only: agents running now and events since ?since=, 15 s per-member cache, 6 a minute (490 -> 491)
  // NAMED (Nov 14 2026, L1): BEFORE 491 routes; AFTER 492, the owner's price-change notice to subscribers (checkLegalL1)
  ["post", "/api/admin/price-change-notice"],                // admin only: emails each billed subscriber once, 7 to 30 days ahead; never changes a Stripe price (491 -> 492)
  // NAMED (Nov 15 2026, W2): BEFORE 492 routes; AFTER 494, the owner's Shopify data requests (checkShopifyWebhooks K)
  ["get", "/api/admin/shopify-data-requests"],               // admin only, read-only: open and recently answered data requests with their deadlines (492 -> 493)
  ["post", "/api/admin/shopify-data-requests/:id/answered"], // admin only: sets answered_at on a customers/data_request receipt, nothing else (493 -> 494)
  // NAMED (Nov 17 2026, TK1): BEFORE 494 routes; AFTER 495, the preview TikTok's content-sharing guidelines ask for (checkTiktokPosting K19, K20)
  ["get", "/api/videos/:id/preview"],                        // login-only, never cached: a 10-minute signed address to the member's own video file; 410 once deleted (494 -> 495)
  // NAMED (Nov 18 2026, BV1, migration 187): BEFORE 495 routes; AFTER 497, a video over 50 MB sent in parts (checkYoutubeUploads BV9 to BV20)
  ["post", "/api/videos/part-url"],                          // subscription, own limiter: a signed upload URL for ONE part of the member's own upload (495 -> 496)
  ["post", "/api/videos/part-done"],                         // subscription, own limiter: the part's size read from Storage, then recorded with its sha256 (496 -> 497)
  // NAMED (Nov 19 2026, P2-1, migrations 189 and 190): BEFORE 497 routes; AFTER 507, the phone app shell (checkInbox, checkHandles, checkHomeStarter, checkProfileShell)
  ["get", "/api/inbox/conversations"],                       // login-only: the member's own conversations, grouped, with unread counts (497 -> 498)
  ["get", "/api/inbox/person/:userId"],                      // login-only: a thread's other member, handle, name and avatar only; 404 for no member (498 -> 499)
  ["post", "/api/inbox/read/:userId"],                       // login-only: marks the member's own unread message notices from that person read (499 -> 500)
  ["get", "/api/inbox/counts"],                              // login-only: counts of the member's own unread notices, messages and waiting approvals (500 -> 501)
  ["post", "/api/notifications/read-all"],                   // login-only: marks the member's own unread notices read (501 -> 502)
  ["get", "/api/me/place"],                                  // login-only: the member's own place for Local and the country codes (502 -> 503)
  ["put", "/api/me/place"],                                  // login-only: saves the member's own place, checked by lib/places.js (503 -> 504)
  ["get", "/api/bfp/profile/me/stats"],                      // login-only: the member's own sales count and BizCash balance (504 -> 505)
  ["get", "/api/bfp/profile/:userId/stats"],                 // PUBLIC, gated by ownerPagePublic: a public page's completed sales count only (505 -> 506)
  ["get", "/api/home/starter"],                              // login-only: newest listings with a photo, shared campaigns, public member pages (506 -> 507)
  // NAMED (Nov 20 2026, P2-2, migration 191): BEFORE 507 routes; AFTER 523, reports, blocks, mutes, the owner's moderation queue, copyright
  // notices and the upload check (checkReports, checkBlocks, checkModerationQueue, checkCopyrightNotices, checkContentPolicy)
  ["post", "/api/reports"],                                  // login-only, 20 an hour: one open report per member per item (507 -> 508)
  ["post", "/api/blocks"],                                   // login-only, 60 changes an hour: the member's own block (508 -> 509)
  ["delete", "/api/blocks/:userId"],                         // login-only: removes the member's own block (509 -> 510)
  ["post", "/api/mutes"],                                    // login-only, 60 changes an hour: the member's own mute (510 -> 511)
  ["delete", "/api/mutes/:userId"],                          // login-only: removes the member's own mute (511 -> 512)
  ["get", "/api/me/safety"],                                 // login-only: the member's own blocks and mutes, for Settings (512 -> 513)
  ["get", "/api/me/relation"],                               // login-only: whether the member blocked or muted someone; never whether they were blocked (513 -> 514)
  ["get", "/api/admin/moderation"],                          // admin only, read-only: the queue's tabs (514 -> 515)
  ["get", "/api/admin/moderation/storage"],                  // admin only, read-only: storage used against 1 GB (515 -> 516)
  ["get", "/api/admin/moderation/item/:id"],                 // admin only, read-only: one queued item with its author's history and reports (516 -> 517)
  ["post", "/api/admin/moderation/item/:id/decide"],         // admin only: keep, hide or remove, logged, the author and reporters told (517 -> 518)
  ["post", "/api/admin/moderation/notice/:id/court-filed"],  // admin only: a countered notice whose claimant filed in court is not restored (518 -> 519)
  ["post", "/api/copyright/notices"],                        // PUBLIC, 5 an hour per address: a copyright notice, queued at priority 1 (519 -> 520)
  ["get", "/api/copyright/counter/:id"],                     // login-only: a notice about the member's own removed material (520 -> 521)
  ["post", "/api/copyright/counter/:id"],                    // login-only, 5 an hour: the member's counter-notice (521 -> 522)
  ["post", "/api/bfp/upload-check"],                         // login-only: the member's own just-uploaded file checked by its bytes; removed when refused (522 -> 523)
  // NAMED (Nov 20 2026, P2-3, migrations 193 and 194): BEFORE 523 routes; AFTER 545, posts, the Following feed, Talk, Like, Save, Share,
  // Follow and the public post page (checkPosts, checkSocialGraph, checkPostMedia, checkPublicPostPage)
  ["post", "/api/posts/photos"],                             // login and plan, 80 an hour: one post photo or thumbnail, 600 KB at most (523 -> 524)
  ["post", "/api/posts"],                                    // login and plan: a text or photo post, screened, 10 a day (524 -> 525)
  ["get", "/api/posts/saved"],                               // login-only: the member's own saved posts, private (525 -> 526)
  ["get", "/api/posts/by/:userId"],                          // PUBLIC, gated by ownerPagePublic and blocks: a member's posts (526 -> 527)
  ["get", "/api/posts/:id"],                                 // login-only: one post the viewer may see (527 -> 528)
  ["patch", "/api/posts/:id"],                               // login-only: the author edits the text, screened again (528 -> 529)
  ["delete", "/api/posts/:id"],                              // login-only: the author deletes it (status removed) (529 -> 530)
  ["get", "/api/posts/:id/comments"],                        // login-only: Talk, blocks and mutes respected (530 -> 531)
  ["post", "/api/posts/:id/comments"],                       // login-only, 60 an hour: a comment or a reply, screened (531 -> 532)
  ["delete", "/api/comments/:id"],                           // login-only: the commenter's own, a tombstone (532 -> 533)
  ["post", "/api/comments/:id/hide"],                        // login-only: the post's author hides a comment on their post (533 -> 534)
  ["post", "/api/posts/:id/like"],                           // login-only, 200 an hour (534 -> 535)
  ["delete", "/api/posts/:id/like"],                         // login-only (535 -> 536)
  ["post", "/api/posts/:id/save"],                           // login-only (536 -> 537)
  ["delete", "/api/posts/:id/save"],                         // login-only (537 -> 538)
  ["post", "/api/posts/:id/share"],                          // login-only: one counted share per member per post per day (538 -> 539)
  ["get", "/api/feed/following"],                            // login-only: the Following feed, 10 at a time (539 -> 540)
  ["post", "/api/follows"],                                  // login-only, 100 a day (540 -> 541)
  ["delete", "/api/follows/:userId"],                        // login-only (541 -> 542)
  ["get", "/api/follows/:userId/counts"],                    // PUBLIC, gated by ownerPagePublic and blocks: the two counts (542 -> 543)
  ["get", "/api/follows/:userId/:which"],                    // login-only: followers or following, blocks respected (543 -> 544)
  ["get", "/p/:id"],                                         // PUBLIC: a public post's page with its OG tags; 404 for anything else (544 -> 545)
  // NAMED (Nov 21 2026, P3-2, migration 199): BEFORE 545 routes; AFTER 547, the owner's Verified sellers list and un-verify
  // (checkVerifiedBadge, checkUnsubscribedSurface EXPECTED_ADMIN)
  ["get", "/api/admin/verified"],                            // admin only: the seller and official badges, and ?handle= to find one (545 -> 546)
  ["post", "/api/admin/unverify/:userId"],                    // admin only: removes the seller or official badge; a paid member keeps "member" (546 -> 547)
  // NAMED (Nov 21 2026, P3-1B): BEFORE 547 routes; AFTER 548, the posts sitemap (checkPublicPostPage, routeAccess PUBLIC)
  ["get", "/api/sitemap/posts.xml"],                          // PUBLIC: members' public posts with Show in Google on, cached ten minutes (547 -> 548)
  // NAMED (Nov 23 2026, P3-3, migration 202): BEFORE 548 routes; AFTER 552, the one category list, the composer's facts and a Need marked Found
  // (checkPostIntent, routeAccess P and F)
  ["get", "/api/categories"],                                // PUBLIC: the one category list from the categories table (548 -> 549)
  ["get", "/api/posts/composer"],                           // login-only: the member's place and active listings and services, for the composer (549 -> 550)
  ["post", "/api/posts/:id/found"],                         // login-only: the poster marks their Need Found (550 -> 551)
  ["delete", "/api/posts/:id/found"],                       // login-only: the poster reopens their Need (551 -> 552)
  // NAMED (Nov 23 2026, LR-1): BEFORE 552 routes; AFTER 553, the one send route (checkLeadRadarRepair, routeAccess M plus the owner check)
  ["post", "/api/agents/sales/send-approved"],              // members, owner only: posts exactly the reply a person approved, for one Bluesky lead (552 -> 553)
  // NAMED (Nov 23 2026, LR-2, migration 204): BEFORE 553 routes; AFTER 559: seven owner-only Lead Radar routes removed (REMOVED below) and
  // thirteen added: Lead Radar for every member (lib/leadRoutes.js, checkLeadRadarMember) and a member's Threads account
  // (lib/threadsRoutes.js, checkThreadsConnect). GET /api/leads keeps its path, now the member's own leads.
  ["get", "/api/leads/fingerprint"],                         // members: the member's Fingerprint (553 -> 554)
  ["put", "/api/leads/fingerprint"],                         // members: edit it; edited fields are locked against rebuilds (554 -> 555)
  ["post", "/api/leads/fingerprint/rebuild"],                // members: build it again from listings, Offer posts and profile (555 -> 556)
  ["post", "/api/leads/fingerprint/suggest"],                // members: up to 6 search phrases, one model call on the member's allowance (556 -> 557)
  ["get", "/api/leads/summary"],                             // members: the dashboard tile and the orbit count (557 -> 558)
  ["post", "/api/leads/:id/status"],                         // members: Save, Not a fit, won or lost (558 -> 559)
  ["post", "/api/leads/:id/draft"],                          // members: one drafted reply, on the member's allowance, nothing posted (559 -> 560)
  ["post", "/api/leads/:id/send"],                           // members: posts exactly the approved text from the member's own account (560 -> 561)
  ["get", "/api/leads/archive"],                             // owner only (in the handler): the old platform leads, read only (561 -> 562)
  ["get", "/api/social/threads/connect"],                    // members: Meta's sign-in for the member's own Threads account (562 -> 563)
  ["get", "/api/social/threads/callback"],                   // PUBLIC: Meta's redirect back, checked by its signed single-use state (563 -> 564)
  ["get", "/api/social/threads/status"],                     // login-only: the connection's state (564 -> 565)
  ["post", "/api/social/threads/disconnect"],                // login-only: delete the member's own connection (565 -> 566)
  // NAMED (Nov 24 2026, LR-2B): BEFORE 559 routes; AFTER 563: the spare-word swap (checkLeadRadarMember) and Meta's two Threads
  // callbacks plus the deletion page's lookup (checkThreadsConnect).
  ["post", "/api/leads/fingerprint/spare/swap"],             // members: a spare word into the Fingerprint (559 -> 560)
  ["post", "/api/social/threads/deauthorize"],               // PUBLIC: Meta's Uninstall Callback, refused without a valid signed_request (560 -> 561)
  ["post", "/api/social/threads/data-deletion"],             // PUBLIC: Meta's Delete Callback, the same signature check (561 -> 562)
  ["get", "/api/social/threads/deletion-status"],            // PUBLIC: what threads-deletion.html shows for a confirmation code (562 -> 563)
  // NAMED (Nov 24 2026, LR-3): BEFORE 563 routes; AFTER 567: Inbound's four, all members only (lib/inboundRoutes.js; checkInbound).
  ["get", "/api/inbound"],                                   // members: the member's Inbound items (563 -> 564)
  ["get", "/api/inbound/summary"],                           // members: the counts and the won total (564 -> 565)
  ["post", "/api/inbound/:id/status"],                       // members: move an item New, Talking, Won or Lost (565 -> 566)
  ["post", "/api/inbound/:id/customer"],                     // members: Add to my customers, once (566 -> 567)
  // NAMED (Nov 25 2026, LR-4): BEFORE 567 routes; AFTER 575: Get found's eight (lib/getFoundRoutes.js; checkGetFound).
  ["get", "/@:handle"],                                      // PUBLIC: a profile with its head filled in on the server (567 -> 568)
  ["get", "/listing/:id"],                                   // PUBLIC: a listing with its head filled in on the server (568 -> 569)
  ["get", "/api/sitemap/profiles.xml"],                      // PUBLIC: the indexable profiles (569 -> 570)
  ["get", "/api/sitemap/listings.xml"],                      // PUBLIC: the indexable listings (570 -> 571)
  ["get", "/api/indexnow/key.txt"],                          // PUBLIC: the IndexNow key, only while IndexNow is on (571 -> 572)
  ["get", "/api/leads/found"],                               // members: the Found score (572 -> 573)
  ["get", "/api/me/google"],                                 // members: the Google switch (573 -> 574)
  ["put", "/api/me/google"],                                 // members: set the Google switch (574 -> 575)
  // NAMED (Nov 25 2026, H1): BEFORE 575 routes; AFTER 586: the home tabs and Search (lib/homeTabs.js, lib/search.js; checkHomeTabs).
  ["get", "/api/feed/local"],                                // login-only: Local (575 -> 576)
  ["get", "/api/home/tabs"],                                 // login-only: the place chip and the Market dot (576 -> 577)
  ["put", "/api/home/prefs"],                                // login-only: Local's Change, rate-limited (577 -> 578)
  ["get", "/api/home/market"],                               // login-only: Market (578 -> 579)
  ["post", "/api/home/market/seen"],                         // login-only: the last Market visit (579 -> 580)
  ["get", "/api/home/suggestions"],                          // login-only: who to follow on an empty Following tab (580 -> 581)
  ["post", "/api/listings/:id/like"],                        // login-only: like a listing (581 -> 582)
  ["delete", "/api/listings/:id/like"],                      // login-only: unlike it (582 -> 583)
  ["post", "/api/listings/:id/save"],                        // login-only: save a listing (583 -> 584)
  ["delete", "/api/listings/:id/save"],                      // login-only: unsave it (584 -> 585)
  ["get", "/api/search"],                                    // login-only: Search, rate-limited (585 -> 586)
  // NAMED (Nov 28 2026, CB2): BEFORE 586 routes; AFTER 587: the checkout's saved address (lib/buyFlow.js; checkBuyFlow)
  ["get", "/api/marketplace/ship-address"],                  // login-only: your own saved ship-to (586 -> 587)
  // NAMED (Nov 29 2026, CB3, migration 212): BEFORE 587 routes; AFTER 594: the order after the sale (lib/orderFlow.js; checkOrderFlow)
  ["post", "/api/marketplace/orders/:id/step"],              // login-only: ship, delivered, picked up, handed over, done (587 -> 588)
  ["post", "/api/marketplace/orders/:id/refund"],            // login-only: the seller's full refund (588 -> 589)
  ["post", "/api/marketplace/orders/:id/dispute"],           // login-only: the buyer opens a dispute (589 -> 590)
  ["post", "/api/marketplace/orders/:id/dispute/answer"],    // login-only: the answer, or one more reply (590 -> 591)
  ["get", "/api/admin/disputes"],                            // admin: the disputes in Moderation (591 -> 592)
  ["get", "/api/admin/disputes/:id"],                        // admin: one dispute (592 -> 593)
  ["post", "/api/admin/disputes/:id/decide"],                // admin: refund, side with the seller, ask both for more (593 -> 594)
  // NAMED (Nov 30 2026, CB4): BEFORE 594 routes; AFTER 595: the one-step Offer (lib/offerListing.js; checkOfferListing)
  ["post", "/api/marketplace/offer"],                        // members: a listing and its Offer post, both or neither (594 -> 595)
  // NAMED (Nov 30 2026, CB6, migration 214): BEFORE 595 routes; AFTER 597: video posts (lib/postVideos.js; checkVideoPosts)
  ["post", "/api/posts/video/upload-url"],                   // login-only: a clip's and its picture's upload addresses, checked first (595 -> 596)
  ["post", "/api/posts/video/link"],                         // login-only: a YouTube or TikTok link's card before posting, nothing stored (596 -> 597)
  // NAMED (Dec 3 2026, CF1, migration 215): BEFORE 597 routes; AFTER 598: Tip BizCash on a post (lib/postTips.js; checkPostTips)
  ["post", "/api/posts/:id/tip"],                            // login-only, per-sender limit: a tip, every rule in lib/postTips.js and bfc_tip_post (597 -> 598)
  // NAMED (Dec 4 2026, FL1, migration 216): BEFORE 598 routes; AFTER 608: For You (lib/forYou.js; checkForYou) and BizForce Live (lib/live.js; checkLive)
  ["get", "/api/feed/foryou"],                               // login-only: For You, Design A or B (598 -> 599)
  ["get", "/api/live"],                                      // login-only: who is live now; 404 while the switch is off (599 -> 600)
  ["post", "/api/live/start"],                               // login-only: start a stream, its first upload links (600 -> 601)
  ["post", "/api/live/:id/begin"],                           // the host: the first piece is up (601 -> 602)
  ["post", "/api/live/:id/heartbeat"],                       // the host: still live, more upload links (602 -> 603)
  ["post", "/api/live/:id/end"],                             // the host: end the stream, its pieces deleted (603 -> 604)
  ["get", "/api/live/:id"],                                  // login-only: a stream's state (604 -> 605)
  ["get", "/api/live/:id/links"],                            // login-only: viewing links, 60 at a time (605 -> 606)
  ["get", "/api/admin/live"],                                // admin: the Moderation Live tab (606 -> 607)
  ["post", "/api/admin/live/:id/end"],                       // admin: End stream (607 -> 608)
  // NAMED (Dec 6 2026, MG-A, migration 217): BEFORE 608 routes; AFTER 615: Live comments and tips (lib/liveRoom.js; checkLiveComments)
  ["get", "/api/live/:id/events"],                           // login-only: the comments' event stream (608 -> 609)
  ["get", "/api/live/:id/comments"],                         // login-only: the same events by polling, past 500 streams (609 -> 610)
  ["post", "/api/live/:id/comments"],                        // login-only: a comment, every rule in lib/liveRoom.js (610 -> 611)
  ["delete", "/api/live/:id/comments/:cid"],                 // the host: delete a comment (611 -> 612)
  ["post", "/api/live/:id/comments/:cid/report"],            // login-only, the report limit: report a comment, its words copied (612 -> 613)
  ["post", "/api/live/:id/mute"],                            // the host: mute a person on this live (613 -> 614)
  ["post", "/api/live/:id/tip"],                             // login-only, the tip limit: Tip BizCash on a live, through bfc_tip_live (614 -> 615)
  // NAMED (Dec 6 2026, MG-B): BEFORE 615 routes; AFTER 616: the pinned product (lib/liveRoom.js product; checkLiveProduct)
  ["post", "/api/live/:id/product"],                         // the host: pin one of their own active listings, or unpin (615 -> 616)
  // NAMED (Dec 11 2026, TP): BEFORE 616 routes; AFTER 617: the tips the signed-in member received, for the wallet sheet (lib/postTips.js tipsReceived; checkTipSheet)
  ["get", "/api/tips/received"],                             // login-only, read only, owner-only, batched (616 -> 617)
  // NAMED (Dec 11 2026, AU, migration 219): BEFORE 617 routes; AFTER 632: Who engaged, Your audience and the agent reach-out (lib/audience.js; checkAudience)
  ["get", "/api/audience"],                                  // login-only, owner-only, batched: Your audience, its filters and ids (617 -> 618)
  ["get", "/api/audience/post/:id"],                         // login-only, your own post only: Who engaged (likes, comments, tips; never saves) (618 -> 619)
  ["get", "/api/audience/person/:id"],                       // login-only, a person in your audience: what they did (619 -> 620)
  ["post", "/api/audience/person/:id/lead"],                 // login-only: Add to Lead Radar (620 -> 621)
  ["get", "/api/audience/hint"],                             // login-only: whether the hint was shown (621 -> 622)
  ["post", "/api/audience/hint"],                            // login-only: the hint was shown (622 -> 623)
  ["get", "/api/audience/messages-setting"],                 // login-only: Let members message me (623 -> 624)
  ["put", "/api/audience/messages-setting"],                 // login-only: Let members message me (624 -> 625)
  ["post", "/api/audience/drafts"],                          // the subscription gate and aiLimiter: the Sales Agent drafts, nothing sent (625 -> 626)
  ["get", "/api/audience/drafts"],                           // login-only: your drafts (626 -> 627)
  ["post", "/api/audience/drafts/approve-all"],              // login-only: approve and send a batch, 20 a day (627 -> 628)
  ["post", "/api/audience/drafts/:id/edit"],                 // login-only: your own words (628 -> 629)
  ["post", "/api/audience/drafts/:id/redraft"],              // the subscription gate and aiLimiter: New draft, Tone (629 -> 630)
  ["post", "/api/audience/drafts/:id/skip"],                 // login-only: Skip (630 -> 631)
  ["post", "/api/audience/drafts/:id/approve"],              // login-only: approve and send one, 20 a day (631 -> 632)
  // NAMED (Dec 12 2026, LG, migration 220): BEFORE 632 routes; AFTER 634: Live USD gifts, sending off (lib/liveGifts.js; checkLiveGifts).
  // BEFORE the approve route above was the list's last entry (no trailing comma)
  ["get", "/api/live/gifts/config"],                         // login-only, read only: sending on or off, and whether you are the test account (632 -> 633)
  ["post", "/api/live/:liveId/gifts"],                       // login-only: a gift from the server's catalog; off for everyone but the test account's 'test' gift (633 -> 634)
  // NAMED (Dec 12 2026, MS, migration 221): BEFORE 634 routes; AFTER 638: likes on comments and GIFs for comments (lib/posts.js likeComment,
  // lib/gifs.js; checkCommentMedia). BEFORE the gifts route above was the list's last entry (no trailing comma)
  ["post", "/api/comments/:id/like"],                         // login-only: like a comment; the count and your own state only (634 -> 635)
  ["delete", "/api/comments/:id/like"],                       // login-only: unlike (635 -> 636)
  ["get", "/api/gifs/trending"],                              // login-only: GIPHY's trending GIFs, saved 6 hours, 90 GIPHY calls an hour, 20 a minute a member (636 -> 637)
  ["get", "/api/gifs/search"],                                // login-only: a GIPHY search, saved 1 hour (the chip words 6), the same limits (637 -> 638)
  // NAMED (Dec 13 2026, RV, migration 222): BEFORE 638 routes; AFTER 649: reviews from buyers (lib/reviews.js; checkReviews).
  // BEFORE the GIF search route above was the list's last entry (no trailing comma)
  ["post", "/api/orders/:orderId/review"],                     // login-only, members: the buyer of a done order, once (638 -> 639)
  ["put", "/api/reviews/:id"],                                 // login-only: the buyer edits their own (639 -> 640)
  ["delete", "/api/reviews/:id"],                              // login-only: the buyer deletes their own (status deleted) (640 -> 641)
  ["post", "/api/reviews/:id/reply"],                          // login-only, members: the seller's one reply (641 -> 642)
  ["delete", "/api/reviews/:id/reply"],                        // login-only: the seller removes their reply (642 -> 643)
  ["post", "/api/reviews/:id/report"],                         // login-only: through the safety system, like comments (643 -> 644)
  ["get", "/api/me/reviewable"],                               // login-only: the buyer's orders, which can be reviewed and their reviews (644 -> 645)
  ["get", "/api/listings/:id/reviews/summary"],                // PUBLIC: review_summary for a listing; count 0 shows nothing (645 -> 646)
  ["get", "/api/sellers/:id/reviews/summary"],                 // PUBLIC: review_summary for a seller (646 -> 647)
  ["get", "/api/listings/:id/reviews"],                        // PUBLIC: a listing's reviews, paged and filtered, blocked either way left out (647 -> 648)
  ["get", "/api/sellers/:id/reviews"],                         // PUBLIC: a seller's reviews, the same (648 -> 649)
  // NAMED (Dec 14 2026, MGC, migrations 223 and 224): BEFORE 649 routes; AFTER 663: Live guests (lib/liveGuests.js; checkLiveGuests).
  // BEFORE the sellers' reviews route above was the list's last entry (no trailing comma)
  ["get", "/api/live/ice"],                                    // login-only, behind Live's switch: the WebRTC servers: free STUN, a Cloudflare relay only with both TURN settings (649 -> 650)
  ["get", "/api/live/:id/guests"],                             // login-only, behind Live's switch: the host: requests, invites, followers watching; others: their own state (650 -> 651)
  ["post", "/api/live/:id/guests/request"],                    // login-only, behind Live's switch: a viewer asks to join (watchers only, never across a block) (651 -> 652)
  ["post", "/api/live/:id/guests/accept"],                     // login-only, behind Live's switch: the host seats them (live_guest_seat, at most 3) (652 -> 653)
  ["post", "/api/live/:id/guests/decline"],                    // login-only, behind Live's switch: the host declines (653 -> 654)
  ["post", "/api/live/:id/guests/invite"],                     // login-only, behind Live's switch: the host invites a follower who is watching (654 -> 655)
  ["post", "/api/live/:id/guests/join"],                       // login-only, behind Live's switch: the invited person joins (655 -> 656)
  ["post", "/api/live/:id/guests/leave"],                      // login-only, behind Live's switch: a guest leaves, or withdraws their request (656 -> 657)
  ["post", "/api/live/:id/guests/remove"],                     // login-only, behind Live's switch: the host removes a guest (657 -> 658)
  ["post", "/api/live/:id/guests/mute"],                       // login-only, behind Live's switch: the host mutes or unmutes a guest (658 -> 659)
  ["post", "/api/live/:id/guests/mic"],                        // login-only, behind Live's switch: a guest's own mic (never past the host's mute) (659 -> 660)
  ["post", "/api/live/:id/guests/layout"],                     // login-only, behind Live's switch: the host's Boxes or Grid (660 -> 661)
  ["post", "/api/live/:id/guests/failed"],                     // login-only, behind Live's switch: a join that could not connect (counted, no member id) (661 -> 662)
  ["post", "/api/live/:id/signal"],                            // login-only, behind Live's switch: WebRTC set-up between the host and a seated guest, never kept (662 -> 663)
  // NAMED (Dec 19 2026, MC): BEFORE the signal route above ended the list. AFTER My Chart's Cosmic Calendar.
  ["get", "/api/oracle/sky"],                                   // login-only: My Chart's Cosmic Calendar, the real sky ahead (astronomy-engine), read-only, no table (663 -> 664)
  // TF 2026-12-20: BEFORE the sky route above ended the list. AFTER the owner's read of the guard log.
  ["get", "/api/owner/termaximus-guard"],                       // the owner only (404 for every other account): the newest 100 guard-log rows (664 -> 665)
  // PID 2026-12-20: BEFORE the guard-log route above ended the list. AFTER the BizForce ID and compatibility routes (lib/memberIds.js, lib/compat.js).
  ["get", "/api/id/me"],                                        // sign-in: the member's own BizForce ID card (665 -> 666)
  ["put", "/api/id/me/card"],                                   // sign-in, active members only inside: save the card's choices (666 -> 667)
  ["get", "/api/id/of/:userId"],                                // public, rate-limited: a member's card for the chip (667 -> 668)
  ["get", "/api/id/verify/:number"],                            // public, rate-limited: check an ID number (668 -> 669)
  ["get", "/api/compat/:userId"],                               // members: a saved compatibility reading, no model call (669 -> 670)
  ["post", "/api/compat/:userId"],                              // members, aiLimiter and spend caps: make the reading (670 -> 671)
  // PIDB 2026-12-20: BEFORE the compatibility routes above ended the list. AFTER the handwritten signature routes (lib/signatures.js).
  ["put", "/api/id/me/signature"],                              // sign-in, active members only inside: save a drawn or uploaded signature (671 -> 672)
  ["delete", "/api/id/me/signature"],                           // sign-in: remove it (672 -> 673)
  ["get", "/api/id/signature/:userId"],                         // sign-in, the owner alone: the vector itself (673 -> 674)
  ["get", "/api/id/sigimg/:userId"],                            // public route, rate-limited; signed-in members only inside: the protected picture (674 -> 675)
  ["get", "/api/owner/signature-events"],                       // sign-in, the platform owner alone inside: the signature audit log (675 -> 676)
  // PIFX 2026-12-21: BEFORE the signature audit log above ended the list. AFTER the ID scan, support, gift, shape and Live bag routes.
  ["get", "/api/id/me/scan"],                                   // sign-in: the owner's scan-to-connect settings (676 -> 677)
  ["put", "/api/id/me/scan"],                                   // sign-in: save them (677 -> 678)
  ["get", "/api/id/scan/:number"],                              // public, rate-limited: where an ID's code opens (678 -> 679)
  ["post", "/api/id/swap/:number"],                             // public, its own rate limit: send a contact to the ID's owner (679 -> 680)
  ["get", "/api/support/of/:userId"],                           // public, rate-limited: a member's shown support links for the bag (680 -> 681)
  ["post", "/api/gifts/report"],                                // sign-in, rate-limited: "Did you send it?" for a USD gift (681 -> 682)
  ["get", "/api/gifts/recent"],                                 // sign-in: the gifts a member was sent, for the toast (682 -> 683)
  ["get", "/api/avatars"],                                      // public, rate-limited: photo shapes and live rings for a list of members (683 -> 684)
  ["put", "/api/bfp/profile/shape"],                            // sign-in: save one's photo shape (684 -> 685)
  ["post", "/api/live/:id/bag"],                                // sign-in, the host alone inside: show or hide the bag on screen (685 -> 686)
  // SA 2026-12-21: Stage A's eleven routes. BEFORE: the list ended at the Live bag (686).
  ["put", "/api/oracle/ratings"],                               // SA 2026-12-21, sign-in: rate one of Termaximus's saved answers, the member's own (686 -> 687)
  ["get", "/api/oracle/knowledge"],                             // SA 2026-12-21, sign-in: What I know about you, the member's own (687 -> 688)
  ["post", "/api/oracle/knowledge/forget-all"],                 // SA 2026-12-21, sign-in, confirm:true: forget every Oracle memory and lesson (688 -> 689)
  ["delete", "/api/oracle/knowledge/:kind/:id"],                // SA 2026-12-21, sign-in: forget one memory or lesson, the member's own (689 -> 690)
  ["get", "/api/money-now"],                                    // SA 2026-12-21, sign-in, active plan: this week's MONEY NOW moves (690 -> 691)
  ["post", "/api/money-now/start"],                             // SA 2026-12-21, sign-in, active plan: a move to Agent Proposals, pending (691 -> 692)
  ["get", "/api/lessons"],                                      // SA 2026-12-21, sign-in: lessons and 8 weeks of scores, the member's own (692 -> 693)
  ["post", "/api/lessons/:id/undo"],                            // SA 2026-12-21, sign-in: an applied lesson undone (693 -> 694)
  ["post", "/api/lessons/:id/apply"],                           // SA 2026-12-21, sign-in: a suggested or undone lesson applied (694 -> 695)
  ["get", "/api/learning-settings"],                            // SA 2026-12-21, sign-in: Analytics autonomy (695 -> 696)
  ["put", "/api/learning-settings"],                            // SA 2026-12-21, sign-in: set Analytics autonomy, a real boolean (696 -> 697)
  ["get", "/api/freedom"],                                      // SB 2026-12-21, sign-in: the freedom number, now and the gap, measured (697 -> 698)
  ["put", "/api/freedom"],                                      // SB 2026-12-21, sign-in: set the freedom number, whole cents (698 -> 699)
  ["get", "/api/goals"],                                        // SB 2026-12-21, sign-in: the goals with measured progress and pace (699 -> 700)
  ["post", "/api/goals"],                                       // SB 2026-12-21, sign-in: a new goal, at most 25 active (700 -> 701)
  ["put", "/api/goals/:id"],                                    // SB 2026-12-21, sign-in: change a goal, the member's own (701 -> 702)
  ["delete", "/api/goals/:id"],                                 // SB 2026-12-21, sign-in: archive a goal, the member's own (702 -> 703)
  ["get", "/api/termaximus/proposals"],                         // SB 2026-12-21, sign-in: Termaximus's proposals, the member's own (703 -> 704)
  ["post", "/api/termaximus/proposals/:id/approve"],            // SB 2026-12-21, sign-in, active plan: hand an approved proposal to its agent (704 -> 705)
  ["post", "/api/termaximus/proposals/:id/change"],             // SB 2026-12-21, sign-in, active plan: hand it over with the member's change (705 -> 706)
  ["post", "/api/termaximus/proposals/:id/later"],              // SB 2026-12-21, sign-in, active plan: back in 7 days (706 -> 707)
  ["get", "/api/connections/health"],                           // SB 2026-12-21, sign-in: the last connection check (707 -> 708)
  ["post", "/api/connections/health/run"],                      // SB 2026-12-21, sign-in: check the connections now, once a minute (708 -> 709)
  ["get", "/api/activation"],                                   // SB 2026-12-21, sign-in: Activate BizForce and the readiness (709 -> 710)
  ["put", "/api/activation"],                                   // SB 2026-12-21, sign-in: activate, pause, brief time, alerts and push (710 -> 711)
  ["get", "/api/council/today"],                                // SB 2026-12-21, sign-in: today's brief and unseen alerts (711 -> 712)
  ["post", "/api/council/alerts/:id/seen"],                     // SB 2026-12-21, sign-in: an alert marked seen, the member's own (712 -> 713)
  // ACT 2026-12-22: the Activate BizForce card. BEFORE: the list ended at /api/council/alerts/:id/seen (713).
  ["get", "/api/activation/progress"],                          // ACT 2026-12-22, sign-in: the nine setup steps, stats and chips, measured (713 -> 714)
  ["post", "/api/activation/agents-on"],                        // ACT 2026-12-22, sign-in, active plan: step 9, the 18 agents on for the caller (714 -> 715)
  ["get", "/api/orders"],                                       // CMD 2026-12-22, sign-in: this week's orders, the member's own (715 -> 716)
  ["post", "/api/orders/:id/approve"],                          // CMD 2026-12-22, sign-in: waiting -> active, the member's own (716 -> 717)
  ["put", "/api/orders/:id"],                                   // CMD 2026-12-22, sign-in: edit the order's text, the member's own (717 -> 718)
  ["post", "/api/orders/:id/cancel"],                           // CMD 2026-12-22, sign-in: waiting or active -> cancelled (718 -> 719)
  ["post", "/api/orders/:id/restore"],                          // CMD 2026-12-22, sign-in: cancelled -> its previous status (719 -> 720)
  // FW 2026-12-23: the first win in 10 minutes. BEFORE: the list ended at /api/orders/:id/restore (720).
  ["get", "/api/first-win"],                                      // FW 2026-12-23, sign-in: show the first win or not (switch, plan, not finished or skipped) (720 -> 721)
  ["get", "/api/first-win/status"],                               // FW 2026-12-23, sign-in: where the first win stands, the member's own (721 -> 722)
  ["post", "/api/first-win/start"],                               // FW 2026-12-23, sign-in, active plan: Begin, the clock starts once (722 -> 723)
  ["post", "/api/first-win/skip"],                                // FW 2026-12-23, sign-in: Skip for now, never shown again (723 -> 724)
  ["post", "/api/first-win/answers"],                             // FW 2026-12-23, sign-in, active plan: the three answers, empty fields only (724 -> 725)
  ["post", "/api/first-win/run"],                                 // FW 2026-12-23, sign-in, active plan, aiLimiter: the council's run, at most 3 model calls (725 -> 726)
  ["get", "/api/collective"],                                     // SD 2026-12-24, sign-in: this week's collective insights, 10+ members each, no names (726 -> 727)
  ["post", "/api/collective/:id/apply"],                          // SD 2026-12-24, sign-in: one applied lesson, with Undo (727 -> 728)
  ["post", "/api/collective/:id/hide"],                           // SD 2026-12-24, sign-in: Not for me (728 -> 729)
  ["get", "/api/inside-buyers"],                                  // SD 2026-12-24, sign-in, switch: counts and public posts only (729 -> 730)
  ["get", "/api/referrals"],                                      // SD 2026-12-24, sign-in: the member's own code, link and counts (730 -> 731)
  ["post", "/api/referrals/visit"],                               // SD 2026-12-24, public, switch: counts one visit to a known code, 204 always (731 -> 732)
  ["post", "/api/market-searches"],                               // SE 2026-12-24, public, limited: the Market box's settled search, logged through logSearch, 204 always (732 -> 733)
  ["get", "/api/admin/safety-events"],                            // SNH 2026-12-25, sign-in, admin only: the owner's safety log (733 -> 734)
  ["post", "/api/admin/safety-events/:id/restore"],               // SNH 2026-12-25, sign-in, admin only: the owner's safety log (734 -> 735)
  ["post", "/api/admin/safety-events/:id/keep"],                  // SNH 2026-12-25, sign-in, admin only: the owner's safety log (735 -> 736)
  ["post", "/api/admin/safety-events/:id/close"],                 // SNH 2026-12-25, sign-in, admin only: the owner's safety log (736 -> 737)
  ["post", "/api/stories"],                                       // SNH 2026-12-25, sign-in, switch: Stories (737 -> 738)
  ["get", "/api/stories/archive"],                                // SNH 2026-12-25, sign-in, switch: Stories (738 -> 739)
  ["get", "/api/stories/inner"],                                  // SNH 2026-12-25, sign-in, switch: Stories (739 -> 740)
  ["put", "/api/stories/inner"],                                  // SNH 2026-12-25, sign-in, switch: Stories (740 -> 741)
  ["get", "/api/stories/of/:userId"],                             // SNH 2026-12-25, sign-in, switch: Stories (741 -> 742)
  ["get", "/api/stories/:id/seen"],                               // SNH 2026-12-25, sign-in, switch: Stories (742 -> 743)
  ["post", "/api/stories/:id/view"],                              // SNH 2026-12-25, sign-in, switch: Stories (743 -> 744)
  ["post", "/api/stories/:id/heart"],                             // SNH 2026-12-25, sign-in, switch: Stories (744 -> 745)
  ["delete", "/api/stories/:id/heart"],                           // SNH 2026-12-25, sign-in, switch: Stories (745 -> 746)
  ["post", "/api/stories/:id/answer"],                            // SNH 2026-12-25, sign-in, switch: Stories (746 -> 747)
  ["post", "/api/stories/:id/archive"],                           // SNH 2026-12-25, sign-in, switch: Stories (747 -> 748)
  ["delete", "/api/stories/:id"],                                 // SNH 2026-12-25, sign-in, switch: Stories (748 -> 749)
  // MUSIC 2026-12-31: music and sounds (lib/sounds.js), 404 while ENABLE_SOUNDS is off: three public reads, the library and the member's own behind sign-in, the host's music on a Live (763 -> 769)
  ["get", "/api/sounds"], ["get", "/api/sounds/mine"], ["get", "/api/sounds/:id"], ["get", "/api/sounds/:id/posts"], ["get", "/api/sounds/:id/play"], ["post", "/api/live/:id/music"],
  // GIFT 2026-12-28: Live gifts in USD (lib/liveGiftClaims.js), all sign-in, 404 while ENABLE_LIVE_GIFTS is off (758 -> 763)
  ["get", "/api/live-gifts/page"], ["get", "/api/live/:id/gift-sheet"], ["post", "/api/live/:id/gift-claims"], ["get", "/api/live/:id/gift-claims"], ["post", "/api/live/:id/gift-claims/:claimId/decide"],
  ["get", "/api/app-languages"],                                  // LANG 2026-12-26, public: whether the app is offered in other languages (757 -> 758)
  ["get", "/api/signal-lift"],                                    // SL 2026-12-26, sign-in: the member's own Signal Lift switches (752 -> 753)
  ["put", "/api/signal-lift"],                                    // SL 2026-12-26, sign-in, paid: the same, saved (753 -> 754)
  ["get", "/api/posts/:id/reach"],                                // SL 2026-12-26, sign-in, the post's owner only: its score and lift (754 -> 755)
  ["get", "/live/:id"],                                           // SL 2026-12-26, public, switch: a lifted member's public Live while it is on (755 -> 756)
  ["get", "/api/feeds/google-shopping.xml"],                      // SL 2026-12-26, public, switch: the free-listings product feed (756 -> 757)
  ["post", "/api/live/:id/usd-claims"],                           // SNH 2026-12-25, sign-in, switch: USD gifts the host confirms (749 -> 750)
  ["get", "/api/live/:id/usd-claims"],                            // SNH 2026-12-25, sign-in, switch: USD gifts the host confirms (750 -> 751)
  ["post", "/api/live/:id/usd-claims/:claimId/decide"]            // SNH 2026-12-25, sign-in, switch: USD gifts the host confirms (751 -> 752)
];
/* Routes removed since, each on purpose, by a later change. */
const REMOVED = new Set([
  "post /api/seo/audit",           // never fetched the site, so every audit was invented (5d014de)
  "post /api/marketplace/listings/:id/checkout-usd",  // BizForce Market trades in BizCash only; USD sales between members switched off (total 323 -> 322)
  "get /api/profile/:username",    // Launch hardening #1: it served select("*") of a profile, email and phone and plan included, to anyone, and no page called it (total 322 -> 321)
  // NAMED (Nov 23 2026, LR-2): the platform radar's owner-only routes, replaced by Lead Radar for every member (566 -> 559)
  "post /api/leads/draft-reply", "get /api/agents/sales/leads", "post /api/agents/sales/convert", "post /api/agents/sales/lead-status",
  "get /api/agents/sales/pipeline", "get /api/leads/youtube-signals", "post /api/agents/sales/send-approved"
]);
// NAMED (Nov 23 2026, LR-2): BEFORE REMOVED filtered OLD_SRC's routes only. AFTER it also filters ADDED, since LR-2 removed routes a later change added.
const EXPECTED = routeList(OLD_SRC).filter(function (k) { return !deletedKeys.has(k) && !REMOVED.has(k); })
  .concat(ADDED.map(function (a) { return a[0] + " " + a[1]; }).filter(function (k) { return !REMOVED.has(k); }));

/* ── boot the real server, capturing the app ────────────────────────────── */
const EXPRESS_PATH = require.resolve("express", { paths: [REPO] });
const realExpress = require(EXPRESS_PATH);
let app = null;
const expressWrapper = function () { const made = realExpress.apply(this, arguments); if (!app) app = made; return made; };
Object.keys(realExpress).forEach(function (k) { expressWrapper[k] = realExpress[k]; });
require.cache[EXPRESS_PATH].exports = expressWrapper;
process.env.PORT = String(PORT);
const quiet = console.log;
console.log = function () {};          // the server's own boot logging
require(SERVER_PATH);
console.log = quiet;

function mounted(method, routePath) {
  return app._router.stack.some(function (l) { return l.route && l.route.path === routePath && l.route.methods[method]; });
}
function request(method, routePath) {
  return new Promise(function (resolve) {
    const req = http.request({ host: "127.0.0.1", port: PORT, method: method.toUpperCase(), path: routePath.replace(/:[a-zA-Z]+/g, "00000000-0000-0000-0000-000000000000"), timeout: 10000 },
      function (res) { res.resume(); res.on("end", function () { resolve(res.statusCode); }); });
    req.on("error", function (e) { resolve("error " + e.message); });
    req.on("timeout", function () { req.destroy(); resolve("timeout"); });
    req.end();
  });
}
function waitForListen() {
  return new Promise(function (resolve) {
    let tries = 0;
    (function poll() {
      const r = http.get({ host: "127.0.0.1", port: PORT, path: "/health", timeout: 2000 }, function (res) { res.resume(); resolve(true); });
      r.on("error", function () { if (++tries > 40) resolve(false); else setTimeout(poll, 250); });
    })();
  });
}

(async function main() {
  const listening = await waitForListen();
  console.log("\n══ server booted on " + PORT + ": " + listening + (MUTATE ? " | MUTATED (" + MUTATE + ")" : "") + " ══");
  if (!listening) { console.log("    FAIL  the server did not come up"); process.exit(1); }

  if (MUTATE === "revive" || MUTATE === "revive-profile") {
    if (MUTATE === "revive") app.get("/api/deals", function (req, res) { res.json({ deals: [], revived: true }); });
    else app.get("/api/profile/:username", function (req, res) { res.json({ username: req.params.username, email: "member@example.com" }); });
    // app.get appends after the 404 catch-all, which would answer first; move it up.
    const revived = app._router.stack.pop();
    let lastRouteIdx = -1;
    app._router.stack.forEach(function (l, i) { if (l.route) lastRouteIdx = i; });
    app._router.stack.splice(lastRouteIdx + 1, 0, revived);
    console.log("!! MUTATION: " + (MUTATE === "revive" ? "GET /api/deals" : "GET /api/profile/:username, answering with an email,") + " is mounted again — its checks and the total must fail.");
  }

  /* ── 0. the public profile route is gone (launch hardening #1) ─────── */
  console.log("\n══ 0. GET /api/profile/:username ══");
  {
    const status = await request("get", "/api/profile/:username");
    check("GET    /api/profile/:username — not in the router, answers 404: no unauthenticated route serves a profile row", !mounted("get", "/api/profile/:username") && status === 404,
      "mounted=" + mounted("get", "/api/profile/:username") + " status=" + status);
  }

  /* ── 1. the 21 are gone ─────────────────────────────────────────────── */
  console.log("\n══ 1. the twenty-one deleted routes ══");
  for (const [method, routePath] of DELETED) {
    const status = await request(method, routePath);
    check(method.toUpperCase().padEnd(6) + " " + routePath + " — not in the router, answers 404", !mounted(method, routePath) && status === 404,
      "mounted=" + mounted(method, routePath) + " status=" + status);
  }

  /* ── 2. everything else still registers ─────────────────────────────── */
  console.log("\n══ 2. the routes that remain ══");
  const live = app._router.stack.filter(function (l) { return l.route; })
    .reduce(function (acc, l) { Object.keys(l.route.methods).forEach(function (m) { acc.push(m + " " + l.route.path); }); return acc; }, []);
  const missing = EXPECTED.filter(function (k) { return live.indexOf(k) === -1; });
  const extra = live.filter(function (k) { return EXPECTED.indexOf(k) === -1; });
  console.log("    routes at " + BEFORE + ": " + routeList(OLD_SRC).length + " | expected now: " + EXPECTED.length + " | registered now: " + live.length);
  check("every route that should remain is registered", missing.length === 0, missing.join(", "));
  check("and nothing else is: the total is exactly " + EXPECTED.length, live.length === EXPECTED.length && extra.length === 0, live.length + (extra.length ? " extra: " + extra.join(", ") : ""));

  /* ── 3. no code names a removed helper ──────────────────────────────── */
  console.log("\n══ 3. the removed helpers ══");
  const code = fs.readFileSync(SERVER_PATH, "utf8").replace(/\/\*[\s\S]*?\*\//g, " ").replace(/\/\/[^\n]*/g, " ");
  for (const name of ORPHANS) {
    const hits = (code.match(new RegExp("\\b" + name + "\\b", "g")) || []).length;
    check(name + " is not referenced by any code in server.js", hits === 0, hits + " reference(s)");
  }

  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures); process.exit(1); }
  console.log("ALL CHECKS PASSED");
  process.exit(0);
})().catch(function (err) { console.error("\nThe check threw: " + ((err && err.stack) || err)); process.exit(1); });
