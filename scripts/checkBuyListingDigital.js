"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkBuyListingDigital.js — buying a digital listing with BizCash (P2-2 fix
   d, Nov 20 2026; migration 192).

   THE DEFECT. bfc_buy_listing (live; the body migration 089 transcribed)
   wrote every BizCash order with is_digital false and no file snapshot, and
   marked the listing sold. So a buyer of a digital listing was refused the
   download, and the listing sold out after one copy.

   WHAT THIS PROVES
     R. THE MIGRATIONS: 200 is the highest (FX2); only 191 to 200 are above 190.
     S. MIGRATION 192, as text: one transaction; the guard drops only a
        single-column unique rule on marketplace_orders.listing_id (and says
        so); and the function is 089's body with exactly the documented
        changes: putting each change back gives 089's text byte for byte, so
        nothing else moved (the arguments, the return, SECURITY DEFINER,
        search_path, the errors and their order, the transfer and its
        description). The grants are 090's.
     T. THE CHANGES, each present once: the digital fields read with the row
        lock; a blocked pair refused with "listing not available" (the words
        of a listing not on sale); sold only when not digital; the order
        copies the three fields.
     U. THE DOWNLOAD (GET /api/purchases/:orderId/download, run in a vm): an
        order from 192 on is served from its own snapshot; an older BizCash
        order of a digital listing is served from the listing when it is the
        same seller's, has a file and is digital; any other old order 403.

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═══════════════════════════════════════════════════════════════════════════ */
const fs = require("fs");
const path = require("path");
const H = require("./_p21Harness");

const SERVER = "@server.js", M192 = "@supabase/migrations/192_buy_listing_digital.sql", M089 = "@supabase/migrations/089_record_missing_bfc_functions.sql";
const MUTATIONS = {
  "still-sold": [[M192, "  if coalesce(v_is_digital, false) = false then\n    update marketplace_listings\n      set status = 'sold', updated_at = now()\n      where id = p_listing_id;\n  end if;",
    "  update marketplace_listings\n    set status = 'sold', updated_at = now()\n    where id = p_listing_id;"]],
  "block-one-way": [[M192, "    where (blocker_id = p_buyer and blocked_id = v_seller)\n       or (blocker_id = v_seller and blocked_id = p_buyer)", "    where (blocker_id = p_buyer and blocked_id = v_seller)"]],
  "block-reveals": [[M192, "  ) then\n    raise exception 'listing not available';", "  ) then\n    raise exception 'blocked';"]],
  "no-snapshot": [[M192, "          coalesce(v_is_digital, false), v_file_path, v_file_name);", "          coalesce(v_is_digital, false), null, v_file_name);"]],
  "lock-dropped": [[M192, "    where id = p_listing_id\n    for update;", "    where id = p_listing_id;"]],
  "drops-any-unique": [[M192, "      AND i.indnatts = 1\n", ""]],
  "grant-public": [[M192, "REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid) FROM PUBLIC, anon, authenticated;", "REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid) FROM anon;"]],
  "download-other-seller": [[SERVER, " || bought.data.seller_id !== order.seller_id) {", ") {"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, M192, M089]);
const { FILES, check, J, has, count } = T;

const BUYER = "11111111-1111-4111-8111-111111111111", SELLER = "22222222-2222-4222-8222-222222222222", LISTING = "44444444-4444-4444-8444-444444444444";

(async function main() {
  /* ── R ── */
  console.log("\n══ R. the migrations ══");
  const dir = path.join(H.REPO, "supabase", "migrations");
  const nums = fs.readdirSync(dir).map(f => (/^(\d{3})_.*\.sql$/.exec(f) || [])[1]).filter(Boolean).map(Number);
  const above = fs.readdirSync(dir).filter(f => /^\d{3}_.*\.sql$/.test(f) && Number(f.slice(0, 3)) > 190).sort();
  // NAMED (Nov 20 2026, P2-3, migrations 193 and 194): BEFORE "the highest migration is 192" and "only 191 and 192 are above 190".
  // AFTER 194 is the highest, and 193_posts.sql and 194_social_graph.sql are allowed above 190 too, by name.
  // NAMED (Nov 20 2026, P3-1, migrations 195 to 198): BEFORE "the highest migration is 194" and "only 191 to 194 are above 190".
  // AFTER 198 is the highest, and 195_users_email_canonical.sql, 196_storage_account_tables.sql, 197_storage_account_functions.sql and
  // 198_storage_account_backfill.sql (P3-1A's 196a/196b/196c, renamed) are allowed above 190 too, by name.
  // NAMED (Nov 21 2026, P3-2, migration 199): BEFORE "the highest migration is 198" and "only 191 to 198 are above 190". AFTER 199 is
  // the highest, and 199_verified_badge.sql (bf_profiles.verified_reason and verified_at, the Verified badge) is allowed above 190 too.
  // NAMED (Nov 21 2026, FX2, migration 200): BEFORE "the highest migration is 199" and "only 191 to 199 are above 190". AFTER 200
  // (200_categories_and_intent.sql, applied by hand Nov 21 2026) is the highest, and it is allowed above 190 too.
  // NAMED (Nov 21 2026, P3-1C, migration 201): 201_member_welcome.sql (the member welcome and the free-account clawback, once per account: two unique partial indexes on wallet_transactions) is allowed above too, by name; "the highest" (201) is checkBuyListingDigital R1's.
  // NAMED (Nov 23 2026, P3-3, migration 202): BEFORE 201. AFTER 202 (202_need_found_and_alerts.sql).
  // NAMED (Nov 23 2026, LR-1, migration 203): BEFORE 202. AFTER 203 (203_lr1_archived_and_sms_pending.sql).
  // NAMED (Nov 23 2026, LR-2, migration 204): BEFORE 203. AFTER 204 (204_lr2_member_lead_radar.sql).
  // NAMED (Nov 25 2026, LR-4): BEFORE 205 (LR-3)
  // NAMED (Dec 11 2026, SCM-2, migration 218): 218_scm_listing_counts.sql (Market listings' like_count and save_count, kept by triggers) is allowed too and is the highest. BEFORE 217 was the highest.
  // NAMED (Dec 11 2026, AU, migration 219): 219_au_audience.sql (member_leads for BizForce members, audience_drafts, user_preferences au_hint_seen_at and accept_messages, messages indexes, au_audience) is allowed too and is the highest. BEFORE 218 was the highest.
  // NAMED (Dec 14 2026, MGC, migrations 223 and 224): 223_mgc_live_guests.sql (live_guests, guest_layout, live_guest_seat) and 224_mgc_live_guest_failures.sql (live_guest_failures) are allowed too; 224 is the highest. BEFORE 222 was the highest.
  // NAMED (Dec 16 2026, LDV, migration 225): 225_ldv_live_layouts.sql (live_streams.guest_layout's rule widened to the 8 guest layouts) is allowed too; 225 is the highest. BEFORE 224 was the highest.
  check("R1. the highest migration is 215 (CF1)", Math.max(...nums) === 245 /* MUSIC 2026-12-31: migration 245. BEFORE: 244 */ /* GIFT 2026-12-28: migration 244. BEFORE: 243 */ /* LANG 2026-12-26: migration 243. BEFORE: 242 */ /* SL 2026-12-26: migration 242. BEFORE: 241 */ /* POL 2026-12-25: migration 241. BEFORE: 240 */ /* SNHF 2026-12-25: migration 240. BEFORE: 239 */ /* SD 2026-12-24: migration 239 (233 stays reserved for SNH). BEFORE: 238 */ /* FW 2026-12-23: migration 238 (233 stays reserved for SNH). BEFORE: 237 */ /* SC 2026-12-23: migration 237 (233 stays reserved for SNH). BEFORE: 236 */ /* CMD 2026-12-22: migration 236 (233 stays reserved for SNH). BEFORE: 235 */ /* SB 2026-12-21: migration 235 (233 stays reserved for SNH). BEFORE: 234 */ /* SA 2026-12-21: migration 234 (233 is reserved for SNH). BEFORE: 232 */ /* PIFX 2026-12-21: migration 232. BEFORE: 231 */ /* PIDB 2026-12-20: migration 231. BEFORE: 230 */ /* PID 2026-12-20: migration 230. BEFORE: 229 */ /* TM 2026-12-20: migration 229. BEFORE: 228 */ /* TF 2026-12-20: migration 228. BEFORE: 227 */ /* NAMED (Dec 19 2026, LX, migration 227): BEFORE 225 */ /* NAMED (Dec 16 2026, LDV): BEFORE 224 */ /* NAMED (Dec 14 2026, MGC): BEFORE 222 */ /* NAMED (Dec 13 2026, RV, migration 222): BEFORE 221 */ /* NAMED (Dec 12 2026, MS, migration 221): BEFORE 220 */ /* NAMED (Dec 12 2026, LG, migration 220): BEFORE 219 */ /* NAMED (Dec 11 2026, AU): BEFORE 218 */ /* NAMED (Dec 11 2026, SCM-2): BEFORE 217 */ /* NAMED (Dec 6 2026, MG-A): BEFORE 216 */ /* NAMED (Dec 4 2026, FL1): BEFORE 215 */ /* NAMED (Dec 3 2026, CF1): BEFORE 214 (CB6); NAMED (Nov 30 2026, CB6): BEFORE 213 (CB4); NAMED (Nov 30 2026, CB4): BEFORE 212 (CB3); NAMED (Nov 29 2026, CB3): BEFORE 211 (CB2); NAMED (Nov 28 2026, CB2): BEFORE 210 (CB1B); NAMED (Nov 28 2026, CB1B): BEFORE 209 (CB1); NAMED (Nov 28 2026, CB1): BEFORE 208 (H1B); NAMED (Nov 25 2026, H1B): BEFORE 207 (H1) */, Math.max(...nums));
  // NAMED (Nov 21 2026, P3-1C, migration 201): 201_member_welcome.sql (the member welcome and the free-account clawback, once per account: two unique partial indexes on wallet_transactions) is allowed above too, by name; "the highest" (201) is checkBuyListingDigital R1's.
  // NAMED (Nov 23 2026, P3-3, migration 202): 202_need_found_and_alerts.sql (posts.need_found_at, a Need marked Found, and user_preferences.need_alerts) is allowed too, by name.
  // NAMED (Nov 23 2026, LR-1, migration 203): 203_lr1_archived_and_sms_pending.sql (sales_lead_pipeline may be 'archived'; sms_subscribers.consent_status defaults to 'pending') is allowed too, by name.
  // NAMED (Nov 23 2026, LR-2, migration 204): 204_lr2_member_lead_radar.sql (lead_fingerprints, member_leads, member_lead_replies, lead_search_cache, threads_connections) is allowed too, by name.
  // NAMED (Nov 24 2026, LR-3, migration 205): 205_lr3_inbound.sql (inbound_items) is allowed too, by name.
  // NAMED (Nov 25 2026, LR-4, migration 206): 206_lr4_get_found.sql (show_in_google, indexnow_sent) is allowed too, by name.
  // NAMED (Nov 25 2026, H1, migration 207): 207_h1_home_tabs.sql (home_prefs, geo_cache, listing_likes, listing_saves, the city points, the search indexes) is allowed too, by name.
  // NAMED (Nov 25 2026, H1B, migration 208): 208_h1b_point_checks.sql (the four point CHECKs refuse a half point; no table changes)
  // NAMED (Nov 28 2026, CB1, migration 209): 209_money_safety.sql (membership and test-account checks in SQL, the money functions use them, a listing can be pending; no new table)
  // NAMED (Nov 28 2026, CB1B, migration 210): 210_listing_conversations.sql (listing_conversations: which listing a free account's conversation with a seller began from)
  // NAMED (Nov 28 2026, CB2, migration 211): 211_orders_stock_shipping.sql (marketplace_buyer_addresses: a buyer's saved ship-to; marketplace_listings.stock; marketplace_orders order_number and ship-to)
  // NAMED (Nov 29 2026, CB3, migration 212): 212_orders_fulfilment.sql (marketplace_disputes, marketplace_refund_debts; marketplace_orders shipping, delivery, refund and closing; marketplace_listings.paused_for_debt)
  // NAMED (Nov 30 2026, CB4, migration 213): 213_hybrid_price.sql (marketplace_listings.hybrid_usd_cents and hybrid_bfc: the Hybrid price, both or neither, each above 0)
  // NAMED (Nov 30 2026, CB6, migration 214): 214_video_posts.sql (posts: a video post's clip or YouTube or TikTok link, one of the two; clip at most 60 s and under 15 MB)
  // NAMED (Dec 3 2026, CF1, migration 215): 215_post_tips.sql (post_tips and bfc_tip_post: Tip BizCash on a post)
  // NAMED (Dec 4 2026, FL1, migration 216): 216_live.sql (BizForce Live: live_streams, live_watch, live_usage, live_usage_add)
  // NAMED (Dec 6 2026, MG-A, migration 217): 217_live_comments.sql (BizForce Live comments and tips: live_comments, live_comment_mutes, live_tips, live_usage.comment_bytes, bfc_tip_live)
  // NAMED (Dec 11 2026, SCM-2, migration 218): 218_scm_listing_counts.sql (Market listings' like_count and save_count, kept by triggers) is allowed too and is the highest. BEFORE 217 was the highest.
  // NAMED (Dec 11 2026, AU, migration 219): 219_au_audience.sql (member_leads for BizForce members, audience_drafts, user_preferences au_hint_seen_at and accept_messages, messages indexes, au_audience) is allowed too and is the highest. BEFORE 218 was the highest.
  // NAMED (Dec 12 2026, LG, migration 220): 220_lg_live_gifts.sql (live_gift_sends) is allowed too and is the highest. BEFORE 219 was the highest.
  // NAMED (Dec 12 2026, MS, migration 221): 221_ms_comment_media.sql (comment media and post_comment_likes) is allowed too and is the highest. BEFORE 220 was the highest.
  // NAMED (Dec 13 2026, RV, migration 222): 222_rv_reviews.sql (listing_reviews and review_summary) is allowed too and is the highest. BEFORE 221 was the highest.
  // NAMED (Dec 14 2026, MGC, migrations 223 and 224): 223_mgc_live_guests.sql (live_guests, guest_layout, live_guest_seat) and 224_mgc_live_guest_failures.sql (live_guest_failures) are allowed too; 224 is the highest. BEFORE 222 was the highest.
  // NAMED (Dec 16 2026, LDV, migration 225): 225_ldv_live_layouts.sql (live_streams.guest_layout's rule widened to the 8 guest layouts) is allowed too; 225 is the highest. BEFORE 224 was the highest.
  // NAMED (Dec 19 2026, LX, migration 227_live_extras.sql): 227 allowed too (226 is reserved for Signal Lift). BEFORE 225_ldv_live_layouts.sql was the last named
  // TM 2026-12-20: migration 229_termaximus_memory.sql allowed too. BEFORE: 228_termaximus_guard_log.sql was the last named
  // PID 2026-12-20: migration 230_member_ids_compat.sql allowed too. BEFORE: 229_termaximus_memory.sql was the last named.
  // PIDB 2026-12-20: migration 231_member_signatures.sql allowed too. BEFORE: 230_member_ids_compat.sql was the last named.
  // TF 2026-12-20: migration 228_termaximus_guard_log.sql allowed too. BEFORE: 227_live_extras.sql was the last named
  // PIFX 2026-12-21: migration 232_pifx_scan_shapes_bag_gifts.sql allowed too. BEFORE: 231_member_signatures.sql was the last named.
  // SA 2026-12-21: migration 234_stage_a_mind.sql allowed too (233 is reserved for SNH). BEFORE: 232_pifx_scan_shapes_bag_gifts.sql was the last named.
  // SNH 2026-12-25: migration 233_snh.sql allowed too, the number kept for SNH. BEFORE: 239_stage_d_moat.sql was the last named.
  // SD 2026-12-24: migration 239_stage_d_moat.sql allowed too (233 stays reserved for SNH). BEFORE: 238_first_win.sql was the last named.
  // FW 2026-12-23: migration 238_first_win.sql allowed too (233 stays reserved for SNH). BEFORE: 237_stage_c_efficiency.sql was the last named.
  // SC 2026-12-23: migration 237_stage_c_efficiency.sql allowed too (233 stays reserved for SNH). BEFORE: 236_command_orders.sql was the last named.
  // CMD 2026-12-22: migration 236_command_orders.sql allowed too (233 stays reserved for SNH). BEFORE: 235_stage_b_operator.sql was the last named.
  // SB 2026-12-21: migration 235_stage_b_operator.sql allowed too (233 stays reserved for SNH). BEFORE: 234_stage_a_mind.sql was the last named.
  // SNHF 2026-12-25: migration 240_ban_reason.sql allowed too. BEFORE: 239_stage_d_moat.sql was the last named.
  // POL 2026-12-25: migration 241_header_photo.sql allowed too. BEFORE: 240_ban_reason.sql was the last named.
  // SL 2026-12-26: migration 242_signal_lift.sql allowed too. BEFORE: 241_header_photo.sql was the last named.
  // MUSIC 2026-12-31: migration 245_sounds.sql allowed too. BEFORE: 244_live_gift_claims.sql was the last named.
  // GIFT 2026-12-28: migration 244_live_gift_claims.sql allowed too. BEFORE: 243_app_language.sql was the last named.
  // LANG 2026-12-26: migration 243_app_language.sql allowed too. BEFORE: 242_signal_lift.sql was the last named.
  check("R2. only 191 to 200 are above 190", J(above) === J(["191_safety.sql", "192_buy_listing_digital.sql", "193_posts.sql", "194_social_graph.sql", "195_users_email_canonical.sql", "196_storage_account_tables.sql", "197_storage_account_functions.sql", "198_storage_account_backfill.sql", "199_verified_badge.sql", "200_categories_and_intent.sql", "201_member_welcome.sql", "202_need_found_and_alerts.sql", "203_lr1_archived_and_sms_pending.sql", "204_lr2_member_lead_radar.sql", "205_lr3_inbound.sql", "206_lr4_get_found.sql", "207_h1_home_tabs.sql", "208_h1b_point_checks.sql", "209_money_safety.sql", "210_listing_conversations.sql", "211_orders_stock_shipping.sql", "212_orders_fulfilment.sql", "213_hybrid_price.sql", "214_video_posts.sql", "215_post_tips.sql", "216_live.sql", "217_live_comments.sql", "218_scm_listing_counts.sql", "219_au_audience.sql", "220_lg_live_gifts.sql", "221_ms_comment_media.sql", "222_rv_reviews.sql", "223_mgc_live_guests.sql", "224_mgc_live_guest_failures.sql", "225_ldv_live_layouts.sql", "227_live_extras.sql", "228_termaximus_guard_log.sql", "229_termaximus_memory.sql", "230_member_ids_compat.sql", "231_member_signatures.sql", "232_pifx_scan_shapes_bag_gifts.sql", "233_snh.sql", "234_stage_a_mind.sql", "235_stage_b_operator.sql", "236_command_orders.sql" /* CMD 2026-12-22: migration 236. BEFORE: 235 was the last */, "237_stage_c_efficiency.sql" /* SC 2026-12-23: migration 237. BEFORE: 236 was the last */, "238_first_win.sql", "239_stage_d_moat.sql", "240_ban_reason.sql", "241_header_photo.sql", "242_signal_lift.sql", "243_app_language.sql", "244_live_gift_claims.sql", "245_sounds.sql" /* SD 2026-12-24: migration 239. BEFORE: 238 was the last */ /* FW 2026-12-23: migration 238. BEFORE: 237 was the last */]), J(above));

  /* ── S ── */
  console.log("\n══ S. migration 192 ══");
  const sql = FILES[M192] || "";
  const code = sql.split("\n").filter(l => !/^--/.test(l)).join("\n");
  check("S1. one transaction", /^BEGIN;$/m.test(code) && /^COMMIT;$/m.test(code) && count(code, "BEGIN;") === 1 && count(code, "COMMIT;") === 1);
  const guard = (/DO \$\$[\s\S]*?END \$\$;/.exec(code) || [""])[0];
  check("S2. the guard drops only a unique, non-primary, one-column rule on marketplace_orders.listing_id, and says so",
    has(guard, "WHERE i.indrelid = 'public.marketplace_orders'::regclass") && has(guard, "AND i.indisunique AND NOT i.indisprimary") && has(guard, "AND i.indnatts = 1") &&
    has(guard, "WHERE attrelid = 'public.marketplace_orders'::regclass AND attname = 'listing_id')") && has(guard, "RAISE NOTICE '192: dropped the unique rule") &&
    count(guard, "EXECUTE format(") === 2);
  const fn = s => (/CREATE OR REPLACE FUNCTION public\.bfc_buy_listing\(p_buyer uuid, p_listing_id uuid\)[\s\S]*?\$function\$;/.exec(s) || [""])[0];
  const now192 = fn(code), was089 = fn(FILES[M089] || "");
  /* Each documented change, as [what 192 says, what 089 said]. Each must be found exactly once. */
  const CHANGES = [
    ["  v_title text;\n  v_is_digital boolean;\n  v_file_path text;\n  v_file_name text;\n", "  v_title text;\n"],
    ["  select seller_id, price_bfc, status, title, is_digital, digital_file_path, digital_file_name\n    into v_seller, v_price, v_status, v_title, v_is_digital, v_file_path, v_file_name\n",
     "  select seller_id, price_bfc, status, title\n    into v_seller, v_price, v_status, v_title\n"],
    ["  if exists (\n    select 1 from member_blocks\n    where (blocker_id = p_buyer and blocked_id = v_seller)\n       or (blocker_id = v_seller and blocked_id = p_buyer)\n  ) then\n    raise exception 'listing not available';\n  end if;\n\n", ""],
    ["  if coalesce(v_is_digital, false) = false then\n    update marketplace_listings\n      set status = 'sold', updated_at = now()\n      where id = p_listing_id;\n  end if;",
     "  update marketplace_listings\n    set status = 'sold', updated_at = now()\n    where id = p_listing_id;"],
    ["  insert into marketplace_orders (listing_id, buyer_id, seller_id, amount_bfc, listing_title, status,\n                                  is_digital, digital_file_path, digital_file_name)\n  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'completed',\n          coalesce(v_is_digital, false), v_file_path, v_file_name);",
     "  insert into marketplace_orders (listing_id, buyer_id, seller_id, amount_bfc, listing_title, status)\n  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'completed');"]
  ];
  const found = CHANGES.map(c => count(now192, c[0]));
  let back = now192;
  CHANGES.forEach(c => { back = back.split(c[0]).join(c[1]); });
  check("T1. every documented change is there, once", J(found) === J([1, 1, 1, 1, 1]), J(found));
  check("S3. putting each change back gives migration 089's function byte for byte (nothing else moved)", was089.length > 0 && back === was089,
    (() => { let i = 0; while (i < back.length && back[i] === was089[i]) i++; return "differs at " + i + ": " + J(back.slice(i, i + 80)) + " vs " + J(was089.slice(i, i + 80)); })());
  check("S4. the grants are 090's: no member calls it; the server does", has(code, "REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid) FROM PUBLIC, anon, authenticated;") &&
    has(code, "GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid) TO service_role;"));

  /* ── T ── */
  console.log("\n══ T. the changes ══");
  check("T2. the digital fields are read under the same row lock", /digital_file_name\n\s+into [^\n]+\n\s+from marketplace_listings\n\s+where id = p_listing_id\n\s+for update;/.test(now192));
  const order = ["raise exception 'listing not found';", "raise exception 'listing not available';", "raise exception 'cannot buy your own listing';", "from member_blocks", "v_new_balance := bfc_transfer("].map(x => now192.indexOf(x));
  check("T3. a blocked pair (either way) is refused after the existing checks and before any BizCash moves, with the words of a listing not on sale",
    order.every((x, i) => x !== -1 && (i === 0 || x > order[i - 1])) && /member_blocks\n\s+where \(blocker_id = p_buyer and blocked_id = v_seller\)\n\s+or \(blocker_id = v_seller and blocked_id = p_buyer\)\n\s+\) then\n\s+raise exception 'listing not available';/.test(now192), J(order));
  check("T4. a digital listing stays on sale; any other is sold, as before", has(now192, "if coalesce(v_is_digital, false) = false then\n    update marketplace_listings\n      set status = 'sold'"));
  check("T5. the order copies is_digital (false when unset), the path and the name", has(now192, "coalesce(v_is_digital, false), v_file_path, v_file_name);"));
  const S = FILES[SERVER];
  // NAMED (Nov 28 2026, CB2, migration 211e): BEFORE { p_buyer: req.user.id, p_listing_id: listingId } inline. AFTER the nine arguments from lib/buyFlow.js rpcArgs (scripts/checkBuyFlow.js runs them)
  check("T6. the server's purchase route still calls it with the buyer and the listing", S.indexOf("supabase.rpc(\"bfc_buy_listing\", BUY.rpcArgs(req.user.id, listingId, shipRead.ship));") !== -1);

  /* ── U ── */
  console.log("\n══ U. the download ══");
  async function download(orderRow, listingRow) {
    const signed = [];
    const db = H.fakeDb(t => t === "marketplace_orders" ? { data: orderRow, error: null } : t === "marketplace_listings" ? { data: listingRow, error: null } : { data: null, error: null });
    db.client.storage = { from: (b) => ({ createSignedUrl: async (p, s) => { signed.push([b, p, s]); return { data: { signedUrl: "https://signed/" + p }, error: null }; } }) };
    const route = H.route(S, "get", "/api/purchases/:orderId/download", { supabase: db.client }, T.libRequire);
    if (!route) return { status: "no route" };
    const r = await route({ user: { id: BUYER }, params: { orderId: "o1" } });
    return Object.assign(r, { signed });
  }
  const base = { id: "o1", buyer_id: BUYER, seller_id: SELLER, listing_id: LISTING };
  const u1 = await download(Object.assign({}, base, { is_digital: true, digital_file_path: SELLER + "/book.pdf", digital_file_name: "book.pdf" }), null);
  check("U1. an order from 192 on: served from its own snapshot", u1.status === 200 && u1.body.url === "https://signed/" + SELLER + "/book.pdf" && u1.body.fileName === "book.pdf" &&
    J(u1.signed[0]) === J(["bf-digital-goods", SELLER + "/book.pdf", 604800]), J(u1));
  const u2 = await download(Object.assign({}, base, { is_digital: false }), { seller_id: SELLER, is_digital: true, digital_file_path: SELLER + "/book.pdf", digital_file_name: "book.pdf" });
  check("U2. an older BizCash order of a digital listing: served from the listing", u2.status === 200 && u2.body.url === "https://signed/" + SELLER + "/book.pdf", J(u2));
  const u3 = await download(Object.assign({}, base, { is_digital: false }), { seller_id: "99999999-9999-4999-8999-999999999999", is_digital: true, digital_file_path: "x/y.pdf" });
  const u4 = await download(Object.assign({}, base, { is_digital: false }), { seller_id: SELLER, is_digital: false, digital_file_path: null });
  const u5 = await download(Object.assign({}, base, { is_digital: false, listing_id: null }), null);
  check("U3. any other old order 403: another seller's listing now, a listing that is not digital, no listing", [u3, u4, u5].every(u => u.status === 403 && u.body.error === "This purchase has no digital download" && u.signed.length === 0), J([u3.status, u4.status, u5.status]));
  const u6 = await download(null, null);
  check("U4. not this buyer's order: 404", u6.status === 404);
  check("U5. no emoji in the migration or this check", !/\p{Extended_Pictographic}/u.test(sql + fs.readFileSync(__filename, "utf8")));

  T.finish();
})().catch(e => { console.error(e); process.exit(1); });
