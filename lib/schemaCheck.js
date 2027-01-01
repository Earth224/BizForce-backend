// ── Schema check: a missing table is named the day it goes missing ───────────
//
// WHY. On Oct 29 2026 the nightly backup began failing because
// public.member_support did not exist: migration 150 had never been run. The
// backup said "incomplete" and nothing more, and five nights passed before
// anyone read backup_runs.problems. This module names the table, and the exact
// migration file that creates it, on the first day it is missing.
//
// THE LIST. SCHEMA_TABLES is every table the code relies on, each tagged with
// the first migration file that creates it. It is the migrations folder's
// created tables minus the ones a later migration drops (053 and 123), which
// is exactly the union of lib/backup.js's BACKUP_TABLES, SKIPPED_TABLES and
// EXCLUDED_TABLES, and it holds every table any non-script file reads with a
// literal .from("..."). scripts/checkSchemaCheck.js proves all three, so a new
// migration or a new read that is not added here fails the suite.
//
// THE SIGNAL. PostgREST says a table is missing in two ways: a non-head select
// answers PGRST205 ("Could not find the table"), and a head count answers 204
// with no error and a null count. Both count as missing here. Any other error
// is "unreadable": reported, never alerted as missing.
//
// READ-ONLY. One pass is one head count per table (select("*", { count:
// "exact", head: true })): no rows are fetched and nothing is written to any
// table but this job's own job_runs row. The alert email goes through
// lib/opsAlert.js, which records open alerts in ops_alerts as it always has.
//
// WHEN. Once per process, 60 seconds after boot (server.js, only when it runs
// as the program), and daily at 06:00 UTC through its own job_runs row,
// schema_check, claimed for the UTC day with the same two statements the
// other daily jobs use, so two processes cannot both run the daily pass.
//
// ONE EMAIL PER MISSING TABLE. Each missing table is alert key
// schema_missing:<table>. A key that is already open (ops_alerts, so across
// restarts) or already raised by this process is not raised again; when the
// table is counted again, the key is resolved with one "resolved" email.
//
// ON BY DEFAULT: only ENABLE_SCHEMA_CHECK exactly "false" turns it off.
//
// NAMED (Nov 30 2026, CB6): COLUMNS TOO. BEFORE a pass counted tables only, so a migration that adds columns to an existing
// table (214's video columns on posts) could be missing with no alert while every read of those columns failed. AFTER
// SCHEMA_COLUMNS lists such columns with their migration, and the pass asks for them after the tables: one read per entry,
// select(<the columns>).limit(0), which fetches no row (a HEAD request would carry no error code). PostgREST's 42703
// ("column ... does not exist") is "missing" and alerted like a table, under its own key; any other error is "unreadable".
//
// It takes the Supabase client and the ops alerts by injection and never
// requires server.js or lib/backup.js (lib/backup.js requires this file).
"use strict";

var SCHEMA_CHECK_JOB_NAME = "schema_check";
var MIGRATIONS_DIR = "supabase/migrations";
var ALERT_PREFIX = "schema_missing:";

// [table, the migration file that creates it]. Generated from the migrations
// folder; scripts/checkSchemaCheck.js regenerates it and compares.
var SCHEMA_TABLES = [
  ["admin_flags", "083_missing_referenced_tables.sql"],
  ["agent_assignments", "001_agent_assignments.sql"],
  ["agent_autonomy", "064_agent_autonomy_and_job_runs.sql"],
  ["agent_collaborations", "003_agent_collaborations.sql"],
  ["agent_feedback", "151_learning_loop.sql"],
  ["agent_lessons", "234_stage_a_mind.sql"],   // SA 2026-12-21: lessons from a member's results. BEFORE: not listed
  ["agent_memory", "002_agent_memory.sql"],
  ["agent_orders", "236_command_orders.sql"],   // CMD 2026-12-22: Termaximus's weekly orders. BEFORE: not listed
  ["agent_preferences", "151_learning_loop.sql"],
  ["agent_proposals", "054_agent_proposals.sql"],
  ["agent_schedules", "102_agent_schedules.sql"],
  ["agent_scores", "234_stage_a_mind.sql"],   // SA 2026-12-21: weekly agent scores. BEFORE: not listed
  ["ai_agents", "000_foundation_tables.sql"],
  ["ai_reports", "000_foundation_tables.sql"],
  ["ai_tasks", "000_foundation_tables.sql"],
  ["audience_drafts", "219_au_audience.sql"],   // NAMED (Dec 11 2026, AU): the Sales Agent's reach-out drafts. BEFORE none
  ["auth_sessions", "100_auth_sessions.sql"],
  ["automation_queue", "000_foundation_tables.sql"],
  ["backup_runs", "141_backup_runs.sql"],
  ["batch_items", "237_stage_c_efficiency.sql"],   // SC 2026-12-23: each member request inside a message batch. BEFORE: not listed
  ["batch_jobs", "237_stage_c_efficiency.sql"],   // SC 2026-12-23: the weekly jobs' message batches. BEFORE: not listed
  ["bf_music_tracks", "009_profile_page.sql"],
  ["bf_profiles", "009_profile_page.sql"],
  ["bf_videos", "010_videos.sql"],
  ["bfc_transfers", "145_bfc_transfers.sql"],
  ["birth_records", "066_birth_records.sql"],
  ["bizbooks", "035_bizbooks.sql"],
  ["bizdoc_documents", "032_bizdoc.sql"],
  ["bizdoc_signatures", "032_bizdoc.sql"],
  ["bsky_leads", "068_bsky_leads.sql"],
  ["business_profiles", "014_business_profiles.sql"],
  ["businesses", "000_foundation_tables.sql"],
  ["calendar_events", "043_calendar_events.sql"],
  ["campaign_donations", "031_crowdfunding.sql"],
  ["card_leads", "172_card_leads.sql"],
  ["card_view_counts", "171_card_counts.sql"],
  ["categories", "200_categories_and_intent.sql"],   // NAMED (Nov 21 2026, FX2)
  ["chat_messages", "000_foundation_tables.sql"],
  ["collective_choices", "239_stage_d_moat.sql"],   // SD 2026-12-24: Stage D, the moat (migration 239). BEFORE: not listed
  ["collective_insights", "239_stage_d_moat.sql"],   // SD 2026-12-24: Stage D, the moat (migration 239). BEFORE: not listed
  ["compat_readings", "230_member_ids_compat.sql"],   // PID 2026-12-20: saved compatibility readings. BEFORE: not listed
  ["connection_health", "235_stage_b_operator.sql"],   // SB 2026-12-21: the connection health check. BEFORE: not listed
  ["consent_events", "069_contacts_and_consent.sql"],
  ["contact_swaps", "232_pifx_scan_shapes_bag_gifts.sql"],   // PIFX 2026-12-21: contacts sent by scanning a member's ID. BEFORE: not listed
  ["contacts", "069_contacts_and_consent.sql"],
  ["content_library", "025_content_library.sql"],
  ["content_reports", "191_safety.sql"],   // NAMED (Nov 20 2026, P2-2): the safety tables
  ["copyright_notices", "191_safety.sql"],   // NAMED (Nov 20 2026, P2-2): the safety tables
  ["council_alerts", "235_stage_b_operator.sql"],   // SB 2026-12-21: the council's alerts. BEFORE: not listed
  ["council_briefs", "235_stage_b_operator.sql"],   // SB 2026-12-21: the morning briefs. BEFORE: not listed
  ["cover_wraps", "037_cover_wraps.sql"],
  ["crm_activities", "086_crm_system.sql"],
  ["crm_customers", "086_crm_system.sql"],
  ["crowdfunding_campaigns", "031_crowdfunding.sql"],
  ["digital_cards", "007_digital_cards.sql"],
  ["email_sends", "070_email_sends.sql"],
  ["email_sequence_enrollments", "134_email_sequences.sql"],
  ["email_sequences", "134_email_sequences.sql"],
  ["engine_visits", "128_engine_visits.sql"],
  ["executive_dispatches", "137_executive_dispatches.sql"],
  ["facebook_posts", "180_facebook_pages.sql"],
  ["first_win", "238_first_win.sql"],   // FW 2026-12-23: the first-visit flow on the Oracle page. BEFORE: not listed
  ["follows", "194_social_graph.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["gate_decisions", "158_gate_decisions.sql"],
  ["geo_cache", "207_h1_home_tabs.sql"],   // NAMED (Nov 25 2026, H1)
  ["gift_reports", "232_pifx_scan_shapes_bag_gifts.sql"],   // PIFX 2026-12-21: "Did you send it?" reports of USD gifts. BEFORE: not listed
  ["home_prefs", "207_h1_home_tabs.sql"],   // NAMED (Nov 25 2026, H1)
  ["icp_profiles", "087_prospecting_system.sql"],
  ["inbound_items", "205_lr3_inbound.sql"],   // NAMED (Nov 24 2026, LR-3)
  ["indexnow_sent", "206_lr4_get_found.sql"],   // NAMED (Nov 25 2026, LR-4)
  ["inner_iq_results", "050_inner_iq_results.sql"],
  ["instagram_posts", "179_instagram_posting.sql"],
  ["inventory_items", "091_inventory_system.sql"],
  ["inventory_movements", "091_inventory_system.sql"],
  ["job_runs", "064_agent_autonomy_and_job_runs.sql"],
  ["lead_captures", "028_lead_captures.sql"],
  ["lead_fingerprints", "204_lr2_member_lead_radar.sql"],   // NAMED (Nov 23 2026, LR-2)
  ["lead_search_cache", "204_lr2_member_lead_radar.sql"],   // NAMED (Nov 23 2026, LR-2)
  ["learning_settings", "234_stage_a_mind.sql"],   // SA 2026-12-21: the analytics autonomy switch. BEFORE: not listed
  ["listing_conversations", "210_listing_conversations.sql"],   // NAMED (Nov 28 2026, CB1B)
  ["listing_likes", "207_h1_home_tabs.sql"],   // NAMED (Nov 25 2026, H1)
  ["listing_reviews", "222_rv_reviews.sql"],   // NAMED (Dec 13 2026, RV): reviews from buyers (in name order). BEFORE none
  ["listing_saves", "207_h1_home_tabs.sql"],   // NAMED (Nov 25 2026, H1)
  ["live_comment_mutes", "217_live_comments.sql"],   // NAMED (Dec 6 2026, MG-A): Live comments
  ["live_comments", "217_live_comments.sql"],   // NAMED (Dec 6 2026, MG-A): Live comments
  ["live_gift_claims", "244_live_gift_claims.sql"],   // GIFT 2026-12-28: gifts in USD on a Live (in name order); asked for only while ENABLE_LIVE_GIFTS is on. BEFORE: not listed
  ["live_gift_sends", "220_lg_live_gifts.sql"],   // NAMED (Dec 12 2026, LG): Live gifts (written only by lib/liveGifts.js). BEFORE none
  ["live_guest_failures", "224_mgc_live_guest_failures.sql"],   // NAMED (Dec 14 2026, MGC): guests who could not connect (in name order). BEFORE none
  ["live_guests", "223_mgc_live_guests.sql"],   // NAMED (Dec 14 2026, MGC): Live guests (in name order). BEFORE none
  ["live_streams", "216_live.sql"],   // NAMED (Dec 4 2026, FL1): BizForce Live
  ["live_tips", "217_live_comments.sql"],   // NAMED (Dec 6 2026, MG-A): Tip BizCash on a Live (written only by bfc_tip_live)
  ["live_usage", "216_live.sql"],   // NAMED (Dec 4 2026, FL1): BizForce Live
  ["live_usd_claims", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["live_watch", "216_live.sql"],   // NAMED (Dec 4 2026, FL1): BizForce Live
  ["market_searches", "239_stage_d_moat.sql"],   // SD 2026-12-24: Stage D, the moat (migration 239). BEFORE: not listed
  ["marketplace_buyer_addresses", "211_orders_stock_shipping.sql"],   // NAMED (Nov 28 2026, CB2)
  ["marketplace_disputes", "212_orders_fulfilment.sql"],   // NAMED (Nov 29 2026, CB3)
  ["marketplace_listings", "006_marketplace.sql"],
  ["marketplace_orders", "034_marketplace_orders_usd.sql"],
  ["marketplace_refund_debts", "212_orders_fulfilment.sql"],   // NAMED (Nov 29 2026, CB3)
  ["member_activation", "235_stage_b_operator.sql"],   // SB 2026-12-21: Activate BizForce. BEFORE: not listed
  ["member_blocks", "191_safety.sql"],   // NAMED (Nov 20 2026, P2-2): the safety tables
  ["member_email_connections", "169_member_email_connections.sql"],
  ["member_email_replies", "170_member_email_replies.sql"],
  ["member_facebook_pages", "180_facebook_pages.sql"],
  ["member_freedom", "235_stage_b_operator.sql"],   // SB 2026-12-21: the freedom number. BEFORE: not listed
  ["member_gates", "159_member_gates.sql"],
  ["member_goals", "235_stage_b_operator.sql"],   // SB 2026-12-21: the goal ledger. BEFORE: not listed
  ["member_ids", "230_member_ids_compat.sql"],   // PID 2026-12-20: BizForce ID numbers and card settings. BEFORE: not listed
  ["member_instagram_connections", "179_instagram_posting.sql"],
  ["member_lead_replies", "204_lr2_member_lead_radar.sql"],   // NAMED (Nov 23 2026, LR-2)
  ["member_leads", "204_lr2_member_lead_radar.sql"],   // NAMED (Nov 23 2026, LR-2)
  ["member_links", "161_member_links.sql"],
  ["member_mastodon_connections", "165_member_mastodon_connections.sql"],
  ["member_media", "167_member_media.sql"],
  ["member_mutes", "191_safety.sql"],   // NAMED (Nov 20 2026, P2-2): the safety tables
  ["member_playlists", "155_member_music.sql"],
  ["member_social_connections", "152_member_social_connections.sql"],
  ["member_social_setting_changes", "152_member_social_connections.sql"],
  ["member_store_connections", "163_store_connections.sql"],
  ["member_support", "150_member_support.sql"],
  ["member_themes", "154_member_themes.sql"],
  ["member_tiktok_connections", "178_tiktok_posting.sql"],
  ["member_tracks", "155_member_music.sql"],
  ["member_triggers", "160_member_triggers.sql"],
  ["member_video_parts", "187_member_video_parts.sql"],
  ["member_videos", "177_youtube_uploads.sql"],
  ["member_youtube_connections", "177_youtube_uploads.sql"],
  ["messages", "000_foundation_tables.sql"],
  ["model_calls", "103_model_calls.sql"],
  ["moderation_logs", "083_missing_referenced_tables.sql"],
  ["moderation_queue", "191_safety.sql"],   // NAMED (Nov 20 2026, P2-2): the safety tables
  ["money_now_briefs", "234_stage_a_mind.sql"],   // SA 2026-12-21: the weekly platform brief. BEFORE: not listed
  ["money_now_member", "234_stage_a_mind.sql"],   // SA 2026-12-21: each member's weekly moves. BEFORE: not listed
  ["notifications", "081_notifications_analytics_events.sql"],
  ["oauth_states", "173_mailbox_microsoft.sql"],
  ["ops_alerts", "140_ops_alerts.sql"],
  ["oracle_messages", "041_oracle_sync_messages_and_fk_repoint.sql"],
  ["oracle_ratings", "234_stage_a_mind.sql"],
  ["oracle_summaries", "237_stage_c_efficiency.sql"],   // SC 2026-12-23: the summary of a member's older Oracle conversation. BEFORE: not listed   // SA 2026-12-21: ratings of Termaximus's answers. BEFORE: not listed
  ["oracle_sync", "041_oracle_sync_messages_and_fk_repoint.sql"],
  ["outreach_sends", "074_outreach_sends.sql"],
  ["pending_storage_deletions", "144_pending_storage_deletions.sql"],
  ["plan_cycles", "162_plan_cycles.sql"],
  ["post_comment_likes", "221_ms_comment_media.sql"],   // NAMED (Dec 12 2026, MS): likes on comments (in name order, before post_comments). BEFORE none
  ["post_comments", "194_social_graph.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["post_lifts", "242_signal_lift.sql"],   // SL 2026-12-26: Signal Lift (migration 242). BEFORE: not listed
  ["post_likes", "194_social_graph.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["post_media", "193_posts.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["post_saves", "194_social_graph.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["post_share_days", "194_social_graph.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["post_sounds", "245_sounds.sql"],   // MUSIC 2026-12-31: asked for only while ENABLE_SOUNDS is on. BEFORE: not listed
  ["post_tips", "215_post_tips.sql"],   // NAMED (Dec 3 2026, CF1): Tip BizCash on a post (written only by bfc_tip_post)
  ["posts", "193_posts.sql"],   // NAMED (Nov 20 2026, P2-3): posts and the social graph
  ["profile_music", "000_foundation_tables.sql"],
  ["profile_portfolio", "000_foundation_tables.sql"],
  ["profile_products", "000_foundation_tables.sql"],
  ["profile_videos", "000_foundation_tables.sql"],
  ["profiles", "000_foundation_tables.sql"],
  ["prospects", "087_prospecting_system.sql"],
  ["push_subscriptions", "048_push_subscriptions.sql"],
  ["radar_status", "135_radar_status.sql"],
  ["reddit_leads", "083_missing_referenced_tables.sql"],
  ["referral_codes", "239_stage_d_moat.sql"],   // SD 2026-12-24: Stage D, the moat (migration 239). BEFORE: not listed
  ["referrals", "239_stage_d_moat.sql"],   // SD 2026-12-24: Stage D, the moat (migration 239). BEFORE: not listed
  ["reserved_handles", "189_handles_and_place.sql"],
  ["revenue_events", "000_foundation_tables.sql"],
  ["routines", "108_routines.sql"],
  ["safety_events", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["safety_pauses", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["sales_lead_pipeline", "027_sales_lead_pipeline.sql"],
  ["saved_prompts", "107_saved_prompts.sql"],
  ["self_reviews", "097_self_reviews.sql"],
  ["seo_refused_drafts", "131_seo_refused_drafts.sql"],
  ["shopify_webhook_events", "176_shopify_oauth.sql"],
  ["signal_lift_settings", "242_signal_lift.sql"],   // SL 2026-12-26: Signal Lift (migration 242). BEFORE: not listed
  ["signature_events", "231_member_signatures.sql"],   // PIDB 2026-12-20: the owner's audit log of handwritten signatures. BEFORE: not listed
  ["sms_campaign_enrollments", "059_sms_campaign_enrollments.sql"],
  ["sms_campaign_messages", "060_sms_campaign_messages_send_log.sql"],
  ["sms_campaigns", "024_sms_campaigns.sql"],
  ["sms_send_log", "060_sms_campaign_messages_send_log.sql"],
  ["sms_subscribers", "023_sms_subscribers.sql"],
  ["social_post_drafts", "021_social_post_drafts.sql"],
  ["sounds", "245_sounds.sql"],   // MUSIC 2026-12-31: asked for only while ENABLE_SOUNDS is on. BEFORE: not listed
  ["storage_account_objects", "196_storage_account_tables.sql"],   // NAMED (Nov 20 2026, P3-1): storage per account
  ["storage_account_totals", "196_storage_account_tables.sql"],   // NAMED (Nov 20 2026, P3-1): storage per account
  ["store_change_log", "175_store_changes.sql"],
  ["store_order_summaries", "163_store_connections.sql"],
  ["stories", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["story_answers", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["story_reactions", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["story_settings", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["story_views", "233_snh.sql"],   // SNH 2026-12-25: migration 233. BEFORE: not listed
  ["subscriptions", "000_foundation_tables.sql"],
  ["tasks", "000_foundation_tables.sql"],
  ["termaximus_council", "229_termaximus_memory.sql"],   // TM 2026-12-20: the council report. BEFORE: not listed
  ["termaximus_guard_log", "228_termaximus_guard_log.sql"],   // TF 2026-12-20: the guard log. BEFORE: not listed
  ["termaximus_proposals", "235_stage_b_operator.sql"],   // SB 2026-12-21: Termaximus's proposals. BEFORE: not listed
  ["termaximus_web_searches", "229_termaximus_memory.sql"],   // TM 2026-12-20: the web search count. BEFORE: not listed
  ["testimonial_screen_removals", "124_testimonial_screen_removals.sql"],
  ["threads_connections", "204_lr2_member_lead_radar.sql"],   // NAMED (Nov 23 2026, LR-2)
  ["trigger_firings", "160_member_triggers.sql"],
  ["usage_logs", "000_foundation_tables.sql"],
  ["user_api_keys", "029_user_api_keys.sql"],
  ["user_certifications", "004_certifications.sql"],
  ["user_preferences", "030_user_preferences.sql"],
  ["user_wallets", "005_wallet.sql"],
  ["users", "000_foundation_tables.sql"],
  ["wallet_transactions", "005_wallet.sql"],
  ["webauthn_challenges", "101_webauthn.sql"],
  ["webauthn_credentials", "101_webauthn.sql"],
  ["youtube_api_calls", "138_youtube_api_calls.sql"]
];

/* NAMED (Nov 30 2026, CB6): [table, [columns], the migration file that adds them]. */
var SCHEMA_COLUMNS = [
  ["posts", ["video_path", "video_poster_path", "video_bytes", "video_duration_s", "video_width", "video_height", "video_files_deleted_at",
    "video_provider", "video_provider_id", "video_title", "video_channel", "video_thumb_url"], "214_video_posts.sql"],
  ["marketplace_listings", ["like_count", "save_count"], "218_scm_listing_counts.sql"],   // NAMED (Dec 11 2026, SCM-2): the Market's like and save counts
  // NAMED (Dec 12 2026, MS): a comment's photo or GIF. BEFORE the list ended at 218's entry (without a comma)
  ["post_comments", ["media_kind", "media_url", "media_w", "media_h", "gif_id"], "221_ms_comment_media.sql"],
  // PIDB 2026-12-20: a member's handwritten signature, kept privately. BEFORE: the list ended at 221's entry (without a comma)
  ["member_ids", ["sig_mode", "sig_svg", "sig_png", "sig_w", "sig_h", "sig_fp_hash", "sig_fp_grid", "sig_phash", "sig_attested_at", "sig_saved_at",
    "sig_protected_png", "sig_protected_key"], "231_member_signatures.sql"],
  // SNHF 2026-12-25: why an account was banned (the ban, the unban and the repeat-infringer ban write it). BEFORE: the list ended at 231's entry (without a comma)
  ["users", ["ban_reason"], "240_ban_reason.sql"],
  // POL 2026-12-25: the account button's photo choice. BEFORE: users' ban_reason was the last
  ["bf_profiles", ["header_photo_mode", "header_photo_path"], "241_header_photo.sql"]
];
/* "posts columns from 214_video_posts": an entry's name in a pass's missing and unreadable lists, and its alert key. */
function columnsName(entry) { return entry[0] + " columns from " + entry[2].replace(/\.sql$/, ""); }

var MIGRATION_BY_TABLE = new Map(SCHEMA_TABLES.map(function (e) { return [e[0], e[1]]; })
  .concat(SCHEMA_COLUMNS.map(function (e) { return [columnsName(e), e[2]]; })));   // NAMED (Nov 30 2026, CB6)

/* GIFT 2026-12-28: a table that belongs to a switch is not touched while the switch is off: neither this pass nor the nightly backup asks for
   it. BEFORE: every listed table was asked for. */
function switchedOff(table, env) { return (table === "live_gift_claims" && !require("./liveGiftClaims").enabled(env)) || ((table === "sounds" || table === "post_sounds") && !require("./sounds").enabled(env || process.env)); }   // MUSIC 2026-12-31: + the two sound tables. BEFORE: live_gift_claims only

function schemaCheckEnabled(env) {
  return (env || process.env).ENABLE_SCHEMA_CHECK !== "false";
}

/* "supabase/migrations/150_member_support.sql", or null for a table not on the list. */
function migrationFor(table) {
  var file = MIGRATION_BY_TABLE.get(table);
  return file ? MIGRATIONS_DIR + "/" + file : null;
}

/* "member_support (run supabase/migrations/150_member_support.sql)". */
function missingTableText(table) {
  var file = migrationFor(table);
  return table + " (run " + (file || "the migration that creates it; the table is not on lib/schemaCheck.js's list") + ")";
}

/* True for either form of PostgREST's missing-table answer. */
function isMissingSignal(res) {
  if (!res) return false;
  if (res.error) return res.error.code === "PGRST205";
  return typeof res.count !== "number";
}

function errorText(error) {
  if (!error) return "unknown error";
  return String(error.message || error.code || error);
}

/* One head count. Resolves to { state: "present" | "missing" | "unreadable", error? }. Never rejects. */
async function probeTable(supabase, table) {
  try {
    var res = await supabase.from(table).select("*", { count: "exact", head: true });
    if (isMissingSignal(res)) return { state: "missing" };
    if (res.error) return { state: "unreadable", error: errorText(res.error) };
    return { state: "present" };
  } catch (err) {
    return { state: "unreadable", error: errorText(err) };
  }
}

/* NAMED (Nov 30 2026, CB6): one read of an entry's columns. { state: "present" | "missing" | "unreadable", error? }. Never rejects. */
async function probeColumns(supabase, entry) {
  try {
    var res = await supabase.from(entry[0]).select(entry[1].join(",")).limit(0);
    if (res && res.error && res.error.code === "42703") return { state: "missing", error: errorText(res.error) };
    if (res && res.error) return { state: "unreadable", error: errorText(res.error) };
    return { state: "present" };
  } catch (err) {
    return { state: "unreadable", error: errorText(err) };
  }
}

var lastStatus = null;

/* The pass: one head count per listed table, nothing else. */
async function runSchemaCheckPass(supabase, nowMs) {
  var at = typeof nowMs === "number" ? nowMs : Date.now();
  var summary = { checked_at: new Date(at).toISOString(), checked: 0, missing: [], unreadable: [] };
  for (var i = 0; i < SCHEMA_TABLES.length; i++) {
    var table = SCHEMA_TABLES[i][0];
    if (switchedOff(table)) continue;   // GIFT 2026-12-28: BEFORE: no such line
    var probe = await probeTable(supabase, table);
    summary.checked++;
    if (probe.state === "missing") summary.missing.push({ table: table, migration: migrationFor(table) });
    else if (probe.state === "unreadable") summary.unreadable.push({ table: table, error: probe.error });
  }
  // NAMED (Nov 30 2026, CB6): then the columns a later migration added (SCHEMA_COLUMNS); checked counts tables, columns_checked these
  summary.columns_checked = 0;
  for (var c = 0; c < SCHEMA_COLUMNS.length; c++) {
    var name = columnsName(SCHEMA_COLUMNS[c]);
    var cprobe = await probeColumns(supabase, SCHEMA_COLUMNS[c]);
    summary.columns_checked++;
    if (cprobe.state === "missing") summary.missing.push({ table: name, migration: migrationFor(name), columns: true });
    else if (cprobe.state === "unreadable") summary.unreadable.push({ table: name, error: cprobe.error });
  }
  lastStatus = summary;
  if (summary.missing.length) {
    console.error("[SchemaCheck][MISSING] " + summary.missing.map(function (m) { return missingTableText(m.table); }).join("; "));
  }
  console.log("[SchemaCheck] Pass finished: " + summary.checked + " table(s) checked, " + summary.missing.length + " missing, " +
    summary.unreadable.length + " unreadable" +
    (summary.unreadable.length ? " (" + summary.unreadable.map(function (u) { return u.table + ": " + u.error; }).join("; ") + ")" : "") + ".");
  return summary;
}

// Keys this process has raised; ops_alerts carries them across restarts.
var raisedHere = new Set();

/* One alert per missing table, resolved when it is counted again.
   Returns { raised, resolved }. Never rejects. */
async function noteSchemaResult(opsAlerts, summary) {
  var out = { raised: [], resolved: [] };
  if (!opsAlerts || !summary) return out;
  var openKeys = new Set();
  try {
    (await opsAlerts.openAlerts()).forEach(function (a) { openKeys.add(a.key); });
  } catch (err) {
    console.error("[SchemaCheck] Open alerts could not be read (" + errorText(err) + "); only this process's own raises are remembered.");
  }
  var missingNow = new Set();
  for (var i = 0; i < summary.missing.length; i++) {
    var m = summary.missing[i];
    var key = ALERT_PREFIX + m.table;
    missingNow.add(key);
    if (openKeys.has(key) || raisedHere.has(key)) continue;
    raisedHere.add(key);
    try {
      await opsAlerts.raise(key, m.columns ? {   // NAMED (Nov 30 2026, CB6): columns a migration adds
        what: "Columns the code relies on are missing: " + m.table,
        error: "public." + m.table.split(" ")[0] + " lacks columns " + (m.migration || "a migration") + " adds. Run it in the Supabase SQL editor.",
        fingerprint: "missing:" + m.table,
        where: "Railway logs, search [SchemaCheck][MISSING]; /api/admin/health, the schema line",
        log_tag: "[SchemaCheck][MISSING]"
      } : {
        what: "A table the code relies on is missing: " + m.table,
        error: "public." + m.table + " does not exist. Run " + (m.migration || "the migration that creates it") + " in the Supabase SQL editor.",
        fingerprint: "missing:" + m.table,
        where: "Railway logs, search [SchemaCheck][MISSING]; /api/admin/health, the schema line",
        log_tag: "[SchemaCheck][MISSING]"
      });
      out.raised.push(m.table);
    } catch (err) {
      console.error("[SchemaCheck] Alert for " + m.table + " failed: " + errorText(err));
    }
  }
  var keys = Array.from(new Set(Array.from(openKeys).concat(Array.from(raisedHere))));
  for (var k = 0; k < keys.length; k++) {
    var openKey = keys[k];
    if (openKey.indexOf(ALERT_PREFIX) !== 0 || missingNow.has(openKey)) continue;
    var table = openKey.slice(ALERT_PREFIX.length);
    // Only a table this pass counted is resolved; an unreadable one stays open.
    if (summary.unreadable.some(function (u) { return u.table === table; })) continue;
    raisedHere.delete(openKey);
    try {
      await opsAlerts.resolve(openKey);
      out.resolved.push(table);
    } catch (err) {
      console.error("[SchemaCheck] Resolving " + table + " failed: " + errorText(err));
    }
  }
  return out;
}

function schemaCheckClaimDay(nowMs) {
  return new Date(nowMs).toISOString().slice(0, 10);
}

async function claimSchemaCheckDay(supabase, nowMs) {
  var today = schemaCheckClaimDay(nowMs);
  var started = new Date(nowMs).toISOString();
  var inserted = await supabase
    .from("job_runs")
    .insert({ job_name: SCHEMA_CHECK_JOB_NAME, last_run_on: today, started_at: started, finished_at: null, last_error: null })
    .select("job_name");
  if (!inserted.error) return true;
  // 23505 = unique_violation: the row exists. Anything else is a failure, never a claim.
  if (inserted.error.code !== "23505") {
    console.error("[SchemaCheck] Claim insert failed:", inserted.error.message);
    return false;
  }
  var updated = await supabase
    .from("job_runs")
    .update({ last_run_on: today, started_at: started, finished_at: null, last_error: null })
    .eq("job_name", SCHEMA_CHECK_JOB_NAME)
    .or("last_run_on.is.null,last_run_on.neq." + today)
    .select("job_name");
  if (updated.error) {
    console.error("[SchemaCheck] Claim update failed:", updated.error.message);
    return false;
  }
  return (updated.data || []).length > 0;
}

async function finishSchemaCheck(supabase, errorMessage) {
  var patch = { finished_at: new Date().toISOString() };
  if (errorMessage) patch.last_error = String(errorMessage).slice(0, 2000);
  var result = await supabase.from("job_runs").update(patch).eq("job_name", SCHEMA_CHECK_JOB_NAME);
  if (result.error) console.error("[SchemaCheck] Failed to record run completion:", result.error.message);
}

/* What job_runs.last_error says for a pass that found missing tables. */
function summaryError(summary) {
  if (!summary || !summary.missing.length) return null;
  return "missing tables: " + summary.missing.map(function (m) { return missingTableText(m.table); }).join("; ");
}

/* The 06:00 UTC cron: claim the day, run the pass, alert, close the claim. Never rejects. */
async function schemaCheckTick(supabase, opsAlerts, nowMs) {
  var startedMs = typeof nowMs === "number" ? nowMs : Date.now();
  try {
    if (!(await claimSchemaCheckDay(supabase, startedMs))) {
      console.log("[SchemaCheck] Already claimed for " + schemaCheckClaimDay(startedMs) + "; nothing to do.");
      return { claimed: false };
    }
    var summary = await runSchemaCheckPass(supabase, startedMs);
    var alerts = await noteSchemaResult(opsAlerts, summary);
    await finishSchemaCheck(supabase, summaryError(summary));
    return { claimed: true, summary: summary, alerts: alerts };
  } catch (err) {
    console.error("[SchemaCheck] Pass error:", errorText(err));
    try { await finishSchemaCheck(supabase, errorText(err)); } catch (finishErr) { /* reported above */ }
    return { claimed: true, error: errorText(err) };
  }
}

var bootRan = false;

/* The once-per-process run 60 s after boot. Unclaimed, because a deploy is
   exactly when a table can go missing; read-only, and deduped by the alert
   keys. A second call in the same process does nothing. Never rejects. */
async function schemaCheckBoot(supabase, opsAlerts, nowMs) {
  if (bootRan) return { ran: false };
  bootRan = true;
  try {
    var summary = await runSchemaCheckPass(supabase, nowMs);
    var alerts = await noteSchemaResult(opsAlerts, summary);
    return { ran: true, summary: summary, alerts: alerts };
  } catch (err) {
    console.error("[SchemaCheck] Boot pass error:", errorText(err));
    return { ran: true, error: errorText(err) };
  }
}

/* The admin health detail's line. */
function schemaStatusLine(status) {
  var s = status === undefined ? lastStatus : status;
  if (!s) return "Schema: not checked yet in this process (the first check runs 60 seconds after boot)";
  if (s.missing.length) {
    return "Schema: MISSING " + s.missing.map(function (m) { return missingTableText(m.table); }).join("; ") + " (checked " + s.checked_at + ")";
  }
  return "Schema: all " + s.checked + " tables present" +
    (s.unreadable.length ? ", " + s.unreadable.length + " unreadable (" + s.unreadable.map(function (u) { return u.table; }).join(", ") + ")" : "") +
    " (checked " + s.checked_at + ")";
}

function lastSchemaStatus() { return lastStatus; }

module.exports = {
  SCHEMA_CHECK_JOB_NAME: SCHEMA_CHECK_JOB_NAME,
  SCHEMA_TABLES: SCHEMA_TABLES,
  SCHEMA_COLUMNS: SCHEMA_COLUMNS,   // NAMED (Nov 30 2026, CB6)
  columnsName: columnsName,
  probeColumns: probeColumns,
  MIGRATIONS_DIR: MIGRATIONS_DIR,
  ALERT_PREFIX: ALERT_PREFIX,
  schemaCheckEnabled: schemaCheckEnabled,
  switchedOff: switchedOff,   // GIFT 2026-12-28. BEFORE: not exported
  migrationFor: migrationFor,
  missingTableText: missingTableText,
  isMissingSignal: isMissingSignal,
  probeTable: probeTable,
  runSchemaCheckPass: runSchemaCheckPass,
  noteSchemaResult: noteSchemaResult,
  claimSchemaCheckDay: claimSchemaCheckDay,
  schemaCheckTick: schemaCheckTick,
  schemaCheckBoot: schemaCheckBoot,
  schemaStatusLine: schemaStatusLine,
  summaryError: summaryError,
  lastSchemaStatus: lastSchemaStatus
};
