/* ══════════════════════════════════════════════════════════════════════════
   lib/yourData.js — what BizForce stores about a member, the download of all
   of it, and deleting the account.

   ONE DESCRIPTION. DATA below is the only list of the member's data. The page
   (your-data.html, through GET /api/your-data), the export (GET
   /api/me/export) and the delete (POST /api/me/delete) all read it, so what
   the page says is stored, what the download contains and what deletion does
   cannot drift apart. scripts/checkYourData.js fails when a table in
   lib/backup.js's lists is in neither DATA nor NOT_MEMBER_DATA.

   Each entry:
     table      the table
     group      which heading the page lists it under
     what       one plain sentence: what it holds
     owner      the column(s) that hold the member's id; a row is theirs when
                ANY of them is their id
     via        or: { column, parent }: the row is theirs when `column` holds
                the id of one of their rows in `parent`
     key        the column the rows are read in order of (default "id")
     unique     the columns that together name one row, when no single
                column does (card_view_counts: card_id and day); the export
                drops a repeated row by these instead of by key
     select     the columns read for the export, when not all of them; a column
                left out here never leaves the database
     members    columns holding ANOTHER member's id: the export shows that
                member by username only ("@name"), or "a deleted member"
     export     false when the rows are not exported, with exportWhy
     onDelete   "delete"     the member's own; deleted
                "keep"       other members' records depend on it; kept, and
                             the member is shown as a deleted member
                "evidence"   kept as consent evidence, emails and phones
                             replaced by a one-way hash, names removed
                "forfeit"    the wallet: balance forfeited in a ledger row
                "tombstone"  the users row: emptied, never removed
                "signatures" deleted on the member's own documents, kept on
                             other members' documents
                "sold"       deleted, except a listing another member
                             bought: taken off sale and kept, with its files
                             (lib/accountFiles.js keptForBuyers)
                "detach"     kept without the member: the owner column is
                             set to null (NAMED Nov 20 2026, P2-2: a report the
                             member sent stays for the review it is part of)
                "comment"    a comment: its text replaced by "[deleted]" and the
                             member taken off it, so the replies under it stay
                             in place (NAMED Nov 20 2026, P2-3)
                "retire"     the BizForce ID row: the card emptied, the number kept so
                             it is never issued again (PID 2026-12-20, migration 230)
                "review"     reviews: the member's own reviews deleted; on reviews of
                             what they sold, their reply removed (NAMED Dec 13 2026,
                             RV, migration 222)
     why        why it is kept (every action but "delete")

   NOTHING HERE TALKS TO THE NETWORK. The Supabase client, the password check
   and the subscription read are passed in, so the check runs it all against
   in-memory tables.
   ══════════════════════════════════════════════════════════════════════════ */

const crypto = require("crypto");
const accountFiles = require("./accountFiles");

const GROUPS = [
  { key: "account",   title: "Your account and sign-in" },
  { key: "profile",   title: "Your profile and public pages" },
  { key: "business",  title: "Your business, customers and stock" },
  { key: "contacts",  title: "Your contacts, messages you sent them, and their consent" },
  { key: "agents",    title: "Your agents and what they did" },
  { key: "content",   title: "Your content, books and documents" },
  { key: "money",     title: "BizCash, purchases, sales and billing" },
  { key: "messages",  title: "Messages and notifications" },
  { key: "moderation", title: "Moderation records about your account" }
];

const KEEP_LEDGER = "it is one half of a money record another member also holds, and a ledger with a row missing no longer adds up";

const DATA = [
  // ── account and sign-in ──
  { table: "users", group: "account", what: "Your account: email, business name, industry, bio, picture, role, when you joined, the address and time of your last sign-in, and which version of the Terms you accepted and when, and your email in the form BizForce compares to keep one account per inbox.",
    // NAMED (Nov 20 2026, P3-1, migration 195): BEFORE the "what" ended at "accepted and when."; AFTER it names email_canonical, in the select.
    owner: ["id"], select: "id, email, email_canonical, business_name, industry, bio, avatar_url, role, verification_status, email_verified_at, subscription_status, created_at, updated_at, last_login_at, last_login_ip, signup_ip, terms_accepted_at, terms_version",
    onDelete: "tombstone", why: "the orders, ledgers and messages other members hold point at it. It can never sign in again" },
  { table: "profiles", group: "account", what: "Your account profile: username, name, contact details, website and links.", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Nov 14 2026, L1): BEFORE "language, card order, notifications". The retired dashboard card order is gone; the
  // agent card order (agent_card_order, Settings, still in use and exported) is named for what it is.
  { table: "user_preferences", group: "account", what: "Your settings: language, the order of your agent cards, notifications, your main theme, the pages given a theme of their own, and your music player's finish, EQ, position and last view (icon, bar or boombox), and on a phone your dashboard's card view (large, compact or grid), whether its orbit is shown, and your Agent Directory's view. Whether you get Need alerts in your categories. Whether your profile and listings may show in Google.", owner: ["user_id"], key: "user_id",
    // NAMED (Nov 19 2026, HQ1): BEFORE the "what" ended at "(icon, bar or boombox)."; AFTER it names the phone dashboard's
    // card view and orbit choice too (hq_card_view and hq_orbit, migration 188), both in the select below.
    // NAMED (Nov 21 2026, FX2): AND the phone Agent Directory's view (agents_card_view, migration 200e), named and selected.
    // NAMED (Nov 23 2026, P3-3): AND "Need alerts in my categories" (need_alerts, migration 202b), one sentence after, selected last.
    // NAMED (Nov 25 2026, LR-4): AND "Show my profile and listings in Google" (show_in_google, migration 206a), one sentence after, selected last.
    // NAMED (Nov 11 2026, polish): every column but the retired dashboard_card_order and dashboard_card_custom (server.js)
    // NAMED (Nov 11 2026, orbit stage 2): and the weekly goal's five fields (migration 183)
    select: "user_id, termaximus_active, mist_position, notifications_enabled, preferred_language, agent_card_order, default_theme_id, page_themes, music_player, " +
      "goal_metric, goal_weekly_target, goal_currency, goal_time_zone, goal_set_at, hq_card_view, hq_orbit, agents_card_view, updated_at, need_alerts, show_in_google", onDelete: "delete" },   // LANG 2026-12-26: app_language joins it below, while its switch is on
  { table: "member_themes", group: "account", what: "Your saved themes: each one's name, its two corner glows, its middle backdrop (black, a colour or your photo, and the dim) and whether its corners move.", owner: ["user_id"], onDelete: "delete" },
  { table: "auth_sessions", group: "account", what: "Your sign-in sessions: when each began and was last used, the browser and the address. The session secret is never exported.",
    owner: ["user_id"], select: "id, issued_at, expires_at, last_used_at, revoked_at, revoked_reason, user_agent, ip", onDelete: "delete" },
  { table: "webauthn_credentials", group: "account", what: "Your passkeys: each one's name and dates. The key material is never exported.",
    owner: ["user_id"], select: "id, nickname, backed_up, created_at, last_used_at", onDelete: "delete" },
  { table: "webauthn_challenges", group: "account", what: "Single-use passkey challenges that expire within minutes.",
    owner: ["user_id"], export: false, exportWhy: "single-use sign-in secrets that expire within minutes", onDelete: "delete" },
  { table: "oauth_states", group: "account", what: "Temporary sign-in states for Sign in with Microsoft, Connect Shopify, Connect YouTube, Connect TikTok, Connect Instagram, Connect Facebook, Connect Etsy and Connect Amazon, each used once and deleted within a day.",
    owner: ["user_id"], export: false, exportWhy: "temporary sign-in states, deleted within a day", onDelete: "delete" },
  { table: "push_subscriptions", group: "account", what: "Browsers you turned notifications on in: the browser and dates. The push credentials are never exported.",
    owner: ["user_id"], select: "id, user_agent, created_at, last_used_at", onDelete: "delete" },
  { table: "user_api_keys", group: "account", what: "AI provider API keys you added: listed by provider and date only. The key is never exported.",
    owner: ["user_id"], select: "id, provider, created_at, updated_at", onDelete: "delete" },
  { table: "member_social_connections", group: "account", what: "Your connected Bluesky account: connected as @handle since the date you connected it. The app password is stored encrypted and is never exported.",
    owner: ["user_id"], key: "platform", select: "platform, handle, created_at", onDelete: "delete" },
  { table: "member_mastodon_connections", group: "account", what: "Your connected Mastodon account: connected as @account on your server since the date you connected it. The access token is stored encrypted and is never exported.",
    owner: ["user_id"], key: "instance_host", select: "instance_host, acct, created_at", onDelete: "delete" },
  { table: "member_email_connections", group: "account", what: "Your connected mailbox: the provider and the address you connected, and the date you connected it. The app password, or the access Microsoft granted when you signed in with Microsoft, is stored encrypted and is never exported, and BizForce stores none of your messages.",
    owner: ["user_id"], key: "provider", select: "provider, email_address, created_at", onDelete: "delete" },
  { table: "member_store_connections", group: "account", what: "Your connected stores: connected to each Shopify, WooCommerce, Etsy or Amazon store since the date you connected it, its status, whether you allowed BizForce to make changes you approve (read, or read and write), the store's currency, the Shopify location you chose for stock changes, the Amazon marketplace and region you connected, and when it was last read. The WooCommerce key, or the access Shopify, Etsy or Amazon granted when you connected, is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "platform, store_url, status, permission, currency, location_name, marketplace_id, region, created_at, last_sync_at", onDelete: "delete" },
  // YouTube uploads (Nov 7 2026, migration 177): the channel's name and the date only; the tokens are never exported.
  { table: "member_youtube_connections", group: "account", what: "Your connected YouTube channel: its name and the date you connected it. The access Google granted is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "channel_title, created_at", onDelete: "delete" },
  // TikTok posting (Nov 7 2026, migration 178): the account's name and the date only; the tokens and the open_id are never exported.
  { table: "member_tiktok_connections", group: "account", what: "Your connected TikTok account: its name and the date you connected it. The access TikTok granted is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "display_name, created_at", onDelete: "delete" },
  // Instagram posting (Nov 7 2026, migration 179): the username and the date only; the token and the account id are never exported.
  { table: "threads_connections", group: "account", what: "Your connected Threads account (NAMED Nov 23 2026, LR-2): its username, whether Meta has approved keyword search, and the date you connected it. The access Threads granted is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "username, keyword_search_state, created_at", onDelete: "delete" },
  { table: "member_instagram_connections", group: "account", what: "Your connected Instagram account: its username and the date you connected it. The access Instagram granted is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "username, created_at", onDelete: "delete" },
  // Facebook Pages posting (Nov 7 2026, migration 180): the Page's name and the date only; the tokens, the Page id and the permissions are never exported.
  { table: "member_facebook_pages", group: "account", what: "Your connected Facebook Page: its name and the date you connected it. The access Facebook granted is stored encrypted and is never exported.",
    owner: ["user_id"], key: "created_at", select: "page_name, created_at", onDelete: "delete" },

  // ── profile and public pages ──
  { table: "bf_profiles", group: "profile", what: "Your public profile page: username, name, tagline, bio, pictures, links and layout; and your place for Local, if you set one: the city, region and country you typed and whether your posts show in Local, and that city's centre point (to about 1 km, looked up from what you typed, never your device's location); and your Verified badge, if you have one: why it shows (BizForce member, Verified seller or Official BizForce account) and when it was given.", owner: ["user_id"], onDelete: "delete" },
  // PID 2026-12-20, migration 230: the BizForce ID and saved compatibility readings. BEFORE: no such tables
  { table: "member_ids", group: "profile", what: "Your BizForce ID: its number, when it was issued, and your ID card's settings: colour, background, finish, the details you chose to show, your business, title, city, signature and ID photo.",
    // PIDB 2026-12-20: the export names its columns: the handwritten signature is the member's own, its fingerprints and the visitors' picture are not given out. BEFORE: every column (*)
    select: "user_id, id_number, issued_at, card, updated_at, sig_mode, sig_svg, sig_png, sig_attested_at, sig_saved_at",
    selectBefore: "user_id, id_number, issued_at, card, updated_at",   // PIDB 2026-12-20: 230's columns, read while 231 has not run
    owner: ["user_id"], key: "user_id", onDelete: "retire", why: "a BizForce ID number is never given to anyone else, so the number stays, retired and checked as not found, with nothing else of yours" },
  { table: "compat_readings", group: "profile", what: "Compatibility readings between you and other members: the scores and the reading (no birth dates, times or places).",
    owner: ["user_a", "user_b"], members: ["user_a", "user_b"], key: "created_at", unique: ["user_a", "user_b"], onDelete: "delete" },
  // NAMED (Nov 20 2026, P2-2, migration 191): who the member blocked and muted, and the reports they sent
  { table: "member_blocks", group: "profile", what: "The members you blocked, and when.", owner: ["blocker_id"], members: ["blocked_id"], key: "created_at",
    unique: ["blocker_id", "blocked_id"], onDelete: "delete" },
  { table: "member_mutes", group: "profile", what: "The members you muted, and when.", owner: ["muter_id"], members: ["muted_id"], key: "created_at",
    unique: ["muter_id", "muted_id"], onDelete: "delete" },
  { table: "content_reports", group: "profile", what: "The reports you sent: what you reported, the reason, your detail, and what was decided.",
    owner: ["reporter_id"], members: ["owner_id"], select: "id, reporter_id, object_type, object_id, owner_id, reason, detail, status, created_at, resolved_at",
    onDelete: "detach", why: "a report is part of the review of what it reported; it stays without your name, and the person you reported never learns who sent it" },
  // NAMED (Nov 20 2026, P2-3, migration 194): who the member follows and who follows them, and what they liked and saved
  { table: "follows", group: "profile", what: "The members you follow and the members who follow you, and since when.", owner: ["follower_id", "following_id"],
    members: ["follower_id", "following_id"], key: "created_at", unique: ["follower_id", "following_id"], select: "follower_id, following_id, created_at", onDelete: "delete" },
  { table: "post_likes", group: "profile", what: "The posts you liked, and when.", owner: ["user_id"], key: "created_at", unique: ["post_id", "user_id"], select: "post_id, created_at", onDelete: "delete" },
  { table: "post_saves", group: "profile", what: "The posts you saved, and when. Only you see them.", owner: ["user_id"], key: "created_at", unique: ["post_id", "user_id"], select: "post_id, created_at", onDelete: "delete" },
  // NAMED (Dec 12 2026, MS, migration 221e): the comments the member liked; deleted with the account. BEFORE none
  { table: "post_comment_likes", group: "profile", what: "The comments you liked, and when.", owner: ["member_id"], key: "created_at", unique: ["comment_id", "member_id"], select: "comment_id, created_at", onDelete: "delete" },
  // NAMED (Dec 5 2026, FL1, migration 216, the owner's choice): the member's Live streams and the Live streams they watched
  { table: "live_streams", group: "content", what: "Your Live streams: the title, who could watch, when each started and ended, how it ended and the most people watching at once. The video itself is never kept on BizForce.", owner: ["host_id"], key: "started_at", select: "id, title, audience, state, started_at, ended_at, ended_by, peak_viewers", onDelete: "delete" },
  { table: "live_watch", group: "profile", what: "The Live streams you watched, when you started watching and when you were last seen watching.", owner: ["viewer_id"], key: "last_at", unique: ["stream_id", "viewer_id"], select: "stream_id, first_at, last_at", onDelete: "delete" },
  // NAMED (Dec 6 2026, MG-A, migration 217): a Live's comments and its host's mutes, both deleted when the Live ends
  { table: "live_comments", group: "content", what: "Your comments and tip lines on a Live that is still running (they are deleted when it ends).", owner: ["user_id"], key: "created_at", select: "stream_id, kind, text, amount, created_at", onDelete: "delete" },
  { table: "live_comment_mutes", group: "profile", what: "A Live that is still running whose host muted you on it.", owner: ["user_id"], key: "created_at", select: "stream_id, created_at", onDelete: "delete" },
  // NAMED (Dec 14 2026, MGC, migration 223a): Live guests. BEFORE none
  { table: "live_guests", group: "content", what: "The Lives you asked to join, were invited to or appeared on as a guest: which Live, how it went (asked, invited, on screen, declined, left, removed, ended), your mic and when.", owner: ["user_id"], key: "created_at", select: "stream_id, state, muted, created_at, decided_at, ended_at", onDelete: "delete" },
  // NAMED (Nov 25 2026, H1, migration 207): the Home tabs' choices, and the listings the member liked and saved
  { table: "home_prefs", group: "profile", what: "Your Home tabs' choices: how far Local reaches (My city, Within 25 mi or Anywhere), a different city you chose for Local and its centre point, and when you last opened Market.",
    owner: ["user_id"], key: "updated_at", unique: ["user_id"], select: "local_reach, local_place, local_lat, local_lng, market_seen_at, updated_at", onDelete: "delete" },
  { table: "listing_likes", group: "profile", what: "The listings you liked, and when.", owner: ["user_id"], key: "created_at", unique: ["listing_id", "user_id"], select: "listing_id, created_at", onDelete: "delete" },
  { table: "listing_saves", group: "profile", what: "The listings you saved, and when; seen by you alone.", owner: ["user_id"], key: "created_at", unique: ["listing_id", "user_id"], select: "listing_id, created_at", onDelete: "delete" },
  { table: "post_share_days", group: "profile", what: "A tally of the days you shared each post, so a post counts one share from you a day.", owner: ["user_id"], key: "day",
    unique: ["post_id", "user_id", "day"], export: false, exportWhy: "a tally that only keeps a post's share count honest, deleted after 30 days", onDelete: "delete" },
  { table: "member_support", group: "profile", what: "Your support page: the support links you listed, its headline, and whether it is on and discoverable.", owner: ["user_id"], onDelete: "delete" },
  { table: "profile_products", group: "profile", what: "Products on your profile page.", owner: ["user_id"], onDelete: "delete" },
  { table: "profile_portfolio", group: "profile", what: "Portfolio entries on your profile page.", owner: ["user_id"], onDelete: "delete" },
  { table: "profile_music", group: "profile", what: "Music on your profile page.", owner: ["user_id"], onDelete: "delete" },
  { table: "profile_videos", group: "profile", what: "Videos on your profile page.", owner: ["user_id"], onDelete: "delete" },
  { table: "bf_music_tracks", group: "profile", what: "Track records for music you uploaded.", owner: ["user_id"], onDelete: "delete" },
  // MUSIC 2026-12-31: migration 245: named and read only while ENABLE_SOUNDS is on. BEFORE: no such tables
  { table: "sounds", group: "profile", when: function () { return require("./sounds").enabled(process.env); }, what: "Your original sounds: the tracks you chose to use on your own video posts.", owner: ["owner_id"],
    select: "id, kind, title, artist, duration_ms, status, use_count, created_at, track_id", onDelete: "delete" },
  { table: "bf_videos", group: "profile", what: "Records for videos you uploaded.", owner: ["user_id"], onDelete: "delete" },
  { table: "digital_cards", group: "profile", what: "Your digital business cards.", owner: ["user_id"], onDelete: "delete" },
  { table: "card_view_counts", group: "profile", what: "Visit counts for your digital cards: for each card and day, how many times it was opened and its buttons tapped, and nothing about who.",
    via: { column: "card_id", parent: "digital_cards" }, key: "day", unique: ["card_id", "day"], onDelete: "delete" },
  { table: "member_tracks", group: "profile", what: "Your music library: each track's title, artist, length, file type and size, and when you added it. The audio files are private to you; the download lists them but does not contain them.",
    owner: ["user_id"], select: "id, title, artist, duration_secs, mime, size_bytes, created_at, updated_at", onDelete: "delete" },
  { table: "member_playlists", group: "profile", what: "Your playlists: each one's name and its tracks, in order.",
    owner: ["user_id"], select: "id, name, track_ids, created_at, updated_at", onDelete: "delete" },
  // YouTube uploads (Nov 7 2026, migration 177): never the path, the fingerprint or the upload session.
  // TikTok posting (Nov 7 2026, migration 178): TikTok's status, when it was posted and the post's id too; never the publish id or the upload address.
  { table: "member_videos", group: "profile", what: "Videos you added for YouTube and TikTok: each one's label, size and status, its YouTube id once uploaded, its TikTok status and post id once posted, and when you added, uploaded and posted it. The files themselves are deleted once every platform you sent them to has them, or 14 days after you added them.",
    owner: ["user_id"], select: "id, label, bytes, status, youtube_video_id, uploaded_at, tiktok_status, tiktok_posted_at, tiktok_post_id, created_at", onDelete: "delete" },
  // NAMED (Nov 18 2026, BV1, migration 187): a video over 50 MB is stored as parts; never a part's path or fingerprint.
  { table: "member_video_parts", group: "profile", what: "For a video over 50 MB, which is stored in parts: each part's number, size and when it arrived. The parts are deleted with the video's file, and the parts of an upload that never finished are deleted after 24 hours.",
    owner: ["user_id"], select: "id, idx, bytes, created_at", onDelete: "delete" },

  // ── business, customers and stock ──
  { table: "business_profiles", group: "business", what: "Your business profile: name, offer, audience, goals, brand voice and keywords.", owner: ["user_id"], onDelete: "delete" },
  { table: "icp_profiles", group: "business", what: "Ideal-customer profiles you wrote.", owner: ["user_id"], onDelete: "delete" },
  { table: "prospects", group: "business", what: "Prospects you or your agents found, with their details and notes.", owner: ["user_id"], onDelete: "delete" },
  { table: "crm_activities", group: "business", what: "What happened with each CRM customer.", via: { column: "customer_id", parent: "crm_customers" }, onDelete: "delete" },
  { table: "crm_customers", group: "business", what: "Your CRM customers and their details.", owner: ["user_id"], onDelete: "delete" },
  { table: "inventory_movements", group: "business", what: "Every stock movement in your store.", via: { column: "item_id", parent: "inventory_items" }, onDelete: "delete" },
  { table: "inventory_items", group: "business", what: "Your store's stock items, the ones you entered and the ones read from a store you connected (each says its source).", owner: ["user_id"], onDelete: "delete" },
  { table: "store_order_summaries", group: "business", what: "Order summaries read from a store you connected: each order's number in your store, its date, total and currency, and its items as SKU and quantity. No customer details are ever read or kept.",
    // NAMED (Nov 11 2026, orbit stage 2): and each order's status, active, cancelled or refunded (migration 183).
    // The "what" sentence is unchanged so privacy.html (built from it) stays as published; the owner decides that wording.
    owner: ["user_id"], key: "ordered_at", select: "platform, external_id, ordered_at, total, currency, status, line_items", onDelete: "delete" },
  { table: "store_change_log", group: "business", what: "Changes BizForce made to your store with your approval, on Shopify, WooCommerce, Etsy or Amazon: each item, whether its price or stock changed, the old and new value with the store's currency, the Shopify location a stock change applied at, when, and whether the store showed the change yet (an Amazon change is \"submitted\" until it does). Deleted with the store's connection and with your account.",
    owner: ["user_id"], key: "executed_at", select: "item_name, field, old_value, new_value, currency, location_name, executed_at, confirmation", onDelete: "delete" },
  { table: "calendar_events", group: "business", what: "Your calendar events and reminders.", owner: ["user_id"], onDelete: "delete" },
  { table: "outreach_sends", group: "business", what: "Public posts you replied to through outreach.", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Nov 23 2026, LR-2, migration 204): Lead Radar for every member.
  { table: "lead_fingerprints", group: "business", what: "Your Lead Radar Fingerprint: the categories, place and reach, the words people use, your Not for me words, who you serve, what you offer, where to look, and which of these you changed yourself.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_leads", group: "business", what: "Your leads: public posts and BizForce Needs that matched your Fingerprint (the text, its address, the author's public handle, when it was posted, why it matched, its score and what you did with it). A lead you did not save, reply to or win is deleted automatically (the Privacy Policy says when).", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Dec 11 2026, AU, migration 219b): Your audience, the Sales Agent's reach-out drafts. The person a draft was for (member_id) sees
  // none of them: an unsent draft is the owner's alone. BEFORE none
  { table: "audience_drafts", group: "business", what: "Your audience: the messages your Sales Agent drafted for people who engaged with you (to whom, why, the words, the tone, and whether you approved, skipped or sent it).", owner: ["owner_id"], members: ["member_id"], onDelete: "delete" },
  { table: "live_gift_sends", group: "business", what: "Gifts on Live: the gifts you sent on members' Lives and received on yours (which Live, which gift, its price, test or paid, and when).", owner: ["sender_id", "host_id"], members: ["sender_id", "host_id"], onDelete: "delete" },   // NAMED (Dec 12 2026, LG, migration 220). BEFORE none
  { table: "member_lead_replies", group: "business", what: "The replies you approved and posted from Lead Radar: the exact text, the platform, the post it answered and when.", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Nov 24 2026, LR-3, migration 205): Inbound. Only the member's own list (user_id); an item in another member's list that
  // names this member as who it came from is that member's, like the messages it came from (kept, shown as a deleted member).
  { table: "inbound_items", group: "business", what: "Your Lead Radar Inbound: the messages, I can help replies, sales, card leads, donations, tips and replies to your replies that came to you, each with who it came from, a short summary, the BizCash amount, where you moved it (new, talking, won or lost) and the customer you added from it.",
    owner: ["user_id"], members: ["counterpart_user_id"], key: "created_at", onDelete: "delete" },
  { table: "sales_lead_pipeline", group: "business", what: "Where each lead stands in your sales pipeline, with drafts.", owner: ["user_id"], onDelete: "delete" },

  // ── contacts and consent ──
  { table: "email_sequence_enrollments", group: "contacts", what: "Which contacts are in which of your email sequences.", via: { column: "sequence_id", parent: "email_sequences" }, onDelete: "delete" },
  { table: "email_sequences", group: "contacts", what: "Email sequences you approved.", owner: ["owner_id"], onDelete: "delete" },
  { table: "sms_campaign_enrollments", group: "contacts", what: "Which SMS subscribers are in which of your campaigns.", owner: ["user_id"], onDelete: "delete" },
  { table: "sms_campaign_messages", group: "contacts", what: "The messages in your SMS campaigns.", owner: ["user_id"], onDelete: "delete" },
  { table: "sms_campaigns", group: "contacts", what: "Your SMS campaigns.", owner: ["user_id"], onDelete: "delete" },
  { table: "card_leads", group: "contacts", what: "Leads from your digital cards: the name, email or phone number and message each visitor left, the consent sentence they agreed to, its status and when.", owner: ["user_id"], onDelete: "delete" },
  { table: "email_sends", group: "contacts", what: "Every email sent to your contacts, including your own account email, with its status.", via: { column: "contact_id", parent: "contacts" },
    onDelete: "evidence", why: "a bounce or spam report stops every member's mail to that address",
    deleteText: "A send that bounced or was marked as spam is kept unchanged, address included, because it stops every member's mail to that address, which protects the person it was sent to. Other sends are kept, with the address hashed, only to contacts whose consent record is kept; the rest are deleted." },
  { table: "consent_events", group: "contacts", what: "When each of your contacts agreed to, confirmed or withdrew consent, and where.", via: { column: "contact_id", parent: "contacts" },
    onDelete: "evidence", why: "it is the proof that messages already sent through BizForce had consent, needed to answer a complaint or claim about them",
    deleteText: "Kept unchanged, because it is the proof that messages already sent through BizForce had consent, needed to answer a complaint or claim about them. The contact it belongs to is kept with its email and phone hashed and its name removed." },
  // PIFX 2026-12-21, migration 232: the contact swap of Scan to connect. Deleted with either account: the holder's record, and the
  // sender's own name and contact. BEFORE: none
  { table: "contact_swaps", group: "contacts", what: "Contacts people sent you by scanning your BizForce ID, and those you sent: the name, the email or phone, where you met and when.",
    owner: ["holder_id", "sender_id"], members: ["holder_id", "sender_id"], onDelete: "delete" },
  { table: "contacts", group: "contacts", what: "Your contacts: name, email, phone and where they came from.", owner: ["owner_id"],
    onDelete: "evidence", why: "a contact with a consent record is kept, hashed, so that record still has someone to belong to; contacts without one are deleted" },
  { table: "lead_captures", group: "contacts", what: "People who gave you their email or phone, and what they consented to.", owner: ["owner_id"],
    onDelete: "evidence", why: "a capture that recorded consent is the proof of it; captures without consent are deleted" },
  { table: "sms_subscribers", group: "contacts", what: "Your SMS subscribers and their consent.", owner: ["user_id"],
    onDelete: "evidence", why: "it is the proof that texts already sent had consent" },
  { table: "sms_send_log", group: "contacts", what: "Every text sent for you.", owner: ["user_id"],
    onDelete: "evidence", why: "it is the record of what was sent, needed to answer a complaint about a text",
    deleteText: "Kept, with each phone number replaced by a one-way hash. The words of each text stay, because this is the record of what was sent, needed to answer a complaint about a text." },

  // ── agents ──
  { table: "ai_agents", group: "agents", what: "Your agents and their settings.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_assignments", group: "agents", what: "What each agent was assigned.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_autonomy", group: "agents", what: "Which agents you let act on their own.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_schedules", group: "agents", what: "When each agent runs.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_memory", group: "agents", what: "What your agents learned about your business.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_collaborations", group: "agents", what: "Work your agents passed to each other.", owner: ["user_id"], onDelete: "delete" },
  { table: "executive_dispatches", group: "agents", what: "What the executive agent sent to other agents.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_gates", group: "agents", what: "The gates you set for your own account: each rule, its name, its time zone and whether it is on.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_triggers", group: "agents", what: "The triggers you set: the number each one watches, its line, its cooldown, what it does, and the last value read.", owner: ["user_id"], onDelete: "delete" },
  { table: "trigger_firings", group: "agents", what: "Each time one of your triggers fired, was skipped for the daily limit or was stopped by a check, with the number read and the decision id.", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Nov 20 2026, P3-1, migration 196): your storage use, deleted with the account (the account row is kept as a tombstone, so CASCADE never fires)
  { table: "storage_account_objects", group: "account", what: "Your storage use: each file BizForce counts against your storage, by place and size, and when it was counted.",
    owner: ["user_id"], key: "path", select: "bucket, path, bytes, created_at", onDelete: "delete" },
  { table: "storage_account_totals", group: "account", what: "Your storage use in total: the space and the number of files counted against your account.",
    owner: ["user_id"], key: "user_id", select: "user_id, bytes, files, updated_at", onDelete: "delete" },
  { table: "member_links", group: "agents", what: "The links between agents you switched off or on again on the Network map, and when.", owner: ["user_id"], onDelete: "delete" },
  { table: "gate_decisions", group: "agents", what: "Why each agent action ran or was stopped: the checks it passed or failed, kept for 90 days.", owner: ["user_id"], onDelete: "delete" },
  { table: "testimonial_screen_removals", group: "agents", what: "Passages the testimonial screen removed from your agents' results.", owner: ["user_id"], onDelete: "delete" },
  { table: "social_post_drafts", group: "agents", what: "Social post drafts.", owner: ["user_id"], onDelete: "delete" },
  // Instagram posting (Nov 7 2026, migration 179): never the container or media id, the proposal or the error detail.
  // The id is not exported, so the rows are paged and told apart by created_at (each post is filed by its own request).
  { table: "instagram_posts", group: "agents", what: "Your Instagram posts: each one's kind (photo, carousel or Reel), its status, its Instagram address once published, and when you filed and published it.",
    owner: ["user_id"], key: "created_at", select: "kind, status, permalink, created_at, published_at", onDelete: "delete" },
  // Facebook Pages posting (Nov 7 2026, migration 180): never Facebook's post id, the proposal or the error detail.
  // The id is not exported, so the rows are paged and told apart by created_at, as instagram_posts.
  { table: "facebook_posts", group: "agents", what: "Your Facebook posts: each one's kind (text, photo, photos or video), its status, its Facebook address once published, and when you filed, published and removed it.",
    owner: ["user_id"], key: "created_at", select: "kind, status, permalink, created_at, published_at, removed_at", onDelete: "delete" },
  { table: "agent_proposals", group: "agents", what: "Proposals your agents made and what you decided.", owner: ["user_id"], onDelete: "delete" },
  { table: "ai_tasks", group: "agents", what: "Every agent run: what you asked and what it returned.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_feedback", group: "agents", what: "Your Helpful and Not helpful ratings of agent runs, their reasons and comments, and which runs you pinned as examples.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_preferences", group: "agents", what: "The preferences you gave each agent about how it writes for you, including the lessons from your weekly review you chose to add.", owner: ["user_id"], onDelete: "delete" },
  { table: "plan_cycles", group: "agents", what: "Your plan cycles: each plan you reviewed, what it measured, the review, the next plan you approved, and when.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_social_setting_changes", group: "agents", what: "When you turned \"Post approved drafts automatically\" on or off for Bluesky.", owner: ["user_id"], onDelete: "delete" },
  { table: "ai_reports", group: "agents", what: "Reports your agents wrote.", owner: ["user_id"], onDelete: "delete" },
  { table: "self_reviews", group: "agents", what: "Your weekly and monthly self-reviews.", owner: ["user_id"], onDelete: "delete" },
  { table: "saved_prompts", group: "agents", what: "Prompts you saved.", owner: ["user_id"], onDelete: "delete" },
  { table: "routines", group: "agents", what: "Routines you built.", owner: ["user_id"], onDelete: "delete" },
  { table: "automation_queue", group: "agents", what: "Automations you queued.", owner: ["user_id"], onDelete: "delete" },
  { table: "oracle_sync", group: "agents", what: "The details you gave the Oracle: names, birth details and focus.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "oracle_messages", group: "agents", what: "Your conversations with the Oracle.", owner: ["user_id"], onDelete: "delete" },
  // SC 2026-12-23, migration 237: the Oracle's summary of the older conversation, and the weekly jobs' batched requests. BEFORE: not listed
  { table: "oracle_summaries", group: "agents", what: "The Oracle's short factual summary of your conversation older than the last 20 messages. Forget everything clears it.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "batch_items", group: "agents", what: "Your weekly reviews, lessons, money moves and orders when they were written in a half-price batch: which job, its state and when. No prompt or reply is in it.", owner: ["user_id"], onDelete: "delete" },
  // SL 2026-12-26, migration 242: Signal Lift. BEFORE: not listed
  { table: "signal_lift_settings", group: "content", what: "Your Signal Lift switches: whether lifted posts, listings and Lives may go beyond BizForce, and the accounts you chose.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "post_lifts", group: "content", what: "Your posts that reached 100 points from real people: the score, when each was lifted or taken down, and where it was cross-posted.", owner: ["user_id"], key: "post_id", onDelete: "delete" },
  // SNH 2026-12-25: migration 233: the member's stories and what they did on others' stories, their inner circle, and the USD gifts they
  // said they sent on a Live. safety_events and safety_pauses are the owner's safety log, not member data. BEFORE: not listed
  { table: "stories", group: "content", what: "Your stories: the text, stickers, quote, who could see each one and when it ended.", owner: ["user_id"], key: "created_at", select: "id, kind, text_story, layers, quote, audience, created_at, expires_at, archived", onDelete: "delete" },
  { table: "story_views", group: "content", what: "The stories you watched, and when.", owner: ["viewer_id"], key: "viewed_at", select: "story_id, viewed_at, completed", onDelete: "delete" },
  { table: "story_reactions", group: "content", what: "The stories you put a heart on.", owner: ["user_id"], key: "created_at", select: "story_id, created_at", onDelete: "delete" },
  { table: "story_answers", group: "content", what: "Your poll votes and answers on members' stories.", owner: ["user_id"], key: "created_at", select: "story_id, sticker_id, answer, created_at", onDelete: "delete" },
  { table: "story_settings", group: "profile", what: "The people you put in your inner circle for stories, and when you last changed it.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "live_usd_claims", group: "money", what: "USD gifts you said you sent on members' Lives: the wallet, the amount and whether the host confirmed it.", owner: ["viewer_id"], key: "created_at", select: "live_id, provider, amount_cents, status, created_at, decided_at", onDelete: "delete" },
  // SD 2026-12-24, migration 239: the member's own choices on collective insights, their Market searches, their referral code and
  // the referrals they are part of (never the other member's id). collective_insights is not member data. BEFORE: not listed
  { table: "collective_choices", group: "agents", what: "Your Apply to my council or Not for me on the insights from across BizForce, and the lesson an Apply made.", owner: ["user_id"], key: "insight_id", select: "insight_id, choice, lesson_id, created_at", onDelete: "delete" },
  { table: "market_searches", group: "profile", what: "What you searched the Market for, and when; never shown to anyone.", owner: ["user_id"], key: "created_at", select: "query, created_at", onDelete: "delete" },
  { table: "referral_codes", group: "money", what: "Your invite code and how many times your invite link reached sign-up (a number, never who).", owner: ["user_id"], key: "code", select: "code, visits, created_at", onDelete: "delete" },
  { table: "referrals", group: "money", what: "The referrals you are part of: whether each joined, paid, earned the 250 BizCash reward or was void, and when. The other member is never named.", owner: ["referrer_id", "invitee_id"], key: "created_at", select: "status, void_reason, reward_bizcash, rewarded_at, created_at", onDelete: "delete" },
  // FW 2026-12-23, migration 238: the first-visit flow. BEFORE: not listed
  { table: "first_win", group: "agents", what: "Your first visit to the Oracle: when you began and finished (or skipped), each council step's state, and what you were handed: the offer's id, the leads shown, the search phrase and the next move.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  // TM 2026-12-20, migration 229: the agents' reports to Termaximus and his web lookup counts. BEFORE: not listed
  { table: "termaximus_council", group: "agents", what: "Your agents' one-line reports to Termaximus, one per run.", owner: ["user_id"], onDelete: "delete" },
  { table: "termaximus_web_searches", group: "agents", what: "How many live web lookups Termaximus made for your questions.", owner: ["user_id"], onDelete: "delete" },
  // SA 2026-12-21, migration 234: ratings, MONEY NOW moves, lessons, scores and the analytics autonomy switch. BEFORE: not listed
  { table: "oracle_ratings", group: "agents", what: "Your ratings of Termaximus's answers: Helpful or Not quite, the reasons you chose and your note.", owner: ["user_id"], onDelete: "delete" },
  { table: "money_now_member", group: "agents", what: "Your weekly MONEY NOW moves from Termaximus, and your freedom gap when it could be worked out.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_lessons", group: "agents", what: "What your agents learned from your results: each lesson, the numbers behind it and whether it is applied.", owner: ["user_id"], onDelete: "delete" },
  { table: "agent_scores", group: "agents", what: "Each agent's weekly score from your results.", owner: ["user_id"], onDelete: "delete" },
  { table: "learning_settings", group: "agents", what: "Whether your agents may apply proven lessons on their own.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  // SB 2026-12-21, migration 235: freedom, goals, proposals, connection health, Activate, briefs and alerts. BEFORE: not listed
  { table: "member_freedom", group: "agents", what: "Your freedom number: what you need each month.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "member_goals", group: "agents", what: "Your goals: each title, target, deadline and the progress you entered.", owner: ["user_id"], onDelete: "delete" },
  { table: "termaximus_proposals", group: "agents", what: "The actions Termaximus proposed to you and what you decided: approved, changed with your note, or later.", owner: ["user_id"], onDelete: "delete" },
  { table: "connection_health", group: "agents", what: "The last health check of each of your connections: its state and the fix. Never a password or a token.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_activation", group: "agents", what: "Whether BizForce is active for you, your morning brief time, your time zone and your alert and phone notification switches.", owner: ["user_id"], key: "user_id", onDelete: "delete" },
  { table: "council_briefs", group: "agents", what: "Your morning briefs from Termaximus.", owner: ["user_id"], onDelete: "delete" },
  { table: "council_alerts", group: "agents", what: "The alerts Termaximus sent you and whether you saw them.", owner: ["user_id"], onDelete: "delete" },
  // CMD 2026-12-22, migration 236: Termaximus's weekly orders. BEFORE: not listed
  { table: "agent_orders", group: "agents", what: "Termaximus's weekly orders to your agents: each order, how it is measured, why, and whether you approved, edited or cancelled it.", owner: ["user_id"], onDelete: "delete" },
  { table: "chat_messages", group: "agents", what: "Your chat history.", owner: ["user_id"], onDelete: "delete" },
  { table: "usage_logs", group: "agents", what: "An old usage log of prompts and replies.", owner: ["user_id"], onDelete: "delete" },
  { table: "inner_iq_results", group: "agents", what: "Your assessment results.", owner: ["user_id"], onDelete: "delete" },
  { table: "birth_records", group: "agents", what: "Birth details you entered for readings.", owner: ["user_id"], onDelete: "delete" },
  { table: "user_certifications", group: "agents", what: "Certifications you took and earned.", owner: ["user_id"], onDelete: "delete" },

  // ── content ──
  { table: "content_library", group: "content", what: "Everything in your library, including published blog posts.", owner: ["user_id"], onDelete: "delete" },
  { table: "seo_refused_drafts", group: "content", what: "Articles the SEO checks refused.", owner: ["user_id"], onDelete: "delete" },
  { table: "member_email_replies", group: "content", what: "Your email replies: each reply you filed from Your Inbox, the address it goes to, its subject and text, whether it was sent, and when.",
    owner: ["user_id"], select: "id, status, to_address, subject, body, sent_at, created_at", onDelete: "delete" },
  { table: "bizbooks", group: "content", what: "Books you wrote.", owner: ["owner_id"], onDelete: "delete" },
  { table: "cover_wraps", group: "content", what: "Book covers you designed.", owner: ["owner_id"], onDelete: "delete" },
  { table: "bizdoc_signatures", group: "content", what: "Signatures you made, and signatures on your documents.", owner: ["signer_id"], via: { column: "document_id", parent: "bizdoc_documents" },
    members: ["signer_id"], othersPrivate: ["signer_name", "signer_email", "signature_data", "ip_address", "user_agent"],
    onDelete: "signatures", why: "a signature you made on another member's document is their signed record" },
  { table: "bizdoc_documents", group: "content", what: "Documents you wrote, with the parties you named.", owner: ["owner_id"], onDelete: "delete" },
  { table: "marketplace_listings", group: "content", what: "What you listed for sale.", owner: ["seller_id"],
    onDelete: "sold", why: "the member who bought it downloads their file through it" },
  { table: "crowdfunding_campaigns", group: "content", what: "Your crowdfunding campaigns.", owner: ["owner_id"], onDelete: "delete" },
  { table: "member_media", group: "content", what: "Your Media Library: each file's label, alt text, kind, type and size, when you added it, and its link. The files themselves are at those links; the download lists them but does not contain them.",
    owner: ["user_id"], select: "id, path, label, alt_text, kind, mime, bytes, created_at", publicUrlFrom: "path", onDelete: "delete" },
  // NAMED (Nov 20 2026, P2-3, migrations 193 and 194): posts, their photos, and the member's comments
  { table: "posts", group: "content", what: "Your posts: the kind, the text, who could see it, its status, your place if Local was on, the counts, and the dates; whether each one shares, offers or asks for help (a Need), its category, a Need's place (and that place's centre point, to about 1 km) and when and whether you marked it Found, and the listing an Offer links; a video post's clip (where it is stored, its preview picture, its size, length, width and height, and when its files were deleted) or its YouTube or TikTok link (the provider, the video id, and the title, channel and thumbnail the provider gave). Deleting them deletes the likes, saves, shares and comments on them, and a clip's files.",
    owner: ["author_id"], key: "created_at", select: "id, kind, body, audience, status, place_city, place_region, place_country, like_count, comment_count, save_count, share_count, created_at, published_at, removed_at" +
      ", intent, category, need_place, need_when, need_found_at, listing_id" + ", need_lat, need_lng" +
      ", video_path, video_poster_path, video_bytes, video_duration_s, video_width, video_height, video_files_deleted_at" +   // NAMED (Nov 30 2026, CB6): + a video post (214)
      ", video_provider, video_provider_id, video_title, video_channel, video_thumb_url", onDelete: "delete" },   // NAMED (Nov 25 2026, H1): + a Need's point (207b)   // NAMED (Nov 23 2026, P3-3): + the intent, category, a Need's parts (200, 202) and the Offer's listing
  { table: "post_media", group: "content", what: "Which Media Library photos each of your posts shows, in order, with their thumbnails.", via: { column: "post_id", parent: "posts" }, key: "post_id",
    unique: ["post_id", "idx"], select: "post_id, idx, media_id, thumb_media_id", onDelete: "delete" },
  { table: "post_sounds", group: "content", when: function () { return require("./sounds").enabled(process.env); }, what: "Which sound each of your video posts plays, where it starts and the two volumes.", via: { column: "post_id", parent: "posts" }, key: "post_id",   // MUSIC 2026-12-31: BEFORE: no such table
    unique: ["post_id"], select: "post_id, sound_id, start_ms, clip_volume, music_volume, created_at", onDelete: "delete" },
  { table: "post_comments", group: "content", what: "Your comments on posts: the text, the post, the comment you replied to, its status and when.", owner: ["author_id"], key: "created_at",
    select: "id, post_id, parent_id, body, status, created_at, media_kind, media_url, media_w, media_h, gif_id", onDelete: "comment", why: "the replies other members wrote under it stay in place" },

  // ── money ──
  { table: "user_wallets", group: "money", what: "Your BizCash balance.", owner: ["user_id"],
    onDelete: "forfeit", why: "BizCash has no cash value; the balance is forfeited in a final ledger row, so the balance still equals the sum of its ledger" },
  { table: "wallet_transactions", group: "money", what: "Every BizCash movement in and out of your wallet. The download also holds your trade ledger: every BizCash trade with another member, and the BizCash issued to you by BizForce, listed apart; the same records as Trades on your wallet page.", owner: ["user_id"], onDelete: "keep", why: KEEP_LEDGER },
  // NAMED (Nov 28 2026, CB2, migration 211c): BEFORE "What you bought and sold on the marketplace." AFTER the ship-to copy is named
  // NAMED (Nov 29 2026, CB3, migration 212a): BEFORE "...the address it ships to." AFTER + the shipping, tracking, delivery and refund
  { table: "marketplace_orders", group: "money", what: "What you bought and sold on the marketplace, with the order number and, for an item that ships, the address it ships to, the carrier and tracking number, when it shipped and arrived, and any refund and its reason.", owner: ["buyer_id", "seller_id"], members: ["buyer_id", "seller_id"],
    onDelete: "keep", why: "the other member's purchase or sale is the same order" },
  /* NAMED (Dec 13 2026, RV, migration 222): reviews. The buyer's reviews are deleted with the account; on reviews of what the
     member sold, the review stays (the buyer's own words) and the member's reply is removed. BEFORE none */
  { table: "listing_reviews", group: "money", what: "The reviews you wrote of what you bought: the stars, the words, the photos' addresses and when; and the reviews of what you sold, with your replies.", owner: ["buyer_id", "seller_id"], members: ["buyer_id", "seller_id"],
    key: "created_at", select: "id, order_id, listing_id, buyer_id, seller_id, stars, body, photos, seller_reply, seller_reply_at, status, created_at, updated_at",
    onDelete: "review", deleteText: "Your reviews are deleted. Reviews of what you sold stay, as the buyer's own words, and your replies to them are removed.", why: "a review of what you sold is the buyer's own words about their purchase" },
  // NAMED (Nov 29 2026, CB3, migration 212b and 212c): disputes on your orders, and refunds a seller still owes
  { table: "marketplace_disputes", group: "money", what: "Disputes on orders you bought or sold: what happened, the details and replies from both sides, the photos' storage names, and BizForce's decision.", owner: ["buyer_id", "seller_id"], members: ["buyer_id", "seller_id"],
    onDelete: "keep", why: "the other member's dispute is the same record" },
  { table: "marketplace_refund_debts", group: "money", what: "The part of a refund a seller still owes the buyer after BizForce decided a dispute, and how much is left.", owner: ["seller_id", "buyer_id"], members: ["seller_id", "buyer_id"],
    onDelete: "keep", why: "the other member's refund is the same record" },
  // NAMED (Nov 28 2026, CB2, migration 211d): the saved address for checkout
  { table: "marketplace_buyer_addresses", group: "money", what: "The ship-to address you saved at checkout for next time.", owner: ["user_id"],
    key: "updated_at", unique: ["user_id"], onDelete: "delete" },
  { table: "campaign_donations", group: "money", what: "Donations you made, and donations to your campaigns.", owner: ["donor_id", "owner_id"], members: ["donor_id", "owner_id"],
    onDelete: "keep", why: "the other member's donation record is the same row" },
  { table: "bfc_transfers", group: "money", what: "BizCash you sent to other members and received from them, as a transfer or as support: who, how much, when, and any support note.", owner: ["sender_id", "recipient_id"], members: ["sender_id", "recipient_id"],
    onDelete: "keep", why: "the other member's transfer is the same record" },
  // NAMED (Dec 3 2026, CF1, migration 215a): Tip BizCash on a post
  { table: "post_tips", group: "money", what: "Tips in BizCash you sent on members' posts and received on yours: the post, who, how much and when.", owner: ["sender_id", "receiver_id"], members: ["sender_id", "receiver_id"],
    onDelete: "keep", why: "the other member's tip is the same record" },
  { table: "live_tips", group: "money", what: "Tips in BizCash you sent on members' Lives and received on yours: the Live, who, how much and when.", owner: ["sender_id", "receiver_id"], members: ["sender_id", "receiver_id"],
    onDelete: "keep", why: "the other member's tip is the same record" },   // NAMED (Dec 6 2026, MG-A, migration 217c)
  // PIFX 2026-12-21, migration 232: "Did you send it?" for a gift in money (no money moves through BizForce; nothing is confirmed). BEFORE: none
  { table: "gift_reports", group: "money", what: "Gifts in money you said you sent to members, and that members said they sent you: who, by which service, how much, where and when (BizForce never sees or confirms the payment).",
    owner: ["sender_id", "recipient_id"], members: ["sender_id", "recipient_id"], onDelete: "keep", why: "the other member's gift report is the same record" },
  // GIFT 2026-12-28: migration 244: named and read only while ENABLE_LIVE_GIFTS is on. BEFORE: no such table
  { table: "live_gift_claims", group: "money", when: function () { return require("./liveGiftClaims").enabled(); }, what: "Animated gifts in USD you said you sent on members' Lives, and that members said they sent you: which gift, how many, how much, by which wallet, and whether the host confirmed it (BizForce never holds the payment).",
    owner: ["sender_id", "host_id"], members: ["sender_id", "host_id"], onDelete: "keep", why: "the other member's gift is the same record" },
  { table: "subscriptions", group: "money", what: "Your subscription: plan, status, dates and payment-provider ids.", owner: ["user_id"],
    onDelete: "keep", why: "it is the billing record that matches the payment provider's, kept for accounts and for answering a refund or dispute" },
  { table: "revenue_events", group: "money", what: "Payments recorded from your subscription.", owner: ["user_id"], onDelete: "keep", why: "it is the money ledger kept for the accounts" },
  { table: "model_calls", group: "money", what: "What each AI model call cost: model, tokens and route. No prompt or reply is in it.", owner: ["user_id"],
    onDelete: "keep", why: "it is BizForce's record of what it paid for" },
  { table: "youtube_api_calls", group: "money", what: "YouTube API quota recorded against your account, if any.", owner: ["user_id"], onDelete: "keep", why: "it is the daily quota ledger" },

  // ── messages ──
  { table: "messages", group: "messages", what: "Messages you sent to and received from other members.", owner: ["sender_id", "receiver_id"], members: ["sender_id", "receiver_id"],
    onDelete: "keep", why: "the other member's conversation is the same messages" },
  { table: "notifications", group: "messages", what: "What BizForce told you.", owner: ["user_id"], onDelete: "delete" },
  // NAMED (Nov 28 2026, CB1B, migration 210): which listing a conversation with a seller is about
  { table: "listing_conversations", group: "messages", what: "Which listing a conversation with a seller is about, and when it began.", owner: ["buyer_id", "seller_id"], members: ["buyer_id", "seller_id"],
    key: "created_at", unique: ["buyer_id", "seller_id"], select: "buyer_id, seller_id, listing_id, created_at, updated_at", onDelete: "delete" },

  // ── moderation ──
  { table: "moderation_logs", group: "moderation", what: "Moderation actions about your account, or taken by you as an admin.", owner: ["target_user_id", "admin_id"], members: ["target_user_id", "admin_id"],
    onDelete: "keep", why: "it is the only record of who was banned and why" },
  { table: "admin_flags", group: "moderation", what: "Flags an admin put on your account.", owner: ["user_id"], members: ["flagged_by"],
    onDelete: "keep", why: "it is the only record of an admin's flag" }
];
/* LANG 2026-12-26: the app's language (migration 243) joins the member's settings row while ENABLE_APP_LANGUAGES is on, read with
   the columns it had before when 243 has not run. BEFORE: not listed, and it still is not named or read while the switch is off. */
if (require("./appLanguages").enabled(process.env)) DATA.filter(function (e) { return e.table === "user_preferences"; }).forEach(function (e) {
  e.selectBefore = e.select; e.select += ", app_language"; e.what += " The language you use the app in.";
});

/* Tables that hold no member's data, or none that can be tied to a member. */
const NOT_MEMBER_DATA = {
  // SNH 2026-12-25: migration 233, the owner's safety records, as moderation_queue is. BEFORE: not listed
  safety_events: "the owner's safety log: a request to harm someone, or an answer that was held back, with a short excerpt, and what the owner decided",
  safety_pauses: "which accounts have Termaximus paused after a request to harm someone, until the owner decides; the owner's safety record",
  bsky_leads:     "public Bluesky posts the radars found; not tied to any member",
  money_now_briefs: "the weekly MONEY NOW brief, one for the whole platform; no member id, so not tied to any member",   // SA 2026-12-21, migration 234b. BEFORE: not listed
  lead_search_cache: "which Lead Radar words were searched on Bluesky and when, shared by every member who uses them; not tied to any member",   // NAMED (Nov 23 2026, LR-2, migration 204d)
  indexnow_sent: "the public page addresses sent to IndexNow and the day each was sent; no member id, so not tied to any member's row",   // NAMED (Nov 25 2026, LR-4, migration 206b)
  geo_cache: "the centre points of places members typed, looked up once from OpenStreetMap and kept by the place's text (for example \"san diego, ca, us\"); no member id, so not tied to any member",   // NAMED (Nov 25 2026, H1, migration 207a)
  reserved_handles: "the handles no member may take (admin, support, ...); BizForce's list, not tied to any member",   // NAMED (Nov 19 2026, P2-1, migration 189)
  live_usage:     "how many uploads and views of Live pieces BizForce counted each month, to keep Live free; no member id, so not tied to any member",   // NAMED (Dec 4 2026, FL1, migration 216c)
  live_guest_failures: "one row per guest who could not connect to a Live, the stream and the time only; no member id, so not tied to any member",   // NAMED (Dec 14 2026, MGC, migration 224a). BEFORE none
  categories:     "the shared list of categories posts and listings are filed under; BizForce's list, not tied to any member",   // NAMED (Nov 21 2026, FX2, migration 200)
  // NAMED (Nov 20 2026, P2-2, migration 191): the owner's moderation records, as moderation_logs is
  moderation_queue: "the owner's moderation records: each reported or screened item and what was decided; deleted a year after the decision",
  // TF 2026-12-20, migration 228: the owner's security records, as moderation_queue is. BEFORE: not listed
  // PIDB 2026-12-20, migration 231: the owner's record of handwritten signature saves and refused duplicates, as termaximus_guard_log is. BEFORE: not listed
  signature_events: "the owner's security log of handwritten signatures on BizForce IDs: who saved, changed or removed one and when, and which saves were refused as another account's signature (no pictures)",
  termaximus_guard_log: "the owner's security log: attempts to pull out Termaximus's instructions (the member id and the first 400 characters of the message) and model fallbacks (the error class only)",
  copyright_notices: "notices from rights holders about material on BizForce, and counter-notices; the owner's legal records, deleted after three years",
  reddit_leads:   "public Reddit posts the radars found; not tied to any member",
  engine_visits:  "a count of arrivals from links; no member and no visitor is named",
  job_runs:       "when each scheduled job last ran",
  collective_insights: "this week's anonymous totals across members, 10 or more in each; no member id or name (each member's own choice is in collective_choices)",   // SD 2026-12-24, migration 239a. BEFORE: not listed
  batch_jobs:     "each half-price message batch the weekly jobs sent, its state and its counts; no member id (each member's part is in batch_items)",   // SC 2026-12-23, migration 237b. BEFORE: not listed
  ops_alerts:     "open alerts for the owner",
  radar_status:   "each radar's latest run",
  backup_runs:    "the history of the nightly backups",
  businesses:     "an old table with no owner column; nothing in the code writes it",
  tasks:          "an old table keyed to businesses, not to members; nothing in the code writes it",
  pending_storage_deletions: "files of accounts already deleted that Storage has not yet removed; no member id is stored",
  // NAMED (Nov 15 2026, W3): BEFORE "..., kept 30 days". AFTER the real rule (lib/shopifyAuth.js webhookEventsPurgeTick, W2) and what a request holds.
  shopify_webhook_events: "Shopify's notifications about app installs and privacy requests. Each is kept 30 days; a customer data request is kept until 30 days " +
    "after it is answered, and a notification not yet processed is kept until it is processed. A data request record holds only the Shopify customer id, " +
    "the order ids it names and the request id, never a name, email or phone number"
};

/* What the export leaves out, and why. Shown on the page and put in the manifest. */
const NEVER_EXPORTED = [
  "Your password: BizForce stores only a bcrypt hash of it, and the hash is not exported.",
  "Sign-in secrets: session tokens, email-confirmation and password-reset tokens, and passkey challenges.",
  "Key material: your passkeys' keys and your browsers' push credentials.",
  "Your AI provider API keys: listed by provider and date only.",
  "Your Bluesky app password: stored encrypted; the export shows only the handle and the date you connected.",
  "Your Mastodon access token: stored encrypted; the export shows only the account, the server and the date you connected.",
  "Your mailbox app password or Microsoft access: stored encrypted; the export shows only the provider, the address and the date you connected.",
  "Your YouTube access: stored encrypted; the export shows only your channel's name and the date you connected.",
  "Your TikTok access: stored encrypted; the export shows only your TikTok name and the date you connected.",
  "Your Threads access: stored encrypted; the export shows only your Threads username, its keyword search state and the date you connected.",
  "Your Instagram access: stored encrypted; the export shows only your Instagram username and the date you connected.",
  "Your Instagram posts' container and media ids: the export lists each post's kind, status, Instagram address and dates.",
  "Your Facebook Page access and the Page's id: stored encrypted; the export shows only the Page's name and the date you connected.",
  "Your Facebook posts' ids at Facebook: the export lists each post's kind, status, Facebook address and dates.",
  "Your videos' storage paths, fingerprints and upload sessions, and TikTok's upload addresses: the export lists each video's label, size, status, YouTube id and TikTok status.",
  "Other members' private details: another member appears by username only, or as \"a deleted member\"."
];

const DELETE_NOTES = [
  "Deleting needs your username, typed exactly, and your password. Every account has a password; if you have forgotten it, reset it from the sign-in page first.",
  "It is refused while a paid subscription is active, in a trial or past due. Cancel it first on Billing; then delete.",
  "It cannot be undone. Download your data first if you want a copy.",
  "Every sign-in is ended and the account can never sign in again.",
  "Your email address can be used to open a new account afterwards. The new account starts empty: nothing from this one carries over.",
  "Your username is released, and another member may take it.",
  "Your files are deleted (pictures, audio, video, book and document files you uploaded), except files you sold, which stay available to the members who bought them. If any could not be removed right away, they are removed automatically within a few days."
];

/* Where data goes. THIRD_PARTIES are the services BizForce itself sends a
   member's data to; PAGE_SERVICES are the services a page has the visitor's
   browser fetch files from. The no_sale protection below is written from both,
   and the Privacy Policy (lib/legalPages.js) lists the same two arrays, so the
   two can never name different services. scripts/checkYourData.js holds
   THIRD_PARTIES to package.json; scripts/checkLegalPages.js holds
   PAGE_SERVICES' hosts to every host a frontend page loads from. */
const THIRD_PARTIES = [
  { name: "Supabase", for: "the database" },
  { name: "Railway", for: "the server" },
  { name: "Netlify", for: "the pages" },
  { name: "Anthropic", for: "the AI agents" },
  { name: "Stripe", for: "payments" },
  { name: "Resend", for: "email" },
  { name: "Twilio", for: "text messages" },
  // NAMED (Nov 25 2026, H1): no package; lib/geo.js asks Nominatim through lib/guardedFetch.js, once per place, at most once a second.
  { name: "OpenStreetMap (Nominatim)", for: "finding the centre point of the city you type for Local, sent only the place's text" },
  // NAMED (Nov 23 2026, LR-1): BEFORE { "Bluesky and Mastodon", "replies sent through outreach" }; Mastodon outreach is removed
  // NAMED (Nov 23 2026, LR-2): BEFORE "replies sent through outreach, each one approved by a person before it posts"
  { name: "Bluesky", for: "searching public posts for the words in your Lead Radar Fingerprint, and posting the replies you approve from your own connected Bluesky account" },
  // Threads (Nov 23 2026, LR-2, migration 204e): no package; the sign-in, the searches and the approved replies go through lib/threadsApi.js.
  { name: "Threads (Meta)", for: "searching public posts for your Lead Radar words with your own Threads account, and posting the replies you approve from it, when you connect it" },
  { name: "Mastodon", for: "your own posts, when you connect your Mastodon account" },
  { name: "your own email provider", for: "reading your inbox and sending the replies you approve, when you connect your mailbox" },
  { name: "Microsoft", for: "signing in to your Outlook or Microsoft 365 mailbox, when you choose Sign in with Microsoft" },
  // Google Wallet (Nov 6 2026): no package; the pass is a JWT signed here (jsonwebtoken) that the visitor's browser takes to Google.
  { name: "Google Wallet", for: "making a pass of a digital card, when a visitor chooses Add to Google Wallet" },
  // Shopify (Nov 7 2026, migration 176): no package; the connection, the reads and the approved changes go through lib/guardedFetch.js.
  { name: "Shopify", for: "connecting your Shopify store, reading it and making the changes you approve, when you connect one" },
  // YouTube (Nov 7 2026, migration 177): no package; the sign-in, the uploads and the removals go through lib/guardedFetch.js.
  { name: "YouTube (Google)", for: "uploading the videos you approve to your own channel, when you connect it" },
  // TikTok (Nov 7 2026, migration 178): no package; the sign-in and the approved posts go through lib/guardedFetch.js.
  { name: "TikTok", for: "posting the videos you approve to your own TikTok account, when you connect it" },
  // Instagram (Nov 7 2026, migration 179): no package; the sign-in and the approved posts go through lib/guardedFetch.js.
  { name: "Instagram (Meta)", for: "publishing the posts you approve to your own Instagram account, when you connect it" },
  // Facebook (Nov 7 2026, migration 180): no package; the sign-in, the approved posts and removals go through lib/guardedFetch.js.
  { name: "Facebook (Meta)", for: "publishing the posts you approve to the Facebook Page you connect" },
  // Etsy (Nov 8 2026, migration 181): no package; the sign-in, the reads and the approved changes go through lib/guardedFetch.js.
  { name: "Etsy", for: "connecting your Etsy shop, reading it and making the changes you approve, when you connect one" },
  // Amazon (Nov 8 2026, migration 182): no package and no AWS SDK; the sign-in, the reads and the approved changes go through lib/guardedFetch.js.
  { name: "Amazon", for: "connecting your Amazon seller account, reading it and making the changes you approve, when you connect one" },
  { name: "your browser's push service", for: "notifications you turned on" }
];
const PAGE_SERVICES = [
  { name: "Google Fonts", for: "typefaces", hosts: ["fonts.googleapis.com", "fonts.gstatic.com"] },
  { name: "jsDelivr", for: "chart, QR-code and image libraries", hosts: ["cdn.jsdelivr.net"] },
  { name: "Cloudflare's cdnjs", for: "the PDF library on the digital cards page", hosts: ["cdnjs.cloudflare.com"] },
  // NAMED (Nov 14 2026, L1): BEFORE hosts www.youtube.com and player.vimeo.com. AFTER YouTube's no-cookie player host
  // (profile.html and seller.html), and Vimeo's player, now asked not to track (dnt=1).
  { name: "YouTube and Vimeo", for: "a video a member adds to their storefront", hosts: ["www.youtube-nocookie.com", "player.vimeo.com"] }
];
function listOf(services) {
  const parts = services.map(function (s) { return s.name + " (" + s.for + ")"; });
  return parts.length < 2 ? parts.join("") : parts.slice(0, -1).join(", ") + ", and " + parts[parts.length - 1];
}

/* Each claim, and the fact checkYourData asserts for it. */
const PROTECTIONS = [
  { key: "transit", text: "Encrypted in transit (HTTPS)." },
  { key: "at_rest", text: "Stored with our database host, Supabase. How the stored database is encrypted on disk is the host's setting, not something BizForce's code does or can show, so this page claims nothing about it." },
  { key: "passwords", text: "Your password is stored only as a bcrypt hash, never as the password itself." },
  { key: "api_keys", text: "AI provider API keys you add are encrypted (AES-256-GCM) before they are stored." },
  { key: "backups", text: "Backups are encrypted (AES-256-GCM) with a key held by the owner, and without that key no backup is made. Sessions, passkey challenges, API keys and push credentials are never put in a backup." },
  { key: "not_e2e", text: "Not end-to-end encrypted: BizForce's servers can read your data so the agents can work with it." },
  { key: "no_sale", text: "We do not sell your data. BizForce's server contains no advertising or third-party analytics code, and no page loads a tracker. " +
    "Your data is sent only where a feature you use needs it: " + listOf(THIRD_PARTIES) + ". " +
    "A web page an agent is asked to read receives only the request for that page. " +
    "Some pages also have your browser fetch files from " + listOf(PAGE_SERVICES) + "; " +
    "your browser contacts these directly, so they see your IP address, your browser and the page's address, but none of your account data. " +
    "A picture, recording or video another member links on their storefront or listing loads from wherever that member put it." }
];

/* The opt-in offline copy: what it keeps on the member's own device. BizForce's
   servers never hold it; it is in the member's browser (IndexedDB), written by
   the frontend's scripts/bf-offline.js, whose SETTING_LABEL, SAVED_READS and
   NEVER_STORED carry these same words. scripts/checkOfflineMode.js holds the
   two equal and asserts each line against what that file does. */
const DEVICE_COPY_SETTING = "Keep a copy on this device for offline use";
const DEVICE_COPY_SAVED = [
  "your recent tasks and their results",
  "your business profile",
  "your agents and their last runs",
  "your wallet balance and history",
  "your account details (email address, profile, and whether your plan is active)",
  "the description on the Your data page"
];
const DEVICE_COPY_NEVER = [
  "your sign-in tokens",
  "payment details",
  "the download of your data",
  "other members' private data"
];
const DEVICE_COPY = {
  setting: DEVICE_COPY_SETTING,
  saved: DEVICE_COPY_SAVED,
  never: DEVICE_COPY_NEVER,
  lines: [
    "\"" + DEVICE_COPY_SETTING + "\" is off unless you turn it on: on this page when you are signed in, or in Settings, under Account.",
    "When it is on, this browser keeps a copy of what you last loaded of " + DEVICE_COPY_SAVED.join("; ") + ", each with the time it was saved.",
    "The copy is kept in this browser's own storage (IndexedDB) on this device, up to about 5 MB, and is not sent anywhere. BizForce's servers do not hold it.",
    "It never holds " + DEVICE_COPY_NEVER.slice(0, -1).join(", ") + ", or " + DEVICE_COPY_NEVER[DEVICE_COPY_NEVER.length - 1] + ".",
    "Turning the setting off deletes the copy at once. Signing out deletes it and turns the setting off.",
    "Offline, a page with a saved copy shows it with the time it was saved, and a page without one says it needs a connection. Nothing can be sent or changed until you're back online, and nothing is kept to send later."
  ]
};

const ACTION_TEXT = {
  delete: "Deleted.",
  keep: "Kept, because {why}. You are shown as a deleted member.",
  evidence: "Kept as consent evidence, with email addresses and phone numbers replaced by a one-way hash and names removed: {why}.",
  forfeit: "Your balance is forfeited: {why}.",
  tombstone: "Emptied: your email, password, business name, industry, bio, picture, and sign-in tokens and addresses are removed. A record with only its id, dates, role and billing status stays, because {why}.",
  signatures: "Deleted on your own documents. Kept on other members' documents, because {why}.",
  detach: "Kept without your name: {why}.",
  retire: "Emptied: your card's details, signature and photo are removed. The number is kept, because {why}.",   // PID 2026-12-20. BEFORE: no such kind
  comment: "Replaced by \"[deleted]\" and taken off your name, because {why}.",
  sold: "Deleted, with their files, except a listing another member bought: it is taken off sale and kept, with its file and pictures, because {why}. You are shown as a deleted member."
};

function onDeleteText(entry) {
  if (entry.deleteText) return entry.deleteText;
  return ACTION_TEXT[entry.onDelete].replace("{why}", entry.why || "");
}

/* What GET /api/your-data serves, and everything the page shows. */
function describe() {
  return {
    groups: GROUPS.map(function (g) {
      return {
        key: g.key, title: g.title,
        items: DATA.filter(function (d) { return d.group === g.key && (!d.when || d.when()); }).map(function (d) {
          return { table: d.table, what: d.what, exported: d.export !== false, onDelete: d.onDelete, onDeleteText: onDeleteText(d) };
        })
      };
    }),
    protections: PROTECTIONS.map(function (p) { return { key: p.key, text: p.text }; }),
    neverExported: NEVER_EXPORTED.slice(),
    deleteNotes: DELETE_NOTES.slice(),
    deviceCopy: { setting: DEVICE_COPY.setting, saved: DEVICE_COPY.saved.slice(), never: DEVICE_COPY.never.slice(), lines: DEVICE_COPY.lines.slice() }
  };
}

// ── helpers ──────────────────────────────────────────────────────────────────
const PAGE_SIZE = 1000;
const MAX_PAGES = 500;
const IN_CHUNK = 100;
const HASH_PREFIX = "sha256:";
const DELETED_EMAIL_DOMAIN = "@deleted.invalid";
// Not 60 characters, so bcrypt's compare refuses it before looking at any password.
const DELETED_PASSWORD = "!deleted: this account was deleted; no password matches";
const FORFEIT_DESCRIPTION = "Forfeited on account deletion";

function entryOf(table) {
  for (var i = 0; i < DATA.length; i++) if (DATA[i].table === table) return DATA[i];
  return null;
}
function oneWay(value) {
  if (value === null || value === undefined || value === "") return value;
  var text = String(value);
  if (text.indexOf(HASH_PREFIX) === 0) return text;
  return HASH_PREFIX + crypto.createHash("sha256").update(text.trim().toLowerCase(), "utf8").digest("hex");
}
function chunks(list, size) {
  var out = [];
  for (var i = 0; i < list.length; i += size) out.push(list.slice(i, i + size));
  return out;
}
function fail(what, error) {
  var e = new Error(what + ": " + ((error && error.message) || error));
  e.step = what;
  return e;
}

/* Every row of `table` matching `filter`, a page at a time, handed to onPage. */
async function readPaged(supabase, table, cols, key, filter, onPage) {
  for (var page = 0; page < MAX_PAGES; page++) {
    var from = page * PAGE_SIZE;
    var r = await filter(supabase.from(table).select(cols)).order(key, { ascending: true }).range(from, from + PAGE_SIZE - 1);
    if (r.error) throw fail(table + " could not be read", r.error);
    var rows = r.data || [];
    await onPage(rows);
    if (rows.length < PAGE_SIZE) return;
  }
  throw fail(table + " could not be read", "more than " + (MAX_PAGES * PAGE_SIZE) + " rows");
}

/* The ids of the member's rows in `parent`, by its owner column(s). */
async function ownedIds(supabase, userId, parent, cache) {
  if (cache[parent]) return cache[parent];
  var e = entryOf(parent);
  var ids = [];
  for (var i = 0; i < e.owner.length; i++) {
    await readPaged(supabase, parent, e.key || "id", e.key || "id",
      function (q) { return q.eq(e.owner[i], userId); },
      function (rows) { rows.forEach(function (r) { if (ids.indexOf(r[e.key || "id"]) === -1) ids.push(r[e.key || "id"]); }); });
  }
  cache[parent] = ids;
  return ids;
}

/* "@name", "a deleted member", or "a member with no username" for each id. */
async function memberNames(supabase, ids) {
  var names = {};
  var todo = ids.filter(function (id) { return id; });
  for (var c of chunks(todo, IN_CHUNK)) {
    var users = await supabase.from("users").select("id, role").in("id", c);
    if (users.error) throw fail("members could not be named", users.error);
    var profiles = await supabase.from("bf_profiles").select("user_id, username").in("user_id", c);
    if (profiles.error) throw fail("members could not be named", profiles.error);
    var deleted = {};
    (users.data || []).forEach(function (u) { if (u.role === "deleted") deleted[u.id] = true; });
    c.forEach(function (id) { names[id] = deleted[id] ? "a deleted member" : "a member with no username"; });
    (profiles.data || []).forEach(function (p) { if (!deleted[p.user_id] && p.username) names[p.user_id] = "@" + p.username; });
  }
  return names;
}

// ── the export ───────────────────────────────────────────────────────────────
/* Writes one JSON document through write(text), a page at a time, and returns
   its manifest. A table that cannot be read is named in the manifest as
   unreadable; the download says it is incomplete rather than pretending. */
async function exportAccountData(opts) {
  var supabase = opts.supabase, userId = opts.userId, write = opts.write;
  var now = opts.now || new Date();
  var manifest = { format: "bizforce-your-data", version: 1, generated_at: now.toISOString(), tables: [], complete: true,
    not_exported: NEVER_EXPORTED.slice(), not_member_data: Object.keys(NOT_MEMBER_DATA) };
  var cache = {};
  write("{\"format\":\"bizforce-your-data\",\"version\":1,\"generated_at\":" + JSON.stringify(manifest.generated_at) + ",\"tables\":{");
  var firstTable = true;
  for (var i = 0; i < DATA.length; i++) {
    var e = DATA[i];
    if (e.when && !e.when()) continue;   // GIFT 2026-12-28: a table that belongs to a switch that is off. BEFORE: no such line
    if (e.export === false) { manifest.tables.push({ table: e.table, rows: 0, status: "not exported", why: e.exportWhy }); continue; }
    var count = 0, seen = {}, key = e.key || "id";
    write((firstTable ? "" : ",") + JSON.stringify(e.table) + ":[");
    firstTable = false;
    var firstRow = true;
    try {
      var filters = (e.owner || []).map(function (col) { return function (q) { return q.eq(col, userId); }; });
      if (e.via) {
        var parentIds = await ownedIds(supabase, userId, e.via.parent, cache);
        chunks(parentIds, IN_CHUNK).forEach(function (c) { filters.push(function (q) { return q.in(e.via.column, c); }); });
      }
      for (var f = 0; f < filters.length; f++) {
        // PIDB 2026-12-20: a table whose newer columns are not there yet is read with the columns it had before (e.selectBefore). BEFORE: e.select only
        var cols = e.select || "*";
        if (e.selectBefore) {
          var probe = await supabase.from(e.table).select(cols).limit(1);
          if (probe.error && MISSING_COLUMN.test(String((probe.error.code || "") + " " + (probe.error.message || "")))) cols = e.selectBefore;
        }
        await readPaged(supabase, e.table, cols, key, filters[f], async function (rows) {
          rows = rows.filter(function (r) {
            var rowKey = e.unique ? e.unique.map(function (c) { return String(r[c]); }).join("|") : r[key];
            if (seen[rowKey]) return false; seen[rowKey] = true; return true;
          });
          var others = [];
          (e.members || []).forEach(function (col) { rows.forEach(function (r) { if (r[col] && r[col] !== userId && others.indexOf(r[col]) === -1) others.push(r[col]); }); });
          var names = others.length ? await memberNames(supabase, others) : {};
          rows.forEach(function (r) {
            var row = Object.assign({}, r);
            // A Media Library row: its public link in place of the bare storage path.
            if (e.publicUrlFrom) { row.url = require("./memberMedia").publicUrlFor(row[e.publicUrlFrom]); delete row[e.publicUrlFrom]; }
            (e.members || []).forEach(function (col) {
              if (row[col] === null || row[col] === undefined) return;
              var mine = row[col] === userId;
              if (!mine && e.othersPrivate) e.othersPrivate.forEach(function (p) { delete row[p]; });
              row[col] = mine ? "you" : names[row[col]];
            });
            write((firstRow ? "" : ",") + JSON.stringify(row));
            firstRow = false;
            count++;
          });
        });
      }
      manifest.tables.push({ table: e.table, rows: count, status: "complete" });
    } catch (err) {
      manifest.complete = false;
      manifest.tables.push({ table: e.table, rows: count, status: "unreadable", error: String(err.message || err) });
    }
    write("]");
  }
  /* The trade ledger (lib/trades.js), all time: the same records as Trades on
     the wallet page. Required here, not at the top: lib/trades.js requires this file. */
  write("},\"trade_ledger\":");
  try {
    var ledger = await require("./trades").listTrades(supabase, userId);
    write(JSON.stringify(ledger));
    manifest.trade_ledger = { status: "complete", trades: ledger.trades.length, issued: ledger.issued.length, reconciled: ledger.reconciliation.holds };
  } catch (err) {
    write("null");
    manifest.complete = false;
    manifest.trade_ledger = { status: "unreadable", error: String(err.message || err) };
  }
  write(",\"manifest\":" + JSON.stringify(manifest) + "}");
  return manifest;
}

// ── the delete ───────────────────────────────────────────────────────────────
/* Order matters only where a foreign key would refuse or cascade: children
   before parents. Every "delete" entry in DATA is here exactly once (checked). */
const DELETE_ORDER = [
  "story_views", "story_reactions", "story_answers", "stories", "story_settings", "live_usd_claims",   // SNH 2026-12-25: migration 233. BEFORE: collective_choices came first
  "collective_choices", "market_searches", "referral_codes", "referrals",   // SD 2026-12-24: migration 239. BEFORE: first_win came first
  "first_win",   // FW 2026-12-23: migration 238. BEFORE: oracle_summaries came first
  "oracle_summaries", "batch_items",   // SC 2026-12-23: migration 237. BEFORE: agent_orders came first
  "agent_orders",   // CMD 2026-12-22: migration 236. BEFORE: contact_swaps came first
  "contact_swaps",   // PIFX 2026-12-21: migration 232. BEFORE: compat_readings came first
  "compat_readings", "member_ids",   // PID 2026-12-20: migration 230 (member_ids is retired, not deleted). BEFORE: notifications came first
  "notifications", "chat_messages", "usage_logs", "oracle_messages", "termaximus_council", "termaximus_web_searches", "oracle_ratings", "money_now_member", "agent_lessons", "agent_scores", "learning_settings", "member_freedom", "member_goals", "termaximus_proposals", "connection_health", "member_activation", "council_briefs", "council_alerts", "oracle_sync",   // TM 2026-12-20: the two 229 tables. BEFORE: oracle_sync followed oracle_messages | SB 2026-12-21: the seven 235 tables. BEFORE: oracle_sync followed learning_settings
  "inner_iq_results", "birth_records", "user_certifications",
  "listing_conversations",   // NAMED (Nov 28 2026, CB1B, migration 210): either account's side of it
  "marketplace_buyer_addresses",   // NAMED (Nov 28 2026, CB2, migration 211d): the account's saved ship-to address
  "executive_dispatches", "plan_cycles", "testimonial_screen_removals", "social_post_drafts", "email_sequence_enrollments", "email_sequences",
  "agent_feedback", "agent_preferences", "agent_proposals", "ai_tasks", "ai_reports", "self_reviews", "saved_prompts", "routines", "automation_queue",
  "ai_agents", "agent_assignments", "agent_autonomy", "agent_schedules", "agent_memory", "agent_collaborations", "member_social_setting_changes",
  "sms_campaign_enrollments", "sms_campaign_messages", "sms_campaigns",
  "prospects", "inbound_items", "crm_activities", "crm_customers", "icp_profiles", "inventory_movements", "inventory_items", "store_order_summaries", "store_change_log", "calendar_events",
  "audience_drafts",   // NAMED (Dec 11 2026, AU, migration 219b): the reach-out drafts. BEFORE none
  "outreach_sends", "sales_lead_pipeline", "member_lead_replies", "member_leads", "lead_fingerprints", "business_profiles",   // NAMED (Nov 23 2026, LR-2): the replies before the leads they name
  "live_gift_sends",   // NAMED (Dec 12 2026, LG, migration 220): the gifts, before the streams they name. BEFORE none
  "live_guests",   // NAMED (Dec 14 2026, MGC, migration 223a): the member's guest rows, before the streams they name. BEFORE none
  "live_comments", "live_comment_mutes",   // NAMED (Dec 6 2026, MG-A, migration 217): before the streams they name
  "live_watch", "live_streams",   // NAMED (Dec 5 2026, FL1, migration 216): the watched rows before the streams they name
  "listing_reviews",   // NAMED (Dec 13 2026, RV, migration 222): the member's reviews deleted, their replies removed. BEFORE none
  "post_comment_likes",   // NAMED (Dec 12 2026, MS, migration 221e): the member's likes on comments, before post_comments. BEFORE none
  "post_lifts", "signal_lift_settings",   // SL 2026-12-26: migration 242, before the posts. BEFORE: not listed
  "post_comments", "post_likes", "post_saves", "post_share_days", "follows", "post_media", "post_sounds", "sounds", /* MUSIC 2026-12-31: before the posts and the tracks they name. BEFORE: neither */ "posts",   // NAMED (Nov 20 2026, P2-3): before member_media (post_media RESTRICT)
  "listing_likes", "listing_saves", "home_prefs",   // NAMED (Nov 25 2026, H1, migration 207): the member's own likes and saves, before marketplace_listings
  "content_library", "seo_refused_drafts", "member_email_replies", "bizbooks", "cover_wraps", "bizdoc_documents", "marketplace_listings", "crowdfunding_campaigns", "instagram_posts", "facebook_posts", "member_media", "member_video_parts", "member_videos",
  "profile_products", "profile_portfolio", "profile_music", "profile_videos", "bf_music_tracks", "bf_videos", "card_leads", "card_view_counts", "digital_cards", "member_support", "member_themes",
  "member_playlists", "member_tracks", "gate_decisions",
  "member_blocks", "member_mutes", "content_reports",   // NAMED (Nov 20 2026, P2-2): content_reports is detached, not deleted
  "member_gates", "trigger_firings", "member_triggers",
  "member_links",
  "storage_account_objects", "storage_account_totals"   // NAMED (Nov 20 2026, P3-1): the objects first; their trigger keeps the totals in step
];
/* Deleted last, just before the account row is emptied (deleteAccount says why). */
const FINAL_DELETES = ["auth_sessions", "webauthn_credentials", "webauthn_challenges", "push_subscriptions", "user_api_keys", "member_social_connections", "member_store_connections", "member_mastodon_connections",
  "member_email_connections", "member_youtube_connections", "member_tiktok_connections", "member_instagram_connections", "member_facebook_pages", "oauth_states", "threads_connections", "user_preferences", "bf_profiles", "profiles"];
// profiles last: its username is the one deleteAccount asks for, so it stays the same until the email takes its place.

/* PID 2026-12-20: migration 230's tables, run by the owner by hand; until then they are missing, and the delete goes on. */
var PENDING_230 = ["compat_readings", "member_ids"];
var PENDING_232 = ["contact_swaps"];   // PIFX 2026-12-21: migration 232, written and not yet run by the owner; the same rule. BEFORE: none
var PENDING_234 = ["oracle_ratings", "money_now_member", "agent_lessons", "agent_scores", "learning_settings"];   // SA 2026-12-21: migration 234, written and not yet run; the same rule. BEFORE: none
var PENDING_235 = ["member_freedom", "member_goals", "termaximus_proposals", "connection_health", "member_activation", "council_briefs", "council_alerts"];   // SB 2026-12-21: migration 235, written and not yet run; the same rule. BEFORE: none
var PENDING_237 = ["oracle_summaries", "batch_items"];   // SC 2026-12-23: migration 237, written and not yet run; the same rule. BEFORE: none
var PENDING_239 = ["collective_choices", "market_searches", "referral_codes", "referrals"];   // SD 2026-12-24: migration 239, written and not yet run; the same rule. BEFORE: none
var PENDING_233 = ["story_views", "story_reactions", "story_answers", "stories", "story_settings", "live_usd_claims"];   // SNH 2026-12-25: migration 233, written and not yet run; the same rule. BEFORE: none
var PENDING_238 = ["first_win"];   // FW 2026-12-23: migration 238, written and not yet run; the same rule. BEFORE: none
var PENDING_236 = ["agent_orders"];   // CMD 2026-12-22: migration 236, written and not yet run; the same rule. BEFORE: none
var PENDING_242 = ["post_lifts", "signal_lift_settings"];   // SL 2026-12-26: migration 242, written and not yet run; the same rule. BEFORE: none
var PENDING_245 = ["post_sounds", "sounds"];   // MUSIC 2026-12-31: migration 245, written and not yet run; the same rule. BEFORE: none
var MISSING_TABLE = /42P01|PGRST205|does not exist|Could not find the table/i;
var MISSING_COLUMN = /42P01|42703|PGRST204|PGRST205|does not exist|Could not find the/i;   // PIDB 2026-12-20: 231's columns not there yet. BEFORE: none
async function deleteOwned(supabase, userId, table, cache) {
  var e = entryOf(table);
  if (e.via) {
    var parentIds = await ownedIds(supabase, userId, e.via.parent, cache);
    for (var c of chunks(parentIds, IN_CHUNK)) {
      var rv = await supabase.from(table).delete().in(e.via.column, c);
      if (rv.error && PENDING_245.indexOf(table) !== -1 && MISSING_TABLE.test(String((rv.error.code || "") + " " + (rv.error.message || "")))) return;   // MUSIC 2026-12-31: BEFORE: no such line
      if (rv.error) throw fail(table + " could not be deleted", rv.error);
    }
  }
  for (var i = 0; i < (e.owner || []).length; i++) {
    var r = await supabase.from(table).delete().eq(e.owner[i], userId);
    // PID 2026-12-20: a 230 table the owner has not created yet holds nothing to delete. BEFORE: every error stopped the delete
    if (r.error && (PENDING_245.indexOf(table) !== -1 /* MUSIC 2026-12-31: 245. BEFORE: not in the list */ || PENDING_230.indexOf(table) !== -1 || PENDING_232.indexOf(table) !== -1 || PENDING_234.indexOf(table) !== -1 /* SA 2026-12-21: 234. BEFORE: 230 and 232 only */ || PENDING_235.indexOf(table) !== -1 /* SB 2026-12-21: 235. BEFORE: 230, 232 and 234 */ || PENDING_236.indexOf(table) !== -1 /* CMD 2026-12-22: 236. BEFORE: 230, 232, 234 and 235 */ || PENDING_237.indexOf(table) !== -1 /* SC 2026-12-23: 237. BEFORE: 230, 232, 234, 235 and 236 */ || PENDING_238.indexOf(table) !== -1 /* FW 2026-12-23: 238. BEFORE: 230 to 237 */ || PENDING_239.indexOf(table) !== -1 /* SD 2026-12-24: 239. BEFORE: 230 to 238 */ || PENDING_233.indexOf(table) !== -1 /* SNH 2026-12-25: 233. BEFORE: 230, 232 and 234 to 239 */ || PENDING_242.indexOf(table) !== -1 /* SL 2026-12-26: 242. BEFORE: 230 and 232 to 239 */) && MISSING_TABLE.test(String((r.error.code || "") + " " + (r.error.message || "")))) continue;
    if (r.error) throw fail(table + " could not be deleted", r.error);
  }
}

/* PID 2026-12-20: "retire": the member's BizForce ID keeps its number (never issued again) and loses everything else: the card
   becomes {}. A table that is not there yet (migration 230 not run) has nothing to retire. BEFORE: no such kind. */
async function retireMemberId(supabase, userId) {
  var r = await supabase.from("member_ids").update({ card: {} }).eq("user_id", userId);
  if (r.error && !MISSING_TABLE.test(String((r.error.code || "") + " " + (r.error.message || "")))) throw fail("member_ids could not be retired", r.error);
  // PIDB 2026-12-20: the handwritten signature goes too, with its fingerprints (231's columns; before 231 runs there are none). BEFORE: the card only
  var s = await supabase.from("member_ids").update({ sig_mode: null, sig_svg: null, sig_png: null, sig_w: null, sig_h: null, sig_fp_hash: null, sig_fp_grid: null,
    sig_phash: null, sig_attested_at: null, sig_saved_at: null, sig_protected_png: null, sig_protected_key: null }).eq("user_id", userId);
  if (s.error && !MISSING_COLUMN.test(String((s.error.code || "") + " " + (s.error.message || "")))) throw fail("member_ids signature could not be removed", s.error);
}

/* NAMED (Nov 20 2026, P2-2): "detach": the rows stay, with the member's id set to null in each owner column. */
async function detachOwned(supabase, userId, table) {
  var e = entryOf(table);
  for (var i = 0; i < (e.owner || []).length; i++) {
    var patch = {}; patch[e.owner[i]] = null;
    var r = await supabase.from(table).update(patch).eq(e.owner[i], userId);
    if (r.error) throw fail(table + " could not be detached", r.error);
  }
}

/* NAMED (Nov 20 2026, P2-3): "comment": every comment of the member's becomes "[deleted]" without an author, so replies stay. */
async function tombstoneComments(supabase, userId) {
  // NAMED (Dec 12 2026, MS, migration 221): + the photo or GIF cleared, and the likes on these comments removed. BEFORE
  // update({ status: "deleted", body: "[deleted]", author_id: null }) and no likes step
  var ids = await supabase.from("post_comments").select("id").eq("author_id", userId).limit(100000);
  if (ids.error) throw fail("post_comments could not be read", ids.error);
  var list = (ids.data || []).map(function (x) { return x.id; });
  for (var c of chunks(list, IN_CHUNK)) {
    var dl = await supabase.from("post_comment_likes").delete().in("comment_id", c);
    if (dl.error) throw fail("post_comment_likes could not be deleted", dl.error);
  }
  var r = await supabase.from("post_comments").update({ status: "deleted", body: "[deleted]", author_id: null, media_kind: null, media_url: null, media_w: null, media_h: null, gif_id: null }).eq("author_id", userId);
  if (r.error) throw fail("post_comments could not be emptied", r.error);
}

/* NAMED (Dec 13 2026, RV, migration 222): "review": the member's own reviews are deleted; on reviews of what they sold, their
   reply is removed and the review stays. BEFORE none */
async function deleteReviews(supabase, userId) {
  var mineGone = await supabase.from("listing_reviews").delete().eq("buyer_id", userId);
  if (mineGone.error) throw fail("listing_reviews could not be deleted", mineGone.error);
  // every review of what they sold loses its reply (a row with none already is unchanged)
  var replies = await supabase.from("listing_reviews").update({ seller_reply: null, seller_reply_at: null }).eq("seller_id", userId);
  if (replies.error) throw fail("listing_reviews replies could not be removed", replies.error);
}

/* The member's listings: those another member bought (keep.listings) are
   taken off sale and kept for that buyer; the rest are deleted. */
async function deleteListings(supabase, userId, keep, cache, now) {
  var mine = await ownedIds(supabase, userId, "marketplace_listings", cache);
  var sold = keep.listings || [];
  var unsold = mine.filter(function (id) { return sold.indexOf(id) === -1; });
  for (var c of chunks(unsold, IN_CHUNK)) {
    await must(supabase.from("marketplace_listings").delete().eq("seller_id", userId).in("id", c), "marketplace_listings could not be deleted");
  }
  for (var k of chunks(sold, IN_CHUNK)) {
    await must(supabase.from("marketplace_listings").update({ status: "paused", updated_at: now.toISOString() })
      .eq("seller_id", userId).eq("status", "active").in("id", k), "a sold listing could not be taken off sale");
  }
}

async function must(promise, what) {
  var r = await promise;
  if (r.error) throw fail(what, r.error);
  return r.data;
}

/* Consent evidence: kept, hashed, names removed; what is not evidence is deleted. */
async function keepEvidence(supabase, userId) {
  var contacts = [];
  await readPaged(supabase, "contacts", "id", "id", function (q) { return q.eq("owner_id", userId); },
    function (rows) { rows.forEach(function (r) { contacts.push(r.id); }); });
  var withConsent = [];
  for (var c of chunks(contacts, IN_CHUNK)) {
    await readPaged(supabase, "consent_events", "id, contact_id", "id", function (q) { return q.in("contact_id", c); },
      function (rows) { rows.forEach(function (r) { if (withConsent.indexOf(r.contact_id) === -1) withConsent.push(r.contact_id); }); });
  }
  var dropped = contacts.filter(function (id) { return withConsent.indexOf(id) === -1; });

  // email_sends: a bounce or complaint stays exactly as it is (every member's mail to that address is stopped by it).
  for (var c1 of chunks(contacts, IN_CHUNK)) {
    var sends = [];
    await readPaged(supabase, "email_sends", "id, contact_id, to_email, status", "id", function (q) { return q.in("contact_id", c1); },
      function (rows) { sends = sends.concat(rows); });
    for (var s of sends) {
      var stops = s.status === "bounced" || s.status === "complained";
      if (stops) {
        if (dropped.indexOf(s.contact_id) !== -1) await must(supabase.from("email_sends").update({ contact_id: null }).eq("id", s.id), "email_sends could not be kept");
      } else if (dropped.indexOf(s.contact_id) !== -1) {
        await must(supabase.from("email_sends").delete().eq("id", s.id), "email_sends could not be deleted");
      } else if (s.to_email && String(s.to_email).indexOf(HASH_PREFIX) !== 0) {
        await must(supabase.from("email_sends").update({ to_email: oneWay(s.to_email) }).eq("id", s.id), "email_sends could not be hashed");
      }
    }
  }
  for (var c2 of chunks(dropped, IN_CHUNK)) {
    await must(supabase.from("email_sequence_enrollments").delete().in("contact_id", c2), "email_sequence_enrollments could not be deleted");
    await must(supabase.from("contacts").delete().in("id", c2), "contacts could not be deleted");
  }
  var kept = [];
  for (var c3 of chunks(withConsent, IN_CHUNK)) {
    kept = kept.concat(await must(supabase.from("contacts").select("id, email, phone").in("id", c3), "contacts could not be read"));
  }
  for (var k of kept) {
    await must(supabase.from("contacts").update({ email: oneWay(k.email), phone: oneWay(k.phone), name: null }).eq("id", k.id), "contacts could not be hashed");
  }

  var captures = [];
  await readPaged(supabase, "lead_captures", "id, email, phone, sms_consent, email_consent", "id", function (q) { return q.eq("owner_id", userId); },
    function (rows) { captures = captures.concat(rows); });
  for (var lc of captures) {
    if (lc.sms_consent === true || lc.email_consent === true) {
      await must(supabase.from("lead_captures").update({ email: oneWay(lc.email), phone: oneWay(lc.phone), name: null }).eq("id", lc.id), "lead_captures could not be hashed");
    } else {
      await must(supabase.from("lead_captures").delete().eq("id", lc.id), "lead_captures could not be deleted");
    }
  }
  var subs = [];
  await readPaged(supabase, "sms_subscribers", "id, phone_number", "id", function (q) { return q.eq("user_id", userId); },
    function (rows) { subs = subs.concat(rows); });
  for (var sb of subs) {
    await must(supabase.from("sms_subscribers").update({ phone_number: oneWay(sb.phone_number), customer_name: null, product_purchased: null }).eq("id", sb.id), "sms_subscribers could not be hashed");
  }
  var texts = [];
  await readPaged(supabase, "sms_send_log", "id, phone_number", "id", function (q) { return q.eq("user_id", userId); },
    function (rows) { texts = texts.concat(rows); });
  for (var t of texts) {
    if (t.phone_number && String(t.phone_number).indexOf(HASH_PREFIX) !== 0) {
      await must(supabase.from("sms_send_log").update({ phone_number: oneWay(t.phone_number) }).eq("id", t.id), "sms_send_log could not be hashed");
    }
  }
  return { contactsKept: kept.length, contactsDeleted: dropped.length };
}

/* Signatures on the member's own documents go with them; signatures they made on others' stay. */
async function deleteOwnDocumentSignatures(supabase, userId, cache) {
  var docs = await ownedIds(supabase, userId, "bizdoc_documents", cache);
  for (var c of chunks(docs, IN_CHUNK)) {
    await must(supabase.from("bizdoc_signatures").delete().in("document_id", c), "bizdoc_signatures could not be deleted");
  }
}

async function forfeitWallet(supabase, userId) {
  var wallet = await must(supabase.from("user_wallets").select("balance").eq("user_id", userId).maybeSingle(), "the wallet could not be read");
  var balance = wallet ? Number(wallet.balance) || 0 : 0;
  if (balance <= 0) return 0;
  var r = await supabase.rpc("bfc_debit", { p_user_id: userId, p_amount: balance, p_description: FORFEIT_DESCRIPTION });
  if (r.error) throw fail("the BizCash balance could not be forfeited", r.error);
  return balance;
}

/* The username the member must type: their account username, else their profile page's. */
async function usernameOf(supabase, userId) {
  var p = await must(supabase.from("profiles").select("username").eq("user_id", userId).maybeSingle(), "your username could not be read");
  if (p && p.username) return p.username;
  var b = await must(supabase.from("bf_profiles").select("username").eq("user_id", userId).maybeSingle(), "your username could not be read");
  return b && b.username ? b.username : null;
}

/* opts: { supabase, storage, publicUrlBase, userId, body: { username, password }, comparePassword(plain, hash),
           activeSubscriptions(userId), ownerAccountId, now, beforeDelete(userId) (optional, best effort) }
   Returns { status, body }, and on success `unqueued`: the files that could
   be neither removed nor queued, for the route to log and alert. */
async function deleteAccount(opts) {
  var supabase = opts.supabase, userId = opts.userId, body = opts.body || {};
  var user;
  try {
    user = await must(supabase.from("users").select("id, email, role, password_hash").eq("id", userId).maybeSingle(), "your account could not be read");
  } catch (err) {
    return { status: 503, body: { error: "Your account could not be read just now, so nothing was deleted. Try again in a minute.", reason: "unreadable" } };
  }
  if (!user || user.role === "deleted") return { status: 404, body: { error: "This account no longer exists.", reason: "already_deleted" } };
  if (user.role === "admin" || user.id === opts.ownerAccountId) {
    return { status: 403, body: { error: "An admin account cannot be deleted here. Nothing was deleted.", reason: "admin_account" } };
  }

  var expected;
  try { expected = await usernameOf(supabase, userId); } catch (err) {
    return { status: 503, body: { error: "Your username could not be read just now, so nothing was deleted. Try again in a minute.", reason: "unreadable" } };
  }
  var typed = typeof body.username === "string" ? body.username : "";
  var confirmWith = expected || user.email;
  if (typed !== confirmWith) {
    return { status: 400, body: { error: expected
      ? "Type your username exactly as it is, " + expected + ", to confirm. Nothing was deleted."
      : "Your account has no username, so type your email address exactly to confirm. Nothing was deleted.", reason: "username_mismatch" } };
  }
  var password = typeof body.password === "string" ? body.password : "";
  var passwordOk = false;
  try { passwordOk = !!password && await opts.comparePassword(password, user.password_hash); } catch (err) { passwordOk = false; }
  if (!passwordOk) return { status: 403, body: { error: "That password is not right. Nothing was deleted.", reason: "password_incorrect" } };

  var held;
  try { held = await opts.activeSubscriptions(userId); } catch (err) {
    return { status: 503, body: { error: "Your subscription could not be checked just now, so nothing was deleted. Try again in a minute.", reason: "subscription_unreadable" } };
  }
  var paying = (held || []).filter(function (s) { return ["active", "trialing", "past_due"].indexOf(s.status) !== -1; });
  if (paying.length) {
    return { status: 409, body: { error: "Your subscription is still " + paying[0].status.replace("_", " ") + ". Cancel it first on Billing (Manage / Cancel Subscription), so you cannot be charged after the account is gone; then delete. Nothing was deleted.",
      reason: "subscription_active", billing_url: "/billing.html" } };
  }

  /* THE FILES, read before anything is deleted, while the rows that record
     them still exist. A list that might be missing files is never used, so a
     failure here deletes nothing. */
  var files, keep;
  try {
    if (!opts.storage) throw new Error("no storage client");
    keep = await accountFiles.keptForBuyers({ supabase: supabase, userId: userId, publicUrlBase: opts.publicUrlBase });
    files = accountFiles.toRemove(await accountFiles.filesOwnedBy({ supabase: supabase, storage: opts.storage, userId: userId, publicUrlBase: opts.publicUrlBase }), keep);
  } catch (err) {
    return { status: 503, body: { error: "Your files could not be listed just now, so nothing was deleted. Try again in a minute.", reason: "files_unreadable" } };
  }

  var done = [];
  var cache = {};
  var now = opts.now || new Date();
  /* NAMED (Nov 17 2026, P2): opts.beforeDelete, when given, runs here: after every refusal above, before the first row
     is deleted. server.js passes the YouTube revoke (lib/youtubeApi.js revokeForDeletion), so Google cancels BizForce's
     access while the sealed token still exists. Best effort: whatever it does or throws, the deletion goes on. */
  if (typeof opts.beforeDelete === "function") {
    try { done.push(String(await opts.beforeDelete(userId))); } catch (err) { done.push("before delete: failed, deletion continued"); }
  }
  try {
    var forfeited = await forfeitWallet(supabase, userId);
    done.push("BizCash forfeited: " + forfeited);
    await deleteOwnDocumentSignatures(supabase, userId, cache);
    for (var i = 0; i < DELETE_ORDER.length; i++) {
      if (entryOf(DELETE_ORDER[i]).onDelete === "sold") await deleteListings(supabase, userId, keep, cache, now);
      else if (entryOf(DELETE_ORDER[i]).onDelete === "detach") await detachOwned(supabase, userId, DELETE_ORDER[i]);
      else if (entryOf(DELETE_ORDER[i]).onDelete === "comment") await tombstoneComments(supabase, userId);
      else if (entryOf(DELETE_ORDER[i]).onDelete === "review") await deleteReviews(supabase, userId);   // NAMED (Dec 13 2026, RV). BEFORE none
      else if (entryOf(DELETE_ORDER[i]).onDelete === "retire") await retireMemberId(supabase, userId);   // PID 2026-12-20. BEFORE none
      else await deleteOwned(supabase, userId, DELETE_ORDER[i], cache);
      done.push(DELETE_ORDER[i]);
    }
    var ev = await keepEvidence(supabase, userId);
    done.push("consent evidence: " + ev.contactsKept + " contact(s) kept hashed, " + ev.contactsDeleted + " deleted");
  } catch (err) {
    return { status: 500, body: { error: "Deleting stopped part-way: " + (err.message || err) + ". You are still signed in, and what is not deleted yet is still there. Press Delete again to finish.",
      reason: "incomplete", done: done, failed: err.step || String(err.message || err) } };
  }
  /* LAST, sign-in itself. The sessions and passkeys go first and the account
     row is emptied after them, so at every point a failure leaves either a
     member who is still signed in, or one who can sign in with their password
     and press Delete again. Never an account that is half gone and locked. */
  try {
    for (var j = 0; j < FINAL_DELETES.length; j++) {
      await deleteOwned(supabase, userId, FINAL_DELETES[j], cache);
      done.push(FINAL_DELETES[j]);
    }
    var emptied = null;
    for (var attempt = 0; attempt < 2 && !(emptied && !emptied.error); attempt++) {
      emptied = await supabase.from("users").update({
        email: "deleted-" + userId + DELETED_EMAIL_DOMAIN, password_hash: DELETED_PASSWORD, role: "deleted",
        business_name: null, industry: null, bio: null, avatar_url: null, signup_ip: null, last_login_ip: null,
        email_verification_token: null, email_verification_expires_at: null, password_reset_token: null, password_reset_expires_at: null,
        email_verified_at: null, updated_at: now.toISOString()
      }).eq("id", userId);
    }
    if (emptied.error) throw fail("your account could not be emptied", emptied.error);
    done.push("users emptied");
  } catch (err) {
    var signedOut = done.indexOf("auth_sessions") !== -1;
    return { status: 500, body: { error: "Deleting stopped near the end: " + (err.message || err) + ". " +
      (signedOut ? "You have been signed out. Sign in again with your email and password, and press Delete again to finish."
                 : "You are still signed in. Press Delete again to finish.") +
      (done.indexOf("bf_profiles") !== -1 ? " If your username is already removed, the confirmation asks for your email address instead, and says so." : ""),
      reason: signedOut ? "incomplete_signed_out" : "incomplete", done: done, failed: err.step || String(err.message || err) } };
  }
  /* THE FILES GO LAST, once every row is gone. Storage refusing a batch never
     undoes the delete: those files are queued and the daily retry removes them. */
  var removed = await accountFiles.removeFiles({ supabase: supabase, storage: opts.storage, files: files, now: now });
  done.push("files: " + removed.deleted + " deleted, " + removed.queued + " queued, " + keep.files.length + " kept for buyers" +
    (removed.not_queued ? ", " + removed.not_queued + " NOT QUEUED" : ""));
  var unqueued = removed.failures.filter(function (f) { return f.queue_error; });
  return { status: 200, body: { deleted: true, done: done,
    files: { deleted: removed.deleted, queued: removed.queued, kept_for_buyers: keep.files.length, not_queued: removed.not_queued } },
    unqueued: unqueued };
}

module.exports = { GROUPS, DATA, NOT_MEMBER_DATA, NEVER_EXPORTED, DELETE_NOTES, PROTECTIONS, THIRD_PARTIES, PAGE_SERVICES, listOf, DEVICE_COPY, DELETE_ORDER, FINAL_DELETES,
  DELETED_PASSWORD, DELETED_EMAIL_DOMAIN, FORFEIT_DESCRIPTION, describe, onDeleteText, oneWay, memberNames, exportAccountData, deleteAccount };
