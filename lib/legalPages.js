/* ══════════════════════════════════════════════════════════════════════════
   lib/legalPages.js — the Terms, Privacy, Refunds and Contact pages, built
   from the code they describe.

   NOTHING STATED HERE IS TYPED HERE. Who runs BizForce, the address, the
   contact address, the law, the age and the refund policy come from
   lib/legal.js. Every figure comes from the code that enforces it:
     the price and plan        server.js PLAN_CONFIG.all_access
     the billing interval      config/brain.js (the "/month" the agents state)
     the past-due grace        server.js PAST_DUE_GRACE_DEFAULT_DAYS
     the welcome bonus         server.js WELCOME_BONUS_BFC
     the certification credit  server.js, the creditWallet call on a new certification
     the number of certifications  lib/certificationCatalog.js
     the transfer limits       lib/bfcTransferLimits.js defaults
     the YouTube retention     lib/youtubeRetention.js YOUTUBE_RETENTION_DAYS
     what is collected, where it goes and how it is protected
                               lib/yourData.js, the source of the Your data page
     the music limits and link life  lib/music.js
   codeFacts() reads them; buildLegalPages(facts) writes the four pages from
   them and nothing else. scripts/buildLegalPages.js writes the pages into the
   frontend; scripts/checkLegalPages.js fails when a page there differs from
   what this builds, or when a figure stops following its source.

   THE TRANSFER LIMITS ARE THE DEFAULTS. BFC_TRANSFER_MAX,
   BFC_TRANSFER_DAILY_CAP and BFC_TRANSFER_HOLD_DAYS can be set on the server;
   if one is, set the same figure here (rebuild) or the Terms will be wrong.
   ══════════════════════════════════════════════════════════════════════════ */

/* THE SCROLLBARS: BizForce's one scrollbar rule (lib/scrollbars.js), so a legal page scrolls in BizForce's look. */
const { SCROLLBARS } = require("./scrollbars");
const fs = require("fs");
const path = require("path");
const legal = require("./legal");

const REPO = path.join(__dirname, "..");
const esc = legal.escapeHtml;

/* What Termaximus's Guide mode sends (lib/guideAsk.js says the same, and
   refuses anything else); scripts/checkGuideAsk.js holds the two to each other. */
/* Member support, in the Terms (section 8) and the Privacy Policy (section 3).
   scripts/checkMemberSupport.js holds the routes and pages to these words. */
const MEMBER_SUPPORT_TERMS = [
  "Members can support each other in two ways: with BizCash, and through support links to a member's own payment pages.",
  "BizCash support is a BizCash transfer sent as support. It follows every BizCash rule and limit above: the per-transfer maximum, the 24-hour total shared with transfers and donations, and the wait for a new account. Like all BizCash, it has no cash value.",
  "A support link goes straight to the provider (PayPal, Cash App, Venmo, Ko-fi, Buy Me a Coffee, Patreon or Stripe). BizForce is not a party to a payment made there: it does not handle, hold or refund the money and cannot reverse it. Ask the provider or the member.",
  "List only your own payment pages, and do not use support to get around the BizCash limits or these Terms.",
  "If you receive support, in BizCash or through a link, you are responsible for your own taxes on it."
];
const SUPPORT_PRIVACY_SENTENCE =
  "If you turn your support page on or add support links, your display name, photo, headline and support links are public on your support page, and the links also on your profile, storefront and card; a note you add to BizCash support is seen only by you and the member you support.";

/* Campaign sharing (Nov 4 2026), in the Privacy Policy (section 3) and the
   Terms (section 8). scripts/checkCampaignSharing.js holds the routes and
   pages to these words. */
const CAMPAIGN_PRIVACY_SENTENCE =
  "Signed-in members can see your active crowdfunding campaigns: the title, description, photos, category, goal and amount raised. If you turn sharing on for a campaign, anyone with its link can see those and your display name and photo, and if you also let search engines find it, they may list it; who donated is never shown. You can turn sharing off or make a new link at any time, and the old link then stops working.";
const CAMPAIGN_TERMS_SENTENCE =
  "If you run or share a campaign, describe it truthfully and use what you raise for the purpose you describe.";
/* The Media Library (build list item 4, migration 167, Nov 4 2026): what is
   kept, who can open it, what is removed from photos, and the in-use rule, in
   the Privacy Policy next to the campaign sentence; the right to use what is
   uploaded, in the Terms after it. scripts/checkMediaLibrary.js holds the
   pages to these words. */
const MEDIA_PRIVACY_SENTENCE =
  "Files you add to your Media Library are stored so you can reuse them, and anyone who has a file's link can open it. BizForce removes location and camera details from JPEG, PNG and WebP photos before saving them, but not from videos or GIFs. A file that is still in use cannot be deleted until you remove it from where it is used, and your files are deleted with your account.";
const MEDIA_TERMS_SENTENCE =
  "Upload only photos and videos you have the right to use and share.";
/* Card visits (C1, migration 171, Nov 6 2026): the daily counts a card keeps
   and the search switch, in the Privacy Policy (section 3) directly after
   MEDIA_PRIVACY_SENTENCE. scripts/checkCardUpgrades.js holds the routes and
   pages to these words. */
const CARD_VISITS_PRIVACY_SENTENCE =
  "When someone opens your digital card or taps its buttons, BizForce adds to a daily count for that card that only you can see; it records nothing about the visitor, no address, device or cookie, and the counts are deleted with the card. If you let search engines find a card, they may list it.";
/* Google Wallet (Nov 6 2026, lib/googleWallet.js): in the Privacy Policy
   (section 3) directly after CARD_VISITS_PRIVACY_SENTENCE. The pass is made
   from the card's public fields only, and only when a visitor chooses it.
   scripts/checkGoogleWallet.js holds the route and the page to these words. */
const CARD_WALLET_PRIVACY_SENTENCE =
  "If a visitor chooses Add to Google Wallet on your card, BizForce sends Google the details your card shows publicly (your name, title, company, the email, phone and photo you chose to show, and the card's link) to make the pass; nothing goes to Google before they choose, and a saved pass stays in their Google Wallet under Google's terms, where BizForce cannot change it.";
/* Card leads (C2, migration 172, Nov 6 2026): the lead form, in the Privacy
   Policy (section 3) directly after CARD_VISITS_PRIVACY_SENTENCE, and in the
   Terms (section 8) directly after MEDIA_TERMS_SENTENCE.
   scripts/checkCardLeads.js holds the routes and pages to these words. */
const CARD_LEADS_PRIVACY_SENTENCE =
  "If you turn on the lead form on a card, visitors can leave their name, an email or phone number and a message for you; BizForce stores what they send and the consent sentence they agreed to, records nothing about their device, and deletes each lead after 12 months, when you delete it, or with the card or your account.";
const CARD_LEADS_TERMS_SENTENCE =
  "If you collect leads with your card, contact people only about what they asked, and delete their details if they ask you to.";
/* The member's part of an approved store change (migration 175, lib/storeWrite.js), in the Terms.
   scripts/checkStoreChanges.js holds the code to these words. */
const STORE_TERMS_SENTENCE =
  "If you let BizForce change your store, you are responsible for the prices and stock levels you approve.";

/* The learning loop, in the Privacy Policy (section 2). scripts/checkLearningLoop.js
   holds the export, the delete and the agent page to these words. */
const LEARNING_PRIVACY_SENTENCE =
  "When you rate an agent's result, pin one as an example or give an agent a preference, BizForce stores it and uses it only " +
  "in that agent's prompts for you, below every rule, so the agent writes the way you asked; the AI model itself does not change. " +
  "Your ratings, examples and preferences are private to you, are in your data download, and are deleted with your account.";

/* A member's own Bluesky account, in the Privacy Policy (section 2) and the
   Terms (section 7). scripts/checkBlueskyConnect.js holds the routes, the
   export and the delete to these words. */
const BLUESKY_PRIVACY_SENTENCE =
  "If you connect your Bluesky account, BizForce stores your Bluesky handle, its account id (DID) and the app password you made for BizForce, " +
  "encrypted; it is used only to post or update your Bluesky profile when you approve a proposal, or when your own \"Post approved drafts automatically\" " +
  "setting is on, and to read the posts that mention you, reply to you or quote you when you open your Mentions inbox. It is never shown back to you " +
  "or exported (your data download says only which handle you connected and when), you can disconnect at any time, and it is deleted with your account.";
/* The Mentions inbox (migration 164), directly after it in section 2.
   scripts/checkBlueskyMentions.js holds the routes and the model message to
   these words, field by field. */
/* NAMED (Nov 24 2026, LR-3): BEFORE "...each time you ask and is not stored." AFTER one exception is named: a reply to a reply
   you posted through Lead Radar goes on your Inbound list with the replier's public handle, never their post (lib/inbound.js fromMentions). */
const BLUESKY_MENTIONS_PRIVACY_SENTENCE =
  "Your Mentions inbox is read from Bluesky each time you ask and is not stored, except that a reply to a reply you posted through Lead Radar is added " +
  "to your Inbound list with the replier's public handle and that they replied, never their post. If you ask for a reply to be drafted, BizForce sends the AI model " +
  "(Anthropic) only that post's text, and the text of your own post it answers if there is one, with your business details and guidance, never the " +
  "author's name, handle or account id; BizForce keeps the draft and the address of the post it answers with your other drafts, and a reply is posted " +
  "only when you approve it.";
/* A member's own Shopify or WooCommerce store (migration 163, lib/storeSync.js),
   the approved price and stock changes (migration 175, lib/storeWrite.js),
   and Shopify connected on OAuth with its uninstall webhook (migration 176,
   lib/shopifyAuth.js, lib/shopifyApi.js), Etsy (Nov 8 2026, migration
   181, lib/etsyAuth.js, lib/etsyApi.js) and Amazon (Nov 8 2026, migration
   182, lib/amazonAuth.js, lib/amazonApi.js), in the Privacy Policy
   (section 2). scripts/checkStoreConnections.js, scripts/checkStoreChanges.js,
   scripts/checkShopifyConnect.js, scripts/checkEtsyConnect.js and
   scripts/checkAmazonConnect.js hold the code to these words. */
const STORE_PRIVACY_SENTENCE =
  "If you connect a Shopify, WooCommerce, Etsy or Amazon store, BizForce stores the store's address and the access it is given, encrypted (for WooCommerce, " +
  "the key you made for it; for Shopify, Etsy or Amazon, the access you approve when you connect), and reads from the store only your products (name, SKU, price, " +
  "cost where the store has one), your stock levels, your store's currency and location names, and summaries of your orders (each order's number, " +
  "date, total, currency, and its items as SKU and quantity), never any customer's name, email, address or phone number; BizForce changes a " +
  "product's price or stock level in your store only when you approve that change, and only if you allowed changes when you connected the store, " +
  "and it keeps a record of each change (the item, the old and new value, and when). What it reads is used only for your own agents, the store's " +
  "key or access is never shown back to you or exported, and it, the products, the stock, the order summaries and the record of changes are " +
  "deleted when you disconnect the store, uninstall BizForce from Shopify, remove it from your Etsy account or Amazon Seller Central, or delete your account.";
/* Shopify's notifications to BizForce about a connected store (migrations 176
   and 184, lib/shopifyWebhooks.js; the purge is lib/shopifyAuth.js
   webhookEventsPurgeTick), in the Privacy Policy (section 6), after the
   backups. W3 (Nov 15 2026). The days are lib/shopifyAuth.js
   WEBHOOK_RETENTION_MS (codeFacts shopifyNoticeDays), never typed in.
   scripts/checkShopifyWebhooks.js holds the purge and the stored fields to
   these words. */
function shopifyNoticesPrivacySentence(noticeDays) {
  return "If you connect a Shopify store, Shopify sends BizForce notices about it: when BizForce is uninstalled, and when one of your store's customers asks " +
    "for their data or for it to be erased. Each notice is kept " + days(noticeDays) + "; a customer data request is kept until " + days(noticeDays) +
    " after it is answered, and a notice not yet processed is kept until it is processed. A data request record holds only the Shopify customer id, " +
    "the order ids it names and the request id, never the customer's name, email or phone number.";
}
const BLUESKY_TERMS_SENTENCE =
  "If you connect your own Bluesky account, you are responsible for everything posted from it. BizForce posts to it only when you approve a " +
  "proposal, or when you have turned on \"Post approved drafts automatically\"; a profile change and a reply always wait for your approval.";
/* A member's own Mastodon account (migration 165, lib/memberMastodon.js): in
   the Privacy Policy directly after the Bluesky sentences (section 2), and in
   the Terms after the Bluesky one (section 7). scripts/checkMastodonConnect.js
   holds both to these words. */
const MASTODON_PRIVACY_SENTENCE =
  "If you connect your Mastodon account, BizForce stores your server's address, your account name and id, your server's post length limit, " +
  "and the access token you made for BizForce, encrypted; the token is used only to post to your account when you approve a proposal, or when " +
  "your own \"Post approved drafts automatically\" setting for Mastodon is on, and your posts go to the server you chose, under its rules. The " +
  "token is never shown back to you or exported (your data download says only which account and server you connected and when); you can " +
  "disconnect at any time, you can also cancel the token in your Mastodon settings, and it is deleted with your account.";
/* Images from the Media Library in a Bluesky or Mastodon post (migration 168):
   in the Privacy Policy directly after the Mastodon sentence (section 2).
   scripts/checkSocialImages.js holds it to these words. */
const SOCIAL_MEDIA_PRIVACY_SENTENCE =
  "When you attach images from your Media Library to a Bluesky or Mastodon post, copies of the images and their alt text are sent to that " +
  "service with the post, and they stay there under its rules even if you later delete them here.";
/* YouTube uploads (migration 177, lib/youtubeApi.js): in the Privacy Policy directly after the social images
   sentence (section 2), and in the Terms directly after the mailbox reply one (section 7).
   scripts/checkYoutubeUploads.js holds both to these words. */
const YOUTUBE_PRIVACY_SENTENCE =
  "If you connect your YouTube channel, BizForce stores your channel's name and id and the access Google grants BizForce, encrypted, and uses " +
  "that access only to upload or remove a video when you approve it and to check a video's status when you ask. Videos you add for YouTube " +
  "are kept privately, sent only to YouTube with the title, description and tags you approve, and deleted once every platform you sent " +
  "them to has them, or 14 days after you added them. You can disconnect at any time, which also asks Google to cancel BizForce's access, and " +
  "everything is deleted with your account.";
const YOUTUBE_TERMS_SENTENCE =
  "If you upload videos through BizForce, you confirm you have the rights to them and that they follow YouTube's rules.";
/* TikTok posting (migration 178, lib/tiktokApi.js): in the Privacy Policy directly after the YouTube sentence
   (section 2), and in the Terms directly after the YouTube one (section 7).
   scripts/checkTiktokPosting.js holds both to these words. */
const TIKTOK_PRIVACY_SENTENCE =
  "If you connect your TikTok account, BizForce stores your TikTok name and account id and the access TikTok grants BizForce, encrypted, " +
  "and uses that access only to post a video when you approve it and to check its status when you ask. Videos you send to TikTok go only " +
  "to TikTok with the caption and settings you approve; BizForce cannot delete a TikTok post, so you delete it in TikTok. You can disconnect " +
  "at any time, which also asks TikTok to cancel BizForce's access, and everything is deleted with your account.";
const TIKTOK_TERMS_SENTENCE =
  "If you post to TikTok through BizForce, you confirm you have the rights to the video and its music and that it follows TikTok's rules.";
/* Instagram posting (migration 179, lib/instagramApi.js): in the Privacy Policy directly after the TikTok sentence
   (section 2), and in the Terms directly after the TikTok one (section 7).
   scripts/checkInstagramPosting.js holds both to these words. */
const INSTAGRAM_PRIVACY_SENTENCE =
  "If you connect your Instagram professional account, BizForce stores your Instagram username and account id and the access Instagram " +
  "grants BizForce, encrypted, and uses that access only to publish a post when you approve it and to check its status. To publish, " +
  "BizForce gives Instagram the address of each photo you chose from your Media Library, or a private link to your video that stops " +
  "working after 2 hours, together with the caption and alt text you approve; BizForce cannot delete an Instagram post, so you delete it " +
  "in Instagram. You can disconnect at any time, and everything is deleted with your account.";
const INSTAGRAM_TERMS_SENTENCE =
  "If you post to Instagram through BizForce, you confirm you have the rights to the photos, videos and music and that they follow Instagram's rules.";
/* Facebook Pages posting (migration 180, lib/facebookApi.js): in the Privacy Policy directly after the Instagram sentence
   and in the Terms directly after the Instagram sentence, word for word as the build brief gives them.
   scripts/checkFacebookPages.js holds both to these words. */
const FACEBOOK_PRIVACY_SENTENCE =
  "If you connect Facebook, BizForce stores the name and id of the Page you choose and the access Facebook grants BizForce for that Page, " +
  "encrypted, and uses that access only to publish or remove a post when you approve it and to check its status. To publish, BizForce gives " +
  "Facebook the address of each photo you chose from your Media Library, or a private link to your video that stops working after 2 hours, " +
  "together with the text you approve. You can disconnect at any time, and everything is deleted with your account.";
const FACEBOOK_TERMS_SENTENCE =
  "If you post to a Facebook Page through BizForce, you confirm you are allowed to post for that Page, that you have the rights to what you post, " +
  "and that it follows Facebook's rules.";
const MASTODON_TERMS_SENTENCE =
  "If you connect your own Mastodon account, you are responsible for everything posted from it and for following your server's rules. " +
  "BizForce posts to it only when you approve a proposal, or when you have turned on \"Post approved drafts automatically\" for Mastodon.";
/* A member's own mailbox, read only (migration 169, lib/memberEmail.js): in the Privacy Policy directly after the
   social images sentence (section 2), and in the Terms after the Mastodon one (section 7).
   scripts/checkMailboxConnect.js holds both to these words.
   NAMED (Nov 6 2026, Outlook sign-in, migration 173): the privacy sentence also names the access Sign in with
   Microsoft grants, and removing BizForce from the Microsoft account; checkMailboxOutlook holds those words. */
const MAILBOX_PRIVACY_SENTENCE =
  "If you connect your mailbox, BizForce stores your email address, your mail server names and the app password you made for BizForce " +
  "or, if you sign in with Microsoft, the access Microsoft grants BizForce, encrypted; it is used only to check the connection, to read your inbox when you open it in BizForce, and to send the replies you approve. Your messages are read each " +
  "time you ask and are not stored, BizForce never marks them read or changes anything in your mailbox, and attachments are listed but " +
  "not downloaded. You can disconnect at any time, you can also cancel the app password with your email provider or remove BizForce from your Microsoft account, and it is deleted with " +
  "your account.";
/* Replies from that mailbox (migration 170, Email connection Build B): the privacy sentence directly after
   MAILBOX_PRIVACY_SENTENCE, the terms sentence directly after MAILBOX_TERMS_SENTENCE. scripts/checkMailboxReply.js
   holds both to these words. */
const MAILBOX_REPLY_PRIVACY_SENTENCE =
  "If you ask for a reply to be drafted, BizForce sends the AI model (Anthropic) only that message's subject and text, with your " +
  "business details and guidance, never the sender's name or address. When you file a reply, BizForce keeps the reply, the address " +
  "it goes to and the message it answers with your other drafts until your account is deleted, and sends it from your own address " +
  "only after you approve it.";
const MAILBOX_TERMS_SENTENCE =
  "If you connect a mailbox, you confirm it is yours or that you are allowed to connect it.";
const MAILBOX_REPLY_TERMS_SENTENCE =
  "Replies you send through BizForce are your own messages; do not use them to send marketing to people who have not agreed to receive it.";

/* A member's own music library, in the Terms (section 7) and the Privacy
   Policy (section 2). The figures are lib/music.js's; scripts/checkMusicPlayer.js
   holds the routes, the export and the delete to these words. */
/* ══ P2-2 (Nov 20 2026): COMMUNITY RULES, REPORTS, BLOCKS, MODERATION AND COPYRIGHT ═══════════════════════════════
   The prohibited list is lib/contentPolicy.js PROHIBITED's own labels, so the Terms and the screen cannot differ; the
   numbers are lib/safety.js's. scripts/checkLegalPages.js holds the words to the code. */
function prohibitedSentence() {
  const labels = require("./contentPolicy").PROHIBITED.map(function (p) { return p.label.charAt(0).toLowerCase() + p.label.slice(1); });
  return "offer, sell or show anything on the prohibited list: " + labels.slice(0, -1).join("; ") + "; or " + labels[labels.length - 1] + ";";
}
const CONTACT_RULE_SENTENCE = "put anyone's email address or phone number, or any other person's personal information, in text others can see. Your own contact details belong on your business card;";
const MINOR_RULE_SENTENCE = "post sexual content involving anyone under 18, or anything that sexualises or endangers a child.";
function communityTerms() {
  const SF = require("./safety");
  const C = require("./contentPolicy");
  return [
    "What you publish on BizForce, such as your profile, storefront, listings and campaigns, can be seen by anyone, signed in or not. The rules in section 5 apply to all of it.",
    "Before the text you write for others is saved, BizForce checks it: health claims, the prohibited list in section 5, links (at most " + C.MAX_LINKS + ", each starting with https://, and no link shorteners) and, in public text, email addresses and phone numbers. Text that clearly breaks a rule is refused, with the reason. Text that might is saved, and a person reviews it.",
    "Photos and videos are not automatically scanned. A person reviews them when they are reported.",
    "If you are signed in, you can report a profile, a listing, a campaign or a message from its menu (the three dots), choosing one of " + SF.REASONS.length + " reasons. The member you report is never told who reported them. Something reported by " + SF.AUTO_HIDE_REPORTERS + " different members, or reported once as a risk to a minor, is hidden until we review it, and its owner is told it is under review.",
    "You can block a member. Then neither of you can see the other's profile or storefront, message the other, send BizCash to or support the other, buy from the other or donate to the other's campaigns. They are not told. You can mute a member, so they no longer appear in your lists. Settings, Blocked and muted, lists both, and you can undo them there.",
    "When we review something, we keep it, hide it or remove it, and tell its owner what we decided. If you think we got it wrong, reply by writing to the address in section 16. We may suspend or close an account that breaks these Terms, at once when someone could be harmed (section 9).",
    "BizForce is only for adults (section 2). Sexual content involving a minor is removed at once, the account is closed, and we report it to the National Center for Missing & Exploited Children (NCMEC), as US law requires.",
    "We keep reports and the records of what we decided for 1 year after the decision, and copyright notices for 3 years."
  ];
}
function copyrightTerms() {
  const SF = require("./safety");
  return [
    "If you believe something on BizForce infringes your copyright, send a notice on the copyright page, https://bizforceai.net/copyright.html, or by post to the address in section 16. A notice must identify the work, say where the material is on BizForce, give your name and contact details, and include a statement that you believe in good faith the use is not authorized, a statement that the notice is accurate and, under penalty of perjury, that you own the right or may act for its owner, and your signature.",
    "If we remove the material, we tell the member who posted it. They may send a counter-notice: their name, address and phone number, a statement under penalty of perjury that the material was removed by mistake or misidentification, their consent to the jurisdiction of the federal court for their address (or, outside the United States, any place BizForce may be found) and to accept service from the person who sent the notice, and their signature.",
    "After a counter-notice, we restore the material within 10 to 14 business days, unless the person who sent the notice tells us they have filed a court action.",
    "An account with " + SF.REPEAT_INFRINGER_LIMIT + " upheld copyright notices is closed."
  ];
}
const COPYRIGHT_MUSIC_SENTENCE = "If a file is reported to us as infringing someone's rights, the notice and counter-notice process in section 7 (Copyright) applies.";
const SAFETY_PRIVACY_SENTENCE = "To keep members safe: the text you write for others is checked for health claims, prohibited items, unsafe links and contact details before it is saved, and the people you block or mute are kept from you as the Terms describe. Photos and videos are not scanned automatically; they are reviewed when someone reports them.";
const REPORTER_PRIVACY_SENTENCE = "When you report something, the member you reported is never told who reported them; BizForce's owner sees your report to review it. A member you block or mute is not told.";
/* NAMED (Nov 20 2026, P2-3, migrations 193 and 194): posts and the social graph, in the privacy page's own words. */
/* NAMED (P3-1, Nov 20 2026): free accounts, membership, email confirmation, storage per account, members-only BizCash
   sending and the adult content rule. The lists come from lib/membership.js and lib/emailVerification.js. */
const MEMBERSHIP = require("./membership");
const ADULT_CONTENT_SENTENCE = "No sexual or explicit adult content anywhere on BizForce, including images and video.";
// NAMED (P3-1B, Nov 21 2026): BEFORE "Sending BizCash in any form (a transfer, support or a tip, a donation, or buying in the Market) is
// for members. A free account can receive BizCash once its email is confirmed." AFTER free accounts never hold, receive or send it.
const BFC_MEMBERS_SENTENCE = "BizCash in any form is for members: sending it (a transfer, support or a tip, a donation, or buying in the Market) and receiving it (tips, support, donations and sales). A free account never holds, receives or sends BizCash; a payment to a free account is refused and nothing moves.";
const BFC_NOT_FOR_MEMBERSHIP_SENTENCE = "BizCash never pays for membership. Membership is paid in US dollars only, and BizCash has no cash value.";
const IDENTITY_PRIVACY_SENTENCE = "To keep one account per inbox: your email is also stored in a compared form (lower case, without anything after a plus sign, and for Gmail without dots), which is checked when someone signs up.";
const STORAGE_PRIVACY_SENTENCE = "To keep storage fair: each file you upload is counted against your account, by where it is stored and its size, with your total, so BizForce can tell you how much you use. The counts are deleted with your account.";
function freeTerms(f) {
  const mb = function (b) { return Math.round(b / MEMBERSHIP.MB) + " MB"; };
  return [
    "A free account costs nothing and has no time limit. It includes " + MEMBERSHIP.FREE_INCLUDES.join("; ") + ".",
    "Membership is the " + f.planName + " subscription in section 3, " + money(f.price) + " per " + f.interval + ". It adds " + MEMBERSHIP.MEMBER_ADDS.join("; ") + ".",
    // NAMED (P3-1B, Nov 21 2026): the owner's final rules, in full
    "On a free account: a share post needs at least one photo (text-only posts are for members); a Need, asking for help, may be text with an optional photo, and Needs are shown to members as leads; video posts follow the same rule. You can comment only on posts by other free accounts, and you can reply in a conversation a member started with you but cannot start one. Buying by card arrives later; until then, members buy with BizCash and anyone can message the seller.",
    "Members can choose to show each public post in Google (on by default), with an optional search title and description. Only those posts can be indexed by search engines and are listed in our posts sitemap; a free account's posts, and every other post, are never indexed.",
    "You can post as soon as your account is made. Before you can post publicly, list in the Market, message a member who does not follow you, or receive BizCash, confirm your email with the link we send when you sign up (you can ask for it again in the app).",
    "Storage is counted per account across everything you upload: " + mb(MEMBERSHIP.STORAGE_FREE_BYTES) + " for a free account and " + mb(MEMBERSHIP.STORAGE_MEMBER_BYTES) + " for a member. An upload that would go over is refused, and nothing is saved. BizForce's total storage has its own limit too.",
    "Who may send BizCash, and that it never pays for membership, is in section 8."
  ];
}

/* NAMED (P3-2, Nov 21 2026): the Verified badge. The kinds, the sheet's words and the placement factor come from
   lib/verified.js (codeFacts verified*), never typed here. */
function verifiedTerms(f) {
  const L = f.verifiedLabels;
  return [
    "A small Verified badge shows next to some names. It says one of three things: " + L.member + ", for a member while their paid membership is active; " +
      L.seller + ", for a seller BizForce has checked and verified; and " + L.official + ", for BizForce's own accounts.",
    "A member's badge is added when the membership becomes active and taken away the day it ends. BizForce adds and removes the " + L.seller +
      " and " + L.official + " badges. A member who is also a verified seller keeps the " + L.seller + " badge when the membership ends.",
    "A badge is removed when the account is banned, when BizForce removes the profile under these Terms, or when BizForce takes the verification away.",
    // RANK_WEIGHT is recorded for P2-6 and no ranking uses it yet, so the factor is stated as what will apply, not what does.
    // NAMED (Nov 25 2026, H1): BEFORE "Verified accounts are shown first in suggestions of people to follow." AFTER the suggestions on an
    // empty Following tab come nearest first, then shared categories, verified first among equals (lib/homeTabs.js suggestPeople).
    "Verified accounts are shown first in suggestions of people to follow, except on an empty Following tab, where the people nearest you come first, then those who share your categories, and a verified account comes first among equals. " +
      "Local shows the newest posts near you and Market the nearest listings first, then the newest; neither is ranked yet. Once For You, Market and Local are ranked, a verified account's placement there will be raised by a factor of " + f.verifiedWeight + ".",
    "Tapping the badge says which kind it is. " + f.verifiedNotEndorsement + " BizForce does not vouch for the account, what it sells or what it says."
  ];
}
function verifiedPrivacySentence(f) {
  return "To show the Verified badge: whether your account has one, which kind (" + f.verifiedLabels.member + ", " + f.verifiedLabels.seller + " or " +
    f.verifiedLabels.official + ") and when it was given. A member's badge follows your membership, so its status is read to add or remove it.";
}
function verifiedSharingSentence(f) {
  return "Your Verified badge, if you have one, and its kind can be seen by anyone wherever your name shows. " + f.verifiedNotEndorsement;
}

/* NAMED (P3-1B, Nov 21 2026): members' Google optimisation and the posts sitemap, and what a free account's posts never are. */
const SEARCH_PRIVACY_SENTENCE = "If you are a member, each public post has Show in Google (on unless you turn it off) and an optional search title and description, which are stored with the post. Only a member's published public post with Show in Google on can be indexed by search engines: its page then carries the search title, description, first photo, your name and the date, and it is listed in our posts sitemap. A free account's posts, followers-only posts and every other post page ask search engines not to index them.";
/* NAMED (LR-4, Nov 25 2026): members' profiles and listings in search engines (lib/publicPages.js robotsFor, the switch in
   Settings, Privacy; user_preferences.show_in_google), the two sitemaps, and IndexNow (lib/indexNow.js). */
const PROFILE_SEARCH_PRIVACY_SENTENCE = "If you are a member, your profile page (bizforceai.net/@ and your handle) and your active listings can appear in search engines such as Google while Show my profile and listings in Google is on. It is on unless you turn it off in Settings, Privacy. Those pages then carry your display name, photo, bio, city and region, your listings' titles, descriptions, photos and categories, and links to the public accounts you connected, and they are listed in our profile and listing sitemaps. Turn it off and those pages ask search engines not to index them and leave the sitemaps at once; a search engine may take some time to drop a page it already holds. A free account's profile and listings, and a suspended or hidden profile, are never indexed. When a page that can be indexed changes, its public address may be sent to IndexNow, which Bing and other search engines read, so they can update it; nothing else about you is sent.";
const POSTS_PRIVACY_SENTENCE = "To run posts: the posts you make (their text, who may see them, and their photos, which are made smaller in your browser and stored in your Media Library), the members you follow and who follow you, the posts you like and save, your comments, and a 30-day tally of the days you shared each post, so a share counts once a day. Your place is added to a post only while Show my posts in Local is on.";
// NAMED (Nov 25 2026, H1, migration 207): Local, Market and Search
const HOME_PRIVACY_SENTENCE = "To run Local, Market and Search: the city you typed for Local (or a different city you choose on Local) is looked up once with OpenStreetMap's Nominatim service, which is sent only that place's text, to find the city's centre point, which is kept to about 1 km and is never your device's location; a Need's place is looked up the same way. " +
  "We keep how far Local reaches for you, a different city you chose, when you last opened Market, and the listings you like and save, which are seen by you alone. Your recent searches stay on your device only.";
const POSTS_SHARING_SENTENCE = "Your public posts, their photos, your comments and the like, comment and share counts can be seen by anyone, and a public post has its own page at bizforceai.net/p/ that others can share; a post for followers only is seen by the members who follow you. Who follows you and whom you follow can be seen by signed-in members. Your saved posts are seen by you alone, and no one is told who liked or saved a post except the post's author, who is told of likes.";
// NAMED (Nov 20 2026, P2-3): the figures come from codeFacts (lib/postRetention.js), never typed in.
function postsRetentionSentence(f) {
  return "A post or a comment that is deleted or removed is taken down at once; its text is erased " + f.postBodyDays + " days later unless a report or a copyright notice about it is still open, and a deleted post's photos are let go from it after " + f.postPhotoDays + " days (they stay in your Media Library until you delete them there). The share tally is deleted after " + f.postShareDays + " days.";
}

function moderationRetentionSentence() {
  const SF = require("./safety");
  return "Reports and the records of what was decided are deleted " + (SF.REPORT_RETENTION_DAYS / 365) + " year after the decision, and copyright notices and counter-notices " + (SF.COPYRIGHT_RETENTION_DAYS / 365) + " years after they arrive. Your blocks and mutes are kept until you undo them or delete your account.";
}

function musicTerms() {
  const music = require("./music");
  return [
    "You may upload only music you have the right to use: music you made, or music whose rights holders allow you to copy and play it this way. Uploading music you do not have the rights to breaks these Terms.",
    "Your uploads are private to you: no other member and no visitor can see, list or play them. Each file is played back only to you, through a link that expires after " + Math.round(music.SIGNED_URL_SECONDS / 60) + " minutes.",
    "Each file may be at most " + music.mb(music.FILE_MAX_BYTES) + ", and your library at most " + music.mb(music.MEMBER_TOTAL_BYTES) + " in all, in MP3, M4A, AAC, Ogg, Opus, FLAC or WAV.",
    // NAMED (Nov 20 2026, P2-2): BEFORE "If a file is reported to us as infringing someone's rights, BizForce may remove it. To
    // report one, write to the address in section 16." AFTER the notice and counter-notice process (section 7, Copyright).
    COPYRIGHT_MUSIC_SENTENCE
  ];
}
function musicPrivacySentence() {
  const music = require("./music");
  return "If you upload music, BizForce stores each file privately, with its title, artist, length, file type and size and when you added it, and your playlists; " +
    "a file is played back only to you, through a link that expires after " + Math.round(music.SIGNED_URL_SECONDS / 60) + " minutes, and no other member can see your library. " +
    "Your data download lists your tracks and playlists (not the audio files), and the files and their records are deleted with your account. " +
    "The player remembers your track, position, volume and queue in this browser, and signing out clears that.";
}

const GUIDE_PRIVACY_SENTENCE =
  "When you ask Termaximus's Guide, it sends your question with only the page you are on, which panels and tab are open, " +
  "whether an empty list or an error banner is showing, and the last 5 pages you visited; nothing typed into the page is sent, " +
  "and that list of pages stays only in this browser tab.";

/* What a typed question under "Ask about your records" sends (lib/termaximusRecords.js
   offeredSubjects and recordsUserMessage): the question, the time, and for each
   offered record only { id, kind, agent, at }. scripts/checkTermaximusRecords.js
   holds these words to that code. */
const RECORDS_PRIVACY_SENTENCE =
  "When you type a question under \"Ask about your records\", BizForce sends the AI model (Anthropic) only your question, the current time, " +
  "and for each of your own decisions and agent runs from the last 7 days, your triggers and the agent network's declared links, just its id, kind, agent and time, never its content; " +
  "that is at most one model call per question, counted within Guide mode's daily allowance, and the buttons that ask about a record send nothing to the model.";

/* ── L1 (Nov 14 2026): the architect's legal review ─────────────────────────
   scripts/checkLegalL1.js holds every sentence below to the code it describes. */
const GOOGLE_PRIVACY_URL = "https://policies.google.com/privacy";
const YOUTUBE_TERMS_URL = "https://www.youtube.com/t/terms";
const GOOGLE_USER_DATA_POLICY_URL = "https://developers.google.com/terms/api-services-user-data-policy";
const GOOGLE_PERMISSIONS_URL = "https://security.google.com/settings/security/permissions";
/* Google's Limited Use disclosure, word for word as Google asks for it. */
const LIMITED_USE_SENTENCE =
  "BizForce's use and transfer to any other app of information received from Google APIs will adhere to the Google API Services User Data Policy (" +
  GOOGLE_USER_DATA_POLICY_URL + "), including the Limited Use requirements.";
/* Terms section 7, after YOUTUBE_TERMS_SENTENCE. */
const YOUTUBE_TOS_TERMS_SENTENCE =
  "If you use BizForce's YouTube features, you agree to be bound by the YouTube Terms of Service (" + YOUTUBE_TERMS_URL + ").";
/* Terms section 3: lib/renewalEmails.js yearlyReminderTick. */
const YEARLY_REMINDER_TERMS_SENTENCE = "Each year we email you a reminder of your plan, its price and how to cancel.";
/* Terms section 15 and Privacy section 10: lib/renewalEmails.js termsChangeTick, once per member per version, not to a member who has accepted it. */
const TERMS_CHANGE_EMAIL_SENTENCE = "We also email each member who has not yet accepted the new version, once, with a link to it and a sentence on what changed.";
/* Privacy section 3: profile.html and seller.html load YouTube's player from youtube-nocookie.com and Vimeo's with dnt=1. */
const VIDEO_PLAYER_COOKIES_SENTENCE =
  "The YouTube and Vimeo video players on storefronts may set their own cookies when a video plays. BizForce loads YouTube's player from " +
  "youtube-nocookie.com and asks Vimeo not to track (dnt=1), but each player follows its own service's policy once a video plays.";
/* NAMED (Nov 30 2026, CB6, migration 214): Privacy section 3, after VIDEO_PLAYER_COOKIES_SENTENCE. The feed's video posts
   (lib/postVideos.js, scripts/bf-feed.js): a link plays in the provider's own player, made only when the post is on screen; an
   uploaded clip is made smaller on the device, stored with the post and deleted with it. */
const FEED_VIDEO_SENTENCE =
  "A video post that links YouTube or TikTok plays in that service's own player in the feed, which BizForce creates only while the post is " +
  "on your screen; YouTube's is loaded from youtube-nocookie.com, and each player follows its own service's policy once it loads. A clip you " +
  "upload to a post is usually made smaller on your device before it is sent, is stored with your post, and its files are deleted when you delete the post.";
/* NAMED (Dec 1 2026, CB7B, owner decision 5): BEFORE "A clip you upload to a post is made smaller on your device before it is sent";
   AFTER "is usually made smaller", since a small H.264 clip is sent as it is (CB7). The rest of the sentence is unchanged. */
/* Privacy section 7. True in code: no route reads Sec-GPC or DNT, because there is no sale or sharing to switch off
   (lib/yourData.js no_sale; checkLegalL1 holds the server to it). */
const DNT_GPC_SENTENCE =
  "Do Not Track and Global Privacy Control: BizForce does not sell or share your personal information or track you across other sites, " +
  "so there is nothing for these signals to switch off. A Global Privacy Control signal is treated as an opt-out of sale or sharing, which " +
  "BizForce does not do anyway: when your browser sends one (Sec-GPC: 1), nothing changes, because nothing is sold or shared.";
/* Privacy section 6. lib/backup.js emails each backup's parts to BACKUP_EMAIL_TO and keeps no other copy; no code deletes them. */
const BACKUP_RETENTION_SENTENCE =
  "When nightly backups are on, each one is encrypted and emailed to the owner's own mailbox; BizForce keeps no other copy and does not delete " +
  "them automatically, so a backup made before you delete your account still contains your data until the owner deletes that email. " +
  "Backups can be read only with the owner's key.";

/* Section 9, part A: a member's own channel (lib/googleAuth.js, lib/youtubeApi.js). */
function youtubeConnectLines(f) {
  return [
    // NAMED (Nov 17 2026, P2): BEFORE read-only access ("View your YouTube account") and upload access ("Manage your YouTube videos").
    // AFTER the one permission lib/googleAuth.js now asks for, youtube.force-ssl, and what a connection made before P2 holds.
    "What is accessed, only with your permission: your channel's name and id, the videos you approve for upload, their processing status when you ask, " +
      "and their removal when you approve it, all with one permission (Google lists it as \"See, edit, and permanently delete your YouTube videos, " +
      "ratings, comments, and captions.\"). BizForce asks for this permission and no others. A channel connected before November 17, 2026 holds " +
      "read-only and upload access instead, which cannot remove a video, so BizForce asks you to reconnect before removing one.",
    "What is stored, and for how long: your channel's name and id and the access Google grants BizForce, encrypted, while you stay connected; " +
      "BizForce reads your channel's name again from YouTube every " + days(f.youtubeChannelDays) + ", and deletes the connection if it cannot be refreshed for " +
      days(f.youtubeDataDays) + ". Each video's YouTube id and upload time are kept for " + days(f.youtubeDataDays) + " after the upload, an unfinished upload's " +
      "address at YouTube (encrypted) for at most " + days(f.youtubeDataDays) + ", and your YouTube upload and removal proposals for " + days(f.youtubeDataDays) +
      " after you file them. The access Google grants is never shown back to you or exported.",
    "How it is used: only to upload or remove the videos you approve and to show you their status. It is not used for advertising, not sold, " +
      "not used to train AI models, and not read by people except with your permission, for security, or where the law requires.",
    "Shared with: only Google and YouTube, to carry out what you approve.",
    LIMITED_USE_SENTENCE,
    "Revoking access: choose Disconnect on the Social Agent page in BizForce, or remove BizForce from your Google Account at " + GOOGLE_PERMISSIONS_URL + ". " +
      "After a disconnect, BizForce deletes the stored YouTube data within " + days(f.youtubeDisconnectDays) + "; after a removal on Google's side, within " +
      days(f.youtubeDataDays) + ".",
    "Questions: write to " + legal.CONTACT_EMAIL + "."
  ];
}

/* ── P1 (Nov 17 2026): Google's OAuth branding review ─────────────────────
   Google's review of the consent screen (app "BizForce AI"; since P2, Nov 17 2026, youtube.force-ssl alone, no openid, email or profile)
   answered that the privacy page "does not have sufficient content". Privacy now opens, right after its first paragraph, with
   one section a reviewer finds at once, stating what lib/googleAuth.js asks for and what lib/youtubeApi.js, server.js
   (/api/youtube/*), lib/yourData.js and lib/backup.js do with it. Section 9 keeps its full rules unchanged. Every figure is
   the code's (f.youtube*Days). True in code when written: no Google sign-in, no Google data in any model prompt (channel_title
   and youtube_video_id are read only by lib/youtubeApi.js, lib/memberVideos.js, lib/yourData.js and the /api/youtube routes),
   no automatic YouTube upload (autoExecuteFiledProposal serves Bluesky and Mastodon only), the YouTube connection and
   member_videos in backup.js's EXCLUDED_TABLES while agent_proposals is backed up. A privacy-only clarification: TERMS_VERSION
   is not raised (as W3 decided). scripts/checkLegalPages.js section P holds every item to the code. */
const GOOGLE_SECTION_HEADING = "How BizForce AI uses Google user data";
const GOOGLE_LIMITED_USE_BEFORE = "BizForce AI's use and transfer of information received from Google APIs to any other app will adhere to the ";
const GOOGLE_LIMITED_USE_LINK = "Google API Services User Data Policy";
const GOOGLE_LIMITED_USE_AFTER = ", including the Limited Use requirements.";
function googleUserDataSection(f) {
  const h3 = function (id, text) { return '<h3 id="' + id + '">' + esc(text) + "</h3>"; };
  return [
    h2("google-user-data", GOOGLE_SECTION_HEADING),
    p("BizForce AI uses Google user data for one feature only: Connect YouTube, which lets you upload your own videos to your own YouTube channel " +
      "from the Social Agent page. If you never connect YouTube, BizForce AI receives no Google user data about you. BizForce AI does not use Google " +
      "to sign you in, and does not ask Google for your email address, name, profile picture or contacts. Lead Radar, in section 9, reads only " +
      "public YouTube comments and never uses your Google account."),
    h3("google-data-accessed", "What Google user data BizForce AI accesses"),
    // NAMED (Nov 17 2026, P2): BEFORE youtube.readonly and youtube.upload. AFTER youtube.force-ssl alone (lib/googleAuth.js SCOPE),
    // in Google's own words, and what an older connection holds.
    p("BizForce AI asks Google for one permission, youtube.force-ssl, which Google shows as \"See, edit, and permanently delete your YouTube " +
      "videos, ratings, comments, and captions.\" BizForce AI requests no other Google permission, and uses this one only for the four things below. " +
      "It never reads or changes your ratings, comments or captions."),
    ul([
      "Your YouTube channel's id and name, read when you connect and again every " + days(f.youtubeChannelDays) + ", to show which channel is connected.",
      "Uploading the videos you choose to your channel, each only after you approve its upload.",
      "Reading the processing status of a video BizForce AI uploaded for you, when you ask.",
      "Removing a video BizForce AI uploaded for you, only when you approve that removal.",
      "If you connected YouTube before November 17, 2026, your connection holds the two permissions BizForce AI asked for then: youtube.readonly " +
        "(\"View your YouTube account.\") and youtube.upload (\"Manage your YouTube videos.\"). They allow the same reading and uploading but not " +
        "removing, so the Social Agent page asks you to reconnect before you remove a video."
    ]),
    h3("google-data-use", "How BizForce AI uses it"),
    ul([
      "Your channel's id and name are used only to show you which channel is connected, and to name that channel on the upload and removal " +
        "requests you approve.",
      "A video is uploaded only after you approve it, with the title, description, tags and privacy setting you approve. Nothing is uploaded to, " +
        "changed on or removed from YouTube without your approval.",
      "BizForce AI uses Google user data for nothing else: not for advertising, not to build a profile of you, and not to make decisions about you."
    ]),
    h3("google-data-storage", "How it is stored, protected and deleted"),
    ul([
      "What is kept: your channel's id and name, the list of permissions Google granted, the access Google grants BizForce AI (an access token " +
        "and a refresh token), and for each video uploaded through BizForce AI, its YouTube id and upload time.",
      "Protection: the tokens are encrypted by BizForce AI's own code (AES-256-GCM) before they are stored, so they are encrypted at rest; they " +
        "are used only by BizForce AI's server and are never shown to you or exported. Your YouTube connection and your video records are never " +
        "copied into BizForce AI's nightly backups. A YouTube upload or removal request you file names no channel: it records only when you " +
        "connected, and your channel is read from your connection when the request runs, so a nightly backup of your requests holds no channel " +
        "id or name. A request filed before November 17, 2026 named your channel's id; it is deleted " + days(f.youtubeDataDays) + " after you " +
        "filed it, but a copy can remain in an encrypted nightly backup made before then, as section 6 describes.",
      "How long: BizForce AI reads your channel's name again from YouTube every " + days(f.youtubeChannelDays) + ", and deletes the connection " +
        "and its tokens if it has not been refreshed for " + days(f.youtubeDataDays) + ". Each video's YouTube id and upload time are deleted " +
        days(f.youtubeDataDays) + " after the upload, and your YouTube upload and removal requests " + days(f.youtubeDataDays) + " after you file them.",
      "When you disconnect (Disconnect on the Social Agent page): BizForce AI asks Google to revoke its access, then deletes the tokens, your " +
        "channel's id and name, your videos' YouTube ids and your YouTube requests at once. A request that was running at that moment is deleted " +
        "by the next daily check, within " + days(f.youtubeDisconnectDays) + ".",
      "When you revoke access in your Google Account: Google refuses BizForce AI's next token refresh (invalid_grant). BizForce AI's daily check " +
        "then sends you one notice and deletes the same data, and in any case within " + days(f.youtubeDataDays) + " of the last successful refresh.",
      // NAMED (Nov 17 2026, P2): BEFORE "choose Disconnect before deleting your account". AFTER deletion revokes at Google itself
      // (lib/youtubeApi.js revokeForDeletion, through lib/yourData.js beforeDelete).
      "When you delete your BizForce AI account: BizForce AI first asks Google to revoke its access, as Disconnect does, then deletes the " +
        "connection, the tokens, your video records and your YouTube requests. If Google cannot be reached, the deletion still goes ahead, and you " +
        "can remove BizForce AI in your Google Account yourself."
    ]),
    h3("google-data-sharing", "Sharing"),
    ul([
      "BizForce AI does not sell Google user data.",
      "BizForce AI does not share or transfer Google user data to any third party, except as needed to provide this feature (Google and " +
        "YouTube themselves, and the providers that host BizForce AI's server and database), to keep BizForce AI and its members secure, or as " +
        "required by law.",
      "Google user data is not used for advertising, including retargeting, personalised or interest-based ads.",
      "Google user data is not used to develop, improve or train AI or machine-learning models, and none of it is sent to the AI model " +
        "BizForce AI uses.",
      "People at BizForce AI do not read Google user data, except with your permission, for security, or where the law requires."
    ]),
    h3("google-limited-use", "Limited Use"),
    "<p>" + esc(GOOGLE_LIMITED_USE_BEFORE) + link(GOOGLE_USER_DATA_POLICY_URL, GOOGLE_LIMITED_USE_LINK) + esc(GOOGLE_LIMITED_USE_AFTER) + "</p>",
    h3("google-data-links", "Google's terms, and removing access"),
    ulLinked([
      "By connecting YouTube you also agree to the YouTube Terms of Service (" + YOUTUBE_TERMS_URL + ").",
      "Google's Privacy Policy (" + GOOGLE_PRIVACY_URL + ") explains how Google itself handles your data.",
      "You can remove BizForce AI's access at any time on your Google Account's permissions page (" + GOOGLE_PERMISSIONS_URL + "), or by " +
        "choosing Disconnect on the Social Agent page."
    ]),
    "<p>Questions about how BizForce AI uses Google user data: " + mail() + ".</p>"
  ];
}

/* Escaped text, with each "(https://...)" and each bare https address in it made a link. */
function withLinks(text) {
  return esc(text).replace(/https:\/\/[A-Za-z0-9./_-]+[A-Za-z0-9/_-]/g, function (u) { return '<a href="' + u + '">' + u + "</a>"; });
}
function ulLinked(items) { return "<ul>" + items.map(function (t) { return "<li>" + withLinks(t) + "</li>"; }).join("") + "</ul>"; }

function grab(src, re, what) {
  const m = re.exec(src);
  if (!m) throw new Error("legalPages: " + what + " was not found in the code; the pages cannot be built without it");
  return m;
}

/* Every figure the pages state, read from the code. */
function codeFacts(sources) {
  sources = sources || {};
  const server = sources.server != null ? sources.server : fs.readFileSync(path.join(REPO, "server.js"), "utf8");
  const brain = sources.brain != null ? sources.brain : fs.readFileSync(path.join(REPO, "config", "brain.js"), "utf8");
  const plan = grab(server, /const PLAN_CONFIG = \{\s*all_access: \{\s*name: "([^"]+)",\s*price: (\d+(?:\.\d+)?),/, "PLAN_CONFIG.all_access");
  const interval = grab(brain, /\n\s*"\/(month|year), single \\"" \+ plan\.name/, "the billing interval");
  const yourData = require("./yourData");
  const limits = require("./bfcTransferLimits");
  return {
    planName: plan[1],
    price: Number(plan[2]),
    interval: interval[1],
    pastDueGraceDays: Number(grab(server, /\nconst PAST_DUE_GRACE_DEFAULT_DAYS = (\d+);/, "PAST_DUE_GRACE_DEFAULT_DAYS")[1]),
    welcomeBonus: Number(grab(server, /\nconst WELCOME_BONUS_BFC = (\d+);/, "WELCOME_BONUS_BFC")[1]),
    certificationCredit: Number(grab(server, /await creditWallet\(req\.user\.id, (\d+), "Certification earned: " \+ certId\);/, "the certification credit")[1]),
    certifications: require("./certificationCatalog").CERTIFICATIONS.length,
    transferMax: limits.BFC_TRANSFER_MAX_DEFAULT,
    transferDailyCap: limits.BFC_TRANSFER_DAILY_CAP_DEFAULT,
    transferHoldDays: limits.BFC_TRANSFER_HOLD_DAYS_DEFAULT,
    youtubeRetentionDays: require("./youtubeRetention").YOUTUBE_RETENTION_DAYS,
    memberLeadDays: require("./memberRadar").RETENTION_DAYS,   // NAMED (Nov 23 2026, LR-2)
    // L1 (Nov 14 2026): Google's user data rules for a connected channel (lib/youtubeApi.js), and the
    // price-change notice window (lib/renewalEmails.js).
    youtubeDataDays: require("./youtubeApi").AUTHORIZED_DATA_DAYS,
    youtubeChannelDays: require("./youtubeApi").CHANNEL_REFRESH_DAYS,
    youtubeDisconnectDays: require("./youtubeApi").DISCONNECT_PROMISE_DAYS,
    priceNoticeMinDays: require("./renewalEmails").PRICE_NOTICE_MIN_DAYS,
    priceNoticeMaxDays: require("./renewalEmails").PRICE_NOTICE_MAX_DAYS,
    // W3 (Nov 15 2026): how long Shopify's notices are kept (lib/shopifyAuth.js webhookEventsPurgeTick).
    shopifyNoticeDays: Math.round(require("./shopifyAuth").WEBHOOK_RETENTION_MS / (24 * 60 * 60 * 1000)),
    // P3-2 (Nov 21 2026): the Verified badge (lib/verified.js): its kinds, the sheet's last sentence, and the placement factor.
    verifiedLabels: Object.assign({}, require("./verified").LABELS),
    verifiedNotEndorsement: require("./verified").NOT_ENDORSEMENT,
    verifiedWeight: require("./verified").RANK_WEIGHT,
    // P2-3 (Nov 20 2026): when a deleted post's text is erased, its photos let go, and the share tally deleted (lib/postRetention.js).
    postBodyDays: require("./postRetention").BODY_PURGE_DAYS,
    postPhotoDays: require("./postRetention").PHOTO_RELEASE_DAYS,
    postShareDays: require("./postRetention").SHARE_DAYS_KEEP,
    // BizForce Market is priced in BizCash only: the refusal every listing write gives a USD price.
    marketBfcOnly: grab(server, /\nconst LISTING_BFC_ONLY_MESSAGE = "([^"]+)";/, "LISTING_BFC_ONLY_MESSAGE")[1] === "Listings are priced in BizCash only.",
    yourData: {
      described: yourData.describe(),
      thirdParties: yourData.THIRD_PARTIES.map(function (s) { return { name: s.name, for: s.for }; }),
      pageServices: yourData.PAGE_SERVICES.map(function (s) { return { name: s.name, for: s.for, hosts: s.hosts.slice() }; }),
      protections: yourData.PROTECTIONS.map(function (p) { return { key: p.key, text: p.text }; }),
      forfeit: yourData.FORFEIT_DESCRIPTION
    }
  };
}

/* ── formatting ─────────────────────────────────────────────────────────── */
function num(n) { return Number(n).toLocaleString("en-US"); }
function money(n) { return "$" + (Number.isInteger(n) ? String(n) : Number(n).toFixed(2)); }
function bfc(n) { return num(n) + " BFC"; }
function days(n) { return n + (n === 1 ? " day" : " days"); }
// "A" or "An", by the word that follows: "An All Access subscription".
function article(word) { return /^[aeiou]/i.test(String(word)) ? "An" : "A"; }
function p(text) { return "<p>" + esc(text) + "</p>"; }
function ul(items) { return "<ul>" + items.map(function (t) { return "<li>" + esc(t) + "</li>"; }).join("") + "</ul>"; }
function h2(id, text) { return '<h2 id="' + id + '">' + esc(text) + "</h2>"; }
function link(href, text) { return '<a href="' + esc(href) + '">' + esc(text) + "</a>"; }
function mail() { return '<a href="mailto:' + esc(legal.CONTACT_EMAIL) + '">' + esc(legal.CONTACT_EMAIL) + "</a>"; }
function address() { return '<p class="address">' + legal.ADDRESS_LINES.map(esc).join("<br>") + "</p>"; }

const BFC_NOTICE_TAGS = '<p class="bfc-notice" data-bfc-notice></p>\n<script src="/scripts/bf-bfc-notice.js"></script>';
const FOOTER_TAGS = '<footer class="bf-legal-footer" data-bf-legal-footer></footer>\n<script src="/scripts/bf-legal-footer.js"></script>';

function page(o) {
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="UTF-8">',
    // LANG 2026-12-26: refund.html and contact.html follow the member's language; privacy.html and terms.html stay English, the official
    // version, and never load it. BEFORE: no such script
    ...(o.path === "/refund" || o.path === "/contact" || o.path === "/refund.html" || o.path === "/contact.html" ? ['<script src="/scripts/i18n.js" data-page="' + o.path.replace(/^\/|\.html$/g, "") + '"></script>'] : []),
    '<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">',
    // SEO basics (launch item #12): a 50–60 character title, a 140–160 character description, the canonical
    // address Netlify serves the page at (the one sitemap-pages.xml lists), and Open Graph tags.
    "<title>" + esc(o.headTitle) + "</title>",
    '<meta name="description" content="' + esc(o.description) + '">',
    '<link rel="canonical" href="https://bizforceai.net' + esc(o.path) + '">',
    '<meta property="og:type" content="article">',
    '<meta property="og:site_name" content="BizForce AI">',
    '<meta property="og:title" content="' + esc(o.headTitle) + '">',
    '<meta property="og:description" content="' + esc(o.description) + '">',
    '<meta property="og:url" content="https://bizforceai.net' + esc(o.path) + '">',
    '<meta name="theme-color" content="#070b18">',
    '<link rel="icon" type="image/png" sizes="32x32" href="/icons/favicon-32.png">',
    "<!--",
    "  BUILT, NOT WRITTEN. This page is generated by the backend's",
    "  scripts/buildLegalPages.js from lib/legal.js and the code it describes",
    "  (lib/legalPages.js names each source). Do not edit it here: change the",
    "  backend and rebuild. scripts/checkLegalPages.js fails when this file",
    "  differs from what the backend builds.",
    "-->",
    "<style>",
    "  *, *::before, *::after { box-sizing: border-box; }",
    "  html, body { margin: 0; min-height: 100%; font-family: system-ui, -apple-system, \"Segoe UI\", Arial, sans-serif; color: #e8e8ff; background: #070b18; }",
    "  body { -webkit-text-size-adjust: 100%; }",
    "  .page { max-width: 860px; margin: 0 auto; padding: 28px 16px 40px; }",
    "  a { color: #22d3ee; }",
    "  .back { display: inline-block; margin-bottom: 18px; font-weight: 600; text-decoration: none; }",
    "  h1 { font-size: 2rem; margin: 0 0 8px; }",
    "  h2 { font-size: 1.3rem; margin: 36px 0 10px; color: #fff; }",
    "  p, li { line-height: 1.65; color: #c3c9e6; }",
    "  .updated { color: #8e98c2; font-size: .92rem; margin: 0 0 20px; }",
    "  .lede { font-size: 1.05rem; color: #aab3d8; }",
    "  .card { background: rgba(255,255,255,.04); border: 1px solid rgba(0,229,255,.14); border-radius: 14px; padding: 16px 20px; margin: 14px 0; }",
    "  .renewal { border: 2px solid #22d3ee; background: rgba(34,211,238,.08); }",
    "  .renewal p { color: #e8e8ff; font-size: 1.02rem; }",
    "  .address { margin: 8px 0; color: #e8e8ff; }",
    "  .toc { columns: 2; column-gap: 28px; padding-left: 18px; }",
    "  @media (max-width: 560px) { .toc { columns: 1; } }",
    // NAMED (LR-4, Nov 25 2026): on a phone a long address (the two Google links in the Privacy Policy, 405 px) wraps instead of
    // making the page scroll sideways; a word that fits is never broken, so the rest of every page reads as before.
    "  @media (max-width: 760px) { p, li, .card { overflow-wrap: anywhere; } }",
    "</style>",
    '<style id="bf-scrollbars">',
    SCROLLBARS,
    "</style>",
    // NAMED (Nov 19 2026, PH1): the phone layout; every rule is inside @media (max-width: 760px), so the desktop is unchanged.
    '<link rel="stylesheet" href="/css/bf-phone.css">',
    "</head>",
    "<body>",
    '<div class="page">',
    '  <a class="back" href="/">&larr; BizForce AI</a>',
    "  <h1>" + esc(o.title) + "</h1>",
    '  <p class="updated">' + esc(legal.TERMS_UPDATED) + " &middot; Version " + esc(legal.TERMS_VERSION) + "</p>",
    o.body.filter(Boolean).map(function (line) { return "  " + line; }).join("\n"),
    "</div>",
    FOOTER_TAGS,
    "</body>",
    "</html>",
    ""
  ].join("\n");
}

/* ── the Terms of Service ───────────────────────────────────────────────── */
function terms(f) {
  const per = f.interval;
  const priceLine = money(f.price) + " per " + per;
  const body = [
    '<p class="lede">These Terms are the agreement between you and ' + esc(legal.OPERATOR) + " for using BizForce AI. Please read them; by creating an account you agree to them and to the " + link(legal.PAGES.privacy, "Privacy Policy") + ".</p>",
    '<ol class="toc"><li><a href="#who">Who we are</a></li><li><a href="#eligibility">Who can use BizForce</a></li><li><a href="#subscription">The subscription and automatic renewal</a></li><li><a href="#refunds">Refunds</a></li><li><a href="#use">Acceptable use</a></li><li><a href="#ai">AI output</a></li><li><a href="#content">Your content</a></li><li><a href="#bizcash">BizForce Market and the BizCash Member Trade Agreement</a></li><li><a href="#termination">Suspension and termination</a></li><li><a href="#data">Your data and deleting your account</a></li><li><a href="#disclaimers">Disclaimers</a></li><li><a href="#liability">Limitation of liability</a></li><li><a href="#indemnity">Indemnity</a></li><li><a href="#disputes">Disputes and governing law</a></li><li><a href="#changes">Changes to these Terms</a></li><li><a href="#contact">Contact</a></li></ol>',

    h2("who", "1. Who we are"),
    p(legal.OPERATOR + " (" + legal.OPERATOR_NOTE + "; \"BizForce\", \"we\", \"us\") runs BizForce AI at bizforceai.net. Our mailing address is:"),
    address(),
    "<p>You can reach us at " + mail() + ".</p>",

    h2("eligibility", "2. Who can use BizForce"),
    ul([
      "You must be " + legal.MINIMUM_AGE + " or older. Nobody under " + legal.MINIMUM_AGE + " may create an account.",
      "One account per person. Do not create accounts for someone else without their permission, or more than one account for yourself.",
      "Give accurate details when you sign up, and keep your password to yourself. You are responsible for what happens under your account.",
      "If you use BizForce for a business, you confirm you are allowed to accept these Terms for it."
    ]),

    h2("subscription", "3. The subscription and automatic renewal"),
    '<div class="card renewal">',
    "<p><strong>" + esc(f.planName + " costs " + priceLine + ". Your subscription renews automatically every " + per + ", and your card is charged " + money(f.price) + " at the start of each new " + per + ", until you cancel.") + "</strong></p>",
    "<p><strong>" + esc("You can cancel online at any time: sign in, open Billing, and choose \"Manage / Cancel Subscription\". Cancelling stops the next renewal. You keep access until the end of the " + per + " you have already paid for, and you are not charged again.") + "</strong></p>",
    // Worded apart from lib/legal.js REFUND_POLICY, which section 4 lists, so
    // the page does not say the same sentence twice.
    "<p><strong>" + esc("No partial or prorated refunds, as section 4 sets out.") + "</strong> " + link(legal.PAGES.refund, "Refund policy") + "</p>",
    "</div>",
    ul([
      "Prices are in US dollars. Payment is handled by Stripe; BizForce never sees or stores your card number.",
      "A promotion code entered at checkout can lower the price, as shown at checkout before you pay.",
      "If a renewal payment fails, Stripe tries your card again. You keep access for up to " + days(f.pastDueGraceDays) + " from the day the payment was due while it does. If the payment still has not gone through after " + days(f.pastDueGraceDays) + ", access pauses until you update your card on Billing. Your data stays yours and you can still download it, see Billing and cancel.",
      // NAMED (Nov 14 2026, L1): BEFORE "If we change the price, we will tell you before the new price applies to your subscription,
      // and you can cancel before then." AFTER the window POST /api/admin/price-change-notice enforces, and the yearly reminder.
      "If we raise the price, we will email you " + f.priceNoticeMinDays + " to " + f.priceNoticeMaxDays + " days before the new price applies, with how to cancel, and you can cancel before then.",
      YEARLY_REMINDER_TERMS_SENTENCE
    ]),
    // NAMED (P3-1, Nov 20 2026): free accounts and membership
    '<h3 id="free">Free accounts and membership</h3>',
    ul(freeTerms(f)),
    // NAMED (P3-2, Nov 21 2026): the Verified badge
    '<h3 id="verified">The Verified badge</h3>',
    ul(verifiedTerms(f)),

    h2("refunds", "4. Refunds"),
    ul(legal.REFUND_POLICY),
    "<p>The full policy, with how to cancel, is on the " + link(legal.PAGES.refund, "Refunds page") + ". If the law where you live gives you a right to a refund, nothing here takes it away.</p>",

    h2("use", "5. Acceptable use"),
    p("Use BizForce only for lawful purposes. You may not use it to:"),
    ul([
      "publish, send or store anything unlawful, defamatory, harassing, hateful or sexually exploitative, or that infringes someone else's rights;",
      "say or imply that a product diagnoses, treats, cures, prevents or reverses any disease, or name a medical condition as something a product is for. BizForce's agents refuse these claims, and you may not try to get around that;",
      "make false or misleading claims about products, prices, results or endorsements;",
      "send email or text messages to people who have not agreed to receive them, or keep sending after someone asks you to stop;",
      "pretend to be someone else, or misrepresent your connection to a person or business;",
      "upload malware, probe or break BizForce's security, or get around its limits;",
      "copy, scrape or resell the service, or use it to build a competing one;",
      "use BizCash, the marketplace or trades for fraud, money laundering or anything else unlawful;",
      // NAMED (Nov 20 2026, P2-2): the prohibited list, other people's information, and minors
      prohibitedSentence(),
      CONTACT_RULE_SENTENCE,
      MINOR_RULE_SENTENCE,
      ADULT_CONTENT_SENTENCE   // NAMED (P3-1, Nov 20 2026)
    ]),
    // NAMED (Nov 20 2026, P2-2): BEFORE "We may remove content that breaks these rules."
    p("We may hide or remove content that breaks these rules, and suspend or close the account that posted it. Section 7 (Posts and community) says how."),

    h2("ai", "6. AI output"),
    ul([
      "BizForce's agents generate text and plans with artificial intelligence. AI output can be wrong, out of date or incomplete.",
      "Review everything before you use it, publish it or send it. You are responsible for what you choose to use.",
      "Nothing BizForce produces is legal, medical, tax or financial advice. Ask a qualified professional for that.",
      "The compliance and claims tools flag risks they can recognise. A clean result is not approval by any regulator, advertising platform or marketplace, and does not mean content is lawful."
    ]),

    h2("content", "7. Your content"),
    // NAMED (Nov 14 2026, L1): ulLinked, so the YouTube Terms address is a link; every other item renders as ul did.
    ulLinked([
      "You own what you put into BizForce: your business details, files, listings, messages and the work you ask the agents for.",
      "You give BizForce only the permission it needs to run the service for you: to store your content, process it (including sending it to our AI provider to produce what you asked for), and show it where you choose to publish it, such as your public profile, storefront, listings or blog.",
      "That permission ends when you delete the content or your account, except for records other members rely on, as the " + "Your data page lists.",
      "You confirm you have the rights to what you upload.",
      BLUESKY_TERMS_SENTENCE,
      MASTODON_TERMS_SENTENCE,
      MAILBOX_TERMS_SENTENCE,
      MAILBOX_REPLY_TERMS_SENTENCE,
      YOUTUBE_TERMS_SENTENCE,
      YOUTUBE_TOS_TERMS_SENTENCE,
      TIKTOK_TERMS_SENTENCE,
      INSTAGRAM_TERMS_SENTENCE,
      FACEBOOK_TERMS_SENTENCE
    ]),
    '<h3 id="music">Your music</h3>',
    ul(musicTerms()),
    // NAMED (Nov 20 2026, P2-2): community rules, reports, blocks, moderation, and the copyright process
    '<h3 id="community">Posts and community</h3>',
    ul(communityTerms()),
    '<h3 id="copyright">Copyright: notices and counter-notices</h3>',
    ulLinked(copyrightTerms()),

    h2("bizcash", "8. BizForce Market and the BizCash Member Trade Agreement"),
    p("BizForce Market lets members trade with each other: buying and selling listings, sending BizCash, and donating to campaigns. These rules apply to every trade."),
    p(CAMPAIGN_TERMS_SENTENCE),
    p(MEDIA_TERMS_SENTENCE),
    p(CARD_LEADS_TERMS_SENTENCE),
    p(STORE_TERMS_SENTENCE),
    f.marketBfcOnly ? p("BizForce Market trades are in BizCash only. Every listing is priced and bought in BFC, and BizForce processes no member-to-member payments in US dollars.") : "",
    ul([
      "BizCash (BFC) is a closed-loop, in-app trade credit for member trades on BizForceAI.",
      "BFC has no cash value. It cannot be bought, sold, exchanged or withdrawn for money, and it is not a currency, a deposit or an investment. It earns no interest.",
      // NAMED (P3-1C, Nov 21 2026): BEFORE "a one-time welcome bonus of ... when an account's subscription first becomes active (once per account)".
      "BizForce issues BFC in two ways today: a one-time member welcome of " + bfc(f.welcomeBonus) + " when an account becomes a member (once per account, even if it leaves and joins again; an account that kept an earlier signup grant has had its one; a free account whose signup grant was removed receives the member welcome when it joins), and " + bfc(f.certificationCredit) + " for each certification earned while the account has an active subscription (once per certification; there are " + f.certifications + "). Using the platform earns nothing else.",
      MEMBERSHIP.MEMBER_BFC_SENTENCE,   // NAMED (P3-1C, Nov 21 2026)
      BFC_MEMBERS_SENTENCE,   // NAMED (P3-1, Nov 20 2026)
      BFC_NOT_FOR_MEMBERSHIP_SENTENCE,
      "Sending BFC to another member: one transfer can move at most " + bfc(f.transferMax) + "; an account can send at most " + bfc(f.transferDailyCap) + " in any rolling 24 hours; and a new account cannot send BFC until " + days(f.transferHoldDays) + " after it was created. You send by username, after confirming the member it finds. Marketplace purchases and campaign donations are priced by the listing or chosen by the donor and are not subject to these transfer limits.",
      "Trades are between members. BizForce records every trade (see Trades on your Wallet: a list, a CSV download and a yearly statement) but is not a party to the goods or services traded and does not guarantee them. Settle any disagreement about a trade with the other member.",
      "Bartered goods and services can count as income for tax purposes. Ask a tax professional how this applies to you.",
      "BizForce may change the BFC rules, amounts, limits or availability, or end BFC, with notice under section 15.",
      "If you delete your account, your BFC balance is forfeited and recorded in the ledger as \"" + f.yourData.forfeit + "\". It has no cash value, so nothing is paid out. A listing another member bought stays available to them."
    ]),
    BFC_NOTICE_TAGS,
    '<h3 id="support">Member support</h3>',
    ul(MEMBER_SUPPORT_TERMS),

    h2("termination", "9. Suspension and termination"),
    ul([
      "We may suspend or close an account that breaks these Terms, puts other members or BizForce at risk, or is used unlawfully. Where we can, we will tell you why.",
      "You can stop using BizForce at any time. To close your account, cancel any subscription on Billing, then delete the account on the " + "Your data page.",
      "Sections 6, 7, 8 (on trades already made), 11, 12, 13 and 14 continue after an account ends."
    ]),

    h2("data", "10. Your data and deleting your account"),
    "<p>The " + link(legal.PAGES.privacy, "Privacy Policy") + " explains what we collect and why. On the " + link(legal.PAGES.yourData, "Your data") + " page you can see what is stored, download all of it, and delete your account.</p>",

    h2("disclaimers", "11. Disclaimers"),
    p("BizForce is provided \"as is\" and \"as available\". To the fullest extent the law allows, we make no warranties, express or implied, including that the service will be uninterrupted or error-free, that AI output will be accurate, or that using BizForce will bring any particular business result."),

    h2("liability", "12. Limitation of liability"),
    p("To the fullest extent the law allows, BizForce is not liable for indirect, incidental, special, consequential or punitive damages, or for lost profits, revenue or data. Our total liability for any claim about BizForce is limited to the amount you paid us in the 12 months before the claim. Some places do not allow these limits, so they may not all apply to you."),

    h2("indemnity", "13. Indemnity"),
    p("You agree to defend and compensate BizForce for claims, losses and costs (including reasonable legal fees) that come from your content, your trades with other members, or your breaking these Terms or the law."),

    h2("disputes", "14. Disputes and governing law"),
    p("These Terms are governed by the laws of the State of " + legal.GOVERNING_STATE + ", USA, without regard to its conflict-of-laws rules. If you have a problem, write to us first and give us 30 days to try to put it right. Any dispute that remains will be decided by the state or federal courts located in " + legal.GOVERNING_STATE + ", and you and BizForce agree to their jurisdiction. Nothing here limits rights you have under the consumer laws where you live."),

    h2("changes", "15. Changes to these Terms"),
    // NAMED (Nov 14 2026, L1): the terms-change email (lib/renewalEmails.js termsChangeTick) is added to the notice.
    p("We may update these Terms. The date at the top shows the version in force. When we update them, signed-in members see a notice, \"We've updated our Terms\", with a link to the new version and a button to accept it; the notice never blocks your data or Billing. " + TERMS_CHANGE_EMAIL_SENTENCE + " If you do not agree to the new Terms, you can cancel and delete your account; changes do not apply to a " + per + " you have already paid for."),

    h2("contact", "16. Contact"),
    "<p>Write to " + mail() + ", or by post to:</p>",
    address(),
    "<p>More on the " + link(legal.PAGES.contact, "Contact page") + ".</p>"
  ];
  return page({
    title: "Terms of Service",
    headTitle: "Terms of Service — BizForce AI subscription and BizCash",
    path: legal.PAGES.terms,
    description: "BizForce AI terms: the " + money(f.price) + " per " + per + " subscription and its automatic renewal, refunds, acceptable use, AI output, and the BizCash Member Trade Agreement.",
    body: body
  });
}

/* ── the Privacy Policy ─────────────────────────────────────────────────── */
function privacy(f) {
  const yd = f.yourData;
  const protections = yd.protections.filter(function (x) { return x.key !== "no_sale"; });
  const noSale = (yd.protections.find(function (x) { return x.key === "no_sale"; }) || {}).text || "";
  const groups = yd.described.groups.filter(function (g) { return g.items.length; });
  /* What is kept after deletion. Section 1 already lists each item's full
     description, so here each is named by its first phrase, and the closing
     "You are shown as a deleted member." is said once after the list rather
     than on every line. */
  const SHOWN_DELETED = " You are shown as a deleted member.";
  const kept = [];
  let shownDeleted = false;
  groups.forEach(function (g) {
    g.items.forEach(function (it) {
      if (it.onDelete === "delete") return;
      let text = it.onDeleteText;
      if (text.slice(-SHOWN_DELETED.length) === SHOWN_DELETED) { text = text.slice(0, -SHOWN_DELETED.length); shownDeleted = true; }
      kept.push(it.what.split(/[:.]/)[0] + ": " + text);
    });
  });
  const body = [
    '<p class="lede">What BizForce AI collects about you, why, where it goes, how it is protected, and the choices you have. ' + esc(legal.OPERATOR) + " (" + esc(legal.OPERATOR_NOTE) + ") runs BizForce AI and is responsible for your data.</p>",

    // NAMED (Nov 17 2026, P1): BEFORE section 1 came straight after the first paragraph. AFTER Google's user data section comes first.
  ].concat(googleUserDataSection(f), [

    h2("collect", "1. What we collect"),
    "<p>This list is drawn from the same description as the " + link(legal.PAGES.yourData, "Your data") + " page, which BizForce's own download and delete run from, so the two cannot differ.</p>",
    groups.map(function (g) {
      return '<div class="card"><p><strong>' + esc(g.title) + "</strong></p>" + ul(g.items.map(function (it) { return it.what; })) + "</div>";
    }).join("\n  "),
    BFC_NOTICE_TAGS,

    h2("use", "2. How we use it"),
    ul([
      "To run the service you ask for: your agents, storefront, listings, wallet and trades, messages, outreach and documents.",
      LEARNING_PRIVACY_SENTENCE,
      BLUESKY_PRIVACY_SENTENCE,
      BLUESKY_MENTIONS_PRIVACY_SENTENCE,
      MASTODON_PRIVACY_SENTENCE,
      SOCIAL_MEDIA_PRIVACY_SENTENCE,
      YOUTUBE_PRIVACY_SENTENCE,
      TIKTOK_PRIVACY_SENTENCE,
      INSTAGRAM_PRIVACY_SENTENCE,
      FACEBOOK_PRIVACY_SENTENCE,
      MAILBOX_PRIVACY_SENTENCE,
      MAILBOX_REPLY_PRIVACY_SENTENCE,
      STORE_PRIVACY_SENTENCE,
      musicPrivacySentence(),
      SAFETY_PRIVACY_SENTENCE,   // NAMED (Nov 20 2026, P2-2)
      POSTS_PRIVACY_SENTENCE,   // NAMED (Nov 20 2026, P2-3)
      HOME_PRIVACY_SENTENCE,   // NAMED (Nov 25 2026, H1)
      SEARCH_PRIVACY_SENTENCE,   // NAMED (P3-1B, Nov 21 2026)
      PROFILE_SEARCH_PRIVACY_SENTENCE,   // NAMED (LR-4, Nov 25 2026)
      IDENTITY_PRIVACY_SENTENCE,   // NAMED (P3-1, Nov 20 2026)
      STORAGE_PRIVACY_SENTENCE,
      verifiedPrivacySentence(f),   // NAMED (P3-2, Nov 21 2026)
      "To bill your subscription, through Stripe.",
      "To email you about your account: confirming your address, resetting your password, and similar messages you need. Marketing email goes only to people who confirmed they want it, and every one has an unsubscribe link.",
      "To keep BizForce safe: rate limits, spotting abuse, and enforcing the Terms.",
      "To keep the records money and trades need, such as the wallet ledger other members' records depend on."
    ]),

    h2("share", "3. Who it goes to"),
    // noSale opens with "We do not sell your data", so the sale is stated once.
    p("We do not share your personal information for advertising."),
    p(noSale),
    p("The services BizForce sends your data to:"),
    ul(yd.thirdParties.map(function (s) { return s.name + ": " + s.for + "."; })),
    p("The services some pages have your browser fetch files from:"),
    ul(yd.pageServices.map(function (s) { return s.name + ": " + s.for + "."; })),
    p(VIDEO_PLAYER_COOKIES_SENTENCE),
    p(FEED_VIDEO_SENTENCE),   // NAMED (Nov 30 2026, CB6)
    ul([
      "Other members see what you choose to publish: your public profile, storefront, listings, blog posts and username.",
      SUPPORT_PRIVACY_SENTENCE,
      CAMPAIGN_PRIVACY_SENTENCE,
      MEDIA_PRIVACY_SENTENCE,
      CARD_VISITS_PRIVACY_SENTENCE,
      CARD_WALLET_PRIVACY_SENTENCE,
      CARD_LEADS_PRIVACY_SENTENCE,
      REPORTER_PRIVACY_SENTENCE,   // NAMED (Nov 20 2026, P2-2)
      POSTS_SHARING_SENTENCE,   // NAMED (Nov 20 2026, P2-3)
      verifiedSharingSentence(f),   // NAMED (P3-2, Nov 21 2026)
      "We disclose data when the law requires it, or to protect members or BizForce from fraud or harm."
    ]),

    h2("protect", "4. How it is protected"),
    p("Exactly as the Your data page states it:"),
    ul(protections.map(function (x) { return x.text; })),

    h2("device", "5. On your device"),
    ul([
      "BizForce keeps your sign-in in your browser's own storage, and sets no cookies of its own. Signing out clears every BizForce key that belongs to you from this browser.",
      "Some preferences stay on the device after sign-out, such as the editor's colours and where panels sit; they hold nothing about your account.",
      GUIDE_PRIVACY_SENTENCE,
      RECORDS_PRIVACY_SENTENCE
    ].concat(yd.described.deviceCopy.lines)),

    h2("retention", "6. How long we keep it, and deleting it"),
    ul([
      "We keep your data while your account exists, so the service can work.",
      "You can download all of it, or delete your account, at any time on the Your data page."
    ].concat(yd.described.deleteNotes)),
    p("Some records are kept after an account is deleted, because other members' records depend on them or the law expects them:"),
    ul(kept),
    shownDeleted ? p("On the records that show who took part, you are shown as a deleted member.") : "",
    // NAMED (Nov 14 2026, L1): BEFORE "Encrypted nightly backups made before you delete your account still contain your data until they
    // are deleted; they can be read only with the owner's key." AFTER the real retention, lib/backup.js's (BACKUP_RETENTION_SENTENCE).
    // NAMED (Nov 23 2026, LR-2): BEFORE the YouTube comments only. AFTER also a member's other leads (lib/memberRadar.js RETENTION_DAYS).
    p(BACKUP_RETENTION_SENTENCE + " Lead Radar's YouTube comments are deleted after " + days(f.youtubeRetentionDays) + ", your other Lead Radar leads " + days(f.memberLeadDays) +
      " after they were found unless you saved, replied to or won them, and your own YouTube connection's data as section 9 sets out."),
    // NAMED (Nov 15 2026, W3): how long Shopify's notices are kept, and what a data request holds.
    p(shopifyNoticesPrivacySentence(f.shopifyNoticeDays)),
    p(moderationRetentionSentence()),   // NAMED (Nov 20 2026, P2-2)
    p(postsRetentionSentence(f)),   // NAMED (Nov 20 2026, P2-3)

    h2("rights", "7. Your privacy rights, including in California"),
    p("Whoever you are, you can:"),
    ul([
      "Know what we hold: the Your data page lists it, and its download gives you all of it.",
      "Delete it: delete your account on the Your data page.",
      "Correct it: edit your profile and settings, or write to us.",
      "Opt out of the sale or sharing of your personal information. None occurs: we do not sell or share it.",
      "Use these rights without being treated differently for it."
    ]),
    p(DNT_GPC_SENTENCE),
    "<p>California residents have these rights under the California Consumer Privacy Act. To make a request we cannot handle through the Your data page, email " + mail() + " from the address on your account, with \"Privacy request\" in the subject. We may ask you to confirm it is you, and we answer within 45 days. An authorised agent can make a request for you with your signed permission.</p>",

    h2("children", "8. Children"),
    p("BizForce is not for anyone under " + legal.MINIMUM_AGE + ", and nobody under " + legal.MINIMUM_AGE + " may create an account. If we learn an account belongs to someone under " + legal.MINIMUM_AGE + ", we will close it and delete its data."),

    /* NAMED (Nov 14 2026, L1): BEFORE "9. YouTube", Lead Radar only. AFTER "9. Google and YouTube" in two parts: A, a member's
       own channel (youtubeConnectLines, with Google's Limited Use sentence), and B, Lead Radar, unchanged but for the false sentence
       "BizForce does not sign in to anyone's YouTube or Google account", now "Lead Radar does not use any member's YouTube or Google account." */
    h2("youtube", "9. Google and YouTube"),
    '<h3 id="youtube-connect">Connect YouTube (your own channel)</h3>',
    "<p>" + withLinks("BizForce uses YouTube API Services. When you connect your YouTube channel, Google's Privacy Policy (" + GOOGLE_PRIVACY_URL + ") also applies to the data Google holds.") + "</p>",
    ulLinked(youtubeConnectLines(f)),
    '<h3 id="youtube-radar">Lead Radar (public YouTube comments)</h3>',
    // Part B no longer repeats "BizForce uses YouTube API Services.", which part A states (checkLegalPages A5: no sentence twice).
    '<p>By using the YouTube section of Lead Radar you agree to the <a href="https://www.youtube.com/t/terms">YouTube Terms of Service</a>, and YouTube data is handled under the <a href="https://policies.google.com/privacy">Google Privacy Policy</a>.</p>',
    ul([
      "What is accessed: public YouTube videos found by searching the words in a member's own Lead Radar Fingerprint, when that member turns YouTube on, and the public comments under them: the comment text, the commenter's public display name, the video's link and the comment's time. No member's data is sent to YouTube, and Lead Radar does not use any member's YouTube or Google account.",
      "What is stored: those public comments, as that member's own leads, marked as YouTube comments.",
      "How long: at most " + days(f.youtubeRetentionDays) + ". Older YouTube comments are deleted automatically every day.",
      "Not combined: YouTube comments are marked as YouTube comments wherever they are shown. They are not scored by AI, not replied to, not counted in demand figures, and not combined with data from any other source."
    ]),

    h2("changes", "10. Changes to this policy"),
    // NAMED (Nov 14 2026, L1): and the terms-change email.
    p("When we change this policy, the date at the top changes, and signed-in members see a notice with a link to it. " + TERMS_CHANGE_EMAIL_SENTENCE),

    h2("contact", "11. Contact"),
    "<p>Questions or requests: " + mail() + ". By post:</p>",
    address()
  ]);
  return page({
    title: "Privacy Policy",
    headTitle: "Privacy Policy — what BizForce AI collects, and your rights",
    path: legal.PAGES.privacy,
    description: "What BizForce AI collects, why, which services receive it, how it is protected and kept, your privacy rights including in California, and YouTube data.",
    body: body
  });
}

/* ── Refunds ────────────────────────────────────────────────────────────── */
function refund(f) {
  const per = f.interval;
  const body = [
    '<p class="lede">The short version: cancel any time, keep what you paid for, and no partial refunds.</p>',
    h2("policy", "The policy"),
    ul(legal.REFUND_POLICY),
    p(article(f.planName) + " " + f.planName + " subscription is " + money(f.price) + " per " + per + " and renews automatically until you cancel. Cancelling stops the next renewal; it does not end the " + per + " you are in, so you keep access to its end and are not charged again."),
    h2("cancel", "How to cancel"),
    "<ol><li>Sign in and open " + link("/billing.html", "Billing") + ".</li><li>Choose \"Manage / Cancel Subscription\". This opens Stripe's secure billing page for your account.</li><li>Choose to cancel, and confirm.</li></ol>",
    p("Billing then shows that your subscription will not renew, with the date your access ends."),
    h2("errors", "If something looks wrong"),
    "<p>If you think you were charged in error, write to " + mail() + " with the email address on your account and the date of the charge. If the law where you live gives you a right to a refund, this policy does not take it away.</p>",
    "<p>The full terms are in the " + link(legal.PAGES.terms, "Terms of Service") + ".</p>"
  ];
  return page({
    title: "Refunds",
    headTitle: "Refund Policy — cancel BizForce AI online, keep paid access",
    path: legal.PAGES.refund,
    description: "BizForce AI refund policy: cancel any time online on Billing, keep access to the end of the period you paid for, no partial or prorated refunds.",
    body: body
  });
}

/* ── Contact ────────────────────────────────────────────────────────────── */
function contact() {
  const body = [
    '<p class="lede">How to reach BizForce AI.</p>',
    h2("email", "Email"),
    "<p>" + mail() + "</p>",
    h2("post", "Postal address"),
    address(),
    h2("what", "What to write"),
    '<div class="card"><p><strong>Billing</strong></p>' + ul([
      "The email address on your account, the date of the charge, and what looks wrong.",
      "To cancel, you do not need to write: use Billing, as the Refunds page explains."
    ]) + "</div>",
    '<div class="card"><p><strong>Your data</strong></p>' + ul([
      "Most requests take a moment on the Your data page: see what is stored, download it, or delete your account.",
      "For anything else, write from the address on your account with \"Privacy request\" in the subject, and say what you want: to know, correct or delete."
    ]) + "</div>",
    '<div class="card"><p><strong>Reporting abuse</strong></p>' + ul([
      "The link to the page, listing or profile, or the member's username.",
      "What happened and when, with screenshots if you have them.",
      "Put \"Abuse report\" in the subject."
    ]) + "</div>",
    "<p>See also the " + link(legal.PAGES.terms, "Terms of Service") + ", the " + link(legal.PAGES.privacy, "Privacy Policy") + " and " + link(legal.PAGES.refund, "Refunds") + ".</p>"
  ];
  return page({
    title: "Contact",
    headTitle: "Contact BizForce AI — email, postal address, data requests",
    path: legal.PAGES.contact,
    description: "How to contact BizForce AI by email or post, and what to include for billing questions, data requests, account deletion help and abuse reports.",
    body: body
  });
}

/* The four pages, by their frontend file names. */
function buildLegalPages(facts) {
  facts = facts || codeFacts();
  return {
    "terms.html": terms(facts),
    "privacy.html": privacy(facts),
    "refund.html": refund(facts),
    "contact.html": contact(facts)
  };
}

module.exports = { SCROLLBARS, codeFacts, buildLegalPages, money, bfc, num, GUIDE_PRIVACY_SENTENCE, RECORDS_PRIVACY_SENTENCE, MEMBER_SUPPORT_TERMS, SUPPORT_PRIVACY_SENTENCE, LEARNING_PRIVACY_SENTENCE,
  BLUESKY_PRIVACY_SENTENCE, BLUESKY_MENTIONS_PRIVACY_SENTENCE, BLUESKY_TERMS_SENTENCE, STORE_PRIVACY_SENTENCE, musicTerms, musicPrivacySentence,
  MASTODON_PRIVACY_SENTENCE, MASTODON_TERMS_SENTENCE, CAMPAIGN_PRIVACY_SENTENCE, CAMPAIGN_TERMS_SENTENCE,
  MEDIA_PRIVACY_SENTENCE, MEDIA_TERMS_SENTENCE, SOCIAL_MEDIA_PRIVACY_SENTENCE, MAILBOX_PRIVACY_SENTENCE, MAILBOX_TERMS_SENTENCE,
  MAILBOX_REPLY_PRIVACY_SENTENCE, MAILBOX_REPLY_TERMS_SENTENCE, CARD_VISITS_PRIVACY_SENTENCE, CARD_WALLET_PRIVACY_SENTENCE, CARD_LEADS_PRIVACY_SENTENCE, CARD_LEADS_TERMS_SENTENCE,
  STORE_TERMS_SENTENCE, YOUTUBE_PRIVACY_SENTENCE, YOUTUBE_TERMS_SENTENCE, TIKTOK_PRIVACY_SENTENCE, TIKTOK_TERMS_SENTENCE,
  INSTAGRAM_PRIVACY_SENTENCE, INSTAGRAM_TERMS_SENTENCE, FACEBOOK_PRIVACY_SENTENCE, FACEBOOK_TERMS_SENTENCE,
  GOOGLE_PRIVACY_URL, YOUTUBE_TERMS_URL, GOOGLE_USER_DATA_POLICY_URL, GOOGLE_PERMISSIONS_URL, LIMITED_USE_SENTENCE, YOUTUBE_TOS_TERMS_SENTENCE,
  YEARLY_REMINDER_TERMS_SENTENCE, TERMS_CHANGE_EMAIL_SENTENCE, VIDEO_PLAYER_COOKIES_SENTENCE, FEED_VIDEO_SENTENCE, DNT_GPC_SENTENCE, BACKUP_RETENTION_SENTENCE,
  shopifyNoticesPrivacySentence, youtubeConnectLines, withLinks,
  GOOGLE_SECTION_HEADING, GOOGLE_LIMITED_USE_BEFORE, GOOGLE_LIMITED_USE_LINK, GOOGLE_LIMITED_USE_AFTER, googleUserDataSection };
