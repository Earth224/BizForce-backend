"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   browserCheckPhone — every member page on a phone, IN A REAL BROWSER (PH1,
   Nov 19 2026). The owner runs BizForce as an installed phone app (about 390
   px wide). This runs the installed Chrome, headless, over the Chrome DevTools
   Protocol (Node's own WebSocket and child_process; no package), the same way
   as scripts/browserCheckSocial.js.

   The frontend is served from disk on 127.0.0.1. Requests to the API host are
   answered from the fixtures below (browserCheckDashboard's, browserCheckAgents'
   and browserCheckSocial's: an owner named Rose, 18 agents, 20 runs, 11
   proposals, a connected Shopify store, analytics); every other outside
   request is refused. Math.random is seeded and the clock starts at a fixed
   time (Nov 19 2026, 17:00 UTC) and then runs, so a page draws the same and
   prints the same dates each run.

   THE PAGES are every page in lib/appMap.json (77), in batches of at most 15
   (PHONE_BATCH=1..6), or smaller batches (PHONE_SIZE=5 PHONE_BATCH=1..16), or a list
   (PHONE_PAGES=dashboard.html,oracle.html). PHONE_ONLY=phone runs only the
   three phone sizes and PHONE_ONLY=desktop only 1440, so a batch fits in a
   command on a busy machine.

   PHONE SIZES 360 x 780, 390 x 844 and 430 x 932: touch, a phone's user agent,
   deviceScaleFactor 2. DESKTOP 1440 x 900, with animations paused (injected
   CSS: animation-play-state paused, transition none) from the first paint.

   PHONE_MODE=before   STEP 1. Screenshots to <out>/before; per page and phone
                       width the defect list (below) to <out>/defects-before-<batch>.json;
                       at 1440 the bounding box of every visible element to
                       <out>/desktop-baseline-<batch>.json, measured twice 700
                       ms apart (an element that moved between the two, a JS
                       animation, is set aside as moving).
   PHONE_MODE=check    (the default) STEP 3. Screenshots to <out>/after, and
                       at each phone width, on every page:
                         no horizontal scroll;
                         no text cut off (an ellipsis, a line clamp, or text
                         clipped by its own box or a hidden-overflow ancestor;
                         this covers the header, the orbit, the agent tiles
                         and the dashboard cards);
                         no fixed element (the Guide button, the music button,
                         a toast) over a heading, text, a button or a link, at
                         rest and at the end of the page (the Guide is judged at
                         the end, where its spacer must keep it clear: mid-page
                         it floats over the scrolling content by design);
                         every tap target at least 44 x 44 (a link inside a
                         sentence is exempt, WCAG 2.5.8; a checkbox or radio is
                         measured by its label);
                         no decoration (stars, nebula glows, the mist) painted
                         over text (a decoration that moves on its own, an
                         aria-hidden fixed overlay, is set aside at 1440 only);
                         no empty gap over 48 px inside a card.
                       On the dashboard: the orbit's five portals sit on a
                       circle round the core (equal distance within 2 px),
                       every label is shown in full, no two labels overlap and
                       none overlaps the core, each disc is 44 px or more, no
                       empty space above the orbit, THIS WEEK and the goal
                       button under it at the card's width; the top bar's two
                       rows (brand, music, avatar; AGENTS, the orb, TERMAXIMUS)
                       with Settings and Sign Out off it; the R avatar opens a menu with Settings and Sign
                       Out, Settings goes to settings.html and Sign Out signs
                       out (bf_token removed, the sign-in page).
                       At 1440 every element of the baseline is matched by an
                       element of the same tag, id and text whose box is
                       within 1 px, and no new element is visible.
                       NAMED (Nov 19 2026, HQ1): privacy.html's 1440 baseline is
                       re-recorded in desktop-baseline-hq1-privacy.json (read
                       after the batch files, so it replaces that one page). The
                       Your data sentence for user_preferences names the phone
                       card view and orbit now, one line longer: that list item
                       and its four ancestors grew 26 px, the 317 elements below
                       moved down 26 px, the other 54 are where they were, and
                       nothing else differs (compared element by element).
                       NAMED (Nov 19 2026, P2-1): at each phone width every page
                       also gets the bottom bar's checks (barChecks): shown exactly
                       where scripts/bf-tabbar.js's list says, at the bottom, five
                       44 px items, the right tab active, nothing painted over it,
                       the Guide button clear of it; the bar, like the Guide, is
                       judged over the page at the END, not at rest. home.html and
                       inbox.html are new (their 1440 baseline is
                       desktop-baseline-p21-new.json); messages, proposals,
                       settings, profile and privacy changed on purpose and each
                       has a named desktop-baseline-p21-<page>.json, read after the
                       batch files and HQ1's (see the P2-1 report for the proof).
                       NAMED (Nov 20 2026, P2-2): the legal footer's second line
                       (Copyright notices) grows every page's footer by 22.8 px;
                       desktop-baseline-p22-footer.json holds those 76 pages, and
                       p22-settings, p22-terms, p22-privacy and p22-new (copyright,
                       moderation) the pages P2-2 changed on purpose; the proof is
                       Downloads\phone1\p22-desktop-proof.json.
                       NAMED (Nov 20 2026, P2-3): home.html (the Following feed; on a
                       desktop the Market and Campaigns move to the right-hand
                       column) and privacy.html (Your data names the posts, follows,
                       likes, saves and comments, and when a removed post's text
                       and photos go: 11 list items added, their 9 ancestors grew,
                       298 elements moved down, 78 where they were, none gone) are
                       re-recorded in desktop-baseline-p23-home.json and
                       p23-privacy.json; compose.html is new (p23-new). The other
                       79 pages, profile.html among them, are unchanged at 1440.
                       The proof is Downloads\phone1\p23-desktop-proof.json.
                       NAMED (Nov 20 2026, FX1): compose.html gains the legal footer
                       every page carries (P2-3 left it out): its 73 elements are
                       where they were and the footer's 13 are new; it is
                       re-recorded in desktop-baseline-pfx1-compose.json (the name
                       sorts after p23-new, so it replaces that one page). Home and
                       the Profile are unchanged at 1440. The proof is
                       Downloads\phone1\fx1-desktop-proof.json.
                       NAMED (Nov 20 2026, P3-1): three pages changed on purpose and
                       are re-recorded: privacy.html (Your data names the folded
                       email and the storage counts: 4 list items new, none gone),
                       terms.html (section 3, Free accounts and membership, and the
                       adult-content and BizCash sentences: 10 new, none gone) and
                       wallet.html (who may send, one sentence: 1 new, none gone),
                       in desktop-baseline-p31-privacy, p31-terms and p31-wallet.json;
                       every other element is the same or moved down below the new
                       text. The other 79 pages are unchanged at 1440 (the members
                       panel and the banner show only for a free or unconfirmed
                       account). The proof is Downloads\phone1\p31-desktop-proof.json.
                       NAMED (Nov 21 2026, P3-2): three pages changed on purpose and
                       are re-recorded: moderation.html (the owner's "Verified
                       sellers" section: 13 new, none gone), privacy.html (what is
                       kept for the Verified badge and who sees it: 2 list items
                       new, none gone) and terms.html (section "The Verified
                       badge": 7 new, none gone), in desktop-baseline-p32-moderation,
                       p32-privacy and p32-terms.json; every other element is the
                       same, moved down below the new text, or a container grown
                       to hold it. The other 79 pages are unchanged at 1440 (the
                       badge draws only for an account the server says is
                       verified, and the fixtures say none). The proof is
                       Downloads\phone1\p32-desktop-proof.json.
                       NAMED (Nov 21 2026, FX2): privacy.html changed on purpose
                       (Your data's settings line names the Agent Directory's
                       view, one line longer: that item and its four ancestors
                       grew 26.4 px, 343 elements moved down, 54 are where they
                       were, none new, none gone) and is re-recorded in
                       desktop-baseline-pfx2-privacy.json (the name sorts after
                       p32-privacy and pfx1-compose). The other pages are
                       unchanged at 1440: the strip shows only for a post with a
                       listing, the Profile's banner and the Agent Directory's
                       views only on a phone, the Sun only under 760 px. The
                       proof is Downloads\phone1\fx2-desktop-proof.json.
                       NAMED (Nov 21 2026, P3-1B): four pages changed on purpose and
                       are re-recorded in desktop-baseline-pp31b-<page>.json (the
                       name sorts after pfx2-privacy): compose.html (What is it,
                       Share or Need, and a member's Show in Google box: 14 new,
                       none gone), privacy.html (which posts search engines may
                       index: 1 list item new, none gone), terms.html (the free
                       account's photo rule, Show in Google, and BizCash for
                       members: 3 new, the old BizCash sentence gone) and
                       wallet.html (who may send and receive, one sentence
                       reworded). Every other element is the same, moved down
                       below the new text, or a container grown to hold it. The
                       other pages are unchanged at 1440 (the members panel, the
                       Buy sheet and the Members tags show only for a free
                       account). The proof is Downloads\phone1\p31b-desktop-proof.json.
                       NAMED (Nov 21 2026, P3-1C): two pages changed on purpose and
                       are re-recorded in desktop-baseline-pp31c-<page>.json (the
                       name sorts after pp31b-wallet): terms.html (members start
                       with 1,000 BizCash: 1 list item new, none gone, the BizCash
                       item one line taller) and wallet.html (who may send and
                       receive, the sentence one line longer: none new, none gone).
                       Every other element is the same or moved down below the new
                       text. privacy, refund and contact are unchanged at 1440. The
                       proof is Downloads\phone1\p31c-desktop-proof.json.
                       NAMED (Nov 23 2026, P3-3): three pages are re-recorded in
                       desktop-baseline-pp33-<page>.json (the names sort after pp31c):
                       compose.html (the composer rebuilt to the owner's canvas: the 64 px
                       header with Post, the three tiles, the category chips; 14 old
                       elements gone, 40 new; with no fixture the categories cannot
                       load, so its note and Try again are drawn), marketplace.html (the
                       category menu and its pills replaced by one row of chips: 8 gone,
                       2 new, the tab row 11 px lower) and privacy.html (the Your posts
                       sentence names the intent and category: one item 52.8 px taller,
                       217 elements below moved down by it). Every other page is
                       unchanged at 1440 (Settings' Need alerts row is in Preferences, a
                       closed section). The proof is Downloads\phone1\p33-desktop-proof.json.
                       NAMED (Nov 23 2026, LR-1): two pages are re-recorded in
                       desktop-baseline-pplr1-<page>.json (the names sort after pp33):
                       agents/sms.html (where and when consent was given, beside Add and
                       Import, and one hint line: 5 new, none gone, three fields of the
                       add row narrower to make room, 45 elements below moved down
                       28.7 px) and privacy.html (the services line: "Bluesky and
                       Mastodon" split into Bluesky, approved replies, and Mastodon, your
                       own posts: 2 list items new, 1 gone, 150 elements below moved
                       down). agents/sales.html, agents/lead-radar.html and
                       dashboard.html are unchanged at 1440. The proof is
                       Downloads\phone1\lr1-desktop-proof.json.
                       NAMED (Nov 23 2026, LR-2): two pages are re-recorded in
                       desktop-baseline-pplr2-<page>.json (the names sort after pplr1):
                       agents/lead-radar.html (rebuilt to the LeadsHome board for every
                       member: none of its 64 elements kept, 62 new, the page 640 px
                       wide and centred) and rd-agent.html (Demand Signals is a
                       members' tool: its owner gate is gone and its description reads
                       the member's own finds; 3 elements gone, 2 new, 102 the same).
                       Two more are re-recorded the same way: integrations.html (the
                       Threads tile: 7 new, none gone; the grid reflows one tile along,
                       the page 76 px taller) and privacy.html (Your data names the
                       Fingerprint, leads, replies and Threads connection; Bluesky's
                       third-party line reworded, Threads added: 6 new, 1 gone, 324
                       below moved down, the page 475 px taller). agents/sales.html,
                       agents/social.html (the Threads tile is in the closed Accounts
                       tab) and dashboard.html are unchanged at 1440. The proof is
                       Downloads\phone1\lr2-desktop-proof.json.
                       NAMED (Nov 24 2026, LR-2B): two more in
                       desktop-baseline-pplr2b-<page>.json (the names sort after pplr2):
                       terms.html (the Lead Radar line in "What members get": 4 boxes
                       grew 26.4 px, 148 below moved down 26.4 px, 69 the same, none
                       new or gone, the page 27 px taller) and threads-deletion.html (a
                       new page, Meta's data-deletion status: 72 elements, height 900).
                       agents/lead-radar.html (the spare words sit in the Fingerprint
                       tab, closed at 1440), privacy.html, dashboard.html and
                       integrations.html are unchanged at 1440. The proof is
                       Downloads\phone1\lr2b-desktop-proof.json.
                       NAMED (Nov 24 2026, LR-3): two more in
                       desktop-baseline-pplr3-<page>.json (the names sort after pplr2b):
                       agents/lead-radar.html (the Inbound tab: 2 new, the Fingerprint
                       tab and its face 85.8 px along, 60 the same, none gone, height
                       900) and privacy.html (Your data names the Inbound list, and the
                       Mentions line names what Inbound keeps: 1 new, 6 boxes grew, 287
                       below moved down 79.1 to 105.6 px, 116 the same, none gone, the
                       page 106 px taller). seller.html (its 1440 recording is "Seller
                       not found", so the Message button is never drawn there; PHONE_LR3
                       measures it) and
                       dashboard.html are unchanged at 1440. The proof is
                       Downloads\phone1\lr3-desktop-proof.json.
                       NAMED (Nov 24 2026, LR-3B): one more, a real seller's storefront
                       (PHONE_LR3's step 10, key "seller.html?u=ana", Ana's Ink, a
                       member signed in) in desktop-baseline-pplr3b-seller-ana.json:
                       recorded from frontend f73aec1 and from LR-3, the same fixture:
                       the Message button new (100 x 44, before Follow), the name,
                       tagline and meta column 119.6 px narrower beside it, 45 the
                       same, none gone, height 1008 = 1008 (bf-support.js's two amount
                       inputs carry a random id, matched by their box). Every other
                       page is unchanged at 1440: the Guide's 40 px of left room is
                       phone only. The proof is Downloads\phone1\lr3b-desktop-proof.json.
                       NAMED (Nov 25 2026, LR-4): three more in
                       desktop-baseline-pplr4-<page>.json (the names sort after pplr3b):
                       agents/lead-radar.html (the Get found tab: 2 new, the Fingerprint
                       tab and its face 96.1 px along, 62 the same, none gone, height
                       900), privacy.html (the profile-in-search sentence: 1 new, 6
                       boxes grew, 350 below moved down 26.4 or 263.9 px, 54 the same,
                       none gone, the page 264 px taller) and settings.html (the
                       Privacy tab: 2 new, the tab bar 52 px taller, 61 the same, none
                       gone, height 1082). contact.html, marketplace.html,
                       music-popout.html (its fit is phone only), profile.html,
                       refund.html, terms.html (the narrow-screen wrap rule is phone
                       only) and home.html (Edit post's audience is in a closed
                       dialog) are unchanged at 1440. /@handle and /listing/:id are
                       measured by PHONE_LR4 against the pages as before. The proof is
                       Downloads\phone1\lr4-desktop-proof.json.
     PHONE_P21=1        only P2-1's own pages (p21Run): the rewritten addresses,
                           signed out, Home, the Inbox's tabs and a thread, the
                           profile, the Create sheet, the dashboard with the bar,
                           at 360, 390 and 430; screenshots to Downloads\p21.
     PHONE_P22=1           only P2-2's own screens (p22Run): the report, block and
                           mute menu and its sheets, Settings, Blocked and muted,
                           moderation.html (owner and not), copyright.html and its
                           counter form, the owner's waiting count; at 360, 390
                           and 430; screenshots to Downloads\p22.
     PHONE_P23=1           only P2-3's own screens (p23Run): the Following feed,
                           Like, Talk, the own post's menu, Home at a post,
                           compose.html and Post, the profile's Posts and Saved,
                           a storefront's Follow, the public post page signed out
                           and in, few follows; answered by lib/posts.js over an
                           in-memory database; at 360, 390 and 430; screenshots
                           to Downloads\p23.

     PHONE_P31=1           only P3-1's own screens (p31Run): a free account with the email
                           not confirmed (the banner, Resend email, a public post refused),
                           then confirmed (Home, the composer posting, the Profile, Market
                           create, the Inbox, the HQ tab's members panel, the dashboard and
                           an agent page behind it); at 360, 390 and 430; screenshots to
                           Downloads\p31. NAMED (Nov 21 2026, P3-1B): the owner's final
                           rules (a share post needs a photo, Market create and the
                           Create sheet's members entries open the panel, Talk on a
                           member's post, the wallet, the Buy sheet, reply-only Inbox),
                           and at 390 a member's Show in Google and indexable /p/ page;
                           the P3-1B screenshots go to Downloads\p31b.

     PHONE_CB4=1           only CB4's own screens (cb4Run): the Create sheet, the composer's Offer (New listing, One of my
                           listings, the posted sheet, the dollar switch), against the owner's boards (NAMED (Nov 30 2026,
                           CB4)); screenshots to PHONE_CB4_OUT (default Downloads\cb4-shots)
     PHONE_P33=1           only P3-3's own screens (p33Run): the composer's Share, Offer or Need, the
                           Need post and I can help, Found, the Market's categories, Need alerts in Settings
                           (NAMED (Nov 23 2026, P3-3)); screenshots to PHONE_P33_OUT (default Downloads\p33)
     PHONE_LR2=1           only LR-2's Lead Radar (lr2Run; NAMED (Nov 23 2026, LR-2)): the boards LeadsHome,
                           LeadsReply and LeadsFingerprint measured, the source chips filtering, Save and
                           Not a fit, the sheet posting the EDITED text, no Bluesky account (Connect), a free
                           account (the members panel, no lead request), signed out (the sign-in page), and
                           Threads waiting for Meta; fixtures only, nothing is ever sent; at 360, 390 and 430;
                           screenshots at 390 x 844 to PHONE_LR2_OUT (default Downloads\lr2)
     PHONE_COMPARE=record  NAMED (Nov 25 2026, HOTFIX-G1): the phone baselines, every page of the batch at 360, 390
                           and 430 (from BIZFORCE_FRONTEND_DIR) to PHONE_COMPARE_DIRphone-baseline-<page>-<width>.json
     PHONE_COMPARE=1       the batch's pages compared, element by element, with those baselines (or a named override
                           phone-override-<tag>--<page>-<width>.json); see compareRun at the end of this file
     PHONE_H1=1            only H1's Home tabs (Local, Following, Market, Search), the Change sheet, Buy, Ask and Save for a member and a
                           free account, Search and its filters, back to the right tab, and the storefront's Verified race (fixtures only;
                           PHONE_H1_WIDTHS, PHONE_H1_OUT, PHONE_H1_SELLER)
     PHONE_LR4=1           only LR-4's Get found, the Google switch, /@handle and /listing/:id with the server's head, privacy and
                           music-popout's width, and Edit post's audience (lr4Run; NAMED (Nov 25 2026, LR-4)); at 360, 390 and 430;
                           screenshots and the two heads to PHONE_LR4_OUT (default Downloads\lr4).
                           NAMED (Nov 25 2026, LR-4B): step 7b holds bf-safety.js back 1500 ms, then the
                           seller's data 1500 ms, and the storefront's "..." menu must draw both ways;
                           PHONE_LR4_SELLER=<file> serves that file as /@rose (HEAD's seller.html fails 7b)
     PHONE_LR3=1           only LR-3's Inbound and the storefront's Message (lr3Run; NAMED (Nov 24 2026, LR-3)):
                           the board LeadsInbound measured, the chips filtering, a tap opening the source, the
                           menu's status moves, Add to my customers, and the storefront's Message button for a
                           member, a free account, signed out and the member's own; fixtures only, nothing is
                           ever sent; at 360, 390 and 430; screenshots at 390 x 844 to PHONE_LR3_OUT (default
                           Downloads\lr3)
     PHONE_GUIDE=1         only the Guide-tab rule (NAMED (Nov 24 2026, LR-3B)): each page of the batch
                           at 360, 390 and 430, no button, link or input under the Guide tab at any
                           scroll; every other phone mode runs the same rule on each page it opens
     PHONE_P32=1           only P3-2's own screens (p32Run): the Verified badge on the
                           Following feed, Talk, the profile, a storefront and the public
                           post page /p/; its tap sheet ("Verified: [kind]. This is not an
                           endorsement."); at 360, 390 and 430; screenshots at 390 x 844
                           to Downloads\p32.

     CHROME_PATH            the browser (default: the usual Windows paths)
     BIZFORCE_FRONTEND_DIR  the frontend checkout
     PHONE_OUT              the folder (default Downloads\phone1)

   NOT PART OF THE SERVER SUITE (its name does not start with "check"): run it
   by hand. With no Chrome it prints SKIPPED and exits 0.
   ══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs");
const os = require("os");
const path = require("path");
const http = require("http");
const { spawn } = require("child_process");

const REPO = path.join(__dirname, "..");
const FRONTEND = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const OUT = process.env.PHONE_OUT || path.join(os.homedir(), "Downloads", "phone1");
const MODE = process.env.PHONE_MODE === "before" ? "before" : "check";
// NAMED (Nov 25 2026, HOTFIX-G1): PHONE_COMPARE=record or 1, the phone baselines (compareRun, at the end of this file)
const COMPARE = /^(record|override|1)$/.test(process.env.PHONE_COMPARE || "") ? process.env.PHONE_COMPARE : "";
const SHOTS = process.env.PHONE_SHOTS || "";   // NAMED (Nov 25 2026, HOTFIX-G1): shotsRun, at the end of this file
// LANG 2026-12-26: PHONE_LANGSET=<folder> captures every listed page at 360, 390, 430 and 1440 (langRun, at the end of this file);
// PHONE_LANG=en|es|ar|zh answers the preferences as the backend does with ENABLE_APP_LANGUAGES on. BEFORE: neither existed.
const LANGSET = process.env.PHONE_LANGSET || "";
// LANG 2026-12-26: PHONE_LANGMENUS=<folder> presses every kind of button on every listed page and writes down what opened, where and how it closed (langMenus). BEFORE: none.
const LANGMENUS = process.env.PHONE_LANGMENUS || "";
// LANG 2026-12-26: with PHONE_LANGSET, PHONE_LANGPROBE=<a script file> keeps what that script answers on each page instead of its boxes and picture, at the widths in PHONE_LANGW. BEFORE: neither.
const LANGPROBE = process.env.PHONE_LANGPROBE ? fs.readFileSync(process.env.PHONE_LANGPROBE, "utf8") : "", LANGW = (process.env.PHONE_LANGW || "").split(",").filter(Boolean).map(Number);
const APPLANG = /^(en|es|ar|zh)$/.test(process.env.PHONE_LANG || "") ? process.env.PHONE_LANG : "";
const COMPARE_DIR = process.env.PHONE_COMPARE_DIR || path.join(os.homedir(), "Downloads", "phone1");
const API_HOST = "dynamic-prosperity-production-5382.up.railway.app";
const ONLY = process.env.PHONE_ONLY || "";   // "desktop" or "phone": one half of the run (a loaded machine runs fewer pages a minute)
const PHONES = ONLY === "desktop" ? [] : [[360, 780], [390, 844], [430, 932]];
const DESK = [1440, 900];
const IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";

const CANDIDATES = [process.env.CHROME_PATH,
  "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  path.join(process.env.LOCALAPPDATA || "", "Google\\Chrome\\Application\\chrome.exe"),
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"].filter(Boolean);
const CHROME = CANDIDATES.find(p => { try { return fs.statSync(p).isFile(); } catch (e) { return false; } });
if (!CHROME) { console.log("SKIPPED  no Chrome found (set CHROME_PATH); nothing was checked."); process.exit(0); }
if (typeof WebSocket !== "function") { console.log("SKIPPED  this Node has no built-in WebSocket (Node 22 or later needed)."); process.exit(0); }

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined && detail !== "" ? "  [" + String(detail).slice(0, 900) + "]" : "")); }
}
const J = JSON.stringify;

/* ── the pages ── */
const MAP = JSON.parse(fs.readFileSync(path.join(REPO, "lib", "appMap.json"), "utf8"));
const ALL = Object.keys(MAP.pages).map(k => String(MAP.pages[k].p || "/" + k).replace(/^\//, ""));
let PAGES = ALL, BATCH = "all";
if (process.env.PHONE_PAGES) { PAGES = process.env.PHONE_PAGES.split(",").map(s => s.trim()).filter(Boolean); BATCH = "list"; }
else if (process.env.PHONE_BATCH) { const b = Number(process.env.PHONE_BATCH), n = Math.min(15, Number(process.env.PHONE_SIZE) || 15); PAGES = ALL.slice((b - 1) * n, b * n); BATCH = (n === 15 ? "" : "s" + n + "-") + b; }
// NAMED (Nov 20 2026, P2-2): PHONE_P22 is its own run too; NAMED (Nov 20 2026, P2-3): and PHONE_P23
if (process.env.PHONE_HQ1 !== "1" && process.env.PHONE_P21 !== "1" && process.env.PHONE_P22 !== "1" && process.env.PHONE_P23 !== "1" && process.env.PHONE_P31 !== "1" && process.env.PHONE_P32 !== "1" && process.env.PHONE_FX3 !== "1" && process.env.PHONE_P33 !== "1" && process.env.PHONE_CB4 !== "1" && process.env.PHONE_LR2 !== "1" && process.env.PHONE_LR3 !== "1" && process.env.PHONE_LR4 !== "1" && process.env.PHONE_H1 !== "1" && PAGES.length > 15) {   // NAMED (Nov 25 2026, H1): and PHONE_H1   // NAMED (Nov 25 2026, LR-4): and PHONE_LR4
    // NAMED (Nov 23 2026, P3-3): and PHONE_P33. NAMED (Nov 23 2026, LR-2): and PHONE_LR2   // HQ1 and P2-1: their own runs, no page list
 console.log("At most 15 pages a run: set PHONE_BATCH=1.." + Math.ceil(ALL.length / 15) + " or PHONE_PAGES."); process.exit(1); }
const fileOf = (page, w, h) => page.replace(/[\/\\]/g, "_").replace(/\.html$/, "") + "-" + w + "x" + h + ".png";

/* ── fixtures (an owner named Rose; the checks' own answers) ── */
// The clock is fixed: the fixtures and the page both read 2026-11-19 17:00 UTC (the page's clock then runs on from there),
// so every date and time drawn is the same in every run.
const NOW = Date.UTC(2026, 10, 19, 17, 0, 0);
const ago = h => new Date(NOW - h * 3600000).toISOString();
const uid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
const ROSE = { id: uid(1), email: "rose@example.test", full_name: "Rose", username: "rose", role: "admin", created_at: ago(24 * 60) };
const AGENTS = [
  ["executive", "Executive"], ["ads", "Ads"], ["broker", "Broker"], ["community", "Community"], ["email", "Email"], ["etsy", "Etsy"],
  ["influencer", "Influencer"], ["operations", "Operations"], ["publicist", "Publicist"], ["rd", "R&D"], ["reputation", "Reputation"],
  ["store", "Store"], ["vertical_marketing", "Vertical Marketing"], ["analytics", "Analytics"], ["content", "Content"], ["sales", "Sales"],
  ["seo", "SEO"], ["social", "Social"]
].map(([type, name], i) => ({ agent_type: type, name: name + " Agent", status: i % 5 === 0 ? "running" : "idle", enabled: true, active: true, last_run_at: ago(i * 3 + 1), runs_7d: 3 + (i * 7) % 11 }));
const RUNS = [];
for (let i = 0; i < 20; i++) {
  const type = ["seo", "social", "content", "sales", "store"][i % 5];
  RUNS.push({ id: uid(1000 + i), agent_type: type, task_type: "general", status: i === 4 ? "failed" : "completed",
    title: ["Audit the bakery homepage", "Plan this week's posts", "Draft the spring cakes article", "Follow up warm leads", "Check low stock"][i % 5],
    input: "Weekly task", result: i === 4 ? null : "Done. Summary ready to review.", error: i === 4 ? "The store answered 500" : null,
    created_at: ago(i * 5 + 1), completed_at: ago(i * 5 + 0.8) });
}
const IG_URL = "https://www.instagram.com/reel/AbCdEf123/";
const VIDEOS = [
  { id: "22222222-2222-4222-8222-222222222222", label: "Spring cakes", bytes: 3 * 1048576, mime: "video/mp4", status: "ready", created_at: ago(30), instagram_status: "not_sent", instagram_post_url: null, facebook_status: "not_sent", facebook_post_url: null },
  { id: "44444444-4444-4444-8444-444444444444", label: "Bread day", bytes: 3 * 1048576, mime: "video/mp4", status: "ready", created_at: ago(60), instagram_status: "posted", instagram_post_url: IG_URL, facebook_status: "pending", facebook_post_url: null }
];
const REEL = { id: VIDEOS[0].id, bytes: 3145728 };
let pn = 0;
const prop = (action_type, title, payload, extra) => Object.assign({ id: "p" + (++pn), agent_type: "social", status: "pending", title: title, reasoning: "Suggested from this week's orders.",
  created_at: ago(pn * 2), execution_result: null, execution_error: null, action_type: action_type, payload: payload }, extra || {});
const PROPOSALS = [
  prop("publish_instagram_post", "Post the Spring cakes Reel to Instagram", { ig_user_id: "17841400000000000", kind: "reel", caption: "Spring cakes, fresh today. Come early!", video: REEL }),
  prop("publish_facebook_post", "Post the Spring cakes video to Facebook", { page_id: "100000000000001", kind: "video", message: "Spring cakes, fresh today.", video: REEL }),
  prop("publish_youtube_video", "Upload Spring cakes to YouTube", { channel_id: "UC123", title: "Spring cakes", description: "How we bake them, start to finish.", privacy: "private", made_for_kids: false, tags: ["cake", "bakery"], video: REEL }),
  prop("publish_tiktok_post", "Post Spring cakes to TikTok", { title: "Spring cakes", privacy_level: "SELF_ONLY", allow_comment: true, allow_duet: false, allow_stitch: false, video: REEL }),
  prop("publish_social_post", "Post about spring cakes on Bluesky", { platform: "bluesky", posts_as: "maplestreet.bsky.social", text: "Fresh spring cakes today at https://maplestreet.example/cakes" }),
  prop("publish_mastodon_post", "Post about spring cakes on Mastodon", { posts_as: "@maple@mastodon.social", text: "Spring cakes are here." }),
  prop("publish_blog_post", "Publish Spring cakes on the blog", { slug: "spring-cakes", meta_description: "Spring cakes at Maple Street.", body: "<p>Hello <a href='/menu'>menu</a></p>", internal_links: ["/menu", "/about"] }, { agent_type: "seo" }),
  prop("create_calendar_event", "Add the tasting to the calendar", { title: "Tasting", event_type: "meeting", notes: "Bring samples", jdn: 2461364, local_year: 2026, local_month: 11, local_day: 26 }, { agent_type: "executive" }),
  prop("update_store_item", "Raise the Spring cake price", { platform: "shopify", item_name: "Spring cake", field: "price", currency: "USD", measured: { from: 20, to: 22 } }, { agent_type: "store" }),
  prop("send_mailbox_reply", "Reply to Pat about the order", { to: "pat@example.com", from: "hello@maplestreet.example", subject: "Re: order", text: "Your order is ready." }, { agent_type: "mailbox" }),
  prop("publish_instagram_post", "Posted: the Bread day Reel", { ig_user_id: "17841400000000000", kind: "reel", caption: "Bread day.", video: REEL }, { status: "executed", execution_result: { published: true, permalink: IG_URL } })
];
const STORE = { id: "a1111111-1111-4111-8111-111111111111", platform: "shopify", store: "maple.myshopify.com", status: "connected", permission: "read_write", currency: "USD",
  connected_since: "2026-11-01T00:00:00Z", last_sync_at: ago(2), stock_scope: "location", location_name: "Main warehouse", location_id: "gid://shopify/Location/1" };
const ITEMS = Array.from({ length: 30 }, (_, k) => ({ id: "b0000000-0000-4000-8000-" + String(k + 1).padStart(12, "0"), name: "Spring cake " + (k + 1), sku: "CAKE-" + (k + 1),
  quantity_on_hand: k + 3, unit_price: (20 + k) + ".00", source: "shopify", store_connection_id: STORE.id, status: "active", unit: "unit", created_at: "2026-11-10T00:00:00Z" }));
function centerBody() {
  const counts = {};
  RUNS.forEach(r => { counts[r.agent_type] = counts[r.agent_type] || {}; counts[r.agent_type][r.status] = (counts[r.agent_type][r.status] || 0) + 1; });
  const verdicts = [], jobRuns = [];
  ["daily_store_proposals", "daily_self_reviews", "daily_youtube_retention", "ops_alert_scan", "store_sync", "nightly_backup"].forEach(n => {
    verdicts.push({ job_name: n, cadence: n === "ops_alert_scan" ? "every 30 minutes" : "daily", on_time: true, reason: null });
    jobRuns.push({ job_name: n, last_run_on: "2026-11-19", finished_at: ago(1), last_error: null });
  });
  return {
    generated_at: new Date(NOW).toISOString(), chaining_on: true,
    needs_you: { ok: true, data: { pending_proposals: { count: 2, rows: PROPOSALS.slice(0, 2).map(p => ({ id: p.id, title: p.title, agent_type: p.agent_type, created_at: p.created_at })) },
      failed_runs_7d: { count: 1, rows: [RUNS[4]] }, email_sender: { blocked_by: [] } } },
    plans: { ok: true, data: [] },
    plan_lists: { ok: true, data: { active: [], past_count: 0, past_after_days: 14, past_latest: [] } },
    activity: { ok: true, data: { since: ago(24 * 30), since_7d: ago(24 * 7), total: 20, by_agent: {}, counts_7d: counts, newest_runs: RUNS.slice(0, 10), newest_runs_20: RUNS, sales_dry_runs: 2 } },
    autopilot: { ok: true, data: { autonomy: [{ agent_type: "social", enabled: true, updated_at: ago(30) }, { agent_type: "seo", enabled: false, updated_at: ago(40) }],
      schedules: [{ agent_type: "social", task_type: "calendar", cadence: "weekly", hour_utc: 9, enabled: true, last_run_on: "2026-11-16" }] } },
    outbound: { ok: true, data: { email_sequences: [], social_drafts_by_status: { published: 1 }, content_published_30d: { count: 3 },
      social_latest: [{ id: uid(7000), status: "published", platform: "bluesky", preview: "Spring workshop seats are open", created_at: ago(20) }],
      articles_latest: [0, 1, 2].map(i => ({ id: uid(8000 + i), title: ["Spring cakes", "Our sourdough starter", "Wedding cake season"][i], status: "published", published_at: ago(24 * (i + 1)), created_at: ago(24 * (i + 2)) })) } },
    spend: { ok: true, data: { usd: 4.25, monthly_cap_usd: 60, resets_at: "2026-12-01T00:00:00.000Z", note: "Figures are estimates from token counts at list prices; the provider's bill can differ." } },
    usage: { ok: true, data: { model_calls_today: 12, model_calls_daily_cap: 250, model_calls_unavailable: null, subscription_active: true } },
    platform: { ok: true, data: { job_runs: jobRuns, jobs_on_time: verdicts, job_cadence: {}, radar_status: [{ source: "news", last_tick_finished_at: ago(1), last_outcome: "ok", last_error: null }], ceiling: { spent_usd: 3.1, cap_usd: 25 },
      // NAMED (Nov 30 2026, CB6): + the post video storage meter (lib/postVideos.js meter), 250 MB of the 1 GB plan
      post_videos: { bytes: 262144000, clips: 12, limit_bytes: 1073741824, percent: 24.4, alert_percent: 80, alerting: false } } }
  };
}
function topBody() {
  return {
    generated_at: new Date(NOW).toISOString(),
    visits: { per_day: [3, 1, 0, 4, 2, 5, 1, 2, 6, 3, 4, 2, 5, 7], this_week: 29, last_week: 16, tracked: true },
    store: { connected: true, low_stock: { count: 3, names: ["Blue mug", "Tea tin", "Spoon"] }, orders_this_week: 14, orders_per_day: [1, 0, 2, 0, 1, 0, 1, 2, 3, 1, 2, 2, 3, 1] },
    proposals_pending: 2, cards: { count: 2, views_today: 12, views_7d: 31 }, certifications: { earned: 2, total: 8 },
    wallet: { balance: 1100, exists: true }, marketplace: { orders_this_week: 0 }, self_reviews: { latest_at: ago(30) }, mailbox: { connected: true },
    counts: { crm_customers: 18, prospects: 4, leads: 6, sms_subscribers: 0, campaigns: 1, routines: 2, saved_prompts: 3, purchases: 1, bizdoc_documents: 5 },
    media: { used_bytes: 52428800, cap_bytes: 1073741824 }, agents: { running_now: [] }, _unreadable: [], cached: false,
    goal: { set: false }
  };
}
/* NAMED (Nov 19 2026, HQ1): PHONE_HQ1=1 runs only the phone dashboard's HQ1 checks (hq1Run, at the end of this file), at
   PHONE_HQ1_WIDTHS (default 360,390,430), with screenshots to PHONE_HQ1_OUT (default Downloads\hq1). */
const HQ1 = process.env.PHONE_HQ1 === "1";
const HQ1_WIDTHS = String(process.env.PHONE_HQ1_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const HQ1_OUT = process.env.PHONE_HQ1_OUT || path.join(os.homedir(), "Downloads", "hq1");

/* NAMED (Nov 19 2026, P2-1): the phone app shell's bottom bar. In every check run, at each phone width, the bar is
   shown exactly where scripts/bf-tabbar.js's list says (and only on a page that loads bf-session.js), 56 px or more at
   the very bottom, five items of 44 x 44 or more, the right tab active, nothing else painted over it (the big music
   player excepted, by design) and the Guide button clear of it. Like the Guide, the bar floats over the scrolling page
   by design, so it is judged at the END of the page (where its spacer must keep it clear), not at rest.
   PHONE_P21=1 runs only P2-1's own pages (p21Run, at the end of this file) at PHONE_P21_WIDTHS (default 360,390,430),
   with screenshots at 390 x 844 to PHONE_P21_OUT (default Downloads\p21). */
const P21 = process.env.PHONE_P21 === "1";
const P21_WIDTHS = String(process.env.PHONE_P21_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P21_OUT = process.env.PHONE_P21_OUT || path.join(os.homedir(), "Downloads", "p21");
// NAMED (Nov 20 2026, P2-2): PHONE_P22=1 runs only P2-2's own screens (p22Run, at the end of this file)
const P22 = process.env.PHONE_P22 === "1";
const P22_WIDTHS = String(process.env.PHONE_P22_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P22_OUT = process.env.PHONE_P22_OUT || path.join(os.homedir(), "Downloads", "p22");
// NAMED (Nov 20 2026, P2-3): PHONE_P23=1 runs only P2-3's own screens (p23Run, at the end of this file)
const P23 = process.env.PHONE_P23 === "1";
const P23_WIDTHS = String(process.env.PHONE_P23_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P23_OUT = process.env.PHONE_P23_OUT || path.join(os.homedir(), "Downloads", "p23");
// NAMED (Nov 22 2026, FX3): PHONE_FX3=1 runs only FX3's own screens (fx3Run, at the end of this file)
const FX3 = process.env.PHONE_FX3 === "1";
const FX3_WIDTHS = String(process.env.PHONE_FX3_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const FX3_OUT = process.env.PHONE_FX3_OUT || path.join(os.homedir(), "Downloads", "fx3");
const BAR_HIDDEN = ["app.html", "reset-password.html", "verify-email.html", "terms.html", "privacy.html", "refund.html", "contact.html",
  "music-popout.html", "card-view.html", "blogpost.html", "blogindex.html", "oracle.html", "mychart.html", "calendar.html", "synastry.html", "the-third.html",
  "compose.html"];   // NAMED (Nov 20 2026, P2-3): the full-screen composer turns the bar off (data-bf-tabbar="off")
const BAR_ACTIVE = { "home.html": "home", "inbox.html": "inbox", "messages.html": "inbox", "proposals.html": "inbox", "profile.html": "profile", "settings.html": "profile" };
// a page loads the bar when it loads bf-session.js as a guard, or with data-music (settings.html); app.html's data-clear-only alone does not
function barLoads(file) {
  let html = "";
  try { html = fs.readFileSync(path.join(FRONTEND, file), "utf8"); } catch (e) { return false; }
  // NAMED (Nov 29 2026, CB2B, the owner's answer 4): a page that loads bf-tabbar.js itself (listing.html) loads the bar too
  if (/<script src="\/scripts\/bf-tabbar\.js"/.test(html)) return true;
  if (!/bf-session\.js/.test(html)) return false;
  const tag = (/<script src="\/scripts\/bf-session\.js"([^>]*)>/.exec(html) || [])[1];
  // your-data.html writes the tag itself, data-clear-only only when signed out: signed in (as here) it is a guard
  if (tag !== undefined && /bf_token/.test(tag)) return true;
  return !(tag !== undefined && /data-clear-only/.test(tag) && !/data-music/.test(tag));
}
const P21_PEER = uid(2), P21_PEER2 = uid(3);
const P21_IMG = ["/brand/agent-network-tile-256.png", "/brand/bizforce-logo-dark-256.png", "/brand/bizforce-logo-light-256.png", "/brand/agent-network-tile-512.png"];
const P21_FIX = {
  starter: {
    listings: [["Spring cake", 40, "product"], ["Cake decorating class", 120, "service"], ["Sourdough loaf", 12, "product"], ["Wedding cake tasting", 60, "service"]]
      .map(([t, pr, k], i) => ({ id: uid(5000 + i), title: t, price_bfc: pr, kind: k, category: "food", photo: P21_IMG[i] })),
    campaigns: [{ title: "New oven for the bakery", goal_bfc: 5000, raised_bfc: 1850, photo: P21_IMG[3], link: "/campaign/abcdefghijklmnop" },
      { title: "Community garden beds", goal_bfc: 2000, raised_bfc: 400, photo: null, link: "/campaign/qrstuvwxyzabcdef" }],
    people: [{ username: "pat", name: "Pat's Pantry", tagline: "Jams and preserves", avatar_url: null, link: "/@pat" },
      { username: "lee-ceramics", name: "Lee Ceramics", tagline: null, avatar_url: P21_IMG[1], link: "/@lee-ceramics" }]
  },
  counts: { notifications: 2, messages: 1, approvals: 10, badge: 3 },
  conversations: { conversations: [
    { other_id: P21_PEER, last_message: "Can I collect the order on Saturday morning?", last_at: ago(1), last_from_me: false, unread: 1, person: { username: "pat", name: "Pat's Pantry", avatar_url: null } },
    { other_id: P21_PEER2, last_message: "Thanks, the mugs arrived safely.", last_at: ago(30), last_from_me: true, unread: 0, person: { username: "lee-ceramics", name: "Lee Ceramics", avatar_url: P21_IMG[1] } }
  ], next_before: null },
  thread: { messages: [
    { id: uid(6001), sender_id: ROSE.id, receiver_id: P21_PEER, content: "Your order is ready. We open at 8.", created_at: ago(3) },
    { id: uid(6002), sender_id: P21_PEER, receiver_id: ROSE.id, content: "Can I collect the order on Saturday morning?", created_at: ago(1) }
  ], has_more: false, next_before: null },
  notifications: { notifications: [
    { id: uid(6101), type: "support", title: "@pat supported you with 50 BFC", message: "For the spring cakes", read: false, created_at: ago(2), link: "/wallet.html" },
    { id: uid(6102), type: "order", title: "New order", message: "Lee Ceramics bought a Sourdough loaf", read: false, created_at: ago(5), link: "/my-purchases.html" },
    { id: uid(6103), type: "system", title: "Welcome to BizForce", message: "Your account is ready.", read: true, created_at: ago(240), link: null }
  ] },
  profile: { profile: { user_id: ROSE.id, username: "rose", display_name: "Rose", title: "Baker", tagline: "Maple Street Bakery", bio: "We bake bread and cakes every morning on Maple Street." } },
  stats: { sales: 12, bizcash: 2400 },
  myListings: { listings: [
    { id: uid(5000), slug: "spring-cake", title: "Spring cake", status: "active", listing_kind: "product", price_bfc: 40, media: [{ url: P21_IMG[0], type: "image/png" }] },
    { id: uid(5001), slug: "sourdough-loaf", title: "Sourdough loaf", status: "active", listing_kind: "product", price_bfc: 12, media: [{ url: P21_IMG[2], type: "image/png" }] },
    { id: uid(5002), slug: "cake-class", title: "Cake decorating class", status: "active", listing_kind: "service", price_bfc: 120, media: [{ url: P21_IMG[1], type: "image/png" }] }
  ] },
  place: { place: { place_city: "Portland", place_region: "Oregon", place_country: "US", local_opt_in: false }, countries: ["CA", "GB", "US"] }
};
function p21Api(method, p) {
  if (p === "/api/home/starter") return P21_FIX.starter;
  if (p === "/api/inbox/counts") return P21_FIX.counts;
  if (p === "/api/inbox/conversations") return P21_FIX.conversations;
  if (p.indexOf("/api/inbox/person/") === 0) return { person: { id: P21_PEER, username: "pat", name: "Pat's Pantry", avatar_url: null } };
  if (p.indexOf("/api/inbox/read/") === 0) return { marked: 1 };
  if (p.indexOf("/api/messages/") === 0 && method === "GET") return P21_FIX.thread;
  if (p === "/api/notifications" && method === "GET") return P21_FIX.notifications;
  if (p === "/api/bfp/profile/me" && method === "GET") return P21_FIX.profile;
  if (p === "/api/bfp/profile/me/stats") return P21_FIX.stats;
  if (p === "/api/marketplace/my-listings") return P21_FIX.myListings;
  if (p === "/api/me/place" && method === "GET") return P21_FIX.place;
  return undefined;
}
// the site's own rewrites (_redirects) for the addresses the bar's list names, served from disk in a P21 run
function p21Rewrite(p) {
  if (/^\/@[a-z0-9_-]+$/i.test(p)) return "/seller.html";
  if (/^\/listing\/[^/]+$/.test(p)) return "/listing.html";
  if (/^\/blog\/[^/]+\/[^/]+$/.test(p)) return "/blogpost.html";
  if (/^\/blog\/[^/]+$/.test(p)) return "/blogindex.html";
  return p;
}
const HQS = { view: null, orbit: null, puts: [], moonAsks: 0 };
const MOON = { illuminatedFraction: 0.8312, waxing: false, phaseAngle: 220.4, phaseName: "Waning Gibbous" };
let ORIGIN = "";
const MOON_PHOTO = "https://upload.wikimedia.org/wikipedia/commons/e/e1/FullMoon2010.jpg";   // oracle.html MOON_IMG_URL
const MOON_STANDIN = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200"><circle cx="100" cy="100" r="100" fill="#c9c9c4"/>' +
  '<circle cx="70" cy="80" r="18" fill="#a9a9a3"/><circle cx="125" cy="120" r="24" fill="#b2b2ac"/><circle cx="120" cy="60" r="10" fill="#9f9f99"/></svg>';
const ID_TOKEN = "x." + Buffer.from(JSON.stringify({ id: ROSE.id })).toString("base64").replace(/=+$/, "") + ".y";
// a 20 s silent mono WAV (16-bit, 8 kHz; long enough to be playing when read), served at /__hq1/tone.wav for the boombox's track
const TONE = (() => { const n = 160000, b = Buffer.alloc(44 + n * 2); b.write("RIFF", 0); b.writeUInt32LE(36 + n * 2, 4); b.write("WAVEfmt ", 8); b.writeUInt32LE(16, 16);
  b.writeUInt16LE(1, 20); b.writeUInt16LE(1, 22); b.writeUInt32LE(8000, 24); b.writeUInt32LE(16000, 28); b.writeUInt16LE(2, 32); b.writeUInt16LE(16, 34); b.write("data", 36); b.writeUInt32LE(n * 2, 40); return b; })();
/* ACTF 2026-12-22: the Activate BizForce card's progress for Rose, so every run measures the card as drawn: 4 of 9 steps
   (44 percent) by default; PHONE_ACT=active gives 9 of 9 and active, PHONE_ACT=broken the same with a broken Bluesky
   connection (its red chip and alert). BEFORE: /api/activation/progress was not answered (a 404: the card's failed-read line). */
function actPhoneProgress(state) {
  const defs = [["profile", "Business profile", "/dashboard.html#businessProfileSection"], ["store", "Connect your store", "/store-agent.html#storeConnect"],
    ["socials", "Connect your socials", "/agents/social.html"], ["payments", "Turn on payments", "/profile.html#sec-support"], ["product", "Add your first product or listing", "/marketplace.html?create=product"],
    ["post", "Make your first post", "/compose.html"], ["email", "Connect your email", "/mailbox.html"], ["goal", "Set your money goal", "/lessons.html?view=freedom"], ["agents", "Switch on all 18 agents", null]];
  const all = state === "active" || state === "broken", done = all ? defs.map(d => d[0]) : ["profile", "post", "email", "goal"];
  const steps = defs.map(([key, label, href]) => ({ key, label, done: done.indexOf(key) !== -1, href })), n = steps.filter(s => s.done).length;
  return { steps, done_count: n, percent: Math.round(n / 9 * 100), active: all, agents_on: all ? 18 : 3,
    stats: { actions_today: 47, leads_week: 12, revenue_week_cents: 124000 },
    next_best_move: { id: "p1", text: "Post the new mug video at 6 PM", why: "Your audience peaks then, and three leads asked about mugs this week.", agent_type: "content" },
    chips: { store: "ok", socials: state === "broken" ? "bad" : "ok", payments: all ? "ok" : "unknown", email: "ok", agents: all ? "ok" : "bad" },
    broken: state === "broken" ? [{ service: "Bluesky", status: "off", detail: "Lead Radar replies and your posts on Bluesky." }] : [] };
}
/* CMD 2026-12-22: Termaximus's orders this week for Rose, so every run measures the Lessons view's order cards as drawn: one
   ACTIVE (with Measured by and Why), one WAITING FOR YOUR OK (with both), one CANCELLED (neither) by default; PHONE_CMD=empty
   gives none (the empty line). BEFORE: /api/orders was not answered (a 404: the section's failed-read line). */
function cmdPhoneOrders(state) {
  if (state === "empty") return { orders: [] };
  const o = (id, agent, status, title, body, label, base, why) => ({ id: id, agent_type: agent, week_start: "2026-12-21", title: title, body: body,
    measure_label: label, measure_baseline: base, why: why, status: status, edited: false, created_at: "2026-12-21T16:00:00Z", updated_at: "2026-12-21T16:00:00Z" });
  return { orders: [
    o("00000000-0000-4000-8000-0000000000c1", "content", "active", "Post the mug video three evenings this week", "Short clips at 6 PM, when your audience is on.",
      "Video views", "1,240 last week", "Your two evening clips last week drew most of your views."),
    o("00000000-0000-4000-8000-0000000000c2", "seo", "waiting", "Rewrite the three weakest product titles", "Lead with what the buyer searches for.",
      "Search clicks", "38 last week", "Three listings got views but almost no clicks."),
    o("00000000-0000-4000-8000-0000000000c3", "sales", "cancelled", "Follow up on the five open quotes", "One short note each, by Wednesday.", null, null, null)
  ] };
}
function api(method, u, request) {
  const p = u.pathname;
  if (p === "/api/activation/progress") return actPhoneProgress(process.env.PHONE_ACT || "");   // ACTF 2026-12-22 (above)
  if (p === "/api/orders" && method === "GET") return cmdPhoneOrders(process.env.PHONE_CMD || "");   // CMD 2026-12-22 (above)
  if (LR2) { const a = lr2Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 23 2026, LR-2)
  if (LR3) { const a = lr3Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 24 2026, LR-3)
  // NAMED (Nov 25 2026, HOTFIX-G1): PHONE_COMPARE also opens seller.html?u=ana, the real-seller storefront (LR-3's Ana's Ink),
  // so the Message button and the "..." menu are compared at phone widths; only that one answer, so no other page changes
  if ((COMPARE || GUIDE_SCAN || SHOTS) && !LR3 && p === "/api/bfp/seller/ana") return lr3Api(method, u, request);   // and PHONE_GUIDE
  if (LR4) { const a = lr4Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 25 2026, LR-4)
  if (H1) { const a = h1Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 25 2026, H1): the backend's own libs over H1S.db
  if (FX3) { const a = fx3Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 22 2026, FX3)
  if (P23 && FX2S.on && !FX2S.inner) { const a = fx2Api(method, u, request); if (a !== undefined) return a; }   // NAMED (Nov 21 2026, FX2)
  // NAMED (Nov 20 2026, P3-1): with PHONE_P31=1, a free account's /api/auth/me and Resend email first (p31Api); then P2-3's posts and P2-1's fixtures
  if (P31) { const a = p31Api(method, p); if (a !== undefined) return a; }
  // NAMED (Nov 21 2026, P3-2): with PHONE_P32=1, the profile and the storefront carry the server's verified field (p32Api)
  if (P32) { const a = p32Api(method, p); if (a !== undefined) return a; }
  // NAMED (Nov 23 2026, P3-3): with PHONE_P33=1, P3-3's fixtures (p33Api), then P2-3's posts and P2-1's fixtures
  // NAMED (Nov 30 2026, CB4): with PHONE_CB4=1, the one-step Offer and the Market's photo path (cb4Api), then P3-3's fixtures
  if (CB4M) { const a = cb4Api(method, u, request); if (a !== undefined) return a; }
  if (P33 || CB4M) { const a = p33Api(method, u, request); if (a !== undefined) return a; }
  // NAMED (Nov 23 2026, P3-3): the one category list (GET /api/categories) for the runs that post (the composer requires a category); the rows lib/categories.js answers
  if ((P23 || P31 || P32) && p === "/api/categories") return { categories: P33_CATS };
  const since = "2026-11-07T10:00:00Z";
  // NAMED (Nov 20 2026, P3-1): access.tier "member" and email_verified true (Rose is a member with a confirmed email): no panel, no banner
  if (p === "/api/auth/me") return { user: ROSE, access: { active: true, reason: "subscription", tier: "member", email_verified: true }, subscription: { status: "active", plan: "all_access", current_period_end: ago(-24 * 20), cancel_at_period_end: false } };
  if (p === "/api/auth/refresh") return { token: "phone-check-token", refresh_token: "phone-check-refresh", user: ROSE };
  if (p === "/api/dashboard/top") return topBody();
  if (p === "/api/dashboard/pulse") return { generated_at: new Date(NOW).toISOString(), since: new Date(NOW).toISOString(), running: [], events: [], links: ["grow|sell", "grow|connect", "grow|agents", "sell|connect", "sell|agents", "connect|agents"], _unreadable: [], cached: false };
  if (p === "/api/command-center") return centerBody();
  if (p === "/api/agents") return { agents: AGENTS };
  if (p === "/api/ai/tasks" && method === "GET") { const type = u.searchParams.get("agent_type") || u.searchParams.get("agent"); return { tasks: type ? RUNS.filter(r => r.agent_type === type) : RUNS }; }
  if (/^\/api\/ai\/tasks\/[^/]+$/.test(p)) return { task: RUNS.find(r => r.id === p.split("/").pop()) || RUNS[0] };
  if (p === "/api/proposals") { const st = u.searchParams.get("status"); return { proposals: st ? PROPOSALS.filter(x => x.status === st) : PROPOSALS }; }
  if (p === "/api/analytics/summary") return { stats: { tasksRun: 48, tasksCompleted: 45, contentItems: 23, subscribers: 312, optedIn: 287, campaigns: 4, blogItems: 12, smsItems: 9 } };
  if (p === "/api/store/connections" && method === "GET") return { connections: [STORE], shopify_available: true, etsy_available: true, amazon_available: true, amazon_draft: false };
  if (p === "/api/store/changes") return { changes: [] };
  if (p === "/api/inventory/items" && method === "GET") { const limit = Number(u.searchParams.get("limit") || 25), offset = Number(u.searchParams.get("offset") || 0); return { items: ITEMS.slice(offset, offset + limit), limit, offset, has_more: offset + limit < ITEMS.length }; }
  if (p === "/api/youtube/status") return { youtube_available: true, connected: true, status: "connected", channel_title: "Maple Street", since };
  if (p === "/api/tiktok/status") return { tiktok_available: true, connected: true, status: "connected", display_name: "Maple Street", since };
  if (p === "/api/instagram/status") return { instagram_available: true, connected: true, status: "connected", username: "maplestreet", since };
  if (p === "/api/facebook/status") return { facebook_available: true, connected: true, status: "connected", page_name: "Maple Street", since };
  if (p === "/api/videos" && method === "GET") return { videos: VIDEOS, max_bytes: 524288000, ready_max: 2 };
  if (p === "/api/media") return { media: [] };
  if (p === "/api/instagram/posts" || p === "/api/facebook/posts") return { posts: [] };
  if (p === "/api/tiktok/creator-info") return { creator_nickname: "Maple Street Bakery", privacy_level_options: ["PUBLIC_TO_EVERYONE", "MUTUAL_FOLLOW_FRIENDS", "SELF_ONLY"], comment_disabled: false, duet_disabled: false, stitch_disabled: false, max_video_post_duration_sec: 600 };
  if (p === "/api/business-profile") return { profile: { business_name: "Maple Street Bakery", industry: "Bakery", city: "Portland", website: "https://maplestreet.example" } };
  // NAMED (Nov 19 2026, HQ1): with PHONE_HQ1=1 the preferences remember hq_card_view and hq_orbit (a PUT sets them, null
  // clears them), GET /api/moon answers the fixture MOON, and the music library holds one short track. BEFORE (and still
  // without PHONE_HQ1): preferences answered {} and nothing else, so the 77-page run and its desktop baseline are unchanged.
  if (HQ1 && p === "/api/user/preferences") {
    if (method === "PUT") { let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; } HQS.puts.push(b);
      if ("hq_card_view" in b) HQS.view = b.hq_card_view; if ("hq_orbit" in b) HQS.orbit = b.hq_orbit; return { saved: true }; }
    return { ok: true, preferences: {}, termaximus_active: true, hq_card_view: HQS.view, hq_orbit: HQS.orbit };
  }
  if (HQ1 && p === "/api/moon") { HQS.moonAsks++; return MOON; }
  if (HQ1 && p === "/api/music") return { tracks: [{ id: "c1000000-0000-4000-8000-000000000001", title: "Check Tone", artist: "Phone Check", duration: 4, bytes: 35324 }], playlists: [], used_bytes: 35324, cap_bytes: 1073741824 };
  if (HQ1 && /^\/api\/music\/tracks\/[^/]+\/url$/.test(p)) return { url: ORIGIN + "/__hq1/tone.wav", expires_at: new Date(Date.now() + 3600e3).toISOString() };
  // NAMED (Nov 19 2026, P2-1): with PHONE_P21=1, Home, the Inbox, the profile and Settings, Local answer the fixtures
  // above (p21Api). Without it every one of them answers {} as before, so the page runs and their baselines are unchanged.
  // NAMED (Nov 20 2026, P2-2): with PHONE_P22=1, P2-2's fixtures (p22Api), then P2-1's (the Inbox thread needs them).
  if (P22) { const a = p22Api(method, p); if (a !== undefined) return a; }
  // NAMED (Nov 20 2026, P2-3): with PHONE_P23=1, posts, the feed, comments and follows are lib/posts.js over P23S.db
  // (p23Api, a promise; the request handler awaits every answer), then P2-1's fixtures (the profile, the counts).
  if ((P23 || P31 || P32 || P33 || CB4M || LR4) && P23_IS(p)) return p23Api(method, u, request);   // NAMED (Nov 30 2026, CB4): and PHONE_CB4   // NAMED (Nov 25 2026, LR-4): and PHONE_LR4 (Edit post, the Fix)
    // NAMED (Nov 21 2026, P3-2): and PHONE_P32. NAMED (Nov 23 2026, P3-3): and PHONE_P33
  if (P23) { const a = fx1Api(method, p); if (a !== undefined) return a; }   // NAMED (Nov 20 2026, FX1)
  if (P21 || P22 || P23 || P31 || P32 || P33 || CB4M || LR4) { const a = p21Api(method, p); if (a !== undefined) return a; }   // NAMED (Nov 30 2026, CB4): and PHONE_CB4   // NAMED (Nov 25 2026, LR-4): and PHONE_LR4
    // NAMED (Nov 21 2026, P3-2): and PHONE_P32. NAMED (Nov 23 2026, P3-3): and PHONE_P33
  if (APPLANG && p === "/api/user/preferences") return { ok: true, preferences: {}, app_languages_enabled: true, app_language: APPLANG };   // LANG 2026-12-26: PHONE_LANG. BEFORE: the line below only
  if (p === "/api/user/preferences") return { ok: true, preferences: {} };
  // GIFT 2026-12-28: PHONE_GIFTS=1 adds to these answers exactly what the backend adds with ENABLE_LIVE_GIFTS on: gifts_page on the support
  // settings, page on the gifts notice, and the Gifts page's own answer. BEFORE (and still without it): {} each.
  if (process.env.PHONE_GIFTS === "1" && method === "GET") {
    if (p === "/api/support/me") return { gifts_page: true };
    if (p === "/api/gifts/recent") return { page: true };
    if (p === "/api/live-gifts/page") return { on: true, zone: "America/Los_Angeles", today: "2026-12-28", tiles: { usd: { today: "$25", week: "$25", all: "$65" }, bizcash: { today: 250, week: 250, all: 250 } }, waiting: [], days: [], streams: [], senders: [] };
  }
  if (method !== "GET") return { ok: true };
  return {};
}

/* ── a small static server over the frontend ── */
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json",
  ".png": "image/png", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".webp": "image/webp", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".woff2": "font/woff2", ".mp3": "audio/mpeg", ".pdf": "application/pdf" };
function serve() {
  const root = path.resolve(FRONTEND);
  const server = http.createServer((req, res) => {
    let p;
    try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { res.writeHead(400); res.end(); return; }
    if (p === "/__hq1/tone.wav") { res.writeHead(200, { "Content-Type": "audio/wav", "Content-Length": TONE.length, "Cache-Control": "no-store" }); res.end(TONE); return; }   // HQ1
    if (p.endsWith("/")) p += "index.html";
    // NAMED (Nov 25 2026, LR-4B): PHONE_LR4 step 7b holds bf-safety.js back, then answers it as usual
    // NAMED (Nov 25 2026, LR-4B): PHONE_LR4_SELLER=<file> serves that file as /@rose (to show step 7b fails on an older seller.html)
    if (LR4 && process.env.PHONE_LR4_SELLER && p === "/@rose" && !/[?&]__plain=1/.test(req.url)) { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(fs.readFileSync(process.env.PHONE_LR4_SELLER)); return; }
    // NAMED (Nov 25 2026, H1): PHONE_H1 step 10 holds bf-verified.js back; PHONE_H1_SELLER=<file> serves that file as seller.html
    if (H1 && H1S.verifiedDelay && p === "/scripts/bf-verified.js" && !req.h1Held) { req.h1Held = true; setTimeout(() => server.emit("request", req, res), H1S.verifiedDelay); return; }
    if (H1 && process.env.PHONE_H1_SELLER && p === "/seller.html") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(fs.readFileSync(process.env.PHONE_H1_SELLER)); return; }
    if (LR4 && LR4S.safetyDelay && p === "/scripts/bf-safety.js" && !req.lr4Held) { req.lr4Held = true; setTimeout(() => server.emit("request", req, res), LR4S.safetyDelay); return; }
    // NAMED (Nov 20 2026, P2-3): /p/<id> is the backend's page (lib/postPage.js over P23S.db), as _redirects proxies it
    if ((P23 || P32 || P31) && /^\/p\/[^/]+$/.test(p)) {   // NAMED (Nov 21 2026, P3-2): and PHONE_P32. NAMED (Nov 21 2026, P3-1B): and PHONE_P31
      p23PostPage(p.slice(3)).then(r => { res.writeHead(r.code, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(r.html); },
        e => { res.writeHead(500); res.end(String(e && e.message)); });
      return;
    }
    // NAMED (Nov 25 2026, LR-4): /@handle and /listing/:id are the backend's pages (lib/publicPages.js over the frontend's own files), as _redirects proxies them
    if (LR4 && !/[?&]__plain=1/.test(req.url)) { const html = lr4Page(p); if (html !== null) { res.writeHead(/^\/(@rose|listing\/spring-cake)$/.test(p) ? 200 : 404, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(html); return; } }
    if (P21 || P23 || P32 || LR4) p = p21Rewrite(p);   // NAMED (Nov 25 2026, LR-4): and PHONE_LR4 (?__plain=1: the file as the old rewrite served it)   // NAMED (Nov 21 2026, P3-2): and PHONE_P32   // P2-1: /@handle, /listing/:id, /blog/... as the site rewrites them
    let file = path.resolve(root, "." + p);
    if (!fs.existsSync(file) && fs.existsSync(file + ".html")) file += ".html";
    if (!file.startsWith(root) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file).toLowerCase()] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise(r => server.listen(0, "127.0.0.1", () => r(server)));
}

/* ── Chrome over the DevTools Protocol ── */
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function launch() {
  // NAMED (Dec 10 2026, BZC): this profile is deleted when the check finishes, also after a failure, an error or Ctrl+C
  // (scripts/_tempClean.js); this check's own leftovers older than 3 hours (a hard kill) go first.
  const TC = require("./_tempClean"); TC.sweepStale("bf-phone-");
  const profile = TC.track(fs.mkdtempSync(path.join(os.tmpdir(), "bf-phone-")));   // tracked at once (a spawn that throws leaves nothing)
  const proc = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check",
    "--disable-gpu", "--disable-extensions", "--mute-audio", "--hide-scrollbars",
    // NAMED (Dec 13 2026, FX): the network service runs inside the browser process. Out of process (Chrome's default), a
    // fresh profile on this machine often never sent its first request: Network.requestWillBeSent, then no Fetch.requestPaused,
    // for good (6 of 8 fresh profiles in a scratch probe; every PHONE_P32 run hung at its first page for 540 s). In process,
    // 8 of 8 went through, in 3.4 to 6.1 s. BEFORE no --enable-features flag.
    "--enable-features=NetworkServiceInProcess2,NetworkServiceInProcess",
    "about:blank"], { stdio: "ignore" });
  TC.track(profile, proc);   // NAMED (Dec 10 2026, BZC): and its Chrome, closed before the profile is deleted
  const portFile = path.join(profile, "DevToolsActivePort");
  for (let i = 0; i < 150 && !fs.existsSync(portFile); i++) await sleep(100);
  if (!fs.existsSync(portFile)) throw new Error("Chrome did not open its debugging port");
  let port = "";
  for (let i = 0; i < 50 && !/^\d+$/.test(port); i++) { try { port = fs.readFileSync(portFile, "utf8").split("\n")[0].trim(); } catch (e) { /* still being written */ } if (!/^\d+$/.test(port)) await sleep(100); }
  let list = [];
  for (let i = 0; i < 50 && !list.some(t => t.type === "page"); i++) { try { list = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json(); } catch (e) { /* not yet */ } await sleep(100); }
  const target = list.find(t => t.type === "page");
  if (!target) throw new Error("Chrome opened no page");
  return { proc, profile, ws: target.webSocketDebuggerUrl };
}
function connect(url) {
  const ws = new WebSocket(url);
  let id = 0; const waiting = new Map(), handlers = [];
  ws.onmessage = ev => {
    const msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
    if (msg.id && waiting.has(msg.id)) { const w = waiting.get(msg.id); waiting.delete(msg.id); if (msg.error) w.reject(new Error(msg.error.message)); else w.resolve(msg.result); }
    else if (msg.method) handlers.forEach(h => h(msg));
  };
  const send = (method, params) => new Promise((resolve, reject) => { const n = ++id; waiting.set(n, { resolve, reject }); ws.send(JSON.stringify({ id: n, method, params: params || {} })); });
  return new Promise((resolve, reject) => { ws.onopen = () => resolve({ send, on: h => handlers.push(h), close: () => ws.close() }); ws.onerror = reject; });
}
async function evaluate(cdp, expr) {
  const r = await cdp.send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error("page threw: " + (r.exceptionDetails.exception && r.exceptionDetails.exception.description || r.exceptionDetails.text));
  return r.result.value;
}

/* The owner signed in, a seeded Math.random, and (desktop) animations paused from the first paint. */
const SEED = "try{if(!sessionStorage.getItem('phone_check_out')){localStorage.setItem('bf_token','phone-check-token');localStorage.setItem('bf_user'," + J(J(ROSE)) + ");}}catch(e){}" +
  "(function(){var s=20261119;Math.random=function(){s=(s*1664525+1013904223)>>>0;return s/4294967296;};})();" +
  "(function(){var R=Date,start=R.now(),base=" + NOW + ";function now(){return base+(R.now()-start);}" +
  "function D(){var a=[].slice.call(arguments);if(!(this instanceof D))return new R(now()).toString();return a.length?new (Function.prototype.bind.apply(R,[null].concat(a)))():new R(now());}" +
  "D.prototype=R.prototype;D.now=now;D.UTC=R.UTC;D.parse=R.parse;window.Date=D;})();";
const PAUSE = "(function(){var css='*,*::before,*::after{animation-play-state:paused!important;transition:none!important}';" +
  "function put(){var r=document.documentElement;if(!r)return false;var s=document.createElement('style');s.setAttribute('data-phone-check','pause');s.textContent=css;r.appendChild(s);return true;}" +
  "if(!put()){new MutationObserver(function(m,o){if(put())o.disconnect();}).observe(document,{childList:true});}})();";

/* ── page-side measures ── */
// One sweep of the page at the current scroll: returns every defect kind STEP 1 lists.
const MEASURE = String.raw`(function(){
  var W = innerWidth, H = innerHeight, out = {};
  function shown(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden" || c.opacity === "0") return false; } return true; }
  function name(n){ var c = n.className && n.className.baseVal !== undefined ? n.className.baseVal : n.className; return n.tagName.toLowerCase() + (n.id ? "#" + n.id : "") + (c ? "." + String(c).trim().split(/\s+/).slice(0, 2).join(".") : ""); }
  function txt(n){ return (n.innerText || n.textContent || "").replace(/\s+/g, " ").trim().slice(0, 40); }
  function ownText(n){ for (var c = n.firstChild; c; c = c.nextSibling) if (c.nodeType === 3 && c.nodeValue.trim()) return true; return false; }
  function box(r){ return Math.round(r.left) + "," + Math.round(r.top + scrollY) + " " + Math.round(r.width) + "x" + Math.round(r.height); }
  var all = [].slice.call(document.querySelectorAll("body *"));
  var vis = all.filter(function(n){ var r = n.getBoundingClientRect(); return r.width > 0 && r.height > 0 && shown(n); });
  // 1. horizontal scroll
  out.hscroll = document.documentElement.scrollWidth > W + 1 ? document.documentElement.scrollWidth : 0;
  out.wide = out.hscroll ? vis.filter(function(n){ var r = n.getBoundingClientRect(); if (r.right <= W + 1) return false;
    for (var e = n; e && e.nodeType === 1; e = e.parentElement) if (getComputedStyle(e).position === "fixed") return false;
    for (var p = n.parentElement; p && p !== document.body; p = p.parentElement) { var cs = getComputedStyle(p); if (/auto|scroll|hidden|clip/.test(cs.overflowX) && p.getBoundingClientRect().right <= W + 1) return false; }
    return true; }).slice(0, 5).map(function(n){ return name(n) + " " + box(n.getBoundingClientRect()); }) : [];
  // 2. text cut off: an ellipsis, a line clamp, or own text clipped by its own box
  out.clipped = vis.filter(function(n){ var c = getComputedStyle(n), r = n.getBoundingClientRect(); if (r.width < 3 || r.height < 3) return false;
    if (n.closest("svg") || !txt(n)) return false;
    var ell = c.textOverflow === "ellipsis" && /hidden|clip/.test(c.overflowX) && n.scrollWidth > n.clientWidth + 1;
    var clampd = c.webkitLineClamp && c.webkitLineClamp !== "none" && n.scrollHeight > n.clientHeight + 2;
    if (ell || clampd) return true;
    if (!ownText(n)) return false;
    var clipX = /hidden|clip/.test(c.overflowX) && n.scrollWidth > n.clientWidth + 1;
    var clipY = /hidden|clip/.test(c.overflowY) && n.scrollHeight > n.clientHeight + 2 && c.position !== "absolute";
    if (clipX || clipY) return true;
    // clipped by an ancestor's hidden overflow (a scrolling container is not a clip)
    for (var p = n.parentElement; p && p !== document.body; p = p.parentElement) { var pc = getComputedStyle(p);
      if (/auto|scroll/.test(pc.overflowX)) break;
      if (/hidden|clip/.test(pc.overflowX)) { var pr = p.getBoundingClientRect(); if (pr.width > 2 && (r.left < pr.left - 1 || r.right > pr.right + 1)) return true; break; } }
    return false; }).slice(0, 12).map(function(n){ return name(n) + " \"" + txt(n) + "\""; });
  // 3. fixed or floating elements over text or controls (at this scroll)
  var TAPSEL = "a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=tab],[role=switch],summary,[tabindex]:not([tabindex='-1'])";
  var fixed = vis.filter(function(n){ var c = getComputedStyle(n); if (c.position !== "fixed" && c.position !== "sticky") return false; if (c.pointerEvents === "none") return false;
    var r = n.getBoundingClientRect(); if (r.width * r.height > W * H * 0.5) return false; if (r.bottom <= 0 || r.top >= H) return false;
    var p = n.parentElement; while (p && p !== document.body) { var pc = getComputedStyle(p); if (pc.position === "fixed" || pc.position === "sticky") return false; p = p.parentElement; } return true; });
  out.over = [];
  fixed.forEach(function(f){ var fr = f.getBoundingClientRect(), fc = getComputedStyle(f);
    var hits = vis.filter(function(n){ if (f.contains(n) || n.contains(f)) return false; var c = getComputedStyle(n); if (c.position === "fixed" || c.position === "sticky") return false;
      var inFixed = false; for (var e = n.parentElement; e && e !== document.body; e = e.parentElement) { var ec = getComputedStyle(e); if (ec.position === "fixed" || ec.position === "sticky") { inFixed = true; break; } } if (inFixed) return false;
      if (!(ownText(n) || n.matches(TAPSEL) || /^H[1-6]$/.test(n.tagName))) return false;
      var r = n.getBoundingClientRect(); if (r.width < 2 || r.height < 2) return false;
      var ix = Math.min(r.right, fr.right) - Math.max(r.left, fr.left), iy = Math.min(r.bottom, fr.bottom) - Math.max(r.top, fr.top);
      if (ix <= 1 || iy <= 1) return false;
      // painted over it? the floating element must win the hit test at the shared area's centre
      var x = (Math.max(r.left, fr.left) + Math.min(r.right, fr.right)) / 2, y = (Math.max(r.top, fr.top) + Math.min(r.bottom, fr.bottom)) / 2;
      var top = document.elementFromPoint(x, y); return !!top && f.contains(top); });
    if (hits.length) out.over.push(name(f) + " " + (fc.position) + " over " + hits.slice(0, 3).map(function(n){ return name(n) + " \"" + txt(n).slice(0, 20) + "\""; }).join(", ")); });
  // 4. tap targets under 44 x 44
  out.small = [];
  vis.filter(function(n){ return n.matches(TAPSEL); }).forEach(function(n){
    var t = n, r;
    if (n.tagName === "INPUT" && /checkbox|radio/.test(n.type)) { t = n.closest("label") || (n.id && document.querySelector("label[for='" + n.id + "']")) || n; }
    r = t.getBoundingClientRect();
    if (r.right < 0 || r.left > document.documentElement.scrollWidth) return;
    var c = getComputedStyle(n); if (c.opacity === "0" && t === n) return;
    if (r.width <= 2 || r.height <= 2) return;
    // NAMED (Nov 22 2026, FX3): the Guide's tab, now on the phone too, is the owner's board's 32 x 170 (the desktop's look,
    // drawn at every width); PHONE_FX3 holds it to that size. Every control inside its panel is still held to 44.
    if (n.id === "tmx-guide-tab") return;
    // NAMED (Nov 26 2026, FX4A): the owner's order: the boombox's own controls (inside .bbx, on a page and in music-popout)
    // are drawn as at frontend c792559, out of PH1's 44 px rule (css/bf-phone.css), so they are not held to 44 here either.
    // The bar's music button (.bfm-tag, outside .bbx) still is.
    if (n.closest(".bbx")) return;
    if (n.tagName === "A" && c.display === "inline") { var par = n.parentElement; var pt = (par.innerText || "").replace(/\s+/g, " ").trim(); var lt = (n.innerText || "").replace(/\s+/g, " ").trim(); if (pt.length > lt.length + 8) return; }
    // NAMED (Dec 13 2026, FX): the tap area includes an absolutely positioned ::before or ::after of the control itself (the
    // browser hit-tests a pseudo-element as its element): MS's Talk close (34 x 34, ::before inset -5px) and comment hearts
    // (34 x 44, ::before inset 0 -5px) are 44 x 44 to a finger. Only when the control is positioned (it is then the pseudo's
    // containing block) and the pseudo takes pointer events. BEFORE the control's own box only, so both read as too small.
    if (t === n && c.position !== "static") {
      var bl = parseFloat(c.borderLeftWidth) || 0, bt = parseFloat(c.borderTopWidth) || 0, br = parseFloat(c.borderRightWidth) || 0, bb = parseFloat(c.borderBottomWidth) || 0;
      ["::before", "::after"].forEach(function(ps){ var pc = getComputedStyle(n, ps);
        if (!pc.content || pc.content === "none" || pc.content === "normal" || pc.position !== "absolute" || pc.pointerEvents === "none" || pc.display === "none") return;
        var L = parseFloat(pc.left), R = parseFloat(pc.right), T = parseFloat(pc.top), B = parseFloat(pc.bottom); if ([L, R, T, B].some(isNaN)) return;
        var x1 = r.left + bl + L, x2 = r.right - br - R, y1 = r.top + bt + T, y2 = r.bottom - bb - B; if (x2 <= x1 || y2 <= y1) return;
        var nx1 = Math.min(r.left, x1), nx2 = Math.max(r.right, x2), ny1 = Math.min(r.top, y1), ny2 = Math.max(r.bottom, y2);
        r = { left: nx1, right: nx2, top: ny1, bottom: ny2, width: nx2 - nx1, height: ny2 - ny1 }; });
    }
    if (r.width < 44 - 0.5 || r.height < 44 - 0.5) out.small.push(name(t) + " \"" + txt(t).slice(0, 18) + "\" " + Math.round(r.width) + "x" + Math.round(r.height));
  });
  out.smallCount = out.small.length; out.small = out.small.slice(0, 15);
  // 5. decoration painted over text
  var DECO = /star|nebula|glow|spark|cosmic|galaxy|aurora|particle|twinkle|halo|orb-bg|backdrop|sky/i;
  // NAMED (Nov 22 2026, FX3): BEFORE the Termaximus mist sat under the page on a phone, as decoration. AFTER it is a 56 px
  // button above the page (like the bar), so its own glows and sparkles are the button's face, not decoration over text.
  var decos = vis.filter(function(n){ var c = getComputedStyle(n); var nm = String(n.id) + " " + String(n.className && n.className.baseVal !== undefined ? n.className.baseVal : n.className);
    if (n.closest && n.closest("#tmx-presence-root")) return false;
    return (n.tagName === "CANVAS" || DECO.test(nm)) && (c.position === "fixed" || c.position === "absolute") && !n.matches(TAPSEL) && !ownText(n) && !n.querySelector(TAPSEL); });
  var texts = vis.filter(function(n){ return ownText(n) && !n.closest("svg"); });
  out.deco = [];
  decos.forEach(function(d){ var dr = d.getBoundingClientRect(); if (dr.bottom <= 0 || dr.top >= H) return; var old = d.style.pointerEvents; d.style.setProperty("pointer-events", "auto", "important");
    var cover = texts.filter(function(n){ if (d.contains(n)) return false; var r = n.getBoundingClientRect(); if (r.bottom <= 0 || r.top >= H) return false;
      var x = Math.max(r.left, dr.left), x2 = Math.min(r.right, dr.right), y = Math.max(r.top, dr.top), y2 = Math.min(r.bottom, dr.bottom); if (x2 - x < 2 || y2 - y < 2) return false;
      var st = document.elementsFromPoint((x + x2) / 2, (y + y2) / 2); var di = -1, ni = -1;
      for (var i = 0; i < st.length; i++) { if (di < 0 && (st[i] === d || d.contains(st[i]))) di = i; if (ni < 0 && (st[i] === n || n.contains(st[i]))) ni = i; }
      return di >= 0 && ni >= 0 && di < ni; });
    d.style.pointerEvents = old;
    if (cover.length) out.deco.push(name(d) + " over " + cover.slice(0, 3).map(function(n){ return name(n) + " \"" + txt(n).slice(0, 20) + "\""; }).join(", ")); });
  // 6. empty gaps over 48 px inside a card
  out.gaps = [];
  vis.filter(function(n){ var nm = String(n.className && n.className.baseVal !== undefined ? n.className.baseVal : n.className); if (!/card|panel|tile|box|bf-section/i.test(nm)) return false;
    var c = getComputedStyle(n); var r = n.getBoundingClientRect(); if (r.height < 60 || r.width < 120) return false; if (n.closest("svg")) return false;
    return (c.backgroundColor !== "rgba(0, 0, 0, 0)" || c.backgroundImage !== "none" || parseFloat(c.borderTopWidth) > 0); }).forEach(function(card){
    var cr = card.getBoundingClientRect(), cc = getComputedStyle(card);
    // a display:contents child stands for its own children
    var flat = []; (function add(list){ [].forEach.call(list, function(k){ if (getComputedStyle(k).display === "contents") add(k.children); else flat.push(k); }); })(card.children);
    var kids = flat.filter(function(k){ var r = k.getBoundingClientRect(), c = getComputedStyle(k); return r.width > 0 && r.height > 0 && shown(k) && c.position !== "absolute" && c.position !== "fixed"; })
      .map(function(k){ return k.getBoundingClientRect(); }).sort(function(a, b){ return a.top - b.top; });
    if (!kids.length) return;
    var top = cr.top + parseFloat(cc.borderTopWidth), bottom = cr.bottom - parseFloat(cc.borderBottomWidth);
    var gaps = [], end = kids[0].top - top; if (end > 48) gaps.push("top " + Math.round(end));
    var reach = kids[0].bottom; for (var i = 1; i < kids.length; i++) { var g = kids[i].top - reach; if (g > 48) gaps.push(Math.round(g)); reach = Math.max(reach, kids[i].bottom); }
    if (bottom - reach > 48) gaps.push("bottom " + Math.round(bottom - reach));
    if (gaps.length) out.gaps.push(name(card) + " [" + gaps.join(",") + "]"); });
  out.gaps = out.gaps.slice(0, 10);
  return out;
})()`;

// Every visible element's box (document coordinates), measured twice 700 ms apart; one that moved is set aside.
const BOXES = String.raw`new Promise(function(done){
  function shown(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden") return false; } return true; }
  var els = [].slice.call(document.querySelectorAll("body, body *")).filter(function(n){ return n.tagName !== "SCRIPT" && n.tagName !== "STYLE" && !n.closest("[data-phone-check]"); });
  function own(n){ var s = ""; for (var c = n.firstChild; c; c = c.nextSibling) if (c.nodeType === 3) s += c.nodeValue; return s.replace(/\s+/g, " ").trim().slice(0, 24); }
  function take(){ return els.map(function(n){ if (!n.isConnected || !shown(n)) return null; var r = n.getBoundingClientRect(); if (!(r.width > 0 || r.height > 0)) return null;
    return [Math.round((r.left + scrollX) * 10) / 10, Math.round((r.top + scrollY) * 10) / 10, Math.round(r.width * 10) / 10, Math.round(r.height * 10) / 10]; }); }
  var a = take();
  setTimeout(function(){ var b = take(), list = [];
    els.forEach(function(n, i){ if (!a[i] && !b[i]) return; var key = n.tagName.toLowerCase() + "|" + (n.id || "") + "|" + own(n).replace(/[0-9]/g, "#");
      // decoration: inside an aria-hidden overlay, or a fixed layer that takes no tap (the Termaximus mist)
      var deco = false; for (var q = n; q && q.nodeType === 1; q = q.parentElement) { var qc = getComputedStyle(q); if (qc.position === "fixed" && qc.pointerEvents === "none") { deco = true; break; } }
      for (var e = n; e && e.nodeType === 1; e = e.parentElement) { if (e.getAttribute("aria-hidden") === "true") { for (var f = e; f && f.nodeType === 1; f = f.parentElement) { var fp = getComputedStyle(f).position; if (fp === "fixed" || fp === "absolute") { deco = true; break; } } break; } }
      var moving = !a[i] || !b[i] || a[i].some(function(v, k){ return Math.abs(v - b[i][k]) > 0.5; });
      // LANG 2026-12-26: text of animated elements now compared. BEFORE: animated elements skipped entirely.
      var entry = [key, b[i] || a[i], moving || deco ? 1 : 0];
      if (entry[2]) { var full = ""; for (var t = n.firstChild; t; t = t.nextSibling) if (t.nodeType === 3) full += t.nodeValue; entry.push(full.replace(/\s+/g, " ").trim().replace(/[0-9]/g, "#")); }
      list.push(entry); });
    done({ w: innerWidth, h: document.documentElement.scrollHeight, list: list }); }, 700);
})`;

/* NAMED (Nov 24 2026, LR-3B): NOTHING TO TAP UNDER THE GUIDE TAB. The Guide's tab is fixed at the left edge, 32 px wide and
   centred top to bottom, over the page at every scroll. A button, link, input or other control whose box meets the tab's box
   at ANY reachable scroll (a fixed control: where it is) is under the tab, and fails. Measured with the panel closed; the
   Guide's own controls are its own. Every phone open() runs it once per page and width, in every phone mode (guideRule). */
const GUIDE_CLEAR = String.raw`(function(){
  var tab = document.getElementById("tmx-guide-tab"), root = document.getElementById("tmx-guide-root");
  if (!tab || !root) return null;
  var t = tab.getBoundingClientRect(), tc = getComputedStyle(tab);
  if (t.width < 1 || t.height < 1 || tc.display === "none" || tc.visibility === "hidden") return null;
  if (root.classList.contains("tmx-guide-open")) return { open: true };
  var maxS = Math.max(0, document.documentElement.scrollHeight - innerHeight);
  function shown(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden" || c.opacity === "0") return false; } return true; }
  function fixedUp(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) if (getComputedStyle(e).position === "fixed") return true; return false; }
  function name(n){ var c = n.className && n.className.baseVal !== undefined ? n.className.baseVal : n.className; return n.tagName.toLowerCase() + (n.id ? "#" + n.id : "") + (c ? "." + String(c).trim().split(/\s+/).slice(0, 2).join(".") : ""); }
  var SEL = "a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[role=switch],summary,[tabindex]:not([tabindex='-1'])";
  var hits = [];
  [].forEach.call(document.querySelectorAll(SEL), function(n){
    if (root.contains(n)) return;
    var r = n.getBoundingClientRect(); if (r.width < 2 || r.height < 2 || !shown(n)) return;
    if (r.left >= t.right - 0.5 || r.right <= t.left + 0.5) return;
    var under;
    if (fixedUp(n)) under = r.top < t.bottom - 0.5 && r.bottom > t.top + 0.5;
    else { var a = r.top + scrollY - t.bottom, b = r.bottom + scrollY - t.top; under = a < maxS && b > 0 && a < b; }
    if (under) hits.push(name(n) + " \"" + (n.innerText || n.getAttribute("aria-label") || n.value || "").replace(/\s+/g, " ").trim().slice(0, 24) + "\" " +
      Math.round(r.left) + "," + Math.round(r.top + scrollY) + " " + Math.round(r.width) + "x" + Math.round(r.height));
  });
  return { tab: [Math.round(t.left), Math.round(t.top), Math.round(t.width), Math.round(t.height)], hits: hits };
})()`;
const guideSeen = new Set();
let guideTabs = 0;
const guideHits = {};   // NAMED (Nov 25 2026, HOTFIX-G1): page@width -> every hit
async function guideRule(cdp, page, w) {
  const key = page + "@" + w;
  if (guideSeen.has(key)) return;
  guideSeen.add(key);
  const g = await evaluate(cdp, GUIDE_CLEAR);
  if (!g || g.open) return;   // no Guide on this page (or it is open: its own sheet)
  guideTabs++;
  if (g.hits.length) guideHits[key] = g.hits;   // NAMED (Nov 25 2026, HOTFIX-G1)
  // NAMED (Nov 25 2026, HOTFIX-G1): LISTED, NOT MOVED. Three tab panels (role="tabpanel", tabindex="0": a keyboard focus stop,
  // not a tap target) are as wide as their card, so they cannot clear the tab without moving a container, which HOTFIX-G1
  // forbids. They are listed in the HOTFIX-G1 report for the owner to decide; each run prints them and does not count them.
  // Every control inside them, and every other control on every page, is still held to the rule.
  const LISTED = /^div#(agPanel-run|ccPanel-command|edPanel-text)\.deck-panel[. ]/;
  const listed = g.hits.filter(x => LISTED.test(x)), hits = g.hits.filter(x => !LISTED.test(x));
  if (listed.length) { guideListed++; console.log("    listed  " + page + " at " + w + ": a tab panel under the Guide tab, not moved (HOTFIX-G1 report): " + J(listed)); }
  check(page + " at " + w + ": nothing to tap under the Guide tab (" + g.tab.join(",") + ")", hits.length === 0, hits.length + " " + J(hits.slice(0, 8)));
}
let guideListed = 0;   // NAMED (Nov 25 2026, HOTFIX-G1)

/* NAMED (Nov 25 2026, H1B): NOTHING TO TAP UNDER THE RESTING MIST (MIST_CLEAR, the same idea as GUIDE_CLEAR). The mist
   (#tmx-presence-root, Termaximus's presence) rests fixed at the bottom right, 56 x 56, 16 px above the bottom bar. With the
   page scrolled to its END (worked out from the boxes, as GUIDE_CLEAR does, so nothing scrolls and no feed loads more), no
   button, link, input or other tappable element may meet the mist's box; a fixed control is judged where it is. The mist's own
   parts and the Guide's are their own. Every phone open() runs it, in every phone mode, PHONE_COMPARE included. */
const MIST_CLEAR = String.raw`(function(){
  var mist = document.getElementById("tmx-presence-root");
  if (!mist) return null;
  var m = mist.getBoundingClientRect(), mc = getComputedStyle(mist);
  if (m.width < 1 || m.height < 1 || mc.display === "none" || mc.visibility === "hidden" || mc.opacity === "0") return null;
  var guide = document.getElementById("tmx-guide-root");
  var maxS = Math.max(0, document.documentElement.scrollHeight - innerHeight);
  function shown(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden" || c.opacity === "0") return false; } return true; }
  function fixedUp(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) if (getComputedStyle(e).position === "fixed") return true; return false; }
  function name(n){ var c = n.className && n.className.baseVal !== undefined ? n.className.baseVal : n.className; return n.tagName.toLowerCase() + (n.id ? "#" + n.id : "") + (c ? "." + String(c).trim().split(/\s+/).slice(0, 2).join(".") : ""); }
  var SEL = "a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[role=switch],summary,[tabindex]:not([tabindex='-1'])";
  // a box that scrolls (a wide code block, a list) is touched too: it counts as tappable
  var els = [].slice.call(document.querySelectorAll(SEL));
  [].forEach.call(document.querySelectorAll("body *"), function(n){ if (els.indexOf(n) !== -1) return; var c = getComputedStyle(n);
    if ((/(auto|scroll)/.test(c.overflowX) && n.scrollWidth > n.clientWidth + 1) || (/(auto|scroll)/.test(c.overflowY) && n.scrollHeight > n.clientHeight + 1)) { var q = n.getBoundingClientRect(); if (!(q.left <= m.left && q.right >= m.right && q.top <= m.top && q.bottom >= m.bottom)) els.push(n); } });   // a scroller that holds the whole mist is the canvas, not under it
  /* NAMED (Nov 26 2026, FX4B): BEFORE a fixed control was a hit whenever its box met the mist's, even where a sheet drawn above
     the mist held it (the members panel's "Go to Home" and "Not now" at z-index 1000, the List a Product and Edit Listing windows
     at 200, the mist at 46): the mist sat beneath them and covered nothing. AFTER a fixed control counts only where the mist is
     drawn ABOVE it at some point of their overlap (elementsFromPoint order, the mist made hit-testable for the test); one the
     mist is beneath is listed, not failed. A control in the page's flow is judged by its box, as before. */
  function mistAbove(n, r){ var L = Math.max(r.left, m.left), Rr = Math.min(r.right, m.right), T = Math.max(r.top, m.top), B = Math.min(r.bottom, m.bottom);
    var pe = mist.style.getPropertyValue("pointer-events"), pp = mist.style.getPropertyPriority("pointer-events"), above = false;
    mist.style.setProperty("pointer-events", "auto", "important");
    for (var y = T + Math.min(1, (B - T) / 2); y < B && !above; y += 4) for (var x = L + Math.min(1, (Rr - L) / 2); x < Rr && !above; x += 4) {
      var st = document.elementsFromPoint(x, y), im = -1, ic = -1;
      for (var i = 0; i < st.length; i++) { if (im < 0 && mist.contains(st[i])) im = i; if (ic < 0 && (st[i] === n || n.contains(st[i]))) ic = i; }
      if (im >= 0 && ic >= 0 && im < ic) above = true; }   // a point counts only where the control itself is there (not its rounded corner)
    if (pe) mist.style.setProperty("pointer-events", pe, pp); else mist.style.removeProperty("pointer-events");
    return above; }
  var hits = [], beneath = [];
  els.forEach(function(n){
    if (mist.contains(n) || (guide && guide.contains(n))) return;
    var r = n.getBoundingClientRect(); if (r.width < 2 || r.height < 2 || !shown(n)) return;
    if (r.left >= m.right - 0.5 || r.right <= m.left + 0.5) return;
    var top = fixedUp(n) ? r.top : r.top + scrollY - maxS, bottom = top + r.height;   // where it sits once the page is at its end
    if (top < m.bottom - 0.5 && bottom > m.top + 0.5) (fixedUp(n) && !mistAbove(n, r) ? beneath : hits).push(name(n) + " \"" + (n.innerText || n.getAttribute("aria-label") || n.value || "").replace(/\s+/g, " ").trim().slice(0, 24) + "\" " +
      Math.round(r.left) + "," + Math.round(r.top + scrollY) + " " + Math.round(r.width) + "x" + Math.round(r.height) + (fixedUp(n) ? " fixed" : ""));
  });
  return { mist: [Math.round(m.left), Math.round(m.top), Math.round(m.width), Math.round(m.height)], end: maxS, hits: hits, beneath: beneath };
})()`;
const mistHits = {};   // page@width -> every hit
let mistPages = 0;
async function mistRule(cdp, page, w, at) {
  const g = await evaluate(cdp, MIST_CLEAR);
  if (!g) return;   // no mist on this page
  mistPages++;
  if (g.hits.length) mistHits[page + "@" + w] = g.hits;
  check((at || page + " at " + w + ": ") + "MIST_CLEAR: nothing to tap under the resting mist with the page at its end (" + g.mist.join(",") + ")", g.hits.length === 0, g.hits.length + " " + J(g.hits.slice(0, 8)) + (g.beneath && g.beneath.length ? " (the mist beneath: " + J(g.beneath.slice(0, 4)) + ")" : ""));
}

/* ── open a page at a size ── */
async function open(cdp, origin, page, w, h, phone) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: phone ? 2 : 1, mobile: phone, screenWidth: w, screenHeight: h });
  await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: phone, maxTouchPoints: phone ? 5 : 1 });
  await cdp.send("Emulation.setUserAgentOverride", { userAgent: phone ? IPHONE_UA : DESK_UA, platform: phone ? "iPhone" : "Win32" });
  await cdp.send("Page.navigate", { url: "about:blank" });
  await sleep(120);
  await cdp.send("Page.navigate", { url: origin + "/" + page });
  // NAMED (Dec 13 2026, FX): up to 30 s for the page to load, not 8. A fresh Chrome profile holds its very first request 3 to 6 s
  // (a scratch probe), so the first page of a run (the first width, 360) could still be loading when its steps ran: the
  // intermittent "first page at 360" failures of P23, P31, P32 and P33. Later pages load in well under a second and leave
  // the loop at once. BEFORE i < 80 (8 s), then the steps ran on whatever had loaded.
  for (let i = 0; i < 300; i++) { try { if (await evaluate(cdp, "document.readyState === 'complete'")) break; } catch (e) { /* navigating */ } await sleep(100); }
  await sleep(phone ? 1600 : 1800);
  if (phone && MODE === "check" && !COMPARE && !SHOTS && !LANGSET) await guideRule(cdp, page, w);   // NAMED (Nov 24 2026, LR-3B): every phone mode. NAMED (Nov 25 2026, HOTFIX-G1): but PHONE_COMPARE
  if (phone && MODE === "check" && !SHOTS && !LANGSET) await mistRule(cdp, page, w);   // NAMED (Nov 25 2026, H1B): MIST_CLEAR, every phone mode, PHONE_COMPARE too
}
async function shotPage(cdp, file, w) {
  const hgt = await evaluate(cdp, "Math.min(document.documentElement.scrollHeight, 9000)");
  const r = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { x: 0, y: 0, width: w, height: hgt, scale: 1 } });
  fs.writeFileSync(file, Buffer.from(r.data, "base64"));
}
let DESK_UA = "";
let exceptionsSeen = () => [];   // NAMED (Nov 22 2026, FX3)
const PAGE_WATCH = { t: null };   // NAMED (Dec 13 2026, FX): the per-page watchdog's timer (the page loop, cleared in its finally). BEFORE none

/* ── the dashboard's own checks (PH1) ── */
const ORBIT = String.raw`(function(){
  var core = document.getElementById("orbitCore"), stage = document.getElementById("orbitStage");
  var cr = core ? core.getBoundingClientRect() : null, sr = stage ? stage.getBoundingClientRect() : null;
  var ps = [].slice.call(document.querySelectorAll(".orbit-portal[data-portal]")).map(function(b){ var disc = b.querySelector(".orbit-disc"), lab = b.querySelector(".orbit-portal-name");
    var r = disc.getBoundingClientRect(), lr = lab.getBoundingClientRect(), lc = getComputedStyle(lab);
    return { name: b.getAttribute("data-portal"), cx: r.left + r.width / 2, cy: r.top + r.height / 2, w: r.width, h: r.height, label: lab.textContent.trim(),
      labelFull: lab.scrollWidth <= lab.clientWidth + 1 && lab.scrollHeight <= lab.clientHeight + 1 && lc.textOverflow !== "ellipsis" && !/hidden|clip/.test(lc.overflowX),
      labelIn: lr.left >= -0.5 && lr.right <= innerWidth + 0.5, lbox: [lr.left, lr.top, lr.right, lr.bottom] }; });
  var hit = function(a, b){ return a[0] < b[2] - 0.5 && a[2] > b[0] + 0.5 && a[1] < b[3] - 0.5 && a[3] > b[1] + 0.5; };
  var clash = [];
  ps.forEach(function(p, i){ ps.forEach(function(q, j){ if (j > i && hit(p.lbox, q.lbox)) clash.push(p.name + "/" + q.name); });
    if (cr && hit(p.lbox, [cr.left, cr.top, cr.right, cr.bottom])) clash.push(p.name + "/core"); });
  var below = document.querySelector(".orbit-below"), goal = document.getElementById("orbitGoalSet"), week = document.querySelector(".orbit-week");
  var br = below ? below.getBoundingClientRect() : null;
  return { core: cr ? { cx: cr.left + cr.width / 2, cy: cr.top + cr.height / 2, w: cr.width } : null, portals: ps, clash: clash,
    stageTop: sr ? Math.round(sr.top - document.getElementById("orbitPanel").getBoundingClientRect().top) : null,
    topGap: sr && ps.length ? Math.round(Math.min.apply(null, ps.map(function(p){ return p.cy - p.h / 2; })) - sr.top) : null,
    below: br ? { y: Math.round(br.top), w: Math.round(br.width), panelW: Math.round(document.getElementById("orbitPanel").clientWidth), stageBottom: Math.round(sr.bottom) } : null,
    goalIn: !!(goal && below && below.contains(goal)), goalH: goal ? Math.round(goal.getBoundingClientRect().height) : 0, week: week ? week.textContent : null,
    hscroll: document.documentElement.scrollWidth - innerWidth };
})()`;

(async () => {
  for (const d of ["before", "after"]) fs.mkdirSync(path.join(OUT, d), { recursive: true });
  const server = await serve();
  const origin = "http://127.0.0.1:" + server.address().port;
  const chrome = await launch();
  let cdp;
  const defects = {}, boxes = {};
  const exceptions = [];
  exceptionsSeen = () => exceptions.slice();   // NAMED (Nov 22 2026, FX3): fx3Run reads the page errors
  let currentPage = "";
  try {
    cdp = await connect(chrome.ws);
    cdp.on(async msg => {
      if (msg.method === "Runtime.exceptionThrown") { const d = msg.params.exceptionDetails; exceptions.push(currentPage + ": " + ((d.exception || {}).description || d.text).split("\n")[0]); return; }
      if (msg.method !== "Fetch.requestPaused") return;
      const { requestId, request } = msg.params;
      let u; try { u = new URL(request.url); } catch (e) { return; }
      try {
        if (u.origin === origin || u.protocol === "data:" || u.protocol === "blob:") await cdp.send("Fetch.continueRequest", { requestId });
        else if (u.hostname === API_HOST) {
          // NAMED (Nov 20 2026, P2-2): an answer may carry its own status ({ __status, __body }: moderation.html for a
          // member who is not the owner); every other answer is 200 as before.
          // NAMED (Nov 20 2026, P2-3): awaited (PHONE_P23's answers are promises; every other answer is a value, as before)
          const ans = request.method === "OPTIONS" ? "" : await api(request.method, u, request);
          const code = ans && ans.__status ? ans.__status : 200;
          const body = ans === "" ? "" : J(ans && ans.__status ? ans.__body : ans);
          await cdp.send("Fetch.fulfillRequest", { requestId, responseCode: code, body: Buffer.from(body).toString("base64"),
            responseHeaders: [{ name: "Content-Type", value: "application/json" }, { name: "Access-Control-Allow-Origin", value: "*" },
              { name: "Access-Control-Allow-Headers", value: "*" }, { name: "Access-Control-Allow-Methods", value: "GET,POST,PUT,PATCH,DELETE,OPTIONS" }] });
        } else if ((P23 || P32 || H1 || CB4M) && u.origin === P23_STORAGE) {   // NAMED (Nov 30 2026, CB4): and PHONE_CB4 (the listing's photos)   // NAMED (Nov 21 2026, P3-2): and PHONE_P32. NAMED (Nov 25 2026, H1): and PHONE_H1 (the Market's photos)
          // NAMED (Nov 20 2026, P2-3): a post's photos, the frontend's own brand pictures
          const pic = P21_IMG[(u.pathname.length % P21_IMG.length)];
          await cdp.send("Fetch.fulfillRequest", { requestId, responseCode: 200, body: fs.readFileSync(path.join(FRONTEND, pic)).toString("base64"),
            responseHeaders: [{ name: "Content-Type", value: "image/png" }, { name: "Access-Control-Allow-Origin", value: "*" }] });
        } else if ((HQ1 || FX3) && request.url === MOON_PHOTO) {   // NAMED (Nov 22 2026, FX3): and PHONE_FX3
          // HQ1: the Oracle's moon photo (Wikimedia) answered by a stand-in disc, so the moon draws with no outside request
          await cdp.send("Fetch.fulfillRequest", { requestId, responseCode: 200, body: Buffer.from(MOON_STANDIN).toString("base64"),
            responseHeaders: [{ name: "Content-Type", value: "image/svg+xml" }, { name: "Access-Control-Allow-Origin", value: "*" }] });
        } else await cdp.send("Fetch.failRequest", { requestId, errorReason: "BlockedByClient" });
      } catch (e) { /* the page moved on */ }
    });
    await cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
    await cdp.send("Runtime.enable");
    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    await cdp.send("Network.setBypassServiceWorker", { bypass: true });
    DESK_UA = (await cdp.send("Browser.getVersion")).userAgent.replace("HeadlessChrome", "Chrome");
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: SEED });

    const baselineFile = n => path.join(OUT, "desktop-baseline-" + n + ".json");
    let baseline = null;
    if (MODE === "check") {
      baseline = {};
      fs.readdirSync(OUT).filter(f => /^desktop-baseline-.*\.json$/.test(f)).forEach(f => Object.assign(baseline, JSON.parse(fs.readFileSync(path.join(OUT, f), "utf8"))));
    }

    ORIGIN = origin;
    if (HQ1) { await hq1Run(cdp, origin); PAGES = []; }
    else if (P21) { await p21Run(cdp, origin); PAGES = []; }
    else if (P22) { await p22Run(cdp, origin); PAGES = []; }   // NAMED (Nov 20 2026, P2-2)
    else if (P23) { await p23Run(cdp, origin); PAGES = []; }   // NAMED (Nov 20 2026, P2-3)
    else if (P31) { await p31Run(cdp, origin); PAGES = []; }   // NAMED (Nov 20 2026, P3-1)
    else if (P32) { await p32Run(cdp, origin); PAGES = []; }   // NAMED (Nov 21 2026, P3-2)
    else if (FX3) { await fx3Run(cdp, origin); PAGES = []; }   // NAMED (Nov 22 2026, FX3)
    else if (P33) { await p33Run(cdp, origin); PAGES = []; }   // NAMED (Nov 23 2026, P3-3)
    else if (CB4M) { await cb4Run(cdp, origin); PAGES = []; }   // NAMED (Nov 30 2026, CB4)
    else if (LR2) { await lr2Run(cdp, origin); PAGES = []; }   // NAMED (Nov 23 2026, LR-2)
    else if (LR3) { await lr3Run(cdp, origin); PAGES = []; }   // NAMED (Nov 24 2026, LR-3)
    else if (LR4) { await lr4Run(cdp, origin); PAGES = []; }   // NAMED (Nov 25 2026, LR-4)
    else if (H1) { await h1Run(cdp, origin); PAGES = []; }   // NAMED (Nov 25 2026, H1)
    else if (LANGMENUS) { await langMenus(cdp, origin); PAGES = []; }   // LANG 2026-12-26: PHONE_LANGMENUS. BEFORE: no such run
  else if (LANGSET) { await langRun(cdp, origin); PAGES = []; }   // LANG 2026-12-26: PHONE_LANGSET. BEFORE: no such run
    else if (COMPARE) { await compareRun(cdp, origin); PAGES = []; }   // NAMED (Nov 25 2026, HOTFIX-G1)
    else if (SHOTS) { await shotsRun(cdp, origin); PAGES = []; }   // NAMED (Nov 25 2026, HOTFIX-G1)
    else if (GUIDE_SCAN) {   // NAMED (Nov 24 2026, LR-3B): only the Guide-tab rule, every listed page at 360, 390 and 430
      for (const page of PAGES) { currentPage = page; for (const [w, h] of PHONES) { await open(cdp, origin, page, w, h, true);
        if (!(await evaluate(cdp, "!!document.getElementById('tmx-guide-tab')"))) continue;   // the sideways check judges the room the Guide adds
        const sw = await evaluate(cdp, "document.documentElement.scrollWidth"); check(page + " at " + w + ": no horizontal scroll (" + sw + ")", sw <= w + 1, sw > w + 1 ? J(await evaluate(cdp, "[].slice.call(document.querySelectorAll('body, body *')).filter(function(n){var r=n.getBoundingClientRect();if(r.right<=" + (w + 1) + ")return false;for(var e=n.parentElement;e;e=e.parentElement)if(e.getBoundingClientRect().right>" + (w + 1) + "&&e!==document.body&&e!==document.documentElement)return false;return !n.closest('#tmx-presence-root,#tmx-chat,#tmx-chat-glow-wrap');}).slice(0,6).map(function(n){var r=n.getBoundingClientRect();return n.tagName.toLowerCase()+(n.id?'#'+n.id:'')+'.'+String(n.className&&n.className.baseVal!==undefined?n.className.baseVal:n.className).split(' ')[0]+' '+Math.round(r.left)+'..'+Math.round(r.right);})")) : ""); } }
      console.log("  PHONE_GUIDE: " + PAGES.length + " pages, " + guideTabs + " page-widths draw the Guide tab, " + guideListed + " with a listed tab panel (HOTFIX-G1)");
      // NAMED (Nov 25 2026, HOTFIX-G1): every hit, uncut (the check's detail stops at 900 characters), to guide-hits-<batch>.json
      fs.mkdirSync(OUT, { recursive: true }); fs.writeFileSync(path.join(OUT, "guide-hits-" + BATCH + ".json"), J(guideHits, null, 1));
      PAGES = [];
    }
    else console.log("browserCheckPhone (" + MODE + ", batch " + BATCH + ", " + PAGES.length + " pages)");
    // NAMED (Dec 13 2026, FX): a page that runs past PAGE_LIMIT_S (PHONE_PAGE_LIMIT_S, default 90 s: the slowest pages take about
    // 35 s from a fresh Chrome, about 20 s inside a batch) is one FAIL that names it, and the run ends, its Chrome closed and its
    // profile removed (the process exit handler of scripts/_tempClean.js). BEFORE no limit: one stalled page held the whole
    // batch until an outside timeout killed it, with no line saying which page.
    const PAGE_LIMIT_S = Number(process.env.PHONE_PAGE_LIMIT_S) || 90;
    for (const page of PAGES) {
      currentPage = page;
      clearTimeout(PAGE_WATCH.t);
      PAGE_WATCH.t = setTimeout(() => { failures++; console.log("    FAIL  " + page + ": the page did not finish within " + PAGE_LIMIT_S + " s (PHONE_PAGE_LIMIT_S); the run stops here");
        console.log("\n" + failures + " FAILED, " + passes + " passed"); try { chrome.proc.kill(); } catch (e) { /* gone */ } process.exit(1); }, PAGE_LIMIT_S * 1000);
      console.log("\n  " + page);
      defects[page] = {};
      for (const [w, h] of PHONES) {
        await open(cdp, origin, page, w, h, true);
        const atRest = await evaluate(cdp, "scrollTo(0,0)," + MEASURE);
        await shotPage(cdp, path.join(OUT, MODE === "before" ? "before" : "after", fileOf(page, w, h)), w);
        await evaluate(cdp, "scrollTo(0,document.documentElement.scrollHeight),true");
        await sleep(350);
        const atEnd = await evaluate(cdp, MEASURE);
        const d = { hscroll: atRest.hscroll, wide: atRest.wide, clipped: atRest.clipped, overAtRest: atRest.over, overAtEnd: atEnd.over,
          small: atRest.small, smallCount: atRest.smallCount, deco: atRest.deco.concat(atEnd.deco.filter(x => atRest.deco.indexOf(x) === -1)), gaps: atRest.gaps };
        defects[page][w] = d;
        if (MODE === "before") {
          const n = (d.hscroll ? 1 : 0) + d.clipped.length + d.overAtRest.length + d.overAtEnd.length + d.smallCount + d.deco.length + d.gaps.length;
          console.log("    " + w + ": " + n + " finding(s)" + (d.hscroll ? ", scrolls sideways to " + d.hscroll : ""));
        } else {
          const at = page + " at " + w + ": ";
          check(at + "no horizontal scroll", !d.hscroll, J(d.wide));
          check(at + "no text cut off (ellipsis or clipped)", d.clipped.length === 0, J(d.clipped));
          // NAMED (Nov 19 2026, P2-1): the bottom bar, like the Guide, floats over the scrolling page by design: judged at the end
          const restOver = d.overAtRest.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x));
          check(at + "no fixed element over a heading, text, button or link (the Guide at the end of the page, every other one at rest too)", restOver.length === 0 && d.overAtEnd.length === 0, J(restOver.concat(d.overAtEnd)));
          check(at + "every tap target is at least 44 x 44", d.smallCount === 0, d.smallCount + " " + J(d.small));
          check(at + "decoration is under the text", d.deco.length === 0, J(d.deco));
          check(at + "no empty gap over 48 px inside a card", d.gaps.length === 0, J(d.gaps));
          await barChecks(cdp, page, w);   // P2-1
          if (page === "dashboard.html") await dashboardChecks(cdp, origin, w, h);
        }
      }
      // the desktop
      if (ONLY === "phone") continue;
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: PAUSE }).then(async ({ identifier }) => {
        await open(cdp, origin, page, DESK[0], DESK[1], false);
        await evaluate(cdp, "scrollTo(0,0),true");
        const b = await evaluate(cdp, BOXES);
        await shotPage(cdp, path.join(OUT, MODE === "before" ? "before" : "after", fileOf(page, DESK[0], DESK[1])), DESK[0]);
        await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
        if (MODE === "before") { boxes[page] = b; console.log("    1440: " + b.list.length + " visible elements recorded (" + b.list.filter(x => x[2]).length + " moving, set aside)"); }
        else desktopCompare(page, baseline[page], b);
      });
    }
    if (MODE === "before") {
      if (ONLY !== "desktop") fs.writeFileSync(path.join(OUT, "defects-before-" + BATCH + ".json"), J(defects, null, 1));
      if (ONLY !== "phone") fs.writeFileSync(baselineFile(BATCH), J(boxes));
    } else if (ONLY !== "desktop" && !HQ1 && !P21 && !P23 && !COMPARE && !SHOTS && !LANGSET) fs.writeFileSync(path.join(OUT, "defects-after-" + BATCH + ".json"), J(defects, null, 1));
  } finally {
    clearTimeout(PAGE_WATCH.t);   // NAMED (Dec 13 2026, FX): the page watchdog ends with the run. BEFORE no watchdog
    try { cdp && cdp.close(); } catch (e) { /* gone */ }
    try { chrome.proc.kill(); } catch (e) { /* gone */ }
    require("./_tempClean").remove(chrome.profile, chrome.proc);   // NAMED (Dec 10 2026, BZC): Chrome closed, then the profile deleted with short retries (scripts/_tempClean.js; a warning line if it still cannot go). BEFORE the profile was never deleted
    server.close();
  }
  const ex = exceptions.filter((v, i, a) => a.indexOf(v) === i);
  if (ex.length) console.log("\n  page exceptions (reported, not counted): " + J(ex.slice(0, 10)));
  if (MODE === "before") console.log("\nRecorded " + PAGES.length + " pages to " + OUT);
  else console.log("\n" + (failures === 0 ? "ALL " + passes + " CHECKS PASSED" : failures + " FAILED, " + passes + " passed"));
  setTimeout(() => process.exit(MODE === "check" && failures ? 1 : 0), 300);
})().catch(e => { console.log("ERROR " + e.stack); setTimeout(() => process.exit(1), 300); });

/* At 1440 every baseline element is matched (same tag, id and own text, box within 1 px), and nothing new shows. */
// LANG 2026-12-26: text of animated elements now compared. BEFORE: animated elements skipped entirely.
// The words of every element the box comparison sets aside (the Guide panel's tips and the like), whole, against
// animated-text-lang.json beside the baselines (page and width -> the words, digits masked, in name order). Their boxes still move freely.
function movingText(b) { return b.list.filter(x => x[2] && x[3] && !/^div\|tmx-shoot\|/.test(String(x[0]))).map(x => x[3]).sort(); }
function textDiff(before, now) { const gone = [], fresh = now.slice(); before.forEach(t => { const i = fresh.indexOf(t); if (i < 0) gone.push(t); else fresh.splice(i, 1); }); return { gone, fresh }; }
let ANIMATED = null;
function animatedText(page, w, now) {
  if (ANIMATED === null) { const f = path.join(COMPARE_DIR, "animated-text-lang.json"); ANIMATED = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : {}; }
  const want = ANIMATED[page + "@" + w]; if (!want) return;
  const d = textDiff(want, movingText(now));
  check(page + " at " + w + ": the words of its " + want.length + " animated texts are the same", !d.gone.length && !d.fresh.length, J({ gone: d.gone.slice(0, 6), fresh: d.fresh.slice(0, 6) }));
}
function desktopCompare(page, base, now) {
  animatedText(page, 1440, now);
  if (!base) { check(page + " at 1440: a desktop baseline exists", false, "none recorded"); return; }
  const movingKeys = new Set(base.list.filter(x => x[2]).map(x => x[0]).concat(now.list.filter(x => x[2]).map(x => x[0])));
  const pool = new Map();
  now.list.filter(x => !movingKeys.has(x[0])).forEach(x => { if (!pool.has(x[0])) pool.set(x[0], []); pool.get(x[0]).push(x[1]); });
  const missing = [];
  base.list.filter(x => !movingKeys.has(x[0])).forEach(x => {
    const list = pool.get(x[0]) || [];
    const i = list.findIndex(b => b.every((v, k) => Math.abs(v - x[1][k]) <= 1));
    if (i === -1) missing.push(x[0] + " " + x[1].join(","));
    else list.splice(i, 1);
  });
  const extra = [];
  pool.forEach((list, k) => list.forEach(b => extra.push(k + " " + b.join(","))));
  check(page + " at 1440: every element's box equals the baseline within 1 px (" + base.list.length + " elements, " + movingKeys.size + " moving set aside), page height " + base.h + " = " + now.h,
    missing.length === 0 && extra.length === 0 && Math.abs(base.h - now.h) <= 1, J({ missing: missing.slice(0, 8), extra: extra.slice(0, 8), missingCount: missing.length, extraCount: extra.length }));
}

async function dashboardChecks(cdp, origin, w, h) {
  await evaluate(cdp, "scrollTo(0,0),true");
  await sleep(300);
  const o = await evaluate(cdp, ORBIT);
  const at = "dashboard at " + w + ": ";
  const dist = o.core ? o.portals.map(p => Math.hypot(p.cx - o.core.cx, p.cy - o.core.cy)) : [];
  check(at + "the orbit has a core and five portals", !!o.core && o.portals.length === 5, J(o));
  check(at + "the five portals sit on a circle round the core (distance equal within 2 px)", dist.length === 5 && Math.max.apply(null, dist) - Math.min.apply(null, dist) <= 2, J(dist.map(Math.round)));
  check(at + "each portal disc is at least 44 px", o.portals.length === 5 && o.portals.every(p => p.w >= 44 && p.h >= 44), J(o.portals.map(p => p.name + " " + Math.round(p.w) + "x" + Math.round(p.h))));
  check(at + "all five labels are shown in full, inside the screen", o.portals.length === 5 && o.portals.every(p => p.label && p.labelFull && p.labelIn && p.ell !== "ellipsis"), J(o.portals.map(p => [p.name, p.label, p.labelFull, p.labelIn])));
  check(at + "no two labels overlap, and none overlaps the core", o.clash.length === 0, J(o.clash));
  check(at + "no empty space above the orbit (the top disc within 52 px of the stage's top)", o.topGap !== null && o.topGap <= 52, J({ topGap: o.topGap, stageTop: o.stageTop }));
  check(at + "THIS WEEK and the goal button sit under the orbit at the card's full width", !!o.below && o.below.y >= o.below.stageBottom - 1 && Math.abs(o.below.w - (o.below.panelW - 24)) <= 2 && o.goalIn && o.goalH >= 44 && /this week/i.test(o.week || ""), J({ below: o.below, goalIn: o.goalIn, goalH: o.goalH, week: o.week }));
  // A: the top bar's two rows
  const bar = await evaluate(cdp, "(function(){function c(sel){var n=document.querySelector(sel);if(!n)return null;var r=n.getBoundingClientRect();return {l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),cy:Math.round(r.top+r.height/2),h:Math.round(r.height),shown:r.width>0&&getComputedStyle(n).display!=='none'};}" +
    "return {brand:c('.topbar-brand'),music:c('.topbar > .bfm-float'),avatar:c('#userAvatar'),agents:c('#agentsNavBtn'),orb:c('#oracleNavBtn'),tmx:c('#tmxPresenceToggle'),settings:c('#settingsNavBtn'),logout:c('.topbar .logout'),bar:c('.topbar'),num:(document.querySelector('.topbar-agents-num')||{}).textContent};})()");
  const row1 = [bar.brand, bar.music, bar.avatar], row2 = [bar.agents, bar.orb, bar.tmx];
  check(at + "top bar row 1: the logo and BizForce AI on the left, the music button and the R avatar on the right, on one centre line", row1.every(x => x && x.shown) &&
    Math.max.apply(null, row1.map(x => x.cy)) - Math.min.apply(null, row1.map(x => x.cy)) <= 2 && bar.brand.l < bar.music.l && bar.music.r <= bar.avatar.l && bar.avatar.r <= bar.bar.r, J(bar));
  check(at + "top bar row 2: AGENTS, the orb and TERMAXIMUS, the same height, under row 1, evenly across the full width", row2.every(x => x && x.shown) &&
    row2.every(x => x.h === row2[0].h && x.t >= bar.avatar.b) && Math.abs((bar.orb.l - bar.agents.r) - (bar.tmx.l - bar.orb.r)) <= 2 && bar.agents.l - bar.bar.l <= 24 && bar.bar.r - bar.tmx.r <= 24, J(row2));
  check(at + "Settings and Sign Out are off the top bar (in the avatar menu); the agent count reads 18", !bar.settings.shown && !bar.logout.shown && bar.num === "18", J([bar.settings, bar.logout, bar.num]));
  // the avatar menu
  const menu = await evaluate(cdp, "(function(){var a=document.getElementById('userAvatar');if(!a)return null;a.click();return new Promise(function(r){setTimeout(function(){var m=document.getElementById('bfAvatarMenu');" +
    "var items=m?[].filter.call(m.querySelectorAll('a,button'),function(n){var b=n.getBoundingClientRect();return b.width>=44&&b.height>=44&&getComputedStyle(m).display!=='none';}).map(function(n){return n.textContent.trim();}):[];" +
    "r({open:!!m&&getComputedStyle(m).display!=='none'&&m.getBoundingClientRect().height>0,items:items,expanded:a.getAttribute('aria-expanded')});},250);});})()");
  check(at + "tapping the R avatar opens a menu with Settings and Sign Out", !!menu && menu.open && menu.items.indexOf("Settings") !== -1 && menu.items.indexOf("Sign Out") !== -1 && menu.expanded === "true", J(menu));
  if (w !== 390) return;
  const settings = await evaluate(cdp, "(function(){var m=document.getElementById('bfAvatarMenu');var s=[].filter.call(m.querySelectorAll('a'),function(n){return n.textContent.trim()==='Settings';})[0];return s?s.getAttribute('href'):null;})()");
  check(at + "Settings in the menu goes to settings.html", settings === "settings.html", J(settings));
  await evaluate(cdp, "(function(){var m=document.getElementById('bfAvatarMenu');var s=[].filter.call(m.querySelectorAll('a'),function(n){return n.textContent.trim()==='Settings';})[0];s.click();return true;})()");
  await sleep(1500);
  const url1 = await evaluate(cdp, "location.pathname");
  check(at + "tapping Settings opens the Settings page", url1 === "/settings.html", url1);
  await open(cdp, origin, "dashboard.html", w, h, true);
  await evaluate(cdp, "document.getElementById('userAvatar').click(),true");
  await sleep(300);
  await evaluate(cdp, "sessionStorage.setItem('phone_check_out','1'),true");
  await evaluate(cdp, "(function(){var m=document.getElementById('bfAvatarMenu');var s=[].filter.call(m.querySelectorAll('button'),function(n){return n.textContent.trim()==='Sign Out';})[0];s.click();return true;})()");
  await sleep(1800);
  const after = await evaluate(cdp, "({path:location.pathname,token:(function(){try{return localStorage.getItem('bf_token');}catch(e){return 'x';}})()})");
  check(at + "tapping Sign Out signs out (bf_token removed, off the dashboard)", after.token === null && after.path !== "/dashboard.html", J(after));
  // sign the owner back in for the next size
  await evaluate(cdp, "sessionStorage.removeItem('phone_check_out')," + J(SEED) + ",true").catch(() => null);
  await evaluate(cdp, SEED + "true");
}

/* ══ HQ1 (Nov 19 2026): the phone dashboard's card views, orbit toggle, Oracle moon and the boombox's sound on load ══
   PHONE_HQ1=1. At each width: for every portal x view (Large, Compact, Grid) x orbit (shown, hidden), no sideways
   scroll, no text cut off, every tap target 44 x 44, and Compact and Grid hold one row or tile per Large card in the
   same order with the same link; the view row, the chips, the sizes the brief gives; Swap from a row and from a tile.
   At 390 also: the 30 screenshots (Downloads\hq1), a reload keeps both choices (the device copy at once, the
   server's once it answers), the moon's phase and drawing equal oracle.html's, and the boombox plays on load only
   with "Play when I open BizForce" on and no pause in this visit (an agent page and the dashboard). */
const HQ_STATE = `(function(){var r=document.getElementById("orbitTop");return {view:r&&r.getAttribute("data-hq-view"),orbit:r&&r.getAttribute("data-hq-orbit"),open:window.BFOrbit&&window.BFOrbit.state.open,
  local:(function(){try{return [localStorage.getItem("bf_hq_view"),localStorage.getItem("bf_hq_orbit")];}catch(e){return null;}})()};})()`;
const HQ_LINKS = `(function(){var O=window.BFOrbit;
  var cards=[].slice.call(document.querySelectorAll("#orbitMain > .orbit-main-box")).concat(document.getElementById("orbitGrid").hidden?[]:[].slice.call(document.querySelectorAll("#orbitGrid > .orbit-box")));
  function slug(c){return c.getAttribute("data-card")||(c.classList.contains("orbit-dir")?"agent-directory":"?");}
  function href(c){var a=c.querySelector("a.bf-btn");return a?a.getAttribute("href"):((O.tools()[slug(c)]||{}).href||null);}
  var rows=[].slice.call(document.querySelectorAll("#hqList > .hq-item")).map(function(it){var a=it.querySelector("a.hq-link");return {slug:it.getAttribute("data-card"),href:a&&a.getAttribute("href")};});
  return {cards:cards.map(function(c){return {slug:slug(c),href:href(c)};}),rows:rows};})()`;
const HQ_MEASURE = `(function(){
  function r(n){var b=n.getBoundingClientRect();return {w:b.width,h:b.height,l:b.left,t:b.top};}
  function vis(n){if(!n)return false;var b=n.getBoundingClientRect();if(!(b.width>0&&b.height>0))return false;for(var e=n;e&&e.nodeType===1;e=e.parentElement){if(getComputedStyle(e).display==="none")return false;}return true;}
  var btns=[].slice.call(document.querySelectorAll("#hqViewRow button")).filter(vis);
  var chips=[].slice.call(document.querySelectorAll("#hqChips > .hq-chip")).filter(vis);
  var items=[].slice.call(document.querySelectorAll("#hqList > .hq-item")).filter(vis);
  var lefts={};items.forEach(function(it){lefts[Math.round(r(it).l)]=1;});
  var cols=Object.keys(lefts).length, gaps=[];
  for(var i=cols;i<items.length;i++){var a=r(items[i-cols]),b=r(items[i]);gaps.push(Math.round((b.t-(a.t+a.h))*10)/10);}
  var colGap=cols===2&&items.length>1?Math.round((r(items[1]).l-(r(items[0]).l+r(items[0]).w))*10)/10:null;
  return {row:vis(document.getElementById("hqViewRow")),title:(document.getElementById("hqSetTitle")||{}).textContent,
    btns:btns.map(function(b){var x=r(b);return {id:b.id||b.getAttribute("data-view"),w:x.w,h:x.h,label:b.getAttribute("aria-label")||"",pressed:b.getAttribute("aria-pressed")};}),
    chips:chips.map(function(c){var x=r(c);return {p:c.getAttribute("data-portal"),w:x.w,h:x.h,open:c.classList.contains("is-open")};}),
    stage:vis(document.getElementById("orbitStage")),cards:vis(document.getElementById("orbitMain")),items:items.length,
    minH:Math.min.apply(null,items.map(function(it){return r(it.querySelector(".hq-link")).h;}).concat([999])),cols:cols,gaps:gaps,colGap:colGap,
    mores:[].slice.call(document.querySelectorAll("#hqList .hq-more")).filter(vis).map(function(m){var x=r(m);return Math.round(x.w)+"x"+Math.round(x.h);}),
    icons:items.map(function(it){var n=it.querySelector(".hq-icon > .bf-neon-icon");return n?Math.round(r(n).w)+"x"+Math.round(r(n).h):"none";})};})()`;
const HQ_TITLES = { grow: "GROW TOOLS", sell: "SELL TOOLS", connect: "CONNECT TOOLS", agents: "AGENT TOOLS", oracle: "THE ORACLE" };

/* NAMED (Nov 22 2026, FX3): the abyss sun in the orbit's centre, as drawn (HQ1 and P2-3's FX2 section read it) */
const ABYSS_READ = String.raw`(function(){var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  var core=document.getElementById('orbitCore'),s=core&&core.querySelector('.hq-core-abyss'),cv=s&&s.querySelector('canvas'),ring=core&&core.querySelector('.hq-gold-ring');
  if(!s)return null;var cs=getComputedStyle(s),painted=0,ch=document.getElementById('tmx-chat'),chs=ch?getComputedStyle(ch):null;
  try{var x=cv.getContext('2d').getImageData(0,0,cv.width,cv.height).data;for(var i=3;i<x.length;i+=4)if(x[i]>0)painted++;}catch(e){painted=-1;}
  return {open:document.getElementById('orbitTop').getAttribute('data-hq-open'),core:R(core),disc:R(s),canvas:R(cv),first:core.firstChild===s,disp:cs.display,radius:cs.borderTopLeftRadius,overflow:cs.overflow,
    inner:core.clientWidth,chatBg:chs&&chs.backgroundImage,chatSize:chs&&chs.backgroundSize,chatColor:chs&&chs.backgroundColor,chatAnim:chs&&chs.animationName,chatDur:chs&&chs.animationDuration,
    bgImage:cs.backgroundImage,bgColor:cs.backgroundColor,grads:(cs.backgroundImage.match(/radial-gradient/g)||[]).length,size:cs.backgroundSize,anim:cs.animationName,dur:cs.animationDuration,
    glow:cs.boxShadow,filter:cs.filter,after:getComputedStyle(s,'::after').content,before:getComputedStyle(s,'::before').content,painted:painted,
    info:window.BFHqViews&&window.BFHqViews.abyss?window.BFHqViews.abyss():null,ring:R(ring),ringDisp:ring&&getComputedStyle(ring).display,
    green:[].map.call(document.querySelectorAll('#orbitTop .orbit-core-halo,#orbitTop .orbit-core-arc,#orbitTop .orbit-goal-arc'),function(n){return getComputedStyle(n).display;}),
    coreMoon:!!core.querySelector('[data-hq-moon]'),nodeMoon:!!document.querySelector('.orbit-portal[data-portal=oracle] [data-hq-moon=node]'),chipMoon:!!document.querySelector('[data-hq-moon=chip]')};})()`;
async function hq1Run(cdp, origin) {
  fs.mkdirSync(HQ1_OUT, { recursive: true });
  console.log("browserCheckPhone HQ1 (the phone dashboard's views, orbit toggle, Oracle moon, boombox sound on load) at " + HQ1_WIDTHS.join(", "));
  // a token that names the owner (bf-music.js reads the member's id from it); the SEED's sign-in otherwise as before
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const PORTALS = ["grow", "sell", "connect", "agents", "oracle"], VIEWS = ["large", "compact", "grid"], ORBITS = ["shown", "hidden"];
  const HT = { 360: 780, 390: 844, 430: 932 };
  const pick = (sel) => ev("(function(){var b=document.querySelector(" + J(sel) + ");if(!b)return false;b.click();return true;})()");
  const fresh = async (w) => {
    HQS.view = null; HQS.orbit = null; HQS.puts = [];
    await open(cdp, origin, "sw.js", w, HT[w], true);
    await ev("(function(){try{localStorage.removeItem('bf_hq_view');localStorage.removeItem('bf_hq_orbit');localStorage.removeItem('bf_main_boxes');sessionStorage.clear();}catch(e){}return true;})()");
    await open(cdp, origin, "dashboard.html", w, HT[w], true);
  };
  for (const w of HQ1_WIDTHS) {
    const at = "HQ1 dashboard at " + w + ": ";
    await fresh(w);
    const d0 = await ev(HQ_STATE);
    check(at + "a member who never chose sees Compact with the orbit shown", d0.view === "compact" && d0.orbit === "shown", J(d0));
    for (const orbit of ORBITS) {
      if ((await ev(HQ_STATE)).orbit !== orbit) await pick("#hqOrbitBtn");
      for (const view of VIEWS) {
        await pick('.hq-view-btn[data-view="' + view + '"]');
        await sleep(250);
        const bad = { hscroll: [], clipped: [], small: [], links: [], row: [], orbit: [], sizes: [], fixed: [] };
        for (const p of PORTALS) {
          if (orbit === "hidden") await pick('#hqChips > .hq-chip[data-portal="' + p + '"]');
          else await ev("window.BFOrbit.open(" + J(p) + "),true");
          await sleep(320);
          await ev("scrollTo(0,0),true");
          const m = await ev(MEASURE), q = await ev(HQ_MEASURE), L = await ev(HQ_LINKS), s = await ev(HQ_STATE);
          if (m.hscroll) bad.hscroll.push(p + " " + J(m.wide));
          if (m.clipped.length) bad.clipped.push(p + " " + J(m.clipped));
          if (m.smallCount) bad.small.push(p + " " + J(m.small));
          // NAMED (Nov 21 2026, P3-1B): BEFORE only the Guide was set aside at rest, so the P2-1 bottom bar, fixed over the dashboard's
          // lower content by design, failed 14 of these. AFTER the bar is set aside at rest the same way P2-1's checks do, and the end
          // of the page is judged with the bar and the Guide included (below).
          const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x)); if (over.length) bad.fixed.push(p + " " + J(over));
          if (view === "large") { if (L.rows.length || !q.cards) bad.links.push(p + " rows " + L.rows.length + ", cards shown " + q.cards); }
          else if (!L.cards.length || J(L.rows) !== J(L.cards) || L.rows.some(x => !x.href)) bad.links.push(p + " " + J({ cards: L.cards, rows: L.rows }).slice(0, 300));
          const pressed = q.btns.filter(b => b.pressed === "true").map(b => b.id).sort().join();
          const wantPressed = [view].concat(orbit === "shown" ? ["hqOrbitBtn"] : []).sort().join();
          if (!q.row || q.title !== HQ_TITLES[p] || q.btns.map(b => b.id).join() !== "large,compact,grid,hqOrbitBtn" || q.btns.some(b => b.w < 43.5 || b.h < 43.5 || b.label.length < 4) || pressed !== wantPressed || s.view !== view || s.open !== p)
            bad.row.push(p + " " + J({ title: q.title, btns: q.btns, s }));
          if (orbit === "hidden" ? (q.stage || q.chips.map(c => c.p).join() !== PORTALS.join() || q.chips.some(c => c.w < 43.5 || c.h < 43.5) || q.chips.filter(c => c.open).map(c => c.p).join() !== p)
            : (!q.stage || q.chips.length)) bad.orbit.push(p + " " + J({ stage: q.stage, chips: q.chips }));
          if (view === "compact" && (q.cols !== 1 || q.minH < 59.5 || q.gaps.some(g => Math.abs(g - 8) > 0.6) || q.icons.some(x => x !== "40x40") || J(q.mores) !== J(["44x44", "44x44"])))
            bad.sizes.push(p + " " + J(q));
          if (view === "grid" && (q.cols !== 2 || q.minH < 119.5 || Math.abs(q.colGap - 10) > 0.6 || q.gaps.some(g => Math.abs(g - 10) > 0.6) || J(q.mores) !== J(["44x44", "44x44"])))
            bad.sizes.push(p + " " + J(q));
          if (w === 390) {
            await ev("(function(){var t=document.getElementById('orbitTop').getBoundingClientRect().top+scrollY;scrollTo(0,Math.max(0,t-8));return true;})()");
            await sleep(150);
            const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
            fs.writeFileSync(path.join(HQ1_OUT, "dashboard-390x844-" + p + "-" + view + "-orbit-" + orbit + ".png"), Buffer.from(shot.data, "base64"));
          }
        }
        // NAMED (Nov 21 2026, P3-1B): the END of the dashboard, the bar and the Guide included: nothing fixed covers the last content
        await ev("scrollTo(0,document.documentElement.scrollHeight),true");
        await sleep(350);
        const endM = await ev(MEASURE);
        const endOver = endM.over.filter(x => !/ sticky over /.test(x));
        await ev("scrollTo(0,0),true");
        const c = at + view + ", orbit " + orbit + ", all five portals: ";
        check(c + "no horizontal scroll", !bad.hscroll.length, J(bad.hscroll));
        check(c + "no text cut off", !bad.clipped.length, J(bad.clipped));
        check(c + "every tap target at least 44 x 44", !bad.small.length, J(bad.small));
        check(c + "no fixed element over text or a control at rest (the bar and the Guide are judged at the end)", !bad.fixed.length, J(bad.fixed));
        check(c + "at the end of the dashboard no fixed element covers anything (the bar and the Guide included)", endOver.length === 0, J(endM.over));
        check(c + (view === "large" ? "the PH1 cards shown, no list" : "one " + (view === "grid" ? "tile" : "row") + " per Large card, the same order and the same link"), !bad.links.length, J(bad.links));
        check(c + "the view row: the set's title, Large, Compact, Grid and the orbit button, 44 px, labelled, the pressed ones right", !bad.row.length, J(bad.row));
        check(c + (orbit === "hidden" ? "the orbit hidden, five 44 px chips in order, the open one highlighted" : "the orbit shown, no chips"), !bad.orbit.length, J(bad.orbit));
        if (view !== "large") check(c + (view === "compact" ? "rows at least 60 px, 8 px apart, 40 px icon tiles, Swap 44 px on the two main boxes" : "two columns 10 px apart, tiles at least 120 px, Swap 44 px on the two main boxes"), !bad.sizes.length, J(bad.sizes).slice(0, 600));
      }
    }
    // Swap, from a Compact row and a Grid tile
    for (const view of ["compact", "grid"]) {
      await pick('.hq-view-btn[data-view="' + view + '"]');
      await ev("window.BFOrbit.open('sell'),true"); await sleep(250);
      const before = await ev("window.BFOrbit.mains()");
      await pick('#hqList > .hq-item[data-main="0"] > button.hq-more'); await sleep(200);
      const choice = await ev("(function(){var b=[].slice.call(document.querySelectorAll('#hqList .orbit-swap-list button[data-tool]')).filter(function(x){return window.BFOrbit.mains().indexOf(x.getAttribute('data-tool'))===-1;})[0];if(!b)return null;var t=b.getAttribute('data-tool');b.click();return t;})()");
      await sleep(300);
      const after = await ev("({mains:window.BFOrbit.mains(),first:(document.querySelector('#hqList > .hq-item')||{getAttribute:function(){return null;}}).getAttribute('data-card'),large:(document.querySelector('#orbitMain > .orbit-main-box')||{getAttribute:function(){return null;}}).getAttribute('data-card')})");
      check(at + "Swap from a " + (view === "grid" ? "Grid tile" : "Compact row") + " (the 44 px button): the main box changes to the tool chosen, in the list and in the Large cards",
        !!choice && after.mains[0] === choice && after.first === choice && after.large === choice && after.mains[1] === before[1], J({ before, choice, after }));
      await pick('#hqList > .hq-item[data-main="0"] > button.hq-more'); await sleep(200);
      await ev("(function(){var b=document.querySelector('#hqList .orbit-swap-list button[data-tool=" + J(before[0]) + "]');if(b)b.click();return true;})()"); await sleep(250);
    }
    if (w !== 390) continue;

    // a reload keeps both choices
    await pick('.hq-view-btn[data-view="grid"]'); await sleep(150);
    if ((await ev(HQ_STATE)).orbit !== "hidden") await pick("#hqOrbitBtn");
    await sleep(400);
    const sent = { view: HQS.view, orbit: HQS.orbit };
    await open(cdp, origin, "dashboard.html", w, HT[w], true);
    const r1 = await ev(HQ_STATE);
    check(at + "the choice is saved to the server (PUT hq_card_view grid, hq_orbit hidden) and a reload keeps both", sent.view === "grid" && sent.orbit === "hidden" && r1.view === "grid" && r1.orbit === "hidden", J({ sent, r1 }));
    await ev("(function(){try{localStorage.removeItem('bf_hq_view');localStorage.removeItem('bf_hq_orbit');}catch(e){}return true;})()");
    await open(cdp, origin, "dashboard.html", w, HT[w], true);
    const r2 = await ev(HQ_STATE);
    check(at + "on a device with no copy (another phone), the server's choice comes back", r2.view === "grid" && r2.orbit === "hidden" && J(r2.local) === J(["grid", "hidden"]), J(r2));
    HQS.view = "large"; HQS.orbit = "shown";
    await open(cdp, origin, "dashboard.html", w, HT[w], true);
    const r3 = await ev(HQ_STATE);
    check(at + "the server's value wins once loaded (changed elsewhere to Large, shown), and this device's copy follows", r3.view === "large" && r3.orbit === "shown" && J(r3.local) === J(["large", "shown"]), J(r3));

    // the moon: the same phase and drawing as oracle.html
    HQS.moonAsks = 0;
    await open(cdp, origin, "oracle.html", w, HT[w], true);
    await sleep(800);
    const om = await ev("({phase:(document.getElementById('celMoonPhase')||{}).textContent,paths:[].map.call(document.querySelectorAll('#abyssMoon path'),function(p){return p.getAttribute('d');})})");
    await fresh(w);
    await ev("window.BFOrbit.open('oracle'),true"); await sleep(900);
    const dm = await ev("(function(){var out={};['node','core'].forEach(function(k){var n=document.querySelector('[data-hq-moon='+k+']');var b=n?n.getBoundingClientRect():{width:0};" +
      "out[k]=n?{phase:n.getAttribute('data-moon-phase'),angle:n.getAttribute('data-moon-angle'),live:n.getAttribute('data-moon-live'),hidden:n.hidden,w:Math.round(b.width),paths:[].map.call(n.querySelectorAll('path'),function(p){return p.getAttribute('d');}),img:!!n.querySelector('image')}:null;});" +
      // NAMED (Nov 21 2026, FX2): the centre's Sun. NAMED (Nov 22 2026, FX3): BEFORE the Sun (.hq-core-sun, its img). AFTER the abyss sun
      "var s=document.querySelector('#orbitCore .hq-core-abyss'),cv=s&&s.querySelector('canvas'),q=s?s.getBoundingClientRect():{width:0};out.sun=s?{shown:getComputedStyle(s).display!=='none',w:Math.round(q.width),canvas:!!cv,running:!!(window.BFHqViews&&window.BFHqViews.abyss&&(window.BFHqViews.abyss()||{}).running)}:null;return out;})()");
    const gold = await ev("(function(){var t=document.getElementById('hqSetTitle');var cs=getComputedStyle(t);" +
      "return {title:t.classList.contains('hq-gold'),anim:cs.animationName,size:cs.backgroundSize,img:cs.backgroundImage.slice(0,40),icons:document.querySelectorAll('#hqList .hq-gold-glyph').length,rings:[].filter.call(document.querySelectorAll('.hq-gold-ring'),function(n){return getComputedStyle(n).display!=='none';}).length};})()");
    await shotPage(cdp, path.join(HQ1_OUT, "oracle-set-moon-and-gold-390.png"), 390).catch(() => null);
    await pick("#hqOrbitBtn"); await sleep(500);
    const cm = await ev("(function(){var n=document.querySelector('[data-hq-moon=chip]');var b=n?n.getBoundingClientRect():{width:0};return n?{phase:n.getAttribute('data-moon-phase'),hidden:n.hidden,w:Math.round(b.width),paths:[].map.call(n.querySelectorAll('path'),function(p){return p.getAttribute('d');})}:null;})()");
    check(at + "oracle.html shows the live phase (" + om.phase + ")", om.phase === MOON.phaseName && om.paths.length > 0, J(om).slice(0, 300));
    check(at + "the ORACLE node's moon: the same live phase and the same drawing (every path) as oracle.html's, drawn on the disc",
      !!dm.node && dm.node.phase === om.phase && dm.node.angle === String(MOON.phaseAngle) && dm.node.live === "true" && !dm.node.hidden && dm.node.w >= 44 && dm.node.img && J(dm.node.paths) === J(om.paths), J(dm.node).slice(0, 400));
    // NAMED (Nov 21 2026, FX2): BEFORE "the centre's moon while ORACLE is open: the same". AFTER the centre is the Sun (a NASA SDO
    // image, brand/sun-sdo-hmi-20261121.webp) in the same gold ring; the node and the chip keep the moon.
    check(at + "the centre while ORACLE is open: the abyss sun (60 px or more, its stars running), no moon", !dm.core && !!dm.sun && dm.sun.shown && dm.sun.canvas && dm.sun.running && dm.sun.w >= 60, J([dm.core, dm.sun]).slice(0, 300));   // NAMED (Nov 22 2026, FX3): BEFORE the Sun (loaded, its NASA file)
    check(at + "the ORACLE chip's moon (orbit hidden): the same", !!cm && cm.phase === om.phase && !cm.hidden && cm.w >= 20 && J(cm.paths) === J(om.paths), J(cm).slice(0, 300));
    check(at + "the gold with ORACLE open: the title's shine is tmx-gold-shimmer at 260% 260%, the rings on the node and the centre, the four Oracle tools' icons gold",
      gold.title && gold.anim === "tmx-gold-shimmer" && gold.size === "260% 260%" && /linear-gradient/.test(gold.img) && gold.icons === 4 && gold.rings >= 2, J(gold));

    // the boombox's sound on load
    const TRACK = "c1000000-0000-4000-8000-000000000001";
    const store = (autoplay, wasPlaying) => ({ v: 1, uid: ROSE.id, track_id: TRACK, position: 0, volume: 0.8, queue: [TRACK], autoplay, was_playing: wasPlaying });
    // the audio elements the player made (src, error, paused): the detail of a failure
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "(function(){var A=window.Audio;if(!A)return;window.__hqAud=[];window.Audio=function(s){var a=s===undefined?new A():new A(s);window.__hqAud.push(a);return a;};window.Audio.prototype=A.prototype;})();" });
    const music = "({armed:!!(window.BFMusic&&window.BFMusic.armed()),playing:!!(window.BFMusic&&window.BFMusic.playing()),aud:(window.__hqAud||[]).map(function(x){return [String(x.src).slice(-14),x.error&&x.error.code,x.paused,x.readyState];}),msg:((document.querySelector('.bfm-msg,.bfm-status,[data-bfm-msg]')||{}).textContent||'').slice(0,80),held:(function(){try{return sessionStorage.getItem('bf_music_live_held');}catch(e){return 'x';}})()})";
    async function load(page, st) {
      await open(cdp, origin, "sw.js", w, HT[w], true);
      await ev("(function(){try{sessionStorage.removeItem('bf_music_live_held');sessionStorage.removeItem('bf_music_live');" + (st ? "localStorage.setItem('bf_music'," + J(J(st)) + ");" : "") + "}catch(e){}return true;})()");
      await open(cdp, origin, page, w, HT[w], true);
      await sleep(700);
    }
    async function press() {
      await ev("(function(){if(document.activeElement&&document.activeElement.blur)document.activeElement.blur();return true;})()");
      await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "x", code: "KeyX", windowsVirtualKeyCode: 88 });
      await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "x", code: "KeyX", windowsVirtualKeyCode: 88 });
      await sleep(1500);
      return ev(music);
    }
    for (const page of ["agents/seo.html", "dashboard.html"]) {
      const a = "HQ1 boombox on " + page + " at " + w + ": ";
      await load(page, store(false, true));
      const off0 = await ev(music), off1 = await press();
      check(a + "\"Play when I open BizForce\" off, music playing on the last page: nothing plays on load, nothing is armed, a key press starts nothing", !off0.playing && !off0.armed && !off1.playing, J([off0, off1]));
      await load(page, store(true, false));
      const on0 = await ev(music), on1 = await press();
      check(a + "with it on: the track starts on load (or, where sound must wait, on the first key press)", (on0.playing || on0.armed) && on1.playing, J([on0, on1]));
      await ev("window.BFMusic.pause(),true"); await sleep(300);
      const other = page === "dashboard.html" ? "agents/seo.html" : "dashboard.html";
      await open(cdp, origin, other, w, HT[w], true);
      await sleep(700);
      const p0 = await ev(music), p1 = await press();
      check(a + "with it on but paused here, the next page (" + other + ") stays silent, even after a key press", !p0.playing && !p0.armed && !p1.playing && p0.held === ROSE.id, J([p0, p1]));
    }
  }
}

/* ══ P2-1 (Nov 19 2026): the bottom bar on every page, and P2-1's own pages ══ */
const BAR_STATE = String.raw`(function(){
  var bar = document.getElementById("bf-tabbar");
  function vis(n){ if (!n) return false; var r = n.getBoundingClientRect(); if (!(r.width > 0 && r.height > 0)) return false;
    for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden") return false; } return true; }
  function nm(t){ var c = t.className && t.className.baseVal !== undefined ? t.className.baseVal : t.className; return t.tagName.toLowerCase() + (t.id ? "#" + t.id : "") + (c ? "." + String(c).trim().split(/\s+/)[0] : ""); }
  var path = location.pathname.replace(/^\/+/, ""); if (!path) path = "index.html";
  var out = { path: path, shown: vis(bar), iw: innerWidth, ih: innerHeight };
  if (!out.shown) return out;
  var br = bar.getBoundingClientRect();
  out.h = Math.round(br.height); out.bottomGap = Math.round(innerHeight - br.bottom); out.w = Math.round(br.width);
  out.items = [].map.call(bar.children, function(n){ var r = n.getBoundingClientRect(); return { tab: n.getAttribute("data-tab"), w: Math.round(r.width), h: Math.round(r.height), cur: n.getAttribute("aria-current") }; });
  out.active = (bar.querySelector("[aria-current=page]") || { getAttribute: function(){ return null; } }).getAttribute("data-tab");
  var g = document.getElementById("tmx-presence-root");   // NAMED (Nov 22 2026, FX3): BEFORE the Guide's book button (gone); AFTER the mist, 16 px above the bar
  if (vis(g)) { var gr = g.getBoundingClientRect(); out.guide = [Math.round(gr.left), Math.round(gr.top), Math.round(gr.right), Math.round(gr.bottom)];
    out.guideOverlap = !(gr.bottom <= br.top + 0.5 || gr.top >= br.bottom - 0.5 || gr.right <= br.left + 0.5 || gr.left >= br.right - 0.5); }
  // anything else painted over the bar: 20 points across it, at three heights; the topmost must be the bar
  var cover = [];
  for (var i = 0; i < 20; i++) { var x = br.left + (i + 0.5) * br.width / 20;
    [br.top + 4, br.top + br.height / 2, br.bottom - 4].forEach(function(y){ var t = document.elementFromPoint(x, y); if (!t || bar.contains(t)) return;
      var big = t.closest && t.closest(".bfm-float"); if (big && big.getBoundingClientRect().height >= 300) return;   // the big music player covers it by design
      var k = nm(t); if (cover.indexOf(k) === -1) cover.push(k); }); }
  out.cover = cover;
  return out;
})()`;

async function barChecks(cdp, page, w) {
  let s = await evaluate(cdp, BAR_STATE);
  if (s.iw !== w) { await sleep(600); s = await evaluate(cdp, BAR_STATE); }   // a page that redirects (index.html to the dashboard) is measured once it has settled
  const file = s.path;
  const want = BAR_HIDDEN.indexOf(file) === -1 && barLoads(file);
  const at = page + " at " + w + ": ";
  check(at + "the bottom bar is " + (want ? "shown" : "not shown") + " (" + file + ", P2-1)", s.shown === want, J(s));
  if (want) check(at + "the page is no wider than the screen, so the fixed bar and the Guide sit on it (layout viewport " + s.iw + " = " + w + ")", s.iw === w, J(s));
  if (!want || !s.shown) return;
  check(at + "the bar is at the very bottom, 56 px or more, five items each 44 x 44 or more, " + (BAR_ACTIVE[file] || "hq") + " active",
    s.h >= 56 && s.bottomGap === 0 && s.items.length === 5 && s.items.every(i => i.w >= 44 && i.h >= 44) && s.active === (BAR_ACTIVE[file] || "hq"), J(s));
  check(at + "nothing else is painted over the bar (the big music player excepted) and the mist clears it", s.cover.length === 0 && !s.guideOverlap, J({ cover: s.cover, guide: s.guide }));
}

async function p21Run(cdp, origin) {
  fs.mkdirSync(P21_OUT, { recursive: true });
  console.log("browserCheckPhone P2-1 (the bottom bar's addresses, signed out, Home, the Inbox, the profile, the Create sheet) at " + P21_WIDTHS.join(", "));
  // a token that names the owner (the Inbox and the profile read the member's id from it); signed out when phone_check_out is set
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");" +
    "else{localStorage.removeItem('bf_token');localStorage.removeItem('bf_user');localStorage.removeItem('bf_refresh_token');}}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const viewShot = async (file) => { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P21_OUT, file), Buffer.from(r.data, "base64")); };

  // 1. the addresses the site rewrites to a page on disk, signed in, at 390
  // NAMED (Nov 29 2026, CB2B, the owner's answer 4): BEFORE listing/wool-hat had no bar signed in. AFTER it has (signed out still none, below)
  for (const [addr, want] of [["@rose", true], ["listing/wool-hat", true], ["blog/rose", false], ["blog/rose/first-post", false]]) {
    await open(cdp, origin, addr, 390, 844, true);
    const s = await ev(BAR_STATE);
    check("P21 /" + addr + " signed in at 390: the bar is " + (want ? "shown" : "not shown"), s.shown === want, J(s));
  }
  // 2. signed out: no bar anywhere; Home and an Inbox address are kept to come back to after sign-in
  await open(cdp, origin, "sw.js", 390, 844, true);
  await ev("sessionStorage.setItem('phone_check_out','1'),true");
  for (const pg of ["listing.html", "seller.html?u=rose", "@rose", "index.html"]) {
    await open(cdp, origin, pg, 390, 844, true);
    const s = await ev(BAR_STATE);
    check("P21 " + pg + " signed out at 390: no bar", !s.shown, J(s));
  }
  for (const [pg, keep] of [["home.html", "/home.html"], ["inbox.html?tab=approvals", "/inbox.html?tab=approvals"]]) {
    await ev("(function(){try{localStorage.removeItem('bf_return_to');}catch(e){}return true;})()");
    await open(cdp, origin, pg, 390, 844, true);
    const r = await ev("({path:location.pathname,back:(function(){try{return localStorage.getItem('bf_return_to');}catch(e){return null;}})()})");
    check("P21 " + pg + " signed out: sent to sign in (app.html), and " + keep + " kept to come back to", r.path === "/app.html" && r.back === keep, J(r));
  }
  await open(cdp, origin, "sw.js", 390, 844, true);
  await ev("(function(){sessionStorage.removeItem('phone_check_out');try{localStorage.removeItem('bf_return_to');}catch(e){}return true;})()");

  // 3. P2-1's pages at each width
  const STATES = [
    ["home", "home.html", null, "home"], ["inbox-messages", "inbox.html", null, "inbox"], ["inbox-thread", "inbox.html?with=" + P21_PEER, null, "inbox"],
    ["inbox-approvals", "inbox.html?tab=approvals", null, "inbox"], ["inbox-notifications", "inbox.html?tab=notifications", null, "inbox"],
    ["profile", "profile.html", null, "profile"], ["create-sheet", "home.html", "create", null], ["dashboard", "dashboard.html", null, "hq"]
  ];
  for (const w of P21_WIDTHS) {
    const h = HT[w] || 844;
    for (const [name, url, act, tab] of STATES) {
      await open(cdp, origin, url, w, h, true);
      const at = "P21 " + name + " at " + w + ": ";
      await ev("scrollTo(0,0),true");
      if (act === "create") { await ev("(function(){var b=document.querySelector('#bf-tabbar [data-tab=create]');if(b)b.click();return !!b;})()"); await sleep(350); }
      if (w === 390) await viewShot(name + "-390x844.png");
      if (act !== "create") { const s0 = await ev(BAR_STATE); check(at + "at rest the bar is on screen at the bottom with nothing over it", s0.shown && s0.bottomGap === 0 && s0.cover.length === 0, J(s0)); }
      const rest = await ev(MEASURE);
      check(at + "no horizontal scroll", !rest.hscroll, J(rest.wide));
      check(at + "no text cut off", rest.clipped.length === 0, J(rest.clipped));
      check(at + "every tap target is at least 44 x 44", rest.smallCount === 0, rest.smallCount + " " + J(rest.small));
      const deco = rest.deco.filter(x => !(act === "create" && /^div#bf-create-backdrop /.test(x)));   // the open dialog's scrim dims the page by design
      check(at + "decoration is under the text" + (act === "create" ? " (the open sheet's scrim aside)" : ""), deco.length === 0, J(deco));
      const restOver = rest.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x));
      check(at + "the page is no wider than the screen (layout viewport " + w + ")", (await ev("innerWidth")) === w);
      check(at + "no fixed element over text or a control at rest (the bar and the Guide are judged at the end)", restOver.length === 0, J(restOver));
      if (act === "create") {
        const c = await ev("(function(){var s=document.getElementById('bf-create');if(!s||s.hidden)return null;var r=s.getBoundingClientRect();var bar=document.getElementById('bf-tabbar').getBoundingClientRect();" +
          "var top=document.elementFromPoint(bar.left+bar.width/2,bar.top+bar.height/2);" +
          "return {t:Math.round(r.top),b:Math.round(r.bottom),l:Math.round(r.left),r:Math.round(r.right),role:s.getAttribute('role'),opts:[].map.call(s.querySelectorAll('.bf-create-opt'),function(o){var q=o.getBoundingClientRect();return Math.round(q.width)+'x'+Math.round(q.height);})," +
          "soon:s.querySelectorAll('.is-soon').length,overBar:!!top&&(s.contains(top)||top.id==='bf-create-backdrop'),onBar:Math.abs(r.bottom-bar.top)<=1&&!!top&&document.getElementById('bf-tabbar').contains(top),focus:s.contains(document.activeElement)};})()");
        // NAMED (Nov 30 2026, CB4): BEFORE the sheet covered the bar (c.overBar). AFTER the board CB4Hub: the sheet sits ON the bar (its
        // bottom at the bar's top) and the bar stays lit and tappable above the dim (c.onBar); PHONE_CB4 measures the rest
        check(at + "the Create sheet opens from + as a bottom sheet inside the screen, on the bar (the bar stays above the dim), focus in it", !!c && c.role === "dialog" && c.t >= 0 && c.b <= h + 1 && c.l <= 0 && c.r >= w - 1 && c.onBar && c.focus, J(c));
        // NAMED (Nov 20 2026, FX1): BEFORE "Post and Video say Coming soon" (c.soon === 2); P2-3 made Post live, so AFTER only Video does
        // NAMED (Nov 30 2026, CB4): BEFORE eight choices. AFTER the board's ten (Offer and Need added); Video still the only Coming soon
        // NAMED (Nov 30 2026, CB6): BEFORE Video said Coming soon (c.soon === 1). AFTER video posts are built: nothing is Coming soon
        check(at + "ten choices, each at least 44 px tall; none says Coming soon (Post since P2-3, Video since CB6)", !!c && c.opts.length === 10 && c.opts.every(o => Number(o.split("x")[1]) >= 44 && Number(o.split("x")[0]) >= 44) && c.soon === 0, J(c && [c.opts, c.soon]));
        continue;
      }
      await ev("scrollTo(0,document.documentElement.scrollHeight),true");
      await sleep(350);
      const end = await ev(MEASURE);
      const endOver = end.over.filter(x => !/ sticky over /.test(x));   // a sticky header covers what scrolled under it by design; fixed overlays are judged
      check(at + "at the end of the page no fixed element covers anything (the bar and the Guide included)", endOver.length === 0, J(end.over));
      const s = await ev(BAR_STATE);
      check(at + "the bar is shown, " + tab + " active, nothing over it, the Guide clear of it", s.shown && s.active === tab && s.cover.length === 0 && !s.guideOverlap && s.items.every(i => i.w >= 44 && i.h >= 44), J(s));
      const k = await ev("(function(){function q(s){return document.querySelectorAll(s).length;}function t(s){var n=document.querySelector(s);return n?n.textContent.replace(/\\s+/g,' ').trim():'';}" +
        "return {tiles:q('#marketList .tile'),camps:q('#campaignList .tile'),people:q('#peopleList .person'),soon:t('#soonLine'),tab:(document.querySelector('[role=tab][aria-selected=true]')||{}).id||null," +
        "rows:q('#listBody .item'),msgs:q('#paneOpen .msg, #paneOpen [data-msg], #paneOpen li'),shell:t('#pfShell'),open:document.body.className};})()");
      // NAMED (Nov 20 2026, FX1): BEFORE /Posts are coming/; since P2-3 the line reads "Video posts are coming. ..."
      // NAMED (Dec 1 2026, CB6B, the owner's decision 2): since CB6B it reads "Share a photo, a short video, or a YouTube or TikTok link."
      if (name === "home") check(at + "Home shows the market, campaigns and people from the fixtures, and the line about what to share", k.tiles === 4 && k.camps === 2 && k.people === 2 && k.soon === "Share a photo, a short video, or a YouTube or TikTok link.", J(k));
      if (name === "inbox-messages") check(at + "the Messages tab lists the two conversations", k.tab === "tab-messages" && k.rows === 2, J(k));
      if (name === "inbox-thread") check(at + "?with= opens the conversation with its messages", k.tab === "tab-messages" && k.msgs >= 2, J(k));
      if (name === "inbox-approvals") check(at + "the Approvals tab lists the waiting proposals", k.tab === "tab-approvals" && k.rows === 10, J(k));
      if (name === "inbox-notifications") check(at + "the Notifications tab lists the three notices", k.tab === "tab-notifications" && k.rows === 3, J(k));
      // NAMED (Nov 20 2026, FX1): BEFORE no Reviews; AFTER the approved design's fourth tab, Reviews (Coming soon). These fixtures answer no follow counts.
      if (name === "profile") check(at + "the profile header: @rose, Sales 12, BizCash 2,400, the tabs with Reviews; no Following or Followers", /@rose/.test(k.shell) && /12\s*Sales/.test(k.shell) && /2,400\s*BizCash/.test(k.shell) && /Posts\s*Shop\s*Services/.test(k.shell) && /Reviews/.test(k.shell) && !/Follow/.test(k.shell), k.shell.slice(0, 300));
    }
  }
  // the screenshots the brief asks for, full length too for the pages that scroll
  for (const [name, url] of [["home", "home.html"], ["profile", "profile.html"], ["inbox-notifications", "inbox.html?tab=notifications"]]) {
    await open(cdp, origin, url, 390, 844, true);
    await shotPage(cdp, path.join(P21_OUT, name + "-390-full.png"), 390);
  }
  console.log("    screenshots: " + P21_OUT);
}

/* ══ P2-2 (Nov 20 2026): PHONE_P22=1 ═══════════════════════════════════════════════════════════════════════════════════
   P2-2's own screens at PHONE_P22_WIDTHS (default 360, 390, 430), screenshots at 390 x 844 to PHONE_P22_OUT (default
   Downloads\p22): the three-dot menu on an Inbox thread, its Report sheet (13 reasons) and its Block confirmation;
   Settings, Blocked and muted; moderation.html as the owner (the Waiting tab, an item) and as anyone else (one line);
   copyright.html (the notice, with ?where= filled in) and its counter-notice form; and the owner's waiting count on the
   dashboard. The fixtures below answer only with PHONE_P22=1 (and P2-1's, which the Inbox thread needs). */
const P22_NID = uid(7001), P22_QID = uid(7002), P22_ITEM = uid(7003);
const P22S = { notOwner: false };
const P22_FIX = {
  relation: { user_id: P21_PEER, self: false, blocked: false, muted: false },
  safety: { blocks: [{ user_id: P21_PEER2, since: ago(48), username: "lee-ceramics", name: "Lee Ceramics", avatar_url: null }],
    mutes: [{ user_id: P21_PEER, since: ago(72), username: "pat", name: "Pat's Pantry", avatar_url: null }] },
  waiting: { tab: "waiting", items: [
    { id: P22_QID, object_type: "listing", object_id: P22_ITEM, owner_id: P21_PEER, author: "@pat", source: "report", priority: 1, report_count: 3, state: "hidden", auto_hidden: true, created_at: ago(5) },
    { id: uid(7004), object_type: "profile", object_id: P21_PEER2, owner_id: P21_PEER2, author: "@lee-ceramics", source: "policy_screen", priority: 2, report_count: 0, state: "waiting", auto_hidden: false, created_at: ago(30) }
  ] },
  item: { item: { id: P22_QID, object_type: "listing", object_id: P22_ITEM, owner_id: P21_PEER, source: "report", priority: 1, report_count: 3, state: "hidden", auto_hidden: true, created_at: ago(5) },
    content: { title: "Spring cake", text: "Fresh spring cakes, made to order.", link: "/listing/spring-cake", media: [{ url: P21_IMG[0], type: "image/png" }] },
    author: { id: P21_PEER, name: "@pat", joined: "2026-10-01", account_age_days: 50, past_removals: 0, banned: false },
    reports: [{ id: "r1", reporter: "@lee-ceramics", reason: "copyright", detail: "These are my photos.", status: "open", created_at: ago(6) },
      { id: "r2", reporter: "@rose", reason: "spam", detail: null, status: "open", created_at: ago(5) }],
    findings: [{ field: "description", rule: "prohibited", category: "alcohol", term: "wine" }], notices: [] },
  storage: { buckets: [{ bucket: "bf-public", bytes: 312 * 1048576, files: 1840, partial: false }, { bucket: "bf-video", bytes: 96 * 1048576, files: 41, partial: false }],
    total_bytes: 408 * 1048576, limit_bytes: 1073741824, percent: 39.8, partial: false, measured_at: new Date(NOW).toISOString(), cached: false },
  counter: { notice: { id: P22_NID, status: "removed", received: "2026-11-18", object_type: "listing", title: "Spring cake", work: "A photo of my wedding cake" } }
};
function p22Api(method, p) {
  if (p === "/api/inbox/counts") return Object.assign({}, P21_FIX.counts, { moderation: 3 });
  if (p === "/api/me/relation") return P22_FIX.relation;
  if (p === "/api/me/safety") return P22_FIX.safety;
  if (p.indexOf("/api/admin/moderation") === 0 && P22S.notOwner) return { __status: 403, __body: { error: "Admin access required" } };
  if (p === "/api/admin/moderation") return P22_FIX.waiting;
  if (p === "/api/admin/moderation/storage") return P22_FIX.storage;
  if (p === "/api/admin/moderation/item/" + P22_QID) return P22_FIX.item;
  if (p === "/api/copyright/counter/" + P22_NID && method === "GET") return P22_FIX.counter;
  return undefined;
}
// The open sheet (scripts/bf-safety.js): inside the screen, every choice and button at least 44 px, focus inside it.
const P22_SHEET = String.raw`(function(){
  var s = document.getElementById("bf-safety"); if (!s || s.hidden) return null;
  var r = s.getBoundingClientRect(), W = innerWidth, H = innerHeight;
  var ctl = [].slice.call(s.querySelectorAll(".bf-safety-item,.bf-safety-btn,.bf-safety-close,.bf-safety-reason")).filter(function(n){ var q = n.getBoundingClientRect(); return q.width > 0 && q.height > 0; });
  var small = ctl.filter(function(n){ var q = n.getBoundingClientRect(); return q.width < 43.5 || q.height < 43.5; }).map(function(n){ var q = n.getBoundingClientRect(); return n.className + " " + Math.round(q.width) + "x" + Math.round(q.height); });
  return { l: Math.round(r.left), r: Math.round(r.right), t: Math.round(r.top), b: Math.round(r.bottom), W: W, H: H, scrolls: s.scrollHeight > s.clientHeight + 1,
    title: (s.querySelector("h2") || {}).textContent || "", items: [].map.call(s.querySelectorAll(".bf-safety-item"), function(n){ return n.textContent.replace(/\s+/g, " ").trim(); }),
    reasons: s.querySelectorAll("input[name=bf-safety-reason]").length, controls: ctl.length, small: small, focus: s.contains(document.activeElement),
    hscroll: document.documentElement.scrollWidth > W + 1 };
})()`;
async function p22Run(cdp, origin) {
  fs.mkdirSync(P22_OUT, { recursive: true });
  console.log("browserCheckPhone P2-2 (the report, block and mute menu, Settings, Moderation, Copyright, the owner's count) at " + P22_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const viewShot = async (file) => { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P22_OUT, file), Buffer.from(r.data, "base64")); };
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const deco = m.deco.filter(x => !(opts && opts.sheet && /^div#bf-safety-backdrop /.test(x)));
    check(at + "decoration is under the text" + (opts && opts.sheet ? " (the open sheet's scrim aside)" : ""), deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.sheet && /^div#bf-safety(-backdrop)? /.test(x)));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.sheet ? " (the open sheet is meant to cover the page)" : ""), over.length === 0, J(over));
    return m;
  };
  const sheetOk = (at, s, w, h, what) => check(at + what + ": the sheet is inside the screen, every choice at least 44 px, focus in it, no sideways scroll",
    !!s && s.l >= -1 && s.r <= w + 1 && s.t >= 0 && s.b <= h + 1 && s.small.length === 0 && s.focus && !s.hscroll, J(s));
  const openMenu = async () => { await ev("(function(){var b=document.querySelector('#openMenu .bf-safety-dots');if(b)b.click();return !!b;})()"); await sleep(600); };

  for (const w of P22_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) await viewShot(name + "-390x844.png"); };

    // 1. the menu on an Inbox thread, then Report, then Block
    P22S.notOwner = false;
    await open(cdp, origin, "inbox.html?with=" + P21_PEER, w, h, true);
    let at = "P22 inbox thread at " + w + ": ";
    const dots = await ev("(function(){var b=document.querySelector('#openMenu .bf-safety-dots');if(!b)return null;var r=b.getBoundingClientRect();return {w:Math.round(r.width),h:Math.round(r.height),label:b.getAttribute('aria-label'),right:Math.round(r.right)};})()");
    check(at + "the three-dot button is in the thread's header, 44 x 44 or more, named for the member (Report in it is about their latest message)", !!dots && dots.w >= 44 && dots.h >= 44 && dots.right <= w && dots.label === "More options for this profile", J(dots));
    await openMenu();
    let s = await ev(P22_SHEET);
    at = "P22 menu at " + w + ": ";
    sheetOk(at, s, w, h, "Options");
    check(at + "Report, Block, Mute and Send a copyright notice", !!s && s.items.length === 4 && /^Report this message$/.test(s.items[0]) && s.items.some(t => /^Block /.test(t)) && s.items.some(t => /^Mute /.test(t)) &&
      s.items[3] === "Send a copyright notice", J(s && s.items));
    await pageChecks(at, { sheet: true });
    await shot("menu");
    await ev("(function(){var b=document.querySelector('#bf-safety [data-act=report]');if(b)b.click();return !!b;})()"); await sleep(500);
    s = await ev(P22_SHEET);
    at = "P22 report sheet at " + w + ": ";
    sheetOk(at, s, w, h, "Report this message");
    check(at + "the 13 reasons, each a 44 px choice; the sheet scrolls when taller than the screen", !!s && s.reasons === 13 && s.title === "Report this message", J(s && { reasons: s.reasons, title: s.title, scrolls: s.scrolls }));
    await pageChecks(at, { sheet: true });
    await shot("report-sheet");
    await ev("(function(){var b=document.getElementById('bf-safety-cancel');if(b)b.click();return !!b;})()"); await sleep(300);
    await openMenu();
    await ev("(function(){var b=document.querySelector('#bf-safety [data-act=block]');if(b)b.click();return !!b;})()"); await sleep(500);
    s = await ev(P22_SHEET);
    at = "P22 block confirmation at " + w + ": ";
    sheetOk(at, s, w, h, "Block");
    check(at + "asks first, with Block and Cancel, focus on Cancel", !!s && /^Block .+\?$/.test(s.title) && (await ev("document.activeElement && document.activeElement.id")) === "bf-safety-block-no", J(s && s.title));
    await shot("block-confirm");
    await ev("(function(){var b=document.getElementById('bf-safety-block-no');if(b)b.click();return true;})()"); await sleep(300);

    // 2. Settings, Blocked and muted
    await open(cdp, origin, "settings.html#blocked", w, h, true);
    at = "P22 settings blocked at " + w + ": ";
    const st = await ev("(function(){var p=document.getElementById('panel-safety'),l=document.getElementById('safetyList');if(!p||!l)return null;var r=p.getBoundingClientRect();" +
      "return {shown:r.width>0&&r.height>0,rows:l.querySelectorAll('li').length,buttons:[].map.call(l.querySelectorAll('button[data-undo]'),function(b){var q=b.getBoundingClientRect();return b.textContent.trim()+' '+Math.round(q.width)+'x'+Math.round(q.height);})};})()");
    check(at + "#blocked opens the section: one blocked, one muted, with Unblock and Unmute of 44 px or more", !!st && st.shown && st.rows === 2 && st.buttons.length === 2 &&
      /^Unblock /.test(st.buttons[0]) && /^Unmute /.test(st.buttons[1]) && st.buttons.every(b => b.split(" ").pop().split("x").every(n => Number(n) >= 44)), J(st));
    await ev("(function(){var p=document.getElementById('panel-safety');if(p)p.scrollIntoView();return true;})()"); await sleep(200);
    await pageChecks(at);
    await shot("settings-blocked");

    // 3. moderation.html as the owner: the Waiting tab, then an item
    await open(cdp, origin, "moderation.html", w, h, true);
    at = "P22 moderation (owner) at " + w + ": ";
    const mo = await ev("(function(){var v=document.getElementById('ownerView'),o=document.getElementById('ownerOnly');return {view:!v.hidden,only:!o.hidden,tabs:document.querySelectorAll('.tab-btn').length,cards:document.querySelectorAll('#area .card').length,storage:(document.getElementById('storageBody')||{}).textContent||''};})()");
    // NAMED (Nov 29 2026, CB3): BEFORE four tabs; AFTER five, with Disputes between Copyright and Decided (CB3ModDispute)
    check(at + "the owner sees the five tabs, the two waiting items and the storage panel", mo.view && !mo.only && mo.tabs === 5 && mo.cards === 2 && /408\.0 MB of 1024\.0 MB used/.test(mo.storage), J(mo));
    await pageChecks(at);
    await shot("moderation");
    await ev("(function(){var b=document.querySelector('[data-open]');if(b)b.click();return !!b;})()"); await sleep(700);
    at = "P22 moderation item at " + w + ": ";
    const it = await ev("(function(){var a=document.querySelectorAll('[data-act]');return {acts:[].map.call(a,function(b){var q=b.getBoundingClientRect();return b.getAttribute('data-act')+' '+Math.round(q.height);}),reports:document.querySelectorAll('.detail .list .card').length,title:(document.querySelector('.detail h2')||{}).textContent||''};})()");
    check(at + "the item: its title, two reports, and Keep, Hide, Remove, Remove and ban (each 44 px or more)", it.title === "Spring cake" && it.reports === 2 &&
      J(it.acts.map(a => a.split(" ")[0])) === J(["keep", "hide", "remove", "ban"]) && it.acts.every(a => Number(a.split(" ")[1]) >= 44), J(it));
    await pageChecks(at);
    await shot("moderation-item");

    // 4. moderation.html as anyone else
    P22S.notOwner = true;
    await open(cdp, origin, "moderation.html", w, h, true);
    at = "P22 moderation (not the owner) at " + w + ": ";
    const no = await ev("(function(){return {view:!document.getElementById('ownerView').hidden,only:!document.getElementById('ownerOnly').hidden,text:document.getElementById('ownerOnly').textContent,cards:document.querySelectorAll('#area .card').length};})()");
    check(at + "one line, and nothing else drawn", !no.view && no.only && no.text === "This page is for the site owner." && no.cards === 0, J(no));
    await pageChecks(at);
    await shot("moderation-not-owner");
    P22S.notOwner = false;

    // 5. copyright.html: the notice (where filled in), then the counter-notice
    await open(cdp, origin, "copyright.html?where=" + encodeURIComponent("https://bizforceai.net/listing/spring-cake"), w, h, true);
    at = "P22 copyright notice at " + w + ": ";
    const cn = await ev("(function(){return {where:document.getElementById('nWhere').value,form:!document.getElementById('noticeView').hidden,counter:!document.getElementById('counterView').hidden,checks:[].map.call(document.querySelectorAll('.check'),function(c){return Math.round(c.getBoundingClientRect().height);})};})()");
    check(at + "the notice form, where filled in from ?where=", cn.form && !cn.counter && cn.where === "https://bizforceai.net/listing/spring-cake", J(cn));
    await pageChecks(at);
    await shot("copyright");
    if (w === 390) await shotPage(cdp, path.join(P22_OUT, "copyright-390-full.png"), 390);
    await open(cdp, origin, "copyright.html?counter=" + P22_NID, w, h, true);
    at = "P22 counter-notice at " + w + ": ";
    const cc = await ev("(function(){var f=document.getElementById('counterForm');return {form:!f.hidden,facts:(document.getElementById('counterFacts')||{}).textContent||'',notice:!document.getElementById('noticeView').hidden};})()");
    check(at + "signed in, the member's own counter form, with what was removed", cc.form && !cc.notice && /Spring cake/.test(cc.facts) && /A photo of my wedding cake/.test(cc.facts), J(cc));
    await pageChecks(at);
    await shot("copyright-counter");

    // 6. the owner's waiting count on the dashboard
    await open(cdp, origin, "dashboard.html", w, h, true);
    at = "P22 dashboard at " + w + ": ";
    const dc = await ev("(function(){var e=document.getElementById('ownerModeration');if(!e)return null;var a=e.querySelector('a'),r=a?a.getBoundingClientRect():null;return {shown:!e.hidden,text:e.textContent.trim(),href:a&&a.getAttribute('href'),h:r&&Math.round(r.height)};})()");
    check(at + "the owner sees \"3 items waiting for review\", a link to Moderation of 44 px or more", !!dc && dc.shown && /^3 items waiting for review/.test(dc.text) && dc.href === "/moderation.html" && dc.h >= 44, J(dc));
    if (w === 390) { await ev("(function(){var e=document.getElementById('ownerModeration');if(e)e.scrollIntoView({block:'center'});return true;})()"); await sleep(200); await viewShot("dashboard-count-390x844.png"); }
  }
  console.log("    screenshots: " + P22_OUT);
}

/* ══ P2-3 (Nov 20 2026): PHONE_P23=1 ═══════════════════════════════════════════════════════════════════════
   P2-3's own screens at PHONE_P23_WIDTHS (default 360, 390, 430), screenshots at 390 x 844 to PHONE_P23_OUT (default
   Downloads\p23): Home's Following feed (a text post, a photo post of two, the member's own), Like, Talk and its sheet,
   the own post's menu (Edit, Delete), Home opened at a post with Talk (a notice's link), compose.html (typing, then
   Post, back on Home with the post first), the profile's Posts and Saved tabs and the follower counts, a storefront's
   Follow, the public post page /p/<id> signed out and signed in, and the feed with few follows (people to follow).
   The answers are the backend's own: lib/posts.js over an in-memory database (scripts/_p23Db.js, with migration 194's
   counters), rebuilt for each width, and the post page drawn by lib/postPage.js from lib/posts.js publicPost. Photos
   are served from P23_STORAGE (the frontend's own brand pictures). Nothing here answers without PHONE_P23=1. */
const P23_STORAGE = "https://p23-storage.test";
const P23S = { db: null, deps: null };
const P23_POST = { text: uid(8001), photo: uid(8002), own: uid(8003), long: uid(8004), other: uid(8005) };
/* NAMED (Nov 21 2026, FX2): while p23Run's FX2 block runs (FX2S.on), a free viewer's /api/auth/me (tier "free"), the agents with the
   display_name and page_url GET /api/agents sends, the Agent Directory's saved view, and the profile's banner (a PUT recorded).
   Off (every other screen, every other run) nothing here answers, so the baselines are unchanged. */
const FX2S = { on: false, inner: false, free: false, banner: null, agView: null, puts: [], profilePuts: [] };
const FX2_LISTING = "5f000000-0000-4000-8000-000000000001";
function fx2Api(method, u, request) {
  const p = u.pathname;
  const body = () => { try { return JSON.parse((request && request.postData) || "{}"); } catch (e) { return {}; } };
  const base = () => { FX2S.inner = true; try { return api(method, u, request); } finally { FX2S.inner = false; } };
  if (p === "/api/auth/me" && FX2S.free) return Promise.resolve(base()).then(a => Object.assign({}, a, { access: Object.assign({}, a.access, { active: false, reason: null, tier: "free" }) }));
  if (p === "/api/agents") return { agents: AGENTS.map(x => Object.assign({}, x, { display_name: x.name, page_url: "/" + x.agent_type + "-agent.html" })) };
  if (p === "/api/user/preferences") {
    if (method === "PUT") { const b = body(); FX2S.puts.push(b); if ("agents_card_view" in b) FX2S.agView = b.agents_card_view; return { saved: true }; }
    return { ok: true, preferences: {}, termaximus_active: true, agents_card_view: FX2S.agView };
  }
  if (p === "/api/bfp/profile/me" && method === "PUT") { FX2S.profilePuts.push(body()); return { ok: true }; }
  if (p === "/api/bfp/profile/me" && method === "GET" && FX2S.banner) return Promise.resolve(base()).then(a => { const c = JSON.parse(J(a)); c.profile = Object.assign({}, c.profile, { banner_url: FX2S.banner }); return c; });
  return undefined;
}
async function p23World(empty) {
  const { memDb } = require("./_p23Db");
  const P = require("../lib/posts");
  const OLD = ago(24 * 60), names = [[ROSE.id, "rose", "Rose"], [P21_PEER, "pat", "Pat's Pantry"], [P21_PEER2, "lee-ceramics", "Lee Ceramics"], [uid(4), "maple-mill", "Maple Mill"]];
  const media = (n, owner, file, alt) => ({ id: uid(8100 + n), user_id: owner, path: "media/" + owner + "/" + file, alt_text: alt, bytes: 40000, created_at: OLD });
  const post = (id, author, extra) => Object.assign({ id, author_id: author, kind: "text", audience: "public", status: "published", place_city: null, place_region: null, place_country: null,
    like_count: 0, comment_count: 0, save_count: 0, share_count: 0, removed_at: null }, extra);
  const at = hrs => ({ created_at: ago(hrs), published_at: ago(hrs) });
  const posts = [
    post(P23_POST.text, P21_PEER, Object.assign({ body: "Fresh jam this Saturday: strawberry, plum and a small batch of fig. Come early, the fig goes first." }, at(1))),
    post(P23_POST.photo, P21_PEER2, Object.assign({ kind: "photo", body: "New mugs out of the kiln today." }, at(3))),
    post(P23_POST.own, ROSE.id, Object.assign({ kind: "photo", body: "Sourdough, second bake of the morning." }, at(5))),
    post(P23_POST.long, P21_PEER, Object.assign({ body: "We are closed on Monday for a family wedding. Orders placed over the weekend go out on Tuesday morning, and every jar ordered before Sunday night gets a free sample of the new marmalade. Thank you for your patience." }, at(26))),
    post(P23_POST.other, uid(4), Object.assign({ body: "Stone-ground flour, milled this week." }, at(2)))
  ];
  const db = memDb({
    // NAMED (Nov 20 2026, P3-1): every member has confirmed their email (a public post needs it, lib/emailVerification.js)
    users: names.map(n => ({ id: n[0], created_at: OLD, email_verified_at: OLD })), posts, post_comments: [], post_likes: [], post_saves: [], post_share_days: [], notifications: [], moderation_queue: [],
    follows: empty ? [] : [{ follower_id: ROSE.id, following_id: P21_PEER, created_at: OLD }, { follower_id: ROSE.id, following_id: P21_PEER2, created_at: OLD }, { follower_id: P21_PEER, following_id: ROSE.id, created_at: OLD }],
    member_blocks: [], member_mutes: [], profiles: [],
    categories: require("./_categories").rows(),   // NAMED (Nov 23 2026, P3-3): the one category list (migration 200), which createPost checks
    member_media: [media(1, P21_PEER2, "mug-1.png", "A blue glazed mug"), media(2, P21_PEER2, "mug-1-thumb.png", ""), media(3, P21_PEER2, "mug-2.png", "A green glazed mug"), media(4, ROSE.id, "bread.png", "A sourdough loaf")],
    post_media: [{ post_id: P23_POST.photo, media_id: uid(8101), thumb_media_id: uid(8102), idx: 0 }, { post_id: P23_POST.photo, media_id: uid(8103), thumb_media_id: null, idx: 1 },
      { post_id: P23_POST.own, media_id: uid(8104), thumb_media_id: null, idx: 0 }],
    bf_profiles: names.map((n, i) => ({ user_id: n[0], username: n[1], display_name: n[2], avatar_url: null, updated_at: ago(i + 1) }))
  });
  const deps = { sb: db.client, now: () => new Date(NOW).toISOString(), claims: () => null, ownerPublic: async () => true, push: async () => {}, env: { SUPABASE_URL: P23_STORAGE } };
  // the counts come from the rows, as migration 194's triggers keep them
  await P.like(deps, P21_PEER2, P23_POST.text, true); await P.like(deps, uid(4), P23_POST.text, true);
  await P.like(deps, ROSE.id, P23_POST.photo, true); await P.like(deps, P21_PEER, P23_POST.photo, true);
  await P.addComment(deps, P21_PEER, P23_POST.photo, { body: "These are lovely. Do you take orders for a set of six?" });
  await P.addComment(deps, ROSE.id, P23_POST.photo, { body: "The blue one would suit the shop counter." });
  await P.save(deps, ROSE.id, P23_POST.long, true);
  db.t.notifications.length = 0;
  return { db, deps };
}
const P23_IS = p => /^\/api\/(feed\/|posts|comments\/|follows|bfp\/seller\/pat$|me\/relation$|home\/suggestions$)/.test(p);   // NAMED (Nov 25 2026, H1): + the empty Following board's suggestions
async function p23Api(method, u, request) {
  const P = require("../lib/posts"), d = P23S.deps, me = ROSE.id, p = u.pathname, q = k => u.searchParams.get(k) || undefined;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  const out = r => r.status === 200 ? r.body : { __status: r.status, __body: r.body };
  let m;
  if (p === "/api/feed/following" && method === "GET") return out(await P.followingFeed(d, me, q("cursor")));
  if (p === "/api/home/suggestions") return out(await require("../lib/homeTabs").suggestPeople(d, me));   // NAMED (Nov 25 2026, H1)
  if (p === "/api/posts/saved") return out(await P.savedPosts(d, me, q("cursor")));
  if ((m = /^\/api\/posts\/by\/([^/]+)$/.exec(p))) return out(await P.postsByAuthor(d, me, m[1], q("cursor")));
  if (p === "/api/posts" && method === "POST") return out(await P.createPost(d, me, b));
  // NAMED (Nov 23 2026, P3-3): the composer's place and listings, and a Need marked Found or reopened
  if (p === "/api/posts/composer" && method === "GET") return out(await P.composerInfo(d, me));
  if ((m = /^\/api\/posts\/([^/]+)\/found$/.exec(p))) return out(await P.markFound(d, me, m[1], method === "POST"));
  if ((m = /^\/api\/posts\/([^/]+)\/comments$/.exec(p))) return out(method === "POST" ? await P.addComment(d, me, m[1], b) : await P.listComments(d, me, m[1], q("after")));
  if ((m = /^\/api\/posts\/([^/]+)\/(like|save)$/.exec(p))) return out(await P[m[2]](d, me, m[1], method === "POST"));
  if ((m = /^\/api\/posts\/([^/]+)\/share$/.exec(p))) return out(await P.share(d, me, m[1]));
  if ((m = /^\/api\/posts\/([0-9a-f-]{36})$/.exec(p))) return out(method === "PATCH" ? await P.editPost(d, me, m[1], b) : method === "DELETE" ? await P.deletePost(d, me, m[1]) : await P.getPost(d, me, m[1]));
  if ((m = /^\/api\/comments\/([^/]+)$/.exec(p)) && method === "DELETE") return out(await P.deleteComment(d, me, m[1]));
  if ((m = /^\/api\/comments\/([^/]+)\/hide$/.exec(p))) return out(await P.hideComment(d, me, m[1]));
  if (p === "/api/follows" && method === "POST") return out(await P.follow(d, me, b));
  if ((m = /^\/api\/follows\/([^/]+)\/counts$/.exec(p))) return out(await P.followCounts(d, me, m[1]));
  if ((m = /^\/api\/follows\/([^/]+)\/(followers|following)$/.exec(p))) return out(await P.followList(d, me, m[1], m[2], q("cursor")));
  if ((m = /^\/api\/follows\/([^/]+)$/.exec(p)) && method === "DELETE") return out(await P.unfollow(d, me, m[1]));
  if (p === "/api/me/relation") {   // as the server answers it: self for the member and the member's own posts
    const who = q("user_id") || (q("object_type") === "post" ? ((P23S.db.t.posts.find(x => x.id === q("object_id")) || {}).author_id) : null) ||
      ((P23S.db.t.bf_profiles.find(x => x.username === q("handle")) || {}).user_id);
    if (!who) return { __status: 404, __body: { error: "Not found" } };
    return { user_id: who, self: who === me, blocked: false, muted: false };
  }
  if (p === "/api/bfp/seller/pat") return { seller: { user_id: P21_PEER, username: "pat", display_name: "Pat's Pantry", tagline: "Jams and preserves", avatar_url: null }, products: [], services: [], support_links: [] };
  // NAMED (Nov 20 2026, FX1): a visitor's view of Lee Ceramics' profile (profile.html?id=<Lee>)
  if (p === "/api/bfp/seller/lee-ceramics") return { seller: { user_id: P21_PEER2, username: "lee-ceramics", display_name: "Lee Ceramics", avatar_url: null }, products: [], services: [], support_links: [] };
  return { __status: 404, __body: { error: "Not found" } };
}
// NAMED (Nov 20 2026, FX1): Lee Ceramics' public profile and counts, for the visitor's view; only with PHONE_P23=1
const FX1_LEE = { profile: { user_id: P21_PEER2, username: "lee-ceramics", display_name: "Lee Ceramics", title: "Potter", tagline: "Lee Ceramics", bio: "Hand-thrown mugs and bowls, glazed in small batches.", avatar_url: null },
  member: true };   // NAMED (Nov 20 2026, P3-1): the server's own member flag (ownerIsMember); Lee is a member
function fx1Api(method, p) {
  if (p === "/api/bfp/profile/" + P21_PEER2) return FX1_LEE;
  if (p === "/api/bfp/profile/" + P21_PEER2 + "/stats") return { stats: { sales: 3 } };
  return undefined;
}
/* NAMED (Nov 20 2026, FX1): the approved design's boxes, measured in the page (scripts/designSpec.js). Every box is the
   element's getBoundingClientRect; a style is getComputedStyle. */
// NAMED (Dec 10 2026, BZC): a rail item's icon is its svg, or (Tip BFC) the BizCash coin image, img.bf-coin; BEFORE the svg only
const FX1_FEED_MEASURE = String.raw`(function(id){
  var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  var S=function(e,p,pe){return e?getComputedStyle(e,pe||null)[p]:null;};
  var post=document.querySelector('#feed [data-post="'+id+'"]');if(!post)return null;
  var bar=document.getElementById('bf-tabbar'),act=document.querySelector('.feed-tab[aria-selected=true]'),mk=document.getElementById('tabMarket');
  var tabs=[].filter.call(document.querySelectorAll('.feed-tab'),function(t){return t.getBoundingClientRect().width>0;});
  var rail=post.querySelector('.bfp-actions');
  var items=[].filter.call(rail.children,function(c){return c.matches('.bfp-rail-av,.bfp-act')&&getComputedStyle(c).display!=='none';});
  var av=post.querySelector('.bfp-rail-av'),dot=post.querySelector('.bfp-badge:not([hidden]) .bfp-badge-dot'),badge=post.querySelector('.bfp-badge:not([hidden])');
  var meta=post.querySelector('.bfp-meta'),name=post.querySelector('.bfp-name'),text=post.querySelector('.bfp-info .bfp-text');
  var plus=bar&&bar.querySelector('.bf-tab-plus'),home=bar&&bar.querySelector('[data-tab=home]');
  return {W:innerWidth,H:innerHeight,bar:R(bar),barBg:S(bar,'backgroundColor'),barBorder:S(bar,'borderTopColor'),homeColor:S(home,'color'),plus:R(plus),plusRadius:S(plus,'borderTopLeftRadius'),
    live:R(document.getElementById('feedLive')),search:R(document.getElementById('feedSearch')),
    tabs:tabs.map(function(t){return {text:t.textContent.trim(),box:R(t),font:S(t,'fontSize'),weight:S(t,'fontWeight'),color:S(t,'color'),sel:t.getAttribute('aria-selected')};}),
    under:{h:S(act,'height','::after'),bg:S(act,'backgroundColor','::after'),bottom:S(act,'bottom','::after'),content:S(act,'content','::after')},
    dot:{w:S(mk,'width','::before'),h:S(mk,'height','::before'),top:S(mk,'top','::before'),bg:S(mk,'backgroundColor','::before'),content:S(mk,'content','::before')},
    rail:R(rail),items:items.map(function(c){var ic=c.querySelector('.bfpb-ic,.bfpb-coin')||c.querySelector('svg:not(.ic-desk)')||c.querySelector('svg')||c.querySelector('img.bf-coin');var lab=c.querySelector('.bfp-word')&&getComputedStyle(c.querySelector('.bfp-word')).display!=='none'?c.querySelector('.bfp-word'):c.querySelector('span:not(.bfp-word):not(.bfpb-ic):not(.bfpb-coin)');
      return {kind:c.classList.contains('bfp-rail-av')?'avatar':c.getAttribute('data-act'),box:R(c),icon:R(ic),label:lab?lab.textContent:'',labelFont:S(lab,'fontSize'),color:S(c,'color'),vis:S(c,'visibility')};}),
    av:R(av&&av.querySelector('.bfp-rail-pic')),avBg:S(av&&av.querySelector('.bfp-rail-pic'),'backgroundImage'),badge:R(badge),badgeDot:R(dot),dotBg:S(dot,'backgroundColor'),
    meta:R(meta),metaGap:S(meta,'rowGap'),name:R(name),nameFont:S(name,'fontSize'),nameWeight:S(name,'fontWeight'),text:R(text),textFont:S(text,'fontSize'),textLine:S(text,'lineHeight'),
    hidden:{handle:!!post.querySelector('.bfp-handle')&&post.querySelector('.bfp-handle').getBoundingClientRect().width>0,dots:!!post.querySelector('.bfp-menu .bf-safety-dots')&&post.querySelector('.bfp-menu .bf-safety-dots').getBoundingClientRect().width>0}};
})`;
const FX1_PROFILE_MEASURE = String.raw`(function(){
  var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  var S=function(e,p){return e?getComputedStyle(e)[p]:null;};
  var vis=function(e){return !!e&&e.getBoundingClientRect().width>0;};
  var q=function(s){return document.querySelector(s);};
  var stats=[].filter.call(document.querySelectorAll('.pfs-stats > li'),vis).map(function(li){var n=li.querySelector('.pfs-num'),l=li.querySelector('.pfs-lab');return {label:l.textContent,num:n.textContent,box:R(li),numBox:R(n),numFont:S(n,'fontSize'),numColor:S(n,'color'),labFont:S(l,'fontSize')};}).sort(function(a,b){return a.box.l-b.box.l;});
  var btns=[].filter.call(document.querySelectorAll('.pfs-actions .pfs-btn'),vis).map(function(b){return {text:b.textContent.trim(),id:b.id,cls:b.className,box:R(b),radius:S(b,'borderTopLeftRadius'),bg:S(b,'backgroundColor'),font:S(b,'fontSize'),weight:S(b,'fontWeight')};});
  var tabs=[].filter.call(document.querySelectorAll('.pfs-tab'),vis).map(function(t){return {text:t.textContent.trim(),box:R(t),sel:t.getAttribute('aria-selected'),under:S(t,'borderBottomWidth'),underColor:S(t,'borderBottomColor')};});
  var cells=[].filter.call(document.querySelectorAll('#pfsPanel .pfs-cell'),vis).map(function(c){var lb=c.querySelector('.pfs-cell-label');return {box:R(c),label:vis(lb)?lb.textContent:null,labelBox:R(lb),labelFont:S(lb,'fontSize')};});
  var store=q('.pfs-store'),bio=q('.pfs-bio'),tb=q('.pfs-tabs');
  return {W:innerWidth,bar:R(q('.pfs-bar')),invite:R(q('#pfsInvite')),menu:R(q('#pfsMenu')),title:R(q('.pfs-title')),titleText:(q('.pfs-title')||{}).textContent,titleFont:S(q('.pfs-title'),'fontSize'),titleWeight:S(q('.pfs-title'),'fontWeight'),
    av:R(q('.pfs-av')),avPad:S(q('.pfs-av'),'paddingTop'),avBg:S(q('.pfs-av'),'backgroundImage'),avInner:S(q('.pfs-av-in'),'backgroundColor'),initials:(q('.pfs-av-in')||{}).textContent,
    handle:R(q('.pfs-handle')),handleText:(q('.pfs-handle')||{}).textContent,handleFont:S(q('.pfs-handle'),'fontSize'),stats:stats,btns:btns,
    bio:R(bio),bioFont:S(bio,'fontSize'),bioAlign:S(bio,'textAlign'),store:R(store),storeText:store?store.textContent.trim():'',
    tabsBox:R(tb),divider:S(tb,'borderBottomWidth'),dividerColor:S(tb,'borderBottomColor'),tabs:tabs,cells:cells,
    oldHeader:[].some.call(document.querySelectorAll('.pf-nav,.pf-banner,.pf-header-wrap'),vis),fab:vis(document.getElementById('tmx-guide-root'))};   // NAMED (Nov 22 2026, FX3): BEFORE the book button; AFTER the Guide's tab, kept off this screen
})()`;
// FX1: the before and after screenshots beside the design pictures (Downloads\design), named by FX1_TAG (default "after")
const FX1_DIR = path.join(os.homedir(), "Downloads", "design");
const FX1_TAG = process.env.FX1_TAG === "before" ? "before" : "after";
async function p23PostPage(id) {
  const P = require("../lib/posts"), PG = require("../lib/postPage");
  const post = PG.isPostId(id) ? await P.publicPost(P23S.deps, id) : null;
  return { code: post ? 200 : 404, html: PG.renderPostPage(post) };
}
// an open sheet or panel: inside the screen, its controls 44 px or more, no sideways scroll
const P23_BOX = String.raw`(function(sel, ctl){
  var s = document.querySelector(sel); if (!s || s.hidden) return null;
  var r = s.getBoundingClientRect(), W = innerWidth;
  var c = [].slice.call(s.querySelectorAll(ctl)).filter(function(n){ var q = n.getBoundingClientRect(); return q.width > 0 && q.height > 0; });
  var small = c.filter(function(n){ var q = n.getBoundingClientRect(); return q.width < 43.5 || q.height < 43.5; }).map(function(n){ var q = n.getBoundingClientRect(); return (n.id || n.className || n.tagName) + " " + Math.round(q.width) + "x" + Math.round(q.height); });
  return { l: Math.round(r.left), r: Math.round(r.right), t: Math.round(r.top), b: Math.round(r.bottom), W: W, H: innerHeight, controls: c.length, small: small, hscroll: document.documentElement.scrollWidth > W + 1 };
})`;
async function p23Run(cdp, origin) {
  fs.mkdirSync(P23_OUT, { recursive: true });
  console.log("browserCheckPhone P2-3 (the Following feed, Like, Talk, the post menu, compose, the profile's posts, Follow, the public post page, few follows) at " + P23_WIDTHS.join(", "));
  // a token whose payload names Rose (the profile shell reads the id from it), except while signed out
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  // NAMED (Nov 21 2026, FX2): the orbit's turn, frame by frame ([time, base, open]), only while sessionStorage fx2_frames is set (the FX2 block)
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(sessionStorage.getItem('fx2_frames')){window.__fr=[];var fx2f=function(ts){var O=window.BFOrbit;if(O&&O.state)window.__fr.push([ts,O.state.base,!!O.state.open]);if(window.__fr.length<600)requestAnimationFrame(fx2f);};requestAnimationFrame(fx2f);}}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const viewShot = async file => { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P23_OUT, file), Buffer.from(r.data, "base64")); };
  // NAMED (Nov 20 2026, FX1): at the pictures' own scale (1 px per CSS px), beside them in Downloads\design
  const fx1Shot = async file => { fs.mkdirSync(FX1_DIR, { recursive: true });
    const r = await cdp.send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: 390, height: 844, scale: 0.5 } });
    fs.writeFileSync(path.join(FX1_DIR, file), Buffer.from(r.data, "base64")); };
  const SHEETS = /^(div|section|aside)[#.](bf-safety|bf-safety-backdrop|bfp-talk|bfp-talk-backdrop|bfp-soon|bfp-soon-back|pfs-menu|pfs-menu-back)[ .]/;   // NAMED (Nov 20 2026, FX1): + the Coming soon sheet and the profile menu
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    // a text post's square tile on the profile is a preview, its whole post one tap away: its clipped excerpt is set aside (named)
    const tiles = await ev("[].map.call(document.querySelectorAll('.pfs-cell.is-text > span'),function(s){return s.textContent.slice(0,40);})");
    const clipped = m.clipped.filter(x => !tiles.some(t => x.indexOf('"' + t.slice(0, 30)) !== -1));
    check(at + "no text cut off" + (clipped.length < m.clipped.length ? " (a text post's tile excerpt aside)" : ""), clipped.length === 0, J(clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const deco = m.deco.filter(x => !(opts && opts.sheet && SHEETS.test(x)));
    check(at + "decoration is under the text" + (opts && opts.sheet ? " (the open sheet's scrim aside)" : ""), deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.sheet && SHEETS.test(x)));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.sheet ? " (the open sheet is meant to cover the page)" : ""), over.length === 0, J(over));
    return m;
  };
  const inScreen = (b, w, h) => !!b && b.l >= -1 && b.r <= w + 1 && b.t >= -1 && b.b <= h + 1 && b.small.length === 0 && !b.hscroll;
  const postBox = id => ev("(function(){var e=document.querySelector('#feed [data-post=\"" + id + "\"]');if(!e)return null;var r=e.getBoundingClientRect();" +
    "var acts=[].filter.call(e.querySelectorAll('.bfp-act'),function(b){return getComputedStyle(b).visibility!=='hidden';}).map(function(b){var q=b.getBoundingClientRect();return b.getAttribute('data-act')+' '+Math.round(q.width)+'x'+Math.round(q.height)+' '+(b.getAttribute('aria-pressed')||'');});" +
    "return {l:Math.round(r.left),r:Math.round(r.right),w:Math.round(r.width),h:Math.round(r.height),acts:acts,name:(e.querySelector('.bfp-name')||{}).textContent||'',photos:e.querySelectorAll('.bfp-photo').length,follow:!!e.querySelector('.bfp-follow'),dots:!!e.querySelector('.bfp-menu .bf-safety-dots')&&e.querySelector('.bfp-menu .bf-safety-dots').getBoundingClientRect().width>0,like:(e.querySelector('[data-count=like]')||{}).textContent||'',talk:(e.querySelector('[data-count=talk]')||{}).textContent||''};})()");
  const scrollTo = id => ev("(function(){var e=document.querySelector('#feed [data-post=\"" + id + "\"]');if(e)e.scrollIntoView({block:'start'});return !!e;})()").then(() => sleep(500));
  const click = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(e)e.click();return !!e;})()");
  const big = s => s.split(" ")[1].split("x").every(n => Number(n) >= 44);
  // NAMED (Dec 10 2026, PB): the rail probe measures each action's 42 px icon box (.bfpb-ic, or the coin's .bfpb-coin) and its label skips those boxes.
  // BEFORE ic = the svg (not .ic-desk), else the svg, else img.bf-coin; lab = the first span that is not .bfp-word.
  /* NAMED (Nov 20 2026, FX1): the feed against the approved design (scripts/designSpec.js), within DS.TOLERANCE px */
  const DS = require("./designSpec");
  const near = (a, b) => typeof a === "number" && Math.abs(a - b) <= DS.TOLERANCE;
  const px = v => Number(String(v).replace("px", ""));
  const rgb = hex => "rgb(" + [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16)).join(", ") + ")";
  const fx1Feed = async (w, id, badge) => {
    // NAMED (Nov 25 2026, H1): BEFORE Market always drew its dot; AFTER only when a listing is new (PHONE_H1 checks when). The dot's
    // face is measured here with has-dot set, then the tab is put back as it was.
    const hadDot = await ev("(function(){var t=document.getElementById('tabMarket');var h=t.classList.contains('has-dot');t.classList.add('has-dot');return h;})()");
    const at = "FX1 feed at " + w + ": ", F = DS.FEED, m = await ev(FX1_FEED_MEASURE + "(" + J(id) + ")");
    if (!hadDot) await ev("document.getElementById('tabMarket').classList.remove('has-dot'),true");
    if (!m) { check(at + "the post is on the screen", false, "not found"); return null; }
    const barTop = m.bar.t;
    if (badge) {
      check(at + "the follow badge: " + F.RAIL.BADGE + " px cyan, centred on the avatar's bottom edge, its tap area 44 x 44", !!m.badgeDot && near(m.badgeDot.w, F.RAIL.BADGE) && near(m.badgeDot.h, F.RAIL.BADGE) &&
        near((m.badgeDot.t + m.badgeDot.b) / 2, m.av.b) && near((m.badgeDot.l + m.badgeDot.r) / 2, (m.av.l + m.av.r) / 2) && m.dotBg === rgb(DS.COLOR.ACCENT) && m.badge.w >= 44 && m.badge.h >= 44, J([m.badgeDot, m.av, m.dotBg, m.badge]));
      return m;
    }
    check(at + "the top row " + F.TOP.ROW_TOP + " px down: Live " + F.TOP.BUTTON + " px at " + F.TOP.LIVE_LEFT + ", Search " + F.TOP.BUTTON + " px " + F.TOP.SEARCH_RIGHT + " px from the right",
      near(m.live.t, F.TOP.ROW_TOP) && near(m.live.w, F.TOP.BUTTON) && near(m.live.h, F.TOP.BUTTON) && near(m.live.l, F.TOP.LIVE_LEFT) &&
      near(m.search.t, F.TOP.ROW_TOP) && near(m.search.w, F.TOP.BUTTON) && near(m.search.r, w - F.TOP.SEARCH_RIGHT), J([m.live, m.search]));
    check(at + "the tabs Local, Following, Market, For You in order, " + F.TOP.TAB_FONT + " px " + F.TOP.TAB_WEIGHT + ", " + F.TOP.TAB_HEIGHT + " px tall, between Live and Search; Following white, the rest " + DS.COLOR.TAB_INACTIVE,
      J(m.tabs.map(t => t.text)) === J(F.TOP.TABS) && m.tabs.every(t => px(t.font) === F.TOP.TAB_FONT && Number(t.weight) === F.TOP.TAB_WEIGHT && near(t.box.h, F.TOP.TAB_HEIGHT) && near(t.box.t, F.TOP.ROW_TOP) &&
        t.box.l >= m.live.r - 1 && t.box.r <= m.search.l + 1 && t.color === (t.sel === "true" ? rgb(DS.COLOR.WHITE) : rgb(DS.COLOR.TAB_INACTIVE))) && m.tabs[1].sel === "true", J(m.tabs));
    check(at + "the active tab's underline " + F.TOP.UNDERLINE + " px cyan at its bottom; Market's dot " + F.TOP.DOT + " px cyan, " + F.TOP.DOT_TOP + " px from the tab's top",
      px(m.under.h) === F.TOP.UNDERLINE && m.under.bg === rgb(DS.COLOR.ACCENT) && px(m.under.bottom) < 2 && px(m.dot.w) === F.TOP.DOT && px(m.dot.h) === F.TOP.DOT && px(m.dot.top) === F.TOP.DOT_TOP && m.dot.bg === rgb(DS.COLOR.ACCENT), J([m.under, m.dot]));
    const kinds = m.items.map(i => i.kind);
    check(at + "the rail: " + F.RAIL.ORDER.join(", ") + "; " + F.RAIL.WIDTH + " px wide, " + F.RAIL.RIGHT + " px from the right, its bottom " + F.RAIL.BOTTOM_ABOVE_BAR + " px above the bar",
      J(kinds) === J(F.RAIL.ORDER) && near(m.rail.w, F.RAIL.WIDTH) && near(m.rail.r, w - F.RAIL.RIGHT) && near(m.items[m.items.length - 1].box.b, barTop - F.RAIL.BOTTOM_ABOVE_BAR), J([kinds, m.rail, barTop]));
    const gaps = m.items.slice(1).map((it, i) => +(it.box.t - m.items[i].box.b).toFixed(1));
    check(at + "the rail's items " + F.RAIL.GAP + " px apart; the avatar " + F.RAIL.AVATAR + " px, the gradient; each action " + F.RAIL.ITEM + " px tall with a " + F.RAIL.ICON + " px icon over a " + F.RAIL.LABEL_FONT + " px label",
      gaps.every(g => near(g, F.RAIL.GAP)) && near(m.av.w, F.RAIL.AVATAR) && near(m.av.h, F.RAIL.AVATAR) && /linear-gradient/.test(m.avBg) &&
      m.items.slice(1).every(i => near(i.box.h, F.RAIL.ITEM) && near(i.icon.w, F.RAIL.ICON) && near(i.icon.h, F.RAIL.ICON) && px(i.labelFont) === F.RAIL.LABEL_FONT), J([gaps, m.av, m.items]));
    const tip = m.items.find(i => i.kind === "tip");
    // NAMED (Nov 21 2026, FX2): BEFORE "Tip BFC's slot is kept, unseen" for everyone. AFTER Rose (a paid member) sees it, gold;
    // a free viewer's stays unseen, in the same place (the FX2 block below).
    check(at + "Tip BFC shown for a paid member, its label gold", !!tip && tip.vis === "visible" && tip.color === rgb(DS.COLOR.GOLD) && tip.label === "Tip BFC", J(tip));
    check(at + "the bottom-left block " + F.META.LEFT + " px from the left, its right edge " + F.META.RIGHT + " px from the screen's, its bottom " + F.META.BOTTOM_ABOVE_BAR + " px above the bar; the name " + F.META.NAME_FONT + " px bold, the caption " + F.META.CAPTION_FONT + " px, " + F.META.GAP + " px between",
      near(m.meta.l, F.META.LEFT) && near(m.meta.r, w - F.META.RIGHT) && near(m.meta.b, barTop - F.META.BOTTOM_ABOVE_BAR) && px(m.nameFont) === F.META.NAME_FONT && Number(m.nameWeight) === F.META.NAME_WEIGHT &&
      !!m.text && px(m.textFont) === F.META.CAPTION_FONT && near(px(m.textLine), F.META.CAPTION_FONT * F.META.CAPTION_LINE) && near(m.text.t - m.name.b, F.META.GAP), J([m.meta, m.name, m.text, m.nameFont, m.textFont, m.textLine]));
    check(at + "no handle and no three-dot menu on the screen (Share opens the menu)", !m.hidden.handle && !m.hidden.dots, J(m.hidden));
    check(at + "the bar " + DS.BAR.HEIGHT + " px, " + DS.BAR.FEED_BG + " with a " + DS.BAR.FEED_BORDER + " line, Home white; the + " + DS.BAR.PLUS_W + " x " + DS.BAR.PLUS_H + ", radius " + DS.BAR.PLUS_RADIUS,
      near(m.bar.h, DS.BAR.HEIGHT) && near(m.bar.b, m.H) && m.barBg === rgb(DS.BAR.FEED_BG) && m.barBorder === rgb(DS.BAR.FEED_BORDER) && m.homeColor === rgb(DS.COLOR.WHITE) &&
      near(m.plus.w, DS.BAR.PLUS_W) && near(m.plus.h, DS.BAR.PLUS_H) && px(m.plusRadius) === DS.BAR.PLUS_RADIUS, J([m.bar, m.barBg, m.barBorder, m.homeColor, m.plus, m.plusRadius]));
    return m;
  };
  /* NAMED (Nov 20 2026, FX1): the profile against the approved design (scripts/designSpec.js PROFILE), within DS.TOLERANCE px.
     The buttons', tabs' and grid's tops follow a one-line bio and handle, so they are pinned at 390 only. */
  const fx1Profile = async (w, owner) => {
    const at = "FX1 profile " + (owner ? "(owner)" : "(visitor)") + " at " + w + ": ", P = DS.PROFILE, m = await ev(FX1_PROFILE_MEASURE);
    if (!m || !m.bar) { check(at + "the phone header is on the screen", false, J(m)); return null; }
    check(at + "the page's old header (its buttons, banner and picture) and the Guide's tab are not on the screen", !m.oldHeader && !m.fab, J([m.oldHeader, m.fab]));
    check(at + "the top row " + P.TOP.ROW_TOP + " px down: add friends and the menu " + P.TOP.BUTTON + " px, " + P.TOP.PAD_X + " px from each side, the name centred, " + P.TOP.NAME_FONT + " px bold",
      near(m.bar.t, P.TOP.ROW_TOP) && near(m.invite.w, P.TOP.BUTTON) && near(m.invite.h, P.TOP.BUTTON) && near(m.invite.l, P.TOP.PAD_X) && near(m.menu.w, P.TOP.BUTTON) && near(m.menu.r, w - P.TOP.PAD_X) &&
      near((m.title.l + m.title.r) / 2, w / 2) && px(m.titleFont) === P.TOP.NAME_FONT && Number(m.titleWeight) === P.TOP.NAME_WEIGHT && m.titleText === (owner ? "Rose" : "Lee Ceramics"), J([m.bar, m.invite, m.menu, m.title, m.titleText]));
    check(at + "the picture " + P.AVATAR.SIZE + " px, centred, " + P.AVATAR.TOP + " px down, a " + P.AVATAR.RING + " px cyan-to-violet ring, the initials on " + P.AVATAR.INNER,
      near(m.av.w, P.AVATAR.SIZE) && near(m.av.h, P.AVATAR.SIZE) && near(m.av.t, P.AVATAR.TOP) && near((m.av.l + m.av.r) / 2, w / 2) && px(m.avPad) === P.AVATAR.RING && /linear-gradient/.test(m.avBg) &&
      m.avInner === rgb(P.AVATAR.INNER) && m.initials === (owner ? "R" : "LC"), J([m.av, m.avPad, m.avInner, m.initials]));
    check(at + "the handle " + P.HANDLE.FONT + " px, " + P.HANDLE.GAP + " px under the picture, with BizForce member (a paid member's)",
      near(m.handle.t, m.av.b + P.HANDLE.GAP) && px(m.handleFont) === P.HANDLE.FONT && m.handleText === (owner ? "@rose · BizForce member" : "@lee-ceramics · BizForce member"), J([m.handle, m.handleText]));
    const labels = m.stats.map(x => x.label), want = owner ? P.STATS.LABELS : P.STATS.LABELS.filter(l => l !== "BizCash");
    const colW = (w - 2 * P.STATS.PAD_X) / want.length;
    check(at + "the counts " + want.join(", ") + " evenly across, " + P.STATS.NUM_FONT + " px numbers over " + P.STATS.LABEL_FONT + " px labels, " + P.STATS.GAP + " px under the handle" + (owner ? "; BizCash gold (the owner's, a paid member's)" : "; no BizCash for a visitor"),
      J(labels) === J(want) && m.stats.every((x, i) => near((x.box.l + x.box.r) / 2, P.STATS.PAD_X + colW * (i + 0.5)) && px(x.numFont) === P.STATS.NUM_FONT && px(x.labFont) === P.STATS.LABEL_FONT) &&
      near(m.stats[0].numBox.t, m.handle.b + P.STATS.GAP) && (!owner || m.stats[3].numColor === rgb(DS.COLOR.GOLD)), J(m.stats));
    const B = P.BUTTONS, pair = m.btns.filter(b => !/is-wallet/.test(b.cls));
    check(at + (owner ? "Edit profile and Share profile, equal, and the " + B.WALLET + " px gold wallet" : "Follow (Following) and Message, equal") + "; " + B.HEIGHT + " px tall, radius " + B.RADIUS + ", " + B.GAP + " px apart, " + B.PAD_X + " px from each side, " + B.FONT + " px semibold",
      pair.length === 2 && J(pair.map(b => b.text)) === J(owner ? ["Edit profile", "Share profile"] : ["Following", "Message"]) && near(pair[0].box.w, pair[1].box.w) && m.btns.every(b => near(b.box.h, B.HEIGHT) && px(b.radius) === B.RADIUS) &&
      near(m.btns[0].box.l, B.PAD_X) && near(m.btns[m.btns.length - 1].box.r, w - B.PAD_X) && m.btns.slice(1).every((b, i) => near(b.box.l - m.btns[i].box.r, B.GAP)) &&
      pair.every(b => px(b.font) === B.FONT && Number(b.weight) === B.WEIGHT) &&
      (owner ? m.btns.length === 3 && near(m.btns[2].box.w, B.WALLET) && m.btns[2].bg === rgb(B.WALLET_BG) && pair.every(b => b.bg === rgb(B.FILL)) : m.btns.length === 2) &&
      (w !== 390 || !owner || near(m.btns[0].box.t, B.TOP)), J(m.btns));
    check(at + "the bio " + P.BIO.FONT + " px, centred, " + P.BIO.GAP + " px under the buttons; Visit (my) storefront " + P.STORE.HEIGHT + " px, centred, under it",
      !!m.bio && px(m.bioFont) === P.BIO.FONT && m.bioAlign === "center" && near(m.bio.t, m.btns[0].box.b + P.BIO.GAP) && /^Visit (my )?storefront$/.test(m.storeText) && m.store.h >= P.STORE.HEIGHT - 1 &&
      near((m.store.l + m.store.r) / 2, w / 2) && near(m.store.t, m.bio.b + P.STORE.GAP), J([m.bio, m.bioFont, m.bioAlign, m.store, m.storeText]));
    check(at + "the tabs " + P.TABS.ORDER.join(", ") + ", equal across the whole width, " + P.TABS.HEIGHT + " px; Posts white with a " + P.TABS.UNDERLINE + " px cyan underline; a " + P.TABS.DIVIDER + " px " + P.TABS.DIVIDER_COLOR + " divider" + (w === 390 && owner ? "; " + P.TABS.TOP + " px down" : ""),
      J(m.tabs.map(t => t.text)) === J(P.TABS.ORDER) && m.tabs.every((t, i) => near(t.box.w, w / 4) && near(t.box.l, i * w / 4) && near(t.box.h, P.TABS.HEIGHT)) &&
      m.tabs[0].sel === "true" && px(m.tabs[0].under) === P.TABS.UNDERLINE && m.tabs[0].underColor === rgb(DS.COLOR.ACCENT) && px(m.divider) === P.TABS.DIVIDER && m.dividerColor === rgb(P.TABS.DIVIDER_COLOR) &&
      (w !== 390 || !owner || near(m.tabs[0].box.t, P.TABS.TOP)), J([m.tabs, m.divider, m.dividerColor]));
    const G = P.GRID, cw = (w - 2 * G.INSET - (G.COLUMNS - 1) * G.GAP) / G.COLUMNS;
    if (owner) check(at + "the grid " + G.COLUMNS + " across, " + G.GAP + " px apart, " + G.INSET + " px in; 3:4 tiles, each with its " + G.LABEL_FONT + " px label at the bottom left" + (w === 390 ? "; " + G.TOP + " px down" : ""),
      m.cells.length >= 1 && m.cells.every((c, i) => near(c.box.l, G.INSET + (i % G.COLUMNS) * (cw + G.GAP)) && near(c.box.w, cw) && near(c.box.h, cw * G.ASPECT) &&
        !!c.label && px(c.labelFont) === G.LABEL_FONT && near(c.labelBox.l, c.box.l + 6) && near(c.labelBox.b, c.box.b - 6)) && near(m.cells[0].box.t, m.tabsBox.b + G.INSET) &&
      (w !== 390 || near(m.cells[0].box.t, G.TOP)), J(m.cells));
    return m;
  };

  for (const w of P23_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) await viewShot(name + "-390x844.png"); };
    Object.assign(P23S, await p23World(false));

    // 1. the Following feed
    await open(cdp, origin, "home.html", w, h, true);
    let at = "P23 Home feed at " + w + ": ";
    const feed = await ev("(function(){var t=document.getElementById('tabFollowing');return {ids:[].map.call(document.querySelectorAll('#feed .bfp-post'),function(e){return e.getAttribute('data-post');}),full:document.body.classList.contains('feed-full'),empty:!document.getElementById('feedEmpty').hidden,tab:t&&t.getAttribute('aria-selected')};})()");
    check(at + "the posts of the people followed and the member's own, newest first; a member not followed is not in it",
      J(feed.ids) === J([P23_POST.text, P23_POST.photo, P23_POST.own, P23_POST.long]) && feed.full && !feed.empty && feed.tab === "true", J(feed));
    const first = await postBox(P23_POST.text);
    // NAMED (Nov 20 2026, FX1): BEFORE "...; the menu's three dots" (first.dots); AFTER no three dots on a phone's full-screen
    // post (the approved design): Share opens the post's options (step 4). The unseen Tip BFC slot is not counted.
    // NAMED (Nov 21 2026, FX2): BEFORE Like, Talk, Save and Share (Tip unseen). AFTER Tip BFC between Talk and Save (Rose is a paid member).
    check(at + "a post is the screen's width; Like, Talk, Tip BFC, Save and Share, each 44 x 44 or more; no three dots (Share opens the options)", !!first && Math.abs(first.w - w) <= 1 &&
      J(first.acts.map(a => a.split(" ")[0])) === J(["like", "talk", "tip", "save", "share"]) && first.acts.every(big) && !first.dots && first.name === "Pat's Pantry", J(first));
    // nothing of the page shows through a full-screen post: the legal footer is at the feed's end, not over the first post
    const foot = await ev("(function(){var f=document.querySelector('.bf-legal-footer');if(!f)return null;var r=f.getBoundingClientRect();var hit=[].some.call(f.querySelectorAll('a'),function(a){var q=a.getBoundingClientRect();if(q.bottom<=0||q.top>=innerHeight)return false;var e=document.elementFromPoint(q.left+q.width/2,q.top+q.height/2);return !!e&&(e===a||a.contains(e));});return {inFeed:!!f.closest('#feed'),top:Math.round(r.top),seen:hit};})()");
    check(at + "the legal footer is at the feed's end, never painted over a post", !!foot && foot.inFeed && !foot.seen && foot.top >= h, J(foot));
    await ev("(function(){var f=document.getElementById('feed');f.scrollTop=f.scrollHeight;return true;})()"); await sleep(600);
    const footEnd = await ev("(function(){var f=document.querySelector('.bf-legal-footer'),a=f&&f.querySelector('a');if(!a)return null;var q=a.getBoundingClientRect();var e=document.elementFromPoint(q.left+q.width/2,q.top+q.height/2);return {top:Math.round(q.top),reach:!!e&&(e===a||a.contains(e))};})()");
    check(at + "at the feed's end the footer's links can be tapped", !!footEnd && footEnd.reach, J(footEnd));
    await ev("(function(){var f=document.getElementById('feed');f.scrollTop=0;return true;})()"); await sleep(500);
    await pageChecks(at);
    await shot("home-feed");
    await scrollTo(P23_POST.photo);
    const ph = await postBox(P23_POST.photo);
    check(at + "a photo post: two photos, liked already (Like pressed), two likes and two comments counted", !!ph && ph.photos === 2 && /^like .* true$/.test(ph.acts[0]) && ph.talk === "2" && ph.like === "2", J(ph));
    await pageChecks(at + "photo post: ");
    await shot("home-photo-post");
    if (w === 390) await fx1Shot("live-feed-" + FX1_TAG + ".png");
    await fx1Feed(w, P23_POST.photo, false);
    // NAMED (Nov 25 2026, H1): BEFORE Market opened the Coming soon sheet; AFTER Market is a tab (PHONE_H1) and For You still opens it
    // NAMED (Dec 5 2026, FL1): BEFORE For You opened the Coming soon sheet (a bottom sheet, Close focused, Close shut it and
    // focus went back to For You); AFTER For You is a tab: it shows its own panel (GET /api/feed/foryou) and no sheet, and
    // Following brings the Following feed back for the steps below.
    await click("#tabForYou"); await sleep(800);
    const fsoon = await ev("(function(){var s=document.getElementById('bfp-soon'),p=document.getElementById('homeForYou'),f=document.getElementById('feed'),t=document.getElementById('tabForYou');return {sheet:!!s&&!s.hidden,panel:!!p&&!p.hidden,feedShown:!!f&&f.getClientRects().length>0&&getComputedStyle(f).visibility!=='hidden',sel:t&&t.getAttribute('aria-selected'),tab:document.body.getAttribute('data-home-tab')};})()");
    check("FX1 feed at " + w + ": For You is a tab: its panel shows, no Coming soon sheet, For You selected", fsoon.sheet === false && fsoon.panel === true && fsoon.feedShown === false && fsoon.sel === "true" && fsoon.tab === "foryou", J(fsoon));
    await pageChecks("FX1 feed For You at " + w + ": ");
    await click("#tabFollowing"); await sleep(500);
    const fshut = await ev("(function(){var p=document.getElementById('homeForYou'),f=document.getElementById('feed'),t=document.getElementById('tabFollowing');return {panel:!!p&&!p.hidden,feedShown:!!f&&f.getClientRects().length>0&&getComputedStyle(f).visibility!=='hidden',sel:t&&t.getAttribute('aria-selected')};})()");
    check("FX1 feed at " + w + ": Following brings the Following feed back and hides For You's panel", fshut.panel === false && fshut.feedShown === true && fshut.sel === "true", J(fshut));

    // 2. Like, through lib/posts.js
    await scrollTo(P23_POST.text);
    await click('#feed [data-post="' + P23_POST.text + '"] .bfp-act[data-act=like]'); await sleep(600);
    const liked = await postBox(P23_POST.text);
    const row = P23S.db.t.post_likes.some(x => x.post_id === P23_POST.text && x.user_id === ROSE.id);
    check(at + "Like: pressed, the count 2 to 3, and the like is stored", !!liked && /^like .* true$/.test(liked.acts[0]) && liked.like === "3" && row, J([liked && liked.acts[0], liked && liked.like, row]));

    // 3. Talk
    await scrollTo(P23_POST.photo);
    await click('#feed [data-post="' + P23_POST.photo + '"] .bfp-act[data-act=talk]'); await sleep(900);
    at = "P23 Talk at " + w + ": ";
    const talk = await ev(P23_BOX + "('#bfp-talk','button,textarea,input')");
    const talkInfo = await ev("(function(){var l=document.querySelectorAll('#bfpTalkList > li');return {items:l.length,focus:document.activeElement&&document.activeElement.id};})()");
    check(at + "the sheet is inside the screen with the two comments, the box focused, every control 44 px or more", inScreen(talk, w, h) && talkInfo.items === 2 && talkInfo.focus === "bfpTalkInput", J([talk, talkInfo]));
    await ev("(function(){var i=document.getElementById('bfpTalkInput');i.value='Saturday morning works for me.';i.dispatchEvent(new Event('input',{bubbles:true}));return true;})()");
    await click("#bfpTalkSend"); await sleep(800);
    const after = await ev("(function(){var c=document.querySelector('#feed [data-post=\"" + P23_POST.photo + "\"] [data-count=talk]');return {items:document.querySelectorAll('#bfpTalkList > li').length,count:c?c.textContent:''};})()");
    check(at + "Send adds the comment to the sheet and the post's count (2 to 3), and it is stored", after.items === 3 && after.count === "3" && P23S.db.t.post_comments.length === 3, J(after));
    await pageChecks(at, { sheet: true });
    await shot("talk");
    await click("#bfpTalkClose"); await sleep(400);

    // 4. the member's own post: the menu has Edit and Delete
    await scrollTo(P23_POST.own);
    // NAMED (Nov 20 2026, FX1): BEFORE the three dots; AFTER Share (the approved design has no three dots on a full-screen post)
    await click('#feed [data-post="' + P23_POST.own + '"] .bfp-act[data-act=share]'); await sleep(700);
    at = "P23 own post menu at " + w + ": ";
    const menu = await ev("(function(){var s=document.getElementById('bf-safety');if(!s||s.hidden)return null;var r=s.getBoundingClientRect();return {items:[].map.call(s.querySelectorAll('.bf-safety-item'),function(n){var q=n.getBoundingClientRect();return n.textContent.replace(/\\s+/g,' ').trim()+' '+Math.round(q.height);}),b:Math.round(r.bottom),r:Math.round(r.right)};})()");
    check(at + "Share link, Edit and Delete (no Report, Block or Mute of oneself), each 44 px or more, inside the screen", !!menu && menu.items.some(x => /^Share link /.test(x)) && menu.items.some(x => /^Edit /.test(x)) && menu.items.some(x => /^Delete /.test(x)) &&
      !menu.items.some(x => /^(Block|Mute|Report)/.test(x)) && menu.items.every(x => Number(x.split(" ").pop()) >= 44) && menu.b <= h + 1 && menu.r <= w + 1, J(menu));
    await pageChecks(at, { sheet: true });
    await shot("own-post-menu");

    // 5. Home opened at a post with Talk (a notice's link, the public page's buttons)
    await open(cdp, origin, "home.html?post=" + P23_POST.long + "&talk=1", w, h, true);
    at = "P23 Home at a post at " + w + ": ";
    const linked = await ev("(function(){var f=document.querySelector('#feed .bfp-post');var t=document.getElementById('bfp-talk');return {first:f&&f.getAttribute('data-post'),talk:!!t&&!t.hidden};})()");
    check(at + "home.html?post=<id>&talk=1: that post first, with Talk open", linked.first === P23_POST.long && linked.talk, J(linked));
    await pageChecks(at, { sheet: true });
    // NAMED (Nov 20 2026, FX1): a post by a member not followed (opened by its link): the rail's follow badge
    await open(cdp, origin, "home.html?post=" + P23_POST.other, w, h, true);
    await fx1Feed(w, P23_POST.other, true);

    // 6. compose.html: type, Post, back on Home with the post first
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P23 compose at " + w + ": ";
    // NAMED (Nov 21 2026, P3-1B): "who sees it" is the audience fieldset, not the first .bfc-aud (P3-1B put What is it first)
    const cp = await ev(P23_BOX + "('#composer','button,textarea,select')");
    const cpInfo = await ev("(function(){var t=document.querySelector('.bfc-text');return {text:!!t,count:(document.querySelector('.bfc-count')||{}).textContent||'',post:!!document.querySelector('.bfc-post'),aud:(document.querySelector('.bfc-aud:not(#bfcIntent)')||{}).textContent||'',soon:(document.querySelector('.bfc-soon')||{}).textContent||''};})()");
    check(at + "the box, the count, photos, who sees it, and Post; every control inside the screen and 44 px or more", !!cp && cp.small.length === 0 && !cp.hscroll && cp.r <= w + 1 &&
      cpInfo.text && /^0 \/ 2,?200$/.test(cpInfo.count.trim()) && cpInfo.post && /Public/.test(cpInfo.aud) && /Followers/.test(cpInfo.aud), J([cp, cpInfo]));
    await ev("(function(){var t=document.querySelector('.bfc-text');t.focus();t.value='Cinnamon buns on Friday. Twelve only.';t.dispatchEvent(new Event('input',{bubbles:true}));return true;})()"); await sleep(200);
    // NAMED (Nov 23 2026, P3-3): every post names a category (the chips from GET /api/categories); Food & Cooking
    await ev("(function(){var r=document.querySelector('input[name=bfcCat][value=food]');if(r)(r.closest('label')||r).click();return !!r;})()"); await sleep(150);
    const count2 = await ev("(document.querySelector('.bfc-count')||{}).textContent||''");
    check(at + "the count follows the typing", /^37 \/ 2,?200$/.test(count2.trim()), count2);
    await pageChecks(at);
    await shot("compose");
    await click(".bfc-post"); await sleep(3000);
    const back = await ev("(function(){var f=document.querySelector('#feed .bfp-post');return {path:location.pathname,first:f?((f.querySelector('.bfp-textcard,.bfp-text')||{}).textContent||''):''};})()");
    const stored = P23S.db.t.posts.filter(x => x.author_id === ROSE.id && x.body === "Cinnamon buns on Friday. Twelve only.");
    check(at + "Post stores it (lib/posts.js createPost) and goes Home, the new post first", stored.length === 1 && back.path === "/home.html" && back.first === "Cinnamon buns on Friday. Twelve only.", J([back, stored.length]));

    // 7. the profile: Posts, Saved, the follower counts
    await open(cdp, origin, "profile.html", w, h, true);
    at = "P23 profile at " + w + ": ";
    const pf = await ev("(function(){var tabs=[].filter.call(document.querySelectorAll('.pfs-tab'),function(t){return t.getBoundingClientRect().width>0;}).map(function(t){return t.textContent.trim();});var cells=document.querySelectorAll('#pfsPanel [data-post-tile]').length;" +
      "var stats=[].map.call(document.querySelectorAll('.pfs-stat'),function(s){return s.textContent.replace(/\\s+/g,' ').trim();});return {tabs:tabs,cells:cells,stats:stats};})()");
    // NAMED (Nov 20 2026, FX1): BEFORE the tabs Posts, Shop, Services and Saved; AFTER on a phone the approved design's Posts, Shop,
    // Services and Reviews (Saved is in the menu); only the tabs on the screen are read
    check(at + "Posts, Shop, Services and Reviews; the member's two posts as tiles (the new one too); 1 follower, 2 following", J(pf.tabs) === J(DS.PROFILE.TABS.ORDER) && pf.cells === 2 &&
      pf.stats.some(s => /^1\s*Followers?$/.test(s)) && pf.stats.some(s => /^2\s*Following$/.test(s)), J(pf));
    await pageChecks(at);
    await shot("profile-posts");
    if (w === 390) await fx1Shot("live-profile-" + FX1_TAG + ".png");
    await fx1Profile(w, true);
    // NAMED (Nov 20 2026, FX1): BEFORE the Saved tab; AFTER the menu's Saved posts (a phone has no Saved tab)
    await click("#pfsMenu"); await sleep(400);
    const mn = await ev("(function(){var m=document.getElementById('pfs-menu');if(!m||m.hidden)return null;var r=m.getBoundingClientRect();return {items:[].map.call(m.querySelectorAll('.pfs-menu-item'),function(n){return n.textContent.trim()+' '+Math.round(n.getBoundingClientRect().height);}),b:Math.round(r.bottom)};})()");
    check(at + "the menu: Saved posts, Your data, Settings and Executive HQ, each 44 px or more, inside the screen", !!mn && ["Saved posts", "Your data", "Settings", "Executive HQ"].every(k => mn.items.some(x => x.indexOf(k + " ") === 0)) &&
      mn.items.every(x => Number(x.split(" ").pop()) >= 44) && mn.b <= h + 1, J(mn));
    await pageChecks(at + "menu: ", { sheet: true });
    await click('#pfs-menu [data-pfs-go="saved"]'); await sleep(500);
    const sv = await ev("(function(){return {cells:[].map.call(document.querySelectorAll('#pfsPanel [data-post-tile]'),function(c){return c.getAttribute('data-post-tile');}),sel:document.getElementById('pfs-tab-saved').getAttribute('aria-selected')};})()");
    check(at + "Saved: the one saved post", sv.sel === "true" && J(sv.cells) === J([P23_POST.long]), J(sv));
    await pageChecks(at + "saved: ");
    await shot("profile-saved");
    // NAMED (Nov 20 2026, FX1): a visitor's view of another member's profile
    await open(cdp, origin, "profile.html?id=" + P21_PEER2, w, h, true);
    await pageChecks("P23 profile (visitor) at " + w + ": ");
    await fx1Profile(w, false);
    await click("#pfs-tab-reviews"); await sleep(400);
    const soon = await ev("(function(){var s=document.getElementById('bfp-soon');if(!s||s.hidden)return null;var r=s.getBoundingClientRect();var c=document.getElementById('bfpSoonClose').getBoundingClientRect();return {key:s.getAttribute('data-soon'),text:s.textContent,b:Math.round(r.bottom),close:Math.round(c.height),focus:document.activeElement&&document.activeElement.id};})()");
    check("FX1 profile (visitor) at " + w + ": Reviews opens the Coming soon sheet (a bottom sheet, Close 44 px and focused)", !!soon && soon.key === "reviews" && /Coming soon/.test(soon.text) && soon.b <= h + 1 && soon.close >= 44 && soon.focus === "bfpSoonClose", J(soon));
    await ev("(function(){var s=document.getElementById('bfp-soon');s.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));return true;})()"); await sleep(300);
    const shut = await ev("(function(){var s=document.getElementById('bfp-soon');return {hidden:!!s&&s.hidden,focus:document.activeElement&&document.activeElement.id};})()");
    check("FX1 profile (visitor) at " + w + ": Escape closes it and focus returns to the Reviews tab", shut.hidden && shut.focus === "pfs-tab-reviews", J(shut));
    if (w === 390) await fx1Shot("live-profile-visitor-" + FX1_TAG + ".png");

    // 8. a storefront's Follow (Rose follows Pat already)
    await open(cdp, origin, "@pat", w, h, true);
    at = "P23 storefront at " + w + ": ";
    const sf = await ev("(function(){var b=document.getElementById('sfFollow');if(!b)return null;var r=b.getBoundingClientRect();return {text:b.textContent.trim(),w:Math.round(r.width),h:Math.round(r.height),r:Math.round(r.right),count:(document.getElementById('sfFollowers')||{}).textContent||''};})()");
    check(at + "Following (already followed), 44 px or more, with the follower count", !!sf && sf.text === "Following" && sf.w >= 44 && sf.h >= 44 && sf.r <= w && /1 follower/i.test(sf.count), J(sf));
    await pageChecks(at);
    await shot("storefront-follow");
    await click("#sfFollow"); await sleep(700);
    const unf = await ev("(document.getElementById('sfFollow')||{}).textContent||''");
    check(at + "tapping it unfollows (stored), and it reads Follow", unf.trim() === "Follow" && !P23S.db.t.follows.some(f => f.follower_id === ROSE.id && f.following_id === P21_PEER), J(unf));

    // 9. the public post page, signed out, then signed in
    await ev("sessionStorage.setItem('phone_check_out','1'),localStorage.removeItem('bf_token'),localStorage.removeItem('bf_user'),localStorage.removeItem('bf_return_to'),true");
    await open(cdp, origin, "p/" + P23_POST.photo, w, h, true);
    at = "P23 public post page (signed out) at " + w + ": ";
    const pp = await ev("(function(){var m=document.getElementById('postPage');if(!m)return null;var so=document.getElementById('ppSignedOut');return {state:m.getAttribute('data-state'),acts:[].map.call(document.querySelectorAll('[data-pp-act]'),function(a){var r=a.getBoundingClientRect();return a.getAttribute('data-pp-act')+' '+Math.round(r.width)+'x'+Math.round(r.height)+' '+a.getAttribute('href');}),photos:document.querySelectorAll('.pp-photos img').length,signedOut:!!so&&!so.hidden,robots:(document.querySelector('meta[name=robots]')||{}).content};})()");
    check(at + "the post, its two photos, Like, Talk, Save and Follow (each 44 px or more) to sign in, noindex", !!pp && pp.state === "on" && pp.photos === 2 && pp.acts.length === 4 &&
      pp.acts.every(a => / \/app\.html$/.test(a) && big(a)) && pp.robots === "noindex", J(pp));
    await pageChecks(at);
    await shot("post-page-signed-out");
    await click('[data-pp-act="like"]'); await sleep(1200);
    const ret = await ev("({path:location.pathname,ret:localStorage.getItem('bf_return_to')})");
    check(at + "Like keeps this page and goes to sign-in", ret.path === "/app.html" && ret.ret === "/p/" + P23_POST.photo, J(ret));
    await ev("sessionStorage.removeItem('phone_check_out'),localStorage.removeItem('bf_return_to'),true");
    await open(cdp, origin, "p/" + P23_POST.photo, w, h, true);
    at = "P23 public post page (signed in) at " + w + ": ";
    const pin = await ev("[].map.call(document.querySelectorAll('[data-pp-act]'),function(a){return a.getAttribute('data-pp-act')+' '+a.getAttribute('href');})");
    check(at + "Like, Talk and Save open the post in the app (Talk with &talk=1), Follow the author's storefront", J(pin) === J(["like /home.html?post=" + P23_POST.photo, "talk /home.html?post=" + P23_POST.photo + "&talk=1",
      "save /home.html?post=" + P23_POST.photo, "follow /@lee-ceramics"]), J(pin));
    await pageChecks(at);
    await shot("post-page-signed-in");
    await open(cdp, origin, "p/" + uid(8999), w, h, true);
    const none = await ev("(document.querySelector('h1')||{}).textContent||''");
    check("P23 public post page (no such post) at " + w + ": No post found", none === "No post found", J(none));

    // 10. few follows: people to follow
    Object.assign(P23S, await p23World(true));
    await open(cdp, origin, "home.html", w, h, true);
    at = "P23 few follows at " + w + ": ";
    // NAMED (Nov 25 2026, H1): BEFORE following nobody showed the member's own post with Find people to follow under it; AFTER the
    // empty Following board (the owner's canvas row 7, FeedFollowing) with lib/homeTabs.js's suggestions and an inline Follow.
    const want = (await require("../lib/homeTabs").suggestPeople(P23S.deps, ROSE.id)).body.people.map(x => x.user_id);
    await ev("new Promise(function(r){var n=0;(function w(){if(document.querySelector('#homeSuggest .bfh-row,#homeSuggest .bfh-note:not(:first-child)')||++n>40)return r(true);setTimeout(w,100);})();})");
    const eb = await ev("(function(){var b=document.getElementById('homeFollowEmpty');var f=document.getElementById('findPeople');return {board:!!b&&!b.hidden,find:!!f&&!f.hidden,people:[].map.call(document.querySelectorAll('#homeSuggest [data-hfollow]'),function(x){var r=x.getBoundingClientRect();return x.getAttribute('data-hfollow')+' '+Math.round(r.width)+'x'+Math.round(r.height);})};})()");
    check(at + "following nobody: the empty Following board, its suggestions those of lib/homeTabs.js, each Follow 44 px or more; no Find people block",
      eb.board && !eb.find && want.length > 0 && J(eb.people.map(x => x.split(" ")[0])) === J(want) && eb.people.every(x => { const m = / (\d+)x(\d+)$/.exec(x); return +m[1] >= 44 && +m[2] >= 44; }), J([eb, want]));
    const em = await ev("(function(){var f=document.getElementById('findPeople');return {find:!!f&&!f.hidden,people:[].map.call(document.querySelectorAll('#findPeople [data-follow]'),function(b){var r=b.getBoundingClientRect();return b.textContent.trim()+' '+Math.round(r.width)+'x'+Math.round(r.height);}),own:document.querySelectorAll('#feed .bfp-post').length};})()");
    void em;
    await pageChecks(at);
    await shot("home-few-follows");
    await click("#homeSuggest [data-hfollow]"); await sleep(700);
    check(at + "Follow there is stored", P23S.db.t.follows.length === 1 && P23S.db.t.follows[0].follower_id === ROSE.id && P23S.db.t.follows[0].following_id === want[0], J(P23S.db.t.follows));
  }

  /* ══ FX2 (Nov 21 2026): at 390 x 844 (the tabs at every width), screenshots to Downloads\design (fx1Shot's scale) ══
     The feed with a linked listing (Rose, a paid member): the rail 16 px above the bar, level with the caption block, Tip BFC
     shown; the product strip (a 40 px tile, the title, the price, the cyan Buy pill) one link to the listing. A free viewer:
     Tip unseen, nothing moved. The tabs on one line. The dashboard's first settle (no jump, no jerk, at rest on ORACLE's
     front place in SETTLE_MS; under reduced motion, placed at once), then the Sun in the centre with its gold ring (the
     shimmer stopped under reduced motion). The Profile without and with a banner (Edit profile: Change banner, Remove).
     The Agent Directory: Compact by default, Grid two across, the choice saved and kept after a reload. */
  {
    const w = 390, h = 844, F = DS.FEED, G = DS.COLOR;
    console.log("\n  FX2 at " + w + " x " + h);
    Object.assign(P23S, await p23World());
    const db = P23S.db, first = db.t.posts.slice().sort((a, b) => Date.parse(b.published_at) - Date.parse(a.published_at))[0];
    db.t.marketplace_listings = [{ id: FX2_LISTING, slug: "strawberry-jam", seller_id: first.author_id, title: "Strawberry jam, 12 oz jar", price_bfc: 9, media: [], status: "active", created_at: first.created_at }];
    first.listing_id = FX2_LISTING;
    Object.assign(FX2S, { on: true, free: false, banner: null, agView: null, puts: [], profilePuts: [] });
    const STRIP = String.raw`(function(id){var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
      var post=document.querySelector('#feed [data-post="'+id+'"]');var b=post&&post.querySelector('.bfp-buy');var tip=post&&post.querySelector('.bfp-tip');var go=b&&b.querySelector('.bfp-buy-go');
      return {tag:b&&b.tagName,href:b&&b.getAttribute('href'),box:R(b),tile:R(b&&b.querySelector('.bfp-buy-tile')),go:R(go),goBg:go&&getComputedStyle(go).backgroundColor,goText:go&&go.textContent.trim(),text:b&&b.textContent.replace(/\s+/g,' ').trim(),
        inMeta:!!(b&&b.closest('.bfp-meta')),tip:tip&&{vis:getComputedStyle(tip).visibility,hidden:tip.getAttribute('aria-hidden'),dis:tip.disabled,tab:tip.getAttribute('tabindex'),label:tip.getAttribute('aria-label')}};})`;

    // 1. the feed with a listing, a paid member
    await open(cdp, origin, "home.html", w, h, true);
    let at = "FX2 feed (a paid member) at " + w + ": ";
    const m = await ev(FX1_FEED_MEASURE + "(" + J(first.id) + ")"), st = await ev(STRIP + "(" + J(first.id) + ")");
    if (!m || !st) check(at + "the newest post is on the screen", false, J([!!m, st]));
    else {
      const last = m.items[m.items.length - 1], gaps = m.items.slice(1).map((it, i) => +(it.box.t - m.items[i].box.b).toFixed(1));
      check(at + "the rail " + F.RAIL.ORDER.join(", ") + ", every one shown, " + F.RAIL.GAP + " px apart; its bottom " + F.RAIL.BOTTOM_ABOVE_BAR + " px above the bar's top",
        J(m.items.map(i => i.kind)) === J(F.RAIL.ORDER) && m.items.every(i => i.vis === "visible") && gaps.every(g => near(g, F.RAIL.GAP)) && near(last.box.b, m.bar.t - F.RAIL.BOTTOM_ABOVE_BAR),
        J([m.items.map(i => i.kind + " " + i.vis + " " + i.box.t + "-" + i.box.b), m.bar.t]));
      check(at + "the rail's bottom is level with the bottom-left block's (the caption and the strip)", near(last.box.b, m.meta.b), J([last.box.b, m.meta.b]));
      check(at + "Tip BFC gold, reachable, labelled", !!st.tip && st.tip.vis === "visible" && st.tip.hidden === null && !st.tip.dis && st.tip.tab === null && st.tip.label === "Tip BFC" &&
        m.items.find(i => i.kind === "tip").color === rgb(G.GOLD), J(st.tip));
      check(at + "the product strip in the bottom-left block: a " + F.STRIP.TILE + " px tile, the title, the price, a cyan Buy pill " + F.STRIP.BUY_HEIGHT + " px tall; one link to /listing/strawberry-jam",
        st.tag === "A" && st.href === "/listing/strawberry-jam" && st.inMeta && !!st.tile && near(st.tile.w, F.STRIP.TILE) && near(st.tile.h, F.STRIP.TILE) &&
        /Strawberry jam, 12 oz jar/.test(st.text) && /9 BFC/.test(st.text) && st.goText === "Buy" && st.goBg === rgb(G.ACCENT) && near(st.go.h, F.STRIP.BUY_HEIGHT) && st.box.h >= 44 && st.box.r <= w - F.META.RIGHT + DS.TOLERANCE,
        J(st));
      await pageChecks(at);
      await fx1Shot("live-feed-after-fx2.png");
      FX2S.memberRail = m.items.map(i => [i.kind, i.box]);
      FX2S.memberMeta = m.meta;
    }
    const other = db.t.posts.find(p => p.id !== first.id && p.status === "published" && !p.listing_id);
    const none = other ? await ev("(function(){var p=document.querySelector('#feed [data-post=\"" + other.id + "\"]');return p?!!p.querySelector('.bfp-buy'):null;})()") : null;
    check(at + "a post with no listing has no strip", none === false, J(none));
    await click("#feed [data-post=\"" + first.id + "\"] .bfp-buy"); await sleep(1200);
    const went = await ev("location.pathname");
    check(at + "tapping the strip opens the listing's page", went === "/listing/strawberry-jam", J(went));

    // 2. a free viewer: Tip unseen, nothing moves
    FX2S.free = true;
    await open(cdp, origin, "home.html", w, h, true);
    at = "FX2 feed (a free viewer) at " + w + ": ";
    const mf = await ev(FX1_FEED_MEASURE + "(" + J(first.id) + ")"), sf = await ev(STRIP + "(" + J(first.id) + ")");
    if (!mf || !sf) check(at + "the newest post is on the screen", false, J([!!mf, sf]));
    else {
      check(at + "Tip BFC unseen and out of reach (disabled, out of the tab order, hidden from readers)", !!sf.tip && sf.tip.vis === "hidden" && sf.tip.hidden === "true" && sf.tip.dis && sf.tip.tab === "-1", J(sf.tip));
      const moved = (FX2S.memberRail || []).filter(([k, b], i) => !mf.items[i] || mf.items[i].kind !== k || ["l", "t", "r", "b"].some(e => Math.abs(mf.items[i].box[e] - b[e]) > 0.5));
      check(at + "nothing moves: every rail item and the bottom-left block where a member's are", !!FX2S.memberRail && moved.length === 0 && ["l", "t", "r", "b"].every(e => Math.abs(mf.meta[e] - FX2S.memberMeta[e]) <= 0.5), J(moved));
      check(at + "the strip is the same for a free viewer", sf.href === "/listing/strawberry-jam", J(sf.href));
      await pageChecks(at);
      await fx1Shot("live-feed-free-fx2.png");
    }
    FX2S.free = false;

    // 3. the tabs on one line at every width
    for (const tw of P23_WIDTHS) {
      await open(cdp, origin, "home.html", tw, HT[tw] || h, true);
      const tb = await ev("[].filter.call(document.querySelectorAll('.feed-tab'),function(t){return t.getBoundingClientRect().width>0;}).map(function(t){var r=document.createRange();r.selectNodeContents(t);var tops={};[].forEach.call(r.getClientRects(),function(q){if(q.width>0)tops[Math.round(q.top)]=1;});var b=t.getBoundingClientRect();return {text:t.textContent.trim(),ws:getComputedStyle(t).whiteSpace,lines:Object.keys(tops).length,h:Math.round(b.height),r:Math.round(b.right)};})");
      check("FX2 tabs at " + tw + ": " + F.TOP.TABS.join(", ") + " each on one line (never wrapped), inside the screen",
        J(tb.map(t => t.text)) === J(F.TOP.TABS) && tb.every(t => t.ws === "nowrap" && t.lines === 1 && near(t.h, F.TOP.TAB_HEIGHT) && t.r <= tw), J(tb));
    }

    // 4. the dashboard's first settle, then the Sun
    const frames = async reduced => {
      await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: reduced ? "reduce" : "no-preference" }] });
      await ev("sessionStorage.removeItem('bf_orbit_portal'),sessionStorage.setItem('fx2_frames','1'),true");
      await open(cdp, origin, "dashboard.html", w, h, true);
      await sleep(1200);
      const r = await ev("(function(){var f=window.__fr||[],O=window.BFOrbit;return {f:f,drift:O&&O.DRIFT_MS,open:O&&O.state.open,front:O&&O.state.open?O.frontBase(O.state.open):null,base:O&&O.state.base,ms:O&&O.SETTLE_MS};})()");
      await ev("sessionStorage.removeItem('fx2_frames'),true");
      return r;
    };
    const mod = x => ((x % 360) + 360) % 360, same = (a, b) => Math.abs(((a - b) % 360 + 540) % 360 - 180) < 0.01;
    let fr = await frames(false);
    at = "FX2 HQ orbit at " + w + ": ";
    {
      const f = fr.f || [], oi = f.findIndex(x => x[2]);
      const seg = oi > 0 ? f.slice(oi - 1) : [];
      const speeds = seg.slice(1).map((x, i) => (x[1] - seg[i][1]) / ((x[0] - seg[i][0]) / 1000));   // degrees a second
      let endAt = null; for (let i = oi; oi >= 0 && i < f.length; i++) if (same(f[i][1], fr.front)) { endAt = f[i][0] - f[oi - 1][0]; break; }
      // the two frame loops (the orbit's and this recorder's) sample a frame at slightly different moments, so the speed is read over 100 ms windows
      const win = []; for (let t = seg.length ? seg[0][0] : 0; seg.length && t + 100 <= seg[seg.length - 1][0]; t += 100) {
        const at2 = x => { let k = seg.findIndex(q => q[0] >= x); if (k <= 0) return seg[0][1]; const a = seg[k - 1], b = seg[k]; return a[1] + (b[1] - a[1]) * (x - a[0]) / (b[0] - a[0]); };
        win.push((at2(t + 100) - at2(t)) * 10); }
      const jerks = win.slice(1).map((v, i) => Math.abs(v - win[i]));
      const steps = seg.slice(1).map((x, i) => Math.abs(x[1] - seg[i][1]));
      const driftSpeed = 360 / fr.drift * 1000;
      check(at + "the drift turned before the first opening (" + (oi > 0 ? f.slice(0, oi).length : 0) + " frames)", oi > 5 && Math.abs(f[oi - 1][1] - f[0][1]) > 0.01, J(f.slice(0, 3)));
      check(at + "it eases to rest, no jump: it starts at the drift's own speed (" + driftSpeed.toFixed(1) + " deg/s), its speed (over 100 ms) changes by at most 1.5 deg/s, stays under 6, and no frame moves it over 0.5 deg",
        speeds.length > 20 && win.length >= 10 && Math.abs(win[0] - driftSpeed) <= 1.5 && jerks.every(j => j <= 1.5) && win.every(v => Math.abs(v) <= 6) && steps.every(d => d <= 0.5),
        J([win.map(v => +v.toFixed(2)), Math.max.apply(null, jerks.concat([0])).toFixed(2), Math.max.apply(null, steps.concat([0])).toFixed(3)]));
      check(at + "at rest on " + fr.open + "'s front place in " + DS.ORBIT.SETTLE_MS + " ms (" + DS.ORBIT.SETTLE_MIN_MS + " to " + DS.ORBIT.SETTLE_MAX_MS + "), and still after",
        fr.ms === DS.ORBIT.SETTLE_MS && endAt !== null && endAt >= DS.ORBIT.SETTLE_MIN_MS - 50 && endAt <= DS.ORBIT.SETTLE_MAX_MS + 50 && same(fr.base, fr.front) && same(f[f.length - 1][1], fr.front), J([endAt, fr.base, fr.front, fr.ms]));
    }
    fr = await frames(true);
    {
      const f = fr.f || [], bases = f.map(x => x[1]);
      check(at + "under reduced motion nothing turns: placed at once on the front place", f.length > 20 && bases.every(b => same(b, bases[0])) && same(fr.base, fr.front), J([f.length, bases.slice(0, 3), fr.front]));
      // NAMED (Nov 22 2026, FX3): BEFORE "the Sun's shimmer is stopped". AFTER the abyss sun is drawn still (no void drift, the stars not running)
      await ev("window.BFOrbit&&window.BFOrbit.open('oracle'),true"); await sleep(900);
      const still = await ev(ABYSS_READ);
      const sp1 = await ev("(function(){var c=document.querySelector('#orbitCore .hq-core-abyss canvas');return c?c.toDataURL():null;})()"); await sleep(1500);
      const sp2 = await ev("(function(){var c=document.querySelector('#orbitCore .hq-core-abyss canvas');return c?c.toDataURL():null;})()");
      check(at + "under reduced motion the abyss sun is drawn still (no void drift; the same picture 1.5 s apart)", !!still && still.anim === "none" && !!still.info && still.info.reducedMotion && still.painted > 0 && !!sp1 && sp1 === sp2, J(still && [still.anim, still.info, still.painted, sp1 === sp2]));
    }
    await cdp.send("Emulation.setEmulatedMedia", { features: [] });
    await open(cdp, origin, "dashboard.html", w, h, true);
    await ev("window.BFOrbit&&window.BFOrbit.open('oracle'),true"); await sleep(1500);
    // NAMED (Nov 22 2026, FX3): BEFORE "FX2 the Sun" (the NASA SDO image, its glow and its shimmer). AFTER the abyss sun (the board
    // TmxHQ): the chat box's void and starfield in the centre's disc, the gold ring round it, no green ring, the stars running.
    const sun = await ev(ABYSS_READ);
    at = "FX3 the abyss sun at " + w + ": ";
    const AB = DS.HQ.ABYSS;
    check(at + "ORACLE open: the centre is the abyss disc, filling the centre's circle (its content box, the Sun's size), clipped round, first in the centre",
      !!sun && sun.open === "oracle" && sun.disp === "block" && sun.first && sun.radius === "50%" && sun.overflow === "hidden" && near(sun.disc.w, sun.inner) && near(sun.disc.h, sun.inner), J(sun && [sun.disc, sun.core, sun.inner]));
    check(at + "its background is the chat box's void, as the browser draws #tmx-chat: the same four gradients, sizes and colour, tmx-chat-void at 22 s",
      !!sun && sun.grads === 4 && !!sun.chatBg && sun.bgImage === sun.chatBg && sun.size === sun.chatSize && sun.bgColor === sun.chatColor && /rgba\(2, 1, 10, 0\.98\)/.test(sun.bgColor) &&
      sun.anim === "tmx-chat-void" && sun.anim === sun.chatAnim && sun.dur === "22s" && sun.dur === sun.chatDur, J(sun && [sun.grads, sun.bgColor, sun.chatColor, sun.size, sun.chatSize, sun.anim, sun.dur]));
    check(at + "no glow, rays or corona (no shadow, filter or pseudo-element round the disc)", !!sun && sun.glow === "none" && sun.filter === "none" && sun.after === "none" && sun.before === "none", J(sun && [sun.glow, sun.filter, sun.after, sun.before]));
    check(at + "the starfield runs on its canvas at the chat box's density per area (" + AB.STAR_BASE.COUNTS.join("/") + " per " + AB.STAR_BASE.W + " x " + AB.STAR_BASE.H + ")",
      !!sun && !!sun.info && sun.info.running && near(sun.canvas.w, sun.disc.w) && J(sun.info.counts) === J(AB.STAR_BASE.COUNTS.map(c => Math.round(c * sun.info.width * sun.info.height / (AB.STAR_BASE.W * AB.STAR_BASE.H)))) && sun.painted > 0, J(sun && [sun.info, sun.canvas, sun.painted]));
    check(at + "the gold ring kept round it (centred on the disc, outside it), shown; the green stats ring hidden", !!sun && sun.ringDisp !== "none" && !!sun.ring && sun.ring.w > sun.disc.w + 2 &&
      Math.abs((sun.ring.l + sun.ring.w / 2) - (sun.disc.l + sun.disc.w / 2)) <= 1 && Math.abs((sun.ring.t + sun.ring.h / 2) - (sun.disc.t + sun.disc.h / 2)) <= 1 && sun.green.length > 0 && sun.green.every(d => d === "none"), J(sun && [sun.ring, sun.disc, sun.green]));
    check(at + "the ORACLE node and the chip keep the moon; the centre has none", !!sun && !sun.coreMoon && sun.nodeMoon && sun.chipMoon, J(sun && [sun.coreMoon, sun.nodeMoon, sun.chipMoon]));
    await ev("window.BFOrbit&&window.BFOrbit.open('sell'),true"); await sleep(700);
    const otherAb = await ev(ABYSS_READ);
    check(at + "another portal (SELL): the disc hidden, the stars stopped, the green ring back", !!otherAb && otherAb.disp === "none" && !!otherAb.info && !otherAb.info.running && otherAb.green.some(d => d !== "none"), J(otherAb && [otherAb.disp, otherAb.info, otherAb.green]));
    await ev("window.BFOrbit&&window.BFOrbit.open('oracle'),true"); await sleep(900);
    await pageChecks(at);
    await fx1Shot("live-hq-oracle-abyss-fx3.png");

    // 5. the Profile, without and with a banner
    const PROF = String.raw`(function(){var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1)};};
      var av=document.querySelector('.pfs-av'),bn=document.querySelector('.pfs-banner'),img=bn&&bn.querySelector('img');
      return {bar:R(document.querySelector('.pfs-bar')),pic:R(document.querySelector('.pfs-pic')||av),banner:R(bn),ring:av&&getComputedStyle(av).backgroundImage,fit:img&&getComputedStyle(img).objectFit,
        mask:bn&&(getComputedStyle(bn).maskImage||getComputedStyle(bn).webkitMaskImage),src:img&&img.getAttribute('src'),has:!!document.querySelector('.pfs.has-banner')};})()`;
    await open(cdp, origin, "profile.html", w, h, true);
    at = "FX2 Profile (no banner) at " + w + ": ";
    let pr = await ev(PROF);
    const P = DS.PROFILE;
    check(at + "the top row " + P.TOP.ROW_TOP + " px below the safe area (none in this browser)", !!pr.bar && near(pr.bar.t, P.TOP.ROW_TOP), J(pr.bar));
    check(at + "the ring a " + P.AVATAR.RING_ANGLE + "deg teal-to-purple gradient (the theme's two accents)", /^linear-gradient\(135deg, rgb\(34, 211, 238\)/.test(pr.ring || "") && /rgb\(139, 92, 246\)\)$/.test(pr.ring || ""), J(pr.ring));
    check(at + "no banner unless the member sets one", !pr.banner && !pr.has, J(pr.banner));
    await pageChecks(at);
    await fx1Shot("live-profile-fx2.png");
    FX2S.banner = "/brand/force-hex-tile-1024.png";
    await open(cdp, origin, "profile.html", w, h, true);
    at = "FX2 Profile (a banner) at " + w + ": ";
    pr = await ev(PROF);
    check(at + "the banner from the screen's top to the picture's bottom (" + P.BANNER.BOTTOM + " px), the screen's width, cover-cropped, fading out",
      !!pr.banner && near(pr.banner.t, 0) && near(pr.banner.b, P.BANNER.BOTTOM) && near(pr.banner.b, pr.pic.b) && near(pr.banner.l, 0) && near(pr.banner.r, w) && pr.fit === "cover" &&
      /linear-gradient/.test(pr.mask || "") && pr.src === FX2S.banner && pr.has, J(pr));
    check(at + "the top row and the picture where they are without one", !!pr.bar && near(pr.bar.t, P.TOP.ROW_TOP) && near(pr.pic.t, P.AVATAR.TOP), J([pr.bar, pr.pic]));
    await pageChecks(at);
    await fx1Shot("live-profile-banner-fx2.png");
    await click("#pfsEdit"); await sleep(600);
    const ed = await ev("(function(){var a=document.getElementById('pfsBannerPick'),b=document.getElementById('pfsBannerRemove'),bn=document.querySelector('.pfs-banner');var r=a&&a.getBoundingClientRect(),q=b&&b.getBoundingClientRect();return {pick:a&&a.textContent.trim(),remove:b&&b.textContent.trim(),pw:r&&Math.round(r.height),rw:q&&Math.round(q.height),bannerShown:!!bn&&getComputedStyle(bn).display!=='none',file:!!document.getElementById('fi-banner')};})()");
    check(at + "Edit profile: Change banner (the page's own upload) and Remove banner, each 44 px or more; the banner itself steps aside",
      ed.pick === "Change banner" && ed.remove === "Remove banner" && ed.pw >= 44 && ed.rw >= 44 && !ed.bannerShown && ed.file, J(ed));
    await click("#pfsBannerRemove"); await sleep(900);
    const gone = await ev("({banner:!!document.querySelector('.pfs-banner'),pick:(document.getElementById('pfsBannerPick')||{}).textContent||null})");
    check(at + "Remove banner saves banner_url null and the banner is gone (Add banner offered)", FX2S.profilePuts.length === 1 && J(FX2S.profilePuts[0]) === J({ banner_url: null }) && !gone.banner && /Add banner/.test(gone.pick || ""),
      J([FX2S.profilePuts, gone]));
    FX2S.banner = null;

    // 6. the Agent Directory
    const AGM = String.raw`(function(){var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
      var it=[].slice.call(document.querySelectorAll('#agList .ag-item'));var list=document.getElementById('agList'),grid=document.querySelector('.agents-grid');
      return {view:document.querySelector('.page').getAttribute('data-ag-view'),btns:[].map.call(document.querySelectorAll('.ag-view-btn'),function(b){var r=R(b);return {v:b.getAttribute('data-view'),p:b.getAttribute('aria-pressed'),w:r.w,h:r.h};}),
        items:it.map(function(x){return R(x);}),cards:document.querySelectorAll('article.agent-card').length,listShown:!!list&&getComputedStyle(list).display!=='none',gridShown:!!grid&&getComputedStyle(grid).display!=='none',
        local:localStorage.getItem('bf_agents_view'),over:[].filter.call(document.querySelectorAll('.ag-name,.ag-sub'),function(n){return n.scrollWidth>n.clientWidth+1;}).length};})()`;
    await ev("localStorage.removeItem('bf_agents_view'),true");
    await open(cdp, origin, "ai-agents.html", w, h, true);
    at = "FX2 Agent Directory at " + w + ": ";
    let ag = await ev(AGM);
    const A = DS.AGENTS;
    check(at + "Large, Compact, Grid, each " + A.BUTTON + " x " + A.BUTTON + " with aria-pressed; Compact by default", J(ag.btns.map(b => b.v)) === J(A.VIEWS) && ag.btns.every(b => near(b.w, A.BUTTON) && near(b.h, A.BUTTON)) &&
      ag.view === "compact" && J(ag.btns.map(b => b.p)) === J(["false", "true", "false"]), J([ag.view, ag.btns]));
    check(at + "Compact: one " + A.ROW + " px row per agent (" + ag.cards + "), one under another, nothing cut off; the cards set aside",
      ag.cards > 0 && ag.items.length === ag.cards && ag.items.every(x => near(x.h, A.ROW) && near(x.w, ag.items[0].w)) && ag.items.slice(1).every((x, i) => x.t > ag.items[i].t) && ag.over === 0 && ag.listShown && !ag.gridShown,
      J([ag.items.slice(0, 3), ag.over]));
    await pageChecks(at + "Compact: ");
    await fx1Shot("live-agents-compact-fx2.png");
    await click('.ag-view-btn[data-view="grid"]'); await sleep(500);
    ag = await ev(AGM);
    check(at + "Grid: " + A.GRID_COLUMNS + " across, equal, nothing cut off; saved on this device and on the account",
      ag.view === "grid" && ag.items.length > 2 && near(ag.items[0].t, ag.items[1].t) && ag.items[2].t > ag.items[0].t && near(ag.items[0].w, ag.items[1].w) && near(ag.items[2].l, ag.items[0].l) && ag.over === 0 &&
      ag.local === "grid" && J(FX2S.puts) === J([{ agents_card_view: "grid" }]), J([ag.view, ag.items.slice(0, 3), ag.local, FX2S.puts]));
    await pageChecks(at + "Grid: ");
    await fx1Shot("live-agents-grid-fx2.png");
    await open(cdp, origin, "ai-agents.html", w, h, true);
    ag = await ev(AGM);
    check(at + "a reload keeps Grid", ag.view === "grid", J(ag.view));
    await ev("localStorage.setItem('bf_agents_view','large'),true");
    await open(cdp, origin, "ai-agents.html", w, h, true);
    ag = await ev(AGM);
    check(at + "the account's choice wins over this device's (Grid over a device's Large), and becomes this device's", ag.view === "grid" && ag.local === "grid", J([ag.view, ag.local]));
    await click('.ag-view-btn[data-view="large"]'); await sleep(500);
    ag = await ev(AGM);
    check(at + "Large: the page's own cards again", ag.view === "large" && ag.gridShown && !ag.listShown && FX2S.agView === "large", J([ag.view, ag.gridShown, FX2S.agView]));
    FX2S.on = false;
    console.log("    FX2 screenshots: " + FX1_DIR);
  }
  console.log("    screenshots: " + P23_OUT);
}

/* ══ P3-1 (Nov 20 2026): PHONE_P31=1 ═════════════════════════════════════════════════════════════════════════════
   A FREE account (no membership) at PHONE_P31_WIDTHS (default 360, 390, 430), screenshots at 390 x 844 to PHONE_P31_OUT
   (default Downloads\p31). GET /api/auth/me answers access.tier "free" and the members panel from code
   (lib/membership.js membersPanelFromCode, PLAN_CONFIG's price). First with the email NOT confirmed: Home shows the
   banner with "Resend email", which posts and says what happened, and a public post is refused with the server's own
   sentence. Then confirmed: Home without the banner, the composer posting (lib/posts.js over P2-3's in-memory database),
   the Profile (no "BizForce member", no BizCash), Market create (the listing form opens, no paywall), the Inbox, the
   bottom bar's HQ tab opening the members panel, the dashboard and an agent page behind the panel. */
const P31 = process.env.PHONE_P31 === "1";
const P31_WIDTHS = String(process.env.PHONE_P31_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P31_OUT = process.env.PHONE_P31_OUT || path.join(os.homedir(), "Downloads", "p31");
/* NAMED (Nov 21 2026, P3-1B, the owner's final rules): BEFORE the composer posted text, Market create opened the form, and the
   Inbox was checked only for no panel. AFTER the composer needs a photo for a share post (a Need posts as text), Market create and
   the Create sheet's members entries open the members panel (each tagged "Members"), Talk on a member's post shows the members
   box, the wallet is behind the panel, Buy opens the card-checkout-coming sheet, and the Inbox lets Rose reply where Pat wrote
   first but not start a conversation. lib/posts.js is handed the tier (Rose free, everyone else a member). At the end, at 390,
   P31S.member makes Rose a member for the member's composer (Show in Google) and an indexable /p/ page; the seven P3-1B
   screenshots go to PHONE_P31B_OUT (default Downloads\p31b). */
const P31S = { verified: false, resends: 0, member: false };
const P31B_OUT = process.env.PHONE_P31B_OUT || path.join(os.homedir(), "Downloads", "p31b");
const P31_LISTING = { id: "cccccccc-0000-4000-8000-000000000001", slug: "plum-jam", seller_id: P21_PEER, title: "Plum jam", description: "A jar of plum jam.", price_bfc: 15,
  status: "active", listing_kind: "product", category: "other", media: [] };
function p31Api(method, p) {
  if (p === "/api/auth/me") return { user: Object.assign({}, ROSE, { role: "user", email_verified_at: P31S.verified ? ago(24) : null }),
    access: P31S.member ? { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() }
      : { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: P31S.verified,
      members_panel: require("../lib/membership").membersPanelFromCode() }, subscription: null, profile: { username: "rose" } };
  if (p === "/api/marketplace/listings" && method === "GET") return { listings: [P31_LISTING] };   // NAMED (Nov 21 2026, P3-1B): a member's listing, so Buy shows
  if (p === "/api/auth/resend-verification" && method === "POST") { P31S.resends++; return { message: "We sent a new link to rose@example.test. It works for one hour." }; }
  return undefined;
}
async function p31Run(cdp, origin) {
  fs.mkdirSync(P31_OUT, { recursive: true });
  console.log("browserCheckPhone P3-1 (a free account: the banner, Home, the composer, the Profile, Market create, the Inbox, the members panel on HQ and an agent page) at " + P31_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const PANEL = require("../lib/membership").membersPanelFromCode();
  const viewShot = async file => { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P31_OUT, file), Buffer.from(r.data, "base64")); };
  const VEIL = /^div#bf-members-panel /;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    // NAMED (Nov 21 2026, P3-1B): opts.sheet sets aside the open Talk sheet and its backdrop, as P2-3's checks do
    const TALK = /^(div|section)#bfp-talk(-backdrop)? /;
    const deco = m.deco.filter(x => !(opts && opts.panel && VEIL.test(x)) && !(opts && opts.sheet && TALK.test(x)));
    check(at + "decoration is under the text" + (opts && opts.panel ? " (the panel's veil aside)" : opts && opts.sheet ? " (the open sheet's backdrop aside)" : ""), deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.panel && VEIL.test(x)) && !(opts && opts.sheet && TALK.test(x)));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.panel ? " (the members panel is meant to cover the page)" : opts && opts.sheet ? " (the open sheet is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  const panelBox = () => ev(P23_BOX + "('#bf-members-panel .bfa-panel', 'a,button')");
  const panelText = () => ev("(function(){var p=document.querySelector('#bf-members-panel .bfa-panel');if(!p)return null;var j=p.querySelector('.bfa-join'),h=p.querySelector('.bfa-home');" +
    "return {title:(p.querySelector('h2')||{}).textContent,price:(p.querySelector('.bfa-price')||{}).textContent,adds:[].map.call(p.querySelectorAll('li'),function(l){return l.textContent;})," +
    "join:j&&j.getAttribute('href'),joinText:j&&j.textContent,home:h&&h.textContent};})()");
  const panelOk = async (at, w, h, homeText) => {
    const b = await panelBox(), t = await panelText();
    check(at + "the members panel: \"Members get this\", " + PANEL.price_text + " (from code), the nine lines, Join to billing.html, " + homeText,
      !!t && t.title === "Members get this" && t.price === PANEL.price_text && J(t.adds) === J(PANEL.adds) && t.join === "/billing.html" && t.joinText === "Join" && t.home === homeText, J(t));
    check(at + "...inside the screen, its controls 44 px or more, no sideways scroll", !!b && b.l >= -1 && b.r <= w + 1 && b.t >= -1 && b.b <= h + 1 && b.small.length === 0 && !b.hscroll, J(b));
  };
  for (const w of P31_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) await viewShot(name + "-390x844.png"); };
    Object.assign(P23S, await p23World(false));
    const roseRow = P23S.db.t.users.find(u => u.id === ROSE.id);
    // NAMED (Nov 21 2026, P3-1B): the tier, as postDeps hands it (Rose free unless P31S.member; everyone else a member)
    P31S.member = false;
    P23S.deps.tierOf = async id => (id === ROSE.id && !P31S.member ? "free" : "member");
    P23S.deps.membersPanel = () => require("../lib/membership").membersPanelFromCode();
    const shotB = async name => { if (w === 390) { fs.mkdirSync(P31B_OUT, { recursive: true }); const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P31B_OUT, name + "-390x844.png"), Buffer.from(r.data, "base64")); } };

    // 1. Home, the email not confirmed: the banner and Resend email
    P31S.verified = false; P31S.resends = 0; roseRow.email_verified_at = null;
    await open(cdp, origin, "home.html", w, h, true);
    let at = "P31 Home (email not confirmed) at " + w + ": ";
    const ban = await ev("(function(){var b=document.getElementById('bf-verify-banner');if(!b)return null;var r=b.getBoundingClientRect(),btn=b.querySelector('button'),q=btn&&btn.getBoundingClientRect();" +
      "return {text:(b.querySelector('p')||{}).textContent,btn:btn&&btn.textContent,bw:q&&Math.round(q.width),bh:q&&Math.round(q.height),l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top)};})()");
    check(at + "the banner says what a confirmed email is needed for, with \"Resend email\" (44 px), across the top of the screen",
      // NAMED (Nov 21 2026, P3-1B): BEFORE "post publicly, list in the Market, message people who do not follow you, and receive BizCash"
      !!ban && /post publicly and to message people who do not follow you/.test(ban.text) && !/BizCash|list in the Market/.test(ban.text) && ban.btn === "Resend email" && ban.bh >= 44 && ban.bw >= 44 &&
      ban.l >= -1 && ban.r <= w + 1 && ban.t <= 1, J(ban));
    const fb = await ev("(function(){var b=document.getElementById('bf-verify-banner'),t=document.querySelector('.feed-top');if(!b||!t)return null;var r=b.getBoundingClientRect(),q=t.getBoundingClientRect();return {bannerBottom:Math.round(r.bottom),rowTop:Math.round(q.top)};})()");
    check(at + "on the full-screen feed the top row (Live, the tabs, Search) sits below the banner, never under it", !!fb && fb.rowTop >= fb.bannerBottom - 1, J(fb));
    await pageChecks(at);
    await shot("home-banner");
    await ev("(function(){var b=document.querySelector('#bf-verify-banner button');if(b)b.click();return !!b;})()");
    // NAMED (Dec 13 2026, FX): wait for the answer (the POST seen and the status no longer "Sending..."), up to 8 s, then 400 ms
    // more so a second POST would still be counted. BEFORE a fixed sleep(700): on a slow first page the status still read
    // "Sending..." with 0 POSTs seen ([0,"Sending..."]), an intermittent failure at 360.
    const SAID = "(function(){var s=document.querySelector('#bf-verify-banner .bfa-status');return s&&!s.hidden?s.textContent:null;})()";
    for (let i = 0; i < 80; i++) { const s = await ev(SAID); if (P31S.resends >= 1 && s && !/Sending/.test(s)) break; await sleep(100); }
    await sleep(400);
    const said = await ev(SAID);
    check(at + "Resend email posts once and says what happened", P31S.resends === 1 && /We sent a new link/.test(said || ""), J([P31S.resends, said]));
    await shot("home-banner-resent");
    // a public post from the composer: refused with the server's sentence, nothing saved
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P31 composer (email not confirmed) at " + w + ": ";
    const before = P23S.db.t.posts.length;
    await ev("(function(){var t=document.querySelector('.bfc-text');if(!t)return false;t.value='Open on Saturday, all welcome.';t.dispatchEvent(new Event('input',{bubbles:true}));return true;})()");
    // NAMED (Nov 21 2026, P3-1B): as a Need (text is allowed), so the server's email rule is what refuses it
    await ev("(function(){var r=document.querySelector('input[name=bfcIntent][value=need]');if(r){r.click();}return !!r;})()");
    await ev("(function(){var r=document.querySelector('input[name=bfcCat][value=food]');if(r)(r.closest('label')||r).click();return !!r;})()");   // NAMED (Nov 23 2026, P3-3): a category, required
    await ev("(function(){var b=document.querySelector('.bfc-post');if(b)b.click();return !!b;})()");
    // NAMED (Dec 14 2026, FXB): wait for the server's refusal on screen, up to 8 s, then 300 ms. BEFORE a fixed sleep(900): at 360
    // the answer came later once, so this step read "not refused", and the late post then landed after the email was marked
    // confirmed below, so step 3 counted two posts (FXB's first P31 run).
    for (let i = 0; i < 80; i++) { if (await ev("document.body.innerText.indexOf('Confirm your email first') !== -1")) break; await sleep(100); }
    await sleep(300);
    const refused = await ev("document.body.innerText.indexOf('Confirm your email first') !== -1");
    check(at + "a public post is refused with the server's sentence, and nothing is saved", refused && P23S.db.t.posts.length === before, J([refused, P23S.db.t.posts.length, before]));
    await pageChecks(at);
    await shot("compose-unconfirmed");

    // 2. the email confirmed from here on
    P31S.verified = true; roseRow.email_verified_at = ago(24);
    await open(cdp, origin, "home.html", w, h, true);
    at = "P31 Home (a free account) at " + w + ": ";
    check(at + "no banner once the email is confirmed, and no members panel (Home is free)", (await ev("!document.getElementById('bf-verify-banner') && !document.getElementById('bf-members-panel')")) === true);
    await pageChecks(at);
    await shot("home-free");

    // 3. the composer. NAMED (Nov 21 2026, P3-1B): BEFORE a free account's text post went up. AFTER a share post needs a photo (the
    // note says why, Post sends nothing); a Need posts as text, at once; no Show in Google box for a free account.
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P31 composer at " + w + ": ";
    const n0 = P23S.db.t.posts.length;
    await ev("(function(){var t=document.querySelector('.bfc-text');if(!t)return false;t.value='Open on Saturday, all welcome.';t.dispatchEvent(new Event('input',{bubbles:true}));return true;})()");
    const FREE_NOTE = "A free account's share post needs at least one photo. Text-only posts are for members; a Need can be text.";
    const note0 = await ev("(function(){var n=document.getElementById('bfcFreeNote'),s=document.getElementById('bfcSeo');return {note:n&&!n.hidden?n.textContent:null,seo:!!s&&!s.hidden,intent:!!document.getElementById('bfcIntent')};})()");
    check(at + "a free account's share post: the note says a photo is needed and why, and there is no Show in Google box", !!note0 && note0.note === FREE_NOTE && !note0.seo && note0.intent, J(note0));
    await pageChecks(at);
    await shot("compose-free");
    await ev("(function(){var b=document.querySelector('.bfc-post');if(b)b.click();return !!b;})()");
    await sleep(1200);
    const err0 = await ev("(function(){var e=document.getElementById('bfcErr');return e?e.textContent:null;})()");
    check(at + "Post without a photo says why and sends nothing", err0 === FREE_NOTE && P23S.db.t.posts.length === n0, J([err0, P23S.db.t.posts.length, n0]));
    await shotB("free-composer-photo-required");
    await ev("(function(){var r=document.querySelector('input[name=bfcIntent][value=need]');if(r)r.click();return !!r;})()"); await sleep(200);
    const noteNeed = await ev("(function(){var n=document.getElementById('bfcFreeNote');return !!n&&n.hidden;})()");
    await ev("(function(){var r=document.querySelector('input[name=bfcCat][value=food]');if(r)(r.closest('label')||r).click();return !!r;})()");   // NAMED (Nov 23 2026, P3-3): a category, required
    await ev("(function(){var b=document.querySelector('.bfc-post');if(b)b.click();return !!b;})()");
    await sleep(3000);
    const mine = P23S.db.t.posts.filter(x => x.author_id === ROSE.id && x.body === "Open on Saturday, all welcome.");
    check(at + "a free account's Need posts as text: published at once (no hold), intent need, not in Google, no members panel", noteNeed && P23S.db.t.posts.length === n0 + 1 && mine.length === 1 &&
      mine[0].status === "published" && mine[0].intent === "need" && mine[0].search_visible === false && (await ev("!document.getElementById('bf-members-panel')")) === true, J(mine.map(x => [x.status, x.intent, x.search_visible])));

    // 4. the Profile: no "BizForce member", no BizCash, no gold wallet
    await open(cdp, origin, "profile.html", w, h, true);
    at = "P31 Profile at " + w + ": ";
    const prof = await ev("(function(){var h=document.querySelector('.pfs-handle');return {handle:h&&h.textContent,bfc:!!document.querySelector('.pfs-k-bizcash'),wallet:!!document.querySelector('.pfs-btn.is-wallet'),panel:!!document.getElementById('bf-members-panel')};})()");
    check(at + "a free owner: the handle without \"BizForce member\", no BizCash count, no gold wallet, no members panel",
      !!prof && /@rose/.test(prof.handle || "") && !/BizForce member/.test(prof.handle || "") && !prof.bfc && !prof.wallet && !prof.panel, J(prof));
    await pageChecks(at);
    await shot("profile-free");

    // 5. Market create. NAMED (Nov 21 2026, P3-1B): BEFORE the listing form opened for a free account. AFTER selling is for
    // members: the ?create= link opens the members panel over the page.
    await open(cdp, origin, "marketplace.html?create=product", w, h, true);
    at = "P31 Market create at " + w + ": ";
    check(at + "the Create sheet's Product listing link opens the members panel (selling is for members)", (await ev("!!document.getElementById('bf-members-panel')")) === true);
    await panelOk(at, w, h, "Not now");
    await shot("market-create-panel");
    // Buy on a member's listing: the Buy with BizCash sheet (NAMED (Nov 28 2026, CB1): BEFORE the card-checkout-coming sheet), nothing bought
    await open(cdp, origin, "marketplace.html", w, h, true);
    at = "P31 Market Buy at " + w + ": ";
    const hasBuy = await ev("(function(){var b=document.querySelector('#listingsGrid .btn-buy');if(!b)return false;b.scrollIntoView({block:'center'});return true;})()");
    await sleep(200);
    await ev("(function(){var b=document.querySelector('#listingsGrid .btn-buy');if(b)b.click();return !!b;})()"); await sleep(500);
    const buy = await ev(P23_BOX + "('#bf-buy-sheet .bfa-panel','a,button')");
    const buyText = await ev("(function(){var s=document.querySelector('#bf-buy-sheet .bfa-panel');return s?s.innerText:null;})()");
    /* NAMED (Nov 28 2026, CB1, the owner's words): BEFORE "Card checkout is coming" (... never pays in BizCash) and Close. AFTER
       "Buy with BizCash", the members sentence, "Become a member" and "Message the seller instead", each 44 px or more. */
    check(at + "Buy on a member's listing opens \"Buy with BizCash\" inside the screen: Become a member and Message the seller instead, 44 px, no confirm, nothing bought",
      hasBuy && !!buy && /^Buy with BizCash\n/.test(buyText || "") && /This price is in BizCash, for members\. Membership starts you with 1,000 BizCash\./.test(buyText || "") &&
      /Become a member/.test(buyText || "") && /Message the seller instead/.test(buyText || "") && buy.controls === 2 && buy.small.length === 0 && buy.l >= -1 && buy.r <= w + 1 && buy.b <= h + 1, J([hasBuy, buy, buyText]));
    await shotB("buy-sheet");
    await ev("(function(){var a=document.querySelector('#bf-buy-sheet .bfa-join');if(a)a.click();return !!a;})()"); await sleep(250);
    check(at + "Close shuts the sheet", (await ev("!document.getElementById('bf-buy-sheet')")) === true);
    // the Create sheet: the members entries tagged "Members", and Product listing opens the panel
    await open(cdp, origin, "home.html", w, h, true);
    at = "P31 Create sheet at " + w + ": ";
    await ev("(function(){var b=document.querySelector('#bf-tabbar [data-tab=create]');if(b)b.click();return !!b;})()"); await sleep(500);
    const cs = await ev("(function(){var s=document.getElementById('bf-create');if(!s||s.hidden)return null;return [].map.call(s.querySelectorAll('.bf-create-opt'),function(o){var t=o.querySelector('.bf-create-members'),q=t&&t.getBoundingClientRect(),r=o.getBoundingClientRect();" +
      "return [o.getAttribute('data-create'),!!t&&t.textContent,q?(q.right<=r.right+1&&q.bottom<=r.bottom+1):null];});})()");
    const tagged = (cs || []).filter(x => x[1] === "Members").map(x => x[0]);
    // NAMED (Nov 30 2026, CB4): BEFORE the six. AFTER Offer too (an Offer is members-only on the server: lib/posts.js offerMembers);
    // Need stays untagged (a free account may post a Need, as before)
    check(at + "Offer, Product listing, Service, Ask an agent, Campaign, Garage sale item and Business card carry a \"Members\" tag inside their tiles; Post, Video and Need do not",
      J(tagged.slice().sort()) === J(["agent", "campaign", "card", "garage", "offer", "product", "service"]) && (cs || []).every(x => x[1] !== "Members" || x[2] === true), J(cs));
    await shotB("create-sheet-free");
    await ev("(function(){var a=document.querySelector('#bf-create a[data-create=product]');if(a)a.click();return !!a;})()"); await sleep(500);
    check(at + "tapping Product listing opens the members panel and stays on Home", (await ev("location.pathname")) === "/home.html" && (await ev("!!document.getElementById('bf-members-panel')")) === true);
    // Talk on a paid member's post: the members box with Join, no comment box
    await open(cdp, origin, "home.html", w, h, true);
    at = "P31 Talk on a member's post at " + w + ": ";
    await ev("(function(){var p=document.querySelector('#feed [data-post=\"" + P23_POST.photo + "\"]');if(p)p.scrollIntoView({block:'center'});return !!p;})()"); await sleep(300);
    await ev("(function(){var b=document.querySelector('#feed [data-post=\"" + P23_POST.photo + "\"] .bfp-act[data-act=talk]');if(b)b.click();return !!b;})()"); await sleep(1200);
    const tk = await ev("(function(){var b=document.getElementById('bfpTalkMembers'),f=document.getElementById('bfpTalkForm');if(!b)return null;var j=b.querySelector('a'),q=j&&j.getBoundingClientRect();" +
      "return {shown:!b.hidden,form:!!f&&!f.hidden&&f.getBoundingClientRect().height>0,head:(b.querySelector('.bfp-tm-h')||{}).textContent,paras:b.querySelectorAll('p').length,old:!!b.querySelector('.bfp-tm-s'),join:j&&j.getAttribute('href'),jw:q&&Math.round(q.width),jh:q&&Math.round(q.height),list:document.querySelectorAll('#bfpTalkList > li').length};})()");
    // NAMED (Nov 22 2026, FX3): BEFORE a heading typed in bf-feed.js ("Comments on members' posts are for members") over the server's refusal
    // sentence. AFTER one sentence, lib/membership.js's TALK_MEMBERS_ONLY, sent by the server before any try; the refusal keeps its own.
    const TMO = require("../lib/membership").TALK_MEMBERS_ONLY;
    check(at + "\"" + TMO + "\" (the server's one sentence, shown before any try) with Join (44 px, to billing.html), the comments still shown, no comment box",
      !!tk && tk.shown && !tk.form && tk.head === TMO && tk.paras === 1 && !tk.old && TMO !== require("../lib/membership").FREE_RULES.comment_member_post &&
      tk.join === "/billing.html" && tk.jh >= 44 && tk.jw >= 44 && tk.list >= 1, J(tk));
    await pageChecks(at, { panel: false, sheet: true });
    await shotB("talk-member-post-free");
    // the wallet: behind the members panel
    await open(cdp, origin, "wallet.html", w, h, true);
    at = "P31 wallet at " + w + ": ";
    await panelOk(at, w, h, "Go to Home");
    await shotB("wallet-panel");

    // 6. the Inbox
    await open(cdp, origin, "inbox.html", w, h, true);
    at = "P31 Inbox at " + w + ": ";
    check(at + "the Inbox opens for a free account, no members panel", (await ev("!document.getElementById('bf-members-panel') && !!document.getElementById('bf-tabbar')")) === true);
    await pageChecks(at);
    await shot("inbox-free");
    // NAMED (Nov 21 2026, P3-1B): reply-only. Pat wrote first, so Rose replies; a member who never wrote: the members panel, no compose box
    await open(cdp, origin, "inbox.html?with=" + P21_PEER, w, h, true);
    const rp = await ev("(function(){var c=document.getElementById('compose'),o=document.getElementById('replyOnly');return {compose:!!c&&!c.hidden,only:!!o&&!o.hidden,panel:!!document.getElementById('bf-members-panel')};})()");
    check(at + "in Pat's conversation (Pat wrote first) Rose can reply: the compose box, no members panel", rp.compose && !rp.only && !rp.panel, J(rp));
    await open(cdp, origin, "inbox.html?with=" + uid(4), w, h, true);
    const st = await ev("(function(){var c=document.getElementById('compose'),o=document.getElementById('replyOnly');return {compose:!!c&&!c.hidden,only:!!o&&!o.hidden?o.textContent:null,panel:!!document.getElementById('bf-members-panel')};})()");
    check(at + "starting a conversation with a member who never wrote: no compose box, the reply-only line with Join, and the members panel",
      !st.compose && /^Starting a conversation is for members\. You can reply when a member messages you first\. Join$/.test((st.only || "").trim()) && st.panel, J(st));

    // 7. the bottom bar's HQ tab opens the members panel (not the dashboard)
    await open(cdp, origin, "home.html", w, h, true);
    at = "P31 HQ tab at " + w + ": ";
    await ev("(function(){var a=document.querySelector('#bf-tabbar a[data-tab=hq]');if(a)a.click();return !!a;})()"); await sleep(600);
    const still = await ev("location.pathname");
    check(at + "tapping HQ opens the members panel and stays on Home", still === "/home.html" && (await ev("!!document.getElementById('bf-members-panel')")) === true, still);
    await panelOk(at, w, h, "Not now");
    await shot("hq-tab-panel");
    await ev("(function(){var b=document.querySelector('#bf-members-panel .bfa-home');if(b)b.click();return !!b;})()"); await sleep(300);
    check(at + "Not now closes it", (await ev("!document.getElementById('bf-members-panel')")) === true);

    // 8. the dashboard and an agent page, opened directly
    for (const [pg, label] of [["dashboard.html", "the dashboard (HQ)"], ["agents/sales.html", "an agent page (Sales)"]]) {
      await open(cdp, origin, pg, w, h, true);
      at = "P31 " + label + " at " + w + ": ";
      await panelOk(at, w, h, "Go to Home");
      await pageChecks(at, { panel: true });
      await shot(pg.replace(/\//g, "-").replace(/\.html$/, "") + "-panel");
    }

    // 9. NAMED (Nov 21 2026, P3-1B): Rose as a member, at 390: the composer's Show in Google, and the /p/ page Google may index
    if (w !== 390) continue;
    P31S.member = true;
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P31B member composer at " + w + ": ";
    const BODY = "Fresh sourdough every morning on Maple Street, from 7. Rye on Saturdays.";
    await ev("(function(){var t=document.querySelector('.bfc-text');if(!t)return false;t.value=" + J(BODY) + ";t.dispatchEvent(new Event('input',{bubbles:true}));return true;})()"); await sleep(250);
    const sg = await ev("(function(){var b=document.getElementById('bfcSeo'),c=document.getElementById('bfcSearch'),t=document.getElementById('bfcSeoTitle'),d=document.getElementById('bfcSeoDesc'),n=document.getElementById('bfcFreeNote');" +
      "return {shown:!!b&&!b.hidden,on:!!c&&c.checked,title:t&&t.value,tmax:t&&t.maxLength,desc:d&&d.value,dmax:d&&d.maxLength,note:!!n&&!n.hidden};})()");
    check(at + "a member gets Show in Google, on by default, with a search title (70) and description (160) filled from the post's first words; no photo note",
      sg.shown && sg.on && sg.tmax === 70 && sg.dmax === 160 && !!sg.title && sg.title.length <= 70 && BODY.indexOf(sg.title.replace(/\.\.\.$/, "")) === 0 && sg.desc === BODY && !sg.note, J(sg));
    await ev("(function(){var t=document.getElementById('bfcSeoTitle');t.value='Sourdough on Maple Street';t.dispatchEvent(new Event('input',{bubbles:true}));return true;})()");
    await ev("(function(){var r=document.querySelector('input[name=bfcCat][value=food]');if(r)(r.closest('label')||r).click();return !!r;})()");   // NAMED (Nov 23 2026, P3-3): a category, required
    await ev("(function(){var b=document.getElementById('bfcSeo');if(b)b.scrollIntoView({block:'center'});return true;})()"); await sleep(250);
    await pageChecks(at);
    await shotB("member-composer-show-in-google");
    await ev("(function(){var b=document.querySelector('.bfc-post');if(b)b.click();return !!b;})()"); await sleep(3000);
    const mp = P23S.db.t.posts.find(x => x.author_id === ROSE.id && x.body === BODY);
    check(at + "posted as text, public, Show in Google on, with the search title and description stored", !!mp && mp.kind === "text" && mp.search_visible === true &&
      mp.seo_title === "Sourdough on Maple Street" && mp.seo_description === BODY, J(mp));
    at = "P31B member /p/ page at " + w + ": ";
    let src = null;
    if (mp) {
      await open(cdp, origin, "p/" + mp.id, w, h, true);
      src = await ev("fetch(location.href).then(function(r){return r.text();})");
      await ev("(function(s){s=s.slice(0,s.indexOf('</head>')+7).replace(/>\\s*</g,'>\\n<');document.open();document.write('<!doctype html><meta name=viewport content=\"width=device-width\"><title>view-source</title><pre id=src style=\"white-space:pre-wrap;word-break:break-all;font:11px/1.45 monospace;margin:8px;color:#111;background:#fff\"></pre>');document.close();" +
        "document.getElementById('src').textContent='view-source:'+location.href+'\\n\\n'+s;return true;})(" + J(src || "") + ")");
      await sleep(300);
    }
    const url = mp ? "https://bizforceai.net/p/" + mp.id : "";
    check(at + "the page source: robots \"index, follow\", the canonical URL, the search title in <title> and Open Graph, SocialMediaPosting",
      !!src && src.indexOf('<meta name="robots" content="index, follow"/>') !== -1 && src.indexOf('<link rel="canonical" href="' + url + '"/>') !== -1 &&
      src.indexOf("<title>Sourdough on Maple Street</title>") !== -1 && src.indexOf('<meta property="og:title" content="Sourdough on Maple Street"/>') !== -1 && /"@type":"SocialMediaPosting"/.test(src), (src || "").slice(0, 300));
    await shotB("member-post-page-source");
    P31S.member = false;
  }
}

/* ══ P3-2 (Nov 21 2026): PHONE_P32=1 ═════════════════════════════════════════════════════════════════════════════
   The Verified badge at PHONE_P32_WIDTHS (default 360, 390, 430), screenshots at 390 x 844 to PHONE_P32_OUT (default
   Downloads\p32). P2-3's in-memory world (lib/posts.js over scripts/_p23Db.js) with bf_profiles.verified_reason set:
   Pat's Pantry 'seller', Lee Ceramics 'member', Rose 'official'. So the feed and Talk get the badge from lib/posts.js
   peopleById, and /p/ from lib/postPage.js, as the server draws them; the profile (/api/bfp/profile/me) and the
   storefront (/api/bfp/seller/pat) answer the server's verified field beside what P2-1 and P2-3 answer.
   On each surface: the mark is inside the name, after its text, 16 x 16, on the name's line, inside the screen; its
   accessible name is its kind; a tap opens the sheet ("Verified: [kind]. This is not an endorsement.") inside the
   screen with a 44 px Close, and stays on the page; Close closes it; and the page keeps every rule of the phone run. */
const P32 = process.env.PHONE_P32 === "1";
const P32_WIDTHS = String(process.env.PHONE_P32_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P32_OUT = process.env.PHONE_P32_OUT || path.join(os.homedir(), "Downloads", "p32");
const P32_KIND = { [ROSE.id]: "official", [P21_PEER]: "seller", [P21_PEER2]: "member" };
function p32Api(method, p) {
  if (p === "/api/bfp/profile/me" && method === "GET") return Object.assign({}, P21_FIX.profile, { verified: P32_KIND[ROSE.id] });
  if (p === "/api/bfp/seller/pat") return { seller: { user_id: P21_PEER, username: "pat", display_name: "Pat's Pantry", tagline: "Jams and preserves", avatar_url: null }, products: [], services: [], support_links: [],
    member: true, verified: P32_KIND[P21_PEER] };
  return undefined;
}
// the mark inside the name element sel (the first one that holds a mark), measured
const P32_MARK = String.raw`(function(sel,kind){
  var names=[].filter.call(document.querySelectorAll(sel),function(n){var r=n.getBoundingClientRect();return r.width>0&&n.querySelector('.bf-vb[data-bf-verified="'+kind+'"]');});
  var n=names[0];if(!n)return null;var b=n.querySelector('.bf-vb'),nr=n.getBoundingClientRect(),br=b.getBoundingClientRect();
  var txt=document.createRange();txt.selectNodeContents(n);txt.setEndBefore(b);var tr=txt.getBoundingClientRect();
  var R=function(r){return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  return {name:n.textContent.trim(),kind:b.getAttribute('data-bf-verified'),label:b.getAttribute('aria-label'),role:b.getAttribute('role'),focusable:b.tabIndex>=0,
    mark:R(br),nameBox:R(nr),text:R(tr),last:n.lastElementChild===b,W:innerWidth,H:innerHeight,hscroll:document.documentElement.scrollWidth>innerWidth+1};
})`;
async function p32Run(cdp, origin) {
  fs.mkdirSync(P32_OUT, { recursive: true });
  console.log("browserCheckPhone P3-2 (the Verified badge on the feed, Talk, the profile, a storefront and the public post page, and its sheet) at " + P32_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const VB = require("../lib/verified");
  const viewShot = async file => { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P32_OUT, file), Buffer.from(r.data, "base64")); };
  const SHEETS = /^(div|section|aside)[#.](bf-vb-veil|bf-vb-sheet|bfp-talk|bfp-talk-backdrop)[ .]/;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    const tiles = await ev("[].map.call(document.querySelectorAll('.pfs-cell.is-text > span'),function(s){return s.textContent.slice(0,40);})");
    const clipped = m.clipped.filter(x => !tiles.some(t => x.indexOf('"' + t.slice(0, 30)) !== -1));
    check(at + "no text cut off" + (clipped.length < m.clipped.length ? " (a text post's tile excerpt aside)" : ""), clipped.length === 0, J(clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const deco = m.deco.filter(x => !(opts && opts.sheet && SHEETS.test(x)));
    check(at + "decoration is under the text" + (opts && opts.sheet ? " (the open sheet's scrim aside)" : ""), deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.sheet && SHEETS.test(x)));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.sheet ? " (the open sheet is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  // the mark, then a tap on it: the sheet, Close, and the page stays
  const markAndSheet = async (at, sel, kind, w, h, shotName, shot) => {
    const m = await ev(P32_MARK + "(" + J(sel) + "," + J(kind) + ")");
    check(at + "the " + VB.LABELS[kind] + " mark is inside the name, after its text, 16 x 16, on the name's line, inside the screen",
      !!m && m.kind === kind && m.last && Math.abs(m.mark.w - 16) <= 0.5 && Math.abs(m.mark.h - 16) <= 0.5 && m.mark.l >= m.text.r - 0.5 &&
      m.mark.t >= m.nameBox.t - 1 && m.mark.b <= m.nameBox.b + 1 && m.mark.r <= w + 0.5 && m.mark.l >= 0 && !m.hscroll, J(m));
    check(at + "...its accessible name is its kind (role img, not a tab stop of its own)", !!m && m.role === "img" && m.label === VB.LABELS[kind] && m.focusable === false, J(m && [m.role, m.label, m.focusable]));
    await shot(shotName);
    const path0 = await ev("location.pathname + location.search");
    await ev("(function(){var k=" + J(kind) + ",n=[].filter.call(document.querySelectorAll(" + J(sel) + "),function(x){return x.getBoundingClientRect().width>0&&x.querySelector('.bf-vb[data-bf-verified=\"'+k+'\"]');})[0];var b=n&&n.querySelector('.bf-vb');if(b)b.click();return !!b;})()");
    await sleep(400);
    const sh = await ev("(function(){var v=document.querySelector('.bf-vb-veil'),s=v&&v.querySelector('.bf-vb-sheet');if(!s)return null;var r=s.getBoundingClientRect(),c=s.querySelector('button'),q=c&&c.getBoundingClientRect();" +
      "return {text:(s.querySelector('[data-bf-verified-text]')||{}).textContent,role:s.getAttribute('role'),l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),close:c&&c.textContent,cw:q&&Math.round(q.width),ch:q&&Math.round(q.height),focus:document.activeElement===c,hscroll:document.documentElement.scrollWidth>innerWidth+1};})()");
    const path1 = await ev("location.pathname + location.search");
    check(at + "a tap opens the sheet: \"" + VB.sheetText(kind) + "\", inside the screen, Close 44 px or more, focused",
      !!sh && sh.text === VB.sheetText(kind) && sh.role === "dialog" && sh.l >= -1 && sh.r <= w + 1 && sh.t >= -1 && sh.b <= h + 1 && sh.cw >= 44 && sh.ch >= 44 && sh.focus && !sh.hscroll, J(sh));
    check(at + "...and the tap stays on the page (the name's link is not followed)", path1 === path0, J([path0, path1]));
    await pageChecks(at + "with the sheet open: ", { sheet: true });
    await shot(shotName + "-sheet");
    await ev("(function(){var c=document.querySelector('.bf-vb-sheet button');if(c)c.click();return !!c;})()"); await sleep(250);
    check(at + "Close closes it", (await ev("!document.querySelector('.bf-vb-veil')")) === true);
  };
  for (const w of P32_WIDTHS) {
    const h = HT[w] || 844;
    // NAMED (Dec 14 2026, FXB): PHONE_P32_ALL_WIDTHS=1 also saves every shot at 360 and 430 (name-<w>x<h>.png), for FXB's
    // before-and-after proof that the Talk sheet's pixels did not change. BEFORE shots at 390 only (still the default).
    const shot = async name => { if (w === 390 || process.env.PHONE_P32_ALL_WIDTHS === "1") await viewShot(name + "-" + w + "x" + h + ".png"); };
    Object.assign(P23S, await p23World(false));
    P23S.db.t.bf_profiles.forEach(r => { r.verified_reason = P32_KIND[r.user_id] || null; r.verified_at = P32_KIND[r.user_id] ? ago(24) : null; });

    // 1. the Following feed: Pat's text post first (a seller)
    await open(cdp, origin, "home.html", w, h, true);
    let at = "P32 feed at " + w + ": ";
    const first = await ev("(function(){var p=document.querySelector('#feed [data-post]');return p&&p.getAttribute('data-post');})()");
    check(at + "Pat's post is first, as P2-3 has it", first === P23_POST.text, first);
    await pageChecks(at);
    await markAndSheet(at, "#feed [data-post=\"" + P23_POST.text + "\"] .bfp-name", "seller", w, h, "feed", shot);
    const plain = await ev("(function(){var p=document.querySelector('#feed [data-post=\"" + P23_POST.other + "\"]');return p?!!p.querySelector('.bf-vb'):'absent';})()");
    check(at + "an account with no badge draws none (Maple Mill, not followed, is not in this feed or shows no mark)", plain === false || plain === "absent", J(plain));

    // 2. Talk on Lee's photo post: Pat (seller) and Rose (official) comment
    await ev("(function(){var e=document.querySelector('#feed [data-post=\"" + P23_POST.photo + "\"]');if(e)e.scrollIntoView({block:'start'});return !!e;})()"); await sleep(500);
    await markAndSheet("P32 feed (Lee's post) at " + w + ": ", "#feed [data-post=\"" + P23_POST.photo + "\"] .bfp-name", "member", w, h, "feed-member", shot);
    await ev("(function(){var b=document.querySelector('#feed [data-post=\"" + P23_POST.photo + "\"] [data-act=talk]');if(b)b.click();return !!b;})()");
    // NAMED (Dec 13 2026, FX): wait for Talk's comments (two names drawn), up to 8 s, then 300 ms. BEFORE a fixed sleep(1200): at
    // the first width the comments had not loaded yet in 1 of 5 runs (no .bfp-c-name, so four Talk steps read [] and null).
    for (let i = 0; i < 80; i++) { if ((await ev("document.querySelectorAll('#bfp-talk .bfp-c-name').length")) >= 2) break; await sleep(100); }
    await sleep(300);
    at = "P32 Talk at " + w + ": ";
    const talkNames = await ev("[].map.call(document.querySelectorAll('.bfp-c-name'),function(n){var b=n.querySelector('.bf-vb');return n.textContent.trim()+'|'+(b?b.getAttribute('data-bf-verified'):'');})");
    check(at + "each comment's name carries its author's mark (Pat seller, Rose official)", talkNames.indexOf("Pat's Pantry|seller") !== -1 && talkNames.indexOf("Rose|official") !== -1, J(talkNames));
    await markAndSheet(at, ".bfp-c-name", "seller", w, h, "talk", shot);

    // 3. the profile (Rose's own: official)
    await open(cdp, origin, "profile.html", w, h, true);
    at = "P32 profile at " + w + ": ";
    await pageChecks(at);
    await markAndSheet(at, ".pfs-title", "official", w, h, "profile", shot);

    // 4. a storefront (Pat: seller)
    await open(cdp, origin, "@pat", w, h, true);
    at = "P32 storefront at " + w + ": ";
    await pageChecks(at);
    await markAndSheet(at, "#sfName", "seller", w, h, "storefront", shot);

    // 5. the public post page /p/ (Lee's photo post: member), signed in, then signed out
    await open(cdp, origin, "p/" + P23_POST.photo, w, h, true);
    at = "P32 public post page at " + w + ": ";
    await pageChecks(at);
    await markAndSheet(at, ".pp-name", "member", w, h, "post-page", shot);
    await ev("sessionStorage.setItem('phone_check_out','1'),localStorage.removeItem('bf_token'),localStorage.removeItem('bf_user'),true");
    await open(cdp, origin, "p/" + P23_POST.text, w, h, true);
    at = "P32 public post page (signed out) at " + w + ": ";
    await pageChecks(at);
    await markAndSheet(at, ".pp-name", "seller", w, h, "post-page-signed-out", shot);
    await ev("sessionStorage.removeItem('phone_check_out'),true");
  }
}

/* ══════════════════════════════════════════════════════════════════════════
   NAMED (Nov 22 2026, FX3): PHONE_FX3=1 runs only FX3's own screens (fx3Run) at PHONE_FX3_WIDTHS (default 360,390,430),
   with the owner's boards' screenshots at 390 x 844, DPR 2, to PHONE_FX3_OUT (default Downloads\fx3). Fixtures only:
   the owner Rose (a member), then a free account (/api/auth/me tier "free"). Every page's Guide insight is seeded in
   sessionStorage (bf_tmx_insight:<page>), so no insight is asked of the server; the free account's pass clears the seed
   and proves no /api/insights/page request is made. No chat message is ever sent (FX3S.sent stays 0).
     the HQ with ORACLE open: the abyss sun (the chat's void, its stars at the chat's density, no glow, the gold ring,
       no green ring), and another portal (SELL: none of it);
     the mist: 56 x 56, 16 px from the right, 16 px above the bar, z-index 46, a labelled button, its whisper inside;
     the Guide: the tab at the left edge, in the middle, 32 x 170 or taller; open, min(300, width - 48) wide, at most
       70vh, clear of the bar, the tab at its right edge; Escape, an outside tap and the tab close it; no book button;
     the chat: 8 px each side, 10 px above the mist, at most 420 px, Reset hidden, Guide and Oracle modes;
     a free account: the mist opens the members panel, never the chat; the Guide has no Insights and asks nothing;
     reduced motion: the disc and the chat drawn still, the plain fade, no shooting star;
     the Agent Directory: Large, Compact and Grid, each agent's colour and icon the shared map's and the dashboard's;
     where they stay hidden: oracle.html (no mist), signed out (neither).
   ══════════════════════════════════════════════════════════════════════════ */
const FX3S = { free: false, insightAsks: 0, sent: 0 };
function fx3Api(method, u, request) {
  const p = u.pathname;
  if (p === "/api/auth/me" && FX3S.free) return { user: Object.assign({}, ROSE, { role: "user", email_verified_at: ago(24) }),
    access: { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() },
    subscription: null, profile: { username: "rose" } };
  if (p === "/api/insights/page") { FX3S.insightAsks++; return { insight: "A live insight (this request should not have been made)." }; }
  if (p === "/api/oracle") { if (method !== "GET") { FX3S.sent++; return { reply: "" }; } return { messages: [] }; }
  if (p === "/api/user/preferences") return method === "PUT" ? { saved: true } : { ok: true, preferences: {}, termaximus_active: true, hq_card_view: null, hq_orbit: null, agents_card_view: null };
  if (p === "/api/moon") return MOON;
  // the Directory's names and links, as the server sends them (the shared fixture has neither)
  if (p === "/api/agents") return { agents: AGENTS.map(x => Object.assign({}, x, { display_name: x.name, page_url: "/" + x.agent_type + "-agent.html" })) };
  return undefined;
}
const FX3_SEED_PAGES = ["dashboard.html", "ai-agents.html", "home.html", "profile.html", "inbox.html"];
const FX3_INSIGHT = "A short insight about this page, written for you.";
// the mist, the Guide and the chat, as drawn
const FX3_READ = String.raw`(function(){var R=function(e){if(!e)return null;var r=e.getBoundingClientRect();return {l:+r.left.toFixed(1),t:+r.top.toFixed(1),r:+r.right.toFixed(1),b:+r.bottom.toFixed(1),w:+r.width.toFixed(1),h:+r.height.toFixed(1)};};
  var root=document.getElementById('tmx-presence-root'),gr=document.getElementById('tmx-guide-root'),tab=document.getElementById('tmx-guide-tab'),panel=document.getElementById('tmx-guide-panel'),
    chat=document.getElementById('tmx-chat'),bar=document.getElementById('bf-tabbar'),wh=document.getElementById('tmx-whisper'),reset=document.getElementById('tmx-chat-reset'),ins=panel&&panel.querySelector('.tmx-guide-section--insights');
  var vis=function(e){if(!e)return false;for(var n=e;n&&n.nodeType===1;n=n.parentElement){var c=getComputedStyle(n);if(c.display==='none'||c.visibility==='hidden')return false;}var r=e.getBoundingClientRect();return r.width>0&&r.height>0;};
  var cs=root&&getComputedStyle(root),pcs=panel&&getComputedStyle(panel),ccs=chat&&getComputedStyle(chat);
  return {W:innerWidth,H:innerHeight,mist:vis(root)?R(root):null,mistZ:cs&&cs.zIndex,mistPE:cs&&cs.pointerEvents,mistRole:root&&root.getAttribute('role'),mistLabel:root&&root.getAttribute('aria-label'),mistTab:root&&root.tabIndex,
    whisper:wh&&vis(wh)?R(wh):null,bar:vis(bar)?R(bar):null,guide:vis(gr),tab:vis(tab)?R(tab):null,open:!!gr&&gr.classList.contains('tmx-guide-open'),panel:panel?R(panel):null,
    panelOpacity:pcs&&pcs.opacity,panelOverflow:pcs&&pcs.overflowY,insights:vis(ins),insightText:ins?(ins.querySelector('#tmx-guide-insight-text')||{}).textContent:null,
    fab:!!document.getElementById('tmx-guide-fab')||!!document.getElementById('tmx-guide-sheet'),
    chat:chat?R(chat):null,chatOpacity:ccs&&ccs.opacity,chatVis:ccs&&ccs.visibility,chatTransform:ccs&&ccs.transform,chatFilter:ccs&&ccs.filter,chatPE:ccs&&ccs.pointerEvents,chatAnim:ccs&&ccs.animationName,chatRimAnim:chat&&getComputedStyle(chat,'::before').animationName,chatTransition:chat&&chat.style.transition,
    reset:reset?getComputedStyle(reset).display:null,shoot:(function(){var s=document.getElementById('tmx-chat-shoot');return s?{op:getComputedStyle(s).opacity,anim:getComputedStyle(s).animationName}:null;})(),
    hscroll:document.documentElement.scrollWidth>innerWidth+1,panelBox:!!document.getElementById('bf-members-panel')};})()`;
async function fx3Run(cdp, origin) {
  fs.mkdirSync(FX3_OUT, { recursive: true });
  console.log("browserCheckPhone FX3 (the abyss sun, Termaximus on the phone, the agents' colours and icons) at " + FX3_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");" +
    "if(!sessionStorage.getItem('fx3_noseed'))" + J(FX3_SEED_PAGES) + ".forEach(function(p){sessionStorage.setItem('bf_tmx_insight:'+p," + J(J({ ok: true, insight: FX3_INSIGHT })) + ");});}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const DS = require("./designSpec"), TM = DS.TMX, AB = DS.HQ.ABYSS;
  const HT = { 360: 780, 390: 844, 430: 932 };
  const near = (a, b, d) => typeof a === "number" && typeof b === "number" && Math.abs(a - b) <= (d === undefined ? 1.5 : d);
  const shot = async (w, file) => { if (w !== 390) return; const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(FX3_OUT, file), Buffer.from(r.data, "base64")); };
  const exc0 = () => exceptionsSeen();
  const pageChecks = async (at, extra) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "every tap target is at least 44 x 44 (the Guide's 32 px tab aside, the board's)", m.smallCount === 0, m.smallCount + " " + J(m.small));
    check(at + "decoration is under the text", m.deco.length === 0, J(m.deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(extra && extra.test(x)));
    check(at + "no fixed element over text or a control at rest (the mist and the bar float by design)", over.length === 0, J(over));
  };
  const outside = "['pointerdown','mousedown','touchstart','click'].forEach(function(t){var e=t==='touchstart'?new Event(t,{bubbles:true}):new MouseEvent(t,{bubbles:true,clientX:innerWidth-6,clientY:40});document.body.dispatchEvent(e);}),true";
  const tapTab = "(function(){var t=document.getElementById('tmx-guide-tab');if(!t)return false;t.click();return true;})()";
  const tapMist = "(function(){var r=document.getElementById('tmx-presence-root');if(!r)return false;r.click();return true;})()";
  const startExc = exceptionsSeen();
  for (const w of FX3_WIDTHS) {
    const h = HT[w] || 844;
    FX3S.free = false; FX3S.insightAsks = 0;
    await open(cdp, origin, "sw.js", w, h, true);
    await ev("(function(){try{sessionStorage.removeItem('fx3_noseed');localStorage.removeItem('bf_hq_view');localStorage.removeItem('bf_hq_orbit');localStorage.removeItem('bf_agents_view');localStorage.removeItem('tmx_presence_pos');}catch(e){}return true;})()");

    // 1. the HQ, ORACLE open: the abyss sun
    await open(cdp, origin, "dashboard.html", w, h, true);
    await ev("window.BFOrbit&&window.BFOrbit.open('oracle'),true"); await sleep(1500);
    let at = "FX3 HQ ORACLE at " + w + ": ";
    const sun = await ev(ABYSS_READ);
    check(at + "the abyss disc fills the centre's circle (" + (sun && sun.disc && sun.disc.w) + " px, the Sun's size), clipped round, first in the centre; its gold ring " + AB.BOARD_RING + " px at 390 (the board's)",
      !!sun && sun.open === "oracle" && sun.disp === "block" && sun.first && sun.radius === "50%" && sun.overflow === "hidden" && near(sun.disc.w, sun.inner) && near(sun.disc.h, sun.inner) &&
      (w !== 390 || near(sun.ring.w, AB.BOARD_RING, 2)), J(sun && [sun.disc, sun.core, sun.inner, sun.ring]));
    check(at + "its void is the chat box's, as the browser draws #tmx-chat: the same four gradients, sizes and colour (" + AB.VOID_BASE + "), tmx-chat-void at 22 s",
      !!sun && sun.grads === 4 && !!sun.chatBg && sun.bgImage === sun.chatBg && sun.size === sun.chatSize && sun.bgColor === sun.chatColor && /rgba\(2, 1, 10, 0\.98\)/.test(sun.bgColor) &&
      sun.anim === "tmx-chat-void" && sun.anim === sun.chatAnim && sun.dur === "22s" && sun.dur === sun.chatDur, J(sun && [sun.grads, sun.bgColor, sun.chatColor, sun.size, sun.chatSize, sun.anim, sun.dur]));
    const want = sun && sun.info ? AB.STAR_BASE.COUNTS.map(c => Math.round(c * sun.info.width * sun.info.height / (AB.STAR_BASE.W * AB.STAR_BASE.H))) : null;
    check(at + "its stars run at the chat box's density per area (" + J(want) + " in " + (sun && sun.info ? sun.info.width + " x " + sun.info.height : "?") + "), painted",
      !!sun && !!sun.info && sun.info.running && J(sun.info.counts) === J(want) && sun.painted > 0 && near(sun.canvas.w, sun.disc.w), J(sun && [sun.info, sun.painted]));
    check(at + "no glow, rays or corona; the gold ring round it; the green stats ring hidden; the moon on the ORACLE node and chip, none in the centre",
      !!sun && sun.glow === "none" && sun.filter === "none" && sun.after === "none" && sun.before === "none" && sun.ringDisp !== "none" && sun.ring.w > sun.disc.w + 2 && Math.abs((sun.ring.l + sun.ring.w / 2) - (sun.disc.l + sun.disc.w / 2)) <= 1 &&
      sun.green.length > 0 && sun.green.every(d => d === "none") && !sun.coreMoon && sun.nodeMoon && sun.chipMoon, J(sun && [sun.glow, sun.ring, sun.green, sun.coreMoon, sun.nodeMoon, sun.chipMoon]));
    // the mist and the Guide's tab at rest
    let s = await ev(FX3_READ);
    const barTop = s.bar ? s.bar.t : s.H;
    check(at + "the mist: " + TM.MIST.SIZE + " x " + TM.MIST.SIZE + ", " + TM.MIST.RIGHT + " px from the right, " + TM.MIST.ABOVE_BAR + " px above the bar, z-index " + TM.MIST.Z + ", a labelled button (\"" + TM.MIST.LABEL + "\") that takes taps",
      !!s.mist && near(s.mist.w, TM.MIST.SIZE) && near(s.mist.h, TM.MIST.SIZE) && near(s.W - s.mist.r, TM.MIST.RIGHT) && near(barTop - s.mist.b, TM.MIST.ABOVE_BAR) && !!s.bar &&
      s.mistZ === String(TM.MIST.Z) && s.mistPE === "auto" && s.mistRole === "button" && s.mistLabel === TM.MIST.LABEL && s.mistTab === 0, J([s.mist, s.bar, s.mistZ, s.mistPE, s.mistRole, s.mistLabel]));
    check(at + "its whisper (when shown) stays inside the screen", !s.whisper || (s.whisper.l >= -0.5 && s.whisper.r <= s.W + 0.5), J(s.whisper));
    check(at + "the Guide's tab at the left edge, in the middle, " + TM.GUIDE.TAB_W + " px wide, " + TM.GUIDE.TAB_MIN_H + " px or taller; no book button and no sheet",
      !!s.tab && near(s.tab.l, 0) && near(s.tab.w, TM.GUIDE.TAB_W) && s.tab.h >= TM.GUIDE.TAB_MIN_H - 0.5 && near((s.tab.t + s.tab.b) / 2, s.H / 2, 2) && !s.open && !s.fab, J([s.tab, s.open, s.fab]));
    await pageChecks(at);
    await shot(w, "hq-abyss-sun.png");
    // the Guide open
    await ev(tapTab); await sleep(700);
    s = await ev(FX3_READ);
    const pw = Math.min(TM.GUIDE.PANEL_W, w - TM.GUIDE.PANEL_EDGE);
    at = "FX3 Guide open at " + w + ": ";
    check(at + "the panel " + pw + " px wide from the left edge, the tab at its right edge, shown",
      s.open && !!s.panel && near(s.panel.l, 0) && near(s.panel.w, pw) && !!s.tab && near(s.tab.l, s.panel.r, 1.5) && s.panelOpacity === "1", J([s.panel, s.tab, s.panelOpacity]));
    check(at + "at most " + TM.GUIDE.PANEL_MAX_VH + "vh tall, scrolling, clear of the bottom bar", s.panel.h <= s.H * TM.GUIDE.PANEL_MAX_VH / 100 + 0.5 && s.panelOverflow === "auto" && s.panel.b <= barTop + 0.5 && s.panel.t >= -0.5, J([s.panel, barTop, s.panelOverflow]));
    check(at + "a member sees the page's tips and the Insights section (the seeded insight; nothing asked of the server)", s.insights && s.insightText === FX3_INSIGHT && FX3S.insightAsks === 0, J([s.insights, s.insightText, FX3S.insightAsks]));
    const barHit = await ev("(function(){var b=document.getElementById('bf-tabbar');if(!b)return 'no bar';var r=b.getBoundingClientRect(),bad=[];for(var i=0;i<10;i++){var x=r.left+(i+.5)*r.width/10,e=document.elementFromPoint(x,r.top+r.height/2);if(e&&!b.contains(e))bad.push(e.id||e.className);}return bad;})()");
    check(at + "it never covers the bottom bar", Array.isArray(barHit) && barHit.length === 0, J(barHit));
    await shot(w, "guide-open.png");
    await ev("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true})),true"); await sleep(500);
    const escClosed = !(await ev(FX3_READ)).open;
    await ev(tapTab); await sleep(500); await ev(outside); await sleep(500);
    const outClosed = !(await ev(FX3_READ)).open;
    await ev(tapTab); await sleep(500); await ev(tapTab); await sleep(500);
    const tabClosed = !(await ev(FX3_READ)).open;
    check(at + "Escape, an outside tap and the tab each close it", escClosed && outClosed && tabClosed, J([escClosed, outClosed, tabClosed]));
    // the chat: Guide mode, then Oracle mode (measured once its opening transition has finished: the ten styles differ in length)
    await ev(tapMist); await sleep(900);
    for (let i = 0; i < 25; i++) { s = await ev(FX3_READ); if (s.chatOpacity === "1" && (s.chatTransform === "none" || /^matrix(1, 0, 0, 1, 0, 0)$/.test(s.chatTransform)) && (s.chatFilter === "none" || !s.chatFilter)) break; await sleep(200); }
    at = "FX3 chat at " + w + ": ";
    const mistTop = s.mist ? s.mist.t : NaN, wantH = Math.min(TM.CHAT.HEIGHT, s.H - TM.CHAT.TOP_GAP, s.H - (s.H - mistTop + TM.CHAT.ABOVE_MIST) - 8);
    check(at + "open, " + TM.CHAT.SIDE + " px from each side, its bottom " + TM.CHAT.ABOVE_MIST + " px above the mist, " + Math.round(wantH) + " px tall (at most " + TM.CHAT.HEIGHT + ")",
      !!s.chat && s.chatOpacity === "1" && s.chatPE === "auto" && near(s.chat.l, TM.CHAT.SIDE) && near(s.W - s.chat.r, TM.CHAT.SIDE) && near(mistTop - s.chat.b, TM.CHAT.ABOVE_MIST) && near(s.chat.h, wantH) && !s.hscroll, J([s.chat, s.mist, s.chatOpacity]));
    check(at + "Reset hidden; the box drawn (visible) and keeps its void and gold rim (animated, motion allowed)", s.chatVis === "visible" && s.reset === "none" && s.chatAnim === "tmx-chat-void" && !!s.chatRimAnim && s.chatRimAnim !== "none", J([s.reset, s.chatAnim, s.chatRimAnim]));
    const cv = await ev("(function(){var c=document.querySelector('#tmx-chat canvas');return c?{w:c.clientWidth,h:c.clientHeight}:null;})()");
    check(at + "its starfield canvas fills the phone's box", !!cv && near(cv.w, s.chat.w, 2) && near(cv.h, s.chat.h, 2), J([cv, s.chat]));
    await shot(w, "chat-guide.png");
    await ev("(function(){var t=document.getElementById('tmx-tab-oracle');if(t)t.click();return !!t;})()"); await sleep(900);
    const om = await ev("(function(){var t=document.getElementById('tmx-tab-oracle');var m=document.getElementById('tmx-chat-msgs');return {sel:t&&t.getAttribute('aria-selected'),text:m?m.textContent:''};})()");
    check(at + "Oracle mode: its tab selected, the Oracle's greeting; no message sent", om.sel === "true" && /The Oracle stirs/.test(om.text) && FX3S.sent === 0, J([om.sel, om.text.slice(0, 80), FX3S.sent]));
    await shot(w, "chat-oracle.png");
    await ev("(function(){var t=document.getElementById('tmx-tab-guide');if(t)t.click();return true;})()"); await sleep(300);
    await ev(tapMist); await sleep(1200);
    s = await ev(FX3_READ);
    check(at + "a second tap on the mist closes it, and once closed the box is not drawn on the phone (hidden, so no blur or animation is painted over the orbit)", s.chatOpacity === "0" && s.chatPE === "none" && s.chatVis === "hidden", J([s.chatOpacity, s.chatPE, s.chatVis]));
    // another portal
    await ev("window.BFOrbit&&window.BFOrbit.open('sell'),true"); await sleep(900);
    const other = await ev(ABYSS_READ);
    check("FX3 HQ another portal (SELL) at " + w + ": no abyss, its stars stopped, the green ring back", !!other && other.disp === "none" && !!other.info && !other.info.running && other.green.some(d => d !== "none"), J(other && [other.disp, other.info, other.green]));

    // 2. reduced motion
    await cdp.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
    await open(cdp, origin, "dashboard.html", w, h, true);
    await ev("window.BFOrbit&&window.BFOrbit.open('oracle'),true"); await sleep(1300);
    at = "FX3 reduced motion at " + w + ": ";
    const r1 = await ev(ABYSS_READ), pic1 = await ev("(function(){var c=document.querySelector('#orbitCore .hq-core-abyss canvas');return c?c.toDataURL():null;})()");
    await sleep(1500);
    const pic2 = await ev("(function(){var c=document.querySelector('#orbitCore .hq-core-abyss canvas');return c?c.toDataURL():null;})()");
    check(at + "the abyss disc is drawn still: no void drift, the same picture 1.5 s apart", !!r1 && r1.anim === "none" && !!r1.info && r1.info.reducedMotion && r1.painted > 0 && !!pic1 && pic1 === pic2, J(r1 && [r1.anim, r1.info, r1.painted, pic1 === pic2]));
    await ev(tapMist); await sleep(700);
    s = await ev(FX3_READ);
    check(at + "the chat opens with a plain " + TM.STILL_FADE_S + " s fade; its void, rim and shooting star still",
      s.chatOpacity === "1" && /opacity 0\.2s/.test(s.chatTransition || "") && s.chatAnim === "none" && s.chatRimAnim === "none" && !!s.shoot && s.shoot.op === "0", J([s.chatOpacity, s.chatTransition, s.chatAnim, s.chatRimAnim, s.shoot]));
    await shot(w, "chat-reduced-motion.png");
    await ev(tapMist); await sleep(500);
    await cdp.send("Emulation.setEmulatedMedia", { features: [] });

    // 3. another page: Home's feed (the mist over the feed, under its sheets); oracle.html (no mist)
    await open(cdp, origin, "home.html", w, h, true);
    s = await ev(FX3_READ);
    /* NAMED (Nov 26 2026, FX4B): BEFORE "the mist in its place over the feed": stale since H1B, which took the mist off Home and
       the composer on the owner's order (TMX_NO_MIST_PAGES). AFTER no mist on Home or on Compose, and no book button. */
    check("FX3 Home at " + w + ": no mist on Home (H1B), no book button", !s.mist && !s.fab, J([s.mist, s.fab]));
    await pageChecks("FX3 Home at " + w + ": ");
    await open(cdp, origin, "compose.html", w, h, true);
    s = await ev(FX3_READ);
    check("FX3 compose.html at " + w + ": no mist on Compose (H1B), no book button", !s.mist && !s.fab, J([s.mist, s.fab]));
    await open(cdp, origin, "oracle.html", w, h, true);
    s = await ev(FX3_READ);
    check("FX3 oracle.html at " + w + ": no mist (TMX_NO_MIST_PAGES, as before)", !s.mist, J(s.mist));

    // 4. the Agent Directory: Large, Compact and Grid
    const dash = await (async () => {
      await open(cdp, origin, "dashboard.html", w, h, true);
      await ev("window.BFOrbit&&window.BFOrbit.open('agents'),true"); await sleep(900);
      return ev("[].map.call(document.querySelectorAll('#orbitGrid #agentDirectoryLanding .orbit-dir-icon'),function(e){var cs=getComputedStyle(e),s=e.querySelector('svg');return{agent:e.getAttribute('data-bf-agent-mark'),color:cs.color,ring:cs.borderTopColor,glow:cs.boxShadow,icon:s?s.innerHTML.replace(/\\s+/g,' '):null}})");
    })();
    check("FX3 dashboard agents at " + w + ": the Directory box's five agents carry their marks", Array.isArray(dash) && dash.length === 5 && dash.every(d => d.agent && d.icon), J(dash));
    await open(cdp, origin, "ai-agents.html", w, h, true);
    for (const view of ["large", "compact", "grid"]) {
      await ev("(function(){var b=document.querySelector('#agViewRow .ag-view-btn[data-view=\"" + view + "\"]');if(b)b.click();return !!b;})()"); await sleep(500);
      const items = await ev(FX3_AGENTS);
      at = "FX3 Agent Directory " + view + " at " + w + ": ";
      const bad = (items || []).filter(i => !i.known || i.color !== i.wantColor || i.icon !== i.wantIcon || !i.shown);
      const dashBad = (items || []).filter(i => { const d = (dash || []).find(x => x.agent === i.agent); return d && (d.color !== i.color || d.icon !== i.icon || d.ring !== i.ring || d.glow !== i.glow); });
      check(at + "every agent (" + (items || []).length + ") carries the shared map's own colour and icon", Array.isArray(items) && items.length >= 18 && bad.length === 0 && items.every(i => i.view === view), J(bad.slice(0, 3)));
      check(at + "and the dashboard's agents are identical there (colour, ring, glow, icon)", dashBad.length === 0 && (items || []).filter(i => (dash || []).some(d => d.agent === i.agent)).length === 5, J(dashBad.slice(0, 2)));
      await pageChecks(at);
      await shot(w, "agents-" + view + ".png");
    }

    // 5. a free account: the mist opens the members panel; the Guide asks nothing
    FX3S.free = true; FX3S.insightAsks = 0;
    await ev("(function(){try{sessionStorage.setItem('fx3_noseed','1');Object.keys(sessionStorage).filter(function(k){return k.indexOf('bf_tmx_insight:')===0;}).forEach(function(k){sessionStorage.removeItem(k);});}catch(e){}return true;})()");
    await open(cdp, origin, "dashboard.html", w, h, true);
    at = "FX3 free account at " + w + ": ";
    await ev(tapMist); await sleep(900);
    s = await ev(FX3_READ);
    check(at + "a tap on the mist opens the members panel, never the chat", s.panelBox && s.chatOpacity === "0" && s.chatPE === "none", J([s.panelBox, s.chatOpacity]));
    await shot(w, "free-mist-panel.png");
    await ev("(function(){var v=document.getElementById('bf-members-panel');if(v)v.parentNode.removeChild(v);return true;})()");
    await ev(tapTab); await sleep(900);
    s = await ev(FX3_READ);
    const insNode = await ev("!!document.querySelector('#tmx-guide-panel .tmx-guide-section--insights')");
    check(at + "the Guide shows the page's tips only: no Insights section, no /api/insights/page request", s.open && !s.insights && !insNode && FX3S.insightAsks === 0, J([s.open, s.insights, insNode, FX3S.insightAsks]));
    await ev(tapTab); await sleep(300);
    FX3S.free = false;
    await ev("(function(){try{sessionStorage.removeItem('fx3_noseed');}catch(e){}return true;})()");

    // 6. signed out: neither the mist nor the Guide
    await ev("sessionStorage.setItem('phone_check_out','1'),localStorage.removeItem('bf_token'),localStorage.removeItem('bf_user'),true");
    await open(cdp, origin, "ai-agents.html", w, h, true);
    s = await ev(FX3_READ);
    check("FX3 signed out at " + w + ": no mist and no Guide", !s.mist && !s.guide, J([s.mist, s.guide]));
    await ev("sessionStorage.removeItem('phone_check_out'),true");
  }
  check("FX3: no chat message was sent in the whole run", FX3S.sent === 0, FX3S.sent);
  const exc = exceptionsSeen().slice(startExc.length).filter(x => /tmx|abyss|Abyss|agent-marks|AgentMarks|guide|bf-hq-views/i.test(x));
  check("FX3: no page threw from the Termaximus, abyss or agent-marks scripts", exc.length === 0, J(exc.slice(0, 5)));
}
// the Agent Directory's marks against the shared map (BFAgentMarks), as drawn
const FX3_AGENTS = String.raw`(function(){var pg=document.querySelector('.page');var v=pg&&pg.getAttribute('data-ag-view');var M=window.BFAgentMarks;
  var q=v==='large'?[].map.call(document.querySelectorAll('article.agent-card'),function(c){return[(/agent-card--([a-z_]+)/.exec(c.className)||[])[1],c.querySelector('.agent-avatar')]}):[].map.call(document.querySelectorAll('#agList .ag-item'),function(i){return[i.getAttribute('data-agent'),i.querySelector('.ag-icon')]});
  var probe=document.createElement('span');document.body.appendChild(probe);
  var out=q.map(function(p){var e=p[1],cs=e?getComputedStyle(e):null,s=e&&e.querySelector('svg');var known=!!(M&&p[0]&&M.colour&&M.colour(p[0]));var wantColor=null,wantIcon=null;
    if(known){probe.style.color=M.colour(p[0]);wantColor=getComputedStyle(probe).color;var d=document.createElement('div');d.innerHTML=M.svg(p[0]);var ws=d.querySelector('svg');wantIcon=ws?ws.innerHTML.replace(/\s+/g,' '):null;}
    return{agent:p[0],view:v,known:known,color:cs&&cs.color,wantColor:wantColor,ring:cs&&cs.borderTopColor,glow:cs&&cs.boxShadow,icon:s?s.innerHTML.replace(/\s+/g,' '):null,wantIcon:wantIcon,shown:!!e&&e.getBoundingClientRect().width>0};});
  probe.remove();return out;})()`;

/* ══ CB4 (Nov 30 2026): PHONE_CB4=1 ═══════════════════════════════════════════════════════════════════════════════
   The Create sheet and the composer's Offer, against the owner's boards CB4Hub, CB4Offer, CB4OfferExisting,
   CB4OfferNoPayout and CB4Posted (scripts/designSpec.js CB4), at PHONE_CB4_WIDTHS (default 360, 390, 430), fixtures only:
   P3-3's world (lib/posts.js over P2-3's in-memory database, the 32 categories) with POST /api/marketplace/offer answered
   by lib/offerListing.js's own step (the listing written as server.js writes it, the post by lib/posts.js), the Market's
   photo path (upload-url, the signed PUT, upload-check) answered here and the photos from the frontend's brand pictures.
   Screenshots at 390 x 844 (and the composer at 1440) to PHONE_CB4_OUT (default Downloads\cb4-shots): cb4-hub,
   cb4-offer, cb4-offer-existing, cb4-posted, cb4-posted-review, cb4-offer-switch-on, cb4-offer-switch-on-nopayout (each
   -390.png), cb4-offer-1440.png and cb4-offer-modal-1440.png. The switch is off unless the screen's name says on. */
const CB4M = process.env.PHONE_CB4 === "1";
const CB4_WIDTHS = String(process.env.PHONE_CB4_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const CB4_OUT = process.env.PHONE_CB4_OUT || path.join(os.homedir(), "Downloads", "cb4-shots");
const CB4_PIC = path.join(FRONTEND, "brand", "agent-network-tile-256.png");
const CB4S = { offers: [], uploads: 0 };
// every 390 screenshot also writes its element boxes (cb4-metrics-<name>.json) for the element-by-element board comparison
const CB4_METRICS = `(function(){
  var out = [], all = document.querySelectorAll("body *");
  for (var i = 0; i < all.length && out.length < 260; i++) {
    var e = all[i], r = e.getBoundingClientRect(), cs = getComputedStyle(e);
    if (!r.width || !r.height || cs.visibility === "hidden" || cs.display === "none") continue;
    if (r.bottom < 0 || r.top > innerHeight + 2) continue;
    var own = [].filter.call(e.childNodes, function (n) { return n.nodeType === 3 && n.textContent.trim(); }).map(function (n) { return n.textContent.trim(); }).join(" ");
    var tag = e.tagName.toLowerCase();
    var box = cs.backgroundColor !== "rgba(0, 0, 0, 0)" || cs.borderTopWidth !== "0px" || cs.borderRadius !== "0px";
    if (!own && !box && !/^(img|button|input|textarea|select|a|svg)$/.test(tag)) continue;
    if (/^(path|polyline|line|circle|rect)$/.test(tag)) continue;
    out.push({ tag: tag, id: e.id || "", cls: typeof e.className === "string" ? e.className.slice(0, 50) : "", text: own.replace(/\\s+/g, " ").slice(0, 70),
      ph: e.placeholder || "", box: [r.left, r.top, r.width, r.height].map(function (v) { return Math.round(v * 10) / 10; }),
      font: cs.fontSize + " " + cs.fontWeight, color: cs.color, bg: cs.backgroundColor, border: cs.borderTopWidth + " " + cs.borderTopColor, radius: cs.borderTopLeftRadius });
  }
  return { w: innerWidth, h: innerHeight, scroll: scrollY, docH: document.documentElement.scrollHeight, list: out };
})()`;
function cb4Api(method, u, request) {
  const p = u.pathname;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (p === "/api/bfp/upload-url" && method === "POST") {
    CB4S.uploads++;
    const name = "cb4-" + CB4S.uploads + ".png";
    return { signedUrl: "https://" + API_HOST + "/__cb4/put/" + name, path: ROSE.id + "/marketplace-media/" + name, publicUrl: P23_STORAGE + "/storage/v1/object/public/marketplace-media/" + name };
  }
  if (/^\/__cb4\/put\//.test(p)) return { ok: true };
  if (p === "/api/bfp/upload-check" && method === "POST") return { ok: true };
  if (p === "/api/marketplace/offer" && method === "POST") return cb4Offer(b);
  return undefined;
}
async function cb4Offer(b) {
  const OLm = require("../lib/offerListing"), CPm = require("../lib/contentPolicy"), d = P23S.deps;
  CB4S.offers.push(b);
  const split = OLm.splitBody(b);
  if (!split.ok) return { __status: split.status, __body: split.body };
  const L = split.listing;
  const screened = CPm.screenFields({ title: L.title, description: L.description || "", tags: [], body: split.post.body }, { claims: () => null, surface: "public" });
  if (!screened.ok) return { __status: 400, __body: CPm.refusalBody(screened) };
  const step = OLm.offerStep(d, ROSE.id, split.post, { removeListing: async id => { P23S.db.t.marketplace_listings = P23S.db.t.marketplace_listings.filter(x => x.id !== id); } });
  const gate = await step.beforeWrite(screened);
  if (gate) return { __status: gate.status, __body: gate.body };
  const held = !!screened.review;
  const row = { id: uid(8800 + CB4S.offers.length), slug: String(L.title || "item").toLowerCase().replace(/[^a-z0-9]+/g, "-"), seller_id: ROSE.id, title: L.title, description: L.description || "",
    listing_kind: L.listing_kind || "product", price_bfc: L.price_bfc, price_usd: null, category: L.category, category_slug: L.category, tags: [], media: L.media || [], status: held ? "pending" : "active",
    stock: L.stock === undefined ? null : L.stock, local_pickup: L.local_pickup === true, is_digital: L.is_digital === true, created_at: new Date(NOW).toISOString(), updated_at: new Date(NOW).toISOString() };
  P23S.db.t.marketplace_listings.push(row);
  step.written(row);
  const res = { code: 200, body: null, status(c) { this.code = c; return this; }, json(x) { this.body = x; return this; } };
  await step.afterWrite(row, held, res);
  return res.code === 200 ? res.body : { __status: res.code, __body: res.body };
}
// the boards' two listings ("Hand-thrown ceramic mug", "Glazed bowl set"), each with a photo, for One of my listings
function cb4Listings() {
  const at = hrs => new Date(NOW - hrs * 3600e3).toISOString();
  const l = (id, title, price, stock, hrs) => ({ id, slug: title.toLowerCase().replace(/[^a-z0-9]+/g, "-"), seller_id: ROSE.id, title, description: title + ".", price_bfc: price, category: "crafts_handmade",
    category_slug: "crafts_handmade", tags: [], media: [{ url: P23_STORAGE + "/storage/v1/object/public/marketplace-media/" + id + ".png", type: "image/png" }], status: "active", listing_kind: "product",
    stock, local_pickup: false, created_at: at(hrs), updated_at: at(hrs) });
  return [l("cccccccc-0000-4000-8000-000000004401", "Hand-thrown ceramic mug", 120, 3, 1), l("cccccccc-0000-4000-8000-000000004402", "Glazed bowl set", 300, 1, 2)];
}
async function cb4World(o) {
  o = o || {};
  const P = await p33World();
  P23S.deps.env = Object.assign({}, P23S.deps.env, o.dollars ? { MARKET_DOLLARS_ENABLED: "true" } : {});
  if (o.connected) P23S.deps.payoutConnected = async () => true; else delete P23S.deps.payoutConnected;
  if (o.mine) P23S.db.t.marketplace_listings = cb4Listings().concat(P23S.db.t.marketplace_listings.filter(x => x.seller_id !== ROSE.id));
  CB4S.offers = []; CB4S.uploads = 0;
  return P;
}
async function cb4Run(cdp, origin) {
  fs.mkdirSync(CB4_OUT, { recursive: true });
  console.log("browserCheckPhone CB4 (the Create sheet; the composer's Offer: New listing, One of my listings, the posted sheet; the dollar switch) at " + CB4_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const K = require("./designSpec").CB4;
  const rgb = h => { const n = parseInt(h.slice(1), 16); return "rgb(" + (n >> 16) + ", " + ((n >> 8) & 255) + ", " + (n & 255) + ")"; };
  const CYAN = rgb("#22d3ee");
  const SHEET = /^(div|section)#bf-create(-backdrop)? |^div#bf-members-panel /;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const deco = m.deco.filter(x => !(opts && opts.sheet && SHEET.test(x)));
    check(at + "decoration is under the text", deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.sheet && (SHEET.test(x) || /bfc-posted/.test(x))));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.sheet ? " (the sheet is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  const READ = String.raw`(function(){
    var q=function(s){return document.querySelector(s);},tx=function(e){return e?e.textContent.replace(/\s+/g,' ').trim():null;};
    var box=function(e){if(!e)return null;var r=e.getBoundingClientRect(),cs=getComputedStyle(e);return {x:Math.round(r.left),y:Math.round(r.top),b:Math.round(r.bottom),w:Math.round(r.width),h:Math.round(r.height),r:cs.borderTopLeftRadius,bg:cs.backgroundColor,line:cs.borderTopColor,lw:cs.borderTopWidth,fs:cs.fontSize,fw:cs.fontWeight,pad:cs.paddingTop+' '+cs.paddingLeft,vis:r.height>0&&cs.display!=='none'&&cs.visibility!=='hidden'};};
    var faces=function(sel){return [].map.call(document.querySelectorAll(sel),function(l){var f=l.querySelector('.bfc-face'),i=l.querySelector('input');return {v:l.getAttribute('data-v'),on:!!i&&i.checked,face:box(f),hit:box(l),t:tx(f)};});};
    var href=function(s){var e=q(s);return e?e.getAttribute('href'):null;};
    return {vw:innerWidth,vh:innerHeight,h1:box(q('.compose-top h1')),h1t:tx(q('.compose-top h1')),back:box(q('.compose-close')),backIcon:box(q('.compose-close .compose-back')),xIcon:box(q('.compose-close .compose-x')),
      pill:box(q('.compose-top .bfc-pill')),post:box(q('#bfcPost')),intents:faces('#bfcIntent .bfc-ichip'),modes:faces('#bfcModes .bfc-ichip'),kinds:faces('#bfcKinds .bfc-ichip'),ship:faces('#bfcShip .bfc-ichip'),
      text:box(q('#bfcText')),textPh:(q('#bfcText')||{}).placeholder,card:box(q('#bfcLCard')),cardLab:tx(q('#bfcLCard .bfc-llab')),title:box(q('#bfcLTitle')),
      photos:[].map.call(document.querySelectorAll('#bfcLPhotos .bfc-lph'),box),add:box(q('#bfcLPhotos .bfc-ladd')),photosNote:tx(q('#bfcLPhotos .bfc-sub')),stock:box(q('.bfc-stock')),stockV:(q('#bfcStock')||{}).value,
      payLab:tx(q('.bfc-paylab')),rows:[].map.call(document.querySelectorAll('#bfcPay .bfc-prow'),function(r){var c=r.querySelector('input[type=checkbox]');return {name:tx(r.querySelector('.bfc-pname')),off:r.classList.contains('is-off'),dot:box(r.querySelector('.bfc-dot')),fld:box(r.querySelector('.bfc-pbox')),control:!!c,checked:!!c&&c.checked,disabled:!!c&&c.disabled};}),
      connect:box(q('.bfc-connect')),connectText:tx(q('.bfc-connect')),fee:tx(q('.bfc-fee')),cats:box(q('#bfcCats')),catWrap:q('#bfcCats')?getComputedStyle(q('#bfcCats')).flexWrap:null,cat0:box(q('#bfcCats .bfc-chip .bfc-face')),
      catOn:(q('#bfcCats input:checked')||{}).value||null,catOnFace:box(q('#bfcCats input:checked')&&q('#bfcCats input:checked').closest('.bfc-chip')),catNoteT:tx(q('#bfcCatNote')),catNoteVis:!!q('#bfcCatNote')&&!q('#bfcCatNote').hidden,catSec:box(q('#bfcCatSec')),step:box(q('#bfcStep')),stepText:tx(q('#bfcStep')),
      mine:[].map.call(document.querySelectorAll('#bfcMine .bfc-mcard'),function(c){var i=c.querySelector('input');return {card:box(c),photo:box(c.querySelector('.bfc-mphoto')),title:tx(c.querySelector('b')),line:tx(c.querySelector('.bfc-mtext span')),on:!!i&&i.checked,check:box(c.querySelector('.bfc-mcheck'))};}),
      aud:box(q('#bfcAudience')),photosSec:box(q('#bfcPhotosSec')),err:tx(q('#bfcErr'))||'',
      posted:box(q('.bfc-posted')),postedText:tx(q('.bfc-posted')),postedH:tx(q('.bfc-ph-h')),postedPhoto:box(q('.bfc-ph-photo')),postedLine:tx(q('.bfc-ph-text span')),g:box(q('.bfc-ph-g')),p:box(q('.bfc-ph-p')),gHref:href('.bfc-ph-g'),pHref:href('.bfc-ph-p')};})()`;
  const READ_HUB = String.raw`(function(){
    var s=document.getElementById('bf-create'),bar=document.getElementById('bf-tabbar');if(!s)return null;
    var box=function(e){if(!e)return null;var r=e.getBoundingClientRect(),cs=getComputedStyle(e);return {x:Math.round(r.left),y:Math.round(r.top),b:Math.round(r.bottom),w:Math.round(r.width),h:Math.round(r.height),r:cs.borderTopLeftRadius,bg:cs.backgroundColor,line:cs.borderTopColor,fs:cs.fontSize,fw:cs.fontWeight,vis:r.height>0&&cs.display!=='none'};};
    var tiles=[].map.call(s.querySelectorAll('[data-create]'),function(t){var ic=t.querySelector('.bf-create-ic');return {k:t.getAttribute('data-create'),box:box(t),t:(t.querySelector('.bf-create-t')||{}).textContent,s:(t.querySelector('.bf-create-s')||{}).textContent,tfs:getComputedStyle(t.querySelector('.bf-create-t')).fontSize,sfs:getComputedStyle(t.querySelector('.bf-create-s')).fontSize,icon:!!ic&&box(ic).vis,soon:!!t.querySelector('.bf-create-soon'),link:t.tagName,href:t.getAttribute('href')};});
    return {sheet:box(s),open:!s.hidden,bar:box(bar),barZ:bar?getComputedStyle(bar).zIndex:null,title:box(s.querySelector('h2')),note:box(s.querySelector('.bf-create-note')),noteText:(s.querySelector('.bf-create-note')||{}).textContent,grip:box(s.querySelector('.bf-create-grip')),tiles:tiles,
      close:box(s.querySelector('.bf-create-close')),vw:innerWidth,vh:innerHeight};})()`;
  const tap = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(!e)return false;(e.closest('label')||e).click();return true;})()");
  const set = (id, v) => ev("(function(){var t=document.getElementById(" + J(id) + ");if(!t)return false;t.focus();t.value=" + J(v) + ";t.dispatchEvent(new Event('input',{bubbles:true}));t.blur();return true;})()");
  const files = async (id, list) => {
    const o = await cdp.send("Runtime.evaluate", { expression: "document.getElementById(" + J(id) + ")" });
    await cdp.send("DOM.setFileInputFiles", { files: list, objectId: o.result.objectId });
  };
  const top = () => ev("(window.scrollTo(0,0),true)");
  const shot = async (w, name) => { if (w !== 390) return; const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(CB4_OUT, name + ".png"), Buffer.from(r.data, "base64"));
    fs.writeFileSync(path.join(CB4_OUT, "cb4-metrics-" + name + ".json"), JSON.stringify(await evaluate(cdp, CB4_METRICS), null, 1)); };
  const fullShot = async (w, name) => { if (w !== 390) return; await shotPage(cdp, path.join(CB4_OUT, name + ".png"), w); };
  // the board's New listing, filled as drawn: Product, the mug, two photos, Stock 3, 120 BFC, Ships, Crafts & Handmade
  const fillNew = async (o) => {
    o = o || {};
    await set("bfcLTitle", o.title || "Hand-thrown ceramic mug");
    if (o.desc) await set("bfcLDesc", o.desc);
    await files("bfcLFile", [CB4_PIC, CB4_PIC]); await sleep(1500);
    await set("bfcStock", "3"); await set("bfcBfc", "120");
    if (o.usd) { await set("bfcUsd", "40.00"); await set("bfcHUsd", "25"); await set("bfcHBfc", "50"); }
    await tap('input[name=bfcCat][value=crafts_handmade]'); await sleep(250);
    if (o.line) await set("bfcText", o.line);
  };
  const near = (a, b) => Math.abs(a - b) <= 1;
  const PH4 = K.PHONE;   // NAMED (Nov 30 2026, CB4B): the owner's four phone fixes (designSpec CB4.PHONE)
  for (const w of CB4_WIDTHS) {
    const h = HT[w] || 844;

    // 1. CB4Hub
    await cb4World();
    await open(cdp, origin, "home.html", w, h, true);
    await ev("(function(){var p=document.querySelector('#bf-tabbar .bf-tab-plus');if(p)p.click();return !!p;})()"); await sleep(500);
    let at = "CB4 Create sheet at " + w + ": ";
    const hub = await ev(READ_HUB);
    const HB = K.HUB;
    check(at + "open, the ten items in the board's order with their words", !!hub && hub.open && J(hub.tiles.map(t => [t.k, t.t, t.s])) === J(HB.ITEMS), J(hub && hub.tiles.map(t => [t.k, t.t, t.s])));
    check(at + "\"Create\" (" + HB.TITLE_FONT + " px " + HB.TITLE_WEIGHT + ") and \"" + HB.NOTE + "\" (" + HB.NOTE_FONT + " px) in one row; the grip " + HB.GRIP.join(" x "),
      !!hub && hub.title.fs === HB.TITLE_FONT + "px" && hub.title.fw === String(HB.TITLE_WEIGHT) && hub.noteText === HB.NOTE && hub.note.fs === HB.NOTE_FONT + "px" && Math.abs(hub.note.y - hub.title.y) < 12 &&
      hub.grip.w === HB.GRIP[0] && hub.grip.h === HB.GRIP[1], J(hub && [hub.title, hub.note, hub.grip]));
    check(at + "the sheet sits on the bar (its bottom at the bar's top), " + HB.BG + " with radius " + HB.RADIUS + "; the bar stays lit above the dim",
      !!hub && near(hub.sheet.b, hub.bar.y) && hub.sheet.bg === rgb(HB.BG) && hub.sheet.r === HB.RADIUS + "px" && hub.sheet.line === rgb(HB.LINE) && Number(hub.barZ) > 2147483300, J(hub && [hub.sheet, hub.bar, hub.barZ]));
    const cols = hub ? [...new Set(hub.tiles.map(t => t.box.x))] : [];
    check(at + "two columns, " + HB.GAP + " px apart; every tile " + HB.TILE.MIN_H + " px or taller, radius " + HB.TILE.RADIUS + ", " + HB.TILE.FILL + ", words " + HB.TILE.TITLE_FONT + " and " + HB.TILE.SUB_FONT + " px",
      cols.length === 2 && hub.tiles[1].box.x - hub.tiles[0].box.x - hub.tiles[0].box.w === HB.GAP && hub.tiles.every(t => t.box.h >= HB.TILE.MIN_H && t.box.r === HB.TILE.RADIUS + "px" && t.box.bg === rgb(HB.TILE.FILL) &&
        t.tfs === HB.TILE.TITLE_FONT + "px" && t.sfs === HB.TILE.SUB_FONT + "px"), J(hub && hub.tiles.map(t => [t.k, t.box.x, t.box.h, t.box.r, t.tfs, t.sfs])));
    // NAMED (Nov 30 2026, CB6): BEFORE Video kept its icon and "Coming soon" and was not a link. AFTER it is a tile like the others
    // (the board's "Up to 60 seconds", no icon), a link to the composer in video mode
    check(at + "no icons; Video opens the composer in video mode; Offer and Need open the composer on their intent",
      !!hub && hub.tiles.every(t => t.icon === false) && !hub.tiles[1].soon && hub.tiles[1].link === "A" && hub.tiles[1].href === "/compose.html?video=1" &&
      hub.tiles.find(t => t.k === "offer").href === "/compose.html?intent=offer" && hub.tiles.find(t => t.k === "need").href === "/compose.html?intent=need", J(hub && hub.tiles.map(t => [t.k, t.icon, t.link, t.href])));
    check(at + "every tile inside the screen", !!hub && hub.tiles.every(t => t.box.x >= 0 && t.box.x + t.box.w <= w && t.box.b <= hub.bar.y), J(hub && hub.tiles.map(t => [t.box.x, t.box.w, t.box.b])));
    await pageChecks(at, { sheet: true });
    await shot(w, "cb4-hub-" + w);

    // 2. CB4Offer: New listing, the switch off
    await cb4World();
    await open(cdp, origin, "compose.html?intent=offer", w, h, true);
    at = "CB4 Offer, New listing, at " + w + ": ";
    await fillNew(); await top(); await sleep(200);
    let c = await ev(READ);
    const HD = K.HEADER, CH = K.CHIP;
    check(at + "the header: Back (a chevron, " + HD.BACK + " px), \"" + HD.TITLE + "\" at the left (" + HD.TITLE_FONT + " px " + HD.TITLE_WEIGHT + "), Post a solid " + HD.POST.H + " px pill (radius " + HD.POST.RADIUS + ") in a " + HD.POST.HIT + " px button",
      c.back.w === HD.BACK && c.back.h === HD.BACK && c.backIcon.vis && !c.xIcon.vis && c.h1t === HD.TITLE && c.h1.x < c.back.x + c.back.w + 16 && c.h1.fs === HD.TITLE_FONT + "px" && c.h1.fw === String(HD.TITLE_WEIGHT) &&
      c.pill.h === HD.POST.H && c.pill.r === HD.POST.RADIUS + "px" && c.pill.bg === CYAN && c.post.h >= HD.POST.HIT, J([c.back, c.h1, c.pill, c.post]));
    // NAMED (Nov 30 2026, CB4B): BEFORE CH.H (36). AFTER the board's 38 on a phone (PH4.CHIP_H)
    const chipOk = (list, n) => list.length === n && list.every(x => x.face.h === PH4.CHIP_H && x.face.r === CH.RADIUS + "px" && x.face.fs === CH.FONT + "px" && x.hit.h >= CH.HIT);
    check(at + "Share / Offer / Need and New listing / One of my listings: " + PH4.CHIP_H + " px chips (radius " + CH.RADIUS + ", " + CH.FONT + " px) in 44 px labels; Offer and New listing chosen (" + CH.ON_FILL + ", cyan)",
      chipOk(c.intents, 3) && J(c.intents.map(x => x.t)) === J(K.INTENTS) && chipOk(c.modes, 2) && J(c.modes.map(x => x.t)) === J(K.MODES) &&
      c.intents[1].on && c.intents[1].face.bg === rgb(CH.ON_FILL) && c.intents[1].face.line === CYAN && c.modes[0].on && !c.intents[0].on && c.intents[0].face.line === rgb(CH.LINE), J([c.intents, c.modes]));
    check(at + "\"" + K.LINE + "\", " + K.LINE_H + " px, under the chips and over the card", c.text.h === K.LINE_H && c.textPh === K.LINE && c.text.y > c.modes[0].hit.b - 4 && c.card.y > c.text.b, J([c.text, c.textPh]));
    const CD = K.CARD;
    check(at + "THE LISTING card: radius " + CD.RADIUS + ", padded " + CD.PAD + ", " + CD.LINE + " on " + CD.FILL + "; " + K.KINDS.join(" / ") + " (Product chosen); the title; " + CD.PHOTO + " px photos and the add tile; \"Up to 12 photos\"; Stock " + CD.STOCK_W + " px",
      c.card.vis && c.card.r === CD.RADIUS + "px" && c.card.pad === CD.PAD + "px " + CD.PAD + "px" && c.card.line === rgb(CD.LINE) && c.card.bg === rgb(CD.FILL) && c.cardLab === "The listing" &&
      chipOk(c.kinds, 3) && c.kinds[0].on && c.photos.length === 2 && c.photos.every(p => p.w === CD.PHOTO && p.h === CD.PHOTO) && c.add.w === PH4.ADD && c.add.h === PH4.ADD && c.add.r === PH4.ADD_RADIUS + "px" && c.photosNote === "Up to 12 photos" &&
      c.stock.w === CD.STOCK_W && c.stockV === "3" && c.card.x >= 16 && c.card.x + c.card.w <= w - 15, J([c.card, c.photos, c.add, c.stock]));
    const PY = K.PAY;
    check(at + "\"" + PY.LABEL + "\": BizCash alone (the switch is off), its " + PY.DOT + " px check drawn (not a control), a " + PY.BOX.join(" x ") + " field; no Dollars, no Hybrid, no connect card",
      c.payLab === PY.LABEL && J(c.rows.map(r => r.name)) === J(PY.ROWS_OFF) && c.rows[0].dot.w === PY.DOT && c.rows[0].dot.r === PY.DOT_RADIUS + "px" && !c.rows[0].control &&
      c.rows[0].fld.w === PY.BOX[0] && c.rows[0].fld.h === PY.BOX[1] && !c.connect, J([c.payLab, c.rows]));
    // NAMED (Nov 30 2026, CB4B): BEFORE Ships 30 px and the categories 36. AFTER the board's 32 (radius 18, 13.5 px) and 38 on a phone
    // NAMED (Dec 3 2026, CF1, board CFOfferCats): BEFORE the category chips wrap (catWrap "wrap"). AFTER one row you swipe (nowrap), the
    // note "The same list as the Market. Swipe for more." shown under it, and the chosen chip scrolled into the row's visible box
    check(at + "Ships / Local pickup " + PH4.SHIP_H + " px radius " + PH4.SHIP_RADIUS + " (Ships chosen) in 44 px labels; the category is one swipe row (" + PH4.CHIP_H + " px) with \"The same list as the Market. Swipe for more.\", Crafts & Handmade chosen and in view; \"" + K.STEP + "\"; no post photos",
      c.ship.length === 2 && c.ship.every(x => x.face.h === PH4.SHIP_H && x.face.r === PH4.SHIP_RADIUS + "px" && x.face.fs === PH4.SHIP_FONT + "px" && x.hit.h >= 44) && c.ship[0].on && c.catWrap === "nowrap" && c.cat0.h === PH4.CHIP_H && c.catOn === "crafts_handmade" &&
      c.catNoteVis && c.catNoteT === "The same list as the Market. Swipe for more." && !!c.catOnFace && c.catOnFace.x >= c.cats.x - 1 && c.catOnFace.x + c.catOnFace.w <= c.cats.x + c.cats.w + 1 && c.cats.h <= PH4.CHIP_H + 12 &&
      c.stepText === K.STEP && c.step.vis && !(c.photosSec && c.photosSec.vis) && c.aud.vis, J([c.ship, c.catWrap, c.cat0, c.cats, c.catOnFace, c.catNoteT, c.stepText]));
    await pageChecks(at);
    await shot(w, "cb4-offer-" + w); await fullShot(w, "cb4-offer-full-" + w);
    // tapping Service hides Ships / Local pickup; Digital shows the file button
    await tap('input[name=bfcKind][value=service]'); await sleep(150);
    const svc = await ev(READ);
    await tap('input[name=bfcKind][value=digital]'); await sleep(150);
    const dig = await ev("(function(){var d=document.getElementById('bfcDigital');return !!d&&!d.hidden&&d.getBoundingClientRect().height>0;})()");
    const digShip = (await ev(READ)).ship.every(x => !x.hit.vis);
    check(at + "Service and Digital hide Ships / Local pickup; Digital shows the file button", svc.ship.every(x => !x.hit.vis) && digShip && dig, J(svc.ship));
    await tap('input[name=bfcKind][value=product]'); await sleep(150);

    // 3. CB4Posted: Post makes both
    const n0 = P23S.db.t.posts.length;
    await ev("(function(){var b=document.getElementById('bfcPost');if(b)b.click();return !!b;})()"); await sleep(3000);
    c = await ev(READ);
    const made = P23S.db.t.marketplace_listings.find(l => l.title === "Hand-thrown ceramic mug" && l.seller_id === ROSE.id) || {};
    const madePost = P23S.db.t.posts.slice(n0).find(p => p.author_id === ROSE.id) || {};
    at = "CB4 posted at " + w + ": ";
    check(at + "one POST /api/marketplace/offer made both: the listing active (two photos, stock 3, 120 BFC, ships) and the Offer post linked to it, published",
      CB4S.offers.length === 1 && made.status === "active" && (made.media || []).length === 2 && made.stock === 3 && made.price_bfc === 120 && made.local_pickup === false &&
      madePost.intent === "offer" && madePost.listing_id === made.id && madePost.status === "published" && madePost.category === "crafts_handmade", J([CB4S.offers, made, madePost]));
    const PO = K.POSTED;
    check(at + "\"" + PO.LIVE + "\": the item (" + PO.PHOTO + " px photo, \"120 BFC · Ships\"), \"" + PO.LIVE_TEXT + "\", " + PO.LISTING + " and " + PO.POST + " (" + PO.BTN_H + " px) to the listing and the post",
      !!c.posted && c.posted.vis && c.postedH === PO.LIVE && c.postedPhoto.w === PO.PHOTO && c.postedLine === "120 BFC · Ships" && c.postedText.indexOf(PO.LIVE_TEXT) !== -1 &&
      c.g.h === PO.BTN_H && c.p.h === PO.BTN_H && c.p.fs === PH4.POST_FONT + "px" && c.p.fw === String(PH4.POST_WEIGHT) && c.gHref === "/listing/" + made.slug && c.pHref === "/p/" + madePost.id && near(c.posted.b, c.vh) && c.posted.bg === rgb(K.HUB.BG), J([c.posted, c.postedH, c.postedLine, c.gHref, c.pHref]));
    await pageChecks(at, { sheet: true });
    await shot(w, "cb4-posted-" + w);

    // 4. CB4Posted, held for review
    await cb4World();
    await open(cdp, origin, "compose.html?intent=offer", w, h, true);
    await fillNew({ desc: "Holds a glass of wine." }); await top();
    await ev("(function(){var b=document.getElementById('bfcPost');if(b)b.click();return !!b;})()"); await sleep(3000);
    c = await ev(READ);
    const heldL = P23S.db.t.marketplace_listings.find(l => l.title === "Hand-thrown ceramic mug" && l.seller_id === ROSE.id) || {};
    const heldP = P23S.db.t.posts.find(p => p.author_id === ROSE.id && p.listing_id === heldL.id) || {};
    at = "CB4 posted, held, at " + w + ": ";
    check(at + "a review word in the description holds both: the listing and the post pending, each queued", heldL.status === "pending" && heldP.status === "pending" &&
      (P23S.db.t.moderation_queue || []).some(q => q.object_type === "post" && q.object_id === heldP.id), J([heldL.status, heldP.status, P23S.db.t.moderation_queue]));
    check(at + "\"" + PO.REVIEW + "\" and \"" + PO.REVIEW_TEXT + "\", with the same two buttons", c.postedH === PO.REVIEW && c.postedText.indexOf(PO.REVIEW_TEXT) !== -1 && c.g.vis && c.p.vis, J([c.postedH, c.postedText]));
    await pageChecks(at, { sheet: true });
    await shot(w, "cb4-posted-review-" + w);

    // 5. CB4OfferExisting
    await cb4World({ mine: true });
    await open(cdp, origin, "compose.html?intent=offer", w, h, true);
    await tap('input[name=bfcMode][value=mine]'); await sleep(300); await top();
    c = await ev(READ);
    at = "CB4 Offer, One of my listings, at " + w + ": ";
    const MN = K.MINE;
    check(at + "the member's listings as cards (" + MN.PHOTO + " px photo, the title, \"120 BFC · 3 left\" and \"300 BFC · 1 left\"), the first chosen with a check; no listing card, no category row",
      c.mine.length === 2 && c.mine.every(m => m.photo.w === MN.PHOTO && m.card.r === MN.RADIUS + "px" && m.card.pad === MN.PAD + "px " + MN.PAD + "px") &&
      J(c.mine.map(m => [m.title, m.line])) === J([["Hand-thrown ceramic mug", "120 BFC · 3 left"], ["Glazed bowl set", "300 BFC · 1 left"]]) &&
      c.mine[0].on && c.mine[0].check.vis && !c.mine[1].check.vis && c.mine[0].card.line === CYAN && !c.card.vis && !(c.catSec && c.catSec.vis), J(c.mine));
    check(at + "then the line (" + K.LINE_H_MINE + " px) and Public / Followers", c.text.h === K.LINE_H_MINE && c.text.y > c.mine[1].card.b && c.aud.vis && c.aud.y > c.text.b, J([c.text, c.aud]));
    await set("bfcText", "Fresh out of the kiln this week.");
    await pageChecks(at);
    await shot(w, "cb4-offer-existing-" + w);
    const n1 = P23S.db.t.posts.length, l1 = P23S.db.t.marketplace_listings.length;
    await ev("(function(){var b=document.getElementById('bfcPost');if(b)b.click();return !!b;})()"); await sleep(2500);
    const ex = P23S.db.t.posts.slice(n1).find(p => p.author_id === ROSE.id) || {};
    check(at + "Post makes the Offer for the chosen listing (its id and category), and no new listing", ex.intent === "offer" && ex.listing_id === "cccccccc-0000-4000-8000-000000004401" &&
      ex.category === "crafts_handmade" && P23S.db.t.marketplace_listings.length === l1 && CB4S.offers.length === 0, J(ex));

    // 6. CB4Offer, the switch on, a connected payout account (a later stage's look)
    await cb4World({ dollars: true, connected: true });
    await open(cdp, origin, "compose.html?intent=offer", w, h, true);
    await fillNew({ usd: true }); await top();
    c = await ev(READ);
    at = "CB4 Offer, switch on, connected, at " + w + ": ";
    check(at + "BizCash, Dollars and Hybrid, each a real check (on) and a " + PY.BOX[0] + " px field; \"" + PY.FEE + "\"",
      J(c.rows.map(r => r.name)) === J(PY.ROWS_ON) && c.rows.every(r => r.control && r.checked && !r.disabled && !r.off && r.dot.w === PY.DOT) && c.rows[1].fld.w === PY.BOX[0] && c.fee === PY.FEE && !c.connect, J(c.rows));
    await pageChecks(at);
    await shot(w, "cb4-offer-switch-on-" + w);

    // 7. CB4OfferNoPayout
    await cb4World({ dollars: true });
    await open(cdp, origin, "compose.html?intent=offer", w, h, true);
    await fillNew(); await top();
    c = await ev(READ);
    at = "CB4 Offer, switch on, no payout account, at " + w + ": ";
    check(at + "Dollars and Hybrid greyed and shut, BizCash on; the card (" + PY.CONNECT_LINE + ") \"" + PY.CONNECT + "\" and \"" + PY.CONNECT_GO + "\" (words, no link: payout accounts are not built)",
      J(c.rows.map(r => r.name)) === J(PY.ROWS_ON) && c.rows[0].checked && !c.rows[0].off && c.rows.slice(1).every(r => r.off && r.disabled && !r.checked) && !!c.connect && c.connect.line === rgb(PY.CONNECT_LINE) &&
      c.connectText === PY.CONNECT + PY.CONNECT_GO && (await ev("!document.querySelector('.bfc-connect a')")), J([c.rows, c.connectText]));
    await pageChecks(at);
    await shot(w, "cb4-offer-switch-on-nopayout-" + w);
  }

  // 8. the composer at 1440: compose.html, and the modal the desktop opens over a page
  await cb4World();
  await open(cdp, origin, "compose.html?intent=offer", 1440, 900, false);
  await fillNew();
  let d = await ev(READ);
  check("CB4 Offer at 1440: the desktop header as before (Close, \"New post\" centred), the same Offer content (chips, the card, BizCash, the step line)",
    d.xIcon.vis && !d.backIcon.vis && d.intents[1].on && d.modes[0].on && d.card.vis && J(d.rows.map(r => r.name)) === J(["BizCash"]) && d.stepText === K.STEP, J([d.xIcon, d.backIcon, d.rows]));
  await top();
  await shotPage(cdp, path.join(CB4_OUT, "cb4-offer-1440.png"), 1440);
  await open(cdp, origin, "home.html", 1440, 900, false);
  await ev("(function(){if(window.BFComposer){BFComposer.openModal({intent:'offer'});return true;}var s=document.createElement('script');s.src='/scripts/bf-composer.js';s.onload=function(){BFComposer.openModal({intent:'offer'});};document.head.appendChild(s);return true;})()");
  await sleep(1500);
  d = await ev("(function(){var m=document.getElementById('bfc-modal');if(!m||m.hidden)return null;var o=m.querySelector('input[name=bfcIntent]:checked'),n=m.querySelector('input[name=bfcMode]:checked'),c=m.querySelector('#bfcLCard');return {intent:o&&o.value,mode:n&&n.value,card:!!c&&!c.hidden};})()");
  check("CB4 the desktop's modal opens on Offer with New listing and the card", !!d && d.intent === "offer" && d.mode === "new" && d.card, J(d));
  const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(CB4_OUT, "cb4-offer-modal-1440.png"), Buffer.from(r.data, "base64"));
}

/* ══ P3-3 (Nov 23 2026): PHONE_P33=1 ═════════════════════════════════════════════════════════════════════════════
   Share, Offer or Need at PHONE_P33_WIDTHS (default 360, 390, 430), fixtures only; the seven screenshots at 390 x 844 to
   PHONE_P33_OUT (default Downloads\p33). The posts are lib/posts.js over P2-3's in-memory database with the categories table
   (migration 200's 32, scripts/_categories.js); GET /api/categories answers the same rows lib/categories.js would. Rose is a
   member (lib/posts.js is handed the tier) who sells a sourdough loaf (Food & Cooking); Pat posts a text-only Need in Food &
   Cooking in Portland this week. The composer (Need: the label, Where prefilled, When, the box, the chips that swipe, a
   category required; Offer: the listing picker and its category); a free account's Offer opening the members panel; the Need
   post with "You offer this nearby" and I can help (a private message through POST /api/messages, the post linked, then the
   Inbox); Found by the poster from the post's menu (FOUND, the strip gone) and reopened; the Market's chips (All and the 32,
   filtering by category_slug, the owner's uncategorised listing under All with "Add a category"); Market create refused
   without a category; and Settings' Need alerts switch (on, saved as need_alerts false when switched off). */
const P33 = process.env.PHONE_P33 === "1";
const P33_WIDTHS = String(process.env.PHONE_P33_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const P33_OUT = process.env.PHONE_P33_OUT || path.join(os.homedir(), "Downloads", "p33");
const P33S = { member: true, needAlerts: null, prefPuts: [], messages: [], listingPosts: [], listings: [] };
const P33_CATS = require("./_categories").rows().filter(c => c.active !== false).sort((a, b) => a.sort_order - b.sort_order).map(c => ({ slug: c.slug, name: c.name, group: c.parent_group || null }));
const P33_NEED = uid(8301), P33_L = { rose: "cccccccc-0000-4000-8000-000000003301", bare: "cccccccc-0000-4000-8000-000000003302", pat: "cccccccc-0000-4000-8000-000000003303", lee: "cccccccc-0000-4000-8000-000000003304" };
const P33_NEED_BODY = "Looking for a baker for a birthday cake for 40 people, chocolate with raspberries, ready on Saturday.";
function p33Listings() {
  const l = (id, seller, title, slug, price, hrs) => ({ id, slug: title.toLowerCase().replace(/[^a-z0-9]+/g, "-"), seller_id: seller, title, description: title + ".", price_bfc: price, category: slug, category_slug: slug,
    tags: [], media: [], status: "active", listing_kind: "product", created_at: ago(hrs) });
  return [l(P33_L.rose, ROSE.id, "Sourdough loaf", "food", 12, 2), l(P33_L.bare, ROSE.id, "Bread basket", null, 20, 4), l(P33_L.pat, P21_PEER, "Plum jam", "food", 15, 6), l(P33_L.lee, P21_PEER2, "Blue mug", "crafts_handmade", 30, 8)];
}
function p33Api(method, u, request) {
  const p = u.pathname;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (p === "/api/auth/me") return { user: Object.assign({}, ROSE, { role: "user", email_verified_at: ago(24) }),
    access: P33S.member ? { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() }
      : { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() },
    subscription: null, profile: { username: "rose" } };
  if (p === "/api/categories") return { categories: P33_CATS };
  if (p === "/api/user/preferences") {
    if (method === "PUT") { P33S.prefPuts.push(b); if ("need_alerts" in b) P33S.needAlerts = b.need_alerts; return { saved: true }; }
    return { ok: true, preferences: {}, termaximus_active: true, need_alerts: P33S.needAlerts !== false };
  }
  if (p === "/api/marketplace/listings" && method === "GET") { const c = u.searchParams.get("category"); return { listings: P33S.listings.filter(l => !c || c === "all" || l.category_slug === c) }; }
  if (p === "/api/marketplace/listings" && method === "POST") {   // as server.js answers it (P3-3): a category on the list, required
    P33S.listingPosts.push(b);
    if (!b.category) return { __status: 400, __body: { error: "Choose a category. It is the same list as posts.", field: "category" } };
    if (!P33_CATS.some(c => c.slug === b.category)) return { __status: 400, __body: { error: "That category isn't on the list. Choose one from the list.", field: "category" } };
    const row = Object.assign({}, b, { id: uid(8390 + P33S.listings.length), seller_id: ROSE.id, category_slug: b.category, status: "active", created_at: new Date(NOW).toISOString() });
    P33S.listings.unshift(row); return { listing: row };
  }
  if (p === "/api/messages" && method === "POST") { P33S.messages.push(b); return { message: { id: uid(8399), sender_id: ROSE.id, receiver_id: b.receiver_id, content: b.content, created_at: new Date(NOW).toISOString() } }; }
  return undefined;
}
async function p33World() {
  Object.assign(P23S, await p23World(false));
  const P = require("../lib/posts"), d = P23S.deps;
  d.tierOf = async id => (id === ROSE.id && !P33S.member ? "free" : "member");
  d.membersPanel = () => require("../lib/membership").membersPanelFromCode();
  const rose = P23S.db.t.bf_profiles.find(x => x.user_id === ROSE.id); rose.place_city = "Portland"; rose.place_region = "OR";
  P23S.db.t.marketplace_listings = p33Listings().map(l => Object.assign({}, l, { seller_id: l.seller_id, updated_at: l.created_at }));
  P23S.db.t.posts.push({ id: P33_NEED, author_id: P21_PEER, kind: "text", body: P33_NEED_BODY, audience: "public", status: "published", intent: "need", category: "food",
    need_place: "Portland, OR", need_when: "week", need_found_at: null, place_city: null, place_region: null, place_country: null, like_count: 0, comment_count: 0, save_count: 0, share_count: 0,
    removed_at: null, created_at: ago(0.5), published_at: ago(0.5) });
  P33S.listings = p33Listings(); P33S.messages = []; P33S.listingPosts = []; P33S.prefPuts = []; P33S.needAlerts = null; P33S.member = true;
  return P;
}
async function p33Run(cdp, origin) {
  fs.mkdirSync(P33_OUT, { recursive: true });
  console.log("browserCheckPhone P3-3 (the composer's Share, Offer or Need, the Need post, Found, the Market's categories, Need alerts in Settings) at " + P33_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const DSC = require("./designSpec"), CO = DSC.COMPOSER, NP = DSC.NEEDPOST;
  const VEIL = /^div#bf-members-panel /, DLG = /^(div|section)#bfp-(dialog|talk)(-backdrop)? |^div\.bfp-(dlg|backdrop)/;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const deco = m.deco.filter(x => !(opts && opts.panel && VEIL.test(x)) && !(opts && opts.dialog && DLG.test(x)));
    check(at + "decoration is under the text" + (opts && opts.panel ? " (the panel's veil aside)" : ""), deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !(opts && opts.panel && VEIL.test(x)) && !(opts && opts.dialog && DLG.test(x)));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.panel ? " (the members panel is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  const rgb = h => { const n = parseInt(h.slice(1), 16); return "rgb(" + (n >> 16) + ", " + ((n >> 8) & 255) + ", " + (n & 255) + ")"; };
  const CYAN = rgb("#22d3ee");
  const tapIntent = v => ev("(function(){var r=document.querySelector('input[name=bfcIntent][value=" + v + "]');if(!r)return false;(r.closest('label')||r).click();return true;})()");
  const tapCat = v => ev("(function(){var r=document.querySelector('input[name=bfcCat][value=" + v + "]');if(!r)return false;(r.closest('label')||r).click();return true;})()");
  const type = t => ev("(function(){var t=document.getElementById('bfcText');if(!t)return false;t.focus();t.value=" + J(t) + ";t.dispatchEvent(new Event('input',{bubbles:true}));t.blur();return true;})()");
  const postIt = () => ev("(function(){var b=document.getElementById('bfcPost');if(b)b.click();return !!b;})()");
  const READ_COMPOSER = String.raw`(function(){
    var q=function(s){return document.querySelector(s);},vis=function(e){return !!e&&!e.hidden&&e.getBoundingClientRect().height>0;};
    // NAMED (Nov 30 2026, CB4): BEFORE the three tiles (.bfc-tile). AFTER the boards' chips (#bfcIntent .bfc-ichip); BEFORE the listing <select>, AFTER One of my listings' cards
    var tiles=[].map.call(document.querySelectorAll('#bfcIntent .bfc-ichip'),function(t){var f=t.querySelector('.bfc-face'),cs=getComputedStyle(f),r=f.getBoundingClientRect(),i=t.querySelector('input');
      return {v:t.getAttribute('data-v'),on:!!i&&i.checked,bg:cs.backgroundColor,edge:cs.borderTopColor,h:Math.round(r.height),tag:(t.querySelector('.bfc-mtag')||{}).textContent||null,members:t.hasAttribute('data-members-only')};});
    var cats=q('#bfcCats'),chips=cats?cats.querySelectorAll('input[name=bfcCat]'):[],on=cats&&cats.querySelector('input:checked'),chip0=cats&&cats.querySelector('.bfc-chip .bfc-face');
    var when=[].map.call(document.querySelectorAll('input[name=bfcWhen]'),function(i){return [i.value,i.checked];});
    var sel=q('#bfcListing'),place=q('#bfcPlace'),box=q('#bfcNeedBox'),pr=q('#bfcPost');
    var wr=q('.bfc-when'),wrR=wr&&wr.getBoundingClientRect();
    return {tiles:tiles,label:(q('#bfcTextL')||{}).textContent,chips:chips.length,chipH:chip0?Math.round(chip0.getBoundingClientRect().height):0,swipes:!!cats&&cats.scrollWidth>cats.clientWidth+4,
      wraps:!!cats&&getComputedStyle(cats).flexWrap,cat:on?on.value:null,note:(q('#bfcCatNote')||{}).textContent,need:vis(q('#bfcNeed')),place:place&&place.value,placeMax:place&&place.maxLength,when:when,
      whenRight:wrR?Math.round(wrR.right):null,box:vis(box)?box.textContent.replace(/\s+/g,' ').trim():null,offer:vis(q('#bfcMine')),listings:[].map.call(document.querySelectorAll('input[name=bfcMine]'),function(o){return o.value;}),
      listing:sel&&sel.value,photos:vis(q('#bfcPhotos')),aud:vis(q('#bfcAudience')),seo:vis(q('#bfcSeo')),post:pr?Math.round(pr.getBoundingClientRect().height):0,err:(q('#bfcErr')||{}).textContent||'',
      panel:!!document.getElementById('bf-members-panel')};})()`;
  for (const w of P33_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(P33_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
    const P = await p33World();

    // 1. the composer, a member's Need
    await open(cdp, origin, "compose.html", w, h, true);
    let at = "P33 composer (Need) at " + w + ": ";
    let c = await ev(READ_COMPOSER);
    // NAMED (Nov 30 2026, CB4): BEFORE three 64 px tiles. AFTER the boards' 36 px chips (designSpec CB4.CHIP)
    // NAMED (Nov 30 2026, CB4B): the phone's 38 px (designSpec CB4.PHONE.CHIP_H)
    check(at + "three chips Share, Offer, Need, " + DSC.CB4.PHONE.CHIP_H + " px; Share chosen first", c.tiles.map(t => t.v).join() === "share,offer,need" && c.tiles.every(t => t.h === DSC.CB4.PHONE.CHIP_H) && c.tiles[0].on, J(c.tiles));
    check(at + "the category chips: the 32 from the list, " + CO.CHIPS.H + " px, one row that swipes, the note \"" + CO.CHIPS.NOTE + "\"; none chosen", c.chips === 32 && c.chipH === CO.CHIPS.H && c.swipes && c.wraps === "nowrap" && c.note === CO.CHIPS.NOTE && c.cat === null, J(c));
    await tapIntent("need"); await sleep(250);
    c = await ev(READ_COMPOSER);
    const need = c.tiles.find(t => t.v === "need") || {};
    check(at + "Need chosen: its tile cyan (" + CO.TILES.ON_FILL + " with a cyan edge), the others not", need.on && need.bg === rgb(CO.TILES.ON_FILL) && need.edge === CYAN && c.tiles.filter(t => t.v !== "need").every(t => !t.on && t.edge !== CYAN), J(c.tiles));
    check(at + "the label \"" + CO.LABELS.need + "\"; Where prefilled from the profile (Portland, OR; 80 at most); When Today / Week / Any inside the screen", c.label === CO.LABELS.need && c.need && c.place === "Portland, OR" && c.placeMax === 80 &&
      c.when.map(x => x[0]).join() === "today,week,any" && c.whenRight !== null && c.whenRight <= w - 15, J(c));
    check(at + "the box \"" + CO.BOX.TEXT + "\" on a public Need; photos up to 4; Public / Followers; no listing picker", c.box === CO.BOX.TEXT && c.photos && c.aud && !c.offer, J(c));
    await ev("(function(){var r=document.querySelector('input[name=bfcAud][value=followers]');if(r)(r.closest('label')||r).click();return !!r;})()"); await sleep(150);
    const boxFol = (await ev(READ_COMPOSER)).box;
    await ev("(function(){var r=document.querySelector('input[name=bfcAud][value=public]');if(r)(r.closest('label')||r).click();return !!r;})()"); await sleep(150);
    check(at + "the box goes for a followers-only Need (no alerts are sent for one) and comes back for Public", boxFol === null && (await ev(READ_COMPOSER)).box === CO.BOX.TEXT, J(boxFol));
    const roseNeed = "Need a hand with a market stall this Saturday morning, setting up at 7.";
    await type(roseNeed);
    await ev("(function(){var r=document.querySelector('input[name=bfcWhen][value=week]');if(r)(r.closest('label')||r).click();return !!r;})()"); await sleep(150);
    const n0 = P23S.db.t.posts.length;
    await postIt(); await sleep(500);
    c = await ev(READ_COMPOSER);
    check(at + "Post without a category says so and sends nothing", c.err === "Choose a category. It is the same list as the Market." || (/category/i.test(c.err) && P23S.db.t.posts.length === n0), J([c.err, P23S.db.t.posts.length - n0]));
    check(at + "...nothing saved", P23S.db.t.posts.length === n0);
    await tapCat("food"); await sleep(200);
    await ev("(function(){var t=document.getElementById('bfcIntent');if(t)t.scrollIntoView({block:'start'});window.scrollTo(0,0);return true;})()"); await sleep(200);
    await pageChecks(at);
    await shot("composer-need");
    await postIt(); await sleep(3000);
    const rn = P23S.db.t.posts.find(x => x.author_id === ROSE.id && x.body === roseNeed);
    check(at + "Post stores the Need: intent need, category food, Where Portland, OR, When week, public", !!rn && rn.intent === "need" && rn.category === "food" && rn.need_place === "Portland, OR" && rn.need_when === "week" && rn.audience === "public", J(rn));

    // 2. the composer, a member's Offer
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P33 composer (Offer, a member) at " + w + ": ";
    await tapIntent("offer"); await sleep(400);
    // NAMED (Nov 30 2026, CB4): an Offer opens on New listing; One of my listings shows the member's own listings
    await ev("(function(){var r=document.querySelector('input[name=bfcMode][value=mine]');if(r)(r.closest('label')||r).click();return !!r;})()"); await sleep(300);
    c = await ev(READ_COMPOSER);
    check(at + "the label \"" + CO.LABELS.offer + "\" and the picker of Rose's own active listings (the loaf and the basket; never Pat's or Lee's)", c.label === CO.LABELS.offer && c.offer &&
      J(c.listings.slice().sort()) === J([P33_L.rose, P33_L.bare].sort()) && !c.need && c.box === null, J(c));
    await ev("(function(){var r=document.querySelector('input[name=bfcMine][value=\"" + P33_L.rose + "\"]');if(!r)return false;(r.closest('label')||r).click();return true;})()"); await sleep(250);   // NAMED (Nov 30 2026, CB4): the card, not the <select>
    c = await ev(READ_COMPOSER);
    check(at + "the category follows the chosen listing's (Food & Cooking)", c.cat === "food", J(c.cat));
    await type("Sourdough loaves every morning from 7, rye on Saturdays.");
    await ev("window.scrollTo(0,0),true"); await sleep(150);
    await pageChecks(at);
    await shot("composer-offer-member");
    await postIt(); await sleep(3000);
    const ro = P23S.db.t.posts.find(x => x.author_id === ROSE.id && x.intent === "offer");
    check(at + "Post stores the Offer with its listing and category", !!ro && ro.listing_id === P33_L.rose && ro.category === "food", J(ro));

    // 3. a free account's Offer: the Members tag, the members panel
    P33S.member = false;
    await open(cdp, origin, "compose.html", w, h, true);
    at = "P33 composer (Offer, a free account) at " + w + ": ";
    c = await ev(READ_COMPOSER);
    const off = c.tiles.find(t => t.v === "offer") || {};
    check(at + "the Offer tile carries the \"" + CO.TILES.MEMBERS_TAG + "\" tag", off.tag === CO.TILES.MEMBERS_TAG && off.members, J(off));
    await tapIntent("offer"); await sleep(700);
    c = await ev(READ_COMPOSER);
    check(at + "a tap opens the members panel; Offer is not chosen (Share stays)", c.panel && c.tiles[0].on && !(c.tiles.find(t => t.v === "offer") || {}).on, J([c.panel, c.tiles.map(t => t.on)]));
    await pageChecks(at, { panel: true });
    await shot("composer-free-offer-panel");
    P33S.member = true;

    // 4. Pat's Need on Home: the tag, the line, the strip, I can help
    await open(cdp, origin, "home.html?post=" + P33_NEED, w, h, true);
    at = "P33 Need post (a member who offers) at " + w + ": ";
    const READ_POST = "(function(){var e=document.querySelector('.bfp-post[data-post=\"" + P33_NEED + "\"]');if(!e)return null;var t=e.querySelector('.bfp-tag'),m=e.querySelector('.bfp-kmeta'),s=e.querySelector('.bfp-help'),g=e.querySelector('.bfp-help-go'),bg=e.querySelector('.bfp-needbg');" +
      "var tr=t&&t.getBoundingClientRect(),sr=s&&s.getBoundingClientRect(),gr=g&&g.getBoundingClientRect();" +
      "return {intent:e.getAttribute('data-intent'),tag:t&&t.textContent,tagH:tr&&Math.round(tr.height),tagBg:t&&getComputedStyle(t).backgroundColor,meta:m&&m.textContent,strip:!!s&&sr.height>0,stripH:sr&&Math.round(sr.height),stripL:sr&&Math.round(sr.left),stripR:sr&&Math.round(sr.right)," +
      "title:(e.querySelector('.bfp-help-t')||{}).textContent,sub:(e.querySelector('.bfp-help-s')||{}).textContent,go:g&&g.textContent,goH:gr&&Math.round(gr.height),backdrop:!!bg&&bg.getBoundingClientRect().height>0," +
      "name:(e.querySelector('.bfp-name')||{}).textContent,text:(e.querySelector('.bfp-text')||{}).textContent};})()";
    let np = await ev(READ_POST);
    check(at + "the NEED tag (" + NP.TAG.H + " px, cyan), then \"Food & Cooking · Portland · This week\", the name and the text, over the board's backdrop", !!np && np.intent === "need" && np.tag === "NEED" && np.tagH === NP.TAG.H && np.tagBg === CYAN &&
      np.meta === "Food & Cooking · Portland · This week" && /Pat/.test(np.name || "") && (np.text || "").indexOf(P33_NEED_BODY.slice(0, 40)) !== -1 && np.backdrop, J(np));
    check(at + "the strip \"" + NP.STRIP.TITLE + "\" / \"" + NP.STRIP.SUB + "\" / \"" + NP.STRIP.BUTTON + "\" (a " + NP.STRIP.BUTTON_H + " px pill; the strip 44 px or taller), inside the screen", !!np && np.strip && np.title === NP.STRIP.TITLE && np.sub === NP.STRIP.SUB &&
      np.go === NP.STRIP.BUTTON && np.goH === NP.STRIP.BUTTON_H && np.stripH >= 44 && np.stripL >= 0 && np.stripR <= w, J(np));
    await pageChecks(at);
    await shot("need-post-member");
    await ev("(function(){var s=document.querySelector('.bfp-post[data-post=\"" + P33_NEED + "\"] .bfp-help');if(s)s.click();return !!s;})()"); await sleep(600);
    const dlg = await ev("(function(){var b=document.getElementById('bfpHelpBody');return b?{v:b.value,send:(document.getElementById('bfpHelpSend')||{}).textContent}:null;})()");
    check(at + "I can help opens a private message to Pat, the post's link in it", !!dlg && /^Hi Pat/.test(dlg.v) && dlg.v.indexOf("/p/" + P33_NEED) !== -1 && dlg.send === "Send privately", J(dlg));
    await pageChecks(at + "(the message open) ", { dialog: true });
    await ev("(function(){var b=document.getElementById('bfpHelpSend');if(b)b.click();return !!b;})()"); await sleep(1800);
    const sent = P33S.messages[0] || {}, where = await ev("location.pathname + location.search");
    check(at + "Send privately goes through POST /api/messages to Pat with the link, then the conversation", P33S.messages.length === 1 && sent.receiver_id === P21_PEER && String(sent.content).indexOf("/p/" + P33_NEED) !== -1 &&
      where === "/inbox.html?with=" + P21_PEER, J([P33S.messages, where]));
    check(at + "no Need alert, push or email was sent by the page (alerts are the server's, in-app)", P23S.db.t.notifications.filter(n => n.type === "need_alert" && n.user_id === ROSE.id).length === 0);

    // 5. Found: Rose marks her own Need Found from the post's menu, then reopens it; Pat's, marked Found, loses the strip
    await open(cdp, origin, "home.html?post=" + rn.id, w, h, true);
    at = "P33 Found (the poster) at " + w + ": ";
    const menuPick = label => ev("(function(){var e=document.querySelector('.bfp-post[data-post=\"" + rn.id + "\"]');if(!e)return 'no post';var a=e.querySelector('[data-act=share]');if(a)a.click();" +
      "return new Promise(function(res){setTimeout(function(){var b=[].filter.call(document.querySelectorAll('.bf-safety-item'),function(x){return x.textContent===" + J(label) + "&&x.getBoundingClientRect().height>0;})[0];if(b){b.click();res('ok');}else res([].map.call(document.querySelectorAll('.bf-safety-item'),function(x){return x.textContent;}).join('|'));},500);});})()");
    const pick1 = await menuPick("Mark Found"); await sleep(1200);
    const tagNow = await ev("(function(){var t=document.querySelector('.bfp-post[data-post=\"" + rn.id + "\"] .bfp-tag');return t?t.textContent:null;})()");
    check(at + "the post's menu marks it Found: the tag reads FOUND, stored", pick1 === "ok" && tagNow === "FOUND" && !!P23S.db.t.posts.find(x => x.id === rn.id).need_found_at, J([pick1, tagNow]));
    const pick2 = await menuPick("Reopen Need"); await sleep(1200);
    const tagBack = await ev("(function(){var t=document.querySelector('.bfp-post[data-post=\"" + rn.id + "\"] .bfp-tag');return t?t.textContent:null;})()");
    check(at + "...and Reopen Need reopens it: NEED again, stored", pick2 === "ok" && tagBack === "NEED" && !P23S.db.t.posts.find(x => x.id === rn.id).need_found_at, J([pick2, tagBack]));
    await P.markFound(P23S.deps, P21_PEER, P33_NEED, true);
    await open(cdp, origin, "home.html?post=" + P33_NEED, w, h, true);
    at = "P33 Need post (Found) at " + w + ": ";
    np = await ev(READ_POST);
    check(at + "Pat's Need, Found: the tag reads FOUND, no strip", !!np && np.tag === "FOUND" && !np.strip && np.meta === "Food & Cooking · Portland · This week", J(np));
    await pageChecks(at);
    await shot("need-post-found");

    // 6. the Market: the chips, the filter, the owner's uncategorised listing, create without a category
    await open(cdp, origin, "marketplace.html", w, h, true);
    at = "P33 Market at " + w + ": ";
    const READ_MARKET = "(function(){var row=document.getElementById('catFilter'),chips=row?[].map.call(row.querySelectorAll('.cat-chip'),function(b){var r=b.getBoundingClientRect();return [b.getAttribute('data-cat'),b.getAttribute('aria-pressed'),Math.round(r.height)];}):[];" +
      "var cards=[].map.call(document.querySelectorAll('#listingsGrid .listing-card'),function(c){return (c.querySelector('.listing-title,.card-title,h3')||{}).textContent||'';});" +
      "return {chips:chips,swipes:!!row&&row.scrollWidth>row.clientWidth+4,cards:cards,add:[].map.call(document.querySelectorAll('.add-cat-btn'),function(b){return b.textContent;})};})()";
    let mk = await ev(READ_MARKET);
    check(at + "the filter: All and the 32 from the list, All chosen, one row that swipes, each 44 px", mk.chips.length === 33 && mk.chips[0][0] === "all" && mk.chips[0][1] === "true" && mk.swipes && mk.chips.every(x => x[2] >= 44), J(mk.chips.slice(0, 3)));
    check(at + "All shows every listing, the uncategorised one too, with \"Add a category\" on Rose's own", mk.cards.length === 4 && mk.cards.some(t => /Bread basket/.test(t)) && mk.add.length === 1, J(mk));
    await ev("(function(){var b=document.querySelector('#catFilter .cat-chip[data-cat=food]');if(b){b.scrollIntoView({inline:'center',block:'nearest'});b.click();}return !!b;})()"); await sleep(900);
    mk = await ev(READ_MARKET);
    check(at + "Food & Cooking: only its two listings (by category_slug), the chip pressed", mk.cards.length === 2 && mk.cards.every(t => /Sourdough|Plum/.test(t)) && (mk.chips.find(x => x[0] === "food") || [])[1] === "true", J(mk));
    await ev("(function(){var r=document.getElementById('catFilter');if(r)window.scrollTo(0,r.getBoundingClientRect().top+window.scrollY-12);return true;})()"); await sleep(250);   // the chips and the listings they filter
    await pageChecks(at);
    await shot("market-filter");
    await ev("(function(){openCreateModal();return true;})()"); await sleep(500);
    at = "P33 Market create at " + w + ": ";
    await ev("(function(){document.getElementById('fTitle').value='Cinnamon buns';document.getElementById('fPrice').value='9';return true;})()");
    const catChips = await ev("(function(){var r=document.querySelectorAll('#fCategory input[name=fCat]');return {n:r.length,on:[].filter.call(r,function(x){return x.checked;}).length};})()");
    check(at + "the form's category chips: the 32 from the list, none chosen", catChips.n === 32 && catChips.on === 0, J(catChips));
    const posts0 = P33S.listingPosts.length;
    await ev("(function(){var b=document.getElementById('submitBtn');if(b)b.click();return !!b;})()"); await sleep(700);
    const cn = await ev("(function(){var n=document.getElementById('fCategoryNote');return n?{t:n.textContent,err:n.classList.contains('is-error')}:null;})()");
    check(at + "Save without a category says so and sends nothing", !!cn && cn.err && cn.t === "Choose a category. It is the same list as posts." && P33S.listingPosts.length === posts0, J([cn, P33S.listingPosts.length - posts0]));
    await pageChecks(at, { panel: false });
    await ev("(function(){var r=document.querySelector('#fCategory input[name=fCat][value=food]');if(r)(r.closest('label')||r).click();var b=document.getElementById('submitBtn');if(b)b.click();return !!r;})()"); await sleep(1500);
    const lp = P33S.listingPosts[P33S.listingPosts.length - 1] || {};
    check(at + "with Food & Cooking chosen it is sent with category food", P33S.listingPosts.length === posts0 + 1 && lp.category === "food", J(lp));

    // 7. Settings: Need alerts in my categories
    await open(cdp, origin, "settings.html", w, h, true);
    at = "P33 Settings at " + w + ": ";
    await sleep(600);
    await ev("(function(){var b=document.querySelector('.sidebar-item[data-target=preferences]');if(b)b.click();return !!b;})()"); await sleep(400);   // the Preferences section, where the switch is
    const st = await ev("(function(){var r=document.getElementById('needAlertsRow'),t=document.getElementById('needAlertsToggle');if(!r)return null;r.scrollIntoView({block:'center'});var b=r.getBoundingClientRect();return {shown:!r.hidden&&b.height>0,on:!!t&&t.checked,text:r.textContent.replace(/\\s+/g,' ').trim(),h:Math.round(b.height)};})()");
    check(at + "a member sees \"Need alerts\", on by default (never chosen)", !!st && st.shown && st.on && /Need alerts/.test(st.text) && st.h >= 44, J(st));
    await sleep(300);
    await pageChecks(at);
    await shot("settings-need-alerts");
    await ev("(function(){var t=document.getElementById('needAlertsToggle');if(t)t.click();return !!t;})()"); await sleep(900);
    check(at + "switched off, it is saved as need_alerts false", P33S.prefPuts.some(x => x.need_alerts === false) && P33S.needAlerts === false, J(P33S.prefPuts));
    P33S.member = false;
    await open(cdp, origin, "settings.html", w, h, true); await sleep(800);
    await ev("(function(){var b=document.querySelector('.sidebar-item[data-target=preferences]');if(b)b.click();return !!b;})()"); await sleep(400);
    const stFree = await ev("(function(){var r=document.getElementById('needAlertsRow');return !!r&&(r.hidden||r.getBoundingClientRect().height===0);})()");
    check("P33 Settings (a free account) at " + w + ": no Need alerts switch (alerts go to members only)", stFree === true);
    P33S.member = true;
  }
}

/* ══ LR-2 (Nov 23 2026): PHONE_LR2=1 ═════════════════════════════════════════════════════════════════════
   NAMED (Nov 23 2026, LR-2): every member's Lead Radar (agents/lead-radar.html) at PHONE_LR2_WIDTHS (default 360, 390, 430),
   fixtures only: no request leaves the browser, and POST /api/leads/:id/send is answered here ({ sent: true, uri, text },
   as lib/leadRoutes.js answers it), so nothing is ever posted. The leads are the owner's board copy (LeadsHome): a BizForce
   Need, a Bluesky post that asked the room, a YouTube comment. Measured against scripts/designSpec.js LEADS: the header,
   the two tabs, the stats, the chips, the cards, the badges and the buttons; the chips filter (?source=); Save and Not a
   fit (POST /api/leads/:id/status); the sheet (LeadsReply) posts the box's EDITED text; with no Bluesky account the draft's
   409 not_connected shows "Connect your Bluesky account to reply" and Connect; the Fingerprint (LeadsFingerprint) with
   Threads "Waiting for Meta's approval"; a free account sees the members panel and makes no lead request; signed out, the
   page goes to the sign-in page (bf-session.js) and makes no lead request. Five screenshots at 390 x 844 (DPR 2). */
const LR2 = process.env.PHONE_LR2 === "1";
const LR2_WIDTHS = String(process.env.PHONE_LR2_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const LR2_OUT = process.env.PHONE_LR2_OUT || path.join(os.homedir(), "Downloads", "lr2");
const LR2S = { member: true, connected: true, calls: [], statuses: [], drafts: [], sends: [], fpPuts: [], fp: null, leads: [] };
const LR2_IDS = { need: "dddddddd-0000-4000-8000-000000000201", bsky: "dddddddd-0000-4000-8000-000000000202", yt: "dddddddd-0000-4000-8000-000000000203", needPost: uid(8201) };
const LR2_DRAFT = "I do cover-ups in North Park, San Diego. Black and grey is most of my work. Happy to look at a photo of the old piece and tell you honestly what is possible. My booking page is on my profile.";
function lr2Leads() {
  return [
    { id: LR2_IDS.need, source: "bizforce", status: "new", text: "Looking for a tattoo artist for a forearm piece, black and grey, this month.", author_handle: "Marcus R.", author_place: "San Diego",
      posted_at: ago(2), match_reason: "Strong match: Tattoo and Body Art · your city", need_post_id: LR2_IDS.needPost, can_reply: false },
    { id: LR2_IDS.bsky, source: "bluesky", status: "new", text: "Anyone in San Diego do cover-up tattoos? Want to fix an old piece before summer.", reply_invited: true, reply_platform: "bluesky",
      posted_at: ago(5), match_reason: "Good match: \"cover up\" · San Diego", url: "https://bsky.app/profile/someone.example/post/3lr2", can_reply: true },
    { id: LR2_IDS.yt, source: "youtube", status: "new", text: "Where do people even find a fine line artist who does lettering?", posted_at: ago(24), can_reply: false }
  ];
}
function lr2Fp() {
  return { fingerprint: { categories: ["tattoo_body_art", "art"], place_city: "San Diego", place_region: "CA", reach: "city", keywords: ["tattoo artist", "cover up", "black and grey", "fine line"],
    not_for_me: ["tattoo removal"], sources: { bizforce: true, bluesky: true, youtube: true, threads: false } },
    all_categories: P33_CATS.map(c => ({ slug: c.slug, name: c.slug === "tattoo_body_art" ? "Tattoo and Body Art" : c.slug === "art" ? "Art" : c.name })),
    accounts: { bluesky: { state: "ready" }, threads: { state: "waiting_approval" } } };
}
function lr2Api(method, u, request) {
  const p = u.pathname;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (/^\/api\/leads/.test(p)) LR2S.calls.push(method + " " + p + u.search);
  if (p === "/api/auth/me") return { user: Object.assign({}, ROSE, { role: "user", email_verified_at: ago(24) }),
    access: LR2S.member ? { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() }
      : { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: true, members_panel: require("../lib/membership").membersPanelFromCode() },
    subscription: null, profile: { username: "rose" } };
  if (/^\/api\/leads/.test(p) && !LR2S.member) return { __status: 402, __body: { error: "Lead Radar is for members.", code: "members_only", members_panel: require("../lib/membership").membersPanelFromCode() } };
  if (p === "/api/leads" && method === "GET") {
    const src = u.searchParams.get("source") || "all";
    return { leads: LR2S.leads.filter(l => src === "all" || l.source === src), stats: { new_this_week: 12, replied: 4, won: 2 },
      sources_on: { bizforce: true, bluesky: true, youtube: true, threads: false }, weaker_hidden: 0 };
  }
  let m = /^\/api\/leads\/([^/]+)\/status$/.exec(p);
  if (m && method === "POST") { LR2S.statuses.push({ id: m[1], status: b.status }); const l = LR2S.leads.find(x => x.id === m[1]);
    if (l && b.status === "dismissed") LR2S.leads = LR2S.leads.filter(x => x.id !== m[1]); else if (l) l.status = b.status; return { lead: { id: m[1], status: b.status } }; }
  m = /^\/api\/leads\/([^/]+)\/draft$/.exec(p);
  if (m && method === "POST") { LR2S.drafts.push({ id: m[1], body: b });
    if (!LR2S.connected) return { __status: 409, __body: { code: "not_connected", platform: "bluesky", error: "Connect your Bluesky account to reply." } };
    return { draft: LR2_DRAFT, platform: "bluesky", posts_as: { kind: "member" }, checks: { answers: true, no_hard_sell: true, invited: true } }; }
  m = /^\/api\/leads\/([^/]+)\/send$/.exec(p);
  if (m && method === "POST") { LR2S.sends.push({ id: m[1], body: b }); const l = LR2S.leads.find(x => x.id === m[1]); if (l) { l.status = "replied"; l.can_reply = false; }
    return { sent: true, uri: "at://did:plc:check/app.bsky.feed.post/lr2", text: b.text }; }
  if (p === "/api/leads/fingerprint" && method === "GET") return LR2S.fp;
  if (p === "/api/leads/fingerprint" && method === "PUT") { LR2S.fpPuts.push(b); Object.assign(LR2S.fp.fingerprint, b); return LR2S.fp; }
  // NAMED (Nov 24 2026, LR-2B): the spare-word swap, as lib/leadFingerprint.js swapPlan answers it.
  if (p === "/api/leads/fingerprint/spare/swap" && method === "POST") {
    (LR2S.swaps = LR2S.swaps || []).push(b);
    const kw = LR2S.fp.fingerprint.keywords, sp = LR2S.fp.spare_words || [];
    if (sp.indexOf(b.add) === -1) return { __status: 400, __body: { error: "That word is not in your spare words.", code: "not_spare" } };
    const rest = sp.filter(x => x !== b.add);
    if (kw.length < 12) { LR2S.fp.fingerprint.keywords = kw.concat([b.add]); LR2S.fp.spare_words = rest; return Object.assign({}, LR2S.fp, { replaced: null }); }
    const at = kw.indexOf(b.replace);
    if (at === -1) return { __status: 409, __body: { error: "Your Fingerprint has 12 words. Pick the one to replace.", code: "pick_one" } };
    const next = kw.slice(); next[at] = b.add; LR2S.fp.fingerprint.keywords = next; LR2S.fp.spare_words = [b.replace].concat(rest);
    return Object.assign({}, LR2S.fp, { replaced: b.replace });
  }
  if (p === "/api/leads/summary") return { new_this_week: 12 };
  return undefined;
}
async function lr2Run(cdp, origin) {
  fs.mkdirSync(LR2_OUT, { recursive: true });
  console.log("browserCheckPhone LR-2 (Lead Radar: the boards, the chips, Save and Not a fit, the reply sheet, Connect, the Fingerprint, Threads waiting, a free account, signed out) at " + LR2_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const L = require("./designSpec").LEADS;
  const SHEET = /^div#lr(Veil|Sheet)[. ]/, VEIL = /^div#bf-members-panel /;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const ok = x => (opts && opts.sheet && SHEET.test(x)) || (opts && opts.panel && VEIL.test(x));
    const deco = m.deco.filter(x => !ok(x));
    check(at + "decoration is under the text", deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !ok(x));
    check(at + "no fixed element over text or a control at rest" + (opts && (opts.sheet || opts.panel) ? " (the sheet or the panel is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  const BOX = "function bx(e){if(!e)return null;var r=e.getBoundingClientRect(),c=getComputedStyle(e);return {w:Math.round(r.width),h:Math.round(r.height),l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),rad:c.borderTopLeftRadius,pad:c.paddingTop+' '+c.paddingRight,fs:c.fontSize,tt:c.textTransform,op:c.opacity,txt:(e.innerText||'').replace(/\\s+/g,' ').trim()};}";
  const READ_HOME = "(function(){" + BOX + "var q=function(s){return document.querySelector(s);},qa=function(s){return [].slice.call(document.querySelectorAll(s));};" +
    "return {title:(q('.lr-title')||{}).textContent,hbtn:qa('.lr-head .lr-hbtn').filter(function(e){return !e.hidden;}).map(bx),mark:bx(q('.lr-mark')),tabs:qa('.lr-tb').map(function(t){return {f:bx(t.querySelector('.lr-tbf')),hit:bx(t),on:t.getAttribute('aria-selected')};})," +
    "stats:qa('.lr-stat').map(function(s){return s.innerText.replace(/\\s+/g,' ').trim();}),chips:qa('#lrChips .lr-chip').map(function(c){return {v:c.getAttribute('data-v'),on:c.getAttribute('aria-pressed'),f:bx(c.querySelector('.lr-chipf')),hit:bx(c)};})," +
    "cards:qa('#lrList .lr-card[data-lead]').map(function(c){var b=c.querySelector('.lr-badge');return {id:c.getAttribute('data-lead'),src:c.getAttribute('data-source'),card:bx(c),badge:bx(b),meta:(c.querySelector('.lr-meta')||{}).textContent||'',match:(c.querySelector('.lr-match')||{}).textContent||'',acts:(c.querySelector('.lr-acts')||{}).textContent||''," +
    "btns:[].map.call(c.querySelectorAll('.lr-acts .lr-btn'),function(x){return {t:x.innerText.trim(),f:bx(x.querySelector('.lr-btnf')),hit:bx(x)};})};})," +
    "foot:(q('.lr-foot')||{}).textContent,state:q('#lrState')&&!q('#lrState').hidden?q('#lrState').getAttribute('data-state'):null,panel:!!document.getElementById('bf-members-panel')};})()";
  const READ_SHEET = "(function(){" + BOX + "var q=function(s){return document.querySelector(s);},sh=q('#lrSheet');if(!sh||sh.hidden)return null;var d=q('#lrDraft'),sw=q('#lrLinkSw');" +
    "return {sheet:bx(sh),vh:innerHeight,title:(q('#lrSheetTitle')||{}).textContent,quote:(q('.lr-quote')||{}).textContent,label:bx(q('label[for=lrDraft]')),draft:bx(d),value:d?d.value:null,checks:[].map.call(sh.querySelectorAll('.lr-checks .lr-row'),function(r){return r.innerText.replace(/^\\W+/,'').trim();})," +
    "sw:sw?{hit:bx(sw),f:bx(sw.querySelector('.lr-swf')),on:sw.getAttribute('aria-checked')}:null,big:[].map.call(sh.querySelectorAll('.lr-big'),bx),foot:(q('.lr-sfoot')||{}).textContent,body:(q('#lrSheetBody')||{}).innerText," +
    "connect:[].map.call(sh.querySelectorAll('a.lr-big'),function(a){return [a.textContent,a.getAttribute('href')];}),msg:(q('#lrSheetMsg')||{}).textContent||''};})()";
  const READ_FP = "(function(){" + BOX + "var q=function(s){return document.querySelector(s);},qa=function(s){return [].slice.call(document.querySelectorAll(s));};" +
    "return {intro:(q('.lr-intro')||{}).textContent,labels:qa('#lrFpBody .lr-lbl').map(function(e){return e.innerText.trim();}),chips:qa('#lrFpBody .lr-wrap .lr-chip').map(function(c){return c.innerText.trim();})," +
    "look:qa('#lrFpBody .lr-look').map(function(r){var s=r.querySelector('.lr-sw');return {src:r.getAttribute('data-source'),t:(r.querySelector('.lr-look-t')||{}).textContent,s:(r.querySelector('.lr-look-s')||{}).textContent,sw:s?{hit:bx(s),f:bx(s.querySelector('.lr-swf')),on:s.getAttribute('aria-checked')}:null};})};})()";
  const tap = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(!e)return false;e.scrollIntoView({block:'center'});e.click();return true;})()");
  const px = n => n + "px";
  for (const w of LR2_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(LR2_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
    Object.assign(LR2S, { member: true, connected: true, calls: [], statuses: [], drafts: [], sends: [], fpPuts: [], fp: lr2Fp(), leads: lr2Leads() });

    // 1. LeadsHome, a member
    await open(cdp, origin, "agents/lead-radar.html", w, h, true);
    let at = "LR2 Leads (a member) at " + w + ": ";
    let r = await ev(READ_HOME);
    check(at + "the header: \"" + L.HEADER.TITLE + "\", 44 px buttons (Back, " + L.HEADER.SETTINGS + "), the " + L.HEADER.MARK + " px mark", r.title === L.HEADER.TITLE && r.hbtn.length === 2 && r.hbtn.every(b => b.w === L.HEADER.BUTTON && b.h === L.HEADER.BUTTON) &&
      !!r.mark && r.mark.w === L.HEADER.MARK && r.mark.h === L.HEADER.MARK && r.mark.rad === px(L.HEADER.MARK_RADIUS), J([r.title, r.hbtn, r.mark]));
    // NAMED (Nov 24 2026, LR-3): BEFORE "two tabs only" (r.tabs.length === 2). AFTER the tabs designSpec names (Leads, Inbound, Fingerprint).
    check(at + "the tabs " + L.TABS.ITEMS.join(", ") + " only: faces " + L.TABS.H + " px, radius " + L.TABS.RADIUS + ", hit 44; Leads chosen", r.tabs.length === L.TABS.ITEMS.length && r.tabs.map(t => t.f.txt).join() === L.TABS.ITEMS.join() &&
      r.tabs.every(t => t.f.h === L.TABS.H && t.f.rad === px(L.TABS.RADIUS) && t.hit.h >= 44) && r.tabs[0].on === "true", J(r.tabs));
    check(at + "the stats 12 / 4 / 2: " + L.STATS.LABELS.join(", "), r.stats.join("|") === ["12 " + L.STATS.LABELS[0], "4 " + L.STATS.LABELS[1], "2 " + L.STATS.LABELS[2]].join("|"), J(r.stats));
    check(at + "the chips " + L.CHIP.SOURCES.join(", ") + " (no Threads while it is off): faces " + L.CHIP.H + " px, radius " + L.CHIP.RADIUS + ", hit 44; All pressed", r.chips.map(c => c.f.txt).join() === L.CHIP.SOURCES.join() &&
      r.chips.every(c => c.f.h === L.CHIP.H && c.f.rad === px(L.CHIP.RADIUS) && c.hit.h >= 44) && r.chips[0].on === "true", J(r.chips));
    const [cN, cB, cY] = [r.cards.find(c => c.src === "bizforce"), r.cards.find(c => c.src === "bluesky"), r.cards.find(c => c.src === "youtube")];
    check(at + "three cards, radius " + L.CARD.RADIUS + ", padding " + L.CARD.PAD + ", inside the screen", r.cards.length === 3 && r.cards.every(c => c.card.rad === px(L.CARD.RADIUS) && c.card.pad === px(L.CARD.PAD) + " " + px(L.CARD.PAD) && c.card.l >= 0 && c.card.r <= w), J(r.cards.map(c => c.card)));
    check(at + "the badges, " + L.BADGE.H + " px: " + [L.BADGE.NEED.TEXT, L.BADGE.BSKY.TEXT, L.BADGE.YT.TEXT].join(" / "), !!cN && !!cB && !!cY && cN.badge.txt === L.BADGE.NEED.TEXT && cB.badge.txt === L.BADGE.BSKY.TEXT && cY.badge.txt === L.BADGE.YT.TEXT &&
      [cN, cB, cY].every(c => c.badge.h === L.BADGE.H), J([cN && cN.badge, cB && cB.badge, cY && cY.badge]));
    check(at + "the Need's meta and match: \"Marcus R. · San Diego · 2h\", \"Strong match: Tattoo and Body Art · your city\"", !!cN && cN.meta === "Marcus R. · San Diego · 2h" && cN.match === "Strong match: Tattoo and Body Art · your city", J(cN && [cN.meta, cN.match]));
    check(at + "the buttons: Need " + L.BUTTON.NEED.join(", ") + "; Bluesky " + L.BUTTON.BSKY.join(", ") + "; YouTube none (opacity " + L.BADGE.YT.CARD_OPACITY + "); faces " + L.BUTTON.H + " px, radius " + L.BUTTON.RADIUS + ", hit 44",
      !!cN && !!cB && !!cY && cN.btns.map(b => b.t).join() === L.BUTTON.NEED.join() && cB.btns.map(b => b.t).join() === L.BUTTON.BSKY.join() && cY.btns.length === 0 && cY.card.op === String(L.BADGE.YT.CARD_OPACITY) &&
      cN.btns.concat(cB.btns).every(b => b.f.h === L.BUTTON.H && b.f.rad === px(L.BUTTON.RADIUS) && b.hit.h >= 44), J([cN && cN.btns, cB && cB.btns, cY && cY.card.op]));
    check(at + "the footer \"" + L.FOOT.TEXT + "\"", r.foot === L.FOOT.TEXT, r.foot);
    check(at + "\"I can help\" opens the Need's post on Home", await ev("(function(){var a=[].filter.call(document.querySelectorAll('#lrList a.lr-btn'),function(x){return x.innerText.trim()==='I can help';})[0];return a?a.getAttribute('href'):null;})()") === "/home.html?post=" + LR2_IDS.needPost);
    await ev("window.scrollTo(0,0),true"); await sleep(150);
    await pageChecks(at);
    await shot("leads-home");

    // 2. the chips filter
    await tap('#lrChips .lr-chip[data-v="bluesky"]'); await sleep(700);
    r = await ev(READ_HOME);
    check(at + "Bluesky: GET /api/leads?source=bluesky, only the Bluesky card, its chip pressed", LR2S.calls.indexOf("GET /api/leads?source=bluesky") !== -1 && r.cards.length === 1 && r.cards[0].src === "bluesky" &&
      (r.chips.find(c => c.v === "bluesky") || {}).on === "true" && (r.chips.find(c => c.v === "all") || {}).on === "false", J([LR2S.calls, r.cards.map(c => c.src)]));
    await tap('#lrChips .lr-chip[data-v="bizforce"]'); await sleep(700);
    r = await ev(READ_HOME);
    check(at + "Inside BizForce: only the Need", r.cards.length === 1 && r.cards[0].src === "bizforce", J(r.cards.map(c => c.src)));
    await tap('#lrChips .lr-chip[data-v="all"]'); await sleep(700);
    r = await ev(READ_HOME);
    check(at + "All: the three again", r.cards.length === 3, J(r.cards.map(c => c.src)));

    // 3. Save, then Not a fit
    await tap('#lrList .lr-btn[data-act="save"][data-id="' + LR2_IDS.need + '"]');
    for (let i = 0; i < 20 && !(await ev("(function(){var b=document.querySelector('#lrList .lr-btn[data-act=save][data-id=\"" + LR2_IDS.need + "\"]');return !!b&&b.getAttribute('aria-pressed')==='true';})()")); i++) await sleep(100);
    const saved = await ev("(function(){var b=document.querySelector('#lrList .lr-btn[data-act=save][data-id=\"" + LR2_IDS.need + "\"]');return b?[b.innerText.trim(),b.getAttribute('aria-pressed')]:null;})()");
    check(at + "Save: POST /api/leads/:id/status saved; the button reads Saved, pressed", J(LR2S.statuses) === J([{ id: LR2_IDS.need, status: "saved" }]) && J(saved) === J(["Saved", "true"]), J([LR2S.statuses, saved]));
    await tap('#lrList .lr-btn[data-act="dismiss"][data-id="' + LR2_IDS.need + '"]'); await sleep(600);
    r = await ev(READ_HOME);
    check(at + "Not a fit: POST status dismissed; the card goes", (LR2S.statuses[1] || {}).status === "dismissed" && (LR2S.statuses[1] || {}).id === LR2_IDS.need && r.cards.length === 2 && !r.cards.some(c => c.id === LR2_IDS.need), J([LR2S.statuses, r.cards.map(c => c.id)]));

    // 4. LeadsReply: the sheet, the EDITED text posted
    await ev("window.scrollTo(0,0),true");
    await tap('#lrList .lr-btn[data-act="draft"][data-id="' + LR2_IDS.bsky + '"]'); await sleep(300);
    for (let i = 0; i < 40 && !(await ev("!!document.querySelector('#lrDraft, #lrSheetBody [data-state]')")); i++) await sleep(100);   // the draft, or the Connect state
    at = "LR2 reply sheet at " + w + ": ";
    let sh = await ev(READ_SHEET);
    check(at + "\"" + L.SHEET.TITLE + "\", " + L.SHEET.H + " px tall (or the screen less 16), radius " + L.SHEET.RADIUS + ", at the bottom", !!sh && sh.title === L.SHEET.TITLE && sh.sheet.h === Math.min(L.SHEET.H, sh.vh - 16) &&
      sh.sheet.rad === px(L.SHEET.RADIUS) && sh.sheet.b === sh.vh, J(sh && [sh.title, sh.sheet, sh.vh]));
    check(at + "the quote, \"" + L.SHEET.DRAFT_LABEL + "\", the box (at least " + L.SHEET.DRAFT.MIN_H + " px, radius " + L.SHEET.DRAFT.RADIUS + ", " + L.SHEET.DRAFT.PHONE_FONT + " px on a phone) holding the draft",
      !!sh && /^Anyone in San Diego/.test(sh.quote || "") && sh.label.txt === L.SHEET.DRAFT_LABEL && sh.label.tt === "uppercase" && sh.draft.h >= L.SHEET.DRAFT.MIN_H && sh.draft.rad === px(L.SHEET.DRAFT.RADIUS) &&
      sh.draft.fs === px(L.SHEET.DRAFT.PHONE_FONT) && sh.value === LR2_DRAFT, J(sh && [sh.label, sh.draft, sh.value]));
    check(at + "the three checks; the link switch " + L.SWITCH.W + " x " + L.SWITCH.H + " (hit 44), off; \"" + L.SHEET.AGAIN + "\" and \"" + L.SHEET.POST + "\" " + L.SHEET.BIG_H + " px; the footer",
      !!sh && J(sh.checks) === J(L.SHEET.CHECKS) && !!sh.sw && sh.sw.f.w === L.SWITCH.W && sh.sw.f.h === L.SWITCH.H && sh.sw.hit.h >= 44 && sh.sw.on === "false" &&
      sh.big.map(b => b.txt).join() === [L.SHEET.AGAIN, L.SHEET.POST].join() && sh.big.every(b => b.h === L.SHEET.BIG_H) && sh.foot === L.SHEET.FOOT, J(sh && [sh.checks, sh.sw, sh.big, sh.foot]));
    check(at + "a draft was asked for (POST /api/leads/:id/draft, add_link false) and nothing was sent", J(LR2S.drafts) === J([{ id: LR2_IDS.bsky, body: { add_link: false } }]) && LR2S.sends.length === 0, J([LR2S.drafts, LR2S.sends]));
    await pageChecks(at, { sheet: true });
    await shot("leads-reply");
    const edited = "I do cover-ups in North Park. Send me a photo of the old piece and I will tell you honestly what can be done.";
    await ev("(function(){var d=document.getElementById('lrDraft');d.focus();d.value=" + J("  " + edited + "  ") + ";d.dispatchEvent(new Event('input',{bubbles:true}));d.blur();return true;})()");
    await tap("#lrPost"); await sleep(900);
    sh = await ev(READ_SHEET);
    r = await ev(READ_HOME);
    const bsCard = r.cards.find(c => c.id === LR2_IDS.bsky) || {};
    check(at + "Post my reply sends the EDITED text (trimmed), never the draft, once, to /api/leads/:id/send", LR2S.sends.length === 1 && LR2S.sends[0].id === LR2_IDS.bsky && LR2S.sends[0].body.text === edited && LR2S.sends[0].body.add_link === false, J(LR2S.sends));
    check(at + "...then the sheet closes, the card says You replied, and replied counts 5", sh === null && /You replied/.test(bsCard.acts || "") && r.stats[1] === "5 " + L.STATS.LABELS[1], J([sh, bsCard.acts, r.stats]));

    // 5. no Bluesky account: Connect
    Object.assign(LR2S, { connected: false, leads: lr2Leads(), drafts: [], sends: [] });
    await open(cdp, origin, "agents/lead-radar.html", w, h, true);
    await tap('#lrList .lr-btn[data-act="draft"][data-id="' + LR2_IDS.bsky + '"]'); await sleep(300);
    for (let i = 0; i < 40 && !(await ev("!!document.querySelector('#lrDraft, #lrSheetBody [data-state]')")); i++) await sleep(100);   // the draft, or the Connect state
    at = "LR2 reply sheet (no Bluesky account) at " + w + ": ";
    sh = await ev(READ_SHEET);
    check(at + "the draft's 409 not_connected shows \"" + L.SHEET.CONNECT + "\" and Connect (the Social Agent page's Bluesky connect); no box, nothing sent", !!sh && (sh.body || "").indexOf(L.SHEET.CONNECT) === 0 &&
      J(sh.connect) === J([["Connect", "/agents/social.html#bskyConnect"]]) && sh.value === null && LR2S.sends.length === 0, J(sh && [sh.body, sh.connect]));
    await pageChecks(at, { sheet: true });
    await ev("(function(){document.getElementById('lrSheetClose').click();return true;})()"); await sleep(300);
    check(at + "Close closes it", await ev("document.getElementById('lrSheet').hidden") === true);

    // 6. LeadsFingerprint, Threads waiting for Meta
    await tap("#lrTabFp"); await sleep(800);
    at = "LR2 Fingerprint at " + w + ": ";
    const fp = await ev(READ_FP);
    check(at + "the intro and the labels " + L.FINGERPRINT.LABELS.join(", "), fp.intro === L.FINGERPRINT.INTRO && J(fp.labels) === J(L.FINGERPRINT.LABELS), J([fp.intro, fp.labels]));
    check(at + "the chips: what you do, San Diego, CA and " + L.FINGERPRINT.REACH.join(", ") + ", the four words, Not for me, each with \"" + L.FINGERPRINT.ADD + "\"",
      J(fp.chips) === J(["Tattoo and Body Art", "Art", "+ Add", "San Diego, CA"].concat(L.FINGERPRINT.REACH, ["tattoo artist", "cover up", "black and grey", "fine line", "+ Add", "tattoo removal", "+ Add"])), J(fp.chips));
    const rows = fp.look.filter(x => x.src !== "threads"), thr = fp.look.find(x => x.src === "threads") || {};
    check(at + "Where to look: the three rows, each a switch " + L.SWITCH.W + " x " + L.SWITCH.H + " (hit 44), on", J(rows.map(x => [x.t, x.s])) === J(L.FINGERPRINT.LOOK.ROWS) &&
      rows.every(x => x.sw && x.sw.f.w === L.SWITCH.W && x.sw.f.h === L.SWITCH.H && x.sw.hit.h >= 44 && x.sw.on === "true"), J(rows));
    check(at + "Threads: \"" + L.FINGERPRINT.LOOK.THREADS_WAITING + "\", no switch, no Connect", thr.t === "Threads" && thr.s === L.FINGERPRINT.LOOK.THREADS_WAITING && !thr.sw, J(thr));
    await ev("window.scrollTo(0,0),true"); await sleep(200);
    await pageChecks(at);
    await shot("leads-fingerprint");
    await ev("(function(){var t=document.querySelector('.lr-look[data-source=threads]');if(t)t.scrollIntoView({block:'center'});return !!t;})()"); await sleep(250);
    await shot("threads-waiting");
    await tap('.lr-sw[data-src="youtube"]'); await sleep(700);
    check(at + "a switch saves: YouTube off is PUT /api/leads/fingerprint with sources.youtube false", LR2S.fpPuts.length === 1 && LR2S.fpPuts[0].sources && LR2S.fpPuts[0].sources.youtube === false, J(LR2S.fpPuts));

    // 6b. NAMED (Nov 24 2026, LR-2B): spare words under Words people use, tappable chips that swap in; at 12 the next word
    // tapped is the one replaced. The page redraws from each save's answer, so YouTube back on redraws it with them.
    LR2S.fp.spare_words = ["walk in tattoo", "tattoo touch up", "custom tattoo design"]; LR2S.swaps = [];
    await tap('.lr-sw[data-src="youtube"]'); await sleep(700);
    const READ_SPARE = "(function(){var w=document.querySelector('[data-spare]');var lbl=document.getElementById('lrSpareLbl');var n=document.querySelector('[data-spare-note]');" +
      "var kw=document.querySelector('.lr-wrap[data-field=keywords]');var words=Array.prototype.map.call(document.querySelectorAll('.lr-lbl'),function(x){return x.textContent;});" +
      "return {label:lbl?lbl.textContent:null,after:words.indexOf('Spare words')===words.indexOf('Words people use')+1,note:n?n.textContent:null," +
      "chips:w?Array.prototype.map.call(w.querySelectorAll('.lr-chip'),function(c){var r=c.getBoundingClientRect();return {t:c.textContent,h:Math.round(r.height),pressed:c.getAttribute('aria-pressed')};}):[]," +
      "keywords:kw?Array.prototype.map.call(kw.querySelectorAll('.lr-chip'),function(c){return c.textContent;}):[],replaceable:kw?kw.querySelectorAll('.lr-chip[data-replace]').length:0," +
      "overflow:document.documentElement.scrollWidth>innerWidth};})()";
    let sp = await ev(READ_SPARE);
    check(at + "spare words: the label \"Spare words\" right after Words people use, \"Tap a spare word to add it.\", one chip each (hit 44), no sideways scroll",
      sp.label === "Spare words" && sp.after && sp.note === "Tap a spare word to add it." && J(sp.chips.map(x => x.t)) === J(LR2S.fp.spare_words) && sp.chips.every(x => x.h >= 44) && !sp.overflow, J(sp));
    await ev("(function(){var t=document.getElementById('lrSpareLbl');if(t)t.scrollIntoView({block:'center'});return !!t;})()"); await sleep(250);
    await shot("leads-spare-words");
    await tap('[data-spare] .lr-chip[data-v="walk in tattoo"]'); await sleep(700);
    sp = await ev(READ_SPARE);
    check(at + "under 12 words a tap swaps it in: POST /api/leads/fingerprint/spare/swap { add } and the chip moves up",
      J(LR2S.swaps) === J([{ add: "walk in tattoo" }]) && sp.keywords.indexOf("walk in tattoo") !== -1 && sp.chips.map(x => x.t).indexOf("walk in tattoo") === -1, J([LR2S.swaps, sp.keywords]));
    LR2S.fp.fingerprint.keywords = ["w one", "w two", "w three", "w four", "w five", "w six", "w seven", "w eight", "w nine", "w ten", "w eleven", "w twelve"];
    await tap('.lr-sw[data-src="youtube"]'); await sleep(700);
    sp = await ev(READ_SPARE);
    check(at + "at 12 words the note says to tap a spare word, then the word it replaces", sp.note === "Your 12 words are full. Tap a spare word, then the word it replaces.", sp.note);
    const swapsBefore = LR2S.swaps.length;
    await tap('[data-spare] .lr-chip[data-v="tattoo touch up"]'); await sleep(500);
    sp = await ev(READ_SPARE);
    check(at + "a tap at 12 asks nothing yet: the spare chip is pressed, every word is a target, and Cancel shows",
      LR2S.swaps.length === swapsBefore && sp.note === "Tap the word to replace with tattoo touch up." && sp.replaceable === 12 &&
      (sp.chips.find(x => x.t === "tattoo touch up") || {}).pressed === "true" && sp.chips.some(x => x.t === "Cancel"), J(sp));
    await tap('.lr-wrap[data-field=keywords] .lr-chip[data-v="w three"]'); await sleep(700);
    sp = await ev(READ_SPARE);
    check(at + "tapping a word replaces it: { add, replace }, the replaced word is now spare, 12 words still",
      J(LR2S.swaps.slice(swapsBefore)) === J([{ add: "tattoo touch up", replace: "w three" }]) && sp.keywords.indexOf("tattoo touch up") !== -1 && sp.keywords.indexOf("w three") === -1 &&
      sp.chips.map(x => x.t)[0] === "w three" && sp.replaceable === 0, J([LR2S.swaps, sp]));
    LR2S.fp.spare_words = []; LR2S.fp.fingerprint.keywords = ["tattoo artist", "cover up", "black and grey", "fine line"];

    // 7. a free account: the members panel, no lead request (the member page is left first: its re-read after the switch is its own)
    await cdp.send("Page.navigate", { url: "about:blank" }); await sleep(400);
    Object.assign(LR2S, { member: false, calls: [] });
    await open(cdp, origin, "agents/lead-radar.html", w, h, true); await sleep(600);
    at = "LR2 a free account at " + w + ": ";
    r = await ev(READ_HOME);
    check(at + "the members panel over the page, the page's \"Lead Radar is for members\" under it, no tabs", r.panel && r.state === "members_only" && await ev("document.getElementById('lrTabs').hidden") === true, J([r.panel, r.state]));
    check(at + "no lead request was made", LR2S.calls.length === 0, J(LR2S.calls));
    await pageChecks(at, { panel: true });
    await shot("leads-free-panel");
    LR2S.member = true;

    // 8. signed out: the sign-in page, no lead request
    LR2S.calls = [];
    await ev("(function(){try{sessionStorage.setItem('phone_check_out','1');localStorage.removeItem('bf_token');localStorage.removeItem('bf_user');}catch(e){}return true;})()");
    await open(cdp, origin, "agents/lead-radar.html", w, h, true);
    at = "LR2 signed out at " + w + ": ";
    const out = await ev("({p:location.pathname,pw:!!document.querySelector('input[type=password]')})");
    check(at + "the page goes to the sign-in page (/app.html, a password box), and no lead request was made", out.p === "/app.html" && out.pw && LR2S.calls.length === 0, J([out, LR2S.calls]));
    await ev("(function(){try{sessionStorage.removeItem('phone_check_out');}catch(e){}return true;})()");
  }
}

/* ══ LR-3 (Nov 24 2026): PHONE_LR3=1 ═════════════════════════════════════════════════════════════════════
   NAMED (Nov 24 2026, LR-3): Lead Radar's Inbound tab (agents/lead-radar.html#inbound) and the storefront's Message button
   (seller.html) at PHONE_LR3_WIDTHS (default 360, 390, 430), fixtures only: no request leaves the browser; GET /api/inbound,
   POST /api/inbound/:id/status and /customer, and POST /api/messages are answered here as lib/inboundRoutes.js and the
   server answer them, so nothing is ever sent. The items are the owner's board copy (LeadsInbound) with the pipeline at New 5,
   Talking 3, Won 2. Measured against scripts/designSpec.js LEADS.INBOUND: the pipeline card, its bar and counts, the chips,
   each item's icon, kind, who, age, summary and pill. The chips filter (?status=); a tap opens the source; the menu moves an
   item Talking, Lost and back to New; a Won item's "Add to my customers" (once). The storefront: a member writes and sends
   (POST /api/messages, then the conversation); a free account gets the members panel and sends nothing; signed out, the
   sign-in prompt; on the member's own storefront no Message button. Four screenshots at 390 x 844 (DPR 2). */
const LR3 = process.env.PHONE_LR3 === "1";
const GUIDE_SCAN = process.env.PHONE_GUIDE === "1";   // NAMED (Nov 24 2026, LR-3B)
const LR3_WIDTHS = String(process.env.PHONE_LR3_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const LR3_OUT = process.env.PHONE_LR3_OUT || path.join(os.homedir(), "Downloads", "lr3");
const LR3_ANA = uid(8301), LR3_DION = uid(8302);
const LR3S = { member: true, items: [], calls: [], moves: [], customers: [], messages: [] };
function lr3Items() {
  const it = (n, kind, kind_label, who, h, summary, status, open, extra) => Object.assign({ id: "eeeeeeee-0000-4000-8000-00000000030" + n, kind, kind_label, who, summary, amount_bfc: null, status,
    status_label: { new: "New", talking: "Talking", won: "Won", lost: "Lost" }[status], created_at: ago(h), updated_at: ago(h), open, customer_added: false, can_add_customer: status === "won" }, extra || {});
  return [
    it(1, "message", "Message", "Ana P.", 0.2, "Do you have openings next Friday for a small wrist piece?", "new", { href: "/inbox.html?with=" + LR3_ANA, external: false }),
    it(2, "i_can_help", "I can help", "Dion K.", 1, "Replied to your Need for a photographer.", "new", { href: "/inbox.html?with=" + LR3_DION, external: false }),
    it(3, "card_lead", "Card lead", "your digital card", 5, "Left a phone number and asked for prices.", "new", { href: "/digital-cards.html#cardLeadsTitle", external: false }),
    it(4, "lead_reply", "Reply", "@sam.bsky.social", 7, "Replied to your reply on Bluesky.", "new", { href: "https://bsky.app/profile/did:plc:check/post/3lr3", external: true }),
    it(5, "tip", "Tip", "@lee", 9, "Sent you 10 BFC: thank you!", "new", { href: "/wallet.html", external: false }),
    it(6, "message", "Message", "Kim L.", 26, "Can you do a gift card for my sister?", "talking", { href: "/inbox.html?with=" + uid(8303), external: false }),
    it(7, "i_can_help", "I can help", "Joe M.", 30, "Replied to your Need in Photography.", "talking", { href: "/inbox.html?with=" + uid(8304), external: false }),
    it(8, "card_lead", "Card lead", "your digital card", 50, "Left an email: is Saturday open?", "talking", { href: "/digital-cards.html#cardLeadsTitle", external: false }),
    it(9, "sale", "Sale", "a buyer", 3, "Bought: Aftercare Kit \u00b7 40 BFC", "won", { href: "/receipts.html", external: false }, { amount_bfc: 40 }),
    it(0, "campaign", "Campaign", "a supporter", 24, "Gave 25 BFC to New Studio Chairs.", "won", { href: "/campaigns.html", external: false }, { amount_bfc: 25 }),
    Object.assign(it(1, "message", "Message", "Pat Q.", 80, "Never mind, found someone.", "lost", { href: "/inbox.html?with=" + uid(8305), external: false }), { id: "eeeeeeee-0000-4000-8000-000000000311" })
  ];
}
function lr3Api(method, u, request) {
  const p = u.pathname;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (/^\/api\/(inbound|messages)/.test(p)) LR3S.calls.push(method + " " + p + u.search);
  const panel = require("../lib/membership").membersPanelFromCode();
  if (p === "/api/auth/me") return { user: Object.assign({}, ROSE, { role: "user", email_verified_at: ago(24) }),
    access: LR3S.member ? { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: true, members_panel: panel }
      : { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: true, members_panel: panel },
    subscription: null, profile: { username: "rose" } };
  if (/^\/api\/inbound/.test(p) && !LR3S.member) return { __status: 402, __body: { error: "Lead Radar is for members.", code: "members_only", members_panel: panel } };
  const counts = () => ({ new: 0, talking: 0, won: 0, lost: 0, ...LR3S.items.reduce((o, i) => (o[i.status] = (o[i.status] || 0) + 1, o), {}) });
  if (p === "/api/inbound" && method === "GET") {
    const st = u.searchParams.get("status") || "all";
    return { items: LR3S.items.filter(i => st === "all" || i.status === st), counts: counts(), next_before: null };
  }
  let m = /^\/api\/inbound\/([^/]+)\/status$/.exec(p);
  if (m && method === "POST") {
    const i = LR3S.items.find(x => x.id === m[1]);
    if (!i) return { __status: 404, __body: { error: "That item is not one of yours." } };
    LR3S.moves.push({ id: m[1], status: b.status });
    Object.assign(i, { status: b.status, status_label: { new: "New", talking: "Talking", won: "Won", lost: "Lost" }[b.status], can_add_customer: b.status === "won" && !i.customer_added });
    return { item: i };
  }
  m = /^\/api\/inbound\/([^/]+)\/customer$/.exec(p);
  if (m && method === "POST") {
    const i = LR3S.items.find(x => x.id === m[1]);
    if (!i) return { __status: 404, __body: { error: "That item is not one of yours." } };
    if (i.status !== "won") return { __status: 409, __body: { error: "Mark it Won first, then add them to your customers.", code: "not_won" } };
    if (i.customer_added) return { created: false, customer: { id: uid(8390) }, item: i };
    LR3S.customers.push(m[1]); Object.assign(i, { customer_added: true, can_add_customer: false });
    return { __status: 201, __body: { created: true, customer: { id: uid(8390), name: "A buyer" }, item: i } };
  }
  if (p === "/api/leads" && method === "GET") return { leads: [], stats: { new_this_week: 0, replied: 0, won: 2 }, sources_on: { bizforce: true, bluesky: true, youtube: false, threads: false }, weaker_hidden: 0 };
  if (p === "/api/leads/summary") return { new_this_week: 0 };
  if (p === "/api/bfp/seller/ana") return { seller: { user_id: LR3_ANA, username: "ana", display_name: "Ana's Ink", tagline: "Fine line and lettering", avatar_url: null }, products: [], services: [], support_links: [] };
  if (p === "/api/bfp/seller/rose") return { seller: { user_id: ROSE.id, username: "rose", display_name: "Rose", tagline: "My own storefront", avatar_url: null }, products: [], services: [], support_links: [] };
  m = /^\/api\/follows\/([^/]+)\/counts$/.exec(p);
  if (m) return { followers: 3, following: 1, i_follow: false, self: m[1] === ROSE.id };
  if (p === "/api/messages" && method === "POST") {
    LR3S.messages.push(b);
    if (!LR3S.member) return { __status: 403, __body: { error: "Starting a conversation is for members.", reason: "members_only", members_panel: panel } };
    return { id: uid(8399), sender_id: ROSE.id, receiver_id: b.receiver_id, content: b.content };
  }
  return undefined;
}
async function lr3Run(cdp, origin) {
  fs.mkdirSync(LR3_OUT, { recursive: true });
  console.log("browserCheckPhone LR-3 (Inbound: the board, the chips, a tap, the menu's moves, Add to my customers; the storefront's Message for a member, a free account, signed out and your own) at " + LR3_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const L = require("./designSpec").LEADS, IB = L.INBOUND;
  const ALLOW = /^div#(sfDlg|bf-members-panel) /;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const ok = x => !!(opts && opts.cover) && ALLOW.test(x);
    const deco = m.deco.filter(x => !ok(x));
    check(at + "decoration is under the text", deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !ok(x));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.cover ? " (the dialog or the panel is meant to cover the page)" : ""), over.length === 0, J(over));
  };
  const BOX = "function bx(e){if(!e)return null;var r=e.getBoundingClientRect(),c=getComputedStyle(e);return {w:Math.round(r.width*10)/10,h:Math.round(r.height),l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),rad:c.borderTopLeftRadius,pad:c.padding,fs:c.fontSize,fw:c.fontWeight,lh:c.lineHeight,bg:c.backgroundColor,col:c.color,txt:(e.innerText||'').replace(/\\s+/g,' ').trim()};}";
  const READ_IN = "(function(){" + BOX + "var q=function(s){return document.querySelector(s);},qa=function(s){return [].slice.call(document.querySelectorAll(s));};var bar=q('#lrBar');" +
    "return {tabOn:(q('.lr-tb[aria-selected=true] .lr-tbf')||{}).textContent,tabs:qa('.lr-tb .lr-tbf').map(function(t){return t.textContent;}),panel:!q('#lrIn').hidden,pipe:bx(q('.lr-pipe')),lbl:bx(q('.lr-plbl')),bar:bx(bar)," +
    "segs:bar?[].map.call(bar.children,function(x){return bx(x).w;}):[],counts:qa('.lr-pcounts span').map(function(x){return [x.textContent,getComputedStyle(x).color];}),cfs:bx(q('.lr-pcounts'))," +
    "chips:qa('#lrInChips .lr-chip').map(function(c){return {v:c.getAttribute('data-v'),on:c.getAttribute('aria-pressed'),f:bx(c.querySelector('.lr-chipf')),hit:bx(c)};})," +
    "items:qa('#lrInList .lr-item').map(function(c){var a=c.querySelector('.lr-open');return {id:c.getAttribute('data-item'),kind:c.getAttribute('data-kind'),status:c.getAttribute('data-status'),card:bx(c),ico:bx(c.querySelector('.lr-ico')),svg:bx(c.querySelector('.lr-ico svg')),k:bx(c.querySelector('.lr-ik')),meta:(c.querySelector('.lr-meta')||{}).textContent,sum:bx(c.querySelector('.lr-is')),pill:bx(c.querySelector('.lr-pill .lr-badge')),pillHit:bx(c.querySelector('.lr-pill')),href:a&&a.getAttribute('href'),target:a&&a.getAttribute('target'),add:(c.querySelector('[data-act=customer]')||{}).textContent||null,added:(c.querySelector('.lr-added')||{}).textContent||null};})," +
    "empty:(q('#lrInList .lr-empty')||{}).textContent||null,msg:q('#lrInMsg').hidden?null:q('#lrInMsg').textContent};})()";
  const tap = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(!e)return false;e.scrollIntoView({block:'center'});e.click();return true;})()");
  const waitFor = async (expr, n) => { for (let i = 0; i < (n || 40); i++) { if (await ev(expr)) return true; await sleep(100); } return false; };
  const px = n => n + "px";
  const rgb = hex => { const v = parseInt(hex.slice(1), 16); return "rgb(" + (v >> 16) + ", " + ((v >> 8) & 255) + ", " + (v & 255) + ")"; };
  const ID = n => "eeeeeeee-0000-4000-8000-00000000030" + n;
  for (const w of LR3_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(LR3_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
    Object.assign(LR3S, { member: true, items: lr3Items(), calls: [], moves: [], customers: [], messages: [] });

    // 1. LeadsInbound, a member
    await open(cdp, origin, "agents/lead-radar.html#inbound", w, h, true);
    await waitFor("document.querySelectorAll('#lrInList .lr-item').length>0");
    let at = "LR3 Inbound at " + w + ": ";
    let r = await ev(READ_IN);
    check(at + "the tabs " + L.TABS.ITEMS.join(", ") + ", Inbound chosen and shown", J(r.tabs) === J(L.TABS.ITEMS) && r.tabOn === "Inbound" && r.panel, J([r.tabs, r.tabOn]));
    check(at + "the pipeline card padded " + IB.PIPE.PAD + ", \"" + IB.PIPE.LABEL + "\", a " + IB.PIPE.BAR_H + " px bar (radius " + IB.PIPE.BAR_RADIUS + ") split 5 : 3 : 2",
      !!r.pipe && r.pipe.pad === IB.PIPE.PAD && r.lbl.txt === IB.PIPE.LABEL && r.bar.h === IB.PIPE.BAR_H && r.bar.rad === px(IB.PIPE.BAR_RADIUS) &&
      r.segs.length === 3 && Math.abs(r.segs[0] / r.bar.w - 0.5) < 0.02 && Math.abs(r.segs[1] / r.bar.w - 0.3) < 0.02 && Math.abs(r.segs[2] / r.bar.w - 0.2) < 0.02, J([r.pipe, r.lbl, r.bar, r.segs]));
    check(at + "the counts " + IB.PIPE.COUNTS_FONT + " px: New 5 cyan, Talking 3 " + IB.PIPE.COUNT_TALKING + ", Won 2 " + IB.PIPE.COUNT_WON,
      J(r.counts) === J([["New 5", rgb(IB.PIPE.COUNT_NEW)], ["Talking 3", rgb(IB.PIPE.COUNT_TALKING)], ["Won 2", rgb(IB.PIPE.COUNT_WON)]]) && r.cfs.fs === px(IB.PIPE.COUNTS_FONT), J([r.counts, r.cfs.fs]));
    check(at + "the chips " + IB.CHIPS.join(", ") + ": faces " + L.CHIP.H + " px, hit 44; New pressed", r.chips.map(c => c.f.txt).join() === IB.CHIPS.join() &&
      r.chips.every(c => c.f.h === L.CHIP.H && c.hit.h >= 44) && r.chips[0].on === "true" && r.chips.slice(1).every(c => c.on === "false"), J(r.chips));
    const first = r.items[0] || {};
    check(at + "five New items, newest first, each inside the screen (card radius " + L.CARD.RADIUS + ")", r.items.length === 5 && r.items.map(i => i.id).join() === [1, 2, 3, 4, 5].map(ID).join() &&
      r.items.every(i => i.card.rad === px(L.CARD.RADIUS) && i.card.l >= 0 && i.card.r <= w), J(r.items.map(i => [i.id, i.card])));
    check(at + "an item: the " + IB.ITEM.ICON + " px icon (radius " + IB.ITEM.ICON_RADIUS + ", a " + IB.ITEM.SVG + " px drawing), the kind " + IB.ITEM.KIND_WEIGHT + " " + IB.ITEM.KIND_FONT + " px, the summary " + IB.ITEM.SUM_FONT + " px " + IB.ITEM.SUM_COLOR + ", the " + L.BADGE.H + " px pill",
      r.items.every(i => i.ico.w === IB.ITEM.ICON && i.ico.h === IB.ITEM.ICON && i.ico.rad === px(IB.ITEM.ICON_RADIUS) && i.svg.w === IB.ITEM.SVG && i.k.fs === px(IB.ITEM.KIND_FONT) && i.k.fw === String(IB.ITEM.KIND_WEIGHT) &&
        i.sum.fs === px(IB.ITEM.SUM_FONT) && i.sum.col === rgb(IB.ITEM.SUM_COLOR) && i.pill.h === L.BADGE.H && i.pillHit.h >= 44 && i.pillHit.w >= 44), J(r.items.map(i => [i.ico, i.k.fs, i.sum.fs, i.pill, i.pillHit])));
    check(at + "the board's first item: Message \u00b7 Ana P. \u00b7 12m, its words, a NEW pill (cyan on " + IB.PILLS.NEW.COLOR + "), the message icon's colours",
      first.k && first.k.txt === "Message" && first.meta === " \u00b7 Ana P. \u00b7 12m" && first.sum.txt === "Do you have openings next Friday for a small wrist piece?" && first.pill.txt === "NEW" &&
      first.pill.col === rgb(IB.PILLS.NEW.COLOR) && first.pill.bg === rgb(IB.PILLS.NEW.BG) && first.ico.bg === rgb(IB.ICONS.message.BG) && first.ico.col === rgb(IB.ICONS.message.COLOR), J(first));
    const byKind = k => r.items.find(i => i.kind === k) || {};
    check(at + "each kind's icon colours: I can help, Card lead (the board's), Reply and Tip (named deviations)",
      byKind("i_can_help").ico.bg === rgb(IB.ICONS.i_can_help.BG) && byKind("card_lead").ico.bg === rgb(IB.ICONS.card_lead.BG) && byKind("card_lead").ico.col === rgb(IB.ICONS.card_lead.COLOR) &&
      byKind("lead_reply").ico.bg === rgb("#1b2350") && byKind("tip").ico.bg === rgb("#2a2410") && byKind("i_can_help").meta === " \u00b7 Dion K. \u00b7 1h", J(r.items.map(i => [i.kind, i.ico.bg, i.ico.col, i.meta])));
    check(at + "a tap opens the source: the conversation, the card leads, the reply on Bluesky in a new tab, the wallet",
      first.href === "/inbox.html?with=" + LR3_ANA && byKind("card_lead").href === "/digital-cards.html#cardLeadsTitle" && byKind("lead_reply").href === "https://bsky.app/profile/did:plc:check/post/3lr3" &&
      byKind("lead_reply").target === "_blank" && byKind("tip").href === "/wallet.html" && first.target === null, J(r.items.map(i => [i.kind, i.href, i.target])));
    await ev("window.scrollTo(0,0),true"); await sleep(150);
    await pageChecks(at);
    await shot("inbound");

    // 2. the chips filter
    for (const [v, n, all] of [["talking", 3, "TALKING"], ["won", 2, "WON"], ["lost", 1, "LOST"], ["new", 5, "NEW"]]) {
      await tap('#lrInChips .lr-chip[data-v="' + v + '"]');
      await waitFor("document.querySelector('#lrInChips .lr-chip[data-v=" + v + "]').getAttribute('aria-pressed')==='true'&&[].every.call(document.querySelectorAll('#lrInList .lr-item'),function(c){return c.getAttribute('data-status')===" + J(v) + ";})&&document.querySelectorAll('#lrInList .lr-item').length===" + n);
      r = await ev(READ_IN);
      check(at + "the " + v + " chip: GET /api/inbound?status=" + v + ", " + n + " item" + (n === 1 ? "" : "s") + ", every pill " + all,
        LR3S.calls.indexOf("GET /api/inbound?status=" + v) !== -1 && r.items.length === n && r.items.every(i => i.pill.txt === all) && (r.chips.find(c => c.v === v) || {}).on === "true", J([LR3S.calls, r.items.map(i => i.pill.txt)]));
    }

    // 3. a tap opens the source (the conversation), then back
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-open'); await sleep(900);
    const went = await ev("location.pathname+location.search");
    check(at + "tapping the message opens its conversation", went === "/inbox.html?with=" + LR3_ANA, went);
    await open(cdp, origin, "agents/lead-radar.html#inbound", w, h, true);
    await waitFor("document.querySelectorAll('#lrInList .lr-item').length===5");

    // 4. the menu: Talking, Lost, back to New
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-pill');
    await waitFor("!document.querySelector('#lrInList .lr-item[data-item=\"" + ID(1) + "\"] .lr-menu').hidden", 20);
    at = "LR3 the menu at " + w + ": ";
    const menu = await ev("(function(){var c=document.querySelector('#lrInList .lr-item[data-item=\"" + ID(1) + "\"]'),m=c.querySelector('.lr-menu'),p=c.querySelector('.lr-pill'),r=m.getBoundingClientRect();" +
      "return {open:!m.hidden,exp:p.getAttribute('aria-expanded'),items:[].map.call(m.querySelectorAll('.lr-mi'),function(x){var b=x.getBoundingClientRect();return [x.textContent,Math.round(b.height)];}),r:Math.round(r.right),l:Math.round(r.left),focus:document.activeElement&&document.activeElement.className};})()");
    check(at + "the pill opens a small menu: Talking, Won, Lost (it is New), each 44 px, inside the screen, focus on the first",
      menu.open && menu.exp === "true" && J(menu.items) === J([["Talking", 44], ["Won", 44], ["Lost", 44]]) && menu.l >= 0 && menu.r <= w && menu.focus === "lr-mi", J(menu));
    await shot("inbound-menu");
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-mi[data-to="talking"]');
    await waitFor("document.querySelectorAll('#lrInList .lr-item').length===4");
    r = await ev(READ_IN);
    check(at + "Talking: POST /api/inbound/:id/status talking; it leaves New; the pipeline reads New 4, Talking 4",
      J(LR3S.moves) === J([{ id: ID(1), status: "talking" }]) && r.items.length === 4 && !r.items.some(i => i.id === ID(1)) && r.counts[0][0] === "New 4" && r.counts[1][0] === "Talking 4", J([LR3S.moves, r.counts]));
    await tap('#lrInChips .lr-chip[data-v="talking"]'); await waitFor("document.querySelectorAll('#lrInList .lr-item').length===4");
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-pill'); await sleep(200);
    const tMenu = await ev("[].map.call(document.querySelectorAll('#lrInList .lr-item[data-item=\"" + ID(1) + "\"] .lr-mi'),function(x){return x.textContent;})");
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-mi[data-to="lost"]'); await waitFor("document.querySelectorAll('#lrInList .lr-item').length===3");
    await tap('#lrInChips .lr-chip[data-v="lost"]'); await waitFor("document.querySelectorAll('#lrInList .lr-item').length===2");
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-pill'); await sleep(200);
    const lMenu = await ev("[].map.call(document.querySelectorAll('#lrInList .lr-item[data-item=\"" + ID(1) + "\"] .lr-mi'),function(x){return x.textContent;})");
    await tap('#lrInList .lr-item[data-item="' + ID(1) + '"] .lr-mi[data-to="new"]'); await waitFor("document.querySelectorAll('#lrInList .lr-item').length===1");
    r = await ev(READ_IN);
    check(at + "Lost, then Back to New: each saved; the menus offer the other three (Back to New once it has left New); the pipeline is New 5 again",
      J(LR3S.moves.map(x => x.status)) === J(["talking", "lost", "new"]) && J(tMenu) === J(["Back to New", "Won", "Lost"]) && J(lMenu) === J(["Back to New", "Talking", "Won"]) && r.counts[0][0] === "New 5", J([LR3S.moves, tMenu, lMenu, r.counts]));
    await ev("(function(){document.querySelector('.lr-pill').click();return true;})()"); await sleep(150);
    await ev("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true})),true"); await sleep(150);
    check(at + "Escape closes the menu and gives focus back to its pill", await ev("!document.querySelector('.lr-menu:not([hidden])')&&document.activeElement&&document.activeElement.classList.contains('lr-pill')") === true);

    // 5. Won: Add to my customers, once
    await tap('#lrInChips .lr-chip[data-v="won"]'); await waitFor("document.querySelectorAll('#lrInList .lr-item').length===2");
    at = "LR3 Won at " + w + ": ";
    r = await ev(READ_IN);
    check(at + "each Won item offers \"Add to my customers\" (a 44 px button), the sale \"Bought: Aftercare Kit \u00b7 40 BFC\" with a WON pill (gold on " + IB.PILLS.WON.COLOR + ")",
      r.items.length === 2 && r.items.every(i => i.add === "Add to my customers") && (r.items.find(i => i.kind === "sale") || {}).sum.txt === "Bought: Aftercare Kit \u00b7 40 BFC" &&
      r.items.every(i => i.pill.txt === "WON" && i.pill.bg === rgb(IB.PILLS.WON.BG) && i.pill.col === rgb(IB.PILLS.WON.COLOR)), J(r.items.map(i => [i.add, i.sum.txt, i.pill])));
    await tap('#lrInList .lr-item[data-item="' + ID(9) + '"] [data-act="customer"]');
    await waitFor("!!document.querySelector('#lrInList .lr-item[data-item=\"" + ID(9) + "\"] .lr-added')");
    r = await ev(READ_IN);
    const sale = r.items.find(i => i.id === ID(9)) || {};
    check(at + "Add to my customers: POST /api/inbound/:id/customer once; the item now says \"Added to your customers\" and offers no second add",
      J(LR3S.customers) === J([ID(9)]) && sale.added === "Added to your customers" && sale.add === null && LR3S.calls.filter(c => /\/customer$/.test(c)).length === 1, J([LR3S.customers, sale]));
    await ev("(function(){var e=document.querySelector('#lrInList .lr-item[data-item=\"" + ID(9) + "\"]');e.scrollIntoView({block:'center'});return true;})()"); await sleep(200);
    await pageChecks(at);
    await shot("inbound-won-customer");

    // 6. the storefront: a member
    LR3S.messages = []; LR3S.calls = [];
    await open(cdp, origin, "seller.html?u=ana", w, h, true);
    await waitFor("!!document.getElementById('sfMessage')&&!!document.getElementById('sfFollow')");
    at = "LR3 storefront (a member) at " + w + ": ";
    const sf = await ev("(function(){var b=document.getElementById('sfMessage'),f=document.getElementById('sfFollow');if(!b)return null;var r=b.getBoundingClientRect();return {text:b.textContent,hidden:b.hidden,w:Math.round(r.width),h:Math.round(r.height),l:Math.round(r.left),r:Math.round(r.right),beforeFollow:!!f&&b.nextElementSibling===f};})()");
    check(at + "a Message button, 44 px or more, inside the screen, just before Follow", !!sf && sf.text === "Message" && !sf.hidden && sf.h >= 44 && sf.w >= 44 && sf.l >= 0 && sf.r <= w && sf.beforeFollow, J(sf));
    await pageChecks(at);
    await ev("(function(){var b=document.getElementById('sfMessage');b.scrollIntoView({block:'center'});return true;})()"); await sleep(200);
    await shot("storefront-message");   // the button beside Follow
    await tap("#sfMessage");
    await waitFor("!!document.getElementById('sfDlgBody')");
    await ev("(function(){var t=document.getElementById('sfDlgBody');t.value='Hi Ana, do you have time for a small wrist piece next Friday?';return true;})()");
    const dlg = await ev("(function(){var d=document.querySelector('#sfDlg .sf-dlg'),r=d.getBoundingClientRect(),t=document.getElementById('sfDlgBody');return {title:(document.getElementById('sfDlgTitle')||{}).textContent,l:Math.round(r.left),r:Math.round(r.right),fs:getComputedStyle(t).fontSize,focus:document.activeElement&&document.activeElement.id,btns:[].map.call(d.querySelectorAll('.sf-dlg-acts button'),function(x){return [x.textContent,Math.round(x.getBoundingClientRect().height)];})};})()");
    check(at + "it opens a writing box: \"Message Ana's Ink\", 16 px type, focus in the box, Send and Cancel 44 px, inside the screen",
      dlg.title === "Message Ana's Ink" && dlg.fs === "16px" && dlg.focus === "sfDlgBody" && J(dlg.btns) === J([["Send", 44], ["Cancel", 44]]) && dlg.l >= 0 && dlg.r <= w, J(dlg));
    await pageChecks(at + "(the box open) ", { cover: true });
    await tap("#sfDlgSend"); await sleep(1000);
    const sent = await ev("location.pathname+location.search");
    check(at + "Send: one POST /api/messages to the seller with the words, then the conversation opens",
      J(LR3S.messages) === J([{ receiver_id: LR3_ANA, content: "Hi Ana, do you have time for a small wrist piece next Friday?" }]) && sent === "/inbox.html?with=" + LR3_ANA, J([LR3S.messages, sent]));

    // 7. your own storefront
    await open(cdp, origin, "seller.html?u=rose", w, h, true);
    await waitFor("!!document.getElementById('sfFollow')&&document.getElementById('sfFollow').hidden");
    at = "LR3 your own storefront at " + w + ": ";
    const own = await ev("({msg:!!document.getElementById('sfMessage')&&!document.getElementById('sfMessage').hidden,follow:!document.getElementById('sfFollow').hidden})");
    check(at + "no Message button (and no Follow)", own.msg === false && own.follow === false, J(own));

    // 8. a free account: the members panel, nothing sent
    await cdp.send("Page.navigate", { url: "about:blank" }); await sleep(300);
    LR3S.member = false; LR3S.messages = [];
    await open(cdp, origin, "seller.html?u=ana", w, h, true);
    await waitFor("!!document.getElementById('sfMessage')");
    await sleep(500);
    await tap("#sfMessage");
    await waitFor("!!document.getElementById('bf-members-panel')", 30);
    at = "LR3 storefront (a free account) at " + w + ": ";
    const fr = await ev("({panel:!!document.getElementById('bf-members-panel'),box:!!document.getElementById('sfDlgBody')})");
    check(at + "Message opens the members panel, no writing box, and nothing is sent", fr.panel && !fr.box && LR3S.messages.length === 0, J([fr, LR3S.messages]));
    await pageChecks(at, { cover: true });
    LR3S.member = true;

    // 9. signed out: the sign-in prompt, coming back here
    await ev("(function(){try{sessionStorage.setItem('phone_check_out','1');localStorage.removeItem('bf_token');localStorage.removeItem('bf_user');localStorage.removeItem('bf_return_to');}catch(e){}return true;})()");
    LR3S.messages = [];
    await open(cdp, origin, "seller.html?u=ana", w, h, true);
    await waitFor("!!document.getElementById('sfMessage')");
    at = "LR3 storefront (signed out) at " + w + ": ";
    await tap("#sfMessage");
    await waitFor("!!document.getElementById('sfDlgSignIn')");
    const so = await ev("(function(){var a=document.getElementById('sfDlgSignIn');return {title:(document.getElementById('sfDlgTitle')||{}).textContent,href:a&&a.getAttribute('href'),h:a?Math.round(a.getBoundingClientRect().height):0};})()");
    check(at + "Message shows \"Sign in to message Ana's Ink\" with Sign in (/app.html, 44 px)", so.title === "Sign in to message Ana's Ink" && so.href === "/app.html" && so.h >= 44, J(so));
    await pageChecks(at, { cover: true });
    await ev("(function(){var a=document.getElementById('sfDlgSignIn');a.addEventListener('click',function(e){e.preventDefault();});a.click();return true;})()"); await sleep(150);
    const back = await ev("localStorage.getItem('bf_return_to')");
    check(at + "Sign in remembers this storefront to come back to, and nothing is sent", back === "/seller.html?u=ana" && LR3S.messages.length === 0, J([back, LR3S.messages]));
    await ev("(function(){try{sessionStorage.removeItem('phone_check_out');localStorage.removeItem('bf_return_to');}catch(e){}return true;})()");
  }

  // 10. NAMED (Nov 24 2026, LR-3B): the storefront at 1440 with a real seller (Ana's Ink, the member signed in), so the Message
  // button is drawn on the desktop too. Animations paused, every element's box against the merged baselines in PHONE_OUT
  // (key "seller.html?u=ana"), as every other 1440 page is. PHONE_LR3_RECORD=<file> writes the recording there instead (the
  // baseline was recorded from frontend f73aec1, before the button, and the proof is Downloads\phone1\lr3b-desktop-proof.json).
  if (process.env.PHONE_LR3_DESK !== "0") {
    LR3S.member = true;
    const KEY = "seller.html?u=ana";
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: PAUSE }).then(async ({ identifier }) => {
      await open(cdp, origin, KEY, DESK[0], DESK[1], false);
      for (let i = 0; i < 40; i++) { if (await ev("!!document.getElementById('sfFollow')&&!document.getElementById('sfFollow').hidden")) break; await sleep(100); }
      await ev("scrollTo(0,0),true");
      const b = await ev(BOXES);
      const sf = await ev("(function(){var b=document.getElementById('sfMessage'),f=document.getElementById('sfFollow');if(!b||!f)return {msg:!!b,follow:!!f};var r=b.getBoundingClientRect(),q=f.getBoundingClientRect();return {msg:true,text:b.textContent,hidden:b.hidden,w:Math.round(r.width),h:Math.round(r.height),l:Math.round(r.left),fr:Math.round(q.left),sameRow:Math.abs(r.top-q.top)<2,beforeFollow:!!(b.compareDocumentPosition(f)&Node.DOCUMENT_POSITION_FOLLOWING)};})()");
      await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
      if (process.env.PHONE_LR3_RECORD) {
        fs.writeFileSync(process.env.PHONE_LR3_RECORD, J({ [KEY]: b }));
        console.log("  recorded " + KEY + " at 1440: " + b.list.length + " elements, Message " + J(sf) + " -> " + process.env.PHONE_LR3_RECORD);
        return;
      }
      check("LR3 storefront at 1440 (a real seller, a member): Message is drawn just before Follow, on its row, at least 44 px tall",
        sf.msg && sf.text === "Message" && !sf.hidden && sf.h >= 44 && sf.beforeFollow && sf.sameRow && sf.l < sf.fr, J(sf));
      const base = {};
      fs.readdirSync(OUT).filter(x => /^desktop-baseline-.*\.json$/.test(x)).forEach(x => Object.assign(base, JSON.parse(fs.readFileSync(path.join(OUT, x), "utf8"))));
      if (!base[KEY]) check("LR3 storefront at 1440: a baseline for " + KEY + " is in " + OUT, false, "none");
      // bf-support.js names its two amount inputs "sup" + Math.random() (six characters), so the id changes with how many draws
      // ran first; those two are matched by their box, the random part of the id masked in both.
      else { const mask = x => ({ w: x.w, h: x.h, list: x.list.map(e => [String(e[0]).replace(/^input\|sup[a-z0-9]{6}([AN])\|/, "input|sup*$1|"), e[1], e[2]]) }); desktopCompare(KEY, mask(base[KEY]), mask(b)); }
    });
  }
}

/* ══ LR-4 (Nov 25 2026): PHONE_LR4=1 ═════════════════════════════════════════════════════════════════════
   NAMED (Nov 25 2026, LR-4): Get found at PHONE_LR4_WIDTHS (default 360, 390, 430), fixtures only: no request leaves the
   browser. GET /api/leads/found is lib/foundScore.js compute over the fixture's facts (Rose's posts are P2-3's lib/posts.js over
   P23S.db, so the Fix's PATCH is the real editPost); GET and PUT /api/me/google answer as lib/getFoundRoutes.js does. Measured
   against scripts/designSpec.js LEADS.FOUND (LeadsFound): the ring, the title and line, each row's mark, words and button, gold
   first. Each action goes where it should (Add to Edit profile at the bio, the profile link, Fix's in-page confirm and its
   PATCH, Open Fingerprint, Connect, a listing's Fix to Edit Listing). Settings, Privacy: the switch, on by default, saved,
   and a free account's line. /@rose and /listing/spring-cake are served the way the backend serves them (lib/publicPages.js
   over the frontend's own seller.html and listing.html) and are compared, box by box, with seller.html?u=rose and
   listing.html?id=... (the page as before), with the new head present. privacy.html and music-popout.html scroll no
   sideways. Edit post's audience (Public / Followers), Followers to Public refused without a confirmed email (with Resend
   email), then saved. Four screenshots at 390 x 844 (DPR 2) and the two served heads as text, to PHONE_LR4_OUT. */
const LR4 = process.env.PHONE_LR4 === "1";
const LR4_WIDTHS = String(process.env.PHONE_LR4_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const LR4_OUT = process.env.PHONE_LR4_OUT || path.join(os.homedir(), "Downloads", "lr4");
const LR4_LISTING = uid(5000), LR4_LISTING2 = uid(5001);
// NAMED (Nov 25 2026, LR-4B): safetyDelay holds back /scripts/bf-safety.js, sellerDelay the seller's data (ms; step 7b)
const LR4S = { member: true, allDone: false, google: null, puts: [], calls: [], patches: [], resends: 0, safetyDelay: 0, sellerDelay: 0 };
const LR4_PP = () => require("../lib/publicPages");
function lr4Facts() {
  const FS = require("../lib/foundScore");
  const posts = (P23S.db ? P23S.db.t.posts : []).filter(x => x.author_id === ROSE.id && x.status === "published" && x.audience === "public")
    .map(x => ({ id: x.id, body: x.body, search_visible: x.search_visible === true }));
  const done = LR4S.allDone;
  return FS.compute({
    profile: { username: "rose", bio: done ? "We bake bread and cakes every morning on Maple Street." : "", place_city: done ? "Portland" : null },
    profileIndexable: LR4S.google !== false, profileWhy: LR4S.google === false ? "switch_off" : null,
    listings: [{ id: LR4_LISTING, title: "Spring cake", description: "A light sponge with lemon curd.", category_slug: "food", media: [{ url: "https://cdn.example.com/cake.png" }], indexable: LR4S.google !== false }],
    posts: posts,
    connections: { bluesky: true, youtube: !done, tiktok: !done, instagram: !done, facebook: !done },
    fingerprint: { categories: ["food"], place_city: "Portland", reach: "city", keywords: ["bread", "cakes", "sourdough", "bakery", "pastry"] }
  });
}
function lr4Api(method, u, request) {
  const p = u.pathname;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (/^\/api\/(leads\/found|me\/google|auth\/resend-verification)/.test(p) || (/^\/api\/posts\//.test(p) && method === "PATCH")) LR4S.calls.push(method + " " + p);
  const panel = require("../lib/membership").membersPanelFromCode();
  if (p === "/api/auth/me") {
    const verified = !!(P23S.db && (P23S.db.t.users.find(x => x.id === ROSE.id) || {}).email_verified_at);
    return { user: Object.assign({}, ROSE, { email_verified_at: verified ? ago(24) : null }),
      access: LR4S.member ? { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: verified, members_panel: panel }
        : { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: verified, members_panel: panel },
      subscription: null, profile: { username: "rose" } };
  }
  if ((p === "/api/leads/found" || p === "/api/me/google") && !LR4S.member) return { __status: 402, __body: { error: "Get found is for members.", code: "members_only", members_panel: panel } };
  if (p === "/api/leads/found") return lr4Facts();
  if (p === "/api/me/google" && method === "GET") return { show_in_google: LR4S.google !== false, indexable: LR4S.google !== false, why: LR4S.google === false ? "switch_off" : null, profile_url: "https://bizforceai.net/@rose" };
  if (p === "/api/me/google" && method === "PUT") {
    LR4S.puts.push(b);
    if (typeof b.show_in_google !== "boolean") return { __status: 400, __body: { error: "Show my profile and listings in Google is on or off.", field: "show_in_google" } };
    LR4S.google = b.show_in_google;
    const M = require("../lib/getFoundRoutes").SWITCH_MESSAGES;
    return { saved: true, show_in_google: b.show_in_google, message: b.show_in_google ? M.saved_on : M.saved_off };
  }
  if (p === "/api/auth/resend-verification") { LR4S.resends++; return { sent: true, message: "We sent you a new link." }; }
  if (p === "/api/leads" && method === "GET") return { leads: [], stats: { new_this_week: 0, replied: 0, won: 0 }, sources_on: { bizforce: true, bluesky: true, youtube: false, threads: false }, weaker_hidden: 0 };
  if (p === "/api/leads/summary") return { new_this_week: 0 };
  if (p === "/api/leads/fingerprint" && method === "GET") return { fingerprint: { categories: ["food"], place_city: "Portland", place_region: "Oregon", reach: "city", keywords: ["bread", "cakes", "sourdough", "bakery", "pastry"], sources: { bizforce: true, bluesky: true, youtube: false, threads: false } }, categories: P33_CATS, threads: { state: "none" } };
  if (p === "/api/inbound/summary") return { counts: { new: 0, talking: 0, won: 0, lost: 0 } };
  if (p === "/api/bfp/seller/rose") { const v = { seller: { user_id: ROSE.id, username: "rose", display_name: "Rose", tagline: "Maple Street Bakery", avatar_url: null }, products: [], services: [], support_links: [] };
    return LR4S.sellerDelay ? new Promise(r => setTimeout(() => r(v), LR4S.sellerDelay)) : v; }   // NAMED (Nov 25 2026, LR-4B): may be held back (step 7b)
  if (p === "/api/marketplace/listings/" + LR4_LISTING || p === "/api/marketplace/listings/spring-cake") return { listing: lr4ListingRow(), seller: { user_id: ROSE.id, username: "rose", display_name: "Rose" } };
  return undefined;
}
function lr4ListingRow() {
  return { id: LR4_LISTING, slug: "spring-cake", title: "Spring cake", description: "A light sponge with lemon curd.", status: "active", listing_kind: "product", price_bfc: 40, price_usd: null,
    category_slug: null, category: null, media: [{ url: P21_IMG[0], type: "image/png" }], seller_id: ROSE.id, created_at: ago(48) };
}
/* The pages the backend serves (lib/getFoundRoutes.js loadProfileView / loadListingView shapes), over the fixture's rows. */
function lr4ProfileView() {
  const PP = LR4_PP();
  return { profile: { user_id: ROSE.id, username: "rose", display_name: "Rose", bio: "We bake bread and cakes every morning on Maple Street.", avatar_url: null, banner_url: null,
    place_city: "Portland", place_region: "Oregon", place_country: "US", show_products: true },
    business: { business_name: "Maple Street Bakery" }, listings: [{ id: LR4_LISTING, slug: "spring-cake", title: "Spring cake", description: "A light sponge with lemon curd." }],
    sameAs: PP.sameAsFrom({ bluesky: "rose.bsky.social" }), robots: LR4S.google === false ? PP.NOINDEX : PP.INDEX };
}
function lr4ListingView() {
  const PP = LR4_PP(), l = lr4ListingRow();
  return { listing: Object.assign({}, l, { media: [{ url: "https://cdn.example.com/spring-cake.png" }] }), seller: { username: "rose", display_name: "Rose" }, categoryName: "Food & drink",
    robots: LR4S.google === false ? PP.NOINDEX : PP.INDEX };
}
function lr4Page(p) {
  const PP = LR4_PP();
  if (/^\/@rose$/.test(p)) return PP.renderProfilePage(lr4ProfileView());
  if (/^\/listing\/spring-cake$/.test(p)) return PP.renderListingPage(lr4ListingView());
  if (/^\/@[^/]+$/.test(p)) return PP.renderProfilePage(null);
  if (/^\/listing\/[^/]+$/.test(p)) return PP.renderListingPage(null);
  return null;
}
const lr4Head = html => html.slice(html.indexOf("<head>"), html.indexOf("</head>") + "</head>".length);
async function lr4Run(cdp, origin) {
  fs.mkdirSync(LR4_OUT, { recursive: true });
  console.log("browserCheckPhone LR-4 (Get found: the board, each action, the Fix confirm; the Google switch; /@handle and /listing/:id as before with the new head; privacy and music-popout; Edit post's audience) at " + LR4_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT = { 360: 780, 390: 844, 430: 932 };
  const LD = require("./designSpec").LEADS, FD = LD.FOUND;
  const ALLOW = /^(div|section|aside)[#.](bf-safety|bf-safety-backdrop|bfp-dialog|bfp-dialog-backdrop|bf-members-panel)[ .]/;
  const pageChecks = async (at, opts) => {
    const m = await ev(MEASURE);
    check(at + "no horizontal scroll", !m.hscroll, J(m.wide));
    check(at + "no text cut off", m.clipped.length === 0, J(m.clipped));
    check(at + "every tap target is at least 44 x 44", m.smallCount === 0, m.smallCount + " " + J(m.small));
    const ok = x => !!(opts && opts.cover) && ALLOW.test(x);
    const deco = m.deco.filter(x => !ok(x));
    check(at + "decoration is under the text", deco.length === 0, J(deco));
    const over = m.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar) /.test(x) && !ok(x));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.cover ? " (the dialog is meant to cover the page)" : ""), over.length === 0, J(over));
    return m;
  };
  const BOX = "function bx(e){if(!e)return null;var r=e.getBoundingClientRect(),c=getComputedStyle(e);return {w:Math.round(r.width*10)/10,h:Math.round(r.height),l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),rad:c.borderTopLeftRadius,pad:c.padding,fs:c.fontSize,fw:c.fontWeight,lh:c.lineHeight,bg:c.backgroundColor,col:c.color,bc:c.borderTopColor,bw:c.borderTopWidth,txt:(e.innerText||'').replace(/\\s+/g,' ').trim()};}";
  const READ_GF = "(function(){" + BOX + "var q=function(s){return document.querySelector(s);},qa=function(s){return [].slice.call(document.querySelectorAll(s));};var arc=q('#lrRingArc');" +
    "return {tabOn:(q('.lr-tb[aria-selected=true] .lr-tbf')||{}).textContent,tabs:qa('.lr-tb .lr-tbf').map(function(t){return t.textContent;}),panel:!!q('#lrGf')&&!q('#lrGf').hidden," +
    "ring:bx(q('#lrRing')),dash:arc&&arc.getAttribute('stroke-dasharray'),arcOn:arc&&arc.getAttribute('visibility'),arcCol:arc&&arc.getAttribute('stroke'),num:(q('#lrRingNum')||{}).textContent,label:q('#lrRing')&&q('#lrRing').getAttribute('aria-label')," +
    "title:bx(q('.lr-gf-t')),line:bx(q('.lr-gf-s')),top:bx(q('.lr-gf-top')),msg:q('#lrGfMsg')&&!q('#lrGfMsg').hidden?q('#lrGfMsg').textContent:null," +
    "rows:qa('#lrGfList .lr-gfi').map(function(e){var a=e.querySelector('.lr-gfx'),btn=e.querySelector('.lr-btn'),f=btn&&btn.querySelector('.lr-btnf');return {key:e.getAttribute('data-key'),status:(e.className.match(/is-(todo|done|waiting)/)||[])[1],row:bx(e),mark:bx(e.querySelector('.lr-gfm')),markTxt:(e.querySelector('.lr-gfm')||{}).textContent," +
    "t:bx(e.querySelector('.lr-gft')),d:bx(e.querySelector('.lr-gfd')),href:a&&a.tagName==='A'?a.getAttribute('href'):null,linkH:a&&a.tagName==='A'?Math.round(a.getBoundingClientRect().height):null," +
    "btn:btn?{txt:btn.textContent.trim(),hit:bx(btn),face:bx(f),href:btn.getAttribute('href'),gf:btn.getAttribute('data-gf')}:null};}),confirm:bx(q('#lrGfConfirm'))};})()";
  const tap = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(!e)return false;e.scrollIntoView({block:'center'});e.click();return true;})()");
  const waitFor = async (expr, n) => { for (let i = 0; i < (n || 40); i++) { try { if (await ev(expr)) return true; } catch (e) { /* navigating */ } await sleep(100); } return false; };
  const px = n => n + "px";
  const rgb = hex => { const v = parseInt(hex.slice(1), 16); return "rgb(" + (v >> 16) + ", " + ((v >> 8) & 255) + ", " + (v & 255) + ")"; };
  const sw = () => ev("({sw:document.documentElement.scrollWidth,bw:document.body?document.body.scrollWidth:0,iw:window.innerWidth})");
  const PAGE_HEAD = "(function(){var m=function(s){var e=document.querySelector(s);return e?(e.getAttribute('content')||e.getAttribute('href')):null;};var ld=document.querySelector('script[type=\"application/ld+json\"]');var t=null;try{t=ld?JSON.parse(ld.textContent)['@type']:null;}catch(e){t='bad';}" +
    "return {title:document.title,robots:m('meta[name=robots]'),canonical:m('link[rel=canonical]'),og:m('meta[property=\"og:title\"]'),ogImage:m('meta[property=\"og:image\"]'),ld:t,noscript:document.querySelectorAll('body > noscript').length};})()";

  for (const w of LR4_WIDTHS) {
    const h = HT[w] || 844;
    const shot = async name => { if (w === 390) { const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(LR4_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
    Object.assign(P23S, await p23World(false));
    P23S.db.t.posts.filter(x => x.author_id === ROSE.id).forEach(x => { x.search_visible = false; });
    Object.assign(LR4S, { member: true, allDone: false, google: null, puts: [], calls: [], patches: [], resends: 0 });

    // 1. LeadsFound, a member
    await open(cdp, origin, "agents/lead-radar.html#found", w, h, true);
    await waitFor("document.querySelectorAll('#lrGfList .lr-gfi').length>0");
    let at = "LR4 Get found at " + w + ": ";
    let r = await ev(READ_GF);
    const fx = lr4Facts();
    check(at + "the four tabs " + LD.TABS.ITEMS.join(", ") + ", Get found chosen and shown; one GET /api/leads/found",
      J(r.tabs) === J(LD.TABS.ITEMS) && r.tabOn === "Get found" && r.panel && LR4S.calls.filter(c => c === "GET /api/leads/found").length >= 1, J([r.tabs, r.tabOn, LR4S.calls]));
    check(at + "the ring: " + FD.RING.SIZE + " px, gold arc, the score " + fx.score + " (dash " + Math.round(251.33 * fx.score / 100) + " of 252), \"Found score " + fx.score + " of 100\"",
      r.ring.w === FD.RING.SIZE && r.ring.h === FD.RING.SIZE && r.num === String(fx.score) && r.dash === Math.round(251.33 * fx.score / 100) + " 252" && r.arcOn === "visible" && r.arcCol === FD.RING.ARC && r.label === "Found score " + fx.score + " of 100", J([r.ring, r.num, r.dash, r.label]));
    check(at + "\"" + FD.TOP.TITLE + "\" " + FD.TOP.TITLE_WEIGHT + " " + FD.TOP.TITLE_FONT + " px and the board's line " + FD.TOP.TEXT_FONT + " px " + FD.TOP.TEXT_COLOR + ", beside the ring, inside the screen",
      r.title.txt === FD.TOP.TITLE && r.title.fs === px(FD.TOP.TITLE_FONT) && r.title.fw === String(FD.TOP.TITLE_WEIGHT) && r.line.txt === FD.TOP.TEXT && r.line.fs === px(FD.TOP.TEXT_FONT) && r.line.col === rgb(FD.TOP.TEXT_COLOR) &&
      r.top.l >= 0 && r.top.r <= w && r.title.l >= r.ring.r, J([r.title, r.line, r.top]));
    check(at + "the rows in the server's order, the gold to-do ones first, then done, then the waiting row",
      J(r.rows.map(x => x.key)) === J(fx.items.map(x => x.key)) && J(r.rows.map(x => x.status)) === J(fx.items.map(x => x.status)) && r.rows[0].status === "todo" && r.rows[r.rows.length - 1].status === "waiting", J(r.rows.map(x => [x.key, x.status])));
    const R0 = r.rows, R = k => R0.find(x => x.key === k) || {};
    check(at + "each row: a " + FD.ROW.MARK + " px mark (to do \"!\" " + FD.ROW.TODO + ", done a tick " + FD.ROW.DONE + ", waiting dots " + FD.ROW.WAITING + "), the title " + FD.ROW.TITLE_WEIGHT + " " + FD.ROW.TITLE_FONT + " px, the line " + FD.ROW.SUB_FONT + " px, a " + FD.ROW.LINE + " rule, padded " + FD.ROW.PAD,
      r.rows.every(x => x.mark.w === FD.ROW.MARK && x.mark.h === FD.ROW.MARK && x.mark.rad === px(FD.ROW.MARK_RADIUS) && x.mark.col === rgb(FD.ROW[x.status.toUpperCase()]) &&
        x.markTxt === { todo: "!", done: "✓", waiting: "…" }[x.status] && x.t.fs === px(FD.ROW.TITLE_FONT) && x.t.fw === String(FD.ROW.TITLE_WEIGHT) && x.d.fs === px(FD.ROW.SUB_FONT) &&
        x.row.pad === FD.ROW.PAD.split(" ").map(v => v === "0" ? "0px" : v).join(" ") && x.row.l >= 0 && x.row.r <= w), J(r.rows.map(x => [x.key, x.mark, x.markTxt, x.t.fs, x.d.fs, x.row.pad])));
    check(at + "the board's words: \"Add your city and a short bio\" (Add), the profile's address (a link to /@rose), \"Posts shown in Google\" (Fix), \"Bluesky connected\", and \"" + FD.WAITING_TITLE + "\" \"" + FD.DETAILS.waiting + "\"",
      R("basics").t.txt === FD.TITLES.basics && R("basics").d.txt === FD.DETAILS.basics && R("basics").btn.txt === "Add" && R("profile").d.txt === "bizforceai.net/@rose with your name, city and work" && R("profile").href === "/@rose" &&
      R("posts").t.txt === FD.TITLES.posts && R("posts").btn.txt === "Fix" && R("connected").t.txt === "Bluesky connected" && R("waiting").t.txt === FD.WAITING_TITLE && R("waiting").d.txt === FD.DETAILS.waiting,
      J(r.rows.map(x => [x.key, x.t && x.t.txt, x.d && x.d.txt, x.btn && x.btn.txt])));
    check(at + "every button's face is " + FD.ROW.BUTTON_H + " px inside a 44 px target, and the profile link is 44 px tall",
      r.rows.filter(x => x.btn).every(x => x.btn.face.h === FD.ROW.BUTTON_H && x.btn.hit.h >= 44 && x.btn.hit.w >= 44 && x.btn.hit.r <= w) && R("profile").linkH >= 44, J(r.rows.filter(x => x.btn).map(x => [x.key, x.btn.face, x.btn.hit])));
    await ev("window.scrollTo(0,0),true"); await sleep(150);
    await pageChecks(at);
    await shot("get-found");

    // 2. Fix for posts: the confirm, Cancel, then Turn on (one PATCH with the post's own text and search_visible true)
    at = "LR4 the Fix confirm at " + w + ": ";
    await tap('#lrGfList .lr-gfi[data-key="posts"] [data-gf="posts"]');
    await waitFor("!!document.getElementById('lrGfConfirm')", 20);
    let cf = await ev("(function(){var c=document.getElementById('lrGfConfirm');if(!c)return null;var b=[].map.call(c.querySelectorAll('button'),function(x){return [x.textContent.trim(),Math.round(x.getBoundingClientRect().height),x.getAttribute('data-gf')];});return {t:(document.getElementById('lrGfConfirmT')||{}).textContent,b:b,focus:document.activeElement&&document.activeElement.getAttribute('data-gf')};})()");
    check(at + "Fix asks first: \"Turn on Show in Google for 1 post?\", Turn on and Cancel 44 px, focus on Turn on; nothing sent yet",
      !!cf && cf.t === "Turn on Show in Google for 1 post?" && J(cf.b.map(x => x[0])) === J(["Turn on", "Cancel"]) && cf.b.every(x => x[1] >= 44) && cf.focus === "posts-yes" && LR4S.calls.filter(c => /^PATCH/.test(c)).length === 0, J([cf, LR4S.calls]));
    await pageChecks(at);
    await tap('[data-gf="posts-no"]'); await sleep(200);
    check(at + "Cancel closes it, sends nothing, and gives focus back to Fix", await ev("!document.getElementById('lrGfConfirm')&&document.activeElement&&document.activeElement.getAttribute('data-gf')==='posts'") === true && LR4S.calls.filter(c => /^PATCH/.test(c)).length === 0);
    await tap('#lrGfList .lr-gfi[data-key="posts"] [data-gf="posts"]'); await waitFor("!!document.getElementById('lrGfConfirm')", 20);
    await tap('[data-gf="posts-yes"]');
    await waitFor("(function(){var e=document.querySelector('#lrGfList .lr-gfi[data-key=posts]');return !!e&&/is-done/.test(e.className);})()", 60);
    r = await ev(READ_GF);
    const own = P23S.db.t.posts.find(x => x.id === P23_POST.own) || {};
    check(at + "Turn on: one PATCH /api/posts/:id (search_visible true, the text unchanged), stored; the list is read again and Posts is done; the score rises by 15",
      LR4S.calls.filter(c => c === "PATCH /api/posts/" + P23_POST.own).length === 1 && own.search_visible === true && own.body === "Sourdough, second bake of the morning." && R("posts").status === "todo" &&
      (r.rows.find(x => x.key === "posts") || {}).status === "done" && Number(r.num) === fx.score + 15, J([LR4S.calls, own.search_visible, r.num]));

    // 3. each action goes where it should
    at = "LR4 the actions at " + w + ": ";
    const LRP = await ev("[].map.call(document.querySelectorAll('#lrGfList .lr-gfi'),function(e){var b=e.querySelector('.lr-btn');return [e.getAttribute('data-key'),b?(b.getAttribute('href')||b.getAttribute('data-gf')):null];})");
    check(at + "Add (bio) opens /profile.html#edit-bio, Connect /agents/social.html; a done profile links to /@rose",
      R("basics").btn.href === "/profile.html#edit-bio" && (fx.items.find(x => x.key === "connected").status === "done" || R("connected").btn.href === "/agents/social.html") && R("profile").href === "/@rose", J([R("basics").btn, LRP]));
    // the page's own focus() on the bio box is recorded when it is called (headless Chrome sends no focus events to an unfocused window, and the run's after-load Guide-tab probe may move focus later)
    const { identifier: bioWatch } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "(function(){var f=HTMLElement.prototype.focus;HTMLElement.prototype.focus=function(){if(this.id==='bioInput')window.__bioFocused=true;return f.apply(this,arguments);};})();" });
    await open(cdp, origin, "profile.html#edit-bio", w, h, true);
    const bio = await waitFor("window.__bioFocused===true&&document.body.classList.contains('edit-mode')&&document.getElementById('bioInput').offsetParent!==null", 120);
    await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: bioWatch });
    check(at + "Add lands in Edit profile: edit mode on, the bio box shown and given focus", bio, J(await ev("({hash:location.hash,focused:window.__bioFocused===true,edit:document.body.classList.contains('edit-mode'),vis:!!document.getElementById('bioInput')&&document.getElementById('bioInput').offsetParent!==null})")));
    await open(cdp, origin, "marketplace.html?edit=" + LR4_LISTING, w, h, true);
    const ed = await waitFor("document.getElementById('listingModal').classList.contains('open')&&document.getElementById('modalTitle').textContent==='Edit Listing'", 60);
    check(at + "a listing's Fix (marketplace.html?edit=<id>) opens Edit Listing for that listing", ed && (await ev("document.getElementById('fTitle').value")) === "Spring cake", await ev("({open:document.getElementById('listingModal').className,t:document.getElementById('fTitle').value})"));
    await open(cdp, origin, "agents/lead-radar.html#found", w, h, true);
    await waitFor("document.querySelectorAll('#lrGfList .lr-gfi').length>0");
    await ev("(function(){var b=document.querySelector('#lrGfList [data-gf=\"fingerprint\"]');if(b){b.click();}return true;})()"); await sleep(400);
    const fp = await ev("({tab:(document.querySelector('.lr-tb[aria-selected=true] .lr-tbf')||{}).textContent,shown:!!document.getElementById('lrFp')&&!document.getElementById('lrFp').hidden})");
    // the Fingerprint is complete in the fixture, so its row is done and carries no button; a Fingerprint to do opens the tab (checkGetFound J4, checkDesignFidelity)
    check(at + "a complete Fingerprint is done (no button)", (fx.items.find(x => x.key === "fingerprint") || {}).status === "done" && !R("fingerprint").btn, J(fp));

    // 4. everything done: 100
    LR4S.allDone = true;
    P23S.db.t.posts.filter(x => x.author_id === ROSE.id).forEach(x => { x.search_visible = true; });
    await open(cdp, origin, "agents/lead-radar.html#found", w, h, true);
    await waitFor("document.getElementById('lrRingNum')&&document.getElementById('lrRingNum').textContent==='100'", 40);
    r = await ev(READ_GF);
    at = "LR4 Get found, all done, at " + w + ": ";
    check(at + "100, the arc full (251 of 252), every row a green tick and no button", r.num === "100" && r.dash === "251 252" && r.rows.length === 6 && r.rows.every(x => x.status === "done" && !x.btn && x.mark.col === rgb(FD.ROW.DONE)), J([r.num, r.dash, r.rows.map(x => [x.key, x.status])]));
    await ev("window.scrollTo(0,0),true"); await sleep(150);
    await pageChecks(at);
    await shot("get-found-all-done");

    // 5. a free account: the members panel, no request
    LR4S.member = false; LR4S.calls = [];
    await open(cdp, origin, "agents/lead-radar.html#found", w, h, true);
    await sleep(400);
    check("LR4 Get found (a free account) at " + w + ": the members panel, and no request for the score", (await ev("!!document.getElementById('lrJoin')&&!document.getElementById('lrJoin').closest('[hidden]')")) === true &&
      LR4S.calls.filter(c => c === "GET /api/leads/found").length === 0, J(LR4S.calls));
    LR4S.member = true;

    // 6. Settings, Privacy: the switch
    LR4S.puts = [];
    await open(cdp, origin, "settings.html#privacy", w, h, true);
    await waitFor("!document.getElementById('googleRow').hidden", 40);
    at = "LR4 Settings, Privacy at " + w + ": ";
    const gs = await ev("(function(){" + BOX + "var row=document.getElementById('googleRow'),t=document.getElementById('googleToggle'),sw=t.closest('label')||t.parentNode,o=null;[].forEach.call(document.styleSheets,function(ss){try{[].forEach.call(ss.cssRules,function(c){if(c.selectorText==='.toggle-switch'&&!o)o={w:parseFloat(c.style.width),h:parseFloat(c.style.height)};});}catch(e){}});return {other:o,panel:!document.getElementById('panel-privacy').hidden&&getComputedStyle(document.getElementById('panel-privacy')).display!=='none',row:bx(row),title:document.getElementById('googleTitle').textContent,checked:t.checked,sw:bx(sw),free:!document.getElementById('googleFree').hidden};})()");
    // NAMED (Nov 25 2026, LR-4): the switch is Settings' own .toggle-switch, 42 x 44 like every other switch on the page (kept, not restyled)
    check(at + "\"Show my profile and listings in Google\", on by default, its switch Settings' own toggle (42 px wide, 44 px tall on a phone), inside the screen; no free-account line",
      gs.panel && gs.title === "Show my profile and listings in Google" && gs.checked === true && gs.sw.h >= 44 && !!gs.other && gs.sw.w === gs.other.w && gs.row.l >= 0 && gs.row.r <= w && !gs.free, J(gs));
    await pageChecks(at);
    await shot("settings-google-switch");
    await ev("(function(){var t=document.getElementById('googleToggle');t.click();return true;})()");
    await waitFor("(document.getElementById('googleMsg').textContent||'').length>0", 30);
    const off = await ev("({checked:document.getElementById('googleToggle').checked,msg:document.getElementById('googleMsg').textContent})");
    check(at + "turning it off: one PUT /api/me/google { show_in_google: false }, it stays off, and says the pages are out of Google",
      J(LR4S.puts) === J([{ show_in_google: false }]) && off.checked === false && off.msg === require("../lib/getFoundRoutes").SWITCH_MESSAGES.saved_off, J([LR4S.puts, off]));
    await open(cdp, origin, "settings.html#privacy", w, h, true);
    await waitFor("!document.getElementById('googleRow').hidden", 40);
    check(at + "read again, it is off (as saved)", (await ev("document.getElementById('googleToggle').checked")) === false);
    await ev("(function(){document.getElementById('googleToggle').click();return true;})()");
    await waitFor("(document.getElementById('googleMsg').textContent||'').length>0", 30);
    check(at + "turning it back on: PUT true, on", J(LR4S.puts[1]) === J({ show_in_google: true }) && (await ev("document.getElementById('googleToggle').checked")) === true, J(LR4S.puts));
    LR4S.member = false; LR4S.puts = [];
    await open(cdp, origin, "settings.html#privacy", w, h, true);
    await waitFor("!document.getElementById('googleFree').hidden", 40);
    check(at.replace("Privacy", "Privacy (a free account)") + "the members line, no switch, nothing saved",
      (await ev("!document.getElementById('googleFree').hidden&&document.getElementById('googleRow').hidden")) === true && LR4S.puts.length === 0);
    LR4S.member = true; LR4S.google = null;

    // 7. /@rose and /listing/spring-cake: the page as before, with the new head
    for (const [served, plain] of [["@rose", "@rose?__plain=1"], ["listing/spring-cake", "listing/spring-cake?__plain=1"]]) {
      // each page is measured once its content has loaded (the storefront's tagline and its support section, the listing's description)
      const ready = served[0] === "@" ? "(document.body.innerText||'').indexOf('Maple Street Bakery')!==-1&&(document.body.innerText||'').indexOf('support page')!==-1&&!!document.getElementById('sfFollow')" : "(document.body.innerText||'').indexOf('A light sponge with lemon curd.')!==-1";
      at = "LR4 /" + served + " at " + w + ": ";
      await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: PAUSE }).then(async ({ identifier }) => {
        // then until it settles: its element count and height unchanged over three reads 300 ms apart (bf-safety's menu button arrives last)
        const settle = async () => { let last = "", same = 0; for (let i = 0; i < 40 && same < 3; i++) { const sig = await ev("document.querySelectorAll('*').length+':'+document.documentElement.scrollHeight"); same = sig === last ? same + 1 : 0; last = sig; await sleep(300); } return same >= 3; };
        const TEXT = "(document.body.innerText||'').replace(/[\\n\\t ]+/g,' ').slice(0,160)";
        // NAMED (Nov 25 2026, LR-4B): BEFORE (LR-4) the storefront was opened again, up to three times, until its "..." menu was
        // drawn (seller.html's race with bf-safety.js). AFTER seller.html draws the menu whichever loads first (whenSafety), so
        // each page is opened once and measured on that first load; a storefront without its menu fails here.
        const load = async page => { await open(cdp, origin, page, w, h, true);
          return (await waitFor(ready, 100)) && (await settle()) && (served[0] !== "@" || (await ev("!!document.querySelector('.sf-header .bf-safety-dots')"))); };
        const readyA = await load(plain), textA = await ev(TEXT); await ev("scrollTo(0,0),true");
        const before = await ev(BOXES);
        const readyB = await load(served), textB = await ev(TEXT); await ev("scrollTo(0,0),true");
        const now = await ev(BOXES);
        const head = await ev(PAGE_HEAD);
        const rawHtml = await new Promise(ok => require("http").get(origin + "/" + served, res => { let t = ""; res.on("data", d => t += d); res.on("end", () => ok(t)); }).on("error", () => ok("")));
        head.served = (/<title>([^<]*)<\/title>/.exec(rawHtml) || [])[1] || null;
        await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
        // bf-support.js names its two amount inputs "sup" + Math.random() (six characters); the random part is masked, as LR-3 does
        // NAMED (Nov 25 2026, LR-4B): Termaximus's shooting star (div#tmx-shoot) is drawn at random moments over any page; it is
        // not the page's own, so it is left out of the compare (seen once in LR-4B's run at 360, in one of the two loads)
        const key = x => x.list.filter(e => !e[2] && !/^div\|tmx-shoot\|/.test(String(e[0]))).map(e => String(e[0]).replace(/^input\|sup[a-z0-9]{6}([AN])\|/, (m, k) => "input|sup*" + k + "|") + " " + e[1].join(",")).sort();
        const a = key(before), b = key(now);
        const diff = a.filter(x => b.indexOf(x) === -1).concat(b.filter(x => a.indexOf(x) === -1));
        check(at + "every element's box is the same as the page before LR-4 (the file served at the same address), the page height too", readyA && readyB && diff.length === 0 && Math.abs(before.h - now.h) <= 1, J({ ready: [readyA, readyB], text: [textA, textB], diff: diff.slice(0, 8), n: diff.length, h: [before.h, now.h] }));
        const PP = LR4_PP();
        const want = served[0] === "@" ? { title: "Rose (@rose) on BizForce", canonical: "https://bizforceai.net/@rose", ld: "LocalBusiness" } : { title: "Spring cake by Rose | BizForce", canonical: "https://bizforceai.net/listing/spring-cake", ld: "Product" };
        check(at + "the new head (as served; the page's script then sets its own tab title, as before): \"" + want.title + "\", robots index, follow, the canonical, Open Graph, JSON-LD " + want.ld + ", one noscript summary",
          head.served === want.title && head.robots === PP.INDEX && head.canonical === want.canonical && head.og === want.title && !!head.ogImage && head.ld === want.ld && head.noscript === 1, J(head));
      });
      await pageChecks(at);
    }
    // 7b. NAMED (Nov 25 2026, LR-4B): the storefront's "..." menu draws whichever loads first. bf-safety.js held back 1500 ms
    // (it arrives after the seller's data) and the seller's data held back 1500 ms (bf-safety.js first): the menu is drawn
    // both ways, once, last in the header, in the same order as an ordinary load. A recorder notes, as it happens, whether
    // bf-safety.js had run when the seller's name was drawn, and when the menu appeared.
    {
      const REC = "(function(){var R=window.__race={};new MutationObserver(function(){var n=document.getElementById('sfName');" +
        "if(R.dataAt===undefined&&n&&/Rose/.test(n.textContent)){R.dataAt=performance.now();R.safetyAtData=!!window.BFSafety;}" +
        "if(R.dotsAt===undefined&&document.querySelector('.sf-header .bf-safety-dots'))R.dotsAt=performance.now();}).observe(document,{subtree:true,childList:true,characterData:true});})();";
      const { identifier: recId } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: REC });
      const HEADER = "[].map.call(document.querySelector('.sf-header').children,function(e){return e.tagName.toLowerCase()+(e.id?'#'+e.id:'')+'.'+String(e.className).split(' ')[0];}).filter(function(x){return /sf-name-block|#sf|bf-safety-dots/.test(x);}).join(' ')";   // the controls the menu sits among (the avatar's own decoration is drawn by bf-profile-design.js on its own schedule)
      const run = async (safetyDelay, sellerDelay) => {
        Object.assign(LR4S, { safetyDelay, sellerDelay });
        await open(cdp, origin, "@rose", w, h, true);
        const drawn = await waitFor("!!document.querySelector('.sf-header .bf-safety-dots')&&window.__race.dataAt!==undefined", 60);
        await sleep(300);
        const out = await ev("({race:window.__race,n:document.querySelectorAll('.sf-header .bf-safety-dots').length,order:" + HEADER + "})");
        Object.assign(LR4S, { safetyDelay: 0, sellerDelay: 0 });
        return Object.assign(out, { drawn });
      };
      const base = await run(0, 0), late = await run(1500, 0), early = await run(0, 1500);
      await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: recId });
      at = "LR4 the storefront's menu at " + w + ": ";
      check(at + "bf-safety.js late (held back 1500 ms, not yet run when the seller's name is drawn): the menu is drawn once, after it loads, last in the header as on an ordinary load",
        late.drawn && late.race.safetyAtData === false && late.race.dotsAt > late.race.dataAt && late.n === 1 && late.order === base.order && /bf-safety-dots$/.test(late.order), J({ late, base: base.order }));
      check(at + "the seller's data late (held back 1500 ms, bf-safety.js already run): the menu is drawn once, with the data, in the same order",
        early.drawn && early.race.safetyAtData === true && early.n === 1 && early.order === base.order, J({ early, base: base.order }));
    }
    if (w === 390) {
      fs.writeFileSync(path.join(LR4_OUT, "head-profile-rose.txt"), lr4Head(LR4_PP().renderProfilePage(lr4ProfileView())) + "\n");
      fs.writeFileSync(path.join(LR4_OUT, "head-listing-spring-cake.txt"), lr4Head(LR4_PP().renderListingPage(lr4ListingView())) + "\n");
    }

    // 8. privacy.html and music-popout.html: no sideways scroll
    for (const page of ["privacy.html", "music-popout.html"]) {
      await open(cdp, origin, page, w, h, true);
      await sleep(300);
      const s = await sw();
      const wide = await ev("[].slice.call(document.querySelectorAll('body *')).filter(function(e){var r=e.getBoundingClientRect();if(!(r.width>0&&(r.right>window.innerWidth+1||r.left<-1)))return false;for(var a=e.parentElement;a&&a!==document.body;a=a.parentElement){var c=getComputedStyle(a),q=a.getBoundingClientRect();if(/hidden|clip/.test(c.overflowX+c.overflow)&&q.left>=-1&&q.right<=window.innerWidth+1)return false;}return true;}).slice(0,5).map(function(e){var r=e.getBoundingClientRect();return e.tagName+'#'+e.id+'.'+(e.className&&e.className.baseVal===undefined?e.className:'')+' '+Math.round(r.left)+'-'+Math.round(r.right);})");
      check("LR4 " + page + " at " + w + ": no sideways scroll (the page " + s.sw + " px wide in " + s.iw + "), nothing past the edge", s.sw <= w + 1 && s.bw <= w + 1 && wide.length === 0, J([s, wide]));
      if (page === "music-popout.html") {
        const mp = await ev("(function(){var e=document.getElementById('bfMusicPopout'),b=e&&e.querySelector('.bbx'),r=e&&e.getBoundingClientRect(),q=b&&b.getBoundingClientRect();return {box:!!b,l:r&&Math.round(r.left),r:r&&Math.round(r.right),bl:q&&Math.round(q.left),br:q&&Math.round(q.right),fit:getComputedStyle(document.documentElement).getPropertyValue('--bbx-pop-fit')};})()");
        check("LR4 music-popout.html at " + w + ": #bfMusicPopout and the player inside the screen", mp.l >= 0 && mp.r <= w && (!mp.box || (mp.bl >= 0 && mp.br <= w)), J(mp));
      }
    }

    // 9. Edit post's audience
    at = "LR4 Edit post at " + w + ": ";
    Object.assign(P23S, await p23World(false));
    LR4S.calls = [];
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("!!document.querySelector('#feed [data-post=\"" + P23_POST.own + "\"]')", 60);
    const openEdit = async () => {
      await ev("(function(){var e=document.querySelector('#feed [data-post=\"" + P23_POST.own + "\"]');if(e)e.scrollIntoView({block:'start'});return true;})()"); await sleep(400);
      await tap('#feed [data-post="' + P23_POST.own + '"] .bfp-act[data-act=share]'); await sleep(600);
      await ev("(function(){var i=[].filter.call(document.querySelectorAll('#bf-safety .bf-safety-item'),function(n){return n.textContent.trim()==='Edit';})[0];if(i)i.click();return !!i;})()");
      await waitFor("!!document.getElementById('bfpEditSave')", 30);
    };
    await openEdit();
    const AUD = "(function(){var r=[].map.call(document.querySelectorAll('input[name=bfpEditAud]'),function(x){var l=x.closest('label'),b=l.getBoundingClientRect();return [x.value,x.checked,(l.textContent||'').trim(),Math.round(b.height),Math.round(b.width)];});var s=document.getElementById('bfpEditSeo');" +
      "return {r:r,label:(document.getElementById('bfpEditAudL')||{}).textContent,group:(document.getElementById('bfpEditAud')||{getAttribute:function(){return null;}}).getAttribute('role'),seo:!!s&&!s.hidden,err:(document.getElementById('bfpEditErr')||{}).textContent||'',resend:!!document.getElementById('bfpEditResend')};})()";
    let au = await ev(AUD);
    check(at + "\"Who sees it\": Public (chosen) and Followers, a radio group, each 44 px or more; Show in Google offered while Public",
      au.label === "Who sees it" && au.group === "radiogroup" && J(au.r.map(x => [x[0], x[1], x[2]])) === J([["public", true, "Public"], ["followers", false, "Followers"]]) && au.r.every(x => x[3] >= 44 && x[4] >= 44) && au.seo, J(au));
    await ev("(function(){var f=document.querySelector('input[name=bfpEditAud][value=followers]');f.click();return true;})()"); await sleep(150);
    au = await ev(AUD);
    check(at + "Followers hides Show in Google", au.seo === false && au.r[1][1] === true, J(au));
    await ev("(function(){var d=document.querySelector('#bfpEditSave');d.scrollIntoView({block:'center'});return true;})()");
    await pageChecks(at + "(the dialog open) ", { cover: true });
    await tap("#bfpEditSave");
    await waitFor("!document.getElementById('bfpEditSave')", 30);
    const toF = P23S.db.t.posts.find(x => x.id === P23_POST.own) || {};
    check(at + "Save: one PATCH with audience followers; the post is for followers", toF.audience === "followers" && LR4S.calls.filter(c => c === "PATCH /api/posts/" + P23_POST.own).length === 1, J([toF.audience, LR4S.calls]));
    // Followers to Public without a confirmed email: refused, with Resend email
    (P23S.db.t.users.find(x => x.id === ROSE.id) || {}).email_verified_at = null;
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("!!document.querySelector('#feed [data-post=\"" + P23_POST.own + "\"]')", 60);
    await openEdit();
    au = await ev(AUD);
    check(at + "a followers post opens with Followers chosen", au.r[1][1] === true && au.seo === false, J(au));
    await ev("(function(){document.querySelector('input[name=bfpEditAud][value=public]').click();return true;})()"); await sleep(150);
    await tap("#bfpEditSave");
    await waitFor("(document.getElementById('bfpEditErr')||{}).textContent", 30);
    au = await ev(AUD);
    const still = P23S.db.t.posts.find(x => x.id === P23_POST.own) || {};
    check(at + "Followers to Public with no confirmed email: refused (the post stays for followers), the reason shown, with Resend email",
      still.audience === "followers" && /confirm/i.test(au.err) && au.resend === true, J([still.audience, au.err, au.resend]));
    await ev("(function(){var d=document.getElementById('bfpEditErr');d.scrollIntoView({block:'center'});return true;})()"); await sleep(150);
    await shot("edit-post-audience");
    await ev("(function(){var b=document.getElementById('bfpEditResend');if(b)b.click();return true;})()"); await sleep(400);
    check(at + "Resend email sends one POST /api/auth/resend-verification", LR4S.resends === 1, LR4S.resends);
    (P23S.db.t.users.find(x => x.id === ROSE.id) || {}).email_verified_at = ago(1);
    await tap("#bfpEditSave");
    await waitFor("!document.getElementById('bfpEditSave')", 30);
    const pub = P23S.db.t.posts.find(x => x.id === P23_POST.own) || {};
    check(at + "once confirmed, Save makes it Public", pub.audience === "public", pub.audience);
  }
}

/* ══ H1 (Nov 25 2026): PHONE_H1=1 ═════════════════════════════════════════════════════════════════════════
   NAMED (Nov 25 2026, H1): Home's four boards (the owner's canvas row 7: FeedLocal, FeedFollowing, FeedMarket, FeedSearch) at
   PHONE_H1_WIDTHS (default 360, 390, 430), fixtures only: no request leaves the browser. Every answer is the backend's own:
   lib/homeTabs.js, lib/search.js and lib/posts.js over an in-memory database (scripts/_p23Db.js), rebuilt for each width; the
   city lookup is a fake Nominatim (H1S.answers, the same {status, json} shape as checkHomeTabs). Each board is held to what the
   libs themselves answer for the same viewer (the order, the people, the rules), then: the tabs underlined, the last tab kept
   per device (and Home still opening when storage throws), no sideways swipe, the Market dot only for new listings; Local's
   chips and the Change sheet (My city, Within 25 mi, Anywhere, "Use a different city", OpenStreetMap), the choice kept per
   member, a failed lookup still saved; "Add your city"; Following, nobody followed, and Follow inline; Market's cards and
   rail (no Tip), Like, Save, Share, Buy and Ask for a member and for a free account; Search, its filters, See all, paging,
   recent searches with Clear, the privacy rules, back to the tab it came from; seller.html's Verified badge with
   bf-verified.js and the seller's data each held back 1500 ms (PHONE_H1_SELLER=<file> serves an older seller.html, to show
   the race is caught). Screenshots at 390 x 844 (DPR 2) to PHONE_H1_OUT (default Downloads\h1). */
const H1 = process.env.PHONE_H1 === "1";
const H1_WIDTHS = String(process.env.PHONE_H1_WIDTHS || "360,390,430").split(",").map(Number).filter(Boolean);
const H1_OUT = process.env.PHONE_H1_OUT || path.join(os.homedir(), "Downloads", "h1");
const H1S = { db: null, deps: null, free: false, calls: [], lookups: [], answers: {}, verifiedDelay: 0, sellerDelay: 0 };
const h1u = n => "aaaaaaaa-0000-4000-8000-" + String(100 + n).padStart(12, "0");
const h1p = n => "dddddddd-0000-4000-8000-" + String(n).padStart(12, "0");
const h1l = n => "cccccccc-0000-4000-8000-" + String(n).padStart(12, "0");
const H1P = { A: h1u(2), B: h1u(3), B2: h1u(4), C: h1u(5), E: h1u(7), FR: h1u(8), F: h1u(9), M: h1u(10), X: h1u(11), S: h1u(13), Z: h1u(15), FO: h1u(16) };
const H1_SD = [32.72, -117.16];
function h1World() {
  const { memDb } = require("./_p23Db");
  const OLD = ago(24 * 60);
  const prof = (id, username, name, city, pt, optIn, extra) => Object.assign({ user_id: id, username, display_name: name, avatar_url: null, place_city: city, place_region: city ? "CA" : null,
    place_country: city ? "US" : null, place_lat: pt ? pt[0] : null, place_lng: pt ? pt[1] : null, local_opt_in: !!optIn, verified_reason: null, updated_at: OLD }, extra || {});
  const profiles = [
    prof(ROSE.id, "rose", "Rose", "San Diego", H1_SD, true),
    prof(H1P.A, "rosacuts", "Rosa Diaz", "North Park, San Diego", [32.73, -117.16], true, { updated_at: ago(2) }),
    prof(H1P.B, "benito", "Ben Ito", "La Jolla", [32.84, -117.27], true, { updated_at: ago(3) }),
    prof(H1P.B2, "esccobb", "Esc Cobb", "Escondido", [33.12, -117.09], true, { updated_at: ago(4) }),
    prof(H1P.C, "caralopez", "Cara Lopez", "Los Angeles", [34.05, -118.24], true, { updated_at: ago(5) }),
    prof(H1P.E, "elipark", "Eli Park", "San Diego", null, true, { verified_reason: "member", updated_at: ago(6) }),
    prof(H1P.FR, "freddie", "Freddie Moss", "San Diego", H1_SD, true, { updated_at: ago(7) }),
    prof(H1P.F, "fiona", "Fiona Black", "San Diego", H1_SD, true, { updated_at: ago(8) }),
    prof(H1P.M, "milo", "Milo Hart", "San Diego", H1_SD, true, { updated_at: ago(9) }),
    prof(H1P.X, "xavier", "Xavier Cole", "San Diego", H1_SD, true, { updated_at: ago(10) }),
    prof(H1P.S, "samreed", "Sam Reed", null, null, false, { updated_at: ago(11) }),
    prof(H1P.Z, "xxxstudio", "XXX Studio", "San Diego", H1_SD, true, { updated_at: ago(12) }),
    prof(H1P.FO, "fola", "Fola Ade", "Austin", [30.27, -97.74], true, { updated_at: ago(13) })
  ];
  for (let i = 1; i < 23; i++) profiles.push(prof(h1u(200 + i), "painter" + String(i).padStart(2, "0"), "Painter " + i, null, null, false, { updated_at: ago(20 + i) }));
  let n = 0;
  const post = (id, author, body, extra) => Object.assign({ id, author_id: author, body, kind: "text", intent: "share", category: "hair_beauty", status: "published", audience: "public",
    published_at: ago(++n), created_at: ago(n), like_count: 0, comment_count: 0, save_count: 0, share_count: 0, place_city: null, place_region: null, place_country: null, removed_at: null,
    need_place: null, need_when: null, need_found_at: null, need_lat: null, need_lng: null, listing_id: null }, extra || {});
  const posts = [
    post(h1p(1), H1P.A, "Fresh fade in North Park, walk-ins until six."),
    post(h1p(2), H1P.B, "Glow facial openings this week."),
    post(h1p(3), H1P.B2, "Escondido market day, come say hello."),
    post(h1p(4), H1P.C, "LA shoot recap from the weekend."),
    post(h1p(5), H1P.F, "Fiona's fresh cuts."),
    post(h1p(6), H1P.M, "Milo's fade day."),
    post(h1p(7), H1P.B2, "Members circle note", { audience: "followers" }),
    post(h1p(8), H1P.A, "Pending circle draft", { status: "pending" }),
    post(h1p(9), H1P.S, "Need a hair stylist for a wedding on Saturday", { intent: "need", need_place: "San Diego" }),
    post(h1p(10), H1P.E, "Walk-in sketch hours at the studio.", { category: "art" }),
    post(h1p(11), H1P.X, "Fade deal today only."),
    post(h1p(12), H1P.S, "Need a mover in Austin", { intent: "need", category: "cleaning_moving", need_place: "Austin, TX" }),
    post(h1p(13), H1P.FO, "Austin hair day, chairs open.", { place_city: "Austin" })
  ];
  let k = 0;
  const pic = name => [{ url: P23_STORAGE + "/storage/v1/object/public/listings/" + name + ".png", type: "image/png" }];
  const listing = (id, seller, title, cat, extra) => Object.assign({ id, slug: null, seller_id: seller, title, description: "", price_bfc: 40, category_slug: cat, category: cat, listing_kind: "service",
    media: pic("l" + id.slice(-2)), status: "active", created_at: ago(++k) }, extra || {});
  const listings = [
    listing(h1l(1), H1P.A, "Fade and beard trim", "hair_beauty", { description: "Skin fade and a beard line-up, about 45 minutes.", price_bfc: 35 }),
    listing(h1l(2), H1P.B, "Glow facial", "hair_beauty", { description: "A calm hour, all products included.", price_bfc: 60 }),
    listing(h1l(3), H1P.C, "LA portrait session", "art", { price_bfc: 120 }),
    listing(h1l(4), H1P.E, "Pencil portrait", "art"),
    listing(h1l(5), H1P.B2, "Escondido mural", "art", { price_bfc: 900 }),
    listing(h1l(6), H1P.A, "Hair color session", "hair_beauty"),
    listing(h1l(7), H1P.B, "Brow shaping", "hair_beauty", { price_bfc: 25 }),
    listing(h1l(8), H1P.FR, "Fade kit", "hair_beauty"),
    listing(h1l(9), H1P.F, "Fiona's fade", "hair_beauty"),
    listing(h1l(10), H1P.X, "Xavier's trims", "hair_beauty"),
    listing(h1l(11), H1P.M, "Milo's cuts", "hair_beauty"),
    listing(h1l(12), ROSE.id, "Rose's sourdough", "food"),
    listing(h1l(13), H1P.A, "Paused trim", "hair_beauty", { status: "paused" }),
    listing(h1l(14), H1P.A, "Hidden trim", "hair_beauty")
  ];
  const ids = profiles.map(x => x.user_id);
  const db = memDb({
    categories: require("./_categories").rows(),
    users: ids.map(id => ({ id, created_at: OLD, email_verified_at: OLD })), bf_profiles: profiles, profiles: [{ user_id: H1P.B, business_name: "Jolla Glow Studio", full_name: null, logo_url: null }],
    posts, post_media: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [], notifications: [], user_preferences: [], member_media: [],
    follows: [{ follower_id: H1P.FO, following_id: ROSE.id, created_at: OLD }],
    member_blocks: [{ blocker_id: H1P.F, blocked_id: ROSE.id }], member_mutes: [{ muter_id: ROSE.id, muted_id: H1P.M }],
    moderation_queue: [{ id: h1u(900), object_type: "listing", object_id: h1l(14), state: "hidden" }],
    marketplace_listings: listings,
    lead_fingerprints: [{ user_id: ROSE.id, categories: ["hair_beauty"], reach: "local" }, { user_id: H1P.S, categories: ["hair_beauty"], reach: "online" }],
    home_prefs: [], geo_cache: [], listing_likes: [], listing_saves: []
  });
  const banned = new Set([H1P.X]), freeIds = new Set([H1P.FR]);
  const deps = { sb: db.client, now: () => new Date(NOW).toISOString(), env: { SUPABASE_URL: P23_STORAGE }, claims: () => null, push: async () => {}, background: j => j,
    ownerPublic: async id => !banned.has(id), tierOf: async id => (freeIds.has(id) || (id === ROSE.id && H1S.free) ? "free" : "member"),
    membersPanel: () => require("../lib/membership").membersPanelFromCode(),
    clock: () => Date.now(), sleep: ms => new Promise(r => setTimeout(r, ms)),
    request: async url => { H1S.lookups.push(url); const q = decodeURIComponent((/[?&]q=([^&]*)/.exec(url) || [])[1] || "").replace(/\+/g, " "); const a = H1S.answers[q]; if (a instanceof Error) throw a; return a || { status: 200, json: [] }; } };
  return { db, deps };
}
const H1_CALL = (method, p) => /^\/api\/(feed\/(local|following)|home\/(tabs|prefs|market|market\/seen|suggestions)|search|follows|follows\/[^/]+\/counts|categories|auth\/me|bfp\/seller\/rose)$/.test(p) ||
  /^\/api\/(listings\/[^/]+\/(like|save)|posts\/[^/]+\/(like|save))$/.test(p) || (method === "POST" && (/^\/api\/marketplace\/listings\/[^/]+\/buy$/.test(p) || p === "/api/messages"));
function h1Api(method, u, request) {
  if (!H1_CALL(method, u.pathname)) return undefined;
  return h1Answer(method, u, request);
}
async function h1Answer(method, u, request) {
  const P = require("../lib/posts"), HT = require("../lib/homeTabs"), SR = require("../lib/search");
  const d = H1S.deps, me = ROSE.id, p = u.pathname, q = k => u.searchParams.get(k) || undefined;
  let b = {}; try { b = JSON.parse((request && request.postData) || "{}"); } catch (e) { b = {}; }
  if (!/^\/api\/(auth\/me|categories|bfp\/)/.test(p)) H1S.calls.push(method + " " + p + (u.search || ""));
  const out = r => r.status === 200 ? r.body : { __status: r.status, __body: r.body };
  const panel = require("../lib/membership").membersPanelFromCode();
  let m;
  if (p === "/api/auth/me") return { user: Object.assign({}, ROSE, { email_verified_at: ago(24) }),
    access: H1S.free ? { active: false, exempt: false, access_reason: null, inactive_reason: "no_subscription", tier: "free", email_verified: true, members_panel: panel }
      : { active: true, exempt: false, access_reason: "subscription", inactive_reason: null, tier: "member", email_verified: true, members_panel: panel },
    subscription: null, profile: { username: "rose" } };
  if (p === "/api/categories") return { categories: require("./_categories").rows().map(c => ({ slug: c.slug, name: c.name })) };
  if (p === "/api/bfp/seller/rose") {
    const v = { seller: { user_id: ROSE.id, username: "rose", display_name: "Rose", tagline: "Maple Street Bakery", avatar_url: null }, products: [], services: [], support_links: [], verified: "member" };
    return H1S.sellerDelay ? new Promise(r => setTimeout(() => r(v), H1S.sellerDelay)) : v;
  }
  if (p === "/api/feed/following") return out(await P.followingFeed(d, me, q("cursor")));
  if (p === "/api/feed/local") return out(await HT.localFeed(d, me, q("cursor")));
  if (p === "/api/home/tabs") return out(await HT.tabsState(d, me));
  if (p === "/api/home/prefs" && method === "PUT") return out(await HT.savePrefs(d, me, b));
  if (p === "/api/home/market") return out(await HT.marketFeed(d, me, { category: q("category"), cursor: q("cursor") }));
  if (p === "/api/home/market/seen") return out(await HT.marketSeen(d, me));
  if (p === "/api/home/suggestions") return out(await HT.suggestPeople(d, me));
  if ((m = /^\/api\/listings\/([^/]+)\/(like|save)$/.exec(p))) return out(await (m[2] === "like" ? HT.likeListing : HT.saveListing)(d, me, m[1], method === "POST"));
  if ((m = /^\/api\/posts\/([^/]+)\/(like|save)$/.exec(p))) return out(await P[m[2]](d, me, m[1], method === "POST"));
  if (p === "/api/search") return out(await SR.search(d, me, { q: q("q"), scope: q("scope"), cursor: q("cursor") }));
  if (p === "/api/follows" && method === "POST") return out(await P.follow(d, me, b));
  if ((m = /^\/api\/follows\/([^/]+)\/counts$/.exec(p))) return out(await P.followCounts(d, me, m[1]));   // the storefront: Rose's own (self)
  if (/^\/api\/marketplace\/listings\/[^/]+\/buy$/.test(p)) return { purchased: true, balance: 965 };
  if (p === "/api/messages") return { message: { id: h1u(950), receiver_id: b.receiver_id } };
  return { __status: 404, __body: { error: "Not found" } };
}
async function h1Run(cdp, origin) {
  fs.mkdirSync(H1_OUT, { recursive: true });
  console.log("browserCheckPhone H1 (Home: Local, Following, Market, Search; the Change sheet; Follow; Buy, Ask, Save for a member and a free account; Search and its filters; back; the Verified race) at " + H1_WIDTHS.join(", "));
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{if(!sessionStorage.getItem('phone_check_out'))localStorage.setItem('bf_token'," + J(ID_TOKEN) + ");}catch(e){}" });
  const ev = x => evaluate(cdp, x);
  const HT_ = require("../lib/homeTabs"), SR_ = require("../lib/search"), HM = require("./designSpec").HOME;
  const HTS = { 360: 780, 390: 844, 430: 932 };
  const COVER = /^(div|section|aside)[#.](bf-buy-sheet|bf-members-panel|homeSheet|homeSheetBack|homeSearch|bfa-veil)[ .]/;
  const pageChecks = async (at, opts) => {
    const mm = await ev(MEASURE);
    check(at + "no horizontal scroll", !mm.hscroll, J(mm.wide));
    check(at + "no text cut off", mm.clipped.length === 0, J(mm.clipped));
    check(at + "every tap target is at least 44 x 44", mm.smallCount === 0, mm.smallCount + " " + J(mm.small));
    const ok = x => !!(opts && opts.cover) && COVER.test(x);
    const deco = mm.deco.filter(x => !ok(x));
    check(at + "decoration is under the text", deco.length === 0, J(deco));
    const over = mm.over.filter(x => !/^(div#tmx-presence-root|nav#bf-tabbar|div\.feed-top|div#homeLocalChips|div#homeMarketChips|div\.bfh-chips) /.test(x) && !ok(x));
    check(at + "no fixed element over text or a control at rest" + (opts && opts.cover ? " (the sheet is meant to cover the page)" : ""), over.length === 0, J(over));
    return mm;
  };
  const tap = sel => ev("(function(){var e=document.querySelector(" + J(sel) + ");if(!e)return false;e.click();return true;})()");
  const waitFor = async (expr, n) => { for (let i = 0; i < (n || 40); i++) { try { if (await ev(expr)) return true; } catch (e) { /* navigating */ } await sleep(100); } return false; };
  const SHEET_CLEAR = "(function(){var s=document.getElementById('homeSheet'),b=document.getElementById('bf-tabbar');var bt=b?b.getBoundingClientRect().top:innerHeight;var r=s.getBoundingClientRect();var hid=[].filter.call(s.querySelectorAll('button,input,textarea,a,.bfh-osm'),function(e){e.scrollIntoView({block:'nearest'});var q=e.getBoundingClientRect();return q.bottom>bt+0.5||q.top<r.top-0.5;}).map(function(e){return e.id||e.className||e.tagName;});s.scrollTop=0;return {bottom:Math.round(r.bottom),bar:Math.round(bt),hidden:hid};})()";
  const settle = async () => { await sleep(350); };
  const calls = re => H1S.calls.filter(c => re.test(c));
  const TABS = "(function(){var t=[].map.call(document.querySelectorAll('.feed-tab'),function(b){var r=b.getBoundingClientRect(),a=getComputedStyle(b,'::after'),c=getComputedStyle(b);" +
    "return {id:b.id,txt:b.textContent.trim(),sel:b.getAttribute('aria-selected'),shown:r.width>0,dot:b.classList.contains('has-dot'),line:a.content!=='none'&&a.content!==''?{h:a.height,bg:a.backgroundColor}:null,bb:c.borderBottomColor,bbw:c.borderBottomWidth};});" +
    "return {tabs:t,body:document.body.getAttribute('data-home-tab'),kept:(function(){try{return localStorage.getItem('bf_home_tab');}catch(e){return 'threw';}})()," +
    "local:!document.getElementById('homeLocal').hidden,market:!document.getElementById('homeMarket').hidden,feed:!document.getElementById('feed').hidden,follow:!document.getElementById('homeFollowEmpty').hidden};})()";
  const POSTS_IN = sel => "(function(){var seen=[];[].forEach.call(document.querySelectorAll(" + J(sel + " [data-post]") + "),function(e){var id=e.getAttribute('data-post');if(seen.indexOf(id)===-1)seen.push(id);});return seen;})()";
  const ACCENT = "rgb(34, 211, 238)";
  const rgb = hex => { const v = parseInt(hex.slice(1), 16); return "rgb(" + (v >> 16) + ", " + ((v >> 8) & 255) + ", " + (v & 255) + ")"; };
  const fresh = async () => { Object.assign(H1S, h1World(), { free: false, calls: [], lookups: [], answers: {}, verifiedDelay: 0, sellerDelay: 0 }); };
  const clearKeys = () => ev("(function(){try{localStorage.removeItem('bf_home_tab');localStorage.removeItem('bf_recent_searches');}catch(e){}return true;})()");

  for (const w of H1_WIDTHS) {
    const h = HTS[w] || 844;
    const shot = async name => { if (w === 390) { await sleep(250); const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(H1_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
    await fresh();
    await open(cdp, origin, "home.html", w, h, true);
    await clearKeys();

    // 1. FeedFollowing: nobody followed, up to 8 suggestions in the lib's own order, Follow inline
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("document.querySelectorAll('#homeSuggest .bfh-row').length>0", 60);
    let at = "H1 Following, nobody followed at " + w + ": ";
    const want = (await HT_.suggestPeople(H1S.deps, ROSE.id)).body.people;
    let fe = await ev("(function(){var b=document.getElementById('homeFollowEmpty');var q=function(s){return b.querySelector(s);};var R=function(e){if(!e)return null;var r=e.getBoundingClientRect(),c=getComputedStyle(e);return {t:Math.round(r.top),l:Math.round(r.left),r:Math.round(r.right),w:Math.round(r.width),h:Math.round(r.height),fs:c.fontSize,fw:c.fontWeight,col:c.color,bg:c.backgroundColor,txt:e.textContent.trim()};};" +
      "return {shown:!b.hidden,feedHidden:getComputedStyle(document.getElementById('feed')).display==='none',icon:R(q('.bfh-follow-ic')),title:R(q('.bfh-follow-t')),sub:R(q('.bfh-follow-s')),label:R(q('.bfh-lbl'))," +
      "rows:[].map.call(b.querySelectorAll('#homeSuggest .bfh-row'),function(r){var f=r.querySelector('.bfh-fbtn'),fr=f&&f.getBoundingClientRect(),ff=f&&f.querySelector('.bfh-fbtnf'),fq=ff&&ff.getBoundingClientRect();return {id:f&&f.getAttribute('data-hfollow'),face:fq?Math.round(fq.height):null,name:(r.querySelector('.bfh-name')||{}).textContent,sub:(r.querySelector('.bfh-sub')||{}).textContent,badge:!!r.querySelector('[data-bf-verified]'),av:R(r.querySelector('.bfh-av')),btn:fr?{h:Math.round(fr.height),w:Math.round(fr.width),r:Math.round(fr.right)}:null};})};})()");
    check(at + "the board: the " + HM.FOLLOW.ICON + " px circle, \"" + HM.FOLLOW.TITLE + "\" " + HM.FOLLOW.TITLE_WEIGHT + " " + HM.FOLLOW.TITLE_FONT + " px, the line, \"" + HM.FOLLOW.LABEL + "\"; the feed hidden",
      fe.shown && fe.feedHidden && fe.icon.w === HM.FOLLOW.ICON && fe.icon.h === HM.FOLLOW.ICON && fe.title.txt === HM.FOLLOW.TITLE && fe.title.fs === HM.FOLLOW.TITLE_FONT + "px" && fe.title.fw === String(HM.FOLLOW.TITLE_WEIGHT) &&
      fe.sub.txt === HM.FOLLOW.SUB && fe.label.txt === HM.FOLLOW.LABEL && fe.label.col === rgb(HM.FOLLOW.LABEL_COLOR), J([fe.shown, fe.feedHidden, fe.icon, fe.title, fe.sub, fe.label]));
    check(at + "up to " + HM.FOLLOW.MAX + " people, exactly the lib's (" + want.length + "), in its order: nearest first, then shared categories, Verified first among equals",
      want.length === HM.FOLLOW.MAX && J(fe.rows.map(x => x.id)) === J(want.map(x => x.user_id)), J([fe.rows.map(x => x.name), want.map(x => x.name)]));
    check(at + "never Rose herself, nobody who blocked her, nobody she muted, nobody suspended, no adult name; Eli Park (Verified) carries the badge",
      fe.rows.every(x => [ROSE.id, H1P.F, H1P.M, H1P.X, H1P.Z].indexOf(x.id) === -1) && fe.rows.some(x => x.id === H1P.E && x.badge), J(fe.rows.map(x => [x.name, x.badge])));
    check(at + "each row: a " + HM.FOLLOW.AVATAR + " px picture, the name, the lib's category and place, Follow: the " + HM.FOLLOW.BTN_H + " px face in a 44 px target, inside the screen",
      fe.rows.every((x, i) => x.av.w === HM.FOLLOW.AVATAR && x.btn && x.btn.h >= 44 && x.btn.w >= 44 && x.btn.r <= w && x.face === HM.FOLLOW.BTN_H && x.sub === [want[i].category, want[i].area].filter(Boolean).join(" \u00b7 ")), J(fe.rows.map(x => [x.sub, x.btn, x.face])));
    let tb = await ev(TABS);
    check(at + "Following is the tab (nothing kept yet), underlined: a 3 px accent line under it only",
      tb.body === "following" && tb.tabs.filter(t => t.shown && t.line).length === 1 && (tb.tabs.find(t => t.id === "tabFollowing").line || {}).h === "3px" && (tb.tabs.find(t => t.id === "tabFollowing").line || {}).bg === ACCENT, J(tb.tabs));
    const dotWant = (await HT_.tabsState(H1S.deps, ROSE.id)).body.market_new;
    check(at + "the Market dot: drawn because the server says a listing is new since her last visit (never visited)", dotWant === true && tb.tabs.find(t => t.id === "tabMarket").dot === true, J([dotWant, tb.tabs.find(t => t.id === "tabMarket")]));
    await ev("scrollTo(0,0),true");
    await pageChecks(at);
    await shot("following-empty");
    const firstId = fe.rows[0].id;
    await tap('#homeSuggest [data-hfollow="' + firstId + '"]');
    await waitFor("!document.querySelector('#homeSuggest [data-hfollow=\"" + firstId + "\"]')", 30);
    const fb = await ev("(function(){var b=[].filter.call(document.querySelectorAll('#homeSuggest .bfh-fbtn'),function(x){return x.textContent==='Following';});return b.map(function(x){return [x.disabled,x.classList.contains('is-on')];});})()");
    check(at + "Follow inline: one POST /api/follows, the row reads Following (disabled), and the follow is stored",
      calls(/^POST \/api\/follows$/).length === 1 && fb.length === 1 && fb[0][0] === true && H1S.db.t.follows.some(x => x.follower_id === ROSE.id && x.following_id === firstId), J([fb, calls(/follows/)]));
    // no sideways swipe: a swipe left over the board leaves the tab alone
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: w - 40, y: 420 }] });
    for (let i = 1; i <= 6; i++) await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: w - 40 - i * 45, y: 422 }] });
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await sleep(300);
    tb = await ev(TABS);
    check(at + "no sideways swipe: a swipe left over the board keeps Following", tb.body === "following", tb.body);

    // 2. FeedLocal: posts and open Needs within 25 mi, newest first, the chips, the Local line
    await tap("#tabLocal");
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0&&!document.getElementById('homeLocalChips').hidden", 60);
    await settle();
    at = "H1 Local at " + w + ": ";
    const lw = (await HT_.localFeed(H1S.deps, ROSE.id)).body;
    let ids = await ev(POSTS_IN("#homeLocalFeed"));
    check(at + "the posts are the lib's for Within 25 mi, newest first (" + lw.posts.length + "): Rosa (North Park), Ben (La Jolla), Sam's open Need, Eli (San Diego by name)",
      J(ids) === J(lw.posts.map(x => x.id)) && J(ids.slice().sort()) === J([h1p(1), h1p(2), h1p(9), h1p(10)].sort()), J([ids, lw.posts.map(x => x.id)]));
    check(at + "never: Escondido and LA (outside 25 mi), a member who blocked her, one she muted, a suspended one, Followers-only, pending, a Need elsewhere",
      [h1p(3), h1p(4), h1p(5), h1p(6), h1p(7), h1p(8), h1p(11), h1p(12)].every(x => ids.indexOf(x) === -1), J(ids));
    const ll = await ev("(function(){var e=document.querySelector('#homeLocalFeed [data-post=\"" + h1p(1) + "\"] .bfp-kind.is-local .bfp-kmeta');var c=e&&getComputedStyle(e);return e?{txt:e.textContent,fs:c.fontSize,col:c.color}:null;})()");
    check(at + "the Local line under Rosa's post: \"Hair & Beauty · North Park · 0.7 mi\" (" + HM.LOCAL_LINE.FONT + " px " + HM.LOCAL_LINE.COLOR + "): under a mile in tenths",
      !!ll && ll.txt === "Hair & Beauty · North Park · 0.7 mi" && ll.fs === HM.LOCAL_LINE.FONT + "px" && ll.col === rgb(HM.LOCAL_LINE.COLOR), J(ll));
    const lb = await ev("(function(){var e=document.querySelector('#homeLocalFeed [data-post=\"" + h1p(2) + "\"] .bfp-kmeta');return e&&e.textContent;})()");
    check(at + "a mile or more is whole miles: Ben's \"Hair & Beauty · La Jolla · 10 mi\"; a neighbourhood only where the member typed one", lb === "Hair & Beauty · La Jolla · 10 mi", lb);
    const ch = await ev("(function(){var b=document.getElementById('homeLocalChips');var cs=[].map.call(b.querySelectorAll('.bfh-chip'),function(c){var r=c.getBoundingClientRect(),f=c.querySelector('.bfh-chipf').getBoundingClientRect();return {txt:c.textContent.trim(),hit:Math.round(r.height),h:Math.round(f.height),l:Math.round(f.left),t:Math.round(f.top),r:Math.round(f.right),on:c.classList.contains('is-on'),pin:!!c.querySelector('svg')};});var r=b.getBoundingClientRect();return {cs:cs,over:b.classList.contains('is-over'),l:cs.length?cs[0].l:null,t:cs.length?cs[0].t:null,full:document.body.classList.contains('feed-full')};})()");
    check(at + "the chips: the city with a pin (on), \"" + HM.CHIPS.LOCAL.join("\", \"") + "\"; " + HM.CHIPS.H + " px faces in 44 px targets, inside the screen",
      J(ch.cs.map(c => c.txt)) === J(["San Diego, CA", HM.CHIPS.LOCAL[0], HM.CHIPS.LOCAL[1]]) && ch.cs[0].on && ch.cs[0].pin && ch.cs.every(c => c.h === HM.CHIPS.H && c.hit === 44 && c.l >= 0 && c.r <= w), J(ch));
    check(at + "over the full-screen feed the chips sit " + HM.CHIPS.LEFT + " px in and " + HM.CHIPS.TOP + " px down", ch.full && ch.over && ch.l === HM.CHIPS.LEFT && ch.t === HM.CHIPS.TOP, J([ch.full, ch.over, ch.l, ch.t]));
    tb = await ev(TABS);
    check(at + "Local is the tab, underlined, and kept on this device (bf_home_tab)", tb.body === "local" && tb.kept === "local" && (tb.tabs.find(t => t.id === "tabLocal").line || {}).bg === ACCENT && tb.local && !tb.market, J(tb));
    await ev("scrollTo(0,0),true");
    await pageChecks(at);
    await shot("local");

    // 3. the Change sheet; Anywhere kept per member; "Use a different city" looked up once; a failed lookup still saved
    at = "H1 the Change sheet at " + w + ": ";
    await tap("#homeLocalChange");
    await waitFor("!document.getElementById('homeSheet').hidden", 20);
    const sh = await ev("(function(){var s=document.getElementById('homeSheet');var o=[].map.call(s.querySelectorAll('.bfh-opt'),function(b){var r=b.getBoundingClientRect();return [b.textContent.trim(),b.getAttribute('aria-pressed'),Math.round(r.height),Math.round(r.right)];});var i=s.querySelector('#homeCityInput'),r=s.getBoundingClientRect();" +
      "return {title:(s.querySelector('h2')||{}).textContent,opts:o,input:!!i,inputFs:i&&getComputedStyle(i).fontSize,label:(s.querySelector('label[for=homeCityInput]')||{}).textContent,osm:(s.querySelector('.bfh-osm')||{}).textContent,focus:document.activeElement&&document.activeElement.closest('#homeSheet')!==null,gps:/geolocation|Use my location/i.test(s.innerHTML),b:Math.round(r.bottom),l:Math.round(r.left),r:Math.round(r.right)};})()");
    check(at + "My city, Within 25 mi (chosen), Anywhere, each 44 px or more; \"Use a different city\" (16 px text, no GPS); the OpenStreetMap credit; focus inside",
      J(sh.opts.map(o => o[0])) === J(["My city", "Within 25 mi", "Anywhere"]) && sh.opts[1][1] === "true" && sh.opts.every(o => o[2] >= 44 && o[3] <= w) && sh.input && sh.inputFs === "16px" &&
      /USE A DIFFERENT CITY/i.test(sh.label || "") && !sh.gps && /OpenStreetMap/.test(sh.osm || "") && sh.focus && sh.l >= 0 && sh.r <= w, J(sh));
    const sc1 = await ev(SHEET_CLEAR);
    check(at + "the sheet ends above the bottom bar, and every control in it (Use this city, Close) and the OpenStreetMap credit can be seen above the bar", sc1.bottom <= sc1.bar && sc1.hidden.length === 0, J(sc1));
    await pageChecks(at + "(open) ", { cover: true });
    await shot("local-change");
    await ev("(function(){var b=[].filter.call(document.querySelectorAll('#homeSheet .bfh-opt'),function(x){return x.getAttribute('data-reach')==='anywhere';})[0];b.click();return true;})()");
    await waitFor("document.getElementById('homeSheet').hidden", 30);
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>4", 60);
    const prefs1 = H1S.db.t.home_prefs.find(x => x.user_id === ROSE.id) || {};
    ids = await ev(POSTS_IN("#homeLocalFeed"));
    check(at + "Anywhere: one PUT /api/home/prefs, kept for the member (home_prefs), the chip reads Anywhere, Escondido and LA now show",
      calls(/^PUT \/api\/home\/prefs$/).length === 1 && prefs1.local_reach === "anywhere" && ids.indexOf(h1p(3)) !== -1 && ids.indexOf(h1p(4)) !== -1 &&
      (await ev("[].map.call(document.querySelectorAll('#homeLocalChips .bfh-chip'),function(c){return c.textContent.trim();}).join('|')")) === "San Diego, CA|Anywhere|Change", J([prefs1, ids]));
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0&&!document.getElementById('homeLocalChips').hidden", 60);
    tb = await ev(TABS);
    check(at + "a reload opens Local again (the last tab, this device) with Anywhere (the member's choice, the server)",
      tb.body === "local" && (await ev("[].map.call(document.querySelectorAll('#homeLocalChips .bfh-chip'),function(c){return c.textContent.trim();}).join('|')")) === "San Diego, CA|Anywhere|Change", J(tb.body));
    H1S.answers["austin, tx"] = { status: 200, json: [{ lat: "30.2711286", lon: "-97.7436995" }] };
    await tap("#homeLocalChange"); await waitFor("!document.getElementById('homeSheet').hidden", 20);
    await ev("(function(){var i=document.getElementById('homeCityInput');i.value='Austin, TX';document.getElementById('homeCityGo').click();return true;})()");
    await waitFor("document.getElementById('homeSheet').hidden", 40);
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0", 60);
    const gc = H1S.db.t.geo_cache.find(x => x.place_key === "austin, tx") || H1S.db.t.geo_cache[0] || {};
    const prefs2 = H1S.db.t.home_prefs.find(x => x.user_id === ROSE.id) || {};
    ids = await ev(POSTS_IN("#homeLocalFeed"));
    check(at + "\"Use a different city\" Austin, TX: one lookup (the fake Nominatim), cached by its text, the point rounded to 2 decimals; the chip reads Austin, TX",
      H1S.lookups.length === 1 && /nominatim\.openstreetmap\.org\/search/.test(H1S.lookups[0]) && Number(gc.lat) === 30.27 && Number(gc.lng) === -97.74 && prefs2.local_place === "Austin, TX" && prefs2.local_lat === 30.27 &&
      (await ev("(document.querySelector('#homeLocalChips .bfh-chip')||{}).textContent")).trim() === "Austin, TX", J([H1S.lookups, gc, prefs2]));
    await tap("#homeLocalChange"); await waitFor("!document.getElementById('homeSheet').hidden", 20);
    await ev("(function(){var b=[].filter.call(document.querySelectorAll('#homeSheet .bfh-opt'),function(x){return x.getAttribute('data-reach')==='25';})[0];b.click();return true;})()");
    await waitFor("document.getElementById('homeSheet').hidden", 40); await settle();
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0", 60);
    ids = await ev(POSTS_IN("#homeLocalFeed"));
    check(at + "Austin, TX within 25 mi: the lib's posts, Fola's Austin post and Sam's Austin Need, nothing from San Diego",
      J(ids) === J((await HT_.localFeed(H1S.deps, ROSE.id)).body.posts.map(x => x.id)) && ids.indexOf(h1p(13)) !== -1 && ids.indexOf(h1p(12)) !== -1 && ids.indexOf(h1p(1)) === -1, J(ids));
    // a lookup that finds nothing still saves the place, and My city goes back to her own
    await tap("#homeLocalChange"); await waitFor("!document.getElementById('homeSheet').hidden", 20);
    await ev("(function(){document.getElementById('homeCityInput').value='Nowhereville';document.getElementById('homeCityGo').click();return true;})()");
    await waitFor("document.getElementById('homeSheet').hidden", 40); await settle();
    const prefs3 = H1S.db.t.home_prefs.find(x => x.user_id === ROSE.id) || {};
    check(at + "a lookup that finds nothing still saves the place (no point), and the chip reads it", prefs3.local_place === "Nowhereville" && prefs3.local_lat === null && H1S.lookups.length === 2 &&
      (await ev("(document.querySelector('#homeLocalChips .bfh-chip')||{}).textContent")).trim() === "Nowhereville", J(prefs3));
    await tap("#homeLocalChange"); await waitFor("!document.getElementById('homeSheet').hidden", 20);
    await ev("(function(){var b=[].filter.call(document.querySelectorAll('#homeSheet .bfh-opt'),function(x){return x.getAttribute('data-reach')==='city';})[0];b.click();return true;})()");
    await waitFor("document.getElementById('homeSheet').hidden", 40); await settle();
    await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0", 60);
    const prefs4 = H1S.db.t.home_prefs.find(x => x.user_id === ROSE.id) || {};
    ids = await ev(POSTS_IN("#homeLocalFeed"));
    check(at + "My city: back to San Diego, matched by the city's name (Rosa's North Park, Rose's San Diego, Eli's San Diego; not La Jolla)",
      prefs4.local_reach === "city" && prefs4.local_place === null && ids.indexOf(h1p(1)) !== -1 && ids.indexOf(h1p(10)) !== -1 && ids.indexOf(h1p(2)) === -1 &&
      J(ids) === J((await HT_.localFeed(H1S.deps, ROSE.id)).body.posts.map(x => x.id)), J([prefs4, ids]));

    // 4. "Add your city" when no place is set
    at = "H1 Local with no place at " + w + ": ";
    const roseRow = H1S.db.t.bf_profiles.find(x => x.user_id === ROSE.id);
    const keep = { place_city: roseRow.place_city, place_region: roseRow.place_region, place_country: roseRow.place_country, place_lat: roseRow.place_lat, place_lng: roseRow.place_lng };
    Object.assign(roseRow, { place_city: null, place_region: null, place_country: null, place_lat: null, place_lng: null });
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("!document.getElementById('homeLocalState').hidden", 60);
    const ac = await ev("(function(){var s=document.getElementById('homeLocalState');var a=s.querySelector('a.bfh-go'),r=a&&a.getBoundingClientRect();return {h2:(s.querySelector('h2')||{}).textContent,href:a&&a.getAttribute('href'),txt:a&&a.textContent,h:r&&Math.round(r.height),chips:document.getElementById('homeLocalChips').hidden};})()");
    check(at + "\"Add your city\": the card and its link to Settings, Local (44 px or more); no chips",
      /Add your city/.test(ac.h2 || "") && ac.href === "settings.html#local" && ac.h >= 44 && ac.chips === true, J(ac));
    await pageChecks(at);
    Object.assign(roseRow, keep);

    // 5. FeedMarket: full-screen cards in the lib's order, the rail (no Tip), the category chips, Like, Save, Share, Buy, Ask
    await open(cdp, origin, "home.html", w, h, true);
    await tap("#tabMarket");
    await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0", 60);
    await settle();
    at = "H1 Market at " + w + ": ";
    const mw = (await HT_.marketFeed(H1S.deps, ROSE.id, {})).body;
    const cards = await ev("[].map.call(document.querySelectorAll('#homeMarketList .bfm-card'),function(c){return c.getAttribute('data-listing');})");
    check(at + "the cards are the lib's, in its order (nearest within reach, then newest): " + mw.listings.length + " on the first page",
      J(cards) === J(mw.listings.map(x => x.id)) && cards[0] === h1l(1), J([cards, mw.listings.map(x => x.title)]));
    check(at + "never: her own listing, a free account's, a blocked one's, a muted one's, a suspended one's, paused, hidden by moderation",
      [h1l(8), h1l(9), h1l(10), h1l(11), h1l(12), h1l(13), h1l(14)].every(x => cards.indexOf(x) === -1), J(cards));
    const cd = await ev("(function(){var c=document.querySelector('#homeMarketList .bfm-card');var R=function(e){if(!e)return null;var r=e.getBoundingClientRect(),s=getComputedStyle(e);return {l:Math.round(r.left),r:Math.round(r.right),t:Math.round(r.top),b:Math.round(r.bottom),w:Math.round(r.width),h:Math.round(r.height),fs:s.fontSize,fw:s.fontWeight,col:s.color,bg:s.backgroundColor,txt:e.textContent.trim()};};var q=function(s){return c.querySelector(s);};" +
      "var img=q('.bfm-stage img');return {card:R(c),photo:img?{src:img.getAttribute('src'),ok:img.complete&&img.naturalWidth>0}:null,line:R(q('.bfm-line')),title:R(q('.bfm-title')),sub:R(q('.bfm-sub')),price:R(q('.bfm-price')),buy:R(q('.bfm-buy')),rail:R(q('.bfm-rail'))," +
      "acts:[].map.call(c.querySelectorAll('.bfm-rail .bfm-act'),function(a){var r=a.getBoundingClientRect();return [a.getAttribute('data-mact'),a.textContent.trim(),Math.round(r.height),Math.round(r.width)];}),pic:R(q('.bfm-pic')),badge:R(q('.bfm-badge')),full:document.getElementById('homeMarketList').classList.contains('is-full'),bar:(document.getElementById('bf-tabbar')||{getBoundingClientRect:function(){return {top:0};}}).getBoundingClientRect().top};})()");
    check(at + "a full-screen card (the screen wide, down to the bar) with its photo", cd.full && cd.card.w === w && cd.card.l === 0 && !!cd.photo && cd.photo.ok, J([cd.card, cd.photo, cd.bar]));
    check(at + "the card's words: \"Hair & Beauty · North Park · 0.7 mi\", the title " + HM.INFO.TITLE_WEIGHT + " " + HM.INFO.TITLE_FONT + " px, Rosa Diaz, \"35 BFC\" gold " + HM.INFO.PRICE_FONT + " px, Buy " + HM.INFO.BUY_H + " px",
      cd.line.txt === "Hair & Beauty · North Park · 0.7 mi" && cd.title.txt === "Fade and beard trim" && cd.title.fs === HM.INFO.TITLE_FONT + "px" && /^Rosa Diaz/.test(cd.sub.txt) &&
      cd.price.txt === "35 BFC" && cd.price.col === rgb(HM.INFO.PRICE) && cd.price.fs === HM.INFO.PRICE_FONT + "px" && cd.buy.txt === "Buy" && cd.buy.h === HM.INFO.BUY_H && cd.buy.r <= w, J([cd.line, cd.title, cd.price, cd.buy]));
    check(at + "the rail: the seller's " + HM.RAIL.AVATAR + " px picture with a follow, then " + HM.RAIL.MARKET.join(", ") + " (each 44 px or more); no Tip; " + HM.RAIL.RIGHT + " px from the right",
      // NAMED (Dec 11 2026, SCM-2): the buttons in HM.RAIL.MARKET's order by data-mact; Like and Save show counts (0 here; Like's word too while
      // nobody has liked, shown only on a phone), Ask and Share their words. BEFORE J(cd.acts.map(a => a[1])) === J(HM.RAIL.MARKET), the words alone
      J(cd.acts.map(a => a[0])) === J(HM.RAIL.MARKET.map(x => x.toLowerCase())) && J(cd.acts.map(a => a[1])) === J(["0Like", "Ask", "0", "Share"]) && cd.acts.every(a => a[2] >= 44 && a[3] >= 44) && cd.pic.w === HM.RAIL.AVATAR && !!cd.badge && w - cd.rail.r === HM.RAIL.RIGHT &&
      (await ev("!/Tip/.test(document.getElementById('homeMarketList').textContent)")), J([cd.acts, cd.pic, cd.rail]));
    const cats = await ev("[].map.call(document.querySelectorAll('#homeMarketChips .bfh-chip'),function(c){return [c.textContent.trim(),c.getAttribute('aria-pressed')];})");
    check(at + "the category chips: All (on), then the categories", cats.length > 5 && cats[0][0] === "All" && cats[0][1] === "true" && cats.some(c => c[0] === "Hair & Beauty"), J(cats.slice(0, 6)));
    tb = await ev(TABS);
    check(at + "Market is the tab, underlined; its dot is gone, and the visit is recorded (POST /api/home/market/seen)",
      tb.body === "market" && tb.kept === "market" && !tb.tabs.find(t => t.id === "tabMarket").dot && calls(/^POST \/api\/home\/market\/seen$/).length >= 1 &&
      !!(H1S.db.t.home_prefs.find(x => x.user_id === ROSE.id) || {}).market_seen_at, J(tb.tabs.find(t => t.id === "tabMarket")));
    await ev("scrollTo(0,0),true");
    await pageChecks(at);
    await shot("market");
    const card1 = '#homeMarketList .bfm-card[data-listing="' + h1l(1) + '"] ';
    await tap(card1 + '[data-mact="like"]'); await waitFor("document.querySelector(" + J(card1 + '[data-mact="like"]') + ").getAttribute('aria-pressed')==='true'", 30);
    await tap(card1 + '[data-mact="save"]'); await waitFor("document.querySelector(" + J(card1 + '[data-mact="save"]') + ").getAttribute('aria-pressed')==='true'", 30);
    const sv = await ev("(document.querySelector(" + J(card1 + '[data-mact="save"]') + ")||{}).textContent");
    check(at + "Like and Save: one POST each, stored (listing_likes, listing_saves), pressed, Save reads 1 (the server's count; NAMED Dec 11 2026, SCM-2: BEFORE Save read Saved)",
      calls(/^POST \/api\/listings\/[^/]+\/like$/).length === 1 && calls(/^POST \/api\/listings\/[^/]+\/save$/).length === 1 && H1S.db.t.listing_likes.some(x => x.user_id === ROSE.id && x.listing_id === h1l(1)) &&
      H1S.db.t.listing_saves.some(x => x.user_id === ROSE.id && x.listing_id === h1l(1)) && String(sv).trim() === "1" /* NAMED (Dec 11 2026, SCM-2): BEFORE "Saved" */, J([calls(/listings/), sv]));
    await tap(card1 + '[data-mact="save"]'); await waitFor("document.querySelector(" + J(card1 + '[data-mact="save"]') + ").getAttribute('aria-pressed')==='false'", 30);
    check(at + "Save again: a DELETE, the row gone", calls(/^DELETE \/api\/listings\/[^/]+\/save$/).length === 1 && !H1S.db.t.listing_saves.some(x => x.user_id === ROSE.id && x.listing_id === h1l(1)));
    await ev("(function(){window.__shared=null;navigator.share=function(o){window.__shared=o;return Promise.resolve();};return true;})()");
    await tap(card1 + '[data-mact="share"]'); await sleep(200);
    check(at + "Share hands the listing's address to the phone's share sheet", J(await ev("window.__shared")) === J({ title: "Fade and beard trim", url: "https://bizforceai.net/listing/" + h1l(1) }), J(await ev("window.__shared")));
    await tap(card1 + ".bfm-badge"); await waitFor("document.querySelector(" + J(card1 + ".bfm-badge") + ").hidden", 30);
    check(at + "the rail's follow: one POST /api/follows, the plus goes", H1S.db.t.follows.some(x => x.follower_id === ROSE.id && x.following_id === H1P.A));
    // a member: Buy asks first, then buys through the existing route; Ask opens the question sheet and sends to the Inbox
    const buysBefore = calls(/\/buy$/).length;
    await tap(card1 + '[data-mact="buy"]');
    await waitFor("!document.getElementById('homeSheet').hidden&&!!document.getElementById('homeBuyYes')", 20);
    const bs = await ev("(function(){var s=document.getElementById('homeSheet');return {h2:(s.querySelector('h2')||{}).textContent,yes:(document.getElementById('homeBuyYes')||{}).textContent,focus:document.activeElement&&document.activeElement.id,cardSheet:!!document.getElementById('bf-buy-sheet')};})()");
    check(at + "a member's Buy asks first: \"Buy Fade and beard trim?\", \"Buy for 35 BFC\" (focused), Cancel; nothing bought yet",
      bs.h2 === "Buy Fade and beard trim?" && bs.yes === "Buy for 35 BFC" && bs.focus === "homeBuyYes" && !bs.cardSheet && calls(/\/buy$/).length === buysBefore, J(bs));
    const sc2 = await ev(SHEET_CLEAR);
    check(at + "the Buy sheet ends above the bottom bar, its buttons clear of it", sc2.bottom <= sc2.bar && sc2.hidden.length === 0, J(sc2));
    await pageChecks(at + "(Buy open) ", { cover: true });
    await tap("#homeBuyYes");
    await waitFor("/Purchase complete/.test((document.getElementById('homeSheetNote')||{}).textContent||'')", 30);
    check(at + "Buy for 35 BFC: one POST /api/marketplace/listings/:id/buy (the existing route), \"Purchase complete. New balance: 965 BFC\"",
      calls(/^POST \/api\/marketplace\/listings\/[^/]+\/buy$/).length === buysBefore + 1 && /New balance: 965 BFC/.test(await ev("document.getElementById('homeSheetNote').textContent")));
    await tap("#homeSheetClose"); await sleep(150);
    await tap(card1 + '[data-mact="ask"]');
    await waitFor("!!document.getElementById('homeAskText')", 20);
    const as = await ev("(function(){var t=document.getElementById('homeAskText');return {h2:(document.querySelector('#homeSheet h2')||{}).textContent,val:t.value,fs:getComputedStyle(t).fontSize,panel:!!document.getElementById('bf-members-panel')};})()");
    check(at + "a member's Ask: \"Ask Rosa Diaz\", the question started (16 px text), no members panel", as.h2 === "Ask Rosa Diaz" && /^Hi, a question about Fade and beard trim/.test(as.val) && as.fs === "16px" && !as.panel, J(as));
    await ev("(function(){document.getElementById('homeAskSend').click();return true;})()");
    await waitFor("/inbox\\.html/.test(location.pathname)", 40);
    // NAMED (Nov 28 2026, CB1B): BEFORE the Inbox opened as /inbox.html?with=<seller>; AFTER the listing is named too (&listing=<id>, the
    // shared messageSellerUrl), so the conversation shows which listing it is about
    check(at + "Send: one POST /api/messages to the seller with the listing's address, then the Inbox with her, the listing named", calls(/^POST \/api\/messages$/).length === 1 &&
      (await ev("location.pathname+location.search")) === "/inbox.html?with=" + H1P.A + "&listing=" + h1l(1), J(await ev("location.pathname+location.search")));
    // the category chip
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0&&document.querySelectorAll('#homeMarketChips [data-cat]').length>1", 60);
    tb = await ev(TABS);
    check(at + "a reload opens Market again (kept on this device), and with nothing new listed since her visit, no dot", tb.body === "market" && !tb.tabs.find(t => t.id === "tabMarket").dot, J(tb.tabs.find(t => t.id === "tabMarket")));
    await tap('#homeMarketChips [data-cat="art"]');
    await waitFor("document.querySelector('#homeMarketChips [data-cat=\"art\"]').getAttribute('aria-pressed')==='true'&&document.querySelectorAll('#homeMarketList .bfm-card').length>0&&[].every.call(document.querySelectorAll('#homeMarketList .bfm-card'),function(c){return /Art/.test(c.querySelector('.bfm-line').textContent);})", 40);
    const artWant = (await HT_.marketFeed(H1S.deps, ROSE.id, { category: "art" })).body.listings.map(x => x.id);
    check(at + "a category chip: only that category, in the lib's order (GET /api/home/market?category=art)", J(await ev("[].map.call(document.querySelectorAll('#homeMarketList .bfm-card'),function(c){return c.getAttribute('data-listing');})")) === J(artWant) &&
      calls(/^GET \/api\/home\/market\?category=art$/).length >= 1, J([await ev("[].map.call(document.querySelectorAll('#homeMarketList .bfm-card'),function(c){return c.getAttribute('data-listing');})"), artWant]));

    // 6. a free account: Buy opens the Buy with BizCash sheet (NAMED (Nov 28 2026, CB1): BEFORE card checkout is coming), Ask opens the members panel; Save still works
    at = "H1 Market, a free account, at " + w + ": ";
    H1S.free = true;
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0", 60);
    await sleep(400);
    const card2 = '#homeMarketList .bfm-card[data-listing="' + h1l(2) + '"] ';
    const fb0 = calls(/\/buy$|\/api\/messages$/).length;
    await tap(card2 + '[data-mact="buy"]'); await sleep(300);
    const fbuy = await ev("(function(){var s=document.getElementById('bf-buy-sheet');return {sheet:!!s,h2:s&&(s.querySelector('h2')||{}).textContent,mine:!document.getElementById('homeSheet').hidden};})()");
    // NAMED (Nov 28 2026, CB1): BEFORE "Card checkout is coming". AFTER the members sheet, "Buy with BizCash" (the owner's words)
    check(at + "Buy: \"Buy with BizCash\" (the members sheet), not the member's buy sheet, nothing sent", fbuy.sheet && fbuy.h2 === "Buy with BizCash" && !fbuy.mine && calls(/\/buy$|\/api\/messages$/).length === fb0, J(fbuy));
    await pageChecks(at + "(the sheet open) ", { cover: true });
    await ev("(function(){var s=document.getElementById('bf-buy-sheet');if(s)s.parentNode.removeChild(s);return true;})()");
    await tap(card2 + '[data-mact="ask"]'); await sleep(300);
    // NAMED (Nov 28 2026, CB1B, the owner's choice A): BEFORE a free account's Ask opened the members panel; AFTER it opens the same
    // question sheet a member gets (the server decides: a listing named, its seller, verified email, rate limits). Nothing is sent until Send.
    const fask = await ev("({panel:!!document.getElementById('bf-members-panel'),mine:!document.getElementById('homeSheet').hidden,ask:!!document.getElementById('homeAskText')})");
    check(at + "Ask: the question sheet (as a member gets), no members panel, nothing sent yet", !fask.panel && fask.mine && fask.ask && calls(/\/buy$|\/api\/messages$/).length === fb0, J(fask));
    await tap("#homeSheetClose"); await sleep(150);
    await tap(card2 + '[data-mact="save"]'); await waitFor("document.querySelector(" + J(card2 + '[data-mact="save"]') + ").getAttribute('aria-pressed')==='true'", 30);
    check(at + "Save works for a free account too", H1S.db.t.listing_saves.some(x => x.user_id === ROSE.id && x.listing_id === h1l(2)));
    H1S.free = false;

    // 7. the Market dot comes back only for a new listing
    at = "H1 the Market dot at " + w + ": ";
    await tap("#tabFollowing"); await sleep(200);
    H1S.db.t.marketplace_listings.push({ id: h1l(20), slug: null, seller_id: H1P.B, title: "Lash lift", description: "", price_bfc: 30, category_slug: "hair_beauty", category: "hair_beauty", listing_kind: "service", media: [], status: "active", created_at: new Date(NOW + 60000).toISOString() });
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("document.getElementById('tabMarket').classList.contains('has-dot')", 40);
    tb = await ev(TABS);
    check(at + "a member lists something after her last visit: the dot is back on Market (and only there)", tb.tabs.filter(t => t.dot).map(t => t.id).join() === "tabMarket" && tb.body === "following", J(tb.tabs.map(t => [t.id, t.dot])));

    // 8. Search: from Market, the groups for "hair", See all, the People filter, paging, recent searches, the privacy rules, back
    at = "H1 Search at " + w + ": ";
    await tap("#tabMarket"); await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0", 60);
    await tap("#feedSearch");
    await waitFor("!document.getElementById('homeSearch').hidden&&!!document.getElementById('homeSearchInput')", 20);
    const sf = await ev("(function(){var i=document.getElementById('homeSearchInput'),r=i.getBoundingClientRect(),b=document.querySelector('.bfh-s-box').getBoundingClientRect(),k=document.getElementById('homeSearchBack').getBoundingClientRect();" +
      "return {fs:getComputedStyle(i).fontSize,focus:document.activeElement===i,box:{h:Math.round(b.height),l:Math.round(b.left),r:Math.round(b.right)},back:{w:Math.round(k.width),h:Math.round(k.height)},scopes:[].map.call(document.querySelectorAll('#homeSearch [data-scope]'),function(c){return [c.textContent.trim(),c.getAttribute('aria-pressed')];}),hint:(document.getElementById('homeSearchBody')||{}).textContent};})()");
    check(at + "the field: 16 px text (no zoom on a phone), focused, " + HM.SEARCH.FIELD_H + " px; Back " + HM.SEARCH.BACK + " px; the filters " + HM.SEARCH.SCOPES.join(", ") + " (All on)",
      sf.fs === "16px" && sf.focus && sf.box.h === HM.SEARCH.FIELD_H && sf.box.r <= w && sf.back.w === HM.SEARCH.BACK && sf.back.h === HM.SEARCH.BACK &&
      J(sf.scopes.map(s => s[0])) === J(HM.SEARCH.SCOPES) && sf.scopes[0][1] === "true", J(sf));
    await ev("(function(){var i=document.getElementById('homeSearchInput');i.value='hair';i.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));return true;})()");
    await waitFor("document.querySelectorAll('#homeSearchBody .bfh-s-group').length>0", 40);
    const sw = (await SR_.search(H1S.deps, ROSE.id, { q: "hair", scope: "all" })).body.groups;
    const sg = await ev("[].map.call(document.querySelectorAll('#homeSearchBody .bfh-s-group'),function(g){return {label:(g.querySelector('.bfh-lbl')||{}).textContent,all:!!g.querySelector('[data-seeall]'),n:g.querySelectorAll('.bfh-row,.bfh-l,.bfh-tile,.bfh-need').length,txt:g.textContent};})");
    const wantG = HM.SEARCH.GROUPS.filter(g => sw[g.toLowerCase()] && sw[g.toLowerCase()].items.length);
    check(at + "\"hair\": the groups the lib answers (" + wantG.join(", ") + "), each with the lib's count, See all where it has more",
      J(sg.map(g => g.label)) === J(wantG) && sg.every(g => g.n === sw[g.label.toLowerCase()].items.length && g.all === !!sw[g.label.toLowerCase()].more) && wantG.length === 4, J([sg.map(g => [g.label, g.n, g.all]), Object.keys(sw).map(k => [k, sw[k].items.length, sw[k].more])]));
    check(at + "the privacy rules hold in what is shown: nobody who blocked her, muted, suspended or adult; no Followers-only or pending post",
      sg.every(g => !/Fiona|Milo|Xavier|XXX|circle/.test(g.txt)), J(sg.map(g => g.txt.slice(0, 120))));
    check(at + "the search is kept in recent searches (this device)", J(await ev("JSON.parse(localStorage.getItem('bf_recent_searches')||'[]')")) === J(["hair"]));
    await ev("scrollTo(0,0),true");
    await pageChecks(at, { cover: true });
    await shot("search");
    await tap('#homeSearch [data-scope="people"]');
    await waitFor("document.querySelector('#homeSearch [data-scope=\"people\"]').getAttribute('aria-pressed')==='true'&&!!document.getElementById('homeScoped')", 40);
    const pw = (await SR_.search(H1S.deps, ROSE.id, { q: "hair", scope: "people" })).body.items;
    const pr = await ev("[].map.call(document.querySelectorAll('#homeScoped .bfh-row'),function(r){return (r.querySelector('.bfh-name')||{}).textContent;})");
    check(at + "the People filter: the lib's people for \"hair\" (" + pw.length + "), each with Follow or Following", J(pr) === J(pw.map(x => x.name)) && pw.length > 0, J([pr, pw.map(x => x.name)]));
    await pageChecks(at + "(People) ", { cover: true });
    await shot("search-people");
    await ev("(function(){var i=document.getElementById('homeSearchInput');i.value='painter';i.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));return true;})()");
    await waitFor("document.querySelectorAll('#homeScoped .bfh-row').length===20&&!!document.getElementById('homeSearchMore')", 40);
    await tap("#homeSearchMore");
    await waitFor("document.querySelectorAll('#homeScoped .bfh-row').length===22", 40);
    check(at + "paging: 20 painters, then More gives the last 2 (22), More gone", (await ev("document.querySelectorAll('#homeScoped .bfh-row').length")) === 22 && !(await ev("!!document.getElementById('homeSearchMore')")) &&
      calls(/^GET \/api\/search\?q=painter&scope=people&cursor=o20$/).length === 1, J(calls(/painter/)));
    const priv = {};
    for (const qq of ["fiona", "milo", "xavier", "xxx", "freddie", "circle"]) priv[qq] = (await SR_.search(H1S.deps, ROSE.id, { q: qq, scope: "all" })).body.groups;
    const cnt = g => Object.keys(g).reduce((s, k) => s + g[k].items.length, 0);
    check(at + "the lib behind it: blocked (fiona), muted (milo), suspended (xavier), adult (xxx) and a Followers-only post (circle) find nothing; a free account (freddie) is found as a person",
      ["fiona", "milo", "xavier", "xxx", "circle"].every(k => cnt(priv[k]) === 0) && priv.freddie.people.items.some(x => x.user_id === H1P.FR), J(Object.keys(priv).map(k => [k, cnt(priv[k])])));
    await tap('#homeSearch [data-scope="all"]');
    await ev("(function(){var c=document.getElementById('homeSearchClear');c.click();return true;})()");
    await waitFor("!!document.getElementById('homeRecentClear')", 30);
    const rc = await ev("[].map.call(document.querySelectorAll('#homeSearchBody [data-recent]'),function(b){return b.getAttribute('data-recent');})");
    check(at + "an empty field shows recent searches, newest first, with Clear", J(rc) === J(["painter", "hair"]), J(rc));
    await tap("#homeRecentClear"); await sleep(150);
    check(at + "Clear empties them (the key removed)", (await ev("localStorage.getItem('bf_recent_searches')")) === null && !(await ev("!!document.querySelector('#homeSearchBody [data-recent]')")));
    await tap("#homeSearchBack"); await sleep(250);
    tb = await ev(TABS);
    check(at + "Back returns to Market, the tab it came from", tb.body === "market" && tb.market && (await ev("document.getElementById('homeSearch').hidden")) === true, J(tb.body));
    await tap("#tabLocal"); await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0", 60);
    await tap("#feedSearch"); await waitFor("!document.getElementById('homeSearch').hidden", 20);
    await ev("(function(){var e=new KeyboardEvent('keydown',{key:'Escape',bubbles:true});document.getElementById('homeSearchInput').dispatchEvent(e);return true;})()"); await sleep(250);
    tb = await ev(TABS);
    check(at + "from Local, Escape (or Back) returns to Local", tb.body === "local" && tb.local, J(tb.body));

    // 9. storage that throws: Home still opens (Following), the tabs and Search still work, nothing kept
    at = "H1 storage refused at " + w + ": ";
    const { identifier: noStore } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "(function(){var g=Storage.prototype.getItem,s=Storage.prototype.setItem,r=Storage.prototype.removeItem;var bad=function(k){return k==='bf_home_tab'||k==='bf_recent_searches';};" +
      "Storage.prototype.getItem=function(k){if(bad(k))throw new Error('refused');return g.apply(this,arguments);};Storage.prototype.setItem=function(k){if(bad(k))throw new Error('refused');return s.apply(this,arguments);};Storage.prototype.removeItem=function(k){if(bad(k))throw new Error('refused');return r.apply(this,arguments);};})();" });
    const errs0 = exceptionsSeen().length;
    await open(cdp, origin, "home.html", w, h, true);
    await waitFor("!!document.body.getAttribute('data-home-tab')", 40);
    const st1 = await ev("document.body.getAttribute('data-home-tab')");
    await tap("#tabMarket"); await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0", 60);
    await tap("#feedSearch"); await waitFor("!document.getElementById('homeSearch').hidden", 20);
    await ev("(function(){var i=document.getElementById('homeSearchInput');i.value='hair';i.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));return true;})()");
    const st2 = await waitFor("document.querySelectorAll('#homeSearchBody .bfh-s-group').length>0", 40);
    await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: noStore });
    check(at + "Home opens on Following, Market and Search work, and no script error", st1 === "following" && st2 && exceptionsSeen().length === errs0, J([st1, st2, exceptionsSeen().slice(errs0)]));

    // 10. the Verified race on seller.html: bf-verified.js late, then the seller's data late; the badge drawn once both ways
    {
      at = "H1 the storefront's Verified badge at " + w + ": ";
      const REC = "(function(){var R=window.__vrace={};new MutationObserver(function(){var n=document.getElementById('sfName');" +
        "if(R.dataAt===undefined&&n&&/Rose/.test(n.textContent)){R.dataAt=performance.now();R.libAtData=!!window.bfVerified;}" +
        "if(R.badgeAt===undefined&&n&&n.querySelector('[data-bf-verified]'))R.badgeAt=performance.now();}).observe(document,{subtree:true,childList:true,characterData:true});})();";
      const { identifier: recId } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: REC });
      const run = async (verifiedDelay, sellerDelay) => {
        Object.assign(H1S, { verifiedDelay, sellerDelay });
        await open(cdp, origin, "seller.html?u=rose", w, h, true);
        const drawn = await waitFor("!!document.querySelector('#sfName [data-bf-verified]')&&window.__vrace.dataAt!==undefined", 60);
        await sleep(300);
        const o = await ev("({race:window.__vrace,n:document.querySelectorAll('#sfName [data-bf-verified]').length,reason:(document.querySelector('#sfName [data-bf-verified]')||{getAttribute:function(){return null;}}).getAttribute('data-bf-verified')})");
        Object.assign(H1S, { verifiedDelay: 0, sellerDelay: 0 });
        return Object.assign(o, { drawn });
      };
      const late = await run(1500, 0), early = await run(0, 1500);
      await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: recId });
      check(at + "bf-verified.js held back 1500 ms (not yet run when Rose's name is drawn): the badge is drawn once, after it loads",
        late.drawn && late.race.libAtData === false && late.race.badgeAt > late.race.dataAt && late.n === 1 && late.reason === "member", J(late));
      check(at + "the seller's data held back 1500 ms (bf-verified.js already run): the badge is drawn once, with the name",
        early.drawn && early.race.libAtData === true && early.n === 1 && early.reason === "member", J(early));
    }
  }
  // 11. NAMED (Nov 25 2026, H1B, owner rule): the mist is never on Home (For You, Local, Following, Market, the Search screen)
  // or the Create (+) composer, phone or desktop; it is on HQ, Profile and Inbox exactly as before (phone: 56 x 56, 16 px from
  // the right, 16 px above the bottom bar). The presence script still loads on Home and the composer (the music player needs
  // it): only TMX_NO_MIST_PAGES keeps the mist away. The Guide tab is where it was: on the pages that load termaximus-guide.js.
  {
    const MIST = "(function(){var m=document.getElementById('tmx-presence-root'),b=document.getElementById('bf-tabbar');var vb=b&&getComputedStyle(b).display!=='none'&&b.getBoundingClientRect().height>0;" +
      "var r=m&&m.getBoundingClientRect();return {script:!!document.querySelector('script[src*=\"termaximus-presence\"]'),guideScript:!!document.querySelector('script[src*=\"termaximus-guide\"]'),guide:!!document.getElementById('tmx-guide-tab')," +
      "mist:m?{w:Math.round(r.width),h:Math.round(r.height),right:Math.round(innerWidth-r.right),aboveBar:vb?Math.round(b.getBoundingClientRect().top-r.bottom):null}:null};})()";
    const none = (at, label, x) => check(at + label + ": no mist (the presence script still loads); the Guide tab as before (" + (x.guideScript ? "drawn" : "not on this page") + ")",
      !!x && x.script && x.mist === null && x.guide === x.guideScript, J(x));
    for (const w of [360, 390, 430, 1440]) {
      const phone = w !== 1440, h = phone ? (HTS[w] || 844) : 900;
      const at = "H1B the mist at " + w + ": ";
      const shotAt = async name => { if (w === 390) { await sleep(300); const r = await cdp.send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(path.join(H1_OUT, name + ".png"), Buffer.from(r.data, "base64")); } };
      await fresh();
      await open(cdp, origin, "home.html", w, h, phone);
      await clearKeys();
      await open(cdp, origin, "home.html", w, h, phone);
      await waitFor("document.querySelectorAll('#homeSuggest .bfh-row').length>0", 60);
      none(at, "Home, Following (nobody followed: the suggestions)", await ev(MIST));
      await tap("#tabLocal"); await waitFor("document.querySelectorAll('#homeLocalFeed [data-post]').length>0", 60); await settle();
      none(at, "Home, Local", await ev(MIST));
      await tap("#tabMarket"); await waitFor("document.querySelectorAll('#homeMarketList .bfm-card').length>0", 60); await settle();
      none(at, "Home, Market", await ev(MIST));
      if (phone) {
        // NAMED (Dec 5 2026, FL1): BEFORE For You opened its Coming soon sheet and Close shut it; AFTER For You is a tab
        // (its panel, GET /api/feed/foryou), and Market is chosen again so the Search step starts where it did.
        await tap("#tabForYou"); await waitFor("(function(){var p=document.getElementById('homeForYou');return !!p&&!p.hidden&&document.body.getAttribute('data-home-tab')==='foryou';})()", 40); await settle();
        none(at, "Home, For You (its tab)", await ev(MIST));
        await shotAt("foryou");
        await tap("#tabMarket"); await waitFor("document.getElementById('homeForYou').hidden", 40); await settle();
      }
      await tap("#feedSearch"); await waitFor("!document.getElementById('homeSearch').hidden", 40); await settle();
      none(at, "Home, the Search screen", await ev(MIST));
      await open(cdp, origin, "compose.html", w, h, phone);
      none(at, "the Create (+) composer (compose.html)", await ev(MIST));
      for (const [pg, label] of [["dashboard.html", "HQ"], ["profile.html", "Profile"], ["inbox.html", "Inbox"]]) {
        await open(cdp, origin, pg, w, h, phone);
        await waitFor("!!document.getElementById('tmx-presence-root')", 30);
        const x = await ev(MIST);
        check(at + label + " (" + pg + "): the mist, as before" + (phone ? " (56 x 56, 16 px from the right, 16 px above the bottom bar)" : " (the desktop mist, 110 x 110)") + "; the Guide tab as before",
          !!x && x.script && !!x.mist && x.guide === x.guideScript && (phone ? x.mist.w === 56 && x.mist.h === 56 && x.mist.right === 16 && x.mist.aboveBar === 16 : x.mist.w === 110 && x.mist.h === 110), J(x));
        if (pg === "dashboard.html") await shotAt("hq");
      }
    }
  }
  console.log("    screenshots: " + H1_OUT);
}

/* ══ HOTFIX-G1 (Nov 25 2026): PHONE_COMPARE ═════════════════════════════════════════════════════════════════════
   NAMED (Nov 25 2026, HOTFIX-G1): THE PHONE BASELINES. LR-3B shifted every phone page 40 px to the right (the Guide's
   "room") and no check noticed, because only 1440 had a baseline. PHONE_COMPARE gives every page of lib/appMap.json a
   baseline at 360, 390 and 430, measured like the 1440 one (animations paused from the first paint; every visible
   element's box measured twice 700 ms apart, an element that moved between the two set aside as moving).
     PHONE_COMPARE=record  writes <PHONE_COMPARE_DIR>/phone-baseline-<page>-<width>.json for the batch's pages, from the
                           frontend in BIZFORCE_FRONTEND_DIR (the baselines were recorded from frontend f73aec1, the last
                           before LR-3B, exported read-only with git archive, with this file's own fixtures)
     PHONE_COMPARE=1       compares the batch's pages at the three widths, element by element, with the baseline: every
                           element's box within 1 px (same tag, id and own text), nothing new, and the page height equal.
                           A change made on purpose has a named override, phone-override-<tag>--<page>-<width>.json,
                           which replaces the baseline for that page and width (the last tag in name order wins); each
                           override is written with its element-by-element proof (phone-proof-<tag>.json).
   The Guide-tab rule (guideRule) is not run in this mode: it judges the controls, PHONE_GUIDE runs it.
   PHONE_COMPARE_DIR defaults to Downloads\phone1. */
// a page with a query (seller.html?u=ana) is seller-u-ana
function compareKey(page, w) { return page.replace(/\.html(?=$|\?)/, "").replace(/[\/?=&]+/g, "-") + "-" + w; }
function compareBaseFile(page, w) { return path.join(COMPARE_DIR, "phone-baseline-" + compareKey(page, w) + ".json"); }
function compareOverrideFile(page, w) {
  const tail = "--" + compareKey(page, w) + ".json";
  const f = fs.readdirSync(COMPARE_DIR).filter(n => n.indexOf("phone-override-") === 0 && n.endsWith(tail)).sort();
  return f.length ? path.join(COMPARE_DIR, f[f.length - 1]) : null;
}
// the key of an element, with what is random about it masked: bf-support.js's two amount inputs ("sup" + six random
// characters), and Termaximus's shooting star (div#tmx-shoot), drawn at random moments over any page, is left out
function compareList(b) {
  return b.list.filter(x => !/^div\|tmx-shoot\|/.test(String(x[0]))).map(x => [String(x[0]).replace(/^input\|sup[a-z0-9]{6}([AN])\|/, (m, k) => "input|sup*" + k + "|"), x[1], x[2]]);
}
function phoneDiff(base, now) {
  const B = compareList(base), N = compareList(now);
  const movingKeys = new Set(B.filter(x => x[2]).map(x => x[0]).concat(N.filter(x => x[2]).map(x => x[0])));
  const pool = new Map();
  N.filter(x => !movingKeys.has(x[0])).forEach(x => { if (!pool.has(x[0])) pool.set(x[0], []); pool.get(x[0]).push(x[1]); });
  const missing = [];
  B.filter(x => !movingKeys.has(x[0])).forEach(x => {
    const list = pool.get(x[0]) || [];
    const i = list.findIndex(bx => bx.every((v, k) => Math.abs(v - x[1][k]) <= 1));
    if (i < 0) missing.push(x[0] + " " + x[1].join(","));
    else list.splice(i, 1);
  });
  const extra = [];
  pool.forEach((list, k) => list.forEach(bx => extra.push(k + " " + bx.join(","))));
  return { missing, extra, moving: movingKeys.size, n: B.length, hBase: base.h, hNow: now.h };
}
function phoneCompare(page, w, base, now, ovName) {
  animatedText(page, w, now);   // LANG 2026-12-26: text of animated elements now compared. BEFORE: animated elements skipped entirely.
  const at = page + " at " + w + ": ";
  if (!base) { check(at + "a phone baseline exists", false, "none recorded"); return; }
  const d = phoneDiff(base, now), missing = d.missing, extra = d.extra;
  check(at + "every element's box equals the phone baseline" + (ovName ? " (" + path.basename(ovName) + ")" : " (f73aec1)") + " within 1 px (" + d.n + " elements, " + d.moving + " moving set aside), page height " + base.h + " = " + now.h,
    missing.length === 0 && extra.length === 0 && Math.abs(base.h - now.h) <= 1, J({ missing: missing.slice(0, 8), extra: extra.slice(0, 8), missingCount: missing.length, extraCount: extra.length }));
}
async function compareRun(cdp, origin) {
  fs.mkdirSync(COMPARE_DIR, { recursive: true });
  console.log("browserCheckPhone PHONE_COMPARE=" + COMPARE + " (frontend " + FRONTEND + "), batch " + BATCH + ", " + PAGES.length + " pages at " + PHONES.map(p => p[0]).join(", "));
  const { identifier } = await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: PAUSE });
  let n = 0;
  // the last batch also takes the real-seller storefront (the appMap's seller.html has no seller, so draws no Message or menu)
  const last = String(Math.ceil(ALL.length / 15));
  for (const page of BATCH === last ? PAGES.concat(["seller.html?u=ana"]) : PAGES) {
    for (const [w, h] of PHONES) {
      await open(cdp, origin, page, w, h, true);
      await evaluate(cdp, "scrollTo(0,0),true");
      const b = await evaluate(cdp, BOXES);
      if (COMPARE === "record") { fs.writeFileSync(compareBaseFile(page, w), J({ [page]: b })); n++; console.log("    " + page + " at " + w + ": " + b.list.length + " elements recorded (" + b.list.filter(x => x[2]).length + " moving), height " + b.h); }
      else if (COMPARE === "override") {
        // NAMED (Nov 25 2026, HOTFIX-G1): a change made on purpose. PHONE_COMPARE_TAG names it and PHONE_COMPARE_ALLOW is a
        // regular expression over element keys (tag|id|own text): the override is written ONLY if every element that differs
        // from what came before matches it (and the page height is equal, unless PHONE_COMPARE_HEIGHT=1 allows it); the
        // differences, element by element, are the proof (phone-proof-<tag>.json). What came before is the latest earlier
        // override of that page and width (by name: an lr3-/lr4- change, then an s4- Guide-tab fix), else the f73aec1 baseline.
        // an entry is "<key> <left,top,width,height>"; a key's own text may hold spaces, so the box is the last token
        const keyPart = x => x.slice(0, x.lastIndexOf(" ")), boxPart = x => x.slice(x.lastIndexOf(" ") + 1);
        // PHONE_COMPARE_SPEC=<file>: {"<page>": {tag, allow, inside, shift, height}} gives each page of the batch its own
        // settings (so one browser batch writes many pages' overrides); otherwise the PHONE_COMPARE_* settings
        const SPECF = process.env.PHONE_COMPARE_SPEC, spec = SPECF ? JSON.parse(fs.readFileSync(SPECF, "utf8"))[page] : null;
        if (SPECF && !spec) throw new Error("PHONE_COMPARE_SPEC has no entry for " + page);
        const opt = k => spec ? (spec[k] === undefined ? "" : String(spec[k])) : (process.env["PHONE_COMPARE_" + k.toUpperCase()] || "");
        const tag = opt("tag"), allow = new RegExp(opt("allow") || "^$");
        if (!/^[a-z0-9-]+$/.test(tag || "")) throw new Error("PHONE_COMPARE_TAG: lower-case letters, digits and dashes");
        const tail = "--" + compareKey(page, w) + ".json";
        const prior = fs.readdirSync(COMPARE_DIR).filter(f => f.indexOf("phone-override-") === 0 && f.endsWith(tail) && f < "phone-override-" + tag + tail).sort().pop();
        const baseFile = prior ? path.join(COMPARE_DIR, prior) : compareBaseFile(page, w);
        const base = JSON.parse(fs.readFileSync(baseFile, "utf8"))[page], d = phoneDiff(base, b);
        // PHONE_COMPARE_INSIDE=<key prefix> (e.g. div|bfMusicPopout|): a changed element whose box lies inside that element's
        // box (the earlier box for one gone, the new box for one new) is inside the change; the element itself must be allowed
        // Several prefixes may be given, separated by ";", and every element with such a key counts (each link of a list).
        const insideKey = opt("inside"), insideKeys = insideKey ? insideKey.split(";") : [];
        const boxesOf = list => compareList(list).filter(e => insideKeys.some(k => String(e[0]).indexOf(k) === 0)).map(e => e[1]);
        const inBefore = boxesOf(base), inNow = boxesOf(b);
        const within = (s, boxes) => { const v = boxPart(s).split(",").map(Number);
          return boxes.some(box => v[0] >= box[0] - 1 && v[1] >= box[1] - 1 && v[0] + v[2] <= box[0] + box[2] + 1 && v[1] + v[3] <= box[1] + box[3] + 1); };
        // PHONE_COMPARE_SHIFT=1: an element gone and an element new with the same key, the same left, width and height
        // is the same element moved straight down or up (text added above it); it is listed as shifted, never as allowed.
        // A sideways move (the 40 px room) or a resize is never a shift.
        // PHONE_COMPARE_SHIFT=v: the same, but the height may change too (text added inside it): same key, left and width.
        // Either way nothing that moved sideways or changed width is ever a shift. Pairs are taken in page order.
        const shifted = [], gone = d.missing.slice(), nu = d.extra.slice(), SH = opt("shift");
        const boxIn = x => boxPart(x).split(",").map(Number);
        if (SH === "1" || SH === "v") for (let i = 0; i < gone.length; i++) {
          const k = keyPart(gone[i]), bx = boxIn(gone[i]);
          const j = nu.findIndex(x => keyPart(x) === k && (y => Math.abs(y[0] - bx[0]) <= 1 && Math.abs(y[2] - bx[2]) <= 1 && (SH === "v" || Math.abs(y[3] - bx[3]) <= 1))(boxIn(x)));
          if (j >= 0) { shifted.push(gone[i] + " -> " + boxIn(nu[j]).join(",")); gone.splice(i, 1); nu.splice(j, 1); i--; }
        }
        const insideGone = gone.filter(x => !allow.test(keyPart(x)) && within(x, inBefore)), insideNew = nu.filter(x => !allow.test(keyPart(x)) && within(x, inNow));
        const outside = gone.filter(x => !allow.test(keyPart(x)) && insideGone.indexOf(x) < 0).concat(nu.filter(x => !allow.test(keyPart(x)) && insideNew.indexOf(x) < 0));
        const hOk = Math.abs(d.hBase - d.hNow) <= 1 || opt("height") === "1";
        // nothing differs at this width: no override is needed (and none is written: what came before still holds)
        const same = d.missing.length + d.extra.length === 0 && Math.abs(d.hBase - d.hNow) <= 1;
        if (same) check(page + " at " + w + ": override " + tag + ": unchanged from " + (prior || "f73aec1") + ", no override written", true);
        else check(page + " at " + w + ": override " + tag + ": only the named elements differ from " + (prior || "f73aec1") + " (" + d.missing.length + " gone, " + d.extra.length + " new, " + shifted.length + " shifted straight down or up, height " + d.hBase + " -> " + d.hNow + ")", outside.length === 0 && hOk, J({ outside: outside.slice(0, 8), hOk }));
        const ok = outside.length === 0 && hOk && !same;
        const ovFile = path.join(COMPARE_DIR, "phone-override-" + tag + "--" + compareKey(page, w) + ".json");
        if (ok) fs.writeFileSync(ovFile, J({ [page]: b }));
        else if (fs.existsSync(ovFile)) fs.unlinkSync(ovFile);   // a refused override never stands
        // the proof is written either way (ok false: what fell outside), so a refusal can be read
        const pf = path.join(COMPARE_DIR, "phone-proof-" + tag + ".json"), proof = fs.existsSync(pf) ? JSON.parse(fs.readFileSync(pf, "utf8")) : {};
        proof[compareKey(page, w)] = { ok, against: prior || "f73aec1 baseline", allow: allow.source, inside: insideKey || null, insideCount: insideGone.length + insideNew.length,
          outside, gone, new: nu, shifted, height: [d.hBase, d.hNow] };
        fs.writeFileSync(pf, J(proof, null, 1));
      }
      else {
        const ov = compareOverrideFile(page, w), file = ov || compareBaseFile(page, w);
        const base = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8"))[page] : null;
        phoneCompare(page, w, base, b, ov);
      }
    }
  }
  await cdp.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
  if (COMPARE === "record") console.log("  recorded " + n + " page-widths to " + COMPARE_DIR);
}

/* NAMED (Nov 25 2026, HOTFIX-G1): PHONE_SHOTS=<spec.json> takes viewport screenshots: [{file, page, w, h, at}], where "at" is a
   selector scrolled to the Guide tab's height (so the control the fix moved is shown beside the tab), or none for the top of
   the page. On dashboard.html it also writes the HQ facts: each orbit portal's disc (its left edge against the tab's right
   edge), the orbit's centre against the screen's, and the header card and the hero's right edges against the screen's. */
/* LANG 2026-12-26: PHONE_LANGSET=<folder>: every page of the batch at 360, 390, 430 and 1440, animations paused: its boxes (with
   the animated elements' words), its screenshot, and every visible text and placeholder with whether it stands in a part that is
   never translated. A page and width already in the folder is not taken again; no new page starts after 330 s. BEFORE: none. */
const LANG_TEXTS = String.raw`(function(){
  function shown(n){ for (var e = n; e && e.nodeType === 1; e = e.parentElement) { var c = getComputedStyle(e); if (c.display === "none" || c.visibility === "hidden") return false; } return true; }
  var out = [], w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT), n;
  function skip(e){ return e.closest('[translate="no"],[data-i18n-skip]') ? 1 : 0; }
  while ((n = w.nextNode())) { var p = n.parentElement, s = n.nodeValue.replace(/\s+/g, " ").trim(); if (!s || !p || /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/.test(p.tagName) || !shown(p)) continue; out.push([s, skip(p), p.tagName.toLowerCase() + (p.id ? "#" + p.id : "") + (typeof p.className === "string" && p.className ? "." + p.className.trim().split(/\s+/)[0] : "")]); }
  [].forEach.call(document.querySelectorAll("[placeholder],[title],[aria-label],[alt]"), function(e){ if (!shown(e)) return; ["placeholder", "title", "aria-label", "alt"].forEach(function(a){ var v = (e.getAttribute(a) || "").replace(/\s+/g, " ").trim(); if (v) out.push([v, skip(e), "@" + a + " " + e.tagName.toLowerCase() + (e.id ? "#" + e.id : "")]); }); });
  var t = document.getElementById("tmx-guide-tab"), r = t && t.getBoundingClientRect();
  return { lang: document.documentElement.lang, dir: document.documentElement.dir, sw: document.documentElement.scrollWidth, w: innerWidth, tab: r && r.width ? [Math.round(r.left), Math.round(r.right)] : null, texts: out };
})()`;
/* LANG 2026-12-26: PHONE_LANGMENUS=<folder>: on every page at 390 and 1440, one button of each kind is pressed (at most 24): what came
   into view and its place, then the ways a member closes it, in order: its own close button, Escape, the button again, a tap beside
   it, Back. Nothing leaves the page. Run in English and in Arabic with no dictionary, the two must mirror each other. BEFORE: none. */
const LANG_MENU_INIT = "(function(){window.alert=function(){};window.confirm=function(){return false;};window.prompt=function(){return null;};window.open=function(){return null;};try{HTMLInputElement.prototype.showPicker=function(){};}catch(e){}" +
  "document.addEventListener('click',function(e){var a=e.target.closest&&e.target.closest('a[href]');if(a&&!/^(#|javascript:)/.test(a.getAttribute('href')))e.preventDefault();if(e.target.type==='file')e.preventDefault();},true);document.addEventListener('submit',function(e){e.preventDefault();},true);" +
  "document.addEventListener('DOMContentLoaded',function(){var s=document.createElement('style');s.textContent='*,*::before,*::after{transition:none!important;animation-duration:.001s!important;animation-delay:0s!important}';document.documentElement.appendChild(s);});})()";
const LANG_MENU_LIB = String.raw`(function(){
  var L = window.__lm = {}, sleep = function(ms){ return new Promise(function(r){ setTimeout(r, ms); }); };
  L.seen = function(e){ var r = e.getBoundingClientRect(); if (r.width < 60 || r.height < 24 || r.right <= 0 || r.left >= innerWidth || r.bottom <= 0 || r.top >= innerHeight) return false; var c = getComputedStyle(e); if (c.visibility === "hidden" || c.pointerEvents === "none" && c.position === "fixed" && +c.opacity === 0) return false; for (var x = e; x && x.nodeType === 1; x = x.parentElement) { if (+getComputedStyle(x).opacity < 0.05) return false; } return true; };
  L.all = function(){ return [].filter.call(document.body.querySelectorAll("*"), function(e){ return !/^(SCRIPT|STYLE|SVG|PATH|OPTION|BR)$/i.test(e.tagName) && !e.closest("svg,canvas") && L.seen(e); }); };
  L.name = function(e){ return e.tagName.toLowerCase() + (e.id ? "#" + e.id : "") + (typeof e.className === "string" && e.className.trim() ? "." + e.className.trim().split(/\s+/).slice(0, 2).join(".") : ""); };
  L.mark = function(){ var kinds = {}, n = 0; [].forEach.call(document.querySelectorAll("button,summary,[role=button],[role=tab],[aria-haspopup],[aria-expanded],a[href='#']"), function(e){
      var r = e.getBoundingClientRect(), c = getComputedStyle(e); if (!r.width || !r.height || e.disabled || c.visibility === "hidden" || e.closest("[data-lm]")) return; var k = L.name(e).replace(/[0-9a-f]{6,}|\d+/g, "#"); if (kinds[k] || n >= 24) return; kinds[k] = 1; e.setAttribute("data-lm", String(n++)); }); return n; };
  L.press = async function(i){
    var b = document.querySelector('[data-lm="' + i + '"]'); if (!b) return { gone: true }; b.scrollIntoView({ block: "center" }); await sleep(60);
    var was = new Set(L.all()), y = scrollY, h0 = history.length; b.click(); await sleep(260);
    var fresh = L.all().filter(function(e){ return !was.has(e); }), set = new Set(fresh), top = fresh.filter(function(e){ return !set.has(e.parentElement); }).slice(0, 6), out = { b: L.name(b), y: Math.round(scrollY - y), open: top.map(function(e){ var r = e.getBoundingClientRect(); return [L.name(e), Math.round(r.left), Math.round(r.right), Math.round(r.top), Math.round(r.height), getComputedStyle(e).position]; }), closed: null, sw: document.documentElement.scrollWidth - document.documentElement.clientWidth };
    if (!top.length) return out; var big = top.filter(function(e){ return /fixed|absolute/.test(getComputedStyle(e).position) || e.matches("[role=dialog],[role=menu],[aria-modal]"); }); if (!big.length) { out.closed = "in place"; return out; }
    var shut = function(){ return big.every(function(e){ return !e.isConnected || !L.seen(e); }); }, x = null;
    big.forEach(function(e){ x = x || [].filter.call(e.querySelectorAll("button,[role=button],a"), function(q){ return L.seen(q) || q.getBoundingClientRect().width; }).filter(function(q){ return /close|cancel|done|dismiss|not now|إغلاق|إلغاء/i.test((q.getAttribute("aria-label") || "") + " " + q.className + " " + q.id + " " + q.textContent.trim().slice(0, 14)) || /^[×✕]$/.test(q.textContent.trim()); })[0]; });
    var ways = [["its button", function(){ if (x) x.click(); }], ["Escape", function(){ (document.activeElement || document.body).dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", code: "Escape", keyCode: 27, bubbles: true })); }], ["the button again", function(){ b.click(); }],
      ["a tap beside it", function(){ var e = document.elementFromPoint(innerWidth / 2, 6) || document.body; ["pointerdown", "mousedown", "pointerup", "mouseup"].forEach(function(t){ e.dispatchEvent(new MouseEvent(t, { bubbles: true, clientX: innerWidth / 2, clientY: 6 })); }); e.click(); }], ["Back", function(){ if (history.length > h0) history.back(); }]];
    for (var k = 0; k < ways.length; k++) { ways[k][1](); await sleep(200); if (shut()) { out.closed = ways[k][0]; return out; } }
    out.closed = "stays"; return out;
  }; return true; })()`;
async function langMenus(cdp, origin) {
  const t0 = Date.now(), widths = [[390, 844], DESK]; let n = 0, left = 0; fs.mkdirSync(LANGMENUS, { recursive: true });
  if (APPLANG) await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_app_lang','" + APPLANG + "');}catch(e){}" });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: LANG_MENU_INIT });
  const run = async x => { const r = await cdp.send("Runtime.evaluate", { expression: x, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error((r.exceptionDetails.exception || {}).description || r.exceptionDetails.text); return r.result.value; };
  for (const page of PAGES) for (const [w, h] of widths) {
    const file = path.join(LANGMENUS, page.replace(/[\/?=]/g, "_") + "@" + w + ".json"); if (fs.existsSync(file)) continue;
    if (Date.now() - t0 > (Number(process.env.PHONE_LANGSET_S) || 330) * 1000) { left++; continue; }
    const start = async () => { await open(cdp, origin, page, w, h, w !== DESK[0]); await evaluate(cdp, "scrollTo(0,0),true"); await run(LANG_MENU_LIB); return run("window.__lm.mark()"); };
    const got = []; let count = await start(), again = false;
    for (let i = 0; i < count; i++) {
      // the page is opened afresh after anything that did not close again; a button that is no longer there is looked for once more on a fresh page
      let r = null, fresh = i === 0 || again; if (again) { await start(); again = false; }
      const press = async () => { try { return await Promise.race([run("window.__lm.press(" + i + ")"), sleep(6000).then(() => ({ gone: true, why: "no answer" }))]); } catch (e) { return { gone: true, why: String(e.message).slice(0, 80) }; } };
      r = await press(); if (r.gone && !fresh) { await start(); r = await press(); }
      r.i = i; got.push(r); if (r.gone || r.closed === "stays" || (r.open && r.open.length > 1)) again = true;
    }
    fs.writeFileSync(file, J({ page, at: w, dir: await run("document.documentElement.dir"), got })); n++;
  }
  check("PHONE_LANGMENUS batch " + BATCH + ": " + n + " pages pressed, " + left + " left", left === 0);
}
async function langRun(cdp, origin) {
  const t0 = Date.now(), widths = [[360, 780], [390, 844], [430, 932], DESK]; let n = 0, left = 0;
  fs.mkdirSync(LANGSET, { recursive: true });
  if (APPLANG) await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: "try{localStorage.setItem('bf_app_lang','" + APPLANG + "');}catch(e){}" });
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: PAUSE });
  for (const page of PAGES) for (const [w, h] of widths) {
    const f = path.join(LANGSET, page.replace(/[\/?=]/g, "_") + "@" + w);
    if (fs.existsSync(f + ".json")) continue;
    if (LANGW.length && !LANGW.includes(w)) continue;
    if (Date.now() - t0 > (Number(process.env.PHONE_LANGSET_S) || 330) * 1000) { left++; continue; }
    await open(cdp, origin, page, w, h, w !== DESK[0]);
    await evaluate(cdp, "scrollTo(0,0),true");
    if (LANGPROBE) { fs.writeFileSync(f + ".json", J({ page, at: w, probe: await evaluate(cdp, LANGPROBE) })); n++; continue; }
    const b = await evaluate(cdp, BOXES), t = await evaluate(cdp, LANG_TEXTS);
    await shotPage(cdp, f + ".png", w);
    fs.writeFileSync(f + ".json", J(Object.assign({ page, at: w }, b, t))); n++;
  }
  check("PHONE_LANGSET batch " + BATCH + ": " + n + " captured, " + left + " left", left === 0);
}
async function shotsRun(cdp, origin) {
  const list = JSON.parse(fs.readFileSync(SHOTS, "utf8")), facts = [];
  for (const s of list) {
    await open(cdp, origin, s.page, s.w, s.h, true);
    await evaluate(cdp, "(function(){var t=document.getElementById('tmx-guide-tab'),e=" + J(s.at || "") + "&&document.querySelector(" + J(s.at || "") + ");" +
      "if(!e){scrollTo(0,0);return true;}var tr=t?t.getBoundingClientRect():{top:innerHeight*0.4};" +
      "scrollTo(0,Math.max(0,e.getBoundingClientRect().top+scrollY-tr.top-8));return true;})()");
    await sleep(500);
    const sy = await evaluate(cdp, "scrollY");   // the clip is in page coordinates: the screen as scrolled
    const r = await cdp.send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: sy, width: s.w, height: s.h, scale: 1 } });
    fs.mkdirSync(path.dirname(s.file), { recursive: true });
    fs.writeFileSync(s.file, Buffer.from(r.data, "base64"));
    if (/^dashboard\.html/.test(s.page) && !s.at) {
      const f = await evaluate(cdp, String.raw`(function(){
        var t = document.getElementById("tmx-guide-tab"), tr = t ? t.getBoundingClientRect() : null;
        var discs = [].slice.call(document.querySelectorAll(".orbit-portal[data-portal]")).map(function(b){ var r = b.getBoundingClientRect(); return [b.getAttribute("data-portal"), Math.round(r.left * 10) / 10]; });
        var st = document.getElementById("orbitStage"), sr = st ? st.getBoundingClientRect() : null;
        var top = document.querySelector("header.topbar"), hero = document.querySelector("header.hq-hero");
        return { w: innerWidth, tabRight: tr ? Math.round(tr.right * 10) / 10 : null, portals: discs,
          orbitCentre: sr ? Math.round((sr.left + sr.width / 2) * 10) / 10 : null, screenCentre: innerWidth / 2,
          topbarRight: top ? Math.round(top.getBoundingClientRect().right * 10) / 10 : null,
          heroRight: hero ? Math.round(hero.getBoundingClientRect().right * 10) / 10 : null };
      })()`);
      facts.push(f);
      const at = "dashboard at " + s.w + ": ";
      check(at + "every orbit portal is clear of the Guide tab (left edge >= " + f.tabRight + ")", f.portals.length === 5 && f.portals.every(p => p[1] >= f.tabRight - 0.5), J(f.portals));
      check(at + "the orbit is centred on the screen (within 1 px)", Math.abs(f.orbitCentre - f.screenCentre) <= 1, J([f.orbitCentre, f.screenCentre]));
      check(at + "the header card and the hero end inside the screen", f.topbarRight <= f.w + 0.5 && f.heroRight <= f.w + 0.5, J([f.topbarRight, f.heroRight, f.w]));
    }
    console.log("    " + path.basename(s.file) + "  " + s.page + " at " + s.w + "x" + s.h + (s.at ? " (" + s.at + " beside the tab)" : " (top)"));
  }
  if (facts.length) fs.writeFileSync(path.join(path.dirname(list[0].file), "hq-facts.json"), J(facts, null, 1));
}
