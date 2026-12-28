"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkLegalPages — Terms, Privacy, Refunds and Contact: true to the code,
   linked from every page, accepted at sign-up, and in every email footer.

   The fixed facts (operator, postal address, contact address, law, age,
   refund policy, Terms version) live in lib/legal.js and nowhere else. The
   four frontend pages are built by lib/legalPages.js from those facts and
   from the code each figure comes from (scripts/buildLegalPages.js writes
   them). This reads the frontend checkout beside this repo.

   WHAT THIS PROVES
     A. The four pages in the frontend are exactly what the backend builds
        from the code as it stands, each with one "Last updated" line and the
        version; and the builder follows its sources: built from other
        figures, the pages state those figures (a hard-coded price or amount
        fails). No page says "A All Access", and no sentence on a page is said
        twice (the Terms' card and section 4, Privacy's "We do not sell", the
        kept-after-deletion list).
     B. Netlify serves /terms, /privacy, /refund and /contact from the pages,
        ahead of the catch-all: /terms no longer falls through to sign-in.
     C. One copy: the postal address and the contact address appear in
        lib/legal.js and, in the frontend, only in the four built pages.
        server.js no longer reads MAIL_POSTAL_ADDRESS.
     D. No personal name: no git author's name in the pages, lib/legal.js or
        the email footers.
     E. Every figure the Terms, Refunds and Billing state equals the code's:
        the price and interval, the past-due grace, the welcome bonus, the
        certification credit and count, the three transfer limits, the
        forfeit, and Privacy's YouTube retention.
     F. Privacy's service lists, protections and collected data equal Your
        data's (lib/yourData.js), and every host a frontend page has the
        browser load from is named there.
     G. The YouTube section: the YouTube Terms and Google Privacy Policy links,
        what is accessed and kept, and the code that backs "not combined".
     H. The footer (Terms · Privacy · Refunds · Contact · Your data) is on
        every page, run in jsdom; the updated-Terms notice shows only when the
        server says so, records the current version, and blocks nothing.
     I. Sign-up: the box is there, unchecked, with the exact words; the page
        will not send without it; the server refuses without it (before
        anything is read or written) and stores the version and time with the
        account; GET and POST /api/me/terms; migration 146.
     J. Email: every transactional email ends with the contact line, every
        marketing email with the unsubscribe link and the postal address, run
        through sendEmail and sendMarketingEmail lifted from server.js.
     K. No claim the code cannot back: checkHonestPages' rules and a list of
        security and compliance claims nothing here proves.
     L. What a typed record question sends (Nov 3 2026): Privacy section 5
        says it once, naming the question, the time and each record's id,
        kind, agent and time, one call within Guide mode's allowance, and
        nothing from the buttons.
     P. Google's OAuth review (Nov 17 2026, P1): Privacy opens with "How
        BizForce AI uses Google user data", before the halfway point, with
        what is accessed (and lib/googleAuth.js asks for exactly those two
        scopes), how it is used, stored, protected and deleted (held to
        lib/apiKeyCrypto.js and lib/backup.js), sharing, Google's Limited Use
        sentence and link, the three Google links and the contact address.

   MUTATE=<name> edits the files IN MEMORY. MUTATE=all runs each in its own
   process and passes only if every one fails at least one check. A mutation
   whose search text does not match exactly once is an ERROR, never counted
   as caught. BIZFORCE_FRONTEND_DIR overrides the frontend location.
   ══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs"), vm = require("vm"), path = require("path"), net = require("net"), dns = require("dns"), Module = require("module");
const cp = require("child_process");
const s = require("./_shared");

const NETWORK = [];
net.Socket.prototype.connect = function () { NETWORK.push("socket"); throw new Error("checkLegalPages: no network"); };
dns.lookup = function (host) { NETWORK.push("dns " + host); throw new Error("checkLegalPages: no network"); };

const REPO = path.join(__dirname, "..");
const FRONTEND = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const MUTATE = process.env.MUTATE || "";
const lf = t => t.replace(/\r\n/g, "\n");
const LEGAL = require("../lib/legal");
const YD = require("../lib/yourData");

const FOOTER_TAGS = "<footer class=\"bf-legal-footer\" data-bf-legal-footer></footer>\n<script src=\"/scripts/bf-legal-footer.js\"></script>\n";
const MUTATIONS = {
  // the Terms state a typed price instead of the code's
  "hard-coded-price": [["lib/legalPages.js", "const priceLine = money(f.price) + \" per \" + per;", "const priceLine = \"$199 per \" + per;"]],
  // a second copy of the postal address, on the sign-up page
  "address-duplicated": [["app.html", "        <button id=\"registerBtn\" class=\"btn\" type=\"submit\">Create Account</button>",
    "        <p>" + LEGAL.POSTAL_ADDRESS + "</p>\n        <button id=\"registerBtn\" class=\"btn\" type=\"submit\">Create Account</button>"]],
  // the YouTube Terms of Service link removed from Privacy
  // NAMED (Nov 21 2026, P3-1B): the published Terms lose the final free-account rules (P13, and A1's byte-for-byte build)
  "terms-old-free-rules": [["terms.html", "On a free account: a share post needs at least one photo", "On a free account: a post"]],
  "youtube-link-removed": [["privacy.html", "<a href=\"https://www.youtube.com/t/terms\">YouTube Terms of Service</a>", "YouTube Terms of Service"]],
  // the server accepts a sign-up without the box
  "signup-without-consent": [["server.js", "    if (req.body.accept_terms !== true) {", "    if (false) {"]],
  // one page loses the footer
  "footer-missing-one-page": [["wallet.html", FOOTER_TAGS, ""]],
  // a BFC limit stated wrong in the Terms
  "bfc-limit-wrong": [["terms.html", "one transfer can move at most 1,000 BFC", "one transfer can move at most 5,000 BFC"]],
  // the acceptance is not stored with the account
  "acceptance-not-recorded": [["server.js", "        terms_version: require(\"./lib/legal\").TERMS_VERSION,\n", ""]],
  // the box comes pre-ticked
  "box-prechecked": [["app.html", "<input id=\"rterms\" name=\"accept_terms\" type=\"checkbox\" required>", "<input id=\"rterms\" name=\"accept_terms\" type=\"checkbox\" required checked>"]],
  // the page sends the sign-up without the box
  "page-skips-box": [["app.html", "      if (!acceptedTerms) {\n", "      if (false) {\n"]],
  // /terms goes back behind the catch-all
  "terms-after-catchall": [["_redirects", "/terms /terms.html 200\n", ""], ["_redirects", "/* /app.html 200", "/* /app.html 200\n/terms /terms.html 200"]],
  // marketing mail loses its footer
  "marketing-no-footer": [["server.js", "    var footerHtml = footer.html;\n", "    var footerHtml = \"\";\n"]],
  // transactional mail loses the contact line
  "transactional-no-contact": [["server.js", "  if (String(template || \"\").indexOf(\"marketing:\") !== 0) {\n    var contactFooter", "  if (false) {\n    var contactFooter"]],
  // Privacy drops a service Your data names
  "privacy-list-drifts": [["privacy.html", "<li>Twilio: text messages.</li>", ""]],
  // the Terms route made subscription-only
  "terms-route-gated": [["server.js", "app.get(\"/api/me/terms\", requireAuth, async function (req, res) {", "app.get(\"/api/me/terms\", requireAuth, requireActiveSubscription, async function (req, res) {"]],
  // the notice shown to members who already accepted
  "notice-always": [["scripts/bf-legal-footer.js", "if (terms && terms.needs_acceptance === true && terms.current_version) {", "if (terms && terms.current_version) {"]],
  // an unbackable security claim on Privacy
  "claim-bank-level": [["privacy.html", "<p>Exactly as the Your data page states it:</p>", "<p>Exactly as the Your data page states it, with bank-level encryption:</p>"]],
  // every page prints the "Last updated · Version" line twice
  "updated-twice": [["lib/legalPages.js", "    \"  <h1>\" + esc(o.title) + \"</h1>\",\n", "    \"  <h1>\" + esc(o.title) + \"</h1>\",\n    '  <p class=\"updated\">' + esc(legal.TERMS_UPDATED) + \" &middot; Version \" + esc(legal.TERMS_VERSION) + \"</p>\",\n"]],
  // the article typed in again: "A All Access subscription"
  "article-a": [["lib/legalPages.js", "p(article(f.planName) + \" \" + f.planName + \" subscription is \"", "p(\"A \" + f.planName + \" subscription is \""]],
  // Privacy section 3 says "We do not sell" twice in a row again
  "no-sale-twice": [["lib/legalPages.js", "p(\"We do not share your personal information for advertising.\"),", "p(\"We do not sell your personal information, and we do not share it for advertising.\"),"]],
  // the Terms' renewal card repeats section 4's sentence word for word
  "sentence-repeated": [["lib/legalPages.js", "esc(\"No partial or prorated refunds, as section 4 sets out.\")", "esc(\"There are no partial or prorated refunds.\")"]],
  // the Terms drop the BizCash-only statement from section 8
  "terms-not-bfc-only": [["terms.html", "<p>BizForce Market trades are in BizCash only. Every listing is priced and bought in BFC, and BizForce processes no member-to-member payments in US dollars.</p>", ""]],
  // NAMED (Nov 3 2026, the records privacy sentence): privacy.html drops what a typed record question sends
  "records-sentence-dropped": [["privacy.html", "the buttons that ask about a record send nothing to the model.</li>", "the buttons send nothing.</li>"]],
  // NAMED (Nov 17 2026, P1): the Google user data section, one mutation per item section P holds.
  // the heading no longer names the app
  "google-heading-renamed": [["lib/legalPages.js", "const GOOGLE_SECTION_HEADING = \"How BizForce AI uses Google user data\";", "const GOOGLE_SECTION_HEADING = \"How we use Google data\";"]],
  // the app called "BizForce" instead of "BizForce AI"
  "google-app-name-short": [["lib/legalPages.js", "    p(\"BizForce AI uses Google user data for one feature only:", "    p(\"BizForce uses Google user data for one feature only:"]],
  // the section moved to the end of the page
  "google-section-last": [["lib/legalPages.js", "  ].concat(googleUserDataSection(f), [\n", "  ].concat([\n"], ["lib/legalPages.js", "    address()\n  ]);", "    address()\n  ], googleUserDataSection(f));"]],
  // (a) the code asks Google for more than the page says
  // NAMED (Nov 17 2026, P2): BEFORE anchored on the old pair. AFTER on youtube.force-ssl, the scope P2 asks for.
  "google-scope-added": [["lib/googleAuth.js", "const SCOPE = FORCE_SSL_SCOPE;", "const SCOPE = FORCE_SSL_SCOPE + \" openid email profile\";"]],
  // NAMED (Nov 17 2026, P2): the new scope, the backups and the account deletion revoke.
  // (a) Google's wording for youtube.force-ssl dropped from the section
  "google-force-ssl-wording-dropped": [["privacy.html", "which Google shows as &quot;See, edit, and permanently delete your YouTube videos, ratings, comments, and captions.&quot;", "which Google shows on its consent screen"]],
  // (c) an upload proposal keeps the channel id again, while the page says none does
  "google-payload-channel-back": [["lib/youtubeApi.js", "    category_id: MV.CATEGORY_ID, connection_since: c.conn.created_at\n", "    category_id: MV.CATEGORY_ID, connection_since: c.conn.created_at, channel_id: c.conn.channel_id\n"]],
  // (c) account deletion stops revoking, while the page says it does
  "google-deletion-revoke-dropped": [["server.js", "    beforeDelete: async function (userId) {\n", "    beforeDeleteUnused: async function (userId) {\n"]],
  // (c) the old "disconnect before deleting" advice comes back
  "google-deletion-sentence-stale": [["privacy.html", "BizForce AI first asks Google to revoke its access, as Disconnect does, then deletes the connection", "the connection"]],
  // (b) the approval promise dropped
  "google-approval-dropped": [["privacy.html", " Nothing is uploaded to, changed on or removed from YouTube without your approval.</li>", "</li>"]],
  // (c) the encryption at rest no longer stated
  "google-encryption-dropped": [["privacy.html", "(AES-256-GCM) before they are stored, so they are encrypted at rest;", "before they are stored;"]],
  // (c) the YouTube connection backed up after all, while the page says it never is
  "google-connection-backed-up": [["lib/backup.js", "  member_youtube_connections: \"members' YouTube access, sealed; members connect again\",\n", ""]],
  // (c) the revoke (invalid_grant) deletion dropped
  "google-revoke-delete-dropped": [["privacy.html", " Google refuses BizForce AI&#39;s next token refresh (invalid_grant).", ""]],
  // (d) the AI training promise dropped
  "google-no-training-dropped": [["privacy.html", "<li>Google user data is not used to develop, improve or train AI or machine-learning models, and none of it is sent to the AI model BizForce AI uses.</li>", ""]],
  // (e) the Limited Use sentence reworded
  "google-limited-use-reworded": [["lib/legalPages.js", ", including the Limited Use requirements.\";\nfunction googleUserDataSection", ".\";\nfunction googleUserDataSection"]],
  // (e) the policy's link dropped
  "google-limited-use-unlinked": [["lib/legalPages.js", "link(GOOGLE_USER_DATA_POLICY_URL, GOOGLE_LIMITED_USE_LINK)", "esc(GOOGLE_LIMITED_USE_LINK)"]],
  // (f) the revoke page no longer linked in the section
  "google-revoke-link-dropped": [["lib/legalPages.js", "on your Google Account's permissions page (\" + GOOGLE_PERMISSIONS_URL + \"), or by \" +", "on your Google Account's permissions page, or by \" +"]],
  // (g) the contact line dropped
  "google-contact-dropped": [["lib/legalPages.js", "    \"<p>Questions about how BizForce AI uses Google user data: \" + mail() + \".</p>\"\n", "    \"\"\n"]]
};
if (MUTATE === "all") s.runAllMutations(__filename, Object.keys(MUTATIONS));

/* ── the files, read once (and mutated in memory) ───────────────────────── */
// NAMED (Nov 17 2026, P1): BEFORE server.js, lib/legalPages.js, config/brain.js and leadRadar.js. AFTER also lib/googleAuth.js and
// lib/backup.js, which section P holds the Google user data section to (and its mutations edit).
// NAMED (Nov 17 2026, P2): and lib/youtubeApi.js and lib/yourData.js, for the payloads and the deletion revoke (P6, P7).
const BACKEND_FILES = ["server.js", "lib/legalPages.js", "config/brain.js", "leadRadar.js", "lib/googleAuth.js", "lib/backup.js", "lib/youtubeApi.js", "lib/yourData.js"];
const SRC = {};
BACKEND_FILES.forEach(f => { SRC[f] = lf(fs.readFileSync(path.join(REPO, f), "utf8")); });
const FE_HTML = cp.execFileSync("git", ["ls-files", "*.html"], { cwd: FRONTEND }).toString().trim().split(/\r?\n/);
const LEGAL_PAGES = ["terms.html", "privacy.html", "refund.html", "contact.html"];
LEGAL_PAGES.forEach(f => { if (FE_HTML.indexOf(f) === -1) FE_HTML.push(f); });
const FE = {};
FE_HTML.concat(["_redirects", "scripts/bf-legal-footer.js", "scripts/bf-bfc-notice.js"]).forEach(f => {
  const p = path.join(FRONTEND, f);
  FE[f] = fs.existsSync(p) ? lf(fs.readFileSync(p, "utf8")) : null;
});
if (MUTATE) {
  const m = MUTATIONS[MUTATE];
  if (!m) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }
  m.forEach(([file, from, to]) => {
    const store = Object.prototype.hasOwnProperty.call(SRC, file) ? SRC : FE;
    store[file] = s.replaceOnce(store[file], from, to, MUTATE + " in " + file);
  });
  console.log("\n!! MUTATION: " + MUTATE + " (in memory)");
}

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + String(detail).slice(0, 300) + "]" : "")); }
}
function section(t) { console.log("\n══ " + t + " ══"); }

// lib/legalPages.js as it stands (or mutated), requiring the real lib modules.
function loadModule(rel, src) {
  const file = path.join(REPO, rel);
  const m = new Module(file, module);
  m.filename = file;
  m.paths = Module._nodeModulePaths(path.dirname(file));
  m._compile(src, file);
  return m.exports;
}
const LP = loadModule("lib/legalPages.js", SRC["lib/legalPages.js"]);
const serverRequire = Module.createRequire(path.join(REPO, "server.js"));

// Visible text of a page: tags out, entities decoded, whitespace collapsed.
const { decodeHTML } = require("entities");
function textOf(html) {
  return decodeHTML(String(html || "").replace(/<style[\s\S]*?<\/style>/g, " ").replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
}
function listAfter(html, marker) {
  const i = html.indexOf(marker);
  if (i === -1) return null;
  const a = html.indexOf("<ul>", i), b = html.indexOf("</ul>", a);
  if (a === -1 || b === -1) return null;
  return (html.slice(a + 4, b).match(/<li>([\s\S]*?)<\/li>/g) || []).map(li => decodeHTML(li.replace(/<\/?li>/g, "")));
}
/* Every sentence a page says more than once. The page's own text, from
   <body>, with the table of contents and the postal address left out (the
   address is a block, printed where it is needed); split at each paragraph,
   list item or heading, and after each . ! or ? that ends a sentence. */
/* NAMED (Nov 7 2026, item 8 part 3b, Facebook Pages): BEFORE no sentence could appear twice. AFTER exactly one sentence may
   appear twice, no more: the owner's FACEBOOK_PRIVACY_SENTENCE (word for word, by the brief) ends with the same closing
   sentence as INSTAGRAM_PRIVACY_SENTENCE. Any other repeat, or a third copy of this one, still fails A5. */
const ALLOWED_COPIES = { "You can disconnect at any time, and everything is deleted with your account.": 2 };
function repeatedSentences(html) {
  if (html == null) return [];
  const body = String(html).slice(String(html).indexOf("<body>"))
    .replace(/<script[\s\S]*?<\/script>/g, " ").replace(/<ol class="toc">[\s\S]*?<\/ol>/g, " ").replace(/<p class="address">[\s\S]*?<\/p>/g, " ")
    .replace(/<\/(p|li|h1|h2|ol|ul|div)>/g, "\n").replace(/<[^>]+>/g, " ");
  const seen = {}, twice = [];
  decodeHTML(body).split(/\n|(?<=[.!?])\s+/).map(x => x.replace(/\s+/g, " ").trim()).filter(x => /[a-z]/i.test(x)).forEach(x => {
    seen[x] = (seen[x] || 0) + 1;
    if (seen[x] === (ALLOWED_COPIES[x] || 1) + 1) twice.push(x.slice(0, 120));
  });
  return twice;
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const fmt = n => Number(n).toLocaleString("en-US");

(async function main() {
  const facts = LP.codeFacts({ server: SRC["server.js"], brain: SRC["config/brain.js"] });
  const built = LP.buildLegalPages(facts);

  /* ── A ─────────────────────────────────────────────────────────────────── */
  section("A. the four pages are what the backend builds from the code");
  LEGAL_PAGES.forEach(f => {
    const have = FE[f], want = built[f];
    let detail = "missing";
    if (have != null) {
      const hl = have.split("\n"), wl = want.split("\n");
      const i = hl.findIndex((l, k) => l !== wl[k]);
      detail = i === -1 ? "lengths " + hl.length + "/" + wl.length : "line " + (i + 1) + ": " + JSON.stringify(hl[i]) + " vs built " + JSON.stringify(wl[i]);
    }
    check("A1. " + f + " is exactly what scripts/buildLegalPages.js builds (run it after any change)", have === want, detail);
    // A2, A4 and A5 hold for the page in the frontend AND for what the backend builds now.
    const both = [have, want];
    check("A2. " + f + " says \"" + LEGAL.TERMS_UPDATED + "\" and Version " + LEGAL.TERMS_VERSION + ", on one line only",
      both.every(h => h != null && textOf(h).indexOf(LEGAL.TERMS_UPDATED + " · Version " + LEGAL.TERMS_VERSION) !== -1 &&
        textOf(h).split("Last updated").length === 2 && textOf(h).split(" · Version ").length === 2), both.map(h => h && textOf(h).split("Last updated").length - 1).join("/"));
    check("A4. " + f + " never says \"A All Access\"", both.every(h => h != null && !/\bA All Access\b/i.test(textOf(h))));
    const repeated = repeatedSentences(have).concat(repeatedSentences(want));
    check("A5. " + f + " says no sentence twice", have != null && repeated.length === 0, repeated.join(" | "));
  });
  {
    const a = n => textOf(LP.buildLegalPages(Object.assign({}, facts, { planName: n }))["refund.html"]);
    check("A6. the article follows the plan name: \"An All Access\", \"An Elite\", \"A Pro\"",
      a("All Access").indexOf("An All Access subscription is") !== -1 && a("Elite").indexOf("An Elite subscription is") !== -1 && a("Pro").indexOf("A Pro subscription is") !== -1);
  }
  {
    const other = Object.assign({}, facts, { price: 249, interval: "year", pastDueGraceDays: 11, welcomeBonus: 1234, certificationCredit: 77, certifications: 9,
      transferMax: 4321, transferDailyCap: 8765, transferHoldDays: 9, youtubeRetentionDays: 21,
      // NAMED (Nov 14 2026, L1): BEFORE the facts above only. AFTER also L1's YouTube data figures (lib/youtubeApi.js) and the price-notice
      // window (lib/renewalEmails.js), each expected and today's each refused, so none of them is typed in either.
      youtubeDataDays: 23, youtubeChannelDays: 5, youtubeDisconnectDays: 6, priceNoticeMinDays: 8, priceNoticeMaxDays: 29,
      // NAMED (Nov 15 2026, W3): BEFORE no Shopify figure. AFTER the Shopify notice retention (lib/shopifyAuth.js WEBHOOK_RETENTION_MS).
      shopifyNoticeDays: 17,
      // NAMED (Nov 20 2026, P2-3): BEFORE no post figure. AFTER the post retention's three (lib/postRetention.js).
      postBodyDays: 91, postPhotoDays: 31, postShareDays: 33,
      // NAMED (Nov 23 2026, LR-2): BEFORE no Lead Radar figure but YouTube's. AFTER the member leads' retention (lib/memberRadar.js RETENTION_DAYS).
      memberLeadDays: 27 });
    const b2 = LP.buildLegalPages(other), t2 = textOf(b2["terms.html"]), r2 = textOf(b2["refund.html"]), p2 = textOf(b2["privacy.html"]);
    const expect = [["$249 per year", t2], ["charged $249 at the start of each new year", t2], ["up to 11 days", t2], ["member welcome of 1,234 BFC", t2]   /* NAMED (Nov 21 2026, P3-1C): BEFORE "welcome bonus of 1,234 BFC" */,
      ["77 BFC for each certification", t2], ["there are 9", t2], ["at most 4,321 BFC", t2], ["at most 8,765 BFC in any rolling 24 hours", t2],
      ["until 9 days after", t2], ["$249 per year", r2], ["at most 21 days", p2],
      ["every 5 days, and deletes the connection if it cannot be refreshed for 23 days", p2],
      ["within 6 days; after a removal on Google's side, within 23 days", p2], ["email you 8 to 29 days before the new price applies", t2],
      ["Each notice is kept 17 days; a customer data request is kept until 17 days after it is answered", p2],
      ["its text is erased 91 days later", p2], ["let go from it after 31 days", p2], ["The share tally is deleted after 33 days.", p2], ["your other Lead Radar leads 27 days after they were found", p2]];
    const missing = expect.filter(([needle, hay]) => hay.indexOf(needle) === -1).map(([n]) => n);
    const stale = [["$199", t2], ["$199", r2], ["1,000 BFC", t2], ["2,000 BFC", t2], ["100 BFC", t2], ["14 days", t2], ["30 days", p2],
      ["every 7 days", p2], ["within 7 days", p2], ["7 to 30 days", t2]]
      .filter(([needle, hay]) => hay.indexOf(needle) !== -1).map(([n]) => n);
    check("A3. built from other figures, the pages state those figures and none of today's (nothing is typed in)", missing.length === 0 && stale.length === 0,
      "missing " + missing.join(" | ") + "; stale " + stale.join(" | "));
  }

  /* ── B ─────────────────────────────────────────────────────────────────── */
  section("B. Netlify routes the pages ahead of the catch-all");
  {
    const rules = (FE["_redirects"] || "").split("\n").map(l => l.trim()).filter(l => l && l[0] !== "#").map(l => l.split(/\s+/));
    const fileExists = p => FE_HTML.indexOf(p.replace(/^\//, "")) !== -1;
    function resolve(p) {
      if (fileExists(p)) return p;   // a file at the path shadows the rules
      for (const [from, to, status] of rules) {
        const re = new RegExp("^" + from.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "(.*)").replace(/:[a-z]+/g, "[^/]+") + "$");
        const m = re.exec(p);
        if (m) return status === "200" ? to.replace(":splat", m[1] || "") : status + " " + to;
      }
      return "404";
    }
    const got = ["/terms", "/privacy", "/refund", "/contact"].map(p => [p, resolve(p)]);
    check("B1. /terms, /privacy, /refund and /contact serve the four pages", same(got.map(g => g[1]), ["/terms.html", "/privacy.html", "/refund.html", "/contact.html"]), JSON.stringify(got));
    check("B2. /terms no longer falls through to the sign-in page", resolve("/terms") !== "/app.html", resolve("/terms"));
    check("B3. the catch-all still catches everything else", resolve("/no-such-page") === "/app.html", resolve("/no-such-page"));
  }

  /* ── C ─────────────────────────────────────────────────────────────────── */
  section("C. one copy of the address and the contact address");
  {
    const NEEDLES = [LEGAL.CONTACT_EMAIL, LEGAL.ADDRESS_LINES[1], LEGAL.ADDRESS_LINES[2]];
    function walk(root, rel, out) {
      fs.readdirSync(path.join(root, rel), { withFileTypes: true }).forEach(d => {
        if (d.name === ".git" || d.name === "node_modules") return;
        const r = rel ? rel + "/" + d.name : d.name;
        if (d.isDirectory()) walk(root, r, out); else if (/\.(js|html|sql|md|json|toml|txt|xml)$|^_redirects$/.test(d.name)) out.push(r);
      });
      return out;
    }
    const backendHits = walk(REPO, "", []).filter(f => {
      const t = Object.prototype.hasOwnProperty.call(SRC, f) ? SRC[f] : fs.readFileSync(path.join(REPO, f), "utf8");
      return NEEDLES.some(n => t.indexOf(n) !== -1);
    });
    check("C1. in the backend, only lib/legal.js holds the postal address or the contact address", same(backendHits, ["lib/legal.js"]), backendHits.join(", "));
    const feHits = walk(FRONTEND, "", []).filter(f => {
      const t = Object.prototype.hasOwnProperty.call(FE, f) && FE[f] != null ? FE[f] : fs.readFileSync(path.join(FRONTEND, f), "utf8");
      return !/^i18n[\\/]/.test(f) && NEEDLES.some(n => t.indexOf(n) !== -1);   // LANG 2026-12-26: the dictionaries hold those pages' own sentences in other languages. BEFORE: no dictionaries
    }).sort();
    check("C2. in the frontend, only the four built pages hold them", same(feHits, LEGAL_PAGES.slice().sort()), feHits.join(", "));
    const sv = SRC["server.js"];
    check("C3. server.js no longer reads MAIL_POSTAL_ADDRESS", !/process\.env\.MAIL_POSTAL_ADDRESS/.test(sv));
    const reads = [".contactFooter()", ".marketingFooter(unsubscribeUrl)", ".POSTAL_ADDRESS", ".TERMS_VERSION", ".MINIMUM_AGE"]
      .filter(x => sv.indexOf("require(\"./lib/legal\")" + x) === -1);
    check("C4. sendEmail, sendMarketingEmail, the sender readiness and registration read lib/legal.js", reads.length === 0, "not read: " + reads.join(", "));
  }

  /* ── D ─────────────────────────────────────────────────────────────────── */
  section("D. no personal name");
  {
    const norm = t => String(t).toLowerCase().replace(/[^a-z]/g, "");
    const names = new Set();
    [REPO, FRONTEND].forEach(dir => {
      cp.execFileSync("git", ["log", "--format=%an"], { cwd: dir, maxBuffer: 16 * 1024 * 1024 }).toString().split(/\r?\n/).forEach(n => { if (norm(n).length >= 4) names.add(n.trim()); });
      try { const n = cp.execFileSync("git", ["config", "user.name"], { cwd: dir }).toString().trim(); if (norm(n).length >= 4) names.add(n); } catch (e) { /* none set */ }
    });
    const STAFF = new Set(["claude", "github", "dependabot", "netlify"]);
    const people = [...names].filter(n => !STAFF.has(norm(n)) && !/\[bot\]/.test(n));
    const ff = LEGAL.contactFooter(), mf = LEGAL.marketingFooter("https://bizforceai.net/unsubscribe?token=x");
    const texts = LEGAL_PAGES.map(f => [f, FE[f]]).concat([["lib/legal.js", fs.readFileSync(path.join(REPO, "lib/legal.js"), "utf8")],
      ["email footers", ff.html + ff.text + mf.html + mf.text], ["scripts/bf-legal-footer.js", FE["scripts/bf-legal-footer.js"]]]);
    const found = [];
    texts.forEach(([f, t]) => people.forEach(n => { if (norm(t).indexOf(norm(n)) !== -1) found.push(f); }));
    check("D1. no git author's name appears (" + people.length + " author name(s) tried)", people.length > 0 && found.length === 0, found.join(", "));
    check("D2. the operator is \"" + LEGAL.OPERATOR + "\", a fictitious business name, with no honorific anywhere",
      LEGAL.OPERATOR === "BizForceAI" && texts.every(([, t]) => !/\b(Mr|Mrs|Ms|Dr)\.\s/.test(textOf(t))) && textOf(FE["terms.html"]).indexOf(LEGAL.OPERATOR + " (a fictitious business name") !== -1);
  }

  /* ── E ─────────────────────────────────────────────────────────────────── */
  section("E. every figure equals the code's");
  {
    const sv = SRC["server.js"];
    const plan = /const PLAN_CONFIG = \{\s*all_access: \{\s*name: "([^"]+)",\s*price: (\d+),/.exec(sv) || [];
    const price = Number(plan[2]), planName = plan[1];
    const interval = (/\n\s*"\/(month|year), single \\"" \+ plan\.name/.exec(SRC["config/brain.js"]) || [])[1];
    const grace = Number((/\nconst PAST_DUE_GRACE_DEFAULT_DAYS = (\d+);/.exec(sv) || [])[1]);
    const welcome = Number((/\nconst WELCOME_BONUS_BFC = (\d+);/.exec(sv) || [])[1]);
    const cert = Number((/await creditWallet\(req\.user\.id, (\d+), "Certification earned: " \+ certId\);/.exec(sv) || [])[1]);
    const certCount = require("../lib/certificationCatalog").CERTIFICATIONS.length;
    const L = require("../lib/bfcTransferLimits");
    const ytDays = require("../lib/youtubeRetention").YOUTUBE_RETENTION_DAYS;
    check("E0. the code's figures are found", price > 0 && planName && interval && grace > 0 && welcome > 0 && cert > 0 && certCount > 0 && ytDays > 0,
      JSON.stringify({ price, planName, interval, grace, welcome, cert, certCount, ytDays }));
    const T = textOf(FE["terms.html"]), R = textOf(FE["refund.html"]), P = textOf(FE["privacy.html"]);
    const has = (hay, needle) => hay.indexOf(needle) !== -1;
    check("E1. Terms: \"" + planName + " costs $" + price + " per " + interval + "\", renewing every " + interval + " until cancelled",
      has(T, planName + " costs $" + price + " per " + interval + ". Your subscription renews automatically every " + interval + ", and your card is charged $" + price + " at the start of each new " + interval + ", until you cancel."));
    const dollarsT = (T.match(/\$\d[\d,.]*/g) || []), dollarsR = (R.match(/\$\d[\d,.]*/g) || []);
    check("E2. every dollar amount on the Terms and Refunds is the price", dollarsT.length >= 2 && dollarsR.length >= 1 && dollarsT.concat(dollarsR).every(d => d === "$" + price),
      dollarsT.concat(dollarsR).join(" "));
    const B = textOf(FE["billing.html"]);
    const dollarsB = B.match(/\$\d[\d,.]*/g) || [];
    check("E3. Billing states the price next to Subscribe with automatic renewal, and links Terms and Refunds",
      dollarsB.length >= 2 && dollarsB.every(d => d === "$" + price) && has(B, "All Access is $" + price + " per " + interval + " and renews automatically every " + interval + " until you cancel") &&
      /id="checkoutRenewalNote">[\s\S]*?href="\/terms"[\s\S]*?href="\/refund"[\s\S]*?<\/p>\s*(?:<label class="renew-consent" data-bf-renew-consent hidden>[^\n]*<\/label>\s*)?<button class="btn" id="checkoutBtn"/.test(FE["billing.html"]) &&
      /id="renewalNote">[\s\S]*?href="\/terms"[\s\S]*?href="\/refund"/.test(FE["billing.html"]), dollarsB.join(" "));
    check("E4. the past-due grace is the code's " + grace + " days", has(T, "You keep access for up to " + grace + " days from the day the payment was due") && has(T, "after " + grace + " days, access pauses"));
    // NAMED (Nov 21 2026, P3-1C): BEFORE "a one-time welcome bonus of ... when an account's subscription first becomes active (once per account)".
    // AFTER the member welcome, once per account even across leaving and rejoining, and the members sentence from lib/membership.js.
    // NAMED (P3-1D, the owner): BEFORE "an account that received a signup grant before has had its one". AFTER a cleared signup grant does not count.
    check("E5. the member welcome is the code's " + fmt(welcome) + " BFC, once per account, and members start with it; free accounts hold none",
      has(T, "a one-time member welcome of " + fmt(welcome) + " BFC when an account becomes a member (once per account, even if it leaves and joins again; an account that kept an earlier signup grant has had its one; a free account whose signup grant was removed receives the member welcome when it joins)") &&
      has(T, require(path.join(REPO, "lib/membership.js")).MEMBER_BFC_SENTENCE) && require(path.join(REPO, "lib/memberWelcome.js")).MEMBER_WELCOME_BFC === welcome);
    check("E6. the certification credit is the code's " + cert + " BFC, and there are " + certCount, has(T, fmt(cert) + " BFC for each certification earned while the account has an active subscription (once per certification; there are " + certCount + ")"));
    check("E7. the transfer limits are lib/bfcTransferLimits.js's: " + fmt(L.BFC_TRANSFER_MAX_DEFAULT) + " per transfer, " + fmt(L.BFC_TRANSFER_DAILY_CAP_DEFAULT) + " a rolling 24 hours, a " + L.BFC_TRANSFER_HOLD_DAYS_DEFAULT + "-day hold",
      has(T, "one transfer can move at most " + fmt(L.BFC_TRANSFER_MAX_DEFAULT) + " BFC") && has(T, "an account can send at most " + fmt(L.BFC_TRANSFER_DAILY_CAP_DEFAULT) + " BFC in any rolling 24 hours") &&
      has(T, "a new account cannot send BFC until " + L.BFC_TRANSFER_HOLD_DAYS_DEFAULT + " days after it was created"));
    const amounts = [...new Set((T.match(/\b[\d,]+ BFC\b/g) || []).map(a => a.replace(/ BFC$/, "")))].sort();
    const allowed = [welcome, cert, L.BFC_TRANSFER_MAX_DEFAULT, L.BFC_TRANSFER_DAILY_CAP_DEFAULT].map(fmt);
    check("E8. no other BFC amount appears in the Terms", amounts.every(a => allowed.indexOf(a) !== -1), amounts.join(", "));
    check("E9. the forfeit on deletion is recorded as lib/yourData.js records it", has(T, "your BFC balance is forfeited and recorded in the ledger as \"" + YD.FORFEIT_DESCRIPTION + "\"") &&
      YD.DATA.some(d => d.table === "user_wallets" && d.onDelete === "forfeit"));
    check("E10. the BizCash agreement says closed-loop, no cash value, not a party, tax, and changes", ["closed-loop, in-app trade credit for member trades on BizForceAI",
      "It cannot be bought, sold, exchanged or withdrawn for money", "is not a party to the goods or services traded", "can count as income for tax purposes",
      "BizForce may change the BFC rules"].every(x => has(T, x)));
    check("E11. Privacy's YouTube retention is lib/youtubeRetention.js's " + ytDays + " days", has(P, "How long: at most " + ytDays + " days."));
    check("E12. the refund policy is lib/legal.js's, on Terms and Refunds", LEGAL.REFUND_POLICY.every(x => has(T, x) && has(R, x)));
    /* BEFORE (ae8e5db): section 8 said nothing about how listings are paid for, while USD sales ran.
       AFTER: it states BizCash only, and the code backs it (server.js refuses a USD price on every listing write). */
    const sec8 = T.slice(T.indexOf("8. BizForce Market and the BizCash Member Trade Agreement"), T.indexOf("9. Suspension and termination"));
    check("E13. Terms section 8: BizForce Market trades are in BizCash only, and no member-to-member payments in US dollars are processed",
      /\nconst LISTING_BFC_ONLY_MESSAGE = "Listings are priced in BizCash only\.";/.test(sv) &&
      has(sec8, "BizForce Market trades are in BizCash only.") && has(sec8, "BizForce processes no member-to-member payments in US dollars") &&
      !/Buy with USD|cash portion|price in USD|USD price/i.test(T), sec8.slice(0, 300));
  }

  /* ── F ─────────────────────────────────────────────────────────────────── */
  section("F. Privacy says what Your data says");
  {
    const ph = FE["privacy.html"] || "";
    const tp = listAfter(ph, "The services BizForce sends your data to:");
    check("F1. the services BizForce sends data to are lib/yourData.js THIRD_PARTIES, in order", tp && same(tp, YD.THIRD_PARTIES.map(x => x.name + ": " + x.for + ".")), JSON.stringify(tp));
    const ps = listAfter(ph, "The services some pages have your browser fetch files from:");
    check("F2. the services pages load from are lib/yourData.js PAGE_SERVICES, in order", ps && same(ps, YD.PAGE_SERVICES.map(x => x.name + ": " + x.for + ".")), JSON.stringify(ps));
    const noSale = YD.PROTECTIONS.find(x => x.key === "no_sale").text;
    // In the frontend's Privacy page and in the one built now.
    const shares = [ph, built["privacy.html"]].map(h => textOf(h.slice(h.indexOf("<h2 id=\"share\">"), h.indexOf("<h2 id=\"protect\">"))));
    check("F3. Your data's no-sale statement appears word for word, and section 3 says \"We do not sell\" once",
      ph.indexOf("<p>" + LEGAL.escapeHtml(noSale) + "</p>") !== -1 && /^We do not sell your data\./.test(noSale) &&
      shares.every(sh => sh.split("We do not sell").length === 2 && sh.indexOf("We do not share your personal information for advertising.") !== -1),
      shares.map(sh => sh.split("We do not sell").length - 1).join("/"));
    const prot = listAfter(ph, "Exactly as the Your data page states it");
    check("F4. the protections are Your data's, word for word (encrypted in transit, at rest per the host, encrypted backups, not end-to-end)",
      prot && same(prot, YD.PROTECTIONS.filter(x => x.key !== "no_sale").map(x => x.text)) && ["transit", "at_rest", "backups", "not_e2e"].every(k => YD.PROTECTIONS.some(x => x.key === k)),
      JSON.stringify(prot));
    const groups = YD.describe().groups.filter(g => g.items.length);
    const shown = groups.map(g => {
      const i = ph.indexOf("<p><strong>" + LEGAL.escapeHtml(g.title) + "</strong></p>");
      return i === -1 ? null : listAfter(ph.slice(i), "<strong>");
    });
    check("F5. what is collected is Your data's description, group by group (" + groups.length + " groups)",
      groups.every((g, k) => shown[k] && same(shown[k], g.items.map(it => it.what))));
    check("F6. the opt-in device copy is described in Your data's words", YD.DEVICE_COPY.lines.every(l => textOf(ph).indexOf(l) !== -1));
    // every host a page has the browser load from is named
    const hosts = new Set();
    // NAMED (Oct 27 2026, launch item #12): BEFORE every <link href> counted; AFTER a rel="canonical" link is left out,
    // because it names the page's own address on bizforceai.net and the browser loads nothing from it.
    Object.keys(FE).filter(f => FE[f] && /\.(html|js)$/.test(f)).forEach(f => {
      const t = FE[f].replace(/<link\s+rel="canonical"[^>]*>/g, "");
      [/<script[^>]*\ssrc="https?:\/\/([^/"]+)/g, /<link[^>]*\shref="https?:\/\/([^/"]+)/g, /<img[^>]*\ssrc="https?:\/\/([^/"]+)/g,
        /<iframe[^>]*\ssrc=["']https?:\/\/([^/"']+)/g, /@import\s+url\(["']?https?:\/\/([^/"')]+)/g].forEach(re => {
        let m; while ((m = re.exec(t))) hosts.add(m[1]);
      });
    });
    const named = new Set([].concat.apply([], YD.PAGE_SERVICES.map(x => x.hosts)));
    const unnamed = [...hosts].filter(h => !named.has(h));
    check("F7. every host a frontend page loads from is named in PAGE_SERVICES (" + hosts.size + " hosts)", hosts.size > 0 && unnamed.length === 0, unnamed.join(", "));
    check("F8. the users entry in Your data lists and exports the Terms acceptance", /terms_accepted_at, terms_version/.test(YD.DATA.find(d => d.table === "users").select) &&
      /which version of the Terms you accepted and when/.test(YD.DATA.find(d => d.table === "users").what));
  }

  /* ── G ─────────────────────────────────────────────────────────────────── */
  section("G. YouTube");
  {
    const ph = FE["privacy.html"] || "", P = textOf(ph);
    check("G1. links the YouTube Terms of Service and the Google Privacy Policy",
      ph.indexOf("<a href=\"https://www.youtube.com/t/terms\">YouTube Terms of Service</a>") !== -1 && ph.indexOf("<a href=\"https://policies.google.com/privacy\">Google Privacy Policy</a>") !== -1);
    check("G2. says BizForce uses YouTube API Services, what is accessed and stored, and not combined", ["BizForce uses YouTube API Services",
      "What is accessed: public YouTube videos", "What is stored: those public comments", "not combined with data from any other source"].every(x => P.indexOf(x) !== -1));
    /* NAMED (Nov 23 2026, LR-2): BEFORE G3 read leadRadar.js SCORABLE_SOURCES and the owner's GET /api/leads/youtube-signals,
       and G4 the fixed KEYWORDS list in youtubeRadar.js. AFTER the member radar: YouTube comments are never scored
       (lib/memberRadar.js SCORED_SOURCES), never replied to (lib/leadReplies.js REPLY_PLATFORMS), never in demand figures
       (DEMAND_EXCLUDED_SOURCE, applied in loadDemandRows), and stored marked as YouTube; the search is the member's own
       Fingerprint word, only when the member turned YouTube on, sent with BizForce's API key and no member account. */
    const sv = SRC["server.js"], mr = fs.readFileSync(path.join(REPO, "lib", "memberRadar.js"), "utf8"), lrp = fs.readFileSync(path.join(REPO, "lib", "leadReplies.js"), "utf8");
    const scored = (/\nconst SCORED_SOURCES = (\[[^\]]*\]);/.exec(mr) || [])[1] || "";
    const replies = (/\nconst REPLY_PLATFORMS = (\[[^\]]*\]);/.exec(lrp) || [])[1] || "";
    check("G3. the code backs \"not combined\": never scored, never replied to, excluded from demand, stored marked as YouTube",
      scored !== "" && !/youtube/.test(scored) && replies !== "" && !/youtube/.test(replies) && /\nvar DEMAND_EXCLUDED_SOURCE = "youtube";/.test(sv) &&
      /q = q\.eq\("user_id", userId\)\.neq\("source", DEMAND_EXCLUDED_SOURCE\)/.test(sv) && /source: "youtube"/.test(mr), scored + " " + replies);
    const yr = fs.readFileSync(path.join(REPO, "youtubeRadar.js"), "utf8");
    check("G4. the code backs \"no member's data is sent\": the member's own word, with BizForce's key and no member account, only when YouTube is on",
      /"\?part=snippet&q=" \+ encodeURIComponent\(keyword\) \+/.test(yr) && /&key=" \+ YOUTUBE_API_KEY/.test(yr) &&
      !/require\("\.\/lib\/(googleAuth|youtubeApi)"\)/.test(yr) && !/access_token|Authorization/.test(yr) &&
      /m\.fp\.sources\.youtube && m\.fp\.keywords\.length/.test(mr));
  }

  /* ── H ─────────────────────────────────────────────────────────────────── */
  section("H. the footer is on every page, and the updated-Terms notice");
  const { JSDOM } = require("jsdom");
  {
    const pages = FE_HTML.filter(f => !/^google[0-9a-f]+\.html$/.test(f));
    const without = pages.filter(f => !FE[f] || FE[f].split(FOOTER_TAGS.trim()).length !== 2);
    check("H1. every page (" + pages.length + ") has the footer element followed by its script, once", pages.length >= 70 && without.length === 0, without.join(", "));
    const dom = new JSDOM("<!DOCTYPE html><html><head></head><body>" + FOOTER_TAGS.split("\n")[0] + "</body></html>", { url: "https://bizforceai.net/wallet.html", runScripts: "outside-only" });
    dom.window.fetch = () => { throw new Error("no fetch expected"); };
    dom.window.eval(FE["scripts/bf-legal-footer.js"]);
    const links = [...dom.window.document.querySelectorAll("[data-bf-legal-footer] a")].map(a => a.textContent + " " + a.getAttribute("href"));
    // NAMED (Nov 20 2026, P2-2): BEFORE the five links only; AFTER also "Copyright notices" (copyright.html) on a second
    // line (.line2, after the nav), so the five keep their places.
    const line2 = [...dom.window.document.querySelectorAll("[data-bf-legal-footer] > .line2 a")].map(a => a.textContent + " " + a.getAttribute("href"));
    check("H2. it draws Terms · Privacy · Refunds · Contact · Your data, to lib/legal.js's paths, then Copyright notices on a second line",
      same(links, ["Terms " + LEGAL.PAGES.terms, "Privacy " + LEGAL.PAGES.privacy, "Refunds " + LEGAL.PAGES.refund, "Contact " + LEGAL.PAGES.contact, "Your data " + LEGAL.PAGES.yourData, "Copyright notices /copyright.html"]) &&
      same(line2, ["Copyright notices /copyright.html"]), JSON.stringify(links));

    async function notice(answer) {
      const d = new JSDOM("<!DOCTYPE html><html><head></head><body><main id=\"m\">page</main>" + FOOTER_TAGS.split("\n")[0] + "</body></html>", { url: "https://bizforceai.net/dashboard.html", runScripts: "outside-only" });
      const w = d.window, calls = [];
      if (answer.token !== false) w.localStorage.setItem("bf_token", "tok-1");
      w.fetch = (url, init) => {
        calls.push({ url, method: (init && init.method) || "GET", body: init && init.body, auth: init && init.headers && init.headers.Authorization });
        const r = /\/api\/me\/terms\/accept$/.test(url) ? answer.accept : answer.get;
        const p = Promise.resolve({ ok: r.status === 200, status: r.status, json: () => Promise.resolve(r.body) });
        p.catch(() => {});
        return p;
      };
      w.eval(FE["scripts/bf-legal-footer.js"]);
      await new Promise(r => setTimeout(r, 20));
      return { w, doc: w.document, calls };
    }
    const CUR = { current_version: LEGAL.TERMS_VERSION, updated: LEGAL.TERMS_UPDATED };
    let n = await notice({ get: { status: 200, body: Object.assign({ needs_acceptance: true, accepted_version: null }, CUR) }, accept: { status: 200, body: { needs_acceptance: false } } });
    const box = n.doc.getElementById("bfTermsNotice");
    check("H3. a member with older Terms sees \"We've updated our Terms\" with a link to /terms", box && /We've updated our Terms/.test(box.textContent) && box.querySelector("a[href='/terms']") &&
      n.calls.length === 1 && /\/api\/me\/terms$/.test(n.calls[0].url) && n.calls[0].auth === "Bearer tok-1");
    check("H4. the notice blocks nothing: not a dialog, the page stays usable", box && box.getAttribute("role") !== "dialog" && !box.querySelector("form") &&
      n.doc.getElementById("m").textContent === "page" && !n.doc.body.style.overflow && !n.doc.querySelector("[inert]"));
    box && [...box.querySelectorAll("button")].find(b => b.textContent === "Accept").click();
    await new Promise(r => setTimeout(r, 20));
    const post = n.calls[1] || {};
    check("H5. Accept records the current version (POST /api/me/terms/accept), then the notice goes",
      post.method === "POST" && /\/api\/me\/terms\/accept$/.test(post.url) && same(JSON.parse(post.body || "{}"), { version: LEGAL.TERMS_VERSION }) && !n.doc.getElementById("bfTermsNotice"));
    n = await notice({ get: { status: 200, body: Object.assign({ needs_acceptance: false, accepted_version: LEGAL.TERMS_VERSION }, CUR) } });
    check("H6. a member who accepted the current Terms sees no notice", !n.doc.getElementById("bfTermsNotice") && n.calls.length === 1);
    n = await notice({ get: { status: 503, body: { error: "x" } } });
    check("H7. an unreadable record shows no notice", !n.doc.getElementById("bfTermsNotice"));
    n = await notice({ token: false, get: { status: 200, body: Object.assign({ needs_acceptance: true }, CUR) } });
    check("H8. signed out: no request and no notice", n.calls.length === 0 && !n.doc.getElementById("bfTermsNotice"));
    n = await notice({ get: { status: 200, body: Object.assign({ needs_acceptance: true }, CUR) }, accept: { status: 503, body: {} } });
    const b2 = n.doc.getElementById("bfTermsNotice");
    b2 && [...b2.querySelectorAll("button")].find(b => b.textContent === "Accept").click();
    await new Promise(r => setTimeout(r, 20));
    check("H9. a failed accept says so and keeps the notice", n.doc.getElementById("bfTermsNotice") && /could not be recorded/.test(n.doc.getElementById("bfTermsNotice").textContent));
  }

  /* ── I ─────────────────────────────────────────────────────────────────── */
  section("I. sign-up: the box, the refusal, and the record");
  {
    const app = FE["app.html"] || "";
    const field = (/<div class="field terms-field">([\s\S]*?)<\/div>/.exec(app) || [])[1] || "";
    const input = (/<input id="rterms"[^>]*>/.exec(field) || [])[0] || "";
    check("I1. the box is in the sign-up form, a checkbox, unchecked by default", /<form id="registerForm"[\s\S]*<div class="field terms-field">[\s\S]*<button id="registerBtn"/.test(app) &&
      /type="checkbox"/.test(input) && !/\bchecked\b/.test(input), input);
    check("I2. its words are lib/legal.js ACCEPT_LABEL, with Terms and Privacy Policy linked", textOf(field) === LEGAL.ACCEPT_LABEL &&
      /<a href="\/terms"[^>]*>Terms<\/a>/.test(field) && /<a href="\/privacy"[^>]*>Privacy Policy<\/a>/.test(field), textOf(field));

    // the page's own sign-up code, in jsdom
    async function signup(tick) {
      const d = new JSDOM(app, { url: "https://bizforceai.net/app.html", runScripts: "outside-only", pretendToBeVisual: true });
      const w = d.window, calls = [];
      w.fetch = (url, init) => { calls.push({ url, body: init && init.body }); const p = Promise.resolve({ ok: false, status: 400, json: () => Promise.resolve({ error: "stub" }), text: () => Promise.resolve("{}"), headers: { get: () => "application/json" } }); p.catch(() => {}); return p; };
      w.PublicKeyCredential = undefined;
      const errs = [];
      [...d.window.document.querySelectorAll("script:not([src])")].forEach(sc => { try { w.eval(sc.textContent); } catch (e) { errs.push(e.message); } });
      const doc = w.document;
      doc.dispatchEvent(new w.Event("DOMContentLoaded"));   // the page wires its forms on DOMContentLoaded
      doc.getElementById("rb").value = "Check Business";
      doc.getElementById("re").value = "check+bftest@example.invalid";
      doc.getElementById("rp").value = "long-enough-password";
      doc.getElementById("rterms").checked = tick;
      doc.getElementById("registerForm").dispatchEvent(new w.Event("submit", { cancelable: true, bubbles: true }));
      await new Promise(r => setTimeout(r, 30));
      return { calls: calls.filter(c => /\/api\/auth\/register$/.test(c.url)), err: (doc.getElementById("err") || {}).textContent || "", errs };
    }
    const no = await signup(false), yes = await signup(true);
    check("I3. unticked, the page sends nothing and says why", no.calls.length === 0 && /18 or older and agree to the Terms and Privacy Policy/.test(no.err), no.err + " " + no.errs.join("; "));
    check("I4. ticked, the page sends accept_terms: true", yes.calls.length === 1 && JSON.parse(yes.calls[0].body).accept_terms === true, JSON.stringify(yes.calls) + " " + yes.errs.join("; "));

    // the server's register route, lifted
    const sv = SRC["server.js"];
    function fnSrc(name) { const m = new RegExp("^(?:async )?function " + name + "\\(", "m").exec(sv); return sv.slice(m.index, s.braceMatch(sv, sv.indexOf(") {", m.index) + 2)); }
    function routeSrc(method, route) {
      const sig = "app." + method + "(\"" + route + "\"";
      const a = sv.indexOf(sig);
      if (a === -1) throw new Error("route not found " + route);
      const e = s.braceMatch(sv, sv.indexOf("{", sv.indexOf("function", a)));
      return sv.slice(a, e + 2);
    }
    const HELPERS = ["nowIso", "safeText", "normalizeEmail", "normalizeUrl", "normalizeUsername", "publicUser"].map(fnSrc).join("\n\n");
    function register(opts) {
      const inserts = [], reads = [];
      const db = { from(table) {
        const st = { op: "select", payload: null };
        const q = {
          select() { return q; }, eq() { return q; }, limit() { return q; },
          insert(p) { st.op = "insert"; st.payload = p; inserts.push({ table, payload: p }); return q; },
          maybeSingle: async () => { reads.push(table); return { data: null, error: null }; },
          single: async () => {
            if (table === "users" && st.op === "insert" && opts.missingColumns) return { data: null, error: { code: "PGRST204", message: "Could not find the 'terms_version' column of 'users'" } };
            if (table === "users") return { data: { id: "user-new", email: st.payload.email, role: "user", banned_at: null, created_at: "2026-10-25T00:00:00.000Z", email_verified_at: null }, error: null };
            return { data: Object.assign({}, st.payload), error: null };
          },
          then(r) { return Promise.resolve({ data: null, error: null }).then(r); }
        };
        return q;
      } };
      let handler = null;
      const ctx = { console: { log() {}, warn() {}, error() {} }, authLimiter: 0, require: serverRequire, supabase: db, crypto: require("crypto"),
        bcrypt: { hash: async () => "hashed" }, FRONTEND_URL: "https://bizforceai.net", findOrCreateUserContact: async () => "contact-1",
        REFERRALS: { attachOnSignup: async () => null }, process: { env: {} },   // SL 2026-12-26: the sign-up route records an invite since SD. BEFORE: no stub, "REFERRALS is not defined"
        sendVerificationEmail: async () => ({ sent: true }), createSession: async () => ({ sessionId: "sid", refreshToken: "rt" }), createToken: () => "jwt",
        app: { post() { handler = arguments[arguments.length - 1]; } } };
      vm.createContext(ctx);
      vm.runInContext(HELPERS + "\n\n" + routeSrc("post", "/api/auth/register"), ctx);
      return { handler, inserts, reads };
    }
    async function call(h, body) {
      const res = { code: 200, body: null, status(c) { this.code = c; return this; }, json(b) { this.body = JSON.parse(JSON.stringify(b)); return this; } };
      let err = null;
      await h({ body, ip: "127.0.0.1", headers: {} }, res, e => { err = e; res.code = 500; });
      return { code: res.code, body: res.body, err };
    }
    const BODY = { email: "check+bftest@example.invalid", password: "long-enough-password", business_name: "Check Business" };
    for (const [label, extra] of [["no box", {}], ["accept_terms \"true\" (a string)", { accept_terms: "true" }], ["accept_terms false", { accept_terms: false }]]) {
      const r = register({});
      const out = await call(r.handler, Object.assign({}, BODY, extra));
      check("I5. the server refuses " + label + " with 400, before anything is read or written", out.code === 400 && out.body && out.body.reason === "terms_not_accepted" &&
        r.inserts.length === 0 && r.reads.length === 0, out.code + " " + JSON.stringify(out.body) + " inserts " + r.inserts.length + " reads " + r.reads.length);
    }
    const ok = register({});
    const before = Date.now();
    const okOut = await call(ok.handler, Object.assign({}, BODY, { accept_terms: true }));
    const userRow = (ok.inserts.find(i => i.table === "users") || {}).payload || {};
    check("I6. ticked, the account is created with terms_version " + LEGAL.TERMS_VERSION + " and the time of acceptance", okOut.code === 201 && userRow.terms_version === LEGAL.TERMS_VERSION &&
      Math.abs(Date.parse(userRow.terms_accepted_at) - before) < 10000, okOut.code + " " + JSON.stringify({ v: userRow.terms_version, at: userRow.terms_accepted_at }) + (okOut.err ? " " + okOut.err.message : ""));
    const miss = register({ missingColumns: true });
    const missOut = await call(miss.handler, Object.assign({}, BODY, { accept_terms: true }));
    check("I7. before migration 146, sign-up answers 503 and creates nothing, never a 500", missOut.code === 503 && missOut.body.reason === "terms_columns_missing" &&
      miss.inserts.filter(i => i.table !== "users").length === 0, missOut.code + " " + JSON.stringify(missOut.body));

    // GET and POST /api/me/terms
    function termsRoutes(row, fail) {
      const handlers = {}, middleware = {}, writes = [];
      const db = { from() {
        const q = { _op: "select", select() { return q; }, eq() { return fail === "write" && q._op === "update" ? Promise.resolve({ error: { message: "down" } }) : (q._op === "update" ? Promise.resolve({ error: null }) : q); },
          update(p) { q._op = "update"; writes.push(p); return q; },
          maybeSingle: async () => fail === "read" ? { data: null, error: { message: "down" } } : { data: row, error: null } };
        return q;
      } };
      const requireAuth = function requireAuth() {}, requireActiveSubscription = function requireActiveSubscription() {};
      const ctx = { console: { log() {}, warn() {}, error() {} }, supabase: db, require: serverRequire, nowIso: () => "2026-10-25T12:00:00.000Z", requireAuth, requireActiveSubscription,
        app: { get(p) { handlers["get " + p] = arguments[arguments.length - 1]; middleware["get " + p] = [].slice.call(arguments, 1, -1); },
               post(p) { handlers["post " + p] = arguments[arguments.length - 1]; middleware["post " + p] = [].slice.call(arguments, 1, -1); } } };
      vm.createContext(ctx);
      vm.runInContext(routeSrc("get", "/api/me/terms") + "\n\n" + routeSrc("post", "/api/me/terms/accept"), ctx);
      const run = async (key, body) => {
        const res = { code: 200, body: null, status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; } };
        await handlers[key]({ user: { id: "u-1" }, body: body || {} }, res);
        return res;
      };
      return { middleware, writes, run, requireAuth };
    }
    let tr = termsRoutes({ terms_version: null, terms_accepted_at: null });
    check("I8. GET and POST /api/me/terms need sign-in and nothing more (never a subscription)",
      ["get /api/me/terms", "post /api/me/terms/accept"].every(k => tr.middleware[k] && tr.middleware[k].length === 1 && tr.middleware[k][0] === tr.requireAuth),
      JSON.stringify(Object.keys(tr.middleware).map(k => [k, (tr.middleware[k] || []).map(f => f.name)])));
    let g = await tr.run("get /api/me/terms");
    check("I9. a member who never accepted needs to accept", g.code === 200 && g.body.needs_acceptance === true && g.body.current_version === LEGAL.TERMS_VERSION);
    tr = termsRoutes({ terms_version: "2026-01-01", terms_accepted_at: "2026-01-01T00:00:00Z" });
    g = await tr.run("get /api/me/terms");
    check("I10. an older version needs to accept; the current one does not", g.body.needs_acceptance === true &&
      (await termsRoutes({ terms_version: LEGAL.TERMS_VERSION }).run("get /api/me/terms")).body.needs_acceptance === false);
    tr = termsRoutes({}, "read");
    g = await tr.run("get /api/me/terms");
    check("I11. an unreadable record answers 503, not a needs-acceptance guess", g.code === 503 && g.body.needs_acceptance === undefined);
    tr = termsRoutes({});
    let a = await tr.run("post /api/me/terms/accept", { version: "2020-01-01" });
    check("I12. accepting anything but the current version is refused and writes nothing", a.code === 400 && tr.writes.length === 0);
    a = await tr.run("post /api/me/terms/accept", { version: LEGAL.TERMS_VERSION });
    check("I13. accepting the current version records it with the time", a.code === 200 && tr.writes.length === 1 && tr.writes[0].terms_version === LEGAL.TERMS_VERSION &&
      tr.writes[0].terms_accepted_at === "2026-10-25T12:00:00.000Z");
    tr = termsRoutes({}, "write");
    a = await tr.run("post /api/me/terms/accept", { version: LEGAL.TERMS_VERSION });
    check("I14. a failed write answers 503", a.code === 503);
    const mig = fs.readFileSync(path.join(REPO, "supabase/migrations/146_users_terms_acceptance.sql"), "utf8");
    const stmts = mig.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
    check("I15. migration 146 adds users.terms_accepted_at (timestamptz) and terms_version (text), if not there, with no default",
      /ALTER TABLE public\.users ADD COLUMN IF NOT EXISTS terms_accepted_at timestamptz;/.test(stmts) && /ALTER TABLE public\.users ADD COLUMN IF NOT EXISTS terms_version text;/.test(stmts) &&
      !/\bDEFAULT\b/i.test(stmts) && !/\bUPDATE\b/i.test(stmts));
    const latest = fs.readdirSync(path.join(REPO, "supabase/migrations")).filter(f => /^146_/.test(f));
    check("I16. 146 is its own migration number", same(latest, ["146_users_terms_acceptance.sql"]), latest.join());
  }

  /* ── J ─────────────────────────────────────────────────────────────────── */
  section("J. email footers");
  {
    const sv = SRC["server.js"];
    const templates = [...sv.matchAll(/sendEmail\(\{[\s\S]{0,400}?template:\s*([A-Za-z_."-]+)/g)].map(m => m[1]);
    const constOf = name => (new RegExp("\\nvar " + name + " = \"([^\"]+)\";").exec(sv) || [])[1];
    const named = templates.map(t => /^"/.test(t) ? t.replace(/"/g, "") : (constOf(t) || t)).sort();
    check("J1. the email templates are the three transactional ones and marketing (\"marketing:\" + name)", same(named, ["consent_confirmation", "email_verification", "marketing:", "password_reset"]), named.join(", "));

    function lift(api) {
      const sent = [], tables = { consent_events: [{ contact_id: "c-1", channel: "email", action: "confirmed" }], contacts: [{ id: "c-1", email: "pat+bftest@example.invalid", owner_id: "o-1" }], email_sends: [] };
      const db = { from(table) {
        const q = { filters: [], op: "select", head: false,
          select(c, o) { if (o && o.head) q.head = true; return q; }, eq(k, v) { q.filters.push([k, v]); return q; }, in() { return q; }, ilike() { return q; }, like() { return q; }, gte() { return q; }, lt() { return q; }, lte() { return q; }, neq() { return q; }, not() { return q; }, is() { return q; }, range() { return q; },
          order() { return q; }, limit() { return q; }, insert(p) { q.op = "insert"; q.payload = p; return q; }, update(p) { q.op = "update"; return q; },
          single: () => q.then(r => r), maybeSingle: () => q.then(r => ({ data: r.data && r.data[0] || null, error: null })),
          then(res, rej) {
            let out;
            if (q.op === "insert") out = { data: { id: "send-1" }, error: null };
            else if (q.op === "update") out = { data: null, error: null };
            else {
              const rows = (tables[table] || []).filter(r => q.filters.every(([k, v]) => r[k] === undefined || r[k] === v));
              out = q.head ? { data: null, error: null, count: 0 } : { data: rows, error: null };
            }
            return Promise.resolve(out).then(res, rej);
          } };
        return q;
      } };
      class Resend { constructor() { this.emails = { send: async a => { sent.push(a); return { data: { id: "re_1" }, error: null }; } }; } }
      const ctx = { supabase: db, Resend, require: serverRequire, crypto: require("crypto"), Buffer, URL, Date, JSON, Math, Promise, nowIso: () => "2026-10-25T12:00:00.000Z",
        process: { env: { RESEND_API_KEY: "re_test", JWT_SECRET: "check-secret", RESEND_WEBHOOK_SECRET: "whsec_check", UNSUBSCRIBE_SECRET: "check-unsub" } },
        console: { log() {}, warn() {}, error() {} }, OWNER_ACCOUNT_ID: "o-1", setTimeout };
      vm.createContext(ctx);
      vm.runInContext(s.closureFor(sv, "this.api = { " + api.map(n => n + ": " + n).join(", ") + " };"), ctx);
      return { api: ctx.api, sent, ctx };
    }
    const cf = LEGAL.contactFooter();
    const tx = lift(["sendEmail"]);
    const html = "<!DOCTYPE html><html><body><p>Reset your password</p></body></html>";
    const r1 = await tx.api.sendEmail({ contactId: "c-1", to: "pat+bftest@example.invalid", subject: "Reset", html, text: "Reset your password", template: "password_reset", skipConsentCheck: true });
    const m1 = tx.sent[0] || {};
    check("J2. a transactional email ends with the contact line and postal address, inside the body, in HTML and text",
      r1 && r1.sent === true && m1.html === "<!DOCTYPE html><html><body><p>Reset your password</p>" + cf.html + "</body></html>" && m1.text === "Reset your password" + cf.text &&
      m1.text.indexOf(LEGAL.CONTACT_EMAIL) !== -1 && m1.text.indexOf(LEGAL.POSTAL_ADDRESS) !== -1, JSON.stringify({ r1, html: m1.html && m1.html.slice(-200) }));
    const mk = lift(["sendMarketingEmail", "emailUnsubscribeUrl"]);
    let mr;
    try { mr = await mk.api.sendMarketingEmail({ contactId: "c-1", subject: "News", html: "<p>News</p>", text: "News", template: "news" }); } catch (e) { mr = { error: e.message }; }
    const m2 = mk.sent[0] || {};
    const unsub = mk.api.emailUnsubscribeUrl("c-1");
    const count = (t, n) => String(t || "").split(n).length - 1;
    check("J3. a marketing email carries a working unsubscribe link and the postal address, in HTML and text",
      mr && mr.sent === true && String(m2.html).indexOf("href=\"" + LEGAL.escapeHtml(unsub) + "\"") !== -1 && String(m2.text).indexOf("Unsubscribe: " + unsub) !== -1 &&
      LEGAL.ADDRESS_LINES.every(l => String(m2.html).indexOf(LEGAL.escapeHtml(l)) !== -1 && String(m2.text).indexOf(l) !== -1) &&
      m2.headers && m2.headers["List-Unsubscribe"] === "<" + unsub + ">", JSON.stringify(mr) + " " + String(m2.html).slice(-300));
    check("J4. a marketing email gets one footer, not a second contact line", count(m2.html, LEGAL.CONTACT_EMAIL) === 1 && count(m2.text, LEGAL.CONTACT_EMAIL) === 1,
      count(m2.html, LEGAL.CONTACT_EMAIL) + "/" + count(m2.text, LEGAL.CONTACT_EMAIL));
    check("J5. the unsubscribe link opens the unsubscribe page", /^https:\/\/bizforceai\.net\/unsubscribe\?token=/.test(unsub) &&
      /^\/unsubscribe https:\/\/[^\s]+\/api\/unsubscribe 200$/m.test(FE["_redirects"] || ""), unsub);
  }

  /* ── K ─────────────────────────────────────────────────────────────────── */
  section("K. no claim the code cannot back");
  {
    const UNBACKED = /end-to-end encrypted(?<!Not end-to-end encrypted)|bank-level|military-grade|\bGDPR[- ]compliant|\bHIPAA\b|\bSOC ?2\b|PCI[- ]compliant|we never share|\b100%|\bguaranteed?\b(?! them)|free trial|money-back|\bfully secure\b|unhackable/i;
    LEGAL_PAGES.forEach(f => {
      const t = textOf(FE[f]).replace(/Not end-to-end encrypted/g, "");
      const m = UNBACKED.exec(t);
      check("K1. " + f + " makes no security, compliance or guarantee claim nothing proves", !m, m && t.slice(Math.max(0, m.index - 60), m.index + 60));
      check("K2. " + f + " keeps checkHonestPages' rules (no capability pills, no \"marketplace intelligence\", no \"Run on Dashboard\")",
        !/capability-pill/.test(FE[f]) && !/marketplace intelligence/i.test(FE[f]) && !/Run on Dashboard/.test(FE[f]));
    });
    check("K3. Terms mentions BizCash, so it carries the BizCash notice and its script", FE["terms.html"].indexOf("<p class=\"bfc-notice\" data-bfc-notice></p>\n<script src=\"/scripts/bf-bfc-notice.js\"></script>") !== -1);
  }

  /* ── L ─────────────────────────────────────────────────────────────────── */
  /* NAMED (Nov 3 2026, the records privacy sentence): Privacy states what a typed record question sends.
     scripts/checkTermaximusRecords.js P holds the same words to the captured model message. */
  section("L. what a typed record question sends");
  {
    const said = LP.RECORDS_PRIVACY_SENTENCE || "";
    const escd = said.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    const pv = FE["privacy.html"];
    const deviceAt = pv.indexOf('<h2 id="device">');
    const nextAt = pv.indexOf("<h2 ", deviceAt + 5);
    check("L1. privacy.html says it once, under \"5. On your device\", right after the Guide sentence",
      !!said && deviceAt !== -1 && pv.slice(deviceAt, nextAt).indexOf("<li>" + escd + "</li>") !== -1 && pv.split(escd).length === 2 &&
      pv.indexOf(escd) > pv.indexOf(LP.GUIDE_PRIVACY_SENTENCE.slice(0, 60)));
    check("L2. it names the question, the time, and only each record's id, kind, agent and time (no content), one call within Guide mode's allowance, nothing from buttons",
      said.indexOf("only your question, the current time") !== -1 && said.indexOf("just its id, kind, agent and time, never its content") !== -1 &&
      said.indexOf("at most one model call per question, counted within Guide mode's daily allowance") !== -1 &&
      said.indexOf("the buttons that ask about a record send nothing to the model") !== -1, said);
  }

  /* ── P ─────────────────────────────────────────────────────────────────── */
  /* NAMED (Nov 17 2026, P1): Google's OAuth branding review found the privacy page "does not have sufficient content". Privacy
     opens with "How BizForce AI uses Google user data"; each item holds for the page in the frontend AND for what the backend
     builds now, and each claim the code can back is held to the code. */
  section("P. How BizForce AI uses Google user data (Google's OAuth review)");
  {
    const START = "<h2 id=\"google-user-data\">";
    const pages = [FE["privacy.html"] || "", built["privacy.html"]];
    // The section runs from its heading to the next section's heading, or to the end of the page's text.
    const endOf = h => { const a = h.indexOf(START); if (a === -1) return -1; const b = h.indexOf("<h2 ", a + 1); return b !== -1 ? b : h.indexOf("\n</div>", a); };
    const part = h => { const a = h.indexOf(START), b = endOf(h); return a !== -1 && b > a ? h.slice(a, b) : ""; };
    const every = fn => pages.every(h => { const sec = part(h); return !!sec && fn(sec, textOf(sec), h); });
    const has = (t, xs) => xs.every(x => t.indexOf(x) !== -1);
    check("P1. the heading is \"How BizForce AI uses Google user data\", naming the app exactly as \"BizForce AI\"",
      every(sec => sec.indexOf(START + "How BizForce AI uses Google user data</h2>") === 0));
    check("P2. it is the first section, right after the opening paragraph, and ends before the halfway point of the page",
      every((sec, t, h) => h.indexOf("<h2 ") === h.indexOf(START) && h.indexOf(START) > h.indexOf("<p class=\"lede\">") &&
        endOf(h) < h.length / 2 && h.indexOf("<h2 id=\"collect\">") === endOf(h)));
    check("P3. the app is named \"BizForce AI\" throughout, never \"BizForce\" alone",
      every((sec, t) => !/BizForce(?! AI)/.test(t) && has(t, ["BizForce AI uses Google user data for one feature only: Connect YouTube", "BizForce AI requests no other Google permission"])));
    const ga = SRC["lib/googleAuth.js"];
    const scopes = (ga.match(/https:\/\/www\.googleapis\.com\/auth\/[A-Za-z0-9._-]+/g) || []).sort();
    /* NAMED (Nov 17 2026, P2): BEFORE youtube.readonly and youtube.upload, and lib/googleAuth.js asking for exactly those two. AFTER
       youtube.force-ssl alone, in Google's words, the four uses, what an older connection holds, and SCOPE = FORCE_SSL_SCOPE (the old
       pair is still named in the file, to recognise an older connection, but never asked for). */
    check("P4. (a) what is accessed: one permission, youtube.force-ssl, in Google's words; channel id and name, uploads, status and removal you approve; " +
      "an older connection's pair; no Google sign-in; and lib/googleAuth.js asks for youtube.force-ssl alone, no openid, email or profile",
      every((sec, t) => has(t, ["BizForce AI asks Google for one permission, youtube.force-ssl, which Google shows as \"See, edit, and permanently delete your YouTube videos, ratings, comments, and captions.\"",
        "It never reads or changes your ratings, comments or captions.",
        "Your YouTube channel's id and name, read when you connect", "Uploading the videos you choose to your channel, each only after you approve its upload.",
        "Reading the processing status of a video BizForce AI uploaded for you, when you ask.", "Removing a video BizForce AI uploaded for you, only when you approve that removal.",
        "youtube.readonly (\"View your YouTube account.\") and youtube.upload (\"Manage your YouTube videos.\")",
        "BizForce AI does not use Google to sign you in, and does not ask Google for your email address, name, profile picture or contacts."])) &&
      same(scopes, ["https://www.googleapis.com/auth/youtube.force-ssl", "https://www.googleapis.com/auth/youtube.readonly", "https://www.googleapis.com/auth/youtube.upload"]) &&
      /\nconst SCOPE = FORCE_SSL_SCOPE;\n/.test(ga) && /\nconst FORCE_SSL_SCOPE = "https:\/\/www\.googleapis\.com\/auth\/youtube\.force-ssl";\n/.test(ga) &&
      !/openid|userinfo|"email"|"profile"/.test(ga), JSON.stringify(scopes));
    check("P5. (b) how it is used: to show the connected channel and to upload only what you approve; nothing else",
      every((sec, t) => has(t, ["are used only to show you which channel is connected",
        "A video is uploaded only after you approve it", "Nothing is uploaded to, changed on or removed from YouTube without your approval.",
        "BizForce AI uses Google user data for nothing else"])));
    const bk = SRC["lib/backup.js"], ya = SRC["lib/youtubeApi.js"], ydSrc = SRC["lib/yourData.js"];
    const excluded = (bk.split("const EXCLUDED_TABLES = {")[1] || "").split("\n};")[0];
    const crypt = fs.readFileSync(path.join(REPO, "lib/apiKeyCrypto.js"), "utf8");
    check("P6. (c) stored and protected: tokens encrypted at rest (AES-256-GCM, lib/apiKeyCrypto.js), what is kept, the connection and video records out of " +
      "the backups (lib/backup.js EXCLUDED_TABLES) while a request may be in one",
      every((sec, t) => has(t, ["What is kept: your channel's id and name", "encrypted by BizForce AI's own code (AES-256-GCM) before they are stored, so they are encrypted at rest",
        "Your YouTube connection and your video records are never copied into BizForce AI's nightly backups.",
        // NAMED (Nov 17 2026, P2): BEFORE a request "names your channel's id". AFTER it names none, and the code backs it.
        "A YouTube upload or removal request you file names no channel", "so a nightly backup of your requests holds no channel id or name.",
        "A request filed before November 17, 2026 named your channel's id"])) &&
      /const ALGORITHM = "aes-256-gcm";/.test(crypt) && /\n  member_youtube_connections: /.test(excluded) && /\n  member_videos: /.test(excluded) && !/\n  agent_proposals: /.test(excluded) &&
      ya.split("connection_since: c.conn.created_at").length === 3 && ya.indexOf("channel_id: c.conn.channel_id") === -1 &&
      ya.indexOf("  return { youtube_video_id: id, url: MV.youtubeUrl(id), privacy: meta.privacy, uploaded_at: at };") !== -1, "connection_since x" + (ya.split("connection_since: c.conn.created_at").length - 1));
    check("P7. (c) how long and deleting: the code's " + facts.youtubeChannelDays + " and " + facts.youtubeDataDays + " day rules, on disconnect, on revoke (invalid_grant), on account deletion",
      every((sec, t) => has(t, ["reads your channel's name again from YouTube every " + facts.youtubeChannelDays + " days, and deletes the connection and its tokens if it has not been refreshed for " + facts.youtubeDataDays + " days",
        "When you disconnect (Disconnect on the Social Agent page): BizForce AI asks Google to revoke its access",
        "within " + facts.youtubeDisconnectDays + " days.", "Google refuses BizForce AI's next token refresh (invalid_grant).",
        // NAMED (Nov 17 2026, P2): BEFORE deleted with it, and "choose Disconnect before deleting". AFTER deletion revokes at Google first,
        // which the code backs: server.js passes beforeDelete with revokeForDeletion, and lib/yourData.js runs it before any deletion.
        "When you delete your BizForce AI account: BizForce AI first asks Google to revoke its access, as Disconnect does, then deletes the connection, the tokens, your video records and your YouTube requests.",
        "If Google cannot be reached, the deletion still goes ahead"])) &&
      SRC["server.js"].indexOf("    beforeDelete: async function (userId) {\n      var outcome = await require(\"./lib/youtubeApi\").revokeForDeletion(") !== -1 &&
      ydSrc.indexOf("await opts.beforeDelete(userId)") !== -1 && ydSrc.indexOf("await opts.beforeDelete(userId)") < ydSrc.indexOf("var forfeited = await forfeitWallet(") &&
      every((sec, t) => t.indexOf("choose Disconnect before deleting your account") === -1));
    check("P8. (d) sharing: not sold, not shared or transferred except to provide the feature, for security or by law; no advertising; no AI training",
      every((sec, t) => has(t, ["BizForce AI does not sell Google user data.",
        "except as needed to provide this feature", "to keep BizForce AI and its members secure, or as required by law.",
        "Google user data is not used for advertising", "Google user data is not used to develop, improve or train AI or machine-learning models, and none of it is sent to the AI model"])));
    check("P9. (e) Google's Limited Use sentence word for word, the policy a link to " + LP.GOOGLE_USER_DATA_POLICY_URL,
      // textOf turns the closing </a> into a space, so "Policy ," is read back as "Policy,".
      every((sec, t) => t.replace(/ ,/g, ",").indexOf("BizForce AI's use and transfer of information received from Google APIs to any other app will adhere to the Google API Services User Data Policy, including the Limited Use requirements.") !== -1 &&
        sec.indexOf("<a href=\"https://developers.google.com/terms/api-services-user-data-policy\">Google API Services User Data Policy</a>, including the Limited Use requirements.") !== -1));
    const linked = u => "<a href=\"" + u + "\">" + u + "</a>";
    check("P10. (f) the YouTube Terms of Service, the Google Privacy Policy and the revoke page, each a link",
      every(sec => [linked("https://www.youtube.com/t/terms"), linked("https://policies.google.com/privacy"), linked("https://security.google.com/settings/security/permissions")]
        .every(x => sec.indexOf(x) !== -1)));
    check("P11. (g) where to write with privacy questions: " + LEGAL.CONTACT_EMAIL + ", a mailto link",
      every(sec => sec.indexOf("<p>Questions about how BizForce AI uses Google user data: <a href=\"mailto:" + LEGAL.CONTACT_EMAIL + "\">" + LEGAL.CONTACT_EMAIL + "</a>.</p>") !== -1));
    // NAMED (Nov 20 2026, P2-2): BEFORE TERMS_VERSION stayed 2026-11-14 (W3's privacy-only clarification). AFTER P2-2 moved it to
    // 2026-11-20 for the community rules; W3's clarification itself needed no new version, and none was made for it.
    // NAMED (Nov 20 2026, P3-1): BEFORE "P2-2's community rules moved TERMS_VERSION to" and "2026-11-20". AFTER P3-1 moved it to 2026-11-21
    // NAMED (Nov 21 2026, P3-2): BEFORE "2026-11-21" (P3-1). AFTER "2026-11-21b", the Verified badge's version (made the same day, so it carries a letter); TERMS_UPDATED stays "Last updated November 21, 2026".
    // for free accounts, email confirmation, storage per account, members-only BizCash sending and the adult content rule.
    // NAMED (Nov 21 2026, P3-1B): BEFORE "2026-11-21b" (P3-2). AFTER "2026-11-21c", the owner's final free-account rules and members' Google optimisation (the same day again, so the next letter).
    // NAMED (Nov 21 2026, P3-1C): BEFORE "2026-11-21c" (P3-1B). AFTER "2026-11-21d": members start with 1,000 BizCash and free accounts hold none (the same day again, so the next letter).
    check("P12. W3's privacy-only clarification made no new version; P3-1, P3-2 and then P3-1B moved TERMS_VERSION to " + LEGAL.TERMS_VERSION + " (NAMED (Nov 24 2026, LR-2B): then LR-2B, BEFORE 2026-11-21d; NAMED (Nov 25 2026, H1): then H1, BEFORE 2026-11-24)", LEGAL.TERMS_VERSION === "2026-11-25");
    // NAMED (Nov 21 2026, P3-1B): the published pages carry the owner's final rules (checkLegalL1 A19 and A20 read them word for word)
    const termsFe = FE["terms.html"] || "", privacyFe = FE["privacy.html"] || "";
    // NAMED (Nov 21 2026, P3-1C): BEFORE version 2026-11-21c (P3-1B). AFTER 2026-11-21d, and the members sentence is on the page.
    // NAMED (Nov 24 2026, LR-2B): BEFORE "Version 2026-11-21d"; terms.html also lists Lead Radar in what membership adds.
    // NAMED (Nov 25 2026, H1): BEFORE "Version 2026-11-24"; terms.html also says Local and Market are not ranked yet and how the empty Following tab suggests.
    check("P13. terms.html shows version 2026-11-25, Lead Radar among what membership adds, and the final free-account rules; privacy.html says which posts search engines may index",
      termsFe.indexOf("Version 2026-11-25") !== -1 && termsFe.indexOf("except on an empty Following tab, where the people nearest you come first") !== -1 && termsFe.indexOf("Lead Radar: people asking for what you offer, found from your Fingerprint, with every reply approved by you") !== -1 && termsFe.indexOf("Members start with 1,000 BizCash. Free accounts do not hold BizCash.") !== -1 && termsFe.indexOf("On a free account: a share post needs at least one photo") !== -1 &&
      termsFe.indexOf("A free account never holds, receives or sends BizCash") !== -1 &&
      privacyFe.indexOf("Only a member&#39;s published public post with Show in Google on can be indexed by search engines") + privacyFe.indexOf("Only a member's published public post with Show in Google on can be indexed by search engines") !== -2);
  }

  check("no network was touched", NETWORK.length === 0, NETWORK.join(", "));
  console.log("\n" + passes + " passed, " + failures + " failed");
  console.log(failures === 0 ? "ALL CHECKS PASSED" : "CHECKS FAILED");
  process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.log("FAIL  checkLegalPages crashed: " + (e && e.stack || e)); process.exit(1); });
