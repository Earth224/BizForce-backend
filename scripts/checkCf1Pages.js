"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkCf1Pages.js — CF1 (Dec 3 2026): the owner's boards CFProduct, CFOfferCats,
   CFTipSheet, CFTipSent, CFGrid and CFEdit, the Ask an agent tile and the
   copyright row, on the real page scripts (jsdom) and the real lib/posts.js.

     A  marketplace.html: a product's form says "Product Title *" with
        "e.g. Hand-thrown ceramic mug"; the Service form keeps its words; Edit
        Listing takes the listing's kind (CF2 A, Dec 4 2026)
     C  bf-composer.js: the Offer category is one row you swipe (no wrap) with
        "The same list as the Market. Swipe for more."; the chosen chip is
        scrolled into view when the row comes back (Offer, Share, Need)
     T  bf-feed.js Tip BFC: the button works only for a paid member on a
        can_tip post (else its slot stays, unseen); NAMED (Dec 11 2026, TP): the
        Tip <name> sheet (boards TPSend, TPSent): 5 / 10 / 25 / 50 / 100 and
        Other, "Your balance: N BFC", Send <n> BFC; the request; the server's
        refusal words; the Sent note and its new balance. BEFORE CF1's Tip
        BizCash sheet (10 / 25 / 50 / 100, "Say thanks to...", the gradient)
     G  bf-profile-shell.js: OFFER, NEED and FOUND corner tags in the board's
        colours, dark text, 800 10px, 1px spacing, radius 6, top left; Share none
     E  the edit sheet: Category for every post (a swipe row, the chosen chip in
        view), Where (80) and When (Today / Week / Any) for a Need; Save sends
        only what changed; refusals shown; lib/posts.js editPost validates as at
        posting and never touches photos
     K  bf-tabbar.js: Ask an agent opens HQ's AI Agent Tasks
        (/dashboard.html#aiTaskSection); bf-safety.js: no "Send a copyright
        notice" on the member's own post, still on everyone else's

   Run: node scripts/checkCf1Pages.js      MUTATE=<name> | all
   Nothing here touches the live database or the network.
   ══════════════════════════════════════════════════════════════════════════ */
const vm = require("vm");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const MKT = "marketplace.html", COMP = "scripts/bf-composer.js", FEED = "scripts/bf-feed.js", SHELL = "scripts/bf-profile-shell.js";
const SAFETY = "scripts/bf-safety.js", BAR = "scripts/bf-tabbar.js", DASH = "dashboard.html", POSTS = "@lib/posts.js";

const MUTATIONS = {
  "product-label": [[MKT, "product: { label: \"Product Title *\", hint: \"e.g. Hand-thrown ceramic mug\" },", "product: { label: \"Service Title *\", hint: \"e.g. Complete SEO Audit & Strategy\" },"]],
  "service-label-changed": [[MKT, "service: { label: \"Service Title *\", hint: \"e.g. Complete SEO Audit & Strategy\" }", "service: { label: \"Title *\", hint: \"e.g. Complete SEO Audit & Strategy\" }"]],
  "product-words-stick": [[MKT, "  setTitleWords(\"service\");   // NAMED (Dec 3 2026, CF1): back to the Service words after a product form", ""]],
  "link-no-words": [[MKT, "  setTitleWords(kind);", ""]],
  // NAMED (Dec 4 2026, CF2 A): Edit Listing takes the listing's kind; these put the CF1 text back, or swap the kinds
  "edit-old-service-words": [[MKT, "  setTitleWords(listing.listing_kind === \"service\" ? \"service\" : \"product\");", "  setTitleWords(\"service\");   // NAMED (Dec 3 2026, CF1): Edit Listing keeps its words as before"]],
  "edit-service-as-product": [[MKT, "  setTitleWords(listing.listing_kind === \"service\" ? \"service\" : \"product\");", "  setTitleWords(\"product\");"]],
  "edit-no-kind-as-service": [[MKT, "  setTitleWords(listing.listing_kind === \"service\" ? \"service\" : \"product\");", "  setTitleWords(listing.listing_kind === \"product\" ? \"product\" : \"service\");"]],
  "offer-wraps": [[COMP, "\".bfc-form.is-offer .bfc-chips{gap:0 8px}\"", "\".bfc-form.is-offer .bfc-chips{flex-wrap:wrap;overflow:visible;gap:0 8px}\""]],
  "offer-no-note": [[COMP, "catNote.hidden = isVideo && catNote.textContent === CAT_NOTE;", "catNote.hidden = (isOffer || isVideo) && catNote.textContent === CAT_NOTE;"]],
  "chosen-not-in-view": [[COMP, "      if (n === \"bfcIntent\" || n === \"bfcMode\") showChosen();", ""]],
  "tip-for-everyone": [[FEED, "    var can = !!(p && p.can_tip === true);", "    var can = true;"]],
  "tip-free-viewer": [[FEED, "    return MEMBER === true && can\n", "    return can\n"]],
  "tip-soon-again": [[FEED, "if (MEMBER === true && act.getAttribute(\"data-tip\") === \"1\") tipSheet(post, act); }", "if (MEMBER === true) soon(\"tip\", act); }"]],
  // NAMED (Dec 11 2026, TP): the Tip mutations follow the TP sheet. BEFORE tip-sub-words, tip-double-stop (CF1's "Say thanks to" and its stop rule:
  // the TP sheet has neither), and the CF1 strings of tip-chips, tip-no-balance, tip-own-words, tip-sent-words, tip-sent-no-balance and tip-gradient
  "tip-head-name": [[FEED, "'</div><b>' + esc(name) + '</b></div></div>'", "'</div><b>' + esc(\"the author\") + '</b></div></div>'"]],
  "tip-sent-period": [[FEED, "sent: function (v, name) { return \"Sent \" + n(v) + \" BFC to \" + name; },", "sent: function (v, name) { return \"Sent \" + n(v) + \" BFC to \" + name + \".\"; },"]],
  "tip-chips": [[FEED, "chips: [5, 10, 25, 50, 100], start: 25,", "chips: [10, 25, 50, 100], start: 25,"]],
  "tip-no-balance": [[FEED, "      if (!sheet.closed()) root.querySelector(\"#bfcsTipBal\").textContent = state.balance === null ? TIP.balDown : TIP.bal(state.balance);", ""]],
  "tip-send-words": [[FEED, "send: function (v) { return v ? \"Send \" + n(v) + \" BFC\" : \"Send BFC\"; },", "send: function (v) { return \"Send\"; },"]],
  "tip-over-balance-sent": [[FEED, "      if (state.balance !== null && v > state.balance) { errEl.textContent = TIP.balance; return; }", ""]],
  "tip-own-words": [[FEED, "errEl.textContent = (r.body && r.body.error) || TIP.failed; return; }", "errEl.textContent = TIP.failed; return; }"]],
  "tip-sent-words": [[FEED, "sent: function (v, name) { return \"Sent \" + n(v) + \" BFC to \" + name; },", "sent: function (v, name) { return \"Tip sent.\"; },"]],
  "tip-sent-no-balance": [[FEED, "(typeof balance === \"number\" ? '<div class=\"bfcs-muted\">' + esc(TIP.newBal(balance)) + '</div>' : \"\")", "\"\""]],
  "tip-not-glass": [[FEED, "\".bfcs .cbtn{background:rgba(0,0,0,.55);", "\".bfcs .cbtn{background:linear-gradient(90deg,#22d3ee,#8b5cf6);"]],
  "tag-share": [[SHELL, "var key = p && p.intent === \"offer\" ? \"offer\" : p && p.intent === \"need\" ? (p.need && p.need.found ? \"found\" : \"need\") : null;", "var key = p && p.intent === \"offer\" ? \"offer\" : p && p.intent === \"need\" ? (p.need && p.need.found ? \"found\" : \"need\") : \"offer\";"]],
  "tag-found-as-need": [[SHELL, "(p.need && p.need.found ? \"found\" : \"need\")", "\"need\""]],
  "tag-colour": [[SHELL, "\".pfs-cell-tag.is-need{background:#f2dc9a}\",", "\".pfs-cell-tag.is-need{background:#f5c46b}\","]],
  "tag-right": [[SHELL, "\".pfs-cell-tag{position:absolute;left:6px;top:6px;", "\".pfs-cell-tag{position:absolute;right:6px;top:6px;"]],
  "tag-missing": [[SHELL, "      var badge = tag + (", "      var badge = (" ]],
  // NAMED (Dec 3 2026, CF1 STEP 9, board CFGrid "Before: every tile read 'Post'"): a tagged tile drops the bottom label; a Share tile keeps it
  "tag-keeps-label": [[SHELL, "var label = function (word) { return tag ? \"\" : '<span", "var label = function (word) { return '<span"]],
  "share-loses-label": [[SHELL, "var label = function (word) { return tag ? \"\" : '<span", "var label = function (word) { return true ? \"\" : '<span"]],
  "edit-no-category": [[FEED, "'<span class=\"bfp-count\" id=\"bfpEditCount\"></span>' + editCatHtml(p) + editNeedHtml(p)", "'<span class=\"bfp-count\" id=\"bfpEditCount\"></span>' + editNeedHtml(p)"]],
  "edit-row-shrinks": [[FEED, "\".bfp-edit-cats{position:relative;flex:none;display:flex;", "\".bfp-edit-cats{position:relative;display:flex;"]],
  "edit-no-need": [[FEED, "    if (p.intent !== \"need\") return \"\";\n    var nd = p.need || {}", "    return \"\";\n    var nd = p.need || {}"]],
  "edit-need-on-share": [[FEED, "    if (p.intent !== \"need\") return \"\";\n    var nd = p.need || {}", "    var nd = p.need || {}"]],
  "edit-place-long": [[FEED, "var EDIT_PLACE_MAX = 80,", "var EDIT_PLACE_MAX = 200,"]],
  "edit-sends-all": [[FEED, "      if (cat && cat.value !== (p.category && p.category.slug)) patch.category = cat.value;", "      if (cat) patch.category = cat.value;"]],
  "edit-when-lost": [[FEED, "      if (when && when.value !== ((p.need && p.need.when) || \"any\")) patch.need_when = when.value;", ""]],
  "edit-chosen-not-in-view": [[FEED, "      row.innerHTML = list.map(function (c) { return editChip(\"bfpEditCat\", c.slug, c.name, c.slug === on); }).join(\"\");\n      chosenInView(row);", "      row.innerHTML = list.map(function (c) { return editChip(\"bfpEditCat\", c.slug, c.name, c.slug === on); }).join(\"\");"]],
  "edit-err-lost": [[FEED, "editSeoHtml(p) + '<p class=\"bfp-err\" id=\"bfpEditErr\" role=\"alert\"></p>' +", "editSeoHtml(p) +"]],
  // (no mutation removes the CAT.isSlug line alone: lib/categories.js find() asks isSlug itself, so that mutant is equivalent)
  "server-category-unknown": [[POSTS, "    if (category !== post.category && !(await CAT.find(deps.sb, category))) return", "    if (false) return"]],
  "server-category-cleared": [[POSTS, "    if (category === null) return { status: 400, field: \"category\", error: MESSAGES.category };\n", ""]],
  "server-need-unchecked": [[POSTS, "    if (need.error) return need;\n", ""]],
  "server-edit-ignored": [[POSTS, "  Object.assign(patch, more.fields);", ""]],
  "server-rollback-partial": [[POSTS, "        category: post.category, need_place: post.need_place, need_when: post.need_when }).eq(\"id\", post.id)", "        }).eq(\"id\", post.id)"]],
  "agent-run": [[BAR, "href: \"/dashboard.html#aiTaskSection\",", "href: \"/run.html\","]],
  "copyright-own": [[SAFETY, "(item.type === \"post\" && item.own === true ? \"\" : ", "(false ? \"\" : "]],
  "copyright-self-kept": [[SAFETY, "        var cr = r.body.self && item.type === \"post\" ? sheet.querySelector('[data-act=\"copyright\"]') : null;", "        var cr = null;"]],
  "copyright-others-gone": [[SAFETY, "(item.type === \"post\" && item.own === true ? \"\" : ", "(item.type === \"post\" ? \"\" : "]],
  "feed-own-unsaid": [[FEED, "window.BFSafety.openMenu({ type: \"post\", id: p.id, userId: a.id, name: a.name, where: ORIGIN + \"/p/\" + p.id, extra: extra, own: p.mine === true,", "window.BFSafety.openMenu({ type: \"post\", id: p.id, userId: a.id, name: a.name, where: ORIGIN + \"/p/\" + p.id, extra: extra,"]]
};

const T = H.setup(__filename, MUTATIONS, [MKT, COMP, FEED, SHELL, SAFETY, BAR, DASH, POSTS]);
const { FILES, check, J, has } = T;
const { JSDOM } = require("jsdom");
const CATEGORY_ROWS = require("./_categories").rows();
const CATS = CATEGORY_ROWS.filter(c => c.active !== false).map(c => ({ slug: c.slug, name: c.name }));
const settle = async (n) => { for (let i = 0; i < (n || 6); i++) await new Promise(r => setTimeout(r, 5)); };
const OTHER = "22222222-2222-4222-8222-222222222222", ME = "11111111-1111-4111-8111-111111111111";
const u = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
const cssRule = (w, sel) => { for (const sh of Array.from(w.document.styleSheets)) for (const r of Array.from(sh.cssRules || [])) if (r.selectorText === sel) return r.style.cssText; return null; };

function page(url, html) {
  const dom = new JSDOM(html || "<!doctype html><html><head></head><body><div id=\"f\"></div></body></html>", { url: url || "https://bizforceai.net/home.html", runScripts: "outside-only", pretendToBeVisual: true });
  const w = dom.window, sent = [];
  w.matchMedia = q => ({ matches: true, media: q, addEventListener() {}, removeEventListener() {} });
  w.localStorage.setItem("bf_token", "x.eyJpZCI6IjEifQ.y");
  w.answers = {};
  w.fetch = (url2, init) => {
    const p = String(url2).replace(/^https?:\/\/[^/]+/, ""), m = (init && init.method) || "GET";
    let body = {}; try { body = JSON.parse((init && init.body) || "{}"); } catch (e) { body = {}; }
    sent.push({ p, m, body });
    const key = m + " " + p.split("?")[0], a = w.answers[key];
    const res = a ? (typeof a === "function" ? a(body) : a) : { status: 200, body: {} };
    return Promise.resolve({ ok: res.status < 400, status: res.status, json: () => Promise.resolve(res.body) });
  };
  return { w, sent };
}

(async function main() {
  /* ── A ── */
  console.log("\n══ A. the Product form's title ══");
  const mk = FILES[MKT] || "";
  const words = (mk.match(/var TITLE_WORDS = \{[\s\S]*?\nfunction setTitleWords\(kind\) \{[\s\S]*?\n\}/) || [""])[0];
  const fdom = new JSDOM("<label id=\"fTitleLabel\">Service Title *</label><input id=\"fTitle\" placeholder=\"e.g. Complete SEO Audit &amp; Strategy\">", { runScripts: "outside-only" });
  let ran = true; try { fdom.window.eval(words + "\nwindow.setTitleWords = setTitleWords;"); } catch (e) { ran = false; }
  const fw = fdom.window, lab = () => fw.document.getElementById("fTitleLabel").textContent, ph = () => fw.document.getElementById("fTitle").getAttribute("placeholder");
  if (ran && fw.setTitleWords) fw.setTitleWords("product");
  check("A1. a product's form: \"Product Title *\", placeholder \"e.g. Hand-thrown ceramic mug\"", ran && lab() === "Product Title *" && ph() === "e.g. Hand-thrown ceramic mug", J([lab(), ph()]));
  if (ran && fw.setTitleWords) fw.setTitleWords("service");
  check("A2. the Service form keeps \"Service Title *\" and \"e.g. Complete SEO Audit & Strategy\"", lab() === "Service Title *" && ph() === "e.g. Complete SEO Audit & Strategy", J([lab(), ph()]));
  check("A3. the page loads with the Service words (the label and the input as before, the label now with an id)",
    has(mk, "<label class=\"form-label\" id=\"fTitleLabel\">Service Title *</label>\n      <input class=\"form-input\" id=\"fTitle\" type=\"text\" placeholder=\"e.g. Complete SEO Audit &amp; Strategy\" maxlength=\"150\">"));
  const fnBody = name => { const i = mk.indexOf("function " + name + "("); return i === -1 ? "" : mk.slice(i, mk.indexOf("\n}\n", i)); };
  // NAMED (Dec 4 2026, CF2 A): BEFORE A4 also pinned setTitleWords("service") in openEditModal. AFTER A5-A7 run the real openEditModal.
  check("A4. a product opened from Create sets its words; a new listing goes back to the Service words",
    has(fnBody("openCreateFromLink"), "setTitleWords(kind);") && has(fnBody("openCreateModal"), "setTitleWords(\"service\");"),
    J([fnBody("openCreateFromLink").length, fnBody("openCreateModal").length]));
  const editDom = new JSDOM("<h2 id=\"modalTitle\">List a Service</h2><button id=\"submitBtn\">List Service</button><label id=\"fTitleLabel\">Service Title *</label>" +
    "<input id=\"fTitle\" placeholder=\"e.g. Complete SEO Audit &amp; Strategy\"><textarea id=\"fDesc\"></textarea><input id=\"fPrice\"><input id=\"fStock\">" +
    "<input id=\"fPickup\" type=\"checkbox\"><input id=\"fTags\"><div id=\"listingModal\"></div>", { runScripts: "outside-only" });
  let eran = !!fnBody("openEditModal");
  try {
    if (eran) editDom.window.eval("var myListings = [], editingId = null, editingMediaJson = null, listingMedia = [];\nfunction setCategory() {}\nfunction renderMediaPreview() {}\n" +
      words + "\n" + fnBody("openEditModal") + "\n}\nwindow.openEditModal = openEditModal; window.setList = function (l) { myListings = l; };");
  } catch (e) { eran = false; }
  const ew = editDom.window;
  const seen = l => {
    if (!eran || !ew.openEditModal) return ["did not run"];
    ew.setList([l]); ew.openEditModal(l.id);
    return [ew.document.getElementById("modalTitle").textContent, ew.document.getElementById("fTitleLabel").textContent, ew.document.getElementById("fTitle").getAttribute("placeholder"), ew.document.getElementById("fTitle").value];
  };
  const eProd = seen({ id: "p1", title: "Blue mug", listing_kind: "product" });
  check("A5. Edit Listing of a product: \"Product Title *\", placeholder \"e.g. Hand-thrown ceramic mug\" (still \"Edit Listing\", its title filled)",
    J(eProd) === J(["Edit Listing", "Product Title *", "e.g. Hand-thrown ceramic mug", "Blue mug"]), J(eProd));
  const eServ = seen({ id: "s1", title: "SEO audit", listing_kind: "service" });
  check("A6. Edit Listing of a service keeps \"Service Title *\" and \"e.g. Complete SEO Audit & Strategy\" (after a product)",
    J(eServ) === J(["Edit Listing", "Service Title *", "e.g. Complete SEO Audit & Strategy", "SEO audit"]), J(eServ));
  const eNone = seen({ id: "p2", title: "Old listing", listing_kind: null });
  check("A7. a listing with no kind reads as a product, as the server reads it (the column's default)",
    J(eNone) === J(["Edit Listing", "Product Title *", "e.g. Hand-thrown ceramic mug", "Old listing"]), J(eNone));

  /* ── C ── */
  console.log("\n══ C. the Offer category row ══");
  {
    const { w } = page("https://bizforceai.net/compose.html", "<!doctype html><html><head></head><body><div id=\"c\"></div></body></html>");
    w.answers["GET /api/categories"] = { status: 200, body: { categories: CATS } };
    w.answers["GET /api/posts/composer"] = { status: 200, body: { place: null, offers: [], market: { dollars: false } } };
    // jsdom has no layout: every chip label sits 120 px after the one before it
    Object.defineProperty(w.HTMLElement.prototype, "offsetLeft", { configurable: true, get() { if (this.tagName !== "LABEL" || !this.parentNode) return 0; return 120 * Array.prototype.indexOf.call(this.parentNode.children, this); } });
    w.eval(FILES[COMP]);
    const el = w.document.getElementById("c");
    w.BFComposer.mount(el, { onDone: () => {} });
    w.document.dispatchEvent(new w.CustomEvent("bf-access", { detail: { tier: "member" } }));
    await settle(10);
    const form = el.querySelector(".bfc-form"), cats = el.querySelector("#bfcCats"), note = el.querySelector("#bfcCatNote");
    const intent = v => { const r = el.querySelector('input[name="bfcIntent"][value="' + v + '"]'); if (r) { r.checked = true; r.dispatchEvent(new w.Event("change", { bubbles: true })); } return !!r; };
    const pickCat = slug => { const r = el.querySelector('input[name="bfcCat"][value="' + slug + '"]'); if (r) { r.checked = true; r.dispatchEvent(new w.Event("change", { bubbles: true })); } return !!r; };
    const n = el.querySelectorAll('input[name="bfcCat"]').length;
    const late = CATS[CATS.length - 3].slug;
    check("C0. the composer drew the Market's list", n === CATS.length, n + " of " + CATS.length);
    pickCat(late); cats.scrollLeft = 0;
    intent("offer");
    const offerRule = cssRule(w, ".bfc-form.is-offer .bfc-chips") || "";
    const base = cssRule(w, ".bfc-chips") || "";
    check("C1. Offer: the category is one row you swipe, as Share and Need (no wrap; the row scrolls)", form.classList.contains("is-offer") && !/flex-wrap: wrap|overflow: visible/.test(offerRule) && /overflow-x: auto/.test(base) && !/flex-wrap: wrap/.test(base), J([offerRule, base]));
    check("C2. Offer: under the row, \"The same list as the Market. Swipe for more.\"", note && !note.hidden && note.textContent === "The same list as the Market. Swipe for more.", J([note && note.hidden, note && note.textContent]));
    const at = 120 * Array.prototype.indexOf.call(cats.children, el.querySelector('input[name="bfcCat"][value="' + late + '"]').closest("label")) - 16;
    check("C3. Offer: the chosen chip is scrolled into view when the Offer row comes back", cats.scrollLeft === at, J([cats.scrollLeft, at]));
    cats.scrollLeft = 0; intent("need");
    check("C4. Need: the same", cats.scrollLeft === at && note && !note.hidden, cats.scrollLeft);
    cats.scrollLeft = 0; intent("share");
    check("C5. Share: the same", cats.scrollLeft === at, cats.scrollLeft);
  }

  /* ── T ── */
  console.log("\n══ T. Tip BizCash ══");
  const base = (id, extra) => Object.assign({ id, kind: "text", body: "Hello", audience: "public", status: "published", intent: "share", author: { id: OTHER, name: "Maya Clay" },
    like_count: 0, comment_count: 0, save_count: 0, share_count: 0, photos: [], mine: false }, extra || {});
  function feed(member) {
    const pg = page();
    pg.w.eval(FILES[FEED]);
    const f = pg.w.document.getElementById("f");
    f.classList.add("bfp-feed", "is-full");
    pg.w.BFFeed.addStyle();
    pg.w.BFFeed.setMember(member === true);
    return Object.assign(pg, { f, add: p => { const x = pg.w.BFFeed.postEl(p); f.appendChild(x); return x; } });   // drawn after the tier is known, as on the page
  }
  {
    const m = feed(true);
    const yes = m.add(base(u(1), { can_tip: true })), no = m.add(base(u(2), { can_tip: false })), own = m.add(base(u(3), { mine: true, can_tip: false }));
    const tb = x => x.querySelector(".bfp-tip");
    check("T1. a paid member on a can_tip post: Tip BFC works (gold, enabled, named)", tb(yes).classList.contains("is-member") && !tb(yes).disabled && tb(yes).getAttribute("aria-label") === "Tip BFC");
    check("T2. a post that cannot be tipped (a free or test author, one's own): the slot stays, unseen and disabled, the rail does not move",
      [no, own].every(x => tb(x) && !tb(x).classList.contains("is-member") && tb(x).disabled && tb(x).getAttribute("aria-hidden") === "true"));
    const v = feed(false), fy = v.add(base(u(4), { can_tip: true }));
    check("T3. a free viewer: the slot stays hidden even on a can_tip post", tb(fy) && !tb(fy).classList.contains("is-member") && tb(fy).disabled);
    v.w.document.querySelector('[data-post="' + u(4) + '"] .bfp-tip').click(); await settle();
    // NAMED (Dec 11 2026, TP, boards TPSend and TPSent): T4 to T18 read the TP Tip sheet (#bfcs-tip, the shared cosmic sheet; removed when it closes)
    // and the Sent note (#bfcs-sent). BEFORE they read CF1's #bfp-tip sheet ("Tip BizCash", "Say thanks to...", chips 10 / 25 / 50 / 100, the gradient
    // Send) and #bfp-tip-sent ("Sent 40 BFC to Maya Clay." over "Your BizCash: 270 BFC", above the tab bar)
    check("T4. ...and nothing opens", !v.w.document.getElementById("bfcs-tip") && !v.w.document.getElementById("bfp-soon"));
    tb(own).click(); await settle();
    check("T5. a member's click on a post that cannot be tipped opens nothing", !m.w.document.getElementById("bfcs-tip"));

    m.w.answers["GET /api/wallet"] = { status: 200, body: { balance: 310 } };
    tb(yes).click(); await settle();
    const sh = m.w.document.getElementById("bfcs-tip");
    const txt = s => ((sh && sh.querySelector(s)) || {}).textContent;
    check("T6. the sheet: \"Tip\" over \"Maya Clay\", with the author's avatar", sh && sh.getAttribute("role") === "dialog" && txt(".bfcs-head .bfcs-muted") === "Tip" && txt(".bfcs-head b") === "Maya Clay" && !!sh.querySelector(".bfcs-head .bfcs-av"), J([txt(".bfcs-head .bfcs-muted"), txt(".bfcs-head b")]));
    const chips = sh ? Array.from(sh.querySelectorAll("button.bfcs-amt")).map(c => c.textContent + (c.classList.contains("is-on") && c.getAttribute("aria-pressed") === "true" ? "*" : "")) : [];
    check("T7. amounts 5 / 10 / 25 / 50 / 100 (25 chosen), each with the coin, and an Other field", J(chips) === J(["5", "10", "25*", "50", "100"]) && sh.querySelectorAll("button.bfcs-amt img.bf-coin").length === 5 && sh.querySelector("#bfcsOther").getAttribute("placeholder") === "Other", J(chips));
    check("T8. \"Your balance: 310 BFC\" (GET /api/wallet)", txt("#bfcsTipBal") === "Your balance: 310 BFC", txt("#bfcsTipBal"));
    check("T9. the button reads \"Send 25 BFC\" and follows the choice", txt("#bfcsSend") === "Send 25 BFC" && (sh.querySelectorAll("button.bfcs-amt")[4].click(), txt("#bfcsSend") === "Send 100 BFC"), txt("#bfcsSend"));
    const send = sh.querySelector("#bfcsSend");
    check("T10. the Send button is the black glass .cbtn (rgba(0,0,0,.55), a 1.5px #22D3EE border, white), 50 px, radius 25, 800 16px, no gradient",
      /"\.bfcs \.cbtn\{background:rgba\(0,0,0,\.55\);border:1\.5px solid #22D3EE;color:#fff;box-shadow:0 0 12px rgba\(34,211,238,\.2\);/.test(FILES[FEED]) &&
      /"\.bfcs-send \.cbtn\{height:50px;border-radius:25px;font-weight:800;font-size:16px;gap:8px\}"/.test(FILES[FEED]) && !(FILES[FEED].match(/"[^"\n]*\.bfcs[^"\n]*"/g) || []).some(r => /gradient/.test(r)) && send.classList.contains("cbtn"));
    const other = sh.querySelector("#bfcsOther");
    other.value = "400"; other.dispatchEvent(new m.w.Event("input", { bubbles: true }));
    const before = m.sent.length; send.click(); await settle();
    check("T11. Other 400 with 310 BFC: refused on the page, nothing sent", txt("#bfcsErr") === "You do not have that much BizCash. Nothing was sent." && m.sent.length === before, txt("#bfcsErr"));
    other.value = "0"; other.dispatchEvent(new m.w.Event("input", { bubbles: true })); send.click(); await settle();
    check("T12. Other 0: refused with the amount words, nothing sent", txt("#bfcsErr") === "A tip is a whole number of BizCash from 1 to 1,000 BFC. Nothing was sent." && m.sent.length === before && txt("#bfcsSend") === "Send BFC", txt("#bfcsErr"));
    m.w.answers["POST /api/posts/" + u(1) + "/tip"] = { status: 409, body: { error: "This account is a free account, and free accounts cannot receive support or tips in BizCash. Nothing was sent.", reason: "recipient_free" } };
    other.value = "40"; other.dispatchEvent(new m.w.Event("input", { bubbles: true })); send.click(); await settle();
    const last = m.sent[m.sent.length - 1];
    check("T13. Send asks POST /api/posts/<id>/tip with { amount: 40 }", last && last.m === "POST" && last.p === "/api/posts/" + u(1) + "/tip" && J(last.body) === J({ amount: 40 }), J(last));
    check("T14. a refusal shows the server's own words and the sheet stays", txt("#bfcsErr") === "This account is a free account, and free accounts cannot receive support or tips in BizCash. Nothing was sent." && sh.isConnected && !send.disabled, txt("#bfcsErr"));
    m.w.answers["POST /api/posts/" + u(1) + "/tip"] = { status: 200, body: { sent: 40, to: "Maya Clay", balance: 270, message: "Sent 40 BFC to Maya Clay." } };
    send.click(); await settle();
    const note = m.w.document.getElementById("bfcs-sent");
    const nb = note && note.querySelector("b"), nm = note && note.querySelector(".bfcs-muted");
    check("T15. sent: the sheet is gone from the page; \"Sent 40 BFC to Maya Clay\" with \"New balance: 270 BFC\" under it, as a status", !sh.isConnected && !m.w.document.querySelector(".bfcs-dim") && note && note.getAttribute("role") === "status" &&
      nb && nb.textContent === "Sent 40 BFC to Maya Clay" && nm && nm.textContent === "New balance: 270 BFC" && !!note.querySelector("img.bf-coin"), note && note.textContent);
    check("T16. the note is the board's black glass: 24 px in, 120 px down, radius 16, rgba(0,0,0,.74) with blur 18px, a 1.5px #22D3EE border",
      /"\.bfcs-note\{position:fixed;z-index:2147483272;left:24px;right:24px;top:calc\(120px \+ env\(safe-area-inset-top, 0px\)\);/.test(FILES[FEED]) &&
      /padding:12px 14px;border-radius:16px;background:rgba\(0,0,0,\.74\);-webkit-backdrop-filter:blur\(18px\);backdrop-filter:blur\(18px\);" \+\n\s*"border:1\.5px solid #22D3EE;box-shadow:0 0 16px rgba\(34,211,238,\.2\);/.test(FILES[FEED]));
    // NAMED (Dec 3 2026, CF1 STEP 9): a name that already ends in a period, as "Marcus R."; TP: the board's note has no closing period at all
    const mr = m.add(base(u(6), { can_tip: true, author: { id: OTHER, name: "Marcus R." } }));
    m.w.answers["POST /api/posts/" + u(6) + "/tip"] = { status: 200, body: { sent: 25, balance: 245 } };
    tb(mr).click(); await settle();
    const sh2 = m.w.document.getElementById("bfcs-tip"), head18 = sh2 && (sh2.querySelector(".bfcs-head b") || {}).textContent;
    sh2.querySelector("#bfcsSend").click(); await settle();
    const sent18 = ((m.w.document.getElementById("bfcs-sent") || { querySelector: () => null }).querySelector("b") || {}).textContent;
    check("T18. \"Marcus R.\" takes no second period: \"Marcus R.\" in the sheet and \"Sent 25 BFC to Marcus R.\"",
      head18 === "Marcus R." && sent18 === "Sent 25 BFC to Marcus R.", J([head18, sent18]));
    check("T17. nothing says Coming soon for Tip any more", !m.w.document.getElementById("bfp-soon") && !/tip: \[/.test((FILES[FEED].match(/var SOON = \{[\s\S]*?\n  \};/) || [""])[0].replace(/\/\/.*$/gm, "")));
  }

  /* ── G ── */
  console.log("\n══ G. the profile grid's corner tags ══");
  {
    const sh = FILES[SHELL] || "";
    const snip = (sh.match(/  var TAGS = \{[\s\S]*?\n  function tagOf\(p\) \{[\s\S]*?\n  \}/) || [""])[0];
    const ctx = {}; let ok = true; try { vm.runInNewContext(snip + "\nthis.tagOf = tagOf;", ctx); } catch (e) { ok = false; }
    const t = p => ok && ctx.tagOf ? ctx.tagOf(p) : "x";
    check("G1. Offer OFFER, Need NEED, a found Need FOUND", t({ intent: "offer" }) === '<span class="pfs-cell-tag is-offer">OFFER</span>' && t({ intent: "need", need: { found: false } }) === '<span class="pfs-cell-tag is-need">NEED</span>' &&
      t({ intent: "need", need: { found: true } }) === '<span class="pfs-cell-tag is-found">FOUND</span>', J([t({ intent: "offer" }), t({ intent: "need", need: { found: true } })]));
    check("G2. a Share post (or one with no intent) has no tag", t({ intent: "share" }) === "" && t({}) === "");
    // NAMED (Dec 3 2026, CF1 STEP 9): the real postTiles, run here: a tagged tile reads its tag (no bottom label), a Share tile keeps "Post" / "Photo"
    const tiles = (sh.match(/  function postTiles\(list, failed, empty\) \{[\s\S]*?\n  \}\n/) || [""])[0];
    const tctx = { token: "t", esc: x => String(x), safeUrl: () => true }; let tok = true;
    try { vm.runInNewContext(snip + "\n" + tiles + "\nthis.postTiles = postTiles;", tctx); } catch (e) { tok = false; }
    const PH = [{ thumb_url: "https://img.test/a.webp", alt: "" }];
    const html = tok && tctx.postTiles ? tctx.postTiles([{ id: "a", intent: "offer", body: "Hand-thrown mug", photos: PH }, { id: "b", intent: "need", body: "Looking for a tattoo artist", photos: [] },
      { id: "c", intent: "need", need: { found: true }, body: "Need a photographer", photos: [] }, { id: "d", intent: "share", body: "New glaze test", photos: [] }, { id: "e", intent: "share", body: "Kiln", photos: PH }]) : "";
    const cell = id => (html.match(new RegExp('<li><a class="pfs-cell[^"]*" data-post-tile="' + id + '"[\\s\\S]*?</li>')) || [""])[0];
    const lab = id => (cell(id).match(/<span class="pfs-cell-label" aria-hidden="true">([^<]*)<\/span>/) || [null, null])[1];
    check("G3. every tagged tile reads its tag and no bottom label (OFFER photo, NEED, FOUND); a Share tile keeps \"Post\" or \"Photo\"",
      /pfs-cell-tag is-offer">OFFER</.test(cell("a")) && lab("a") === null && /is-need">NEED</.test(cell("b")) && lab("b") === null && /is-found">FOUND</.test(cell("c")) && lab("c") === null &&
      !/pfs-cell-tag/.test(cell("d")) && lab("d") === "Post" && !/pfs-cell-tag/.test(cell("e")) && lab("e") === "Photo", J(["a", "b", "c", "d", "e"].map(x => [x, lab(x)])));
    const dom = new JSDOM("<!doctype html><html><head><style>" + (sh.match(/"\.pfs-cell-tag(?:[^"\\]|\\.)*"/g) || []).map(s => JSON.parse(s)).join("\n") + "</style></head><body></body></html>");
    const r = sel => cssRule(dom.window, sel) || "";
    check("G4. top left, dark text, 800 10px, 1px letter spacing, radius 6", /position: absolute/.test(r(".pfs-cell-tag")) && /left: 6px/.test(r(".pfs-cell-tag")) && /top: 6px/.test(r(".pfs-cell-tag")) && !/right:/.test(r(".pfs-cell-tag")) &&
      /color: (#070b18|rgb\(7, 11, 24\))/i.test(r(".pfs-cell-tag")) && /font: 800 10px/.test(r(".pfs-cell-tag")) && /letter-spacing: 1px/.test(r(".pfs-cell-tag")) && /border-radius: 6px/.test(r(".pfs-cell-tag")), r(".pfs-cell-tag"));
    check("G5. OFFER #22D3EE, NEED #F2DC9A, FOUND #8E9BBF", /(#22d3ee|rgb\(34, 211, 238\))/i.test(r(".pfs-cell-tag.is-offer")) && /(#f2dc9a|rgb\(242, 220, 154\))/i.test(r(".pfs-cell-tag.is-need")) && /(#8e9bbf|rgb\(142, 155, 191\))/i.test(r(".pfs-cell-tag.is-found")),
      J([r(".pfs-cell-tag.is-offer"), r(".pfs-cell-tag.is-need"), r(".pfs-cell-tag.is-found")]));
  }

  /* ── E ── */
  console.log("\n══ E. the edit sheet ══");
  const C1 = CATS[1], C2 = CATS[CATS.length - 2];
  {
    const m = feed(true);
    m.w.answers["GET /api/categories"] = { status: 200, body: { categories: CATS } };
    Object.defineProperty(m.w.HTMLElement.prototype, "offsetLeft", { configurable: true, get() { if (this.tagName !== "LABEL" || !this.parentNode) return 0; return 120 * Array.prototype.indexOf.call(this.parentNode.children, this); } });
    // the post's menu (bf-safety.js) is mounted as each post is drawn; the stub keeps what the feed gives it
    m.w.BFSafety = { openMenu: (item) => { m.lastMenu = item; }, mount: (slot, item) => { m.lastMenu = item; } };
    const openEdit = p => {
      const el = m.add(p);
      const ed = m.lastMenu && (m.lastMenu.extra || []).find(x => x.label === "Edit");
      if (ed) ed.run();
      return { el, ok: !!ed };
    };
    const share = base(u(10), { mine: true, intent: "share", category: { slug: C2.slug, name: C2.name } });
    const o = openEdit(share); await settle(10);
    const d = () => m.w.document.getElementById("bfp-dialog");
    const radios = () => Array.from(d().querySelectorAll('input[name="bfpEditCat"]'));
    check("E0. the post's menu has Edit and it opens the sheet", o.ok && d() && !!d().querySelector("#bfpEditBody"), J(m.lastMenu && (m.lastMenu.extra || []).map(x => x.label)));
    check("E1. a Share post: Category, the Market's whole list in one swipe row, its own chosen", radios().length === CATS.length && (radios().find(r => r.checked) || {}).value === C2.slug &&
      /overflow-x: auto/.test(cssRule(m.w, ".bfp-edit-cats") || "") && !/wrap/.test(cssRule(m.w, ".bfp-edit-cats") || ""), J([radios().length, (radios().find(r => r.checked) || {}).value]));
    const row = d().querySelector("#bfpEditCats"), lab2 = d().querySelector('input[name="bfpEditCat"][value="' + C2.slug + '"]').closest("label");
    check("E2. ...the chosen chip scrolled into view", row.scrollLeft === Math.max(0, 120 * Array.prototype.indexOf.call(row.children, lab2) - 16), row.scrollLeft);
    check("E3. a Share post has no Where or When", !d().querySelector("#bfpEditPlace") && !d().querySelector("#bfpEditWhen"));
    check("E4. the order: text, count, Category, (Need parts), Who sees it, then the error line and Save", (() => { const ids = Array.from(d().querySelectorAll("[id]")).map(x => x.id); return ids.indexOf("bfpEditBody") < ids.indexOf("bfpEditCats") && ids.indexOf("bfpEditCats") < ids.indexOf("bfpEditAud") && ids.indexOf("bfpEditAud") < ids.indexOf("bfpEditErr") && ids.indexOf("bfpEditErr") < ids.indexOf("bfpEditSave"); })());
    m.w.answers["PATCH /api/posts/" + u(10)] = { status: 200, body: { post: share } };
    d().querySelector("#bfpEditSave").click(); await settle();
    let last = m.sent.filter(x => x.m === "PATCH").pop();
    check("E5. nothing changed: Save sends the text only (no category)", last && J(Object.keys(last.body).sort()) === J(["body"]), J(last && last.body));
    m.add(share); openEdit(share); await settle(10);
    const c1 = d().querySelector('input[name="bfpEditCat"][value="' + C1.slug + '"]'); c1.checked = true;
    m.w.answers["PATCH /api/posts/" + u(10)] = { status: 400, body: { error: "Choose a category from the list.", field: "category" } };
    d().querySelector("#bfpEditSave").click(); await settle();
    last = m.sent.filter(x => x.m === "PATCH").pop();
    check("E6. a new category is sent as category: <slug>", last && last.body.category === C1.slug && last.body.need_place === undefined, J(last && last.body));
    check("E7. a refusal is shown in the sheet with the server's words", (d().querySelector("#bfpEditErr") || {}).textContent === "Choose a category from the list.", d() && (d().querySelector("#bfpEditErr") || {}).textContent);

    const need = base(u(11), { mine: true, intent: "need", category: { slug: C1.slug, name: C1.name }, need: { place: "Leeds", when: "week", found: false } });
    m.w.BFFeed.closeSoon(); openEdit(need); await settle(10);
    const place = d().querySelector("#bfpEditPlace"), whens = Array.from(d().querySelectorAll('input[name="bfpEditWhen"]'));
    check("E8. a Need: Where (its place, at most 80 characters) and When Today / Week / Any (its own chosen)", place && place.value === "Leeds" && place.getAttribute("maxlength") === "80" &&
      J(whens.map(r => r.value + ":" + r.closest("label").textContent + (r.checked ? "*" : ""))) === J(["today:Today", "week:Week*", "any:Any"]), J(whens.map(r => r.value)));
    place.value = "North Park, Leeds"; whens[0].checked = true;
    m.w.answers["PATCH /api/posts/" + u(11)] = { status: 200, body: { post: need } };
    d().querySelector("#bfpEditSave").click(); await settle();
    last = m.sent.filter(x => x.m === "PATCH").pop();
    check("E9. Save sends need_place and need_when when changed, and no category when not", last && last.body.need_place === "North Park, Leeds" && last.body.need_when === "today" && last.body.category === undefined, J(last && last.body));
    check("E10. photos still cannot be changed: the sheet has no photo control and Save sends none", !/photo|media/i.test(J(last && last.body)));
    check("E11. the sheet scrolls when it is taller than the screen", /max-height: calc\(100dvh - 32px\)/.test(cssRule(m.w, "#bfp-dialog") || "") && /overflow-y: auto/.test(cssRule(m.w, "#bfp-dialog") || ""), cssRule(m.w, "#bfp-dialog"));
    // NAMED (Dec 3 2026, CF1 STEP 9): in the browser the row shrank to 4 px inside the column-flex dialog and hid its chips (jsdom draws no layout;
    // the 390 / 360 / 430 / 1440 shots measure the drawn row): the row must not shrink
    check("E11b. the Category row never shrinks in the column-flex dialog (flex: none), so its chips are drawn", /flex: (none|0 0 auto);|flex-shrink: 0;/.test(cssRule(m.w, ".bfp-edit-cats") || "") && /flex-direction: column/.test(cssRule(m.w, "#bfp-dialog") || ""), [cssRule(m.w, ".bfp-edit-cats"), cssRule(m.w, "#bfp-dialog")]);
  }
  {
    // the server, lib/posts.js editPost, over an in-memory database
    const P = T.libRequire("./lib/posts");
    const OLD = "2026-01-01T00:00:00.000Z";
    const mkWorld = () => {
      const db = memDb({ categories: CATEGORY_ROWS, users: [{ id: ME, created_at: OLD, email_verified_at: OLD }], bf_profiles: [{ user_id: ME, username: "rose", display_name: "Rose" }],
        posts: [{ id: u(20), author_id: ME, kind: "text", body: "Need a kiln shelf", audience: "public", status: "published", intent: "need", category: C1.slug, need_place: "Leeds", need_when: "week", created_at: OLD, published_at: OLD, removed_at: null,
          like_count: 0, comment_count: 0, save_count: 0, share_count: 0 },
        { id: u(21), author_id: ME, kind: "photo", body: "A mug", audience: "public", status: "published", intent: "share", category: C1.slug, need_place: null, need_when: null, created_at: OLD, published_at: OLD, removed_at: null,
          like_count: 0, comment_count: 0, save_count: 0, share_count: 0 }],
        post_media: [{ post_id: u(21), position: 0, path: "post-media/x/a.jpg", width: 800, height: 800 }],
        notifications: [], moderation_queue: [], post_comments: [], post_likes: [], post_saves: [], post_share_days: [], follows: [], member_blocks: [], member_mutes: [], member_media: [], profiles: [] });
      return { db, deps: { sb: db.client, now: () => "2026-12-03T12:00:00.000Z", claims: () => null, ownerPublic: async () => true, push: async () => {}, env: {}, tierOf: async () => "member", isTest: async () => false } };
    };
    const edit = async (id, b) => { const w = mkWorld(); const r = await P.editPost(w.deps, ME, id, b); return { r, row: w.db.t.posts.find(x => x.id === id), w }; };
    let x = await edit(u(21), { body: "A mug", category: C2.slug });
    check("E12. server: a Share post's category changes", x.r.status === 200 && x.row.category === C2.slug, J([x.r.status, x.r.body && x.r.body.error]));
    x = await edit(u(21), { body: "A mug", category: "" });
    check("E13. server: an empty category is refused as at posting (\"Choose a category for the post.\")", x.r.status === 400 && x.r.body.field === "category" && /^Choose a category for the post\./.test(x.r.body.error) && x.row.category === C1.slug, J(x.r));
    x = await edit(u(21), { body: "A mug", category: "Not A Slug!" });
    check("E14. server: a malformed category is refused before the list is even read", x.r.status === 400 && x.r.body.field === "category" && !x.w.db.log.some(q => q.table === "categories") && x.row.category === C1.slug, J(x.r));
    x = await edit(u(21), { body: "A mug", category: "no_such_category" });
    check("E15. server: a category not on the list is refused", x.r.status === 400 && x.r.body.field === "category" && x.row.category === C1.slug, J(x.r));
    x = await edit(u(20), { body: "Need a kiln shelf", need_place: "North Park", need_when: "today" });
    check("E16. server: a Need's Where and When change", x.r.status === 200 && x.row.need_place === "North Park" && x.row.need_when === "today", J([x.r.status, x.row.need_place, x.row.need_when]));
    x = await edit(u(20), { body: "Need a kiln shelf", need_place: "x".repeat(81) });
    check("E17. server: Where over 80 characters is refused, nothing changed", x.r.status === 400 && x.r.body.field === "need_place" && x.row.need_place === "Leeds", J(x.r));
    x = await edit(u(20), { body: "Need a kiln shelf", need_when: "month" });
    check("E18. server: When other than today, week or any is refused", x.r.status === 400 && x.r.body.field === "need_when" && x.row.need_when === "week", J(x.r));
    x = await edit(u(20), { body: "Need a kiln shelf", need_when: "today" });
    check("E19. server: a key not sent keeps its value (Where stays Leeds)", x.r.status === 200 && x.row.need_place === "Leeds" && x.row.need_when === "today", J([x.row.need_place, x.row.need_when]));
    x = await edit(u(21), { body: "A mug", need_place: "Leeds" });
    check("E20. server: Where on a Share post is refused", x.r.status === 400 && x.r.body.field === "need_place" && x.row.need_place === null, J(x.r));
    x = await edit(u(21), { body: "A mug", category: C2.slug, photos: [], media: [] });
    check("E21. server: photos are never changed by an edit", x.r.status === 200 && x.w.db.t.post_media.length === 1 && !x.w.db.log.some(q => q.table === "post_media" && q.op !== "select"), J(x.w.db.t.post_media));
    const src = FILES[POSTS] || "";
    check("E22. server: a change held for review that cannot be queued is undone, category and Need parts included",
      has(src, "await deps.sb.from(\"posts\").update({ body: post.body, status: post.status, audience: post.audience,   // NAMED (Nov 23 2026, P3-3B): + audience\n        category: post.category, need_place: post.need_place, need_when: post.need_when })"));
  }

  /* ── K ── */
  console.log("\n══ K. Ask an agent, and the copyright row ══");
  check("K1. Ask an agent opens HQ's AI Agent Tasks: /dashboard.html#aiTaskSection", has(FILES[BAR], "title: \"Ask an agent\", sub: \"Let an agent draft it\", href: \"/dashboard.html#aiTaskSection\","));
  check("K2. ...a section that is there, with its agent choice and its words box", has(FILES[DASH], "<section id=\"aiTaskSection\" class=\"bf-section\">") && has(FILES[DASH], "<h2 class=\"bf-section-title\">AI Agent Tasks</h2>") && has(FILES[DASH], "Tell your AI agent what to do"));
  {
    const run = async (item, self) => {
      const pg = page("https://bizforceai.net/home.html");
      pg.w.answers["GET /api/me/relation"] = { status: 200, body: { self: self === true, blocked: false, muted: false } };
      pg.w.eval(FILES[SAFETY]);
      pg.w.BFSafety.openMenu(item);
      const before = !!pg.w.document.querySelector('[data-act="copyright"]');
      await settle(8);
      return { before, after: !!pg.w.document.querySelector('[data-act="copyright"]'), report: !!pg.w.document.querySelector('[data-act="report"]') };
    };
    const own = await run({ type: "post", id: u(30), userId: ME, name: "Rose", where: "https://bizforceai.net/p/" + u(30), own: true }, true);
    check("K3. the member's own post: no \"Send a copyright notice\"", !own.before && !own.after, J(own));
    const theirs = await run({ type: "post", id: u(31), userId: OTHER, name: "Maya", where: "https://bizforceai.net/p/" + u(31), own: false }, false);
    check("K4. someone else's post: still there, with Report", theirs.before && theirs.after && theirs.report, J(theirs));
    const unknown = await run({ type: "post", id: u(32), userId: ME, name: "Rose", where: "https://bizforceai.net/p/" + u(32) }, true);
    check("K5. a page that does not say (as /p/): removed once the server says it is the member's own", unknown.before && !unknown.after, J(unknown));
    const profile = await run({ type: "profile", userId: ME, name: "Rose", own: true }, true);
    check("K6. only posts change: a profile keeps its row as before", profile.after, J(profile));
    check("K7. the feed tells the menu which posts are the member's own (both openers)", (FILES[FEED].match(/own: p\.mine === true,/g) || []).length === 2);
  }

  T.finish();
})().catch(e => { console.log("    FAIL  the check ran to its end  [" + (e && e.stack || e).toString().slice(0, 500) + "]"); process.exit(1); });
