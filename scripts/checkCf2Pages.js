"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   checkCf2Pages.js — CF2B (Dec 4 2026): My Listings' empty sentence and the
   Business Card Builder's "Delete card", on the real page code (jsdom).

     B  marketplace.html: an empty My Listings says "You haven't listed
        anything yet." / "List a product or a service to get started."; All
        Listings keeps its sentence
     D  digital-cards.html "Delete card": the row shows only with a saved card
        (loaded, or saved here), 44 px, full width, #7F1D1D border, #FCA5A5
        text, directly under the action buttons; the confirm's words; Keep it
        closes and sends nothing; Delete card sends one DELETE for the open
        card's own id and opens the page again with no card and "Card
        deleted. You can make a new card any time."; a refusal keeps the card
        and shows the server's message

   The loadCard, setStatus and Delete card code and the action area's markup
   are lifted from digital-cards.html as they are; everything else they call
   is stubbed. Run: node scripts/checkCf2Pages.js      MUTATE=<name> | all
   Nothing here touches the live database or the network.
   ══════════════════════════════════════════════════════════════════════════ */
const vm = require("vm");
const H = require("./_p21Harness");

const MKT = "marketplace.html", DC = "digital-cards.html";

const MUTATIONS = {
  "b-old-sentence": [[MKT, "'You haven\\'t listed anything yet.<br>List a product or a service to get started.'", "'You haven\\'t listed any services yet.<br>Click \"List a Service\" to get started.'"]],
  "b-all-listings-changed": [[MKT, "'No listings found. Be the first to list a service!'", "'You haven\\'t listed anything yet.<br>List a product or a service to get started.'"]],
  "d-button-no-card": [[DC, "  if (row) row.hidden = !(activeCardId && cardLoadState === \"ready\");", "  if (row) row.hidden = false;"]],
  "d-button-on-failed-load": [[DC, "  if (row) row.hidden = !(activeCardId && cardLoadState === \"ready\");", "  if (row) row.hidden = !activeCardId;"]],
  "d-not-after-save": [[DC, "      drawCardPicker();\n      showCardDelete();", "      drawCardPicker();"]],
  "d-not-on-load": [[DC, "    cardBaseline = cardSnapshot();\n    showCardDelete();", "    cardBaseline = cardSnapshot();"]],
  "d-skip-confirm": [[DC, "  keep.focus();\n}\n", "  keep.focus();\n  go.click();\n}\n"]],
  "d-delete-on-keep": [[DC, "  keep.addEventListener(\"click\", function () { if (!busy) close(); });", "  keep.addEventListener(\"click\", function () { go.click(); });"]],
  "d-wrong-id": [[DC, "fetch(API_URL + \"/api/digital-cards/\" + encodeURIComponent(id), {", "fetch(API_URL + \"/api/digital-cards/\" + encodeURIComponent(memberCards.length ? memberCards[0].id : id), {"]],
  "d-no-after-text": [[DC, "  setStatus(\"Card deleted. You can make a new card any time.\", \"info\");\n", ""]],
  "d-after-text-fades": [[DC, "  setStatus(\"Card deleted. You can make a new card any time.\", \"info\");", "  setStatus(\"Card deleted. You can make a new card any time.\", \"ok\");"]],
  "d-not-reopened": [[DC, "    window.location.replace(window.location.pathname + \"?\" + CARD_DELETED_PARAM + \"=1\");", "    close(); setStatus(\"Card deleted. You can make a new card any time.\", \"info\");"]],
  "d-fail-reopens": [[DC, "    if (msg) { busy = false; close(); cardDeleteFailed(msg); return; }", "    if (msg) { busy = false; close(); cardDeleteFailed(msg); }"]],
  "d-fail-own-words": [[DC, "        msg = (body && typeof body.error === \"string\" && body.error) || (", "        msg = ("]],
  "d-confirm-words": [[DC, "  head.textContent = \"Delete this card?\";", "  head.textContent = \"Delete card?\";"]],
  "d-confirm-text": [[DC, "Posts that showed it stay, without the card. This cannot be undone.\";", "This cannot be undone.\";"]],
  "d-keep-words": [[DC, "keep.textContent = \"Keep it\";", "keep.textContent = \"Cancel\";"]],
  "d-red-border": [[DC, "border:1px solid #7F1D1D;background:transparent;color:#FCA5A5;", "border:1px solid #991B1B;background:transparent;color:#FCA5A5;"]],
  "d-height": [[DC, "width:100%;height:44px;padding:0 18px;", "width:100%;height:40px;padding:0 18px;"]],
  "d-gap": [[DC, "    .card-del-row[hidden]{display:none}", "    .card-del-row{margin-top:10px}\n    .card-del-row[hidden]{display:none}"]],
  "d-go-colour": [[DC, "    .card-del-go{background:#7F1D1D;border-color:#7F1D1D;color:#fff}", "    .card-del-go{background:#B91C1C;border-color:#B91C1C;color:#fff}"]],
  "d-row-moved": [[DC, "      </div>\n      <div class=\"card-del-row\" id=\"cardDeleteRow\" hidden>", "      </div>\n      <div id=\"cardDelMoved\"></div><div class=\"card-del-row\" id=\"cardDeleteRow\" hidden>"]],
  "d-escape-deletes": [[DC, "    if (e.key === \"Escape\") { e.preventDefault(); if (!busy) close(); return; }\n    if (e.key !== \"Tab\") return;\n    e.preventDefault();\n    var at = trap.indexOf", "    if (e.key === \"Escape\") { e.preventDefault(); go.click(); return; }\n    if (e.key !== \"Tab\") return;\n    e.preventDefault();\n    var at = trap.indexOf"]]
};

const T = H.setup(__filename, MUTATIONS, [MKT, DC]);
const { FILES, check, J, has } = T;
const { JSDOM } = require("jsdom");
const settle = async (n) => { for (let i = 0; i < (n || 8); i++) await new Promise(r => setTimeout(r, 5)); };
const fnBody = (src, name) => {
  let i = src.indexOf("\nfunction " + name + "("), k = src.indexOf("\nasync function " + name + "(");
  if (k !== -1 && (i === -1 || k < i)) i = k;
  if (i === -1) return "";
  const j = src.indexOf("\n}\n", i); return j === -1 ? "" : src.slice(i + 1, j + 2);
};

(async function main() {
  /* ── B ── */
  console.log("\n══ B. My Listings with nothing in it ══");
  const mk = FILES[MKT] || "";
  const render = fnBody(mk, "renderGrid");
  const shown = tab => {
    const dom = new JSDOM("<input id=\"searchInput\" value=\"\"><h2 id=\"feedTitle\"></h2><span id=\"feedCount\"></span><div id=\"listingsGrid\"></div>", { runScripts: "outside-only" });
    try {
      dom.window.eval("var activeTab = " + J(tab) + ", activeCat = \"all\", myListings = [], allListings = [], myListingsState = \"ready\", listingsState = \"ready\";\n" +
        "function categoryName() { return \"\"; }\nfunction renderCard() { return \"\"; }\n" + render + "\nrenderGrid();");
    } catch (e) { return "did not run: " + e.message; }
    const m = dom.window.document.querySelector("#listingsGrid .empty-msg");
    return m ? m.innerHTML : null;
  };
  const mine = shown("mine");
  check("B1. an empty My Listings: \"You haven't listed anything yet.\" then \"List a product or a service to get started.\"",
    mine === "You haven't listed anything yet.<br>List a product or a service to get started.", J(mine));
  const all = shown("all");
  check("B2. an empty All Listings keeps \"No listings found. Be the first to list a service!\"", all === "No listings found. Be the first to list a service!", J(all));
  check("B3. the old My Listings sentence is gone from the page", !has(mk, "listed any services yet") && !has(mk, "Click \"List a Service\" to get started"));

  /* ── D ── */
  console.log("\n══ D. Delete card on the Business Card Builder ══");
  const dc = FILES[DC] || "";
  const a0 = dc.indexOf("      <div class=\"action-row\">"), a1 = dc.indexOf("<div class=\"save-status info\" id=\"saveStatus\"></div>");
  const area = a0 !== -1 && a1 > a0 ? dc.slice(a0, a1) + "<div class=\"save-status info\" id=\"saveStatus\"></div>" : "";
  const c0 = dc.indexOf("/* NAMED (Dec 4 2026, CF2B C): \"Delete card\". The row shows");
  const c1 = dc.indexOf("  keep.focus();\n", c0);
  const code = c0 !== -1 && c1 > c0 ? dc.slice(c0, dc.indexOf("\n}\n", c1) + 2) : "";
  const css = (dc.match(/^ {4}\.card-del-[^\n]*$/gm) || []).join("\n");
  const rule = sel => { const m = css.match(new RegExp("^ {4}" + sel.replace(/[.[\]]/g, "\\$&") + "\\{([^}]*)\\}$", "m")); return m ? m[1] : null; };
  check("D0. the action area, the Delete card code and its styles were found on the page", !!area && !!code && !!css && !!fnBody(dc, "loadCard") && !!fnBody(dc, "setStatus"),
    J([area.length, code.length, css.length]));

  const CARD = (id, extra) => Object.assign({ id: id, full_name: "Rose Park", slug: "rose-park", share_token: "tok-" + id }, extra || {});
  function builder(opts) {
    opts = opts || {};
    const dom = new JSDOM("<!doctype html><html><head><style>" + css + "</style></head><body><div id=\"wrap\">" + area + "</div><input type=\"checkbox\" id=\"fDiscoverable\"><input type=\"checkbox\" id=\"fLeadForm\"></body></html>", { url: "https://bizforceai.net/digital-cards.html", pretendToBeVisual: true });
    const w = dom.window, sent = [], went = [], replaced = [];
    const fakeLoc = { get search() { return opts.search || ""; }, pathname: "/digital-cards.html", hash: "", replace: u => went.push(u) };
    const answers = opts.answers || {};
    const ctx = {
      document: w.document, setTimeout, console, URLSearchParams, Promise, encodeURIComponent, JSON, Object, String, Array,
      window: { location: fakeLoc },
      history: { replaceState: (a, b, u) => replaced.push(u) },
      API_URL: "https://api.example", token: "t0k",
      fetch: (url, init) => {
        const p = String(url).replace(/^https?:\/\/[^/]+/, ""), m = (init && init.method) || "GET";
        sent.push({ m, p });
        const a = answers[m + " " + p];
        if (a === "throw") return Promise.reject(new Error("offline"));
        const r = a || { status: 200, body: {} };
        return Promise.resolve({ ok: r.status < 400, status: r.status, json: () => (r.body === undefined ? Promise.reject(new Error("no body")) : Promise.resolve(r.body)) });
      }
    };
    vm.createContext(ctx);
    vm.runInContext("var activeCardId = null, activeShareToken = null, cardLoadState = \"loading\", memberCards = [], cardBaseline = null;\n" +
      "function cardToOpen(c) { return c[" + (opts.open || 0) + "]; }\nfunction fillPrivacy() {}\nfunction fillForm() {}\nfunction drawCardPicker() {}\nfunction generateQR() {}\nfunction loadCardStats() {}\nfunction loadCardLeads() {}\nfunction cardSnapshot() { return \"s\"; }\n" +
      "function markCardLoadFailed(d) { cardLoadState = \"failed\"; }\n" +
      fnBody(dc, "setStatus") + "\n" + fnBody(dc, "loadCard") + "\n" + code + "\nthis.__state = function () { return { activeCardId: activeCardId, cardLoadState: cardLoadState }; };", ctx);
    const $ = s => w.document.querySelector(s);
    return { w, ctx, sent, went, replaced, $, tap: () => { const t = w.document.getElementById("cardDeleteBtn"); if (t && t.getAttribute("onclick") === "askCardDelete()") ctx.askCardDelete(); }, load: async () => { await ctx.loadCard(); await settle(); } };
  }
  const GET = cards => ({ "GET /api/digital-cards": { status: 200, body: { cards: cards } } });

  {
    const b = builder({ answers: GET([CARD("c1")]) });
    const before = b.$("#cardDeleteRow").hidden;
    await b.load();
    const row = b.$("#cardDeleteRow"), btn = b.$("#cardDeleteBtn");
    check("D1. with a saved card the row shows, after loading (hidden until then)", before === true && row.hidden === false, J([before, row.hidden]));
    check("D2. its one button reads \"Delete card\" and opens the confirm (onclick askCardDelete())", !!btn && btn.textContent === "Delete card" && btn.getAttribute("onclick") === "askCardDelete()" && row.children.length === 1, J(btn && btn.textContent));
    const rowEl = b.$(".action-row");
    check("D3. the row is directly under the action buttons (Save Card ... Share), before the bleed option and \"Card loaded.\"",
      !!rowEl && rowEl.nextElementSibling === row && J(Array.from(rowEl.querySelectorAll(".action-btn")).map(x => x.textContent.trim())) === J(["Save Card", "Download PNG", "Export Print File", "Share as Image", "Copy vCard", "Share"]) &&
      !!(row.compareDocumentPosition(b.$("#saveStatus")) & 4), J(rowEl && rowEl.nextElementSibling && rowEl.nextElementSibling.id));
    const bs = b.w.getComputedStyle(btn), rs = b.w.getComputedStyle(row);
    check("D4. outlined in dark red: border #7F1D1D, text #FCA5A5, no fill", rule(".card-del-btn") !== null && /border:1px solid #7F1D1D;/.test(rule(".card-del-btn")) && /color:#FCA5A5;/.test(rule(".card-del-btn")) &&
      bs.borderTopColor === "rgb(127, 29, 29)" && bs.color === "rgb(252, 165, 165)" && bs.backgroundColor === "rgba(0, 0, 0, 0)", J([bs.borderTopColor, bs.color, bs.backgroundColor]));
    // the panel spaces its rows itself (20 px measured in Chrome, STEP 5): the row adds no margin or padding of its own
    check("D5. 44 px high, the full width of the action area, no margin of its own (the panel's own gap spaces it)",
      bs.height === "44px" && bs.width === "100%" && bs.boxSizing === "border-box" && ["marginTop", "marginBottom", "paddingTop", "paddingBottom"].every(k => /^(0(px)?)?$/.test(rs[k])) &&
      rule(".card-del-row[hidden]") === "display:none" && !/^ {4}\.card-del-row\{/m.test(css), J([bs.height, bs.width, rs.marginTop, rs.paddingTop]));
    check("D6. \"Card loaded.\" still shows as before", b.$("#saveStatus").textContent === "Card loaded.", J(b.$("#saveStatus").textContent));

    b.tap();
    const dlg = b.w.document.querySelector("[role=dialog]");
    const words = dlg ? [dlg.querySelector("h2") && dlg.querySelector("h2").textContent, dlg.querySelector("p") && dlg.querySelector("p").textContent, Array.from(dlg.querySelectorAll("button")).map(x => x.textContent)] : null;
    check("D7. tapping it opens the confirm and sends nothing yet", !!dlg && dlg.getAttribute("aria-modal") === "true" && b.sent.filter(s => s.m === "DELETE").length === 0, J(b.sent));
    check("D8. the confirm's words: \"Delete this card?\", the sentence, \"Keep it\" and \"Delete card\"", J(words) === J(["Delete this card?",
      "Its link and QR code will stop working, and its visits and leads are deleted. Posts that showed it stay, without the card. This cannot be undone.", ["Keep it", "Delete card"]]), J(words));
    const go = dlg && dlg.querySelectorAll("button")[1], gs = go ? b.w.getComputedStyle(go) : {};
    check("D9. \"Delete card\" in the confirm is filled #7F1D1D with white text; focus starts on \"Keep it\"",
      gs.backgroundColor === "rgb(127, 29, 29)" && gs.color === "rgb(255, 255, 255)" && b.w.document.activeElement === dlg.querySelectorAll("button")[0], J([gs.backgroundColor, gs.color]));
    dlg.querySelectorAll("button")[0].click();
    await settle();
    check("D10. Keep it closes the confirm and sends nothing; the card, the row and \"Card loaded.\" stay",
      !b.w.document.querySelector("[role=dialog]") && b.sent.filter(s => s.m !== "GET").length === 0 && b.went.length === 0 && row.hidden === false &&
      b.ctx.__state().activeCardId === "c1" && b.$("#saveStatus").textContent === "Card loaded.", J([b.sent, b.went]));
    b.tap();
    b.w.document.dispatchEvent(new b.w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await settle();
    check("D11. Escape keeps the card too, and sends nothing", !b.w.document.querySelector("[role=dialog]") && b.sent.filter(s => s.m !== "GET").length === 0 && b.went.length === 0, J(b.sent));
  }
  {
    // two cards, the second one open: the DELETE is for the open card's own id
    const b = builder({ answers: Object.assign(GET([CARD("c1"), CARD("c2")]), { "DELETE /api/digital-cards/c2": { status: 200, body: { success: true } } }), open: 1 });
    await b.load();
    b.tap();
    b.w.document.querySelectorAll("[role=dialog] button")[1].click();
    await settle();
    const dels = b.sent.filter(s => s.m === "DELETE");
    check("D12. Delete card sends exactly one DELETE /api/digital-cards/<the open card's own id>", J(dels) === J([{ m: "DELETE", p: "/api/digital-cards/c2" }]), J(dels));
    check("D13. then the page opens again with no card: /digital-cards.html?card_deleted=1", J(b.went) === J(["/digital-cards.html?card_deleted=1"]), J(b.went));
  }
  {
    // the page opened again: no card, the empty form as for a member with no card, and the after words
    const b = builder({ answers: GET([]), search: "?card_deleted=1" });
    await b.load();
    check("D14. after: \"Card deleted. You can make a new card any time.\", the row hidden, no card open, the address cleaned",
      b.$("#saveStatus").textContent === "Card deleted. You can make a new card any time." && b.$("#saveStatus").className === "save-status info" &&
      b.$("#cardDeleteRow").hidden === true && b.ctx.__state().activeCardId === null && J(b.replaced) === J(["/digital-cards.html"]), J([b.$("#saveStatus").textContent, b.replaced]));
    await settle(100);
    check("D15. the after words stay (they do not fade as a save's words do)", b.$("#saveStatus").textContent === "Card deleted. You can make a new card any time.");
  }
  {
    const b = builder({ answers: GET([]) });
    await b.load();
    check("D16. with no saved card the row does not show, and no after words", b.$("#cardDeleteRow").hidden === true && b.$("#saveStatus").textContent === "" && b.replaced.length === 0, J(b.$("#saveStatus").textContent));
    b.ctx.askCardDelete();
    check("D17. with no card, the confirm cannot open", !b.w.document.querySelector("[role=dialog]"));
  }
  {
    const b = builder({ answers: { "GET /api/digital-cards": { status: 500, body: {} } } });
    await b.load();
    check("D18. a card that could not be loaded: the row does not show", b.$("#cardDeleteRow").hidden === true);
    // the rule itself: a card id is not enough while the load has failed (saving is off then too)
    vm.runInContext("activeCardId = \"c9\"; cardLoadState = \"failed\"; showCardDelete(); askCardDelete();", b.ctx);
    check("D18b. a card id with a failed load: the row stays hidden and the confirm does not open", b.$("#cardDeleteRow").hidden === true && !b.w.document.querySelector("[role=dialog]"));
  }
  {
    // the first card is saved on this page: the row shows from then
    const dcSave = fnBody(dc, "saveCard");
    check("D19. a card saved here shows the row (saveCard calls showCardDelete after the picker)", has(dcSave, "      drawCardPicker();\n      showCardDelete();"), dcSave.length);
  }
  {
    const b = builder({ answers: Object.assign(GET([CARD("c1")]), { "DELETE /api/digital-cards/c1": { status: 500, body: { error: "Something went wrong on our side." } } }) });
    await b.load();
    b.tap();
    b.w.document.querySelectorAll("[role=dialog] button")[1].click();
    await settle();
    check("D20. a refused delete shows the server's message and keeps the card (row shown, nothing reopened)",
      b.$("#saveStatus").textContent === "Something went wrong on our side." && b.$("#saveStatus").className === "save-status err" &&
      b.$("#cardDeleteRow").hidden === false && b.went.length === 0 && b.ctx.__state().activeCardId === "c1" && !b.w.document.querySelector("[role=dialog]"), J([b.$("#saveStatus").textContent, b.went]));
  }
  {
    const b = builder({ answers: Object.assign(GET([CARD("c1")]), { "DELETE /api/digital-cards/c1": "throw" }) });
    await b.load();
    b.tap();
    b.w.document.querySelectorAll("[role=dialog] button")[1].click();
    await settle();
    check("D21. no answer at all: the card stays and the page says it could not be deleted", b.$("#saveStatus").textContent === "The card could not be deleted: could not reach the server." && b.went.length === 0);
  }
  T.finish();
})().catch(e => { console.log("    FAIL  the check ran to its end  [" + (e && e.stack || e).toString().slice(0, 500) + "]"); process.exit(1); });
