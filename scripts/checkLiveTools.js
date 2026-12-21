"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveTools.js — LT (Dec 7 2026): the Live host's Tools button and the
   host's camera zoom in Split and Corner (scripts/bf-live.js).

   The page runs in jsdom with a fake fetch, a fake camera, a fake 2D
   context that records every draw, and fake pointer events. Never the real
   database, never R2, never the network, no model.

     T. the Tools button (LTClosed, LTOpen, LTLayout, LTDone): no toolbar;
        one round button at the bottom right; Tools opens Photo, Layout and
        Product over a light dim and becomes Close; Close, the dim and
        Escape close it; an item closes it and opens its sheet; choosing in
        a sheet closes it (a layout chip, a photo, Pin, Unpin); a swipe down
        closes a sheet with nothing chosen; Guests not built (its place
        named); the comments and the host's card clear of the button;
        nothing of the tools in the video; the viewer screen without them
     Z. the camera zoom (LZTight, LZPinch, LZFit, LZCorner): the starting
        framing is cover; one scale (never stretched); fit to 3x; the
        picture's centre in its box; a drag moves it by the frame pixels;
        Full ignores it; a photo touch stays the photo's; each layout keeps
        its own framing; Reset; the outline, hint and Reset shown while
        adjusting, gone 3 s after the last touch, never in the video

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const BFLIVE = "scripts/bf-live.js";
const FW = 720, FH = 1280;
const MUTATIONS = {
  // T
  "lt-old-toolbar": [[BFLIVE, "'<div class=\"bflv-tbtn\">", "'<div class=\"bflv-tools\"><button type=\"button\" class=\"bflv-tool\" data-lv=\"photo\">Photo</button><button type=\"button\" class=\"bflv-tool\" data-lv=\"layout\">Layout</button><button type=\"button\" class=\"bflv-tool\" data-lv=\"product\">Product</button></div><div class=\"bflv-tbtn\">"]],
  "lt-pop-in-stream": [[BFLIVE, "    return true;\n  };\n  /* One photo on screen at a time", "    if (S.root && S.root.classList.contains(\"tools-open\")) { g.fillStyle = \"rgba(0,0,0,.35)\"; g.fillRect(0, 0, W, H); }\n    return true;\n  };\n  /* One photo on screen at a time"]],
  "lt-layout-stays": [[BFLIVE, "    closeSheet();\n    camHide(); phPlace();", "    camHide(); phPlace();"]],
  "lt-photo-sheet-stays": [[BFLIVE, "h.addPhoto(p); closeSheet(); phPlace();", "h.addPhoto(p); phPlace();"]],
  "lt-pin-stays": [[BFLIVE, "prodShow(h.pinned); closeSheet();", "prodShow(h.pinned); pinRows();"]],
  "lt-close-stays": [[BFLIVE, "toolsOpen(!!p && p.hidden);", "toolsOpen(true);"]],
  "lt-dim-stays": [[BFLIVE, "else if (k === \"toolsclose\") toolsClose();", "else if (k === \"toolsclose\") {}"]],
  "lt-guests": [[BFLIVE, "toolItem(\"product\", ICON.bag, TEXT.product) +", "toolItem(\"product\", ICON.bag, TEXT.product) + toolItem(\"guests\", ICON.bag, \"Guests\") +"]],
  // NAMED (Dec 9 2026, LC): the anchor follows the comments' new width (LCHost). BEFORE: "width:min(230px,calc(100% - 90px))"
  "lt-comments-under": [[BFLIVE, "width:min(250px,calc(100% - 90px))", "width:min(330px,calc(100% - 30px))"]],
  "lt-card-under": [[BFLIVE, "\".bflv-prod.is-host{left:16px;right:16px;width:auto;height:80px;bottom:calc(108px", "\".bflv-prod.is-host{left:16px;right:16px;width:auto;height:80px;bottom:calc(40px"]],
  "lt-swipe-none": [[BFLIVE, "    sheetSwipe(s);", "    0;"]],
  // Z
  "lz-stretch": [[BFLIVE, "w = sw * s, h = sh * s;\n    var cx", "w = sw * s, h = sh * s * 1.25;\n    var cx"]],
  "lz-past-fit": [[BFLIVE, "z.k = Math.min(Math.max(z.k, fit), ZOOM_MAX);", "z.k = Math.min(Math.max(z.k, fit * 0.25), ZOOM_MAX);"]],
  "lz-past-3x": [[BFLIVE, "var ZOOM_MAX = 3,", "var ZOOM_MAX = 6,"]],
  "lz-centre-out": [[BFLIVE, "z.fx = Math.min(Math.max(z.fx, -0.5), 0.5);", "z.fx = Math.min(Math.max(z.fx, -1.5), 1.5);"]],
  "lz-start-not-cover": [[BFLIVE, "    if (!z || (z.k === 1 && !z.fx && !z.fy)) { cover(g, src, sw, sh, r); return; }\n", "    z = z || { k: 1.15, fx: 0, fy: 0 };\n"]],
  "lz-full-pinch": [[BFLIVE, " || h.lay.cam === \"full\") return null;", ") return null;"], [BFLIVE, "    if (L.cam === \"full\") cover(g, v, vw, vh, [0, 0, W, H]);", "    if (L.cam === \"full\") camDraw(g, v, vw, vh, [0, 0, W, H], L.zoom.full);"]],
  "lz-outline-in-stream": [[BFLIVE, "    g.drawImage(src, 0, 0, sw, sh, q[0], q[1], q[2], q[3]);\n", "    g.drawImage(src, 0, 0, sw, sh, q[0], q[1], q[2], q[3]);\n    g.strokeStyle = \"#22D3EE\"; g.strokeRect(r[0], r[1], r[2], r[3]);\n"]],
  "lz-reset-keeps": [[BFLIVE, "delete h.lay.zoom[h.lay.cam]; camShow(CAM_HIDE_MS);", "camShow(CAM_HIDE_MS);"]],
  "lz-forgets": [[BFLIVE, "    L.cam = cam;\n", "    L.cam = cam; L.zoom = {};\n"]],
  "lz-photo-zooms": [[BFLIVE, "var st = document.getElementById(\"bflvStage\"); if (!st || st.getAttribute(\"data-cam\")) return;", "var st = S.root; if (!st || st.getAttribute(\"data-cam\")) return;"]],
  "lz-hide-never": [[BFLIVE, "if (!prev) camShow(CAM_HIDE_MS); }", "if (!prev) camShow(0); }"]]
};
const T = H.setup(__filename, MUTATIONS, [BFLIVE]);
const { check, finish, J, has } = T;

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), V1 = u(10), S1 = u(501), L1 = u(801);
const PHOTO = "https://media.example.com/qj.jpg";
const PROD = { id: L1, title: "Quantum Jumping For The Chosen Ones", price_bfc: 120, photo: PHOTO, link: "/listing/l-801", seller: { id: HOST, name: "Black Sun Circle" },
  is_digital: false, listing_kind: "product", local_pickup: false, category: "books", category_slug: "books" };

(async function main() {
  const { JSDOM, VirtualConsole } = require("jsdom");
  const B = T.FILES[BFLIVE];
  const ST = { id: S1, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null,
    watching: 18, server_now: Date.now(), host: { id: HOST, name: "Black Sun Circle" }, following: false, mine: false };
  function sse(blocks) { return blocks.map(b => (b.id ? "id: " + b.id + "\n" : "") + "event: " + b.event + "\ndata: " + JSON.stringify(b.data) + "\n\n").join(""); }
  function fakeG(tag) {
    const ops = [];
    return new Proxy({ tag }, { get(t, k) { if (k === "ops") return ops; if (k in t) return t[k]; return (...a) => { ops.push([k].concat(a.map(x => x && x.tag ? x.tag : typeof x === "number" ? Math.round(x * 100) / 100 : x))); }; },
      set(t, k, v) { ops.push(["set", k, v]); return true; } });
  }
  function dom(fetcher) {
    const vc = new VirtualConsole(); const errors = [];
    vc.on("jsdomError", e => errors.push(e.message));
    const d = new JSDOM("<!DOCTYPE html><html><head></head><body><button id=\"feedLive\">Live</button></body></html>", { url: "https://bizforceai.net/home.html", runScripts: "outside-only", virtualConsole: vc, pretendToBeVisual: true });
    const w = d.window;
    w.localStorage.setItem("bf_token", "t");
    w.API_URL = "https://api.test";
    w.BFFeed = { soon: () => {} };
    w.calls = [];
    w.fetch = (url, o) => {
      o = o || {}; w.calls.push([o.method || "GET", String(url), o.body ? JSON.parse(o.body) : null]);
      const p = Promise.resolve(fetcher(String(url), o, w)).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, text: async () => a.text || "", arrayBuffer: async () => a.bytes }));
      p.catch(() => {}); return p;
    };
    w.MediaSource = function () {}; w.MediaSource.isTypeSupported = () => true;
    w.HTMLCanvasElement.prototype.getContext = function () { this.tag = "photo"; return fakeG("photo"); };
    w.URL.createObjectURL = () => "blob:https://bizforceai.net/p" + Math.random().toString(36).slice(2, 6);
    w.URL.revokeObjectURL = () => {};
    w.Image = function () { const im = this; Object.defineProperty(im, "src", { set(v) { im._src = v; setTimeout(() => { im.naturalWidth = 2560; im.naturalHeight = 1280; im.onload(); }, 0); } }); };
    w.eval(B);
    return { d, w, errors };
  }
  const settle = async n => { for (let i = 0; i < (n || 10); i++) await new Promise(r => setTimeout(r, 0)); };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  function fetcher(more) {
    return (url, o, w) => {
      if (more) { const m = more(url, o, w); if (m) return m; }
      if (/\/api\/live\/[^/]+$/.test(url)) return { status: 200, body: ST };
      if (/\/links\?/.test(url)) return { status: 200, body: { urls: {}, from: 0, count: 60 } };
      return { status: 200, body: {} };
    };
  }
  /* The host's live screen as startLive builds it (the stage, the tools, the photo's and the camera's gestures), a real Host with a fake
     camera, context and screen size. */
  function hostScreen(w, sw, sh, cam) {
    const S = w.BFLive.state();
    const root = w.document.createElement("div"); root.id = "bflv";
    root.innerHTML = '<div class="bflv-stage" id="bflvStage"></div><div class="bflv-cmts is-host" id="bflvCmts"></div><div class="bflv-keep">' + w.BFLive.TEXT.keepOpen + '</div>' + w.BFLive.hostTools();
    w.document.body.appendChild(root);
    const h = new w.BFLive.Host({});
    cam = cam || [1280, 720];
    h.live = true; h.id = S1; h.video = { tag: "camera", videoWidth: cam[0], videoHeight: cam[1], readyState: 4 };
    h.stage = { clientWidth: sw || 390, clientHeight: sh || 844 }; h.cv = { width: FW, height: FH, tag: "frame" }; h.cg = fakeG("frame");
    S.root = root; S.host = h;
    w.BFLive.phWire(); w.BFLive.camWire();
    return { S, root, h };
  }
  function ptr(w, el, type, id, x, y) { const e = new w.MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y }); Object.defineProperty(e, "pointerId", { value: id }); el.dispatchEvent(e); }
  function touch(w, el, type, y) {
    const e = new w.Event(type, { bubbles: true, cancelable: true }), list = type === "touchend" ? [] : [{ clientY: y }];
    Object.defineProperty(e, "touches", { value: list }); Object.defineProperty(e, "changedTouches", { value: [{ clientY: y }] }); el.dispatchEvent(e);
  }
  async function pickPhoto(w, root) {
    const input = root.querySelector("#bflvPick");
    Object.defineProperty(input, "files", { configurable: true, value: [{ name: "logo.png", type: "image/png" }] });
    input.dispatchEvent(new w.Event("change")); await settle(6);
  }
  const vis = el => !!el && !el.hidden;
  const src = B;
  const css = src.slice(src.indexOf("var CSS = ["), src.indexOf("].join(\"\\n\");", src.indexOf("var CSS = [")));
  const rule = sel => { const i = css.indexOf("\"" + sel + "{"); return i === -1 ? "" : css.slice(i + sel.length + 2, css.indexOf("}", i)); };
  const px = (r, prop) => { const m = new RegExp("(?:^|;)" + prop + ":(?:calc\\()?(-?[\\d.]+)px").exec(r); return m ? Number(m[1]) : NaN; };

  /* ── T ── */
  console.log("\n══ T. the Tools button ══");
  {
    let mine = [{ id: L1, title: PROD.title, price_bfc: 120, status: "active", media: [{ url: PHOTO }] }];
    const { w, errors } = dom(fetcher((url, o) => {
      if (/\/api\/marketplace\/my-listings$/.test(url)) return { status: 200, body: { listings: mine } };
      if (/\/api\/live\/[^/]+\/product$/.test(url)) { const id = JSON.parse(o.body).listing_id; return { status: 200, body: { product: id === L1 ? PROD : null } }; }
      return null;
    }));
    const { root, h, S } = hostScreen(w, 390, 844);
    const btn = root.querySelector("#bflvTools"), lbl = root.querySelector("#bflvToolsLbl"), pop = root.querySelector("#bflvTpop"), dim = root.querySelector("#bflvTdim");
    const outside = Array.prototype.filter.call(root.querySelectorAll('[data-lv="photo"],[data-lv="layout"],[data-lv="product"]'), x => !pop.contains(x));
    const grid = btn && btn.querySelectorAll("svg rect").length;
    check("T1. LTClosed: no toolbar on screen; one round 50 px Tools button at the bottom right (grid icon, \"Tools\" under it), right 14 px, bottom 30 px plus the safe area; the pop-up and dim closed",
      !root.querySelector(".bflv-tools") && !root.querySelector("#bflvLay") && outside.length === 0 && btn && btn.closest(".bflv-tbtn") && grid === 4 && lbl.textContent === "Tools" &&
      btn.getAttribute("aria-expanded") === "false" && !vis(pop) && !vis(dim) &&
      /(^|;)right:14px;bottom:calc\(30px \+ env\(safe-area-inset-bottom, 0px\)\)/.test(rule(".bflv-tbtn")) && /width:50px;height:50px;box-sizing:border-box;border-radius:25px/.test(rule(".bflv-tround")),
      J([outside.length, grid, lbl && lbl.textContent, rule(".bflv-tbtn")]));
    btn.click(); await settle(1);
    const items = Array.prototype.map.call(pop.querySelectorAll("[data-lv]"), x => [x.getAttribute("data-lv"), x.querySelector(".bflv-tname").textContent, !!x.querySelector(".bflv-tic svg")]);
    check("T2. LTOpen: Tools opens a light dim over the screen and Photo, Layout and Product above the button (a name pill and a round icon each); the button becomes a cyan X labelled \"Close\"",
      vis(pop) && vis(dim) && J(items) === J([["photo", "Photo", true], ["layout", "Layout", true], ["product", "Product", true]]) && lbl.textContent === "Close" &&
      btn.getAttribute("aria-expanded") === "true" && btn.querySelector("path").getAttribute("d") === "M6 6l12 12M18 6L6 18" && root.classList.contains("tools-open") &&
      /background:rgba\(0,0,0,\.35\)/.test(rule(".bflv-tdim")) && px(rule(".bflv-tpop"), "bottom") === 108 && /#bflv\.tools-open \.bflv-tround\{background:#0F2A3A;border-color:var\(--bf-accent-a, #22D3EE\)/.test(css),
      J([items, lbl.textContent]));
    btn.click(); await settle(1);
    const byClose = !vis(pop) && !vis(dim) && lbl.textContent === "Tools" && btn.querySelectorAll("svg rect").length === 4 && !root.classList.contains("tools-open");
    btn.click(); await settle(1); const reopened = vis(pop);
    dim.click(); await settle(1);
    const byDim = reopened && !vis(pop) && !vis(dim) && lbl.textContent === "Tools";
    btn.click(); await settle(1);
    w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })); await settle(1);
    const byEsc = !vis(pop);
    check("T3. Close closes it, the dim closes it, Escape closes it (the button is Tools again)", byClose && byDim && byEsc, J([byClose, byDim, byEsc]));
    check("T4. Guests is not built now (its place is named in the pop-up for MG-C) and there is no red number on the button (LTBadge comes with MG-C)",
      !/Guests/.test(root.textContent) && has(src, "Guests' place, a fourth row under Product (LTOpen)") && root.querySelector(".bflv-tbtn").children.length === 2 && !/\d/.test(root.querySelector(".bflv-tbtn").textContent));

    // Layout: the item closes the pop-up and opens Your camera; a chip applies and closes it
    btn.click(); await settle(1);
    root.querySelector('#bflvTpop [data-lv="layout"]').click(); await settle(1);
    const ls = S.sheet && S.sheet[1];
    const laySheet = !vis(pop) && !vis(dim) && ls && ls.querySelector("h2").textContent === "Your camera" && ls.querySelector(".bflv-muted").textContent === "Tap one and this closes." && w.document.body.contains(ls) && !root.contains(ls);
    ls.querySelector('[data-lvlay="right"]').click(); await settle(1);
    const layDone = h.lay.cam === "right" && !S.sheet && !vis(pop) && !vis(dim) && lbl.textContent === "Tools";
    root.querySelector('#bflvTpop [data-lv="layout"]').click(); await settle(1);
    const again = S.sheet && S.sheet[1].querySelector('[data-lvlay="right"]').getAttribute("aria-pressed") === "true";
    check("T5. LTLayout to LTDone: Layout closes the pop-up and opens the Your camera sheet (\"Tap one and this closes.\"); a chip applies and closes it, only Tools left; reopened, the chosen chip is lit",
      laySheet && layDone && again, J([laySheet, layDone, again]));
    // a swipe down closes a sheet with nothing chosen; a short pull does not
    const sw0 = S.sheet[1];
    touch(w, sw0, "touchstart", 500); touch(w, sw0, "touchend", 530); await settle(1);
    const shortStays = S.sheet && S.sheet[1] === sw0;
    touch(w, sw0, "touchstart", 500); touch(w, sw0, "touchend", 600); await settle(1);
    const swiped = !S.sheet && h.lay.cam === "right";
    root.querySelector('#bflvTpop [data-lv="layout"]').click(); await settle(1);
    const sw1 = S.sheet[1]; sw1.dispatchEvent(new w.MouseEvent("mousedown", { bubbles: true, clientY: 400 })); sw1.dispatchEvent(new w.MouseEvent("mouseup", { bubbles: true, clientY: 480 })); await settle(1);
    check("T6. swiping a sheet down (70 px or more) closes it with nothing chosen (the layout unchanged); a short pull leaves it open", shortStays && swiped && !S.sheet && h.lay.cam === "right", J([shortStays, swiped, !S.sheet]));

    // Photo: the item closes the pop-up; a photo picked appears large and selected, the sheets closed
    let asked = 0; root.querySelector("#bflvPick").click = () => { asked++; };
    btn.click(); await settle(1);
    root.querySelector('#bflvTpop [data-lv="photo"]').click(); await settle(2);
    const pickerAsked = asked === 1 && !vis(pop) && !S.sheet;
    await pickPhoto(w, root);
    const ph = root.querySelector("#bflvPh");
    const picked = h.lay.photo && vis(ph) && ph.classList.contains("is-sel") && !S.sheet && !vis(pop);
    await pickPhoto(w, root);
    btn.click(); await settle(1);
    root.querySelector('#bflvTpop [data-lv="photo"]').click(); await settle(2);
    const yours = S.sheet && S.sheet[1].querySelector(".bflv-lbl").textContent === "Your photos" && !vis(pop);
    w.clearTimeout(S.selT); ph.classList.remove("is-sel");
    const tapped = h.lay.photos[1];   // the older photo (showing it moves it to the front of Your photos)
    S.sheet[1].querySelector('[data-lvph="1"]').click(); await settle(2);
    const shown = h.lay.photo.src === tapped && !S.sheet && ph.classList.contains("is-sel");
    check("T7. Photo: the item closes the pop-up and opens the picker; the photo picked appears large and selected with no sheet open; from Your photos, the one tapped appears selected and the sheet closes",
      pickerAsked && picked && yours && shown, J([pickerAsked, picked, yours, shown]));

    // Product: Pin applies and closes; Unpin applies and closes
    btn.click(); await settle(1);
    root.querySelector('#bflvTpop [data-lv="product"]').click(); await settle(6);
    // PIFX 2026-12-21 (Part G, spec-05): "On screen" comes first in the sheet now. BEFORE: its first heading was "Pin a product"
    const pinSheet = !vis(pop) && S.sheet && Array.prototype.some.call(S.sheet[1].querySelectorAll("h2"), x => x.textContent === "Pin a product");
    S.sheet[1].querySelector('[data-lvpin="' + L1 + '"]').click(); await settle(6);
    const card = root.querySelector("#bflvProd");
    const pinned = !S.sheet && vis(card) && card.querySelector(".bflv-pt b").textContent === PROD.title;
    root.querySelector('#bflvTpop [data-lv="product"]').click(); await settle(6);
    S.sheet[1].querySelector(".bflv-pin.is-red").click(); await settle(6);
    const unpinned = !S.sheet && card.hidden;
    check("T8. Product: the item closes the pop-up and opens Pin a product; Pin applies and closes (the card shows, only Tools and the card left); Unpin applies and closes",
      pinSheet && pinned && unpinned, J([pinSheet, pinned, unpinned]));

    // nothing of the tools in the video
    const draw = () => { h.cg.ops.length = 0; h.compose(); return J(h.cg.ops); };
    const closedDraw = draw();
    btn.click(); await settle(1); const openDraw = draw();
    root.querySelector('#bflvTpop [data-lv="layout"]').click(); await settle(1); const sheetDraw = draw();
    w.BFLive.state().sheet[1].querySelector('[data-lvlay="split"]').click(); await settle(1);
    const stage = root.querySelector("#bflvStage");
    const pageOnly = ["#bflvTools", "#bflvTpop", "#bflvTdim", "#bflvCz", "#bflvCzT"].every(q => root.querySelector(q) && !stage.contains(root.querySelector(q)));
    check("T9. nothing of the tools is ever in the video: the frame is drawn the same with the pop-up and dim open and with a sheet open; the button, dim, pop-up, outline and hint are page elements outside the stage",
      closedDraw === openDraw && closedDraw === sheetDraw && pageOnly, J([closedDraw === openDraw, closedDraw === sheetDraw, pageOnly]));

    // the comments and the host's card, clear of the button at 360, 390 and 430
    const cm = rule(".bflv-cmts.is-host"), wm = /width:min\((\d+)px,calc\(100% - (\d+)px\)\)/.exec(cm), tb = rule(".bflv-tbtn"), tr = rule(".bflv-tround");
    const tRight = px(tb, "right"), tBottom = px(tb, "bottom"), tW = px(tr, "width"), cmLeft = px(rule(".bflv-cmts"), "left");
    const cols = [360, 390, 430].map(W => { const right = cmLeft + Math.min(Number(wm[1]), W - Number(wm[2])), toolsLeft = W - tRight - tW; return [W, right, toolsLeft, right <= toolsLeft - 8]; });
    // NAMED (Dec 9 2026, LC): the host's comments sit above the "Say something..." box now (LCHost: bottom 90, 250 wide); the column still clear of Tools.
    // BEFORE: "T10. the host's comments sit down where the toolbar was (bottom 30 px, as LTClosed) ...", px(cm, "bottom") === 30 && px(cm, "bottom") === tBottom
    check("T10. the host's comments sit above the Say something box (bottom 90 px, as LCHost; the box's top is 77 px up) and their column stays clear of the Tools button at 360, 390 and 430",
      px(cm, "bottom") === 90 && tBottom === 30 && cols.every(c => c[3]), J([cm, cols]));
    const card2 = rule(".bflv-prod.is-host"), cBottom = px(card2, "bottom"), cH = px(card2, "height"), cmProd = px(rule("#bflv.has-prod .bflv-cmts.is-host"), "bottom");
    const toolsTop = tBottom + tW + 3 + 15;   // the button, the 3 px gap and the 11.5 px label's line
    check("T11. the host's pinned card sits above the Tools button (never under it) and the comments above the card (never under them)",
      cBottom >= toolsTop && cmProd >= cBottom + cH, J([cBottom, toolsTop, cmProd, cBottom + cH]));
    check("T12. no page error", errors.filter(e => !/getContext|navigation/.test(e)).length === 0, J(errors));
  }
  {
    const { w } = dom(fetcher((url) => /\/events/.test(url) ? { status: 200, text: sse([{ event: "hello", id: 100, data: { live: S1, you: V1, resumed: false, host_id: HOST, mine: false, can_comment: true, can_tip: true, muted: false, comments: [], product: PROD } }]) } : null));
    await w.BFLive.watch(S1); await settle(20);
    const r = w.document.getElementById("bflv");
    check("T13. the viewer screen does not change: no Tools button, pop-up, dim, outline or hint; the viewer's card where MG-B put it",
      r && r.querySelector("#bflvVideo") && !r.querySelector("#bflvTools,.bflv-tpop,.bflv-tdim,.bflv-cz,.bflv-czt") &&
      has(src, "\".bflv-prod{position:absolute;right:12px;bottom:calc(78px + env(safe-area-inset-bottom, 0px));"), r ? r.innerHTML.slice(0, 200) : "no screen");
  }

  /* ── Z ── */
  console.log("\n══ Z. the camera zoom in Split and Corner ══");
  for (const camSz of [[1280, 720], [720, 1280]]) {
    const tag = camSz.join("x") + " camera";
    const { w, errors } = dom(fetcher());
    const F = w.BFLive;
    const { root, h, S } = hostScreen(w, 390, 844, camSz);
    const stage = root.querySelector("#bflvStage"), m = F.viewOf(390, 844), [sw, sh] = camSz;
    const box = cam => F.camRect(cam, m.V, FW, FH);
    const scr = r => [m.ox + r[0] * m.s, m.oy + r[1] * m.s, r[2] * m.s, r[3] * m.s];
    const ops = () => { h.cg.ops.length = 0; h.compose(); return h.cg.ops.slice(); };
    const camOp = l => l.find(o => o[0] === "drawImage" && o[1] === "camera") || [];
    const near = (a, b, t) => a.length === b.length && a.every((v, i) => typeof v === "number" ? Math.abs(v - b[i]) <= (t || 0.011) : v === b[i]);
    const coverOp = r => { const s = Math.max(r[2] / sw, r[3] / sh), cw = r[2] / s, ch = r[3] / s; return ["drawImage", "camera", (sw - cw) / 2, (sh - ch) / 2, cw, ch, r[0], r[1], r[2], r[3]]; };
    // the picture's rectangle, worked out here (not with the page's own camFrame): k times cover, centred fx, fy box sizes off the box's centre
    const frameOf = (r, k, fx, fy) => { const s = Math.max(r[2] / sw, r[3] / sh) * k, pw = sw * s, phh = sh * s, cx = r[0] + r[2] / 2 + fx * r[2], cy = r[1] + r[3] / 2 + fy * r[3]; return ["drawImage", "camera", 0, 0, sw, sh, cx - pw / 2, cy - phh / 2, pw, phh]; };
    const pinch = (x1, y, x2, x3) => { ptr(w, stage, "pointerdown", 1, x1, y); ptr(w, stage, "pointerdown", 2, x2, y); ptr(w, stage, "pointermove", 2, x3, y); ptr(w, stage, "pointerup", 2, x3, y); ptr(w, stage, "pointerup", 1, x1, y); };
    const drag = (x0, y0, x1, y1) => { ptr(w, stage, "pointerdown", 1, x0, y0); ptr(w, stage, "pointermove", 1, x1, y1); ptr(w, stage, "pointerup", 1, x1, y1); };
    const setLay = k => { h.setLayout(k); };
    const toFrame = (x, y) => [(x - m.ox) / m.s, (y - m.oy) / m.s];

    // the starting framing: exactly cover in Split and both Corners
    const starts = ["split", "left", "right"].map(k => { setLay(k); return [k, near(camOp(ops()), coverOp(box(k)))]; });
    check("Z1 (" + tag + "). the starting framing is exactly today's cover in Split, Corner left and Corner right (nothing changes until the host touches it)", starts.every(x => x[1]), J(starts));

    // Split: a pinch to twice the distance doubles the picture around the point between the fingers, one scale for both sides
    setLay("split");
    const rs = box("split"), sb = scr(rs), y = 400, a1 = sb[0] + 60, a2 = sb[0] + 100, a3 = sb[0] + 140;
    pinch(a1, y, a2, a3);
    const z1 = h.lay.zoom.split, o1 = ops(), c1 = camOp(o1);
    const A = toFrame((a1 + a2) / 2, y), Bp = toFrame((a1 + a3) / 2, y), C0 = [rs[0] + rs[2] / 2, rs[1] + rs[3] / 2];
    const C1 = [Bp[0] - (A[0] - C0[0]) * 2, Bp[1] - (A[1] - C0[1]) * 2];
    const want1 = frameOf(rs, 2, (C1[0] - C0[0]) / rs[2], (C1[1] - C0[1]) / rs[3]);
    const coverW = sw * Math.max(rs[2] / sw, rs[3] / sh);
    check("Z2 (" + tag + "). Split, a pinch to twice the distance: the picture is twice the cover size, one scale for both sides (never stretched), around the point between the fingers",
      z1 && Math.abs(z1.k - 2) < 1e-9 && near(c1, want1, 0.02) && Math.abs(c1[8] / c1[9] - sw / sh) < 0.002 && Math.abs(c1[8] - coverW * 2) < 0.05, J([z1, c1, want1.map(v => typeof v === "number" ? Math.round(v * 100) / 100 : v)]));
    const names = o1.map(o => o[0] === "set" ? o[1] + "=" + o[2] : o[0]);
    const ci = names.indexOf("clip"), fi = names.indexOf("fillStyle=#05070F");
    check("Z3 (" + tag + "). zoomed, the camera is clipped to its box with #05070F under it; no line, stroke or text is drawn (the outline, hint and Reset are never in the video)",
      ci > -1 && fi > ci && names.indexOf("drawImage") > fi && !o1.some(o => /stroke|fillText|arc\b/.test(o[0]) || o[1] === "strokeStyle"), J(names));
    // a drag moves it by the frame pixels
    const before = camOp(ops());
    drag(sb[0] + 100, 400, sb[0] + 130, 440);
    const after = camOp(ops()), dx = after[6] - before[6], dy = after[7] - before[7];
    check("Z4 (" + tag + "). a drag of 30, 40 screen px moves the picture by the same in frame px (45.5, 60.66 at 390 x 844), its size kept",
      Math.abs(dx - 30 / m.s) < 0.03 && Math.abs(dy - 40 / m.s) < 0.03 && Math.abs(after[8] - before[8]) < 0.01, J([dx, dy, 30 / m.s, 40 / m.s]));
    // the limits: 3x, fit, the centre in the box
    pinch(sb[0] + 90, 400, sb[0] + 100, sb[0] + 1090);
    const big = camOp(ops());
    const at3 = Math.abs(h.lay.zoom.split.k - 3) < 1e-9 && Math.abs(big[8] - coverW * 3) < 0.05;
    pinch(sb[0] + 50, 400, sb[0] + 150, sb[0] + 51);
    const small = camOp(ops()), fitK = Math.min(rs[2] / sw, rs[3] / sh) / Math.max(rs[2] / sw, rs[3] / sh);
    const atFit = Math.abs(h.lay.zoom.split.k - fitK) < 1e-9 && small[8] <= rs[2] + 0.02 && small[9] <= rs[3] + 0.02 && (Math.abs(small[8] - rs[2]) < 0.02 || Math.abs(small[9] - rs[3]) < 0.02) &&
      Math.abs(small[8] / small[9] - sw / sh) < 0.002;
    drag(sb[0] + 100, 400, sb[0] + 5000, 5000);
    const far = camOp(ops()), fcx = far[6] + far[8] / 2, fcy = far[7] + far[9] / 2;
    const inBox = Math.abs(fcx - (rs[0] + rs[2])) < 0.02 && Math.abs(fcy - (rs[1] + rs[3])) < 0.02;
    drag(sb[0] + 100, 400, sb[0] - 5000, -5000);
    const far2 = camOp(ops()), gcx = far2[6] + far2[8] / 2, gcy = far2[7] + far2[9] / 2;
    const inBox2 = Math.abs(gcx - rs[0]) < 0.02 && Math.abs(gcy - rs[1]) < 0.02;
    check("Z5 (" + tag + "). the limits: zoom in stops at 3x the cover size, zoom out at fit (the whole picture inside the box, one side filling it), and the picture's centre stops at the box's edges",
      at3 && atFit && inBox && inBox2, J([at3, atFit, [fcx, fcy, rs[0] + rs[2], rs[1] + rs[3]], [gcx, gcy]]));

    // the outline, hint and Reset while adjusting; gone 3 s after the last touch
    F.camHide();
    ptr(w, stage, "pointerdown", 1, sb[0] + 100, 400);
    const cz = root.querySelector("#bflvCz"), czt = root.querySelector("#bflvCzT");
    const downShow = vis(cz) && vis(czt);
    ptr(w, stage, "pointerup", 1, sb[0] + 100, 400);
    const geo = [cz.style.left, cz.style.top, cz.style.width, cz.style.height].map(parseFloat);
    const splitGeo = near(geo, sb, 0.02) && czt.className === "bflv-czt is-split" && parseFloat(czt.style.top) === 120 && near([parseFloat(czt.style.left), parseFloat(czt.style.width)], [sb[0], sb[2]], 0.02) &&
      czt.querySelector(".bflv-czh").textContent === "Pinch to zoom, drag to move" && czt.querySelector('[data-lv="camreset"]').textContent === "Reset";
    await wait(2500); const at25 = vis(cz) && vis(czt);
    await wait(700); const at32 = !vis(cz) && !vis(czt);
    check("Z6 (" + tag + "). LZPinch: while adjusting, a thin cyan outline on the camera's box and the hint \"Pinch to zoom, drag to move\" with Reset centred near the top; they hide 3 s after the last touch",
      downShow && splitGeo && at25 && at32 && /border:1\.5px solid var\(--bf-accent-a, #22D3EE\)/.test(rule(".bflv-cz::after")), J([downShow, geo, czt.className, czt.style.top, at25, at32]));
    const shownDraw = (() => { F.camShow(0); return J(ops()); })(), hiddenDraw = (() => { F.camHide(); return J(ops()); })();
    check("Z7 (" + tag + "). the outline, hint and Reset are never in the video: the frame is the same shown and hidden, and they are page elements outside the stage",
      shownDraw === hiddenDraw && !stage.contains(cz) && !stage.contains(czt), J([shownDraw === hiddenDraw]));

    // each layout keeps its own framing; the Corner box keeps its size and place; Reset
    h.lay.zoom = {}; setLay("split"); pinch(sb[0] + 60, 400, sb[0] + 100, sb[0] + 140);
    const splitZ = J(h.lay.zoom.split), splitDraw = J(camOp(ops()));
    setLay("left");
    const rl = box("left"), lb = scr(rl), boxBefore = J(rl.map(v => Math.round(v * 100) / 100));
    pinch(lb[0] + 30, lb[1] + 60, lb[0] + 50, lb[0] + 70);
    const leftZ = J(h.lay.zoom.left), lo = ops(), lc = camOp(lo);
    const cornerOk = Math.abs(h.lay.zoom.left.k - 2) < 1e-9 && Math.abs(lc[8] / lc[9] - sw / sh) < 0.002 && J(box("left").map(v => Math.round(v * 100) / 100)) === boxBefore &&
      near(lb, [15, 105, 114, 152], 0.05) && lo.some(o => o[0] === "arcTo") && lo.filter(o => o[0] === "clip").length === 2;
    setLay("right"); setLay("split");
    const kept = J(h.lay.zoom.split) === splitZ && J(camOp(ops())) === splitDraw && J(h.lay.zoom.left) === leftZ && !h.lay.zoom.right;
    check("Z8 (" + tag + "). Corner left zooms the same way (one scale, clipped to the rounded box, the box's size and place kept: 114 x 152 at 15, 105)", cornerOk, J([leftZ, lc, lb]));
    check("Z9 (" + tag + "). each layout remembers its own framing for the rest of the live: Split to Corner and back keeps Split's (and Corner left's)", kept, J([splitZ, h.lay.zoom.split, leftZ, h.lay.zoom.left]));
    F.camShow(0);
    root.querySelector('[data-lv="camreset"]').click(); await settle(1);
    const resetOk = !h.lay.zoom.split && near(camOp(ops()), coverOp(rs)) && J(h.lay.zoom.left) === leftZ;
    check("Z10 (" + tag + "). Reset returns that layout to its starting framing (cover); the other layouts keep theirs", resetOk, J([h.lay.zoom]));

    // LZCorner: the hint and Reset under the Corner box on its side
    setLay("right");
    const rr = box("right"), rb = scr(rr);
    ptr(w, stage, "pointerdown", 1, rb[0] + 50, rb[1] + 70); ptr(w, stage, "pointerup", 1, rb[0] + 50, rb[1] + 70);
    const cornerHint = czt.className === "bflv-czt is-right" && Math.abs(parseFloat(czt.style.right) - (390 - rb[0] - rb[2])) < 0.02 && Math.abs(parseFloat(czt.style.top) - (rb[1] + rb[3] + 12)) < 0.02 && cz.className === "bflv-cz is-corner";
    setLay("left"); F.camShow(0);
    const leftHint = czt.className === "bflv-czt is-left" && Math.abs(parseFloat(czt.style.left) - lb[0]) < 0.02;
    check("Z11 (" + tag + "). LZCorner: the outline follows the Corner box's rounded corners; the hint and Reset sit 12 px under it, on its side (right for Corner right, left for Corner left)", cornerHint && leftHint, J([czt.className, czt.style.right, czt.style.top, czt.style.left]));

    // Full ignores camera pinches and drags
    F.camHide(); setLay("full");
    const fullBefore = J(ops());
    pinch(100, 400, 200, 300); drag(100, 400, 200, 500);
    check("Z12 (" + tag + "). in Full a camera pinch or drag does nothing (no framing kept, the frame unchanged, no outline)", !h.lay.zoom.full && J(ops()) === fullBefore && !vis(cz), J(h.lay.zoom));

    // a touch on the photo goes to the photo, never the camera
    setLay("split"); delete h.lay.zoom.split;
    await pickPhoto(w, root);
    const ph = root.querySelector("#bflvPh"), pw0 = h.lay.photo.w;
    ptr(w, ph, "pointerdown", 1, sb[0] + 60, 400); ptr(w, ph, "pointerdown", 2, sb[0] + 100, 400); ptr(w, ph, "pointermove", 2, sb[0] + 140, 400);
    ptr(w, ph, "pointerup", 2, sb[0] + 140, 400); ptr(w, ph, "pointerup", 1, sb[0] + 60, 400);
    check("Z13 (" + tag + "). a pinch on the photo (even over the camera's box) resizes the photo and leaves the camera's framing alone",
      Math.abs(h.lay.photo.w / pw0 - 2) < 0.01 && !h.lay.zoom.split && near(camOp(ops()), coverOp(rs)), J([h.lay.photo.w / pw0, h.lay.zoom]));
    check("Z14 (" + tag + "). no page error", errors.filter(e => !/getContext|navigation/.test(e)).length === 0, J(errors));
    w.clearTimeout(S.camT); w.clearTimeout(S.selT);
  }
  finish();
})().catch(e => { console.error(e); check("the check ran to the end", false, e && e.stack); finish(); });
