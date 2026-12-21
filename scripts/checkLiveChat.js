"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveChat.js — LC (Dec 9 2026): Home's Live button with the word LIVE
   (home.html, board LHOptB), the host's LIVE pill (scripts/bf-live.js,
   LBOptB) and the host's chat (LCHost, LCType, LCMenu, LCReply, LCSent,
   LCViewer), with the server's side of it (lib/liveRoom.js, lib/live.js).

   The server runs over the P2-3 in-memory database (scripts/_p23Db.js) with
   fake event-stream responses, as checkLiveComments does. The page runs in
   jsdom: the host's screen is the real startLive (a real Host with a fake
   camera), and its comment route is answered by the real lib/liveRoom.js.
   Never the real database, never R2, never the network, no model.

     H. Home's Live button: the TV 36 x 30 with a 2 px cyan edge and the word
        LIVE inside; the button's size and rules unchanged (the tabs do not
        move), still hidden on a desktop, still opening Live now
     P. the host's LIVE pill: LIVE, the time (mm:ss, h:mm:ss), the viewer
        count, its own layer, the app's font; the time counts, the count
        follows; nothing of it in the stream; the viewer's LIVE badge font
     C. the host's chat: Say something (place, beside Tools), typing above
        the keyboard (visualViewport), Tools hidden, Send, Reply first, @name,
        x, the own comment's menu, the Host bubble for the host and viewers
     L. LCB (Dec 10 2026): Send and "Replying to" look like LCType and LCReply
        (34 px and 24 px, each tap still 44 px), the box wraps to two lines,
        a leading @name in cyan inside it, Enter sends, paste is plain
     S. the server: the Host mark decided by the server (a viewer's flag is
        ignored), the host never dropped by the 4-a-second cap, never "Slow
        down a little" under the ordinary limit, the same length limit and
        filter, deleted at the end with everyone's

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const HOME = "home.html", BFLIVE = "scripts/bf-live.js", ROOM = "@lib/liveRoom.js", LIVE = "@lib/live.js";
const MUTATIONS = {
  // H
  "home-no-word": [[HOME, " fill=\"#fff\">LIVE</text>", " fill=\"#fff\"></text>"]],
  "home-tabs-moved": [[HOME, "      .feed-live{font-family:inherit}\n", "      .feed-live{font-family:inherit;width:52px;min-width:52px}\n"]],
  // P
  // PIFX 2026-12-21: the two pill mutations aim at the top bar (tbHtml). BEFORE: at the LIVE pill
  "pill-no-live": [[BFLIVE, "<i class=\"bflv-ldot\" aria-hidden=\"true\"></i>LIVE <span class=\"bflv-ltime\"", "<i class=\"bflv-ldot\" aria-hidden=\"true\"></i><span class=\"bflv-ltime\""]],
  "pill-no-time": [[BFLIVE, "<span class=\"bflv-ltime\" id=\"bflvClock\">00:00</span>", ""]],
  "pill-no-count": [[BFLIVE, "ICON.eyeC + '<span id=\"bflvEye\">0</span></button>'", "'</button>'"]],
  "time-not-counting": [[BFLIVE, "c.textContent = pillClock((performance.now() - h.p0) / 1000);", "c.textContent = pillClock(0);"]],
  "pill-in-stream": [[BFLIVE, "    return true;\n  };\n  /* One photo on screen at a time", "    g.fillStyle = \"#0F2A3A\"; g.fillRect(16, 52, 160, 30); g.fillStyle = \"#fff\"; g.fillText(\"LIVE\", 40, 72);\n    return true;\n  };\n  /* One photo on screen at a time"]],
  // C
  "no-say-box": [[BFLIVE, "(host ? hostSay() : '<p", "(host ? '' : '<p"]],
  "box-under-tools": [[BFLIVE, "\"#bflv .bflv-cbar.is-host{left:12px;right:76px;", "\"#bflv .bflv-cbar.is-host{left:12px;right:12px;"]],
  "box-not-riding": [[BFLIVE, "bar.style.bottom = (kb + 10) + \"px\"; if (rp)", "bar.style.bottom = \"\"; if (rp)"]],
  // NAMED (Dec 9 2026, LC STEP 7): the bug STEP 7's real Chromium found (C5b): the host's box hidden and shown again while it has the focus
  "box-hidden-while-focused": [[BFLIVE, "    if (box) box.hidden = !C.ready;\n    // NAMED (Dec 9 2026, LC): the host's", "    if (box) box.hidden = !(C.ready && !C.host); if (box && C.host) box.hidden = !C.ready;\n    // NAMED (Dec 9 2026, LC): the host's"]],
  "tools-while-typing": [[BFLIVE, "      r.classList.toggle(\"is-typing\", on); if (on) toolsClose();", "      if (on) toolsClose();"]],
  "send-not-posting": [[BFLIVE, "var C = S.cm, box = document.getElementById(\"bflvCbox\"); if (!C || !box) return;", "var C = S.cm, box = document.getElementById(\"bflvCbox\"); if (!C || !box || C.host) return;"]],
  "box-not-emptying": [[BFLIVE, "        box.value = \"\"; cmRefused(\"\");\n        if (C.host) cmReplyOff();", "        cmRefused(\"\");\n        if (C.host) cmReplyOff();"]],
  "reply-missing": [[BFLIVE, "[[\"reply\", TEXT.reply, \"cyan\"], [\"del\"", "[[\"del\""]],
  "reply-not-first": [[BFLIVE, "[[\"reply\", TEXT.reply, \"cyan\"], [\"del\", TEXT.del, true], [\"mute\"", "[[\"del\", TEXT.del, true], [\"reply\", TEXT.reply, \"cyan\"], [\"mute\""]],
  "reply-no-at": [[BFLIVE, "box.value = C.reply.at; box.focus();", "box.value = \"\"; box.focus();"]],
  "x-not-cancelling": [[BFLIVE, "else if (k === \"replyx\") cmReplyOff(true);", "else if (k === \"replyx\") {}"]],
  "own-menu-mute": [[BFLIVE, "var items = C.host ? (mine ? [[\"del\", TEXT.del, true]] :", "var items = C.host ? (mine ? [[\"del\", TEXT.del, true], [\"mute\", TEXT.mute, false], [\"report\", TEXT.report, true]] :"]],
  "no-host-tag": [[BFLIVE, "if (d.host === true && d.kind !== \"tip\") {", "if (false) {"]],
  // L (NAMED Dec 10 2026, LCB): each one puts back a look or a behaviour LCB fixed
  "send-44-tall": [[BFLIVE, "\"#bflv .bflv-cbar.is-host .bflv-send{position:relative;height:34px;min-height:0;", "\"#bflv .bflv-cbar.is-host .bflv-send{position:relative;height:34px;"]],
  "send-tap-small": [[BFLIVE, "position:absolute;left:0;right:0;top:50%;height:44px;margin-top:-22px}", "position:absolute;left:0;right:0;top:50%;height:30px;margin-top:-15px}"]],
  "chip-tall": [[BFLIVE, "width:22px;height:24px;min-height:0;min-width:0;", "width:22px;height:24px;"]],
  "x-tap-small": [[BFLIVE, "bottom:-4px;width:44px;height:44px;margin-left:-22px}", "bottom:-4px;width:24px;height:24px;margin-left:-12px}"]],
  "chip-touching": [[BFLIVE, "cm.style.bottom = (kb + (rep ? 102 : 66) + bx + up) + \"px\";", "cm.style.bottom = (kb + (rep ? 80 : 66) + bx + up) + \"px\";"]],
  "box-one-line": [[BFLIVE, "var two = !!C.typing && mir.offsetHeight > 30,", "var two = false,"]],
  "at-not-cyan": [[BFLIVE, "sp.className = \"bflv-at\";", "sp.className = \"\";"]],
  "enter-not-sending": [[BFLIVE, "if (e.key === \"Enter\") { e.preventDefault(); cmSend(); }", "if (e.key === \"Enter\") { e.preventDefault(); }"]],
  "paste-keeps-format": [[BFLIVE, "String(cd.getData(\"text/plain\") || \"\").replace(/[\\r\\n\\t\\u2028\\u2029]+/g, \" \");", "String(cd.getData(\"text/html\") || cd.getData(\"text/plain\") || \"\");"]],
  // S
  "host-tag-from-page": [[ROOM, "data: commentData(ins.data, people[userId], s.host_id) });\n    return { status: 201", "data: Object.assign(commentData(ins.data, people[userId], s.host_id), body && (body.host || body.is_host) ? { host: true } : {}) });\n    return { status: 201"]],
  "host-capped": [[ROOM, "ev.from === client.user || (ev.data && ev.data.host === true);", "ev.from === client.user;"]],
  "host-slow-under-limit": [[ROOM, "    if (!rateOk(r, userId, at)) return fail(429, MESSAGES.slow, \"slow\");", "    if (!rateOk(r, userId, at) || (userId === r.hostId && r.ring.length > 3)) return fail(429, MESSAGES.slow, \"slow\");"]],
  "host-kept-at-end": [[ROOM, "  var d = await deps.sb.from(\"live_comments\").delete().eq(\"stream_id\", row.id).select(\"id\");", "  var d = await deps.sb.from(\"live_comments\").delete().eq(\"stream_id\", row.id).neq(\"user_id\", r ? r.hostId : \"\").select(\"id\");"]]
};
const T = H.setup(__filename, MUTATIONS, [HOME, BFLIVE, ROOM, LIVE]);
const { check, finish, J, has } = T;
const L = T.libRequire("./lib/live");
const R = T.libRequire("./lib/liveRoom");

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), V1 = u(10), V2 = u(11), V3 = u(12);
const S1 = u(501);
const ENV = { LIVE_ENABLED: "true", R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };
const T0 = "2026-12-09T12:00:00.000Z";
const BURST = Array.from({ length: 20 }, (_, i) => u(100 + i));
const NAMES = { [HOST]: "Black Sun Circle", [V1]: "Maya Clay", [V2]: "Darnell King", [V3]: "Luna" };

/* ── the server's world (as checkLiveComments) ── */
function world() {
  const people = [HOST, V1, V2, V3].concat(BURST);
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: NAMES[id] || "Member " + i, avatar_url: null })),
    profiles: [], follows: [], member_blocks: [], member_mutes: [], moderation_queue: [], content_reports: [], notifications: [],
    live_streams: [{ id: S1, host_id: HOST, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0,
      next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null }],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: []
  }, { now: () => new Date(W.clock).toISOString() });
  const W = { db, clock: Date.parse(T0) };
  db.client.rpc = async function (name, args) {
    if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null };
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.hub = R.newHub({ timers: false });
  W.deps = {
    sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV), claims: () => null,
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false, membersPanel: () => ({ panel: true }),
    alerts: { raise: async () => ({ sent: true }) }, fetch: async () => ({ status: 204, ok: true })
  };
  W.deps.room = R.hooks(W.deps, W.hub);
  W.tick = ms => { W.clock += ms; };
  return W;
}
function stream(W, who, id) {
  const c = { chunks: [], fns: [] };
  c.res = { writeHead(s, h) { c.status = s; }, write(t) { c.chunks.push(t); return true; }, end() { c.ended = true; }, on(ev, fn) { if (ev === "close") c.fns.push(fn); }, flushHeaders() {} };
  c.req = { on(ev, fn) { if (ev === "close") c.fns.push(fn); } };
  c.open = async () => { c.r = await R.openEvents(W.deps, W.hub, who, id, undefined, c.req, c.res); return c; };
  c.text = () => c.chunks.join("");
  c.blocks = () => c.text().split("\n\n").filter(Boolean).map(b => { const o = { event: "message", data: null }; b.split("\n").forEach(l => { if (l.indexOf("event: ") === 0) o.event = l.slice(7); else if (l.indexOf("data: ") === 0) o.data = JSON.parse(l.slice(6)); }); return o; });
  c.events = () => [].concat.apply([], c.blocks().filter(b => b.event === "batch").map(b => b.data));
  c.comments = () => c.events().filter(e => e.type === "comment");
  return c;
}
function ticks(W, sid, n) { const r = W.hub.rooms.get(sid); for (let i = 0; i < n; i++) { if (r) R.tick(W.deps, W.hub, r); W.tick(250); } }
const say = (W, who, text, extra) => R.postComment(W.deps, W.hub, who, S1, Object.assign({ text }, extra || {}));

(async function main() {
  const { JSDOM, VirtualConsole } = require("jsdom");
  const B = T.FILES[BFLIVE], HM = T.FILES[HOME];
  const css = B.slice(B.indexOf("var CSS = ["), B.indexOf("].join(\"\\n\");", B.indexOf("var CSS = [")));
  const rule = sel => { const i = css.indexOf("\"" + sel + "{"); return i === -1 ? "" : css.slice(i + sel.length + 2, css.indexOf("}", i)); };
  const px = (r, prop) => { const m = new RegExp("(?:^|;)" + prop + ":(?:calc\\()?(-?[\\d.]+)px").exec(r); return m ? Number(m[1]) : NaN; };
  const settle = async n => { for (let i = 0; i < (n || 10); i++) await new Promise(r => setTimeout(r, 0)); };
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const vis = el => !!el && !el.hidden;

  /* ── H ── */
  console.log("\n══ H. Home's Live button ══");
  {
    const doc = new JSDOM(HM.replace(/<script[\s\S]*?<\/script>/g, "")).window.document;
    const b = doc.getElementById("feedLive"), svg = b && b.querySelector("svg"), t = svg && svg.querySelector("text"), rc = svg && svg.querySelector("rect"), ant = svg && svg.querySelector("path");
    check("H1. LHOptB: the Live button holds the TV (36 x 30 viewBox) with a 2 px #22D3EE edge and antenna and the word LIVE inside in white, 800, 10 px, letter spacing 0.6",
      b && b.getAttribute("aria-label") === "Live" && svg.getAttribute("viewBox") === "0 0 36 30" && svg.getAttribute("aria-hidden") === "true" &&
      rc.getAttribute("stroke-width") === "2" && ant.getAttribute("stroke-width") === "2" && has(HM, ".feed-live svg path,.feed-live svg rect{stroke:var(--bf-accent-a, #22D3EE)}") &&
      t && t.textContent === "LIVE" && t.getAttribute("fill") === "#fff" && t.getAttribute("font-weight") === "800" && t.getAttribute("font-size") === "10" && t.getAttribute("letter-spacing") === "0.6" && t.getAttribute("text-anchor") === "middle",
      b ? b.outerHTML.slice(0, 600) : "no button");
    // every rule that names .feed-live: today's (the 44 px button, hidden on a desktop, shown on a phone) and LC's three, nothing else
    const style = HM.slice(HM.indexOf("<style>"), HM.indexOf("</style>"));
    const rules = (style.match(/[^{}\n]*\.feed-live[^{}]*\{[^}]*\}/g) || []).map(x => x.trim());
    const want = [".feed-live,.feed-tab.is-soon{display:none}", ".feed-live,.feed-tab.is-soon{display:inline-flex}",
      ".feed-live,.feed-search{width:44px;height:44px;min-width:44px;flex:none;align-items:center;justify-content:center;padding:0;margin:0;border:0;border-radius:22px;background:transparent;color:#fff;cursor:pointer;-webkit-tap-highlight-color:transparent}",
      ".feed-live svg,.feed-search svg{width:24px;height:24px;filter:drop-shadow(0 1px 2px rgba(0,0,0,.6))}",
      ".feed-live{font-family:inherit}", ".feed-live svg{width:36px;height:30px}", ".feed-live svg path,.feed-live svg rect{stroke:var(--bf-accent-a, #22D3EE)}", ".feed-live svg text{font-family:inherit;font-size:10px;font-weight:800;letter-spacing:.6px}"];
    check("H2. the tabs do not move: the button is still 44 x 44 with no margin or padding (today's rule, byte for byte), the TV (36 x 30) fits inside it, and LC adds only the picture's size and the font (inherit); no other .feed-live rule",
      J(rules) === J(want), J(rules));
    check("H3. on a desktop the Live button stays hidden (display:none outside the phone's media rule); tapping it opens Live now exactly as today",
      /\n    \.feed-live,\.feed-tab\.is-soon\{display:none\}\r?\n/.test(HM) && style.indexOf("@media (max-width: 760px){") < style.indexOf(".feed-live,.feed-tab.is-soon{display:inline-flex}") &&
      has(HM, "document.getElementById(\"feedLive\").addEventListener(\"click\", function () { if (window.BFLive) window.BFLive.open(this); else window.BFFeed.soon(\"live\", this); });"));
    check("H4. no font added: the button's word uses font-family:inherit only (no font name, no font link)", !/font-family="(?!inherit)/.test(svg ? svg.outerHTML : "") && !/fonts\.googleapis|@font-face/.test(HM));
  }

  /* ── the host's page: the real startLive over a fake camera; the comment route answered by the real server ── */
  function dom(fetcher, before) {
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
    w.HTMLMediaElement.prototype.play = function () { return Promise.resolve(); };
    w.HTMLCanvasElement.prototype.getContext = function () { return { drawImage() {}, fillRect() {}, clearRect() {} }; };
    Object.defineProperty(w, "innerWidth", { value: 390, configurable: true }); Object.defineProperty(w, "innerHeight", { value: 844, configurable: true });
    w.visualViewport = { height: 844, width: 390, offsetTop: 0, addEventListener() {} };
    if (before) before(w);
    w.eval(B);
    return { d, w, errors };
  }
  function sse(blocks) { return blocks.map(b => (b.id ? "id: " + b.id + "\n" : "") + "event: " + b.event + "\ndata: " + JSON.stringify(b.data) + "\n\n").join(""); }
  function fakeG(tag) {
    const ops = [];
    return new Proxy({ tag }, { get(t, k) { if (k === "ops") return ops; if (k in t) return t[k]; return (...a) => { ops.push([k].concat(a.map(x => x && x.tag ? x.tag : typeof x === "number" ? Math.round(x * 100) / 100 : x))); }; },
      set(t, k, v) { ops.push(["set", k, v]); return true; } });
  }
  async function hostPage(W) {
    let opened = 0;
    const { w, errors } = dom((url, o) => {
      if (/\/events/.test(url)) return opened++ ? { status: 404, body: {} } : { status: 200, text: sse([{ event: "hello", id: 1, data: { live: S1, you: HOST, resumed: false, host_id: HOST, mine: true, can_comment: true, can_tip: false, muted: false, comments: [], product: null } }]) };
      if (/\/api\/live\/[^/]+\/comments$/.test(url) && o.method === "POST") return R.postComment(W.deps, W.hub, HOST, S1, JSON.parse(o.body));
      return { status: 200, body: {} };
    });
    const S = w.BFLive.state();
    // the Go live sheet as goLive leaves it (the camera's preview, the title, the audience, Go live); then Go live is tapped
    const dim = w.document.createElement("div"), sh = w.document.createElement("div"); sh.className = "bflv-sheet";
    sh.innerHTML = '<div class="bflv-prev"><video id="bflvPrev" muted playsinline></video></div><input id="bflvTitle" value="Reading chapter 3"><p id="bflvMsg"></p><button type="button" data-lvaud="public" aria-pressed="true">Everyone</button><button type="button" data-lv="start">Go live</button>';
    w.document.body.appendChild(dim); w.document.body.appendChild(sh); S.sheet = [dim, sh];
    const h = new w.BFLive.Host({}); h.stream = {}; h.video = sh.querySelector("#bflvPrev");
    h.start = async () => { h.live = true; h.id = S1; h.p0 = w.performance.now(); return { ok: true, body: { id: S1 } }; };
    h.stageOn = function () {};
    S.host = h;
    sh.querySelector('[data-lv="start"]').click();
    await settle(30); await wait(250); await settle(20);
    return { w, errors, S, h, root: w.document.getElementById("bflv") };
  }

  /* ── P ── */
  console.log("\n══ P. the host's LIVE pill ══");
  const W = world();
  const v2 = await stream(W, V2, S1).open(), v3 = await stream(W, V3, S1).open();
  const { w, errors, S, h, root } = await hostPage(W);
  {
    const pill = root.querySelector("#bflvLpill"), bar = root.querySelector(".bflv-bar"), stage = root.querySelector("#bflvStage");
    const parts = pill ? Array.prototype.map.call(pill.children, e => e.className) : [];
    // PIFX 2026-12-21 (Part G, spec-06, allow-list e): the top bar replaces the LIVE pill. At the top left the host's photo, name, the
    // red dot, LIVE and the time (00:00 at the start); at the right the viewers (eye and count), Guests, and End, which asks first.
    // checkLiveTopBar proves the rest. BEFORE: one pill of dot, LIVE, time, divider, eye and count, and End live at the top right
    const r1 = root.querySelector(".bflv-tbr1"), rbtn = r1 ? Array.prototype.filter.call(r1.children, e => e.tagName === "BUTTON").map(e => e.getAttribute("data-lv")) : [];
    check("P1. the top bar: at the left the host's photo, name, red dot, LIVE and the time (00:00 at the start); at the right Viewers (eye and count 0), Guests and End",
      pill && bar && bar.contains(pill) && r1 && r1.firstElementChild === pill && pill.querySelector(".bflv-tbav") && pill.querySelector(".bflv-tbn b") && pill.querySelector(".bflv-ldot") &&
      /LIVE/.test(pill.querySelector(".bflv-tbl").textContent) && /^\d\d:\d\d$/.test(pill.querySelector("#bflvClock").textContent) &&
      root.querySelector('[data-lv="viewers"] svg') && root.querySelector("#bflvEye").textContent === "0" &&
      J(rbtn) === J(["viewers", "g-sheet", "endask"]) && !root.querySelector(".bflv-tag") && !root.querySelector('[data-lv="endlive"]'), pill ? pill.outerHTML.slice(0, 500) + " " + J(rbtn) : "no pill");
    const lp = rule(".bflv-lpill");
    check("P2. the pill's look: 30 px, #0F2A3A, 1 px #22D3EE border, radius 15; the dot #E11D48 with a soft red ring; LIVE white 800 with letter spacing; the time #22D3EE; a 1 px divider; the count #E6EAF5",
      /height:30px/.test(lp) && /background:#0F2A3A/.test(lp) && /border:1px solid var\(--bf-accent-a, #22D3EE\)/.test(lp) && /border-radius:15px/.test(lp) &&
      /background:#E11D48;box-shadow:0 0 0 3px rgba\(225,29,72,\.3\)/.test(rule(".bflv-ldot")) && /font-weight:800;letter-spacing:1\.2px;color:#fff/.test(rule(".bflv-lword")) &&
      /color:var\(--bf-accent-a, #22D3EE\)/.test(rule(".bflv-ltime")) && /width:1px;height:14px/.test(rule(".bflv-ldiv")) && /color:#E6EAF5/.test(rule(".bflv-lview")), J([lp, rule(".bflv-ldot")]));
    check("P3. the pill has its own layer above the camera video and the redrawing canvas (the bar z-index 3, outside the stage) and uses the app's font (inherit; no Inter in it)",
      /;z-index:3$/.test(rule(".bflv-bar")) && !stage.contains(pill) && /font-family:inherit/.test(lp) && !/Inter/.test([lp, rule(".bflv-ldot"), rule(".bflv-lword"), rule(".bflv-ltime"), rule(".bflv-lview")].join("")),
      J(rule(".bflv-bar")));
    const F = w.BFLive;
    check("P4. the time reads mm:ss, then h:mm:ss past an hour", F.pillClock(0) === "00:00" && F.pillClock(59.9) === "00:59" && F.pillClock(192) === "03:12" && F.pillClock(3599) === "59:59" && F.pillClock(3725) === "1:02:05" && F.pillClock(36000) === "10:00:00",
      J([F.pillClock(192), F.pillClock(3725)]));
    h.p0 = w.performance.now() - 65000; await wait(650);
    const t1 = root.querySelector("#bflvClock").textContent;
    h.p0 = w.performance.now() - 3725000; await wait(650);
    const t2 = root.querySelector("#bflvClock").textContent;
    check("P5. the time counts up while live (65 s: 01:05; 1 h 2 min 5 s: 1:02:05)", t1 === "01:05" && t2 === "1:02:05", J([t1, t2]));
    S.cm.room.on("watching", { watching: 18 }); const c18 = root.querySelector("#bflvEye").textContent;
    h.o.onWatching(19); const c19 = root.querySelector("#bflvEye").textContent;
    S.cm.room.on("watching", { watching: 2 }); const c2 = root.querySelector("#bflvEye").textContent;
    check("P6. the viewer count follows viewers joining and leaving (the stream's watching count and the heartbeat's)", c18 === "18" && c19 === "19" && c2 === "2", J([c18, c19, c2]));
    // nothing of the pill in the stream: the composite frame draws no text and no pill colour, the same with the pill's time changing
    h.video = { tag: "camera", videoWidth: 1280, videoHeight: 720, readyState: 4 }; h.stage = { clientWidth: 390, clientHeight: 844 }; h.cv = { width: 720, height: 1280, tag: "frame" }; h.cg = fakeG("frame");
    const draw = () => { h.cg.ops.length = 0; h.compose(); return J(h.cg.ops); };
    const d1 = draw(); h.p0 = w.performance.now() - 10000; await wait(600); const d2 = draw();
    check("P7. nothing of the pill is ever drawn into the stream: the frame has no text and none of the pill's colours, and it is the same while the pill's time changes",
      d1.length > 10 && d1 === d2 && !/fillText|strokeText|#0F2A3A|#E11D48|#22D3EE/i.test(d1), d1.slice(0, 300));
    check("P8. the viewer's red LIVE badge: the app's font (inherit), its size, colours and weight unchanged",
      rule(".bflv-tag") === "display:inline-block;font:800 11px/1.2 Inter,sans-serif;letter-spacing:1px;background:#E11D48;color:#fff;padding:3px 7px;border-radius:6px;white-space:nowrap;font-family:inherit", rule(".bflv-tag"));
  }

  /* ── C ── */
  console.log("\n══ C. the host's chat ══");
  {
    const box = root.querySelector("#bflvCbox"), bar = root.querySelector("#bflvCbar"), send = root.querySelector('[data-lv="send"]'), tb = root.querySelector(".bflv-tbtn");
    check("C1. LCHost: a \"Say something...\" box once the stream says hello, Send hidden until typing",
      vis(bar) && vis(box) && box.getAttribute("placeholder") === "Say something..." && box.getAttribute("maxlength") === "150" && !vis(send), bar ? bar.outerHTML.slice(0, 300) : "no box");
    const br = rule("#bflv .bflv-cbar.is-host"), tr = rule(".bflv-tbtn"), tround = rule(".bflv-tround");
    const boxRight = px(br, "right"), toolsSpan = px(tr, "right") + px(tround, "width"), boxBottom = px(br, "bottom"), boxTop = boxBottom + px(br, "height");
    check("C2. the box at the bottom left (left 12, 44 px, bottom 33 with the safe area, beside Tools at 30) with its right edge clear of the Tools button (76 >= 64 + 8) at every width",
      px(br, "left") === 12 && boxRight >= toolsSpan + 8 && boxBottom === 33 && Math.abs(boxBottom - px(tr, "bottom")) <= 4 && /bottom:calc\(33px \+ env\(safe-area-inset-bottom, 0px\)\)/.test(br) && px(br, "height") === 44,
      J([br, boxRight, toolsSpan]));
    const cmB = px(rule(".bflv-cmts.is-host"), "bottom"), card = rule(".bflv-prod.is-host"), cardB = px(card, "bottom"), cardTop = cardB + px(card, "height"), cmProd = px(rule("#bflv.has-prod .bflv-cmts.is-host"), "bottom");
    const toolsTop = px(tr, "bottom") + px(tround, "height") + 3 + 15;
    check("C3. nothing overlaps: the comments sit above the box; with a pinned product the card sits above the box and Tools, and the comments above the card",
      cmB >= boxTop + 8 && cardB >= boxTop && cardB >= toolsTop && cmProd >= cardTop, J([cmB, boxTop, cardB, toolsTop, cmProd, cardTop]));

    // typing: the keyboard is 290 px (the visual viewport 554 of 844)
    root.querySelector("#bflvTools").click(); await settle(2);
    const popOpen = vis(root.querySelector("#bflvTpop"));
    w.visualViewport.height = 554;
    // NAMED (Dec 9 2026, LC STEP 7): every time the box is hidden while it has the focus. On a phone (Chrome) hiding the focused box takes
    // the focus away, so the keyboard never opens; jsdom keeps the focus, so it is counted here instead (C5b).
    const hiddenFocused = [];
    { const hd = Object.getOwnPropertyDescriptor(w.HTMLElement.prototype, "hidden");
      Object.defineProperty(box, "hidden", { configurable: true, get() { return hd.get.call(this); },
        set(v) { if (v && w.document.activeElement === this) hiddenFocused.push(new Error().stack.split("\n")[2].trim()); hd.set.call(this, v); } }); }
    box.focus(); await settle(4);
    const kb = { bar: bar.style.bottom, cm: root.querySelector("#bflvCmts").style.bottom };
    const tbHidden = w.getComputedStyle(tb).display === "none";
    check("C4. LCType: tapping the box lifts it 10 px above the keyboard (the visual viewport: bottom 300 px over a 290 px keyboard) with the comments above it (356 px)",
      kb.bar === "300px" && kb.cm === "356px", J(kb));
    check("C5. while typing the box widens (right 12) with a cyan edge and a cyan Send inside it; Tools and its pop-up hide",
      root.classList.contains("is-typing") && bar.classList.contains("is-typing") && vis(send) && tbHidden && popOpen && !vis(root.querySelector("#bflvTpop")) &&
      /right:12px;border-color:var\(--bf-accent-a, #22D3EE\)/.test(rule("#bflv .bflv-cbar.is-host.is-typing")) && /background:var\(--bf-accent-a, #22D3EE\)/.test(rule(".bflv-send")) && /#bflv\.is-typing \.bflv-tbtn\{display:none\}/.test(css),
      J([root.className, tbHidden, popOpen]));
    check("C5b. tapping the box never hides it while it has the focus (on a phone that takes the focus away and the keyboard never opens; found by STEP 7 in real Chromium)",
      hiddenFocused.length === 0 && w.document.activeElement === box, J(hiddenFocused));
    // Send
    box.value = "Welcome everyone, chapter 3 in a minute";
    send.dispatchEvent(new w.MouseEvent("pointerdown", { bubbles: true, cancelable: true })); send.click(); await settle(20);
    const post = w.calls.filter(c => c[0] === "POST" && /\/api\/live\/[^/]+\/comments$/.test(c[1]));
    const last = () => { const l = root.querySelectorAll("#bflvCmts .bflv-c"); return l[l.length - 1]; };
    const mine1 = last();
    check("C6. Send posts it by the same comment route as everyone ({ text } only, no host flag) and the box empties and stays ready (focused, typing)",
      post.length === 1 && J(Object.keys(post[0][2])) === J(["text"]) && post[0][2].text === "Welcome everyone, chapter 3 in a minute" && box.value === "" && w.document.activeElement === box && root.classList.contains("is-typing"),
      J([post, box.value, w.document.activeElement && w.document.activeElement.id]));
    check("C7. LCSent: the host's message shows in the navy bubble with a cyan Host tag before the name and the name in cyan",
      mine1 && mine1.classList.contains("is-host") && mine1.querySelector(".bflv-htag").textContent === "Host" && mine1.querySelector("b").textContent === "Black Sun Circle" &&
      mine1.firstElementChild.className === "bflv-htag" && /background:rgba\(15,42,58,\.85\)/.test(rule(".bflv-c.is-host")) && /color:var\(--bf-accent-a, #22D3EE\)/.test(rule(".bflv-c.is-host b")),
      mine1 ? mine1.outerHTML : "none");
    // tapping outside closes the keyboard; Tools comes back
    root.querySelector("#bflvStage").dispatchEvent(new w.MouseEvent("pointerdown", { bubbles: true, cancelable: true })); await wait(220); await settle(4);
    check("C8. tapping outside closes the keyboard: the box back in its place (LCHost), Tools showing again", !root.classList.contains("is-typing") && w.document.activeElement !== box && bar.style.bottom === "" && w.getComputedStyle(tb).display !== "none",
      J([root.className, bar.style.bottom]));

    // a viewer's comment (its page sent host flags: the server ignores them) and the host's menu on it
    W.tick(1100);
    const fake = await say(W, V1, "Where can I get a signed copy?", { host: true, is_host: true, user: { id: HOST, name: "Black Sun Circle" } });
    S.cm.room.on("comment", fake.body.comment.data, fake.body.comment.id); await settle(2);
    const vc = last();
    check("C9. a viewer whose page sends any host flag still shows as a normal viewer (the server's mark: host false), exactly as viewer comments look today",
      fake.status === 201 && fake.body.comment.data.host === false && vc.className === "bflv-c" && vc.innerHTML === "<b>Maya Clay</b>&nbsp; Where can I get a signed copy?", vc.outerHTML);
    vc.click(); await settle(4);
    const items = Array.prototype.map.call(w.document.querySelectorAll(".bflv-sheet [data-lvm]"), b => [b.textContent, b.classList.contains("is-cyan") ? "cyan" : b.classList.contains("is-red") ? "red" : ""]);
    check("C10. LCMenu: tapping a viewer's comment opens the host's menu with Reply first (cyan), then Delete comment, Mute this person, Report",
      J(items) === J([["Reply", "cyan"], ["Delete comment", "red"], ["Mute this person", ""], ["Report", "red"]]) && /color:var\(--bf-accent-a, #22D3EE\)/.test(rule(".bflv-mi.is-cyan")), J(items));
    w.document.querySelector('.bflv-sheet [data-lvm="reply"]').click(); await settle(4);
    const rp = root.querySelector("#bflvReply");
    const r1 = { sheet: !!S.sheet, value: box.value, focus: w.document.activeElement === box, label: vis(rp) ? rp.textContent : null, x: !!rp.querySelector('[data-lv="replyx"]'), rpB: rp.style.bottom, cmB: root.querySelector("#bflvCmts").style.bottom, bar: bar.style.bottom };
    check("C11. LCReply: Reply opens the keyboard with \"Replying to Maya Clay\" and an x above the box, and fills in \"@Maya Clay \" (the host types the rest); the line 60 px above the keyboard, the comments 102",
      !r1.sheet && r1.value === "@Maya Clay " && r1.focus && r1.label === "Replying to Maya Clayx" && r1.x && r1.rpB === "350px" && r1.cmB === "392px" && r1.bar === "300px", J(r1));
    const x = rp.querySelector('[data-lv="replyx"]');
    x.dispatchEvent(new w.MouseEvent("pointerdown", { bubbles: true, cancelable: true })); x.click(); await settle(4);
    check("C12. x cancels the reply: the line goes, the @Maya Clay it filled in goes, the keyboard stays", !vis(rp) && box.value === "" && S.cm.reply === null && w.document.activeElement === box, J([rp.hidden, box.value, S.cm.reply]));
    // Reply again and send
    vc.click(); await settle(4); w.document.querySelector('.bflv-sheet [data-lvm="reply"]').click(); await settle(4);
    box.value += "signed copies on BlackSunCircle.com"; W.tick(1100);
    send.click(); await settle(20);
    const mine2 = last();
    check("C13. the reply is sent as \"@Maya Clay signed copies on BlackSunCircle.com\"; @Maya Clay shows in cyan at the start; the reply line closes",
      mine2 && mine2.classList.contains("is-host") && mine2.querySelector(".bflv-at") && mine2.querySelector(".bflv-at").textContent === "@Maya Clay" &&
      mine2.textContent === "HostBlack Sun Circle\u00a0 @Maya Clay signed copies on BlackSunCircle.com" && !vis(rp) && S.cm.reply === null && /color:var\(--bf-accent-a, #22D3EE\);font-weight:700/.test(rule(".bflv-at")),
      mine2 ? mine2.outerHTML : "none");
    mine2.click(); await settle(4);
    const own = Array.prototype.map.call(w.document.querySelectorAll(".bflv-sheet [data-lvm]"), b => b.textContent);
    check("C14. tapping the host's own comment shows Delete comment only (no Reply, Mute or Report)", J(own) === J(["Delete comment"]), J(own));
    w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })); await settle(2);

    /* ── L. LCB (Dec 10 2026): Send and the reply chip as the boards, the two-line box with a cyan @name, Enter, paste ── */
    console.log("\n══ L. LCB: Send, the reply chip, the two-line box ══");
    const num = (r, p) => px(r, p);
    const sr = rule("#bflv .bflv-cbar.is-host .bflv-send"), sa = rule("#bflv .bflv-cbar.is-host .bflv-send::after");
    check("L1. Send looks like LCType's slim pill: 34 px tall inside the 44 px bar, the phone's 44 px minimum undone for it alone (min-height:0)",
      num(sr, "height") === 34 && /(?:^|;)min-height:0(?:;|$)/.test(sr) && px(rule("#bflv .bflv-cbar.is-host"), "height") === 44, sr);
    check("L2. Send's tap area is still 44 px tall: an invisible ::after, 44 px, centred on it (the Send button itself holds it, position relative)",
      /content:\\"\\"/.test(sa) && /position:absolute/.test(sa) && num(sa, "height") >= 44 && num(sa, "margin-top") === -num(sa, "height") / 2 && /(?:^|;)position:relative/.test(sr), sa);
    const cr = rule(".bflv-reply"), xr = rule(".bflv-rx"), xa = rule(".bflv-rx::after");
    check("L3. \"Replying to <name> x\" is LCReply's small chip: 24 px tall, its x 24 px with the phone's 44 px minimum undone (min-height:0), the chip no longer clipping",
      num(cr, "height") === 24 && num(xr, "height") <= 24 && /(?:^|;)min-height:0(?:;|$)/.test(xr) && !/overflow:hidden/.test(cr) && /overflow:hidden;text-overflow:ellipsis/.test(rule(".bflv-reply > span")), J([cr, xr]));
    check("L4. the x's tap area is still 44 x 44 (an invisible ::after on the x, standing on the chip's foot)",
      num(xa, "width") >= 44 && num(xa, "height") >= 44 && /position:absolute/.test(xa) && num(xa, "bottom") === -4 && /(?:^|;)position:relative/.test(xr), xa);
    // the chip's place while replying, from C11 (the keyboard 290 px): its foot over the box's top, its top under the comments
    const chipB = parseFloat(r1.rpB), chipTop = chipB + num(cr, "height"), barTop = parseFloat(r1.bar) + 44, cmsB = parseFloat(r1.cmB);
    check("L5. the chip never touches: 6 px over the box (and its x's tap area clear of it too) and 18 px under the last comment",
      chipB - barTop >= 4 && chipB + num(xa, "bottom") - barTop >= 0 && cmsB - chipTop >= 8 && cmsB >= chipB + num(xa, "bottom") + num(xa, "height"), J({ chipB, chipTop, barTop, cmsB }));
    // two lines: jsdom has no layout, so the mirror's height (the text's lines in the box's own font) is played: 20 px a line
    const mir = root.querySelector("#bflvCmir");
    Object.defineProperty(mir, "offsetHeight", { configurable: true, get() { return box.value.length > 34 ? 40 : 20; } });
    Object.defineProperty(bar, "offsetHeight", { configurable: true, get() { return bar.classList.contains("is-two") ? 46 : 44; } });
    const inp = () => box.dispatchEvent(new w.Event("input", { bubbles: true }));
    vc.click(); await settle(4); w.document.querySelector('.bflv-sheet [data-lvm="reply"]').click(); await settle(4);
    const short = { h: box.style.height, two: bar.classList.contains("is-two") };
    box.value += "signed copies are on BlackSunCircle.com"; inp(); await settle(2);
    const long = { tag: box.tagName, h: box.style.height, pad: box.style.paddingTop, two: bar.classList.contains("is-two"), mirH: mir.style.height, rpB: root.querySelector("#bflvReply").style.bottom, cmB: root.querySelector("#bflvCmts").style.bottom };
    check("L6. the box wraps: a textarea, one line (42 px) for short text, two lines (40 px of text, the bar 46) for longer text, then it scrolls; the chip and the comments move up with the bar (352, 394)",
      long.tag === "TEXTAREA" && short.h === "42px" && !short.two && long.h === "40px" && long.pad === "0px" && long.two && long.mirH === "40px" && long.rpB === "352px" && long.cmB === "394px" &&
      /white-space:pre-wrap/.test(rule("#bflv .bflv-cbar.is-host textarea.bflv-cbox")) && /overflow-y:auto/.test(rule("#bflv .bflv-cbar.is-host textarea.bflv-cbox")), J([short, long]));
    const at = mir.querySelector(".bflv-at");
    check("L7. a leading @name shows in cyan inside the box while typing: the mirror behind the box's transparent text holds \"@Maya Clay\" in a cyan span, then the rest, in the box's own weight",
      !!at && at.textContent === "@Maya Clay" && mir.textContent === box.value && /color:var\(--bf-accent-a, #22D3EE\);font-weight:inherit/.test(rule("#bflv .bflv-cmir .bflv-at")) &&
      /color:transparent;-webkit-text-fill-color:transparent/.test(rule("#bflv .bflv-cbar.is-host.is-typing textarea.bflv-cbox")) && /visibility:visible/.test(rule("#bflv .bflv-cbar.is-host.is-typing .bflv-cmir")) && /visibility:hidden/.test(rule("#bflv .bflv-cmir")),
      mir.innerHTML);
    // Enter sends (the reply)
    const nPost = () => w.calls.filter(c => c[0] === "POST" && /\/api\/live\/[^/]+\/comments$/.test(c[1])).length;
    const before = nPost(); W.tick(1100);
    box.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true })); await settle(20);
    const sentE = w.calls.filter(c => c[0] === "POST").pop();
    check("L8. Enter sends (no new line): the reply goes by the comment route and the box empties, back to one line",
      nPost() === before + 1 && sentE[2].text === "@Maya Clay signed copies are on BlackSunCircle.com" && box.value === "" && box.style.height === "42px" && !bar.classList.contains("is-two"), J([sentE && sentE[2], box.value, box.style.height]));
    // paste: plain, one line, within 150
    const paste = (plain, html) => { const ev = new w.Event("paste", { bubbles: true, cancelable: true }); Object.defineProperty(ev, "clipboardData", { value: { getData: t => t === "text/plain" ? plain : t === "text/html" ? html : "" } }); box.dispatchEvent(ev); return ev.defaultPrevented; };
    box.value = "Read "; box.setSelectionRange(5, 5);
    const pv = paste("chapter 3\r\ntonight\tthen Q and A", "<b>chapter 3</b><br>tonight");
    const p1 = box.value;
    box.value = ""; paste("x".repeat(200), ""); const p2 = box.value.length;
    check("L9. pasted text is plain: no formatting, its line breaks and tabs become spaces, and it is cut to the same 150 limit",
      pv && p1 === "Read chapter 3 tonight then Q and A" && p2 === 150 && box.getAttribute("maxlength") === "150", J([p1, p2]));
    box.value = ""; inp();
    // closed: one line again, "Say something..." (LCHost)
    root.querySelector("#bflvStage").dispatchEvent(new w.MouseEvent("pointerdown", { bubbles: true, cancelable: true })); await wait(220); await settle(4);
    check("L10. closed, it is LCHost's one-line \"Say something...\" box again (42 px, no wrapping), and it was never hidden while it had the focus (C5b still holds)",
      !bar.classList.contains("is-typing") && !bar.classList.contains("is-two") && box.style.height === "42px" && box.getAttribute("placeholder") === "Say something..." &&
      /white-space:nowrap;overflow:hidden/.test(rule("#bflv .bflv-cbar.is-host:not(.is-typing) textarea.bflv-cbox")) && hiddenFocused.length === 0, J([bar.className, box.style.height, hiddenFocused]));
    check("C15. no page error on the host's screen", errors.filter(e => !/getContext|navigation|Not implemented/.test(e)).length === 0, J(errors));
  }
  /* LCViewer: a viewer's page with the events the real server sent to that viewer */
  {
    ticks(W, S1, 8);
    const evs = v2.events();
    const { w: vw, errors: ve } = dom((url) => {
      if (/\/events/.test(url)) return vw.__served++ ? { status: 404, body: {} } : { status: 200, text: v2.text() };
      if (/\/api\/live\/[^/]+$/.test(url)) return { status: 200, body: { id: S1, title: "Reading chapter 3", audience: "public", state: "live", piece_ms: 1000, t0: Date.now() - 5000, last: null, ended_by: null, watching: 3, server_now: Date.now(), host: { id: HOST, name: "Black Sun Circle" }, following: true, mine: false } };
      if (/\/links\?/.test(url)) return { status: 200, body: { urls: {}, from: 0, count: 60 } };
      return { status: 200, body: {} };
    }, x => { x.__served = 0; });
    await vw.BFLive.watch(S1); await settle(30);
    const list = Array.prototype.map.call(vw.document.querySelectorAll("#bflvCmts .bflv-c"), e => [e.className, e.textContent, e.querySelector(".bflv-htag") ? 1 : 0, e.querySelector(".bflv-at") ? e.querySelector(".bflv-at").textContent : null]);
    check("C16. LCViewer: every viewer sees the host's messages with the Host tag (the name and @name in cyan); the viewer's comment (sent with host flags) is a normal comment",
      J(list) === J([["bflv-c is-host", "HostBlack Sun Circle\u00a0 Welcome everyone, chapter 3 in a minute", 1, null], ["bflv-c", "Maya Clay\u00a0 Where can I get a signed copy?", 0, null],
        ["bflv-c is-host", "HostBlack Sun Circle\u00a0 @Maya Clay signed copies on BlackSunCircle.com", 1, "@Maya Clay"],
        // NAMED (Dec 10 2026, LCB): + the reply L8 sent with Enter. BEFORE the list ended above and the count was 3.
        ["bflv-c is-host", "HostBlack Sun Circle\u00a0 @Maya Clay signed copies are on BlackSunCircle.com", 1, "@Maya Clay"]]) && evs.filter(e => e.type === "comment").length === 4, J(list));
    check("C17. no page error on the viewer's screen", ve.filter(e => !/getContext|navigation|Not implemented/.test(e)).length === 0, J(ve));
    vw.close();
  }
  w.close();

  /* ── S ── */
  console.log("\n══ S. the server ══");
  {
    const X = world();
    const a = await stream(X, V2, S1).open();
    const hs = await say(X, HOST, "Hello from the host"); X.tick(1100);
    const vs = await say(X, V1, "I'm the host", { host: true, is_host: true, hostId: V1 });
    ticks(X, S1, 2);
    const got = a.comments().map(e => [e.data.text, e.data.host]);
    const row = X.db.t.live_comments.find(x => x.text === "I'm the host");
    check("S1. the Host mark is decided by the server: the live's host's comment is host true; a viewer sending any host flag is host false, for everyone, and nothing of it is stored",
      hs.status === 201 && hs.body.comment.data.host === true && vs.status === 201 && vs.body.comment.data.host === false && J(got) === J([["Hello from the host", true], ["I'm the host", false]]) &&
      J(Object.keys(row).sort()) === J(["amount", "created_at", "id", "kind", "stream_id", "text", "user_id"].filter(k => k in row).sort()) && !("host" in row) && !("is_host" in row), J([got, row]));
  }
  {
    // a flood: 20 viewers comment every round (100 comments) while the host sends 5 messages; the viewers get at most 4 a second, every host message at once
    const X = world();
    const a = await stream(X, V2, S1).open(), b = await stream(X, V3, S1).open();
    const at = [];
    for (let round = 0; round < 5; round++) {
      for (const p of BURST) await say(X, p, "flood " + round + " " + p.slice(-3));
      const hr = await say(X, HOST, "host message " + round);
      ticks(X, S1, 1);
      at.push([hr.status, a.comments().some(e => e.data.text === "host message " + round), b.comments().some(e => e.data.text === "host message " + round)]);
      X.tick(850);
    }
    ticks(X, S1, 4);
    const hostA = a.comments().filter(e => e.data.host).length, hostB = b.comments().filter(e => e.data.host).length;
    const normalA = a.comments().filter(e => !e.data.host).length;
    const p = await R.poll(X.deps, X.hub, V3, S1, String(X.hub.rooms.get(S1).ring[0].id - 1));
    check("S2. a flood of viewer comments over the 4-a-second cap: every host message reaches both viewers in the very next batch (none dropped, none waiting behind the queue), while the viewers' comments are capped",
      at.every(x => x[0] === 201 && x[1] && x[2]) && hostA === 5 && hostB === 5 && normalA < 100 && normalA <= 4 * 6 + 2, J({ at, hostA, hostB, normalA }));
    check("S3. the polling path too: the host's messages always come through (never counted in the 12 a poll)", p.body.events.filter(e => e.type === "comment" && e.data.host).length === 5, J(p.body.events.length));
  }
  {
    // the ordinary per-person limit (1 a second, 5 per 10 seconds), the same for the host as for a viewer, on a busy live
    const X = world();
    const seq = async who => { const out = []; for (let i = 0; i < 6; i++) { for (let k = 0; k < 4; k++) await say(X, BURST[(i * 4 + k) % 20], "busy " + i + k); out.push((await say(X, who, "pace " + i)).status); X.tick(1050); } return out; };
    const hostRun = await seq(HOST);
    X.tick(20000);
    const viewerRun = await seq(V1);
    X.tick(20000);
    const fast = [(await say(X, HOST, "one")).status, (await say(X, HOST, "two")).status];
    const slowWords = await (async () => { X.tick(0); return say(X, HOST, "three"); })();
    check("S4. the host is never refused with \"Slow down a little\" while under the ordinary per-person limit: 5 a second apart on a busy live all go; the 6th inside 10 seconds and a 2nd inside 1 second are refused, exactly as a viewer's",
      J(hostRun) === J([201, 201, 201, 201, 201, 429]) && J(viewerRun) === J(hostRun) && J(fast) === J([201, 429]) && slowWords.body.error === "Slow down a little", J({ hostRun, viewerRun, fast }));
  }
  {
    const X = world();
    const long = await say(X, HOST, "x".repeat(151)); X.tick(1100);
    const ok150 = await say(X, HOST, "y".repeat(150)); X.tick(1100);
    const adult = await say(X, HOST, "watch porn here");
    check("S5. the host's messages have the same length limit (150) and the same content filter as everyone's", long.status === 400 && long.body.reason === "too_long" && ok150.status === 201 && adult.status === 400 && adult.body.reason === "adult",
      J([long.body, ok150.status, adult.body]));
  }
  {
    const X = world();
    await stream(X, V2, S1).open();
    await say(X, HOST, "thanks for coming"); X.tick(1100); await say(X, V1, "bye"); X.tick(1100); await say(X, HOST, "@Maya Clay bye");
    const before = X.db.t.live_comments.filter(x => x.stream_id === S1).map(x => x.user_id === HOST ? "host" : "viewer");
    const e = await L.end(X.deps, HOST, S1, {});
    const after = X.db.t.live_comments.filter(x => x.stream_id === S1).length;
    const read = await X.db.client.from("live_comments").select("id").eq("stream_id", S1);
    check("S6. End live deletes the host's messages with everyone's (read back: none left)", J(before) === J(["host", "viewer", "host"]) && after === 0 && (read.data || []).length === 0, J([before, e.status, after]));
  }
  finish();
})().catch(e => { console.error(e); check("the check ran to the end", false, e && e.stack); finish(); });
