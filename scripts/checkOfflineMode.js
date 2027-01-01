"use strict";
// LANG 2026-12-26: sw.js SHELL_REV "la1" (the app's languages). BEFORE: "sl1"
// MUSIC 2026-12-31: sw.js SHELL_REV "snd1" (music and sounds). BEFORE: "ft2"
// FT2 2026-12-31: sw.js SHELL_REV "ft2" (one support bag, the lit guest layout, the Executive Agent footer). BEFORE: "ft1"
// FT 2026-12-30: sw.js SHELL_REV "ft1" (the finishing touches). BEFORE: "fix2"
// FIX2 2026-12-29: sw.js SHELL_REV "fix2" (the owner's eight items). BEFORE: "fix1"
// FIX1 2026-12-28: sw.js SHELL_REV "fix1" (Back and a tap outside close every sheet, and the fixes with them). BEFORE: "bg2"
// BAGF 2026-12-28: sw.js SHELL_REV "bg2" (the support bag on a Live reacts only to confirmed USD). BEFORE: "bg1"
// BAG 2026-12-28: sw.js SHELL_REV "bg1" (the support bag on a Live, real USD only). BEFORE: "gf1"
// GIFT 2026-12-28: sw.js SHELL_REV "gf1" (live gifts). BEFORE: "lf1"
// LANGF 2026-12-27: sw.js SHELL_REV "lf1" (the last of the app's own words). BEFORE: "la1"
// SL 2026-12-26: sw.js SHELL_REV "sl1" (Signal Lift on your own posts and in Settings). BEFORE: "pol1"
// POL 2026-12-25: sw.js SHELL_REV "pol1" (the loading screen, the header photo, the theme, the profile's Side look, the help card). BEFORE: "snh1"
/* ══════════════════════════════════════════════════════════════════════════
   checkOfflineMode — offline mode: the app shell, the opt-in saved copy, and
   what a page does with no connection.

   Frontend "Offline mode: open your saved copy without a connection, nothing
   sent until you're back" added sw.js's app shell, scripts/bf-offline.js (the
   saved copy, the banner and the locked controls), the setting on Settings
   and Your data, and the deletion of the copy on every sign-out path. The
   backend's lib/yourData.js describes the copy (DEVICE_COPY) on the Your data
   page. This reads the frontend checkout beside this repo.

   WHAT THIS PROVES
     I.   sw.js, run in a vm with a stubbed cache and network: it caches only
          the app pages and static files it lists, never /api, another origin,
          a write, or the sign-in and billing pages; the cache is named by the
          build, which netlify.toml sets to the commit, and an older cache is
          deleted on activate; offline, a listed page comes from the cache and
          an unlisted one gets the needs-a-connection page; nothing is queued.
     II.  bf-offline.js, run in jsdom with a stubbed fetch and IndexedDB: the
          copy is written only when the setting is on, holds no token or
          payment data, never holds the export or a write, stays under its
          limits, and is deleted at once when the setting is turned off.
     III. Offline: with a copy, the data and the banner show and every write
          button is disabled (also ones drawn or re-enabled later), a form
          cannot submit, and a write is refused, never queued; without a copy,
          the page says plainly it needs a connection; a 401 or a 402 is never
          treated as offline; back online, the page reloads.
     IV.  Every sign-out path clears every per-member key, the Termaximus
          insight cache and the offline copy, through bf-session.js's one
          clearDevice: dashboard.html and settings.html's Sign Out,
          bf-session.js's end of a session, the account delete on
          your-data.html, and app.html opened with no session. Every storage
          key in the frontend is either on that list or kept for a reason.
     V.   Honest copy: lib/yourData.js's DEVICE_COPY says what bf-offline.js
          does, word for word; your-data.html shows it and works offline from
          its copy; the setting is on Settings (Account); the guide has its tip.

   MUTATE=<name> edits a frontend file IN MEMORY. MUTATE=all runs each in its
   own process and passes only if every one fails at least one check. A
   mutation whose search text does not match exactly once is an ERROR, never
   counted as caught. BIZFORCE_FRONTEND_DIR overrides the frontend location.
   ══════════════════════════════════════════════════════════════════════════ */

const fs = require("fs"), vm = require("vm"), path = require("path"), net = require("net"), dns = require("dns");
const s = require("./_shared");

const NETWORK = [];
net.Socket.prototype.connect = function () { NETWORK.push("socket"); throw new Error("checkOfflineMode: no network"); };
dns.lookup = function (host) { NETWORK.push("dns " + host); throw new Error("checkOfflineMode: no network"); };

const REPO = path.join(__dirname, "..");
const FRONTEND = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
const MUTATE = process.env.MUTATE || "";

const SW = "sw.js", OFF = "scripts/bf-offline.js", SESSION = "scripts/bf-session.js", DASH = "dashboard.html", SETTINGS = "settings.html",
  YOURDATA = "your-data.html", APP = "app.html", GUIDE = "scripts/termaximus-guide.js", TOML = "netlify.toml", WALLET = "wallet.html";

const MUTATIONS = {
  // the worker caches /api
  "sw-caches-api": [[SW, "if (url.pathname === \"/api\" || url.pathname.indexOf(\"/api/\") === 0) return \"pass\";",
    "if (url.pathname === \"/api\" || url.pathname.indexOf(\"/api/\") === 0) return \"static\";"]],
  // the worker caches the sign-in page
  "sw-caches-login": [[SW, "var NEVER_PAGES = [\"app.html\", \"billing.html\", \"reset-password.html\", \"verify-email.html\"];",
    "var NEVER_PAGES = [\"billing.html\", \"reset-password.html\", \"verify-email.html\"];\nOFFLINE_PAGES.push(\"app.html\");"]],
  // NAMED (Nov 11 2026, polish): a script an offline page loads is left out of STATIC_FILES
  "static-file-missing": [[SW, "\"/scripts/bf-support.js\", \"/scripts/bf-tabs.js\", ", "\"/scripts/bf-support.js\", "]],
  // a deploy keeps the old cache
  "sw-keeps-old-cache": [[SW, "return n.indexOf(\"bf-shell-\") === 0 && n !== CACHE;", "return false;"]],
  // the copy is saved with the setting OFF
  "save-with-setting-off": [[OFF, "if (rule && enabled()) saveCopy(key, rule, response.clone());", "if (rule) saveCopy(key, rule, response.clone());"]],
  // the copy keeps Stripe keys
  "copy-keeps-stripe": [[OFF, "var SECRET_KEY = /token|secret|password|refresh|stripe|card|payment|billing|iban|api_?key/i;",
    "var SECRET_KEY = /token|secret|password|refresh|card|payment|billing|iban|api_?key/i;"]],
  // turning the setting off leaves the copy
  "off-keeps-copy": [[OFF, "    try { localStorage.removeItem(SETTING_KEY); } catch (e) { /* storage unavailable */ }\n    deleteCopy();\n",
    "    try { localStorage.removeItem(SETTING_KEY); } catch (e) { /* storage unavailable */ }\n"]],
  /* Sign-out does not clear, on each path.
     BEFORE (frontend c57bad5): each path removed bf_offline_copy and deleted the database inline, and each mutation removed those lines.
     AFTER: each path calls scripts/bf-session.js clearDevice(), and each mutation removes that call; two more break clearDevice itself. */
  "dashboard-signout-keeps-copy": [[DASH, "    window.BFSession.clearDevice();\n    window.location.replace(\"/app.html\"", "    window.location.replace(\"/app.html\""]],
  "settings-signout-keeps-copy": [[SETTINGS, "        window.BFSession.clearDevice();\n", ""]],
  "session-end-keeps-copy": [[SESSION, "    clearDevice();\n\n    /* THE REASON TRAVELS IN THE URL", "\n    /* THE REASON TRAVELS IN THE URL"]],
  "delete-keeps-copy": [[YOURDATA, "          if (window.BFSession) window.BFSession.clearDevice();\n", ""]],
  "app-keeps-copy": [[APP, "if (!localStorage.getItem(\"bf_token\") && window.BFSession) window.BFSession.clearDevice();", "if (false) window.BFSession.clearDevice();"]],
  // sign-out leaving bizforce_ai_mailbox
  "signout-leaves-mailbox": [[SESSION, "    \"bizforce_ai_mailbox\", \"bf_agent_memories\",\n", "    \"bf_agent_memories\",\n"]],
  /* NAMED BEFORE → AFTER (Oct 31 2026, the music player's three stages). BEFORE: the two anchors below were
     [\"bf_tmx_insight:\", \"bf_tmx_trail\"]. AFTER: the list ends with \"bf_music_live\", and each mutation keeps it. */
  /* NAMED BEFORE → AFTER (Nov 13 2026, S3). BEFORE: the anchors below ended with \"bf_music_live\". AFTER: the list ends with
     \"bf_card_pick\" (the card maker's picked card in this tab), and each mutation keeps it; card-pick-kept-at-signout drops it. */
  // the Termaximus insights cached for the tab survive sign-out
  "insight-cache-kept": [[SESSION, "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_music_live\", \"bf_card_pick\"];", "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_trail\", \"bf_music_live\", \"bf_card_pick\"];"]],
  // the Guide mode page trail survives sign-out
  "trail-kept-at-signout": [[SESSION, "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_music_live\", \"bf_card_pick\"];", "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_music_live\", \"bf_card_pick\"];"]],
  // the music player's session flag left at sign-out (Oct 31 2026)
  "music-live-kept-at-signout": [[SESSION, "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_music_live\", \"bf_card_pick\"];", "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_card_pick\"];"]],
  // the card maker's picked card left at sign-out (Nov 13 2026, S3)
  "card-pick-kept-at-signout": [[SESSION, "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_music_live\", \"bf_card_pick\"];", "  var PER_USER_SESSION_PREFIXES = [\"bf_tmx_insight:\", \"bf_tmx_trail\", \"bf_music_live\"];"]],
  // data-clear-only still runs the session guard (app.html would redirect to itself)
  "clear-only-runs-guard": [[SESSION, "  if (thisScript && thisScript.hasAttribute && thisScript.hasAttribute(\"data-clear-only\")) return;\n", ""]],
  // a write button left enabled offline
  "write-button-enabled-offline": [[OFF, "var WRITE_CONTROLS = \"button, input[type=submit], input[type=button], input[type=image], input[type=reset]\";",
    "var WRITE_CONTROLS = \"input[type=submit], input[type=button], input[type=image], input[type=reset]\";"]],
  // a button the page re-enables stays enabled
  "no-relock": [[OFF, "      observer = new MutationObserver(lockWrites);\n", "      observer = { observe: function () {} };\n"]],
  // a 401 shown as offline
  "401-shown-as-offline": [[OFF, "        if (!response.ok) return response;\n",
    "        if (!response.ok) return readCopy(key).then(function (rec) { if (!rec) return response; showSavedCopy(rec.savedAt); " +
    "return new Response(rec.body, { status: 200, headers: { \"Content-Type\": \"application/json\" } }); }, function () { return response; });\n"]],
  // a write offline is queued and sent when the connection returns
  "queue-writes": [[OFF, "        if (state.offline) return Promise.reject(new TypeError(LOCK_REASON));\n",
    "        if (state.offline) { var held = arguments, self = this; window.addEventListener(\"online\", function () { nativeFetch.apply(self, held); }); " +
    "return Promise.reject(new TypeError(LOCK_REASON)); }\n"]],
  // offline without a copy, the page says nothing
  "no-needs-message": [[OFF, "        if (!rule || !enabled()) { showNeedsConnection(); throw err; }\n", "        if (!rule || !enabled()) { throw err; }\n"]],
  // the Your data page's description of the copy drifts from what the code saves
  "description-drifts": [[OFF, "    { path: /^\\/api\\/wallet$/, what: \"your wallet balance and history\" },\n",
    "    { path: /^\\/api\\/wallet$/, what: \"your wallet balance and history\" },\n    { path: /^\\/api\\/messages$/, what: \"your messages\" },\n"]]
};

// One rule for every mutation runner (scripts/_shared.js): an unmatched search text is an ERROR, never a catch.
if (MUTATE === "all") s.runAllMutations(__filename, Object.keys(MUTATIONS));

const lf = t => t.replace(/\r\n/g, "\n");
const FILES = {};
[SW, OFF, SESSION, DASH, SETTINGS, YOURDATA, APP, GUIDE, TOML, WALLET].forEach(f => { FILES[f] = lf(fs.readFileSync(path.join(FRONTEND, f), "utf8")); });
if (MUTATE) {
  const edits = MUTATIONS[MUTATE];
  if (!edits) { console.error("Unknown MUTATE=" + MUTATE + ". Known: all, " + Object.keys(MUTATIONS).join(", ")); process.exit(2); }
  for (const [file, from, to] of edits) FILES[file] = s.replaceOnce(FILES[file], from, to, MUTATE + " in " + file);
  console.log("\n!! MUTATION: " + MUTATE + " (frontend, in memory)");
}

let passes = 0, failures = 0;
function check(label, ok, detail) {
  if (ok) { passes++; console.log("    pass  " + label); }
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + String(detail).slice(0, 300) + "]" : "")); }
}
const flush = async (n) => { for (let i = 0; i < (n || 60); i++) await new Promise(r => setImmediate(r)); };

let JSDOM, VirtualConsole;
try { ({ JSDOM, VirtualConsole } = require("jsdom")); } catch (e) { console.log("    FAIL  jsdom could not be loaded: " + e.message); process.exit(1); }

const ORIGIN = "https://bizforce.test";
const API = "https://dynamic-prosperity-production-5382.up.railway.app";
const TOKEN = "tok-SECRET-123";

/* ── a fake IndexedDB: only what bf-offline.js uses ─────────────────────── */
function fakeIDB() {
  const dbs = new Map();
  const log = { opens: 0, deletes: [] };
  const later = fn => setImmediate(fn);
  const request = () => ({ result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null });
  const copy = v => JSON.parse(JSON.stringify(v));
  const api = {
    open(name) {
      log.opens++;
      const req = request();
      later(() => {
        let stores = dbs.get(name), fresh = false;
        if (!stores) { stores = new Map(); dbs.set(name, stores); fresh = true; }
        const db = {
          onversionchange: null, closed: false,
          createObjectStore(st) { stores.set(st, new Map()); return {}; },
          transaction(st, mode) {
            const map = stores.get(st);
            if (!map) throw new Error("no store " + st);
            const tx = { oncomplete: null, onerror: null, onabort: null, error: null };
            let pending = 0, done = false;
            const finish = () => later(() => { if (!done && pending === 0) { done = true; if (tx.oncomplete) tx.oncomplete(); } });
            const op = fn => { const r = request(); pending++; later(() => { r.result = fn(); pending--; if (r.onsuccess) r.onsuccess(); finish(); }); return r; };
            const rw = () => { if (mode !== "readwrite") throw new Error("read-only transaction"); };
            tx.objectStore = () => ({
              put(v) { rw(); return op(() => { map.set(v.key, copy(v)); return v.key; }); },
              get(k) { return op(() => (map.has(k) ? copy(map.get(k)) : undefined)); },
              getAll() { return op(() => [...map.values()].map(copy)); },
              delete(k) { rw(); return op(() => { map.delete(k); }); }
            });
            finish();
            return tx;
          },
          close() { this.closed = true; }
        };
        req.result = db;
        if (fresh && req.onupgradeneeded) req.onupgradeneeded();
        if (req.onsuccess) req.onsuccess();
      });
      return req;
    },
    deleteDatabase(name) { log.deletes.push(name); dbs.delete(name); return request(); }
  };
  const rows = () => { const st = dbs.get("bf-offline"); return st && st.get("copies") ? [...st.get("copies").values()] : []; };
  const seed = (key, body, savedAt) => {
    if (!dbs.has("bf-offline")) dbs.set("bf-offline", new Map([["copies", new Map()]]));
    dbs.get("bf-offline").get("copies").set(key, { key, savedAt, body: JSON.stringify(body) });
  };
  return { api, dbs, log, rows, seed };
}

const json = (body, status) => new Response(JSON.stringify(body), { status: status || 200, headers: { "Content-Type": "application/json" } });

/* ── a page in jsdom with bf-offline.js loaded ───────────────────────────── */
function page(opts) {
  const reloads = [];
  const vc = new VirtualConsole();
  vc.on("jsdomError", e => { if (/navigation/i.test(String(e && e.message))) reloads.push(e.message); });
  const dom = new JSDOM(opts.html, { url: ORIGIN + "/" + (opts.file || "fixture.html"), runScripts: "outside-only", virtualConsole: vc });
  const w = dom.window;
  const idb = opts.idb || fakeIDB();
  const calls = [];
  w.indexedDB = idb.api;
  w.Response = Response;
  w.API_URL = API;
  if (opts.token !== null) w.localStorage.setItem("bf_token", opts.token || TOKEN);
  if (opts.on) w.localStorage.setItem("bf_offline_copy", "on");
  w.fetch = function (input, init) {
    const url = typeof input === "string" ? input : input.url;
    const method = String((init && init.method) || "GET").toUpperCase();
    calls.push({ url, method, init });
    // Marked handled, so a request sent with nobody listening (a queued write) is counted by the checks, not a crash.
    const answer = Promise.resolve().then(() => opts.net(url, method, init));
    answer.catch(() => {});
    return answer;
  };
  if (opts.before) opts.before(w);
  (opts.pre || []).forEach(code => w.eval(code));
  w.eval(FILES[OFF]);
  if (opts.script) w.eval(opts.script);
  return { w, doc: w.document, idb, calls, reloads };
}

const FIXTURE = `<!DOCTYPE html><html><head></head><body>
<nav><button id="navBtn" type="button">Wallet</button></nav>
<p id="balance">…</p><p id="err"></p>
<button id="runTask" type="button">Run task</button>
<button id="sendBfc" type="button">Send BFC</button>
<form id="saveForm"><input id="field" type="text"><button id="saveBtn" type="submit">Save</button></form>
<button id="buyBtn" type="button">Buy</button><button id="approveBtn" type="button">Approve</button>
<button id="deleteBtn" type="button">Delete</button><input id="goInput" type="submit" value="Go">
<button id="signOut" type="button" data-offline-ok>Sign Out</button>
</body></html>`;
const WRITE_IDS = ["runTask", "sendBfc", "saveBtn", "buyBtn", "approveBtn", "deleteBtn", "goInput"];
const LOAD_WALLET = `
  window.submitted = 0;
  document.getElementById("saveForm").addEventListener("submit", function (e) { window.submitted++; e.preventDefault(); });
  fetch(API_URL + "/api/wallet", { headers: { "Authorization": "Bearer " + localStorage.getItem("bf_token") } })
    .then(function (r) { window.walletStatus = r.status; return r.json(); })
    .then(function (d) { document.getElementById("balance").textContent = "Balance " + d.balance; })
    .catch(function () { document.getElementById("err").textContent = "could not load"; });
`;
const SAVED_RE = /^Offline — showing your saved copy from (.+)\. Nothing can be sent or changed until you're back online\.$/;
const NEEDS = "Offline — this page needs a connection: there is no saved copy of it on this device. Nothing can be sent or changed until you're back online.";
const bannerText = d => { const t = d.getElementById("bf-offline-text"); return t ? t.textContent : null; };
const netDown = () => Promise.reject(new TypeError("Failed to fetch"));

const WALLET_BODY = { balance: 1250, transactions: [{ id: "t1", type: "credit", amount: 100, description: "Certification", created_at: "2026-10-20T09:00:00Z",
  access_token: TOKEN, card: { last4: "4242" } }], bfcDisclaimer: "x" };
const ME_BODY = { user: { id: "u1", email: "owner+bftest@example.com", role: "user", subscription_status: "active", subscription_plan: "all_access", subscription_active: true },
  profile: { username: "owner" }, subscription: { plan: "all_access", status: "active", stripe_customer_id: "cus_PAY123", stripe_subscription_id: "sub_PAY123" },
  access: { active: true } };

(async function main() {
  const YD = require(path.join(REPO, "lib", "yourData.js"));
  const SERVER = lf(fs.readFileSync(path.join(REPO, "server.js"), "utf8"));

  // ════ I. the service worker ════
  console.log("\n══ I. sw.js: the app shell ══");
  {
    function runWorker(src) {
      const listeners = {}, caches = new Map(), deleted = [], puts = [], net = [];
      let online = true;
      const cacheApi = {
        open: async name => {
          if (!caches.has(name)) caches.set(name, new Map());
          const m = caches.get(name);
          return { put: async (k, r) => { const key = typeof k === "string" ? k : k.url; puts.push({ name, key }); m.set(key, r); },
                   match: async k => m.get(typeof k === "string" ? k : k.url) };
        },
        keys: async () => [...caches.keys()],
        delete: async n => { deleted.push(n); return caches.delete(n); }
      };
      const self = {
        location: { origin: ORIGIN },
        addEventListener: (t, fn) => { (listeners[t] = listeners[t] || []).push(fn); },
        skipWaiting: () => {}, clients: { claim: async () => {}, matchAll: async () => [] }, registration: { showNotification: async () => {} }
      };
      const ctx = { self, caches: cacheApi, URL, Response, Promise, console,
        fetch: async (req) => {
          const url = typeof req === "string" ? new URL(req, ORIGIN).href : req.url;
          net.push(url);
          if (!online) throw new TypeError("Failed to fetch");
          const r = new Response("<html>" + url + "</html>", { status: 200 });
          // A same-origin response, and its clone, are "basic" in a browser; Node's are "default".
          const basic = x => { Object.defineProperty(x, "type", { value: "basic" }); const c = x.clone.bind(x); x.clone = () => basic(c()); return x; };
          return basic(r);
        } };
      vm.createContext(ctx);
      vm.runInContext(src, ctx);
      const kinds = Object.keys(listeners);
      const dispatch = async (type, init) => {
        const waits = []; let responded = null;
        const ev = Object.assign({ waitUntil: p => waits.push(p), respondWith: p => { responded = Promise.resolve(p); } }, init || {});
        (listeners[type] || []).forEach(fn => fn(ev));
        await Promise.all(waits);
        const res = responded ? await responded : null;
        await flush(10);
        return { responded: !!responded, res };
      };
      const req = (url, o) => Object.assign({ url: new URL(url, ORIGIN).href, method: "GET", mode: "cors" }, o || {});
      return { ctx, listeners, kinds, caches, deleted, puts, net, dispatch, req, setOnline: v => { online = v; } };
    }

    const BUILT = FILES[SW].split("__BF_BUILD__").join("abc1234");
    const sw = runWorker(BUILT);
    check("I1. it listens for install, activate, fetch, push and notificationclick only: no sync or background-fetch handler, so nothing is queued",
      JSON.stringify(sw.kinds.slice().sort()) === JSON.stringify(["activate", "fetch", "install", "notificationclick", "push"]), sw.kinds.join(","));
    const PAGES = vm.runInContext("OFFLINE_PAGES.slice()", sw.ctx), STATIC = vm.runInContext("STATIC_FILES.slice()", sw.ctx), NEVER = vm.runInContext("NEVER_PAGES.slice()", sw.ctx);
    check("I2. the sign-in and billing pages are on its never list", ["app.html", "billing.html", "reset-password.html", "verify-email.html"].every(p => NEVER.indexOf(p) !== -1), NEVER.join(","));
    check("I3. no listed page is a sign-in or billing page, and nothing listed is under /api",
      PAGES.length >= 20 && PAGES.every(p => NEVER.indexOf(p) === -1 && !/^api\//.test(p) && /\.html$/.test(p)) && STATIC.every(f => !/^\/api/.test(f)),
      PAGES.filter(p => NEVER.indexOf(p) !== -1).join(","));
    // NAMED (Nov 21 2026, FX2): BEFORE stylesheets, scripts, icons and the manifest. AFTER also an image in brand/ (the HQ orbit's Sun, a WebP).
    // NAMED (Dec 10 2026, BZC): AFTER also the BizCash coin's images (images/bizcash/coin-<px>.png), precached as the drawn coin was inside the scripts.
    // NAMED (Dec 10 2026, CT): AFTER also the three approved BFC sounds (audio/bfc/bfc-<name>.mp3, the Live tip effect's and the received-BFC sparkle, checkCoinTipFx S2, S5).
    check("I4. every static file it lists is a stylesheet, script, icon, brand image, BizCash coin image, BFC sound or the manifest, and exists in the frontend",
      /* PID 2026-12-20: + scripts/vendor/ (the QR library). BEFORE: scripts/ only */ STATIC.every(f => /^\/(css\/[\w.-]+\.css|scripts\/(?:vendor\/)?[\w.-]+\.js|icons\/[\w.-]+\.(png|svg)|brand\/[\w.-]+\.webp|images\/bizcash\/coin-\d+\.png|audio\/bfc\/bfc-(sparkle|warp|bloom)\.mp3|manifest\.json)$/.test(f) && fs.existsSync(path.join(FRONTEND, f))),
      STATIC.filter(f => !fs.existsSync(path.join(FRONTEND, f))).join(","));
    const pageSrc = p => lf(fs.readFileSync(path.join(FRONTEND, p), "utf8"));
    /* NAMED (Nov 11 2026, polish): every same-origin script any page loads is in STATIC_FILES, or exempt for a stated
       reason. The one reason: no page that loads it is kept offline (none is in OFFLINE_PAGES), so it can never be
       needed with no connection. Before, 26 scripts the offline pages load were missing, bf-tabs.js among them. */
    const scriptUsers = {};
    (function walkPages(dir) {
      fs.readdirSync(dir, { withFileTypes: true }).forEach(d => {
        const p = path.join(dir, d.name);
        if (d.isDirectory()) { if (!/^\.|node_modules/.test(d.name)) walkPages(p); return; }
        if (!d.name.endsWith(".html")) return;
        const rel = path.relative(FRONTEND, p).replace(/\\/g, "/"), html = rel === SW ? "" : (FILES[rel] !== undefined ? FILES[rel] : lf(fs.readFileSync(p, "utf8")));
        const re = /<script\b[^>]*\ssrc="([^"]+)"/g; let m;
        while ((m = re.exec(html))) {
          let src = m[1].split(/[?#]/)[0];
          if (/^(https?:)?\/\//i.test(src) || /^data:/i.test(src)) continue;   // another origin
          src = src.charAt(0) === "/" ? src : "/" + path.posix.join(path.posix.dirname(rel), src);
          (scriptUsers[src] = scriptUsers[src] || []).push(rel);
        }
      });
    })(FRONTEND);
    const missingStatic = [], exemptStatic = [];
    Object.keys(scriptUsers).sort().forEach(src => {
      if (STATIC.indexOf(src) !== -1) return;
      const offlineUsers = scriptUsers[src].filter(p => PAGES.indexOf(p) !== -1);
      if (offlineUsers.length) missingStatic.push(src + " (" + offlineUsers.slice(0, 3).join(", ") + ")"); else exemptStatic.push(src);
    });
    console.log("    same-origin scripts loaded by pages: " + Object.keys(scriptUsers).length + "; in STATIC_FILES: " + Object.keys(scriptUsers).filter(s => STATIC.indexOf(s) !== -1).length +
      "; exempt (no page that loads them is kept offline): " + exemptStatic.length);
    check("I4b. every same-origin script any page loads is in STATIC_FILES, or exempt because no page that loads it is kept offline",
      missingStatic.length === 0 && ["/scripts/bf-tabs.js", "/scripts/bf-orbit.js"].every(f => STATIC.indexOf(f) !== -1), missingStatic.join(", "));
    const missing = PAGES.filter(p => !fs.existsSync(path.join(FRONTEND, p)) || pageSrc(p).indexOf("<script src=\"/scripts/bf-offline.js\"></script>") === -1);
    check("I5. every listed page exists and loads bf-offline.js (so it has the banner and the locked controls offline)", missing.length === 0, missing.join(","));
    const loaders = [];
    (function walk(dir) {
      fs.readdirSync(dir, { withFileTypes: true }).forEach(d => {
        const p = path.join(dir, d.name);
        if (d.isDirectory()) { if (!/^\.|node_modules/.test(d.name)) walk(p); }
        else if (d.name.endsWith(".html") && fs.readFileSync(p, "utf8").indexOf("/scripts/bf-offline.js") !== -1) loaders.push(path.relative(FRONTEND, p).replace(/\\/g, "/"));
      });
    })(FRONTEND);
    check("I6. the worker is registered from app pages only: every page that loads bf-offline.js is a listed app page, and no other page registers it",
      loaders.every(p => PAGES.indexOf(p) !== -1) && loaders.length === PAGES.length &&
      ["index.html", DASH].every(p => pageSrc(p).indexOf("serviceWorker.register") === -1) && /navigator\.serviceWorker\.register\("\/sw\.js"\)/.test(FILES[OFF]),
      loaders.filter(p => PAGES.indexOf(p) === -1).join(","));

    // install
    await sw.dispatch("install");
    const names = [...sw.caches.keys()];
    // NAMED (Nov 19 2026, PH1): the cache name also carries the shell's version, SHELL_REV "ph1" (BEFORE bf-shell-<commit>).
    // NAMED (Nov 19 2026, HQ1): SHELL_REV is "hq1" (BEFORE "ph1"): the dashboard's two new scripts are in the shell.
    // NAMED (Nov 19 2026, P2-1): BEFORE "hq1". AFTER "p21": the bottom bar, Home, the Inbox, the profile header and Settings, Local in the shell (checkAppShell W).
    // NAMED (Nov 20 2026, P2-2): BEFORE "p21". AFTER "p22": the report, block and mute menu (bf-safety.js), moderation.html and copyright.html in the shell.
    // NAMED (Nov 20 2026, P2-3): BEFORE "p22". AFTER "p23": posts, the Following feed, Talk and follows (bf-feed.js, bf-composer.js) and compose.html in the shell.
    // NAMED (Nov 20 2026, FX1): BEFORE "p23". AFTER "fx1": Home's feed and the Profile as the approved design pictures.
    // NAMED (Nov 20 2026, P3-1): BEFORE "fx1". AFTER "p31": free accounts (the members panel, the verification banner, landing by tier).
    // NAMED (Nov 21 2026, P3-2): BEFORE "p31". AFTER "p32": the Verified badge (bf-verified.js), and the members panel on media and business ID.
    // NAMED (Nov 21 2026, FX2): BEFORE "p32". AFTER "fx2": the feed's Tip and product strip, the Profile's banner, the Agent Directory's views (bf-agents-views.js) and the Oracle's Sun.
    // NAMED (Nov 21 2026, P3-1B): BEFORE "fx2". AFTER "p31b": the free-account rules (bf-access.js Buy sheet and members intercepts, the Create sheet's Members tags, the composer's photo rule and Show in Google, Talk's members box).
    // NAMED (Nov 21 2026, P3-1C): BEFORE SHELL_REV "p31b". AFTER "p31c" (the wallet's member-welcome sentence and ledger labels).
    // NAMED (Nov 22 2026, FX3): BEFORE SHELL_REV "p31c". AFTER "fx3" (the abyss sun, Termaximus on the phone, the agent cards).
    // NAMED (Nov 22 2026, FX3B): BEFORE "fx3"; AFTER "fx3b" (I7, I8, I10)
    // NAMED (Nov 23 2026, P3-3): BEFORE "fx3b"; AFTER "p33" (Share, Offer or Need, the Need post and I can help, the Market filter)
    // NAMED (Nov 23 2026, LR-1): BEFORE -p33; AFTER -lr1
    // NAMED (Nov 28 2026, CB1): BEFORE "fx4o4"; AFTER "cb1" (members' Buy sheet, message the seller from a listing, product and service toasts, own-site labels, Create fallback, the legal footer above the backdrop). FX4O4: BEFORE "fx4o"; AFTER "fx4o4" (My Chart and the Oracle moon on iPhones: each moon under the header with the top safe area; My Chart moved up, no gap above the chart). FX4O: BEFORE "fx4b4"; AFTER "fx4o" (the Oracle's top section on phones; My Chart's order and its moon on phones). FX4B4: BEFORE "fx4b"; AFTER "fx4b4" (My Chart on phones opens on the whole chart, double-tap or pinch to zoom in; the sigil card's heading Your Sigil). FX4B: BEFORE "fx4s"; AFTER "fx4b" (My Chart on phones opens with the Divine Triangle filling the width, drag, double-tap and pinch to see every house; the Oracle's Profile and Celestial panels solid on phones). FX4S: BEFORE "fx4m"; AFTER "fx4s" (the phone music library shows only in the open boombox and is not reopened at a phone launch). FX4M: BEFORE "fx4a"; AFTER "fx4m" (music carries on across pages and stops on Home; the Guide tab on the Inbox). FX4A: BEFORE "h1b"; AFTER "fx4a" (the boombox, AI Agent Tasks, the Oracle pages and the calendar on phones). H1B: BEFORE "h1"; AFTER "h1b" (no mist on Home or the composer; room under the mist at the end of card-view and proposals). H1: BEFORE "g1"; AFTER "h1" (the home tabs, Search and the storefront badge). HOTFIX-G1: BEFORE "lr4b"; AFTER "g1" (phone layouts restored; only the controls under the Guide tab moved). LR-4B: BEFORE "lr4"; AFTER "lr4b" (the storefront menu draws whichever loads first). LR-4: BEFORE "lr3b"; AFTER "lr4" (Get found). LR-3B: BEFORE "lr3"; AFTER "lr3b" (nothing to tap under the Guide tab on the phone). LR-3: BEFORE "lr2b"; AFTER "lr3" (Inbound, the storefront Message button). LR-2B: BEFORE "lr2"; LR-2: BEFORE "lr1b".
    // NAMED (Nov 29 2026, CB2B): BEFORE "cb1"; AFTER "cb2" (the listing page, the Checkout sheet, the order page, Stock and Local pickup, the bar on a listing for members)
    // NAMED (Nov 29 2026, CB3B): BEFORE "cb2"; AFTER "cb3" (the order page's shipping, delivery, pickup and service steps, the refund sheet, the dispute form and answer, Moderation's Disputes tab).
    // NAMED (Nov 30 2026, CB4): BEFORE "cb3"; AFTER "cb4" (the Create sheet to the board, the composer's Offer making its listing in one step, the posted sheet).
    // NAMED (Dec 2 2026, CB8): BEFORE "cb7"; AFTER "cb8" (the clip's sound kept: the camera's AAC copied as it is, a soundless result refused, the sound read from the clip's own boxes).
    // NAMED (Dec 6 2026, MG-A): BEFORE "fl1"; AFTER "mga" (live comments, Tip BFC and Share on the Live viewer screen, the Live font back to the app's own). (FL1: BEFORE "cf1")
    // NAMED (Dec 3 2026, CF1): BEFORE SHELL_REV "cb8"; AFTER "cf1"
    // NAMED (Dec 7 2026, MG-BB): BEFORE "mga"; AFTER "mgb" (MG-B: Live photos and camera layouts, the pinned product with Buy over the live, the slow connection note, the portrait stream never stretched).
    // NAMED (Dec 7 2026, LT): BEFORE "mgb"; AFTER "lt" (LT: the host's Tools button for Photo, Layout and Product, and the host's camera zoom in Split and Corner).
    // NAMED (Dec 9 2026, LC): BEFORE "lt"; AFTER "lc" (LC: Home's Live button with the word LIVE, the host's LIVE pill, the host's chat).
    // NAMED (Dec 10 2026, CT): BEFORE "bzc2"; AFTER "ct" (CT: the coin tip effect on Live with its sounds, the BFC-received sparkle, Tip BFC with its count on your own posts).
    // NAMED (Dec 10 2026, BZC2): BEFORE "bzc"; AFTER "bzc2" (BZC2: the approved coin also on the profile's Wallet button, the dashboard's BFC Wallet card and big in the wallet's balance card). BZC: BEFORE "lc", the coin image in the feed, Live and Lead Radar.
    // NAMED (Dec 10 2026, PB): BEFORE "ct"; AFTER "pb" (PB: the fuller post buttons: maroon Like with the Sunburst, cosmic Save, white Share with its swoosh, the 40 px coin).
    // NAMED (Dec 11 2026, SCM-2): BEFORE "pb"; AFTER "scm" (save counts on posts and Market listings, the Market listing rail as PB's buttons)
    // NAMED (Dec 11 2026, TP): BEFORE "scm"; AFTER "tp" (the own-post wallet sheet, the Tip sheet, the shared cosmic sheet). GL: BEFORE "tp"; AFTER "gl" (the glass finish)
    // NAMED (Dec 11 2026, AU): BEFORE "gl"; AFTER "au" (Who engaged, Your audience, the agent reach-out)
    // NAMED (Dec 12 2026, LG): BEFORE "au"; AFTER "lg" (Live gifts: the Gifts button, the pinned card, bf-gifts.js)
    // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
    // ACT 2026-12-22: SHELL_REV "act1" (the Activate BizForce card, the Freedom card removed, HQ Settings and Update progress). BEFORE: "sb1"
    // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
    // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
    // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
    // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
    // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
    check("I7. the cache is named by the build and the shell's version: bf-shell-<commit>-gl", names.length === 1 && names[0] === "bf-shell-abc1234-snd1" /* SNH 2026-12-25: SHELL_REV snh1, BEFORE se1. ACT 2026-12-22: SHELL_REV act1, BEFORE SB's sb1. SB 2026-12-21: SHELL_REV sb1, BEFORE SA's sa1. PIFX 2026-12-21: SHELL_REV id3, BEFORE PIDB's id2. PIDB 2026-12-20: SHELL_REV id2, BEFORE PID's. PID 2026-12-20: SHELL_REV tm1 replaced. TM 2026-12-20: SHELL_REV tm1, BEFORE tf1. TF 2026-12-20: SHELL_REV tf1 (the floating Termaximus sends the time zone). BEFORE: mc1 */ /* NAMED (Dec 19 2026, MC): BEFORE lx1; AFTER mc1 (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html) */ /* NAMED (Dec 18 2026, OM): BEFORE -or1 */ /* NAMED (Dec 17 2026, OB): BEFORE -lt1 */ /* NAMED (Dec 17 2026, LT): BEFORE -ld */ /* NAMED (Dec 16 2026, LDV): BEFORE -f5 */ /* NAMED (Dec 16 2026, FX5): BEFORE -f4 */ /* NAMED (Dec 15 2026, FX4): BEFORE -f3 */ /* NAMED (Dec 15 2026, FX3): BEFORE -f2 */ /* NAMED (Dec 15 2026, FX2): BEFORE -mg */ /* NAMED (Dec 14 2026, MGC): BEFORE -fx */ /* NAMED (Dec 14 2026, FXB): BEFORE -rv */ /* NAMED (Dec 13 2026, RV): BEFORE -ms */ /* NAMED (Dec 12 2026, MS): BEFORE -lg */, names.join(","));
    // NAMED (Nov 20 2026, P2-2): BEFORE at most 600 characters between BUILD and SHELL_REV; AFTER 800, for P2-2's one-line note.
    // NAMED (Nov 20 2026, P2-3): BEFORE 800; AFTER 1000, for P2-3 one-line note (861 today).
    // NAMED (Nov 20 2026, P3-1): BEFORE at most 1000 characters between BUILD and SHELL_REV; AFTER 1400, for P3-1's one-line note.
    // NAMED (Nov 21 2026, FX2): BEFORE 1400; AFTER 1800, for FX2's one-line note (1450 today).
    check("I8. netlify.toml's build writes the deploying commit into sw.js, and sw.js carries the placeholder it replaces",
      /command = 'sed -i "s\/__BF_BUILD__\/\$\{COMMIT_REF:-local\}\/" sw\.js'/.test(FILES[TOML]) && (FILES[SW].match(/__BF_BUILD__/g) || []).length === 1 &&
      // NAMED (Nov 21 2026, P3-1C): BEFORE SHELL_REV "p31b". AFTER "p31c" (the wallet's member-welcome sentence and ledger labels).
      // NAMED (Nov 22 2026, FX3): BEFORE SHELL_REV "p31c". AFTER "fx3" (the abyss sun, Termaximus on the phone, the agent cards).
      // NAMED (P3-1C): BEFORE a window of 1,800 characters between BUILD and SHELL_REV; AFTER 2,400, for the history notes above SHELL_REV.
      // NAMED (Nov 23 2026, LR-1): BEFORE "p33"; AFTER "lr1" (approve each reply before it posts, the Lead Radar sign-in prompt, tidy-ups). sw.js now carries its note on the SHELL_REV line, so the line may end in a // comment.
      // NAMED (Nov 28 2026, CB1): BEFORE "fx4o4"; AFTER "cb1" (members' Buy sheet, message the seller from a listing, product and service toasts, own-site labels, Create fallback, the legal footer above the backdrop). FX4O4: BEFORE "fx4o"; AFTER "fx4o4" (My Chart and the Oracle moon on iPhones: each moon under the header with the top safe area; My Chart moved up, no gap above the chart). FX4O: BEFORE "fx4b4"; AFTER "fx4o" (the Oracle's top section on phones; My Chart's order and its moon on phones). FX4B4: BEFORE "fx4b"; AFTER "fx4b4" (My Chart on phones opens on the whole chart, double-tap or pinch to zoom in; the sigil card's heading Your Sigil). FX4B: BEFORE "fx4s"; AFTER "fx4b" (My Chart on phones opens with the Divine Triangle filling the width, drag, double-tap and pinch to see every house; the Oracle's Profile and Celestial panels solid on phones). FX4S: BEFORE "fx4m"; AFTER "fx4s" (the phone music library shows only in the open boombox and is not reopened at a phone launch). FX4M: BEFORE "fx4a"; AFTER "fx4m" (music carries on across pages and stops on Home; the Guide tab on the Inbox). FX4A: BEFORE "h1b"; AFTER "fx4a" (the boombox, AI Agent Tasks, the Oracle pages and the calendar on phones). H1B: BEFORE "h1"; AFTER "h1b" (no mist on Home or the composer; room under the mist at the end of card-view and proposals). H1: BEFORE "g1"; AFTER "h1" (the home tabs, Search and the storefront badge). HOTFIX-G1: BEFORE "lr4b"; AFTER "g1" (phone layouts restored; only the controls under the Guide tab moved). LR-4B: BEFORE "lr4"; AFTER "lr4b" (the storefront menu draws whichever loads first). LR-4: BEFORE "lr3b"; AFTER "lr4" (Get found). LR-3B: BEFORE "lr3"; AFTER "lr3b" (nothing to tap under the Guide tab on the phone). LR-3: BEFORE "lr2b"; AFTER "lr3" (Inbound, the storefront Message button). LR-2B: BEFORE "lr2"; LR-2: BEFORE "lr1b".
      // NAMED (Nov 23 2026, LR-2): the window from BUILD to SHELL_REV widened from 2400 to 3200 characters (LR-1B left it at 2397).
      // NAMED (Nov 29 2026, CB2B): BEFORE "cb1"; AFTER "cb2" (the listing page, the Checkout sheet, the order page, Stock and Local pickup, the bar on a listing for members)
      // NAMED (Nov 29 2026, CB3B): BEFORE "cb2"; AFTER "cb3" (the order page's shipping, delivery, pickup and service steps, the refund sheet, the dispute form and answer, Moderation's Disputes tab).
      // NAMED (Nov 30 2026, CB4): BEFORE "cb3"; AFTER "cb4" (the Create sheet to the board, the composer's Offer making its listing in one step, the posted sheet).
      // NAMED (Dec 2 2026, CB8): BEFORE "cb7"; AFTER "cb8" (the clip's sound kept: the camera's AAC copied as it is, a soundless result refused, the sound read from the clip's own boxes).
      // NAMED (Dec 6 2026, MG-A): BEFORE "fl1"; AFTER "mga" (live comments, Tip BFC and Share on the Live viewer screen, the Live font back to the app's own). (FL1: BEFORE "cf1")
      // NAMED (Dec 3 2026, CF1): BEFORE SHELL_REV "cb8"; AFTER "cf1"
      // NAMED (Dec 7 2026, MG-BB): BEFORE "mga"; AFTER "mgb" (MG-B: Live photos and camera layouts, the pinned product with Buy over the live, the slow connection note, the portrait stream never stretched).
      // NAMED (Dec 7 2026, LT): BEFORE "mgb"; AFTER "lt" (LT: the host's Tools button for Photo, Layout and Product, and the host's camera zoom in Split and Corner).
      // NAMED (Dec 9 2026, LC): BEFORE "lt"; AFTER "lc" (LC: Home's Live button with the word LIVE, the host's LIVE pill, the host's chat).
      // NAMED (Dec 10 2026, CT): BEFORE "bzc2"; AFTER "ct" (CT: the coin tip effect on Live with its sounds, the BFC-received sparkle, Tip BFC with its count on your own posts).
      // NAMED (Dec 10 2026, BZC2): BEFORE "bzc"; AFTER "bzc2" (BZC2: the approved coin also on the profile's Wallet button, the dashboard's BFC Wallet card and big in the wallet's balance card). BZC: BEFORE "lc", the coin image in the feed, Live and Lead Radar.
      // NAMED (Dec 10 2026, PB): BEFORE "ct"; AFTER "pb" (PB: the fuller post buttons: maroon Like with the Sunburst, cosmic Save, white Share with its swoosh, the 40 px coin).
      // NAMED (Dec 11 2026, SCM-2): BEFORE "pb"; AFTER "scm" (save counts on posts and Market listings, the Market listing rail as PB's buttons)
      // NAMED (Dec 11 2026, TP): BEFORE "scm"; AFTER "tp" (the own-post wallet sheet, the Tip sheet, the shared cosmic sheet). GL: BEFORE "tp"; AFTER "gl" (the glass finish)
      // NAMED (Dec 11 2026, AU): BEFORE "gl"; AFTER "au" (Who engaged, Your audience, the agent reach-out)
      // NAMED (Dec 12 2026, LG): BEFORE "au"; AFTER "lg" (Live gifts: the Gifts button, the pinned card, bf-gifts.js)
      // NAMED (Dec 12 2026, MS): BEFORE "lg"; AFTER "ms" (messages and comments: the starry black glass, photos and GIFs in comments)
      // NAMED (Dec 14 2026, FXB): BEFORE "rv"; AFTER "fx" (FX's fixes: 44 px tap areas in the comments sheet, storefront Support on slow loads)
      // NAMED (Dec 14 2026, MGC): BEFORE "fx"; AFTER "mg" (Live guests in bf-live.js, Talk's photo tap beside GIF in bf-feed.js)
      // NAMED (Dec 15 2026, FX2): BEFORE "mg"; AFTER "f2" (the live guest Grid sized to the real screen in bf-live.js)
      // NAMED (Dec 15 2026, FX3): BEFORE "f2"; AFTER "f3" (the live guest Grid sized around a pinned product card in bf-live.js)
      // NAMED (Dec 15 2026, FX4): BEFORE "f3"; AFTER "f4" (live guest boxes clear of the pinned card, 1-guest Grid sized, in bf-live.js)
      // NAMED (Dec 16 2026, FX5): BEFORE "f4"; AFTER "f5" (live guest boxes clear the card on the SE and the comments on narrow screens, in bf-live.js)
      // NAMED (Dec 16 2026, LDV): BEFORE "f5"; AFTER "ld" (desktop Live, in bf-live.js)
      // NAMED (Dec 19 2026, LX): BEFORE "om1"; AFTER "lx1" (Share your Live, the Full camera zoom, 4,000-character descriptions, the Live title and cover; bf-live.js, bf-composer.js, bf-feed.js, bf-post-page.js, inbox.html)
      // NAMED (Dec 19 2026, MC): BEFORE "lx1"; AFTER "mc1" (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html)
      // PIFX 2026-12-21: SHELL_REV "id3" (the ID card, the support box and donation bag, the Live top bar and bag, photo shapes and rings, the design panel). BEFORE: PIDB's "id2"
      // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
      // ACT 2026-12-22: SHELL_REV "act1". BEFORE: "sb1"
      // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
      // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
      // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
      // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
      // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
      /var BUILD = "__BF_BUILD__";\n[\s\S]{0,3200}?var SHELL_REV = "snd1";[ \t]*(?:\/\/[^\n]*)?\nvar CACHE = "bf-shell-" \+ BUILD \+ "-" \+ SHELL_REV;/.test(FILES[SW]));
    const installed = sw.puts.map(p => p.key);
    const allowed = PAGES.map(p => "/" + p).concat(STATIC);
    check("I9. install caches the listed pages and files, and nothing else", installed.length === allowed.length && installed.every(k => allowed.indexOf(k) !== -1),
      installed.filter(k => allowed.indexOf(k) === -1).join(","));

    // activate: an older shell cache goes, another app's cache stays
    sw.caches.set("bf-shell-old0000", new Map()); sw.caches.set("someone-else", new Map());
    await sw.dispatch("activate");
    // NAMED (Nov 21 2026, P3-1C): BEFORE SHELL_REV "p31b". AFTER "p31c" (the wallet's member-welcome sentence and ledger labels).
    // NAMED (Nov 22 2026, FX3): BEFORE SHELL_REV "p31c". AFTER "fx3" (the abyss sun, Termaximus on the phone, the agent cards).
    // NAMED (Nov 28 2026, CB1): BEFORE "fx4o4"; AFTER "cb1" (members' Buy sheet, message the seller from a listing, product and service toasts, own-site labels, Create fallback, the legal footer above the backdrop). FX4O4: BEFORE "fx4o"; AFTER "fx4o4" (My Chart and the Oracle moon on iPhones: each moon under the header with the top safe area; My Chart moved up, no gap above the chart). FX4O: BEFORE "fx4b4"; AFTER "fx4o" (the Oracle's top section on phones; My Chart's order and its moon on phones). FX4B4: BEFORE "fx4b"; AFTER "fx4b4" (My Chart on phones opens on the whole chart, double-tap or pinch to zoom in; the sigil card's heading Your Sigil). FX4B: BEFORE "fx4s"; AFTER "fx4b" (My Chart on phones opens with the Divine Triangle filling the width, drag, double-tap and pinch to see every house; the Oracle's Profile and Celestial panels solid on phones). FX4S: BEFORE "fx4m"; AFTER "fx4s" (the phone music library shows only in the open boombox and is not reopened at a phone launch). FX4M: BEFORE "fx4a"; AFTER "fx4m" (music carries on across pages and stops on Home; the Guide tab on the Inbox). FX4A: BEFORE "h1b"; AFTER "fx4a" (the boombox, AI Agent Tasks, the Oracle pages and the calendar on phones). H1B: BEFORE "h1"; AFTER "h1b" (no mist on Home or the composer; room under the mist at the end of card-view and proposals). H1: BEFORE "g1"; AFTER "h1" (the home tabs, Search and the storefront badge). HOTFIX-G1: BEFORE "lr4b"; AFTER "g1" (phone layouts restored; only the controls under the Guide tab moved). LR-4B: BEFORE "lr4"; AFTER "lr4b" (the storefront menu draws whichever loads first). LR-4: BEFORE "lr3b"; AFTER "lr4" (Get found). LR-3B: BEFORE "lr3"; AFTER "lr3b" (nothing to tap under the Guide tab on the phone). LR-3: BEFORE "lr2b"; AFTER "lr3" (Inbound, the storefront Message button). LR-2B: BEFORE "lr2"; LR-2: BEFORE "lr1b".
    // NAMED (Nov 29 2026, CB2B): BEFORE "cb1"; AFTER "cb2" (the listing page, the Checkout sheet, the order page, Stock and Local pickup, the bar on a listing for members)
    // NAMED (Nov 29 2026, CB3B): BEFORE "cb2"; AFTER "cb3" (the order page's shipping, delivery, pickup and service steps, the refund sheet, the dispute form and answer, Moderation's Disputes tab).
    // NAMED (Nov 30 2026, CB4): BEFORE "cb3"; AFTER "cb4" (the Create sheet to the board, the composer's Offer making its listing in one step, the posted sheet).
    // NAMED (Dec 2 2026, CB8): BEFORE "cb7"; AFTER "cb8" (the clip's sound kept: the camera's AAC copied as it is, a soundless result refused, the sound read from the clip's own boxes).
    // NAMED (Dec 6 2026, MG-A): BEFORE "fl1"; AFTER "mga" (live comments, Tip BFC and Share on the Live viewer screen, the Live font back to the app's own). (FL1: BEFORE "cf1")
    // NAMED (Dec 3 2026, CF1): BEFORE SHELL_REV "cb8"; AFTER "cf1"
    // NAMED (Dec 7 2026, MG-BB): BEFORE "mga"; AFTER "mgb" (MG-B: Live photos and camera layouts, the pinned product with Buy over the live, the slow connection note, the portrait stream never stretched).
    // NAMED (Dec 7 2026, LT): BEFORE "mgb"; AFTER "lt" (LT: the host's Tools button for Photo, Layout and Product, and the host's camera zoom in Split and Corner).
    // NAMED (Dec 9 2026, LC): BEFORE "lt"; AFTER "lc" (LC: Home's Live button with the word LIVE, the host's LIVE pill, the host's chat).
    // NAMED (Dec 10 2026, CT): BEFORE "bzc2"; AFTER "ct" (CT: the coin tip effect on Live with its sounds, the BFC-received sparkle, Tip BFC with its count on your own posts).
    // NAMED (Dec 10 2026, BZC2): BEFORE "bzc"; AFTER "bzc2" (BZC2: the approved coin also on the profile's Wallet button, the dashboard's BFC Wallet card and big in the wallet's balance card). BZC: BEFORE "lc", the coin image in the feed, Live and Lead Radar.
    // NAMED (Dec 10 2026, PB): BEFORE "ct"; AFTER "pb" (PB: the fuller post buttons: maroon Like with the Sunburst, cosmic Save, white Share with its swoosh, the 40 px coin).
    // NAMED (Dec 11 2026, SCM-2): BEFORE "pb"; AFTER "scm" (save counts on posts and Market listings, the Market listing rail as PB's buttons)
    // NAMED (Dec 11 2026, TP): BEFORE "scm"; AFTER "tp" (the own-post wallet sheet, the Tip sheet, the shared cosmic sheet). GL: BEFORE "tp"; AFTER "gl" (the glass finish)
    // NAMED (Dec 11 2026, AU): BEFORE "gl"; AFTER "au" (Who engaged, Your audience, the agent reach-out)
    // SB 2026-12-21: SHELL_REV "sb1" (Stage B: the Oracle's READ chips, proposals, brief and alerts; HQ's Freedom, Connections and Activate). BEFORE: "sb1"
    // CMD 2026-12-22: SHELL_REV "cmd1" (Termaximus's orders this week on HQ Lessons). BEFORE: "act1"
    // SC 2026-12-23: SHELL_REV "sc1" (the Oracle's fallback line). BEFORE: "cmd1"
    // FW 2026-12-23: SHELL_REV "fw1" (the first win in 10 minutes). BEFORE: "sc1"
    // SD 2026-12-24: SHELL_REV "sd1" (Stage D, the moat). BEFORE: "fw1"
    // SNH 2026-12-25: SHELL_REV "snh1" (Never harm, Stories, the USD gift confirm). BEFORE: "se1"
    check("I10. a new deploy deletes the older bf-shell cache on activate and keeps its own", sw.deleted.join(",") === "bf-shell-old0000" && sw.caches.has("bf-shell-abc1234-snd1" /* SNH 2026-12-25: SHELL_REV snh1, BEFORE se1. ACT 2026-12-22: SHELL_REV act1, BEFORE sb1. SB 2026-12-21: SHELL_REV sb1, BEFORE SA's sa1. PIFX 2026-12-21: SHELL_REV id3, BEFORE PIDB's id2. PIDB 2026-12-20: SHELL_REV id2, BEFORE PID's. PID 2026-12-20: SHELL_REV tm1 replaced. TM 2026-12-20: SHELL_REV tm1, BEFORE tf1. TF 2026-12-20: SHELL_REV tf1 (the floating Termaximus sends the time zone). BEFORE: mc1 */ /* NAMED (Dec 19 2026, MC): BEFORE lx1; AFTER mc1 (My Chart: Chiron, the living sigil and the Cosmic Calendar; mychart.html, oracle.html) */ /* NAMED (Dec 18 2026, OM): BEFORE -or1 */ /* NAMED (Dec 17 2026, OB): BEFORE -lt1 */ /* NAMED (Dec 17 2026, LT): BEFORE -ld */ /* NAMED (Dec 16 2026, LDV): BEFORE -f5 */ /* NAMED (Dec 16 2026, FX5): BEFORE -f4 */ /* NAMED (Dec 15 2026, FX4): BEFORE -f3 */ /* NAMED (Dec 15 2026, FX3): BEFORE -f2 */ /* NAMED (Dec 15 2026, FX2): BEFORE -mg */) /* NAMED (Dec 14 2026, MGC): BEFORE -fx */ /* NAMED (Dec 14 2026, FXB): BEFORE -rv */ /* NAMED (Dec 13 2026, RV): BEFORE -ms */ /* NAMED (Dec 12 2026, MS): BEFORE -lg */ /* NAMED (Dec 12 2026, LG): BEFORE -au */ /* NAMED (Nov 23 2026, LR-1): BEFORE -p33 */ && sw.caches.has("someone-else"),
      sw.deleted.join(","));

    // requests it must never handle
    sw.puts.length = 0;
    const NEVER_REQ = [
      ["GET /api/wallet on this origin", sw.req("/api/wallet")],
      ["GET /api/me/export on this origin", sw.req("/api/me/export")],
      ["GET /api/unsubscribe (proxied by Netlify)", sw.req("/api/unsubscribe", { mode: "navigate" })],
      ["the API on its own origin", sw.req(API + "/api/wallet")],
      ["the sign-in page", sw.req("/app.html", { mode: "navigate" })],
      ["the sign-in page by its short path", sw.req("/app", { mode: "navigate" })],
      ["billing", sw.req("/billing.html", { mode: "navigate" })],
      ["reset-password", sw.req("/reset-password.html?token=abc", { mode: "navigate" })],
      ["verify-email", sw.req("/verify-email?token=abc", { mode: "navigate" })],
      ["a POST to a listed page", sw.req("/dashboard.html", { method: "POST", mode: "navigate" })],
      ["a script it does not list", sw.req("/scripts/unknown.js")],
      ["a font from another origin", sw.req("https://fonts.googleapis.com/css2?family=Orbitron")]
    ];
    const handled = [];
    for (const [label, r] of NEVER_REQ) { const out = await sw.dispatch("fetch", { request: r }); if (out.responded) handled.push(label); }
    check("I11. it never takes on /api, another origin, a write, the sign-in and billing pages, or a file it does not list",
      handled.length === 0 && sw.puts.length === 0, handled.join(" | ") + " / puts " + sw.puts.map(p => p.key).join(","));

    // a listed page: network first, cached, served from cache offline
    const dashNav = await sw.dispatch("fetch", { request: sw.req("/dashboard", { mode: "navigate" }) });
    check("I12. online, a listed page comes from the network and is cached under its .html name",
      dashNav.responded && (await dashNav.res.clone().text()).indexOf(ORIGIN + "/dashboard") !== -1 && sw.puts.some(p => p.key === "/dashboard.html"), sw.puts.map(p => p.key).join(","));
    await sw.dispatch("fetch", { request: sw.req("/scripts/bf-offline.js") });
    check("I13. online, a listed static file is cached", sw.puts.some(p => p.key === "/scripts/bf-offline.js"));
    sw.setOnline(false);
    const offDash = await sw.dispatch("fetch", { request: sw.req("/dashboard.html?tab=1", { mode: "navigate" }) });
    check("I14. offline, a listed page opens from the cache", offDash.responded && offDash.res && offDash.res.status === 200 && (await offDash.res.text()).indexOf("/dashboard") !== -1);
    const offOther = await sw.dispatch("fetch", { request: sw.req("/marketplace.html", { mode: "navigate" }) });
    const otherText = offOther.res ? await offOther.res.text() : "";
    check("I15. offline, a page it does not keep says plainly it needs a connection, and was never cached",
      offOther.responded && offOther.res.status === 503 && /needs a connection/.test(otherText) && !sw.puts.some(p => /marketplace/.test(p.key)), offOther.res && offOther.res.status);
    sw.setOnline(true);
    await sw.dispatch("fetch", { request: sw.req("/marketplace.html", { mode: "navigate" }) });
    check("I16. online, a page it does not keep is fetched and not cached", !sw.puts.some(p => /marketplace/.test(p.key)));
    check("I17. it holds no sync, background-fetch or request store anywhere", !/addEventListener\("(sync|periodicsync|backgroundfetch\w*)"/.test(FILES[SW]) && !/\bSyncManager\b|\.sync\.register\(/.test(FILES[SW] + FILES[OFF]));
  }

  // ════ II. the saved copy ════
  console.log("\n══ II. bf-offline.js: the saved copy ══");
  {
    const READS = {
      "/api/wallet": WALLET_BODY, "/api/auth/me": ME_BODY, "/api/business-profile": { business_name: "Rose Co", api_key: "sk-live-1", stripe_account_id: "acct_PAY1" },
      "/api/ai/tasks?limit=25": { tasks: [{ id: "a1", status: "completed" }] }, "/api/ai/tasks/a1": { task: { id: "a1", output: "done", refresh_token: TOKEN } },
      "/api/agents": { agents: [{ type: "seo" }] }, "/api/agents/seo": { agent: { type: "seo", last_run_at: "2026-10-20" } }, "/api/your-data": YD.describe(),
      "/api/me/export": { manifest: { complete: true }, users: [{ email: "owner+bftest@example.com" }] }, "/api/billing/portal": { url: "https://billing.example/x" },
      "/api/command-center": { needs: [] }, "/api/wallet/recipient?username=bob": { username: "bob" }, "/api/agents/sales/leads": { leads: [{ email: "lead+bftest@example.com" }] },
      "/api/auth/refresh": { token: TOKEN }, "/api/messages": { messages: [] }
    };
    const net = url => { const k = url.slice(API.length); return READS[k] ? json(READS[k]) : json({ error: "nope" }, 404); };
    const loadAll = async p => { for (const k of Object.keys(READS)) await p.w.fetch(API + k, { headers: { Authorization: "Bearer " + TOKEN } }).then(r => r.json()).catch(() => null); await flush(); };

    const offP = page({ html: FIXTURE, net });
    await loadAll(offP);
    check("II1. with the setting off (the default), nothing is saved: no database is even opened", offP.idb.log.opens === 0 && offP.idb.rows().length === 0 && offP.w.BFOffline.enabled() === false,
      offP.idb.log.opens + " opens");

    const onP = page({ html: FIXTURE, net });
    onP.w.BFOffline.setEnabled(true);
    check("II2. turning it on stores only the setting", onP.w.localStorage.getItem("bf_offline_copy") === "on");
    await loadAll(onP);
    const keys = onP.idb.rows().map(r => r.key).sort();
    const WANT = ["/api/agents", "/api/agents/seo", "/api/ai/tasks/a1", "/api/ai/tasks?limit=25", "/api/auth/me", "/api/business-profile", "/api/wallet", "/api/your-data"];
    check("II3. with it on, exactly the listed reads are saved: tasks and results, business profile, agents and last runs, wallet, account, Your data",
      JSON.stringify(keys) === JSON.stringify(WANT), keys.join(","));
    check("II4. never saved: the data export, billing, the token refresh, other members' details (recipient lookup, leads), or a page it does not list",
      ["/api/me/export", "/api/billing/portal", "/api/auth/refresh", "/api/wallet/recipient?username=bob", "/api/agents/sales/leads", "/api/command-center", "/api/messages"].every(k => keys.indexOf(k) === -1));
    // The Your data description is public copy (it names Stripe and API keys as things BizForce stores); every other copy is member data.
    const allBodies = onP.idb.rows().filter(r => r.key !== "/api/your-data").map(r => r.body).join("\n");
    check("II5. no saved copy holds a token, a Stripe id, a card or a key", allBodies.indexOf(TOKEN) === -1 && !/cus_|sub_PAY|4242|sk-live|stripe|"card"|access_token|refresh_token|api_key/i.test(allBodies),
      (allBodies.match(/cus_\w+|sub_PAY\w*|4242|sk-live-\d|stripe\w*|access_token|refresh_token|api_key/gi) || []).join(","));
    const me = JSON.parse((onP.idb.rows().find(r => r.key === "/api/auth/me") || { body: "{}" }).body);
    check("II6. /api/auth/me is saved without its subscription row; the account details stay", me.subscription === undefined && me.user && me.user.email === "owner+bftest@example.com" && me.access.active === true,
      Object.keys(me).join(","));
    const wal = JSON.parse((onP.idb.rows().find(r => r.key === "/api/wallet") || { body: "{}" }).body);
    check("II7. the wallet's balance and history are saved", wal.balance === 1250 && wal.transactions && wal.transactions[0].amount === 100);
    check("II8. each copy carries the time it was saved", onP.idb.rows().every(r => typeof r.savedAt === "number" && Math.abs(Date.now() - r.savedAt) < 60000));
    const before = onP.idb.rows().length;
    await onP.w.fetch(API + "/api/wallet/transfer", { method: "POST", headers: { Authorization: "Bearer " + TOKEN }, body: "{}" }).catch(() => null);
    await onP.w.fetch(API + "/api/business-profile", { method: "PUT", body: "{}" }).catch(() => null);
    await flush();
    check("II9. a write is sent as normal online and never saved", onP.idb.rows().length === before && onP.calls.filter(c => c.method !== "GET").length === 2);
    // a 401 or 402 is not saved
    const p402 = page({ html: FIXTURE, on: true, net: () => json({ error: "subscription required" }, 402) });
    await p402.w.fetch(API + "/api/wallet"); await flush();
    check("II10. a refused read (402) is not saved", p402.idb.rows().length === 0);

    // limits
    const big = page({ html: FIXTURE, on: true, net: url => json({ task: { id: url.slice(-2), output: "x".repeat(url.endsWith("99") ? 1100000 : 900000) } }) });
    for (let i = 10; i < 18; i++) { await big.w.fetch(API + "/api/ai/tasks/t" + i); await flush(); }
    await big.w.fetch(API + "/api/ai/tasks/t99"); await flush();
    const total = big.idb.rows().reduce((a, r) => a + r.body.length, 0), bigKeys = big.idb.rows().map(r => r.key);
    check("II11. the copy stays within about 5 MB: the oldest are removed first", total <= 5 * 1024 * 1024 && bigKeys.indexOf("/api/ai/tasks/t10") === -1 && bigKeys.indexOf("/api/ai/tasks/t17") !== -1,
      total + " chars, " + bigKeys.length + " copies");
    check("II12. a single response over 1 MB is not saved", bigKeys.indexOf("/api/ai/tasks/t99") === -1);

    // turning it off deletes at once
    onP.w.BFOffline.setEnabled(false);
    check("II13. turning it off deletes the copy at once, and the setting", onP.idb.log.deletes.indexOf("bf-offline") !== -1 && onP.idb.rows().length === 0 && onP.w.localStorage.getItem("bf_offline_copy") === null);
    await loadAll(onP);
    check("II14. ... and nothing more is saved after it", onP.idb.rows().length === 0);
    // the toggle on a page does the same
    const tg = page({ html: "<!DOCTYPE html><body><div id=\"slot\"></div></body>", on: true, net });
    tg.w.BFOffline.mountSetting(tg.doc.getElementById("slot"));
    const box = tg.doc.getElementById("bfOfflineToggle");
    check("II15. the setting shows as \"" + YD.DEVICE_COPY.setting + "\", ticked when on", !!box && box.checked === true && tg.doc.getElementById("slot").textContent.indexOf(YD.DEVICE_COPY.setting) !== -1);
    box.checked = false; box.dispatchEvent(new tg.w.Event("change"));
    check("II16. unticking it deletes the copy and says so", tg.idb.log.deletes.indexOf("bf-offline") !== -1 && tg.w.localStorage.getItem("bf_offline_copy") === null &&
      /deleted/.test(tg.doc.querySelector(".bf-offline-status").textContent));
    const fresh = page({ html: "<!DOCTYPE html><body><div id=\"slot\"></div></body>", net });
    fresh.w.BFOffline.mountSetting(fresh.doc.getElementById("slot"));
    check("II17. it is off by default", fresh.doc.getElementById("bfOfflineToggle").checked === false);
  }

  // ════ III. offline ════
  console.log("\n══ III. offline ══");
  {
    const SAVED_AT = Date.UTC(2026, 9, 20, 9, 5);
    const seeded = () => { const idb = fakeIDB(); idb.seed("/api/wallet", { balance: 777, transactions: [] }, SAVED_AT); return idb; };

    const p = page({ html: FIXTURE, on: true, idb: seeded(), net: netDown, script: LOAD_WALLET });
    await flush();
    const text = bannerText(p.doc) || "";
    check("III1. offline with a copy, the page shows the saved data", p.doc.getElementById("balance").textContent === "Balance 777" && p.w.walletStatus === 200, p.doc.getElementById("balance").textContent);
    check("III2. ... under the banner \"Offline — showing your saved copy from <date, time>. Nothing can be sent or changed until you're back online.\"",
      SAVED_RE.test(text) && /2026/.test(text), text);
    const banner = p.doc.getElementById("bf-offline-banner");
    check("III3. the banner is at the top of the page and is announced (role=status)", !!banner && p.doc.body.firstElementChild === banner && banner.getAttribute("role") === "status");
    const enabledWrites = WRITE_IDS.filter(id => !p.doc.getElementById(id).disabled);
    check("III4. every write button (run task, send BFC, save, buy, approve, delete, a submit input) is disabled", enabledWrites.length === 0, enabledWrites.join(","));
    check("III5. each says why", WRITE_IDS.every(id => p.doc.getElementById(id).title === "Offline: nothing can be sent or changed until you're back online."));
    check("III6. navigation and Sign Out stay usable", !p.doc.getElementById("navBtn").disabled && !p.doc.getElementById("signOut").disabled);
    const late = p.doc.createElement("button"); late.id = "late"; late.textContent = "Approve"; p.doc.body.appendChild(late);
    p.doc.getElementById("deleteBtn").disabled = false;
    await flush();
    check("III7. a button the page draws later, or re-enables, is disabled again", late.disabled === true && p.doc.getElementById("deleteBtn").disabled === true);
    const ev = new p.w.Event("submit", { cancelable: true, bubbles: true });
    p.doc.getElementById("saveForm").dispatchEvent(ev);
    check("III8. a form cannot submit", ev.defaultPrevented && p.w.submitted === 0, p.w.submitted);
    const before = p.calls.length;
    let refused = null;
    await p.w.fetch(API + "/api/wallet/transfer", { method: "POST", body: "{}" }).then(() => { refused = false; }, e => { refused = e; });
    check("III9. a write attempted anyway is refused here, never sent", refused && /nothing can be sent/.test(refused.message) && p.calls.length === before, refused && refused.message);
    // back online: a reload, and nothing that was refused is sent
    p.w.dispatchEvent(new p.w.Event("online"));
    await flush();
    check("III10. back online the page reloads (the banner clears and fresh data loads)", p.reloads.length === 1, p.reloads.length);
    check("III11. nothing was queued: the refused write is never sent, then or after", p.calls.filter(c => c.method !== "GET").length === 0, p.calls.map(c => c.method + " " + c.url).join(" | "));

    // two copies of different ages: the oldest is the time shown
    const idb2 = seeded(); idb2.seed("/api/business-profile", { business_name: "Rose" }, SAVED_AT + 86400000);
    const p2 = page({ html: FIXTURE, on: true, idb: idb2, net: netDown });
    await p2.w.fetch(API + "/api/business-profile").catch(() => null); await flush();
    const t1 = bannerText(p2.doc);
    await p2.w.fetch(API + "/api/wallet").catch(() => null); await flush();
    const t2 = bannerText(p2.doc);
    check("III12. the banner shows the oldest saved time on the page", t1 !== t2 && SAVED_RE.test(t2) && /20/.test(SAVED_RE.exec(t2)[1]), t1 + " → " + t2);

    // no copy
    const n = page({ html: FIXTURE, on: true, net: netDown, script: LOAD_WALLET });
    await flush();
    check("III13. offline without a copy, the page says plainly it needs a connection", bannerText(n.doc) === NEEDS && n.doc.getElementById("err").textContent === "could not load", bannerText(n.doc));
    check("III14. ... and its write buttons are disabled too", WRITE_IDS.every(id => n.doc.getElementById(id).disabled));
    const nOff = page({ html: FIXTURE, idb: seeded(), net: netDown, script: LOAD_WALLET });
    await flush();
    check("III15. with the setting off, an old copy is never shown: the page needs a connection", bannerText(nOff.doc) === NEEDS && nOff.idb.log.opens === 0);

    // 401 and 402 are answers, not offline
    for (const status of [401, 402]) {
      const q = page({ html: FIXTURE, on: true, idb: seeded(), net: () => json({ error: "no" }, status), script: LOAD_WALLET });
      await flush();
      check("III16. a " + status + " is not treated as offline: the page gets the " + status + ", no saved copy, no banner, nothing disabled",
        q.w.walletStatus === status && q.doc.getElementById("balance").textContent !== "Balance 777" && bannerText(q.doc) === null && WRITE_IDS.every(id => !q.doc.getElementById(id).disabled) &&
        q.w.BFOffline.isOffline() === false, q.w.walletStatus + " " + bannerText(q.doc));
    }
    // a cancelled request is not offline either
    const ab = page({ html: FIXTURE, on: true, idb: seeded(), net: () => { const e = new Error("aborted"); e.name = "AbortError"; return Promise.reject(e); } });
    let abErr = null; await ab.w.fetch(API + "/api/wallet").catch(e => { abErr = e; }); await flush();
    check("III17. a cancelled request (AbortError) is passed on, not answered from the copy", abErr && abErr.name === "AbortError" && bannerText(ab.doc) === null);

    // a real page: wallet.html's markup, offline
    const walletHtml = FILES[WALLET].replace(/<script[\s\S]*?<\/script>/g, "");
    const wp = page({ html: walletHtml, file: WALLET, on: true, idb: seeded(), net: netDown });
    await wp.w.fetch(API + "/api/wallet").catch(() => null); await flush();
    const open = [...wp.doc.querySelectorAll("button, input[type=submit]")].filter(b => !b.disabled && !b.closest("nav") && !b.closest("[data-offline-ok]"));
    check("III18. on wallet.html offline, Send BFC and Confirm are disabled, with every other button outside navigation",
      wp.doc.getElementById("send-btn").disabled && wp.doc.getElementById("send-confirm-btn").disabled && open.length === 0, open.map(b => b.id || b.textContent).join(","));
  }

  // ════ IV. every sign-out path clears every per-member key ════
  console.log("\n══ IV. sign-out clears every per-member key, cache and copy ══");
  {
    /* Every storage key in the frontend, found by reading every page and script, must be on one of these lists.
       BEFORE (frontend c57bad5): sign-out cleared bf_token, bf_refresh, bf_user and the offline copy only, inline on each path.
       AFTER: one shared scripts/bf-session.js clearDevice() clears PER_USER on every path; KEPT stays, each for its reason. */
    /* NAMED BEFORE → AFTER (Oct 29 2026, Block 4b, the element palettes). BEFORE: PER_USER had 9 keys and bf_theme was KEPT.
       AFTER: 10; bf_theme moved here from KEPT, so sign-out clears the member's cached themes (their look and their backdrop
       photo's address) and the sign-in page shows the original look.
       NAMED BEFORE → AFTER (Oct 30 2026, the BizForce music player). BEFORE: PER_USER had 10 keys. AFTER: 11; bf_music
       (the player's track, position, volume, queue and settings, for the member signed in) is cleared at sign-out.
       NAMED BEFORE → AFTER (Nov 10 2026, orbit top half). BEFORE: PER_USER had 11 keys. AFTER: 12; bf_main_boxes (the two
       tools the member chose with Swap for the dashboard's main boxes, scripts/bf-orbit.js) is the member's choice, so
       sign-out clears it.
       NAMED BEFORE → AFTER (Nov 19 2026, HQ1). BEFORE: PER_USER had 12 keys. AFTER: 14; bf_hq_view and bf_hq_orbit (the phone
       dashboard's card view and orbit choice, scripts/bf-hq-views.js, the device copy of user_preferences.hq_card_view and
       hq_orbit) are the member's choices, so sign-out clears them.
       NAMED BEFORE → AFTER (Nov 21 2026, FX2). BEFORE: PER_USER had 14 keys. AFTER: 15; bf_agents_view (the phone Agent Directory's
       view, scripts/bf-agents-views.js, the device copy of user_preferences.agents_card_view) is the member's choice, so sign-out clears it.
       NAMED BEFORE → AFTER (Nov 25 2026, H1). BEFORE: PER_USER had 15 keys. AFTER: 16; bf_recent_searches (Home's recent searches,
       scripts/bf-home-tabs.js) is what the member searched for, so sign-out clears it.
       NAMED BEFORE → AFTER (Dec 11 2026, AU). BEFORE: PER_USER had 16 keys. AFTER: 17; bf_au_hint_seen (the member saw "Tap a number
       to see who", scripts/bf-feed.js; the server keeps it too, user_preferences.au_hint_seen_at) is the member's, so sign-out clears it.
       PIFX 2026-12-21. BEFORE: PER_USER had 17 keys. AFTER: 19; bf_av_seen (which new posts' rings the member has seen,
       scripts/bf-avatar.js) and bf_gift_sounds (the device copy of the member's Gift sounds setting, scripts/bf-bag.js; the server
       keeps it, member_support.gift_sounds) are the member's, so sign-out clears them. */
    const PER_USER = ["bf_token", "bf_refresh", "bf_user", "bf_offline_copy", "bizforce_ai_mailbox", "bf_agent_memories", "bf_oracle_name", "bf_oracle_date", "bf_main_boxes", "bf_hq_view", "bf_hq_orbit", "bf_agents_view", "mcTargetGoalConversions", "bf_theme", "bf_music", "bf_recent_searches", "bf_au_hint_seen", "bf_av_seen", "bf_gift_sounds", "bf_header_photo" /* POL 2026-12-25: the account button's photo. BEFORE 19 keys, AFTER 20 */];   // PIFX 2026-12-21: BEFORE 17 keys. AFTER 19 (the NAMED note above)
    const SESSION_PREFIX = "bf_tmx_insight:";
    /* NAMED BEFORE → AFTER (Oct 28 2026, Termaximus Guide mode). BEFORE: sign-out cleared one sessionStorage prefix,
       "bf_tmx_insight:". AFTER: two, ["bf_tmx_insight:", "bf_tmx_trail"]; bf_tmx_trail is Guide mode's last five pages
       in this tab (scripts/termaximus-presence.js), a per-member session key, so IV0 lists it and sign-out clears it. */
    /* NAMED BEFORE → AFTER (Oct 31 2026, the music player's three stages). BEFORE: ["bf_tmx_trail"]. AFTER: and bf_music_live, the
       music player's "music has played in this tab and was not stopped" (scripts/bf-music.js LIVE_KEY), per member, cleared at sign-out. */
    /* NAMED BEFORE → AFTER (Nov 13 2026, S3). BEFORE: ["bf_tmx_trail", "bf_music_live"]. AFTER: and bf_card_pick, the card the
       card maker's picker last opened in this tab (one of the member's card ids), per member, cleared at sign-out. */
    const SESSION_KEYS = ["bf_tmx_trail", "bf_music_live", "bf_card_pick"];
    /* NAMED BEFORE → AFTER (Oct 29 2026, "Termaximus chat box can be moved like the mist"). BEFORE: KEPT had 14 keys.
       AFTER: 15; tmx_chat_pos is where the Termaximus chat box was dragged (scripts/termaximus-presence.js), a device
       preference like tmx_presence_pos, so sign-out leaves it and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Oct 29 2026, Block 4a, the theme engine). BEFORE: KEPT had 15 keys. AFTER: 16; bf_theme is
       scripts/bf-theme.js's device display cache of the member's themes, read before first paint so a page shows its
       look without a flash; it is applied only for the member it belongs to (or nobody), and bf-session.js names it.
       NAMED BEFORE → AFTER (Oct 29 2026, Block 4b). BEFORE: KEPT had 16 keys, bf_theme among them. AFTER: 15; bf_theme is on
       PER_USER above, cleared at sign-out.
       NAMED BEFORE → AFTER (Oct 30 2026, the Executive command deck). BEFORE: KEPT had 15 keys. AFTER: 16; bf_exec_tab is
       the deck's last tab on this device (scripts/bf-exec-deck.js), a display choice like bf_active_calendar, so sign-out
       leaves it and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Oct 30 2026, the BizForce boombox). BEFORE: KEPT had 16 keys. AFTER: 17; bf_boombox is where
       the music boombox sits on this device and whether it is minimised (scripts/bf-boombox.js), a display choice like
       tmx_presence_pos, so sign-out leaves it and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Nov 1 2026, B10, Termaximus's suggestions). BEFORE: KEPT had 17 keys. AFTER: 18; bf_tmx_not_now
       is which suggestions were set aside with "Not now" on this device and until when (scripts/termaximus-presence.js):
       fixed rule names and times, no member data, so sign-out leaves it and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Nov 7 2026, TikTok posting). BEFORE: KEPT had 18 keys. AFTER: 19; bf_oauth_return is which
       sign-in (the word youtube or tiktok) is coming back to the Social page in this tab (sessionStorage, scripts/youtube.js
       and scripts/tiktok.js), cleared when that return is handled: no member data, so sign-out leaves it and bf-session.js's
       LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Nov 8 2026, Etsy store connection, migration 181). BEFORE: KEPT had 19 keys. AFTER: 20;
       bf_store_return is which store's page (the word etsy or shopify) the member left the Store page for in this tab
       (sessionStorage, scripts/store-connect.js), removed when that return is read: no member data, so sign-out leaves it
       and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Nov 10 2026, dashboard tabs). BEFORE: KEPT had 20 keys, and the scan below found keys only in
       direct localStorage / sessionStorage calls. AFTER: 21; bf_cc_tab is the dashboard Command Center's last tab in this
       browser tab (sessionStorage), a display choice like bf_exec_tab, so sign-out leaves it and bf-session.js's LEFT ON
       PURPOSE list names it. Both tab keys are now stored by scripts/bf-tabs.js through its store() helper, which the
       direct-call scan cannot read, so the scan also reads each page's window.BFTabs.create({ storage: { kind, key } })
       (a literal key or a var/const holding one). Without that, bf_exec_tab looked unused here.
       NAMED BEFORE → AFTER (Nov 10 2026, orbit top half). BEFORE: KEPT had 21 keys, bf_dashboard_order and bf_dashboard_custom
       among them, and DYNAMIC read scripts/bf-dashboard-order.js. AFTER: 20; the dashboard's card ordering (that module and
       settings.html's control) is retired, so both keys and the DYNAMIC entry go; bf_orbit_portal is added, which orbit portal
       is open in this browser tab (sessionStorage, scripts/bf-orbit.js), a display choice like bf_cc_tab, so sign-out leaves it
       and bf-session.js's LEFT ON PURPOSE list names it.
       NAMED BEFORE → AFTER (Nov 11 2026, agent tabs). BEFORE: KEPT had 20 keys. AFTER: 21; bf_ag_tab_<agent> is which tab an
       agent page opens on in this browser tab (sessionStorage, through scripts/bf-tabs.js from scripts/agent-profile.js, one
       key per agent type), a display choice like bf_cc_tab, so sign-out leaves it and bf-session.js's LEFT ON PURPOSE list
       names it. The scan reads its key as the literal prefix "bf_ag_tab_" (AG_TAB_KEY = "bf_ag_tab_" + AGENT_TYPE).
       NAMED BEFORE → AFTER (Nov 11 2026, card QR optional, editor tabs). BEFORE: KEPT had 21 keys. AFTER: 22; bf_card_ed_tab
       is which editing tab the card maker (digital-cards.html) opens on in this browser tab (sessionStorage, through
       scripts/bf-tabs.js), a display choice like bf_cc_tab, so sign-out leaves it and bf-session.js's LEFT ON PURPOSE list
       names it. */
    const KEPT = {
      bf_open: "this app open's loading screen has played, in this browser tab",   // POL 2026-12-25 (scripts/bf-opening.js). BEFORE: not a key
      bf_ag_tab_: "which tab each agent page opens on, in this browser tab (bf_ag_tab_<agent>)",
      bf_card_ed_tab: "which editing tab the card maker opens on, in this browser tab",
      bf_orbit_portal: "which dashboard orbit portal is open, in this browser tab",
      bf_cc_tab: "which Command Center tab the dashboard opens on, in this browser tab",
      bf_oauth_return: "which sign-in, youtube or tiktok, is coming back to the Social page in this tab",
      bf_store_return: "which store's page, etsy or shopify, the Store page is coming back from in this tab",
      bf_exec_tab: "which tab the Executive command deck opens on",
      bf_home_tab: "which Home tab opens, Local, Following or Market, on this device",   // NAMED (Nov 25 2026, H1)
      bf_tmx_not_now: "which Termaximus suggestions were set aside with Not now on this device",
      // ACT 2026-12-22: bf_act_burst, the Activate card's light-ring burst plays once per member on this device. BEFORE: not a key.
      bf_act_burst: "which members on this device already saw the Activate card's light-ring burst (a display memory, ids only)",
      bf_boombox: "where the music boombox sits and whether it is minimised",
      bf_lvbag_: "where the Live donation bag sits on this device, for the host and for a viewer (bf_lvbag_<role>)",   // PIFX 2026-12-21. BEFORE: none
      bf_editor_theme: "the editor's look", bf_recent_highlights: "the editor's recent colours", bf_recent_textcolors: "the editor's recent colours",
      tmx_presence_active: "Termaximus on or off", tmx_presence_pos: "where Termaximus sits", tmx_mist_corner: "where Termaximus sits",
      tmx_chat_pos: "where the Termaximus chat box sits",
      tmx_agent_language: "the language Termaximus speaks", oracle_corner_star_pos: "where an Oracle widget sits", bf_oracle_moon_pos: "where an Oracle widget sits",
      bf_active_calendar: "which calendar is shown", bf_agent_order: "card order",
      bf_return_to: "the public page to return to after signing in; app.html must still find it",
      // SD 2026-12-24: bf_ref, an invite code from a /join/ link, kept while signed out. BEFORE: not a key.
      bf_ref: "an invite code from a /join/ link and when it was kept, set while signed out, sent once with Create Account and then removed; it names no member and app.html must still find it after a sign-out"
    };
    // Calls whose key is a parameter, each read here as a helper over keys that are on the lists.
    /* NAMED (Nov 19 2026, HQ1): scripts/bf-hq-views.js stores through readLocal(k) / writeLocal(k, v) (each in try/catch), so
       its call's key is the parameter k: DYNAMIC names it, and the scan reads that file's keys from its one declaration,
       var VIEW_KEY = "bf_hq_view", ORBIT_KEY = "bf_hq_orbit" (HQ_KEYS below). BEFORE: no helper there. */
    /* NAMED (Dec 10 2026, CT): scripts/bf-coin-sound.js reads and writes its mark through readMark(k) / writeMark(k, v), k from its one
       declaration markKey(): "bf_bfc_heard:" + the member's id (BFC_HEARD below). KEPT at sign-out, for a stated reason: it names the newest
       received-BFC notice that member already heard, per member (one person's mark never silences another's), so signing back in never
       replays an old sparkle. BEFORE: no such file. */
    const DYNAMIC = { "scripts/bf-session.js": ["key"],"bizdoc.html": ["storageKey"], "scripts/termaximus-guide.js": ["insightCacheKey("], "scripts/bf-hq-views.js": ["k"], "scripts/bf-coin-sound.js": ["k"], "scripts/bf-live-bag.js": ["KEY + M.o.role"] };   // PIFX 2026-12-21: + bf-live-bag.js (LVBAG_KEY below). BEFORE: without it
    const BFC_HEARD = /function markKey\(\) \{ var id = me\(\); return id \? "bf_bfc_heard:" \+ id : null; \}/;
    const HQ_KEYS = /var VIEW_KEY = "(bf_[a-z_]+)", ORBIT_KEY = "(bf_[a-z_]+)";/;
    /* PIFX 2026-12-21: scripts/bf-live-bag.js keys the bag's place by role, KEY + M.o.role, from its one declaration var KEY = "bf_lvbag_"
       (KEPT: a place on this device, like the boombox's). BEFORE: no such file */
    const LVBAG_KEY = /var KEY = "(bf_lvbag_)";/;
    const found = {}, unknown = [];
    (function walk(dir) {
      fs.readdirSync(dir, { withFileTypes: true }).forEach(d => {
        const p = path.join(dir, d.name);
        if (d.isDirectory()) { if (!/^\.|node_modules/.test(d.name)) walk(p); return; }
        if (!/\.(html|js)$/.test(d.name) || /^test-/.test(d.name)) return;
        const rel = path.relative(FRONTEND, p).replace(/\\/g, "/");
        const text = FILES[rel] !== undefined ? FILES[rel] : lf(fs.readFileSync(p, "utf8"));
        for (const m of text.matchAll(/(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\(\s*([^,)]+)/g)) {
          const arg = m[1].trim(), lit = /^["']([^"']+)["']$/.exec(arg);
          let key = lit ? lit[1] : null;
          if (!key) { const c = new RegExp("(?:var|const|let)\\s+" + arg.replace(/[^\w$]/g, "") + "\\s*=\\s*\"([^\"]+)\"").exec(text); if (c) key = c[1]; }
          if (key) found[key] = (found[key] || []).concat(rel);
          else if (!(DYNAMIC[rel] || []).some(a => arg.indexOf(a) === 0)) unknown.push(rel + ": " + arg);
        }
        if (rel === "scripts/bf-coin-sound.js" && !BFC_HEARD.test(text)) unknown.push(rel + ": no markKey() declaration of bf_bfc_heard:<id>");   // NAMED (Dec 10 2026, CT)
        if (rel === "scripts/bf-live-bag.js") { const b = LVBAG_KEY.exec(text); if (b) found[b[1]] = (found[b[1]] || []).concat(rel); else unknown.push(rel + ": no KEY declaration of bf_lvbag_"); }   // PIFX 2026-12-21
        if (rel === "scripts/bf-hq-views.js") { const h = HQ_KEYS.exec(text); if (h) [h[1], h[2]].forEach(k => { found[k] = (found[k] || []).concat(rel); }); else unknown.push(rel + ": no VIEW_KEY / ORBIT_KEY declaration"); }
        // The shared tab component's key, named where a page creates its tabs (see the NAMED note above KEPT).
        if (/window\.BFTabs\.create\(/.test(text)) {
          for (const m of text.matchAll(/storage:\s*\{\s*kind:\s*"(?:local|session)",\s*key:\s*([^\s},]+)\s*\}/g)) {
            const arg = m[1].trim(), lit = /^["']([^"']+)["']$/.exec(arg);
            let key = lit ? lit[1] : null;
            if (!key) { const c = new RegExp("(?:var|const|let)\\s+" + arg.replace(/[^\w$]/g, "") + "\\s*=\\s*\"([^\"]+)\"").exec(text); if (c) key = c[1]; }
            if (key) found[key] = (found[key] || []).concat(rel);
            else unknown.push(rel + ": BFTabs storage key " + arg);
          }
        }
      });
    })(FRONTEND);
    /* NAMED (Nov 19 2026, HQ1): a sessionStorage key that starts with one of SESSION_KEYS is cleared at sign-out by that prefix
       (bf-session.js clears PER_USER_SESSION_PREFIXES by prefix): bf_music_live_held, the music player's "paused or stopped
       in this visit" (scripts/bf-music.js HELD_KEY), under bf_music_live. BEFORE: only an exact SESSION_KEYS entry counted. */
    const bySessionPrefix = k => SESSION_KEYS.some(p => k.indexOf(p) === 0);
    const unlisted = Object.keys(found).filter(k => PER_USER.indexOf(k) === -1 && SESSION_KEYS.indexOf(k) === -1 && !bySessionPrefix(k) && !KEPT[k]);
    check("IV0. every storage key in the frontend is either cleared at sign-out or kept for a stated reason (" + Object.keys(found).length + " keys)",
      Object.keys(found).length >= 20 && unlisted.length === 0 && unknown.length === 0, unlisted.concat(unknown).join(", "));
    check("IV0b. ... and the lists are not stale: every key on them is still used", PER_USER.concat(SESSION_KEYS, Object.keys(KEPT)).filter(k => !found[k]).length === 0,
      PER_USER.concat(SESSION_KEYS, Object.keys(KEPT)).filter(k => !found[k]).join(","));
    check("IV0c. the Termaximus insight cache (sessionStorage) is keyed by the prefix sign-out clears", /var INSIGHT_CACHE_PREFIX = "bf_tmx_insight:";/.test(FILES[GUIDE]));

    // A browser with every key set, and a way to read what is left.
    function store(init) {
      const m = new Map(Object.entries(init));
      return { m, getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k),
        key: i => [...m.keys()][i] || null, get length() { return m.size; } };
    }
    const full = token => { const o = {}; PER_USER.forEach(k => { o[k] = "x"; }); Object.keys(KEPT).forEach(k => { o[k] = "kept"; }); if (token) o.bf_token = TOKEN; else delete o.bf_token; return o; };
    const sess = () => store({ [SESSION_PREFIX + "dashboard.html"]: "{\"text\":\"your insight\"}", bf_tmx_trail: "[{\"page\":\"crm.html\",\"t\":1}]", bf_music_live: "uid", "unrelated-tab-key": "stays" });
    function verdict(ls, ss, idb) {
      const left = PER_USER.filter(k => ls.getItem(k) !== null), lost = Object.keys(KEPT).filter(k => ls.getItem(k) !== "kept");
      const ok = left.length === 0 && lost.length === 0 && ss.getItem(SESSION_PREFIX + "dashboard.html") === null && ss.getItem("unrelated-tab-key") === "stays" &&
        SESSION_KEYS.every(k => ss.getItem(k) === null) &&
        idb.log.deletes.indexOf("bf-offline") !== -1;
      return { ok, why: "left: " + left.join(",") + " / lost: " + lost.join(",") + " / insight " + ss.getItem(SESSION_PREFIX + "dashboard.html") + " / idb " + idb.log.deletes.join(",") };
    }
    // A vm "browser" with bf-session.js loaded, guard mode or data-clear-only.
    function browser(ls, ss, idb, clearOnly, fetchImpl) {
      const replaced = [];
      const ctx = { localStorage: ls, sessionStorage: ss, API_URL: API, AbortController, setTimeout, clearTimeout, console, URL, Promise, Headers,
        indexedDB: idb.api, location: { href: ORIGIN + "/page.html", replace: u => { replaced.push(u); } },
        document: { currentScript: { hasAttribute: n => clearOnly && n === "data-clear-only" } }, fetch: fetchImpl || (async () => ({ ok: true, status: 200 })) };
      ctx.window = ctx;
      vm.createContext(ctx);
      vm.runInContext(FILES[SESSION], ctx);
      return { ctx, replaced };
    }
    const inlineScripts = html => (html.match(/<script>([\s\S]*?)<\/script>/g) || []).map(t => t.slice(8, -9));

    {
      const stub = async () => ({ ok: true, status: 200 });
      const b = browser(store({}), store({}), fakeIDB(), true, stub);
      check("IV1. bf-session.js shares one clearDevice, listing exactly the per-member keys and the insight prefix",
        !!b.ctx.BFSession && typeof b.ctx.BFSession.clearDevice === "function" && JSON.stringify(b.ctx.BFSession.PER_USER_LOCAL.slice().sort()) === JSON.stringify(PER_USER.slice().sort()) &&
        JSON.stringify(b.ctx.BFSession.PER_USER_SESSION_PREFIXES) === JSON.stringify([SESSION_PREFIX].concat(SESSION_KEYS)), b.ctx.BFSession && b.ctx.BFSession.PER_USER_LOCAL.join(","));
      check("IV2. loaded data-clear-only with no session, it does nothing else: no redirect, no fetch wrapper", b.replaced.length === 0 && b.ctx.fetch === stub, b.replaced.join(","));
    }
    // dashboard.html logout()
    {
      const ls = store(full(true)), ss = sess(), idb = fakeIDB();
      let ok = false, why = "";
      try {
        const b = browser(ls, ss, idb, false);
        const code = inlineScripts(FILES[DASH]).find(c => c.indexOf("async function logout()") !== -1);
        vm.runInContext(code, b.ctx); await vm.runInContext("logout()", b.ctx);
        ok = /app\.html/.test(b.replaced.join(","));
      } catch (e) { why = String(e); }
      const v = verdict(ls, ss, idb);
      check("IV3. dashboard.html Sign Out clears every per-member key, the insight cache and the offline copy, and keeps the display choices", ok && v.ok, why || v.why);
    }
    // settings.html Sign Out (no connection)
    {
      const ls = store(full(true)), ss = sess(), idb = fakeIDB();
      let ok = false, why = "";
      try {
        const b = browser(ls, ss, idb, true, async () => { throw new TypeError("Failed to fetch"); });
        const at = FILES[SETTINGS].indexOf("document.getElementById(\"signOutBtn\").addEventListener(\"click\", async function () {");
        const open = FILES[SETTINGS].indexOf("{", FILES[SETTINGS].indexOf("async function ()", at));
        const fn = FILES[SETTINGS].slice(FILES[SETTINGS].indexOf("async function ()", at), s.braceMatch(FILES[SETTINGS], open));
        vm.runInContext("var signingOut = false; var handler = " + fn + ";", b.ctx); await vm.runInContext("handler()", b.ctx);
        ok = /signout-offline/.test(b.replaced.join(","));
      } catch (e) { why = String(e); }
      const v = verdict(ls, ss, idb);
      check("IV4. settings.html Sign Out does the same (here with no connection)", ok && v.ok, why || v.why);
      /* NAMED BEFORE → AFTER (Oct 31 2026, the mist and the boombox on every signed-in page). BEFORE: the tag was
         exactly <script src="/scripts/bf-session.js" data-clear-only></script>. AFTER: it also carries data-music, which
         loads only the music player when signed in (checkMusicPlayer G1); data-clear-only, its place in the head and the
         clear-only return in bf-session.js are unchanged. */
      check("IV5. settings.html loads bf-session.js data-clear-only, in the head, so its own no-renewal sign-out stands",
        // NAMED (Nov 19 2026, PH1): the phone layout's stylesheet link (css/bf-phone.css) now sits last in every head.
        /<script src="\/scripts\/bf-session\.js" data-clear-only data-music><\/script>\n  <script src="\/scripts\/bf-offline\.js"><\/script>\n<link rel="stylesheet" href="\/css\/bf-phone\.css"><!-- NAMED \(Nov 19 2026, PH1\)[^\n]*-->\n?<\/head>/.test(require("./_langTag.js").strip(FILES[SETTINGS], "settings.html")));   // LANG 2026-12-26: without the page's one language script line. BEFORE: FILES[SETTINGS] itself
    }
    // bf-session.js ending a session that cannot be renewed
    {
      const ls = store(full(true)), ss = sess(), idb = fakeIDB();
      ls.removeItem("bf_refresh");
      const b = browser(ls, ss, idb, false, async () => ({ status: 401, ok: false }));
      await b.ctx.fetch(API + "/api/wallet", { headers: { Authorization: "Bearer " + TOKEN } }); await flush();
      const v = verdict(ls, ss, idb);
      check("IV6. bf-session.js ending an expired session does the same", v.ok && /session=expired/.test(b.replaced.join(",")), v.why);
    }
    // your-data.html account delete
    {
      const pg = page({ html: FILES[YOURDATA].replace(/<script[\s\S]*?<\/script>/g, ""), file: YOURDATA, on: true,
        before: w => { const f = full(true); Object.keys(f).forEach(k => w.localStorage.setItem(k, f[k])); w.sessionStorage.setItem(SESSION_PREFIX + "dashboard.html", "x"); w.sessionStorage.setItem("unrelated-tab-key", "stays"); },
        pre: [FILES[SESSION]],
        net: (url) => /\/api\/me\/delete$/.test(url) ? json({ deleted: true, done: [], files: { deleted: 0, queued: 0, kept_for_buyers: 0, not_queued: 0 } }) : json(YD.describe()),
        script: inlineScripts(FILES[YOURDATA]).pop() });
      await flush();
      pg.doc.getElementById("delUsername").value = "owner"; pg.doc.getElementById("delPassword").value = "pw";
      pg.doc.getElementById("deleteForm").dispatchEvent(new pg.w.Event("submit", { cancelable: true, bubbles: true }));
      await flush();
      const v = verdict(pg.w.localStorage, pg.w.sessionStorage, pg.idb);
      check("IV7. deleting the account on your-data.html does the same", v.ok, v.why);
      check("IV8. your-data.html loads bf-session.js for clearDevice even signed out (data-clear-only)",
        FILES[YOURDATA].indexOf("document.write('<script src=\"/scripts/bf-session.js\"' + (localStorage.getItem(\"bf_token\") ? '' : ' data-clear-only') + '><\\/script>');") !== -1);
    }
    // app.html, with no session and with one
    {
      const code = inlineScripts(FILES[APP]).find(c => c.indexOf("clearDevice") !== -1) || "";
      const run = token => { const ls = store(full(token)), ss = sess(), idb = fakeIDB(); const b = browser(ls, ss, idb, true); vm.runInContext(code, b.ctx); return { ls, ss, idb, b }; };
      const out = run(false), inn = run(true);
      const v = verdict(out.ls, out.ss, out.idb);
      check("IV9. app.html opened with no session clears every per-member key, whichever way the session ended, and does not redirect", code !== "" && v.ok && out.b.replaced.length === 0, v.why);
      check("IV10. ... and leaves a signed-in member's keys alone", inn.ls.getItem("bf_token") === TOKEN && inn.ls.getItem("bizforce_ai_mailbox") === "x" && inn.idb.log.deletes.length === 0);
      check("IV11. app.html loads bf-session.js data-clear-only, just before that script",
        /<script src="\/scripts\/bf-session\.js" data-clear-only><\/script>\n<script>\n  \/\* No session on this browser/.test(require("./_langTag.js").strip(FILES[APP], "app.html")));   // LANG 2026-12-26: without the page's one language script line. BEFORE: FILES[APP] itself
    }
  }

  // ════ V. honest copy ════
  console.log("\n══ V. what the pages say ══");
  {
    const p = page({ html: "<!DOCTYPE html><body><div id=\"slot\"></div></body>", net: netDown });
    const B = p.w.BFOffline;
    const DC = YD.DEVICE_COPY;
    check("V1. the Your data description lists exactly what bf-offline.js saves, in its words", JSON.stringify(DC.saved) === JSON.stringify(B.savedList()),
      JSON.stringify(B.savedList()));
    check("V2. ... and exactly what it never stores", JSON.stringify(DC.never) === JSON.stringify(B.neverStored()));
    check("V3. ... and the setting's name", DC.setting === B.settingLabel && DC.setting === "Keep a copy on this device for offline use");
    B.mountSetting(p.doc.getElementById("slot"));
    const explain = p.doc.querySelector(".bf-offline-explain").textContent;
    check("V4. the setting's own explanation names every saved and never-stored item, where (IndexedDB, this device), the 5 MB limit, and deletion",
      DC.saved.concat(DC.never).every(t => explain.indexOf(t) !== -1) && /IndexedDB/.test(explain) && /this device/.test(explain) && /5 MB/.test(explain) &&
      /Turning this off deletes the copy at once, and signing out deletes it/.test(explain), explain.slice(0, 120));
    check("V5. the description's lines say the same: each item, IndexedDB, 5 MB, off by default, deleted when off and at sign-out, nothing sent later",
      DC.saved.every(t => DC.lines[1].indexOf(t) !== -1) && DC.never.every(t => DC.lines[3].indexOf(t) !== -1) && /IndexedDB/.test(DC.lines[2]) && /5 MB/.test(DC.lines[2]) &&
      /is off unless you turn it on/.test(DC.lines[0]) && /deletes the copy at once\. Signing out deletes it/.test(DC.lines[4]) && /nothing is kept to send later/.test(DC.lines[5]));
    check("V6. GET /api/your-data serves the description with it", JSON.stringify(YD.describe().deviceCopy.lines) === JSON.stringify(DC.lines) && /res\.json\(yourData\.describe\(\)\)/.test(SERVER));
    // every saved read is a real GET route in server.js
    const ROUTES = ["/api/ai/tasks", "/api/ai/tasks/:id", "/api/business-profile", "/api/agents", "/api/agents/:type", "/api/wallet", "/api/auth/me", "/api/your-data"];
    const missingRoutes = ROUTES.filter(r => SERVER.indexOf("app.get(\"" + r + "\"") === -1);
    check("V7. every read it saves is a GET route the server has", missingRoutes.length === 0, missingRoutes.join(","));

    // your-data.html offline, from its copy
    const idb = fakeIDB(); idb.seed("/api/your-data", YD.describe(), Date.UTC(2026, 9, 21, 15, 30));
    const yd = page({ html: FILES[YOURDATA].replace(/<script[\s\S]*?<\/script>/g, ""), file: YOURDATA, on: true, idb, net: netDown,
      script: (FILES[YOURDATA].match(/<script>([\s\S]*?)<\/script>/g) || []).map(t => t.slice(8, -9)).pop() });
    await flush();
    const lis = [...yd.doc.querySelectorAll("#deviceCopy li")].map(li => li.textContent);
    check("V8. your-data.html shows the device-copy lines, from the description", JSON.stringify(lis) === JSON.stringify(DC.lines), lis.length + " lines");
    check("V9. your-data.html opens offline from its copy, with the banner, and Download and Delete disabled",
      !yd.doc.getElementById("described").hidden && SAVED_RE.test(bannerText(yd.doc) || "") && yd.doc.getElementById("downloadBtn").disabled && yd.doc.getElementById("deleteBtn").disabled,
      bannerText(yd.doc));
    check("V10. signed in, your-data.html draws the setting under \"On this device\"",
      !yd.doc.getElementById("offlineSetting").hidden && !!yd.doc.getElementById("bfOfflineToggle") && /<h2>On this device<\/h2>\n    <div class="card">\n      <ul id="deviceCopy"><\/ul>/.test(FILES[YOURDATA]));
    check("V11. Settings has the setting in the Account panel, before Sign Out, drawn by bf-offline.js (loaded in the head)",
      /id="panel-account"[\s\S]*<div class="toggle-title">Offline Copy<\/div>\s*<div class="toggle-desc" id="offlineSetting"><\/div>[\s\S]*id="signOutBtn"/.test(FILES[SETTINGS]) &&
      /window\.BFOffline\.mountSetting\(document\.getElementById\("offlineSetting"\)\)/.test(FILES[SETTINGS]) &&
      FILES[SETTINGS].indexOf("<script src=\"/scripts/bf-offline.js\"></script>") < FILES[SETTINGS].indexOf("</head>"));
    /* NAMED BEFORE → AFTER (Oct 28 2026, every guide rewritten to one standard). BEFORE: one dashboard tip, "To open
       your recent tasks, business profile and wallet history with no connection, turn on "Keep a copy on this device
       for offline use" in Settings, under Account. Offline, a page shows the time its copy was saved, …". AFTER: the
       tip belongs to Settings, which now loads the guide: two settings tips, one naming the setting as labelled and
       its panel, one saying what offline means; and the dashboard entry no longer carries it. */
    const entryOf = key => (new RegExp('"' + key.replace(/\./g, "\\.") + '": \\[[^\\]]*').exec(FILES[GUIDE]) || [""])[0];
    const tipOn = "Turn on \\\"Keep a copy on this device for offline use\\\" under \\\"Account\\\" to open recent tasks, profile and wallet with no connection.";
    const tipOff = "Offline, a page shows when its copy was saved, and nothing can be sent or changed until you're back online.";
    check("V12. the Termaximus guide has the tip on Settings (which loads the guide), naming the setting as it is labelled and its Account panel; the dashboard no longer has it",
      entryOf("settings.html").indexOf(tipOn) !== -1 && entryOf("settings.html").indexOf(tipOff) !== -1 &&
      FILES[SETTINGS].indexOf('<script src="/scripts/termaximus-guide.js"></script>') !== -1 && /Keep a copy on this device/.test(FILES[OFF]) &&
      entryOf("dashboard.html") !== "" && !/Keep a copy on this device/.test(entryOf("dashboard.html")));
  }

  check("no network was touched", NETWORK.length === 0, NETWORK.join(","));
  console.log("\n" + (failures ? "CHECKS FAILED: " + failures + " of " + (passes + failures) : "ALL " + passes + " CHECKS PASSED") + (MUTATE ? "  (MUTATE=" + MUTATE + ")" : ""));
  process.exit(failures ? 1 : 0);
})().catch(function (err) {
  // A crash is a failure, never the mutation-anchor exit (3).
  console.log("    FAIL  checkOfflineMode crashed: " + (err && err.stack || err));
  process.exit(1);
});
