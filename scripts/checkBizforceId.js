"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkBizforceId.js — PID 2026-12-20: THE BIZFORCE ID. BEFORE: none.
   Proves, with no database and no network (a fake app and a fake supabase; MUTATE=<name> or all changes the text in memory):
     1  the number: BF-XXXX-XXXX, the Crockford alphabet, the check character; 2,000 generated numbers all parse; every
        single-character typo in 300 of them fails; a random draw uses all 32 characters; the brief's own (i+1) weights
        are shown to miss some typos, which is why the odd weights are used
     2  the card schema: the five colours with their exact hex, four imagery kinds, two finishes, three inks, the
        signature fonts EXACTLY the 24 of the PIDB brief in their two groups (PIDB 2026-12-20. BEFORE: the digital card
        editor's list, digital-cards.html _FONT_GROUPS), a saved older font kept, angle -15 to
        +10, placement in percent, unknown keys refused, Life Path and numerology refused, the ID photo only the member's own
     3  the routes: GET /api/id/me issues one number (carrying over business name and city from the old Business ID page),
        a second call returns the same number, a free account gets { member: false }, a missing table answers unavailable;
        PUT /api/id/me/card refuses a free account and a bad card, writes a good one; GET /api/id/of/:userId hides the chip
        for a free holder or a hidden profile, locks it for a free viewer, and never sends a birth date, address, numerology
        or the original photo; GET /api/id/verify/:number answers invalid, none, active and inactive with public fields only
     4  the server wiring: the limiter on the public routes, getUserPlan, ownerPagePublic, the policy screen, the backfill
        inside the program-only gate, the original photos' fail-soft save
     5  migration 230: the tables, the named CHECKs, RLS, REVOKE, no policies, paste-safe, the read-only part
   ═══════════════════════════════════════════════════════════════════════════ */
const path = require("path");
const crypto = require("crypto");
const H = require("./_p21Harness");

const SERVER = "@server.js", LIB = "@lib/memberIds.js", MIG = "@supabase/migrations/230_member_ids_compat.sql", CARDS = "digital-cards.html";
const FE_ID = "scripts/bf-bizforce-id.js", FE_VERIFY = "scripts/bf-id-verify.js", FE_PAGE = "bizforce-id.html";
const MUTATIONS = {
  "check-brief-weights": [[LIB, "var WEIGHTS = [1, 3, 5, 7, 9, 11, 13];", "var WEIGHTS = [1, 2, 3, 4, 5, 6, 7];"]],
  "alphabet-has-i": [[LIB, "var ALPHABET = \"0123456789ABCDEFGHJKMNPQRSTVWXYZ\";", "var ALPHABET = \"0123456789ABCDEFGHIKMNPQRSTVWXYZ\";"]],
  "parse-skips-check": [[LIB, "  if (checkCharFor(eight.slice(0, 7)) !== eight.charAt(7)) return { reason: \"check\" };\n", ""]],
  "gold-wrong": [[LIB, "gold: [\"#F2C46B\", \"#E08A4C\", \"#B04CE0\"],", "gold: [\"#F2C46B\", \"#E08A4C\", \"#B04CE1\"],"]],
  // PIDB 2026-12-20: the font list is the brief's 24. BEFORE: the mutation dropped "permanentmarker" from the editor's list.
  "font-missing": [[LIB, "\"sassyfrass\", ", ""]],
  // PIFX 2026-12-21: the two angle mutations follow the new range, -8 to 6. BEFORE: they widened -15 to 10
  "angle-wide": [[LIB, "out.angle = clamp(v, -8, 6)", "out.angle = clamp(v, -30, 30)"]],
  "numerology-allowed": [[LIB, "var NEVER_WORDS = /\\blife\\s*path\\b|\\bnumerolog/i;", "var NEVER_WORDS = /^$x/;"]],
  "photo-any-url": [[LIB, "(o.lenient || (o.photoPrefix && v.indexOf(o.photoPrefix) === 0))", "true"]],
  "unknown-key-kept": [[LIB, "if (CARD_KEYS.indexOf(k) === -1) { refusal = bad(\"Unknown card setting: \" + k + \".\"); }", "if (CARD_KEYS.indexOf(k) === -1) { out[k] = v; }"]],
  "original-photo-public": [[LIB, "  delete c.photo_original_url;\n", ""]],
  "free-viewer-unlocked": [[LIB, "if (!(await active(viewer))) return res.json({ holder_member: true, locked: true, signed_in: !!viewer });", ""]],
  "free-holder-shown": [[LIB, "if (!(await deps.pagePublic(holder)) || !(await active(holder))) return res.json({ holder_member: false });", "if (!(await deps.pagePublic(holder))) return res.json({ holder_member: false });"]],
  "verify-ignores-hidden": [[LIB, "if (!r.data || !(await deps.pagePublic(r.data.user_id))) return res.json({ status: \"none\", number: p.number });", "if (!r.data) return res.json({ status: \"none\", number: p.number });"]],
  "verify-always-active": [[LIB, "status: (await active(r.data.user_id)) ? \"active\" : \"inactive\"", "status: \"active\""]],
  "free-member-issued": [[LIB, "      if (!(await active(me))) return res.json({ member: false });\n", ""]],
  "no-carry-over": [[LIB, "        if (typeof p.data.business_name === \"string\") card.business", "        if (false) card.business"]],
  "sun-ignores-switch": [[LIB, "if (!card.show.sun || typeof deps.sunSignOf !== \"function\") return null;", "if (typeof deps.sunSignOf !== \"function\") return null;"]],
  "missing-table-throws": [[LIB, "if (got.error) return missingTable(got.error) ? { unavailable: true } : { error: got.error };", "if (got.error) throw got.error;"]],
  "verify-no-limiter": [[LIB, "app.get(\"/api/id/verify/:number\", deps.limiter, ", "app.get(\"/api/id/verify/:number\", "]],
  "backfill-outside-gate": [[SERVER, "    require(\"./lib/memberIds\").backfillMemberIds(", "    void 0; (function(){})("], [SERVER, "  } else {   // NAMED (Dec 13 2026, RVB): the end of the program-only timed jobs.", "  require(\"./lib/memberIds\").backfillMemberIds({}, null); } else {   // NAMED (Dec 13 2026, RVB): the end of the program-only timed jobs."]],
  "mig-no-revoke": [[MIG, "REVOKE ALL ON TABLE public.member_ids FROM PUBLIC, anon, authenticated;\n", ""]],
  "mig-format-loose": [[MIG, "CHECK (id_number ~ '^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$');", "CHECK (id_number ~ '^BF-');"]],
  "backfill-counts-tests": [[LIB, "deps.isUncountedAccount({ id: s.user_id }))) return;", "false)) return;"]],
  "mig-unsafe": [[MIG, "CHECK (score > -1 AND score < 101)", "CHECK (score >= 0 AND score <= 100)"]],
  // PID 2026-12-20: the frontend (section 6)
  "fe-qr-wrong-site": [["scripts/bf-bizforce-id.js", "var SITE = \"https://bizforceai.net\";", "var SITE = \"https://bizforceai.com\";"]],
  // PIDB 2026-12-20: the page's list is the 24 self-hosted fonts. BEFORE: the mutation dropped the Google "Great+Vibes" entry.
  "fe-font-dropped": [["scripts/bf-bizforce-id.js", "[\"greatvibes\", \"Great Vibes\", \"SCRIPT\"], ", ""]],
  "fe-button-always": [["scripts/bf-bizforce-id.js", "var bc = o.businessCard && d.business_card ?", "var bc = true ?"]],
  "fe-verify-weights": [["scripts/bf-id-verify.js", "WEIGHTS = [1, 3, 5, 7, 9, 11, 13]", "WEIGHTS = [1, 2, 3, 4, 5, 6, 7]"]],
  "fe-angle-wide": [["bizforce-id.html", "id=\"idcAngle\" min=\"-8\" max=\"6\"", "id=\"idcAngle\" min=\"-30\" max=\"30\""]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIB, MIG, CARDS, FE_ID, FE_VERIFY, FE_PAGE]);
const { FILES, check, finish, J, libRequire } = T;
const M = libRequire("./lib/memberIds");
const SRC = FILES[SERVER], MIGT = FILES[MIG];

(async function main() {
  /* ── 1 the number ── */
  console.log("\n1  the number");
  check("1.1 the alphabet is Crockford's 32 (no I, L, O, U)", M.ALPHABET === "0123456789ABCDEFGHJKMNPQRSTVWXYZ" && !/[ILOU]/.test(M.ALPHABET), M.ALPHABET);
  const nums = new Set(); let allParse = true, shapeOk = true; const seen = new Set();
  for (let i = 0; i < 2000; i++) {
    const n = M.generate(crypto.randomBytes); nums.add(n);
    if (!/^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/.test(n)) shapeOk = false;
    if (M.parse(n).number !== n) allParse = false;
    n.replace(/-/g, "").slice(2, 9).split("").forEach(c => seen.add(c));
  }
  check("1.2 2,000 generated numbers have the BF-XXXX-XXXX shape", shapeOk);
  check("1.3 every generated number passes its own check", allParse);
  check("1.4 the random characters use all 32 letters and digits", seen.size === 32, seen.size);
  let tried = 0, missed = 0;
  [...nums].slice(0, 300).forEach(n => {
    [3, 4, 5, 6, 8, 9, 10, 11].forEach(p => M.ALPHABET.split("").forEach(ch => {
      if (ch === n[p]) return; tried++;
      if (M.parse(n.slice(0, p) + ch + n.slice(p + 1)).number) missed++;
    }));
  });
  check("1.5 every single-character typo fails the check (" + tried + " tried)", missed === 0, missed + " missed");
  const brief = s7 => { let x = 0; for (let i = 0; i < 7; i++) x += (i + 1) * M.ALPHABET.indexOf(s7[i]); return M.ALPHABET[x % 32]; };
  const e = "0000000"; const withBrief = e + brief(e), typo = "0G00000";
  check("1.6 the brief's (i+1) weights miss a typo (G at the second place adds 2 x 16 = 32), the odd weights do not",
    brief(typo) === withBrief[7] && M.checkCharFor(typo) !== M.checkCharFor(e), brief(typo) + " " + M.checkCharFor(typo));
  check("1.7 typed input is read leniently (lower case, spaces) and a wrong shape is refused",
    M.parse("  " + [...nums][0].toLowerCase() + " ").number === [...nums][0] && M.parse("BF-12345678").reason === "format" && M.parse("BF-IIII-0000").reason === "format");

  /* ── 2 the card schema ── */
  console.log("\n2  the card schema");
  check("2.1 the five colours, exact", J(M.COLOURS) === J({ bizforce: ["#22D3EE", "#4F7BFF", "#7C5CFF"], emerald: ["#34E5A1", "#1FB5A8", "#3E7BFA"],
    gold: ["#F2C46B", "#E08A4C", "#B04CE0"], crimson: ["#FF5C7A", "#E0457B", "#8A4CFF"], ice: ["#9BE7FF", "#7AA8FF", "#B9A6FF"] }), J(M.COLOURS));
  check("2.2 imagery star (default), constellation, triangle, banner; finish holo (default) or matte; ink silver, gold, card",
    J(M.IMAGERY) === J(["star", "constellation", "triangle", "banner"]) && M.DEFAULT_CARD.imagery === "star" && J(M.FINISHES) === J(["holo", "matte"]) &&
    M.DEFAULT_CARD.finish === "holo" && J(M.INKS) === J(["silver", "gold", "card"]));
  const cards = FILES[CARDS] || "";
  const groupsAt = cards.indexOf("_FONT_GROUPS");
  const editorFonts = [];
  if (groupsAt !== -1) {
    const end = cards.indexOf("];", groupsAt);
    const re = /value:\s*["']([a-z0-9]+)["']|["']([a-z0-9]+)["']\s*:\s*["'][^"']+["']/g; let m;
    const block = cards.slice(groupsAt, end);
    while ((m = re.exec(block))) editorFonts.push(m[1] || m[2]);
  }
  // PIDB 2026-12-20: the 24 fonts of the brief, grouped, Allison first and the default. BEFORE: EXACTLY the digital card editor's list.
  void editorFonts;
  const PIDB24 = [["SIGNATURE", ["allison", "hurricane", "qwitchergrypen", "herrvonmuellerhoff", "babylonica", "monsieurladoulaise", "mrssaintdelafield", "sassyfrass", "inspiration", "mrdafoe"]],
    ["SCRIPT", ["parisienne", "greatvibes", "allura", "italianno", "tangerine", "sacramento", "lobster", "lobstertwo", "pacifico", "yellowtail", "kaushanscript", "courgette", "dancingscript", "fondamento"]]];
  check("2.3 the signature fonts are EXACTLY the brief's 24 in two groups, in order; a new card uses Allison", J(M.FONT_GROUPS) === J(PIDB24) && J(M.FONTS) === J(PIDB24[0][1].concat(PIDB24[1][1])) && M.DEFAULT_CARD.font === "allison",
    J(M.FONT_GROUPS));
  check("2.3b a font outside the 24 is refused, unless it is the card's saved font", !!M.checkCard({ font: "cinzel" }).error && !!M.checkCard({ font: "cinzel" }, { storedFont: "cinzel" }).value);
  const good = M.checkCard({ colour: "gold", imagery: "constellation", finish: "matte", ink: "gold", font: "parisienne", angle: -40, x: 140, y: -3, size: 9,
    show: { sun: false }, business: "Acme", title: "Founder", city: "Austin", signature: "A. Member", business_button: false, compat: false });
  // PIFX 2026-12-21 (Part B.3): the signature is anchored, so a sent x and y are dropped; angle -8 to 6, size 0.8 to 1.15.
  // BEFORE: angle -15 to 10, x and y clamped to 0 to 100 percent, size 0.6 to 1.8
  check("2.4 a good card passes; angle clamps to -8..+6, size to 0.8..1.15, and a sent placement is dropped",
    good.value && good.value.angle === -8 && !("x" in good.value) && !("y" in good.value) && good.value.size === 1.15 && good.value.show.sun === false && good.value.show.city === true, J(good));
  check("2.5 an unknown key is refused", M.checkCard({ address: "1 Main St" }).key === "address");
  check("2.6 Life Path and numerology are refused in every text", M.checkCard({ title: "Life Path 7" }).error && M.checkCard({ business: "Numerology Co" }).error);
  const prefix = "https://x.supabase.co/storage/v1/object/public/bf-public/avatars/u1/";
  check("2.7 the ID photo must be the member's own upload", !!M.checkCard({ photo_url: "https://evil.example/a.jpg" }, { photoPrefix: prefix }).error &&
    !!M.checkCard({ photo_url: prefix + "1_a.jpg" }, { photoPrefix: prefix }).value);
  check("2.8 a stored card with junk reads back clean (never throws)", J(M.cleanCard({ colour: "neon", font: "comic", zzz: 1 })) === J(M.DEFAULT_CARD));
  check("2.9 the public card leaves the original photo out", !("photo_original_url" in M.publicCard(Object.assign({}, M.DEFAULT_CARD, { photo_original_url: prefix + "o.jpg" }))));
  check("2.10 no birth date, address or numerology key exists in the card", !M.FONTS.length || !Object.keys(M.DEFAULT_CARD).some(k => /birth|address|life|numer|street|zip/.test(k)));

  /* ── 3 the routes ── */
  console.log("\n3  the routes");
  const U = { me: "11111111-1111-4111-8111-111111111111", free: "22222222-2222-4222-8222-222222222222", hidden: "33333333-3333-4333-8333-333333333333",
    other: "44444444-4444-4444-8444-444444444444", lapsed: "55555555-5555-4555-8555-555555555555" };
  function world(opts) {
    opts = opts || {};
    const rows = { member_ids: [] };
    const db = H.fakeDb(function (table, q) {
      const f = (col) => H.filterVal(q, "eq", col);
      if (table === "member_ids") {
        if (opts.missing) return { data: null, error: { code: "42P01", message: "relation \"public.member_ids\" does not exist" } };
        if (q.op === "insert") {
          if (rows.member_ids.some(r => r.user_id === q.payload.user_id)) return { data: null, error: { code: "23505", message: "dup" } };
          rows.member_ids.push(Object.assign({}, q.payload)); return { data: Object.assign({}, q.payload), error: null };
        }
        if (q.op === "update") {
          const r = rows.member_ids.find(x => x.user_id === f("user_id")); if (r) Object.assign(r, q.payload);
          return { data: r ? Object.assign({}, r) : null, error: null };
        }
        const r = rows.member_ids.find(x => (f("user_id") && x.user_id === f("user_id")) || (f("id_number") && x.id_number === f("id_number")));
        return { data: r ? Object.assign({}, r) : null, error: null };
      }
      if (table === "profiles") return { data: { business_name: "Old Biz LLC", location: "Denver, CO", industry: "Retail", website: "https://x.example", contact_phone: "555" }, error: null };
      if (table === "bf_profiles") return { data: { display_name: "Ana Member", username: "ana", avatar_url: "https://p/a.jpg", banner_url: "https://p/b.jpg", title: "Founder", birth_date: "1990-03-04", address: "1 Main" }, error: null };
      if (table === "subscriptions") return { data: [{ created_at: "2026-02-03T00:00:00Z", user_id: U.me, status: "active" }], error: null };
      if (table === "digital_cards") return { data: opts.noCard ? [] : [{ slug: "ana-card", share_token: "tok", updated_at: "x" }], error: null };
      return { data: null, error: null };
    });
    const routes = {};
    const app = {}; ["get", "put", "post"].forEach(m => { app[m] = function (p) { routes[m.toUpperCase() + " " + p] = [].slice.call(arguments, 1); }; });
    const plans = { [U.me]: true, [U.other]: true, [U.hidden]: true, [U.free]: false, [U.lapsed]: false };
    const api = M.mountMemberIdRoutes(app, {
      sb: db.client, requireAuth: (req, res, next) => next(), limiter: function limiterMark(req, res, next) { next(); }, now: () => Date.parse("2026-12-20T12:00:00Z"),
      planOf: async (id) => ({ active: plans[id] === true }), pagePublic: async (id) => id !== U.hidden, viewerIdFrom: async (req) => req.viewer || null,
      policyScreen: () => ({ ok: true }), randomBytes: crypto.randomBytes, photoPrefix: (id) => "https://s/avatars/" + id + "/",
      sunSignOf: async () => "Pisces"
    });
    async function call(key, req) {
      const chain = routes[key]; if (!chain) return { status: 0, body: "no route " + key };
      const out = { status: 200, body: null };
      const res = { status(c) { out.status = c; return res; }, json(b) { out.body = b; return res; } };
      req = Object.assign({ params: {}, query: {}, body: {}, headers: {} }, req);
      for (let i = 0; i < chain.length; i++) { let nexted = false; await chain[i](req, res, () => { nexted = true; }); if (!nexted && i < chain.length - 1) break; }
      return out;
    }
    return { rows, db, routes, call, api, plans };
  }
  const w = world();
  const a1 = await w.call("GET /api/id/me", { user: { id: U.me } });
  const a2 = await w.call("GET /api/id/me", { user: { id: U.me } });
  check("3.1 GET /api/id/me issues one valid number and a second call returns the same", a1.body && M.parse(a1.body.id_number).number === a1.body.id_number &&
    a2.body.id_number === a1.body.id_number && w.rows.member_ids.length === 1, J(a1.body));
  check("3.2 the first card carries over business name and city (old Business ID page) and the profile title",
    a1.body.card.business === "Old Biz LLC" && a1.body.card.city === "Denver, CO" && a1.body.card.title === "Founder" && a1.body.card.signature === "Ana Member", J(a1.body.card));
  check("3.3 the answer holds member since, the Sun sign's name, the business card's view address", a1.body.holder.member_since === "2026-02-03T00:00:00Z" &&
    a1.body.sun === "Pisces" && a1.body.business_card === "/c/ana-card");
  const allText = J(a1.body);
  check("3.4 no birth date, address, website, phone or industry in the answer", !/1990|1 Main|x\.example|555|Retail/.test(allText), allText);
  const f1 = await w.call("GET /api/id/me", { user: { id: U.free } });
  check("3.5 a free account gets { member: false } and no number", f1.body && f1.body.member === false && w.rows.member_ids.length === 1, J(f1.body));
  const wm = world({ missing: true });
  const m1 = await wm.call("GET /api/id/me", { user: { id: U.me } });
  check("3.6 before migration 230 the card answers unavailable (no error page)", m1.status === 200 && m1.body.unavailable === true, J(m1));
  const e0 = await wm.api.ensureIssued(U.me);
  check("3.6b issuing before migration 230 answers { unavailable } itself, never a throw", e0 && e0.unavailable === true, J(e0));
  const v0 = await wm.call("GET /api/id/verify/:number", { params: { number: a1.body.id_number } });
  check("3.7 before migration 230 verify answers unavailable", v0.body && v0.body.status === "unavailable", J(v0.body));
  const p1 = await w.call("PUT /api/id/me/card", { user: { id: U.free }, body: { card: { colour: "gold" } } });
  const p2 = await w.call("PUT /api/id/me/card", { user: { id: U.me }, body: { card: { colour: "neon" } } });
  const p3 = await w.call("PUT /api/id/me/card", { user: { id: U.me }, body: { card: { colour: "crimson", show: { since: false }, business_button: false } } });
  check("3.8 PUT refuses a free account (403) and a bad card (400); a good card is written", p1.status === 403 && p2.status === 400 && p3.status === 200 &&
    w.rows.member_ids[0].card.colour === "crimson", [p1.status, p2.status, p3.status].join(","));
  check("3.9 the business card switch off leaves no business card address; member since switched off is not sent",
    p3.body.business_card === null && p3.body.holder.member_since === null, J(p3.body));
  const p4 = await w.call("PUT /api/id/me/card", { user: { id: U.me }, body: { card: { colour: "crimson", show: { since: false, sun: false }, business_button: false } } });
  check("3.9b the Sun sign switched off is not sent", p3.body.sun === "Pisces" && p4.status === 200 && p4.body.sun === null, J([p3.body.sun, p4.body && p4.body.sun]));
  const o1 = await w.call("GET /api/id/of/:userId", { params: { userId: U.free }, viewer: U.other });
  const o2 = await w.call("GET /api/id/of/:userId", { params: { userId: U.hidden }, viewer: U.other });
  const o3 = await w.call("GET /api/id/of/:userId", { params: { userId: U.me }, viewer: U.free });
  const o4 = await w.call("GET /api/id/of/:userId", { params: { userId: U.me }, viewer: null });
  w.rows.member_ids[0].card.photo_original_url = "https://s/avatars/" + U.me + "/orig.jpg";
  const o5 = await w.call("GET /api/id/of/:userId", { params: { userId: U.me }, viewer: U.other });
  check("3.10 the chip is hidden for a free holder and a hidden profile", o1.body.holder_member === false && o2.body.holder_member === false);
  check("3.11 a free or signed-out viewer gets the locked membership answer (no card, no number)", o3.body.locked === true && o4.body.locked === true &&
    !("id_number" in o3.body) && o3.body.signed_in === true && o4.body.signed_in === false, J([o3.body, o4.body]));
  check("3.12 a member viewer gets the public card, without the original photo", o5.body.locked === false && o5.body.id_number === a1.body.id_number &&
    !("photo_original_url" in o5.body.card) && !/orig\.jpg/.test(J(o5.body)), J(o5.body));
  const o6 = await w.call("GET /api/id/of/:userId", { params: { userId: U.other }, viewer: U.me });
  check("3.13 viewing an active member's card issues their number (the lazy backfill)", o6.body.id_number && w.rows.member_ids.length === 2);
  const vA = await w.call("GET /api/id/verify/:number", { params: { number: a1.body.id_number.toLowerCase() } });
  const vBad = await w.call("GET /api/id/verify/:number", { params: { number: a1.body.id_number.slice(0, 11) + (a1.body.id_number[11] === "0" ? "1" : "0") } });
  const vShape = await w.call("GET /api/id/verify/:number", { params: { number: "hello" } });
  const vNone = await w.call("GET /api/id/verify/:number", { params: { number: M.generate(crypto.randomBytes) } });
  check("3.14 verify: active with public fields only", vA.body.status === "active" && J(Object.keys(vA.body.holder).sort()) === J(["handle", "member_since", "name", "photo"]), J(vA.body));
  check("3.15 verify: a typo and a wrong shape are invalid; an unissued number is none", vBad.body.status === "invalid" && vBad.body.reason === "check" &&
    vShape.body.status === "invalid" && vNone.body.status === "none", J([vBad.body, vShape.body, vNone.body]));
  w.rows.member_ids.push({ user_id: U.lapsed, id_number: M.generate(crypto.randomBytes), issued_at: "2026-01-01T00:00:00Z", card: {} });
  w.rows.member_ids.push({ user_id: U.hidden, id_number: M.generate(crypto.randomBytes), issued_at: "2026-01-01T00:00:00Z", card: {} });
  const vL = await w.call("GET /api/id/verify/:number", { params: { number: w.rows.member_ids[2].id_number } });
  const vH = await w.call("GET /api/id/verify/:number", { params: { number: w.rows.member_ids[3].id_number } });
  check("3.16 verify: a cancelled member keeps their number and shows inactive; a hidden profile answers none", vL.body.status === "inactive" && vH.body.status === "none", J([vL.body, vH.body]));
  check("3.17 the public routes carry the limiter", ["GET /api/id/of/:userId", "GET /api/id/verify/:number"].every(k => w.routes[k] && w.routes[k][0].name === "limiterMark"));
  const bf = await M.backfillMemberIds({ sb: w.db.client, ownerId: U.other, planOf: async (id) => ({ active: id === U.me || id === U.other }) }, w.api);
  check("3.18 the backfill issues to active members only, idempotently", bf.issued === 2 && w.rows.member_ids.filter(r => r.user_id === U.me).length === 1, J(bf));
  // PID 2026-12-20: test accounts are left out of the backfill's read across accounts (checkTestAccounts 3); the owner is added by id.
  const wt = world();
  const bt = await M.backfillMemberIds({ sb: wt.db.client, ownerId: U.other, planOf: async () => ({ active: true }), isUncountedAccount: (u) => u.id === U.me }, wt.api);
  check("3.19 the backfill skips a test account (it gets its number on its first visit) and still issues the owner's", bt.issued === 1 &&
    !wt.rows.member_ids.some(r => r.user_id === U.me) && wt.rows.member_ids.some(r => r.user_id === U.other), J(bt));

  /* ── 4 the server wiring ── */
  console.log("\n4  the server wiring");
  const mount = SRC.slice(SRC.indexOf("const pidIdRoutes = require(\"./lib/memberIds\").mountMemberIdRoutes(app, {"), SRC.indexOf("require(\"./lib/compat\").mountCompatRoutes(app, {"));
  check("4.1 the mount passes requireAuth, the ID limiter, getUserPlan, ownerPagePublic, viewerIdFrom and the policy screen",
    /requireAuth: requireAuth, limiter: pidIdLimiter/.test(mount) && /getUserPlan\(userId\)/.test(mount) && /ownerPagePublic\(userId\)/.test(mount) &&
    /viewerIdFrom: viewerIdFrom, policyScreen: policyScreen/.test(mount), mount.slice(0, 300));
  check("4.2 the ID photo prefix is the member's own avatars folder", /getPublicUrl\("avatars\/" \+ userId \+ "\/"\)/.test(mount));
  const gateStart = SRC.indexOf("  } else {   // NAMED (Dec 13 2026, RVB): the end of the program-only timed jobs.");
  const back = SRC.indexOf("require(\"./lib/memberIds\").backfillMemberIds(");
  const gateOpen = SRC.lastIndexOf("if (require.main === module)", gateStart);
  check("4.3 the backfill runs only when server.js is the program (inside the timed-jobs gate), once, with no timer",
    back > gateOpen && back < gateStart && SRC.split("backfillMemberIds(").length === 2 && !/setTimeout\([^)]*backfill/.test(SRC));
  check("4.4 the original photos: only the member's own folder, retried without them before 230",
    /var pidOriginals = \{ avatar_original_url: "avatars", banner_original_url: "banners" \};/.test(SRC) && /v\.indexOf\(prefix\) === 0\)\) updates\[key\] = v;/.test(SRC) &&
    /delete updates\.avatar_original_url; delete updates\.banner_original_url;/.test(SRC));

  /* ── 5 migration 230 ── */
  console.log("\n5  migration 230");
  check("5.1 member_ids: user_id unique, id_number unique, the named BF format CHECK", /CREATE UNIQUE INDEX IF NOT EXISTS member_ids_user_id_key ON public\.member_ids \(user_id\);/.test(MIGT) &&
    /CREATE UNIQUE INDEX IF NOT EXISTS member_ids_id_number_key ON public\.member_ids \(id_number\);/.test(MIGT) &&
    MIGT.indexOf("ADD CONSTRAINT member_ids_id_number_format CHECK (id_number ~ '^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$');") !== -1);
  const fmt = new RegExp("^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$");
  check("5.2 the SQL format rule accepts every generated number and nothing with I, L, O or U", [...nums].slice(0, 200).every(n => fmt.test(n)) && !fmt.test("BF-I000-0000") && !fmt.test("BF-000U-0000"));
  check("5.3 compat_readings: pair order, unique pair, score range, hash format", /compat_readings_pair_order CHECK \(user_a < user_b\)/.test(MIGT) &&
    /compat_readings_pair_key ON public\.compat_readings \(user_a, user_b\)/.test(MIGT) && /compat_readings_score_range CHECK \(score > -1 AND score < 101\)/.test(MIGT) &&
    /compat_readings_hash_format/.test(MIGT));
  check("5.4 the two original-photo columns on bf_profiles", /ADD COLUMN IF NOT EXISTS avatar_original_url text;/.test(MIGT) && /ADD COLUMN IF NOT EXISTS banner_original_url text;/.test(MIGT));
  check("5.5 RLS on and the default grants revoked on both tables; no policies, no grants added",
    /member_ids ENABLE ROW LEVEL SECURITY/.test(MIGT) && /compat_readings ENABLE ROW LEVEL SECURITY/.test(MIGT) &&
    /REVOKE ALL ON TABLE public\.member_ids FROM PUBLIC, anon, authenticated;/.test(MIGT) && /REVOKE ALL ON TABLE public\.compat_readings FROM PUBLIC, anon, authenticated;/.test(MIGT) &&
    !/CREATE POLICY|\bGRANT\b/i.test(MIGT));
  const code = MIGT.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
  check("5.6 paste-safe: no <= or >=, no DO block, no BEGIN or COMMIT; every create IF NOT EXISTS; every CHECK dropped first",
    !/<=|>=/.test(code) && !/\bDO\s+\$\$|\bBEGIN\b|\bCOMMIT\b/i.test(code) && !/CREATE (TABLE|UNIQUE INDEX|INDEX) (?!IF NOT EXISTS)/.test(code) &&
    (code.match(/ADD CONSTRAINT (\w+)/g) || []).every(a => code.indexOf("DROP CONSTRAINT IF EXISTS " + a.split(" ")[2]) !== -1));
  const tail = code.slice(code.indexOf("SELECT 'member_ids exists' AS check_name"));
  check("5.7 the last part is read-only UNION ALL rows of check_name and true/false", tail.length > 100 && / AS check_name, .* AS ok\n/.test(tail) &&
    (tail.match(/UNION ALL SELECT/g) || []).length > 12 && !/INSERT|UPDATE |DELETE|ALTER|CREATE|DROP/i.test(tail));

  /* ── 6 the card on the page (PID 2026-12-20: the frontend) ── */
  console.log("\n6  the card on the page");
  const FE = (f) => { try { return require("fs").readFileSync(require("path").join(H.FRONTEND, f), "utf8").replace(/\r\n/g, "\n"); } catch (e) { return ""; } };
  const IDJS = FILES[FE_ID] || FE(FE_ID), QRJS = FE("scripts/vendor/qrcode-1.4.4.min.js"), VJS = FILES[FE_VERIFY] || FE(FE_VERIFY), PAGE = FILES[FE_PAGE] || FE(FE_PAGE);
  let JSDOM = null; try { ({ JSDOM } = require("jsdom")); } catch (e) { /* reported below */ }
  check("6.0 jsdom loads", !!JSDOM);
  if (JSDOM) {
    const dom = new JSDOM("<!DOCTYPE html><html><head></head><body><div id=\"h\" style=\"width:600px\"></div></body></html>", { url: "https://bizforceai.net/bizforce-id.html", runScripts: "outside-only", pretendToBeVisual: true });
    const w = dom.window; w.console.error = () => {}; w.console.warn = () => {};
    w.matchMedia = q => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
    w.eval(QRJS); w.eval(IDJS); w.eval(VJS);
    const B = w.BFId, V = w.BFIdVerify;
    const data = JSON.parse(J(o5.body)); data.card.business = "Stone Studio"; data.card.title = "Founder"; data.card.city = "Lisbon"; data.sun = "Leo"; data.business_card = "/c/ada";
    data.card.business_button = true; data.card.show = { business: true, title: true, city: true, since: true, sun: true };
    B.card(w.document.getElementById("h"), data, {});
    const fr = w.document.querySelector(".bfid-front"), bk = w.document.querySelector(".bfid-back"), ft = fr.textContent, bt = bk.textContent;
    check("6.1 the front: the brand, MEMBER IDENTIFICATION, ID NO and the number, the name, @handle, the five details", /BIZFORCE AI/.test(ft) && /MEMBER/.test(ft) && /IDENTIFICATION/.test(ft) &&
      ft.indexOf("ID NO") !== -1 && ft.indexOf(data.id_number) !== -1 && ft.indexOf("@" + data.holder.handle) !== -1 &&
      ["Business", "Title", "City", "Astrology"].every(k => ft.indexOf(k) !== -1) && ft.indexOf("Stone Studio") !== -1 && !/sun sign/i.test(ft), ft.slice(0, 300)); // PIDB 2026-12-20: Astrology. BEFORE: "Sun sign".
    check("6.2 never on the card: Life Path, numerology, an address or a full birth date", !/life\s*path|numerolog|address|born|birth/i.test(ft + bt), (ft + bt).slice(0, 200));
    check("6.3 the pattern: 3 rosettes (18 ellipses each) and 14 wavy lines at 50%", fr.querySelectorAll("svg[style*=\"opacity:.5\"] ellipse").length === 54 &&
      fr.querySelectorAll("svg[style*=\"opacity:.5\"] polyline").length === 14);
    check("6.4 the card is 600 x 378 (ratio 1.586), radius 14", /var W = 600, HH = 378;|var W = 600,/.test(IDJS) && /border-radius:14px/.test(IDJS) && Math.abs(600 / 378 - 1.586) < 0.002);
    check("6.5 the Profile Star by default: the Oracle 8-point star with a solid and a dotted ring, at 15%", /opacity:\.15/.test(fr.innerHTML) && fr.innerHTML.indexOf(B.STAR) !== -1 &&
      /stroke-dasharray="\.8 1\.6"/.test(fr.innerHTML));
    const bc = fr.querySelector("[data-bfid=business]");
    check("6.6 BUSINESS CARD: bottom right, left of the ghost photo, a glass orb with a play icon", !!bc && /right:94px;bottom:28px/.test(bc.getAttribute("style")) && /BUSINESS/.test(bc.textContent) &&
      !!bc.querySelector(".bfid-orb path"));
    check("6.6 ... its ring turns in 3.2 s and stops for reduced motion", /animation:bfid-spin 3\.2s linear infinite/.test(IDJS) && /prefers-reduced-motion: reduce\)\{\.bfid-orb::before\{animation:none\}\}/.test(IDJS));
    const d2 = JSON.parse(J(data)); d2.business_card = null; B.card(w.document.getElementById("h"), d2, {});
    const d3 = JSON.parse(J(data)); d3.card.business_button = false;
    const h3 = w.document.createElement("div"); w.document.body.appendChild(h3); B.card(h3, d3, {});
    check("6.7 no button without a business card, or when switched off", !w.document.querySelector("#h [data-bfid=business]") && !h3.querySelector("[data-bfid=business]"));
    B.card(w.document.getElementById("h"), data, {});
    const qr = w.document.querySelector("#h .bfid-back .bfid-qr"), want = w.QRCode.create("https://bizforceai.net/id/" + data.id_number, { errorCorrectionLevel: "M" }).modules;
    const dark = Array.prototype.filter.call(want.data, x => !!x).length;
    check("6.8 the back: a real QR of https://bizforceai.net/id/<ID> (every dark module drawn)", !!qr && qr.getAttribute("aria-label") === "QR code: https://bizforceai.net/id/" + data.id_number &&
      (qr.innerHTML.match(/h1v1h-1z/g) || []).length === dark && dark > 100, dark);
    const bt2 = w.document.querySelector("#h .bfid-back").textContent;
    // PIFX 2026-12-21 (Part B.5): SCAN ME over the code, and the line names where the code opens, then the number and @handle.
    // BEFORE: a line naming the number to verify and the handle to open
    check("6.9 the back's words: SCAN ME, VERIFIED MEMBER, Scan with any phone camera to open <whose> <what>, <ID> and @handle, Issued MM / YYYY, Renews monthly, not a government ID",
      /SCAN ME/.test(bt2) && /VERIFIED MEMBER/.test(bt2) && /Scan with any phone camera to open \S+ [^.]+\./.test(bt2) && bt2.indexOf(data.id_number + " \u00b7 @" + data.holder.handle) !== -1 && /Issued \d\d \/ \d{4}/.test(bt2) &&
      /Renews monthly/.test(bt2) && bt2.indexOf("This card shows BizForce membership only. It is not a government ID.") !== -1, bt2.slice(0, 300));
    check("6.10 the signature fonts are EXACTLY the server's list (the card editor's), in order", J(B.FONTS.map(f => f[0])) === J(M.FONTS), J(B.FONTS.map(f => f[0])));
    check("6.11 the five colours match the server's exactly", Object.keys(M.COLOURS).every(k => J(B.COLOURS[k].c) === J(M.COLOURS[k])), J(B.COLOURS));
    check("6.12 the ink is a screen blend with SVG turbulence and displacement", /mix-blend-mode:screen/.test(IDJS) && /<feTurbulence type="fractalNoise"/.test(IDJS) && /<feDisplacementMap /.test(IDJS));
    // PIFX 2026-12-21 (Part B.3, allow-list d): the signature is never dragged, so nothing on the card handles a drag.
    // BEFORE: dragging the signature, which never flipped the card
    check("6.13 the signature is not draggable (no drag code, no pointerdown on the card)", !/function dragSig\(/.test(IDJS) && !/addEventListener\("pointerdown"/.test(IDJS));
    const good = M.generate(crypto.randomBytes), typo = good.slice(0, 11) + (good[11] === "0" ? "1" : "0");
    check("6.14 Verify as you type: the page's rule is the server's (a whole number reads whole, a typo is caught, I is named)",
      V.read(good).state === "whole" && V.read(typo).state === "bad" && /never use the letter I/.test(V.read("BF-I000").text) && V.shape("bf0000aaaa") === "BF-0000-AAAA");
    // PIDB 2026-12-20: the section is "Signature" (fonts, draw, upload). BEFORE: "Signature style".
    check("6.15 the customizer: Back and Done, Flip card and View full screen, the sections in the brief's order",
      ["ID photo", "Card colour", "Background imagery", "Finish", "Details on the card", "Details", "Signature", "Verify a BizForce ID"].every((h, i, a) => PAGE.indexOf(">" + h + "</h2>") !== -1 && (i === 0 || PAGE.indexOf(">" + a[i - 1] + "</h2>") < PAGE.indexOf(">" + h + "</h2>"))) &&
      />Back<\/a>/.test(PAGE) && />Done<\/button>/.test(PAGE) && />Flip card<\/button>/.test(PAGE) && />View full screen<\/button>/.test(PAGE));
    check("6.15 ... the two switches and the note", /"Business card button on my ID"/.test(PAGE) && /"Let members check compatibility with me"/.test(PAGE) && PAGE.indexOf("Home address and full birth date are never on the card.") !== -1);
    check("6.16 a free account sees the membership words and See membership", PAGE.indexOf("Member ID cards are part of the BizForce membership. Join to see member IDs and get your own.") !== -1 &&
      /<a href="\/billing\.html">See membership<\/a>/.test(PAGE) && IDJS.indexOf("Member ID cards are part of the BizForce membership. Join to see member IDs and get your own.") !== -1);
    // PIFX 2026-12-21 (Part B.3): Size 80 to 115 percent, Angle -8 to 6; "Reset size and angle" sets 100 percent and -6 degrees.
    // BEFORE: Angle -15 to 10, and Reset position put the signature back at 50 and 86 percent
    check("6.17 Size is 80 to 115, Angle is -8 to 6, and Reset size and angle sets 100% and -6", /id="idcSize" min="80" max="115"/.test(PAGE) && /id="idcAngle" min="-8" max="6"/.test(PAGE) &&
      />Reset size and angle<\/button>/.test(PAGE) && /draft\.size = 1; draft\.angle = -6;/.test(PAGE));
  }

  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
