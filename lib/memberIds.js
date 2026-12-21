/* ═══════════════════════════════════════════════════════════════════════════
   lib/memberIds.js — PID 2026-12-20: THE BIZFORCE ID (member card and real ID numbers). BEFORE: none (business-id.html was a
   plain business-profile form with no number and no card).

   THE NUMBER. BF-XXXX-XXXX in the Crockford alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ (no I, L, O, U): seven random
   characters and one check character. One per member, issued the first time they are an active member (getUserPlan),
   unique, never reused, never changed, kept after cancellation (member_ids, migration 230).

   THE CHECK CHARACTER, AND ONE DEPARTURE FROM THE BRIEF. The brief gave (sum over i of (i+1) x value) mod 32. With weights
   1..7, the even weights 2, 4 and 6 share a factor with 32, so some single-character typos leave the sum unchanged (at the
   second position a change of 16 adds 2 x 16 = 32). The brief's own requirement is that a typo fails the check, so the
   weights here are the odd numbers 1, 3, 5, 7, 9, 11, 13: every odd number is invertible mod 32, so changing any one
   character always changes the sum, and changing the check character itself always fails too. Same alphabet, same length,
   same shape.

   THE CARD (member_ids.card, jsonb): a closed schema, checked here on every write; anything unknown is refused.
   NEVER on the card or in any answer about it: Life Path or any numerology number, a home address, a full birth date. The
   only thing drawn from the birth data is the Sun sign's name, and only when the member switches it on.

   EVERY READ AND WRITE FAILS SOFT until migration 230 is run: a missing table answers { unavailable: true } and the pages
   hide the feature. Nothing here throws to a route's caller.

   Pure parts (the number, the card schema) take no database; the routes take their database and helpers as deps, so
   scripts/checkBizforceId.js runs all of it with a fake.
   ═══════════════════════════════════════════════════════════════════════════ */
"use strict";

var ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
var WEIGHTS = [1, 3, 5, 7, 9, 11, 13];
var NUMBER_RE = /^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;

function valueOf(ch) { return ALPHABET.indexOf(ch); }
function checkCharFor(seven) {
  var sum = 0;
  for (var i = 0; i < 7; i++) {
    var v = valueOf(seven.charAt(i));
    if (v < 0) return null;
    sum += WEIGHTS[i] * v;
  }
  return ALPHABET.charAt(sum % 32);
}
function format(eight) { return "BF-" + eight.slice(0, 4) + "-" + eight.slice(4, 8); }
/* randomBytes(n) answers n random bytes (crypto.randomBytes in the server); each byte's low five bits pick a character,
   which is uniform because 256 is a multiple of 32. */
function generate(randomBytes) {
  var bytes = randomBytes(7), seven = "";
  for (var i = 0; i < 7; i++) seven += ALPHABET.charAt(bytes[i] & 31);
  return format(seven + checkCharFor(seven));
}
/* Read what a person typed: trimmed, upper case, spaces dropped. Answers { number } or { reason: "format" | "check" }. */
function parse(input) {
  var s = String(input == null ? "" : input).trim().toUpperCase().replace(/\s+/g, "");
  if (!NUMBER_RE.test(s)) return { reason: "format" };
  var eight = s.slice(3, 7) + s.slice(8, 12);
  if (checkCharFor(eight.slice(0, 7)) !== eight.charAt(7)) return { reason: "check" };
  return { number: s };
}

/* ── the card's closed schema ── */
var COLOURS = {
  bizforce: ["#22D3EE", "#4F7BFF", "#7C5CFF"],
  emerald: ["#34E5A1", "#1FB5A8", "#3E7BFA"],
  gold: ["#F2C46B", "#E08A4C", "#B04CE0"],
  crimson: ["#FF5C7A", "#E0457B", "#8A4CFF"],
  ice: ["#9BE7FF", "#7AA8FF", "#B9A6FF"]
};
var IMAGERY = ["star", "constellation", "triangle", "banner"];
var FINISHES = ["holo", "matte"];
var INKS = ["silver", "gold", "card"];
/* PIDB 2026-12-20: the signature fonts are these 24 only, in two groups, self-hosted (Google Fonts under the SIL Open Font
   License, from the @fontsource packages; css/bf-signature-fonts.css), Allison for a new member. A card saved with one of
   PID's fonts (LEGACY_FONTS) keeps it until its member picks another. BEFORE: PID's 31, the digital card editor's list,
   loaded from Google Fonts at run time. */
var FONT_GROUPS = [
  ["SIGNATURE", ["allison", "hurricane", "qwitchergrypen", "herrvonmuellerhoff", "babylonica", "monsieurladoulaise", "mrssaintdelafield", "sassyfrass", "inspiration", "mrdafoe"]],
  ["SCRIPT", ["parisienne", "greatvibes", "allura", "italianno", "tangerine", "sacramento", "lobster", "lobstertwo", "pacifico", "yellowtail", "kaushanscript", "courgette", "dancingscript", "fondamento"]]
];
var FONTS = FONT_GROUPS[0][1].concat(FONT_GROUPS[1][1]);
var LEGACY_FONTS = ["default", "orbitron", "exo2", "rajdhani", "audiowide", "syncopate", "cormorant", "playfair", "cinzel", "imfell",
  "baskerville", "bebas", "oswald", "anton", "blackhan", "righteous", "dancing", "pacifico", "lobster", "satisfy", "greatvibes",
  "montserrat", "raleway", "poppins", "nunito", "lato", "vt323", "pressstart", "permanentmarker", "russoone", "bungee"];
var SHOW_KEYS = ["business", "title", "city", "since", "sun"];
var TEXT_MAX = { business: 60, title: 60, city: 60, signature: 40 };
/* PIDB 2026-12-20: sig_mode (type, draw or upload: the handwritten one itself is kept privately, lib/signatures.js), flourish,
   sig_public ("Show my handwritten signature to others", off), and the ghost photo's cut-out (ghost_url) with the photo it was
   made from (ghost_from). BEFORE: the font was greatvibes and none of these existed. */
var SIG_MODES = ["type", "draw", "upload"];
var DEFAULT_CARD = {
  colour: "bizforce", imagery: "star", finish: "holo",
  show: { business: true, title: true, city: true, since: true, sun: true },
  business: "", title: "", city: "", signature: "",
  // PIFX 2026-12-21: no x and y (the signature sits on the line under the photo, never dragged); size 0.8 to 1.15, angle -8 to 6. BEFORE: x 50, y 86, size 0.6 to 1.8, angle -15 to 10
  font: "allison", ink: "silver", size: 1, angle: -6,
  photo_url: null, photo_original_url: null,
  business_button: true, compat: true,
  sig_mode: "type", flourish: false, sig_public: false, ghost_url: null, ghost_from: null,
  // PIFX 2026-12-21: true once the member's old details were carried onto the card (Part A). BEFORE: none
  carried: false
};
var CARD_KEYS = Object.keys(DEFAULT_CARD);
/* Words that never belong on a card; a value holding one is refused (a member typing their Life Path into "Title"). */
var NEVER_WORDS = /\blife\s*path\b|\bnumerolog/i;

function clone(x) { return JSON.parse(JSON.stringify(x)); }
function isObject(x) { return !!x && typeof x === "object" && !Array.isArray(x); }
function clamp(n, lo, hi) { return Math.round(Math.min(hi, Math.max(lo, n)) * 100) / 100; }

/* A stored or default card, read back into the schema (unknown keys dropped, bad values reset). Never throws. */
function cleanCard(stored) {
  var out = clone(DEFAULT_CARD);
  if (!isObject(stored)) return out;
  var r = checkCard(stored, { lenient: true });
  return r.value || out;
}
/* A card sent by its member. o.photoPrefix: the only start an ID photo's URL may have (the member's own avatars folder).
   o.lenient: drop what does not fit instead of refusing (for reading stored rows). Answers { value } or { error, key }. */
function checkCard(input, o) {
  o = o || {};
  if (!isObject(input)) return { error: "The card must be an object.", key: "card" };
  var out = clone(DEFAULT_CARD);
  var keys = Object.keys(input);
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i], v = input[k];
    function bad(msg) { return o.lenient ? null : { error: msg, key: k }; }
    var refusal = null;
    // PIFX 2026-12-21: x and y, sent by a page from before PIFX, are dropped (no position is kept). BEFORE: they were card settings
    if (k === "x" || k === "y") { continue; }
    if (CARD_KEYS.indexOf(k) === -1) { refusal = bad("Unknown card setting: " + k + "."); }
    else if (k === "colour") { if (COLOURS[v]) out.colour = v; else refusal = bad("colour must be one of " + Object.keys(COLOURS).join(", ") + "."); }
    else if (k === "imagery") { if (IMAGERY.indexOf(v) !== -1) out.imagery = v; else refusal = bad("imagery must be one of " + IMAGERY.join(", ") + "."); }
    else if (k === "finish") { if (FINISHES.indexOf(v) !== -1) out.finish = v; else refusal = bad("finish must be holo or matte."); }
    else if (k === "ink") { if (INKS.indexOf(v) !== -1) out.ink = v; else refusal = bad("ink must be silver, gold or card."); }
    // PIDB 2026-12-20: the 24, or the font already saved on this card (o.storedFont), or any older one when reading a stored row. BEFORE: the editor's 31
    else if (k === "font") { if (FONTS.indexOf(v) !== -1 || (typeof v === "string" && v === o.storedFont) || (o.lenient && LEGACY_FONTS.indexOf(v) !== -1)) out.font = v; else refusal = bad("font must be one of the 24 signature fonts."); }
    else if (k === "sig_mode") { if (SIG_MODES.indexOf(v) !== -1) out.sig_mode = v; else refusal = bad("sig_mode must be type, draw or upload."); }
    else if (k === "flourish" || k === "sig_public" || k === "carried") { if (typeof v === "boolean") out[k] = v; else refusal = bad(k + " must be true or false."); }   // PIFX 2026-12-21: and carried. BEFORE: flourish and sig_public
    else if (k === "show") {
      if (!isObject(v)) { refusal = bad("show must be an object."); }
      else {
        var sk = Object.keys(v);
        for (var j = 0; j < sk.length && !refusal; j++) {
          if (SHOW_KEYS.indexOf(sk[j]) === -1) refusal = bad("Unknown detail switch: " + sk[j] + ".");
          else if (typeof v[sk[j]] !== "boolean") refusal = bad("Each detail switch is true or false.");
          else out.show[sk[j]] = v[sk[j]];
        }
      }
    }
    else if (k === "business_button" || k === "compat") { if (typeof v === "boolean") out[k] = v; else refusal = bad(k + " must be true or false."); }
    else if (TEXT_MAX[k]) {
      if (typeof v !== "string") refusal = bad(k + " must be text.");
      else {
        var t = v.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
        if (t.length > TEXT_MAX[k]) { if (o.lenient) t = t.slice(0, TEXT_MAX[k]); else refusal = bad(k + " is at most " + TEXT_MAX[k] + " characters."); }
        if (!refusal && NEVER_WORDS.test(t)) refusal = o.lenient ? null : { error: "Numerology numbers are never shown on the card.", key: k };
        if (!refusal && !(o.lenient && NEVER_WORDS.test(t))) out[k] = t;
      }
    }
    else if (k === "size") { if (typeof v === "number" && isFinite(v)) out.size = clamp(v, 0.8, 1.15); else refusal = bad("size must be a number."); }   // PIFX 2026-12-21: 0.8 to 1.15. BEFORE: 0.6 to 1.8
    else if (k === "angle") { if (typeof v === "number" && isFinite(v)) out.angle = clamp(v, -8, 6); else refusal = bad("angle must be a number."); }   // PIFX 2026-12-21: -8 to 6. BEFORE: -15 to 10
    else if (k === "photo_url" || k === "photo_original_url" || k === "ghost_url" || k === "ghost_from") {   // PIDB 2026-12-20: the ghost too. BEFORE: the photo only
      if (v === null) out[k] = null;
      else if (typeof v === "string" && v.length <= 600 && (o.lenient || (o.photoPrefix && v.indexOf(o.photoPrefix) === 0)) && /^https:\/\//.test(v)) out[k] = v;
      else refusal = bad("The ID photo must be one you uploaded here.");
    }
    if (refusal) return refusal;
  }
  return { value: out };
}
/* The card as anyone but its member sees it: the original photo (kept only for re-cropping) is left out.
   PIDB 2026-12-20: so is the ghost's source; and the signature mode is "image" (the protected picture, GET /api/id/sigimg) only
   when the member switched "Show my handwritten signature to others" on, else "type" (the text in their font). No path data,
   no file address. BEFORE: the photo original only. */
function publicCard(card) {
  var c = clone(card);
  delete c.photo_original_url;
  delete c.ghost_from;
  // PIFX 2026-12-21: a saved mark (or an earlier drawn signature) is always the protected picture; the switch is gone. BEFORE: only with sig_public on
  c.sig_mode = c.sig_mode === "draw" || c.sig_mode === "upload" ? "image" : "type";
  delete c.carried;
  delete c.sig_public;
  return c;
}

function missingTable(error) {
  var t = String((error && ((error.code || "") + " " + (error.message || ""))) || "");
  return /42P01|PGRST205|does not exist|Could not find the table|schema cache/i.test(t);
}

/* ═══ the routes ═══
   deps: sb, requireAuth, limiter (public routes), planOf(userId) -> getUserPlan, pagePublic(userId) -> ownerPagePublic,
   viewerIdFrom(req), policyScreen(fields) -> { ok } (optional), sunSignOf(userId) -> "Leo" | null, randomBytes(n),
   photoPrefix(userId) -> the member's avatars folder URL, now() -> ms. */
function mountMemberIdRoutes(app, deps) {
  var sb = deps.sb;
  function nowIso() { return new Date(typeof deps.now === "function" ? deps.now() : Date.now()).toISOString(); }
  async function active(userId) {
    if (!userId) return false;
    try { var p = await deps.planOf(userId); return !!(p && p.active === true); } catch (e) { return false; }
  }

  async function rowOf(userId) {
    var r = await sb.from("member_ids").select("user_id, id_number, issued_at, card, updated_at").eq("user_id", userId).maybeSingle();
    if (r.error) return { error: r.error };
    return { row: r.data || null };
  }
  /* The member's carried-over details from the old Business ID page (profiles.business_name and profiles.location), used
     only when a card is first made. */
  async function carryOver(userId) {
    var card = clone(DEFAULT_CARD);
    try {
      var p = await sb.from("profiles").select("business_name, location").eq("user_id", userId).maybeSingle();
      if (!p.error && p.data) {
        if (typeof p.data.business_name === "string") card.business = p.data.business_name.trim().slice(0, TEXT_MAX.business);
        if (typeof p.data.location === "string") card.city = p.data.location.trim().slice(0, TEXT_MAX.city);
      }
      var b = await sb.from("bf_profiles").select("display_name, title").eq("user_id", userId).maybeSingle();
      if (!b.error && b.data) {
        if (typeof b.data.title === "string") card.title = b.data.title.trim().slice(0, TEXT_MAX.title);
        if (typeof b.data.display_name === "string") card.signature = b.data.display_name.trim().slice(0, TEXT_MAX.signature);
      }
    } catch (e) { /* the defaults stand */ }
    /* PIFX 2026-12-21: the old Business ID page never had a title field, so a title (and a business, when there is none) also
       comes from the member's own digital business card (digital_cards.job_title and company), the newest one. Never guessed.
       BEFORE: profiles.business_name, profiles.location and bf_profiles.title only. */
    try {
      if (!card.title || !card.business) {
        var dc = await sb.from("digital_cards").select("job_title, company, updated_at").eq("user_id", userId).order("updated_at", { ascending: false }).limit(1);
        var d0 = !dc.error && dc.data && dc.data[0];
        if (d0 && !card.title && typeof d0.job_title === "string") card.title = d0.job_title.replace(/\s+/g, " ").trim().slice(0, TEXT_MAX.title);
        if (d0 && !card.business && typeof d0.company === "string") card.business = d0.company.replace(/\s+/g, " ").trim().slice(0, TEXT_MAX.business);
      }
    } catch (e) { /* the defaults stand */ }
    card.carried = true;
    if (NEVER_WORDS.test(card.business)) card.business = "";
    if (NEVER_WORDS.test(card.title)) card.title = "";
    return card;
  }
  /* The member's row, issued now when they have none. Answers { row } | { unavailable: true } | { error }. Safe under a race:
     the unique user_id means a second insert fails and the winner's row is read back; a clash on the number draws again. */
  async function ensureIssued(userId) {
    var got = await rowOf(userId);
    if (got.error) return missingTable(got.error) ? { unavailable: true } : { error: got.error };
    if (got.row) return { row: got.row };
    var card = await carryOver(userId);
    for (var attempt = 0; attempt < 6; attempt++) {
      var number = generate(deps.randomBytes);
      var at = nowIso();
      var ins = await sb.from("member_ids").insert({ user_id: userId, id_number: number, issued_at: at, card: card, updated_at: at })
        .select("user_id, id_number, issued_at, card, updated_at").maybeSingle();
      if (!ins.error && ins.data) return { row: ins.data };
      if (ins.error && missingTable(ins.error)) return { unavailable: true };
      var again = await rowOf(userId);
      if (!again.error && again.row) return { row: again.row };
      if (!ins.error || String(ins.error.code) !== "23505") return { error: ins.error || new Error("not issued") };
    }
    return { error: new Error("no free number after 6 draws") };
  }

  /* PIFX 2026-12-21: a card issued before PIFX gets its member's saved details once (Part A): only an EMPTY business, title
     or city is filled, from the same places carryOver reads; then card.carried is true and it never runs again. A failed
     write leaves the card as it was. BEFORE: details were carried only when a card was first made. */
  async function carryInto(userId, row) {
    var card = cleanCard(row.card);
    if (card.carried === true) return row;
    var fresh = await carryOver(userId), changed = false;
    ["business", "title", "city"].forEach(function (k) { if (!card[k] && fresh[k]) { card[k] = fresh[k]; changed = true; } });
    card.carried = true;
    try {
      var up = await sb.from("member_ids").update({ card: card }).eq("user_id", userId).select("user_id, id_number, issued_at, card, updated_at").maybeSingle();
      if (!up.error && up.data) return up.data;
    } catch (e) { /* as it was */ }
    return row;
  }

  async function holderOf(userId) {
    var out = { name: null, handle: null, photo: null };
    try {
      var r = await sb.from("bf_profiles").select("display_name, username, avatar_url, banner_url").eq("user_id", userId).maybeSingle();
      if (!r.error && r.data) { out.name = r.data.display_name || null; out.handle = r.data.username || null; out.photo = r.data.avatar_url || null; out.banner = r.data.banner_url || null; }
    } catch (e) { /* blanks */ }
    return out;
  }
  /* The earliest subscription row's month, else the number's issue date. */
  async function memberSince(userId, issuedAt) {
    try {
      var r = await sb.from("subscriptions").select("created_at").eq("user_id", userId).order("created_at", { ascending: true }).limit(1);
      if (!r.error && r.data && r.data[0] && r.data[0].created_at) return r.data[0].created_at;
    } catch (e) { /* fall through */ }
    return issuedAt || null;
  }
  /* The member's own business card's view address (/c/<slug>, else /card/<token>), or null when they have none. */
  async function businessCardOf(userId) {
    try {
      var r = await sb.from("digital_cards").select("slug, share_token, updated_at").eq("user_id", userId).order("updated_at", { ascending: false }).limit(5);
      if (r.error || !r.data) return null;
      for (var i = 0; i < r.data.length; i++) {
        if (r.data[i].slug) return "/c/" + encodeURIComponent(r.data[i].slug);
        if (r.data[i].share_token) return "/card/" + encodeURIComponent(r.data[i].share_token);
      }
    } catch (e) { /* none */ }
    return null;
  }
  async function sunOf(userId, card) {
    if (!card.show.sun || typeof deps.sunSignOf !== "function") return null;
    try { return (await deps.sunSignOf(userId)) || null; } catch (e) { return null; }
  }
  /* What a card answer holds: never a birth date, an address or a numerology number; the Sun sign's name at most. */
  async function cardAnswer(userId, row, own) {
    var card = cleanCard(row.card);
    var holder = await holderOf(userId);
    var since = await memberSince(userId, row.issued_at);
    var biz = card.business_button ? await businessCardOf(userId) : null;
    // PIFX 2026-12-21: where the code on the back opens (scan_dest, migration 232), for the back's line; "profile" until 232 runs. BEFORE: none
    var dest = "profile";
    try { var sd = await sb.from("member_ids").select("scan_dest").eq("user_id", userId).maybeSingle(); if (!sd.error && sd.data && ["card", "creds", "site", "item"].indexOf(sd.data.scan_dest) !== -1) dest = sd.data.scan_dest; } catch (e) { /* profile */ }
    return {
      scan_dest: dest,
      id_number: row.id_number, issued_at: row.issued_at,
      card: own ? card : publicCard(card),
      holder: { name: holder.name, handle: holder.handle, photo: holder.photo, banner: card.imagery === "banner" ? holder.banner : null, member_since: card.show.since ? since : null },
      sun: await sunOf(userId, card),
      business_card: biz, compat_open: card.compat === true
    };
  }

  /* GET /api/id/me: the member's own card (issuing their number the first time). A free account: { member: false }. */
  app.get("/api/id/me", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id;
      if (!(await active(me))) return res.json({ member: false });
      var got = await ensureIssued(me);
      if (got.unavailable) return res.json({ member: true, unavailable: true });
      if (got.error) return res.json({ member: true, unavailable: true });
      var ans = await cardAnswer(me, await carryInto(me, got.row), true);   // PIFX 2026-12-21: carryInto. BEFORE: the row as stored
      ans.member = true;
      return res.json(ans);
    } catch (e) { return res.json({ member: true, unavailable: true }); }
  });

  /* PUT /api/id/me/card { card }: the member's own card settings, checked against the closed schema. */
  app.put("/api/id/me/card", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id;
      if (!(await active(me))) return res.status(403).json({ error: "Member ID cards are part of the BizForce membership.", reason: "not_member" });
      // PIDB 2026-12-20: the saved font may stay; a handwritten mode only when that signature is saved (lib/signatures.js). BEFORE: neither
      var before = await rowOf(me), storedFont = before.row && before.row.card && typeof before.row.card.font === "string" ? before.row.card.font : null;
      var checked = checkCard((req.body || {}).card, { photoPrefix: deps.photoPrefix(me), storedFont: storedFont });
      if (checked.error) return res.status(400).json({ error: checked.error, key: checked.key });
      if (checked.value.sig_mode !== "type") {
        var sm = await sb.from("member_ids").select("sig_mode").eq("user_id", me).maybeSingle();
        if (sm.error || !sm.data || sm.data.sig_mode !== checked.value.sig_mode) return res.status(400).json({ error: "Save your handwritten signature first.", key: "sig_mode" });
      }
      if (typeof deps.policyScreen === "function") {
        var screened = deps.policyScreen({ business: checked.value.business, title: checked.value.title, city: checked.value.city, signature: checked.value.signature });
        if (screened && screened.ok === false) return res.status(400).json(typeof deps.refusalBody === "function" ? deps.refusalBody(screened) : { error: "That text cannot be shown on a card.", reason: "policy" });
      }
      var got = await ensureIssued(me);
      if (got.unavailable || got.error) return res.status(503).json({ error: "Member ID cards are not available just now.", reason: "unavailable" });
      var up = await sb.from("member_ids").update({ card: checked.value, updated_at: nowIso() }).eq("user_id", me).select("user_id, id_number, issued_at, card, updated_at").maybeSingle();
      if (up.error || !up.data) return res.status(503).json({ error: "Your card could not be saved. Try again.", reason: "write" });
      var ans = await cardAnswer(me, up.data, true);
      ans.member = true;
      return res.json(ans);
    } catch (e) { return res.status(503).json({ error: "Your card could not be saved. Try again.", reason: "write" }); }
  });

  /* GET /api/id/of/:userId: the card behind a profile's BIZFORCE ID chip.
     { holder_member: false }: no chip (a free account, or a profile that is not public).
     { holder_member: true, locked: true }: the chip shows; the viewer is not an active member, so they see the membership panel.
     Otherwise the public card. Viewing an active member's card issues their number if they have none (the lazy backfill). */
  app.get("/api/id/of/:userId", deps.limiter, async function (req, res) {
    try {
      var holder = String(req.params.userId || "").toLowerCase();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(holder)) return res.json({ holder_member: false });
      if (!(await deps.pagePublic(holder)) || !(await active(holder))) return res.json({ holder_member: false });
      var viewer = await deps.viewerIdFrom(req);
      if (!(await active(viewer))) return res.json({ holder_member: true, locked: true, signed_in: !!viewer });
      var got = await ensureIssued(holder);
      if (got.unavailable || got.error) return res.json({ holder_member: false, unavailable: true });
      // PIDB 2026-12-20: a member opening their own chip sees their own card (their handwritten signature, not the visitors' version). BEFORE: always the public card
      var ans = await cardAnswer(holder, got.row, viewer === holder);
      ans.holder_member = true; ans.locked = false; ans.self = viewer === holder;
      return res.json(ans);
    } catch (e) { return res.json({ holder_member: false }); }
  });

  /* GET /api/id/verify/:number (public, rate-limited): invalid | none | active | inactive, and for a holder only their public
     profile fields. A profile that is not public answers "none", exactly as a number nobody holds. */
  app.get("/api/id/verify/:number", deps.limiter, async function (req, res) {
    try {
      var p = parse(req.params.number);
      if (!p.number) return res.json({ status: "invalid", reason: p.reason });
      var r = await sb.from("member_ids").select("user_id, id_number, issued_at").eq("id_number", p.number).maybeSingle();
      if (r.error) return res.json(missingTable(r.error) ? { status: "unavailable" } : { status: "unavailable" });
      if (!r.data || !(await deps.pagePublic(r.data.user_id))) return res.json({ status: "none", number: p.number });
      var h = await holderOf(r.data.user_id);
      return res.json({
        status: (await active(r.data.user_id)) ? "active" : "inactive", number: p.number,
        holder: { name: h.name, handle: h.handle, photo: h.photo, member_since: await memberSince(r.data.user_id, r.data.issued_at) }
      });
    } catch (e) { return res.json({ status: "unavailable" }); }
  });

  return { ensureIssued: ensureIssued, cardAnswer: cardAnswer, rowOf: rowOf, carryInto: carryInto, carryOver: carryOver, businessCardOf: businessCardOf };   // PIFX 2026-12-21: + carryInto, carryOver, businessCardOf. BEFORE: the first three
}

/* At startup (only when server.js is the program, never when a check loads it): a number for every active member who has
   none yet. Reads the subscription rows that may be active and asks getUserPlan of each; the owner too. Idempotent: a
   member with a number is skipped by ensureIssued's first read. Never throws; a missing table stops it quietly.
   PID 2026-12-20: test accounts are left out of this read across accounts (deps.isUncountedAccount, lib/testAccounts.js); they,
   like everyone, still get a number on their first visit. The owner is added by id. BEFORE: every subscription row was asked. */
async function backfillMemberIds(deps, api) {
  try {
    var ids = {};
    var subs = await deps.sb.from("subscriptions").select("user_id, status").in("status", ["active", "trialing", "past_due"]).limit(5000);
    if (subs.error) return { issued: 0, error: subs.error.message };
    (subs.data || []).forEach(function (s) {
      if (!s.user_id || (typeof deps.isUncountedAccount === "function" && deps.isUncountedAccount({ id: s.user_id }))) return;
      ids[s.user_id] = true;
    });
    if (deps.ownerId) ids[deps.ownerId] = true;
    var issued = 0;
    for (var id in ids) {
      var p = null;
      try { p = await deps.planOf(id); } catch (e) { p = null; }
      if (!p || p.active !== true) continue;
      var got = await api.ensureIssued(id);
      if (got.unavailable) return { issued: issued, unavailable: true };
      if (got.row) issued++;
    }
    return { issued: issued };
  } catch (e) { return { issued: 0, error: (e && e.message) || String(e) }; }
}

module.exports = {
  ALPHABET: ALPHABET, WEIGHTS: WEIGHTS, NUMBER_RE: NUMBER_RE, COLOURS: COLOURS, IMAGERY: IMAGERY, FINISHES: FINISHES, INKS: INKS,
  FONTS: FONTS, FONT_GROUPS: FONT_GROUPS, LEGACY_FONTS: LEGACY_FONTS, SIG_MODES: SIG_MODES, SHOW_KEYS: SHOW_KEYS, TEXT_MAX: TEXT_MAX, DEFAULT_CARD: DEFAULT_CARD, NEVER_WORDS: NEVER_WORDS,
  checkCharFor: checkCharFor, generate: generate, parse: parse, format: format, checkCard: checkCard, cleanCard: cleanCard,
  publicCard: publicCard, missingTable: missingTable, mountMemberIdRoutes: mountMemberIdRoutes, backfillMemberIds: backfillMemberIds
};
