"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   lib/idScan.js — PIFX 2026-12-21: SCAN TO CONNECT (Part B.5). BEFORE: none (the code on the back of a BizForce ID opened
   id.html, a plain "is this number held" check).

   The member picks what their ID's code opens ("When someone scans my ID"):
     profile  their BizForce profile (the default)
     card     their digital business card
     creds    their credentials and resume (one PDF resume, and a list of title / where / year credentials)
     site     their website: https only; a simple safety check refuses anything else, a host that is only an IP address,
              localhost or a name with no dot, and an address with a user name or password in it. No paid API.
     item     one of their own active listings (a product or a service)
   and "Let people send me their contact" (on by default): the person scanning can send their name, an email or a phone
   number and where they met; it is stored (contact_swaps) and lands in the member's Inbox as "New contact from your
   BizForce ID". Rate-limited per address (the route's limiter) and per member (SWAPS_PER_DAY). No email, no push.

   Stored on member_ids (migration 232): scan_dest, scan_website, scan_item_id, scan_swap, scan_resume_path,
   scan_credentials. Until 232 runs every route answers "not available just now" and the code opens the profile as before.

   Routes (deps: sb, requireAuth, limiter, swapLimiter, planOf, pagePublic, viewerIdFrom, rowOf(userId), businessCardOf,
   publicUrl(path), now()):
     GET  /api/id/me/scan            the member's settings, their active listings and whether they have a business card
     PUT  /api/id/me/scan            { dest, website, item_id, swap, credentials, resume_path }
     GET  /api/id/scan/:number       public: the verified bar's facts and where the code opens
     POST /api/id/swap/:number       public: { name, contact, met }
   ═══════════════════════════════════════════════════════════════════════════ */

var DESTS = ["profile", "card", "creds", "site", "item"];
var DEST_LABELS = { profile: "My BizForce profile", card: "My digital business card", creds: "My credentials and resume", site: "My website", item: "A product or service" };
var CRED_MAX = 20, SWAPS_PER_DAY = 30;
var SCAN_COLS = "scan_dest, scan_website, scan_item_id, scan_swap, scan_resume_path, scan_credentials";
var UNAVAILABLE = { error: "This is not available just now. Try again in a little while.", reason: "unavailable" };
var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function text(v, max) { return typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max) : ""; }
function missing(error) { var t = String((error && ((error.code || "") + " " + (error.message || ""))) || ""); return /42P01|42703|PGRST204|PGRST205|does not exist|Could not find|schema cache/i.test(t); }

/* The website safety check: { url, domain } or { error }. */
function checkWebsite(raw) {
  var s = typeof raw === "string" ? raw.trim() : "";
  if (!s) return { error: "Type your website's address." };
  if (s.length > 300) return { error: "That address is too long." };
  if (!/^https:\/\//i.test(s)) return { error: "Your website's address must start with https://" };
  var u; try { u = new URL(s); } catch (e) { return { error: "That is not a web address." }; }
  if (u.protocol !== "https:") return { error: "Your website's address must start with https://" };
  if (u.username || u.password) return { error: "A web address cannot hold a user name or password." };
  var h = u.hostname.toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(":") !== -1 || h.charAt(0) === "[") return { error: "Use your website's name, not an IP address." };
  if (h === "localhost" || /\.(localhost|local|internal|lan|home|test|invalid|example)$/.test(h) || h.indexOf(".") === -1) return { error: "That is not a public website." };
  if (!/^[a-z0-9.-]+$/.test(h) || /\.\.|^-|-$|^\.|\.$/.test(h)) return { error: "That is not a web address." };
  return { url: u.href, domain: h.replace(/^www\./, "") };
}
/* Credentials: up to 20 of { title (needed), where, year (four digits or empty) }. */
function checkCredentials(list) {
  if (list == null) return { value: [] };
  if (!Array.isArray(list)) return { error: "Credentials must be a list." };
  if (list.length > CRED_MAX) return { error: "At most " + CRED_MAX + " credentials." };
  var out = [];
  for (var i = 0; i < list.length; i++) {
    var c = list[i] || {}, title = text(c.title, 80), where = text(c.where, 80), year = text(String(c.year == null ? "" : c.year), 4);
    if (!title) return { error: "Each credential needs a title." };
    if (year && !/^(19[5-9]\d|20\d\d|2100)$/.test(year)) return { error: "A year is four digits, like 2019." };
    out.push({ title: title, where: where, year: year });
  }
  return { value: out };
}
/* The settings a member sends. o.userId: their id (the resume must be their own upload). */
function checkScan(input, o) {
  o = o || {};
  var b = input && typeof input === "object" ? input : {};
  var dest = DESTS.indexOf(b.dest) !== -1 ? b.dest : null;
  if (!dest) return { error: "Choose what your ID's code opens.", key: "dest" };
  var out = { scan_dest: dest, scan_website: null, scan_item_id: null, scan_swap: b.swap !== false, scan_resume_path: null, scan_credentials: [] };
  if (b.website != null && b.website !== "") { var w = checkWebsite(b.website); if (w.error) return { error: w.error, key: "website" }; out.scan_website = w.url; }
  if (dest === "site" && !out.scan_website) return { error: "Type your website's address.", key: "website" };
  if (b.item_id != null && b.item_id !== "") { if (!UUID.test(String(b.item_id))) return { error: "Choose one of your listings.", key: "item_id" }; out.scan_item_id = String(b.item_id).toLowerCase(); }
  if (dest === "item" && !out.scan_item_id) return { error: "Choose one of your listings.", key: "item_id" };
  if (b.resume_path != null && b.resume_path !== "") {
    var p = String(b.resume_path);
    if (!new RegExp("^resumes/" + String(o.userId || "x") + "/[0-9]+_[a-zA-Z0-9._-]{1,120}$").test(p) || !/\.pdf$/i.test(p)) return { error: "The resume must be a PDF you uploaded here.", key: "resume_path" };
    out.scan_resume_path = p;
  }
  var cr = checkCredentials(b.credentials);
  if (cr.error) return { error: cr.error, key: "credentials" };
  out.scan_credentials = cr.value;
  return { value: out };
}
/* A swap a scanner sends: { value: { name, contact, met } } or { error }. */
function checkSwap(input) {
  var b = input && typeof input === "object" ? input : {};
  var name = text(b.name, 80), contact = text(b.contact, 120), met = text(b.met, 120);
  if (!name) return { error: "Type your name.", key: "name" };
  var email = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(contact), phone = /^\+?[0-9 ().-]{7,24}$/.test(contact) && (contact.match(/\d/g) || []).length >= 7;
  if (!email && !phone) return { error: "Type an email address or a phone number.", key: "contact" };
  return { value: { name: name, contact: contact, met: met } };
}

function mountIdScanRoutes(app, deps) {
  var sb = deps.sb;
  function nowIso() { return new Date(typeof deps.now === "function" ? deps.now() : Date.now()).toISOString(); }
  async function active(userId) { if (!userId) return false; try { var p = await deps.planOf(userId); return !!(p && p.active === true); } catch (e) { return false; } }
  async function scanRow(userId) {
    var r = await sb.from("member_ids").select("user_id, id_number, issued_at, " + SCAN_COLS).eq("user_id", userId).maybeSingle();
    if (r.error) return missing(r.error) ? { unavailable: true } : { error: r.error };
    return { row: r.data || null };
  }
  function settingsOf(row) {
    row = row || {};
    return { dest: DESTS.indexOf(row.scan_dest) !== -1 ? row.scan_dest : "profile", website: row.scan_website || "", item_id: row.scan_item_id || null,
      swap: row.scan_swap !== false, resume_path: row.scan_resume_path || null, resume_url: row.scan_resume_path ? deps.publicUrl(row.scan_resume_path) : null,
      credentials: Array.isArray(row.scan_credentials) ? row.scan_credentials : [] };
  }
  async function listingsOf(userId) {
    try {
      var r = await sb.from("marketplace_listings").select("id, title, listing_kind, status").eq("seller_id", userId).eq("status", "active").order("created_at", { ascending: false }).limit(50);
      return !r.error && r.data ? r.data.map(function (l) { return { id: l.id, title: l.title, kind: l.listing_kind === "service" ? "Service" : "Product" }; }) : [];
    } catch (e) { return []; }
  }
  async function holderOf(userId) {
    try {
      var r = await sb.from("bf_profiles").select("display_name, username, avatar_url").eq("user_id", userId).maybeSingle();
      return !r.error && r.data ? { name: r.data.display_name || null, handle: r.data.username || null, photo: r.data.avatar_url || null } : { name: null, handle: null, photo: null };
    } catch (e) { return { name: null, handle: null, photo: null }; }
  }

  app.get("/api/id/me/scan", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id;
      if (!(await active(me))) return res.status(403).json({ error: "Member ID cards are part of the BizForce membership.", reason: "not_member" });
      var got = await scanRow(me);
      if (got.unavailable || got.error) return res.json({ unavailable: true, settings: settingsOf(null), dests: DESTS, labels: DEST_LABELS, listings: [], business_card: null });
      return res.json({ settings: settingsOf(got.row), dests: DESTS, labels: DEST_LABELS, listings: await listingsOf(me), business_card: await deps.businessCardOf(me), id_number: got.row ? got.row.id_number : null });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });

  app.put("/api/id/me/scan", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id;
      if (!(await active(me))) return res.status(403).json({ error: "Member ID cards are part of the BizForce membership.", reason: "not_member" });
      var c = checkScan(req.body, { userId: me });
      if (c.error) return res.status(400).json({ error: c.error, key: c.key });
      if (c.value.scan_item_id) {
        var own = await listingsOf(me);
        if (!own.some(function (l) { return String(l.id).toLowerCase() === c.value.scan_item_id; })) return res.status(400).json({ error: "Choose one of your own active listings.", key: "item_id" });
      }
      if (c.value.scan_dest === "card" && !(await deps.businessCardOf(me))) return res.status(400).json({ error: "Make your digital business card first.", key: "dest" });
      var up = await sb.from("member_ids").update(c.value).eq("user_id", me).select("user_id, " + SCAN_COLS).maybeSingle();
      if (up.error) return res.status(503).json(missing(up.error) ? UNAVAILABLE : { error: "Your choice could not be saved. Try again.", reason: "write" });
      if (!up.data) return res.status(503).json(UNAVAILABLE);
      return res.json({ ok: true, settings: settingsOf(up.data) });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });

  /* What a scan opens. Always the verified bar's facts first; an inactive or hidden holder opens nothing else. */
  app.get("/api/id/scan/:number", deps.limiter, async function (req, res) {
    try {
      var p = deps.parse(req.params.number);
      if (!p.number) return res.json({ status: "invalid" });
      var r = await sb.from("member_ids").select("user_id, id_number, issued_at").eq("id_number", p.number).maybeSingle();
      if (r.error) return res.json({ status: "unavailable" });
      if (!r.data || !(await deps.pagePublic(r.data.user_id))) return res.json({ status: "none", number: p.number });
      var uid = r.data.user_id, h = await holderOf(uid), isActive = await active(uid);
      var out = { status: isActive ? "active" : "inactive", number: p.number, holder: { name: h.name, handle: h.handle, photo: h.photo, member_since: r.data.issued_at } };
      if (!isActive) return res.json(out);
      var profile = h.handle ? "/@" + encodeURIComponent(h.handle) : "/profile.html?id=" + uid;
      var got = await scanRow(uid), s = settingsOf(got.row);
      out.swap = !!got.row && !got.unavailable && s.swap;
      out.dest = "profile"; out.open = { kind: "profile", url: profile, label: "Open " + (h.name || "their") + " profile" };
      if (got.row && !got.unavailable) {
        if (s.dest === "card") { var bc = await deps.businessCardOf(uid); if (bc) { out.dest = "card"; out.open = { kind: "card", url: bc, label: "Open business card" }; } }
        else if (s.dest === "site" && s.website) { var w = checkWebsite(s.website); if (!w.error) { out.dest = "site"; out.open = { kind: "site", url: w.url, domain: w.domain, label: "Opening " + w.domain }; } }
        else if (s.dest === "item" && s.item_id) {
          var ls = await listingsOf(uid), li = ls.filter(function (l) { return String(l.id).toLowerCase() === String(s.item_id).toLowerCase(); })[0];
          if (li) { out.dest = "item"; out.open = { kind: "item", url: "/listing/" + encodeURIComponent(li.id), label: li.title, item_kind: li.kind }; }
        }
        else if (s.dest === "creds") { out.dest = "creds"; out.open = { kind: "creds", credentials: s.credentials, resume_url: s.resume_url, profile: profile, label: "Credentials and resume" }; }
      }
      return res.json(out);
    } catch (e) { return res.json({ status: "unavailable" }); }
  });

  app.post("/api/id/swap/:number", deps.swapLimiter || deps.limiter, async function (req, res) {
    try {
      var p = deps.parse(req.params.number);
      if (!p.number) return res.status(404).json({ error: "That ID was not found." });
      var c = checkSwap(req.body);
      if (c.error) return res.status(400).json({ error: c.error, key: c.key });
      var r = await sb.from("member_ids").select("user_id, " + SCAN_COLS).eq("id_number", p.number).maybeSingle();
      if (r.error) return res.status(503).json(UNAVAILABLE);
      if (!r.data || !(await deps.pagePublic(r.data.user_id)) || !(await active(r.data.user_id))) return res.status(404).json({ error: "That ID was not found." });
      if (r.data.scan_swap === false) return res.status(403).json({ error: "This member is not taking contacts just now.", reason: "off" });
      var holder = r.data.user_id, since = new Date(Date.now() - 864e5).toISOString();
      var n = await sb.from("contact_swaps").select("id", { count: "exact", head: true }).eq("holder_id", holder).gte("created_at", since);
      if (n.error) return res.status(503).json(UNAVAILABLE);
      if ((n.count || 0) >= SWAPS_PER_DAY) return res.status(429).json({ error: "This member has had a lot of contacts today. Try again tomorrow.", reason: "busy" });
      var sender = null; try { sender = await deps.viewerIdFrom(req); } catch (e) { sender = null; }
      var at = nowIso();
      var ins = await sb.from("contact_swaps").insert({ holder_id: holder, sender_id: sender || null, name: c.value.name, contact: c.value.contact, met: c.value.met || null, created_at: at }).select("id").maybeSingle();
      if (ins.error) return res.status(503).json(UNAVAILABLE);
      try {
        await sb.from("notifications").insert({ user_id: holder, type: "id_contact", title: "New contact from your BizForce ID",
          message: c.value.name + " · " + c.value.contact + (c.value.met ? " · Met: " + c.value.met : ""), link: "/inbox.html?tab=notifications" });
      } catch (e) { /* the swap is stored; the Inbox line is best effort */ }
      return res.json({ ok: true });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });
}

module.exports = { DESTS: DESTS, DEST_LABELS: DEST_LABELS, CRED_MAX: CRED_MAX, SWAPS_PER_DAY: SWAPS_PER_DAY, SCAN_COLS: SCAN_COLS,
  checkWebsite: checkWebsite, checkCredentials: checkCredentials, checkScan: checkScan, checkSwap: checkSwap, mountIdScanRoutes: mountIdScanRoutes };
