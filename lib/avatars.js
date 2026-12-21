"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   lib/avatars.js — PIFX 2026-12-21: PROFILE PHOTO SHAPES AND RINGS (Parts F and I). BEFORE: none (every member photo was a
   circle, and no photo had a ring).

   SHAPES: the 12 of assets/bf/bf-shapes.json (the owner's spec-10), stored on bf_profiles.photo_shape (migration 232, a
   CHECK in these keys; null is Circle).
   RINGS: a member who is live (a public Live, state live) gets the Fire Opal ring; else one whose newest published public
   post is under 24 hours old gets the Black Opal ring (the post's id and time travel with it, so a tap opens it and each
   device can tell "seen"). Live always wins.

     GET /api/avatars?ids=a,b,...   up to 60 member ids -> { people: { <id>: { shape, live, post } } }; never an error page:
                                    what cannot be read is a circle with no ring
     PUT /api/bfp/profile/shape     signed in: { shape } -> the member's own shape
   deps: sb, requireAuth, limiter, hiddenAmong(kind, ids) -> Set, now().
   ═══════════════════════════════════════════════════════════════════════════ */

var SHAPES = ["circle", "squircle", "rsquare", "hex", "oct", "shield", "diamond", "seal", "arch", "rosette", "petal", "tri"];
var SHAPE_LABELS = { circle: "Circle", squircle: "Squircle", rsquare: "Rounded square", hex: "Soft hexagon", oct: "Octagon", shield: "Shield", diamond: "Diamond",
  seal: "Seal", arch: "Arch", rosette: "Star rosette", petal: "Petal", tri: "Rounded triangle" };
var MAX_IDS = 60, NEW_POST_MS = 24 * 3600 * 1000;
var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function idsFrom(q) {
  var out = [];
  String(q || "").split(",").forEach(function (x) { x = x.trim().toLowerCase(); if (UUID.test(x) && out.indexOf(x) === -1 && out.length < MAX_IDS) out.push(x); });
  return out;
}

function mountAvatarRoutes(app, deps) {
  var sb = deps.sb;
  function nowMs() { return typeof deps.now === "function" ? deps.now() : Date.now(); }

  app.get("/api/avatars", deps.limiter, async function (req, res) {
    var ids = idsFrom(req.query.ids), people = {};
    ids.forEach(function (id) { people[id] = { shape: "circle", live: null, post: null }; });
    if (!ids.length) return res.json({ people: people });
    res.set("Cache-Control", "private, max-age=30");
    try {
      var s = await sb.from("bf_profiles").select("user_id, photo_shape").in("user_id", ids);
      if (!s.error) (s.data || []).forEach(function (r) { var k = String(r.user_id).toLowerCase(); if (people[k] && SHAPES.indexOf(r.photo_shape) !== -1) people[k].shape = r.photo_shape; });
    } catch (e) { /* circles */ }
    try {
      var l = await sb.from("live_streams").select("id, host_id, audience, state").in("host_id", ids).eq("state", "live").eq("audience", "public");
      if (!l.error) (l.data || []).forEach(function (r) { var k = String(r.host_id).toLowerCase(); if (people[k]) people[k].live = r.id; });
    } catch (e) { /* no live rings */ }
    try {
      var since = new Date(nowMs() - NEW_POST_MS).toISOString();
      var p = await sb.from("posts").select("id, author_id, published_at, created_at, status, audience").in("author_id", ids).eq("status", "published").eq("audience", "public")
        .gte("published_at", since).order("published_at", { ascending: false }).limit(200);
      if (!p.error) {
        var hidden = deps.hiddenAmong ? await deps.hiddenAmong("post", (p.data || []).map(function (r) { return r.id; })) : new Set();
        (p.data || []).forEach(function (r) {
          var k = String(r.author_id).toLowerCase();
          if (people[k] && !people[k].post && !hidden.has(r.id)) people[k].post = { id: r.id, at: r.published_at || r.created_at };
        });
      }
    } catch (e) { /* no new-post rings */ }
    return res.json({ people: people });
  });

  app.put("/api/bfp/profile/shape", deps.requireAuth, async function (req, res) {
    var shape = (req.body || {}).shape;
    if (SHAPES.indexOf(shape) === -1) return res.status(400).json({ error: "Choose one of the 12 photo shapes.", key: "shape" });
    try {
      var up = await sb.from("bf_profiles").update({ photo_shape: shape }).eq("user_id", req.user.id).select("user_id, photo_shape").maybeSingle();
      if (up.error || !up.data) return res.status(503).json({ error: "Photo shapes are not available just now. Try again in a little while.", reason: "unavailable" });
      return res.json({ ok: true, shape: up.data.photo_shape });
    } catch (e) { return res.status(503).json({ error: "Photo shapes are not available just now. Try again in a little while.", reason: "unavailable" }); }
  });
}

module.exports = { SHAPES: SHAPES, SHAPE_LABELS: SHAPE_LABELS, MAX_IDS: MAX_IDS, NEW_POST_MS: NEW_POST_MS, idsFrom: idsFrom, mountAvatarRoutes: mountAvatarRoutes };
