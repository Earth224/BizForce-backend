"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   lib/gifts.js — PIFX 2026-12-21: THE DONATION BAG'S SERVER SIDE (Parts C, G and H). BEFORE: none.

   No money moves here. BizCash gifts use the EXISTING routes (POST /api/wallet/support on a profile, POST /api/live/:id/tip
   on Live, the post's coin unchanged); USD goes straight from the visitor to the member's own wallet app.
     GET  /api/support/of/:userId   public: what the bag needs (is the support page on, the headline, the wallet options,
                                    whether BizCash gifts are accepted, the name)
     POST /api/gifts/report         signed in: "Did you send it?" { to, provider, amount, context, ref_id } stores an
                                    UNCONFIRMED gift report (gift_reports, migration 232) and tells the member in their
                                    Inbox: "<name> says they sent you $X. Check <provider> to confirm."
     GET  /api/gifts/recent?since=  signed in: the member's newest gifts since a time (at most 24 hours back, 5 at most),
                                    for the "Gift received" toast, from the notifications already written by the BizCash
                                    routes and by the report route; and their "Gift sounds" switch.
   deps: sb, requireAuth, limiter, reportLimiter, pagePublic, viewerIdFrom, readMemberSupport, readSupportExtras,
   supportLinks (lib/supportLinks.js), blockedEitherWay(a, b), now().
   ═══════════════════════════════════════════════════════════════════════════ */

var CONTEXTS = ["profile", "post", "live"];
var GIFT_TYPES = ["support", "post_tip", "live_tip", "gift_report"];
var USD_MAX = 10000;
var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
var UNAVAILABLE = { error: "This is not available just now. Try again in a little while.", reason: "unavailable" };

function money(cents) { var d = cents / 100; return "$" + (cents % 100 ? d.toFixed(2) : String(d)); }
/* An amount in dollars, as typed or sent: whole cents, more than 0, at most USD_MAX. -> cents or null. */
function centsOf(v) {
  var n = typeof v === "number" ? v : typeof v === "string" && /^\s*\$?\s*\d{1,5}(\.\d{1,2})?\s*$/.test(v) ? Number(v.replace(/[$\s]/g, "")) : NaN;
  if (!isFinite(n) || n <= 0 || n > USD_MAX) return null;
  var c = Math.round(n * 100);
  return Math.abs(c - n * 100) < 1e-6 && c > 0 ? c : null;
}
function reportText(name, cents, label) { return (name || "Someone") + " says they sent you " + money(cents) + ". Check " + label + " to confirm."; }

function mountGiftRoutes(app, deps) {
  var sb = deps.sb, SL = deps.supportLinks;
  function nowMs() { return typeof deps.now === "function" ? deps.now() : Date.now(); }
  async function nameOf(userId) {
    try { var r = await sb.from("bf_profiles").select("display_name, username").eq("user_id", userId).maybeSingle(); return !r.error && r.data ? (r.data.display_name || (r.data.username ? "@" + r.data.username : null)) : null; } catch (e) { return null; }
  }

  app.get("/api/support/of/:userId", deps.limiter, async function (req, res) {
    try {
      var uid = String(req.params.userId || "").toLowerCase();
      if (!UUID.test(uid) || !(await deps.pagePublic(uid))) return res.json({ on: false });
      var got = await deps.readMemberSupport(uid);
      if (got.missing || !got.row) return res.json({ on: false });
      var on = SL.pageIsOn(got.row), ex = await deps.readSupportExtras(uid);
      var p = await sb.from("bf_profiles").select("display_name, username").eq("user_id", uid).maybeSingle();
      return res.json({ on: on, headline: on ? got.row.headline || null : null, links: on ? SL.publicLinks(got.row.links) : [], accept_bizcash: ex.accept_bizcash,
        name: p.data ? p.data.display_name || p.data.username || null : null, username: p.data ? p.data.username || null : null });
    } catch (e) { return res.json({ on: false }); }
  });

  app.post("/api/gifts/report", deps.requireAuth, deps.reportLimiter || deps.limiter, async function (req, res) {
    try {
      var b = req.body || {}, me = req.user.id, to = String(b.to || "").toLowerCase();
      if (!UUID.test(to)) return res.status(400).json({ error: "Who was it for?", key: "to" });
      if (to === String(me).toLowerCase()) return res.status(400).json({ error: "You cannot report a gift to yourself.", key: "to" });
      var cents = centsOf(b.amount);
      if (cents == null) return res.status(400).json({ error: "Type the amount you sent, like 20 or 12.50.", key: "amount" });
      var ctx = CONTEXTS.indexOf(b.context) !== -1 ? b.context : "profile";
      var ref = b.ref_id != null && UUID.test(String(b.ref_id)) ? String(b.ref_id).toLowerCase() : null;
      if (!(await deps.pagePublic(to))) return res.status(404).json({ error: "That member was not found." });
      if (deps.blockedEitherWay && await deps.blockedEitherWay(me, to)) return res.status(404).json({ error: "That member was not found." });
      var got = await deps.readMemberSupport(to);
      if (got.missing) return res.status(503).json(UNAVAILABLE);
      var link = SL.publicLinks(got.row && got.row.links).filter(function (l) { return l.provider === b.provider; })[0];
      if (!link) return res.status(400).json({ error: "That member does not take that wallet.", key: "provider" });
      var ins = await sb.from("gift_reports").insert({ sender_id: me, recipient_id: to, provider: link.provider, amount_cents: cents, context: ctx, ref_id: ref, created_at: new Date(nowMs()).toISOString() }).select("id").maybeSingle();
      if (ins.error || !ins.data) return res.status(503).json(UNAVAILABLE);
      var who = await nameOf(me);
      try {
        await sb.from("notifications").insert({ user_id: to, type: "gift_report", title: "Gift reported", message: reportText(who, cents, link.label), read: false,
          actor_id: me, object_type: "tip", link: "/inbox.html?tab=notifications" });
      } catch (e) { /* the report is stored; the Inbox line is best effort */ }
      return res.json({ ok: true, id: ins.data.id, amount: money(cents), provider: link.label });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });

  app.get("/api/gifts/recent", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id, floor = nowMs() - 864e5, since = Date.parse(String(req.query.since || "")) || floor;
      if (since < floor) since = floor;
      var r = await sb.from("notifications").select("id, type, title, message, actor_id, created_at").eq("user_id", me).in("type", GIFT_TYPES)
        .gt("created_at", new Date(since).toISOString()).order("created_at", { ascending: false }).limit(5);
      var ex = await deps.readSupportExtras(me);
      if (r.error) return res.json({ gifts: [], sounds: ex.gift_sounds, now: new Date(nowMs()).toISOString() });
      var out = [];
      for (var i = 0; i < (r.data || []).length; i++) {
        // a support notice says "N BFC" in its title; a post or Live tip ("A tip") says it in its message
        var n = r.data[i], usd = n.type === "gift_report", line = n.title === "A tip" || usd ? String(n.message || "") : String(n.title || ""), m = /(\d[\d,]*)\s*(BFC|BizCash)/.exec(line);
        out.push({ id: n.id, kind: usd ? "usd" : "bizcash", at: n.created_at, name: n.actor_id ? await nameOf(n.actor_id) : null,
          amount: usd ? null : m ? Number(m[1].replace(/,/g, "")) : null, text: line });
      }
      // GIFT 2026-12-28: + page, so a tap on the "Gift received" notice opens the Gifts page, only while ENABLE_LIVE_GIFTS is on. BEFORE: without it
      return res.json(Object.assign({ gifts: out, sounds: ex.gift_sounds, now: new Date(nowMs()).toISOString() }, require("./liveGiftClaims").enabled() ? { page: true } : {}));
    } catch (e) { return res.json({ gifts: [], sounds: true }); }
  });
}

module.exports = { CONTEXTS: CONTEXTS, GIFT_TYPES: GIFT_TYPES, USD_MAX: USD_MAX, centsOf: centsOf, money: money, reportText: reportText, mountGiftRoutes: mountGiftRoutes };
