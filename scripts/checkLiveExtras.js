"use strict";
/* ════════════════════════════════════════════════════════════════════════
   checkLiveExtras.js — LX (Dec 19 2026): Share your Live, the Full camera
   zoom, 4,000-character descriptions, the Live title (32) and cover. The
   owner's mock-ups "Share your Live", "Live camera zoom" and "Descriptions,
   Live titles and covers"; migration 227 (227a to 227e, applied by the owner).

   The server's parts run over the P2-3 in-memory database (scripts/_p23Db.js)
   or a plain fake; the page's parts in jsdom (the real bf-live.js, its fetch
   answered here) and in a headless Chromium (the composite's pixels, the
   two-line clamp's real layout, the LIVE grid's tiles). Never the real
   database, never R2 or any upload, never the network, no model, no
   message to anyone: every send is answered by this script.

     S. the server: a Live share names the sender's own Live (lib/liveShare.js
        checkShare), the Inbox card's Live or "ended" (cardsFor), the route's
        order (every message rule still applies, blocked people refused), the
        4,000 descriptions on every post type and on listings (4,001 refused),
        the title 32 (33 refused), the cover (the host's own photo only),
        migration 227's text
     P. Share your Live on the page: the Share button (phone and desktop),
        the sheet (the Live card, people, Send to N, one message per person,
        blocked or refused people counted out), Copy link, Text (sms:),
        Email (mailto:), More only with navigator.share; the Inbox's Live card
        (opens the Live, or "This Live has ended" and nothing to open)
     Z. the zoom: 1x to 5x, the readout and the chip, the camera's own zoom
        when its track has one, the crop when not (or when it refuses), the
        pinch, the double-tap back to 1x, no other tap while pinching
     T. the title and cover on the page: the 32-character box and its counter,
        the cover (the profile photo by default, "Your cover" when chosen, its
        id sent with Go live), the LIVE grid and LIVE NOW show both
     D. the descriptions on the page: the composer's counters ("0 / 4,000",
        amber from 90 percent, red at the limit), the boxes' limits, the feed's
        and the post page's two lines with more and less
     C. Chromium: the composite's pixels change with the zoom (centred), the
        clamp's real two lines and more/less, the LIVE grid's 3:4 tiles

   MUTATE=<name> runs one mutation (in memory); MUTATE=all runs each in its
   own process. Every mutation must make a check fail.
   ════════════════════════════════════════════════════════════════════════ */
const path = require("path");
const H = require("./_p21Harness");
const { memDb } = require("./_p23Db");

const BFLIVE = "scripts/bf-live.js", FEED = "scripts/bf-feed.js", COMPOSER = "scripts/bf-composer.js", POSTPAGE = "scripts/bf-post-page.js", INBOX = "inbox.html", MSGS = "messages.html" /* NAMED (Dec 19 2026, LXB): messages.html read too. BEFORE not read */;
const LIVE = "@lib/live.js", SHARE = "@lib/liveShare.js", POSTS = "@lib/posts.js", SERVER = "@server.js", M227 = "@supabase/migrations/227_live_extras.sql";
const MUTATIONS = {
  // S
  "share-any-live": [[SHARE, "  if (!r.data || r.data.host_id !== senderId) return", "  if (!r.data) return"]],
  "share-bad-id-kept": [[SHARE, "  if (typeof raw !== \"string\" || !UUID_RE.test(raw)) return { status: 400,", "  if (false) return { status: 400,"]],
  "card-ended-as-live": [[SHARE, "state: s.state === \"live\" ? \"live\" : \"ended\",", "state: \"live\","]],
  "card-missing-dropped": [[SHARE, "    if (!s) { m.live = { id: m.live_id, state: \"ended\", title: null, cover_url: null, host: null }; return; }", "    if (!s) return;"]],
  "route-no-share-check": [[SERVER, "    if (!liveShare.ok) return res.status(liveShare.status).json(liveShare.body);", ""]],
  "route-live-id-not-kept": [[SERVER, "if (liveShare.id) messageRow.live_id = liveShare.id;", ""]],
  "thread-no-cards": [[SERVER, "    await require(\"./lib/liveShare\").cardsFor(supabase, threadAnswer.messages);\n", ""]],
  "post-body-2200": [[POSTS, "const BODY_MAX = 4000;", "const BODY_MAX = 2200;"]],
  "post-body-uncapped": [[POSTS, "  if (chars(body) > BODY_MAX) return { status: 400, error: MESSAGES.bodyLong, field: \"body\" };", ""]],
  "listing-cut-2000": [[SERVER, "const LISTING_DESCRIPTION_MAX = 4000;", "const LISTING_DESCRIPTION_MAX = 2000;"]],
  "listing-over-kept": [[SERVER, "  if (Array.from(text).length > LISTING_DESCRIPTION_MAX) return { error:", "  if (false) return { error:"]],
  "listing-edit-cut": [[SERVER, "      const editDescription = listingDescriptionOf(req.body.description);", "      const editDescription = { value: safeText(req.body.description, 2000) };"]],
  // NAMED (Dec 19 2026, LXB): the agent's and the proposals' listing paths cut at 4,000 (S11), messages.html's Live card (P10). BEFORE none
  "agent-publish-2000": [[SERVER, "    const description = safeText(payload.description, LISTING_DESCRIPTION_MAX) || \"\";", "    const description = safeText(payload.description, 2000) || \"\";"]],
  "agent-update-2000": [[SERVER, "      updates.description = safeText(payload.description, LISTING_DESCRIPTION_MAX) || \"\";", "      updates.description = safeText(payload.description, 2000) || \"\";"]],
  "proposal-publish-2000": [[SERVER, "        description: safeText(item.description, LISTING_DESCRIPTION_MAX) || \"\",", "        description: safeText(item.description, 2000) || \"\","]],
  "proposal-update-2000": [[SERVER, "        changes.description = safeText(item.description, LISTING_DESCRIPTION_MAX) || \"\";", "        changes.description = safeText(item.description, 2000) || \"\";"]],
  "msgs-card-not-rendered": [[MSGS, "(m.live ? liveCardHtml(m.live) : '<div class=\"msg-bubble\">'", "(false ? liveCardHtml(m.live) : '<div class=\"msg-bubble\">'"]],
  "msgs-card-ended-opens": [[MSGS, "  if (l.state !== \"live\") return '<div class=\"live-card is-ended\">'", "  if (false) return '<div class=\"live-card is-ended\">'"]],
  "msgs-card-other-link": [[MSGS, "'<a class=\"live-card\" href=\"/home.html?live=' + encodeURIComponent(l.id)", "'<a class=\"live-card\" href=\"/live.html?id=' + encodeURIComponent(l.id)"]],
  "msgs-card-unstyled": [[MSGS, "    .lc-th{position:relative;width:56px;height:74px;", "    .lc-thx{position:relative;width:56px;height:74px;"]],
  "title-80": [[LIVE, "const TITLE_MAX = 32;", "const TITLE_MAX = 80;"]],
  "cover-any-kind": [[LIVE, "r.data.kind !== \"image\") return { error: MESSAGES.cover };", "false) return { error: MESSAGES.cover };"]],
  "cover-anyones": [[LIVE, "select(\"id, user_id, path, kind\").eq(\"id\", mediaId).eq(\"user_id\", userId).maybeSingle();\n  if (r.error) throw r.error;\n  if (!r.data || r.data.user_id !== userId ||",
    "select(\"id, user_id, path, kind\").eq(\"id\", mediaId).maybeSingle();\n  if (r.error) throw r.error;\n  if (!r.data ||"]],
  "cover-not-in-list": [[LIVE, "mine: s2.host_id === ctx.viewer, cover_url: s2.cover_url || null });", "mine: s2.host_id === ctx.viewer });"]],
  // P
  "phone-no-share": [[BFLIVE, "hostTools() + lxShareBtn(), \"cover\");", "hostTools(), \"cover\");"]],
  "desk-no-share": [[BFLIVE, "'<button type=\"button\" class=\"bfdk-hb bflv-xsdk\" data-lv=\"lxshare\">' + ICON.share + '<span>' + TEXT.share + '</span></button>' +", ""]],
  "share-not-wired": [[BFLIVE, "      else if (k === \"lxshare\") lxShare();\n", ""]],
  "self-in-people": [[BFLIVE, "if (p && p.id && p.id !== meId && !seen[p.id])", "if (p && p.id && !seen[p.id])"]],
  "send-no-live-id": [[BFLIVE, "{ receiver_id: id, content: content, live_id: h.id }", "{ receiver_id: id, content: content }"]],
  "send-one-for-all": [[BFLIVE, "    ids.forEach(function (id) {\n      chain = chain.then(function () {", "    ids.slice(0, 1).forEach(function (id) {\n      chain = chain.then(function () {"]],
  "refused-counted-sent": [[BFLIVE, "then(function (r) { if (r.ok) ok++; else if (!firstErr)", "then(function (r) { ok++; if (!r.ok && !firstErr)"]],
  "sms-no-link": [[BFLIVE, "\"sms:?&body=\" + encodeURIComponent(line + \" \" + url)", "\"sms:?&body=\" + encodeURIComponent(line)"]],
  "mail-no-subject": [[BFLIVE, "\"mailto:?subject=\" + encodeURIComponent(line) + \"&body=\"", "\"mailto:?body=\""]],
  "more-always": [[BFLIVE, "(typeof navigator.share === \"function\" ? '<button type=\"button\" class=\"bflv-xsoo\" id=\"bflvXsMore\"", "(true ? '<button type=\"button\" class=\"bflv-xsoo\" id=\"bflvXsMore\""]],
  "copy-wrong-link": [[BFLIVE, "navigator.clipboard.writeText(url).then(function () { if (m) m.textContent = TEXT.lxCopied; }", "navigator.clipboard.writeText(location.href).then(function () { if (m) m.textContent = TEXT.lxCopied; }"]],
  "card-ended-opens": [[INBOX, "  if (l.state !== \"live\") return '<div class=\"live-card is-ended\">'", "  if (false) return '<div class=\"live-card is-ended\">'"]],
  "card-not-rendered": [[INBOX, "    if (m.live) return '<div class=\"msg'", "    if (false) return '<div class=\"msg'"]],
  // Z
  "zoom-max-3": [[BFLIVE, "  var FZ_MAX = 5, FZ_SHOW_MS = 700,", "  var FZ_MAX = 3, FZ_SHOW_MS = 700,"]],
  "zoom-no-hw": [[BFLIVE, "    var c = h.fzNoHw ? null : fzCaps(h), hw = 1;", "    var c = null, hw = 1;"]],
  "zoom-hw-past-max": [[BFLIVE, "hw = Math.min(k, c.max / c.min);", "hw = k;"]],
  "zoom-refused-stuck": [[BFLIVE, "      if (h.fz) { h.fz.hw = 1; h.fz.crop = h.fz.k; h.fz.real = false; }", ""]],
  "zoom-no-readout": [[BFLIVE, "if (show) { x.hidden = false; void x.offsetWidth; x.classList.add(\"is-on\");", "if (false) { x.hidden = false; void x.offsetWidth; x.classList.add(\"is-on\");"]],
  "zoom-no-chip": [[BFLIVE, "c.hidden = k < 1.05; }", "c.hidden = true; }"]],
  "zoom-no-double-tap": [[BFLIVE, "if (S.host && S.host.fz && S.host.fz.k > 1) fzSet(1, true);", "if (false) fzSet(1, true);"]],
  "zoom-taps-leak": [[BFLIVE, "if (S.fzPinch || (S.fzEnd && performance.now() - S.fzEnd < FZ_GUARD_MS)) { e.stopPropagation(); e.preventDefault(); }", "if (false) { e.stopPropagation(); e.preventDefault(); }"]],
  "zoom-not-composited": [[BFLIVE, "if (this.fz && this.fz.crop > 1) coverZoom(g, v, vw, vh, [0, 0, W, H], this.fz.crop); else cover(", "if (false) coverZoom(g, v, vw, vh, [0, 0, W, H], this.fz.crop); else cover("]],
  "zoom-off-centre": [[BFLIVE, "Math.max(1, k), cw = r[2] / s, ch = r[3] / s;\n    g.drawImage(src, (sw - cw) / 2, (sh - ch) / 2, cw, ch,", "Math.max(1, k), cw = r[2] / s, ch = r[3] / s;\n    g.drawImage(src, 0, 0, cw, ch,"]],
  "zoom-any-touch": [[BFLIVE, "      if (!fzOn() || !mine(e)) return;", "      if (!fzOn()) return;"]],
  // T
  "page-title-80": [[BFLIVE, "  var LX_TITLE_MAX = 32;", "  var LX_TITLE_MAX = 80;"]],
  "title-counter-stuck": [[BFLIVE, "      var k = Array.from(t.value).length; ct.textContent = lxCount(k);", "      var k = Array.from(t.value).length; ct.textContent = lxCount(0);"]],
  "cover-not-sent": [[BFLIVE, "    if (cover) body.cover_media_id = cover;\n", ""]],
  "cover-label-stuck": [[BFLIVE, "(c ? TEXT.lxYourCover : TEXT.lxProfilePhoto)", "TEXT.lxProfilePhoto"]],
  "cover-no-camera": [[BFLIVE, " capture=\"environment\" hidden>", " hidden>"]],
  "tile-no-cover": [[BFLIVE, "    return /^https:\\/\\//.test(c || \"\") ? c : /^https:\\/\\//.test(a || \"\") ? a : null;", "    return /^https:\\/\\//.test(a || \"\") ? a : null;"]],
  "tile-no-title": [[BFLIVE, "'<span class=\"bflv-tmeta\"><b>' + esc(lxTitleOf(s)) + '</b>", "'<span class=\"bflv-tmeta\"><b>' + esc((s.host || {}).name || \"\") + '</b>"]],
  "tile-not-3-4": [[BFLIVE, ".bflv-tile{position:relative;aspect-ratio:3/4;", ".bflv-tile{position:relative;aspect-ratio:1/1;"]],
  // D
  "composer-200-over": [[COMPOSER, "'<textarea id=\"bfcText\" class=\"bfc-text\" maxlength=\"' + BODY_MAX + '\"", "'<textarea id=\"bfcText\" class=\"bfc-text\" maxlength=\"' + (BODY_MAX + 200) + '\""]],
  "composer-no-warn": [[COMPOSER, "    el.classList.toggle(\"is-warn\", k >= max * 0.9 && k < max);", "    el.classList.toggle(\"is-warn\", false);"]],
  "composer-plain-count": [[COMPOSER, "  function countText(k, max) { return Number(k).toLocaleString(\"en-US\") + \" / \" + Number(max).toLocaleString(\"en-US\"); }", "  function countText(k, max) { return k + \" / \" + max; }"]],
  "listing-desc-2000": [[COMPOSER, "  var LDESC_MAX = 4000;", "  var LDESC_MAX = 2000;"]],
  "feed-no-clamp": [[FEED, "'<p class=\"bfp-text bfp-clamp\">' + esc(p.body) + '</p>' + MORE_BTN", "'<p class=\"bfp-text\">' + esc(p.body) + '</p>'"]],
  "more-tap-leaks": [[FEED, "      e.preventDefault(); e.stopPropagation();\n      var open = t.classList.toggle(\"is-open\");", "      e.preventDefault();\n      var open = t.classList.toggle(\"is-open\");"]],
  "more-no-less": [[FEED, "      b.textContent = open ? \"less\" : \"more\";", "      b.textContent = \"more\";"]],
  "clamp-3-lines": [[FEED, "\".bfp-text.bfp-clamp{display:-webkit-box;-webkit-line-clamp:2;", "\".bfp-text.bfp-clamp{display:-webkit-box;-webkit-line-clamp:3;"]],
  "post-page-no-clamp": [[POSTPAGE, "    ppBody.classList.add(\"pp-clamp\");\n", ""]]
};
const T = H.setup(__filename, MUTATIONS, [BFLIVE, FEED, COMPOSER, POSTPAGE, INBOX, MSGS, LIVE, SHARE, POSTS, SERVER, M227]);
const { check, finish, J, has } = T;
const L = T.libRequire("./lib/live");
const XS = T.libRequire("./lib/liveShare");
const P = T.libRequire("./lib/posts");

function u(n) { return "00000000-0000-4000-8000-" + String(n).padStart(12, "0"); }
const HOST = u(1), A = u(10), B = u(11), C = u(12), OTHER = u(2);
const S1 = u(501), S2 = u(502), GONE = u(599), MEDIA = u(701), MEDIA_V = u(702), MEDIA_THEIRS = u(703);
const T0 = "2026-12-19T12:00:00.000Z";
const NAMES = { [HOST]: "Earth Rose", [A]: "Maya Clay", [B]: "Darnell King", [C]: "Luna Sweets", [OTHER]: "Black Sun Circle" };
const SUPA = "https://proj.supabase.co";
const ENV = { LIVE_ENABLED: "true", SUPABASE_URL: SUPA, R2_ACCOUNT_ID: "acct123", R2_ACCESS_KEY_ID: "AKIDLIVE", R2_SECRET_ACCESS_KEY: "secretLIVE", R2_LIVE_BUCKET: "bizforce-live" };

function world() {
  const people = Object.keys(NAMES);
  const db = memDb({
    users: people.map(id => ({ id, email: "x" + id.slice(-3) + "@example.com", email_verified_at: T0, created_at: "2026-01-01T00:00:00.000Z" })),
    bf_profiles: people.map((id, i) => ({ user_id: id, username: "m" + i, display_name: NAMES[id], avatar_url: id === HOST ? "https://cdn.test/earth.png" : null })),
    profiles: [], follows: [], member_blocks: [], member_mutes: [], moderation_queue: [], content_reports: [], notifications: [],
    member_media: [{ id: MEDIA, user_id: HOST, path: HOST + "/cover-1.webp", kind: "image" }, { id: MEDIA_V, user_id: HOST, path: HOST + "/clip.mp4", kind: "video" },
      { id: MEDIA_THEIRS, user_id: OTHER, path: OTHER + "/x.webp", kind: "image" }],
    live_streams: [{ id: S2, host_id: OTHER, title: "Throwing bowls", audience: "public", state: "live", piece_ms: 1000, started_at: T0, t0: T0, heartbeat_at: T0,
      next_seq: 10, last_seq: null, ended_at: null, ended_by: null, peak_viewers: 0, pieces_deleted_at: null, cover_url: null }],
    live_watch: [], live_usage: [], live_comments: [], live_comment_mutes: [], live_tips: []
  }, { now: () => new Date(W.clock).toISOString() });
  const W = { db, clock: Date.parse(T0) };
  db.client.rpc = async function (name) {
    if (name === "live_usage_add") return { data: [{ class_a: 0, class_b: 0 }], error: null };
    return { data: null, error: { code: "PGRST202", message: "Could not find the function public." + name } };
  };
  W.deps = { sb: db.client, now: () => new Date(W.clock).toISOString(), env: Object.assign({}, ENV), claims: () => null,
    ownerPublic: async () => true, tierOf: async () => "member", isTest: async () => false, banned: async () => false, membersPanel: () => ({ panel: true }),
    alerts: { raise: async () => ({ sent: true }) }, fetch: async () => ({ status: 204, ok: true }) };
  return W;
}

(async function main() {
  const B_ = T.FILES[BFLIVE], SV = T.FILES[SERVER] || "", M = T.FILES[M227] || "";

  /* ── S ── */
  console.log("\n══ S. the server ══");
  {
    const W = world();
    const st = await L.start(W.deps, HOST, { title: "Glazing night", audience: "public", cover_media_id: MEDIA });
    const sid = st.body && st.body.id;
    const mine = await XS.checkShare(W.deps.sb, HOST, sid), theirs = await XS.checkShare(W.deps.sb, HOST, S2), asked = [], junk = await XS.checkShare({ from: tb => { asked.push(tb); return W.deps.sb.from(tb); } }, HOST, "not-a-uuid"),
      none = await XS.checkShare(W.deps.sb, HOST, undefined), missing = await XS.checkShare(W.deps.sb, HOST, GONE);
    check("S1. a Live share names the sender's own Live: their own is kept, another's, a made-up id or a Live that is not there is a 400 (live_not_yours); no live_id is an ordinary message",
      mine.ok === true && mine.id === sid && theirs.status === 400 && theirs.body.reason === "live_not_yours" && junk.status === 400 && asked.length === 0 && missing.status === 400 && none.ok === true && none.id === null,
      J([mine, theirs, junk, none, missing]));
    W.db.t.live_streams.push({ id: u(503), host_id: OTHER, title: "Over", audience: "public", state: "ended", started_at: T0, cover_url: null });
    const msgs = [{ id: "m1", live_id: sid }, { id: "m2", live_id: u(503) }, { id: "m3", live_id: GONE }, { id: "m4", content: "hi" }];
    await XS.cardsFor(W.deps.sb, msgs);
    check("S2. the Inbox's Live card: a Live on now is \"live\" with its title, cover and host; an ended one and one that is gone are \"ended\"; a plain message is unchanged",
      msgs[0].live && msgs[0].live.state === "live" && msgs[0].live.title === "Glazing night" && /^https:\/\//.test(msgs[0].live.cover_url || "") && msgs[0].live.host.name === "Earth Rose" &&
      (msgs[1].live || {}).state === "ended" && (msgs[2].live || {}).state === "ended" && (msgs[2].live || {}).host === null && !("live" in msgs[3]), J(msgs));
    // the route: every message rule first (the receiver, blocked either way, messages off), then the share; live_id kept only when given
    const route = SV.slice(SV.indexOf("app.post(\"/api/messages\", requireAuth,"), SV.indexOf("app.post(\"/api/messages\", requireAuth,") + 12000);
    const at = x => route.indexOf(x);
    check("S3. POST /api/messages: the same checks per person (the receiver, blocked either way: 404 not_available, messages off) come before the share's own check; live_id is written only when it names the sender's Live",
      at("blockedEitherWay(supabase, req.user.id, receiverId)") > 0 && at("messagesOffRefusal(") > at("blockedEitherWay(") && at("require(\"./lib/liveShare\").checkShare(supabase, req.user.id, req.body.live_id)") > at("messagesOffRefusal(") &&
      has(route, "    if (!liveShare.ok) return res.status(liveShare.status).json(liveShare.body);") && has(route, "if (liveShare.id) messageRow.live_id = liveShare.id;") && at(".insert(messageRow)") > at("messageRow.live_id"));
    const thread = SV.slice(SV.indexOf("app.get(\"/api/messages/:userId\""), SV.indexOf("app.get(\"/api/messages/:userId\"") + 6000);
    check("S4. GET /api/messages/:userId gives each shared Live its card (cardsFor) before answering", /cardsFor\(supabase, threadAnswer\.messages\);[\s\S]*res\.json\(threadAnswer\)/.test(thread) || (has(thread, "cardsFor(supabase, threadAnswer.messages);") && thread.indexOf("cardsFor(") < thread.lastIndexOf("res.json(")));
    // descriptions: every post type, edit, listings
    const wi = b => Object.assign({ intent: "share", category: "art" }, b);
    const pid = n => "aaaaaaaa-0000-4000-8000-" + String(n).padStart(12, "0");
    const four = "a".repeat(3999) + String.fromCodePoint(0x20000), five = "b".repeat(4001);
    const kinds = [{ kind: "text" }, { kind: "photo", media: [{ media_id: pid(1) }] }, { kind: "video", video_link: "https://youtu.be/dQw4w9WgXcQ" }, { kind: "text", intent: "offer" }, { kind: "text", intent: "need" }];
    const res = kinds.map(k => [P.validateNew(wi(Object.assign({ body: four }, k))).error || null, P.validateNew(wi(Object.assign({ body: five }, k))).error || null]);
    check("S5. every post type (text, photo, video, offer, need) takes a 4,000-character description (counted as characters) and refuses 4,001",
      res.every(r => r[0] === null && r[1] === P.MESSAGES.bodyLong) && P.BODY_MAX === 4000 && /if \(chars\(text\) > BODY_MAX\) return fail\(400, MESSAGES\.bodyLong/.test(T.FILES[POSTS]), J(res));
    const lift = SV.slice(SV.indexOf("const LISTING_DESCRIPTION_MAX = "), SV.indexOf("app.post(\"/api/marketplace/listings\""));
    const LD = new Function(lift + "\nreturn listingDescriptionOf;")();
    const l4 = LD("c".repeat(4000)), l5 = LD("c".repeat(4001)), l0 = LD(undefined), lt = LD("  hi  ");
    const put = SV.slice(SV.indexOf("app.put(\"/api/marketplace/listings/:id\""), SV.indexOf("app.put(\"/api/marketplace/listings/:id\"") + 9000);
    const post = SV.slice(SV.indexOf("app.post(\"/api/marketplace/listings\""), SV.indexOf("app.post(\"/api/marketplace/listings\"") + 3000);
    check("S6. a listing's description (Offer, product, service) takes 4,000 characters and refuses 4,001 (400, field description, nothing saved) when made and when edited",
      l4.value && l4.value.length === 4000 && l5.error && l5.field === "description" && l0.value === null && lt.value === "hi" &&
      has(post, "const createDescription = listingDescriptionOf(req.body.description);") && has(post, "if (createDescription.error) return res.status(400)") &&
      has(put, "const editDescription = listingDescriptionOf(req.body.description);") && has(put, "if (editDescription.error) return res.status(400)"), J([l4.error, l5, l0, lt]));
    const t32 = L.validateStart({ title: "t".repeat(32) }), t33 = L.validateStart({ title: "t".repeat(33) });
    check("S7. a new Live's title is at most 32 characters (33 refused, field title)", !t32.error && t33.error && t33.field === "title", J([t32, t33]));
    const own = await L.coverUrl(W.deps, HOST, MEDIA), vid = await L.coverUrl(W.deps, HOST, MEDIA_V), their = await L.coverUrl(W.deps, HOST, MEDIA_THEIRS), nul = await L.coverUrl(W.deps, HOST, null);
    const bad = await L.start(world().deps, HOST, { title: "x", cover_media_id: MEDIA_THEIRS });
    check("S8. the cover is one of the host's own photos (an https address); a video, someone else's photo or a made-up id is refused (400, field cover_media_id); none is the profile photo",
      own.url === SUPA + "/storage/v1/object/public/" + HOST + "/cover-1.webp" || (/^https:\/\//.test(own.url || "") && own.url.indexOf(HOST + "/cover-1.webp") !== -1) &&
      vid.error === L.MESSAGES.cover && their.error === L.MESSAGES.cover && nul.url === null && bad.status === 400 && bad.body.field === "cover_media_id", J([own, vid, their, nul, bad.status, bad.body]));
    const row = W.db.t.live_streams.find(s => s.id === sid);
    Object.assign(row, { next_seq: 10, heartbeat_at: T0, t0: T0 });   // its first pieces arrived, as S2's did
    const list = await L.liveNow(W.deps, A), mineList = await L.liveNow(W.deps, HOST);
    const got = (list.body.streams || []).find(s => s.id === sid);
    check("S9. the cover is kept on the Live (live_streams.cover_url) and answered by Go live, the LIVE list (cover and title) and its viewer (me: name and photo)",
      st.status === 201 && st.body.cover_url === row.cover_url && /^https:\/\//.test(row.cover_url) && st.body.title === "Glazing night" && got && got.cover_url === row.cover_url && got.title === "Glazing night" &&
      mineList.body.me && mineList.body.me.id === HOST && mineList.body.me.name === "Earth Rose" && mineList.body.me.avatar_url === "https://cdn.test/earth.png", J([st.status, st.body.title, st.body.cover_url, row && row.cover_url, got, mineList.body.me]));
    const parts = (M.match(/-- ── 227[a-e] ──/g) || []).map(p => p.slice(6, 10));
    check("S10. migration 227: the title 1 to 32 (NOT VALID, old Lives keep theirs), cover_url https, posts.body and a listing's description under 4,001, messages.live_id; 227e only reads",
      J(parts) === J(["227a", "227b", "227c", "227d", "227e"]) && /char_length\(title\) BETWEEN 1 AND 32\)\s*NOT VALID/.test(M) && /cover_url LIKE 'https:\/\/%'/.test(M) &&
      /char_length\(body\) < 4001/.test(M) && /char_length\(description\) < 4001/.test(M) && /ADD COLUMN IF NOT EXISTS live_id uuid REFERENCES public\.live_streams\(id\) ON DELETE SET NULL/.test(M) &&
      !/\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b/.test(M.slice(M.indexOf("-- ── 227e ──")).split("\n").filter(l => !/^\s*--/.test(l)).join("\n").replace(/'[^']*'/g, "''")), J(parts));
    // NAMED (Dec 19 2026, LXB): the agent's listing paths (publish_listing and update_listing proposals carried out) and the proposals the
    // agent's answer is read into (a new listing, a change to one) cut a description where a member's listing refuses: 4,000. Each path's own
    // expression is run on a 4,500-character description with server.js's safeText and LISTING_DESCRIPTION_MAX. BEFORE none
    const svFn = SV.slice(SV.indexOf("function safeText(value, maxLength) {"), SV.indexOf("\n}\n", SV.indexOf("function safeText(value, maxLength) {")) + 2);
    const ldMax = (/const LISTING_DESCRIPTION_MAX = (\d+);/.exec(SV) || [])[1];
    const pathAt = (start, len) => { const i = SV.indexOf(start); if (i < 0) return null; const m = /(safeText\((payload|item)\.description, ([A-Za-z_0-9]+)\)) \|\| ""/.exec(SV.slice(i, i + len)); return m ? m[1] : null; };   // the code, never a BEFORE note
    const exprs = [["publish_listing", pathAt("  publish_listing: async function (proposal) {", 6000)], ["update_listing", pathAt("  update_listing: async function (proposal) {", 6000)],
      ["proposal new", pathAt("        kind: \"publish_listing\",\n        title,", 400)], ["proposal change", pathAt("    if (kind === \"update_listing\") {", 1500)]];
    const long = "d".repeat(4500);
    const cutTo = exprs.map(([n, e]) => { try { return [n, e, new Function("payload", "item", svFn + "\nconst LISTING_DESCRIPTION_MAX = " + ldMax + ";\nreturn " + e + ";")({ description: long }, { description: long }).length]; } catch (x) { return [n, e, String(x.message)]; } });
    check("S11. an agent-written listing (publish_listing, update_listing, and the proposals for a new listing or a change) keeps a description up to 4,000 characters, as a member's listing does (BEFORE 2,000)",
      ldMax === "4000" && cutTo.length === 4 && cutTo.every(c => c[2] === 4000), J(cutTo));
  }

  /* ── the page in jsdom ── */
  const { JSDOM, VirtualConsole } = require("jsdom");
  const settle = async n => { for (let i = 0; i < (n || 12); i++) await new Promise(r => setTimeout(r, 0)); };
  const wait = ms => new Promise(r => setTimeout(r, ms));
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
      o = o || {}; w.calls.push([o.method || "GET", String(url).replace("https://api.test", ""), typeof o.body === "string" ? JSON.parse(o.body) : (o.body ? "form" : null)]);
      const p = Promise.resolve(fetcher(String(url).replace("https://api.test", ""), o, w)).then(a => ({ ok: a.status < 300, status: a.status, json: async () => a.body || {}, text: async () => "" }));
      p.catch(() => {}); return p;
    };
    w.MediaSource = function () {}; w.MediaSource.isTypeSupported = () => true;
    w.HTMLMediaElement.prototype.play = function () { return Promise.resolve(); };
    w.HTMLCanvasElement.prototype.getContext = function () { return { drawImage() {}, fillRect() {}, clearRect() {} }; };
    Object.defineProperty(w, "innerWidth", { value: 390, configurable: true }); Object.defineProperty(w, "innerHeight", { value: 844, configurable: true });
    w.visualViewport = { height: 844, width: 390, offsetTop: 0, addEventListener() {} };
    if (before) before(w);
    w.eval(B_);
    return { d, w, errors };
  }
  const ME = { id: HOST, name: "Earth Rose", avatar_url: "https://cdn.test/earth.png" };
  const answers = refuse => (url, o) => {
    if (url === "/api/inbox/conversations") return { status: 200, body: { conversations: [{ other_id: A, person: { name: "Maya Clay", avatar_url: null } }, { other_id: B, person: { name: "Darnell King" } }] } };
    if (url === "/api/follows/" + HOST + "/followers") return { status: 200, body: { people: [{ user_id: B, name: "Darnell King" }, { user_id: C, name: "Luna Sweets" }, { user_id: HOST, name: "Earth Rose" }] } };
    if (/^\/api\/search\?scope=people&q=/.test(url)) return { status: 200, body: { items: [{ user_id: OTHER, name: "Black Sun Circle" }, { user_id: HOST, name: "Earth Rose", mine: true }] } };
    if (url === "/api/messages" && o.method === "POST") { const b = JSON.parse(o.body); return (refuse || []).indexOf(b.receiver_id) !== -1 ? { status: 404, body: { error: "This member is not available.", reason: "not_available" } } : { status: 201, body: { id: "msg" } }; }
    return { status: 200, body: {} };
  };
  function hostOn(w, extra) {
    const S = w.BFLive.state();
    S.now = { me: ME, streams: [] };
    S.root = w.document.createElement("div"); S.root.id = "bflv"; w.document.body.appendChild(S.root);
    S.root.innerHTML = '<div class="bflv-stage" id="bflvStage"><video></video><span id="lxInStage">a box on the picture</span></div>' + w.BFLive.lxZoomHtml() + w.BFLive.lxShareBtn() + '<button id="lxOther" data-lvc="c1">a comment</button><p id="bflvRefused" hidden></p>';
    S.cm = { id: S1, host: true, refused: "" };   // the host's comment layer, where a sent note shows (cmRefused)
    S.host = Object.assign({ live: true, id: S1, wide: false, info: { title: "Glazing night", cover_url: "https://cdn.test/cover.webp" }, lay: { cam: "full" }, o: {} }, extra || {});
    return S;
  }

  /* ── P ── */
  console.log("\n══ P. Share your Live ══");
  {
    const phone = B_.slice(B_.indexOf("  function startLive() {"), B_.indexOf("  function startLive() {") + 9000);
    const desk = B_.slice(B_.indexOf("'<div class=\"bfdk-hbar\">"), B_.indexOf("'<div class=\"bfdk-hbar\">") + 1500);
    const css = B_.slice(B_.indexOf("var CSS = ["), B_.indexOf("].join(\"\\n\");", B_.indexOf("var CSS = [")));
    check("P1. the Share button: on a phone in the bottom row left of Tools (gradient ring, \"Share\" under it, hidden while Tools is open; the top bar untouched); on desktop in the host's bar before Pin product; both open the sheet",
      has(phone, "hostTools() + lxShareBtn(), \"cover\");") && !/gPill\(\) \+ lxShareBtn\(\)/.test(phone) && has(css, "\".bflv-xsw{position:absolute;right:76px;bottom:calc(30px + env(safe-area-inset-bottom, 0px));") &&
      has(css, "\"#bflv.tools-open .bflv-xsw{display:none}\"") && /linear-gradient\(90deg,var\(--bf-accent-a, #22D3EE\),#4F7BFF,#7C5CFF\) border-box/.test(css.slice(css.indexOf("\".bflv-xsbtn{"), css.indexOf("\".bflv-xsbtn{") + 500)) &&
      desk.indexOf("data-lv=\"lxshare\"") !== -1 && desk.indexOf("data-lv=\"lxshare\"") < desk.indexOf("data-lv=\"product\"") && has(B_, "      else if (k === \"lxshare\") lxShare();\n"));
    const { w, errors } = dom(answers([C]));
    const S = hostOn(w);
    w.document.getElementById("bflvXsBtn").click(); await settle(30);
    const s = w.document.querySelector(".bflv-sheet.bflv-xs");
    const ppl = s ? Array.from(s.querySelectorAll("[data-lxp]")).map(b => b.getAttribute("data-lxp")) : [];
    const card = s && s.querySelector(".bflv-xscard");
    check("P2. the sheet (SHARE YOUR LIVE): the Live card (cover, LIVE, \"Earth Rose is live\", the title, Tap to watch), recent chats then followers, each once, never yourself",
      !!s && s.querySelector(".bflv-xsh").textContent === "Share your Live" && card && card.querySelector("img").getAttribute("src") === "https://cdn.test/cover.webp" && /Earth Rose is live/.test(card.textContent) &&
      /Glazing night\. Tap to watch\./.test(card.textContent) && J(ppl) === J([A, B, C]) && errors.length === 0, J([ppl, card && card.textContent, errors]));
    const url = "https://bizforceai.net/home.html?live=" + S1, line = "Earth Rose is live: Glazing night";
    try {
    const sms = s && s.querySelector("#bflvXsSms"), mail = s && s.querySelector("#bflvXsMail");
    check("P3. Text and Email: sms:?&body=<line and the link>, mailto:?subject=<line>&body=<line, a new line, the link>; the link opens the Live (home.html?live=<id>)",
      sms && sms.getAttribute("href") === "sms:?&body=" + encodeURIComponent(line + " " + url) && mail && mail.getAttribute("href") === "mailto:?subject=" + encodeURIComponent(line) + "&body=" + encodeURIComponent(line + "\n" + url),
      J([sms && sms.getAttribute("href"), mail && mail.getAttribute("href")]));
    check("P4. More is hidden where the phone has no share menu (no navigator.share)", s && !s.querySelector("#bflvXsMore") && w.BFLive.lxMore() === "none");
    const send = s.querySelector("#bflvXsSend"), before = send.disabled;
    s.querySelector('[data-lxp="' + A + '"]').click(); s.querySelector('[data-lxp="' + C + '"]').click(); await settle();
    const label = send.textContent;
    w.calls.length = 0;
    send.click(); await settle(40);
    const posts = w.calls.filter(c => c[0] === "POST" && c[1] === "/api/messages");
    const toast = w.document.getElementById("bflvRefused").textContent;
    check("P5. Send: off until someone is chosen, \"Send to 2 people\"; one message each (POST /api/messages: receiver_id, the line and the link, live_id); one refused (blocked or not taking messages) is counted out: \"Sent to 1 of 2\"",
      before === true && label === "Send to 2 people" && posts.length === 2 && J(posts.map(p => p[2].receiver_id)) === J([A, C]) &&
      posts.every(p => p[2].live_id === S1 && p[2].content === line + "\n" + url) && /Sent to 1 of 2\./.test(toast) && !w.document.querySelector(".bflv-sheet.bflv-xs"), J([toast.slice(0, 200), !!w.document.querySelector(".bflv-sheet.bflv-xs"), before, label, posts.length, !!S.cm, !!w.document.getElementById("bflvRefused"), errors]));
    // everyone refused: the sheet stays with the reason
    w.document.getElementById("bflvXsBtn").click(); await settle(30);
    const s2 = w.document.querySelector(".bflv-sheet.bflv-xs");
    s2.querySelector('[data-lxp="' + C + '"]').click(); s2.querySelector("#bflvXsSend").click(); await settle(30);
    check("P6. blocked people: the people shown never include anyone blocked (the Inbox, followers and search leave them out), and a send to one is refused by the server and never counted as sent",
      !!w.document.querySelector(".bflv-sheet.bflv-xs") && /This member is not available\.|can't get messages/.test(s2.querySelector("#bflvXsMsg").textContent) &&
      /filter\(function \(c\) \{ return !blockedSet\.has\(c\.other_id\); \}\)/.test(SV) && /!ctx\.blocked\.has\(f\[theirCol\]\)/.test(T.FILES[POSTS]), s2.querySelector("#bflvXsMsg").textContent);
    const found = await w.BFLive.lxFind("bl"); await settle();
    check("P7. Search people: two letters or more ask GET /api/search (people), never yourself", J((found || []).map(p => p.id)) === J([OTHER]) && w.calls.some(c => c[1] === "/api/search?scope=people&q=bl"), J(found));
    let copied = null;
    const { w: w2 } = dom(answers([]), ww => { ww.navigator.clipboard = { writeText: t => { copied = t; return Promise.resolve(); } }; ww.navigator.share = o => { ww.shared = o; return Promise.resolve(); }; });
    hostOn(w2); w2.document.getElementById("bflvXsBtn").click(); await settle(30);
    const s3 = w2.document.querySelector(".bflv-sheet.bflv-xs");
    const cp = w2.BFLive.lxCopy(); await settle();
    const more = s3.querySelector("#bflvXsMore"); w2.BFLive.lxMore();
    check("P8. Copy link puts the Live's link on the clipboard (\"Link copied\"); More shows where navigator.share exists and hands it the line and the link",
      cp === "copy" && copied === url && s3.querySelector("#bflvXsMsg").textContent === "Link copied" && !!more && w2.shared && w2.shared.url === url && w2.shared.text === line, J([cp, copied, w2.shared]));
    } catch (e) { check("P. the sheet's steps complete (the sheet opened, its people, Send, Copy link, More)", false, String(e && e.message)); }
    // the Inbox's card
    const IX = T.FILES[INBOX];
    const esc = IX.slice(IX.indexOf("function escapeHtml(str) {"), IX.indexOf("\n}\n", IX.indexOf("function escapeHtml(str) {")) + 2);
    const lc = IX.slice(IX.indexOf("function liveCardHtml(l) {"), IX.indexOf("\n}\n", IX.indexOf("function liveCardHtml(l) {")) + 2);
    const card2 = new Function(esc + lc + "\nreturn liveCardHtml;")();
    const on = card2({ id: S1, state: "live", title: "Glazing night", cover_url: "https://cdn.test/cover.webp", host: { name: "Earth Rose" } });
    const off = card2({ id: S1, state: "ended", title: "Glazing night", cover_url: null, host: { name: "Earth Rose" } });
    const render = IX.slice(IX.indexOf("    var mine = m.sender_id === me;"), IX.indexOf("    var mine = m.sender_id === me;") + 600);
    check("P9. the Inbox's Live card: on now, a link to the Live (/home.html?live=<id>) with the cover, LIVE, \"Earth Rose is live\" and \"Glazing night. Tap to watch.\"; ended, \"This Live has ended\" and nothing to open",
      /^<a class="live-card" href="\/home\.html\?live=00000000-0000-4000-8000-000000000501">/.test(on) && /<img src="https:\/\/cdn\.test\/cover\.webp"/.test(on) && /LIVE/.test(on) && /Earth Rose is live/.test(on) && /Glazing night\. Tap to watch\./.test(on) &&
      /^<div class="live-card is-ended">/.test(off) && /This Live has ended/.test(off) && !/<a |href=/.test(off) && has(render, "    if (m.live) return '<div class=\"msg'") && has(render, "liveCardHtml(m.live)"), J([on, off]));
    // NAMED (Dec 19 2026, LXB): messages.html draws the same card: its liveCardHtml is inbox.html's, character for character, and run with its
    // own escapeHtml it gives the same cards; its .live-card and .lc- rules are inbox.html's; a message with m.live is its card. BEFORE none
    const MX = T.FILES[MSGS] || "";
    const lcM = MX.slice(MX.indexOf("function liveCardHtml(l) {"), MX.indexOf("\n}\n", MX.indexOf("function liveCardHtml(l) {")) + 2);
    const escM = MX.slice(MX.indexOf("function escapeHtml(str) {"), MX.indexOf("\n}\n", MX.indexOf("function escapeHtml(str) {")) + 2);
    let onM = null, offM = null;
    try { const cardM = new Function(escM + lcM + "\nreturn liveCardHtml;")(); onM = cardM({ id: S1, state: "live", title: "Glazing night", cover_url: "https://cdn.test/cover.webp", host: { name: "Earth Rose" } });
      offM = cardM({ id: S1, state: "ended", title: "Glazing night", cover_url: null, host: { name: "Earth Rose" } }); } catch (e) { onM = String(e.message); }
    const cssOf = s => s.split("\n").map(l => l.trim()).filter(l => /^(a\.live-card|\.live-card|\.lc-)/.test(l));
    const renderM = MX.slice(MX.indexOf("function renderThread() {"), MX.indexOf("function renderThread() {") + 1500);
    check("P10. messages.html draws a shared Live as the Inbox's card: the same liveCardHtml and rules; on now a link to the Live, ended \"This Live has ended\" with nothing to open; a message with m.live is its card",
      lcM.length > 200 && lcM === lc && onM === on && offM === off && cssOf(MX).length === 9 && J(cssOf(MX)) === J(cssOf(IX)) &&
      has(renderM, "(m.live ? liveCardHtml(m.live) : '<div class=\"msg-bubble\">' + escapeHtml(m.content) + '</div>')"), J([lcM === lc, onM === on, offM === off, cssOf(MX).length, J(cssOf(MX)) === J(cssOf(IX))]));
  }

  /* ── Z ── */
  console.log("\n══ Z. the Full camera's zoom ══");
  {
    const track = (zoom, refuse) => { const t = { calls: [], getCapabilities: () => (zoom ? { zoom } : {}), applyConstraints: c => { t.calls.push(c); return refuse ? Promise.reject(new Error("no")) : Promise.resolve(); } }; return t; };
    const run = async (tr, k) => { const { w } = dom(answers([])); const S = hostOn(w, { stream: { getVideoTracks: () => [tr] } }); const got = w.BFLive.fzSet(k, true); await settle(); return { w, S, got }; };
    const hw = track({ min: 1, max: 2 }), a = await run(hw, 2.4);
    const zx = a.w.document.getElementById("bflvZx"), zc = a.w.document.getElementById("bflvZc");
    check("Z1. 2.4x on a camera that zooms to 2x: the camera's own 2x (applyConstraints zoom 2) and the rest (1.2x) a crop; the readout 2.4x shows, the chip reads 2.4x",
      a.got === 2.4 && J(hw.calls) === J([{ advanced: [{ zoom: 2 }] }]) && J(a.S.host.fz) === J({ k: 2.4, hw: 2, crop: 1.2, real: true }) && !zx.hidden && zx.classList.contains("is-on") && zx.textContent === "2.4x" && !zc.hidden && zc.textContent === "2.4x",
      J([a.S.host.fz, hw.calls, zx.outerHTML, zc.outerHTML]));
    const none = track(null), b = await run(none, 2.4), ref = track({ min: 1, max: 4 }, true), c = await run(ref, 3);
    await settle(20);
    check("Z2. a camera without zoom: the whole 2.4x is the crop, the camera is never asked; a camera that refuses falls back to the crop (3x crop)",
      none.calls.length === 0 && J(b.S.host.fz) === J({ k: 2.4, hw: 1, crop: 2.4, real: false }) && ref.calls.length === 1 && c.S.host.fz.crop === 3 && c.S.host.fz.hw === 1 && c.S.host.fzNoHw === true, J([b.S.host.fz, c.S.host.fz]));
    const hi = b.w.BFLive.fzSet(9, false), lo = b.w.BFLive.fzSet(0.3, false);
    check("Z3. from 1x to 5x: past 5 stays 5, under 1 is 1 (the chip hidden at 1x); the readout fades 700 ms after", hi === 5 && lo === 1 && b.w.document.getElementById("bflvZc").hidden === true && b.w.BFLive.FZ_MAX === 5 && has(B_, "var FZ_MAX = 5, FZ_SHOW_MS = 700,"));
    // the pinch and the double-tap on the picture
    const { w } = dom(answers([]));
    const S = hostOn(w, { stream: { getVideoTracks: () => [track(null)] } });
    w.BFLive.fzWire();
    const st = w.document.getElementById("bflvStage");
    const ev = (el, type, id, x, y) => { const e = new w.Event(type, { bubbles: true, cancelable: true }); Object.defineProperty(e, "pointerId", { value: id }); Object.defineProperty(e, "clientX", { value: x }); Object.defineProperty(e, "clientY", { value: y }); el.dispatchEvent(e); };
    let other = 0; w.document.getElementById("lxOther").addEventListener("click", () => { other++; });
    ev(st, "pointerdown", 1, 150, 400); ev(st, "pointerdown", 2, 250, 400);
    ev(st, "pointermove", 2, 290, 400); ev(st, "pointermove", 1, 50, 400);
    const pinched = S.host.fz && S.host.fz.k;
    w.document.getElementById("lxOther").click();
    ev(st, "pointerup", 2, 290, 400); ev(st, "pointerup", 1, 50, 400);
    w.document.getElementById("lxOther").click();
    const during = other;
    await wait(450); w.document.getElementById("lxOther").click();
    check("Z4. two fingers on the picture pinch: 100 px apart to 240 px is 2.4x; while pinching and just after no tap reaches anything else (a comment's tap is swallowed), afterwards taps work again",
      Math.abs(pinched - 2.4) < 0.01 && during === 0 && other === 1 && !S.fzPinch, J([pinched, during, other]));
    // a touch on something else on the screen is not a pinch
    const btn = w.document.getElementById("lxInStage"); const k0 = S.host.fz.k;
    ev(btn, "pointerdown", 3, 100, 100); ev(btn, "pointerdown", 4, 200, 100); ev(btn, "pointermove", 4, 300, 100); ev(btn, "pointerup", 4, 300, 100); ev(btn, "pointerup", 3, 100, 100);
    check("Z5. only touches on the picture itself zoom: two fingers on something over it (a guest box, a photo, a button) change nothing", S.host.fz.k === k0 && !S.fzPinch, J(S.host.fz));
    ev(st, "pointerdown", 5, 200, 400); ev(st, "pointerup", 5, 200, 400); ev(st, "pointerdown", 6, 200, 400); ev(st, "pointerup", 6, 200, 400);
    check("Z6. a double-tap on the picture goes back to 1x (the chip hides)", S.host.fz.k === 1 && w.document.getElementById("bflvZc").hidden === true, J(S.host.fz));
    S.host.lay = { cam: "split" }; ev(st, "pointerdown", 7, 150, 400); ev(st, "pointerdown", 8, 250, 400); ev(st, "pointermove", 8, 350, 400);
    check("Z7. only in Full: in Split (and Corner, Grid, desktop) the pinch is not this zoom; leaving Full puts it back to 1x",
      S.host.fz.k === 1 && has(B_, "if (k !== \"full\" && h.fz && h.fz.k > 1) fzSet(1, false);") && has(B_, "    if (L.cam === \"full\") { if (this.fz && this.fz.crop > 1) coverZoom(g, v, vw, vh, [0, 0, W, H], this.fz.crop); else cover(g, v, vw, vh, [0, 0, W, H]); }"), J(S.host.fz));
  }

  /* ── T ── */
  console.log("\n══ T. the title and the cover ══");
  {
    const { w } = dom((url, o) => url === "/api/posts/photos" ? { status: 201, body: { item: { id: MEDIA } } } : url === "/api/live/start" ? { status: 400, body: { error: "stop here" } } : { status: 200, body: {} },
      ww => { ww.URL.createObjectURL = () => "blob:cover"; ww.URL.revokeObjectURL = () => {}; });
    const S = w.BFLive.state(); S.now = { me: ME, streams: [] };
    const go = B_.slice(B_.indexOf("  function goLive("), B_.indexOf("  function goLive(") + 6000);
    check("T1. Go live: the cover box (96 x 128) with Choose from photos, Take a photo (the camera) and Use profile photo; Title with its counter \"0 / 32\", the box stops at 32, \"What is this Live about?\" and the hint",
      has(go, "<input type=\"file\" id=\"bflvCovPick\" accept=\"image/*\" hidden><input type=\"file\" id=\"bflvCovTake\" accept=\"image/*\" capture=\"environment\" hidden>") &&
      has(go, "lxCount(0)") && has(go, "maxlength=\"' + LX_TITLE_MAX + '\"") && w.BFLive.LX_TITLE_MAX === 32 && w.BFLive.TEXT.lxTitlePh === "What is this Live about?" &&
      w.BFLive.TEXT.lxTitleHint === "Short and clear works best. It shows on your cover in the LIVE grid." && /\.bflv-covbox\{[^"]*width:96px;height:128px/.test(B_));
    const s = w.document.createElement("div");
    s.innerHTML = '<div id="bflvCovBox"></div><input type="file" id="bflvCovPick"><input type="file" id="bflvCovTake"><span id="bflvTitleCt">0 / 32</span><input id="bflvTitle"><p id="bflvMsg"></p>';
    w.document.body.appendChild(s);
    w.BFLive.lxGoWire(s); w.BFLive.lxCovDraw();
    const box = w.document.getElementById("bflvCovBox"), dflt = box.innerHTML;
    const t = w.document.getElementById("bflvTitle"), ct = w.document.getElementById("bflvTitleCt");
    t.value = "t".repeat(29); t.dispatchEvent(new w.Event("input")); const warn = [ct.textContent, ct.className];
    t.value = "t".repeat(32); t.dispatchEvent(new w.Event("input")); const max = [ct.textContent, ct.className];
    check("T2. the title's counter counts as you type (\"29 / 32\" amber, \"32 / 32\" red)", warn[0] === "29 / 32" && /is-warn/.test(warn[1]) && max[0] === "32 / 32" && /is-max/.test(max[1]), J([warn, max]));
    check("T3. by default the cover is your profile photo (\"Profile photo\")", /<img src="https:\/\/cdn\.test\/earth\.png"/.test(dflt) && /Profile photo/.test(dflt), dflt);
    // a chosen photo: its preparation is stubbed (no canvas here); the upload is answered by this script
    w.eval("void 0");
    const S2 = w.BFLive.state();
    S2.cov = { url: "blob:cover", id: null, p: Promise.resolve(MEDIA).then(id => { S2.cov.id = id; return id; }) };
    w.BFLive.lxCovDraw();
    const chosen = box.innerHTML, id = await w.BFLive.lxCovReady();
    w.calls.length = 0;
    await w.BFLive.Host.prototype.start.call({ urls: {} }, "Glazing night", "public", id);
    const startBody = (w.calls.find(c => c[1] === "/api/live/start") || [])[2];
    S2.cov = null; w.BFLive.lxCovDraw();
    check("T4. a chosen cover shows as \"Your cover\"; Go live sends its id (cover_media_id) after its upload; Use profile photo goes back to the profile photo (no id sent)",
      /Your cover/.test(chosen) && /blob:cover/.test(chosen) && id === MEDIA && startBody && startBody.cover_media_id === MEDIA && startBody.title === "Glazing night" && /Profile photo/.test(box.innerHTML) &&
      has(B_, "lxCovReady().then(function (cov) { return h.start(title, aud, cov); })"), J([chosen, id, startBody]));
    const tile = w.BFLive.lxTile({ id: S1, title: "Glazing night", watching: 1204, cover_url: "https://cdn.test/cover.webp", mine: true, host: { name: "Earth Rose", username: "earthrose", avatar_url: "https://cdn.test/earth.png" } });
    const tile2 = w.BFLive.lxTile({ id: S2, title: null, watching: 87, cover_url: null, host: { name: "Maya Clay", avatar_url: "https://cdn.test/maya.png" } });
    check("T5. the LIVE grid's tile: the cover (else the profile photo), LIVE, \"1.2K watching\", the title in two lines (\"<name> is live\" without one), @handle; your own outlined",
      /class="bflv-tile is-you"/.test(tile) && /<img src="https:\/\/cdn\.test\/cover\.webp"/.test(tile) && /1\.2K watching/.test(tile) && /<b>Glazing night<\/b>/.test(tile) && /@earthrose/.test(tile) &&
      /<img src="https:\/\/cdn\.test\/maya\.png"/.test(tile2) && /<b>Maya Clay is live<\/b>/.test(tile2) && /-webkit-line-clamp:2/.test(B_.slice(B_.indexOf("\".bflv-tmeta b{"), B_.indexOf("\".bflv-tmeta b{") + 200)), J([tile, tile2]));
    S.now = { me: ME, streams: [{ id: S1, title: "Glazing night", watching: 1204, cover_url: "https://cdn.test/cover.webp", host: { id: HOST, name: "Earth Rose" } }] };
    const dk = w.BFLive.dkNowList();
    check("T6. LIVE NOW on desktop: the cover and the title (the host under it)", /<img[^>]*src="https:\/\/cdn\.test\/cover\.webp"/.test(dk) && /bfdk-nwt/.test(dk) && /<b>Glazing night<\/b>/.test(dk) && /Earth Rose/.test(dk), dk.slice(0, 400));
  }

  /* ── D ── */
  console.log("\n══ D. descriptions on the page ══");
  {
    const CO = T.FILES[COMPOSER], FE = T.FILES[FEED], PP = T.FILES[POSTPAGE];
    const lift = (src, a, b) => src.slice(src.indexOf(a), src.indexOf(b, src.indexOf(a)));
    const fns = new Function(lift(CO, "  function countText(", "\n  }\n") + "\n  }\nreturn { countText: countText, countShow: countShow };")();
    const el = () => { const c = new Set(); return { textContent: "", classList: { toggle: (k, on) => { if (on) c.add(k); else c.delete(k); }, has: k => c.has(k) }, c }; };
    const st = [0, 3600, 3599, 4000].map(k => { const e = el(); fns.countShow(e, k, 4000); return [e.textContent, Array.from(e.c).sort().join(" ")]; });
    check("D1. the composer's counter: \"0 / 4,000\", amber from 90 percent (\"3,600 / 4,000\"), red at 4,000; the post box and a listing's description box stop at 4,000",
      J(st) === J([["0 / 4,000", ""], ["3,600 / 4,000", "is-warn"], ["3,599 / 4,000", ""], ["4,000 / 4,000", "is-max"]]) &&
      has(CO, "  var LDESC_MAX = 4000;") && has(CO, "var BODY_MAX = 4000,") && has(CO, "'<textarea id=\"bfcText\" class=\"bfc-text\" maxlength=\"' + BODY_MAX + '\"") &&
      has(CO, "'<textarea id=\"bfcLDesc\" class=\"bfc-fld bfc-ldesc\" maxlength=\"' + LDESC_MAX + '\"") && has(CO, ".bfc-count.is-warn{color:#F2B66B}") && has(CO, ".bfc-count.is-max{color:#ff6b81}"), J(st));
    const { w } = dom(() => ({ status: 200, body: {} }));
    const fe = new w.Function(lift(FE, "  var MORE_BTN = ", "  window.addEventListener(\"resize\"") + "\nreturn { MORE_BTN: MORE_BTN, moreFit: moreFit, moreWire: moreWire };")();
    const art = w.document.createElement("article"); art.innerHTML = '<div class="bfp-info"><p class="bfp-text bfp-clamp">' + "word ".repeat(400) + '</p>' + fe.MORE_BTN + '</div>';
    w.document.body.appendChild(art);
    let bubbled = 0; art.addEventListener("click", () => { bubbled++; });
    const p = art.querySelector(".bfp-text"), mb = art.querySelector(".bfp-more");
    Object.defineProperty(p, "scrollHeight", { get: () => p.classList.contains("is-open") ? 400 : 400 }); Object.defineProperty(p, "clientHeight", { get: () => p.classList.contains("is-open") ? 400 : 40 });
    fe.moreWire(art); await wait(30);
    const shown = !mb.hidden;
    mb.click(); const opened = [p.classList.contains("is-open"), mb.textContent, mb.getAttribute("aria-expanded")];
    mb.click(); const closed = [p.classList.contains("is-open"), mb.textContent];
    check("D2. the feed: a description shows two lines with \"more\" under it when it is longer; more opens it (\"less\"), less closes it; the tap goes no further (no like, pause or open)",
      has(FE, "'<p class=\"bfp-text bfp-clamp\">' + esc(p.body) + '</p>' + MORE_BTN") && has(FE, "\".bfp-text.bfp-clamp{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}\"") &&
      shown && J(opened) === J([true, "less", "true"]) && J(closed) === J([false, "more"]) && bubbled === 0 && has(FE, "    moreWire(el);"), J([shown, opened, closed, bubbled]));
    check("D3. the post page: the description is clamped to two lines with more and less too; a text post (its text is the post) is not",
      has(PP, "    ppBody.classList.add(\"pp-clamp\");\n") && has(PP, "#ppBody.pp-clamp{display:-webkit-box;-webkit-line-clamp:2;") && /is-text/.test(PP.slice(PP.indexOf("pp-clamp") - 800, PP.indexOf("pp-clamp"))));
  }

  /* ── C. Chromium ── */
  console.log("\n══ C. Chromium: pixels and layout ══");
  let browser = null;
  try {
    const { chromium } = require("playwright");
    for (const exe of [process.env.PW_CHROMIUM_EXE, undefined]) { try { browser = await chromium.launch(exe ? { executablePath: exe } : {}); break; } catch (e) { browser = null; } }
    check("C0. a headless Chromium starts", !!browser);
    if (browser) {
      const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
      const errs = []; page.on("pageerror", e => errs.push(e.message));
      await page.route("**/*", r => {
        const url = r.request().url();
        if (url === "https://bizforceai.net/home.html") return r.fulfill({ status: 200, contentType: "text/html", body: "<!DOCTYPE html><html><head><meta name=\"viewport\" content=\"width=device-width\"></head><body style=\"margin:0;font-family:Arial\"><button id=\"feedLive\">Live</button></body></html>" });
        if (/\/api\/live$/.test(url)) return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ on: true, can_go_live: true, why_not: null, me: ME, streams: [
          { id: S1, title: "Glazing night, live from the studio and the kiln", watching: 1204, started_at: T0, cover_url: null, mine: true, host: { id: HOST, name: "Earth Rose", username: "earthrose" } },
          { id: S2, title: "Throwing bowls", watching: 87, started_at: T0, cover_url: null, host: { id: OTHER, name: "Maya Clay" } }] }) });
        return r.fulfill({ status: 404, body: "" });
      });
      await page.goto("https://bizforceai.net/home.html");
      await page.addInitScript(() => {});
      await page.evaluate(src => { localStorage.setItem("bf_token", "t"); window.API_URL = "https://api.test"; window.BFFeed = { soon: function () {} }; (0, eval)(src); }, B_);
      // C1: the composite's pixels: a test picture with a different colour in each quarter and a white dot in the centre
      const px = await page.evaluate(() => {
        const src = document.createElement("canvas"); src.width = 640; src.height = 360; const s = src.getContext("2d");
        s.fillStyle = "#ff0000"; s.fillRect(0, 0, 320, 180); s.fillStyle = "#00ff00"; s.fillRect(320, 0, 320, 180); s.fillStyle = "#0000ff"; s.fillRect(0, 180, 320, 180); s.fillStyle = "#ffff00"; s.fillRect(320, 180, 320, 180);
        s.fillStyle = "#ffffff"; s.fillRect(300, 160, 40, 40);
        const out = k => { const c = document.createElement("canvas"); c.width = 360; c.height = 640; const g = c.getContext("2d"); window.BFLive.coverZoom(g, src, 640, 360, [0, 0, 360, 640], k); return c; };
        const at = (c, x, y) => Array.from(c.getContext("2d").getImageData(x, y, 1, 1).data.slice(0, 3));
        const a = out(1), b = out(2.4);
        const diff = (() => { const da = a.getContext("2d").getImageData(0, 0, 360, 640).data, db = b.getContext("2d").getImageData(0, 0, 360, 640).data; let n = 0; for (let i = 0; i < da.length; i += 4) if (da[i] !== db[i] || da[i + 1] !== db[i + 1] || da[i + 2] !== db[i + 2]) n++; return n; })();
        // the white square: at 1x the cover scale is 640/360 = 1.78 (40 px is 71 px wide); at 2.4x it is 171 px wide, still centred
        const white = c => { let n = 0; const d = c.getContext("2d").getImageData(0, 320, 360, 1).data; for (let i = 0; i < d.length; i += 4) if (d[i] > 240 && d[i + 1] > 240 && d[i + 2] > 240) n++; return n; };
        return { diff, c1: at(a, 180, 320), c2: at(b, 180, 320), w1: white(a), w2: white(b), edge2: at(b, 2, 2) };
      });
      check("C1. the composite: 2.4x changes the stream's pixels, centred (the middle stays the middle, the white square 2.4 times as wide), no bars",
        px.diff > 10000 && J(px.c1) === J([255, 255, 255]) && J(px.c2) === J([255, 255, 255]) && Math.abs(px.w2 / px.w1 - 2.4) < 0.1 && J(px.edge2) === J([255, 0, 0]), J(px));
      // C2: the LIVE grid's real layout
      await page.evaluate(() => window.BFLive.open(document.getElementById("feedLive")));
      await page.waitForSelector(".bflv-tile", { timeout: 10000 });
      const grid = await page.evaluate(() => Array.from(document.querySelectorAll(".bflv-tile")).map(t => { const r = t.getBoundingClientRect(), b = t.querySelector(".bflv-tmeta b"); return [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height), getComputedStyle(t).outlineStyle, Math.round(b.getBoundingClientRect().height / parseFloat(getComputedStyle(b).lineHeight))]; }));
      check("C2. the LIVE grid: two tiles side by side, 3:4, the title at most two lines, your own outlined",
        grid.length === 2 && grid[0][1] === grid[1][1] && grid[1][0] > grid[0][0] + grid[0][2] && grid.every(g => Math.abs(g[3] / g[2] - 4 / 3) < 0.02) && grid[0][5] <= 2 && grid[0][4] === "solid" && grid[1][4] === "none", J(grid));
      // C3: the feed's clamp, laid out for real at 360 px
      const FE = T.FILES[FEED];
      const rules = ["\".bfp-text.bfp-clamp{", "\".bfp-text.bfp-clamp.is-open{", "\".bfp-more{", "\".bfp-more[hidden]{"].map(k => { const i = FE.indexOf(k); return JSON.parse(FE.slice(i, FE.indexOf("\",", i) + 1)); }).join("\n");
      const lift = FE.slice(FE.indexOf("  var MORE_BTN = "), FE.indexOf("  window.addEventListener(\"resize\"", FE.indexOf("  var MORE_BTN = ")));
      const clamp = await page.evaluate(async ([css, code]) => {
        const st = document.createElement("style"); st.textContent = css + "\n.bfp-text{margin:0;font-size:14px;line-height:1.4}"; document.head.appendChild(st);
        const fe = new Function(code + "\nreturn { MORE_BTN: MORE_BTN, moreWire: moreWire };")();
        const mk = text => { const a = document.createElement("article"); a.style.cssText = "width:360px;display:flex;flex-direction:column"; a.innerHTML = '<p class="bfp-text bfp-clamp">' + text + '</p>' + fe.MORE_BTN; document.body.appendChild(a); fe.moreWire(a); return a; };
        const long = mk("word ".repeat(800)), short = mk("A short one.");
        await new Promise(r => requestAnimationFrame(() => setTimeout(r, 30)));
        const p = long.querySelector("p"), b = long.querySelector("button"), lh = parseFloat(getComputedStyle(p).lineHeight);
        const h0 = p.getBoundingClientRect().height, more0 = !b.hidden, t0 = b.textContent;
        b.click(); const h1 = p.getBoundingClientRect().height, t1 = b.textContent;
        b.click(); const h2 = p.getBoundingClientRect().height;
        return { lines0: Math.round(h0 / lh), more0, t0, open: Math.round(h1 / lh), t1, lines2: Math.round(h2 / lh), shortMore: !short.querySelector("button").hidden };
      }, [rules, lift]);
      check("C3. the feed's description, laid out: two lines and \"more\"; more opens the whole text (\"less\"), less goes back to two lines; a short one has no more",
        clamp.lines0 === 2 && clamp.more0 && clamp.t0 === "more" && clamp.open > 20 && clamp.t1 === "less" && clamp.lines2 === 2 && clamp.shortMore === false, J(clamp));
      check("C4. no page error in Chromium", errs.length === 0, J(errs));
    }
  } catch (e) {
    check("C. the Chromium part completes", false, String(e && e.stack || e).slice(0, 500));
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
  finish();
})().catch(e => { console.error(e); process.exit(1); });
