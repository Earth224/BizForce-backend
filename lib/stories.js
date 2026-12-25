"use strict";
/* SNH 2026-12-25: STORIES (migration 233, ENABLE_STORIES exactly "true"). BEFORE: no stories.
   A photo, a short video or a text story with text, drawings, stickers and a quote bubble, up for 24 hours. Photos and
   clips use the posts' own uploads (POST /api/posts/photos, POST /api/posts/video/upload-url), so the compression, the 60
   seconds, the limits and the bucket are the posts'. The text passes the posts' content policy. Text that hits the threat
   rules (lib/neverHarm.js) is kept hidden and logged for the owner. Tips use the wallet's own support route, not this file.
   Who sees one: everyone (a signed-in member), followers, or the inner circle (the member's own list, story_settings).
   A block either way hides it, and so does a page that is not public. Expired: gone for everyone; archived: its owner only.
   Location is a name the member types; nothing here takes coordinates. */

const NH = require("./neverHarm"), SF = require("./safety"), P = require("./posts"), CP = require("./contentPolicy"), PV = require("./postVideos"), MM = require("./memberMedia");
const HOUR = 60 * 60 * 1000, LIFE_MS = 24 * HOUR, QUOTE_MAX = 60, TEXT_MAX = 200, STICKER_TEXT_MAX = 80, LAYERS_MAX = 40, POINTS_MAX = 4000, STORIES_PER_DAY = 30, INNER_MAX = 200, ANSWER_MAX = 200;
const PENS = Object.freeze(["#ffffff", "#22D3EE", "#7C5CFF", "#F2C46B", "#FF3B5C", "#34E5A1"]);
const AUDIENCES = Object.freeze(["everyone", "followers", "inner"]);
const STICKERS = Object.freeze(["product", "link", "tip", "poll", "question", "countdown", "mention", "location", "time"]);
const THREATS = Object.freeze(["threat", "attack tactics", "mission to stop them"]);
const COLUMNS = "id, user_id, kind, media_path, poster_path, text_story, layers, quote, audience, created_at, expires_at, archived, hidden_at, deleted_at";
const MESSAGES = Object.freeze({
  off: "Stories are not available yet.", notReady: "Stories need a database update (migration 233).", kind: "A story is a photo, a video or text.", media: "Choose a photo or video first.",
  notYours: "That photo or video isn't one you uploaded.", quote: "A quote is at most 60 characters.", audience: "Choose who can see it.", layers: "Something on the story could not be read.",
  link: "A link sticker needs an https address.", product: "Pick one of your own active listings.", tip: "BizCash tips are for members.", mention: "No member has that handle.", countdown: "Pick a time in the future.",
  perDay: "Thirty stories a day at most.", gone: "This story isn't available.", held: "Your story is being reviewed, so nobody can see it yet.", inner: "Your inner circle can hold 200 people."
});
function enabled(env) { return String((env || process.env).ENABLE_STORIES || "") === "true"; }
function missing(err) { return !!err && (err.code === "PGRST205" || err.code === "42P01" || err.code === "PGRST204" || err.code === "42703"); }
function fail(status, error, reason, extra) { return { status: status, body: Object.assign({ error: error, reason: reason }, extra || {}) }; }
function nowMs(deps) { return Date.parse(deps.now()); }
function wrap(run) {
  return async function (deps) {
    if (!enabled(deps.env)) return { status: 404, body: { on: false, error: MESSAGES.off } };
    try { return await run.apply(null, arguments); } catch (e) { if (missing(e)) return { status: 503, body: { on: false, error: MESSAGES.notReady, reason: "not_ready" } }; throw e; }
  };
}
function must(r) { if (r.error) throw r.error; return r.data; }
function num(v, lo, hi) { return typeof v === "number" && isFinite(v) ? Math.round(Math.min(hi, Math.max(lo, v)) * 10) / 10 : null; }
function text(v, max) { var s = typeof v === "string" ? v.replace(/\s+/g, " ").trim() : ""; return s && Array.from(s).length <= max ? s : null; }
function https(v) { try { var u = new URL(String(v || "").trim()); return u.protocol === "https:" && !u.username && !u.password && u.href.length <= 500 ? u.href : null; } catch (e) { return null; } }

/* One layer in the 390 x 844 frame, rebuilt field by field: anything not named here (a latitude, say) is not kept. */
async function layer(deps, userId, l, i) {
  if (!l || typeof l !== "object") return { error: MESSAGES.layers };
  if (l.type === "draw") {
    var pts = Array.isArray(l.points) ? l.points.slice(0, POINTS_MAX).map(function (p) { return Array.isArray(p) ? [num(p[0], 0, 390), num(p[1], 0, 844)] : [null, null]; }) : [];
    if (PENS.indexOf(l.color) === -1 || !pts.length || pts.some(function (p) { return p[0] === null || p[1] === null; })) return { error: MESSAGES.layers };
    return { layer: { type: "draw", color: l.color, points: pts } };
  }
  var x = num(l.x, 0, 390), y = num(l.y, 0, 844);
  if (x === null || y === null) return { error: MESSAGES.layers };
  if (l.type === "text") { var t = text(l.text, TEXT_MAX); return t ? { layer: { type: "text", x: x, y: y, text: t, bg: l.bg === true }, say: t } : { error: MESSAGES.layers }; }
  if (l.type !== "sticker" || STICKERS.indexOf(l.sticker) === -1) return { error: MESSAGES.layers };
  var d = l.data && typeof l.data === "object" ? l.data : {}, out = { type: "sticker", id: "s" + i, sticker: l.sticker, x: x, y: y, data: {} };
  if (l.sticker === "product") {
    if (!SF.isUuid(d.listing_id)) return { error: MESSAGES.product };
    var row = must(await deps.sb.from("marketplace_listings").select("id, slug, seller_id, title, status").eq("id", d.listing_id).maybeSingle());
    if (!row || row.seller_id !== userId || row.status !== "active") return { error: MESSAGES.product };
    out.data = { listing_id: row.id, title: String(row.title || "").slice(0, 80), link: "/listing/" + (row.slug || row.id) };
    return { layer: out };
  }
  if (l.sticker === "link") { var u = https(d.url); if (!u) return { error: MESSAGES.link }; out.data = { url: u, label: new URL(u).hostname.replace(/^www\./, "") }; return { layer: out, say: u }; }
  if (l.sticker === "tip") { if ((await deps.tierOf(userId)) !== "member") return { error: MESSAGES.tip, status: 403, reason: "members_only" }; return { layer: out }; }
  if (l.sticker === "poll") {
    var q = text(d.question, STICKER_TEXT_MAX), a = text(d.a, 24), b = text(d.b, 24);
    if (!q || !a || !b) return { error: "A poll needs a question and two answers." };
    out.data = { question: q, a: a, b: b }; return { layer: out, say: q + " " + a + " " + b };
  }
  if (l.sticker === "question") { var ask = text(d.prompt, STICKER_TEXT_MAX); if (!ask) return { error: "Type your question." }; out.data = { prompt: ask }; return { layer: out, say: ask }; }
  if (l.sticker === "countdown") {
    var label = text(d.label, 40), at = Date.parse(d.at);
    if (!label || !(at > nowMs(deps))) return { error: MESSAGES.countdown };
    out.data = { label: label, at: new Date(at).toISOString() }; return { layer: out, say: label };
  }
  if (l.sticker === "mention") {
    var h = String(d.username || "").trim().replace(/^@/, "").toLowerCase();
    var who = /^[a-z0-9_.-]{1,40}$/.test(h) ? must(await deps.sb.from("bf_profiles").select("user_id, username").eq("username", h).maybeSingle()) : null;
    if (!who || await SF.blockedEitherWay(deps.sb, userId, who.user_id)) return { error: MESSAGES.mention };
    out.data = { user_id: who.user_id, username: who.username }; return { layer: out, mention: who.user_id };
  }
  if (l.sticker === "location") { var place = text(d.name, 60); if (!place) return { error: "Type the place's name." }; out.data = { name: place }; return { layer: out, say: place }; }
  var day = text(d.date, 24); if (!day) return { error: MESSAGES.layers };
  out.data = { date: day }; return { layer: out, say: day };
}

async function create(deps, userId, body) {
  var b = body || {};
  if (["photo", "video", "text"].indexOf(b.kind) === -1) return fail(400, MESSAGES.kind, "kind", { field: "kind" });
  var audience = b.audience == null ? "everyone" : b.audience;
  if (AUDIENCES.indexOf(audience) === -1) return fail(400, MESSAGES.audience, "audience", { field: "audience" });
  var quote = b.quote == null || String(b.quote).trim() === "" ? null : text(b.quote, QUOTE_MAX);
  if (b.quote && String(b.quote).trim() && !quote) return fail(400, MESSAGES.quote, "quote", { field: "quote" });
  if (!Array.isArray(b.layers == null ? [] : b.layers) || (b.layers || []).length > LAYERS_MAX) return fail(400, MESSAGES.layers, "layers", { field: "layers" });
  if (!(await P.authorVerified(deps, userId))) return fail(403, "Verify your email address first.", "email_unverified");
  var since = new Date(nowMs(deps) - LIFE_MS).toISOString();
  var today = must(await deps.sb.from("stories").select("id").eq("user_id", userId).gt("created_at", since).limit(STORIES_PER_DAY)) || [];
  if (today.length >= STORIES_PER_DAY) return fail(429, MESSAGES.perDay, "per_day");
  var layers = [], say = [], mentions = [];
  for (var i = 0; i < (b.layers || []).length; i++) {
    var got = await layer(deps, userId, b.layers[i], i);
    if (got.error) return fail(got.status || 400, got.error, got.reason || "layers", { field: "layers" });
    layers.push(got.layer); if (got.say) say.push(got.say); if (got.mention && mentions.indexOf(got.mention) === -1) mentions.push(got.mention);
  }
  if (b.kind === "text" && !layers.length) return fail(400, "Add some text first.", "empty");
  var screened = CP.screenFields({ quote: quote, layers: say }, { claims: deps.claims, surface: "public" });
  if (!screened.ok) return { status: screened.status || 400, body: CP.refusalBody(screened) };
  var media = null, poster = null;
  if (b.kind === "photo") {
    if (!SF.isUuid(b.media_id)) return fail(400, MESSAGES.media, "media", { field: "media_id" });
    var ok = await require("./postMedia").checkForPost(deps.sb, userId, [{ media_id: b.media_id }]);
    if (ok.error) return fail(ok.status, ok.error, ok.reason);
    media = (must(await deps.sb.from("member_media").select("id, path").eq("id", b.media_id).eq("user_id", userId).maybeSingle()) || {}).path;
    if (!media) return fail(404, MESSAGES.notYours, "not_yours");
  } else if (b.kind === "video") {
    var clip = await PV.checkClip(deps, userId, b.video);
    if (clip.refusal) return clip.refusal;
    media = clip.fields.video_path; poster = clip.fields.video_poster_path;
  }
  var words = [quote || ""].concat(say).join("\n"), threat = NH.categoriesOf(words).filter(function (c) { return THREATS.indexOf(c) !== -1; }), at = deps.now();
  var row = must(await deps.sb.from("stories").insert({ user_id: userId, kind: b.kind, media_path: media, poster_path: poster, text_story: b.kind === "text" ? { gradient: "bizforce" } : null, layers: layers, quote: quote,
    audience: audience, created_at: at, expires_at: new Date(Date.parse(at) + LIFE_MS).toISOString(), archived: false, hidden_at: threat.length ? at : null }).select(COLUMNS).single());
  if (threat.length) {
    await NH.replyBlocked(deps.safety, { userId: userId, surface: "story", agent: null, categories: threat, excerpt: NH.excerptOf([], words, null) });
    return { status: 201, body: { story: shape(deps, row), held: true, message: MESSAGES.held } };
  }
  var name = mentions.length ? await P.nameOf(deps, userId) : null, me = mentions.length ? (await P.peopleById(deps.sb, [userId]))[userId] || {} : {};
  for (var k = 0; k < mentions.length; k++) {
    if (mentions[k] === userId || (audience === "inner" && (await innerOf(deps, userId)).indexOf(mentions[k]) === -1)) continue;
    await notify(deps, { user_id: mentions[k], type: "story_mention", title: "You were mentioned", message: name + " mentioned you in a story.", actor_id: userId, link: "/profile.html?u=" + encodeURIComponent(me.username || userId) });
  }
  return { status: 201, body: { story: shape(deps, row) } };
}
async function notify(deps, n) {
  try { var r = await deps.sb.from("notifications").insert(Object.assign({ read: false, created_at: deps.now() }, n)); if (r.error) console.warn("[stories] a notice was not written (" + (r.error.code || "error") + ")."); }
  catch (e) { console.warn("[stories] a notice was not written."); }
}
function shape(deps, s) {
  return { id: s.id, kind: s.kind, media_url: s.media_path ? PV.publicUrl(s.media_path, deps.base) : null, poster_url: s.poster_path ? PV.publicUrl(s.poster_path, deps.base) : null, layers: s.layers || [], quote: s.quote || null,
    audience: s.audience, created_at: s.created_at, expires_at: s.expires_at, archived: s.archived === true };
}
async function innerOf(deps, ownerId) { var r = must(await deps.sb.from("story_settings").select("inner_ids").eq("user_id", ownerId).maybeSingle()); return (r && r.inner_ids) || []; }
/* { ok(story) } for one viewer on one member's stories, or null when the page itself is closed to them. */
async function seer(deps, viewerId, ownerId) {
  if (viewerId === ownerId) return { ok: function () { return true; } };
  if (await SF.blockedEitherWay(deps.sb, viewerId, ownerId)) return null;
  if (!(await deps.ownerPublic(ownerId))) return null;
  var ctx = await P.viewerContext(deps, viewerId), inner = null;
  return { ok: function (s) {
    if (s.hidden_at) return false;
    if (s.audience === "everyone") return true;
    if (s.audience === "followers") return ctx.following.has(ownerId);
    return inner !== null && inner.indexOf(viewerId) !== -1;
  }, load: async function () { inner = await innerOf(deps, ownerId); } };
}
async function liveRows(deps, ownerId) {
  return must(await deps.sb.from("stories").select(COLUMNS).eq("user_id", ownerId).is("deleted_at", null).gt("expires_at", deps.now()).order("created_at", { ascending: true }).limit(100)) || [];
}
/* GET /api/stories/of/:userId: what the ring, the + and the viewer need. */
async function of(deps, viewerId, ownerId) {
  if (!SF.isUuid(ownerId)) return fail(404, MESSAGES.gone, "gone");
  var mine = viewerId === ownerId, see = await seer(deps, viewerId, ownerId);
  if (!see) return { status: 200, body: { on: true, mine: false, stories: [], quote: null, seen: false, can_tip: false } };
  var rows = await liveRows(deps, ownerId);
  if (see.load && rows.some(function (s) { return s.audience === "inner"; })) await see.load();
  rows = rows.filter(see.ok);
  var ids = rows.map(function (s) { return s.id; }), done = {}, hearts = {}, answers = {};
  if (ids.length && !mine) {
    (must(await deps.sb.from("story_views").select("story_id, completed").eq("viewer_id", viewerId).in("story_id", ids)) || []).forEach(function (v) { done[v.story_id] = v.completed === true; });
    (must(await deps.sb.from("story_reactions").select("story_id").eq("user_id", viewerId).in("story_id", ids)) || []).forEach(function (v) { hearts[v.story_id] = true; });
    (must(await deps.sb.from("story_answers").select("story_id, sticker_id, answer").eq("user_id", viewerId).in("story_id", ids)) || []).forEach(function (a) { (answers[a.story_id] = answers[a.story_id] || {})[a.sticker_id] = a.answer; });
  }
  var quoted = rows.filter(function (s) { return s.quote; }).pop();
  var canTip = !mine && rows.length > 0 && (await deps.tierOf(viewerId)) === "member" && (await deps.tierOf(ownerId)) === "member" && !(await deps.isTest(viewerId)) && !(await deps.isTest(ownerId));
  return { status: 200, body: { on: true, mine: mine, quote: quoted ? quoted.quote : null, seen: !mine && rows.length > 0 && rows.every(function (s) { return done[s.id]; }), can_tip: canTip,
    stories: rows.map(function (s) { return Object.assign(shape(deps, s), mine ? { held: !!s.hidden_at } : { seen: !!done[s.id], hearted: !!hearts[s.id], answers: answers[s.id] || {} }); }) } };
}
/* A live story this viewer may see, or null. */
async function visible(deps, viewerId, id) {
  if (!SF.isUuid(id)) return null;
  var s = must(await deps.sb.from("stories").select(COLUMNS).eq("id", id).is("deleted_at", null).maybeSingle());
  if (!s || !(Date.parse(s.expires_at) > nowMs(deps))) return null;
  var see = await seer(deps, viewerId, s.user_id);
  if (!see) return null;
  if (see.load && s.audience === "inner") await see.load();
  return see.ok(s) ? s : null;
}
async function view(deps, viewerId, id, body) {
  var s = await visible(deps, viewerId, id);
  if (!s) return fail(404, MESSAGES.gone, "gone");
  if (s.user_id === viewerId) return { status: 200, body: { ok: true } };
  var done = !!(body && body.completed === true);
  must(await deps.sb.from("story_views").upsert({ story_id: s.id, viewer_id: viewerId, viewed_at: deps.now() }, { onConflict: "story_id,viewer_id", ignoreDuplicates: true }));
  if (done) must(await deps.sb.from("story_views").update({ completed: true }).eq("story_id", s.id).eq("viewer_id", viewerId));
  return { status: 200, body: { ok: true, completed: done } };
}
async function heart(deps, userId, id, on) {
  var s = await visible(deps, userId, id);
  if (!s || s.user_id === userId) return fail(404, MESSAGES.gone, "gone");
  if (on) must(await deps.sb.from("story_reactions").upsert({ story_id: s.id, user_id: userId, created_at: deps.now() }, { onConflict: "story_id,user_id", ignoreDuplicates: true }));
  else must(await deps.sb.from("story_reactions").delete().eq("story_id", s.id).eq("user_id", userId));
  return { status: 200, body: { hearted: !!on } };
}
async function answer(deps, userId, id, body) {
  var s = await visible(deps, userId, id);
  if (!s || s.user_id === userId) return fail(404, MESSAGES.gone, "gone");
  var st = (s.layers || []).filter(function (l) { return l.type === "sticker" && l.id === (body && body.sticker_id); })[0], a;
  if (!st || ["poll", "question"].indexOf(st.sticker) === -1) return fail(404, MESSAGES.gone, "gone");
  if (st.sticker === "poll") { if (["a", "b"].indexOf(body.answer) === -1) return fail(400, "Pick one of the two answers.", "answer"); a = { choice: body.answer }; }
  else {
    var t = text(body.answer, ANSWER_MAX);
    if (!t) return fail(400, "Type an answer, up to 200 characters.", "answer");
    var ok = CP.screenFields({ answer: t }, { claims: deps.claims, surface: "private" });
    if (!ok.ok) return { status: ok.status || 400, body: CP.refusalBody(ok) };
    a = { text: t };
  }
  var ins = await deps.sb.from("story_answers").insert({ story_id: s.id, user_id: userId, sticker_id: st.id, answer: a, created_at: deps.now() });
  if (ins.error) { if (ins.error.code === "23505") return fail(409, "You already answered.", "already"); throw ins.error; }
  if (a.text) await notify(deps, { user_id: s.user_id, type: "story_answer", title: "An answer to your story", message: (await P.nameOf(deps, userId)) + " answered: " + a.text, actor_id: userId, link: "/profile.html" });
  return { status: 201, body: { answered: true } };
}
async function own(deps, userId, id) { return SF.isUuid(id) ? must(await deps.sb.from("stories").select(COLUMNS).eq("id", id).eq("user_id", userId).is("deleted_at", null).maybeSingle()) : null; }
/* Seen by: the story's owner only. */
async function seen(deps, userId, id) {
  var s = await own(deps, userId, id);
  if (!s) return fail(404, MESSAGES.gone, "gone");
  var views = must(await deps.sb.from("story_views").select("viewer_id, viewed_at").eq("story_id", s.id).order("viewed_at", { ascending: false }).limit(500)) || [];
  var hearts = new Set((must(await deps.sb.from("story_reactions").select("user_id").eq("story_id", s.id).limit(5000)) || []).map(function (x) { return x.user_id; }));
  var answers = must(await deps.sb.from("story_answers").select("user_id, sticker_id, answer").eq("story_id", s.id).limit(5000)) || [];
  var people = await P.peopleById(deps.sb, views.map(function (v) { return v.viewer_id; }).concat(answers.map(function (a) { return a.user_id; }))), polls = {};
  answers.forEach(function (a) { if (a.answer && a.answer.choice) { var p = polls[a.sticker_id] = polls[a.sticker_id] || { a: 0, b: 0 }; p[a.answer.choice]++; } });
  function who(id2) { var p = people[id2] || {}; return { id: id2, name: p.name || "A member", username: p.username || null, avatar_url: p.avatar_url || null }; }
  return { status: 200, body: { count: views.length, viewers: views.map(function (v) { return Object.assign(who(v.viewer_id), { at: v.viewed_at, hearted: hearts.has(v.viewer_id) }); }), polls: polls,
    answers: answers.filter(function (a) { return a.answer && a.answer.text; }).map(function (a) { return Object.assign(who(a.user_id), { sticker_id: a.sticker_id, text: a.answer.text }); }) } };
}
async function archive(deps, userId, id) {
  var s = await own(deps, userId, id);
  if (!s) return fail(404, MESSAGES.gone, "gone");
  must(await deps.sb.from("stories").update({ archived: true }).eq("id", s.id).eq("user_id", userId));
  return { status: 200, body: { archived: true } };
}
async function archived(deps, userId) {
  var rows = must(await deps.sb.from("stories").select(COLUMNS).eq("user_id", userId).eq("archived", true).is("deleted_at", null).order("created_at", { ascending: false }).limit(100)) || [];
  return { status: 200, body: { stories: rows.map(function (s) { return shape(deps, s); }) } };
}
/* The files go only when nothing else holds them: a photo upload is shared by its content (the same picture may be in a
   post, on a page or in the Media Library under a name the member gave it). A clip belongs to its one story or post. */
async function dropFiles(deps, s) {
  if (!s.media_path) return;
  var others = must(await deps.sb.from("stories").select("id").eq("media_path", s.media_path).is("deleted_at", null).neq("id", s.id).limit(1)) || [];
  if (others.length) return;
  if (s.kind === "video") {
    var used = must(await deps.sb.from("posts").select("id").eq("video_path", s.media_path).limit(1)) || [];
    if (!used.length) { await deps.removeFiles([{ bucket: PV.BUCKET, path: s.media_path }].concat(s.poster_path ? [{ bucket: PV.BUCKET, path: s.poster_path }] : [])); }
    return;
  }
  var item = must(await deps.sb.from("member_media").select("id, path, label").eq("path", s.media_path).eq("user_id", s.user_id).maybeSingle());
  if (!item || item.label !== "Post photo" || await require("./postMedia").usedInPosts(deps.sb, item.id) || (await MM.findUses(deps.sb, s.user_id, item.path)).length) return;
  await deps.removeFiles([{ bucket: MM.BUCKET, path: item.path }]);
  must(await deps.sb.from("member_media").delete().eq("id", item.id).eq("user_id", s.user_id));
}
async function remove(deps, userId, id) {
  var s = await own(deps, userId, id);
  if (!s) return fail(404, MESSAGES.gone, "gone");
  must(await deps.sb.from("stories").update({ deleted_at: deps.now() }).eq("id", s.id).eq("user_id", userId));
  try { await dropFiles(deps, s); } catch (e) { console.error("[stories] a deleted story's files stay for now (" + ((e && e.code) || "error") + ")."); }
  return { status: 200, body: { deleted: true } };
}
async function inner(deps, userId, body) {
  if (body !== undefined) {
    var ids = Array.isArray(body && body.ids) ? Array.from(new Set(body.ids.filter(function (x) { return SF.isUuid(x) && x !== userId; }))) : null;
    if (!ids || ids.length > INNER_MAX) return fail(400, MESSAGES.inner, "inner");
    must(await deps.sb.from("story_settings").upsert({ user_id: userId, inner_ids: ids, updated_at: deps.now() }, { onConflict: "user_id" }));
  }
  var have = await innerOf(deps, userId), people = await P.peopleById(deps.sb, have);
  return { status: 200, body: { inner: have.map(function (id) { var p = people[id] || {}; return { id: id, name: p.name || "A member", username: p.username || null, avatar_url: p.avatar_url || null }; }) } };
}
/* storyExpireTick, hourly and ungated: it only removes. An expired story is already gone from every read above; here its
   row is closed and its files go, except an archived one's. Before migration 233 there is nothing to do. */
async function expireTick(deps) {
  var r = await deps.sb.from("stories").select(COLUMNS).is("deleted_at", null).eq("archived", false).lt("expires_at", deps.now()).order("expires_at", { ascending: true }).limit(500);
  if (r.error) { if (missing(r.error)) return { ran: false, removed: 0 }; throw r.error; }
  var removed = 0;
  for (var i = 0; i < (r.data || []).length; i++) {
    var s = r.data[i];
    try {
      // archived since the read above: nothing is closed, so its files stay
      if (!(must(await deps.sb.from("stories").update({ deleted_at: deps.now() }).eq("id", s.id).eq("archived", false).select("id")) || []).length) continue;
      await dropFiles(deps, s); removed++;
    } catch (e) { console.error("[storyExpireTick] story " + s.id + ": " + ((e && (e.code || e.message)) || "error")); }
  }
  return { ran: true, removed: removed };
}

module.exports = { LIFE_MS, QUOTE_MAX, STORIES_PER_DAY, INNER_MAX, PENS, AUDIENCES, STICKERS, THREATS, MESSAGES, COLUMNS, enabled, layer, dropFiles, expireTick,
  create: wrap(create), of: wrap(of), view: wrap(view), heart: wrap(heart), answer: wrap(answer), seen: wrap(seen), archive: wrap(archive), archived: wrap(archived), remove: wrap(remove), inner: wrap(inner) };
