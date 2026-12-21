"use strict";
/* ═══════════════════════════════════════════════════════════════════════════
   checkSignatures.js — PIDB 2026-12-20: HANDWRITTEN SIGNATURES ON THE BIZFORCE ID, KEPT PRIVATE. BEFORE: none.
   Proves, with no database and no network (a fake app and a fake supabase; MUTATE=<name> or all changes the text in memory):
     1  the vector: only absolute M, L, Q, C and Z with numbers; the server composes the SVG itself (path elements only,
        numbers to one decimal), so script, style, links and relative commands are refused; a drawn signature is stored as
        SVG paths and never a bitmap, and it stays sharp at 4x (the same paths at any size)
     2  an upload: refused without the "This is my own signature" tick; the tick's time is saved; a traced upload is stored
        as paths; the fallback picture is accepted only as a PNG whose paper is transparent, and is protected the same way
     3  who sees what: the owner loads their vector (no-store); another signed-in member is refused; the visitors' card never
        holds path data, the SVG, the fallback or any file address; switch off: the visitor's card says "type" (the font);
        switch on: "image", and GET /api/id/sigimg answers only a capped, watermarked PNG carrying the owner's ID number,
        only to a signed-in active member, with no-store; signed out: nothing
     4  duplicates: the same signature, and a slightly altered one, on a second account are refused with the brief's words
        and flagged for the owner; the member's own re-save is never blocked; a different signature is saved
     5  the audit log: save, change, removal and refused duplicate each land in signature_events with the member, time, mode
        and outcome and no picture; GET /api/owner/signature-events is the owner's only (404 for anyone else), newest 200
     6  fail soft: before migration 231 the handwritten routes answer "not available just now"; the card keeps its font;
        PUT /api/id/me/card refuses a handwritten mode that has no saved signature
     7  the server wiring, the route table, the data registry and migration 231 (paste-safe, RLS, REVOKE, no policies)
   ═══════════════════════════════════════════════════════════════════════════ */
const crypto = require("crypto");
const H = require("./_p21Harness");

const SERVER = "@server.js", LIB = "@lib/signatures.js", IDS = "@lib/memberIds.js", MIG = "@supabase/migrations/231_member_signatures.sql",
  ACCESS = "@lib/routeAccess.js", DATA = "@lib/yourData.js", SCHEMA = "@lib/schemaCheck.js";
const MUTATIONS = {
  "path-any-text": [[LIB, "if (typeof d !== \"string\" || !/^[MLQCZmlqcz0-9.,\\s+eE-]+$/.test(d)) return", "if (typeof d !== \"string\") return"]],
  "svg-keeps-raw": [[LIB, "ds.push(p.d); polys = polys.concat(p.polys);", "ds.push(paths[i]); polys = polys.concat(p.polys);"]],
  "relative-allowed": [[LIB, "if (cmd !== cmd.toUpperCase()) return { error: \"Signature paths use absolute commands only.\" };", "cmd = cmd.toUpperCase();"]],
  "upload-no-tick": [[LIB, "if (b.mode === \"upload\" && b.attest !== true) return", "if (false) return"]],
  "tick-time-dropped": [[LIB, "sig_attested_at: b.mode === \"upload\" ? at : null,", "sig_attested_at: null,"]],
  "fallback-opaque-ok": [[LIB, "if (ink > n * 0.85) return { error: \"The paper must be removed first.\" };", ""]],
  "owner-any-member": [[LIB, "if (want !== me) return res.status(403)", "if (false) return res.status(403)"]],
  "owner-cacheable": [[LIB, "  app.get(\"/api/id/signature/:userId\", deps.requireAuth, async function (req, res) {\n    res.set(\"Cache-Control\", \"no-store, private, max-age=0\");", "  app.get(\"/api/id/signature/:userId\", deps.requireAuth, async function (req, res) {\n    res.set(\"Cache-Control\", \"public, max-age=3600\");"]],
  // PIFX 2026-12-21: the two switch mutations follow the switch's removal: the public mode line without sig_public, and the typed
  // mode's refusal of the picture. BEFORE: both aimed at the sig_public test
  "public-card-keeps-mode": [[IDS, "c.sig_mode = c.sig_mode === \"draw\" || c.sig_mode === \"upload\" ? \"image\" : \"type\";", ""]],
  "sigimg-signed-out": [[LIB, "if (!viewer) return res.status(401).json({ error: \"Sign in to see this.\" });", ""]],
  "sigimg-free-viewer": [[LIB, "if (!(await active(viewer))) return res.status(403).json({ error: \"Member ID cards are part of the BizForce membership.\" });", ""]],
  "sigimg-type-served": [[LIB, "if (card.sig_mode === \"type\") return res.status(404)", "if (false) return res.status(404)"]],
  "sigimg-cacheable": [[LIB, "res.set(\"Cache-Control\", \"no-store, private, max-age=0\"); res.set(\"Pragma\", \"no-cache\");", "res.set(\"Cache-Control\", \"public, max-age=86400\");"]],
  "sigimg-uncapped": [[LIB, "var OUT_MAX_W = 480, OUT_MAX_H = 240;", "var OUT_MAX_W = 1200, OUT_MAX_H = 600;"]],
  "no-micro-text": [[LIB, "if (micro[i]) for (var m = 0; m < 3; m++) c[m] *= 0.76;", "if (false) c[0] = 0;"]],
  "no-guilloche": [[LIB, "for (var j = 0; j < 3; j++) c[j] = c[j] * (1 - 0.7 * s) + lc[j] * 0.7 * s;", ""]],
  "no-near-check": [[LIB, "for (var i = 0; i < (all.data || []).length && !other; i++) if (isNear(fp, all.data[i])) other = all.data[i].user_id;", ""]],
  "no-exact-check": [[LIB, "var other = exact.data && exact.data[0] ? exact.data[0].user_id : null;", "var other = null;"]],
  "own-row-compared": [[LIB, "var exact = await sb.from(\"member_ids\").select(\"user_id\").eq(\"sig_fp_hash\", fp.hash).neq(\"user_id\", me).limit(1);", "var exact = await sb.from(\"member_ids\").select(\"user_id\").eq(\"sig_fp_hash\", fp.hash).limit(1);"]],
  "threshold-wide": [[LIB, "var NEAR_GRID = 240, NEAR_PHASH = 12;", "var NEAR_GRID = 3072, NEAR_PHASH = 64;"]],
  "duplicate-not-logged": [[LIB, "        await logEvent(me, b.mode, \"duplicate_refused\", \"refused\", other);\n", ""]],
  "remove-not-logged": [[LIB, "      await logEvent(me, mine.row.sig_mode, \"remove\", \"removed\", null);\n", ""]],
  "events-any-member": [[LIB, "if (!deps.isOwnerAccount(req.user.id)) return res.status(404).json({ error: \"Not found\" });", ""]],
  "events-unbounded": [[LIB, ".order(\"at\", { ascending: false }).limit(200);", ".order(\"at\", { ascending: true });"]],
  "missing-throws": [[LIB, "      if (mine.error) return res.status(503).json(UNAVAILABLE);\n      // the same", "      if (mine.error) throw mine.error;\n      // the same"]],
  "card-mode-unchecked": [[IDS, "      if (checked.value.sig_mode !== \"type\") {", "      if (false) {"]],
  "mig-no-rls": [[MIG, "ALTER TABLE public.signature_events ENABLE ROW LEVEL SECURITY;\n", ""]],
  "mig-unsafe": [[MIG, "sig_w < 4001 AND sig_h < 4001", "sig_w <= 4000 AND sig_h <= 4000"]],
  "export-fingerprint": [[DATA, "select: \"user_id, id_number, issued_at, card, updated_at, sig_mode, sig_svg, sig_png, sig_attested_at, sig_saved_at\",", "select: \"*\","]],
  "retire-keeps-signature": [[DATA, "  var s = await supabase.from(\"member_ids\").update({ sig_mode: null,", "  var s = { error: null }; void ({ sig_mode: null,"]]
};
const T = H.setup(__filename, MUTATIONS, [SERVER, LIB, IDS, MIG, ACCESS, DATA, SCHEMA]);
const { FILES, check, finish, J, libRequire } = T;
const S = libRequire("./lib/signatures");
const M = libRequire("./lib/memberIds");

/* a pen signature: a few wandering strokes, smoothed and given a varying width, as filled outlines (the pad's way) */
function rng(seed) { let s = seed >>> 0 || 1; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); }
function strokesOf(seed) {
  const r = rng(seed * 7919 + 13), out = [], n = 2 + Math.floor(r() * 3);
  let x = 10;
  for (let s = 0; s < n; s++) {
    const pts = [], len = 18 + Math.floor(r() * 25); let y = 40 + r() * 20, ang = 0;
    for (let i = 0; i < len; i++) { ang += (r() - 0.5) * 1.6; x += 4 + r() * 6; y += Math.sin(ang) * 14 + (r() - 0.5) * 8; pts.push([x, y]); }
    out.push(pts); x += 10 + r() * 20;
  }
  return out;
}
function chaikin(p) { const o = [p[0]]; for (let i = 0; i < p.length - 1; i++) { const a = p[i], b = p[i + 1]; o.push([a[0] * .75 + b[0] * .25, a[1] * .75 + b[1] * .25], [a[0] * .25 + b[0] * .75, a[1] * .25 + b[1] * .75]); } o.push(p[p.length - 1]); return o; }
function pathsOf(strokes, o) {
  o = o || {}; const r = rng(o.seed || 1), ca = Math.cos(o.rot || 0), sa = Math.sin(o.rot || 0);
  return strokes.map(st => {
    let p = st.map(q => { const x = q[0] + (r() - 0.5) * 2 * (o.jit || 0), y = q[1] + (r() - 0.5) * 2 * (o.jit || 0);
      return [(x * ca - y * sa) * (o.sc || 1) + (o.tx || 0) + 20, (x * sa + y * ca) * (o.sc || 1) + (o.ty || 0) + 20]; });
    p = chaikin(chaikin(p));
    const L = [], R = [];
    p.forEach((q, i) => { const a = p[Math.max(0, i - 1)], b = p[Math.min(p.length - 1, i + 1)], dx = b[0] - a[0], dy = b[1] - a[1], n = Math.hypot(dx, dy) || 1,
      w = (3 + 2.5 * Math.sin(i / 5)) * (o.wk || 1) * (o.sc || 1) / 2; L.push([q[0] - dy / n * w, q[1] + dx / n * w]); R.push([q[0] + dy / n * w, q[1] - dx / n * w]); });
    return "M" + L.concat(R.reverse()).map(q => q[0].toFixed(1) + " " + q[1].toFixed(1)).join("L") + "Z";
  });
}
const BOX = { w: 900, h: 260 };
function drawn(seed, o) { return Object.assign({ mode: "draw", paths: pathsOf(strokesOf(seed), o) }, BOX); }
// PIFX 2026-12-21 (Part B.4): the server takes no new drawn signatures, so every save below is an uploaded mark (the same strokes, traced,
// with the tick). BEFORE: the saves sent drawn(n)
function marked(seed, o) { return Object.assign(drawn(seed, o), { mode: "upload", attest: true }); }

(async function () {
  /* ── 1 the vector ── */
  console.log("\n1  the vector");
  const v = S.readVector(drawn(1));
  check("1.1 a drawn signature reads into path data with its box", !v.error && v.ds.length >= 2 && v.w === 900 && v.h === 260, v.error);
  check("1.2 the server composes the SVG itself: one svg with a viewBox and path elements, nothing else",
    /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 900 260">(<path d="[MLQCZ0-9. -]+"\/>)+<\/svg>$/.test(v.svg), v.svg && v.svg.slice(0, 160));
  check("1.3 every number is written to at most one decimal", !/\d\.\d\d/.test(v.svg));
  const refusals = [
    ["M10 10L20 20\"/><script>alert(1)</script>", "script"], ["M10 10 L20 20 url(#x)", "a link"], ["m10 10l5 5", "relative commands"],
    ["M10 10A5 5 0 0 1 20 20", "arcs"], ["L10 10", "no M first"], ["M10", "an incomplete pair"], ["M10 10L99999 1", "a number out of range"], ["M10 10L20 20 #fff", "stray text"]];
  refusals.forEach((r, i) => check("1." + (4 + i) + " refused: " + r[1], !!S.readVector({ paths: [r[0]], w: 100, h: 100 }).error, r[0]));
  const canon = S.readVector({ paths: ["M10,10 L 20.123,20.06  Q 1 2 3 4 C1,2,3,4,5,6Z"], w: 50.04, h: 40 });
  check("1.12 the stored d is the server's own rewrite (commas, spaces and long decimals become one canonical form)",
    canon.svg === '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 40"><path d="M10 10L20.1 20.1Q1 2 3 4C1 2 3 4 5 6Z"/></svg>', canon.svg || canon.error);
  check("1.11 a box of 0 or over 4,000 is refused; more than 2,000 paths are refused",
    !!S.readVector({ paths: ["M1 1L2 2Z"], w: 0, h: 10 }).error && !!S.readVector({ paths: ["M1 1L2 2Z"], w: 5000, h: 10 }).error &&
    !!S.readVector({ paths: new Array(2001).fill("M1 1L2 2Z"), w: 10, h: 10 }).error);
  // sharp at 4x: the stored thing is paths, so 4x is the same paths drawn larger; fill them at 1x and 4x and compare the edge
  const c1 = S.rasterPolys(v.polys, 225, 65, q => [q[0] / 4, q[1] / 4], 1), c4 = S.rasterPolys(v.polys, 900, 260, q => [q[0], q[1]], 1);
  const partial = (c) => Array.prototype.filter.call(c, x => x > 0 && x < 1).length;
  check("1.13 a drawn signature stays sharp at 4x for its owner: the vector fills crisply at 4x (no partial pixels without anti-aliasing) and holds 16x the ink",
    partial(c4) === 0 && Array.prototype.filter.call(c4, x => x >= 1).length > 12 * Array.prototype.filter.call(c1, x => x >= 1).length);

  /* ── the world: a fake app and a fake database ── */
  const U = { me: "11111111-1111-4111-8111-111111111111", two: "22222222-2222-4222-8222-222222222222", free: "33333333-3333-4333-8333-333333333333",
    visitor: "44444444-4444-4444-8444-444444444444", owner: "99999999-9999-4999-8999-999999999999" };
  function world(opts) {
    opts = opts || {};
    const rows = { member_ids: [], signature_events: [] };
    const db = H.fakeDb(function (table, q) {
      const f = (m, col) => H.filterVal(q, m, col);
      if (table === "member_ids") {
        // before 231: 230's columns work; any sig_ column is missing
        if (opts.missing && /(^|[ ,])sig_/.test([q.cols || "", q.returning || "", Object.keys(q.payload || {}).join(","), q.filters.map(x => x[1]).join(",")].join(","))) return { data: null, error: { code: "42703", message: "column member_ids.sig_mode does not exist" } };
        if (q.op === "insert") { rows.member_ids.push(Object.assign({}, q.payload)); return { data: Object.assign({}, q.payload), error: null }; }
        if (q.op === "update") {
          const r = rows.member_ids.find(x => x.user_id === f("eq", "user_id")); if (r) Object.assign(r, q.payload);
          return { data: r ? Object.assign({}, r) : null, error: null };
        }
        let list = rows.member_ids.slice();
        q.filters.forEach(fl => {
          if (fl[0] === "eq") list = list.filter(x => x[fl[1]] === fl[2]);
          if (fl[0] === "neq") list = list.filter(x => x[fl[1]] !== fl[2]);
          if (fl[0] === "not" && fl[2] === "is") list = opts.nearEmpty ? [] : list.filter(x => x[fl[1]] !== null && x[fl[1]] !== undefined);
        });
        if (q.terminal) return { data: list[0] ? Object.assign({}, list[0]) : null, error: null };
        return { data: list.map(x => Object.assign({}, x)), error: null };
      }
      if (table === "signature_events") {
        if (opts.missing) return { data: null, error: { code: "42P01", message: "relation \"public.signature_events\" does not exist" } };
        if (q.op === "insert") { rows.signature_events.push(Object.assign({ id: rows.signature_events.length + 1 }, q.payload)); return { data: null, error: null }; }
        let list = rows.signature_events.slice();
        const ord = f("order"); if (ord === "at") list.sort((a, b) => q.filters.find(x => x[0] === "order")[2].ascending ? (a.at < b.at ? -1 : 1) : (a.at < b.at ? 1 : -1));
        const lim = f("limit"); if (lim) list = list.slice(0, lim);
        return { data: list, error: null, cols: q.cols };
      }
      return { data: null, error: null };
    });
    const routes = {};
    const app = {}; ["get", "put", "post", "delete"].forEach(m => { app[m] = function (p) { routes[m.toUpperCase() + " " + p] = [].slice.call(arguments, 1); }; });
    const plans = { [U.me]: true, [U.two]: true, [U.visitor]: true, [U.owner]: true, [U.free]: false };
    let clock = Date.parse("2026-12-20T12:00:00Z");
    const base = { sb: db.client, requireAuth: function requireAuthMark(req, res, next) { if (!req.user) return res.status(401).json({ error: "Sign in" }); next(); },
      limiter: function limiterMark(req, res, next) { next(); }, now: () => (clock += 1000), planOf: async (id) => ({ active: plans[id] === true }),
      pagePublic: async () => true, viewerIdFrom: async (req) => (req.user && req.user.id) || null };
    const ids = M.mountMemberIdRoutes(app, Object.assign({}, base, { policyScreen: () => ({ ok: true }), randomBytes: crypto.randomBytes,
      photoPrefix: (id) => "https://s/avatars/" + id + "/", sunSignOf: async () => "Pisces" }));
    S.mountSignatureRoutes(app, Object.assign({}, base, { isOwnerAccount: (id) => id === U.owner, ensureIssued: ids.ensureIssued, cleanCard: M.cleanCard, colours: M.COLOURS }));
    async function call(key, req) {
      const chain = routes[key]; if (!chain) return { status: 0, body: "no route " + key, headers: {} };
      const out = { status: 200, body: null, headers: {} };
      const res = { status(c) { out.status = c; return res; }, json(b) { out.body = b; return res; }, send(b) { out.body = b; return res; }, set(k, val) { out.headers[k.toLowerCase()] = val; return res; } };
      req = Object.assign({ params: {}, query: {}, body: {}, headers: {} }, req);
      for (let i = 0; i < chain.length; i++) { let nexted = false; await chain[i](req, res, () => { nexted = true; }); if (!nexted && i < chain.length - 1) break; }
      return out;
    }
    return { rows, db, routes, call, plans };
  }
  const as = (id) => (id ? { user: { id } } : {});

  /* ── 2 drawing and uploading ── */
  console.log("\n2  saving a drawn or uploaded signature");
  const w = world();
  await w.call("GET /api/id/me", as(U.me));
  const s1 = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: drawn(1) }));
  const row = () => w.rows.member_ids.find(r => r.user_id === U.me);
  // PIFX 2026-12-21 (Part B.4): a drawn signature is refused, and 2.3 reads the fingerprints of the uploaded mark of 2.5.
  // BEFORE: 2.1 and 2.2 saved a drawn signature as SVG paths with sig_mode draw, and 2.3 read its fingerprints
  check("2.1 a drawn signature is refused (Upload a mark instead), and nothing is stored",
    s1.status === 400 && s1.body.reason === "draw_retired" && /Upload a mark/.test(s1.body.error) && !row().sig_svg && !row().sig_png && !row().sig_mode, J(s1.body));
  check("2.2 the card's sig_mode does not become draw", (row().card || {}).sig_mode !== "draw");
  const noTick = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: Object.assign(drawn(1), { mode: "upload" }) }));
  check("2.4 an upload is refused without the tick", noTick.status === 400 && noTick.body.reason === "attest" && /own signature/.test(noTick.body.error), J(noTick.body));
  const up = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: Object.assign(drawn(1), { mode: "upload", attest: true }) }));
  check("2.5 a traced upload with the tick is stored as SVG paths, and the tick's time is saved",
    up.status === 200 && up.body.kind === "vector" && row().sig_mode === "upload" && /^<svg /.test(row().sig_svg) && /^2026-12-20T/.test(row().sig_attested_at), J(up.body));
  check("2.3 the fingerprints are stored: a 64-hex hash, a 768-hex grid and a 32-hex perceptual hash",
    /^[0-9a-f]{64}$/.test(row().sig_fp_hash) && /^[0-9a-f]{768}$/.test(row().sig_fp_grid) && /^[0-9a-f]{32}$/.test(row().sig_phash));
  // the fallback: a transparent PNG with ink (made here from the vector, as the browser would after removing the paper)
  const inkPng = S.protectedPng({ polys: v.polys, w: v.w, h: v.h }, { ink: "silver", colours: M.COLOURS.bizforce, idNumber: "" });
  const opaque = S.encodePng(20, 20, new Uint8Array(20 * 20 * 4).fill(255));
  const fb1 = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: { mode: "upload", attest: true, png: "data:image/png;base64," + opaque.toString("base64") } }));
  check("2.6 a fallback picture whose paper is not transparent is refused", fb1.status === 400 && /paper/.test(fb1.body.error), J(fb1.body));
  const fb2 = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: { mode: "upload", attest: true, png: "data:image/png;base64," + inkPng.toString("base64") } }));
  check("2.7 an untraceable upload's cleaned transparent PNG is kept as the fallback (and no SVG)", fb2.status === 200 && fb2.body.kind === "png" && row().sig_svg === null && !!row().sig_png, J(fb2.body));
  const fbDraw = await w.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: { mode: "draw", png: "data:image/png;base64," + inkPng.toString("base64") } }));
  check("2.8 a drawn signature can never be sent as a picture", fbDraw.status === 400, J(fbDraw.body));
  const freeSave = await w.call("PUT /api/id/me/signature", Object.assign(as(U.free), { body: marked(2) }));
  check("2.9 a free account cannot save one", freeSave.status === 403, J(freeSave.body));

  /* ── 3 who sees what ── */
  console.log("\n3  who sees what");
  const w3 = world();
  await w3.call("GET /api/id/me", as(U.me));
  await w3.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(3) }));
  const mine = await w3.call("GET /api/id/signature/:userId", Object.assign(as(U.me), { params: { userId: U.me } }));
  check("3.1 the owner loads their own vector, with no-store", mine.status === 200 && /^<svg /.test(mine.body.svg) && /no-store/.test(mine.headers["cache-control"]), J(mine.headers));
  const theirs = await w3.call("GET /api/id/signature/:userId", Object.assign(as(U.two), { params: { userId: U.me } }));
  check("3.2 another signed-in member's request for the owner's vector is refused, with nothing of it", theirs.status === 403 && !/svg|M\d/.test(J(theirs.body)), J(theirs.body));
  const meAlias = await w3.call("GET /api/id/signature/:userId", Object.assign(as(U.me), { params: { userId: "me" } }));
  check("3.3b ... and as me from their own pages", meAlias.status === 200 && /^<svg /.test(meAlias.body.svg));
  const out3 = await w3.call("GET /api/id/signature/:userId", Object.assign(as(null), { params: { userId: U.me } }));
  check("3.3 a signed-out request for the vector gets nothing", out3.status === 401 && !/svg/.test(J(out3.body)));
  const card3 = M.cleanCard(w3.rows.member_ids[0].card);
  await w3.call("PUT /api/id/me/card", Object.assign(as(U.me), { body: { card: Object.assign({}, card3, { sig_public: false }) } }));
  const visOff = await w3.call("GET /api/id/of/:userId", Object.assign(as(U.visitor), { params: { userId: U.me } }));
  const leak = (b) => /<svg|<path|sig_svg|sig_png|sig_fp|sig_phash|"M\d|data:image|storage\/v1|avatars\/[^"]*sig/i.test(J(b));
  // PIFX 2026-12-21 (Part B.3, allow-list c): the "Show my handwritten signature to others" switch is gone; a saved mark is always the
  // protected picture to members, and only the typed mode shows none. BEFORE: 3.4 and 3.5 proved the switch off (type, no picture), 3.6 on
  check("3.4 the switch is gone: even sent off, the visitor's card says image, and holds no path data, SVG or file address",
    visOff.status === 200 && visOff.body.card && visOff.body.card.sig_mode === "image" && !leak(visOff.body) && !("sig_public" in visOff.body.card), J(visOff.body && visOff.body.card));
  await w3.call("PUT /api/id/me/card", Object.assign(as(U.me), { body: { card: Object.assign({}, card3, { sig_mode: "type" }) } }));
  const imgOff = await w3.call("GET /api/id/sigimg/:userId", Object.assign(as(U.visitor), { params: { userId: U.me } }));
  const visType = await w3.call("GET /api/id/of/:userId", Object.assign(as(U.visitor), { params: { userId: U.me } }));
  check("3.5 the typed mode: the card says type and there is no picture", imgOff.status === 404 && !Buffer.isBuffer(imgOff.body) && visType.body.card.sig_mode === "type", J(visType.body.card));
  await w3.call("PUT /api/id/me/card", Object.assign(as(U.me), { body: { card: Object.assign({}, card3, { sig_mode: "upload" }) } }));
  const visOn = await w3.call("GET /api/id/of/:userId", Object.assign(as(U.visitor), { params: { userId: U.me } }));
  check("3.6 the mark: the visitor's card says image, still with no path data, SVG or file address", visOn.body.card.sig_mode === "image" && !leak(visOn.body), J(visOn.body.card));
  const img = await w3.call("GET /api/id/sigimg/:userId", Object.assign(as(U.visitor), { params: { userId: U.me } }));
  const dec = Buffer.isBuffer(img.body) ? S.decodePng(img.body) : { error: "no png" };
  check("3.7 switch on: a signed-in member gets a PNG at most 480 px wide, no-store, and nothing else",
    img.status === 200 && img.headers["content-type"] === "image/png" && !dec.error && dec.w <= 480 && dec.h <= 240 && /no-store/.test(img.headers["cache-control"]) &&
    img.body.indexOf("<path") === -1 && img.body.indexOf("<svg") === -1, J({ h: img.headers, w: dec.w, hh: dec.h }));
  // the overlay: render the same signature with two ID numbers and with none; the ink differs where the micro-text crosses it
  const rowMe = w3.rows.member_ids[0];
  const vs = S.readStoredSvg(rowMe.sig_svg), src = { polys: vs.polys, w: vs.w, h: vs.h };
  const pa = S.decodePng(S.protectedPng(src, { ink: "silver", colours: M.COLOURS.bizforce, idNumber: rowMe.id_number }));
  const pb = S.decodePng(S.protectedPng(src, { ink: "silver", colours: M.COLOURS.bizforce, idNumber: "BF-0000-0000" }));
  let differ = 0, inked = 0;
  for (let i = 0; i < pa.rgba.length; i += 4) { if (pa.rgba[i + 3] > 60) { inked++; if (pa.rgba[i] !== pb.rgba[i]) differ++; } }
  check("3.8 the picture carries the owner's ID number through the ink (another number changes the inked pixels)", inked > 300 && differ > 5 && differ < inked, differ + " of " + inked);
  check("3.9 the served picture is the one made with the owner's number", Buffer.compare(img.body, S.protectedPng(src, { ink: "silver", colours: M.COLOURS.bizforce, idNumber: rowMe.id_number })) === 0);
  // the guilloche: inked pixels take the card colour along fine lines (some ink pixels pull toward the card's cyan)
  const cyan = (() => { let n = 0; for (let i = 0; i < pa.rgba.length; i += 4) if (pa.rgba[i + 3] > 200 && pa.rgba[i + 2] - pa.rgba[i] > 25) n++; return n; })();
  check("3.10 fine guilloche lines in the card colour cross the ink", cyan > 20 && cyan < inked * 0.6, cyan + " of " + inked);
  const imgOut = await w3.call("GET /api/id/sigimg/:userId", Object.assign(as(null), { params: { userId: U.me } }));
  check("3.11 a signed-out request for the picture gets nothing", imgOut.status === 401 && !Buffer.isBuffer(imgOut.body));
  const imgFree = await w3.call("GET /api/id/sigimg/:userId", Object.assign(as(U.free), { params: { userId: U.me } }));
  check("3.12 a free account's request for the picture gets nothing", imgFree.status === 403 && !Buffer.isBuffer(imgFree.body));
  check("3.13 the picture is cached and made again when the signature changes", !!rowMe.sig_protected_png && !!rowMe.sig_protected_key);
  await w3.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(4) }));
  check("3.14 ... a new signature clears the cached picture", w3.rows.member_ids[0].sig_protected_png === null);
  const selfView = await w3.call("GET /api/id/of/:userId", Object.assign(as(U.me), { params: { userId: U.me } }));
  // PIFX 2026-12-21: the mode is upload (no switch to read). BEFORE: draw, with sig_public true
  check("3.16 the owner opening their own chip gets their own card (handwritten mode, not the visitors' version)", selfView.body.self === true && selfView.body.card.sig_mode === "upload", J(selfView.body.card));
  const pc = M.publicCard(Object.assign({}, M.DEFAULT_CARD, { sig_mode: "upload", sig_public: false, ghost_from: "https://s/a.jpg", photo_original_url: "https://s/o.jpg" }));
  // PIFX 2026-12-21: an uploaded mark is the picture whatever sig_public says (the switch is gone). BEFORE: sig_public false made it type
  check("3.15 the public card never carries the ghost's source or the original photo", !("ghost_from" in pc) && !("photo_original_url" in pc) && pc.sig_mode === "image" && !("sig_public" in pc));

  /* ── 4 duplicates ── */
  console.log("\n4  duplicates");
  const w4 = world();
  await w4.call("GET /api/id/me", as(U.me)); await w4.call("GET /api/id/me", as(U.two));
  await w4.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(5) }));
  const same = await w4.call("PUT /api/id/me/signature", Object.assign(as(U.two), { body: marked(5) }));
  check("4.1 the same signature on a second account is refused with the brief's words", same.status === 409 && same.body.error === "This signature is already registered to another BizForce account.", J(same.body));
  const altered = await w4.call("PUT /api/id/me/signature", Object.assign(as(U.two), { body: marked(5, { seed: 77, jit: 2, sc: 1.08, tx: 37, ty: -12, rot: 0.035, wk: 1.15 }) }));
  check("4.2 a slightly altered copy (jitter, 8% larger, moved, turned 2 degrees, thicker) is refused too", altered.status === 409, J(altered.body));
  const resave = await w4.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(5, { seed: 9, jit: 1 }) }));
  check("4.3 the owner's own re-save is never blocked", resave.status === 200, J(resave.body));
  const other = await w4.call("PUT /api/id/me/signature", Object.assign(as(U.two), { body: marked(6) }));
  check("4.4 a different signature on the second account is saved", other.status === 200, J(other.body));
  const flag = w4.rows.signature_events.filter(e => e.action === "duplicate_refused");
  check("4.5 each refused duplicate writes a flag for the owner naming both accounts", flag.length === 2 && flag.every(e => e.user_id === U.two && e.matched_user_id === U.me && e.outcome === "refused"), J(flag));
  const exactQ = w4.db.log.filter(x => x.table === "member_ids" && x.op === "select" && H.filterVal(x, "eq", "sig_fp_hash"));
  check("4.8 the exact fingerprint is looked up first, by its index, leaving the member's own row out",
    exactQ.length >= 4 && exactQ.every(x => /^[0-9a-f]{64}$/.test(H.filterVal(x, "eq", "sig_fp_hash")) && H.filterVal(x, "neq", "user_id")), exactQ.length);
  const w4b = world({ nearEmpty: true });
  await w4b.call("GET /api/id/me", as(U.me)); await w4b.call("GET /api/id/me", as(U.two));
  await w4b.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(5) }));
  const sameB = await w4b.call("PUT /api/id/me/signature", Object.assign(as(U.two), { body: marked(5) }));
  check("4.9 the exact match alone refuses the same signature (when the near scan sees nothing)", sameB.status === 409, J(sameB.body));
  check("4.6 the threshold is named: at most 12 of 128 hash bits and 240 of 3,072 grid cells", S.NEAR_PHASH === 12 && S.NEAR_GRID === 240);
  // across 40 different signatures, none is taken for another
  let falseHits = 0; const fps = []; for (let i = 100; i < 140; i++) { const vv = S.readVector(drawn(i)); fps.push(Object.assign(S.fingerprint({ polys: vv.polys }), {})); }
  for (let i = 0; i < fps.length; i++) for (let j = i + 1; j < fps.length; j++) if (S.isNear(fps[i], { sig_fp_hash: fps[j].hash, sig_fp_grid: fps[j].grid, sig_phash: fps[j].phash })) falseHits++;
  check("4.7 40 different signatures: at most 2 of the 780 pairs are taken for each other", falseHits <= 2, falseHits);

  /* ── 5 the audit log ── */
  console.log("\n5  the audit log");
  const w5 = world();
  await w5.call("GET /api/id/me", as(U.me)); await w5.call("GET /api/id/me", as(U.two));
  await w5.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(7) }));
  await w5.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: Object.assign(drawn(8), { mode: "upload", attest: true }) }));
  await w5.call("PUT /api/id/me/signature", Object.assign(as(U.two), { body: marked(8) }));
  const del = await w5.call("DELETE /api/id/me/signature", as(U.me));
  const ev = w5.rows.signature_events;
  check("5.1 save, change, refused duplicate and removal each land in the log, in order",
    // PIFX 2026-12-21: every save is an uploaded mark now. BEFORE: the first save and the duplicate were drawn
    J(ev.map(e => [e.action, e.outcome, e.mode])) === J([["save", "saved", "upload"], ["change", "saved", "upload"], ["duplicate_refused", "refused", "upload"], ["remove", "removed", "upload"]]), J(ev));
  check("5.2 each row has the member and the time, and no picture", ev.every(e => /^[0-9a-f-]{36}$/.test(e.user_id) && /^2026-12-20T/.test(e.at) && !/svg|png|M\d/.test(J(e))));
  check("5.3 removal empties the signature and the card goes back to its font",
    del.body.removed === true && w5.rows.member_ids[0].sig_svg === null && w5.rows.member_ids[0].sig_fp_hash === null && w5.rows.member_ids[0].card.sig_mode === "type");
  const notOwner = await w5.call("GET /api/owner/signature-events", as(U.me));
  check("5.4 GET /api/owner/signature-events is not found for anyone but the owner", notOwner.status === 404 && !Array.isArray(notOwner.body.rows), J(notOwner.body));
  const own = await w5.call("GET /api/owner/signature-events", as(U.owner));
  const q = w5.db.log.filter(x => x.table === "signature_events" && x.op === "select").pop();
  check("5.5 the owner gets the rows, newest first, at most 200, without any picture column",
    own.status === 200 && own.body.rows.length === 4 && own.body.rows[0].action === "remove" && H.filterVal(q, "limit") === 200 && !/svg|png/.test(q.cols), J(own.body).slice(0, 200));
  const outEv = await w5.call("GET /api/owner/signature-events", as(null));
  check("5.6 signed out: nothing", outEv.status === 401);

  /* ── 6 fail soft ── */
  console.log("\n6  fail soft");
  const w6 = world({ missing: true });
  const m1 = await w6.call("PUT /api/id/me/signature", Object.assign(as(U.me), { body: marked(9) }));
  check("6.1 before 231 a save answers not available just now, and the font still works", m1.status === 503 && /not available just now/.test(m1.body.error) && /font/.test(m1.body.error), J(m1.body));
  const m2 = await w6.call("GET /api/owner/signature-events", as(U.owner));
  check("6.2 before 231 the owner's log answers empty and unavailable", m2.status === 200 && m2.body.rows.length === 0 && m2.body.unavailable === true, J(m2.body));
  const w6b = world();
  await w6b.call("GET /api/id/me", as(U.me));
  const noSig = await w6b.call("PUT /api/id/me/card", Object.assign(as(U.me), { body: { card: Object.assign({}, M.DEFAULT_CARD, { sig_mode: "draw" }) } }));
  check("6.3 PUT /api/id/me/card refuses a handwritten mode with no saved signature", noSig.status === 400 && noSig.body.key === "sig_mode", J(noSig.body));
  const typed = await w6b.call("PUT /api/id/me/card", Object.assign(as(U.me), { body: { card: Object.assign({}, M.DEFAULT_CARD, { sig_mode: "type", flourish: true, font: "hurricane" }) } }));
  check("6.4 ... and saves the typed mode, the flourish and a font from the 24", typed.status === 200 && typed.body.card.flourish === true && typed.body.card.font === "hurricane", J(typed.body && typed.body.card));

  /* ── 7 wiring, registries and migration 231 ── */
  console.log("\n7  wiring and migration 231");
  const SRC = FILES[SERVER];
  const mount = SRC.slice(SRC.indexOf("require(\"./lib/signatures\").mountSignatureRoutes(app, {"), SRC.indexOf("require(\"./lib/compat\").mountCompatRoutes(app, {"));
  check("7.1 the mount passes requireAuth, the ID limiter, getUserPlan, ownerPagePublic, viewerIdFrom, isOwnerAccount and the ID issuer",
    /requireAuth: requireAuth, limiter: pidIdLimiter/.test(mount) && /getUserPlan\(userId\)/.test(mount) && /ownerPagePublic\(userId\)/.test(mount) &&
    /viewerIdFrom: viewerIdFrom, isOwnerAccount: isOwnerAccount/.test(mount) && /pidIdRoutes\.ensureIssued\(userId\)/.test(mount), mount.slice(0, 200));
  check("7.2 the picture route carries the limiter", w.routes["GET /api/id/sigimg/:userId"][0].name === "limiterMark");
  check("7.3 every signature route but the picture needs a signed-in member", ["PUT /api/id/me/signature", "DELETE /api/id/me/signature", "GET /api/id/signature/:userId", "GET /api/owner/signature-events"]
    .every(k => w.routes[k] && w.routes[k][0].name === "requireAuthMark"));
  const RA = FILES[ACCESS];
  check("7.4 the route table names all five", ["\"get /api/id/sigimg/:userId\"", "\"put /api/id/me/signature\"", "\"delete /api/id/me/signature\"", "\"get /api/id/signature/:userId\"", "\"get /api/owner/signature-events\""].every(s => RA.indexOf(s) !== -1));
  check("7.5 the owner's log is an owner route checked in its handler", /ADMIN_IN_HANDLER = Object\.freeze\(\[[^\]]*"get \/api\/owner\/signature-events"/.test(RA));
  const YD = FILES[DATA];
  check("7.6 the data export gives the member their signature but never its fingerprints or the visitors' picture",
    /select: "user_id, id_number, issued_at, card, updated_at, sig_mode, sig_svg, sig_png, sig_attested_at, sig_saved_at"/.test(YD) && /signature_events: "the owner's security log/.test(YD));
  check("7.7 deleting an account empties the handwritten signature and its fingerprints", /update\(\{ sig_mode: null, sig_svg: null, sig_png: null, sig_w: null, sig_h: null, sig_fp_hash: null, sig_fp_grid: null,/.test(YD));
  check("7.8 the schema check knows 231's table and columns", /\["signature_events", "231_member_signatures\.sql"\]/.test(FILES[SCHEMA]) && /"sig_protected_key"\], "231_member_signatures\.sql"\]/.test(FILES[SCHEMA]));
  const SQL = FILES[MIG];
  check("7.9 231 is paste-safe: no <= or >=, no DO block, no BEGIN or COMMIT, no GRANT", !/<=|>=|\bDO\s|\bBEGIN\b|\bCOMMIT\b|\bGRANT\b/.test(SQL));
  check("7.10 231 adds the 12 columns IF NOT EXISTS and signature_events IF NOT EXISTS",
    (SQL.match(/ALTER TABLE public\.member_ids ADD COLUMN IF NOT EXISTS sig_/g) || []).length === 12 && /CREATE TABLE IF NOT EXISTS public\.signature_events/.test(SQL));
  const named = SQL.match(/ADD CONSTRAINT (\w+)/g).map(s => s.split(" ").pop());
  check("7.11 every CHECK is dropped IF EXISTS and then added by name", named.length === 11 && named.every(n => SQL.indexOf("DROP CONSTRAINT IF EXISTS " + n + ";") !== -1), J(named));
  check("7.12 RLS on, grants revoked, no policies", /ALTER TABLE public\.signature_events ENABLE ROW LEVEL SECURITY;/.test(SQL) && /REVOKE ALL ON TABLE public\.signature_events FROM PUBLIC, anon, authenticated;/.test(SQL) && !/CREATE POLICY/i.test(SQL));
  const tail = SQL.slice(SQL.indexOf("-- ── 231c"));
  check("7.13 the last part is read-only: one SELECT ... UNION ALL ...", /^-- ── 231c[^\n]*\nSELECT /.test(tail) && !/\b(INSERT|UPDATE|DELETE|ALTER|CREATE|DROP)\b/.test(tail.replace(/^[^\n]*\n/, "")) && (tail.match(/UNION ALL/g) || []).length === 10);

  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
