/* scripts/checkShapes.js — PIFX 2026-12-21 (Part F, spec-10): the 12 photo shapes.
     S1 the shapes file and the server name the same 12 shapes, in the same order, each a mask of its own
     S2 the server (lib/avatars.js): a member's saved shape, a circle for anything else; only real ids, at most 60
     S3 the server keeps only one of the 12 shapes
     S4 Edit profile shows the picker (12 choices, one chosen, arrow keys move it, the photo preview takes the shape) and Save
        sends the chosen shape; with migration 232 not yet run (no photo_shape) the picker stays hidden
     S5 one shared helper (scripts/bf-avatar.js) puts the shape on every tagged photo; the places it is tagged
   Run: node scripts/checkShapes.js   (MUTATE=all proves each mutation below is caught) */
"use strict";
const H = require("./_p21Harness");
const fs = require("fs"), path = require("path");
const SHEET = "scripts/bf-profile-sheet.js", AV = "scripts/bf-avatar.js";
const MUTATIONS = {
  "any-shape-saved": [["@lib/avatars.js", 'if (SHAPES.indexOf(shape) === -1) return res.status(400)', 'if (!shape) return res.status(400)']],
  "stored-shape-trusted": [["@lib/avatars.js", "if (people[k] && SHAPES.indexOf(r.photo_shape) !== -1) people[k].shape = r.photo_shape;", "if (people[k] && r.photo_shape) people[k].shape = r.photo_shape;"]],
  "shape-not-sent": [[SHEET, "      if (!shapeChanged()) return res;", "      if (true) return res;"]],
  "picker-without-column": [[SHEET, 'pshape: typeof p.photo_shape === "string" ? p.photo_shape : null', 'pshape: typeof p.photo_shape === "string" ? p.photo_shape : "circle"']],
  "mask-not-applied": [[AV, 'if (mask && shape !== "circle") { el.style.webkitMask = mask + " center/100% 100% no-repeat"; el.style.mask = mask + " center/100% 100% no-repeat"; }', 'if (false) { }']]
};
const T = H.setup(__filename, MUTATIONS, [SHEET, AV, "@lib/avatars.js", "profile.html"]);
const { FILES, check, finish, J, libRequire } = T;
const P = require("./_pifxWorld")(T);
const { memDb } = require("./_p23Db");
const sleep = P.sleep;

(async function () {
  /* S1 */
  const A = libRequire("./lib/avatars");
  const shapesFile = JSON.parse(fs.readFileSync(path.join(H.FRONTEND, "assets", "bf", "bf-shapes.json"), "utf8"));
  const keys = Object.keys(shapesFile), masks = keys.map(k => shapesFile[k] && shapesFile[k][1]);
  check("S1. the shapes file and the server name the same 12 shapes in the same order, each with a mask of its own",
    J(keys) === J(A.SHAPES) && keys.length === 12 && masks.every(m => /^url\(/.test(m || "")) && new Set(masks).size === 12, J([keys, A.SHAPES]));

  /* S2, S3 */
  const ids = [P.u(1), P.u(2), P.u(3), P.u(4)];
  const db = memDb({ bf_profiles: [{ user_id: ids[0], photo_shape: "hex" }, { user_id: ids[1], photo_shape: "blob" }, { user_id: ids[2], photo_shape: null }], live_streams: [], posts: [] });
  const M = P.mini();
  A.mountAvatarRoutes(M.app, { sb: db.client, limiter: null, requireAuth: null, now: () => Date.now() });
  const got = await M.call("GET", "/api/avatars?ids=" + ids.join(",") + ",not-an-id," + ids[0].toUpperCase());
  const ppl = got.body && got.body.people || {};
  const many = await M.call("GET", "/api/avatars?ids=" + Array.from({ length: 70 }, (x, i) => P.u(100 + i)).join(","));
  check("S2. the saved shape (hex); a circle for an unknown shape, no shape or no profile; only real ids, each once, at most 60",
    J(Object.keys(ppl)) === J(ids) && ppl[ids[0]].shape === "hex" && ppl[ids[1]].shape === "circle" && ppl[ids[2]].shape === "circle" && ppl[ids[3]].shape === "circle" && Object.keys(many.body.people).length === 60, J([ppl, Object.keys(many.body.people).length]));
  const bad = await M.call("PUT", "/api/bfp/profile/shape", ids[0], { shape: "blob" }), good = await M.call("PUT", "/api/bfp/profile/shape", ids[0], { shape: "petal" });
  const row = (await db.client.from("bf_profiles").select("photo_shape").eq("user_id", ids[0]).maybeSingle()).data;
  check("S3. only one of the 12 shapes is kept: blob is refused, petal is saved", bad.status === 400 && good.status === 200 && good.body.shape === "petal" && row.photo_shape === "petal", J([bad, good, row]));

  /* S4, S5: the pages */
  const W = await P.start();
  if (!W) { check("a headless Chromium starts (set PW_CHROMIUM_EXE)", false, "no browser"); return finish(); }
  let column = true;
  W.W.extra = [
    ["GET", /^\/api\/bfp\/profile\/me$/, who => ({ status: 200, body: { profile: Object.assign(P.PROFILE_ROW(who), column ? { photo_shape: "circle" } : {}), design_photo_url: null, verified: null } })],
    ["PUT", /^\/api\/bfp\/profile\/shape$/, (who, m, b) => ({ status: 200, body: { ok: true, shape: b.shape } })],
    ["GET", /^\/api\/avatars$/, (who, m, b, url) => {
      const q = new URLSearchParams(String(url).split("?")[1] || ""), people = {};
      String(q.get("ids") || "").split(",").filter(Boolean).forEach(id => { people[id] = { shape: id === P.OTHER ? "hex" : "circle", live: null, post: null }; });
      return { status: 200, body: { people } };
    }]
  ];
  const openEdit = async p => {
    await p.evaluate(() => { const b = document.querySelector("#pfsEdit") || document.querySelector("#editBtn"); if (b) b.click(); });
    await p.waitForSelector("#pfshShapes", { state: "attached", timeout: 10000 }).catch(() => null); await sleep(600);
  };
  try {
    const p = await W.open(P.ME, "profile.html");
    await p.waitForSelector("#avatarImg, #avatarInitials", { state: "attached", timeout: 25000 }); await sleep(1500);
    await openEdit(p);
    const pk = await p.evaluate(() => { const b = document.querySelector("#pfshShapes"); return { hidden: !b || b.hidden, n: b ? b.querySelectorAll("[role=radio]").length : 0, checked: b ? [...b.querySelectorAll("[aria-checked=true]")].map(x => x.getAttribute("data-pshape")) : [], role: b && b.getAttribute("role") }; });
    await p.focus("#pfshShapes [data-pshape=circle]").catch(() => null);
    await p.keyboard.press("ArrowRight"); await sleep(150);
    const k = await p.evaluate(() => ({ on: [...document.querySelectorAll("#pfshShapes [aria-checked=true]")].map(x => x.getAttribute("data-pshape")), focus: document.activeElement && document.activeElement.getAttribute("data-pshape") }));
    await p.click("#pfshShapes [data-pshape=hex]"); await sleep(200);
    const thumb = await p.evaluate(() => { const t = document.querySelector("#pfshPhotoThumb"); const cs = t && getComputedStyle(t); return cs ? (cs.webkitMaskImage || cs.maskImage || "") : ""; });
    check("S4a. Edit profile shows the picker: 12 shapes in a radio group, Circle chosen; an arrow key moves the choice",
      !pk.hidden && pk.role === "radiogroup" && pk.n === 12 && J(pk.checked) === '["circle"]' && J(k.on) === '["squircle"]' && k.focus === "squircle", J([pk, k]));
    check("S4b. the photo preview in Edit profile takes the chosen shape", /url\(/.test(thumb) && /svg/.test(thumb), thumb.slice(0, 80));
    const n0 = (W.W.calls || []).length;
    await p.click("#pfshSave");
    for (let i = 0; i < 50 && !(W.W.calls || []).slice(n0).some(c => c.p === "/api/bfp/profile/shape"); i++) await sleep(100);
    const put = (W.W.calls || []).slice(n0).find(c => c.p === "/api/bfp/profile/shape");
    check("S4c. Save sends the chosen shape (hex)", put && put.m === "PUT" && put.body.shape === "hex", J(put));
    column = false;
    const p2 = await W.open(P.ME, "profile.html");
    await p2.waitForSelector("#avatarImg, #avatarInitials", { state: "attached", timeout: 25000 }); await sleep(1500);
    await openEdit(p2);
    const hid = await p2.evaluate(() => { const b = document.querySelector("#pfshShapes"); return !b || b.hidden; });
    check("S4d. before migration 232 (no photo_shape on the profile) the picker stays hidden", hid);

    /* S5: the helper on a visitor's view of Lee, whose shape is hex */
    const v = await W.open(P.ME, "profile.html?id=" + P.OTHER);
    await v.waitForFunction(id => { const e = document.querySelector('[data-bf-av="' + id + '"]'); return e && e.getAttribute("data-bfav-shape"); }, P.OTHER, { timeout: 15000 }).catch(() => null);
    const sh = await v.evaluate(id => [...document.querySelectorAll('[data-bf-av="' + id + '"]')].filter(e => e.offsetParent !== null).map(e => ({ s: e.getAttribute("data-bfav-shape"), m: /url\(/.test(getComputedStyle(e).webkitMaskImage || getComputedStyle(e).maskImage || "") })), P.OTHER);
    check("S5a. the shared helper gives Lee's photo on the profile the hex shape", sh.length >= 1 && sh.every(x => x.s === "hex" && x.m), J(sh));
    const places = { "scripts/bf-feed.js": 3, "scripts/bf-home-tabs.js": 2, "scripts/bf-live.js": 1, "scripts/bf-profile-shell.js": 2, "scripts/bf-reviews.js": 1, "inbox.html": 1, "home.html": 2, "profile.html": 1 };
    const missing = Object.keys(places).filter(f => { let t = ""; try { t = fs.readFileSync(path.join(H.FRONTEND, f), "utf8"); } catch (e) { /* missing */ } return (t.match(/data-bf-av[="']|avAttr\(/g) || []).length < places[f]; });
    check("S5b. the photo places listed in the report carry the helper's tag (the feed, Home, Live, the profile, reviews, Inbox)", missing.length === 0, J(missing));
    check("the pages raised no script error", W.errs.length === 0, J(W.errs.slice(0, 4)));
  } catch (e) { check("the pages ran", false, String(e && e.stack || e).replace(/\x1b\[\d+m/g, "").slice(0, 1200)); }
  finally { await W.stop(); }
  finish();
})().catch(e => { check("the check ran", false, String(e && e.stack || e).slice(0, 400)); finish(); });
