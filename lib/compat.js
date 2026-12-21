/* ═══════════════════════════════════════════════════════════════════════════
   lib/compat.js — PID 2026-12-20: COMPATIBILITY between two members (members only). BEFORE: none.

   THE SCORE IS CODE, NOT THE MODEL. scoreCharts() reads both full natal charts (computeNatalChart's shape) and the
   synastry engine's aspects between them (lib/synastry.js computeSynastryAspects), and answers one 0-100 overall score
   and five 0-100 sub-scores. The same two charts always give the same numbers.
     overall        Sun-Sun, Moon-Moon, Sun-Moon both ways, the rising signs (only when both birth times are known),
                    and the balance of elements and of modalities across the ten planets
     communication  Mercury-Mercury, Mercury-Moon both ways
     trust          Saturn-Saturn, Saturn-Moon and Venus-Moon both ways
     money          Venus-Venus, Venus-Saturn both ways, and the Earth share of both charts
     drive          Mars-Mars, Mars-Sun both ways
     decisions      Mercury-Saturn both ways, Mercury-Mercury, and the rising signs when both times are known
   A planet pair with an aspect scores by its kind and how close to exact it is; a pair with none scores by the distance
   between their signs, pulled toward the middle (no aspect is a weaker claim than an aspect).

   THE READING IS TERMAXIMUS'S, ONE CALL. The TF identity core and confidentiality come first, then both members' chart
   summaries (signs, elements, the tightest aspects) and the numbers. Birth dates, times and places are never in the
   prompt, the answer or the saved row, and the parse drops any year or day-and-month a reply might hold anyway.

   SAVED PER PAIR in compat_readings (user_a < user_b) with a hash of both chart summaries; reused until either changes.
   EVERY READ AND WRITE FAILS SOFT until migration 230 is run: the reading is still made and shown, just not saved.
   ═══════════════════════════════════════════════════════════════════════════ */
"use strict";
var crypto = require("crypto");

var SCORING_VERSION = 1;
var SIGNS = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
var ELEMENT = ["fire", "earth", "air", "water"];
var MODALITY = ["cardinal", "fixed", "mutable"];
var PLANETS = ["Sun", "Moon", "Mercury", "Venus", "Mars", "Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"];
/* How a kind of aspect reads for working together, and how sign distance reads when there is no aspect. */
var ASPECT_BASE = { trine: 94, sextile: 86, conjunction: 80, opposition: 56, square: 38 };
var ASPECT_ORB = { trine: 7, sextile: 5, conjunction: 8, opposition: 8, square: 7 };
var DISTANCE_BASE = [76, 52, 72, 44, 84, 46, 58];   // 0..6 signs apart
var SUB_KEYS = ["communication", "trust", "money", "drive", "decisions"];
var SUB_NAMES = { communication: "Communication", trust: "Trust", money: "Money style", drive: "Drive", decisions: "Decisions" };

function signIndex(sign) { return SIGNS.indexOf(sign); }
function elementOf(sign) { var i = signIndex(sign); return i < 0 ? null : ELEMENT[i % 4]; }
function modalityOf(sign) { var i = signIndex(sign); return i < 0 ? null : MODALITY[i % 3]; }
function planet(chart, name) {
  var list = (chart && chart.planets) || [];
  for (var i = 0; i < list.length; i++) if (list[i] && list[i].name === name) return list[i];
  return null;
}
function signDistance(a, b) {
  var x = signIndex(a), y = signIndex(b);
  if (x < 0 || y < 0) return null;
  var d = Math.abs(x - y) % 12;
  return d > 6 ? 12 - d : d;
}
function bySigns(a, b) { var d = signDistance(a, b); return d === null ? null : DISTANCE_BASE[d]; }
function round(n) { return Math.max(0, Math.min(100, Math.round(n))); }
function mean(list) { var v = list.filter(function (x) { return typeof x === "number" && isFinite(x); }); return v.length ? v.reduce(function (s, x) { return s + x; }, 0) / v.length : null; }

/* One planet pair, chart A's p to chart B's q. Uses the synastry engine's aspect when there is one. */
function pairScore(syn, chartA, chartB, p, q) {
  var list = (syn && syn.aspects) || [];
  for (var i = 0; i < list.length; i++) {
    var asp = list[i];
    if (asp.from && asp.to && asp.from.planet === p && asp.to.planet === q && ASPECT_BASE[asp.aspect] !== undefined) {
      var base = ASPECT_BASE[asp.aspect], tight = 1 - Math.min(1, (asp.orb || 0) / (ASPECT_ORB[asp.aspect] || 8)) * 0.5;
      return 60 + (base - 60) * tight;
    }
  }
  var a = planet(chartA, p), b = planet(chartB, q);
  if (!a || !b) return null;
  var s = bySigns(a.sign, b.sign);
  return s === null ? null : 60 + (s - 60) * 0.6;
}
function both(syn, synBA, A, B, p, q) {
  return mean([pairScore(syn, A, B, p, q), pairScore(synBA, B, A, p, q)]);
}
function counts(chart, of) {
  var c = {};
  PLANETS.forEach(function (n) { var pl = planet(chart, n); var k = pl ? of(pl.sign) : null; if (k) c[k] = (c[k] || 0) + 1; });
  return c;
}
/* How alike two balances are, 0-100, with a lift for the classic complements (fire with air, earth with water). */
function balanceScore(ca, cb, keys, complements) {
  var ta = 0, tb = 0;
  keys.forEach(function (k) { ta += ca[k] || 0; tb += cb[k] || 0; });
  if (!ta || !tb) return null;
  var dist = 0;
  keys.forEach(function (k) { dist += Math.abs((ca[k] || 0) / ta - (cb[k] || 0) / tb); });
  var s = 100 - dist * 50;
  if (complements) complements.forEach(function (pair) {
    var x = ((ca[pair[0]] || 0) / ta) * ((cb[pair[1]] || 0) / tb) + ((ca[pair[1]] || 0) / ta) * ((cb[pair[0]] || 0) / tb);
    s += x * 30;
  });
  return Math.max(0, Math.min(100, s));
}
function risingOf(chart) { return chart && chart.timeKnown && chart.ascendant && chart.ascendant.sign ? chart.ascendant.sign : null; }

/* scoreCharts(A, B, computeSynastryAspects) -> { overall, subscores, rising_used, moon_uncertain, points } */
function scoreCharts(A, B, computeSynastryAspects) {
  var syn = computeSynastryAspects(A, B), synBA = computeSynastryAspects(B, A);
  var riseA = risingOf(A), riseB = risingOf(B), risingUsed = !!(riseA && riseB);
  var rising = risingUsed ? bySigns(riseA, riseB) : null;
  var risingMercury = risingUsed ? mean([bySigns(riseA, (planet(B, "Mercury") || {}).sign), bySigns(riseB, (planet(A, "Mercury") || {}).sign)]) : null;
  var el = balanceScore(counts(A, elementOf), counts(B, elementOf), ELEMENT, [["fire", "air"], ["earth", "water"]]);
  var mo = balanceScore(counts(A, modalityOf), counts(B, modalityOf), MODALITY, null);
  var parts = [
    [both(syn, synBA, A, B, "Sun", "Sun"), 0.18], [both(syn, synBA, A, B, "Moon", "Moon"), 0.18],
    [mean([pairScore(syn, A, B, "Sun", "Moon"), pairScore(syn, A, B, "Moon", "Sun")]), 0.2],
    [rising, 0.14], [el, 0.18], [mo, 0.12]
  ];
  var wsum = 0, total = 0;
  parts.forEach(function (p) { if (typeof p[0] === "number") { total += p[0] * p[1]; wsum += p[1]; } });
  var overall = wsum ? total / wsum : 50;
  var earthA = (counts(A, elementOf).earth || 0) / 10, earthB = (counts(B, elementOf).earth || 0) / 10;
  var sub = {
    communication: mean([both(syn, synBA, A, B, "Mercury", "Mercury"), both(syn, synBA, A, B, "Mercury", "Moon")]),
    trust: mean([both(syn, synBA, A, B, "Saturn", "Saturn"), both(syn, synBA, A, B, "Saturn", "Moon"), both(syn, synBA, A, B, "Venus", "Moon")]),
    money: mean([both(syn, synBA, A, B, "Venus", "Venus"), both(syn, synBA, A, B, "Venus", "Saturn"), 55 + (earthA + earthB) * 45]),
    drive: mean([both(syn, synBA, A, B, "Mars", "Mars"), both(syn, synBA, A, B, "Mars", "Sun")]),
    decisions: mean([both(syn, synBA, A, B, "Mercury", "Saturn"), both(syn, synBA, A, B, "Mercury", "Mercury"), rising, risingMercury])
  };
  var subscores = {};
  SUB_KEYS.forEach(function (k) { subscores[k] = round(typeof sub[k] === "number" ? sub[k] : 50); });
  var points = ["Sun", "Moon", "Mercury", "Venus", "Mars", "Saturn"].concat(risingUsed ? ["Rising"] : []).concat(["element balance", "modality balance"]);
  return { overall: round(overall), subscores: subscores, rising_used: risingUsed,
    moon_uncertain: !(A && A.timeKnown) || !(B && B.timeKnown), points: points, synastry: syn };
}

/* A chart with nothing that identifies a birth moment: signs and whole degrees only, for the hash and the prompt. */
function chartSummary(chart) {
  var out = { planets: {}, rising: risingOf(chart), time_known: !!(chart && chart.timeKnown) };
  PLANETS.forEach(function (n) { var p = planet(chart, n); if (p) out.planets[n] = { sign: p.sign, degree: Math.floor(Number(p.degree) || 0) }; });
  out.elements = counts(chart, elementOf);
  out.modalities = counts(chart, modalityOf);
  return out;
}
function chartHash(summaryA, summaryB) {
  return crypto.createHash("sha256").update(JSON.stringify({ v: SCORING_VERSION, a: summaryA, b: summaryB })).digest("hex");
}
function pairOf(x, y) { return x < y ? { user_a: x, user_b: y, viewerIsA: true } : { user_a: y, user_b: x, viewerIsA: false }; }

function summaryLines(label, firstName, s) {
  var pl = s.planets, line = function (n) { return pl[n] ? n + " in " + pl[n].sign : null; };
  return [label + " (" + firstName + "):",
    "  " + ["Sun", "Moon", "Mercury", "Venus", "Mars", "Saturn"].map(line).filter(Boolean).join(", ") +
      (s.rising ? ", Rising " + s.rising : ", rising sign unknown (no birth time)"),
    "  elements " + ELEMENT.map(function (e) { return e + " " + (s.elements[e] || 0); }).join(", ") +
      "; modalities " + MODALITY.map(function (m) { return m + " " + (s.modalities[m] || 0); }).join(", ")].join("\n");
}
function promptFor(core, aName, bName, sa, sb, score) {
  var asp = (score.synastry && score.synastry.aspects || []).filter(function (x) { return !x.uncertain; }).slice(0, 10).map(function (x) {
    return "  A's " + x.from.planet + " " + x.aspect + " B's " + x.to.planet + " (orb " + Math.round(x.orb * 10) / 10 + ")";
  }).join("\n");
  return core.TERMAXIMUS_IDENTITY_CORE + "\n\n" + core.TERMAXIMUS_CONFIDENTIALITY + "\n\n" +
    "Two BizForce members want to know how they would work together. Read their charts as a business partnership, plainly and kindly. " +
    "You are given chart summaries only; you have no birth dates, times or places and must never mention any.\n\n" +
    core.markData("chart summaries", summaryLines("A", aName, sa) + "\n" + summaryLines("B", bName, sb) +
      "\nTightest aspects between them:\n" + (asp || "  (none within orb)") +
      "\nScores already computed (do not change them): overall " + score.overall + ", " +
      SUB_KEYS.map(function (k) { return SUB_NAMES[k] + " " + score.subscores[k]; }).join(", ") + ".") + "\n\n" +
    "Answer with STRICT JSON only, no markdown, no code fence, exactly these keys:\n" +
    "{\"verdict\":{\"line\":\"one line\",\"sub\":\"one short sub-line\"}," +
    "\"a\":{\"sign_line\":\"\",\"disposition\":\"\",\"psychology\":\"\",\"under_pressure\":\"\"}," +
    "\"b\":{\"sign_line\":\"\",\"disposition\":\"\",\"psychology\":\"\",\"under_pressure\":\"\"}," +
    "\"communicate\":[\"\"],\"clash\":[\"\"],\"resolve\":[\"\"]," +
    "\"work_together\":[{\"who\":\"a or b\",\"role\":\"\",\"why\":\"\"}]}\n" +
    "a is " + aName + " and b is " + bName + ". Each list 3 to 5 short items. Each text at most 220 characters. Use first names. " +
    "No numerology, no birth details, no emojis.";
}

function firstJsonObject(text) {
  var start = text.indexOf("{");
  while (start !== -1) {
    var depth = 0, inStr = false, esc = false;
    for (var i = start; i < text.length; i++) {
      var ch = text[i];
      if (inStr) { if (esc) esc = false; else if (ch === "\\") esc = true; else if (ch === "\"") inStr = false; continue; }
      if (ch === "\"") inStr = true; else if (ch === "{") depth++;
      else if (ch === "}") { depth--; if (depth === 0) return text.slice(start, i + 1); }
    }
    start = text.indexOf("{", start + 1);
  }
  return null;
}
var MONTHS = "(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*";
var DATEISH = new RegExp("\\b(1[89]\\d\\d|20\\d\\d)\\b|\\b\\d{1,2}[/.-]\\d{1,2}([/.-]\\d{2,4})?\\b|\\b" + MONTHS + "\\.?\\s+\\d{1,2}(st|nd|rd|th)?\\b|\\b\\d{1,2}(st|nd|rd|th)?\\s+(of\\s+)?" + MONTHS + "\\b|\\b\\d{1,2}(:\\d\\d)\\s*(am|pm)?\\b", "gi");
function clean(s, max) {
  return String(s == null ? "" : s).replace(/[\u0000-\u001f]/g, " ").replace(DATEISH, "").replace(/\s{2,}/g, " ").trim().slice(0, max || 220);
}
function cleanList(x) { return (Array.isArray(x) ? x : []).map(function (s) { return clean(s); }).filter(Boolean).slice(0, 6); }
function cleanPerson(p) {
  p = p && typeof p === "object" ? p : {};
  return { sign_line: clean(p.sign_line, 120), disposition: clean(p.disposition), psychology: clean(p.psychology), under_pressure: clean(p.under_pressure) };
}
/* The model's reply, read robustly (fences, text around the JSON). Answers the stored reading, or null. */
function parseReading(raw) {
  var text = String(raw == null ? "" : raw).replace(/```[a-zA-Z]*/g, "").trim();
  var j = firstJsonObject(text);
  if (!j) return null;
  var o;
  try { o = JSON.parse(j); } catch (e) { return null; }
  if (!o || typeof o !== "object") return null;
  var v = o.verdict && typeof o.verdict === "object" ? o.verdict : {};
  var out = {
    verdict: { line: clean(v.line, 140), sub: clean(v.sub, 160) },
    a: cleanPerson(o.a), b: cleanPerson(o.b),
    communicate: cleanList(o.communicate), clash: cleanList(o.clash), resolve: cleanList(o.resolve),
    work_together: (Array.isArray(o.work_together) ? o.work_together : []).slice(0, 4).map(function (r) {
      r = r && typeof r === "object" ? r : {};
      return { who: r.who === "b" ? "b" : "a", role: clean(r.role, 80), why: clean(r.why) };
    }).filter(function (r) { return r.role; })
  };
  if (!out.verdict.line) return null;
  return out;
}
/* The saved reading turned to the viewer's side: who_you_are is the viewer's, who_they_are the other member's. */
function forViewer(reading, viewerIsA) {
  var you = viewerIsA ? "a" : "b", them = viewerIsA ? "b" : "a";
  return {
    verdict: reading.verdict, who_they_are: reading[them], who_you_are: reading[you],
    how_you_communicate: reading.communicate, where_you_clash: reading.clash, how_to_resolve: reading.resolve,
    how_to_work_together: reading.work_together.map(function (r) { return { you: r.who === you, role: r.role, why: r.why }; })
  };
}
function missingTable(error) {
  var t = String((error && ((error.code || "") + " " + (error.message || ""))) || "");
  return /42P01|PGRST205|does not exist|Could not find the table|schema cache/i.test(t);
}
function firstName(name, handle) {
  var n = String(name || "").trim().split(/\s+/)[0];
  return n || (handle ? "@" + handle : "this member");
}

/* ═══ the routes ═══
   deps: sb, requireAuth, requireActiveSubscription, aiLimiter, planOf, pagePublic, chartOf(userId) -> chart | null
   (computeNatalChart from oracle_sync; null without birth data), computeSynastryAspects, core (lib/termaximusCore),
   callModel(prompt, userId) -> { text, model }, now(). */
function mountCompatRoutes(app, deps) {
  var sb = deps.sb;
  async function profileOf(userId) {
    try {
      var r = await sb.from("bf_profiles").select("display_name, username, avatar_url").eq("user_id", userId).maybeSingle();
      if (!r.error && r.data) return { name: r.data.display_name || null, handle: r.data.username || null, photo: r.data.avatar_url || null };
    } catch (e) { /* blanks */ }
    return { name: null, handle: null, photo: null };
  }
  async function compatOpen(userId) {
    try {
      var r = await sb.from("member_ids").select("card").eq("user_id", userId).maybeSingle();
      if (r.error) return missingTable(r.error) ? null : false;
      return !!(r.data && r.data.card && r.data.card.compat !== false);
    } catch (e) { return false; }
  }
  async function readSaved(pair, hash) {
    try {
      var r = await sb.from("compat_readings").select("score, subscores, reading, model, chart_hash, created_at")
        .eq("user_a", pair.user_a).eq("user_b", pair.user_b).maybeSingle();
      if (r.error || !r.data || r.data.chart_hash !== hash) return null;
      return r.data;
    } catch (e) { return null; }
  }
  async function save(pair, hash, score, reading, model) {
    try {
      var row = { user_a: pair.user_a, user_b: pair.user_b, chart_hash: hash, score: score.overall, subscores: score.subscores,
        reading: reading, model: model || null, created_at: new Date(typeof deps.now === "function" ? deps.now() : Date.now()).toISOString() };
      var r = await sb.from("compat_readings").upsert(row, { onConflict: "user_a,user_b" });
      return !r.error;
    } catch (e) { return false; }
  }

  /* Everything both routes share: the gates past the middleware, both charts and the score. */
  async function prepare(req) {
    var me = req.user.id, them = String(req.params.userId || "").toLowerCase();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(them) || them === me) return { status: 400, body: { error: "Choose another member's card.", reason: "self" } };
    var plan = null;
    try { plan = await deps.planOf(them); } catch (e) { plan = null; }
    if (!plan || plan.active !== true || !(await deps.pagePublic(them))) return { status: 404, body: { error: "That member's card is not available.", reason: "not_member" } };
    var you = await profileOf(me), other = await profileOf(them);
    var otherFirst = firstName(other.name, other.handle);
    var open = await compatOpen(them);
    if (open === false) return { status: 200, body: { available: false, reason: "closed", message: otherFirst + " has not opened compatibility readings." } };
    var A = await deps.chartOf(me), B = await deps.chartOf(them);
    var people = { you: { name: you.name, handle: you.handle, photo: you.photo, sun: A ? (planet(A, "Sun") || {}).sign || null : null },
      them: { name: other.name, handle: other.handle, photo: other.photo, sun: B ? (planet(B, "Sun") || {}).sign || null : null, first_name: otherFirst } };
    if (!A || !B) return { status: 200, body: { available: false, reason: "no_birth_data", missing: !A ? "you" : "them", people: people,
      message: !A ? "Add your birth details in your Oracle profile to read your compatibility." : otherFirst + " has not added birth details yet, so there is nothing to compare." } };
    var pair = pairOf(me, them);
    var first = pair.viewerIsA ? A : B, second = pair.viewerIsA ? B : A;
    var score = scoreCharts(first, second, deps.computeSynastryAspects);
    var sa = chartSummary(first), sbb = chartSummary(second);
    return { me: me, them: them, pair: pair, score: score, sa: sa, sb: sbb, hash: chartHash(sa, sbb), people: people,
      names: { a: firstName(pair.viewerIsA ? you.name : other.name, pair.viewerIsA ? you.handle : other.handle),
        b: firstName(pair.viewerIsA ? other.name : you.name, pair.viewerIsA ? other.handle : you.handle) } };
  }
  function answer(p, reading, cached) {
    return { available: true, cached: cached, score: p.score.overall, subscores: p.score.subscores, subscore_names: SUB_NAMES,
      rising_used: p.score.rising_used,
      rising_note: p.score.rising_used ? null : "Without both birth times the rising signs are left out.",
      read_points: p.score.points, people: p.people, reading: reading ? forViewer(reading, p.pair.viewerIsA) : null };
  }

  /* GET: the saved reading when it is still current (no model call); else the score and { reading: null }. */
  app.get("/api/compat/:userId", deps.requireAuth, deps.requireActiveSubscription, async function (req, res) {
    try {
      var p = await prepare(req);
      if (p.status) return res.status(p.status).json(p.body);
      var saved = await readSaved(p.pair, p.hash);
      return res.json(answer(p, saved ? saved.reading : null, !!saved));
    } catch (e) { return res.status(503).json({ error: "Compatibility is not available just now.", reason: "unavailable" }); }
  });
  /* POST: the reading, from the saved row when current, else one Termaximus call (rate-limited and under the spend caps). */
  app.post("/api/compat/:userId", deps.requireAuth, deps.requireActiveSubscription, deps.aiLimiter, async function (req, res) {
    try {
      var p = await prepare(req);
      if (p.status) return res.status(p.status).json(p.body);
      var saved = await readSaved(p.pair, p.hash);
      if (saved) return res.json(answer(p, saved.reading, true));
      var out = await deps.callModel(promptFor(deps.core, p.names.a, p.names.b, p.sa, p.sb, p.score), p.me);
      var reading = parseReading(out && out.text);
      if (!reading) return res.status(502).json({ error: "Termaximus could not finish this reading. Try again in a moment.", reason: "model" });
      await save(p.pair, p.hash, p.score, reading, out && out.model);
      return res.json(answer(p, reading, false));
    } catch (e) {
      var msg = e && e.status === 429 ? e.message : "Compatibility is not available just now.";
      return res.status(e && e.status === 429 ? 429 : 503).json({ error: msg, reason: "unavailable" });
    }
  });
}

module.exports = {
  SCORING_VERSION: SCORING_VERSION, SUB_KEYS: SUB_KEYS, SUB_NAMES: SUB_NAMES, ASPECT_BASE: ASPECT_BASE, DISTANCE_BASE: DISTANCE_BASE,
  scoreCharts: scoreCharts, chartSummary: chartSummary, chartHash: chartHash, pairOf: pairOf, promptFor: promptFor,
  parseReading: parseReading, forViewer: forViewer, elementOf: elementOf, modalityOf: modalityOf, firstName: firstName,
  mountCompatRoutes: mountCompatRoutes
};
