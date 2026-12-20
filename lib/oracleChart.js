"use strict";
// ── The Oracle's CHART block — the whole chart My Chart shows, for Termaximus ─
//
// NAMED (Dec 17 2026, OB): NEW FILE. BEFORE POST /api/oracle's prompt carried the
// natal positions (NATAL CHART) and the numerology systems (NUMEROLOGICAL
// SIGNATURE) only: no Divine Triangle blueprint (its lines, centres and
// processes; the prompt's "apex 4" was the simple birth-date triangle's apex,
// not My Chart's Life Lesson 37/1), no planet houses, no retrograde flags, no
// aspects, no nodes or Lilith, no element balance, no sigil, no Tzolk'in, no
// name values of their own, no sky today, no saved partners. AFTER server.js
// adds the block this file builds right after NATAL CHART.
//
// PURE. The server reads and computes the inputs (the natal chart, the
// numerology systems, the sky now, the saved partners' synastry) and passes them
// in; nothing here reads a database, the network or a clock. The same inputs
// always give the same block.
//
// THE SAME AS MY CHART. Every figure My Chart draws is produced here by a port of
// its own code (mychart.html): houseForLongitude, mcFullValue's "unreduced/
// reduced", the sigil's geometry (sigilPoint, sigilN, sigilStarVertices,
// sigilStarCycles, the Chaldean trace, the axes, the Life Path figure) and the
// Tzolk'in (gregorianToJDN, mayanFromJdn's tzolkin part, TZOLKIN_NAMES).
// scripts/checkOracleChart.js runs My Chart's own functions on the same seeker
// and requires identical results.
//
// SHORT ON PURPOSE. Every line costs input tokens on every question, so each
// item is said once, in the plainest compact form, and nothing in NATAL CHART or
// NUMEROLOGICAL SIGNATURE is repeated here.

const { ASPECTS } = require("./synastry");
const { DateTime } = require("luxon");   // NAMED (Dec 19 2026, MCB): the next 30 days by the member's calendar day. BEFORE not required

const SIGNS = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
const ELEMENT = ["Fire", "Earth", "Air", "Water"];               // by sign index % 4
const MODALITY = ["Cardinal", "Fixed", "Mutable"];               // by sign index % 3
// Rulers: the traditional ruler, then the modern co-ruler where there is one.
const RULERS = {
  Aries: "Mars", Taurus: "Venus", Gemini: "Mercury", Cancer: "Moon", Leo: "Sun", Virgo: "Mercury",
  Libra: "Venus", Scorpio: "Mars/Pluto", Sagittarius: "Jupiter", Capricorn: "Saturn", Aquarius: "Saturn/Uranus", Pisces: "Jupiter/Neptune"
};
const SLOW = ["Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"];   // the transits named: the slow planets
const TRANSIT_ORB = 2;                                              // degrees, for a transit to be named
const PARTNER_ASPECTS = 3;                                          // the tightest aspects named per saved partner
const PARTNERS_MAX = 8;                                             // saved partners named

const wrap = d => ((d % 360) + 360) % 360;
const r2 = n => (Math.round(Number(n) * 100) / 100).toFixed(2);
const r1 = n => (Math.round(Number(n) * 10) / 10).toFixed(1);
function signDeg(lon) { const w = wrap(lon), i = Math.floor(w / 30); return SIGNS[i] + " " + r1(w - i * 30); }
function separation(a, b) { const d = Math.abs(wrap(a) - wrap(b)); return d > 180 ? 360 - d : d; }
function aspectOf(a, b, orbs) {
  const sep = separation(a, b);
  for (const asp of ASPECTS) { const orb = Math.abs(sep - asp.angle); if (orb <= (orbs === undefined ? asp.orb : orbs)) return { name: asp.name, orb }; }
  return null;
}

/* ── My Chart's houseForLongitude, line for line (mychart.html) ── */
function houseForLongitude(houses, longitude) {
  if (!houses || houses.length !== 12 || longitude == null) return null;
  var sorted = houses.slice().sort(function (a, b) { return a.longitude - b.longitude; });
  var lon = ((longitude % 360) + 360) % 360;
  for (var i = 0; i < sorted.length; i++) {
    var start = sorted[i].longitude;
    var end   = sorted[(i + 1) % sorted.length].longitude;
    if (start < end) {
      if (lon >= start && lon < end) return sorted[i].house;
    } else {
      if (lon >= start || lon < end) return sorted[i].house;
    }
  }
  return null;
}

/* ── My Chart's mcFullValue display: "unreduced/reduced", or the one number when they are equal ── */
function full(obj) {
  if (!obj || obj.reduced == null) return "?";
  return (obj.unreduced === obj.reduced) ? String(obj.reduced) : (obj.unreduced + "/" + obj.reduced);
}

/* ── The sigil's geometry, ported from mychart.html (SIGIL_* and the sigil functions) ── */
const SIGIL_CX = 160, SIGIL_CY = 160;
const SIGIL_CHALDEAN_ORDER = ["Saturn", "Jupiter", "Mars", "Sun", "Venus", "Mercury", "Moon"];
const SIGIL_MASTER_REDUCTION = { 11: 2, 22: 4, 33: 6 };
function sigilPoint(longitudeDeg, radius) {
  var angle = (180 + Number(longitudeDeg)) * Math.PI / 180;
  return { x: SIGIL_CX + radius * Math.cos(angle), y: SIGIL_CY - radius * Math.sin(angle) };
}
function sigilN(n) { return Math.round(Number(n) * 100) / 100; }
function sigilStarVertices(n, radius) {
  var pts = [];
  for (var k = 0; k < n; k++) {
    var angle = (90 + k * (360 / n)) * Math.PI / 180;
    pts.push({ x: SIGIL_CX + radius * Math.cos(angle), y: SIGIL_CY - radius * Math.sin(angle) });
  }
  return pts;
}
function sigilStarCycles(n) {
  var cycles = [], seen = {};
  for (var start = 0; start < n; start++) {
    if (seen[start]) continue;
    var cycle = [], i = start;
    do { seen[i] = true; cycle.push(i); i = (i + 2) % n; } while (i !== start);
    cycles.push(cycle);
  }
  return cycles;
}
// What My Chart draws, as data: the trace's segments (from, to, the canonical step or "", the coordinates), the axes,
// the Life Path figure (its marks' coordinates). null when there is no chart, as buildSigilSvg returns null.
function computeSigil(natal, lifePathRaw) {
  if (!natal || !natal.available) return null;
  const planets = Array.isArray(natal.planets) ? natal.planets : [];
  const byName = {};
  planets.forEach(function (p) { if (p && p.name) byName[p.name] = p; });
  const tracePts = [];
  SIGIL_CHALDEAN_ORDER.forEach(function (name) { const p = byName[name]; if (p && p.longitude != null) tracePts.push({ name: name, pt: sigilPoint(p.longitude, 120) }); });
  const trace = [];
  for (let si = 0; si < tracePts.length - 1; si++) {
    const a = tracePts[si], b = tracePts[si + 1], fromIdx = SIGIL_CHALDEAN_ORDER.indexOf(a.name), toIdx = SIGIL_CHALDEAN_ORDER.indexOf(b.name);
    trace.push({ from: a.name, to: b.name, step: (fromIdx >= 0 && toIdx === fromIdx + 1) ? String(fromIdx) : "", x1: sigilN(a.pt.x), y1: sigilN(a.pt.y), x2: sigilN(b.pt.x), y2: sigilN(b.pt.y) });
  }
  const axes = [];
  [["ASC", natal.ascendant], ["MC", natal.midheaven]].forEach(function (kv) {
    const o = kv[1]; if (!o || o.longitude == null) return;
    const a = sigilPoint(o.longitude, 140), b = sigilPoint(Number(o.longitude) + 180, 140);
    axes.push({ key: kv[0], x1: sigilN(a.x), y1: sigilN(a.y), x2: sigilN(b.x), y2: sigilN(b.y) });
  });
  let figure = null;
  const lifePath = (lifePathRaw == null) ? null : Number(lifePathRaw);
  if (lifePath != null && isFinite(lifePath) && lifePath > 0) {
    const isMaster = SIGIL_MASTER_REDUCTION.hasOwnProperty(lifePath), points = isMaster ? SIGIL_MASTER_REDUCTION[lifePath] : lifePath;
    const verts = sigilStarVertices(points, 70), P = v => sigilN(v.x) + "," + sigilN(v.y);
    let marks;
    if (points === 1) marks = ["point " + P(verts[0])];
    else if (points === 2) marks = ["line " + P(verts[0]) + " " + P(verts[1])];
    else if (points < 5) marks = ["polygon " + verts.map(P).join(" ")];
    else marks = sigilStarCycles(points).map(c => "polygon " + c.map(i => P(verts[i])).join(" "));
    figure = { lifePath: lifePath, points: points, master: isMaster, cycles: points >= 5 ? sigilStarCycles(points).length : 1, marks: marks };
  }
  return { trace: trace, start: tracePts.length ? tracePts[0].name : null, end: tracePts.length > 1 ? tracePts[tracePts.length - 1].name : null, axes: axes, figure: figure };
}
function figureWords(f) {
  if (!f) return "no Life Path figure";
  const shape = f.points === 1 ? "a single point" : f.points === 2 ? "a line" : f.points === 3 ? "a triangle" : f.points === 4 ? "a square" :
    (f.cycles === 1 ? "a {" + f.points + "/2} star" : "a {" + f.points + "/2} star of " + f.cycles + " figures");
  return shape + " from Life Path " + f.lifePath + (f.master ? " (master number, drawn in gold)" : "");
}

/* ── The Tzolk'in, ported from mychart.html (gregorianToJDN, mayanFromJdn's tzolkin, TZOLKIN_NAMES; GMT correlation) ── */
const MAYA_EPOCH_JDN = 584283;
const TZOLKIN_NAMES = ["Imix", "Ik", "Akbal", "Kan", "Chicchan", "Cimi", "Manik", "Lamat", "Muluc", "Oc", "Chuen", "Eb", "Ben", "Ix", "Men", "Cib", "Caban", "Etznab", "Cauac", "Ahau"];
function gregorianToJDN(year, month, day) {
  var a = Math.floor((14 - month) / 12);
  var y = year + 4800 - a;
  var m = month + 12 * a - 3;
  return day + Math.floor((153 * m + 2) / 5) + 365 * y + Math.floor(y / 4) - Math.floor(y / 100) + Math.floor(y / 400) - 32045;
}
// birthDate "YYYY-MM-DD" (My Chart reads it as that local calendar day)
function computeTzolkin(birthDate) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(birthDate || ""));
  if (!m) return null;
  const totalDays = gregorianToJDN(Number(m[1]), Number(m[2]), Number(m[3])) - MAYA_EPOCH_JDN;
  const mod = function (n, k) { return ((n % k) + k) % k; };
  return { daySign: TZOLKIN_NAMES[mod(totalDays + 19, 20)], tone: mod(totalDays + 3, 13) + 1, kin: mod(totalDays + 159, 260) + 1 };
}

/* ── The Moon's mean node and mean apogee (Black Moon Lilith), from the instant ──
   Mean elements (Meeus, Astronomical Algorithms, 2nd ed., ch. 47; Chapront ELP-2000/82): T in Julian centuries from J2000.
   UT stands in for TT: the difference (under 2 minutes in 1700-2200) moves either point by under 0.005 degrees. */
function meanNodeAndLilith(utcIso) {
  const ms = Date.parse(utcIso);
  if (!isFinite(ms)) return null;
  const T = (ms / 86400000 + 2440587.5 - 2451545.0) / 36525;
  const node = wrap(125.0445479 - 1934.1362891 * T + 0.0020754 * T * T + T * T * T / 467441 - T * T * T * T / 60616000);
  const perigee = wrap(83.3532465 + 4069.0137287 * T - 0.0103200 * T * T - T * T * T / 80053 + T * T * T * T / 18999000);
  return { northNode: node, southNode: wrap(node + 180), lilith: wrap(perigee + 180) };
}

/* ── the block ──
   d: { natal, systems, lifePath, birthDate, sky: { planets:[{name,longitude,retrograde}], moon:{phaseName,illuminatedFraction,phaseAngle} } | null,
        partners: [{ label, timeKnown, synastry }] | null, partnersUnreadable: bool,
        chiron: lib/chiron chironForChart's object | null, ahead: lib/skyCalendar skyCalendar's object | { unreadable: true } | null }
   NAMED (Dec 19 2026, MC): BEFORE the last line ended "partnersUnreadable: bool }" (no chiron, no ahead) */
function buildOracleChartBlock(d) {
  const L = ["", "", "CHART (the rest of what My Chart shows, computed from the same data; use these figures, never contradict or reinvent them):"];
  const natal = d.natal && d.natal.available ? d.natal : null;
  const timeKnown = !!(natal && natal.timeKnown && natal.houses);
  const sys = d.systems || {};

  // Divine Triangle blueprint, labelled as My Chart labels it
  const bp = sys.divineTriangleBlueprint;
  if (bp && bp.lines && bp.centers) {
    L.push("Divine Triangle blueprint (My Chart's figure): lines (letter value, ages): " +
      bp.lines.map(l => l.id + " " + String(l.letter || "").toUpperCase() + " " + (l.ordinal === l.reduced ? String(l.reduced) : l.ordinal + "/" + l.reduced) + " " + l.ageRange).join("; ") + ".");
    if (bp.interior) L.push("Interior: Birth Month " + full(bp.interior.AD) + ", Birth Day " + full(bp.interior.DG) + ", Birth Year " + full(bp.interior.AG) + ".");
    L.push("Centres: The Youth Square " + full(bp.centers.youth) + ", The Power Square " + full(bp.centers.power) + ", The Wisdom Square " + full(bp.centers.wisdom) +
      ", Your Life Lesson " + full(bp.centers.triangle) + " (the triangle's centre).");
    const pr = bp.processes || {};
    const rows = (res) => res.slice().sort((a, b) => a.age - b.age).map(r => r.age + "=" + full(r.type)).join(" ");
    if (pr.major) L.push("Major Process (age=experience): " + pr.major.map(m => m.lineId + " " + rows(m.results)).join("; ") + ".");
    if (pr.minor) L.push("Minor Process (age=experience): " + pr.minor.map(m => m.lineId + " " + rows(m.results)).join("; ") + ".");
  }
  // the simple birth-date triangle, named apart from the blueprint
  const dt = sys.divineTriangle;
  if (dt) {
    L.push("Simple birth-date triangle (a separate figure; its apex is NOT the Life Lesson): Base (Month · Day · Year) " + (dt.base || []).join("-") +
      ", Second Row " + (dt.secondRow || []).join("-") + ", Apex " + dt.apex + "; Inclusion Table " +
      Object.keys(dt.inclusionTable || {}).map(k => k + ":" + dt.inclusionTable[k]).join(" ") + "; Karmic Lessons " + ((dt.karmicLessons || []).length ? dt.karmicLessons.join(", ") : "none") + ".");
  }

  if (natal) {
    const planets = (natal.planets || []).filter(p => p && p.longitude != null);
    if (timeKnown) {
      L.push("Planet houses (whole sign): " + planets.map(p => p.name + " " + houseForLongitude(natal.houses, p.longitude)).join(", ") + ".");
      L.push("House rulers: " + natal.houses.map(h => h.house + " " + h.sign + " " + RULERS[h.sign]).join("; ") + ".");
      const ascSign = natal.ascendant && natal.ascendant.sign, cr = ascSign ? RULERS[ascSign].split("/") : [];
      if (cr.length) {
        const where = n => { const p = planets.filter(x => x.name === n)[0]; return p ? n + " in " + p.sign + " H" + houseForLongitude(natal.houses, p.longitude) : n; };
        L.push("Chart ruler: " + where(cr[0]) + (cr[1] ? " (modern co-ruler " + where(cr[1]) + ")" : "") + ".");
      }
    } else {
      L.push("No birth time: no houses, planet houses, house rulers, angles or chart ruler (see NOON DEFAULT above).");
    }
    const retro = planets.filter(p => p.retrograde === true).map(p => p.name);
    L.push("Retrograde at birth: " + (retro.length ? retro.join(", ") : "none") + ".");
    // aspects among the planets and (with a birth time) the angles
    const pts = planets.map(p => ({ name: p.name, lon: p.longitude }));
    if (timeKnown && natal.ascendant) pts.push({ name: "ASC", lon: natal.ascendant.longitude });
    if (timeKnown && natal.midheaven) pts.push({ name: "MC", lon: natal.midheaven.longitude });
    const asp = [];
    for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) {
      const a = aspectOf(pts[i].lon, pts[j].lon);
      if (a) asp.push(pts[i].name + " " + a.name + " " + pts[j].name + " " + r2(a.orb) + (!timeKnown && (pts[i].name === "Moon" || pts[j].name === "Moon") ? " (Moon uncertain)" : ""));
    }
    L.push("Aspects (orb in degrees; orbs conjunction and opposition 8, square and trine 7, sextile 5): " + (asp.length ? asp.join("; ") : "none") + ".");
    const nl = meanNodeAndLilith(natal.utc);
    if (nl) {
      const h = lon => timeKnown ? " H" + houseForLongitude(natal.houses, lon) : "";
      L.push("Mean North Node " + signDeg(nl.northNode) + h(nl.northNode) + ", South Node " + signDeg(nl.southNode) + h(nl.southNode) + ", mean Black Moon Lilith " + signDeg(nl.lilith) + h(nl.lilith) + ".");
    }
    const el = [0, 0, 0, 0], mo = [0, 0, 0];
    planets.forEach(p => { const i = Math.floor(wrap(p.longitude) / 30); el[i % 4]++; mo[i % 3]++; });
    L.push("Balance of the 10 planets: " + ELEMENT.map((n, i) => n + " " + el[i]).join(", ") + "; " + MODALITY.map((n, i) => n + " " + mo[i]).join(", ") + ".");
    const sg = computeSigil(natal, d.lifePath);
    if (sg) L.push("Sigil (My Chart's): the trace in Chaldean order " + [sg.start].concat(sg.trace.map(t => t.to)).filter(Boolean).join(" > ") +
      " (slowest to fastest; Uranus, Neptune and Pluto plotted, not traced); " + (sg.axes.length ? sg.axes.map(a => a.key).join(" and ") + " axes drawn; " : "no axes (no birth time); ") + "at its centre " + figureWords(sg.figure) + ".");
  }

  const tz = computeTzolkin(d.birthDate);
  if (tz) L.push("Tzolk'in (My Chart's): " + tz.tone + " " + tz.daySign + " · Kin " + tz.kin + ".");
  const nv = (o, what) => o && o.available ? "total " + o.total + ", reduced " + o.reduced : "not given (no " + what + " saved)";
  L.push("Hebrew name: gematria " + nv(sys.hebrewGematria, "Hebrew name") + "; mispar gadol " + nv(sys.misparGadol, "Hebrew name") + ".");
  L.push("Greek name (isopsephy): " + nv(sys.isopsephy, "Greek name") + ".");
  L.push("Arabic name (abjad): " + nv(sys.abjad, "Arabic name") + ".");

  const sky = d.sky;
  if (sky && sky.moon && sky.moon.phaseName) {
    const moonNow = (sky.planets || []).filter(p => p.name === "Moon")[0];
    L.push("Moon today: " + sky.moon.phaseName + ", " + Math.round(Number(sky.moon.illuminatedFraction) * 100) + "% lit" + (moonNow ? ", in " + signDeg(moonNow.longitude) : "") + ".");
  }
  if (sky && sky.planets && sky.planets.length && natal) {
    const targets = (natal.planets || []).filter(p => p && p.longitude != null).map(p => ({ name: p.name, lon: p.longitude }));
    if (timeKnown && natal.ascendant) targets.push({ name: "ASC", lon: natal.ascendant.longitude });
    if (timeKnown && natal.midheaven) targets.push({ name: "MC", lon: natal.midheaven.longitude });
    const tr = [];
    sky.planets.filter(p => SLOW.indexOf(p.name) !== -1).forEach(p => targets.forEach(t => {
      const a = aspectOf(p.longitude, t.lon, TRANSIT_ORB);
      if (a) tr.push({ orb: a.orb, s: p.name + (p.retrograde ? " (R)" : "") + " " + a.name + " natal " + t.name + " " + r2(a.orb) });
    }));
    tr.sort((x, y) => x.orb - y.orb);
    L.push("Transits now (Jupiter to Pluto, orb up to " + TRANSIT_ORB + "): " + (tr.length ? tr.map(x => x.s).join("; ") : "none") + ". Sky now: " +
      sky.planets.map(p => p.name + " " + signDeg(p.longitude) + (p.retrograde ? " R" : "")).join(", ") + ".");
  }

  /* NAMED (Dec 19 2026, MC): CHIRON AND THE NEXT 30 DAYS. BEFORE neither was in the block (Chiron had no ephemeris). AFTER
     d.chiron (lib/chiron.js, NASA JPL Horizons data, the object GET /api/oracle/natal carries) and d.ahead (lib/skyCalendar.js,
     the source of My Chart's Cosmic Calendar, 30 days, UTC dates), each one compact line; unread or out of range is said so. */
  const ch = d.chiron;
  if (natal && ch) {
    if (!ch.available) L.push("Chiron: " + (ch.reason === "outside_table" ? "unavailable (the NASA JPL table covers " + (ch.range || "1900-2100") + ")" : "could not be read just now") + ". Do not guess it.");
    else {
      const hc = n => (n != null ? " H" + n : "");
      const nw = ch.now && ch.now.available ? "Chiron now " + signDeg(ch.now.longitude) + (ch.now.retrograde ? " R" : "") + (ch.now.house != null ? ", transiting H" + ch.now.house : "") : "Chiron now unavailable";
      const rt = ch.return && ch.return.available ? "return " + ch.return.passes.map(x => x.slice(0, 10)).join(", ") + " (age " + ch.return.age + ")" : "return unavailable (after 2100)";
      L.push("Chiron (NASA JPL Horizons): " + signDeg(ch.longitude) + hc(ch.house) + (ch.retrograde ? " R" : "") + "; aspects " +
        (ch.aspects && ch.aspects.length ? ch.aspects.map(a => a.aspect + " " + a.body + " " + r2(a.orb) + (a.uncertain ? " (Moon uncertain)" : "")).join(", ") : "none") + "; " + nw + "; " + rt + ".");
    }
  }
  const ah = d.ahead;
  if (ah && ah.unreadable) L.push("Next 30 days: could not be read just now. Do not guess the sky ahead.");
  else if (ah && ah.from) {
    // NAMED (Dec 19 2026, MCB): BEFORE day = the UTC date (s.slice(0, 10)) and the line said "(UTC)". AFTER each instant's date in the
    // member's zone (ah.zone, checked by the server; UTC when missing), and the line names that zone.
    const zone = typeof ah.zone === "string" && ah.zone ? ah.zone : "UTC";
    const day = s => { const t = DateTime.fromISO(String(s), { zone: zone }); return t.isValid ? t.toISODate() : String(s).slice(0, 10); }, hm = lon => (natal && timeKnown ? " H" + houseForLongitude(natal.houses, lon) : "");
    const st = (ah.stations || []).map(s => s.body + " " + (s.kind === "retrograde" ? "R" : "D") + " " + day(s.at) + " " + s.sign + " " + r1(s.degree) + hm(s.longitude));
    const rx = (ah.retrogrades || []).filter(p => p.start < ah.to && p.end > ah.from).map(p => p.body + " " + day(p.start) + " to " + day(p.end));
    const mo = (ah.moons || []).map(m => (m.kind === "full" ? "Full " : "New ") + day(m.at) + " " + m.sign + " " + r1(m.degree) + hm(m.longitude));
    const se = (ah.seasons || []).map(s => s.name + " " + day(s.at));
    const ec = (ah.eclipses || []).map(e => e.kind + " " + e.type + " eclipse " + day(e.at) + " " + e.sign + " " + r1(e.degree) + hm(e.longitude));
    const po = (ah.portals || []).map(p => p.name + " " + p.date + " (universal " + p.universal + ")");
    L.push("Next 30 days (" + zone + "): stations (R retrograde, D direct) " + (st.length ? st.join(", ") : "none") + "; retrograde " + (rx.length ? rx.join(", ") : "none") + "; moons " + (mo.length ? mo.join(", ") : "none") +
      "; seasons " + (se.length ? se.join(", ") : "none") + "; eclipses " + (ec.length ? ec.join(", ") : "none") + "; portals " + (po.length ? po.join(", ") : "none") + ".");
  }

  if (d.partnersUnreadable) L.push("Saved partners: could not be read just now. Do not guess them.");
  else if (d.partners) {
    if (!d.partners.length) L.push("Saved partners: none.");
    else L.push("Saved partners (synastry, the seeker's planet first, tightest " + PARTNER_ASPECTS + "): " + d.partners.slice(0, PARTNERS_MAX).map(p => {
      const s = p.synastry;
      if (!s || !s.available) return p.label + ": no chart (" + (p.reason || "place unresolved") + ")";
      const top = (s.aspects || []).slice(0, PARTNER_ASPECTS).map(a => a.from.planet + " " + a.aspect + " their " + a.to.planet + " " + r2(a.orb) + (a.uncertain ? " (Moon uncertain)" : ""));
      return p.label + (p.timeKnown ? "" : " (birth time unknown)") + ": " + (top.length ? top.join(", ") : "no aspects");
    }).join("; ") + (d.partners.length > PARTNERS_MAX ? "; and " + (d.partners.length - PARTNERS_MAX) + " more" : "") + ".");
  }
  return L.join("\n");
}

module.exports = { buildOracleChartBlock, computeSigil, computeTzolkin, houseForLongitude, meanNodeAndLilith, full, PARTNERS_MAX };
