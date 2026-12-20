"use strict";
// ── Chiron, from NASA JPL Horizons data (lib/data/chiron.json) ─────────────────
//
// NAMED (Dec 19 2026, MC): NEW FILE. BEFORE no Chiron anywhere: astronomy-engine has no Chiron, and OB (Dec 18 2026)
// left it out until a real ephemeris was available ("needs Swiss Ephemeris seas_18.se1 or a JPL SPK file"). AFTER
// a table fetched once from NASA JPL Horizons (2060 Chiron, geocentric apparent ecliptic longitude and latitude of
// date, every 10 days from 1899-12-22 to 2101-01-17, UT) ships in lib/data/chiron.json, and this file reads it.
// Nothing here touches the network: the table is the only source, and outside it the answer is "unavailable",
// never a guess.
//
// THE SAME FRAME AS THE PLANETS. computeEclipticLongitudes (server.js) takes astronomy-engine's
// GeoVector(body, date, true) (geocentric, light-time and aberration corrected) and Ecliptic() (true ecliptic and
// equinox of date). Horizons' quantity 31 is the geocentric apparent position on the ecliptic of date, with
// light-time, deflection and aberration: the same frame. The report's Saturn comparison measured the two systems
// against each other at 25 dates.
//
// THE SAME RULES AS THE CHART. Houses come from My Chart's houseForLongitude (whole sign, null with no birth time);
// aspects use lib/synastry's ASPECTS and their orbs, the ones the CHART block uses for the planets; retrograde is
// the sign of the change over 6 hours, as computeRetrograde decides it for the planets.
//
// PURE. The caller passes every instant; no clock is read here.

const TABLE = require("./data/chiron.json");
const { ASPECTS } = require("./synastry");
const { houseForLongitude } = require("./oracleChart");

const DAY = 86400000;
const SIGNS = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
const T0 = Date.parse(TABLE.start);
const STEP = TABLE.stepDays * DAY;
const SCALE = TABLE.scale;
const VALID_FROM = Date.parse(TABLE.valid[0] + "T00:00:00Z");
const VALID_TO = Date.parse(TABLE.valid[1] + "T00:00:00Z") + DAY;   // exclusive: the end of 2100-12-31 UT
const RANGE_TEXT = "1900-2100";
const RETRO_STEP_MS = 6 * 60 * 60 * 1000;                              // computeRetrograde's step
const RETURN_EARLIEST_YEARS = 40;                                       // Chiron's period is about 50.7 years

const wrap = d => ((d % 360) + 360) % 360;
const msOf = t => (t instanceof Date ? t.getTime() : typeof t === "number" ? t : Date.parse(t));

function inRange(ms) { return isFinite(ms) && ms >= VALID_FROM && ms < VALID_TO; }

// Geocentric apparent ecliptic longitude and latitude (degrees) at an instant, or null outside 1900-2100.
function chironPosition(when) {
  const ms = msOf(when);
  if (!inRange(ms)) return null;
  const x = (ms - T0) / STEP;
  const i = Math.floor(x), f = x - i;
  if (i < 1 || i + 2 > TABLE.rows - 1) return null;                    // the pad rows make this unreachable in range
  const base = TABLE.lon[i] / SCALE;
  const lonAt = k => { let v = TABLE.lon[i + k] / SCALE - base; if (v > 180) v -= 360; if (v < -180) v += 360; return v; };
  const latAt = k => TABLE.lat[i + k] / SCALE;
  // 4-point Lagrange through rows i-1, i, i+1, i+2 at the fraction f of the way from row i to row i+1
  const w = [-f * (f - 1) * (f - 2) / 6, (f + 1) * (f - 1) * (f - 2) / 2, -(f + 1) * f * (f - 2) / 2, (f + 1) * f * (f - 1) / 6];
  let lon = 0, lat = 0;
  for (let k = -1; k <= 2; k++) { lon += w[k + 1] * lonAt(k); lat += w[k + 1] * latAt(k); }
  return { longitude: wrap(base + lon), latitude: lat };
}

function signAndDegree(lon) {
  const idx = Math.floor(wrap(lon) / 30);
  return { sign: SIGNS[idx], degree: Math.round((wrap(lon) - idx * 30) * 100) / 100 };
}

// Retrograde: longitude decreasing over the next 6 hours, as computeRetrograde decides it for the planets.
function chironRetrograde(when) {
  const ms = msOf(when);
  const a = chironPosition(ms), b = chironPosition(ms + RETRO_STEP_MS);
  if (!a) return null;
  if (!b) { const c = chironPosition(ms - RETRO_STEP_MS); return c ? (((a.longitude - c.longitude + 540) % 360) - 180) < 0 : null; }
  return (((b.longitude - a.longitude + 540) % 360) - 180) < 0;
}

function separation(a, b) { const d = Math.abs(wrap(a) - wrap(b)); return d > 180 ? 360 - d : d; }
function aspectOf(a, b) {
  const sep = separation(a, b);
  for (const asp of ASPECTS) { const orb = Math.abs(sep - asp.angle); if (orb <= asp.orb) return { name: asp.name, orb: orb }; }
  return null;
}

// Every instant Chiron's longitude equals `target`, from `fromMs` until `toMs` (both inside the table), to a minute.
function crossings(target, fromMs, toMs) {
  const out = [];
  const diff = ms => { const p = chironPosition(ms); return p ? ((p.longitude - target + 540) % 360) - 180 : null; };
  const step = 2 * DAY;
  let a = fromMs, da = diff(a);
  for (let b = fromMs + step; b <= toMs; b += step) {
    const db = diff(b);
    if (da != null && db != null && Math.abs(da - db) < 90 && ((da <= 0 && db > 0) || (da >= 0 && db < 0))) {
      let lo = a, hi = b, dlo = da;
      while (hi - lo > 60000) {
        const mid = (lo + hi) / 2, dm = diff(mid);
        if ((dlo <= 0 && dm > 0) || (dlo >= 0 && dm < 0)) hi = mid; else { lo = mid; dlo = dm; }
      }
      out.push(new Date(Math.round((lo + hi) / 2)));
    }
    a = b; da = db;
  }
  return out;
}

/* Chiron for a natal chart (GET /api/oracle/natal's body). `now` is the instant for "Chiron now".
   { available:false, reason:"outside_table", range } when the birth is outside 1900-2100. */
function chironForChart(natal, now) {
  if (!natal || !natal.available || !natal.utc) return { available: false, reason: "no_chart" };
  const birthMs = Date.parse(natal.utc);
  const pos = chironPosition(birthMs);
  if (!pos) return { available: false, reason: "outside_table", range: RANGE_TEXT };
  const timeKnown = !!(natal.timeKnown && natal.houses);
  const sd = signAndDegree(pos.longitude);
  const house = timeKnown ? houseForLongitude(natal.houses, pos.longitude) : null;

  const points = (natal.planets || []).filter(p => p && p.longitude != null).map(p => ({ name: p.name, longitude: p.longitude }));
  if (timeKnown && natal.ascendant) points.push({ name: "ASC", longitude: natal.ascendant.longitude });
  if (timeKnown && natal.midheaven) points.push({ name: "MC", longitude: natal.midheaven.longitude });
  const aspects = [];
  points.forEach(p => {
    const a = aspectOf(pos.longitude, p.longitude);
    if (a) aspects.push({ body: p.name, aspect: a.name, orb: Math.round(a.orb * 100) / 100, uncertain: !timeKnown && p.name === "Moon" });
  });
  aspects.sort((x, y) => x.orb - y.orb);

  // Chiron now, and the member's house it is passing through
  const nowMs = msOf(now);
  const nowPos = chironPosition(nowMs);
  const chironNow = nowPos ? Object.assign({ available: true, longitude: nowPos.longitude }, signAndDegree(nowPos.longitude), {
    retrograde: chironRetrograde(nowMs),
    house: timeKnown ? houseForLongitude(natal.houses, nowPos.longitude) : null
  }) : { available: false, reason: "outside_table", range: RANGE_TEXT };

  // the return: every pass over the natal longitude in the first window after 40 years
  const from = birthMs + RETURN_EARLIEST_YEARS * 365.25 * DAY;
  let ret = { available: false, reason: "outside_table", range: RANGE_TEXT };
  if (inRange(from)) {
    const passes = crossings(pos.longitude, from, Math.min(VALID_TO - 3 * DAY, from + 20 * 365.25 * DAY));
    if (passes.length) {
      // a retrograde loop gives up to three passes within about a year; keep the ones in the first pass's window
      const first = passes[0].getTime();
      const window = passes.filter(d => d.getTime() - first < 400 * DAY);
      const age = (first - birthMs) / (365.25 * DAY);
      ret = { available: true, date: passes[0].toISOString(), passes: window.map(d => d.toISOString()), age: Math.round(age * 10) / 10 };
    }
  }

  return {
    available: true,
    source: "NASA JPL Horizons",
    longitude: pos.longitude,
    latitude: pos.latitude,
    sign: sd.sign,
    degree: sd.degree,
    retrograde: chironRetrograde(birthMs),
    house: house,
    aspects: aspects,
    now: chironNow,
    return: ret
  };
}

module.exports = { chironPosition, chironRetrograde, chironForChart, crossings, signAndDegree, RANGE_TEXT, VALID_FROM, VALID_TO };
