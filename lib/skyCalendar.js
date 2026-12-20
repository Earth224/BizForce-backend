"use strict";
// ── The Cosmic Calendar: the real sky ahead, from astronomy-engine (no network) ──
//
// NAMED (Dec 19 2026, MC): NEW FILE. BEFORE nothing listed the sky ahead: My Chart showed today's Moon and the
// Oracle's CHART block the sky now. AFTER this file lists, for any window:
//   stations   every planet's stations (retrograde and direct), with the retrograde periods they bound
//   moons      every new and full Moon: the exact instant, the percent lit, the Moon's longitude
//   seasons    the equinoxes and solstices
//   eclipses   solar (global) and lunar eclipses: kind, peak instant, the Sun's or Moon's longitude
//   portals    number portals (month equals day, repeating digits, the 8/8 Lion's Gate), by local calendar date
// GET /api/oracle/sky serves the next 12 months to My Chart; the Oracle's CHART block names the next 30 days.
//
// THE SAME SKY AS THE CHART. Longitudes are computeEclipticLongitudes' (server.js): astronomy-engine
// GeoVector(body, date, true) then Ecliptic(), the true ecliptic of date. Retrograde is computeRetrograde's rule: the
// longitude decreasing over the next 6 hours. A station is the instant that rule changes its answer, found to the
// minute by halving.
//
// PURE. Every instant comes from the caller; no clock is read here.

const Astronomy = require("astronomy-engine");
const { DateTime } = require("luxon");

const DAY = 86400000;
const STEP_6H = 6 * 60 * 60 * 1000;
const SIGNS = ["Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius", "Capricorn", "Aquarius", "Pisces"];
const STATION_BODIES = ["Mercury", "Venus", "Mars", "Jupiter", "Saturn", "Uranus", "Neptune", "Pluto"];

const wrap = d => ((d % 360) + 360) % 360;
function lonOf(name, ms) {
  const vec = Astronomy.GeoVector(Astronomy.Body[name], new Date(ms), true);
  return Astronomy.Ecliptic(vec).elon;
}
// computeRetrograde's rule for one body
function retroAt(name, ms) {
  let d = lonOf(name, ms + STEP_6H) - lonOf(name, ms);
  d = ((d + 180) % 360 + 360) % 360 - 180;
  return d < 0;
}
function signOf(lon) { return SIGNS[Math.floor(wrap(lon) / 30)]; }
function degOf(lon) { return Math.round((wrap(lon) % 30) * 10) / 10; }
const iso = ms => new Date(Math.round(ms)).toISOString();

// The instant the retrograde rule flips between a and b (a's answer is ra), to a minute.
function flip(name, a, b, ra) {
  while (b - a > 60000) { const m = (a + b) / 2; if (retroAt(name, m) === ra) a = m; else b = m; }
  return Math.round((a + b) / 2 / 60000) * 60000;
}

/* Stations and retrograde periods of the eight planets between fromMs and toMs.
   A planet already retrograde at fromMs gets a period whose start is the station before fromMs (searched back up
   to 200 days), marked started_before. A period still running at toMs is followed to its direct station (up to 200
   days on), marked ends_after. */
function stations(fromMs, toMs) {
  const out = [], periods = [];
  STATION_BODIES.forEach(function (name) {
    const marks = [];
    let prev = retroAt(name, fromMs);
    for (let t = fromMs + DAY; t <= toMs + DAY; t += DAY) {
      const now = retroAt(name, Math.min(t, toMs));
      if (now !== prev) { const at = flip(name, t - DAY, Math.min(t, toMs), prev); marks.push({ at: at, kind: now ? "retrograde" : "direct" }); prev = now; }
      if (t >= toMs) break;
    }
    marks.forEach(m => out.push({ body: name, kind: m.kind, at: iso(m.at), longitude: lonOf(name, m.at), sign: signOf(lonOf(name, m.at)), degree: degOf(lonOf(name, m.at)) }));
    // periods
    let open = null;
    if (retroAt(name, fromMs)) {
      let t = fromMs; while (t > fromMs - 200 * DAY && retroAt(name, t - DAY)) t -= DAY;
      open = { start: flip(name, t - DAY, t, false), startedBefore: true };
    }
    marks.forEach(function (m) {
      if (m.kind === "retrograde") open = { start: m.at, startedBefore: false };
      else if (open) { periods.push(period(name, open.start, m.at, open.startedBefore, false)); open = null; }
    });
    if (open) {
      let t = toMs; while (t < toMs + 200 * DAY && retroAt(name, t + DAY)) t += DAY;
      periods.push(period(name, open.start, flip(name, t, t + DAY, true), open.startedBefore, true));
    }
  });
  out.sort((a, b) => a.at < b.at ? -1 : 1);
  periods.sort((a, b) => a.start < b.start ? -1 : 1);
  return { stations: out, periods: periods };
}
function period(name, a, b, startedBefore, endsAfter) {
  const la = lonOf(name, a), lb = lonOf(name, b);
  return { body: name, start: iso(a), end: iso(b), startLongitude: la, endLongitude: lb, startSign: signOf(la), endSign: signOf(lb),
    startDegree: degOf(la), endDegree: degOf(lb), started_before: startedBefore, ends_after: endsAfter };
}

/* Every new and full Moon between fromMs and toMs. */
function moons(fromMs, toMs) {
  const out = [];
  [[0, "new"], [180, "full"]].forEach(function (pk) {
    let t = new Date(fromMs);
    for (let guard = 0; guard < 40; guard++) {
      const ev = Astronomy.SearchMoonPhase(pk[0], t, 40);
      if (!ev || ev.date.getTime() >= toMs) break;
      const ms = ev.date.getTime(), lon = lonOf("Moon", ms);
      out.push({ kind: pk[1], at: iso(ms), percentLit: Math.round(Astronomy.Illumination(Astronomy.Body.Moon, ev.date).phase_fraction * 1000) / 10,
        longitude: lon, sign: signOf(lon), degree: degOf(lon) });
      t = new Date(ms + DAY);
    }
  });
  out.sort((a, b) => a.at < b.at ? -1 : 1);
  return out;
}

/* Equinoxes and solstices between fromMs and toMs. */
function seasons(fromMs, toMs) {
  const out = [];
  for (let y = new Date(fromMs).getUTCFullYear(); y <= new Date(toMs).getUTCFullYear(); y++) {
    const s = Astronomy.Seasons(y);
    [["mar_equinox", "March equinox", s.mar_equinox], ["jun_solstice", "June solstice", s.jun_solstice], ["sep_equinox", "September equinox", s.sep_equinox], ["dec_solstice", "December solstice", s.dec_solstice]]
      .forEach(function (e) { const ms = e[2].date.getTime(); if (ms >= fromMs && ms < toMs) out.push({ kind: e[0], name: e[1], at: iso(ms), sign: signOf(lonOf("Sun", ms)) }); });
  }
  out.sort((a, b) => a.at < b.at ? -1 : 1);
  return out;
}

/* Solar (global) and lunar eclipses between fromMs and toMs. */
function eclipses(fromMs, toMs) {
  const out = [];
  let le = Astronomy.SearchLunarEclipse(new Date(fromMs));
  while (le && le.peak.date.getTime() < toMs) {
    const ms = le.peak.date.getTime(), lon = lonOf("Moon", ms);
    out.push({ type: "lunar", kind: le.kind, at: iso(ms), obscuration: Math.round(le.obscuration * 1000) / 10, longitude: lon, sign: signOf(lon), degree: degOf(lon) });
    le = Astronomy.NextLunarEclipse(le.peak);
  }
  let se = Astronomy.SearchGlobalSolarEclipse(new Date(fromMs));
  while (se && se.peak.date.getTime() < toMs) {
    const ms = se.peak.date.getTime(), lon = lonOf("Sun", ms);
    out.push({ type: "solar", kind: se.kind, at: iso(ms), obscuration: se.obscuration == null ? null : Math.round(se.obscuration * 1000) / 10,
      latitude: se.latitude == null ? null : Math.round(se.latitude * 10) / 10, geoLongitude: se.longitude == null ? null : Math.round(se.longitude * 10) / 10,
      longitude: lon, sign: signOf(lon), degree: degOf(lon) });
    se = Astronomy.NextGlobalSolarEclipse(se.peak);
  }
  out.sort((a, b) => a.at < b.at ? -1 : 1);
  return out;
}

/* Number portals, by local calendar date, for `days` days from the local date of fromMs in the IANA zone `zone`.
   month equals day (1/1 ... 12/12); every digit of month and day the same (1/11, 11/1, 2/22, 11/11 ...); 8/8 is
   named the Lion's Gate. The universal number is the date's digits summed, 11, 22 and 33 kept. */
function universalNumber(y, m, d) {
  let t = String(y) + String(m) + String(d);
  let n = t.split("").reduce((a, c) => a + Number(c), 0);
  while (n > 9 && n !== 11 && n !== 22 && n !== 33) n = String(n).split("").reduce((a, c) => a + Number(c), 0);
  return n;
}
function portalOf(m, d) {
  const digits = String(m) + String(d);
  const same = /^(\d)\1*$/.test(digits);
  if (m === 8 && d === 8) return { kind: "lionsgate", name: "8/8 Lion's Gate" };
  if (m === d) return { kind: "mirror", name: m + "/" + d + " portal" };
  if (same) return { kind: "repeat", name: m + "/" + d + " portal" };
  return null;
}
function portals(fromMs, days, zone) {
  const out = [];
  let dt = DateTime.fromMillis(fromMs, { zone: zone || "UTC" }).startOf("day");
  if (!dt.isValid) dt = DateTime.fromMillis(fromMs, { zone: "UTC" }).startOf("day");
  for (let i = 0; i < days; i++) {
    const day = dt.plus({ days: i });
    const p = portalOf(day.month, day.day);
    // sunLongitude: the Sun at noon that day in the zone, so a reading can name the member's house the day falls in.
    if (p) out.push({ kind: p.kind, name: p.name, date: day.toISODate(), universal: universalNumber(day.year, day.month, day.day),
      sunLongitude: Math.round(lonOf("Sun", day.set({ hour: 12 }).toMillis()) * 1000) / 1000 });
  }
  return out;
}

/* The whole calendar from fromMs for `days` days; portals in `zone`. */
function skyCalendar(fromMs, days, zone) {
  const toMs = fromMs + days * DAY;
  const st = stations(fromMs, toMs);
  return {
    from: iso(fromMs), to: iso(toMs), zone: zone || "UTC",
    stations: st.stations, retrogrades: st.periods,
    moons: moons(fromMs, toMs), seasons: seasons(fromMs, toMs), eclipses: eclipses(fromMs, toMs),
    portals: portals(fromMs, days, zone)
  };
}

module.exports = { skyCalendar, stations, moons, seasons, eclipses, portals, portalOf, universalNumber, lonOf, retroAt, STATION_BODIES };
