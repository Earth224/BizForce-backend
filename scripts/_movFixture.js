"use strict";
/* ══════════════════════════════════════════════════════════════════════════
   scripts/_movFixture.js — NAMED (Dec 2 2026, CB8, the owner's rule "keep the
   sound, no silent version"): a helper for checkVideoPosts (K1, K5) and
   browserCheckVideoIos (the sound job), not a check.

   buildMov(o)    a QuickTime file shaped like an iPhone camera clip: ftyp
                  (brand "qt  " unless o.brand), wide, mdat with the tracks'
                  samples in interleaved chunks (o.chunkS seconds each), then
                  moov at the end (o.moovFirst puts it first). Each track:
                  { handler: "vide" | "soun" | "meta", entry (its sample entry
                  box, from the makers below), timescale, deltas[], sizes[],
                  data[] (one Buffer a sample), sync? (1-based), elst?
                  ([{ ms, mediaTime }], mediaTime -1 an empty edit), flags?,
                  width?, height? }. o.co64 writes co64 instead of stco.
   videoEntry(type, w, h, configType, config)   avc1 / hvc1 with its record
   mp4aEntry({ version, channels, rate, asc })  version 1 is QuickTime's, with
                  its esds inside a wave box; version 0 the ISO one
   apacEntry(), mebxEntry()                     an APAC sound entry and a
                  timed-metadata entry (their bodies are not read here)
   esdsBox(asc)   an esds as the camera writes it (descriptor lengths in the
                  four-byte form)
   readTracks(buf) every trak of an MP4 or QuickTime file: handler, entry type,
                  timescale, duration, sample sizes, each sample's bytes, the
                  edit list, the AudioSpecificConfig (esds, a wave box
                  included) and tkhd's duration.
   ══════════════════════════════════════════════════════════════════════════ */
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n & 0xffff); return b; };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const u64 = n => Buffer.concat([u32(Math.floor(n / 4294967296)), u32(n % 4294967296)]);
const box = (type, ...parts) => { const body = Buffer.concat(parts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p))); return Buffer.concat([u32(body.length + 8), Buffer.from(type, "latin1"), body]); };
const full = (type, version, flags, ...parts) => box(type, Buffer.from([version, (flags >> 16) & 255, (flags >> 8) & 255, flags & 255]), ...parts);
const MATRIX = Buffer.concat([0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000].map(u32));

function videoEntry(type, w, h, configType, config) {
  return box(type, Buffer.alloc(6), u16(1), Buffer.alloc(16), u16(w), u16(h), u32(0x480000), u32(0x480000), u32(0), u16(1), Buffer.alloc(32), u16(0x18), u16(0xffff), box(configType, config));
}
/* descriptor lengths written as four bytes (0x80 0x80 0x80 n), as Apple's writer does */
const dlen = n => Buffer.from([0x80 | ((n >> 21) & 127), 0x80 | ((n >> 14) & 127), 0x80 | ((n >> 7) & 127), n & 127]);
function esdsBox(asc) {
  const dsi = Buffer.concat([Buffer.from([0x05]), dlen(asc.length), Buffer.from(asc)]);
  const dcd = Buffer.concat([Buffer.from([0x04]), dlen(13 + dsi.length), Buffer.from([0x40, 0x15, 0, 0x18, 0]), u32(128000), u32(128000), dsi]);
  const sl = Buffer.from([0x06, 0x80, 0x80, 0x80, 1, 2]);
  const es = Buffer.concat([Buffer.from([0x03]), dlen(3 + dcd.length + sl.length), u16(0), Buffer.from([0]), dcd, sl]);
  return full("esds", 0, 0, es);
}
function mp4aEntry(o) {
  const ch = o.channels || 2, rate = o.rate || 48000;
  if (o.version === 1) {
    // QuickTime SoundDescription version 1: 16 more bytes, and the esds inside a wave box after frma and an inner mp4a
    const wave = box("wave", box("frma", Buffer.from("mp4a")), box("mp4a", u32(0)), esdsBox(o.asc), box(String.fromCharCode(0, 0, 0, 0)));
    return box("mp4a", Buffer.alloc(6), u16(1), u16(1), u16(0), u32(0), u16(ch), u16(16), u16(0xfffe), u16(0), u32(rate * 65536),
      u32(1024), u32(0), u32(ch * 2), u32(2), wave);
  }
  return box("mp4a", Buffer.alloc(6), u16(1), Buffer.alloc(8), u16(ch), u16(16), u32(0), u32(rate * 65536), esdsBox(o.asc));
}
function apacEntry() { return box("apac", Buffer.alloc(6), u16(1), Buffer.alloc(8), u16(4), u16(16), u32(0), u32(48000 * 65536), box("dapa", Buffer.alloc(24, 7))); }
function mebxEntry() { return box("mebx", Buffer.alloc(6), u16(1), box("keys", u32(0), u32(1), box(String.fromCharCode(0, 0, 0, 1), box("keyd", Buffer.from("mdtacom.apple.quicktime.video-orientation")), box("dtyp", u32(0), u32(66))))); }

function buildMov(o) {
  const brand = o.brand || "qt  ", chunkS = o.chunkS || 1;
  const ftyp = box("ftyp", Buffer.from(brand, "latin1"), u32(0), Buffer.from(brand, "latin1")), wide = box("wide");
  // chunks: each track's samples in runs of about chunkS seconds, interleaved by their start time
  const chunks = [];
  o.tracks.forEach((t, ti) => {
    let at = 0, cur = null;
    t.deltas.forEach((d, si) => {
      const slot = Math.floor(at / t.timescale / chunkS);
      if (!cur || cur.slot !== slot) { cur = { ti, slot, start: at / t.timescale, samples: [] }; chunks.push(cur); }
      cur.samples.push(si); at += d;
    });
  });
  chunks.sort((a, b) => a.start - b.start || a.ti - b.ti);
  function moovWith(offsetOf) {
    const traks = o.tracks.map((t, ti) => {
      const dur = t.deltas.reduce((a, b) => a + b, 0), mine = chunks.filter(c => c.ti === ti);
      const vid = t.handler === "vide";
      const tkDur = t.elst ? t.elst.reduce((a, e) => a + e.ms, 0) : Math.round(dur * 1000 / t.timescale);
      const tkhd = full("tkhd", 0, t.flags === undefined ? 3 : t.flags, u32(0), u32(0), u32(ti + 1), u32(0), u32(tkDur), u32(0), u32(0), u16(0), u16(0), u16(t.handler === "soun" ? 0x0100 : 0), u16(0), MATRIX,
        u32(vid ? (t.width << 16) >>> 0 : 0), u32(vid ? (t.height << 16) >>> 0 : 0));
      const edts = t.elst ? box("edts", full("elst", 0, 0, u32(t.elst.length), ...t.elst.map(e => Buffer.concat([u32(e.ms), u32(e.mediaTime < 0 ? 0xffffffff : e.mediaTime), u16(1), u16(0)])))) : null;
      const mdhd = full("mdhd", 0, 0, u32(0), u32(0), u32(t.timescale), u32(dur), u16(0x55c4), u16(0));
      const hdlr = full("hdlr", 0, 0, Buffer.from("mhlr"), Buffer.from(t.handler), u32(0), u32(0), u32(0), Buffer.from([0]));
      const runs = [];
      let st = [];
      t.deltas.forEach(d => { if (st.length && st[st.length - 1][1] === d) st[st.length - 1][0]++; else st.push([1, d]); });
      mine.forEach((c, ci) => { const n = c.samples.length; if (!runs.length || runs[runs.length - 1].per !== n) runs.push({ first: ci + 1, per: n }); });
      const parts = [full("stsd", 0, 0, u32(1), t.entry),
        full("stts", 0, 0, u32(st.length), ...st.map(e => Buffer.concat([u32(e[0]), u32(e[1])]))),
        full("stsc", 0, 0, u32(runs.length), ...runs.map(r => Buffer.concat([u32(r.first), u32(r.per), u32(1)]))),
        full("stsz", 0, 0, u32(0), u32(t.sizes.length), ...t.sizes.map(u32)),
        o.co64 ? full("co64", 0, 0, u32(mine.length), ...mine.map(c => u64(offsetOf(c)))) : full("stco", 0, 0, u32(mine.length), ...mine.map(c => u32(offsetOf(c))))];
      if (t.sync) parts.splice(2, 0, full("stss", 0, 0, u32(t.sync.length), ...t.sync.map(u32)));
      const media = vid ? full("vmhd", 0, 1, Buffer.alloc(8)) : t.handler === "soun" ? full("smhd", 0, 0, u32(0)) : full("gmhd", 0, 0);
      const minf = box("minf", media, box("dinf", full("dref", 0, 0, u32(1), full("url ", 0, 1))), box("stbl", ...parts));
      return box("trak", ...[tkhd, edts, box("mdia", mdhd, hdlr, minf)].filter(Boolean));
    });
    const lastMs = Math.max(...o.tracks.map(t => Math.round(t.deltas.reduce((a, b) => a + b, 0) * 1000 / t.timescale)));
    const mvhd = full("mvhd", 0, 0, u32(0), u32(0), u32(1000), u32(lastMs), u32(0x10000), u16(0x0100), Buffer.alloc(10), MATRIX, Buffer.alloc(24), u32(o.tracks.length + 1));
    return box("moov", mvhd, ...traks);
  }
  const payload = [], where = new Map();
  let pos = 0;
  chunks.forEach(c => { where.set(c, pos); c.samples.forEach(si => { payload.push(o.tracks[c.ti].data[si]); pos += o.tracks[c.ti].sizes[si]; }); });
  const body = Buffer.concat(payload);
  const mdatHead = body.length + 8 > 0xffffffff ? null : Buffer.concat([u32(body.length + 8), Buffer.from("mdat")]);
  if (o.moovFirst) {
    const len = moovWith(() => 0).length, base = ftyp.length + wide.length + len + 8;
    return Buffer.concat([ftyp, wide, moovWith(c => base + where.get(c)), mdatHead, body]);
  }
  const base = ftyp.length + wide.length + 8;
  return Buffer.concat([ftyp, wide, mdatHead, body, moovWith(c => base + where.get(c))]);
}

/* ── reading any MP4 or QuickTime file's traks back ── */
function kids(b, s, e, cb) {
  let p = s;
  while (p + 8 <= e) {
    let len = b.readUInt32BE(p), hd = 8; const t = b.toString("latin1", p + 4, p + 8);
    if (len === 1) { len = Number(b.readBigUInt64BE(p + 8)); hd = 16; } else if (len === 0) len = e - p;
    if (len < hd || p + len > e) return;
    if (cb(t, p + hd, p + len) === false) return;
    p += len;
  }
}
const child = (b, s, e, type) => { let r = null; kids(b, s, e, (t, a, z) => { if (t === type) { r = [a, z]; return false; } }); return r; };
const path = (b, s, e, types) => types.reduce((r, t) => r && child(b, r[0], r[1], t), [s, e]);
function descLen(b, i) { let n = 0; for (let k = 0; k < 4; k++) { const c = b[i++]; n = n * 128 + (c & 127); if (!(c & 128)) break; } return [n, i]; }
function ascIn(b, s, e) {
  let es = null;
  (function look(a, z) { kids(b, a, z, (t, x, y) => { if (t === "esds") { es = [x, y]; return false; } if (t === "wave") look(x, y); return es ? false : undefined; }); })(s, e);
  if (!es) return null;
  let i = es[0] + 4; if (b[i] !== 3) return null;
  let l = descLen(b, i + 1); i = l[1]; const fl = b[i + 2]; i += 3; if (fl & 128) i += 2; if (fl & 64) i += 1 + b[i]; if (fl & 32) i += 2;
  if (b[i] !== 4) return null; l = descLen(b, i + 1); i = l[1] + 13;
  if (b[i] !== 5) return null; l = descLen(b, i + 1);
  return Buffer.from(b.subarray(l[1], l[1] + l[0]));
}
function readTracks(buf) {
  const b = Buffer.from(buf), moov = child(b, 0, b.length, "moov");
  if (!moov) return null;
  const out = [];
  kids(b, moov[0], moov[1], (t, s, e) => {
    if (t !== "trak") return;
    const mdia = child(b, s, e, "mdia"), hd = child(b, mdia[0], mdia[1], "hdlr"), md = child(b, mdia[0], mdia[1], "mdhd");
    const stbl = path(b, mdia[0], mdia[1], ["minf", "stbl"]), stsd = child(b, stbl[0], stbl[1], "stsd");
    const v = b[md[0]], timescale = b.readUInt32BE(md[0] + (v ? 20 : 12)), duration = v ? Number(b.readBigUInt64BE(md[0] + 24)) : b.readUInt32BE(md[0] + 16);
    const tk = child(b, s, e, "tkhd"), tkv = b[tk[0]], tkDur = tkv ? Number(b.readBigUInt64BE(tk[0] + 28)) : b.readUInt32BE(tk[0] + 20);
    const entryAt = stsd[0] + 8, entryEnd = entryAt + b.readUInt32BE(entryAt), entry = b.toString("latin1", entryAt + 4, entryAt + 8);
    const z = child(b, stbl[0], stbl[1], "stsz"), fixed = b.readUInt32BE(z[0] + 4), n = b.readUInt32BE(z[0] + 8), sizes = [];
    for (let i = 0; i < n; i++) sizes.push(fixed || b.readUInt32BE(z[0] + 12 + 4 * i));
    const stts = child(b, stbl[0], stbl[1], "stts"), deltas = [];
    for (let i = 0, c = b.readUInt32BE(stts[0] + 4); i < c; i++) for (let k = 0; k < b.readUInt32BE(stts[0] + 8 + 8 * i); k++) deltas.push(b.readUInt32BE(stts[0] + 12 + 8 * i));
    const stsc = child(b, stbl[0], stbl[1], "stsc"), stco = child(b, stbl[0], stbl[1], "stco"), co64 = child(b, stbl[0], stbl[1], "co64");
    const offs = []; const nc = b.readUInt32BE((stco || co64)[0] + 4);
    for (let i = 0; i < nc; i++) offs.push(stco ? b.readUInt32BE(stco[0] + 8 + 4 * i) : Number(b.readBigUInt64BE(co64[0] + 8 + 8 * i)));
    const runs = []; for (let i = 0, c = b.readUInt32BE(stsc[0] + 4); i < c; i++) runs.push([b.readUInt32BE(stsc[0] + 8 + 12 * i), b.readUInt32BE(stsc[0] + 12 + 12 * i)]);
    const samples = []; let k = 0;
    runs.forEach((r, ri) => { const last = ri + 1 < runs.length ? runs[ri + 1][0] - 1 : offs.length; for (let ci = r[0]; ci <= last; ci++) { let o = offs[ci - 1]; for (let j = 0; j < r[1] && k < n; j++, k++) { samples.push(b.subarray(o, o + sizes[k])); o += sizes[k]; } } });
    const el = path(b, s, e, ["edts", "elst"]), elst = [];
    if (el) for (let i = 0, c = b.readUInt32BE(el[0] + 4); i < c; i++) { const p = el[0] + 8 + 12 * i, mt = b.readUInt32BE(p + 4); elst.push({ ms: b.readUInt32BE(p), mediaTime: mt === 0xffffffff ? -1 : mt }); }
    const ver = b.readUInt16BE(entryAt + 16), kidsAt = entryAt + 36 + (ver === 1 ? 16 : ver === 2 ? 36 : 0);
    out.push({ handler: b.toString("latin1", hd[0] + 8, hd[0] + 12), entry, timescale, duration, tkDur, sizes, deltas, samples, elst, asc: entry === "mp4a" ? ascIn(b, kidsAt, entryEnd) : null });
  });
  return out;
}
/* an AAC track's AudioSpecificConfig for rate and channels (AAC-LC) */
function ascFor(rate, channels) { const fi = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000].indexOf(rate); return Buffer.from([(2 << 3) | (fi >> 1), ((fi & 1) << 7) | (channels << 3)]); }

module.exports = { buildMov, videoEntry, mp4aEntry, apacEntry, mebxEntry, esdsBox, readTracks, ascFor, box, full, u32 };
