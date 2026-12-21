/* ═══════════════════════════════════════════════════════════════════════════
   lib/signatures.js — PIDB 2026-12-20: A MEMBER'S HANDWRITTEN SIGNATURE ON THEIR BIZFORCE ID, KEPT PRIVATE. BEFORE: the card's
   signature was only the member's name in a font.

   WHAT IS STORED. A drawn or uploaded signature arrives as VECTOR path data (absolute M, L, Q, C and Z only) with its box size;
   the server re-writes every number to one decimal and builds the SVG itself, so nothing else (no script, no style, no link)
   can ride along. When an upload could not be traced in the browser, a cleaned transparent PNG is accepted instead (decoded
   and checked here) and protected exactly like the vector. It lives in member_ids' sig_* columns (migration 231), read only
   by the server: never in a public bucket, never at a public address.

   WHO SEES WHAT.
     the owner      GET /api/id/signature/:userId, only when :userId is the signed-in member (no-store): the vector itself.
     a visitor      the card's own text in the member's chosen font, unless the member switched on "Show my handwritten
                    signature to others"; then GET /api/id/sigimg/:userId: a flattened PNG at most 480 px wide with a
                    security overlay drawn THROUGH the ink (guilloche lines in the card colour, and the micro-text
                    "BIZFORCE ID · <the member's ID number>" crossing it), only to a signed-in active member, no-store.
     signed out     nothing.
   No answer to anyone but the owner holds path data, the SVG or a file address.

   DUPLICATES. On save the signature is normalised to its own box (size and position gone) and filled onto a 96 x 32 grid:
   the grid's SHA-256 is the exact fingerprint, and a 128-bit difference hash of the same picture is the perceptual one.
   Another account holding the same fingerprint, or one within NEAR_GRID grid cells AND NEAR_PHASH hash bits, refuses the
   save ("This signature is already registered to another BizForce account.") and writes a flag for the owner. The member's
   own row is never compared with itself, so re-saving one's own signature is never blocked.

   THE AUDIT LOG (signature_events, owner only): every save, change, removal and refused duplicate, with the member id, the
   time, the mode and the outcome; no picture. GET /api/owner/signature-events answers the newest 200.

   EVERY READ AND WRITE FAILS SOFT until migration 231 is run: the handwritten modes answer "not available just now" and
   the card keeps its font signature. Pure parts take no database, so scripts/checkSignatures.js runs all of it with a fake.
   ═══════════════════════════════════════════════════════════════════════════ */
"use strict";
var zlib = require("zlib");
var crypto = require("crypto");

var MODES = ["draw", "upload"];
var MAX_PATHS = 2000, MAX_D = 600000, MAX_PNG_CHARS = 1400000, MAX_SIDE = 4000;
var GW = 96, GH = 32;                  // the fingerprint grid
/* "Nearly the same": at most NEAR_PHASH of the 128 hash bits AND at most NEAR_GRID of the 3,072 grid cells differ. Measured on
   200 synthetic pen signatures (scratch pidb-calib.js): a slightly altered copy (jitter, 8% larger, moved, turned 2 degrees,
   strokes 15% thicker) is caught 197 times in 200, and 7 of 19,900 pairs of DIFFERENT signatures match (0.035%). The grid
   alone separates poorly, so it only guards the hash. */
var NEAR_GRID = 240, NEAR_PHASH = 12;
var OUT_MAX_W = 480, OUT_MAX_H = 240;  // the visitor image's cap
var RENDER_VERSION = "pidb1";
var DUPLICATE = "This signature is already registered to another BizForce account.";
var INKS = {
  silver: ["#ffffff", "#c9d1e0", "#8d97ad"],
  gold: ["#fff1c9", "#F2C46B", "#b8862f"]
};

function hexRgb(h) { var n = parseInt(String(h).slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
function inkStops(ink, colours) { return (ink === "card" ? colours : INKS[ink] || INKS.silver).map(hexRgb); }
function isMissing(error) {
  var t = String((error && ((error.code || "") + " " + (error.message || ""))) || "");
  return /42P01|42703|PGRST204|PGRST205|does not exist|Could not find the|schema cache/i.test(t);
}

/* ── the path data ── */
var TOKEN = /[MLQCZ]|-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi;
var ARGS = { M: 2, L: 2, Q: 4, C: 6, Z: 0 };
function r1(n) { return Math.round(n * 10) / 10; }
/* One path's d: answers { d (canonical), polys (closed point lists) } or { error }. */
function readPath(d) {
  if (typeof d !== "string" || !/^[MLQCZmlqcz0-9.,\s+eE-]+$/.test(d)) return { error: "A signature path holds only M, L, Q, C and Z with numbers." };
  var t = d.match(TOKEN) || [], i = 0, out = [], polys = [], cur = null, x = 0, y = 0, sx = 0, sy = 0, cmd = null;
  function num() { var v = Number(t[i++]); return isFinite(v) && Math.abs(v) <= MAX_SIDE * 2 ? v : NaN; }
  while (i < t.length) {
    if (/^[MLQCZ]$/i.test(t[i])) { cmd = t[i++]; if (cmd !== cmd.toUpperCase()) return { error: "Signature paths use absolute commands only." }; }
    else if (!cmd || cmd === "Z") return { error: "A signature path must start with M." };
    if (!out.length && cmd !== "M") return { error: "A signature path must start with M." };
    if (cmd === "Z") { if (cur) { polys.push(cur); cur = null; } x = sx; y = sy; out.push("Z"); continue; }
    var n = ARGS[cmd], a = [];
    for (var k = 0; k < n; k++) { if (i >= t.length || /^[MLQCZ]$/i.test(t[i])) return { error: "A signature path is incomplete." }; a.push(num()); }
    if (a.some(function (v) { return isNaN(v); })) return { error: "A signature path holds a number out of range." };
    if (cmd === "M") { if (cur) polys.push(cur); cur = [[a[0], a[1]]]; x = sx = a[0]; y = sy = a[1]; out.push("M" + r1(a[0]) + " " + r1(a[1])); cmd = "L"; continue; }
    if (!cur) cur = [[x, y]];
    if (cmd === "L") { cur.push([a[0], a[1]]); x = a[0]; y = a[1]; out.push("L" + r1(a[0]) + " " + r1(a[1])); }
    else if (cmd === "Q") {
      for (var q = 1; q <= 8; q++) { var u = q / 8, v = 1 - u; cur.push([v * v * x + 2 * v * u * a[0] + u * u * a[2], v * v * y + 2 * v * u * a[1] + u * u * a[3]]); }
      x = a[2]; y = a[3]; out.push("Q" + a.map(r1).join(" "));
    } else if (cmd === "C") {
      for (var c = 1; c <= 10; c++) { var s = c / 10, w = 1 - s;
        cur.push([w * w * w * x + 3 * w * w * s * a[0] + 3 * w * s * s * a[2] + s * s * s * a[4], w * w * w * y + 3 * w * w * s * a[1] + 3 * w * s * s * a[3] + s * s * s * a[5]]); }
      x = a[4]; y = a[5]; out.push("C" + a.map(r1).join(" "));
    }
  }
  if (cur) polys.push(cur);
  if (!out.length) return { error: "A signature path is empty." };
  return { d: out.join(""), polys: polys };
}
/* { paths: [d, ...], w, h } -> { ds, polys, w, h, svg } or { error } */
function readVector(body) {
  var paths = body && body.paths, w = Number(body && body.w), h = Number(body && body.h);
  if (!Array.isArray(paths) || !paths.length || paths.length > MAX_PATHS) return { error: "Send the signature as 1 to " + MAX_PATHS + " paths." };
  if (!(w > 0 && w <= MAX_SIDE && h > 0 && h <= MAX_SIDE)) return { error: "The signature's box must be 1 to " + MAX_SIDE + " units each way." };
  var total = 0, ds = [], polys = [];
  for (var i = 0; i < paths.length; i++) {
    total += String(paths[i] || "").length;
    if (total > MAX_D) return { error: "That signature is too detailed. Try again with fewer strokes." };
    var p = readPath(paths[i]);
    if (p.error) return { error: p.error };
    ds.push(p.d); polys = polys.concat(p.polys);
  }
  w = r1(w); h = r1(h);
  return { ds: ds, polys: polys, w: w, h: h, svg: svgOf(ds, w, h) };
}
function svgOf(ds, w, h) {
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + w + " " + h + '">' + ds.map(function (d) { return '<path d="' + d + '"/>'; }).join("") + "</svg>";
}
/* The stored SVG's paths and box, read back (for the visitor image and the owner's export). */
function readStoredSvg(svg) {
  var vb = /viewBox="0 0 ([\d.]+) ([\d.]+)"/.exec(String(svg || ""));
  var ds = [], re = /<path d="([^"]*)"\/>/g, m;
  while ((m = re.exec(String(svg || "")))) ds.push(m[1]);
  return vb ? readVector({ paths: ds, w: Number(vb[1]), h: Number(vb[2]) }) : { error: "no box" };
}

/* ── PNG, read and written (8-bit RGBA or RGB, not interlaced: what a browser canvas writes) ── */
var CRC = (function () { var t = new Int32Array(256); for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c; } return t; })();
function crc32(buf) { var c = -1; for (var i = 0; i < buf.length; i++) c = CRC[(c ^ buf[i]) & 255] ^ (c >>> 8); return (c ^ -1) >>> 0; }
function chunk(type, data) {
  var len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  var td = Buffer.concat([Buffer.from(type, "ascii"), data]), crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function encodePng(w, h, rgba) {
  var ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  var raw = Buffer.alloc((w * 4 + 1) * h);
  for (var y = 0; y < h; y++) { raw[y * (w * 4 + 1)] = 0; Buffer.from(rgba.buffer, rgba.byteOffset + y * w * 4, w * 4).copy(raw, y * (w * 4 + 1) + 1); }
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", zlib.deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}
function decodePng(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 45 || buf.readUInt32BE(0) !== 0x89504e47) return { error: "not a PNG" };
  var p = 8, w = 0, h = 0, depth = 0, type = 0, inter = 0, idat = [];
  while (p + 8 <= buf.length) {
    var len = buf.readUInt32BE(p), t = buf.toString("ascii", p + 4, p + 8), d = buf.slice(p + 8, p + 8 + len);
    if (t === "IHDR") { w = d.readUInt32BE(0); h = d.readUInt32BE(4); depth = d[8]; type = d[9]; inter = d[12]; }
    else if (t === "IDAT") idat.push(d);
    else if (t === "IEND") break;
    p += 12 + len;
  }
  if (!(w > 0 && h > 0 && w <= MAX_SIDE && h <= MAX_SIDE) || depth !== 8 || (type !== 6 && type !== 2) || inter !== 0) return { error: "an 8-bit RGBA or RGB PNG, not interlaced" };
  var bpp = type === 6 ? 4 : 3, stride = w * bpp, raw;
  try { raw = zlib.inflateSync(Buffer.concat(idat)); } catch (e) { return { error: "a damaged PNG" }; }
  if (raw.length < (stride + 1) * h) return { error: "a damaged PNG" };
  var out = new Uint8Array(w * h * 4), prev = new Uint8Array(stride), row = new Uint8Array(stride);
  for (var y = 0; y < h; y++) {
    var f = raw[y * (stride + 1)], s = y * (stride + 1) + 1;
    for (var x = 0; x < stride; x++) {
      var a = x >= bpp ? row[x - bpp] : 0, b = prev[x], c = x >= bpp ? prev[x - bpp] : 0, v = raw[s + x];
      if (f === 1) v += a; else if (f === 2) v += b; else if (f === 3) v += (a + b) >> 1;
      else if (f === 4) { var pa = Math.abs(b - c), pb = Math.abs(a - c), pc = Math.abs(a + b - 2 * c); v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      row[x] = v & 255;
    }
    for (var i = 0; i < w; i++) {
      out[(y * w + i) * 4] = row[i * bpp]; out[(y * w + i) * 4 + 1] = row[i * bpp + 1]; out[(y * w + i) * 4 + 2] = row[i * bpp + 2];
      out[(y * w + i) * 4 + 3] = bpp === 4 ? row[i * bpp + 3] : 255;
    }
    var tmp = prev; prev = row; row = tmp;
  }
  return { w: w, h: h, rgba: out };
}
/* An upload's fallback PNG (data:image/png;base64,...): the paper must be transparent already (the browser removed it). */
function readFallbackPng(dataUrl) {
  if (typeof dataUrl !== "string" || dataUrl.length > MAX_PNG_CHARS || dataUrl.indexOf("data:image/png;base64,") !== 0) return { error: "The fallback picture must be a PNG made on this page." };
  var buf = Buffer.from(dataUrl.slice(22), "base64"), img = decodePng(buf);
  if (img.error) return { error: "The fallback picture must be " + img.error + "." };
  var ink = 0, n = img.w * img.h;
  for (var i = 0; i < n; i++) if (img.rgba[i * 4 + 3] > 40) ink++;
  if (ink < 30) return { error: "No ink was found in that picture." };
  if (ink > n * 0.85) return { error: "The paper must be removed first." };
  return { png: buf.toString("base64"), w: img.w, h: img.h, img: img };
}

/* ── filling paths (nonzero winding, supersampled) ── */
function rasterPolys(polys, W, H, map, ss) {
  var edges = [];
  polys.forEach(function (poly) {
    for (var i = 0; i < poly.length; i++) {
      var p = map(poly[i]), q = map(poly[(i + 1) % poly.length]);
      if (p[1] === q[1]) continue;
      edges.push({ x0: p[0], y0: p[1], x1: q[0], y1: q[1], dir: q[1] > p[1] ? 1 : -1, ymin: Math.min(p[1], q[1]), ymax: Math.max(p[1], q[1]) });
    }
  });
  edges.sort(function (a, b) { return a.ymin - b.ymin; });
  var cov = new Float32Array(W * H), inc = 1 / (ss * ss), active = [], next = 0, cols = W * ss;
  for (var r = 0; r < H * ss; r++) {
    var ys = (r + 0.5) / ss, py = Math.floor(r / ss);
    while (next < edges.length && edges[next].ymin <= ys) active.push(edges[next++]);
    active = active.filter(function (e) { return e.ymax > ys; });
    var xs = [];
    for (var k = 0; k < active.length; k++) { var e = active[k]; if (e.ymin <= ys && ys < e.ymax) xs.push([e.x0 + (ys - e.y0) * (e.x1 - e.x0) / (e.y1 - e.y0), e.dir]); }
    xs.sort(function (a, b) { return a[0] - b[0]; });
    var wind = 0, start = 0;
    for (var j = 0; j < xs.length; j++) {
      var before = wind; wind += xs[j][1];
      if (before === 0 && wind !== 0) start = xs[j][0];
      else if (before !== 0 && wind === 0) {
        var c0 = Math.max(0, Math.ceil(start * ss - 0.5)), c1 = Math.min(cols, Math.ceil(xs[j][0] * ss - 0.5));
        for (var c = c0; c < c1; c++) cov[py * W + Math.floor(c / ss)] += inc;
      }
    }
  }
  return cov;
}
function boxOfPolys(polys) {
  var b = [Infinity, Infinity, -Infinity, -Infinity];
  polys.forEach(function (p) { p.forEach(function (q) { b[0] = Math.min(b[0], q[0]); b[1] = Math.min(b[1], q[1]); b[2] = Math.max(b[2], q[0]); b[3] = Math.max(b[3], q[1]); }); });
  return b;
}
function boxOfAlpha(img) {
  var b = [Infinity, Infinity, -Infinity, -Infinity];
  for (var y = 0; y < img.h; y++) for (var x = 0; x < img.w; x++) if (img.rgba[(y * img.w + x) * 4 + 3] > 40) { b[0] = Math.min(b[0], x); b[1] = Math.min(b[1], y); b[2] = Math.max(b[2], x + 1); b[3] = Math.max(b[3], y + 1); }
  return b;
}
/* The picture squeezed onto a W x H grid by its own box (so size, position and proportions are gone), as coverage 0..1. */
function normalisedCoverage(src, W, H) {
  if (src.polys) {
    var b = boxOfPolys(src.polys), bw = Math.max(b[2] - b[0], 1e-6), bh = Math.max(b[3] - b[1], 1e-6);
    return rasterPolys(src.polys, W, H, function (q) { return [(q[0] - b[0]) / bw * W, (q[1] - b[1]) / bh * H]; }, 3);
  }
  var img = src.img, a = boxOfAlpha(img), aw = Math.max(a[2] - a[0], 1), ah = Math.max(a[3] - a[1], 1), cov = new Float32Array(W * H), cnt = new Float32Array(W * H);
  for (var y = a[1]; y < a[3]; y++) for (var x = a[0]; x < a[2]; x++) {
    var gx = Math.min(W - 1, Math.floor((x - a[0]) / aw * W)), gy = Math.min(H - 1, Math.floor((y - a[1]) / ah * H));
    cov[gy * W + gx] += img.rgba[(y * img.w + x) * 4 + 3] / 255; cnt[gy * W + gx] += 1;
  }
  for (var i = 0; i < cov.length; i++) cov[i] = cnt[i] ? cov[i] / cnt[i] : 0;
  return cov;
}
/* { hash, grid (hex), phash (hex) } */
function fingerprint(src) {
  var cov = normalisedCoverage(src, GW, GH), bits = new Uint8Array(GW * GH);
  for (var i = 0; i < bits.length; i++) bits[i] = cov[i] >= 0.2 ? 1 : 0;
  var grid = "";
  for (var j = 0; j < bits.length; j += 4) grid += ((bits[j] << 3) | (bits[j + 1] << 2) | (bits[j + 2] << 1) | bits[j + 3]).toString(16);
  var blocks = [];
  for (var r = 0; r < 8; r++) { blocks.push([]); for (var c = 0; c < 17; c++) {
    var x0 = Math.floor(c * GW / 17), x1 = Math.floor((c + 1) * GW / 17), s = 0;
    for (var y = r * 4; y < r * 4 + 4; y++) for (var x = x0; x < x1; x++) s += cov[y * GW + x];
    blocks[r].push(s / ((x1 - x0) * 4));
  } }
  var ph = "", nib = 0, nb = 0;
  for (var rr = 0; rr < 8; rr++) for (var cc = 0; cc < 16; cc++) { nib = (nib << 1) | (blocks[rr][cc] > blocks[rr][cc + 1] ? 1 : 0); if (++nb === 4) { ph += nib.toString(16); nib = 0; nb = 0; } }
  return { hash: crypto.createHash("sha256").update(grid).digest("hex"), grid: grid, phash: ph };
}
function hexDistance(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return Infinity;
  var d = 0;
  for (var i = 0; i < a.length; i++) { var x = parseInt(a[i], 16) ^ parseInt(b[i], 16); while (x) { d += x & 1; x >>= 1; } }
  return d;
}
function isNear(fp, other) {
  if (!other) return false;
  if (other.sig_fp_hash && other.sig_fp_hash === fp.hash) return true;
  return hexDistance(fp.grid, other.sig_fp_grid) <= NEAR_GRID && hexDistance(fp.phash, other.sig_phash) <= NEAR_PHASH;
}

/* ── the visitor's protected picture ── */
var GLYPHS = { "0": "75557", "1": "26227", "2": "71747", "3": "71717", "4": "55711", "5": "74717", "6": "74757", "7": "71111", "8": "75757", "9": "75717",
  A: "25755", B: "65656", C: "74447", D: "65556", E: "74647", F: "74644", G: "74557", H: "55755", I: "72227", J: "11157", K: "55655", L: "44447", M: "57755",
  N: "65555", O: "75557", P: "75744", Q: "75571", R: "65655", S: "74717", T: "72222", U: "55557", V: "55552", W: "55775", X: "55255", Y: "55222", Z: "71247",
  "-": "00700", "·": "00200", " ": "00000" };
function microMask(W, H, text) {
  var line = (text + "   ").toUpperCase(), cols = [];
  for (var i = 0; i < line.length; i++) { var g = GLYPHS[line[i]] || GLYPHS[" "]; for (var x = 0; x < 3; x++) { var col = 0; for (var y = 0; y < 5; y++) if ((Number(g[y]) >> (2 - x)) & 1) col |= 1 << y; cols.push(col); } cols.push(0); }
  var mask = new Uint8Array(W * H);
  for (var row = 0, top = 2; top + 5 <= H; row++, top += 8) {
    var off = (row * 17) % cols.length;
    for (var px = 0; px < W; px++) { var col2 = cols[(px + off) % cols.length]; for (var yy = 0; yy < 5; yy++) if ((col2 >> yy) & 1) mask[(top + yy) * W + px] = 1; }
  }
  return mask;
}
/* src: { polys, w, h } or { img }; o: { ink, colours: [3 hex], idNumber } -> PNG Buffer, at most 480 x 240. */
function protectedPng(src, o) {
  var sw = src.img ? src.img.w : src.w, sh = src.img ? src.img.h : src.h, k = Math.min(OUT_MAX_W / sw, OUT_MAX_H / sh);
  var W = Math.max(8, Math.round(sw * k)), H = Math.max(8, Math.round(sh * k)), cov;
  if (src.polys) cov = rasterPolys(src.polys, W, H, function (q) { return [q[0] * k, q[1] * k]; }, 4);
  else {
    cov = new Float32Array(W * H);
    for (var y = 0; y < H; y++) for (var x = 0; x < W; x++) {
      var sx = Math.min(src.img.w - 1, Math.floor(x / k)), sy = Math.min(src.img.h - 1, Math.floor(y / k));
      cov[y * W + x] = src.img.rgba[(sy * src.img.w + sx) * 4 + 3] / 255;
    }
  }
  var stops = inkStops(o.ink, o.colours), line = hexRgb(o.colours[0]), line2 = hexRgb(o.colours[2] || o.colours[0]);
  var micro = microMask(W, H, "BIZFORCE ID · " + (o.idNumber || "")), rgba = new Uint8Array(W * H * 4);
  for (var yy = 0; yy < H; yy++) for (var xx = 0; xx < W; xx++) {
    var i = yy * W + xx, a = Math.min(1, cov[i]);
    if (a <= 0) continue;
    var t = xx / Math.max(1, W - 1), seg = t < 0.5 ? 0 : 1, u = t < 0.5 ? t * 2 : (t - 0.5) * 2, c = [0, 1, 2].map(function (j) { return stops[seg][j] * (1 - u) + stops[seg + 1][j] * u; });
    // the guilloche: two families of fine sine lines crossing the ink, in the card colour
    var s = 0, which = 0;
    for (var n = 0; n < 9; n++) {
      var base = (n + 0.5) * H / 9;
      var d1 = Math.abs(yy - (base + 3.2 * Math.sin(xx / 7.5 + n * 0.9))), d2 = Math.abs(yy - (base + 3.2 * Math.sin(xx / 6.1 + n * 1.7 + 2)));
      var v1 = Math.max(0, 1 - d1 / 0.75), v2 = Math.max(0, 1 - d2 / 0.75);
      if (v1 > s) { s = v1; which = 0; } if (v2 > s) { s = v2; which = 1; }
    }
    var lc = which ? line2 : line;
    for (var j = 0; j < 3; j++) c[j] = c[j] * (1 - 0.7 * s) + lc[j] * 0.7 * s;
    if (micro[i]) for (var m = 0; m < 3; m++) c[m] *= 0.76;   // the micro-text, low opacity (24%), through the ink
    rgba[i * 4] = Math.round(c[0]); rgba[i * 4 + 1] = Math.round(c[1]); rgba[i * 4 + 2] = Math.round(c[2]); rgba[i * 4 + 3] = Math.round(a * 255);
  }
  return encodePng(W, H, rgba);
}
function sourceOfRow(row) {
  if (row.sig_svg) { var v = readStoredSvg(row.sig_svg); if (!v.error) return { polys: v.polys, w: v.w, h: v.h }; }
  if (row.sig_png) { var img = decodePng(Buffer.from(row.sig_png, "base64")); if (!img.error) return { img: img }; }
  return null;
}

/* ═══ the routes ═══
   deps: sb, requireAuth, limiter, planOf, pagePublic, viewerIdFrom, isOwnerAccount, ensureIssued(userId), cleanCard(card),
   colours (memberIds.COLOURS), now() -> ms. */
var SIG_COLS = "user_id, id_number, card, sig_mode, sig_svg, sig_png, sig_w, sig_h, sig_fp_hash, sig_attested_at, sig_saved_at, sig_protected_png, sig_protected_key";
function mountSignatureRoutes(app, deps) {
  var sb = deps.sb;
  function nowIso() { return new Date(typeof deps.now === "function" ? deps.now() : Date.now()).toISOString(); }
  async function active(userId) { if (!userId) return false; try { var p = await deps.planOf(userId); return !!(p && p.active === true); } catch (e) { return false; } }
  async function logEvent(userId, mode, action, outcome, matched) {
    try { await sb.from("signature_events").insert({ user_id: userId, at: nowIso(), mode: mode || null, action: action, outcome: outcome, matched_user_id: matched || null }); } catch (e) { /* the log never stops a save */ }
  }
  var UNAVAILABLE = { error: "Handwritten signatures are not available just now. Your signature font still works.", reason: "unavailable" };
  async function readRow(userId) {
    var r = await sb.from("member_ids").select(SIG_COLS).eq("user_id", userId).maybeSingle();
    if (r.error) return { error: r.error };
    return { row: r.data || null };
  }

  /* PUT /api/id/me/signature { mode, paths, w, h } or { mode: "upload", png } (+ attest: true for an upload). */
  app.put("/api/id/me/signature", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id, b = req.body || {};
      if (!(await active(me))) return res.status(403).json({ error: "Member ID cards are part of the BizForce membership.", reason: "not_member" });
      if (MODES.indexOf(b.mode) === -1) return res.status(400).json({ error: "mode must be draw or upload." });
      // PIFX 2026-12-21: no new drawn signatures; members upload a mark instead (a drawn one already saved still shows). BEFORE: draw was saved like upload
      if (b.mode === "draw") return res.status(400).json({ error: "Drawn signatures are no longer taken. Upload a mark instead.", reason: "draw_retired" });
      if (b.mode === "upload" && b.attest !== true) return res.status(400).json({ error: "Tick the box to confirm this is your own signature.", reason: "attest" });
      var vec = null, png = null, src;
      if (b.png !== undefined) {
        if (b.mode !== "upload") return res.status(400).json({ error: "A drawn signature is sent as paths." });
        png = readFallbackPng(b.png);
        if (png.error) return res.status(400).json({ error: png.error });
        src = { img: png.img };
      } else {
        vec = readVector(b);
        if (vec.error) return res.status(400).json({ error: vec.error });
        src = { polys: vec.polys, w: vec.w, h: vec.h };
      }
      var fp = fingerprint(src);
      var issued = await deps.ensureIssued(me);
      if (issued.unavailable || issued.error) return res.status(503).json(UNAVAILABLE);
      var mine = await readRow(me);
      if (mine.error) return res.status(503).json(UNAVAILABLE);
      // the same, or nearly the same, signature on another account
      var exact = await sb.from("member_ids").select("user_id").eq("sig_fp_hash", fp.hash).neq("user_id", me).limit(1);
      if (exact.error) return res.status(503).json(UNAVAILABLE);
      var other = exact.data && exact.data[0] ? exact.data[0].user_id : null;
      if (!other) {
        var all = await sb.from("member_ids").select("user_id, sig_fp_hash, sig_fp_grid, sig_phash").neq("user_id", me).not("sig_fp_grid", "is", null).limit(5000);
        if (all.error) return res.status(503).json(UNAVAILABLE);
        for (var i = 0; i < (all.data || []).length && !other; i++) if (isNear(fp, all.data[i])) other = all.data[i].user_id;
      }
      if (other) {
        await logEvent(me, b.mode, "duplicate_refused", "refused", other);
        return res.status(409).json({ error: DUPLICATE, reason: "duplicate" });
      }
      var card = deps.cleanCard((mine.row || {}).card);
      card.sig_mode = b.mode;
      var at = nowIso();
      var up = await sb.from("member_ids").update({
        card: card, updated_at: at, sig_mode: b.mode, sig_svg: vec ? vec.svg : null, sig_png: png ? png.png : null,
        sig_w: vec ? vec.w : png.w, sig_h: vec ? vec.h : png.h, sig_fp_hash: fp.hash, sig_fp_grid: fp.grid, sig_phash: fp.phash,
        sig_attested_at: b.mode === "upload" ? at : null, sig_saved_at: at, sig_protected_png: null, sig_protected_key: null
      }).eq("user_id", me).select("user_id").maybeSingle();
      if (up.error || !up.data) return res.status(up.error && isMissing(up.error) ? 503 : 503).json(up.error && isMissing(up.error) ? UNAVAILABLE : { error: "Your signature could not be saved. Try again.", reason: "write" });
      await logEvent(me, b.mode, mine.row && mine.row.sig_mode ? "change" : "save", "saved", null);
      return res.json({ ok: true, mode: b.mode, w: vec ? vec.w : png.w, h: vec ? vec.h : png.h, kind: vec ? "vector" : "png" });
    } catch (e) { return res.status(503).json({ error: "Your signature could not be saved. Try again.", reason: "write" }); }
  });

  /* DELETE /api/id/me/signature: the handwritten signature removed; the card goes back to its font. */
  app.delete("/api/id/me/signature", deps.requireAuth, async function (req, res) {
    try {
      var me = req.user.id, mine = await readRow(me);
      if (mine.error) return res.status(503).json(UNAVAILABLE);
      if (!mine.row || !mine.row.sig_mode) return res.json({ ok: true, removed: false });
      var card = deps.cleanCard(mine.row.card); card.sig_mode = "type";
      var up = await sb.from("member_ids").update({ card: card, updated_at: nowIso(), sig_mode: null, sig_svg: null, sig_png: null, sig_w: null, sig_h: null,
        sig_fp_hash: null, sig_fp_grid: null, sig_phash: null, sig_attested_at: null, sig_saved_at: null, sig_protected_png: null, sig_protected_key: null }).eq("user_id", me);
      if (up.error) return res.status(503).json(UNAVAILABLE);
      await logEvent(me, mine.row.sig_mode, "remove", "removed", null);
      return res.json({ ok: true, removed: true });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });

  /* GET /api/id/signature/:userId: the vector itself, for its owner only. */
  app.get("/api/id/signature/:userId", deps.requireAuth, async function (req, res) {
    res.set("Cache-Control", "no-store, private, max-age=0");
    try {
      var me = String(req.user.id).toLowerCase(), want = String(req.params.userId || "").toLowerCase();
      if (want === "me") want = me;   // the owner's own pages ask for "me"
      if (want !== me) return res.status(403).json({ error: "Only its owner can load a handwritten signature." });
      var mine = await readRow(me);
      if (mine.error) return res.status(503).json(UNAVAILABLE);
      if (!mine.row || !mine.row.sig_mode) return res.status(404).json({ error: "No handwritten signature saved." });
      return res.json({ mode: mine.row.sig_mode, svg: mine.row.sig_svg || null, png: mine.row.sig_png ? "data:image/png;base64," + mine.row.sig_png : null,
        w: Number(mine.row.sig_w), h: Number(mine.row.sig_h), attested_at: mine.row.sig_attested_at || null, saved_at: mine.row.sig_saved_at || null });
    } catch (e) { return res.status(503).json(UNAVAILABLE); }
  });

  /* GET /api/id/sigimg/:userId: the protected picture, for a signed-in active member viewing a card whose owner switched
     "Show my handwritten signature to others" on. Signed out: nothing. */
  app.get("/api/id/sigimg/:userId", deps.limiter, async function (req, res) {
    res.set("Cache-Control", "no-store, private, max-age=0"); res.set("Pragma", "no-cache");
    try {
      var viewer = await deps.viewerIdFrom(req);
      if (!viewer) return res.status(401).json({ error: "Sign in to see this." });
      if (!(await active(viewer))) return res.status(403).json({ error: "Member ID cards are part of the BizForce membership." });
      var holder = String(req.params.userId || "").toLowerCase();
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(holder)) return res.status(404).json({ error: "Not found" });
      if (!(await deps.pagePublic(holder)) || !(await active(holder))) return res.status(404).json({ error: "Not found" });
      var got = await readRow(holder);
      if (got.error || !got.row || !got.row.sig_mode) return res.status(404).json({ error: "Not found" });
      var card = deps.cleanCard(got.row.card);
      // PIFX 2026-12-21: a saved mark is always shown to members through this protected picture. BEFORE: only with the member's "show to others" switch on
      if (card.sig_mode === "type") return res.status(404).json({ error: "Not found" });
      var colours = deps.colours[card.colour] || deps.colours.bizforce;
      var key = crypto.createHash("sha256").update([RENDER_VERSION, got.row.sig_fp_hash, got.row.sig_saved_at, card.ink, card.colour, got.row.id_number].join("|")).digest("hex");
      var png;
      if (got.row.sig_protected_key === key && got.row.sig_protected_png) png = Buffer.from(got.row.sig_protected_png, "base64");
      else {
        var src = sourceOfRow(got.row);
        if (!src) return res.status(404).json({ error: "Not found" });
        png = protectedPng(src, { ink: card.ink, colours: colours, idNumber: got.row.id_number });
        try { await sb.from("member_ids").update({ sig_protected_png: png.toString("base64"), sig_protected_key: key }).eq("user_id", holder); } catch (e) { /* made again next time */ }
      }
      res.set("Content-Type", "image/png"); res.set("X-Content-Type-Options", "nosniff"); res.set("Content-Disposition", "inline");
      return res.status(200).send(png);
    } catch (e) { return res.status(404).json({ error: "Not found" }); }
  });

  /* GET /api/owner/signature-events: the owner's audit log, newest 200. Anyone else: not found. */
  app.get("/api/owner/signature-events", deps.requireAuth, async function (req, res) {
    try {
      if (!deps.isOwnerAccount(req.user.id)) return res.status(404).json({ error: "Not found" });
      var r = await sb.from("signature_events").select("id, user_id, at, mode, action, outcome, matched_user_id").order("at", { ascending: false }).limit(200);
      if (r.error) return res.json({ rows: [], unavailable: isMissing(r.error) });
      return res.json({ rows: r.data || [] });
    } catch (e) { return res.json({ rows: [], unavailable: true }); }
  });

  return { logEvent: logEvent };
}

module.exports = {
  MODES: MODES, GW: GW, GH: GH, NEAR_GRID: NEAR_GRID, NEAR_PHASH: NEAR_PHASH, OUT_MAX_W: OUT_MAX_W, OUT_MAX_H: OUT_MAX_H, DUPLICATE: DUPLICATE,
  readPath: readPath, readVector: readVector, readStoredSvg: readStoredSvg, svgOf: svgOf, encodePng: encodePng, decodePng: decodePng,
  readFallbackPng: readFallbackPng, rasterPolys: rasterPolys, fingerprint: fingerprint, hexDistance: hexDistance, isNear: isNear,
  protectedPng: protectedPng, isMissing: isMissing, mountSignatureRoutes: mountSignatureRoutes
};
