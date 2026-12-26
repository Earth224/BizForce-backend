"use strict";
/* lib/headerPhoto.js - POL 2026-12-25: the photo on the round account button (Executive HQ's top bar). BEFORE: initials only.
   The member's choice is on their own bf_profiles row (migration 241): header_photo_mode 'profile' | 'custom' | 'initial'
   (null is the initial) and header_photo_path, their own upload in avatars/<their id>/ for 'custom'. Read and written by
   GET and PUT /api/bfp/profile/me, never by the public profile (BF_PUBLIC_PROFILE_COLUMNS names neither).
   Until 241 runs, a save answers 503 and changes nothing, and the page keeps the initial. */
const MODES = Object.freeze(["profile", "custom", "initial"]);
const UNAVAILABLE = Object.freeze({ error: "The header photo cannot be saved yet. Nothing was changed.", reason: "header_photo_unavailable" });

function asked(body) { return !!body && Object.prototype.hasOwnProperty.call(body, "header_photo_mode"); }
/* An image the member uploaded themselves, in the avatars folder (lib/uploadCheck.js ownPath). */
function ownPhoto(path, userId) {
  const UC = require("./uploadCheck");
  return typeof path === "string" && path.length < 301 && UC.ownPath(path, userId) === "avatars" && !/\.(?:mp4|mov|webm|m4v)$/i.test(path);
}
/* What to write for this request: { updates } or { status, body }. read() gives the member's stored row, asked only when
   'custom' comes with no new photo. */
async function plan(body, userId, read) {
  const mode = body.header_photo_mode;
  if (MODES.indexOf(mode) === -1) return { status: 400, body: { error: "Choose your profile photo, a photo or your initial.", key: "header_photo_mode" } };
  if (mode !== "custom") return { updates: { header_photo_mode: mode } };
  if (body.header_photo_path !== undefined && body.header_photo_path !== null) {
    if (!ownPhoto(body.header_photo_path, userId)) return { status: 400, body: { error: "That photo is not one of yours.", key: "header_photo_path" } };
    return { updates: { header_photo_mode: mode, header_photo_path: body.header_photo_path } };
  }
  const row = await read();
  if (!row || !ownPhoto(row.header_photo_path, userId)) return { status: 400, body: { error: "Choose a photo first.", key: "header_photo_path" } };
  return { updates: { header_photo_mode: mode } };
}
function missing(error) { return !!error && /header_photo_(?:mode|path)/.test(String(error.message || "")) && !/_check/.test(String(error.message || "")); }
/* The chosen photo's public address for the member's own page, or null. */
function urlOf(row, userId, publicUrl) { return row && ownPhoto(row.header_photo_path, userId) ? publicUrl(row.header_photo_path) : null; }

module.exports = { MODES, UNAVAILABLE, asked, ownPhoto, plan, missing, urlOf };
