"use strict";
/* LANG 2026-12-26: what the checks that hold a file to an older commit need to know about the app's languages. BEFORE: no such file.

   strip(text, file)  the page without its one language script line, exactly as every page carries it. A page where the line is
                      missing, is there twice or differs by a character comes back marked, so the comparison fails.
   SERVER_GONE        the six lines of server.js LANG replaced (the reset email's subject, html and text, and the two reads and the
                      one answer of the member's preferences). Any other line removed still fails.
   gone(list)         a check's own list of removed lines with these six added, in the order the checks sort them. */
function tag(file) {
  return "<script src=\"/scripts/i18n.js\" data-page=\"" + file.replace(/\.html$/, "").replace(/\//g, "-") + "\"></script>" +
    "<!-- LANG 2026-12-26: the app in the member's language. BEFORE: no such script -->\n";
}
function strip(text, file) {
  const parts = String(text).split(new RegExp("^[ \\t]*" + tag(file).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "m"));
  return parts.length === 2 ? parts.join("") : text + "\u0000the language script line is not there once";
}
const SERVER_GONE = [
  "      subject:          \"Reset your BizForce AI password\",",
  "      html:             resetHtml,",
  "      text:             resetText,",
  "      .select(\"preferred_language\")",
  "    return (result.data && result.data.preferred_language) || null;",
  "      .select(\"termaximus_active, mist_position, notifications_enabled, preferred_language, agent_card_order, goal_metric, goal_weekly_target, goal_currency, goal_time_zone, goal_set_at, hq_card_view, hq_orbit, agents_card_view, need_alerts\")   // NAMED (Nov 21 2026, FX2): + agents_card_view (migration 200e). NAMED (Nov 23 2026, P3-3): + need_alerts (202b)"
];/* GIFT 2026-12-28: the two answers of the support settings, which now also say gifts_page while ENABLE_LIVE_GIFTS is on. BEFORE: LANG's six alone */
SERVER_GONE.push(
  "    return res.json(Object.assign(ownSupportAnswer(got.row, prof.data && prof.data.username), { accept_bizcash: ex.accept_bizcash, gift_sounds: ex.gift_sounds, extras_unavailable: !!ex.missing }));",
  "    return res.json(Object.assign(ownSupportAnswer(saved.data, prof.data && prof.data.username), { accept_bizcash: ex2.accept_bizcash, gift_sounds: ex2.gift_sounds, extras_unavailable: exMissing || !!ex2.missing }));");
/* MUSIC 2026-12-31: the three music routes of a profile, whose work is now lib/sounds.js (the rights, the original sound). BEFORE: the lines above alone */
SERVER_GONE.push(
  "    return res.json({ tracks: data });",
  "  } catch (error) { next(error); }",
  "});",
  "app.post(\"/api/bfp/music\", requireAuth, async function (req, res, next) {",
  "  try {",
  "    const title     = safeText(req.body.title, 200);",
  "    const audio_url = safeText(req.body.audio_url, 500);",
  "    if (!title)     return res.status(400).json({ error: \"title is required\" });",
  "    if (!audio_url) return res.status(400).json({ error: \"audio_url is required\" });",
  "    const { data: existing } = await supabase.from(\"bf_music_tracks\")",
  "      .select(\"sort_order\").eq(\"user_id\", req.user.id)",
  "      .order(\"sort_order\", { ascending: false }).limit(1).maybeSingle();",
  "    const row = {",
  "      user_id:       req.user.id,",
  "      title,",
  "      artist:        safeText(req.body.artist, 200),",
  "      audio_url,",
  "      cover_url:     safeText(req.body.cover_url, 500),",
  "      duration_secs: req.body.duration_secs ? Number(req.body.duration_secs) : null,",
  "      sort_order:    existing ? existing.sort_order + 1 : 0",
  "    };",
  "    const { data, error } = await supabase.from(\"bf_music_tracks\").insert(row).select(\"*\").single();",
  "    if (error) throw error;",
  "    return res.status(201).json({ track: data });",
  "app.put(\"/api/bfp/music/:id\", requireAuth, async function (req, res, next) {",
  "  try {",
  "    const allowed = [\"title\",\"artist\",\"audio_url\",\"cover_url\",\"duration_secs\",\"sort_order\"];",
  "    const updates = {};",
  "    for (const key of allowed) {",
  "      if (Object.prototype.hasOwnProperty.call(req.body, key)) updates[key] = req.body[key];",
  "    }",
  "    const { data, error } = await supabase.from(\"bf_music_tracks\")",
  "      .update(updates).eq(\"id\", req.params.id).eq(\"user_id\", req.user.id).select(\"*\").single();",
  "    if (error) throw error;",
  "    return res.json({ track: data });",
  "  } catch (error) { next(error); }",
  "});",
  "app.delete(\"/api/bfp/music/:id\", requireAuth, async function (req, res, next) {",
  "  try {",
  "    const { error } = await supabase.from(\"bf_music_tracks\")",
  "      .delete().eq(\"id\", req.params.id).eq(\"user_id\", req.user.id);",
  "    if (error) throw error;",
  "    return res.json({ success: true });",
  "  } catch (error) { next(error); }",
  "});");
const gone = list => list.concat(SERVER_GONE).sort();

module.exports = { tag, strip, SERVER_GONE, gone };
