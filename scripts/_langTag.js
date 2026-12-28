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
const gone = list => list.concat(SERVER_GONE).sort();

module.exports = { tag, strip, SERVER_GONE, gone };
