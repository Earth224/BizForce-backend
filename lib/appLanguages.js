"use strict";
/* LANG 2026-12-26: THE APP'S LANGUAGE (migration 243, ENABLE_APP_LANGUAGES exactly "true"). BEFORE: the interface was in English only.

   user_preferences.app_language is the member's own choice of interface language: en, es, ar or zh; null means never chosen.
   The words themselves are the frontend's (i18n/ and scripts/i18n.js there, made once by scripts/i18n/ here). This file holds
   what the server decides: which values are valid, what the agents write in when they were given no language of their own, and
   the password reset email.

   WHILE THE SWITCH IS OFF nothing here reads app_language: columns() returns the list it was given, languageOf() asks nothing. */

const NAMES = { en: "English", es: "Español", ar: "العربية", zh: "中文" };
/* The agents' tag for each (server.js LANGUAGE_NAMES has all three). English is left out on purpose: with "en" or nothing chosen
   the agents go on answering in the language the member writes in. */
const AGENT_TAGS = { es: "es", ar: "ar", zh: "zh" };

const has = (map, key) => typeof key === "string" && Object.prototype.hasOwnProperty.call(map, key);

function enabled(env) { return (env || process.env).ENABLE_APP_LANGUAGES === "true"; }
function valid(tag) { return has(NAMES, tag); }
function columns(list, env) { return enabled(env) ? list + ", app_language" : list; }
/* The stored value as it is answered: null when never chosen, or when it is not one of the four. */
function shown(row, env) { return enabled(env) && row && valid(row.app_language) ? row.app_language : null; }
/* The language the agents write in when the member set none for them. Null: mirror the member, as before. */
function agentTag(row, env) { const t = shown(row, env); return has(AGENT_TAGS, t) ? AGENT_TAGS[t] : null; }

/* es, ar or zh for a member who chose one, else null. It never throws: an email goes out in English sooner than not at all. */
async function languageOf(supabase, userId, env) {
  if (!enabled(env) || !userId) return null;
  try {
    const r = await supabase.from("user_preferences").select("app_language").eq("user_id", userId).maybeSingle();
    if (r.error) { console.error("[app language] could not be read for user " + userId + ": " + r.error.message + ". English is used."); return null; }
    return agentTag(r.data, env);
  } catch (e) { console.error("[app language] could not be read for user " + userId + ": " + ((e && e.message) || e) + ". English is used."); return null; }
}

/* The password reset email's sentences, as server.js writes them. scripts/i18n/ translates this list with everything else and
   keeps the result in lib/appLanguageMail.json: { es: { "<English>": "<Spanish>" }, ar, zh }. */
const RESET_SENTENCES = [
  "Reset your BizForce AI password",
  "Someone asked to reset the password for this account. If that was you, use the link below. It expires in one hour.",
  "Someone asked to reset the password for this account. If that was you, open the link below. It expires in one hour.",
  "Choose a new password",
  "If the button does not work, paste this into your browser:",
  "If you did not ask for this, you can ignore this email. Your password will not change until someone uses the link above."
];
let mailWords = null;
function mailDictionary() {
  if (mailWords === null) { try { mailWords = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "appLanguageMail.json"), "utf8")); } catch (e) { mailWords = {}; } }
  return mailWords;
}
/* The same email in the member's language: { subject, html, text }. Unless every sentence has its translation it comes back as it was. */
function resetMail(lang, mail, dictionary) {
  const words = has(AGENT_TAGS, lang) ? (dictionary || mailDictionary())[lang] : null;
  if (!words || !RESET_SENTENCES.every(s => has(words, s) && words[s])) return mail;
  const esc = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const swap = (s, f) => RESET_SENTENCES.reduce((t, e) => t.split(e).join(f(words[e])), s);
  return { subject: swap(mail.subject, x => x), text: swap(mail.text, x => x),
    html: swap(mail.html, esc).replace("<div ", '<div lang="' + (lang === "zh" ? "zh-Hans" : lang) + '"' + (lang === "ar" ? ' dir="rtl"' : "") + " ") };
}

module.exports = { NAMES, AGENT_TAGS, RESET_SENTENCES, enabled, valid, columns, shown, agentTag, languageOf, resetMail };
