/* ══════════════════════════════════════════════════════════════════════════
   lib/navigate.js - TALK TO NAVIGATE (SE, Dec 24 2026).
   SE 2026-12-24: "take me to Lead Radar" from the Oracle or the Guide's ask box answers and opens the page after a 3 second
   countdown the member can Cancel. BEFORE: neither could open a page.

   THE DESTINATIONS are a curated list of real member pages (each page is a key of lib/appMap.json's pages, the list the
   Guide may use; scripts/checkStageE.js holds that, and holds the frontend's scripts/bf-navigate.js DESTINATIONS equal to
   this list). members: true marks a page a free account may not open: scripts/bf-access.js MEMBER_PAGES, and HQ's
   lessons.html, which the bottom bar's HQ tab keeps for members. Nothing outside the list is ever offered.
   THE RULE (no model call): a message that is ONLY "take me to", "go to", "open", "show me", "bring me to" or
   "navigate to", then a destination's name or synonym ("the", "my" and "page" allowed around it, "please" at either end).
   THE TOOL (the Oracle's Stage B loop): navigate { key } with key one of DESTINATION_KEYS; anything else is refused.
   ══════════════════════════════════════════════════════════════════════════ */
"use strict";

var DESTINATIONS = [
  { key: "dashboard", label: "Dashboard", href: "/dashboard.html", members: true, names: ["dashboard", "hq", "hq dashboard"] },
  { key: "home", label: "Home", href: "/home.html", members: false, names: ["home", "home feed", "feed"] },
  { key: "lead-radar", label: "Lead Radar", href: "/agents/lead-radar.html", members: true, names: ["lead radar", "leads", "radar"] },
  { key: "orders", label: "your orders", href: "/lessons.html", members: true, names: ["orders", "orders this week", "council orders"] },
  { key: "lessons", label: "Lessons", href: "/lessons.html", members: true, names: ["lessons", "what my council learned"] },
  { key: "freedom", label: "Freedom", href: "/lessons.html?view=freedom", members: true, names: ["freedom", "freedom number"] },
  { key: "mychart", label: "My Chart", href: "/mychart.html", members: true, names: ["chart", "my chart", "birth chart", "natal chart"] },
  { key: "oracle", label: "the Oracle", href: "/oracle.html", members: true, names: ["oracle", "termaximus"] },
  { key: "wallet", label: "Wallet", href: "/wallet.html", members: true, names: ["wallet", "bizcash", "bizcash wallet", "bfc wallet"] },
  { key: "agents", label: "Agent Hub", href: "/agents-hub.html", members: true, names: ["agents", "agent hub", "agents hub"] },
  { key: "calendar", label: "Calendar", href: "/calendar.html", members: true, names: ["calendar"] },
  { key: "crm", label: "CRM", href: "/crm.html", members: true, names: ["crm", "contacts"] },
  { key: "market", label: "Market", href: "/marketplace.html", members: false, names: ["market", "marketplace", "bizforce market"] },
  { key: "inbox", label: "Inbox", href: "/inbox.html", members: false, names: ["inbox", "messages"] },
  { key: "profile", label: "Profile", href: "/profile.html", members: false, names: ["profile"] },
  { key: "purchases", label: "My Purchases", href: "/my-purchases.html", members: false, names: ["purchases", "my purchases"] },
  { key: "settings", label: "Settings", href: "/settings.html", members: false, names: ["settings"] },
  { key: "billing", label: "Billing", href: "/billing.html", members: false, names: ["billing", "membership", "subscription"] },
  { key: "your-data", label: "Your data", href: "/your-data.html", members: false, names: ["your data", "data"] },
  { key: "privacy", label: "Privacy", href: "/privacy.html", members: false, names: ["privacy", "privacy policy"] },
  { key: "trust", label: "Trust", href: "/trust.html", members: false, names: ["trust", "trust page"] }
];
var DESTINATION_KEYS = DESTINATIONS.map(function (d) { return d.key; });
var VERBS = ["take me to", "bring me to", "navigate to", "go to", "show me", "open"];
var MAX_TEXT = 120;

function byKey(key) { return DESTINATIONS.filter(function (d) { return d.key === key; })[0] || null; }
function publicDestination(d) { return d ? { key: d.key, label: d.label, href: d.href } : null; }
function mayOpen(d, member) { return !!d && (member === true || d.members !== true); }

/* The whole message, or null: lower case, punctuation off the ends, "please" at either end, one verb, then "the"/"my", the
   name, then "page". */
function destinationOf(text) {
  var t = String(text == null ? "" : text).toLowerCase().replace(/\s+/g, " ").trim();
  if (!t || t.length > MAX_TEXT) return null;
  t = t.replace(/^[\s.,!?;:'"]+|[\s.,!?;:'"]+$/g, "").replace(/^please,? /, "").replace(/,? please$/, "").trim();
  var verb = VERBS.filter(function (v) { return t.indexOf(v + " ") === 0; })[0];
  if (!verb) return null;
  var rest = t.slice(verb.length + 1).trim().replace(/ page$/, "").replace(/^(the|my) /, "").trim();
  if (!rest) return null;
  return DESTINATIONS.filter(function (d) { return d.names.indexOf(rest) !== -1; })[0] || null;
}

/* resolve(text, member) -> null (not a navigation request), or { navigate: {key,label,href} | null, note, members_only } */
function resolve(text, member) {
  var d = destinationOf(text);
  if (!d) return null;
  if (!mayOpen(d, member)) {
    return { navigate: null, members_only: true, note: d.label.charAt(0).toUpperCase() + d.label.slice(1) + " is for members. Billing is where membership starts.",
      link: { page: "billing.html", href: "/billing.html" } };
  }
  return { navigate: publicDestination(d), members_only: false, note: "Opening " + d.label + " for you." };
}

/* The Oracle's tool. */
var TOOL_DEF = {
  name: "navigate",
  description: "Open one BizForce page for the member, only when they ask to go to or open a page. The page opens after a 3 second countdown they can cancel. Say in words that you are opening it.",
  input_schema: { type: "object", properties: { key: { type: "string", enum: DESTINATION_KEYS.slice() } }, required: ["key"], additionalProperties: false }
};
/* input from the model; member: whether the caller may open member pages. -> { ok, navigate } or { error } */
function toolCall(input, member) {
  var key = input && typeof input.key === "string" ? input.key : "";
  var d = DESTINATION_KEYS.indexOf(key) === -1 ? null : byKey(key);
  if (!d) return { error: "key must be one of: " + DESTINATION_KEYS.join(", ") + "." };
  if (!mayOpen(d, member)) return { error: "That page is for members; do not open it." };
  return { ok: true, navigate: publicDestination(d) };
}

module.exports = {
  DESTINATIONS: DESTINATIONS, DESTINATION_KEYS: DESTINATION_KEYS, VERBS: VERBS, MAX_TEXT: MAX_TEXT, TOOL_DEF: TOOL_DEF,
  byKey: byKey, destinationOf: destinationOf, resolve: resolve, toolCall: toolCall, mayOpen: mayOpen, publicDestination: publicDestination
};
