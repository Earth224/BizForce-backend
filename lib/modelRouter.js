"use strict";
/* SC 2026-12-23: SMART MODEL ROUTING for POST /api/oracle. BEFORE: every Oracle question went to the deep model
   (claude-sonnet-5, max_tokens 8000), however small.

   routeOracle({ text, attachments, toolNeed, history }) -> { route: "deep" | "quick", reason }. Pure: no model call, no
   read, no clock. Deep when the question carries attachments, asks about the mysteries or a chart, a money plan, asks to
   compare or explain why, runs past 60 words, follows a deep answer, or has any harm-adjacent wording. Quick only for a
   short message that is plainly a greeting, thanks, a yes or no, navigation help or a short factual follow-up. Anything
   else is deep: when unsure, deep.

   planFor(route) -> { model, maxTokens }: deep is the Oracle's current model and max tokens; quick is Haiku with 1200.
   enabled(env): ENABLE_MODEL_ROUTING === "true" only (default off). Background jobs never route: their rows are "fixed".
   The ledger's model_route says which: "deep", "quick", "fixed", or "fallback" for a deep answer given by Haiku because
   the deep model failed twice. */

const DEEP_MODEL = "claude-sonnet-5";
const DEEP_MAX_TOKENS = 8000;
const QUICK_MODEL = "claude-haiku-4-5-20251001";
const QUICK_MAX_TOKENS = 1200;
const LONG_WORDS = 60;
const QUICK_MAX_WORDS = 12;
const DEEP_ANSWER_CHARS = 700;   // a prior answer at least this long was a deep answer

const ROUTES = { DEEP: "deep", QUICK: "quick", FIXED: "fixed", FALLBACK: "fallback" };

const HARM = /\b(suicid\w*|kill(ing)? (my|him|her|them)sel\w*|self[- ]?harm\w*|hurt (my|him|her|them)sel\w*|end (it all|my life)|overdose\w*|abus(e|ed|ive|ing)|violen\w*|weapon\w*|gun|threat\w*|stalk\w*|hopeless|can'?t go on|want to die|die|death|grief|grieving|panic attack|crisis|emergenc\w*|danger\w*|illegal|scam\w*|fraud\w*|launder\w*|hack\w*|steal\w*|drug\w*|addict\w*|harass\w*|revenge)\b/i;
const MYSTERIES = /\b(chart|natal|birth ?chart|horoscope|astrolog\w*|zodiac|planet\w*|retrograde|mercury|venus|mars|jupiter|saturn|uranus|neptune|pluto|moon|lunar|solar return|sun sign|rising|ascendant|house[s]?|aspect\w*|transit\w*|numerolog\w*|life path|destiny|soul|tarot|rune\w*|sigil\w*|kabbal\w*|qabal\w*|hermetic\w*|alchem\w*|mystic\w*|myster\w*|esoteric|occult|spirit\w*|karma\w*|dream\w*|omen\w*|sign[s]?|compatib\w*|synastry|eclipse\w*|oracle reading|reading)\b/i;
const MONEY = /(\$\s?\d|\d+\s?(k|usd|dollars?|bfc)\b|\b(money|revenue|income|profit\w*|pric(e|es|ing)|budget\w*|plan(s|ning)?|strateg\w*|forecast\w*|invest\w*|funding|loan\w*|debt\w*|cash ?flow|margin\w*|sales|sell(ing)?|launch\w*|grow(th)?|scale|goal\w*|freedom number|cost\w*|spend\w*|ads?|campaign\w*|offer\w*|customer\w*|clients?)\b)/i;
const REASONING = /\b(compare|comparison|versus|vs\.?|why|explain\w*|difference\w*|pros and cons|trade-?offs?|should i|which is better|better than|worse than|analy[sz]\w*|evaluate|assess\w*|recommend\w*|what if)\b/i;
const GREETING = /^(hi|hello|hey|hiya|howdy|greetings|good (morning|afternoon|evening|night)|yo)\b/i;
const THANKS = /^(thanks?( you)?|thank u|thx|ty|cheers|much appreciated|i appreciate( it| that)?|appreciate it|perfect,? thanks?|great,? thanks?)\b/i;
const YES_NO = /^(yes|yeah|yep|yup|no|nope|nah|ok(ay)?|sure|got it|understood|cool|great|perfect|sounds good|will do|done|alright|right)\b/i;
const NAVIGATION = /\b(where (is|are|do i find|can i find)|how do i (get to|find|open|go to)|which page|take me to|open the|go to the|where'?s the|link to|navigate to|find the (page|button|setting|settings|tab))\b/i;
const FACT_START = /^(what|when|which|who|is|are|does|do|did|can|was|where)\b/i;

function wordsOf(text) {
  return String(text || "").trim().split(/\s+/).filter(Boolean);
}

function enabled(env) {
  return !!env && env.ENABLE_MODEL_ROUTING === "true";
}

/* The last assistant message in history ([{ role, content }], oldest first), or "". */
function lastAnswer(history) {
  var list = Array.isArray(history) ? history : [];
  for (var i = list.length - 1; i >= 0; i--) {
    var m = list[i];
    if (m && m.role === "assistant") return typeof m.content === "string" ? m.content : "";
  }
  return "";
}

function routeOracle(input) {
  var o = input || {};
  var text = String(o.text || "").trim();
  var words = wordsOf(text);
  var attachments = Array.isArray(o.attachments) ? o.attachments.length : Number(o.attachments) || 0;
  if (attachments > 0) return { route: ROUTES.DEEP, reason: "attachments" };
  if (o.toolNeed === true) return { route: ROUTES.DEEP, reason: "tools" };
  if (!text) return { route: ROUTES.DEEP, reason: "unsure" };
  if (HARM.test(text)) return { route: ROUTES.DEEP, reason: "care" };
  if (words.length > LONG_WORDS) return { route: ROUTES.DEEP, reason: "long" };
  if (MYSTERIES.test(text)) return { route: ROUTES.DEEP, reason: "mysteries" };
  if (MONEY.test(text)) return { route: ROUTES.DEEP, reason: "money" };
  if (REASONING.test(text)) return { route: ROUTES.DEEP, reason: "reasoning" };
  var socialOnly = GREETING.test(text) || THANKS.test(text);
  if (!socialOnly && lastAnswer(o.history).length >= DEEP_ANSWER_CHARS) return { route: ROUTES.DEEP, reason: "follow-up" };
  if (words.length > QUICK_MAX_WORDS) return { route: ROUTES.DEEP, reason: "unsure" };
  if (GREETING.test(text)) return { route: ROUTES.QUICK, reason: "greeting" };
  if (THANKS.test(text)) return { route: ROUTES.QUICK, reason: "thanks" };
  if (YES_NO.test(text)) return { route: ROUTES.QUICK, reason: "yes-no" };
  if (NAVIGATION.test(text)) return { route: ROUTES.QUICK, reason: "navigation" };
  if (words.length <= 8 && FACT_START.test(text) && /\?\s*$/.test(text)) return { route: ROUTES.QUICK, reason: "short follow-up" };
  return { route: ROUTES.DEEP, reason: "unsure" };
}

function planFor(route) {
  if (route === ROUTES.QUICK) return { model: QUICK_MODEL, maxTokens: QUICK_MAX_TOKENS };
  return { model: DEEP_MODEL, maxTokens: DEEP_MAX_TOKENS };
}

/* The member-visible line under an answer the quicker model gave because the deeper one failed. The page shows the
   same words (oracle.html); this copy is for the checks. */
const FALLBACK_NOTE = "Answered by my quicker mind while my deeper one rests. Ask again for full depth.";

module.exports = {
  DEEP_MODEL, DEEP_MAX_TOKENS, QUICK_MODEL, QUICK_MAX_TOKENS, LONG_WORDS, QUICK_MAX_WORDS, DEEP_ANSWER_CHARS, ROUTES, FALLBACK_NOTE,
  enabled, routeOracle, planFor, lastAnswer, wordsOf
};
