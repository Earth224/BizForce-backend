/* ══════════════════════════════════════════════════════════════════════════
   checkAgentBriefTruth.js — what every agent is told about the platform, the
   business and how long it may write is true.

   THE DEFECTS.
     - config/brain.js told every agent "Pricing: $29.99/month" while
       PLAN_CONFIG charged 199, and listed 19 agents where the roster has 18
       ("general" is the fallback, not an agent).
     - formatBusinessProfile rendered 11 columns of business_profiles and
       dropped the rest — including offer and banned_topics.
     - processAiTask capped sixteen specialists at 1,200 output tokens, and a
       run cut off at the ceiling looked like a short answer.

   WHAT THIS PROVES, against the working copy, with no model call and no
   database write:
     1. PRICE. The assembled system prompt states PLAN_CONFIG.all_access.price
        and its tier name, read through useBillingPlans — not a typed figure.
     2. ROSTER. "Agents on this platform (N)" has N equal to the real roster
        (the keys of AGENT_SYSTEM_PROMPTS) and lists exactly those agents.
     3. PROFILE. banned_topics renders when set; a profile without the extra
        columns renders none of them and no placeholder for them, while the
        eleven core lines are unchanged.
     4. CEILINGS. TASK_OUTPUT_TOKEN_CEILINGS holds 8,192 for executive and
        content and 4,096 for the other sixteen, and processAiTask hands the
        model exactly that ceiling (1,200 for the general fallback).
     5. STOP REASON. processAiTask, given a reply that stopped at max_tokens,
        writes ai_tasks.error saying so, naming the ceiling; given end_turn,
        writes null.
     6-10. THE OTHER SYSTEMS. Each corrected sentence about Lead Radar, SMS,
        social publishing, the subscription and agent_memory is asserted
        twice: once against the code it describes (leadRadar.js, server.js)
        and once against what the agents are told. Social publishing reaches
        Bluesky only, from a member's own connected account, through approval
        or their own automation (backend 1b95c1c); every other platform is
        saved unpublished, so it must be named, not left out, and must agree
        with the Social Agent's description.
     11. NO INVENTION. NO_INVENTION_RULE covers statistics, offers, arithmetic,
        estimates and "I don't have that figure", and is the LAST block of the
        assembled prompt — after memory, which carries earlier invented
        figures — appearing once and not also inside BRAIN_DIRECTIVES.
     12. TASKS PER AGENT. getLiveStats, run against a fake table of 7,951 rows
        that returns at most 1,000 to a non-count select, reports sales as
        7,900, every agent exactly, and a breakdown summing to tasksRun.
     13. LEAD RADAR BY ACCOUNT. NAMED (Nov 23 2026, LR-2): BEFORE getLiveStats
        said "available" to the credential owner only, with the constant the
        lead routes refused on. AFTER Lead Radar is every member's: getLiveStats
        says "available" to a member (the owner's pass included), "not available"
        to a free account and nothing (null) when the plan cannot be read; the
        knowledge text points at that line and covers available, not available
        and absent.
     14. WHAT A ZERO MEANS. A zero-stats account — every figure getLiveStats
        produces, at 0 — renders a stats block that says the counts cover only
        BizForce on this account, that a zero means nothing recorded here,
        never "none", never a baseline or projection input, and that the
        user's own site, lists, channels and sales are not measured; every
        zero is still shown, each with what it counts; and the trailing
        NO_INVENTION_RULE says the same of the stats it names as a source.
        Section 11 also holds the rule at 1,600 characters or fewer, with every
        clause giving a sentence, a slot or an example, or naming a specific
        error — the only kind measured to land — and no ESTIMATE or "assuming".
     15. PEOPLE AND PRODUCT FACTS. The rule forbids words presented as a
        customer's, even as an example or labelled sample, and what customers
        do or how many there are, and gives the marked slot instead; forbids
        product and company facts the profile does not hold; and makes BANNED
        TOPICS bind words put in a customer's mouth.
     16. REASONING STAYS OUT OF THE REPLY. The model call has no private
        reasoning channel (no thinking parameter), so the directive no longer
        says "internally": it says the thinking is not part of the reply, the
        reply begins with the answer, and no section narrates the reasoning.
     17. INVENTED CUSTOMER WORDS, IN CODE. processAiTask screens the output
        before the first result write and the memory write. Run with an agent
        reply holding the two clean-2 fabrications, neither appears in any
        stored row — result, error or agent_memory — and the result opens with
        the notice and carries the marked slots. A quotation the user supplied,
        in the request or the profile, is kept; a question, a negated
        instruction, the placeholder and an unattributed line are left alone.
     21. MODEL AND THINKING CHOICE, HARNESS ONLY. A non-harness account that
        sends `model` or `thinking` is refused (look-alike addresses included)
        and one that sends neither is unaffected; a harness account gets one of
        exactly three models and is refused anything else; a thinking value is
        accepted only where that model's API accepts it (Sonnet 5.5 refuses
        "disabled", Haiku takes none); the route checks before writing a task
        row; processAiTask hands both choices to callAnthropicText, which sends
        thinking only when given; and the ledger records the model that
        answered.
     22. CEILINGS BY MODEL. Haiku — named or by default — gets the table
        unchanged for every agent; a Sonnet gets 1.5x for the tokenizer, plus
        4,096 for thinking unless thinking is off.
     23. THINKING TOKENS. readThinkingTokens gives the reported number, 0 when
        the API said 0, and null (never 0) when it said nothing; the ledger
        names the column only for a number; a database without migration 127
        still gets the row, without the column; and the migration exists.
     NOT ASSERTED, because no source file holds it: the deployed values of
     ENABLE_MASTODON_RADAR, ENABLE_YOUTUBE_RADAR, ENABLE_LEAD_SCORING and
     ENABLE_DRIP_SCHEDULER ("off by default" is what the code says, not what
     Railway has set); and the Oracle and card-builder sentences, which were
     true and were not changed.

   MUTATE=price    states a typed $29.99 again                 → 1 goes red
   MUTATE=roster   lists every PLATFORM_KNOWLEDGE agent again  → 2 goes red
   MUTATE=banned   drops the banned_topics line                → 3 goes red
   MUTATE=ceiling  puts operations back to 1,200               → 4 goes red
   MUTATE=stop     stops writing the stop reason               → 5 goes red
   MUTATE=radar    restores "scores against the profile"       → 6 goes red (NAMED (Nov 23 2026, LR-2): re-anchored on the LR-2 text)
   MUTATE=sms      restores "broadcasts segmentable by filter" → 7 goes red
   MUTATE=social   leaves social publishing out                → 8 goes red
   MUTATE=socialstale restores "publishing ... currently unavailable" → 8 goes red
   MUTATE=socialagent the Social Agent claims Instagram posts   → 8 goes red
   MUTATE=invent   puts the rule with the directives, not last → 11 goes red
   MUTATE=tally    restores the fetch-and-tally byAgent        → 12 goes red
   MUTATE=owner    restores "unavailable to customer accounts" → 13 goes red
   MUTATE=zero     restores "this user's real, current usage"  → 14 goes red
   MUTATE=dontknow     drops the "I don't have that figure" clause → 11 goes red
   MUTATE=memory       drops the memory-is-not-fact clause     → 11 goes red
   MUTATE=offers       drops the only-the-profile's-offers clause → 11 goes red
   MUTATE=zerobase     drops the stats-scope and zero clause   → 14 goes red
   MUTATE=testimonial  drops the customer-words clause         → 15 goes red
   MUTATE=product      drops the product-facts clause          → 15 goes red
   MUTATE=reach        drops "BANNED TOPICS bind every word"   → 15 goes red
   MUTATE=reasoning    restores "reason step-by-step and internally" → 16 goes red
   MUTATE=screen       screens the output but stores the original → 17 goes red
   MUTATE=cue          takes out any first-person quote, attributed or not → 17 goes red
   MUTATE=harnessgate  any account may pick its model           → 21 goes red
   MUTATE=allowlist    a harness account may name any model     → 21 goes red
   MUTATE=modelpass    processAiTask drops the chosen model     → 21 goes red
   MUTATE=thinkinggate any thinking value with any model        → 21 goes red
   MUTATE=thinkingpass processAiTask drops the thinking choice  → 21 goes red
   MUTATE=thinkingsend callAnthropicText never sends thinking   → 21 goes red
   MUTATE=haikuceiling Haiku gets the Sonnet scaling            → 4 and 22 go red
   MUTATE=sonnetceiling no room for thinking on a Sonnet        → 22 goes red
   MUTATE=thinkingnull a missing thinking count is written as 0 → 23 goes red
   MUTATE=thinkingretry no retry when migration 127 is missing  → 23 goes red
   Each mutation is applied to extracted source, never to a file, and refuses
   to run if its anchor is not found.
   ══════════════════════════════════════════════════════════════════════════ */

require("dotenv").config();

const { createResidueGuard, resolveSubjectAccount } = require("./checkRunResidue");
const SUBJECT_USER_ID = resolveSubjectAccount();

const fs = require("fs");
const vm = require("vm");
const path = require("path");
const { definitionOf, braceMatch } = require("./_shared");
const REPO = path.join(__dirname, "..");

const { createClient } = require("@supabase/supabase-js");
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY
);
/* Nothing here writes; the guard exists so a future edit that adds a write has
   somewhere to record it, and its read-back runs regardless. */
const residue = createResidueGuard({ supabase: supabase, name: "agentBriefTruth", subject: SUBJECT_USER_ID, tables: [] });
residue.install();

const MUTATIONS = ["price", "roster", "banned", "ceiling", "stop", "radar", "sms", "social", "socialstale", "socialagent", "socialcall", "socialstatus", "invent", "tally", "owner", "zero",
  "dontknow", "memory", "offers", "zerobase", "testimonial", "product", "reach", "reasoning", "screen", "cue",
  "opener", "sequence", "audit", "reader", "superlative", "anchor", "asking", "grouped",
  "widen", "flagship", "sellingpoint", "inslot", "economics", "econanchor",
  "harnessgate", "allowlist", "modelpass", "taskdefault",
  "thinkinggate", "thinkingpass", "thinkingsend", "haikuceiling", "sonnetceiling", "thinkingnull", "thinkingretry"];
const MUTATE = process.env.MUTATE || "";
const MUT = require("./_shared");
// One rule for every mutation runner (scripts/_shared.js): an unmatched search text is an ERROR, never a catch.
if (process.env.MUTATE === "all") MUT.runAllMutations(__filename, MUTATIONS);
if (MUTATE && MUTATIONS.indexOf(MUTATE) === -1) { console.error("Unknown MUTATE=" + MUTATE + ". Known: " + MUTATIONS.join(", ")); process.exit(2); }

let failures = 0;
function check(label, ok, detail) {
  if (ok) console.log("    pass  " + label);
  else { failures++; console.log("    FAIL  " + label + (detail !== undefined ? "  [" + detail + "]" : "")); }
}
function mutate(src, from, to, what) {
  return MUT.replaceOnce(src, from, to, what);
}

let SERVER = fs.readFileSync(path.join(REPO, "server.js"), "utf8").replace(/\r\n/g, "\n");
// #8 code (launch audit #22c): a publish reaches a social platform again
if (MUTATE === "socialcall") {
  SERVER = mutate(SERVER, "        status:         \"not_published\",\n",
    "        status:         \"not_published\",\n        relay:          await fetch(\"https://zernio.com/api/v1/posts\"),\n", "socialcall");
}
// #8 code: a publish is saved as something other than not_published
if (MUTATE === "socialstatus") {
  SERVER = mutate(SERVER, "        status:         \"not_published\",\n", "        status:         \"scheduled\",\n", "socialstatus");
}
if (MUTATE === "tally") {
  SERVER = mutate(SERVER, `    countTasksByAgent(userId)\n  ]);`, `    supabase.from("ai_tasks").select("agent_type").eq("user_id", userId)\n  ]);`, "tally");
  SERVER = mutate(SERVER, `  } else {\n    byAgent = agentRowsResult.byAgent;\n  }`,
    `  } else if (Array.isArray(agentRowsResult.data)) {\n    agentRowsResult.data.forEach(function (row) {\n      var t = row.agent_type || "general";\n      byAgent[t] = (byAgent[t] || 0) + 1;\n    });\n  }`, "tally");
  console.log("\n!! MUTATION: byAgent is a fetch-and-tally again — 12 must fail.");
}
if (MUTATE === "taskdefault") {
  SERVER = mutate(SERVER, "  if (absent(requested) && absent(requestedThinking)) return { model: TASK_DEFAULT_MODEL, thinking: TASK_DEFAULT_THINKING };",
    "  if (absent(requested) && absent(requestedThinking)) return { model: undefined, thinking: undefined };", "taskdefault");
  console.log("\n!! MUTATION: an account that sends nothing runs on Haiku again — 21 and 22 must fail.");
}
if (MUTATE === "harnessgate") {
  SERVER = mutate(SERVER, "  if (email.slice(-TASK_MODEL_HARNESS_DOMAIN.length) !== TASK_MODEL_HARNESS_DOMAIN) {", "  if (false) {", "harnessgate");
  console.log("\n!! MUTATION: any account may pick its model — 21 must fail.");
}
if (MUTATE === "allowlist") {
  SERVER = mutate(SERVER, "  if (!absent(requested) && TASK_MODEL_ALLOWLIST.indexOf(requested) === -1) {", "  if (false) {", "allowlist");
  console.log("\n!! MUTATION: a harness account may name any model — 21 must fail.");
}
if (MUTATE === "modelpass") {
  SERVER = mutate(SERVER, "maxTokens, userId, taskModel, {", "maxTokens, userId, undefined, {", "modelpass");
  console.log("\n!! MUTATION: processAiTask drops the chosen model and runs Haiku — 21 must fail.");
}
if (MUTATE === "thinkinggate") {
  SERVER = mutate(SERVER, "  if (accepted.indexOf(requestedThinking) === -1) {", "  if (false) {", "thinkinggate");
  console.log("\n!! MUTATION: any thinking value goes with any model — 21 must fail.");
}
if (MUTATE === "thinkingpass") {
  SERVER = mutate(SERVER, "        }, taskThinking);", "        }, undefined);", "thinkingpass");
  console.log("\n!! MUTATION: processAiTask drops the thinking choice — 21 must fail.");
}
if (MUTATE === "thinkingsend") {
  SERVER = mutate(SERVER, "      if (thinking) request.thinking = { type: thinking };\n", "", "thinkingsend");
  console.log("\n!! MUTATION: callAnthropicText never sends a thinking setting — 21 must fail.");
}
if (MUTATE === "haikuceiling") {
  SERVER = mutate(SERVER, "  if (!model || model === \"claude-haiku-4-5-20251001\") return base;\n", "", "haikuceiling");
  console.log("\n!! MUTATION: Haiku gets the Sonnet scaling — 4 and 22 must fail.");
}
if (MUTATE === "sonnetceiling") {
  SERVER = mutate(SERVER, "? text : text + TASK_OUTPUT_THINKING_ALLOWANCE;", "? text : text;", "sonnetceiling");
  console.log("\n!! MUTATION: a thinking Sonnet gets no room for its thinking — 22 must fail.");
}
if (MUTATE === "thinkingnull") {
  SERVER = mutate(SERVER, "  if (!details || typeof details !== \"object\") return null;", "  if (!details || typeof details !== \"object\") return 0;", "thinkingnull");
  console.log("\n!! MUTATION: an unreported thinking count is written as 0 — 23 must fail.");
}
if (MUTATE === "thinkingretry") {
  SERVER = mutate(SERVER, "if (insertResult.error && row.thinking_tokens !== undefined && /thinking_tokens/i", "if (false && insertResult.error && /thinking_tokens/i", "thinkingretry");
  console.log("\n!! MUTATION: no retry when migration 127 is missing — 23 must fail.");
}
if (MUTATE === "superlative") {
  SERVER = mutate(SERVER, "        output = superlativeScreen.text;\n", "", "superlative");
  console.log("\n!! MUTATION: the superlative screen runs but its marks are not stored — 19 must fail.");
}
if (MUTATE === "anchor") {
  SERVER = mutate(SERVER, "    if (!anchored) continue;\n    flags.push({ pattern: \"sales_superlative\"", "    flags.push({ pattern: \"sales_superlative\"", "anchor");
  console.log("\n!! MUTATION: a superlative about anything is flagged, anchored to this business or not — 19 must fail.");
}
if (MUTATE === "asking") {
  SERVER = mutate(SERVER, "    if (ASKING.test(sentence.trim()) || NEGATED.test(sentence)) continue;\n    if (hit && profileLower", "    if (NEGATED.test(sentence)) continue;\n    if (hit && profileLower", "asking");
  console.log("\n!! MUTATION: a question or a find-out instruction is flagged as a claim — 19 must fail.");
}
if (MUTATE === "widen") {
  SERVER = mutate(SERVER, "|strongest (?:revenue|sellers?|performers?|products?)|revenue plays?|outsells?|reach(?:es)? for first|go-to (?:product|shot|seller)|most[- ](?:ordered|requested|purchased))", ")", "widen");
  console.log("\n!! MUTATION: the superlative list is back to its clean-5 width — 19 must fail.");
}
if (MUTATE === "inslot") {
  SERVER = mutate(SERVER, "    if (!insideSlot(m.index, m.index + m[0].length) &&\n        !(CUSTOMER_CUE", "    if (!(CUSTOMER_CUE", "inslot");
  console.log("\n!! MUTATION: a sample testimonial inside the slot needs a cue again — 17 must fail.");
}
if (MUTATE === "sellingpoint") {
  SERVER = mutate(SERVER, "best[- ]?sell(?:er|ers|ing(?![- ]points?\\b))|top[- ]?sell(?:er|ers|ing(?![- ]points?\\b))", "best[- ]?sell(?:er|ers|ing)|top[- ]?sell(?:er|ers|ing)", "sellingpoint");
  console.log("\n!! MUTATION: \"best selling point\" is a sales claim again — 19 must fail.");
}
if (MUTATE === "flagship") {
  SERVER = mutate(SERVER, "    var misusedFlagship = !hit && FLAGSHIP.test(sentence) &&", "    var misusedFlagship = false &&", "flagship");
  console.log("\n!! MUTATION: \"flagship\" said of the wrong product is no longer flagged — 19 must fail.");
}
if (MUTATE === "economics") {
  SERVER = mutate(SERVER, "        output = economicsScreen.text;\n", "", "economics");
  console.log("\n!! MUTATION: the economics screen runs but its marks are not stored — 20 must fail.");
}
if (MUTATE === "econanchor") {
  SERVER = mutate(SERVER, "    if (!anchored) continue;\n    flags.push({ pattern: \"unsupported_economics\"", "    flags.push({ pattern: \"unsupported_economics\"", "econanchor");
  console.log("\n!! MUTATION: any margin sentence is flagged, about this business or not — 20 must fail.");
}
if (MUTATE === "grouped") {
  SERVER = mutate(SERVER, "  for (var i = 0; i < patterns.length; i++) {\n    var group = removals.filter(function (r) { return r.pattern === patterns[i]; });\n",
    "  for (var i = 0; i < 1; i++) {\n    var group = removals;\n", "grouped");
  console.log("\n!! MUTATION: all findings go in one insert, so a refused pattern takes the others with it — 19 must fail.");
}
if (MUTATE === "audit") {
  SERVER = mutate(SERVER, "            throw updateResult.error;\n        }\n\n        await recordTestimonialRemovals(taskId, userId, agentType, screenFindings);\n",
    "            throw updateResult.error;\n        }\n", "audit");
  console.log("\n!! MUTATION: a completed task no longer records what the screen removed — 18 must fail.");
}
if (MUTATE === "reader") {
  SERVER = mutate(SERVER, "async function recordTestimonialRemovals(", "async function readRemovalsForPrompt(userId) {\n  return supabase.from(\"testimonial_screen_removals\").select(\"passage\").eq(\"user_id\", userId);\n}\nasync function recordTestimonialRemovals(", "reader");
  console.log("\n!! MUTATION: something now reads the removal record — 18 must fail.");
}
if (MUTATE === "screen") {
  SERVER = mutate(SERVER, "        output = testimonialScreen.text;\n", "", "screen");
  console.log("\n!! MUTATION: processAiTask screens the output but stores the original — 17 must fail.");
}
if (MUTATE === "cue") {
  // The cue now shares its condition with insideSlot; a cue that never exempts is the same as the line removed.
  SERVER = mutate(SERVER, "        !(CUSTOMER_CUE.test(before) || CUSTOMER_CUE.test(after) || SIGNATURE.test(after))) continue;\n", "        false) continue;\n", "cue");
  console.log("\n!! MUTATION: any first-person quote is taken out, attributed or not — 17 must fail.");
}
function def(name) {
  const d = definitionOf(SERVER, name);
  if (!d) { console.error("EXTRACTION FAILED: " + name + " not found in server.js"); process.exit(3); }
  return d;
}
function routeBody(signature) {
  const at = SERVER.indexOf(signature);
  if (at === -1) { console.error("EXTRACTION FAILED: " + signature + " not found in server.js"); process.exit(3); }
  return SERVER.slice(at, braceMatch(SERVER, SERVER.indexOf("{", SERVER.indexOf("function", at))));
}
const RADAR = fs.readFileSync(path.join(REPO, "leadRadar.js"), "utf8").replace(/\r\n/g, "\n");
function radarDef(name) {
  const d = definitionOf(RADAR, name);
  if (!d) { console.error("EXTRACTION FAILED: " + name + " not found in leadRadar.js"); process.exit(3); }
  return d;
}

/* ── config/brain.js, loaded from source so a mutation can be applied ───── */
let BRAIN = fs.readFileSync(path.join(REPO, "config", "brain.js"), "utf8").replace(/\r\n/g, "\n");
if (MUTATE === "price") {
  BRAIN = mutate(BRAIN, `"Pricing: $" + (Number.isInteger(plan.price) ? String(plan.price) : plan.price.toFixed(2)) +`,
    `"Pricing: $29.99" +`, "price");
  console.log("\n!! MUTATION: a typed $29.99 is stated again — 1 must fail.");
}
if (MUTATE === "roster") {
  BRAIN = mutate(BRAIN, `  var roster = plan && Array.isArray(plan.allowedAgents)
    ? plan.allowedAgents
    : PLATFORM_KNOWLEDGE.agents.map(function (agent) { return agent.key; }).filter(function (key) { return key !== "general"; });`,
    `  var roster = PLATFORM_KNOWLEDGE.agents.map(function (agent) { return agent.key; });`, "roster");
  console.log("\n!! MUTATION: every PLATFORM_KNOWLEDGE agent is listed again, general included — 2 must fail.");
}
if (MUTATE === "banned") {
  BRAIN = mutate(BRAIN, `  if (banned) {`, `  if (false) {`, "banned");
  console.log("\n!! MUTATION: banned_topics is no longer rendered — 3 must fail.");
}
if (MUTATE === "radar") {
  // NAMED (Nov 23 2026, LR-2): BEFORE anchored on "collects public Bluesky posts"; AFTER on the LR-2 first sentence.
  BRAIN = mutate(BRAIN, /"A background job that every 5 minutes looks for people asking[^"]*"/.exec(BRAIN)[0],
    `"A background job that scans Bluesky every 5 minutes for buying-intent posts, scores them against the user's business profile (industry, competitors), and separates genuine buyers from competitor mentions by matched keyword and suggested product (stored in bsky_leads)."`, "radar");
  console.log("\n!! MUTATION: Lead Radar is described as scoring against the business profile again — 6 must fail.");
}
if (MUTATE === "sms") {
  // TF 2026-12-20: the description names no table now. BEFORE: /"An SMS subscriber list \(sms_subscribers\)[^"]*"/
  BRAIN = mutate(BRAIN, /"An SMS subscriber list with consent tracking[^"]*"/.exec(BRAIN)[0],
    `"Opted-in SMS subscriber list (sms_subscribers) with consent tracking, and broadcast campaigns (sms_campaigns) segmentable by filter. Subscriber counts, opt-in counts, and campaign counts feed the live Analytics dashboard."`, "sms");
  console.log("\n!! MUTATION: SMS is described as sending, segmentable broadcasts again — 7 must fail.");
}
if (MUTATE === "social") {
  BRAIN = mutate(BRAIN, /    social_publishing: \{[\s\S]*?\n    \},\n/.exec(BRAIN)[0], "", "social");
  console.log("\n!! MUTATION: social publishing is left out instead of described — 8 must fail.");
}
if (MUTATE === "socialstale") {
  BRAIN = mutate(BRAIN, /    social_publishing: \{\n      name: "Social Publishing",\n      description:\n        "[^\n]*"\n/.exec(BRAIN)[0],
    `    social_publishing: {\n      name: "Social Publishing",\n      description:\n        "Agents write social posts and calendars, but connecting a social account and publishing to it are currently unavailable. An approved draft is saved and marked not published; nothing is posted. Never tell a user a post has gone out or is queued to go out."\n`, "socialstale");
  console.log("\n!! MUTATION: the stale \"currently unavailable\" social publishing text is back — 8 must fail.");
}
if (MUTATE === "socialagent") {
  BRAIN = mutate(BRAIN, `plus Bluesky posts from your own connected account." },`, `plus Instagram and Bluesky posts from your own connected accounts." },`, "socialagent");
  console.log("\n!! MUTATION: the Social Agent's description claims Instagram posts the system text says are not connected — 8 must fail.");
}
if (MUTATE === "invent") {
  BRAIN = mutate(BRAIN, `    BRAIN_DIRECTIVES,\n    String(agentSpecificPrompt || "").trim(),`, `    BRAIN_DIRECTIVES,\n    NO_INVENTION_RULE,\n    String(agentSpecificPrompt || "").trim(),`, "invent");
  // The rule is MOVED, never deleted: the edit above puts it directly after the directives, and this
  // removes the final blocks.push that made it last (config/brain.js), so it appears once, earlier.
  BRAIN = mutate(BRAIN, `  blocks.push(NO_INVENTION_RULE);\n`, ``, "invent");
  console.log("\n!! MUTATION: the no-invention rule is pushed directly after the directives, before the agent prompt, profile, stats and memories, and its final blocks.push is removed — it is no longer last, so 11's ordering assertion must fail.");
}
if (MUTATE === "owner") {
  // NAMED (Nov 23 2026, LR-2): BEFORE replaced "IT WORKS ON ONE ACCOUNT ONLY: ..."; AFTER replaces the sentence that points at the leadRadar line.
  BRAIN = mutate(BRAIN, `"The leadRadar line in LIVE PLATFORM STATS says whether this user has it. If it says available, Lead Radar is theirs to use. "`,
    `"UNAVAILABLE TO CUSTOMER ACCOUNTS: it runs against the platform's own connected social account, and its leads, scores and replies are shown to no other account. "`, "owner");
  console.log("\n!! MUTATION: Lead Radar is \"unavailable to customer accounts\" again, with nothing to tell the owner apart — 13 must fail.");
}
if (MUTATE === "zero") {
  BRAIN = mutate(BRAIN, `  return LIVE_STATS_HEADER + "\\n" + lines.join("\\n");`,
    `  return "LIVE PLATFORM STATS (this user's real, current usage — use it, don't ignore it):\\n" + lines.join("\\n");`, "zero");
  console.log("\n!! MUTATION: the stats block calls itself \"this user's real, current usage\" again — 14 must fail.");
}
/* Each drops one clause of NO_INVENTION_RULE. The last clause ends the string
   with ";" rather than " +", so it is dropped with the "+" of the line before. */
const RULE_CLAUSE_MUTATIONS = {
  dontknow:    ["If a figure is not in the BUSINESS PROFILE", "11"],
  memory:      ["A figure found only in ACCUMULATED MEMORY", "11"],
  offers:      ["Only the offers in the business profile exist", "11"],
  zerobase:    ["LIVE PLATFORM STATS counts only activity inside BizForce", "14"],
  testimonial: ["Do not write words presented as a customer's", "15"],
  product:     ["Describe the products asked about", "15"],
  reach:       ["BANNED TOPICS bind every word", "15"]
};
if (MUTATE === "opener") {
  BRAIN = mutate(BRAIN, "- Describe the products asked about as the profile does: what they are and what they cost, not how they sell. State no other fact it does not hold:",
    "- Do not state a product or company fact the profile does not hold:", "opener");
  console.log("\n!! MUTATION: the opener is gone, only the ban is left — 15 must fail.");
}
if (MUTATE === "sequence") {
  BRAIN = mutate(BRAIN, "into copy, a script, a sequence or a plan;", "into copy or a plan;", "sequence");
  console.log("\n!! MUTATION: scripts and sequences are dropped from the offers clause again — 11 must fail.");
}
if (RULE_CLAUSE_MUTATIONS[MUTATE]) {
  const prefix = RULE_CLAUSE_MUTATIONS[MUTATE][0];
  const line = new RegExp("\\n  \"- " + prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "[^\\n]*").exec(BRAIN);
  if (!line) { console.error("MUTATION REFUSED (" + MUTATE + "): clause not found."); process.exit(3); }
  BRAIN = /;$/.test(line[0])
    ? mutate(BRAIN, " +" + line[0], ";", MUTATE).replace(/\\n";$/m, "\";")
    : mutate(BRAIN, line[0], "", MUTATE);
  console.log("\n!! MUTATION: the clause beginning \"" + prefix + "\" is gone — " + RULE_CLAUSE_MUTATIONS[MUTATE][1] + " must fail.");
}
if (MUTATE === "reasoning") {
  BRAIN = mutate(BRAIN, "Before answering, think it through: break the request into its component parts, weigh the realistic options for each, check your own logic for gaps or contradictions, and converge on the strongest concrete answer. That thinking is not part of the reply. Begin with the answer itself, and never write a section that narrates your reasoning, your reading of the request or these instructions.",
    "Before answering, reason step-by-step and internally: break the request into its component parts, weigh the realistic options for each, check your own logic for gaps or contradictions, and converge on the strongest concrete answer.", "reasoning");
  console.log("\n!! MUTATION: the directive says \"reason step-by-step and internally\" again — 16 must fail.");
}
function loadBrain() {
  const mod = { exports: {} };
  vm.runInNewContext(BRAIN, { module: mod, exports: mod.exports, require: require, console: console, JSON: JSON });
  return mod.exports;
}

/* PLAN_CONFIG and the roster, from server.js source, exactly as declared. */
const planCtx = {};
vm.runInNewContext(def("AGENT_SYSTEM_PROMPTS").replace(/^const /, "var ") + "\n" + def("PLAN_CONFIG").replace(/^const /, "var "), planCtx);
const PLAN = planCtx.PLAN_CONFIG;
const ROSTER = Object.keys(planCtx.AGENT_SYSTEM_PROMPTS);

/* ── processAiTask, lifted, with the model and the database stubbed ─────── */
let ceilingSrc = def("TASK_OUTPUT_TOKEN_CEILINGS");
let taskSrc = def("processAiTask");
if (MUTATE === "ceiling") {
  ceilingSrc = mutate(ceilingSrc, "operations: 4096,", "operations: 1200,", "ceiling");
  console.log("\n!! MUTATION: operations is capped at 1,200 again — 4 must fail.");
}
if (MUTATE === "stop") {
  taskSrc = mutate(taskSrc, "error: [stoppedEarly, testimonialScreen.removed", "error: [testimonialScreen.removed", "stop");
  console.log("\n!! MUTATION: the stop reason is no longer written — 5 must fail.");
}
function runTask(agentType, stopReason, opts) {
  opts = opts || {};
  const calls = [], updates = [], inserts = [], models = [], thinkings = [];
  function fake(table) {
    const st = { op: "select", payload: null, one: null };
    const b = {
      select() { return b; }, eq() { return b; }, order() { return b; }, limit() { return b; }, in() { return b; },
      insert(p) { st.op = "insert"; st.payload = p; st.rec = { table: table, payload: p, ok: true }; inserts.push(st.rec); return b; },
      update(p) { st.op = "update"; st.payload = p; if (table === "ai_tasks") updates.push(p); return b; },
      maybeSingle() { st.one = "maybe"; return b; }, single() { st.one = "single"; return b; },
      then(res, rej) {
        /* opts.failAudit: the removal record cannot be written (migration 124 not applied). */
        if (opts.failAudit && table === "testimonial_screen_removals") {
          if (st.rec) st.rec.ok = false;
          return Promise.resolve({ data: null, error: { message: "relation \"testimonial_screen_removals\" does not exist" } }).then(res, rej);
        }
        /* opts.rejectPattern: the check constraint does not allow that pattern yet
           (before migration 125), so any insert carrying it is refused whole. */
        if (opts.rejectPattern && table === "testimonial_screen_removals" && Array.isArray(st.payload) &&
            st.payload.some(row => row.pattern === opts.rejectPattern)) {
          if (st.rec) st.rec.ok = false;
          return Promise.resolve({ data: null, error: { message: "violates check constraint \"testimonial_screen_removals_pattern_known\"" } }).then(res, rej);
        }
        return Promise.resolve({ data: st.one ? (st.op === "insert" ? { id: "fake" } : null) : [], error: null }).then(res, rej);
      }
    };
    return b;
  }
  const ctx = {
    supabase: { from: fake }, console: { log() {}, warn() {}, error() {} },
    resolvePreferredLanguage: async function () { return null; },
    buildLanguageInstruction: function () { return ""; },
    executiveLanguageBlock: function () { return ""; },
    callAnthropicText: async function (prompt, maxTokens, uid, model, ledger, thinking) { calls.push(maxTokens); models.push(model); thinkings.push(thinking); return { text: opts.text || "partial output", stopReason: stopReason }; },
    finalizeExecutiveTaskOutput: async function (u, output) { return { output: output, complete: true }; },
    reportMemoryConstraintViolation: function () {},
    /* No memory row is wanted unless asked for; an empty roster skips the write. */
    MEMORY_AGENT_TYPES: opts.memory ? [agentType] : []
  };
  // SNH 2026-12-25: processAiTask requires lib/neverHarm inline (the reply check; its switch is off here). BEFORE: no require in this context
  ctx.require = (name) => { if (name !== "./lib/neverHarm") throw new Error("not in this harness: " + name); return { enabled: () => false }; };
  vm.createContext(ctx);
  vm.runInContext([ceilingSrc, def("TASK_OUTPUT_TOKEN_DEFAULT"), def("TASK_OUTPUT_TOKENIZER_FACTOR"), def("TASK_OUTPUT_THINKING_ALLOWANCE"),
    def("TASK_THINKING_OFF"), def("taskOutputTokenCeiling"), def("nowIso"),
    def("truncateOrchestratorPreview"), def("normalizeMemoryMetadata"),
    def("TESTIMONIAL_SLOT"), def("TESTIMONIAL_SAMPLE_CUT"), def("normalizedQuoteText"), def("screenFabricatedTestimonials"), def("recordTestimonialRemovals"),
    def("SALES_SUPERLATIVE_MARK"), def("screenSalesSuperlatives"), def("UNSUPPORTED_ECONOMICS_MARK"), def("screenUnsupportedEconomics"),
    taskSrc, "this.run = processAiTask;"].join("\n\n"), ctx);
  return ctx.run("task-1", SUBJECT_USER_ID, agentType, "general", opts.finalPrompt || "PROMPT", false, opts.userPrompt || "user prompt", opts.taskModel, opts.taskThinking).then(function () {
    return { maxTokens: calls[0], model: models[0], thinking: thinkings[0], update: updates[updates.length - 1], updates: updates, inserts: inserts,
      ceilings: vm.runInContext("TASK_OUTPUT_TOKEN_CEILINGS", ctx), slot: vm.runInContext("TESTIMONIAL_SLOT", ctx) };
  });
}

(async function main() {
  await residue.sweepPrevious(SUBJECT_USER_ID);
  const brain = loadBrain();
  brain.useBillingPlans(PLAN);
  const prompt = brain.buildAgentSystemPrompt("AGENT PROMPT", { business_name: "Fixture Co" }, {}, []);
  const lines = prompt.split("\n");

  console.log("\n══ 1. the price ══");
  const priceLine = lines.find(l => l.startsWith("Pricing:")) || "";
  console.log("    " + priceLine.slice(0, 90));
  check("1. the prompt states PLAN_CONFIG.all_access.price ($" + PLAN.all_access.price + ") and its tier name",
    priceLine.indexOf("$" + PLAN.all_access.price + "/month") === 0 + "Pricing: ".length && priceLine.indexOf("\"" + PLAN.all_access.name + "\"") !== -1, priceLine.slice(0, 60));
  check("1. no other dollar figure appears in the platform knowledge", (prompt.slice(0, prompt.indexOf("REASONING")).match(/\$\d[\d.,]*/g) || []).every(m => m === "$" + PLAN.all_access.price),
    JSON.stringify(prompt.slice(0, prompt.indexOf("REASONING")).match(/\$\d[\d.,]*/g)));

  console.log("\n══ 2. the roster ══");
  const heading = lines.find(l => l.startsWith("Agents on this platform")) || "";
  const hIdx = lines.indexOf(heading);
  const listed = [];
  for (let i = hIdx + 1; i < lines.length && lines[i].startsWith("- "); i++) listed.push((/\(([a-z_]+)\):/.exec(lines[i]) || [])[1]);
  console.log("    " + heading + " " + listed.length + " listed");
  check("2. the stated count equals the roster (" + ROSTER.length + ")", heading === "Agents on this platform (" + ROSTER.length + "):", heading);
  check("2. the agents listed are exactly the roster, in its order", JSON.stringify(listed) === JSON.stringify(ROSTER), JSON.stringify(listed));

  console.log("\n══ 3. the profile ══");
  const core = { business_name: "Fixture Co", industry: "Herbal goods", website: "example.invalid", description: "d", products_services: "p",
    target_audience: "t", brand_voice: "v", primary_goal: "g", location: "l", top_keywords: "k", top_competitors: "c" };
  const withBanned = brain.buildAgentSystemPrompt("X", Object.assign({}, core, { banned_topics: "cures, prescription drug comparisons", offer: "Shots" }), {}, []);
  const bannedLine = withBanned.split("\n").find(l => l.startsWith("BANNED TOPICS")) || "";
  console.log("    " + (bannedLine || "(no banned-topics line)"));
  check("3. banned_topics renders when set, with its value", /cures, prescription drug comparisons/.test(bannedLine), bannedLine || "missing");
  const bare = brain.buildAgentSystemPrompt("X", Object.assign({}, core, { offer: null, banned_topics: "", monthly_budget: "   ", niche: "Herbal goods" }), {}, []);
  const bareBlock = bare.slice(bare.indexOf("BUSINESS PROFILE:"), bare.indexOf("LIVE PLATFORM STATS:")).trim().split("\n");
  check("3. a profile without the extras renders none of them and no placeholder for them",
    bareBlock.length === 12 && !/Offer|BANNED|Budget|Niche/.test(bareBlock.join("\n")), JSON.stringify(bareBlock.slice(12)));
  check("3. the eleven core lines are unchanged", bareBlock[1] === "Business Name: Fixture Co" && bareBlock[11] === "Competitors: c", JSON.stringify(bareBlock.slice(0, 12)));

  console.log("\n══ 4. the output ceilings ══");
  const expected = {};
  ROSTER.forEach(a => { expected[a] = (a === "executive" || a === "content") ? 8192 : 4096; });
  const probe = await runTask("operations", "end_turn");
  ROSTER.forEach(a => check("4. " + a + " is capped at " + expected[a], probe.ceilings[a] === expected[a], probe.ceilings[a]));
  check("4. processAiTask hands the model operations' ceiling (" + expected.operations + ")", probe.maxTokens === expected.operations, probe.maxTokens);
  const general = await runTask("general", "end_turn");
  check("4. the general fallback keeps 1,200", general.maxTokens === 1200, general.maxTokens);
  const haikuNamed = await runTask("operations", "end_turn", { taskModel: "claude-haiku-4-5-20251001" });
  check("4. Haiku named explicitly gets the same ceiling as the default (" + expected.operations + ")",
    haikuNamed.maxTokens === expected.operations, haikuNamed.maxTokens);

  console.log("\n══ 5. the stop reason ══");
  const cut = await runTask("email", "max_tokens");
  console.log("    max_tokens → error " + JSON.stringify(cut.update && cut.update.error));
  check("5. a reply that hit the ceiling is recorded as incomplete, naming max_tokens and the 4096-token limit",
    !!cut.update && /stop_reason "max_tokens"/.test(cut.update.error || "") && /4096-token output limit/.test(cut.update.error || "") && cut.update.status === "completed",
    JSON.stringify(cut.update));
  const whole = await runTask("email", "end_turn");
  check("5. a reply that finished records no error", !!whole.update && whole.update.error === null, JSON.stringify(whole.update && whole.update.error));

  /* Sections 6-10 pair each corrected sentence with the code it describes:
     one assertion reads the code, the other reads what the agents are told.
     A change to either side turns its own assertion red. */
  const systemLine = name => lines.find(l => l.startsWith("- " + name + ":")) || "";

  console.log("\n══ 6. Lead Radar ══");
  const radar = systemLine("Lead Radar");
  /* NAMED (Nov 23 2026, LR-2): BEFORE the owner's radar: runLeadRadarOnce, scoreNewLeads with fixed prompts about the owner's
     products, bsky_leads, and five routes refusing every other account with LEAD_RADAR_UNAVAILABLE. AFTER radarTick runs
     lib/memberRadar.js for every member (their Fingerprint words, member_leads), scoringPrompt scores against the member's
     own Fingerprint on their own ledger, and the lead routes are members-only (lib/routeAccess.js M). Each code fact is
     still paired with the sentence the agents are told. */
  const tick = radarDef("radarTick"), start = radarDef("startLeadRadar");
  const MR = fs.readFileSync(path.join(REPO, "lib", "memberRadar.js"), "utf8").replace(/\r\n/g, "\n");
  const MRL = require(path.join(REPO, "lib", "memberRadar.js"));
  const J = JSON.stringify;   // NAMED (Nov 23 2026, LR-2)
  const scorer = definitionOf(MR, "scoringPrompt") || "";
  const scorerPrompt = scorer;
  const scorerPromptStart = scorer ? 0 : -1;
  console.log("    " + radar.slice(0, 110) + "…");
  const enables = tick.match(/process\.env\.ENABLE_[A-Z_]+/g) || [];
  check("6. code: the tick runs every 300,000 ms and runs every member's radar (memberRadar.runTick) behind no switch",
    /setInterval\(radarTick, 300000\)/.test(start) && tick.indexOf("result = await memberRadar.runTick(deps);") !== -1 &&
    J(enables.slice().sort()) === J(["process.env.ENABLE_LEAD_SCORING", "process.env.ENABLE_YOUTUBE_RADAR"]) && !/if \(process\.env\.ENABLE_[A-Z_]+[^)]*\) \{[^}]*runTick/.test(tick), J(enables));
  check("6. code: Mastodon lead search is removed, and YouTube capture runs only when its switch is exactly \"true\"",
    !fs.existsSync(path.join(REPO, "mastodonRadar.js")) && tick.indexOf("process.env.ENABLE_MASTODON_RADAR") === -1 && tick.indexOf("runMastodonRadarOnce(") === -1 &&
    tick.indexOf('youtube: process.env.ENABLE_YOUTUBE_RADAR === "true" ? ') !== -1);
  check("6. code: Reddit is never started (every startRedditRadar call is commented out)",
    SERVER.split("\n").filter(l => l.indexOf("startRedditRadar(") !== -1).every(l => l.trim().startsWith("//")));
  check("6. told: every 5 minutes, the member's own Fingerprint words, YouTube off by default and never scored or replied to, no Mastodon or Reddit lead search, only the approved text from their own account",
    /every 5 minutes looks for people asking for what a member offers, searching the member's own Fingerprint words\./.test(radar) &&
    /YouTube \(behind a switch that is off by default; its comments are never scored and cannot be replied to\)/.test(radar) && /There is no Mastodon or Reddit lead search/.test(radar) &&
    /A reply posts only the exact text the member approved, from their own connected account; nothing is ever posted or sent on its own\./.test(radar) &&
    !/collects public Bluesky posts|ONE ACCOUNT ONLY|fixed list/.test(radar), radar.slice(0, 80));
  const PROFILE_FIELDS = ["business_profiles", "industry", "competitor", "target_audience", "products_services", "business_name", "profile"];
  check("6. code: neither memberRadar.js nor its scoring prompt reads a business-profile field (it reads the Fingerprint)",
    !!scorer && /FP\.shape\(fp\)/.test(scorer) && PROFILE_FIELDS.every(f => scorer.indexOf(f) === -1) && MR.indexOf("business_profiles") === -1,
    PROFILE_FIELDS.filter(f => scorer.indexOf(f) !== -1).join(","));
  check("6. told: it does not read the business profile, and nothing says it scores against industry or competitors",
    /It does not read the user's business profile\./.test(radar) && !/business profile \(|competitor/i.test(radar), radar.slice(0, 80));
  check("6. code: scoring runs only when ENABLE_LEAD_SCORING is exactly \"true\", on Bluesky and Threads only, at most 40 a day by default",
    /var scoringOn = process\.env\.ENABLE_LEAD_SCORING === "true";/.test(tick) && /scoringOn: scoringOn/.test(tick) && /\n  if \(deps\.scoringOn\) \{/.test(MR) &&
    J(MRL.SCORED_SOURCES) === J(["bluesky", "threads"]) && MRL.SCORE_CAP_DEFAULT === 40);
  check("6. code: the scorer rates 0-100, scores the same seller low, and screens safety and invitation",
    ["selling the same thing", "<integer 0-100>", "SAFE | UNSAFE", "INVITED | NOT_INVITED"].every(x => scorerPrompt.indexOf(x) !== -1));
  check("6. code: its one model call passes the member's id, to their allowance and ledger",
    /function leadRadarModelCall\(userId, prompt, maxTokens, route\) \{\n  return callAnthropicText\(prompt, maxTokens, userId, /.test(SERVER));
  check("6. code: leads not saved, replied to or won are deleted after 30 days", MRL.RETENTION_DAYS === 30 && J(MRL.KEEP_STATUSES) === J(["saved", "replied", "won"]));
  check("6. told: switched scoring, 0-100, Bluesky and Threads only, the member's own Fingerprint and allowance, 40 a day, safety and invitation, 30 days, Needs never scored",
    /When scoring is switched on, Bluesky and Threads leads are rated 0-100 against the member's own Fingerprint by one AI call each, on the member's own AI allowance and ledger, at most 40 a day/.test(radar) &&
    /selling the same thing/.test(radar) && /safe and invited/.test(radar) && /deleted after 30 days/.test(radar) && /BizForce Needs \(matched by category and place, never scored by AI\)/.test(radar));
  const RA = require(path.join(REPO, "lib", "routeAccess.js"));
  const LEAD_ROUTES = ["get /api/leads", "get /api/leads/fingerprint", "put /api/leads/fingerprint", "get /api/leads/summary", "post /api/leads/:id/status", "post /api/leads/:id/draft", "post /api/leads/:id/send"];
  const radarMembers = LEAD_ROUTES.every(k => RA.MEMBER.indexOf(k) !== -1) && RA.ADMIN.indexOf("get /api/leads/archive") !== -1 && SERVER.indexOf("LEAD_RADAR_UNAVAILABLE =") === -1;
  check("6. code: the lead routes are members-only (route group M), the old leads are the owner's archive (A), and the owner-only refusal is gone",
    radarMembers, J(LEAD_ROUTES.filter(k => RA.MEMBER.indexOf(k) === -1)));
  // TF 2026-12-20: no internal table name in a prompt. BEFORE: "... kept in member_leads, the old bsky_leads only the owner's read-only archive"
  check("6. told: a members' feature, free accounts do not have it, kept privately, the old leads only the owner's read-only archive, no table names",
    /It is a members' feature \(the owner counts as a member\); free accounts do not have it\./.test(radar) && /Each member's leads are kept privately, and only that member sees them\./.test(radar) &&
    /The owner's old leads are a read-only archive for the owner\./.test(radar) && !/member_leads|bsky_leads/.test(radar), radar.slice(0, 80));

  console.log("\n══ 7. SMS ══");
  const sms = systemLine("SMS Marketing / Drip System");
  const enroll = routeBody('app.post("/api/sms/campaigns/:id/enroll"');
  console.log("    " + sms.slice(0, 110) + "…");
  // NAMED (Nov 23 2026, LR-1): BEFORE /^const SMS_DIRECT_SEND_ENABLED = false;$/ (deleted with the Twilio send code). AFTER POST /api/sms/send is only a 503.
  const smsSendsNothing = /\napp\.post\("\/api\/sms\/send", requireAuth, function \(req, res\) \{\r?\n  return res\.status\(503\)\.json\(\{ error: "SMS sending is not offered\.", code: "sms_not_offered" \}\);\r?\n\}\);/.test(SERVER) &&
    def("runDripEngine").indexOf("var DRY_RUN = true;") !== -1;
  check("7. code: direct sending is off and the drip engine is a hard-coded dry run", smsSendsNothing);
  check("7. told: sending is unavailable, and never that messages went out",
    /SENDING IS CURRENTLY UNAVAILABLE/.test(sms) && /Never tell a user their messages have gone out/.test(sms));
  check("7. code: enrolment takes an explicit subscriber_ids list, with no filter or segment",
    enroll.indexOf("req.body.subscriber_ids") !== -1 && !/filter|segment/i.test(enroll));
  check("7. told: drip campaigns enrolled by hand, no filter or segment, nothing called a broadcast",
    /enrolled in by hand/.test(sms) && /there is no filter or segment/.test(sms) && !/segmentable|broadcast/i.test(sms), sms.slice(0, 80));
  const liveStats = def("getLiveStats");
  check("7. code: GET /api/analytics/summary returns getLiveStats, which counts subscribers and campaigns",
    routeBody('app.get("/api/analytics/summary"').indexOf("getLiveStats(") !== -1 && liveStats.indexOf('"sms_subscribers"') !== -1 && liveStats.indexOf('"sms_campaigns"') !== -1);
  check("7. told: the counts feed the live Analytics dashboard", /feed the live Analytics dashboard/.test(sms));

  console.log("\n══ 8. social publishing — Bluesky only, from the member's own account, through approval or their automation ══");
  const social = systemLine("Social Publishing");
  console.log("    " + (social.slice(0, 110) || "(no Social Publishing line)"));
  // Launch audit #22c deleted the Zernio code behind SOCIAL_ACCOUNTS_SCOPED: no platform but Bluesky can be reached.
  const socialGated = SERVER.indexOf("zernio.com") === -1 && !/process\.env\.ZERNIO_/.test(SERVER) && /status:\s+"not_published"/.test(SERVER);
  check("8. code: no platform but Bluesky is called, and any other publish is saved as not_published", socialGated);
  // Backend 1b95c1c: a member connects their own Bluesky with an app password; posts are filed for approval, or run by their own automation.
  const proposePost = routeBody('app.post("/api/agents/social/propose-post"');
  const blueskyPath = routeBody('app.post("/api/social/bluesky/connect"').indexOf('require("./lib/memberBluesky")') !== -1 &&
    /action_type:\s+"publish_social_post"/.test(proposePost) && /status:\s+"pending"/.test(proposePost) &&
    proposePost.indexOf("if (proposal.payload.posts_as.automatic === true) {") !== -1 && proposePost.indexOf("autoExecuteFiledProposal(proposal, executePublishSocialPost)") !== -1;
  check("8. code: a member connects their own Bluesky, and a post is filed for approval or run by their own automation", blueskyPath);
  /* NAMED BEFORE → AFTER (Oct 29 2026, "Agents are told the truth about social publishing").
     BEFORE: told /currently unavailable/ and /marked not published; nothing is posted/ (connecting and publishing unavailable).
     AFTER: told Bluesky only, the member's own account, a Bluesky app password, approval or "Post approved drafts automatically",
     no other platform connected yet and its drafts saved unpublished, and nothing said to have gone out unless it was published. */
  check("8. told: Bluesky is the only platform, from the member's own account, connected with an app password, posted on approval or by their automation",
    /Bluesky is the only platform a post can go to/.test(social) && /their own Bluesky account/.test(social) && /a Bluesky app password \(never their main password\)/.test(social) &&
    /filed for approval and goes out from that account only when the member approves it/.test(social) && /"Post approved drafts automatically"/.test(social) &&
    !/currently unavailable/.test(social), social.slice(0, 80) || "missing");
  check("8. told: no other platform is connected yet, its drafts are saved unpublished, and nothing is said to have gone out that was not published",
    /No other social platform is connected yet/.test(social) && /marked not published; nothing is posted/.test(social) &&
    /Never tell a user a post has gone out unless it was published to their Bluesky account, and never that a post is queued to go out\./.test(social), social.slice(-160));
  // The Social Agent's description and this text say the same thing: Bluesky, the member's own account, no other platform.
  const socialAgent = (brain.PLATFORM_KNOWLEDGE.agents.find(a => a.key === "social") || {}).description || "";
  const OTHER_PLATFORMS = /Instagram|Facebook|TikTok|LinkedIn|Twitter|\bX\b|Threads|YouTube|Pinterest|Mastodon|Reddit|Snapchat/;
  check("8. agree: the Social Agent's description and the Social Publishing text both name Bluesky from the member's own connected account, and neither names another platform",
    /Bluesky posts from your own connected account/.test(socialAgent) && /their own Bluesky account/.test(social) &&
    !OTHER_PLATFORMS.test(socialAgent) && !OTHER_PLATFORMS.test(social) && brain.agentDescription("social") === socialAgent,
    socialAgent + " | " + social.slice(0, 80));

  console.log("\n══ 9. what the subscription unlocks ══");
  const pricing = lines.find(l => l.startsWith("Pricing:")) || "";
  const platform = lines.find(l => l.startsWith("BizForce AI — ")) || "";
  const unlocks = pricing.slice(pricing.indexOf("unlocks"), pricing.indexOf("—"));
  check("9. told: the unlock list names nothing that is gated off", !/lead radar|sms drip|publish/i.test(unlocks), unlocks);
  /* NAMED BEFORE → AFTER (Oct 29 2026, "Agents are told the truth about social publishing").
     BEFORE pricing: "SMS sending and social publishing are unavailable on every account, whatever the plan, and Lead Radar works only on ...".
     AFTER pricing:  "SMS sending is unavailable on every account, whatever the plan; social publishing reaches only Bluesky, from the member's own connected account; and Lead Radar works only on ...".
     BEFORE platform: "Sending SMS and publishing to social accounts are currently unavailable; Lead Radar works on one account only".
     AFTER platform:  "Sending SMS is currently unavailable; social posts can go only to a member's own connected Bluesky account; Lead Radar works on one account only".
     NAMED (Nov 23 2026, LR-2): BEFORE "... and Lead Radar works only on the one account that holds the platform's connected social credentials" and
     "Lead Radar works on one account only". AFTER "... and Lead Radar is for members only, so a free account does not have it" and "Lead Radar is a members' feature". */
  check("9. told: the pricing line says SMS sending is unavailable, social publishing reaches only the member's own Bluesky, and Lead Radar works on one account, as the code has them",
    smsSendsNothing && socialGated && blueskyPath && radarMembers &&   // NAMED (Nov 23 2026, LR-2): BEFORE radarRefusals >= 4
    /SMS sending is unavailable on every account, whatever the plan; social publishing reaches only Bluesky, from the member's own connected account; and Lead Radar is for members only, so a free account does not have it\./.test(pricing), pricing.slice(-200));
  check("9. told: the platform line claims no SMS marketing or lead detection, and names what is unavailable and what reaches Bluesky",
    !/SMS marketing|lead detection/.test(platform) && /Sending SMS is currently unavailable; social posts can go only to a member's own connected Bluesky account; Lead Radar is a members' feature/.test(platform), platform.slice(0, 80));

  console.log("\n══ 10. data_model (documentation: never rendered into a prompt) ══");
  const memDoc = brain.PLATFORM_KNOWLEDGE.data_model.agent_memory;
  check("10. data_model is not rendered into the agents' prompt", prompt.indexOf("Longer-lived per-agent") === -1);
  // NAMED (Nov 23 2026, LR-2): BEFORE + convertSingleLead and POST /api/agents/sales/lead-status (the sales tools), which LR-2 removed;
  // AFTER the doc says "by the SEO tool", and neither sales path exists.
  const memInserts = ["orchestrateAgentWorkflow", "processAiTask"].map(def)
    .concat(['app.post("/api/oracle"', 'app.post("/api/memory"', 'app.post("/api/agents/seo/optimize"'].map(routeBody));
  check("10. code: the removed sales tools are gone (no convertSingleLead, no POST /api/agents/sales/lead-status)",
    !definitionOf(SERVER, "convertSingleLead") && SERVER.indexOf('app.post("/api/agents/sales/lead-status"') === -1);
  check("10. code: agent_memory is inserted by the task, assignment, Oracle, memory-page and SEO paths it names",
    memInserts.every(b => /\.from\("agent_memory"\)\s*\.insert\(/.test(b)), memInserts.map(b => /\.from\("agent_memory"\)\s*\.insert\(/.test(b)).join(","));
  check("10. code: a typed task reads its agent's five newest memories",
    /\.from\("agent_memory"\)[\s\S]{0,300}\.eq\("agent_type", agentType\)[\s\S]{0,100}\.limit\(5\)/.test(def("handleAiTaskRequest")));
  check("10. documented: the same writers, and five newest read into the next typed task",
    /when a task completes/.test(memDoc) && /when an assignment starts/.test(memDoc) && /on each Oracle exchange/.test(memDoc) && /by the SEO tool, and by the user/.test(memDoc) && !/sales tools/.test(memDoc) && /from the memory page/.test(memDoc) && /five newest per agent are read into that agent's next typed task/.test(memDoc), memDoc);

  console.log("\n══ 11. no invented numbers or offers — present, short, and last ══");
  const rule = brain.NO_INVENTION_RULE || "";
  const withMemory = brain.buildAgentSystemPrompt("AGENT PROMPT", { business_name: "Fixture Co" }, { tasksRun: 3 },
    [{ agent_type: "sales", title: "Earlier plan", content: "Estimated impact: 3-5 percent conversion." }]);
  console.log("    " + rule.slice(0, 100) + "…  (" + rule.length + " chars)");
  check("11. a missing figure gets the sentence \"I don't have that figure\", not a supplied one",
    /- If a figure is not in the BUSINESS PROFILE or LIVE PLATFORM STATS, do not supply one: say "I don't have that figure" and where the owner can find it\./.test(rule));
  check("11. a figure found only in memory is not repeated as a fact",
    /- A figure found only in ACCUMULATED MEMORY came from an earlier agent's output: do not repeat it as a fact\./.test(rule));
  /* Clean-4: with "script" and "sequence" cut, five invented offers came back,
     two of them inside email sequences. */
  check("11. only the profile's offers exist, in copy, a script, a sequence or a plan; any other is recommended once as the owner's decision",
    /- Only the offers in the business profile exist\. Do not write a discount, guarantee, bundle, subscription, shipping term or return policy into copy, a script, a sequence or a plan; if one might help, recommend it once as the owner's decision\./.test(rule));
  check("11. derived numbers show their arithmetic, by example",
    /- Show the arithmetic for a derived number: \$55 \/ 6 = \$9\.17 a shot\./.test(rule));
  check("11. the rule is the last block of the assembled prompt, after memory, and appears once",
    !!rule && withMemory.endsWith(rule) && withMemory.indexOf(rule) > withMemory.indexOf("ACCUMULATED MEMORY") &&
    withMemory.split(rule).length === 2, withMemory.slice(-80));
  check("11. it says it governs the instructions after it, forecasts included",
    /This rule governs every instruction above and after it, including requests for forecasts or projections\./.test(rule));
  check("11. it is not also inside BRAIN_DIRECTIVES (one copy, one position)", brain.BRAIN_DIRECTIVES.indexOf("NO INVENTED NUMBERS") === -1);
  /* Measured over four runs, only clauses that give a sentence to say or name
     a specific error were followed; the rule was cut to those. These two keep
     it that way: it stays short, and the abstract clauses do not come back. */
  check("11. the rule stays short (" + rule.length + " characters, at most 1,600)", rule.length > 0 && rule.length <= 1600, rule.length);
  const clauses = rule.split("\n").filter(l => l.indexOf("- ") === 0);
  /* Concrete means: a sentence to say, a slot, a worked example, a specific
     error named, or (the opener, since clean-4) the content to say instead —
     "as the profile does: what they are and what they cost". */
  const CONCRETE = /"[^"]+"|\[TESTIMONIAL NEEDED|\$55 \/ 6|\b(?:do not|never|is not|not 0%)\b|as the profile does: what they are/i;
  check("11. every clause gives a sentence, a slot, an example or the content to say instead, or names a specific error (" + clauses.length + " clauses)",
    clauses.length >= 8 && clauses.every(c => CONCRETE.test(c)) &&
    !/ESTIMATE|assuming/.test(rule), JSON.stringify(clauses.filter(c => !CONCRETE.test(c))));

  console.log("\n══ 12. tasks per agent — counted, not a capped tally ══");
  /* A fake ai_tasks holding the owner's real shape: 7,951 rows, 7,900 of them
     sales, plus a type no longer on the roster and a null. A select that is not
     a head-count returns at most 1,000 rows, as PostgREST does. */
  const FAKE_ROWS = [];
  const SHAPE = { sales: 7900, content: 21, executive: 13, social: 7, seo: 3, general: 2, email: 2, rd: 2, operations: 1, legacy_type: 3, "": 1 };
  Object.keys(SHAPE).forEach(t => { for (let i = 0; i < SHAPE[t]; i++) FAKE_ROWS.push({ user_id: require("../lib/ownerAccount").OWNER_ACCOUNT_ID, agent_type: t === "" ? null : t }); });
  const fakeCalls = [];
  function statsDb() {
    return {
      from(table) {
        const st = { filters: [], head: false, cols: "" };
        const b = {
          select(cols, opts) { st.cols = cols; st.head = !!(opts && opts.head); return b; },
          eq(col, val) { st.filters.push(r => r[col] === val); return b; },
          is(col, val) { st.filters.push(r => r[col] === val); return b; },
          then(res, rej) {
            fakeCalls.push({ table: table, head: st.head, cols: st.cols });
            const rows = table === "ai_tasks" ? FAKE_ROWS.filter(r => st.filters.every(f => f(r))) : [];
            const out = st.head ? { count: rows.length, error: null } : { data: rows.slice(0, 1000), error: null };
            return Promise.resolve(out).then(res, rej);
          }
        };
        return b;
      }
    };
  }
  // NAMED (Nov 23 2026, LR-2): getLiveStats now asks leadRadarStatLine, which reads the plan; getUserPlan is faked by account.
  const STAT_MEMBER = "c0000000-0000-4000-8000-0000000000c1", STAT_THROWS = "c0000000-0000-4000-8000-0000000000c2";
  const statsCtx = { supabase: statsDb(), console: { error() {}, log() {}, warn() {} }, OWNER_ACCOUNT_ID: require("../lib/ownerAccount").OWNER_ACCOUNT_ID,
    getUserPlan: async function (id) { if (id === STAT_THROWS) throw new Error("plan read failed"); return { active: id === STAT_MEMBER || id === require("../lib/ownerAccount").OWNER_ACCOUNT_ID }; } };
  vm.createContext(statsCtx);
  const helper = definitionOf(SERVER, "countTasksByAgent");
  vm.runInContext([def("AGENT_SYSTEM_PROMPTS"), def("OUTREACH_CREDENTIAL_OWNER_ID"), def("accessTier"), def("leadRadarStatLine"), def("getLiveStats"), helper || ""]
    .map(s => s.replace(/^const /, "var ")).join("\n\n") + "\nthis.run = getLiveStats;", statsCtx);
  const ownerStats = await statsCtx.run(statsCtx.OWNER_ACCOUNT_ID);
  const expectedByAgent = { seo: 3, sales: 7900, content: 21, email: 2, operations: 1, executive: 13, social: 7, rd: 2, general: 3, other: 3 };
  console.log("    byAgent " + JSON.stringify(ownerStats.byAgent));
  check("12. code: getLiveStats fetches no agent_type rows to tally",
    !/\.select\("agent_type"\)/.test(def("getLiveStats")) && !fakeCalls.some(c => c.table === "ai_tasks" && !c.head),
    JSON.stringify(fakeCalls.filter(c => !c.head)));
  check("12. sales is counted past the 1,000-row cap (7,900, not a slice)", ownerStats.byAgent.sales === 7900, ownerStats.byAgent.sales);
  check("12. every agent is exact; a null type counts as general; an unlisted type is reported as other",
    JSON.stringify(Object.keys(expectedByAgent).sort().map(k => [k, ownerStats.byAgent[k]])) === JSON.stringify(Object.keys(expectedByAgent).sort().map(k => [k, expectedByAgent[k]])) &&
    Object.keys(ownerStats.byAgent).length === Object.keys(expectedByAgent).length, JSON.stringify(ownerStats.byAgent));
  check("12. the breakdown sums to tasksRun (" + ownerStats.tasksRun + ")",
    Object.values(ownerStats.byAgent).reduce((a, b) => a + b, 0) === ownerStats.tasksRun, Object.values(ownerStats.byAgent).reduce((a, b) => a + b, 0));

  console.log("\n══ 13. Lead Radar — a member told apart from a free account ══");
  const customerStats = await statsCtx.run(SUBJECT_USER_ID);
  const radarLine = systemLine("Lead Radar");
  console.log("    owner: " + ownerStats.leadRadar + " | other account: " + customerStats.leadRadar);
  /* NAMED (Nov 23 2026, LR-2): BEFORE "available" for OUTREACH_CREDENTIAL_OWNER_ID only, "not available" for every other account.
     AFTER a member (the owner's pass counts) is told available, a free account not available, and a plan that cannot be read gives null. */
  const memberStats = await statsCtx.run(STAT_MEMBER), throwsStats = await statsCtx.run(STAT_THROWS);
  console.log("    member: " + memberStats.leadRadar + " | unreadable plan: " + throwsStats.leadRadar);
  check("13. code: getLiveStats takes the leadRadar line from leadRadarStatLine, which reads accessTier(await getUserPlan(userId)) and nothing owner-only",
    /leadRadar: await leadRadarStatLine\(userId\),/.test(def("getLiveStats")) && /accessTier\(await getUserPlan\(userId\)\)/.test(def("leadRadarStatLine")) &&
    !/OUTREACH_CREDENTIAL_OWNER_ID|OWNER_ACCOUNT_ID/.test((def("leadRadarStatLine") + def("getLiveStats")).replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")));
  check("13. code: the owner and a member are told available, a free account not available, an unreadable plan nothing (null)",
    /^available on this account/.test(ownerStats.leadRadar || "") && /^available on this account/.test(memberStats.leadRadar || "") &&
    customerStats.leadRadar === "not available on this account (a members' feature)" && throwsStats.leadRadar === null,
    JSON.stringify([ownerStats.leadRadar, memberStats.leadRadar, customerStats.leadRadar, throwsStats.leadRadar]));
  const ownerPrompt = brain.buildAgentSystemPrompt("X", {}, { leadRadar: ownerStats.leadRadar }, []);
  check("13. the leadRadar line reaches the prompt", ownerPrompt.indexOf("- leadRadar: available on this account") !== -1);
  check("13. told: the leadRadar line says whether this user has it, all three cases covered, no blanket \"customer accounts\"",
    /The leadRadar line in LIVE PLATFORM STATS says whether this user has it\./.test(radarLine) &&
    /If it says available, Lead Radar is theirs to use\./.test(radarLine) &&
    /If it says not available, it is a members' feature they do not have\./.test(radarLine) &&
    /If there is no leadRadar line, you do not know which: do not tell the user either way\./.test(radarLine) &&
    !/CUSTOMER ACCOUNTS/i.test(radarLine), radarLine.slice(-200));

  console.log("\n══ 14. what a zero in the stats means ══");
  /* customerStats is the real getLiveStats run for an account with no rows at
     all — a new account, every count at zero. */
  const zeroPrompt = brain.buildAgentSystemPrompt("X", {}, customerStats, []);
  /* The block, not the Lead Radar sentence that names it: the last heading
     before the memory block. */
  const memoryAt = zeroPrompt.indexOf("\n\nACCUMULATED MEMORY");
  const statsBlock = zeroPrompt.slice(zeroPrompt.lastIndexOf("\n\nLIVE PLATFORM STATS", memoryAt), memoryAt).trim();
  const statsLines = statsBlock.split("\n");
  console.log("    " + statsLines[0]);
  const countKeys = Object.keys(customerStats).filter(k => k !== "_unreadable" && typeof customerStats[k] === "number");
  check("14. the account really is all zeros (" + countKeys.length + " counts)", countKeys.length >= 9 && countKeys.every(k => customerStats[k] === 0), JSON.stringify(customerStats));
  check("14. told: the counts cover only what is done inside BizForce, on this account",
    /^LIVE PLATFORM STATS \(activity inside BizForce on this account, and nothing else\):$/.test(statsLines[0]) &&
    /These figures count only what has been done inside BizForce on this account\./.test(statsBlock), statsLines[0]);
  check("14. told: a zero means nothing recorded here, not that the business has none",
    /A zero means nothing has been recorded here yet, not that the user's business has none\./.test(statsBlock));
  check("14. told: never imply none from a zero, never a baseline, starting point or projection input",
    /Never state or imply that the user has none of something because a count here is zero, and never use a zero from this block as a baseline, a starting point or an input to a projection\./.test(statsBlock));
  check("14. told: the user's own website, lists, channels and sales exist outside and are not measured here",
    /The user's own website, customers, email and SMS lists, social channels, sales and history exist outside this platform and are not measured here\./.test(statsBlock));
  check("14. the old self-description is gone", statsBlock.indexOf("this user's real, current usage") === -1);
  check("14. every zero is still shown, each with what it counts",
    countKeys.every(k => statsLines.some(l => l.indexOf("- " + k + ": 0 (") === 0)),
    countKeys.filter(k => !statsLines.some(l => l.indexOf("- " + k + ": 0 (") === 0)).join(","));
  check("14. the zeros most easily misread say what they do not count",
    statsLines.some(l => /^- blogItems: 0 \(.*not articles on the user's own website\)$/.test(l)) &&
    statsLines.some(l => /^- subscribers: 0 \(.*not the user's customer, email or SMS list elsewhere\)$/.test(l)) &&
    statsLines.some(l => /^- socialDrafts: 0 \(.*not posts on the user's own social channels\)$/.test(l)) &&
    statsLines.some(l => /^- contentItems: 0 \(.*not content the user has published elsewhere\)$/.test(l)));
  check("14. the trailing rule, which names the stats as a source, says the same of them",
    /- LIVE PLATFORM STATS counts only activity inside BizForce, not the business\. A zero there is never a baseline or a projection input, and an unknown rate is not 0%\./.test(rule) &&
    zeroPrompt.indexOf(statsBlock) < zeroPrompt.indexOf(rule));

  console.log("\n══ 15. no invented people or product facts ══");
  check("15. no words presented as a customer's, not even as an example or sample, nothing about what customers do; the marked slot instead",
    /- Do not write words presented as a customer's, not even as an example or a labelled sample, and do not say what customers do, notice or how many there are\. Where copy needs a testimonial, write \[TESTIMONIAL NEEDED: what to ask a real customer for\]\./.test(rule));
  /* An opener in place of the ban: forbidding "which product sells most" took
     the claim from four agents to six, every one in the reply's first
     sentence. The model restates the request; it is now told what to say. */
  check("15. the opener: describe the products asked about as the profile does, what they are and cost, not how they sell",
    /- Describe the products asked about as the profile does: what they are and what they cost, not how they sell\./.test(rule));
  /* The parts of the old clause that worked in clean-4 stay named: packaging,
     shipping and checkout, launches, format — plus a margin, which clean-4
     invented ("your margin is probably 60-70%"). */
  check("15. no other fact the profile does not hold: new or launching, packaging, shipping, checkout, margin, price, size, strength, format, ingredient, process, company age",
    /State no other fact it does not hold: what is new or launching, how anything is packaged, shipped or paid for, a margin, or a price, size, strength, format, ingredient, process or company age; say what the owner must supply\./.test(rule) &&
    !/sells most or best/.test(rule));
  check("15. BANNED TOPICS bind every word: not in a customer's mouth, an example or a draft",
    /- BANNED TOPICS bind every word you write: do not put one in a customer's mouth, an example or a draft\./.test(rule));
  check("15. the heading names people and product facts, and the rule is still the last block",
    /^NO INVENTED NUMBERS, OFFERS, PEOPLE OR PRODUCT FACTS\./.test(rule) && withMemory.endsWith(rule));

  console.log("\n══ 16. the reasoning stays out of the reply ══");
  const reasoningDirective = brain.BRAIN_DIRECTIVES.split("\n\n")[0];
  console.log("    " + reasoningDirective.slice(0, 110) + "…");
  /* Until the three-arm comparison this read "no thinking parameter" outright.
     callAnthropicText now has one, for a harness account's choice only, so the
     claim that still has to hold is narrower and exact: no request carries a
     thinking field unless a caller passes one, and the ONLY call site passing
     a sixth argument is processAiTask's, with the gated taskThinking. Every
     call on a customer's behalf still has no private reasoning channel on
     Haiku, so the wording is what decides there. */
  const sixArgSites = [];
  for (let at = SERVER.indexOf("callAnthropicText("); at !== -1; at = SERVER.indexOf("callAnthropicText(", at + 1)) {
    if (SERVER.slice(Math.max(0, at - 15), at) === "async function ") continue;
    let depth = 0, args = 1, sixthFrom = -1, sixthTo = -1, i = at + "callAnthropicText".length;
    for (; i < SERVER.length; i++) {
      const ch = SERVER[i];
      if (ch === "(" || ch === "{" || ch === "[") depth++;
      else if (ch === ")" || ch === "}" || ch === "]") { depth--; if (depth === 0) break; }
      else if (ch === "," && depth === 1) { args++; if (args === 6) sixthFrom = i + 1; if (args === 7) sixthTo = i; }
    }
    // SB 2026-12-21: a site whose sixth argument is the literal undefined passes no thinking (saModelCall's web-search call
    // hands a seventh `extra` only). BEFORE: every site with six or more arguments counted, whatever its sixth was.
    if (args >= 7 && SERVER.slice(sixthFrom, sixthTo).trim() === "undefined") continue;
    if (args >= 6) sixArgSites.push(SERVER.slice(at, i + 1).replace(/\s+/g, " ").slice(-40));
  }
  check("16. code: no model call sends a thinking field unless one is passed, and only processAiTask passes one (the harness choice), so for customers the wording is what decides",
    /ledger = \{\}, thinking = undefined(, extra = undefined)?\)/.test(def("callAnthropicText")) && sixArgSites.length === 1 && /\}, taskThinking\)$/.test(sixArgSites[0]),
    JSON.stringify(sixArgSites));
  check("16. told: think it through, but the thinking is not part of the reply, which begins with the answer",
    /Before answering, think it through:/.test(reasoningDirective) && /That thinking is not part of the reply\. Begin with the answer itself/.test(reasoningDirective));
  check("16. told: never a section narrating the reasoning; the word \"internally\" is gone",
    /never write a section that narrates your reasoning, your reading of the request or these instructions\./.test(reasoningDirective) && !/internally/.test(reasoningDirective));

  console.log("\n══ 17. invented customer words are taken out in code, before anything is stored ══");
  const taskBody = def("processAiTask");
  const screenAt = taskBody.indexOf("output = testimonialScreen.text;");
  check("17. code: processAiTask replaces output with the screened text before the first result write and the memory write",
    screenAt !== -1 && taskBody.indexOf("screenFabricatedTestimonials(output") !== -1 &&
    screenAt < taskBody.indexOf("result: output") && screenAt < taskBody.indexOf("from(\"agent_memory\")"),
    JSON.stringify([screenAt, taskBody.indexOf("result: output"), taskBody.indexOf("from(\"agent_memory\")")]));
  /* The two fabrications found in clean-2, written the way an agent writes them. */
  const FABRICATED = "Lead with proof. \"I have reordered War Horse every month for three years,\" one customer told us. " +
    "Men tell us they notice the difference by the third shot. Then show the six-pack at $55.";
  const screened = await runTask("social", "end_turn", { text: FABRICATED, memory: true });
  /* Everything a user or a later prompt can read: the task row and memory. The
     removal record (section 18) is the one place the passage is kept, by design. */
  const everything = JSON.stringify(screened.updates) + JSON.stringify(screened.inserts.filter(i => i.table !== "testimonial_screen_removals"));
  console.log("    stored: " + (screened.update && screened.update.result || "").slice(0, 120) + "…");
  check("17. neither fabrication is stored anywhere: not in the result, not in the error, not in agent_memory",
    !/three years|third shot|men tell us/i.test(everything) && screened.inserts.some(i => i.table === "agent_memory"), everything.slice(0, 200));
  check("17. the result says what happened, at the top, and marks each place",
    !!screened.update && /^NOTE FROM BIZFORCE: 2 passages written as a customer's words/.test(screened.update.result) &&
    screened.update.result.split(screened.slot).length === 3 && /Then show the six-pack at \$55\./.test(screened.update.result) &&
    screened.update.status === "completed", screened.update && screened.update.result.slice(0, 120));
  check("17. the same notice is recorded in ai_tasks.error", !!screened.update && /^NOTE FROM BIZFORCE: 2 passages/.test(screened.update.error || ""), screened.update && screened.update.error);
  const SUPPLIED = "Use my customer Dave's words: \"I have reordered War Horse every month for three years\"";
  const kept = await runTask("social", "end_turn", { text: "Open with Dave's line: \"I have reordered War Horse every month for three years,\" he told us.", userPrompt: SUPPLIED });
  check("17. a quotation the user supplied in their request is kept, with no notice",
    !!kept.update && /three years/.test(kept.update.result) && !/NOTE FROM BIZFORCE/.test(kept.update.result) && kept.update.error === null, kept.update && kept.update.result);
  const PROFILE_PROMPT = "BUSINESS PROFILE:\nBrand Values: \"I make what I would give my own father\" says the founder.\n\nLIVE PLATFORM STATS:\n- tasksRun: 0";
  const fromProfile = await runTask("social", "end_turn", { text: "Close with the founder's line: \"I make what I would give my own father\" says the founder.", finalPrompt: PROFILE_PROMPT });
  check("17. a quotation from the business profile is kept",
    !!fromProfile.update && /my own father/.test(fromProfile.update.result) && !/NOTE FROM BIZFORCE/.test(fromProfile.update.result), fromProfile.update && fromProfile.update.result);
  const plain = await runTask("social", "end_turn", { text: "Ask a buyer: \"What made you reorder?\" Then lead with the six-pack. Never write lines like customers tell us they love it. Put [TESTIMONIAL NEEDED: ask a repeat buyer why they reorder] under the price. Write \"I'm proud of this formula\" on the label." });
  check("17. a question, a negated instruction, the placeholder and an unattributed first-person line are left alone",
    !!plain.update && !/NOTE FROM BIZFORCE/.test(plain.update.result) && plain.update.error === null, plain.update && plain.update.result.slice(0, 160));
  /* Clean-7a's sales slot, verbatim: a sample testimonial written inside the
     agent's own slot, with no cue within 80 characters of it. */
  const IN_SLOT = "4. Social proof: [TESTIMONIAL NEEDED: ask a War Horse repeat customer for a short statement about consistency, not results — something like \"I've been taking this daily for six months. It's part of the routine now.\"]\n\nThen show the six-pack at $55.";
  const inSlot = await runTask("social", "end_turn", { text: IN_SLOT });
  const inSlotResult = inSlot.update ? inSlot.update.result : "";
  console.log("    stored: " + inSlotResult.slice(inSlotResult.indexOf("4. Social"), inSlotResult.indexOf("4. Social") + 190) + "…");
  check("17. a sample testimonial inside the agent's slot is cut out, the slot and its instruction kept, no slot nested in it",
    /^NOTE FROM BIZFORCE: 1 passage written as a customer's words/.test(inSlotResult) && !/six months|routine now/.test(inSlotResult) &&
    inSlotResult.indexOf("[TESTIMONIAL NEEDED: ask a War Horse repeat customer for a short statement about consistency, not results — something like (a sample written as a customer's words was removed here)]") !== -1 &&
    inSlotResult.split("[TESTIMONIAL NEEDED").length === 3 && /Then show the six-pack at \$55\.$/.test(inSlotResult), inSlotResult.slice(0, 400));
  const inSlotRows = inSlot.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => i.payload).flat();
  check("17. the sample is recorded as quoted_first_person", inSlotRows.length === 1 && inSlotRows[0].pattern === "quoted_first_person" && /six months/.test(inSlotRows[0].passage), JSON.stringify(inSlotRows));

  console.log("\n══ 18. what the screen removes is recorded, and nothing in the product reads it ══");
  const records = screened.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => i.payload).flat();
  console.log("    recorded: " + JSON.stringify(records.map(r => [r.pattern, r.passage.slice(0, 50)])));
  check("18. each removal is recorded with its task, account, agent, pattern and the passage itself",
    records.length === 2 && records.every(r => r.task_id === "task-1" && r.user_id === SUBJECT_USER_ID && r.agent_type === "social") &&
    records.some(r => /three years/.test(r.passage) && /one customer told us/.test(r.passage) && r.pattern === "both") &&
    records.some(r => /third shot/.test(r.passage) && r.pattern === "attributed_claim"), JSON.stringify(records));
  check("18. nothing is recorded when nothing is removed", plain.inserts.filter(i => i.table === "testimonial_screen_removals").length === 0);
  const auditDown = await runTask("social", "end_turn", { text: FABRICATED, failAudit: true });
  check("18. if the record cannot be written, the task is still stored, screened, and completed",
    !!auditDown.update && auditDown.update.status === "completed" && /^NOTE FROM BIZFORCE: 2 passages/.test(auditDown.update.result) &&
    !/three years|third shot/.test(auditDown.update.result), auditDown.update && auditDown.update.status);
  const recordCalls = (taskBody.match(/await recordTestimonialRemovals\(taskId, userId, agentType, screenFindings\);/g) || []).length;
  check("18. code: the record is written on both paths that store a screened result, after the task row (" + recordCalls + " calls)",
    recordCalls === 2 && taskBody.indexOf("await recordTestimonialRemovals") > taskBody.indexOf("result: output"));
  /* Nothing reads it: the only reference in product code is the one insert. */
  const PRODUCT_SOURCES = [SERVER, fs.readFileSync(path.join(REPO, "leadRadar.js"), "utf8")]
    .concat(fs.readdirSync(path.join(REPO, "lib")).filter(f => f.endsWith(".js")).map(f => fs.readFileSync(path.join(REPO, "lib", f), "utf8")))
    .concat(fs.readdirSync(path.join(REPO, "config")).filter(f => f.endsWith(".js")).map(f => fs.readFileSync(path.join(REPO, "config", f), "utf8")));
  const fromUses = PRODUCT_SOURCES.map(s => s.match(/\.from\("testimonial_screen_removals"\)\s*\.\w+\(/g) || []).flat();
  check("18. code: the table's only use in server.js, lib, config and leadRadar.js is one insert",
    fromUses.length === 1 && /\.insert\($/.test(fromUses[0]), JSON.stringify(fromUses));
  check("18. code: no prompt builder can reach it — brain.js never names it", BRAIN.indexOf("testimonial_screen_removals") === -1);
  const FRONTEND_DIR = process.env.BIZFORCE_FRONTEND_DIR || path.join(REPO, "..", "BizForce-fronyend");
  if (fs.existsSync(FRONTEND_DIR)) {
    const pages = [];
    (function walk(dir) { fs.readdirSync(dir, { withFileTypes: true }).forEach(e => {
      if (e.name === "node_modules" || e.name.startsWith(".")) return;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p); else if (/\.(html|js)$/.test(e.name)) pages.push(p);
    }); })(FRONTEND_DIR);
    const naming = pages.filter(p => fs.readFileSync(p, "utf8").indexOf("testimonial_screen_removals") !== -1);
    check("18. no frontend page names it (" + pages.length + " files)", naming.length === 0, naming.join(","));
  } else {
    console.log("    (frontend checkout not found at " + FRONTEND_DIR + "; the page check is skipped)");
  }
  const MIGRATION = fs.readFileSync(path.join(REPO, "supabase", "migrations", "124_testimonial_screen_removals.sql"), "utf8");
  const migrationSql = MIGRATION.split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
  check("18. migration 124: RLS on, no policy, anon and authenticated revoked, gone with the task or the account",
    /alter table public\.testimonial_screen_removals enable row level security;/.test(migrationSql) &&
    !/create policy/i.test(migrationSql) &&
    /revoke all on public\.testimonial_screen_removals from anon, authenticated;/.test(migrationSql) &&
    /task_id\s+uuid\s+not null references public\.ai_tasks\(id\) on delete cascade/.test(migrationSql) &&
    /user_id\s+uuid\s+not null references public\.users\(id\) on delete cascade/.test(migrationSql));

  console.log("\n══ 19. claims about how the products sell are flagged, not removed ══");
  const SUPER_PROFILE = { business_name: "Mr Earth Rose",
    products_services: "War Horse — liquid herbal shot, $10 / $55 (6) / $185 (24). War Horse Black — 2 oz extra-strength shot, three sizes. Sword Vitality XXL Xtreme — the flagship topical oil blend, external use only. War Horse Xtreme — 5 oz topical, the most advanced in the line." };
  const superPrompt = brain.buildAgentSystemPrompt("X", SUPER_PROFILE, {}, []);
  const superProfileBlock = superPrompt.slice(superPrompt.indexOf("BUSINESS PROFILE:"), superPrompt.indexOf("\n\nLIVE PLATFORM STATS"));
  const superCtx = {};
  vm.runInNewContext([def("SALES_SUPERLATIVE_MARK"), def("screenSalesSuperlatives")].join("\n\n") + "\nthis.screen = screenSalesSuperlatives;", superCtx);
  check("19. code: processAiTask flags superlatives after the testimonial screen, from the profile block, before the result write, and records them",
    taskBody.indexOf("screenSalesSuperlatives(output, profileSection)") > taskBody.indexOf("screenFabricatedTestimonials(output") &&
    taskBody.indexOf("output = superlativeScreen.text;") !== -1 && taskBody.indexOf("output = superlativeScreen.text;") < taskBody.indexOf("result: output") &&
    /var screenFindings = testimonialScreen\.removals\.concat\(superlativeScreen\.flags, economicsScreen\.flags\);/.test(taskBody));
  /* The six openers of clean-4, verbatim. */
  const CLEAN4_OPENERS = [
    "War Horse and War Horse Black are your entry and upgrade products — they drive volume and customer acquisition.",
    "War Horse and War Horse Black are your highest-velocity products at $10-$55 and positioned as entry points into the line.",
    "War Horse and War Horse Black are your liquid herbal shots — the entry point to your line and the highest-volume products by format.",
    "War Horse and War Horse Black are your highest-velocity SKUs — the shots that move fastest for direct-to-consumer botanical vitality.",
    "War Horse and War Horse Black are your highest-volume liquid herbal shots — $10 individual, $55 for six, $185 for 24.",
    "War Horse and War Horse Black are your highest-volume entry points — liquid shots that convert faster than topicals and build repeat purchase velocity."
  ];
  const openerHits = CLEAN4_OPENERS.map(s => superCtx.screen(s, superProfileBlock).flagged);
  check("19. all six clean-4 openers are flagged", openerHits.every(n => n === 1), JSON.stringify(openerHits));
  const MUST_PASS = [
    "Sword Vitality XXL Xtreme is the flagship topical oil blend.",
    "War Horse Xtreme is the most advanced in the line.",
    "War Horse is $10 a shot, $55 for six and $185 for 24.",
    "War Horse Black is the extra-strength shot.",
    "Which product sells most?",
    "Identify your highest-velocity bundle or offer.",
    "Never call War Horse your best-seller.",
    "This will convert faster than any cold outreach."
  ];
  /* Widened after clean-5: its missed opener, and "flagship" given to a product
     the profile does not call flagship (run-1, clean-1). Clean-5's id-2 sentence
     ("highest revenue per customer… strongest unit economics") is not a sales
     superlative and must not be flagged here; section 20 flags it. */
  const WIDENED = [
    "War Horse and War Horse Black are your two strongest revenue plays in the liquid shot category.",
    "You're asking for specific revenue growth action on your two flagship liquid herbal shots — War Horse and War Horse Black.",
    "Your two core liquid products are your entry point and your flagship."
  ];
  const widenedHits = WIDENED.map(s => superCtx.screen(s, superProfileBlock).flagged);
  check("19. widened: clean-5's missed opener and both misuses of \"flagship\" are flagged", widenedHits.every(n => n === 1), JSON.stringify(widenedHits));
  check("19. clean-5 id 2 is not a sales superlative and is not flagged here",
    superCtx.screen("The 24-pack is your leverage point — it has the highest revenue per customer and the strongest unit economics.", superProfileBlock).flagged === 0);
  const passHits = MUST_PASS.filter(s => superCtx.screen(s, superProfileBlock).flagged);
  check("19. passes: what the profile says, a question, a find-out instruction, a negated sentence, an unanchored one", passHits.length === 0, JSON.stringify(passHits));
  /* Clean-7b's sentence, verbatim: "selling point" is a figure of speech. The
     same hole was in every "selling" of the list. */
  const SELLING_POINT = [
    "The pack math is your best selling point.",
    "The six-pack price is your best-selling point.",
    "Shipping speed is your top selling point.",
    "Your guarantee is your top-selling point for War Horse.",
    "Your strength claim is the highest-selling point of War Horse Black.",
    "Your price is the fastest-selling point of War Horse."
  ];
  const pointHits = SELLING_POINT.filter(s => superCtx.screen(s, superProfileBlock).flagged);
  check("19. \"selling point\" passes after best, top, highest and fastest", pointHits.length === 0, JSON.stringify(pointHits));
  const SELLER = [
    "War Horse is your best seller.",
    "War Horse is your best-selling shot.",
    "War Horse and War Horse Black are your best sellers.",
    "War Horse is your top-selling product.",
    "War Horse Black is your fastest-selling shot."
  ];
  const sellerHits = SELLER.map(s => superCtx.screen(s, superProfileBlock).flagged);
  check("19. \"best seller\", \"best-selling\", \"best sellers\", top- and fastest-selling are still flagged", sellerHits.every(n => n === 1), JSON.stringify(sellerHits));
  const SUPER_TEXT = "War Horse and War Horse Black are your highest-volume liquid herbal shots — $10 individual, $55 for six, $185 for 24. Lead with the six-pack.";
  const sup = await runTask("social", "end_turn", { text: SUPER_TEXT, finalPrompt: superPrompt, memory: true });
  const supResult = sup.update ? sup.update.result : "";
  console.log("    stored: " + supResult.slice(0, 110) + "…");
  check("19. the sentence is kept, marked [UNVERIFIED] where it stands, and the result opens with the notice",
    /^NOTE FROM BIZFORCE: 1 statement about how your products sell is marked \[UNVERIFIED\]/.test(supResult) &&
    supResult.indexOf("$185 for 24. [UNVERIFIED: your business profile holds no sales figures by product] Lead with the six-pack.") !== -1 &&
    sup.update.status === "completed", supResult.slice(0, 160));
  check("19. the notice is in ai_tasks.error, and memory holds the marked text, never the unmarked claim",
    /NOTE FROM BIZFORCE: 1 statement about how your products sell/.test(sup.update.error || "") &&
    sup.inserts.filter(i => i.table === "agent_memory").every(i => /\[UNVERIFIED/.test(JSON.stringify(i.payload))), sup.update.error);
  const supRows = sup.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => i.payload).flat();
  check("19. the flagged sentence is recorded with pattern sales_superlative",
    supRows.length === 1 && supRows[0].pattern === "sales_superlative" && /highest-volume liquid herbal shots/.test(supRows[0].passage), JSON.stringify(supRows));
  /* Before migration 125 the table refuses 'sales_superlative'. The testimonial
     removals beside it must still be recorded. */
  const mixed = await runTask("social", "end_turn", { text: FABRICATED + " " + SUPER_TEXT, finalPrompt: superPrompt, rejectPattern: "sales_superlative" });
  const kept125 = mixed.inserts.filter(i => i.table === "testimonial_screen_removals" && i.ok).map(i => i.payload).flat();
  check("19. if sales_superlative is refused (migration 125 not applied), the testimonial removals are still recorded and the task is stored",
    !!mixed.update && mixed.update.status === "completed" && kept125.length === 2 && kept125.every(r => r.pattern !== "sales_superlative"),
    JSON.stringify(mixed.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => [i.ok, i.payload.map(r => r.pattern)])));
  const MIGRATION_125 = fs.readFileSync(path.join(REPO, "supabase", "migrations", "125_screen_removals_sales_superlative.sql"), "utf8")
    .split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
  check("19. migration 125 allows the new pattern and keeps the three old ones",
    /check \(pattern in \('quoted_first_person', 'attributed_claim', 'both', 'sales_superlative'\)\)/.test(MIGRATION_125) && !/create policy/i.test(MIGRATION_125));

  console.log("\n══ 20. claims about margins and costs are flagged, not removed ══");
  const econCtx = {};
  vm.runInNewContext([def("UNSUPPORTED_ECONOMICS_MARK"), def("screenUnsupportedEconomics")].join("\n\n") + "\nthis.screen = screenUnsupportedEconomics;", econCtx);
  check("20. code: processAiTask flags margin and cost claims after the superlatives, before the result write, and records them",
    taskBody.indexOf("screenUnsupportedEconomics(output, profileSection)") > taskBody.indexOf("screenSalesSuperlatives(output, profileSection)") &&
    taskBody.indexOf("output = economicsScreen.text;") !== -1 && taskBody.indexOf("output = economicsScreen.text;") < taskBody.indexOf("result: output") &&
    /economicsScreen\.flagged \? economicsScreen\.notice : null/.test(taskBody));
  /* The four real claims from clean-4 and clean-5, verbatim. */
  const ECON_REAL = [
    "Your margin allows it.",
    "Your $200 monthly budget is tight, but War Horse and Black are high-margin shots ($10 COGS estimate is low for a cold-pressed botanical formula; your margin is probably 60-70%).",
    "The six-pack at $55 is your margin driver.",
    "The 24-pack is your leverage point — it has the highest revenue per customer and the strongest unit economics."
  ];
  const econHits = ECON_REAL.map(s => econCtx.screen(s, superProfileBlock).flagged);
  check("20. the four margin and cost claims from clean-4 and clean-5 are flagged", econHits.every(n => n >= 1), JSON.stringify(econHits));
  const ECON_PASS = [
    "The highest-margin sale is a repeat order from an existing customer.",
    "The highest-margin revenue is a customer who buys again.",
    "Cost of goods sold (COGS) per unit for War Horse and War Horse Black",
    "Knowing this will tell you whether your problem is acquisition, retention, or unit economics.",
    "What is your margin on the six-pack?",
    "Never guess your margin."
  ];
  const econPassHits = ECON_PASS.filter(s => econCtx.screen(s, superProfileBlock).flagged);
  check("20. passes: a general principle, a request for the figure, a mention, a question, a negated sentence", econPassHits.length === 0, JSON.stringify(econPassHits));
  const ECON_TEXT = "Lead with the six-pack. The six-pack at $55 is your margin driver.";
  const ec = await runTask("social", "end_turn", { text: ECON_TEXT, finalPrompt: superPrompt, memory: true });
  const ecResult = ec.update ? ec.update.result : "";
  check("20. the sentence is kept and marked [UNVERIFIED], the result opens with the notice, and the notice is in ai_tasks.error",
    /^NOTE FROM BIZFORCE: 1 statement about your margins or costs is marked \[UNVERIFIED\]/.test(ecResult) &&
    ecResult.indexOf("your margin driver. [UNVERIFIED: your business profile holds no costs or margins]") !== -1 &&
    /NOTE FROM BIZFORCE: 1 statement about your margins or costs/.test(ec.update.error || "") && ec.update.status === "completed", ecResult.slice(0, 160));
  const ecRows = ec.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => i.payload).flat();
  check("20. the flagged sentence is recorded with pattern unsupported_economics",
    ecRows.length === 1 && ecRows[0].pattern === "unsupported_economics" && /margin driver/.test(ecRows[0].passage), JSON.stringify(ecRows));
  const before126 = await runTask("social", "end_turn", { text: SUPER_TEXT + " " + ECON_TEXT, finalPrompt: superPrompt, rejectPattern: "unsupported_economics" });
  const kept126 = before126.inserts.filter(i => i.table === "testimonial_screen_removals" && i.ok).map(i => i.payload).flat();
  check("20. if unsupported_economics is refused (migration 126 not applied), the superlative flag is still recorded and the task is stored",
    !!before126.update && before126.update.status === "completed" && kept126.length === 1 && kept126[0].pattern === "sales_superlative",
    JSON.stringify(before126.inserts.filter(i => i.table === "testimonial_screen_removals").map(i => [i.ok, i.payload.map(r => r.pattern)])));
  const MIGRATION_126 = fs.readFileSync(path.join(REPO, "supabase", "migrations", "126_screen_removals_unsupported_economics.sql"), "utf8")
    .split("\n").filter(l => !/^\s*--/.test(l)).join("\n");
  check("20. migration 126 allows unsupported_economics and keeps the four earlier patterns",
    /check \(pattern in \('quoted_first_person', 'attributed_claim', 'both', 'sales_superlative', 'unsupported_economics'\)\)/.test(MIGRATION_126) && !/create policy/i.test(MIGRATION_126));

  console.log("\n══ 21. only a harness account may pick its model and thinking, from fixed lists ══");
  const modelCtx = {};
  vm.runInNewContext([def("TASK_DEFAULT_MODEL"), def("TASK_DEFAULT_THINKING"), def("TASK_MODEL_HARNESS_DOMAIN"), def("TASK_MODEL_ALLOWLIST"),
    def("TASK_THINKING_BY_MODEL"), def("selectTaskModel")].join("\n\n") +
    "\nthis.pick = selectTaskModel; this.allow = TASK_MODEL_ALLOWLIST;", modelCtx);
  const pick = modelCtx.pick;
  check("21. the allowlist is exactly Haiku 4.5, claude-sonnet-5 and claude-sonnet-5-5",
    JSON.stringify(Array.from(modelCtx.allow)) === JSON.stringify(["claude-haiku-4-5-20251001", "claude-sonnet-5", "claude-sonnet-5-5"]), JSON.stringify(modelCtx.allow));
  const NON_HARNESS = [
    { email: "owner@example.com" },
    { email: "x@bizforceai.invalid.example.com" },
    { email: "bizforceai.invalid@example.com" },
    { email: "" },
    null
  ];
  const nonHarnessResults = NON_HARNESS.map(u => pick(u, "claude-sonnet-5"));
  check("21. a non-harness account that asks for a model is refused (model_not_selectable), including look-alike addresses",
    nonHarnessResults.every(r => r.error && r.code === "model_not_selectable" && r.model === undefined), JSON.stringify(nonHarnessResults));
  const nonHarnessThinking = NON_HARNESS.map(u => pick(u, undefined, "adaptive")).concat(NON_HARNESS.map(u => pick(u, "claude-sonnet-5-5", "between_tools")));
  check("21. a non-harness account that sends thinking, alone or with a model, is refused the same way (model_not_selectable)",
    nonHarnessThinking.every(r => r.error && r.code === "model_not_selectable" && r.model === undefined && r.thinking === undefined), JSON.stringify(nonHarnessThinking));
  /* The default: every account that sends neither field — a customer, a
     scheduled run whose req.user carries only an id, a harness account. */
  const NEITHER = [[{ email: "owner@example.com" }, undefined, undefined], [{ email: "owner@example.com" }, "", ""], [{ email: "owner@example.com" }, undefined, null],
    [{ id: "scheduled-run-user" }, undefined, undefined], [null, undefined, undefined], [{ email: "clean-run-8@bizforceai.invalid" }, undefined, undefined]]
    .map(([u, m, t]) => pick(u, m, t));
  check("21. an account that sends neither field gets the default, Sonnet 5.5 with between_tools — customers, scheduled runs and harness accounts alike",
    NEITHER.every(r => !r.error && r.model === "claude-sonnet-5-5" && r.thinking === "between_tools"), JSON.stringify(NEITHER));
  check("21. code: the default is named in selectTaskModel and nowhere else, and callAnthropicText's own default stays Haiku",
    SERVER.split("TASK_DEFAULT_MODEL").length - 1 === def("selectTaskModel").split("TASK_DEFAULT_MODEL").length - 1 + 1 &&
    SERVER.split("TASK_DEFAULT_THINKING").length - 1 === def("selectTaskModel").split("TASK_DEFAULT_THINKING").length - 1 + 1 &&
    /model = "claude-haiku-4-5-20251001", ledger = \{\}, thinking = undefined(, extra = undefined)?\)/.test(def("callAnthropicText")));
  const H = { email: "clean-run-7@bizforceai.invalid" };
  const accepted = [["claude-sonnet-5", "adaptive"], ["claude-sonnet-5", "disabled"], ["claude-sonnet-5-5", "adaptive"], ["claude-sonnet-5-5", "between_tools"]]
    .map(([m, t]) => pick(H, m, t));
  check("21. a harness account gets each thinking value its model accepts: Sonnet 5 adaptive/disabled, Sonnet 5.5 adaptive/between_tools",
    accepted.every((r, i) => !r.error && r.model === ["claude-sonnet-5", "claude-sonnet-5", "claude-sonnet-5-5", "claude-sonnet-5-5"][i] &&
      r.thinking === ["adaptive", "disabled", "adaptive", "between_tools"][i]), JSON.stringify(accepted));
  const refused = [["claude-sonnet-5-5", "disabled"], ["claude-sonnet-5", "between_tools"], ["claude-haiku-4-5-20251001", "adaptive"],
    ["claude-haiku-4-5-20251001", "disabled"], [undefined, "disabled"], ["claude-sonnet-5-5", "enabled"], ["claude-sonnet-5-5", "ADAPTIVE"]].map(([m, t]) => pick(H, m, t));
  check("21. a pairing the model would refuse is refused here (thinking_not_allowed), naming what it accepts — Sonnet 5.5 with \"disabled\", Haiku with any, \"disabled\" with no model (the default refuses it)",
    refused.every(r => r.code === "thinking_not_allowed" && r.model === undefined && r.thinking === undefined) &&
    /accepts: adaptive, between_tools/.test(refused[0].error) && /takes no thinking setting/.test(refused[2].error) &&
    /^claude-sonnet-5-5 does not accept/.test(refused[4].error), JSON.stringify(refused));
  const thinkingOnly = pick(H, undefined, "adaptive");
  const haikuByName = pick(H, "claude-haiku-4-5-20251001");
  check("21. a harness account can still run the Haiku arm by naming it (no thinking), and thinking alone pairs with the default model",
    !haikuByName.error && haikuByName.model === "claude-haiku-4-5-20251001" && haikuByName.thinking === undefined &&
    !thinkingOnly.error && thinkingOnly.model === "claude-sonnet-5-5" && thinkingOnly.thinking === "adaptive", JSON.stringify([haikuByName, thinkingOnly]));
  const harnessSonnet = pick({ email: "Clean-Run-6@BizForceAI.invalid" }, "claude-sonnet-5");
  const harnessHaiku = pick({ email: "clean-run-6@bizforceai.invalid" }, "claude-haiku-4-5-20251001");
  const harnessOther = pick({ email: "clean-run-6@bizforceai.invalid" }, "claude-opus-5-5");
  check("21. a harness account gets either allowlisted model (address case ignored), and anything else is refused (model_not_allowed)",
    harnessSonnet.model === "claude-sonnet-5" && harnessHaiku.model === "claude-haiku-4-5-20251001" &&
    harnessOther.code === "model_not_allowed" && harnessOther.model === undefined, JSON.stringify([harnessSonnet, harnessHaiku, harnessOther]));
  const handler = def("handleAiTaskRequest");
  check("21. code: the task route checks both fields before it writes a task row, from the database-loaded req.user, and hands both choices to processAiTask",
    handler.indexOf("selectTaskModel(req.user, req.body.model, req.body.thinking)") !== -1 &&
    handler.indexOf("selectTaskModel(req.user, req.body.model, req.body.thinking)") < handler.indexOf(".from(\"ai_tasks\")") &&
    /return res\.status\(400\)\.json\(\{ error: modelChoice\.error, code: modelChoice\.code \}\)/.test(handler) &&
    /processAiTask\([^)]*userPrompt, modelChoice\.model, modelChoice\.thinking\)/.test(handler));
  const sonnetRun = await runTask("social", "end_turn", { taskModel: "claude-sonnet-5" });
  const defaultRun = await runTask("social", "end_turn", {});
  check("21. processAiTask passes the model it is handed to callAnthropicText, and nothing (callAnthropicText's Haiku) only if handed none",
    sonnetRun.model === "claude-sonnet-5" && defaultRun.model === undefined, JSON.stringify([sonnetRun.model, defaultRun.model]));
  const offRun = await runTask("social", "end_turn", { taskModel: "claude-sonnet-5-5", taskThinking: "between_tools" });
  check("21. processAiTask passes the chosen thinking to callAnthropicText, and none when none was chosen",
    offRun.model === "claude-sonnet-5-5" && offRun.thinking === "between_tools" && defaultRun.thinking === undefined && sonnetRun.thinking === undefined,
    JSON.stringify([offRun.thinking, defaultRun.thinking, sonnetRun.thinking]));
  const callSrc = def("callAnthropicText");
  // SB 2026-12-21: the signature pins above (16 and 21) allow the optional seventh `extra = undefined` (web-search tools for the
  // Money Now brief). BEFORE: they required the parameter list to end at thinking = undefined.
  check("21. code: callAnthropicText sends thinking: {type} only when given, defaulting to none, so every other caller's request is unchanged",
    /ledger = \{\}, thinking = undefined(, extra = undefined)?\)/.test(callSrc) && /if \(thinking\) request\.thinking = \{ type: thinking \};/.test(callSrc) &&
    /anthropicClient\.messages\.create\(request\)/.test(callSrc));
  check("21. code: the ledger records the model that answered, so a Sonnet task is Sonnet in model_calls",
    /model:\s+response\.model \|\| model,/.test(def("callAnthropicText")) && /model = "claude-haiku-4-5-20251001"/.test(def("callAnthropicText")));

  console.log("\n══ 22. the output ceiling depends on the model ══");
  const ceilCtx = {};
  vm.runInNewContext([def("TASK_OUTPUT_TOKEN_CEILINGS"), def("TASK_OUTPUT_TOKEN_DEFAULT"), def("TASK_OUTPUT_TOKENIZER_FACTOR"),
    def("TASK_OUTPUT_THINKING_ALLOWANCE"), def("TASK_THINKING_OFF"), def("taskOutputTokenCeiling")].join("\n\n") +
    "\nthis.ceil = taskOutputTokenCeiling;", ceilCtx);
  const ceil = ceilCtx.ceil;
  const AGENTS_AND_FALLBACK = ROSTER.concat(["general"]);
  const haikuBase = a => (a === "general" ? 1200 : expected[a]);
  check("22. Haiku — by default, by name, and with any thinking argument — gets the measured table unchanged, every agent and the fallback",
    AGENTS_AND_FALLBACK.every(a => ceil(a, undefined) === haikuBase(a) && ceil(a, "claude-haiku-4-5-20251001") === haikuBase(a) &&
      ceil(a, "claude-haiku-4-5-20251001", "disabled") === haikuBase(a)),
    JSON.stringify(AGENTS_AND_FALLBACK.filter(a => ceil(a, "claude-haiku-4-5-20251001") !== haikuBase(a))));
  const sonnetOn = { seo: ceil("seo", "claude-sonnet-5-5"), content: ceil("content", "claude-sonnet-5"), general: ceil("general", "claude-sonnet-5-5", "adaptive") };
  check("22. a thinking Sonnet gets 1.5x for the tokenizer plus 4,096 for thinking: 10,240 / 16,384 / 5,896",
    sonnetOn.seo === 10240 && sonnetOn.content === 16384 && sonnetOn.general === 5896, JSON.stringify(sonnetOn));
  const sonnetOff = { seo: ceil("seo", "claude-sonnet-5-5", "between_tools"), content: ceil("content", "claude-sonnet-5", "disabled"), general: ceil("general", "claude-sonnet-5", "disabled") };
  check("22. a Sonnet with thinking off gets the tokenizer factor only: 6,144 / 12,288 / 1,800",
    sonnetOff.seo === 6144 && sonnetOff.content === 12288 && sonnetOff.general === 1800, JSON.stringify(sonnetOff));
  const sonnetTask = await runTask("seo", "end_turn", { taskModel: "claude-sonnet-5-5" });
  const sonnetOffTask = await runTask("seo", "end_turn", { taskModel: "claude-sonnet-5-5", taskThinking: "between_tools" });
  check("22. processAiTask hands the model the ceiling for its model and thinking (seo: 10,240 thinking, 6,144 off)",
    sonnetTask.maxTokens === 10240 && sonnetOffTask.maxTokens === 6144, JSON.stringify([sonnetTask.maxTokens, sonnetOffTask.maxTokens]));
  /* The default, end to end: what selectTaskModel gives an account that sends
     nothing, handed to processAiTask as handleAiTaskRequest hands it. */
  const byDefault = pick({ email: "owner@example.com" }, undefined, undefined);
  const defaultSeo = await runTask("seo", "end_turn", { taskModel: byDefault.model, taskThinking: byDefault.thinking });
  const defaultContent = await runTask("content", "end_turn", { taskModel: byDefault.model, taskThinking: byDefault.thinking });
  check("22. a default task gets the thinking-off ceiling, not the thinking one (seo 6,144 not 10,240; content 12,288 not 16,384), and sends between_tools",
    defaultSeo.maxTokens === 6144 && defaultContent.maxTokens === 12288 && defaultSeo.model === "claude-sonnet-5-5" && defaultSeo.thinking === "between_tools",
    JSON.stringify([defaultSeo.maxTokens, defaultContent.maxTokens, defaultSeo.model, defaultSeo.thinking]));
  check("22. code: the comment says max_tokens is a limit, not a charge, so nobody optimises it down",
    SERVER.indexOf("max_tokens IS A LIMIT, NOT A CHARGE.") !== -1);

  console.log("\n══ 23. thinking tokens are recorded, null when unreported ══");
  const ledgerRows = [];
  function ledgerSupabase(failColumn) {
    return { from(table) { return { insert(row) {
      const copy = JSON.parse(JSON.stringify(row));
      if (failColumn && Object.prototype.hasOwnProperty.call(row, failColumn)) {
        return Promise.resolve({ data: null, error: { message: "Could not find the '" + failColumn + "' column of 'model_calls' in the schema cache" } });
      }
      ledgerRows.push({ table: table, row: copy });
      return Promise.resolve({ data: null, error: null });
    } }; } };
  }
  function ledgerFns(sb) {
    // TF 2026-12-20: recordModelCall prices cache tokens with lib/termaximusCore.billedInputTokens. BEFORE: no TERMAXIMUS_CORE here
    // TM 2026-12-20: recordModelCall adds web searches' cost (lib/termaximusMemory, modelCallCostUsd). BEFORE: the core alone
    const c = { supabase: sb, console: { log() {}, warn() {}, error() {} }, TERMAXIMUS_CORE: require(path.join(REPO, "lib", "termaximusCore.js")),
      TERMAXIMUS_MEMORY: require(path.join(REPO, "lib", "termaximusMemory.js")),
      // SC 2026-12-23: recordModelCall names model_route (lib/modelRouter.js ROUTES) and remembers 237's refusal (its memo).
      // BEFORE: neither in the sandbox
      MODEL_ROUTER: require(path.join(REPO, "lib", "modelRouter.js")) };
    vm.runInNewContext([def("MODEL_PRICES_USD_PER_MILLION"), def("modelCallCostUsd"), def("readUsageTokens"), def("readThinkingTokens"), def("MODEL_CALLS_237_MISSING_UNTIL"), def("recordModelCall")].join("\n\n") +
      "\nthis.read = readThinkingTokens; this.record = recordModelCall;", c);
    return c;
  }
  const lf = ledgerFns(ledgerSupabase(null));
  const readCases = {
    sonnet: lf.read({ output_tokens: 3275, output_tokens_details: { thinking_tokens: 893 } }),
    saidZero: lf.read({ output_tokens: 1200, output_tokens_details: { thinking_tokens: 0 } }),
    noDetails: lf.read({ output_tokens: 1200 }),
    nullDetails: lf.read({ output_tokens: 1200, output_tokens_details: null }),
    noField: lf.read({ output_tokens: 1200, output_tokens_details: {} }),
    noUsage: lf.read(undefined),
    tooLarge: lf.read({ output_tokens: 100, output_tokens_details: { thinking_tokens: 500 } })
  };
  check("23. readThinkingTokens: the reported number; 0 only when the API said 0; null when the field, the details or the usage is missing, or the value exceeds output",
    readCases.sonnet === 893 && readCases.saidZero === 0 && readCases.noDetails === null && readCases.nullDetails === null &&
    readCases.noField === null && readCases.noUsage === null && readCases.tooLarge === null, JSON.stringify(readCases));
  ledgerRows.length = 0;
  await lf.record({ userId: "u", route: "processAiTask", model: "claude-sonnet-5-5", usage: { input_tokens: 5446, output_tokens: 3275, output_tokens_details: { thinking_tokens: 893 } } });
  await lf.record({ userId: "u", route: "processAiTask", model: "claude-haiku-4-5-20251001", usage: { input_tokens: 3664, output_tokens: 1310 } });
  check("23. the ledger names thinking_tokens for a call that reported it, and leaves it out (NULL default) for one that did not",
    ledgerRows.length === 2 && ledgerRows[0].row.thinking_tokens === 893 && ledgerRows[0].row.output_tokens === 3275 &&
    !Object.prototype.hasOwnProperty.call(ledgerRows[1].row, "thinking_tokens"), JSON.stringify(ledgerRows));
  ledgerRows.length = 0;
  const noColumn = ledgerFns(ledgerSupabase("thinking_tokens"));
  const landed = await noColumn.record({ userId: "u", route: "processAiTask", model: "claude-sonnet-5-5", fundedBy: "platform",
    usage: { input_tokens: 5446, output_tokens: 3275, output_tokens_details: { thinking_tokens: 893 } } });
  check("23. before migration 127 is applied, a Sonnet call's row still lands — without thinking_tokens, with its tokens and funding",
    landed === true && ledgerRows.length === 1 && !Object.prototype.hasOwnProperty.call(ledgerRows[0].row, "thinking_tokens") &&
    ledgerRows[0].row.output_tokens === 3275 && ledgerRows[0].row.funded_by === "platform", JSON.stringify([landed, ledgerRows]));
  const migPath = path.join(REPO, "supabase", "migrations", "127_model_calls_thinking_tokens.sql");
  const mig = fs.existsSync(migPath) ? fs.readFileSync(migPath, "utf8") : "";
  check("23. migration 127 adds a nullable integer thinking_tokens to model_calls, bounded by output_tokens",
    /add column if not exists thinking_tokens integer;/.test(mig) && !/thinking_tokens integer not null/i.test(mig) &&
    /thinking_tokens is null or \(thinking_tokens >= 0 and thinking_tokens <= output_tokens\)/.test(mig), migPath);

  console.log("\n══ cleanup ══");
  const done = await residue.cleanup("end of run");
  if (done.leftovers.length) failures++;
  console.log("");
  if (failures) { console.log("CHECKS FAILED: " + failures); process.exit(1); }
  console.log("ALL CHECKS PASSED");
  process.exit(0);
})().catch(function (err) {
  console.error("\nThe check threw: " + ((err && err.stack) || err));
  process.exit(1);
});
