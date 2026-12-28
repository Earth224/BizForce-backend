"use strict";
/* LANG 2026-12-26: THE ONE-TIME TRANSLATION (Message Batches, half price). BEFORE: no such script.

     node scripts/i18n/translate.js estimate <strings.json> <progress.json> [cap dollars]     no call at all
     node scripts/i18n/translate.js run      <strings.json> <progress.json> [cap dollars]     PAID; stops by itself, run it again
                                                                                             until it says it is done
   <strings.json> is extract.js's. <progress.json> keeps every batch's id, every accepted translation and the money spent, and is
   written after every step, so nothing is paid for twice. Results are not saved into the app here: save.js does that.

   THE CAP (15.00 by default, 2.00 from update.js): nothing is sent unless what is spent, plus the most everything still being
   answered can cost (every request at its full max_tokens), plus the most this request can cost, stays under it.
   The key is read from .env by dotenv, as everywhere in this repository, and is never printed. Nothing is written to model_calls. */
const fs = require("fs"), path = require("path"), REPO = path.resolve(__dirname, "../..");
const MODEL = "claude-sonnet-5", LANGS = ["es", "ar", "zh"], PER = 100, CHARS = 5200, STOP_MS = 390000;
const NAMES = ["BizForce", "BIZFORCE", "Termaximus", "TERMAXIMUS", "BizCash", "BIZCASH", "BizDoc", "BIZDOC", "BFC", "Bluesky", "YouTube", "Etsy", "TikTok", "Instagram", "Facebook", "Mastodon", "Shopify", "WooCommerce", "Amazon", "LinkedIn", "Pinterest",
  "Google", "Meta", "Gmail", "Outlook", "Microsoft", "Stripe", "PayPal", "Cash App", "Venmo", "Patreon", "Ko-fi", "WhatsApp", "Telegram", "Discord", "Reddit", "Spotify", "SoundCloud", "Twitch", "Twitter", "iPhone", "Android", "Safari", "Chrome", "GIPHY", "USPS", "FedEx", "DHL", "Anthropic", "Supabase", "Railway", "Netlify", "IndexNow"];
const SYSTEM = {
  es: `Target language: Spanish that reads naturally across Latin America and Spain. Address the member as "tú". Terms: agent = agente; Oracle = Oráculo; the Termaximus Guide = Guía Termaximus; Inbox = Bandeja; Home = Inicio; post (noun) = publicación; listing = anuncio; Marketplace / Market = Mercado; Garage Sale = Venta de garaje; lead = prospecto; Live = En vivo; gift = regalo; tip (money) = propina; wallet = billetera; Business Profile = Perfil del negocio; routine = rutina; birth chart = carta natal; email = correo.`,
  ar: `Target language: Modern Standard Arabic. Address the member in the neutral masculine singular used by software. Digits stay Western (0-9). Terms: agent = وكيل (plural الوكلاء); Oracle = العرّاف; Guide = دليل; Inbox = الوارد; Home = الرئيسية; post (noun) = منشور; listing = إعلان; Marketplace / Market = السوق; Garage Sale = سوق المستعمل; lead = عميل محتمل; Live = بث مباشر; gift = هدية; tip (money) = إكرامية; wallet = المحفظة; Business Profile = ملف النشاط التجاري; routine = روتين; birth chart = خريطة الميلاد; email = البريد الإلكتروني.

NAMES STAY IN LATIN LETTERS. Every brand, product, platform and agent name appears exactly as the English writes it, never spelled in Arabic letters: Facebook, not فيسبوك; Instagram, not إنستغرام; YouTube, not يوتيوب; TikTok, not تيك توك; Google, not جوجل; Microsoft, not مايكروسوفت; Meta, not ميتا; Termaximus, not ترماكسيموس; BizForce, not بيزفورس; and the same for every other name. A name written in capitals (TERMAXIMUS) stays in those capitals. The Arabic around it reads naturally: "Connect Facebook again" is "أعد ربط Facebook"; "No YouTube channel yet." is "لا توجد قناة YouTube بعد."; "Termaximus is thinking" is "Termaximus يفكّر". A value with a name in Arabic letters is thrown away. Write each value once and finished, with no correction of yourself inside it.`,
  zh: `Target language: Simplified Chinese (mainland usage). Address the member as 您. Digits stay Western (0-9). Terms: agent = 智能体; Oracle = 神谕; Guide = 指南; Inbox = 收件箱; Home = 首页; post (noun) = 帖子; listing = 刊登; Marketplace / Market = 市场; Garage Sale = 二手集市; lead = 潜在客户; Live = 直播; gift = 礼物; tip (money) = 打赏; wallet = 钱包; Business Profile = 企业资料; routine = 例程; birth chart = 本命盘; email = 电子邮件.`
};
const RULES = `You translate the interface text of BizForce, a sleek, futuristic business app: buttons, labels, notes, error messages and short passages. Short, clear and natural for native readers, as if first written in that language. Keep the tone of the original. Lines spoken by Termaximus stay commanding and mystical. The Oracle's loading lines get an equivalent native idiom, never a literal rendering.

Input: a JSON object of id to English text, all from one part of the app. Output: ONLY one JSON object with exactly the same ids, each value the translation of that id's text. No comments, no code fence.

Rules:
- Copy unchanged, in Latin letters: BizForce, BizForce AI, Termaximus, BizCash, BFC, BizDoc, product names, agent names that are names, platform names (Bluesky, YouTube, Etsy, Shopify and the rest), people's names, URLs, email addresses, @handles, #tags, code, setting names in capitals such as ROUTINE_MAX_STEPS, field names such as batch_id, and numbers.
- {0}, {1} and so on stand for values put in later. Keep every one exactly, as often as in the English. Put them where the target language needs them.
- Text may be a fragment that sits next to a value or a link ("of your posts", "items"): translate it as that fragment. Keep its opening or closing punctuation.
- ALL-CAPITALS headings: use the target language's natural heading form (capitals in Spanish).
- Button and tab labels stay as short as the English.
- Inside JSON strings escape double quotes. For quoted button names inside a sentence, quote the same translation the button itself would have.
- No emojis. Never leave a value empty. Never add information.`;

const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { return d; } };
/* the price table is server.js's own (MODEL_PRICES, dollars per million tokens); batches are half */
function price() {
  const m = /"claude-sonnet-5":\s*\{ input: ([\d.]+), output: ([\d.]+) \}/.exec(fs.readFileSync(path.join(REPO, "server.js"), "utf8")); if (!m) throw new Error("no price for " + MODEL + " in server.js");
  return { input: Number(m[1]) / 2e6, output: Number(m[2]) / 2e6 };
}
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), nameRe = NAMES.map(n => [n, new RegExp("(?<![A-Za-z])" + esc(n) + "(?![a-z])" + (n === "Meta" ? "(?! (?:description|title|tag)|:)" : ""), "g")]);     // "Meta description" is a page's, not the company's
const namesIn = s => nameRe.filter(([, r]) => { r.lastIndex = 0; return r.test(s); }).map(x => x[0]);
/* only names, slots, digits and marks: the same in every language, never sent */
function sameEverywhere(s) { let t = s; nameRe.forEach(([, r]) => { t = t.replace(r, ""); }); return !/[A-Za-z]{2}/.test(t.replace(/\{\d+\}/g, "").replace(/\bAI\b|https?:\S+|\S+@\S+|@\w+/g, "")); }
const slots = s => (s.match(/\{\d+\}/g) || []).sort().join();
/* LANGF 2026-12-27: a brand spelled in Arabic letters is refused wherever it stands. BEFORE: a name used twice was looked for once, so its
   second place could be spelled in Arabic letters (five accepted answers). */
const IN_ARABIC = /فيس ?بوك|[إا]نستغرام|[إا]نستجرام|يوتيوب|تيك ?توك|جوجل|غوغل|مايكروسوفت|تي?رماكسيموس|بيزفورس|أمازون|شوبيفاي|أندرويد|واتساب|تويتر|لينكد|بلو ?سكاي|ماستودون|إتسي|سترايب|باي بال|أوتلوك|جيميل|ميتا(?!داتا)/;
const EMOJI = /[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{FE0F}]/u;
/* null when it is good, else why not */
function wrong(en, tr) {
  if (typeof tr !== "string" || !tr.trim()) return "empty";
  if (slots(en) !== slots(tr)) return "slots";
  const lost = namesIn(en).filter(n => tr.indexOf(n) === -1 && !(n === n.toUpperCase() && NAMES.some(x => x !== n && x.toUpperCase() === n && tr.indexOf(x) !== -1))); if (lost.length) return "name " + lost.join(", ");
  const spelled = IN_ARABIC.exec(tr); if (spelled) return "name in Arabic letters";
  if (EMOJI.test(tr) && !EMOJI.test(en)) return "emoji";
  return null;
}
const western = s => s.replace(/[\u0660-\u0669]/g, d => String(d.charCodeAt(0) - 0x660)).replace(/[\u06F0-\u06F9]/g, d => String(d.charCodeAt(0) - 0x6F0)).replace(/\u066A/g, "%");

/* requests of up to 100 strings, kept together by the file they come from */
function requests(strings, lang, attempt) {
  const order = strings.slice().sort((a, b) => (a.files[0] < b.files[0] ? -1 : a.files[0] > b.files[0] ? 1 : a.i - b.i)), out = []; let cur = null;
  order.forEach(s => { if (!cur || cur.items.length >= (attempt === 2 ? 40 : PER) || cur.chars + s.en.length > CHARS) out.push(cur = { lang, attempt, items: [], chars: 0, from: s.files[0].replace(/^backend\/.*/, "server answers") }); cur.items.push(s.i); cur.chars += s.en.length; });
  return out;
}
const T_IN = 3.3, OUT = { es: 1.45, ar: 2.3, zh: 1.5 };   // characters to a token of English; output tokens to an English token, on the high side
function expect(q, P) { const t = q.chars / T_IN, n = q.items.length * 7, sys = (RULES.length + SYSTEM[q.lang].length * (q.lang === "es" ? 1 : 1.6)) / T_IN; return (sys + t + n + 30) * P.input + (t * OUT[q.lang] + n) * P.output; }
function maxTokens(q) { return Math.ceil(q.chars / T_IN * OUT[q.lang] * 1.7 + q.items.length * 14 + 600); }
function most(q, P) { return expect(q, P) * 0 + ((RULES.length + SYSTEM[q.lang].length * 2 + q.chars + q.items.length * 20) / 2) * P.input + maxTokens(q) * P.output; }

async function main() {
  const [, , mode, stringsFile, progressFile, capArg] = process.argv, cap = Math.min(Number(capArg) || 15, 15), t0 = Date.now(), P = price();
  const all = readJson(stringsFile).strings, known = readJson(progressFile, { spent: 0, usage: { input: 0, output: 0, cached: 0 }, batches: [], done: { es: {}, ar: {}, zh: {} }, failed: { es: {}, ar: {}, zh: {} } });
  const save = () => { fs.writeFileSync(progressFile + ".tmp", JSON.stringify(known)); fs.renameSync(progressFile + ".tmp", progressFile); };
  // ids are positions in a list that only grows, so a later extraction keeps the earlier answers' places
  known.ids = known.ids || []; const at = new Map(known.ids.map((s, i) => [s, i])); all.forEach(s => { if (!at.has(s.en)) { at.set(s.en, known.ids.length); known.ids.push(s.en); } });
  const strings = all.map(s => Object.assign({ i: at.get(s.en) }, s)).filter(s => !sameEverywhere(s.en));
  const flying = () => new Set(known.batches.filter(b => !b.read).flatMap(b => b.requests.flatMap(q => q.items.map(i => q.lang + i))));
  const todo = attempt => { const f = flying(); return LANGS.flatMap(l => requests(strings.filter(s => !known.done[l][s.en] && !f.has(l + s.i) && (attempt === 2 ? known.failed[l][s.en] && known.failed[l][s.en].tries === 1 : !known.failed[l][s.en])), l, attempt)); };
  const first = todo(1), again = todo(2), cost = first.concat(again).reduce((n, q) => n + expect(q, P), 0);
  console.log(all.length + " strings, " + (all.length - strings.length) + " the same in every language; to send: " + first.concat(again).map(q => q.items.length).reduce((a, b) => a + b, 0) + " translations in " + (first.length + again.length) + " requests");
  LANGS.forEach(l => { const q = first.concat(again).filter(x => x.lang === l); console.log("  " + l + ": " + q.reduce((n, x) => n + x.items.length, 0) + " strings, estimated $" + q.reduce((n, x) => n + expect(x, P), 0).toFixed(2)); });
  console.log("estimated cost $" + cost.toFixed(2) + " (instructions included), spent so far $" + known.spent.toFixed(4) + ", cap $" + cap.toFixed(2));
  if (mode !== "run") return;
  if (known.spent + cost > cap) { console.log("OVER THE CAP: nothing sent."); process.exitCode = 2; return; }
  require("dotenv").config({ path: path.join(REPO, ".env"), quiet: true });
  if (!process.env.ANTHROPIC_API_KEY) { console.log("no ANTHROPIC_API_KEY in .env: nothing sent."); process.exitCode = 2; return; }
  const Anthropic = require("@anthropic-ai/sdk"), api = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY, timeout: 60000 }).messages.batches;
  const inFlight = () => known.batches.filter(b => !b.read).reduce((n, b) => n + b.requests.reduce((m, q) => m + most(q, P), 0), 0);

  /* LANGF 2026-12-27: each request also lists the names it holds, to be copied letter for letter, and Arabic is told so with examples
     (SYSTEM.ar). BEFORE: one general rule, and 65 Arabic answers spelled a brand in Arabic letters, twice. */
  const keep = q => { const n = [...new Set(q.items.flatMap(i => namesIn(known.ids[i])))]; return n.length ? "Names in these texts, to be copied letter for letter in Latin letters: " + n.join(", ") + "\n" : ""; };
  async function send(list) {
    const take = []; let room = cap - known.spent - inFlight();
    for (const q of list) { const m = most(q, P); if (m > room) break; room -= m; take.push(q); if (take.length === 150) break; }
    if (!take.length) return 0;
    const stamp = known.batches.length + 1, body = take.map((q, k) => ({ custom_id: "b" + stamp + "-" + k, params: { model: MODEL, max_tokens: maxTokens(q), thinking: { type: "disabled" }, system: RULES + "\n\n" + SYSTEM[q.lang],
      messages: [{ role: "user", content: "From: " + q.from + "\n" + keep(q) + JSON.stringify(Object.fromEntries(q.items.map(i => [String(i), known.ids[i]]))) }] } }));
    const b = await api.create({ requests: body }); known.batches.push({ id: b.id, at: new Date().toISOString(), requests: take, read: false }); save();
    console.log("sent batch " + stamp + ": " + take.length + " requests, at most $" + take.reduce((n, q) => n + most(q, P), 0).toFixed(2)); return take.length;
  }
  async function readBatch(b) {
    const got = await api.retrieve(b.id); if (got.processing_status !== "ended") return false;
    let ok = 0, bad = 0, cost = 0; const seen = new Set(); let U = { input: 0, output: 0, cached: 0 }; const D = [], F = [];
    for await (const r of await api.results(b.id)) {
      const k = Number(r.custom_id.split("-")[1]), q = b.requests[k]; if (!q) continue; seen.add(k); let words = {}, why = "";
      if (r.result.type === "succeeded") {
        const m = r.result.message, u = m.usage; U.input += u.input_tokens; U.output += u.output_tokens; U.cached += (u.cache_read_input_tokens || 0) + (u.cache_creation_input_tokens || 0);
        cost += (u.input_tokens + 1.25 * (u.cache_creation_input_tokens || 0) + 0.1 * (u.cache_read_input_tokens || 0)) * P.input + u.output_tokens * P.output;
        const text = m.content.filter(x => x.type === "text").map(x => x.text).join("");
        try { words = JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1)); } catch (e) { why = "not JSON (" + m.stop_reason + ")"; for (const x of text.matchAll(/"(\d+)"\s*:\s*("(?:[^"\\]|\\.)*")\s*(?=[,}])/g)) { try { words[x[1]] = JSON.parse(x[2]); } catch (e2) { /* that one is asked again */ } } }
      } else why = r.result.type;
      q.items.forEach(i => { const en = known.ids[i], tr = typeof words[i] === "string" ? western(words[i].replace(/\s+/g, " ").trim()) : words[i], w = wrong(en, tr); if (!w) { D.push([q.lang, en, tr]); ok++; } else { F.push([q.lang, en, w === "empty" && why ? why : w, typeof tr === "string" ? tr : ""]); bad++; } });
    }
    b.requests.forEach((q, k) => { if (!seen.has(k)) q.items.forEach(i => { F.push([q.lang, known.ids[i], "no answer", ""]); bad++; }); });
    D.forEach(([l, en, tr]) => { known.done[l][en] = tr; delete known.failed[l][en]; }); F.forEach(([l, en, w, tr]) => { const f = known.failed[l][en]; known.failed[l][en] = { tries: (f ? f.tries : 0) + 1, why: w, got: tr }; });
    known.spent += cost; ["input", "output", "cached"].forEach(x => { known.usage[x] += U[x]; }); b.read = true; b.cost = cost; b.ok = ok; b.bad = bad; save();
    console.log("read a batch: " + ok + " accepted, " + bad + " not; $" + cost.toFixed(4) + ", total $" + known.spent.toFixed(4)); return true;
  }
  while (Date.now() - t0 < STOP_MS) {
    for (const b of known.batches.filter(x => !x.read)) await readBatch(b);
    if (known.spent >= cap) { console.log("CAP REACHED: stopped."); break; }
    let sent = 1; while (sent && Date.now() - t0 < STOP_MS) sent = await send(todo(1));
    if (!todo(1).length) { sent = 1; while (sent && Date.now() - t0 < STOP_MS && !known.batches.some(b => !b.read && b.requests[0].attempt === 1)) sent = await send(todo(2)); }
    if (!known.batches.some(b => !b.read)) break;
    await new Promise(r => setTimeout(r, 12000));
  }
  const open = known.batches.filter(b => !b.read).length, left = todo(1).concat(todo(2)).reduce((n, q) => n + q.items.length, 0);
  console.log((open || left ? "NOT DONE: " + open + " batches being answered, " + left + " translations to send; run it again." : "DONE.") + " " + known.batches.length + " batches so far, " + LANGS.map(l => l + " " + Object.keys(known.done[l]).length + " (left English " + Object.keys(known.failed[l]).length + ")").join(", ") + "; tokens in " + known.usage.input + ", out " + known.usage.output + "; spent $" + known.spent.toFixed(4));
}
module.exports = { MODEL, LANGS, NAMES, sameEverywhere, wrong, namesIn };
if (require.main === module) main().catch(e => { console.log("STOPPED: " + String((e && e.message) || e).replace(/sk-ant-[\w-]+/g, "(key)").slice(0, 400)); process.exit(1); });
