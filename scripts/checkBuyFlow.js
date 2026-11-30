"use strict";
/* ═════════════════════════════════════════════════════════════════════════
   checkBuyFlow.js — Buy with BizCash from the listing page (CB2, Nov 28 2026; migration 211, lib/buyFlow.js).

   WHAT THIS PROVES (over fixtures: no database, no network)
     A. MIGRATION 211, as text: paste-safe (no "<=", ">=", DO blocks, BEGIN or COMMIT); parts 211a to 211h once each, in order;
        stock null or not negative; order_number from a sequence, unique; the ship-to copy with the server's length limits;
        the saved-address table with RLS on and nothing granted; the old two-argument function dropped; EXECUTE to
        service_role only.
     B. 211e IS 192 WITH ONLY THE DOCUMENTED CHANGES: putting each change back gives 192's function byte for byte, so the
        checks, their order, the block refusal's words and the bfc_transfer call (with it 209's parties check) are as they were.
     C. THE MODEL: this check's JS model of 211e takes its steps in the order 211e's text takes them (each step's SQL found
        once, in order), so the scenarios below run on the function as written.
     D. THE BUY ROUTE (server.js, run in a vm over the model): stock 3 then 2 left, then 1, then sold at 0 and refused; stock 0
        refused; the address required for a physical item and not for a digital one; a too-long field refused before anything
        moves; the order number returned; a free buyer, a free seller and a test-account seller refused; a blocked pair
        refused before the database is asked; the buyer's notice written ("Your order is in", linking to the order) and pushed;
        the seller's notice linking to the order; "Save this address" kept, and not without it; 211 not applied answers 503.
     E. THE OTHER ROUTES: GET /api/marketplace/orders/:id answers the buyer and the seller only, with the timeline (Paid with
        its date; Shipped and Delivered not yet) and the ship-to; the public listing read adds stock, the seller's city and the
        media list, and the seller's id only when signed in; the saved address read; stock on create and edit.
     F. THE PAGES AND THE REGISTERS: listing.html buys (the Checkout sheet for a member, CB1's sheet for a free account, sign in
        signed out) with room for three ways to pay; the Checkout sheet's words and request; the order page; My Purchases links
        to it; the feed's Offer strip opens the listing page; the route groups; backup, schemaCheck and Your data name the table.

   NAMED (Nov 29 2026, CB2B): BEFORE A and B read CB2's 211 (211e dropping the two-argument function; an address for every item
   that was not digital). AFTER they read 211 as the owner applied it: 211a-211d, 211e-1 (local_pickup) and 211e-2 (no DROP; the
   address rule: not digital, not a service, not local pickup, not a garage sale item; with no stock a service stays on sale), the
   read-only checks kept as comments. lib/buyFlow.js needsAddress is held to the model's rule over every combination (C3). D adds
   a service, a pickup listing and a garage sale item bought with no address; E the public read's local_pickup and listing_kind
   and local_pickup on create and edit; F the pickup line in the Checkout sheet, the category line, the bar for members, the
   Stock and Local pickup fields and the Marketplace card's Buy opening the listing page.

   MUTATE=<name> applies one mutation in memory; MUTATE=all runs each.
   ═════════════════════════════════════════════════════════════════════════ */
const H = require("./_p21Harness");

const SERVER = "@server.js", M211 = "@supabase/migrations/211_orders_stock_shipping.sql", M192 = "@supabase/migrations/192_buy_listing_digital.sql";
const LIB = "@lib/buyFlow.js", IB = "@lib/inbound.js", RA = "@lib/routeAccess.js", YD = "@lib/yourData.js", BK = "@lib/backup.js", SC = "@lib/schemaCheck.js";
const LISTING = "listing.html", ORDER = "order.html", PURCHASES = "my-purchases.html", CHECKOUT = "scripts/bf-checkout.js", FEED = "scripts/bf-feed.js";
const TABBAR = "scripts/bf-tabbar.js", MARKET = "marketplace.html", GARAGE = "garage-sale.html";   // NAMED (Nov 29 2026, CB2B)

const MUTATIONS = {
  "sql-no-sold-out": [[M211, "  if v_stock is not null and not (v_stock > 0) then\n    raise exception 'listing sold out';\n  end if;\n\n", ""]],
  "sql-no-decrement": [[M211, "      set stock = v_stock - 1,", "      set stock = v_stock,"]],
  "sql-never-sold": [[M211, "          status = case when v_stock - 1 = 0 then 'sold' else status end,", "          status = status,"]],
  "sql-ship-optional": [[M211, "    raise exception 'ship to address required';", "    null;"]],
  "sql-no-number": [[M211, "  order_number := v_order_number;\n", ""]],
  "sql-grant-members": [[M211, "GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) TO service_role;",
    "GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) TO service_role, authenticated;"]],
  // NAMED (Nov 29 2026, CB2B): BEFORE "sql-old-kept" (211e's DROP taken out). AFTER 211 as applied has no DROP; a DROP put in is caught
  "sql-drops-old": [[M211, "CREATE OR REPLACE FUNCTION public.bfc_buy_listing(", "DROP FUNCTION IF EXISTS public.bfc_buy_listing(uuid, uuid);\n\nCREATE OR REPLACE FUNCTION public.bfc_buy_listing("]],
  "sql-service-ships": [[M211, "        and coalesce(v_kind, 'product') <> 'service'\n", ""]],
  "sql-pickup-ships": [[M211, "        and coalesce(v_pickup, false) = false\n", ""]],
  "sql-garage-ships": [[M211, "        and coalesce(v_category, '') <> 'garage_sale'\n        and coalesce(v_category_slug, '') <> 'garage_sale';", ";"]],
  "sql-service-sold": [[M211, "  elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' then", "  elsif coalesce(v_is_digital, false) = false then"]],
  "sql-pickup-default-true": [[M211, "ADD COLUMN IF NOT EXISTS local_pickup boolean NOT NULL DEFAULT false;", "ADD COLUMN IF NOT EXISTS local_pickup boolean NOT NULL DEFAULT true;"]],
  "sql-live-select": [[M211, "-- 211h    every order has a number, none used twice (Nov 29 2026: 1 order, BF-10001):\n--   SELECT count(*)", "-- 211h    every order has a number, none used twice (Nov 29 2026: 1 order, BF-10001):\nSELECT count(*)"]],
  "lib-service-ships": [[LIB, "l.is_digital !== true && (l.listing_kind || \"product\") !== \"service\" && l.local_pickup !== true &&", "l.is_digital !== true && l.local_pickup !== true &&"]],
  "lib-pickup-ships": [[LIB, "(l.listing_kind || \"product\") !== \"service\" && l.local_pickup !== true &&", "(l.listing_kind || \"product\") !== \"service\" &&"]],
  "lib-garage-ships": [[LIB, "    l.category !== \"garage_sale\" && l.category_slug !== \"garage_sale\";", "    true;"]],
  "lib-garage-not-pickup": [[LIB, "  if (categorySlug === \"garage_sale\") return { ok: true, value: true };\n", ""]],
  "lib-pickup-any-value": [[LIB, "  if (v !== true && v !== false) return { ok: false, status: 400, error: MESSAGES.pickupBad, field: \"local_pickup\" };\n", ""]],
  "route-old-rule": [[SERVER, "BUY.readShipTo(req.body, BUY.needsAddress(priced))", "BUY.readShipTo(req.body, priced.is_digital !== true)"]],
  "public-no-pickup": [[SERVER, "    publicListing.local_pickup = listing.local_pickup === true;\n", ""]],
  "public-no-kind": [[SERVER, "    publicListing.listing_kind = listing.listing_kind === \"service\" ? \"service\" : \"product\";\n", ""]],
  "create-pickup-ignored": [[SERVER, "      local_pickup: createPickup.value === true,   // NAMED (Nov 29 2026, CB2B, 211e-1)", "      local_pickup: false,"]],
  "edit-pickup-ignored": [[SERVER, "    if (editPickup.value !== undefined) updates.local_pickup = editPickup.value;", ""]],
  "edit-garage-unpicked": [[SERVER, "      if (updates.category_slug === undefined && existing.category_slug === \"garage_sale\" && updates.local_pickup === false) updates.local_pickup = true;", ""]],
  "edit-stock-as-pause": [[SERVER, "\"tags\", \"media\", \"stock\", \"local_pickup\"];", "\"tags\", \"media\"];"]],
  "checkout-pickup-ships": [[CHECKOUT, "    var ships = physical && !pickup;", "    var ships = physical;"]],
  "checkout-service-ships": [[CHECKOUT, "    var physical = L.is_digital !== true && (L.listing_kind || \"product\") !== \"service\";", "    var physical = L.is_digital !== true;"]],
  "checkout-no-pickup-line": [[CHECKOUT, "(pickup ? '<div class=\"bfco-card bfco-pickup bfco-muted bfco-small\" id=\"bfco-pickup\">' + esc(PICKUP) + '</div>' : \"\") +", "\"\" +"]],
  "page-pickup-ships": [[LISTING, "listing.local_pickup === true || listing.category_slug === \"garage_sale\"", "listing.category_slug === \"garage_sale\""]],
  "page-desk-room": [[LISTING, "    .pay-ways{display:flex;flex-direction:column;gap:8px;margin:0 0 24px}", "    .pay-ways{display:flex;flex-direction:column;gap:8px;min-height:calc(3 * 48px + 2 * 8px);margin:0 0 24px}"]],
  "page-no-tabbar": [[LISTING, "<script src=\"/scripts/bf-tabbar.js\" defer></script>", ""]],
  "tabbar-hides-listing": [[TABBAR, "  var HIDDEN_PREFIXES = [\"/campaign/\", \"/c/\", \"/card/\", \"/support/\", \"/blog/\", \"/p/\"];", "  var HIDDEN_PREFIXES = [\"/campaign/\", \"/c/\", \"/card/\", \"/support/\", \"/blog/\", \"/listing/\", \"/p/\"];"]],
  "market-no-stock": [[MARKET, "    body.stock = stock;", "    body.stock = undefined;"]],
  "market-no-pickup": [[MARKET, "    body.local_pickup = document.getElementById(\"fPickup\").checked;", "    body.local_pickup = false;"]],
  "market-card-posts": [[MARKET, "  window.location.href = \"/listing/\" + encodeURIComponent(id);\n}", "  await fetch(API_URL + \"/api/marketplace/listings/\" + id + \"/buy\", { method: \"POST\" });\n}"]],
  "garage-no-stock": [[GARAGE, "media: mediaForSave(), stock: stock })", "media: mediaForSave() })"]],
  "sql-address-granted": [[M211, "REVOKE ALL ON TABLE public.marketplace_buyer_addresses FROM PUBLIC, anon, authenticated;", "GRANT SELECT ON TABLE public.marketplace_buyer_addresses TO authenticated;"]],
  "route-no-ship-check": [[SERVER, "    if (!shipRead.ok) return res.status(shipRead.status).json({ error: shipRead.error, field: shipRead.field, reason: \"ship_to\" });\n", ""]],
  "route-block-unchecked": [[SERVER, "      if ((await SF.hiddenAmong(supabase, \"listing\", [listingId])).has(listingId) || await SF.blockedEitherWay(supabase, req.user.id, priced.seller_id)) {",
    "      if ((await SF.hiddenAmong(supabase, \"listing\", [listingId])).has(listingId)) {"]],
  "route-no-number": [[SERVER, "    return res.json({ balance: bought.balance, order_id: bought.order_id, order_number: bought.order_number });", "    return res.json({ balance: bought.balance, order_id: bought.order_id });"]],
  "route-save-always": [[SERVER, "    if (req.body && req.body.save_address === true && shipRead.ship) {", "    if (shipRead.ship) {"]],
  "route-no-503": [[SERVER, "      if (BUY.rpcMissing(error)) return res.status(503).json({ error: BUY.MESSAGES.unavailable, reason: \"buy_unavailable\" });\n", ""]],
  "no-buyer-notice": [[SERVER, "    await IB.notify(supabase, sendPushToUser, require(\"./lib/buyFlow\").buyerNotice(order, sellerName));\n", ""]],
  "seller-link-receipts": [[IB, "link: isUuid(o.id) ? \"/order.html?id=\" + o.id : \"/receipts.html\" };", "link: \"/receipts.html\" };"]],
  "lib-long-line1": [[LIB, "  [\"line1\",   \"ship_line1\",   120, true,  \"Street address\"],", "  [\"line1\",   \"ship_line1\",   500, true,  \"Street address\"],"]],
  "lib-digital-needs-address": [[LIB, "  if (!needed) return { ok: true, ship: null };\n", ""]],
  "lib-stock-negative": [[LIB, "  if (!Number.isInteger(n) || n < 0 || n > STOCK_MAX)", "  if (!Number.isInteger(n) || n > STOCK_MAX)"]],
  "view-anyone": [[LIB, "  if (!role) return null;\n", ""]],
  // NAMED (Nov 29 2026, CB3): BEFORE the CB2 literal step; AFTER orderView's step() for the buyer's unshipped order (lib/buyFlow.js)
  "view-shipped-done": [[LIB, "      : (buyer ? step(\"shipped\", \"Shipped\", null, \"future\") :", "      : (buyer ? step(\"shipped\", \"Shipped\", o.created_at, \"done\") :"]],
  "public-seller-id": [[SERVER, "      seller_id: listingViewer ? listing.seller_id : null,", "      seller_id: listing.seller_id,"]],
  "public-no-stock": [[SERVER, "    publicListing.stock = Number.isInteger(listing.stock) ? listing.stock : null;\n", ""]],
  "page-buy-to-market": [[LISTING, "        if (window.BFCheckout) window.BFCheckout.open(", "        if (false) window.BFCheckout.open("]],
  // NAMED (Nov 29 2026, CB2B, answer 6): BEFORE the desktop rule's room; AFTER the room is on phones only, so the phone rule's
  "page-two-rows": [[LISTING, "      .pay-ways{margin:8px 0 0;min-height:calc(3 * 42px + 2 * 8px)}", "      .pay-ways{margin:8px 0 0}"]],
  "checkout-no-save": [[CHECKOUT, "body.save_address = !!(box.querySelector(\"#bfco-keep\") || {}).checked;", "body.save_address = false;"]],
  "purchases-no-link": [[PURCHASES, "<a class=\"purchase-link\" href=\"/order.html?id=' + encodeURIComponent(p.id) + '\">", "<a class=\"purchase-link\">"]],
  "ship-address-member-only": [[RA, "\"get /api/marketplace/ship-address\", ", ""]]
};
const T = H.setup("checkBuyFlow.js", MUTATIONS, [SERVER, M211, M192, LIB, IB, RA, YD, BK, SC, LISTING, ORDER, PURCHASES, CHECKOUT, FEED, TABBAR, MARKET, GARAGE]);
const { FILES, check, finish, has, count, J } = T;

const BUYER = "11111111-1111-4111-8111-111111111111", SELLER = "22222222-2222-4222-8222-222222222222", STRANGER = "33333333-3333-4333-8333-333333333333";
const FREE_BUYER = "44444444-4444-4444-8444-444444444444", TEST_SELLER = "53e6b330-d31c-4958-a10b-516397e7b9c9", FREE_SELLER = "55555555-5555-4555-8555-555555555555";
const L_MUG = "c2000000-0000-4000-8000-000000000001", L_EBOOK = "c2000000-0000-4000-8000-000000000002", L_ZERO = "c2000000-0000-4000-8000-000000000003";
const L_ONE = "c2000000-0000-4000-8000-000000000004", L_FREE = "c2000000-0000-4000-8000-000000000005", L_TEST = "c2000000-0000-4000-8000-000000000006";
// NAMED (Nov 29 2026, CB2B): a service, a local pickup listing, a garage sale item (category, then category_slug only), a physical one
const L_SVC = "c2000000-0000-4000-8000-000000000007", L_PICK = "c2000000-0000-4000-8000-000000000008", L_GARAGE = "c2000000-0000-4000-8000-000000000009";
const L_GSLUG = "c2000000-0000-4000-8000-00000000000a", L_SHIP = "c2000000-0000-4000-8000-00000000000b";
const ADDR = { name: "Earth Rose", line1: "1234 Ocean View Blvd", line2: "", city: "San Diego", region: "CA", postal: "92101" };

(async function main() {
  const sql = FILES[M211] || "", srv = FILES[SERVER] || "";

  // ── A. migration 211 as text ──
  console.log("\nA. migration 211, paste-safe");
  check("A1. no \"<=\" or \">=\", no DO block, no BEGIN or COMMIT", !/<=|>=/.test(sql) && !/\bDO\s+\$\$/.test(sql) && !/^\s*(BEGIN|COMMIT)\s*;/mi.test(sql));
  /* NAMED (Nov 29 2026, CB2B): BEFORE parts 211a to 211h. AFTER the parts the owner applied (211a-211d, 211e-1, 211e-2), then the
     read-only checks the owner ran, kept as comments: every line from their heading on is a comment or blank, so nothing in
     the file runs a query or a DROP after 211e-2. */
  const PARTS = ["211a", "211b", "211c", "211d", "211e-1", "211e-2", "211f-1, 211f-2, 211f-3, 211g, 211h"];
  const parts = PARTS.map(p => sql.indexOf("-- ── " + p + " ── "));
  const readOnly = parts[6] > 0 ? sql.slice(parts[6]) : "";
  check("A2. parts 211a, 211b, 211c, 211d, 211e-1 and 211e-2 each once, in order, then the read-only checks as comments only",
    parts.every((x, i) => x > 0 && (i === 0 || x > parts[i - 1])) && PARTS.every(p => count(sql, "-- ── " + p + " ── ") === 1) &&
    count(sql, "-- ── 211e ── ") === 0 && readOnly.split("\n").every(l => !l.trim() || /^--/.test(l)) && /^--   SELECT count\(\*\) AS orders/m.test(readOnly), J(parts));
  check("A3. 211a: stock integer, null or not negative, the rule dropped and added in one ALTER TABLE",
    has(sql, "ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS stock integer;") &&
    has(sql, "  DROP CONSTRAINT IF EXISTS marketplace_listings_stock_check,\n  ADD CONSTRAINT marketplace_listings_stock_check CHECK (stock IS NULL OR NOT (stock < 0));"));
  check("A4. 211b: order_number from a sequence starting at 10001, every order numbered, unique, the sequence never granted to members",
    has(sql, "CREATE SEQUENCE IF NOT EXISTS public.marketplace_order_number_seq START WITH 10001 MINVALUE 10001;") &&
    has(sql, "ADD COLUMN IF NOT EXISTS order_number bigint NOT NULL DEFAULT nextval('public.marketplace_order_number_seq');") &&
    has(sql, "CREATE UNIQUE INDEX IF NOT EXISTS marketplace_orders_order_number_key ON public.marketplace_orders (order_number);") &&
    has(sql, "REVOKE ALL ON SEQUENCE public.marketplace_order_number_seq FROM PUBLIC, anon, authenticated;"));
  const BF = T.libRequire("./lib/buyFlow");
  const limitsSql = BF.SHIP_FIELDS.filter(f => f[0] !== "country").every(f => count(sql.slice(sql.indexOf("-- ── 211c ── "), sql.indexOf("-- ── 211d ── ")).replace(/ +/g, " "), "(" + f[1] + " IS NULL OR char_length(" + f[1] + ") BETWEEN 1 AND " + f[2] + ")") === 1);
  check("A5. 211c: the seven ship-to columns, nullable, with the server's limits (lib/buyFlow.js SHIP_FIELDS) and a two-letter country",
    ["ship_name", "ship_line1", "ship_line2", "ship_city", "ship_region", "ship_postal", "ship_country"].every(c => new RegExp("ADD COLUMN IF NOT EXISTS " + c + " +text[,;]\\n").test(sql)) &&
    limitsSql && has(sql, "AND (ship_country IS NULL OR ship_country ~ '^[A-Z]{2}$'));"));
  check("A6. 211d: one saved address per account, RLS on, nothing granted to PUBLIC, anon or authenticated",
    has(sql, "CREATE TABLE IF NOT EXISTS public.marketplace_buyer_addresses (\n  user_id      uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,") &&
    has(sql, "ALTER TABLE public.marketplace_buyer_addresses ENABLE ROW LEVEL SECURITY;") &&
    has(sql, "REVOKE ALL ON TABLE public.marketplace_buyer_addresses FROM PUBLIC, anon, authenticated;") && !/GRANT [^;]*marketplace_buyer_addresses/.test(sql));
  /* NAMED (Nov 29 2026, CB2B, the owner's answer 8): BEFORE 211e dropped the two-argument function. AFTER nothing in 211 drops it
     (it stays until the CB2 deploy is proven live; the cleanup is named only in a comment); EXECUTE as before. */
  check("A7. 211e-2: NO DROP outside a comment (the two-argument function stays until the deploy); EXECUTE revoked from PUBLIC, anon and authenticated, granted to service_role only",
    !/^\s*DROP FUNCTION/mi.test(sql) && has(sql, "--   DROP FUNCTION IF EXISTS public.bfc_buy_listing(uuid, uuid);\n") &&
    has(sql, "REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) FROM PUBLIC, anon, authenticated;") &&
    has(sql, "GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) TO service_role;") &&
    count(sql, "GRANT EXECUTE") === 1);
  check("A8. 211e-1: local_pickup boolean, not null, false by default; every garage sale listing set to pickup",
    has(sql, "ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS local_pickup boolean NOT NULL DEFAULT false;\n") &&
    has(sql, "UPDATE public.marketplace_listings SET local_pickup = true\n  WHERE (category = 'garage_sale' OR category_slug = 'garage_sale') AND local_pickup = false;\n") &&
    sql.indexOf("-- ── 211e-1 ── ") < sql.indexOf("ADD COLUMN IF NOT EXISTS local_pickup") && sql.indexOf("ADD COLUMN IF NOT EXISTS local_pickup") < sql.indexOf("-- ── 211e-2 ── "));

  // ── B. 211e is 192 with only the documented changes ──
  console.log("\nB. 211e is 192 with only the documented changes");
  const fnOf = (t) => { const a = t.indexOf("CREATE OR REPLACE FUNCTION public.bfc_buy_listing("); if (a < 0) return null; const e = t.indexOf("$function$;", t.indexOf("$function$", a) + 10); return e < 0 ? null : t.slice(a, e + 11); };
  const f211 = fnOf(sql), f192 = fnOf(FILES[M192] || "");
  const BACK = [
    ["(p_buyer uuid, p_listing_id uuid,\n  p_ship_name text, p_ship_line1 text, p_ship_line2 text, p_ship_city text, p_ship_region text, p_ship_postal text, p_ship_country text)\n RETURNS TABLE (balance integer, order_id uuid, order_number bigint)",
      "(p_buyer uuid, p_listing_id uuid)\n RETURNS integer"],
    ["  v_stock integer;\n  v_kind text;\n  v_pickup boolean;\n  v_category text;\n  v_category_slug text;\n", ""],   // NAMED (Nov 29 2026, CB2B): + the four fields of the address rule
    ["  v_order_id uuid;\n  v_order_number bigint;\n  v_ship boolean;\n", ""],
    ["  select l.seller_id, l.price_bfc, l.status, l.title, l.is_digital, l.digital_file_path, l.digital_file_name, l.stock,\n         l.listing_kind, l.local_pickup, l.category, l.category_slug\n    into v_seller, v_price, v_status, v_title, v_is_digital, v_file_path, v_file_name, v_stock,\n         v_kind, v_pickup, v_category, v_category_slug\n    from marketplace_listings l\n    where l.id = p_listing_id",
      "  select seller_id, price_bfc, status, title, is_digital, digital_file_path, digital_file_name\n    into v_seller, v_price, v_status, v_title, v_is_digital, v_file_path, v_file_name\n    from marketplace_listings\n    where id = p_listing_id"],
    ["  if v_stock is not null and not (v_stock > 0) then\n    raise exception 'listing sold out';\n  end if;\n\n", ""],
    ["  v_ship := coalesce(v_is_digital, false) = false\n        and coalesce(v_kind, 'product') <> 'service'\n        and coalesce(v_pickup, false) = false\n        and coalesce(v_category, '') <> 'garage_sale'\n        and coalesce(v_category_slug, '') <> 'garage_sale';\n  if v_ship and (coalesce(btrim(p_ship_name), '') = '' or coalesce(btrim(p_ship_line1), '') = '' or coalesce(btrim(p_ship_city), '') = ''\n                 or coalesce(btrim(p_ship_region), '') = '' or coalesce(btrim(p_ship_postal), '') = '') then\n    raise exception 'ship to address required';\n  end if;\n\n", ""],
    ["  if v_stock is not null then\n    update marketplace_listings\n      set stock = v_stock - 1,\n          status = case when v_stock - 1 = 0 then 'sold' else status end,\n          updated_at = now()\n      where id = p_listing_id;\n  elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' then",
      "  if coalesce(v_is_digital, false) = false then"],
    ["                                  is_digital, digital_file_path, digital_file_name,\n                                  ship_name, ship_line1, ship_line2, ship_city, ship_region, ship_postal, ship_country)",
      "                                  is_digital, digital_file_path, digital_file_name)"],
    ["          coalesce(v_is_digital, false), v_file_path, v_file_name,\n          case when v_ship then nullif(btrim(p_ship_name), '') end,\n          case when v_ship then nullif(btrim(p_ship_line1), '') end,\n          case when v_ship then nullif(btrim(p_ship_line2), '') end,\n          case when v_ship then nullif(btrim(p_ship_city), '') end,\n          case when v_ship then nullif(btrim(p_ship_region), '') end,\n          case when v_ship then nullif(btrim(p_ship_postal), '') end,\n          case when v_ship then nullif(upper(btrim(p_ship_country)), '') end)\n  returning marketplace_orders.id, marketplace_orders.order_number into v_order_id, v_order_number;",
      "          coalesce(v_is_digital, false), v_file_path, v_file_name);"],
    ["  balance := v_new_balance;\n  order_id := v_order_id;\n  order_number := v_order_number;\n  return next;", "  return v_new_balance;"]
  ];
  let back = f211 || "", backOk = !!f211 && !!f192;
  const missing = [];
  BACK.forEach(([a, b], i) => { if (count(back, a) !== 1) { backOk = false; missing.push(i); } else back = back.split(a).join(b); });
  check("B1. each of the ten documented changes is in 211e exactly once", backOk && !missing.length, "missing: " + J(missing));
  check("B2. putting each change back gives 192's function byte for byte (the checks, their order and words, SECURITY DEFINER, search_path, the bfc_transfer call and its description)",
    backOk && back === f192, back && f192 ? (() => { let i = 0; while (i < back.length && back[i] === f192[i]) i++; return "first difference at " + i + ": " + J(back.slice(i, i + 80)) + " vs " + J(f192.slice(i, i + 80)); })() : "a function is missing");

  // ── C. the model takes its steps in 211e's order ──
  console.log("\nC. the model follows 211e");
  const STEPS = [
    "    raise exception 'listing not found';",
    "  if v_status <> 'active' then\n    raise exception 'listing not available';",
    "  if v_stock is not null and not (v_stock > 0) then\n    raise exception 'listing sold out';",
    "    raise exception 'cannot buy your own listing';",
    "    where (blocker_id = p_buyer and blocked_id = v_seller)\n       or (blocker_id = v_seller and blocked_id = p_buyer)\n  ) then\n    raise exception 'listing not available';",
    "    raise exception 'ship to address required';",
    "  v_new_balance := bfc_transfer(\n    p_buyer,\n    v_seller,\n    v_price,",
    "      set stock = v_stock - 1,\n          status = case when v_stock - 1 = 0 then 'sold' else status end,",
    "  elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' then\n    update marketplace_listings\n      set status = 'sold', updated_at = now()",
    "  returning marketplace_orders.id, marketplace_orders.order_number into v_order_id, v_order_number;",
    "  balance := v_new_balance;\n  order_id := v_order_id;\n  order_number := v_order_number;\n  return next;"
  ];
  const at = STEPS.map(x => (f211 || "").indexOf(x));
  check("C1. the model's eleven steps are each in 211e once, in the same order", at.every((x, i) => x >= 0 && count(f211, STEPS[i]) === 1 && (i === 0 || x > at[i - 1])), J(at));

  const db = { listings: {}, balances: {}, members: new Set([BUYER, SELLER, STRANGER]), tests: new Set([TEST_SELLER]), blocks: [], orders: [], seq: 10001, rpcCalls: 0,
    notices: [], pushes: [], saved: {}, rpcMissing: false };
  function blank(v) { return !v || !String(v).trim(); }
  function nullif(v) { const t = v == null ? "" : String(v).trim(); return t || null; }
  // 211e, step by step (C1 holds the order); bfc_transfer is 209d: the parties check (209c), then the balance
  function model211(a) {
    db.rpcCalls++;
    const L = db.listings[a.p_listing_id];
    if (!L) throw new Error("listing not found");
    if (L.status !== "active") throw new Error("listing not available");
    if (L.stock !== null && L.stock !== undefined && !(L.stock > 0)) throw new Error("listing sold out");
    if (a.p_buyer === L.seller_id) throw new Error("cannot buy your own listing");
    if (db.blocks.some(([x, y]) => (x === a.p_buyer && y === L.seller_id) || (x === L.seller_id && y === a.p_buyer))) throw new Error("listing not available");
    // NAMED (Nov 29 2026, CB2B): 211e-2's address rule (BEFORE: every item not digital)
    const ship = L.is_digital !== true && (L.listing_kind || "product") !== "service" && L.local_pickup !== true && L.category !== "garage_sale" && L.category_slug !== "garage_sale";
    if (ship && (blank(a.p_ship_name) || blank(a.p_ship_line1) || blank(a.p_ship_city) || blank(a.p_ship_region) || blank(a.p_ship_postal))) throw new Error("ship to address required");
    if (db.tests.has(L.seller_id)) throw new Error("recipient_test_account: test accounts cannot receive BizCash");
    if (!db.members.has(a.p_buyer)) throw new Error("sender_not_member: sending BizCash is for members");
    if (!db.members.has(L.seller_id)) throw new Error("recipient_not_member: this account is a free account, and free accounts cannot receive BizCash");
    if ((db.balances[a.p_buyer] || 0) < L.price_bfc) throw new Error("insufficient balance");
    db.balances[a.p_buyer] -= L.price_bfc; db.balances[L.seller_id] = (db.balances[L.seller_id] || 0) + L.price_bfc;
    if (L.stock !== null && L.stock !== undefined) { L.stock = L.stock - 1; if (L.stock === 0) L.status = "sold"; }
    else if (L.is_digital !== true && (L.listing_kind || "product") !== "service") L.status = "sold";   // NAMED (Nov 29 2026, CB2B): a service stays on sale
    const o = { id: "d2000000-0000-4000-8000-" + String(100000000000 + db.orders.length + 1), listing_id: a.p_listing_id, buyer_id: a.p_buyer, seller_id: L.seller_id,
      amount_bfc: L.price_bfc, listing_title: L.title, status: "completed", is_digital: L.is_digital === true, order_number: db.seq++, created_at: "2026-11-28T18:00:00.000Z",
      ship_name: ship ? nullif(a.p_ship_name) : null, ship_line1: ship ? nullif(a.p_ship_line1) : null, ship_line2: ship ? nullif(a.p_ship_line2) : null,
      ship_city: ship ? nullif(a.p_ship_city) : null, ship_region: ship ? nullif(a.p_ship_region) : null, ship_postal: ship ? nullif(a.p_ship_postal) : null,
      ship_country: ship && nullif(a.p_ship_country) ? nullif(a.p_ship_country).toUpperCase() : null };
    db.orders.push(o);
    return [{ balance: db.balances[a.p_buyer], order_id: o.id, order_number: o.order_number }];
  }
  // the order's .or("buyer_id.eq.X,seller_id.eq.Y") as the database reads it
  function orOk(q, row) {
    const f = q.filters.find(x => x[0] === "or" && /buyer_id\.eq\./.test(String(x[1])));
    if (!f) return true;
    return String(f[1]).split(",").some(p => { const m = /^(\w+)\.eq\.(.+)$/.exec(p); return m && row[m[1]] === m[2]; });
  }
  const fake = H.fakeDb((table, q) => {
    const eq = (c) => H.filterVal(q, "eq", c);
    if (table === "marketplace_listings" && q.op === "select") {
      const L = db.listings[eq("id")] || null;
      if (!L) return { data: null, error: null };
      if (eq("status") && L.status !== eq("status")) return { data: null, error: null };
      return { data: Object.assign({}, L), error: null };
    }
    if (table === "moderation_queue") return { data: [], error: null };
    if (table === "member_blocks") return { data: db.blocks.map(([x, y]) => ({ blocker_id: x, blocked_id: y })).filter(r => String(H.filterVal(q, "or") || "").indexOf(r.blocker_id) !== -1 && String(H.filterVal(q, "or") || "").indexOf(r.blocked_id) !== -1), error: null };
    if (table === "users") return { data: { id: eq("id"), email_verified_at: "2026-10-01T00:00:00.000Z", email: "" }, error: null };
    if (table === "marketplace_orders" && q.op === "select") {
      const rows = db.orders.filter(o => (!eq("id") || o.id === eq("id")) && (!eq("buyer_id") || o.buyer_id === eq("buyer_id")) && (!eq("listing_id") || o.listing_id === eq("listing_id")) && orOk(q, o));
      return q.terminal === "maybeSingle" ? { data: rows[0] || null, error: null } : { data: rows, error: null };
    }
    if (table === "notifications" && q.op === "insert") { db.notices.push(q.payload); return { data: null, error: null }; }
    if (table === "inbound_items") return { data: { id: "e2000000-0000-4000-8000-000000000001" }, error: null };
    if (table === "bf_profiles") {
      const P = { [SELLER]: { user_id: SELLER, display_name: "Maya Clay", username: "mayaclay", place_city: "Portland", place_region: "OR" },
        [BUYER]: { user_id: BUYER, display_name: "Earth Rose", username: "earthrose", place_city: null, place_region: null } };
      if (q.terminal === "maybeSingle") return { data: P[eq("user_id")] || null, error: null };
      const ids = (q.filters.find(x => x[0] === "in") || [null, null, []])[2];
      return { data: ids.map(i => P[i]).filter(Boolean), error: null };
    }
    if (table === "marketplace_buyer_addresses") {
      if (q.op === "upsert") { db.saved[q.payload.user_id] = { row: q.payload, opts: q.opts }; return { data: null, error: null }; }
      const s = db.saved[eq("user_id")]; return { data: s ? s.row : null, error: null };
    }
    return { data: null, error: null };
  });
  fake.client.rpc = async (name, args) => {
    if (name !== "bfc_buy_listing") return { data: null, error: { message: "unexpected rpc " + name } };
    if (db.rpcMissing) return { data: null, error: { code: "PGRST202", message: "Could not find the function public.bfc_buy_listing(p_buyer, p_listing_id, p_ship_city, ...) in the schema cache" } };
    try { return { data: model211(args), error: null }; } catch (e) { return { data: null, error: { message: e.message } }; }
  };
  const settle = () => new Promise(r => setTimeout(r, 20));
  const stubs = {
    supabase: fake.client, nowIso: () => "2026-11-28T18:00:00.000Z",
    bfcReceiverIsTest: async (id) => db.tests.has(id), ownerIsMember: async (id) => db.members.has(id),
    sendPushToUser: async (userId, p) => { db.pushes.push({ userId, p }); },
    ownerPagePublic: async () => true, verifiedReasonOf: async () => "member", viewerIdFrom: async (req) => (req && req.user && req.user.id) || null
  };
  const buy = H.route(srv, "post", "/api/marketplace/listings/:id/buy", stubs, T.libRequire);
  const orderGet = H.route(srv, "get", "/api/marketplace/orders/:id", stubs, T.libRequire);
  const pub = H.route(srv, "get", "/api/marketplace/listings/:id", stubs, T.libRequire);
  const shipGet = H.route(srv, "get", "/api/marketplace/ship-address", stubs, T.libRequire);
  check("C2. the four routes are in server.js and run in the vm", !!buy && !!orderGet && !!pub && !!shipGet);
  /* NAMED (Nov 29 2026, CB2B): lib/buyFlow.js needsAddress is 211e-2's v_ship (as the model writes it, C1 and B2 holding the
     model to 211e-2) over every combination of the five fields, including missing and null ones. */
  {
    const BFn = T.libRequire("./lib/buyFlow"); let bad = [];
    const sqlShip = (l) => (l.is_digital == null ? false : l.is_digital) === false && (l.listing_kind == null ? "product" : l.listing_kind) !== "service" &&
      (l.local_pickup == null ? false : l.local_pickup) === false && (l.category == null ? "" : l.category) !== "garage_sale" && (l.category_slug == null ? "" : l.category_slug) !== "garage_sale";
    for (const d of [undefined, null, true, false]) for (const k of [undefined, null, "product", "service"]) for (const p of [undefined, null, true, false])
      for (const c of [undefined, null, "home", "garage_sale"]) for (const g of [undefined, null, "home", "garage_sale"]) {
        const l = { is_digital: d, listing_kind: k, local_pickup: p, category: c, category_slug: g };
        if (BFn.needsAddress(l) !== sqlShip(l)) bad.push(l);
      }
    check("C3. needsAddress (lib/buyFlow.js) gives 211e-2's answer for all 1024 combinations of digital, kind, pickup, category and slug",
      typeof BFn.needsAddress === "function" && !bad.length, J(bad.slice(0, 3)));
  }
  if (!buy || !orderGet || !pub || !shipGet) return finish();
  const as = (id) => ({ id, email_verified_at: "2026-10-01T10:00:00.000Z" });
  const doBuy = async (who, lid, body) => { const r = await buy({ user: as(who), params: { id: lid }, body: body || {} }); await settle(); return r; };

  db.listings[L_MUG] = { id: L_MUG, seller_id: SELLER, title: "Hand-thrown ceramic mug", price_bfc: 120, status: "active", is_digital: false, stock: 3, media: [] };
  db.listings[L_EBOOK] = { id: L_EBOOK, seller_id: SELLER, title: "Glaze recipes (PDF)", price_bfc: 30, status: "active", is_digital: true, stock: null, media: [] };
  db.listings[L_ZERO] = { id: L_ZERO, seller_id: SELLER, title: "Planter", price_bfc: 50, status: "active", is_digital: false, stock: 0, media: [] };
  db.listings[L_ONE] = { id: L_ONE, seller_id: SELLER, title: "One-off vase", price_bfc: 80, status: "active", is_digital: false, stock: null, media: [] };
  db.listings[L_FREE] = { id: L_FREE, seller_id: FREE_SELLER, title: "Free seller's bowl", price_bfc: 40, status: "active", is_digital: false, stock: null, media: [] };
  db.listings[L_TEST] = { id: L_TEST, seller_id: TEST_SELLER, title: "Test seller's cup", price_bfc: 40, status: "active", is_digital: false, stock: null, media: [] };
  db.balances[BUYER] = 1000; db.balances[FREE_BUYER] = 500;

  // ── D. the buy route ──
  console.log("\nD. the buy route over the model");
  let r = await doBuy(BUYER, L_MUG, { ship_to: ADDR, save_address: true });
  check("D1. stock 3: the purchase goes through, answering { balance, order_id, order_number }", r.status === 200 && r.body && r.body.balance === 880 &&
    typeof r.body.order_id === "string" && r.body.order_number === 10001 && J(Object.keys(r.body).sort()) === J(["balance", "order_id", "order_number"]), J(r));
  check("D2. ...then 2 left, still on sale, and 120 BFC moved to the seller", db.listings[L_MUG].stock === 2 && db.listings[L_MUG].status === "active" && db.balances[SELLER] === 120, J(db.listings[L_MUG]));
  const o1 = db.orders[0];
  check("D3. the order carries its number and its own copy of the ship-to (empty Apartment as null)", !!o1 && o1.order_number === 10001 && o1.ship_name === "Earth Rose" &&
    o1.ship_line1 === "1234 Ocean View Blvd" && o1.ship_line2 === null && o1.ship_city === "San Diego" && o1.ship_region === "CA" && o1.ship_postal === "92101", J(o1));
  const bn = db.notices.find(n => n.user_id === BUYER), sn = db.notices.find(n => n.user_id === SELLER);
  check("D4. the buyer's notice: \"Your order is in\", type order, the order named, linking to the order page", !!bn && bn.title === "Your order is in" && bn.type === "order" &&
    bn.object_type === "order" && bn.object_id === o1.id && bn.link === "/order.html?id=" + o1.id && /Order BF-10001\./.test(bn.message) && /Maya Clay has been told\./.test(bn.message), J(bn));
  check("D5. ...and pushed to the buyer with the same link", db.pushes.some(p => p.userId === BUYER && p.p.title === "Your order is in" && p.p.url === "/order.html?id=" + o1.id), J(db.pushes));
  check("D6. the seller's sale notice links to the order page", !!sn && sn.title === "You made a sale" && sn.link === "/order.html?id=" + o1.id, J(sn));
  check("D7. \"Save this address for next time\": the buyer's one saved address, upserted on user_id", !!db.saved[BUYER] && db.saved[BUYER].opts && db.saved[BUYER].opts.onConflict === "user_id" &&
    db.saved[BUYER].row.ship_line1 === "1234 Ocean View Blvd" && db.saved[BUYER].row.updated_at === "2026-11-28T18:00:00.000Z", J(db.saved[BUYER]));
  r = await doBuy(BUYER, L_MUG, { ship_to: ADDR });
  const r3 = await doBuy(BUYER, L_MUG, { ship_to: ADDR });
  check("D8. two more: 1 left, then 0 and the listing sold; the order numbers count up", r.status === 200 && r3.status === 200 && r.body.order_number === 10002 && r3.body.order_number === 10003 &&
    db.listings[L_MUG].stock === 0 && db.listings[L_MUG].status === "sold", J([r.body, r3.body, db.listings[L_MUG]]));
  r = await doBuy(BUYER, L_MUG, { ship_to: ADDR });
  check("D9. a fourth is refused (sold), nothing moved", r.status === 400 && r.body.error === "listing not available" && db.orders.length === 3 && db.balances[BUYER] === 640, J(r));
  r = await doBuy(BUYER, L_ZERO, { ship_to: ADDR });
  check("D10. stock 0 while active is refused: 409 sold_out, \"sold out\", nothing moved", r.status === 409 && r.body.reason === "sold_out" && /sold out/.test(r.body.error) && db.orders.length === 3 && db.balances[BUYER] === 640, J(r));
  check("D11. a second purchase without \"Save this address\" leaves the saved one alone (one upsert in all)", fake.log.filter(q => q.table === "marketplace_buyer_addresses" && q.op === "upsert").length === 1);

  let calls = db.rpcCalls;
  r = await doBuy(BUYER, L_ONE, {});
  check("D12. a physical item with no address: 400, the name asked for, the database never asked", r.status === 400 && r.body.reason === "ship_to" && r.body.field === "ship_to.name" && db.rpcCalls === calls, J(r));
  r = await doBuy(BUYER, L_ONE, { ship_to: Object.assign({}, ADDR, { postal: "  " }) });
  check("D13. ...a blank ZIP the same (spaces are not a ZIP)", r.status === 400 && r.body.field === "ship_to.postal" && db.rpcCalls === calls, J(r));
  r = await doBuy(BUYER, L_ONE, { ship_to: Object.assign({}, ADDR, { line1: "x".repeat(121) }) });
  check("D14. a street of 121 characters: 400 \"Street address is too long\", the database never asked", r.status === 400 && r.body.field === "ship_to.line1" && /^Street address is too long/.test(r.body.error) && db.rpcCalls === calls, J(r));
  r = await doBuy(BUYER, L_ONE, { ship_to: Object.assign({}, ADDR, { country: "USA" }) });
  check("D15. a country that is not two letters is refused", r.status === 400 && r.body.field === "ship_to.country" && db.rpcCalls === calls, J(r));
  r = await doBuy(BUYER, L_ONE, { ship_to: Object.assign({}, ADDR, { line1: "y".repeat(120), country: "us" }) });
  const oOne = db.orders[db.orders.length - 1];
  check("D16. exactly 120 goes through; no stock: the physical listing is sold after one sale (as before 211); the country upper-cased",
    r.status === 200 && db.listings[L_ONE].status === "sold" && db.listings[L_ONE].stock === null && oOne.ship_line1 === "y".repeat(120) && oOne.ship_country === "US", J([r, db.listings[L_ONE]]));
  r = await doBuy(BUYER, L_EBOOK, {});
  const oE = db.orders[db.orders.length - 1];
  check("D17. a digital item needs no address; it stays on sale; the order stores no address", r.status === 200 && db.listings[L_EBOOK].status === "active" && oE.is_digital === true &&
    [oE.ship_name, oE.ship_line1, oE.ship_city, oE.ship_postal].every(v => v === null), J([r, oE]));
  r = await doBuy(BUYER, L_EBOOK, { ship_to: ADDR, save_address: true });
  const oE2 = db.orders[db.orders.length - 1];
  check("D18. ...an address sent with a digital purchase is neither stored on the order nor saved", r.status === 200 && oE2.ship_name === null && fake.log.filter(q => q.table === "marketplace_buyer_addresses" && q.op === "upsert").length === 1, J(oE2));

  calls = db.rpcCalls; const ordersBefore = db.orders.length;
  r = await doBuy(FREE_BUYER, L_EBOOK, {});
  check("D19. a free buyer: refused 402 sender_not_member, nothing charged (209's parties check through bfc_transfer)", r.status === 402 && r.body.reason === "sender_not_member" &&
    /Nothing was charged\.$/.test(r.body.error) && db.orders.length === ordersBefore && db.balances[FREE_BUYER] === 500, J(r));
  const raM = T.libRequire("./lib/routeAccess");
  check("D20. ...and the route itself is members only (lib/routeAccess.js M: requireActiveSubscription in front)", raM.groupOf("post /api/marketplace/listings/:id/buy") === "M");
  r = await doBuy(BUYER, L_FREE, { ship_to: ADDR });
  check("D21. a free seller: refused 409 before the database is asked", r.status === 409 && db.rpcCalls === calls + 1 && db.orders.length === ordersBefore, J(r));
  r = await doBuy(BUYER, L_TEST, { ship_to: ADDR });
  check("D22. a test-account seller: refused 409 recipient_test_account before the database is asked", r.status === 409 && db.rpcCalls === calls + 1 && db.orders.length === ordersBefore && /test/i.test(J(r.body)), J(r));
  db.blocks.push([SELLER, BUYER]);
  r = await doBuy(BUYER, L_EBOOK, {});
  check("D23. a blocked pair (the seller blocked the buyer): 404 not_available, the database never asked, nothing moved", r.status === 404 && r.body.reason === "not_available" &&
    db.rpcCalls === calls + 1 && db.orders.length === ordersBefore, J(r));
  db.blocks.length = 0;
  db.rpcMissing = true;
  r = await doBuy(BUYER, L_EBOOK, {});
  check("D24. 211 not applied (no nine-argument function): 503 buy_unavailable, nothing charged", r.status === 503 && r.body.reason === "buy_unavailable" && /Nothing was charged/.test(r.body.error), J(r));
  db.rpcMissing = false;
  r = await doBuy(BUYER, L_MUG, { ship_to: ADDR });
  check("D25. the database's own words for a sold listing still reach the buyer (unchanged refusals)", r.status === 400 && r.body.error === "listing not available", J(r));

  /* NAMED (Nov 29 2026, CB2B, the owner's answer 1; 211e-2): a service, a local pickup item and a garage sale item are bought with
     no address and store none; a physical product with none is still refused; with no stock limit a service stays on sale. */
  db.listings[L_SVC] = { id: L_SVC, seller_id: SELLER, title: "Glaze consult (1 hour)", price_bfc: 25, status: "active", is_digital: false, listing_kind: "service", local_pickup: false, category: "services", category_slug: "services", stock: null, media: [] };
  db.listings[L_PICK] = { id: L_PICK, seller_id: SELLER, title: "Kiln shelf", price_bfc: 20, status: "active", is_digital: false, listing_kind: "product", local_pickup: true, category: "home", category_slug: "home", stock: 2, media: [] };
  db.listings[L_GARAGE] = { id: L_GARAGE, seller_id: SELLER, title: "Old pottery wheel", price_bfc: 15, status: "active", is_digital: false, listing_kind: "product", local_pickup: false, category: "garage_sale", category_slug: null, stock: null, media: [] };
  db.listings[L_GSLUG] = { id: L_GSLUG, seller_id: SELLER, title: "Box of tools", price_bfc: 10, status: "active", is_digital: false, listing_kind: "product", local_pickup: false, category: "other", category_slug: "garage_sale", stock: null, media: [] };
  db.listings[L_SHIP] = { id: L_SHIP, seller_id: SELLER, title: "Serving bowl", price_bfc: 35, status: "active", is_digital: false, listing_kind: "product", local_pickup: false, category: "home", category_slug: "home", stock: 5, media: [] };
  const noAddr = (o) => !!o && [o.ship_name, o.ship_line1, o.ship_line2, o.ship_city, o.ship_region, o.ship_postal, o.ship_country].every(v => v === null);
  let bal = db.balances[BUYER];
  r = await doBuy(BUYER, L_SVC, {});
  const oS = db.orders[db.orders.length - 1];
  check("D26. a service: bought with no address, the order stores none, 25 BFC moved", r.status === 200 && oS.listing_id === L_SVC && noAddr(oS) && db.balances[BUYER] === bal - 25, J([r, oS]));
  check("D27. ...with no stock limit the service stays on sale (211e-2: only a physical product is marked sold)", db.listings[L_SVC].status === "active" && db.listings[L_SVC].stock === null, J(db.listings[L_SVC]));
  r = await doBuy(BUYER, L_SVC, { ship_to: ADDR, save_address: true });
  check("D28. ...an address sent with a service is not stored on the order", r.status === 200 && noAddr(db.orders[db.orders.length - 1]), J(r));
  r = await doBuy(BUYER, L_PICK, {});
  const oP = db.orders[db.orders.length - 1];
  check("D29. a local pickup listing: bought with no address, none stored, stock 2 to 1", r.status === 200 && oP.listing_id === L_PICK && noAddr(oP) && db.listings[L_PICK].stock === 1, J([r, oP]));
  r = await doBuy(BUYER, L_GARAGE, {});
  const oG = db.orders[db.orders.length - 1];
  check("D30. a garage sale item (category garage_sale): bought with no address, none stored, sold after one (a physical item with no stock)",
    r.status === 200 && oG.listing_id === L_GARAGE && noAddr(oG) && db.listings[L_GARAGE].status === "sold", J([r, oG]));
  r = await doBuy(BUYER, L_GSLUG, {});
  check("D31. ...and by category_slug garage_sale alone the same", r.status === 200 && noAddr(db.orders[db.orders.length - 1]), J(r));
  calls = db.rpcCalls; const ordersShip = db.orders.length; bal = db.balances[BUYER];
  r = await doBuy(BUYER, L_SHIP, {});
  check("D32. a physical product that ships, with no address: 400 ship_to, the database never asked, nothing moved", r.status === 400 && r.body.reason === "ship_to" &&
    db.rpcCalls === calls && db.orders.length === ordersShip && db.balances[BUYER] === bal && db.listings[L_SHIP].stock === 5, J(r));

  // ── E. the other routes ──
  console.log("\nE. the order, the public listing, the saved address, stock");
  const og = async (who, id) => orderGet({ user: as(who), params: { id } });
  r = await og(BUYER, o1.id);
  const v = r.body && r.body.view;
  check("E1. the buyer: the order as before (receipts.html reads it) and the view: role buyer, BF-10001, the item, the seller's name",
    r.status === 200 && r.body.order && r.body.order.id === o1.id && !!v && v.role === "buyer" && v.number === "BF-10001" && v.title === "Hand-thrown ceramic mug" && v.amount_bfc === 120 &&
    v.other.name === "Maya Clay" && v.other.id === SELLER, J(r.body && r.body.view));
  /* NAMED (Nov 29 2026, CB3): BEFORE { step, label, at, done } per step. AFTER + state (done, current or future) and note; the
     buyer's order that has not shipped is the same three steps, Shipped and Delivered future (checkOrderFlow J draws the rest). */
  check("E2. the timeline: Paid with its date, then Shipped and Delivered not yet", !!v && J(v.timeline) === J([{ step: "paid", label: "Paid", at: "2026-11-28T18:00:00.000Z", done: true, state: "done", note: null },
    { step: "shipped", label: "Shipped", at: null, done: false, state: "future", note: null }, { step: "delivered", label: "Delivered", at: null, done: false, state: "future", note: null }]), J(v && v.timeline));
  check("E3. the ship-to as one line, as the board shows it", !!v && v.ship_to === "Earth Rose, 1234 Ocean View Blvd, San Diego, CA 92101", v && v.ship_to);
  r = await og(SELLER, o1.id);
  check("E4. the seller: role seller, the buyer named", r.status === 200 && r.body.view.role === "seller" && r.body.view.other.name === "Earth Rose", J(r.body && r.body.view));
  r = await og(STRANGER, o1.id);
  check("E5. anyone else: 404, no view", r.status === 404 && !(r.body && r.body.view), J(r));
  r = await og(BUYER, oE.id);
  // NAMED (Nov 29 2026, CB3): BEFORE "Paid only" (one step). AFTER Paid, then Download (the CB3Pickup board's digital order)
  check("E6. a digital order: Paid, then Download; no ship-to", r.status === 200 && r.body.view.is_digital === true && r.body.view.timeline.length === 2 && r.body.view.timeline[1].step === "download" && r.body.view.ship_to === null, J(r.body && r.body.view));
  check("E7. orderView refuses a viewer who is neither side", BF.orderView(o1, STRANGER, {}) === null && BF.orderView(o1, null, {}) === null);

  db.listings[L_EBOOK].media = [{ url: "https://cdn.example/p1.jpg", type: "image/jpeg", name: "p1" }, { url: "http://insecure/p2.jpg", type: "image/jpeg" }, { url: "https://cdn.example/v.mp4", type: "video/mp4", name: "v", extra: "x" }];
  db.listings[L_EBOOK].stock = 7; db.listings[L_EBOOK].digital_file_path = "seller/secret.pdf";
  r = await pub({ user: null, params: { id: L_EBOOK } });
  check("E8. the public listing read: stock, the seller's city (\"Portland, OR\"), the media list (https only; url, type and name)", r.status === 200 && r.body.listing.stock === 7 &&
    r.body.seller_place === "Portland, OR" && J(r.body.listing.media) === J([{ url: "https://cdn.example/p1.jpg", type: "image/jpeg", name: "p1" }, { url: "https://cdn.example/v.mp4", type: "video/mp4", name: "v" }]), J(r.body));
  check("E9. ...signed out: no seller id, and nothing the page does not need (no file path, no seller_id inside the listing)", r.body.seller_id === null && r.body.listing.seller_id === undefined &&
    r.body.listing.digital_file_path === undefined && r.body.is_own === false, J(r.body));
  r = await pub({ user: as(BUYER), params: { id: L_EBOOK } });
  check("E10. ...signed in: the seller's id (Ask and Buy name the seller), not the viewer's own", r.body.seller_id === SELLER && r.body.is_own === false, J(r.body));
  r = await pub({ user: as(SELLER), params: { id: L_EBOOK } });
  check("E11. ...the seller's own listing says so", r.body.is_own === true);
  r = await shipGet({ user: as(BUYER) });
  check("E12. the saved address read: the buyer's own, as the checkout fills it", r.status === 200 && J(r.body.address) === J({ name: "Earth Rose", line1: "1234 Ocean View Blvd", line2: "", city: "San Diego", region: "CA", postal: "92101", country: "" }), J(r.body));
  r = await shipGet({ user: as(STRANGER) });
  check("E13. ...none saved: null", r.status === 200 && r.body.address === null, J(r.body));
  const st = (b) => BF.readStock(b);
  check("E14. stock on create and edit: absent leaves it, null or empty is no limit, \"3\" and 0 are kept, -1, 2.5, 10000 and \"x\" refused",
    st({}).value === undefined && st({ stock: null }).value === null && st({ stock: "" }).value === null && st({ stock: "3" }).value === 3 && st({ stock: 0 }).value === 0 &&
    [-1, 2.5, 10000, "x"].every(x => st({ stock: x }).ok === false));
  check("E15. the create and edit routes read stock through readStock and are members only", count(srv, "require(\"./lib/buyFlow\").readStock(req.body);") === 2 &&
    raM.groupOf("post /api/marketplace/listings") === "M" && raM.groupOf("put /api/marketplace/listings/:id") === "M" &&
    has(srv, "if (editStock.value !== undefined) updates.stock = editStock.value;") && has(srv, "createStock.value === undefined || createStock.value === null ? {} : { stock: createStock.value }"));
  // NAMED (Nov 29 2026, CB2B)
  r = await pub({ user: null, params: { id: L_PICK } });
  const rS = await pub({ user: null, params: { id: L_SVC } }), rE = await pub({ user: null, params: { id: L_EBOOK } });
  check("E16. the public listing read answers local_pickup and listing_kind (a pickup product, a service, and an old row with neither: false and product)",
    r.status === 200 && r.body.listing.local_pickup === true && r.body.listing.listing_kind === "product" && rS.body.listing.listing_kind === "service" && rS.body.listing.local_pickup === false &&
    rE.body.listing.local_pickup === false && rE.body.listing.listing_kind === "product", J([r.body.listing, rS.body.listing, rE.body.listing]));
  const pk = (b, c) => BF.readPickup(b, c);
  check("E17. local_pickup on create and edit: absent leaves it, true and false are kept, anything else refused; a garage sale listing is always pickup",
    pk({}, "home").value === undefined && pk({ local_pickup: true }, "home").value === true && pk({ local_pickup: false }, "home").value === false &&
    ["yes", 1, null].every(x => pk({ local_pickup: x }, "home").ok === false && pk({ local_pickup: x }, "home").field === "local_pickup") &&
    pk({}, "garage_sale").value === true && pk({ local_pickup: false }, "garage_sale").value === true);
  check("E18. the create and edit routes read local_pickup through readPickup; create stores it; edit sets it and keeps a garage sale listing pickup; stock and pickup are edits, not a pause",
    count(srv, "require(\"./lib/buyFlow\").readPickup(req.body, ") === 2 && has(srv, "local_pickup: createPickup.value === true,") &&
    has(srv, "if (editPickup.value !== undefined) updates.local_pickup = editPickup.value;") &&
    has(srv, "if (updates.category_slug === undefined && existing.category_slug === \"garage_sale\" && updates.local_pickup === false) updates.local_pickup = true;") &&
    has(srv, "\"tags\", \"media\", \"stock\", \"local_pickup\"];") && has(srv, "BUY.readShipTo(req.body, BUY.needsAddress(priced))") &&
    has(srv, ".select(\"price_bfc, seller_id, is_digital, listing_kind, local_pickup, category, category_slug\")"));

  // ── F. the pages and the registers ──
  console.log("\nF. the pages and the registers");
  const P = FILES[LISTING] || "", C = FILES[CHECKOUT] || "", O = FILES[ORDER] || "", MP = FILES[PURCHASES] || "";
  check("F1. listing.html: Ask and Buy with BizCash, the Buy carrying the seller and the listing ([data-bf-buy]: a free account gets CB1's sheet)",
    has(P, "'<div class=\"listing-actions\"><a class=\"ask-btn\" id=\"askBtn\" href=\"' + escapeHtml(askHref || \"/inbox.html\") + '\">Ask</a>'") &&
    has(P, "'<button type=\"button\" class=\"buy-btn\" id=\"buyBtn\" data-bf-buy' + (sellerId ? ' data-seller-id=\"' + escapeHtml(sellerId) + '\"' : \"\") + (listing.id ? ' data-listing-id=\"' + escapeHtml(listing.id) + '\"' : \"\") + '>Buy with BizCash</button></div>'"));
  check("F2. ...a member's Buy opens the Checkout sheet; a free account CB1's sheet; signed out signs in and comes back",
    has(P, "if (a && a.tier === \"free\") { if (window.bfAccess.showBuySheet) window.bfAccess.showBuySheet(buyBtn); return; }") &&
    has(P, "        if (window.BFCheckout) window.BFCheckout.open({ listing: listing, sellerName: sellerName, photo: firstPhoto ? firstPhoto.url : null, opener: buyBtn });") &&
    has(P, "      if (!bfToken()) { signInHere(); return; }") && has(P, "localStorage.setItem(\"bf_return_to\", window.location.href);") &&
    has(P, "<script src=\"/scripts/bf-checkout.js\" defer></script>") && !has(P, "var buyHref = \"/marketplace.html\";"));
  /* NAMED (Nov 29 2026, CB2B, the owner's answer 6): BEFORE three rows' room at every width. AFTER on phones only; the desktop
     box takes only its rows, so Ask and Buy are on the first screen at 1440 x 900 (measured in the browser job). */
  check("F3. ...Pay your way: the BizCash row with \"(members)\"; on phones a box that keeps three rows' room, on desktop none",
    has(P, "<div class=\"pay-label\">Pay your way</div><div class=\"pay-ways\" id=\"payWays\"><div class=\"pay-row\" data-way=\"bizcash\"><span>BizCash <span class=\"pay-note\">(members)</span></span><b>") &&
    has(P, "    .pay-ways{display:flex;flex-direction:column;gap:8px;margin:0 0 24px}") && count(P, "min-height:calc(3 * 48px") === 0 && has(P, ".pay-ways{margin:8px 0 0;min-height:calc(3 * 42px + 2 * 8px)}") &&
    has(P, ".pay-row{display:flex;align-items:center;justify-content:space-between;gap:12px;height:48px;") && has(P, ".pay-row{height:42px;"));
  check("F4. ...the category line with Ships, Digital or Local pickup; the seller's city and \"N left\"; the photos with dots, swipe and arrows; a video's first frame and play",
    // NAMED (Nov 29 2026, CB2B, answer 5): Local pickup when local_pickup is set too; a service carries neither word
    has(P, "var how = listing.is_digital === true ? \"Digital\" : (isService ? \"\" : (listing.local_pickup === true || listing.category_slug === \"garage_sale\" || listing.category === \"garage_sale\" ? \"Local pickup\" : \"Ships\"));") &&
    has(P, "var isService = listing.listing_kind === \"service\";") &&
    has(P, "stock !== null && stock > 0 ? stock + \" left\" : \"\"") && has(P, "d && d.seller_place ? String(d.seller_place) : \"\"") &&
    has(P, "scroll-snap-type:x mandatory") && has(P, "class=\"gallery-arrow prev\"") && has(P, "#t=0.1\" muted playsinline preload=\"metadata\"") && has(P, "if (v.muted) { v.muted = false; return; }"));
  check("F5. the Checkout sheet: the board's words, Ship to only for a physical item, the note with a saved address, the request and the order page after",
    has(C, "var NOTE = \"Only the seller sees your address. If the seller has not shipped yet, they can refund you in full.\";") &&
    has(C, "<h2 id=\"bfco-title\">Checkout</h2>") && has(C, "(ships ? '<div class=\"bfco-lbl\">Ship to</div><div id=\"bfco-ship\"></div>' : \"\")") &&
    has(C, ">Change address</button>") && has(C, "Save this address for next time</label>") && has(C, "<span class=\"bfco-muted\">Your balance</span>") && has(C, "<b>After this</b>") &&
    has(C, "body.ship_to = f.ship; body.save_address = !!(box.querySelector(\"#bfco-keep\") || {}).checked;") &&
    has(C, "window.location.href = \"/order.html?id=\" + encodeURIComponent(x.d.order_id) + \"&new=1\";") &&
    ["Full name", "Street address", "Apartment, suite (optional)", "City", "State", "ZIP"].every(w => has(C, "\"" + w + "\"")));
  check("F6. ...its field limits are the server's", BF.SHIP_FIELDS.filter(f => f[0] !== "country").every(f => has(C, "[\"" + f[0] + "\", ") && new RegExp("\\[\"" + f[0] + "\", \"[^\"]+\", " + f[2] + ", (true|false)\\]").test(C)));
  // NAMED (Nov 29 2026, CB3): BEFORE + "no Mark delivered or dispute (CB3)". AFTER CB3 added both (checkOrderFlow I3 and I5 pin them)
  check("F7. the order page: the banner on arrival, the number, the timeline, the ship-to, Message seller",
    has(O, "<b>Thank you. Your order is in.</b>") && has(O, " has been told. You will get a notice when it ships.") && has(O, "\"Order \" + v.number") &&
    has(O, "fetch(API_URL + \"/api/marketplace/orders/\" + encodeURIComponent(orderId)") && has(O, "(buyer ? \"Message seller\" : \"Message buyer\")") &&
    has(O, "<div class=\"o-label\">Ship to</div>"));
  check("F8. My Purchases: each purchase's title opens its order page", has(MP, "'<h3 class=\"purchase-title\"><a class=\"purchase-link\" href=\"/order.html?id=' + encodeURIComponent(p.id) + '\">' + escapeHtml(p.listing_title || \"Untitled\") + '</a></h3>'"));
  check("F9. the feed's Offer strip opens the listing page (/listing/<id>), where Buy now buys", has(FILES[FEED], "var href = typeof L.link === \"string\" && /^\\/listing\\/[^\\/?#]+$/.test(L.link) ? L.link : \"/listing/\" + encodeURIComponent(L.id);") &&
    has(FILES[FEED], "'<span class=\"bfp-buy-go\" aria-hidden=\"true\">Buy</span></a>'"));
  check("F10. the route groups: the saved address and the order are free (your own data), buying members only", raM.groupOf("get /api/marketplace/ship-address") === "F" &&
    raM.groupOf("get /api/marketplace/orders/:id") === "F");
  const ydM = T.libRequire("./lib/yourData");
  check("F11. backup, schemaCheck and Your data (export and delete) name marketplace_buyer_addresses", has(FILES[BK], "  \"marketplace_buyer_addresses\", // NAMED (Nov 28 2026, CB2") &&
    has(FILES[SC], "[\"marketplace_buyer_addresses\", \"211_orders_stock_shipping.sql\"]") && (ydM.DATA || []).some(d => d.table === "marketplace_buyer_addresses" && d.onDelete === "delete") &&
    (ydM.DELETE_ORDER || []).indexOf("marketplace_buyer_addresses") !== -1);
  /* NAMED (Nov 29 2026, CB2B) */
  {
    const TB = FILES[TABBAR] || "", MK = FILES[MARKET] || "", GS = FILES[GARAGE] || "";
    check("F13. the Checkout sheet: the server's address rule; a pickup item shows the one pickup line in place of Ship to; a service or digital item neither",
      has(C, "    var physical = L.is_digital !== true && (L.listing_kind || \"product\") !== \"service\";") &&
      has(C, "    var pickup = physical && (L.local_pickup === true || L.category === \"garage_sale\" || L.category_slug === \"garage_sale\");") &&
      has(C, "    var ships = physical && !pickup;") && has(C, "  var PICKUP = \"Local pickup. Arrange it with the seller by message.\";") &&
      has(C, "(pickup ? '<div class=\"bfco-card bfco-pickup bfco-muted bfco-small\" id=\"bfco-pickup\">' + esc(PICKUP) + '</div>' : \"\") +") &&
      has(C, "ships ? getJson(\"/api/marketplace/ship-address\") : Promise.resolve(null)"));
    check("F14. answer 4: the bottom bar on a listing for a signed-in member (Ask and Buy above it), never for a visitor",
      has(P, "<script src=\"/scripts/bf-tabbar.js\" defer></script>") && has(P, "html.bf-tabbar-on .listing-actions{bottom:calc(56px + env(safe-area-inset-bottom, 0px));") &&
      has(TB, "  var HIDDEN_PREFIXES = [\"/campaign/\", \"/c/\", \"/card/\", \"/support/\", \"/blog/\", \"/p/\"];") && has(TB, "    if (!token()) return false;"));
    check("F15. answer 5: Stock (optional, 0 to 9999) and Local pickup on the Marketplace form, sent on save and filled on edit; Stock on the Garage Sale form",
      has(MK, "id=\"fStock\" type=\"number\" min=\"0\" max=\"9999\"") && has(MK, "<input type=\"checkbox\" id=\"fPickup\">") && has(MK, "    body.stock = stock;") &&
      has(MK, "    body.local_pickup = document.getElementById(\"fPickup\").checked;") && has(MK, "document.getElementById(\"fPickup\").checked = listing.local_pickup === true;") &&
      has(GS, "id=\"fStock\" type=\"number\" min=\"0\" max=\"9999\"") && has(GS, "media: mediaForSave(), stock: stock })") && !has(GS, "id=\"fPickup\""));
    check("F16. the Marketplace card's Buy opens the listing page (the Checkout sheet asks the ship-to there), and posts nothing itself",
      has(MK, "  window.location.href = \"/listing/\" + encodeURIComponent(id);\n}") && !/async function buyListing\(id\) \{[^}]*\/buy"/.test(MK));
  }
  check("F12. the seller's Inbound item opens the order page too", T.libRequire("./lib/inbound").openFor({ kind: "sale", source_id: o1.id }).href === "/order.html?id=" + o1.id);

  finish();
})().catch(e => { check("the check ran to the end", false, (e && e.stack) || e); finish(); });
