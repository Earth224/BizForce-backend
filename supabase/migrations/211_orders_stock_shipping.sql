-- 211 (CB2, Nov 28 2026; applied by the owner Nov 29 2026): Buy with BizCash from the listing page. A listing can carry a stock
-- count and a local-pickup flag, an order has a short number (shown as BF-<number>) and a copy of where it ships, and a buyer's
-- address can be saved for next time.
--
-- NAMED (Nov 29 2026, CB2B): THIS FILE IS WHAT WAS APPLIED. BEFORE it held CB2's 211e (DROP of the two-argument
-- bfc_buy_listing, then the new function asking an address of every item that is not digital) and 211f-211h as queries to run.
-- AFTER: 211a-211d exactly as before (applied as written); 211e-1 (marketplace_listings.local_pickup) and 211e-2 (the
-- nine-argument bfc_buy_listing, with the owner's address rule and NO DROP) as the owner applied them; the read-only checks
-- the owner ran (211f-1, 211f-2, 211f-3, 211g, 211h) kept below as comments. The owner verified 211 with them on Nov 29 2026:
-- the columns and rules as written, both functions present, EXECUTE only for postgres and service_role, RLS on for the
-- address table, the one existing order numbered BF-10001.
--
-- THE OWNER'S DECISIONS (approved Nov 28 and Nov 29 2026): the listing page buys directly; a ship-to address is asked only
-- when the item ships (not digital, not a service, not local pickup, not a garage sale item); listings have a stock count; the
-- buyer gets a notice; the BizCash rules of CB1 and migration 209 stay exactly as they are (every BizCash move goes through
-- bfc_transfer and its parties check, 209c and 209d).
--
-- PASTE-SAFE. Each part (211a ... 211e-2) is pasted into the Supabase SQL editor on its own, in order. No DO blocks, no
-- BEGIN/COMMIT, no "less or equal" / "greater or equal" operators (written NOT (a > b) or BETWEEN instead). Every CHECK is
-- dropped IF EXISTS before it is added, in the same ALTER TABLE. CREATE OR REPLACE and IF NOT EXISTS make each part safe to
-- paste again. EXECUTE to service_role only.
--
-- THE DEFINITION READ FIRST. bfc_buy_listing(uuid, uuid) is defined last by migration 192 (192_buy_listing_digital.sql).
-- Migration 209 does not redefine it: 209d changed bfc_transfer, which bfc_buy_listing calls, so the parties check reaches it
-- through that call. 211e-2 is 192's body with only the changes listed there.
--
-- WHAT EACH PART DOES
--   211a    marketplace_listings.stock: how many are left, or null for no limit (never negative).
--   211b    marketplace_orders.order_number: a short unique number from a sequence starting at 10001; every existing order gets one.
--   211c    marketplace_orders ship_name, ship_line1, ship_line2, ship_city, ship_region, ship_postal, ship_country: the order's own
--           copy of where it ships (all nullable; an order that does not ship has none). Length rules match the server's.
--   211d    marketplace_buyer_addresses: one saved ship-to address per account. RLS on, no grants: the server alone reads and writes it.
--   211e-1  marketplace_listings.local_pickup: true when the buyer collects the item from the seller; every garage sale listing is
--           pickup (0 rows on Nov 29 2026).
--   211e-2  bfc_buy_listing(uuid, uuid, 7 x text): the nine-argument function beside the old two-argument one (NO DROP: the server
--           before CB2 keeps calling the old one until the CB2 deploy; the owner drops it after, CB2B report).
--
-- THE CLEANUP AFTER THE CB2 DEPLOY IS PROVEN LIVE (owner's answer 8, not part of this migration):
--   DROP FUNCTION IF EXISTS public.bfc_buy_listing(uuid, uuid);


-- ── 211a ── marketplace_listings.stock ─────────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS stock integer;
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_stock_check,
  ADD CONSTRAINT marketplace_listings_stock_check CHECK (stock IS NULL OR NOT (stock < 0));
COMMENT ON COLUMN public.marketplace_listings.stock IS
  'CB2 (211): how many are left. Null is no limit: a physical listing is sold after one sale, a digital one stays on sale. bfc_buy_listing refuses at 0, takes one off each sale and marks the listing sold when it reaches 0.';


-- ── 211b ── marketplace_orders.order_number ────────────────────────────────────────────────────────────────────────────
CREATE SEQUENCE IF NOT EXISTS public.marketplace_order_number_seq START WITH 10001 MINVALUE 10001;
ALTER TABLE public.marketplace_orders
  ADD COLUMN IF NOT EXISTS order_number bigint NOT NULL DEFAULT nextval('public.marketplace_order_number_seq');
ALTER SEQUENCE public.marketplace_order_number_seq OWNED BY public.marketplace_orders.order_number;
CREATE UNIQUE INDEX IF NOT EXISTS marketplace_orders_order_number_key ON public.marketplace_orders (order_number);
REVOKE ALL ON SEQUENCE public.marketplace_order_number_seq FROM PUBLIC, anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.marketplace_order_number_seq TO service_role;
COMMENT ON COLUMN public.marketplace_orders.order_number IS
  'CB2 (211): the order''s short number, shown as BF-<number>. From marketplace_order_number_seq; every order has one (existing orders were numbered when the column was added).';


-- ── 211c ── marketplace_orders ship-to copy ────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.marketplace_orders
  ADD COLUMN IF NOT EXISTS ship_name    text,
  ADD COLUMN IF NOT EXISTS ship_line1   text,
  ADD COLUMN IF NOT EXISTS ship_line2   text,
  ADD COLUMN IF NOT EXISTS ship_city    text,
  ADD COLUMN IF NOT EXISTS ship_region  text,
  ADD COLUMN IF NOT EXISTS ship_postal  text,
  ADD COLUMN IF NOT EXISTS ship_country text;
ALTER TABLE public.marketplace_orders
  DROP CONSTRAINT IF EXISTS marketplace_orders_ship_lengths_check,
  ADD CONSTRAINT marketplace_orders_ship_lengths_check CHECK (
        (ship_name    IS NULL OR char_length(ship_name)    BETWEEN 1 AND 100)
    AND (ship_line1   IS NULL OR char_length(ship_line1)   BETWEEN 1 AND 120)
    AND (ship_line2   IS NULL OR char_length(ship_line2)   BETWEEN 1 AND 120)
    AND (ship_city    IS NULL OR char_length(ship_city)    BETWEEN 1 AND 80)
    AND (ship_region  IS NULL OR char_length(ship_region)  BETWEEN 1 AND 80)
    AND (ship_postal  IS NULL OR char_length(ship_postal)  BETWEEN 1 AND 20)
    AND (ship_country IS NULL OR ship_country ~ '^[A-Z]{2}$'));
COMMENT ON COLUMN public.marketplace_orders.ship_name IS
  'CB2 (211): the order''s own copy of its ship-to (ship_name ... ship_country), written by bfc_buy_listing, so a later change to the buyer''s saved address never changes an order. Only the buyer and the seller read it (GET /api/marketplace/orders/:id).';


-- ── 211d ── marketplace_buyer_addresses ────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.marketplace_buyer_addresses (
  user_id      uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  ship_name    text NOT NULL,
  ship_line1   text NOT NULL,
  ship_line2   text,
  ship_city    text NOT NULL,
  ship_region  text NOT NULL,
  ship_postal  text NOT NULL,
  ship_country text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.marketplace_buyer_addresses
  DROP CONSTRAINT IF EXISTS marketplace_buyer_addresses_lengths_check,
  ADD CONSTRAINT marketplace_buyer_addresses_lengths_check CHECK (
        char_length(ship_name)   BETWEEN 1 AND 100
    AND char_length(ship_line1)  BETWEEN 1 AND 120
    AND (ship_line2   IS NULL OR char_length(ship_line2) BETWEEN 1 AND 120)
    AND char_length(ship_city)   BETWEEN 1 AND 80
    AND char_length(ship_region) BETWEEN 1 AND 80
    AND char_length(ship_postal) BETWEEN 1 AND 20
    AND (ship_country IS NULL OR ship_country ~ '^[A-Z]{2}$'));
ALTER TABLE public.marketplace_buyer_addresses ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.marketplace_buyer_addresses FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.marketplace_buyer_addresses IS
  'CB2 (211): one saved ship-to address per account, filled in at checkout when the buyer ticks "Save this address for next time". Server only (RLS on, no policies, no grants). In Your data (export and delete) and the backup.';


-- ── 211e-1 ── marketplace_listings.local_pickup ────────────────────────────────────────────────────────────────────────
ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS local_pickup boolean NOT NULL DEFAULT false;
UPDATE public.marketplace_listings SET local_pickup = true
  WHERE (category = 'garage_sale' OR category_slug = 'garage_sale') AND local_pickup = false;
COMMENT ON COLUMN public.marketplace_listings.local_pickup IS
  'CB2 (211e-1): the buyer collects the item from the seller, so checkout asks no ship-to address. Every garage sale listing is pickup.';


-- ── 211e-2 ── bfc_buy_listing(uuid, uuid, 7 x text): stock, the address rule, the order number ─────────────────────────
-- WHAT CHANGES FROM 192, AND ONLY THIS:
--   1. seven ship-to arguments after p_listing_id (no defaults);
--   2. the listing read (still FOR UPDATE) also reads stock, listing_kind, local_pickup, category and category_slug;
--   3. after the status check: a stock of 0 is refused with 'listing sold out';
--   4. after the block check: an item that SHIPS needs ship name, street, city, state and ZIP (trimmed, not empty), refused with
--      'ship to address required'. It ships when it is not digital, not a service (listing_kind), not local pickup and not a
--      garage sale item (category or category_slug 'garage_sale'); any other order stores no address;
--   5. after bfc_transfer: with a stock, one is taken off and the listing is marked sold when it reaches 0; with no stock, a
--      physical product is marked sold after one sale, while a digital item or a service stays on sale;
--   6. the order insert also writes the ship-to copy (trimmed, empty as null) when the item ships, and returns the order's id
--      and order_number;
--   7. RETURNS TABLE (balance, order_id, order_number) in place of the balance alone.
-- Everything else is as 192 left it: SECURITY DEFINER, search_path, the other errors and their order, the block refusal's
-- words, and the bfc_transfer call with its description, so the 209 parties check (test receiver, free sender, free receiver)
-- still runs before anything moves. NO DROP of bfc_buy_listing(uuid, uuid) here (see the cleanup above).
CREATE OR REPLACE FUNCTION public.bfc_buy_listing(p_buyer uuid, p_listing_id uuid,
  p_ship_name text, p_ship_line1 text, p_ship_line2 text, p_ship_city text, p_ship_region text, p_ship_postal text, p_ship_country text)
 RETURNS TABLE (balance integer, order_id uuid, order_number bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  v_seller uuid;
  v_price integer;
  v_status text;
  v_title text;
  v_is_digital boolean;
  v_file_path text;
  v_file_name text;
  v_stock integer;
  v_kind text;
  v_pickup boolean;
  v_category text;
  v_category_slug text;
  v_new_balance integer;
  v_order_id uuid;
  v_order_number bigint;
  v_ship boolean;
begin
  select l.seller_id, l.price_bfc, l.status, l.title, l.is_digital, l.digital_file_path, l.digital_file_name, l.stock,
         l.listing_kind, l.local_pickup, l.category, l.category_slug
    into v_seller, v_price, v_status, v_title, v_is_digital, v_file_path, v_file_name, v_stock,
         v_kind, v_pickup, v_category, v_category_slug
    from marketplace_listings l
    where l.id = p_listing_id
    for update;

  if v_seller is null then
    raise exception 'listing not found';
  end if;

  if v_status <> 'active' then
    raise exception 'listing not available';
  end if;

  if v_stock is not null and not (v_stock > 0) then
    raise exception 'listing sold out';
  end if;

  if p_buyer = v_seller then
    raise exception 'cannot buy your own listing';
  end if;

  if exists (
    select 1 from member_blocks
    where (blocker_id = p_buyer and blocked_id = v_seller)
       or (blocker_id = v_seller and blocked_id = p_buyer)
  ) then
    raise exception 'listing not available';
  end if;

  v_ship := coalesce(v_is_digital, false) = false
        and coalesce(v_kind, 'product') <> 'service'
        and coalesce(v_pickup, false) = false
        and coalesce(v_category, '') <> 'garage_sale'
        and coalesce(v_category_slug, '') <> 'garage_sale';
  if v_ship and (coalesce(btrim(p_ship_name), '') = '' or coalesce(btrim(p_ship_line1), '') = '' or coalesce(btrim(p_ship_city), '') = ''
                 or coalesce(btrim(p_ship_region), '') = '' or coalesce(btrim(p_ship_postal), '') = '') then
    raise exception 'ship to address required';
  end if;

  v_new_balance := bfc_transfer(
    p_buyer,
    v_seller,
    v_price,
    'Marketplace purchase: ' || coalesce(v_title, 'listing')
  );

  if v_stock is not null then
    update marketplace_listings
      set stock = v_stock - 1,
          status = case when v_stock - 1 = 0 then 'sold' else status end,
          updated_at = now()
      where id = p_listing_id;
  elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' then
    update marketplace_listings
      set status = 'sold', updated_at = now()
      where id = p_listing_id;
  end if;

  insert into marketplace_orders (listing_id, buyer_id, seller_id, amount_bfc, listing_title, status,
                                  is_digital, digital_file_path, digital_file_name,
                                  ship_name, ship_line1, ship_line2, ship_city, ship_region, ship_postal, ship_country)
  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'completed',
          coalesce(v_is_digital, false), v_file_path, v_file_name,
          case when v_ship then nullif(btrim(p_ship_name), '') end,
          case when v_ship then nullif(btrim(p_ship_line1), '') end,
          case when v_ship then nullif(btrim(p_ship_line2), '') end,
          case when v_ship then nullif(btrim(p_ship_city), '') end,
          case when v_ship then nullif(btrim(p_ship_region), '') end,
          case when v_ship then nullif(btrim(p_ship_postal), '') end,
          case when v_ship then nullif(upper(btrim(p_ship_country)), '') end)
  returning marketplace_orders.id, marketplace_orders.order_number into v_order_id, v_order_number;

  balance := v_new_balance;
  order_id := v_order_id;
  order_number := v_order_number;
  return next;
end;
$function$;

-- members never call this function directly; the server does, with the service role
REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) TO service_role;


-- ── 211f-1, 211f-2, 211f-3, 211g, 211h ── the read-only checks the owner ran on Nov 29 2026 (kept as comments) ───────────
-- 211f-1  the columns:
--   SELECT table_name, column_name, data_type, is_nullable, column_default
--   FROM information_schema.columns
--   WHERE table_schema = 'public'
--     AND ((table_name = 'marketplace_listings' AND column_name IN ('stock', 'local_pickup'))
--       OR (table_name = 'marketplace_orders' AND (column_name = 'order_number' OR column_name LIKE 'ship\_%'))
--       OR table_name = 'marketplace_buyer_addresses')
--   ORDER BY table_name, ordinal_position;
-- 211f-2  the rules:
--   SELECT conrelid::regclass AS on_table, conname, pg_get_constraintdef(oid) AS rule
--   FROM pg_constraint
--   WHERE conname IN ('marketplace_listings_stock_check', 'marketplace_orders_ship_lengths_check', 'marketplace_buyer_addresses_lengths_check');
-- 211f-3  the functions (expected until the cleanup: the old two-argument one and the nine-argument one):
--   SELECT p.oid::regprocedure AS function, pg_get_function_result(p.oid) AS returns
--   FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
--   WHERE n.nspname = 'public' AND p.proname = 'bfc_buy_listing';
-- 211g    the grants (EXECUTE only for postgres and service_role; no anon or authenticated grant on the address table; RLS on):
--   SELECT 'function' AS kind, grantee, privilege_type
--   FROM information_schema.routine_privileges
--   WHERE routine_schema = 'public' AND routine_name = 'bfc_buy_listing'
--   UNION ALL
--   SELECT 'address table', grantee, privilege_type
--   FROM information_schema.role_table_grants
--   WHERE table_schema = 'public' AND table_name = 'marketplace_buyer_addresses' AND grantee IN ('anon', 'authenticated', 'PUBLIC')
--   UNION ALL
--   SELECT 'address table rls', relname, CASE WHEN relrowsecurity THEN 'on' ELSE 'OFF' END
--   FROM pg_class WHERE oid = 'public.marketplace_buyer_addresses'::regclass;
-- 211h    every order has a number, none used twice (Nov 29 2026: 1 order, BF-10001):
--   SELECT count(*) AS orders, count(order_number) AS numbered, count(DISTINCT order_number) AS distinct_numbers,
--          min(order_number) AS lowest, max(order_number) AS highest
--   FROM public.marketplace_orders;
