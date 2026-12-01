-- ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
-- 213_hybrid_price.sql (CB4, Nov 30 2026): the Hybrid price of a Market listing ("$ X + Y BFC").
--
-- marketplace_listings.hybrid_usd_cents and hybrid_bfc: both set or both null, each above 0 when set. price_usd (cents)
-- already exists. Nothing here changes a function, a grant or a row: every listing keeps both columns null.
--
-- The server writes these columns only while MARKET_DOLLARS_ENABLED is exactly "true" and the seller has a connected payout
-- account (lib/offerListing.js readPrices); while the switch is off it refuses a Hybrid price, as it refuses a dollar price.
-- Apply this BEFORE the switch is turned on: with the switch on, the composer's listing reads select these two columns.
--
-- Paste-safe: each part runs on its own, in order, in the Supabase SQL editor; no DO blocks, no BEGIN or COMMIT; each CHECK
-- is dropped IF EXISTS before it is added; the columns are added IF NOT EXISTS.
-- ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

-- ── 213a ── marketplace_listings: the two Hybrid columns ─────────────────────────────────────────────────────────────────
ALTER TABLE public.marketplace_listings
  ADD COLUMN IF NOT EXISTS hybrid_usd_cents integer,
  ADD COLUMN IF NOT EXISTS hybrid_bfc integer;
COMMENT ON COLUMN public.marketplace_listings.hybrid_usd_cents IS
  'CB4 (213): the dollar part of a Hybrid price, in cents ("$ X + Y BFC"); set together with hybrid_bfc, or null. Written only while the server switch MARKET_DOLLARS_ENABLED is on and the seller has a connected payout account.';
COMMENT ON COLUMN public.marketplace_listings.hybrid_bfc IS
  'CB4 (213): the BizCash part of a Hybrid price; set together with hybrid_usd_cents, or null.';

-- ── 213b ── marketplace_listings: the Hybrid rule (both or neither; each above 0) ───────────────────────────────────────
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_hybrid_check,
  ADD CONSTRAINT marketplace_listings_hybrid_check CHECK (
        (hybrid_usd_cents IS NULL AND hybrid_bfc IS NULL)
    OR  (hybrid_usd_cents IS NOT NULL AND hybrid_bfc IS NOT NULL AND hybrid_usd_cents > 0 AND hybrid_bfc > 0));

-- ── 213c ── the read-only checks to run after 213a and 213b (comments: copy a query out and run it) ─────────────────────
-- 213c-1  the columns (expected: two rows, integer, nullable, no default):
--   SELECT column_name, data_type, is_nullable, column_default
--   FROM information_schema.columns
--   WHERE table_schema = 'public' AND table_name = 'marketplace_listings' AND column_name IN ('hybrid_usd_cents', 'hybrid_bfc')
--   ORDER BY column_name;
-- 213c-2  the rule:
--   SELECT conname, pg_get_constraintdef(oid) AS rule FROM pg_constraint WHERE conname = 'marketplace_listings_hybrid_check';
-- 213c-3  no listing carries a Hybrid price yet (expected: 0):
--   SELECT count(*) FROM public.marketplace_listings WHERE hybrid_usd_cents IS NOT NULL OR hybrid_bfc IS NOT NULL;
