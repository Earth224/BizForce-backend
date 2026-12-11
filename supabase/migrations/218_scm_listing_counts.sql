-- 218 (SCM, Dec 11 2026): the Market listings' Like and Save counts. WRITTEN ONLY: the owner applies it by hand in the Supabase
-- SQL editor, part by part. No code reads these columns until it is applied (the owner pastes SCM again after 218e shows true).
--
-- WHY: SCM shows each listing's number of likes and saves on its Like and Save buttons, read for a whole page at once. Posts
-- already keep like_count and save_count on the post row (194, posts_count_bump). Listings keep only the rows (listing_likes,
-- listing_saves, 207d): counting them per page would mean one query per listing, or reading every like row (wrong past the API's
-- 1,000-row cap). So listings get the same two counters, kept by triggers, exactly as posts do.
--
-- PASTE-SAFE. Each part (218a, 218b, 218c, 218d, 218e) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no
-- "less or equal" or "greater or equal" operators, IF NOT EXISTS on what is added, every CHECK dropped IF EXISTS before it is
-- added (in one ALTER TABLE, so a failure leaves the old rule in place). No new table. Running a part twice is harmless.
--
-- WHAT EACH PART DOES
--   218a  marketplace_listings gains like_count and save_count (0 by default, never below 0).
--   218b  listings_count_bump(): adds 1 on INSERT and takes 1 on DELETE from the listing column named in the trigger's
--         argument (like_count or save_count only), never below 0. Not SECURITY DEFINER (it runs as the server, which
--         writes the likes); EXECUTE for service_role only.
--   218c  the two triggers: listing_likes_count and listing_saves_count.
--   218d  the counts as they are today, from the rows (one UPDATE each).
--   218e  read-only: what is now in place, as one result (UNION ALL), since the editor shows only the last result.


-- ── 218a ── the two counters ─────────────────────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS like_count int NOT NULL DEFAULT 0;
ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS save_count int NOT NULL DEFAULT 0;
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_like_count_check,
  ADD CONSTRAINT marketplace_listings_like_count_check CHECK (like_count > -1);
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_save_count_check,
  ADD CONSTRAINT marketplace_listings_save_count_check CHECK (save_count > -1);


-- ── 218b ── the bump function ────────────────────────────────────────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION public.listings_count_bump() RETURNS trigger
LANGUAGE plpgsql SET search_path = public AS $$
DECLARE
  col text := TG_ARGV[0];
  d int := CASE WHEN TG_OP = 'INSERT' THEN 1 ELSE -1 END;
  lid uuid;
BEGIN
  IF col NOT IN ('like_count', 'save_count') THEN
    RAISE EXCEPTION 'listings_count_bump: unknown column %', col;
  END IF;
  lid := CASE WHEN TG_OP = 'INSERT' THEN NEW.listing_id ELSE OLD.listing_id END;
  EXECUTE format('UPDATE public.marketplace_listings SET %I = GREATEST(0, %I + $1) WHERE id = $2', col, col)
    USING d, lid;
  RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION public.listings_count_bump() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.listings_count_bump() FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION public.listings_count_bump() TO service_role;


-- ── 218c ── the triggers ─────────────────────────────────────────────────────────────────────────────────────────────────
DROP TRIGGER IF EXISTS listing_likes_count ON public.listing_likes;
CREATE TRIGGER listing_likes_count AFTER INSERT OR DELETE ON public.listing_likes
  FOR EACH ROW EXECUTE FUNCTION public.listings_count_bump('like_count');
DROP TRIGGER IF EXISTS listing_saves_count ON public.listing_saves;
CREATE TRIGGER listing_saves_count AFTER INSERT OR DELETE ON public.listing_saves
  FOR EACH ROW EXECUTE FUNCTION public.listings_count_bump('save_count');


-- ── 218d ── today's counts, from the rows ────────────────────────────────────────────────────────────────────────────────
-- Run after 218c: a like that lands in between is in the rows, so these exact totals already include it.
UPDATE public.marketplace_listings l SET like_count = c.n
  FROM (SELECT listing_id, count(*)::int AS n FROM public.listing_likes GROUP BY listing_id) c
  WHERE c.listing_id = l.id AND l.like_count <> c.n;
UPDATE public.marketplace_listings l SET save_count = c.n
  FROM (SELECT listing_id, count(*)::int AS n FROM public.listing_saves GROUP BY listing_id) c
  WHERE c.listing_id = l.id AND l.save_count <> c.n;


-- ── 218e ── read-only: what is in place (every line should read true, and both "differ" lines 0) ──────────────────────────
SELECT 'marketplace_listings has like_count' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'marketplace_listings' AND column_name = 'like_count'))::text AS value
UNION ALL
SELECT 'marketplace_listings has save_count', (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'marketplace_listings' AND column_name = 'save_count'))::text
UNION ALL
SELECT 'like_count rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.marketplace_listings') AND k.conname = 'marketplace_listings_like_count_check')
UNION ALL
SELECT 'save_count rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.marketplace_listings') AND k.conname = 'marketplace_listings_save_count_check')
UNION ALL
SELECT 'trigger listing_likes_count', (EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = to_regclass('public.listing_likes') AND t.tgname = 'listing_likes_count' AND NOT t.tgisinternal))::text
UNION ALL
SELECT 'trigger listing_saves_count', (EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = to_regclass('public.listing_saves') AND t.tgname = 'listing_saves_count' AND NOT t.tgisinternal))::text
UNION ALL
SELECT 'listings_count_bump security definer (should be false)', (SELECT p.prosecdef::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'listings_count_bump')
UNION ALL
SELECT 'listings_count_bump anon can execute (should be false)', (SELECT has_function_privilege('anon', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'listings_count_bump')
UNION ALL
SELECT 'listings_count_bump authenticated can execute (should be false)', (SELECT has_function_privilege('authenticated', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'listings_count_bump')
UNION ALL
SELECT 'listings_count_bump service_role can execute', (SELECT has_function_privilege('service_role', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'listings_count_bump')
UNION ALL
SELECT 'listings whose like_count differs from listing_likes (should be 0)', (SELECT count(*)::text FROM public.marketplace_listings l WHERE l.like_count <> (SELECT count(*) FROM public.listing_likes x WHERE x.listing_id = l.id))
UNION ALL
SELECT 'listings whose save_count differs from listing_saves (should be 0)', (SELECT count(*)::text FROM public.marketplace_listings l WHERE l.save_count <> (SELECT count(*) FROM public.listing_saves x WHERE x.listing_id = l.id))
UNION ALL
SELECT 'listing_likes rows', (SELECT count(*)::text FROM public.listing_likes)
UNION ALL
SELECT 'listing_saves rows', (SELECT count(*)::text FROM public.listing_saves);
