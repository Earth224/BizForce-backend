-- 222_rv_reviews.sql
-- NAMED (Dec 13 2026, RV, migration 222): reviews from buyers, on listings and on sellers. BEFORE: no reviews table
-- (lib/safety.js already lists "review" as a report type for when it exists, and migrations 191 and 216 already allow it in
-- content_reports and moderation_queue).
--
-- One review hangs off ONE order of marketplace_orders: order_id is UNIQUE, so one review per order. The server
-- (lib/reviews.js, RV Phase 2) lets only that order's buyer write it, and only once the order is finished; the database
-- holds the shape.
--
-- References, and whose pattern each follows:
--   order_id    NOT NULL UNIQUE REFERENCES marketplace_orders(id) ON DELETE CASCADE: marketplace_disputes' own pattern
--               (212b), the table that already hangs one row off one order. Orders are never deleted (Your data keeps them),
--               so the cascade only ever follows an order that is truly gone.
--   listing_id  REFERENCES marketplace_listings(id) ON DELETE SET NULL: marketplace_orders' own listing reference (118),
--               so a deleted listing leaves its reviews in the seller's history.
--   buyer_id,   REFERENCES users(id) ON DELETE SET NULL, as the brief asks, so a deleted account does not erase the
--   seller_id   seller's rating history. marketplace_orders itself keeps buyer_id and seller_id as bare uuid NOT NULL with
--               no foreign key; see the report's decision item.
--
-- Parts: 222a the table and its rules; 222b indexes, RLS and grants; 222c review_summary; 222d read only.
-- Paste-safe: no transaction wrapper, no anonymous blocks, IF NOT EXISTS everywhere, every rule dropped by name first.

-- 222a: the table and its rules
CREATE TABLE IF NOT EXISTS public.listing_reviews (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id        uuid NOT NULL UNIQUE REFERENCES public.marketplace_orders(id) ON DELETE CASCADE,
  listing_id      uuid REFERENCES public.marketplace_listings(id) ON DELETE SET NULL,
  seller_id       uuid REFERENCES public.users(id) ON DELETE SET NULL,
  buyer_id        uuid REFERENCES public.users(id) ON DELETE SET NULL,
  stars           smallint NOT NULL,
  body            text NOT NULL DEFAULT '',
  photos          jsonb NOT NULL DEFAULT '[]'::jsonb,
  seller_reply    text,
  seller_reply_at timestamptz,
  status          text NOT NULL DEFAULT 'published',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_stars_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_stars_check CHECK (stars BETWEEN 1 AND 5);
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_body_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_body_check CHECK (char_length(body) BETWEEN 0 AND 1000);
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_photos_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_photos_check CHECK (
  CASE WHEN jsonb_typeof(photos) = 'array' THEN jsonb_array_length(photos) BETWEEN 0 AND 3 ELSE false END);
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_reply_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_reply_check CHECK (
  (seller_reply IS NULL) = (seller_reply_at IS NULL)
  AND (seller_reply IS NULL OR char_length(seller_reply) BETWEEN 1 AND 1000));
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_status_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_status_check CHECK (
  status IN ('published', 'hidden', 'removed', 'deleted'));
ALTER TABLE public.listing_reviews DROP CONSTRAINT IF EXISTS listing_reviews_parties_check;
ALTER TABLE public.listing_reviews ADD CONSTRAINT listing_reviews_parties_check CHECK (
  buyer_id IS NULL OR seller_id IS NULL OR buyer_id <> seller_id);

-- 222b: indexes, RLS on, no policies, no grants
CREATE INDEX IF NOT EXISTS listing_reviews_listing_idx ON public.listing_reviews (listing_id, created_at DESC);
CREATE INDEX IF NOT EXISTS listing_reviews_seller_idx ON public.listing_reviews (seller_id, created_at DESC);
CREATE INDEX IF NOT EXISTS listing_reviews_buyer_idx ON public.listing_reviews (buyer_id, created_at DESC);
ALTER TABLE public.listing_reviews ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.listing_reviews FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.listing_reviews IS
  'RV (222): one review per finished marketplace order, written by its buyer: 1 to 5 stars, up to 1000 characters, up to 3 photos from the posts'' photo path, one seller reply. Server only (RLS on, no policies, no grants).';

-- 222c: review_summary, for a listing or a seller: published reviews only, and none the moderation queue hides or removed
CREATE OR REPLACE FUNCTION public.review_summary(p_listing uuid, p_seller uuid)
RETURNS TABLE (review_count bigint, average_stars numeric, stars_5 bigint, stars_4 bigint, stars_3 bigint, stars_2 bigint, stars_1 bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT count(*)::bigint,
         round(avg(r.stars)::numeric, 2),
         count(*) FILTER (WHERE r.stars = 5),
         count(*) FILTER (WHERE r.stars = 4),
         count(*) FILTER (WHERE r.stars = 3),
         count(*) FILTER (WHERE r.stars = 2),
         count(*) FILTER (WHERE r.stars = 1)
    FROM public.listing_reviews r
   WHERE r.status = 'published'
     AND (p_listing IS NOT NULL OR p_seller IS NOT NULL)
     AND (p_listing IS NULL OR r.listing_id = p_listing)
     AND (p_seller IS NULL OR r.seller_id = p_seller)
     AND NOT EXISTS (SELECT 1 FROM public.moderation_queue q
                      WHERE q.object_type = 'review' AND q.object_id = r.id AND q.state IN ('hidden', 'removed'))
$$;
REVOKE ALL ON FUNCTION public.review_summary(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.review_summary(uuid, uuid) FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION public.review_summary(uuid, uuid) TO service_role;

-- 222d: read only
SELECT 'table listing_reviews exists' AS item, to_regclass('public.listing_reviews') IS NOT NULL AS ok, NULL::bigint AS n
UNION ALL SELECT 'exactly 13 columns', (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews') = 13, (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews')
UNION ALL SELECT 'column id uuid not null default gen_random_uuid()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'id' AND data_type = 'uuid' AND is_nullable = 'NO' AND column_default LIKE '%gen_random_uuid()%'), NULL
UNION ALL SELECT 'column order_id uuid not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'order_id' AND data_type = 'uuid' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column listing_id uuid nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'listing_id' AND data_type = 'uuid' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column seller_id uuid nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'seller_id' AND data_type = 'uuid' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column buyer_id uuid nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'buyer_id' AND data_type = 'uuid' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column stars smallint not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'stars' AND data_type = 'smallint' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column body text not null default empty', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'body' AND data_type = 'text' AND is_nullable = 'NO' AND column_default LIKE '''''%'), NULL
UNION ALL SELECT 'column photos jsonb not null default []', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'photos' AND data_type = 'jsonb' AND is_nullable = 'NO' AND column_default LIKE '''[]''%'), NULL
UNION ALL SELECT 'column seller_reply text nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'seller_reply' AND data_type = 'text' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column seller_reply_at timestamptz nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'seller_reply_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column status text not null default published', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'status' AND data_type = 'text' AND is_nullable = 'NO' AND column_default LIKE '''published''%'), NULL
UNION ALL SELECT 'column created_at timestamptz not null default now()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'created_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO' AND column_default LIKE '%now()%'), NULL
UNION ALL SELECT 'column updated_at timestamptz not null default now()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND column_name = 'updated_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO' AND column_default LIKE '%now()%'), NULL
UNION ALL SELECT 'primary key (id)', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'p' AND pg_get_constraintdef(k.oid) = 'PRIMARY KEY (id)'), NULL
UNION ALL SELECT 'unique order rule: one review per order', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'u' AND pg_get_constraintdef(k.oid) = 'UNIQUE (order_id)'), NULL
UNION ALL SELECT 'order_id references marketplace_orders, cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'f' AND k.confrelid = to_regclass('public.marketplace_orders') AND k.confdeltype = 'c' AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (order_id)%'), NULL
UNION ALL SELECT 'listing_id references marketplace_listings, set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'f' AND k.confrelid = to_regclass('public.marketplace_listings') AND k.confdeltype = 'n' AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (listing_id)%'), NULL
UNION ALL SELECT 'seller_id references users, set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND k.confdeltype = 'n' AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (seller_id)%'), NULL
UNION ALL SELECT 'buyer_id references users, set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND k.confdeltype = 'n' AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (buyer_id)%'), NULL
UNION ALL SELECT 'rule stars 1 to 5', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_stars_check' AND pg_get_constraintdef(k.oid) LIKE '%stars%1%stars%5%'), NULL
UNION ALL SELECT 'rule body at most 1000', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_body_check' AND pg_get_constraintdef(k.oid) LIKE '%char_length(body)%1000%'), NULL
UNION ALL SELECT 'rule photos an array of at most 3', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_photos_check' AND pg_get_constraintdef(k.oid) LIKE '%jsonb_typeof(photos)%array%jsonb_array_length(photos)%3%'), NULL
UNION ALL SELECT 'rule reply at most 1000, with its time', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_reply_check' AND pg_get_constraintdef(k.oid) LIKE '%seller_reply IS NULL%seller_reply_at IS NULL%char_length(seller_reply)%1000%'), NULL
UNION ALL SELECT 'rule status published, hidden, removed, deleted', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_status_check' AND pg_get_constraintdef(k.oid) LIKE '%published%hidden%removed%deleted%'), NULL
UNION ALL SELECT 'rule buyer is not the seller', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.listing_reviews') AND k.conname = 'listing_reviews_parties_check' AND pg_get_constraintdef(k.oid) LIKE '%buyer_id <> seller_id%'), NULL
UNION ALL SELECT 'index (listing_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'listing_reviews' AND indexname = 'listing_reviews_listing_idx' AND indexdef LIKE '%(listing_id, created_at DESC)%'), NULL
UNION ALL SELECT 'index (seller_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'listing_reviews' AND indexname = 'listing_reviews_seller_idx' AND indexdef LIKE '%(seller_id, created_at DESC)%'), NULL
UNION ALL SELECT 'index (buyer_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'listing_reviews' AND indexname = 'listing_reviews_buyer_idx' AND indexdef LIKE '%(buyer_id, created_at DESC)%'), NULL
UNION ALL SELECT 'RLS on', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.listing_reviews')), false), NULL
UNION ALL SELECT 'no policies', NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'listing_reviews'), NULL
UNION ALL SELECT 'anon and authenticated have no grants', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'listing_reviews' AND grantee IN ('anon', 'authenticated', 'PUBLIC')), NULL
UNION ALL SELECT 'function review_summary(uuid, uuid) exists', to_regprocedure('public.review_summary(uuid,uuid)') IS NOT NULL, NULL
UNION ALL SELECT 'function is SECURITY DEFINER with search_path public', EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid = to_regprocedure('public.review_summary(uuid,uuid)') AND p.prosecdef AND array_to_string(p.proconfig, ',') LIKE '%search_path=public%'), NULL
UNION ALL SELECT 'service_role may execute it', COALESCE(has_function_privilege('service_role', to_regprocedure('public.review_summary(uuid,uuid)'), 'EXECUTE'), false), NULL
UNION ALL SELECT 'anon may not execute it', NOT COALESCE(has_function_privilege('anon', to_regprocedure('public.review_summary(uuid,uuid)'), 'EXECUTE'), true), NULL
UNION ALL SELECT 'authenticated may not execute it', NOT COALESCE(has_function_privilege('authenticated', to_regprocedure('public.review_summary(uuid,uuid)'), 'EXECUTE'), true), NULL
UNION ALL SELECT 'summary of a listing with no reviews: count 0, no average', EXISTS (SELECT 1 FROM public.review_summary(gen_random_uuid(), NULL) s WHERE s.review_count = 0 AND s.average_stars IS NULL), NULL
UNION ALL SELECT 'rows (expect 0)', (SELECT count(*) FROM public.listing_reviews) = 0, (SELECT count(*) FROM public.listing_reviews);
