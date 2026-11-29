-- 210 (CB1B, Nov 28 2026): a conversation names the listing it is about.
--
-- THE OWNER'S CHOICE A (Nov 28 2026, verbatim): "Let free accounts start a conversation with a seller about a listing (only
-- from a listing, rate-limited)."
--
-- PASTE-SAFE. The owner pastes 210a into the Supabase SQL editor on its own, then 210b (read-only). No DO blocks, no
-- BEGIN/COMMIT. Until 210a is applied, a free account's start from a listing is refused ("cannot be started just now",
-- nothing sent) and every other message works as before (lib/sellerMessage.js).
--
-- WHAT EACH PART DOES
--   210a  listing_conversations: one row per buyer and seller, made when someone messages a seller from one of that seller's
--         listings (lib/sellerMessage.js). listing_id is the latest listing named. A free account may reply only in a
--         conversation it has a row for (or where a member wrote first, as before), and starts at most 5 a day (created_at).
--         Both go with either account; the listing going leaves the row with no listing. Server only (RLS on, no grants).
--   210b  read-only: the table, its key and its policies as they now stand.


-- ── 210a ── listing_conversations ─────────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.listing_conversations (
  buyer_id   uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  seller_id  uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  listing_id uuid REFERENCES public.marketplace_listings(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (buyer_id, seller_id),
  CHECK (buyer_id <> seller_id)
);
CREATE INDEX IF NOT EXISTS listing_conversations_buyer_created_idx ON public.listing_conversations (buyer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS listing_conversations_seller_idx ON public.listing_conversations (seller_id);
ALTER TABLE public.listing_conversations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.listing_conversations FROM anon, authenticated;

COMMENT ON TABLE public.listing_conversations IS
  'Which listing a conversation is about: one row per buyer and seller (lib/sellerMessage.js). A free account starts one only from a public listing of the seller, at most 5 a day. Migration 210 (CB1B). Server only.';


-- 210b is read-only; it is a comment here so the migration changes only what it means to. Expected: one row,
-- rls true, the five columns, the key (buyer_id, seller_id), and no policy.
-- SELECT c.relname, c.relrowsecurity AS rls,
--        (SELECT string_agg(a.attname, ', ' ORDER BY a.attnum) FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns,
--        (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'p') AS primary_key,
--        (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) AS policies
-- FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
-- WHERE n.nspname = 'public' AND c.relname = 'listing_conversations';
