-- 230 (PID, Dec 20 2026): the BizForce ID (real member ID numbers and the card's settings), compatibility readings, and the
-- original photos kept for re-cropping. WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, like 216 to 229.
--
-- NAMED (Dec 20 2026, PID, migration 230). BEFORE:
--   No member ID numbers anywhere; business-id.html edited the old profiles row (business name, city and contact fields).
--   No compatibility readings (only GET /api/synastry/:recordId, against a member's own birth records).
--   bf_profiles kept only the cropped avatar_url and banner_url; the picture a member chose was not kept.
--
-- WHAT CHANGES
--   230a  member_ids: one row per member. id_number is BF-XXXX-XXXX (lib/memberIds.js: Crockford letters and digits, seven
--         random and one check character), unique, never changed and never reused: there is no delete path, and the row is
--         kept after a membership ends. card is the card's settings (colour, imagery, finish, details shown, the details' text,
--         signature style, the ID photo's two URLs, the business card button and compatibility switches), checked against
--         a closed schema by the server on every write and at most 8,192 bytes here.
--   230b  compat_readings: one saved reading per pair of members (user_a is always the smaller id), with the hash of both chart
--         summaries it was made from; the server reuses it until either chart changes. score is 0 to 100. No birth date,
--         time or place is ever stored here.
--   230c  bf_profiles.avatar_original_url and bf_profiles.banner_original_url: the picture the member chose, compressed, kept so
--         Adjust can re-crop it. NULL for every existing row; an https link or NULL.
--   RLS is on for both new tables with no policies, and the default grants to anon and authenticated are revoked: only the server (service key) reads and writes them.
--   Until this runs, every read and write of these tables fails soft in the server: the ID card and compatibility hide
--   themselves, and photo uploads still work without keeping the original.

-- ── 230a ── member_ids ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.member_ids (
  user_id uuid NOT NULL,
  id_number text NOT NULL,
  issued_at timestamptz NOT NULL DEFAULT now(),
  card jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS member_ids_user_id_key ON public.member_ids (user_id);
CREATE UNIQUE INDEX IF NOT EXISTS member_ids_id_number_key ON public.member_ids (id_number);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_id_number_format;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_id_number_format CHECK (id_number ~ '^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$');
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_card_object;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_card_object CHECK (jsonb_typeof(card) = 'object' AND pg_column_size(card) < 8193);
ALTER TABLE public.member_ids ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.member_ids FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.member_ids IS '230 (PID): one permanent BizForce ID number per member (BF-XXXX-XXXX), and the ID card settings. Server only.';

-- ── 230b ── compat_readings ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.compat_readings (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_a uuid NOT NULL,
  user_b uuid NOT NULL,
  chart_hash text NOT NULL,
  score integer NOT NULL,
  subscores jsonb NOT NULL DEFAULT '{}'::jsonb,
  reading jsonb NOT NULL DEFAULT '{}'::jsonb,
  model text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS compat_readings_pair_key ON public.compat_readings (user_a, user_b);
ALTER TABLE public.compat_readings DROP CONSTRAINT IF EXISTS compat_readings_pair_order;
ALTER TABLE public.compat_readings ADD CONSTRAINT compat_readings_pair_order CHECK (user_a < user_b);
ALTER TABLE public.compat_readings DROP CONSTRAINT IF EXISTS compat_readings_score_range;
ALTER TABLE public.compat_readings ADD CONSTRAINT compat_readings_score_range CHECK (score > -1 AND score < 101);
ALTER TABLE public.compat_readings DROP CONSTRAINT IF EXISTS compat_readings_hash_format;
ALTER TABLE public.compat_readings ADD CONSTRAINT compat_readings_hash_format CHECK (chart_hash ~ '^[0-9a-f]{64}$');
ALTER TABLE public.compat_readings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.compat_readings FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.compat_readings IS '230 (PID): one saved compatibility reading per pair of members (user_a < user_b), reused until either chart changes. No birth data. Server only.';

-- ── 230c ── bf_profiles: the original photos ─────────────────────────────────
ALTER TABLE public.bf_profiles ADD COLUMN IF NOT EXISTS avatar_original_url text;
ALTER TABLE public.bf_profiles ADD COLUMN IF NOT EXISTS banner_original_url text;
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_avatar_original_url_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_avatar_original_url_check CHECK (avatar_original_url IS NULL OR (avatar_original_url LIKE 'https://%' AND char_length(avatar_original_url) < 601));
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_banner_original_url_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_banner_original_url_check CHECK (banner_original_url IS NULL OR (banner_original_url LIKE 'https://%' AND char_length(banner_original_url) < 601));
COMMENT ON COLUMN public.bf_profiles.avatar_original_url IS '230 (PID): the profile photo as chosen (compressed), kept so Adjust re-crops the original.';
COMMENT ON COLUMN public.bf_profiles.banner_original_url IS '230 (PID): the banner as chosen (compressed), kept so Adjust re-crops the original.';

-- ── 230d ── read only: every row true ────────────────────────────────────────
SELECT 'member_ids exists' AS check_name, to_regclass('public.member_ids') IS NOT NULL AS ok
UNION ALL SELECT 'member_ids.user_id is unique', to_regclass('public.member_ids_user_id_key') IS NOT NULL
UNION ALL SELECT 'member_ids.id_number is unique', to_regclass('public.member_ids_id_number_key') IS NOT NULL
UNION ALL SELECT 'member_ids_id_number_format exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_ids') AND k.conname = 'member_ids_id_number_format') = 1
UNION ALL SELECT 'member_ids_card_object exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_ids') AND k.conname = 'member_ids_card_object') = 1
UNION ALL SELECT 'every member_ids number has the BF format', NOT EXISTS (SELECT 1 FROM public.member_ids WHERE id_number !~ '^BF-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$')
UNION ALL SELECT 'compat_readings exists', to_regclass('public.compat_readings') IS NOT NULL
UNION ALL SELECT 'compat_readings pair is unique', to_regclass('public.compat_readings_pair_key') IS NOT NULL
UNION ALL SELECT 'compat_readings_pair_order exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.compat_readings') AND k.conname = 'compat_readings_pair_order') = 1
UNION ALL SELECT 'compat_readings_score_range exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.compat_readings') AND k.conname = 'compat_readings_score_range') = 1
UNION ALL SELECT 'compat_readings_hash_format exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.compat_readings') AND k.conname = 'compat_readings_hash_format') = 1
UNION ALL SELECT 'bf_profiles.avatar_original_url is text', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'bf_profiles' AND column_name = 'avatar_original_url' AND data_type = 'text')
UNION ALL SELECT 'bf_profiles.banner_original_url is text', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'bf_profiles' AND column_name = 'banner_original_url' AND data_type = 'text')
UNION ALL SELECT 'both original-photo rules exist', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.bf_profiles') AND k.conname IN ('bf_profiles_avatar_original_url_check', 'bf_profiles_banner_original_url_check')) = 2
UNION ALL SELECT 'RLS on member_ids and compat_readings', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.member_ids'), to_regclass('public.compat_readings')) AND c.relrowsecurity) = 2
UNION ALL SELECT 'no policies on member_ids or compat_readings', NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename IN ('member_ids', 'compat_readings'))
UNION ALL SELECT 'no grants to anon or authenticated on the new tables', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name IN ('member_ids', 'compat_readings') AND grantee IN ('anon', 'authenticated'));
