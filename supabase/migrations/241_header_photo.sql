-- 241 (POL, Dec 25 2026): the photo on a member's round account button at the top right of Executive HQ.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. It does not depend on 233, 239 or 240 and may run
-- in any order with them.
-- Paste-safe: every column says IF NOT EXISTS, each CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT. No row is changed and no grant is made.
--
-- NAMED (POL 2026-12-25, migration 241). BEFORE: the button showed the member's initials only and nothing was stored.
--   The profile photo is bf_profiles.avatar_url, so the choice lives beside it, not on users.
--   The profile's Layout (Centered, Side) and Top (Banner, Blank) need no column: both are already in
--   bf_profiles.profile_design (migration 156, checked by lib/profileDesign.js).
--
-- WHAT CHANGES
--   241a  bf_profiles.header_photo_mode: 'profile', 'custom' or 'initial'. Null is the initial, today's look.
--   241b  bf_profiles.header_photo_path: the member's own uploaded photo for 'custom' (avatars/<their id>/<file>), else null.
--   Both are private: the public profile's list of columns (server.js BF_PUBLIC_PROFILE_COLUMNS) names neither.

-- ── 241a ── the choice ──────────────────────────────────────────────────────
ALTER TABLE public.bf_profiles ADD COLUMN IF NOT EXISTS header_photo_mode text NULL;
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_header_photo_mode_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_header_photo_mode_check CHECK (header_photo_mode IS NULL OR header_photo_mode IN ('profile', 'custom', 'initial'));
COMMENT ON COLUMN public.bf_profiles.header_photo_mode IS '241 (POL): what the account button shows: profile, custom or initial. Null is the initial.';

-- ── 241b ── the chosen photo ────────────────────────────────────────────────
ALTER TABLE public.bf_profiles ADD COLUMN IF NOT EXISTS header_photo_path text NULL;
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_header_photo_path_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_header_photo_path_check CHECK (header_photo_path IS NULL OR (header_photo_path LIKE 'avatars/%' AND char_length(header_photo_path) < 301));
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_header_photo_pair_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_header_photo_pair_check CHECK (header_photo_mode IS NULL OR header_photo_mode <> 'custom' OR header_photo_path IS NOT NULL);
COMMENT ON COLUMN public.bf_profiles.header_photo_path IS '241 (POL): the storage path (bf-public) of the photo chosen for the account button. Kept when the member goes back to another choice.';

-- ── 241c ── read only: every row true ───────────────────────────────────────
SELECT 'bf_profiles.header_photo_mode exists' AS check_name, EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'bf_profiles' AND c.column_name = 'header_photo_mode' AND c.data_type = 'text' AND c.is_nullable = 'YES') AS ok
UNION ALL SELECT 'bf_profiles.header_photo_path exists', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'bf_profiles' AND c.column_name = 'header_photo_path' AND c.data_type = 'text' AND c.is_nullable = 'YES')
UNION ALL SELECT 'the three header photo rules exist', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.bf_profiles') AND k.contype = 'c' AND k.conname IN ('bf_profiles_header_photo_mode_check', 'bf_profiles_header_photo_path_check', 'bf_profiles_header_photo_pair_check')) = 3
UNION ALL SELECT 'no member has a photo choice without its photo', NOT EXISTS (SELECT 1 FROM public.bf_profiles p WHERE p.header_photo_mode = 'custom' AND p.header_photo_path IS NULL);
