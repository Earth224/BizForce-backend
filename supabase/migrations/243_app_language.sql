-- 243 (LANG, Dec 26 2026): the language a member uses the app in.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, before ENABLE_APP_LANGUAGES is set. It does not depend
-- on any other migration that is still waiting and may run in any order with them.
-- Paste-safe: the column says IF NOT EXISTS, the CHECK is dropped IF EXISTS and added by name, no "less or equal" or "greater
-- or equal" operator is used, there is no DO block and no BEGIN/COMMIT. No row is changed and no policy is made.
--
-- NAMED (LANG 2026-12-26, migration 243). BEFORE: the interface was in English only and nothing was stored. preferred_language
-- (migration 099) is a different choice, the language the agents write in, and is not touched.
--
-- WHAT CHANGES
--   243a  user_preferences.app_language: 'en', 'es', 'ar' or 'zh'. Null means the member has not chosen.
--   243b  the table stays closed to the browser's own roles, as it is: row level security on, nothing granted.

-- ── 243a ── the choice ──────────────────────────────────────────────────────
ALTER TABLE public.user_preferences ADD COLUMN IF NOT EXISTS app_language text NULL;
ALTER TABLE public.user_preferences DROP CONSTRAINT IF EXISTS user_preferences_app_language_chk;
ALTER TABLE public.user_preferences ADD CONSTRAINT user_preferences_app_language_chk CHECK (app_language IS NULL OR app_language IN ('en', 'es', 'ar', 'zh'));
COMMENT ON COLUMN public.user_preferences.app_language IS '243 (LANG): the language of the interface: en, es, ar or zh. Null is never chosen.';

-- ── 243b ── closed, as before ───────────────────────────────────────────────
ALTER TABLE public.user_preferences ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.user_preferences FROM anon, authenticated;

-- ── 243c ── read only: every row true ───────────────────────────────────────
SELECT 'user_preferences.app_language exists' AS check_name, EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'user_preferences' AND c.column_name = 'app_language' AND c.data_type = 'text' AND c.is_nullable = 'YES') AS ok
UNION ALL SELECT 'its rule exists', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.user_preferences') AND k.contype = 'c' AND k.conname = 'user_preferences_app_language_chk')
UNION ALL SELECT 'row level security is on', COALESCE((SELECT r.relrowsecurity FROM pg_class r WHERE r.oid = to_regclass('public.user_preferences')), false)
UNION ALL SELECT 'the table has no policies', NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = 'user_preferences')
UNION ALL SELECT 'anon and authenticated have no rights on it', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants g WHERE g.table_schema = 'public' AND g.table_name = 'user_preferences' AND g.grantee IN ('anon', 'authenticated'));
