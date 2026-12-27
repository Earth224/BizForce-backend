-- 242 (SL, Dec 26 2026): Signal Lift: each member's settings, and the posts that crossed the line.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. It needs only public.users and public.posts and may
-- run in any order with 233, 239, 240 and 241.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant is
-- made (the default grants to anon and authenticated are revoked): only the server (service key) reads and writes these.
--
-- NAMED (SL 2026-12-26, migration 242). BEFORE: no Signal Lift settings and no record of a post that crossed the line.
--
-- WHAT CHANGES
--   242a  signal_lift_settings: one row per member who has opened the switches. No row means everything as the defaults: off.
--   242b  post_lifts: one row per post that reached 100. lifted_at is when it was first lifted; unlifted_at is set while its page
--         is down (the member turned it off, or the post may no longer be shown) and cleared when it goes up again.
--         crossposts is one entry per platform: posted, waiting, skipped or failed, with the reason and the time.
--   Until this runs the settings answer "not ready", nothing is scored into a table and the job skips.
--   ENABLE_SIGNAL_LIFT stays off until the owner switches it on.

-- ── 242a ── signal_lift_settings ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.signal_lift_settings (
  user_id          uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  master           boolean     NOT NULL DEFAULT false,
  web              boolean     NOT NULL DEFAULT true,
  shop             boolean     NOT NULL DEFAULT true,
  live             boolean     NOT NULL DEFAULT true,
  "cross"          boolean     NOT NULL DEFAULT false,
  cross_platforms  text[]      NOT NULL DEFAULT '{}',
  updated_at       timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.signal_lift_settings DROP CONSTRAINT IF EXISTS signal_lift_settings_platforms_chk;
ALTER TABLE public.signal_lift_settings ADD CONSTRAINT signal_lift_settings_platforms_chk CHECK (
  cross_platforms <@ ARRAY['instagram', 'tiktok', 'youtube', 'facebook', 'bluesky', 'mastodon']::text[]
  AND array_position(cross_platforms, NULL) IS NULL);
ALTER TABLE public.signal_lift_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.signal_lift_settings FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.signal_lift_settings IS '242 (SL): each member''s Signal Lift switches. Off until the member turns it on. Server only.';

-- ── 242b ── post_lifts ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.post_lifts (
  post_id      uuid        PRIMARY KEY REFERENCES public.posts(id) ON DELETE CASCADE,
  user_id      uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  score        integer     NOT NULL,
  crossed_at   timestamptz NOT NULL,
  lifted_at    timestamptz NULL,
  unlifted_at  timestamptz NULL,
  indexnow_at  timestamptz NULL,
  crossposts   jsonb       NOT NULL DEFAULT '{}'::jsonb,
  updated_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.post_lifts DROP CONSTRAINT IF EXISTS post_lifts_score_chk;
ALTER TABLE public.post_lifts ADD CONSTRAINT post_lifts_score_chk CHECK (score > 0);
ALTER TABLE public.post_lifts DROP CONSTRAINT IF EXISTS post_lifts_crossposts_chk;
ALTER TABLE public.post_lifts ADD CONSTRAINT post_lifts_crossposts_chk CHECK (jsonb_typeof(crossposts) = 'object');
CREATE INDEX IF NOT EXISTS post_lifts_user_idx ON public.post_lifts (user_id, crossed_at);
ALTER TABLE public.post_lifts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.post_lifts FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.post_lifts IS '242 (SL): the posts that reached 100 points from real people, and what happened to each. Server only.';

-- ── 242c ── read only: every row true ────────────────────────────────────────
SELECT 'signal_lift_settings exists' AS check_name, to_regclass('public.signal_lift_settings') IS NOT NULL AS ok
UNION ALL SELECT 'post_lifts exists', to_regclass('public.post_lifts') IS NOT NULL
UNION ALL SELECT 'signal_lift_settings has its 8 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'signal_lift_settings' AND c.is_nullable = 'NO' AND c.column_name IN ('user_id', 'master', 'web', 'shop', 'live', 'cross', 'cross_platforms', 'updated_at')) = 8
UNION ALL SELECT 'the master switch and cross-posting are off by default', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'signal_lift_settings' AND c.column_name IN ('master', 'cross') AND c.column_default = 'false') = 2
UNION ALL SELECT 'post_lifts has its 9 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'post_lifts' AND c.column_name IN ('post_id', 'user_id', 'score', 'crossed_at', 'lifted_at', 'unlifted_at', 'indexnow_at', 'crossposts', 'updated_at')) = 9
UNION ALL SELECT 'the three rules exist', (SELECT count(*) FROM pg_constraint k WHERE k.contype = 'c' AND k.conname IN ('signal_lift_settings_platforms_chk', 'post_lifts_score_chk', 'post_lifts_crossposts_chk')) = 3
UNION ALL SELECT 'RLS is on for both', (SELECT count(*) FROM pg_class t WHERE t.oid IN (to_regclass('public.signal_lift_settings'), to_regclass('public.post_lifts')) AND t.relrowsecurity) = 2
UNION ALL SELECT 'no policies on either', NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('signal_lift_settings', 'post_lifts'))
UNION ALL SELECT 'no grants to anon or authenticated', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants g WHERE g.table_schema = 'public' AND g.table_name IN ('signal_lift_settings', 'post_lifts') AND g.grantee IN ('anon', 'authenticated', 'PUBLIC'));
