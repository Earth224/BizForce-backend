-- 238 (FW, Dec 23 2026): Stage E1, the first win in 10 minutes. One row per member: when the first-visit flow on the Oracle
-- page started and finished (or was skipped), each council step's state and the result the member was handed.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 238 does not depend on 233 and runs after 237.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant
-- is made (the default grants to anon and authenticated are revoked, as in 236 and 237): only the server (service key)
-- reads and writes this table.
--
-- NAMED (Dec 23 2026, FW, migration 238). BEFORE:
--   There was no first-visit flow: a new member met the Oracle's greeting and the Activate card on the dashboard.
--
-- WHAT CHANGES
--   238a  first_win: started_at (Begin tapped), finished_at (the result ready), skipped, steps (each council step's
--         state: working, done or failed), result (the proposal id, the leads shown, the phrase and the move).
--   Until this runs, GET /api/first-win answers show: false, the other first-win routes answer 503 "not available just
--   now", and the Oracle page is unchanged. ENABLE_FIRST_WIN stays off until the owner switches it on.

-- ── 238a ── first_win ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.first_win (
  user_id      uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  started_at   timestamptz NULL,
  finished_at  timestamptz NULL,
  skipped      boolean     NOT NULL DEFAULT false,
  steps        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  result       jsonb       NOT NULL DEFAULT '{}'::jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.first_win DROP CONSTRAINT IF EXISTS first_win_json_chk;
ALTER TABLE public.first_win ADD CONSTRAINT first_win_json_chk CHECK (jsonb_typeof(steps) = 'object' AND jsonb_typeof(result) = 'object');
ALTER TABLE public.first_win DROP CONSTRAINT IF EXISTS first_win_order_chk;
ALTER TABLE public.first_win ADD CONSTRAINT first_win_order_chk CHECK (finished_at IS NULL OR (started_at IS NOT NULL AND NOT (finished_at < started_at)));
ALTER TABLE public.first_win ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.first_win FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.first_win IS '238 (FW): the first-visit flow on the Oracle page, one row per member: started, finished or skipped, each council step''s state and the measured result. Server only.';

-- ── 238b ── read only: every row true ────────────────────────────────────────
SELECT 'first_win exists' AS check_name, to_regclass('public.first_win') IS NOT NULL AS ok
UNION ALL SELECT 'first_win has its 8 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'first_win' AND c.column_name IN ('user_id', 'started_at', 'finished_at', 'skipped', 'steps', 'result', 'created_at', 'updated_at')) = 8
UNION ALL SELECT 'first_win.user_id is the primary key', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.first_win') AND k.contype = 'p')
UNION ALL SELECT 'first_win.user_id references users on delete cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.first_win') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND k.confdeltype = 'c')
UNION ALL SELECT 'first_win.skipped is boolean, not null, default false', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'first_win' AND c.column_name = 'skipped' AND c.data_type = 'boolean' AND c.is_nullable = 'NO' AND c.column_default = 'false')
UNION ALL SELECT 'first_win.steps and result are jsonb, not null', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'first_win' AND c.column_name IN ('steps', 'result') AND c.data_type = 'jsonb' AND c.is_nullable = 'NO') = 2
UNION ALL SELECT 'first_win has its 2 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.first_win') AND k.conname IN ('first_win_json_chk', 'first_win_order_chk')) = 2
UNION ALL SELECT 'first_win has RLS on', (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.first_win'))
UNION ALL SELECT 'first_win has no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = 'first_win') = 0
UNION ALL SELECT 'anon cannot read first_win', NOT has_table_privilege('anon', 'public.first_win', 'SELECT')
UNION ALL SELECT 'authenticated cannot read first_win', NOT has_table_privilege('authenticated', 'public.first_win', 'SELECT');
