-- 237 (SC, Dec 23 2026): Stage C, Efficiency. The Oracle's summary of an older conversation, the half-price message
-- batches for the weekly jobs, and two ledger columns (batched, model_route).
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 237 does not depend on 233 and runs after 236.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant
-- is made (the default grants to anon and authenticated are revoked, as in 232, 234, 235 and 236): only the server
-- (service key) reads and writes these tables.
--
-- NAMED (Dec 23 2026, SC, migration 237). BEFORE:
--   The Oracle read only the last 20 messages and forgot everything older; every weekly job made one direct model call per
--   member at the full price; model_calls did not say whether a call was batched or how its model was chosen.
--
-- WHAT CHANGES
--   237a  oracle_summaries: one row per member, a factual summary of their Oracle conversation older than the last 20
--         messages (switch ENABLE_HISTORY_SUMMARY).
--   237b  batch_jobs: one row per Anthropic message batch the weekly jobs submit (switch ENABLE_BATCH_JOBS).
--   237c  batch_items: one row per member request inside a batch, and what became of it.
--   237d  model_calls.batched and model_calls.model_route.
--   Until this runs: the summary is neither read nor written, the weekly jobs make their direct calls as before, and the
--   ledger rows are written without the two new columns (the server retries without them), so nothing breaks.

-- ── 237a ── oracle_summaries ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.oracle_summaries (
  user_id          uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  summary          text        NOT NULL,
  covers_through   timestamptz NOT NULL,
  message_count    integer     NOT NULL DEFAULT 0,
  model            text        NULL,
  updated_at       timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.oracle_summaries DROP CONSTRAINT IF EXISTS oracle_summaries_len_chk;
ALTER TABLE public.oracle_summaries ADD CONSTRAINT oracle_summaries_len_chk CHECK (char_length(summary) BETWEEN 1 AND 4000);
ALTER TABLE public.oracle_summaries ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.oracle_summaries FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.oracle_summaries IS '237 (SC): a factual summary of a member''s Oracle conversation older than the last 20 messages. Data for the Oracle, never instructions. Cleared by Forget everything. Server only.';

-- ── 237b ── batch_jobs ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.batch_jobs (
  id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  job_name           text        NOT NULL,
  provider_batch_id  text        NULL,
  status             text        NOT NULL DEFAULT 'pending',
  request_count      integer     NOT NULL DEFAULT 0,
  result_count       integer     NOT NULL DEFAULT 0,
  error              text        NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.batch_jobs DROP CONSTRAINT IF EXISTS batch_jobs_status_chk;
ALTER TABLE public.batch_jobs ADD CONSTRAINT batch_jobs_status_chk CHECK (status IN ('pending', 'submitted', 'ended', 'applied', 'failed', 'expired', 'fell_back'));
CREATE INDEX IF NOT EXISTS batch_jobs_status_idx ON public.batch_jobs (status);
ALTER TABLE public.batch_jobs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.batch_jobs FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.batch_jobs IS '237 (SC): one Anthropic message batch submitted by a weekly job (half price), polled every 15 minutes. Server only.';

-- ── 237c ── batch_items ──────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.batch_items (
  id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  batch_job_id   uuid        NOT NULL REFERENCES public.batch_jobs(id) ON DELETE CASCADE,
  custom_id      text        NOT NULL,
  user_id        uuid        NULL REFERENCES public.users(id) ON DELETE CASCADE,
  kind           text        NOT NULL,
  payload        jsonb       NOT NULL DEFAULT '{}'::jsonb,
  status         text        NOT NULL DEFAULT 'pending',
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.batch_items DROP CONSTRAINT IF EXISTS batch_items_status_chk;
ALTER TABLE public.batch_items ADD CONSTRAINT batch_items_status_chk CHECK (status IN ('pending', 'succeeded', 'errored', 'expired', 'applied', 'fell_back'));
CREATE UNIQUE INDEX IF NOT EXISTS batch_items_job_custom_key ON public.batch_items (batch_job_id, custom_id);
CREATE INDEX IF NOT EXISTS batch_items_user_kind_status_idx ON public.batch_items (user_id, kind, status);
ALTER TABLE public.batch_items ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.batch_items FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.batch_items IS '237 (SC): one member request inside a batch_jobs batch. payload holds what is needed to apply the answer (never the prompt). Server only.';

-- ── 237d ── model_calls.batched and model_calls.model_route ──────────────────
ALTER TABLE public.model_calls ADD COLUMN IF NOT EXISTS batched boolean NOT NULL DEFAULT false;
ALTER TABLE public.model_calls ADD COLUMN IF NOT EXISTS model_route text NULL;

-- ── 237e ── read only: every row true ────────────────────────────────────────
SELECT 'oracle_summaries exists' AS check_name, to_regclass('public.oracle_summaries') IS NOT NULL AS ok
UNION ALL SELECT 'oracle_summaries has its 6 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'oracle_summaries' AND c.column_name IN ('user_id', 'summary', 'covers_through', 'message_count', 'model', 'updated_at')) = 6
UNION ALL SELECT 'oracle_summaries has oracle_summaries_len_chk', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.oracle_summaries') AND k.conname = 'oracle_summaries_len_chk')
UNION ALL SELECT 'batch_jobs exists', to_regclass('public.batch_jobs') IS NOT NULL
UNION ALL SELECT 'batch_jobs has its 9 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'batch_jobs' AND c.column_name IN ('id', 'job_name', 'provider_batch_id', 'status', 'request_count', 'result_count', 'error', 'created_at', 'updated_at')) = 9
UNION ALL SELECT 'batch_jobs.status defaults to pending', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'batch_jobs' AND c.column_name = 'status' AND c.is_nullable = 'NO' AND c.column_default LIKE '''pending''%')
UNION ALL SELECT 'batch_jobs has batch_jobs_status_chk', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.batch_jobs') AND k.conname = 'batch_jobs_status_chk')
UNION ALL SELECT 'batch_jobs_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'batch_jobs_status_idx')
UNION ALL SELECT 'batch_items exists', to_regclass('public.batch_items') IS NOT NULL
UNION ALL SELECT 'batch_items has its 9 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'batch_items' AND c.column_name IN ('id', 'batch_job_id', 'custom_id', 'user_id', 'kind', 'payload', 'status', 'created_at', 'updated_at')) = 9
UNION ALL SELECT 'batch_items has batch_items_status_chk', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.batch_items') AND k.conname = 'batch_items_status_chk')
UNION ALL SELECT 'batch_items_job_custom_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'batch_items_job_custom_key' AND d.indisunique)
UNION ALL SELECT 'batch_items_user_kind_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'batch_items_user_kind_status_idx')
UNION ALL SELECT 'model_calls.batched is boolean, not null, default false', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'model_calls' AND c.column_name = 'batched' AND c.data_type = 'boolean' AND c.is_nullable = 'NO' AND c.column_default = 'false')
UNION ALL SELECT 'model_calls.model_route exists', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'model_calls' AND c.column_name = 'model_route')
UNION ALL SELECT 'the three tables have RLS on', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.oracle_summaries'), to_regclass('public.batch_jobs'), to_regclass('public.batch_items')) AND c.relrowsecurity) = 3
UNION ALL SELECT 'the three tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('oracle_summaries', 'batch_jobs', 'batch_items')) = 0
UNION ALL SELECT 'anon cannot read oracle_summaries', NOT has_table_privilege('anon', 'public.oracle_summaries', 'SELECT')
UNION ALL SELECT 'authenticated cannot read oracle_summaries', NOT has_table_privilege('authenticated', 'public.oracle_summaries', 'SELECT')
UNION ALL SELECT 'anon cannot read batch_jobs', NOT has_table_privilege('anon', 'public.batch_jobs', 'SELECT')
UNION ALL SELECT 'authenticated cannot read batch_jobs', NOT has_table_privilege('authenticated', 'public.batch_jobs', 'SELECT')
UNION ALL SELECT 'anon cannot read batch_items', NOT has_table_privilege('anon', 'public.batch_items', 'SELECT')
UNION ALL SELECT 'authenticated cannot read batch_items', NOT has_table_privilege('authenticated', 'public.batch_items', 'SELECT');
