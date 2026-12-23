-- 236 (CMD, Dec 22 2026): Pillar VIII, Command. Termaximus's weekly orders to each member's enabled agents.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 236 does not depend on 233 and runs after 235.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant
-- is made (the default grants to anon and authenticated are revoked, as in 232, 234 and 235): only the server (service
-- key) reads and writes this table.
--
-- NAMED (Dec 22 2026, CMD, migration 236). BEFORE:
--   There were no orders. An agent's prompt carried its applied lessons (234's agent_lessons) and nothing set its week's
--   work.
--
-- WHAT CHANGES
--   236a  agent_orders: one row per member per week per agent (waiting, active, cancelled or superseded).
--         cancelled_from remembers whether a cancelled order was waiting or active, so Restore puts it back exactly.
--   Until this runs, GET /api/orders and the order moves answer 503 "not available just now", no agent prompt carries
--   an order, and everything else is unchanged.

-- ── 236a ── agent_orders ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.agent_orders (
  id               uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  week_start       date        NOT NULL,
  agent_type       text        NOT NULL,
  title            text        NOT NULL,
  body             text        NOT NULL,
  measure_label    text        NULL,
  measure_baseline text        NULL,
  why              text        NULL,
  status           text        NOT NULL DEFAULT 'waiting',
  cancelled_from   text        NULL,
  edited           boolean     NOT NULL DEFAULT false,
  model            text        NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.agent_orders DROP CONSTRAINT IF EXISTS agent_orders_title_chk;
ALTER TABLE public.agent_orders ADD CONSTRAINT agent_orders_title_chk CHECK (char_length(title) BETWEEN 1 AND 120);
ALTER TABLE public.agent_orders DROP CONSTRAINT IF EXISTS agent_orders_body_chk;
ALTER TABLE public.agent_orders ADD CONSTRAINT agent_orders_body_chk CHECK (char_length(body) BETWEEN 1 AND 300);
ALTER TABLE public.agent_orders DROP CONSTRAINT IF EXISTS agent_orders_status_chk;
ALTER TABLE public.agent_orders ADD CONSTRAINT agent_orders_status_chk CHECK (status IN ('waiting', 'active', 'cancelled', 'superseded'));
ALTER TABLE public.agent_orders DROP CONSTRAINT IF EXISTS agent_orders_cancelled_from_chk;
ALTER TABLE public.agent_orders ADD CONSTRAINT agent_orders_cancelled_from_chk CHECK (cancelled_from IS NULL OR cancelled_from IN ('waiting', 'active'));
CREATE UNIQUE INDEX IF NOT EXISTS agent_orders_user_week_agent_key ON public.agent_orders (user_id, week_start, agent_type);
CREATE INDEX IF NOT EXISTS agent_orders_user_status_idx ON public.agent_orders (user_id, status);
ALTER TABLE public.agent_orders ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.agent_orders FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.agent_orders IS '236 (CMD): Termaximus''s weekly order to one of a member''s enabled agents, written Mondays from measured inputs only. Guidance only: it never changes an approval. Server only.';

-- ── 236b ── read only: every row true ────────────────────────────────────────
SELECT 'agent_orders exists' AS check_name, to_regclass('public.agent_orders') IS NOT NULL AS ok
UNION ALL SELECT 'agent_orders has its 15 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_orders' AND c.column_name IN ('id', 'user_id', 'week_start', 'agent_type', 'title', 'body', 'measure_label', 'measure_baseline', 'why', 'status', 'cancelled_from', 'edited', 'model', 'created_at', 'updated_at')) = 15
UNION ALL SELECT 'agent_orders.week_start is a date', (SELECT c.data_type FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_orders' AND c.column_name = 'week_start') = 'date'
UNION ALL SELECT 'agent_orders.status defaults to waiting', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_orders' AND c.column_name = 'status' AND c.is_nullable = 'NO' AND c.column_default LIKE '''waiting''%')
UNION ALL SELECT 'agent_orders.edited is boolean, not null, default false', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_orders' AND c.column_name = 'edited' AND c.data_type = 'boolean' AND c.is_nullable = 'NO' AND c.column_default = 'false')
UNION ALL SELECT 'agent_orders has its 4 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.agent_orders') AND k.conname IN ('agent_orders_title_chk', 'agent_orders_body_chk', 'agent_orders_status_chk', 'agent_orders_cancelled_from_chk')) = 4
UNION ALL SELECT 'agent_orders_user_week_agent_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'agent_orders_user_week_agent_key' AND d.indisunique)
UNION ALL SELECT 'agent_orders_user_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'agent_orders_user_status_idx')
UNION ALL SELECT 'agent_orders has RLS on', (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.agent_orders'))
UNION ALL SELECT 'agent_orders has no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = 'agent_orders') = 0
UNION ALL SELECT 'anon cannot read agent_orders', NOT has_table_privilege('anon', 'public.agent_orders', 'SELECT')
UNION ALL SELECT 'authenticated cannot read agent_orders', NOT has_table_privilege('authenticated', 'public.agent_orders', 'SELECT');
