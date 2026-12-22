-- 235 (SB, Dec 21 2026): Stage B, the Operator. The member's freedom number and goal ledger, Termaximus's proposals
-- (act by approval), the connection health check, Activate BizForce, the morning brief and the council's alerts, and the
-- web search count on the model_calls ledger.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 235 does not depend on 233 and runs after 234.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on for every new table with no
-- policies, and no grant is made (the default grants to anon and authenticated are revoked, as in 232 and 234): only the
-- server (service key) reads and writes these tables.
--
-- NAMED (Dec 21 2026, SB, migration 235). BEFORE:
--   No member had a freedom number; MONEY NOW read the gap from business_profiles.revenue_goal only.
--   There was no goal ledger, no Termaximus proposal, no stored connection health, no Activate switch, no morning brief
--   and no council alert.
--   model_calls counted tokens only; TM's daily web search count lived in termaximus_web_searches (it stays, unused by
--   the Oracle once SB deploys).
--   push_subscriptions already exists (migration 048) and is NOT created here.
--
-- WHAT CHANGES
--   235a  member_freedom: one row per member (the freedom number in cents).
--   235b  member_goals: the goal ledger (at most 25 active per member, held by the server).
--   235c  termaximus_proposals: one row per action Termaximus proposed (pending until the member decides).
--   235d  connection_health: one row per member per connection (healthy, needs, off, unknown).
--   235e  member_activation: one row per member (Activate BizForce, the brief time, alerts, phone notifications).
--   235f  council_briefs: one morning brief per member per day.
--   235g  council_alerts: the council's alerts, one per member per dedupe key.
--   235h  model_calls.web_searches: the web searches each model call made (0 when none).
--   Until this runs, each new feature answers "not available just now" and everything else is unchanged.

-- ── 235a ── member_freedom ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.member_freedom (
  user_id uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  freedom_cents bigint NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.member_freedom DROP CONSTRAINT IF EXISTS member_freedom_cents_chk;
ALTER TABLE public.member_freedom ADD CONSTRAINT member_freedom_cents_chk CHECK (freedom_cents > 0);
ALTER TABLE public.member_freedom ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.member_freedom FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.member_freedom IS '235 (SB): the member''s freedom number, in cents a month. Server only.';

-- ── 235b ── member_goals ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.member_goals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  title text NOT NULL,
  target_value numeric(14,2) NOT NULL,
  unit text NOT NULL,
  deadline date,
  source text NOT NULL DEFAULT 'manual',
  source_ref text,
  manual_progress numeric(14,2),
  status text NOT NULL DEFAULT 'active',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.member_goals DROP CONSTRAINT IF EXISTS member_goals_title_chk;
ALTER TABLE public.member_goals ADD CONSTRAINT member_goals_title_chk CHECK (char_length(title) BETWEEN 1 AND 120);
ALTER TABLE public.member_goals DROP CONSTRAINT IF EXISTS member_goals_target_chk;
ALTER TABLE public.member_goals ADD CONSTRAINT member_goals_target_chk CHECK (target_value > 0);
ALTER TABLE public.member_goals DROP CONSTRAINT IF EXISTS member_goals_unit_chk;
ALTER TABLE public.member_goals ADD CONSTRAINT member_goals_unit_chk CHECK (unit IN ('usd_month', 'usd', 'count'));
ALTER TABLE public.member_goals DROP CONSTRAINT IF EXISTS member_goals_source_chk;
ALTER TABLE public.member_goals ADD CONSTRAINT member_goals_source_chk CHECK (source IN ('manual', 'revenue_month', 'orders_count', 'listing_revenue'));
ALTER TABLE public.member_goals DROP CONSTRAINT IF EXISTS member_goals_status_chk;
ALTER TABLE public.member_goals ADD CONSTRAINT member_goals_status_chk CHECK (status IN ('active', 'done', 'archived'));
CREATE INDEX IF NOT EXISTS member_goals_user_status_idx ON public.member_goals (user_id, status);
ALTER TABLE public.member_goals ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.member_goals FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.member_goals IS '235 (SB): the member''s goal ledger; progress is computed by the server from measured data, or manual_progress. Server only.';

-- ── 235c ── termaximus_proposals ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.termaximus_proposals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  oracle_message_id uuid,
  agent_type text NOT NULL,
  action text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending',
  member_note text,
  agent_proposal_id uuid,
  resurface_on date,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.termaximus_proposals DROP CONSTRAINT IF EXISTS termaximus_proposals_status_chk;
ALTER TABLE public.termaximus_proposals ADD CONSTRAINT termaximus_proposals_status_chk CHECK (status IN ('pending', 'approved', 'changed', 'later', 'dispatched', 'failed'));
ALTER TABLE public.termaximus_proposals DROP CONSTRAINT IF EXISTS termaximus_proposals_note_chk;
ALTER TABLE public.termaximus_proposals ADD CONSTRAINT termaximus_proposals_note_chk CHECK (member_note IS NULL OR char_length(member_note) < 201);
CREATE INDEX IF NOT EXISTS termaximus_proposals_user_status_idx ON public.termaximus_proposals (user_id, status);
ALTER TABLE public.termaximus_proposals ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.termaximus_proposals FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.termaximus_proposals IS '235 (SB): an action Termaximus proposed for a named agent; nothing runs until the member approves. Server only.';

-- ── 235d ── connection_health ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.connection_health (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  service text NOT NULL,
  status text NOT NULL,
  detail text,
  checked_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS connection_health_user_service_key ON public.connection_health (user_id, service);
ALTER TABLE public.connection_health DROP CONSTRAINT IF EXISTS connection_health_status_chk;
ALTER TABLE public.connection_health ADD CONSTRAINT connection_health_status_chk CHECK (status IN ('healthy', 'needs', 'off', 'unknown'));
ALTER TABLE public.connection_health ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.connection_health FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.connection_health IS '235 (SB): the last health check of each of the member''s own connections; never a credential. Server only.';

-- ── 235e ── member_activation ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.member_activation (
  user_id uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  active boolean NOT NULL DEFAULT false,
  activated_at timestamptz,
  paused_at timestamptz,
  brief_time text NOT NULL DEFAULT '07:00',
  timezone text NOT NULL DEFAULT 'America/Los_Angeles',
  alerts boolean NOT NULL DEFAULT true,
  push boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.member_activation DROP CONSTRAINT IF EXISTS member_activation_brief_chk;
ALTER TABLE public.member_activation ADD CONSTRAINT member_activation_brief_chk CHECK (brief_time IN ('06:00', '07:00', '08:00', 'off'));
ALTER TABLE public.member_activation ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.member_activation FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.member_activation IS '235 (SB): Activate BizForce. Active lets the member''s already-enabled agents, the brief and the alerts run; it never enables an agent. Server only.';

-- ── 235f ── council_briefs ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.council_briefs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  brief_date date NOT NULL,
  lines jsonb NOT NULL DEFAULT '[]'::jsonb,
  model text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS council_briefs_user_date_key ON public.council_briefs (user_id, brief_date);
ALTER TABLE public.council_briefs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.council_briefs FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.council_briefs IS '235 (SB): one morning brief per member per day (up to 3 lines from measured overnight events). Server only.';

-- ── 235g ── council_alerts ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.council_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  kind text NOT NULL,
  body text NOT NULL,
  link text,
  dedupe_key text NOT NULL,
  seen boolean NOT NULL DEFAULT false,
  pushed boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS council_alerts_user_dedupe_key ON public.council_alerts (user_id, dedupe_key);
ALTER TABLE public.council_alerts DROP CONSTRAINT IF EXISTS council_alerts_kind_chk;
ALTER TABLE public.council_alerts ADD CONSTRAINT council_alerts_kind_chk CHECK (kind IN ('connection', 'hot_lead', 'goal_stalled', 'proposal_waiting'));
ALTER TABLE public.council_alerts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.council_alerts FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.council_alerts IS '235 (SB): an alert written from a template in Termaximus''s voice (no model call), once per dedupe key. Server only.';

-- ── 235h ── model_calls.web_searches ─────────────────────────────────────────
ALTER TABLE public.model_calls ADD COLUMN IF NOT EXISTS web_searches integer NOT NULL DEFAULT 0;
COMMENT ON COLUMN public.model_calls.web_searches IS '235 (SB): web searches this call made (usage.server_tool_use.web_search_requests); 0 when none or not reported.';

-- ── 235i ── read only: every row true ────────────────────────────────────────
SELECT 'member_freedom exists' AS check_name, to_regclass('public.member_freedom') IS NOT NULL AS ok
UNION ALL SELECT 'member_goals exists', to_regclass('public.member_goals') IS NOT NULL
UNION ALL SELECT 'termaximus_proposals exists', to_regclass('public.termaximus_proposals') IS NOT NULL
UNION ALL SELECT 'connection_health exists', to_regclass('public.connection_health') IS NOT NULL
UNION ALL SELECT 'member_activation exists', to_regclass('public.member_activation') IS NOT NULL
UNION ALL SELECT 'council_briefs exists', to_regclass('public.council_briefs') IS NOT NULL
UNION ALL SELECT 'council_alerts exists', to_regclass('public.council_alerts') IS NOT NULL
UNION ALL SELECT 'member_freedom has its 3 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_freedom' AND c.column_name IN ('user_id', 'freedom_cents', 'updated_at')) = 3
UNION ALL SELECT 'member_freedom.freedom_cents is bigint', (SELECT c.data_type FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_freedom' AND c.column_name = 'freedom_cents') = 'bigint'
UNION ALL SELECT 'member_goals has its 12 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_goals' AND c.column_name IN ('id', 'user_id', 'title', 'target_value', 'unit', 'deadline', 'source', 'source_ref', 'manual_progress', 'status', 'created_at', 'updated_at')) = 12
UNION ALL SELECT 'member_goals.target_value is numeric(14,2)', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_goals' AND c.column_name = 'target_value' AND c.numeric_precision = 14 AND c.numeric_scale = 2)
UNION ALL SELECT 'termaximus_proposals has its 12 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'termaximus_proposals' AND c.column_name IN ('id', 'user_id', 'oracle_message_id', 'agent_type', 'action', 'details', 'status', 'member_note', 'agent_proposal_id', 'resurface_on', 'created_at', 'updated_at')) = 12
UNION ALL SELECT 'connection_health has its 6 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'connection_health' AND c.column_name IN ('id', 'user_id', 'service', 'status', 'detail', 'checked_at')) = 6
UNION ALL SELECT 'member_activation has its 9 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_activation' AND c.column_name IN ('user_id', 'active', 'activated_at', 'paused_at', 'brief_time', 'timezone', 'alerts', 'push', 'updated_at')) = 9
UNION ALL SELECT 'council_briefs has its 6 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'council_briefs' AND c.column_name IN ('id', 'user_id', 'brief_date', 'lines', 'model', 'created_at')) = 6
UNION ALL SELECT 'council_alerts has its 9 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'council_alerts' AND c.column_name IN ('id', 'user_id', 'kind', 'body', 'link', 'dedupe_key', 'seen', 'pushed', 'created_at')) = 9
UNION ALL SELECT 'model_calls.web_searches is an integer, not null, default 0', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'model_calls' AND c.column_name = 'web_searches' AND c.data_type = 'integer' AND c.is_nullable = 'NO' AND c.column_default = '0')
UNION ALL SELECT 'connection_health_user_service_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'connection_health_user_service_key' AND d.indisunique)
UNION ALL SELECT 'council_briefs_user_date_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'council_briefs_user_date_key' AND d.indisunique)
UNION ALL SELECT 'council_alerts_user_dedupe_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'council_alerts_user_dedupe_key' AND d.indisunique)
UNION ALL SELECT 'member_goals_user_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'member_goals_user_status_idx')
UNION ALL SELECT 'termaximus_proposals_user_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'termaximus_proposals_user_status_idx')
UNION ALL SELECT 'member_freedom_cents_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_freedom') AND k.conname = 'member_freedom_cents_chk') = 1
UNION ALL SELECT 'member_goals has its 5 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_goals') AND k.conname IN ('member_goals_title_chk', 'member_goals_target_chk', 'member_goals_unit_chk', 'member_goals_source_chk', 'member_goals_status_chk')) = 5
UNION ALL SELECT 'termaximus_proposals has its 2 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.termaximus_proposals') AND k.conname IN ('termaximus_proposals_status_chk', 'termaximus_proposals_note_chk')) = 2
UNION ALL SELECT 'connection_health_status_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.connection_health') AND k.conname = 'connection_health_status_chk') = 1
UNION ALL SELECT 'member_activation_brief_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_activation') AND k.conname = 'member_activation_brief_chk') = 1
UNION ALL SELECT 'council_alerts_kind_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.council_alerts') AND k.conname = 'council_alerts_kind_chk') = 1
UNION ALL SELECT 'the seven tables have RLS on', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.member_freedom'), to_regclass('public.member_goals'), to_regclass('public.termaximus_proposals'), to_regclass('public.connection_health'), to_regclass('public.member_activation'), to_regclass('public.council_briefs'), to_regclass('public.council_alerts')) AND c.relrowsecurity) = 7
UNION ALL SELECT 'the seven tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('member_freedom', 'member_goals', 'termaximus_proposals', 'connection_health', 'member_activation', 'council_briefs', 'council_alerts')) = 0
UNION ALL SELECT 'push_subscriptions (048) is still there', to_regclass('public.push_subscriptions') IS NOT NULL
UNION ALL SELECT 'anon cannot read member_freedom', NOT has_table_privilege('anon', 'public.member_freedom', 'SELECT')
UNION ALL SELECT 'authenticated cannot read termaximus_proposals', NOT has_table_privilege('authenticated', 'public.termaximus_proposals', 'SELECT');
