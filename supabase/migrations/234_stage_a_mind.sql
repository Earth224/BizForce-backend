-- 234 (SA, Dec 21 2026): The Mind of Termaximus, stage A. Ratings of Termaximus's answers, the weekly MONEY NOW brief and
-- each member's three moves, the lessons the council learns from a member's results, the weekly agent scores, and the
-- member's own "analytics autonomy" switch.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 234 does not depend on 233 and may run before or after it (it should run after 230, 231 and 232).
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, RLS is on for every new
-- table with no policies, and no grant is made (the default grants to anon and authenticated are revoked, as in 232): only
-- the server (service key) reads and writes these tables.
--
-- NAMED (Dec 21 2026, SA, migration 234). BEFORE:
--   Nothing stored a member's rating of a Termaximus answer.
--   There was no weekly platform brief and no per-member list of moves.
--   The weekly self-review suggested lessons inside its own row (self_reviews.lessons); nothing kept a lesson's status
--   (waiting, suggested, applied, undone, forgotten), nothing put a lesson into an agent's prompt, and nothing scored an
--   agent week by week.
--   The only autonomy switch was agent_autonomy (agent_type "analytics"), which turns the automatic self-reviews on. It
--   stays exactly as it is: learning_settings.analytics_autonomy is a second, separate switch.
--
-- WHAT CHANGES
--   234a  oracle_ratings: one row per member per rated answer (up or down, reasons, an optional note of at most 200).
--   234b  money_now_briefs: one platform-wide brief per week.
--   234c  money_now_member: one row per member per week (up to 3 moves, the freedom gap in cents when known).
--   234d  agent_lessons: one row per lesson, with its evidence, sample size, status and the agents it is shared with.
--   234e  agent_scores: one row per member, agent and week (a percent, NULL under 5 outcomes).
--   234f  learning_settings: one row per member (analytics_autonomy, default false; no row reads as false).
--   Until this runs, each feature answers "not available just now" and everything else is unchanged.

-- ── 234a ── oracle_ratings ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.oracle_ratings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  message_id uuid NOT NULL,
  rating text NOT NULL,
  reasons text[] NOT NULL DEFAULT '{}',
  note text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS oracle_ratings_user_message_key ON public.oracle_ratings (user_id, message_id);
ALTER TABLE public.oracle_ratings DROP CONSTRAINT IF EXISTS oracle_ratings_rating_chk;
ALTER TABLE public.oracle_ratings ADD CONSTRAINT oracle_ratings_rating_chk CHECK (rating IN ('up', 'down'));
ALTER TABLE public.oracle_ratings DROP CONSTRAINT IF EXISTS oracle_ratings_note_len_chk;
ALTER TABLE public.oracle_ratings ADD CONSTRAINT oracle_ratings_note_len_chk CHECK (note IS NULL OR char_length(note) < 201);
ALTER TABLE public.oracle_ratings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.oracle_ratings FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.oracle_ratings IS '234 (SA): a member''s Helpful / Not quite rating of one Termaximus answer (oracle_messages.id). Server only.';

-- ── 234b ── money_now_briefs ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.money_now_briefs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  week_start date NOT NULL,
  body text NOT NULL,
  model text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS money_now_briefs_week_start_key ON public.money_now_briefs (week_start);
ALTER TABLE public.money_now_briefs ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.money_now_briefs FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.money_now_briefs IS '234 (SA): the weekly platform-wide MONEY NOW brief (how money is being made now). Server only.';

-- ── 234c ── money_now_member ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.money_now_member (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  week_start date NOT NULL,
  moves jsonb NOT NULL DEFAULT '[]'::jsonb,
  gap_cents bigint,
  model text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS money_now_member_user_week_key ON public.money_now_member (user_id, week_start);
ALTER TABLE public.money_now_member ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.money_now_member FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.money_now_member IS '234 (SA): a member''s MONEY NOW moves for one week (up to 3) and the freedom gap, computed in code. Server only.';

-- ── 234d ── agent_lessons ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.agent_lessons (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  agent_type text NOT NULL,
  title text NOT NULL,
  body text NOT NULL,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  sample_size integer NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'waiting',
  shared_with text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  applied_at timestamptz,
  undone_at timestamptz
);
CREATE INDEX IF NOT EXISTS agent_lessons_user_status_idx ON public.agent_lessons (user_id, status);
ALTER TABLE public.agent_lessons DROP CONSTRAINT IF EXISTS agent_lessons_status_chk;
ALTER TABLE public.agent_lessons ADD CONSTRAINT agent_lessons_status_chk CHECK (status IN ('waiting', 'suggested', 'applied', 'undone', 'forgotten'));
ALTER TABLE public.agent_lessons ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.agent_lessons FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.agent_lessons IS '234 (SA): a lesson the council learned from one member''s measured results. Applied lessons go into that agent''s prompt as data. Server only.';

-- ── 234e ── agent_scores ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.agent_scores (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  agent_type text NOT NULL,
  week_start date NOT NULL,
  score numeric(5,2),
  sample_size integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS agent_scores_user_agent_week_key ON public.agent_scores (user_id, agent_type, week_start);
ALTER TABLE public.agent_scores ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.agent_scores FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.agent_scores IS '234 (SA): an agent''s weekly score for one member (approved share plus helpful ratings, a percent; NULL under 5 outcomes). Server only.';

-- ── 234f ── learning_settings ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.learning_settings (
  user_id uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  analytics_autonomy boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.learning_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.learning_settings FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.learning_settings IS '234 (SA): the member''s analytics autonomy switch (agents may apply proven lessons on their own). Separate from agent_autonomy. Server only.';

-- ── 234g ── read only: every row true ────────────────────────────────────────
SELECT 'oracle_ratings exists' AS check_name, to_regclass('public.oracle_ratings') IS NOT NULL AS ok
UNION ALL SELECT 'money_now_briefs exists', to_regclass('public.money_now_briefs') IS NOT NULL
UNION ALL SELECT 'money_now_member exists', to_regclass('public.money_now_member') IS NOT NULL
UNION ALL SELECT 'agent_lessons exists', to_regclass('public.agent_lessons') IS NOT NULL
UNION ALL SELECT 'agent_scores exists', to_regclass('public.agent_scores') IS NOT NULL
UNION ALL SELECT 'learning_settings exists', to_regclass('public.learning_settings') IS NOT NULL
UNION ALL SELECT 'oracle_ratings has its 8 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'oracle_ratings' AND c.column_name IN ('id', 'user_id', 'message_id', 'rating', 'reasons', 'note', 'created_at', 'updated_at')) = 8
UNION ALL SELECT 'oracle_ratings.message_id is uuid like oracle_messages.id', (SELECT c.data_type FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'oracle_ratings' AND c.column_name = 'message_id') = (SELECT c.data_type FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'oracle_messages' AND c.column_name = 'id')
UNION ALL SELECT 'money_now_briefs has its 5 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'money_now_briefs' AND c.column_name IN ('id', 'week_start', 'body', 'model', 'created_at')) = 5
UNION ALL SELECT 'money_now_member has its 7 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'money_now_member' AND c.column_name IN ('id', 'user_id', 'week_start', 'moves', 'gap_cents', 'model', 'created_at')) = 7
UNION ALL SELECT 'agent_lessons has its 13 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_lessons' AND c.column_name IN ('id', 'user_id', 'agent_type', 'title', 'body', 'evidence', 'sample_size', 'status', 'shared_with', 'created_at', 'updated_at', 'applied_at', 'undone_at')) = 13
UNION ALL SELECT 'agent_scores has its 7 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_scores' AND c.column_name IN ('id', 'user_id', 'agent_type', 'week_start', 'score', 'sample_size', 'created_at')) = 7
UNION ALL SELECT 'agent_scores.score is numeric(5,2)', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'agent_scores' AND c.column_name = 'score' AND c.numeric_precision = 5 AND c.numeric_scale = 2)
UNION ALL SELECT 'learning_settings has its 3 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'learning_settings' AND c.column_name IN ('user_id', 'analytics_autonomy', 'updated_at')) = 3
UNION ALL SELECT 'oracle_ratings_user_message_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'oracle_ratings_user_message_key' AND d.indisunique)
UNION ALL SELECT 'money_now_briefs_week_start_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'money_now_briefs_week_start_key' AND d.indisunique)
UNION ALL SELECT 'money_now_member_user_week_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'money_now_member_user_week_key' AND d.indisunique)
UNION ALL SELECT 'agent_scores_user_agent_week_key is unique', EXISTS (SELECT 1 FROM pg_indexes i JOIN pg_class x ON x.relname = i.indexname JOIN pg_index d ON d.indexrelid = x.oid WHERE i.schemaname = 'public' AND i.indexname = 'agent_scores_user_agent_week_key' AND d.indisunique)
UNION ALL SELECT 'agent_lessons_user_status_idx exists', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'agent_lessons_user_status_idx')
UNION ALL SELECT 'oracle_ratings_rating_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.oracle_ratings') AND k.conname = 'oracle_ratings_rating_chk') = 1
UNION ALL SELECT 'oracle_ratings_note_len_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.oracle_ratings') AND k.conname = 'oracle_ratings_note_len_chk') = 1
UNION ALL SELECT 'agent_lessons_status_chk exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.agent_lessons') AND k.conname = 'agent_lessons_status_chk') = 1
UNION ALL SELECT 'the six tables have RLS on', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.oracle_ratings'), to_regclass('public.money_now_briefs'), to_regclass('public.money_now_member'), to_regclass('public.agent_lessons'), to_regclass('public.agent_scores'), to_regclass('public.learning_settings')) AND c.relrowsecurity) = 6
UNION ALL SELECT 'the six tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('oracle_ratings', 'money_now_briefs', 'money_now_member', 'agent_lessons', 'agent_scores', 'learning_settings')) = 0
UNION ALL SELECT 'anon cannot read oracle_ratings', NOT has_table_privilege('anon', 'public.oracle_ratings', 'SELECT')
UNION ALL SELECT 'authenticated cannot read agent_lessons', NOT has_table_privilege('authenticated', 'public.agent_lessons', 'SELECT');
