-- 239 (SD, Dec 24 2026): Stage D, the moat. Collective insights from anonymous totals, the member's own choices on them, the
-- Market search log, referral codes and referrals, and a database guard so each referral reward is paid once.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 is RESERVED for the SNH block and is not used
-- here; 239 does not depend on 233 and runs after 238.
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant
-- is made (the default grants to anon and authenticated are revoked, as in 236, 237 and 238): only the server (service key)
-- reads and writes these tables.
--
-- NAMED (Dec 24 2026, SD, migration 239). BEFORE:
--   No collective insights, no search log (the server searches were not recorded anywhere), no referral codes or
--   referrals, and no guard on a referral reward.
--
-- WHAT CHANGES
--   239a  collective_insights: one anonymous pattern per week, category (NULL = all categories) and pattern. member_count
--         must be 10 or more (> 9). Never a name, an id or one member's numbers: evidence holds totals only.
--   239b  collective_choices: the member's own Apply or Not for me on an insight (the lesson it made, if applied).
--   239c  market_searches: the search text and the searcher (server-side only; never shown, counted only).
--   239d  referral_codes: one code per member. visits counts the join-link visits that reached sign-up, as a number with
--         no identity (NAMED addition: GET /api/referrals "invited" needs somewhere to count; BEFORE: none).
--   239e  referrals: one row per invitee (unique), joined, paid, rewarded or void, the 250 BizCash reward and its ledger row.
--   239f  wallet_transactions_referral_reward_once: at most ONE ledger row per referral reward (type 'reward', description
--         'referral_reward:<referral id>'), the way 201 guards member_welcome. bfc_credit and the type check are unchanged.
--   Until this runs: GET /api/collective, /api/inside-buyers and /api/referrals answer available false, the routes that
--   write answer 503, the search log writes nothing, and every tick skips. ENABLE_COLLECTIVE, ENABLE_INSIDE_BUYERS and
--   ENABLE_REFERRALS stay off until the owner switches them on.

-- ── 239a ── collective_insights ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.collective_insights (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  week_start    date        NOT NULL,
  pattern_key   text        NOT NULL,
  category      text        NULL,
  agent_type    text        NOT NULL,
  title         text        NOT NULL,
  body          text        NOT NULL,
  member_count  integer     NOT NULL,
  evidence      jsonb       NOT NULL DEFAULT '{}'::jsonb,
  created_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.collective_insights DROP CONSTRAINT IF EXISTS collective_insights_k_chk;
ALTER TABLE public.collective_insights ADD CONSTRAINT collective_insights_k_chk CHECK (member_count > 9);
ALTER TABLE public.collective_insights DROP CONSTRAINT IF EXISTS collective_insights_title_chk;
ALTER TABLE public.collective_insights ADD CONSTRAINT collective_insights_title_chk CHECK (char_length(title) > 0 AND char_length(title) < 121);
ALTER TABLE public.collective_insights DROP CONSTRAINT IF EXISTS collective_insights_body_chk;
ALTER TABLE public.collective_insights ADD CONSTRAINT collective_insights_body_chk CHECK (char_length(body) > 0 AND char_length(body) < 301);
ALTER TABLE public.collective_insights DROP CONSTRAINT IF EXISTS collective_insights_week_pattern_category_key;
ALTER TABLE public.collective_insights ADD CONSTRAINT collective_insights_week_pattern_category_key UNIQUE NULLS NOT DISTINCT (week_start, pattern_key, category);
ALTER TABLE public.collective_insights ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.collective_insights FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.collective_insights IS '239 (SD): an anonymous weekly pattern from 10 or more members (test and owner accounts never counted). Totals only: never a name or one member''s numbers. Server only.';

-- ── 239b ── collective_choices ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.collective_choices (
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  insight_id  uuid        NOT NULL REFERENCES public.collective_insights(id) ON DELETE CASCADE,
  choice      text        NOT NULL,
  lesson_id   uuid        NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, insight_id)
);
ALTER TABLE public.collective_choices DROP CONSTRAINT IF EXISTS collective_choices_choice_chk;
ALTER TABLE public.collective_choices ADD CONSTRAINT collective_choices_choice_chk CHECK (choice IN ('applied', 'hidden'));
ALTER TABLE public.collective_choices ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.collective_choices FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.collective_choices IS '239 (SD): a member''s own Apply to my council or Not for me on a collective insight. Server only.';

-- ── 239c ── market_searches ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.market_searches (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid        NULL REFERENCES public.users(id) ON DELETE SET NULL,
  query       text        NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.market_searches DROP CONSTRAINT IF EXISTS market_searches_query_chk;
ALTER TABLE public.market_searches ADD CONSTRAINT market_searches_query_chk CHECK (char_length(query) > 0 AND char_length(query) < 121);
CREATE INDEX IF NOT EXISTS market_searches_created_at_idx ON public.market_searches (created_at);
ALTER TABLE public.market_searches ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.market_searches FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.market_searches IS '239 (SD): Market searches, server-side only. Never shown: other members see a count, never who or what.';

-- ── 239d ── referral_codes ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.referral_codes (
  user_id     uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  code        text        NOT NULL UNIQUE,
  visits      integer     NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.referral_codes DROP CONSTRAINT IF EXISTS referral_codes_code_chk;
ALTER TABLE public.referral_codes ADD CONSTRAINT referral_codes_code_chk CHECK (code ~ '^[a-z0-9-]{3,32}$');
ALTER TABLE public.referral_codes DROP CONSTRAINT IF EXISTS referral_codes_visits_chk;
ALTER TABLE public.referral_codes ADD CONSTRAINT referral_codes_visits_chk CHECK (NOT (visits < 0));
ALTER TABLE public.referral_codes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.referral_codes FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.referral_codes IS '239 (SD): one referral code per member (bizforceai.net/join/<code>) and a visit count with no identity. Server only.';

-- ── 239e ── referrals ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.referrals (
  id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  referrer_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  invitee_id      uuid        NOT NULL UNIQUE REFERENCES public.users(id) ON DELETE CASCADE,
  status          text        NOT NULL DEFAULT 'joined',
  void_reason     text        NULL,
  reward_bizcash  integer     NOT NULL DEFAULT 250,
  rewarded_at     timestamptz NULL,
  wallet_tx_id    text        NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.referrals DROP CONSTRAINT IF EXISTS referrals_status_chk;
ALTER TABLE public.referrals ADD CONSTRAINT referrals_status_chk CHECK (status IN ('joined', 'paid', 'rewarded', 'void'));
ALTER TABLE public.referrals DROP CONSTRAINT IF EXISTS referrals_self_chk;
ALTER TABLE public.referrals ADD CONSTRAINT referrals_self_chk CHECK (referrer_id <> invitee_id);
CREATE INDEX IF NOT EXISTS referrals_referrer_idx ON public.referrals (referrer_id);
ALTER TABLE public.referrals ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.referrals FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.referrals IS '239 (SD): who invited whom (one row per invitee). Rewarded once with 250 BizCash to the referrer after the invitee''s first paid month holds 30 days. Server only.';

-- ── 239f ── one ledger row per referral reward ───────────────────────────────
CREATE UNIQUE INDEX IF NOT EXISTS wallet_transactions_referral_reward_once
  ON public.wallet_transactions (description)
  WHERE type = 'reward' AND description LIKE 'referral\_reward:%';

-- ── 239g ── read only: every row true ────────────────────────────────────────
SELECT 'collective_insights exists' AS check_name, to_regclass('public.collective_insights') IS NOT NULL AS ok
UNION ALL SELECT 'collective_insights has its 10 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'collective_insights' AND c.column_name IN ('id', 'week_start', 'pattern_key', 'category', 'agent_type', 'title', 'body', 'member_count', 'evidence', 'created_at')) = 10
UNION ALL SELECT 'collective_insights has its 4 named constraints', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.collective_insights') AND k.conname IN ('collective_insights_k_chk', 'collective_insights_title_chk', 'collective_insights_body_chk', 'collective_insights_week_pattern_category_key')) = 4
UNION ALL SELECT 'collective_choices exists', to_regclass('public.collective_choices') IS NOT NULL
UNION ALL SELECT 'collective_choices has its choice check', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.collective_choices') AND k.conname = 'collective_choices_choice_chk')
UNION ALL SELECT 'collective_choices primary key is (user_id, insight_id)', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.collective_choices') AND k.contype = 'p' AND array_length(k.conkey, 1) = 2)
UNION ALL SELECT 'market_searches exists', to_regclass('public.market_searches') IS NOT NULL
UNION ALL SELECT 'market_searches has its query check', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.market_searches') AND k.conname = 'market_searches_query_chk')
UNION ALL SELECT 'market_searches is indexed on created_at', to_regclass('public.market_searches_created_at_idx') IS NOT NULL
UNION ALL SELECT 'referral_codes exists', to_regclass('public.referral_codes') IS NOT NULL
UNION ALL SELECT 'referral_codes has its 2 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.referral_codes') AND k.conname IN ('referral_codes_code_chk', 'referral_codes_visits_chk')) = 2
UNION ALL SELECT 'referral_codes.code is unique', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.referral_codes') AND k.contype = 'u')
UNION ALL SELECT 'referrals exists', to_regclass('public.referrals') IS NOT NULL
UNION ALL SELECT 'referrals has its 2 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.referrals') AND k.conname IN ('referrals_status_chk', 'referrals_self_chk')) = 2
UNION ALL SELECT 'referrals.invitee_id is unique', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.referrals') AND k.contype = 'u')
UNION ALL SELECT 'referrals.reward_bizcash defaults to 250', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'referrals' AND c.column_name = 'reward_bizcash' AND c.column_default = '250')
UNION ALL SELECT 'the referral reward is guarded once', to_regclass('public.wallet_transactions_referral_reward_once') IS NOT NULL
UNION ALL SELECT 'the 5 tables have RLS on', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.collective_insights'), to_regclass('public.collective_choices'), to_regclass('public.market_searches'), to_regclass('public.referral_codes'), to_regclass('public.referrals')) AND c.relrowsecurity) = 5
UNION ALL SELECT 'the 5 tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('collective_insights', 'collective_choices', 'market_searches', 'referral_codes', 'referrals')) = 0
UNION ALL SELECT 'anon cannot read the 5 tables', NOT (has_table_privilege('anon', 'public.collective_insights', 'SELECT') OR has_table_privilege('anon', 'public.collective_choices', 'SELECT') OR has_table_privilege('anon', 'public.market_searches', 'SELECT') OR has_table_privilege('anon', 'public.referral_codes', 'SELECT') OR has_table_privilege('anon', 'public.referrals', 'SELECT'))
UNION ALL SELECT 'authenticated cannot read the 5 tables', NOT (has_table_privilege('authenticated', 'public.collective_insights', 'SELECT') OR has_table_privilege('authenticated', 'public.collective_choices', 'SELECT') OR has_table_privilege('authenticated', 'public.market_searches', 'SELECT') OR has_table_privilege('authenticated', 'public.referral_codes', 'SELECT') OR has_table_privilege('authenticated', 'public.referrals', 'SELECT'));
