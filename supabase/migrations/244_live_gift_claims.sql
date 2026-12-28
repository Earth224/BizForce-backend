-- 244 (GIFT, Dec 28 2026): animated gifts on a Live, paid in real USD straight to the host and confirmed by the host.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, before ENABLE_LIVE_GIFTS is set. It does not depend on any
-- other migration that is still waiting and may run in any order with them.
-- Paste-safe: IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS and added by name, no "less or equal" or "greater or
-- equal" operator, no DO block and no BEGIN/COMMIT. No existing table, row or policy is changed.
--
-- NAMED (GIFT 2026-12-28, migration 244). BEFORE: no such table. live_gift_sends (migration 220) is the older gifts feature, still
-- switched off, and is not touched; live_usd_claims (migration 233) stays the support bag's own record.
--
-- BizForce holds no money and takes no share: a row is what the sender says they sent and what the host answered. The ids carry no
-- foreign key, as in gift_reports (migration 232), so a closed account does not take the other member's record with it.
--
-- WHAT IT ADDS
--   244a  live_gift_claims: one row for each gift a viewer says they sent, and its rules.
--   244b  its two indexes.
--   244c  closed to the browser's own roles: row level security on, nothing granted, no policies. Only the server reads or writes it.
--   244d  read only: every row must say true.

-- ── 244a ── live_gift_claims ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_gift_claims (
  id               uuid        DEFAULT gen_random_uuid() PRIMARY KEY,
  live_id          uuid        NOT NULL,
  host_id          uuid        NOT NULL,
  sender_id        uuid        NOT NULL,
  gift_key         text        NOT NULL,
  qty              integer     NOT NULL,
  unit_usd_cents   integer     NOT NULL,
  total_usd_cents  integer     NOT NULL,
  provider         text        NOT NULL,
  status           text        NOT NULL DEFAULT 'pending',
  created_at       timestamptz NOT NULL DEFAULT now(),
  decided_at       timestamptz NULL
);
ALTER TABLE public.live_gift_claims DROP CONSTRAINT IF EXISTS live_gift_claims_gift_chk;
ALTER TABLE public.live_gift_claims ADD CONSTRAINT live_gift_claims_gift_chk CHECK (gift_key IN ('spark', 'opal', 'orbit', 'crown', 'pyramid', 'blacksun', 'phoenix', 'blaster'));
ALTER TABLE public.live_gift_claims DROP CONSTRAINT IF EXISTS live_gift_claims_qty_chk;
ALTER TABLE public.live_gift_claims ADD CONSTRAINT live_gift_claims_qty_chk CHECK (qty IN (1, 5, 10));
ALTER TABLE public.live_gift_claims DROP CONSTRAINT IF EXISTS live_gift_claims_status_chk;
ALTER TABLE public.live_gift_claims ADD CONSTRAINT live_gift_claims_status_chk CHECK (status IN ('pending', 'received', 'not_received'));
ALTER TABLE public.live_gift_claims DROP CONSTRAINT IF EXISTS live_gift_claims_provider_chk;
ALTER TABLE public.live_gift_claims ADD CONSTRAINT live_gift_claims_provider_chk CHECK (provider IN ('cashapp', 'paypal', 'zelle'));
ALTER TABLE public.live_gift_claims DROP CONSTRAINT IF EXISTS live_gift_claims_total_chk;
ALTER TABLE public.live_gift_claims ADD CONSTRAINT live_gift_claims_total_chk CHECK (total_usd_cents = unit_usd_cents * qty);
COMMENT ON TABLE public.live_gift_claims IS '244 (GIFT): a gift in USD a viewer says they sent on a Live, and the host''s answer. BizForce holds no money. Server only.';

-- ── 244b ── its indexes ─────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS live_gift_claims_host_idx ON public.live_gift_claims (host_id, status, created_at);
CREATE INDEX IF NOT EXISTS live_gift_claims_live_idx ON public.live_gift_claims (live_id);

-- ── 244c ── server only ─────────────────────────────────────────────────────
ALTER TABLE public.live_gift_claims ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_gift_claims FROM PUBLIC, anon, authenticated;

-- ── 244d ── read only: every row true ───────────────────────────────────────
SELECT 'live_gift_claims exists with its twelve columns' AS check_name, (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'live_gift_claims' AND c.column_name IN ('id', 'live_id', 'host_id', 'sender_id', 'gift_key', 'qty', 'unit_usd_cents', 'total_usd_cents', 'provider', 'status', 'created_at', 'decided_at')) = 12 AS ok
UNION ALL SELECT 'only decided_at may be empty', (SELECT string_agg(c.column_name, ',') FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'live_gift_claims' AND c.is_nullable = 'YES') = 'decided_at'
UNION ALL SELECT 'the gift rule: the eight gifts', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%gift_key%spark%opal%orbit%crown%pyramid%blacksun%phoenix%blaster%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_claims') AND k.conname = 'live_gift_claims_gift_chk'), false)
UNION ALL SELECT 'the quantity rule: 1, 5 or 10', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%qty%1%5%10%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_claims') AND k.conname = 'live_gift_claims_qty_chk'), false)
UNION ALL SELECT 'the status rule: pending, received or not received', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%status%pending%received%not_received%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_claims') AND k.conname = 'live_gift_claims_status_chk'), false)
UNION ALL SELECT 'the provider rule: Cash App, PayPal or Zelle', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%provider%cashapp%paypal%zelle%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_claims') AND k.conname = 'live_gift_claims_provider_chk'), false)
UNION ALL SELECT 'the total is the price times the quantity', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%total_usd_cents%unit_usd_cents%qty%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_claims') AND k.conname = 'live_gift_claims_total_chk'), false)
UNION ALL SELECT 'the index on host, status and time', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'live_gift_claims_host_idx' AND i.indexdef LIKE '%(host_id, status, created_at)%')
UNION ALL SELECT 'the index on the Live', EXISTS (SELECT 1 FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname = 'live_gift_claims_live_idx' AND i.indexdef LIKE '%(live_id)%')
UNION ALL SELECT 'row level security is on', COALESCE((SELECT r.relrowsecurity FROM pg_class r WHERE r.oid = to_regclass('public.live_gift_claims')), false)
UNION ALL SELECT 'the table has no policies', NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = 'live_gift_claims')
UNION ALL SELECT 'anon and authenticated have no rights on it', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants g WHERE g.table_schema = 'public' AND g.table_name = 'live_gift_claims' AND g.grantee IN ('anon', 'authenticated', 'PUBLIC'));
