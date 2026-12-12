-- 220_lg_live_gifts.sql  (LG, Dec 12 2026): Live USD gifts, the record of each gift sent.
-- One new table, live_gift_sends. Paste 220a to 220e in order; 220e is read only and every row should say true.
-- Paste-safe: plain statements only, no blocks or transactions; IF NOT EXISTS everywhere; the CHECK is dropped IF EXISTS, then added by name.

-- ── 220a ── live_gift_sends: one row per gift sent on Live (LG, Dec 12 2026) ──
CREATE TABLE IF NOT EXISTS public.live_gift_sends (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  live_id     uuid        REFERENCES public.live_streams(id) ON DELETE SET NULL,
  sender_id   uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  host_id     uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  gift_id     text        NOT NULL,
  price_usd   integer     NOT NULL,
  status      text        NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- ── 220b ── the status rule: only 'test', 'paid' or 'refunded' ──
ALTER TABLE public.live_gift_sends
  DROP CONSTRAINT IF EXISTS live_gift_sends_status_check,
  ADD CONSTRAINT live_gift_sends_status_check CHECK (status IN ('test','paid','refunded'));

-- ── 220c ── the two indexes: a live's gifts, newest first; a host's gifts, newest first ──
CREATE INDEX IF NOT EXISTS live_gift_sends_live_created_idx ON public.live_gift_sends (live_id, created_at DESC);
CREATE INDEX IF NOT EXISTS live_gift_sends_host_created_idx ON public.live_gift_sends (host_id, created_at DESC);

-- ── 220d ── RLS on, no grants: only the server (service_role) reads or writes it ──
ALTER TABLE public.live_gift_sends ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_gift_sends FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.live_gift_sends IS
  'One row per gift sent on BizForce Live (LG). status test (the test account while gifts are off; never counted as money), paid or refunded. price_usd from the server catalog, never the client. live_id is set null if the stream is deleted, so money records are kept. RLS on, no policies, no grants. Migration 220.';

-- ── 220e ── read only: every row should say true, and the row count 0 ──
SELECT 'column id uuid, default gen_random_uuid' AS item, EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'id' AND data_type = 'uuid' AND column_default LIKE 'gen_random_uuid%') AS ok, NULL::bigint AS n
UNION ALL SELECT 'column live_id uuid, nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'live_id' AND data_type = 'uuid' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'live_id references live_streams(id) on delete set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_sends') AND k.contype = 'f' AND k.confrelid = to_regclass('public.live_streams') AND k.confdeltype = 'n'), NULL
UNION ALL SELECT 'column sender_id uuid', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'sender_id' AND data_type = 'uuid'), NULL
UNION ALL SELECT 'column host_id uuid', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'host_id' AND data_type = 'uuid'), NULL
UNION ALL SELECT 'sender_id and host_id reference users(id) on delete set null', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_sends') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND k.confdeltype = 'n') = 2, NULL
UNION ALL SELECT 'column gift_id text not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'gift_id' AND data_type = 'text' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column price_usd integer not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'price_usd' AND data_type = 'integer' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column status text not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'status' AND data_type = 'text' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column created_at timestamptz not null default now()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND column_name = 'created_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO' AND column_default = 'now()'), NULL
UNION ALL SELECT 'index (live_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_gift_sends' AND indexname = 'live_gift_sends_live_created_idx' AND indexdef LIKE '%(live_id, created_at DESC)%'), NULL
UNION ALL SELECT 'index (host_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_gift_sends' AND indexname = 'live_gift_sends_host_created_idx' AND indexdef LIKE '%(host_id, created_at DESC)%'), NULL
UNION ALL SELECT 'status rule: test, paid, refunded only', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_gift_sends') AND k.conname = 'live_gift_sends_status_check' AND pg_get_constraintdef(k.oid) LIKE '%test%paid%refunded%'), NULL
UNION ALL SELECT 'RLS on', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.live_gift_sends')), false), NULL
UNION ALL SELECT 'anon and authenticated have no grants', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'live_gift_sends' AND grantee IN ('anon', 'authenticated')), NULL
UNION ALL SELECT 'rows (expect 0)', (SELECT count(*) FROM public.live_gift_sends) = 0, (SELECT count(*) FROM public.live_gift_sends);

