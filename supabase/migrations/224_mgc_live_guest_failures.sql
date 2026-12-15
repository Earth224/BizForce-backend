-- 224 (MGC, Dec 14 2026): failed Live guest connections, counted. WRITTEN ONLY: the owner applies it by hand in the Supabase SQL
-- editor, like 216 to 223.
-- NAMED (Dec 14 2026, MGC, migration 224). BEFORE: no table; failures were not counted anywhere.
--
-- WHY. The owner's answer 1 (Dec 14 2026): no relay at launch ($0). A guest whose network blocks a direct connection sees
-- "Can't connect right now" and stays a viewer; the server counts each such failed join so the owner can see how often it
-- happens (Moderation, Live tab: "Guests who could not connect", this month).
--
-- WHAT IS STORED. One row per failed join: the live and the time, nothing else. No user, no network address, no device.
-- Test accounts are never counted (lib/liveGuests.js). stream_id is set to null if the live row is ever deleted, so the count
-- stays. Before 224 the server counts failures in its own memory only and raises the ops alert schema:224_live_guest_failures.
--
-- PASTE-SAFE, as 223: each part (224a, 224b) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no "less or equal"
-- or "greater or equal" operators, IF NOT EXISTS on what is created. RLS on, no policies, no grants to anon or authenticated.
--
-- WHAT EACH PART DOES
--   224a  live_guest_failures: the table, its index, RLS on, no grants.
--   224b  read only: one row per item, true when it is in place, and the row count (expect 0).

-- ── 224a ── live_guest_failures ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_guest_failures (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  stream_id   uuid        NULL REFERENCES public.live_streams(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS live_guest_failures_created_idx ON public.live_guest_failures (created_at DESC);
ALTER TABLE public.live_guest_failures ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_guest_failures FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.live_guest_failures IS
  'MGC (224): one row per Live guest join whose connection could not be made (no relay at launch): the live and the time only. Never a test account.';

-- ── 224b ── read only: every row true, and 0 rows ────────────────────────────
SELECT 'table live_guest_failures exists' AS item, to_regclass('public.live_guest_failures') IS NOT NULL AS ok, NULL::bigint AS n
UNION ALL SELECT 'exactly 3 columns', (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures') = 3, (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures')
UNION ALL SELECT 'column id uuid not null default gen_random_uuid()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures' AND column_name = 'id' AND data_type = 'uuid' AND is_nullable = 'NO' AND column_default LIKE 'gen_random_uuid()%'), NULL
UNION ALL SELECT 'column stream_id uuid nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures' AND column_name = 'stream_id' AND data_type = 'uuid' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column created_at timestamptz not null default now()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures' AND column_name = 'created_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO' AND column_default = 'now()'), NULL
UNION ALL SELECT 'no user column', NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guest_failures' AND column_name LIKE '%user%'), NULL
UNION ALL SELECT 'stream_id references live_streams, set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guest_failures') AND k.contype = 'f' AND k.confrelid = to_regclass('public.live_streams') AND pg_get_constraintdef(k.oid) LIKE '%ON DELETE SET NULL%'), NULL
UNION ALL SELECT 'index (created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_guest_failures' AND indexname = 'live_guest_failures_created_idx' AND indexdef LIKE '%(created_at DESC)%'), NULL
UNION ALL SELECT 'RLS on', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.live_guest_failures')), false), NULL
UNION ALL SELECT 'no policies', NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'live_guest_failures'), NULL
UNION ALL SELECT 'anon and authenticated have no grants', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'live_guest_failures' AND grantee IN ('anon', 'authenticated')), NULL
UNION ALL SELECT 'rows (expect 0)', (SELECT count(*) FROM public.live_guest_failures) = 0, (SELECT count(*) FROM public.live_guest_failures);
