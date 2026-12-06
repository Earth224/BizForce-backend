-- 216 (FL1, Dec 4 2026): BizForce Live. WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor.
--
-- THE OWNER'S RULES (approved Dec 4 2026, LIVE-READ2):
--   1. video goes from the host's phone to Cloudflare R2 in 1-second pieces and from R2 to viewers, by links the server
--      signs; BizForce keeps no video, and every piece is deleted when the stream ends;
--   2. a monthly counter keeps R2 inside its free tier ($0): an alert at 700,000 uploads (Class A) or 7,000,000 views
--      (Class B), no new streams at 800,000 or 8,000,000, no more links and running streams end at 900,000 or 9,000,000;
--   3. the replay is saved only on the host's phone;
--   4. a live stream can be reported (content_reports object type 'live').
--
-- Until this is applied, Live answers "Live is not ready yet." and raises the ops alert live_schema, even with the switch on.
--
-- PASTE-SAFE. Each part (216a, 216b, 216c, 216d, 216e) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no
-- "less or equal" or "greater or equal" operators, IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS before it
-- is added (in one ALTER TABLE, so a failure leaves the old rule in place).
--
-- WHAT EACH PART DOES
--   216a  live_streams: one row per stream (host, title, who can watch, live or ended, pieces issued, how it ended).
--   216b  live_watch: who is watching a stream (one row per viewer, last seen), for the count and the peak.
--   216c  live_usage and live_usage_add(...): the monthly counter and its one atomic function (SECURITY DEFINER,
--         EXECUTE for service_role only).
--   216d  content_reports: 'live' added to the object types a report may name.
--   216e  read-only: what is now in place, as one result (UNION ALL), since the editor shows only the last result.
-- RLS is on and nothing is granted on the new tables: only the server (service_role) reads or writes them.


-- ── 216a ── live_streams ────────────────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_streams (
  id                 uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  host_id            uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  title              text,
  audience           text        NOT NULL DEFAULT 'public',
  state              text        NOT NULL DEFAULT 'live',
  piece_ms           integer     NOT NULL DEFAULT 1000,
  started_at         timestamptz NOT NULL DEFAULT now(),
  t0                 timestamptz,
  heartbeat_at       timestamptz NOT NULL DEFAULT now(),
  next_seq           integer     NOT NULL DEFAULT 0,
  last_seq           integer,
  ended_at           timestamptz,
  ended_by           text,
  peak_viewers       integer     NOT NULL DEFAULT 0,
  pieces_deleted_at  timestamptz
);

ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_title_check,
  ADD CONSTRAINT live_streams_title_check CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 80);
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_audience_check,
  ADD CONSTRAINT live_streams_audience_check CHECK (audience IN ('public','followers'));
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_piece_check,
  ADD CONSTRAINT live_streams_piece_check CHECK (piece_ms = 1000);
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_seq_check,
  ADD CONSTRAINT live_streams_seq_check CHECK (next_seq BETWEEN 0 AND 86410 AND (last_seq IS NULL OR last_seq BETWEEN -1 AND 86410)
    AND peak_viewers BETWEEN 0 AND 10000000);
-- live: not ended. ended: when, how and its last piece, all three set together.
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_state_check,
  ADD CONSTRAINT live_streams_state_check CHECK (
    (state = 'live' AND ended_at IS NULL AND ended_by IS NULL AND last_seq IS NULL AND pieces_deleted_at IS NULL)
    OR (state = 'ended' AND ended_at IS NOT NULL AND ended_by IS NOT NULL AND last_seq IS NOT NULL
        AND ended_by IN ('host','owner','lost','limit')));

-- one live stream per host at a time
CREATE UNIQUE INDEX IF NOT EXISTS live_streams_one_live_idx ON public.live_streams (host_id) WHERE state = 'live';
CREATE INDEX IF NOT EXISTS live_streams_state_started_idx ON public.live_streams (state, started_at DESC);
CREATE INDEX IF NOT EXISTS live_streams_undeleted_idx ON public.live_streams (ended_at) WHERE state = 'ended' AND pieces_deleted_at IS NULL;

ALTER TABLE public.live_streams ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_streams FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_streams IS
  'One row per BizForce Live stream (FL1). The video is never stored here: it goes from the host phone to R2 in 1-second pieces, deleted when the stream ends. RLS on, no policies, no grants. Migration 216a.';


-- ── 216b ── live_watch ──────────────────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_watch (
  stream_id  uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,
  viewer_id  uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  first_at   timestamptz NOT NULL DEFAULT now(),
  last_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (stream_id, viewer_id)
);

ALTER TABLE public.live_watch
  DROP CONSTRAINT IF EXISTS live_watch_times_check,
  ADD CONSTRAINT live_watch_times_check CHECK (first_at IS NOT NULL AND last_at IS NOT NULL AND NOT (last_at < first_at));

CREATE INDEX IF NOT EXISTS live_watch_stream_last_idx ON public.live_watch (stream_id, last_at DESC);
CREATE INDEX IF NOT EXISTS live_watch_viewer_idx ON public.live_watch (viewer_id);

ALTER TABLE public.live_watch ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_watch FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_watch IS
  'Who is watching a BizForce Live stream (FL1): one row per viewer, last seen, for the viewer count and the peak. RLS on, no policies, no grants. Migration 216b.';


-- ── 216c ── live_usage and live_usage_add ───────────────────────────────────────────────────────────────────────────────
-- One row per UTC month (the 1st). A new month is a new row, so the counter starts again on the 1st.
CREATE TABLE IF NOT EXISTS public.live_usage (
  month       date        PRIMARY KEY,
  class_a     numeric     NOT NULL DEFAULT 0,
  class_b     numeric     NOT NULL DEFAULT 0,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.live_usage
  DROP CONSTRAINT IF EXISTS live_usage_month_check,
  ADD CONSTRAINT live_usage_month_check CHECK (month IS NOT NULL AND extract(day FROM month) = 1);
ALTER TABLE public.live_usage
  DROP CONSTRAINT IF EXISTS live_usage_counts_check,
  ADD CONSTRAINT live_usage_counts_check CHECK (class_a IS NOT NULL AND class_b IS NOT NULL AND NOT (class_a < 0) AND NOT (class_b < 0));

ALTER TABLE public.live_usage ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_usage FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_usage IS
  'BizForce Live R2 operations counted per UTC month as links are issued (FL1): 1 Class A an upload link, 1.2 Class B a viewing link. Written only by live_usage_add. RLS on, no policies, no grants. Migration 216c.';

-- Adds to this month's counts in one statement (the row is locked by the upsert) and answers the new totals.
CREATE OR REPLACE FUNCTION public.live_usage_add(p_month date, p_class_a numeric, p_class_b numeric)
 RETURNS TABLE (class_a numeric, class_b numeric)
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
INSERT INTO public.live_usage AS u (month, class_a, class_b, updated_at)
VALUES (date_trunc('month', p_month)::date, greatest(coalesce(p_class_a, 0), 0), greatest(coalesce(p_class_b, 0), 0), now())
ON CONFLICT (month) DO UPDATE
  SET class_a = u.class_a + excluded.class_a, class_b = u.class_b + excluded.class_b, updated_at = now()
RETURNING u.class_a, u.class_b;
$function$;

REVOKE EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.live_usage_add(date, numeric, numeric) TO service_role;

COMMENT ON FUNCTION public.live_usage_add(date, numeric, numeric) IS
  'BizForce Live counter (FL1): adds Class A and Class B operations to the month of p_month and answers the new totals, in one atomic upsert. Negative amounts count as 0. Migration 216c. EXECUTE is service_role only.';


-- ── 216d ── content_reports: a live stream can be reported ──────────────────────────────────────────────────────────────
ALTER TABLE public.content_reports
  DROP CONSTRAINT IF EXISTS content_reports_object_type,
  ADD CONSTRAINT content_reports_object_type
    CHECK (object_type IN ('post','comment','profile','listing','campaign','message','review','live'));


-- ── 216e ── read-only: what is now in place ─────────────────────────────────────────────────────────────────────────────
-- Paste after 216a to 216d. Expected: true, true, false, false, true, true, false, true, true, false, the state rule,
-- true, true, false, false, false, true, the report rule (with 'live'), and three row counts.
SELECT 'live_streams exists' AS item, (to_regclass('public.live_streams') IS NOT NULL)::text AS result
UNION ALL
SELECT 'live_streams RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_streams'))
UNION ALL
SELECT 'live_streams anon can select', has_table_privilege('anon', 'public.live_streams', 'SELECT')::text
UNION ALL
SELECT 'live_streams authenticated can insert', has_table_privilege('authenticated', 'public.live_streams', 'INSERT')::text
UNION ALL
SELECT 'live_watch exists', (to_regclass('public.live_watch') IS NOT NULL)::text
UNION ALL
SELECT 'live_watch RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_watch'))
UNION ALL
SELECT 'live_watch authenticated can select', has_table_privilege('authenticated', 'public.live_watch', 'SELECT')::text
UNION ALL
SELECT 'live_usage exists', (to_regclass('public.live_usage') IS NOT NULL)::text
UNION ALL
SELECT 'live_usage RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_usage'))
UNION ALL
SELECT 'live_usage anon can select', has_table_privilege('anon', 'public.live_usage', 'SELECT')::text
UNION ALL
SELECT 'live_streams state rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_state_check')
UNION ALL
SELECT 'one live stream per host', (to_regclass('public.live_streams_one_live_idx') IS NOT NULL)::text
UNION ALL
SELECT 'live_usage_add security definer', (SELECT p.prosecdef::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'live_usage_add')
UNION ALL
SELECT 'live_usage_add public can execute', (SELECT has_function_privilege('public', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'live_usage_add')
UNION ALL
SELECT 'live_usage_add anon can execute', (SELECT has_function_privilege('anon', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'live_usage_add')
UNION ALL
SELECT 'live_usage_add authenticated can execute', (SELECT has_function_privilege('authenticated', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'live_usage_add')
UNION ALL
SELECT 'live_usage_add service_role can execute', (SELECT has_function_privilege('service_role', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'live_usage_add')
UNION ALL
SELECT 'content_reports object types', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.content_reports') AND k.conname = 'content_reports_object_type')
UNION ALL
SELECT 'live_streams rows', (SELECT count(*)::text FROM public.live_streams)
UNION ALL
SELECT 'live_watch rows', (SELECT count(*)::text FROM public.live_watch)
UNION ALL
SELECT 'live_usage rows', (SELECT count(*)::text FROM public.live_usage);
