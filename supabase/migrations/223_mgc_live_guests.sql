-- 223 (MGC, Dec 14 2026): BizForce Live guests (co-hosts), up to 3 beside the host, and the guest layout the host picks
-- (Boxes or Grid). WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, like 216 to 222.
-- NAMED (Dec 14 2026, MGC, migration 223). BEFORE: no guest table (MG-READ2 planned live_guests for 217 on Dec 6; MG-A's 217
-- shipped comments and tips only, and MG-B was built "without Guests"), and live_streams had no guest layout.
--
-- WHAT IS STORED, AND WHAT IS NOT. One live_guests row per person per try: asked to join, was invited, is on screen, dropped,
-- left, was removed or declined, or the live ended. The video and sound never touch BizForce or the database: guests talk to
-- the host's phone directly (WebRTC), and the host's phone puts everyone into the one stream viewers already get. Signalling
-- (offers, answers, candidates) is relayed by the server in memory and never stored.
--
-- THE RULES THE DATABASE HOLDS. At most one open row (requested, invited, on, dropped) per person per live; at most 3 guests on
-- screen (on or dropped) per live, taken under the live's row lock in live_guest_seat (223d) so two accepts at once can never
-- make a fourth; the host is never their own guest; the state and its times agree. Who may ask, invite, accept, mute and
-- remove (the host only, never across a block, never a banned account) is the server's (lib/liveRoom.js, MGC Phase 2).
--
-- References follow live_comment_mutes (217b): stream_id cascades with the stream, user_id cascades with the account.
--
-- PASTE-SAFE. Each part (223a, 223b, 223c, 223d, 223e) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no
-- "less or equal" or "greater or equal" operators, IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS before it
-- is added (in one ALTER TABLE, so a failure leaves the old rule in place). RLS on, no policies, no grants to anon or
-- authenticated; the function runs for service_role only.
--
-- WHAT EACH PART DOES
--   223a  live_guests: the table and its rules.
--   223b  live_guests: indexes (one open row per person per live), RLS on, no grants.
--   223c  live_streams.guest_layout: 'boxes' (the default) or 'grid', chosen by the host, read by every viewer.
--   223d  live_guest_seat: puts an asked or invited person on screen, at most 3, under the live's row lock.
--   223e  read only: one row per item, true when it is in place, and the row count (expect 0).

-- ── 223a ── live_guests ────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_guests (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  state       text        NOT NULL DEFAULT 'requested',
  muted       boolean     NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  decided_at  timestamptz,
  ended_at    timestamptz
);
ALTER TABLE public.live_guests
  DROP CONSTRAINT IF EXISTS live_guests_state_check,
  ADD CONSTRAINT live_guests_state_check CHECK (
    state IN ('requested', 'invited', 'on', 'dropped', 'left', 'removed', 'declined', 'ended'));
ALTER TABLE public.live_guests
  DROP CONSTRAINT IF EXISTS live_guests_times_check,
  ADD CONSTRAINT live_guests_times_check CHECK (
    (state IN ('requested', 'invited') AND decided_at IS NULL AND ended_at IS NULL)
    OR (state IN ('on', 'dropped') AND decided_at IS NOT NULL AND ended_at IS NULL)
    OR (state = 'declined' AND decided_at IS NOT NULL AND ended_at IS NOT NULL)
    OR (state IN ('left', 'removed', 'ended') AND ended_at IS NOT NULL));
ALTER TABLE public.live_guests
  DROP CONSTRAINT IF EXISTS live_guests_muted_check,
  ADD CONSTRAINT live_guests_muted_check CHECK (muted = false OR state IN ('on', 'dropped'));

-- ── 223b ── indexes, RLS on, no policies, no grants ───────────────────────────
CREATE UNIQUE INDEX IF NOT EXISTS live_guests_one_open_idx ON public.live_guests (stream_id, user_id)
  WHERE state IN ('requested', 'invited', 'on', 'dropped');
CREATE INDEX IF NOT EXISTS live_guests_stream_state_idx ON public.live_guests (stream_id, state);
CREATE INDEX IF NOT EXISTS live_guests_user_idx ON public.live_guests (user_id, created_at DESC);
ALTER TABLE public.live_guests ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_guests FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.live_guests IS
  'MGC (223): Live guests. One row per person per try (requested, invited, on, dropped, left, removed, declined, ended); at most one open row per person per live and at most 3 on screen (live_guest_seat). No video is stored. Server only (RLS on, no policies, no grants).';

-- ── 223c ── live_streams.guest_layout ─────────────────────────────────────────
ALTER TABLE public.live_streams ADD COLUMN IF NOT EXISTS guest_layout text NOT NULL DEFAULT 'boxes';
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_guest_layout_check,
  ADD CONSTRAINT live_streams_guest_layout_check CHECK (guest_layout IN ('boxes', 'grid'));
COMMENT ON COLUMN public.live_streams.guest_layout IS
  'MGC (223): how guests are shown, chosen by the host: boxes (the default; the host full screen, guests in small boxes down the right side) or grid (1 guest side by side, 2 or 3 a 2 x 2 grid). Every viewer sees the same.';

-- ── 223d ── live_guest_seat ────────────────────────────────────────────────────
-- Puts a person who asked (requested) or was invited on screen. The live's row is locked first, so the count of guests on
-- screen is read after any other seat on the same live has finished: never a fourth. Every refusal raises a reason before a
-- colon; lib/liveRoom.js maps each to a status and its words. The server decides who may call it (the host accepting a
-- request, or the invited person answering yes).
CREATE OR REPLACE FUNCTION public.live_guest_seat(p_stream uuid, p_user uuid)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
v_host uuid;
v_state text;
v_on integer;
v_row uuid;
begin
select host_id, state into v_host, v_state from live_streams where id = p_stream for update;
if v_host is null or v_state <> 'live' then
raise exception 'live_not_found: this live is not available';
end if;
if v_host = p_user then
raise exception 'self_guest: the host cannot be their own guest';
end if;
select id into v_row from live_guests
 where stream_id = p_stream and user_id = p_user and state in ('requested', 'invited')
 for update;
if v_row is null then
raise exception 'not_asked: this person has not asked to join and was not invited';
end if;
select count(*) into v_on from live_guests where stream_id = p_stream and state in ('on', 'dropped');
if v_on > 2 then
raise exception 'full: 3 guests are already on screen';
end if;
update live_guests set state = 'on', decided_at = now() where id = v_row;
return 'on';
end;
$function$;
REVOKE ALL ON FUNCTION public.live_guest_seat(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.live_guest_seat(uuid, uuid) FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION public.live_guest_seat(uuid, uuid) TO service_role;

-- ── 223e ── read only ──────────────────────────────────────────────────────────
-- Paste after 223a to 223d. Expected: every ok true, and the last row's n 0.
SELECT 'table live_guests exists' AS item, to_regclass('public.live_guests') IS NOT NULL AS ok, NULL::bigint AS n
UNION ALL SELECT 'exactly 8 columns', (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests') = 8, (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests')
UNION ALL SELECT 'column id uuid not null default gen_random_uuid()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'id' AND data_type = 'uuid' AND is_nullable = 'NO' AND column_default LIKE 'gen_random_uuid()%'), NULL
UNION ALL SELECT 'column stream_id uuid not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'stream_id' AND data_type = 'uuid' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column user_id uuid not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'user_id' AND data_type = 'uuid' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column state text not null default requested', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'state' AND data_type = 'text' AND is_nullable = 'NO' AND column_default LIKE '''requested''%'), NULL
UNION ALL SELECT 'column muted boolean not null default false', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'muted' AND data_type = 'boolean' AND is_nullable = 'NO' AND column_default = 'false'), NULL
UNION ALL SELECT 'column created_at timestamptz not null default now()', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'created_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO' AND column_default = 'now()'), NULL
UNION ALL SELECT 'column decided_at timestamptz nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'decided_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column ended_at timestamptz nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_guests' AND column_name = 'ended_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'primary key (id)', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.contype = 'p' AND pg_get_constraintdef(k.oid) = 'PRIMARY KEY (id)'), NULL
UNION ALL SELECT 'stream_id references live_streams, cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.contype = 'f' AND k.confrelid = to_regclass('public.live_streams') AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (stream_id)%ON DELETE CASCADE'), NULL
UNION ALL SELECT 'user_id references users, cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (user_id)%ON DELETE CASCADE'), NULL
UNION ALL SELECT 'rule state is one of the 8', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.conname = 'live_guests_state_check' AND pg_get_constraintdef(k.oid) LIKE '%requested%invited%on%dropped%left%removed%declined%ended%'), NULL
UNION ALL SELECT 'rule the state and its times agree', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.conname = 'live_guests_times_check' AND pg_get_constraintdef(k.oid) LIKE '%decided_at IS NULL%ended_at IS NULL%'), NULL
UNION ALL SELECT 'rule only a guest on screen can be muted', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_guests') AND k.conname = 'live_guests_muted_check' AND pg_get_constraintdef(k.oid) LIKE '%muted = false%'), NULL
UNION ALL SELECT 'unique index: one open row per person per live', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_guests' AND indexname = 'live_guests_one_open_idx' AND indexdef LIKE 'CREATE UNIQUE INDEX%(stream_id, user_id)%WHERE%requested%invited%on%dropped%'), NULL
UNION ALL SELECT 'index (stream_id, state)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_guests' AND indexname = 'live_guests_stream_state_idx' AND indexdef LIKE '%(stream_id, state)%'), NULL
UNION ALL SELECT 'index (user_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'live_guests' AND indexname = 'live_guests_user_idx' AND indexdef LIKE '%(user_id, created_at DESC)%'), NULL
UNION ALL SELECT 'RLS on', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.live_guests')), false), NULL
UNION ALL SELECT 'no policies', NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'live_guests'), NULL
UNION ALL SELECT 'anon and authenticated have no grants', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'live_guests' AND grantee IN ('anon', 'authenticated')), NULL
UNION ALL SELECT 'live_streams.guest_layout text not null default boxes', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_streams' AND column_name = 'guest_layout' AND data_type = 'text' AND is_nullable = 'NO' AND column_default LIKE '''boxes''%'), NULL
UNION ALL SELECT 'rule guest_layout boxes or grid', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_guest_layout_check' AND pg_get_constraintdef(k.oid) LIKE '%boxes%grid%'), NULL
UNION ALL SELECT 'every live stream reads boxes or grid', NOT EXISTS (SELECT 1 FROM public.live_streams WHERE guest_layout IS NULL OR guest_layout NOT IN ('boxes', 'grid')), NULL
UNION ALL SELECT 'function live_guest_seat(uuid, uuid) exists', to_regprocedure('public.live_guest_seat(uuid,uuid)') IS NOT NULL, NULL
UNION ALL SELECT 'function is SECURITY DEFINER with search_path public', EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid = to_regprocedure('public.live_guest_seat(uuid,uuid)') AND p.prosecdef AND array_to_string(p.proconfig, ',') LIKE '%search_path=public%'), NULL
UNION ALL SELECT 'service_role may execute it', COALESCE(has_function_privilege('service_role', to_regprocedure('public.live_guest_seat(uuid,uuid)'), 'EXECUTE'), false), NULL
UNION ALL SELECT 'anon may not execute it', NOT COALESCE(has_function_privilege('anon', to_regprocedure('public.live_guest_seat(uuid,uuid)'), 'EXECUTE'), true), NULL
UNION ALL SELECT 'authenticated may not execute it', NOT COALESCE(has_function_privilege('authenticated', to_regprocedure('public.live_guest_seat(uuid,uuid)'), 'EXECUTE'), true), NULL
UNION ALL SELECT 'rows (expect 0)', (SELECT count(*) FROM public.live_guests) = 0, (SELECT count(*) FROM public.live_guests);
