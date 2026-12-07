-- 217 (MG-A, Dec 6 2026): BizForce Live comments and tips on Live. WRITTEN ONLY: the owner applies it by hand in the Supabase SQL
-- editor, part by part.
--
-- THE OWNER'S RULES (approved Dec 6 2026, MG-READ2 and the boards TTViewer2, MAType, MARefused, MAViewerMenu, MAHostMenu, MATip):
--   1. live comments go over BizForce's own server (Server-Sent Events, lib/liveRoom.js), never Supabase Realtime;
--   2. a comment is 1 to 150 characters; a tip's gold line is "Tipped <n> BFC";
--   3. comments are deleted when the live ends; a reported comment's words are kept inside its report (content_reports.detail);
--   4. a host can mute a person on one live only (live_comment_mutes);
--   5. Tip on Live follows CF1's rules exactly: members only, 1 to 1,000 BFC, never yourself, the daily cap and the new-account
--      hold, no fee, final; the money moves only through bfc_transfer, in one transaction with its live_tips row;
--   6. live_usage counts the bytes the comments send each month (comment_bytes), next to the R2 counts.
--
-- Until this is applied Live itself keeps working: the comment box and Tip are not shown, the routes answer 503 "Comments are not
-- ready yet." and the ops alert live_comments_schema is raised once.
--
-- PASTE-SAFE. Each part (217a, 217b, 217c, 217d, 217e, 217f) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no
-- "less or equal" or "greater or equal" operators, IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS before it is
-- added (in one ALTER TABLE, so a failure leaves the old rule in place).
--
-- WHAT EACH PART DOES
--   217a  live_comments: one row per comment or gold tip line while a live runs (deleted when it ends; cascades with the stream).
--   217b  live_comment_mutes: who a host muted on one live (one row per pair; cascades with the stream).
--   217c  live_tips: one row per tip on Live, the money record (kept when the stream goes: stream_id becomes null).
--   217d  live_usage gains comment_bytes (the bytes Live's comments sent this month).
--   217e  bfc_tip_live(...): the tip itself. SECURITY DEFINER; EXECUTE for service_role only.
--   217f  read-only: what is now in place, as one result (UNION ALL), since the editor shows only the last result.
-- RLS is on and nothing is granted on the new tables: only the server (service_role) reads or writes them.


-- ── 217a ── live_comments ───────────────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_comments (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  kind        text        NOT NULL DEFAULT 'comment',
  text        text        NOT NULL,
  amount      integer,
  created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.live_comments
  DROP CONSTRAINT IF EXISTS live_comments_kind_check,
  ADD CONSTRAINT live_comments_kind_check CHECK (kind IN ('comment','tip'));
-- a comment: 1 to 150 characters and no amount; a tip line: its amount (1 to 1,000) and a short line
ALTER TABLE public.live_comments
  DROP CONSTRAINT IF EXISTS live_comments_shape_check,
  ADD CONSTRAINT live_comments_shape_check CHECK (
    (kind = 'comment' AND amount IS NULL AND char_length(text) BETWEEN 1 AND 150)
    OR (kind = 'tip' AND amount BETWEEN 1 AND 1000 AND char_length(text) BETWEEN 1 AND 40));

CREATE INDEX IF NOT EXISTS live_comments_stream_created_idx ON public.live_comments (stream_id, created_at DESC);

ALTER TABLE public.live_comments ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_comments FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_comments IS
  'BizForce Live comments and gold tip lines while a live runs (MG-A), deleted when it ends; a reported comment is copied into its report. RLS on, no policies, no grants. Migration 217a.';


-- ── 217b ── live_comment_mutes ──────────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_comment_mutes (
  stream_id   uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS live_comment_mutes_pair_idx ON public.live_comment_mutes (stream_id, user_id);

ALTER TABLE public.live_comment_mutes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_comment_mutes FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_comment_mutes IS
  'Who a BizForce Live host muted on one live (MG-A): that person cannot comment on it. RLS on, no policies, no grants. Migration 217b.';


-- ── 217c ── live_tips ───────────────────────────────────────────────────────────────────────────────────────────────────
-- The money record: a deleted stream or account leaves it (the ids become null); amounts are never changed after the insert.
CREATE TABLE IF NOT EXISTS public.live_tips (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  stream_id   uuid        REFERENCES public.live_streams(id) ON DELETE SET NULL,
  sender_id   uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  receiver_id uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  amount      integer     NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.live_tips
  DROP CONSTRAINT IF EXISTS live_tips_amount_check,
  ADD CONSTRAINT live_tips_amount_check CHECK (amount BETWEEN 1 AND 1000);
ALTER TABLE public.live_tips
  DROP CONSTRAINT IF EXISTS live_tips_not_self_check,
  ADD CONSTRAINT live_tips_not_self_check CHECK (sender_id IS NULL OR receiver_id IS NULL OR sender_id <> receiver_id);

CREATE INDEX IF NOT EXISTS live_tips_sender_created_idx ON public.live_tips (sender_id, created_at DESC);
CREATE INDEX IF NOT EXISTS live_tips_receiver_created_idx ON public.live_tips (receiver_id, created_at DESC);
CREATE INDEX IF NOT EXISTS live_tips_stream_idx ON public.live_tips (stream_id);

ALTER TABLE public.live_tips ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_tips FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.live_tips IS
  'One row per Tip BizCash on a BizForce Live (MG-A), written only by bfc_tip_live in the same transaction as the BizCash move. RLS on, no policies, no grants. Tips are final. Migration 217c.';


-- ── 217d ── live_usage: comment_bytes ───────────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.live_usage ADD COLUMN IF NOT EXISTS comment_bytes numeric NOT NULL DEFAULT 0;

ALTER TABLE public.live_usage
  DROP CONSTRAINT IF EXISTS live_usage_comment_bytes_check,
  ADD CONSTRAINT live_usage_comment_bytes_check CHECK (comment_bytes IS NOT NULL AND NOT (comment_bytes < 0));

COMMENT ON COLUMN public.live_usage.comment_bytes IS
  'The bytes BizForce Live comments sent this UTC month (event streams and polling, test accounts left out), written by the server (lib/liveRoom.js). Migration 217d.';


-- ── 217e ── bfc_tip_live ────────────────────────────────────────────────────────────────────────────────────────────────
-- Modelled on 215b's bfc_tip_post. Every refusal raises a reason before a colon; lib/liveRoom.js maps each to a status and its
-- words. The limits are passed by the server (lib/bfcTransferLimits.js; the per-tip most is the smaller of 1,000 and
-- BFC_TRANSFER_MAX). The ledger rows are described 'Transfer', so a tip on Live counts toward the one 24-hour total that
-- bfc_send, bfc_donate and bfc_tip_post already share; the sender's wallet row is locked before that total is read.
CREATE OR REPLACE FUNCTION public.bfc_tip_live(p_from uuid, p_stream uuid, p_amount integer, p_max_per_tip integer, p_daily_cap integer, p_hold_days integer)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
v_host uuid;
v_state text;
v_created timestamptz;
v_sent integer;
v_balance integer;
begin
if p_max_per_tip is null or p_max_per_tip < 1 or p_max_per_tip > 1000
   or p_daily_cap is null or p_daily_cap < 1
   or p_hold_days is null or p_hold_days < 0 then
raise exception 'limits_invalid: every tip limit must be given (max %, daily cap %, hold days %)', p_max_per_tip, p_daily_cap, p_hold_days;
end if;
if p_amount is null or p_amount < 1 then
raise exception 'invalid_amount: a tip is a whole number of BFC from 1 to 1,000';
end if;
if p_amount > p_max_per_tip then
raise exception 'over_per_transfer_max: % BFC is more than the % BFC one tip may move', p_amount, p_max_per_tip;
end if;
if bf_is_test_account(p_from) then
raise exception 'sender_test_account: test accounts cannot send tips';
end if;
select host_id, state into v_host, v_state from live_streams where id = p_stream for share;
if v_host is null or v_state <> 'live' then
raise exception 'live_not_found: this live is not available';
end if;
if v_host = p_from then
raise exception 'self_tip: you cannot tip your own live';
end if;
select created_at into v_created from users where id = p_from;
if v_created is null then
raise exception 'unknown_sender: no account has the id %', p_from;
end if;
if v_created > now() - make_interval(days => p_hold_days) then
raise exception 'new_account_hold: an account can send BFC % days after it was opened; this one can from %', p_hold_days, v_created + make_interval(days => p_hold_days);
end if;
perform 1 from user_wallets where user_id = p_from for update;
select coalesce(sum(amount), 0) into v_sent
from wallet_transactions
where user_id = p_from
  and type = 'debit'
  and (description = 'Transfer' or description like 'Donation: %')
  and created_at > now() - interval '24 hours';
if v_sent + p_amount > p_daily_cap then
raise exception 'over_daily_cap: % BFC sent in the last 24 hours, transfers, donations and tips together, and % more would pass the % BFC cap', v_sent, p_amount, p_daily_cap;
end if;
v_balance := bfc_transfer(p_from, v_host, p_amount, 'Transfer');
insert into live_tips (stream_id, sender_id, receiver_id, amount)
values (p_stream, p_from, v_host, p_amount);
return v_balance;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) TO service_role;

COMMENT ON FUNCTION public.bfc_tip_live(uuid, uuid, integer, integer, integer, integer) IS
  'Tip BizCash on a BizForce Live, behind POST /api/live/:id/tip (MG-A). Refuses bad limits, an amount under 1 or over p_max_per_tip (at most 1,000), a test-account sender, a live that is not live, the host tipping their own live, a sender within p_hold_days, and one that would pass p_daily_cap (transfers, donations and tips together, read under the sender wallet lock); then bfc_transfer (parties check, balance; no fee) described Transfer, and one live_tips row. Migration 217e. EXECUTE is service_role only.';


-- ── 217f ── read-only: what is now in place ─────────────────────────────────────────────────────────────────────────────
-- Paste after 217a to 217e. Expected: true, true, false, false, the shape rule, true, true, false, true, true, false, the amount
-- rule, the not-self rule, true, the comment_bytes rule, true, false, false, false, true, true, true, and four row counts.
SELECT 'live_comments exists' AS item, (to_regclass('public.live_comments') IS NOT NULL)::text AS result
UNION ALL
SELECT 'live_comments RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_comments'))
UNION ALL
SELECT 'live_comments anon can select', has_table_privilege('anon', 'public.live_comments', 'SELECT')::text
UNION ALL
SELECT 'live_comments authenticated can insert', has_table_privilege('authenticated', 'public.live_comments', 'INSERT')::text
UNION ALL
SELECT 'live_comments shape rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_comments') AND k.conname = 'live_comments_shape_check')
UNION ALL
SELECT 'live_comment_mutes exists', (to_regclass('public.live_comment_mutes') IS NOT NULL)::text
UNION ALL
SELECT 'live_comment_mutes RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_comment_mutes'))
UNION ALL
SELECT 'live_comment_mutes authenticated can select', has_table_privilege('authenticated', 'public.live_comment_mutes', 'SELECT')::text
UNION ALL
SELECT 'live_tips exists', (to_regclass('public.live_tips') IS NOT NULL)::text
UNION ALL
SELECT 'live_tips RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.live_tips'))
UNION ALL
SELECT 'live_tips anon can select', has_table_privilege('anon', 'public.live_tips', 'SELECT')::text
UNION ALL
SELECT 'live_tips amount rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_tips') AND k.conname = 'live_tips_amount_check')
UNION ALL
SELECT 'live_tips not-self rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_tips') AND k.conname = 'live_tips_not_self_check')
UNION ALL
SELECT 'live_usage has comment_bytes', (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_usage' AND column_name = 'comment_bytes'))::text
UNION ALL
SELECT 'live_usage comment_bytes rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_usage') AND k.conname = 'live_usage_comment_bytes_check')
UNION ALL
SELECT 'bfc_tip_live security definer', (SELECT p.prosecdef::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_tip_live public can execute', (SELECT has_function_privilege('public', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_tip_live anon can execute', (SELECT has_function_privilege('anon', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_tip_live authenticated can execute', (SELECT has_function_privilege('authenticated', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_tip_live service_role can execute', (SELECT has_function_privilege('service_role', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_tip_live moves through bfc_transfer', (SELECT (position('bfc_transfer(p_from, v_host, p_amount' in pg_get_functiondef(p.oid)) > 0)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_live')
UNION ALL
SELECT 'bfc_transfer still asks bf_bfc_parties_check', (SELECT (position('bf_bfc_parties_check' in pg_get_functiondef(p.oid)) > 0)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_transfer')
UNION ALL
SELECT 'live_comments rows', (SELECT count(*)::text FROM public.live_comments)
UNION ALL
SELECT 'live_comment_mutes rows', (SELECT count(*)::text FROM public.live_comment_mutes)
UNION ALL
SELECT 'live_tips rows', (SELECT count(*)::text FROM public.live_tips)
UNION ALL
SELECT 'live_usage rows', (SELECT count(*)::text FROM public.live_usage);
