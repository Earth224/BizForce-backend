-- 215 (CF1, Dec 3 2026): Tip BizCash on a post. WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor.
--
-- THE OWNER'S RULES (approved Dec 3 2026):
--   1. only paid members send a tip; free and test accounts never do;
--   2. only members receive one (never a free or test account);
--   3. 1 to 1,000 BFC, whole numbers; no tipping yourself; never more than the sender has;
--   4. no fee: the full amount goes to the author;
--   5. the author is told in the app (lib/postTips.js writes the notification after the move);
--   6. tips are final: nothing here or anywhere refunds one.
--
-- THE MONEY PATH. bfc_tip_post moves BizCash only through bfc_transfer (migration 209d), which asks bf_bfc_parties_check
-- (209c: a test receiver, a free sender and a free receiver are refused) and refuses more than the balance. The move and the
-- post_tips row are one function call, so one transaction: either both are written or neither is. The ledger rows are
-- described 'Transfer', the description bfc_send writes, so a tip counts toward the ONE 24-hour total that bfc_send,
-- bfc_donate (148) and server.js bfcSentLast24h already sum; none of them is changed. The sender's wallet row is locked before
-- that total is read, the same lock bfc_send and bfc_donate take.
--
-- PASTE-SAFE. Each part (215a, 215b, 215c) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no "less or equal" or
-- "greater or equal" operators, IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS before it is added (in one
-- ALTER TABLE, so a failure leaves the old rule in place).
--
-- WHAT EACH PART DOES
--   215a  post_tips: one row per tip (post, sender, receiver, amount, time). RLS on, no policies, no grants: only the server
--         (service_role) reads or writes it.
--   215b  bfc_tip_post(...): the tip itself. SECURITY DEFINER; EXECUTE for service_role only.
--   215c  read-only: what is now in place, as one result (UNION ALL), since the editor shows only the last result.


-- ── 215a ── post_tips ───────────────────────────────────────────────────────────────────────────────────────────────────
-- A deleted account or post leaves the money record (the ids become null); amounts are never changed after the insert.
CREATE TABLE IF NOT EXISTS public.post_tips (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  post_id     uuid        REFERENCES public.posts(id) ON DELETE SET NULL,
  sender_id   uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  receiver_id uuid        REFERENCES public.users(id) ON DELETE SET NULL,
  amount_bfc  integer     NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.post_tips
  DROP CONSTRAINT IF EXISTS post_tips_amount_check,
  ADD CONSTRAINT post_tips_amount_check CHECK (amount_bfc BETWEEN 1 AND 1000);
ALTER TABLE public.post_tips
  DROP CONSTRAINT IF EXISTS post_tips_not_self_check,
  ADD CONSTRAINT post_tips_not_self_check CHECK (sender_id IS NULL OR receiver_id IS NULL OR sender_id <> receiver_id);

CREATE INDEX IF NOT EXISTS post_tips_sender_created_idx ON public.post_tips (sender_id, created_at DESC);
CREATE INDEX IF NOT EXISTS post_tips_receiver_created_idx ON public.post_tips (receiver_id, created_at DESC);
CREATE INDEX IF NOT EXISTS post_tips_post_idx ON public.post_tips (post_id);

ALTER TABLE public.post_tips ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.post_tips FROM PUBLIC, anon, authenticated;

COMMENT ON TABLE public.post_tips IS
  'One row per Tip BizCash on a post (CF1), written only by bfc_tip_post in the same transaction as the BizCash move. RLS on, no policies, no grants. Tips are final. Migration 215a.';


-- ── 215b ── bfc_tip_post ────────────────────────────────────────────────────────────────────────────────────────────────
-- Every refusal raises a reason before a colon; lib/postTips.js maps each to a status and its words. The limits are passed by
-- the server (lib/bfcTransferLimits.js; the per-tip most is the smaller of 1,000 and BFC_TRANSFER_MAX).
CREATE OR REPLACE FUNCTION public.bfc_tip_post(p_from uuid, p_post uuid, p_amount integer, p_max_per_tip integer, p_daily_cap integer, p_hold_days integer)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
v_author uuid;
v_status text;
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
select author_id, status into v_author, v_status from posts where id = p_post for share;
if v_author is null or v_status <> 'published' then
raise exception 'post_not_found: this post is not available';
end if;
if v_author = p_from then
raise exception 'self_tip: you cannot tip your own post';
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
v_balance := bfc_transfer(p_from, v_author, p_amount, 'Transfer');
insert into post_tips (post_id, sender_id, receiver_id, amount_bfc)
values (p_post, p_from, v_author, p_amount);
return v_balance;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) TO service_role;

COMMENT ON FUNCTION public.bfc_tip_post(uuid, uuid, integer, integer, integer, integer) IS
  'Tip BizCash on a post, behind POST /api/posts/:id/tip (CF1). Refuses bad limits, an amount under 1 or over p_max_per_tip (at most 1,000), a test-account sender, a post that is not published, the author tipping their own post, a sender within p_hold_days, and one that would pass p_daily_cap (transfers, donations and tips together, read under the sender wallet lock); then bfc_transfer (parties check, balance; no fee) described Transfer, and one post_tips row. Migration 215b. EXECUTE is service_role only.';


-- ── 215c ── read-only: what is now in place ─────────────────────────────────────────────────────────────────────────────
-- Paste after 215a and 215b. Every row should read as its expected value: true, true, false, false, the amount rule, the
-- not-self rule, true, false, false, false, true, true, true, and a row count.
SELECT 'post_tips exists' AS item, (to_regclass('public.post_tips') IS NOT NULL)::text AS result
UNION ALL
SELECT 'post_tips RLS on', (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.post_tips'))
UNION ALL
SELECT 'post_tips anon can select', has_table_privilege('anon', 'public.post_tips', 'SELECT')::text
UNION ALL
SELECT 'post_tips authenticated can insert', has_table_privilege('authenticated', 'public.post_tips', 'INSERT')::text
UNION ALL
SELECT 'post_tips amount rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_tips') AND k.conname = 'post_tips_amount_check')
UNION ALL
SELECT 'post_tips not-self rule', (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_tips') AND k.conname = 'post_tips_not_self_check')
UNION ALL
SELECT 'bfc_tip_post security definer', (SELECT p.prosecdef::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_tip_post public can execute', (SELECT has_function_privilege('public', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_tip_post anon can execute', (SELECT has_function_privilege('anon', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_tip_post authenticated can execute', (SELECT has_function_privilege('authenticated', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_tip_post service_role can execute', (SELECT has_function_privilege('service_role', p.oid, 'EXECUTE')::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_tip_post moves through bfc_transfer', (SELECT (position('bfc_transfer(p_from, v_author, p_amount' in pg_get_functiondef(p.oid)) > 0)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_tip_post')
UNION ALL
SELECT 'bfc_transfer still asks bf_bfc_parties_check', (SELECT (position('bf_bfc_parties_check' in pg_get_functiondef(p.oid)) > 0)::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'bfc_transfer')
UNION ALL
SELECT 'post_tips rows', (SELECT count(*)::text FROM public.post_tips);
