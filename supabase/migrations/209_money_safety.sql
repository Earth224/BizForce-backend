-- 209 (CB1, Nov 28 2026): money safety. The database checks membership and test accounts itself, and a listing can wait
-- for review.
--
-- THE OWNER'S DECISIONS (approved Nov 28 2026): only members sell; test accounts never receive BizCash; the database money
-- functions check membership themselves; listings that trip the content filter wait for review like posts.
--
-- PASTE-SAFE. The owner pastes each part (209a ... 209h) into the Supabase SQL editor on its own, in order. No DO blocks,
-- no BEGIN/COMMIT, no "less or equal" / "greater or equal" operators (written NOT (a > b) instead). CREATE OR REPLACE keeps
-- each function's grants; they are restated anyway, EXECUTE to service_role only.
--
-- WHAT EACH PART DOES
--   209a  bf_is_test_account(uuid): lib/testAccounts.js isTestAccount, in SQL.
--   209b  bf_is_member(uuid): server.js getUserPlan(...).active, in SQL.
--   209c  bf_bfc_parties_check(uuid, uuid): the one refusal every BizCash movement asks (test receiver, free sender,
--         free receiver).
--   209d  bfc_transfer: migration 139's body, with the parties check after the recipient check. bfc_send (150),
--         bfc_donate (148) and bfc_buy_listing (192) move BizCash ONLY through bfc_transfer, so they refuse through it and
--         are left exactly as they are.
--   209e  bfc_credit: migration 121's body, with the receiver check (no sender) after the type check, for every
--         description (member_welcome, certification awards, anything else).
--   209f  marketplace_listings.status allows 'pending' (one ALTER TABLE: the old rule is dropped and the new one added in
--         the same statement, so a failure leaves the old rule in place).
--   209g  read-only: the definitions and grants as they now stand.
--   209h  read-only: the two checks on known accounts (the check account, the owner).
--
-- THE RULES MIRRORED (scripts/checkMembershipSql.js proves the SQL text and the JS agree on every rule):
--   bf_is_member, as getUserPlan:
--     1. the owner account (lib/ownerAccount.js OWNER_ACCOUNT_ID, by id only) is a member, whatever its rows say;
--     2. users.role 'admin' (compared lower-cased) is a member;
--     3. otherwise the NEWEST subscriptions row (created_at descending) whose status is active, trialing or past_due
--        decides (getActiveSubscription); no such row is not a member;
--     4. active or trialing: a member unless current_period_end is set and now is past it by more than
--        SUBSCRIPTION_GRACE_DAYS (3, the code default); a null period end never revokes;
--     5. past_due: a member while now is before the moment the payment fell due + SUBSCRIPTION_PAST_DUE_GRACE_DAYS (14,
--        the code default); that moment is current_period_end when it is not after now, else current_period_start when
--        it is not after now, else there is none and it is not a member;
--     6. any other status (canceled, unpaid, incomplete ...) is never read, so it is not a member.
--   THE TWO GRACE NUMBERS are environment variables in server.js with defaults 3 and 14. SQL cannot read the server's
--   environment, so 209b uses the defaults. If either variable is ever set on the server, 209b must be changed to match.
--   bf_is_test_account, as isTestAccount:
--     1. the id is 53e6b330-d31c-4958-a10b-516397e7b9c9 (the check suite's subject account);
--     2. or the account's email, trimmed, matches +bftest...@ or ends @bizforceai.invalid, ignoring case.


-- ── 209a ── bf_is_test_account ─────────────────────────────────────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION public.bf_is_test_account(p_user_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
select p_user_id is not null and (
  p_user_id = '53e6b330-d31c-4958-a10b-516397e7b9c9'::uuid
  or exists (
    select 1 from users u
    where u.id = p_user_id
      and (regexp_replace(coalesce(u.email, ''), '^\s+|\s+$', '', 'g') ~* '\+bftest[^@]*@'
        or regexp_replace(coalesce(u.email, ''), '^\s+|\s+$', '', 'g') ~* '@bizforceai\.invalid$')
  )
)
$function$;

REVOKE EXECUTE ON FUNCTION public.bf_is_test_account(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bf_is_test_account(uuid) TO service_role;

COMMENT ON FUNCTION public.bf_is_test_account(uuid) IS
  'lib/testAccounts.js isTestAccount in SQL: the check suite subject id, or an email (trimmed) matching +bftest...@ or ending @bizforceai.invalid, ignoring case. Migration 209a. EXECUTE is service_role only.';


-- ── 209b ── bf_is_member ────────────────────────────────────────────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION public.bf_is_member(p_user_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
select case
  when p_user_id is null then false
  when p_user_id = 'ea887c6e-e278-4a15-b7e9-cd78a9949b78'::uuid then true
  when exists (select 1 from users u where u.id = p_user_id and lower(coalesce(u.role, '')) = 'admin') then true
  else coalesce((
    select case
      when s.status in ('active', 'trialing') then
        s.current_period_end is null or not (now() > s.current_period_end + interval '3 days')
      when s.status = 'past_due' then
        case
          when s.current_period_end is not null and not (s.current_period_end > now())
            then now() < s.current_period_end + interval '14 days'
          when s.current_period_start is not null and not (s.current_period_start > now())
            then now() < s.current_period_start + interval '14 days'
          else false
        end
      else false
    end
    from subscriptions s
    where s.user_id = p_user_id
      and s.status in ('active', 'trialing', 'past_due')
    order by s.created_at desc
    limit 1
  ), false)
end
$function$;

REVOKE EXECUTE ON FUNCTION public.bf_is_member(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bf_is_member(uuid) TO service_role;

COMMENT ON FUNCTION public.bf_is_member(uuid) IS
  'server.js getUserPlan(...).active in SQL: the owner account, role admin, or the newest active/trialing/past_due subscription row entitling (period end plus 3 days; past_due 14 days from when the payment fell due). The grace numbers are the server defaults. Migration 209b. EXECUTE is service_role only.';


-- ── 209c ── bf_bfc_parties_check ────────────────────────────────────────────────────────────────────────────────────────
-- p_from null: a credit (no sender). The reason before the colon is what server.js maps to a status.
CREATE OR REPLACE FUNCTION public.bf_bfc_parties_check(p_from uuid, p_to uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
begin
if bf_is_test_account(p_to) then
raise exception 'recipient_test_account: test accounts cannot receive BizCash';
end if;
if p_from is not null and not bf_is_member(p_from) then
raise exception 'sender_not_member: sending BizCash is for members';
end if;
if not bf_is_member(p_to) then
raise exception 'recipient_not_member: this account is a free account, and free accounts cannot receive BizCash';
end if;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bf_bfc_parties_check(uuid, uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bf_bfc_parties_check(uuid, uuid) TO service_role;

COMMENT ON FUNCTION public.bf_bfc_parties_check(uuid, uuid) IS
  'Raises recipient_test_account, sender_not_member or recipient_not_member; returns nothing when the BizCash may move. p_from null for a credit. Called by bfc_transfer and bfc_credit. Migration 209c. EXECUTE is service_role only.';


-- ── 209d ── bfc_transfer ────────────────────────────────────────────────────────────────────────────────────────────────
-- Migration 139's body. Two changes only: the parties check after the recipient check, and the old "amount at most 0" test written as
-- "not (p_amount > 0)" (the same test, paste-safe). Same signature, same messages, same locking and order otherwise.
CREATE OR REPLACE FUNCTION public.bfc_transfer(p_from uuid, p_to uuid, p_amount integer, p_description text DEFAULT ''::text)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
cur integer;
new_from_balance integer;
begin
if p_from = p_to then
raise exception 'cannot transfer to self';
end if;
if p_amount is null or not (p_amount > 0) then
raise exception 'amount must be positive';
end if;
if not exists (select 1 from users where id = p_to) then
raise exception 'unknown_recipient: no account has the id %', p_to;
end if;
perform bf_bfc_parties_check(p_from, p_to);

select balance into cur from user_wallets where user_id = p_from for update;
if cur is null then
raise exception 'sender wallet not found';
end if;
if cur < p_amount then
raise exception 'insufficient balance';
end if;

update user_wallets set balance = balance - p_amount, updated_at = now()
where user_id = p_from
returning balance into new_from_balance;

insert into user_wallets (user_id, balance, currency, updated_at)
values (p_to, p_amount, 'BFC', now())
on conflict (user_id)
do update set balance = user_wallets.balance + p_amount, updated_at = now();

insert into wallet_transactions (user_id, type, amount, description)
values (p_from, 'debit', p_amount, coalesce(p_description, 'Transfer sent'));
insert into wallet_transactions (user_id, type, amount, description)
values (p_to, 'credit', p_amount, coalesce(p_description, 'Transfer received'));

return new_from_balance;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_transfer(uuid, uuid, integer, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_transfer(uuid, uuid, integer, text) TO service_role;


-- ── 209e ── bfc_credit ──────────────────────────────────────────────────────────────────────────────────────────────────
-- Migration 121's body. Two changes only: the receiver check after the type check (schema-qualified, because this
-- function has no pinned search_path, as 121 recorded it), and the old "amount at most 0" test written as "not (p_amount > 0)".
CREATE OR REPLACE FUNCTION public.bfc_credit(p_user_id uuid, p_amount integer, p_type text, p_description text DEFAULT ''::text)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
AS $function$
declare
new_balance integer;
begin
if p_amount is null or not (p_amount > 0) then
raise exception 'amount must be positive';
end if;
if p_type not in ('credit','reward') then
raise exception 'invalid credit type: %', p_type;
end if;
perform public.bf_bfc_parties_check(null, p_user_id);

insert into user_wallets (user_id, balance, currency, updated_at)
values (p_user_id, p_amount, 'BFC', now())
on conflict (user_id)
do update set balance = user_wallets.balance + p_amount, updated_at = now()
returning balance into new_balance;

insert into wallet_transactions (user_id, type, amount, description)
values (p_user_id, p_type, p_amount, coalesce(p_description,''));

return new_balance;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_credit(uuid, integer, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_credit(uuid, integer, text, text) TO service_role;


-- ── 209f ── marketplace_listings.status allows 'pending' ────────────────────────────────────────────────────────────────
-- Migration 006's rule was active, paused, sold. One statement: if the new rule cannot be added, nothing changes.
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_status_check,
  ADD CONSTRAINT marketplace_listings_status_check CHECK (status IN ('active', 'paused', 'sold', 'pending'));


-- 209g and 209h are read-only checks the owner runs after 209a-209f (the report gives each as its own part). They are
-- comments here so the migration itself changes only what it means to and names no account row.
-- ── 209g ── read-only: what is now in place ─────────────────────────────────────────────────────────────────────────────
-- SELECT p.proname,
--        pg_get_function_identity_arguments(p.oid) AS args,
--        p.prosecdef AS security_definer,
--        p.provolatile AS volatility,
--        p.proconfig AS config,
--        has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_can,
--        has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated_can,
--        has_function_privilege('service_role', p.oid, 'EXECUTE') AS service_role_can,
--        position('bf_bfc_parties_check' in pg_get_functiondef(p.oid)) > 0 AS checks_parties
-- FROM pg_proc p
-- JOIN pg_namespace n ON n.oid = p.pronamespace
-- WHERE n.nspname = 'public'
--   AND p.proname IN ('bf_is_test_account', 'bf_is_member', 'bf_bfc_parties_check', 'bfc_transfer', 'bfc_credit',
--                     'bfc_send', 'bfc_donate', 'bfc_buy_listing')
-- ORDER BY p.proname;
--
-- SELECT conname, pg_get_constraintdef(oid) AS definition
-- FROM pg_constraint
-- WHERE conrelid = 'public.marketplace_listings'::regclass AND conname = 'marketplace_listings_status_check';
--
--
-- ── 209h ── read-only: the two checks on known accounts ─────────────────────────────────────────────────────────────────
-- SELECT 'check account 53e6b330' AS account,
--        public.bf_is_test_account('53e6b330-d31c-4958-a10b-516397e7b9c9') AS is_test,
--        public.bf_is_member('53e6b330-d31c-4958-a10b-516397e7b9c9') AS is_member
-- UNION ALL
-- SELECT 'entitled check account 6df1851e',
--        public.bf_is_test_account(id), public.bf_is_member(id)
-- FROM public.users WHERE id::text LIKE '6df1851e-%'
-- UNION ALL
-- SELECT 'owner account',
--        public.bf_is_test_account('ea887c6e-e278-4a15-b7e9-cd78a9949b78'),
--        public.bf_is_member('ea887c6e-e278-4a15-b7e9-cd78a9949b78');
