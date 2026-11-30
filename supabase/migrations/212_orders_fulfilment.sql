-- 212 (CB3, Nov 29 2026): orders after the sale. Shipping with an optional tracking number, delivery, local pickup and services
-- marked done, a full refund by the seller, disputes the owner decides in Moderation, and a refund that reaches the buyer even
-- when the seller is short (the rest is a debt the server settles hourly, and the seller's listings wait until it is paid).
--
-- THE OWNER'S RULES (approved Nov 29 2026, CB3 brief):
--   1. a shipped order becomes Delivered 14 days after it shipped; a pickup or service order becomes Picked up / Done 14 days
--      after it was paid, if nobody taps (the server's hourly job, lib/orderFlow.js autoCompleteTick; no BizCash moves);
--   2. the seller can refund in full any time until the order is closed (closed = 30 days after paying with no open dispute, or
--      a dispute decided);
--   3. the buyer opens one dispute per order within 30 days of paying; the seller can answer; the owner decides;
--   4. a refund reaches a buyer whose membership has since lapsed; a test account never receives BizCash;
--   5. an owner-decided refund with a seller short of BizCash moves what the seller has, records the rest, pauses the seller's
--      active listings, and completes the rest as soon as the seller has it; then the paused listings go back on sale.
--
-- PASTE-SAFE. Each part (212a ... 212f) is pasted into the Supabase SQL editor on its own, in order. No DO blocks, no
-- BEGIN/COMMIT, no "less or equal" / "greater or equal" operators (written NOT (a > b) or BETWEEN instead). Every CHECK is
-- dropped IF EXISTS before it is added, in the same ALTER TABLE. CREATE OR REPLACE and IF NOT EXISTS make each part safe to
-- paste again. New tables: RLS on, no policies, no grants. EXECUTE to service_role only.
--
-- THE DEFINITIONS READ FIRST. bfc_buy_listing(uuid, uuid, 7 x text) is defined last by 211 (211e-2, as applied, CB2B); 212f is
-- that text with ONE change: the new order's status is 'paid' in place of 'completed'. bfc_transfer (209d) is not changed and
-- not called by the refund: a refund goes back to the buyer whatever their membership (rule 4), so 212d and 212e move the
-- BizCash themselves, the way bfc_transfer does (seller wallet locked FOR UPDATE, the buyer's wallet created if missing, a debit
-- and a credit row in wallet_transactions), and refuse a test-account buyer with bf_is_test_account (209a).
--
-- WHAT EACH PART DOES
--   212a  marketplace_orders: shipped_at, carrier, tracking_number, refunded_at, refund_reason, closed_at (delivered_at exists
--         since 042 and is now written for delivered, picked up and done), and the status rule (the existing 'completed' stays
--         allowed: the one order on Nov 29 2026, BF-10001, is a digital order with status 'completed').
--   212b  marketplace_disputes: one per order, the buyer's case, the seller's answer, one more reply each after "Ask both for
--         more", and the owner's decision. Photos are storage paths in the private bf-digital-goods bucket (never public URLs).
--   212c  marketplace_refund_debts and marketplace_listings.paused_for_debt: what a seller still owes after an owner refund,
--         and which listings were paused for it.
--   212d  bfc_refund_order(order, actor, mode, reason): the full refund, by the seller ('seller') or the owner ('owner').
--   212e  bfc_settle_refund_debt(debt): moves what the seller has towards one debt; when the seller owes nothing more, the
--         listings paused for debt go back on sale.
--   212f  bfc_buy_listing(uuid, uuid, 7 x text): new orders are 'paid' (was 'completed'); nothing else changes.
--   212g  the read-only checks to run after (comments).


-- ── 212a ── marketplace_orders: shipping, delivery, refund and closing columns, the status rule ─────────────────────────
ALTER TABLE public.marketplace_orders
  ADD COLUMN IF NOT EXISTS shipped_at timestamptz,
  ADD COLUMN IF NOT EXISTS carrier text,
  ADD COLUMN IF NOT EXISTS tracking_number text,
  ADD COLUMN IF NOT EXISTS refunded_at timestamptz,
  ADD COLUMN IF NOT EXISTS refund_reason text,
  ADD COLUMN IF NOT EXISTS closed_at timestamptz;
ALTER TABLE public.marketplace_orders
  DROP CONSTRAINT IF EXISTS marketplace_orders_status_check,
  ADD CONSTRAINT marketplace_orders_status_check CHECK (
    status IN ('paid', 'shipped', 'delivered', 'picked_up', 'done', 'refunded', 'completed')),
  DROP CONSTRAINT IF EXISTS marketplace_orders_fulfilment_check,
  ADD CONSTRAINT marketplace_orders_fulfilment_check CHECK (
        (carrier IS NULL OR carrier IN ('usps', 'ups', 'fedex', 'dhl', 'other'))
    AND (carrier IS NULL OR shipped_at IS NOT NULL)
    AND (tracking_number IS NULL OR (carrier IS NOT NULL AND char_length(tracking_number) BETWEEN 1 AND 60))
    AND (status <> 'shipped' OR shipped_at IS NOT NULL)
    AND (status <> 'refunded' OR refunded_at IS NOT NULL)
    AND (refund_reason IS NULL OR (refunded_at IS NOT NULL AND char_length(refund_reason) BETWEEN 1 AND 300)));
CREATE INDEX IF NOT EXISTS marketplace_orders_open_idx ON public.marketplace_orders (status, created_at) WHERE closed_at IS NULL;
COMMENT ON COLUMN public.marketplace_orders.status IS
  'CB3 (212): paid (new orders), shipped, delivered, picked_up, done, refunded; completed is the status orders had before 212.';
COMMENT ON COLUMN public.marketplace_orders.closed_at IS
  'CB3 (212): when the order closed: refunded, a dispute decided, or 30 days after paying with no open dispute (the server''s hourly job). After it the seller can no longer refund.';


-- ── 212b ── marketplace_disputes ──────────────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.marketplace_disputes (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id           uuid NOT NULL UNIQUE REFERENCES public.marketplace_orders(id) ON DELETE CASCADE,
  buyer_id           uuid NOT NULL,
  seller_id          uuid NOT NULL,
  reason             text NOT NULL,
  details            text NOT NULL,
  photos             jsonb NOT NULL DEFAULT '[]'::jsonb,
  status             text NOT NULL DEFAULT 'open',
  seller_reply       text,
  seller_photos      jsonb NOT NULL DEFAULT '[]'::jsonb,
  seller_replied_at  timestamptz,
  info_asked_at      timestamptz,
  buyer_more         text,
  buyer_more_photos  jsonb NOT NULL DEFAULT '[]'::jsonb,
  seller_more        text,
  seller_more_photos jsonb NOT NULL DEFAULT '[]'::jsonb,
  decision_note      text,
  decided_by         uuid,
  decided_at         timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.marketplace_disputes
  DROP CONSTRAINT IF EXISTS marketplace_disputes_rules_check,
  ADD CONSTRAINT marketplace_disputes_rules_check CHECK (
        buyer_id <> seller_id
    AND reason IN ('never_arrived', 'not_as_described', 'damaged', 'other')
    AND status IN ('open', 'info_requested', 'refunded', 'seller_won')
    AND char_length(details) BETWEEN 1 AND 2000
    AND (seller_reply IS NULL OR (char_length(seller_reply) BETWEEN 1 AND 2000 AND seller_replied_at IS NOT NULL))
    AND (buyer_more IS NULL OR (char_length(buyer_more) BETWEEN 1 AND 2000 AND info_asked_at IS NOT NULL))
    AND (seller_more IS NULL OR (char_length(seller_more) BETWEEN 1 AND 2000 AND info_asked_at IS NOT NULL))
    AND (decision_note IS NULL OR char_length(decision_note) BETWEEN 1 AND 1000)
    AND (status <> 'info_requested' OR info_asked_at IS NOT NULL)
    AND ((status IN ('refunded', 'seller_won')) = (decided_at IS NOT NULL))),
  DROP CONSTRAINT IF EXISTS marketplace_disputes_photos_check,
  ADD CONSTRAINT marketplace_disputes_photos_check CHECK (
        CASE WHEN jsonb_typeof(photos) = 'array' THEN jsonb_array_length(photos) BETWEEN 0 AND 4 ELSE false END
    AND CASE WHEN jsonb_typeof(seller_photos) = 'array' THEN jsonb_array_length(seller_photos) BETWEEN 0 AND 4 ELSE false END
    AND CASE WHEN jsonb_typeof(buyer_more_photos) = 'array' THEN jsonb_array_length(buyer_more_photos) BETWEEN 0 AND 4 ELSE false END
    AND CASE WHEN jsonb_typeof(seller_more_photos) = 'array' THEN jsonb_array_length(seller_more_photos) BETWEEN 0 AND 4 ELSE false END);
CREATE INDEX IF NOT EXISTS marketplace_disputes_status_idx ON public.marketplace_disputes (status, created_at);
CREATE INDEX IF NOT EXISTS marketplace_disputes_buyer_idx ON public.marketplace_disputes (buyer_id);
CREATE INDEX IF NOT EXISTS marketplace_disputes_seller_idx ON public.marketplace_disputes (seller_id);
ALTER TABLE public.marketplace_disputes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.marketplace_disputes FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.marketplace_disputes IS
  'CB3 (212): one dispute per order, opened by the buyer within 30 days of paying, answered by the seller, decided by the owner in Moderation (refunded, seller_won; info_requested asks both for one more reply). Photos are paths in the private bf-digital-goods bucket under disputes/<order>/<account>/, served only as short signed links to the buyer, the seller and the owner. Server only (RLS on, no policies, no grants). In Your data (export) and the backup.';


-- ── 212c ── marketplace_refund_debts and marketplace_listings.paused_for_debt ────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.marketplace_refund_debts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  order_id      uuid NOT NULL UNIQUE REFERENCES public.marketplace_orders(id) ON DELETE CASCADE,
  seller_id     uuid NOT NULL,
  buyer_id      uuid NOT NULL,
  amount_bfc    integer NOT NULL,
  remaining_bfc integer NOT NULL,
  status        text NOT NULL DEFAULT 'open',
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  settled_at    timestamptz
);
ALTER TABLE public.marketplace_refund_debts
  DROP CONSTRAINT IF EXISTS marketplace_refund_debts_rules_check,
  ADD CONSTRAINT marketplace_refund_debts_rules_check CHECK (
        amount_bfc > 0
    AND remaining_bfc BETWEEN 0 AND amount_bfc
    AND status IN ('open', 'settled')
    AND ((status = 'settled') = (remaining_bfc = 0))
    AND ((status = 'settled') = (settled_at IS NOT NULL)));
CREATE INDEX IF NOT EXISTS marketplace_refund_debts_open_idx ON public.marketplace_refund_debts (seller_id, created_at) WHERE status = 'open';
ALTER TABLE public.marketplace_refund_debts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.marketplace_refund_debts FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.marketplace_refund_debts IS
  'CB3 (212): the part of an owner-decided refund the seller could not pay at the time (bfc_refund_order, mode owner). bfc_settle_refund_debt moves what the seller has, hourly (server ENABLE_REFUND_DEBTS); settled when nothing remains. Server only (RLS on, no policies, no grants). In Your data (export) and the backup.';
ALTER TABLE public.marketplace_listings ADD COLUMN IF NOT EXISTS paused_for_debt boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN public.marketplace_listings.paused_for_debt IS
  'CB3 (212): true while the listing is paused because its seller owes the rest of a refund; bfc_settle_refund_debt puts it back on sale when the seller owes nothing more. The seller cannot put it back on sale before.';


-- ── 212d ── bfc_refund_order(uuid, uuid, text, text) ─────────────────────────────────────────────────────────────────
-- p_mode 'seller': p_actor is the order's seller; refused once the order is closed; the seller must have the whole amount.
-- p_mode 'owner':  p_actor is an admin account (users.role = 'admin'); the order has an open dispute (open or info_requested);
--                  a short seller pays what they have and the rest becomes a marketplace_refund_debts row, with the seller's
--                  active listings paused (paused_for_debt).
-- Both: refused for an order already refunded, an order not paid in BizCash, and a test-account buyer; the order becomes
-- refunded and closed; the stock comes back (+1, and a sold-out listing goes back on sale; a no-limit physical item that was
-- sold goes back on sale); an open dispute is marked refunded. Locks: the order, its dispute, its listing, the seller's wallet.
CREATE OR REPLACE FUNCTION public.bfc_refund_order(p_order uuid, p_actor uuid, p_mode text, p_reason text DEFAULT NULL)
 RETURNS TABLE (refunded integer, owed integer, debt_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  v_order marketplace_orders%rowtype;
  v_dispute_id uuid;
  v_dispute_status text;
  v_open boolean;
  v_closed boolean;
  v_reason text;
  v_have integer;
  v_move integer;
  v_owed integer;
  v_debt uuid;
  v_stock integer;
  v_is_digital boolean;
  v_kind text;
  v_lstatus text;
begin
  if p_mode is null or p_mode not in ('seller', 'owner') then
    raise exception 'refund mode unknown';
  end if;

  select * into v_order from marketplace_orders where id = p_order for update;
  if v_order.id is null then
    raise exception 'order not found';
  end if;
  if v_order.status = 'refunded' then
    raise exception 'order already refunded';
  end if;
  if coalesce(v_order.payment_method, 'bfc') <> 'bfc' or not (coalesce(v_order.amount_bfc, 0) > 0) then
    raise exception 'order not paid in bizcash';
  end if;

  select d.id, d.status into v_dispute_id, v_dispute_status from marketplace_disputes d where d.order_id = p_order for update;
  v_open := coalesce(v_dispute_status, '') in ('open', 'info_requested');
  v_closed := v_order.closed_at is not null
           or coalesce(v_dispute_status, '') in ('refunded', 'seller_won')
           or (not v_open and v_order.created_at < now() - interval '30 days');

  if p_mode = 'seller' then
    if p_actor is null or p_actor <> v_order.seller_id then
      raise exception 'not the seller';
    end if;
    if v_closed then
      raise exception 'order closed';
    end if;
  else
    if not exists (select 1 from users u where u.id = p_actor and u.role = 'admin') then
      raise exception 'not the owner';
    end if;
    if not v_open then
      raise exception 'no open dispute';
    end if;
  end if;

  if bf_is_test_account(v_order.buyer_id) then
    raise exception 'refund_test_buyer: a test account never receives BizCash';
  end if;

  v_reason := nullif(btrim(coalesce(p_reason, '')), '');
  if v_reason is not null and char_length(v_reason) > 300 then
    raise exception 'refund reason too long';
  end if;

  select balance into v_have from user_wallets where user_id = v_order.seller_id for update;
  v_have := coalesce(v_have, 0);
  if p_mode = 'seller' and v_have < v_order.amount_bfc then
    raise exception 'insufficient balance';
  end if;
  v_move := least(greatest(v_have, 0), v_order.amount_bfc);
  v_owed := v_order.amount_bfc - v_move;

  if v_move > 0 then
    update user_wallets set balance = balance - v_move, updated_at = now() where user_id = v_order.seller_id;
    insert into user_wallets (user_id, balance, currency, updated_at)
    values (v_order.buyer_id, v_move, 'BFC', now())
    on conflict (user_id)
    do update set balance = user_wallets.balance + v_move, updated_at = now();
    insert into wallet_transactions (user_id, type, amount, description)
    values (v_order.seller_id, 'debit', v_move, 'Marketplace refund: ' || coalesce(v_order.listing_title, 'listing'));
    insert into wallet_transactions (user_id, type, amount, description)
    values (v_order.buyer_id, 'credit', v_move, 'Marketplace refund: ' || coalesce(v_order.listing_title, 'listing'));
  end if;

  update marketplace_orders
    set status = 'refunded', refunded_at = now(), refund_reason = v_reason, closed_at = now()
    where id = p_order;

  if v_dispute_id is not null and v_open then
    update marketplace_disputes
      set status = 'refunded', decided_by = p_actor, decided_at = now(), updated_at = now()
      where id = v_dispute_id;
  end if;

  if v_order.listing_id is not null then
    select l.stock, l.is_digital, l.listing_kind, l.status into v_stock, v_is_digital, v_kind, v_lstatus
      from marketplace_listings l where l.id = v_order.listing_id for update;
    if v_lstatus is not null then
      if v_stock is not null then
        update marketplace_listings
          set stock = v_stock + 1,
              status = case when status = 'sold' then 'active' else status end,
              updated_at = now()
          where id = v_order.listing_id;
      elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' and v_lstatus = 'sold' then
        update marketplace_listings set status = 'active', updated_at = now() where id = v_order.listing_id;
      end if;
    end if;
  end if;

  if v_owed > 0 then
    insert into marketplace_refund_debts (order_id, seller_id, buyer_id, amount_bfc, remaining_bfc)
    values (p_order, v_order.seller_id, v_order.buyer_id, v_owed, v_owed)
    returning id into v_debt;
    update marketplace_listings
      set status = 'paused', paused_for_debt = true, updated_at = now()
      where seller_id = v_order.seller_id and status = 'active';
  end if;

  refunded := v_move;
  owed := v_owed;
  debt_id := v_debt;
  return next;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_refund_order(uuid, uuid, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_refund_order(uuid, uuid, text, text) TO service_role;
COMMENT ON FUNCTION public.bfc_refund_order(uuid, uuid, text, text) IS
  'CB3 (212d): a full refund of a BizCash order, by its seller (until the order closes) or by the owner deciding an open dispute (a short seller pays what they have; the rest is a marketplace_refund_debts row and their active listings are paused). Never to a test account; membership is not asked. EXECUTE is service_role only.';


-- ── 212e ── bfc_settle_refund_debt(uuid) ─────────────────────────────────────────────────────────────────────────────
-- Moves what the seller has now (up to what remains) to the buyer, with a debit and a credit row; the debt is settled when
-- nothing remains. When the seller has no open debt left, every listing paused for debt goes back on sale. A settled debt
-- answers moved 0 and changes nothing. Locks: the debt, then the seller's wallet.
CREATE OR REPLACE FUNCTION public.bfc_settle_refund_debt(p_debt uuid)
 RETURNS TABLE (moved integer, remaining integer, settled boolean, restored integer)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  v_debt marketplace_refund_debts%rowtype;
  v_title text;
  v_have integer;
  v_move integer;
  v_left integer;
  v_restored integer := 0;
begin
  select * into v_debt from marketplace_refund_debts where id = p_debt for update;
  if v_debt.id is null then
    raise exception 'debt not found';
  end if;
  if v_debt.status = 'settled' then
    moved := 0; remaining := 0; settled := true; restored := 0;
    return next;
    return;
  end if;
  if bf_is_test_account(v_debt.buyer_id) then
    raise exception 'refund_test_buyer: a test account never receives BizCash';
  end if;

  select balance into v_have from user_wallets where user_id = v_debt.seller_id for update;
  v_move := least(greatest(coalesce(v_have, 0), 0), v_debt.remaining_bfc);
  v_left := v_debt.remaining_bfc - v_move;

  if v_move > 0 then
    select o.listing_title into v_title from marketplace_orders o where o.id = v_debt.order_id;
    update user_wallets set balance = balance - v_move, updated_at = now() where user_id = v_debt.seller_id;
    insert into user_wallets (user_id, balance, currency, updated_at)
    values (v_debt.buyer_id, v_move, 'BFC', now())
    on conflict (user_id)
    do update set balance = user_wallets.balance + v_move, updated_at = now();
    insert into wallet_transactions (user_id, type, amount, description)
    values (v_debt.seller_id, 'debit', v_move, 'Marketplace refund (the rest): ' || coalesce(v_title, 'listing'));
    insert into wallet_transactions (user_id, type, amount, description)
    values (v_debt.buyer_id, 'credit', v_move, 'Marketplace refund (the rest): ' || coalesce(v_title, 'listing'));
    update marketplace_refund_debts
      set remaining_bfc = v_left,
          status = case when v_left = 0 then 'settled' else 'open' end,
          settled_at = case when v_left = 0 then now() else null end,
          updated_at = now()
      where id = p_debt;
  end if;

  if v_left = 0 and not exists (select 1 from marketplace_refund_debts where seller_id = v_debt.seller_id and status = 'open') then
    update marketplace_listings
      set status = 'active', paused_for_debt = false, updated_at = now()
      where seller_id = v_debt.seller_id and paused_for_debt = true and status = 'paused';
    get diagnostics v_restored = row_count;
  end if;

  moved := v_move;
  remaining := v_left;
  settled := v_left = 0;
  restored := v_restored;
  return next;
end;
$function$;

REVOKE EXECUTE ON FUNCTION public.bfc_settle_refund_debt(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_settle_refund_debt(uuid) TO service_role;
COMMENT ON FUNCTION public.bfc_settle_refund_debt(uuid) IS
  'CB3 (212e): pays what a seller has now towards one refund debt; when the seller owes nothing more, the listings paused for debt go back on sale. Called hourly by the server (ENABLE_REFUND_DEBTS). EXECUTE is service_role only.';


-- ── 212f ── bfc_buy_listing(uuid, uuid, 7 x text): new orders are 'paid' ─────────────────────────────────────────────
-- WHAT CHANGES FROM 211e-2 (as applied, CB2B), AND ONLY THIS: the order insert writes status 'paid' in place of 'completed'.
CREATE OR REPLACE FUNCTION public.bfc_buy_listing(p_buyer uuid, p_listing_id uuid,
  p_ship_name text, p_ship_line1 text, p_ship_line2 text, p_ship_city text, p_ship_region text, p_ship_postal text, p_ship_country text)
 RETURNS TABLE (balance integer, order_id uuid, order_number bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
declare
  v_seller uuid;
  v_price integer;
  v_status text;
  v_title text;
  v_is_digital boolean;
  v_file_path text;
  v_file_name text;
  v_stock integer;
  v_kind text;
  v_pickup boolean;
  v_category text;
  v_category_slug text;
  v_new_balance integer;
  v_order_id uuid;
  v_order_number bigint;
  v_ship boolean;
begin
  select l.seller_id, l.price_bfc, l.status, l.title, l.is_digital, l.digital_file_path, l.digital_file_name, l.stock,
         l.listing_kind, l.local_pickup, l.category, l.category_slug
    into v_seller, v_price, v_status, v_title, v_is_digital, v_file_path, v_file_name, v_stock,
         v_kind, v_pickup, v_category, v_category_slug
    from marketplace_listings l
    where l.id = p_listing_id
    for update;

  if v_seller is null then
    raise exception 'listing not found';
  end if;

  if v_status <> 'active' then
    raise exception 'listing not available';
  end if;

  if v_stock is not null and not (v_stock > 0) then
    raise exception 'listing sold out';
  end if;

  if p_buyer = v_seller then
    raise exception 'cannot buy your own listing';
  end if;

  if exists (
    select 1 from member_blocks
    where (blocker_id = p_buyer and blocked_id = v_seller)
       or (blocker_id = v_seller and blocked_id = p_buyer)
  ) then
    raise exception 'listing not available';
  end if;

  v_ship := coalesce(v_is_digital, false) = false
        and coalesce(v_kind, 'product') <> 'service'
        and coalesce(v_pickup, false) = false
        and coalesce(v_category, '') <> 'garage_sale'
        and coalesce(v_category_slug, '') <> 'garage_sale';
  if v_ship and (coalesce(btrim(p_ship_name), '') = '' or coalesce(btrim(p_ship_line1), '') = '' or coalesce(btrim(p_ship_city), '') = ''
                 or coalesce(btrim(p_ship_region), '') = '' or coalesce(btrim(p_ship_postal), '') = '') then
    raise exception 'ship to address required';
  end if;

  v_new_balance := bfc_transfer(
    p_buyer,
    v_seller,
    v_price,
    'Marketplace purchase: ' || coalesce(v_title, 'listing')
  );

  if v_stock is not null then
    update marketplace_listings
      set stock = v_stock - 1,
          status = case when v_stock - 1 = 0 then 'sold' else status end,
          updated_at = now()
      where id = p_listing_id;
  elsif coalesce(v_is_digital, false) = false and coalesce(v_kind, 'product') <> 'service' then
    update marketplace_listings
      set status = 'sold', updated_at = now()
      where id = p_listing_id;
  end if;

  insert into marketplace_orders (listing_id, buyer_id, seller_id, amount_bfc, listing_title, status,
                                  is_digital, digital_file_path, digital_file_name,
                                  ship_name, ship_line1, ship_line2, ship_city, ship_region, ship_postal, ship_country)
  values (p_listing_id, p_buyer, v_seller, v_price, v_title, 'paid',
          coalesce(v_is_digital, false), v_file_path, v_file_name,
          case when v_ship then nullif(btrim(p_ship_name), '') end,
          case when v_ship then nullif(btrim(p_ship_line1), '') end,
          case when v_ship then nullif(btrim(p_ship_line2), '') end,
          case when v_ship then nullif(btrim(p_ship_city), '') end,
          case when v_ship then nullif(btrim(p_ship_region), '') end,
          case when v_ship then nullif(btrim(p_ship_postal), '') end,
          case when v_ship then nullif(upper(btrim(p_ship_country)), '') end)
  returning marketplace_orders.id, marketplace_orders.order_number into v_order_id, v_order_number;

  balance := v_new_balance;
  order_id := v_order_id;
  order_number := v_order_number;
  return next;
end;
$function$;

-- members never call this function directly; the server does, with the service role
REVOKE EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.bfc_buy_listing(uuid, uuid, text, text, text, text, text, text, text) TO service_role;


-- ── 212g ── the read-only checks to run after 212a ... 212f (comments) ─────────────────────────────────────────────────
-- 212g-1  the columns and tables:
--   SELECT table_name, column_name, data_type, is_nullable, column_default
--   FROM information_schema.columns
--   WHERE table_schema = 'public'
--     AND ((table_name = 'marketplace_orders' AND column_name IN ('shipped_at', 'carrier', 'tracking_number', 'delivered_at', 'refunded_at', 'refund_reason', 'closed_at'))
--       OR (table_name = 'marketplace_listings' AND column_name = 'paused_for_debt')
--       OR table_name IN ('marketplace_disputes', 'marketplace_refund_debts'))
--   ORDER BY table_name, ordinal_position;
-- 212g-2  the rules:
--   SELECT conrelid::regclass AS on_table, conname, pg_get_constraintdef(oid) AS rule
--   FROM pg_constraint
--   WHERE conname IN ('marketplace_orders_status_check', 'marketplace_orders_fulfilment_check', 'marketplace_disputes_rules_check',
--                     'marketplace_disputes_photos_check', 'marketplace_refund_debts_rules_check');
-- 212g-3  the grants and RLS (EXECUTE only for postgres and service_role; no anon or authenticated grant on the new tables; RLS on):
--   SELECT 'function' AS kind, routine_name AS name, grantee, privilege_type
--   FROM information_schema.routine_privileges
--   WHERE routine_schema = 'public' AND routine_name IN ('bfc_refund_order', 'bfc_settle_refund_debt', 'bfc_buy_listing')
--   UNION ALL
--   SELECT 'table', table_name, grantee, privilege_type
--   FROM information_schema.role_table_grants
--   WHERE table_schema = 'public' AND table_name IN ('marketplace_disputes', 'marketplace_refund_debts') AND grantee IN ('anon', 'authenticated', 'PUBLIC')
--   UNION ALL
--   SELECT 'rls', relname, '', CASE WHEN relrowsecurity THEN 'on' ELSE 'OFF' END
--   FROM pg_class WHERE oid IN ('public.marketplace_disputes'::regclass, 'public.marketplace_refund_debts'::regclass);
-- 212g-4  the new order status (expected: the text holds 'paid' and no 'completed'):
--   SELECT position('''paid''' in prosrc) > 0 AS writes_paid, position('''completed''' in prosrc) > 0 AS writes_completed
--   FROM pg_proc WHERE proname = 'bfc_buy_listing' AND pronargs = 9;
