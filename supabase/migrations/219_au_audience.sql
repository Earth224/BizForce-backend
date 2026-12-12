-- 219 (AU, Dec 11 2026): Who engaged, Your audience, agent reach-out. WRITTEN ONLY: the owner applies it by hand in the
-- Supabase SQL editor, one part at a time, in order (219a, 219b, 219c, 219d, 219e, then 219f to read the result back).
-- Every part can be run again safely (IF NOT EXISTS; each rule is dropped IF EXISTS before it is added). No BizCash moves.
-- Saves are never read here: no part touches post_saves or listing_saves.

-- 219a. Lead Radar gets a place for BizForce members (in-app people from Your audience).
--   member_leads (migration 204) is keyed by its source; source 'member' is a BizForce member, external_id their user id,
--   member_id the same id as a real reference (the lead goes away with the account). contact_via says who reached out
--   ('me' or 'agent'), contacted_at when, responded_at when they first answered (Lead Radar's own 'replied' status keeps
--   its meaning: you reached out). One lead per member per owner.
ALTER TABLE public.member_leads ADD COLUMN IF NOT EXISTS member_id uuid REFERENCES public.users(id) ON DELETE CASCADE;
ALTER TABLE public.member_leads ADD COLUMN IF NOT EXISTS contact_via text;
ALTER TABLE public.member_leads ADD COLUMN IF NOT EXISTS contacted_at timestamptz;
ALTER TABLE public.member_leads ADD COLUMN IF NOT EXISTS responded_at timestamptz;
ALTER TABLE public.member_leads DROP CONSTRAINT IF EXISTS member_leads_source_check;
ALTER TABLE public.member_leads ADD CONSTRAINT member_leads_source_check
  CHECK (source IN ('bizforce', 'bluesky', 'youtube', 'threads', 'member'));
ALTER TABLE public.member_leads DROP CONSTRAINT IF EXISTS member_leads_member_check;
ALTER TABLE public.member_leads ADD CONSTRAINT member_leads_member_check
  CHECK ((source = 'member') = (member_id IS NOT NULL) AND (member_id IS NULL OR member_id <> user_id));
ALTER TABLE public.member_leads DROP CONSTRAINT IF EXISTS member_leads_contact_via_check;
ALTER TABLE public.member_leads ADD CONSTRAINT member_leads_contact_via_check
  CHECK (contact_via IS NULL OR contact_via IN ('me', 'agent'));
CREATE UNIQUE INDEX IF NOT EXISTS member_leads_user_member_key ON public.member_leads (user_id, member_id) WHERE member_id IS NOT NULL;

-- 219b. The Sales Agent's reach-out drafts, waiting for the owner's approval. Nothing is sent from here: the server sends a
--   draft only after the owner approves it, through the existing BizForce messages route. status: pending (written, not
--   approved), approved, waiting (approved but over the day's limit; sent later, and the page says so), sent, skipped,
--   failed or refused (blocked, or messages turned off). One open draft (pending or waiting) per person per owner.
CREATE TABLE IF NOT EXISTS public.audience_drafts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  member_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  batch_id uuid,
  task_id uuid,
  tone text NOT NULL DEFAULT 'friendly',
  why jsonb NOT NULL DEFAULT '[]'::jsonb,
  body text NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  message_id uuid,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  sent_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.audience_drafts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.audience_drafts FROM anon, authenticated;
ALTER TABLE public.audience_drafts DROP CONSTRAINT IF EXISTS audience_drafts_status_check;
ALTER TABLE public.audience_drafts ADD CONSTRAINT audience_drafts_status_check
  CHECK (status IN ('pending', 'approved', 'waiting', 'sent', 'skipped', 'failed', 'refused'));
ALTER TABLE public.audience_drafts DROP CONSTRAINT IF EXISTS audience_drafts_tone_check;
ALTER TABLE public.audience_drafts ADD CONSTRAINT audience_drafts_tone_check
  CHECK (tone IN ('friendly', 'short', 'offer'));
ALTER TABLE public.audience_drafts DROP CONSTRAINT IF EXISTS audience_drafts_text_check;
ALTER TABLE public.audience_drafts ADD CONSTRAINT audience_drafts_text_check
  CHECK (char_length(body) > 0 AND char_length(body) < 2001 AND jsonb_typeof(why) = 'array');
ALTER TABLE public.audience_drafts DROP CONSTRAINT IF EXISTS audience_drafts_not_self_check;
ALTER TABLE public.audience_drafts ADD CONSTRAINT audience_drafts_not_self_check CHECK (owner_id <> member_id);
CREATE UNIQUE INDEX IF NOT EXISTS audience_drafts_one_open ON public.audience_drafts (owner_id, member_id) WHERE status IN ('pending', 'waiting');
CREATE INDEX IF NOT EXISTS audience_drafts_owner_status_idx ON public.audience_drafts (owner_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS audience_drafts_owner_sent_idx ON public.audience_drafts (owner_id, sent_at DESC) WHERE sent_at IS NOT NULL;

-- 219c. Two member settings in user_preferences (migration 030): when the "Tap a number to see who" hint was seen (it shows
--   once per member, on any device), and whether the member accepts BizForce messages. accept_messages is true for everyone;
--   nothing turns it off until a Settings switch for it is approved (none exists today). The server will refuse a message, and
--   the agent will never draft one, to a member who has it off.
ALTER TABLE public.user_preferences ADD COLUMN IF NOT EXISTS au_hint_seen_at timestamptz;
ALTER TABLE public.user_preferences ADD COLUMN IF NOT EXISTS accept_messages boolean NOT NULL DEFAULT true;

-- 219d. Indexes on messages for the batched "did they reply" reads (no migration has made one before). Building them holds
--   new messages back for a moment while they are made; run this part when the app is quiet.
CREATE INDEX IF NOT EXISTS messages_sender_receiver_created_idx ON public.messages (sender_id, receiver_id, created_at DESC);
CREATE INDEX IF NOT EXISTS messages_receiver_sender_created_idx ON public.messages (receiver_id, sender_id, created_at DESC);

-- 219e. Your audience in one read: everyone who follows the owner, or liked, commented on or tipped the owner's posts, or
--   liked the owner's listings. Never saves. Not the owner, and nobody blocked either way. One row per person: when they
--   followed, each count, the BFC tipped, and their latest interaction. Only the server (service_role) may run it.
CREATE OR REPLACE FUNCTION public.au_audience(p_owner uuid)
RETURNS TABLE (member_id uuid, follows_since timestamptz, likes integer, comments integer, tips integer, tip_bfc bigint,
  listing_likes integer, interactions integer, last_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  WITH ev AS (
    SELECT f.follower_id AS who, 'follow'::text AS kind, f.created_at AS at, 0 AS bfc
      FROM public.follows f WHERE f.following_id = p_owner
    UNION ALL
    SELECT l.user_id, 'like', l.created_at, 0
      FROM public.post_likes l JOIN public.posts p ON p.id = l.post_id WHERE p.author_id = p_owner
    UNION ALL
    SELECT c.author_id, 'comment', c.created_at, 0
      FROM public.post_comments c JOIN public.posts p ON p.id = c.post_id
      WHERE p.author_id = p_owner AND c.status = 'published' AND c.author_id IS NOT NULL
    UNION ALL
    SELECT t.sender_id, 'tip', t.created_at, t.amount_bfc
      FROM public.post_tips t WHERE t.receiver_id = p_owner AND t.sender_id IS NOT NULL
    UNION ALL
    SELECT ll.user_id, 'listing_like', ll.created_at, 0
      FROM public.listing_likes ll JOIN public.marketplace_listings m ON m.id = ll.listing_id WHERE m.seller_id = p_owner
  )
  SELECT e.who,
    max(e.at) FILTER (WHERE e.kind = 'follow'),
    (count(*) FILTER (WHERE e.kind = 'like'))::integer,
    (count(*) FILTER (WHERE e.kind = 'comment'))::integer,
    (count(*) FILTER (WHERE e.kind = 'tip'))::integer,
    coalesce(sum(e.bfc) FILTER (WHERE e.kind = 'tip'), 0)::bigint,
    (count(*) FILTER (WHERE e.kind = 'listing_like'))::integer,
    count(*)::integer,
    max(e.at)
  FROM ev e
  WHERE e.who IS NOT NULL AND e.who <> p_owner
    AND NOT EXISTS (SELECT 1 FROM public.member_blocks b
      WHERE (b.blocker_id = p_owner AND b.blocked_id = e.who) OR (b.blocker_id = e.who AND b.blocked_id = p_owner))
  GROUP BY e.who
$$;
REVOKE ALL ON FUNCTION public.au_audience(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.au_audience(uuid) FROM anon, authenticated;
GRANT EXECUTE ON FUNCTION public.au_audience(uuid) TO service_role;

-- 219f. Read-only: what is now in place, as one result (UNION ALL), since the editor shows only the last result.
SELECT 'member_leads has member_id' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'member_leads' AND column_name = 'member_id'))::text AS value
UNION ALL
SELECT 'member_leads has contact_via' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'member_leads' AND column_name = 'contact_via'))::text AS value
UNION ALL
SELECT 'member_leads has contacted_at' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'member_leads' AND column_name = 'contacted_at'))::text AS value
UNION ALL
SELECT 'member_leads has responded_at' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'member_leads' AND column_name = 'responded_at'))::text AS value
UNION ALL
SELECT 'member_leads source rule' AS item, (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_leads') AND k.conname = 'member_leads_source_check') AS value
UNION ALL
SELECT 'member_leads member rule' AS item, (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_leads') AND k.conname = 'member_leads_member_check') AS value
UNION ALL
SELECT 'member_leads contact_via rule' AS item, (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_leads') AND k.conname = 'member_leads_contact_via_check') AS value
UNION ALL
SELECT 'index member_leads_user_member_key' AS item, (to_regclass('public.member_leads_user_member_key') IS NOT NULL)::text AS value
UNION ALL
SELECT 'audience_drafts exists' AS item, (to_regclass('public.audience_drafts') IS NOT NULL)::text AS value
UNION ALL
SELECT 'audience_drafts RLS on' AS item, (SELECT c.relrowsecurity::text FROM pg_class c WHERE c.oid = to_regclass('public.audience_drafts')) AS value
UNION ALL
SELECT 'audience_drafts anon can read (should be false)' AS item, has_table_privilege('anon', 'public.audience_drafts', 'SELECT')::text AS value
UNION ALL
SELECT 'audience_drafts authenticated can read (should be false)' AS item, has_table_privilege('authenticated', 'public.audience_drafts', 'SELECT')::text AS value
UNION ALL
SELECT 'audience_drafts status rule' AS item, (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.audience_drafts') AND k.conname = 'audience_drafts_status_check') AS value
UNION ALL
SELECT 'audience_drafts tone rule' AS item, (SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.audience_drafts') AND k.conname = 'audience_drafts_tone_check') AS value
UNION ALL
SELECT 'index audience_drafts_one_open' AS item, (to_regclass('public.audience_drafts_one_open') IS NOT NULL)::text AS value
UNION ALL
SELECT 'user_preferences has au_hint_seen_at' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_preferences' AND column_name = 'au_hint_seen_at'))::text AS value
UNION ALL
SELECT 'user_preferences has accept_messages' AS item, (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'user_preferences' AND column_name = 'accept_messages'))::text AS value
UNION ALL
SELECT 'members with messages turned off (should be 0)' AS item, (SELECT count(*)::text FROM public.user_preferences WHERE accept_messages = false) AS value
UNION ALL
SELECT 'index messages_sender_receiver_created_idx' AS item, (to_regclass('public.messages_sender_receiver_created_idx') IS NOT NULL)::text AS value
UNION ALL
SELECT 'index messages_receiver_sender_created_idx' AS item, (to_regclass('public.messages_receiver_sender_created_idx') IS NOT NULL)::text AS value
UNION ALL
SELECT 'au_audience security definer (should be true)' AS item, (SELECT p.prosecdef::text FROM pg_proc p WHERE p.oid = (SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'au_audience')) AS value
UNION ALL
SELECT 'au_audience anon can execute (should be false)' AS item, (SELECT has_function_privilege('anon', (SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'au_audience'), 'EXECUTE')::text) AS value
UNION ALL
SELECT 'au_audience authenticated can execute (should be false)' AS item, (SELECT has_function_privilege('authenticated', (SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'au_audience'), 'EXECUTE')::text) AS value
UNION ALL
SELECT 'au_audience service_role can execute (should be true)' AS item, (SELECT has_function_privilege('service_role', (SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'au_audience'), 'EXECUTE')::text) AS value
UNION ALL
SELECT 'member leads of source member (0 before AU is built)' AS item, (SELECT count(*)::text FROM public.member_leads WHERE source = 'member') AS value
UNION ALL
SELECT 'audience_drafts rows (0 before AU is built)' AS item, (SELECT count(*)::text FROM public.audience_drafts) AS value;
