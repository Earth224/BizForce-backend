-- 232 (PIFX, Dec 21 2026): scan to connect, photo shapes, the donation bag on Live, BizCash gift and sound switches,
-- contact swaps and gift reports.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, AFTER 231. Paste-safe: every create says IF NOT
-- EXISTS, every CHECK is dropped IF EXISTS and added by name, RLS is on for the new tables with no policies, and the default
-- grants to anon and authenticated are revoked: only the server (service key) reads and writes them.
--
-- NAMED (Dec 21 2026, PIFX, migration 232). BEFORE:
--   The code on a BizForce ID could only open the plain check page; nothing chose where a scan goes.
--   Every member photo was a circle; there was no photo shape.
--   Live had no donation bag; member_support had no "Accept BizCash gifts" or "Gift sounds" switch.
--   Nothing stored a contact sent from a scanned ID, or a visitor's "I sent you money" report.
--
-- WHAT CHANGES
--   232a  member_ids gains scan_dest (profile, card, creds, site, item; NULL is profile), scan_website (https, at most 300),
--         scan_item_id, scan_swap (default true), scan_resume_path (a PDF under resumes/), scan_credentials (a JSON list, at
--         most 20).
--   232b  bf_profiles gains photo_shape: one of the 12 shapes, NULL is Circle.
--   232c  live_streams gains bag_on (default false) and bag_angle (front, left or right).
--   232d  member_support gains accept_bizcash and gift_sounds (both default true).
--   232e  contact_swaps: one row per contact sent from a scanned ID (holder, sender if signed in, name, email or phone,
--         where they met, time).
--   232f  gift_reports: one row per "Did you send it?" (sender, recipient, provider, amount in cents, where, time). Never
--         confirmed by BizForce: the member checks their own wallet app.
--   Until this runs, each feature answers "not available just now" and everything else is unchanged.

-- ── 232a ── member_ids: scan to connect ──────────────────────────────────────
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_dest text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_website text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_item_id uuid;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_swap boolean NOT NULL DEFAULT true;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_resume_path text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS scan_credentials jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_dest_check;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_dest_check CHECK (scan_dest IS NULL OR scan_dest IN ('profile', 'card', 'creds', 'site', 'item'));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_website_check;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_website_check CHECK (scan_website IS NULL OR (scan_website LIKE 'https://%' AND char_length(scan_website) < 301));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_resume_check;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_resume_check CHECK (scan_resume_path IS NULL OR (scan_resume_path LIKE 'resumes/%' AND char_length(scan_resume_path) < 301));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_credentials_check;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_credentials_check CHECK (jsonb_typeof(scan_credentials) = 'array' AND jsonb_array_length(scan_credentials) < 21);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_site_has_website;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_site_has_website CHECK (scan_dest IS DISTINCT FROM 'site' OR scan_website IS NOT NULL);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_scan_item_has_item;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_scan_item_has_item CHECK (scan_dest IS DISTINCT FROM 'item' OR scan_item_id IS NOT NULL);
COMMENT ON COLUMN public.member_ids.scan_dest IS '232 (PIFX): what the code on the member''s ID opens. NULL is their profile. Server only.';

-- ── 232b ── bf_profiles: the photo shape ─────────────────────────────────────
ALTER TABLE public.bf_profiles ADD COLUMN IF NOT EXISTS photo_shape text;
ALTER TABLE public.bf_profiles DROP CONSTRAINT IF EXISTS bf_profiles_photo_shape_check;
ALTER TABLE public.bf_profiles ADD CONSTRAINT bf_profiles_photo_shape_check CHECK (photo_shape IS NULL OR photo_shape IN ('circle', 'squircle', 'rsquare', 'hex', 'oct', 'shield', 'diamond', 'seal', 'arch', 'rosette', 'petal', 'tri'));
COMMENT ON COLUMN public.bf_profiles.photo_shape IS '232 (PIFX): the shape the member''s photo is shown in everywhere (assets/bf/bf-shapes.json). NULL is Circle.';

-- ── 232c ── live_streams: the donation bag ───────────────────────────────────
ALTER TABLE public.live_streams ADD COLUMN IF NOT EXISTS bag_on boolean NOT NULL DEFAULT false;
ALTER TABLE public.live_streams ADD COLUMN IF NOT EXISTS bag_angle text;
ALTER TABLE public.live_streams DROP CONSTRAINT IF EXISTS live_streams_bag_angle_check;
ALTER TABLE public.live_streams ADD CONSTRAINT live_streams_bag_angle_check CHECK (bag_angle IS NULL OR bag_angle IN ('front', 'left', 'right'));

-- ── 232d ── member_support: the two switches ─────────────────────────────────
ALTER TABLE public.member_support ADD COLUMN IF NOT EXISTS accept_bizcash boolean NOT NULL DEFAULT true;
ALTER TABLE public.member_support ADD COLUMN IF NOT EXISTS gift_sounds boolean NOT NULL DEFAULT true;

-- ── 232e ── contact_swaps ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.contact_swaps (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  holder_id uuid NOT NULL,
  sender_id uuid,
  name text NOT NULL,
  contact text NOT NULL,
  met text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS contact_swaps_holder_idx ON public.contact_swaps (holder_id, created_at DESC);
ALTER TABLE public.contact_swaps DROP CONSTRAINT IF EXISTS contact_swaps_sizes_check;
ALTER TABLE public.contact_swaps ADD CONSTRAINT contact_swaps_sizes_check CHECK (char_length(name) BETWEEN 1 AND 80 AND char_length(contact) BETWEEN 1 AND 120 AND (met IS NULL OR char_length(met) < 121));
ALTER TABLE public.contact_swaps ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.contact_swaps FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.contact_swaps IS '232 (PIFX): contacts sent to a member from their scanned BizForce ID. Server only.';

-- ── 232f ── gift_reports ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.gift_reports (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sender_id uuid NOT NULL,
  recipient_id uuid NOT NULL,
  provider text NOT NULL,
  amount_cents integer NOT NULL,
  context text NOT NULL DEFAULT 'profile',
  ref_id uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS gift_reports_recipient_idx ON public.gift_reports (recipient_id, created_at DESC);
ALTER TABLE public.gift_reports DROP CONSTRAINT IF EXISTS gift_reports_provider_check;
ALTER TABLE public.gift_reports ADD CONSTRAINT gift_reports_provider_check CHECK (provider IN ('paypal', 'cashapp', 'venmo', 'kofi', 'buymeacoffee', 'patreon', 'stripe', 'zelle'));
ALTER TABLE public.gift_reports DROP CONSTRAINT IF EXISTS gift_reports_amount_check;
ALTER TABLE public.gift_reports ADD CONSTRAINT gift_reports_amount_check CHECK (amount_cents BETWEEN 1 AND 1000000);
ALTER TABLE public.gift_reports DROP CONSTRAINT IF EXISTS gift_reports_context_check;
ALTER TABLE public.gift_reports ADD CONSTRAINT gift_reports_context_check CHECK (context IN ('profile', 'post', 'live'));
ALTER TABLE public.gift_reports DROP CONSTRAINT IF EXISTS gift_reports_not_self;
ALTER TABLE public.gift_reports ADD CONSTRAINT gift_reports_not_self CHECK (sender_id <> recipient_id);
ALTER TABLE public.gift_reports ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.gift_reports FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.gift_reports IS '232 (PIFX): unconfirmed "I sent you money" reports from the donation bag. BizForce never handles that money. Server only.';

-- ── 232g ── read only: every row true ────────────────────────────────────────
SELECT 'member_ids has the 6 scan columns' AS check_name, (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_ids' AND c.column_name IN ('scan_dest', 'scan_website', 'scan_item_id', 'scan_swap', 'scan_resume_path', 'scan_credentials')) = 6 AS ok
UNION ALL SELECT 'member_ids has the 6 scan CHECKs once each', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_ids') AND k.conname IN ('member_ids_scan_dest_check', 'member_ids_scan_website_check', 'member_ids_scan_resume_check', 'member_ids_scan_credentials_check', 'member_ids_scan_site_has_website', 'member_ids_scan_item_has_item')) = 6
UNION ALL SELECT 'bf_profiles.photo_shape exists', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'bf_profiles' AND c.column_name = 'photo_shape')
UNION ALL SELECT 'bf_profiles_photo_shape_check exists', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.bf_profiles') AND k.conname = 'bf_profiles_photo_shape_check')
UNION ALL SELECT 'live_streams has bag_on and bag_angle', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'live_streams' AND c.column_name IN ('bag_on', 'bag_angle')) = 2
UNION ALL SELECT 'member_support has accept_bizcash and gift_sounds', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_support' AND c.column_name IN ('accept_bizcash', 'gift_sounds')) = 2
UNION ALL SELECT 'contact_swaps exists', to_regclass('public.contact_swaps') IS NOT NULL
UNION ALL SELECT 'gift_reports exists', to_regclass('public.gift_reports') IS NOT NULL
UNION ALL SELECT 'gift_reports has its 4 CHECKs once each', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.gift_reports') AND k.conname IN ('gift_reports_provider_check', 'gift_reports_amount_check', 'gift_reports_context_check', 'gift_reports_not_self')) = 4
UNION ALL SELECT 'contact_swaps has RLS on', (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.contact_swaps'))
UNION ALL SELECT 'gift_reports has RLS on', (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.gift_reports'))
UNION ALL SELECT 'the two new tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('contact_swaps', 'gift_reports')) = 0
UNION ALL SELECT 'anon cannot read contact_swaps', NOT has_table_privilege('anon', 'public.contact_swaps', 'SELECT')
UNION ALL SELECT 'authenticated cannot read gift_reports', NOT has_table_privilege('authenticated', 'public.gift_reports', 'SELECT')
UNION ALL SELECT 'no member_ids row has a bad scan_dest', (SELECT count(*) FROM public.member_ids m WHERE m.scan_dest IS NOT NULL AND m.scan_dest NOT IN ('profile', 'card', 'creds', 'site', 'item')) = 0;
