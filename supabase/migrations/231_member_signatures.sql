-- 231 (PIDB, Dec 20 2026): handwritten signatures on the BizForce ID, kept privately, and their audit log.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, AFTER 230 (it adds columns to 230's member_ids).
--
-- NAMED (Dec 20 2026, PIDB, migration 231). BEFORE:
--   The card's signature was only the member's name in a font; nothing handwritten was stored anywhere.
--   No record of signature saves, changes, removals or refused duplicates.
--
-- WHAT CHANGES
--   231a  member_ids gains the signature columns, read and written only by the server (lib/signatures.js):
--           sig_mode           draw or upload (NULL: none saved)
--           sig_svg            the vector the server composed itself: path data only, numbers to one decimal (at most 700,000 characters)
--           sig_png            an upload that could not be traced: the cleaned transparent PNG, base64 (at most 1,100,000 characters)
--           sig_w, sig_h       the signature's box
--           sig_fp_hash        SHA-256 of the 96 x 32 fingerprint grid (the exact duplicate check), indexed
--           sig_fp_grid        that grid, 768 hex characters (the near duplicate check)
--           sig_phash          the 128-bit perceptual hash, 32 hex characters
--           sig_attested_at    when the member ticked "This is my own signature" (uploads)
--           sig_saved_at       when it was saved
--           sig_protected_png  the visitor's protected picture (at most 480 px wide), cached, base64
--           sig_protected_key  what that picture was made from; a different key makes it again
--   231b  signature_events: the owner's audit log. One row per save, change, removal and refused duplicate: the member, the
--         time, the mode, the action, the outcome, and for a refused duplicate the account it matched. No pictures.
--   RLS is on for the new table with no policies, and the default grants to anon and authenticated are revoked, as 230 did
--   for member_ids: only the server (service key) reads and writes them. No storage bucket is used.
--   Until this runs, the handwritten modes answer "not available just now" and every card keeps its font signature.

-- ── 231a ── member_ids: the signature columns ────────────────────────────────
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_mode text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_svg text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_png text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_w numeric;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_h numeric;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_fp_hash text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_fp_grid text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_phash text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_attested_at timestamptz;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_saved_at timestamptz;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_protected_png text;
ALTER TABLE public.member_ids ADD COLUMN IF NOT EXISTS sig_protected_key text;
CREATE INDEX IF NOT EXISTS member_ids_sig_fp_hash_idx ON public.member_ids (sig_fp_hash);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_mode_check;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_mode_check CHECK (sig_mode IS NULL OR sig_mode IN ('draw', 'upload'));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_one_kind;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_one_kind CHECK (sig_mode IS NULL OR ((sig_svg IS NOT NULL) <> (sig_png IS NOT NULL)));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_svg_size;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_svg_size CHECK (sig_svg IS NULL OR char_length(sig_svg) < 700001);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_png_size;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_png_size CHECK (sig_png IS NULL OR char_length(sig_png) < 1100001);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_fingerprint;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_fingerprint CHECK (sig_mode IS NULL OR (sig_fp_hash IS NOT NULL AND sig_fp_hash ~ '^[0-9a-f]{64}$' AND sig_fp_grid IS NOT NULL AND sig_fp_grid ~ '^[0-9a-f]{768}$' AND sig_phash IS NOT NULL AND sig_phash ~ '^[0-9a-f]{32}$'));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_box;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_box CHECK (sig_mode IS NULL OR (sig_w IS NOT NULL AND sig_h IS NOT NULL AND sig_w > 0 AND sig_h > 0 AND sig_w < 4001 AND sig_h < 4001));
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_upload_attested;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_upload_attested CHECK (sig_mode IS DISTINCT FROM 'upload' OR sig_attested_at IS NOT NULL);
ALTER TABLE public.member_ids DROP CONSTRAINT IF EXISTS member_ids_sig_protected_size;
ALTER TABLE public.member_ids ADD CONSTRAINT member_ids_sig_protected_size CHECK (sig_protected_png IS NULL OR char_length(sig_protected_png) < 700001);
COMMENT ON COLUMN public.member_ids.sig_svg IS '231 (PIDB): the member''s handwritten signature as vector path data. Private: only its owner may load it (GET /api/id/signature/:userId). Server only.';
COMMENT ON COLUMN public.member_ids.sig_protected_png IS '231 (PIDB): the protected picture visitors get (at most 480 px, guilloche and ID micro-text through the ink), cached. Server only.';

-- ── 231b ── signature_events ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.signature_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL,
  at timestamptz NOT NULL DEFAULT now(),
  mode text,
  action text NOT NULL,
  outcome text NOT NULL,
  matched_user_id uuid
);
CREATE INDEX IF NOT EXISTS signature_events_at_idx ON public.signature_events (at DESC);
CREATE INDEX IF NOT EXISTS signature_events_user_idx ON public.signature_events (user_id);
ALTER TABLE public.signature_events DROP CONSTRAINT IF EXISTS signature_events_action_check;
ALTER TABLE public.signature_events ADD CONSTRAINT signature_events_action_check CHECK (action IN ('save', 'change', 'remove', 'duplicate_refused'));
ALTER TABLE public.signature_events DROP CONSTRAINT IF EXISTS signature_events_outcome_check;
ALTER TABLE public.signature_events ADD CONSTRAINT signature_events_outcome_check CHECK (outcome IN ('saved', 'removed', 'refused'));
ALTER TABLE public.signature_events DROP CONSTRAINT IF EXISTS signature_events_mode_check;
ALTER TABLE public.signature_events ADD CONSTRAINT signature_events_mode_check CHECK (mode IS NULL OR mode IN ('draw', 'upload'));
ALTER TABLE public.signature_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.signature_events FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.signature_events IS '231 (PIDB): the owner''s audit log of handwritten signatures (save, change, remove, refused duplicate). No pictures. Server only.';

-- ── 231c ── read only: every row true ────────────────────────────────────────
SELECT 'member_ids.sig_svg exists' AS check_name, EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_ids' AND c.column_name = 'sig_svg') AS ok
UNION ALL SELECT 'member_ids has all 12 sig columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'member_ids' AND c.column_name LIKE 'sig\_%') = 12
UNION ALL SELECT 'member_ids_sig_fp_hash_idx exists', to_regclass('public.member_ids_sig_fp_hash_idx') IS NOT NULL
UNION ALL SELECT 'member_ids has the 8 sig CHECKs once each', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.member_ids') AND k.conname IN ('member_ids_sig_mode_check', 'member_ids_sig_one_kind', 'member_ids_sig_svg_size', 'member_ids_sig_png_size', 'member_ids_sig_fingerprint', 'member_ids_sig_box', 'member_ids_sig_upload_attested', 'member_ids_sig_protected_size')) = 8
UNION ALL SELECT 'signature_events exists', to_regclass('public.signature_events') IS NOT NULL
UNION ALL SELECT 'signature_events has its 3 CHECKs once each', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.signature_events') AND k.conname IN ('signature_events_action_check', 'signature_events_outcome_check', 'signature_events_mode_check')) = 3
UNION ALL SELECT 'signature_events has RLS on', (SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.signature_events'))
UNION ALL SELECT 'signature_events has no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = 'signature_events') = 0
UNION ALL SELECT 'anon cannot read signature_events', NOT has_table_privilege('anon', 'public.signature_events', 'SELECT')
UNION ALL SELECT 'authenticated cannot read member_ids', NOT has_table_privilege('authenticated', 'public.member_ids', 'SELECT')
UNION ALL SELECT 'no stored signature lacks its fingerprint', (SELECT count(*) FROM public.member_ids m WHERE m.sig_mode IS NOT NULL AND m.sig_fp_hash IS NULL) = 0;
