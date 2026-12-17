-- 225 (LDV, Dec 16 2026): the 8 guest layouts a desktop host can pick for BizForce Live. WRITTEN ONLY: the owner applies it by
-- hand in the Supabase SQL editor, like 216 to 224.
-- NAMED (Dec 16 2026, LDV, migration 225). BEFORE: 223c's rule live_streams_guest_layout_check CHECK (guest_layout IN ('boxes',
-- 'grid')), 2 values.
--
-- WHAT CHANGES. Only that one rule, widened to 8 values:
--   'boxes'         Boxes right (the default, unchanged)     'spotlight'  Spotlight
--   'boxes_left'    Boxes left                               'side'       Side by side
--   'boxes_bottom'  Boxes bottom                             'grid'       Grid 2 x 2 (unchanged)
--   'boxes_top'     Boxes top                                'grid_row'   Grid row
-- The column, its default ('boxes') and NOT NULL are unchanged, and no row is updated: every existing row holds 'boxes' or
-- 'grid', which stay valid. A phone host still only picks 'boxes' or 'grid' (the phone's picker is unchanged); a desktop host
-- can pick all 8. The layout is drawn into the host's one stream, so every viewer, phone or desktop, sees the same picture.
--
-- WHAT IS NOT STORED. Camera framing (each person's zoom and position, per layout) lives in the host's and each guest's page
-- memory for the live's duration only: it is drawn into the host's stream and needs no table.
--
-- PASTE-SAFE. Each part (225a, 225b) is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no "less or equal" or
-- "greater or equal" operators. The CHECK is dropped IF EXISTS and added by name in one ALTER TABLE, so a failure leaves the
-- old rule in place. 225b only reads.
--
-- WHAT EACH PART DOES
--   225a  live_streams.guest_layout: the rule widened to the 8 layouts, and the column's comment.
--   225b  read only: one row per item, true when it is in place (every row true).

-- ── 225a ── live_streams.guest_layout: 8 layouts ──────────────────────────────
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_guest_layout_check,
  ADD CONSTRAINT live_streams_guest_layout_check CHECK (guest_layout IN ('boxes', 'boxes_left', 'boxes_bottom', 'boxes_top', 'spotlight', 'side', 'grid', 'grid_row'));
COMMENT ON COLUMN public.live_streams.guest_layout IS
  'LDV (225; MGC 223): how guests are shown, chosen by the host: boxes (the default; Boxes right), boxes_left, boxes_bottom, boxes_top, spotlight, side (side by side), grid (Grid 2 x 2) or grid_row. A phone host picks boxes or grid; a desktop host any of the 8. Drawn into the host''s stream, so every viewer sees the same.';

-- ── 225b ── read only: every row true ─────────────────────────────────────────
SELECT 'live_streams.guest_layout text not null default boxes' AS item, EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_streams' AND column_name = 'guest_layout' AND data_type = 'text' AND is_nullable = 'NO' AND column_default LIKE '''boxes''%') AS ok
UNION ALL SELECT 'rule live_streams_guest_layout_check exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_guest_layout_check') = 1
UNION ALL SELECT 'rule names the 8 layouts in order', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_guest_layout_check' AND pg_get_constraintdef(k.oid) LIKE '%''boxes''%''boxes_left''%''boxes_bottom''%''boxes_top''%''spotlight''%''side''%''grid''%''grid_row''%')
UNION ALL SELECT 'rule names exactly 8 values', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_guest_layout_check' AND (length(pg_get_constraintdef(k.oid)) - length(replace(pg_get_constraintdef(k.oid), '::text', ''))) / 6 = 8)
UNION ALL SELECT 'no other rule on live_streams mentions guest_layout', NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname <> 'live_streams_guest_layout_check' AND pg_get_constraintdef(k.oid) LIKE '%guest_layout%')
UNION ALL SELECT 'every live_streams row is still valid', NOT EXISTS (SELECT 1 FROM public.live_streams WHERE guest_layout IS NULL OR guest_layout NOT IN ('boxes', 'boxes_left', 'boxes_bottom', 'boxes_top', 'spotlight', 'side', 'grid', 'grid_row'))
UNION ALL SELECT 'the comment names 225', EXISTS (SELECT 1 FROM pg_description d JOIN pg_attribute a ON a.attrelid = d.objoid AND a.attnum = d.objsubid WHERE d.objoid = to_regclass('public.live_streams') AND a.attname = 'guest_layout' AND d.description LIKE 'LDV (225%');
