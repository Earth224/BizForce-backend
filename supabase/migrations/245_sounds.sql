-- 245 (MUSIC, Dec 31 2026): music and sounds for video posts and Lives.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor, before ENABLE_SOUNDS is set. It needs posts (193), the
-- profile's tracks (009) and content_reports (191, 216), which are all there, and may run in any order with any other that waits.
-- Paste-safe: IF NOT EXISTS on what is created, every CHECK dropped IF EXISTS and added by name, no "less or equal" or "greater or
-- equal" operator, no DO block and no BEGIN/COMMIT. No existing row or policy is changed.
--
-- NAMED (MUSIC 2026-12-31, migration 245). BEFORE: no sounds and no post_sounds table; bf_music_tracks had no rights confirmation;
-- content_reports took eight kinds of thing (migration 216's list), and a sound was not one.
--
-- WHAT IT ADDS
--   245a  sounds: the BizForce Sounds (CC0 and CC BY only, held by a CHECK) and members' original sounds.
--   245b  post_sounds: the sound of a video post, where it starts and the two volumes.
--   245c  the indexes.
--   245d  closed to the browser's own roles: row level security on, nothing granted, no policies. Only the server reads or writes them.
--   245e  bf_music_tracks: when the rights were confirmed, and "Let me use it as a sound on my posts".
--   245f  content_reports: a sound can be reported. moderation_queue and copyright_notices hold no list of kinds, so neither changes.
--   245g  read only: every row must say true.

-- ── 245a ── sounds ──────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.sounds (
  id               uuid        DEFAULT gen_random_uuid() PRIMARY KEY,
  kind             text        NOT NULL,
  title            text        NOT NULL,
  artist           text        NULL,
  duration_ms      integer     NOT NULL,
  r2_key           text        NULL,
  cover_a          text        NULL,
  cover_b          text        NULL,
  status           text        NOT NULL DEFAULT 'active',
  removed_reason   text        NULL,
  use_count        integer     NOT NULL DEFAULT 0,
  created_at       timestamptz NOT NULL DEFAULT now(),
  license          text        NULL,
  license_version  text        NULL,
  license_url      text        NULL,
  creator          text        NULL,
  creator_url      text        NULL,
  source           text        NULL,
  source_id        text        NULL,
  source_url       text        NULL,
  attribution      text        NULL,
  owner_id         uuid        NULL REFERENCES public.users(id) ON DELETE CASCADE,
  track_id         uuid        NULL REFERENCES public.bf_music_tracks(id) ON DELETE SET NULL
);
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_kind_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_kind_chk CHECK (kind IN ('library', 'original'));
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_status_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_status_chk CHECK (status IN ('active', 'removed'));
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_license_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_license_chk CHECK (license IS NULL OR license IN ('cc0', 'by'));
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_duration_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_duration_chk CHECK (duration_ms > 0);
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_library_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_library_chk CHECK (kind <> 'library' OR (license IS NOT NULL AND r2_key IS NOT NULL AND creator IS NOT NULL AND source IS NOT NULL AND source_id IS NOT NULL AND source_url IS NOT NULL AND attribution IS NOT NULL AND owner_id IS NULL));
ALTER TABLE public.sounds DROP CONSTRAINT IF EXISTS sounds_original_chk;
ALTER TABLE public.sounds ADD CONSTRAINT sounds_original_chk CHECK (kind <> 'original' OR (owner_id IS NOT NULL AND license IS NULL));
COMMENT ON TABLE public.sounds IS '245 (MUSIC): the BizForce Sounds (CC0 and CC BY only, each with its attribution) and members'' original sounds. Server only.';

-- ── 245b ── post_sounds ─────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.post_sounds (
  post_id       uuid        PRIMARY KEY REFERENCES public.posts(id) ON DELETE CASCADE,
  sound_id      uuid        NOT NULL REFERENCES public.sounds(id) ON DELETE CASCADE,
  start_ms      integer     NOT NULL DEFAULT 0,
  clip_volume   smallint    NOT NULL DEFAULT 60,
  music_volume  smallint    NOT NULL DEFAULT 80,
  created_at    timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.post_sounds DROP CONSTRAINT IF EXISTS post_sounds_start_chk;
ALTER TABLE public.post_sounds ADD CONSTRAINT post_sounds_start_chk CHECK (start_ms > -1);
ALTER TABLE public.post_sounds DROP CONSTRAINT IF EXISTS post_sounds_volume_chk;
ALTER TABLE public.post_sounds ADD CONSTRAINT post_sounds_volume_chk CHECK (clip_volume BETWEEN 0 AND 100 AND music_volume BETWEEN 0 AND 100);
COMMENT ON TABLE public.post_sounds IS '245 (MUSIC): the sound of a video post, where it starts in the sound, and the clip''s and the music''s volumes. Server only.';

-- ── 245c ── the indexes ─────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS sounds_list_idx ON public.sounds (kind, status, use_count DESC, id);
CREATE INDEX IF NOT EXISTS sounds_owner_idx ON public.sounds (owner_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS sounds_source_once ON public.sounds (source, source_id);
CREATE UNIQUE INDEX IF NOT EXISTS sounds_track_once ON public.sounds (track_id);
CREATE INDEX IF NOT EXISTS post_sounds_sound_idx ON public.post_sounds (sound_id, created_at);

-- ── 245d ── server only ─────────────────────────────────────────────────────
ALTER TABLE public.sounds ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.post_sounds ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.sounds FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.post_sounds FROM PUBLIC, anon, authenticated;

-- ── 245e ── the profile's tracks ────────────────────────────────────────────
ALTER TABLE public.bf_music_tracks ADD COLUMN IF NOT EXISTS rights_confirmed_at timestamptz NULL;
ALTER TABLE public.bf_music_tracks ADD COLUMN IF NOT EXISTS use_as_sound boolean NOT NULL DEFAULT false;

-- ── 245f ── a sound can be reported ─────────────────────────────────────────
ALTER TABLE public.content_reports DROP CONSTRAINT IF EXISTS content_reports_object_type;
ALTER TABLE public.content_reports ADD CONSTRAINT content_reports_object_type CHECK (object_type IN ('post','comment','profile','listing','campaign','message','review','live','sound'));

-- ── 245g ── read only: every row true ───────────────────────────────────────
SELECT 'sounds exists with its twenty-three columns' AS check_name, (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'sounds' AND c.column_name IN ('id', 'kind', 'title', 'artist', 'duration_ms', 'r2_key', 'cover_a', 'cover_b', 'status', 'removed_reason', 'use_count', 'created_at', 'license', 'license_version', 'license_url', 'creator', 'creator_url', 'source', 'source_id', 'source_url', 'attribution', 'owner_id', 'track_id')) = 23 AS ok
UNION ALL SELECT 'post_sounds exists with its six columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'post_sounds' AND c.column_name IN ('post_id', 'sound_id', 'start_ms', 'clip_volume', 'music_volume', 'created_at')) = 6
UNION ALL SELECT 'the license rule: cc0 and by only', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%license%cc0%by%' AND pg_get_constraintdef(k.oid) NOT LIKE '%by-%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_license_chk'), false)
UNION ALL SELECT 'the library rule: a license, a file, a creator, a source and the attribution', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%library%license IS NOT NULL%r2_key IS NOT NULL%creator IS NOT NULL%attribution IS NOT NULL%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_library_chk'), false)
UNION ALL SELECT 'the original rule: an owner and no license', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%original%owner_id IS NOT NULL%license IS NULL%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_original_chk'), false)
UNION ALL SELECT 'the kind rule: library or original', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%kind%library%original%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_kind_chk'), false)
UNION ALL SELECT 'the status rule: active or removed', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%status%active%removed%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_status_chk'), false)
UNION ALL SELECT 'the length rule', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.sounds') AND k.conname = 'sounds_duration_chk')
UNION ALL SELECT 'the start rule', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_sounds') AND k.conname = 'post_sounds_start_chk')
UNION ALL SELECT 'the volume rule: 0 to 100, both', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%clip_volume%100%music_volume%100%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_sounds') AND k.conname = 'post_sounds_volume_chk'), false)
UNION ALL SELECT 'the five indexes', (SELECT count(*) FROM pg_indexes i WHERE i.schemaname = 'public' AND i.indexname IN ('sounds_list_idx', 'sounds_owner_idx', 'sounds_source_once', 'sounds_track_once', 'post_sounds_sound_idx')) = 5
UNION ALL SELECT 'row level security is on, both tables', (SELECT count(*) FROM pg_class r WHERE r.oid IN (to_regclass('public.sounds'), to_regclass('public.post_sounds')) AND r.relrowsecurity) = 2
UNION ALL SELECT 'neither table has a policy', NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('sounds', 'post_sounds'))
UNION ALL SELECT 'anon and authenticated have no rights on them', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants g WHERE g.table_schema = 'public' AND g.table_name IN ('sounds', 'post_sounds') AND g.grantee IN ('anon', 'authenticated', 'PUBLIC'))
UNION ALL SELECT 'bf_music_tracks has its two new columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'bf_music_tracks' AND c.column_name IN ('rights_confirmed_at', 'use_as_sound')) = 2
UNION ALL SELECT 'a sound can be reported, and the eight before it still can', COALESCE((SELECT pg_get_constraintdef(k.oid) LIKE '%post%comment%profile%listing%campaign%message%review%live%sound%' FROM pg_constraint k WHERE k.conrelid = to_regclass('public.content_reports') AND k.conname = 'content_reports_object_type'), false);
