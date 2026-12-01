-- ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
-- 214_video_posts.sql (CB6, Nov 30 2026): video posts. A post of kind 'video' carries EITHER a short clip the member's
-- phone made smaller and uploaded (at most 60 seconds, under 15 MB, MP4 or WebM), OR a YouTube or TikTok link that the
-- provider hosts. posts.kind 'video' is already allowed by migration 193's posts_kind_allowed.
--
-- WHY ON posts: post_media's media_id is NOT NULL and points at member_media (the Media Library), so it cannot hold a link
-- or a clip kept outside the library; one post has at most one video, so the video is the post's own columns.
--
-- THE CLIP (all six set together, or none):
--   video_path         bf-public  post-video/<author id>/<32 hex>.mp4 or .webm   (the file)
--   video_poster_path  bf-public  post-video/<author id>/<32 hex>.jpg or .webp   (its first frame, small)
--   video_bytes        the clip's size: above 0 and under the hard limit of 15 MB (15728640 bytes)
--   video_duration_s   its length in seconds, read from the file by the server: above 0 and not over 60
--   video_width, video_height   its size in pixels, 1 to 4096 each
--   video_files_deleted_at      when the server deleted the clip's two files (the author deleted the post, or retention);
--                               the storage meter counts only clips whose files are still there
-- THE LINK (provider and id set together, or neither; never a whole URL, never HTML):
--   video_provider     youtube or tiktok
--   video_provider_id  YouTube: the 11-character video id; TikTok: the numeric video id
--   video_title, video_channel, video_thumb_url   from the provider's public oEmbed, read by the server; null when it
--                                                 did not answer (the feed then draws a plain card)
-- A video post has exactly one of the clip or the link; any other kind of post has neither.
--
-- Nothing here changes a function, a grant, a policy or a row: every existing post keeps all of these columns null.
-- Paste-safe: each part runs on its own, in order, in the Supabase SQL editor; no DO blocks, no BEGIN or COMMIT; no
-- less-or-equal or greater-or-equal operators (limits are "not (x > n)" or "< n+1"); each CHECK is dropped IF EXISTS
-- before it is added; the columns and the index are added IF NOT EXISTS.
-- ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════

-- ── 214a ── posts: the clip's columns ────────────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.posts
  ADD COLUMN IF NOT EXISTS video_path text,
  ADD COLUMN IF NOT EXISTS video_poster_path text,
  ADD COLUMN IF NOT EXISTS video_bytes integer,
  ADD COLUMN IF NOT EXISTS video_duration_s numeric(5,2),
  ADD COLUMN IF NOT EXISTS video_width smallint,
  ADD COLUMN IF NOT EXISTS video_height smallint,
  ADD COLUMN IF NOT EXISTS video_files_deleted_at timestamptz;
COMMENT ON COLUMN public.posts.video_path IS 'CB6 (214): a video post''s clip in bf-public, post-video/<author id>/<32 hex>.mp4 or .webm; null for a link or any other post.';
COMMENT ON COLUMN public.posts.video_poster_path IS 'CB6 (214): the clip''s poster (first frame) in bf-public, post-video/<author id>/<32 hex>.jpg or .webp.';
COMMENT ON COLUMN public.posts.video_bytes IS 'CB6 (214): the clip''s size in bytes, under 15 MB (15728640). The storage meter sums it.';
COMMENT ON COLUMN public.posts.video_duration_s IS 'CB6 (214): the clip''s length in seconds as the server read it from the file; at most 60.';
COMMENT ON COLUMN public.posts.video_width IS 'CB6 (214): the clip''s width in pixels.';
COMMENT ON COLUMN public.posts.video_height IS 'CB6 (214): the clip''s height in pixels.';
COMMENT ON COLUMN public.posts.video_files_deleted_at IS 'CB6 (214): when the server deleted the clip''s files; null while they are stored.';

-- ── 214b ── posts: the link's columns ────────────────────────────────────────────────────────────────────────────────────
ALTER TABLE public.posts
  ADD COLUMN IF NOT EXISTS video_provider text,
  ADD COLUMN IF NOT EXISTS video_provider_id text,
  ADD COLUMN IF NOT EXISTS video_title text,
  ADD COLUMN IF NOT EXISTS video_channel text,
  ADD COLUMN IF NOT EXISTS video_thumb_url text;
COMMENT ON COLUMN public.posts.video_provider IS 'CB6 (214): youtube or tiktok, for a video post that is a link; null otherwise.';
COMMENT ON COLUMN public.posts.video_provider_id IS 'CB6 (214): the provider''s video id only (never a URL): YouTube 11 characters, TikTok digits.';
COMMENT ON COLUMN public.posts.video_title IS 'CB6 (214): the video''s title from the provider''s oEmbed, or null.';
COMMENT ON COLUMN public.posts.video_channel IS 'CB6 (214): the channel or author name from the provider''s oEmbed, or null.';
COMMENT ON COLUMN public.posts.video_thumb_url IS 'CB6 (214): the thumbnail address from the provider''s oEmbed (https only), or null.';

-- ── 214c ── posts: the clip's rule (all set or none; the limits; the paths' form) ───────────────────────────────────────
ALTER TABLE public.posts
  DROP CONSTRAINT IF EXISTS posts_video_clip_check,
  ADD CONSTRAINT posts_video_clip_check CHECK (
        (video_path IS NULL AND video_poster_path IS NULL AND video_bytes IS NULL AND video_duration_s IS NULL
         AND video_width IS NULL AND video_height IS NULL AND video_files_deleted_at IS NULL)
    OR  (video_path IS NOT NULL AND video_poster_path IS NOT NULL AND video_bytes IS NOT NULL AND video_duration_s IS NOT NULL
         AND video_width IS NOT NULL AND video_height IS NOT NULL
         AND video_path ~ '^post-video/[0-9a-f-]{36}/[0-9a-f]{32}\.(mp4|webm)$'
         AND video_poster_path ~ '^post-video/[0-9a-f-]{36}/[0-9a-f]{32}\.(jpg|webp)$'
         AND video_bytes > 0 AND video_bytes < 15728641
         AND video_duration_s > 0 AND NOT (video_duration_s > 60)
         AND video_width > 0 AND video_width < 4097
         AND video_height > 0 AND video_height < 4097));

-- ── 214d ── posts: the link's rule (provider and id together; the id's form per provider; https thumbnail) ─────────────
ALTER TABLE public.posts
  DROP CONSTRAINT IF EXISTS posts_video_link_check,
  ADD CONSTRAINT posts_video_link_check CHECK (
        (video_provider IS NULL AND video_provider_id IS NULL AND video_title IS NULL AND video_channel IS NULL AND video_thumb_url IS NULL)
    OR  (video_provider IS NOT NULL AND video_provider_id IS NOT NULL
         AND video_provider IN ('youtube', 'tiktok')
         AND ((video_provider = 'youtube' AND video_provider_id ~ '^[A-Za-z0-9_-]{11}$')
           OR (video_provider = 'tiktok' AND video_provider_id ~ '^[0-9]{1,30}$'))
         AND (video_title IS NULL OR char_length(video_title) < 301)
         AND (video_channel IS NULL OR char_length(video_channel) < 201)
         AND (video_thumb_url IS NULL OR (video_thumb_url ~ '^https://' AND char_length(video_thumb_url) < 2001))));

-- ── 214e ── posts: a video post has exactly one of the clip or the link; any other post has neither ──────────────────
ALTER TABLE public.posts
  DROP CONSTRAINT IF EXISTS posts_video_one_check,
  ADD CONSTRAINT posts_video_one_check CHECK (
        NOT (video_path IS NOT NULL AND video_provider IS NOT NULL)
    AND (kind <> 'video' OR video_path IS NOT NULL OR video_provider IS NOT NULL)
    AND (kind = 'video' OR (video_path IS NULL AND video_provider IS NULL)));

-- ── 214f ── posts: the storage meter's index (clips whose files are still stored) ──────────────────────────────────────
CREATE INDEX IF NOT EXISTS posts_video_stored_idx ON public.posts (id)
  WHERE video_path IS NOT NULL AND video_files_deleted_at IS NULL;

-- ── 214g ── the read-only checks to run after 214a to 214f (comments: copy a query out and run it) ─────────────────────
-- 214g-1  the columns (expected: twelve rows, all nullable, no default):
--   SELECT column_name, data_type, is_nullable, column_default
--   FROM information_schema.columns
--   WHERE table_schema = 'public' AND table_name = 'posts' AND column_name LIKE 'video\_%'
--   ORDER BY column_name;
-- 214g-2  the three rules:
--   SELECT conname, pg_get_constraintdef(oid) AS rule FROM pg_constraint
--   WHERE conname IN ('posts_video_clip_check', 'posts_video_link_check', 'posts_video_one_check') ORDER BY conname;
-- 214g-3  no post is a video yet, and none carries a video column (expected: 0 and 0):
--   SELECT (SELECT count(*) FROM public.posts WHERE kind = 'video') AS video_posts,
--          (SELECT count(*) FROM public.posts WHERE video_path IS NOT NULL OR video_provider IS NOT NULL) AS with_video;
-- 214g-4  the index:
--   SELECT indexname, indexdef FROM pg_indexes WHERE indexname = 'posts_video_stored_idx';
