-- 221_ms_comment_media.sql  (MS, Dec 12 2026): a photo or a GIF on a post comment. Messages get no media in this build.
-- Five new nullable columns on post_comments, their rules, and the text rule changed so a comment may be media only, but never empty.
-- Paste 221a to 221d in order; 221d is read only and every row should say true, the last with the count 0.
-- Paste-safe: plain statements only, no blocks or transactions; ADD COLUMN IF NOT EXISTS; every CHECK dropped IF EXISTS, then added by name.
-- RLS and grants: unchanged. post_comments (migration 194) has RLS on, no policies, and anon and authenticated revoked; new columns
-- inherit that, so nothing is granted or changed here. 221d proves it is still so.

-- ── 221a ── the media columns on post_comments (MS, Dec 12 2026) ──
ALTER TABLE public.post_comments ADD COLUMN IF NOT EXISTS media_kind text;
ALTER TABLE public.post_comments ADD COLUMN IF NOT EXISTS media_url text;
ALTER TABLE public.post_comments ADD COLUMN IF NOT EXISTS media_w integer;
ALTER TABLE public.post_comments ADD COLUMN IF NOT EXISTS media_h integer;
ALTER TABLE public.post_comments ADD COLUMN IF NOT EXISTS gif_id text;
COMMENT ON COLUMN public.post_comments.media_kind IS 'MS (Dec 12 2026, migration 221): photo or gif, or null for a text-only comment.';
COMMENT ON COLUMN public.post_comments.media_url IS 'MS: the photo (the posts photo path, bf-public) or the GIF (a GIPHY media URL, never re-hosted). Set exactly when media_kind is set.';
COMMENT ON COLUMN public.post_comments.media_w IS 'MS: the media width in px, set exactly when media_kind is set.';
COMMENT ON COLUMN public.post_comments.media_h IS 'MS: the media height in px, set exactly when media_kind is set.';
COMMENT ON COLUMN public.post_comments.gif_id IS 'MS: the GIPHY id, set exactly when media_kind is gif.';

-- ── 221b ── the media rules (MS, Dec 12 2026) ──
-- the kind: photo or gif only
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_media_kind_allowed;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_media_kind_allowed
  CHECK (media_kind IS NULL OR media_kind IN ('photo', 'gif'));
-- media_url is set only when media_kind is set, and a kind always has its URL
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_media_url_with_kind;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_media_url_with_kind
  CHECK ((media_kind IS NULL) = (media_url IS NULL));
-- the URL is https and at most 2048 characters
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_media_url_https;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_media_url_https
  CHECK (media_url IS NULL OR (media_url LIKE 'https://%' AND char_length(media_url) < 2049));
-- the size: both set, 1 to 10000 px, exactly when there is media
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_media_size;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_media_size
  CHECK ((media_kind IS NULL AND media_w IS NULL AND media_h IS NULL)
      OR (media_kind IS NOT NULL AND media_w BETWEEN 1 AND 10000 AND media_h BETWEEN 1 AND 10000));
-- the GIPHY id: set exactly when the kind is gif, letters and digits, at most 64
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_gif_id_with_gif;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_gif_id_with_gif
  CHECK ((gif_id IS NULL AND media_kind IS DISTINCT FROM 'gif')
      OR (gif_id IS NOT NULL AND media_kind = 'gif' AND gif_id ~ '^[A-Za-z0-9]{1,64}$'));

-- ── 221c ── text, media or both, never neither (MS, Dec 12 2026) ──
-- BEFORE (migration 194): post_comments_body_length CHECK (char_length(body) BETWEEN 1 AND 1000), which refuses a media-only comment.
-- NOW: body stays NOT NULL (an empty string when there is no text) and at most 1000 characters; the new rule below requires text or media.
-- Every existing row has 1 to 1000 characters, so both rules hold for all of them.
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_body_length;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_body_length
  CHECK (char_length(body) < 1001);
ALTER TABLE public.post_comments DROP CONSTRAINT IF EXISTS post_comments_text_or_media;
ALTER TABLE public.post_comments ADD CONSTRAINT post_comments_text_or_media
  CHECK (char_length(body) > 0 OR media_kind IS NOT NULL);

-- ── 221d ── read only: every row should say true, the last with the count 0 ──
SELECT 'column media_kind text, nullable' AS item, EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'media_kind' AND data_type = 'text' AND is_nullable = 'YES') AS ok, NULL::bigint AS n
UNION ALL SELECT 'column media_url text, nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'media_url' AND data_type = 'text' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column media_w integer, nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'media_w' AND data_type = 'integer' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column media_h integer, nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'media_h' AND data_type = 'integer' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column gif_id text, nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'gif_id' AND data_type = 'text' AND is_nullable = 'YES'), NULL
UNION ALL SELECT 'column body text, still not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comments' AND column_name = 'body' AND data_type = 'text' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'rule: media_kind photo or gif only', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_media_kind_allowed' AND pg_get_constraintdef(k.oid) LIKE '%photo%gif%'), NULL
UNION ALL SELECT 'rule: media_url set exactly when media_kind is set', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_media_url_with_kind' AND pg_get_constraintdef(k.oid) LIKE '%(media_kind IS NULL) = (media_url IS NULL)%'), NULL
UNION ALL SELECT 'rule: media_url https, at most 2048', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_media_url_https' AND pg_get_constraintdef(k.oid) LIKE '%https://%2049%'), NULL
UNION ALL SELECT 'rule: media_w and media_h set exactly with media, 1 to 10000', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_media_size' AND pg_get_constraintdef(k.oid) LIKE '%media_w%media_h%10000%'), NULL
UNION ALL SELECT 'rule: gif_id set exactly when media_kind is gif', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_gif_id_with_gif' AND pg_get_constraintdef(k.oid) LIKE '%gif_id%A-Za-z0-9%'), NULL
UNION ALL SELECT 'rule: body at most 1000 (empty allowed)', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_body_length' AND pg_get_constraintdef(k.oid) LIKE '%char_length(body) < 1001%'), NULL
UNION ALL SELECT 'rule: text or media, never neither', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_text_or_media' AND pg_get_constraintdef(k.oid) LIKE '%char_length(body) > 0%media_kind IS NOT NULL%'), NULL
UNION ALL SELECT 'rule kept: status published, hidden, removed, deleted', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comments') AND k.contype = 'c' AND k.conname = 'post_comments_status_allowed' AND pg_get_constraintdef(k.oid) LIKE '%published%hidden%removed%deleted%'), NULL
UNION ALL SELECT 'RLS on, as before', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.post_comments')), false), NULL
UNION ALL SELECT 'no policies, as before', NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 'post_comments'), NULL
UNION ALL SELECT 'anon and authenticated have no grants, as before', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'post_comments' AND grantee IN ('anon', 'authenticated')), NULL
UNION ALL SELECT 'comments with media (expect 0)', (SELECT count(*) FROM public.post_comments WHERE media_kind IS NOT NULL OR media_url IS NOT NULL) = 0, (SELECT count(*) FROM public.post_comments WHERE media_kind IS NOT NULL OR media_url IS NOT NULL);

-- 221e: likes on comments (MS, Dec 12 2026). One row per member per comment. RLS on, no grants: only the server reads or writes it.
CREATE TABLE IF NOT EXISTS public.post_comment_likes (
  comment_id  uuid        NOT NULL REFERENCES public.post_comments(id) ON DELETE CASCADE,
  member_id   uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (comment_id, member_id)
);
CREATE INDEX IF NOT EXISTS post_comment_likes_member_idx ON public.post_comment_likes (member_id, created_at DESC);
ALTER TABLE public.post_comment_likes ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.post_comment_likes FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.post_comment_likes IS 'MS (Dec 12 2026, migration 221): likes on post comments. Counts are public; who liked is never shown. RLS on, no policies, no grants.';

-- 221f: read only
SELECT 'table post_comment_likes exists' AS item, to_regclass('public.post_comment_likes') IS NOT NULL AS ok, NULL::bigint AS n
UNION ALL SELECT 'column comment_id uuid not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comment_likes' AND column_name = 'comment_id' AND data_type = 'uuid' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column member_id uuid not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comment_likes' AND column_name = 'member_id' AND data_type = 'uuid' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'column created_at timestamptz not null', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'post_comment_likes' AND column_name = 'created_at' AND data_type = 'timestamp with time zone' AND is_nullable = 'NO'), NULL
UNION ALL SELECT 'primary key (comment_id, member_id)', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comment_likes') AND k.contype = 'p' AND pg_get_constraintdef(k.oid) LIKE '%comment_id, member_id%'), NULL
UNION ALL SELECT 'comment_id references post_comments, cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comment_likes') AND k.contype = 'f' AND k.confrelid = to_regclass('public.post_comments') AND k.confdeltype = 'c'), NULL
UNION ALL SELECT 'member_id references users, cascade', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.post_comment_likes') AND k.contype = 'f' AND k.confrelid = to_regclass('public.users') AND k.confdeltype = 'c'), NULL
UNION ALL SELECT 'index (member_id, created_at desc)', EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'post_comment_likes' AND indexname = 'post_comment_likes_member_idx' AND indexdef LIKE '%(member_id, created_at DESC)%'), NULL
UNION ALL SELECT 'RLS on', COALESCE((SELECT c.relrowsecurity FROM pg_class c WHERE c.oid = to_regclass('public.post_comment_likes')), false), NULL
UNION ALL SELECT 'anon and authenticated have no grants', NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_schema = 'public' AND table_name = 'post_comment_likes' AND grantee IN ('anon', 'authenticated')), NULL
UNION ALL SELECT 'rows (expect 0)', (SELECT count(*) FROM public.post_comment_likes) = 0, (SELECT count(*) FROM public.post_comment_likes);
