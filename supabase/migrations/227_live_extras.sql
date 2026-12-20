-- 227 (LX, Dec 19 2026): Live title and cover, 4,000-character descriptions, and the Inbox Live card. WRITTEN ONLY: the owner
-- applies it by hand in the Supabase SQL editor, like 216 to 225.
--
-- NAMED (Dec 19 2026, LX, migration 227). BEFORE:
--   live_streams_title_check   216a: CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 80). No cover column.
--   posts_body_length          193:  CHECK (char_length(body) < 2201).
--   marketplace_listings       006:  description text NOT NULL DEFAULT '' with no length rule (the server cut it to 2000).
--   messages                   000:  id, sender_id, receiver_id, content, created_at. No way to mark a message as a Live card.
--
-- WHAT CHANGES
--   227a  live_streams.title: at most 32 characters for new and changed rows. The rule is added NOT VALID, so a past Live whose
--         title is 33 to 80 characters is left as it is (those rows are ended or will end; nothing is rewritten). New column
--         live_streams.cover_url (an https link to the cover photo, uploaded through POST /api/posts/photos); NULL means "use the
--         host's profile photo".
--   227b  posts.body: at most 4,000 characters (video, photo, text and every other post kind share this column).
--   227c  marketplace_listings.description: at most 4,000 characters, a new named rule. Every existing row is at most 2,000
--         (the server always cut it there), so the rule is checked against existing rows.
--   227d  messages.live_id: the Live a message shares (NULL for ordinary messages). When set, the Inbox draws the message as a
--         Live card. The content still holds the plain link, so an older page shows a working link. If a Live row is ever
--         deleted the card keeps its text and live_id becomes NULL.
--   227e  read only: one row per item, true when it is in place (every row true).
--
-- WHAT IS NOT STORED. Camera zoom is drawn into the host's one stream (or applied to the camera itself), so it needs no table.
-- Shares outside BizForce (copy link, text, email, the phone's share menu) are not recorded.
--
-- PASTE-SAFE. Each part is pasted on its own, in order. No DO blocks, no BEGIN/COMMIT, no "less or equal" or "greater or equal"
-- operators. Each CHECK is dropped IF EXISTS and added by name in one ALTER TABLE, so a failure leaves the old rule in place.
-- Columns use ADD COLUMN IF NOT EXISTS and the index uses IF NOT EXISTS, so a part can be pasted twice. No grants. RLS stays on
-- (each part turns it on again for its table, which changes nothing when it is already on). 227e only reads.

-- ── 227a ── live_streams: title at most 32, cover_url ────────────────────────
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_title_check,
  ADD CONSTRAINT live_streams_title_check CHECK (title IS NULL OR char_length(title) BETWEEN 1 AND 32) NOT VALID;
ALTER TABLE public.live_streams ADD COLUMN IF NOT EXISTS cover_url text;
ALTER TABLE public.live_streams
  DROP CONSTRAINT IF EXISTS live_streams_cover_url_check,
  ADD CONSTRAINT live_streams_cover_url_check CHECK (cover_url IS NULL OR (char_length(cover_url) < 2001 AND cover_url LIKE 'https://%'));
ALTER TABLE public.live_streams ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN public.live_streams.cover_url IS
  'LX (227): the Live''s cover photo, an https link from the app''s photo upload. NULL means the host''s profile photo is shown.';

-- ── 227b ── posts.body: at most 4,000 characters ─────────────────────────────
ALTER TABLE public.posts
  DROP CONSTRAINT IF EXISTS posts_body_length,
  ADD CONSTRAINT posts_body_length CHECK (char_length(body) < 4001);
ALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;

-- ── 227c ── marketplace_listings.description: at most 4,000 characters ───────
ALTER TABLE public.marketplace_listings
  DROP CONSTRAINT IF EXISTS marketplace_listings_description_length,
  ADD CONSTRAINT marketplace_listings_description_length CHECK (char_length(description) < 4001);
ALTER TABLE public.marketplace_listings ENABLE ROW LEVEL SECURITY;

-- ── 227d ── messages.live_id: the Inbox Live card ────────────────────────────
ALTER TABLE public.messages ADD COLUMN IF NOT EXISTS live_id uuid REFERENCES public.live_streams(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS messages_live_id_idx ON public.messages (live_id) WHERE live_id IS NOT NULL;
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN public.messages.live_id IS
  'LX (227): the Live this message shares; the Inbox draws it as a Live card. NULL for ordinary messages.';

-- ── 227e ── read only: every row true ─────────────────────────────────────────
SELECT 'live_streams.title rule is 1 to 32' AS item, EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_title_check' AND pg_get_constraintdef(k.oid) LIKE '%char_length(title)%32%' AND pg_get_constraintdef(k.oid) NOT LIKE '%80%') AS ok
UNION ALL SELECT 'live_streams.title rule exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_title_check') = 1
UNION ALL SELECT 'live_streams.cover_url is text and nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'live_streams' AND column_name = 'cover_url' AND data_type = 'text' AND is_nullable = 'YES')
UNION ALL SELECT 'live_streams.cover_url rule needs https', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_streams') AND k.conname = 'live_streams_cover_url_check' AND pg_get_constraintdef(k.oid) LIKE '%https://%')
UNION ALL SELECT 'posts_body_length is under 4001', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.posts') AND k.conname = 'posts_body_length' AND pg_get_constraintdef(k.oid) LIKE '%< 4001%')
UNION ALL SELECT 'posts_body_length exists once', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.posts') AND k.conname = 'posts_body_length') = 1
UNION ALL SELECT 'marketplace_listings_description_length is under 4001 and validated', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.marketplace_listings') AND k.conname = 'marketplace_listings_description_length' AND k.convalidated AND pg_get_constraintdef(k.oid) LIKE '%< 4001%')
UNION ALL SELECT 'messages.live_id is uuid and nullable', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'messages' AND column_name = 'live_id' AND data_type = 'uuid' AND is_nullable = 'YES')
UNION ALL SELECT 'messages.live_id references live_streams, set null', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.messages') AND k.contype = 'f' AND k.confrelid = to_regclass('public.live_streams') AND k.confdeltype = 'n' AND pg_get_constraintdef(k.oid) LIKE 'FOREIGN KEY (live_id)%')
UNION ALL SELECT 'index messages_live_id_idx exists', to_regclass('public.messages_live_id_idx') IS NOT NULL
UNION ALL SELECT 'RLS on live_streams, posts, marketplace_listings, messages', (SELECT count(*) FROM pg_class c WHERE c.oid IN (to_regclass('public.live_streams'), to_regclass('public.posts'), to_regclass('public.marketplace_listings'), to_regclass('public.messages')) AND c.relrowsecurity) = 4
UNION ALL SELECT 'the comments name 227', (SELECT count(*) FROM pg_description d JOIN pg_attribute a ON a.attrelid = d.objoid AND a.attnum = d.objsubid WHERE ((d.objoid = to_regclass('public.live_streams') AND a.attname = 'cover_url') OR (d.objoid = to_regclass('public.messages') AND a.attname = 'live_id')) AND d.description LIKE 'LX (227%') = 2;
