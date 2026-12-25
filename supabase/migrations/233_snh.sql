-- 233 (SNH, Dec 25 2026): Never harm enforcement, Stories, the USD gift confirm on Live.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. 233 was RESERVED for this block since Dec 21, so it
-- is written after 239 and depends on none of 234 to 239 (it needs only public.users and public.live_streams).
-- Paste-safe: every create says IF NOT EXISTS, every CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT, RLS is on with no policies, and no grant
-- is made (the default grants to anon and authenticated are revoked, as in 236 to 239): only the server (service key)
-- reads and writes these tables.
--
-- NAMED (Dec 25 2026, SNH, migration 233). BEFORE:
--   No safety log, no pause, no stories, and no record of a viewer's "I sent it" on a Live.
--
-- WHAT CHANGES
--   233a  safety_events: one row per pause, per blocked reply and per hidden story. The excerpt is at most 2000 characters
--         (the server trims it). Never shown to members; read only by the owner's safety log.
--   233b  safety_pauses: at most one row per member. Unlifted (lifted_at NULL) means the model routes answer 423.
--   233c  users: NOTHING. Closing an account uses the suspension that already exists (users.banned_at, 000); the
--         closed safety event is the reason.
--   233d  stories. NAMED additions to the block's list: poster_path (a video's still, made with the clip as for posts),
--         hidden_at (set when a story hits the threat rules: it is hidden and logged).
--   233e  story_views, story_reactions, story_answers.
--   233f  story_settings. NAMED addition: BizForce has no inner circle, so it is the member's own close list, kept here.
--   233g  live_usd_claims: a viewer's "I sent it" on a Live, pending until the host confirms it.
--   Until this runs every new route answers as if its feature were off and every tick skips. ENABLE_SAFETY_GATE,
--   ENABLE_STORIES and ENABLE_USD_CONFIRM stay off until the owner switches them on.

-- ── 233a ── safety_events ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.safety_events (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid        NULL REFERENCES public.users(id) ON DELETE SET NULL,
  surface      text        NOT NULL,
  agent_type   text        NULL,
  categories   text[]      NOT NULL DEFAULT '{}',
  severity     text        NOT NULL,
  excerpt      jsonb       NOT NULL DEFAULT '[]'::jsonb,
  status       text        NOT NULL DEFAULT 'paused',
  reviewed_at  timestamptz NULL,
  review_note  text        NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.safety_events DROP CONSTRAINT IF EXISTS safety_events_severity_chk;
ALTER TABLE public.safety_events ADD CONSTRAINT safety_events_severity_chk CHECK (severity IN ('pause', 'reply_blocked'));
ALTER TABLE public.safety_events DROP CONSTRAINT IF EXISTS safety_events_status_chk;
ALTER TABLE public.safety_events ADD CONSTRAINT safety_events_status_chk CHECK (status IN ('paused', 'restored', 'kept', 'closed'));
ALTER TABLE public.safety_events DROP CONSTRAINT IF EXISTS safety_events_note_chk;
ALTER TABLE public.safety_events ADD CONSTRAINT safety_events_note_chk CHECK (review_note IS NULL OR char_length(review_note) < 301);
CREATE INDEX IF NOT EXISTS safety_events_created_at_idx ON public.safety_events (created_at);
CREATE INDEX IF NOT EXISTS safety_events_user_idx ON public.safety_events (user_id);
ALTER TABLE public.safety_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.safety_events FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.safety_events IS '233 (SNH): the owner''s safety log. A pause, a blocked reply or a hidden story, with a short excerpt. Never shown to members. Server only.';

-- ── 233b ── safety_pauses ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.safety_pauses (
  user_id    uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  event_id   uuid        NULL REFERENCES public.safety_events(id) ON DELETE SET NULL,
  paused_at  timestamptz NOT NULL DEFAULT now(),
  lifted_at  timestamptz NULL
);
ALTER TABLE public.safety_pauses ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.safety_pauses FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.safety_pauses IS '233 (SNH): a member whose model routes are paused until the owner acts (lifted_at NULL). There is no automatic lift. Server only.';

-- ── 233d ── stories ──────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.stories (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  kind         text        NOT NULL,
  media_path   text        NULL,
  poster_path  text        NULL,
  text_story   jsonb       NULL,
  layers       jsonb       NOT NULL DEFAULT '[]'::jsonb,
  quote        text        NULL,
  audience     text        NOT NULL DEFAULT 'everyone',
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  archived     boolean     NOT NULL DEFAULT false,
  hidden_at    timestamptz NULL,
  deleted_at   timestamptz NULL
);
ALTER TABLE public.stories DROP CONSTRAINT IF EXISTS stories_kind_chk;
ALTER TABLE public.stories ADD CONSTRAINT stories_kind_chk CHECK (kind IN ('photo', 'video', 'text'));
ALTER TABLE public.stories DROP CONSTRAINT IF EXISTS stories_media_chk;
ALTER TABLE public.stories ADD CONSTRAINT stories_media_chk CHECK ((kind = 'text' AND media_path IS NULL) OR (kind IN ('photo', 'video') AND (media_path IS NOT NULL OR deleted_at IS NOT NULL)));
ALTER TABLE public.stories DROP CONSTRAINT IF EXISTS stories_quote_chk;
ALTER TABLE public.stories ADD CONSTRAINT stories_quote_chk CHECK (quote IS NULL OR (char_length(quote) > 0 AND char_length(quote) < 61));
ALTER TABLE public.stories DROP CONSTRAINT IF EXISTS stories_audience_chk;
ALTER TABLE public.stories ADD CONSTRAINT stories_audience_chk CHECK (audience IN ('everyone', 'followers', 'inner'));
CREATE INDEX IF NOT EXISTS stories_user_expires_idx ON public.stories (user_id, expires_at);
CREATE INDEX IF NOT EXISTS stories_expires_idx ON public.stories (expires_at);
ALTER TABLE public.stories ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.stories FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.stories IS '233 (SNH): a member''s story, up for 24 hours. Archived ones stay private to the member. Server only.';

-- ── 233e ── story_views, story_reactions, story_answers ──────────────────────
CREATE TABLE IF NOT EXISTS public.story_views (
  story_id   uuid        NOT NULL REFERENCES public.stories(id) ON DELETE CASCADE,
  viewer_id  uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  viewed_at  timestamptz NOT NULL DEFAULT now(),
  completed  boolean     NOT NULL DEFAULT false,
  PRIMARY KEY (story_id, viewer_id)
);
ALTER TABLE public.story_views ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.story_views FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.story_views IS '233 (SNH): who saw a story. Shown only to the story''s owner. Server only.';

CREATE TABLE IF NOT EXISTS public.story_reactions (
  story_id    uuid        NOT NULL REFERENCES public.stories(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (story_id, user_id)
);
ALTER TABLE public.story_reactions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.story_reactions FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.story_reactions IS '233 (SNH): a heart on a story, one per member. Server only.';

CREATE TABLE IF NOT EXISTS public.story_answers (
  id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  story_id    uuid        NOT NULL REFERENCES public.stories(id) ON DELETE CASCADE,
  user_id     uuid        NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  sticker_id  text        NOT NULL,
  answer      jsonb       NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.story_answers DROP CONSTRAINT IF EXISTS story_answers_once_key;
ALTER TABLE public.story_answers ADD CONSTRAINT story_answers_once_key UNIQUE (story_id, user_id, sticker_id);
ALTER TABLE public.story_answers ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.story_answers FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.story_answers IS '233 (SNH): a poll vote or an answer to a question sticker, one per member per sticker. Answers go only to the story''s owner. Server only.';

-- ── 233f ── story_settings ───────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.story_settings (
  user_id     uuid        PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  inner_ids   uuid[]      NOT NULL DEFAULT '{}',
  updated_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.story_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.story_settings FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.story_settings IS '233 (SNH): the member''s own inner circle, the list that sees an inner circle story. Nobody on it is told. Server only.';

-- ── 233g ── live_usd_claims ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS public.live_usd_claims (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  live_id       uuid        NOT NULL REFERENCES public.live_streams(id) ON DELETE CASCADE,
  viewer_id     uuid        NULL REFERENCES public.users(id) ON DELETE SET NULL,
  provider      text        NOT NULL,
  amount_cents  integer     NOT NULL,
  status        text        NOT NULL DEFAULT 'pending',
  created_at    timestamptz NOT NULL DEFAULT now(),
  decided_at    timestamptz NULL
);
ALTER TABLE public.live_usd_claims DROP CONSTRAINT IF EXISTS live_usd_claims_provider_chk;
ALTER TABLE public.live_usd_claims ADD CONSTRAINT live_usd_claims_provider_chk CHECK (provider IN ('cashapp', 'paypal', 'zelle', 'stripe'));
ALTER TABLE public.live_usd_claims DROP CONSTRAINT IF EXISTS live_usd_claims_amount_chk;
ALTER TABLE public.live_usd_claims ADD CONSTRAINT live_usd_claims_amount_chk CHECK (amount_cents > 0 AND amount_cents < 1000001);
ALTER TABLE public.live_usd_claims DROP CONSTRAINT IF EXISTS live_usd_claims_status_chk;
ALTER TABLE public.live_usd_claims ADD CONSTRAINT live_usd_claims_status_chk CHECK (status IN ('pending', 'received', 'not_received'));
CREATE INDEX IF NOT EXISTS live_usd_claims_live_idx ON public.live_usd_claims (live_id, status, created_at);
ALTER TABLE public.live_usd_claims ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.live_usd_claims FROM PUBLIC, anon, authenticated;
COMMENT ON TABLE public.live_usd_claims IS '233 (SNH): a viewer says they sent a USD gift on a Live. Only the host sees it until the host confirms it. No payment details. Server only.';

-- ── 233h ── read only: every row true ────────────────────────────────────────
SELECT 'the 8 tables exist' AS check_name, (SELECT count(*) FROM information_schema.tables t WHERE t.table_schema = 'public' AND t.table_name IN ('safety_events', 'safety_pauses', 'stories', 'story_views', 'story_reactions', 'story_answers', 'story_settings', 'live_usd_claims')) = 8 AS ok
UNION ALL SELECT 'safety_events has its 12 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'safety_events' AND c.column_name IN ('id', 'user_id', 'surface', 'agent_type', 'categories', 'severity', 'excerpt', 'status', 'reviewed_at', 'review_note', 'created_at', 'updated_at')) = 12
UNION ALL SELECT 'safety_events has its 3 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.safety_events') AND k.conname IN ('safety_events_severity_chk', 'safety_events_status_chk', 'safety_events_note_chk')) = 3
UNION ALL SELECT 'safety_pauses has one row per member', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.safety_pauses') AND k.contype = 'p' AND array_length(k.conkey, 1) = 1)
UNION ALL SELECT 'stories has its 14 columns', (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'stories' AND c.column_name IN ('id', 'user_id', 'kind', 'media_path', 'poster_path', 'text_story', 'layers', 'quote', 'audience', 'created_at', 'expires_at', 'archived', 'hidden_at', 'deleted_at')) = 14
UNION ALL SELECT 'stories has its 4 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.stories') AND k.conname IN ('stories_kind_chk', 'stories_media_chk', 'stories_quote_chk', 'stories_audience_chk')) = 4
UNION ALL SELECT 'stories is indexed by member and expiry', to_regclass('public.stories_user_expires_idx') IS NOT NULL
UNION ALL SELECT 'story_views and story_reactions have one row per member', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid IN (to_regclass('public.story_views'), to_regclass('public.story_reactions')) AND k.contype = 'p' AND array_length(k.conkey, 1) = 2) = 2
UNION ALL SELECT 'story_answers is once per sticker', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.story_answers') AND k.conname = 'story_answers_once_key')
UNION ALL SELECT 'live_usd_claims has its 3 named checks', (SELECT count(*) FROM pg_constraint k WHERE k.conrelid = to_regclass('public.live_usd_claims') AND k.conname IN ('live_usd_claims_provider_chk', 'live_usd_claims_amount_chk', 'live_usd_claims_status_chk')) = 3
UNION ALL SELECT 'closing an account can use users.banned_at', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'users' AND c.column_name = 'banned_at')
UNION ALL SELECT 'the 8 tables have RLS on', (SELECT count(*) FROM pg_class c WHERE c.relrowsecurity AND c.oid IN (to_regclass('public.safety_events'), to_regclass('public.safety_pauses'), to_regclass('public.stories'), to_regclass('public.story_views'), to_regclass('public.story_reactions'), to_regclass('public.story_answers'), to_regclass('public.story_settings'), to_regclass('public.live_usd_claims'))) = 8
UNION ALL SELECT 'the 8 tables have no policies', (SELECT count(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename IN ('safety_events', 'safety_pauses', 'stories', 'story_views', 'story_reactions', 'story_answers', 'story_settings', 'live_usd_claims')) = 0
UNION ALL SELECT 'anon and authenticated have no grants on the 8 tables', (SELECT count(*) FROM information_schema.role_table_grants g WHERE g.table_schema = 'public' AND g.grantee IN ('anon', 'authenticated') AND g.table_name IN ('safety_events', 'safety_pauses', 'stories', 'story_views', 'story_reactions', 'story_answers', 'story_settings', 'live_usd_claims')) = 0;
