CREATE INDEX IF NOT EXISTS oracle_messages_fts_idx ON public.oracle_messages USING gin (to_tsvector('simple', content));
CREATE TABLE IF NOT EXISTS public.termaximus_council (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL,
  agent_type text NOT NULL,
  line text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.termaximus_council DROP CONSTRAINT IF EXISTS termaximus_council_line_len;
ALTER TABLE public.termaximus_council ADD CONSTRAINT termaximus_council_line_len CHECK (char_length(line) < 301);
CREATE INDEX IF NOT EXISTS termaximus_council_user_created_idx ON public.termaximus_council (user_id, created_at DESC);
ALTER TABLE public.termaximus_council ENABLE ROW LEVEL SECURITY;
CREATE TABLE IF NOT EXISTS public.termaximus_web_searches (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL,
  searches integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.termaximus_web_searches DROP CONSTRAINT IF EXISTS termaximus_web_searches_count_check;
ALTER TABLE public.termaximus_web_searches ADD CONSTRAINT termaximus_web_searches_count_check CHECK (searches > -1 AND searches < 11);
CREATE INDEX IF NOT EXISTS termaximus_web_searches_user_created_idx ON public.termaximus_web_searches (user_id, created_at DESC);
ALTER TABLE public.termaximus_web_searches ENABLE ROW LEVEL SECURITY;
