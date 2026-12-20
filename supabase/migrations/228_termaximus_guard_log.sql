CREATE TABLE IF NOT EXISTS public.termaximus_guard_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid,
  surface text NOT NULL,
  kind text NOT NULL,
  excerpt text,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.termaximus_guard_log DROP CONSTRAINT IF EXISTS termaximus_guard_log_kind_check;
ALTER TABLE public.termaximus_guard_log ADD CONSTRAINT termaximus_guard_log_kind_check CHECK (kind IN ('extraction_attempt', 'model_fallback'));
ALTER TABLE public.termaximus_guard_log DROP CONSTRAINT IF EXISTS termaximus_guard_log_excerpt_len;
ALTER TABLE public.termaximus_guard_log ADD CONSTRAINT termaximus_guard_log_excerpt_len CHECK (excerpt IS NULL OR char_length(excerpt) < 401);
CREATE INDEX IF NOT EXISTS termaximus_guard_log_created_idx ON public.termaximus_guard_log (created_at DESC);
ALTER TABLE public.termaximus_guard_log ENABLE ROW LEVEL SECURITY;
