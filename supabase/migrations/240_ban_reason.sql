-- 240 (SNHF, Dec 25 2026): users.ban_reason, the reason a ban was given.
-- WRITTEN ONLY: the owner applies it by hand in the Supabase SQL editor. It does not depend on 233 or 239 and may run in
-- any order with them.
-- Paste-safe: the column says IF NOT EXISTS, the CHECK is dropped IF EXISTS and added by name, no "less or equal" or
-- "greater or equal" operator is used, there is no DO block and no BEGIN/COMMIT. No row is changed and no grant is made.
--
-- NAMED (SNHF 2026-12-25, migration 240). BEFORE:
--   POST /api/admin/ban/:userId, POST /api/admin/unban/:userId and the repeat-infringer ban (lib/moderation.js) all write
--   users.ban_reason, and no migration ever added it, so each of those writes failed whole and nobody was banned.
--
-- WHAT CHANGES
--   240a  users.ban_reason: text, null for anyone who is not banned. At most 500 characters (< 501); the whole reason, up
--         to 1000 characters, is in moderation_logs as before.

-- ── 240a ── users.ban_reason ─────────────────────────────────────────────────
ALTER TABLE public.users ADD COLUMN IF NOT EXISTS ban_reason text NULL;
ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_ban_reason_len_chk;
ALTER TABLE public.users ADD CONSTRAINT users_ban_reason_len_chk CHECK (ban_reason IS NULL OR char_length(ban_reason) < 501);
COMMENT ON COLUMN public.users.ban_reason IS '240 (SNHF): why the account was banned, at most 500 characters. Null when it is not banned. The full reason is in moderation_logs.';

-- ── 240b ── read only: every row true ────────────────────────────────────────
SELECT 'users.ban_reason exists' AS check_name, EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'users' AND c.column_name = 'ban_reason') AS ok
UNION ALL SELECT 'users.ban_reason is text and may be null', EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'users' AND c.column_name = 'ban_reason' AND c.data_type = 'text' AND c.is_nullable = 'YES')
UNION ALL SELECT 'users has its ban reason length check', EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = to_regclass('public.users') AND k.conname = 'users_ban_reason_len_chk' AND k.contype = 'c')
UNION ALL SELECT 'no ban reason is longer than 500 characters', NOT EXISTS (SELECT 1 FROM public.users u WHERE char_length(u.ban_reason) > 500);
