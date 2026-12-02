-- CCK (Causal Continuity Kernel) — Migration 004: Supabase Auth Provider
-- Migrates any legacy 'firebase' auth_provider rows to 'supabase' and updates the CHECK constraint.

UPDATE cck_users SET auth_provider = 'supabase' WHERE auth_provider = 'firebase';
UPDATE cck_sessions SET auth_provider = 'supabase' WHERE auth_provider = 'firebase';

DO $$
DECLARE
  con_name TEXT;
BEGIN
  FOR con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON c.conrelid = t.oid
    WHERE t.relname = 'cck_users'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%auth_provider%'
  LOOP
    EXECUTE format('ALTER TABLE cck_users DROP CONSTRAINT %I', con_name);
  END LOOP;
  ALTER TABLE cck_users
    ADD CONSTRAINT cck_users_auth_provider_check
    CHECK (auth_provider IN ('password', 'supabase', 'sandbox'));
END;
$$;
