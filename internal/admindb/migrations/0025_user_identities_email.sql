-- Shown as "Linked as" on Account so a person can check the right account is
-- linked; nothing matches on it.
ALTER TABLE user_identities ADD COLUMN email text NOT NULL DEFAULT '';
ALTER TABLE user_identities ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();
-- One identity per provider per user, so unlink by provider is unambiguous.
CREATE UNIQUE INDEX user_identities_user_provider ON user_identities (user_id, provider);
