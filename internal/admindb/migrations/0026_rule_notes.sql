-- Why a person changed a rule: given with a draft save, kept in the draft
-- until publish, then copied onto the version. Shown in the rule's change log.
ALTER TABLE config_draft ADD COLUMN notes jsonb NOT NULL DEFAULT '[]';
ALTER TABLE config_versions ADD COLUMN notes jsonb NOT NULL DEFAULT '[]';
