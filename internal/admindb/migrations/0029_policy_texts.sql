-- What people wrote about a rule or a value list: what it is for and why it is
-- here. Kept beside the policy, not in it, so an edge never gets it and saving
-- it needs no publish.
CREATE TABLE policy_texts (
    kind       text NOT NULL CHECK (kind IN ('rule', 'list')),
    name       text NOT NULL,
    body       jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL,
    revision   bigint NOT NULL,
    PRIMARY KEY (kind, name)
);
