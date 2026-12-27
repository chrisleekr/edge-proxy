-- Bans a person set, one per ban key: an IPv4 address or the first address of
-- an IPv6 /64. Apart from bans, which the edges report and follow a rule.
CREATE TABLE manual_bans (
    ip         text PRIMARY KEY,
    reason     text NOT NULL CHECK (length(reason) BETWEEN 1 AND 200),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_by text,
    updated_at timestamptz,
    ends_at    timestamptz NOT NULL
);

-- What helps a person decide on a ban: the client that last tripped the rule,
-- when this ban started, and how often a rule banned the address since when.
-- An edge or admin from before this leaves them at their defaults.
ALTER TABLE bans
    ADD COLUMN country text NOT NULL DEFAULT '',
    ADD COLUMN asn bigint NOT NULL DEFAULT 0,
    ADD COLUMN user_agent text NOT NULL DEFAULT '',
    ADD COLUMN run_at timestamptz,
    ADD COLUMN first_at timestamptz,
    ADD COLUMN times int NOT NULL DEFAULT 1;
-- Serves the lookups by address: one ban's details, a lift, a report.
CREATE INDEX bans_ip ON bans (ip);
