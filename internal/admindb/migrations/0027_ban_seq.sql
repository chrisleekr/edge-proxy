-- Orders every write to bans, so an edge asks only for what changed since its
-- last sync. Writers take a table lock first, so values commit in order.
ALTER TABLE bans ADD COLUMN seq bigserial;
CREATE UNIQUE INDEX bans_seq ON bans (seq);
