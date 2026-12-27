-- Live captures: a draft rule checked on requests as they arrive. A request is
-- never kept here, only the draft and counts, and both go when it ends. The
-- ended row stays an hour, so the page that ran it can say why it ended.
CREATE TABLE live_captures (
    id         text PRIMARY KEY,
    user_id    text NOT NULL,
    username   text NOT NULL,
    phase      text NOT NULL,
    rule       text NOT NULL,
    draft      text,
    started_at timestamptz NOT NULL DEFAULT now(),
    -- The open page moves lease_ends; ends_at is fixed at the start.
    lease_ends timestamptz NOT NULL,
    ends_at    timestamptz NOT NULL,
    ended_at   timestamptz,
    end_reason text,
    ended_by   text,
    CHECK ((ended_at IS NULL) = (draft IS NOT NULL))
);

-- One at a time, so the cost on an edge never adds up.
CREATE UNIQUE INDEX live_captures_one ON live_captures ((true)) WHERE ended_at IS NULL;

-- One row for each time an edge joined: its totals start again at zero then.
CREATE TABLE live_capture_edges (
    capture     text NOT NULL REFERENCES live_captures ON DELETE CASCADE,
    instance    text NOT NULL,
    run         text NOT NULL,
    problem     text NOT NULL,
    counts      jsonb NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (capture, instance, run)
);
