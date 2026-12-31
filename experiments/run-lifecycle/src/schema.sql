-- One broker ledger per configured store in this experiment.
CREATE TABLE IF NOT EXISTS store_binding (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    scheme TEXT NOT NULL,
    name TEXT NOT NULL,
    root TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    budget INTEGER NOT NULL CHECK(budget > 0),
    closed INTEGER NOT NULL DEFAULT 0
) STRICT;

-- A NULL charge keeps the entire ceiling encumbered, even after revocation.
CREATE TABLE IF NOT EXISTS attempts (
    id TEXT PRIMARY KEY,
    run TEXT NOT NULL REFERENCES runs(id),
    slot TEXT NOT NULL,
    principal TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL CHECK(ttl_seconds > 0),
    expires INTEGER NOT NULL,
    ceiling INTEGER NOT NULL CHECK(ceiling > 0),
    retired INTEGER NOT NULL DEFAULT 0,
    charge INTEGER CHECK(charge >= 0),
    CHECK(charge IS NULL OR retired = 1),
    UNIQUE(run, idempotency_key)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS current_attempt ON attempts(run,slot) WHERE retired=0;
CREATE INDEX IF NOT EXISTS by_run ON attempts(run);

-- A row is the publication receipt. Payloads stay in the selected object store.
CREATE TABLE IF NOT EXISTS checkpoints (
    seq INTEGER PRIMARY KEY,
    writer TEXT NOT NULL UNIQUE REFERENCES attempts(id),
    object_key TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL,
    digest TEXT NOT NULL
) STRICT;
