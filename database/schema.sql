CREATE TABLE IF NOT EXISTS log_sources (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    filename    TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    file_hash   TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS auth_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id   INTEGER NOT NULL,
    timestamp   TEXT NOT NULL,
    event_type  TEXT NOT NULL CHECK (event_type IN ('failed', 'accepted', 'invalid_user')),
    username    TEXT NOT NULL,
    source_ip   TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    FOREIGN KEY (source_id) REFERENCES log_sources(id)
);

CREATE INDEX IF NOT EXISTS idx_events_ip ON auth_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_time ON auth_events(timestamp);