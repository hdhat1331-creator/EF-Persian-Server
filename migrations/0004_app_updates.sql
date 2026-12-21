PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS app_updates (
  id TEXT PRIMARY KEY,
  version_name TEXT NOT NULL,
  build_number INTEGER NOT NULL UNIQUE,
  release_notes TEXT NOT NULL DEFAULT '',
  file_id TEXT NOT NULL,
  download_url TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 0 CHECK(is_active IN (0,1)),
  created_by TEXT REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_app_updates_active_build
  ON app_updates(is_active, build_number DESC);
