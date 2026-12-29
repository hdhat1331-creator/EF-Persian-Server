ALTER TABLE chat_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
CREATE TABLE IF NOT EXISTS chat_reports (
 id TEXT PRIMARY KEY,
 reporter_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
 target_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
 reason TEXT NOT NULL,
 details TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reviewed','dismissed','actioned')),
 reviewed_by TEXT,
 reviewed_at TEXT,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_chat_reports_status ON chat_reports(status,created_at DESC);
