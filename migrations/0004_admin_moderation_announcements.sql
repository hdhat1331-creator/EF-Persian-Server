PRAGMA foreign_keys = ON;

-- Extend notification types while preserving existing notifications.
CREATE TABLE IF NOT EXISTS notifications_v4 (
  id TEXT PRIMARY KEY,
  recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK(type IN ('like','follow','verified')),
  video_id TEXT REFERENCES videos(id) ON DELETE CASCADE,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT OR IGNORE INTO notifications_v4(id,recipient_id,actor_id,type,video_id,read_at,created_at)
SELECT id,recipient_id,actor_id,type,video_id,read_at,created_at FROM notifications;
DROP TABLE notifications;
ALTER TABLE notifications_v4 RENAME TO notifications;
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_created ON notifications(recipient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(recipient_id, read_at);

-- Reports about accounts are intentionally separate from video reports.
CREATE TABLE IF NOT EXISTS account_reports (
  id TEXT PRIMARY KEY,
  reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK(reason IN ('fake_account','fraud','sexual_content')),
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','reviewed','dismissed','actioned')),
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_account_reports_status_created ON account_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_account_reports_target ON account_reports(target_id);

-- Text-only notices and release announcements; no APK upload is required.
CREATE TABLE IF NOT EXISTS announcements (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('notice','update')),
  min_build INTEGER NOT NULL DEFAULT 0,
  max_build INTEGER NOT NULL DEFAULT 0,
  is_active INTEGER NOT NULL DEFAULT 1,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_announcements_active_created ON announcements(is_active, created_at DESC);

-- Reports is the permanent, searchable, verified root-admin account.
UPDATE users SET is_verified=1 WHERE username='Reports' COLLATE NOCASE AND role='admin';
INSERT OR IGNORE INTO follows(follower_id, followed_id)
SELECT u.id, r.id FROM users u JOIN users r ON r.username='Reports' COLLATE NOCASE
WHERE u.id<>r.id AND u.status='active';
