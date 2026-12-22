PRAGMA foreign_keys = OFF;

-- Rebuild notifications to add the verified event while preserving existing rows.
ALTER TABLE notifications RENAME TO notifications_before_0004;
CREATE TABLE notifications (
  id TEXT PRIMARY KEY,
  recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK(type IN ('like','follow','verified')),
  video_id TEXT REFERENCES videos(id) ON DELETE CASCADE,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO notifications(id,recipient_id,actor_id,type,video_id,read_at,created_at)
SELECT id,recipient_id,actor_id,type,video_id,read_at,created_at FROM notifications_before_0004;
DROP TABLE notifications_before_0004;
CREATE INDEX IF NOT EXISTS idx_notifications_recipient_created ON notifications(recipient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_unread ON notifications(recipient_id, read_at);

-- Official Reports account is verified and existing active accounts follow it.
UPDATE users SET is_verified=1 WHERE username='Reports' COLLATE NOCASE AND role='admin';
INSERT OR IGNORE INTO follows(follower_id, followed_id)
SELECT u.id, r.id FROM users u CROSS JOIN users r
WHERE u.id<>r.id AND u.status='active' AND r.username='Reports' COLLATE NOCASE AND r.role='admin' AND r.status='active';

PRAGMA foreign_keys = ON;
