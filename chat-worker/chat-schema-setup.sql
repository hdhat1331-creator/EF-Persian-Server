PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS chat_users (
  user_id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  avatar_url TEXT,
  is_verified INTEGER NOT NULL DEFAULT 0,
  role TEXT NOT NULL DEFAULT 'user',
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS chat_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_user ON chat_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_chat_sessions_expiry ON chat_sessions(expires_at);

CREATE TABLE IF NOT EXISTS chat_bridge_nonces (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  consumed_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_chat_bridge_nonce_expiry ON chat_bridge_nonces(expires_at);
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS chat_blocks (
  blocker_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  blocked_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (blocker_id, blocked_id),
  CHECK (blocker_id <> blocked_id)
);
CREATE INDEX IF NOT EXISTS idx_chat_blocks_blocked ON chat_blocks(blocked_id);

CREATE TABLE IF NOT EXISTS chat_requests (
  id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  recipient_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','declined','cancelled')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  seen_at TEXT,
  UNIQUE(sender_id, recipient_id),
  CHECK(sender_id <> recipient_id)
);
CREATE INDEX IF NOT EXISTS idx_chat_requests_recipient ON chat_requests(recipient_id,status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_requests_sender ON chat_requests(sender_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS chat_conversations (
  id TEXT PRIMARY KEY,
  user_low TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  user_high TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(user_low,user_high),
  CHECK(user_low < user_high)
);
CREATE INDEX IF NOT EXISTS idx_chat_conversations_low ON chat_conversations(user_low,updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_conversations_high ON chat_conversations(user_high,updated_at DESC);

CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES chat_conversations(id) ON DELETE CASCADE,
  sender_id TEXT NOT NULL REFERENCES chat_users(user_id) ON DELETE CASCADE,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 4000),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  read_at TEXT,
  client_nonce TEXT NOT NULL,
  UNIQUE(sender_id,client_nonce)
);
CREATE INDEX IF NOT EXISTS idx_chat_messages_conversation ON chat_messages(conversation_id,created_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS idx_chat_messages_unread ON chat_messages(conversation_id,read_at);

CREATE TABLE IF NOT EXISTS chat_presence (
  user_id TEXT PRIMARY KEY REFERENCES chat_users(user_id) ON DELETE CASCADE,
  last_seen INTEGER NOT NULL
);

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
