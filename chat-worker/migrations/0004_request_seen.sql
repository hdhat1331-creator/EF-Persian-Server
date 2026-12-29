ALTER TABLE chat_requests ADD COLUMN seen_at TEXT;
CREATE INDEX IF NOT EXISTS idx_chat_requests_unseen ON chat_requests(recipient_id,status,seen_at);
