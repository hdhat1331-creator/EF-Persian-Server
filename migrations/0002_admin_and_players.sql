PRAGMA foreign_keys = ON;

-- Fixed administrator identity. Password is verified against ADMIN_PASSWORD_HASH Cloudflare Secret.
INSERT OR IGNORE INTO users (id, username, display_name, password_hash, role, status)
VALUES ('ef000000-0000-4000-8000-000000000001', 'Reports', 'مدیریت EF Persian', 'managed-by-cloudflare-secret', 'admin', 'active');

CREATE TABLE IF NOT EXISTS players (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, position TEXT, country TEXT, club TEXT,
 created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_players_name ON players(name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS player_cards (
 id TEXT PRIMARY KEY, player_id TEXT NOT NULL REFERENCES players(id) ON DELETE CASCADE,
 card_name TEXT NOT NULL DEFAULT '', overall_rating INTEGER, card_type TEXT, image_url TEXT,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_player_cards_player ON player_cards(player_id);
CREATE TABLE IF NOT EXISTS player_stats (
 id TEXT PRIMARY KEY, player_id TEXT NOT NULL REFERENCES players(id) ON DELETE CASCADE,
 stat_key TEXT NOT NULL, stat_value REAL NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_player_stats_player ON player_stats(player_id);

CREATE TABLE IF NOT EXISTS packs (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, image_url TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
