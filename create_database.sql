-- DNS Pattern Analysis Database Schema
-- SQLite Database Creation Script
--
-- Usage:
--   sqlite3 dnspattern.db < create_database.sql
--
-- Description:
--   Creates all tables and indexes for DNS pattern analysis system

-- Enable performance optimizations
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA cache_size = 10000;
PRAGMA temp_store = MEMORY;
PRAGMA busy_timeout = 5000;

-- ===========================================================================
-- TABLE: dns_queries
-- Purpose: Primary data store for all DNS query logs from ControlD API
-- ===========================================================================
CREATE TABLE IF NOT EXISTS dns_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    query_id TEXT UNIQUE NOT NULL,              -- Unique identifier: timestamp_device_domain
    timestamp DATETIME NOT NULL,                 -- Query timestamp (ISO 8601)
    device_id TEXT,                              -- Device that made the query
    domain TEXT NOT NULL,                        -- Queried domain (e.g., web.whatsapp.com)
    query_type TEXT,                             -- DNS record type (A, AAAA, CNAME, etc.)
    response_status TEXT,                        -- HTTP response code
    blocked BOOLEAN DEFAULT 0,                   -- 1 if blocked by ControlD filter
    category TEXT,                               -- Domain category from ControlD
    protocol TEXT,                               -- Protocol used (DoH, DoT, UDP)
    client_ip TEXT,                              -- Source IP address
    asn INTEGER,                                 -- Autonomous System Number
    isp TEXT,                                    -- Internet Service Provider
    country TEXT,                                -- Country code (ISO 3166-1 alpha-2)
    city TEXT,                                   -- City name
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ===========================================================================
-- TABLE: chat_patterns
-- Purpose: Tracks detected chat applications and messaging platforms
-- ===========================================================================
CREATE TABLE IF NOT EXISTS chat_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,                        -- Domain pattern (e.g., .whatsapp.net)
    tool_name TEXT,                              -- Platform name (e.g., WhatsApp, Messenger)
    tool_category TEXT CHECK(tool_category IN ('known', 'unknown', 'app', 'website')),
    first_seen DATETIME,                         -- First detection timestamp
    last_seen DATETIME,                          -- Most recent detection timestamp
    query_count INTEGER DEFAULT 0,               -- Total queries detected
    device_count INTEGER DEFAULT 0,              -- Number of unique devices
    pattern_signature TEXT,                      -- Pattern detection signature
    detection_confidence REAL DEFAULT 0.0,       -- Confidence score (0.0-1.0)
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(domain, tool_name)
);

-- ===========================================================================
-- TABLE: retention_log
-- Purpose: Audit log for data retention/cleanup operations
-- ===========================================================================
CREATE TABLE IF NOT EXISTS retention_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cleanup_date DATETIME NOT NULL,              -- When cleanup was performed
    records_deleted INTEGER,                     -- Number of records removed
    oldest_kept_date DATETIME,                   -- Oldest remaining record
    database_size_before INTEGER,                -- DB size before cleanup (bytes)
    database_size_after INTEGER                  -- DB size after cleanup (bytes)
);

-- ===========================================================================
-- TABLE: metadata
-- Purpose: System metadata and state tracking
-- ===========================================================================
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ===========================================================================
-- TABLE: api_config
-- Purpose: ControlD API configuration (optional)
-- ===========================================================================
CREATE TABLE IF NOT EXISTS api_config (
    id INTEGER PRIMARY KEY CHECK(id = 1),        -- Singleton table (only 1 row)
    analytics_endpoint_id TEXT NOT NULL,         -- ControlD endpoint ID
    base_url TEXT DEFAULT 'analytics.controld.com',
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- ===========================================================================
-- INDEXES: dns_queries table
-- Purpose: Optimize common query patterns for dashboard and analytics
-- ===========================================================================

-- Time-based queries (most common)
CREATE INDEX IF NOT EXISTS idx_timestamp
ON dns_queries(timestamp);

-- Domain lookups
CREATE INDEX IF NOT EXISTS idx_domain
ON dns_queries(domain);

-- Device-specific queries
CREATE INDEX IF NOT EXISTS idx_device
ON dns_queries(device_id);

-- Query ID lookups (deduplication)
CREATE INDEX IF NOT EXISTS idx_query_id
ON dns_queries(query_id);

-- Blocked query filtering
CREATE INDEX IF NOT EXISTS idx_blocked
ON dns_queries(blocked);

-- Category-based filtering
CREATE INDEX IF NOT EXISTS idx_category
ON dns_queries(category);

-- Composite index for domain timeline queries
CREATE INDEX IF NOT EXISTS idx_domain_timestamp
ON dns_queries(domain, timestamp);

-- Composite index for device timeline queries
CREATE INDEX IF NOT EXISTS idx_device_timestamp
ON dns_queries(device_id, timestamp);

-- ===========================================================================
-- INDEXES: chat_patterns table
-- Purpose: Optimize chat platform detection and analysis
-- ===========================================================================

-- Category filtering (known vs unknown)
CREATE INDEX IF NOT EXISTS idx_tool_category
ON chat_patterns(tool_category);

-- Temporal analysis (last seen)
CREATE INDEX IF NOT EXISTS idx_last_seen
ON chat_patterns(last_seen);

-- ===========================================================================
-- INITIAL METADATA
-- Purpose: Initialize system state
-- ===========================================================================
INSERT OR IGNORE INTO metadata (key, value, updated_at) VALUES
    ('last_fetch_timestamp', '0', datetime('now')),
    ('schema_version', '1.0', datetime('now')),
    ('initialized_at', datetime('now'), datetime('now'));

-- ===========================================================================
-- SEED DATA: Known Chat Platforms
-- Purpose: Pre-populate known chat tools for immediate pattern matching
-- ===========================================================================
INSERT OR IGNORE INTO chat_patterns (domain, tool_name, tool_category, detection_confidence, updated_at) VALUES
    -- WhatsApp
    ('web.whatsapp.com', 'WhatsApp', 'known', 1.0, datetime('now')),
    ('.whatsapp.net', 'WhatsApp', 'known', 1.0, datetime('now')),
    ('chat.cdn.whatsapp.net', 'WhatsApp', 'known', 1.0, datetime('now')),

    -- Telegram
    ('web.telegram.org', 'Telegram', 'known', 1.0, datetime('now')),
    ('.telegram.org', 'Telegram', 'known', 1.0, datetime('now')),

    -- Signal
    ('signal.org', 'Signal', 'known', 1.0, datetime('now')),
    ('.signal.org', 'Signal', 'known', 1.0, datetime('now')),
    ('chat.signal.org', 'Signal', 'known', 1.0, datetime('now')),

    -- Facebook Messenger (App & Web)
    ('messenger.com', 'Facebook Messenger (App)', 'known', 1.0, datetime('now')),
    ('.messenger.com', 'Facebook Messenger (App)', 'known', 1.0, datetime('now')),
    ('www.messenger.com', 'Facebook Messenger (Web)', 'known', 1.0, datetime('now')),
    ('m.me', 'Facebook Messenger (App)', 'known', 1.0, datetime('now')),
    ('mqtt.c10r.facebook.com', 'Facebook Messenger (Chat)', 'known', 1.0, datetime('now')),
    ('mqtt-mini.facebook.com', 'Facebook Messenger (Chat)', 'known', 1.0, datetime('now')),
    ('edge-mqtt.facebook.com', 'Facebook Messenger (Chat)', 'known', 1.0, datetime('now')),
    ('edge-mqtt-fallback.facebook.com', 'Facebook Messenger (Chat)', 'known', 1.0, datetime('now')),
    ('dgw.c10r.facebook.com', 'Facebook Messenger (Message Gateway)', 'known', 1.0, datetime('now')),
    ('star.c10r.facebook.com', 'Facebook Messenger (Voice/Video Call)', 'known', 1.0, datetime('now')),
    ('star.fallback.c10r.facebook.com', 'Facebook Messenger (Voice/Video Call)', 'known', 1.0, datetime('now')),
    ('chat-e2ee.facebook.com', 'Facebook Messenger (E2EE Chat)', 'known', 1.0, datetime('now')),
    ('z-p', 'Facebook Messenger (E2EE Chat)', 'known', 1.0, datetime('now')),

    -- Instagram DM
    ('chat-e2ee-ig.facebook.com', 'Instagram DM', 'known', 1.0, datetime('now')),
    ('dgw-ig.c10r.facebook.com', 'Instagram DM', 'known', 1.0, datetime('now')),
    ('instagram.c10r.instagram.com', 'Instagram DM', 'known', 1.0, datetime('now')),

    -- Discord
    ('discord.com', 'Discord', 'known', 1.0, datetime('now')),
    ('.discord.gg', 'Discord', 'known', 1.0, datetime('now')),
    ('.discordapp.com', 'Discord', 'known', 1.0, datetime('now')),

    -- Slack
    ('.slack.com', 'Slack', 'known', 1.0, datetime('now')),

    -- Microsoft Teams
    ('teams.microsoft.com', 'Microsoft Teams', 'known', 1.0, datetime('now')),
    ('.teams.microsoft.com', 'Microsoft Teams', 'known', 1.0, datetime('now')),

    -- Video Conferencing
    ('zoom.us', 'Zoom', 'known', 1.0, datetime('now')),
    ('.zoom.us', 'Zoom', 'known', 1.0, datetime('now')),
    ('meet.google.com', 'Google Meet', 'known', 1.0, datetime('now')),

    -- Niche Platforms
    ('.element.io', 'Element', 'known', 0.9, datetime('now')),
    ('matrix.org', 'Matrix', 'known', 0.9, datetime('now')),
    ('.mattermost.com', 'Mattermost', 'known', 0.8, datetime('now')),
    ('zulip.com', 'Zulip', 'known', 0.8, datetime('now')),
    ('threema.ch', 'Threema', 'known', 0.8, datetime('now')),
    ('rocket.chat', 'Rocket.Chat', 'known', 0.8, datetime('now'));

-- ===========================================================================
-- DATABASE STATISTICS
-- Purpose: Display schema information
-- ===========================================================================
.print "========================================"
.print "  DNS Pattern Analysis Database"
.print "  Schema created successfully"
.print "========================================"
.print ""
.print "Tables created:"
.tables
.print ""
.print "Indexes created:"
.indexes dns_queries
.print ""
.print "Metadata:"
SELECT key, value FROM metadata;
.print ""
.print "Known chat platforms seeded:"
SELECT COUNT(*) as total_platforms FROM chat_patterns WHERE tool_category = 'known';
.print "========================================"
