#!/usr/bin/env python3
"""
Database Initialization Script for DNS Pattern Analysis System
Creates SQLite database with optimized schema for forensic analysis
"""

import sqlite3
import os
import sys
from datetime import datetime


class DatabaseInitializer:
    """Initialize and configure SQLite database for DNS pattern analysis"""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.connection = None

    def connect(self):
        """Establish database connection with optimized settings"""
        # Ensure directory exists
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)

        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row

        # Apply performance optimizations
        cursor = self.connection.cursor()
        cursor.execute("PRAGMA journal_mode = WAL")
        cursor.execute("PRAGMA synchronous = NORMAL")
        cursor.execute("PRAGMA cache_size = 10000")
        cursor.execute("PRAGMA temp_store = MEMORY")
        cursor.execute("PRAGMA busy_timeout = 5000")

        print(f"✅ Connected to database: {self.db_path}")
        return self.connection

    def create_schema(self):
        """Create complete database schema with indexes"""
        cursor = self.connection.cursor()

        # DNS Query Logs Table (Primary data store)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS dns_queries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                query_id TEXT UNIQUE NOT NULL,
                timestamp DATETIME NOT NULL,
                device_id TEXT,
                domain TEXT NOT NULL,
                query_type TEXT,
                response_status TEXT,
                blocked BOOLEAN DEFAULT 0,
                category TEXT,
                protocol TEXT,
                client_ip TEXT,
                asn INTEGER,
                isp TEXT,
                country TEXT,
                city TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        print("✅ Created table: dns_queries")

        # Chat Pattern Analysis Table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS chat_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                tool_name TEXT,
                tool_category TEXT CHECK(tool_category IN ('known', 'unknown', 'app', 'website')),
                first_seen DATETIME,
                last_seen DATETIME,
                query_count INTEGER DEFAULT 0,
                device_count INTEGER DEFAULT 0,
                pattern_signature TEXT,
                detection_confidence REAL DEFAULT 0.0,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(domain, tool_name)
            )
        """)
        print("✅ Created table: chat_patterns")

        # Data Retention Audit Log
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS retention_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cleanup_date DATETIME NOT NULL,
                records_deleted INTEGER,
                oldest_kept_date DATETIME,
                database_size_before INTEGER,
                database_size_after INTEGER
            )
        """)
        print("✅ Created table: retention_log")

        # Metadata Table (Track fetch state)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS metadata (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        print("✅ Created table: metadata")

        # Analytics Endpoint Configuration
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_config (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                analytics_endpoint_id TEXT NOT NULL,
                base_url TEXT DEFAULT 'analytics.controld.com',
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        print("✅ Created table: api_config")

        self.connection.commit()

    def create_indexes(self):
        """Create optimized indexes for forensic queries"""
        cursor = self.connection.cursor()

        # dns_queries indexes
        indexes = [
            ("idx_timestamp", "dns_queries", "timestamp"),
            ("idx_domain", "dns_queries", "domain"),
            ("idx_device", "dns_queries", "device_id"),
            ("idx_query_id", "dns_queries", "query_id"),
            ("idx_blocked", "dns_queries", "blocked"),
            ("idx_category", "dns_queries", "category"),
            # Composite index for common JOIN patterns
            ("idx_domain_timestamp", "dns_queries", "domain, timestamp"),
            ("idx_device_timestamp", "dns_queries", "device_id, timestamp"),
        ]

        for index_name, table_name, columns in indexes:
            cursor.execute(f"""
                CREATE INDEX IF NOT EXISTS {index_name}
                ON {table_name}({columns})
            """)
            print(f"✅ Created index: {index_name} on {table_name}({columns})")

        # chat_patterns indexes
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_tool_category
            ON chat_patterns(tool_category)
        """)
        print("✅ Created index: idx_tool_category on chat_patterns")

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_last_seen
            ON chat_patterns(last_seen)
        """)
        print("✅ Created index: idx_last_seen on chat_patterns")

        self.connection.commit()

    def seed_known_chat_tools(self):
        """Populate chat_patterns with known chat platforms"""
        cursor = self.connection.cursor()

        known_tools = [
            # Major Messaging Platforms
            ("web.whatsapp.com", "WhatsApp", "known", 1.0),
            (".whatsapp.net", "WhatsApp", "known", 1.0),
            ("chat.cdn.whatsapp.net", "WhatsApp", "known", 1.0),
            ("web.telegram.org", "Telegram", "known", 1.0),
            (".telegram.org", "Telegram", "known", 1.0),
            ("signal.org", "Signal", "known", 1.0),
            (".signal.org", "Signal", "known", 1.0),
            ("chat.signal.org", "Signal", "known", 1.0),

            # Facebook Messenger (App & Web)
            ("messenger.com", "Facebook Messenger (App)", "known", 1.0),
            (".messenger.com", "Facebook Messenger (App)", "known", 1.0),
            ("www.messenger.com", "Facebook Messenger (Web)", "known", 1.0),
            ("m.me", "Facebook Messenger (App)", "known", 1.0),
            ("mqtt.c10r.facebook.com", "Facebook Messenger (Chat)", "known", 1.0),
            ("mqtt-mini.facebook.com", "Facebook Messenger (Chat)", "known", 1.0),
            ("edge-mqtt.facebook.com", "Facebook Messenger (Chat)", "known", 1.0),
            ("edge-mqtt-fallback.facebook.com", "Facebook Messenger (Chat)", "known", 1.0),
            ("dgw.c10r.facebook.com", "Facebook Messenger (Message Gateway)", "known", 1.0),
            ("star.c10r.facebook.com", "Facebook Messenger (Voice/Video Call)", "known", 1.0),
            ("star.fallback.c10r.facebook.com", "Facebook Messenger (Voice/Video Call)", "known", 1.0),
            ("chat-e2ee.facebook.com", "Facebook Messenger (E2EE Chat)", "known", 1.0),
            ("z-p", "Facebook Messenger (E2EE Chat)", "known", 1.0),
            ("chat-e2ee-ig.facebook.com", "Instagram DM", "known", 1.0),
            ("dgw-ig.c10r.facebook.com", "Instagram DM", "known", 1.0),
            ("instagram.c10r.instagram.com", "Instagram DM", "known", 1.0),
            ("chat.cdn.whatsapp.net", "WhatsApp", "known", 1.0),

            # Community & Workplace Chat
            ("discord.com", "Discord", "known", 1.0),
            (".discord.gg", "Discord", "known", 1.0),
            (".discordapp.com", "Discord", "known", 1.0),
            (".slack.com", "Slack", "known", 1.0),
            ("teams.microsoft.com", "Microsoft Teams", "known", 1.0),
            (".teams.microsoft.com", "Microsoft Teams", "known", 1.0),

            # Video Conferencing
            ("zoom.us", "Zoom", "known", 1.0),
            (".zoom.us", "Zoom", "known", 1.0),
            ("meet.google.com", "Google Meet", "known", 1.0),

            # Niche Platforms
            (".element.io", "Element", "known", 0.9),
            ("matrix.org", "Matrix", "known", 0.9),
            (".mattermost.com", "Mattermost", "known", 0.8),
            ("zulip.com", "Zulip", "known", 0.8),
            ("threema.ch", "Threema", "known", 0.8),
            ("rocket.chat", "Rocket.Chat", "known", 0.8),
        ]

        for domain, tool_name, category, confidence in known_tools:
            cursor.execute("""
                INSERT OR IGNORE INTO chat_patterns
                (domain, tool_name, tool_category, detection_confidence, updated_at)
                VALUES (?, ?, ?, ?, ?)
            """, (domain, tool_name, category, confidence, datetime.now()))

        self.connection.commit()
        print(f"✅ Seeded {len(known_tools)} known chat tool patterns")

    def initialize_metadata(self):
        """Set initial metadata values"""
        cursor = self.connection.cursor()

        metadata = [
            ("last_fetch_timestamp", "0"),
            ("schema_version", "1.0"),
            ("initialized_at", datetime.now().isoformat()),
        ]

        for key, value in metadata:
            cursor.execute("""
                INSERT OR IGNORE INTO metadata (key, value, updated_at)
                VALUES (?, ?, ?)
            """, (key, value, datetime.now()))

        self.connection.commit()
        print("✅ Initialized metadata")

    def verify_schema(self):
        """Verify database schema integrity"""
        cursor = self.connection.cursor()

        # Check tables exist
        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='table'
            ORDER BY name
        """)
        tables = [row[0] for row in cursor.fetchall()]
        expected_tables = ['api_config', 'chat_patterns', 'dns_queries', 'metadata', 'retention_log']

        missing = set(expected_tables) - set(tables)
        if missing:
            print(f"❌ Missing tables: {missing}")
            return False

        print(f"✅ All {len(expected_tables)} tables verified")

        # Check indexes
        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type='index'
            ORDER BY name
        """)
        indexes = [row[0] for row in cursor.fetchall()]
        print(f"✅ Found {len(indexes)} indexes")

        return True

    def get_database_info(self):
        """Display database statistics"""
        cursor = self.connection.cursor()

        print("\n" + "="*60)
        print("DATABASE INFORMATION")
        print("="*60)

        # Database size
        db_size = os.path.getsize(self.db_path) / 1024 / 1024
        print(f"Database size: {db_size:.2f} MB")

        # Table counts
        for table in ['dns_queries', 'chat_patterns', 'retention_log', 'metadata']:
            cursor.execute(f"SELECT COUNT(*) FROM {table}")
            count = cursor.fetchone()[0]
            print(f"{table}: {count} records")

        # PRAGMA information
        cursor.execute("PRAGMA journal_mode")
        journal_mode = cursor.fetchone()[0]
        print(f"Journal mode: {journal_mode}")

        cursor.execute("PRAGMA page_size")
        page_size = cursor.fetchone()[0]
        print(f"Page size: {page_size} bytes")

        print("="*60 + "\n")

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            print("✅ Database connection closed")


def main():
    """Main execution function"""
    # Default path - can be overridden via command line
    db_path = "/var/www/dnspattern/data/dnspattern.db"

    # Allow local testing with different path
    if len(sys.argv) > 1:
        db_path = sys.argv[1]

    print(f"\n{'='*60}")
    print("DNS PATTERN ANALYSIS - DATABASE INITIALIZATION")
    print(f"{'='*60}\n")

    initializer = DatabaseInitializer(db_path)

    try:
        # Connect with optimizations
        initializer.connect()

        # Create schema
        print("\n[1/6] Creating database schema...")
        initializer.create_schema()

        # Create indexes
        print("\n[2/6] Creating optimized indexes...")
        initializer.create_indexes()

        # Seed known chat tools
        print("\n[3/6] Seeding known chat tool patterns...")
        initializer.seed_known_chat_tools()

        # Initialize metadata
        print("\n[4/6] Initializing metadata...")
        initializer.initialize_metadata()

        # Verify schema
        print("\n[5/6] Verifying schema integrity...")
        if not initializer.verify_schema():
            raise Exception("Schema verification failed")

        # Display info
        print("\n[6/6] Database initialization complete!")
        initializer.get_database_info()

        print("✅ SUCCESS: Database ready for data collection\n")
        return 0

    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1

    finally:
        initializer.close()


if __name__ == "__main__":
    sys.exit(main())
