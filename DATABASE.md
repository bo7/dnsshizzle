# Database Setup Guide

## Quick Start

Create an empty database with all tables and indexes:

```bash
# Method 1: Using shell script (recommended)
./create_database.sh

# Method 2: Using SQL directly
sqlite3 data/dnspattern.db < create_database.sql

# Method 3: Using Python script
python3 scripts/init_database.py
```

## Database Schema

### Tables

**dns_queries** - Primary data store
- DNS query logs from ControlD API
- Includes: timestamp, domain, device, query type, response status
- Indexed for fast time-series and domain lookups

**chat_patterns** - Platform detection
- Known and detected chat platforms
- Pattern signatures and confidence scores
- Pre-seeded with 40+ known platforms (WhatsApp, Messenger, Signal, etc.)

**retention_log** - Audit trail
- Data cleanup history
- Database size tracking

**metadata** - System state
- Last fetch timestamp
- Schema version
- System configuration

**api_config** - API settings (optional)
- ControlD endpoint configuration

### Indexes

**Performance-optimized indexes:**
- `idx_timestamp` - Time-based queries (most common)
- `idx_domain` - Domain lookups
- `idx_device` - Device-specific queries
- `idx_domain_timestamp` - Composite for timeline queries
- `idx_device_timestamp` - Composite for device timelines

### Seeded Data

The database includes pre-populated chat patterns for immediate detection:
- WhatsApp (web, app, media domains)
- Facebook Messenger (MQTT, E2EE, voice/video)
- Instagram DM
- Telegram, Signal, Discord
- Slack, Microsoft Teams
- Zoom, Google Meet
- Element, Matrix, and more

## Verification

Check the database was created correctly:

```bash
# Open database
sqlite3 data/dnspattern.db

# List tables
.tables

# Check seeded platforms
SELECT COUNT(*) FROM chat_patterns;
-- Should return ~40 platforms

# View schema
.schema dns_queries

# Exit
.quit
```

## Manual Creation

If you prefer to create the database manually:

```sql
-- Connect to SQLite
sqlite3 data/dnspattern.db

-- Copy and paste the contents of create_database.sql
-- Or run: .read create_database.sql
```

## Docker Deployment

The Docker container automatically initializes the database on first run using the Python script:

```bash
docker compose up -d
docker compose logs dnsapp | grep "Database"
```

## Troubleshooting

**Database locked error:**
```bash
# Check for processes using the database
lsof data/dnspattern.db

# Kill hung processes
pkill -f dnspattern.db
```

**Permissions error:**
```bash
# Fix permissions
chmod 644 data/dnspattern.db
chown $USER:$USER data/dnspattern.db
```

**Corrupt database:**
```bash
# Check integrity
sqlite3 data/dnspattern.db "PRAGMA integrity_check;"

# Rebuild if needed
rm data/dnspattern.db
./create_database.sh
```

## Database Maintenance

**Check size:**
```bash
du -h data/dnspattern.db
```

**Vacuum (reclaim space after deletions):**
```sql
sqlite3 data/dnspattern.db "VACUUM;"
```

**Export data:**
```bash
# Export to SQL dump
sqlite3 data/dnspattern.db .dump > backup.sql

# Export to CSV
sqlite3 -header -csv data/dnspattern.db "SELECT * FROM dns_queries;" > queries.csv
```

## Schema Version

Current schema version: **1.0**

Changes are tracked in the `metadata` table:
```sql
SELECT * FROM metadata WHERE key = 'schema_version';
```
