#!/bin/bash
#
# Database Creation Script for DNS Pattern Analysis
# Creates a fresh SQLite database with all tables and indexes
#
# Usage:
#   ./create_database.sh                    # Creates data/dnspattern.db
#   ./create_database.sh /path/to/custom.db # Creates database at custom path
#

set -e

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Default database path
DB_PATH="${1:-data/dnspattern.db}"

echo -e "${BLUE}========================================"
echo "  DNS Pattern Analysis"
echo "  Database Initialization"
echo -e "========================================${NC}"
echo ""

# Check if SQLite3 is installed
if ! command -v sqlite3 &> /dev/null; then
    echo -e "${YELLOW}Error: sqlite3 is not installed${NC}"
    echo ""
    echo "Install sqlite3:"
    echo "  Ubuntu/Debian: sudo apt-get install sqlite3"
    echo "  macOS:         brew install sqlite3"
    echo "  Windows:       Download from https://www.sqlite.org/download.html"
    exit 1
fi

# Create data directory if it doesn't exist
mkdir -p "$(dirname "$DB_PATH")"

# Check if database already exists
if [ -f "$DB_PATH" ]; then
    echo -e "${YELLOW}Warning: Database already exists at: $DB_PATH${NC}"
    read -p "Do you want to overwrite it? (yes/no): " -r
    echo
    if [[ ! $REPLY =~ ^[Yy][Ee][Ss]$ ]]; then
        echo "Cancelled."
        exit 0
    fi
    rm -f "$DB_PATH"
    echo -e "${GREEN}Removed existing database${NC}"
fi

# Create database using SQL script
echo -e "${BLUE}Creating database at: $DB_PATH${NC}"
sqlite3 "$DB_PATH" < create_database.sql

# Verify database was created
if [ -f "$DB_PATH" ]; then
    DB_SIZE=$(du -h "$DB_PATH" | cut -f1)
    echo ""
    echo -e "${GREEN}========================================"
    echo "  Database created successfully!"
    echo -e "========================================${NC}"
    echo ""
    echo "Database path: $DB_PATH"
    echo "Database size: $DB_SIZE"
    echo ""
    echo "Tables created:"
    sqlite3 "$DB_PATH" ".tables"
    echo ""
    echo "Verify data:"
    echo "  sqlite3 $DB_PATH"
    echo "  sqlite> SELECT COUNT(*) FROM chat_patterns;"
    echo "  sqlite> .schema dns_queries"
    echo ""
else
    echo -e "${YELLOW}Error: Database creation failed${NC}"
    exit 1
fi
