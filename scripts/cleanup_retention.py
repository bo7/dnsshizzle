#!/usr/bin/env python3
"""
Data Retention Cleanup Script
Manages 14-day sliding window deletion with audit logging
"""

import os
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Tuple

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


class RetentionManager:
    """Manage data retention and cleanup operations"""

    def __init__(self):
        self.config = get_config()
        self.db_path = self.config.get('database.path')
        self.connection: sqlite3.Connection = None
        self.retention_days = self.config.get('retention.days', 14)
        self.vacuum_after = self.config.get('retention.vacuum_after_cleanup', True)

    def connect(self):
        """Connect to database"""
        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 5000")
        return self.connection

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()

    def get_database_size(self) -> int:
        """
        Get current database file size in bytes

        Returns:
            Database size in bytes
        """
        if os.path.exists(self.db_path):
            return os.path.getsize(self.db_path)
        return 0

    def get_oldest_record(self) -> datetime:
        """
        Get timestamp of oldest record in dns_queries

        Returns:
            Datetime of oldest record or None
        """
        cursor = self.connection.cursor()
        cursor.execute("SELECT MIN(timestamp) FROM dns_queries")
        result = cursor.fetchone()

        if result and result[0]:
            return datetime.fromisoformat(result[0])
        return None

    def calculate_cutoff_date(self) -> datetime:
        """
        Calculate cutoff date based on retention policy

        Returns:
            Datetime cutoff (records older than this will be deleted)
        """
        cutoff = datetime.now() - timedelta(days=self.retention_days)
        return cutoff

    def cleanup_old_records(self, cutoff_date: datetime) -> Tuple[int, int]:
        """
        Delete records older than cutoff date

        Args:
            cutoff_date: Delete records with timestamp < cutoff_date

        Returns:
            Tuple of (dns_queries_deleted, chat_patterns_updated)
        """
        cursor = self.connection.cursor()

        # Get count before deletion
        cursor.execute("""
            SELECT COUNT(*) FROM dns_queries
            WHERE timestamp < ?
        """, (cutoff_date,))
        to_delete = cursor.fetchone()[0]

        if to_delete == 0:
            print(f"ℹ️  No records older than {cutoff_date}")
            return 0, 0

        print(f"🗑️  Deleting {to_delete} records older than {cutoff_date}")

        # Delete old dns_queries
        cursor.execute("""
            DELETE FROM dns_queries
            WHERE timestamp < ?
        """, (cutoff_date,))
        deleted_count = cursor.rowcount

        # Update chat_patterns: remove patterns with no recent activity
        cursor.execute("""
            SELECT COUNT(*) FROM chat_patterns
            WHERE last_seen < ?
        """, (cutoff_date,))
        obsolete_patterns = cursor.fetchone()[0]

        if obsolete_patterns > 0:
            print(f"🗑️  Removing {obsolete_patterns} obsolete chat patterns")
            cursor.execute("""
                DELETE FROM chat_patterns
                WHERE last_seen < ?
            """, (cutoff_date,))

        self.connection.commit()
        return deleted_count, obsolete_patterns

    def log_cleanup(self, records_deleted: int, db_size_before: int, db_size_after: int):
        """
        Log cleanup operation to retention_log table

        Args:
            records_deleted: Number of records deleted
            db_size_before: Database size before cleanup (bytes)
            db_size_after: Database size after cleanup (bytes)
        """
        cursor = self.connection.cursor()

        oldest_kept = self.get_oldest_record()

        cursor.execute("""
            INSERT INTO retention_log (
                cleanup_date, records_deleted, oldest_kept_date,
                database_size_before, database_size_after
            ) VALUES (?, ?, ?, ?, ?)
        """, (
            datetime.now(),
            records_deleted,
            oldest_kept,
            db_size_before,
            db_size_after
        ))

        self.connection.commit()
        print("📊 Cleanup logged to retention_log")

    def vacuum_database(self):
        """
        Run VACUUM to reclaim disk space after deletion
        """
        print("🔧 Running VACUUM to optimize database...")
        cursor = self.connection.cursor()
        cursor.execute("VACUUM")
        print("✅ Database optimized")

    def display_statistics(self):
        """Display retention statistics"""
        cursor = self.connection.cursor()

        # Total records
        cursor.execute("SELECT COUNT(*) FROM dns_queries")
        total_records = cursor.fetchone()[0]

        # Date range
        cursor.execute("SELECT MIN(timestamp), MAX(timestamp) FROM dns_queries")
        result = cursor.fetchone()
        oldest = result[0]
        newest = result[1]

        # Database size
        db_size_mb = self.get_database_size() / 1024 / 1024

        print("\n" + "="*60)
        print("RETENTION STATISTICS")
        print("="*60)
        print(f"Total records: {total_records:,}")
        print(f"Date range: {oldest} to {newest}")
        print(f"Database size: {db_size_mb:.2f} MB")
        print(f"Retention policy: {self.retention_days} days")
        print("="*60 + "\n")

    def display_cleanup_history(self, limit: int = 10):
        """
        Display recent cleanup history

        Args:
            limit: Number of recent cleanups to show
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                cleanup_date,
                records_deleted,
                oldest_kept_date,
                database_size_before / 1024.0 / 1024.0 as size_before_mb,
                database_size_after / 1024.0 / 1024.0 as size_after_mb
            FROM retention_log
            ORDER BY cleanup_date DESC
            LIMIT ?
        """, (limit,))

        results = cursor.fetchall()

        if not results:
            print("ℹ️  No cleanup history available")
            return

        print("\n" + "="*60)
        print("CLEANUP HISTORY (Last 10 runs)")
        print("="*60)
        print(f"{'Date':<20} {'Deleted':<10} {'Size Before':<12} {'Size After':<12} {'Saved':<10}")
        print("-"*60)

        for row in results:
            date = row[0][:19]  # Trim microseconds
            deleted = row[1]
            size_before = row[3]
            size_after = row[4]
            saved = size_before - size_after

            print(f"{date:<20} {deleted:<10} {size_before:>10.2f}MB {size_after:>10.2f}MB {saved:>8.2f}MB")

        print("="*60 + "\n")

    def run_cleanup(self) -> int:
        """
        Execute full cleanup workflow

        Returns:
            Exit code (0 = success, 1 = error)
        """
        print("\n" + "="*60)
        print("DATA RETENTION CLEANUP")
        print("="*60 + "\n")

        try:
            self.connect()

            # Display current stats
            self.display_statistics()

            # Calculate cutoff
            cutoff_date = self.calculate_cutoff_date()
            print(f"📅 Cutoff date: {cutoff_date}")

            # Get database size before
            db_size_before = self.get_database_size()

            # Perform cleanup
            deleted, patterns_removed = self.cleanup_old_records(cutoff_date)

            if deleted == 0:
                print("✅ No cleanup needed - all records within retention period")
                return 0

            # Get database size after deletion
            db_size_after = self.get_database_size()

            # Log cleanup
            self.log_cleanup(deleted, db_size_before, db_size_after)

            # Vacuum if configured
            if self.vacuum_after:
                self.vacuum_database()
                db_size_final = self.get_database_size()
            else:
                db_size_final = db_size_after

            # Display results
            space_saved = (db_size_before - db_size_final) / 1024 / 1024
            print(f"\n✅ Cleanup complete:")
            print(f"   Records deleted: {deleted:,}")
            print(f"   Patterns removed: {patterns_removed}")
            print(f"   Space reclaimed: {space_saved:.2f} MB")

            # Display cleanup history
            self.display_cleanup_history(10)

            print("="*60 + "\n")
            return 0

        except Exception as e:
            print(f"\n❌ Error during cleanup: {e}")
            import traceback
            traceback.print_exc()
            return 1

        finally:
            self.close()


def main():
    """Entry point"""
    manager = RetentionManager()
    return manager.run_cleanup()


if __name__ == "__main__":
    sys.exit(main())
