#!/usr/bin/env python3
"""
System Test Suite for DNS Pattern Analysis
Validates all components before deployment
"""

import os
import sys
import sqlite3
import tempfile
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config, ConfigManager, ConfigurationError


class SystemTester:
    """Comprehensive system testing"""

    def __init__(self):
        self.tests_passed = 0
        self.tests_failed = 0
        self.test_results = []

    def test(self, name: str, func):
        """
        Run a single test with error handling

        Args:
            name: Test name
            func: Test function to execute
        """
        try:
            print(f"\n🧪 Testing: {name}")
            func()
            print(f"   ✅ PASS")
            self.tests_passed += 1
            self.test_results.append((name, True, None))
        except Exception as e:
            print(f"   ❌ FAIL: {e}")
            self.tests_failed += 1
            self.test_results.append((name, False, str(e)))

    def test_config_loading(self):
        """Test configuration file loading"""
        config = get_config()
        assert config is not None, "Config failed to load"
        assert config.get('api.token'), "API token missing"
        assert config.get('database.path'), "Database path missing"
        assert config.get('retention.days') >= 1, "Invalid retention days"

    def test_config_validation(self):
        """Test configuration validation"""
        config = get_config()

        # API config
        api = config.get_api_config()
        assert 'base_url' in api, "Missing base_url in API config"
        assert 'token' in api, "Missing token in API config"

        # Database config
        db = config.get_database_config()
        assert 'path' in db, "Missing path in database config"

        # Test API URL construction
        url = config.get_api_url()
        assert url.startswith('https://'), "Invalid API URL"
        assert 'analytics.controld.com' in url, "Invalid API domain"

    def test_database_schema(self):
        """Test database schema creation"""
        # Create temporary database
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            # Import and test init_database
            from init_database import DatabaseInitializer

            initializer = DatabaseInitializer(tmp_path)
            initializer.connect()
            initializer.create_schema()
            initializer.create_indexes()

            # Verify tables
            cursor = initializer.connection.cursor()
            cursor.execute("""
                SELECT name FROM sqlite_master
                WHERE type='table'
                ORDER BY name
            """)
            tables = [row[0] for row in cursor.fetchall()]

            expected = ['api_config', 'chat_patterns', 'dns_queries', 'metadata', 'retention_log']
            for table in expected:
                assert table in tables, f"Missing table: {table}"

            # Verify indexes exist
            cursor.execute("""
                SELECT name FROM sqlite_master
                WHERE type='index'
            """)
            indexes = [row[0] for row in cursor.fetchall()]
            assert len(indexes) > 0, "No indexes created"

            initializer.close()

        finally:
            # Cleanup temp database
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def test_metadata_operations(self):
        """Test metadata table operations"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            from init_database import DatabaseInitializer

            initializer = DatabaseInitializer(tmp_path)
            initializer.connect()
            initializer.create_schema()
            initializer.initialize_metadata()

            cursor = initializer.connection.cursor()

            # Check metadata exists
            cursor.execute("SELECT COUNT(*) FROM metadata")
            count = cursor.fetchone()[0]
            assert count > 0, "No metadata initialized"

            # Check specific keys
            cursor.execute("SELECT value FROM metadata WHERE key = 'schema_version'")
            version = cursor.fetchone()
            assert version is not None, "Schema version not set"

            initializer.close()

        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def test_chat_pattern_seeding(self):
        """Test known chat tool pattern seeding"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            from init_database import DatabaseInitializer

            initializer = DatabaseInitializer(tmp_path)
            initializer.connect()
            initializer.create_schema()
            initializer.seed_known_chat_tools()

            cursor = initializer.connection.cursor()
            cursor.execute("SELECT COUNT(*) FROM chat_patterns WHERE tool_category = 'known'")
            count = cursor.fetchone()[0]

            assert count > 0, "No known chat tools seeded"
            assert count >= 15, f"Too few chat tools seeded: {count}"

            # Check specific tools
            cursor.execute("SELECT tool_name FROM chat_patterns WHERE domain LIKE '%whatsapp%'")
            result = cursor.fetchone()
            assert result is not None, "WhatsApp pattern missing"

            initializer.close()

        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def test_delta_loading_logic(self):
        """Test delta loading timestamp tracking"""
        with tempfile.NamedTemporaryFile(suffix='.db', delete=False) as tmp:
            tmp_path = tmp.name

        try:
            from init_database import DatabaseInitializer

            initializer = DatabaseInitializer(tmp_path)
            initializer.connect()
            initializer.create_schema()
            initializer.initialize_metadata()

            cursor = initializer.connection.cursor()

            # Test initial timestamp (should be 0)
            cursor.execute("SELECT value FROM metadata WHERE key = 'last_fetch_timestamp'")
            ts = cursor.fetchone()[0]
            assert ts == '0', f"Initial timestamp should be 0, got {ts}"

            # Update timestamp
            import time
            new_ts = int(time.time())
            cursor.execute("""
                UPDATE metadata
                SET value = ?, updated_at = ?
                WHERE key = 'last_fetch_timestamp'
            """, (str(new_ts), datetime.now()))
            initializer.connection.commit()

            # Verify update
            cursor.execute("SELECT value FROM metadata WHERE key = 'last_fetch_timestamp'")
            updated_ts = int(cursor.fetchone()[0])
            assert updated_ts == new_ts, "Timestamp update failed"

            initializer.close()

        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)

    def test_retention_calculation(self):
        """Test retention policy calculations"""
        from cleanup_retention import RetentionManager
        from datetime import timedelta

        # Create manager with test config
        manager = RetentionManager()

        # Test cutoff calculation
        cutoff = manager.calculate_cutoff_date()

        now = datetime.now()
        expected_cutoff = now - timedelta(days=manager.retention_days)

        # Allow 1 minute tolerance
        diff = abs((cutoff - expected_cutoff).total_seconds())
        assert diff < 60, f"Cutoff calculation error: {diff}s difference"

    def test_api_headers(self):
        """Test API authentication header generation"""
        config = get_config()
        headers = config.get_api_headers()

        assert 'Authorization' in headers, "Missing Authorization header"
        assert headers['Authorization'].startswith('Bearer '), "Invalid auth format"
        assert 'Content-Type' in headers, "Missing Content-Type header"

    def test_directory_structure(self):
        """Test required directory structure"""
        base_path = Path(__file__).parent.parent

        required_dirs = [
            base_path / 'config',
            base_path / 'scripts',
            base_path / 'data',
            base_path / 'logs',
            base_path / 'reports'
        ]

        for dir_path in required_dirs:
            if not dir_path.exists():
                # Create for local testing
                dir_path.mkdir(parents=True, exist_ok=True)
                print(f"   Created: {dir_path}")
            assert dir_path.exists(), f"Missing directory: {dir_path}"

    def test_script_permissions(self):
        """Test script file permissions"""
        scripts_dir = Path(__file__).parent

        scripts = [
            'init_database.py',
            'collect_dns_data.py',
            'cleanup_retention.py',
            'generate_report.py',
            'config_manager.py'
        ]

        for script in scripts:
            script_path = scripts_dir / script
            assert script_path.exists(), f"Missing script: {script}"

            # Check if readable
            assert os.access(script_path, os.R_OK), f"Script not readable: {script}"

    def print_summary(self):
        """Print test summary"""
        total = self.tests_passed + self.tests_failed

        print("\n" + "="*60)
        print("TEST SUMMARY")
        print("="*60)
        print(f"Total Tests: {total}")
        print(f"Passed: {self.tests_passed} ✅")
        print(f"Failed: {self.tests_failed} ❌")
        print(f"Success Rate: {(self.tests_passed/total*100):.1f}%")
        print("="*60)

        if self.tests_failed > 0:
            print("\nFailed Tests:")
            for name, passed, error in self.test_results:
                if not passed:
                    print(f"  ❌ {name}")
                    print(f"     {error}")

        print()

    def run_all_tests(self) -> int:
        """
        Run complete test suite

        Returns:
            Exit code (0 = all passed, 1 = failures)
        """
        print("\n" + "="*60)
        print("DNS PATTERN ANALYSIS - SYSTEM TEST SUITE")
        print("="*60)

        # Configuration tests
        self.test("Configuration Loading", self.test_config_loading)
        self.test("Configuration Validation", self.test_config_validation)
        self.test("API Headers Generation", self.test_api_headers)

        # Database tests
        self.test("Database Schema Creation", self.test_database_schema)
        self.test("Metadata Operations", self.test_metadata_operations)
        self.test("Chat Pattern Seeding", self.test_chat_pattern_seeding)
        self.test("Delta Loading Logic", self.test_delta_loading_logic)

        # Retention tests
        self.test("Retention Calculation", self.test_retention_calculation)

        # Infrastructure tests
        self.test("Directory Structure", self.test_directory_structure)
        self.test("Script Permissions", self.test_script_permissions)

        # Print summary
        self.print_summary()

        return 0 if self.tests_failed == 0 else 1


def main():
    """Entry point"""
    tester = SystemTester()
    return tester.run_all_tests()


if __name__ == "__main__":
    sys.exit(main())
