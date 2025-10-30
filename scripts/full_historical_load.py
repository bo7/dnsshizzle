#!/usr/bin/env python3
"""
Full Historical Load Script
Loads the maximum 3 days of DNS query history from ControlD
"""

import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from collect_dns_data import DNSDataCollector


def main():
    """Perform full historical load"""

    print("\n" + "=" * 70)
    print("FULL HISTORICAL DATA LOAD - 3 DAYS")
    print("=" * 70)

    # Calculate time window (3 days = maximum allowed by ControlD)
    end_ts = int(time.time())
    start_ts = end_ts - (3 * 24 * 60 * 60)  # 3 days in seconds

    start_date = datetime.fromtimestamp(start_ts)
    end_date = datetime.fromtimestamp(end_ts)

    print(f"\n📅 Loading historical data:")
    print(f"   Start: {start_date}")
    print(f"   End:   {end_date}")
    print(f"   Duration: 3 days (72 hours)")
    print(f"\n⚠️  Note: This will load ALL DNS queries from the last 3 days")
    print(f"   This may take several minutes depending on query volume.\n")

    try:
        collector = DNSDataCollector()
        collector.connect_db()

        print("📡 Fetching historical logs from ControlD...")

        # Fetch logs
        csv_data = collector.fetch_dns_logs(start_ts, end_ts)

        if not csv_data or len(csv_data) < 100:
            print("⚠️  No data received or empty response")
            return 1

        print(f"✅ Received {len(csv_data)} bytes of CSV data")

        # Parse CSV
        records = collector.parse_csv_logs(csv_data)

        if not records:
            print("ℹ️  No records parsed from CSV")
            return 0

        print(f"📊 Parsed {len(records)} DNS query records")

        # Insert records
        new_count, duplicate_count = collector.insert_records(records)

        print(f"💾 Inserted {new_count} new records, {duplicate_count} duplicates skipped")

        # Analyze chat patterns
        collector.analyze_chat_patterns()
        print("🔍 Chat pattern analysis complete")

        # Update metadata with new timestamp
        collector.update_last_fetch_timestamp(end_ts)

        print(f"\n✅ Full historical load complete!")
        print(f"   Total new records: {new_count}")
        print(f"   Date range: {start_date.date()} to {end_date.date()}")
        print("=" * 70)

        return 0

    except Exception as e:
        print(f"\n❌ Error during historical load: {e}")
        import traceback
        traceback.print_exc()
        return 1

    finally:
        if collector.connection:
            collector.connection.close()


if __name__ == "__main__":
    sys.exit(main())
