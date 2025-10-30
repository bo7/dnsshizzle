#!/usr/bin/env python3
"""
DNS Data Collection Script - ControlD API Integration
Fetches DNS query logs with delta loading and pattern analysis
"""

import csv
import io
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
import requests
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config, ConfigurationError


class DNSDataCollector:
    """Collect and process DNS query logs from ControlD API"""

    def __init__(self):
        self.config = get_config()
        self.db_path = self.config.get('database.path')
        self.connection: Optional[sqlite3.Connection] = None
        self.session = requests.Session()
        self._setup_session()

    def _setup_session(self):
        """Configure HTTP session with authentication"""
        headers = self.config.get_api_headers()
        self.session.headers.update(headers)

        timeout = self.config.get('api.timeout', 30)
        self.session.timeout = timeout

    def connect_db(self):
        """Connect to SQLite database"""
        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA busy_timeout = 5000")
        return self.connection

    def close_db(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()

    def get_last_fetch_timestamp(self) -> int:
        """
        Retrieve last successful fetch timestamp from dns_queries table
        Uses max(timestamp) to get the most recent query timestamp

        Returns:
            Unix timestamp of last fetch (0 if never fetched)
        """
        cursor = self.connection.cursor()

        # Get max timestamp from dns_queries table
        cursor.execute("""
            SELECT MAX(timestamp) FROM dns_queries
        """)
        result = cursor.fetchone()

        if result and result[0]:
            # Convert datetime string to Unix timestamp
            max_dt = datetime.fromisoformat(str(result[0]).replace('+00:00', ''))
            return int(max_dt.timestamp())

        return 0

    def update_last_fetch_timestamp(self, timestamp: int):
        """
        Update last fetch timestamp in metadata

        Args:
            timestamp: Unix timestamp to store
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO metadata (key, value, updated_at)
            VALUES ('last_fetch_timestamp', ?, ?)
        """, (str(timestamp), datetime.now()))
        self.connection.commit()

    def fetch_dns_logs(self, start_ts: int, end_ts: int, device_id: Optional[str] = None) -> str:
        """
        Fetch DNS logs from ControlD API in CSV format

        Args:
            start_ts: Starting unix timestamp
            end_ts: Ending unix timestamp
            device_id: Optional device ID filter

        Returns:
            CSV data as string

        Raises:
            requests.RequestException: On API failure
        """
        api_url = self.config.get_api_url()
        endpoint = f"{api_url}/queries/historical/csv"

        params = {
            'startTs': start_ts,
            'endTs': end_ts
        }

        if device_id:
            params['deviceId'] = device_id

        retry_attempts = self.config.get('api.retry_attempts', 3)
        retry_backoff = self.config.get('api.retry_backoff', 2)

        for attempt in range(retry_attempts):
            try:
                print(f"📡 Fetching logs: {datetime.fromtimestamp(start_ts)} to {datetime.fromtimestamp(end_ts)}")
                response = self.session.get(endpoint, params=params, timeout=30)
                response.raise_for_status()

                csv_data = response.text
                print(f"✅ Received {len(csv_data)} bytes of CSV data")
                return csv_data

            except requests.RequestException as e:
                print(f"⚠️  Attempt {attempt + 1}/{retry_attempts} failed: {e}")

                if attempt < retry_attempts - 1:
                    sleep_time = retry_backoff ** attempt
                    print(f"   Retrying in {sleep_time}s...")
                    time.sleep(sleep_time)
                else:
                    raise

    def parse_csv_logs(self, csv_data: str) -> List[Dict]:
        """
        Parse CSV data into structured records

        Args:
            csv_data: CSV formatted string from API

        Returns:
            List of dictionaries with query data
        """
        records = []
        csv_reader = csv.DictReader(io.StringIO(csv_data))

        for row in csv_reader:
            # Parse ISO 8601 timestamp format (e.g., "2025-10-29T13:52:54Z")
            timestamp_str = row.get('timestamp', '')
            if timestamp_str:
                timestamp = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            else:
                timestamp = datetime.now()

            record = {
                'query_id': f"{timestamp_str}_{row.get('deviceId', '')}_{row.get('question', '')}",
                'timestamp': timestamp,
                'device_id': row.get('deviceId', ''),
                'domain': row.get('question', ''),
                'query_type': row.get('rrType', ''),
                'response_status': row.get('statusCode', ''),
                'blocked': row.get('action', '') == '0',  # action=0 means blocked, 1 means allowed
                'category': row.get('questionCategory', ''),
                'protocol': row.get('protocol', ''),
                'client_ip': row.get('sourceIp', ''),
                'asn': int(row.get('sourceASN', 0)) if row.get('sourceASN') else None,
                'isp': row.get('sourceISP', ''),
                'country': row.get('sourceCountryCode', ''),
                'city': row.get('sourceCity', '')
            }
            records.append(record)

        print(f"📊 Parsed {len(records)} DNS query records from CSV")
        return records

    def insert_records(self, records: List[Dict]) -> Tuple[int, int]:
        """
        Insert only new records that don't exist in database (INSERT OR IGNORE)

        Args:
            records: List of query records

        Returns:
            Tuple of (inserted_count, skipped_count)
        """
        cursor = self.connection.cursor()
        inserted = 0
        skipped = 0

        for record in records:
            cursor.execute("""
                INSERT OR IGNORE INTO dns_queries (
                    query_id, timestamp, device_id, domain, query_type,
                    response_status, blocked, category, protocol, client_ip,
                    asn, isp, country, city
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record['query_id'],
                record['timestamp'],
                record['device_id'],
                record['domain'],
                record['query_type'],
                record['response_status'],
                record['blocked'],
                record['category'],
                record['protocol'],
                record['client_ip'],
                record['asn'],
                record['isp'],
                record['country'],
                record['city']
            ))

            if cursor.rowcount > 0:
                inserted += 1
            else:
                skipped += 1

        self.connection.commit()
        print(f"💾 Inserted {inserted} new records, {skipped} already in DB (skipped)")
        return inserted, skipped

    def analyze_chat_patterns(self):
        """
        Analyze DNS queries to detect chat tool usage patterns
        Updates chat_patterns table with findings
        """
        cursor = self.connection.cursor()

        # Update existing known patterns with latest stats
        cursor.execute("""
            INSERT OR REPLACE INTO chat_patterns (
                domain, tool_name, tool_category, first_seen, last_seen,
                query_count, device_count, detection_confidence, updated_at
            )
            SELECT
                cp.domain,
                cp.tool_name,
                cp.tool_category,
                COALESCE(cp.first_seen, MIN(q.timestamp)),
                MAX(q.timestamp),
                COUNT(DISTINCT q.id),
                COUNT(DISTINCT q.device_id),
                cp.detection_confidence,
                ?
            FROM chat_patterns cp
            LEFT JOIN dns_queries q ON (
                q.domain = cp.domain OR q.domain LIKE '%' || cp.domain
            )
            WHERE cp.tool_category = 'known'
            GROUP BY cp.domain, cp.tool_name, cp.tool_category, cp.detection_confidence
        """, (datetime.now(),))

        # Detect unknown chat domains using heuristics
        unknown_keywords = self.config.get('analysis.unknown_keywords', [])
        min_occurrences = self.config.get('analysis.min_occurrences_unknown', 5)

        # Infrastructure exclusion patterns (Apple, Firebase, CDN, media sites)
        exclusion_patterns = [
            '%.aaplimg.com',
            '%.apple.com',
            '%.googleapis.com',
            '%.ard.de',
            '%.zdf.de',
            '%firebase%',
            'ocsp%',
            'time.%',
            '%cdn%',
            'configuration.%',
            'image.%',
            'static.%',
            'media.%',
        ]

        if unknown_keywords:
            # Build keyword conditions for subdomain-level matching
            keyword_conditions = ' OR '.join([
                f"(domain LIKE '%.{kw}.%' OR domain LIKE '{kw}.%')"
                for kw in unknown_keywords
            ])

            # Build exclusion conditions
            exclusion_conditions = ' AND '.join([
                f"domain NOT LIKE '{pattern}'"
                for pattern in exclusion_patterns
            ])

            cursor.execute(f"""
                INSERT OR IGNORE INTO chat_patterns (
                    domain, tool_name, tool_category, first_seen, last_seen,
                    query_count, device_count, detection_confidence, updated_at
                )
                SELECT
                    domain,
                    'Unknown Chat Tool',
                    'unknown',
                    MIN(timestamp),
                    MAX(timestamp),
                    COUNT(*),
                    COUNT(DISTINCT device_id),
                    0.5,
                    ?
                FROM dns_queries
                WHERE ({keyword_conditions})
                  AND {exclusion_conditions}
                  AND domain NOT IN (
                      SELECT domain FROM chat_patterns WHERE tool_category = 'known'
                      UNION
                      SELECT q2.domain FROM dns_queries q2
                      JOIN chat_patterns cp ON (
                          q2.domain = cp.domain
                          OR q2.domain LIKE '%' || cp.domain
                          OR cp.domain LIKE '%' || q2.domain
                      )
                      WHERE cp.tool_category = 'known'
                  )
                GROUP BY domain
                HAVING COUNT(*) >= ?
            """, (datetime.now(), min_occurrences))

        self.connection.commit()
        print("🔍 Chat pattern analysis complete")

    def collect(self):
        """
        Main collection workflow - simple delta load
        Fetches last 24 hours from API and inserts only new rows
        """
        print("\n" + "="*60)
        print("DNS DATA COLLECTION - ControlD API")
        print("="*60 + "\n")

        try:
            # Connect to database
            self.connect_db()

            current_time = int(time.time())

            # Always fetch last 24 hours
            lookback_hours = 24
            start_ts = current_time - (lookback_hours * 60 * 60)
            end_ts = current_time

            print(f"ℹ️  Fetching last {lookback_hours} hours from API")

            # Fetch data from API
            csv_data = self.fetch_dns_logs(start_ts, end_ts)

            if not csv_data or len(csv_data.strip()) == 0:
                print("ℹ️  No data available from API")
                return 0

            # Parse CSV data
            records = self.parse_csv_logs(csv_data)

            if not records:
                print("ℹ️  No records parsed from CSV")
                return 0

            # Insert only new records (INSERT OR IGNORE based on query_id)
            inserted, skipped = self.insert_records(records)

            # Update chat patterns
            if inserted > 0:
                self.analyze_chat_patterns()

            print(f"\n✅ Collection complete: {inserted} new, {skipped} already in DB")
            print("="*60 + "\n")
            return 0

        except ConfigurationError as e:
            print(f"\n❌ Configuration Error: {e}")
            return 1

        except requests.RequestException as e:
            print(f"\n❌ API Error: {e}")
            return 1

        except Exception as e:
            print(f"\n❌ Unexpected Error: {e}")
            import traceback
            traceback.print_exc()
            return 1

        finally:
            self.close_db()


def main():
    """Entry point"""
    collector = DNSDataCollector()
    return collector.collect()


if __name__ == "__main__":
    sys.exit(main())
