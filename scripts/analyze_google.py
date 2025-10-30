#!/usr/bin/env python3
"""
Google Services DNS Analysis Script
Analyzes DNS query patterns specific to Google ecosystem services
"""

import sqlite3
import sys
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


class GoogleAnalyzer:
    """Analyze DNS patterns for Google services"""

    # Google service domain patterns
    GOOGLE_SERVICES = {
        'Gmail': ['mail.google.com', 'inbox.google.com'],
        'Google Meet': ['meet.google.com'],
        'Google Chat': ['chat.google.com'],
        'Google Drive': ['drive.google.com', 'docs.google.com'],
        'Google Photos': ['photos.google.com'],
        'YouTube': ['youtube.com', '.googlevideo.com', '.ytimg.com'],
        'Background Sync': ['clients1.google.com', 'clients2.google.com', 'clients3.google.com',
                           'clients4.google.com', 'clients5.google.com', 'clients6.google.com'],
        'Firebase': ['firebase', 'fcm.googleapis.com', 'firebaseio.com'],
        'Google Analytics': ['google-analytics.com', 'ssl.google-analytics.com'],
        'Google APIs': ['.googleapis.com'],
    }

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.connection = None

    def connect(self):
        """Connect to database"""
        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row
        return self.connection

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()

    def get_service_stats(self, days: int = 7) -> List[Dict]:
        """
        Get statistics for each Google service

        Args:
            days: Number of days to analyze

        Returns:
            List of service statistics
        """
        cursor = self.connection.cursor()
        cutoff_date = datetime.now() - timedelta(days=days)

        results = []

        for service_name, patterns in self.GOOGLE_SERVICES.items():
            # Build WHERE clause for this service
            conditions = []
            for pattern in patterns:
                if pattern.startswith('.'):
                    conditions.append(f"domain LIKE '%{pattern}'")
                else:
                    conditions.append(f"domain LIKE '%{pattern}%'")

            where_clause = ' OR '.join(conditions)

            query = f"""
                SELECT
                    '{service_name}' as service,
                    COUNT(*) as query_count,
                    COUNT(DISTINCT device_id) as device_count,
                    COUNT(DISTINCT DATE(timestamp)) as active_days,
                    MIN(timestamp) as first_seen,
                    MAX(timestamp) as last_seen
                FROM dns_queries
                WHERE ({where_clause})
                  AND timestamp >= ?
            """

            cursor.execute(query, (cutoff_date,))
            row = cursor.fetchone()

            if row and row['query_count'] > 0:
                results.append({
                    'service': row['service'],
                    'query_count': row['query_count'],
                    'device_count': row['device_count'],
                    'active_days': row['active_days'],
                    'first_seen': row['first_seen'],
                    'last_seen': row['last_seen'],
                })

        return sorted(results, key=lambda x: x['query_count'], reverse=True)

    def detect_meet_sessions(self, days: int = 7) -> List[Dict]:
        """
        Detect Google Meet video call sessions

        Args:
            days: Number of days to analyze

        Returns:
            List of detected Meet sessions
        """
        cursor = self.connection.cursor()
        cutoff_date = datetime.now() - timedelta(days=days)

        query = """
            WITH meet_queries AS (
                SELECT
                    timestamp,
                    device_id,
                    LAG(timestamp) OVER (PARTITION BY device_id ORDER BY timestamp) as prev_timestamp,
                    (julianday(timestamp) - julianday(LAG(timestamp) OVER (PARTITION BY device_id ORDER BY timestamp))) * 86400 as seconds_since_prev
                FROM dns_queries
                WHERE (domain LIKE '%meet.google.com%' OR domain LIKE '%.googlevideo.com%')
                  AND timestamp >= ?
            )
            SELECT
                device_id,
                DATE(timestamp) as date,
                COUNT(*) as queries_per_session,
                MIN(timestamp) as session_start,
                MAX(timestamp) as session_end,
                CAST((julianday(MAX(timestamp)) - julianday(MIN(timestamp))) * 1440 as INTEGER) as duration_minutes,
                CASE
                    WHEN AVG(seconds_since_prev) < 30 THEN 'Active Video Call'
                    WHEN AVG(seconds_since_prev) < 120 THEN 'Active Meeting'
                    ELSE 'Meeting Page Open'
                END as activity_type
            FROM meet_queries
            WHERE seconds_since_prev IS NOT NULL AND seconds_since_prev < 600
            GROUP BY device_id, DATE(timestamp)
            HAVING COUNT(*) > 10
            ORDER BY session_start DESC
        """

        cursor.execute(query, (cutoff_date,))

        sessions = []
        for row in cursor.fetchall():
            sessions.append({
                'device_id': row['device_id'],
                'date': row['date'],
                'queries': row['queries_per_session'],
                'start': row['session_start'],
                'end': row['session_end'],
                'duration_minutes': row['duration_minutes'],
                'activity_type': row['activity_type'],
            })

        return sessions

    def analyze_youtube_usage(self, days: int = 7) -> List[Dict]:
        """
        Analyze YouTube viewing patterns

        Args:
            days: Number of days to analyze

        Returns:
            List of YouTube usage patterns by hour
        """
        cursor = self.connection.cursor()
        cutoff_date = datetime.now() - timedelta(days=days)

        query = """
            SELECT
                DATE(timestamp) as date,
                CAST(strftime('%H', timestamp) as INTEGER) as hour,
                COUNT(*) as queries,
                COUNT(DISTINCT CASE WHEN domain LIKE '%.googlevideo.com%' THEN timestamp END) as video_streams,
                ROUND(
                    COUNT(DISTINCT CASE WHEN domain LIKE '%.googlevideo.com%' THEN timestamp END) * 100.0 / COUNT(*),
                    1
                ) as stream_percentage
            FROM dns_queries
            WHERE (domain LIKE '%youtube.com%' OR domain LIKE '%.googlevideo.com%')
              AND timestamp >= ?
            GROUP BY DATE(timestamp), CAST(strftime('%H', timestamp) as INTEGER)
            ORDER BY date DESC, hour ASC
        """

        cursor.execute(query, (cutoff_date,))

        patterns = []
        for row in cursor.fetchall():
            patterns.append({
                'date': row['date'],
                'hour': row['hour'],
                'queries': row['queries'],
                'video_streams': row['video_streams'],
                'stream_percentage': row['stream_percentage'],
            })

        return patterns

    def analyze_background_activity(self, days: int = 7) -> List[Dict]:
        """
        Analyze Google background sync and overhead

        Args:
            days: Number of days to analyze

        Returns:
            List of background activity statistics by date
        """
        cursor = self.connection.cursor()
        cutoff_date = datetime.now() - timedelta(days=days)

        query = """
            WITH google_activity AS (
                SELECT
                    timestamp,
                    CASE
                        WHEN domain LIKE 'clients%.google.com'
                          OR domain LIKE '%analytics%'
                          OR domain LIKE '%firebase%'
                          OR domain LIKE '%update.googleapis.com%'
                        THEN 'background'
                        ELSE 'user_initiated'
                    END as activity_type
                FROM dns_queries
                WHERE (domain LIKE '%.google.com%' OR domain LIKE '%.googleapis.com%')
                  AND timestamp >= ?
            )
            SELECT
                DATE(timestamp) as date,
                activity_type,
                COUNT(*) as query_count,
                ROUND(COUNT(*) * 100.0 / SUM(COUNT(*)) OVER (PARTITION BY DATE(timestamp)), 1) as percentage
            FROM google_activity
            GROUP BY DATE(timestamp), activity_type
            ORDER BY date DESC, activity_type
        """

        cursor.execute(query, (cutoff_date,))

        activity = []
        for row in cursor.fetchall():
            activity.append({
                'date': row['date'],
                'type': row['activity_type'],
                'queries': row['query_count'],
                'percentage': row['percentage'],
            })

        return activity

    def generate_report(self, days: int = 7):
        """Generate comprehensive Google services report"""
        print(f"\n{'='*70}")
        print(f"GOOGLE SERVICES DNS ANALYSIS REPORT")
        print(f"Analysis Period: Last {days} days")
        print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*70}\n")

        # Service Statistics
        print("=" * 70)
        print("GOOGLE SERVICES USAGE STATISTICS")
        print("=" * 70)

        stats = self.get_service_stats(days)

        if stats:
            print(f"\n{'Service':<25} {'Queries':<12} {'Devices':<10} {'Active Days'}")
            print("-" * 70)
            for stat in stats:
                print(f"{stat['service']:<25} {stat['query_count']:<12} {stat['device_count']:<10} {stat['active_days']}")
        else:
            print("\nNo Google service activity detected in the specified period.")

        # Google Meet Sessions
        print(f"\n{'='*70}")
        print("GOOGLE MEET VIDEO CALL SESSIONS")
        print("=" * 70)

        sessions = self.detect_meet_sessions(days)

        if sessions:
            print(f"\nDetected {len(sessions)} Google Meet sessions:\n")
            print(f"{'Date':<12} {'Device':<15} {'Duration':<10} {'Activity Type'}")
            print("-" * 70)
            for session in sessions[:10]:  # Show last 10 sessions
                device_short = session['device_id'][:13] if len(session['device_id']) > 13 else session['device_id']
                duration = f"{session['duration_minutes']} min"
                print(f"{session['date']:<12} {device_short:<15} {duration:<10} {session['activity_type']}")
        else:
            print("\nNo Google Meet sessions detected in the specified period.")

        # YouTube Usage
        print(f"\n{'='*70}")
        print("YOUTUBE VIEWING PATTERNS (Peak Hours)")
        print("=" * 70)

        youtube = self.analyze_youtube_usage(days)

        if youtube:
            # Group by hour and sum queries
            hourly_totals = {}
            for pattern in youtube:
                hour = pattern['hour']
                if hour not in hourly_totals:
                    hourly_totals[hour] = {'queries': 0, 'streams': 0}
                hourly_totals[hour]['queries'] += pattern['queries']
                hourly_totals[hour]['streams'] += pattern['video_streams']

            # Get top 10 hours
            top_hours = sorted(hourly_totals.items(), key=lambda x: x[1]['queries'], reverse=True)[:10]

            print(f"\n{'Hour':<8} {'Total Queries':<15} {'Video Streams'}")
            print("-" * 70)
            for hour, data in top_hours:
                print(f"{hour:02d}:00    {data['queries']:<15} {data['streams']}")
        else:
            print("\nNo YouTube activity detected in the specified period.")

        # Background Activity
        print(f"\n{'='*70}")
        print("BACKGROUND ACTIVITY ANALYSIS")
        print("=" * 70)

        background = self.analyze_background_activity(days)

        if background:
            # Aggregate by type
            totals = {'background': 0, 'user_initiated': 0}
            for activity in background:
                totals[activity['type']] += activity['queries']

            total_queries = sum(totals.values())

            print(f"\nTotal Google Queries: {total_queries}")
            print(f"User-Initiated: {totals['user_initiated']} ({totals['user_initiated']*100.0/total_queries:.1f}%)")
            print(f"Background/Overhead: {totals['background']} ({totals['background']*100.0/total_queries:.1f}%)")
            print(f"\nOverhead Ratio: {totals['background']*100.0/total_queries:.1f}%")

            # Daily breakdown
            print(f"\n{'Date':<12} {'Type':<18} {'Queries':<12} {'Percentage'}")
            print("-" * 70)
            for activity in background[:20]:  # Show last 10 days
                print(f"{activity['date']:<12} {activity['type']:<18} {activity['queries']:<12} {activity['percentage']}%")
        else:
            print("\nNo background activity data available.")

        print(f"\n{'='*70}")
        print("END OF REPORT")
        print(f"{'='*70}\n")


def main():
    """Main execution"""
    # Get database path from config
    config = get_config()
    db_path = config.get('database.path')

    # Allow custom days parameter
    days = 7
    if len(sys.argv) > 1:
        try:
            days = int(sys.argv[1])
        except ValueError:
            print(f"Invalid days parameter: {sys.argv[1]}")
            print("Usage: python analyze_google.py [days]")
            return 1

    analyzer = GoogleAnalyzer(db_path)

    try:
        analyzer.connect()
        analyzer.generate_report(days)
        return 0
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        traceback.print_exc()
        return 1
    finally:
        analyzer.close()


if __name__ == "__main__":
    sys.exit(main())
