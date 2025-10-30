#!/usr/bin/env python3
"""
Chat Session Duration Analysis
Detects active chat sessions by analyzing MQTT patterns and connection timestamps
"""

import sys
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


class ChatSessionAnalyzer:
    """Analyze chat session duration based on DNS patterns"""

    # Indicators for active chat sessions
    ACTIVE_CHAT_INDICATORS = {
        'mqtt.c10r.facebook.com': 'Persistent Messenger chat connection',
        'mqtt-mini.facebook.com': 'Messenger mobile chat connection',
        'edge-mqtt.facebook.com': 'Messenger edge chat connection',
        'chat.cdn.whatsapp.net': 'WhatsApp active chat',
        'g.whatsapp.net': 'WhatsApp gateway (active messaging)',
        'chat.signal.org': 'Signal active chat',
        'chat-e2ee-ig.facebook.com': 'Instagram E2EE chat opened',
        'z-p42-chat-e2ee-ig.facebook.com': 'Instagram E2EE specific conversation',
        'graph.instagram.com': 'Instagram API (when with chat domains)',
    }

    # Session grouping timeout (minutes)
    # If queries are more than X minutes apart, consider them separate sessions
    SESSION_TIMEOUT = 5

    # Active session threshold (minutes)
    # Sessions with last activity within this time are considered "active"
    ACTIVE_THRESHOLD = 10

    def __init__(self, db_path: str = None):
        """Initialize analyzer with database connection"""
        if db_path is None:
            config = get_config()
            db_path = config.get('database.path')

        self.db_path = db_path
        self.connection = None

    def connect(self):
        """Connect to database"""
        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()

    def analyze_sessions(self, hours: int = 168) -> Dict:
        """
        Analyze chat sessions for the last N hours

        Returns:
            Dictionary with session information and statistics
        """
        cursor = self.connection.cursor()

        # Get time window
        cutoff = datetime.now() - timedelta(hours=hours)

        # Query chat indicator domains
        patterns = list(self.ACTIVE_CHAT_INDICATORS.keys())
        placeholders = ','.join(['?' for _ in patterns])

        cursor.execute(f"""
            SELECT domain, timestamp, device_id, client_ip
            FROM dns_queries
            WHERE domain IN ({placeholders})
            AND timestamp >= ?
            AND device_id != '9s57ficdy7'
            ORDER BY timestamp
        """, (*patterns, cutoff))

        queries = cursor.fetchall()

        # Group queries into sessions
        sessions = self._group_into_sessions(queries)

        # Analyze session patterns
        session_stats = self._analyze_session_statistics(sessions)

        # Detect concurrent chat platforms
        concurrent_usage = self._detect_concurrent_usage(sessions)

        return {
            'sessions': sessions,
            'statistics': session_stats,
            'concurrent_usage': concurrent_usage,
            'total_sessions': len(sessions),
            'time_window_hours': hours
        }

    def _group_into_sessions(self, queries: List) -> List[Dict]:
        """
        Group queries into chat sessions based on timing and domain patterns

        A session is defined as:
        - Consecutive queries to chat domains
        - Within SESSION_TIMEOUT minutes of each other
        - From the same device (optional)
        """
        sessions = []
        current_session = None

        for query in queries:
            timestamp = datetime.fromisoformat(query['timestamp'].replace('+00:00', ''))
            domain = query['domain']
            device_id = query['device_id']

            # Determine platform
            platform = self._identify_platform(domain)

            if current_session is None:
                # Start new session
                current_session = {
                    'start_time': timestamp,
                    'end_time': timestamp,
                    'platform': platform,
                    'device_id': device_id,
                    'domains': defaultdict(int),
                    'queries': []
                }
                current_session['domains'][domain] += 1
                current_session['queries'].append(dict(query))

            else:
                time_diff = (timestamp - current_session['end_time']).total_seconds() / 60

                # Check if this belongs to current session
                if (time_diff <= self.SESSION_TIMEOUT and
                    platform == current_session['platform'] and
                    device_id == current_session['device_id']):

                    # Extend current session
                    current_session['end_time'] = timestamp
                    current_session['domains'][domain] += 1
                    current_session['queries'].append(dict(query))

                else:
                    # Close current session and start new one
                    self._finalize_session(current_session)
                    sessions.append(current_session)

                    current_session = {
                        'start_time': timestamp,
                        'end_time': timestamp,
                        'platform': platform,
                        'device_id': device_id,
                        'domains': defaultdict(int),
                        'queries': []
                    }
                    current_session['domains'][domain] += 1
                    current_session['queries'].append(dict(query))

        # Don't forget the last session
        if current_session:
            self._finalize_session(current_session)
            sessions.append(current_session)

        return sessions

    def _finalize_session(self, session: Dict):
        """Calculate final session metrics"""
        duration_seconds = (session['end_time'] - session['start_time']).total_seconds()

        session['duration_minutes'] = duration_seconds / 60
        session['duration_formatted'] = self._format_duration(duration_seconds)
        session['query_count'] = len(session['queries'])
        session['unique_domains'] = len(session['domains'])

        # Convert defaultdict to regular dict for JSON serialization
        session['domains'] = dict(session['domains'])

        # Determine session type based on domains
        session['session_type'] = self._determine_session_type(session['domains'])

        # Determine if session is active or closed
        session['state'] = self._determine_session_state(session['end_time'])

        # Evidence summary
        session['evidence'] = self._generate_evidence(session)

    def _identify_platform(self, domain: str) -> str:
        """Identify chat platform from domain"""
        domain_lower = domain.lower()

        if 'whatsapp' in domain_lower:
            return 'WhatsApp'
        elif 'signal' in domain_lower:
            return 'Signal'
        elif 'instagram' in domain_lower:
            return 'Instagram'
        elif 'messenger' in domain_lower or 'mqtt' in domain_lower or 'facebook' in domain_lower:
            return 'Messenger'
        else:
            return 'Unknown'

    def _determine_session_type(self, domains: Dict) -> str:
        """Determine type of chat session based on domain patterns"""
        domain_list = list(domains.keys())

        # Check for specific patterns
        has_mqtt = any('mqtt' in d for d in domain_list)
        has_e2ee = any('e2ee' in d for d in domain_list)
        has_chat_cdn = any('chat.cdn' in d for d in domain_list)
        has_graph = any('graph' in d for d in domain_list)

        if has_mqtt and has_e2ee:
            return 'E2EE Chat (End-to-End Encrypted)'
        elif has_mqtt:
            return 'Active Chat (MQTT Connection)'
        elif has_e2ee:
            return 'E2EE Chat Thread'
        elif has_chat_cdn:
            return 'Active Messaging'
        elif has_graph:
            return 'API Chat Session'
        else:
            return 'Chat Activity'

    def _generate_evidence(self, session: Dict) -> List[Dict]:
        """Generate evidence list for session"""
        evidence = []

        for domain, count in session['domains'].items():
            indicator_desc = self.ACTIVE_CHAT_INDICATORS.get(domain, 'Chat activity')

            evidence.append({
                'domain': domain,
                'count': count,
                'meaning': indicator_desc
            })

        return evidence

    def _determine_session_state(self, end_time: datetime) -> str:
        """
        Determine if session is active or closed

        Active: Last activity within ACTIVE_THRESHOLD minutes
        Closed: Last activity more than ACTIVE_THRESHOLD minutes ago
        """
        time_since_last = (datetime.now() - end_time).total_seconds() / 60

        if time_since_last < self.ACTIVE_THRESHOLD:
            return 'active'
        else:
            return 'closed'

    def _format_duration(self, seconds: float) -> str:
        """Format duration in human-readable format"""
        if seconds < 60:
            return f"{int(seconds)} seconds"
        elif seconds < 3600:
            minutes = int(seconds / 60)
            secs = int(seconds % 60)
            if secs > 0:
                return f"{minutes} min {secs} sec"
            return f"{minutes} min"
        else:
            hours = int(seconds / 3600)
            minutes = int((seconds % 3600) / 60)
            if minutes > 0:
                return f"{hours} hr {minutes} min"
            return f"{hours} hr"

    def _analyze_session_statistics(self, sessions: List[Dict]) -> Dict:
        """Calculate statistics across all sessions"""
        if not sessions:
            return {
                'total_sessions': 0,
                'active_sessions': 0,
                'closed_sessions': 0,
                'total_chat_time': 0,
                'total_chat_time_formatted': '0 min',
                'average_session_length': 0,
                'longest_session': None,
                'by_platform': {}
            }

        total_duration = sum(s['duration_minutes'] for s in sessions)
        avg_duration = total_duration / len(sessions)

        # Count active vs closed sessions
        active_count = sum(1 for s in sessions if s['state'] == 'active')
        closed_count = sum(1 for s in sessions if s['state'] == 'closed')

        # Find longest session
        longest = max(sessions, key=lambda s: s['duration_minutes'])

        # Group by platform
        by_platform = defaultdict(lambda: {'count': 0, 'total_duration': 0, 'sessions': []})

        for session in sessions:
            platform = session['platform']
            by_platform[platform]['count'] += 1
            by_platform[platform]['total_duration'] += session['duration_minutes']
            by_platform[platform]['sessions'].append({
                'start': session['start_time'].strftime('%Y-%m-%d %H:%M:%S'),
                'duration': session['duration_formatted'],
                'type': session['session_type']
            })

        # Format platform stats
        platform_stats = {}
        for platform, data in by_platform.items():
            platform_stats[platform] = {
                'session_count': data['count'],
                'total_duration_minutes': round(data['total_duration'], 1),
                'total_duration_formatted': self._format_duration(data['total_duration'] * 60),
                'average_duration_minutes': round(data['total_duration'] / data['count'], 1),
                'sessions': data['sessions']
            }

        return {
            'total_sessions': len(sessions),
            'active_sessions': active_count,
            'closed_sessions': closed_count,
            'total_chat_time_minutes': round(total_duration, 1),
            'total_chat_time_formatted': self._format_duration(total_duration * 60),
            'average_session_length_minutes': round(avg_duration, 1),
            'average_session_length_formatted': self._format_duration(avg_duration * 60),
            'longest_session': {
                'platform': longest['platform'],
                'duration': longest['duration_formatted'],
                'duration_minutes': round(longest['duration_minutes'], 1),
                'start': longest['start_time'].strftime('%Y-%m-%d %H:%M:%S'),
                'end': longest['end_time'].strftime('%Y-%m-%d %H:%M:%S'),
                'type': longest['session_type'],
                'state': longest['state']
            },
            'by_platform': platform_stats
        }

    def _detect_concurrent_usage(self, sessions: List[Dict]) -> List[Dict]:
        """Detect when multiple chat platforms were used simultaneously"""
        concurrent = []

        for i, session1 in enumerate(sessions):
            for session2 in sessions[i+1:]:
                # Check if sessions overlap
                if session1['platform'] != session2['platform']:
                    overlap = self._calculate_overlap(
                        session1['start_time'], session1['end_time'],
                        session2['start_time'], session2['end_time']
                    )

                    if overlap > 0:
                        concurrent.append({
                            'platforms': [session1['platform'], session2['platform']],
                            'overlap_minutes': round(overlap / 60, 1),
                            'overlap_formatted': self._format_duration(overlap),
                            'session1_start': session1['start_time'].strftime('%Y-%m-%d %H:%M:%S'),
                            'session2_start': session2['start_time'].strftime('%Y-%m-%d %H:%M:%S')
                        })

        return concurrent

    def _calculate_overlap(self, start1, end1, start2, end2) -> float:
        """Calculate overlap between two time periods in seconds"""
        latest_start = max(start1, start2)
        earliest_end = min(end1, end2)

        overlap = (earliest_end - latest_start).total_seconds()
        return max(0, overlap)

    def print_report(self, analysis: Dict):
        """Print formatted session analysis report"""
        print("\n" + "=" * 80)
        print("CHAT SESSION DURATION ANALYSIS")
        print("=" * 80)

        stats = analysis['statistics']

        print(f"\n📊 Analysis Period: Last {analysis['time_window_hours']} hours")
        print(f"📈 Total Sessions Detected: {analysis['total_sessions']}")
        print(f"🟢 Active Sessions: {stats['active_sessions']}")
        print(f"⚪ Closed Sessions: {stats['closed_sessions']}")
        print(f"⏱️  Total Chat Time: {stats['total_chat_time_formatted']}")
        print(f"📊 Average Session Length: {stats['average_session_length_formatted']}")

        # Longest session
        if stats['longest_session']:
            longest = stats['longest_session']
            print(f"\n🏆 Longest Chat Session:")
            print(f"   Platform: {longest['platform']}")
            print(f"   Duration: {longest['duration']} ({longest['duration_minutes']} minutes)")
            print(f"   Type: {longest['type']}")
            print(f"   Time: {longest['start']} → {longest['end']}")

        # By platform
        print("\n" + "-" * 80)
        print("SESSIONS BY PLATFORM")
        print("-" * 80)

        for platform, data in stats['by_platform'].items():
            print(f"\n{platform}:")
            print(f"  Sessions: {data['session_count']}")
            print(f"  Total Time: {data['total_duration_formatted']} ({data['total_duration_minutes']} min)")
            print(f"  Average Duration: {data['average_duration_minutes']} min")

        # Detailed sessions
        print("\n" + "-" * 80)
        print("DETAILED SESSION LIST")
        print("-" * 80)

        for i, session in enumerate(analysis['sessions'], 1):
            state_icon = "🟢" if session['state'] == 'active' else "⚪"
            print(f"\n{state_icon} Session #{i} - {session['platform']} ({session['state'].upper()})")
            print(f"   Duration: {session['duration_formatted']} ({round(session['duration_minutes'], 1)} min)")
            print(f"   Time: {session['start_time'].strftime('%Y-%m-%d %H:%M:%S')} → {session['end_time'].strftime('%H:%M:%S')}")
            print(f"   Type: {session['session_type']}")
            print(f"   Queries: {session['query_count']} queries to {session['unique_domains']} domains")

            print(f"\n   Evidence:")
            for evidence in session['evidence']:
                print(f"     • {evidence['domain']} (×{evidence['count']})")
                print(f"       → {evidence['meaning']}")

        # Concurrent usage
        if analysis['concurrent_usage']:
            print("\n" + "-" * 80)
            print("CONCURRENT PLATFORM USAGE")
            print("-" * 80)

            for overlap in analysis['concurrent_usage']:
                print(f"\n🔀 {overlap['platforms'][0]} + {overlap['platforms'][1]}")
                print(f"   Overlap: {overlap['overlap_formatted']} ({overlap['overlap_minutes']} min)")
                print(f"   Started: {overlap['session1_start']} / {overlap['session2_start']}")

        print("\n" + "=" * 80)


def main():
    """Main execution"""
    analyzer = ChatSessionAnalyzer()

    try:
        analyzer.connect()

        # Analyze last 7 days
        analysis = analyzer.analyze_sessions(hours=168)

        # Print report
        analyzer.print_report(analysis)

        return 0

    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return 1

    finally:
        analyzer.close()


if __name__ == "__main__":
    sys.exit(main())
