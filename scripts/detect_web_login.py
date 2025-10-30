#!/usr/bin/env python3
"""
Facebook/Instagram Web Login Detection
Detects web-based messenger logins by analyzing DNS query patterns
"""

import sys
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


class WebLoginDetector:
    """Detect web-based Facebook/Instagram Messenger logins from DNS patterns"""

    # 4-Step Login Detection Pattern
    STEP_1_PATTERNS = ['web.facebook.com', 'messenger.com', 'www.messenger.com']
    STEP_2_PATTERNS = ['graph.facebook.com', 'graph.instagram.com']
    STEP_3_PATTERNS = ['mqtt.c10r.facebook.com', 'mqtt-mini.facebook.com', 'edge-mqtt.facebook.com']
    STEP_4_PATTERNS = ['z-p', 'chat-e2ee']  # Partial matches for z-p*.facebook.com

    # Time window for sequence detection (minutes)
    SEQUENCE_WINDOW = 10

    def __init__(self, db_path: str = None):
        """Initialize detector with database connection"""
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

    def detect_login_sequences(self, hours: int = 168) -> Dict:
        """
        Detect web login sequences in the last N hours

        Returns:
            Dictionary with detected login sequences and analysis
        """
        cursor = self.connection.cursor()

        # Get time window
        cutoff = datetime.now() - timedelta(hours=hours)

        # Fetch all relevant queries
        cursor.execute("""
            SELECT id, timestamp, domain, device_id, client_ip
            FROM dns_queries
            WHERE (
                domain LIKE '%facebook.com%'
                OR domain LIKE '%instagram.com%'
                OR domain LIKE '%messenger.com%'
            )
            AND timestamp >= ?
            AND device_id != '9s57ficdy7'
            ORDER BY device_id, timestamp
        """, (cutoff,))

        all_queries = cursor.fetchall()

        # Group by device
        by_device = defaultdict(list)
        for query in all_queries:
            by_device[query['device_id']].append(query)

        # Detect sequences
        login_sessions = []
        for device_id, queries in by_device.items():
            sessions = self._find_login_sequences(queries, device_id)
            login_sessions.extend(sessions)

        # Analyze results
        analysis = self._analyze_login_sessions(login_sessions, hours)

        return {
            'login_sessions': login_sessions,
            'analysis': analysis,
            'time_window_hours': hours
        }

    def _find_login_sequences(self, queries: List, device_id: str) -> List[Dict]:
        """
        Find 4-step login sequences in queries

        Pattern:
        1. web.facebook.com or messenger.com (browser opened)
        2. graph.facebook.com or graph.instagram.com (login confirmed)
        3. mqtt.c10r.facebook.com (active chat connection)
        4. z-p*.facebook.com or chat-e2ee*.facebook.com (E2EE chat = logged in)
        """
        sequences = []

        for i, query in enumerate(queries):
            # Check if this query matches Step 1
            if not self._matches_step(query['domain'], 1):
                continue

            # Start building sequence
            sequence = {
                'device_id': device_id,
                'step_1': self._create_evidence(query, 1, 'Browser opened'),
                'step_2': None,
                'step_3': None,
                'step_4': None,
                'step_4_occurrences': [],  # Track ALL z-p* occurrences
                'start_time': query['timestamp'],
                'end_time': None,
                'complete': False,
                'confidence': 'low'
            }

            start_ts = datetime.fromisoformat(query['timestamp'].replace('+00:00', ''))

            # Look for Steps 2, 3, 4 within time window
            for j in range(i + 1, len(queries)):
                next_query = queries[j]
                next_ts = datetime.fromisoformat(next_query['timestamp'].replace('+00:00', ''))

                # Check if still within time window
                time_diff = (next_ts - start_ts).total_seconds() / 60
                if time_diff > self.SEQUENCE_WINDOW:
                    break

                domain = next_query['domain']

                # Match Step 2
                if sequence['step_2'] is None and self._matches_step(domain, 2):
                    sequence['step_2'] = self._create_evidence(next_query, 2, 'Login confirmed')

                # Match Step 3 (must come after Step 2)
                elif sequence['step_2'] and sequence['step_3'] is None and self._matches_step(domain, 3):
                    sequence['step_3'] = self._create_evidence(next_query, 3, 'Active chat connection')

                # Match Step 4 (track ALL occurrences, not just first)
                elif sequence['step_3'] and self._matches_step(domain, 4):
                    evidence = self._create_evidence(next_query, 4, 'E2EE chat = logged in')
                    sequence['step_4_occurrences'].append(evidence)

                    # Mark first occurrence as step_4
                    if sequence['step_4'] is None:
                        sequence['step_4'] = evidence
                        sequence['complete'] = True

                    # Always update end_time to last z-p* occurrence
                    sequence['end_time'] = next_query['timestamp']

            # Calculate confidence based on steps completed
            steps_completed = sum([
                1 if sequence['step_1'] else 0,
                1 if sequence['step_2'] else 0,
                1 if sequence['step_3'] else 0,
                1 if sequence['step_4'] else 0
            ])

            if steps_completed == 4:
                sequence['confidence'] = 'confirmed'
            elif steps_completed == 3:
                sequence['confidence'] = 'high'
            elif steps_completed == 2:
                sequence['confidence'] = 'medium'
            else:
                sequence['confidence'] = 'low'

            # Only include sequences with at least 2 steps
            if steps_completed >= 2:
                end_ts = datetime.fromisoformat(
                    sequence['end_time'].replace('+00:00', '')
                ) if sequence['end_time'] else next_ts
                sequence['duration_seconds'] = (end_ts - start_ts).total_seconds()
                sequences.append(sequence)

        return sequences

    def _matches_step(self, domain: str, step: int) -> bool:
        """Check if domain matches a specific step pattern"""
        domain_lower = domain.lower()

        if step == 1:
            return any(pattern in domain_lower for pattern in self.STEP_1_PATTERNS)
        elif step == 2:
            return any(pattern in domain_lower for pattern in self.STEP_2_PATTERNS)
        elif step == 3:
            return any(pattern in domain_lower for pattern in self.STEP_3_PATTERNS)
        elif step == 4:
            return any(pattern in domain_lower for pattern in self.STEP_4_PATTERNS)
        return False

    def _create_evidence(self, query, step: int, meaning: str) -> Dict:
        """Create evidence record for a step"""
        return {
            'step': step,
            'domain': query['domain'],
            'timestamp': query['timestamp'],
            'meaning': meaning,
            'found': True
        }

    def _analyze_login_sessions(self, sessions: List[Dict], hours: int) -> Dict:
        """Analyze detected login sessions"""
        if not sessions:
            return {
                'total_sessions': 0,
                'confirmed_logins': 0,
                'high_confidence': 0,
                'medium_confidence': 0,
                'by_device': {},
                'by_platform': {}
            }

        # Count by confidence
        confirmed = sum(1 for s in sessions if s['confidence'] == 'confirmed')
        high = sum(1 for s in sessions if s['confidence'] == 'high')
        medium = sum(1 for s in sessions if s['confidence'] == 'medium')

        # Group by device
        by_device = defaultdict(list)
        for session in sessions:
            by_device[session['device_id']].append(session)

        device_stats = {}
        for device_id, device_sessions in by_device.items():
            device_stats[device_id] = {
                'total_logins': len(device_sessions),
                'confirmed_logins': sum(1 for s in device_sessions if s['confidence'] == 'confirmed'),
                'first_login': min(s['start_time'] for s in device_sessions),
                'last_login': max(s['start_time'] for s in device_sessions)
            }

        # Detect platform (Facebook vs Instagram)
        by_platform = defaultdict(int)
        for session in sessions:
            if session['step_2'] and 'instagram' in session['step_2']['domain'].lower():
                by_platform['Instagram'] += 1
            else:
                by_platform['Facebook Messenger'] += 1

        return {
            'total_sessions': len(sessions),
            'confirmed_logins': confirmed,
            'high_confidence': high,
            'medium_confidence': medium,
            'by_device': device_stats,
            'by_platform': dict(by_platform),
            'success_rate': f"{(confirmed / len(sessions) * 100):.1f}%" if sessions else "0%"
        }

    def generate_session_report(self, hours: int = 168) -> str:
        """
        Generate session report with Date, Start Time, End Time, Chat Duration

        Returns:
            Formatted markdown table with session details
        """
        # Detect login sequences
        results = self.detect_login_sequences(hours=hours)
        sessions = results['login_sessions']

        # Filter to confirmed logins only
        confirmed_sessions = [s for s in sessions if s['confidence'] == 'confirmed']

        if not confirmed_sessions:
            return "No confirmed web login sessions found in the specified time period."

        # Build report table
        report_lines = []
        report_lines.append("\n" + "=" * 80)
        report_lines.append("WEB MESSENGER LOGIN SESSION REPORT")
        report_lines.append("=" * 80)
        report_lines.append(f"\nAnalysis Period: Last {hours} hours")
        report_lines.append(f"Total Confirmed Sessions: {len(confirmed_sessions)}")
        report_lines.append("\n")

        # Table header
        report_lines.append("| Date       | Start Time | End Time   | Chat Duration (min) | Device      |")
        report_lines.append("|------------|------------|------------|---------------------|-------------|")

        # Table rows
        for session in confirmed_sessions:
            # Parse timestamps
            start_dt = datetime.fromisoformat(session['start_time'].replace('+00:00', ''))

            if session['end_time']:
                end_dt = datetime.fromisoformat(session['end_time'].replace('+00:00', ''))
                duration_min = (end_dt - start_dt).total_seconds() / 60

                date = start_dt.strftime('%Y-%m-%d')
                start_time = start_dt.strftime('%H:%M:%S')
                end_time = end_dt.strftime('%H:%M:%S')
                device = session['device_id'][:8] if len(session['device_id']) > 8 else session['device_id']

                report_lines.append(
                    f"| {date} | {start_time}   | {end_time}   | {duration_min:19.1f} | {device:11} |"
                )

        report_lines.append("\n" + "-" * 80)
        report_lines.append("PATTERN DETECTED:")
        report_lines.append("web.facebook.com → graph.* → mqtt.c10r.facebook.com → z-p*.facebook.com")
        report_lines.append("\nNOTE: End time = last z-p*.facebook.com occurrence (keep-alive/messages)")
        report_lines.append("      Session tracked within 10-minute window from web.facebook.com")

        # Add z-p* occurrence details
        report_lines.append("\n" + "-" * 80)
        report_lines.append("Z-P* OCCURRENCE DETAILS:")
        report_lines.append("-" * 80)

        for i, session in enumerate(confirmed_sessions, 1):
            z_p_count = len(session.get('step_4_occurrences', []))
            report_lines.append(f"\nSession {i} ({session['start_time']}):")
            report_lines.append(f"  Total z-p*.facebook.com queries: {z_p_count}")

            if z_p_count > 0:
                first_zp = session['step_4_occurrences'][0]['timestamp']
                last_zp = session['step_4_occurrences'][-1]['timestamp']
                report_lines.append(f"  First z-p*: {first_zp}")
                report_lines.append(f"  Last z-p*: {last_zp}")

        report_lines.append("\n" + "=" * 80 + "\n")

        return "\n".join(report_lines)

    def print_report(self, results: Dict):
        """Print formatted web login detection report"""
        print("\n" + "=" * 80)
        print("WEB-BASED MESSENGER LOGIN DETECTION")
        print("=" * 80)

        analysis = results['analysis']

        print(f"\n📊 Analysis Period: Last {results['time_window_hours']} hours")
        print(f"🔍 Total Login Sequences Detected: {analysis['total_sessions']}")
        print(f"✅ Confirmed Web Logins (All 4 Steps): {analysis['confirmed_logins']}")
        print(f"⚠️  High Confidence (3 Steps): {analysis['high_confidence']}")
        print(f"ℹ️  Medium Confidence (2 Steps): {analysis['medium_confidence']}")
        print(f"📈 Success Rate: {analysis['success_rate']}")

        # By Platform
        if analysis['by_platform']:
            print("\n" + "-" * 80)
            print("BY PLATFORM")
            print("-" * 80)
            for platform, count in analysis['by_platform'].items():
                print(f"  {platform}: {count} login sessions")

        # By Device
        if analysis['by_device']:
            print("\n" + "-" * 80)
            print("BY DEVICE")
            print("-" * 80)
            for device_id, stats in analysis['by_device'].items():
                print(f"\n  Device: {device_id}")
                print(f"    Total Logins: {stats['total_logins']}")
                print(f"    Confirmed: {stats['confirmed_logins']}")
                print(f"    First Login: {stats['first_login']}")
                print(f"    Last Login: {stats['last_login']}")

        # Detailed Sessions
        print("\n" + "-" * 80)
        print("DETAILED LOGIN SEQUENCES")
        print("-" * 80)

        for i, session in enumerate(results['login_sessions'], 1):
            confidence_icon = {
                'confirmed': '✅',
                'high': '⚠️',
                'medium': 'ℹ️',
                'low': '❓'
            }.get(session['confidence'], '❓')

            print(f"\n{confidence_icon} Session #{i} - {session['confidence'].upper()}")
            print(f"   Device: {session['device_id']}")
            print(f"   Time: {session['start_time']}")
            if session['duration_seconds']:
                print(f"   Duration: {session['duration_seconds']:.1f} seconds")

            print(f"\n   Evidence Chain:")

            # Step 1
            if session['step_1']:
                step = session['step_1']
                print(f"     ✓ Step 1: {step['domain']}")
                print(f"       → {step['meaning']}")

            # Step 2
            if session['step_2']:
                step = session['step_2']
                print(f"     ✓ Step 2: {step['domain']}")
                print(f"       → {step['meaning']}")
            else:
                print(f"     ✗ Step 2: graph.facebook.com or graph.instagram.com")
                print(f"       → Not found")

            # Step 3
            if session['step_3']:
                step = session['step_3']
                print(f"     ✓ Step 3: {step['domain']}")
                print(f"       → {step['meaning']}")
            else:
                print(f"     ✗ Step 3: mqtt.c10r.facebook.com")
                print(f"       → Not found")

            # Step 4
            if session['step_4']:
                step = session['step_4']
                print(f"     ✓ Step 4: {step['domain']}")
                print(f"       → {step['meaning']}")
            else:
                print(f"     ✗ Step 4: z-p*.facebook.com or chat-e2ee*.facebook.com")
                print(f"       → Not found")

            if session['complete']:
                print(f"\n   🎯 CONFIRMED: Web Messenger login detected!")

        print("\n" + "=" * 80)


def main():
    """Main execution"""
    import argparse

    parser = argparse.ArgumentParser(description='Web-based Messenger Login Detection')
    parser.add_argument('--mode', choices=['detailed', 'session-report'], default='detailed',
                       help='Report mode: detailed (full analysis) or session-report (table format)')
    parser.add_argument('--hours', type=int, default=168,
                       help='Time window in hours (default: 168 = 7 days)')
    parser.add_argument('--db', type=str, default=None,
                       help='Database path (default: from config)')
    args = parser.parse_args()

    detector = WebLoginDetector(db_path=args.db)

    try:
        detector.connect()

        if args.mode == 'session-report':
            # Generate session report table
            report = detector.generate_session_report(hours=args.hours)
            print(report)
        else:
            # Detect login sequences in last N hours
            results = detector.detect_login_sequences(hours=args.hours)
            # Print detailed report
            detector.print_report(results)

        return 0

    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return 1

    finally:
        detector.close()


if __name__ == "__main__":
    sys.exit(main())
