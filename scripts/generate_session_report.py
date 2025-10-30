#!/usr/bin/env python3
"""
Standalone script to generate web login session report
Usage: python3 generate_session_report.py [--hours HOURS] [--db DB_PATH]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from detect_web_login import WebLoginDetector


def main():
    """Generate session report"""
    import argparse

    parser = argparse.ArgumentParser(
        description='Generate web login session report',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate report for last 7 days (default)
  python3 generate_session_report.py

  # Generate report for last 24 hours
  python3 generate_session_report.py --hours 24

  # Use specific database
  python3 generate_session_report.py --db /path/to/db.db

  # Save report to file
  python3 generate_session_report.py > report.txt
        """
    )
    parser.add_argument('--hours', type=int, default=168,
                       help='Time window in hours (default: 168 = 7 days)')
    parser.add_argument('--db', type=str, default=None,
                       help='Database path (default: from config)')
    args = parser.parse_args()

    detector = WebLoginDetector(db_path=args.db)

    try:
        detector.connect()
        report = detector.generate_session_report(hours=args.hours)
        print(report)
        return 0

    except Exception as e:
        print(f"\n❌ Error: {e}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1

    finally:
        detector.close()


if __name__ == "__main__":
    sys.exit(main())
