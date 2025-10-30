#!/usr/bin/env python3
"""
Weekly Analysis Report Generator
Forensic analysis of chat tool usage patterns with HTML/PDF export
"""

import os
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config
from analyze_facebook import FacebookAnalyzer


class ReportGenerator:
    """Generate comprehensive forensic analysis reports"""

    def __init__(self):
        self.config = get_config()
        self.db_path = self.config.get('database.path')
        self.connection: sqlite3.Connection = None
        self.report_data: Dict[str, Any] = {}

    def connect(self):
        """Connect to database"""
        self.connection = sqlite3.connect(self.db_path)
        self.connection.row_factory = sqlite3.Row
        return self.connection

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()

    def query_top_platforms(self, limit: int = 10) -> List[Dict]:
        """
        Get top chat platforms by usage

        Args:
            limit: Number of platforms to return

        Returns:
            List of platform statistics
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                tool_name,
                tool_category,
                SUM(query_count) as query_count,
                MAX(device_count) as device_count,
                MIN(first_seen) as first_seen,
                MAX(last_seen) as last_seen,
                MAX(detection_confidence) as detection_confidence
            FROM chat_patterns
            WHERE tool_category IN ('known', 'unknown')
            GROUP BY tool_name, tool_category
            HAVING SUM(query_count) > 0
            ORDER BY query_count DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

    def query_usage_timeline(self, days: int = 7) -> List[Dict]:
        """
        Get daily usage timeline for chat tools

        Args:
            days: Number of days to analyze

        Returns:
            List of daily statistics
        """
        cursor = self.connection.cursor()
        cutoff = datetime.now() - timedelta(days=days)

        cursor.execute("""
            SELECT
                DATE(q.timestamp) as date,
                p.tool_name,
                COUNT(*) as queries,
                COUNT(DISTINCT q.device_id) as devices
            FROM dns_queries q
            JOIN chat_patterns p ON (
                q.domain = p.domain OR q.domain LIKE '%' || p.domain
            )
            WHERE q.timestamp >= ?
            GROUP BY DATE(q.timestamp), p.tool_name
            ORDER BY date DESC, queries DESC
        """, (cutoff,))

        return [dict(row) for row in cursor.fetchall()]

    def query_device_patterns(self) -> List[Dict]:
        """
        Get device-specific chat usage patterns

        Returns:
            List of device statistics
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                q.device_id,
                p.tool_name,
                COUNT(*) as usage_count,
                MIN(q.timestamp) as first_used,
                MAX(q.timestamp) as last_used
            FROM dns_queries q
            JOIN chat_patterns p ON (
                q.domain = p.domain OR q.domain LIKE '%' || p.domain
            )
            WHERE q.device_id IS NOT NULL
            GROUP BY q.device_id, p.tool_name
            ORDER BY usage_count DESC
            LIMIT 50
        """)

        return [dict(row) for row in cursor.fetchall()]

    def query_unknown_tools(self, min_occurrences: int = 5) -> List[Dict]:
        """
        Get unknown/suspicious chat domains

        Args:
            min_occurrences: Minimum number of occurrences to include

        Returns:
            List of unknown chat tool candidates
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                domain,
                tool_name,
                query_count,
                device_count,
                first_seen,
                last_seen,
                detection_confidence
            FROM chat_patterns
            WHERE tool_category = 'unknown'
              AND query_count >= ?
            ORDER BY query_count DESC
        """, (min_occurrences,))

        return [dict(row) for row in cursor.fetchall()]

    def query_hourly_distribution(self) -> List[Dict]:
        """
        Get hourly usage distribution (peak hours analysis)

        Returns:
            List of hourly statistics
        """
        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                CAST(strftime('%H', timestamp) AS INTEGER) as hour,
                COUNT(*) as queries,
                COUNT(DISTINCT device_id) as devices
            FROM dns_queries q
            WHERE EXISTS (
                SELECT 1 FROM chat_patterns p
                WHERE q.domain = p.domain OR q.domain LIKE '%' || p.domain
            )
            GROUP BY hour
            ORDER BY hour
        """)

        return [dict(row) for row in cursor.fetchall()]

    def query_security_concerns(self) -> List[Dict]:
        """
        Identify platforms with potential security concerns

        Returns:
            List of security-relevant findings
        """
        # Platforms known for weaker security or privacy concerns
        risky_patterns = ['telegram', 'discord', 'zoom']

        cursor = self.connection.cursor()
        cursor.execute("""
            SELECT
                tool_name,
                tool_category,
                query_count,
                device_count,
                'Privacy concerns' as concern_type
            FROM chat_patterns
            WHERE tool_name IN ({})
            ORDER BY query_count DESC
        """.format(','.join(['?']*len(risky_patterns))), risky_patterns)

        return [dict(row) for row in cursor.fetchall()]

    def collect_report_data(self):
        """Gather all data for report generation"""
        print("📊 Collecting report data...")

        # Run Facebook-specific analysis
        fb_analyzer = FacebookAnalyzer(self.db_path)
        fb_analyzer.connect()
        facebook_analysis = fb_analyzer.analyze_usage(hours=168)  # Last 7 days
        fb_analyzer.close()

        self.report_data = {
            'generated_at': datetime.now().isoformat(),
            'top_platforms': self.query_top_platforms(10),
            'usage_timeline': self.query_usage_timeline(7),
            'device_patterns': self.query_device_patterns(),
            'unknown_tools': self.query_unknown_tools(5),
            'hourly_distribution': self.query_hourly_distribution(),
            'security_concerns': self.query_security_concerns(),
            'facebook_analysis': facebook_analysis
        }

        print(f"✅ Collected data:")
        print(f"   Top platforms: {len(self.report_data['top_platforms'])}")
        print(f"   Timeline entries: {len(self.report_data['usage_timeline'])}")
        print(f"   Device patterns: {len(self.report_data['device_patterns'])}")
        print(f"   Unknown tools: {len(self.report_data['unknown_tools'])}")
        print(f"   Facebook queries: {facebook_analysis['total_queries']}")

    def generate_html_report(self) -> str:
        """
        Generate HTML formatted report

        Returns:
            HTML string
        """
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>DNS Pattern Analysis - Weekly Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #333;
            border-bottom: 3px solid #007bff;
            padding-bottom: 10px;
        }}
        h2 {{
            color: #555;
            margin-top: 30px;
            border-left: 4px solid #007bff;
            padding-left: 10px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th {{
            background: #007bff;
            color: white;
            padding: 12px;
            text-align: left;
        }}
        td {{
            padding: 10px;
            border-bottom: 1px solid #ddd;
        }}
        tr:hover {{
            background: #f9f9f9;
        }}
        .stat-box {{
            display: inline-block;
            background: #e9ecef;
            padding: 15px 25px;
            margin: 10px;
            border-radius: 5px;
        }}
        .stat-value {{
            font-size: 32px;
            font-weight: bold;
            color: #007bff;
        }}
        .stat-label {{
            font-size: 14px;
            color: #666;
            margin-top: 5px;
        }}
        .warning {{
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin: 20px 0;
        }}
        .footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            color: #999;
            font-size: 12px;
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔍 DNS Pattern Analysis - Weekly Report</h1>
        <p><strong>Generated:</strong> {self.report_data['generated_at']}</p>

        <h2>📈 Summary Statistics</h2>
        <div class="stat-box">
            <div class="stat-value">{len(self.report_data['top_platforms'])}</div>
            <div class="stat-label">Chat Platforms Detected</div>
        </div>
        <div class="stat-box">
            <div class="stat-value">{len(self.report_data['unknown_tools'])}</div>
            <div class="stat-label">Unknown Tools Found</div>
        </div>
        <div class="stat-box">
            <div class="stat-value">{len(set(d['device_id'] for d in self.report_data['device_patterns']))}</div>
            <div class="stat-label">Active Devices</div>
        </div>

        <h2>🏆 Top 10 Chat Platforms</h2>
        <table>
            <tr>
                <th>Platform</th>
                <th>Category</th>
                <th>Query Count</th>
                <th>Devices</th>
                <th>First Seen</th>
                <th>Last Seen</th>
            </tr>
"""
        for platform in self.report_data['top_platforms']:
            html += f"""
            <tr>
                <td>{platform['tool_name']}</td>
                <td>{platform['tool_category']}</td>
                <td>{platform['query_count']}</td>
                <td>{platform['device_count']}</td>
                <td>{platform['first_seen'] or 'N/A'}</td>
                <td>{platform['last_seen'] or 'N/A'}</td>
            </tr>
"""

        html += """
        </table>

        <h2>📘 Facebook Ecosystem Analysis</h2>
"""
        # Add Facebook analysis section
        fb_analysis = self.report_data['facebook_analysis']
        fb_summary = fb_analysis['usage_summary']

        # Get date range
        if fb_analysis['timeline']:
            oldest = min(entry['timestamp'] for entry in fb_analysis['timeline'])
            newest = max(entry['timestamp'] for entry in fb_analysis['timeline'])
            date_range = f"From: {oldest} | To: {newest}"
        else:
            date_range = "No data available"

        html += f"""
        <div class="info">
            <strong>📅 Date Range:</strong> {date_range}<br>
            <strong>📊 Total Queries:</strong> {fb_analysis['total_queries']} |
            <strong>🔵 Active Chat:</strong> {fb_analysis['active_chat_count']} |
            <strong>⚪ Passive Loading:</strong> {fb_analysis['passive_load_count']}
        </div>

        <h3>Usage Summary</h3>
        <table>
            <tr>
                <th>Metric</th>
                <th>Value</th>
            </tr>
            <tr>
                <td>Primary Service</td>
                <td><strong>{fb_summary.get('primary_service', 'N/A').title()}</strong></td>
            </tr>
            <tr>
                <td>Primary Platform</td>
                <td><strong>{fb_summary.get('primary_platform', 'N/A').title()}</strong></td>
            </tr>
            <tr>
                <td>Chat Activity Level</td>
                <td><strong>{fb_summary.get('chat_activity', 'none').replace('_', ' ').title()}</strong></td>
            </tr>
        </table>

        <h3>Key Insights</h3>
        <ul>
"""
        for insight in fb_summary.get('insights', []):
            html += f"            <li>{insight}</li>\n"

        if not fb_summary.get('insights'):
            html += "            <li><em>No significant insights available yet. Collect more data for detailed analysis.</em></li>\n"

        html += """
        </ul>

        <h3>Service Breakdown</h3>
        <table>
            <tr>
                <th>Service</th>
                <th>Platform Type</th>
                <th>Query Count</th>
                <th>Activity Type</th>
            </tr>
"""
        for service, platforms in sorted(fb_analysis['service_breakdown'].items()):
            for platform, count in sorted(platforms.items(), key=lambda x: x[1], reverse=True):
                is_active = 'chat' in platform or 'ios' in platform or 'web' in platform
                activity_marker = "🔵 Active" if is_active else "⚪ Passive"
                html += f"""
            <tr>
                <td>{service.replace('_', ' ').title()}</td>
                <td>{platform.title()}</td>
                <td>{count}</td>
                <td>{activity_marker}</td>
            </tr>
"""

        html += """
        </table>

        <h3>Top Domains</h3>
        <table>
            <tr>
                <th>Domain</th>
                <th>Query Count</th>
                <th>Type</th>
            </tr>
"""
        for domain, count in sorted(fb_analysis['domain_counts'].items(), key=lambda x: x[1], reverse=True)[:10]:
            is_active = any(ind['domain'] == domain for ind in fb_analysis['active_indicators'])
            type_marker = "🔵 Active Chat" if is_active else "⚪ Passive Load"
            html += f"""
            <tr>
                <td><code>{domain}</code></td>
                <td>{count}</td>
                <td>{type_marker}</td>
            </tr>
"""

        html += """
        </table>
        <p><small>🔵 = Active chat indicator (MQTT, API calls, messaging endpoints) | ⚪ = Passive loading (CDN, static content)</small></p>

        <h2>🕵️ Unknown/Suspicious Chat Domains</h2>
"""
        if self.report_data['unknown_tools']:
            html += """
        <div class="warning">
            <strong>⚠️ Warning:</strong> The following domains match chat tool patterns but are not in the known list.
            Manual investigation recommended.
        </div>
        <table>
            <tr>
                <th>Domain</th>
                <th>Query Count</th>
                <th>Devices</th>
                <th>First Seen</th>
                <th>Confidence</th>
            </tr>
"""
            for tool in self.report_data['unknown_tools']:
                html += f"""
            <tr>
                <td>{tool['domain']}</td>
                <td>{tool['query_count']}</td>
                <td>{tool['device_count']}</td>
                <td>{tool['first_seen']}</td>
                <td>{tool['detection_confidence']:.1%}</td>
            </tr>
"""
            html += """
        </table>
"""
        else:
            html += "<p>✅ No unknown chat domains detected this week.</p>"

        html += """
        <h2>🔒 Security Concerns</h2>
"""
        if self.report_data['security_concerns']:
            html += """
        <table>
            <tr>
                <th>Platform</th>
                <th>Concern Type</th>
                <th>Usage Count</th>
                <th>Devices</th>
            </tr>
"""
            for concern in self.report_data['security_concerns']:
                html += f"""
            <tr>
                <td>{concern['tool_name']}</td>
                <td>{concern['concern_type']}</td>
                <td>{concern['query_count']}</td>
                <td>{concern['device_count']}</td>
            </tr>
"""
            html += """
        </table>
"""
        else:
            html += "<p>✅ No security concerns identified.</p>"

        html += """
        <h2>📱 Device-Specific Patterns (Top 20)</h2>
        <table>
            <tr>
                <th>Device ID</th>
                <th>Chat Tool</th>
                <th>Usage Count</th>
                <th>Last Used</th>
            </tr>
"""
        for pattern in self.report_data['device_patterns'][:20]:
            html += f"""
            <tr>
                <td>{pattern['device_id']}</td>
                <td>{pattern['tool_name']}</td>
                <td>{pattern['usage_count']}</td>
                <td>{pattern['last_used']}</td>
            </tr>
"""

        html += f"""
        </table>

        <div class="footer">
            DNS Pattern Analysis System | {datetime.now().year} | Generated automatically
        </div>
    </div>
</body>
</html>
"""
        return html

    def save_report(self, html: str, filename: str = None):
        """
        Save HTML report to file

        Args:
            html: HTML content
            filename: Output filename (auto-generated if None)
        """
        output_dir = self.config.get('reporting.output_dir', '/var/www/dnspattern/reports')
        os.makedirs(output_dir, exist_ok=True)

        if filename is None:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"dns_analysis_report_{timestamp}.html"

        filepath = os.path.join(output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html)

        print(f"💾 Report saved: {filepath}")
        return filepath

    def generate(self) -> int:
        """
        Main report generation workflow

        Returns:
            Exit code (0 = success, 1 = error)
        """
        print("\n" + "="*60)
        print("WEEKLY ANALYSIS REPORT GENERATION")
        print("="*60 + "\n")

        try:
            self.connect()

            # Collect data
            self.collect_report_data()

            # Generate HTML
            print("\n📝 Generating HTML report...")
            html = self.generate_html_report()

            # Save report
            filepath = self.save_report(html)

            # Display summary
            file_size_kb = os.path.getsize(filepath) / 1024
            print(f"\n✅ Report generation complete:")
            print(f"   File: {filepath}")
            print(f"   Size: {file_size_kb:.2f} KB")

            print("\n" + "="*60 + "\n")
            return 0

        except Exception as e:
            print(f"\n❌ Error during report generation: {e}")
            import traceback
            traceback.print_exc()
            return 1

        finally:
            self.close()


def main():
    """Entry point"""
    generator = ReportGenerator()
    return generator.generate()


if __name__ == "__main__":
    sys.exit(main())
