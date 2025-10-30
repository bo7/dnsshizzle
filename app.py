#!/usr/bin/env python3
"""
DNS Pattern Analysis Flask Web Application
Real-time monitoring of chat tools and Facebook ecosystem usage
"""

import os
import sys
from pathlib import Path
from flask import Flask, render_template, jsonify
from datetime import datetime, timedelta
import sqlite3

sys.path.insert(0, str(Path(__file__).parent / 'scripts'))
from config_manager import get_config
from analyze_facebook import FacebookAnalyzer
from detect_web_login import WebLoginDetector
from analyze_google import GoogleAnalyzer

app = Flask(__name__)

# Get configuration
config = get_config()
DB_PATH = config.get('database.path')


def get_db_connection():
    """Create database connection"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_summary_stats():
    """Get overall summary statistics"""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Total queries (excluding device 9s57ficdy7)
    cursor.execute("SELECT COUNT(*) as total FROM dns_queries WHERE device_id != '9s57ficdy7'")
    total_queries = cursor.fetchone()['total']

    # Date range (excluding device 9s57ficdy7)
    cursor.execute("SELECT MIN(timestamp) as first, MAX(timestamp) as last FROM dns_queries WHERE device_id != '9s57ficdy7'")
    date_range = cursor.fetchone()

    # Unique domains (excluding device 9s57ficdy7)
    cursor.execute("SELECT COUNT(DISTINCT domain) as unique_domains FROM dns_queries WHERE device_id != '9s57ficdy7'")
    unique_domains = cursor.fetchone()['unique_domains']

    # Devices (excluding device 9s57ficdy7)
    cursor.execute("SELECT COUNT(DISTINCT device_id) as devices FROM dns_queries WHERE device_id != '9s57ficdy7' AND device_id != ''")
    devices = cursor.fetchone()['devices']

    conn.close()

    return {
        'total_queries': total_queries,
        'unique_domains': unique_domains,
        'devices': devices,
        'first_seen': date_range['first'],
        'last_seen': date_range['last']
    }


def get_chat_platforms():
    """Get top chat platforms by usage"""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            tool_name,
            tool_category,
            SUM(query_count) as query_count,
            MAX(device_count) as device_count,
            MIN(first_seen) as first_seen,
            MAX(last_seen) as last_seen
        FROM chat_patterns
        WHERE tool_category IN ('known', 'unknown')
        GROUP BY tool_name, tool_category
        HAVING SUM(query_count) > 0
        ORDER BY query_count DESC
        LIMIT 20
    """)

    platforms = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return platforms


def get_device_info():
    """Get device-specific information"""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            device_id,
            COUNT(DISTINCT client_ip) as ip_count,
            COUNT(*) as total_queries,
            MIN(timestamp) as first_seen,
            MAX(timestamp) as last_seen
        FROM dns_queries
        WHERE device_id IS NOT NULL AND device_id != '' AND device_id != '9s57ficdy7'
        GROUP BY device_id
        ORDER BY total_queries DESC
    """)

    devices = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return devices


def get_facebook_analysis():
    """Get Facebook ecosystem analysis"""
    analyzer = FacebookAnalyzer(DB_PATH)
    analyzer.connect()

    try:
        analysis = analyzer.analyze_usage(hours=168)  # Last 7 days
        return analysis
    finally:
        analyzer.close()


def get_web_logins():
    """Get web-based Messenger login detection"""
    detector = WebLoginDetector(DB_PATH)
    detector.connect()

    try:
        results = detector.detect_login_sequences(hours=168)  # Last 7 days

        # Add formatted session report data
        confirmed_sessions = [s for s in results['login_sessions'] if s['confidence'] == 'confirmed']

        session_report = []
        for session in confirmed_sessions:
            from datetime import datetime
            start_dt = datetime.fromisoformat(session['start_time'].replace('+00:00', ''))

            report_entry = {
                'date': start_dt.strftime('%Y-%m-%d'),
                'start_time': start_dt.strftime('%H:%M:%S'),
                'device': session['device_id'][:8] if len(session['device_id']) > 8 else session['device_id'],
                'z_p_count': len(session.get('step_4_occurrences', []))
            }

            if session['end_time']:
                end_dt = datetime.fromisoformat(session['end_time'].replace('+00:00', ''))
                report_entry['end_time'] = end_dt.strftime('%H:%M:%S')
                duration_min = (end_dt - start_dt).total_seconds() / 60
                report_entry['duration_min'] = f"{duration_min:.1f}"
            else:
                report_entry['end_time'] = 'N/A'
                report_entry['duration_min'] = 'N/A'

            session_report.append(report_entry)

        results['session_report'] = session_report
        return results
    finally:
        detector.close()


@app.route('/')
def index():
    """Main dashboard"""
    summary = get_summary_stats()
    platforms = get_chat_platforms()
    devices = get_device_info()
    facebook = get_facebook_analysis()
    web_logins = get_web_logins()

    return render_template('index.html',
                         summary=summary,
                         platforms=platforms,
                         devices=devices,
                         facebook=facebook,
                         web_logins=web_logins)


def get_hourly_stats():
    """Get hourly activity statistics for last 24 hours"""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Get 10-minute interval counts for major platforms
    cursor.execute("""
        SELECT
            strftime('%Y-%m-%d %H:', q.timestamp) ||
            CAST((CAST(strftime('%M', q.timestamp) AS INTEGER) / 10) * 10 AS TEXT) ||
            ':00' as interval_time,
            cp.tool_name,
            COUNT(*) as query_count
        FROM dns_queries q
        JOIN chat_patterns cp ON (
            q.domain LIKE '%' || cp.domain
            OR cp.domain LIKE '%' || q.domain
            OR q.domain = cp.domain
        )
        WHERE q.timestamp >= datetime('now', '-24 hours')
          AND q.device_id != '9s57ficdy7'
          AND cp.tool_category = 'known'
          AND cp.tool_name IN (
              'WhatsApp',
              'Facebook Messenger (Chat)',
              'Facebook Messenger (Voice/Video Call)',
              'Facebook Messenger (Message Gateway)',
              'Facebook Messenger (E2EE Chat)',
              'Signal',
              'Instagram DM',
              'Microsoft Teams',
              'Telegram',
              'Discord',
              'Slack'
          )
        GROUP BY interval_time, cp.tool_name
        ORDER BY interval_time ASC
    """)

    results = cursor.fetchall()
    conn.close()

    # Transform data for Chart.js
    data_by_platform = {}
    intervals_set = set()

    for row in results:
        interval = row['interval_time']
        platform = row['tool_name']
        count = row['query_count']

        intervals_set.add(interval)

        if platform not in data_by_platform:
            data_by_platform[platform] = {}
        data_by_platform[platform][interval] = count

    # Sort intervals
    intervals = sorted(list(intervals_set))

    # Build datasets
    datasets = []
    for platform, interval_data in data_by_platform.items():
        dataset = {
            'label': platform,
            'data': [interval_data.get(i, 0) for i in intervals]
        }
        datasets.append(dataset)

    return {
        'labels': intervals,
        'datasets': datasets
    }


@app.route('/api/summary')
def api_summary():
    """API endpoint for summary stats"""
    return jsonify(get_summary_stats())


@app.route('/api/platforms')
def api_platforms():
    """API endpoint for chat platforms"""
    return jsonify(get_chat_platforms())


@app.route('/api/facebook')
def api_facebook():
    """API endpoint for Facebook analysis"""
    return jsonify(get_facebook_analysis())


@app.route('/api/devices')
def api_devices():
    """API endpoint for device information"""
    return jsonify(get_device_info())


@app.route('/api/weblogins')
def api_weblogins():
    """API endpoint for web login detection"""
    return jsonify(get_web_logins())


@app.route('/api/weblogins/report')
def api_weblogins_report():
    """API endpoint for session report (text format)"""
    detector = WebLoginDetector(DB_PATH)
    detector.connect()
    try:
        report = detector.generate_session_report(hours=168)
        return report, 200, {'Content-Type': 'text/plain; charset=utf-8'}
    finally:
        detector.close()


def get_whatsapp_analysis():
    """Detailed WhatsApp activity analysis for device 1dsb6pap9o0 - User Actions Only with Call Detection"""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Step 1: Identify calls using clustering (media queries within 5-min window = likely call)
    cursor.execute("""
        WITH media_queries AS (
            SELECT
                id,
                timestamp,
                domain,
                -- Find previous media query within 5 minutes
                LAG(timestamp) OVER (ORDER BY timestamp) as prev_timestamp,
                -- Time difference in seconds
                (julianday(timestamp) - julianday(LAG(timestamp) OVER (ORDER BY timestamp))) * 86400 as seconds_since_prev
            FROM dns_queries
            WHERE device_id = '1dsb6pap9o0'
              AND domain LIKE 'media-%'
              AND timestamp >= datetime('now', '-24 hours')
        ),
        call_indicators AS (
            SELECT
                id,
                timestamp,
                domain,
                CASE
                    -- Call = media query within 5 minutes of previous media query
                    WHEN seconds_since_prev IS NOT NULL AND seconds_since_prev <= 300 THEN 1
                    ELSE 0
                END as is_call
            FROM media_queries
        )
        SELECT
            strftime('%Y-%m-%d %H:', q.timestamp) ||
            CAST((CAST(strftime('%M', q.timestamp) AS INTEGER) / 10) * 10 AS TEXT) ||
            ':00' as interval_time,
            CASE
                -- Messaging
                WHEN q.domain LIKE 'chat.cdn.whatsapp.net%' OR q.domain LIKE '%chat%' THEN 'Messaging'

                -- Call detection (clustered media queries)
                WHEN q.domain LIKE 'media-%' AND EXISTS(
                    SELECT 1 FROM call_indicators ci WHERE ci.id = q.id AND ci.is_call = 1
                ) THEN 'Voice/Video Calls'

                -- Photos/Media (isolated media queries)
                WHEN q.domain LIKE 'media-%' THEN 'Photos/Media'

                -- App activity
                WHEN q.domain LIKE 'graph.whatsapp.com%' OR q.domain LIKE 'whatsapp.com%' THEN 'App Activity'

                ELSE 'Other Activity'
            END as activity_type,
            COUNT(*) as query_count
        FROM dns_queries q
        WHERE (q.domain LIKE '%whatsapp%' OR q.domain LIKE '%.whatsapp.net')
          AND q.device_id = '1dsb6pap9o0'
          AND q.timestamp >= datetime('now', '-24 hours')
          -- EXCLUDE service/maintenance domains
          AND q.domain NOT LIKE 'dit.whatsapp.net%'
          AND q.domain NOT LIKE 'mmx-ds.cdn.whatsapp.net%'
          AND q.domain NOT LIKE 'g.whatsapp.net%'
          AND q.domain NOT LIKE 'static.whatsapp.net%'
        GROUP BY interval_time, activity_type
        ORDER BY interval_time ASC
    """)

    results = cursor.fetchall()

    # Transform data
    data_by_type = {}
    intervals_set = set()

    for row in results:
        interval = row['interval_time']
        activity_type = row['activity_type']
        count = row['query_count']

        intervals_set.add(interval)

        if activity_type not in data_by_type:
            data_by_type[activity_type] = {}
        data_by_type[activity_type][interval] = count

    intervals = sorted(list(intervals_set))

    datasets = []
    for activity_type, interval_data in data_by_type.items():
        dataset = {
            'label': activity_type,
            'data': [interval_data.get(i, 0) for i in intervals]
        }
        datasets.append(dataset)

    # Get summary stats with call detection
    cursor.execute("""
        WITH media_queries AS (
            SELECT
                id,
                timestamp,
                domain,
                LAG(timestamp) OVER (ORDER BY timestamp) as prev_timestamp,
                (julianday(timestamp) - julianday(LAG(timestamp) OVER (ORDER BY timestamp))) * 86400 as seconds_since_prev
            FROM dns_queries
            WHERE device_id = '1dsb6pap9o0'
              AND domain LIKE 'media-%'
              AND timestamp >= datetime('now', '-24 hours')
        ),
        call_indicators AS (
            SELECT
                id,
                timestamp,
                domain,
                CASE
                    WHEN seconds_since_prev IS NOT NULL AND seconds_since_prev <= 300 THEN 1
                    ELSE 0
                END as is_call
            FROM media_queries
        )
        SELECT
            CASE
                WHEN q.domain LIKE 'chat.cdn.whatsapp.net%' OR q.domain LIKE '%chat%' THEN 'Messaging'
                WHEN q.domain LIKE 'media-%' AND EXISTS(
                    SELECT 1 FROM call_indicators ci WHERE ci.id = q.id AND ci.is_call = 1
                ) THEN 'Voice/Video Calls'
                WHEN q.domain LIKE 'media-%' THEN 'Photos/Media'
                WHEN q.domain LIKE 'graph.whatsapp.com%' OR q.domain LIKE 'whatsapp.com%' THEN 'App Activity'
                ELSE 'Other Activity'
            END as activity_type,
            COUNT(*) as total_queries,
            COUNT(DISTINCT q.domain) as unique_domains,
            MIN(q.timestamp) as first_seen,
            MAX(q.timestamp) as last_seen
        FROM dns_queries q
        WHERE (q.domain LIKE '%whatsapp%' OR q.domain LIKE '%.whatsapp.net')
          AND q.device_id = '1dsb6pap9o0'
          AND q.timestamp >= datetime('now', '-24 hours')
          AND q.domain NOT LIKE 'dit.whatsapp.net%'
          AND q.domain NOT LIKE 'mmx-ds.cdn.whatsapp.net%'
          AND q.domain NOT LIKE 'g.whatsapp.net%'
          AND q.domain NOT LIKE 'static.whatsapp.net%'
        GROUP BY activity_type
        ORDER BY total_queries DESC
    """)

    summary = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return {
        'labels': intervals,
        'datasets': datasets,
        'summary': summary
    }


@app.route('/api/hourly-stats')
def api_hourly_stats():
    """API endpoint for 10-minute interval activity statistics"""
    return jsonify(get_hourly_stats())


@app.route('/api/whatsapp-analysis')
def api_whatsapp_analysis():
    """API endpoint for detailed WhatsApp analysis"""
    return jsonify(get_whatsapp_analysis())


def get_overhead_analysis():
    """
    Analyze overhead (background maintenance) vs content (user activity) ratio
    for WhatsApp and Messenger to show how much apps 'call home'
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # WhatsApp: Service/Maintenance vs User Activity
    cursor.execute("""
        SELECT
            CASE
                WHEN domain LIKE 'dit.whatsapp.net%'
                    OR domain LIKE 'mmx-ds.cdn.whatsapp.net%'
                    OR domain LIKE 'g.whatsapp.net%'
                    OR domain LIKE 'static.whatsapp.net%'
                THEN 'Service/Maintenance'
                ELSE 'User Activity'
            END as activity_category,
            COUNT(*) as query_count
        FROM dns_queries
        WHERE (domain LIKE '%whatsapp%' OR domain LIKE '%.whatsapp.net')
          AND device_id = '1dsb6pap9o0'
          AND timestamp >= datetime('now', '-7 days')
        GROUP BY activity_category
    """)
    whatsapp_data = {row['activity_category']: row['query_count'] for row in cursor.fetchall()}

    # Messenger: Service/Maintenance vs User Activity
    cursor.execute("""
        SELECT
            CASE
                -- Background services (telemetry, analytics, config)
                WHEN domain LIKE '%.facebook.com' AND (
                    domain LIKE '%graph.%'
                    OR domain LIKE '%connect.%'
                    OR domain LIKE '%api.%'
                    OR domain LIKE '%rupload.%'
                    OR domain LIKE '%edge-mqtt%'
                    OR domain LIKE '%mqtt%'
                    OR domain LIKE '%config%'
                    OR domain LIKE '%scontent%'
                )
                THEN 'Service/Maintenance'
                -- Actual user activity (messaging, calls)
                WHEN domain LIKE '%mqtt%' AND domain LIKE '%c10r%'
                    OR domain LIKE 'chat-e2ee%'
                    OR domain LIKE 'dgw%'
                    OR domain LIKE 'star%'
                    OR domain LIKE 'z-p%'
                THEN 'User Activity'
                ELSE 'Service/Maintenance'
            END as activity_category,
            COUNT(*) as query_count
        FROM dns_queries
        WHERE (
            domain LIKE '%facebook%'
            OR domain LIKE '%messenger%'
            OR domain LIKE '%m.me%'
        )
          AND device_id = '1dsb6pap9o0'
          AND timestamp >= datetime('now', '-7 days')
        GROUP BY activity_category
    """)
    messenger_data = {row['activity_category']: row['query_count'] for row in cursor.fetchall()}

    conn.close()

    # Calculate ratios
    whatsapp_total = sum(whatsapp_data.values())
    whatsapp_overhead = whatsapp_data.get('Service/Maintenance', 0)
    whatsapp_content = whatsapp_data.get('User Activity', 0)
    whatsapp_ratio = (whatsapp_overhead / whatsapp_total * 100) if whatsapp_total > 0 else 0

    messenger_total = sum(messenger_data.values())
    messenger_overhead = messenger_data.get('Service/Maintenance', 0)
    messenger_content = messenger_data.get('User Activity', 0)
    messenger_ratio = (messenger_overhead / messenger_total * 100) if messenger_total > 0 else 0

    return {
        'whatsapp': {
            'overhead': whatsapp_overhead,
            'content': whatsapp_content,
            'total': whatsapp_total,
            'overhead_percent': round(whatsapp_ratio, 1)
        },
        'messenger': {
            'overhead': messenger_overhead,
            'content': messenger_content,
            'total': messenger_total,
            'overhead_percent': round(messenger_ratio, 1)
        }
    }


@app.route('/api/overhead-analysis')
def api_overhead_analysis():
    """API endpoint for overhead vs content analysis"""
    return jsonify(get_overhead_analysis())


@app.route('/api/google-services')
def api_google_services():
    """API endpoint for Google services statistics"""
    analyzer = GoogleAnalyzer(DB_PATH)
    analyzer.connect()
    try:
        stats = analyzer.get_service_stats(days=7)
        return jsonify({'services': stats})
    finally:
        analyzer.close()


@app.route('/api/google-meet')
def api_google_meet():
    """API endpoint for Google Meet session detection"""
    analyzer = GoogleAnalyzer(DB_PATH)
    analyzer.connect()
    try:
        sessions = analyzer.detect_meet_sessions(days=7)
        return jsonify({'sessions': sessions})
    finally:
        analyzer.close()


@app.route('/api/youtube-usage')
def api_youtube_usage():
    """API endpoint for YouTube viewing patterns"""
    analyzer = GoogleAnalyzer(DB_PATH)
    analyzer.connect()
    try:
        patterns = analyzer.analyze_youtube_usage(days=7)
        return jsonify({'patterns': patterns})
    finally:
        analyzer.close()


@app.route('/api/google-background')
def api_google_background():
    """API endpoint for Google background activity"""
    analyzer = GoogleAnalyzer(DB_PATH)
    analyzer.connect()
    try:
        activity = analyzer.analyze_background_activity(days=7)
        return jsonify({'activity': activity})
    finally:
        analyzer.close()


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
