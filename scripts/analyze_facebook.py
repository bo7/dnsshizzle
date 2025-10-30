#!/usr/bin/env python3
"""
Facebook Analytics Module
Analyzes Facebook/Instagram/WhatsApp usage patterns
Distinguishes between web, iOS app, passive loading, and active messaging
"""

import sys
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


class FacebookAnalyzer:
    """Analyze Facebook ecosystem usage patterns"""

    # Domain patterns for different Facebook services and platforms
    FACEBOOK_PATTERNS = {
        # Messenger - Active Chat Indicators
        'messenger_chat': [
            'mqtt.c10r.facebook.com',      # MQTT for real-time messaging
            'mqtt-mini.facebook.com',
            'edge-chat.facebook.com',
            'chat.facebook.com',
            '*.messenger.com'
        ],

        # Messenger - iOS App Specific
        'messenger_ios': [
            'api.messenger.com',
            'graph.messenger.com',
            'b-api.facebook.com',
            'b-graph.facebook.com'
        ],

        # Messenger - Web Browser
        'messenger_web': [
            'www.messenger.com',
            'web.messenger.com',
            'static.xx.fbcdn.net'
        ],

        # Facebook Main - iOS App
        'facebook_ios': [
            'api.facebook.com',
            'graph.facebook.com',
            'b-api.facebook.com',
            'rupload.facebook.com'
        ],

        # Facebook Main - Web Browser
        'facebook_web': [
            'www.facebook.com',
            'm.facebook.com',
            'web.facebook.com'
        ],

        # Background/Passive Services
        'facebook_passive': [
            'star.c10r.facebook.com',      # CDN/static content
            'edge-star-mini.facebook.com',
            'scontent',                     # Content delivery
            'static.xx.fbcdn.net',
            'edge-chat.facebook.com'        # Can be passive connection
        ],

        # Gateway/Infrastructure
        'facebook_infrastructure': [
            'dgw.c10r.facebook.com',       # Data gateway
            'gateway.facebook.com',
            'edge-mqtt.facebook.com'
        ],

        # WhatsApp
        'whatsapp': [
            'chat.cdn.whatsapp.net',       # Active chat
            'web.whatsapp.com',            # Web interface
            'v.whatsapp.net',              # Media/voice
            'media.whatsapp.net',
            'mmg.whatsapp.net'
        ],

        # Instagram
        'instagram': [
            'api.instagram.com',
            'i.instagram.com',
            'www.instagram.com'
        ]
    }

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

    def classify_domain(self, domain: str) -> Tuple[str, str]:
        """
        Classify a Facebook domain into service and platform type
        Returns: (service, platform) e.g., ('messenger', 'ios_app')
        """
        domain_lower = domain.lower()

        # Check each pattern category
        for category, patterns in self.FACEBOOK_PATTERNS.items():
            for pattern in patterns:
                pattern_lower = pattern.lower()
                if '*' in pattern_lower:
                    # Wildcard matching
                    pattern_clean = pattern_lower.replace('*.', '')
                    if pattern_clean in domain_lower:
                        return self._parse_category(category)
                else:
                    # Exact or substring matching
                    if pattern_lower in domain_lower:
                        return self._parse_category(category)

        return ('facebook_other', 'unknown')

    def _parse_category(self, category: str) -> Tuple[str, str]:
        """Parse category into service and platform"""
        parts = category.split('_')
        if len(parts) == 2:
            service, platform = parts
            return (service, platform)
        else:
            return (category, 'generic')

    def analyze_usage(self, hours: int = 24) -> Dict:
        """
        Analyze Facebook usage patterns for the last N hours

        Returns detailed breakdown of:
        - Active chat vs passive loading
        - Web vs iOS app usage
        - Service breakdown (Messenger, Facebook, WhatsApp, Instagram)
        - Timeline of activity
        """
        cursor = self.connection.cursor()

        # Get time window
        cutoff = datetime.now() - timedelta(hours=hours)

        # Query Facebook-related domains (excluding device 9s57ficdy7)
        cursor.execute("""
            SELECT domain, timestamp, query_type, protocol, device_id, client_ip
            FROM dns_queries
            WHERE (
                domain LIKE '%facebook%' OR
                domain LIKE '%fbcdn%' OR
                domain LIKE '%messenger%' OR
                domain LIKE '%whatsapp%' OR
                domain LIKE '%instagram%'
            )
            AND timestamp >= ?
            AND device_id != '9s57ficdy7'
            ORDER BY timestamp
        """, (cutoff,))

        queries = cursor.fetchall()

        # Analysis structures
        service_breakdown = defaultdict(lambda: defaultdict(int))
        platform_usage = defaultdict(int)
        active_chat_indicators = []
        passive_indicators = []
        timeline = []
        domain_counts = defaultdict(int)

        # Process each query
        for query in queries:
            domain = query['domain']
            timestamp = query['timestamp']

            service, platform = self.classify_domain(domain)

            # Count by service and platform
            service_breakdown[service][platform] += 1
            platform_usage[platform] += 1
            domain_counts[domain] += 1

            # Classify as active or passive
            is_active = self._is_active_indicator(service, platform, domain)

            record = {
                'timestamp': timestamp,
                'domain': domain,
                'service': service,
                'platform': platform,
                'is_active': is_active
            }

            timeline.append(record)

            if is_active:
                active_chat_indicators.append(record)
            else:
                passive_indicators.append(record)

        # Detect privacy features (Safari Private Relay, VPN, etc.)
        privacy_analysis = self._analyze_privacy_features(queries)

        # Determine overall usage patterns
        usage_summary = self._generate_usage_summary(
            service_breakdown,
            platform_usage,
            active_chat_indicators,
            passive_indicators,
            privacy_analysis
        )

        return {
            'total_queries': len(queries),
            'service_breakdown': dict(service_breakdown),
            'platform_usage': dict(platform_usage),
            'active_chat_count': len(active_chat_indicators),
            'passive_load_count': len(passive_indicators),
            'active_indicators': active_chat_indicators,
            'passive_indicators': passive_indicators,
            'timeline': timeline,
            'domain_counts': dict(domain_counts),
            'usage_summary': usage_summary,
            'privacy_analysis': privacy_analysis,
            'time_window_hours': hours
        }

    def _is_active_indicator(self, service: str, platform: str, domain: str) -> bool:
        """Determine if domain indicates active chat usage"""

        # Strong active indicators
        active_keywords = [
            'mqtt',      # Real-time messaging protocol
            'chat.',     # Chat-specific endpoints
            'api.',      # API calls often indicate active usage
            'upload',    # Media uploads
            'graph.'     # GraphQL API calls
        ]

        # Passive indicators
        passive_keywords = [
            'star.',     # CDN
            'static.',   # Static content
            'scontent',  # Content delivery
            'edge-star'  # Edge CDN
        ]

        domain_lower = domain.lower()

        # Check passive first (stronger signal)
        if any(keyword in domain_lower for keyword in passive_keywords):
            return False

        # Check active indicators
        if any(keyword in domain_lower for keyword in active_keywords):
            return True

        # Service-specific rules
        if service == 'whatsapp' and 'chat.cdn' in domain_lower:
            return True

        if service == 'messenger' and platform == 'chat':
            return True

        # Default: if it's infrastructure or passive category, mark as passive
        if service in ['facebook_passive', 'facebook_infrastructure']:
            return False

        # Otherwise, mark as potentially active
        return True

    def _analyze_privacy_features(self, queries) -> Dict:
        """
        Analyze privacy features (Safari Private Relay, VPN, etc.)
        Based on source IP patterns and DNS protocol usage
        """
        device_ips = defaultdict(set)
        protocol_usage = defaultdict(int)

        for query in queries:
            device_id = query['device_id']
            # Try to get client_ip - may not exist in all queries
            try:
                client_ip = query['client_ip']
            except (KeyError, IndexError):
                client_ip = None

            try:
                protocol = query['protocol']
            except (KeyError, IndexError):
                protocol = None

            if client_ip:
                device_ips[device_id].add(client_ip)
            if protocol:
                protocol_usage[protocol] += 1

        # Detect privacy features
        privacy_detected = False
        privacy_indicators = []

        for device_id, ips in device_ips.items():
            if len(ips) > 2:  # Multiple different IPs
                privacy_detected = True
                privacy_indicators.append(
                    f"Device {device_id}: {len(ips)} different source IPs detected"
                )
                privacy_indicators.append(
                    "Possible Safari Private Relay, iCloud Private Relay, or VPN usage"
                )

        # Check DoH usage (privacy-conscious)
        total_queries = sum(protocol_usage.values())
        if total_queries > 0:
            doh_percentage = (protocol_usage.get('doh', 0) / total_queries) * 100
            if doh_percentage > 50:
                privacy_indicators.append(
                    f"Primarily using DoH ({doh_percentage:.0f}%) - DNS over HTTPS indicates privacy-focused configuration"
                )

        return {
            'privacy_features_detected': privacy_detected,
            'indicators': privacy_indicators,
            'device_ip_counts': {k: len(v) for k, v in device_ips.items()},
            'device_ips': {k: list(v) for k, v in device_ips.items()},
            'protocol_distribution': dict(protocol_usage)
        }

    def _generate_usage_summary(
        self,
        service_breakdown: Dict,
        platform_usage: Dict,
        active_indicators: List,
        passive_indicators: List,
        privacy_analysis: Dict
    ) -> Dict:
        """Generate human-readable usage summary"""

        summary = {
            'primary_service': None,
            'primary_platform': None,
            'chat_activity': 'none',
            'insights': []
        }

        # Determine primary service
        if service_breakdown:
            primary_service = max(
                service_breakdown.items(),
                key=lambda x: sum(x[1].values())
            )[0]
            summary['primary_service'] = primary_service

        # Determine primary platform
        if platform_usage:
            primary_platform = max(platform_usage.items(), key=lambda x: x[1])[0]
            summary['primary_platform'] = primary_platform

        # Determine chat activity level
        total = len(active_indicators) + len(passive_indicators)
        if total == 0:
            summary['chat_activity'] = 'none'
        else:
            active_ratio = len(active_indicators) / total
            if active_ratio > 0.6:
                summary['chat_activity'] = 'heavy_active'
                summary['insights'].append(
                    f"High active chat usage detected ({len(active_indicators)} active indicators)"
                )
            elif active_ratio > 0.3:
                summary['chat_activity'] = 'moderate_active'
                summary['insights'].append(
                    f"Moderate chat activity ({len(active_indicators)} active, {len(passive_indicators)} passive)"
                )
            elif active_ratio > 0:
                summary['chat_activity'] = 'light_active'
                summary['insights'].append(
                    f"Light chat usage with mostly passive loading ({len(passive_indicators)} passive loads)"
                )
            else:
                summary['chat_activity'] = 'passive_only'
                summary['insights'].append(
                    f"Only passive loading detected, no active chat ({len(passive_indicators)} loads)"
                )

        # Platform insights
        if 'ios' in platform_usage and 'web' in platform_usage:
            summary['insights'].append("Both iOS app and web usage detected")
        elif 'ios' in platform_usage:
            summary['insights'].append("iOS app usage detected")
        elif 'web' in platform_usage:
            summary['insights'].append("Web browser usage detected")

        # Service insights
        services_used = [s for s in service_breakdown.keys() if s not in ['facebook_passive', 'facebook_infrastructure']]
        if len(services_used) > 1:
            summary['insights'].append(f"Multiple services used: {', '.join(services_used)}")

        # Privacy insights
        if privacy_analysis and privacy_analysis.get('privacy_features_detected'):
            for indicator in privacy_analysis['indicators']:
                summary['insights'].append(f"🔒 {indicator}")

        return summary

    def print_report(self, analysis: Dict):
        """Print formatted analysis report"""
        print("\n" + "=" * 70)
        print("FACEBOOK ECOSYSTEM ANALYSIS")
        print("=" * 70)
        print(f"\n📊 Analysis Period: Last {analysis['time_window_hours']} hours")
        print(f"📈 Total Queries: {analysis['total_queries']}")
        print(f"💬 Active Chat Indicators: {analysis['active_chat_count']}")
        print(f"📦 Passive Loading: {analysis['passive_load_count']}")

        # Usage Summary
        print("\n" + "-" * 70)
        print("USAGE SUMMARY")
        print("-" * 70)
        summary = analysis['usage_summary']
        print(f"Primary Service: {summary['primary_service'] or 'N/A'}")
        print(f"Primary Platform: {summary['primary_platform'] or 'N/A'}")
        print(f"Chat Activity Level: {summary['chat_activity']}")

        if summary['insights']:
            print("\nKey Insights:")
            for insight in summary['insights']:
                print(f"  • {insight}")

        # Service Breakdown
        print("\n" + "-" * 70)
        print("SERVICE BREAKDOWN")
        print("-" * 70)
        for service, platforms in sorted(analysis['service_breakdown'].items()):
            total = sum(platforms.values())
            print(f"\n{service.upper()} ({total} queries):")
            for platform, count in sorted(platforms.items(), key=lambda x: x[1], reverse=True):
                print(f"  {platform}: {count}")

        # Top Domains
        print("\n" + "-" * 70)
        print("TOP DOMAINS")
        print("-" * 70)
        top_domains = sorted(
            analysis['domain_counts'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]
        for domain, count in top_domains:
            active_marker = "🔵" if self._is_domain_active(domain, analysis) else "⚪"
            print(f"{active_marker} {domain}: {count} queries")

        print("\n🔵 = Active chat indicator")
        print("⚪ = Passive loading")

        # Privacy Analysis
        privacy = analysis.get('privacy_analysis', {})
        if privacy.get('privacy_features_detected'):
            print("\n" + "-" * 70)
            print("PRIVACY FEATURES DETECTED")
            print("-" * 70)
            for indicator in privacy.get('indicators', []):
                print(f"  🔒 {indicator}")

            if privacy.get('device_ips'):
                print("\n  Source IP Details:")
                for device_id, ips in privacy['device_ips'].items():
                    print(f"    Device {device_id}: {len(ips)} IPs - {', '.join(ips)}")

        print("\n" + "=" * 70)

    def _is_domain_active(self, domain: str, analysis: Dict) -> bool:
        """Check if domain appears in active indicators"""
        return any(
            ind['domain'] == domain
            for ind in analysis['active_indicators']
        )


def main():
    """Main execution"""
    analyzer = FacebookAnalyzer()

    try:
        analyzer.connect()

        # Analyze last 24 hours
        analysis = analyzer.analyze_usage(hours=24)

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
