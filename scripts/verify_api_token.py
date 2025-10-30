#!/usr/bin/env python3
"""
API Token Verification Script
Tests if the configured API token is valid and has proper access
"""

import sys
import requests
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from config_manager import get_config


def test_api_token():
    """Test API token against ControlD API endpoints"""

    print("\n" + "="*60)
    print("CONTROLD API TOKEN VERIFICATION")
    print("="*60 + "\n")

    config = get_config()
    token = config.get('api.token')

    # Test 1: Standard API endpoint
    print("Test 1: Standard API Authentication")
    print("-" * 60)

    try:
        response = requests.get(
            'https://api.controld.com/users',
            headers={'Authorization': f'Bearer {token}'},
            timeout=10
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            print("✅ Token is valid!")
            data = response.json()
            print(f"User ID: {data.get('body', {}).get('PK', 'N/A')}")
            print(f"Email: {data.get('body', {}).get('email', 'N/A')}")
        elif response.status_code == 401:
            print("❌ Token is invalid or expired")
            print("   Generate a new token at: https://controld.com/dashboard/api")
            return 1
        else:
            print(f"⚠️  Unexpected status: {response.status_code}")
            print(f"Response: {response.text[:200]}")

    except requests.RequestException as e:
        print(f"❌ Connection error: {e}")
        return 1

    print()

    # Test 2: Analytics endpoints
    print("Test 2: Analytics Endpoints Access")
    print("-" * 60)

    try:
        # Test analytics/levels endpoint
        response = requests.get(
            'https://api.controld.com/analytics/levels',
            headers={'Authorization': f'Bearer {token}'},
            timeout=10
        )

        print(f"Status Code: {response.status_code}")

        if response.status_code == 200:
            print("✅ Analytics access granted!")
            data = response.json()
            if 'body' in data:
                print(f"Available log levels: {data.get('body', {})}")
        else:
            print(f"⚠️  Analytics status: {response.status_code}")

    except requests.RequestException as e:
        print(f"⚠️  Analytics test failed: {e}")

    print()

    # Test 3: Check analytics endpoint ID configuration
    print("Test 3: Analytics Endpoint Configuration")
    print("-" * 60)

    endpoint_id = config.get('api.analytics_endpoint_id')

    if endpoint_id == "REPLACE_WITH_YOUR_ANALYTICS_ENDPOINT_ID":
        print("⚠️  Analytics endpoint ID not configured yet")
        print("   Follow: API_ENDPOINT_DISCOVERY.md to find your endpoint ID")
    else:
        print(f"✅ Analytics endpoint ID configured: {endpoint_id}")
        analytics_url = config.get_api_url()
        print(f"   Analytics URL: {analytics_url}")

    print()
    print("="*60)
    print("VERIFICATION COMPLETE")
    print("="*60 + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(test_api_token())
