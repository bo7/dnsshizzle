#!/usr/bin/env python3
"""
Configuration Manager for DNS Pattern Analysis System
Handles loading, validation, and access to configuration settings
"""

import json
import os
from pathlib import Path
from typing import Dict, Any, Optional


class ConfigurationError(Exception):
    """Raised when configuration is invalid or missing"""
    pass


class ConfigManager:
    """Manage application configuration with validation"""

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration manager

        Args:
            config_path: Path to config.json (defaults to ../config/config.json)
        """
        if config_path is None:
            # Default to config/config.json relative to this script
            script_dir = Path(__file__).parent
            config_path = script_dir.parent / "config" / "config.json"

        self.config_path = Path(config_path)
        self.config: Dict[str, Any] = {}
        self._load_config()
        self._validate_config()

    def _load_config(self):
        """Load configuration from JSON file"""
        if not self.config_path.exists():
            raise ConfigurationError(f"Config file not found: {self.config_path}")

        try:
            with open(self.config_path, 'r') as f:
                self.config = json.load(f)
        except json.JSONDecodeError as e:
            raise ConfigurationError(f"Invalid JSON in config file: {e}")
        except Exception as e:
            raise ConfigurationError(f"Failed to load config: {e}")

    def _validate_config(self):
        """Validate required configuration fields"""
        required_sections = ['api', 'database', 'collection', 'retention', 'logging']

        for section in required_sections:
            if section not in self.config:
                raise ConfigurationError(f"Missing required section: {section}")

        # Validate API configuration
        api = self.config['api']
        required_api_fields = ['base_url', 'token', 'analytics_endpoint_id']
        for field in required_api_fields:
            if field not in api or not api[field]:
                raise ConfigurationError(f"Missing required API field: {field}")

        # Warn if analytics_endpoint_id is placeholder
        if api['analytics_endpoint_id'] == "REPLACE_WITH_YOUR_ANALYTICS_ENDPOINT_ID":
            print("⚠️  WARNING: analytics_endpoint_id is not configured!")
            print("   Find it by inspecting network requests in ControlD Activity Log")

        # Validate database path
        db_path = self.config['database']['path']
        db_dir = os.path.dirname(db_path)
        if not os.path.exists(db_dir):
            print(f"⚠️  WARNING: Database directory does not exist: {db_dir}")

        # Validate retention settings
        if self.config['retention']['days'] < 1:
            raise ConfigurationError("Retention days must be at least 1")

    def get(self, key_path: str, default: Any = None) -> Any:
        """
        Get configuration value by dot-notation path

        Args:
            key_path: Dot-separated path (e.g., 'api.token')
            default: Default value if key not found

        Returns:
            Configuration value or default
        """
        keys = key_path.split('.')
        value = self.config

        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default

        return value

    def get_api_config(self) -> Dict[str, Any]:
        """Get API configuration section"""
        return self.config.get('api', {})

    def get_database_config(self) -> Dict[str, Any]:
        """Get database configuration section"""
        return self.config.get('database', {})

    def get_collection_config(self) -> Dict[str, Any]:
        """Get data collection configuration section"""
        return self.config.get('collection', {})

    def get_retention_config(self) -> Dict[str, Any]:
        """Get data retention configuration section"""
        return self.config.get('retention', {})

    def get_logging_config(self) -> Dict[str, Any]:
        """Get logging configuration section"""
        return self.config.get('logging', {})

    def get_analysis_config(self) -> Dict[str, Any]:
        """Get analysis configuration section"""
        return self.config.get('analysis', {})

    def get_api_url(self) -> str:
        """Build complete API base URL"""
        api = self.get_api_config()
        endpoint_id = api.get('analytics_endpoint_id')
        base_url = api.get('base_url')
        return f"https://{endpoint_id}.{base_url}"

    def get_api_headers(self) -> Dict[str, str]:
        """Get API authentication headers"""
        api = self.get_api_config()
        return {
            'Authorization': f"Bearer {api.get('token')}",
            'Content-Type': 'application/json'
        }

    def update_analytics_endpoint(self, endpoint_id: str):
        """
        Update analytics endpoint ID and save to file

        Args:
            endpoint_id: New analytics endpoint ID
        """
        self.config['api']['analytics_endpoint_id'] = endpoint_id

        try:
            with open(self.config_path, 'w') as f:
                json.dump(self.config, f, indent=2)
            print(f"✅ Updated analytics_endpoint_id: {endpoint_id}")
        except Exception as e:
            raise ConfigurationError(f"Failed to update config file: {e}")

    def display_config(self, mask_token: bool = True):
        """
        Display current configuration

        Args:
            mask_token: Whether to mask API token in output
        """
        display_config = self.config.copy()

        if mask_token and 'api' in display_config:
            token = display_config['api'].get('token', '')
            if token:
                display_config['api']['token'] = token[:10] + '...' + token[-10:]

        print("\n" + "="*60)
        print("CURRENT CONFIGURATION")
        print("="*60)
        print(json.dumps(display_config, indent=2))
        print("="*60 + "\n")

    def __repr__(self):
        return f"ConfigManager(config_path='{self.config_path}')"


# Singleton instance for global access
_config_instance: Optional[ConfigManager] = None


def get_config(config_path: Optional[str] = None) -> ConfigManager:
    """
    Get singleton configuration manager instance

    Args:
        config_path: Optional path to config file (only used on first call)

    Returns:
        ConfigManager instance
    """
    global _config_instance

    if _config_instance is None:
        _config_instance = ConfigManager(config_path)

    return _config_instance


def main():
    """Test configuration loading and display"""
    try:
        config = get_config()
        config.display_config(mask_token=True)

        print("API URL:", config.get_api_url())
        print("Database Path:", config.get('database.path'))
        print("Retention Days:", config.get('retention.days'))
        print("Collection Interval:", config.get('collection.interval_minutes'), "minutes")

        print("\n✅ Configuration loaded successfully")
        return 0

    except ConfigurationError as e:
        print(f"\n❌ Configuration Error: {e}")
        return 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
