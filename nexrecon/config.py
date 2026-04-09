"""Configuration loader with environment variable overrides."""

import os
from pathlib import Path

import yaml

_config = None
PROJECT_ROOT = Path(__file__).parent.parent


def get_config(config_path=None):
    """Load configuration from YAML, applying environment variable overrides.

    Uses singleton pattern to avoid redundant disk reads. Environment
    variables GEMINI_API_KEY and NVD_API_KEY override config.yaml values.
    """
    global _config

    if _config is not None:
        return _config

    if config_path is None:
        config_path = PROJECT_ROOT / "config.yaml"

    with open(config_path, "r") as f:
        _config = yaml.safe_load(f)

    # Environment variable overrides (keeps secrets out of config files)
    env_gemini_key = os.environ.get("GEMINI_API_KEY")
    if env_gemini_key:
        _config["gemini"]["api_key"] = env_gemini_key

    env_nvd_key = os.environ.get("NVD_API_KEY")
    if env_nvd_key:
        _config["nvd"]["api_key"] = env_nvd_key

    # Ensure output directories exist
    reports_dir = PROJECT_ROOT / _config["output"]["reports_dir"]
    scans_dir = PROJECT_ROOT / _config["output"]["scans_dir"]
    reports_dir.mkdir(parents=True, exist_ok=True)
    scans_dir.mkdir(parents=True, exist_ok=True)

    return _config


def get_project_root():
    """Return the absolute path to the project root directory."""
    return PROJECT_ROOT


def reload_config(config_path=None):
    """Force-reload configuration from disk."""
    global _config
    _config = None
    return get_config(config_path)
