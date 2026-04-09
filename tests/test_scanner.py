"""Unit tests for the Nmap scanner (uses mocked subprocess)."""

from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from nexrecon.scanner import (
    NmapScanner,
    NmapNotFoundError,
    InvalidTargetError,
    ScanTimeoutError,
    ScanFailedError,
)


class TestNmapScanner:

    @patch("nexrecon.scanner.get_config")
    def _make_scanner(self, mock_config):
        mock_config.return_value = {
            "nmap": {
                "timeout": 60,
                "profiles": {
                    "quick": "-sV -T4 --top-ports 100",
                    "default": "-sV -sC -T4",
                    "deep": "-sV -sC -A -T4 -p-",
                },
            },
            "output": {"scans_dir": "scans/"},
        }
        return NmapScanner()

    @patch("nexrecon.scanner.get_config")
    def test_nmap_not_installed(self, mock_config):
        mock_config.return_value = {
            "nmap": {"timeout": 60, "profiles": {}},
            "output": {"scans_dir": "scans/"},
        }
        scanner = NmapScanner()

        with patch("nexrecon.scanner.shutil.which", return_value=None):
            with pytest.raises(NmapNotFoundError):
                scanner.run_scan("10.10.10.1")

    def test_invalid_target_empty(self):
        scanner = self._make_scanner()
        with pytest.raises(InvalidTargetError):
            scanner._validate_target("")

    def test_invalid_target_special_chars(self):
        scanner = self._make_scanner()
        with pytest.raises(InvalidTargetError):
            scanner._validate_target("10.10.10.1; rm -rf /")

    def test_valid_targets(self):
        scanner = self._make_scanner()
        scanner._validate_target("10.10.10.1")
        scanner._validate_target("scanme.nmap.org")
        scanner._validate_target("10.10.10.0/24")
        scanner._validate_target("192.168.1.1")

    def test_build_command_default_profile(self):
        scanner = self._make_scanner()
        with patch.object(scanner, "_is_root", return_value=False):
            cmd, xml_path = scanner._build_command("10.10.10.1", profile="default")

        assert "nmap" in cmd
        assert "-sV" in cmd
        assert "-sC" in cmd
        assert "10.10.10.1" in cmd
        assert "-oX" in cmd

    def test_build_command_quick_profile(self):
        scanner = self._make_scanner()
        with patch.object(scanner, "_is_root", return_value=False):
            cmd, xml_path = scanner._build_command("10.10.10.1", profile="quick")

        assert "--top-ports" in cmd
        assert "100" in cmd
