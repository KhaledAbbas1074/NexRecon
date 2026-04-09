"""Nmap subprocess orchestration with scan profiles and validation."""

import os
import re
import shutil
import subprocess
import platform
from datetime import datetime
from pathlib import Path
from typing import Optional

from nexrecon.config import get_config, get_project_root


# Custom Exceptions

class ScannerError(Exception):
    """Base exception for all scanner errors."""
    pass

class NmapNotFoundError(ScannerError):
    """Raised when Nmap is not installed or not in PATH."""
    pass

class ScanTimeoutError(ScannerError):
    """Raised when a scan exceeds the configured timeout."""
    pass

class InvalidTargetError(ScannerError):
    """Raised when the target format is invalid."""
    pass

class ScanFailedError(ScannerError):
    """Raised when Nmap exits with a non-zero status."""
    pass


# Scan Profiles — maps friendly names to Nmap flag combinations.
DEFAULT_PROFILES = {
    "quick": "-sV -T4 --top-ports 100",
    "default": "-sV -sC -T4",
    "deep": "-sV -sC -A -T4 -p-",
}


class NmapScanner:
    """Orchestrates Nmap scans via subprocess.

    Usage:
        scanner = NmapScanner()
        xml_path = scanner.run_scan("10.10.10.1", profile="quick")
    """

    def __init__(self):
        config = get_config()
        nmap_config = config.get("nmap", {})
        self.timeout = nmap_config.get("timeout", 300)
        self.profiles = nmap_config.get("profiles", DEFAULT_PROFILES)

        output_config = config.get("output", {})
        self.scans_dir = get_project_root() / output_config.get("scans_dir", "scans/")
        self.scans_dir.mkdir(parents=True, exist_ok=True)

    def _check_nmap_installed(self):
        """Verify Nmap is installed and in PATH."""
        nmap_path = shutil.which("nmap")
        if nmap_path is None:
            raise NmapNotFoundError(
                "Nmap is not installed or not in your system PATH.\n"
                "Install it:\n"
                "  Ubuntu/Debian: sudo apt install nmap\n"
                "  macOS:         brew install nmap\n"
                "  Windows:       https://nmap.org/download.html"
            )
        return nmap_path

    def _validate_target(self, target):
        """Validate target format (IP, CIDR, or hostname)."""
        pattern = r'^[a-zA-Z0-9.\-/:]+$'
        if not target or not re.match(pattern, target):
            raise InvalidTargetError(
                f"Invalid target: '{target}'\n"
                "Expected: IP address, CIDR range, or hostname"
            )

    def _is_root(self):
        """Check for root/admin privileges (needed for SYN scan)."""
        if platform.system() == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        else:
            return os.geteuid() == 0

    def _build_command(self, target, profile="default", extra_args=None, xml_output_path=None):
        """Build the Nmap command as a list (avoids shell injection).

        Returns:
            tuple: (command_list, xml_output_path)
        """
        cmd = ["nmap"]

        profile_args = self.profiles.get(profile, self.profiles["default"])
        cmd.extend(profile_args.split())

        # Fall back to TCP connect scan if not running as root
        if not self._is_root():
            cmd = ["-sT" if arg == "-sS" else arg for arg in cmd]
            if not any(arg.startswith("-s") and arg != "-sV" and arg != "-sC" for arg in cmd):
                pass

        if extra_args:
            cmd.extend(extra_args.split())

        if xml_output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = target.replace("/", "_").replace(":", "_")
            xml_filename = f"{safe_target}_{timestamp}.xml"
            xml_output_path = self.scans_dir / xml_filename

        cmd.extend(["-oX", str(xml_output_path)])
        cmd.append(target)

        return cmd, xml_output_path

    def run_scan(self, target, profile="default", extra_args=None):
        """Execute an Nmap scan and return the path to XML results.

        Args:
            target:     IP address, hostname, or CIDR range.
            profile:    "quick", "default", or "deep".
            extra_args: Additional Nmap flags (optional).

        Returns:
            Path: Path to the generated XML output file.
        """
        self._check_nmap_installed()
        self._validate_target(target)

        cmd, xml_output_path = self._build_command(target, profile, extra_args)

        print(f"\n[*] Running: {' '.join(cmd)}")
        print(f"[*] Profile: {profile}")
        print(f"[*] Timeout: {self.timeout}s")
        print(f"[*] Output:  {xml_output_path}\n")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )

            if result.returncode != 0:
                raise ScanFailedError(
                    f"Nmap exited with code {result.returncode}\n"
                    f"stderr: {result.stderr.strip()}"
                )

            if not xml_output_path.exists():
                raise ScanFailedError(
                    f"Nmap completed but XML output was not created: {xml_output_path}"
                )

            if xml_output_path.stat().st_size == 0:
                raise ScanFailedError(
                    f"Nmap completed but XML output is empty: {xml_output_path}\n"
                    "The target may be unreachable or all ports are filtered."
                )

            print(f"[+] Scan complete! Results saved to: {xml_output_path}")
            return xml_output_path

        except subprocess.TimeoutExpired:
            print(f"[!] Scan timed out after {self.timeout}s")
            if xml_output_path.exists() and xml_output_path.stat().st_size > 0:
                print("[!] Partial results may be available in the XML file")
                return xml_output_path
            else:
                raise ScanTimeoutError(
                    f"Scan timed out after {self.timeout}s with no partial results."
                )

        except FileNotFoundError:
            raise NmapNotFoundError(
                "Nmap binary was found in PATH but could not be executed."
            )

    def get_scan_files(self):
        """List XML scan files, sorted by modification time (newest first)."""
        xml_files = list(self.scans_dir.glob("*.xml"))
        return sorted(xml_files, key=lambda p: p.stat().st_mtime, reverse=True)
