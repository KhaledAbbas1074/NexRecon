"""SQLite scan history storage and diff analysis."""

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from contextlib import contextmanager

from nexrecon.config import get_project_root


class ScanDatabase:
    """SQLite database for storing and querying scan history.

    Supports scan persistence, history queries, and diff analysis
    between consecutive scans of the same target.
    """

    def __init__(self, db_path=None):
        if db_path is None:
            db_path = get_project_root() / "autorecon.db"
        self.db_path = Path(db_path)
        self._init_tables()

    @contextmanager
    def _connect(self):
        """Context manager for database connections with auto-commit/rollback."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_tables(self):
        """Create database tables if they don't exist."""
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_ip TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    nmap_args TEXT DEFAULT '',
                    xml_path TEXT DEFAULT '',
                    report_path TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    os_guess TEXT DEFAULT '',
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );

                CREATE TABLE IF NOT EXISTS ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT DEFAULT 'tcp',
                    state TEXT DEFAULT 'open',
                    service TEXT DEFAULT '',
                    version TEXT DEFAULT '',
                    FOREIGN KEY (host_id) REFERENCES hosts(id)
                );

                CREATE TABLE IF NOT EXISTS cves (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    port_id INTEGER NOT NULL,
                    cve_id TEXT NOT NULL,
                    cvss_score REAL DEFAULT 0.0,
                    vector_type TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    FOREIGN KEY (port_id) REFERENCES ports(id)
                );

                CREATE TABLE IF NOT EXISTS diffs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    prev_scan_id INTEGER NOT NULL,
                    diff_type TEXT NOT NULL,
                    detail_json TEXT DEFAULT '{}',
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                );
            """)

    def save_scan(self, host_result, vuln_reports=None, nmap_args="", xml_path="", report_path=""):
        """Save scan results to the database.

        Returns:
            int: The scan_id of the saved scan.
        """
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (target_ip, timestamp, nmap_args, xml_path, report_path) "
                "VALUES (?, ?, ?, ?, ?)",
                (host_result.ip, datetime.now().isoformat(), nmap_args, str(xml_path), str(report_path))
            )
            scan_id = cursor.lastrowid

            cursor = conn.execute(
                "INSERT INTO hosts (scan_id, ip, hostname, os_guess) VALUES (?, ?, ?, ?)",
                (scan_id, host_result.ip, host_result.hostname, host_result.os_guess)
            )
            host_id = cursor.lastrowid

            for port_info in host_result.ports:
                cursor = conn.execute(
                    "INSERT INTO ports (host_id, port, protocol, state, service, version) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (host_id, port_info.port, port_info.protocol, port_info.state,
                     port_info.service, port_info.version)
                )
                port_id = cursor.lastrowid

                if vuln_reports:
                    for report in vuln_reports:
                        if report.port == port_info.port:
                            for cve in report.cves:
                                conn.execute(
                                    "INSERT INTO cves (port_id, cve_id, cvss_score, vector_type, description) "
                                    "VALUES (?, ?, ?, ?, ?)",
                                    (port_id, cve.cve_id, cve.cvss_score,
                                     cve.vector_type, cve.description)
                                )

        return scan_id

    def list_scans(self, target_ip=None, limit=20):
        """List scan history, optionally filtered by target IP."""
        with self._connect() as conn:
            if target_ip:
                rows = conn.execute(
                    "SELECT * FROM scans WHERE target_ip = ? ORDER BY timestamp DESC LIMIT ?",
                    (target_ip, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?",
                    (limit,)
                ).fetchall()
        return [dict(row) for row in rows]

    def get_last_scan(self, target_ip):
        """Get the most recent scan for a given target IP."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE target_ip = ? ORDER BY timestamp DESC LIMIT 1",
                (target_ip,)
            ).fetchone()
        return dict(row) if row else None

    def get_scan_ports(self, scan_id):
        """Get all ports found in a specific scan."""
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT p.port, p.protocol, p.state, p.service, p.version
                FROM ports p
                JOIN hosts h ON p.host_id = h.id
                WHERE h.scan_id = ?
                ORDER BY p.port
            """, (scan_id,)).fetchall()
        return [dict(row) for row in rows]

    def compute_diff(self, target_ip):
        """Compare the two most recent scans of a target.

        Returns dict with new_ports, closed_ports, and changed_versions,
        or None if fewer than 2 scans exist.
        """
        scans = self.list_scans(target_ip, limit=2)
        if len(scans) < 2:
            return None

        current_scan = scans[0]
        previous_scan = scans[1]

        current_ports = {p["port"]: p for p in self.get_scan_ports(current_scan["id"])}
        previous_ports = {p["port"]: p for p in self.get_scan_ports(previous_scan["id"])}

        diff = {
            "current_scan_id": current_scan["id"],
            "previous_scan_id": previous_scan["id"],
            "current_timestamp": current_scan["timestamp"],
            "previous_timestamp": previous_scan["timestamp"],
            "new_ports": [],
            "closed_ports": [],
            "changed_versions": [],
        }

        for port_num, port_data in current_ports.items():
            if port_num not in previous_ports:
                diff["new_ports"].append(port_data)

        for port_num, port_data in previous_ports.items():
            if port_num not in current_ports:
                diff["closed_ports"].append(port_data)

        for port_num in current_ports:
            if port_num in previous_ports:
                curr_ver = current_ports[port_num]["version"]
                prev_ver = previous_ports[port_num]["version"]
                if curr_ver != prev_ver:
                    diff["changed_versions"].append({
                        "port": port_num,
                        "old_version": prev_ver,
                        "new_version": curr_ver,
                    })

        if diff["new_ports"] or diff["closed_ports"] or diff["changed_versions"]:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO diffs (scan_id, prev_scan_id, diff_type, detail_json) "
                    "VALUES (?, ?, ?, ?)",
                    (current_scan["id"], previous_scan["id"], "full", json.dumps(diff))
                )

        return diff
