"""Markdown report generator and terminal summary output."""

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from nexrecon import __version__
from nexrecon.config import get_config, get_project_root

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init()
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


class ReportGenerator:
    """Generates Markdown reports from scan and analysis data."""

    def __init__(self):
        config = get_config()
        output_config = config.get("output", {})
        self.reports_dir = get_project_root() / output_config.get("reports_dir", "output/")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        templates_dir = get_project_root() / "templates"
        self.env = Environment(
            loader=FileSystemLoader(str(templates_dir)),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def generate_report(self, host_result, vuln_reports, scan_profile="default"):
        """Generate a Markdown report file.

        Returns:
            Path: Path to the generated report file.
        """
        template = self.env.get_template("report.md.j2")

        # Flatten vulnerabilities for the template
        vulnerabilities = []
        for report in vuln_reports:
            for cve in report.cves:
                vulnerabilities.append({
                    "port": report.port,
                    "service": report.service,
                    "cve_id": cve.cve_id,
                    "cvss_score": cve.cvss_score,
                    "vector_type": cve.vector_type,
                    "explanation": cve.explanation,
                    "exploit_likelihood": cve.exploit_likelihood,
                })

        vulnerabilities.sort(key=lambda v: v["cvss_score"], reverse=True)

        report_content = template.render(
            host=host_result,
            vulnerabilities=vulnerabilities,
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            scan_profile=scan_profile,
            version=__version__,
        )

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_ip = host_result.ip.replace("/", "_").replace(":", "_")
        filename = f"{safe_ip}_{timestamp}.md"
        report_path = self.reports_dir / filename

        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_content)

        return report_path


def print_live_summary(host_result, vuln_reports):
    """Print a colorful scan summary to the terminal."""

    def _color(text, color):
        if HAS_COLOR:
            return f"{color}{text}{Style.RESET_ALL}"
        return text

    def _severity_color(score):
        if score >= 9.0:
            return Fore.RED if HAS_COLOR else ""
        elif score >= 7.0:
            return Fore.YELLOW if HAS_COLOR else ""
        else:
            return Fore.GREEN if HAS_COLOR else ""

    print("\n" + "=" * 60)
    print(_color("  NexRecon -- Scan Summary", Fore.CYAN if HAS_COLOR else ""))
    print("=" * 60)

    print(f"\n  Target:  {_color(host_result.ip, Fore.WHITE if HAS_COLOR else '')}")
    if host_result.hostname:
        print(f"  Host:    {host_result.hostname}")
    if host_result.os_guess:
        print(f"  OS:      {host_result.os_guess} ({host_result.os_accuracy}%)")

    print(f"\n  {_color('Open Ports:', Fore.GREEN if HAS_COLOR else '')}")
    print(f"  {'Port':<8} {'Service':<15} {'Version'}")
    print(f"  {'-' * 8} {'-' * 15} {'-' * 30}")
    for port in host_result.ports:
        print(f"  {port.port:<8} {port.service:<15} {port.version}")

    total_cves = sum(len(r.cves) for r in vuln_reports)
    critical = sum(1 for r in vuln_reports for c in r.cves if c.cvss_score >= 9.0)
    high = sum(1 for r in vuln_reports for c in r.cves if 7.0 <= c.cvss_score < 9.0)

    print(f"\n  {_color('Vulnerabilities:', Fore.YELLOW if HAS_COLOR else '')}")
    print(f"  Total: {total_cves}  |  "
          f"{_color(f'Critical: {critical}', Fore.RED if HAS_COLOR else '')}  |  "
          f"{_color(f'High: {high}', Fore.YELLOW if HAS_COLOR else '')}")

    if total_cves > 0:
        print(f"\n  {'CVE ID':<20} {'CVSS':<7} {'Type':<18} {'Port'}")
        print(f"  {'-' * 20} {'-' * 7} {'-' * 18} {'-' * 8}")
        for report in vuln_reports:
            for cve in sorted(report.cves, key=lambda c: c.cvss_score, reverse=True):
                severity_col = _severity_color(cve.cvss_score)
                score_str = f"{cve.cvss_score:.1f}"
                print(f"  {cve.cve_id:<20} "
                      f"{_color(score_str, severity_col):<7} "
                      f"{cve.vector_type or '-':<18} "
                      f"{report.port}")

    print("\n" + "=" * 60)
