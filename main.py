"""CLI entry point -- orchestrates the scan-parse-analyze-report pipeline."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from nexrecon import __version__
from nexrecon.config import get_config
from nexrecon.scanner import NmapScanner, ScannerError
from nexrecon.parser import parse_nmap_xml
from nexrecon.ai import analyze_host
from nexrecon.reporter import ReportGenerator, print_live_summary
from nexrecon.database import ScanDatabase
from nexrecon.graph import AssetGraph

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init()
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


def print_banner():
    banner = r"""
     _   _          ____
    | \ | | _____  |  _ \ ___  ___ ___  _ __
    |  \| |/ _ \ \/ / |_) / _ \/ __/ _ \| '_ \
    | |\  |  __/>  <|  _ <  __/ (_| (_) | | | |
    |_| \_|\___/_/\_\_| \_\___|\___|___/|_| |_|
    """
    if HAS_COLOR:
        print(f"{Fore.CYAN}{banner}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}v{__version__}{Style.RESET_ALL} -- Automated Reconnaissance & Vulnerability Analysis")
        print(f"  {Fore.YELLOW}[!] For authorized security testing only.{Style.RESET_ALL}\n")
    else:
        print(banner)
        print(f"  v{__version__} -- Automated Reconnaissance & Vulnerability Analysis")
        print("  [!] For authorized security testing only.\n")


def parse_args():
    parser = argparse.ArgumentParser(
        description="NexRecon -- Automated Reconnaissance & Vulnerability Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py scanme.nmap.org                   # Default scan
  python main.py 10.10.10.1 --profile quick        # Quick scan
  python main.py 10.10.10.0/24 --profile deep      # Deep scan of subnet
  python main.py 10.10.10.1 --no-ai                # Skip Gemini analysis
  python main.py 10.10.10.1 --parse-only scan.xml  # Parse existing XML
        """
    )

    parser.add_argument("target", help="Target IP, hostname, or CIDR range")
    parser.add_argument("--profile", "-p", choices=["quick", "default", "deep"],
                        default="default", help="Scan profile (default: default)")
    parser.add_argument("--cvss-threshold", type=float, default=7.0,
                        help="Minimum CVSS score for CVE reporting (default: 7.0)")
    parser.add_argument("--no-ai", action="store_true",
                        help="Skip Gemini AI analysis (only use NVD data)")
    parser.add_argument("--no-graph", action="store_true",
                        help="Skip asset graph generation")
    parser.add_argument("--parse-only", metavar="XML_FILE",
                        help="Skip scanning, parse an existing Nmap XML file")
    parser.add_argument("--extra-args", help="Additional Nmap arguments")
    parser.add_argument("--version", "-V", action="version",
                        version=f"NexRecon v{__version__}")

    return parser.parse_args()


def main():
    """Execute the 6-stage pipeline: Scan -> Parse -> Analyze -> Report -> Save -> Graph."""
    print_banner()
    args = parse_args()
    config = get_config()

    if args.cvss_threshold != 7.0:
        config["nvd"]["cvss_threshold"] = args.cvss_threshold

    # Stage 1: Scan
    xml_path = None
    nmap_args = ""

    if args.parse_only:
        xml_path = Path(args.parse_only)
        if not xml_path.exists():
            print(f"[x] XML file not found: {xml_path}")
            sys.exit(1)
        print(f"[*] Using existing XML: {xml_path}")
    else:
        try:
            scanner = NmapScanner()
            xml_path = scanner.run_scan(
                target=args.target,
                profile=args.profile,
                extra_args=args.extra_args,
            )
            nmap_args = args.profile
        except ScannerError as e:
            print(f"\n[x] Scan failed: {e}")
            sys.exit(1)

    # Stage 2: Parse
    try:
        print(f"\n[*] Parsing XML results...")
        hosts = parse_nmap_xml(xml_path)
        if not hosts:
            print("[!] No hosts found in scan results. Target may be down.")
            sys.exit(0)
        print(f"[+] Found {len(hosts)} host(s)")
    except Exception as e:
        print(f"\n[x] XML parsing failed: {e}")
        sys.exit(1)

    # Stages 3-6: Analyze, Report, Save, Graph
    db = ScanDatabase()
    reporter = ReportGenerator()

    for host in hosts:
        print(f"\n{'=' * 50}")
        print(f"[*] Processing host: {host.ip}")
        print(f"{'=' * 50}")

        # Stage 3: Analyze
        vuln_reports = []
        if host.ports:
            try:
                vuln_reports = analyze_host(host, use_ai=not args.no_ai)
            except Exception as e:
                print(f"[!] Analysis error (continuing without CVE data): {e}")

        # Stage 4: Report
        try:
            print_live_summary(host, vuln_reports)
            report_path = reporter.generate_report(host, vuln_reports, args.profile)
            print(f"\n[+] Report saved: {report_path}")
        except Exception as e:
            print(f"[!] Report generation error: {e}")
            report_path = ""

        # Stage 5: Save to database
        try:
            scan_id = db.save_scan(
                host_result=host, vuln_reports=vuln_reports,
                nmap_args=nmap_args, xml_path=str(xml_path),
                report_path=str(report_path),
            )
            print(f"[+] Saved to database (scan_id: {scan_id})")

            diff = db.compute_diff(host.ip)
            if diff:
                if diff["new_ports"]:
                    print(f"[!] NEW PORTS since last scan: "
                          f"{[p['port'] for p in diff['new_ports']]}")
                if diff["closed_ports"]:
                    print(f"[!] CLOSED PORTS since last scan: "
                          f"{[p['port'] for p in diff['closed_ports']]}")
                if diff["changed_versions"]:
                    for change in diff["changed_versions"]:
                        print(f"[!] VERSION CHANGE on port {change['port']}: "
                              f"{change['old_version']} -> {change['new_version']}")
        except Exception as e:
            print(f"[!] Database error: {e}")

        # Stage 6: Graph
        if not args.no_graph:
            try:
                graph = AssetGraph()
                graph.build_graph(host, vuln_reports)
                graph.export_png()
            except Exception as e:
                print(f"[!] Graph generation error: {e}")

    print(f"\n[+] NexRecon scan complete!")


if __name__ == "__main__":
    main()
