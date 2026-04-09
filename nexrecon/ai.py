"""NVD CVE lookup with CPE matching, Gemini AI analysis, and heuristic classification."""

import json
import re
import time
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import requests

from nexrecon.config import get_config, get_project_root


# Data Models

@dataclass
class CVEResult:
    """A single CVE with scoring and classification metadata."""
    cve_id: str
    cvss_score: float
    description: str
    vector_type: str = ""
    explanation: str = ""
    exploit_likelihood: str = ""


@dataclass
class VulnerabilityReport:
    """Groups all CVE findings for a specific port/service."""
    port: int
    service: str
    version: str
    cves: List[CVEResult] = field(default_factory=list)


# NVD API Client

class NVDClient:
    """Queries the NIST NVD API v2 for CVE data using CPE-based matching.

    Implements rate limiting, CPE string construction from Nmap output,
    and relevance filtering to reduce false positives.
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # Maps Nmap product names to (vendor, product) CPE tuples.
    CPE_VENDOR_MAP = {
        "openssh": ("openbsd", "openssh"),
        "apache httpd": ("apache", "http_server"),
        "apache": ("apache", "http_server"),
        "nginx": ("f5", "nginx"),
        "mysql": ("oracle", "mysql"),
        "mariadb": ("mariadb", "mariadb"),
        "postgresql": ("postgresql", "postgresql"),
        "microsoft iis": ("microsoft", "internet_information_services"),
        "iis": ("microsoft", "internet_information_services"),
        "vsftpd": ("vsftpd_project", "vsftpd"),
        "proftpd": ("proftpd_project", "proftpd"),
        "pure-ftpd": ("pureftpd", "pure-ftpd"),
        "samba": ("samba", "samba"),
        "openssl": ("openssl", "openssl"),
        "tomcat": ("apache", "tomcat"),
        "lighttpd": ("lighttpd", "lighttpd"),
        "exim": ("exim", "exim"),
        "postfix": ("postfix", "postfix"),
        "dovecot": ("dovecot", "dovecot"),
        "bind": ("isc", "bind"),
        "php": ("php", "php"),
        "wordpress": ("wordpress", "wordpress"),
        "drupal": ("drupal", "drupal"),
        "joomla": ("joomla", "joomla\\!"),
        "jenkins": ("jenkins", "jenkins"),
        "redis": ("redis", "redis"),
        "mongodb": ("mongodb", "mongodb"),
        "elasticsearch": ("elastic", "elasticsearch"),
        "rabbitmq": ("vmware", "rabbitmq"),
        "cups": ("apple", "cups"),
    }

    def __init__(self):
        config = get_config()
        nvd_config = config.get("nvd", {})
        self.api_key = nvd_config.get("api_key", "")
        self.cvss_threshold = nvd_config.get("cvss_threshold", 7.0)
        self._request_timestamps = []
        self._max_requests = 50 if self.api_key else 5
        self._window_seconds = 30

    def _rate_limit(self):
        """Enforce NVD API rate limits (5/30s without key, 50/30s with)."""
        now = time.time()
        self._request_timestamps = [
            ts for ts in self._request_timestamps
            if now - ts < self._window_seconds
        ]
        if len(self._request_timestamps) >= self._max_requests:
            oldest = self._request_timestamps[0]
            sleep_time = self._window_seconds - (now - oldest) + 0.5
            if sleep_time > 0:
                print(f"    [~] NVD rate limit reached, waiting {sleep_time:.1f}s...")
                time.sleep(sleep_time)
        self._request_timestamps.append(time.time())

    def _build_cpe(self, product, version_str):
        """Build a CPE 2.3 string from Nmap product name and version.

        Example: ("OpenSSH", "6.6.1p1 Ubuntu") -> "cpe:2.3:a:openbsd:openssh:6.6.1:*:*:*:*:*:*:*"
        """
        product_lower = product.lower().strip()
        vendor, cpe_product = None, None

        for key, (v, p) in self.CPE_VENDOR_MAP.items():
            if key in product_lower:
                vendor, cpe_product = v, p
                break

        if not vendor:
            return None

        version_match = re.match(r'(\d+(?:\.\d+)*)', version_str)
        if not version_match:
            return None

        clean_version = version_match.group(1)
        return f"cpe:2.3:a:{vendor}:{cpe_product}:{clean_version}:*:*:*:*:*:*:*"

    def _extract_version_from_nmap(self, version_string):
        """Split Nmap version string into (product, version) tuple.

        Example: "OpenSSH 6.6.1p1 Ubuntu 2ubuntu2" -> ("OpenSSH", "6.6.1p1 Ubuntu 2ubuntu2")
        """
        if not version_string:
            return None, None

        match = re.match(r'^([a-zA-Z][a-zA-Z\s\-]*?)\s+(\d.*)$', version_string.strip())
        if match:
            return match.group(1).strip(), match.group(2).strip()

        return version_string.strip(), ""

    def search_cves(self, service, version):
        """Search NVD for CVEs using CPE match, with keyword fallback.

        Strategy:
        1. Build CPE string and query with cpeName (most accurate)
        2. Fall back to keyword search with relevance filtering
        """
        if not version and not service:
            return []

        product, ver_str = self._extract_version_from_nmap(version)

        target_vendor, target_product = None, None
        cpe_string = None

        if product and ver_str:
            cpe_string = self._build_cpe(product, ver_str)
            if cpe_string:
                parts = cpe_string.split(":")
                if len(parts) >= 5:
                    target_vendor = parts[3]
                    target_product = parts[4]

        # Phase 1: CPE-based search
        if cpe_string:
            print(f"    [*] Querying NVD with CPE: {cpe_string}")
            results = self._query_nvd({"cpeName": cpe_string})
            if results and target_vendor and target_product:
                results = self._validate_cve_relevance(
                    results, target_vendor, target_product,
                    target_product.replace("_", " ")
                )
            if results:
                return results

        # Phase 2: Keyword fallback with relevance filtering
        if product:
            ver_match = re.match(r'(\d+(?:\.\d+)*)', ver_str) if ver_str else None
            clean_keyword = f"{product} {ver_match.group(1)}" if ver_match else product
        else:
            clean_keyword = service

        print(f"    [*] Querying NVD with keyword: {clean_keyword}")
        results = self._query_nvd({"keywordSearch": clean_keyword})

        if results and target_vendor and target_product:
            filtered = self._validate_cve_relevance(
                results, target_vendor, target_product, clean_keyword
            )
            dropped = len(results) - len(filtered)
            if dropped > 0:
                print(f"    [*] Filtered out {dropped} irrelevant CVEs")
            return filtered

        return results

    def _validate_cve_relevance(self, cves, target_vendor, target_product, keyword):
        """Filter CVEs to only those relevant to the target product.

        Removes false positives where NVD keyword/CPE matching returns CVEs
        for unrelated products that happen to mention similar terms.
        """
        product_names = {
            target_product.replace("_", " "),
            target_vendor,
            keyword.split()[0].lower(),
        }

        false_positive_indicators = [
            "ragnarok", "joomla", "wordpress", "drupal",
            "control panel", "webmail",
        ]

        filtered = []
        for cve in cves:
            desc_lower = cve.description.lower()
            if any(name in desc_lower for name in product_names):
                is_false_positive = any(
                    indicator in desc_lower and indicator not in target_product.lower()
                    for indicator in false_positive_indicators
                )
                if not is_false_positive:
                    filtered.append(cve)

        return filtered

    def _query_nvd(self, params):
        """Make an HTTP GET request to the NVD API."""
        self._rate_limit()

        try:
            params["resultsPerPage"] = 20

            headers = {}
            if self.api_key:
                headers["apiKey"] = self.api_key

            response = requests.get(
                self.BASE_URL, params=params,
                headers=headers, timeout=30
            )

            if response.status_code == 403:
                print("    [!] NVD API rate limited. Waiting and retrying...")
                time.sleep(self._window_seconds)
                return self._query_nvd(params)

            if response.status_code != 200:
                print(f"    [!] NVD API returned status {response.status_code}")
                return []

            return self._parse_nvd_response(response.json())

        except requests.exceptions.Timeout:
            print("    [!] NVD API request timed out")
            return []
        except requests.exceptions.ConnectionError:
            print("    [!] Could not connect to NVD API")
            return []
        except Exception as e:
            print(f"    [!] NVD API error: {e}")
            return []

    def _parse_nvd_response(self, data):
        """Extract CVE records from NVD JSON response, filtered by CVSS threshold."""
        cves = []

        for vuln_wrapper in data.get("vulnerabilities", []):
            cve_data = vuln_wrapper.get("cve", {})
            cve_id = cve_data.get("id", "")

            description = ""
            for desc in cve_data.get("descriptions", []):
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break

            cvss_score = self._extract_cvss_score(cve_data)
            if cvss_score < self.cvss_threshold:
                continue

            cves.append(CVEResult(
                cve_id=cve_id,
                cvss_score=cvss_score,
                description=description[:500],
            ))

        return cves

    def _extract_cvss_score(self, cve_data):
        """Extract best available CVSS score (v3.1 -> v3.0 -> v2)."""
        metrics = cve_data.get("metrics", {})

        for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for metric in metrics.get(version_key, []):
                score = metric.get("cvssData", {}).get("baseScore")
                if score is not None:
                    return float(score)

        return 0.0


# Gemini AI Analyzer

class GeminiAnalyzer:
    """Uses Google Gemini to classify and explain CVEs in scan context.

    Gemini does NOT generate CVE data -- it enriches real NVD data with
    exploit classification, likelihood assessment, and contextual explanation.
    """

    SYSTEM_PROMPT = (
        "You are a vulnerability analyst. You will receive structured scan data "
        "and CVE information from the NVD. Return ONLY valid JSON in this exact "
        "schema: {\"vulnerabilities\": [{\"port\": <int>, \"service\": \"<str>\", "
        "\"cve_id\": \"<str>\", \"cvss_score\": <float>, \"vector_type\": \"<str>\", "
        "\"explanation\": \"<str>\", \"exploit_likelihood\": \"<str>\"}]}. "
        "vector_type must be one of: RCE, LPE, Info Disclosure, DoS. "
        "exploit_likelihood must be one of: High, Medium, Low. "
        "Do not include any text outside the JSON object."
    )

    def __init__(self):
        config = get_config()
        gemini_config = config.get("gemini", {})
        self.api_key = gemini_config.get("api_key", "")
        self.model_name = gemini_config.get("model", "gemini-2.0-flash")
        self._model = None

    def _get_model(self):
        """Lazily initialize the Gemini model."""
        if self._model is None:
            if not self.api_key or self.api_key == "YOUR_KEY_HERE":
                raise ValueError(
                    "Gemini API key not configured!\n"
                    "Set GEMINI_API_KEY env var or gemini.api_key in config.yaml"
                )
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            self._model = genai.GenerativeModel(
                model_name=self.model_name,
                system_instruction=self.SYSTEM_PROMPT,
            )
        return self._model

    def analyze(self, host_data, cve_results):
        """Send scan data + NVD CVEs to Gemini for expert analysis.

        Returns:
            List[dict]: Analyzed vulnerabilities with explanations.
        """
        if not cve_results:
            return []

        model = self._get_model()
        prompt = self._build_prompt(host_data, cve_results)

        try:
            print("    [*] Sending data to Gemini for analysis...")
            response = model.generate_content(prompt)
            return self._parse_gemini_response(response.text)
        except Exception as e:
            print(f"    [!] Gemini analysis failed: {e}")
            return []

    def _build_prompt(self, host_data, cve_results):
        """Construct the analysis prompt with scan and CVE context."""
        cve_summary = []
        for port, cves in cve_results.items():
            for cve in cves:
                cve_summary.append({
                    "port": port,
                    "cve_id": cve.cve_id,
                    "cvss_score": cve.cvss_score,
                    "description": cve.description,
                })

        return (
            f"Analyze the following scan results and CVE data.\n\n"
            f"SCAN DATA:\n{json.dumps(host_data, indent=2)}\n\n"
            f"CVE DATA FROM NVD:\n{json.dumps(cve_summary, indent=2)}\n\n"
            f"For each CVE, classify the vector_type (RCE/LPE/Info Disclosure/DoS), "
            f"explain why it's relevant to this specific target, and rate exploit "
            f"likelihood (High/Medium/Low). Return JSON only."
        )

    def _parse_gemini_response(self, response_text):
        """Parse Gemini's JSON response, handling markdown code fences."""
        text = response_text.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            lines = [l for l in lines if not l.strip().startswith("```")]
            text = "\n".join(lines)

        try:
            data = json.loads(text)
            return data.get("vulnerabilities", [])
        except json.JSONDecodeError:
            start = text.find("{")
            end = text.rfind("}") + 1
            if start != -1 and end > start:
                try:
                    data = json.loads(text[start:end])
                    return data.get("vulnerabilities", [])
                except json.JSONDecodeError:
                    pass
            print("    [!] Could not parse Gemini response as JSON")
            return []

    def _fallback_results(self, cve_results):
        """Return CVEs without AI analysis when Gemini is unavailable."""
        results = []
        for port, cves in cve_results.items():
            for cve in cves:
                results.append({
                    "port": port,
                    "service": "",
                    "cve_id": cve.cve_id,
                    "cvss_score": cve.cvss_score,
                    "vector_type": "Unknown",
                    "explanation": cve.description,
                    "exploit_likelihood": "Unknown",
                })
        return results


# Vulnerability Cache

class VulnerabilityCache:
    """Disk-backed cache for NVD results, keyed by service:version."""

    def __init__(self, cache_path=None):
        if cache_path is None:
            cache_path = get_project_root() / "cache.json"
        self.cache_path = Path(cache_path)
        self._cache = self._load_cache()

    def _load_cache(self):
        if self.cache_path.exists():
            try:
                with open(self.cache_path, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}

    def _save_cache(self):
        try:
            with open(self.cache_path, "w") as f:
                json.dump(self._cache, f, indent=2)
        except IOError as e:
            print(f"    [!] Failed to save cache: {e}")

    def _make_key(self, service, version):
        return f"{service}:{version}".lower().strip()

    def get(self, service, version):
        key = self._make_key(service, version)
        cached = self._cache.get(key)
        if cached:
            print(f"    [+] Cache hit for {service} {version}")
        return cached

    def set(self, service, version, results):
        key = self._make_key(service, version)
        serializable = []
        for cve in results:
            if isinstance(cve, CVEResult):
                serializable.append({
                    "cve_id": cve.cve_id,
                    "cvss_score": cve.cvss_score,
                    "description": cve.description,
                    "vector_type": cve.vector_type,
                })
            else:
                serializable.append(cve)
        self._cache[key] = serializable
        self._save_cache()


# Searchsploit Integration

def search_exploitdb(service_version):
    """Cross-reference with searchsploit (Exploit-DB) if available."""
    if not shutil.which("searchsploit"):
        return []

    try:
        result = subprocess.run(
            ["searchsploit", "--json", service_version],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode == 0:
            data = json.loads(result.stdout)
            return [e.get("Title", "") for e in data.get("RESULTS_EXPLOIT", [])]
    except Exception:
        pass

    return []


# Heuristic Classification

def _classify_cve_from_description(description):
    """Classify CVE vector type and exploit likelihood from description keywords.

    Used as a baseline when Gemini is unavailable. Gemini results
    override these heuristics when available.
    """
    desc_lower = description.lower()

    if any(kw in desc_lower for kw in ["remote code execution", "execute arbitrary code",
                                        "command injection", "code execution", "rce",
                                        "execute commands", "arbitrary commands"]):
        return "RCE", "High"
    elif any(kw in desc_lower for kw in ["privilege escalation", "gain privileges",
                                          "escalate privileges", "root access",
                                          "local privilege", "unauthorized access"]):
        return "LPE", "High"
    elif any(kw in desc_lower for kw in ["denial of service", "crash", "dos",
                                          "infinite loop", "resource exhaustion",
                                          "memory consumption", "null pointer"]):
        return "DoS", "Medium"
    elif any(kw in desc_lower for kw in ["information disclosure", "sensitive information",
                                          "directory traversal", "path traversal",
                                          "read arbitrary", "bypass authentication",
                                          "information leak", "enumerate"]):
        return "Info Disclosure", "Medium"
    else:
        return "Other", "Low"


# Main Analysis Pipeline

def analyze_host(host_result, use_ai=True):
    """Full analysis pipeline: NVD lookup -> heuristic classification -> optional Gemini enrichment.

    Returns:
        List[VulnerabilityReport]: One per port with classified CVE findings.
    """
    nvd_client = NVDClient()
    cache = VulnerabilityCache()
    reports = []
    all_cves = {}

    print(f"\n[*] Analyzing {host_result.ip} ({len(host_result.ports)} open ports)")

    for port_info in host_result.ports:
        print(f"\n  [*] Port {port_info.port}/{port_info.protocol} - {port_info.service}")

        # Check cache first
        cached = cache.get(port_info.service, port_info.version)
        if cached:
            cves = [
                CVEResult(
                    cve_id=c["cve_id"],
                    cvss_score=c["cvss_score"],
                    description=c["description"],
                    vector_type=c.get("vector_type", ""),
                    exploit_likelihood=c.get("exploit_likelihood", ""),
                )
                for c in cached
            ]
        else:
            cves = nvd_client.search_cves(port_info.service, port_info.version)
            if cves:
                cache.set(port_info.service, port_info.version, cves)

        # Apply heuristic classification as baseline
        for cve in cves:
            if not cve.vector_type or cve.vector_type in ("", "Unknown"):
                cve.vector_type, cve.exploit_likelihood = _classify_cve_from_description(cve.description)

        if cves:
            all_cves[port_info.port] = cves
            print(f"    [+] Found {len(cves)} CVEs (CVSS >= {nvd_client.cvss_threshold})")

            exploits = search_exploitdb(port_info.version)
            if exploits:
                print(f"    [+] Found {len(exploits)} exploits in Exploit-DB")

        reports.append(VulnerabilityReport(
            port=port_info.port,
            service=port_info.service,
            version=port_info.version,
            cves=cves,
        ))

    # Gemini AI enrichment (overrides heuristic classifications)
    if use_ai and all_cves:
        try:
            analyzer = GeminiAnalyzer()
            print("\n[*] Running Gemini AI analysis...")
            ai_results = analyzer.analyze(host_result.to_dict(), all_cves)

            if ai_results:
                merged = 0
                for ai_vuln in ai_results:
                    port = ai_vuln.get("port")
                    cve_id = ai_vuln.get("cve_id")
                    for report in reports:
                        if report.port == port:
                            for cve in report.cves:
                                if cve.cve_id == cve_id:
                                    cve.vector_type = ai_vuln.get("vector_type", cve.vector_type)
                                    cve.explanation = ai_vuln.get("explanation", "")
                                    cve.exploit_likelihood = ai_vuln.get("exploit_likelihood", cve.exploit_likelihood)
                                    merged += 1
                print(f"    [+] Gemini enriched {merged} CVEs")
            else:
                print("    [!] Gemini returned no results, using heuristic classification")
        except Exception as e:
            print(f"\n[!] AI analysis skipped: {e}")
            print("    [*] Using heuristic classification (from CVE descriptions)")

    return reports
