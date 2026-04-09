<p align="center">
  <pre>
     _   _          ____
    | \ | | _____  |  _ \ ___  ___ ___  _ __
    |  \| |/ _ \ \/ / |_) / _ \/ __/ _ \| '_ \
    | |\  |  __/>  <|  _ <  __/ (_| (_) | | | |
    |_| \_|\___/_/\_\_| \_\___|\___|___/|_| |_|
  </pre>
</p>

<h3 align="center">Automated Reconnaissance & Vulnerability Analysis</h3>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/nmap-7.94+-green?logo=nmap&logoColor=white" />
  <img src="https://img.shields.io/badge/Gemini_AI-integrated-orange?logo=google&logoColor=white" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" />
</p>

---

NexRecon automates the initial reconnaissance phase of penetration testing. It orchestrates Nmap scans, correlates results with real CVE data from the National Vulnerability Database, classifies vulnerabilities using heuristic analysis and Google Gemini AI, and generates professional Markdown reports — all in a single command.

> **⚠️ For authorized security testing only.** Always obtain written permission before scanning any target.

## Features

- **Automated Scanning** — Nmap orchestration with predefined profiles (quick / default / deep)
- **CVE Correlation** — CPE-based NVD lookup with false-positive filtering
- **AI-Powered Analysis** — Google Gemini classifies attack vectors (RCE, LPE, DoS) and rates exploit likelihood
- **Heuristic Fallback** — Description-based classification when AI is unavailable
- **Markdown Reports** — Professional reports with vulnerability tables and exploitation paths
- **Scan Diffing** — Compare consecutive scans to detect new ports, closed ports, and version changes
- **Asset Graph** — Visual network map (PNG/GEXF) via NetworkX
- **REST API** — FastAPI wrapper with async scan jobs for automation workflows
- **Scan History** — SQLite database for persistent scan tracking

## Architecture

```
┌─────────────────────────────────────────────────┐
│  FastAPI REST API (api/)                        │
├─────────────────────────────────────────────────┤
│  Core Engine (nexrecon/)                        │
│  ┌──────────┐ ┌──────────┐ ┌──────────────────┐│
│  │scanner.py│→│parser.py │→│     ai.py        ││
│  │  (Nmap)  │ │  (XML)   │ │(NVD + Gemini AI) ││
│  └──────────┘ └──────────┘ └──────────────────┘│
│  ┌──────────┐ ┌──────────┐ ┌──────────────────┐│
│  │database  │ │reporter  │ │    graph.py      ││
│  │(SQLite)  │ │(.md)     │ │  (NetworkX)      ││
│  └──────────┘ └──────────┘ └──────────────────┘│
└─────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.11+
- [Nmap](https://nmap.org/download.html) 7.94+

### Installation

```bash
git clone https://github.com/KhaledAbbas1074/NexRecon.git
cd NexRecon
pip install -r requirements.txt
```

### Configuration

Set your API keys as environment variables (recommended) or in `config.yaml`:

```bash
# Required for AI analysis
export GEMINI_API_KEY="your_gemini_key"

# Optional — increases NVD rate limit from 5 to 50 req/30s
export NVD_API_KEY="your_nvd_key"
```

### Usage

```bash
# Quick scan (top 100 ports)
python main.py scanme.nmap.org --profile quick

# Default scan (version detection + scripts)
python main.py 10.10.10.1

# Deep scan (all 65535 ports + OS detection)
python main.py 10.10.10.1 --profile deep

# Skip AI analysis (NVD + heuristics only)
python main.py 10.10.10.1 --no-ai

# Parse an existing Nmap XML file
python main.py 10.10.10.1 --parse-only scans/existing_scan.xml
```

### Sample Output

```
============================================================
  NexRecon -- Scan Summary
============================================================

  Target:  45.33.32.156
  Host:    scanme.nmap.org

  Open Ports:
  Port     Service         Version
  -------- --------------- ------------------------------
  22       ssh             OpenSSH 6.6.1p1
  80       http            Apache httpd 2.4.7

  Vulnerabilities:
  Total: 9  |  Critical: 2  |  High: 7

  CVE ID               CVSS    Type               Port
  -------------------- ------- ------------------ --------
  CVE-2016-1908        9.8     Other              22
  CVE-2008-3844        9.3     RCE                22
  CVE-2015-5600        8.5     RCE                22
  CVE-2016-10012       7.8     RCE                22
  CVE-2016-10708       7.5     DoS                22
  CVE-2016-10010       7.0     LPE                22
============================================================
```

### REST API

```bash
# Start the API server
uvicorn api.main:app --reload --port 8000

# Submit a scan
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"target": "scanme.nmap.org", "profile": "quick"}'

# Interactive docs at http://localhost:8000/docs
```

## Project Structure

```
NexRecon/
├── nexrecon/              # Core engine
│   ├── scanner.py         # Nmap subprocess orchestration
│   ├── parser.py          # Nmap XML → structured dataclasses
│   ├── ai.py              # NVD CPE lookup + Gemini AI + heuristic classifier
│   ├── database.py        # SQLite scan history & diffing
│   ├── reporter.py        # Jinja2 Markdown report generator
│   ├── graph.py           # NetworkX asset graph (PNG/GEXF)
│   └── config.py          # YAML config with env var overrides
├── api/                   # FastAPI REST API
│   ├── main.py            # Async endpoints with job polling
│   └── models.py          # Pydantic request/response schemas
├── templates/             # Jinja2 report templates
├── tests/                 # Unit tests (14 passing)
├── main.py                # CLI entry point (6-stage pipeline)
├── config.yaml            # Configuration file
└── requirements.txt       # Python dependencies
```

## How It Works

1. **Scan** — Launches Nmap as a subprocess with profile-based flags
2. **Parse** — Extracts hosts, ports, services, and scripts from Nmap XML
3. **Analyze** — Queries NVD using CPE strings, filters false positives, classifies with heuristics + Gemini AI
4. **Report** — Renders a Markdown report with vulnerability tables and exploitation paths
5. **Save** — Persists results to SQLite for history tracking and scan diffing
6. **Graph** — Generates a visual asset map showing Scanner → Target → Ports → Services → CVEs

## Tests

```bash
python -m pytest tests/ -v
# 14 passed
```

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Scanning | Nmap (subprocess) |
| CVE Data | NVD API v2 (CPE matching) |
| AI Analysis | Google Gemini 2.0 Flash |
| Reports | Jinja2 → Markdown |
| Database | SQLite |
| API | FastAPI + Uvicorn |
| Visualization | NetworkX + Matplotlib |
| Configuration | YAML + env var overrides |

## Author

**Khaled Abbas** — [@KhaledAbbas1074](https://github.com/KhaledAbbas1074)

## License

MIT
