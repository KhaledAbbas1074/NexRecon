# NexRecon

> **Automated Reconnaissance & Vulnerability Analysis Platform**

NexRecon is a command-line reconnaissance tool that automates the initial enumeration phase of penetration testing. It orchestrates Nmap scans, correlates results against real CVE data from the NVD, applies LLM-powered analysis via Google Gemini, and generates professional Markdown reports.

> **For authorized security testing only.** Always obtain written permission before scanning any target.

## Architecture

```
+-------------------------------------------------+
|  Layer 3: n8n Workflow Automation               |
+-------------------------------------------------+
|  Layer 2: FastAPI REST API (api/)               |
+-------------------------------------------------+
|  Layer 1: Core CLI Engine (nexrecon/)           |
|  +----------+ +----------+ +----------+        |
|  |scanner.py|>|parser.py |>|  ai.py   |        |
|  | (Nmap)   | | (XML)    | |(NVD+LLM) |        |
|  +----------+ +----------+ +----------+        |
|       |            |            |               |
|  +----------+ +----------+ +----------+        |
|  |database  | |reporter  | | graph.py |        |
|  |(SQLite)  | |(.md)     | |(NetworkX)|        |
|  +----------+ +----------+ +----------+        |
+-------------------------------------------------+
```

## Quick Start

### Prerequisites
- Python 3.11+
- Nmap 7.94+

### Installation

```bash
git clone https://github.com/yourusername/nexrecon.git
cd nexrecon
pip install -r requirements.txt
```

### Usage

```bash
# Quick scan
py main.py scanme.nmap.org --profile quick

# Default scan
py main.py 10.10.10.1

# Deep scan
py main.py 10.10.10.1 --profile deep

# Skip AI analysis
py main.py 10.10.10.1 --no-ai

# Parse existing XML
py main.py 10.10.10.1 --parse-only scans/scan.xml
```

### FastAPI Server

```bash
py -m uvicorn api.main:app --reload --port 8000
```

## Project Structure

```
nexrecon/
├── nexrecon/            # Core engine
│   ├── scanner.py       # Nmap subprocess orchestration
│   ├── parser.py        # XML parsing pipeline
│   ├── ai.py            # NVD API + Gemini integration
│   ├── database.py      # SQLite scan history + diffing
│   ├── reporter.py      # Markdown report generator
│   ├── graph.py         # NetworkX asset visualization
│   └── config.py        # YAML config loader
├── api/                 # FastAPI REST wrapper
├── templates/           # Jinja2 report templates
├── tests/               # Unit tests
├── main.py              # CLI entry point
├── config.yaml          # Configuration
└── requirements.txt     # Dependencies
```

## Configuration

```bash
export GEMINI_API_KEY="your_key"
export NVD_API_KEY="optional"
```

## Tests

```bash
py -m pytest tests/ -v
```

## Tech Stack

Python · Nmap · Gemini API · NVD API · SQLite · FastAPI · NetworkX · Jinja2

## License

MIT
