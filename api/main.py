"""FastAPI REST API for NexRecon -- async scan jobs with polling."""

import asyncio
import uuid
from datetime import datetime
from pathlib import Path
import sys

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

sys.path.insert(0, str(Path(__file__).parent.parent))

from api.models import (
    ScanRequest, ScanStatusResponse, ReportResponse,
    ScanListItem, DiffResponse, HealthResponse,
    HostInfo, PortInfo, CVEInfo,
)
from nexrecon import __version__
from nexrecon.config import get_config
from nexrecon.scanner import NmapScanner, ScannerError
from nexrecon.parser import parse_nmap_xml
from nexrecon.ai import analyze_host
from nexrecon.reporter import ReportGenerator
from nexrecon.database import ScanDatabase


app = FastAPI(
    title="NexRecon API",
    description="Automated Reconnaissance & Vulnerability Analysis REST API",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory job tracker (use Redis or a database in production)
jobs = {}


async def run_scan_job(job_id, request: ScanRequest):
    """Execute scan pipeline in the background via asyncio.to_thread."""
    jobs[job_id]["status"] = "running"
    jobs[job_id]["started_at"] = datetime.now().isoformat()

    try:
        scanner = NmapScanner()
        xml_path = await asyncio.to_thread(
            scanner.run_scan, target=request.target, profile=request.profile,
        )

        hosts = await asyncio.to_thread(parse_nmap_xml, xml_path)

        all_results = []
        db = ScanDatabase()

        for host in hosts:
            vuln_reports = []
            if host.ports and request.use_ai:
                try:
                    vuln_reports = await asyncio.to_thread(
                        analyze_host, host, request.use_ai
                    )
                except Exception:
                    pass

            reporter = ReportGenerator()
            report_path = await asyncio.to_thread(
                reporter.generate_report, host, vuln_reports, request.profile
            )

            scan_id = await asyncio.to_thread(
                db.save_scan, host, vuln_reports,
                request.profile, str(xml_path), str(report_path)
            )

            report_markdown = ""
            if report_path and Path(report_path).exists():
                report_markdown = Path(report_path).read_text(encoding="utf-8")

            host_info = HostInfo(
                ip=host.ip,
                hostname=host.hostname,
                os_guess=host.os_guess,
                ports=[
                    PortInfo(
                        port=p.port, protocol=p.protocol, state=p.state,
                        service=p.service, version=p.version, scripts=p.scripts
                    )
                    for p in host.ports
                ],
                vulnerabilities=[
                    CVEInfo(
                        cve_id=c.cve_id, cvss_score=c.cvss_score,
                        vector_type=c.vector_type, explanation=c.explanation,
                        exploit_likelihood=c.exploit_likelihood
                    )
                    for r in vuln_reports for c in r.cves
                ],
            )
            all_results.append({
                "host": host_info,
                "report_path": str(report_path),
                "report_markdown": report_markdown,
            })

        jobs[job_id]["status"] = "complete"
        jobs[job_id]["completed_at"] = datetime.now().isoformat()
        jobs[job_id]["results"] = all_results

    except Exception as e:
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["completed_at"] = datetime.now().isoformat()
        jobs[job_id]["error"] = str(e)


# Endpoints

@app.post("/scan", response_model=ScanStatusResponse)
async def start_scan(request: ScanRequest):
    """Submit a new scan job. Returns immediately with a job_id for polling."""
    job_id = str(uuid.uuid4())

    jobs[job_id] = {
        "status": "queued",
        "target": request.target,
        "started_at": None,
        "completed_at": None,
        "results": None,
        "error": None,
    }

    asyncio.create_task(run_scan_job(job_id, request))

    return ScanStatusResponse(
        job_id=job_id, status="queued", target=request.target,
    )


@app.get("/scan/{job_id}", response_model=ScanStatusResponse)
async def get_scan_status(job_id: str):
    """Check the status of a scan job."""
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")

    job = jobs[job_id]
    return ScanStatusResponse(
        job_id=job_id, status=job["status"], target=job["target"],
        started_at=job["started_at"], completed_at=job["completed_at"],
        error=job.get("error"),
    )


@app.get("/scan/{job_id}/report", response_model=ReportResponse)
async def get_scan_report(job_id: str):
    """Retrieve the completed scan report."""
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")

    job = jobs[job_id]
    if job["status"] != "complete":
        raise HTTPException(
            status_code=400,
            detail=f"Scan is not complete (status: {job['status']})"
        )

    results = job.get("results", [])
    hosts = [r["host"] for r in results] if results else []

    return ReportResponse(
        job_id=job_id, target=job["target"],
        scan_date=job.get("completed_at", ""),
        hosts=hosts,
        report_path=results[0]["report_path"] if results else "",
        report_markdown=results[0]["report_markdown"] if results else "",
    )


@app.get("/scans", response_model=list[ScanListItem])
async def list_scans(target_ip: str = None, limit: int = 20):
    """List all historical scans."""
    db = ScanDatabase()
    scans = db.list_scans(target_ip=target_ip, limit=limit)
    return [ScanListItem(**scan) for scan in scans]


@app.get("/scans/{ip}/diff", response_model=DiffResponse)
async def get_scan_diff(ip: str):
    """Get the diff between the two most recent scans for a target."""
    db = ScanDatabase()
    diff = db.compute_diff(ip)

    if diff is None:
        raise HTTPException(
            status_code=404,
            detail="Need at least 2 scans for this target to compute a diff"
        )

    return DiffResponse(
        target_ip=ip,
        current_timestamp=diff.get("current_timestamp", ""),
        previous_timestamp=diff.get("previous_timestamp", ""),
        new_ports=diff.get("new_ports", []),
        closed_ports=diff.get("closed_ports", []),
        changed_versions=diff.get("changed_versions", []),
    )


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    return HealthResponse(status="ok", version=__version__)
