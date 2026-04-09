"""Pydantic request/response schemas for the FastAPI endpoints."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


# Request Schemas

class ScanRequest(BaseModel):
    """Request body for POST /scan."""
    target: str = Field(
        ...,
        description="Target IP, hostname, or CIDR range",
        examples=["10.10.10.1", "scanme.nmap.org"]
    )
    profile: str = Field(
        default="default",
        description="Scan profile: quick, default, or deep"
    )
    cvss_threshold: float = Field(
        default=7.0,
        description="Minimum CVSS score for CVE reporting"
    )
    use_ai: bool = Field(
        default=True,
        description="Whether to use Gemini AI for analysis"
    )


# Response Schemas

class ScanStatusResponse(BaseModel):
    """Response for GET /scan/{job_id}."""
    job_id: str
    status: str = Field(description="Job status: queued, running, complete, failed")
    target: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    error: Optional[str] = None


class PortInfo(BaseModel):
    """A single port in the scan results."""
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = ""
    version: str = ""
    scripts: Dict[str, str] = {}


class CVEInfo(BaseModel):
    """A single CVE finding."""
    cve_id: str
    cvss_score: float
    vector_type: str = ""
    explanation: str = ""
    exploit_likelihood: str = ""


class HostInfo(BaseModel):
    """Full host scan results."""
    ip: str
    hostname: str = ""
    os_guess: str = ""
    ports: List[PortInfo] = []
    vulnerabilities: List[CVEInfo] = []


class ReportResponse(BaseModel):
    """Response for GET /scan/{job_id}/report."""
    job_id: str
    target: str
    scan_date: str
    hosts: List[HostInfo] = []
    report_path: str = ""
    report_markdown: str = ""


class ScanListItem(BaseModel):
    """Item in the GET /scans list."""
    id: int
    target_ip: str
    timestamp: str
    nmap_args: str = ""
    report_path: str = ""


class DiffResponse(BaseModel):
    """Response for GET /scans/{ip}/diff."""
    target_ip: str
    current_timestamp: str = ""
    previous_timestamp: str = ""
    new_ports: List[Dict] = []
    closed_ports: List[Dict] = []
    changed_versions: List[Dict] = []


class HealthResponse(BaseModel):
    """Response for GET /health."""
    status: str = "ok"
    version: str = ""
