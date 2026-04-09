"""Nmap XML parsing pipeline using ElementTree and dataclasses."""

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


# Data Models

@dataclass
class PortResult:
    """Represents a single open port discovered on a host."""
    port: int
    protocol: str
    state: str
    service: str = ""
    version: str = ""
    product: str = ""
    scripts: Dict[str, str] = field(default_factory=dict)


@dataclass
class HostResult:
    """Represents a scanned host and all its discovered information."""
    ip: str
    hostname: str = ""
    os_guess: str = ""
    os_accuracy: int = 0
    ports: List[PortResult] = field(default_factory=list)

    def to_dict(self):
        """Convert to a plain dictionary for JSON serialization."""
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "os_guess": self.os_guess,
            "ports": [
                {
                    "port": p.port,
                    "protocol": p.protocol,
                    "state": p.state,
                    "service": p.service,
                    "version": p.version,
                    "scripts": p.scripts,
                }
                for p in self.ports
            ],
        }


# XML Parsing

def parse_nmap_xml(xml_path):
    """Parse an Nmap XML file and return structured results.

    Args:
        xml_path: Path to the Nmap XML output file.

    Returns:
        List[HostResult]: One HostResult per discovered host.
    """
    xml_path = Path(xml_path)

    if not xml_path.exists():
        raise FileNotFoundError(f"XML file not found: {xml_path}")

    if xml_path.stat().st_size == 0:
        raise ValueError(f"XML file is empty: {xml_path}")

    try:
        tree = ET.parse(xml_path)
    except ET.ParseError as e:
        raise ET.ParseError(f"Failed to parse XML: {xml_path}\nError: {e}")

    root = tree.getroot()

    hosts = []
    for host_elem in root.findall("host"):
        host = _parse_host(host_elem)
        if host is not None:
            hosts.append(host)

    return hosts


def _parse_host(host_elem):
    """Parse a single <host> XML element into a HostResult."""
    # Skip hosts that are down
    status_elem = host_elem.find("status")
    if status_elem is not None and status_elem.get("state") != "up":
        return None

    # Extract IP address (prefer IPv4)
    ip = ""
    for addr_elem in host_elem.findall("address"):
        if addr_elem.get("addrtype") == "ipv4":
            ip = addr_elem.get("addr", "")
            break
    if not ip:
        addr_elem = host_elem.find("address")
        ip = addr_elem.get("addr", "unknown") if addr_elem is not None else "unknown"

    # Extract hostname
    hostname = ""
    hostnames_elem = host_elem.find("hostnames")
    if hostnames_elem is not None:
        hostname_elem = hostnames_elem.find("hostname")
        if hostname_elem is not None:
            hostname = hostname_elem.get("name", "")

    # Extract OS guess
    os_guess = ""
    os_accuracy = 0
    os_elem = host_elem.find("os")
    if os_elem is not None:
        osmatch = os_elem.find("osmatch")
        if osmatch is not None:
            os_guess = osmatch.get("name", "")
            try:
                os_accuracy = int(osmatch.get("accuracy", "0"))
            except ValueError:
                os_accuracy = 0

    # Extract ports
    ports = []
    ports_elem = host_elem.find("ports")
    if ports_elem is not None:
        for port_elem in ports_elem.findall("port"):
            port = _parse_port(port_elem)
            if port is not None:
                ports.append(port)

    return HostResult(
        ip=ip,
        hostname=hostname,
        os_guess=os_guess,
        os_accuracy=os_accuracy,
        ports=ports,
    )


def _parse_port(port_elem):
    """Parse a single <port> XML element into a PortResult."""
    try:
        port_number = int(port_elem.get("portid", "0"))
    except ValueError:
        return None

    protocol = port_elem.get("protocol", "tcp")

    state_elem = port_elem.find("state")
    state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

    if state != "open":
        return None

    # Service information
    service_elem = port_elem.find("service")
    service_name = ""
    product = ""
    version = ""

    if service_elem is not None:
        service_name = service_elem.get("name", "")
        product = service_elem.get("product", "")
        version_str = service_elem.get("version", "")
        extra_info = service_elem.get("extrainfo", "")

        version_parts = [product, version_str]
        if extra_info:
            version_parts.append(extra_info)
        version = " ".join(part for part in version_parts if part)

    # NSE script output
    scripts = {}
    for script_elem in port_elem.findall("script"):
        script_id = script_elem.get("id", "")
        script_output = script_elem.get("output", "")
        if script_id:
            scripts[script_id] = script_output

    return PortResult(
        port=port_number,
        protocol=protocol,
        state=state,
        service=service_name,
        version=version,
        product=product,
        scripts=scripts,
    )
