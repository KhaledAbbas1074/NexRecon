"""Unit tests for the Nmap XML parser."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from nexrecon.parser import parse_nmap_xml, HostResult, PortResult


# Sample XML Fixtures

SAMPLE_FULL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -sC 10.10.10.1" start="1700000000">
  <host starttime="1700000000" endtime="1700000100">
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.10.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="target.thm" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="7.6p1" extrainfo="Ubuntu 4ubuntu0.3"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.41"/>
        <script id="http-title" output="Apache2 Ubuntu Default Page"/>
        <script id="http-server-header" output="Apache/2.4.41 (Ubuntu)"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed" reason="reset"/>
        <service name="https"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 4.15 - 5.6" accuracy="95">
        <osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="4.X"/>
      </osmatch>
    </os>
  </host>
</nmaprun>"""

SAMPLE_MINIMAL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

SAMPLE_DOWN_HOST_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="10.10.10.99" addrtype="ipv4"/>
  </host>
</nmaprun>"""

SAMPLE_EMPTY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
</nmaprun>"""


def _write_xml(tmp_path, content, filename="test_scan.xml"):
    xml_file = tmp_path / filename
    xml_file.write_text(content, encoding="utf-8")
    return xml_file


class TestParseNmapXml:

    def test_parse_full_xml(self, tmp_path):
        xml_file = _write_xml(tmp_path, SAMPLE_FULL_XML)
        hosts = parse_nmap_xml(xml_file)

        assert len(hosts) == 1

        host = hosts[0]
        assert host.ip == "10.10.10.1"
        assert host.hostname == "target.thm"
        assert host.os_guess == "Linux 4.15 - 5.6"
        assert host.os_accuracy == 95

        assert len(host.ports) == 2

        ssh = host.ports[0]
        assert ssh.port == 22
        assert ssh.protocol == "tcp"
        assert ssh.service == "ssh"
        assert "OpenSSH" in ssh.version

        http = host.ports[1]
        assert http.port == 80
        assert http.service == "http"
        assert "Apache" in http.version
        assert "http-title" in http.scripts
        assert http.scripts["http-title"] == "Apache2 Ubuntu Default Page"

    def test_parse_minimal_xml(self, tmp_path):
        xml_file = _write_xml(tmp_path, SAMPLE_MINIMAL_XML)
        hosts = parse_nmap_xml(xml_file)

        assert len(hosts) == 1
        host = hosts[0]
        assert host.ip == "192.168.1.1"
        assert host.hostname == ""
        assert host.os_guess == ""
        assert len(host.ports) == 1
        assert host.ports[0].port == 80

    def test_parse_down_host(self, tmp_path):
        xml_file = _write_xml(tmp_path, SAMPLE_DOWN_HOST_XML)
        hosts = parse_nmap_xml(xml_file)
        assert len(hosts) == 0

    def test_parse_empty_xml(self, tmp_path):
        xml_file = _write_xml(tmp_path, SAMPLE_EMPTY_XML)
        hosts = parse_nmap_xml(xml_file)
        assert len(hosts) == 0

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            parse_nmap_xml("/nonexistent/file.xml")

    def test_empty_file(self, tmp_path):
        xml_file = tmp_path / "empty.xml"
        xml_file.write_text("", encoding="utf-8")
        with pytest.raises(ValueError):
            parse_nmap_xml(xml_file)

    def test_malformed_xml(self, tmp_path):
        xml_file = _write_xml(tmp_path, "<invalid><unclosed>")
        with pytest.raises(ET.ParseError):
            parse_nmap_xml(xml_file)

    def test_to_dict(self, tmp_path):
        xml_file = _write_xml(tmp_path, SAMPLE_FULL_XML)
        hosts = parse_nmap_xml(xml_file)

        result = hosts[0].to_dict()
        assert isinstance(result, dict)
        assert result["ip"] == "10.10.10.1"
        assert isinstance(result["ports"], list)
        assert result["ports"][0]["port"] == 22
