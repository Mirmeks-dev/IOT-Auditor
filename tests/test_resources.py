"""Tests for bundled package resources (knowledge base and HTML template)."""

import json

from iot_auditor.analyzer import load_knowledge_base
from iot_auditor.models import AuditReport, Device
from iot_auditor.reporter import ReportGenerator
from iot_auditor.resources import data_path, template_dir, template_path


def test_knowledge_base_is_bundled():
    path = data_path("knowledge_base.json")
    assert path.is_file()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert "risky_ports" in data
    assert "service_signatures" in data


def test_load_knowledge_base_uses_bundled_file():
    kb = load_knowledge_base()
    assert kb["risky_ports"]
    assert "23" in kb["risky_ports"]


def test_html_template_is_bundled():
    assert template_dir().is_dir()
    assert template_path("report_template.html").is_file()


def test_export_html_uses_bundled_template(tmp_path):
    report = AuditReport(
        target_ip="127.0.0.1",
        device=Device(ip="127.0.0.1", hostname="localhost"),
        timestamp="2026-01-01 00:00:00",
        scanner_engine="test",
    )
    output = tmp_path / "report.html"

    ReportGenerator().export_html(report, str(output))

    assert output.is_file()
    html = output.read_text(encoding="utf-8")
    assert "127.0.0.1" in html
