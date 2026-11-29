"""Unit tests for defensive remediation generator."""

from iot_auditor.models import RiskLevel, Vulnerability
from iot_auditor.remediation import get_remediations_for_vulnerabilities


def test_remediation_generation(mock_vulnerabilities):
    remediations = get_remediations_for_vulnerabilities(mock_vulnerabilities)

    rem_ids = [r.id for r in remediations]
    assert "REM-TELNET-DISABLE" in rem_ids
    assert "REM-MQTT-TLS" in rem_ids
    # When CRITICAL/HIGH are present, VLAN isolation must be recommended
    assert "REM-VLAN-ISOLATION" in rem_ids

    # Check content in Russian
    telnet_rem = next(r for r in remediations if r.id == "REM-TELNET-DISABLE")
    assert "Telnet" in telnet_rem.title
    assert len(telnet_rem.action_steps) >= 3
    assert any("SSH" in step for step in telnet_rem.action_steps)


def test_remediation_deduplication():
    # Two vulnerabilities sharing the same remediation
    dup_vulns = [
        Vulnerability(
            id="V1",
            title="Vuln 1",
            description="desc",
            severity=RiskLevel.MEDIUM,
            remediation_id="REM-HTTP-TLS",
        ),
        Vulnerability(
            id="V2",
            title="Vuln 2",
            description="desc",
            severity=RiskLevel.MEDIUM,
            remediation_id="REM-HTTP-TLS",
        ),
    ]
    remediations = get_remediations_for_vulnerabilities(dup_vulns)
    assert len(remediations) == 1
    assert remediations[0].id == "REM-HTTP-TLS"
