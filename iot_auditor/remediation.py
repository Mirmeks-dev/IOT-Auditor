"""Remediation and hardening catalog in Russian for smart home IoT devices.

The catalog lives in ``iot_auditor/data/remediation.json`` so it can be
reviewed and extended without touching Python code.  ``REMEDIATION_CATALOG``
is a derived compatibility mapping of ``id -> Remediation`` models.
"""

from typing import Dict, List, Set

from iot_auditor.models import Remediation, RiskLevel, Vulnerability
from iot_auditor.resources import load_json_data


def _load_catalog() -> Dict[str, Remediation]:
    data = load_json_data("remediation.json")
    catalog: Dict[str, Remediation] = {}
    for item in data.get("remediations", []):
        remediation = Remediation(
            id=item["id"],
            title=item["title"],
            severity=RiskLevel(item["severity"]),
            category=item["category"],
            risk_description=item.get("risk_description", ""),
            action_steps=list(item.get("action_steps", [])),
        )
        catalog[remediation.id] = remediation
    return catalog


REMEDIATION_CATALOG: Dict[str, Remediation] = _load_catalog()


def get_remediations_for_vulnerabilities(vulns: List[Vulnerability]) -> List[Remediation]:
    """Map detected vulnerabilities to practical, actionable remediation guidelines."""
    applied_ids: Set[str] = set()
    remediations: List[Remediation] = []

    for v in vulns:
        rem_id = v.remediation_id
        if rem_id and rem_id in REMEDIATION_CATALOG and rem_id not in applied_ids:
            remediations.append(REMEDIATION_CATALOG[rem_id])
            applied_ids.add(rem_id)

    # If critical or high vulnerabilities are present, always recommend VLAN isolation
    has_serious_issues = any(v.severity in (RiskLevel.CRITICAL, RiskLevel.HIGH) for v in vulns)
    if has_serious_issues and "REM-VLAN-ISOLATION" not in applied_ids:
        remediations.append(REMEDIATION_CATALOG["REM-VLAN-ISOLATION"])
        applied_ids.add("REM-VLAN-ISOLATION")

    # Sort by severity
    severity_order = {
        RiskLevel.CRITICAL: 0,
        RiskLevel.HIGH: 1,
        RiskLevel.MEDIUM: 2,
        RiskLevel.LOW: 3,
        RiskLevel.INFO: 4,
    }
    remediations.sort(key=lambda r: severity_order.get(r.severity, 5))
    return remediations
