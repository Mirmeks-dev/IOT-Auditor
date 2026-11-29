"""Data models for IoT Local Network Security Auditor."""

from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """Risk severity levels according to security industry standards."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def color(self) -> str:
        """Return terminal / UI color for this risk level."""
        colors = {
            RiskLevel.CRITICAL: "red bold",
            RiskLevel.HIGH: "red",
            RiskLevel.MEDIUM: "yellow",
            RiskLevel.LOW: "blue",
            RiskLevel.INFO: "green",
        }
        return colors.get(self, "white")

    @property
    def badge_color(self) -> str:
        """Return HEX color code for HTML badges."""
        hex_colors = {
            RiskLevel.CRITICAL: "#dc2626",
            RiskLevel.HIGH: "#ea580c",
            RiskLevel.MEDIUM: "#ca8a04",
            RiskLevel.LOW: "#2563eb",
            RiskLevel.INFO: "#16a34a",
        }
        return hex_colors.get(self, "#6b7280")

    @property
    def score_weight(self) -> float:
        """Weight contribution to overall risk score."""
        weights = {
            RiskLevel.CRITICAL: 10.0,
            RiskLevel.HIGH: 7.0,
            RiskLevel.MEDIUM: 4.0,
            RiskLevel.LOW: 1.5,
            RiskLevel.INFO: 0.0,
        }
        return weights.get(self, 0.0)


class PortScanResult(BaseModel):
    """Result of scanning a specific port on the target device."""
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service_name: str = "unknown"
    product: str = ""
    version: str = ""
    banner: str = ""
    extra_info: str = ""


class TLSCheckResult(BaseModel):
    """Result of TLS/SSL certificate and cipher suite inspection."""
    port: int
    has_tls: bool = False
    tls_version: str = ""
    cipher: str = ""
    is_expired: bool = False
    is_self_signed: bool = False
    issuer: str = ""
    subject: str = ""
    not_after: str = ""
    errors: List[str] = Field(default_factory=list)


class HTTPHeaderCheck(BaseModel):
    """Result of checking HTTP/HTTPS security headers on device web interfaces."""
    port: int
    url: str
    status_code: int = 0
    server_header: str = ""
    powered_by: str = ""
    has_hsts: bool = False
    has_csp: bool = False
    has_x_frame_options: bool = False
    has_x_content_type_options: bool = False
    missing_security_headers: List[str] = Field(default_factory=list)


class Vulnerability(BaseModel):
    """Identified vulnerability or security misconfiguration."""
    id: str
    title: str
    description: str
    severity: RiskLevel
    cvss_score: float = 0.0
    source: str = "local_kb"
    affected_port: Optional[int] = None
    remediation_id: Optional[str] = None


class Remediation(BaseModel):
    """Structured remediation guidance in Russian for hardening the device."""
    id: str
    title: str
    severity: RiskLevel
    category: str
    risk_description: str
    action_steps: List[str]


class Device(BaseModel):
    """Discovered network device information."""
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = "Unknown"
    is_alive: bool = True
    mdns_services: List[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Comprehensive final report of the device security audit."""
    target_ip: str
    device: Device
    timestamp: str
    scanner_engine: str
    ports: List[PortScanResult] = Field(default_factory=list)
    tls_checks: List[TLSCheckResult] = Field(default_factory=list)
    http_checks: List[HTTPHeaderCheck] = Field(default_factory=list)
    vulnerabilities: List[Vulnerability] = Field(default_factory=list)
    remediations: List[Remediation] = Field(default_factory=list)
    risk_score: float = 0.0
    overall_risk: RiskLevel = RiskLevel.LOW
