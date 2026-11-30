"""Security vulnerability and configuration analyzer for IoT devices.

Performs:
1. Protocol security assessment (Telnet, FTP, MQTT, RTSP, ADB, UPnP).
2. SSL/TLS certificate inspection (cryptography & ssl).
3. HTTP security headers evaluation (httpx).
4. Local knowledge base matching (data/knowledge_base.json).
5. Optional NVD API CVE enrichment with caching.
6. Aggregate risk score calculation.
"""

import asyncio
import datetime
import json
import os
import ssl
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from rich.console import Console

from iot_auditor.models import (
    HTTPHeaderCheck,
    PortScanResult,
    RiskLevel,
    TLSCheckResult,
    Vulnerability,
)
from iot_auditor.resources import data_path
from iot_auditor.scanner import TLS_PORTS


def load_knowledge_base() -> Dict[str, Any]:
    """Load the local IoT vulnerability signatures knowledge base.

    The JSON file is bundled as package data, so this works both from a source
    checkout and from a pipx/pip installation.
    """
    base_paths = [
        data_path("knowledge_base.json"),
        # Development fallback for the old flat layout.
        Path.cwd() / "data" / "knowledge_base.json",
    ]
    for p in base_paths:
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            continue

    # Fallback minimal dictionary if file is missing
    return {"risky_ports": {}, "service_signatures": []}


class SecurityAnalyzer:
    """Evaluates scan results and assigns security risks and remediations."""

    def __init__(self, console: Optional[Console] = None, nvd_api_key: Optional[str] = None):
        self.console = console or Console()
        self.kb = load_knowledge_base()
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")
        self._cve_cache: Dict[str, List[Vulnerability]] = {}

    def analyze_ports(self, ports: List[PortScanResult]) -> List[Vulnerability]:
        """Match open ports and banners against the local IoT knowledge base."""
        vulns: List[Vulnerability] = []
        risky_ports = self.kb.get("risky_ports", {})
        signatures = self.kb.get("service_signatures", [])

        for p in ports:
            port_str = str(p.port)
            # 1. Match Risky Port
            if port_str in risky_ports:
                meta = risky_ports[port_str]
                vulns.append(
                    Vulnerability(
                        id=f"IOT-PORT-{p.port}",
                        title=meta.get("title", f"Открытый рискованный порт {p.port}"),
                        description=meta.get("description", ""),
                        severity=RiskLevel(meta.get("severity", "MEDIUM")),
                        cvss_score=float(meta.get("cvss", 5.0)),
                        source="local_kb",
                        affected_port=p.port,
                        remediation_id=meta.get("remediation_id"),
                    )
                )

            # 2. Match Service Signatures in Banners
            combined_banner = f"{p.service_name} {p.product} {p.version} {p.banner} {p.extra_info}".lower()
            for sig in signatures:
                pattern = sig.get("pattern", "").lower()
                if pattern and pattern in combined_banner:
                    vulns.append(
                        Vulnerability(
                            id=f"IOT-SIG-{pattern.upper()}-{p.port}",
                            title=sig.get("title", f"Обнаружен сервис {pattern}"),
                            description=f"{sig.get('description', '')} (Обнаружено в баннере порта {p.port}: '{p.banner or p.product}').",
                            severity=RiskLevel(sig.get("severity", "MEDIUM")),
                            cvss_score=float(sig.get("cvss", 5.0)),
                            source="local_kb",
                            affected_port=p.port,
                            remediation_id=sig.get("remediation_id"),
                        )
                    )

        return vulns

    async def inspect_tls(self, target_ip: str, port: int, timeout: float = 3.0) -> Tuple[TLSCheckResult, List[Vulnerability]]:
        """Inspect SSL/TLS certificate and cipher configuration."""
        result = TLSCheckResult(port=port)
        vulns: List[Vulnerability] = []

        # SSL context that accepts self-signed certs for inspection
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port, ssl=ctx),
                timeout=timeout,
            )
            sslsock = writer.get_extra_info("ssl_object")
            if not sslsock:
                return result, vulns

            result.has_tls = True
            result.tls_version = sslsock.version() or "Unknown"
            cipher_info = sslsock.cipher()
            if cipher_info:
                result.cipher = f"{cipher_info[0]} ({cipher_info[1]})"

            # Check for obsolete TLS versions (TLSv1.0 or TLSv1.1)
            if result.tls_version in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
                vulns.append(
                    Vulnerability(
                        id=f"IOT-TLS-DEPRECATED-{port}",
                        title=f"Устаревший протокол шифрования {result.tls_version} на порту {port}",
                        description="Использование устаревших версий TLS 1.0/1.1 уязвимо к атакам POODLE и BEAST. "
                                    "Требуется поддержка как минимум TLS 1.2 или TLS 1.3.",
                        severity=RiskLevel.HIGH,
                        cvss_score=7.4,
                        source="tls_inspection",
                        affected_port=port,
                        remediation_id="REM-TLS-MODERN",
                    )
                )

            # Extract raw certificate bytes and inspect via cryptography
            raw_cert = sslsock.getpeercert(binary_form=True)
            if raw_cert:
                cert = x509.load_der_x509_certificate(raw_cert, default_backend())
                now = datetime.datetime.now(datetime.timezone.utc)
                
                # Expiration check
                result.not_after = cert.not_valid_after_utc.isoformat()
                if now > cert.not_valid_after_utc:
                    result.is_expired = True
                    vulns.append(
                        Vulnerability(
                            id=f"IOT-TLS-EXPIRED-{port}",
                            title=f"Истекший срок действия SSL/TLS-сертификата на порту {port}",
                            description=f"Сертификат истек {result.not_after}. Истекшие сертификаты нарушают доверие "
                                        "и приводят к предупреждениям безопасности в браузерах.",
                            severity=RiskLevel.MEDIUM,
                            cvss_score=5.0,
                            source="tls_inspection",
                            affected_port=port,
                            remediation_id="REM-TLS-RENEW",
                        )
                    )

                # Issuer & Subject / Self-signed check
                result.issuer = cert.issuer.rfc4514_string()
                result.subject = cert.subject.rfc4514_string()
                if result.issuer == result.subject:
                    result.is_self_signed = True
                    vulns.append(
                        Vulnerability(
                            id=f"IOT-TLS-SELFSIGNED-{port}",
                            title=f"Самоподписанный SSL-сертификат на порту {port}",
                            description="Устройство использует самоподписанный сертификат без валидации доверенным УЦ. "
                                        "Это типично для IoT-устройств, но открывает возможность MiTM-атак.",
                            severity=RiskLevel.LOW,
                            cvss_score=3.7,
                            source="tls_inspection",
                            affected_port=port,
                            remediation_id="REM-TLS-SELFSIGNED",
                        )
                    )

            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        except Exception as e:
            result.errors.append(str(e))

        return result, vulns

    async def inspect_http_headers(self, target_ip: str, port: int) -> Tuple[HTTPHeaderCheck, List[Vulnerability]]:
        """Inspect HTTP/HTTPS response headers for security best practices."""
        is_ssl = port in TLS_PORTS
        scheme = "https" if is_ssl else "http"
        url = f"{scheme}://{target_ip}:{port}/"
        check = HTTPHeaderCheck(port=port, url=url)
        vulns: List[Vulnerability] = []

        headers = {
            "User-Agent": "Mozilla/5.0 (Defensive-IoT-Auditor/1.0)",
            "Accept": "*/*",
        }

        try:
            async with httpx.AsyncClient(verify=False, timeout=3.0, follow_redirects=True) as client:
                resp = await client.get(url, headers=headers)
                check.status_code = resp.status_code
                check.server_header = resp.headers.get("Server", "")
                check.powered_by = resp.headers.get("X-Powered-By", "")

                # Check security headers
                check.has_hsts = "strict-transport-security" in resp.headers
                check.has_csp = "content-security-policy" in resp.headers
                check.has_x_frame_options = "x-frame-options" in resp.headers
                check.has_x_content_type_options = "x-content-type-options" in resp.headers

                missing = []
                if not check.has_x_frame_options:
                    missing.append("X-Frame-Options (Защита от Clickjacking)")
                if not check.has_x_content_type_options:
                    missing.append("X-Content-Type-Options (Защита от MIME-sniffing)")
                if is_ssl and not check.has_hsts:
                    missing.append("Strict-Transport-Security (HSTS)")
                if not check.has_csp:
                    missing.append("Content-Security-Policy (CSP)")

                check.missing_security_headers = missing

                # Information disclosure via Server header
                if check.server_header and any(p in check.server_header.lower() for p in ("apache", "nginx", "lighttpd", "boa", "goahead")):
                    vulns.append(
                        Vulnerability(
                            id=f"IOT-HTTP-BANNER-{port}",
                            title=f"Раскрытие версии веб-сервера на порту {port}",
                            description=f"Сервер раскрывает идентификатор ПО в заголовке: '{check.server_header}'. "
                                        "Это облегчает злоумышленнику подбор таргетированных эксплойтов.",
                            severity=RiskLevel.LOW,
                            cvss_score=2.6,
                            source="http_header_check",
                            affected_port=port,
                            remediation_id="REM-HIDE-SERVER",
                        )
                    )

                # Missing clickjacking / mime sniffing headers on admin web interface
                if not check.has_x_frame_options:
                    vulns.append(
                        Vulnerability(
                            id=f"IOT-HTTP-CLICKJACKING-{port}",
                            title=f"Отсутствует заголовок X-Frame-Options на порту {port}",
                            description="Веб-интерфейс не защищен от внедрения во фреймы (Clickjacking). "
                                        "Злоумышленник может обманом заставить пользователя изменить настройки роутера/камеры.",
                            severity=RiskLevel.LOW,
                            cvss_score=3.1,
                            source="http_header_check",
                            affected_port=port,
                            remediation_id="REM-HTTP-HEADERS",
                        )
                    )

        except Exception:
            pass

        return check, vulns

    async def query_nvd_cve(self, product: str, version: str) -> List[Vulnerability]:
        """Optionally query the public NIST NVD API v2 for known CVEs."""
        if not product or not version:
            return []

        keyword = f"{product} {version}".strip()
        if keyword in self._cve_cache:
            return self._cve_cache[keyword]

        cves: List[Vulnerability] = []
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {"keywordSearch": keyword, "resultsPerPage": 3}
        headers = {"User-Agent": "IoT-Auditor-Educational/1.0"}
        if self.nvd_api_key:
            headers["apiKey"] = self.nvd_api_key

        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(url, params=params, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    for item in vulnerabilities:
                        cve_data = item.get("cve", {})
                        cve_id = cve_data.get("id", "")
                        descriptions = cve_data.get("descriptions", [])
                        desc_text = descriptions[0].get("value", "") if descriptions else ""

                        # Extract CVSS
                        metrics = cve_data.get("metrics", {})
                        cvss_v31 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
                        score = float(cvss_v31.get("baseScore", 5.0))
                        severity_str = cvss_v31.get("baseSeverity", "MEDIUM")

                        sev_map = {
                            "CRITICAL": RiskLevel.CRITICAL,
                            "HIGH": RiskLevel.HIGH,
                            "MEDIUM": RiskLevel.MEDIUM,
                            "LOW": RiskLevel.LOW,
                        }
                        sev = sev_map.get(severity_str.upper(), RiskLevel.MEDIUM)

                        cves.append(
                            Vulnerability(
                                id=cve_id,
                                title=f"Публичная уязвимость {cve_id} ({product} {version})",
                                description=desc_text[:300] + ("..." if len(desc_text) > 300 else ""),
                                severity=sev,
                                cvss_score=score,
                                source="nvd_api",
                                remediation_id="REM-PATCH-FIRMWARE",
                            )
                        )
        except Exception as e:
            self.console.print(f"[dim yellow]NVD API запрос пропущен: {e}[/dim yellow]")

        self._cve_cache[keyword] = cves
        return cves

    def calculate_risk_score(self, vulns: List[Vulnerability]) -> Tuple[float, RiskLevel]:
        """Calculate weighted aggregated risk score (0-100) and overall RiskLevel."""
        if not vulns:
            return 0.0, RiskLevel.INFO

        raw_score = sum(v.severity.score_weight for v in vulns)
        # Cap at 100
        score = min(100.0, round(raw_score * 3.5, 1))

        # Determine level
        if any(v.severity == RiskLevel.CRITICAL for v in vulns):
            level = RiskLevel.CRITICAL
        elif any(v.severity == RiskLevel.HIGH for v in vulns) or score >= 40:
            level = RiskLevel.HIGH
        elif any(v.severity == RiskLevel.MEDIUM for v in vulns) or score >= 20:
            level = RiskLevel.MEDIUM
        elif any(v.severity == RiskLevel.LOW for v in vulns):
            level = RiskLevel.LOW
        else:
            level = RiskLevel.INFO

        return score, level
