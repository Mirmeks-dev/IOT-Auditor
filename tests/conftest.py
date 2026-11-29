"""Pytest fixtures and test doubles for network responses."""

import pytest
from iot_auditor.models import Device, PortScanResult, RiskLevel, Vulnerability


@pytest.fixture
def mock_device() -> Device:
    return Device(
        ip="192.168.1.50",
        mac="24:0A:C4:11:22:33",
        hostname="esp32-livingroom.local",
        vendor="Espressif Inc (ESP32/ESP8266)",
        mdns_services=["_http._tcp (SmartPlug)"],
    )


@pytest.fixture
def mock_open_ports() -> list[PortScanResult]:
    return [
        PortScanResult(
            port=21,
            protocol="tcp",
            state="open",
            service_name="ftp",
            product="vsftpd",
            version="2.3.4",
            banner="220 (vsFTPd 2.3.4)",
        ),
        PortScanResult(
            port=23,
            protocol="tcp",
            state="open",
            service_name="telnet",
            product="BusyBox telnetd",
            version="",
            banner="BusyBox v1.20.2 telnet service",
        ),
        PortScanResult(
            port=80,
            protocol="tcp",
            state="open",
            service_name="http",
            product="GoAhead-Webs",
            version="2.5.0",
            banner="Server: GoAhead-Webs/2.5.0",
        ),
        PortScanResult(
            port=1883,
            protocol="tcp",
            state="open",
            service_name="mqtt",
            product="Mosquitto",
            version="2.0.11",
            banner="MQTT broker",
        ),
    ]


@pytest.fixture
def mock_vulnerabilities() -> list[Vulnerability]:
    return [
        Vulnerability(
            id="IOT-PORT-23",
            title="Критически небезопасный удаленный доступ (Telnet)",
            description="Служба Telnet передает пароли в открытом виде.",
            severity=RiskLevel.CRITICAL,
            cvss_score=9.8,
            source="local_kb",
            affected_port=23,
            remediation_id="REM-TELNET-DISABLE",
        ),
        Vulnerability(
            id="IOT-PORT-1883",
            title="Незащищенный брокер сообщений MQTT без TLS",
            description="MQTT трафик передается в открытом виде.",
            severity=RiskLevel.HIGH,
            cvss_score=7.5,
            source="local_kb",
            affected_port=1883,
            remediation_id="REM-MQTT-TLS",
        ),
    ]
