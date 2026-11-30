"""Integrity tests for the editable JSON catalogs in ``iot_auditor/data``."""

import re

import pytest

from iot_auditor.analyzer import load_knowledge_base
from iot_auditor.discovery import MDNS_LABELS, MDNS_SERVICES, OFFLINE_MAC_VENDORS
from iot_auditor.remediation import REMEDIATION_CATALOG
from iot_auditor.resources import data_path, load_json_data
from iot_auditor.scanner import (
    DEFAULT_PROFILE,
    HTTP_PORTS,
    PORT_PROFILES,
    PORT_SERVICES,
    RTSP_PORTS,
    SMART_HOME_PORTS,
    TLS_PORTS,
    get_profile_ports,
    profile_names,
)

CATALOG_FILES = (
    "ports.json",
    "brands.json",
    "mdns_services.json",
    "knowledge_base.json",
    "remediation.json",
)

# Ports added in 1.1 that must be visible in the default profile.
EXPECTED_NEW_PORTS = {
    69,    # TFTP
    111,   # rpcbind
    139,   # NetBIOS
    161,   # SNMP
    445,   # SMB
    512,   # rexec
    514,   # rsh
    631,   # IPP
    873,   # rsync
    1080,  # SOCKS
    1935,  # RTMP
    2049,  # NFS
    2323,  # Telnet alt
    2375,  # Docker API
    2376,  # Docker API TLS
    3306,  # MySQL
    3389,  # RDP
    5060,  # SIP
    5432,  # PostgreSQL
    5900,  # VNC
    5984,  # CouchDB
    6053,  # ESPHome
    6379,  # Redis
    6443,  # Kubernetes
    8123,  # Home Assistant
    8554,  # RTSP alt
    9100,  # JetDirect
    9200,  # Elasticsearch
    10000, # Webmin
    11211, # Memcached
    27017, # MongoDB
    32400, # Plex
    34567, # XMEYE
    37777, # Dahua
    49152, # UPnP
    55443, # Yeelight
}

EXPECTED_BRANDS = {
    "Philips Hue",
    "WiZ",
    "IKEA",
    "Aqara",
    "Tuya",
    "Xiaomi",
    "Espressif",
    "TP-Link",
    "Meross",
    "Broadlink",
    "Amazon",
    "Google Nest",
    "Apple",
    "Samsung",
    "Hikvision",
    "Dahua",
    "Reolink",
    "Sonos",
    "Raspberry Pi",
    "Synology",
    "QNAP",
    "Roborock",
    "iRobot",
    "SmartThings",
}


@pytest.mark.parametrize("filename", CATALOG_FILES)
def test_catalog_is_bundled(filename):
    path = data_path(filename)
    assert path.is_file()
    data = load_json_data(filename)
    assert isinstance(data, dict)


def test_port_catalog_integrity():
    assert PORT_SERVICES
    assert PORT_PROFILES
    assert DEFAULT_PROFILE in PORT_PROFILES
    assert set(profile_names()) >= {
        "smart_home",
        "critical",
        "cameras",
        "hubs",
        "media",
        "home_server",
        "network",
    }

    for port, meta in PORT_SERVICES.items():
        assert 1 <= port <= 65535
        assert meta.get("service")
        assert meta.get("category")
        assert isinstance(meta.get("tls"), bool)
        assert meta.get("probe", "none") in {"none", "http", "rtsp"}

    for profile, meta in PORT_PROFILES.items():
        ports = meta.get("ports", [])
        assert ports, f"profile {profile} is empty"
        assert len(ports) == len(set(ports)), f"duplicate ports in {profile}"
        assert all(port in PORT_SERVICES for port in ports), (
            f"profile {profile} references ports without metadata"
        )
        assert get_profile_ports(profile) == ports
        assert meta.get("label")


def test_default_profile_is_expanded():
    assert len(SMART_HOME_PORTS) >= 70
    assert EXPECTED_NEW_PORTS <= set(SMART_HOME_PORTS)
    assert HTTP_PORTS
    assert RTSP_PORTS
    assert TLS_PORTS >= {443, 8443, 8883, 9443}

    with pytest.raises(KeyError):
        get_profile_ports("does-not-exist")


def test_knowledge_base_references_existing_remediations():
    kb = load_knowledge_base()

    for port, meta in kb["risky_ports"].items():
        assert port.isdigit()
        assert meta.get("remediation_id") in REMEDIATION_CATALOG, (
            f"port {port} references missing remediation {meta.get('remediation_id')}"
        )

    for signature in kb["service_signatures"]:
        assert signature.get("pattern")
        assert signature.get("remediation_id") in REMEDIATION_CATALOG, (
            f"signature {signature.get('pattern')} references missing remediation "
            f"{signature.get('remediation_id')}"
        )

    # IDs used by existing tests and by the analyzer must be preserved.
    for port in ("21", "23", "1883"):
        assert port in kb["risky_ports"]
    assert any(sig["pattern"].lower() == "goahead" for sig in kb["service_signatures"])


def test_knowledge_base_covers_new_dangerous_ports():
    kb = load_knowledge_base()
    risky = kb["risky_ports"]
    for port in (
        "69", "161", "445", "2375", "2376", "3389", "5060", "5900",
        "6379", "8123", "9200", "32400", "34567", "37777", "49152",
    ):
        assert port in risky, f"port {port} has no knowledge-base entry"


def test_brand_catalog_integrity():
    data = load_json_data("brands.json")
    brands = data["brands"]
    assert len(brands) >= 100

    prefix_pattern = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){2}$")
    all_prefixes = []
    for brand in brands:
        assert brand.get("brand")
        assert brand.get("vendor")
        assert brand.get("category")
        assert brand.get("prefixes")
        for prefix in brand["prefixes"]:
            assert prefix_pattern.match(prefix), f"invalid OUI {prefix}"
        all_prefixes.extend(brand["prefixes"])

    assert len(all_prefixes) >= 2000
    assert len(all_prefixes) == len(set(all_prefixes)), "OUI assigned to multiple brands"
    assert len(OFFLINE_MAC_VENDORS) == len(set(all_prefixes))
    assert EXPECTED_BRANDS <= {brand["brand"] for brand in brands}

    # Corrected OUI attributions (module vendors, not brand logos).
    assert OFFLINE_MAC_VENDORS["50:02:91"].startswith("Espressif")
    assert OFFLINE_MAC_VENDORS["B4:E6:2D"].startswith("Espressif")
    assert OFFLINE_MAC_VENDORS["F4:F5:DB"].startswith("Xiaomi")
    assert OFFLINE_MAC_VENDORS["3C:5A:37"].startswith("Samsung")
    assert OFFLINE_MAC_VENDORS["00:17:88"].startswith("Philips Hue")


def test_mdns_catalog_integrity():
    data = load_json_data("mdns_services.json")
    services = data["services"]
    types = [service["type"] for service in services]

    assert len(types) == len(set(types))
    assert len(types) >= 60
    assert MDNS_SERVICES == types
    assert len(MDNS_LABELS) == len(types)

    for service in services:
        assert service["type"].startswith("_")
        assert service["type"].endswith(".local.")
        assert service.get("label")
        assert service.get("category")

    for required in (
        "_hap._tcp.local.",
        "_matter._tcp.local.",
        "_googlecast._tcp.local.",
        "_esphomelib._tcp.local.",
        "_onvif._tcp.local.",
        "_shelly._tcp.local.",
    ):
        assert required in types


def test_remediation_catalog_integrity():
    data = load_json_data("remediation.json")
    assert len(REMEDIATION_CATALOG) == len(data["remediations"])
    assert len(REMEDIATION_CATALOG) >= 39

    for remediation in REMEDIATION_CATALOG.values():
        assert remediation.title
        assert remediation.category
        assert remediation.risk_description
        assert len(remediation.action_steps) >= 3

    for required in (
        "REM-TELNET-DISABLE",
        "REM-MQTT-TLS",
        "REM-DNS-HARDENING",
        "REM-COAP-DTLS",
        "REM-TUYA-ISOLATION",
        "REM-YEELIGHT-ISOLATE",
        "REM-TLS-RENEW",
        "REM-TLS-SELFSIGNED",
        "REM-HIDE-SERVER",
        "REM-DEV-PORT",
        "REM-TFTP-DISABLE",
        "REM-SNMP-HARDEN",
    ):
        assert required in REMEDIATION_CATALOG
