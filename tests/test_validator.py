"""Unit tests for IP address and network boundary validator."""

import pytest
from iot_auditor.validator import (
    SecurityScopeViolationError,
    is_allowed_ip,
    validate_target_ip,
    validate_target_network,
)


@pytest.mark.parametrize(
    "ip",
    [
        "192.168.1.1",
        "192.168.0.254",
        "10.0.0.5",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "127.0.0.1",
        "127.0.1.1",
    ],
)
def test_valid_rfc1918_and_loopback_ips(ip: str):
    assert is_allowed_ip(ip) is True
    validated = validate_target_ip(ip)
    assert str(validated) == ip


@pytest.mark.parametrize(
    "public_ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "142.250.180.206",
        "77.88.8.8",
        "172.32.0.1",  # Outside 172.16.0.0/12
        "11.0.0.1",    # Outside 10.0.0.0/8
    ],
)
def test_reject_public_ips(public_ip: str):
    assert is_allowed_ip(public_ip) is False
    with pytest.raises(SecurityScopeViolationError) as exc_info:
        validate_target_ip(public_ip)
    assert "публичным" in str(exc_info.value) or "Ограничение области безопасности" in str(exc_info.value)


@pytest.mark.parametrize(
    "invalid_target",
    [
        "google.com",
        "smartcam.local",
        "router.asus.com",
        "not_an_ip",
        "999.999.999.999",
        "192.168.1.256",
    ],
)
def test_reject_domains_and_malformed_ips(invalid_target: str):
    with pytest.raises(SecurityScopeViolationError) as exc_info:
        validate_target_ip(invalid_target)
    assert "не является валидным IPv4-адресом" in str(exc_info.value)


@pytest.mark.parametrize(
    "subnet",
    [
        "192.168.1.0/24",
        "10.0.0.0/24",
        "172.16.0.0/16",
        "127.0.0.0/8",
    ],
)
def test_valid_networks(subnet: str):
    net = validate_target_network(subnet)
    assert str(net) == subnet


@pytest.mark.parametrize(
    "invalid_subnet",
    [
        "8.8.8.0/24",
        "0.0.0.0/0",
        "192.168.1.0/15", # Overflows RFC 1918 boundary
        "invalid_cidr",
    ],
)
def test_reject_invalid_subnets(invalid_subnet: str):
    with pytest.raises(SecurityScopeViolationError):
        validate_target_network(invalid_subnet)
