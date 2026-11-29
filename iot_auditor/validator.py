"""IP address and network range validation module (RFC 1918 & Loopback enforcement)."""

import ipaddress
import sys
from typing import Union
from rich.console import Console
from rich.panel import Panel


class SecurityScopeViolationError(ValueError):
    """Raised when an IP address or network violates defensive scope constraints."""
    pass


ALLOWED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


def is_allowed_ip(ip: Union[str, ipaddress.IPv4Address]) -> bool:
    """Check if the IP address belongs to RFC 1918 private ranges or loopback."""
    if isinstance(ip, str):
        try:
            ip_obj = ipaddress.ip_address(ip.strip())
        except ValueError:
            return False
    else:
        ip_obj = ip

    # Reject IPv6 for local IoT auditor scope unless explicitly needed
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return False

    return any(ip_obj in allowed_net for allowed_net in ALLOWED_NETWORKS)


def validate_target_ip(ip_str: str) -> ipaddress.IPv4Address:
    """Validate a single target IPv4 address.
    
    Raises:
        SecurityScopeViolationError: If IP is invalid, a domain name, or outside RFC 1918 / Loopback.
    """
    clean_ip = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        raise SecurityScopeViolationError(
            f"Отклонено: '{clean_ip}' не является валидным IPv4-адресом. "
            "Использование доменных имен (FQDN) и невалидных форматов строго запрещено "
            "в целях предотвращения случайного сканирования внешних ресурсов."
        )

    if not isinstance(ip_obj, ipaddress.IPv4Address):
        raise SecurityScopeViolationError(
            f"Отклонено: IPv6 адрес '{clean_ip}' не поддерживается в данной версии аудитора."
        )

    if not is_allowed_ip(ip_obj):
        raise SecurityScopeViolationError(
            f"Ограничение области безопасности (RFC 1918): адрес '{clean_ip}' является публичным или "
            "находится за пределами разрешенной локальной сети. Разрешены только приватные диапазоны "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) и Loopback (127.0.0.0/8)."
        )

    return ip_obj


def validate_target_network(net_str: str) -> ipaddress.IPv4Network:
    """Validate a target CIDR network subnet.
    
    Raises:
        SecurityScopeViolationError: If subnet is invalid or outside RFC 1918 / Loopback.
    """
    clean_net = net_str.strip()
    try:
        net_obj = ipaddress.ip_network(clean_net, strict=False)
    except ValueError:
        raise SecurityScopeViolationError(
            f"Отклонено: '{clean_net}' не является корректной CIDR-нотацией сети (например, 192.168.1.0/24)."
        )

    if not isinstance(net_obj, ipaddress.IPv4Network):
        raise SecurityScopeViolationError("Поддерживаются только IPv4-сети.")

    # Check if network is contained within any allowed range
    is_contained = any(
        net_obj.subnet_of(allowed_net) for allowed_net in ALLOWED_NETWORKS
    )

    if not is_contained:
        raise SecurityScopeViolationError(
            f"Ограничение области безопасности: подсеть '{clean_net}' не входит целиком в RFC 1918 "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) или Loopback."
        )

    return net_obj


def print_legal_disclaimer(console: Console | None = None) -> None:
    """Display an authorized defensive usage disclaimer in Russian."""
    c = console or Console()
    disclaimer_text = (
        "[bold red]ПРЕДУПРЕЖДЕНИЕ О БЕЗОПАСНОСТИ И ПРАВИЛАХ ИСПОЛЬЗОВАНИЯ[/bold red]\n\n"
        "[italic]localauditor[/italic] предназначен [bold green]исключительно для оборонительного аудита "
        "собственных устройств и локальных сетей[/bold green] (Defensive Security / Smart Home Hardening).\n\n"
        "• Сканирование сторонних сетей без письменного разрешения владельца является правонарушением.\n"
        "• Программа производит только неинтрузивный анализ сервисов и не содержит эксплойтов или брутфорса.\n"
        "• Поддерживаются только приватные адреса локальной сети (RFC 1918) и Loopback."
    )
    c.print(Panel(disclaimer_text, title="🛡️ DEFENSIVE SECURITY AUDITOR", border_style="cyan"))
