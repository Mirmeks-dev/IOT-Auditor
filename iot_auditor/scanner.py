"""Port and service scanning module for smart home / IoT devices.

Features dual-engine architecture:
1. Primary: Nmap (python-nmap) for comprehensive banner & service version discovery.
2. Secondary (Fallback): Pure Python AsyncIO TCP connect & banner grabber with concurrency controls.
"""

import asyncio
import re
import socket
from typing import List, Optional, Set, Tuple
from rich.console import Console

from iot_auditor.models import PortScanResult
from iot_auditor.validator import validate_target_ip

# Standard smart home / IoT critical port profile
SMART_HOME_PORTS = [
    21,     # FTP
    22,     # SSH
    23,     # Telnet
    53,     # DNS
    80,     # HTTP Web UI
    443,    # HTTPS Web UI
    554,    # RTSP Video Stream
    1883,   # MQTT Plaintext
    1900,   # UPnP SSDP
    5000,   # UPnP / Flask dev / Synology Web
    5555,   # ADB (Android Debug Bridge on Smart TVs)
    5683,   # CoAP
    6668,   # Tuya Local API
    8080,   # HTTP Alternate
    8443,   # HTTPS Alternate
    8883,   # MQTT TLS
    55443,  # Xiaomi / Yeelight Local Control
]

PORT_SERVICE_HINTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    53: "domain",
    80: "http",
    443: "https",
    554: "rtsp",
    1883: "mqtt",
    1900: "upnp",
    5000: "http/upnp",
    5555: "adb",
    5683: "coap",
    6668: "tuya-local",
    8080: "http-alt",
    8443: "https-alt",
    8883: "mqtt-tls",
    55443: "yeelight",
}


class PortScanner:
    """Orchestrates port scanning using Nmap or the built-in AsyncIO fallback scanner."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def _is_nmap_available(self) -> bool:
        """Check if nmap binary is available in PATH and importable."""
        try:
            import nmap  # type: ignore
            nm = nmap.PortScanner()
            return True
        except Exception:
            return False

    def scan_with_nmap(self, target_ip: str, ports: List[int]) -> List[PortScanResult]:
        """Scan target using python-nmap in non-intrusive TCP connect mode."""
        import nmap  # type: ignore

        nm = nmap.PortScanner()
        port_arg = ",".join(str(p) for p in ports)
        args = "-sT -sV --version-light -T4"

        nm.scan(hosts=target_ip, ports=port_arg, arguments=args)
        results: List[PortScanResult] = []

        if target_ip not in nm.all_hosts():
            return results

        host_data = nm[target_ip]
        protocols = host_data.all_protocols() if hasattr(host_data, "all_protocols") else list(host_data.keys())
        for proto in protocols:
            if proto not in host_data:
                continue
            proto_ports = host_data[proto].keys()
            for port in sorted(proto_ports):
                port_info = host_data[proto][port]
                state = port_info.get("state", "closed")
                if state == "open":
                    name = port_info.get("name", "") or PORT_SERVICE_HINTS.get(port, "unknown")
                    product = port_info.get("product", "")
                    version = port_info.get("version", "")
                    extrainfo = port_info.get("extrainfo", "")
                    banner = f"{product} {version} {extrainfo}".strip()

                    results.append(
                        PortScanResult(
                            port=port,
                            protocol=proto,
                            state=state,
                            service_name=name,
                            product=product,
                            version=version,
                            banner=banner,
                            extra_info=extrainfo,
                        )
                    )

        return results

    async def _grab_banner(self, ip: str, port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Tuple[str, str, str]:
        """Safely and non-intrusively grab service banner."""
        banner = ""
        product = ""
        version = ""

        # 1. Passive greeting read for any service sending banners upon connect
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=0.8)
            if data:
                raw_banner = data.decode("utf-8", errors="replace").strip()
                banner = raw_banner
                if "dropbear" in raw_banner.lower():
                    product = "Dropbear SSH"
                    match = re.search(r"dropbear[_\s]([\d\.]+)", raw_banner, re.IGNORECASE)
                    if match:
                        version = match.group(1)
                elif "openssh" in raw_banner.lower():
                    product = "OpenSSH"
                    match = re.search(r"OpenSSH[_\s]([\d\.\w]+)", raw_banner)
                    if match:
                        version = match.group(1)
                elif "vsftpd" in raw_banner.lower():
                    product = "vsftpd"
                return banner, product, version
        except (asyncio.TimeoutError, Exception):
            pass

        # 2. HTTP Probing (for web ports)
        if port in (80, 8080, 5000, 443, 8443):
            try:
                probe = (
                    f"HEAD / HTTP/1.0\r\n"
                    f"Host: {ip}\r\n"
                    f"User-Agent: IoT-Auditor-Defensive/1.0\r\n"
                    f"Connection: close\r\n\r\n"
                )
                writer.write(probe.encode("ascii"))
                await writer.drain()
                data = await asyncio.wait_for(reader.read(2048), timeout=1.5)
                resp = data.decode("utf-8", errors="replace")
                for line in resp.splitlines():
                    if line.lower().startswith("server:"):
                        banner = line.split(":", 1)[1].strip()
                        product = banner
                        break
                return banner, product, version
            except Exception:
                pass

        # 3. RTSP Probing
        if port == 554:
            try:
                probe = (
                    f"OPTIONS rtsp://{ip}:554 RTSP/1.0\r\n"
                    f"CSeq: 1\r\n"
                    f"User-Agent: IoT-Auditor-Defensive/1.0\r\n\r\n"
                )
                writer.write(probe.encode("ascii"))
                await writer.drain()
                data = await asyncio.wait_for(reader.read(2048), timeout=1.5)
                resp = data.decode("utf-8", errors="replace")
                for line in resp.splitlines():
                    if line.lower().startswith("server:"):
                        banner = line.split(":", 1)[1].strip()
                        product = banner
                        break
                return banner, product, version
            except Exception:
                pass

        return banner, product, version

    async def _scan_single_port_async(
        self, ip: str, port: int, timeout: float, sem: asyncio.Semaphore
    ) -> Optional[PortScanResult]:
        """Probe an individual port with timeout and resource throttling."""
        async with sem:
            try:
                conn_task = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(conn_task, timeout=timeout)
                
                service_name = PORT_SERVICE_HINTS.get(port, "unknown")
                banner, product, version = await self._grab_banner(ip, port, reader, writer)

                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

                return PortScanResult(
                    port=port,
                    protocol="tcp",
                    state="open",
                    service_name=service_name,
                    product=product,
                    version=version,
                    banner=banner,
                )
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return None
            except Exception:
                return None

    async def scan_asyncio(self, target_ip: str, ports: List[int], timeout: float = 2.0) -> List[PortScanResult]:
        """Perform high-performance concurrent scan using Python asyncio."""
        sem = asyncio.Semaphore(40)
        tasks = [
            self._scan_single_port_async(target_ip, port, timeout, sem)
            for port in ports
        ]
        completed = await asyncio.gather(*tasks)
        open_ports = [res for res in completed if res is not None]
        open_ports.sort(key=lambda x: x.port)
        return open_ports

    async def scan(
        self,
        target_ip: str,
        custom_ports: Optional[List[int]] = None,
        timeout: float = 2.0,
        force_async: bool = False,
    ) -> Tuple[str, List[PortScanResult]]:
        """Run port scan using Nmap or Fallback engine."""
        validate_target_ip(target_ip)
        ports = custom_ports if custom_ports else SMART_HOME_PORTS

        if not force_async and self._is_nmap_available():
            try:
                self.console.print("[dim cyan]Использование сканирующего движка Nmap (-sT -sV)...[/dim cyan]")
                results = await asyncio.to_thread(self.scan_with_nmap, target_ip, ports)
                return "Nmap (sT/sV)", results
            except Exception as e:
                self.console.print(f"[yellow]⚠️ Nmap завершился с ошибкой ({e}). Переключение на встроенный AsyncIO-сканер...[/yellow]")

        self.console.print("[dim cyan]Использование встроенного асинхронного TCP-сканера (AsyncIO + Socket)...[/dim cyan]")
        results = await self.scan_asyncio(target_ip, ports, timeout=timeout)
        return "AsyncIO Fallback Engine", results
