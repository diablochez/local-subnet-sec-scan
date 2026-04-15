from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable

import psutil


COMMON_PORTS = [21, 22, 23, 53, 80, 135, 139, 443, 445, 3389, 8080]


@dataclass
class HostScanResult:
    host: str
    hostname: str
    open_ports: list[int]
    services: dict[int, str]


def get_local_private_networks() -> list[ipaddress.IPv4Network]:
    networks: list[ipaddress.IPv4Network] = []
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family != socket.AF_INET or not addr.address or not addr.netmask:
                continue
            ip_obj = ipaddress.ip_address(addr.address)
            if not ip_obj.is_private:
                continue
            net = ipaddress.ip_network(f"{addr.address}/{addr.netmask}", strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                networks.append(net)
    # Deduplicate by canonical string representation.
    return sorted({str(n): n for n in networks}.values(), key=lambda n: int(n.network_address))


def validate_target_in_allowed_networks(
    target: ipaddress.IPv4Address, allowed_networks: Iterable[ipaddress.IPv4Network]
) -> bool:
    return any(target in network for network in allowed_networks)


def _ping_host(host: str, timeout_ms: int = 800) -> bool:
    os_name = platform.system().lower()
    if "windows" in os_name:
        command = ["ping", "-n", "1", "-w", str(timeout_ms), host]
    else:
        timeout_seconds = max(1, int(timeout_ms / 1000))
        command = ["ping", "-c", "1", "-W", str(timeout_seconds), host]

    completed = subprocess.run(
        command,
        capture_output=True,
        text=False,
        check=False,
    )
    return completed.returncode == 0


def discover_live_hosts(network: ipaddress.IPv4Network, concurrency: int = 128) -> list[str]:
    # Skip network and broadcast addresses by using hosts().
    candidates = [str(ip) for ip in network.hosts()]
    live_hosts: list[str] = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(_ping_host, host): host for host in candidates}
        for future in as_completed(futures):
            host = futures[future]
            try:
                if future.result():
                    live_hosts.append(host)
            except Exception:
                # Best-effort discovery: ignore ping errors per-host.
                continue
    return sorted(live_hosts, key=lambda value: tuple(map(int, value.split("."))))


def _identify_service(host: str, port: int, timeout: float = 0.8) -> str:
    if port in (80, 8080):
        return "http"
    if port == 443:
        return "https"
    if port == 21:
        return "ftp"
    if port == 445:
        return "smb"
    if port == 22:
        return "ssh"
    if port == 3389:
        return "rdp"

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = sock.recv(128)
            banner = data.decode(errors="ignore").strip()
            if banner:
                return banner[:64]
    except Exception:
        pass
    return "unknown"


def resolve_hostname(host: str) -> str:
    try:
        resolved_name, _, _ = socket.gethostbyaddr(host)
        if resolved_name:
            return resolved_name.rstrip(".")
    except Exception:
        pass
    return host


def scan_host_ports(
    host: str,
    ports: Iterable[int] = COMMON_PORTS,
    timeout: float = 0.8,
    concurrency: int = 64,
) -> HostScanResult:
    port_list = list(ports)
    hostname = resolve_hostname(host)
    open_ports: list[int] = []
    services: dict[int, str] = {}

    def _check_port(port: int) -> tuple[int, bool]:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return port, True
        except Exception:
            return port, False

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(_check_port, port) for port in port_list]
        for future in as_completed(futures):
            port, is_open = future.result()
            if not is_open:
                continue
            open_ports.append(port)
            services[port] = _identify_service(host, port, timeout=timeout)

    open_ports.sort()
    return HostScanResult(host=host, hostname=hostname, open_ports=open_ports, services=services)
