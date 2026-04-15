from __future__ import annotations

import argparse
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

from checks import (
    check_ftp_anonymous_login,
    check_http_security,
    check_smb_null_session,
    check_tls_posture,
    evaluate_port_profile,
)
from network_scan import (
    COMMON_PORTS,
    discover_live_hosts,
    get_local_private_networks,
    scan_host_ports,
    validate_target_in_allowed_networks,
)
from reporting import HostReport, build_host_report, print_terminal_summary, write_json_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Local subnet defensive scanner (inventory + safe misconfiguration checks)."
    )
    parser.add_argument("--network", help="Optional local private CIDR. Must match local interface ranges.")
    parser.add_argument(
        "--ports",
        help=f"Comma-separated port list. Default: {','.join(str(port) for port in COMMON_PORTS)}",
    )
    parser.add_argument("--timeout", type=float, default=0.8, help="Socket timeout in seconds.")
    parser.add_argument("--host-workers", type=int, default=128, help="Host discovery thread count.")
    parser.add_argument("--port-workers", type=int, default=64, help="Port scan thread count.")
    parser.add_argument("--output-dir", default="reports", help="Directory where JSON report is written.")
    return parser.parse_args()


def _choose_network(args: argparse.Namespace) -> ipaddress.IPv4Network:
    local_networks = get_local_private_networks()
    if not local_networks:
        raise RuntimeError("No private local subnet detected on this device.")

    if not args.network:
        return local_networks[0]

    candidate = ipaddress.ip_network(args.network, strict=False)
    if not isinstance(candidate, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 private networks are supported.")
    if not candidate.is_private:
        raise ValueError("Only private RFC1918 networks are allowed.")

    if not any(candidate.subnet_of(local) or local.subnet_of(candidate) for local in local_networks):
        raise ValueError("Requested network is outside local interface private subnets.")
    return candidate


def _parse_ports(args: argparse.Namespace) -> list[int]:
    if not args.ports:
        return COMMON_PORTS
    ports = []
    for token in args.ports.split(","):
        token = token.strip()
        if not token:
            continue
        value = int(token)
        if value < 1 or value > 65535:
            raise ValueError(f"Invalid port: {value}")
        ports.append(value)
    return sorted(set(ports))


def _run_host_checks(host: str, open_ports: list[int]) -> list:
    findings = []
    for port in open_ports:
        if port in (80, 443, 8080):
            findings.extend(check_http_security(host, port))
            if port == 443:
                findings.extend(check_tls_posture(host, port))
        elif port == 21:
            findings.extend(check_ftp_anonymous_login(host, port))
        elif port == 445:
            findings.extend(check_smb_null_session(host))
    findings.extend(evaluate_port_profile(host, open_ports))

    # Deduplicate repeated findings by core attributes to keep output actionable.
    deduplicated = {}
    for finding in findings:
        key = (
            finding.host,
            finding.service,
            finding.severity,
            finding.title,
            finding.details,
        )
        deduplicated[key] = finding
    return list(deduplicated.values())


def run_scan(args: argparse.Namespace) -> list[HostReport]:
    network = _choose_network(args)
    ports = _parse_ports(args)

    print("Authorized-use warning: scan only systems you own or are explicitly authorized to assess.")
    print(f"Scanning private local subnet: {network} | Ports: {ports}")

    hosts = discover_live_hosts(network, concurrency=args.host_workers)
    reports: list[HostReport] = []
    if not hosts:
        return reports

    with ThreadPoolExecutor(max_workers=min(len(hosts), args.host_workers)) as executor:
        futures = {
            executor.submit(
                scan_host_ports,
                host,
                ports,
                args.timeout,
                args.port_workers,
            ): host
            for host in hosts
            if validate_target_in_allowed_networks(ipaddress.ip_address(host), [network])
        }
        for future in as_completed(futures):
            result = future.result()
            findings = _run_host_checks(result.host, result.open_ports)
            reports.append(build_host_report(result, findings))
    return sorted(reports, key=lambda report: tuple(map(int, report.host.split("."))))


def main() -> None:
    args = parse_args()
    reports = run_scan(args)
    print_terminal_summary(reports)
    output_path = write_json_report(reports, output_dir=args.output_dir)
    print(f"\nJSON report written to: {output_path}")


if __name__ == "__main__":
    main()
