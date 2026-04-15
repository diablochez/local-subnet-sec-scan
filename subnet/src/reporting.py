from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from checks import Finding, severity_rank
from network_scan import HostScanResult


@dataclass
class HostReport:
    host: str
    hostname: str
    open_ports: list[int]
    services: dict[int, str]
    findings: list[Finding]

    @property
    def top_severity(self) -> str:
        if not self.findings:
            return "none"
        return sorted(self.findings, key=lambda finding: severity_rank(finding.severity), reverse=True)[
            0
        ].severity

    def as_dict(self) -> dict:
        return {
            "host": self.host,
            "hostname": self.hostname,
            "open_ports": self.open_ports,
            "services": self.services,
            "top_severity": self.top_severity,
            "risk_score": self.risk_score,
            "finding_count": len(self.findings),
            "findings": [asdict(finding) for finding in self.findings],
        }

    @property
    def risk_score(self) -> int:
        return sum(severity_rank(finding.severity) for finding in self.findings)


def build_host_report(scan: HostScanResult, findings: list[Finding]) -> HostReport:
    sorted_findings = sorted(findings, key=lambda finding: severity_rank(finding.severity), reverse=True)
    return HostReport(
        host=scan.host,
        hostname=scan.hostname,
        open_ports=scan.open_ports,
        services=scan.services,
        findings=sorted_findings,
    )


def print_terminal_summary(reports: list[HostReport]) -> None:
    if not reports:
        print("No hosts discovered.")
        return
    print("\n=== Local Subnet Security Scan Summary ===")
    for report in reports:
        services = ", ".join(f"{port}:{service}" for port, service in sorted(report.services.items()))
        print(f"\nHost: {report.host}")
        print(f"Hostname: {report.hostname}")
        print(f"Open ports: {report.open_ports or 'none'}")
        print(f"Services: {services or 'none'}")
        print(f"Top severity: {report.top_severity}")
        print(f"Risk score: {report.risk_score}")
        if not report.findings:
            print("Findings: none")
            continue
        print("Findings:")
        for finding in report.findings[:5]:
            print(f"  - [{finding.severity.upper()}] {finding.title} ({finding.service})")
        if len(report.findings) > 5:
            print(f"  - ... {len(report.findings) - 5} additional finding(s)")


def write_json_report(reports: list[HostReport], output_dir: str = "reports") -> Path:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"local_subnet_scan_{timestamp}.json"
    payload = {"generated_utc": timestamp, "hosts": [report.as_dict() for report in reports]}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path
