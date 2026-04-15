from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from flask import Flask, render_template, request


BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "reports"
TEMPLATES_DIR = BASE_DIR / "templates"

app = Flask(__name__, template_folder=str(TEMPLATES_DIR))


def load_report(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    hosts = report.get("hosts", [])
    severity_counter: Counter[str] = Counter()
    total_findings = 0

    for host in hosts:
        for finding in host.get("findings", []):
            severity = str(finding.get("severity", "unknown")).lower()
            severity_counter[severity] += 1
            total_findings += 1

    return {
        "host_count": len(hosts),
        "total_findings": total_findings,
        "severity_counts": {
            "high": severity_counter.get("high", 0),
            "medium": severity_counter.get("medium", 0),
            "low": severity_counter.get("low", 0),
            "unknown": severity_counter.get("unknown", 0),
        },
    }


def filter_hosts(
    hosts: list[dict[str, Any]],
    only_with_findings: bool,
    severity_filter: str,
) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    normalized_filter = severity_filter.lower()
    for host in hosts:
        host_findings = host.get("findings", [])
        if only_with_findings and not host_findings:
            continue
        if normalized_filter == "all":
            filtered.append(host)
            continue
        if any(str(finding.get("severity", "")).lower() == normalized_filter for finding in host_findings):
            filtered.append(host)
    return filtered


def list_reports() -> list[Path]:
    if not REPORTS_DIR.exists():
        return []
    return sorted(REPORTS_DIR.glob("*.json"), reverse=True)


def _finding_fingerprint(host: dict[str, Any], finding: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(host.get("host", "")),
        str(finding.get("service", "")),
        str(finding.get("title", "")),
    )


def compute_delta(current_report: dict[str, Any], previous_report: dict[str, Any] | None) -> dict[str, int]:
    if previous_report is None:
        return {"new_findings": 0, "resolved_findings": 0, "unchanged_findings": 0}

    current_hosts = current_report.get("hosts", [])
    previous_hosts = previous_report.get("hosts", [])

    current_fingerprints = {
        _finding_fingerprint(host, finding)
        for host in current_hosts
        for finding in host.get("findings", [])
    }
    previous_fingerprints = {
        _finding_fingerprint(host, finding)
        for host in previous_hosts
        for finding in host.get("findings", [])
    }

    return {
        "new_findings": len(current_fingerprints - previous_fingerprints),
        "resolved_findings": len(previous_fingerprints - current_fingerprints),
        "unchanged_findings": len(current_fingerprints & previous_fingerprints),
    }


@app.get("/")
def index():
    report_files = list_reports()
    selected_name = request.args.get("report")
    only_with_findings = request.args.get("only_with_findings", "0") == "1"
    severity_filter = request.args.get("severity", "all").lower()
    allowed_severities = {"all", "high", "medium", "low", "unknown"}
    if severity_filter not in allowed_severities:
        severity_filter = "all"
    selected_path: Path | None = None
    if selected_name:
        candidate = REPORTS_DIR / selected_name
        if candidate.exists() and candidate.is_file():
            selected_path = candidate
    if selected_path is None and report_files:
        selected_path = report_files[0]

    report_data: dict[str, Any] | None = None
    previous_report_data: dict[str, Any] | None = None
    summary: dict[str, Any] | None = None
    delta_summary: dict[str, int] | None = None
    error: str | None = None

    if selected_path is not None:
        try:
            report_data = load_report(selected_path)
            summary = summarize(report_data)
            report_data["hosts"] = filter_hosts(
                report_data.get("hosts", []),
                only_with_findings=only_with_findings,
                severity_filter=severity_filter,
            )
            selected_index = report_files.index(selected_path)
            if selected_index + 1 < len(report_files):
                previous_report_data = load_report(report_files[selected_index + 1])
            delta_summary = compute_delta(report_data, previous_report_data)
        except Exception as exc:
            error = f"Failed to load report {selected_path.name}: {exc}"

    return render_template(
        "index.html",
        report_files=[path.name for path in report_files],
        selected_report=selected_path.name if selected_path else None,
        only_with_findings=only_with_findings,
        severity_filter=severity_filter,
        report_data=report_data,
        summary=summary,
        delta_summary=delta_summary,
        error=error,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
