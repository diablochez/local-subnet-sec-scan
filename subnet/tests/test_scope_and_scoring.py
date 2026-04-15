import ipaddress
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from checks import evaluate_port_profile, severity_rank
from network_scan import validate_target_in_allowed_networks
from webapp import compute_delta, filter_hosts


def test_validate_target_in_allowed_networks_true() -> None:
    allowed = [ipaddress.ip_network("192.168.1.0/24")]
    target = ipaddress.ip_address("192.168.1.25")
    assert validate_target_in_allowed_networks(target, allowed) is True


def test_validate_target_in_allowed_networks_false() -> None:
    allowed = [ipaddress.ip_network("192.168.1.0/24")]
    target = ipaddress.ip_address("10.10.10.10")
    assert validate_target_in_allowed_networks(target, allowed) is False


def test_severity_rank_ordering() -> None:
    assert severity_rank("high") > severity_rank("medium") > severity_rank("low")
    assert severity_rank("unknown") == 0


def test_port_profile_risk_for_smb_and_rdp() -> None:
    findings = evaluate_port_profile("10.0.0.5", [445, 3389])
    assert any("SMB and RDP both exposed" in finding.title for finding in findings)


def test_compute_delta_counts() -> None:
    current = {
        "hosts": [
            {
                "host": "10.0.0.10",
                "findings": [
                    {"service": "http", "title": "A"},
                    {"service": "http", "title": "B"},
                ],
            }
        ]
    }
    previous = {
        "hosts": [
            {
                "host": "10.0.0.10",
                "findings": [
                    {"service": "http", "title": "A"},
                    {"service": "http", "title": "C"},
                ],
            }
        ]
    }
    delta = compute_delta(current, previous)
    assert delta["new_findings"] == 1
    assert delta["resolved_findings"] == 1
    assert delta["unchanged_findings"] == 1


def test_filter_hosts_by_severity_and_findings_only() -> None:
    hosts = [
        {"host": "10.0.0.1", "findings": []},
        {"host": "10.0.0.2", "findings": [{"severity": "high", "title": "A", "service": "http"}]},
        {"host": "10.0.0.3", "findings": [{"severity": "low", "title": "B", "service": "http"}]},
    ]
    only_high = filter_hosts(hosts, only_with_findings=True, severity_filter="high")
    assert len(only_high) == 1
    assert only_high[0]["host"] == "10.0.0.2"
