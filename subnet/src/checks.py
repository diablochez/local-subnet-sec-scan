from __future__ import annotations

import ftplib
import socket
import ssl
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urljoin

import requests
from smb.SMBConnection import SMBConnection


SECURITY_HEADERS = {
    "x-content-type-options": "Set X-Content-Type-Options: nosniff.",
    "x-frame-options": "Set X-Frame-Options to deny or sameorigin.",
    "content-security-policy": "Add a restrictive Content-Security-Policy.",
    "referrer-policy": "Set a restrictive Referrer-Policy.",
}

COMMON_ADMIN_PATHS = [
    "/admin",
    "/administrator",
    "/login",
    "/wp-admin",
    "/phpmyadmin",
]


@dataclass
class Finding:
    host: str
    service: str
    severity: str
    title: str
    details: str
    remediation: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _score_missing_header(header: str) -> Finding:
    return Finding(
        host="",
        service="http",
        severity="medium",
        title=f"Missing HTTP security header: {header}",
        details=f"The response did not include the {header} header.",
        remediation=SECURITY_HEADERS[header],
    )


def _build_request_kwargs(scheme: str, timeout: float) -> dict[str, Any]:
    request_kwargs: dict[str, Any] = {"timeout": timeout, "allow_redirects": True}
    if scheme == "https":
        # Scanner is for inventory and safe exposure checks, not PKI trust evaluation.
        request_kwargs["verify"] = False
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    return request_kwargs


def _check_exposed_http_methods(host: str, base_url: str, request_kwargs: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        options_response = requests.options(base_url, **request_kwargs)
    except Exception:
        return findings

    allow_value = options_response.headers.get("Allow", "")
    allowed_methods = {method.strip().upper() for method in allow_value.split(",") if method.strip()}
    risky_methods = sorted(method for method in allowed_methods if method in {"PUT", "DELETE", "TRACE"})
    if risky_methods:
        findings.append(
            Finding(
                host=host,
                service="http",
                severity="medium",
                title="Potentially risky HTTP methods exposed",
                details=f"Server advertises methods: {', '.join(risky_methods)}.",
                remediation="Restrict HTTP methods to only those required by the application.",
            )
        )
    return findings


def _check_directory_listing(host: str, response_text: str) -> list[Finding]:
    lowered = response_text.lower()
    if "index of /" not in lowered:
        return []
    return [
        Finding(
            host=host,
            service="http",
            severity="medium",
            title="Directory listing appears enabled",
            details="Root page content looks like an auto-generated directory listing.",
            remediation="Disable directory listing on the web server.",
        )
    ]


def _check_exposed_metadata_paths(host: str, base_url: str, request_kwargs: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    sensitive_paths = {
        "/.git/HEAD": "high",
        "/.env": "high",
        "/robots.txt": "low",
        "/sitemap.xml": "low",
    }
    for path, severity in sensitive_paths.items():
        target = urljoin(base_url, path.lstrip("/"))
        try:
            resp = requests.get(target, **request_kwargs)
        except Exception:
            continue
        if resp.status_code >= 400:
            continue
        findings.append(
            Finding(
                host=host,
                service="http",
                severity=severity,
                title="Potentially exposed metadata/resource path",
                details=f"Path {path} returned HTTP {resp.status_code}.",
                remediation="Restrict direct access to sensitive or informational files where unnecessary.",
            )
        )
    return findings


def check_tls_posture(host: str, port: int = 443, timeout: float = 2.0) -> list[Finding]:
    findings: list[Finding] = []
    tls_version: str | None = None
    cert = None
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as tcp_sock:
            with context.wrap_socket(tcp_sock, server_hostname=host) as tls_sock:
                tls_version = tls_sock.version()
                cert = tls_sock.getpeercert()
    except Exception as exc:
        findings.append(
            Finding(
                host=host,
                service="https",
                severity="low",
                title="TLS handshake issue",
                details=f"TLS handshake failed or was incomplete: {exc}",
                remediation="Confirm TLS service configuration and certificate validity.",
            )
        )
        return findings

    if tls_version in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                host=host,
                service="https",
                severity="high",
                title="Legacy TLS protocol enabled",
                details=f"Service negotiated deprecated protocol version: {tls_version}.",
                remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+.",
            )
        )

    if not cert:
        findings.append(
            Finding(
                host=host,
                service="https",
                severity="medium",
                title="Certificate details unavailable",
                details="Peer certificate data was not returned by the server.",
                remediation="Deploy a valid certificate chain and confirm TLS endpoint configuration.",
            )
        )
    return findings


def check_http_security(host: str, port: int, timeout: float = 2.0) -> list[Finding]:
    findings: list[Finding] = []
    scheme = "https" if port == 443 else "http"
    url = f"{scheme}://{host}:{port}/"
    request_kwargs = _build_request_kwargs(scheme, timeout)
    try:
        response = requests.get(url, **request_kwargs)
    except Exception as exc:
        findings.append(
            Finding(
                host=host,
                service="http",
                severity="low",
                title="HTTP service did not respond cleanly",
                details=f"Request to {url} failed: {exc}",
                remediation="Review web service availability and TLS setup.",
            )
        )
        return findings

    headers = {key.lower(): value for key, value in response.headers.items()}

    # Only require HSTS for HTTPS endpoints to avoid noisy false positives on plain HTTP.
    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                host=host,
                service="https",
                severity="medium",
                title="Missing HTTP security header: strict-transport-security",
                details="The HTTPS response did not include the strict-transport-security header.",
                remediation="Add HSTS for HTTPS responses.",
            )
        )
    if scheme == "http":
        findings.append(
            Finding(
                host=host,
                service="http",
                severity="low",
                title="Service uses plaintext HTTP",
                details=f"Web service on {host}:{port} responds over HTTP without TLS.",
                remediation="Prefer HTTPS and redirect HTTP traffic to TLS endpoints.",
            )
        )

    for header in SECURITY_HEADERS:
        if header in headers:
            continue
        finding = _score_missing_header(header)
        finding.host = host
        findings.append(finding)

    findings.extend(_check_exposed_http_methods(host, url, request_kwargs))
    findings.extend(_check_directory_listing(host, response.text))
    findings.extend(_check_exposed_metadata_paths(host, url, request_kwargs))

    for path in COMMON_ADMIN_PATHS:
        candidate = urljoin(url, path.lstrip("/"))
        try:
            candidate_response = requests.get(candidate, **request_kwargs)
        except Exception:
            continue
        if candidate_response.status_code < 400:
            findings.append(
                Finding(
                    host=host,
                    service="http",
                    severity="medium",
                    title="Potentially exposed administrative endpoint",
                    details=f"Path {path} returned status {candidate_response.status_code} on {host}:{port}.",
                    remediation="Restrict admin interfaces to trusted networks and enforce authentication.",
                )
            )
    return findings


def check_ftp_anonymous_login(host: str, port: int = 21, timeout: float = 2.0) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with ftplib.FTP() as ftp:
            ftp.connect(host=host, port=port, timeout=timeout)
            ftp.login("anonymous", "anonymous@example.com")
            findings.append(
                Finding(
                    host=host,
                    service="ftp",
                    severity="high",
                    title="Anonymous FTP login enabled",
                    details="FTP server accepted anonymous authentication.",
                    remediation="Disable anonymous FTP access and require named accounts.",
                )
            )
    except Exception:
        pass
    return findings


def check_smb_null_session(host: str, timeout: int = 2) -> list[Finding]:
    findings: list[Finding] = []
    try:
        conn = SMBConnection(
            username="",
            password="",
            my_name="local_scanner",
            remote_name=host,
            use_ntlm_v2=True,
            is_direct_tcp=True,
        )
        connected = conn.connect(host, 445, timeout=timeout)
        if connected:
            shares = conn.listShares(timeout=timeout)
            if shares:
                findings.append(
                    Finding(
                        host=host,
                        service="smb",
                        severity="high",
                        title="SMB null session appears enabled",
                        details="Unauthenticated SMB session could enumerate shares.",
                        remediation="Disable anonymous SMB access and tighten share ACLs.",
                    )
                )
    except Exception:
        pass
    return findings


def evaluate_port_profile(host: str, open_ports: list[int]) -> list[Finding]:
    findings: list[Finding] = []
    port_set = set(open_ports)
    if 445 in port_set and 3389 in port_set:
        findings.append(
            Finding(
                host=host,
                service="network",
                severity="medium",
                title="SMB and RDP both exposed on host",
                details="Ports 445 and 3389 are both open, increasing remote access and lateral movement surface.",
                remediation="Restrict SMB/RDP exposure to trusted management segments and enforce strong access controls.",
            )
        )
    if 21 in port_set:
        findings.append(
            Finding(
                host=host,
                service="ftp",
                severity="medium",
                title="FTP service exposed",
                details="FTP typically transmits credentials and data in cleartext.",
                remediation="Migrate to SFTP/FTPS or restrict FTP to isolated trusted networks.",
            )
        )
    return findings


def severity_rank(severity: str) -> int:
    return {"high": 3, "medium": 2, "low": 1}.get(severity.lower(), 0)
