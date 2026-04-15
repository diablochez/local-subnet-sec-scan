# Local Subnet Security Scanner

Defensive Python CLI for local network inventory and safe misconfiguration checks.

## What it does

- Detects local private subnets from active interfaces.
- Scans live hosts on the local subnet only.
- Enumerates open ports and basic service fingerprints.
- Runs safe checks for:
  - HTTP(S) missing security headers and exposed common admin paths.
  - Risky HTTP methods (PUT/DELETE/TRACE when advertised).
  - Directory listing indicators and exposed metadata paths (`/.git/HEAD`, `.env`, etc).
  - HTTPS TLS posture checks (legacy protocol and handshake/certificate availability issues).
  - FTP anonymous login.
  - SMB null-session share enumeration.
- Adds host risk scoring and finding deduplication for cleaner output.
- Produces terminal summary and JSON report.
- Includes discovered hostnames/device names when resolvable (reverse DNS/NetBIOS-backed resolver behavior via OS lookup).

## Safety constraints

- Only private RFC1918 subnets are allowed.
- Intended only for systems you own or are authorized to assess.
- No exploit execution, brute force, or payload delivery.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python src/scanner_cli.py
```

Optional arguments:

- `--network 192.168.1.0/24` - explicitly pick a local private subnet.
- `--ports 21,80,443,445,3389` - override default port set.
- `--timeout 0.8` - socket timeout seconds.
- `--host-workers 128` - host discovery parallelism.
- `--port-workers 64` - port-scan parallelism.
- `--output-dir reports` - report output directory.

Example:

```bash
python src/scanner_cli.py --network 192.168.1.0/24 --ports 21,80,443,445
```

## Output

- Terminal summary by host and top severities.
- JSON report in `reports/local_subnet_scan_<timestamp>.json`.

## Localhost Report Website

Run a local website that loads JSON reports and summarizes findings/vulnerabilities:

```bash
python src/webapp.py
```

Then open `http://127.0.0.1:5000` in your browser.

The site:

- Lists available report files from `reports/`.
- Summarizes total hosts, total findings, and severity counts.
- Shows changes vs previous report (new/resolved/unchanged findings).
- Supports filters for severity and "only hosts with findings".
- Shows per-host open ports and vulnerability findings with remediation text.

## Tests

```bash
pytest -q
```

## Publish To GitHub

Suggested first push flow:

```bash
git init
git add .
git commit -m "Initial local subnet security scanner"
git branch -M main
git remote add origin <your-repo-url>
git push -u origin main
```

Notes:

- `.gitignore` excludes local reports and virtual env files by default.
- Keep scan authorization warnings and defensive-only scope in the project description.
