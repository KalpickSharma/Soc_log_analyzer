# SOC Log Analyzer

A beginner-friendly, standard-library-only Python CLI for reviewing synthetic authentication logs. It summarizes successful and failed logins, identifies repeated failures from one source IP, and flags successful logins that follow a burst of failures.

## Project objective

Demonstrate a small, explainable SOC workflow: ingest a known log format, validate and normalize records, apply time-window detections, classify alerts, and export analyst-friendly reports. All sample IPs are reserved for documentation and examples; the tool never contacts them.

## SOC concepts demonstrated

- Authentication event normalization and outcome counting
- Threshold-based detection in a rolling time window
- Correlating a successful login with recent failures from the same IP
- Alert severity, evidence counts, and structured CSV/JSON reporting
- Input validation and cautious treatment of potentially sensitive log data

## Project structure

```text
src/
  soc_log_analyzer.py
sample-data/
  authentication.csv
reports/
tests/
  test_soc_log_analyzer.py
screenshots/
README.md
requirements.txt
.gitignore
```

## Requirements and installation

- Python 3.9 or newer
- No third-party packages are required.

Clone or download the project, then from its root run:

```powershell
python --version
```

`requirements.txt` is intentionally empty because the project uses only Python's standard library.

## Execution

Run the included synthetic dataset from the project root:

```powershell
python src/soc_log_analyzer.py sample-data/authentication.csv
```

Optional detection settings and report destinations:

```powershell
python src/soc_log_analyzer.py sample-data/authentication.csv `
  --window-minutes 10 `
  --medium-failures 3 `
  --high-failures 5 `
  --csv-report reports/alerts.csv `
  --json-report reports/analysis.json
```

The program creates the report directory if needed. The default reports are `reports/alerts.csv` and `reports/analysis.json`. On invalid input or settings it prints an error to stderr and exits with status 2.

## Input format and validation

The input is UTF-8 CSV with exactly this header and these fields:

```csv
timestamp,username,source_ip,status
2026-01-15T08:00:00Z,alex,192.0.2.10,success
```

Timestamps must be ISO 8601 and include a timezone. Source IPs must be valid IPv4 or IPv6 addresses. Status is `success` or `failed` (case-insensitive). Files are limited to 10 MiB and 100,000 rows. Extra columns are rejected so a password or token column cannot be accidentally ingested. Do not include passwords, tokens, or other authentication secrets in log exports.

## Detection methodology

- Events are sorted by timestamp and grouped by source IP.
- The default rolling window is 10 minutes.
- At least 3 failed logins by an IP in that window produce a repeated-failure alert. It is LOW below 5 failures and HIGH at 5 or more.
- A success following at least 3 failures from the same IP in the window produces a follow-on alert. It is MEDIUM below 5 failures and HIGH at 5 or more.
- `--window-minutes`, `--medium-failures`, and `--high-failures` let an analyst tune the window and thresholds. High threshold must be at least the medium threshold.

Alerts describe IP-level activity. They do not assert that a particular account was compromised.

## Sample output

Observed output from running the included sample file with default settings:

```text
SOC Log Analyzer
Events analyzed:       157
Successful logins:     89
Failed logins:         68
Unique source IPs:     7
Alerts generated:      10
  [HIGH] repeated_failures 198.51.100.23 at 2026-01-15T08:09:00Z (5 failures)
  [HIGH] success_after_failures 198.51.100.23 at 2026-01-15T08:10:00Z (5 failures)
  [LOW] repeated_failures 192.0.2.45 at 2026-01-15T08:16:00Z (3 failures)
  [MEDIUM] success_after_failures 192.0.2.45 at 2026-01-15T08:17:00Z (3 failures)
  [LOW] repeated_failures 203.0.113.15 at 2026-01-15T08:23:00Z (4 failures)
  [MEDIUM] success_after_failures 203.0.113.15 at 2026-01-15T08:24:00Z (4 failures)
  [LOW] repeated_failures 192.0.2.88 at 2026-01-15T08:39:00Z (3 failures)
  [MEDIUM] success_after_failures 192.0.2.88 at 2026-01-15T08:40:00Z (3 failures)
  [LOW] repeated_failures 198.51.100.23 at 2026-01-15T09:07:00Z (3 failures)
  [MEDIUM] success_after_failures 198.51.100.23 at 2026-01-15T09:08:00Z (3 failures)
CSV report:            reports/alerts.csv
JSON report:           reports/analysis.json
```

This run also generates `reports/alerts.csv` and `reports/analysis.json`.

## Tests

From the project root:

```powershell
python -m unittest discover -s tests -v
```

## Limitations and false positives

- Shared NAT gateways, proxies, VPN egress, and corporate identity providers can make many users appear under one source IP.
- Benign typos, automated clients, or password resets may trigger repeated-failure alerts.
- IP-only correlation may miss distributed attempts and cannot establish whether the same user was involved.
- The detection does not account for account lockouts, geolocation, device identity, threat intelligence, or authentication context.
- Event-time order is used; there is no special handling for clock skew, duplicate events, or late-arriving logs.
- This is a learning and triage aid, not a production SIEM or proof of compromise. Validate alerts against authoritative identity-provider records and local policy.

## Security considerations

- Use synthetic data for demonstrations. Never add real passwords, authentication tokens, or sensitive personal information.
- The analyzer reads a local file only; it performs no network scanning, DNS lookups, or external IP connections.
- IP values are parsed locally for syntax and normalized for consistent grouping.
- Generated reports contain usernames only indirectly (alerts are aggregated by IP); protect reports according to your organization's data-handling rules.
- Use a trusted Python installation and inspect input provenance before analysis.
