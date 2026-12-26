# OpenSOC Africa
**An open, privacy-first SOC starter for African organisations and the global defensive-security community.**

OpenSOC Africa turns exported security events into explainable triage findings. It is designed to run locally, accept synthetic or sanitized data, and grow through community-contributed parsers, detection rules, integrations and translations.

## What works today
- JSON Lines event ingestion with input validation.
- Explainable detections for repeated failed logons, account creation, audit-log clearing and new service installation.
- Severity, evidence, rule identifier and remediation guidance in each finding.
- JSON report export and a command-line interface.
- Synthetic sample data and automated tests.

## Quick start
Requires Python 3.10+; no runtime dependencies.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]"
opensoc-africa analyze data\sample-events.jsonl --out report.json
py -m unittest discover -s tests -v
```

## Event format
One JSON object per line. Example:
```json
{"timestamp":"2026-01-01T10:00:00Z","event_id":4625,"source_ip":"192.0.2.10","account":"demo-user","host":"lab-pc"}
```
Only use synthetic, public, or explicitly authorized and sanitized logs. Never commit personal data, credentials, production logs, or secrets.

## Sample datasets
- `data/sample-events.jsonl` — fictional Windows-style security events used by the starter detections.
- `data/linux-ssh-auth.jsonl` — fictional Linux SSH authentication events (JSONL, one event per line) for testing/learning. It includes both successful and failed authentications and uses synthetic usernames/hostnames and documentation-only IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). This data is **not real**.

Linux SSH auth fixture fields:
- `timestamp`: ISO-8601 UTC time of the authentication event.
- `event_id`: Synthetic numeric event identifier (7001=success, 7002=failure in this fixture).
- `source`: Producing service/component (e.g., `sshd`).
- `host`: Synthetic hostname of the system receiving the login attempt.
- `username`: Synthetic account name used in the attempt.
- `source_ip`: Origin IP address (documentation-only range).
- `outcome`: Authentication result (`success` or `failure`).
- `auth_method`: Authentication method attempted (`password`, `publickey`, etc.).
- `message`: Human-readable summary similar to an SSH log line (fictional).

## Contribute
Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md), follow the [Code of Conduct](CODE_OF_CONDUCT.md), and read [SECURITY.md](SECURITY.md). Good first contributions include parsers, tested detection rules, translations, documentation and sample datasets.

## Roadmap
- Pluggable parsers (Windows, Linux, firewall and identity-provider exports).
- Rule packs with versioning, tests and false-positive notes.
- Local case timeline and evidence export.
- Multilingual UI and documentation.
- Optional integrations behind explicit opt-in.

## Honest scope
This is an early-stage defensive triage toolkit, not a production SIEM, EDR, managed SOC, or guarantee of threat detection. Rules are heuristics and findings require human validation. No network scanning, remote control, covert collection or automatic enforcement is included.

## License
MIT. See [LICENSE](LICENSE).
