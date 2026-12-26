# OpenSOC Africa
**An open, privacy-first SOC starter for African organisations and the global defensive-security community.**

OpenSOC Africa turns exported security events into explainable triage findings. It is designed to run locally, accept synthetic or sanitized data, and grow through community-contributed parsers, detection rules, integrations and translations.

## What works today
- JSON Lines event ingestion with input validation.
- Explainable detections for repeated failed logons, repeated failed Linux SSH authentications, account creation, audit-log clearing and new service installation.
- Severity, evidence, rule identifier and remediation guidance in each finding.
- JSON report export and a command-line interface.
- Synthetic sample data and automated tests.

## Quick start
Requires Python 3.10+; no runtime dependencies.

~~~powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
py -m pip install -e ".[dev]"
opensoc-africa analyze data\\sample-events.jsonl --out report.json
opensoc-africa analyze data\\linux-ssh-auth.jsonl --out ssh-report.json
py -m unittest discover -s tests -v
~~~

## Event format
One JSON object per line. Example:

~~~json
{"timestamp":"2026-01-01T10:00:00Z","event_id":4625,"source_ip":"192.0.2.10","account":"demo-user","host":"lab-pc"}
~~~

For normalized Linux SSH records, OpenSOC Africa reserves event_id 10001 for successful authentication and 10002 for failed authentication. These are project-defined IDs, not native Linux or Windows event IDs. See [Linux SSH event format](docs/linux-ssh-events.md) and the [synthetic JSONL fixture](data/linux-ssh-auth.jsonl).

## Understanding reports and future rule packs
- [How to interpret findings and evidence](docs/findings-and-evidence.md) explains report-level metadata, finding fields, a synthetic example and analyst limitations.
- [Detection rule format v1 proposal](docs/detection-rule-schema-v1.md) is a discussion draft, not an implemented runtime format. Please review the open design discussion before building integrations.

Only use synthetic, public, or explicitly authorized and sanitized logs. Never commit personal data, credentials, production logs, or secrets.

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
