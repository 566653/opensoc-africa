# Normalized Linux SSH authentication events

OpenSOC Africa assigns project-defined numeric IDs when Linux SSH records are normalized into its JSONL format:

| event_id | Meaning | result |
| ---: | --- | --- |
| 10001 | SSH authentication succeeded | success |
| 10002 | SSH authentication failed | failure |

These are OpenSOC Africa IDs, not native Linux, systemd, syslog, or Windows Event IDs. Keep this mapping stable across parsers, datasets, tests and rules. Importers should preserve the original source message or source identifier separately when available.

## Fields

| Field | Type | Meaning |
| --- | --- | --- |
| timestamp | string | Event time in ISO 8601, preferably UTC. |
| event_id | integer | 10001 for success; 10002 for failure. |
| source_ip | string | Client address; fixture uses documentation-only ranges. |
| source_port | integer | Optional client TCP source port. |
| account | string | Fictional account name used for authentication. |
| host | string | Fictional Linux hostname. |
| auth_method | string | For example publickey or password. |
| result | string | success or failure; must agree with event_id. |
| service | string | Normally sshd. |

## Fixture and usage

See `data/linux-ssh-auth.jsonl`. All usernames and hostnames are fictional. IPs are from RFC 5737 documentation ranges and do not identify real hosts.

```python
from opensoc_africa.core import load_jsonl, analyze_events

events = load_jsonl("data/linux-ssh-auth.jsonl")
report = analyze_events(events, threshold=5)
```

Five or more failed SSH authentications from one source in the same input batch produce an `SSH-AUTH-REPEATED-FAILURE` heuristic finding. This is batch-based, not a time-window correlation. A finding is not proof of compromise and requires human validation.

Use only synthetic, public, or explicitly authorized and sanitized logs. Never commit credentials, personal data, or production logs.
