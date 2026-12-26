"""Explainable local detections for authorized defensive event triage."""
from collections import Counter
from datetime import datetime
from typing import Any, Iterable
import json

# OpenSOC Africa's own numeric event namespace for normalized Linux SSH events.
# These IDs are not native Linux, systemd, or Windows Event IDs.
SSH_AUTH_SUCCESS = 10001
SSH_AUTH_FAILURE = 10002

RULES = {
    4720: ("ACCOUNT-CREATED", "medium", "Review approval, owner and assigned privileges."),
    1102: ("AUDIT-LOG-CLEARED", "high", "Preserve evidence and investigate the audit-log clearing."),
    7045: ("SERVICE-INSTALLED", "medium", "Validate service name, binary path, signer and change record."),
}


def load_jsonl(path: str) -> list[dict[str, Any]]:
    events = []
    with open(path, encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {number}") from exc
            if not isinstance(event, dict) or "event_id" not in event:
                raise ValueError(f"Line {number} must be an object with event_id")
            try:
                event["event_id"] = int(event["event_id"])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Line {number}: event_id must be an integer") from exc
            events.append(event)
    return events


def analyze_events(events: Iterable[dict[str, Any]], threshold: int = 5) -> dict[str, Any]:
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    batch = list(events)
    counts = Counter(
        str(e.get("source_ip", "unknown"))
        for e in batch
        if int(e.get("event_id", -1)) == 4625
    )
    ssh_failure_counts = Counter(
        str(e.get("source_ip", "unknown"))
        for e in batch
        if int(e.get("event_id", -1)) == SSH_AUTH_FAILURE
    )
    findings = []
    for source, count in sorted(counts.items()):
        if count >= threshold:
            findings.append({
                "rule_id": "AUTH-REPEATED-FAILURE",
                "severity": "high",
                "title": "Repeated failed logons from one source",
                "evidence": {"source_ip": source, "count_in_input_batch": count},
                "recommendation": "Correlate identity logs and validate context before taking containment action.",
            })
    for source, count in sorted(ssh_failure_counts.items()):
        if count >= threshold:
            findings.append({
                "rule_id": "SSH-AUTH-REPEATED-FAILURE",
                "severity": "high",
                "title": "Repeated failed SSH authentications from one source",
                "evidence": {"source_ip": source, "count_in_input_batch": count},
                "recommendation": "Review SSH authentication records, confirm account ownership and validate context before taking containment action.",
            })
    for event in batch:
        eid = int(event.get("event_id", -1))
        if eid in RULES:
            rid, severity, advice = RULES[eid]
            findings.append({
                "rule_id": rid,
                "severity": severity,
                "title": {4720: "User account created", 1102: "Security audit log cleared", 7045: "New service installed"}[eid],
                "evidence": {k: event[k] for k in ("timestamp", "host", "account", "service_name", "image_path") if k in event},
                "recommendation": advice,
            })
    rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
    findings.sort(key=lambda f: rank[f["severity"]], reverse=True)
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now().astimezone().isoformat(),
        "events_analyzed": len(batch),
        "findings_count": len(findings),
        "findings": findings,
        "limitations": [
            "Heuristic detections are not proof of compromise.",
            "Failed-logon counts are per input batch, not a time window.",
            "Human validation is required.",
        ],
    }
