# Detection rule format — proposal v1

**Status: design proposal for community discussion.** This document proposes a minimal, versioned format for defensive rules. It is not yet a runtime contract; do not build a large rule engine against it until maintainers and contributors agree on the schema.

## Design goals

- Human-readable and easy to validate.
- Stable rule identity and explicit schema version.
- Declarative event requirements; no executable code or embedded scripts.
- Explainable output: severity, evidence and recommendation.
- False-positive guidance and test cases included with each rule.
- Defensive monitoring of systems the operator owns or is authorized to monitor.

## Proposed required fields

| Field | Type | Purpose |
| --- | --- | --- |
| schema_version | string | Version of this rule document format (1.0). |
| rule_id | string | Stable, unique identifier, e.g. SSH-AUTH-REPEATED-FAILURE. |
| title | string | Short display name. |
| description | string | What defensive pattern is being detected. |
| severity | enum | One of high, medium, low, info. |
| enabled | boolean | Whether an implementation should load the rule by default. |
| detection | object | Declarative event filter and threshold. |
| required_event_fields | array | Input fields needed to evaluate the rule. |
| evidence_fields | array | Input fields to copy into the finding as evidence. |
| recommendation | string | Safe analyst follow-up guidance. |
| false_positive_guidance | string | Known benign explanations and validation notes. |
| tests | array | Synthetic positive and negative examples with expected outcome. |

## Synthetic example

~~~yaml
schema_version: "1.0"
rule_id: "SSH-AUTH-REPEATED-FAILURE"
title: "Repeated failed SSH authentications"
description: "Several failed SSH authentications originate from one source in the supplied event batch."
severity: "high"
enabled: true
detection:
  event_id: 10002
  group_by: "source_ip"
  minimum_count: 5
  window: "input_batch"
required_event_fields:
  - "event_id"
  - "source_ip"
  - "timestamp"
evidence_fields:
  - "source_ip"
  - "count_in_input_batch"
recommendation: "Review the source, account context and surrounding authorized SSH logs before escalation."
false_positive_guidance: "A misconfigured automation job, stale key or user error can produce repeated failures."
tests:
  - name: "five failures from one source"
    fixture: "synthetic-ssh-failures"
    expect_match: true
  - name: "four failures from one source"
    fixture: "synthetic-ssh-below-threshold"
    expect_match: false
~~~

## Semantics and validation notes

- window: input_batch means the records passed to one analyzer invocation. It does not imply a clock-based time window or cross-run state.
- event_id: 10002 is OpenSOC Africa's normalized SSH failure ID, not a native Linux or Windows event ID.
- The schema should reject unknown severity values, missing required keys, non-positive thresholds and undeclared evidence fields.
- Rule files must be data only: no Python, shell, SQL, network requests, command execution, credential collection or arbitrary expressions.
- Positive and negative tests should use fictional accounts and RFC 5737 documentation IP ranges.
- Findings remain heuristic and require human validation.

## Questions for review

1. Should rule documents use YAML only, or support JSON as an equivalent serialization?
2. Should window initially support only input_batch, with time windows deferred until the engine can guarantee timestamp parsing and bounded state?
3. Should rule IDs be globally unique across community packs, or namespaced by pack?

Feedback is requested before implementing a parser, validator or rule-pack loader.
